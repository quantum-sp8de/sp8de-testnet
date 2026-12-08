# SPDX-License-Identifier: Apache-2.0
"""Implementation of `sp8de pqc` and `sp8de cert` (`sp8de_cli/cmd_pqc_cert.py`).

Provides Spin #4 Post-Quantum Cryptography & `spade.cert` operations with strict
Zero-Key-Visibility (`HR-01`): never accepts, logs, or echoes private keys or secret seeds.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Mapping, Optional, Sequence

from infra.cyber_sdk.native_pqc import (
    FAMILY_MLDSA,
    FAMILY_P256,
    FAMILY_WOTS_HASH,
    load_native_pqc,
)
from infra.cyber_sdk.pqc_ratchet_ring import (
    QuantumRatchetRing,
    mix_qrng_shares,
    qring_merkle_pair_py,
    qring_merkle_tree_py,
    wots_pk_from_seed_py,
    wots_sign_py,
    wots_verify_leaf_py,
)
from sp8de_cli import CANONICAL_CHAIN_ID, DEFAULT_OBSERVER_RPC, UTILITY_CREDIT_MODEL
from sp8de_cli.esr import (
    encode_eep7_single_action_esr,
    name_to_u64,
    pack_string,
    parse_hex32,
    parse_spx_units,
)
from sp8de_cli.output import AnsiStyle, emit_result, render_kv_panel, render_table


def _tier_to_code(tier: str) -> int:
    t = str(tier or "level3").strip().lower()
    if t in ("1", "cnsa2", "cnsa-2", "level5", "mldsa87", "ml-dsa-87"):
        return 1
    if t in ("0", "level3", "mldsa65", "ml-dsa-65"):
        return 0
    raise ValueError(f"Unsupported security tier {tier!r}; choose 'level3' (ML-DSA-65) or 'cnsa2' (ML-DSA-87)")


def _default_slot_families(slots: int) -> List[int]:
    if not (2 <= slots <= 5):
        raise ValueError("--slots must be in 2..5")
    # Every ring spans >= 2 distinct families (ML-DSA lattice + pure-SHA-256 WOTS+ [+ optional extra slots])
    patterns = {
        2: [FAMILY_MLDSA, FAMILY_WOTS_HASH],
        3: [FAMILY_MLDSA, FAMILY_WOTS_HASH, FAMILY_MLDSA],
        4: [FAMILY_MLDSA, FAMILY_WOTS_HASH, FAMILY_MLDSA, FAMILY_WOTS_HASH],
        5: [FAMILY_MLDSA, FAMILY_WOTS_HASH, FAMILY_MLDSA, FAMILY_WOTS_HASH, FAMILY_MLDSA],
    }
    return patterns[slots]


def build_initring_esr(
    *,
    account: str,
    slot_count: int,
    threshold_k: int,
    required_families: int,
    security_tier: int,
    max_epoch_age_sec: int,
    max_epoch_uses: int,
    initial_ring_root_hex: str,
    initial_qrng_challenge_hex: str,
    chain_id: str = CANONICAL_CHAIN_ID,
) -> str:
    root_32b = parse_hex32(initial_ring_root_hex, field_name="initial_ring_root")
    qrng_32b = parse_hex32(initial_qrng_challenge_hex, field_name="initial_qrng_challenge")
    action_data = (
        struct.pack(
            "<QBBBBII",
            name_to_u64(account),
            int(slot_count),
            int(threshold_k),
            int(required_families),
            int(security_tier),
            int(max_epoch_age_sec),
            int(max_epoch_uses),
        )
        + root_32b
        + qrng_32b
    )
    return encode_eep7_single_action_esr(
        contract="spade.cert",
        action="initring",
        actor=account,
        permission="active",
        action_data=action_data,
        chain_id=chain_id,
    )


def build_emergfreeze_esr(
    *,
    actor: str,
    account: str,
    reason_hash_hex: str,
    chain_id: str = CANONICAL_CHAIN_ID,
) -> str:
    reason_32b = parse_hex32(reason_hash_hex, field_name="reason_hash")
    action_data = struct.pack("<QQ", name_to_u64(actor), name_to_u64(account)) + reason_32b
    return encode_eep7_single_action_esr(
        contract="spade.cert",
        action="emergfreeze",
        actor=actor,
        permission="active",
        action_data=action_data,
        chain_id=chain_id,
    )


def build_regcorpca_esr(
    *,
    corp_account: str,
    org_namespace: str,
    root_ca_pubkey_hash_hex: str,
    security_tier: int,
    bond_amount: str,
    chain_id: str = CANONICAL_CHAIN_ID,
) -> Dict[str, Any]:
    units, qty_fmt = parse_spx_units(bond_amount, symbol="SPAX")
    root_32b = parse_hex32(root_ca_pubkey_hash_hex, field_name="root_ca_pubkey_hash")
    if root_32b == b"\x00" * 32:
        raise ValueError("root_ca_pubkey_hash must be non-zero")
    action_data = (
        struct.pack("<Q", name_to_u64(corp_account))
        + pack_string(org_namespace.strip())
        + root_32b
        + struct.pack("<Bq", int(security_tier), int(units))
    )
    uri = encode_eep7_single_action_esr(
        contract="spade.cert",
        action="regcorpca",
        actor=corp_account,
        permission="active",
        action_data=action_data,
        chain_id=chain_id,
    )
    return {
        "ok": True,
        "unsigned": True,
        "contract": "spade.cert",
        "action": "regcorpca",
        "corp_account": corp_account,
        "org_namespace": org_namespace.strip(),
        "root_ca_pubkey_hash": root_32b.hex(),
        "security_tier": int(security_tier),
        "bond_quantity": qty_fmt,
        "bond_units": units,
        "esr_uri": uri,
    }


def build_notarize_esr(
    *,
    signer: str,
    artifact_hash_hex: str,
    qrng_beacon_q_hex: str,
    beacon_block_num: int,
    memo_hash_hex: str = "",
    chain_id: str = CANONICAL_CHAIN_ID,
) -> Dict[str, Any]:
    art_32b = parse_hex32(artifact_hash_hex, field_name="artifact_hash")
    q_32b = parse_hex32(qrng_beacon_q_hex, field_name="qrng_beacon_q")
    memo_32b = parse_hex32(memo_hash_hex, field_name="memo_hash") if memo_hash_hex else hashlib.sha256(b"spade.cert:notarize").digest()
    if art_32b == b"\x00" * 32 or q_32b == b"\x00" * 32 or beacon_block_num <= 0:
        raise ValueError("artifact_hash, qrng_beacon_q must be non-zero and beacon_block_num > 0")
    action_data = (
        struct.pack("<Q", name_to_u64(signer))
        + art_32b
        + q_32b
        + struct.pack("<I", int(beacon_block_num))
        + memo_32b
    )
    uri = encode_eep7_single_action_esr(
        contract="spade.cert",
        action="notarize",
        actor=signer,
        permission="active",
        action_data=action_data,
        chain_id=chain_id,
    )
    return {
        "ok": True,
        "unsigned": True,
        "contract": "spade.cert",
        "action": "notarize",
        "signer": signer,
        "artifact_hash": art_32b.hex(),
        "qrng_beacon_q": q_32b.hex(),
        "beacon_block_num": int(beacon_block_num),
        "memo_hash": memo_32b.hex(),
        "esr_uri": uri,
    }


def build_quarantine_esr(
    *,
    actor: str,
    target_account: str,
    reason_code: int = 1,
    chain_id: str = CANONICAL_CHAIN_ID,
) -> Dict[str, Any]:
    if not (1 <= int(reason_code) <= 255):
        raise ValueError("reason_code must be in 1..255")
    action_data = struct.pack("<QQB", name_to_u64(actor), name_to_u64(target_account), int(reason_code))
    uri = encode_eep7_single_action_esr(
        contract="spade.cert",
        action="quarantine",
        actor=actor,
        permission="active",
        action_data=action_data,
        chain_id=chain_id,
    )
    return {
        "ok": True,
        "unsigned": True,
        "contract": "spade.cert",
        "action": "quarantine",
        "actor": actor,
        "target_account": target_account,
        "reason_code": int(reason_code),
        "esr_uri": uri,
    }


# ---------------------------------------------------------------------------
# `sp8de pqc {selftest|ring-init|ring-rotate|ring-verify|bench}`
# ---------------------------------------------------------------------------

def run_pqc_selftest(args: Any, *, json_mode: bool) -> int:
    t0 = time.monotonic()
    pqc = load_native_pqc()
    checks: List[Dict[str, Any]] = []

    # 1. Pure-Python WOTS+ (always runs even without native lib)
    sk_s = hashlib.sha256(b"sp8de-cli-wots-sk").digest()
    pub_s = bytes.fromhex(CANONICAL_CHAIN_ID)
    dig = hashlib.sha256(b"sp8de-cli-selftest-msg").digest()
    wpk = wots_pk_from_seed_py(sk_s, pub_s, 0)
    wsig = wots_sign_py(sk_s, pub_s, 0, dig)
    bad_wsig = bytearray(wsig)
    bad_wsig[0] ^= 0x01
    wots_ok = wots_verify_leaf_py(pub_s, 0, dig, wsig, wpk) and not wots_verify_leaf_py(pub_s, 0, dig, bytes(bad_wsig), wpk)
    checks.append({"suite": "WOTS+ (Pure SHA-256, w=16, len=67)", "passed": wots_ok, "backend": "python+cpp" if (pqc and pqc.has_spin4_symbols) else "python"})

    native_loaded = bool(pqc is not None and pqc.has_spin4_symbols)
    if native_loaded and pqc is not None:
        # ML-KEM-768
        ek768, dk768 = pqc.keygen(d=bytes(range(32)), z=bytes(range(32, 64)))
        ct768, ss1 = pqc.encaps(ek768, m=bytes(range(64, 96)))
        ss2 = pqc.decaps(dk768, ct768)
        checks.append({"suite": "FIPS 203 ML-KEM-768 (Level 3)", "passed": ss1 == ss2, "backend": "libsp8de_pqc"})

        # ML-KEM-1024
        ek1024, dk1024 = pqc.mlkem1024_keygen(d=bytes(range(32)), z=bytes(range(32, 64)))
        ct1024, ss1024_a = pqc.mlkem1024_encaps(ek1024, m=bytes(range(64, 96)))
        ss1024_b = pqc.mlkem1024_decaps(dk1024, ct1024)
        checks.append({"suite": "FIPS 203 ML-KEM-1024 (CNSA 2.0 Level 5)", "passed": ss1024_a == ss1024_b, "backend": "libsp8de_pqc"})

        # X-Wing Hybrid KEM (X25519 + ML-KEM-768)
        xpk, xsk = pqc.xwing_keygen(seed_32b=bytes(range(1, 33)))
        xct, xss1 = pqc.xwing_encaps(xpk, eseed_64b=bytes(range(64)))
        xss2 = pqc.xwing_decaps(xsk, xct)
        checks.append({"suite": "X-Wing Hybrid KEM (X25519 + ML-KEM-768)", "passed": xss1 == xss2, "backend": "libsp8de_pqc"})

        # ML-DSA-65 & ML-DSA-87
        pk65, sk65 = pqc.mldsa65_keygen(xi_32b=bytes(range(10, 42)))
        sig65 = pqc.mldsa65_sign(sk65, dig, ctx=b"spade.cert:v1")
        ok65 = pqc.mldsa65_verify(pk65, dig, sig65, ctx=b"spade.cert:v1")
        checks.append({"suite": "FIPS 204 ML-DSA-65 (Level 3)", "passed": ok65, "backend": "libsp8de_pqc"})

        pk87, sk87 = pqc.mldsa87_keygen(xi_32b=bytes(range(20, 52)))
        sig87 = pqc.mldsa87_sign(sk87, dig, ctx=b"spade.cert:v1")
        ok87 = pqc.mldsa87_verify(pk87, dig, sig87, ctx=b"spade.cert:v1")
        checks.append({"suite": "FIPS 204 ML-DSA-87 (CNSA 2.0 Level 5)", "passed": ok87, "backend": "libsp8de_pqc"})

        # Quantum Ratchet Ring 3-of-5 epoch 1 -> 2 rotation
        ring = QuantumRatchetRing(
            account="selftest1111",
            chain_id_32b=pub_s,
            slot_families=_default_slot_families(5),
            threshold_k=3,
            security_tier=1,
            native_lib=pqc,
        )
        rot = ring.rotate_epoch([hashlib.sha256(b"g1").digest(), hashlib.sha256(b"g2").digest()])
        checks.append(
            {
                "suite": "SP8DE_QRATCHET_V1 3-of-5 CNSA 2.0 Rotation",
                "passed": rot["meta"]["new_epoch"] == 2 and ring.wots_next_index >= 2,
                "backend": "libsp8de_pqc",
            }
        )

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    all_ok = all(c["passed"] for c in checks)
    payload = {
        "ok": all_ok,
        "subcommand": "pqc selftest",
        "native_lib_loaded": native_loaded,
        "native_lib_path": str(pqc.lib_path) if (pqc is not None) else None,
        "elapsed_ms": elapsed_ms,
        "checks": checks,
    }

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        rows = [(c["suite"], st.badge(c["passed"]), c["backend"]) for c in d["checks"]]
        return render_table(
            ("Cryptographic Primitive", "Status", "Backend"),
            rows,
            title=f"SP8DE Spin #4 Post-Quantum Self-Test ({d['elapsed_ms']} ms)",
            style=st,
        )

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0 if all_ok else 1)


def run_pqc_ring_init(args: Any, *, json_mode: bool) -> int:
    try:
        tier_code = _tier_to_code(args.tier)
        slots = int(args.slots)
        threshold = int(args.threshold)
        fams = _default_slot_families(slots)
        chain_id_hex = str(getattr(args, "chain_id", CANONICAL_CHAIN_ID)).strip().lower()
        ring = QuantumRatchetRing(
            account=args.account,
            chain_id_32b=bytes.fromhex(chain_id_hex),
            slot_families=fams,
            threshold_k=threshold,
            security_tier=tier_code,
            max_epoch_age_sec=int(args.max_age_sec),
            max_epoch_uses=int(args.max_uses),
        )
        state = ring.public_state()
        esr_uri = build_initring_esr(
            account=ring.account,
            slot_count=slots,
            threshold_k=threshold,
            required_families=ring.required_families,
            security_tier=tier_code,
            max_epoch_age_sec=ring.max_epoch_age_sec,
            max_epoch_uses=ring.max_epoch_uses,
            initial_ring_root_hex=state["ring_merkle_root"],
            initial_qrng_challenge_hex=state["last_qrng_challenge"],
            chain_id=chain_id_hex,
        )
    except Exception as exc:
        return emit_result({"ok": False, "subcommand": "pqc ring-init", "error": str(exc)}, json_mode=json_mode, exit_code=2)

    payload = {
        "ok": True,
        "subcommand": "pqc ring-init",
        "unsigned": True,
        "ring": state,
        "spade_cert_action": ring.build_initring_action(),
        "esr_uri": esr_uri,
        "custody_note": "Zero private keys emitted. Sign initring out-of-band via Anchor or Quantra Hub.",
    }

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        r = d["ring"]
        return render_kv_panel(
            f"SP8DE Quantum Ratchet Ring Initialized ({r['threshold_k']}-of-{r['slot_count']})",
            [
                ("Account", r["account"]),
                ("Security Tier", r["security_tier_label"]),
                ("Epoch / Cadence", f"Epoch {r['epoch']} (rotate every {r['max_epoch_uses']} actions or {r['max_epoch_age_sec']}s)"),
                ("32B Ring Merkle Root", r["ring_merkle_root"]),
                ("QRNG Challenge Mix", r["last_qrng_challenge"][:32] + "..."),
                ("Unsigned EEP-7 esr://", d["esr_uri"][:76] + "..."),
            ],
            style=st,
        )

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0)


def run_pqc_ring_rotate(args: Any, *, json_mode: bool) -> int:
    try:
        tier_code = _tier_to_code(args.tier)
        slots = int(args.slots)
        threshold = int(args.threshold)
        fams = _default_slot_families(slots)
        chain_id_hex = str(getattr(args, "chain_id", CANONICAL_CHAIN_ID)).strip().lower()
        ring = QuantumRatchetRing(
            account=args.account,
            chain_id_32b=bytes.fromhex(chain_id_hex),
            slot_families=fams,
            threshold_k=threshold,
            security_tier=tier_code,
        )
        root_before = ring.ring_merkle_root.hex()
        rot = ring.rotate_epoch([os.urandom(32), os.urandom(32)])
        state_after = ring.public_state()
    except Exception as exc:
        return emit_result({"ok": False, "subcommand": "pqc ring-rotate", "error": str(exc)}, json_mode=json_mode, exit_code=2)

    payload = {
        "ok": True,
        "subcommand": "pqc ring-rotate",
        "account": args.account,
        "prev_epoch": rot["meta"]["prev_epoch"],
        "new_epoch": rot["meta"]["new_epoch"],
        "prev_ring_merkle_root": root_before,
        "new_ring_merkle_root": state_after["ring_merkle_root"],
        "rotation_digest": rot["meta"]["rotation_digest"],
        "proof_slots_signed": len(rot["data"]["proofs"]),
        "wots_next_index": state_after["wots_next_index"],
        "ring": state_after,
    }

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        return render_kv_panel(
            f"SP8DE Quantum Ratchet Epoch Rotation (Epoch {d['prev_epoch']} -> {d['new_epoch']})",
            [
                ("Account", d["account"]),
                ("Previous 32B Root", d["prev_ring_merkle_root"]),
                ("New 32B Root", d["new_ring_merkle_root"]),
                ("Rotation Digest", d["rotation_digest"]),
                ("Multi-Family Proofs", f"{d['proof_slots_signed']} verified slots"),
                ("WOTS+ Burned Watermark", f"wots_next_index = {d['wots_next_index']}"),
            ],
            style=st,
        )

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0)


def run_pqc_ring_verify(args: Any, *, json_mode: bool) -> int:
    try:
        tier_code = _tier_to_code(args.tier)
        digest_32b = parse_hex32(args.digest, field_name="digest") if getattr(args, "digest", None) else hashlib.sha256(b"sp8de:verifyring:selftest").digest()
        chain_id_hex = str(getattr(args, "chain_id", CANONICAL_CHAIN_ID)).strip().lower()
        ring = QuantumRatchetRing(
            account=args.account,
            chain_id_32b=bytes.fromhex(chain_id_hex),
            slot_families=_default_slot_families(int(args.slots)),
            threshold_k=int(args.threshold),
            security_tier=tier_code,
        )
        proofs = ring.sign_digest(digest_32b)
        valid_genuine = ring.verify_proofs_local(digest_32b, proofs)
        # Tamper 1 bit in proof[0] signature to confirm fail-closed rejection
        tampered = [dict(p) for p in proofs]
        raw_sig = bytearray.fromhex(tampered[0]["signature_bytes"])
        raw_sig[0] ^= 0x01
        tampered[0]["signature_bytes"] = raw_sig.hex()
        rejected_tamper = not ring.verify_proofs_local(digest_32b, tampered)
    except Exception as exc:
        return emit_result({"ok": False, "subcommand": "pqc ring-verify", "error": str(exc)}, json_mode=json_mode, exit_code=2)

    ok = valid_genuine and rejected_tamper
    payload = {
        "ok": ok,
        "subcommand": "pqc ring-verify",
        "account": args.account,
        "digest": digest_32b.hex(),
        "ring_merkle_root": ring.ring_merkle_root.hex(),
        "genuine_verified": valid_genuine,
        "tamper_rejected": rejected_tamper,
        "proof_count": len(proofs),
        "wots_next_index": ring.wots_next_index,
    }
    return emit_result(payload, json_mode=json_mode, exit_code=0 if ok else 1)


def run_pqc_bench(args: Any, *, json_mode: bool) -> int:
    iters = max(1, min(50, int(getattr(args, "iterations", 5))))
    pqc = load_native_pqc()
    if pqc is None or not pqc.has_spin4_symbols:
        return emit_result(
            {"ok": False, "subcommand": "pqc bench", "error": "Native libsp8de_pqc Spin #4 binary not found"},
            json_mode=json_mode,
            exit_code=1,
        )

    results: List[Dict[str, Any]] = []
    msg = hashlib.sha256(b"sp8de-bench").digest()

    def _bench(name: str, fn: Any) -> None:
        t0 = time.perf_counter()
        for _ in range(iters):
            fn()
        dt_ms = (time.perf_counter() - t0) * 1000.0 / iters
        results.append({"operation": name, "iterations": iters, "avg_ms": round(dt_ms, 3)})

    ek768, dk768 = pqc.keygen()
    ct768, _ = pqc.encaps(ek768)
    _bench("ML-KEM-768 KeyGen", lambda: pqc.keygen())
    _bench("ML-KEM-768 Encaps+Decaps", lambda: pqc.decaps(dk768, pqc.encaps(ek768)[0]))

    ek1024, dk1024 = pqc.mlkem1024_keygen()
    _bench("ML-KEM-1024 Encaps+Decaps", lambda: pqc.mlkem1024_decaps(dk1024, pqc.mlkem1024_encaps(ek1024)[0]))

    xpk, xsk = pqc.xwing_keygen()
    _bench("X-Wing Hybrid Encaps+Decaps", lambda: pqc.xwing_decaps(xsk, pqc.xwing_encaps(xpk)[0]))

    pk65, sk65 = pqc.mldsa65_keygen()
    sig65 = pqc.mldsa65_sign(sk65, msg, ctx=b"spade.cert:v1")
    _bench("ML-DSA-65 Sign", lambda: pqc.mldsa65_sign(sk65, msg, ctx=b"spade.cert:v1"))
    _bench("ML-DSA-65 Verify", lambda: pqc.mldsa65_verify(pk65, msg, sig65, ctx=b"spade.cert:v1"))

    pk87, sk87 = pqc.mldsa87_keygen()
    sig87 = pqc.mldsa87_sign(sk87, msg, ctx=b"spade.cert:v1")
    _bench("ML-DSA-87 Sign", lambda: pqc.mldsa87_sign(sk87, msg, ctx=b"spade.cert:v1"))
    _bench("ML-DSA-87 Verify", lambda: pqc.mldsa87_verify(pk87, msg, sig87, ctx=b"spade.cert:v1"))

    sk_w = hashlib.sha256(b"wbench").digest()
    pub_w = bytes.fromhex(CANONICAL_CHAIN_ID)
    wpk = pqc.wots_pk_from_seed(sk_w, pub_w, 0)
    wsig = pqc.wots_sign(sk_w, pub_w, 0, msg)
    _bench("WOTS+ Verify (Pure SHA-256)", lambda: pqc.wots_verify_leaf(pub_w, 0, msg, wsig, wpk))

    payload = {"ok": True, "subcommand": "pqc bench", "iterations": iters, "benchmarks": results}

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        rows = [(r["operation"], str(r["iterations"]), f"{r['avg_ms']:.3f} ms") for r in d["benchmarks"]]
        return render_table(("PQC Operation", "Runs", "Avg Latency"), rows, title="SP8DE Native C++20 PQC Benchmark", style=st)

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0)


# ---------------------------------------------------------------------------
# `sp8de cert {ca-esr|batch-root|notarize-esr|quarantine-esr|inspect}`
# ---------------------------------------------------------------------------

def run_cert_ca_esr(args: Any, *, json_mode: bool) -> int:
    try:
        res = build_regcorpca_esr(
            corp_account=args.corp,
            org_namespace=args.org,
            root_ca_pubkey_hash_hex=args.root_hash,
            security_tier=_tier_to_code(args.tier),
            bond_amount=args.bond,
            chain_id=args.chain_id,
        )
    except ValueError as exc:
        return emit_result({"ok": False, "subcommand": "cert ca-esr", "error": str(exc)}, json_mode=json_mode, exit_code=2)
    res["subcommand"] = "cert ca-esr"
    return emit_result(res, json_mode=json_mode, exit_code=0)


def run_cert_batch_root(args: Any, *, json_mode: bool) -> int:
    try:
        items = [x.strip() for x in str(args.hashes).split(",") if x.strip()]
        if len(items) < 2:
            raise ValueError("Provide at least 2 comma-separated 64-hex leaf hashes via --hashes")
        leaves = [parse_hex32(h, field_name="leaf_hash") for h in items]
        level = list(leaves)
        while len(level) > 1:
            nxt: List[bytes] = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i + 1] if i + 1 < len(level) else level[i]
                nxt.append(qring_merkle_pair_py(left, right))
            level = nxt
        root = level[0]
    except ValueError as exc:
        return emit_result({"ok": False, "subcommand": "cert batch-root", "error": str(exc)}, json_mode=json_mode, exit_code=2)

    payload: Dict[str, Any] = {
        "ok": True,
        "subcommand": "cert batch-root",
        "leaf_count": len(leaves),
        "batch_merkle_root": root.hex(),
        "domain_tag": "SP8DE_QRING_NODE_V1",
    }
    if getattr(args, "corp", None):
        valid_until = int(time.time()) + int(getattr(args, "ttl_sec", 86400))
        action_data = (
            struct.pack("<QQ", name_to_u64(args.corp), int(getattr(args, "batch_id", 1)))
            + root
            + struct.pack("<II", len(leaves), valid_until)
        )
        payload["esr_uri"] = encode_eep7_single_action_esr(
            contract="spade.cert",
            action="pubcertbatch",
            actor=args.corp,
            permission="active",
            action_data=action_data,
            chain_id=getattr(args, "chain_id", CANONICAL_CHAIN_ID),
        )
    return emit_result(payload, json_mode=json_mode, exit_code=0)


def run_cert_notarize_esr(args: Any, *, json_mode: bool) -> int:
    try:
        res = build_notarize_esr(
            signer=args.signer,
            artifact_hash_hex=args.artifact_hash,
            qrng_beacon_q_hex=args.beacon_q,
            beacon_block_num=int(args.block_num),
            memo_hash_hex=getattr(args, "memo_hash", "") or "",
            chain_id=args.chain_id,
        )
    except ValueError as exc:
        return emit_result({"ok": False, "subcommand": "cert notarize-esr", "error": str(exc)}, json_mode=json_mode, exit_code=2)
    res["subcommand"] = "cert notarize-esr"
    return emit_result(res, json_mode=json_mode, exit_code=0)


def run_cert_quarantine_esr(args: Any, *, json_mode: bool) -> int:
    try:
        if getattr(args, "freeze", False):
            reason_hex = getattr(args, "reason_hash", "") or hashlib.sha256(b"spade.cert:emergency-freeze").hexdigest()
            uri = build_emergfreeze_esr(
                actor=args.actor,
                account=args.target,
                reason_hash_hex=reason_hex,
                chain_id=args.chain_id,
            )
            res: Dict[str, Any] = {
                "ok": True,
                "unsigned": True,
                "contract": "spade.cert",
                "action": "emergfreeze",
                "actor": args.actor,
                "account": args.target,
                "reason_hash": reason_hex,
                "esr_uri": uri,
            }
        else:
            res = build_quarantine_esr(
                actor=args.actor,
                target_account=args.target,
                reason_code=int(getattr(args, "reason_code", 1)),
                chain_id=args.chain_id,
            )
    except ValueError as exc:
        return emit_result({"ok": False, "subcommand": "cert quarantine-esr", "error": str(exc)}, json_mode=json_mode, exit_code=2)
    res["subcommand"] = "cert quarantine-esr"
    return emit_result(res, json_mode=json_mode, exit_code=0)


def run_cert_inspect(args: Any, *, json_mode: bool) -> int:
    account = str(getattr(args, "account", "") or "").strip().lower()
    rpc_url = str(getattr(args, "rpc_url", DEFAULT_OBSERVER_RPC)).rstrip("/")
    offline = bool(getattr(args, "offline", False))

    tables_data: Dict[str, Any] = {}
    rpc_reachable = False
    if not offline:
        for tbl in ("keyrings", "corpcas", "workloads", "notarylog"):
            body = json.dumps(
                {
                    "code": "spade.cert",
                    "scope": "spade.cert",
                    "table": tbl,
                    "lower_bound": account if (account and tbl != "notarylog") else "",
                    "upper_bound": account if (account and tbl != "notarylog") else "",
                    "limit": 10,
                    "json": True,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"{rpc_url}/v1/chain/get_table_rows",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=2.0) as resp:
                    rpc_reachable = True
                    tables_data[tbl] = json.loads(resp.read().decode("utf-8")).get("rows", [])
            except Exception:
                tables_data[tbl] = []

    payload = {
        "ok": True,
        "subcommand": "cert inspect",
        "contract": "spade.cert",
        "account_filter": account or None,
        "rpc_url": rpc_url,
        "offline": offline,
        "rpc_reachable": rpc_reachable,
        "tables": tables_data,
        "utility_credit_model": UTILITY_CREDIT_MODEL,
    }
    return emit_result(payload, json_mode=json_mode, exit_code=0)
