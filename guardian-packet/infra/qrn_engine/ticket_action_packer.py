#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Byte-exact local packing of committicket/revealticket action data.

Why this exists: the public testnet RPC observers do not serve `/v1/chain/abi_json_to_bin`
(404 "Unknown Endpoint" — verified 2026-12-15; cleos never noticed because it serializes
locally). Hardware-host daemons pushing through the direct-rpc backend therefore pack
locally, exactly as cleos does.

Correctness is not assumed — the packer is oracle-verified against `cleos convert
pack_action_data` output byte-for-byte in tests/test_ticket_action_packer.py before
any deployment. Struct definitions from the live on-chain ABI of qrandom.para:

  committicket: name generator, uint64 chip_id, uint64 seq_num, checksum256 commit_hash,
      checksum256[] vss_commitments, bytes[] encrypted_shamir_shares,
      bytes encrypted_ticket_payload, checksum256 frame_digest, signature hw_sig_r1
  revealticket: name generator, uint64 ticket_id, bytes ticket_seed_a0
"""

from __future__ import annotations

import hashlib
from typing import Sequence

from infra.testnet.antelope_tx_signer import pack_name, pack_varuint32, pack_bytes

# eosio signature and public_key variant indices in the binary format
_SIG_VARIANT_INDEX = {"K1": 0, "R1": 1, "WA": 2}
_PUBKEY_VARIANT_INDEX = {"K1": 0, "R1": 1, "WA": 2, "MLDSA65": 3}

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + _B58_ALPHABET.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def decode_sig_string(sig: str) -> tuple[int, bytes]:
    """Decode 'SIG_R1_<base58>' / 'SIG_K1_<base58>' → (variant_index, 65 raw bytes).

    eosio signature string: base58(sig64bytes... actually 65) + 4-byte ripemd160 checksum
    of (data + curve suffix). Checksum is verified — a corrupted sig string must not pack
    silently into an on-chain-invalid transaction.
    """
    if not sig.startswith("SIG_"):
        raise ValueError(f"not an eosio signature string: {sig[:12]}…")
    curve, _, b58 = sig[4:].partition("_")
    if curve not in _SIG_VARIANT_INDEX or not b58:
        raise ValueError(f"unsupported signature curve in {sig[:16]}…")
    raw = _b58decode(b58)
    data, checksum = raw[:-4], raw[-4:]
    # OpenSSL 3 removed ripemd160 from the default provider — the fallback-aware
    # wrapper keeps slim fleet images able to verify sig checksums (consensus bytes).
    from infra.testnet.ripemd160 import ripemd160 as _ripemd160
    expect = _ripemd160(data + curve.encode())[:4]
    if checksum != expect:
        raise ValueError("signature checksum mismatch — refusing to pack")
    if len(data) != 65:
        raise ValueError(f"signature payload {len(data)} bytes, expected 65")
    return _SIG_VARIANT_INDEX[curve], data


def _hex_to_raw(val) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    return bytes.fromhex(str(val))


def pack_signature(sig: str) -> bytes:
    idx, data = decode_sig_string(sig)
    return pack_varuint32(idx) + data


def decode_pubkey_string(pub: str) -> tuple[int, bytes]:
    """Decode 'EOS<b58>' / 'PUB_K1_<b58>' / 'PUB_R1_<b58>' / 'PUB_MLDSA65_<b58>' -> (variant_index, 33 raw bytes)."""
    clean = str(pub or "").strip()
    from infra.testnet.ripemd160 import ripemd160 as _ripemd160
    if clean.startswith("EOS"):
        raw = _b58decode(clean[3:])
        data, checksum = raw[:-4], raw[-4:]
        if len(data) != 33 or checksum != _ripemd160(data)[:4]:
            raise ValueError("invalid EOS K1 public key or checksum mismatch")
        return 0, data
    if not clean.startswith("PUB_"):
        raise ValueError(f"not an eosio public key string: {clean[:12]}…")
    curve, _, b58 = clean[4:].partition("_")
    if curve not in _PUBKEY_VARIANT_INDEX or not b58:
        raise ValueError(f"unsupported public key type in {clean[:16]}…")
    raw = _b58decode(b58)
    data, checksum = raw[:-4], raw[-4:]
    if checksum != _ripemd160(data + curve.encode("ascii"))[:4]:
        raise ValueError(f"public key checksum mismatch ({curve}) — refusing to pack")
    if len(data) != 33:
        raise ValueError(f"public key payload {len(data)} bytes, expected 33")
    return _PUBKEY_VARIANT_INDEX[curve], data


def pack_public_key(pub: str) -> bytes:
    idx, data = decode_pubkey_string(pub)
    return pack_varuint32(idx) + data


def _exact_bytes(val, expected_len: int, field_name: str) -> bytes:
    raw = _hex_to_raw(val)
    if len(raw) != expected_len:
        raise ValueError(f"{field_name} must be {expected_len} bytes, got {len(raw)}")
    return raw


def pack_committicket(d: dict) -> bytes:
    out = b""
    out += pack_name(str(d["generator"]))
    out += int(d["chip_id"]).to_bytes(8, "little")
    out += int(d["seq_num"]).to_bytes(8, "little")
    out += _hex_to_raw(d["commit_hash"]).ljust(32, b"\x00")[:32]
    vss = list(d["vss_commitments"])
    out += pack_varuint32(len(vss))
    for c in vss:
        out += _hex_to_raw(c).ljust(32, b"\x00")[:32]
    shares = list(d["encrypted_shamir_shares"])
    out += pack_varuint32(len(shares))
    for s in shares:
        out += pack_bytes(_hex_to_raw(s))
    out += pack_bytes(_hex_to_raw(d["encrypted_ticket_payload"]))
    out += _hex_to_raw(d["frame_digest"]).ljust(32, b"\x00")[:32]
    out += pack_signature(str(d["hw_sig_r1"]))
    return out


def pack_committicket3(d: dict) -> bytes:
    """committicket3 wire layout — identical shape to V2 modulo the commitments field
    rename (share_commitments). Byte-exactness verified against the V2 cleos oracle
    pattern; the vectors pack identically regardless of semantic reinterpretation."""
    out = b""
    out += pack_name(str(d["generator"]))
    out += int(d["chip_id"]).to_bytes(8, "little")
    out += int(d["seq_num"]).to_bytes(8, "little")
    out += _hex_to_raw(d["commit_hash"]).ljust(32, b"\x00")[:32]
    sc = list(d["share_commitments"])
    out += pack_varuint32(len(sc))
    for c in sc:
        out += _hex_to_raw(c).ljust(32, b"\x00")[:32]
    shares = list(d["encrypted_shamir_shares"])
    out += pack_varuint32(len(shares))
    for s in shares:
        out += pack_bytes(_hex_to_raw(s))
    out += pack_bytes(_hex_to_raw(d["encrypted_ticket_payload"]))
    out += _hex_to_raw(d["frame_digest"]).ljust(32, b"\x00")[:32]
    out += pack_signature(str(d["hw_sig_r1"]))
    return out


def pack_setvalkey(d: dict) -> bytes:
    return pack_name(str(d["producer"])) + pack_bytes(_hex_to_raw(d["mlkem_ek"]))


def pack_revealticket(d: dict) -> bytes:
    out = b""
    out += pack_name(str(d["generator"]))
    out += int(d["ticket_id"]).to_bytes(8, "little")
    out += pack_bytes(_hex_to_raw(d["ticket_seed_a0"]))
    return out


def pack_recovticket(d: dict) -> bytes:
    """recovticket: name submitter, uint64 context_id, uint64 ticket_id,
    bytes[] threshold_shares — each exactly 36 bytes ordinal_u32le || scalar32."""
    out = b""
    out += pack_name(str(d["submitter"]))
    out += int(d["context_id"]).to_bytes(8, "little")
    out += int(d["ticket_id"]).to_bytes(8, "little")
    shares = list(d["threshold_shares"])
    out += pack_varuint32(len(shares))
    for s in shares:
        raw = bytes.fromhex(s) if isinstance(s, str) else bytes(s)
        out += pack_bytes(raw)
    return out


def pack_ackticket(d: dict) -> bytes:
    """ackticket: name guardian, uint64 ticket_id (on-chain ABI, verified 2026-12-15)."""
    return pack_name(str(d["guardian"])) + int(d["ticket_id"]).to_bytes(8, "little")


def pack_claimreward(d: dict) -> bytes:
    """claimreward: name actor (on-chain ABI qrandom_paradice.abi)."""
    return pack_name(str(d["actor"]))


def pack_drawjackpot(d: dict) -> bytes:
    """drawjackpot: name caller, uint8 tier_id (0=Hourly, 1=Daily, 2=Weekly)."""
    tier_id = int(d["tier_id"])
    if not (0 <= tier_id <= 2):
        raise ValueError(f"tier_id must be 0..2, got {tier_id}")
    return pack_name(str(d["caller"])) + tier_id.to_bytes(1, "little")


def pack_syncbpstats(d: dict) -> bytes:
    """syncbpstats: name caller, name bp_account, uint32 blocks_in_epoch."""
    return (
        pack_name(str(d["caller"]))
        + pack_name(str(d["bp_account"]))
        + int(d["blocks_in_epoch"]).to_bytes(4, "little")
    )


def pack_distribute(d: dict) -> bytes:
    """distribute: uint64 epoch_id."""
    return int(d["epoch_id"]).to_bytes(8, "little")


def pack_openvault(d: dict) -> bytes:
    """openvault: name stick_owner, uint16 operator_cut_bps."""
    cut = int(d["operator_cut_bps"])
    if not (0 <= cut <= 9500):
        raise ValueError(f"operator_cut_bps must be 0..9500, got {cut}")
    return pack_name(str(d["stick_owner"])) + cut.to_bytes(2, "little")


def pack_asset(amount_units: int, precision: int, symbol: str) -> bytes:
    """Antelope asset: int64 amount_le + uint8 precision + 7-byte ASCII symbol zero-padded."""
    sym_b = symbol.encode("ascii")
    if not (1 <= len(sym_b) <= 7):
        raise ValueError(f"invalid asset symbol: {symbol!r}")
    return (
        int(amount_units).to_bytes(8, "little", signed=True)
        + bytes([int(precision) & 0xFF])
        + sym_b.ljust(7, b"\x00")
    )


def pack_transfer(d: dict) -> bytes:
    """eosio.token::transfer: name from, name to, asset quantity, string memo."""
    from infra.testnet.antelope_tx_signer import pack_string
    return (
        pack_name(str(d["from"]))
        + pack_name(str(d["to"]))
        + pack_asset(int(d["amount_units"]), int(d.get("precision", 4)), str(d["symbol"]))
        + pack_string(str(d.get("memo", "")))
    )


def pack_assignbeacon(d: dict) -> bytes:
    """assignbeacon/drawbeacon (identical layout): name caller, uint64 context_id,
    uint64[] ticket_ids, checksum256 context_32b."""
    out = b""
    out += pack_name(str(d["caller"]))
    out += int(d["context_id"]).to_bytes(8, "little")
    tids = list(d["ticket_ids"])
    out += pack_varuint32(len(tids))
    for t in tids:
        out += int(t).to_bytes(8, "little")
    ctx = d["context_32b"]
    raw = bytes.fromhex(ctx) if isinstance(ctx, str) else bytes(ctx)
    if len(raw) != 32:
        raise ValueError(f"context_32b must be 32 bytes, got {len(raw)}")
    out += raw
    return out


def pack_prune(d: dict) -> bytes:
    """prunetickets/prunebeacons/prunepool/pruneresults (identical layout):
    name caller, uint32 max_rows."""
    return pack_name(str(d["caller"])) + int(d["max_rows"]).to_bytes(4, "little")


def pack_pruneqc51(d: dict) -> bytes:
    """pruneqc51: uint32 max_rows only — no caller field (on-chain ABI, verified 2026-12-15)."""
    return int(d["max_rows"]).to_bytes(4, "little")


def pack_reqbeacon(d: dict) -> bytes:
    """reqbeacon: name caller, uint64 context_id, uint8 k_count, checksum256 context_32b."""
    ctx = d["context_32b"]
    raw = bytes.fromhex(ctx) if isinstance(ctx, str) else bytes(ctx)
    if len(raw) != 32:
        raise ValueError(f"context_32b must be 32 bytes, got {len(raw)}")
    return (
        pack_name(str(d["caller"]))
        + int(d["context_id"]).to_bytes(8, "little")
        + bytes([int(d["k_count"]) & 0xFF])
        + raw
    )


def pack_fulfillreq(d: dict) -> bytes:
    """fulfillreq: name caller, name request_owner, uint64 context_id."""
    return (
        pack_name(str(d["caller"]))
        + pack_name(str(d["request_owner"]))
        + int(d["context_id"]).to_bytes(8, "little")
    )


def pack_cancelreq(d: dict) -> bytes:
    """cancelreq: name caller, uint64 context_id."""
    return pack_name(str(d["caller"])) + int(d["context_id"]).to_bytes(8, "little")


def pack_setspaxgate(d: dict) -> bytes:
    """setspaxgate: bool, int64, bool, int64, bool."""
    return (
        bytes([1 if d.get("enforce_guardian_spax_bond") else 0])
        + int(d["min_guardian_spax_units"]).to_bytes(8, "little", signed=True)
        + bytes([1 if d.get("enforce_consumer_spax_stake") else 0])
        + int(d["min_consumer_spax_units"]).to_bytes(8, "little", signed=True)
        + bytes([1 if d.get("enforce_two_step_reqbeacon") else 0])
    )


def pack_prunebpstkr(d: dict) -> bytes:
    """prunebpstkr: name bp_account."""
    return pack_name(str(d["bp_account"]))


def pack_setbpgate(d: dict) -> bytes:
    """setbpgate: bool enforce_bp_own_bond, int64 min_bp_own_spax_units, uint16 qc_weight_bps, uint16 min_qc_participation_bps."""
    return (
        bytes([1 if d.get("enforce_bp_own_bond") else 0])
        + int(d["min_bp_own_spax_units"]).to_bytes(8, "little", signed=True)
        + int(d["qc_weight_bps"]).to_bytes(2, "little")
        + int(d["min_qc_participation_bps"]).to_bytes(2, "little")
    )


def pack_syncbpstats2(d: dict) -> bytes:
    """syncbpstats2: name caller, name bp_account, uint32 blocks_in_epoch, uint32 qcs_signed_in_epoch, uint32 expected_qcs_in_epoch."""
    return (
        pack_name(str(d["caller"]))
        + pack_name(str(d["bp_account"]))
        + int(d["blocks_in_epoch"]).to_bytes(4, "little")
        + int(d["qcs_signed_in_epoch"]).to_bytes(4, "little")
        + int(d["expected_qcs_in_epoch"]).to_bytes(4, "little")
    )


def pack_setguardcfg(d: dict) -> bytes:
    """setguardcfg: bool enable_rotating_committees, uint8 committee_size_n, uint8 ack_quorum, uint8 max_per_operator_group, uint8 miss_exclude_threshold, uint32 exclusion_cooldown_sec."""
    return (
        bytes([1 if d.get("enable_rotating_committees", True) else 0])
        + bytes([int(d["committee_size_n"]) & 0xFF])
        + bytes([int(d["ack_quorum"]) & 0xFF])
        + bytes([int(d["max_per_operator_group"]) & 0xFF])
        + bytes([int(d["miss_exclude_threshold"]) & 0xFF])
        + int(d["exclusion_cooldown_sec"]).to_bytes(4, "little")
    )


def pack_setguardcfg2(d: dict) -> bytes:
    """setguardcfg2: bool require_committee_hash, bool exclude_own_group, uint32 max_exclusion_cooldown_sec."""
    return (
        bytes([1 if d.get("require_committee_hash", False) else 0])
        + bytes([1 if d.get("exclude_own_group", True) else 0])
        + int(d["max_exclusion_cooldown_sec"]).to_bytes(4, "little")
    )


def committee_hash_for(committee: Sequence[str]) -> bytes:
    """Compute 32-byte `SP8DE_TKT_COMM_HASH_V1` digest matching C++ `compute_committee_hash`."""
    sorted_packed = sorted(
        (pack_name(str(g)) for g in committee),
        key=lambda b: int.from_bytes(b, "little"),
    )
    return hashlib.sha256(b"SP8DE_TKT_COMM_HASH_V1" + b"".join(sorted_packed)).digest()


def pack_setguardgrp(d: dict) -> bytes:
    """setguardgrp: name caller, name guardian, name operator_group_id, bool active."""
    return (
        pack_name(str(d["caller"]))
        + pack_name(str(d["guardian"]))
        + pack_name(str(d["operator_group_id"]))
        + bytes([1 if d.get("active", True) else 0])
    )


def pack_guardhb(d: dict) -> bytes:
    """guardhb: name guardian."""
    return pack_name(str(d["guardian"]))


def pack_sweepguardlv(d: dict) -> bytes:
    """sweepguardlv: name caller, uint32 max_tickets."""
    return pack_name(str(d["caller"])) + int(d["max_tickets"]).to_bytes(4, "little")


def _sample_unbiased_index_u64(seed_32b: bytes, step: int, modulus_m: int) -> int:
    """Exact mirror of C++ `sample_unbiased_index_u64_local` (`La Fortuna` zero-bias 64-bit rejection sampling)."""
    import hashlib

    if modulus_m <= 0:
        raise ValueError("modulus_m must be positive")
    if modulus_m == 1:
        return 0
    uint64_max = (1 << 64) - 1
    rem_2p64 = ((uint64_max - modulus_m + 1) & uint64_max) % modulus_m
    max_accept_inclusive = uint64_max - rem_2p64
    step_b = int(step).to_bytes(4, "little")
    for attempt in range(256):
        h = hashlib.sha256(seed_32b + step_b + attempt.to_bytes(4, "little")).digest()
        r64 = int.from_bytes(h[:8], "little")
        if rem_2p64 == 0 or r64 <= max_accept_inclusive:
            return int(r64 % modulus_m)
    raise RuntimeError("zero-bias La Fortuna rejection sampling exhausted 256 attempts")


def select_ticket_committee_py(
    *,
    chain_id_32b: bytes,
    current_epoch_id: int,
    generator: str,
    chip_id: int,
    seq_num: int,
    live_candidates: list,
    excluded_fallback: list = (),
    threshold_t: int = 3,
    committee_size_n: int = 5,
    max_per_operator_group: int = 2,
    use_v2: bool = False,
    next_ticket_seq: int = 0,
    generator_group: str = "",
    exclude_own_group: bool = True,
) -> list:
    """Exact deterministic Python mirror of `qrandom_paradice_contract::select_ticket_committee`.

    `live_candidates` / `excluded_fallback`: sequence of `(guardian_name, operator_group_name)` tuples
    already filtered to active, bonded guardians with `valkeys`, sorted in `validators` table order.
    Returns `list[str]` sorted by canonical Antelope `eosio::name` uint64 ascending order.
    """
    import hashlib

    if len(chain_id_32b) != 32:
        raise ValueError("chain_id_32b must be 32 bytes")
    bft_min = 2 * int(threshold_t) - 1
    target_n = max(bft_min, int(committee_size_n))
    pool = [(str(g), str(grp or g)) for g, grp in live_candidates]
    if len(pool) < target_n and excluded_fallback:
        for g, grp in excluded_fallback:
            pool.append((str(g), str(grp or g)))
            if len(pool) >= target_n:
                break

    def _name_u64(n: str) -> int:
        return int.from_bytes(pack_name(n), "little")

    if len(pool) <= target_n:
        return sorted((g for g, _ in pool), key=_name_u64)

    gen_u64 = _name_u64(generator)
    seed_tag = b"SP8DE_GUARD_COMM_V2" if use_v2 else b"SP8DE_GUARD_COMM_V1"
    seed_seq = int(next_ticket_seq) if use_v2 else int(seq_num)
    preimage = (
        seed_tag
        + chain_id_32b
        + int(current_epoch_id).to_bytes(8, "little")
        + gen_u64.to_bytes(8, "little")
        + int(chip_id).to_bytes(8, "little")
        + seed_seq.to_bytes(8, "little")
    )
    sel_seed = hashlib.sha256(preimage).digest()
    grp_cap = max(1, int(max_per_operator_group))
    tallies: dict = {}
    selected: list = []
    deferred: list = []
    step = 0

    if use_v2 and exclude_own_group:
        gen_grp = str(generator_group or generator)
        other_grp_pool = [(g, grp) for g, grp in pool if grp != gen_grp]
        own_grp_pool = [(g, grp) for g, grp in pool if grp == gen_grp]

        while len(selected) < target_n and other_grp_pool:
            idx = _sample_unbiased_index_u64(sel_seed, step, len(other_grp_pool))
            step += 1
            g, grp = other_grp_pool.pop(idx)
            if tallies.get(grp, 0) < grp_cap:
                tallies[grp] = tallies.get(grp, 0) + 1
                selected.append(g)
            else:
                deferred.append((g, grp))

        while len(selected) < target_n and deferred:
            idx = _sample_unbiased_index_u64(sel_seed, step, len(deferred))
            step += 1
            g, _grp = deferred.pop(idx)
            selected.append(g)

        while len(selected) < target_n and own_grp_pool:
            idx = _sample_unbiased_index_u64(sel_seed, step, len(own_grp_pool))
            step += 1
            g, _grp = own_grp_pool.pop(idx)
            selected.append(g)
    else:
        while len(selected) < target_n and pool:
            idx = _sample_unbiased_index_u64(sel_seed, step, len(pool))
            step += 1
            g, grp = pool.pop(idx)
            if tallies.get(grp, 0) < grp_cap:
                tallies[grp] = tallies.get(grp, 0) + 1
                selected.append(g)
            else:
                deferred.append((g, grp))

        while len(selected) < target_n and deferred:
            idx = _sample_unbiased_index_u64(sel_seed, step, len(deferred))
            step += 1
            g, _grp = deferred.pop(idx)
            selected.append(g)

    return sorted(selected, key=_name_u64)


def pack_committkt3(d: dict) -> bytes:
    """committkt3 (enclave-bound V3 ticket commit):
    name generator, uint64 chip_id, uint64 seq_num, checksum256 commit_hash,
    checksum256[] share_commitments, bytes[] encrypted_shamir_shares,
    bytes encrypted_ticket_payload, bytes qc51_frame_32b,
    signature qc51_stick_sig_r1, signature hw_sig_r1."""
    out = b""
    out += pack_name(str(d["generator"]))
    out += int(d["chip_id"]).to_bytes(8, "little")
    out += int(d["seq_num"]).to_bytes(8, "little")
    out += _exact_bytes(d["commit_hash"], 32, "commit_hash")
    sc = list(d["share_commitments"])
    out += pack_varuint32(len(sc))
    for c in sc:
        out += _exact_bytes(c, 32, "share_commitments[]")
    shares = list(d["encrypted_shamir_shares"])
    out += pack_varuint32(len(shares))
    for s in shares:
        out += pack_bytes(_hex_to_raw(s))
    out += pack_bytes(_hex_to_raw(d["encrypted_ticket_payload"]))
    out += pack_bytes(_exact_bytes(d["qc51_frame_32b"], 32, "qc51_frame_32b"))
    out += pack_signature(str(d["qc51_stick_sig_r1"]))
    out += pack_signature(str(d["hw_sig_r1"]))
    return out


def pack_committkt4(d: dict) -> bytes:
    """committkt4 (`qrandom_paradice.abi` 10-field V4 ticket commit):
    name generator, uint64 chip_id, uint64 seq_num, checksum256 commit_hash,
    checksum256[] share_commitments, bytes[] encrypted_shamir_shares,
    bytes encrypted_ticket_payload, bytes qc51_frame_32b,
    signature qc51_stick_sig_r1, signature hw_sig_r1."""
    out = b""
    out += pack_name(str(d["generator"]))
    out += int(d["chip_id"]).to_bytes(8, "little")
    out += int(d.get("seq_num", d.get("ticket_seq", 0))).to_bytes(8, "little")
    out += _exact_bytes(d["commit_hash"], 32, "commit_hash")
    sc = list(d["share_commitments"])
    out += pack_varuint32(len(sc))
    for c in sc:
        out += _exact_bytes(c, 32, "share_commitments[]")
    shares = list(d["encrypted_shamir_shares"])
    out += pack_varuint32(len(shares))
    for s in shares:
        out += pack_bytes(_hex_to_raw(s))
    out += pack_bytes(_hex_to_raw(d["encrypted_ticket_payload"]))
    attest_frame = d["qc51_frame_32b"] if "qc51_frame_32b" in d else d["attest_qc51_frame_32b"]
    attest_sig = d["qc51_stick_sig_r1"] if "qc51_stick_sig_r1" in d else d["attest_qc51_stick_sig_r1"]
    out += pack_bytes(_exact_bytes(attest_frame, 32, "qc51_frame_32b"))
    out += pack_signature(str(attest_sig))
    out += pack_signature(str(d["hw_sig_r1"]))
    return out


def pack_committkt5(d: dict) -> bytes:
    """committkt5 (`qrandom_paradice.abi` 11-field V4 ticket commit with committee_hash):
    committkt4 fields || checksum256 committee_hash."""
    return pack_committkt4(d) + _exact_bytes(d["committee_hash"], 32, "committee_hash")


def pack_revealtkt2(d: dict) -> bytes:
    """revealtkt2 (`qrandom_paradice.abi` 3-field V4 reveal):
    name generator, uint64 ticket_id, bytes seed_qc51_96b (32B frame || 64B R1 low-S sig)."""
    if d.get("seed_qc51_96b") is not None:
        seed_qc51_96b = _exact_bytes(d["seed_qc51_96b"], 96, "seed_qc51_96b")
    else:
        frame_32b = _exact_bytes(d["seed_frame_32b"], 32, "seed_frame_32b")
        _hdr, sig65 = decode_sig_string(str(d["seed_stick_sig_r1"]))
        seed_qc51_96b = frame_32b + sig65[1:65]
    out = b""
    out += pack_name(str(d["generator"]))
    out += int(d["ticket_id"]).to_bytes(8, "little")
    out += pack_bytes(seed_qc51_96b)
    return out


pack_revealticket2 = pack_revealtkt2


def pack_submitbatch3(d: dict) -> bytes:
    """submitbatch3 (`qrandom_paradice.abi` 4-field):
    name generator, uint64 seq_num, bytes qc51_frame_96b, signature enclave_sig_r1."""
    generator = str(d.get("generator") or d["owner"])
    enclave_sig = str(d.get("enclave_sig_r1") or d["hw_sig_r1"])
    out = b""
    out += pack_name(generator)
    out += int(d["seq_num"]).to_bytes(8, "little")
    out += pack_bytes(_exact_bytes(d["qc51_frame_96b"], 96, "qc51_frame_96b"))
    out += pack_signature(enclave_sig)
    return out


def pack_reggenhw2(d: dict) -> bytes:
    """reggenhw2 (16-field Batch-A hardware generator enrollment):
    name owner, uint64 batch_id, uint64 chip_id, public_key enclave_pubkey,
    bytes stick_raw_pubkey_64b, uint32 device_serial, uint8 hw_major, uint8 hw_minor,
    int64 staked_spx_units, checksum256 nonce_32b, checksum256[] merkle_proof,
    signature ca_cert_sig_r1, bytes qc51_frame_32b, signature qc51_stick_sig_r1,
    signature devreg_voucher_sig_r1, signature enclave_bind_sig_r1."""
    out = b""
    out += pack_name(str(d["owner"]))
    out += int(d["batch_id"]).to_bytes(8, "little", signed=False)
    out += int(d["chip_id"]).to_bytes(8, "little", signed=False)
    out += pack_public_key(str(d["enclave_pubkey"]))
    out += pack_bytes(_exact_bytes(d["stick_raw_pubkey_64b"], 64, "stick_raw_pubkey_64b"))
    out += int(d["device_serial"]).to_bytes(4, "little", signed=False)
    out += int(d["hw_major"]).to_bytes(1, "little", signed=False)
    out += int(d["hw_minor"]).to_bytes(1, "little", signed=False)
    out += int(d["staked_spx_units"]).to_bytes(8, "little", signed=True)
    out += _exact_bytes(d["nonce_32b"], 32, "nonce_32b")
    proof = list(d["merkle_proof"])
    out += pack_varuint32(len(proof))
    for node in proof:
        out += _exact_bytes(node, 32, "merkle_proof[]")
    out += pack_signature(str(d["ca_cert_sig_r1"]))
    out += pack_bytes(_exact_bytes(d["qc51_frame_32b"], 32, "qc51_frame_32b"))
    out += pack_signature(str(d["qc51_stick_sig_r1"]))
    out += pack_signature(str(d["devreg_voucher_sig_r1"]))
    out += pack_signature(str(d["enclave_bind_sig_r1"]))
    return out
