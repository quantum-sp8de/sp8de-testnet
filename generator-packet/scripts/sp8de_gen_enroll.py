#!/usr/bin/env python3
"""SP8DE self-service generator enrollment client (reggenhw2 Batch-A path).

Orchestrates the full self-service enrollment of an OTP-locked QCicada stick:

  1. probe the stick over serial (serial number, hw revision, raw OTP pubkey, OTP-lock check)
  2. generate or load the host enclave P-256 keypair (state dir 0700, key files 0600)
  3. verify the account has sufficient `genescrow` SPAX deposit on-chain (instructions if not)
  4. validate both `--k1-key-file` and `--pq-seed-file` before consuming any single-use 0x51 frame
  5. DevReg round-trip: POST /challenge -> live 0x51 qc51 frame read -> POST /prepare-reggenhw2
     (account-auth proof signed with the account's K1 key — hybrid-account aware)
  6. sign the enclave-bind preimage with the enclave key (standard ECDSA-SHA256)
  7. pack via deterministic local packer (optional cleos abi_json_to_bin cross-check), hybrid-sign
     (K1 + ML-DSA) and push `reggenhw2`
  8. verify the generator row landed on-chain — chain truth, never the push response

Run `--probe-only` first on a new host: validates serial access, OTP lock state and
device identity WITHOUT consuming a qc51 frame or touching the chain.

Single-owner invariant: exactly one process may own the stick's serial port at a time.
Stop any running generator daemon before enrolling.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import struct
import sys
import time
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

P256_ORDER = int("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
MIN_STAKE_UNITS = 100_000 * 10_000  # 100,000.0000 SPAX


def log(msg: str) -> None:
    print(f"[enroll] {msg}", flush=True)


def http_post_json(url: str, payload: dict, timeout: float = 15.0) -> dict:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "sp8de-testnet-client/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"POST {url} -> HTTP {exc.code}: {detail}") from exc


def rpc_post(rpc_url: str, endpoint: str, payload: dict, timeout: float = 15.0) -> dict:
    return http_post_json(f"{rpc_url.rstrip('/')}/v1/chain/{endpoint}", payload, timeout)


def probe_stick(port: str) -> dict:
    """Open the stick, read identity + OTP state. Does NOT consume a qc51 frame."""
    from infra.devreg.two_tier_registry import SafeQCicadaSession

    sess = SafeQCicadaSession.open_serial(port)
    try:
        info = sess.get_info()
        raw_pub = sess.get_dev_auth_pubkey()
        locked = sess.is_otp_locked()
        return {
            "serial": info["serial"],
            "device_serial": info["device_serial"],
            "canonical_hw_id": info["canonical_hw_id"],
            "hw_major": info["hw_major"],
            "hw_minor": info["hw_minor"],
            "stick_raw_pubkey_64b": raw_pub,
            "otp_locked": locked,
            "_session_open": True,
        }
    finally:
        sess.close()


def read_qc51_frame(port: str) -> tuple[bytes, bytes]:
    """Fresh live 0x51 signed read — consumes one frame (single-use at DevReg and on-chain)."""
    from infra.devreg.two_tier_registry import SafeQCicadaSession

    sess = SafeQCicadaSession.open_serial(port)
    try:
        entropy, sig = sess.read_signed_32b()
        return entropy, sig
    finally:
        sess.close()


def _write_secret_file_0600(target: pathlib.Path, secret_bytes: bytes) -> None:
    """Atomically create a mode-0600 secret file inside a mode-0700 parent directory."""
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(target.parent, 0o700)
    tmp_path = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(str(tmp_path), open_flags, 0o600)
    try:
        try:
            view = memoryview(secret_bytes)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write while persisting secret key file")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
        os.chmod(target, 0o600)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _resolve_enclave_seal_passphrase(passphrase_file: str = "") -> str | None:
    if passphrase_file:
        pf = pathlib.Path(passphrase_file).expanduser()
        if not pf.is_file():
            raise FileNotFoundError(f"--enclave-passphrase-file not found: {pf}")
        val = pf.read_text(encoding="utf-8").strip()
        if len(val) < 12:
            raise ValueError("--enclave-passphrase-file must contain at least 12 characters")
        return val
    for env_key in ("SP8DE_ENCLAVE_PASSPHRASE", "SP8DE_ENCLAVE_KEY_SECRET"):
        env_val = (os.environ.get(env_key) or "").strip()
        if env_val:
            if len(env_val) < 12:
                raise ValueError(f"{env_key} must contain at least 12 characters")
            return env_val
    return None


def load_or_create_enclave_key(
    state_dir: pathlib.Path,
    *,
    seal_passphrase: str | None = None,
    seal_enclave: bool = False,
) -> tuple[bytes, bytes]:
    """Return `(priv32, raw64_pub)`.

    - CUST-09 Sealed Mode: when `seal_passphrase` / `seal_enclave` is provided (or
      `state_dir / 'enclave.sealed.json'` already exists), persists and loads the 32-byte
      enclave P-256 scalar exclusively inside a `SP8DE_SEALED_KEY_V2` AEAD envelope via
      `save_sealed_enclave_secret_bytes` / `load_sealed_enclave_secret_bytes` without
      writing unencrypted key files.
    - Unattended CLI Fallback: when no sealing passphrase/flag is configured, preserves
      mode-0700 `state_dir` + atomic mode-0600 `enclave.key` and `enclave.pem`.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    sealed_file = state_dir / "enclave.sealed.json"
    use_sealed = bool(seal_enclave or (seal_passphrase is not None) or sealed_file.exists())

    if use_sealed:
        from infra.hw_daemon.sp8de_hw_daemon import (
            load_sealed_enclave_secret_bytes,
            save_sealed_enclave_secret_bytes,
        )

        if sealed_file.exists():
            priv32 = load_sealed_enclave_secret_bytes(
                sealed_file,
                passphrase=seal_passphrase,
                expected_kind="p256_scalar_32b",
            )[:32]
            priv = ec.derive_private_key(int.from_bytes(priv32, "big"), ec.SECP256R1())
        else:
            priv = ec.generate_private_key(ec.SECP256R1())
            priv32 = priv.private_numbers().private_value.to_bytes(32, "big")
            save_sealed_enclave_secret_bytes(
                sealed_file,
                priv32,
                passphrase=seal_passphrase,
                secret_kind="p256_scalar_32b",
            )
        pub = priv.public_key()
        nums = pub.public_numbers()
        raw64 = nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")
        return priv.private_numbers().private_value.to_bytes(32, "big"), raw64

    key_file = state_dir / "enclave.key"
    pem_file = state_dir / "enclave.pem"
    if key_file.exists():
        os.chmod(key_file, 0o600)
        priv32 = key_file.read_bytes()[:32]
        priv = ec.derive_private_key(int.from_bytes(priv32, "big"), ec.SECP256R1())
    else:
        priv = ec.generate_private_key(ec.SECP256R1())
        priv32 = priv.private_numbers().private_value.to_bytes(32, "big")
        _write_secret_file_0600(key_file, priv32)
    if not pem_file.exists():
        _write_secret_file_0600(
            pem_file,
            priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ),
        )
    else:
        os.chmod(pem_file, 0o600)
    pub = priv.public_key()
    nums = pub.public_numbers()
    raw64 = nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")
    return priv.private_numbers().private_value.to_bytes(32, "big"), raw64


def sign_p256_low_s(priv32: bytes, message: bytes) -> tuple[bytes, bytes, bytes]:
    """ECDSA-SHA256 over message with low-S normalization. Returns (sig64, r_bytes, s_bytes)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    priv = ec.derive_private_key(int.from_bytes(priv32, "big"), ec.SECP256R1())
    der = priv.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    if s > P256_ORDER // 2:
        s = P256_ORDER - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big"), r.to_bytes(32, "big"), s.to_bytes(32, "big")


def sign_k1(key32: bytes, message: bytes) -> bytes:
    """secp256k1 ECDSA-SHA256 raw r||s 64B (low-S normalized — harmless for the off-chain proof)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    k1_order = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
    priv = ec.derive_private_key(int.from_bytes(key32, "big"), ec.SECP256K1())
    der = priv.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    if s > k1_order // 2:
        s = k1_order - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SP8DE QCicada self-service generator enrollment (reggenhw2)")
    ap.add_argument("--port", required=True, help="serial port of the QCicada stick (e.g. /dev/ttyUSB0, COM5)")
    ap.add_argument("--account", required=True, help="12-char EOSIO generator account (must exist, hybrid)")
    ap.add_argument("--k1-key-file", default="", help="WIF K1 private key file for the account (0600)")
    ap.add_argument("--pq-seed-file", default="", help="ML-DSA-65 32-byte seed file for the account (0600)")
    ap.add_argument("--devreg", default="https://devreg-testnet.sp8de.com", help="DevReg base URL")
    ap.add_argument("--rpc", default="https://rpc-testnet.sp8de.com", help="chain RPC base URL")
    ap.add_argument("--cleos", default="", help="optional cleos binary path for oracle pack/unpack cross-check")
    ap.add_argument("--pack-rpc", default="", help="optional RPC URL for --cleos convert (defaults to --rpc)")
    ap.add_argument("--state-dir", default="", help="generator state dir (default ./sp8de-gen-<account>)")
    ap.add_argument(
        "--enclave-passphrase-file",
        default="",
        help="optional file containing >=12-char passphrase for CUST-09 AEAD-sealed enclave.sealed.json persistence",
    )
    ap.add_argument(
        "--seal-enclave",
        action="store_true",
        help="persist enclave P-256 key inside CUST-09 SP8DE_SEALED_KEY_V2 AEAD envelope (enclave.sealed.json)",
    )
    ap.add_argument("--stake-units", type=int, default=MIN_STAKE_UNITS, help="stake in 0.0001 SPAX units (min 1000000000)")
    ap.add_argument("--probe-only", action="store_true", help="probe the stick and exit — no chain interaction")
    ap.add_argument("--yes", action="store_true", help="skip interactive confirmation")
    args = ap.parse_args(argv)

    if len(args.account) != 12:
        print("account must be exactly 12 chars (a-z1-5)")
        return 2
    state_dir = pathlib.Path(args.state_dir) if args.state_dir else pathlib.Path(f"sp8de-gen-{args.account}")

    # ---- 1. probe ----
    log(f"probing QCicada on {args.port} …")
    try:
        probe = probe_stick(args.port)
    except Exception as exc:
        print(f"PROBE FAILED: {exc}")
        return 1
    log(f"  serial={probe['serial']} hw={probe['canonical_hw_id']} otp_locked={probe['otp_locked']}")
    log(f"  stick_raw_pubkey={probe['stick_raw_pubkey_64b'].hex()[:32]}…")
    if not probe["otp_locked"]:
        print("REFUSED: stick is not OTP-locked — this enrollment path is for Batch-A provisioned devices only")
        return 1
    if args.probe_only:
        print(json.dumps({k: (v.hex() if isinstance(v, bytes) else v) for k, v in probe.items() if not k.startswith("_")}, indent=1))
        return 0

    stick_pub64 = probe["stick_raw_pubkey_64b"]
    serial_norm = probe["serial"]

    # ---- 2. enclave key ----
    try:
        seal_pw = _resolve_enclave_seal_passphrase(args.enclave_passphrase_file)
    except (FileNotFoundError, ValueError) as exc:
        print(f"enclave sealing passphrase rejected: {exc}")
        return 2
    enclave_priv32, enclave_pub64 = load_or_create_enclave_key(
        state_dir,
        seal_passphrase=seal_pw,
        seal_enclave=bool(args.seal_enclave),
    )
    del seal_pw
    key_artifact_label = "enclave.sealed.json" if (state_dir / "enclave.sealed.json").exists() else "enclave.key"
    log(f"enclave pubkey (state {state_dir}/{key_artifact_label}): {enclave_pub64.hex()[:32]}…")

    # ---- 3. escrow precheck ----
    row = rpc_post(args.rpc, "get_table_rows", {
        "json": True, "code": "qrandom.para", "scope": "qrandom.para",
        "table": "genescrow", "lower_bound": args.account, "upper_bound": args.account, "limit": 1,
    })
    rows = row.get("rows") or []
    available = int(rows[0].get("available_spx_units") or 0) if rows else 0
    log(f"genescrow available: {available} units ({available / 10000:.4f} SPAX), need {args.stake_units}")
    if available < args.stake_units:
        need = (args.stake_units - available) / 10000
        print(
            f"INSUFFICIENT ESCROW — transfer at least {need:.4f} more SPAX to qrandom.para with memo 'gen_stake'\n"
            f"  (eosio.token transfer: from {args.account}, memo exactly 'gen_stake'), then re-run enroll"
        )
        return 1

    # ---- 4. account-auth & hybrid PQ key material (validated BEFORE consuming a single-use 0x51 frame!) ----
    from infra.testnet.antelope_tx_signer import decode_wif_k1, eosio_k1_pubkey_from_priv, sign_and_push_action
    from infra.testnet.hybrid_pq_signing import load_or_create_pq_seed, make_pq_signer

    if not args.k1_key_file:
        print("--k1-key-file is required (WIF of the account's K1 key)")
        return 2
    if not args.pq_seed_file:
        print("--pq-seed-file is required for the hybrid push (account is threshold-2 K1+ML-DSA)")
        return 2
    k1_key32 = decode_wif_k1(pathlib.Path(args.k1_key_file).read_text(encoding="utf-8").strip())
    active_pubkey_text = eosio_k1_pubkey_from_priv(k1_key32)
    try:
        seed = load_or_create_pq_seed(args.pq_seed_file, create=False)
    except (ValueError, FileNotFoundError) as exc:
        print(f"pq seed file rejected: {exc}")
        return 2
    pq_pub, pq_signer = make_pq_signer(seed)
    del seed
    log(f"account K1 pubkey: {active_pubkey_text[:24]}… (ML-DSA-65 seed validated)")

    # ---- 5. challenge ----
    log("requesting DevReg challenge …")
    ch = http_post_json(f"{args.devreg.rstrip('/')}/challenge", {
        "serial_number": serial_norm, "eos_account": args.account,
    })
    challenge_id = ch["challenge_id"]
    serial_norm = str(ch.get("serial_number") or serial_norm)
    log(f"  challenge {challenge_id[:16]}… serial={serial_norm} ttl {ch.get('ttl_seconds')}s — reading live qc51 frame NOW")

    # ---- 6. fresh qc51 frame (single-use — consume exactly once) ----
    qc51_frame, qc51_sig64 = read_qc51_frame(args.port)
    from infra.devreg.two_tier_registry import canonicalize_p256_sig_low_s
    qc51_sig64 = canonicalize_p256_sig_low_s(qc51_sig64)
    log(f"  qc51 frame digest sha256={hashlib.sha256(qc51_frame).hexdigest()[:24]}…")

    # ---- 7. account-auth signature over the server-side message format ----
    # auth_msg = DOMAIN + f"{chain_id_hex}:{acct}:{serial}:{challenge_id}:{nonce_hex}:{stick_hex}:{enclave_hex}:{frame_hex}"
    chain_id = rpc_post(args.rpc, "get_info", {}).get("chain_id", "")
    nonce_hex = str(ch.get("challenge_hex") or "")
    domain = b"SP8DE_REGGENHW2_PREPARE_V1:"
    auth_msg = domain + (
        f"{chain_id}:{args.account}:{serial_norm}:{challenge_id}:{nonce_hex}:"
        f"{stick_pub64.hex()}:{enclave_pub64.hex()}:{qc51_frame.hex()}"
    ).encode("utf-8")
    auth_sig64 = sign_k1(k1_key32, auth_msg)

    # ---- 8. prepare ----
    log("POST /prepare-reggenhw2 …")
    prep = http_post_json(f"{args.devreg.rstrip('/')}/prepare-reggenhw2", {
        "eos_account": args.account,
        "serial_number": serial_norm,
        "challenge_id": challenge_id,
        "stick_raw_pubkey_64b": stick_pub64.hex(),
        "enclave_pubkey_64b": enclave_pub64.hex(),
        "qc51_frame_32b": qc51_frame.hex(),
        "qc51_sig_r1": qc51_sig64.hex(),
        "active_pubkey": active_pubkey_text,
        "account_auth_sig_64b": auth_sig64.hex(),
        "staked_spx_units": args.stake_units,
    })
    if prep.get("status") != "prepared_requires_enclave_bind_signature":
        print(f"prepare rejected/incomplete: {json.dumps(prep)[:400]}")
        return 1
    log("  CA voucher + cert + merkle proof received — enclave-bind digest ready")

    # ---- 9. enclave-bind signature over the preimage bytes (standard ECDSA-SHA256) ----
    bind_preimage = bytes.fromhex(prep["enclave_bind_preimage_hex"])
    esig64, _, _ = sign_p256_low_s(enclave_priv32, bind_preimage)

    # encode compact SIG_R1 with recid brute-force
    from infra.devreg.two_tier_registry import raw64_sig_to_compact_eos_r1

    enclave_bind_sig_r1 = raw64_sig_to_compact_eos_r1(
        esig64, enclave_pub64, bytes.fromhex(prep["enclave_bind_digest_32b"])
    )
    action = prep["reggenhw2_action"]
    action["data"]["enclave_bind_sig_r1"] = enclave_bind_sig_r1
    log(f"  enclave_bind_sig_r1 = {enclave_bind_sig_r1[:32]}…")

    # ---- 10. deterministic local ABI packing + optional cleos round-trip cross-check ----
    from infra.qrn_engine.ticket_action_packer import pack_reggenhw2
    local_bin = pack_reggenhw2(action["data"]).hex()
    if args.cleos:
        import subprocess
        pack_rpc = args.pack_rpc or args.rpc

        def _cleos(sub: str, data: str) -> str:
            r = subprocess.run(
                [args.cleos, "--no-auto-keosd", "-u", pack_rpc, "convert", sub, action["account"], action["name"], data],
                capture_output=True, text=True, timeout=30,
            )
            if r.returncode != 0:
                raise RuntimeError(f"cleos {sub} failed: {(r.stderr or r.stdout)[:400]}")
            return r.stdout.strip()

        binargs = _cleos("pack_action_data", json.dumps(action["data"]))
        back = json.loads(_cleos("unpack_action_data", binargs))
        norm = lambda v: [str(x).lower() for x in v] if isinstance(v, list) else str(v).lower()
        diff = [k for k in action["data"] if norm(back.get(k)) != norm(action["data"][k])]
        if diff:
            raise RuntimeError(f"pack round-trip mismatch on fields {diff} — aborting enrollment")
        if binargs.lower() != local_bin.lower():
            raise RuntimeError("pack_reggenhw2 disagreed with cleos convert pack_action_data — aborting enrollment")
        log(f"  cleos + local pack verified ({len(binargs) // 2} bytes, 0 differing fields)")
    else:
        binargs = local_bin
        log(f"  local pack_reggenhw2 ok ({len(binargs) // 2} bytes)")

    # ---- 11. hybrid push ----
    if not args.yes:
        print(
            f"\nREADY TO REGISTER on-chain:\n"
            f"  account={args.account} chip_id={action['data']['chip_id']} serial={serial_norm}\n"
            f"  stake={args.stake_units / 10000:.4f} SPAX (locked from escrow)\n"
            f"  this consumes the escrowed SPAX as LOCKED stake — type 'yes' to proceed: ",
            end="", flush=True,
        )
        if input().strip().lower() != "yes":
            print("aborted")
            return 1

    resp = sign_and_push_action(
        rpc_url=args.rpc,
        key32=k1_key32,
        contract=action["account"],
        action_name=action["name"],
        action_data=bytes.fromhex(binargs),
        actor=args.account,
        permission="active",
        expire_seconds=90,
        timeout=30.0,
        pq_signer=pq_signer,
    )
    txid = str((resp or {}).get("transaction_id") or "")
    if not txid:
        print(f"PUSH FAILED: {str(resp)[:400]}")
        return 1
    log(f"  pushed tx {txid[:16]}… — verifying on-chain (chain truth, not the response)")

    # ---- 12. chain-truth verification ----
    for _ in range(20):
        time.sleep(1.0)
        rows = rpc_post(args.rpc, "get_table_rows", {
            "json": True, "code": "qrandom.para", "scope": "qrandom.para",
            "table": "generators", "lower_bound": args.account, "upper_bound": args.account, "limit": 1,
        }).get("rows") or []
        if rows:
            r = rows[0]
            log("REGISTERED ON-CHAIN:")
            log(f"  owner={r.get('owner')} chip_id={r.get('chip_id')} serial={r.get('device_serial')}")
            log(f"  staked={r.get('staked_spx_units')} quarantined={r.get('quarantined')}")
            print(f"txid: {txid}")
            return 0
    print("TIMEOUT waiting for on-chain generator row — the tx may have dropped; check before retrying")
    return 3


if __name__ == "__main__":
    sys.exit(main())
