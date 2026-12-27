#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Hybrid K1 + ML-DSA-65 signing helpers for direct-RPC testnet clients."""

from __future__ import annotations

import os
import secrets
from typing import Callable, Optional, Tuple


def load_or_create_pq_seed(path: str, create: bool = False) -> bytes:
    if os.path.exists(path):
        with open(path, "rb") as f:
            seed = f.read()
        if len(seed) == 32:
            return seed
        # Public hybrid tooling (hybrid_push_standalone.py) stores seeds as hex text while fleet
        # tooling writes raw binary — accept hex transparently, but only with exact-length proof.
        # Never silently truncate or re-interpret: a wrong seed derives a wrong ML-DSA key with
        # no error anywhere, the worst possible failure shape for enrollment.
        try:
            text = "".join(seed.decode("ascii").split())
            decoded = bytes.fromhex(text)
        except (UnicodeDecodeError, ValueError):
            decoded = b""
        if len(text) == 64 and len(decoded) == 32:
            return decoded
        raise ValueError(
            f"PQ seed must be exactly 32 raw bytes or 64 hex chars, got {len(seed)} bytes (neither)"
        )
    if not create:
        raise FileNotFoundError(path)
    seed = secrets.token_bytes(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(path, flags, 0o600)
    try:
        written = 0
        while written < len(seed):
            written += os.write(fd, seed[written:])
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return seed


def make_pq_signer(seed32: bytes) -> Tuple[str, Callable[[bytes], str]]:
    seed = bytes(seed32)
    if len(seed) != 32:
        raise ValueError("PQ seed must be exactly 32 bytes")
    from security.quantelope_pqc_bridge import generate_mldsa65_keypair

    keypair = generate_mldsa65_keypair(seed)

    def sign_digest(digest32: bytes) -> str:
        _witness, sig_text = keypair.sign_transaction_digest(bytes(digest32))
        return sig_text

    return keypair.pub_mldsa65, sign_digest


def hybrid_authority(k1_pub_text: str, pq_pub_text: str, code_account: Optional[str] = None) -> bytes:
    from infra.boot.savanna.bootstrap_quantelope_cluster import pack_authority

    accounts = ((str(code_account), "eosio.code", 2),) if code_account else ()
    return pack_authority(2, ((str(k1_pub_text), 1), (str(pq_pub_text), 1)), accounts)


def decode_bls_tagged_bytes(tagged_str: str, prefix: str, expected_raw_len: int) -> bytes:
    """Decode Antelope Spring base64url `PUB_BLS_...` (96 B) or `SIG_BLS_...` (192 B) and verify 4-byte RIPEMD160(raw)[:4] checksum."""
    import base64
    from infra.testnet.antelope_tx_signer import ripemd160

    clean = str(tagged_str or "").strip()
    if not clean.startswith(prefix):
        raise ValueError(f"Expected {prefix} prefix")
    b64 = clean[len(prefix) :]
    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    decoded = base64.urlsafe_b64decode(padded)
    if len(decoded) != expected_raw_len + 4:
        raise ValueError(f"Expected {expected_raw_len + 4} decoded bytes for {prefix}, got {len(decoded)}")
    raw, chk = decoded[:expected_raw_len], decoded[expected_raw_len:]
    if ripemd160(raw)[:4] != chk:
        raise ValueError(f"Invalid {prefix} RIPEMD-160 checksum")
    return raw


def main(argv: Optional[list[str]] = None) -> int:
    """Zero-Key-Visibility (`HR-01`) offline ML-DSA-65 seed / finalizer-PoP & BLS payload CLI."""
    import argparse
    import json
    import pathlib
    import struct
    import sys

    repo_root = pathlib.Path(__file__).resolve().parents[2]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    ap = argparse.ArgumentParser(description="SP8DE offline ML-DSA-65 block/finalizer seed & BLS payload helper (HR-01: never prints secret keys)")
    ap.add_argument("--create-seed", help="Create a new mode-0600 32-byte raw ML-DSA-65 seed file (fails if path already exists)")
    ap.add_argument("--seed-file", help="Inspect an existing 32-byte raw (or 64-hex) ML-DSA-65 seed file without printing the seed")
    ap.add_argument("--finalizer-account", help="12-char Antelope producer account name to generate & self-verify 3,309-byte regpqfinkey PoP")
    ap.add_argument("--decode-bls-pub", help="Decode PUB_BLS_... and verify checksum -> 96-byte raw G1 affine LE hex")
    ap.add_argument("--decode-bls-pop", help="Decode SIG_BLS_... and verify checksum -> 192-byte raw G2 affine LE hex")
    args = ap.parse_args(argv)

    out: dict[str, object] = {}
    seed_path = args.create_seed or args.seed_file
    if seed_path:
        seed32 = load_or_create_pq_seed(seed_path, create=bool(args.create_seed))
        from security.quantelope_pqc_bridge import generate_mldsa65_keypair, load_quantelope_core, _as_u8_buf
        import ctypes

        kp = generate_mldsa65_keypair(seed32)
        del seed32
        out["seed_file"] = str(seed_path)
        out["pub_mldsa65"] = kp.pub_mldsa65
        out["pq_raw_pk_1952b"] = kp.pubkey_1952b.hex()
        if args.finalizer_account:
            from infra.testnet.antelope_tx_signer import pack_name

            acct = str(args.finalizer_account).strip()
            u64 = struct.unpack("<Q", pack_name(acct))[0]
            pop_3309b = kp.prove_finalizer_pop(u64)
            lib = load_quantelope_core()
            rc = lib.quantelope_mldsa65_verify_pop(
                ctypes.c_uint64(u64),
                _as_u8_buf(kp.pubkey_1952b),
                _as_u8_buf(pop_3309b),
            )
            if rc != 0:
                raise RuntimeError(f"Self-verification of ML-DSA-65 finalizer PoP failed (rc={rc})")
            out["producer"] = acct
            out["producer_u64"] = u64
            out["pq_pop_sig_3309b"] = pop_3309b.hex()

    if args.decode_bls_pub:
        out["finalizer_bls_96b"] = decode_bls_tagged_bytes(args.decode_bls_pub, "PUB_BLS_", 96).hex()
    if args.decode_bls_pop:
        out["bls_pop_192b"] = decode_bls_tagged_bytes(args.decode_bls_pop, "SIG_BLS_", 192).hex()

    if not out:
        ap.print_help()
        return 1
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
