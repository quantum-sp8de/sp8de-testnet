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
