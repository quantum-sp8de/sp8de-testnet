"""PQ share-layer cryptography for the qrandom.para V3 ticket format.

Replaces the two classical dependencies of the V2 format:
  - Feldman Ristretto255 commitments  -> per-share sha256 hash commitments + a
    hash seed-commitment (verification capability preserved: recovery checks the
    reconstructed seed against the seed commitment on-chain; framing resistance
    preserved because each guardian's share must hash to its committed value)
  - ECDH(Ristretto255) key establishment -> ML-KEM-768 (FIPS 203) encapsulation
    per guardian, transcript-bound into the AEAD key derivation

The symmetric layer (HKDF-SHA256 + ChaCha20-Poly1305) is unchanged — already PQ-safe.

Encrypted share wire format (1148 bytes):
    mlkem768_ct(1088) || nonce(12) || aead_ct(share_scalar32 || tag16)

Design reference: artifacts/security/pq-share-layer-design-20261215.md
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import pathlib
import struct
from typing import Tuple

MLKEM768_EK_BYTES = 1184
MLKEM768_DK_BYTES = 2400
MLKEM768_CT_BYTES = 1088
MLKEM768_SS_BYTES = 32

SHARE_SCALAR_BYTES = 32
AEAD_NONCE_BYTES = 12
AEAD_TAG_BYTES = 16
ENCRYPTED_SHARE_V3_BYTES = MLKEM768_CT_BYTES + AEAD_NONCE_BYTES + SHARE_SCALAR_BYTES + AEAD_TAG_BYTES  # 1148

SHARE_COMMIT_DOMAIN = b"SP8DE_SHARE_COMMIT_V3"
SEED_COMMIT_DOMAIN = b"SP8DE_SEED_COMMIT_V3"
KDF_CONTEXT = b"GUARDIAN_SHARE_V3"

_LIB_CACHE = None


def load_pqc_lib():
    """Load libquantelope_core (carries the sp8de_pqc ML-KEM API alongside the
    quantelope ML-DSA API — same consensus sources on every platform)."""
    global _LIB_CACHE
    if _LIB_CACHE is not None:
        return _LIB_CACHE
    import sys
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
    import security.quantelope_pqc_bridge as bridge
    _LIB_CACHE = bridge.load_quantelope_core()
    u8p = ctypes.POINTER(ctypes.c_uint8)
    _LIB_CACHE.sp8de_mlkem768_keygen.argtypes = [u8p, u8p, u8p, u8p]
    _LIB_CACHE.sp8de_mlkem768_keygen.restype = ctypes.c_int32
    _LIB_CACHE.sp8de_mlkem768_encaps.argtypes = [u8p, u8p, u8p, u8p]
    _LIB_CACHE.sp8de_mlkem768_encaps.restype = ctypes.c_int32
    _LIB_CACHE.sp8de_mlkem768_decaps.argtypes = [u8p, u8p, u8p]
    _LIB_CACHE.sp8de_mlkem768_decaps.restype = ctypes.c_int32
    _LIB_CACHE.sp8de_mlkem768_validate_ek.argtypes = [u8p, ctypes.c_size_t]
    _LIB_CACHE.sp8de_mlkem768_validate_ek.restype = ctypes.c_int32
    return _LIB_CACHE


def _buf(data: bytes):
    arr_t = ctypes.c_uint8 * len(data)
    return arr_t.from_buffer_copy(data)


def mlkem768_keypair_from_seed(seed64: bytes) -> Tuple[bytes, bytes]:
    """Deterministic FIPS 203 keygen: (d,z) seeds -> (ek, dk). Same seed, same keypair —
    custody pattern matches the ML-DSA seeds: 64-byte file, 0600, never printed."""
    seed = bytes(seed64)
    if len(seed) != 64:
        raise ValueError("ML-KEM seed must be exactly 64 bytes (d||z)")
    lib = load_pqc_lib()
    ek = (ctypes.c_uint8 * MLKEM768_EK_BYTES)()
    dk = (ctypes.c_uint8 * MLKEM768_DK_BYTES)()
    rc = lib.sp8de_mlkem768_keygen(_buf(seed[:32]), _buf(seed[32:]), ek, dk)
    if rc != 1:
        raise RuntimeError(f"mlkem768 keygen failed rc={rc}")
    return bytes(ek), bytes(dk)


def mlkem768_validate_ek(ek: bytes) -> bool:
    if len(ek) != MLKEM768_EK_BYTES:
        return False
    lib = load_pqc_lib()
    return lib.sp8de_mlkem768_validate_ek(_buf(bytes(ek)), MLKEM768_EK_BYTES) == 1


def share_commitment_v3(ordinal: int, share_scalar32: bytes) -> bytes:
    """sha256(SP8DE_SHARE_COMMIT_V3 || ordinal_u32le || share32) — the per-share binding
    replacing a Feldman curve commitment. Ordering matters: the ordinal is inside the
    hash so commitments are non-interchangeable across positions."""
    if len(share_scalar32) != SHARE_SCALAR_BYTES:
        raise ValueError("share scalar must be 32 bytes")
    return hashlib.sha256(SHARE_COMMIT_DOMAIN + struct.pack("<I", int(ordinal)) + bytes(share_scalar32)).digest()


def seed_commitment_v3(seed32: bytes) -> bytes:
    """sha256(SP8DE_SEED_COMMIT_V3 || seed32) — bound into the ticket commit_hash
    exactly where vss_commitments[0] was bound in V2."""
    if len(seed32) != 32:
        raise ValueError("seed must be 32 bytes")
    return hashlib.sha256(SEED_COMMIT_DOMAIN + bytes(seed32)).digest()


def encrypt_share_v3(
    *,
    share_scalar32: bytes,
    guardian_ek: bytes,
    guardian_ordinal: int,
    context_id: int,
) -> bytes:
    """ML-KEM-768 encapsulate to the guardian, then AEAD the share under a key
    transcript-bound to the KEM ciphertext (re-encryption confusion resistance).
    Randomness: fresh os.urandom — generators are attached to hardware QRNG sticks;
    determinism is unnecessary and would only serve replay analysis."""
    if len(share_scalar32) != SHARE_SCALAR_BYTES:
        raise ValueError("share scalar must be 32 bytes")
    if not mlkem768_validate_ek(guardian_ek):
        raise ValueError("guardian ML-KEM encryption key invalid")
    lib = load_pqc_lib()
    m = os.urandom(32)
    ct = (ctypes.c_uint8 * MLKEM768_CT_BYTES)()
    ss = (ctypes.c_uint8 * MLKEM768_SS_BYTES)()
    rc = lib.sp8de_mlkem768_encaps(_buf(bytes(guardian_ek)), _buf(m), ct, ss)
    del m
    if rc != 1:
        raise RuntimeError(f"mlkem768 encaps failed rc={rc}")
    ct_b = bytes(ct)
    ss_b = bytes(ss)

    import sys
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
    from crypto.paradice_zk.aead_v2 import aead_encrypt_v2, derive_aead_key_hkdf

    salt = struct.pack("<QQ", int(context_id), int(guardian_ordinal))
    key = derive_aead_key_hkdf(
        ss_b,
        salt=salt,
        sender_pub=hashlib.sha256(ct_b).digest(),  # transcript binding replaces sender pub
        recipient_pub=hashlib.sha256(bytes(guardian_ek)).digest(),
        context_info=KDF_CONTEXT,
    )
    del ss_b
    nonce = os.urandom(AEAD_NONCE_BYTES)
    aad = b"SP8DE_SHARE_V3|" + salt
    ct_tag = aead_encrypt_v2(key_32b=key, nonce_12b=nonce, plaintext=bytes(share_scalar32), aad=aad)
    del key
    return ct_b + nonce + ct_tag


def decrypt_share_v3(
    *,
    encrypted: bytes,
    guardian_dk: bytes,
    guardian_ek: bytes,
    guardian_ordinal: int,
    context_id: int,
    expected_commitment: bytes = b"",
) -> bytes:
    """Decapsulate + decrypt + optionally verify the share against its hash commitment.
    Honest-refusal: any mismatch raises — a guardian must never ack what it cannot verify."""
    raw = bytes(encrypted)
    if len(raw) != ENCRYPTED_SHARE_V3_BYTES:
        raise ValueError(f"V3 encrypted share must be {ENCRYPTED_SHARE_V3_BYTES} bytes, got {len(raw)}")
    ct_b = raw[:MLKEM768_CT_BYTES]
    nonce = raw[MLKEM768_CT_BYTES:MLKEM768_CT_BYTES + AEAD_NONCE_BYTES]
    ct_tag = raw[MLKEM768_CT_BYTES + AEAD_NONCE_BYTES:]

    lib = load_pqc_lib()
    ss = (ctypes.c_uint8 * MLKEM768_SS_BYTES)()
    rc = lib.sp8de_mlkem768_decaps(_buf(bytes(guardian_dk)), _buf(ct_b), ss)
    if rc != 1:
        raise RuntimeError(f"mlkem768 decaps failed rc={rc}")
    ss_b = bytes(ss)

    import sys
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
    from crypto.paradice_zk.aead_v2 import aead_decrypt_v2, derive_aead_key_hkdf

    salt = struct.pack("<QQ", int(context_id), int(guardian_ordinal))
    key = derive_aead_key_hkdf(
        ss_b,
        salt=salt,
        sender_pub=hashlib.sha256(ct_b).digest(),
        recipient_pub=hashlib.sha256(bytes(guardian_ek)).digest(),
        context_info=KDF_CONTEXT,
    )
    del ss_b
    aad = b"SP8DE_SHARE_V3|" + salt
    share = aead_decrypt_v2(key_32b=key, nonce_12b=nonce, ciphertext_and_tag=ct_tag, aad=aad)
    del key
    if len(share) != SHARE_SCALAR_BYTES:
        raise ValueError("decrypted share length wrong")
    if expected_commitment:
        if share_commitment_v3(guardian_ordinal, share) != bytes(expected_commitment):
            raise ValueError("share does not match its on-chain hash commitment — refusing")
    return share
