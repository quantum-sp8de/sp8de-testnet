# SPDX-License-Identifier: Apache-2.0
"""V3 post-quantum ticket commit builder — the generator side of the ML-KEM share layer.

Differences from the V2 builder (ticket_commit_builder.py):

  - commit_hash = sha256("SP8DE_TICKET_V3" || chip LE64 || seq LE64 || seed_commitment),
    seed_commitment = sha256("SP8DE_SEED_COMMIT_V3" || a0_32) — no curve objects anywhere
  - commitments vector: one sha256 share-commitment PER SHARE ordinal (count == share count)
  - shares encrypted with ML-KEM-768 to the guardians' on-chain-published encapsulation keys
    (valkeys table), 1148 bytes each — exact size enforced contract-side
  - encrypted_ticket_payload is ACTUALLY encrypted in V3: AEAD under a backup key derived
    from the generator's own ML-DSA seed. The V2 payload wrote the seed in CLEARTEXT after
    a TICKET_SELF_BACKUP marker — measured live on-chain 2026-12-15 (ticket 15917 backup
    bytes == revealed seed): every unrevealed seed was publicly readable, a total classical
    break of entropy unpredictability independent of the quantum migration.

Byte-exactness with the contract is consensus-critical: the digest preimages here must match
compute_ticket_commit_digest_v3 / compute_seed_commitment_v3 / compute_share_commitment_v3 in
qrandom_paradice.cpp exactly — cross-verified in the host-side tests.
"""

from __future__ import annotations

import dataclasses
import hashlib
import struct
from typing import Dict, List, Optional, Sequence

from crypto.paradice_zk.ristretto255 import hash_to_scalar, scalar_to_bytes
from crypto.paradice_zk.shamir_vss import share_context_v2, split_secret_feldman
from infra.qrn_engine.pq_share_crypto import (
    encrypt_share_v3,
    seed_commitment_v3,
    share_commitment_v3,
)
from infra.qrn_engine.ticket_commit_builder import TicketCommitMaterial
from infra.qrn_engine.ticket_coordinator import pack_ticket_hw_sign_preimage


def compute_commit_hash_v3(chip_id: int, seq_num: int, seed_commitment_32b: bytes) -> bytes:
    return hashlib.sha256(
        b"SP8DE_TICKET_V3" + struct.pack("<QQ", int(chip_id), int(seq_num)) + bytes(seed_commitment_32b)
    ).digest()


def derive_backup_key(mldsa_seed32: bytes) -> bytes:
    """Static backup key for the generator's own ticket-payload recovery blobs, derived from
    the ML-DSA account seed the generator already custodies — no new key management surface."""
    from crypto.paradice_zk.aead_v2 import derive_aead_key_hkdf
    return derive_aead_key_hkdf(
        bytes(mldsa_seed32),
        salt=b"SP8DE_TICKET_BACKUP_V3",
        context_info=b"backup",
    )


def encrypt_backup_payload(a0_le: bytes, backup_key_32b: bytes) -> bytes:
    """nonce(12) || aead_ct(a0_32 || tag16) = 60 bytes. Only the seed-owning generator can
    ever read it; the contract treats the payload as opaque either way."""
    import os
    from crypto.paradice_zk.aead_v2 import aead_encrypt_v2
    nonce = os.urandom(12)
    ct = aead_encrypt_v2(key_32b=bytes(backup_key_32b), nonce_12b=nonce, plaintext=bytes(a0_le), aad=b"SP8DE_BACKUP_V3")
    return nonce + ct


def decrypt_backup_payload(payload: bytes, backup_key_32b: bytes) -> bytes:
    from crypto.paradice_zk.aead_v2 import aead_decrypt_v2
    raw = bytes(payload)
    if len(raw) != 60:
        raise ValueError(f"V3 backup payload must be 60 bytes, got {len(raw)}")
    return aead_decrypt_v2(key_32b=bytes(backup_key_32b), nonce_12b=raw[:12], ciphertext_and_tag=raw[12:], aad=b"SP8DE_BACKUP_V3")


def build_ticket_commit_v3(
    *,
    validators_ordered: Sequence[str],
    guardian_mlkem_eks: Dict[str, bytes],
    ticket_id: int,
    chip_id: int,
    seq_num: int,
    entropy: bytes,
    threshold_t: int = 3,
    chain_id_32b: bytes = b"\x00" * 32,
    contract_account: str = "qrandom.para",
    generator_account: str = "",
    hw_signer=None,
    frame_bytes: Optional[bytes] = None,
    backup_key_32b: bytes = b"",
    corrupt_share_index: int = -1,
) -> TicketCommitMaterial:
    """Build a committicket3/committkt3 payload. `guardian_mlkem_eks` maps validator account ->
    1184-byte ML-KEM-768 encapsulation key (sourced from the on-chain valkeys table in production).
    `ticket_id` is accepted for interface parity but unused — the commit-hash-derived context
    makes prediction unnecessary by construction."""
    entropy = bytes(entropy)
    if frame_bytes is None:
        frame_bytes = hashlib.sha256(b"frame:" + entropy).digest()
    frame_digest = hashlib.sha256(bytes(frame_bytes)).digest()

    # The seed remains a scalar of the same field — interpolation math is format-independent.
    a0_int = hash_to_scalar(b"SP8DE_TICKET_SEED_A0_V2", entropy + struct.pack("<QQ", chip_id, seq_num), non_zero=True)
    a0_le = scalar_to_bytes(a0_int)

    n_comm = len(validators_ordered)
    ordinal_ids = list(range(1, n_comm + 1))
    split = split_secret_feldman(
        a0_le,
        threshold_t=threshold_t,
        n_comm=n_comm,
        committee_indices=ordinal_ids,
        deterministic_seed=hashlib.sha256(b"VSS:" + entropy).digest(),
    )
    # NOTE: split.vss_commitments (curve points) are computed by the shared split routine
    # but deliberately UNUSED in V3 — they must never reach the wire.

    seed_commit = seed_commitment_v3(a0_le)
    commit_hash = compute_commit_hash_v3(chip_id, seq_num, seed_commit)
    ctx = share_context_v2(commit_hash)

    share_commits: List[bytes] = []
    enc_shares: List[bytes] = []
    for ordinal, acct in enumerate(validators_ordered, start=1):
        parsed = next(s for s in split.parsed_shares if s.committee_idx == ordinal)
        share_commits.append(share_commitment_v3(ordinal, parsed.scalar_le))
        enc = encrypt_share_v3(
            share_scalar32=parsed.scalar_le,
            guardian_ek=bytes(guardian_mlkem_eks[acct]),
            guardian_ordinal=ordinal,
            context_id=ctx,
        )
        enc_shares.append(enc)

    if corrupt_share_index >= 0:
        bad = bytearray(enc_shares[corrupt_share_index])
        bad[-1] ^= 0x01
        enc_shares[corrupt_share_index] = bytes(bad)

    hw_preimage = pack_ticket_hw_sign_preimage(
        chip_id,
        seq_num,
        frame_digest,
        commit_hash,
        chain_id_32b=chain_id_32b,
        contract_account=contract_account,
        generator_account=generator_account,
    )
    hw_sig_r1 = hw_signer.sign_payload(hw_preimage) if hw_signer is not None else ""

    if backup_key_32b:
        payload = encrypt_backup_payload(a0_le, backup_key_32b)
    else:
        payload = b""
    action_data: Dict[str, object] = {
        "generator": generator_account,
        "chip_id": int(chip_id),
        "seq_num": int(seq_num),
        "commit_hash": commit_hash.hex(),
        "share_commitments": [c.hex() for c in share_commits],
        "encrypted_shamir_shares": [s.hex() for s in enc_shares],
        "encrypted_ticket_payload": payload.hex(),
        "frame_digest": frame_digest.hex(),
    }
    if hw_sig_r1:
        action_data["hw_sig_r1"] = hw_sig_r1

    return TicketCommitMaterial(
        action_data=action_data,
        ticket_seed_a0_le=a0_le,
        commit_hash_32b=commit_hash,
        frame_digest_32b=frame_digest,
        hw_preimage_146b=hw_preimage,
    )


# ============================================================================
# V4 (R-30 v2.1) GF(2^8) Shamir + 96B 0x51 Provenance Ticket Helpers
# ============================================================================

ENCRYPTED_SHARE_V4_BYTES = 1088 + 12 + 96 + 16  # 1212 bytes
SEED_A0_V1_DOMAIN = b"SP8DE_SEED_A0_V1:"
SEED_COMMIT_V4_DOMAIN = b"SP8DE_SEED_COMMIT_V4"
V4_SEED32_DOMAIN = b"SP8DE_V4_SEED32"
TICKET_V4_DOMAIN = b"SP8DE_TICKET_V4"
SHARE_COMMIT_V4_DOMAIN = b"SP8DE_SHARE_COMMIT_V4"
KDF_CONTEXT_V4 = b"GUARDIAN_SHARE_V4"


def gf256_mul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) with AES/GCM irreducible polynomial 0x11B."""
    a &= 0xFF
    b &= 0xFF
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return res


def gf256_inv(a: int) -> int:
    """Multiplicative inverse in GF(2^8) (poly 0x11B); raises ZeroDivisionError on 0."""
    a &= 0xFF
    if a == 0:
        raise ZeroDivisionError("0 has no inverse in GF(2^8)")
    # a^254 via repeated squaring in GF(2^8)
    res = 1
    cur = a
    exp = 254
    while exp > 0:
        if exp & 1:
            res = gf256_mul(res, cur)
        cur = gf256_mul(cur, cur)
        exp >>= 1
    return res


def gf256_split_secret_96b(
    secret_96b: bytes,
    *,
    threshold_t: int = 3,
    n_comm: int = 5,
    deterministic_seed: Optional[bytes] = None,
) -> List[Tuple[int, bytes]]:
    """Split a 96-byte `seed_qc51_96b` across ordinals 1..n_comm using Shamir over GF(2^8) (0x11B)."""
    import os
    raw = bytes(secret_96b)
    if len(raw) != 96:
        raise ValueError(f"V4 secret must be exact 96 bytes, got {len(raw)}")
    if not (2 <= threshold_t <= n_comm <= 255):
        raise ValueError("threshold_t and n_comm must satisfy 2 <= t <= n <= 255")

    shares = [bytearray(96) for _ in range(n_comm)]
    for j in range(96):
        coeffs = [raw[j]]
        for k in range(1, threshold_t):
            if deterministic_seed is not None:
                c_dig = hashlib.sha256(
                    b"SP8DE_GF256_COEFF_V4" + bytes(deterministic_seed) + struct.pack("<HB", j, k)
                ).digest()
                coeffs.append(c_dig[0])
            else:
                coeffs.append(os.urandom(1)[0])
        for idx in range(n_comm):
            x = idx + 1
            # Horner evaluation
            val = 0
            for c in reversed(coeffs):
                val = gf256_mul(val, x) ^ c
            shares[idx][j] = val
    return [(idx + 1, bytes(shares[idx])) for idx in range(n_comm)]


def gf256_lagrange_at_zero_96b(points: Sequence[Tuple[int, bytes]], *, threshold_t: int = 3) -> bytes:
    """Reconstruct 96-byte `seed_qc51_96b` at x=0 over GF(2^8) (0x11B)."""
    if len(points) < threshold_t:
        raise ValueError(f"need at least {threshold_t} shares, got {len(points)}")
    used = list(points[:threshold_t])
    xs = [int(x) for x, _ in used]
    if len(set(xs)) != len(xs) or any(not (1 <= x <= 255) for x in xs):
        raise ValueError("duplicate or out-of-range x-coordinate in GF(2^8) reconstruction")
    for _, y in used:
        if len(y) != 96:
            raise ValueError(f"V4 share must be exact 96 bytes, got {len(y)}")

    lambdas: List[int] = []
    for i, xi in enumerate(xs):
        num = 1
        den = 1
        for m, xm in enumerate(xs):
            if i == m:
                continue
            num = gf256_mul(num, xm)
            den = gf256_mul(den, xi ^ xm)
        lambdas.append(gf256_mul(num, gf256_inv(den)))

    out = bytearray(96)
    for j in range(96):
        acc = 0
        for i, (_, yi) in enumerate(used):
            acc ^= gf256_mul(yi[j], lambdas[i])
        out[j] = acc
    return bytes(out)


def share_commitment_v4(ordinal: int, share_96b: bytes) -> bytes:
    raw = bytes(share_96b)
    if len(raw) != 96:
        raise ValueError(f"V4 share must be 96 bytes, got {len(raw)}")
    return hashlib.sha256(SHARE_COMMIT_V4_DOMAIN + struct.pack("<I", int(ordinal)) + raw).digest()


def compute_seed_commitment_v4(seed_qc51_96b: bytes) -> bytes:
    """Bit-for-bit Python mirror of `compute_seed_commitment_v4` (`SP8DE_SEED_COMMIT_V4 || seed_qc51_96b`)."""
    raw = bytes(seed_qc51_96b)
    if len(raw) != 96:
        raise ValueError(f"seed_qc51_96b must be exact 96 bytes, got {len(raw)}")
    return hashlib.sha256(SEED_COMMIT_V4_DOMAIN + raw).digest()


def derive_v4_seed_32b(seed_qc51_96b: bytes) -> bytes:
    """Bit-for-bit Python mirror of `derive_v4_seed_32b` (`SP8DE_V4_SEED32 || seed_qc51_96b`)."""
    raw = bytes(seed_qc51_96b)
    if len(raw) != 96:
        raise ValueError(f"seed_qc51_96b must be exact 96 bytes, got {len(raw)}")
    return hashlib.sha256(V4_SEED32_DOMAIN + raw).digest()


def compute_commit_hash_v4(chip_id: int, ticket_seq: int, seed_commit_or_qc51_96b: bytes) -> bytes:
    """Bit-for-bit Python mirror of `compute_ticket_commit_digest_v4` (`SP8DE_TICKET_V4 || chip_id_le64 || seq_le64 || seed_commit_32b`)."""
    raw = bytes(seed_commit_or_qc51_96b)
    if len(raw) == 96:
        seed_commit = compute_seed_commitment_v4(raw)
    elif len(raw) == 32:
        seed_commit = raw
    else:
        raise ValueError("seed_commit_or_qc51_96b must be 32B seed_commit or 96B seed_qc51_96b")
    return hashlib.sha256(
        TICKET_V4_DOMAIN + struct.pack("<QQ", int(chip_id), int(ticket_seq)) + seed_commit
    ).digest()


def compute_seed_a0_v4(
    *,
    chain_id_32b: bytes,
    ticket_id: int,
    chip_id: int,
    ticket_seq: int,
    seed_qc51_96b: bytes,
) -> bytes:
    cid = bytes(chain_id_32b)
    sq = bytes(seed_qc51_96b)
    if len(cid) != 32 or len(sq) != 96:
        raise ValueError("chain_id_32b must be 32B and seed_qc51_96b must be 96B")
    return hashlib.sha256(
        SEED_A0_V1_DOMAIN + cid + struct.pack("<QQQ", int(ticket_id), int(chip_id), int(ticket_seq)) + sq
    ).digest()


def encrypt_share_v4(
    *,
    share_96b: bytes,
    guardian_ek: bytes,
    guardian_ordinal: int,
    context_id: int,
) -> bytes:
    """ML-KEM-768 + ChaCha20-Poly1305 encryption of a 96-byte V4 share (`1,212 B` wire shape)."""
    import ctypes
    import os
    from crypto.paradice_zk.aead_v2 import aead_encrypt_v2, derive_aead_key_hkdf
    from infra.qrn_engine.pq_share_crypto import (
        AEAD_NONCE_BYTES,
        MLKEM768_CT_BYTES,
        MLKEM768_SS_BYTES,
        _buf,
        load_pqc_lib,
        mlkem768_validate_ek,
    )

    raw = bytes(share_96b)
    if len(raw) != 96:
        raise ValueError(f"V4 share must be 96 bytes, got {len(raw)}")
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
    salt = struct.pack("<QQ", int(context_id), int(guardian_ordinal))
    key = derive_aead_key_hkdf(
        ss_b,
        salt=salt,
        sender_pub=hashlib.sha256(ct_b).digest(),
        recipient_pub=hashlib.sha256(bytes(guardian_ek)).digest(),
        context_info=KDF_CONTEXT_V4,
    )
    del ss_b
    nonce = os.urandom(AEAD_NONCE_BYTES)
    aad = b"SP8DE_SHARE_V4|" + salt
    ct_tag = aead_encrypt_v2(key_32b=key, nonce_12b=nonce, plaintext=raw, aad=aad)
    del key
    return ct_b + nonce + ct_tag


def decrypt_share_v4(
    *,
    encrypted: bytes,
    guardian_dk: bytes,
    guardian_ek: bytes,
    guardian_ordinal: int,
    context_id: int,
    expected_commitment: bytes = b"",
) -> bytes:
    """Decapsulate, AEAD-decrypt, and verify a 1,212-byte V4 guardian share (`96 B` plaintext)."""
    import ctypes
    from crypto.paradice_zk.aead_v2 import aead_decrypt_v2, derive_aead_key_hkdf
    from infra.qrn_engine.pq_share_crypto import (
        AEAD_NONCE_BYTES,
        KDF_CONTEXT,
        MLKEM768_CT_BYTES,
        MLKEM768_SS_BYTES,
        _buf,
        load_pqc_lib,
    )

    raw = bytes(encrypted)
    if len(raw) != ENCRYPTED_SHARE_V4_BYTES:
        raise ValueError(f"V4 encrypted share must be {ENCRYPTED_SHARE_V4_BYTES} bytes, got {len(raw)}")
    ct_b = raw[:MLKEM768_CT_BYTES]
    nonce = raw[MLKEM768_CT_BYTES:MLKEM768_CT_BYTES + AEAD_NONCE_BYTES]
    ct_tag = raw[MLKEM768_CT_BYTES + AEAD_NONCE_BYTES:]

    lib = load_pqc_lib()
    ss = (ctypes.c_uint8 * MLKEM768_SS_BYTES)()
    rc = lib.sp8de_mlkem768_decaps(_buf(bytes(guardian_dk)), _buf(ct_b), ss)
    if rc != 1:
        raise RuntimeError(f"mlkem768 decaps failed rc={rc}")
    ss_b = bytes(ss)
    salt = struct.pack("<QQ", int(context_id), int(guardian_ordinal))
    ct_dig = hashlib.sha256(ct_b).digest()
    ek_dig = hashlib.sha256(bytes(guardian_ek)).digest()

    share = b""
    last_exc: Optional[Exception] = None
    for kdf_ctx, aad_prefix in ((KDF_CONTEXT_V4, b"SP8DE_SHARE_V4|"), (KDF_CONTEXT, b"SP8DE_SHARE_V3|")):
        key = derive_aead_key_hkdf(
            ss_b,
            salt=salt,
            sender_pub=ct_dig,
            recipient_pub=ek_dig,
            context_info=kdf_ctx,
        )
        try:
            share = aead_decrypt_v2(key_32b=key, nonce_12b=nonce, ciphertext_and_tag=ct_tag, aad=aad_prefix + salt)
            del key
            break
        except Exception as exc:
            del key
            last_exc = exc
    del ss_b
    if not share:
        raise last_exc if last_exc is not None else ValueError("V4 share AEAD decryption failed")
    if len(share) != 96:
        raise ValueError(f"decrypted V4 share length {len(share)} != 96")
    if expected_commitment:
        if share_commitment_v4(guardian_ordinal, share) != bytes(expected_commitment):
            raise ValueError("V4 share does not match its on-chain hash commitment — refusing")
    return share


def build_ticket_commit_v4(
    *,
    validators_ordered: Sequence[str],
    guardian_mlkem_eks: Dict[str, bytes],
    chip_id: int,
    ticket_seq: int,
    seed_frame_32b: bytes,
    seed_sig_64b: bytes,
    attest_frame_32b: bytes,
    attest_stick_sig_r1: str,
    threshold_t: int = 3,
    chain_id_32b: bytes = b"\x00" * 32,
    contract_account: str = "qrandom.para",
    generator_account: str = "",
    hw_signer=None,
    backup_key_32b: bytes = b"",
    corrupt_share_index: int = -1,
    corrupt_seed_payload: bool = False,
) -> TicketCommitMaterial:
    """Build a `qrandom.para::committkt4` (`R-30 v2.1`) commit payload."""
    from infra.devreg.two_tier_registry import canonicalize_p256_sig_low_s
    from infra.qrn_engine.ticket_action_packer import decode_sig_string

    seed_f = bytes(seed_frame_32b)
    attest_f = bytes(attest_frame_32b)
    if len(seed_f) != 32 or len(attest_f) != 32:
        raise ValueError("seed_frame_32b and attest_frame_32b must be 32 bytes")
    low_s_seed_sig = canonicalize_p256_sig_low_s(bytes(seed_sig_64b))
    seed_qc51_96b = seed_f + low_s_seed_sig
    seed_commit = compute_seed_commitment_v4(seed_qc51_96b)
    seed_frame_digest = hashlib.sha256(seed_f).digest()
    _idx, attest_sig65 = decode_sig_string(attest_stick_sig_r1)
    attest_frame_digest = hashlib.sha256(attest_f).digest()
    if seed_frame_digest == attest_frame_digest:
        raise ValueError("committkt4 requires distinct seed and attestation 0x51 frames")

    payload_to_split = (
        bytes([seed_qc51_96b[0] ^ 0xFF]) + seed_qc51_96b[1:]
        if corrupt_seed_payload
        else seed_qc51_96b
    )

    commit_hash = compute_commit_hash_v4(chip_id, ticket_seq, seed_commit)
    ctx = share_context_v2(commit_hash)
    split_shares = gf256_split_secret_96b(
        payload_to_split,
        threshold_t=threshold_t,
        n_comm=len(validators_ordered),
        deterministic_seed=hashlib.sha256(b"VSS4:" + seed_commit).digest(),
    )

    share_commits: List[bytes] = []
    enc_shares: List[bytes] = []
    for ordinal, acct in enumerate(validators_ordered, start=1):
        _, s_96b = split_shares[ordinal - 1]
        share_commits.append(share_commitment_v4(ordinal, s_96b))
        enc_shares.append(
            encrypt_share_v4(
                share_96b=s_96b,
                guardian_ek=bytes(guardian_mlkem_eks[acct]),
                guardian_ordinal=ordinal,
                context_id=ctx,
            )
        )

    if corrupt_share_index >= 0:
        bad = bytearray(enc_shares[corrupt_share_index])
        bad[-1] ^= 0x01
        enc_shares[corrupt_share_index] = bytes(bad)

    hw_preimage = pack_ticket_hw_sign_preimage(
        chip_id,
        ticket_seq,
        attest_frame_digest,
        commit_hash,
        chain_id_32b=chain_id_32b,
        contract_account=contract_account,
        generator_account=generator_account,
    )
    hw_sig_r1 = hw_signer.sign_payload(hw_preimage) if hw_signer is not None else ""

    if backup_key_32b:
        import os
        from crypto.paradice_zk.aead_v2 import aead_encrypt_v2
        nonce = os.urandom(12)
        backup_payload = nonce + aead_encrypt_v2(
            key_32b=bytes(backup_key_32b),
            nonce_12b=nonce,
            plaintext=seed_qc51_96b,
            aad=b"SP8DE_BACKUP_V4",
        )
    else:
        backup_payload = b""

    action_data: Dict[str, object] = {
        "generator": generator_account,
        "chip_id": int(chip_id),
        "seq_num": int(ticket_seq),
        "commit_hash": commit_hash.hex(),
        "share_commitments": [c.hex() for c in share_commits],
        "encrypted_shamir_shares": [s.hex() for s in enc_shares],
        "encrypted_ticket_payload": backup_payload.hex(),
        "qc51_frame_32b": attest_f.hex(),
        "qc51_stick_sig_r1": attest_stick_sig_r1,
        "hw_sig_r1": hw_sig_r1,
    }
    return TicketCommitMaterial(
        action_data=action_data,
        ticket_seed_a0_le=seed_qc51_96b,
        commit_hash_32b=commit_hash,
        frame_digest_32b=attest_frame_digest,
        hw_preimage_146b=hw_preimage,
    )
