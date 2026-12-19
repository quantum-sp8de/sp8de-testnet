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
