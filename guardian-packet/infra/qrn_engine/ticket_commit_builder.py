# SPDX-License-Identifier: Apache-2.0
"""Threshold-ticket commit builder — single source of truth for SPEC-PATCH `QRNG-TICKET-EPH-V1`
commit construction, shared by the VM correctness gate (`test_guardian_ack_service.py`) and the
live-chain devnet driver (`infra/testnet/ops/devnet_ticket_gate.py`).

Produces the exact byte shapes the deployed `qrandom.para::committicket` validates on-chain:

  - `vss_commitments.size() == threshold_t` canonical Ristretto255 points, C0/C(t-1) non-identity
  - `commit_hash = sha256("SP8DE_TICKET_V2" || chip_id LE64 || seq_num LE64 || C0)`
  - `hw_sig_r1` over `sha256(SP8DE_TICKET_HW_V3 preimage(146B))` — byte-identical packing to
    `compute_ticket_hw_sig_digest_v3` in the contract (verified against ristretto255_dleq.hpp)
  - share i (1-based) encrypted to the guardian at validators-table u64-ordinal position i,
    `guardian_id = i`, `context_id = predicted ticket_id` (see module docstring in
    `guardian_ack_service.py` for the concurrent-committer collision caveat)
  - SPEC-PATCH payload layout: `ephemeral_ristretto_pk(32) || backup blob` — without this,
    guardians watching chain state cannot decrypt anything.
"""

from __future__ import annotations

import dataclasses
import hashlib
import struct
from typing import Dict, List, Optional, Sequence, Tuple

from crypto.paradice_zk.ristretto255 import hash_to_scalar, scalar_mul_base, scalar_to_bytes
from crypto.paradice_zk.shamir_vss import encrypt_guardian_share_68b, split_secret_feldman
from infra.qrn_engine.ticket_coordinator import pack_ticket_hw_sign_preimage


@dataclasses.dataclass
class TicketCommitMaterial:
    """Everything a commit is made of — the on-chain payload plus the off-chain secrets the
    generator must retain for the later reveal (a0) and recovery verification."""

    action_data: Dict[str, object]
    ticket_seed_a0_le: bytes
    commit_hash_32b: bytes
    frame_digest_32b: bytes
    hw_preimage_146b: bytes


def compute_commit_hash(chip_id: int, seq_num: int, c0_32b: bytes) -> bytes:
    return hashlib.sha256(
        b"SP8DE_TICKET_V2" + struct.pack("<QQ", int(chip_id), int(seq_num)) + bytes(c0_32b)
    ).digest()


from crypto.paradice_zk.shamir_vss import share_context_v2  # re-export: single definition lives in the protocol crypto module


def build_ticket_commit(
    *,
    validators_ordered: Sequence[str],
    guardian_ristretto_pubkeys: Dict[str, bytes],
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
    embed_eph: bool = True,
    corrupt_share_index: int = -1,
    context_scheme: str = "v2",
) -> TicketCommitMaterial:
    """Build a committicket payload. `hw_signer` (optional) is an object with
    `sign_payload(payload_bytes) -> signature_r1_str`; when omitted hw_sig is empty (VM only).
    """
    entropy = bytes(entropy)
    if frame_bytes is None:
        frame_bytes = hashlib.sha256(b"frame:" + entropy).digest()
    frame_digest = hashlib.sha256(bytes(frame_bytes)).digest()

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

    eph_r = hash_to_scalar(b"SP8DE_TICKET_EPH_R_V2", entropy, non_zero=True)
    eph_pk = scalar_mul_base(eph_r).to_bytes()

    # commit_hash input (chip_id, seq_num, c0) exists the moment the split completes —
    # computing it before encryption is what makes the V2 context possible at all
    c0 = split.vss_commitments[0]
    commit_hash = compute_commit_hash(chip_id, seq_num, c0)
    ctx = share_context_v2(commit_hash) if context_scheme == "v2" else int(ticket_id)

    enc_shares: List[bytes] = []
    for ordinal, acct in enumerate(validators_ordered, start=1):
        parsed = next(s for s in split.parsed_shares if s.committee_idx == ordinal)
        enc = encrypt_guardian_share_68b(
            guardian_id=ordinal,
            share_scalar_le=parsed.scalar_le,
            ephemeral_scalar=eph_r,
            ephemeral_pubkey_32b=eph_pk,
            guardian_ristretto_pk_32b=bytes(guardian_ristretto_pubkeys[acct]),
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

    payload = (eph_pk if embed_eph else b"") + b"TICKET_SELF_BACKUP:" + a0_le
    action_data: Dict[str, object] = {
        "generator": generator_account,
        "chip_id": int(chip_id),
        "seq_num": int(seq_num),
        "commit_hash": commit_hash.hex(),
        "vss_commitments": [c.hex() for c in split.vss_commitments],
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
