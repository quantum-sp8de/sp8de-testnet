# SPDX-License-Identifier: Apache-2.0
"""Threshold-ticket recovery assembly for `qrandom.para::recovticket` — the no-abort path.

When a generator fails to reveal a beacon-bound ticket past its reveal_deadline, the
committee's encrypted shares — already on-chain inside the ticket row — are the protocol's
recovery input: any `threshold_t` guardians' plaintext shares reconstruct `a0` and the
contract re-derives the ticket entropy with zero bias/abort, marking the ticket
SLASHED_NONREVEAL and quarantining the non-revealing generator.

Byte-exact contract expectations (ristretto255_dleq.hpp `reconstruct_shamir_vss_seed_32b`,
read 2026-12-14): each submitted share is one of three accepted layouts; this module emits
the clean 36-byte one — `uint32LE(x_g) || scalar32_le` — where `x_g` is the 1-based
guardian ordinal the share was encrypted for. The contract Feldman-verifies every share
against the on-chain commitments, checks x_g distinctness, reconstructs, and requires
`scalarmult_base(a0) == vss_commitments[0]`.

Honesty boundary: decrypting shares requires the guardians' sealed Ristretto255 keys. On
the devnet the orchestrator IS the committee operator and holds all five sealed keys —
that is a devnet custody fact, not the production shape. In production the shares would be
decrypted and contributed by the independent guardians themselves (or their operators),
never assembled in one place.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Sequence, Tuple

from crypto.paradice_zk.ristretto255 import scalar_mul_base, scalar_to_bytes
from crypto.paradice_zk.shamir_vss import decrypt_guardian_share_68b, reconstruct_secret_lagrange


def assemble_recovery_shares(
    *,
    ticket_row: dict,
    validators_ordered: Sequence[str],
    guardian_keys: Dict[str, object],
    threshold_t: int = 3,
) -> Tuple[List[bytes], bytes]:
    """Decrypt and assemble up to `threshold_t` contract-ready 36B recovery shares for a
    COMMITTED ticket. `guardian_keys` maps validator account -> object with
    `_ristretto_sk` and `ristretto_pk_32b` (the ack-service GuardianIdentity shape).

    Returns (share_blobs, reconstructed_a0_le) — the reconstruction is computed locally
    so callers can pre-verify `scalarmult_base(a0) == vss_commitments[0]` OFF-chain before
    burning a transaction on shares that cannot verify.
    """
    shares_raw = ticket_row.get("encrypted_shamir_shares") or []
    vss_hex = ticket_row.get("vss_commitments") or []
    vss_commits = [bytes.fromhex(c) if isinstance(c, str) else bytes(c) for c in vss_hex]
    tid = int(ticket_row.get("ticket_id", 0))

    eph_pk = bytes.fromhex((ticket_row.get("encrypted_ticket_payload") or "")[:64])

    blobs: List[bytes] = []
    lagrange_input: List[Tuple[int, bytes]] = []
    for ordinal, validator in enumerate(validators_ordered, start=1):
        if len(blobs) >= threshold_t:
            break
        if ordinal > len(shares_raw):
            break
        ident = guardian_keys.get(validator)
        if ident is None:
            continue
        enc = shares_raw[ordinal - 1]
        enc_bytes = bytes.fromhex(enc) if isinstance(enc, str) else bytes(enc)
        gid, share_le = decrypt_guardian_share_68b(
            encrypted_68b=enc_bytes,
            guardian_secret_scalar=ident._ristretto_sk,
            guardian_ristretto_pk_32b=ident.ristretto_pk_32b,
            ephemeral_pubkey_32b=eph_pk,
            context_id=tid,
            vss_commitments=vss_commits or None,
        )
        if gid != ordinal:
            raise ValueError(f"share guardian_id {gid} != ordinal {ordinal} — committer ordering error")
        blobs.append(struct.pack("<I", gid) + bytes(share_le))
        lagrange_input.append((gid, bytes(share_le)))

    if len(blobs) < threshold_t:
        raise ValueError(f"only {len(blobs)} decryptable shares, need {threshold_t}")

    a0 = reconstruct_secret_lagrange(lagrange_input, threshold_t=threshold_t, vss_commitments=vss_commits or None)
    return blobs, bytes(a0)


def preverify_reconstruction(a0_le: bytes, vss_commitments: Sequence[bytes]) -> bool:
    """The exact check the contract applies: scalarmult_base(a0) == vss_commitments[0].
    Running this off-chain first converts an on-chain rejection into a free local one."""
    if not vss_commitments:
        return False
    from crypto.paradice_zk.ristretto255 import scalar_from_bytes
    a0_int = scalar_from_bytes(bytes(a0_le))
    derived = scalar_mul_base(a0_int).to_bytes()
    return derived == bytes(vss_commitments[0])
