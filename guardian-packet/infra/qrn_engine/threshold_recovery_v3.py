# SPDX-License-Identifier: Apache-2.0
"""Threshold-ticket recovery assembly for V3 (post-quantum) tickets — `recovticket` path.

Mirrors `threshold_recovery.py` (the V2/Ristretto assembly) with the V3 substitutions the
contract enforces: ML-KEM-768 decapsulation replaces the Ristretto ECDH, and per-share
hash commitments replace the homomorphic Feldman check. The wire format the contract
consumes is unchanged — `uint32LE(guardian_ordinal) || scalar32_le` — and the Lagrange
interpolation is the identical scalar-field arithmetic (curve-independent by design).

Preverification is exact: after reconstruction, `seed_commitment_v3(a0)` must reproduce
the ticket's commit digest via `compute_ticket_commit_digest_v3(chip_id, seq_num, seed_commit)`
— running it off-chain converts an on-chain rejection into a free local one.

Same custody honesty boundary as the V2 assembly: this module assumes the caller holds
guardian ML-KEM private keys, which is a devnet/orchestrator fact. Production recovery is
guardian-contributed shares, never single-point assembly.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Dict, List, Optional, Sequence, Tuple

from crypto.paradice_zk.shamir_vss import reconstruct_secret_lagrange, share_context_v2
from infra.qrn_engine.pq_share_crypto import (
    decrypt_share_v3,
    seed_commitment_v3,
    share_commitment_v3,
)
from infra.qrn_engine.ticket_commit_builder_v3 import (
    ENCRYPTED_SHARE_V4_BYTES,
    compute_commit_hash_v3,
    compute_commit_hash_v4,
    compute_seed_commitment_v4,
    decrypt_share_v4,
    gf256_lagrange_at_zero_96b,
    share_commitment_v4,
)


def get_ticket_format_ver(ticket_row: dict, ticket_meta: Optional[dict] = None) -> int:
    """Strict V3 vs V4 (`R-30 v2.1`) ticket_format_ver resolver.

    Defaults strictly to `3` when absent so legacy `committkt3` (`V3`) tickets used by
    `epacegen1111`/`2222` are NEVER checked for `96 B` `seed_qc51_96b` or `FAULT_UNVERIFIED`.
    """
    if isinstance(ticket_meta, dict) and ticket_meta.get("ticket_format_ver") is not None:
        return int(ticket_meta["ticket_format_ver"])
    if ticket_row.get("ticket_format_ver") is not None:
        return int(ticket_row["ticket_format_ver"])
    shares_raw = ticket_row.get("encrypted_shamir_shares") or []
    if shares_raw:
        first = shares_raw[0]
        first_b = bytes.fromhex(first) if isinstance(first, str) else bytes(first)
        if len(first_b) == ENCRYPTED_SHARE_V4_BYTES:
            return 4
    return 3


def assemble_recovery_shares_v3(
    *,
    ticket_row: dict,
    validators_ordered: Sequence[str],
    guardian_mlkem_keys: Dict[str, Tuple[bytes, bytes]],
    threshold_t: int = 3,
) -> Tuple[List[bytes], bytes]:
    """Decrypt and assemble up to `threshold_t` contract-ready 36B recovery shares for a
    COMMITTED V3 ticket. `guardian_mlkem_keys` maps validator account -> (ek, dk).

    Returns (share_blobs, reconstructed_a0_le). Raises on any verification failure —
    a share that does not match its on-chain hash commitment is never submitted."""
    shares_raw = ticket_row.get("encrypted_shamir_shares") or []
    vss_hex = ticket_row.get("vss_commitments") or ticket_row.get("share_commitments") or []
    commitments = [bytes.fromhex(c) if isinstance(c, str) else bytes(c) for c in vss_hex]
    # QRNG-TICKET-CTX-V2: the encryption context is derived from the commit_hash, never the
    # ticket id — the builder binds deterministically pre-push and the guardians decrypt
    # against the same derivation. Using the ticket id here cannot decrypt anything.
    commit_hash_b = bytes.fromhex(ticket_row.get("commit_hash") or "")
    ctx = share_context_v2(commit_hash_b)

    blobs: List[bytes] = []
    lagrange_input: List[Tuple[int, bytes]] = []
    for ordinal, validator in enumerate(validators_ordered, start=1):
        if len(blobs) >= threshold_t:
            break
        if ordinal > len(shares_raw):
            break
        keys = guardian_mlkem_keys.get(validator)
        if keys is None:
            continue
        ek, dk = keys
        enc = shares_raw[ordinal - 1]
        enc_bytes = bytes.fromhex(enc) if isinstance(enc, str) else bytes(enc)
        share_le = decrypt_share_v3(
            encrypted=enc_bytes,
            guardian_dk=dk,
            guardian_ek=ek,
            guardian_ordinal=ordinal,
            context_id=ctx,
            expected_commitment=commitments[ordinal - 1] if ordinal - 1 < len(commitments) else b"",
        )
        if share_commitment_v3(ordinal, share_le) != commitments[ordinal - 1]:
            raise ValueError(f"share {ordinal} hash-commitment mismatch after decrypt")
        blobs.append(struct.pack("<I", ordinal) + bytes(share_le))
        lagrange_input.append((ordinal, bytes(share_le)))

    if len(blobs) < threshold_t:
        raise ValueError(f"only {len(blobs)} decryptable shares, need {threshold_t}")

    a0 = reconstruct_secret_lagrange(lagrange_input, threshold_t=threshold_t, vss_commitments=None)
    return blobs, bytes(a0)


def preverify_reconstruction_v3(a0_le: bytes, ticket_row: dict) -> bool:
    """The exact final check the contract applies to a recovered V3 seed:
    sha256-commit the seed, recompute the ticket commit digest from the on-chain
    chip_id/seq_num, compare against the stored commit_hash. Local-first honesty."""
    seed_commit = seed_commitment_v3(bytes(a0_le))
    digest = compute_commit_hash_v3(
        int(ticket_row.get("chip_id", 0)),
        int(ticket_row.get("seq_num", 0)),
        seed_commit,
    )
    chain_commit = ticket_row.get("commit_hash") or ""
    if isinstance(chain_commit, str):
        chain_commit_b = bytes.fromhex(chain_commit)
    else:
        chain_commit_b = bytes(chain_commit)
    return digest == chain_commit_b


def assemble_recovery_shares_v4(
    *,
    ticket_row: dict,
    validators_ordered: Sequence[str],
    guardian_mlkem_keys: Dict[str, Tuple[bytes, bytes]],
    threshold_t: int = 3,
) -> Tuple[List[bytes], bytes]:
    """Decrypt and assemble `threshold_t` 100B V4 recovery shares (`ordinal_u32le || share_96b`)
    and reconstruct `seed_qc51_96b` (`32B frame || 64B R1 sig`) via GF(2^8) Lagrange.

    Raises only if share decryption or `share_commitments` fails (custody/guardian fault).
    When `share_commitments` match, returns `(blobs, seed_qc51_96b)` even if `seed_qc51_96b`
    is fraudulent so `RecoveryWatchService` pushes `recovticket` to trigger `FAULT_UNVERIFIED`."""
    shares_raw = ticket_row.get("encrypted_shamir_shares") or []
    vss_hex = ticket_row.get("vss_commitments") or ticket_row.get("share_commitments") or []
    commitments = [bytes.fromhex(c) if isinstance(c, str) else bytes(c) for c in vss_hex]
    commit_hash_b = bytes.fromhex(ticket_row.get("commit_hash") or "")
    ctx = share_context_v2(commit_hash_b)

    blobs: List[bytes] = []
    gf_points: List[Tuple[int, bytes]] = []
    for ordinal, validator in enumerate(validators_ordered, start=1):
        if len(blobs) >= threshold_t:
            break
        if ordinal > len(shares_raw):
            break
        keys = guardian_mlkem_keys.get(validator)
        if keys is None:
            continue
        ek, dk = keys
        enc = shares_raw[ordinal - 1]
        enc_bytes = bytes.fromhex(enc) if isinstance(enc, str) else bytes(enc)
        share_96b = decrypt_share_v4(
            encrypted=enc_bytes,
            guardian_dk=dk,
            guardian_ek=ek,
            guardian_ordinal=ordinal,
            context_id=ctx,
            expected_commitment=commitments[ordinal - 1] if ordinal - 1 < len(commitments) else b"",
        )
        if ordinal - 1 >= len(commitments) or share_commitment_v4(ordinal, share_96b) != commitments[ordinal - 1]:
            raise ValueError(f"V4 share {ordinal} hash-commitment mismatch after decrypt")
        blobs.append(struct.pack("<I", ordinal) + share_96b)
        gf_points.append((ordinal, share_96b))

    if len(blobs) < threshold_t:
        raise ValueError(f"only {len(blobs)} decryptable V4 shares, need {threshold_t}")

    seed_qc51_96b = gf256_lagrange_at_zero_96b(gf_points, threshold_t=threshold_t)
    return blobs, seed_qc51_96b


def preverify_reconstruction_v4(
    seed_qc51_96b: bytes,
    ticket_row: dict,
    *,
    ticket_meta: Optional[dict] = None,
    stick_pubkey_r1: str = "",
) -> Tuple[bool, str]:
    """Verify V4 (`committkt4`) `96 B` `seed_qc51_96b` provenance (`RECOVERED_VERIFIED` vs `FAULT_UNVERIFIED`)."""
    raw = bytes(seed_qc51_96b)
    if len(raw) != 96:
        return False, "FAULT_UNVERIFIED"

    seed_commit = compute_seed_commitment_v4(raw)
    ticket_seq = int((ticket_meta or {}).get("ticket_seq") or ticket_row.get("ticket_seq") or ticket_row.get("seq_num") or 0)
    chain_commit = ticket_row.get("commit_hash") or ""
    chain_commit_b = bytes.fromhex(chain_commit) if isinstance(chain_commit, str) else bytes(chain_commit)
    if chain_commit_b and compute_commit_hash_v4(int(ticket_row.get("chip_id", 0)), ticket_seq, seed_commit) != chain_commit_b:
        return False, "FAULT_UNVERIFIED"

    frame_32b = raw[:32]
    if len(set(frame_32b)) < 8:
        return False, "FAULT_UNVERIFIED"
    sig_64b = raw[32:96]
    from infra.devreg.hsm_signer import P256_ORDER, verify_raw_p256_ecdsa
    r_val = int.from_bytes(sig_64b[:32], "big")
    s_val = int.from_bytes(sig_64b[32:], "big")
    if not (1 <= r_val < P256_ORDER and 1 <= s_val <= P256_ORDER // 2):
        return False, "FAULT_UNVERIFIED"

    if stick_pubkey_r1:
        from infra.devreg.two_tier_registry import pub_r1_to_raw64
        stick_pub_64b = pub_r1_to_raw64(stick_pubkey_r1)
        if not verify_raw_p256_ecdsa(stick_pub_64b, frame_32b, sig_64b, require_low_s=True):
            return False, "FAULT_UNVERIFIED"

    return True, "RECOVERED_VERIFIED"


verify_v4_seed_provenance = preverify_reconstruction_v4
