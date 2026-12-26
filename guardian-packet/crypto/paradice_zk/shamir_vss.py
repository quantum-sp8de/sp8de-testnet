"""Feldman `(t, n_comm)` Verifiable Secret Sharing over Ristretto255 `Z_L` (`crypto/paradice_zk/shamir_vss.py`).

Implements `01_BACKEND_BLOCKCHAIN_ARCHITECTURE.md` Sections 3.4, 5.7, and 5.8:
  - `(t, n_comm)` Feldman VSS polynomial commitment & evaluation over `Z_L` (`L_ristretto`)
  - Canonical `68B` `tv_key_shares` wire format (`uint32_le committee_idx || 32B scalar_le || 32B nonce`)
  - Encrypted `68B` guardian ECDH+AEAD share format (`LE64(guardian_id) || 12B nonce || 32B ct || 16B tag`)
  - Strict `< L_ristretto` canonical scalar validation (rejects `>= L` malleability)
  - Share verification against `C_m = a_m * G_ristretto` commitments (`submtvcom` / `ackticket`)
  - Lagrange threshold interpolation over `Z_L` (`t >= ceil(2 * n_comm / 3)` for V4 `+900s` Arena TV `revealtvhand`)
"""

from __future__ import annotations

import dataclasses
import hashlib
import math
import os
import secrets
import struct
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

from crypto.paradice_zk.aead_v2 import (
    AEADTamperError,
    aead_decrypt_v2,
    aead_encrypt_v2,
    derive_aead_key_hkdf,
)
from crypto.paradice_zk.ristretto255 import (
    L_RISTRETTO,
    RistrettoError,
    RistrettoPoint,
    decode_point,
    is_canonical_scalar,
    scalar_from_bytes,
    scalar_mul,
    scalar_mul_base,
    scalar_to_bytes,
)

FELDMAN_SHARE_BYTES_LEN: int = 68


class ShamirVSSError(ValueError):
    """Raised when Feldman VSS parameters, shares, or commitments fail verification."""


@dataclasses.dataclass(frozen=True)
class FeldmanShare68B:
    """Canonical `68B` `tv_key_shares` share (`uint32_le committee_idx || 32B scalar_le || 32B nonce`)."""

    committee_idx: int
    scalar_int: int
    scalar_le: bytes
    nonce_32b: bytes

    def to_bytes(self) -> bytes:
        return pack_tv_key_share_68b(self.committee_idx, self.scalar_le, self.nonce_32b)

    @classmethod
    def from_bytes(cls, raw_68b: bytes) -> "FeldmanShare68B":
        return unpack_tv_key_share_68b(raw_68b)


@dataclasses.dataclass(frozen=True)
class FeldmanSplitBundle:
    """Output of `(t, n_comm)` Feldman VSS secret split over `Z_L`."""

    threshold_t: int
    n_comm: int
    secret_a0_le: bytes
    vss_commitments: Tuple[bytes, ...]
    shares_68b: Tuple[bytes, ...]
    parsed_shares: Tuple[FeldmanShare68B, ...]


def validate_bft_threshold(threshold_t: int, n_comm: int) -> int:
    """Validate V4 Arena TV BFT threshold `t >= ceil(2 * n_comm / 3)` and `2 <= t <= n_comm`."""
    if n_comm < 2:
        raise ShamirVSSError(f"Committee size n_comm must be >= 2, got {n_comm}")
    min_bft_t = math.ceil((2 * int(n_comm)) / 3)
    if not (2 <= threshold_t <= n_comm):
        raise ShamirVSSError(f"Invalid threshold t={threshold_t} for n_comm={n_comm}")
    if threshold_t < min_bft_t:
        raise ShamirVSSError(
            f"Threshold t={threshold_t} violates BFT requirement t >= ceil(2*n_comm/3) ({min_bft_t}) for n_comm={n_comm}"
        )
    return min_bft_t


def pack_tv_key_share_68b(
    committee_idx: int,
    scalar_le: Union[bytes, int],
    nonce_32b: Optional[bytes] = None,
) -> bytes:
    """Pack canonical `68B` share: `uint32_le committee_idx || 32B scalar_le || 32B nonce`."""
    if not (1 <= int(committee_idx) <= 0xFFFFFFFF):
        raise ShamirVSSError(f"committee_idx must be in [1, 2^32 - 1], got {committee_idx}")
    if isinstance(scalar_le, int):
        s_bytes = scalar_to_bytes(scalar_le)
    else:
        s_bytes = bytes(scalar_le)
        if not is_canonical_scalar(s_bytes):
            raise ShamirVSSError("Non-canonical scalar in 68B Feldman share (>= L_ristretto or bad length)")
    nonce = os.urandom(32) if nonce_32b is None else bytes(nonce_32b)
    if len(nonce) != 32:
        raise ShamirVSSError(f"Expected 32-byte share nonce, got {len(nonce)}")
    return struct.pack("<I", int(committee_idx)) + s_bytes + nonce


def unpack_tv_key_share_68b(raw_68b: bytes) -> FeldmanShare68B:
    """Unpack and canonically validate a `68B` `tv_key_shares` share."""
    if not isinstance(raw_68b, (bytes, bytearray, memoryview)) or len(raw_68b) != FELDMAN_SHARE_BYTES_LEN:
        raise ShamirVSSError(
            f"Expected {FELDMAN_SHARE_BYTES_LEN}-byte tv_key_share, got {len(raw_68b) if isinstance(raw_68b, (bytes, bytearray, memoryview)) else type(raw_68b)}"
        )
    b = bytes(raw_68b)
    (committee_idx,) = struct.unpack_from("<I", b, 0)
    if committee_idx == 0:
        raise ShamirVSSError("committee_idx == 0 is forbidden (evaluates secret a_0 directly)")
    scalar_le = b[4:36]
    nonce_32b = b[36:68]
    try:
        scalar_int = scalar_from_bytes(scalar_le, allow_zero=True)
    except RistrettoError as exc:
        raise ShamirVSSError(f"Non-canonical Feldman share scalar: {exc}") from exc
    return FeldmanShare68B(
        committee_idx=committee_idx,
        scalar_int=scalar_int,
        scalar_le=scalar_le,
        nonce_32b=nonce_32b,
    )


def _eval_poly_mod_l(coeffs: Sequence[int], x: int) -> int:
    """Horner evaluation `sum_{m=0}^{t-1} coeffs[m] * x^m mod L_ristretto`."""
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % L_RISTRETTO
    return acc


def split_secret_feldman(
    secret_a0: Union[int, bytes],
    *,
    threshold_t: int,
    n_comm: int,
    committee_indices: Optional[Sequence[int]] = None,
    enforce_bft_two_thirds: bool = False,
    deterministic_seed: Optional[bytes] = None,
) -> FeldmanSplitBundle:
    """Split canonical scalar `secret_a0` (`1 <= a_0 < L`) into `(t, n_comm)` Feldman VSS shares."""
    if not (2 <= int(threshold_t) <= int(n_comm)):
        raise ShamirVSSError(f"Require 2 <= threshold_t <= n_comm, got ({threshold_t}, {n_comm})")
    if enforce_bft_two_thirds:
        validate_bft_threshold(threshold_t, n_comm)

    if isinstance(secret_a0, (bytes, bytearray, memoryview)):
        try:
            a0_int = scalar_from_bytes(bytes(secret_a0), allow_zero=False)
        except RistrettoError as exc:
            raise ShamirVSSError(f"Invalid secret_a0: {exc}") from exc
    else:
        if not isinstance(secret_a0, int) or isinstance(secret_a0, bool) or not (1 <= secret_a0 < L_RISTRETTO):
            raise ShamirVSSError("secret_a0 must be an integer in [1, L_ristretto - 1]")
        a0_int = secret_a0

    if committee_indices is None:
        indices = list(range(1, int(n_comm) + 1))
    else:
        indices = [int(i) for i in committee_indices]
        if len(indices) != int(n_comm):
            raise ShamirVSSError("len(committee_indices) must equal n_comm")
    if len(set(indices)) != len(indices) or any(not (1 <= idx <= 0xFFFFFFFF) for idx in indices):
        raise ShamirVSSError("committee_indices must be distinct integers in [1, 2^32 - 1]")

    coeffs: List[int] = [a0_int]
    for m in range(1, int(threshold_t)):
        if deterministic_seed is not None:
            digest = hashlib.sha512(
                b"SP8DE_FELDMAN_COEFF_V2" + bytes(deterministic_seed) + struct.pack("<I", m)
            ).digest()
            c_m = (int.from_bytes(digest, "little") % (L_RISTRETTO - 1)) + 1
        else:
            c_m = secrets.randbelow(L_RISTRETTO - 1) + 1
        coeffs.append(c_m)

    commitments: List[bytes] = [scalar_mul_base(c_m).to_bytes() for c_m in coeffs]

    shares_68b: List[bytes] = []
    parsed_shares: List[FeldmanShare68B] = []
    for pos, idx in enumerate(indices):
        y_val = _eval_poly_mod_l(coeffs, idx)
        if deterministic_seed is not None:
            nonce = hashlib.sha256(
                b"SP8DE_FELDMAN_NONCE_V2" + bytes(deterministic_seed) + struct.pack("<II", pos, idx)
            ).digest()
        else:
            nonce = os.urandom(32)
        raw_68 = pack_tv_key_share_68b(idx, y_val, nonce)
        shares_68b.append(raw_68)
        parsed_shares.append(unpack_tv_key_share_68b(raw_68))

    return FeldmanSplitBundle(
        threshold_t=int(threshold_t),
        n_comm=int(n_comm),
        secret_a0_le=scalar_to_bytes(a0_int),
        vss_commitments=tuple(commitments),
        shares_68b=tuple(shares_68b),
        parsed_shares=tuple(parsed_shares),
    )


def verify_feldman_share(
    committee_idx: int,
    scalar_y: Union[int, bytes],
    vss_commitments: Sequence[bytes],
) -> bool:
    """Verify `y * G == sum_{m=0}^{t-1} (committee_idx^m mod L) * C_m` with strict `< L` checks."""
    if not vss_commitments or len(vss_commitments) < 2:
        return False
    if not isinstance(committee_idx, int) or isinstance(committee_idx, bool):
        return False
    if not (1 <= committee_idx < L_RISTRETTO):
        return False

    try:
        if isinstance(scalar_y, (bytes, bytearray, memoryview)):
            y_int = scalar_from_bytes(bytes(scalar_y), allow_zero=True)
        elif isinstance(scalar_y, int) and not isinstance(scalar_y, bool):
            if not (0 <= scalar_y < L_RISTRETTO):
                return False
            y_int = scalar_y
        else:
            return False

        commit_pts: List[RistrettoPoint] = [
            decode_point(c_bytes, reject_identity=(m == 0))
            for m, c_bytes in enumerate(vss_commitments)
        ]
    except RistrettoError:
        return False

    lhs = scalar_mul_base(y_int)
    rhs = RistrettoPoint.identity()
    x_pow = 1
    for c_pt in commit_pts:
        rhs = rhs + scalar_mul(x_pow, c_pt)
        x_pow = (x_pow * committee_idx) % L_RISTRETTO

    return lhs == rhs


def verify_tv_key_share_68b(raw_68b: bytes, vss_commitments: Sequence[bytes]) -> bool:
    """Unpack `68B` `tv_key_share` and verify against Feldman `vss_commitments`."""
    try:
        parsed = unpack_tv_key_share_68b(raw_68b)
    except ShamirVSSError:
        return False
    return verify_feldman_share(parsed.committee_idx, parsed.scalar_le, vss_commitments)


def reconstruct_secret_lagrange(
    shares: Sequence[Union[bytes, FeldmanShare68B, Tuple[int, Union[int, bytes]]]],
    *,
    threshold_t: int,
    n_comm: Optional[int] = None,
    vss_commitments: Optional[Sequence[bytes]] = None,
    enforce_bft_two_thirds: bool = False,
) -> bytes:
    """Lagrange threshold interpolation at `x = 0` over `Z_L`, returning canonical `32B` `secret_a0_le`."""
    if threshold_t < 2:
        raise ShamirVSSError(f"threshold_t must be >= 2, got {threshold_t}")
    if enforce_bft_two_thirds:
        if n_comm is None:
            raise ShamirVSSError("n_comm is required when enforce_bft_two_thirds=True")
        validate_bft_threshold(threshold_t, n_comm)
    if vss_commitments is not None and len(vss_commitments) != int(threshold_t):
        raise ShamirVSSError("len(vss_commitments) does not match threshold_t")

    normalized: List[Tuple[int, int]] = []
    seen_indices: set[int] = set()
    for item in shares:
        if isinstance(item, (bytes, bytearray, memoryview)):
            parsed = unpack_tv_key_share_68b(bytes(item))
            idx, y_int = parsed.committee_idx, parsed.scalar_int
        elif isinstance(item, FeldmanShare68B):
            if not is_canonical_scalar(item.scalar_le) or item.scalar_int != int.from_bytes(item.scalar_le, "little"):
                raise ShamirVSSError("Inconsistent or non-canonical FeldmanShare68B")
            idx, y_int = item.committee_idx, item.scalar_int
        elif isinstance(item, tuple) and len(item) == 2:
            raw_idx, raw_y = item
            idx = int(raw_idx)
            if isinstance(raw_y, (bytes, bytearray, memoryview)):
                try:
                    y_int = scalar_from_bytes(bytes(raw_y), allow_zero=True)
                except RistrettoError as exc:
                    raise ShamirVSSError(f"Non-canonical share scalar: {exc}") from exc
            elif isinstance(raw_y, int) and not isinstance(raw_y, bool):
                if not (0 <= raw_y < L_RISTRETTO):
                    raise ShamirVSSError("Share scalar >= L_ristretto or negative")
                y_int = raw_y
            else:
                raise ShamirVSSError("Unsupported share scalar type")
        else:
            raise ShamirVSSError("Unsupported share representation")

        if not (1 <= idx < L_RISTRETTO):
            raise ShamirVSSError(f"Invalid committee_idx: {idx}")
        if idx in seen_indices:
            raise ShamirVSSError(f"Duplicate committee_idx in reconstruction: {idx}")
        if vss_commitments is not None and not verify_feldman_share(idx, y_int, vss_commitments):
            raise ShamirVSSError(f"Share for committee_idx={idx} failed Feldman VSS verification")

        seen_indices.add(idx)
        normalized.append((idx, y_int))

    if len(normalized) < int(threshold_t):
        raise ShamirVSSError(
            f"Insufficient shares for Lagrange reconstruction: got {len(normalized)}, need >= {threshold_t}"
        )

    subset = normalized[: int(threshold_t)]
    a0 = 0
    for i, (x_i, y_i) in enumerate(subset):
        num = 1
        den = 1
        for j, (x_j, _) in enumerate(subset):
            if i == j:
                continue
            num = (num * (-x_j)) % L_RISTRETTO
            den = (den * (x_i - x_j)) % L_RISTRETTO
        lagrange_coeff = (num * pow(den, L_RISTRETTO - 2, L_RISTRETTO)) % L_RISTRETTO
        a0 = (a0 + y_i * lagrange_coeff) % L_RISTRETTO

    a0_bytes = scalar_to_bytes(a0)
    if vss_commitments is not None:
        expected_c0 = decode_point(vss_commitments[0], reject_identity=True)
        if scalar_mul_base(a0) != expected_c0:
            raise ShamirVSSError("Reconstructed secret a_0 does not match vss_commitments[0]")

    return a0_bytes


def reconstruct_arena_tv_secret(
    shares: Sequence[Union[bytes, FeldmanShare68B, Tuple[int, Union[int, bytes]]]],
    *,
    threshold_t: int,
    n_comm: int,
    vss_commitments: Sequence[bytes],
) -> bytes:
    """Reconstruct V4 `+900s` Arena TV secret enforcing `t >= ceil(2 * n_comm / 3)` (`revealtvhand`)."""
    return reconstruct_secret_lagrange(
        shares,
        threshold_t=threshold_t,
        n_comm=n_comm,
        vss_commitments=vss_commitments,
        enforce_bft_two_thirds=True,
    )


def derive_arena_tv_key(hand_id: int, seat_index: int, secret_a0_le: bytes) -> bytes:
    """Derive per-seat Arena TV symmetric key `K_tv_{hand_id, seat_j}` from reconstructed `a_0`."""
    if not is_canonical_scalar(secret_a0_le):
        raise ShamirVSSError("Non-canonical secret_a0_le")
    return hashlib.sha256(
        b"SP8DE_TV_KEY_V2" + struct.pack("<QB", int(hand_id), int(seat_index)) + bytes(secret_a0_le)
    ).digest()


# ---------------------------------------------------------------------------
def share_context_v2(commit_hash_32b: bytes) -> int:
    """QRNG-TICKET-CTX-V2: share-encryption context derived from the commit_hash.

    V1 bound the predicted ticket_id — knowable only AFTER execution, making misprediction
    structurally unfixable client-side (measured 13-18% unverifiable-share commits on the
    public testnet 2026-12-15). commit_hash is deterministic pre-push, immutable, and binds
    shares to the entropy commitment itself. Spec: artifacts/security/qrng-ticket-ctx-v2-spec-proposal.md
    """
    return int.from_bytes(bytes(commit_hash_32b)[:8], "little")


# Encrypted `68B` Guardian ECDH + AEAD Share Helpers (`submtvcom` / `committicket`)
# `[LE64(guardian_id) || nonce_12B || ChaCha20Poly1305(32B scalar) + 16B tag] == 68B`
# ---------------------------------------------------------------------------

def encrypt_guardian_share_68b(
    *,
    guardian_id: int,
    share_scalar_le: bytes,
    ephemeral_scalar: int,
    ephemeral_pubkey_32b: bytes,
    guardian_ristretto_pk_32b: bytes,
    context_id: int,
    nonce_12b: Optional[bytes] = None,
) -> bytes:
    """Encrypt a 32B Shamir scalar to `guardian_ristretto_pk_32b` as a 68B AEAD share record."""
    if not (1 <= int(guardian_id) <= 0xFFFFFFFFFFFFFFFF):
        raise ShamirVSSError(f"Invalid guardian_id: {guardian_id}")
    if not is_canonical_scalar(share_scalar_le):
        raise ShamirVSSError("Non-canonical share_scalar_le")
    guardian_pk = decode_point(guardian_ristretto_pk_32b, reject_identity=True)
    shared_pt = scalar_mul(ephemeral_scalar, guardian_pk)
    if shared_pt.is_identity():
        raise ShamirVSSError("Degenerate guardian ECDH shared point")

    salt = struct.pack("<QQ", int(context_id), int(guardian_id))
    key_32b = derive_aead_key_hkdf(
        shared_pt.to_bytes(),
        salt=salt,
        sender_pub=ephemeral_pubkey_32b,
        recipient_pub=guardian_ristretto_pk_32b,
        context_info=b"GUARDIAN_SHARE_68B",
    )
    nonce = (
        hashlib.sha256(b"SP8DE_GSHARE_NONCE" + salt + ephemeral_pubkey_32b).digest()[:12]
        if nonce_12b is None
        else bytes(nonce_12b)
    )
    if len(nonce) != 12:
        raise ShamirVSSError("Guardian share nonce must be 12 bytes")
    aad = b"SP8DE_PARADICE_AEAD_V2|GSHARE|" + salt
    ct_and_tag_48 = aead_encrypt_v2(
        key_32b=key_32b,
        nonce_12b=nonce,
        plaintext=bytes(share_scalar_le),
        aad=aad,
    )
    out = struct.pack("<Q", int(guardian_id)) + nonce + ct_and_tag_48
    assert len(out) == FELDMAN_SHARE_BYTES_LEN
    return out


def decrypt_guardian_share_68b(
    *,
    encrypted_68b: bytes,
    guardian_secret_scalar: int,
    guardian_ristretto_pk_32b: bytes,
    ephemeral_pubkey_32b: bytes,
    context_id: int,
    vss_commitments: Optional[Sequence[bytes]] = None,
) -> Tuple[int, bytes]:
    """Decrypt and optionally Feldman-verify a 68B encrypted guardian Shamir share."""
    raw = bytes(encrypted_68b)
    if len(raw) != FELDMAN_SHARE_BYTES_LEN:
        raise ShamirVSSError(f"Expected 68-byte encrypted guardian share, got {len(raw)}")
    (guardian_id,) = struct.unpack_from("<Q", raw, 0)
    nonce_12b = raw[8:20]
    ct_and_tag_48 = raw[20:68]

    ephem_pt = decode_point(ephemeral_pubkey_32b, reject_identity=True)
    shared_pt = scalar_mul(guardian_secret_scalar, ephem_pt)
    if shared_pt.is_identity():
        raise ShamirVSSError("Degenerate guardian ECDH shared point")

    salt = struct.pack("<QQ", int(context_id), int(guardian_id))
    key_32b = derive_aead_key_hkdf(
        shared_pt.to_bytes(),
        salt=salt,
        sender_pub=ephemeral_pubkey_32b,
        recipient_pub=guardian_ristretto_pk_32b,
        context_info=b"GUARDIAN_SHARE_68B",
    )
    aad = b"SP8DE_PARADICE_AEAD_V2|GSHARE|" + salt
    try:
        share_le = aead_decrypt_v2(
            key_32b=key_32b,
            nonce_12b=nonce_12b,
            ciphertext_and_tag=ct_and_tag_48,
            aad=aad,
        )
    except AEADTamperError as exc:
        raise ShamirVSSError(f"Guardian share AEAD authentication failed: {exc}") from exc

    if not is_canonical_scalar(share_le):
        raise ShamirVSSError("Decrypted guardian share scalar is non-canonical (>= L_ristretto)")
    if vss_commitments is not None and not verify_feldman_share(guardian_id, share_le, vss_commitments):
        raise ShamirVSSError(f"Decrypted guardian share {guardian_id} failed Feldman VSS check")
    return guardian_id, share_le
