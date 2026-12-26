"""SP8DE Spin #4 Quantum Ratchet Ring SDK (`infra/cyber_sdk/pqc_ratchet_ring.py`).

Implements `SP8DE_QRATCHET_V1` -- a continuous, QRNG-seeded `2..5` rolling multi-family
post-quantum key-pair ring synchronized with the Antelope `spade.cert` WASM32 contract:

  - Configurable ring size `n in [2, 5]`, threshold `k in [2, n]`, requiring >= 2 distinct
    mathematical families (`P-256` silicon/ECDSA, `ML-DSA-65`/`ML-DSA-87` lattice, pure-`SHA-256` `WOTS+`).
  - Epoch-scoped WOTS+ leaf subtrees (`max_epoch_uses + 1` one-time leaves per `FAMILY_WOTS_HASH`
    slot: leaves `0 .. max_epoch_uses - 1` for `verifyring`, leaf `max_epoch_uses` reserved for
    `rotatering`) with `account.value` mixed into WOTS+ `pub_seed` (`PQC-02`, `PQC-09`).
  - Domain-separated `SP8DE_QRING_VERIFY_V1` & `SP8DE_QRING_ROTATE_V1` digests bound to
    `(chain_id, contract_self, account, epoch, ...)` (`PQC-03`).
  - Real NIST P-256 (`secp256r1`) key derivation, on-curve validation, RFC 6979 low-S ECDSA,
    and optional external hardware QCicada/enclave public-key & signer injection (`PQC-07`).
  - Two-phase `prepare_rotation` / `commit_rotation` / `abort_rotation` safety so failed on-chain
    transactions never prematurely zeroize active epoch keys (`PQC-08`).
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import os
import struct
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from infra.cyber_sdk.native_pqc import (
    FAMILY_MLDSA,
    FAMILY_P256,
    FAMILY_WOTS_HASH,
    NativePqcLib,
    get_native_pqc_load_error,
    load_native_pqc,
)

WOTS_LEN = 67
WOTS_MAX_STEP = 15
# Must mirror `spade_cert::MAX_WOTS_LEAF_INDEX` / `MAX_EPOCH_USES_CAP` (`PQC-02`).
MAX_WOTS_LEAF_INDEX = 0x3FFFFFFF
MAX_EPOCH_USES_CAP = 256
MLDSA_CERT_CTX = b"spade.cert:v1"
DEFAULT_CERT_CONTRACT = "spade.cert"

FAMILY_LABELS: Dict[int, str] = {
    FAMILY_P256: "P-256 (QCicada/Enclave)",
    FAMILY_MLDSA: "ML-DSA (FIPS 204 Lattice)",
    FAMILY_WOTS_HASH: "WOTS+ (Pure SHA-256 Hash)",
}

# ---------------------------------------------------------------------------
# Pure-Python NIST P-256 (`secp256r1`) Arithmetic + RFC 6979 Low-S ECDSA
# ---------------------------------------------------------------------------
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_HALF_N = _P256_N >> 1
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_SQRT_EXP = (_P256_P + 1) >> 2


def _p256_is_on_curve(x: int, y: int) -> bool:
    if not (0 < x < _P256_P and 0 < y < _P256_P):
        return False
    return (y * y - (pow(x, 3, _P256_P) + _P256_A * x + _P256_B)) % _P256_P == 0


def _p256_point_add(
    p1: Optional[Tuple[int, int]],
    p2: Optional[Tuple[int, int]],
) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0:
            return None
        lam = ((3 * x1 * x1 + _P256_A) * pow(2 * y1, _P256_P - 2, _P256_P)) % _P256_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _P256_P, _P256_P - 2, _P256_P)) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    y3 = (lam * (x1 - x3) - y1) % _P256_P
    return (x3, y3)


def _p256_scalar_mul(k: int, pt: Tuple[int, int] = (_P256_GX, _P256_GY)) -> Optional[Tuple[int, int]]:
    k_mod = k % _P256_N
    if k_mod == 0:
        return None
    acc: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = pt
    while k_mod > 0:
        if k_mod & 1:
            acc = _p256_point_add(acc, addend)
        addend = _p256_point_add(addend, addend)
        k_mod >>= 1
    return acc


def p256_decode_pubkey_bytes(pubkey_bytes: bytes) -> Tuple[int, int]:
    """Validate and decode a 33B compressed SEC1 or 64B raw XY NIST P-256 public key."""
    b = bytes(pubkey_bytes)
    if len(b) == 33:
        if b[0] not in (0x02, 0x03):
            raise ValueError("Compressed P-256 pubkey must start with 0x02 or 0x03")
        x = int.from_bytes(b[1:], "big")
        if not (0 < x < _P256_P):
            raise ValueError("Compressed P-256 x out of range")
        rhs = (pow(x, 3, _P256_P) + _P256_A * x + _P256_B) % _P256_P
        y = pow(rhs, _P256_SQRT_EXP, _P256_P)
        if (y * y) % _P256_P != rhs:
            raise ValueError("Compressed P-256 point is not on secp256r1 curve")
        if (y & 1) != (b[0] & 1):
            y = _P256_P - y
        if not _p256_is_on_curve(x, y):
            raise ValueError("Invalid compressed P-256 point")
        return (x, y)
    if len(b) == 64:
        x = int.from_bytes(b[:32], "big")
        y = int.from_bytes(b[32:], "big")
        if not _p256_is_on_curve(x, y):
            raise ValueError("64B raw XY P-256 pubkey is not on secp256r1 curve")
        return (x, y)
    raise ValueError("P-256 pubkey must be 33B compressed SEC1 or 64B raw XY")


def p256_derive_keypair_from_seed(seed_32b: bytes) -> Tuple[bytes, bytearray]:
    """Deterministically derive a valid `(compressed_33b_pk, sk_32b)` on `secp256r1`."""
    sd = bytes(seed_32b)
    if len(sd) != 32:
        raise ValueError("seed_32b must be 32 bytes")
    ctr = 0
    while True:
        cand = hashlib.sha256(b"SP8DE_P256_SLOT_KEY_V2" + sd + struct.pack("<I", ctr)).digest()
        d = int.from_bytes(cand, "big")
        if 1 <= d < _P256_N:
            pt = _p256_scalar_mul(d)
            if pt is not None and _p256_is_on_curve(pt[0], pt[1]):
                prefix = b"\x03" if (pt[1] & 1) else b"\x02"
                comp_pk = prefix + pt[0].to_bytes(32, "big")
                return comp_pk, bytearray(d.to_bytes(32, "big"))
        ctr += 1


def p256_sign_compact_low_s(sk_32b: bytes, digest_32b: bytes) -> bytes:
    """Sign a 32B digest with RFC 6979 deterministic P-256 low-S ECDSA -> 65B Antelope R1 compact bytes."""
    sk_raw = bytes(sk_32b)
    dig = bytes(digest_32b)
    if len(sk_raw) != 32 or len(dig) != 32:
        raise ValueError("sk_32b and digest_32b must be 32 bytes")
    d = int.from_bytes(sk_raw, "big")
    if not (1 <= d < _P256_N):
        raise ValueError("P-256 private scalar out of range")
    z = int.from_bytes(dig, "big") % _P256_N

    # RFC 6979 HMAC-DRBG (SHA-256)
    x_oct = d.to_bytes(32, "big")
    h1_oct = z.to_bytes(32, "big")
    v = b"\x01" * 32
    k_hmac = b"\x00" * 32
    k_hmac = hmac.new(k_hmac, v + b"\x00" + x_oct + h1_oct, hashlib.sha256).digest()
    v = hmac.new(k_hmac, v, hashlib.sha256).digest()
    k_hmac = hmac.new(k_hmac, v + b"\x01" + x_oct + h1_oct, hashlib.sha256).digest()
    v = hmac.new(k_hmac, v, hashlib.sha256).digest()

    while True:
        v = hmac.new(k_hmac, v, hashlib.sha256).digest()
        k = int.from_bytes(v, "big")
        if 1 <= k < _P256_N:
            R = _p256_scalar_mul(k)
            if R is not None:
                rx, ry = R
                r = rx % _P256_N
                if r != 0:
                    s = (pow(k, _P256_N - 2, _P256_N) * (z + r * d)) % _P256_N
                    if s != 0:
                        rec_id = (ry & 1) | (2 if rx >= _P256_N else 0)
                        if s > _P256_HALF_N:
                            s = _P256_N - s
                            rec_id ^= 1
                        hdr = 31 + rec_id
                        return bytes([hdr]) + r.to_bytes(32, "big") + s.to_bytes(32, "big")
        k_hmac = hmac.new(k_hmac, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k_hmac, v, hashlib.sha256).digest()


def p256_verify_compact_low_s(pubkey_bytes: bytes, digest_32b: bytes, sig_65b: bytes) -> bool:
    """Verify a 65B compact low-S P-256 signature against `pubkey_bytes` (33B or 64B)."""
    try:
        qx, qy = p256_decode_pubkey_bytes(pubkey_bytes)
    except ValueError:
        return False
    sig = bytes(sig_65b)
    dig = bytes(digest_32b)
    if len(sig) != 65 or len(dig) != 32:
        return False
    hdr = sig[0]
    if not (31 <= hdr <= 34):
        return False
    r = int.from_bytes(sig[1:33], "big")
    s = int.from_bytes(sig[33:65], "big")
    if not (1 <= r < _P256_N and 1 <= s <= _P256_HALF_N):
        return False
    z = int.from_bytes(dig, "big") % _P256_N
    w = pow(s, _P256_N - 2, _P256_N)
    u1 = (z * w) % _P256_N
    u2 = (r * w) % _P256_N
    P = _p256_point_add(_p256_scalar_mul(u1), _p256_scalar_mul(u2, (qx, qy)))
    if P is None:
        return False
    rx, ry = P
    if (rx % _P256_N) != r:
        return False
    rec_id = hdr - 31
    expected_odd = bool(rec_id & 1)
    if bool(ry & 1) != expected_odd:
        return False
    if bool(rec_id & 2) != bool(rx >= _P256_N):
        return False
    return True


# ---------------------------------------------------------------------------
# Pure-Python Reference Primitives (Bit-Exact Parity with C++20 & C++17 WASM)
# ---------------------------------------------------------------------------

def _require_bytes32(val: bytes, name: str) -> bytes:
    b = bytes(val)
    if len(b) != 32:
        raise ValueError(f"{name} must be 32 bytes, got {len(b)}")
    return b


def _wots_digits(msg_digest_32b: bytes) -> List[int]:
    msg_b = _require_bytes32(msg_digest_32b, "msg_digest_32b")
    digits: List[int] = []
    csum = 0
    for b in msg_b:
        hi = (b >> 4) & 0x0F
        lo = b & 0x0F
        digits.append(hi)
        digits.append(lo)
        csum += (WOTS_MAX_STEP - hi) + (WOTS_MAX_STEP - lo)
    digits.append((csum >> 8) & 0x0F)
    digits.append((csum >> 4) & 0x0F)
    digits.append(csum & 0x0F)
    return digits


def _wots_chain_step(pub_seed_32b: bytes, leaf_index: int, chain_idx: int, step_idx: int, val_32b: bytes) -> bytes:
    return hashlib.sha256(
        b"SP8DE_WOTS_F1"
        + pub_seed_32b
        + struct.pack("<IBB", leaf_index, chain_idx, step_idx)
        + val_32b
    ).digest()


def _wots_sk_elem(sk_seed_32b: bytes, pub_seed_32b: bytes, leaf_index: int, chain_idx: int) -> bytes:
    return hashlib.sha256(
        b"SP8DE_WOTS_SK1"
        + sk_seed_32b
        + pub_seed_32b
        + struct.pack("<IB", leaf_index, chain_idx)
    ).digest()


def wots_pk_from_seed_py(sk_seed_32b: bytes, pub_seed_32b: bytes, leaf_index: int) -> bytes:
    sk_b = _require_bytes32(sk_seed_32b, "sk_seed_32b")
    pub_b = _require_bytes32(pub_seed_32b, "pub_seed_32b")
    ends: List[bytes] = []
    for c in range(WOTS_LEN):
        cur = _wots_sk_elem(sk_b, pub_b, leaf_index, c)
        for s in range(WOTS_MAX_STEP):
            cur = _wots_chain_step(pub_b, leaf_index, c, s, cur)
        ends.append(cur)
    return hashlib.sha256(
        b"SP8DE_WOTS_PK_V1" + pub_b + struct.pack("<I", leaf_index) + b"".join(ends)
    ).digest()


def wots_sign_py(sk_seed_32b: bytes, pub_seed_32b: bytes, leaf_index: int, msg_digest_32b: bytes) -> bytes:
    sk_b = _require_bytes32(sk_seed_32b, "sk_seed_32b")
    pub_b = _require_bytes32(pub_seed_32b, "pub_seed_32b")
    digits = _wots_digits(msg_digest_32b)
    parts: List[bytes] = []
    for c in range(WOTS_LEN):
        cur = _wots_sk_elem(sk_b, pub_b, leaf_index, c)
        for s in range(digits[c]):
            cur = _wots_chain_step(pub_b, leaf_index, c, s, cur)
        parts.append(cur)
    return b"".join(parts)


def wots_verify_leaf_py(
    pub_seed_32b: bytes,
    leaf_index: int,
    msg_digest_32b: bytes,
    sig_2144b: bytes,
    expected_leaf_pk_32b: bytes,
) -> bool:
    pub_b = _require_bytes32(pub_seed_32b, "pub_seed_32b")
    msg_b = _require_bytes32(msg_digest_32b, "msg_digest_32b")
    if len(sig_2144b) != WOTS_LEN * 32 or len(expected_leaf_pk_32b) != 32:
        return False
    digits = _wots_digits(msg_b)
    ends: List[bytes] = []
    for c in range(WOTS_LEN):
        cur = sig_2144b[c * 32 : (c + 1) * 32]
        for s in range(digits[c], WOTS_MAX_STEP):
            cur = _wots_chain_step(pub_b, leaf_index, c, s, cur)
        ends.append(cur)
    computed = hashlib.sha256(
        b"SP8DE_WOTS_PK_V1" + pub_b + struct.pack("<I", leaf_index) + b"".join(ends)
    ).digest()
    return hmac.compare_digest(computed, expected_leaf_pk_32b)


def eosio_name_to_u64(name: str) -> int:
    """Encode an Antelope 1..12 char account name (`a-z`, `1-5`, `.`) into uint64."""
    def _sym(ch: str) -> int:
        if "a" <= ch <= "z":
            return (ord(ch) - ord("a")) + 6
        if "1" <= ch <= "5":
            return (ord(ch) - ord("1")) + 1
        if ch == ".":
            return 0
        raise ValueError(f"Invalid Antelope name character: {ch!r}")

    if not (1 <= len(name) <= 13):
        raise ValueError(f"Invalid Antelope name length: {name!r}")
    val = 0
    n = min(len(name), 12)
    for i in range(n):
        val |= (_sym(name[i]) & 0x1F) << (64 - 5 * (i + 1))
    if len(name) == 13:
        val |= _sym(name[12]) & 0x0F
    return val


def derive_wots_pub_seed_py(chain_id_32b: bytes, account: str) -> bytes:
    """Derive account-bound WOTS+ public seed matching `spade.cert::pqc::derive_wots_pub_seed` (`PQC-09`).

    `SHA256("SP8DE_WOTS_SEED_V1" || chain_id || LE64(account))`.
    """
    cid = _require_bytes32(chain_id_32b, "chain_id_32b")
    return hashlib.sha256(
        b"SP8DE_WOTS_SEED_V1"
        + cid
        + struct.pack("<Q", eosio_name_to_u64(account))
    ).digest()


def expected_wots_subtree_depth(n_leaves: int) -> int:
    """Sibling count for a sorted-pair tree of `n_leaves` (odd nodes self-paired) == ceil(log2(n))."""
    depth = 0
    width = int(n_leaves)
    while width > 1:
        width = (width + 1) // 2
        depth += 1
    return depth


def wots_subtree_leaf_py(
    slot_index: int,
    subtree_pos: int,
    wots_leaf_index: int,
    wots_pk_32b: bytes,
) -> bytes:
    """Compute WOTS+ epoch subtree leaf matching `spade.cert::pqc::compute_wots_subtree_leaf` (`PQC-02`)."""
    pk_b = _require_bytes32(wots_pk_32b, "wots_pk_32b")
    return hashlib.sha256(
        b"SP8DE_WOTS_SUBLEAF_V1"
        + struct.pack("<BII", slot_index, subtree_pos, wots_leaf_index)
        + pk_b
    ).digest()


def qring_slot_leaf_py(
    slot_index: int,
    family_id: int,
    security_tier: int,
    epoch: int,
    pubkey_bytes: bytes,
) -> bytes:
    pk_b = bytes(pubkey_bytes)
    if not pk_b:
        raise ValueError("pubkey_bytes must be non-empty")
    pk_hash = hashlib.sha256(pk_b).digest()
    return hashlib.sha256(
        b"SP8DE_QRING_SLOT_V1"
        + struct.pack("<BBBQ", slot_index, family_id, security_tier, epoch)
        + pk_hash
    ).digest()


def qring_merkle_pair_py(a_32b: bytes, b_32b: bytes) -> bytes:
    a_b = _require_bytes32(a_32b, "a_32b")
    b_b = _require_bytes32(b_32b, "b_32b")
    lo, hi = (a_b, b_b) if a_b <= b_b else (b_b, a_b)
    return hashlib.sha256(b"SP8DE_QRING_NODE_V1" + lo + hi).digest()


def _sorted_pair_merkle_tree(
    leaves: Sequence[bytes],
    *,
    min_leaves: int,
    max_leaves: int,
    label: str,
) -> Tuple[bytes, List[List[bytes]]]:
    if not (min_leaves <= len(leaves) <= max_leaves):
        raise ValueError(f"{label} requires {min_leaves}..{max_leaves} leaves, got {len(leaves)}")
    level = [_require_bytes32(lf, f"{label}_leaf") for lf in leaves]
    proofs: List[List[bytes]] = [[] for _ in range(len(level))]
    groups: List[List[int]] = [[i] for i in range(len(level))]

    while len(level) > 1:
        next_level: List[bytes] = []
        next_groups: List[List[int]] = []
        i = 0
        while i < len(level):
            left = level[i]
            if i + 1 < len(level):
                right = level[i + 1]
                for idx in groups[i]:
                    proofs[idx].append(right)
                for idx in groups[i + 1]:
                    proofs[idx].append(left)
                next_level.append(qring_merkle_pair_py(left, right))
                next_groups.append(groups[i] + groups[i + 1])
                i += 2
            else:
                for idx in groups[i]:
                    proofs[idx].append(left)
                next_level.append(qring_merkle_pair_py(left, left))
                next_groups.append(groups[i])
                i += 1
        level = next_level
        groups = next_groups
    return level[0], proofs


def qring_merkle_tree_py(leaves: Sequence[bytes]) -> Tuple[bytes, List[List[bytes]]]:
    """Return `(root_32b, proofs_per_leaf)` matching `spade.cert::verify_qring_merkle_proof`."""
    return _sorted_pair_merkle_tree(leaves, min_leaves=2, max_leaves=5, label="Quantum Ratchet Ring")


def wots_subtree_merkle_tree_py(leaves: Sequence[bytes]) -> Tuple[bytes, List[List[bytes]]]:
    """Return `(subtree_root_32b, proofs_per_leaf)` for `max_epoch_uses + 1` WOTS+ leaves (`PQC-02`)."""
    return _sorted_pair_merkle_tree(leaves, min_leaves=2, max_leaves=257, label="WOTS+ Epoch Subtree")


def qratchet_derive_epoch_py(
    prev_chain_key_32b: bytes,
    qrng_xor_mix_32b: bytes,
    chain_id_32b: bytes,
    account: str,
    epoch: int,
    slot_count: int,
) -> Tuple[bytes, List[bytes]]:
    prev_ck = _require_bytes32(prev_chain_key_32b, "prev_chain_key_32b")
    qrng_b = _require_bytes32(qrng_xor_mix_32b, "qrng_xor_mix_32b")
    cid_b = _require_bytes32(chain_id_32b, "chain_id_32b")
    if not (2 <= slot_count <= 5):
        raise ValueError("slot_count must be in [2, 5]")
    acct_b = account.encode("utf-8")
    if not (1 <= len(acct_b) <= 13):
        raise ValueError("account must be 1..13 UTF-8 bytes")
    payload = (
        b"SP8DE_QRATCHET_V1"
        + prev_ck
        + qrng_b
        + cid_b
        + struct.pack("<QBB", epoch, slot_count, len(acct_b))
        + acct_b
    )
    out = hashlib.shake_256(payload).digest(32 * (1 + slot_count))
    return out[:32], [out[32 * (i + 1) : 32 * (i + 2)] for i in range(slot_count)]


def compute_rotation_digest(
    chain_id_32b: bytes,
    account: str,
    epoch: int,
    new_ring_root_32b: bytes,
    next_qrng_challenge_32b: bytes,
    *,
    contract_account: str = DEFAULT_CERT_CONTRACT,
) -> bytes:
    """Compute exact 32B digest verified by `spade.cert::rotatering` (`PQC-03`)."""
    cid = _require_bytes32(chain_id_32b, "chain_id_32b")
    nr = _require_bytes32(new_ring_root_32b, "new_ring_root_32b")
    qc = _require_bytes32(next_qrng_challenge_32b, "next_qrng_challenge_32b")
    return hashlib.sha256(
        b"SP8DE_QRING_ROTATE_V1"
        + cid
        + struct.pack(
            "<QQQ",
            eosio_name_to_u64(contract_account),
            eosio_name_to_u64(account),
            epoch,
        )
        + nr
        + qc
    ).digest()


def compute_verifyring_digest(
    chain_id_32b: bytes,
    account: str,
    epoch: int,
    epoch_uses: int,
    action_digest_32b: bytes,
    *,
    contract_account: str = DEFAULT_CERT_CONTRACT,
) -> bytes:
    """Compute exact 32B domain-separated digest verified by `spade.cert::verifyring` (`PQC-03`)."""
    cid = _require_bytes32(chain_id_32b, "chain_id_32b")
    act = _require_bytes32(action_digest_32b, "action_digest_32b")
    return hashlib.sha256(
        b"SP8DE_QRING_VERIFY_V1"
        + cid
        + struct.pack(
            "<QQQI",
            eosio_name_to_u64(contract_account),
            eosio_name_to_u64(account),
            epoch,
            epoch_uses,
        )
        + act
    ).digest()


def mix_qrng_shares(shares: Sequence[bytes], *, min_generators: int = 2) -> bytes:
    """Information-theoretic XOR composition across >= 2 distinct 32-byte QCicada entropy shares."""
    if len(shares) < min_generators:
        raise ValueError(f"Require >= {min_generators} independent QCicada QRNG shares, got {len(shares)}")
    seen: set[bytes] = set()
    acc = bytearray(32)
    for sh in shares:
        b = bytes(sh)
        if len(b) != 32:
            raise ValueError("Every QRNG share must be exactly 32 bytes")
        if b in seen:
            raise ValueError("Duplicate QRNG share rejected; distinct generator entropy required")
        if len(set(b)) < 8:
            raise ValueError("Degenerate QRNG share rejected")
        seen.add(b)
        for i in range(32):
            acc[i] ^= b[i]
    mixed = bytes(acc)
    if len(set(mixed)) < 8:
        raise ValueError("XOR-mixed QRNG output failed non-degeneracy check")
    return mixed


# ---------------------------------------------------------------------------
# QuantumRatchetRing State Machine (2..5 Rolling Multi-Family PQ Pairs)
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class RingSlotSpec:
    slot_index: int
    family_id: int
    security_tier: int
    wots_leaf_index: int
    pubkey_bytes: bytes
    leaf_hash: bytes
    merkle_siblings: List[bytes]
    _secret_material: bytearray = dataclasses.field(repr=False)
    wots_base_leaf_index: int = 0
    wots_leaf_pks: List[bytes] = dataclasses.field(default_factory=list)
    wots_subtree_proofs: List[List[bytes]] = dataclasses.field(default_factory=list)
    wots_used_positions: set[int] = dataclasses.field(default_factory=set)

    def zeroize(self) -> None:
        for i in range(len(self._secret_material)):
            self._secret_material[i] = 0

    def public_summary(self) -> Dict[str, Any]:
        return {
            "slot_index": self.slot_index,
            "family_id": self.family_id,
            "family_label": FAMILY_LABELS.get(self.family_id, "unknown"),
            "security_tier": self.security_tier,
            "wots_leaf_index": self.wots_leaf_index if self.family_id == FAMILY_WOTS_HASH else None,
            "wots_subtree_leaves": len(self.wots_leaf_pks) if self.family_id == FAMILY_WOTS_HASH else None,
            "pubkey_len": len(self.pubkey_bytes),
            "pubkey_sha256": hashlib.sha256(self.pubkey_bytes).hexdigest(),
            "leaf_hash": self.leaf_hash.hex(),
        }


class QuantumRatchetRing:
    """Manages an account's `2..5` rolling multi-family post-quantum key ring."""

    def __init__(
        self,
        *,
        account: str,
        chain_id_32b: bytes,
        slot_families: Sequence[int] = (FAMILY_MLDSA, FAMILY_WOTS_HASH, FAMILY_MLDSA),
        threshold_k: int = 2,
        security_tier: int = 0,
        max_epoch_age_sec: int = 300,
        max_epoch_uses: int = 5,
        contract_account: str = DEFAULT_CERT_CONTRACT,
        initial_chain_key_32b: Optional[bytes] = None,
        initial_qrng_shares: Optional[Sequence[bytes]] = None,
        external_p256_pubkeys: Optional[Mapping[int, bytes]] = None,
        external_p256_signer: Optional[Callable[[int, bytes], bytes]] = None,
        native_lib: Optional[NativePqcLib] = None,
    ) -> None:
        if not (2 <= len(slot_families) <= 5):
            raise ValueError("slot_families length must be in [2, 5]")
        if not (2 <= threshold_k <= len(slot_families)):
            raise ValueError("threshold_k must be in [2, slot_count]")
        distinct = set(slot_families)
        if len(distinct) < 2:
            raise ValueError("QuantumRatchetRing requires >= 2 distinct mathematical families")
        if security_tier not in (0, 1):
            raise ValueError("security_tier must be 0 (ML-DSA-65) or 1 (ML-DSA-87)")
        if not (1 <= int(max_epoch_uses) <= MAX_EPOCH_USES_CAP):
            raise ValueError("max_epoch_uses must be in [1, 256]")

        self._pqc = native_lib or load_native_pqc()
        self.account = account
        self.contract_account = contract_account
        self.chain_id_32b = _require_bytes32(chain_id_32b, "chain_id_32b")
        self.wots_pub_seed = derive_wots_pub_seed_py(self.chain_id_32b, self.account)
        self.slot_families = tuple(int(f) for f in slot_families)
        self.threshold_k = int(threshold_k)
        self.security_tier = int(security_tier)
        self.max_epoch_age_sec = int(max_epoch_age_sec)
        self.max_epoch_uses = int(max_epoch_uses)
        self._external_p256_pubkeys: Dict[int, bytes] = {}
        if external_p256_pubkeys:
            for sidx, raw_pk in external_p256_pubkeys.items():
                p256_decode_pubkey_bytes(raw_pk)  # strict secp256r1 curve check (`PQC-07`)
                self._external_p256_pubkeys[int(sidx)] = bytes(raw_pk)
        self._external_p256_signer = external_p256_signer

        req_mask = 0
        for f in distinct:
            req_mask |= f
        self.required_families = req_mask

        self.epoch = 1
        self.epoch_uses = 0
        self.wots_next_index = 0
        self._epoch_wots_ceiling = 0
        self._pending_rotation: Optional[Dict[str, Any]] = None
        # slot_index -> rotation digest already signed by that slot's reserved WOTS+ leaf this epoch
        self._rotation_leaf_digests: Dict[int, bytes] = {}
        init_ck = (
            _require_bytes32(initial_chain_key_32b, "initial_chain_key_32b")
            if initial_chain_key_32b is not None
            else os.urandom(32)
        )
        self._chain_key = bytearray(init_ck)
        shares = initial_qrng_shares or (os.urandom(32), os.urandom(32))
        self.last_qrng_challenge = mix_qrng_shares(shares)
        self.slots: List[RingSlotSpec] = []
        self.ring_merkle_root: bytes = b""
        self._materialize_epoch_slots(self.last_qrng_challenge)

    def _build_epoch_preview(
        self,
        chain_key_32b: bytes,
        qrng_mix_32b: bytes,
        epoch_num: int,
        wots_start_index: int,
    ) -> Tuple[bytes, List[RingSlotSpec], bytes, int]:
        n = len(self.slot_families)
        if self._pqc is not None and self._pqc.has_spin4_symbols:
            next_ck, slot_seeds = self._pqc.qratchet_derive_epoch(
                chain_key_32b, qrng_mix_32b, self.chain_id_32b, self.account, epoch_num, n
            )
        else:
            next_ck, slot_seeds = qratchet_derive_epoch_py(
                chain_key_32b, qrng_mix_32b, self.chain_id_32b, self.account, epoch_num, n
            )

        subtree_span = self.max_epoch_uses + 1
        wots_cursor = wots_start_index
        slot_leaves: List[bytes] = []
        raw_specs: List[Dict[str, Any]] = []

        for idx, (fam, seed) in enumerate(zip(self.slot_families, slot_seeds)):
            if fam == FAMILY_MLDSA:
                if self._pqc is None or not self._pqc.has_spin4_symbols:
                    load_err = get_native_pqc_load_error()
                    detail = (
                        f" (load error: {load_err})"
                        if load_err
                        else " (build `cpp` into `build/cpp20_core/Release/` or set SP8DE_CPP_LIB_DIR; "
                        "alternatively initialize a P-256 + WOTS+ ring without ML-DSA slots)"
                    )
                    raise RuntimeError(
                        f"Native libsp8de_pqc required for ML-DSA-65/87 slot keygen{detail}"
                    )
                if self.security_tier == 1:
                    pk, sk = self._pqc.mldsa87_keygen(xi_32b=seed)
                else:
                    pk, sk = self._pqc.mldsa65_keygen(xi_32b=seed)
                leaf = self._pqc.qring_slot_leaf(idx, fam, self.security_tier, epoch_num, pk)
                slot_leaves.append(leaf)
                raw_specs.append(
                    {
                        "slot_index": idx,
                        "family_id": fam,
                        "security_tier": self.security_tier,
                        "wots_leaf_index": 0,
                        "pubkey_bytes": pk,
                        "leaf_hash": leaf,
                        "secret": bytearray(sk),
                        "wots_base": 0,
                        "wots_pks": [],
                        "wots_sub_proofs": [],
                    }
                )
            elif fam == FAMILY_WOTS_HASH:
                base_idx = wots_cursor
                wots_cursor += subtree_span
                if wots_cursor > MAX_WOTS_LEAF_INDEX:
                    raise RuntimeError("WOTS+ leaf space exhausted (MAX_WOTS_LEAF_INDEX); re-key the ring")
                leaf_pks: List[bytes] = []
                sub_leaves: List[bytes] = []
                for pos in range(subtree_span):
                    g_idx = base_idx + pos
                    if self._pqc is not None and self._pqc.has_spin4_symbols:
                        l_pk = self._pqc.wots_pk_from_seed(seed, self.wots_pub_seed, g_idx)
                    else:
                        l_pk = wots_pk_from_seed_py(seed, self.wots_pub_seed, g_idx)
                    leaf_pks.append(l_pk)
                    sub_leaves.append(wots_subtree_leaf_py(idx, pos, g_idx, l_pk))
                subtree_root, sub_proofs = wots_subtree_merkle_tree_py(sub_leaves)
                if self._pqc is not None and self._pqc.has_spin4_symbols:
                    leaf = self._pqc.qring_slot_leaf(idx, fam, 0, epoch_num, subtree_root)
                else:
                    leaf = qring_slot_leaf_py(idx, fam, 0, epoch_num, subtree_root)
                slot_leaves.append(leaf)
                raw_specs.append(
                    {
                        "slot_index": idx,
                        "family_id": fam,
                        "security_tier": 0,
                        "wots_leaf_index": base_idx,
                        "pubkey_bytes": subtree_root,
                        "leaf_hash": leaf,
                        "secret": bytearray(seed),
                        "wots_base": base_idx,
                        "wots_pks": leaf_pks,
                        "wots_sub_proofs": sub_proofs,
                    }
                )
            elif fam == FAMILY_P256:
                if idx in self._external_p256_pubkeys:
                    pk = self._external_p256_pubkeys[idx]
                    sk_buf = bytearray(0)
                else:
                    pk, sk_buf = p256_derive_keypair_from_seed(seed)
                leaf = qring_slot_leaf_py(idx, fam, 0, epoch_num, pk)
                slot_leaves.append(leaf)
                raw_specs.append(
                    {
                        "slot_index": idx,
                        "family_id": fam,
                        "security_tier": 0,
                        "wots_leaf_index": 0,
                        "pubkey_bytes": pk,
                        "leaf_hash": leaf,
                        "secret": sk_buf,
                        "wots_base": 0,
                        "wots_pks": [],
                        "wots_sub_proofs": [],
                    }
                )
            else:
                raise ValueError(f"Unsupported slot family {fam}")

        ring_root, ring_proofs = qring_merkle_tree_py(slot_leaves)
        built_slots = [
            RingSlotSpec(
                slot_index=sp["slot_index"],
                family_id=sp["family_id"],
                security_tier=sp["security_tier"],
                wots_leaf_index=sp["wots_leaf_index"],
                pubkey_bytes=sp["pubkey_bytes"],
                leaf_hash=sp["leaf_hash"],
                merkle_siblings=ring_proofs[i],
                _secret_material=sp["secret"],
                wots_base_leaf_index=sp["wots_base"],
                wots_leaf_pks=sp["wots_pks"],
                wots_subtree_proofs=sp["wots_sub_proofs"],
                wots_used_positions=set(),
            )
            for i, sp in enumerate(raw_specs)
        ]
        return next_ck, built_slots, ring_root, wots_cursor

    def _materialize_epoch_slots(self, qrng_mix_32b: bytes) -> None:
        next_ck, built_slots, ring_root, wots_ceiling = self._build_epoch_preview(
            bytes(self._chain_key),
            qrng_mix_32b,
            self.epoch,
            self.wots_next_index,
        )
        for old in self.slots:
            old.zeroize()
        self._chain_key[:] = next_ck
        self.slots = built_slots
        self.ring_merkle_root = ring_root
        self._epoch_wots_ceiling = wots_ceiling

    def sign_digest(
        self,
        digest_32b: bytes,
        slot_indices: Optional[Sequence[int]] = None,
        *,
        for_rotation: bool = False,
    ) -> List[Dict[str, Any]]:
        """Sign a raw 32B digest across >= `threshold_k` slots spanning >= 2 families."""
        dig = _require_bytes32(digest_32b, "digest_32b")
        if not for_rotation and self.epoch_uses >= self.max_epoch_uses:
            raise RuntimeError(
                f"Epoch action cap reached ({self.epoch_uses}/{self.max_epoch_uses}); WOTS+ action leaves already burned"
            )

        chosen_indices: List[int]
        def _slot_available(s: RingSlotSpec) -> bool:
            if s.family_id != FAMILY_WOTS_HASH:
                return True
            if for_rotation:
                if self.max_epoch_uses not in s.wots_used_positions:
                    return True
                prior = self._rotation_leaf_digests.get(s.slot_index)
                return prior is not None and hmac.compare_digest(prior, dig)
            return any(p not in s.wots_used_positions for p in range(self.max_epoch_uses))

        if slot_indices is None:
            chosen_indices = []
            seen_fams = 0
            for sl in self.slots:
                if (seen_fams & sl.family_id) == 0 and _slot_available(sl):
                    chosen_indices.append(sl.slot_index)
                    seen_fams |= sl.family_id
            for sl in self.slots:
                if (seen_fams & sl.family_id) == 0:
                    chosen_indices.append(sl.slot_index)
                    seen_fams |= sl.family_id
            for sl in self.slots:
                if len(chosen_indices) >= self.threshold_k:
                    break
                if sl.slot_index not in chosen_indices:
                    chosen_indices.append(sl.slot_index)
            chosen_indices.sort()
        else:
            chosen_indices = list(dict.fromkeys(int(i) for i in slot_indices))

        if len(chosen_indices) < self.threshold_k or len(chosen_indices) > len(self.slots):
            raise ValueError("Selected slot_indices outside [threshold_k, slot_count]")

        fams_mask = 0
        for idx in chosen_indices:
            if not (0 <= idx < len(self.slots)):
                raise ValueError(f"slot_index {idx} out of range")
            fams_mask |= self.slots[idx].family_id
        if bin(fams_mask).count("1") < 2 or (fams_mask & self.required_families) != self.required_families:
            raise ValueError("Selected slots must cover >= 2 distinct families and all required_families")

        proofs: List[Dict[str, Any]] = []
        max_wots_next = self.wots_next_index
        pending_wots_marks: List[Tuple[RingSlotSpec, int]] = []

        for idx in chosen_indices:
            sl = self.slots[idx]
            if sl.family_id == FAMILY_MLDSA:
                assert self._pqc is not None
                sig = (
                    self._pqc.mldsa87_sign(bytes(sl._secret_material), dig, ctx=MLDSA_CERT_CTX)
                    if sl.security_tier == 1
                    else self._pqc.mldsa65_sign(bytes(sl._secret_material), dig, ctx=MLDSA_CERT_CTX)
                )
                proofs.append(
                    {
                        "slot_index": sl.slot_index,
                        "family_id": sl.family_id,
                        "security_tier": sl.security_tier,
                        "wots_leaf_index": 0,
                        "wots_subtree_pos": 0,
                        "pubkey_bytes": sl.pubkey_bytes.hex(),
                        "signature_bytes": sig.hex(),
                        "p256_sig": "",
                        "wots_subtree_siblings": [],
                        "merkle_siblings": [s.hex() for s in sl.merkle_siblings],
                    }
                )
            elif sl.family_id == FAMILY_WOTS_HASH:
                if for_rotation:
                    sub_pos = self.max_epoch_uses
                    if sub_pos in sl.wots_used_positions:
                        # A one-time leaf may only ever sign ONE message: re-signing is permitted solely
                        # for the byte-identical rotation digest (safe re-broadcast after abort_rotation).
                        prior = self._rotation_leaf_digests.get(sl.slot_index)
                        if prior is None or not hmac.compare_digest(prior, dig):
                            raise RuntimeError(
                                f"Reserved rotation WOTS+ leaf already burned on slot {sl.slot_index}"
                            )
                else:
                    sub_pos = -1
                    for cand_pos in range(self.max_epoch_uses):
                        if cand_pos not in sl.wots_used_positions:
                            sub_pos = cand_pos
                            break
                    if sub_pos < 0:
                        raise RuntimeError(
                            f"All {self.max_epoch_uses} action WOTS+ leaves already burned on slot {sl.slot_index}"
                        )
                leaf_idx = sl.wots_base_leaf_index + sub_pos
                leaf_pk = sl.wots_leaf_pks[sub_pos]
                if self._pqc is not None and self._pqc.has_spin4_symbols:
                    sig = self._pqc.wots_sign(
                        bytes(sl._secret_material), self.wots_pub_seed, leaf_idx, dig
                    )
                else:
                    sig = wots_sign_py(
                        bytes(sl._secret_material), self.wots_pub_seed, leaf_idx, dig
                    )
                pending_wots_marks.append((sl, sub_pos))
                max_wots_next = max(max_wots_next, leaf_idx + 1)
                proofs.append(
                    {
                        "slot_index": sl.slot_index,
                        "family_id": sl.family_id,
                        "security_tier": sl.security_tier,
                        "wots_leaf_index": leaf_idx,
                        "wots_subtree_pos": sub_pos,
                        "pubkey_bytes": leaf_pk.hex(),
                        "signature_bytes": sig.hex(),
                        "p256_sig": "",
                        "wots_subtree_siblings": [s.hex() for s in sl.wots_subtree_proofs[sub_pos]],
                        "merkle_siblings": [s.hex() for s in sl.merkle_siblings],
                    }
                )
            elif sl.family_id == FAMILY_P256:
                if self._external_p256_signer is not None and len(sl._secret_material) == 0:
                    sig65 = bytes(self._external_p256_signer(sl.slot_index, dig))
                elif len(sl._secret_material) == 32:
                    sig65 = p256_sign_compact_low_s(bytes(sl._secret_material), dig)
                else:
                    raise RuntimeError(
                        f"Slot {sl.slot_index} uses external P-256 pubkey without external_p256_signer callback"
                    )
                if not p256_verify_compact_low_s(sl.pubkey_bytes, dig, sig65):
                    raise RuntimeError("P-256 compact low-S signature failed self-verification against slot pubkey")
                proofs.append(
                    {
                        "slot_index": sl.slot_index,
                        "family_id": sl.family_id,
                        "security_tier": sl.security_tier,
                        "wots_leaf_index": 0,
                        "wots_subtree_pos": 0,
                        "pubkey_bytes": sl.pubkey_bytes.hex(),
                        "signature_bytes": sig65.hex(),
                        "p256_sig": sig65.hex(),
                        "wots_subtree_siblings": [],
                        "merkle_siblings": [s.hex() for s in sl.merkle_siblings],
                    }
                )
            else:
                raise ValueError(f"Unsupported slot family {sl.family_id}")

        for sl_ref, pos_used in pending_wots_marks:
            sl_ref.wots_used_positions.add(pos_used)
            if for_rotation:
                self._rotation_leaf_digests[sl_ref.slot_index] = dig
            else:
                sl_ref.wots_leaf_index = sl_ref.wots_base_leaf_index + min(pos_used + 1, self.max_epoch_uses)
        self.wots_next_index = max_wots_next
        if not for_rotation:
            self.epoch_uses += 1
        return proofs

    def sign_verifyring_action(
        self,
        action_digest_32b: bytes,
        *,
        slot_indices: Optional[Sequence[int]] = None,
        contract_account: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Build a domain-separated `spade.cert::verifyring` action payload (`SP8DE_QRING_VERIFY_V1`)."""
        act_b = _require_bytes32(action_digest_32b, "action_digest_32b")
        c_acct = contract_account or self.contract_account
        use_idx = self.epoch_uses
        v_digest = compute_verifyring_digest(
            self.chain_id_32b,
            self.account,
            self.epoch,
            use_idx,
            act_b,
            contract_account=c_acct,
        )
        proofs = self.sign_digest(v_digest, slot_indices=slot_indices, for_rotation=False)
        return {
            "contract": c_acct,
            "action": "verifyring",
            "data": {
                "account": self.account,
                "action_digest": act_b.hex(),
                "proofs": proofs,
            },
            "meta": {
                "epoch": self.epoch,
                "epoch_use_index": use_idx,
                "verify_digest": v_digest.hex(),
                "wots_next_index": self.wots_next_index,
            },
        }

    def verify_proofs_local(
        self,
        digest_32b: bytes,
        proofs: Sequence[Dict[str, Any]],
        *,
        for_rotation: bool = False,
    ) -> bool:
        """Independently verify a `spade.cert` proof bundle against current epoch root & families."""
        if len(proofs) < self.threshold_k or len(proofs) > len(self.slots):
            return False
        try:
            dig = _require_bytes32(digest_32b, "digest_32b")
        except ValueError:
            return False

        seen_slots: set[int] = set()
        seen_wots_leaves: set[int] = set()
        verified_fams = 0

        for p in proofs:
            idx = int(p["slot_index"])
            fam = int(p["family_id"])
            tier = int(p["security_tier"])
            if idx in seen_slots or not (0 <= idx < len(self.slots)):
                return False
            seen_slots.add(idx)

            pk = bytes.fromhex(p["pubkey_bytes"])
            sig = bytes.fromhex(p["signature_bytes"])
            sibs = [bytes.fromhex(s) for s in p["merkle_siblings"]]
            if not sibs or len(sibs) > 32:
                return False

            if fam == FAMILY_WOTS_HASH:
                w_idx = int(p["wots_leaf_index"])
                sub_pos = int(p.get("wots_subtree_pos", 0))
                sub_sibs = [bytes.fromhex(s) for s in p.get("wots_subtree_siblings", [])]
                if w_idx in seen_wots_leaves:
                    return False
                seen_wots_leaves.add(w_idx)
                if not (0 <= w_idx < MAX_WOTS_LEAF_INDEX):
                    return False
                if for_rotation:
                    if sub_pos != self.max_epoch_uses:
                        return False
                else:
                    if not (0 <= sub_pos < self.max_epoch_uses):
                        return False
                if len(sub_sibs) != expected_wots_subtree_depth(self.max_epoch_uses + 1):
                    return False
                if not wots_verify_leaf_py(self.wots_pub_seed, w_idx, dig, sig, pk):
                    return False
                sub_cur = wots_subtree_leaf_py(idx, sub_pos, w_idx, pk)
                for ss in sub_sibs:
                    sub_cur = qring_merkle_pair_py(sub_cur, ss)
                cur = qring_slot_leaf_py(idx, fam, tier, self.epoch, sub_cur)
            elif fam == FAMILY_MLDSA:
                if tier < self.security_tier:
                    return False
                if self._pqc is None or not self._pqc.has_spin4_symbols:
                    return False
                ok = (
                    self._pqc.mldsa87_verify(pk, dig, sig, ctx=MLDSA_CERT_CTX)
                    if tier == 1
                    else self._pqc.mldsa65_verify(pk, dig, sig, ctx=MLDSA_CERT_CTX)
                )
                if not ok:
                    return False
                cur = qring_slot_leaf_py(idx, fam, tier, self.epoch, pk)
            elif fam == FAMILY_P256:
                raw_p256 = bytes.fromhex(p.get("p256_sig") or p["signature_bytes"])
                if not p256_verify_compact_low_s(pk, dig, raw_p256):
                    return False
                cur = qring_slot_leaf_py(idx, fam, tier, self.epoch, pk)
            else:
                return False

            for s in sibs:
                cur = qring_merkle_pair_py(cur, s)
            if not hmac.compare_digest(cur, self.ring_merkle_root):
                return False
            verified_fams |= fam

        return (bin(verified_fams).count("1") >= 2) and (
            (verified_fams & self.required_families) == self.required_families
        )

    def prepare_rotation(
        self,
        qrng_shares: Sequence[bytes],
        *,
        beacon_id: int = 0,
        slot_indices: Optional[Sequence[int]] = None,
        contract_account: Optional[str] = None,
        premixed_challenge: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Stage `epoch + 1` preview and sign `rotatering` WITHOUT wiping current epoch keys (`PQC-08`).

        `premixed_challenge`: pass the on-chain `qrandom.para::beacons` digest directly.
        The deployed contract verifies `next_qrng_challenge == beacons[beacon_id].beacon_digest`
        — a sha256 aggregation that already enforces >= 3 distinct chips/generators at draw
        time, so the local >= 2-share XOR mix can never reproduce it byte-for-byte. The
        independence requirement is not weakened here, it is enforced upstream by the
        beacon pipeline itself (SPEC divergence found on first contact, devnet 2026-12-14).
        """
        if self._pending_rotation is not None:
            raise RuntimeError("A pending rotation is already staged; call commit_rotation() or abort_rotation() first")

        if premixed_challenge is not None:
            if len(bytes(premixed_challenge)) != 32:
                raise ValueError("premixed_challenge must be exactly 32 bytes (the on-chain beacon digest)")
            next_qrng = bytes(premixed_challenge)
        else:
            next_qrng = mix_qrng_shares(qrng_shares)
        if hmac.compare_digest(next_qrng, self.last_qrng_challenge):
            raise ValueError("Stale QRNG challenge rejected on epoch rotation")

        prev_epoch = self.epoch
        next_epoch = prev_epoch + 1
        future_wots_start = max(self.wots_next_index, self._epoch_wots_ceiling)
        c_acct = contract_account or self.contract_account

        next_ck, next_slots, new_root, next_wots_ceiling = self._build_epoch_preview(
            bytes(self._chain_key),
            next_qrng,
            next_epoch,
            future_wots_start,
        )
        rot_digest = compute_rotation_digest(
            self.chain_id_32b,
            self.account,
            prev_epoch,
            new_root,
            next_qrng,
            contract_account=c_acct,
        )
        try:
            proofs = self.sign_digest(rot_digest, slot_indices=slot_indices, for_rotation=True)
            if not self.verify_proofs_local(rot_digest, proofs, for_rotation=True):
                raise RuntimeError("Internal self-check failed on rotation proof")
        except Exception:
            # Never leave staged next-epoch secrets resident when staging fails (`PQC-08`)
            for s in next_slots:
                s.zeroize()
            raise

        payload: Dict[str, Any] = {
            "contract": c_acct,
            "action": "rotatering",
            "data": {
                "account": self.account,
                "new_ring_root": new_root.hex(),
                "next_qrng_challenge": next_qrng.hex(),
                "proofs": proofs,
                "beacon_id": int(beacon_id),
            },
            "meta": {
                "prev_epoch": prev_epoch,
                "new_epoch": next_epoch,
                "rotation_digest": rot_digest.hex(),
                "wots_next_index": max(self.wots_next_index, future_wots_start),
                "committed": False,
            },
        }
        self._pending_rotation = {
            "next_epoch": next_epoch,
            "next_ck": bytearray(next_ck),
            "next_slots": next_slots,
            "new_root": new_root,
            "next_qrng": next_qrng,
            "future_wots_start": max(self.wots_next_index, future_wots_start),
            "next_wots_ceiling": next_wots_ceiling,
            "payload": payload,
        }
        return payload

    def commit_rotation(self, prepared: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Atomically activate staged `epoch + 1` keys and zeroize old epoch secrets (`PQC-08`)."""
        if self._pending_rotation is None:
            raise RuntimeError("No staged rotation to commit; call prepare_rotation() first")
        st = self._pending_rotation
        if prepared is not None and prepared.get("meta", {}).get("rotation_digest") != st["payload"]["meta"]["rotation_digest"]:
            raise ValueError("Prepared rotation payload does not match active staged rotation")

        self._pending_rotation = None
        for old in self.slots:
            old.zeroize()
        self._chain_key[:] = st["next_ck"]
        for i in range(len(st["next_ck"])):
            st["next_ck"][i] = 0
        self.epoch = st["next_epoch"]
        self.epoch_uses = 0
        self.wots_next_index = st["future_wots_start"]
        self._epoch_wots_ceiling = st["next_wots_ceiling"]
        self.last_qrng_challenge = st["next_qrng"]
        self.slots = st["next_slots"]
        self.ring_merkle_root = st["new_root"]
        self._rotation_leaf_digests = {}

        out = dict(st["payload"])
        out["meta"] = dict(st["payload"]["meta"])
        out["meta"]["committed"] = True
        out["meta"]["wots_next_index"] = self.wots_next_index
        return out

    def abort_rotation(self) -> None:
        """Discard a staged `prepare_rotation` if the on-chain tx failed, keeping current epoch keys intact."""
        if self._pending_rotation is None:
            return
        st = self._pending_rotation
        self._pending_rotation = None
        for i in range(len(st["next_ck"])):
            st["next_ck"][i] = 0
        for s in st["next_slots"]:
            s.zeroize()
        # Note: any WOTS+ rotation leaf that was signed & broadcast remains marked used in wots_used_positions
        # so a leaked one-time signature can never be signed again on a DIFFERENT rotation digest; calling
        # prepare_rotation() again with the same QRNG shares reproduces the identical digest and may re-sign it.

    def rotate_epoch(
        self,
        qrng_shares: Sequence[bytes],
        *,
        beacon_id: int = 0,
        slot_indices: Optional[Sequence[int]] = None,
        contract_account: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Advance to `epoch + 1` using >= 2 fresh QCicada QRNG shares (`prepare_rotation` + `commit_rotation`)."""
        staged = self.prepare_rotation(
            qrng_shares,
            beacon_id=beacon_id,
            slot_indices=slot_indices,
            contract_account=contract_account,
        )
        return self.commit_rotation(staged)

    def build_initring_action(self) -> Dict[str, Any]:
        return {
            "contract": self.contract_account,
            "action": "initring",
            "data": {
                "account": self.account,
                "slot_count": len(self.slots),
                "threshold_k": self.threshold_k,
                "required_families": self.required_families,
                "security_tier": self.security_tier,
                "max_epoch_age_sec": self.max_epoch_age_sec,
                "max_epoch_uses": self.max_epoch_uses,
                "initial_ring_root": self.ring_merkle_root.hex(),
                "initial_qrng_challenge": self.last_qrng_challenge.hex(),
            },
        }

    def public_state(self) -> Dict[str, Any]:
        return {
            "account": self.account,
            "contract_account": self.contract_account,
            "slot_count": len(self.slots),
            "threshold_k": self.threshold_k,
            "required_families": self.required_families,
            "security_tier": self.security_tier,
            "security_tier_label": "CNSA 2.0 Level 5 (ML-DSA-87)" if self.security_tier == 1 else "NIST Level 3 (ML-DSA-65)",
            "epoch": self.epoch,
            "epoch_uses": self.epoch_uses,
            "max_epoch_uses": self.max_epoch_uses,
            "max_epoch_age_sec": self.max_epoch_age_sec,
            "wots_next_index": self.wots_next_index,
            "ring_merkle_root": self.ring_merkle_root.hex(),
            "last_qrng_challenge": self.last_qrng_challenge.hex(),
            "pending_rotation": self._pending_rotation is not None,
            "slots": [s.public_summary() for s in self.slots],
        }
