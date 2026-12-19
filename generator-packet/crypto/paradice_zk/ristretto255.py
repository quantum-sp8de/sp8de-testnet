"""Pure-Python RFC 9496 Ristretto255 Prime-Order Group Operations (`crypto/paradice_zk/ristretto255.py`).

Implements the prime-order group Ristretto255 over Curve25519 twisted Edwards coordinates:
  - Field prime: `p = 2^255 - 19`
  - Prime group order: `L = 2^252 + 27742317777372353535851937790883648493`
  - Canonical 32-byte point encoding/decoding (RFC 9496 Section 4.3.1 / 4.3.2)
  - Elligator-2 uniform 64-byte hash-to-group map (`HashToRistretto255`, RFC 9496 Section 4.3.4)
  - Constant-structure extended twisted Edwards addition, subtraction, negation
  - Fast 4-bit windowed scalar multiplication and precomputed basepoint tables
  - Strict canonical scalar (`< L`) and non-identity group element checks
"""

from __future__ import annotations

import hashlib
from typing import List, Tuple, Union

# Field prime p = 2^255 - 19 and prime subgroup order L_ristretto
P_FIELD: int = (1 << 255) - 19
L_RISTRETTO: int = (1 << 252) + 27742317777372353535851937790883648493
L: int = L_RISTRETTO
GROUP_ORDER: int = L_RISTRETTO

IDENTITY_BYTES: bytes = b"\x00" * 32

# Twisted Edwards curve parameter d = -121665 / 121666 mod p (with a = -1)
D_PARAM: int = (-121665 * pow(121666, P_FIELD - 2, P_FIELD)) % P_FIELD
TWO_D: int = (2 * D_PARAM) % P_FIELD


def _is_negative_fp(val: int) -> bool:
    """RFC 9496 IS_NEGATIVE(e): True iff canonical little-endian LSB is 1."""
    return ((val % P_FIELD) & 1) == 1


def _abs_fp(val: int) -> int:
    """RFC 9496 CT_ABS(e): returns non-negative representative in {0 .. p-1} with LSB 0."""
    v = val % P_FIELD
    return (P_FIELD - v) if (v & 1) else v


# Canonical non-negative square root of -1 mod p (LSB == 0)
_raw_sqrt_m1 = pow(2, (P_FIELD - 1) // 4, P_FIELD)
SQRT_M1: int = _abs_fp(_raw_sqrt_m1)


def sqrt_ratio_m1(u: int, v: int) -> Tuple[bool, int]:
    """RFC 9496 Section 4.2 SQRT_RATIO_M1(u, v) over GF(2^255 - 19).

    Returns `(was_square, root)` where `root` is always non-negative (`LSB == 0`).
    """
    u %= P_FIELD
    v %= P_FIELD
    v2 = (v * v) % P_FIELD
    v3 = (v2 * v) % P_FIELD
    v7 = (v3 * v2 * v2) % P_FIELD
    r = (u * v3 * pow((u * v7) % P_FIELD, (P_FIELD - 5) // 8, P_FIELD)) % P_FIELD
    check = (v * r * r) % P_FIELD

    correct_sign_sqrt = check == u
    flipped_sign_sqrt = check == ((-u) % P_FIELD)
    flipped_sign_sqrt_i = check == ((-u * SQRT_M1) % P_FIELD)

    if flipped_sign_sqrt or flipped_sign_sqrt_i:
        r = (r * SQRT_M1) % P_FIELD

    r = _abs_fp(r)
    was_square = correct_sign_sqrt or flipped_sign_sqrt
    return was_square, r


# RFC 9496 Section 4.1 constants derived cleanly via sqrt_ratio_m1
INVSQRT_A_MINUS_D: int = sqrt_ratio_m1(1, (-1 - D_PARAM) % P_FIELD)[1]
SQRT_AD_MINUS_ONE: int = sqrt_ratio_m1((-D_PARAM - 1) % P_FIELD, 1)[1]
ONE_MINUS_D_SQ: int = (1 - (D_PARAM * D_PARAM)) % P_FIELD
D_MINUS_ONE_SQ: int = ((D_PARAM - 1) * (D_PARAM - 1)) % P_FIELD

# Ed25519 / Ristretto255 canonical generator B: y = 4/5 mod p, x >= 0 (LSB == 0)
_BY: int = (4 * pow(5, P_FIELD - 2, P_FIELD)) % P_FIELD
_, _BX = sqrt_ratio_m1((_BY * _BY - 1) % P_FIELD, (D_PARAM * _BY * _BY + 1) % P_FIELD)
_BT: int = (_BX * _BY) % P_FIELD


class RistrettoError(ValueError):
    """Raised when a Ristretto255 point or scalar violates canonical constraints."""


def is_canonical_scalar(scalar_bytes: bytes) -> bool:
    """Return True iff `scalar_bytes` is a 32-byte little-endian integer strictly `< L`."""
    if not isinstance(scalar_bytes, (bytes, bytearray, memoryview)) or len(scalar_bytes) != 32:
        return False
    val = int.from_bytes(scalar_bytes, "little")
    return 0 <= val < L_RISTRETTO


def is_non_zero_canonical_scalar(scalar_bytes: bytes) -> bool:
    """Return True iff `scalar_bytes` is a 32-byte little-endian integer in `[1, L - 1]`."""
    if not isinstance(scalar_bytes, (bytes, bytearray, memoryview)) or len(scalar_bytes) != 32:
        return False
    val = int.from_bytes(scalar_bytes, "little")
    return 1 <= val < L_RISTRETTO


def scalar_from_bytes(scalar_bytes: bytes, *, allow_zero: bool = True) -> int:
    """Decode canonical 32-byte little-endian scalar `< L`, rejecting `>= L`."""
    if not isinstance(scalar_bytes, (bytes, bytearray, memoryview)) or len(scalar_bytes) != 32:
        raise RistrettoError(f"Expected 32-byte Ristretto255 scalar, got {len(scalar_bytes) if isinstance(scalar_bytes, (bytes, bytearray, memoryview)) else type(scalar_bytes)}")
    val = int.from_bytes(scalar_bytes, "little")
    if val >= L_RISTRETTO:
        raise RistrettoError("Non-canonical Ristretto255 scalar (>= L)")
    if not allow_zero and val == 0:
        raise RistrettoError("Zero scalar is not permitted in this context")
    return val


def scalar_to_bytes(scalar: int) -> bytes:
    """Encode integer `scalar` in `[0, L - 1]` as canonical 32-byte little-endian bytes."""
    if not isinstance(scalar, int) or isinstance(scalar, bool):
        raise RistrettoError("Scalar must be an integer")
    if not (0 <= scalar < L_RISTRETTO):
        raise RistrettoError("Scalar out of canonical range [0, L - 1]")
    return scalar.to_bytes(32, "little")


def scalar_reduce_64(uniform_64b: bytes) -> int:
    """Wide reduction of 64 uniform bytes (e.g. SHA-512) modulo `L`."""
    if len(uniform_64b) != 64:
        raise RistrettoError(f"Expected 64 bytes for wide scalar reduction, got {len(uniform_64b)}")
    return int.from_bytes(uniform_64b, "little") % L_RISTRETTO


def hash_to_scalar(domain: bytes, data: bytes, *, non_zero: bool = False) -> int:
    """Domain-separated SHA-512 wide hash into `Z_L`."""
    ctr = 0
    while True:
        h = hashlib.sha512()
        h.update(len(domain).to_bytes(2, "little"))
        h.update(domain)
        h.update(data)
        if ctr > 0:
            h.update(ctr.to_bytes(4, "little"))
        s = scalar_reduce_64(h.digest())
        if s != 0 or not non_zero:
            return s
        ctr += 1


# ---------------------------------------------------------------------------
# Low-Level Extended Twisted Edwards Coordinates (X : Y : Z : T), X*Y = Z*T
# ---------------------------------------------------------------------------

ExtCoords = Tuple[int, int, int, int]
_EXT_IDENTITY: ExtCoords = (0, 1, 1, 0)
_EXT_BASE: ExtCoords = (_BX, _BY, 1, _BT)


def _ext_add(p1: ExtCoords, p2: ExtCoords) -> ExtCoords:
    """Unified extended twisted Edwards addition for `a = -1` (Hisil et al. 2008)."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P_FIELD
    b = ((y1 + x1) * (y2 + x2)) % P_FIELD
    c = (t1 * TWO_D * t2) % P_FIELD
    d = (2 * z1 * z2) % P_FIELD
    e = (b - a) % P_FIELD
    f = (d - c) % P_FIELD
    g = (d + c) % P_FIELD
    h = (b + a) % P_FIELD
    return ((e * f) % P_FIELD, (g * h) % P_FIELD, (f * g) % P_FIELD, (e * h) % P_FIELD)


def _ext_double(pt: ExtCoords) -> ExtCoords:
    """Dedicated extended twisted Edwards doubling for `a = -1`."""
    x1, y1, z1, _ = pt
    a = (x1 * x1) % P_FIELD
    b = (y1 * y1) % P_FIELD
    c = (2 * z1 * z1) % P_FIELD
    d = (-a) % P_FIELD
    sum_xy = (x1 + y1) % P_FIELD
    e = (sum_xy * sum_xy - a - b) % P_FIELD
    g = (d + b) % P_FIELD
    f = (g - c) % P_FIELD
    h = (d - b) % P_FIELD
    return ((e * f) % P_FIELD, (g * h) % P_FIELD, (f * g) % P_FIELD, (e * h) % P_FIELD)


def _ext_neg(pt: ExtCoords) -> ExtCoords:
    x1, y1, z1, t1 = pt
    return ((-x1) % P_FIELD, y1, z1, (-t1) % P_FIELD)


def _ext_sub(p1: ExtCoords, p2: ExtCoords) -> ExtCoords:
    return _ext_add(p1, _ext_neg(p2))


def _ext_equal_ristretto(p1: ExtCoords, p2: ExtCoords) -> bool:
    """RFC 9496 Section 4.3.3 constant-formula equivalence check `(X1*Y2 == Y1*X2) or (Y1*Y2 == X1*X2)`."""
    x1, y1, _, _ = p1
    x2, y2, _, _ = p2
    return ((x1 * y2 - y1 * x2) % P_FIELD == 0) or ((y1 * y2 - x1 * x2) % P_FIELD == 0)


def _ext_encode(pt: ExtCoords) -> bytes:
    """RFC 9496 Section 4.3.2 ENCODE(P) -> canonical 32-byte string."""
    x0, y0, z0, t0 = pt
    u1 = ((z0 + y0) * (z0 - y0)) % P_FIELD
    u2 = (x0 * y0) % P_FIELD
    _, invsqrt = sqrt_ratio_m1(1, (u1 * u2 * u2) % P_FIELD)
    den1 = (invsqrt * u1) % P_FIELD
    den2 = (invsqrt * u2) % P_FIELD
    z_inv = (den1 * den2 * t0) % P_FIELD

    ix = (x0 * SQRT_M1) % P_FIELD
    iy = (y0 * SQRT_M1) % P_FIELD
    enchanted_denominator = (den1 * INVSQRT_A_MINUS_D) % P_FIELD

    rotate = _is_negative_fp((t0 * z_inv) % P_FIELD)
    if rotate:
        x = iy
        y = ix
        den_inv = enchanted_denominator
    else:
        x = x0
        y = y0
        den_inv = den2

    if _is_negative_fp((x * z_inv) % P_FIELD):
        y = (-y) % P_FIELD

    s = _abs_fp(((z0 - y) * den_inv) % P_FIELD)
    return s.to_bytes(32, "little")


def _ext_decode(raw32: bytes) -> ExtCoords:
    """RFC 9496 Section 4.3.1 DECODE(s) -> extended point, rejecting non-canonical bytes."""
    if not isinstance(raw32, (bytes, bytearray, memoryview)) or len(raw32) != 32:
        raise RistrettoError(f"Expected 32-byte Ristretto255 encoding, got {len(raw32) if isinstance(raw32, (bytes, bytearray, memoryview)) else type(raw32)}")
    b = bytes(raw32)
    s = int.from_bytes(b, "little")
    if s >= P_FIELD or _is_negative_fp(s):
        raise RistrettoError("Non-canonical Ristretto255 field encoding")

    ss = (s * s) % P_FIELD
    u1 = (1 - ss) % P_FIELD
    u2 = (1 + ss) % P_FIELD
    u2_sqr = (u2 * u2) % P_FIELD
    v = (-D_PARAM * (u1 * u1) - u2_sqr) % P_FIELD
    was_square, invsqrt = sqrt_ratio_m1(1, (v * u2_sqr) % P_FIELD)

    den_x = (invsqrt * u2) % P_FIELD
    den_y = (invsqrt * den_x * v) % P_FIELD

    x = _abs_fp((2 * s * den_x) % P_FIELD)
    y = (u1 * den_y) % P_FIELD
    t = (x * y) % P_FIELD

    if (not was_square) or _is_negative_fp(t) or y == 0:
        raise RistrettoError("Invalid Ristretto255 group element encoding")

    return (x, y, 1, t)


def _elligator_ristretto_flavor(r0_bytes_32: bytes) -> ExtCoords:
    """RFC 9496 Section 4.3.4 MAP(b) single-half Elligator-2 to Ristretto255."""
    r0 = int.from_bytes(r0_bytes_32, "little") & ((1 << 255) - 1)
    r0 %= P_FIELD
    r = (SQRT_M1 * r0 * r0) % P_FIELD
    ns = ((r + 1) * ONE_MINUS_D_SQ) % P_FIELD
    c = P_FIELD - 1
    v = ((c - r * D_PARAM) * (r + D_PARAM)) % P_FIELD

    was_square, s = sqrt_ratio_m1(ns, v)
    s_prime = (-_abs_fp((s * r0) % P_FIELD)) % P_FIELD
    if not was_square:
        s = s_prime
        c = r

    nt = (c * (r - 1) * D_MINUS_ONE_SQ - v) % P_FIELD
    w0 = (2 * s * v) % P_FIELD
    w1 = (nt * SQRT_AD_MINUS_ONE) % P_FIELD
    w2 = (1 - s * s) % P_FIELD
    w3 = (1 + s * s) % P_FIELD
    return ((w0 * w3) % P_FIELD, (w2 * w1) % P_FIELD, (w1 * w3) % P_FIELD, (w0 * w2) % P_FIELD)


def _ext_scalar_mul_window4(k: int, pt: ExtCoords) -> ExtCoords:
    """Fast 4-bit windowed scalar multiplication `k * pt` (`k mod L`)."""
    k %= L_RISTRETTO
    if k == 0 or _ext_equal_ristretto(pt, _EXT_IDENTITY):
        return _EXT_IDENTITY

    table: List[ExtCoords] = [_EXT_IDENTITY] * 16
    table[1] = pt
    table[2] = _ext_double(pt)
    for i in range(3, 16):
        table[i] = _ext_add(table[i - 1], pt)

    acc = _EXT_IDENTITY
    started = False
    # 256 bits -> 64 nibbles from MSB to LSB
    for shift in range(252, -4, -4):
        if started:
            acc = _ext_double(acc)
            acc = _ext_double(acc)
            acc = _ext_double(acc)
            acc = _ext_double(acc)
        nib = (k >> shift) & 0xF
        if nib:
            acc = table[nib] if not started else _ext_add(acc, table[nib])
            started = True
    return acc


def build_fixed_base_table(base_ext: ExtCoords) -> List[List[ExtCoords]]:
    """Precompute 64 windows of 4-bit multiples for O(64 additions, 0 doublings) fixed-base mul."""
    windows: List[List[ExtCoords]] = []
    cur = base_ext
    for _ in range(64):
        row: List[ExtCoords] = [_EXT_IDENTITY] * 16
        row[1] = cur
        row[2] = _ext_double(cur)
        for j in range(3, 16):
            row[j] = _ext_add(row[j - 1], cur)
        windows.append(row)
        # Advance cur by 2^4 = 16
        cur = _ext_double(row[8])
    return windows


def fixed_base_mul(k: int, windows: List[List[ExtCoords]]) -> ExtCoords:
    """Multiply using precomputed 64x16 fixed-base table."""
    k %= L_RISTRETTO
    if k == 0:
        return _EXT_IDENTITY
    acc = _EXT_IDENTITY
    first = True
    win_idx = 0
    while k > 0:
        nib = k & 0xF
        if nib:
            pt = windows[win_idx][nib]
            acc = pt if first else _ext_add(acc, pt)
            first = False
        k >>= 4
        win_idx += 1
    return acc


_BASE_WINDOWS: List[List[ExtCoords]] = build_fixed_base_table(_EXT_BASE)


# ---------------------------------------------------------------------------
# Public High-Level `RistrettoPoint` & Module API
# ---------------------------------------------------------------------------

class RistrettoPoint:
    """Immutable prime-order Ristretto255 group element."""

    __slots__ = ("_ext", "_cached_bytes")

    def __init__(self, ext: ExtCoords, _cached_bytes: bytes | None = None) -> None:
        self._ext = ext
        self._cached_bytes = _cached_bytes

    @classmethod
    def identity(cls) -> "RistrettoPoint":
        return _IDENTITY_POINT

    @classmethod
    def base(cls) -> "RistrettoPoint":
        return _BASE_POINT

    @classmethod
    def from_bytes(cls, raw32: bytes, *, reject_identity: bool = False) -> "RistrettoPoint":
        b = bytes(raw32)
        ext = _ext_decode(b)
        if reject_identity and b == IDENTITY_BYTES:
            raise RistrettoError("Identity Ristretto255 point is forbidden")
        return cls(ext, _cached_bytes=b)

    @classmethod
    def from_uniform_bytes(cls, raw64: bytes) -> "RistrettoPoint":
        if len(raw64) != 64:
            raise RistrettoError(f"Expected 64 uniform bytes, got {len(raw64)}")
        p0 = _elligator_ristretto_flavor(raw64[:32])
        p1 = _elligator_ristretto_flavor(raw64[32:64])
        return cls(_ext_add(p0, p1))

    def to_bytes(self) -> bytes:
        if self._cached_bytes is None:
            self._cached_bytes = _ext_encode(self._ext)
        return self._cached_bytes

    def encode(self) -> bytes:
        return self.to_bytes()

    def is_identity(self) -> bool:
        return _ext_equal_ristretto(self._ext, _EXT_IDENTITY)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, RistrettoPoint):
            return NotImplemented
        if self._cached_bytes is not None and other._cached_bytes is not None:
            return self._cached_bytes == other._cached_bytes
        return _ext_equal_ristretto(self._ext, other._ext)

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __add__(self, other: "RistrettoPoint") -> "RistrettoPoint":
        if not isinstance(other, RistrettoPoint):
            return NotImplemented
        return RistrettoPoint(_ext_add(self._ext, other._ext))

    def __sub__(self, other: "RistrettoPoint") -> "RistrettoPoint":
        if not isinstance(other, RistrettoPoint):
            return NotImplemented
        return RistrettoPoint(_ext_sub(self._ext, other._ext))

    def __neg__(self) -> "RistrettoPoint":
        return RistrettoPoint(_ext_neg(self._ext))

    def __rmul__(self, scalar: Union[int, bytes]) -> "RistrettoPoint":
        return scalar_mul(scalar, self)

    def __repr__(self) -> str:
        return f"RistrettoPoint({self.to_bytes().hex()})"


_IDENTITY_POINT = RistrettoPoint(_EXT_IDENTITY, _cached_bytes=IDENTITY_BYTES)
_BASE_POINT = RistrettoPoint(_EXT_BASE, _cached_bytes=_ext_encode(_EXT_BASE))
BASEPOINT_BYTES: bytes = _BASE_POINT.to_bytes()

# Independent nothing-up-my-sleeve Pedersen generator H (discrete log wrt G unknown)
_H_UNIFORM = hashlib.sha512(b"SP8DE_PARADICE_PEDERSEN_H_V2").digest()
PEDERSEN_H_POINT: RistrettoPoint = RistrettoPoint.from_uniform_bytes(_H_UNIFORM)
PEDERSEN_H_BYTES: bytes = PEDERSEN_H_POINT.to_bytes()
_PEDERSEN_H_WINDOWS: List[List[ExtCoords]] = build_fixed_base_table(PEDERSEN_H_POINT._ext)


def _coerce_point(pt: Union[RistrettoPoint, bytes], *, reject_identity: bool = False) -> RistrettoPoint:
    if isinstance(pt, RistrettoPoint):
        if reject_identity and pt.is_identity():
            raise RistrettoError("Identity Ristretto255 point is forbidden")
        return pt
    return RistrettoPoint.from_bytes(bytes(pt), reject_identity=reject_identity)


def _coerce_scalar(scalar: Union[int, bytes], *, allow_zero: bool = True) -> int:
    if isinstance(scalar, (bytes, bytearray, memoryview)):
        return scalar_from_bytes(bytes(scalar), allow_zero=allow_zero)
    if not isinstance(scalar, int) or isinstance(scalar, bool):
        raise RistrettoError("Scalar must be an int or canonical 32-byte buffer")
    if not (0 <= scalar < L_RISTRETTO):
        raise RistrettoError("Scalar out of canonical range [0, L - 1]")
    if not allow_zero and scalar == 0:
        raise RistrettoError("Zero scalar is forbidden")
    return scalar


def encode_point(pt: RistrettoPoint) -> bytes:
    """Encode `RistrettoPoint` to canonical 32-byte representation."""
    return pt.to_bytes()


def decode_point(raw32: bytes, *, reject_identity: bool = False) -> RistrettoPoint:
    """Decode canonical 32-byte Ristretto255 point, optionally rejecting identity."""
    return RistrettoPoint.from_bytes(raw32, reject_identity=reject_identity)


def is_canonical_point(raw32: bytes, *, allow_identity: bool = True) -> bool:
    """Return True iff `raw32` is a valid canonical 32-byte Ristretto255 encoding."""
    try:
        pt = RistrettoPoint.from_bytes(raw32, reject_identity=not allow_identity)
        return pt.to_bytes() == bytes(raw32)
    except RistrettoError:
        return False


def is_non_identity_point(raw32: bytes) -> bool:
    """Return True iff `raw32` is a valid canonical non-identity Ristretto255 point."""
    return is_canonical_point(raw32, allow_identity=False)


def point_add(p1: Union[RistrettoPoint, bytes], p2: Union[RistrettoPoint, bytes]) -> RistrettoPoint:
    return _coerce_point(p1) + _coerce_point(p2)


def point_sub(p1: Union[RistrettoPoint, bytes], p2: Union[RistrettoPoint, bytes]) -> RistrettoPoint:
    return _coerce_point(p1) - _coerce_point(p2)


def point_neg(pt: Union[RistrettoPoint, bytes]) -> RistrettoPoint:
    return -_coerce_point(pt)


def scalar_mul_base(scalar: Union[int, bytes]) -> RistrettoPoint:
    """Compute `scalar * G` using precomputed fixed-base windows."""
    k = _coerce_scalar(scalar, allow_zero=True)
    return RistrettoPoint(fixed_base_mul(k, _BASE_WINDOWS))


def pedersen_commit(value_scalar: Union[int, bytes], blind_scalar: Union[int, bytes]) -> RistrettoPoint:
    """Compute `v * G + b * H` using dual precomputed fixed-base windows."""
    v = _coerce_scalar(value_scalar, allow_zero=True)
    b = _coerce_scalar(blind_scalar, allow_zero=True)
    p_v = fixed_base_mul(v, _BASE_WINDOWS)
    p_b = fixed_base_mul(b, _PEDERSEN_H_WINDOWS)
    return RistrettoPoint(_ext_add(p_v, p_b))


def scalar_mul_pedersen_h(scalar: Union[int, bytes]) -> RistrettoPoint:
    """Compute `scalar * H` using precomputed fixed-base windows."""
    k = _coerce_scalar(scalar, allow_zero=True)
    return RistrettoPoint(fixed_base_mul(k, _PEDERSEN_H_WINDOWS))


def scalar_mul(
    scalar: Union[int, bytes],
    pt: Union[RistrettoPoint, bytes, None] = None,
) -> RistrettoPoint:
    """Compute `scalar * pt` (defaults to `scalar * G` if `pt` is None)."""
    k = _coerce_scalar(scalar, allow_zero=True)
    if pt is None:
        return RistrettoPoint(fixed_base_mul(k, _BASE_WINDOWS))
    target = _coerce_point(pt)
    if target == _BASE_POINT:
        return RistrettoPoint(fixed_base_mul(k, _BASE_WINDOWS))
    if target == PEDERSEN_H_POINT:
        return RistrettoPoint(fixed_base_mul(k, _PEDERSEN_H_WINDOWS))
    return RistrettoPoint(_ext_scalar_mul_window4(k, target._ext))


def hash_to_ristretto255(domain: bytes, data: bytes) -> RistrettoPoint:
    """Domain-separated SHA-512 -> Elligator-2 `HashToRistretto255`."""
    h = hashlib.sha512()
    h.update(len(domain).to_bytes(2, "little"))
    h.update(domain)
    h.update(data)
    return RistrettoPoint.from_uniform_bytes(h.digest())


# Precomputed 52-card canonical Ristretto255 embeddings M_c = HashToRistretto255("SP8DE_CARD_V2", uint8(c))
CARD_POINTS_52: Tuple[RistrettoPoint, ...] = tuple(
    hash_to_ristretto255(b"SP8DE_CARD_V2", bytes([c])) for c in range(52)
)
CARD_BYTES_TO_ID: dict[bytes, int] = {pt.to_bytes(): cid for cid, pt in enumerate(CARD_POINTS_52)}


def card_to_point(card_id: int) -> RistrettoPoint:
    """Map canonical card ID `0..51` to its non-identity Ristretto255 group element."""
    if not (0 <= card_id < 52):
        raise RistrettoError(f"Card ID out of range [0..51]: {card_id}")
    return CARD_POINTS_52[card_id]


def point_to_card(pt: Union[RistrettoPoint, bytes]) -> int:
    """Lookup card ID `0..51` from a decrypted Ristretto255 point."""
    b = pt.to_bytes() if isinstance(pt, RistrettoPoint) else bytes(pt)
    cid = CARD_BYTES_TO_ID.get(b)
    if cid is None:
        raise RistrettoError("Point does not correspond to any canonical SP8DE_CARD_V2 card")
    return cid
