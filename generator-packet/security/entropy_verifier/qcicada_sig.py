"""QCicada Hardware Certificate, NIST P-256 (`R1`) Verifier & Anti-Replay Gate.

Implements Gate 1 (`G_sig`) and Gate 2 (`G_replay`) per:
  - `artifacts/security/audit-ir-plan.md` §§6.2–6.3 (`SEC-01`, `SEC-07`)
  - `artifacts/contracts/qrng-pricing.md` §5.2 (`submitframe`, `reggenerator`)

Key properties:
  1. Canonical 72-byte QCicada certificate payload (`<HBBI` + 64B raw `X||Y`):
       `struct.pack("<HBBI", 0, hwrev_maj, hwrev_min, serial_le32) + pubkey_64b`
     Explicitly rejects non-zero `reserved` bytes, `<HHI` endian-mismatched
     headers (`SEC-07`), and off-curve / infinity P-256 points.
  2. Dual-backend NIST P-256 (`secp256r1` / EOSIO `R1`) ECDSA-SHA256 verification:
     uses `cryptography` when installed and provides a complete pure-Python
     Jacobian-coordinate P-256 scalar-multiplication fallback so verification
     works 100% offline with zero external dependencies.
  3. Canonical low-S signature enforcement (`1 <= s <= N // 2`) preventing
     ECDSA malleability, plus pure-Python RIPEMD-160 + Base58 codecs for EOSIO
     `PUB_R1_...` and `SIG_R1_...` formats (immune to Ubuntu 22.04 OpenSSL 3.x
     `rmd160` provider gaps).
  4. 256-bit (`32`-byte) quantum frame anti-replay detector combining strict
     per-generator `seq_num` monotonicity, an exact sliding window ring buffer
     (default 16,384 digests matching on-chain `recentdigests`), and a multi-hash
     SHA-256 Bloom filter.
"""

from __future__ import annotations

import collections
import dataclasses
import hashlib
import hmac
import secrets
import struct
from typing import Literal

try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
    from cryptography.hazmat.primitives import hashes as _crypto_hashes
    from cryptography.hazmat.primitives.asymmetric import ec as _crypto_ec
    from cryptography.hazmat.primitives.asymmetric import utils as _crypto_utils

    HAS_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover - fallback exercised explicitly via backend="pure_python"
    HAS_CRYPTOGRAPHY = False


# ---------------------------------------------------------------------------
# NIST P-256 (`secp256r1` / `prime256v1` / EOSIO `R1`) Domain Parameters
# ---------------------------------------------------------------------------
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_HALF_N = P256_N // 2
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

CANONICAL_CERT_STRUCT = struct.Struct("<HBBI")
CANONICAL_CERT_LEN = 72  # 8B `<HBBI` header + 64B uncompressed X||Y pubkey
QUANTUM_FRAME_BYTES = 32  # 256-bit signed quantum frame (16 x 16-bit pool values)

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}


# ---------------------------------------------------------------------------
# Pure-Python RIPEMD-160 & Base58 (Ubuntu 22.04 OpenSSL 3.x safe)
# ---------------------------------------------------------------------------
def _rol32(val: int, bits: int) -> int:
    return ((val << bits) | (val >> (32 - bits))) & 0xFFFFFFFF


def ripemd160(data: bytes) -> bytes:
    """Pure-Python RIPEMD-160 digest (independent of OpenSSL legacy provider)."""
    rl = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
        3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
        1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
        4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
    ]
    rr = [
        5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
        6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
        15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
        8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
        12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
    ]
    sl = [
        11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
        7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
        11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
        11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
        9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
    ]
    sr = [
        8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
        9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
        9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
        15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
        8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
    ]
    kl = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    kr = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]

    def f(j: int, x: int, y: int, z: int) -> int:
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | ((~x & 0xFFFFFFFF) & z)
        if j < 48:
            return (x | (~y & 0xFFFFFFFF)) ^ z
        if j < 64:
            return (x & z) | (y & (~z & 0xFFFFFFFF))
        return x ^ (y | (~z & 0xFFFFFFFF))

    msg_len = len(data)
    bit_len = (msg_len * 8) & 0xFFFFFFFFFFFFFFFF
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0x00)
    padded.extend(struct.pack("<Q", bit_len))

    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0

    for offset in range(0, len(padded), 64):
        x = struct.unpack_from("<16I", padded, offset)
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            rnd = j // 16
            tl = (al + f(j, bl, cl, dl) + x[rl[j]] + kl[rnd]) & 0xFFFFFFFF
            tl = (_rol32(tl, sl[j]) + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, _rol32(cl, 10), bl, tl

            tr = (ar + f(79 - j, br, cr, dr) + x[rr[j]] + kr[rnd]) & 0xFFFFFFFF
            tr = (_rol32(tr, sr[j]) + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, _rol32(cr, 10), br, tr

        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t

    return struct.pack("<5I", h0, h1, h2, h3, h4)


def base58_encode(raw: bytes) -> str:
    num = int.from_bytes(raw, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_BASE58_ALPHABET[rem])
    leading_zeros = len(raw) - len(raw.lstrip(b"\x00"))
    return ("1" * leading_zeros) + "".join(reversed(chars))


def base58_decode(encoded: str) -> bytes:
    num = 0
    for ch in encoded:
        if ch not in _BASE58_INDEX:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + _BASE58_INDEX[ch]
    leading_ones = len(encoded) - len(encoded.lstrip("1"))
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    return (b"\x00" * leading_ones) + body


# ---------------------------------------------------------------------------
# Pure-Python Jacobian Elliptic Curve Math on NIST P-256 (`secp256r1`)
# ---------------------------------------------------------------------------
def is_valid_p256_point(x: int, y: int) -> bool:
    """Verify `(x, y)` lies strictly on NIST P-256 and is not at infinity."""
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    lhs = (y * y) % P256_P
    rhs = (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P
    return lhs == rhs


def _decompress_p256_point(compressed_33b: bytes) -> tuple[int, int]:
    if len(compressed_33b) != 33 or compressed_33b[0] not in (0x02, 0x03):
        raise ValueError("Invalid compressed SEC1 P-256 public key")
    x = int.from_bytes(compressed_33b[1:], "big")
    if x >= P256_P:
        raise ValueError("P-256 X coordinate exceeds field prime")
    rhs = (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P
    # P256_P % 4 == 3, so modular square root is rhs^((p + 1) // 4) mod p
    y = pow(rhs, (P256_P + 1) // 4, P256_P)
    if (y * y) % P256_P != rhs:
        raise ValueError("Compressed X coordinate is not on NIST P-256")
    if (y & 1) != (compressed_33b[0] & 1):
        y = P256_P - y
    return x, y


def _jacobian_double(p: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p
    if z1 == 0 or y1 == 0:
        return (1, 1, 0)
    z2 = (z1 * z1) % P256_P
    # Since a = -3 mod p: 3*X1^2 + a*Z1^4 = 3*(X1 - Z1^2)*(X1 + Z1^2)
    m = (3 * (x1 - z2) * (x1 + z2)) % P256_P
    y2 = (y1 * y1) % P256_P
    s = (4 * x1 * y2) % P256_P
    x3 = (m * m - 2 * s) % P256_P
    y4 = (y2 * y2) % P256_P
    y3 = (m * (s - x3) - 8 * y4) % P256_P
    z3 = (2 * y1 * z1) % P256_P
    return (x3, y3, z3)


def _jacobian_add(p: tuple[int, int, int], q: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p
    x2, y2, z2 = q
    if z1 == 0:
        return q
    if z2 == 0:
        return p
    z1_sq = (z1 * z1) % P256_P
    z2_sq = (z2 * z2) % P256_P
    u1 = (x1 * z2_sq) % P256_P
    u2 = (x2 * z1_sq) % P256_P
    s1 = (y1 * z2 * z2_sq) % P256_P
    s2 = (y2 * z1 * z1_sq) % P256_P
    if u1 == u2:
        if s1 != s2:
            return (1, 1, 0)
        return _jacobian_double(p)
    h = (u2 - u1) % P256_P
    r = (s2 - s1) % P256_P
    h2 = (h * h) % P256_P
    h3 = (h * h2) % P256_P
    u1_h2 = (u1 * h2) % P256_P
    x3 = (r * r - h3 - 2 * u1_h2) % P256_P
    y3 = (r * (u1_h2 - x3) - s1 * h3) % P256_P
    z3 = (h * z1 * z2) % P256_P
    return (x3, y3, z3)


def p256_scalar_mul(k: int, point: tuple[int, int] = (P256_GX, P256_GY)) -> tuple[int, int] | None:
    """Compute `k * point` on NIST P-256 using Jacobian double-and-add."""
    k = k % P256_N
    if k == 0:
        return None
    acc: tuple[int, int, int] = (1, 1, 0)
    addend: tuple[int, int, int] = (point[0], point[1], 1)
    while k > 0:
        if k & 1:
            acc = _jacobian_add(acc, addend)
        addend = _jacobian_double(addend)
        k >>= 1
    if acc[2] == 0:
        return None
    z_inv = pow(acc[2], P256_P - 2, P256_P)
    z_inv2 = (z_inv * z_inv) % P256_P
    z_inv3 = (z_inv2 * z_inv) % P256_P
    return ((acc[0] * z_inv2) % P256_P, (acc[1] * z_inv3) % P256_P)


def _pure_python_verify_p256_digest(
    pubkey_xy: tuple[int, int],
    digest_32b: bytes,
    r: int,
    s: int,
) -> bool:
    if len(digest_32b) != 32:
        return False
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    if not is_valid_p256_point(*pubkey_xy):
        return False
    e = int.from_bytes(digest_32b, "big")
    w = pow(s, P256_N - 2, P256_N)
    u1 = (e * w) % P256_N
    u2 = (r * w) % P256_N
    p1 = p256_scalar_mul(u1, (P256_GX, P256_GY))
    p2 = p256_scalar_mul(u2, pubkey_xy)
    if p1 is None and p2 is None:
        return False
    if p1 is None:
        pt = p2
    elif p2 is None:
        pt = p1
    else:
        jac = _jacobian_add((p1[0], p1[1], 1), (p2[0], p2[1], 1))
        if jac[2] == 0:
            return False
        z_inv = pow(jac[2], P256_P - 2, P256_P)
        x_aff = (jac[0] * z_inv * z_inv) % P256_P
        pt = (x_aff, 0)
    assert pt is not None
    return (pt[0] % P256_N) == r


# ---------------------------------------------------------------------------
# Public Key & Signature Encoding Helpers (`raw64`, SEC1, `PUB_R1_`, `SIG_R1_`)
# ---------------------------------------------------------------------------
def parse_p256_pubkey(pubkey: bytes | str) -> tuple[int, int]:
    """Parse raw 64B (`X||Y`), 65B (`0x04||X||Y`), 33B compressed, or `PUB_R1_` key."""
    if isinstance(pubkey, str):
        text = pubkey.strip()
        if text.startswith("PUB_R1_"):
            decoded = base58_decode(text[len("PUB_R1_") :])
            if len(decoded) != 37:
                raise ValueError(f"Invalid PUB_R1_ decoded length: {len(decoded)}")
            body, checksum = decoded[:33], decoded[33:]
            expected = ripemd160(body + b"R1")[:4]
            if checksum != expected:
                raise ValueError("PUB_R1_ RIPEMD-160 checksum mismatch")
            x, y = _decompress_p256_point(body)
        else:
            raw = bytes.fromhex(text)
            return parse_p256_pubkey(raw)
    elif isinstance(pubkey, (bytes, bytearray, memoryview)):
        raw_b = bytes(pubkey)
        if len(raw_b) == 64:
            x = int.from_bytes(raw_b[:32], "big")
            y = int.from_bytes(raw_b[32:], "big")
        elif len(raw_b) == 65 and raw_b[0] == 0x04:
            x = int.from_bytes(raw_b[1:33], "big")
            y = int.from_bytes(raw_b[33:65], "big")
        elif len(raw_b) == 33 and raw_b[0] in (0x02, 0x03):
            x, y = _decompress_p256_point(raw_b)
        else:
            raise ValueError(f"Unsupported P-256 public key byte length: {len(raw_b)}")
    else:
        raise TypeError(f"Unsupported public key type: {type(pubkey)!r}")

    if not is_valid_p256_point(x, y):
        raise ValueError("Public key coordinates do not lie on NIST P-256 curve")
    return x, y


def pubkey_xy_to_raw64(x: int, y: int) -> bytes:
    if not is_valid_p256_point(x, y):
        raise ValueError("Point is not on NIST P-256")
    return x.to_bytes(32, "big") + y.to_bytes(32, "big")


def pubkey_raw64_to_eos_r1(pubkey_64b: bytes) -> str:
    """Encode 64-byte raw `X||Y` QCicada public key as canonical EOSIO `PUB_R1_...`."""
    x, y = parse_p256_pubkey(pubkey_64b)
    prefix = b"\x02" if (y % 2 == 0) else b"\x03"
    compressed = prefix + x.to_bytes(32, "big")
    checksum = ripemd160(compressed + b"R1")[:4]
    return "PUB_R1_" + base58_encode(compressed + checksum)


def sig_raw64_to_eos_r1(sig_64b: bytes, rec_id: int = 31) -> str:
    """Encode 64-byte raw `r||s` P-256 signature as EOSIO `SIG_R1_...`."""
    if len(sig_64b) != 64:
        raise ValueError("Raw P-256 signature must be 64 bytes (r_32 || s_32)")
    compact = bytes([rec_id & 0xFF]) + bytes(sig_64b)
    checksum = ripemd160(compact + b"R1")[:4]
    return "SIG_R1_" + base58_encode(compact + checksum)


def parse_p256_signature(signature: bytes | str) -> tuple[int, int]:
    """Parse 64B raw (`r||s`), 65B compact (`hdr||r||s`), or EOSIO `SIG_R1_...`."""
    if isinstance(signature, str):
        text = signature.strip()
        if text.startswith("SIG_R1_"):
            decoded = base58_decode(text[len("SIG_R1_") :])
            if len(decoded) != 69:
                raise ValueError(f"Invalid SIG_R1_ decoded length: {len(decoded)}")
            body, checksum = decoded[:65], decoded[65:]
            expected = ripemd160(body + b"R1")[:4]
            if checksum != expected:
                raise ValueError("SIG_R1_ RIPEMD-160 checksum mismatch")
            r = int.from_bytes(body[1:33], "big")
            s = int.from_bytes(body[33:65], "big")
            return r, s
        return parse_p256_signature(bytes.fromhex(text))

    raw = bytes(signature)
    if len(raw) == 64:
        return int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    if len(raw) == 65:
        return int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:65], "big")
    raise ValueError(f"Unsupported P-256 signature length: {len(raw)}")


def verify_p256_signature(
    pubkey: bytes | str,
    message_or_digest: bytes,
    signature: bytes | str,
    *,
    prehashed: bool = False,
    enforce_low_s: bool = True,
    backend: Literal["auto", "cryptography", "pure_python"] = "auto",
) -> bool:
    """Verify an ECDSA-P256-SHA256 signature with canonical low-S enforcement."""
    try:
        x, y = parse_p256_pubkey(pubkey)
        r, s = parse_p256_signature(signature)
    except (ValueError, TypeError):
        return False

    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    if enforce_low_s and s > P256_HALF_N:
        return False

    digest = bytes(message_or_digest) if prehashed else hashlib.sha256(message_or_digest).digest()
    if len(digest) != 32:
        return False

    use_crypto = (backend == "cryptography") or (backend == "auto" and HAS_CRYPTOGRAPHY)
    if use_crypto:
        if not HAS_CRYPTOGRAPHY:
            raise RuntimeError("cryptography backend requested, but package is unavailable")
        try:
            pub_nums = _crypto_ec.EllipticCurvePublicNumbers(x, y, _crypto_ec.SECP256R1())
            pub_obj = pub_nums.public_key()
            der_sig = _crypto_utils.encode_dss_signature(r, s)
            pub_obj.verify(
                der_sig,
                digest,
                _crypto_ec.ECDSA(_crypto_utils.Prehashed(_crypto_hashes.SHA256())),
            )
            return True
        except (_CryptoInvalidSignature, ValueError):
            return False

    return _pure_python_verify_p256_digest((x, y), digest, r, s)


# ---------------------------------------------------------------------------
# Ephemeral In-RAM Test Keypair & RFC-6979 Signer (Zero Persistence by Design)
# ---------------------------------------------------------------------------
class EphemeralP256Signer:
    """In-memory-only NIST P-256 signer for self-tests and offline simulations.

    Scalar material exists strictly inside an opaque Python int in RAM for the
    lifetime of the instance and cannot be serialized or exported.
    """

    __slots__ = ("_d", "_pub_xy", "_force_pure_python", "_crypto_priv")

    def __init__(self, *, force_pure_python: bool = False) -> None:
        self._d = secrets.randbelow(P256_N - 1) + 1
        self._force_pure_python = force_pure_python
        if HAS_CRYPTOGRAPHY and not force_pure_python:
            priv_obj = _crypto_ec.derive_private_key(self._d, _crypto_ec.SECP256R1())
            nums = priv_obj.public_key().public_numbers()
            self._pub_xy = (nums.x, nums.y)
            self._crypto_priv = priv_obj
        else:
            pt = p256_scalar_mul(self._d, (P256_GX, P256_GY))
            assert pt is not None
            self._pub_xy = pt
            self._crypto_priv = None

    @property
    def public_key_raw64(self) -> bytes:
        return pubkey_xy_to_raw64(*self._pub_xy)

    @property
    def public_key_eos_r1(self) -> str:
        return pubkey_raw64_to_eos_r1(self.public_key_raw64)

    def sign(self, message: bytes, *, prehashed: bool = False, canonical_low_s: bool = True) -> bytes:
        """Sign `message` (or 32B digest) returning canonical 64-byte `r_32 || s_32`."""
        digest = bytes(message) if prehashed else hashlib.sha256(message).digest()
        if len(digest) != 32:
            raise ValueError("Prehashed digest must be 32 bytes")
        if self._crypto_priv is not None and not self._force_pure_python:
            der_sig = self._crypto_priv.sign(
                digest,
                _crypto_ec.ECDSA(_crypto_utils.Prehashed(_crypto_hashes.SHA256())),
            )
            r, s = _crypto_utils.decode_dss_signature(der_sig)
            if canonical_low_s and s > P256_HALF_N:
                s = P256_N - s
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        e = int.from_bytes(digest, "big")
        # RFC 6979 deterministic nonce generation over HMAC-SHA256
        x_bytes = self._d.to_bytes(32, "big")
        v = b"\x01" * 32
        k_mac = b"\x00" * 32
        k_mac = hmac.new(k_mac, v + b"\x00" + x_bytes + digest, hashlib.sha256).digest()
        v = hmac.new(k_mac, v, hashlib.sha256).digest()
        k_mac = hmac.new(k_mac, v + b"\x01" + x_bytes + digest, hashlib.sha256).digest()
        v = hmac.new(k_mac, v, hashlib.sha256).digest()
        while True:
            v = hmac.new(k_mac, v, hashlib.sha256).digest()
            k_cand = int.from_bytes(v, "big")
            if 1 <= k_cand < P256_N:
                pt = p256_scalar_mul(k_cand, (P256_GX, P256_GY))
                if pt is not None:
                    r = pt[0] % P256_N
                    if r != 0:
                        s = (pow(k_cand, P256_N - 2, P256_N) * (e + r * self._d)) % P256_N
                        if s != 0:
                            if canonical_low_s and s > P256_HALF_N:
                                s = P256_N - s
                            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
            k_mac = hmac.new(k_mac, v + b"\x00", hashlib.sha256).digest()
            v = hmac.new(k_mac, v, hashlib.sha256).digest()

    def __repr__(self) -> str:
        return f"<EphemeralP256Signer pub={self.public_key_eos_r1}>"


# ---------------------------------------------------------------------------
# Canonical `<HBBI` QCicada Device Certificate Parser & Verifier (`SEC-07`)
# ---------------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class QCicadaCertificate:
    reserved: int
    hwrev_maj: int
    hwrev_min: int
    serial_number: int
    device_auth_pubkey: bytes  # 64B raw X_32 || Y_32
    eos_pubkey_r1: str
    canonical_payload: bytes  # 72B `<HBBI` + 64B pubkey


def pack_canonical_cert_payload(
    hwrev_maj: int,
    hwrev_min: int,
    serial_number: int,
    device_auth_pubkey: bytes,
    *,
    reserved: int = 0,
) -> bytes:
    """Pack the canonical 72-byte `<HBBI` QCicada certificate message (`SEC-07`)."""
    if reserved != 0:
        raise ValueError(f"Canonical QCicada cert reserved field must be 0, got {reserved}")
    if not (1 <= hwrev_maj <= 255):
        raise ValueError(f"Invalid hardware major revision {hwrev_maj} (must be 1..255)")
    if not (0 <= hwrev_min <= 255):
        raise ValueError(f"Invalid hardware minor revision {hwrev_min} (must be 0..255)")
    if not (1 <= serial_number <= 0xFFFFFFFF):
        raise ValueError(f"Invalid 32-bit device serial number {serial_number}")
    if len(device_auth_pubkey) != 64:
        raise ValueError(f"device_auth_pubkey must be 64 raw bytes, got {len(device_auth_pubkey)}")
    parse_p256_pubkey(device_auth_pubkey)
    header = CANONICAL_CERT_STRUCT.pack(reserved, hwrev_maj, hwrev_min, serial_number)
    return header + bytes(device_auth_pubkey)


def parse_canonical_cert_payload(payload: bytes) -> QCicadaCertificate:
    """Parse & validate a 72-byte canonical `<HBBI` QCicada certificate payload.

    Explicitly catches `<HHI` endian-mismatched certificates (`SEC-07`), where
    packing `(maj << 8) | min` (e.g. `0x0100`) as little-endian `uint16` places
    `0x00` in `hwrev_maj` (`byte[2] == 0`).
    """
    raw = bytes(payload)
    if len(raw) != CANONICAL_CERT_LEN:
        raise ValueError(
            f"QCicada certificate payload must be {CANONICAL_CERT_LEN} bytes, got {len(raw)}"
        )
    reserved, hwrev_maj, hwrev_min, serial_number = CANONICAL_CERT_STRUCT.unpack(raw[:8])
    if reserved != 0:
        raise ValueError(f"Non-zero reserved field in QCicada cert header: {reserved:#06x}")
    if hwrev_maj == 0:
        raise ValueError(
            "Invalid hwrev_maj == 0 in QCicada certificate (indicates legacy <HHI endian mismatch SEC-07)"
        )
    if serial_number == 0:
        raise ValueError("Invalid serial_number == 0 in QCicada certificate")
    pubkey_64b = raw[8:72]
    eos_r1 = pubkey_raw64_to_eos_r1(pubkey_64b)
    return QCicadaCertificate(
        reserved=reserved,
        hwrev_maj=hwrev_maj,
        hwrev_min=hwrev_min,
        serial_number=serial_number,
        device_auth_pubkey=pubkey_64b,
        eos_pubkey_r1=eos_r1,
        canonical_payload=raw,
    )


def verify_device_certificate(
    cert_payload: bytes,
    dev_cert_sig: bytes | str,
    root_ca_pubkey: bytes | str,
    *,
    backend: Literal["auto", "cryptography", "pure_python"] = "auto",
) -> tuple[bool, QCicadaCertificate | None, str]:
    """Parse canonical `<HBBI` cert payload and verify Root CA P-256 signature."""
    try:
        parsed = parse_canonical_cert_payload(cert_payload)
    except ValueError as exc:
        return False, None, f"cert_parse_error: {exc}"

    ok = verify_p256_signature(
        root_ca_pubkey,
        parsed.canonical_payload,
        dev_cert_sig,
        prehashed=False,
        enforce_low_s=True,
        backend=backend,
    )
    if not ok:
        return False, None, "cert_ca_signature_invalid"
    return True, parsed, "ok"


# ---------------------------------------------------------------------------
# Gate 2 — 256-Bit Sliding Window + Multi-Hash Bloom Anti-Replay Detector
# ---------------------------------------------------------------------------
class BloomFilter:
    """Memory-compact SHA-256 double-hashing Bloom filter for 256-bit frame digests."""

    def __init__(self, num_bits: int = 1 << 20, num_hashes: int = 7) -> None:
        if num_bits <= 0 or (num_bits & (num_bits - 1)) != 0:
            raise ValueError("num_bits must be a positive power of two")
        if num_hashes < 1:
            raise ValueError("num_hashes must be >= 1")
        self.num_bits = num_bits
        self.num_hashes = num_hashes
        self._mask = num_bits - 1
        self._words = bytearray(num_bits // 8)
        self.items_added = 0

    def _probe_indices(self, item: bytes) -> list[int]:
        digest = item if len(item) == 32 else hashlib.sha256(item).digest()
        h1, h2, h3, _ = struct.unpack(">4Q", digest)
        step = (h2 | 1) ^ h3  # Always odd -> coprime to 2^k bit array
        return [(h1 + i * step) & self._mask for i in range(self.num_hashes)]

    def might_contain(self, item: bytes) -> bool:
        for idx in self._probe_indices(item):
            if not (self._words[idx >> 3] & (1 << (idx & 7))):
                return False
        return True

    def add(self, item: bytes) -> None:
        for idx in self._probe_indices(item):
            self._words[idx >> 3] |= 1 << (idx & 7)
        self.items_added += 1


@dataclasses.dataclass(frozen=True)
class ReplayCheckResult:
    passed: bool
    reason: str
    frame_digest_hex: str
    sig_digest_hex: str


class AntiReplayDetector:
    """Gate 2 anti-replay engine for 256-bit (`32`-byte) QCicada quantum frames.

    Combines:
      1. Mandatory 32-byte (`256`-bit) frame size check (rejects legacy 2-byte
         dictionary-precomputable reads).
      2. Strict per-generator monotonic `seq_num > last_seq_num[owner]`.
      3. Exact sliding ring buffer (`window_size = 16,384` matching `quant.random`
         `recentdigests`) + multi-hash `BloomFilter` + exact archive digest set
         so neither short-term nor long-horizon replays can ever pass undetected.
    """

    def __init__(
        self,
        window_size: int = 16_384,
        bloom_bits: int = 1 << 20,
        bloom_hashes: int = 7,
        retain_exact_archive: bool = True,
    ) -> None:
        self.window_size = window_size
        self.retain_exact_archive = retain_exact_archive
        self._last_seq: dict[str, int] = {}
        self._sliding_queue: collections.deque[bytes] = collections.deque()
        self._sliding_set: set[bytes] = set()
        self._sig_set: set[bytes] = set()
        self._archive_set: set[bytes] = set()
        self.bloom = BloomFilter(num_bits=bloom_bits, num_hashes=bloom_hashes)

    def last_seq_num(self, owner: str) -> int:
        return self._last_seq.get(owner, 0)

    def check_and_record(
        self,
        owner: str,
        seq_num: int,
        raw_frame: bytes,
        signature: bytes | str,
    ) -> ReplayCheckResult:
        sig_bytes = signature.encode("ascii") if isinstance(signature, str) else bytes(signature)
        frame_digest = hashlib.sha256(raw_frame).digest()
        sig_digest = hashlib.sha256(sig_bytes).digest()

        if len(raw_frame) < QUANTUM_FRAME_BYTES:
            return ReplayCheckResult(
                passed=False,
                reason=f"frame_too_short:{len(raw_frame)}B<{QUANTUM_FRAME_BYTES}B",
                frame_digest_hex=frame_digest.hex(),
                sig_digest_hex=sig_digest.hex(),
            )

        prev_seq = self._last_seq.get(owner, 0)
        if seq_num <= prev_seq:
            return ReplayCheckResult(
                passed=False,
                reason=f"non_monotonic_seq:{seq_num}<={prev_seq}",
                frame_digest_hex=frame_digest.hex(),
                sig_digest_hex=sig_digest.hex(),
            )

        if frame_digest in self._sliding_set:
            return ReplayCheckResult(
                passed=False,
                reason="duplicate_frame_digest_sliding_window",
                frame_digest_hex=frame_digest.hex(),
                sig_digest_hex=sig_digest.hex(),
            )

        if self.bloom.might_contain(frame_digest):
            if not self.retain_exact_archive or frame_digest in self._archive_set:
                return ReplayCheckResult(
                    passed=False,
                    reason="duplicate_frame_digest_bloom_archive",
                    frame_digest_hex=frame_digest.hex(),
                    sig_digest_hex=sig_digest.hex(),
                )

        if sig_digest in self._sig_set:
            return ReplayCheckResult(
                passed=False,
                reason="duplicate_hardware_signature",
                frame_digest_hex=frame_digest.hex(),
                sig_digest_hex=sig_digest.hex(),
            )

        # Admit frame and advance generator sequence state
        self._last_seq[owner] = seq_num
        if len(self._sliding_queue) >= self.window_size:
            evicted = self._sliding_queue.popleft()
            self._sliding_set.discard(evicted)
        self._sliding_queue.append(frame_digest)
        self._sliding_set.add(frame_digest)
        self.bloom.add(frame_digest)
        if self.retain_exact_archive:
            self._archive_set.add(frame_digest)
        self._sig_set.add(sig_digest)

        return ReplayCheckResult(
            passed=True,
            reason="ok",
            frame_digest_hex=frame_digest.hex(),
            sig_digest_hex=sig_digest.hex(),
        )
