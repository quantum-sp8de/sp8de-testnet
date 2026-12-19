"""`SP8DE_PARADICE_AEAD_V2` Authenticated Encryption (`crypto/paradice_zk/aead_v2.py`).

Implements `01_BACKEND_BLOCKCHAIN_ARCHITECTURE.md` Section 5.3:
  - Authenticated Encryption with Associated Data via RFC 8439 `ChaCha20Poly1305`
    from `cryptography.hazmat.primitives.ciphers.aead`.
  - Domain-separated key & nonce derivation via `HKDF-SHA256` (`b"SP8DE_PARADICE_AEAD_V2"`).
  - Tamper-evident 16-byte Poly1305 authentication tag rejecting any bit-flip in
    ciphertext, tag, nonce, key, or AAD.
"""

from __future__ import annotations

import os
import struct
from typing import NamedTuple, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

AEAD_DOMAIN_V2: bytes = b"SP8DE_PARADICE_AEAD_V2"
AEAD_VERSION_BYTE: int = 0x02
POLY1305_TAG_BYTES: int = 16
CHACHA20_KEY_BYTES: int = 32
CHACHA20_NONCE_BYTES: int = 12


class AEADError(ValueError):
    """Base exception for `SP8DE_PARADICE_AEAD_V2` errors."""


class AEADTamperError(AEADError):
    """Raised when Poly1305 tag verification or envelope header validation fails."""


class DerivedAEADMaterial(NamedTuple):
    key_32b: bytes
    nonce_12b: bytes
    aad: bytes


def build_paradice_aad(
    *,
    hand_id: int,
    seat_index: int,
    slot_index: int = 0,
    state_seq: int = 0,
    extra_context: bytes = b"",
) -> bytes:
    """Construct canonical `SP8DE_PARADICE_AEAD_V2` AAD buffer."""
    if not (0 <= hand_id <= 0xFFFFFFFFFFFFFFFF):
        raise AEADError(f"hand_id out of uint64 range: {hand_id}")
    if not (0 <= seat_index <= 255 and 0 <= slot_index <= 255):
        raise AEADError("seat_index and slot_index must fit in uint8")
    if not (0 <= state_seq <= 0xFFFFFFFF):
        raise AEADError("state_seq must fit in uint32")
    return (
        AEAD_DOMAIN_V2
        + struct.pack("<QBBI", int(hand_id), int(seat_index), int(slot_index), int(state_seq))
        + bytes(extra_context)
    )


def build_deterministic_nonce_12b(
    *,
    hand_id: int,
    seat_index: int,
    slot_index: int = 0,
    msg_type: int = 0,
) -> bytes:
    """Construct canonical 12B deterministic unique nonce `LE64(hand_id) || LE32((seat<<16)|(slot<<8)|msg_type)`."""
    if not (0 <= hand_id <= 0xFFFFFFFFFFFFFFFF):
        raise AEADError(f"hand_id out of uint64 range: {hand_id}")
    if not (0 <= seat_index <= 255 and 0 <= slot_index <= 255 and 0 <= msg_type <= 255):
        raise AEADError("seat_index, slot_index, and msg_type must fit in uint8")
    packed_meta = ((int(seat_index) & 0xFF) << 16) | ((int(slot_index) & 0xFF) << 8) | (int(msg_type) & 0xFF)
    return struct.pack("<QI", int(hand_id), packed_meta)


def derive_aead_key_hkdf(
    shared_secret: bytes,
    *,
    salt: bytes,
    sender_pub: bytes = b"",
    recipient_pub: bytes = b"",
    context_info: bytes = b"",
) -> bytes:
    """Derive 32-byte ChaCha20-Poly1305 key via `HKDF-SHA256` with `SP8DE_PARADICE_AEAD_V2` domain separation."""
    if not shared_secret or len(shared_secret) < 16:
        raise AEADError("shared_secret must be at least 16 bytes")
    info = AEAD_DOMAIN_V2 + b"|KEY|" + bytes(sender_pub) + bytes(recipient_pub) + bytes(context_info)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=CHACHA20_KEY_BYTES,
        salt=bytes(salt) if salt else AEAD_DOMAIN_V2,
        info=info,
    ).derive(bytes(shared_secret))


def derive_aead_key_and_nonce_hkdf(
    shared_secret: bytes,
    *,
    salt: bytes,
    sender_pub: bytes = b"",
    recipient_pub: bytes = b"",
    aad_context: bytes = b"",
) -> DerivedAEADMaterial:
    """Derive `(key_32b, nonce_12b, aad)` deterministically via `HKDF-SHA256`."""
    if not shared_secret or len(shared_secret) < 16:
        raise AEADError("shared_secret must be at least 16 bytes")
    aad = AEAD_DOMAIN_V2 + b"|" + bytes(sender_pub) + bytes(recipient_pub) + bytes(aad_context)
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=CHACHA20_KEY_BYTES + CHACHA20_NONCE_BYTES,
        salt=bytes(salt) if salt else AEAD_DOMAIN_V2,
        info=aad,
    ).derive(bytes(shared_secret))
    return DerivedAEADMaterial(
        key_32b=okm[:CHACHA20_KEY_BYTES],
        nonce_12b=okm[CHACHA20_KEY_BYTES:],
        aad=aad,
    )


def _normalize_aad(aad: bytes) -> bytes:
    b = bytes(aad)
    if b.startswith(AEAD_DOMAIN_V2):
        return b
    return AEAD_DOMAIN_V2 + b"|" + b


def aead_encrypt_v2(
    *,
    key_32b: bytes,
    nonce_12b: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> bytes:
    """Encrypt `plaintext` using `ChaCha20Poly1305` and return `ciphertext || tag_16b`."""
    if len(key_32b) != CHACHA20_KEY_BYTES:
        raise AEADError(f"Expected 32-byte key, got {len(key_32b)}")
    if len(nonce_12b) != CHACHA20_NONCE_BYTES:
        raise AEADError(f"Expected 12-byte nonce, got {len(nonce_12b)}")
    bound_aad = _normalize_aad(aad)
    cipher = ChaCha20Poly1305(bytes(key_32b))
    return cipher.encrypt(bytes(nonce_12b), bytes(plaintext), bound_aad)


def aead_decrypt_v2(
    *,
    key_32b: bytes,
    nonce_12b: bytes,
    ciphertext_and_tag: bytes,
    aad: bytes = b"",
) -> bytes:
    """Authenticate and decrypt `ciphertext || tag_16b` using `ChaCha20Poly1305`."""
    if len(key_32b) != CHACHA20_KEY_BYTES:
        raise AEADError(f"Expected 32-byte key, got {len(key_32b)}")
    if len(nonce_12b) != CHACHA20_NONCE_BYTES:
        raise AEADError(f"Expected 12-byte nonce, got {len(nonce_12b)}")
    raw = bytes(ciphertext_and_tag)
    if len(raw) < POLY1305_TAG_BYTES:
        raise AEADTamperError("Ciphertext shorter than 16-byte Poly1305 authentication tag")
    bound_aad = _normalize_aad(aad)
    cipher = ChaCha20Poly1305(bytes(key_32b))
    try:
        return cipher.decrypt(bytes(nonce_12b), raw, bound_aad)
    except InvalidTag as exc:
        raise AEADTamperError("SP8DE_PARADICE_AEAD_V2 Poly1305 authentication tag verification failed") from exc


def seal_wire_envelope_v2(
    *,
    shared_secret: bytes,
    sender_pub: bytes,
    recipient_pub: bytes,
    plaintext: bytes,
    salt: bytes,
    aad: bytes = b"",
    nonce_12b: Optional[bytes] = None,
) -> Tuple[bytes, bytes]:
    """Seal `0x02 || sender_pub || ciphertext || tag_16b` and return `(wire_bytes, nonce_12b)`."""
    key_32b = derive_aead_key_hkdf(
        shared_secret,
        salt=salt,
        sender_pub=sender_pub,
        recipient_pub=recipient_pub,
    )
    nonce = os.urandom(CHACHA20_NONCE_BYTES) if nonce_12b is None else bytes(nonce_12b)
    ct_and_tag = aead_encrypt_v2(
        key_32b=key_32b,
        nonce_12b=nonce,
        plaintext=plaintext,
        aad=aad,
    )
    wire = bytes([AEAD_VERSION_BYTE]) + bytes(sender_pub) + ct_and_tag
    return wire, nonce


def open_wire_envelope_v2(
    *,
    wire_bytes: bytes,
    sender_pub_len: int,
    shared_secret_fn,
    recipient_pub: bytes,
    salt: bytes,
    nonce_12b: bytes,
    aad: bytes = b"",
) -> bytes:
    """Verify `0x02` header, derive ECDH/HKDF key via `shared_secret_fn(sender_pub)`, and open AEAD payload."""
    raw = bytes(wire_bytes)
    min_len = 1 + int(sender_pub_len) + POLY1305_TAG_BYTES
    if len(raw) < min_len or raw[0] != AEAD_VERSION_BYTE:
        raise AEADTamperError("Invalid SP8DE_PARADICE_AEAD_V2 wire envelope header or length")
    sender_pub = raw[1 : 1 + sender_pub_len]
    ct_and_tag = raw[1 + sender_pub_len :]
    shared_secret = shared_secret_fn(sender_pub)
    key_32b = derive_aead_key_hkdf(
        shared_secret,
        salt=salt,
        sender_pub=sender_pub,
        recipient_pub=recipient_pub,
    )
    return aead_decrypt_v2(
        key_32b=key_32b,
        nonce_12b=nonce_12b,
        ciphertext_and_tag=ct_and_tag,
        aad=aad,
    )
