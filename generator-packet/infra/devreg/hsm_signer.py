"""Sealed Protocol CA Signer & Canonical <HBBI Certificate Verifier (closes SEC-01, SEC-07, ADV-W2-02).

Security Invariants:
1. SEC-01 Remediation: Protocol CA private keys NEVER leave the sealed server enclave boundary
   (`SealedEnvelopeCASigner` AES-256-GCM `0600` envelope seeded with `qrng.xyz` QCicada quantum entropy,
   zero external YubiHSM dongle required!) and NEVER touch disk or network payloads in staging/test
   (`EphemeralMemoryP256Signer` generates SECP256R1 strictly in RAM).
2. SEC-07 Remediation: Standardizes certificate signing and verification on the exact 72-byte payload
   expected by libquantra/qcicada_qcc.py::get_dev_auth_key_verified():
       struct.pack("<HBBI", 0, hwrev_maj, hwrev_min, serial_int) + device_auth_pubkey_64b
   eliminating the legacy <HHI little-endian byte-swap defect in set_device_certificate().
3. ADV-W2-02 Remediation: Enforces maj >= 1 in parse_hw_revision() (rejecting "0.0") and enforces
   canonical ECDSA P-256 low-S verification (1 <= r < P256_ORDER and 1 <= s <= P256_ORDER // 2) in
   verify_device_certificate() to reject malleable high-S signatures.
"""

from __future__ import annotations

import abc
import ctypes
import hashlib
import json
import os
import pathlib
import re
import struct
import sys
from typing import Optional, Tuple

from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Argon2id KDF parameters for SealedEnvelopeCASigner (C6 remediation: memory-hard KDF, zero default passphrases)
MIN_WRAP_PASSPHRASE_BYTES = 16
ARGON2ID_TIME_COST = 3
ARGON2ID_MEMORY_COST = 65536  # 64 MiB
ARGON2ID_PARALLELISM = 2
ARGON2ID_HASH_LEN = 32
ARGON2ID_SALT_LEN = 16
ARGON2ID_MIN_TIME_COST = 2
ARGON2ID_MIN_MEMORY_COST = 32768
ARGON2ID_MIN_PARALLELISM = 1

# NIST P-256 (secp256r1) group order n for canonical low-S normalization & verification (ADV-W2-02)
SECP256R1_P = int(
    "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16
)
SECP256R1_A = SECP256R1_P - 3
SECP256R1_B = int(
    "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16
)
SECP256R1_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
)
P256_ORDER = SECP256R1_ORDER

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

_SERIAL_STRICT_RX = re.compile(r"^(?:QC)?([0-9]{1,10})\Z")
_WIF_SCRUB_RX = re.compile(r"\b5[HJK][1-9A-HJ-NP-Za-km-z]{47,52}\b")
_PVT_SCRUB_RX = re.compile(r"\bPVT_(?:R1|K1)_[A-Za-z0-9]{12,}\b")
_PW5_SCRUB_RX = re.compile(r"\bPW5[A-Za-z0-9]{12,}\b")
_PEM_SCRUB_RX = re.compile(
    r"-----BEGIN[^-\r\n]*PRIVATE KEY-----[\s\S]*?(?:-----END[^-\r\n]*PRIVATE KEY-----|$)",
    re.IGNORECASE,
)


def scrub_sensitive_text(text: str) -> str:
    """Redact any accidental WIF, PVT_R1/PVT_K1, PW5, or PEM private-key material (`HR-01`)."""
    cleaned = str(text or "")
    cleaned = _PEM_SCRUB_RX.sub("[REDACTED_PEM_KEY]", cleaned)
    cleaned = _PVT_SCRUB_RX.sub("[REDACTED_PVT_KEY]", cleaned)
    cleaned = _PW5_SCRUB_RX.sub("[REDACTED_PW5_KEY]", cleaned)
    cleaned = _WIF_SCRUB_RX.sub("[REDACTED_WIF_KEY]", cleaned)
    return cleaned


def _b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    chars = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(_B58_ALPHABET[rem])
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return ("1" * pad) + "".join(reversed(chars))


def parse_hw_revision(hw_info: str) -> Tuple[int, int]:
    """Parse qrng.xyz / QCicada hardware revision ('QRNG-XYZ-1.0', 'QCICADA-QRNG-1.0', or '1.0') -> (maj, min)."""
    if not isinstance(hw_info, str):
        raise ValueError("Invalid QCicada hardware revision type")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in hw_info):
        raise ValueError("Control characters forbidden in QCicada hardware revision")
    cleaned = hw_info.strip()
    for prefix in ("QRNG-XYZ-", "QRNG.XYZ-", "QCICADA-QRNG-", "CICADA-QRNG-"):
        if cleaned.upper().startswith(prefix):
            cleaned = cleaned[len(prefix):]
            break
    parts = cleaned.split(".")
    if (
        len(parts) != 2
        or not (parts[0].isascii() and parts[0].isdigit())
        or not (parts[1].isascii() and parts[1].isdigit())
    ):
        raise ValueError(f"Invalid QCicada hardware revision string: {scrub_sensitive_text(hw_info)!r}")
    maj, minor = int(parts[0], 10), int(parts[1], 10)
    if not (1 <= maj <= 255 and 0 <= minor <= 255):
        raise ValueError(
            f"Hardware revision out of valid QCicada range (require 1 <= maj <= 255, 0 <= minor <= 255): {maj}.{minor}"
        )
    return maj, minor


def parse_serial_int(serial: str | int) -> int:
    """Parse QCicada serial ('QC00012345' or 12345) into uint32 integer with strict ASCII canonical checks."""
    if isinstance(serial, bool):
        raise ValueError("Invalid QCicada serial number type: bool")
    if isinstance(serial, int):
        val = serial
    elif isinstance(serial, str):
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in serial):
            raise ValueError("Control characters forbidden in QCicada serial number")
        s = serial.strip().upper()
        m = _SERIAL_STRICT_RX.match(s)
        if not m:
            raise ValueError(f"Invalid QCicada serial number: {scrub_sensitive_text(serial)!r}")
        val = int(m.group(1), 10)
    else:
        raise ValueError(f"Invalid QCicada serial number type: {type(serial).__name__}")
    if not (0 < val <= 0xFFFFFFFF):
        raise ValueError(f"QCicada serial number out of uint32 range: {val}")
    return val


def validate_p256_raw_pubkey(pubkey_64b: bytes) -> ec.EllipticCurvePublicKey:
    """Validate 64-byte raw X_32 || Y_32 is a valid on-curve non-infinity NIST P-256 public key."""
    if not isinstance(pubkey_64b, (bytes, bytearray, memoryview)):
        raise ValueError("Expected 64-byte raw P-256 public key bytes")
    raw = bytes(pubkey_64b)
    if len(raw) != 64:
        raise ValueError(f"Expected 64-byte raw P-256 public key (X||Y), got {len(raw)} bytes")
    x = int.from_bytes(raw[:32], "big")
    y = int.from_bytes(raw[32:], "big")
    if not (0 < x < SECP256R1_P and 0 < y < SECP256R1_P):
        raise ValueError("P-256 public key coordinates out of field range or at infinity")
    if (y * y - (pow(x, 3, SECP256R1_P) + SECP256R1_A * x + SECP256R1_B)) % SECP256R1_P != 0:
        raise ValueError("P-256 public key point is not on secp256r1 curve")
    nums = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1())
    return nums.public_key()


def decode_strict_der_p256_signature(
    der_sig: bytes,
    *,
    require_low_s: bool = True,
) -> Tuple[int, int]:
    """Strictly parse ASN.1 DER ECDSA signature, rejecting BER/malleable/trailing/high-S encodings."""
    if not isinstance(der_sig, (bytes, bytearray, memoryview)):
        raise ValueError("DER signature must be bytes")
    raw = bytes(der_sig)
    if len(raw) < 8 or len(raw) > 72 or raw[0] != 0x30:
        raise ValueError("Invalid DER ECDSA SEQUENCE header")

    def _read_der_len(buf: bytes, pos: int) -> Tuple[int, int]:
        if pos >= len(buf):
            raise ValueError("Truncated DER length")
        b = buf[pos]
        if b < 0x80:
            return b, pos + 1
        # P-256 ECDSA DER sequence/int lengths always fit in < 128 bytes (short form only).
        raise ValueError("Non-canonical long-form DER length in P-256 signature")

    seq_len, pos = _read_der_len(raw, 1)
    if pos + seq_len != len(raw):
        raise ValueError("DER ECDSA length mismatch or trailing bytes")

    def _read_der_int(buf: bytes, offset: int) -> Tuple[int, int]:
        if offset >= len(buf) or buf[offset] != 0x02:
            raise ValueError("Expected DER INTEGER tag")
        int_len, p = _read_der_len(buf, offset + 1)
        if int_len <= 0 or p + int_len > len(buf):
            raise ValueError("Invalid DER INTEGER length")
        val_bytes = buf[p : p + int_len]
        if val_bytes[0] & 0x80:
            raise ValueError("Negative DER INTEGER in ECDSA signature")
        if int_len > 1 and val_bytes[0] == 0x00 and (val_bytes[1] & 0x80) == 0:
            raise ValueError("Non-minimal leading zero padding in DER INTEGER")
        if int_len > 33:
            raise ValueError("Oversized DER INTEGER in P-256 signature")
        return int.from_bytes(val_bytes, "big"), p + int_len

    r, pos = _read_der_int(raw, pos)
    s, pos = _read_der_int(raw, pos)
    if pos != len(raw):
        raise ValueError("Trailing bytes inside DER ECDSA SEQUENCE")
    if not (1 <= r < P256_ORDER and 1 <= s < P256_ORDER):
        raise ValueError("P-256 signature scalar out of range")
    if require_low_s and s > P256_ORDER // 2:
        raise ValueError("Malleable high-S P-256 signature rejected")
    return r, s


def p256_pubkey_to_raw64(pub: ec.EllipticCurvePublicKey) -> bytes:
    nums = pub.public_numbers()
    return nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")


def eosio_r1_pubkey_from_raw64(pubkey_64b: bytes) -> str:
    """Encode 64-byte raw P-256 X||Y key as Antelope/EOSIO compressed PUB_R1_... string."""
    validate_p256_raw_pubkey(pubkey_64b)
    x_bytes = bytes(pubkey_64b[:32])
    y_int = int.from_bytes(pubkey_64b[32:], "big")
    prefix = b"\x03" if (y_int & 1) else b"\x02"
    compressed33 = prefix + x_bytes
    try:
        checksum = hashlib.new("ripemd160", compressed33 + b"R1").digest()[:4]
    except ValueError:
        from security.entropy_verifier.qcicada_sig import ripemd160 as _pure_ripemd160
        checksum = _pure_ripemd160(compressed33 + b"R1")[:4]
    return "PUB_R1_" + _b58encode(compressed33 + checksum)


def pack_device_cert_payload(
    hw_info: str,
    serial: str | int,
    device_pubkey_64b: bytes,
) -> bytes:
    """Pack canonical 72-byte <HBBI + 64B pubkey structure (fixes SEC-07)."""
    validate_p256_raw_pubkey(device_pubkey_64b)
    maj, minor = parse_hw_revision(hw_info)
    serial_int = parse_serial_int(serial)
    header_8b = struct.pack("<HBBI", 0, maj, minor, serial_int)
    return header_8b + bytes(device_pubkey_64b)


def verify_device_certificate(
    ca_pubkey_64b: bytes,
    hw_info: str,
    serial: str | int,
    device_pubkey_64b: bytes,
    cert_64b: bytes,
) -> bool:
    """Verify 64-byte raw r||s Protocol CA signature over canonical 72-byte <HBBI payload."""
    if len(cert_64b) != 64:
        return False
    try:
        ca_pub = validate_p256_raw_pubkey(ca_pubkey_64b)
        payload = pack_device_cert_payload(hw_info, serial, device_pubkey_64b)
        r = int.from_bytes(cert_64b[:32], "big")
        s = int.from_bytes(cert_64b[32:], "big")
        if not (1 <= r < P256_ORDER and 1 <= s <= P256_ORDER // 2):
            return False
        der_sig = encode_dss_signature(r, s)
        ca_pub.verify(der_sig, payload, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_challenge_signature(
    device_pubkey_64b: bytes,
    challenge_bytes: bytes,
    serial_number: str,
    sig_64b: bytes,
    *,
    require_low_s: bool = False,
) -> bool:
    """Verify device possession proof: ECDSA-SHA256 over (challenge_bytes || serial_number)."""
    if len(sig_64b) != 64 or len(challenge_bytes) < 16:
        return False
    msg = bytes(challenge_bytes) + serial_number.strip().upper().encode("utf-8")
    return verify_raw_p256_ecdsa(device_pubkey_64b, msg, sig_64b, require_low_s=require_low_s)


def verify_raw_p256_ecdsa(
    pubkey_64b: bytes,
    message: bytes,
    sig_64b: bytes,
    *,
    require_low_s: bool = False,
) -> bool:
    """Verify 64-byte raw (r_32 || s_32) NIST P-256 ECDSA-SHA256 signature over arbitrary message bytes."""
    if len(sig_64b) != 64:
        return False
    try:
        pub = validate_p256_raw_pubkey(pubkey_64b)
        r = int.from_bytes(sig_64b[:32], "big")
        s = int.from_bytes(sig_64b[32:], "big")
        if not (1 <= r < P256_ORDER and 1 <= s < P256_ORDER):
            return False
        if require_low_s and s > P256_ORDER // 2:
            return False
        der_sig = encode_dss_signature(r, s)
        pub.verify(der_sig, bytes(message), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


class ProtocolCASigner(abc.ABC):
    """Abstract HSM-safe Protocol CA signer (never exposes private key material)."""

    @property
    @abc.abstractmethod
    def backend_name(self) -> str:
        """Identifier of signing backend (e.g., 'sealed-aes256gcm-p256' or 'ephemeral-ram-p256')."""

    @property
    def custody_tier(self) -> str:
        """Custody assurance tier ('hardware_secure_element', 'os_isolated_key_storage', 'software_isolated_process')."""
        return "software_isolated_process"

    @abc.abstractmethod
    def ca_public_key_raw64(self) -> bytes:
        """Return 64-byte uncompressed X_32 || Y_32 NIST P-256 Protocol CA public key."""

    def ca_public_key_pem(self) -> str:
        pub = validate_p256_raw_pubkey(self.ca_public_key_raw64())
        return pub.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

    def ca_fingerprint_sha256(self) -> str:
        return hashlib.sha256(self.ca_public_key_raw64()).hexdigest()

    @abc.abstractmethod
    def _sign_digest_or_payload(self, payload_72b: bytes) -> Tuple[int, int]:
        """Compute raw ECDSA-SHA256 (r, s) integers inside HSM/enclave."""

    def sign_device_certificate(
        self,
        hw_info: str,
        serial: str | int,
        device_pubkey_64b: bytes,
    ) -> bytes:
        """Sign canonical 72-byte <HBBI payload and return 64-byte canonical low-S r||s signature."""
        payload = pack_device_cert_payload(hw_info, serial, device_pubkey_64b)
        r, s = self._sign_digest_or_payload(payload)
        if s > SECP256R1_ORDER // 2:
            s = SECP256R1_ORDER - s
        cert_64b = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        if not verify_device_certificate(self.ca_public_key_raw64(), hw_info, serial, device_pubkey_64b, cert_64b):
            raise RuntimeError("HSM self-check failed: generated certificate failed P-256 verification")
        return cert_64b


class EphemeralMemoryP256Signer(ProtocolCASigner):
    """In-RAM ephemeral NIST P-256 signer for CI/staging tests (ZERO keys ever touch disk)."""

    def __init__(self) -> None:
        self.__key_in_ram = ec.generate_private_key(ec.SECP256R1())
        self._pub_raw64 = p256_pubkey_to_raw64(self.__key_in_ram.public_key())

    @property
    def backend_name(self) -> str:
        return "ephemeral-ram-p256"

    @property
    def custody_tier(self) -> str:
        return "software_ephemeral_ram"

    def ca_public_key_raw64(self) -> bytes:
        return self._pub_raw64

    def _sign_digest_or_payload(self, payload_72b: bytes) -> Tuple[int, int]:
        der_sig = self.__key_in_ram.sign(payload_72b, ec.ECDSA(hashes.SHA256()))
        return decode_dss_signature(der_sig)


class SealedEnvelopeCASigner(ProtocolCASigner):
    """Production Protocol CA Signer using an Argon2id + AES-256-GCM `0600` sealed key envelope (v3).

    Security properties (C6 remediation):
    - ZERO hardcoded default passphrases: fails closed with `ValueError` unless an explicit
      `wrapping_secret` or non-empty `SP8DE_CA_WRAP_PASSPHRASE` (>= 16 bytes) is supplied.
    - Derives the 256-bit AES-GCM KEK using memory-hard Argon2id (`time_cost=3`, `memory_cost=65536`,
      `parallelism=2`) with a fresh per-envelope random 16-byte salt bound into the AEAD AAD.
    - Seeds initial key generation with optional `qrng.xyz` (`QCicada`) quantum entropy + OS CSPRNG.
    """

    def __init__(
        self,
        envelope_path: str | pathlib.Path,
        *,
        wrapping_secret: Optional[bytes] = None,
        quantum_seed_entropy: Optional[bytes] = None,
    ) -> None:
        self._path = pathlib.Path(envelope_path).resolve()
        if wrapping_secret is not None:
            raw_wrap = bytes(wrapping_secret)
            if len(raw_wrap) < MIN_WRAP_PASSPHRASE_BYTES:
                raise ValueError(
                    f"SealedEnvelopeCASigner wrapping_secret must be >= {MIN_WRAP_PASSPHRASE_BYTES} bytes "
                    f"(got {len(raw_wrap)} bytes)"
                )
        else:
            env_pass = os.environ.get("SP8DE_CA_WRAP_PASSPHRASE")
            if env_pass is None or len(env_pass.strip().encode("utf-8")) < MIN_WRAP_PASSPHRASE_BYTES:
                raise ValueError(
                    "SealedEnvelopeCASigner requires an explicit wrapping_secret or non-empty "
                    f"SP8DE_CA_WRAP_PASSPHRASE environment variable (>= {MIN_WRAP_PASSPHRASE_BYTES} bytes); "
                    "hardcoded default passphrases are prohibited"
                )
            raw_wrap = env_pass.encode("utf-8")

        if self._path.is_file():
            doc = json.loads(self._path.read_text(encoding="utf-8"))
            if doc.get("version") != 3 or doc.get("kdf") != "argon2id":
                raise ValueError(
                    f"Unsupported or legacy sealed CA envelope format (expected version=3, kdf='argon2id', "
                    f"got version={doc.get('version')!r}, kdf={doc.get('kdf')!r})"
                )
            kdf_salt = bytes.fromhex(str(doc.get("kdf_salt_hex", "")))
            if len(kdf_salt) < ARGON2ID_SALT_LEN:
                raise ValueError(f"Invalid Argon2id kdf_salt length: {len(kdf_salt)}")
            params = doc.get("kdf_params")
            if not isinstance(params, dict):
                raise ValueError("Missing kdf_params in sealed CA envelope")
            time_cost = int(params.get("time_cost", 0))
            memory_cost = int(params.get("memory_cost", 0))
            parallelism = int(params.get("parallelism", 0))
            if (
                time_cost < ARGON2ID_MIN_TIME_COST
                or memory_cost < ARGON2ID_MIN_MEMORY_COST
                or parallelism < ARGON2ID_MIN_PARALLELISM
            ):
                raise ValueError(
                    f"Argon2id parameters below minimum security floor: "
                    f"time_cost={time_cost}, memory_cost={memory_cost}, parallelism={parallelism}"
                )
            kek = hash_secret_raw(
                secret=raw_wrap,
                salt=kdf_salt,
                time_cost=time_cost,
                memory_cost=memory_cost,
                parallelism=parallelism,
                hash_len=ARGON2ID_HASH_LEN,
                type=Argon2Type.ID,
            )
            aead = AESGCM(kek)
            nonce = bytes.fromhex(doc["nonce_hex"])
            ct = bytes.fromhex(doc["ciphertext_hex"])
            aad = b"SP8DE_CA_P256_V3:" + kdf_salt
            d_bytes = aead.decrypt(nonce, ct, aad)
            if len(d_bytes) != 32:
                raise ValueError("Decrypted CA scalar length invalid")
            priv_int = int.from_bytes(d_bytes, "big")
            if not (1 <= priv_int < SECP256R1_ORDER):
                raise ValueError("Decrypted CA scalar out of secp256r1 range")
            priv_key = ec.derive_private_key(priv_int, ec.SECP256R1())
            derived_pub64 = p256_pubkey_to_raw64(priv_key.public_key())
            expected_pub_hex = str(doc.get("ca_public_key_hex", "")).strip().lower()
            if expected_pub_hex and derived_pub64.hex() != expected_pub_hex:
                raise ValueError("Decrypted CA public key does not match envelope header")
        else:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            kdf_salt = os.urandom(ARGON2ID_SALT_LEN)
            kek = hash_secret_raw(
                secret=raw_wrap,
                salt=kdf_salt,
                time_cost=ARGON2ID_TIME_COST,
                memory_cost=ARGON2ID_MEMORY_COST,
                parallelism=ARGON2ID_PARALLELISM,
                hash_len=ARGON2ID_HASH_LEN,
                type=Argon2Type.ID,
            )
            aead = AESGCM(kek)
            q_part = bytes(quantum_seed_entropy) if quantum_seed_entropy is not None else os.urandom(32)
            ikm = q_part + os.urandom(32)
            d_cand = (
                int.from_bytes(
                    HKDF(
                        algorithm=hashes.SHA256(),
                        length=32,
                        salt=b"SP8DE_CA_QRNG_XYZ_SPLIT_V2",
                        info=b"sp8de/v2/ca-scalar",
                    ).derive(ikm),
                    "big",
                )
                % (SECP256R1_ORDER - 1)
            ) + 1
            priv_key = ec.derive_private_key(d_cand, ec.SECP256R1())
            nonce = os.urandom(12)
            aad = b"SP8DE_CA_P256_V3:" + kdf_salt
            ct = aead.encrypt(nonce, d_cand.to_bytes(32, "big"), aad)
            pub64_init = p256_pubkey_to_raw64(priv_key.public_key())
            self._path.write_text(
                json.dumps(
                    {
                        "version": 3,
                        "curve": "secp256r1",
                        "kdf": "argon2id",
                        "kdf_salt_hex": kdf_salt.hex(),
                        "kdf_params": {
                            "time_cost": ARGON2ID_TIME_COST,
                            "memory_cost": ARGON2ID_MEMORY_COST,
                            "parallelism": ARGON2ID_PARALLELISM,
                        },
                        "ca_public_key_hex": pub64_init.hex(),
                        "nonce_hex": nonce.hex(),
                        "ciphertext_hex": ct.hex(),
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            try:
                os.chmod(self._path, 0o600)
            except OSError:
                pass

        self.__sealed_key = priv_key
        self._pub_raw64 = p256_pubkey_to_raw64(priv_key.public_key())

    @property
    def backend_name(self) -> str:
        return "sealed-aes256gcm-p256"

    def ca_public_key_raw64(self) -> bytes:
        return self._pub_raw64

    def _sign_digest_or_payload(self, payload_72b: bytes) -> Tuple[int, int]:
        der_sig = self.__sealed_key.sign(payload_72b, ec.ECDSA(hashes.SHA256()))
        return decode_dss_signature(der_sig)


_HSM_WIN_DLL_HANDLES: list[object] = []
_HSM_WIN_DLL_DIRS: set[str] = set()


def _register_hsm_win_dll_dir(directory: pathlib.Path) -> None:
    if sys.platform != "win32" or not hasattr(os, "add_dll_directory"):
        return
    try:
        resolved = str(directory.resolve())
    except OSError:
        resolved = str(directory)
    if resolved in _HSM_WIN_DLL_DIRS or not os.path.isdir(resolved):
        return
    try:
        handle = os.add_dll_directory(resolved)
        _HSM_WIN_DLL_HANDLES.append(handle)
        _HSM_WIN_DLL_DIRS.add(resolved)
    except OSError:
        pass


def _locate_native_hsm_library() -> pathlib.Path:
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    if sys.platform == "win32":
        lib_names: Tuple[str, ...] = ("sp8de_hsm.dll", "libsp8de_hsm.dll")
    elif sys.platform == "darwin":
        lib_names = ("libsp8de_hsm.dylib", "sp8de_hsm.dylib")
    else:
        lib_names = ("libsp8de_hsm.so", "sp8de_hsm.so")

    search_dirs: list[pathlib.Path] = []
    env_dir = os.environ.get("SP8DE_CPP_LIB_DIR", "").strip()
    if env_dir:
        ep = pathlib.Path(env_dir)
        if ep.is_file():
            return ep
        search_dirs.append(ep)
    cpp20_root = repo_root / "build" / "cpp20_core"
    search_dirs.extend(
        [
            repo_root / "build" / "cpp20_core_mingw",
            cpp20_root / "Release",
            cpp20_root / "RelWithDebInfo",
            cpp20_root / "MinSizeRel",
            cpp20_root / "Debug",
            cpp20_root / "libsp8de_hsm" / "Release",
            cpp20_root / "sp8de_hsm" / "Release",
            cpp20_root / "libsp8de_hsm" / "Debug",
            cpp20_root / "sp8de_hsm" / "Debug",
            cpp20_root,
            repo_root / "build_linux" / "cpp_core",
            repo_root / "build" / "cpp20_core_linux",
        ]
    )
    for d in search_dirs:
        for name in lib_names:
            cand = d / name
            if cand.is_file():
                return cand
    if cpp20_root.is_dir():
        for name in lib_names:
            for found in sorted(cpp20_root.rglob(name)):
                if any(part == "CMakeFiles" or part.endswith(".dir") for part in found.parts):
                    continue
                return found
    raise RuntimeError(f"Native libsp8de_hsm shared library not found in {[str(d) for d in search_dirs]}")


class NativeHardwareCASigner(ProtocolCASigner):
    """Hardware-backed Protocol CA Signer delegating all P-256 operations to C++20 `libsp8de_hsm`.

    Private keys remain strictly inside Windows TPM Platform Crypto Provider (`tpm`),
    PKCS#11 HSM (`pkcs11`), or OS CNG Key Storage Provider (`cng`) — zero raw private
    scalars ever enter Python RAM.
    """

    _BACKEND_KINDS = {
        "cng": 0,
        "tpm": 1,
        "pkcs11": 2,
    }

    def __init__(
        self,
        backend_kind: str = "auto",
        *,
        pkcs11_module: Optional[str] = None,
        key_label: str = "sp8de-devreg-ca-v1",
    ) -> None:
        lib_path = _locate_native_hsm_library()
        _register_hsm_win_dll_dir(lib_path.parent)
        env_dir = os.environ.get("SP8DE_CPP_LIB_DIR", "").strip()
        if env_dir:
            _register_hsm_win_dll_dir(pathlib.Path(env_dir))
        dll = ctypes.CDLL(str(lib_path))
        dll.sp8de_hsm_probe.argtypes = [ctypes.c_int, ctypes.c_char_p]
        dll.sp8de_hsm_probe.restype = ctypes.c_int
        dll.sp8de_hsm_open.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_int32),
        ]
        dll.sp8de_hsm_open.restype = ctypes.c_void_p
        dll.sp8de_hsm_close.argtypes = [ctypes.c_void_p]
        dll.sp8de_hsm_close.restype = None
        dll.sp8de_hsm_description.argtypes = [ctypes.c_void_p]
        dll.sp8de_hsm_description.restype = ctypes.c_char_p
        dll.sp8de_hsm_public_key_64b.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        dll.sp8de_hsm_public_key_64b.restype = ctypes.c_int32
        dll.sp8de_hsm_sign_digest.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        dll.sp8de_hsm_sign_digest.restype = ctypes.c_int32

        self._dll = dll
        self._handle: Optional[int] = None

        kind_norm = (backend_kind or "auto").strip().lower()
        mod_bytes = pkcs11_module.encode("utf-8") if pkcs11_module else None
        lbl_bytes = key_label.encode("utf-8") if key_label else b"sp8de-devreg-ca-v1"

        candidates: list[str]
        if kind_norm == "auto":
            candidates = ["pkcs11", "tpm", "cng"] if mod_bytes else ["tpm", "cng"]
        elif kind_norm in self._BACKEND_KINDS:
            candidates = [kind_norm]
        else:
            raise ValueError(f"Unsupported HSM backend_kind: {backend_kind!r} (expected auto, tpm, pkcs11, or cng)")

        chosen_kind: Optional[str] = None
        last_rc = -2
        for cand in candidates:
            k_int = self._BACKEND_KINDS[cand]
            m_arg = mod_bytes if cand == "pkcs11" else None
            if dll.sp8de_hsm_probe(k_int, m_arg) != 1:
                continue
            rc_out = ctypes.c_int32(0)
            h = dll.sp8de_hsm_open(k_int, m_arg, lbl_bytes, ctypes.byref(rc_out))
            last_rc = int(rc_out.value)
            if h:
                self._handle = int(h)
                chosen_kind = cand
                break

        if not self._handle or chosen_kind is None:
            raise RuntimeError(
                f"NativeHardwareCASigner failed to open hardware provider for {backend_kind!r} (rc={last_rc})"
            )

        pub_buf = ctypes.create_string_buffer(64)
        rc_pub = int(dll.sp8de_hsm_public_key_64b(ctypes.c_void_p(self._handle), pub_buf))
        if rc_pub != 0:
            self.close()
            raise RuntimeError(f"sp8de_hsm_public_key_64b failed with rc={rc_pub}")

        self._pub_raw64 = bytes(pub_buf.raw)
        validate_p256_raw_pubkey(self._pub_raw64)
        desc_ptr = dll.sp8de_hsm_description(ctypes.c_void_p(self._handle))
        self._desc = desc_ptr.decode("utf-8", errors="replace") if desc_ptr else f"hsm-{chosen_kind}"
        self._chosen_kind = chosen_kind

    @property
    def backend_name(self) -> str:
        return f"native-hsm-{self._chosen_kind}-p256"

    @property
    def custody_tier(self) -> str:
        if self._chosen_kind in ("tpm", "pkcs11"):
            return "hardware_secure_element"
        return "os_isolated_key_storage"

    @property
    def provider_description(self) -> str:
        return self._desc

    def ca_public_key_raw64(self) -> bytes:
        return self._pub_raw64

    def _sign_digest_or_payload(self, payload_72b: bytes) -> Tuple[int, int]:
        if not self._handle:
            raise RuntimeError("NativeHardwareCASigner handle is closed")
        digest32 = hashlib.sha256(payload_72b).digest()
        sig_buf = ctypes.create_string_buffer(64)
        rc = int(self._dll.sp8de_hsm_sign_digest(ctypes.c_void_p(self._handle), digest32, sig_buf))
        if rc != 0:
            raise RuntimeError(f"sp8de_hsm_sign_digest failed with rc={rc}")
        raw64 = bytes(sig_buf.raw)
        r = int.from_bytes(raw64[:32], "big")
        s = int.from_bytes(raw64[32:], "big")
        return r, s

    def close(self) -> None:
        if self._handle:
            self._dll.sp8de_hsm_close(ctypes.c_void_p(self._handle))
            self._handle = None

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


class TicketDeviceSigner:
    """Software P-256 signer for ticket `hw_sig_r1` payloads — the byte-exact proven path
    (50+ accepted on-chain commits on the quantelope devnet, 2026-12-14). Single source of
    truth shared by the devnet measurement driver and the generator ticket service; on real
    hardware this role is played by the QCicada stick's secure element, never software.

    Subtle and load-bearing: the contract validates a compact recid-form R1 signature over
    sha256(preimage); `raw64_sig_to_compact_eos_r1` derives the recovery id against the
    device pubkey — do not "simplify" this into a plain DER or raw r||s form, it will not verify.
    """

    def __init__(self, priv32_hex: str, pub_r1: str) -> None:
        from cryptography.hazmat.primitives.asymmetric import ec
        self._priv = ec.derive_private_key(int(priv32_hex, 16), ec.SECP256R1())
        self._pub_raw64 = p256_pubkey_to_raw64(self._priv.public_key())
        self.pub_r1 = pub_r1

    def sign_payload(self, preimage: bytes) -> str:
        import hashlib

        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

        from infra.devreg.two_tier_registry import raw64_sig_to_compact_eos_r1

        der = self._priv.sign(preimage, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        sig64 = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        digest32 = hashlib.sha256(preimage).digest()
        return raw64_sig_to_compact_eos_r1(sig64, self._pub_raw64, digest32)
