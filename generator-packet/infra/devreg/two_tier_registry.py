"""Two-Tier `QCicada` Hardware Registry, Crypta Labs v1.8 Fleet Classifier & Safe Provisioning Engine.

Aligned bit-for-bit with:
1. Official Crypta Labs `QCicada` User Guide v1.8 (Pages 8, 12, 15-19, 21, 23) & `pyqcicada 0.1.1`:
   - Cross-platform serial port normalization: Linux `/dev/ttyUSB*`, `/dev/ttyACM*`, and Windows
     `COM1..COM9` + Win32 device namespace `\\\\.\\COM10+`.
   - Firmware & `hw_info` normalization: parses both bare `HW info: CICADA-QRNG` (FW `0x5000A`,
     `core_version` `0x1000A` -> `(1, 0)`) and suffixed `"CICADA-QRNG-1.0"` / `"1.1"` / `"QCICADA-QRNG-*"`,
     enforcing `hw_major >= 1` (`SEC-07`).
   - NIST SP 800-90B config & status health gate: enforces `get_config()` `postprocess == 0`
     (SHA-256 conditioning enabled) and `generate_on_error == 0`, plus `get_status()` zero voltage
     alarms (`voltage_low`, `voltage_high`, `voltage_undefined`) and zero health test failure flags.
2. On-chain `qrandom_paradice` (`code/EOS-smart-contracts/qrandom_paradice`):
   - Tier 1 (`Batch-A` Already-Flashed OTP Sticks):
     * Inspects `get_dev_certificate()` (`0xF9`): non-zero 64B signature latches OTP-lock guard and
       STRICTLY REFUSES all `0xF0..0xF4` write commands (`OtpAlreadyLockedError`).
     * Reads `0xF7` `DEV_AUTH_PUBKEY` (64B), executes a live 32-byte (256-bit) `0x51` signed read
       and verifies the P-256 ECDSA signature, computes exact 100-byte `SP8DE_HWBATCH_LEAF_V1:` leaves
       and sorted-pair SHA-256 Merkle proofs matching `qrandom_paradice::pubhwbatch` / `reggenhw`,
       and issues a server-side `CA_V2` enrollment voucher (`SealedEnvelopeCASigner` — zero CA key export!).
   - Tier 2 (`Batch-B` Blank Unflashed Sticks — Offline Operator Station Only):
     * Requires local sealed `CA_V2` (`ProtocolCASigner`), never served over HTTP.
     * Step 1 (Mandatory): `program = 0` dry-run staging (`0xF4` magic `\\xA1\\x25` + 64B `<HBBI` `CA_V2`
       signature + `program=0` + 1's-complement `checksum8`).
     * Step 2 (Explicit `--operator-burn-otp` ONLY): one-time `program = 1` OTP burn (generating/locking
       internal OTP P-256 key & enabling `0x51` Signed Read mode per User Guide pp. 18-19), followed by
       `72B <HBBI` verification under `ca_pubkey_v2` + live 32-byte `0x51` signed read verification.
"""

from __future__ import annotations

import dataclasses
import enum
import glob
import hashlib
import hmac
import os
import re
import secrets
import struct
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Protocol, Sequence, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature

from infra.devreg.hsm_signer import (
    P256_ORDER,
    ProtocolCASigner,
    SealedEnvelopeCASigner,
    eosio_r1_pubkey_from_raw64,
    p256_pubkey_to_raw64,
    pack_device_cert_payload,
    parse_hw_revision,
    parse_serial_int,
    validate_p256_raw_pubkey,
    verify_device_certificate,
    verify_raw_p256_ecdsa,
)
from infra.hw_daemon.sp8de_hw_daemon import (
    _finalize_sig64_to_compact,
    decode_sig_r1_to_compact65,
    recover_p256_pubkey_from_compact_sig,
)
from security.entropy_verifier.qcicada_sig import P256_HALF_N, P256_N, verify_p256_signature

# ============================================================================
# Crypta Labs QCicada v1.8 Wire Protocol Constants & Domain Tags
# ============================================================================

CMD_GET_STATUS: int = 0x01
CMD_START: int = 0x04
CMD_STOP: int = 0x05
CMD_GET_CONFIG: int = 0x07
CMD_SET_CONFIG: int = 0x08
CMD_GET_STATISTICS: int = 0x09
CMD_RESET: int = 0x0A
CMD_INFO: int = 0x0B
CMD_SIGNED_READ: int = 0x51

RESP_ACK: int = 0x11
RESP_NACK: int = 0x12
RESP_CONFIG: int = 0x17
RESP_STATISTICS: int = 0x19
RESP_INFO: int = 0x1B
RESP_SIGNED_READ: int = 0x52

# QCicada Custom Provisioning & Auth C&C Opcodes (User Guide v1.8 pp. 18-23)
CMD_SET_AUTH: int = 0xF0
CMD_SET_ENC: int = 0xF1
CMD_SET_SERIAL: int = 0xF2
CMD_SET_HW_REV: int = 0xF3
CMD_SET_PROTOCOL_CA: int = 0xF4
CMD_SET_TARGET: int = 0xF5
CMD_SET_LED_LEVEL: int = 0xF6
CMD_GET_DEV_AUTH_PUBKEY: int = 0xF7
CMD_REBOOT: int = 0xF8
CMD_GET_DEV_CERTIFICATE: int = 0xF9

RESP_CICADA_SET_OK: int = 0xF8
RESP_CICADA_DEV_AUTH_PUBKEY_V18: int = 0xF9
RESP_CICADA_DEV_AUTH_PUBKEY_ALT: int = 0xF8
RESP_CICADA_DEV_CERT_V18: int = 0xFB
RESP_CICADA_DEV_CERT_ALT: int = 0xFA

OTP_WRITE_OPCODES: FrozenSet[int] = frozenset(
    {
        CMD_SET_AUTH,
        CMD_SET_ENC,
        CMD_SET_SERIAL,
        CMD_SET_HW_REV,
        CMD_SET_PROTOCOL_CA,
    }
)
QCICADA_CUSTOM_MAGIC: bytes = b"\xA1\x25"

# Exact on-chain domain tags & constants from `qrandom_paradice.hpp` & `ristretto255_dleq.hpp`
CANONICAL_CHAIN_ID: str = "225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296"
HWBATCH_LEAF_DOMAIN_V1: bytes = b"SP8DE_HWBATCH_LEAF_V1:"  # 22 bytes (total preimage = 100 bytes)
GEN_BIND_DOMAIN_V1: bytes = b"SP8DE_GEN_BIND_V1:"          # 18 bytes (legacy 70-byte preimage)
QRNG_BIND_DOMAIN_V3: bytes = b"SP8DE_QRNG_BIND_V3"         # 18 bytes (chain-bound 102-byte preimage)
HBBI_CERT_DOMAIN_V2: bytes = b"SP8DE_HBBI_CERT_V2"         # 18 bytes (chain-bound 138-byte preimage)
REGDEVICE_POP_DOMAIN_V1: bytes = b"SP8DE_DEV_POP_V1"       # 16 bytes (chain-bound 105-byte preimage)
TIER1_VOUCHER_DOMAIN_V1: bytes = b"SP8DE_TIER1_CA_V2_VOUCHER_V1:"
MAX_HWBATCH_MERKLE_DEPTH: int = 32
MIN_GENERATOR_STAKE_UNITS: int = 1_000_000_000  # 100,000.0000 SPAX (4 decimals)
LIVE_SIGNED_READ_BYTES: int = 32                # 256-bit quantum frame

_LINUX_SERIAL_RX = re.compile(r"^/dev/tty(?:USB|ACM)(?:0|[1-9][0-9]{0,3})\Z")
_WIN_COM_RX = re.compile(r"^(?:\\\\\.\\)?COM([1-9][0-9]{0,3})\Z", re.IGNORECASE)


class QCicadaFleetTier(int, enum.Enum):
    """Two-tier `hwbatches` classification matching `qrandom_paradice::hw_batch_tier_enum`."""

    TIER1_BATCH_A_MERKLE = 1
    TIER2_BATCH_B_CA_V2 = 2


# ============================================================================
# Exceptions
# ============================================================================


class QCicadaRegistryError(RuntimeError):
    """Base error for Two-Tier QCicada registry and provisioning operations."""


class QCicadaNotReadyError(QCicadaRegistryError):
    """Raised when a `0x51` signed read is answered with NACK (`0x12`).

    Observed on live sticks while the internal health/auto-calibration loop reports
    `voltage_undefined=1` and `ready_bytes=0` (with `generate_on_error=0` the stick refuses
    to serve entropy). The condition is transient (tens of ms up to ~1 s), so callers may
    retry after a short pause. Subclass of `QCicadaRegistryError` for backward compatibility."""


class OtpAlreadyLockedError(QCicadaRegistryError):
    """Raised when any `0xF0..0xF4` write or `--operator-burn-otp` is attempted on a flashed Batch-A stick."""


class QCicadaHealthConfigError(QCicadaRegistryError):
    """Raised when `get_config()` or `get_status()` violates NIST SHA-256 / hardware health invariants."""


class UntrustedHardwareKeyError(QCicadaRegistryError):
    """Raised when a device fails Tier-1 Batch-A Merkle allowlist or Tier-2 `CA_V2` verification."""


# ============================================================================
# Port, Firmware, Config & Status Normalization (Crypta Labs User Guide v1.8)
# ============================================================================


def normalize_qcicada_serial_port(port: str) -> str:
    """Normalize Linux `/dev/ttyUSB*`, `/dev/ttyACM*`, and Windows `COM1..COM9` / `\\\\.\\COM10+`."""
    if not isinstance(port, str):
        raise ValueError("QCicada serial port must be a string")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in port):
        raise ValueError("Control characters forbidden in QCicada serial port")
    raw = port.strip()
    if not raw:
        raise ValueError("QCicada serial port cannot be empty")
    if _LINUX_SERIAL_RX.match(raw):
        return raw
    # Stable udev aliases (`/dev/serial/by-id/...`, `/dev/serial/by-path/...`) are the correct
    # way to reference a stick persistently across replugs and enumeration reorder. Accept the
    # alias UNCHANGED (pyserial follows the symlink; resolving here would silently reintroduce
    # the unstable ttyUSBn identity the user deliberately avoided) — but only after verifying
    # it exists and really resolves to a ttyUSB/ttyACM node, so validation stays as strict as before.
    if raw.startswith("/dev/") and not any(c in raw for c in " \t") and os.path.exists(raw):
        resolved = os.path.realpath(raw)
        if _LINUX_SERIAL_RX.match(resolved):
            return raw
    m_win = _WIN_COM_RX.match(raw)
    if m_win:
        com_num = int(m_win.group(1), 10)
        if com_num <= 9:
            return f"COM{com_num}"
        return f"\\\\.\\COM{com_num}"
    raise ValueError(
        f"Unsupported or unsafe QCicada serial port {port!r}; "
        "expected /dev/ttyUSB*, /dev/ttyACM*, /dev/serial/by-id/* symlink, COM1..COM9, or \\\\.\\COM10+"
    )


def scan_qcicada_fleet_ports() -> List[str]:
    """Scan local host serial endpoints and return normalized QCicada device paths."""
    found: List[str] = []
    for pattern in ("/dev/ttyUSB*", "/dev/ttyACM*"):
        for candidate in sorted(glob.glob(pattern)):
            try:
                found.append(normalize_qcicada_serial_port(candidate))
            except ValueError:
                continue
    if os.name == "nt":
        usb_first: List[str] = []
        other_ports: List[str] = []
        try:
            import serial.tools.list_ports  # type: ignore

            for p in serial.tools.list_ports.comports():
                hwid = str(getattr(p, "hwid", "") or "").upper()
                desc = str(getattr(p, "description", "") or "").upper()
                if "BTHENUM" in hwid or "BLUETOOTH" in desc:
                    continue
                try:
                    norm = normalize_qcicada_serial_port(str(p.device))
                except ValueError:
                    continue
                if "USB" in hwid or "FTDI" in hwid or "VID:PID=" in hwid:
                    usb_first.append(norm)
                else:
                    other_ports.append(norm)
        except Exception:
            pass

        if not usb_first and not other_ports:
            try:
                import winreg  # type: ignore

                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DEVICEMAP\SERIALCOMM") as key:
                    idx = 0
                    while True:
                        try:
                            dev_name, val, _ = winreg.EnumValue(key, idx)
                            idx += 1
                            if not isinstance(val, str):
                                continue
                            upper_name = str(dev_name or "").upper()
                            if "BTHMODEM" in upper_name or "BLUETOOTH" in upper_name:
                                continue
                            try:
                                norm = normalize_qcicada_serial_port(val)
                            except ValueError:
                                continue
                            if any(tag in upper_name for tag in ("VCP", "USBSER", "SILABSER", "CH34")):
                                usb_first.append(norm)
                            else:
                                other_ports.append(norm)
                        except OSError:
                            break
            except Exception:
                pass

        ordered_win: List[str] = []
        for item in usb_first + other_ports:
            if item not in ordered_win:
                ordered_win.append(item)
        return ordered_win
    return sorted(set(found))


@dataclasses.dataclass(frozen=True)
class NormalizedFirmwareInfo:
    raw_hw_info: str
    canonical_hw_id: str
    hw_major: int
    hw_minor: int
    sw_version_raw: int
    core_version_raw: int
    sw_version: Tuple[int, int]
    core_version: Tuple[int, int]


def normalize_qcicada_firmware_info(
    hw_info: str | bytes,
    *,
    sw_version: int = 0,
    core_version: int = 0,
) -> NormalizedFirmwareInfo:
    """Normalize QCicada `get_info()` metadata across v1.8 FW `0x5000A` and `"CICADA-QRNG-1.0"` / `"1.1"`.

    Handles:
    - Bare `HW info: CICADA-QRNG` or `"CICADA-QRNG"` / `"QCICADA-QRNG"` (FW `0x5000A`,
      `core_version` `0x1000A` -> `(hw_major=1, hw_minor=0)`, canonical `"CICADA-QRNG-1.0"`).
    - Explicit revision strings `"CICADA-QRNG-1.0"`, `"CICADA-QRNG-1.1"`, `"QCICADA-QRNG-1.2"`, `"QRNG-XYZ-1.0"`.
    - Enforces `1 <= hw_major <= 255` and `0 <= hw_minor <= 255` (`SEC-07`).
    """
    if isinstance(hw_info, (bytes, bytearray)):
        raw_bytes = bytes(hw_info)
        if b"\x00" in raw_bytes:
            raw_bytes = raw_bytes[: raw_bytes.index(b"\x00")]
        raw_str = raw_bytes.decode("utf-8", errors="strict").strip()
    else:
        raw_str = str(hw_info or "").strip()

    cleaned = raw_str
    if cleaned.upper().startswith("HW INFO:"):
        cleaned = cleaned[len("HW INFO:") :].strip()
    if not cleaned:
        raise ValueError("Empty QCicada hw_info string")

    sw_raw = int(sw_version) & 0xFFFFFFFF
    core_raw = int(core_version) & 0xFFFFFFFF
    sw_tuple = ((sw_raw >> 16) & 0xFFFF, sw_raw & 0xFFFF)
    core_tuple = ((core_raw >> 16) & 0xFFFF, core_raw & 0xFFFF)

    upper = cleaned.upper()
    if upper in ("CICADA-QRNG", "QCICADA-QRNG", "QRNG-XYZ", "QRNG.XYZ"):
        core_maj = (core_raw >> 16) & 0xFFFF
        maj = core_maj if 1 <= core_maj <= 255 else 1
        minor = 0
        prefix = "QRNG-XYZ" if upper in ("QRNG-XYZ", "QRNG.XYZ") else upper
        canonical = f"{prefix}-{maj}.{minor}"
    else:
        maj, minor = parse_hw_revision(cleaned)
        if upper.startswith(("QCICADA-QRNG-", "CICADA-QRNG-", "QRNG-XYZ-")):
            base_prefix = upper.rsplit("-", 1)[0]
            canonical = f"{base_prefix}-{maj}.{minor}"
        elif upper.startswith("QRNG.XYZ-"):
            canonical = f"QRNG-XYZ-{maj}.{minor}"
        else:
            canonical = f"CICADA-QRNG-{maj}.{minor}"

    if not (1 <= maj <= 255 and 0 <= minor <= 255):
        raise ValueError(f"Normalized QCicada hw revision out of range: {maj}.{minor}")

    return NormalizedFirmwareInfo(
        raw_hw_info=raw_str,
        canonical_hw_id=canonical,
        hw_major=maj,
        hw_minor=minor,
        sw_version_raw=sw_raw,
        core_version_raw=core_raw,
        sw_version=sw_tuple,
        core_version=core_tuple,
    )


def verify_qcicada_config_and_status(
    config: Optional[Mapping[str, Any]],
    status: Optional[Mapping[str, Any]],
) -> None:
    """Enforce NIST SP 800-90B SHA-256 conditioning (`postprocess == 0`) & zero hardware alarms."""
    if not isinstance(config, Mapping):
        raise QCicadaHealthConfigError("QCicada get_config() failed or returned empty configuration")
    if not isinstance(status, Mapping):
        raise QCicadaHealthConfigError("QCicada get_status() failed or returned empty status")

    if "postprocess" not in config:
        raise QCicadaHealthConfigError("QCicada get_config() missing mandatory 'postprocess' field")
    raw_pp = config["postprocess"]
    if isinstance(raw_pp, bool):
        raise QCicadaHealthConfigError("QCicada 'postprocess' must be integer mode code 0 (SHA256), not bool")
    postprocess = int(raw_pp)
    if postprocess != 0:
        raise QCicadaHealthConfigError(
            f"QCicada NIST SHA-256 conditioning disabled: expected postprocess == 0 (SHA256), got {postprocess} "
            "(unconditioned RAW_NOISE/RAW_SAMPLE modes are strictly rejected)"
        )

    gen_on_err = int(config.get("generate_on_error", 0))
    if gen_on_err != 0:
        raise QCicadaHealthConfigError(
            f"QCicada unsafe configuration: expected generate_on_error == 0, got {gen_on_err}"
        )

    if int(status.get("startup_test_in_progress", 0)) != 0:
        raise QCicadaHealthConfigError("QCicada startup self-test is still in progress")

    for volt_flag in ("voltage_low", "voltage_high", "voltage_undefined"):
        if int(status.get(volt_flag, 0)) != 0:
            raise QCicadaHealthConfigError(f"QCicada hardware voltage alarm active: {volt_flag}=1")

    for health_alarm in ("bitcount", "repetition_count", "adaptive_proportion"):
        if int(status.get(health_alarm, 0)) != 0:
            raise QCicadaHealthConfigError(f"QCicada inline NIST health test alarm active: {health_alarm}=1")


def is_otp_certificate_programmed(cert_64b: Optional[bytes]) -> bool:
    """Return True iff `0xF9` `DEV_CERTIFICATE` holds a non-zero 64-byte programmed signature."""
    if cert_64b is None:
        return False
    raw = bytes(cert_64b)
    if len(raw) != 64:
        raise ValueError(f"Expected 64-byte QCicada DEV_CERTIFICATE payload, got {len(raw)} bytes")
    return any(b != 0 for b in raw)


def calc_qcicada_checksum8(data: bytes) -> int:
    """Compute Crypta Labs 1's-complement 8-bit custom command checksum (User Guide v1.8 p. 18)."""
    return (~(sum(bytes(data)) & 0xFF)) & 0xFF


def pack_qcicada_custom_set_frame(opcode: int, data: bytes, program: int) -> bytes:
    """Pack `opcode` + `\\xA1\\x25` + `data` + `program_u8` + `checksum8_u8`."""
    if opcode not in OTP_WRITE_OPCODES and opcode not in (CMD_SET_TARGET, CMD_SET_LED_LEVEL):
        raise ValueError(f"Unsupported QCicada custom set opcode: {opcode:#04x}")
    if program not in (0, 1):
        raise ValueError(f"QCicada program flag must be 0 (RAM dry-run) or 1 (OTP burn), got {program}")
    body = QCICADA_CUSTOM_MAGIC + bytes(data) + struct.pack("<B", program)
    chk = calc_qcicada_checksum8(body)
    return bytes([opcode]) + body + struct.pack("<B", chk)


# ============================================================================
# Bit-Exact Parity Helpers for `qrandom_paradice.hpp` / `qrandom_paradice.cpp`
# ============================================================================


def _eosio_char_to_symbol(c: str) -> int:
    o = ord(c)
    if c == ".":
        return 0
    if ord("1") <= o <= ord("5"):
        return (o - ord("1")) + 1
    if ord("a") <= o <= ord("z"):
        return (o - ord("a")) + 6
    raise ValueError(f"Invalid Antelope eosio::name character: {c!r}")


def eosio_name_to_u64(name: str) -> int:
    """Encode an Antelope `eosio::name` string (up to 13 chars `[.1-5a-z]`) to exact `uint64_t`."""
    s = (name or "").strip()
    if not (1 <= len(s) <= 13):
        raise ValueError(f"Antelope account name must be 1..13 characters, got {name!r}")
    value = 0
    n = min(len(s), 12)
    for i in range(n):
        sym = _eosio_char_to_symbol(s[i]) & 0x1F
        value |= sym << (64 - 5 * (i + 1))
    if len(s) == 13:
        sym13 = _eosio_char_to_symbol(s[12])
        if sym13 > 0x0F:
            raise ValueError(f"13th character of Antelope name {name!r} exceeds 4-bit range ('j')")
        value |= sym13 & 0x0F
    return value & 0xFFFFFFFFFFFFFFFF


def compute_hwbatch_leaf_v1(
    batch_id: int,
    device_serial: int,
    hw_major: int,
    hw_minor: int,
    raw_pubkey_64b: bytes,
) -> bytes:
    """Exact bit-for-bit Python mirror of `qrandom_paradice::compute_hwbatch_leaf_v1` (100B preimage -> 32B SHA-256)."""
    validate_p256_raw_pubkey(raw_pubkey_64b)
    if not (0 < batch_id <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError(f"batch_id must be positive uint64, got {batch_id}")
    if not (0 < device_serial <= 0xFFFFFFFF):
        raise ValueError(f"device_serial must be positive uint32, got {device_serial}")
    if not (1 <= hw_major <= 255 and 0 <= hw_minor <= 255):
        raise ValueError(f"Invalid hw revision ({hw_major}, {hw_minor})")
    preimage = (
        HWBATCH_LEAF_DOMAIN_V1
        + struct.pack("<QIBB", int(batch_id), int(device_serial), int(hw_major), int(hw_minor))
        + bytes(raw_pubkey_64b)
    )
    assert len(preimage) == 100
    return hashlib.sha256(preimage).digest()


def hash_sorted_merkle_pair_sha256(left_32b: bytes, right_32b: bytes) -> bytes:
    """Hash two 32-byte nodes in lexicographic byte order (`min(a,b) || max(a,b)`)."""
    a = bytes(left_32b)
    b = bytes(right_32b)
    if len(a) != 32 or len(b) != 32:
        raise ValueError("Merkle nodes must be exact 32-byte SHA-256 digests")
    pair = (a + b) if a <= b else (b + a)
    return hashlib.sha256(pair).digest()


def verify_sorted_merkle_sha256(
    leaf_32b: bytes,
    proof: Sequence[bytes],
    expected_root_32b: bytes,
) -> bool:
    """Exact bit-for-bit Python mirror of `qrandom_paradice::verify_sorted_merkle_sha256`."""
    if len(leaf_32b) != 32 or len(expected_root_32b) != 32:
        return False
    if len(proof) > MAX_HWBATCH_MERKLE_DEPTH:
        return False
    cur = bytes(leaf_32b)
    for sib_raw in proof:
        sib = bytes(sib_raw)
        if len(sib) != 32:
            return False
        cur = hash_sorted_merkle_pair_sha256(cur, sib)
    return hmac.compare_digest(cur, bytes(expected_root_32b))


def pack_hbbi_cert_72b(
    hw_major: int,
    hw_minor: int,
    device_serial: int,
    raw_pubkey_64b: bytes,
) -> bytes:
    """Exact bit-for-bit Python mirror of `qrandom_paradice::pack_hbbi_cert_72b`."""
    validate_p256_raw_pubkey(raw_pubkey_64b)
    if not (1 <= hw_major <= 255):
        raise ValueError("hw_major must be >= 1 (legacy <HHI hw_major == 0 rejected)")
    if not (0 <= hw_minor <= 255):
        raise ValueError("hw_minor must be in 0..255")
    if not (1 <= device_serial <= 0xFFFFFFFF):
        raise ValueError("device_serial must be positive uint32")
    return struct.pack("<HBBI", 0, int(hw_major), int(hw_minor), int(device_serial)) + bytes(raw_pubkey_64b)


def make_gen_bind_nonce_32b(monotonic_seq: int, salt_24b: Optional[bytes] = None) -> bytes:
    """Exact mirror of `qrandom_paradice::make_gen_bind_nonce_32b` (`seq_u64_le || 24B_salt`)."""
    if not (1 <= monotonic_seq <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError("monotonic_seq must be positive uint64")
    if salt_24b is None:
        tail = secrets.token_bytes(24)
    else:
        raw_s = bytes(salt_24b)
        if len(raw_s) == 32:
            tail = raw_s[8:32]
        elif len(raw_s) == 24:
            tail = raw_s
        else:
            raise ValueError("salt_24b must be 24 bytes (or 32-byte checksum256)")
    return struct.pack("<Q", int(monotonic_seq)) + tail


def extract_gen_bind_nonce_seq(nonce_32b: bytes) -> int:
    if len(nonce_32b) != 32:
        raise ValueError("nonce_32b must be 32 bytes")
    return struct.unpack("<Q", bytes(nonce_32b)[:8])[0]


def compute_gen_bind_digest_v1(
    contract_self: str,
    owner: str,
    device_serial: int,
    nonce_32b: bytes,
) -> bytes:
    """Exact bit-for-bit Python mirror of `qrandom_paradice::compute_gen_bind_digest_v1` (70B -> 32B SHA-256)."""
    if len(nonce_32b) != 32:
        raise ValueError("nonce_32b must be exact 32 bytes")
    if not (1 <= device_serial <= 0xFFFFFFFF):
        raise ValueError("device_serial must be positive uint32")
    self_u64 = eosio_name_to_u64(contract_self)
    owner_u64 = eosio_name_to_u64(owner)
    preimage = (
        GEN_BIND_DOMAIN_V1
        + struct.pack("<QQI", self_u64, owner_u64, int(device_serial))
        + bytes(nonce_32b)
    )
    assert len(preimage) == 70
    return hashlib.sha256(preimage).digest()


def pub_r1_to_raw64(pub_r1: str) -> bytes:
    """Decode an Antelope `PUB_R1_...` compressed key and return validated 64-byte raw NIST P-256 `X||Y`."""
    from security.entropy_verifier.qcicada_sig import parse_p256_pubkey, pubkey_xy_to_raw64

    clean = (pub_r1 or "").strip()
    if not clean.startswith("PUB_R1_"):
        raise ValueError(f"Expected PUB_R1_ public key, got {pub_r1!r}")
    px, py = parse_p256_pubkey(clean)
    raw64 = pubkey_xy_to_raw64(px, py)
    validate_p256_raw_pubkey(raw64)
    return raw64


def compress_p256_pubkey_33b(device_pubkey: bytes | str) -> bytes:
    """Normalize `PUB_R1_...`, 64-byte raw `X||Y`, or 33-byte SEC1 compressed key into validated 33B SEC1."""
    if isinstance(device_pubkey, str):
        s = device_pubkey.strip()
        if not s:
            raise ValueError("P-256 public key cannot be empty")
        if s.startswith("PUB_R1_"):
            raw64 = pub_r1_to_raw64(s)
        else:
            hex_s = s.lower()
            if hex_s.startswith("0x"):
                hex_s = hex_s[2:]
            if not hex_s or any(c not in "0123456789abcdef" for c in hex_s):
                raise ValueError("P-256 public key hex contains invalid characters")
            raw_b = bytes.fromhex(hex_s)
            return compress_p256_pubkey_33b(raw_b)
    elif isinstance(device_pubkey, (bytes, bytearray, memoryview)):
        raw_b = bytes(device_pubkey)
        if len(raw_b) == 33:
            if raw_b[0] not in (0x02, 0x03):
                raise ValueError("33-byte compressed P-256 key must start with 0x02 or 0x03")
            pub_obj = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw_b)
            raw64 = p256_pubkey_to_raw64(pub_obj)
            validate_p256_raw_pubkey(raw64)
            return raw_b
        if len(raw_b) != 64:
            raise ValueError(f"Expected 64-byte raw or 33-byte compressed P-256 pubkey, got {len(raw_b)} bytes")
        validate_p256_raw_pubkey(raw_b)
        raw64 = raw_b
    else:
        raise ValueError(f"Unsupported P-256 public key type: {type(device_pubkey).__name__}")
    prefix = b"\x03" if (raw64[63] & 1) else b"\x02"
    return prefix + raw64[:32]


def compute_regdevice_pop_digest_v1(
    chain_id_32b: bytes,
    contract_self: str,
    owner: str,
    device_serial: int,
    device_pubkey: bytes | str,
) -> bytes:
    """Exact 105-byte `SP8DE_DEV_POP_V1` preimage SHA-256 matching `ristretto255_dleq.hpp::compute_regdevice_pop_digest_v1`."""
    cid = bytes(chain_id_32b)
    if len(cid) != 32:
        raise ValueError("chain_id_32b must be exact 32 bytes")
    if int(device_serial) < 0 or int(device_serial) > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("device_serial out of uint64 range")
    comp33 = compress_p256_pubkey_33b(device_pubkey)
    preimage = (
        REGDEVICE_POP_DOMAIN_V1
        + cid
        + struct.pack(
            "<QQQ",
            eosio_name_to_u64(contract_self),
            eosio_name_to_u64(owner),
            int(device_serial),
        )
        + comp33
    )
    assert len(preimage) == 105
    return hashlib.sha256(preimage).digest()


def compute_hbbi_hw_cert_digest_v2(
    chain_id_32b: bytes,
    contract_self: str,
    owner: str,
    hw_cert_72b: bytes,
) -> bytes:
    """Exact 138-byte `SP8DE_HBBI_CERT_V2` preimage SHA-256 matching `ristretto255_dleq.hpp::compute_hbbi_hw_cert_digest_v2`."""
    cid = bytes(chain_id_32b)
    cert = bytes(hw_cert_72b)
    if len(cid) != 32:
        raise ValueError("chain_id_32b must be exact 32 bytes")
    if len(cert) != 72:
        raise ValueError("hw_cert_72b must be exact 72 bytes")
    preimage = (
        HBBI_CERT_DOMAIN_V2
        + cid
        + struct.pack("<QQ", eosio_name_to_u64(contract_self), eosio_name_to_u64(owner))
        + cert
    )
    assert len(preimage) == 138
    return hashlib.sha256(preimage).digest()


def compute_qrng_bind_digest_v3(
    chain_id_32b: bytes,
    contract_self: str,
    owner: str,
    device_serial: int,
    nonce_32b: bytes,
) -> bytes:
    """Exact 102-byte `SP8DE_QRNG_BIND_V3` preimage SHA-256 matching `qrandom_paradice.hpp::compute_qrng_bind_digest_v3`."""
    cid = bytes(chain_id_32b)
    nonce = bytes(nonce_32b)
    if len(cid) != 32 or len(nonce) != 32:
        raise ValueError("chain_id_32b and nonce_32b must be exact 32 bytes")
    if not (1 <= int(device_serial) <= 0xFFFFFFFF):
        raise ValueError("device_serial must be positive uint32")
    preimage = (
        QRNG_BIND_DOMAIN_V3
        + cid
        + struct.pack(
            "<QQI",
            eosio_name_to_u64(contract_self),
            eosio_name_to_u64(owner),
            int(device_serial),
        )
        + nonce
    )
    assert len(preimage) == 102
    return hashlib.sha256(preimage).digest()


compute_hw_live_bind_digest_v1 = compute_qrng_bind_digest_v3


def canonicalize_p256_sig_low_s(sig_64b: bytes) -> bytes:
    """Normalize a 64-byte `(r_be32 || s_be32)` ECDSA P-256 signature to canonical low-S."""
    if len(sig_64b) != 64:
        raise ValueError(f"Expected 64-byte raw P-256 signature, got {len(sig_64b)}")
    r = int.from_bytes(sig_64b[:32], "big")
    s = int.from_bytes(sig_64b[32:], "big")
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        raise ValueError("P-256 signature r/s out of group order range")
    if s > P256_HALF_N:
        s = P256_N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def raw64_sig_to_compact_eos_r1(sig_64b: bytes, expected_pubkey_64b: bytes, digest_32b: bytes) -> str:
    """Convert raw 64B `(r || s)` signature into verified compact `SIG_R1_...` with solved `rec_id`."""
    _canon64, _sig65, sig_r1, _rec_id = _finalize_sig64_to_compact(
        bytes(sig_64b), bytes(expected_pubkey_64b), bytes(digest_32b)
    )
    return sig_r1


# ============================================================================
# Batch-A Allowlist & Sorted-Pair SHA-256 Merkle Tree Builder
# ============================================================================


@dataclasses.dataclass(frozen=True)
class BatchADeviceEntry:
    device_serial: int
    hw_major: int
    hw_minor: int
    raw_pubkey_64b: bytes

    @property
    def serial_str(self) -> str:
        return f"QC{self.device_serial:08d}"

    @property
    def pub_r1_key(self) -> str:
        return eosio_r1_pubkey_from_raw64(self.raw_pubkey_64b)

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> "BatchADeviceEntry":
        serial_int = parse_serial_int(doc["serial_number"] if "serial_number" in doc else doc["device_serial"])
        if "hw_major" in doc and "hw_minor" in doc:
            maj, minor = int(doc["hw_major"]), int(doc["hw_minor"])
        else:
            norm = normalize_qcicada_firmware_info(
                str(doc.get("hw_id") or doc.get("hw_info") or "CICADA-QRNG-1.0"),
                sw_version=int(doc.get("sw_version", 0)),
                core_version=int(doc.get("core_version", 0)),
            )
            maj, minor = norm.hw_major, norm.hw_minor
        pub_hex = str(doc.get("device_pubkey_hex") or doc.get("raw_pubkey_hex") or "").strip()
        pub_64b = bytes.fromhex(pub_hex)
        validate_p256_raw_pubkey(pub_64b)
        return cls(
            device_serial=serial_int,
            hw_major=maj,
            hw_minor=minor,
            raw_pubkey_64b=pub_64b,
        )


class BatchAMerkleTree:
    """Deterministic sorted-pair SHA-256 Merkle allowlist for Tier-1 (`Batch-A`) locked OTP sticks."""

    def __init__(self, batch_id: int, entries: Sequence[BatchADeviceEntry]) -> None:
        if not entries:
            raise ValueError("BatchAMerkleTree requires at least 1 allowlisted Batch-A stick")
        if not (1 <= batch_id <= 0xFFFFFFFFFFFFFFFF):
            raise ValueError("batch_id must be positive uint64")

        self.batch_id = int(batch_id)
        seen_serials: set[int] = set()
        seen_pubkeys: set[bytes] = set()
        ordered: List[BatchADeviceEntry] = []
        for item in entries:
            validate_p256_raw_pubkey(item.raw_pubkey_64b)
            if item.device_serial in seen_serials:
                raise ValueError(f"Duplicate Batch-A serial in allowlist: {item.device_serial}")
            if item.raw_pubkey_64b in seen_pubkeys:
                raise ValueError("Duplicate Batch-A device public key in allowlist")
            seen_serials.add(item.device_serial)
            seen_pubkeys.add(item.raw_pubkey_64b)
            ordered.append(item)

        self.entries: Tuple[BatchADeviceEntry, ...] = tuple(ordered)
        self._leaves: Tuple[bytes, ...] = tuple(
            compute_hwbatch_leaf_v1(
                self.batch_id, e.device_serial, e.hw_major, e.hw_minor, e.raw_pubkey_64b
            )
            for e in self.entries
        )
        self._index_by_serial: Dict[int, int] = {
            e.device_serial: idx for idx, e in enumerate(self.entries)
        }
        self._levels: List[List[bytes]] = [list(self._leaves)]
        cur = list(self._leaves)
        while len(cur) > 1:
            if len(cur) % 2 == 1:
                cur.append(cur[-1])
            nxt: List[bytes] = []
            for i in range(0, len(cur), 2):
                nxt.append(hash_sorted_merkle_pair_sha256(cur[i], cur[i + 1]))
            self._levels.append(nxt)
            cur = nxt
        self.merkle_root: bytes = self._levels[-1][0]

    @property
    def device_count(self) -> int:
        return len(self.entries)

    def leaf_for_entry(self, entry: BatchADeviceEntry) -> bytes:
        return compute_hwbatch_leaf_v1(
            self.batch_id,
            entry.device_serial,
            entry.hw_major,
            entry.hw_minor,
            entry.raw_pubkey_64b,
        )

    def get_proof(
        self,
        device_serial: int,
        hw_major: int,
        hw_minor: int,
        raw_pubkey_64b: bytes,
    ) -> Tuple[bytes, List[bytes]]:
        """Return `(leaf_32b, merkle_proof)` if stick matches Batch-A allowlist, else raise `UntrustedHardwareKeyError`."""
        idx = self._index_by_serial.get(int(device_serial))
        if idx is None:
            raise UntrustedHardwareKeyError(
                f"Stick serial {device_serial} is not present in Batch-A Merkle allowlist (batch_id={self.batch_id})"
            )
        cand_leaf = compute_hwbatch_leaf_v1(
            self.batch_id, int(device_serial), int(hw_major), int(hw_minor), bytes(raw_pubkey_64b)
        )
        expected_leaf = self._leaves[idx]
        if not hmac.compare_digest(cand_leaf, expected_leaf):
            raise UntrustedHardwareKeyError(
                f"Stick serial {device_serial} public key or hw_rev does not match Batch-A Merkle leaf"
            )

        proof: List[bytes] = []
        pos = idx
        for level in self._levels[:-1]:
            padded = list(level)
            if len(padded) % 2 == 1:
                padded.append(padded[-1])
            sib_pos = (pos ^ 1)
            proof.append(padded[sib_pos])
            pos //= 2

        if not verify_sorted_merkle_sha256(cand_leaf, proof, self.merkle_root):
            raise RuntimeError("Internal Merkle proof self-check failed")
        return cand_leaf, proof


# ============================================================================
# Serial Wire Transport, Mock Serial State Machine & Safe QCicada Session
# ============================================================================


class ByteSerialTransport(Protocol):
    """Minimal byte-stream serial interface compatible with `pyserial.Serial` and `MockQCicadaSerialTransport`."""

    def write(self, data: bytes) -> int: ...
    def read(self, size: int) -> bytes: ...
    def flush(self) -> None: ...
    def close(self) -> None: ...


class MockQCicadaSerialTransport:
    """Deterministic Crypta Labs v1.8 serial wire state machine for Batch-A (locked OTP) & Batch-B (blank) sticks."""

    def __init__(
        self,
        *,
        serial: str = "QC00010001",
        hw_info: str = "CICADA-QRNG-1.0",
        core_version: int = 0x1000A,
        sw_version: int = 0x5000A,
        otp_locked: bool = True,
        initial_dev_cert_64b: Optional[bytes] = None,
        postprocess: int = 0,
        generate_on_error: int = 0,
        status_flags: int = 0x01,  # bit 0 = started, bits 1..7 = 0 (healthy, zero alarms)
        ready_bytes: int = 4096,
        pre_populated_pubkey: bool = True,
        device_priv_key: Optional[ec.EllipticCurvePrivateKey] = None,
    ) -> None:
        self.serial_str = serial.strip()
        self.hw_info_str = hw_info.strip()
        self.core_version = int(core_version) & 0xFFFFFFFF
        self.sw_version = int(sw_version) & 0xFFFFFFFF
        self.postprocess = int(postprocess) & 0xFF
        self.generate_on_error = int(generate_on_error) & 0x01
        self.status_flags = int(status_flags) & 0xFF
        self.ready_bytes = int(ready_bytes) & 0xFFFFFFFF

        self._rx_buf = bytearray()
        self._tx_log: List[bytes] = []
        self.otp_write_attempts: int = 0
        self.staged_program0_count: int = 0
        self.burned_program1_count: int = 0
        self._closed = False
        self._frame_ctr = 0

        self._internal_priv: Optional[ec.EllipticCurvePrivateKey] = (
            device_priv_key if device_priv_key is not None else ec.generate_private_key(ec.SECP256R1())
        )
        self._staged_priv: Optional[ec.EllipticCurvePrivateKey] = None

        if otp_locked:
            self.otp_locked = True
            self.signed_read_enabled = True
            self._active_pub64 = p256_pubkey_to_raw64(self._internal_priv.public_key())
            if initial_dev_cert_64b is not None:
                if len(initial_dev_cert_64b) != 64 or initial_dev_cert_64b == b"\x00" * 64:
                    raise ValueError("Locked Batch-A stick requires non-zero 64B initial_dev_cert_64b")
                self._otp_cert64 = bytes(initial_dev_cert_64b)
            else:
                self._otp_cert64 = hashlib.sha512(b"MOCK_FACTORY_BATCH_A_CERT:" + self._active_pub64).digest()
            self._staged_cert64: Optional[bytes] = None
        else:
            self.otp_locked = False
            self.signed_read_enabled = False
            self._active_pub64 = (
                p256_pubkey_to_raw64(self._internal_priv.public_key())
                if pre_populated_pubkey
                else (b"\x00" * 64)
            )
            self._otp_cert64 = b"\x00" * 64
            self._staged_cert64 = None

    @property
    def tx_opcodes(self) -> List[int]:
        return [pkt[0] for pkt in self._tx_log if pkt]

    @property
    def device_pubkey_64b(self) -> bytes:
        return self._active_pub64

    def sign_arbitrary_digest_for_test(self, digest_32b: bytes) -> bytes:
        """Test helper simulating enclave/device signing over `SP8DE_GEN_BIND_V1:` digest."""
        assert self._internal_priv is not None
        der = self._internal_priv.sign(bytes(digest_32b), ec.ECDSA(Prehashed(hashes.SHA256())))
        r, s = decode_dss_signature(der)
        if s > P256_ORDER // 2:
            s = P256_ORDER - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def flush(self) -> None:
        self._rx_buf.clear()

    def close(self) -> None:
        # Closing an OS serial handle flushes transient RX bytes while keeping the simulated
        # physical USB stick available for subsequent CLI / session opens.
        self._rx_buf.clear()
        self._closed = False

    def read(self, size: int) -> bytes:
        n = min(int(size), len(self._rx_buf))
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    def write(self, data: bytes) -> int:
        if self._closed:
            raise IOError("Serial transport is closed")
        pkt = bytes(data)
        self._tx_log.append(pkt)
        if not pkt:
            return 0

        op = pkt[0]
        if op == CMD_GET_STATUS:
            self._rx_buf.extend(bytes([RESP_ACK]) + struct.pack("<BI", self.status_flags, self.ready_bytes))
        elif op == CMD_GET_CONFIG:
            # 12B `<BfBBBHH`: startup=1, autocal=1, rct=1, apt=1, bitcnt=1, gen_on_err=bit5
            flags = 0x1F | ((self.generate_on_error & 1) << 5)
            cfg_payload = struct.pack("<BfBBBHH", self.postprocess, 70.0, flags, 8, 64, 256, 1279)
            self._rx_buf.extend(bytes([RESP_CONFIG]) + cfg_payload)
        elif op == CMD_GET_STATISTICS:
            stats_payload = struct.pack("<QIIIIHf", 1048576, 0, 0, 0, 125000, 1279, 70.0)
            self._rx_buf.extend(bytes([RESP_STATISTICS]) + stats_payload)
        elif op == CMD_INFO:
            ser_b = self.serial_str.encode("utf-8")[:23].ljust(24, b"\x00")
            hw_b = self.hw_info_str.encode("utf-8")[:23].ljust(24, b"\x00")
            self._rx_buf.extend(
                bytes([RESP_INFO]) + struct.pack("<II24s24s", self.core_version, self.sw_version, ser_b, hw_b)
            )
        elif op == CMD_GET_DEV_AUTH_PUBKEY:
            self._rx_buf.extend(bytes([RESP_CICADA_DEV_AUTH_PUBKEY_V18]) + self._active_pub64)
        elif op == CMD_GET_DEV_CERTIFICATE:
            cert_out = self._otp_cert64 if self.otp_locked else (self._staged_cert64 or self._otp_cert64)
            self._rx_buf.extend(bytes([RESP_CICADA_DEV_CERT_V18]) + cert_out)
        elif op == CMD_SIGNED_READ:
            if len(pkt) != 3 or not self.signed_read_enabled or self._active_pub64 == b"\x00" * 64:
                self._rx_buf.append(RESP_NACK)
            else:
                req_len = struct.unpack("<H", pkt[1:3])[0]
                if not (1 <= req_len <= 4032) or self.postprocess != 0:
                    self._rx_buf.append(RESP_NACK)
                else:
                    self._frame_ctr += 1
                    seed = f"QCICADA_V18_QRNG:{self.serial_str}:{self._frame_ctr}".encode("utf-8")
                    out_ent = bytearray()
                    blk = 0
                    while len(out_ent) < req_len:
                        out_ent.extend(hashlib.sha256(seed + struct.pack("<I", blk)).digest())
                        blk += 1
                    qrnd = bytes(out_ent[:req_len])
                    assert self._internal_priv is not None
                    der = self._internal_priv.sign(qrnd, ec.ECDSA(hashes.SHA256()))
                    r, s = decode_dss_signature(der)
                    sig64 = r.to_bytes(32, "big") + s.to_bytes(32, "big")
                    self._rx_buf.extend(bytes([RESP_SIGNED_READ]) + qrnd + sig64)
        elif op in OTP_WRITE_OPCODES:
            self.otp_write_attempts += 1
            if self.otp_locked:
                self._rx_buf.append(RESP_NACK)
                return len(pkt)
            # Validate magic `\xA1\x25` and 1's-complement checksum8
            if len(pkt) < 5 or pkt[1:3] != QCICADA_CUSTOM_MAGIC:
                self._rx_buf.append(RESP_NACK)
                return len(pkt)
            body_no_chk = pkt[1:-1]
            expected_chk = calc_qcicada_checksum8(body_no_chk)
            if pkt[-1] != expected_chk:
                self._rx_buf.append(RESP_NACK)
                return len(pkt)
            program_flag = pkt[-2]
            data_field = pkt[3:-2]
            if program_flag not in (0, 1):
                self._rx_buf.append(RESP_NACK)
                return len(pkt)

            if op in (CMD_SET_AUTH, CMD_SET_ENC, CMD_SET_SERIAL, CMD_SET_HW_REV):
                # R-30 / Issue #11: host-chosen key or identity writes (0xF0..0xF3) are strictly forbidden.
                self._rx_buf.append(RESP_NACK)
                return len(pkt)
            elif op == CMD_SET_PROTOCOL_CA:
                if len(data_field) != 64:
                    self._rx_buf.append(RESP_NACK)
                    return len(pkt)
                if program_flag == 0:
                    self._staged_cert64 = bytes(data_field)
                    self.staged_program0_count += 1
                else:
                    # Step 2 one-time OTP burn: generates/locks internal OTP P-256 key & enables Signed Read!
                    if self._active_pub64 == b"\x00" * 64:
                        if self._internal_priv is None:
                            self._internal_priv = ec.generate_private_key(ec.SECP256R1())
                        self._active_pub64 = p256_pubkey_to_raw64(self._internal_priv.public_key())
                    self._otp_cert64 = bytes(data_field)
                    self._staged_cert64 = None
                    self.otp_locked = True
                    self.signed_read_enabled = True
                    self.burned_program1_count += 1
                self._rx_buf.append(RESP_CICADA_SET_OK)
            else:
                self._rx_buf.append(RESP_CICADA_SET_OK)
        else:
            self._rx_buf.append(RESP_NACK)
        return len(pkt)


class SafeQCicadaSession:
    """Hardware-safe Crypta Labs v1.8 session enforcing Batch-A OTP write-block protection (`0xF0..0xF4`).

    Can wrap:
      1. A `ByteSerialTransport` (`pyserial.Serial` or `MockQCicadaSerialTransport`), or
      2. A `pyqcicada 0.1.1` / `libquantra.qcicada_qcc` high-level object via `from_high_level_driver(...)`.
    """

    def __init__(
        self,
        transport: ByteSerialTransport,
        *,
        port_name: str = "/dev/ttyACM0",
    ) -> None:
        self._transport = transport
        self.port = normalize_qcicada_serial_port(port_name)
        self._otp_locked_latched: Optional[bool] = None
        self._ram_staged_in_session: bool = False

    @classmethod
    def open_serial(cls, port: str, *, baudrate: int = 1_000_000, timeout: float = 1.5) -> "SafeQCicadaSession":
        norm_port = normalize_qcicada_serial_port(port)
        # Prefer pyqcicada 0.1.1 raw serial parameters (`1_000_000` 8N1) via pyserial
        import serial  # type: ignore

        ser = serial.Serial(
            norm_port,
            baudrate=baudrate,
            inter_byte_timeout=0.1,
            timeout=timeout,
            write_timeout=timeout,
        )
        return cls(ser, port_name=norm_port)

    def close(self) -> None:
        self._transport.close()

    def _transceive(self, cmd_byte: int, payload: bytes = b"", *, expected_resps: Tuple[int, ...], resp_len: int) -> bytes:
        if cmd_byte in OTP_WRITE_OPCODES and self.is_otp_locked():
            raise OtpAlreadyLockedError(
                f"OTP write command 0x{cmd_byte:02X} strictly refused: QCicada stick on {self.port} "
                "already has a programmed 0xF9 DEV_CERTIFICATE (Batch-A OTP locked)"
            )
        self._transport.flush()
        self._transport.write(bytes([cmd_byte]) + bytes(payload))
        hdr = self._transport.read(1)
        if len(hdr) != 1:
            raise QCicadaRegistryError(f"Timeout reading response header for opcode 0x{cmd_byte:02X} on {self.port}")
        code = hdr[0]
        if code == RESP_NACK:
            raise QCicadaRegistryError(f"QCicada returned NACK (0x12) for opcode 0x{cmd_byte:02X} on {self.port}")
        if code not in expected_resps:
            raise QCicadaRegistryError(
                f"Unexpected response byte 0x{code:02X} for opcode 0x{cmd_byte:02X} on {self.port}"
            )
        if resp_len == 0:
            return b""
        body = self._transport.read(resp_len)
        if len(body) != resp_len:
            raise QCicadaRegistryError(
                f"Truncated payload for opcode 0x{cmd_byte:02X}: expected {resp_len}B, got {len(body)}B"
            )
        return body

    def get_info(self) -> Dict[str, Any]:
        raw = self._transceive(CMD_INFO, expected_resps=(RESP_INFO,), resp_len=56)
        core_v, sw_v, ser_raw, hw_raw = struct.unpack("<II24s24s", raw)
        ser_b = ser_raw.split(b"\x00", 1)[0]
        hw_b = hw_raw.split(b"\x00", 1)[0]
        norm_fw = normalize_qcicada_firmware_info(hw_b, sw_version=core_v if sw_v == 0 else sw_v, core_version=core_v)
        # Preserve exact sw_version / core_version passed in struct
        norm_fw = normalize_qcicada_firmware_info(hw_b, sw_version=sw_v, core_version=core_v)
        serial_str = ser_b.decode("utf-8", errors="strict").strip().upper()
        serial_u32 = parse_serial_int(serial_str)
        return {
            "core_version": core_v,
            "sw_version": sw_v,
            "serial": serial_str,
            "device_serial": serial_u32,
            "hw_info_raw": norm_fw.raw_hw_info,
            "canonical_hw_id": norm_fw.canonical_hw_id,
            "hw_major": norm_fw.hw_major,
            "hw_minor": norm_fw.hw_minor,
            "firmware_info": norm_fw,
        }

    def get_status(self) -> Dict[str, int]:
        raw = self._transceive(CMD_GET_STATUS, expected_resps=(RESP_ACK,), resp_len=5)
        flags, ready = struct.unpack("<BI", raw)
        return {
            "started": flags & 1,
            "startup_test_in_progress": (flags >> 1) & 1,
            "voltage_low": (flags >> 2) & 1,
            "voltage_high": (flags >> 3) & 1,
            "voltage_undefined": (flags >> 4) & 1,
            "bitcount": (flags >> 5) & 1,
            "repetition_count": (flags >> 6) & 1,
            "adaptive_proportion": (flags >> 7) & 1,
            "ready_bytes": ready,
        }

    def get_config(self) -> Dict[str, Any]:
        raw = self._transceive(CMD_GET_CONFIG, expected_resps=(RESP_CONFIG,), resp_len=12)
        pp, init_lvl, bflags, lsbits, hash_in, blk_sz, target = struct.unpack("<BfBBBHH", raw)
        return {
            "postprocess": pp,
            "initial_level": init_lvl,
            "startup_test": bflags & 1,
            "auto_calibration": (bflags >> 1) & 1,
            "repetition_count": (bflags >> 2) & 1,
            "adaptive_proportion": (bflags >> 3) & 1,
            "bit_count": (bflags >> 4) & 1,
            "generate_on_error": (bflags >> 5) & 1,
            "n_lsbits": lsbits,
            "hash_input_size": hash_in,
            "block_size": blk_sz,
            "autocalibration_target": target,
        }

    def get_dev_auth_pubkey(self) -> bytes:
        return self._transceive(
            CMD_GET_DEV_AUTH_PUBKEY,
            expected_resps=(RESP_CICADA_DEV_AUTH_PUBKEY_V18, RESP_CICADA_DEV_AUTH_PUBKEY_ALT),
            resp_len=64,
        )

    def get_dev_certificate(self) -> bytes:
        cert64 = self._transceive(
            CMD_GET_DEV_CERTIFICATE,
            expected_resps=(RESP_CICADA_DEV_CERT_V18, RESP_CICADA_DEV_CERT_ALT),
            resp_len=64,
        )
        if self._otp_locked_latched is None:
            self._otp_locked_latched = is_otp_certificate_programmed(cert64)
        elif not self._ram_staged_in_session and is_otp_certificate_programmed(cert64):
            self._otp_locked_latched = True
        return cert64

    def is_otp_locked(self) -> bool:
        if self._otp_locked_latched is None:
            self.get_dev_certificate()
        return bool(self._otp_locked_latched)

    def read_signed_32b(self) -> Tuple[bytes, bytes]:
        """Execute live `32-byte` (`256-bit`) `0x51` signed read and return `(entropy_32b, sig_64b)`."""
        self._transport.flush()
        self._transport.write(bytes([CMD_SIGNED_READ]) + struct.pack("<H", LIVE_SIGNED_READ_BYTES))
        hdr = self._transport.read(1)
        if len(hdr) == 1 and hdr[0] == RESP_NACK:
            raise QCicadaNotReadyError(f"QCicada 0x51 signed read failed with response 0x12 on {self.port}")
        if len(hdr) != 1 or hdr[0] != RESP_SIGNED_READ:
            code_s = f"0x{hdr[0]:02X}" if hdr else "EOF"
            raise QCicadaRegistryError(f"QCicada 0x51 signed read failed with response {code_s} on {self.port}")
        body = self._transport.read(LIVE_SIGNED_READ_BYTES + 64)
        if len(body) != LIVE_SIGNED_READ_BYTES + 64:
            raise QCicadaRegistryError(
                f"QCicada 0x51 signed read truncated: expected {LIVE_SIGNED_READ_BYTES + 64}B, got {len(body)}B"
            )
        entropy_32b = body[:LIVE_SIGNED_READ_BYTES]
        sig_64b = body[LIVE_SIGNED_READ_BYTES:]
        if len(set(entropy_32b)) < 8:
            raise QCicadaHealthConfigError("Degenerate low-diversity 32-byte frame rejected during 0x51 signed read")
        return entropy_32b, sig_64b

    def send_otp_custom_set(self, opcode: int, data: bytes, *, program: int) -> None:
        """Send `0xF4` (`CMD_SET_PROTOCOL_CA`) ONLY in air-gapped ceremony tests on unlocked sticks (`0xF0..0xF3` strictly prohibited!)."""
        if opcode not in OTP_WRITE_OPCODES:
            raise ValueError(f"Invalid OTP custom opcode: 0x{opcode:02X}")
        if self.is_otp_locked():
            raise OtpAlreadyLockedError(
                f"REFUSED 0x{opcode:02X} (program={program}): stick on {self.port} is Batch-A OTP-locked!"
            )
        if opcode in (CMD_SET_AUTH, CMD_SET_ENC, CMD_SET_SERIAL, CMD_SET_HW_REV):
            raise UntrustedHardwareKeyError(
                f"REFUSED 0x{opcode:02X}: host-side key/identity write opcodes (0xF0..0xF3) are strictly prohibited "
                "(R-30 / Issue #11 — QCicada P-256 keys must originate inside the factory MCU)"
            )
        frame = pack_qcicada_custom_set_frame(opcode, data, program)
        self._transport.flush()
        self._transport.write(frame)
        resp = self._transport.read(1)
        if len(resp) != 1 or resp[0] != RESP_CICADA_SET_OK:
            code_s = f"0x{resp[0]:02X}" if resp else "EOF"
            raise QCicadaRegistryError(
                f"QCicada custom write 0x{opcode:02X} (program={program}) failed with {code_s}"
            )
        if program == 0:
            self._ram_staged_in_session = True
        elif opcode == CMD_SET_PROTOCOL_CA and program == 1:
            self._otp_locked_latched = True
            self._ram_staged_in_session = False


# ============================================================================
# Server-Side Tier-1 Voucher, On-Chain Action Builders & Verifier Mirror
# ============================================================================


@dataclasses.dataclass(frozen=True)
class StickInspectionReport:
    port: str
    tier: QCicadaFleetTier
    otp_locked: bool
    serial_str: str
    device_serial: int
    canonical_hw_id: str
    hw_major: int
    hw_minor: int
    sw_version: Tuple[int, int]
    core_version: Tuple[int, int]
    raw_pubkey_64b: bytes
    pub_r1_key: str
    dev_certificate_64b: bytes
    config: Dict[str, Any]
    status: Dict[str, int]


@dataclasses.dataclass(frozen=True)
class Tier1BatchAEnrollmentResult:
    tier: int
    batch_id: int
    serial_str: str
    device_serial: int
    canonical_hw_id: str
    hw_major: int
    hw_minor: int
    raw_pubkey_hex: str
    device_pub_r1: str
    merkle_leaf_hex: str
    merkle_proof_hex: Tuple[str, ...]
    merkle_root_hex: str
    live_qc51_entropy_hex: str
    live_qc51_sig_hex: str
    ca_v2_pubkey_hex: str
    ca_v2_pub_r1: str
    ca_v2_voucher_payload_hex: str
    ca_v2_voucher_sig_hex: str
    reggenhw_action: Optional[Dict[str, Any]]


@dataclasses.dataclass(frozen=True)
class Tier2BatchBProvisionResult:
    tier: int
    batch_id: int
    serial_str: str
    device_serial: int
    canonical_hw_id: str
    hw_major: int
    hw_minor: int
    raw_pubkey_hex: str
    device_pub_r1: str
    hbbi_cert_payload_72b_hex: str
    ca_v2_cert_sig_64b_hex: str
    ca_v2_cert_sig_r1: str
    ca_v2_pubkey_hex: str
    ca_v2_pub_r1: str
    dry_run_staged: bool
    otp_burned: bool
    live_qc51_verified: bool
    reggenhw_action: Optional[Dict[str, Any]]


def pack_tier1_enrollment_voucher_payload(
    *,
    batch_id: int,
    device_serial: int,
    hw_major: int,
    hw_minor: int,
    raw_pubkey_64b: bytes,
    merkle_leaf_32b: bytes,
    merkle_root_32b: bytes,
    live_qc51_frame_32b: bytes,
) -> bytes:
    """Pack canonical server-side `CA_V2` enrollment voucher payload for Tier-1 (`Batch-A`) sticks."""
    validate_p256_raw_pubkey(raw_pubkey_64b)
    if len(merkle_leaf_32b) != 32 or len(merkle_root_32b) != 32 or len(live_qc51_frame_32b) != 32:
        raise ValueError("Merkle leaf, root, and live 0x51 frame must each be 32 bytes")
    live_frame_digest = hashlib.sha256(live_qc51_frame_32b).digest()
    return (
        TIER1_VOUCHER_DOMAIN_V1
        + struct.pack("<QIBB", int(batch_id), int(device_serial), int(hw_major), int(hw_minor))
        + bytes(raw_pubkey_64b)
        + bytes(merkle_leaf_32b)
        + bytes(merkle_root_32b)
        + live_frame_digest
    )


def sign_tier1_enrollment_voucher(ca_v2_signer: ProtocolCASigner, voucher_payload: bytes) -> bytes:
    """Sign Tier-1 `Batch-A` enrollment voucher inside sealed `ProtocolCASigner` (zero key export!)."""
    r, s = ca_v2_signer._sign_digest_or_payload(bytes(voucher_payload))
    if s > P256_ORDER // 2:
        s = P256_ORDER - s
    sig64 = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    if not verify_raw_p256_ecdsa(ca_v2_signer.ca_public_key_raw64(), voucher_payload, sig64, require_low_s=True):
        raise RuntimeError("CA_V2 voucher signature self-check failed")
    return sig64


def verify_tier1_enrollment_voucher(
    ca_v2_pubkey_64b: bytes,
    voucher_payload: bytes,
    voucher_sig_64b: bytes,
) -> bool:
    """Verify server-side `CA_V2` canonical low-S signature over a Tier-1 enrollment voucher."""
    if not voucher_payload.startswith(TIER1_VOUCHER_DOMAIN_V1):
        return False
    return verify_raw_p256_ecdsa(ca_v2_pubkey_64b, voucher_payload, voucher_sig_64b, require_low_s=True)


def build_pubhwbatch_action(
    *,
    contract_account: str = "qrandom.para",
    admin_account: str = "spade.admin",
    batch_id: int,
    tier: QCicadaFleetTier,
    merkle_root_32b: bytes = b"\x00" * 32,
    ca_v2_pub_r1: str = "",
    device_count: int = 0,
    active: bool = True,
    batch_label: str = "",
) -> Dict[str, Any]:
    """Construct exact `qrandom_paradice::pubhwbatch` Antelope action payload."""
    return {
        "account": contract_account,
        "name": "pubhwbatch",
        "authorization": [{"actor": admin_account, "permission": "active"}],
        "data": {
            "batch_id": int(batch_id),
            "tier": int(tier.value),
            "merkle_root": bytes(merkle_root_32b).hex(),
            "ca_v2_pubkey": ca_v2_pub_r1,
            "device_count": int(device_count),
            "active": bool(active),
            "batch_label": str(batch_label),
        },
    }


def build_reggenhw_action(
    *,
    contract_account: str = "qrandom.para",
    owner: str,
    batch_id: int,
    chip_id: int,
    device_pubkey_r1: str = "",
    device_pubkey: Optional[str] = None,
    raw_pubkey_64b: bytes,
    device_serial: int,
    hw_major: int,
    hw_minor: int,
    staked_spx_units: int,
    nonce_32b: bytes,
    merkle_proof: Sequence[bytes],
    ca_cert_sig_r1: str,
    live_bind_sig_r1: str,
) -> Dict[str, Any]:
    """Construct exact `qrandom_paradice::reggenhw` Antelope action payload."""
    eff_pk = (device_pubkey_r1 or device_pubkey or "").strip()
    if not eff_pk:
        eff_pk = eosio_r1_pubkey_from_raw64(bytes(raw_pubkey_64b))
    return {
        "account": contract_account,
        "name": "reggenhw",
        "authorization": [{"actor": owner, "permission": "active"}],
        "data": {
            "owner": owner,
            "batch_id": int(batch_id),
            "chip_id": int(chip_id),
            "device_pubkey": eff_pk,
            "raw_pubkey_64b": bytes(raw_pubkey_64b).hex(),
            "device_serial": int(device_serial),
            "hw_major": int(hw_major),
            "hw_minor": int(hw_minor),
            "staked_spx_units": int(staked_spx_units),
            "nonce_32b": bytes(nonce_32b).hex(),
            "merkle_proof": [bytes(p).hex() for p in merkle_proof],
            "ca_cert_sig_r1": ca_cert_sig_r1,
            "live_bind_sig_r1": live_bind_sig_r1,
        },
    }


class QRandomParadiceHwRegistryMirror:
    """Bit-for-bit Python verification mirror of `qrandom_paradice::{pubhwbatch, reggenhw}` (`src/qrandom_paradice.cpp`)."""

    def __init__(
        self,
        contract_self: str = "qrandom.para",
        *,
        chain_id_32b: Optional[bytes] = None,
    ) -> None:
        self.contract_self = contract_self
        if chain_id_32b is not None:
            cid = bytes(chain_id_32b)
            if len(cid) != 32 or cid == b"\x00" * 32:
                raise ValueError("chain_id_32b must be a non-zero 32-byte digest")
            self.chain_id_32b = cid
            self._strict_v3_only = True
        else:
            self.chain_id_32b = bytes.fromhex(CANONICAL_CHAIN_ID)
            self._strict_v3_only = False
        self._batches: Dict[int, Dict[str, Any]] = {}
        self._generators_by_owner: Dict[str, Dict[str, Any]] = {}
        self._gensticks_by_owner: Dict[str, Dict[str, Any]] = {}
        self._genmeta_by_owner: Dict[str, Dict[str, Any]] = {}
        self._devbinds_by_serial: Dict[int, int] = {}

    def pubhwbatch(
        self,
        *,
        batch_id: int,
        tier: int,
        merkle_root_32b: bytes = b"\x00" * 32,
        ca_v2_pubkey_64b: Optional[bytes] = None,
        device_count: int = 0,
        active: bool = True,
        batch_label: str = "",
    ) -> None:
        if batch_id <= 0:
            raise ValueError("batch_id must be positive")
        if tier not in (1, 2):
            raise ValueError("tier must be 1 (Batch-A Merkle allowlist) or 2 (Batch-B CA_V2)")
        if len(batch_label.encode("utf-8")) > 128:
            raise ValueError("batch_label exceeds 128 bytes")
        if tier == 1:
            if len(merkle_root_32b) != 32 or merkle_root_32b == b"\x00" * 32:
                raise ValueError("Tier-1 Batch-A requires non-zero merkle_root")
            if device_count <= 0:
                raise ValueError("Tier-1 Batch-A requires positive device_count")
            ca_raw = b""
            ca_r1 = ""
        else:
            if ca_v2_pubkey_64b is None:
                raise ValueError("Tier-2 Batch-B requires valid compressed PUB_R1 ca_v2_pubkey")
            validate_p256_raw_pubkey(ca_v2_pubkey_64b)
            ca_raw = bytes(ca_v2_pubkey_64b)
            ca_r1 = eosio_r1_pubkey_from_raw64(ca_raw)
        self._batches[int(batch_id)] = {
            "batch_id": int(batch_id),
            "tier": int(tier),
            "merkle_root": bytes(merkle_root_32b),
            "ca_v2_pubkey_64b": ca_raw,
            "ca_v2_pub_r1": ca_r1,
            "device_count": int(device_count),
            "registered_count": 0,
            "last_bind_nonce": 0,
            "active": bool(active),
            "batch_label": batch_label,
        }

    def reggenhw(
        self,
        *,
        owner: str,
        batch_id: int,
        chip_id: int,
        device_pubkey_r1: str,
        raw_pubkey_64b: bytes,
        device_serial: int,
        hw_major: int,
        hw_minor: int,
        staked_spx_units: int,
        nonce_32b: bytes,
        merkle_proof: Sequence[bytes],
        ca_cert_sig_r1: str,
        live_bind_sig_r1: str,
        operator_group_id: str = "",
    ) -> Dict[str, Any]:
        eosio_name_to_u64(owner)
        if chip_id <= 0 or device_serial <= 0:
            raise ValueError("chip_id and device_serial must be positive")
        if hw_major <= 0:
            raise ValueError("hw_major must be >= 1 (SEC-07 <HBBI invariant)")
        if staked_spx_units < MIN_GENERATOR_STAKE_UNITS:
            raise PermissionError("generator requires at least 100000.0000 SPAX stake")

        validate_p256_raw_pubkey(raw_pubkey_64b)
        expected_r1 = eosio_r1_pubkey_from_raw64(raw_pubkey_64b)
        if device_pubkey_r1 != expected_r1:
            raise ValueError("device_pubkey compressed PUB_R1 does not match raw_pubkey_64b")

        batch = self._batches.get(int(batch_id))
        if batch is None or not batch["active"]:
            raise LookupError("hwbatch not found or inactive")
        if batch["device_count"] > 0 and batch["registered_count"] >= batch["device_count"]:
            raise PermissionError("hwbatch device_count capacity reached")

        if bytes(nonce_32b) == b"\x00" * 32:
            raise ValueError("nonce_32b must be non-zero")
        bind_seq = extract_gen_bind_nonce_seq(nonce_32b)
        prev_serial_nonce = self._devbinds_by_serial.get(int(device_serial))
        if prev_serial_nonce is not None:
            if bind_seq <= prev_serial_nonce:
                raise ValueError("non-monotonic per-serial hardware bind nonce_32b")
        elif bind_seq <= 0:
            raise ValueError("hardware bind nonce_32b sequence must be positive")
        if not self._strict_v3_only and bind_seq <= batch["last_bind_nonce"]:
            raise ValueError("non-monotonic hardware bind nonce_32b")

        if batch["tier"] == 1:
            leaf = compute_hwbatch_leaf_v1(batch_id, device_serial, hw_major, hw_minor, raw_pubkey_64b)
            if not verify_sorted_merkle_sha256(leaf, merkle_proof, batch["merkle_root"]):
                raise UntrustedHardwareKeyError("Tier-1 Batch-A Merkle allowlist proof verification failed")
        elif batch["tier"] == 2:
            cert_72b = pack_hbbi_cert_72b(hw_major, hw_minor, device_serial, raw_pubkey_64b)
            cert_dig_v2 = compute_hbbi_hw_cert_digest_v2(self.chain_id_32b, self.contract_self, owner, cert_72b)
            compact_ca = decode_sig_r1_to_compact65(ca_cert_sig_r1)
            if int.from_bytes(compact_ca[33:65], "big") > P256_HALF_N:
                raise UntrustedHardwareKeyError("Non-canonical high-S ca_cert_sig_r1 rejected")
            rec_ca = recover_p256_pubkey_from_compact_sig(cert_dig_v2, compact_ca)
            ca_ok = hmac.compare_digest(rec_ca, batch["ca_v2_pubkey_64b"])
            if not ca_ok and not self._strict_v3_only:
                rec_ca_v1 = recover_p256_pubkey_from_compact_sig(hashlib.sha256(cert_72b).digest(), compact_ca)
                ca_ok = hmac.compare_digest(rec_ca_v1, batch["ca_v2_pubkey_64b"])
            if not ca_ok:
                raise UntrustedHardwareKeyError("Tier-2 Batch-B CA_V2 <HBBI certificate verification failed")
        else:
            raise ValueError("unsupported hwbatch tier")

        bind_dig_v3 = compute_qrng_bind_digest_v3(
            self.chain_id_32b, self.contract_self, owner, device_serial, nonce_32b
        )
        compact_bind = decode_sig_r1_to_compact65(live_bind_sig_r1)
        if int.from_bytes(compact_bind[33:65], "big") > P256_HALF_N:
            raise UntrustedHardwareKeyError("Non-canonical high-S live_bind_sig_r1 rejected")
        rec_dev = recover_p256_pubkey_from_compact_sig(bind_dig_v3, compact_bind)
        bind_ok = hmac.compare_digest(rec_dev, bytes(raw_pubkey_64b))
        if not bind_ok and not self._strict_v3_only:
            bind_dig_v1 = compute_gen_bind_digest_v1(self.contract_self, owner, device_serial, nonce_32b)
            rec_dev_v1 = recover_p256_pubkey_from_compact_sig(bind_dig_v1, compact_bind)
            bind_ok = hmac.compare_digest(rec_dev_v1, bytes(raw_pubkey_64b))
        if not bind_ok:
            raise UntrustedHardwareKeyError("Live 0x51 hardware possession signature verification failed")

        if owner in self._generators_by_owner or owner in self._gensticks_by_owner:
            raise FileExistsError("generator already registered")
        for existing in self._generators_by_owner.values():
            if existing["chip_id"] == chip_id:
                raise FileExistsError("duplicate chip_id")
            if existing["device_serial"] == device_serial:
                raise FileExistsError("duplicate QCicada device_serial")
            if existing["device_pubkey"] == device_pubkey_r1:
                raise FileExistsError("duplicate QCicada device_pubkey")
        for gs in self._gensticks_by_owner.values():
            if gs["stick_pubkey_r1"] == device_pubkey_r1:
                raise FileExistsError("duplicate QCicada stick_pubkey_r1")

        op_group = (operator_group_id or "").strip()
        if not op_group:
            op_group = "spade.fleet" if owner.startswith(("genqcicada", "qnttestgen", "spade.")) else owner
        eosio_name_to_u64(op_group)

        batch["registered_count"] += 1
        batch["last_bind_nonce"] = max(int(batch["last_bind_nonce"]), bind_seq)
        self._devbinds_by_serial[int(device_serial)] = bind_seq
        row = {
            "owner": owner,
            "chip_id": int(chip_id),
            "device_pubkey": device_pubkey_r1,
            "device_serial": int(device_serial),
            "staked_spx_units": int(staked_spx_units),
            "operator_group_id": op_group,
        }
        self._generators_by_owner[owner] = row
        self._gensticks_by_owner[owner] = {
            "owner": owner,
            "stick_pubkey_r1": device_pubkey_r1,
            "batch_id": int(batch_id),
            "stick_attest_mode": 0,
            "device_serial": int(device_serial),
        }
        self._genmeta_by_owner[owner] = {
            "owner": owner,
            "operator_group_id": op_group,
            "last_ticket_seq": 0,
        }
        return row


# ============================================================================
# Two-Tier Provisioning & Enrollment Orchestrator
# ============================================================================


class TwoTierQCicadaRegistry:
    """Fleet classifier, Batch-A Merkle allowlist verifier, and offline Batch-B OTP provisioner."""

    def __init__(
        self,
        *,
        ca_v2_signer: Optional[ProtocolCASigner] = None,
        batch_a_tree: Optional[BatchAMerkleTree] = None,
        contract_account: str = "qrandom.para",
        chain_id: str | bytes = CANONICAL_CHAIN_ID,
    ) -> None:
        self.ca_v2_signer = ca_v2_signer
        self.batch_a_tree = batch_a_tree
        self.contract_account = contract_account
        if isinstance(chain_id, (bytes, bytearray)):
            cid = bytes(chain_id)
        else:
            cid = bytes.fromhex(str(chain_id).strip().lower())
        if len(cid) != 32:
            raise ValueError("chain_id must be 32 bytes (or 64-hex string)")
        self.chain_id_32b = cid

    def inspect_and_classify(self, session: SafeQCicadaSession) -> StickInspectionReport:
        """Inspect `get_info()`, `get_config()`, `get_status()`, `0xF9`, and `0xF7` without any OTP writes."""
        info = session.get_info()
        cfg = session.get_config()
        status = session.get_status()
        verify_qcicada_config_and_status(cfg, status)

        cert64 = session.get_dev_certificate()
        locked = is_otp_certificate_programmed(cert64)
        pub64 = session.get_dev_auth_pubkey()

        if locked:
            validate_p256_raw_pubkey(pub64)
            pub_r1 = eosio_r1_pubkey_from_raw64(pub64)
            tier = QCicadaFleetTier.TIER1_BATCH_A_MERKLE
        else:
            pub_r1 = eosio_r1_pubkey_from_raw64(pub64) if pub64 != b"\x00" * 64 else ""
            tier = QCicadaFleetTier.TIER2_BATCH_B_CA_V2

        fw: NormalizedFirmwareInfo = info["firmware_info"]
        return StickInspectionReport(
            port=session.port,
            tier=tier,
            otp_locked=locked,
            serial_str=info["serial"],
            device_serial=info["device_serial"],
            canonical_hw_id=fw.canonical_hw_id,
            hw_major=fw.hw_major,
            hw_minor=fw.hw_minor,
            sw_version=fw.sw_version,
            core_version=fw.core_version,
            raw_pubkey_64b=pub64,
            pub_r1_key=pub_r1,
            dev_certificate_64b=cert64,
            config=cfg,
            status=status,
        )

    def enroll_tier1_batch_a(
        self,
        session: SafeQCicadaSession,
        *,
        operator_burn_otp: bool = False,
        owner: Optional[str] = None,
        chip_id: int = 1,
        bind_nonce_seq: int = 1,
        staked_spx_units: int = MIN_GENERATOR_STAKE_UNITS,
        live_bind_signer_fn: Optional[Any] = None,
    ) -> Tier1BatchAEnrollmentResult:
        """Enroll an already-flashed OTP-locked `Batch-A` stick (ZERO `0xF0..0xF4` writes!)."""
        report = self.inspect_and_classify(session)
        if operator_burn_otp:
            raise OtpAlreadyLockedError(
                f"--operator-burn-otp refused on Batch-A stick {report.serial_str} ({report.port}): "
                "0xF9 DEV_CERTIFICATE is already programmed and OTP fuses are locked!"
            )
        if not report.otp_locked or report.tier != QCicadaFleetTier.TIER1_BATCH_A_MERKLE:
            raise QCicadaRegistryError(
                f"Stick {report.serial_str} has blank 0xF9 certificate; route to Tier-2 Batch-B provisioning instead"
            )
        if self.batch_a_tree is None:
            raise QCicadaRegistryError("Tier-1 Batch-A enrollment requires a configured BatchAMerkleTree allowlist")
        if self.ca_v2_signer is None:
            raise QCicadaRegistryError("Tier-1 Batch-A voucher issuance requires server-side ProtocolCASigner (CA_V2)")

        # 1. Execute live 32-byte (256-bit) 0x51 signed read & verify P-256 ECDSA signature
        entropy_32b, sig_64b = session.read_signed_32b()
        if not verify_raw_p256_ecdsa(report.raw_pubkey_64b, entropy_32b, sig_64b, require_low_s=False):
            raise UntrustedHardwareKeyError("Batch-A live 32-byte 0x51 signed read ECDSA verification failed")

        # 2. Verify Batch-A Merkle allowlist inclusion (`SP8DE_HWBATCH_LEAF_V1:`)
        leaf_32b, proof = self.batch_a_tree.get_proof(
            report.device_serial,
            report.hw_major,
            report.hw_minor,
            report.raw_pubkey_64b,
        )

        # 3. Issue server-side CA_V2 enrollment voucher (zero private key export!)
        voucher_payload = pack_tier1_enrollment_voucher_payload(
            batch_id=self.batch_a_tree.batch_id,
            device_serial=report.device_serial,
            hw_major=report.hw_major,
            hw_minor=report.hw_minor,
            raw_pubkey_64b=report.raw_pubkey_64b,
            merkle_leaf_32b=leaf_32b,
            merkle_root_32b=self.batch_a_tree.merkle_root,
            live_qc51_frame_32b=entropy_32b,
        )
        voucher_sig_64b = sign_tier1_enrollment_voucher(self.ca_v2_signer, voucher_payload)
        ca_v2_pub64 = self.ca_v2_signer.ca_public_key_raw64()
        ca_v2_pub_r1 = eosio_r1_pubkey_from_raw64(ca_v2_pub64)

        reggenhw_act: Optional[Dict[str, Any]] = None
        if owner:
            nonce_32b = make_gen_bind_nonce_32b(bind_nonce_seq)
            bind_dig = compute_qrng_bind_digest_v3(
                self.chain_id_32b, self.contract_account, owner, report.device_serial, nonce_32b
            )
            if callable(live_bind_signer_fn):
                bind_sig_raw64 = bytes(live_bind_signer_fn(bind_dig))
                live_bind_sig_r1 = raw64_sig_to_compact_eos_r1(bind_sig_raw64, report.raw_pubkey_64b, bind_dig)
            else:
                # Dummy placeholder sig_r1 when building offline action template without digest signer
                live_bind_sig_r1 = ""
            reggenhw_act = build_reggenhw_action(
                contract_account=self.contract_account,
                owner=owner,
                batch_id=self.batch_a_tree.batch_id,
                chip_id=chip_id,
                device_pubkey_r1=report.pub_r1_key,
                raw_pubkey_64b=report.raw_pubkey_64b,
                device_serial=report.device_serial,
                hw_major=report.hw_major,
                hw_minor=report.hw_minor,
                staked_spx_units=staked_spx_units,
                nonce_32b=nonce_32b,
                merkle_proof=proof,
                ca_cert_sig_r1="",
                live_bind_sig_r1=live_bind_sig_r1,
            )

        return Tier1BatchAEnrollmentResult(
            tier=int(QCicadaFleetTier.TIER1_BATCH_A_MERKLE.value),
            batch_id=self.batch_a_tree.batch_id,
            serial_str=report.serial_str,
            device_serial=report.device_serial,
            canonical_hw_id=report.canonical_hw_id,
            hw_major=report.hw_major,
            hw_minor=report.hw_minor,
            raw_pubkey_hex=report.raw_pubkey_64b.hex(),
            device_pub_r1=report.pub_r1_key,
            merkle_leaf_hex=leaf_32b.hex(),
            merkle_proof_hex=tuple(p.hex() for p in proof),
            merkle_root_hex=self.batch_a_tree.merkle_root.hex(),
            live_qc51_entropy_hex=entropy_32b.hex(),
            live_qc51_sig_hex=canonicalize_p256_sig_low_s(sig_64b).hex(),
            ca_v2_pubkey_hex=ca_v2_pub64.hex(),
            ca_v2_pub_r1=ca_v2_pub_r1,
            ca_v2_voucher_payload_hex=voucher_payload.hex(),
            ca_v2_voucher_sig_hex=voucher_sig_64b.hex(),
            reggenhw_action=reggenhw_act,
        )

    def provision_tier2_batch_b(
        self,
        session: SafeQCicadaSession,
        *,
        batch_id: int = 202,
        operator_burn_otp: bool = False,
        owner: Optional[str] = None,
        chip_id: int = 1,
        bind_nonce_seq: int = 1,
        staked_spx_units: int = MIN_GENERATOR_STAKE_UNITS,
        live_bind_signer_fn: Optional[Any] = None,
        allow_airgapped_ca_ceremony: bool = False,
    ) -> Tier2BatchBProvisionResult:
        """Disabled by default (R-30 / Issue #11): client/user-side Batch-B OTP burning is prohibited.

        Even when `allow_airgapped_ca_ceremony=True` is explicitly passed on an offline SP8DE operator
        station, `0xF0` (`CMD_SET_AUTH`) is NEVER called: the stick MUST already possess a non-zero
        factory-generated `0xF7` (`DEV_AUTH_PUBKEY`) P-256 public key from Crypta Labs manufacture.
        """
        if not allow_airgapped_ca_ceremony:
            raise UntrustedHardwareKeyError(
                "Tier-2 Batch-B OTP burning is disabled in client/public tooling (R-30 / Issue #11); "
                "Mode-2 enrollment accepts only factory-keyed OTP-locked Batch-A sticks in pubhwbatch"
            )
        if self.ca_v2_signer is None:
            raise QCicadaRegistryError(
                "Air-gapped CA ceremony requires a local sealed CA_V2 signer (never served over HTTP)"
            )

        report = self.inspect_and_classify(session)
        if report.otp_locked:
            raise OtpAlreadyLockedError(
                f"Cannot stamp stick {report.serial_str} ({report.port}): "
                "0xF9 DEV_CERTIFICATE is already programmed (OTP locked)!"
            )

        pub64 = report.raw_pubkey_64b
        if pub64 == b"\x00" * 64:
            raise UntrustedHardwareKeyError(
                f"Stick {report.serial_str} returned all-zero 0xF7 DEV_AUTH_PUBKEY; "
                "host-assisted 0xF0 key provisioning is prohibited (R-30 / Issue #11)"
            )

        validate_p256_raw_pubkey(pub64)
        dev_pub_r1 = eosio_r1_pubkey_from_raw64(pub64)
        ca_v2_pub64 = self.ca_v2_signer.ca_public_key_raw64()
        ca_v2_pub_r1 = eosio_r1_pubkey_from_raw64(ca_v2_pub64)

        # Sign canonical 72-byte `<HBBI` certificate payload with local sealed CA_V2
        hbbi_72b = pack_hbbi_cert_72b(report.hw_major, report.hw_minor, report.device_serial, pub64)
        cert_sig_64b = self.ca_v2_signer.sign_device_certificate(
            report.canonical_hw_id, report.device_serial, pub64
        )
        if not verify_device_certificate(ca_v2_pub64, report.canonical_hw_id, report.device_serial, pub64, cert_sig_64b):
            raise RuntimeError("Local CA_V2 <HBBI signature failed pre-staging self-verification")

        # Step 1 (Mandatory): Run `program = 0` dry-run staging (`0xF4` + `\xA1\x25` + 64B sig + program=0 + chk8)
        session.send_otp_custom_set(CMD_SET_PROTOCOL_CA, cert_sig_64b, program=0)
        staged_readback = session.get_dev_certificate()
        if staged_readback != cert_sig_64b:
            raise QCicadaRegistryError("Batch-B Step 1 (program=0) dry-run staging readback mismatch")

        cert_digest = hashlib.sha256(hbbi_72b).digest()
        ca_cert_sig_r1 = raw64_sig_to_compact_eos_r1(cert_sig_64b, ca_v2_pub64, cert_digest)

        if not operator_burn_otp:
            return Tier2BatchBProvisionResult(
                tier=int(QCicadaFleetTier.TIER2_BATCH_B_CA_V2.value),
                batch_id=int(batch_id),
                serial_str=report.serial_str,
                device_serial=report.device_serial,
                canonical_hw_id=report.canonical_hw_id,
                hw_major=report.hw_major,
                hw_minor=report.hw_minor,
                raw_pubkey_hex=pub64.hex(),
                device_pub_r1=dev_pub_r1,
                hbbi_cert_payload_72b_hex=hbbi_72b.hex(),
                ca_v2_cert_sig_64b_hex=cert_sig_64b.hex(),
                ca_v2_cert_sig_r1=ca_cert_sig_r1,
                ca_v2_pubkey_hex=ca_v2_pub64.hex(),
                ca_v2_pub_r1=ca_v2_pub_r1,
                dry_run_staged=True,
                otp_burned=False,
                live_qc51_verified=False,
                reggenhw_action=None,
            )

        # Step 2 (Explicit `--operator-burn-otp` in air-gapped CA ceremony): One-time `0xF4` (`program = 1`) CA stamp ONLY (zero `0xF0` writes!).
        session.send_otp_custom_set(CMD_SET_PROTOCOL_CA, cert_sig_64b, program=1)

        # Post-burn readback verification: `72B <HBBI` under `ca_pubkey_v2` + live 32-byte `0x51` signed read!
        burned_pub64 = session.get_dev_auth_pubkey()
        burned_cert64 = session.get_dev_certificate()
        if burned_pub64 != pub64 or burned_cert64 != cert_sig_64b:
            raise QCicadaRegistryError("Batch-B Step 2 (program=1) OTP readback mismatch")
        if not verify_device_certificate(
            ca_v2_pub64, report.canonical_hw_id, report.device_serial, burned_pub64, burned_cert64
        ):
            raise UntrustedHardwareKeyError("Post-burn 72B <HBBI certificate verification under CA_V2 failed")

        entropy_32b, sig_64b = session.read_signed_32b()
        if not verify_raw_p256_ecdsa(burned_pub64, entropy_32b, sig_64b, require_low_s=False):
            raise UntrustedHardwareKeyError("Post-burn live 32-byte 0x51 signed read verification failed")

        reggenhw_act: Optional[Dict[str, Any]] = None
        if owner:
            nonce_32b = make_gen_bind_nonce_32b(bind_nonce_seq)
            bind_dig = compute_qrng_bind_digest_v3(
                self.chain_id_32b, self.contract_account, owner, report.device_serial, nonce_32b
            )
            live_bind_sig_r1 = (
                raw64_sig_to_compact_eos_r1(bytes(live_bind_signer_fn(bind_dig)), burned_pub64, bind_dig)
                if callable(live_bind_signer_fn)
                else ""
            )
            cert_v2_preimage = (
                HBBI_CERT_DOMAIN_V2
                + self.chain_id_32b
                + struct.pack("<QQ", eosio_name_to_u64(self.contract_account), eosio_name_to_u64(owner))
                + hbbi_72b
            )
            cert_v2_dig = hashlib.sha256(cert_v2_preimage).digest()
            c_r, c_s = self.ca_v2_signer._sign_digest_or_payload(cert_v2_preimage)
            if c_s > P256_ORDER // 2:
                c_s = P256_ORDER - c_s
            owner_ca_cert_sig_r1 = raw64_sig_to_compact_eos_r1(
                c_r.to_bytes(32, "big") + c_s.to_bytes(32, "big"),
                ca_v2_pub64,
                cert_v2_dig,
            )
            reggenhw_act = build_reggenhw_action(
                contract_account=self.contract_account,
                owner=owner,
                batch_id=batch_id,
                chip_id=chip_id,
                device_pubkey_r1=dev_pub_r1,
                raw_pubkey_64b=burned_pub64,
                device_serial=report.device_serial,
                hw_major=report.hw_major,
                hw_minor=report.hw_minor,
                staked_spx_units=staked_spx_units,
                nonce_32b=nonce_32b,
                merkle_proof=(),
                ca_cert_sig_r1=owner_ca_cert_sig_r1,
                live_bind_sig_r1=live_bind_sig_r1,
            )

        return Tier2BatchBProvisionResult(
            tier=int(QCicadaFleetTier.TIER2_BATCH_B_CA_V2.value),
            batch_id=int(batch_id),
            serial_str=report.serial_str,
            device_serial=report.device_serial,
            canonical_hw_id=report.canonical_hw_id,
            hw_major=report.hw_major,
            hw_minor=report.hw_minor,
            raw_pubkey_hex=burned_pub64.hex(),
            device_pub_r1=dev_pub_r1,
            hbbi_cert_payload_72b_hex=hbbi_72b.hex(),
            ca_v2_cert_sig_64b_hex=burned_cert64.hex(),
            ca_v2_cert_sig_r1=ca_cert_sig_r1,
            ca_v2_pubkey_hex=ca_v2_pub64.hex(),
            ca_v2_pub_r1=ca_v2_pub_r1,
            dry_run_staged=True,
            otp_burned=True,
            live_qc51_verified=True,
            reggenhw_action=reggenhw_act,
        )


__all__ = [
    "BatchADeviceEntry",
    "BatchAMerkleTree",
    "CMD_GET_CONFIG",
    "CMD_GET_DEV_AUTH_PUBKEY",
    "CMD_GET_DEV_CERTIFICATE",
    "CMD_GET_STATISTICS",
    "CMD_GET_STATUS",
    "CMD_INFO",
    "CMD_SET_AUTH",
    "CMD_SET_ENC",
    "CMD_SET_HW_REV",
    "CMD_SET_PROTOCOL_CA",
    "CMD_SET_SERIAL",
    "CMD_SIGNED_READ",
    "GEN_BIND_DOMAIN_V1",
    "HWBATCH_LEAF_DOMAIN_V1",
    "LIVE_SIGNED_READ_BYTES",
    "MockQCicadaSerialTransport",
    "NormalizedFirmwareInfo",
    "OTP_WRITE_OPCODES",
    "OtpAlreadyLockedError",
    "QCICADA_CUSTOM_MAGIC",
    "QCicadaFleetTier",
    "QCicadaHealthConfigError",
    "QCicadaRegistryError",
    "QCicadaNotReadyError",
    "QRandomParadiceHwRegistryMirror",
    "SafeQCicadaSession",
    "SealedEnvelopeCASigner",
    "StickInspectionReport",
    "Tier1BatchAEnrollmentResult",
    "Tier2BatchBProvisionResult",
    "TwoTierQCicadaRegistry",
    "UntrustedHardwareKeyError",
    "build_pubhwbatch_action",
    "build_reggenhw_action",
    "calc_qcicada_checksum8",
    "canonicalize_p256_sig_low_s",
    "CANONICAL_CHAIN_ID",
    "HBBI_CERT_DOMAIN_V2",
    "QRNG_BIND_DOMAIN_V3",
    "REGDEVICE_POP_DOMAIN_V1",
    "compress_p256_pubkey_33b",
    "compute_gen_bind_digest_v1",
    "compute_hbbi_hw_cert_digest_v2",
    "compute_hw_live_bind_digest_v1",
    "compute_hwbatch_leaf_v1",
    "compute_qrng_bind_digest_v3",
    "compute_regdevice_pop_digest_v1",
    "pub_r1_to_raw64",
    "eosio_name_to_u64",
    "extract_gen_bind_nonce_seq",
    "hash_sorted_merkle_pair_sha256",
    "is_otp_certificate_programmed",
    "make_gen_bind_nonce_32b",
    "normalize_qcicada_firmware_info",
    "normalize_qcicada_serial_port",
    "pack_hbbi_cert_72b",
    "pack_qcicada_custom_set_frame",
    "pack_tier1_enrollment_voucher_payload",
    "raw64_sig_to_compact_eos_r1",
    "scan_qcicada_fleet_ports",
    "sign_tier1_enrollment_voucher",
    "verify_qcicada_config_and_status",
    "verify_sorted_merkle_sha256",
    "verify_tier1_enrollment_voucher",
]
