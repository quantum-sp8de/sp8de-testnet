"""SP8DE Enclave & Multi-Transport IPC Daemon (`infra/hw_daemon/sp8de_hw_daemon.py`).

Implements `01_BACKEND_BLOCKCHAIN_ARCHITECTURE.md` Section 5.1 with honest custody boundaries (C6):
  - Explicit custody tier classification (`SignerBackendType`):
      * `"hardware_secure_element"` when backed by a real external `HardwareSignerBackend`
        (TPM 2.0 / PKCS#11 HSM / FIDO2 / Secure Enclave) where private scalars never enter host RAM.
      * `"software_isolated_process"` when running the in-process Python lexical-closure signer
        (process/API isolation backed by constant-time OpenSSL P-256 primitives, NOT tamper-resistant silicon).
  - Uses constant-time OpenSSL (`cryptography.hazmat.primitives.asymmetric.ec`) for NIST P-256
    key derivation, ECDH, and signing instead of variable-time pure-Python scalar multiplication on secrets.
  - Implements real 2-party commit-reveal Anti-Kleptography (`AntiKleptoSession`, Maxwell/Ruffing
    Dark-Skippy defense) where a host tweak `t_host` is verifiably added to a committed nonce `R_hw`.
  - Exposes ONLY 4 RPC operations:
      1. `get_attestation`: canonical `72B <HBBI` (`device_pubkey_64b`) + `64B` low-S
         `cert_sig` verified with `infra.devreg.hsm_signer.verify_device_certificate`, plus `custody_tier`.
      2. `sign`: canonical low-S (`1 <= s <= P256_N // 2`) `65B` compact Antelope `SIG_R1_...`
         signature `(31 + rec_id) || r_32 || s_32`, self-verified via P-256 public-key recovery,
         enforcing the `spade.play` contract/action session policy allowlist.
      3. `ecdh`: curve-validated constant-time OpenSSL NIST P-256 ECDH -> `HKDF-SHA256` derived
         session key material.
      4. `qrng`: `>= 32B` quantum entropy frames signed under `SP8DE_QCICADA_SUBMISSION_V1`
         with inline SP 800-90B RCT/APT health-check counters.
  - `--ci-mock` strictly refuses to initialize or start unless `os.environ.get("SP8DE_ENV") == "ci_test"`.
  - Supports in-process, `127.0.0.1` loopback socket, and OS named-pipe / Unix-socket
    IPC transports across Windows and POSIX.
"""

from __future__ import annotations

import abc
import argparse
import base64
import collections
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import json
import math
from multiprocessing.connection import Client as PipeClient, Listener as PipeListener
import os
from pathlib import Path
import secrets
import socket
import socketserver
import stat
import struct
import sys
import threading
from typing import Any, Callable, Dict, FrozenSet, List, Literal, Mapping, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from infra.devreg.hsm_signer import (
    EphemeralMemoryP256Signer,
    P256_ORDER,
    ProtocolCASigner,
    eosio_r1_pubkey_from_raw64,
    p256_pubkey_to_raw64,
    pack_device_cert_payload,
    parse_serial_int,
    scrub_sensitive_text,
    validate_p256_raw_pubkey,
    verify_device_certificate,
)
from security.entropy_verifier.qcicada_sig import (
    P256_A,
    P256_B,
    P256_GX,
    P256_GY,
    P256_HALF_N,
    P256_N,
    P256_P,
    _decompress_p256_point,
    _jacobian_add,
    base58_decode,
    base58_encode,
    is_valid_p256_point,
    p256_scalar_mul,
    parse_p256_pubkey,
    pubkey_xy_to_raw64,
    ripemd160,
    sig_raw64_to_eos_r1,
    verify_p256_signature,
)

ANTIKLEPTO_COMMIT_DOMAIN: bytes = b"SP8DE_ANTIKLEPTO_V1"


class SignerBackendType(str, Enum):
    """Honest custody classification of the active signing backend (C6)."""

    SOFTWARE_ISOLATED_PROCESS = "software_isolated_process"
    HARDWARE_SECURE_ELEMENT = "hardware_secure_element"


class HardwareSignerBackend(abc.ABC):
    """Abstract interface for genuine hardware-isolated NIST P-256 signing backends (TPM/HSM/SE/FIDO2).

    Implementations keep private key scalars exclusively inside tamper-resistant silicon so key
    material never exists in Python process RAM.
    """

    @property
    def backend_description(self) -> str:
        return "external-hardware-secure-element"

    @abc.abstractmethod
    def public_key_64b(self) -> bytes:
        """Return 64-byte raw uncompressed NIST P-256 public key (X_32 || Y_32)."""

    @abc.abstractmethod
    def sign_digest(self, digest_32b: bytes) -> bytes:
        """Sign a 32-byte prehashed SHA-256 digest inside hardware and return 64-byte low-S (r || s)."""

    def ecdh_shared_x(self, peer_pubkey_64b: bytes) -> bytes:
        """Optional hardware P-256 ECDH returning 32-byte big-endian shared X coordinate."""
        raise NotImplementedError("HardwareSignerBackend does not implement ECDH")

ALLOWED_ENCLAVE_OPS: FrozenSet[str] = frozenset({"get_attestation", "sign", "ecdh", "qrng"})

_PARADICE_PLAY_GAMEPLAY_ACTIONS: FrozenSet[str] = frozenset(
    {
        "regsession",
        "pjoin",
        "prebuy",
        "sitout",
        "sitbackin",
        "leaveptable",
        "vaultjoin",
        "vaultrebuy",
        "starthand",
        "submshuffle",
        "commitshufpk",
        "rekeyslots",
        "postholecom",
        "submtvcom",
        "playeract",
        "submfoldkeys",
        "submdecshare",
        "showdown",
        "chaleval",
        "revealtvhand",
        "claimtvto",
        "settlehand",
        "expirehand",
        "expireround",
        "claimtimeout",
        "abortstalled",
        "chalshuffle",
        "chalshare",
        "chalscalar",
        "committicket",
        "ackticket",
        "revealticket",
        "recovticket",
        "slashequiv",
        "slashfault",
    }
)

# Session policy allowlist under `spade.play` (CUST-01: LP/vault withdrawals, `setpolicy`, and `regagent`
# are strictly REMOVED from `spade.play`; 2-step gameplay actions are allowlisted).
SPADE_PLAY_ALLOWLIST: Mapping[str, FrozenSet[str]] = {
    "paradice.app": _PARADICE_PLAY_GAMEPLAY_ACTIONS,
    "paradice.sp8de": _PARADICE_PLAY_GAMEPLAY_ACTIONS,
    "quant.random": frozenset({"setrandom", "submitframe", "draw5"}),
    "qrandom.para": frozenset({"setrandom", "submitframe", "draw5", "committicket", "committkt2"}),
    "spade.guard": frozenset({"authintent", "authutxoint", "pauseagent"}),
    # Wave R1/S1 disabled 1-tx `spin`/`dropplinko`/`quickcrash` and added signed @spade.play actions.
    "spade.roul": frozenset({"placespin", "placespins", "settlespin", "expirespin"}),
    "spade.arcade": frozenset(
        {
            "placeplinko",
            "placeplinkos",
            "settleplinko",
            "expireplinko",
            "placecrash",
            "placecrashs",
            "cashout",
            "expireround",
        }
    ),
    "spade.bj21": frozenset(
        {
            "dealbj",
            "dealbjs",
            "hitbj",
            "standbj",
            "doublebj",
            "splitbj",
            "insurebj",
            "supplycards",
            "commitshufpk",
            "expirehand",
            # Wave R1 2-step committed 312-card shoe (Merkle root commit -> activation)
            "commitshoe",
            "activateshoe",
        }
    ),
    "spade.chess": frozenset(
        {
            "startchess",
            "startchesss",
            "settlespin",
            "playchess",
            "resignchess",
            "expirechess",
        }
    ),
    "spade.cert": frozenset({"verifyring", "rotatering"}),
}

# Default-deny allowlist for `@active` permission (superset of gameplay + explicit capital/admin actions,
# gated by `HIGH_VALUE_ACTIONS` user confirmation on `:7852`).
_PARADICE_ACTIVE_CAP_ACTIONS: FrozenSet[str] = _PARADICE_PLAY_GAMEPLAY_ACTIONS | frozenset(
    {
        "reqlpwithdr",
        "claimlpwd",
        "claimvault",
        "vaultcreate",
        "createvault",
        "wdfirstloss",
        "deplp",
        "depositvault",
    }
)

ACTIVE_PERMISSION_ALLOWLIST: Mapping[str, FrozenSet[str]] = {
    "paradice.app": _PARADICE_ACTIVE_CAP_ACTIONS,
    "paradice.sp8de": _PARADICE_ACTIVE_CAP_ACTIONS,
    "eosio.token": frozenset({"transfer"}),
    "quant.token": frozenset({"transfer"}),
    "spx.token": frozenset({"transfer"}),
    "spade.guard": frozenset({"regagent", "setpolicy", "authintent", "authutxoint", "pauseagent", "cancelrecov"}),
    "quant.random": frozenset(
        {"setrandom", "submitframe", "submitbatch", "draw5", "reggenerator", "reggenhw2", "regdevice", "requnbonddev", "claimunbond"}
    ),
    "qrandom.para": frozenset(
        {
            "setrandom", "submitframe", "submitbatch", "submitbatch2",
            "committicket", "committkt2", "draw5",
            "reggenerator", "reggenhw", "reggenhw2", "rekeygen", "regdevice",
            "requnbonddev", "claimunbond", "wdgenescrow", "wdcredescrow", "pruneqc51",
        }
    ),
    "spade.roul": SPADE_PLAY_ALLOWLIST["spade.roul"] | frozenset({"authsession", "revokesess", "withdraw", "withdrawlp", "createtable"}),
    "spade.arcade": SPADE_PLAY_ALLOWLIST["spade.arcade"] | frozenset({"openround", "revealcrash", "authsession", "revokesess", "withdraw", "withdrawlp", "createtable"}),
    "spade.bj21": SPADE_PLAY_ALLOWLIST["spade.bj21"] | frozenset({"revealshoe", "authsession", "revokesess", "withdraw", "withdrawlp", "createtable"}),
    "spade.chess": SPADE_PLAY_ALLOWLIST["spade.chess"] | frozenset({"authsession", "revokesess", "withdraw", "withdrawlp", "createtable", "approvedev", "revokedev", "pausetable"}),
    "spade.cert": SPADE_PLAY_ALLOWLIST["spade.cert"],
    "spade.l1g": frozenset({"regguardian", "submpartial", "slashguard", "requnbond"}),
    "spade.gov": frozenset({"govpropose", "govvote"}),
    "eosio": frozenset({"updateauth", "deleteauth", "linkauth", "unlinkauth", "voteproducer", "buyrambytes", "delegatebw", "undelegatebw"}),
    "eosio.msig": frozenset({"approve", "msigapprove", "propose", "exec", "cancel"}),
    "devreg.testnet": frozenset({"bind-account", "register", "reggenhw2"}),
    "spade.devreg": frozenset({"bind-account", "register", "reggenhw2"}),
}

# Default-deny allowlist for cold `@owner` permission.
OWNER_PERMISSION_ALLOWLIST: Mapping[str, FrozenSet[str]] = {
    "eosio": frozenset({"updateauth", "deleteauth", "linkauth", "unlinkauth"}),
    "spade.guard": frozenset({"initrecover", "execrecover", "cancelrecov", "pauseagent", "setpolicy", "regagent"}),
}

HIGH_VALUE_ACTIONS: FrozenSet[str] = frozenset(
    {
        "transfer",
        "updateauth",
        "deleteauth",
        "linkauth",
        "unlinkauth",
        "setpolicy",
        "pauseagent",
        "regagent",
        "initrecover",
        "execrecover",
        "cancelrecov",
        "requnbonddev",
        "reqlpwithdr",
        "claimlpwd",
        "claimvault",
        "vaultcreate",
        "createvault",
        "withdrawvt",
        "wdfirstloss",
        "withdraw",
        "withdrawlp",
        "wdgenescrow",
        "wdcredescrow",
        "reggenhw2",
        "rekeygen",
        "claimunbond",
        "requnbond",
        "govpropose",
        "govvote",
        "voteproducer",
        "msigapprove",
        "approve",
    }
)

QRNG_ENCLAVE_BIND_DOMAIN: bytes = b"SP8DE_QRNG_ENCLAVE_BIND_V1"

ALLOWED_OFFCHAIN_DOMAIN_PREFIXES: Tuple[bytes, ...] = (
    b"SP8DE_PARADICE_STATE_V1",
    b"SP8DE_GUI_BIND_V1:",
    b"SP8DE_QRNG_ENCLAVE_BIND_V1",
    b"SP8DE_QRNG_BIND_V3",
    b"SP8DE_REKEYGEN_V2",
    b"SP8DE_QCICADA_SUBMISSION_V1",
    b"SP8DE_QCICADA_SUBMISSION_V2",
    b"SP8DE_TICKET_HW_V3",
    b"SP8DE_DEV_POP_V1",
    b"SP8DE_COMMITSHUFPK_V2",
    b"SP8DE_PLAY_ACT_V1",
    b"SP8DE_EVAL_V2",
    b"SP8DE_EVAL_V3",
    b"SP8DE_HW_ECDH_",
    b"SP8DE_DEVREG_",
    b"SP8DE_AUTHINTENT_",
)

# Backwards-compatible symbol alias for callers importing `SP8DE_PLAY_ALLOWLIST`
SP8DE_PLAY_ALLOWLIST: Mapping[str, FrozenSet[str]] = SPADE_PLAY_ALLOWLIST


class HardwareDaemonError(RuntimeError):
    """Base error for `sp8de_hw_daemon`."""


class HardwareSecurityPolicyError(HardwareDaemonError):
    """Raised on `--ci-mock` env violation or unauthorized enclave access."""


class HardwareUnavailableError(HardwareDaemonError):
    """Raised when physical hardware is absent and `--ci-mock` is disabled."""


class UnsupportedEnclaveOperationError(HardwareDaemonError):
    """Raised when any operation outside the 4 sealed enclave primitives is requested."""


class SessionPolicyViolationError(HardwareDaemonError):
    """Raised when `sign` targets a non-allowlisted contract or action under `spade.play`."""


# ---------------------------------------------------------------------------
# Deterministic RFC 6979 NIST P-256 Signing & Compact `SIG_R1_` Key Recovery
# ---------------------------------------------------------------------------

def _rfc6979_p256_k_candidates(priv_scalar: int, digest32: bytes):
    """RFC 6979 Section 3.2 HMAC-DRBG (SHA-256) nonce generator for NIST P-256."""
    if len(digest32) != 32:
        raise ValueError("digest32 must be 32 bytes")
    x_octets = priv_scalar.to_bytes(32, "big")
    h1_int = int.from_bytes(digest32, "big") % P256_N
    b2o = h1_int.to_bytes(32, "big")

    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.digest(k, v + b"\x00" + x_octets + b2o, "sha256")
    v = hmac.digest(k, v, "sha256")
    k = hmac.digest(k, v + b"\x01" + x_octets + b2o, "sha256")
    v = hmac.digest(k, v, "sha256")

    while True:
        v = hmac.digest(k, v, "sha256")
        cand = int.from_bytes(v, "big")
        if 1 <= cand < P256_N:
            yield cand
        k = hmac.digest(k, v + b"\x00", "sha256")
        v = hmac.digest(k, v, "sha256")


def recover_p256_pubkey_from_compact_sig(digest32: bytes, sig_65b: bytes) -> bytes:
    """Recover 64-byte uncompressed `X_32 || Y_32` NIST P-256 public key from `65B` `(31+rec_id)||r||s`."""
    if len(digest32) != 32:
        raise ValueError("digest32 must be 32 bytes")
    if len(sig_65b) != 65:
        raise ValueError(f"Expected 65-byte compact R1 signature, got {len(sig_65b)}")

    header = sig_65b[0]
    rec_id = header - 31
    if not (0 <= rec_id <= 3):
        raise ValueError(f"Invalid Antelope R1 compact header byte: {header} (expected 31..34)")

    r = int.from_bytes(sig_65b[1:33], "big")
    s = int.from_bytes(sig_65b[33:65], "big")
    if not (1 <= r < P256_N and 1 <= s <= P256_HALF_N):
        raise ValueError("Non-canonical r or high-S signature rejected during P-256 recovery")

    rx = r + (P256_N if (rec_id & 2) else 0)
    if rx >= P256_P:
        raise ValueError("Recovered R.x exceeds P-256 field prime")

    rhs = (pow(rx, 3, P256_P) + P256_A * rx + P256_B) % P256_P
    ry = pow(rhs, (P256_P + 1) // 4, P256_P)
    if (ry * ry) % P256_P != rhs:
        raise ValueError("Recovered R.x is not a quadratic residue on NIST P-256")
    if (ry & 1) != (rec_id & 1):
        ry = P256_P - ry
    if not is_valid_p256_point(rx, ry):
        raise ValueError("Recovered R point is not on NIST P-256")

    z = int.from_bytes(digest32, "big") % P256_N
    r_inv = pow(r, P256_N - 2, P256_N)
    u1 = ((-z) * r_inv) % P256_N
    u2 = (s * r_inv) % P256_N

    p1 = p256_scalar_mul(u1, (P256_GX, P256_GY))
    p2 = p256_scalar_mul(u2, (rx, ry))
    if p1 is None and p2 is None:
        raise ValueError("Recovered public key at infinity")
    if p1 is None:
        qx, qy = p2  # type: ignore[misc]
    elif p2 is None:
        qx, qy = p1
    else:
        jac = _jacobian_add((p1[0], p1[1], 1), (p2[0], p2[1], 1))
        if jac[2] == 0:
            raise ValueError("Recovered public key at infinity")
        z_inv = pow(jac[2], P256_P - 2, P256_P)
        z_inv2 = (z_inv * z_inv) % P256_P
        z_inv3 = (z_inv2 * z_inv) % P256_P
        qx = (jac[0] * z_inv2) % P256_P
        qy = (jac[1] * z_inv3) % P256_P

    return pubkey_xy_to_raw64(qx, qy)


def decode_sig_r1_to_compact65(sig_r1: str) -> bytes:
    """Decode `SIG_R1_...` into its 65-byte `(31 + rec_id) || r_32 || s_32` payload."""
    if not isinstance(sig_r1, str) or not sig_r1.startswith("SIG_R1_"):
        raise ValueError("Expected SIG_R1_ signature string")
    decoded = base58_decode(sig_r1[len("SIG_R1_") :])
    if len(decoded) != 69:
        raise ValueError(f"Expected 69 decoded bytes for SIG_R1_, got {len(decoded)}")
    compact65, chk = decoded[:65], decoded[65:]
    expected_chk = ripemd160(compact65 + b"R1")[:4]
    if not hmac.compare_digest(chk, expected_chk):
        raise ValueError("SIG_R1_ RIPEMD-160 checksum mismatch")
    return compact65


def _p256_scalar_mul_base_openssl(scalar: int) -> Tuple[int, int]:
    """Compute `scalar * G` on NIST P-256 using OpenSSL constant-time scalar multiplication."""
    s_mod = scalar % P256_N
    if s_mod == 0:
        raise ValueError("Scalar must be non-zero modulo P256_N")
    nums = ec.derive_private_key(s_mod, ec.SECP256R1()).public_key().public_numbers()
    return nums.x, nums.y


def _compress_p256_point(x: int, y: int) -> bytes:
    """Encode affine NIST P-256 point `(x, y)` as 33-byte SEC1 compressed bytes."""
    if not is_valid_p256_point(x, y):
        raise ValueError("Point is not on NIST P-256")
    prefix = b"\x03" if (y & 1) else b"\x02"
    return prefix + x.to_bytes(32, "big")


def _p256_point_add_affine(
    p1: Tuple[int, int], p2: Tuple[int, int]
) -> Optional[Tuple[int, int]]:
    """Add two affine NIST P-256 points (used strictly on PUBLIC verification points)."""
    jac = _jacobian_add((p1[0], p1[1], 1), (p2[0], p2[1], 1))
    if jac[2] == 0:
        return None
    z_inv = pow(jac[2], P256_P - 2, P256_P)
    z_inv2 = (z_inv * z_inv) % P256_P
    z_inv3 = (z_inv2 * z_inv) % P256_P
    return (jac[0] * z_inv2) % P256_P, (jac[1] * z_inv3) % P256_P


def _finalize_sig64_to_compact(
    sig_64b: bytes,
    expected_pubkey_64b: bytes,
    digest32: bytes,
) -> Tuple[bytes, bytes, str, int]:
    """Normalize raw 64B `(r||s)` to canonical low-S, solve Antelope compact `rec_id`, and self-verify."""
    if len(sig_64b) != 64:
        raise HardwareDaemonError(f"Expected 64-byte raw P-256 signature, got {len(sig_64b)} bytes")
    r = int.from_bytes(sig_64b[:32], "big")
    s = int.from_bytes(sig_64b[32:], "big")
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        raise HardwareDaemonError("Signature r/s out of NIST P-256 order range")
    if s > P256_HALF_N:
        s = P256_N - s
    canon_64b = r.to_bytes(32, "big") + s.to_bytes(32, "big")

    matched_rec_id: Optional[int] = None
    for cand_rec in range(4):
        cand_65 = bytes([31 + cand_rec]) + canon_64b
        try:
            recovered_64 = recover_p256_pubkey_from_compact_sig(digest32, cand_65)
        except ValueError:
            continue
        if hmac.compare_digest(recovered_64, expected_pubkey_64b):
            matched_rec_id = cand_rec
            break

    if matched_rec_id is None:
        raise HardwareDaemonError("Enclave self-check failed: unable to solve P-256 recovery ID")

    sig_65b = bytes([31 + matched_rec_id]) + canon_64b
    sig_r1 = sig_raw64_to_eos_r1(canon_64b, rec_id=31 + matched_rec_id)
    if not verify_p256_signature(expected_pubkey_64b, digest32, sig_65b, prehashed=True, enforce_low_s=True):
        raise HardwareDaemonError("Enclave self-check failed: generated signature failed P-256 low-S verify")
    return canon_64b, sig_65b, sig_r1, matched_rec_id


def _rfc6979_sign_low_s_with_recovery(
    priv_scalar: int,
    expected_pubkey_64b: bytes,
    digest32: bytes,
) -> Tuple[bytes, bytes, str, int]:
    """Compute deterministic RFC 6979 canonical low-S P-256 signature using OpenSSL constant-time `k*G`."""
    z = int.from_bytes(digest32, "big") % P256_N
    for k in _rfc6979_p256_k_candidates(priv_scalar, digest32):
        rx, _ry = _p256_scalar_mul_base_openssl(k)
        r = rx % P256_N
        if r == 0:
            continue
        s = (pow(k, P256_N - 2, P256_N) * (z + r * priv_scalar)) % P256_N
        if s == 0:
            continue
        if s > P256_HALF_N:
            s = P256_N - s
        sig_64b = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return _finalize_sig64_to_compact(sig_64b, expected_pubkey_64b, digest32)

    raise HardwareDaemonError("RFC 6979 loop terminated unexpectedly")


# ---------------------------------------------------------------------------
# Real 2-Party Commit-Reveal Anti-Kleptography Protocol (Dark-Skippy Defense)
# ---------------------------------------------------------------------------

class AntiKleptoSession:
    """Host-side verifier for the 2-party commit-reveal Anti-Kleptography ECDSA protocol (C6).

    Defends against a compromised/kleptographic hardware signer ("Dark Skippy" nonce biasing):
      1. Signer samples `k_hw`, computes `R_hw = k_hw * G`, and sends commitment
         `comm = SHA256("SP8DE_ANTIKLEPTO_V1" || R_hw_33b)`.
      2. Host calls `accept_commitment(comm)` -> samples fresh uniform tweak `1 <= t_host < N`
         and sends `t_host_32b` to the signer.
      3. Signer reveals `R_hw_33b`, computes `k_eff = (k_hw + t_host) mod N`, `R_final = R_hw + t_host * G`,
         and returns ECDSA low-S signature `(r, s)` computed with `k_eff`.
      4. Host calls `verify_response(digest_32b, r_hw_33b, sig_64b)` which verifies:
           - `SHA256("SP8DE_ANTIKLEPTO_V1" || R_hw_33b) == comm`
           - `R_hw` is a valid on-curve NIST P-256 point
           - `R_expected = R_hw + t_host * G`
           - `r == R_expected.x mod N` (deterministically rejects any biased nonce substituted after `t_host`!)
           - Canonical low-S (`1 <= s <= N // 2`) AND full OpenSSL P-256 ECDSA verification!
    """

    def __init__(self, signer_pubkey_64b: bytes) -> None:
        self._signer_pub = validate_p256_raw_pubkey(bytes(signer_pubkey_64b))
        self._signer_pubkey_64b = bytes(signer_pubkey_64b)
        self._commitment_32b: Optional[bytes] = None
        self._t_host_int: Optional[int] = None
        self._t_host_32b: Optional[bytes] = None
        self._finalized: bool = False

    @property
    def host_tweak_32b(self) -> Optional[bytes]:
        return self._t_host_32b

    def accept_commitment(
        self,
        commitment_32b: bytes,
        *,
        host_tweak_32b: Optional[bytes] = None,
    ) -> bytes:
        """Step 2: Record signer commitment `comm` and return fresh 32B host tweak `t_host`."""
        if self._commitment_32b is not None or self._finalized:
            raise RuntimeError("AntiKleptoSession commitment already accepted or finalized")
        comm = bytes(commitment_32b)
        if len(comm) != 32:
            raise ValueError(f"Anti-Klepto commitment must be 32 bytes, got {len(comm)}")

        if host_tweak_32b is not None:
            t_bytes = bytes(host_tweak_32b)
            if len(t_bytes) != 32:
                raise ValueError(f"host_tweak_32b must be 32 bytes, got {len(t_bytes)}")
            t_int = int.from_bytes(t_bytes, "big")
            if not (1 <= t_int < P256_N):
                raise ValueError("host_tweak_32b integer must satisfy 1 <= t_host < P256_N")
        else:
            # Uniform rejection sampling from os.urandom(32) into [1, P256_N - 1]
            while True:
                t_bytes = os.urandom(32)
                t_int = int.from_bytes(t_bytes, "big")
                if 1 <= t_int < P256_N:
                    break

        self._commitment_32b = comm
        self._t_host_int = t_int
        self._t_host_32b = t_int.to_bytes(32, "big")
        return self._t_host_32b

    def verify_response(
        self,
        digest_32b: bytes,
        r_hw_33b: bytes,
        sig_64b: bytes,
    ) -> bool:
        """Step 4: Deterministically verify commitment opening, tweaked nonce `R_expected`, and low-S ECDSA."""
        if self._finalized or self._commitment_32b is None or self._t_host_int is None:
            return False
        self._finalized = True

        try:
            dig = bytes(digest_32b)
            r_hw_raw = bytes(r_hw_33b)
            sig = bytes(sig_64b)
            if len(dig) != 32 or len(r_hw_raw) != 33 or len(sig) != 64:
                return False

            # 1. Verify commitment opening: SHA256("SP8DE_ANTIKLEPTO_V1" || R_hw_33b) == comm
            expected_comm = hashlib.sha256(ANTIKLEPTO_COMMIT_DOMAIN + r_hw_raw).digest()
            if not hmac.compare_digest(expected_comm, self._commitment_32b):
                return False

            # 2. Decompress R_hw on NIST P-256 and compute R_expected = R_hw + t_host * G
            r_hw_pt = _decompress_p256_point(r_hw_raw)
            t_pt = _p256_scalar_mul_base_openssl(self._t_host_int)
            r_expected = _p256_point_add_affine(r_hw_pt, t_pt)
            if r_expected is None:
                return False

            # 3. Verify canonical low-S and exact r == R_expected.x mod N
            r = int.from_bytes(sig[:32], "big")
            s = int.from_bytes(sig[32:], "big")
            if not (1 <= r < P256_N and 1 <= s <= P256_HALF_N):
                return False
            if r != (r_expected[0] % P256_N):
                return False

            # 4. Verify full ECDSA P-256 signature via OpenSSL
            der_sig = encode_dss_signature(r, s)
            self._signer_pub.verify(der_sig, dig, ec.ECDSA(Prehashed(hashes.SHA256())))
            return True
        except (InvalidSignature, ValueError):
            return False


# ---------------------------------------------------------------------------
# Inline SP 800-90B Health Checks (RCT & APT) for QRNG Frames
# ---------------------------------------------------------------------------

def _sp800_90b_inline_health_check(raw_bytes: bytes) -> Tuple[bool, bool, float]:
    """Run byte-level Repetition Count Test (C=6), Adaptive Proportion Test, and Shannon entropy."""
    if len(raw_bytes) < 32:
        return False, False, 0.0

    # 1. Byte Repetition Count Test: reject >= 6 identical consecutive bytes (alpha ~ 2^-40)
    max_run = 1
    cur_run = 1
    for i in range(1, len(raw_bytes)):
        if raw_bytes[i] == raw_bytes[i - 1]:
            cur_run += 1
            if cur_run > max_run:
                max_run = cur_run
        else:
            cur_run = 1
    rct_ok = max_run < 6

    # 2. Byte Adaptive Proportion Test: reject if any single byte exceeds 35% of window (min >= 12)
    counts = collections.Counter(raw_bytes[:512])
    window_len = min(len(raw_bytes), 512)
    apt_cutoff = max(10, int(math.ceil(window_len * 0.35)))
    apt_ok = max(counts.values()) < apt_cutoff

    # 3. Byte Shannon entropy estimate
    n = float(len(raw_bytes))
    shannon = -sum((cnt / n) * math.log2(cnt / n) for cnt in collections.Counter(raw_bytes).values())
    return rct_ok, apt_ok, round(shannon, 4)


def pack_qcicada_submission_v1_message(
    owner_account: str,
    serial_int: int,
    seq_num: int,
    raw_bytes: bytes,
) -> bytes:
    """Pack canonical `SP8DE_QCICADA_SUBMISSION_V1` signed frame preimage."""
    acct_b = owner_account.strip().encode("ascii")
    if not (1 <= len(acct_b) <= 12):
        raise ValueError(f"Invalid Antelope account name: {owner_account!r}")
    if len(raw_bytes) < 32 or len(raw_bytes) > 65535:
        raise ValueError(f"QRNG raw_bytes length must be in [32, 65535], got {len(raw_bytes)}")
    return (
        b"SP8DE_QCICADA_SUBMISSION_V1"
        + struct.pack(">B", len(acct_b))
        + acct_b
        + struct.pack(">IQH", int(serial_int), int(seq_num), len(raw_bytes))
        + bytes(raw_bytes)
    )


# ---------------------------------------------------------------------------
# Sealed Hardware Enclave (Lexical-Closure Isolated Private Key)
# ---------------------------------------------------------------------------

_ANTELOPE_CHARMAP: str = ".12345abcdefghijklmnopqrstuvwxyz"


def _char_to_antelope_symbol(ch: str) -> int:
    code = ord(ch)
    if 0x61 <= code <= 0x7A:
        return code - 0x61 + 6
    if 0x31 <= code <= 0x35:
        return code - 0x31 + 1
    if ch == ".":
        return 0
    raise ValueError(f"Invalid Antelope name character: {ch!r}")


def antelope_name_to_u64(name: str) -> int:
    clean = name.strip()
    if not (1 <= len(clean) <= 13):
        raise ValueError(f"Antelope name must be 1..13 chars, got {name!r}")
    val = 0
    for i in range(min(len(clean), 12)):
        sym = _char_to_antelope_symbol(clean[i]) & 0x1F
        val |= sym << (64 - 5 * (i + 1))
    if len(clean) == 13:
        sym13 = _char_to_antelope_symbol(clean[12])
        if sym13 > 0x0F:
            raise ValueError(f"13th char of Antelope name out of 4-bit range: {name!r}")
        val |= sym13 & 0x0F
    if antelope_u64_to_name(val) != clean:
        raise ValueError(f"Non-canonical Antelope name: {name!r}")
    return val


def antelope_u64_to_name(value: int) -> str:
    tmp = value & 0xFFFFFFFFFFFFFFFF
    chars = ["."] * 13
    for i in range(13):
        mask = 0x0F if i == 0 else 0x1F
        chars[12 - i] = _ANTELOPE_CHARMAP[tmp & mask]
        tmp >>= 4 if i == 0 else 5
    end = 13
    while end > 0 and chars[end - 1] == ".":
        end -= 1
    return "".join(chars[:end])


def _read_varuint32(buf: bytes, offset: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    pos = offset
    for idx in range(5):
        if pos >= len(buf):
            raise ValueError("Truncated varuint32 in Antelope signing_buffer")
        b = buf[pos]
        pos += 1
        if idx == 4 and (b & 0xF0) != 0:
            raise ValueError("Overflowing 5th byte in varuint32")
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            if idx > 0 and b == 0:
                raise ValueError("Non-canonical overlong varuint32 encoding")
            return val, pos
        shift += 7
    raise ValueError("Unterminated varuint32 in Antelope signing_buffer")


@dataclass(frozen=True)
class UnpackedAntelopePermission:
    actor: str
    permission: str


@dataclass(frozen=True)
class UnpackedAntelopeAction:
    account: str
    name: str
    authorization: Tuple[UnpackedAntelopePermission, ...]
    data: bytes


@dataclass(frozen=True)
class UnpackedAntelopeSigningBuffer:
    chain_id_32b: bytes
    expiration_sec: int
    ref_block_num: int
    ref_block_prefix: int
    max_net_usage_words: int
    max_cpu_usage_ms: int
    delay_sec: int
    actions: Tuple[UnpackedAntelopeAction, ...]
    cfd_hash_32b: bytes


def unpack_antelope_signing_buffer(
    raw_bytes: bytes,
    *,
    expected_chain_id_32b: Optional[bytes] = None,
) -> UnpackedAntelopeSigningBuffer:
    """Strictly deserialize an Antelope `signing_buffer` (`32B chain_id || packed_trx || 32B cfd_hash`)."""
    buf = bytes(raw_bytes)
    if len(buf) < 114 or len(buf) > 524_288:
        raise ValueError(f"Invalid Antelope signing_buffer length: {len(buf)} bytes")

    chain_id_32b = buf[:32]
    if chain_id_32b == b"\x00" * 32:
        raise SessionPolicyViolationError("Zero Antelope chain_id in signing_buffer")
    if expected_chain_id_32b is not None:
        exp_cid = bytes(expected_chain_id_32b)
        if len(exp_cid) != 32:
            raise ValueError("expected_chain_id_32b must be 32 bytes")
        if not hmac.compare_digest(chain_id_32b, exp_cid):
            raise SessionPolicyViolationError(
                f"Chain ID mismatch in signing_buffer: got {chain_id_32b.hex()}, expected {exp_cid.hex()}"
            )

    pos = 32
    if pos + 10 > len(buf) - 32:
        raise ValueError("Truncated Antelope transaction header")
    expiration_sec, ref_block_num, ref_block_prefix = struct.unpack_from("<IHI", buf, pos)
    pos += 10

    max_net_usage_words, pos = _read_varuint32(buf, pos)
    if pos >= len(buf) - 32:
        raise ValueError("Truncated max_cpu_usage_ms in signing_buffer")
    max_cpu_usage_ms = buf[pos]
    pos += 1
    delay_sec, pos = _read_varuint32(buf, pos)

    cfd_actions_count, pos = _read_varuint32(buf, pos)
    if cfd_actions_count != 0:
        raise SessionPolicyViolationError(
            f"Non-empty context_free_actions ({cfd_actions_count}) forbidden in enclave signing_buffer"
        )

    actions_count, pos = _read_varuint32(buf, pos)
    if not (1 <= actions_count <= 64):
        raise SessionPolicyViolationError(f"Invalid Antelope actions count: {actions_count}")

    actions: List[UnpackedAntelopeAction] = []
    body_limit = len(buf) - 32
    for _ in range(actions_count):
        if pos + 16 > body_limit:
            raise ValueError("Truncated Antelope action header")
        acct_u64, name_u64 = struct.unpack_from("<QQ", buf, pos)
        pos += 16
        acct_str = antelope_u64_to_name(acct_u64)
        name_str = antelope_u64_to_name(name_u64)
        if not acct_str or not name_str or antelope_name_to_u64(acct_str) != acct_u64 or antelope_name_to_u64(name_str) != name_u64:
            raise ValueError("Non-canonical or empty action account/name in signing_buffer")

        auth_count, pos = _read_varuint32(buf, pos)
        if not (1 <= auth_count <= 16):
            raise SessionPolicyViolationError(f"Invalid action authorization count: {auth_count}")

        perms: List[UnpackedAntelopePermission] = []
        for _ in range(auth_count):
            if pos + 16 > body_limit:
                raise ValueError("Truncated Antelope permission_level")
            actor_u64, perm_u64 = struct.unpack_from("<QQ", buf, pos)
            pos += 16
            actor_str = antelope_u64_to_name(actor_u64)
            perm_str = antelope_u64_to_name(perm_u64)
            if not actor_str or not perm_str or antelope_name_to_u64(actor_str) != actor_u64 or antelope_name_to_u64(perm_str) != perm_u64:
                raise ValueError("Non-canonical or empty authorization actor/permission in signing_buffer")
            perms.append(UnpackedAntelopePermission(actor=actor_str, permission=perm_str))

        data_len, pos = _read_varuint32(buf, pos)
        if pos + data_len > body_limit:
            raise ValueError("Truncated Antelope action data")
        act_data = buf[pos : pos + data_len]
        pos += data_len
        actions.append(
            UnpackedAntelopeAction(
                account=acct_str,
                name=name_str,
                authorization=tuple(perms),
                data=act_data,
            )
        )

    tx_ext_count, pos = _read_varuint32(buf, pos)
    if tx_ext_count != 0:
        raise SessionPolicyViolationError(
            f"Non-empty transaction_extensions ({tx_ext_count}) forbidden in enclave signing_buffer"
        )

    if pos != body_limit:
        raise ValueError(
            f"Trailing/unparsed bytes in Antelope signing_buffer (pos={pos}, expected={body_limit})"
        )

    cfd_hash_32b = buf[body_limit:]
    if cfd_hash_32b != b"\x00" * 32:
        raise SessionPolicyViolationError("Non-zero context_free_data_hash forbidden in enclave signing_buffer")

    return UnpackedAntelopeSigningBuffer(
        chain_id_32b=chain_id_32b,
        expiration_sec=expiration_sec,
        ref_block_num=ref_block_num,
        ref_block_prefix=ref_block_prefix,
        max_net_usage_words=max_net_usage_words,
        max_cpu_usage_ms=max_cpu_usage_ms,
        delay_sec=delay_sec,
        actions=tuple(actions),
        cfd_hash_32b=cfd_hash_32b,
    )


def pack_qrng_enclave_bind_v1_preimage(
    *,
    chain_id_32b: bytes,
    contract_account: str,
    owner_account: str,
    chip_id: int,
    device_serial_u32: int,
    stick_pubkey: bytes | str,
    nonce_32b: bytes,
    qc51_digest_32b: bytes,
) -> bytes:
    """Reconstruct exact 183-byte `SP8DE_QRNG_ENCLAVE_BIND_V1` preimage from structured parameters."""
    cid = bytes(chain_id_32b)
    nonce = bytes(nonce_32b)
    qdig = bytes(qc51_digest_32b)
    if len(cid) != 32 or len(nonce) != 32 or len(qdig) != 32:
        raise ValueError("chain_id_32b, nonce_32b, and qc51_digest_32b must each be 32 bytes")
    chip = int(chip_id)
    ser = int(device_serial_u32)
    if not (0 < chip <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError("chip_id must be positive uint64")
    if not (0 < ser <= 0xFFFFFFFF):
        raise ValueError("device_serial_u32 must be positive uint32")
    sx, sy = parse_p256_pubkey(stick_pubkey)
    stick_c33 = _compress_p256_point(sx, sy)
    preimage = (
        QRNG_ENCLAVE_BIND_DOMAIN
        + cid
        + struct.pack(
            "<QQQI",
            antelope_name_to_u64(contract_account),
            antelope_name_to_u64(owner_account),
            chip,
            ser,
        )
        + stick_c33
        + nonce
        + qdig
    )
    assert len(preimage) == 183
    return preimage


# ---------------------------------------------------------------------------
# Sealed Enclave Key Persistence (`Scrypt` + `AES-256-GCM`, `0o600` Atomic)
# ---------------------------------------------------------------------------

_SEALED_ENCLAVE_AAD: bytes = b"SP8DE_SEALED_ENCLAVE_V2"


def _atomic_write_secret_file(target: Path, content: bytes) -> bool:
    """Atomically create `target` with mode `0o600` (`O_CREAT | O_EXCL`). Returns True if created."""
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target.parent, 0o700)
    except OSError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(target), flags, 0o600)
    except FileExistsError:
        return False
    try:
        os.write(fd, content)
    finally:
        os.close(fd)
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    return True


def _assert_private_file_permissions(target: Path) -> None:
    if target.is_symlink():
        raise HardwareSecurityPolicyError(f"Refusing symlinked secret file: {target}")
    if os.name != "nt":
        st = target.stat()
        mode = stat.S_IMODE(st.st_mode)
        if (mode & 0o077) != 0:
            raise HardwareSecurityPolicyError(
                f"Insecure permissions {oct(mode)} on secret file {target}; expected 0o600"
            )


def _resolve_local_seal_secret(target: Path, explicit_passphrase: Optional[str] = None) -> bytes:
    """Resolve sealing key material from explicit passphrase, env var, or atomic `0o600` local wrap key."""
    if explicit_passphrase is not None and explicit_passphrase != "":
        return explicit_passphrase.encode("utf-8")
    for env_name in ("SP8DE_ENCLAVE_PASSPHRASE", "SP8DE_ENCLAVE_KEY_SECRET"):
        env_val = os.environ.get(env_name, "")
        if env_val:
            return env_val.encode("utf-8")

    wrap_path = target.parent / f".{target.name}.wrapkey"
    if not wrap_path.exists():
        raw_wrap = secrets.token_bytes(32)
        _atomic_write_secret_file(wrap_path, raw_wrap.hex().encode("ascii") + b"\n")
    _assert_private_file_permissions(wrap_path)
    raw_hex = wrap_path.read_text(encoding="utf-8").strip()
    raw_bytes = bytes.fromhex(raw_hex)
    if len(raw_bytes) < 32:
        raise HardwareSecurityPolicyError("Corrupted local enclave wrapkey")
    return raw_bytes


def save_sealed_enclave_secret_bytes(
    path: str | Path,
    secret_bytes: bytes,
    *,
    passphrase: Optional[str] = None,
    secret_kind: str = "p256_scalar_32b",
) -> Path:
    """Seal `secret_bytes` at rest using `Scrypt` + `AES-256-GCM` with `0o600` `O_CREAT | O_EXCL`."""
    target = Path(path).expanduser()
    seal_ikm = _resolve_local_seal_secret(target, passphrase)
    salt_16b = secrets.token_bytes(16)
    nonce_12b = secrets.token_bytes(12)
    kek_32b = Scrypt(salt=salt_16b, length=32, n=2**14, r=8, p=1).derive(seal_ikm)
    aad = _SEALED_ENCLAVE_AAD + b":" + secret_kind.encode("utf-8")
    ct = AESGCM(kek_32b).encrypt(nonce_12b, bytes(secret_bytes), aad)
    envelope = {
        "version": "SP8DE_SEALED_KEY_V2",
        "secret_kind": secret_kind,
        "kdf": "scrypt-n16384-r8-p1",
        "cipher": "aes-256-gcm",
        "salt_hex": salt_16b.hex(),
        "nonce_hex": nonce_12b.hex(),
        "ciphertext_hex": ct.hex(),
    }
    encoded = (json.dumps(envelope, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_secret_file(target, encoded)
    return target


def load_sealed_enclave_secret_bytes(
    path: str | Path,
    *,
    passphrase: Optional[str] = None,
    expected_kind: Optional[str] = None,
) -> bytes:
    """Load and authenticate a `SP8DE_SEALED_KEY_V2` sealed key file (rejects plaintext PEM!)."""
    target = Path(path).expanduser()
    if not target.is_file():
        raise FileNotFoundError(f"Sealed enclave key file not found: {target}")
    _assert_private_file_permissions(target)
    raw_bytes = target.read_bytes()
    if b"BEGIN PRIVATE KEY" in raw_bytes or b"BEGIN EC PRIVATE KEY" in raw_bytes:
        raise HardwareSecurityPolicyError(
            f"Unencrypted plaintext PEM key file {target} is forbidden at rest (CUST-09); use sealed AEAD envelope"
        )
    if b"BEGIN ENCRYPTED PRIVATE KEY" in raw_bytes:
        seal_ikm = _resolve_local_seal_secret(target, passphrase)
        key = serialization.load_pem_private_key(raw_bytes, password=seal_ikm)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("Encrypted PEM must contain a NIST P-256 private key")
        return int(key.private_numbers().private_value).to_bytes(32, "big")

    doc = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("version") != "SP8DE_SEALED_KEY_V2":
        raise HardwareSecurityPolicyError("Unsupported or unsealed enclave key file format")
    secret_kind = str(doc.get("secret_kind", ""))
    if expected_kind is not None and secret_kind != expected_kind:
        raise HardwareSecurityPolicyError(
            f"Sealed key kind mismatch: expected {expected_kind!r}, got {secret_kind!r}"
        )
    salt_16b = bytes.fromhex(str(doc["salt_hex"]))
    nonce_12b = bytes.fromhex(str(doc["nonce_hex"]))
    ct = bytes.fromhex(str(doc["ciphertext_hex"]))
    if len(salt_16b) != 16 or len(nonce_12b) != 12 or len(ct) < 17:
        raise HardwareSecurityPolicyError("Malformed sealed key AEAD parameters")
    seal_ikm = _resolve_local_seal_secret(target, passphrase)
    kek_32b = Scrypt(salt=salt_16b, length=32, n=2**14, r=8, p=1).derive(seal_ikm)
    aad = _SEALED_ENCLAVE_AAD + b":" + secret_kind.encode("utf-8")
    try:
        return AESGCM(kek_32b).decrypt(nonce_12b, ct, aad)
    except Exception as exc:
        raise HardwareSecurityPolicyError("Failed to unseal enclave key file (invalid passphrase or tampered AEAD tag)") from exc


def enforce_ci_mock_env_guard(ci_mock: bool) -> None:
    """Strictly forbid `--ci-mock` unless `SP8DE_ENV == 'ci_test'`."""
    if ci_mock and os.environ.get("SP8DE_ENV") != "ci_test":
        raise HardwareSecurityPolicyError(
            "SECURITY POLICY VIOLATION: --ci-mock is strictly forbidden unless SP8DE_ENV=='ci_test'"
        )


class SealedHardwareEnclave:
    """NIST P-256 enclave exposing ONLY `get_attestation`, `sign`, `ecdh`, `qrng` (+ 2-party Anti-Klepto).

    Custody Boundary Honesty (C6):
    - When `hardware_signer_backend` is supplied (`HardwareSignerBackend`), private keys remain
      exclusively inside external hardware silicon (`custody_tier == "hardware_secure_element"`).
    - Otherwise, signing runs inside an in-process lexical closure backed by constant-time OpenSSL
      P-256 primitives (`custody_tier == "software_isolated_process"`), providing API/process
      isolation rather than tamper-resistant silicon.
    """

    __slots__ = (
        "_owner_account",
        "_hw_info",
        "_serial_int",
        "_serial_str",
        "_custody_tier",
        "_backend_desc",
        "_device_pubkey_64b",
        "_qcicada_device",
        "_pub_r1_key",
        "_ca_pubkey_64b",
        "_ca_pub_r1_key",
        "_cert_payload_72b",
        "_cert_sig_64b",
        "_cert_sig_r1",
        "_policy_check_closure",
        "_sign_closure",
        "_ecdh_closure",
        "_qrng_closure",
        "_antiklepto_commit_closure",
        "_antiklepto_sign_closure",
        "_expected_chain_id_32b",
        "_lock",
        "_seq_num",
        "_health_counters",
    )

    def __init__(
        self,
        *,
        ci_mock: bool = False,
        owner_account: str = "paradice.bot",
        hw_info: str = "QCICADA-QRNG-1.2",
        serial: int | str = 310001,
        ca_signer: Optional[ProtocolCASigner] = None,
        deterministic_test_seed: Optional[bytes] = None,
        qrng_seed_material: Optional[bytes] = None,
        allowlist_policy: Optional[Mapping[str, FrozenSet[str]]] = None,
        qcicada_device: Optional[Any] = None,
        host_enclave_entropy: Optional[bytes] = None,
        host_enclave_private_key: Optional[int] = None,
        enable_nonce_blinding: bool = False,
        hardware_signer_backend: Optional[HardwareSignerBackend] = None,
        expected_chain_id: Optional[bytes | str] = None,
    ) -> None:
        enforce_ci_mock_env_guard(ci_mock)
        if (
            not ci_mock
            and qcicada_device is None
            and host_enclave_entropy is None
            and host_enclave_private_key is None
            and hardware_signer_backend is None
        ):
            raise HardwareUnavailableError(
                "Physical qrng.xyz (QCicada whitelabel) USB device or HardwareSignerBackend not present; fail-closed"
            )

        self._lock = threading.Lock()
        self._owner_account = owner_account.strip()
        self._hw_info = hw_info.strip()
        self._serial_int = parse_serial_int(serial)
        self._serial_str = f"QC{self._serial_int:08d}"
        self._qcicada_device = qcicada_device
        if expected_chain_id is None:
            env_cid = os.environ.get("SP8DE_EXPECTED_CHAIN_ID", "").strip()
            expected_chain_id = env_cid if env_cid else None
        if expected_chain_id is not None:
            cid_b = (
                bytes.fromhex(expected_chain_id.strip().removeprefix("0x"))
                if isinstance(expected_chain_id, str)
                else bytes(expected_chain_id)
            )
            if len(cid_b) != 32:
                raise ValueError("expected_chain_id must be 32 bytes (64 hex chars)")
            self._expected_chain_id_32b: Optional[bytes] = cid_b
        else:
            self._expected_chain_id_32b = None

        if hardware_signer_backend is not None:
            self._custody_tier = SignerBackendType.HARDWARE_SECURE_ELEMENT
            self._backend_desc = hardware_signer_backend.backend_description
            dev_pub_64b = bytes(hardware_signer_backend.public_key_64b())
            validate_p256_raw_pubkey(dev_pub_64b)
            sealed_d_local: Optional[int] = None
            openssl_ec_key: Optional[ec.EllipticCurvePrivateKey] = None
        else:
            self._custody_tier = SignerBackendType.SOFTWARE_ISOLATED_PROCESS
            self._backend_desc = "openssl-p256-process-closure"
            # Generate P-256 scalar strictly inside constructor lexical scope (NEVER stored on `self`!)
            if deterministic_test_seed is not None:
                ctr = 0
                while True:
                    d_cand = int.from_bytes(
                        hashlib.sha256(
                            b"SP8DE_HW_ENCLAVE_CI_KEY:" + bytes(deterministic_test_seed) + struct.pack("<I", ctr)
                        ).digest(),
                        "big",
                    )
                    if 1 <= d_cand < P256_N:
                        sealed_d_local = d_cand
                        break
                    ctr += 1
            elif host_enclave_private_key is not None:
                sealed_d_local = int(host_enclave_private_key)
                if not 1 <= sealed_d_local < P256_N:
                    raise ValueError("host_enclave_private_key must be a valid P-256 scalar")
            elif host_enclave_entropy is not None:
                if len(host_enclave_entropy) < 32:
                    raise ValueError("host_enclave_entropy must be >= 32 bytes")
                derived_32 = HKDF(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=b"SP8DE_DUAL_ROOT_SPLIT_SALT_V1",
                    info=b"sp8de/v1/enclave-p256",
                ).derive(bytes(host_enclave_entropy))
                sealed_d_local = (int.from_bytes(derived_32, "big") % (P256_N - 1)) + 1
            elif qcicada_device is not None:
                # Multi-source split-entropy key derivation (`HKDF(QCicada || Host_OS)`)
                q_bytes = b""
                if hasattr(qcicada_device, "read_signed_quantum_frame"):
                    q_bytes, _ = qcicada_device.read_signed_quantum_frame(32)
                elif hasattr(qcicada_device, "read_signed"):
                    q_bytes = bytes(qcicada_device.read_signed(32))[:32]
                ikm = q_bytes + os.urandom(32)
                derived_32 = HKDF(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=b"SP8DE_DUAL_ROOT_SPLIT_SALT_V1",
                    info=b"sp8de/v1/enclave-p256",
                ).derive(ikm)
                sealed_d_local = (int.from_bytes(derived_32, "big") % (P256_N - 1)) + 1
            else:
                sealed_d_local = secrets.randbelow(P256_N - 1) + 1

            # Constant-time OpenSSL P-256 key derivation & public key computation
            openssl_ec_key = ec.derive_private_key(sealed_d_local, ec.SECP256R1())
            dev_pub_64b = p256_pubkey_to_raw64(openssl_ec_key.public_key())

        self._device_pubkey_64b = dev_pub_64b
        comp_dev = (b"\x03" if (dev_pub_64b[63] & 1) else b"\x02") + dev_pub_64b[:32]
        self._pub_r1_key = "PUB_R1_" + base58_encode(comp_dev + ripemd160(comp_dev + b"R1")[:4])

        signer = ca_signer or EphemeralMemoryP256Signer()
        self._ca_pubkey_64b = signer.ca_public_key_raw64()
        comp_ca = (b"\x03" if (self._ca_pubkey_64b[63] & 1) else b"\x02") + self._ca_pubkey_64b[:32]
        self._ca_pub_r1_key = "PUB_R1_" + base58_encode(comp_ca + ripemd160(comp_ca + b"R1")[:4])
        self._cert_payload_72b = pack_device_cert_payload(self._hw_info, self._serial_int, dev_pub_64b)
        self._cert_sig_64b = signer.sign_device_certificate(self._hw_info, self._serial_int, dev_pub_64b)
        if not verify_device_certificate(
            self._ca_pubkey_64b, self._hw_info, self._serial_int, dev_pub_64b, self._cert_sig_64b
        ):
            raise HardwareDaemonError("Attestation certificate failed verify_device_certificate self-check")

        # Solve compact R1 recovery header for CA cert signature as well
        cert_digest = hashlib.sha256(self._cert_payload_72b).digest()
        cert_rec_id = 0
        for cand_rec in range(4):
            try:
                rec_ca = recover_p256_pubkey_from_compact_sig(cert_digest, bytes([31 + cand_rec]) + self._cert_sig_64b)
                if hmac.compare_digest(rec_ca, self._ca_pubkey_64b):
                    cert_rec_id = cand_rec
                    break
            except ValueError:
                continue
        self._cert_sig_r1 = sig_raw64_to_eos_r1(self._cert_sig_64b, rec_id=31 + cert_rec_id)

        play_policy = dict(allowlist_policy) if allowlist_policy is not None else dict(SPADE_PLAY_ALLOWLIST)
        active_tier_policy: Dict[str, FrozenSet[str]] = dict(ACTIVE_PERMISSION_ALLOWLIST)
        if allowlist_policy is not None:
            for c_k, acts_v in allowlist_policy.items():
                active_tier_policy[c_k] = frozenset(active_tier_policy.get(c_k, frozenset())) | frozenset(acts_v)
        owner_tier_policy: Dict[str, FrozenSet[str]] = dict(OWNER_PERMISSION_ALLOWLIST)
        if qrng_seed_material is not None:
            qrng_seed_material = bytes(qrng_seed_material)
            if len(qrng_seed_material) < 32:
                raise ValueError("qrng_seed_material must be >= 32 bytes")
        elif deterministic_test_seed is not None:
            qrng_seed_material = hashlib.sha256(
                b"SP8DE_CI_QRNG_STREAM:" + bytes(deterministic_test_seed)
            ).digest()

        self._seq_num = 0
        self._health_counters: Dict[str, Any] = {
            "frames_generated": 0,
            "bytes_generated": 0,
            "rct_passes": 0,
            "apt_passes": 0,
            "health_checks_failed": 0,
            "last_shannon_bits_per_byte": 0.0,
            "healthy": True,
        }

        # Single-use pending Anti-Klepto nonce table inside lexical closure (session_id -> (k_hw, r_hw_33b, comm_32b))
        pending_antiklepto: Dict[str, Tuple[int, bytes, bytes]] = {}

        def _enforce_policy(contract: str, action: str, permission: str) -> None:
            perm = permission.strip()
            ct = contract.strip()
            act = action.strip()
            if any(ch in perm for ch in "06789"):
                raise SessionPolicyViolationError(
                    f"Illegal Antelope permission {perm!r} (digits 0,6-9 are invalid in eosio::name; use 'spade.play')"
                )
            if not ct or not act:
                raise SessionPolicyViolationError("Empty contract or action forbidden by enclave policy")

            # CUST-01: Default-deny across ALL permissions (`spade.play`, `active`, `owner`)!
            if perm == "spade.play":
                if (
                    act.startswith("withdraw")
                    or act in (
                        "transfer",
                        "updateauth",
                        "deleteauth",
                        "linkauth",
                        "unlinkauth",
                        "buyrambytes",
                        "delegatebw",
                        "undelegatebw",
                        "issuecred",
                        "burncred",
                        "deplp",
                        "depositvault",
                        "setpolicy",
                        "regagent",
                        "reqlpwithdr",
                        "claimlpwd",
                        "claimvault",
                        "vaultcreate",
                        "createvault",
                        "wdfirstloss",
                    )
                ):
                    raise SessionPolicyViolationError(
                        f"Session policy '{perm}' forbids signing {ct}::{act}"
                    )
                allowed_actions = play_policy.get(ct)
                if allowed_actions is None or act not in allowed_actions:
                    raise SessionPolicyViolationError(
                        f"Session policy '{perm}' forbids signing {ct}::{act}"
                    )
            elif perm == "active":
                allowed_actions = active_tier_policy.get(ct)
                if allowed_actions is None or act not in allowed_actions:
                    raise SessionPolicyViolationError(
                        f"Default-deny policy '{perm}' forbids signing {ct}::{act}"
                    )
            elif perm == "owner":
                allowed_actions = owner_tier_policy.get(ct)
                if allowed_actions is None or act not in allowed_actions:
                    raise SessionPolicyViolationError(
                        f"Default-deny policy '{perm}' forbids signing {ct}::{act}"
                    )
            else:
                raise SessionPolicyViolationError(
                    f"Default-deny policy rejects unknown permission {perm!r}"
                )

        # Lexical closures capturing key handle without binding secrets to `self`
        def _closed_sign(
            digest32: bytes,
            contract: str,
            action: str,
            permission: str,
        ) -> Dict[str, Any]:
            _enforce_policy(contract, action, permission)
            if hardware_signer_backend is not None:
                raw_sig64 = bytes(hardware_signer_backend.sign_digest(digest32))
                sig_64b, sig_65b, sig_r1, rec_id = _finalize_sig64_to_compact(
                    raw_sig64, dev_pub_64b, digest32
                )
            elif enable_nonce_blinding:
                # Constant-time OpenSSL randomized ECDSA signing (distinct r per call; zero pure-Python secret mul)
                assert openssl_ec_key is not None
                der_sig = openssl_ec_key.sign(digest32, ec.ECDSA(Prehashed(hashes.SHA256())))
                r_val, s_val = decode_dss_signature(der_sig)
                if s_val > P256_HALF_N:
                    s_val = P256_N - s_val
                raw_sig64 = r_val.to_bytes(32, "big") + s_val.to_bytes(32, "big")
                sig_64b, sig_65b, sig_r1, rec_id = _finalize_sig64_to_compact(
                    raw_sig64, dev_pub_64b, digest32
                )
            else:
                assert sealed_d_local is not None
                sig_64b, sig_65b, sig_r1, rec_id = _rfc6979_sign_low_s_with_recovery(
                    sealed_d_local, dev_pub_64b, digest32
                )
            return {
                "digest_hex": digest32.hex(),
                "sig_64b": sig_64b,
                "sig_65b": sig_65b,
                "sig_r1": sig_r1,
                "rec_id": rec_id,
                "pub_r1_key": self._pub_r1_key,
            }

        def _closed_ecdh(
            peer_pubkey: bytes | str,
            salt: bytes,
            info: bytes,
            length: int,
        ) -> Dict[str, Any]:
            if not (16 <= int(length) <= 128):
                raise ValueError("HKDF output length must be between 16 and 128 bytes")
            px, py = parse_p256_pubkey(peer_pubkey)
            if hardware_signer_backend is not None:
                peer_64b = pubkey_xy_to_raw64(px, py)
                x_shared_32b = bytes(hardware_signer_backend.ecdh_shared_x(peer_64b))
                if len(x_shared_32b) != 32:
                    raise ValueError("HardwareSignerBackend returned invalid ECDH shared X length")
            else:
                # Constant-time OpenSSL ECDH (replaces pure-Python variable-time p256_scalar_mul!)
                assert openssl_ec_key is not None
                peer_ec_pub = ec.EllipticCurvePublicNumbers(px, py, ec.SECP256R1()).public_key()
                x_shared_32b = openssl_ec_key.exchange(ec.ECDH(), peer_ec_pub)
            derived = HKDF(
                algorithm=hashes.SHA256(),
                length=int(length),
                salt=bytes(salt) if salt else b"SP8DE_HW_ECDH_SALT_V2",
                info=bytes(info) if info else b"SP8DE_HW_ECDH_V2",
            ).derive(x_shared_32b)
            return {
                "derived_key": derived,
                "length": len(derived),
                "info_sha256": hashlib.sha256(bytes(info)).hexdigest(),
            }

        def _closed_qrng(num_bytes: int, seq_no: int) -> Tuple[bytes, bytes, bytes, str]:
            if qrng_seed_material is not None:
                blocks: list[bytes] = []
                blk_idx = 0
                while sum(len(b) for b in blocks) < num_bytes:
                    blocks.append(
                        hashlib.sha256(
                            qrng_seed_material + struct.pack("<QI", seq_no, blk_idx)
                        ).digest()
                    )
                    blk_idx += 1
                raw = b"".join(blocks)[:num_bytes]
            elif qcicada_device is not None and hasattr(qcicada_device, "read_signed_quantum_frame"):
                chunks: list[bytes] = []
                rem = num_bytes
                while rem > 0:
                    step = min(rem, 1024)
                    q_chunk, _ = qcicada_device.read_signed_quantum_frame(step)
                    chunks.append(bytes(q_chunk))
                    rem -= len(q_chunk)
                raw = b"".join(chunks)[:num_bytes]
            elif ci_mock:
                raw = os.urandom(num_bytes)
            else:
                raise HardwareUnavailableError(
                    "Physical QCicada QRNG device is unavailable; software os.urandom fallback is forbidden"
                )

            msg = pack_qcicada_submission_v1_message(
                self._owner_account, self._serial_int, seq_no, raw
            )
            msg_digest = hashlib.sha256(msg).digest()
            if hardware_signer_backend is not None:
                raw_sig64 = bytes(hardware_signer_backend.sign_digest(msg_digest))
                sig_64b, sig_65b, sig_r1, _ = _finalize_sig64_to_compact(
                    raw_sig64, dev_pub_64b, msg_digest
                )
            else:
                assert sealed_d_local is not None
                sig_64b, sig_65b, sig_r1, _ = _rfc6979_sign_low_s_with_recovery(
                    sealed_d_local, dev_pub_64b, msg_digest
                )
            return raw, sig_64b, sig_65b, sig_r1

        def _closed_antiklepto_commit() -> Tuple[str, bytes]:
            if sealed_d_local is None:
                raise HardwareDaemonError(
                    "External HardwareSignerBackend must implement native 2-party Anti-Klepto commit/sign"
                )
            # Bound pending table size to prevent unbounded memory growth
            if len(pending_antiklepto) > 256:
                pending_antiklepto.clear()
            k_hw = secrets.randbelow(P256_N - 1) + 1
            rx_hw, ry_hw = _p256_scalar_mul_base_openssl(k_hw)
            r_hw_33b = _compress_p256_point(rx_hw, ry_hw)
            comm_32b = hashlib.sha256(ANTIKLEPTO_COMMIT_DOMAIN + r_hw_33b).digest()
            session_id = secrets.token_hex(16)
            pending_antiklepto[session_id] = (k_hw, r_hw_33b, comm_32b)
            return session_id, comm_32b

        def _closed_antiklepto_sign(
            session_id: str,
            digest32: bytes,
            host_tweak_32b: bytes,
            contract: str,
            action: str,
            permission: str,
        ) -> Dict[str, Any]:
            _enforce_policy(contract, action, permission)
            if sealed_d_local is None:
                raise HardwareDaemonError(
                    "External HardwareSignerBackend must implement native 2-party Anti-Klepto commit/sign"
                )
            entry = pending_antiklepto.pop(session_id, None)
            if entry is None:
                raise ValueError("Invalid, expired, or already-consumed Anti-Klepto session_id")
            k_hw, r_hw_33b, comm_32b = entry
            if len(digest32) != 32 or len(host_tweak_32b) != 32:
                raise ValueError("digest32 and host_tweak_32b must each be 32 bytes")
            t_host = int.from_bytes(host_tweak_32b, "big")
            if not (1 <= t_host < P256_N):
                raise ValueError("host_tweak_32b out of NIST P-256 scalar range")
            k_eff = (k_hw + t_host) % P256_N
            if k_eff == 0:
                raise HardwareDaemonError("Degenerate k_eff == 0 in Anti-Klepto signing; retry")
            rx_final, _ry_final = _p256_scalar_mul_base_openssl(k_eff)
            r_val = rx_final % P256_N
            if r_val == 0:
                raise HardwareDaemonError("Degenerate r == 0 in Anti-Klepto signing; retry")
            z_int = int.from_bytes(digest32, "big") % P256_N
            s_val = (pow(k_eff, P256_N - 2, P256_N) * (z_int + r_val * sealed_d_local)) % P256_N
            if s_val == 0:
                raise HardwareDaemonError("Degenerate s == 0 in Anti-Klepto signing; retry")
            if s_val > P256_HALF_N:
                s_val = P256_N - s_val
            raw_sig64 = r_val.to_bytes(32, "big") + s_val.to_bytes(32, "big")
            sig_64b, sig_65b, sig_r1, rec_id = _finalize_sig64_to_compact(
                raw_sig64, dev_pub_64b, digest32
            )
            return {
                "commitment_32b": comm_32b,
                "r_hw_33b": r_hw_33b,
                "digest_hex": digest32.hex(),
                "sig_64b": sig_64b,
                "sig_65b": sig_65b,
                "sig_r1": sig_r1,
                "rec_id": rec_id,
                "pub_r1_key": self._pub_r1_key,
            }

        self._policy_check_closure = _enforce_policy
        self._sign_closure = _closed_sign
        self._ecdh_closure = _closed_ecdh
        self._qrng_closure = _closed_qrng
        self._antiklepto_commit_closure = _closed_antiklepto_commit
        self._antiklepto_sign_closure = _closed_antiklepto_sign

    @property
    def custody_tier(self) -> str:
        """Honest custody classification: `'hardware_secure_element'` or `'software_isolated_process'`."""
        return self._custody_tier.value

    @property
    def signer_backend_type(self) -> SignerBackendType:
        return self._custody_tier

    @property
    def device_pubkey_64b(self) -> bytes:
        return self._device_pubkey_64b

    @property
    def pub_r1_key(self) -> str:
        return self._pub_r1_key

    @property
    def ca_pubkey_64b(self) -> bytes:
        return self._ca_pubkey_64b

    @property
    def serial_int(self) -> int:
        return self._serial_int

    @property
    def hw_info(self) -> str:
        return self._hw_info

    @property
    def expected_chain_id_32b(self) -> Optional[bytes]:
        return self._expected_chain_id_32b

    def _verify_action_policy_only(self, contract: str, action: str, permission: str) -> None:
        self._policy_check_closure(str(contract), str(action), str(permission))

    def get_attestation(self) -> Dict[str, Any]:
        """Operation 1/4: Return canonical `72B <HBBI` cert + `64B` low-S CA signature + honest custody tier."""
        return {
            "owner_account": self._owner_account,
            "hw_info": self._hw_info,
            "serial_int": self._serial_int,
            "serial_number": self._serial_str,
            "custody_tier": self.custody_tier,
            "backend_description": self._backend_desc,
            "device_pubkey_64b": self._device_pubkey_64b,
            "pub_r1_key": self._pub_r1_key,
            "cert_payload_72b": self._cert_payload_72b,
            "cert_sig_64b": self._cert_sig_64b,
            "cert_sig_r1": self._cert_sig_r1,
            "ca_pubkey_64b": self._ca_pubkey_64b,
            "ca_pub_r1_key": self._ca_pub_r1_key,
        }

    def antiklepto_commit(self) -> Tuple[str, bytes]:
        """2-Party Anti-Klepto Step 1: Commit to fresh nonce `R_hw` -> returns `(session_id, commitment_32b)`."""
        with self._lock:
            return self._antiklepto_commit_closure()

    def antiklepto_sign(
        self,
        session_id: str,
        digest_32b: bytes,
        host_tweak_32b: bytes,
        *,
        contract: str = "paradice.app",
        action: str = "playeract",
        permission: str = "spade.play",
    ) -> Dict[str, Any]:
        """2-Party Anti-Klepto Step 3: Reveal `R_hw_33b` and sign with `k_eff = (k_hw + t_host) mod N`."""
        with self._lock:
            return self._antiklepto_sign_closure(
                session_id,
                bytes(digest_32b),
                bytes(host_tweak_32b),
                str(contract),
                str(action),
                str(permission),
            )

    def sign(
        self,
        payload_or_digest: bytes,
        *,
        domain_tag: bytes = b"",
        contract: str = "paradice.app",
        action: str = "playeract",
        permission: str = "spade.play",
        prehashed: bool = False,
    ) -> Dict[str, Any]:
        """Operation 2/4: Deterministic RFC 6979 canonical low-S `65B` `SIG_R1_` signature."""
        raw = bytes(payload_or_digest)
        tag = bytes(domain_tag)
        if prehashed:
            if tag:
                raise ValueError("Cannot combine prehashed=True with non-empty domain_tag")
            if len(raw) != 32:
                raise ValueError(f"Expected 32-byte digest when prehashed=True, got {len(raw)}")
            digest32 = raw
        else:
            digest32 = hashlib.sha256(tag + raw).digest()
        with self._lock:
            return self._sign_closure(digest32, str(contract), str(action), str(permission))

    def ecdh(
        self,
        peer_pubkey: bytes | str,
        *,
        salt: bytes = b"",
        info: bytes = b"SP8DE_HW_ECDH_V2",
        length: int = 32,
    ) -> Dict[str, Any]:
        """Operation 3/4: Derive `HKDF-SHA256` session material inside enclave (raw scalar never exported)."""
        with self._lock:
            return self._ecdh_closure(peer_pubkey, bytes(salt), bytes(info), int(length))

    def qrng(self, num_bytes: int = 32) -> Dict[str, Any]:
        """Operation 4/4: Generate `>= 32B` signed quantum entropy frame with SP 800-90B health counters."""
        n = int(num_bytes)
        if n < 32 or n > 65535:
            raise ValueError(f"QRNG num_bytes must be in [32, 65535], got {n}")
        with self._lock:
            self._seq_num += 1
            seq_no = self._seq_num
            raw, sig_64b, sig_65b, sig_r1 = self._qrng_closure(n, seq_no)
            rct_ok, apt_ok, shannon = _sp800_90b_inline_health_check(raw)
            self._health_counters["frames_generated"] += 1
            self._health_counters["bytes_generated"] += len(raw)
            if rct_ok:
                self._health_counters["rct_passes"] += 1
            if apt_ok:
                self._health_counters["apt_passes"] += 1
            if not (rct_ok and apt_ok):
                self._health_counters["health_checks_failed"] += 1
                self._health_counters["healthy"] = False
                raise HardwareDaemonError("Inline SP 800-90B QRNG health check failed (fail-closed)")
            self._health_counters["last_shannon_bits_per_byte"] = shannon
            frame_digest = hashlib.sha256(raw).digest()
            return {
                "raw_bytes": raw,
                "seq_num": seq_no,
                "frame_digest": frame_digest,
                "sig_64b": sig_64b,
                "sig_65b": sig_65b,
                "sig_r1": sig_r1,
                "health_counters": dict(self._health_counters),
            }

    def read_stick_reggenhw2_proof(self) -> Dict[str, Any]:
        """Read a fresh stick-signed 0x51 frame and the sealed QCicada public key for `reggenhw2`."""
        dev = self._qcicada_device
        if dev is None:
            raise HardwareUnavailableError("Physical QCicada device is not attached to this hardware enclave")
        read_frame = getattr(dev, "read_signed_quantum_frame", None)
        if not callable(read_frame):
            raise HardwareUnavailableError("Attached QCicada device does not expose read_signed_quantum_frame")
        get_pub = getattr(dev, "get_dev_auth_pubkey", None) or getattr(dev, "get_dev_auth_pub_key", None)
        if not callable(get_pub):
            raise HardwareUnavailableError("Attached QCicada device does not expose get_dev_auth_pubkey")
        with self._lock:
            stick_pub_64b = bytes(get_pub() or b"")
            frame_32b, stick_sig_64b = read_frame(32)
        validate_p256_raw_pubkey(stick_pub_64b)
        frame = bytes(frame_32b)
        sig64 = bytes(stick_sig_64b)
        if len(frame) != 32 or len(sig64) != 64:
            raise HardwareDaemonError("QCicada returned a malformed 0x51 proof frame")
        r_int = int.from_bytes(sig64[:32], "big")
        s_int = int.from_bytes(sig64[32:], "big")
        if 1 <= r_int < P256_N and s_int > P256_HALF_N:
            s_int = P256_N - s_int
            sig64 = r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")
        info_fn = getattr(dev, "get_info", None)
        info = info_fn() if callable(info_fn) else {}
        return {
            "stick_raw_pubkey_64b": stick_pub_64b,
            "qc51_frame_32b": frame,
            "qc51_frame_digest_32b": hashlib.sha256(frame).digest(),
            "qc51_stick_sig_64b": sig64,
            "device_info": info if isinstance(info, dict) else {},
        }

    def dispatch_rpc(self, method: str, params: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        """Strict 4-operation RPC dispatcher (rejects any key-export or administrative method)."""
        if method not in ALLOWED_ENCLAVE_OPS:
            raise UnsupportedEnclaveOperationError(
                f"Enclave operation {method!r} is forbidden; allowed={sorted(ALLOWED_ENCLAVE_OPS)}"
            )
        p = dict(params or {})
        if method == "get_attestation":
            att = self.get_attestation()
            return {
                "owner_account": att["owner_account"],
                "hw_info": att["hw_info"],
                "serial_int": att["serial_int"],
                "serial_number": att["serial_number"],
                "custody_tier": att["custody_tier"],
                "backend_description": att["backend_description"],
                "device_pubkey_64b_hex": att["device_pubkey_64b"].hex(),
                "pub_r1_key": att["pub_r1_key"],
                "cert_payload_72b_hex": att["cert_payload_72b"].hex(),
                "cert_sig_64b_hex": att["cert_sig_64b"].hex(),
                "cert_sig_r1": att["cert_sig_r1"],
                "ca_pubkey_64b_hex": att["ca_pubkey_64b"].hex(),
                "ca_pub_r1_key": att["ca_pub_r1_key"],
            }
        if method == "sign":
            # CUST-01: Strictly forbid arbitrary raw 32-byte `digest_hex` / `prehashed=True` blind signing!
            if "digest_hex" in p or bool(p.get("prehashed", False)):
                raise SessionPolicyViolationError(
                    "Raw blind digest signing (digest_hex / prehashed=True) is forbidden over external RPC/HTTP; "
                    "submit structured preimage parameters or a full Antelope signing_buffer"
                )

            outer_contract = str(p.get("contract", "paradice.app")).strip()
            outer_action = str(p.get("action", "playeract")).strip()
            outer_perm = str(p.get("permission", "spade.play")).strip()
            req_chain_hex = str(p.get("expected_chain_id", p.get("chain_id", ""))).strip().removeprefix("0x")
            eff_chain_id = bytes.fromhex(req_chain_hex) if req_chain_hex else self._expected_chain_id_32b

            if p.get("preimage_kind") == "qrng_enclave_bind_v1" or isinstance(p.get("enclave_bind_params"), Mapping):
                bp = p["enclave_bind_params"] if isinstance(p.get("enclave_bind_params"), Mapping) else p
                raw_in = pack_qrng_enclave_bind_v1_preimage(
                    chain_id_32b=bytes.fromhex(str(bp["chain_id"]).strip().removeprefix("0x")),
                    contract_account=str(bp.get("contract", "qrandom.para")),
                    owner_account=str(bp.get("owner", bp.get("owner_account", self._owner_account))),
                    chip_id=int(bp["chip_id"]),
                    device_serial_u32=int(bp.get("device_serial", bp.get("device_serial_u32", self._serial_int))),
                    stick_pubkey=(
                        bytes.fromhex(str(bp["stick_pubkey_64b"]).strip())
                        if "stick_pubkey_64b" in bp
                        else str(bp["stick_pub_r1"])
                    ),
                    nonce_32b=bytes.fromhex(str(bp["nonce_32b"]).strip().removeprefix("0x")),
                    qc51_digest_32b=bytes.fromhex(str(bp["qc51_frame_digest_32b"]).strip().removeprefix("0x")),
                )
                domain_tag = b""
                outer_contract = str(bp.get("contract", "qrandom.para")).strip()
                outer_action = "reggenhw2"
                outer_perm = str(p.get("permission", "active")).strip()
            else:
                raw_in = (
                    bytes.fromhex(str(p["payload_hex"]))
                    if "payload_hex" in p
                    else base64.b64decode(str(p.get("payload_b64", "")))
                )
                if not raw_in:
                    raise ValueError("Empty signing payload rejected")
                domain_tag = (
                    str(p.get("domain_tag", "")).encode("utf-8")
                    if isinstance(p.get("domain_tag"), str)
                    else bytes.fromhex(str(p.get("domain_tag_hex", "")))
                )
                if domain_tag and not domain_tag.startswith(b"SP8DE_"):
                    raise SessionPolicyViolationError(
                        "External RPC domain_tag must start with 'SP8DE_' to prevent signing_buffer prefix splitting"
                    )

            unpacked_actions_meta: Optional[List[Dict[str, Any]]] = None
            if not domain_tag and not any(raw_in.startswith(pfx) for pfx in ALLOWED_OFFCHAIN_DOMAIN_PREFIXES):
                if len(raw_in) < 64:
                    raise SessionPolicyViolationError(
                        "Untagged payload < 64 bytes is forbidden over external RPC without an approved SP8DE_ domain tag"
                    )
                # CUST-01: Unpack binary Antelope signing_buffer & enforce policy + owner actor on EVERY action!
                unpacked_tx = unpack_antelope_signing_buffer(raw_in, expected_chain_id_32b=eff_chain_id)
                if "contract" in p and outer_contract != unpacked_tx.actions[0].account:
                    raise SessionPolicyViolationError(
                        f"Outer JSON contract {outer_contract!r} contradicts binary action[0] {unpacked_tx.actions[0].account!r}"
                    )
                if "action" in p and outer_action != unpacked_tx.actions[0].name:
                    raise SessionPolicyViolationError(
                        f"Outer JSON action {outer_action!r} contradicts binary action[0] {unpacked_tx.actions[0].name!r}"
                    )
                unpacked_actions_meta = []
                for u_act in unpacked_tx.actions:
                    for u_auth in u_act.authorization:
                        if self._owner_account and u_auth.actor != self._owner_account:
                            raise SessionPolicyViolationError(
                                f"Binary action authorization actor {u_auth.actor!r} does not match enclave owner {self._owner_account!r}"
                            )
                        if "permission" in p and len(unpacked_tx.actions) == 1 and len(u_act.authorization) == 1:
                            if outer_perm != u_auth.permission:
                                raise SessionPolicyViolationError(
                                    f"Outer JSON permission {outer_perm!r} contradicts binary authorization {u_auth.permission!r}"
                                )
                    unpacked_actions_meta.append(
                        {
                            "account": u_act.account,
                            "name": u_act.name,
                            "authorization": [
                                {"actor": a.actor, "permission": a.permission} for a in u_act.authorization
                            ],
                        }
                    )
                # Verify policy across ALL actions & authorizations before signing!
                for u_act in unpacked_tx.actions:
                    for u_auth in u_act.authorization:
                        self._verify_action_policy_only(u_act.account, u_act.name, u_auth.permission)
                outer_contract = unpacked_tx.actions[0].account
                outer_action = unpacked_tx.actions[0].name
                outer_perm = unpacked_tx.actions[0].authorization[0].permission

            res = self.sign(
                raw_in,
                domain_tag=domain_tag,
                contract=outer_contract,
                action=outer_action,
                permission=outer_perm,
                prehashed=False,
            )
            out_rpc: Dict[str, Any] = {
                "digest_hex": res["digest_hex"],
                "sig_64b_hex": res["sig_64b"].hex(),
                "sig_65b_hex": res["sig_65b"].hex(),
                "sig_r1": res["sig_r1"],
                "rec_id": res["rec_id"],
                "pub_r1_key": res["pub_r1_key"],
            }
            if unpacked_actions_meta is not None:
                out_rpc["unpacked_actions"] = unpacked_actions_meta
            return out_rpc
        if method == "ecdh":
            peer = p["peer_pubkey"]
            if isinstance(peer, str) and not peer.startswith("PUB_R1_"):
                peer_in: bytes | str = bytes.fromhex(peer)
            else:
                peer_in = peer
            salt = bytes.fromhex(str(p.get("salt_hex", "")))
            info = (
                bytes.fromhex(str(p["info_hex"]))
                if "info_hex" in p
                else str(p.get("info", "SP8DE_HW_ECDH_V2")).encode("utf-8")
            )
            res = self.ecdh(peer_in, salt=salt, info=info, length=int(p.get("length", 32)))
            return {
                "derived_key_hex": res["derived_key"].hex(),
                "length": res["length"],
                "info_sha256": res["info_sha256"],
            }
        # qrng
        res = self.qrng(num_bytes=int(p.get("num_bytes", 32)))
        return {
            "raw_bytes_hex": res["raw_bytes"].hex(),
            "seq_num": res["seq_num"],
            "frame_digest_hex": res["frame_digest"].hex(),
            "sig_64b_hex": res["sig_64b"].hex(),
            "sig_65b_hex": res["sig_65b"].hex(),
            "sig_r1": res["sig_r1"],
            "health_counters": res["health_counters"],
        }

    def __repr__(self) -> str:
        return (
            f"<SealedHardwareEnclave pub_r1={self._pub_r1_key} serial={self._serial_str} "
            f"custody_tier={self.custody_tier} key=SEALED_NON_EXPORTABLE>"
        )


# ---------------------------------------------------------------------------
# Multi-Transport IPC Server & Client (`inproc`, `loopback`, `pipe`)
# ---------------------------------------------------------------------------

def _send_framed_json(sock: socket.socket, obj: Mapping[str, Any]) -> None:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    sock.sendall(struct.pack("<I", len(raw)) + raw)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks: list[bytes] = []
    rem = n
    while rem > 0:
        part = sock.recv(rem)
        if not part:
            raise EOFError("IPC connection closed")
        chunks.append(part)
        rem -= len(part)
    return b"".join(chunks)


def _recv_framed_json(sock: socket.socket) -> Dict[str, Any]:
    hdr = _recv_exact(sock, 4)
    (length,) = struct.unpack("<I", hdr)
    if length > 1_048_576:
        raise ValueError("IPC frame exceeds 1 MiB limit")
    body = _recv_exact(sock, length)
    return json.loads(body.decode("utf-8"))


class _ThreadingLoopbackTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _prepare_private_unix_socket_path(pipe_address: Optional[str] = None) -> str:
    """Resolve and harden a Unix domain socket path inside a mode-0700 runtime directory."""
    if pipe_address is None:
        uid = os.getuid() if hasattr(os, "getuid") else os.getpid()
        xdg_rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        rt_base = Path(xdg_rt) if (xdg_rt and os.path.isdir(xdg_rt)) else Path("/tmp")
        rt_dir = rt_base / f"sp8de_hw_daemon_{uid}"
        rt_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if rt_dir.is_symlink():
            raise HardwareSecurityPolicyError(
                f"Refusing symlinked Unix socket runtime directory: {rt_dir}"
            )
        os.chmod(rt_dir, 0o700)
        if os.name != "nt":
            st = rt_dir.stat()
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise HardwareSecurityPolicyError(
                    f"Unix socket runtime directory {rt_dir} is not owned by current UID"
                )
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise HardwareSecurityPolicyError(
                    f"Unix socket runtime directory {rt_dir} has insecure mode {oct(stat.S_IMODE(st.st_mode))}; require 0700"
                )
        return str(rt_dir / f"sp8de_hw_daemon_{os.getpid()}_{secrets.token_hex(4)}.sock")

    sock_path = Path(pipe_address)
    parent = sock_path.parent
    if os.name != "nt":
        if parent in (Path("/tmp"), Path("/var/tmp"), Path("/dev/shm")):
            raise HardwareSecurityPolicyError(
                f"Refusing Unix socket directly in shared directory {str(parent)!r}; place it inside a mode-0700 runtime directory"
            )
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if parent.is_symlink():
            raise HardwareSecurityPolicyError(
                f"Refusing symlinked Unix socket parent directory: {parent}"
            )
        os.chmod(parent, 0o700)
    return str(sock_path)


class HardwareDaemonIPCServer:
    """Hosts a `SealedHardwareEnclave` over loopback (`127.0.0.1`), OS Named Pipe / Unix Socket, or in-process."""

    def __init__(
        self,
        enclave: SealedHardwareEnclave,
        *,
        transport: Literal["inproc", "loopback", "pipe"] = "loopback",
        host: str = "127.0.0.1",
        port: int = 0,
        pipe_address: Optional[str] = None,
        ipc_auth_key: Optional[bytes] = None,
    ) -> None:
        if transport == "loopback" and host != "127.0.0.1":
            raise HardwareSecurityPolicyError(
                f"HardwareDaemonIPCServer loopback transport MUST bind 127.0.0.1, got {host!r}"
            )
        self.enclave = enclave
        self.transport = transport
        self._host = host
        self._port = int(port)
        self._auth_key = ipc_auth_key or secrets.token_bytes(32)
        self._tcp_server: Optional[_ThreadingLoopbackTCPServer] = None
        self._pipe_listener: Optional[PipeListener] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        if os.name == "nt":
            self._pipe_address = (
                pipe_address
                if pipe_address is not None
                else rf"\\.\pipe\sp8de_hw_daemon_{os.getpid()}_{secrets.token_hex(4)}"
            )
        elif transport == "pipe" or pipe_address is not None:
            self._pipe_address = _prepare_private_unix_socket_path(pipe_address)
        else:
            uid = os.getuid() if hasattr(os, "getuid") else os.getpid()
            self._pipe_address = f"/tmp/sp8de_hw_daemon_{uid}/sp8de_hw_daemon_{os.getpid()}_{secrets.token_hex(4)}.sock"

    @property
    def auth_key(self) -> bytes:
        return self._auth_key

    @property
    def endpoint(self) -> Tuple[str, int] | str:
        if self.transport == "loopback":
            assert self._tcp_server is not None
            addr = self._tcp_server.server_address
            return str(addr[0]), int(addr[1])
        return self._pipe_address

    def handle_request_dict(self, req: Mapping[str, Any]) -> Dict[str, Any]:
        token_hex = str(req.get("auth_hex", ""))
        if not hmac.compare_digest(token_hex.encode("utf-8"), self._auth_key.hex().encode("utf-8")):
            return {"ok": False, "error": "IPC_UNAUTHORIZED", "message": "Invalid IPC auth key"}
        method = str(req.get("method", ""))
        params = req.get("params") or {}
        try:
            res = self.enclave.dispatch_rpc(method, params)
            return {"ok": True, "result": res}
        except SessionPolicyViolationError as exc:
            return {"ok": False, "error": "SESSION_POLICY_VIOLATION", "message": scrub_sensitive_text(str(exc))}
        except UnsupportedEnclaveOperationError as exc:
            return {"ok": False, "error": "UNSUPPORTED_OPERATION", "message": scrub_sensitive_text(str(exc))}
        except Exception as exc:
            return {"ok": False, "error": "ENCLAVE_ERROR", "message": scrub_sensitive_text(str(exc))}

    def start(self) -> "HardwareDaemonIPCServer":
        if self.transport == "inproc":
            return self
        if self.transport == "loopback":
            outer = self

            class _Handler(socketserver.BaseRequestHandler):
                def handle(self) -> None:
                    try:
                        while not outer._stop_event.is_set():
                            req = _recv_framed_json(self.request)
                            resp = outer.handle_request_dict(req)
                            _send_framed_json(self.request, resp)
                    except EOFError:
                        return

            self._tcp_server = _ThreadingLoopbackTCPServer((self._host, self._port), _Handler)
            self._thread = threading.Thread(target=self._tcp_server.serve_forever, daemon=True)
            self._thread.start()
            return self

        if self.transport == "pipe":
            family = "AF_PIPE" if os.name == "nt" else "AF_UNIX"
            if os.name != "nt":
                self._pipe_address = _prepare_private_unix_socket_path(self._pipe_address)
            self._pipe_listener = PipeListener(self._pipe_address, family=family, authkey=self._auth_key)
            if os.name != "nt" and os.path.exists(self._pipe_address):
                os.chmod(self._pipe_address, 0o600)

            def _accept_loop() -> None:
                assert self._pipe_listener is not None
                while not self._stop_event.is_set():
                    try:
                        conn = self._pipe_listener.accept()
                    except Exception:
                        break
                    threading.Thread(target=self._handle_pipe_conn, args=(conn,), daemon=True).start()

            self._thread = threading.Thread(target=_accept_loop, daemon=True)
            self._thread.start()
            return self

        raise ValueError(f"Unsupported transport: {self.transport!r}")

    def _handle_pipe_conn(self, conn: Any) -> None:
        try:
            while not self._stop_event.is_set():
                raw = conn.recv_bytes()
                req = json.loads(raw.decode("utf-8"))
                resp = self.handle_request_dict(req)
                conn.send_bytes(json.dumps(resp, separators=(",", ":")).encode("utf-8"))
        except EOFError:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def close(self) -> None:
        self._stop_event.set()
        if self._tcp_server is not None:
            self._tcp_server.shutdown()
            self._tcp_server.server_close()
            self._tcp_server = None
        if self._pipe_listener is not None:
            try:
                self._pipe_listener.close()
            except Exception:
                pass
            self._pipe_listener = None
            if os.name != "nt" and os.path.exists(self._pipe_address):
                try:
                    os.unlink(self._pipe_address)
                except OSError:
                    pass

    def __enter__(self) -> "HardwareDaemonIPCServer":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class HardwareDaemonIPCClient:
    """Client for `HardwareDaemonIPCServer` across `inproc`, `loopback`, and `pipe` transports."""

    def __init__(self, server: HardwareDaemonIPCServer) -> None:
        self._server = server
        self._transport = server.transport
        self._auth_hex = server.auth_key.hex()

    def call(self, method: str, params: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        req = {"auth_hex": self._auth_hex, "method": method, "params": dict(params or {})}
        if self._transport == "inproc":
            resp = self._server.handle_request_dict(req)
        elif self._transport == "loopback":
            host, port = self._server.endpoint  # type: ignore[misc]
            with socket.create_connection((host, port), timeout=5.0) as sock:
                _send_framed_json(sock, req)
                resp = _recv_framed_json(sock)
        elif self._transport == "pipe":
            family = "AF_PIPE" if os.name == "nt" else "AF_UNIX"
            conn = PipeClient(str(self._server.endpoint), family=family, authkey=self._server.auth_key)
            try:
                conn.send_bytes(json.dumps(req, separators=(",", ":")).encode("utf-8"))
                resp = json.loads(conn.recv_bytes().decode("utf-8"))
            finally:
                conn.close()
        else:
            raise ValueError(f"Unknown transport: {self._transport}")

        if not resp.get("ok"):
            err_code = resp.get("error", "ENCLAVE_ERROR")
            msg = resp.get("message", "Enclave RPC failed")
            if err_code == "SESSION_POLICY_VIOLATION":
                raise SessionPolicyViolationError(msg)
            if err_code == "UNSUPPORTED_OPERATION":
                raise UnsupportedEnclaveOperationError(msg)
            raise HardwareDaemonError(f"{err_code}: {msg}")
        return dict(resp["result"])


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SP8DE Sealed Hardware Enclave Daemon")
    parser.add_argument("--ci-mock", action="store_true", help="Enable CI RAM enclave (ONLY when SP8DE_ENV=ci_test)")
    parser.add_argument("--self-test", action="store_true", help="Run enclave self-test and exit")
    parser.add_argument("--owner", default="paradice.bot")
    parser.add_argument("--serial", type=int, default=310001)
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        enclave = SealedHardwareEnclave(
            ci_mock=bool(args.ci_mock),
            owner_account=args.owner,
            serial=args.serial,
        )
    except (HardwareSecurityPolicyError, HardwareUnavailableError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 2

    if args.self_test:
        att = enclave.get_attestation()
        sig = enclave.sign(b"self-test", domain_tag=b"SP8DE_PARADICE_STATE_V1")
        q = enclave.qrng(32)
        print(
            json.dumps(
                {
                    "ok": True,
                    "pub_r1_key": att["pub_r1_key"],
                    "sig_r1": sig["sig_r1"],
                    "qrng_seq": q["seq_num"],
                }
            )
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
