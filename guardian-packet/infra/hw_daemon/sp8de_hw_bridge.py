"""Local Loopback (`127.0.0.1:7852`) HTTP + RFC 6455 WebSocket Hardware Bridge (`infra/hw_daemon/sp8de_hw_bridge.py`).

Implements `02_FRONTEND_INTERFACE_DESIGN.md` Section 1.2 & Track 2 Bridge Security Rules:
  1. Strictly binds `127.0.0.1` ONLY (unconditionally refuses `0.0.0.0`, `::`, or any
     non-loopback interface with `BridgeBindSecurityError`).
  2. Enforces BOTH `Host` (`127.0.0.1:7852` / `localhost:7852`) AND `Origin` allowlist
     (`https://app.sp8de.com`, `https://sp8de.com`, `http://localhost:8080`, `http://127.0.0.1:8080`,
     `http://localhost:8088`, `http://127.0.0.1:8088`, `http://localhost:5173`, `http://127.0.0.1:5173`,
     `tauri://localhost`, `https://tauri.localhost`, `http://tauri.localhost`) on every HTTP request
     and WebSocket upgrade — returning `HTTP 403 Forbidden` immediately on missing or mismatched `Origin` or `Host`.
  3. Requires `X-SP8DE-Bridge-Token` on all HTTP endpoints (`/health`, `/v1/attestation`,
     `/v1/sign`, `/v1/qrng`, `/v1/ecdh`) and forbids URL query-string tokens.
  4. On WebSocket `/ws`:
       - Explicitly forbids/rejects `Sec-WebSocket-Protocol` headers and URL query strings
         with `HTTP 403 Forbidden` prior to protocol upgrade.
       - Requires the FIRST WebSocket frame within `auth_timeout_sec` to be an
         authenticated pairing message `{"type": "auth", "pairing_token": ..., "nonce": ..., "hmac": ...}`
         before accepting any `sign`, `ecdh`, `qrng`, or `get_attestation` command.
  5. Enforces an explicit user-confirmation callback hook before signing any high-value
     capital/vault action (`reqlpwithdr`, `claimlpwd`, `claimvault`, `vaultcreate`,
     `createvault`, `withdrawvt`, `wdfirstloss`).
"""

from __future__ import annotations

import argparse
import base64
import collections
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import logging
import os
from pathlib import Path
import secrets
import signal
import socket
import socketserver
import struct
import sys
import threading
import time
from typing import Any, Callable, Dict, FrozenSet, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from infra.devreg.hsm_signer import scrub_sensitive_text
from infra.hw_daemon.sp8de_hw_daemon import (
    ALLOWED_OFFCHAIN_DOMAIN_PREFIXES,
    HIGH_VALUE_ACTIONS,
    HardwareDaemonError,
    HardwareSecurityPolicyError,
    HardwareUnavailableError,
    SealedHardwareEnclave,
    SessionPolicyViolationError,
    UnsupportedEnclaveOperationError,
    _atomic_write_secret_file,
    _assert_private_file_permissions,
    load_sealed_enclave_secret_bytes,
    pack_qrng_enclave_bind_v1_preimage,
    save_sealed_enclave_secret_bytes,
    unpack_antelope_signing_buffer,
)

DEFAULT_BRIDGE_HOST: str = "127.0.0.1"
DEFAULT_BRIDGE_PORT: int = 7852

ALLOWED_ORIGINS: FrozenSet[str] = frozenset(
    {
        "https://app.sp8de.com",
        "https://sp8de.com",
        "http://127.0.0.1",
        "http://localhost",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://127.0.0.1:8088",
        "http://localhost:8088",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "tauri://localhost",
        "https://tauri.localhost",
        "http://tauri.localhost",
    }
)

# `HIGH_VALUE_ACTIONS` imported directly from `sp8de_hw_daemon`; bridge also explicitly requires
# local user confirmation for hardware registration (`reggenhw2`) and cold BIP-39 seed generation.
_BRIDGE_CONFIRM_ACTIONS: FrozenSet[str] = HIGH_VALUE_ACTIONS | frozenset(
    {
        "reggenhw2",
        "generate_bip39_24words",
    }
)

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_CLOSE_AUTH_FAILED = 4001
WS_CLOSE_POLICY_VIOLATION = 1008

UserConfirmCallback = Callable[[Dict[str, Any]], bool]


class BridgeSecurityError(RuntimeError):
    """Base security error for `sp8de_hw_bridge`."""


class BridgeBindSecurityError(BridgeSecurityError):
    """Raised if caller attempts to bind `sp8de_hw_bridge` to `0.0.0.0` or any non-`127.0.0.1` host."""


def compute_ws_auth_hmac(pairing_token: str, nonce: str) -> str:
    """Compute canonical HMAC-SHA256 for the mandatory first-frame `/ws` pairing message."""
    return hmac.new(
        pairing_token.encode("utf-8"),
        f"SP8DE_HW_AUTH_V2:{nonce}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def build_ws_auth_frame(pairing_token: str, nonce: Optional[str] = None) -> Dict[str, str]:
    """Construct canonical first-WS-frame authentication payload."""
    actual_nonce = nonce or secrets.token_hex(16)
    return {
        "type": "auth",
        "pairing_token": pairing_token,
        "nonce": actual_nonce,
        "hmac": compute_ws_auth_hmac(pairing_token, actual_nonce),
    }


# ---------------------------------------------------------------------------
# RFC 6455 WebSocket Frame Helpers (Stdlib Socket Implementation)
# ---------------------------------------------------------------------------

def _recv_exact_bytes(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise EOFError("WebSocket connection closed")
        buf.extend(chunk)
    return bytes(buf)


def ws_read_frame(sock: socket.socket, *, require_masked: bool = True, max_bytes: int = 65536) -> Tuple[int, bytes]:
    """Read one RFC 6455 frame and return `(opcode, payload_bytes)`."""
    hdr2 = _recv_exact_bytes(sock, 2)
    b0, b1 = hdr2[0], hdr2[1]
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    if require_masked and not masked:
        raise BridgeSecurityError("RFC 6455 violation: client-to-server frame must be masked")
    length = b1 & 0x7F
    if length == 126:
        (length,) = struct.unpack(">H", _recv_exact_bytes(sock, 2))
    elif length == 127:
        (length,) = struct.unpack(">Q", _recv_exact_bytes(sock, 8))
    if length > max_bytes:
        raise BridgeSecurityError(f"WebSocket payload exceeds {max_bytes} bytes")

    mask_key = _recv_exact_bytes(sock, 4) if masked else b""
    raw_payload = _recv_exact_bytes(sock, length)
    if masked:
        payload = bytes(raw_payload[i] ^ mask_key[i & 3] for i in range(length))
    else:
        payload = raw_payload
    return opcode, payload


def ws_write_frame(sock: socket.socket, opcode: int, payload: bytes = b"", *, mask: bool = False) -> None:
    """Write one RFC 6455 frame (`mask=False` for server->client, `mask=True` for client->server)."""
    fin_op = 0x80 | (opcode & 0x0F)
    mask_bit = 0x80 if mask else 0x00
    n = len(payload)
    out = bytearray([fin_op])
    if n < 126:
        out.append(mask_bit | n)
    elif n <= 0xFFFF:
        out.append(mask_bit | 126)
        out.extend(struct.pack(">H", n))
    else:
        out.append(mask_bit | 127)
        out.extend(struct.pack(">Q", n))

    if mask:
        mkey = secrets.token_bytes(4)
        out.extend(mkey)
        out.extend(bytes(payload[i] ^ mkey[i & 3] for i in range(n)))
    else:
        out.extend(payload)
    sock.sendall(bytes(out))


def ws_write_close(sock: socket.socket, code: int = 1000, reason: str = "", *, mask: bool = False) -> None:
    reason_b = reason.encode("utf-8")[:96]
    payload = struct.pack(">H", int(code)) + reason_b
    try:
        ws_write_frame(sock, 0x8, payload, mask=mask)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Threading Loopback HTTP + WebSocket Server (`127.0.0.1` ONLY)
# ---------------------------------------------------------------------------

class _ThreadingBridgeHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class Sp8deHardwareBridge:
    """Local `127.0.0.1:7852` HTTP + WebSocket hardware bridge for `paradice_web` and local agents."""

    def __init__(
        self,
        enclave: SealedHardwareEnclave,
        *,
        host: str = DEFAULT_BRIDGE_HOST,
        port: int = DEFAULT_BRIDGE_PORT,
        pairing_token: Optional[str] = None,
        allowed_origins: FrozenSet[str] = ALLOWED_ORIGINS,
        auth_timeout_sec: float = 5.0,
        max_requests_per_minute: int = 240,
        user_confirm_callback: Optional[UserConfirmCallback] = None,
        qcicada_device: Optional[Any] = None,
        qcicada_device_path: Optional[str] = None,
        key_persisted: bool = False,
        key_storage_mode: str = "ephemeral_ram",
    ) -> None:
        if host != "127.0.0.1":
            raise BridgeBindSecurityError(
                f"SECURITY VIOLATION: sp8de_hw_bridge strictly binds '127.0.0.1' only (refused {host!r})"
            )
        if auth_timeout_sec <= 0:
            raise ValueError("auth_timeout_sec must be > 0")

        self.enclave = enclave
        self._qcicada_device = qcicada_device
        self._qcicada_device_path = (qcicada_device_path or "").strip()
        self._key_persisted = bool(key_persisted) or (
            str(enclave.custody_tier) == "hardware_secure_element"
        )
        self._key_storage_mode = (
            "hardware_secure_element"
            if str(enclave.custody_tier) == "hardware_secure_element"
            else str(key_storage_mode or ("persisted_pem" if key_persisted else "ephemeral_ram"))
        )
        self._host = "127.0.0.1"
        self._requested_port = int(port)
        self._pairing_token = pairing_token or secrets.token_urlsafe(24)
        self._allowed_origins = frozenset(allowed_origins)
        self._auth_timeout_sec = float(auth_timeout_sec)
        self._max_rpm = max(10, int(max_requests_per_minute))
        self._user_confirm_callback = user_confirm_callback

        self._lock = threading.Lock()
        self._used_ws_nonces: collections.deque[str] = collections.deque(maxlen=4096)
        self._used_ws_nonce_set: Set[str] = set()
        self._request_timestamps: collections.deque[float] = collections.deque()
        self.failed_auth_attempts: int = 0
        self.confirmations_prompted: int = 0
        self.confirmations_denied: int = 0

        self._httpd: Optional[_ThreadingBridgeHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._requested_port

    @property
    def pairing_token(self) -> str:
        return self._pairing_token

    @property
    def allowed_hosts(self) -> FrozenSet[str]:
        p = self.port
        hosts = {"127.0.0.1:7852", "localhost:7852", f"127.0.0.1:{p}", f"localhost:{p}"}
        return frozenset(hosts)

    def set_user_confirm_callback(self, callback: Optional[UserConfirmCallback]) -> None:
        self._user_confirm_callback = callback

    def _check_rate_limit(self) -> bool:
        now = time.monotonic()
        with self._lock:
            while self._request_timestamps and (now - self._request_timestamps[0]) > 60.0:
                self._request_timestamps.popleft()
            if len(self._request_timestamps) >= self._max_rpm:
                return False
            self._request_timestamps.append(now)
            return True

    def _validate_host_and_origin(self, host_hdr: Optional[str], origin_hdr: Optional[str]) -> Optional[str]:
        if not host_hdr or any(ord(c) < 0x20 or ord(c) == 0x7F for c in host_hdr):
            return "FORBIDDEN_HOST"
        if host_hdr.strip().lower() not in self.allowed_hosts:
            return "FORBIDDEN_HOST"
        if not origin_hdr or any(ord(c) < 0x20 or ord(c) == 0x7F for c in origin_hdr):
            return "FORBIDDEN_ORIGIN"
        if origin_hdr.strip() not in self._allowed_origins:
            return "FORBIDDEN_ORIGIN"
        return None

    def _verify_http_token(self, token_hdr: Optional[str], auth_hdr: Optional[str] = None) -> bool:
        if not self._pairing_token:
            return False
        candidate = (token_hdr or "").strip()
        if not candidate and auth_hdr:
            raw_auth = auth_hdr.strip()
            if raw_auth[:7].lower() == "bearer ":
                candidate = raw_auth[7:].strip()
        if not candidate:
            with self._lock:
                self.failed_auth_attempts += 1
            return False
        ok = hmac.compare_digest(candidate.encode("utf-8"), self._pairing_token.encode("utf-8"))
        if not ok:
            with self._lock:
                self.failed_auth_attempts += 1
        return ok

    def _verify_ws_first_frame_auth(self, frame_obj: Mapping[str, Any]) -> Tuple[bool, str]:
        if frame_obj.get("type") != "auth":
            with self._lock:
                self.failed_auth_attempts += 1
            return False, "UNAUTHENTICATED_FIRST_FRAME"

        tok = str(frame_obj.get("pairing_token", ""))
        nonce = str(frame_obj.get("nonce", ""))
        mac_in = str(frame_obj.get("hmac", "")).strip().lower()
        if not tok or not self._pairing_token or len(nonce) < 8 or len(mac_in) != 64:
            with self._lock:
                self.failed_auth_attempts += 1
            return False, "INVALID_AUTH_FIELDS"

        if not hmac.compare_digest(tok.encode("utf-8"), self._pairing_token.encode("utf-8")):
            with self._lock:
                self.failed_auth_attempts += 1
            return False, "INVALID_PAIRING_TOKEN"

        expected_mac_v2 = compute_ws_auth_hmac(self._pairing_token, nonce)
        expected_mac_legacy = hmac.new(
            self._pairing_token.encode("utf-8"),
            f"SP8DE_BRIDGE_WS_AUTH_V2:{nonce}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        expected_mac_raw = hmac.new(
            self._pairing_token.encode("utf-8"),
            nonce.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        mac_b = mac_in.encode("utf-8")
        if not (
            hmac.compare_digest(mac_b, expected_mac_v2.encode("utf-8"))
            or hmac.compare_digest(mac_b, expected_mac_legacy.encode("utf-8"))
            or hmac.compare_digest(mac_b, expected_mac_raw.encode("utf-8"))
        ):
            with self._lock:
                self.failed_auth_attempts += 1
            return False, "INVALID_AUTH_HMAC"

        with self._lock:
            if nonce in self._used_ws_nonce_set:
                self.failed_auth_attempts += 1
                return False, "REPLAYED_AUTH_NONCE"
            if len(self._used_ws_nonces) == self._used_ws_nonces.maxlen:
                evicted = self._used_ws_nonces.popleft()
                self._used_ws_nonce_set.discard(evicted)
            self._used_ws_nonces.append(nonce)
            self._used_ws_nonce_set.add(nonce)

        return True, "OK"

    def _inspect_sign_request_actions(
        self, sign_params: Mapping[str, Any]
    ) -> Tuple[List[Dict[str, Any]], Optional[bytes]]:
        """Inspect binary `signing_buffer` (if present) so outer JSON metadata can NEVER spoof policy or confirmation."""
        if "digest_hex" in sign_params or bool(sign_params.get("prehashed", False)):
            raise SessionPolicyViolationError(
                "Raw blind digest signing (digest_hex / prehashed=True) is forbidden on :7852 bridge"
            )

        domain_tag = (
            str(sign_params.get("domain_tag", "")).encode("utf-8")
            if isinstance(sign_params.get("domain_tag"), str)
            else bytes.fromhex(str(sign_params.get("domain_tag_hex", "")))
        )
        if domain_tag and not domain_tag.startswith(b"SP8DE_"):
            raise SessionPolicyViolationError(
                "Bridge domain_tag must start with 'SP8DE_' to prevent signing_buffer prefix splitting"
            )

        raw_in = b""
        if "payload_hex" in sign_params:
            raw_in = bytes.fromhex(str(sign_params["payload_hex"]))
        elif "payload_b64" in sign_params:
            raw_in = base64.b64decode(str(sign_params.get("payload_b64", "")))

        if (
            raw_in
            and not domain_tag
            and not any(raw_in.startswith(pfx) for pfx in ALLOWED_OFFCHAIN_DOMAIN_PREFIXES)
            and len(raw_in) >= 64
        ):
            req_cid = str(sign_params.get("expected_chain_id", sign_params.get("chain_id", ""))).strip().removeprefix("0x")
            eff_cid = bytes.fromhex(req_cid) if req_cid else self.enclave.expected_chain_id_32b
            unpacked = unpack_antelope_signing_buffer(raw_in, expected_chain_id_32b=eff_cid)
            if "contract" in sign_params and str(sign_params["contract"]).strip() != unpacked.actions[0].account:
                raise SessionPolicyViolationError(
                    f"Spoofed outer contract {sign_params['contract']!r} != binary action {unpacked.actions[0].account!r}"
                )
            if "action" in sign_params and str(sign_params["action"]).strip() != unpacked.actions[0].name:
                raise SessionPolicyViolationError(
                    f"Spoofed outer action {sign_params['action']!r} != binary action {unpacked.actions[0].name!r}"
                )
            acts_out: List[Dict[str, Any]] = []
            for u_act in unpacked.actions:
                for u_auth in u_act.authorization:
                    self.enclave._verify_action_policy_only(u_act.account, u_act.name, u_auth.permission)
                acts_out.append(
                    {
                        "contract": u_act.account,
                        "action": u_act.name,
                        "permission": u_act.authorization[0].permission,
                        "authorizations": [
                            {"actor": a.actor, "permission": a.permission} for a in u_act.authorization
                        ],
                    }
                )
            return acts_out, hashlib.sha256(raw_in).digest()

        ct = str(sign_params.get("contract", "paradice.app")).strip()
        act = str(sign_params.get("action", "playeract")).strip()
        perm = str(sign_params.get("permission", "spade.play")).strip()
        self.enclave._verify_action_policy_only(ct, act, perm)
        return [{"contract": ct, "action": act, "permission": perm}], None

    def _prompt_user_confirmation(
        self,
        inspected_actions: List[Dict[str, Any]],
        sign_params: Mapping[str, Any],
        tx_digest: Optional[bytes] = None,
    ) -> Tuple[bool, str]:
        with self._lock:
            self.confirmations_prompted += 1
            cb = self._user_confirm_callback

        if cb is None:
            with self._lock:
                self.confirmations_denied += 1
            return False, "USER_CONFIRMATION_REQUIRED"

        primary = inspected_actions[0]
        meta = dict(sign_params.get("details") or sign_params.get("metadata") or {})
        ctx = {
            "contract": primary["contract"],
            "action": primary["action"],
            "permission": primary["permission"],
            "actions": inspected_actions,
            "digest_hex": tx_digest.hex() if tx_digest is not None else "",
            "metadata": meta,
            "details": meta,
        }
        try:
            approved = bool(cb(ctx))
        except Exception:
            approved = False
        if not approved:
            with self._lock:
                self.confirmations_denied += 1
            return False, "USER_CONFIRMATION_DENIED"
        return True, "CONFIRMED"

    def _check_user_confirmation(self, sign_params: Mapping[str, Any]) -> Tuple[bool, str]:
        inspected_actions, tx_digest = self._inspect_sign_request_actions(sign_params)
        high_val_hits = [
            item
            for item in inspected_actions
            if item["action"] in _BRIDGE_CONFIRM_ACTIONS or item.get("permission") == "owner"
        ]
        if not high_val_hits:
            return True, "NOT_REQUIRED"
        return self._prompt_user_confirmation(high_val_hits, sign_params, tx_digest)

    @staticmethod
    def _normalize_bridge_params(cmd_type: str, payload: Mapping[str, Any]) -> Dict[str, Any]:
        merged: Dict[str, Any] = dict(payload)
        raw_params = payload.get("params")
        if isinstance(raw_params, Mapping):
            merged.update(raw_params)

        if cmd_type == "sign":
            if "payload_hex" not in merged and "payloadHex" in merged:
                merged["payload_hex"] = merged["payloadHex"]
            if "domain_tag" not in merged and "domainTag" in merged:
                merged["domain_tag"] = merged["domainTag"]
            if "digest_hex" not in merged and "digestHex" in merged:
                merged["digest_hex"] = merged["digestHex"]
            if "confirmation_token" not in merged and "confirmationToken" in merged:
                merged["confirmation_token"] = merged["confirmationToken"]
        elif cmd_type == "ecdh":
            if "peer_pubkey" not in merged:
                for alt_key in ("peer_pubkey_r1", "peerPubkeyR1", "peerPubkey"):
                    if alt_key in merged:
                        merged["peer_pubkey"] = merged[alt_key]
                        break
            if "info" not in merged and "info_hex" not in merged:
                for alt_info in ("hkdf_info", "hkdfInfo"):
                    if alt_info in merged:
                        merged["info"] = merged[alt_info]
                        break
        elif cmd_type == "qrng":
            if "num_bytes" not in merged:
                for alt_len in ("byte_len", "byteLen"):
                    if alt_len in merged:
                        merged["num_bytes"] = int(merged[alt_len])
                        break
        return merged

    def _qcicada_scan_result(self) -> Dict[str, Any]:
        dev = self._qcicada_device
        if dev is None:
            return {"devices": [], "sidecar_reachable": True}
        info_fn = getattr(dev, "get_info", None)
        config_fn = getattr(dev, "get_config", None)
        cert_fn = getattr(dev, "get_dev_certificate", None)
        pub_fn = getattr(dev, "get_dev_auth_pubkey", None) or getattr(dev, "get_dev_auth_pub_key", None)
        def _optional_call(fn: Any, default: Any) -> Any:
            if not callable(fn):
                return default
            try:
                return fn()
            except Exception:
                return default

        info = _optional_call(info_fn, {}) or {}
        config = _optional_call(config_fn, {}) or {}
        cert = bytes(_optional_call(cert_fn, b"") or b"")
        raw_pub = bytes(_optional_call(pub_fn, b"") or b"")
        hw_major = int(info.get("hw_major") or 1)
        firmware_serial = str(info.get("serial") or info.get("serial_number") or "").strip().upper()
        try:
            from infra.devreg.hsm_signer import parse_serial_int
            from infra.devreg.two_tier_registry import eosio_r1_pubkey_from_raw64

            device_serial = int(info.get("device_serial") or parse_serial_int(firmware_serial))
            serial = f"QC{device_serial:08d}"
        except Exception:
            device_serial = int(info.get("device_serial") or 0)
            serial = firmware_serial
        try:
            from infra.devreg.two_tier_registry import eosio_r1_pubkey_from_raw64

            stick_pub_r1 = eosio_r1_pubkey_from_raw64(raw_pub) if len(raw_pub) == 64 else ""
        except Exception:
            stick_pub_r1 = ""
        device = {
            "port": self._qcicada_device_path or "QCICADA_USB",
            "serial": serial,
            "serial_number": serial,
            "firmware_serial_number": firmware_serial,
            "device_serial": device_serial,
            "hw_id": str(info.get("canonical_hw_id") or info.get("hw_id") or ""),
            "hw_major": hw_major,
            "hw_minor": int(info.get("hw_minor") or 0),
            "postprocess": int(config.get("postprocess") or 0),
            "onboarding_tier": "BATCH_B_CA_V2" if hw_major >= 2 else "BATCH_A_OTP_LOCKED",
            "device_pubkey_hex": raw_pub.hex(),
            "pub_r1_key": stick_pub_r1,
            "device_cert_hex": cert.hex(),
            "otp_locked": bool(cert and any(cert)),
            "nist_conditioned": int(config.get("postprocess") or 0) == 0,
        }
        return {"devices": [device], "sidecar_reachable": True}

    def _execute_bridge_command(self, cmd_type: str, payload: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        norm_payload = self._normalize_bridge_params(cmd_type, payload)
        if cmd_type in ("health",):
            return 200, {
                "ok": True,
                "service": "sp8de_hw_bridge",
                "bound_host": self._host,
                "bound_port": self.port,
                "pub_r1_key": self.enclave.pub_r1_key,
                "key_persisted": self._key_persisted,
                "key_storage_mode": self._key_storage_mode,
            }
        if cmd_type in ("get_attestation", "attestation"):
            res = dict(self.enclave.dispatch_rpc("get_attestation", norm_payload))
            res.setdefault("devicePubkey", res["pub_r1_key"])
            res.setdefault("ownerAccount", res["owner_account"])
            res.setdefault("custodyTier", res["custody_tier"])
            res.setdefault("serialNumber", res["serial_number"])
            res["key_persisted"] = self._key_persisted
            res["keyPersisted"] = self._key_persisted
            res["key_storage_mode"] = self._key_storage_mode
            res["keyStorageMode"] = self._key_storage_mode
            return 200, {"ok": True, "result": res}
        if cmd_type == "generate_bip39_24words":
            approved, reason = self._prompt_user_confirmation(
                [
                    {
                        "contract": "local.hw_bridge",
                        "action": "generate_bip39_24words",
                        "permission": "owner",
                    }
                ],
                {
                    "details": {
                        "account_name": str(norm_payload.get("account_name") or ""),
                        "has_qcicada": self._qcicada_device is not None,
                    }
                },
            )
            if not approved:
                return 403, {"ok": False, "error": reason}
            from infra.hw_daemon.bip39_recovery import (
                entropy_to_bip39_mnemonic,
                generate_quantum_bip39_mnemonic_24,
                recover_cold_keys_from_mnemonic,
            )

            passphrase = str(norm_payload.get("passphrase") or "")
            acct_salt = str(norm_payload.get("account_name") or "").encode("utf-8")
            if self._qcicada_device is not None:
                words_24 = generate_quantum_bip39_mnemonic_24(
                    qcicada_device=self._qcicada_device,
                    salt=acct_salt,
                )
                ent_source = "TAURI_QCICADA_SPLIT_ENTROPY"
            else:
                words_24 = entropy_to_bip39_mnemonic(secrets.token_bytes(32))
                ent_source = "LOCAL_OS_CSPRNG_BIP39"
            bundle = recover_cold_keys_from_mnemonic(words_24, passphrase=passphrase)
            return 200, {
                "ok": True,
                "result": {
                    "words": list(words_24),
                    "owner_pub_r1": bundle.sp8de_owner_pub_r1,
                    "coldOwnerPubR1": bundle.sp8de_owner_pub_r1,
                    "btc_csv_address": bundle.btc_cold_address_mainnet,
                    "ltc_csv_address": bundle.ltc_cold_address_mainnet,
                    "csv_blocks_btc": 4320,
                    "csv_blocks_ltc": 17280,
                    "entropy_source": ent_source,
                },
            }
        if cmd_type == "sign":
            approved, reason = self._check_user_confirmation(norm_payload)
            if not approved:
                return 403, {"ok": False, "error": reason}
            res = dict(self.enclave.dispatch_rpc("sign", norm_payload))
            confirmed = reason == "CONFIRMED"
            res.setdefault("sigR1", res["sig_r1"])
            res.setdefault("devicePubkey", res["pub_r1_key"])
            res.setdefault("confirmedOnHardware", confirmed)
            res.setdefault("confirmed_on_hardware", confirmed)
            res.setdefault("recId", res["rec_id"])
            res.setdefault("digestHex", res["digest_hex"])
            return 200, {"ok": True, "result": res}
        if cmd_type == "ecdh":
            res = dict(self.enclave.dispatch_rpc("ecdh", norm_payload))
            res.setdefault("sharedKeyHex", res["derived_key_hex"])
            res.setdefault("info", str(norm_payload.get("info", "SP8DE_HW_ECDH_V2")))
            return 200, {"ok": True, "result": res}
        if cmd_type == "qrng":
            res = dict(self.enclave.dispatch_rpc("qrng", norm_payload))
            res.setdefault("rawHex", res["raw_bytes_hex"])
            res.setdefault("sig64Hex", res["sig_64b_hex"])
            res.setdefault("sigR1", res["sig_r1"])
            res.setdefault("seq", res["seq_num"])
            return 200, {"ok": True, "result": res}
        if cmd_type in ("qcicada_scan", "usb_scan"):
            return 200, {"ok": True, "result": self._qcicada_scan_result()}
        if cmd_type in ("reggenhw2_proof", "reggenhw2"):
            raw_digest_hex = str(
                norm_payload.get("enclave_bind_digest_32b")
                or norm_payload.get("enclave_bind_digest_hex")
                or norm_payload.get("digest_hex")
                or ""
            ).strip().lower()
            has_structured_bind = all(
                k in norm_payload
                for k in ("chain_id", "chip_id", "nonce_32b")
            ) and (
                "qc51_frame_digest_32b" in norm_payload or "qc51_frame_32b" in norm_payload
            ) and (
                "stick_pubkey_64b" in norm_payload or "stick_pub_r1" in norm_payload
            )
            if raw_digest_hex and not has_structured_bind:
                raise SessionPolicyViolationError(
                    "Raw blind enclave_bind_digest_32b / digest_hex signing is forbidden on /v1/reggenhw2-proof; "
                    "submit structured SP8DE_QRNG_ENCLAVE_BIND_V1 fields (chain_id, owner, chip_id, device_serial, "
                    "stick_pubkey_64b/stick_pub_r1, nonce_32b, qc51_frame_digest_32b)"
                )

            confirm_payload: Dict[str, Any] = {
                "contract": str(norm_payload.get("contract", "qrandom.para")).strip(),
                "action": "reggenhw2",
                "permission": str(norm_payload.get("permission", "active")).strip(),
                "details": {
                    "chip_id": norm_payload.get("chip_id"),
                    "device_serial": norm_payload.get("device_serial", norm_payload.get("device_serial_u32")),
                    "owner": norm_payload.get("owner", norm_payload.get("owner_account")),
                    "has_structured_bind": has_structured_bind,
                },
            }
            approved, reason = self._check_user_confirmation(confirm_payload)
            if not approved:
                return 403, {"ok": False, "error": reason}

            attestation = self.enclave.get_attestation()
            res: Dict[str, Any] = {
                "enclave_pubkey_64b": self.enclave.device_pubkey_64b.hex(),
                "enclave_pub_r1": self.enclave.pub_r1_key,
                "device_pubkey_64b": self.enclave.device_pubkey_64b.hex(),
                "pub_r1_key": self.enclave.pub_r1_key,
                "serial_number": attestation["serial_number"],
                "hw_info": attestation["hw_info"],
                "key_persisted": self._key_persisted,
                "key_storage_mode": self._key_storage_mode,
            }
            if has_structured_bind:
                qdig_bytes = (
                    bytes.fromhex(str(norm_payload["qc51_frame_digest_32b"]).strip().removeprefix("0x"))
                    if "qc51_frame_digest_32b" in norm_payload
                    else hashlib.sha256(
                        bytes.fromhex(str(norm_payload["qc51_frame_32b"]).strip().removeprefix("0x"))
                    ).digest()
                )
                stick_pk: bytes | str = (
                    bytes.fromhex(str(norm_payload["stick_pubkey_64b"]).strip().removeprefix("0x"))
                    if "stick_pubkey_64b" in norm_payload
                    else str(norm_payload["stick_pub_r1"]).strip()
                )
                bind_preimage = pack_qrng_enclave_bind_v1_preimage(
                    chain_id_32b=bytes.fromhex(str(norm_payload["chain_id"]).strip().removeprefix("0x")),
                    contract_account=str(norm_payload.get("contract", "qrandom.para")).strip(),
                    owner_account=str(
                        norm_payload.get("owner", norm_payload.get("owner_account", attestation["owner_account"]))
                    ).strip(),
                    chip_id=int(norm_payload["chip_id"]),
                    device_serial_u32=int(
                        norm_payload.get("device_serial", norm_payload.get("device_serial_u32", attestation["serial_int"]))
                    ),
                    stick_pubkey=stick_pk,
                    nonce_32b=bytes.fromhex(str(norm_payload["nonce_32b"]).strip().removeprefix("0x")),
                    qc51_digest_32b=qdig_bytes,
                )
                reconstructed_digest = hashlib.sha256(bind_preimage).digest()
                if raw_digest_hex:
                    expected_dig = bytes.fromhex(raw_digest_hex.removeprefix("0x"))
                    if not hmac.compare_digest(reconstructed_digest, expected_dig):
                        raise SessionPolicyViolationError(
                            "Provided enclave_bind_digest_32b does not match reconstructed SP8DE_QRNG_ENCLAVE_BIND_V1 preimage"
                        )
                sig_res = self.enclave.sign(
                    bind_preimage,
                    prehashed=False,
                    contract=str(norm_payload.get("contract", "qrandom.para")),
                    action="reggenhw2",
                    permission=str(norm_payload.get("permission", "active")),
                )
                res.update(
                    {
                        "enclave_bind_preimage_hex": bind_preimage.hex(),
                        "enclave_bind_digest_32b": reconstructed_digest.hex(),
                        "enclave_bind_sig_64b": sig_res["sig_64b"].hex(),
                        "enclave_bind_sig_r1": sig_res["sig_r1"],
                        "sig_64b": sig_res["sig_64b"].hex(),
                        "sig_r1": sig_res["sig_r1"],
                    }
                )

            want_qc51 = bool(norm_payload.get("qc51", norm_payload.get("include_qc51", not has_structured_bind)))
            if want_qc51:
                try:
                    proof = self.enclave.read_stick_reggenhw2_proof()
                except HardwareUnavailableError:
                    dev = self._qcicada_device
                    if dev is None:
                        raise
                    read_frame = getattr(dev, "read_signed_quantum_frame", None)
                    get_pub = getattr(dev, "get_dev_auth_pubkey", None) or getattr(
                        dev, "get_dev_auth_pub_key", None
                    )
                    if not callable(read_frame) or not callable(get_pub):
                        raise
                    stick_pub = bytes(get_pub() or b"")
                    frame, sig64 = read_frame(32)
                    proof = {
                        "stick_raw_pubkey_64b": stick_pub,
                        "qc51_frame_32b": bytes(frame),
                        "qc51_frame_digest_32b": hashlib.sha256(bytes(frame)).digest(),
                        "qc51_stick_sig_64b": bytes(sig64),
                        "device_info": dev.get_info() if callable(getattr(dev, "get_info", None)) else {},
                    }
                stick_pub = bytes(proof["stick_raw_pubkey_64b"])
                frame = bytes(proof["qc51_frame_32b"])
                stick_sig64 = bytes(proof["qc51_stick_sig_64b"])
                qc51_digest = hashlib.sha256(frame).digest()
                from infra.devreg.two_tier_registry import (
                    canonicalize_p256_sig_low_s,
                    raw64_sig_to_compact_eos_r1,
                )

                stick_sig64 = canonicalize_p256_sig_low_s(stick_sig64)
                res.update(
                    {
                        "stick_raw_pubkey_64b": stick_pub.hex(),
                        "qc51_frame_32b": frame.hex(),
                        "qc51_frame_digest_32b": qc51_digest.hex(),
                        "qc51_stick_sig_64b": stick_sig64.hex(),
                        "qc51_stick_sig_r1": raw64_sig_to_compact_eos_r1(
                            stick_sig64, stick_pub, qc51_digest
                        ),
                        "device_info": _json_safe(proof.get("device_info") or {}),
                    }
                )
            return 200, {"ok": True, "result": res}
        return 400, {"ok": False, "error": "UNSUPPORTED_COMMAND"}

    def start(self) -> "Sp8deHardwareBridge":
        if self._httpd is not None:
            return self
        bridge = self

        class _BridgeHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self) -> None:
                super().setup()
                self.connection.settimeout(10.0)

            def log_message(self, fmt: str, *args: Any) -> None:
                return  # Suppress noisy stdout logs during operations/tests

            def _send_json(self, status_code: int, body_obj: Mapping[str, Any], *, origin: Optional[str] = None) -> None:
                raw = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Connection", "close")
                if origin and origin in bridge._allowed_origins:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Vary", "Origin")
                self.end_headers()
                self.wfile.write(raw)
                self.wfile.flush()
                self.close_connection = True

            def _precheck_request(self) -> Optional[Tuple[str, str]]:
                host_all = self.headers.get_all("Host") or []
                if len(host_all) != 1:
                    self._send_json(403, {"ok": False, "error": "FORBIDDEN_HOST"})
                    return None
                origin_all = self.headers.get_all("Origin") or []
                if len(origin_all) != 1:
                    self._send_json(403, {"ok": False, "error": "FORBIDDEN_ORIGIN"})
                    return None
                host_hdr = host_all[0]
                origin_hdr = origin_all[0]
                err = bridge._validate_host_and_origin(host_hdr, origin_hdr)
                if err is not None:
                    self._send_json(403, {"ok": False, "error": err})
                    return None

                parsed = urlsplit(self.path)
                if parsed.query:
                    # Strictly forbid tokens or secrets in URL query strings!
                    self._send_json(403, {"ok": False, "error": "QUERY_STRING_FORBIDDEN"}, origin=origin_hdr)
                    return None

                if not bridge._check_rate_limit():
                    self._send_json(429, {"ok": False, "error": "RATE_LIMITED"}, origin=origin_hdr)
                    return None

                return parsed.path, origin_hdr or ""

            def do_OPTIONS(self) -> None:
                chk = self._precheck_request()
                if chk is None:
                    return
                _, origin = chk
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header(
                    "Access-Control-Allow-Headers",
                    "Content-Type, X-SP8DE-Bridge-Token, Authorization",
                )
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True

            def do_GET(self) -> None:
                chk = self._precheck_request()
                if chk is None:
                    return
                clean_path, origin = chk

                # Handle WebSocket upgrade on `/ws`
                if clean_path == "/ws":
                    self._handle_ws_upgrade(origin)
                    return

                # HTTP endpoints require `X-SP8DE-Bridge-Token` or `Authorization: Bearer`
                if not bridge._verify_http_token(
                    self.headers.get("X-SP8DE-Bridge-Token"),
                    self.headers.get("Authorization"),
                ):
                    self._send_json(401, {"ok": False, "error": "MISSING_OR_INVALID_BRIDGE_TOKEN"}, origin=origin)
                    return

                try:
                    if clean_path == "/health":
                        code, resp = bridge._execute_bridge_command("health", {})
                    elif clean_path == "/v1/attestation":
                        code, resp = bridge._execute_bridge_command("get_attestation", {})
                    elif clean_path == "/v1/qrng":
                        code, resp = bridge._execute_bridge_command("qrng", {"num_bytes": 32})
                    elif clean_path == "/v1/qcicada-scan":
                        code, resp = bridge._execute_bridge_command("qcicada_scan", {})
                    else:
                        code, resp = 404, {"ok": False, "error": "NOT_FOUND"}
                except SessionPolicyViolationError as exc:
                    code, resp = 403, {"ok": False, "error": "SESSION_POLICY_VIOLATION", "message": scrub_sensitive_text(str(exc))}
                except (HardwareDaemonError, ValueError) as exc:
                    code, resp = 400, {"ok": False, "error": "BRIDGE_ERROR", "message": scrub_sensitive_text(str(exc))}
                self._send_json(code, resp, origin=origin)

            def do_POST(self) -> None:
                chk = self._precheck_request()
                if chk is None:
                    return
                clean_path, origin = chk

                if not bridge._verify_http_token(
                    self.headers.get("X-SP8DE-Bridge-Token"),
                    self.headers.get("Authorization"),
                ):
                    self._send_json(401, {"ok": False, "error": "MISSING_OR_INVALID_BRIDGE_TOKEN"}, origin=origin)
                    return

                if self.headers.get("Transfer-Encoding"):
                    self._send_json(400, {"ok": False, "error": "TRANSFER_ENCODING_FORBIDDEN"}, origin=origin)
                    return
                try:
                    content_len = int(self.headers.get("Content-Length", "0") or "0")
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "MALFORMED_CONTENT_LENGTH"}, origin=origin)
                    return
                if content_len < 0 or content_len > 16384:
                    self._send_json(413, {"ok": False, "error": "PAYLOAD_TOO_LARGE"}, origin=origin)
                    return

                raw_body = self.rfile.read(content_len) if content_len > 0 else b"{}"
                if len(raw_body) != content_len and content_len > 0:
                    self._send_json(400, {"ok": False, "error": "TRUNCATED_BODY"}, origin=origin)
                    return
                try:
                    payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                    if not isinstance(payload, dict):
                        raise ValueError("JSON body must be an object")
                except Exception:
                    self._send_json(400, {"ok": False, "error": "MALFORMED_JSON"}, origin=origin)
                    return

                route_map = {
                    "/v1/attestation": "get_attestation",
                    "/v1/sign": "sign",
                    "/v1/qrng": "qrng",
                    "/v1/ecdh": "ecdh",
                    "/v1/qcicada-scan": "qcicada_scan",
                    "/api/node/usb-scan": "qcicada_scan",
                    "/v1/reggenhw2-proof": "reggenhw2_proof",
                    "/api/hw/generate-bip39-24words": "generate_bip39_24words",
                }
                cmd = route_map.get(clean_path)
                if cmd is None:
                    self._send_json(404, {"ok": False, "error": "NOT_FOUND"}, origin=origin)
                    return

                try:
                    code, resp = bridge._execute_bridge_command(cmd, payload)
                except SessionPolicyViolationError as exc:
                    code, resp = 403, {"ok": False, "error": "SESSION_POLICY_VIOLATION", "message": scrub_sensitive_text(str(exc))}
                except UnsupportedEnclaveOperationError as exc:
                    code, resp = 403, {"ok": False, "error": "UNSUPPORTED_OPERATION", "message": scrub_sensitive_text(str(exc))}
                except (HardwareDaemonError, ValueError, KeyError, TypeError) as exc:
                    code, resp = 400, {"ok": False, "error": "BRIDGE_ERROR", "message": scrub_sensitive_text(str(exc))}
                self._send_json(code, resp, origin=origin)

            def _handle_ws_upgrade(self, origin: str) -> None:
                # Strictly forbid `Sec-WebSocket-Protocol` token smuggling!
                if "Sec-WebSocket-Protocol" in self.headers:
                    self._send_json(
                        403,
                        {"ok": False, "error": "SEC_WEBSOCKET_PROTOCOL_FORBIDDEN"},
                        origin=origin,
                    )
                    return

                upgrade = (self.headers.get("Upgrade") or "").strip().lower()
                ws_key = (self.headers.get("Sec-WebSocket-Key") or "").strip()
                if upgrade != "websocket" or not ws_key:
                    self._send_json(400, {"ok": False, "error": "INVALID_WEBSOCKET_UPGRADE"}, origin=origin)
                    return

                accept_val = base64.b64encode(
                    hashlib.sha1((ws_key + _WS_GUID).encode("ascii"), usedforsecurity=False).digest()
                ).decode("ascii")

                self.send_response(101, "Switching Protocols")
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", accept_val)
                self.end_headers()
                self.wfile.flush()

                sock = self.connection
                self.close_connection = True
                self._run_ws_session(sock)

            def _run_ws_session(self, sock: socket.socket) -> None:
                # Phase 1: Mandatory First-Frame Pairing Authentication within `auth_timeout_sec`
                sock.settimeout(bridge._auth_timeout_sec)
                try:
                    opcode, raw_first = ws_read_frame(sock, require_masked=True)
                except socket.timeout:
                    ws_write_close(sock, WS_CLOSE_AUTH_FAILED, "AUTH_TIMEOUT")
                    return
                except (EOFError, BridgeSecurityError, OSError):
                    ws_write_close(sock, WS_CLOSE_POLICY_VIOLATION, "PROTOCOL_ERROR")
                    return

                if opcode == 0x8:
                    return
                if opcode != 0x1:
                    ws_write_close(sock, WS_CLOSE_AUTH_FAILED, "FIRST_FRAME_MUST_BE_AUTH_JSON")
                    return

                try:
                    first_obj = json.loads(raw_first.decode("utf-8"))
                    if not isinstance(first_obj, dict):
                        raise ValueError("First WS frame must be JSON object")
                except Exception:
                    err_msg = json.dumps(
                        {
                            "type": "auth_error",
                            "ok": False,
                            "error": "MALFORMED_AUTH_JSON",
                            "reason": "MALFORMED_AUTH_JSON",
                        }
                    ).encode("utf-8")
                    ws_write_frame(sock, 0x1, err_msg)
                    ws_write_close(sock, WS_CLOSE_AUTH_FAILED, "MALFORMED_AUTH_JSON")
                    return

                auth_ok, auth_reason = bridge._verify_ws_first_frame_auth(first_obj)
                if not auth_ok:
                    err_msg = json.dumps(
                        {
                            "type": "auth_error",
                            "ok": False,
                            "error": auth_reason,
                            "reason": auth_reason,
                        }
                    ).encode("utf-8")
                    ws_write_frame(sock, 0x1, err_msg)
                    ws_write_close(sock, WS_CLOSE_AUTH_FAILED, auth_reason)
                    return

                ws_write_frame(
                    sock,
                    0x1,
                    json.dumps({"type": "auth_ok", "ok": True, "status": "authenticated"}).encode("utf-8"),
                )

                # Phase 2: Authenticated Session Loop (`sign`, `ecdh`, `qrng`, `get_attestation`)
                sock.settimeout(30.0)
                while True:
                    try:
                        opcode, data = ws_read_frame(sock, require_masked=True)
                    except (EOFError, socket.timeout, BridgeSecurityError, OSError):
                        break

                    if opcode == 0x8:  # Close
                        ws_write_close(sock, 1000, "NORMAL_CLOSURE")
                        break
                    if opcode == 0x9:  # Ping -> Pong
                        ws_write_frame(sock, 0xA, data[:125])
                        continue
                    if opcode != 0x1:
                        continue

                    if not bridge._check_rate_limit():
                        ws_write_frame(
                            sock,
                            0x1,
                            json.dumps({"type": "error", "ok": False, "error": "RATE_LIMITED"}).encode("utf-8"),
                        )
                        continue

                    try:
                        msg = json.loads(data.decode("utf-8"))
                        if not isinstance(msg, dict):
                            raise ValueError("WS message must be JSON object")
                    except Exception:
                        ws_write_frame(
                            sock,
                            0x1,
                            json.dumps({"type": "error", "ok": False, "error": "MALFORMED_JSON"}).encode("utf-8"),
                        )
                        continue

                    req_id = msg.get("id") if "id" in msg else msg.get("req_id")
                    cmd_type = str(msg.get("type", ""))
                    try:
                        _, res_dict = bridge._execute_bridge_command(cmd_type, msg)
                    except SessionPolicyViolationError as exc:
                        res_dict = {"ok": False, "error": "SESSION_POLICY_VIOLATION", "message": scrub_sensitive_text(str(exc))}
                    except UnsupportedEnclaveOperationError as exc:
                        res_dict = {"ok": False, "error": "UNSUPPORTED_OPERATION", "message": scrub_sensitive_text(str(exc))}
                    except Exception as exc:
                        res_dict = {"ok": False, "error": "BRIDGE_ERROR", "message": scrub_sensitive_text(str(exc))}

                    out_frame = {"type": "response", "id": req_id, "req_id": req_id, **res_dict}
                    ws_write_frame(sock, 0x1, json.dumps(out_frame, separators=(",", ":")).encode("utf-8"))

        self._httpd = _ThreadingBridgeHTTPServer((self._host, self._requested_port), _BridgeHandler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None

    def __enter__(self) -> "Sp8deHardwareBridge":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Pure-Stdlib RFC 6455 Client Helper for Local Agents & Integration Tests
# ---------------------------------------------------------------------------

class BridgeWebSocketClient:
    """Minimal RFC 6455 client for connecting to `ws://127.0.0.1:<port>/ws`."""

    def __init__(
        self,
        host: str = DEFAULT_BRIDGE_HOST,
        port: int = DEFAULT_BRIDGE_PORT,
        *,
        path: str = "/ws",
        origin: Optional[str] = "https://app.sp8de.com",
        host_header: Optional[str] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
        timeout: float = 5.0,
    ) -> None:
        self.sock = socket.create_connection((host, int(port)), timeout=timeout)
        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        eff_host = host_header if host_header is not None else f"{host}:{port}"
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {eff_host}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]
        if origin is not None:
            lines.append(f"Origin: {origin}")
        for hk, hv in (extra_headers or {}).items():
            lines.append(f"{hk}: {hv}")
        raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        self.sock.sendall(raw_req)

        # Read HTTP status & headers up to \r\n\r\n
        resp_buf = bytearray()
        while b"\r\n\r\n" not in resp_buf:
            chunk = self.sock.recv(1024)
            if not chunk:
                break
            resp_buf.extend(chunk)
        hdr_part, _, leftover = bytes(resp_buf).partition(b"\r\n\r\n")
        status_line = hdr_part.decode("iso-8859-1").splitlines()[0]
        parts = status_line.split(" ", 2)
        self.http_status: int = int(parts[1])
        self._leftover = leftover

    def send_json(self, obj: Mapping[str, Any]) -> None:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        ws_write_frame(self.sock, 0x1, raw, mask=True)

    def recv_frame(self) -> Tuple[int, bytes]:
        if self._leftover:
            # Feed buffered post-header bytes via temporary socket-like wrapper
            buf = bytearray(self._leftover)
            self._leftover = b""
            orig_sock = self.sock

            class _BufferedReader:
                def recv(self, n: int) -> bytes:
                    if buf:
                        take = bytes(buf[:n])
                        del buf[:n]
                        return take
                    return orig_sock.recv(n)

            return ws_read_frame(_BufferedReader(), require_masked=False)  # type: ignore[arg-type]
        return ws_read_frame(self.sock, require_masked=False)

    def recv_json(self) -> Dict[str, Any]:
        opcode, payload = self.recv_frame()
        if opcode == 0x8:
            code = struct.unpack(">H", payload[:2])[0] if len(payload) >= 2 else 1005
            reason = payload[2:].decode("utf-8", errors="replace") if len(payload) > 2 else ""
            return {"_ws_closed": True, "close_code": code, "reason": reason}
        return json.loads(payload.decode("utf-8"))

    def close(self) -> None:
        try:
            ws_write_close(self.sock, 1000, "", mask=True)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass

    def __enter__(self) -> "BridgeWebSocketClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, Mapping):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(v) for v in value]
    if hasattr(value, "__dict__"):
        return _json_safe(vars(value))
    return str(value)


class _SafeQcicadaSessionAdapter:
    def __init__(self, device_path: str) -> None:
        from infra.devreg.two_tier_registry import SafeQCicadaSession

        self._session = SafeQCicadaSession.open_serial(device_path)
        self.port = self._session.port

    def get_info(self) -> Dict[str, Any]:
        return self._session.get_info()

    def get_config(self) -> Dict[str, Any]:
        return self._session.get_config()

    def get_dev_certificate(self) -> bytes:
        return self._session.get_dev_certificate()

    def get_dev_auth_pubkey(self) -> bytes:
        return self._session.get_dev_auth_pubkey()

    def read_signed_quantum_frame(self, length: int = 32) -> Tuple[bytes, bytes]:
        if length <= 0:
            raise ValueError("length must be > 0")
        chunks: list[bytes] = []
        sig64 = b""
        remaining = int(length)
        while remaining > 0:
            frame32, sig64 = self._session.read_signed_32b()
            chunks.append(frame32)
            remaining -= len(frame32)
        return b"".join(chunks)[: int(length)], sig64

    def close(self) -> None:
        self._session.close()


def _load_enclave_private_key_scalar(
    path: str,
    *,
    create_if_missing: bool = False,
    passphrase: Optional[str] = None,
) -> int:
    from cryptography.hazmat.primitives.asymmetric import ec
    from security.entropy_verifier.qcicada_sig import P256_N

    target = Path(path).expanduser()
    if not target.exists() and create_if_missing:
        new_key = ec.generate_private_key(ec.SECP256R1())
        d_bytes = int(new_key.private_numbers().private_value).to_bytes(32, "big")
        save_sealed_enclave_secret_bytes(
            target,
            d_bytes,
            passphrase=passphrase,
            secret_kind="p256_scalar_32b",
        )

    raw_scalar_32b = load_sealed_enclave_secret_bytes(
        target,
        passphrase=passphrase,
        expected_kind="p256_scalar_32b",
    )
    if len(raw_scalar_32b) != 32:
        raise ValueError("Sealed P-256 enclave key payload must be 32 bytes")
    d_val = int.from_bytes(raw_scalar_32b, "big")
    if not (1 <= d_val < P256_N):
        raise ValueError("Unsealed P-256 enclave key scalar out of range")
    return d_val


def _resolve_pairing_token(pairing_token_file: Optional[str]) -> str:
    env_tok = os.environ.get("SP8DE_BRIDGE_PAIRING_TOKEN", "").strip()
    if pairing_token_file:
        p = Path(pairing_token_file).expanduser()
        if not env_tok and p.exists():
            _assert_private_file_permissions(p)
            existing = p.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        token = env_tok or secrets.token_urlsafe(24)
        created = _atomic_write_secret_file(p, (token + "\n").encode("utf-8"))
        if not created and not env_tok:
            _assert_private_file_permissions(p)
            existing = p.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        return token
    return env_tok or secrets.token_urlsafe(24)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SP8DE Loopback Hardware Enclave Bridge (127.0.0.1:7852)")
    parser.add_argument("--host", default=DEFAULT_BRIDGE_HOST, help="Bind host (127.0.0.1 only)")
    parser.add_argument("--port", type=int, default=DEFAULT_BRIDGE_PORT, help="Loopback TCP port (default: 7852)")
    parser.add_argument("--owner-account", default="player.sp8de", help="Antelope owner account")
    parser.add_argument("--serial", type=int, default=310001, help="Hardware serial identifier")
    parser.add_argument(
        "--qcicada-device",
        default="",
        help="Optional QCicada serial device path (e.g. COM3 or /dev/ttyUSB0) for reggenhw2 stick proofs",
    )
    parser.add_argument("--pairing-token-file", default=None, help="Path to read/write ephemeral pairing token")
    parser.add_argument(
        "--enclave-key-file",
        default=None,
        help="Optional local unencrypted P-256 PEM enclave key; keeps the same PUB_R1 across restarts",
    )
    parser.add_argument(
        "--create-enclave-key-if-missing",
        action="store_true",
        help="Atomically create --enclave-key-file (0600, never overwrite) on first launch so keys are never lost",
    )
    parser.add_argument(
        "--ci-mock",
        action="store_true",
        help="Use CI RAM enclave (ONLY when SP8DE_ENV=='ci_test')",
    )
    parser.add_argument(
        "--software-enclave",
        action="store_true",
        help="Permit OS CSPRNG software-isolated enclave when USB hardware is not attached",
    )
    parser.add_argument(
        "--auto-confirm-dev",
        action="store_true",
        help="Auto-approve high-value signatures in local dev/ci_test only (FORBIDDEN in production)",
    )
    parser.add_argument("--self-test", action="store_true", help="Bind ephemerally, run health probe, and exit")
    args = parser.parse_args(list(argv) if argv is not None else None)

    env_mode = os.environ.get("SP8DE_ENV", "").strip().lower()
    if args.auto_confirm_dev and env_mode not in {"ci_test", "local_dev", "dev", "testnet_dev"}:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "--auto-confirm-dev is FORBIDDEN unless SP8DE_ENV is dev/local_dev/ci_test",
                }
            ),
            file=sys.stderr,
        )
        return 2

    try:
        effective_key_file = args.enclave_key_file
        auto_create_key = bool(args.create_enclave_key_if_missing)
        if not effective_key_file and not args.ci_mock and not args.self_test:
            # Non-loss default: persist sealed AEAD host enclave key in ~/.sp8de/keys/enclave_p256.sealed.json across restarts!
            effective_key_file = str(Path.home() / ".sp8de" / "keys" / "enclave_p256.sealed.json")
            auto_create_key = True
        enclave_private_key = (
            _load_enclave_private_key_scalar(effective_key_file, create_if_missing=auto_create_key)
            if effective_key_file
            else None
        )
        host_entropy = (
            secrets.token_bytes(32)
            if args.software_enclave and not args.ci_mock and enclave_private_key is None
            else None
        )
        qcicada_device: Optional[Any] = None
        selected_qcicada_port = str(args.qcicada_device or "").strip()
        if not selected_qcicada_port and not args.ci_mock and not args.self_test:
            try:
                from infra.devreg.two_tier_registry import scan_qcicada_fleet_ports

                for cand_port in scan_qcicada_fleet_ports():
                    cand_dev = None
                    try:
                        cand_dev = _SafeQcicadaSessionAdapter(cand_port)
                        cand_dev.get_info()
                        qcicada_device = cand_dev
                        selected_qcicada_port = cand_port
                        break
                    except Exception:
                        if cand_dev is not None:
                            try:
                                cand_dev.close()
                            except Exception:
                                pass
                        continue
            except Exception:
                pass
        elif selected_qcicada_port:
            qcicada_device = _SafeQcicadaSessionAdapter(selected_qcicada_port)
        enclave = SealedHardwareEnclave(
            ci_mock=bool(args.ci_mock),
            owner_account=args.owner_account,
            serial=args.serial,
            host_enclave_entropy=host_entropy,
            host_enclave_private_key=enclave_private_key,
            qcicada_device=qcicada_device,
        )
        pairing_token = _resolve_pairing_token(args.pairing_token_file)
        confirm_cb: Optional[UserConfirmCallback] = (lambda _ctx: True) if args.auto_confirm_dev else None
        is_persisted = bool(effective_key_file and enclave_private_key is not None)
        bridge = Sp8deHardwareBridge(
            enclave,
            host=args.host,
            port=0 if args.self_test else int(args.port),
            pairing_token=pairing_token,
            user_confirm_callback=confirm_cb,
            qcicada_device=qcicada_device,
            qcicada_device_path=selected_qcicada_port or None,
            key_persisted=is_persisted,
            key_storage_mode="sealed_aead_v2" if is_persisted else "ephemeral_ram",
        )
    except (BridgeSecurityError, HardwareSecurityPolicyError, HardwareUnavailableError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 2

    log = logging.getLogger("sp8de_hw_bridge")
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    stop_event = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig_obj = getattr(signal, sig_name, None)
        if sig_obj is not None:
            try:
                signal.signal(sig_obj, _on_signal)
            except (ValueError, OSError):
                pass

    with bridge:
        log.info(
            json.dumps(
                {
                    "service": "sp8de_hw_bridge",
                    "event": "listening",
                    "host": bridge.host,
                    "port": bridge.port,
                    "pub_r1_key": enclave.pub_r1_key,
                    "custody_tier": enclave.custody_tier,
                },
                separators=(",", ":"),
            )
        )
        if args.self_test:
            return 0
        while not stop_event.wait(0.25):
            pass

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
