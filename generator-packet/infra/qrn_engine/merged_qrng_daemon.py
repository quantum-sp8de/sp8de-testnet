#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Merged QCicada daemon — ONE serial owner performing both generator duties:

  1. submitbatch / submitbatch2 entropy streaming (randpool feeding)
  2. QRNG ticket commits (committicket3 / committkt3) with REAL photonic frame entropy

Mode-dependent dispatch (`R-08`, per-account via on-chain `gensticks`):
  - Mode 1 (`STICK_ATTEST_DIRECT`): `submitbatch` + `committicket3` (hash-only `frame_digest`).
  - Mode 2 (`STICK_ATTEST_ENCLAVE_BOUND`): `submitbatch2` + `committkt3` (cleartext second
    attestation frame + normalized stick P-256 signature). Startup fails closed if the
    physical stick's OTP P-256 pubkey is unreadable or does not match `gensticks.stick_pubkey_r1`.

Entropy discipline (the secrecy invariant):
  - Every stick frame serves exactly ONE duty. Ticket allocation consumes TWO independent
    fresh frames: frame 1 = secret ticket seed (never published before reveal), frame 2 =
    public liveness attestation frame.
  - A session-wide 512-frame SHA-256 anti-repeat ring in `_read_frame` guards across ALL
    duties (`submitbatch` and both ticket frames) so a stuck/replaying stick fails closed
    before any secret seed frame could ever be published.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict, deque
import hashlib
import json
import logging
import os
import pathlib
import sys
import time
from typing import Optional, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cryptography.hazmat.primitives import serialization  # noqa: E402

try:
    import termios as _termios
    _TERMIOS_EXCS: Tuple[type[BaseException], ...] = (_termios.error,)
except ImportError:
    _TERMIOS_EXCS = ()

try:
    import serial as _pyserial
    _PYSERIAL_EXCS: Tuple[type[BaseException], ...] = (_pyserial.SerialException,)
except ImportError:
    _PYSERIAL_EXCS = ()

SERIAL_DROP_EXCEPTIONS: Tuple[type[BaseException], ...] = _TERMIOS_EXCS + _PYSERIAL_EXCS

log = logging.getLogger("sp8de.merged_qrng_daemon")


class SeqAllocator:
    """Single-writer seq allocation for one generator account. Chain truth is re-read
    every loop iteration; the allocator hands out max(chain_hwm, last_allocated) + 1."""

    def __init__(self, read_chain_hwm):
        self._read_chain_hwm = read_chain_hwm
        self._last_allocated = 0
        self._chain_hwm = 0
        self._last_refresh = 0.0

    def refresh(self, force: bool = False) -> None:
        now = time.monotonic()
        if force or now - self._last_refresh > 5.0:
            try:
                self._chain_hwm = int(self._read_chain_hwm())
                self._last_refresh = now
            except Exception:
                log.exception("seq hwm refresh failed — keeping last known value")

    def allocate(self) -> int:
        self.refresh()
        seq = max(self._chain_hwm, self._last_allocated) + 1
        self._last_allocated = seq
        return seq

    def note_rejection(self) -> None:
        """A push was rejected — the chain hwm may have moved under us (reconcile next)."""
        self._last_refresh = 0.0


class MergedQrngDaemon:
    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg
        self.generator = cfg["generator"]
        self.state_dir = pathlib.Path(cfg["state_dir"])
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.contract = cfg.get("contract", "qrandom.para")
        self.rpc_url = cfg["rpc_url"]
        self._stop = False

        from infra.testnet.qrng_streamer import (
            SP80090BHealthGate,
            build_submitbatch_action,
            compute_effective_interval,
            fetch_chain_generator_state,
            fetch_chain_pool_state,
        )
        from infra.testnet.tls_http import make_verified_ssl_context
        self._build_submitbatch_action = build_submitbatch_action
        self._compute_effective_interval = compute_effective_interval
        self._fetch_chain_pool_state = fetch_chain_pool_state
        self.ssl_ctx = make_verified_ssl_context()
        self.health_gate = SP80090BHealthGate()

        # ---- serial ownership (the one and only consumer) ----
        from infra.devreg.two_tier_registry import SafeQCicadaSession
        self.sess = SafeQCicadaSession.open_serial(cfg["port"])
        try:
            self.stick_pubkey_64b = self.sess.get_dev_auth_pubkey()
        except Exception:
            self.stick_pubkey_64b = None
            log.warning("stick auth pubkey unreadable — continuing only if mode is STICK_ATTEST_DIRECT")

        # ---- enclave identity (host-side attestation key, mode-0600 pem) ----
        pem = pathlib.Path(cfg["enclave_pem"]).read_bytes()
        self.enclave_priv = serialization.load_pem_private_key(pem, password=None)

        # ---- chain identity / seq ----
        chain_seq, chain_chip_id, discovered_chain_id = fetch_chain_generator_state(
            self.rpc_url, self.contract, self.generator, self.ssl_ctx
        )
        self.chain_id_hex = cfg.get("chain_id") or discovered_chain_id
        self.chip_id = int(cfg.get("chip_id") or chain_chip_id)
        if self.chip_id <= 0:
            from infra.devreg.hsm_signer import parse_serial_int
            self.chip_id = parse_serial_int(self.sess.get_info()["serial"])

        def read_gen_hwm() -> int:
            seq, _, _ = fetch_chain_generator_state(self.rpc_url, self.contract, self.generator, self.ssl_ctx)
            return int(seq)

        self.seq = SeqAllocator(read_gen_hwm)
        self.seq._last_allocated = chain_seq

        # ---- attestation mode (per-account via gensticks; fail-closed for enclave-bound) ----
        self.attest_mode = self._resolve_attest_mode(cfg)

        # ---- account key for direct-rpc pushes (memory-only, file-to-memory, never logged) ----
        from infra.testnet.antelope_tx_signer import decode_wif_k1
        wif_line = ""
        for ln in pathlib.Path(cfg["account_key_file"]).read_text().splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                wif_line = ln.split()[-1] if " " in ln else ln
                break
        self.account_key32 = decode_wif_k1(wif_line)
        del wif_line

        # ---- ticket service with hardware entropy injection ----
        from infra.qrn_engine.generator_ticket_service import GeneratorTicketService, LiveChainBackend, ServiceConfig
        from infra.devreg.hsm_signer import TicketDeviceSigner, eosio_r1_pubkey_from_raw64, p256_pubkey_to_raw64

        priv_val = self.enclave_priv.private_numbers().private_value
        device_priv_hex = f"{priv_val:064x}"
        device_pub_r1 = eosio_r1_pubkey_from_raw64(p256_pubkey_to_raw64(self.enclave_priv.public_key()))

        json.loads(pathlib.Path(cfg["guardian_pubkeys_json"]).read_text())
        os.environ["GUARDIAN_PUBKEYS_JSON"] = cfg["guardian_pubkeys_json"]

        workdir = pathlib.Path(cfg.get("ticket_workdir") or str(self.state_dir / "ticket-work"))
        svc_cfg = ServiceConfig(
            generator_account=self.generator,
            chip_id=self.chip_id,
            device_priv_hex=device_priv_hex,
            device_pub_r1=device_pub_r1,
            workdir=workdir,
            target_depth=int(cfg.get("ticket_target_depth", 2)),
            poll_sec=float(cfg.get("poll_sec", 1.0)),
            ticket_format=str(cfg.get("ticket_format", "v2")),
        )
        self._pq_signer = None
        pq_seed32 = None
        if cfg.get("pq_seed_file"):
            from infra.qrn_engine.hybrid_service_wiring import load_pq_seed_strict, _ensure_pq_lib_path
            _ensure_pq_lib_path()
            pq_seed32 = load_pq_seed_strict(pathlib.Path(cfg["pq_seed_file"]))
            from infra.testnet.hybrid_pq_signing import make_pq_signer
            pq_pub, self._pq_signer = make_pq_signer(pq_seed32)
            log.info("hybrid PQ signing enabled: %s…", pq_pub[:24])
        if pq_seed32 is not None:
            svc_cfg.pq_seed32 = pq_seed32
        if cfg.get("backend") == "direct-rpc":
            from infra.qrn_engine.direct_rpc_backend import DirectRpcChainBackend
            backend = DirectRpcChainBackend(
                self.rpc_url, self.account_key32, self.contract,
                ssl_context=self.ssl_ctx, pq_seed32=pq_seed32,
            )
        else:
            backend = LiveChainBackend(self.rpc_url, cfg["wallet_url"], self.contract)
        self._bind_attest_mode(backend)
        signer = TicketDeviceSigner(device_priv_hex, device_pub_r1)
        del device_priv_hex
        self.ticket_svc = GeneratorTicketService(
            svc_cfg, backend, signer,
            entropy_provider=self._alloc_ticket_frame,
            seq_allocator=self.seq,
        )

        # submitbatch pacing state
        self.pool_state = {}
        self.last_batch_wall = 0.0
        self.consecutive_pool_full = 0
        self.interval = float(cfg.get("interval", 2.0))
        self.pace_watermark = int(cfg.get("pace_watermark", 3584))
        self.pace_interval = float(cfg.get("pace_interval", 15.0))
        self.use_v2_digest = bool(cfg.get("legacy_v2_digest", True))

        log.info(
            "merged daemon up: %s chip %s port %s — mode %s, seq hwm %s, stick pubkey %s",
            self.generator, self.chip_id, cfg["port"], self.attest_mode, chain_seq,
            "present" if self.stick_pubkey_64b else "absent",
        )

    # ------------------------------------------------------------------ mode resolution

    def _fetch_gensticks_row(self) -> Optional[dict]:
        from infra.testnet.qrng_streamer import json_request
        resp = json_request(
            self.rpc_url,
            "/v1/chain/get_table_rows",
            {
                "json": True,
                "code": self.contract,
                "scope": self.contract,
                "table": "gensticks",
                "lower_bound": self.generator,
                "upper_bound": self.generator,
                "limit": 1,
            },
            timeout_sec=10.0,
            ssl_context=self.ssl_ctx,
        )
        rows = (resp or {}).get("rows") or []
        if rows and str(rows[0].get("owner", "")) == self.generator:
            return rows[0]
        return None

    def _resolve_attest_mode(self, cfg: dict) -> int:
        want = str(cfg.get("attest_mode", "auto")).strip().lower()
        row: Optional[dict] = None
        if want in ("1", "direct", "stick_attest_direct"):
            mode = 1
        elif want in ("2", "enclave_bound", "stick_attest_enclave_bound"):
            mode = 2
            try:
                row = self._fetch_gensticks_row()
            except Exception:
                row = None
        elif want in ("", "auto"):
            row = self._fetch_gensticks_row()
            mode = int(row.get("stick_attest_mode", 1)) if row else 1
        else:
            raise ValueError(f"unsupported attest_mode={want!r}; expected 'auto', 1, or 2")

        if mode == 2:
            if self.stick_pubkey_64b is None:
                raise RuntimeError("enclave-bound account but stick OTP pubkey unreadable — refusing to start")
            if row and row.get("stick_pubkey_r1"):
                from infra.devreg.hsm_signer import eosio_r1_pubkey_from_raw64
                from infra.qrn_engine.ticket_action_packer import decode_pubkey_string
                local_r1 = eosio_r1_pubkey_from_raw64(self.stick_pubkey_64b)
                if decode_pubkey_string(str(row["stick_pubkey_r1"])) != decode_pubkey_string(local_r1):
                    raise RuntimeError(
                        f"enclave-bound stick pubkey mismatch for {self.generator}: "
                        f"on-chain gensticks.stick_pubkey_r1={row['stick_pubkey_r1']} != physical stick {local_r1}"
                    )
        return mode

    def _bind_attest_mode(self, backend) -> None:
        self._backend = backend
        if not hasattr(self, "_orig_push_committicket3") and hasattr(backend, "push_committicket3"):
            self._orig_push_committicket3 = backend.push_committicket3
        if not hasattr(self, "_attest"):
            self._attest: "OrderedDict[str, Tuple[bytes, bytes]]" = OrderedDict()
        if not hasattr(self, "_seen_frames"):
            self._seen_frames: "deque[bytes]" = deque(maxlen=512)

        if self.attest_mode == 2:
            from infra.testnet.antelope_tx_signer import sign_and_push_submitbatch2
            self._sign_and_push_submitbatch = sign_and_push_submitbatch2
            self._batch_pusher_name = "submitbatch2"
            backend.push_committicket3 = self._push_committkt3
        else:
            from infra.testnet.antelope_tx_signer import sign_and_push_submitbatch
            self._sign_and_push_submitbatch = sign_and_push_submitbatch
            self._batch_pusher_name = "submitbatch"
            if hasattr(self, "_orig_push_committicket3"):
                backend.push_committicket3 = self._orig_push_committicket3

    def _maybe_reresolve_mode_on_error(self, err_text: str) -> None:
        lowered = str(err_text or "").lower()
        if "must use submitbatch2" in lowered or "must use committkt3" in lowered:
            if str(self.cfg.get("attest_mode", "auto")).strip().lower() in ("", "auto"):
                new_mode = self._resolve_attest_mode(self.cfg)
                if new_mode != self.attest_mode:
                    log.warning("gensticks attest_mode transitioned %s -> %s; rebinding dispatch", self.attest_mode, new_mode)
                    self.attest_mode = new_mode
                    self._bind_attest_mode(self._backend)

    # ------------------------------------------------------------------ frames

    def _read_frame(self) -> Tuple[bytes, bytes]:
        frame, sig = self.sess.read_signed_32b()
        seen = getattr(self, "_seen_frames", None)
        if seen is None:
            seen = deque(maxlen=512)
            self._seen_frames = seen
        d = hashlib.sha256(frame).digest()
        if d in seen:
            raise RuntimeError("stick returned a previously served frame — refusing (frame reuse)")
        seen.append(d)
        return frame, sig

    def _alloc_ticket_frame(self) -> Tuple[bytes, bytes]:
        """Allocate TWO independent fresh frames exclusively for ticket duty:
        frame 1 = secret seed frame, frame 2 = public liveness attestation frame."""
        seed_frame, seed_sig = self._read_frame()
        attest_frame, attest_sig = self._read_frame()
        if seed_frame == attest_frame:
            raise RuntimeError("stick returned identical frames — refusing to commit")
        gate = getattr(self, "health_gate", None)
        if gate is not None and hasattr(gate, "feed_frame"):
            gate.feed_frame(seed_frame)
            gate.feed_frame(attest_frame)
        if getattr(self, "attest_mode", 1) == 2:
            attest_map = getattr(self, "_attest", None)
            if attest_map is None:
                attest_map = OrderedDict()
                self._attest = attest_map
            attest_map[hashlib.sha256(attest_frame).hexdigest()] = (attest_frame, attest_sig)
            while len(attest_map) > 8:
                attest_map.popitem(last=False)
        log.info(
            "ticket entropy: two photonic frames allocated (seed sig %s…, attest sig %s…)",
            seed_sig.hex()[:12], attest_sig.hex()[:12],
        )
        return seed_frame, attest_frame

    def _push_committkt3(self, generator: str, action_data: dict) -> Tuple[bool, str]:
        try:
            from infra.testnet.qrng_streamer import verify_and_normalize_qc51_sig
            digest_hex = str(action_data["frame_digest"]).lower()
            attest_map = getattr(self, "_attest", None)
            parked = attest_map.pop(digest_hex, None) if attest_map is not None else None
            if parked is None:
                return False, "no parked attestation frame/sig for frame_digest (stale or foreign ticket)"
            frame_32b, sig_64b = parked
            if hashlib.sha256(frame_32b).hexdigest() != digest_hex:
                return False, "parked attestation frame digest mismatch"
            _, stick_sig = verify_and_normalize_qc51_sig(
                frame_32b, sig_64b, stick_pubkey_64b=self.stick_pubkey_64b
            )
            payload = dict(action_data)
            payload["qc51_frame_32b"] = frame_32b.hex()
            payload["qc51_stick_sig_r1"] = stick_sig

            backend = getattr(self, "_backend", None)
            if backend is not None and hasattr(backend, "push_committkt3"):
                ok, res = backend.push_committkt3(generator, payload)
                if not ok:
                    self._maybe_reresolve_mode_on_error(res)
                return ok, res

            from infra.qrn_engine.ticket_action_packer import pack_committkt3
            from infra.testnet.antelope_tx_signer import sign_and_push_action
            res = sign_and_push_action(
                rpc_url=self.rpc_url,
                key32=self.account_key32,
                contract=self.contract,
                action_name="committkt3",
                action_data=pack_committkt3(payload),
                actor=generator,
                permission="active",
                expire_seconds=120,
                timeout=30.0,
                ssl_context=getattr(self, "ssl_ctx", None),
                pq_signer=getattr(self, "_pq_signer", None),
            )
            return True, str(res.get("transaction_id", ""))
        except Exception as exc:
            msg = str(exc)[:400]
            self._maybe_reresolve_mode_on_error(msg)
            return False, msg

    # ------------------------------------------------------------------ submitbatch duty

    def submitbatch_due(self) -> bool:
        eff = self._compute_effective_interval(
            base_interval=self.interval,
            unconsumed_count=int(self.pool_state.get("unconsumed_count", 0)),
            active_pool_rows=int(self.pool_state.get("active_pool_rows", 0)),
            pace_watermark=self.pace_watermark,
            pace_interval=self.pace_interval,
        )
        return (time.time() - self.last_batch_wall) >= eff

    def push_batch(self) -> None:
        frame_32b, sig_64b = self._read_frame()
        seq = self.seq.allocate()
        from infra.devreg.hsm_signer import p256_pubkey_to_raw64
        enclave_pub64 = p256_pubkey_to_raw64(self.enclave_priv.public_key())
        if getattr(self, "attest_mode", 1) == 2:
            from infra.testnet.qrng_streamer import build_submitbatch2_action
            act = build_submitbatch2_action(
                self.enclave_priv,
                enclave_pub64,
                self.generator,
                frame_32b,
                sig_64b,
                seq,
                health_gate=self.health_gate,
                stick_pubkey_64b=self.stick_pubkey_64b,
                chip_id=self.chip_id,
                chain_id_hex=self.chain_id_hex,
                contract=self.contract,
            )
        else:
            act = self._build_submitbatch_action(
                self.enclave_priv,
                enclave_pub64,
                self.generator,
                frame_32b,
                sig_64b,
                seq,
                health_gate=self.health_gate,
                stick_pubkey_64b=self.stick_pubkey_64b,
                use_v2_digest=self.use_v2_digest,
                chip_id=self.chip_id,
                chain_id_hex=self.chain_id_hex,
                contract=self.contract,
            )
        try:
            self._sign_and_push_submitbatch(
                rpc_url=self.rpc_url,
                key32=self.account_key32,
                action_dict=act,
                expire_seconds=120,
                timeout=30.0,
                ssl_context=self.ssl_ctx,
                pq_signer=self._pq_signer,
            )
            self.last_batch_wall = time.time()
            self.consecutive_pool_full = 0
            log.info("%s seq %s pushed", getattr(self, "_batch_pusher_name", "submitbatch"), seq)
            landed = False
            for _ in range(5):
                time.sleep(0.5)
                self.seq.refresh(force=True)
                if self.seq._chain_hwm >= seq:
                    landed = True
                    break
            if not landed:
                log.warning("submitbatch seq %s NOT reflected on-chain within 2.5s — treating as lost", seq)
        except SERIAL_DROP_EXCEPTIONS:
            raise
        except Exception as exc:
            self.seq.note_rejection()
            txt = str(exc)
            self._maybe_reresolve_mode_on_error(txt)
            if "pool" in txt.lower() and ("full" in txt.lower() or "capacity" in txt.lower()):
                self.consecutive_pool_full += 1
            log.warning("submitbatch seq %s rejected: %s", seq, txt[:160])

    # ------------------------------------------------------------------ main loop

    def run(self) -> None:
        log.info("merged daemon loop starting")
        while not self._stop:
            try:
                self.ticket_svc.tick()
            except SERIAL_DROP_EXCEPTIONS:
                log.critical("USB serial port lost during ticket duty — exiting (code 3) for supervisor restart", exc_info=True)
                raise SystemExit(3)
            except Exception:
                log.exception("ticket tick error — daemon continues")
            try:
                self.pool_state = self._fetch_chain_pool_state(self.rpc_url, self.contract, self.ssl_ctx) or {}
                if self.submitbatch_due():
                    self.push_batch()
            except SERIAL_DROP_EXCEPTIONS:
                log.critical("USB serial port lost during submitbatch duty — exiting (code 3) for supervisor restart", exc_info=True)
                raise SystemExit(3)
            except Exception:
                log.exception("submitbatch duty error — daemon continues")
            time.sleep(0.5)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    args = ap.parse_args()
    cfg = json.loads(pathlib.Path(args.config).read_text())
    daemon = MergedQrngDaemon(cfg)
    daemon.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
