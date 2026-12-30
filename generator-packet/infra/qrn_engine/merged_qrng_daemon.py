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
import secrets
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
        # rpc_url accepts a single URL, a comma-separated list, or a JSON list of URLs.
        # Every RPC read and submitbatch/ticket push shares one sticky RpcEndpointPool
        # so a primary endpoint blip fails over cleanly without wasting a 0x51 frame or seq_num.
        from infra.qrn_engine.direct_rpc_backend import RpcEndpointPool, normalize_rpc_endpoints
        self.rpc_endpoints = normalize_rpc_endpoints(cfg["rpc_url"])
        self.rpc_url = self.rpc_endpoints[0]
        self._stop = False

        from infra.testnet.qrng_streamer import (
            CANONICAL_CHAIN_ID,
            SP80090BHealthGate,
            build_submitbatch_action,
            compute_effective_interval,
            fetch_chain_pool_state,
        )
        from infra.testnet.tls_http import make_verified_ssl_context
        self._canonical_chain_id = CANONICAL_CHAIN_ID
        self._build_submitbatch_action = build_submitbatch_action
        self._compute_effective_interval = compute_effective_interval
        self._default_fetch_chain_pool_state = fetch_chain_pool_state
        self._fetch_chain_pool_state = fetch_chain_pool_state
        self.ssl_ctx = make_verified_ssl_context()
        self._rpc_pool = RpcEndpointPool(
            self.rpc_endpoints,
            ssl_context=self.ssl_ctx,
            failback_probe_interval_sec=float(cfg.get("rpc_failback_interval_sec", RpcEndpointPool.DEFAULT_FAILBACK_PROBE_INTERVAL_SEC)),
            failback_required_ok=int(cfg.get("rpc_failback_required_ok", RpcEndpointPool.DEFAULT_FAILBACK_REQUIRED_OK)),
            failback_max_head_lag_sec=float(cfg.get("rpc_failback_max_head_lag_sec", RpcEndpointPool.DEFAULT_FAILBACK_MAX_HEAD_LAG_SEC)),
            failback_probe_timeout_sec=float(cfg.get("rpc_failback_probe_timeout_sec", RpcEndpointPool.DEFAULT_FAILBACK_PROBE_TIMEOUT_SEC)),
        )
        if len(self.rpc_endpoints) > 1 and bool(cfg.get("rpc_preflight_on_startup", True)):
            self._rpc_pool.preflight_endpoints()
        self.health_gate = SP80090BHealthGate()

        # ---- serial ownership (the one and only consumer) ----
        from infra.devreg.two_tier_registry import SafeQCicadaSession
        self.sess = SafeQCicadaSession.open_serial(cfg["port"])
        try:
            self.stick_pubkey_64b = self.sess.get_dev_auth_pubkey()
        except Exception:
            self.stick_pubkey_64b = None
            log.warning("stick auth pubkey unreadable — continuing only if mode is STICK_ATTEST_DIRECT and ticket_format != 'v4'")

        if str(cfg.get("ticket_format", "v2")).strip().lower() == "v4" and self.stick_pubkey_64b is None:
            raise RuntimeError(
                "ticket_format='v4' requires a readable physical stick OTP P-256 public key (stick_pubkey_64b is None)"
            )

        # ---- enclave identity (host-side attestation key, mode-0600 pem) ----
        pem = pathlib.Path(cfg["enclave_pem"]).read_bytes()
        self.enclave_priv = serialization.load_pem_private_key(pem, password=None)

        # ---- chain identity / seq ----
        chain_seq, chain_chip_id, discovered_chain_id = self._fetch_generator_state_startup()
        self.chain_id_hex = cfg.get("chain_id") or discovered_chain_id
        self.chip_id = int(cfg.get("chip_id") or chain_chip_id)
        if self.chip_id <= 0:
            from infra.devreg.hsm_signer import parse_serial_int
            self.chip_id = parse_serial_int(self.sess.get_info()["serial"])

        def read_gen_hwm() -> int:
            return self._read_generator_hwm()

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
                self.rpc_endpoints, self.account_key32, self.contract,
                ssl_context=self.ssl_ctx, pq_seed32=pq_seed32,
            )
            backend._pool = self._rpc_pool
        else:
            backend = LiveChainBackend(self.rpc_url, cfg["wallet_url"], self.contract)
        self._bind_attest_mode(backend)
        signer = TicketDeviceSigner(device_priv_hex, device_pub_r1)
        del device_priv_hex
        self.ticket_svc = GeneratorTicketService(
            svc_cfg, backend, signer,
            entropy_provider=self._alloc_ticket_frame,
            seq_allocator=self.seq,
            v4_frame_provider=self._alloc_v4_ticket_frames if self.ticket_format == "v4" else None,
        )

        # submitbatch pacing state (`enable_randpool=false` retires legacy plaintext randpool uploads
        # while keeping encrypted R-30 tickets & auto-claimreward 100% active)
        self.enable_randpool = bool(cfg.get("enable_randpool", True))
        self.pool_state = {}
        self.last_batch_wall = 0.0
        self.last_pool_refresh_wall = 0.0
        self.consecutive_pool_full = 0
        self.interval = float(cfg.get("interval", 2.0))
        self.pool_refresh_sec = max(2.0, float(cfg.get("pool_refresh_sec", min(max(self.interval, 2.0), 5.0))))
        self.loop_sleep_sec = max(1.0, float(cfg.get("loop_sleep_sec", 1.0)))
        self.pace_watermark = int(cfg.get("pace_watermark", 3584))
        self.pace_interval = float(cfg.get("pace_interval", 15.0))
        self.use_v2_digest = bool(cfg.get("legacy_v2_digest", True))

        # auto-claimreward (exchange #3, BJ1GH suggestion): periodically sweep the generator
        # row's unclaimed_rewards so rewards never pile up inside qrandom.para — and legacy
        # non-QRC leftovers can never sit unclaimed long enough to matter. Bond-vault operators
        # accrue inside the vault instead, so the row stays zero and this is a natural no-op
        # for them; anyone can still disable it explicitly. Cost when idle: one table read
        # per check interval, zero transactions while the balance is below the minimum.
        self.auto_claim_enabled = self._resolve_auto_claim_enabled(cfg)
        self.auto_claim_min_units = int(cfg.get("auto_claim_min_units", 1))
        self.auto_claim_check_sec = max(60.0, float(cfg.get("auto_claim_check_sec", 600.0)))
        self.last_claim_check_wall = 0.0

        # Auto Tier-1 probation self-heal (exchange #12, BJ1GH catch): when enable_randpool=false
        # (encrypted-tickets-only), qrandom.para Tier-1 probation still requires >=200 clean frames
        # (`probation_clean_frames`, incremented +16 only by `submitbatch3`, which burns the frame
        # on-chain without inserting into `randpool`). Automatically emit `submitbatch3` only while
        # `genmeta.tier == 1` needs frames (or final post-900s release trigger), then stop at `tier == 0`.
        self.auto_probation_heal = bool(cfg.get("auto_probation_heal", True))
        self.probation_check_sec = max(5.0, float(cfg.get("probation_check_sec", 30.0)))
        self.probation_batch_interval_sec = max(1.0, float(cfg.get("probation_batch_interval_sec", 3.0)))
        self.last_probation_check_wall = 0.0
        self.last_probation_batch_wall = 0.0
        self._in_probation_cached = False

        log.info(
            "merged daemon up: %s chip %s port %s — mode %s, seq hwm %s, stick pubkey %s, randpool %s",
            self.generator, self.chip_id, cfg["port"], self.attest_mode, chain_seq,
            "present" if self.stick_pubkey_64b else "absent",
            "enabled" if self.enable_randpool else "disabled (encrypted-tickets-only)",
        )

    @staticmethod
    def _resolve_auto_claim_enabled(cfg: dict) -> bool:
        if "auto_claimreward" in cfg:
            return bool(cfg["auto_claimreward"])
        return bool(cfg.get("auto_claimrewards", True))

    # ------------------------------------------------------------------ shared RPC failover pool

    def _get_rpc_pool(self):
        pool = getattr(self, "_rpc_pool", None)
        if pool is not None:
            return pool
        from infra.qrn_engine.direct_rpc_backend import RpcEndpointPool, normalize_rpc_endpoints
        raw_eps = getattr(self, "rpc_endpoints", None) or getattr(self, "rpc_url", "http://localhost:8888")
        eps = normalize_rpc_endpoints(raw_eps)
        self.rpc_endpoints = eps
        pool = RpcEndpointPool(eps, ssl_context=getattr(self, "ssl_ctx", None))
        self._rpc_pool = pool
        self.rpc_url = pool.active
        return pool

    def _call_rpc_with_failover(self, call_fn, *, is_push: bool = False):
        from infra.qrn_engine.direct_rpc_backend import is_infra_rpc_failure, is_tx_duplicate_error
        pool = self._get_rpc_pool()
        endpoints = pool.ordered()
        last_exc: Optional[BaseException] = None
        for idx, ep in enumerate(endpoints):
            try:
                res = call_fn(ep)
                pool.note_success(ep)
                self.rpc_url = ep
                return res
            except Exception as exc:
                last_exc = exc
                if is_push and is_tx_duplicate_error(exc):
                    pool.note_success(ep)
                    self.rpc_url = ep
                    return {"transaction_id": "tx_duplicate_already_accepted"}
                if not is_infra_rpc_failure(exc) or (idx + 1) >= len(endpoints):
                    raise
                log.warning(
                    "MergedQrngDaemon RPC endpoint %s failed (%s) — failing over to %s",
                    ep,
                    str(exc)[:180],
                    endpoints[idx + 1],
                )
        assert last_exc is not None
        raise last_exc

    def _rpc_json_request(self, path: str, payload: Optional[dict], *, timeout_sec: float = 10.0) -> dict:
        from infra.testnet.qrng_streamer import json_request
        ssl_ctx = getattr(self, "ssl_ctx", None)
        return self._call_rpc_with_failover(
            lambda ep: json_request(ep, path, payload, timeout_sec=timeout_sec, ssl_context=ssl_ctx),
            is_push=False,
        )

    def _fetch_generator_state_strict(self) -> Tuple[int, int, str]:
        from infra.testnet.qrng_streamer import CANONICAL_CHAIN_ID
        chain_id_hex = getattr(self, "_canonical_chain_id", CANONICAL_CHAIN_ID)
        info = self._rpc_json_request("/v1/chain/get_info", None, timeout_sec=10.0)
        cid_cand = str((info or {}).get("chain_id") or "").strip().lower()
        if len(cid_cand) == 64:
            try:
                bytes.fromhex(cid_cand)
                chain_id_hex = cid_cand
            except ValueError:
                pass
        row = self._fetch_generator_row()
        last_seq = int(row.get("last_seq_num", 0)) if row else 0
        chip_id = int(row.get("chip_id", 0)) if row else 0
        return last_seq, chip_id, chain_id_hex

    def _fetch_generator_state_startup(self) -> Tuple[int, int, str]:
        from infra.testnet.qrng_streamer import CANONICAL_CHAIN_ID
        try:
            return self._fetch_generator_state_strict()
        except Exception as exc:
            log.warning("startup generator state query failed across all RPC endpoints (%s) — using defaults", str(exc)[:160])
            return 0, 0, getattr(self, "_canonical_chain_id", CANONICAL_CHAIN_ID)

    def _read_generator_hwm(self) -> int:
        row = self._fetch_generator_row()
        return int(row.get("last_seq_num", 0)) if row else 0

    def _fetch_pool_state_failover(self) -> Optional[dict]:
        custom_fn = getattr(self, "_fetch_chain_pool_state", None)
        default_fn = getattr(self, "_default_fetch_chain_pool_state", None)
        if callable(custom_fn) and custom_fn is not default_fn:
            return self._call_rpc_with_failover(
                lambda ep: custom_fn(ep, self.contract, getattr(self, "ssl_ctx", None)),
                is_push=False,
            )
        resp = self._rpc_json_request(
            "/v1/chain/get_table_rows",
            {
                "json": True,
                "code": self.contract,
                "scope": self.contract,
                "table": "config",
                "limit": 1,
            },
            timeout_sec=10.0,
        )
        rows = (resp or {}).get("rows") or []
        if not rows:
            return None
        cfg_row = rows[0]
        return {
            "active_pool_rows": int(cfg_row.get("active_pool_rows", 0)),
            "unconsumed_count": int(cfg_row.get("unconsumed_count", 0)),
            "consume_cursor": int(cfg_row.get("consume_cursor", 0)),
            "next_pool_id": int(cfg_row.get("next_pool_id", 0)),
            "paused": bool(cfg_row.get("paused", False)),
        }

    # ------------------------------------------------------------------ mode resolution

    def _fetch_gensticks_row(self) -> Optional[dict]:
        resp = self._rpc_json_request(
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
        )
        rows = (resp or {}).get("rows") or []
        if rows and str(rows[0].get("owner", "")) == self.generator:
            return rows[0]
        return None

    def _fetch_generator_row(self) -> Optional[dict]:
        resp = self._rpc_json_request(
            "/v1/chain/get_table_rows",
            {
                "json": True,
                "code": self.contract,
                "scope": self.contract,
                "table": "generators",
                "lower_bound": self.generator,
                "upper_bound": self.generator,
                "limit": 1,
            },
            timeout_sec=10.0,
        )
        rows = (resp or {}).get("rows") or []
        if rows and str(rows[0].get("owner", "")) == self.generator:
            return rows[0]
        return None

    def _fetch_genmeta_row(self) -> Optional[dict]:
        resp = self._rpc_json_request(
            "/v1/chain/get_table_rows",
            {
                "json": True,
                "code": self.contract,
                "scope": self.contract,
                "table": "genmeta",
                "lower_bound": self.generator,
                "upper_bound": self.generator,
                "limit": 1,
            },
            timeout_sec=10.0,
        )
        rows = (resp or {}).get("rows") or []
        if rows and str(rows[0].get("owner", "")) == self.generator:
            return rows[0]
        return None

    @staticmethod
    def _asset_amount_units(raw: object) -> int:
        """'42.0000 SPAX' -> 420000 (integer units at 4dp); tolerant of malformed input."""
        try:
            num = str(raw or "").strip().split()[0]
            if "." in num:
                whole, frac = num.split(".", 1)
                return int(whole) * 10000 + int((frac + "0000")[:4])
            return int(num) * 10000
        except Exception:
            return 0

    def _maybe_auto_claimreward(self) -> None:
        if not self.auto_claim_enabled:
            return
        now_wall = time.monotonic()
        if (now_wall - self.last_claim_check_wall) < self.auto_claim_check_sec:
            return
        self.last_claim_check_wall = now_wall
        push = getattr(self._backend, "push_claimreward", None)
        if push is None:
            return
        row = self._fetch_generator_row()
        if not row:
            return
        units = self._asset_amount_units(row.get("unclaimed_rewards"))
        if units < self.auto_claim_min_units or units <= 0:
            return
        ok, info = push(self.generator)
        if ok:
            log.info(
                "auto-claimreward: swept %s for %s (%s)",
                row.get("unclaimed_rewards"), self.generator, str(info)[:80],
            )
        else:
            log.warning("auto-claimreward push rejected for %s: %s", self.generator, str(info)[:160])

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
        cfg_dict = getattr(self, "cfg", None) or {}
        self.batch_version = int(cfg_dict.get("batch_version", 2))
        self.ticket_format = str(cfg_dict.get("ticket_format", "v2")).lower()
        if self.ticket_format == "v4" and getattr(self, "stick_pubkey_64b", None) is None:
            raise RuntimeError(
                "ticket_format='v4' requires a readable physical stick OTP P-256 public key (stick_pubkey_64b is None)"
            )

        if getattr(self, "attest_mode", 1) == 2:
            if self.batch_version >= 3:
                from infra.testnet.antelope_tx_signer import sign_and_push_submitbatch3
                self._sign_and_push_submitbatch = sign_and_push_submitbatch3
                self._batch_pusher_name = "submitbatch3"
            else:
                from infra.testnet.antelope_tx_signer import sign_and_push_submitbatch2
                self._sign_and_push_submitbatch = sign_and_push_submitbatch2
                self._batch_pusher_name = "submitbatch2"
            if self.ticket_format != "v4":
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

    # A 0x51 NACK (0x12) is a transient stick state (health/auto-calibration loop reports
    # voltage_undefined=1, ready_bytes=0): pause briefly and retry within a bounded budget
    # instead of failing the whole duty cycle. Other read errors are not retried here.
    NACK_RETRY_PAUSE_SEC = 0.3
    NACK_RETRY_BUDGET_SEC = 2.0

    def _stick_status_brief(self) -> str:
        try:
            st = self.sess.get_status()
        except Exception as exc:  # status read may itself be NACKed during the episode
            return f"status unavailable ({exc.__class__.__name__})"
        flags = ",".join(k for k, v in st.items() if k not in ("started", "ready_bytes") and v)
        return f"flags=[{flags}] ready_bytes={st.get('ready_bytes')}"

    def _read_signed_with_nack_retry(self) -> Tuple[bytes, bytes]:
        from infra.devreg.two_tier_registry import QCicadaNotReadyError
        t0 = time.monotonic()
        attempts = 0
        first_status = ""
        while True:
            attempts += 1
            try:
                frame, sig = self.sess.read_signed_32b()
            except QCicadaNotReadyError:
                if not first_status:
                    first_status = self._stick_status_brief()
                if time.monotonic() - t0 + self.NACK_RETRY_PAUSE_SEC > self.NACK_RETRY_BUDGET_SEC:
                    log.warning(
                        "QCicada not ready (NACK 0x12): giving up after %d attempts / %.2f s; %s",
                        attempts, time.monotonic() - t0, first_status,
                    )
                    raise
                time.sleep(self.NACK_RETRY_PAUSE_SEC)
                continue
            if attempts > 1:
                log.warning(
                    "QCicada not ready (NACK 0x12): signed read recovered after %d attempts / %.2f s; %s",
                    attempts, time.monotonic() - t0, first_status,
                )
            return frame, sig

    def _read_frame(self) -> Tuple[bytes, bytes]:
        frame, sig = self._read_signed_with_nack_retry()
        seen = getattr(self, "_seen_frames", None)
        if seen is None:
            seen = deque(maxlen=512)
            self._seen_frames = seen
        d = hashlib.sha256(frame).digest()
        if d in seen:
            raise RuntimeError("stick returned a previously served frame — refusing (frame reuse)")
        seen.append(d)
        return frame, sig

    def _alloc_v4_ticket_frames(self) -> Tuple[bytes, bytes, bytes, str]:
        """Allocate TWO independent fresh 0x51 frames + signatures for V4 (`committkt4` / `revealtkt2`)."""
        from infra.testnet.qrng_streamer import verify_and_normalize_qc51_sig

        seed_frame, seed_sig = self._read_frame()
        attest_frame, attest_sig = self._read_frame()
        if seed_frame == attest_frame:
            raise RuntimeError("stick returned identical frames — refusing to commit V4 ticket")
        gate = getattr(self, "health_gate", None)
        if gate is not None and hasattr(gate, "feed_frame"):
            gate.feed_frame(seed_frame)
            gate.feed_frame(attest_frame)
        seed_sig_low_s, _ = verify_and_normalize_qc51_sig(
            seed_frame, seed_sig, stick_pubkey_64b=self.stick_pubkey_64b
        )
        _, attest_sig_r1 = verify_and_normalize_qc51_sig(
            attest_frame, attest_sig, stick_pubkey_64b=self.stick_pubkey_64b
        )
        assert attest_sig_r1 is not None
        log.info(
            "V4 ticket entropy: two photonic 0x51 frames allocated (seed sig %s…, attest sig %s…)",
            seed_sig_low_s.hex()[:12], attest_sig.hex()[:12],
        )
        return seed_frame, seed_sig_low_s, attest_frame, attest_sig_r1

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
            seed_map = getattr(self, "_seed_frames", None)
            if seed_map is None:
                seed_map = OrderedDict()
                self._seed_frames = seed_map
            seed_map[hashlib.sha256(seed_frame).hexdigest()] = (seed_frame, seed_sig)
            while len(seed_map) > 16:
                seed_map.popitem(last=False)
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
            packed_tkt3 = pack_committkt3(payload)
            res = self._call_rpc_with_failover(
                lambda ep: sign_and_push_action(
                    rpc_url=ep,
                    key32=self.account_key32,
                    contract=self.contract,
                    action_name="committkt3",
                    action_data=packed_tkt3,
                    actor=generator,
                    permission="active",
                    expire_seconds=120,
                    timeout=30.0,
                    ssl_context=getattr(self, "ssl_ctx", None),
                    pq_signer=getattr(self, "_pq_signer", None),
                ),
                is_push=True,
            )
            return True, str(res.get("transaction_id", ""))
        except Exception as exc:
            msg = str(exc)[:400]
            self._maybe_reresolve_mode_on_error(msg)
            return False, msg

    def _push_committkt4(self, generator: str, action_data: dict) -> Tuple[bool, str]:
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
            _, attest_sig_r1 = verify_and_normalize_qc51_sig(
                frame_32b, sig_64b, stick_pubkey_64b=self.stick_pubkey_64b
            )
            payload = {
                "generator": str(action_data.get("generator") or generator),
                "chip_id": int(action_data["chip_id"]),
                "seq_num": int(action_data.get("seq_num", action_data.get("ticket_seq", 0))),
                "commit_hash": action_data["commit_hash"],
                "share_commitments": list(action_data["share_commitments"]),
                "encrypted_shamir_shares": list(action_data["encrypted_shamir_shares"]),
                "encrypted_ticket_payload": action_data["encrypted_ticket_payload"],
                "qc51_frame_32b": frame_32b.hex(),
                "qc51_stick_sig_r1": attest_sig_r1,
                "hw_sig_r1": action_data["hw_sig_r1"],
            }

            backend = getattr(self, "_backend", None)
            if backend is not None and hasattr(backend, "push_committkt4"):
                ok, res = backend.push_committkt4(generator, payload)
                if not ok:
                    self._maybe_reresolve_mode_on_error(res)
                return ok, res

            from infra.qrn_engine.ticket_action_packer import pack_committkt4
            from infra.testnet.antelope_tx_signer import sign_and_push_action
            packed_tkt4 = pack_committkt4(payload)
            res = self._call_rpc_with_failover(
                lambda ep: sign_and_push_action(
                    rpc_url=ep,
                    key32=self.account_key32,
                    contract=self.contract,
                    action_name="committkt4",
                    action_data=packed_tkt4,
                    actor=generator,
                    permission="active",
                    expire_seconds=120,
                    timeout=30.0,
                    ssl_context=getattr(self, "ssl_ctx", None),
                    pq_signer=getattr(self, "_pq_signer", None),
                ),
                is_push=True,
            )
            return True, str(res.get("transaction_id", ""))
        except Exception as exc:
            msg = str(exc)[:400]
            self._maybe_reresolve_mode_on_error(msg)
            return False, msg

    def _push_revealtkt2(self, generator: str, ticket_id: int, seed_hex: str) -> Tuple[bool, str]:
        try:
            raw = bytes.fromhex(seed_hex)
            if len(raw) == 96:
                from infra.testnet.qrng_streamer import verify_and_normalize_qc51_sig
                seed_frame_32b = raw[:32]
                seed_sig_64b = raw[32:96]
                sig64_low_s_seed, _ = verify_and_normalize_qc51_sig(
                    seed_frame_32b, seed_sig_64b, stick_pubkey_64b=self.stick_pubkey_64b
                )
                seed_qc51_96b_hex = (seed_frame_32b + sig64_low_s_seed).hex()
                backend = getattr(self, "_backend", None)
                if backend is not None and hasattr(backend, "push_revealtkt2"):
                    return backend.push_revealtkt2(generator, ticket_id, seed_qc51_96b_hex)
            orig = getattr(self, "_orig_push_revealticket", None)
            if callable(orig):
                return orig(generator, ticket_id, seed_hex)
            return False, "no revealtkt2 backend available"
        except Exception as exc:
            return False, str(exc)[:400]

    # ------------------------------------------------------------------ submitbatch duty

    def submitbatch_due(self) -> bool:
        if not getattr(self, "enable_randpool", True):
            return False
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
            if getattr(self, "batch_version", 2) >= 3:
                from infra.testnet.qrng_streamer import build_submitbatch3_action
                assert self.stick_pubkey_64b is not None
                act = build_submitbatch3_action(
                    self.enclave_priv,
                    enclave_pub64,
                    self.generator,
                    frame_32b,
                    sig_64b,
                    seq,
                    stick_pubkey_64b=self.stick_pubkey_64b,
                    chain_id_hex=self.chain_id_hex,
                    health_gate=self.health_gate,
                )
            else:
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
            self._call_rpc_with_failover(
                lambda ep: self._sign_and_push_submitbatch(
                    rpc_url=ep,
                    key32=self.account_key32,
                    action_dict=act,
                    expire_seconds=120,
                    timeout=30.0,
                    ssl_context=self.ssl_ctx,
                    pq_signer=self._pq_signer,
                ),
                is_push=True,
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

    def _push_probation_batch3(self) -> bool:
        """Emit a single Mode-2 `submitbatch3` frame while in Tier-1 probation (regardless of
        `enable_randpool` or `batch_version`). On-chain `qrandom.para::submitbatch3` burns the
        frame at `tier == 1` (zero plaintext `randpool` insertion) and increments
        `probation_clean_frames += 16`."""
        assert self.stick_pubkey_64b is not None
        frame_32b, sig_64b = self._read_frame()
        from contextlib import nullcontext
        from infra.devreg.hsm_signer import p256_pubkey_to_raw64
        from infra.testnet.antelope_tx_signer import sign_and_push_submitbatch3
        from infra.testnet.qrng_streamer import build_submitbatch3_action

        rpc_lock = getattr(getattr(self, "ticket_svc", None), "_rpc_lock", None) or nullcontext()
        with rpc_lock:
            seq = self.seq.allocate()
            enclave_pub64 = p256_pubkey_to_raw64(self.enclave_priv.public_key())
            act = build_submitbatch3_action(
                self.enclave_priv,
                enclave_pub64,
                self.generator,
                frame_32b,
                sig_64b,
                seq,
                stick_pubkey_64b=self.stick_pubkey_64b,
                chain_id_hex=self.chain_id_hex,
                health_gate=self.health_gate,
            )
            try:
                self._call_rpc_with_failover(
                    lambda ep: sign_and_push_submitbatch3(
                        rpc_url=ep,
                        key32=self.account_key32,
                        action_dict=act,
                        expire_seconds=120,
                        timeout=30.0,
                        ssl_context=getattr(self, "ssl_ctx", None),
                        pq_signer=getattr(self, "_pq_signer", None),
                    ),
                    is_push=True,
                )
                self.last_probation_batch_wall = time.monotonic()
                log.info("probation auto-heal: submitbatch3 seq %s pushed for %s", seq, self.generator)
                for _ in range(5):
                    time.sleep(0.5)
                    self.seq.refresh(force=True)
                    if self.seq._chain_hwm >= seq:
                        break
                return True
            except SERIAL_DROP_EXCEPTIONS:
                raise
            except Exception as exc:
                self.seq.note_rejection()
                log.warning("probation auto-heal submitbatch3 seq %s rejected: %s", seq, str(exc)[:160])
                return False

    def _maybe_probation_heal(self) -> None:
        if not getattr(self, "auto_probation_heal", True):
            return
        if getattr(self, "attest_mode", 1) != 2 or getattr(self, "stick_pubkey_64b", None) is None:
            return
        now_mono = time.monotonic()
        in_prob = bool(getattr(self, "_in_probation_cached", False))
        cadence = getattr(self, "probation_batch_interval_sec", 3.0) if in_prob else getattr(self, "probation_check_sec", 30.0)
        if (now_mono - getattr(self, "last_probation_check_wall", 0.0)) < cadence:
            return
        self.last_probation_check_wall = now_mono

        gm = self._fetch_genmeta_row()
        if not gm:
            return
        tier = int(gm.get("tier", 0) or 0)
        if tier != 1:
            if in_prob:
                log.info("probation exited (tier=%s) for %s — halting probation submitbatch3 frames", tier, self.generator)
                self._in_probation_cached = False
            return

        if not in_prob:
            log.warning(
                "generator %s detected in Tier-1 probation (clean_frames=%s, ticket_cycles=%s, since=%s) — starting auto submitbatch3 recovery",
                self.generator,
                gm.get("probation_clean_frames"),
                gm.get("probation_ticket_cycles"),
                gm.get("probation_since"),
            )
        self._in_probation_cached = True
        clean_frames = int(gm.get("probation_clean_frames", 0) or 0)
        tkt_cycles = int(gm.get("probation_ticket_cycles", 0) or 0)
        if clean_frames < 200:
            self._push_probation_batch3()
            return

        # Once >=200 clean frames are accrued, avoid unnecessary transactions while waiting out
        # the 900s minimum duration or 3 clean ticket cycles; once both are met, emit a single
        # release-trigger submitbatch3 (paced >=15s) in case ticket_target_depth is full.
        from infra.qrn_engine.recovery_watch_service import parse_deadline
        prob_since = parse_deadline(gm.get("probation_since"))
        backend = getattr(self, "_backend", None)
        now_chain = int(backend.now_sec()) if (backend is not None and hasattr(backend, "now_sec")) else int(time.time())
        if tkt_cycles >= 3 and prob_since > 0 and now_chain >= (prob_since + 900):
            if (now_mono - getattr(self, "last_probation_batch_wall", 0.0)) >= 15.0:
                self._push_probation_batch3()

    # ------------------------------------------------------------------ main loop

    def run(self) -> None:
        log.info("merged daemon loop starting")
        cfg = getattr(self, "cfg", None) or {}
        enable_watcher = bool(cfg.get("enable_fast_reveal_watcher", True))
        watcher_poll_sec = float(cfg.get("fast_reveal_poll_sec", 1.2))
        start_watcher = getattr(self.ticket_svc, "start_fast_reveal_watcher", None)
        stop_watcher = getattr(self.ticket_svc, "stop_fast_reveal_watcher", None)
        if enable_watcher and callable(start_watcher):
            start_watcher(interval_sec=watcher_poll_sec)
        try:
            while not self._stop:
                try:
                    self.ticket_svc.tick()
                except SERIAL_DROP_EXCEPTIONS:
                    log.critical("USB serial port lost during ticket duty — exiting (code 3) for supervisor restart", exc_info=True)
                    raise SystemExit(3)
                except Exception:
                    log.exception("ticket tick error — daemon continues")
                if getattr(self, "enable_randpool", True):
                    try:
                        now_wall = time.monotonic()
                        if (now_wall - self.last_pool_refresh_wall) >= self.pool_refresh_sec:
                            try:
                                self.pool_state = self._fetch_pool_state_failover() or {}
                            except Exception as pool_exc:
                                log.warning("pool_state refresh failed across RPC pool: %s", str(pool_exc)[:160])
                            self.last_pool_refresh_wall = now_wall
                        if self.submitbatch_due():
                            self.push_batch()
                    except SERIAL_DROP_EXCEPTIONS:
                        log.critical("USB serial port lost during submitbatch duty — exiting (code 3) for supervisor restart", exc_info=True)
                        raise SystemExit(3)
                    except Exception:
                        log.exception("submitbatch duty error — daemon continues")
                try:
                    self._maybe_probation_heal()
                except SERIAL_DROP_EXCEPTIONS:
                    log.critical("USB serial port lost during probation heal — exiting (code 3) for supervisor restart", exc_info=True)
                    raise SystemExit(3)
                except Exception:
                    log.exception("probation auto-heal error — daemon continues")
                try:
                    self._maybe_auto_claimreward()
                except Exception:
                    log.exception("auto-claimreward check error — daemon continues")
                time.sleep(self.loop_sleep_sec + (secrets.randbelow(250) / 1000.0))
        finally:
            if callable(stop_watcher):
                stop_watcher()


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
