#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Direct-RPC chain backend for the generator ticket service — pure-python, no cleos,
no keosd. Exists because older hardware generator hosts (e.g. Ubuntu 20.04, python 3.8)
cannot host the modern python environment natively and run the daemon in a slim
container where dragging cleos+keosd+wallet custody along is pure attack surface
with zero benefit: the daemon process already holds the account key in memory for
submitbatch signing.

Reads: plain `/v1/chain/get_table_rows` HTTPS posts.
Pushes: `abi_json_to_bin` for exact contract ABI packing (NOT hand-rolled serialization),
then `sign_and_push_action` — the proven direct-rpc signer the production streamers
already use for every submitbatch push.

Scan semantics deliberately mirror LiveChainBackend: bounded paginated tail-chase,
no forward-skipping floor (the floor stranded a bound ticket on devnet — invisible,
unrevealable — while the service sat silent looking healthy).
"""

from __future__ import annotations

import json
import logging
import os
import pathlib
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import weakref

log = logging.getLogger("sp8de.direct_rpc_backend")


def normalize_rpc_endpoints(rpc_url: Any) -> List[str]:
    """Accept a single URL, comma-separated URLs, or a list; dedupe preserving order."""
    if isinstance(rpc_url, (list, tuple)):
        raw = [str(u) for u in rpc_url]
    else:
        raw = str(rpc_url).split(",")
    out: List[str] = []
    for entry in raw:
        ep = entry.strip().rstrip("/")
        if ep and ep not in out:
            out.append(ep)
    return out


_NON_INFRA_ANTELOPE_ERROR_MARKERS = (
    "eosio_assert_message_exception",
    "eosio_assert_code_exception",
    "3050003",
    "3050004",
    "unsatisfied_authorization",
    "3090003",
    "3090004",
    "3090005",
    "missing_auth_exception",
    "irrelevant_auth_exception",
    "expired_tx_exception",
    "3040005",
    "tx_duplicate",
    "duplicate transaction",
    "3040008",
    "action_validate_exception",
    "account_query_exception",
    "contract_table_query_exception",
    "chain_type_exception",
    "ram_usage_exceeded",
    "tx_net_usage_exceeded",
    "tx_cpu_usage_exceeded",
    "invalid_ref_block_exception",
)

_DEADLINE_OR_TIMEOUT_MARKERS = (
    "deadline_exception",
    "leeway_deadline_exception",
    "3080004",
    "3080006",
    "timed out",
    "timeout",
    "urlopen error",
    "connection refused",
    "connection reset",
    "broken pipe",
    "temporary failure",
    "eof occurred",
)


def _extract_http_status_code(msg: str) -> Optional[int]:
    import re as _re

    m = _re.search(r"(?:RPC HTTP|push status=|HTTP Error|HTTP)\s*(\d{3}|\b0\b)", msg)
    if not m:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


def is_infra_rpc_failure(exc_text: Any) -> bool:
    """Classify whether an RPC failure is endpoint-specific (failover-worthy) or a
    deterministic chain error (identical on every endpoint — never failover).

    Works identically across both `key32` (`RPC HTTP <code> <name>: ...`) and
    `keosd` (`push status=<code> ...`) paths:
    - HTTP 408 / 429 / 502 / 503 / 504 / 520..529, status=0, `400 Disallowed HTTP HOST header`,
      and network/deadline timeouts -> True
    - Structured Antelope `eosio_assert_message_exception` / `3050003` / `unsatisfied_authorization` -> False
    """
    msg = str(exc_text or "")
    low = msg.lower()
    if msg.startswith("RPC response exceeded"):
        return False
    # `quanteloped` / `nodeos` rejects IP-literal `Host: 127.0.0.1:8888` or mismatched `http-alias`
    # with `400 Disallowed HTTP HOST header in the request` (#12). That is endpoint-specific
    # HTTP configuration, never a deterministic chain error — fail over to the next endpoint.
    if "disallowed http host header" in low:
        return True
    if any(tok in low for tok in _NON_INFRA_ANTELOPE_ERROR_MARKERS):
        return False
    if msg.startswith("RPC error response"):
        return any(tok in low for tok in _DEADLINE_OR_TIMEOUT_MARKERS)

    code = _extract_http_status_code(msg)
    if code is not None:
        if code == 0 or code in (408, 429, 502, 503, 504) or (520 <= code <= 529):
            return True
        if any(tok in low for tok in _DEADLINE_OR_TIMEOUT_MARKERS):
            return True
        if msg.startswith("RPC HTTP"):
            return " http_error" in msg[:96]
        if code == 500:
            # On keosd `push status=500`, structured nodeos errors carry error names/codes or assertion text;
            # bare gateway 500s without structured Antelope fields are infra failures.
            if "assertion failure" in low or "_exception" in low or "'error':" in low or '"error":' in low:
                return False
            return True
        if 400 <= code < 500:
            return False

    if any(tok in low for tok in _DEADLINE_OR_TIMEOUT_MARKERS):
        return True
    if "assertion failure" in low:
        return False
    return True


def is_tx_duplicate_error(err_text: Any) -> bool:
    """True when nodeos reports the exact transaction already exists — proof that a prior
    attempt (or duty cycle) landed it and only the response was lost."""
    low = str(err_text).lower()
    return "tx_duplicate" in low or "duplicate transaction" in low


class RpcEndpointPool:
    """Sticky-endpoint failover pool with non-blocking background failback to preferred
    endpoints (`sp8de-exchange#12`).

    - Steady state: the active endpoint is tried first for every call (zero per-request
      probing latency).
    - Failover: on an infrastructure failure (`is_infra_rpc_failure`), the next endpoint in
      config order is tried and promoted to active on success.
    - Background failback: whenever the active endpoint moves away from index `0` (and
      `failback_probe_interval_sec > 0`), a single daemon thread probes higher-priority
      endpoints (`0 .. active - 1`) via `/v1/chain/get_info` off the read/push path and
      switches back once an endpoint answers `failback_required_ok` consecutive probes with
      a fresh UTC `head_block_time` within `failback_max_head_lag_sec` of wall clock.
    """

    DEFAULT_FAILBACK_PROBE_INTERVAL_SEC = 20.0
    DEFAULT_FAILBACK_REQUIRED_OK = 3
    DEFAULT_FAILBACK_MAX_HEAD_LAG_SEC = 30.0
    DEFAULT_FAILBACK_PROBE_TIMEOUT_SEC = 3.0

    def __init__(
        self,
        endpoints: Sequence[str],
        ssl_context: Any = None,
        *,
        failback_probe_interval_sec: float = DEFAULT_FAILBACK_PROBE_INTERVAL_SEC,
        failback_required_ok: int = DEFAULT_FAILBACK_REQUIRED_OK,
        failback_max_head_lag_sec: float = DEFAULT_FAILBACK_MAX_HEAD_LAG_SEC,
        failback_probe_timeout_sec: float = DEFAULT_FAILBACK_PROBE_TIMEOUT_SEC,
    ) -> None:
        eps = normalize_rpc_endpoints(list(endpoints))
        if not eps:
            raise ValueError("at least one RPC endpoint is required")
        self.endpoints: List[str] = eps
        self.ssl_context = ssl_context
        self.failback_probe_interval_sec = float(failback_probe_interval_sec)
        self.failback_required_ok = max(1, int(failback_required_ok))
        self.failback_max_head_lag_sec = max(1.0, float(failback_max_head_lag_sec))
        self.failback_probe_timeout_sec = max(0.2, float(failback_probe_timeout_sec))
        self._active_idx = 0
        self._failback_lock = threading.Lock()
        self._failback_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._finalizer = weakref.finalize(self, self._stop_event.set)

    @property
    def active(self) -> str:
        return self.endpoints[self._active_idx]

    def ordered(self) -> List[str]:
        active = self._active_idx
        return [self.endpoints[(active + i) % len(self.endpoints)] for i in range(len(self.endpoints))]

    def note_success(self, endpoint: str) -> None:
        idx = self.endpoints.index(endpoint)
        with self._failback_lock:
            if idx != self._active_idx:
                self._active_idx = idx
            if (
                self._active_idx != 0
                and self.failback_probe_interval_sec > 0.0
                and len(self.endpoints) > 1
            ):
                self._ensure_failback_probe_locked()

    def stop_failback_probe(self, join_timeout: float = 1.0) -> None:
        self._stop_event.set()
        with self._failback_lock:
            t = self._failback_thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=max(0.0, float(join_timeout)))
        with self._failback_lock:
            if self._failback_thread is t and (t is None or not t.is_alive()):
                self._failback_thread = None

    close = stop_failback_probe

    def _ensure_failback_probe_locked(self) -> None:
        t = self._failback_thread
        if t is not None and t.is_alive():
            return
        self._stop_event.clear()
        t = threading.Thread(
            target=RpcEndpointPool._failback_thread_entry,
            args=(weakref.ref(self), self._stop_event),
            name="rpc-failback",
            daemon=True,
        )
        self._failback_thread = t
        t.start()

    def _start_failback_probe(self) -> None:
        with self._failback_lock:
            self._ensure_failback_probe_locked()

    def _probe_healthy(self, endpoint: str, timeout: Optional[float] = None) -> Tuple[bool, str]:
        from datetime import datetime, timezone
        from infra.testnet.antelope_tx_signer import rpc_post

        eff_timeout = self.failback_probe_timeout_sec if timeout is None else max(0.2, float(timeout))
        try:
            info = rpc_post(
                endpoint,
                "/v1/chain/get_info",
                {},
                timeout=eff_timeout,
                ssl_context=self.ssl_context,
            )
            head = str(info.get("head_block_time", "")).strip()
            core = head.rstrip("Z").split("+", 1)[0].split(".", 1)[0]
            ts = datetime.strptime(core, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
        except Exception as exc:
            return False, str(exc)[:180]
        lag = abs(time.time() - ts)
        if lag > self.failback_max_head_lag_sec:
            return False, f"stale head_block_time lag={lag:.1f}s > {self.failback_max_head_lag_sec:.1f}s"
        return True, "ok"

    def preflight_endpoints(self, timeout: Optional[float] = None) -> List[Tuple[str, bool, str]]:
        """Check every configured `rpc_url` entry via `get_info` and log warnings for any
        rejected or unreachable endpoint (e.g. `400 Disallowed HTTP HOST header`)."""
        results: List[Tuple[str, bool, str]] = []
        for idx, ep in enumerate(self.endpoints):
            ok, detail = self._probe_healthy(ep, timeout=timeout)
            results.append((ep, ok, detail))
            if not ok:
                log.warning("rpc preflight: endpoint[%d] %s rejected/unhealthy at startup: %s", idx, ep, detail)
        return results

    def _failback_loop(self) -> None:
        RpcEndpointPool._failback_thread_entry(weakref.ref(self), self._stop_event)

    @staticmethod
    def _failback_thread_entry(
        pool_ref: "weakref.ReferenceType[RpcEndpointPool]",
        stop_event: threading.Event,
    ) -> None:
        streak: Dict[int, int] = {}
        try:
            while True:
                pool = pool_ref()
                if pool is None:
                    return
                interval = pool.failback_probe_interval_sec
                del pool
                if stop_event.wait(interval):
                    return
                pool = pool_ref()
                if pool is None:
                    return
                with pool._failback_lock:
                    active = pool._active_idx
                    if active == 0:
                        if pool._failback_thread is threading.current_thread():
                            pool._failback_thread = None
                        return
                    endpoints_snapshot = list(pool.endpoints[:active])
                    required_ok = pool.failback_required_ok
                for idx in list(streak):
                    if idx >= active:
                        del streak[idx]
                for idx, ep in enumerate(endpoints_snapshot):
                    if stop_event.is_set():
                        return
                    ok, _detail = pool._probe_healthy(ep)
                    streak[idx] = streak.get(idx, 0) + 1 if ok else 0
                for idx, ep in enumerate(endpoints_snapshot):
                    if streak.get(idx, 0) >= required_ok:
                        promoted = False
                        should_exit = False
                        with pool._failback_lock:
                            if pool._active_idx == active:
                                pool._active_idx = idx
                                promoted = True
                            if promoted and idx == 0 and pool._active_idx == 0:
                                if pool._failback_thread is threading.current_thread():
                                    pool._failback_thread = None
                                should_exit = True
                            elif pool._active_idx == 0:
                                if pool._failback_thread is threading.current_thread():
                                    pool._failback_thread = None
                                should_exit = True
                        if promoted:
                            log.warning(
                                "rpc failback: endpoint %s healthy for %d probes — leaving %s",
                                ep,
                                streak[idx],
                                pool.endpoints[active],
                            )
                        streak.clear()
                        if should_exit:
                            return
                        break
                del pool
        finally:
            pool = pool_ref()
            if pool is not None:
                with pool._failback_lock:
                    cur = threading.current_thread()
                    if pool._failback_thread is cur:
                        pool._failback_thread = None
                        if (
                            not stop_event.is_set()
                            and pool._active_idx != 0
                            and pool.failback_probe_interval_sec > 0.0
                            and len(pool.endpoints) > 1
                        ):
                            pool._ensure_failback_probe_locked()

    def post(self, path: str, payload: Dict[str, Any], timeout: float = 20.0) -> Dict[str, Any]:
        from infra.testnet.antelope_tx_signer import rpc_post
        last_exc: Optional[Exception] = None
        for pos, ep in enumerate(self.ordered()):
            try:
                res = rpc_post(ep, path, payload, timeout=timeout, ssl_context=self.ssl_context)
                if pos > 0:
                    self.note_success(ep)
                    log.warning("rpc failover engaged: %s now served by endpoint %s", path, ep)
                return res
            except Exception as exc:
                last_exc = exc
                if not is_infra_rpc_failure(exc):
                    raise
                log.warning("rpc endpoint %s failed for %s: %s — trying next endpoint", ep, path, str(exc)[:160])
        assert last_exc is not None
        raise last_exc


class DirectRpcChainBackend:
    """ChainBackend interface implemented over raw chain RPC. key32 never leaves memory;
    nothing key-shaped touches argv, env, logs, or disk."""

    last_push_block_num: int = 0
    last_seen_head_block_num: int = 0

    def __init__(self, rpc_url: Any, key32: Optional[bytes] = None, contract: str = "qrandom.para",
                 ssl_context: Any = None, scan_pages: int = 10, scan_page_size: int = 200,
                 pq_seed32: Optional[bytes] = None,
                 keosd_url: Optional[str] = None, k1_pubkey: Optional[str] = None,
                 allowed_chain_id: Optional[str] = None,
                 failback_probe_interval_sec: float = RpcEndpointPool.DEFAULT_FAILBACK_PROBE_INTERVAL_SEC,
                 failback_required_ok: int = RpcEndpointPool.DEFAULT_FAILBACK_REQUIRED_OK,
                 failback_max_head_lag_sec: float = RpcEndpointPool.DEFAULT_FAILBACK_MAX_HEAD_LAG_SEC,
                 failback_probe_timeout_sec: float = RpcEndpointPool.DEFAULT_FAILBACK_PROBE_TIMEOUT_SEC) -> None:
        # Two K1 custody modes, exactly one required:
        #  - key32 in memory (hardware hosts without keosd — standalone streamers)
        #  - keosd_url + k1_pubkey: key never leaves keosd; the K1 signature is requested
        #    over loopback HTTP exactly like the cleos path did (fleet services).
        if key32 is None and not (keosd_url and k1_pubkey):
            raise ValueError("either key32 or (keosd_url + k1_pubkey) is required")
        self._pool = RpcEndpointPool(
            normalize_rpc_endpoints(rpc_url),
            ssl_context=ssl_context,
            failback_probe_interval_sec=failback_probe_interval_sec,
            failback_required_ok=failback_required_ok,
            failback_max_head_lag_sec=failback_max_head_lag_sec,
            failback_probe_timeout_sec=failback_probe_timeout_sec,
        )
        self.rpc = self._pool.endpoints[0]  # primary endpoint — legacy single-endpoint attribute
        self.contract = contract
        self._key32 = key32
        self._keosd_url = keosd_url
        self._k1_pubkey = k1_pubkey
        self.ssl_context = ssl_context
        self.scan_pages = int(scan_pages)
        self.scan_page_size = int(scan_page_size)
        self._chain_id_cache: bytes = b""
        self._committkt5_supported_cache: Optional[Tuple[float, bool]] = None
        self.last_push_block_num: int = 0
        self.last_seen_head_block_num: int = 0
        # None means the fail-closed canonical-production default inside push_hybrid; an
        # explicit value is a deliberate devnet-validation act, never a config accident.
        self._allowed_chain_id = allowed_chain_id
        self._pq_signer = None
        if pq_seed32 is not None:
            from infra.testnet.hybrid_pq_signing import make_pq_signer
            _pub, self._pq_signer = make_pq_signer(pq_seed32)

    # ------------------------------------------------------------------ primitives

    def _post(self, path: str, payload: Dict[str, Any], timeout: float = 20.0) -> Dict[str, Any]:
        return self._pool.post(path, payload, timeout=timeout)

    def _table(
        self,
        table: str,
        limit: int = 100,
        lower: Any = 0,
        scope: Optional[str] = None,
        upper: Any = None,
    ) -> List[Dict[str, Any]]:
        payload: Dict[str, Any] = {
            "json": True,
            "code": self.contract,
            "scope": scope or self.contract,
            "table": table,
            "limit": int(limit),
        }
        if lower is not None and lower != 0 and lower != "":
            payload["lower_bound"] = str(lower)
        if upper is not None and upper != "":
            payload["upper_bound"] = str(upper)
        rows = self._post("/v1/chain/get_table_rows", payload, timeout=20.0).get("rows", [])
        return rows

    def _pack_action(self, action: str, action_data: Dict[str, Any]) -> bytes:
        # Local packing, oracle-verified byte-exact against cleos pack_action_data —
        # NOT abi_json_to_bin: the public observers do not serve that endpoint at all
        # (404 Unknown Endpoint, verified 2026-12-15). cleos never noticed because it
        # too serializes locally.
        from infra.qrn_engine.ticket_action_packer import (
            pack_committicket, pack_revealticket, pack_revealtkt2, pack_ackticket, pack_assignbeacon, pack_prune,
            pack_pruneqc51, pack_committicket3, pack_committkt3, pack_committkt4, pack_committkt5, pack_submitbatch3,
            pack_setvalkey, pack_recovticket, pack_claimreward,
            pack_drawjackpot, pack_syncbpstats, pack_distribute, pack_openvault,
            pack_reqbeacon, pack_fulfillreq, pack_cancelreq, pack_setspaxgate, pack_prunebpstkr,
            pack_setbpgate, pack_syncbpstats2, pack_setguardcfg, pack_setguardcfg2, pack_setguardgrp,
            pack_guardhb, pack_sweepguardlv,
        )
        packer = {
            "committicket": pack_committicket,
            "committicket3": pack_committicket3,
            "committkt3": pack_committkt3,
            "committkt4": pack_committkt4,
            "committkt5": pack_committkt5,
            "setvalkey": pack_setvalkey,
            "revealticket": pack_revealticket,
            "revealtkt2": pack_revealtkt2,
            "revealticket2": pack_revealtkt2,
            "submitbatch3": pack_submitbatch3,
            "ackticket": pack_ackticket,
            "claimreward": pack_claimreward,
            "drawjackpot": pack_drawjackpot,
            "syncbpstats": pack_syncbpstats,
            "syncbpstats2": pack_syncbpstats2,
            "distribute": pack_distribute,
            "openvault": pack_openvault,
            "recovticket": pack_recovticket,
            "assignbeacon": pack_assignbeacon,
            "drawbeacon": pack_assignbeacon,  # identical ABI layout
            "reqbeacon": pack_reqbeacon,
            "fulfillreq": pack_fulfillreq,
            "cancelreq": pack_cancelreq,
            "setspaxgate": pack_setspaxgate,
            "setbpgate": pack_setbpgate,
            "setguardcfg": pack_setguardcfg,
            "setguardcfg2": pack_setguardcfg2,
            "setguardgrp": pack_setguardgrp,
            "guardhb": pack_guardhb,
            "sweepguardlv": pack_sweepguardlv,
            "prunebpstkr": pack_prunebpstkr,
            "prunetickets": pack_prune,
            "prunebeacons": pack_prune,
            "prunepool": pack_prune,
            "pruneresults": pack_prune,
            "pruneqc51": pack_pruneqc51,
        }[action]
        return packer(action_data)

    def _push_action_once(self, endpoint: str, action: str, packed: bytes, actor: str) -> Tuple[bool, str]:
        try:
            if self._key32 is not None:
                from infra.testnet.antelope_tx_signer import sign_and_push_action
                res = sign_and_push_action(
                    rpc_url=endpoint,
                    key32=self._key32,
                    contract=self.contract,
                    action_name=action,
                    action_data=packed,
                    actor=actor,
                    permission="active",
                    expire_seconds=120,
                    timeout=30.0,
                    ssl_context=self.ssl_context,
                    pq_signer=self._pq_signer,
                )
                if isinstance(res, dict):
                    bnum = int((res.get("processed") or {}).get("block_num") or res.get("block_num") or 0)
                    if bnum > self.last_push_block_num:
                        self.last_push_block_num = bnum
                return True, str(res.get("transaction_id", ""))
            # keosd custody mode: K1 signature from loopback keosd, ML-DSA co-signature
            # from the local seed — the key itself is never in this process.
            from infra.testnet.hybrid_account_push import push_hybrid
            kw = {}
            if self._allowed_chain_id is not None:
                kw["allowed_chain_id"] = self._allowed_chain_id
            status, res = push_hybrid(
                endpoint, self._keosd_url,
                [(self.contract, action, actor, "active", packed)],
                [self._k1_pubkey], self._pq_signer, timeout=30.0, **kw,
            )
            if status in (200, 202) and isinstance(res, dict) and res.get("transaction_id"):
                bnum = int((res.get("processed") or {}).get("block_num") or res.get("block_num") or 0)
                if bnum > self.last_push_block_num:
                    self.last_push_block_num = bnum
                return True, str(res["transaction_id"])
            detail_msg = ""
            err_tag = ""
            if isinstance(res, dict):
                err_obj = res.get("error") or {}
                if isinstance(err_obj, dict):
                    ename = str(err_obj.get("name") or "").strip()
                    ecode = str(err_obj.get("code") or "").strip()
                    if ename or ecode:
                        err_tag = f" [{ename}:{ecode}]"
                    details = err_obj.get("details") or []
                    if details and isinstance(details[0], dict):
                        detail_msg = str(details[0].get("message") or "").strip()
            msg = detail_msg if detail_msg else str(res)[:300]
            return False, f"push status={status}{err_tag}: {msg}"[:400]
        except Exception as exc:
            return False, str(exc)[:400]

    def _push_action(self, action: str, action_data: Dict[str, Any], actor: str) -> Tuple[bool, str]:
        # Packing is deterministic and local — hoist it out of the failover loop.
        try:
            packed = self._pack_action(action, action_data)
        except Exception as exc:
            return False, str(exc)[:400]
        last_err = ""
        for pos, ep in enumerate(self._pool.ordered()):
            ok, res = self._push_action_once(ep, action, packed, actor)
            if ok:
                if pos > 0:
                    self._pool.note_success(ep)
                    log.warning("rpc failover engaged: %s push now served by endpoint %s", action, ep)
                return True, res
            last_err = res
            if is_tx_duplicate_error(res):
                # The exact transaction already exists on chain — a prior attempt's response
                # was lost (or a prior duty cycle landed it). The operation IS final; treat
                # as success. All backend actions are additionally idempotent under contract
                # rules (status transitions, strict seq monotonicity, duplicate-ack guards),
                # so even a re-landed variant tx cannot double-execute.
                log.warning(
                    "%s push reported duplicate transaction — original already landed; treating as success",
                    action,
                )
                return True, f"duplicate-landed:{res[:120]}"
            if not is_infra_rpc_failure(res):
                return False, res  # deterministic chain error — identical on every endpoint
            log.warning("rpc endpoint %s failed pushing %s: %s — trying next endpoint", ep, action, res[:160])
        return False, last_err

    # ------------------------------------------------------------------ interface

    def now_sec(self) -> int:
        info = self._post("/v1/chain/get_info", {}, timeout=10.0)
        bnum = int(info.get("head_block_num") or 0)
        if bnum > self.last_seen_head_block_num:
            self.last_seen_head_block_num = bnum
        head_time = str(info.get("head_block_time", "")).strip()
        from datetime import datetime, timezone
        try:
            core = head_time.rstrip("Z").split("+", 1)[0].split(".", 1)[0]
            return int(datetime.strptime(core, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
        except Exception:
            return int(time.time())

    def chain_id_bytes(self) -> bytes:
        if not self._chain_id_cache:
            info = self._post("/v1/chain/get_info", {}, timeout=10.0)
            self._chain_id_cache = bytes.fromhex(str(info["chain_id"]))
        return self._chain_id_cache

    def list_validators(self) -> List[str]:
        from infra.testnet.antelope_tx_signer import pack_name
        rows = self._table("validators", limit=100)
        return [
            str(r["producer"])
            for r in sorted(rows, key=lambda r: int.from_bytes(pack_name(str(r["producer"])), "little"))
        ]

    def guardian_pubkeys(self) -> Dict[str, bytes]:
        # same off-chain distribution channel as the live backend (documented spec gap)
        pk_path = pathlib.Path(os.environ.get("GUARDIAN_PUBKEYS_JSON", "/gate/guardians/pubkeys.json"))
        return {k: bytes.fromhex(v) for k, v in json.loads(pk_path.read_text()).items()}

    def scan_tickets(self) -> List[Dict[str, Any]]:
        # Reverse paginated scan, newest-first: the table grows monotonically (784 rows in
        # the first hour of public-testnet operation) and an ascending scan with a bounded
        # page budget goes blind to NEW tickets exactly when the table exceeds the budget —
        # reveals stop and the pipeline deadlocks. Newest-first always covers open tickets:
        # anything beyond the window is long past its ack/reveal deadline and terminal.
        out: List[Dict[str, Any]] = []
        upper = 0  # 0 = start at the table tip
        for _ in range(self.scan_pages):
            payload = {
                "json": True, "code": self.contract, "scope": self.contract,
                "table": "tickets", "limit": self.scan_page_size, "reverse": True,
            }
            if upper:
                payload["upper_bound"] = str(upper)
            rows = self._post("/v1/chain/get_table_rows", payload, timeout=20.0).get("rows", [])
            if not rows:
                break
            out.extend(rows)
            smallest = min(int(r.get("ticket_id", 0)) for r in rows)
            if len(rows) < self.scan_page_size or smallest <= 1:
                break
            upper = smallest - 1
        return out

    def scan_open_tickets(self, statuses: Sequence[int] = (0, 1, 5)) -> List[Dict[str, Any]]:
        """Query tickets by secondary index `bystatus` (`index_position=3`, `key_type=i64`).

        Returns only rows in the requested statuses (typically < 25 rows total across
        AVAILABLE=0, COMMITTED=1, PENDING_VERIFY=5) in one RPC call per status instead
        of paginating hundreds of historical terminal rows. Falls back to filtering
        `scan_tickets()` if an RPC error occurs or a status bucket exceeds `scan_page_size`.
        """
        ordered_statuses = [int(s) for s in dict.fromkeys(statuses)]
        if not ordered_statuses:
            return []
        allow = set(ordered_statuses)
        seen_ids = set()
        out: List[Dict[str, Any]] = []
        try:
            for st in ordered_statuses:
                resp = self._post(
                    "/v1/chain/get_table_rows",
                    {
                        "json": True,
                        "code": self.contract,
                        "scope": self.contract,
                        "table": "tickets",
                        "index_position": 3,
                        "key_type": "i64",
                        "lower_bound": str(st),
                        "upper_bound": str(st),
                        "limit": int(self.scan_page_size),
                    },
                    timeout=20.0,
                )
                if resp.get("more"):
                    log.warning("bystatus=%s exceeded scan_page_size=%s; falling back to scan_tickets()", st, self.scan_page_size)
                    return [r for r in self.scan_tickets() if int(r.get("status", -1)) in allow]
                for row in resp.get("rows", []):
                    if int(row.get("status", -1)) != st:
                        continue
                    tid = int(row.get("ticket_id", 0))
                    if tid in seen_ids:
                        continue
                    seen_ids.add(tid)
                    out.append(row)
            return out
        except Exception as exc:
            log.warning("scan_open_tickets(bystatus) failed (%s); falling back to scan_tickets()", str(exc)[:160])
            return [r for r in self.scan_tickets() if int(r.get("status", -1)) in allow]

    def generator_last_seq(self, generator: str) -> int:
        rows = self._table("generators", limit=1, lower=generator)
        for r in rows:
            if str(r.get("owner")) == generator:
                return int(r.get("last_seq_num", 0))
        return 0

    def next_ticket_id(self) -> int:
        rows = self._table("config", limit=5)
        return int((rows[0] if rows else {}).get("next_ticket_id", 1))

    def push_committicket(self, generator: str, action_data: Dict[str, Any]) -> Tuple[bool, str]:
        return self._push_action("committicket", action_data, generator)

    def push_committicket3(self, generator: str, action_data: Dict[str, Any]) -> Tuple[bool, str]:
        return self._push_action("committicket3", action_data, generator)

    def push_committkt3(self, generator: str, action_data: Dict[str, Any]) -> Tuple[bool, str]:
        return self._push_action("committkt3", action_data, generator)

    def push_committkt4(self, generator: str, action_data: Dict[str, Any]) -> Tuple[bool, str]:
        return self._push_action("committkt4", action_data, generator)

    def supports_committkt5(self) -> bool:
        """Cached 60s check reading `/v1/chain/get_abi` for `self.contract` and verifying `committkt5` is deployed."""
        now_mono = time.monotonic()
        cached = getattr(self, "_committkt5_supported_cache", None)
        if cached is not None and (now_mono - cached[0]) < 60.0:
            return cached[1]
        supported = False
        try:
            resp = self._post("/v1/chain/get_abi", {"account_name": self.contract}, timeout=10.0)
            abi = (resp or {}).get("abi") or {}
            actions = abi.get("actions") or []
            supported = any(str((a or {}).get("name") or "") == "committkt5" for a in actions)
        except Exception:
            supported = False
        self._committkt5_supported_cache = (now_mono, supported)
        return supported

    def push_committkt5(self, generator: str, action_data: Dict[str, Any]) -> Tuple[bool, str]:
        return self._push_action("committkt5", action_data, generator)

    def push_setvalkey(self, producer: str, mlkem_ek: bytes) -> Tuple[bool, str]:
        return self._push_action("setvalkey", {"producer": producer, "mlkem_ek": bytes(mlkem_ek).hex()}, producer)

    def guardian_mlkem_keys(self) -> Dict[str, bytes]:
        """On-chain guardian ML-KEM-768 encapsulation keys (valkeys table) — the V3
        replacement for the off-chain guardian_pubkeys.json channel."""
        rows = self._table("valkeys", limit=100)
        return {str(r["producer"]): bytes.fromhex(r["mlkem_ek"]) for r in rows}

    def push_revealticket(self, generator: str, ticket_id: int, seed_a0_hex: str) -> Tuple[bool, str]:
        data = {"generator": generator, "ticket_id": ticket_id, "ticket_seed_a0": seed_a0_hex}
        return self._push_action("revealticket", data, generator)

    def push_revealtkt2(
        self,
        generator: str,
        ticket_id: int,
        seed_qc51_96b_or_frame_hex: str,
        seed_stick_sig_r1: Optional[str] = None,
    ) -> Tuple[bool, str]:
        if seed_stick_sig_r1 is not None:
            from infra.qrn_engine.ticket_action_packer import decode_sig_string
            frame_32b = bytes.fromhex(str(seed_qc51_96b_or_frame_hex).strip())
            if len(frame_32b) != 32:
                raise ValueError(f"seed_frame_32b must be 32 bytes, got {len(frame_32b)}")
            _hdr, sig65 = decode_sig_string(str(seed_stick_sig_r1))
            seed_96b_hex = (frame_32b + sig65[1:65]).hex()
        else:
            raw96 = bytes.fromhex(str(seed_qc51_96b_or_frame_hex).strip())
            if len(raw96) != 96:
                raise ValueError(f"seed_qc51_96b must be exact 96 bytes, got {len(raw96)}")
            seed_96b_hex = raw96.hex()
        data = {
            "generator": generator,
            "ticket_id": int(ticket_id),
            "seed_qc51_96b": seed_96b_hex,
        }
        return self._push_action("revealtkt2", data, generator)

    push_revealticket2 = push_revealtkt2

    def push_submitbatch3(self, owner: str, action_data: Dict[str, Any]) -> Tuple[bool, str]:
        return self._push_action("submitbatch3", action_data, owner)

    # ------------------------------------------------------------------ guardian interface

    TICKET_STATUS_PENDING_VERIFY = 5

    def list_pending_tickets(self) -> List[Dict[str, Any]]:
        """PENDING_VERIFY tickets queried via secondary index `bystatus` (`index_position=3`)."""
        return self.scan_open_tickets((self.TICKET_STATUS_PENDING_VERIFY,))

    def get_ticket(self, ticket_id: int) -> Optional[Dict[str, Any]]:
        rows = self._post("/v1/chain/get_table_rows", {
            "json": True, "code": self.contract, "scope": self.contract,
            "table": "tickets", "limit": 1,
            "lower_bound": str(ticket_id), "upper_bound": str(ticket_id),
        }, timeout=20.0).get("rows", [])
        return rows[0] if rows else None

    def get_ticketmeta(self, ticket_id: int) -> Optional[Dict[str, Any]]:
        try:
            rows = self._post("/v1/chain/get_table_rows", {
                "json": True, "code": self.contract, "scope": self.contract,
                "table": "ticketmeta", "limit": 1,
                "lower_bound": str(ticket_id), "upper_bound": str(ticket_id),
            }, timeout=20.0).get("rows", [])
            return rows[0] if rows else None
        except Exception:
            return None

    def list_genmeta(self) -> List[Dict[str, Any]]:
        return self._table("genmeta", limit=200)

    def probated_generators(self) -> set:
        return {
            str(row.get("owner") or "").strip()
            for row in self.list_genmeta()
            if str(row.get("owner") or "").strip() and int(row.get("tier", 0) or 0) != 0
        }

    def operator_groups(self) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for row in self.list_genmeta():
            owner = str(row.get("owner") or "").strip()
            grp = str(row.get("operator_group_id") or row.get("operator_group") or "").strip()
            if owner and grp:
                out[owner] = grp
        return out

    def gensticks_pubkeys(self) -> Dict[str, str]:
        try:
            rows = self._table("gensticks", limit=200)
            return {
                str(r["owner"]): str(r.get("stick_pubkey_r1") or "").strip()
                for r in rows
                if r.get("owner") and r.get("stick_pubkey_r1")
            }
        except Exception:
            return {}

    def latest_beacon_digest(self) -> Optional[bytes]:
        """Read `latest_beacon_digest` from `qrandom.para::qrandcfg2` (`config2`) singleton.
        Never swallows RPC errors into `return None` — a transient RPC failure must abort
        the crank cycle rather than miscomputing the `La Fortuna` selection seed."""
        rows = self._post("/v1/chain/get_table_rows", {
            "json": True,
            "code": self.contract,
            "scope": self.contract,
            "table": "qrandcfg2",
            "limit": 1,
        }, timeout=10.0).get("rows", [])
        if rows and rows[0].get("latest_beacon_digest"):
            dig = bytes.fromhex(str(rows[0]["latest_beacon_digest"]).strip())
            if len(dig) == 32 and dig != (b"\x00" * 32):
                return dig
        return None

    def push_recovticket(self, submitter: str, context_id: int, ticket_id: int,
                         threshold_shares: list) -> Tuple[bool, str]:
        return self._push_action("recovticket", {
            "submitter": submitter, "context_id": int(context_id), "ticket_id": int(ticket_id),
            "threshold_shares": list(threshold_shares),
        }, submitter)

    def push_ackticket(self, guardian: str, ticket_id: int) -> Tuple[bool, str]:
        return self._push_action("ackticket", {"guardian": guardian, "ticket_id": ticket_id}, guardian)

    def get_guardmeta(self, guardian: str) -> Optional[Dict[str, Any]]:
        try:
            rows = self._table("guardmeta", limit=1, lower=guardian, upper=guardian)
            for r in rows:
                if str(r.get("guardian") or "") == guardian:
                    return r
        except Exception:
            return None
        return None

    def push_guardhb(self, guardian: str) -> Tuple[bool, str]:
        return self._push_action("guardhb", {"guardian": guardian}, guardian)

    def push_sweepguardlv(self, caller: str, max_tickets: int = 8) -> Tuple[bool, str]:
        return self._push_action("sweepguardlv", {"caller": caller, "max_tickets": int(max_tickets)}, caller)

    def push_claimreward(self, actor: str) -> Tuple[bool, str]:
        return self._push_action("claimreward", {"actor": actor}, actor)

    # ------------------------------------------------------------------ crank interface

    def quarantined_generators(self) -> set:
        try:
            return {str(r["owner"]) for r in self._table("generators", limit=100) if r.get("quarantined")}
        except Exception:
            return set()

    def credits_balance(self, account: str) -> int:
        import calendar
        import logging as _logging

        total = 0
        now_fn = getattr(self, "now_sec", None)
        now_ts = int(now_fn()) if callable(now_fn) else int(time.time())
        crank_log = _logging.getLogger("sp8de.beacon_crank")
        for table, field in (("credits", "balance_credits"), ("promocreds", "promo_balance_credits")):
            try:
                try:
                    rows = self._table(table, limit=1, lower=account, upper=account)
                except TypeError:
                    rows = self._table(table, limit=1, lower=account)
                for r in rows:
                    if str(r.get("owner", "")) != account:
                        continue
                    bal = int(r.get(field, r.get("balance_credits", 0)) or 0)
                    if table == "promocreds" and bal > 0:
                        raw_exp = r.get("expires_at")
                        if raw_exp is not None and str(raw_exp).strip() != "":
                            exp_s = str(raw_exp).strip().rstrip("Z")
                            if exp_s.isdigit():
                                exp_ts = int(exp_s)
                            else:
                                if "." in exp_s:
                                    exp_s = exp_s.split(".", 1)[0]
                                exp_ts = calendar.timegm(time.strptime(exp_s, "%Y-%m-%dT%H:%M:%S"))
                            if exp_ts > 0:
                                if now_ts >= exp_ts:
                                    crank_log.warning(
                                        "promocreds for %s expired at expires_at=%s (treating %d promo credits as 0)",
                                        account,
                                        raw_exp,
                                        bal,
                                    )
                                    continue
                                rem_sec = exp_ts - now_ts
                                if rem_sec < 14 * 86400:
                                    crank_log.warning(
                                        "promocreds for %s approaching expiry (expires_at=%s, remaining_ttl=%.1fd < 14d)",
                                        account,
                                        raw_exp,
                                        rem_sec / 86400.0,
                                    )
                    total += bal
            except Exception:
                pass
        return total

    def push_assignbeacon(self, caller: str, context_id: int, ticket_ids: List[int], context_32b_hex: str) -> Tuple[bool, str]:
        data = {"caller": caller, "context_id": context_id, "ticket_ids": ticket_ids, "context_32b": context_32b_hex}
        return self._push_action("assignbeacon", data, caller)

    def push_drawbeacon(self, caller: str, context_id: int, ticket_ids: List[int], context_32b_hex: str) -> Tuple[bool, str]:
        data = {"caller": caller, "context_id": context_id, "ticket_ids": ticket_ids, "context_32b": context_32b_hex}
        return self._push_action("drawbeacon", data, caller)

    def list_beacons(self) -> List[Dict[str, Any]]:
        return self._table("beacons", limit=100)

    def list_jackpots(self) -> List[Dict[str, Any]]:
        try:
            return self._table("jackpots", limit=10)
        except Exception:
            return []

    def push_drawjackpot(self, caller: str, tier_id: int) -> Tuple[bool, str]:
        return self._push_action("drawjackpot", {"caller": caller, "tier_id": int(tier_id)}, caller)

    def list_pendbeacons(self, caller: str) -> List[Dict[str, Any]]:
        # pendbeacons is scoped per-caller by contract design (QRNG-06 anti-squatting).
        # Paginate completely and NEVER swallow RPC errors into `[]` (returning `[]` on
        # transient RPC timeouts causes `BeaconCrankService` to mistake a landed assignment
        # for dropped).
        out: List[Dict[str, Any]] = []
        lower = 0
        while True:
            payload: Dict[str, Any] = {
                "json": True,
                "code": self.contract,
                "scope": caller,
                "table": "pendbeacons",
                "limit": 100,
            }
            if lower > 0:
                payload["lower_bound"] = str(lower)
            resp = self._post("/v1/chain/get_table_rows", payload, timeout=20.0)
            rows = resp.get("rows") or []
            out.extend(rows)
            if not resp.get("more") or not rows:
                break
            next_lower = int(rows[-1].get("context_id", 0) or 0) + 1
            if next_lower <= lower:
                break
            lower = next_lower
        return out

    # ------------------------------------------------------------------ prune interface

    def push_action(self, action: str, action_data: Dict[str, Any], actor: str) -> Tuple[bool, str]:
        """Public generic push for services that know their action data shape (prune)."""
        return self._push_action(action, action_data, actor)

    def push_prune(self, action: str, caller: str, max_rows: int) -> Tuple[bool, str]:
        data = {"caller": caller, "max_rows": max_rows} if action != "pruneqc51" else {"max_rows": max_rows}
        return self._push_action(action, data, caller)

    def get_ticket_committee(self, ticket_id: int) -> Optional[List[str]]:
        """Read per-ticket assigned guardian committee (`qrandom.para::tktcommittee`), or None if absent."""
        try:
            rows = self._table("tktcommittee", limit=1, lower=int(ticket_id), upper=int(ticket_id))
            for r in rows:
                if int(r.get("ticket_id", -1)) == int(ticket_id):
                    comm = [str(g) for g in (r.get("committee") or []) if g]
                    return comm or None
        except Exception:
            return None
        return None

    def select_ticket_committee_for_commit(
        self,
        generator: str,
        chip_id: int,
        seq_num: int,
        *,
        use_v2: Optional[bool] = None,
    ) -> List[str]:
        """Compute deterministic per-ticket `(n=5, t=3)` guardian committee matching `qrandom.para`."""
        def _abi_bool(val: Any, default: bool) -> bool:
            if val is None:
                return default
            if isinstance(val, bool):
                return val
            if isinstance(val, str):
                s = val.strip().lower()
                if not s:
                    return default
                return s not in ("0", "false", "no")
            return bool(int(val))

        all_vals = self.list_validators()
        if len(all_vals) <= 5:
            return all_vals
        try:
            from infra.qrn_engine.ticket_action_packer import select_ticket_committee_py
            from infra.qrn_engine.recovery_watch_service import parse_deadline

            eff_v2 = self.supports_committkt5() if use_v2 is None else bool(use_v2)

            cfg_rows = self._table("config", limit=1)
            cfg = cfg_rows[0] if cfg_rows else {}
            threshold_t = int(cfg.get("threshold_t", 3) or 3)
            current_epoch_id = int(cfg.get("current_epoch_id", 1) or 1)

            gcfg_rows = self._table("guardcfg", limit=1)
            gcfg = gcfg_rows[0] if gcfg_rows else {}
            if gcfg and not _abi_bool(gcfg.get("enable_rotating_committees"), True):
                return all_vals
            committee_size_n = int(gcfg.get("committee_size_n", 5) or 5)
            max_per_group = int(gcfg.get("max_per_operator_group", 2) or 2)
            target_n = max(2 * threshold_t - 1, committee_size_n)

            gcfg2: Dict[str, Any] = {}
            try:
                gcfg2_rows = self._table("guardcfg2", limit=1)
                gcfg2 = gcfg2_rows[0] if gcfg2_rows else {}
            except Exception:
                gcfg2 = {}
            excl_own = _abi_bool(gcfg2.get("exclude_own_group"), True)
            max_excl_sec = int(gcfg2.get("max_exclusion_cooldown_sec", 7200) or 7200)

            next_ticket_seq = 1
            gen_grp = generator
            if eff_v2:
                try:
                    gm_gen_rows = self._table("genmeta", limit=200, lower=generator, upper=generator)
                    for gr in gm_gen_rows:
                        if str(gr.get("owner") or "") == generator:
                            next_ticket_seq = int(gr.get("last_ticket_seq", 0) or 0) + 1
                            raw_grp = str(gr.get("operator_group_id") or "").strip()
                            gen_grp = raw_grp if raw_grp else generator
                            break
                except Exception:
                    pass

            vkeys = {str(r.get("producer", "")) for r in self._table("valkeys", limit=100) if r.get("producer")}
            require_vkey = len(vkeys) >= target_n
            gmeta = {str(r.get("guardian", "")): r for r in self._table("guardmeta", limit=100) if r.get("guardian")}
            sgate_rows = self._table("spaxgate", limit=1)
            sgate = sgate_rows[0] if sgate_rows else {}
            enforce_bond = _abi_bool(sgate.get("enforce_guardian_spax_bond"), False)
            min_bond = int(sgate.get("min_guardian_spax_units", 0) or 0)

            l1_bonds: Dict[str, int] = {}
            if enforce_bond and min_bond > 0:
                try:
                    l1_rows = self._post(
                        "/v1/chain/get_table_rows",
                        {"json": True, "code": "spade.l1g", "scope": "spade.l1g", "table": "guardians", "limit": 100},
                        timeout=10.0,
                    ).get("rows", [])
                    for lr in l1_rows:
                        if int(lr.get("status", 1)) == 0 and int(lr.get("bond_spx", 0) or 0) > 0:
                            op = str(lr.get("operator_account") or "")
                            l1_bonds[op] = l1_bonds.get(op, 0) + int(lr.get("bond_spx", 0))
                except Exception:
                    pass

            now = self.now_sec()
            # Project any pending expired PENDING_VERIFY tickets (up to 8, matching on-chain
            # `tally_expired_pending_committees_internal(cfg, now, 8U)` executed on the first line
            # of `committkt3`/`committkt4`/`committkt5`) so off-chain share encryption always matches
            # the exact post-sweep `guardmeta` committee computed on-chain across exclusion boundaries.
            miss_cap = max(1, int(gcfg.get("miss_exclude_threshold", 3) or 3))
            excl_sec = int(gcfg.get("exclusion_cooldown_sec", 300) or 300)

            def _scaled_cooldown_sec(consecutive_misses: int) -> int:
                excess = max(0, int(consecutive_misses) - miss_cap)
                if excess >= 9:
                    scaled = min(max_excl_sec, 24 * excl_sec)
                elif excess >= 3:
                    scaled = min(max_excl_sec, 6 * excl_sec)
                else:
                    scaled = excl_sec
                return min(604800, scaled)

            gmeta = {k: dict(v) for k, v in gmeta.items()}
            try:
                pend_rows = self.list_pending_tickets()
                expired_pend = []
                for pr in pend_rows[:64]:
                    c_at = parse_deadline(pr.get("committed_at"))
                    if c_at > 0 and now > c_at + 30:
                        expired_pend.append(pr)
                        if len(expired_pend) >= 8:
                            break
                for pr in expired_pend:
                    tid_p = int(pr.get("ticket_id", 0) or 0)
                    tc_rows = self._table("tktcommittee", limit=1, lower=tid_p, upper=tid_p)
                    if not tc_rows or _abi_bool(tc_rows[0].get("misses_tallied"), False):
                        continue
                    acked_set = {str(a) for a in (pr.get("acked_guardians") or pr.get("guardian_acks") or [])}
                    for cg in (tc_rows[0].get("committee") or []):
                        cg_s = str(cg or "")
                        if not cg_s or cg_s in acked_set:
                            continue
                        gm_row = gmeta.setdefault(
                            cg_s,
                            {"guardian": cg_s, "operator_group_id": cg_s, "active": 1, "consecutive_missed_acks": 0, "auto_excluded": 0, "excluded_until": 0},
                        )
                        cur_m = min(255, int(gm_row.get("consecutive_missed_acks", 0) or 0) + 1)
                        gm_row["consecutive_missed_acks"] = cur_m
                        if cur_m >= miss_cap:
                            cd_sec = _scaled_cooldown_sec(cur_m)
                            gm_row["auto_excluded"] = 1
                            gm_row["excluded_until"] = max(parse_deadline(gm_row.get("excluded_until")), now + cd_sec)
            except Exception:
                pass

            live_cands: List[Tuple[str, str]] = []
            excl_fb: List[Tuple[str, str]] = []
            for g in all_vals:
                if require_vkey and g not in vkeys:
                    continue
                if enforce_bond and min_bond > 0 and g not in (str(cfg.get("admin_account", "")), str(cfg.get("verifier_account", "")), self.contract):
                    tot_b = l1_bonds.get(g, 0)
                    if tot_b < min_bond:
                        try:
                            v_rows = self._post(
                                "/v1/chain/get_table_rows",
                                {"json": True, "code": "eosio", "scope": "eosio", "table": "voters", "lower_bound": g, "upper_bound": g, "limit": 1},
                                timeout=10.0,
                            ).get("rows", [])
                            if v_rows and str(v_rows[0].get("owner", "")) == g:
                                tot_b += max(0, int(v_rows[0].get("staked", 0) or 0))
                        except Exception:
                            pass
                    if tot_b < min_bond:
                        continue
                gm = gmeta.get(g) or {}
                if gm and not _abi_bool(gm.get("active"), True):
                    continue
                grp = str(gm.get("operator_group_id") or g)
                is_excl = _abi_bool(gm.get("auto_excluded"), False) and now < parse_deadline(gm.get("excluded_until"))
                if not is_excl:
                    live_cands.append((g, grp))
                else:
                    excl_fb.append((g, grp))

            return select_ticket_committee_py(
                chain_id_32b=self.chain_id_bytes(),
                current_epoch_id=current_epoch_id,
                generator=generator,
                chip_id=chip_id,
                seq_num=seq_num,
                live_candidates=live_cands,
                excluded_fallback=excl_fb,
                threshold_t=threshold_t,
                committee_size_n=committee_size_n,
                max_per_operator_group=max_per_group,
                use_v2=eff_v2,
                next_ticket_seq=next_ticket_seq,
                generator_group=gen_grp,
                exclude_own_group=excl_own,
            )
        except Exception as exc:
            log.warning("select_ticket_committee_for_commit fallback to full validators list: %s", exc)
            return all_vals
