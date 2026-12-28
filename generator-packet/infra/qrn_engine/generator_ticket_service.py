# SPDX-License-Identifier: Apache-2.0
"""Generator ticket-mode service — the production-shaped daemon a QCicada operator runs
(phase 2.0.2 of the Move 2 ratchet-adoption plan).

One process per (generator account, chip). Two duties, both continuous:

  1. PIPELINE DEPTH — keep `target_depth` of own unexpired tickets in flight (PENDING_VERIFY
     or AVAILABLE and unbound). Tickets have a 1h availability TTL and beacons consume them
     3-at-a-time, so entropy contribution is a continuous process, not a one-time event.
  2. REVEAL DUTY — watch own tickets; the moment one flips to COMMITTED (beacon-bound by an
     assignbeacon), reveal it with the persisted seed well inside the reveal_deadline.
     Non-reveal past deadline means threshold recovery, generator slashing, and quarantine —
     the daemon's honest-refusal invariant is the mirror of the guardian's: never miss a
     reveal it can perform, never reveal anything but the exact persisted seed.

Custody and sequencing rules (all learned the hard way on devnet, 2026-12-14):
  - Seeds are written-ahead keyed by commit_hash BEFORE the commit push — never keyed by
    predicted ticket_id (unknowable at commit time) and never after the push (crash window).
  - seq_num is strictly monotonic per chip forever: resume from max(chain high-water mark,
    persisted counter). Wall-time-derived seq is accidental safety.
  - Concurrent-committer context collision: shares encrypt with context_id = predicted
    ticket_id; two commits in the same block brick one ticket. The daemon handles this by
    self-checking after inclusion: if its ticket's shares fail committee decryption the
    ticket dies un-acked and the depth loop simply commits again — fail-closed and
    self-healing. The collision rate is bounded by commit cadence vs block time; the proper
    fix (bind context to commit_hash) is a contract change tracked outside this service.
"""

from __future__ import annotations

import collections
import dataclasses
import hashlib
import json
import logging
import os
import pathlib
import secrets
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Sequence, Tuple

from infra.qrn_engine.ticket_commit_builder import build_ticket_commit

log = logging.getLogger("sp8de.generator_ticket_service")

STATUS = {
    "AVAILABLE": 0,
    "COMMITTED": 1,
    "REVEALED": 2,
    "SLASHED_NONREVEAL": 3,
    "EXPIRED": 4,
    "PENDING_VERIFY": 5,
    "PROBATION_COMMITTED": 6,
    "PROBATION_VERIFIED": 7,
    "RECOVERED_VERIFIED": 8,
    "FAULT_UNVERIFIED": 9,
}
ACK_WINDOW_SEC = 10  # qrandom_paradice V2/V3 ack window after committicket/committkt3
V4_ACK_WINDOW_SEC = 30  # qrandom.para V4 (committkt4/committkt5) ack window
TICKET_ASSIGNED_REVEAL_TTL_SEC = 30  # V4 COMMITTED ticket reveal TTL after assignbeacon
# Speculative observer push -> WAN BP block inclusion -> observer table head round-trip
# typically takes 1.0-4.8 s (median ~2.4 s). Hold a just-revealed ticket out of re-reveal
# scans for 10.0 s (leaving 20 s of the 30 s V4 reveal window for automatic retry if a P2P
# transaction ever genuinely dropped in transit).
REVEAL_RECHECK_HOLD_SEC = 10.0
NEAR_DEADLINE_BYPASS_REM_SEC = 8
EMERGENCY_REVEAL_RETRY_COOLDOWN_SEC = 2.0
RECENT_REVEALS_KEEP_SEC = 300.0
REVEAL_STATS_LOG_INTERVAL_SEC = 300.0
COMMITTEE_HASH_DOMAIN = b"SP8DE_TKT_COMM_HASH_V1"


def _percentile(sorted_vals: Sequence[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    n = len(sorted_vals)
    if n == 1:
        return float(sorted_vals[0])
    pos = max(0.0, min(1.0, float(q))) * (n - 1)
    lo = int(pos)
    hi = min(lo + 1, n - 1)
    frac = pos - lo
    return float(sorted_vals[lo]) * (1.0 - frac) + float(sorted_vals[hi]) * frac


def compute_ticket_committee_hash(validators_ordered: Sequence[str]) -> str:
    """Compute hex SHA-256 of `SP8DE_TKT_COMM_HASH_V1 || pack_name(g_1) || ... || pack_name(g_n)`
    with guardians sorted by canonical Antelope `eosio::name` uint64 ascending."""
    from infra.testnet.antelope_tx_signer import pack_name

    sorted_committee = sorted(
        (str(g) for g in validators_ordered),
        key=lambda g: int.from_bytes(pack_name(g), "little"),
    )
    return hashlib.sha256(
        COMMITTEE_HASH_DOMAIN + b"".join(pack_name(g) for g in sorted_committee)
    ).hexdigest()


@dataclasses.dataclass
class ServiceConfig:
    generator_account: str
    chip_id: int
    device_priv_hex: str
    device_pub_r1: str
    workdir: pathlib.Path
    contract_account: str = "qrandom.para"
    threshold_t: int = 3
    target_depth: int = 2
    poll_sec: float = 1.0
    commit_cooldown_sec: float = 2.0
    ticket_format: str = "v2"  # "v3" -> ML-KEM + v3 commit; "v4" -> committkt4 + revealtkt2
    pq_seed32: bytes = b""     # ML-DSA account seed — V3/V4 backup-key derivation input


class SeedStore:
    """Write-ahead seed custody keyed by commit_hash — collision-immune, crash-safe."""

    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        root.mkdir(mode=0o700, parents=True, exist_ok=True)

    def put(self, commit_hash_hex: str, record: Dict[str, Any]) -> None:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        p = self.root / f"{commit_hash_hex}.json"
        tmp = self.root / f".{p.name}.{secrets.token_hex(6)}.tmp"
        raw = json.dumps(record, indent=1).encode("utf-8")
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(str(tmp), flags, 0o600)
        try:
            os.write(fd, raw)
            os.fsync(fd)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        os.close(fd)
        os.replace(tmp, p)
        if os.name == "posix":
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass

    def get(self, commit_hash_hex: str) -> Optional[Dict[str, Any]]:
        p = self.root / f"{commit_hash_hex}.json"
        return json.loads(p.read_text()) if p.exists() else None

    def prune_older_than(self, max_age_sec: float = 86400.0, *, now: Optional[float] = None) -> int:
        if not self.root.exists():
            return 0
        eff_now = float(time.time() if now is None else now)
        cutoff = eff_now - float(max_age_sec)
        pruned = 0
        for p in list(self.root.glob("*.json")) + list(self.root.glob("*.json.tmp")):
            try:
                ts = p.stat().st_mtime
                if p.suffix == ".json":
                    try:
                        rec = json.loads(p.read_text())
                        if isinstance(rec, dict) and rec.get("written_at") is not None:
                            ts = float(rec["written_at"])
                    except Exception:
                        pass
                if ts <= cutoff:
                    p.unlink()
                    pruned += 1
            except OSError:
                continue
        return pruned


class ChainBackend:
    """Abstracted so the service logic is VM-testable; the live implementation uses cleos."""

    def now_sec(self) -> int:  # pragma: no cover - interface
        raise NotImplementedError

    def chain_id_bytes(self) -> bytes:  # pragma: no cover
        raise NotImplementedError

    def list_validators(self) -> List[str]:  # pragma: no cover
        raise NotImplementedError

    def guardian_pubkeys(self) -> Dict[str, bytes]:  # pragma: no cover
        raise NotImplementedError

    def scan_tickets(self) -> List[Dict[str, Any]]:  # pragma: no cover
        raise NotImplementedError

    def generator_last_seq(self, generator: str) -> int:  # pragma: no cover
        raise NotImplementedError

    def next_ticket_id(self) -> int:  # pragma: no cover
        raise NotImplementedError

    def push_committicket(self, generator: str, action_data: Dict[str, Any]) -> Tuple[bool, str]:  # pragma: no cover
        raise NotImplementedError

    def push_revealticket(self, generator: str, ticket_id: int, seed_a0_hex: str) -> Tuple[bool, str]:  # pragma: no cover
        raise NotImplementedError


def parse_deadline(val: Any) -> int:
    if val in (None, "", 0):
        return 0
    if isinstance(val, (int, float)):
        return int(val)
    try:
        from datetime import datetime, timezone
        s = str(val)
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
            try:
                return int(datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp())
            except ValueError:
                continue
    except Exception:
        pass
    return 0


class GeneratorTicketService:
    def __init__(
        self,
        cfg: ServiceConfig,
        backend: ChainBackend,
        signer: Any,
        entropy_provider: Any = None,
        seq_allocator: Any = None,
        v4_frame_provider: Any = None,
    ) -> None:
        self.cfg = cfg
        self.backend = backend
        self.signer = signer  # DeviceSigner shape: sign_payload(bytes) -> r1 sig str
        # Optional hardware entropy injection: callable() -> (entropy_32b, frame_bytes).
        # The merged QCicada daemon feeds real stick frames here; None keeps the
        # software-entropy default (secrets.token_bytes) used by test/validation generators.
        # INVARIANT: a frame consumed as ticket entropy must never also enter the public
        # submitbatch stream — the ticket seed is secret until reveal, and submitbatch
        # frames are published on-chain immediately.
        self.entropy_provider = entropy_provider
        # Optional V4 dual-0x51 frame provider:
        # callable() -> (seed_frame_32b, seed_sig_64b, attest_frame_32b, attest_stick_sig_r1)
        self.v4_frame_provider = v4_frame_provider
        # Optional shared seq allocator (the merged daemon): when present, tickets allocate
        # seq through it instead of independent chain-hwm derivation. MANDATORY when any
        # other duty (submitbatch streaming) shares the generator's monotonic counter —
        # independent derivation collided on first contact (both duties allocated 182276,
        # 2026-12-15) because chain truth cannot update inside a single-process gap.
        self.seq_allocator = seq_allocator
        self.seeds = SeedStore(cfg.workdir / "seeds")
        self.state_path = cfg.workdir / "generator_state.json"
        self.state: Dict[str, Any] = json.loads(self.state_path.read_text()) if self.state_path.exists() else {}
        self._reveal_lock = threading.RLock()
        self._rpc_lock = threading.RLock()
        self._watcher_stop_evt = threading.Event()
        self._watcher_thread: Optional[threading.Thread] = None
        self._last_commit_wall = 0.0
        self._last_seed_prune_wall = 0.0
        self._pending_unrevealed_from_scan: Optional[int] = None
        self._pending_unrevealed_scan_mono = 0.0
        self._pending_unrevealed_scan_now_sec: Optional[int] = None
        self._recent_reveals: Dict[int, Tuple[float, int]] = {}  # ticket_id -> (monotonic_ts, push_block_num)
        self._last_emergency_retry_wall: Dict[int, float] = {}  # ticket_id -> monotonic_ts
        self._reveal_latencies_sec: Deque[float] = collections.deque(maxlen=512)
        self._reveal_push_ms: Deque[float] = collections.deque(maxlen=512)
        self._total_revealed = 0
        self._emergency_retries = 0
        self._last_reveal_stats_log_wall = time.monotonic()
        # randomized commit gate: co-deployed generators boot in lockstep and would
        # otherwise collide forever. secrets below (not random) — already imported,
        # and uniformity is all we need.
        self._next_commit_earliest = time.time() + self._jittered_cooldown()

    # -- fast background reveal watcher (never touches USB serial session) ----------------

    def start_fast_reveal_watcher(self, interval_sec: float = 1.2) -> None:
        poll_sec = max(0.05, float(interval_sec))
        with self._reveal_lock:
            if self._watcher_thread is not None and self._watcher_thread.is_alive():
                return
            self._watcher_stop_evt.clear()
            t = threading.Thread(
                target=self._fast_reveal_watcher_loop,
                args=(poll_sec,),
                name=f"fast-reveal-{self.cfg.generator_account}",
                daemon=True,
            )
            self._watcher_thread = t
        t.start()
        log.info(
            "fast reveal watcher started for %s (interval=%.2fs)",
            self.cfg.generator_account,
            poll_sec,
        )

    def _fast_reveal_watcher_loop(self, poll_sec: float) -> None:
        while not self._watcher_stop_evt.is_set():
            try:
                self.process_reveals()
            except Exception:
                log.exception("fast reveal watcher error — continuing")
            if self._watcher_stop_evt.wait(timeout=poll_sec):
                break

    def stop_fast_reveal_watcher(self, timeout_sec: float = 5.0) -> None:
        self._watcher_stop_evt.set()
        t = self._watcher_thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=max(0.1, float(timeout_sec)))
        with self._reveal_lock:
            if self._watcher_thread is t:
                self._watcher_thread = None

    # -- state persistence (best-effort: chain high-water mark is authoritative) ---------

    def _persist_state(self) -> None:
        try:
            tmp = self.state_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(self.state, indent=1))
            tmp.replace(self.state_path)
        except OSError as exc:
            log.warning("state persist failed (%s); chain hwm remains authoritative", exc)

    # -- reveal duty ---------------------------------------------------------------------

    def _scan_by_statuses(self, statuses: Tuple[int, ...]) -> List[Dict[str, Any]]:
        fn = getattr(self.backend, "scan_open_tickets", None)
        with self._rpc_lock:
            if callable(fn):
                return fn(statuses)
            rows = self.backend.scan_tickets()
        allow = set(statuses)
        return [r for r in rows if int(r.get("status", -1)) in allow]

    def _ack_window_sec(self) -> int:
        return V4_ACK_WINDOW_SEC if str(getattr(self.cfg, "ticket_format", "v2")).lower() == "v4" else ACK_WINDOW_SEC

    def _reveal_statuses(self) -> Tuple[int, ...]:
        ticket_fmt = str(getattr(self.cfg, "ticket_format", "v2")).lower()
        if ticket_fmt == "v4":
            return (STATUS["COMMITTED"], STATUS["PROBATION_COMMITTED"])
        return (STATUS["COMMITTED"],)

    def _recently_revealed(
        self,
        ticket_id: int,
        *,
        now_sec: Optional[int] = None,
        deadline_sec: int = 0,
    ) -> bool:
        tid = int(ticket_id)
        with self._reveal_lock:
            rec = self._recent_reveals.get(tid)
            if rec is None:
                return False
            now_m = time.monotonic()
            rev_ts, _bnum = rec
            if (now_m - rev_ts) >= REVEAL_RECHECK_HOLD_SEC:
                return False
            if (
                deadline_sec > 0
                and now_sec is not None
                and (deadline_sec - now_sec) <= NEAR_DEADLINE_BYPASS_REM_SEC
            ):
                last_emerg = self._last_emergency_retry_wall.get(tid)
                if last_emerg is None or (now_m - last_emerg) >= EMERGENCY_REVEAL_RETRY_COOLDOWN_SEC:
                    return False
            return True

    def _prune_recent_reveals(self) -> None:
        with self._reveal_lock:
            now_m = time.monotonic()
            stale = [tid for tid, (rev_ts, _bnum) in self._recent_reveals.items() if (now_m - rev_ts) > RECENT_REVEALS_KEEP_SEC]
            for tid in stale:
                del self._recent_reveals[tid]
            stale_emerg = [
                tid for tid, ts in self._last_emergency_retry_wall.items()
                if (now_m - ts) > RECENT_REVEALS_KEEP_SEC
            ]
            for tid in stale_emerg:
                del self._last_emergency_retry_wall[tid]

    def get_reveal_stats(self) -> Dict[str, Any]:
        with self._reveal_lock:
            vals = sorted(self._reveal_latencies_sec)
            push_vals = sorted(self._reveal_push_ms)
            count = len(vals)
            p50_sec = _percentile(vals, 0.50)
            p99_sec = _percentile(vals, 0.99)
            max_sec = float(vals[-1]) if vals else 0.0
            push_p50_ms = _percentile(push_vals, 0.50)
            push_p99_ms = _percentile(push_vals, 0.99)
            push_max_ms = float(push_vals[-1]) if push_vals else 0.0
            return {
                "count": count,
                "total_revealed": int(self._total_revealed),
                "p50": p50_sec,
                "p99": p99_sec,
                "max": max_sec,
                "p50_sec": p50_sec,
                "p99_sec": p99_sec,
                "max_sec": max_sec,
                "push_p50_ms": push_p50_ms,
                "push_p99_ms": push_p99_ms,
                "push_max_ms": push_max_ms,
                "emergency_retries": int(self._emergency_retries),
            }

    def _maybe_log_reveal_stats(self, *, now_mono: Optional[float] = None) -> None:
        eff_now = time.monotonic() if now_mono is None else float(now_mono)
        with self._reveal_lock:
            if (eff_now - self._last_reveal_stats_log_wall) < REVEAL_STATS_LOG_INTERVAL_SEC:
                return
            self._last_reveal_stats_log_wall = eff_now
            stats = self.get_reveal_stats()
        log.info(
            "reveal_stats count=%d p50=%.2fs p99=%.2fs max=%.2fs emergency_retries=%d",
            stats["count"],
            stats["p50_sec"],
            stats["p99_sec"],
            stats["max_sec"],
            stats["emergency_retries"],
        )

    def process_reveals(self) -> List[int]:
        with self._reveal_lock:
            self._prune_recent_reveals()
            revealed: List[int] = []
            unrevealed = 0
            with self._rpc_lock:
                now = self.backend.now_sec()
            ticket_fmt = str(getattr(self.cfg, "ticket_format", "v2")).lower()
            reveal_statuses = self._reveal_statuses()
            for row in self._scan_by_statuses(reveal_statuses):
                if str(row.get("generator_account", "")) != self.cfg.generator_account:
                    continue
                if int(row.get("status", -1)) not in reveal_statuses:
                    continue
                tid = int(row.get("ticket_id", -1))
                deadline = parse_deadline(row.get("reveal_deadline"))
                if deadline and now >= deadline:
                    if tid not in self._recent_reveals:
                        log.warning(
                            "ticket %s past reveal_deadline without our reveal — recovery will slash us",
                            row.get("ticket_id"),
                        )
                    continue
                if self._recently_revealed(tid, now_sec=now, deadline_sec=deadline):
                    continue  # our reveal was accepted; table read is still catching up to produced block
                detect_mono = time.monotonic()
                prev_rev = self._recent_reveals.get(tid)
                is_near_deadline = bool(deadline > 0 and (deadline - now) <= NEAR_DEADLINE_BYPASS_REM_SEC)
                was_emergency_bypass = bool(
                    prev_rev is not None
                    and (detect_mono - prev_rev[0]) < REVEAL_RECHECK_HOLD_SEC
                    and is_near_deadline
                )
                ch = str(row.get("commit_hash", ""))
                rec = self.seeds.get(ch)
                if not rec:
                    # the honest-refusal invariant: never invent, recompute, or guess a seed;
                    # a missing seed means this commit was never ours to reveal
                    unrevealed += 1
                    log.error(
                        "ticket %s COMMITTED but no seed record for hash %s — cannot reveal",
                        row.get("ticket_id"),
                        ch[:12],
                    )
                    continue
                seed_v4_hex = str(rec.get("seed_qc51_96b_hex") or "").strip()
                if not seed_v4_hex and ticket_fmt == "v4":
                    cand = str(rec.get("seed_a0_le_hex") or "").strip()
                    if len(cand) == 192:
                        seed_v4_hex = cand
                with self._rpc_lock:
                    if seed_v4_hex and hasattr(self.backend, "push_revealtkt2"):
                        ok, info = self.backend.push_revealtkt2(self.cfg.generator_account, tid, seed_v4_hex)
                    else:
                        seed_hex = seed_v4_hex or str(rec["seed_a0_le_hex"])
                        ok, info = self.backend.push_revealticket(self.cfg.generator_account, tid, seed_hex)
                    write_bnum = int(getattr(self.backend, "last_push_block_num", 0) or 0)
                done_mono = time.monotonic()
                push_ms = max(0.0, (done_mono - detect_mono) * 1000.0)
                if was_emergency_bypass:
                    self._last_emergency_retry_wall[tid] = done_mono
                    self._emergency_retries += 1
                elif is_near_deadline and ok:
                    self._last_emergency_retry_wall[tid] = done_mono
                if ok:
                    self._recent_reveals[tid] = (done_mono, write_bnum)
                    revealed.append(tid)
                    raw_assigned = parse_deadline(row.get("assigned_at"))
                    if raw_assigned > 0:
                        assigned_at_est = raw_assigned
                        latency_sec = max(0.0, float(now - assigned_at_est))
                    elif deadline > 0:
                        assigned_at_est = deadline - TICKET_ASSIGNED_REVEAL_TTL_SEC
                        latency_sec = max(0.0, float(now - assigned_at_est))
                    else:
                        latency_sec = 0.0
                    rem_ttl = max(0, int(deadline - now)) if deadline > 0 else 0
                    self._reveal_latencies_sec.append(latency_sec)
                    self._reveal_push_ms.append(push_ms)
                    self._total_revealed += 1
                    log.info(
                        "revealed ticket %s (chain_latency=%.2fs, push_ms=%.0fms, rem_ttl=%ds)",
                        tid,
                        latency_sec,
                        push_ms,
                        rem_ttl,
                    )
                elif tid in self._recent_reveals and "must be COMMITTED" in str(info):
                    self._recent_reveals[tid] = (done_mono, write_bnum)
                    if is_near_deadline:
                        self._last_emergency_retry_wall[tid] = done_mono
                    log.info("ticket %s already revealed on-chain (stale read); not counted as pending", tid)
                else:
                    unrevealed += 1
                    log.error("reveal of ticket %s rejected: %s", tid, info[:200])
            self._pending_unrevealed_from_scan = unrevealed
            self._pending_unrevealed_scan_mono = time.monotonic()
            self._pending_unrevealed_scan_now_sec = now
            self._maybe_log_reveal_stats()
            return revealed

    # -- pipeline depth ------------------------------------------------------------------

    def own_open_tickets(self) -> List[Dict[str, Any]]:
        with self._rpc_lock:
            now = self.backend.now_sec()
        ack_window = self._ack_window_sec()
        out = []
        for row in self._scan_by_statuses((STATUS["PENDING_VERIFY"], STATUS["AVAILABLE"])):
            if str(row.get("generator_account", "")) != self.cfg.generator_account:
                continue
            st = int(row.get("status", -1))
            if st == STATUS["PENDING_VERIFY"]:
                # a PENDING_VERIFY ticket whose ack window has passed is DEAD — table rows
                # never self-mutate, so without this check collision-killed tickets would
                # count as inventory forever and the service would silently stop committing
                committed = parse_deadline(row.get("committed_at"))
                if committed and now <= committed + ack_window:
                    out.append(row)
            elif st == STATUS["AVAILABLE"] and int(row.get("context_id", 0)) == 0 and not row.get("beacon_consumed"):
                deadline = parse_deadline(row.get("reveal_deadline"))
                if not deadline or now <= deadline:
                    out.append(row)
        return out

    def _jittered_cooldown(self) -> float:
        base = float(self.cfg.commit_cooldown_sec)
        # [1.0x, 3.0x) uniform — wide enough that two same-cadence generators decorrelate,
        # narrow enough that pipeline depth recovery stays quick
        return base * (1.0 + 2.0 * (int.from_bytes(secrets.token_bytes(2), "big") / 65536.0))

    def has_pending_reveal_obligations(self) -> bool:
        """Return True if any live COMMITTED or PROBATION_COMMITTED ticket owned by this generator awaits reveal."""
        with self._reveal_lock:
            self._prune_recent_reveals()
            with self._rpc_lock:
                now = self.backend.now_sec()
            if (
                self._pending_unrevealed_from_scan is not None
                and self._pending_unrevealed_scan_now_sec == now
                and (time.monotonic() - self._pending_unrevealed_scan_mono) < 0.5
            ):
                pending = self._pending_unrevealed_from_scan > 0
                self._pending_unrevealed_from_scan = None
                return pending
            self._pending_unrevealed_from_scan = None
            reveal_statuses = self._reveal_statuses()
            for row in self._scan_by_statuses(reveal_statuses):
                if str(row.get("generator_account", "")) != self.cfg.generator_account:
                    continue
                if int(row.get("status", -1)) not in reveal_statuses:
                    continue
                tid = int(row.get("ticket_id", -1))
                deadline = parse_deadline(row.get("reveal_deadline"))
                if deadline and now >= deadline:
                    continue
                if self._recently_revealed(tid, now_sec=now, deadline_sec=deadline):
                    continue
                return True
            return False

    def maintain_depth(self) -> Optional[int]:
        if self.has_pending_reveal_obligations():
            log.warning("deferring new ticket commit while COMMITTED reveal obligations remain pending")
            return None
        open_count = len(self.own_open_tickets())
        if open_count >= self.cfg.target_depth:
            return None
        if time.time() < self._next_commit_earliest:
            return None

        seq_key = f"last_seq_chip{self.cfg.chip_id}"
        if self.seq_allocator is not None:
            # Shared allocator (MergedQrngDaemon) tracks generators.last_seq_num across both
            # submitbatch* and committicket* — no full tickets-table scan needed here.
            seq = self.seq_allocator.allocate()
        else:
            open_rows = self._scan_by_statuses((STATUS["AVAILABLE"], STATUS["COMMITTED"], STATUS["PENDING_VERIFY"]))
            chain_hwm = max(
                (int(r.get("seq_num", 0)) for r in open_rows if int(r.get("chip_id", -1)) == self.cfg.chip_id),
                default=0,
            )
            # The contract enforces seq_num > generators.last_seq_num across both batches and tickets.
            with self._rpc_lock:
                gen_hwm = self.backend.generator_last_seq(self.cfg.generator_account)
            seq = max(chain_hwm, gen_hwm, int(self.state.get(seq_key, 0))) + 1

        ticket_fmt = str(getattr(self.cfg, "ticket_format", "v2")).lower()
        v4_mode = ticket_fmt == "v4"
        v3_mode = ticket_fmt == "v3"
        supports_fn = getattr(self.backend, "supports_committkt5", None)
        use_tkt5 = bool(
            v4_mode
            and callable(supports_fn)
            and supports_fn()
            and hasattr(self.backend, "push_committkt5")
        )
        sel_comm_fn = getattr(self.backend, "select_ticket_committee_for_commit", None)
        with self._rpc_lock:
            if (v4_mode or v3_mode) and callable(sel_comm_fn):
                # Only `committkt5` runs `SP8DE_GUARD_COMM_V2` (`use_v2=True`) on-chain;
                # `committicket3`/`committkt3`/`committkt4` always run `SP8DE_GUARD_COMM_V1`
                # (`use_v2=False`), so Mode-1 `v3` sticks MUST pass `use_v2=False` even after
                # `supports_committkt5()` becomes True on-chain.
                try:
                    validators_ordered = sel_comm_fn(
                        self.cfg.generator_account, self.cfg.chip_id, seq, use_v2=use_tkt5
                    )
                except TypeError:
                    validators_ordered = sel_comm_fn(
                        self.cfg.generator_account, self.cfg.chip_id, seq
                    )
            else:
                validators_ordered = self.backend.list_validators()

        if use_tkt5:
            from infra.testnet.antelope_tx_signer import pack_name

            validators_ordered = sorted(
                (str(g) for g in validators_ordered),
                key=lambda g: int.from_bytes(pack_name(g), "little"),
            )

        if v4_mode:
            from infra.qrn_engine.ticket_commit_builder_v3 import build_ticket_commit_v4, derive_backup_key

            with self._rpc_lock:
                guardian_eks = self.backend.guardian_mlkem_keys()
            missing = [v for v in validators_ordered if v not in guardian_eks]
            if missing:
                log.error("validators missing on-chain ML-KEM keys (valkeys): %s — refusing to commit", missing)
                return None
            if self.v4_frame_provider is not None:
                v4_frames = self.v4_frame_provider()
            elif self.entropy_provider is not None:
                v4_frames = self.entropy_provider()
            else:
                raise RuntimeError("ticket_format='v4' requires v4_frame_provider or 4-tuple QCicada 0x51 entropy_provider")
            if isinstance(v4_frames, dict):
                seed_f = bytes(v4_frames["seed_frame_32b"])
                seed_sig64 = bytes(v4_frames["seed_sig_64b"])
                attest_f = bytes(v4_frames["attest_frame_32b"])
                attest_sig_r1 = str(v4_frames["attest_stick_sig_r1"])
            else:
                if len(v4_frames) != 4:
                    raise ValueError("V4 frame provider must yield (seed_frame_32b, seed_sig_64b, attest_frame_32b, attest_stick_sig_r1)")
                seed_f, seed_sig64, attest_f, attest_sig_r1 = v4_frames
                seed_f = bytes(seed_f)
                seed_sig64 = bytes(seed_sig64)
                attest_f = bytes(attest_f)
                attest_sig_r1 = str(attest_sig_r1)
            with self._rpc_lock:
                next_tid = self.backend.next_ticket_id()
                chain_id_32b = self.backend.chain_id_bytes()
            backup_key = derive_backup_key(self.cfg.pq_seed32) if self.cfg.pq_seed32 else b""
            mat = build_ticket_commit_v4(
                validators_ordered=validators_ordered,
                guardian_mlkem_eks=guardian_eks,
                chip_id=self.cfg.chip_id,
                ticket_seq=seq,
                seed_frame_32b=seed_f,
                seed_sig_64b=seed_sig64,
                attest_frame_32b=attest_f,
                attest_stick_sig_r1=attest_sig_r1,
                threshold_t=self.cfg.threshold_t,
                chain_id_32b=chain_id_32b,
                contract_account=self.cfg.contract_account,
                generator_account=self.cfg.generator_account,
                hw_signer=self.signer,
                backup_key_32b=backup_key,
            )
            ch_hex = mat.commit_hash_32b.hex()
            with self._reveal_lock:
                self.seeds.put(ch_hex, {
                    "commit_hash_hex": ch_hex,
                    "seed_qc51_96b_hex": mat.ticket_seed_a0_le.hex(),
                    "seed_a0_le_hex": mat.ticket_seed_a0_le.hex(),
                    "chip_id": self.cfg.chip_id,
                    "seq_num": seq,
                    "generator": self.cfg.generator_account,
                    "predicted_ticket_id": next_tid,
                    "written_at": time.time(),
                })
            if use_tkt5:
                comm_hash_hex = compute_ticket_committee_hash(validators_ordered)
                payload = {**mat.action_data, "committee_hash": comm_hash_hex}
                with self._rpc_lock:
                    ok, info = self.backend.push_committkt5(self.cfg.generator_account, payload)
            elif hasattr(self.backend, "push_committkt4"):
                with self._rpc_lock:
                    ok, info = self.backend.push_committkt4(self.cfg.generator_account, mat.action_data)
            else:
                with self._rpc_lock:
                    ok, info = self.backend.push_committicket3(self.cfg.generator_account, mat.action_data)
        else:
            frame_bytes = None
            if self.entropy_provider is not None:
                entropy, frame_bytes = self.entropy_provider()
            else:
                entropy = secrets.token_bytes(32)
            if v3_mode:
                from infra.qrn_engine.ticket_commit_builder_v3 import build_ticket_commit_v3, derive_backup_key

                with self._rpc_lock:
                    guardian_eks = self.backend.guardian_mlkem_keys()
                missing = [v for v in validators_ordered if v not in guardian_eks]
                if missing:
                    log.error("validators missing on-chain ML-KEM keys (valkeys): %s — refusing to commit", missing)
                    return None
            else:
                with self._rpc_lock:
                    guardian_pubs = self.backend.guardian_pubkeys()
            # read the counter LAST, immediately before the build+push — every chain read
            # above it is dead time in which a competing commit can invalidate the prediction
            # (measured 2026-12-15: 13-15% of commits produce unverifiable-share zombies)
            with self._rpc_lock:
                next_tid = self.backend.next_ticket_id()
                chain_id_32b = self.backend.chain_id_bytes()
            if v3_mode:
                backup_key = derive_backup_key(self.cfg.pq_seed32) if self.cfg.pq_seed32 else b""
                mat = build_ticket_commit_v3(
                    validators_ordered=validators_ordered,
                    guardian_mlkem_eks=guardian_eks,
                    ticket_id=next_tid,
                    chip_id=self.cfg.chip_id,
                    seq_num=seq,
                    entropy=entropy,
                    threshold_t=self.cfg.threshold_t,
                    chain_id_32b=chain_id_32b,
                    contract_account=self.cfg.contract_account,
                    generator_account=self.cfg.generator_account,
                    hw_signer=self.signer,
                    frame_bytes=frame_bytes,
                    backup_key_32b=backup_key,
                )
            else:
                mat = build_ticket_commit(
                    validators_ordered=validators_ordered,
                    guardian_ristretto_pubkeys=guardian_pubs,
                    ticket_id=next_tid,
                    chip_id=self.cfg.chip_id,
                    seq_num=seq,
                    entropy=entropy,
                    threshold_t=self.cfg.threshold_t,
                    chain_id_32b=chain_id_32b,
                    contract_account=self.cfg.contract_account,
                    generator_account=self.cfg.generator_account,
                    hw_signer=self.signer,
                    frame_bytes=frame_bytes,
                )
            ch_hex = mat.commit_hash_32b.hex()
            # write-ahead BEFORE the push — crash after push must not strand the reveal secret
            with self._reveal_lock:
                self.seeds.put(ch_hex, {
                    "commit_hash_hex": ch_hex,
                    "seed_a0_le_hex": mat.ticket_seed_a0_le.hex(),
                    "chip_id": self.cfg.chip_id,
                    "seq_num": seq,
                    "generator": self.cfg.generator_account,
                    "predicted_ticket_id": next_tid,
                    "written_at": time.time(),
                })
            with self._rpc_lock:
                if v3_mode:
                    ok, info = self.backend.push_committicket3(self.cfg.generator_account, mat.action_data)
                else:
                    ok, info = self.backend.push_committicket(self.cfg.generator_account, mat.action_data)
        self._last_commit_wall = time.time()
        self._next_commit_earliest = time.time() + self._jittered_cooldown()
        if ok:
            self.state[seq_key] = seq
            self._persist_state()
            log.info("committed seq %s (predicted ticket %s) — seed secured", seq, next_tid)
            return next_tid
        if self.seq_allocator is not None and hasattr(self.seq_allocator, "note_rejection"):
            self.seq_allocator.note_rejection()
        if "committee_hash mismatch" in str(info).lower():
            self._next_commit_earliest = 0.0
            log.warning(
                "commit seq %s hit committee_hash mismatch — resetting cooldown for immediate retry: %s",
                seq,
                str(info)[:200],
            )
            return None
        log.error("commit seq %s rejected: %s", seq, info[:200])
        return None

    # -- main loop -----------------------------------------------------------------------

    def tick(self) -> None:
        now_wall = time.monotonic()
        if self._last_seed_prune_wall == 0.0 or (now_wall - self._last_seed_prune_wall) >= 300.0:
            self._last_seed_prune_wall = now_wall
            try:
                with self._reveal_lock:
                    pruned = self.seeds.prune_older_than(86400)
                if pruned:
                    log.info("pruned %d expired seed file(s) older than 86400s", pruned)
            except Exception:
                log.warning("seed prune failed", exc_info=True)
        self.process_reveals()
        self.maintain_depth()

    def run_forever(self) -> None:  # pragma: no cover - integration shape
        log.info(
            "generator ticket-service up: %s chip %s target depth %s",
            self.cfg.generator_account, self.cfg.chip_id, self.cfg.target_depth,
        )
        while True:
            try:
                self.tick()
            except Exception:
                log.exception("tick error — service continues (self-healing loop)")
            time.sleep(self.cfg.poll_sec)


# ---------------------------------------------------------------------------
# Live cleos/keosd backend
# ---------------------------------------------------------------------------

class LiveChainBackend(ChainBackend):  # pragma: no cover - exercised on devnet, not in CI
    """cleos/keosd backend following the hardened patterns of the gate driver: windowed
    reads where possible, merged stdout/stderr error capture, correct Host handling left
    to cleos itself (it does not hit the Host-header validation that raw HTTP does)."""

    def __init__(self, rpc_url: str, wallet_url: str, contract: str = "qrandom.para") -> None:
        import subprocess as _sp
        self._sp = _sp
        self.rpc = rpc_url
        self.wallet = wallet_url
        self.contract = contract
        self._scan_floor = 1  # tail-chasing window: tickets are immutable once terminal

    def _cleos(self, args: List[str], timeout: float = 30.0, wallet: bool = False):
        base = ["cleos", "-u", self.rpc]
        if wallet:
            base += ["--wallet-url", self.wallet]
        return self._sp.run(base + args, capture_output=True, text=True, timeout=timeout)

    def _json(self, args: List[str], timeout: float = 30.0) -> Any:
        r = self._cleos(args, timeout=timeout)
        if r.returncode != 0:
            raise RuntimeError(f"cleos failed: {(r.stderr.strip() or r.stdout.strip())[:200]}")
        return json.loads(r.stdout)

    def now_sec(self) -> int:
        return int(time.time())

    def chain_id_bytes(self) -> bytes:
        return bytes.fromhex(self._json(["get", "info"])["chain_id"])

    def _table(self, table: str, limit: int = 100, lower: int = 0) -> List[Dict[str, Any]]:
        args = ["get", "table", self.contract, self.contract, table, "-l", str(limit)]
        if lower:
            args += ["-L", str(lower)]
        return self._json(args).get("rows", [])

    def scan_tickets(self) -> List[Dict[str, Any]]:
        # paginated tail-chase: ticket rows are fat (5 encrypted shares + 3 VSS commitments
        # + qvalues each) and a single 100-row read exceeds the nodeos 15ms ABI serialization
        # deadline on a loaded chain — discovered live on devnet 2026-12-14 when the whole
        # pipeline silently stalled on scan failures. Small pages, bounded page count, and a
        # floor that chases the tail (terminal rows are immutable).
        # no tail-chase floor: any forward-skipping window is topology-blind to slow duties —
        # a COMMITTED ticket awaiting reveal that falls behind the floor becomes invisible and
        # is never revealed (observed live on devnet 2026-12-14: bound ticket 96 stranded while
        # the service sat silent). Correctness beats scan cost here; the production answer is a
        # by-generator secondary index (cleos key typing pending), documented as a limitation.
        # Reverse newest-first pagination: the tickets table grows monotonically and
        # permanently (784 rows in the first hour of public-testnet operation) — an
        # ascending scan with a bounded page budget goes blind to NEW tickets exactly when
        # the table exceeds the budget, reveals stop, and the pipeline deadlocks. Newest-first
        # always covers open tickets; anything beyond the window is past every deadline and
        # terminal. Index-based reads remain the production path — this removes the ceiling.
        out: List[Dict[str, Any]] = []
        upper = 0
        for _ in range(40):  # hard bound: newest 800 rows/scan; index-based reads are the production path
            args = ["get", "table", self.contract, self.contract, "tickets", "-l", "20", "--reverse"]
            if upper:
                args += ["-U", str(upper)]
            rows = self._json(args).get("rows", [])
            if not rows:
                break
            out.extend(rows)
            smallest = min(int(r["ticket_id"]) for r in rows)
            if len(rows) < 20 or smallest <= 1:
                break
            upper = smallest - 1
        return out

    def generator_last_seq(self, generator: str) -> int:
        rows = self._table("generators", limit=1, lower=generator)
        for r in rows:
            if str(r.get("owner")) == generator:
                return int(r.get("last_seq_num", 0))
        return 0

    def list_validators(self) -> List[str]:
        from infra.cyber_sdk.pqc_ratchet_ring import eosio_name_to_u64
        return [str(r["producer"]) for r in sorted(self._table("validators"), key=lambda r: eosio_name_to_u64(str(r["producer"])))]

    def guardian_pubkeys(self) -> Dict[str, bytes]:
        # off-chain distribution channel (spec gap, documented in the ack-service evidence):
        # operator-provided file alongside the service config
        pk_path = pathlib.Path(os.environ.get("GUARDIAN_PUBKEYS_JSON", "/gate/guardians/pubkeys.json"))
        return {k: bytes.fromhex(v) for k, v in json.loads(pk_path.read_text()).items()}

    def next_ticket_id(self) -> int:
        rows = self._table("config", limit=5)
        return int((rows[0] if rows else {}).get("next_ticket_id", 1))

    def push_committicket(self, generator: str, action_data: Dict[str, Any]) -> Tuple[bool, str]:
        r = self._cleos(
            ["push", "action", self.contract, "committicket", json.dumps(action_data), "-p", f"{generator}@active", "-j"],
            timeout=40, wallet=True,
        )
        if r.returncode != 0:
            return False, (r.stderr.strip() or r.stdout.strip())[:400]
        try:
            return True, json.loads(r.stdout).get("transaction_id", "")
        except json.JSONDecodeError:
            return True, ""

    def push_revealticket(self, generator: str, ticket_id: int, seed_a0_hex: str) -> Tuple[bool, str]:
        data = {"generator": generator, "ticket_id": ticket_id, "ticket_seed_a0": seed_a0_hex}
        r = self._cleos(
            ["push", "action", self.contract, "revealticket", json.dumps(data), "-p", f"{generator}@active", "-j"],
            timeout=40, wallet=True,
        )
        if r.returncode != 0:
            return False, (r.stderr.strip() or r.stdout.strip())[:400]
        try:
            return True, json.loads(r.stdout).get("transaction_id", "")
        except json.JSONDecodeError:
            return True, ""


def main() -> int:  # pragma: no cover - integration entrypoint
    import argparse
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    args = ap.parse_args()
    cfg_raw = json.loads(pathlib.Path(args.config).read_text())
    cfg = ServiceConfig(
        generator_account=cfg_raw["generator_account"],
        chip_id=int(cfg_raw["chip_id"]),
        device_priv_hex=cfg_raw["device_priv_hex"],
        device_pub_r1=cfg_raw["device_pub_r1"],
        workdir=pathlib.Path(cfg_raw["workdir"]),
        target_depth=int(cfg_raw.get("target_depth", 2)),
        poll_sec=float(cfg_raw.get("poll_sec", 1.0)),
        ticket_format=str(cfg_raw.get("ticket_format", "v2")),
    )
    if cfg_raw.get("pq_seed_file"):
        # the V3 backup key derives from the ML-DSA seed — a configured pq_seed_file that
        # cannot be read must fail loud at boot, not silently commit unrecoverable tickets
        from infra.qrn_engine.hybrid_service_wiring import load_pq_seed_strict
        cfg.pq_seed32 = load_pq_seed_strict(pathlib.Path(cfg_raw["pq_seed_file"]))
    if cfg_raw.get("pq_seed_file"):
        from infra.qrn_engine.hybrid_service_wiring import make_direct_backend
        backend = make_direct_backend(cfg_raw, cfg.generator_account, contract=cfg.contract_account)
    else:
        backend = LiveChainBackend(cfg_raw["rpc_url"], cfg_raw["wallet_url"], cfg.contract_account)

    # single source of truth for the proven hw_sig path — do not inline invented variants
    from infra.devreg.hsm_signer import TicketDeviceSigner

    signer = TicketDeviceSigner(cfg.device_priv_hex, cfg.device_pub_r1)
    svc = GeneratorTicketService(cfg, backend, signer)
    svc.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
