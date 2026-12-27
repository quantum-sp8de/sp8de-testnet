# SPDX-License-Identifier: Apache-2.0
"""Recovery watch service — the committee-side automation for `recovticket`.

Why it exists: a generator that dies after its tickets are bound to a beacon never reveals,
and without recovery the beacon never draws, the tickets never resolve, and the generator
is never quarantined. The recovery path is validated (devnet chaos proof: reconstruction
byte-exact, slash + draw end-to-end) but nothing in production drives it. This daemon is
that driver — the missing liveness component between "cryptographically possible" and
"actually operated".

Each cycle:

  1. scan the newest ticket rows (reverse-paginated, bounded depth) for status COMMITTED
     rows whose reveal_deadline has elapsed in chain time — those are exactly the rows
     `recovticket` accepts.
  2. for each candidate, assemble threshold recovery shares: ML-KEM-decrypt the guardian
     shares with the committee keys, verify each against its on-chain hash commitment,
     Lagrange-reconstruct, and locally preverify the full commit digest — a rejection here
     is free, on-chain it is a burnt transaction, so anything failing preverification is
     logged loudly and never pushed.
  3. push `recovticket` as the submitter account, then confirm inclusion by re-reading
     chain state (speculative-inclusion hazard — push output is never evidence).

Honest custody boundary: this service decrypts guardian shares because today's deployment
custodies all five guardian keys in one fleet container — it matches the reality of the
current single-operator testnet. The federated end-state is guardian-contributed partial
decryptions, which requires a share-publication protocol that does not yet exist; when
guardians federate, this service must be replaced by that protocol, not merely reconfigured.

Config json (same shape as the other fleet services):
  {
    "rpc_url": "http://127.0.0.1:8899",
    "contract_account": "qrandom.para",
    "submitter_account": "qntvalguard1",       # MUST be a registered validator AND an active
                                                  # bonded guardian (recovticket enforces both)
    "keosd_url": "http://127.0.0.1:8901", "k1_pubkey": "EOS...",
    "pq_seed_file": "/secrets/validators/pqseeds/qntcrank1111.seed",
    "guardian_seed_dir": "/secrets/validators/pqseeds",
    "guardian_accounts": ["qntvalguard1", ...],   # informational; ordering is ALWAYS the
                                                  # on-chain validators-table primary order
    "crank_accounts": ["qntcrank1111"],           # assigner(s) whose pendbeacons scope is
                                                  # scanned for stuck contexts; defaults to
                                                  # the submitter account
    "poll_interval": 60, "scan_depth": 500, "max_recoveries_per_cycle": 4
  }
"""

from __future__ import annotations

from collections import OrderedDict
import dataclasses
import json
import logging
import pathlib
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger("sp8de.recovery_watch")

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
TERMINAL_RECOVERED_STATUSES = frozenset(
    {STATUS["SLASHED_NONREVEAL"], STATUS["RECOVERED_VERIFIED"], STATUS["FAULT_UNVERIFIED"]}
)
MAX_RECOVERY_POLL_INTERVAL_SEC = 2.0


def parse_deadline(val: Any) -> int:
    if val in (None, "", 0):
        return 0
    if isinstance(val, (int, float)):
        return int(val)
    if isinstance(val, str) and val.isdigit():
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


@dataclasses.dataclass
class RecoveryConfig:
    rpc_url: str
    submitter_account: str
    contract_account: str = "qrandom.para"
    keosd_url: str = ""
    k1_pubkey: str = ""
    pq_seed_file: str = ""
    guardian_seed_dir: str = ""
    poll_interval: float = 2.0
    scan_depth: int = 500
    max_recoveries_per_cycle: int = 4
    threshold_t: int = 3
    # assigner account(s) whose `pendbeacons` scope is scanned for stuck contexts —
    # the COMPLETE assigned-not-pruned index. Empty = the submitter account.
    crank_accounts: Optional[List[str]] = None
    # empty means the fail-closed canonical-production pin inside the signing path; an
    # explicit value is a deliberate devnet-validation act, never a config accident.
    allowed_chain_id: str = ""


class _BoundedOrderedIdLRU(OrderedDict):
    """Bounded `OrderedDict` LRU (`maxlen=8192`) supporting both dict and `.add()` membership."""

    def __init__(self, maxlen: int = 8192) -> None:
        super().__init__()
        self.maxlen = max(1, int(maxlen))

    def add(self, key: int) -> None:
        k = int(key)
        self[k] = True
        self.move_to_end(k)
        while len(self) > self.maxlen:
            self.popitem(last=False)


class RecoveryWatchService:
    def __init__(self, cfg: RecoveryConfig, backend) -> None:
        self.cfg = cfg
        self.backend = backend
        self._recovered: _BoundedOrderedIdLRU = _BoundedOrderedIdLRU(maxlen=8192)  # bounded LRU of ticket ids pushed this process lifetime
        self._gk: Optional[Dict[str, Tuple[bytes, bytes]]] = None

    # ------------------------------------------------------------------ chain reads

    def _scan_candidates(self) -> List[Dict[str, Any]]:
        """Complete detection via `pendbeacons` plus `bystatus` scan for `COMMITTED` (1) and `PROBATION_COMMITTED` (6).

        Every COMMITTED row is assign-bound (`pendbeacons`), while `PROBATION_COMMITTED` skips
        `pendbeacons` and goes straight to status 6 with a 30s reveal_deadline."""
        now = self.backend.now_sec()
        recoverable_statuses = (STATUS["COMMITTED"], STATUS["PROBATION_COMMITTED"])
        seen: set = set()
        out: List[Dict[str, Any]] = []
        for crank in self.cfg.crank_accounts or [self.cfg.submitter_account]:
            try:
                pend = self.backend.list_pendbeacons(crank)
            except Exception:
                continue
            for pb in pend:
                for tid in (pb.get("ticket_ids") or []):
                    try:
                        tid_i = int(tid)
                    except (TypeError, ValueError):
                        continue
                    if tid_i in seen:
                        continue
                    try:
                        row = self.backend.get_ticket(tid_i)
                    except Exception:
                        continue
                    if row is None:
                        continue
                    seen.add(tid_i)
                    if int(row.get("status", -1)) not in recoverable_statuses:
                        continue
                    if row.get("beacon_consumed"):
                        continue
                    dl = parse_deadline(row.get("reveal_deadline"))
                    if dl and now > dl:
                        out.append(row)

        scan_open_fn = getattr(self.backend, "scan_open_tickets", None)
        if callable(scan_open_fn):
            try:
                open_rows = scan_open_fn(recoverable_statuses)
            except Exception:
                open_rows = self.backend.scan_tickets()
        else:
            open_rows = self.backend.scan_tickets()

        for r in open_rows:
            try:
                if int(r.get("status", -1)) not in recoverable_statuses:
                    continue
                if r.get("beacon_consumed"):
                    continue
                if int(r["ticket_id"]) in seen:
                    continue
                dl = parse_deadline(r.get("reveal_deadline"))
                if dl and now > dl:
                    out.append(r)
            except Exception:
                continue
        return out

    def _validators_order(self) -> List[str]:
        # canonical primary-key iteration order — the exact binding the contract enforces
        return list(self.backend.list_validators())

    # ------------------------------------------------------------------ keys

    def _guardian_keys(self) -> Dict[str, Tuple[bytes, bytes]]:
        if self._gk is not None:
            return self._gk
        from infra.qrn_engine.pq_share_crypto import mlkem768_keypair_from_seed
        seed_dir = pathlib.Path(self.cfg.guardian_seed_dir)
        keys: Dict[str, Tuple[bytes, bytes]] = {}
        for v in self._validators_order():
            seed_path = seed_dir / f"{v}.mlkem.seed"
            if not seed_path.exists():
                log.warning("guardian ML-KEM seed not in local custody (external federated guardian): %s", seed_path.name)
                continue
            seed = seed_path.read_bytes()
            keys[v] = mlkem768_keypair_from_seed(seed)
            del seed
        if len(keys) < int(self.cfg.threshold_t):
            raise RuntimeError(f"insufficient guardian ML-KEM seeds in local custody ({len(keys)} < threshold_t={self.cfg.threshold_t})")
        self._gk = keys
        return keys

    # ------------------------------------------------------------------ recovery

    def _get_ticketmeta(self, ticket_id: int) -> Optional[Dict[str, Any]]:
        fn = getattr(self.backend, "get_ticketmeta", None)
        if callable(fn):
            try:
                return fn(ticket_id)
            except Exception:
                return None
        return None

    def _stick_pubkey_for_generator(self, generator: str) -> str:
        fn = getattr(self.backend, "gensticks_pubkeys", None)
        if callable(fn):
            try:
                return str(fn().get(generator) or "")
            except Exception:
                return ""
        return ""

    @staticmethod
    def _is_recovered_terminal(row: Optional[Dict[str, Any]]) -> bool:
        if not row:
            return False
        return int(row.get("status", -1)) in TERMINAL_RECOVERED_STATUSES

    def recover_one(self, row: Dict[str, Any]) -> bool:
        tid = int(row["ticket_id"])
        ctx = int(row.get("context_id") or 0)
        if tid in self._recovered:
            return True
        shares_raw = row.get("encrypted_shamir_shares") or []
        if not shares_raw:
            log.error("ticket %d: no shares on row — cannot recover, skipping", tid)
            return False
        first_len = len(bytes.fromhex(shares_raw[0])) if isinstance(shares_raw[0], str) else len(bytes(shares_raw[0]))
        ticket_meta = self._get_ticketmeta(tid)
        vals_for_ticket = self._validators_order()
        if len(shares_raw) != len(vals_for_ticket):
            get_comm_fn = getattr(self.backend, "get_ticket_committee", None)
            if callable(get_comm_fn):
                comm = get_comm_fn(tid)
                if comm and len(comm) == len(shares_raw):
                    vals_for_ticket = list(comm)

        from infra.qrn_engine.threshold_recovery_v3 import (
            assemble_recovery_shares_v3,
            assemble_recovery_shares_v4,
            get_ticket_format_ver,
            preverify_reconstruction_v3,
            preverify_reconstruction_v4,
        )

        fmt_ver = get_ticket_format_ver(row, ticket_meta)
        if fmt_ver == 4:
            if first_len != 1212:
                log.error("ticket %d: V4 ticket share size %d != 1212 — skipping", tid, first_len)
                return False
            try:
                blobs, seed_qc51_96b = assemble_recovery_shares_v4(
                    ticket_row=row,
                    validators_ordered=vals_for_ticket,
                    guardian_mlkem_keys=self._guardian_keys(),
                    threshold_t=self.cfg.threshold_t,
                )
            except Exception as exc:
                log.error("ticket %d: V4 share assembly FAILED (%s) — skipping, will retry next cycle", tid, exc)
                return False
            stick_pk = self._stick_pubkey_for_generator(str(row.get("generator_account") or ""))
            verdict_ok, verdict_label = preverify_reconstruction_v4(
                seed_qc51_96b,
                row,
                ticket_meta=ticket_meta,
                stick_pubkey_r1=stick_pk,
            )
            if not verdict_ok:
                log.warning(
                    "ticket %d: V4 %s detected (share_commitments valid, 96B seed_qc51_96b failed) — "
                    "pushing recovticket to slash 100%% bond & unblock pendbeacons",
                    tid,
                    verdict_label,
                )
        else:
            if first_len != 1148:
                log.error("ticket %d: share size %d is not V3 — legacy recovery is out of scope "
                          "for this service (post-cutover tickets are V3/V4)", tid, first_len)
                return False
            try:
                blobs, a0 = assemble_recovery_shares_v3(
                    ticket_row=row,
                    validators_ordered=vals_for_ticket,
                    guardian_mlkem_keys=self._guardian_keys(),
                    threshold_t=self.cfg.threshold_t,
                )
            except Exception as exc:
                log.error("ticket %d: share assembly FAILED (%s) — skipping, will retry next cycle", tid, exc)
                return False

            # Strict V3 gating: NEVER check seed_qc51_96b or push FAULT_UNVERIFIED on V3 committkt3!
            if not preverify_reconstruction_v3(a0, row):
                log.error("ticket %d: LOCAL PREVERIFICATION FAILED — reconstruction does not reproduce "
                          "the commit digest; refusing to push V3 recovticket", tid)
                return False
            verdict_label = "V3_SLASHED_NONREVEAL"

        hex_blobs = [b.hex() for b in blobs]
        ok, out = self.backend.push_recovticket(self.cfg.submitter_account, ctx, tid, hex_blobs)
        if not ok:
            # a benign cause: another submitter raced us and won — check state before alarm
            time.sleep(0.5)
            cur = self.backend.get_ticket(tid)
            if self._is_recovered_terminal(cur):
                log.info("ticket %d: already recovered by a raced submission — counted as done", tid)
                self._recovered.add(tid)
                return True
            log.error("ticket %d: recovticket push FAILED: %s", tid, str(out)[:300])
            return False

        # never trust the push — confirm inclusion in chain state (< 5s SLA)
        for _ in range(8):
            time.sleep(0.5)
            cur = self.backend.get_ticket(tid)
            if self._is_recovered_terminal(cur):
                log.info("ticket %d: %s confirmed on-chain (ctx %d) — beacon unblocked", tid, verdict_label, ctx)
                self._recovered.add(tid)
                return True
        log.error("ticket %d: push reported success but state never confirmed — speculative-inclusion "
                  "hazard; will retry next cycle", tid)
        return False

    # ------------------------------------------------------------------ loop

    def submitter_preflight(self) -> bool:
        """`recovticket` requires the submitter to be in `validators` (and a bonded guardian).
        A non-validator submitter fails every push silently and halts beacon supply on the
        first missed reveal (proven live 2026-12-27: 1,576 rejections, 71-min beacon stall)."""
        try:
            vals = set(self._validators_order())
        except Exception as exc:
            log.warning("submitter preflight skipped (validators read failed: %s)", exc)
            return True
        if self.cfg.submitter_account not in vals:
            log.critical(
                "RECOVERY DISABLED: submitter %s is not a registered validator/bonded guardian; "
                "every recovticket will be rejected and beacons will stall on the first missed reveal",
                self.cfg.submitter_account,
            )
            return False
        return True

    def run_forever(self) -> None:
        log.info("recovery watch up: submitter=%s poll=%.0fs scan_depth=%d",
                 self.cfg.submitter_account, self.cfg.poll_interval, self.cfg.scan_depth)
        self.submitter_preflight()
        while True:
            try:
                cands = self._scan_candidates()
                if cands:
                    log.info("%d overdue COMMITTED ticket(s) in scan window: %s",
                             len(cands), [int(r["ticket_id"]) for r in cands][:10])
                done = 0
                for row in cands:
                    if done >= self.cfg.max_recoveries_per_cycle:
                        break
                    if self.recover_one(row):
                        done += 1
            except Exception as exc:
                log.error("cycle error: %s", exc)
            time.sleep(self.cfg.poll_interval)


# ---------------------------------------------------------------------- wiring / CLI

def build_service_from_config(cfg_path: str) -> RecoveryWatchService:
    raw = json.loads(pathlib.Path(cfg_path).read_text())
    cfg = RecoveryConfig(
        rpc_url=raw["rpc_url"],
        submitter_account=raw["submitter_account"],
        contract_account=raw.get("contract_account", "qrandom.para"),
        keosd_url=raw.get("keosd_url", ""),
        k1_pubkey=raw.get("k1_pubkey", ""),
        pq_seed_file=raw.get("pq_seed_file", ""),
        guardian_seed_dir=raw.get("guardian_seed_dir", ""),
        poll_interval=min(MAX_RECOVERY_POLL_INTERVAL_SEC, max(0.25, float(raw.get("poll_interval", 2.0)))),
        scan_depth=int(raw.get("scan_depth", 500)),
        max_recoveries_per_cycle=int(raw.get("max_recoveries_per_cycle", 4)),
        threshold_t=int(raw.get("threshold_t", 3)),
        crank_accounts=[str(a) for a in raw.get("crank_accounts", [])] or None,
        allowed_chain_id=str(raw.get("allowed_chain_id", "")),
    )
    from infra.qrn_engine.hybrid_service_wiring import load_pq_seed_strict, _ensure_pq_lib_path
    _ensure_pq_lib_path()
    pq_seed = load_pq_seed_strict(cfg.pq_seed_file) if cfg.pq_seed_file else None

    from infra.qrn_engine.direct_rpc_backend import DirectRpcChainBackend
    backend = DirectRpcChainBackend(
        cfg.rpc_url,
        contract=cfg.contract_account,
        keosd_url=cfg.keosd_url or None,
        k1_pubkey=cfg.k1_pubkey or None,
        pq_seed32=pq_seed,
        allowed_chain_id=cfg.allowed_chain_id or None,
    )
    if pq_seed is not None:
        del pq_seed
    return RecoveryWatchService(cfg, backend)


def main(argv: List[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg_path = ""
    for i, a in enumerate(argv):
        if a == "--config" and i + 1 < len(argv):
            cfg_path = argv[i + 1]
    if not cfg_path:
        print("usage: python3 recovery_watch_service.py --config /conf/recovery-config.json", file=sys.stderr)
        return 2
    svc = build_service_from_config(cfg_path)
    svc.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
