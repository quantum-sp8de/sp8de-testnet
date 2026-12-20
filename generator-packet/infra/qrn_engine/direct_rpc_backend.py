#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Direct-RPC chain backend for the generator ticket service — pure-python, no cleos,
no keosd. Exists because hardware generator hosts (qbot: Ubuntu 20.04, python 3.8)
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
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

log = logging.getLogger("sp8de.direct_rpc_backend")


class DirectRpcChainBackend:
    """ChainBackend interface implemented over raw chain RPC. key32 never leaves memory;
    nothing key-shaped touches argv, env, logs, or disk."""

    def __init__(self, rpc_url: str, key32: Optional[bytes] = None, contract: str = "qrandom.para",
                 ssl_context: Any = None, scan_pages: int = 10, scan_page_size: int = 200,
                 pq_seed32: Optional[bytes] = None,
                 keosd_url: Optional[str] = None, k1_pubkey: Optional[str] = None,
                 allowed_chain_id: Optional[str] = None) -> None:
        # Two K1 custody modes, exactly one required:
        #  - key32 in memory (hardware hosts without keosd — qbot/quantra streamers)
        #  - keosd_url + k1_pubkey: key never leaves keosd; the K1 signature is requested
        #    over loopback HTTP exactly like the cleos path did (fleet services).
        if key32 is None and not (keosd_url and k1_pubkey):
            raise ValueError("either key32 or (keosd_url + k1_pubkey) is required")
        self.rpc = rpc_url
        self.contract = contract
        self._key32 = key32
        self._keosd_url = keosd_url
        self._k1_pubkey = k1_pubkey
        self.ssl_context = ssl_context
        self.scan_pages = int(scan_pages)
        self.scan_page_size = int(scan_page_size)
        self._chain_id_cache: bytes = b""
        # None means the fail-closed canonical-production default inside push_hybrid; an
        # explicit value is a deliberate devnet-validation act, never a config accident.
        self._allowed_chain_id = allowed_chain_id
        self._pq_signer = None
        if pq_seed32 is not None:
            from infra.testnet.hybrid_pq_signing import make_pq_signer
            _pub, self._pq_signer = make_pq_signer(pq_seed32)

    # ------------------------------------------------------------------ primitives

    def _post(self, path: str, payload: Dict[str, Any], timeout: float = 20.0) -> Dict[str, Any]:
        from infra.testnet.antelope_tx_signer import rpc_post
        return rpc_post(self.rpc, path, payload, timeout=timeout, ssl_context=self.ssl_context)

    def _table(self, table: str, limit: int = 100, lower: Any = 0, scope: Optional[str] = None) -> List[Dict[str, Any]]:
        rows = self._post("/v1/chain/get_table_rows", {
            "json": True, "code": self.contract, "scope": scope or self.contract,
            "table": table, "limit": int(limit),
            **({"lower_bound": str(lower)} if lower else {}),
        }, timeout=20.0).get("rows", [])
        return rows

    def _pack_action(self, action: str, action_data: Dict[str, Any]) -> bytes:
        # Local packing, oracle-verified byte-exact against cleos pack_action_data —
        # NOT abi_json_to_bin: the public observers do not serve that endpoint at all
        # (404 Unknown Endpoint, verified 2026-12-15). cleos never noticed because it
        # too serializes locally.
        from infra.qrn_engine.ticket_action_packer import (
            pack_committicket, pack_revealticket, pack_ackticket, pack_assignbeacon, pack_prune,
            pack_pruneqc51, pack_committicket3, pack_committkt3, pack_setvalkey, pack_recovticket,
        )
        packer = {
            "committicket": pack_committicket,
            "committicket3": pack_committicket3,
            "committkt3": pack_committkt3,
            "setvalkey": pack_setvalkey,
            "revealticket": pack_revealticket,
            "ackticket": pack_ackticket,
            "recovticket": pack_recovticket,
            "assignbeacon": pack_assignbeacon,
            "drawbeacon": pack_assignbeacon,  # identical ABI layout
            "prunetickets": pack_prune,
            "prunebeacons": pack_prune,
            "prunepool": pack_prune,
            "pruneresults": pack_prune,
            "pruneqc51": pack_pruneqc51,
        }[action]
        return packer(action_data)

    def _push_action(self, action: str, action_data: Dict[str, Any], actor: str) -> Tuple[bool, str]:
        try:
            packed = self._pack_action(action, action_data)
            if self._key32 is not None:
                from infra.testnet.antelope_tx_signer import sign_and_push_action
                res = sign_and_push_action(
                    rpc_url=self.rpc,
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
                return True, str(res.get("transaction_id", ""))
            # keosd custody mode: K1 signature from loopback keosd, ML-DSA co-signature
            # from the local seed — the key itself is never in this process.
            from infra.testnet.hybrid_account_push import push_hybrid
            kw = {}
            if self._allowed_chain_id is not None:
                kw["allowed_chain_id"] = self._allowed_chain_id
            status, res = push_hybrid(
                self.rpc, self._keosd_url,
                [(self.contract, action, actor, "active", packed)],
                [self._k1_pubkey], self._pq_signer, timeout=30.0, **kw,
            )
            if status in (200, 202) and isinstance(res, dict) and res.get("transaction_id"):
                return True, str(res["transaction_id"])
            return False, f"push status={status}: {str(res)[:300]}"
        except Exception as exc:
            return False, str(exc)[:400]

    # ------------------------------------------------------------------ interface

    def now_sec(self) -> int:
        info = self._post("/v1/chain/get_info", {}, timeout=10.0)
        head_time = str(info.get("head_block_time", ""))
        from datetime import datetime, timezone
        try:
            return int(datetime.fromisoformat(head_time.replace("Z", "+00:00")).timestamp())
        except Exception:
            return int(time.time())

    def chain_id_bytes(self) -> bytes:
        if not self._chain_id_cache:
            info = self._post("/v1/chain/get_info", {}, timeout=10.0)
            self._chain_id_cache = bytes.fromhex(str(info["chain_id"]))
        return self._chain_id_cache

    def list_validators(self) -> List[str]:
        from infra.cyber_sdk.pqc_ratchet_ring import eosio_name_to_u64
        rows = self._table("validators", limit=100)
        return [str(r["producer"]) for r in sorted(rows, key=lambda r: eosio_name_to_u64(str(r["producer"])))]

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

    def push_recovticket(self, submitter: str, context_id: int, ticket_id: int,
                         threshold_shares: list) -> Tuple[bool, str]:
        return self._push_action("recovticket", {
            "submitter": submitter, "context_id": int(context_id), "ticket_id": int(ticket_id),
            "threshold_shares": list(threshold_shares),
        }, submitter)

    def push_ackticket(self, guardian: str, ticket_id: int) -> Tuple[bool, str]:
        return self._push_action("ackticket", {"guardian": guardian, "ticket_id": ticket_id}, guardian)

    # ------------------------------------------------------------------ crank interface

    def quarantined_generators(self) -> set:
        try:
            return {str(r["owner"]) for r in self._table("generators", limit=100) if r.get("quarantined")}
        except Exception:
            return set()

    def credits_balance(self, account: str) -> int:
        total = 0
        for table, field in (("credits", "balance_credits"), ("promocreds", "promo_balance_credits")):
            try:
                for r in self._table(table, limit=200):
                    if str(r.get("owner", "")) == account:
                        total += int(r.get(field, 0))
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

    def list_pendbeacons(self, caller: str) -> List[Dict[str, Any]]:
        # pendbeacons is scoped per-caller by contract design (QRNG-06 anti-squatting)
        try:
            return self._table("pendbeacons", limit=100, scope=caller)
        except Exception:
            return []

    # ------------------------------------------------------------------ prune interface

    def push_action(self, action: str, action_data: Dict[str, Any], actor: str) -> Tuple[bool, str]:
        """Public generic push for services that know their action data shape (prune)."""
        return self._push_action(action, action_data, actor)

    def push_prune(self, action: str, caller: str, max_rows: int) -> Tuple[bool, str]:
        data = {"caller": caller, "max_rows": max_rows} if action != "pruneqc51" else {"max_rows": max_rows}
        return self._push_action(action, data, caller)
