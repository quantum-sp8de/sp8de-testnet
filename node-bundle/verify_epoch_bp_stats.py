#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only verifier for SP8DE Catalysis epoch block production & Dual-QC participation.

Allows any validator or auditor to independently reproduce the exact `(blocks_in_epoch,
qcs_signed_in_epoch, expected_qcs_in_epoch)` counters reported to `qrandom.para::syncbpstats2`
over any `[--start-block, --end-block]` range (or `--recent-blocks N`) against their own local
or public Quantelope Catalysis RPC endpoint.

Dual-QC Bitset Mapping (Quantelope Catalysis / Antelope Spring `boost::dynamic_bitset`):
  `/v1/chain/get_finalizer_info` lists `active_finalizer_policy.finalizers[0..N-1]`.
  In `/v1/chain/get_block`, `qc_extension.qc.active_policy_sig.{strong_votes,weak_votes}`
  is an N-character `'0'/'1'` string serialized MSB-to-LSB, so finalizer index `i` maps to
  character `bitstr[N - 1 - i]`.
"""
from __future__ import annotations

import argparse
import http.client
import json
import socket
import urllib.parse
from typing import Any, Dict, List, Optional, Sequence, Tuple


def parse_finalizer_names(finalizer_info: Dict[str, Any]) -> List[str]:
    policy = (finalizer_info or {}).get("active_finalizer_policy") or {}
    out: List[str] = []
    for fin in policy.get("finalizers") or []:
        desc = str((fin or {}).get("description") or "").strip()
        out.append(desc.split("|", 1)[0].strip())
    return out


def extract_qc_signers_from_block(blk: Dict[str, Any], fin_names: Sequence[str]) -> Tuple[bool, List[str]]:
    n = len(fin_names)
    if n == 0:
        return False, []
    qc_ext = blk.get("qc_extension")
    if not isinstance(qc_ext, dict):
        return False, []
    qc = qc_ext.get("qc")
    if not isinstance(qc, dict):
        return False, []
    act_sig = qc.get("active_policy_sig")
    if not isinstance(act_sig, dict):
        return False, []
    strong = str(act_sig.get("strong_votes") or "").strip()
    weak = str(act_sig.get("weak_votes") or "").strip()
    has_strong = len(strong) == n and set(strong) <= {"0", "1"}
    has_weak = len(weak) == n and set(weak) <= {"0", "1"}
    if not (has_strong or has_weak):
        return False, []
    signers: List[str] = []
    for i, bp in enumerate(fin_names):
        if not bp:
            continue
        pos = n - 1 - i
        if (has_strong and strong[pos] == "1") or (has_weak and weak[pos] == "1"):
            signers.append(bp)
    return True, signers


class KeepAliveRpc:
    def __init__(self, rpc_url: str, timeout: float = 15.0) -> None:
        p = urllib.parse.urlparse(rpc_url)
        self.scheme = p.scheme or "http"
        self.host = p.hostname or "localhost"
        self.port = p.port or (443 if self.scheme == "https" else 80)
        self.base_path = p.path.rstrip("/")
        # nodeos rejects IP-literal Host headers; send localhost:8888 when connecting via loopback IP
        h = "localhost" if self.host in ("127.0.0.1", "::1") else self.host
        self.host_header = f"{h}:{self.port}" if p.port else h
        self.timeout = timeout
        self._conn: Optional[http.client.HTTPConnection] = None

    def _connect(self) -> http.client.HTTPConnection:
        if self._conn is None:
            if self.scheme == "https":
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout)
            else:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            conn.connect()
            if conn.sock is not None:
                try:
                    conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
            self._conn = conn
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Host": self.host_header,
            "Content-Type": "application/json",
            "User-Agent": "SP8DE-Verifier/1.0",
            "Connection": "keep-alive",
        }
        for attempt in range(2):
            conn = self._connect()
            try:
                conn.request("POST", self.base_path + path, body=body, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                if resp.status >= 400:
                    raise RuntimeError(f"HTTP {resp.status} on {path}: {raw[:200]!r}")
                return json.loads(raw.decode("utf-8"))
            except Exception:
                self.close()
                if attempt == 1:
                    raise
        raise RuntimeError("unreachable")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Verify SP8DE Catalysis block production & Dual-QC participation over a block range")
    ap.add_argument("--rpc", default="http://localhost:8888", help="Local or public Quantelope RPC URL (default: http://localhost:8888)")
    ap.add_argument("--start-block", type=int, default=0, help="Inclusive start block number")
    ap.add_argument("--end-block", type=int, default=0, help="Inclusive end block number (default: current LIB)")
    ap.add_argument("--recent-blocks", type=int, default=200, help="Blocks before end-block when --start-block is omitted (default: 200)")
    args = ap.parse_args(argv)

    client = KeepAliveRpc(args.rpc)
    try:
        info = client.post("/v1/chain/get_info", {})
        lib = int(info.get("last_irreversible_block_num") or 0)
        end_b = int(args.end_block) if int(args.end_block) > 0 else lib
        start_b = int(args.start_block) if int(args.start_block) > 0 else max(1, end_b - max(1, int(args.recent_blocks)) + 1)
        if start_b > end_b:
            raise ValueError(f"start_block ({start_b}) > end_block ({end_b})")

        fin_info = client.post("/v1/chain/get_finalizer_info", {})
        fin_names = parse_finalizer_names(fin_info)

        blocks_by_bp: Dict[str, int] = {}
        qcs_by_bp: Dict[str, int] = {bp: 0 for bp in fin_names if bp}
        exp_by_bp: Dict[str, int] = {bp: 0 for bp in fin_names if bp}
        tot_qcs = 0

        for bnum in range(start_b, end_b + 1):
            blk = client.post("/v1/chain/get_block", {"block_num_or_id": bnum})
            prod = str(blk.get("producer") or "").strip()
            if prod:
                blocks_by_bp[prod] = blocks_by_bp.get(prod, 0) + 1
            has_qc, signers = extract_qc_signers_from_block(blk, fin_names)
            if has_qc:
                tot_qcs += 1
                for bp in fin_names:
                    if bp:
                        exp_by_bp[bp] = exp_by_bp.get(bp, 0) + 1
                for bp in signers:
                    qcs_by_bp[bp] = qcs_by_bp.get(bp, 0) + 1

        all_bps = sorted(set(blocks_by_bp.keys()) | set(qcs_by_bp.keys()))
        summary = {
            "rpc": args.rpc,
            "start_block": start_b,
            "end_block": end_b,
            "total_blocks_scanned": end_b - start_b + 1,
            "total_qcs_observed": tot_qcs,
            "active_finalizer_order": fin_names,
            "per_validator": {
                bp: {
                    "blocks_in_range": blocks_by_bp.get(bp, 0),
                    "qcs_signed_in_range": qcs_by_bp.get(bp, 0),
                    "expected_qcs_in_range": exp_by_bp.get(bp, tot_qcs),
                    "qc_participation_bps": (
                        (qcs_by_bp.get(bp, 0) * 10000) // exp_by_bp[bp]
                        if exp_by_bp.get(bp, 0) > 0
                        else 0
                    ),
                }
                for bp in all_bps
            },
        }
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
