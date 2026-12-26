# SPDX-License-Identifier: Apache-2.0
"""QRNG beacon construction verifier — trustless proof that a beacon was built per protocol.

The beacon digest construction (replicated byte-exact from qrandom_paradice.cpp):
    digest = sha256(b"SP8DE_QRNG_BEACON_V2" || seed_32 per ticket in ticket_ids order || context_32b)

Every input is public chain state: the beacon row names its tickets, each ticket carries
its revealed 32-byte value, and the context is on the row. Anyone can therefore recompute
the digest and compare — a mismatch means the beacon is not what the protocol promises.
That is the whole point of a verifiable randomness beacon: you don't trust us, you recompute.

Usage:
    python -m infra.qrn_engine.qrng_beacon_verifier --rpc https://rpc-testnet.sp8de.com --beacon-id 3333
    python -m infra.qrn_engine.qrng_beacon_verifier --rpc ... --latest 10   (verify the N newest)
"""

from __future__ import annotations

import hashlib
import json
import sys
import urllib.request
from typing import Any, Dict, List, Optional

BEACON_DOMAIN = b"SP8DE_QRNG_BEACON_V2"


def _post(rpc: str, path: str, payload: Dict[str, Any], ctx=None) -> Dict[str, Any]:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(rpc.rstrip("/") + path, data=data, headers={"Content-Type": "application/json", "User-Agent": "sp8de-testnet-client/1.0"})
    kwargs = {"timeout": 25}
    if ctx is not None:
        kwargs["context"] = ctx
    return json.loads(urllib.request.urlopen(req, **kwargs).read())


def get_beacon(rpc: str, beacon_id: Optional[int] = None, ctx=None) -> List[Dict[str, Any]]:
    payload: Dict[str, Any] = {"json": True, "code": "qrandom.para", "scope": "qrandom.para",
                               "table": "beacons", "limit": 1, "reverse": True}
    if beacon_id is not None:
        payload["reverse"] = False
        payload["lower_bound"] = str(beacon_id)
    rows = _post(rpc, "/v1/chain/get_table_rows", payload, ctx).get("rows", [])
    if beacon_id is not None:
        rows = [r for r in rows if int(r["beacon_id"]) == beacon_id]
    return rows


def get_ticket(rpc: str, ticket_id: int, ctx=None) -> Optional[Dict[str, Any]]:
    rows = _post(rpc, "/v1/chain/get_table_rows", {"json": True, "code": "qrandom.para", "scope": "qrandom.para",
                                                    "table": "tickets", "limit": 1,
                                                    "lower_bound": str(ticket_id)}, ctx).get("rows", [])
    for r in rows:
        if int(r["ticket_id"]) == ticket_id:
            return r
    return None


def recompute_digest(seeds_hex: List[str], context_32b_hex: str) -> str:
    h = hashlib.sha256()
    h.update(BEACON_DOMAIN)
    for s in seeds_hex:
        h.update(bytes.fromhex(s))
    h.update(bytes.fromhex(context_32b_hex))
    return h.hexdigest()


def verify_beacon(rpc: str, beacon_id: Optional[int], ctx=None, verbose: bool = True) -> Dict[str, Any]:
    rows = get_beacon(rpc, beacon_id, ctx)
    if not rows:
        return {"beacon_id": beacon_id, "ok": False, "error": "beacon row not found (pruned or future)"}
    b = rows[0]
    out: Dict[str, Any] = {"beacon_id": b["beacon_id"], "ok": False, "tickets": []}

    seeds: List[str] = []
    missing = []
    for tid in b.get("ticket_ids", []):
        t = get_ticket(rpc, int(tid), ctx)
        if t is None:
            missing.append((tid, "row pruned"))
            continue
        seed = t.get("revealed_ticket_32b", "")
        if not seed or set(seed) == {"0"}:
            missing.append((tid, "not revealed"))
            continue
        seeds.append(seed)
        out["tickets"].append({"ticket_id": tid, "generator": t.get("generator_account"),
                               "chip_id": t.get("chip_id"), "seed_prefix": seed[:12]})
    if missing:
        out["error"] = f"unverifiable inputs: {missing}"
        return out
    if len(seeds) != len(b.get("ticket_ids", [])):
        out["error"] = "incomplete seed set"
        return out

    recomputed = recompute_digest(seeds, b["context_32b"])
    out["beacon_digest_chain"] = b["beacon_digest"]
    out["beacon_digest_recomputed"] = recomputed
    out["ok"] = (recomputed == b["beacon_digest"])
    out["generators"] = sorted({t["generator"] for t in out["tickets"]})
    if verbose:
        verdict = "VERIFIED" if out["ok"] else "MISMATCH — beacon construction violates protocol"
        print(f"beacon {b['beacon_id']}: {verdict} ({len(seeds)} tickets, gens={out['generators']})")
    return out


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", default="https://rpc-testnet.sp8de.com")
    ap.add_argument("--beacon-id", type=int, default=None)
    ap.add_argument("--latest", type=int, default=1)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    ctx = None
    if args.rpc.startswith("https"):
        try:
            from infra.testnet.tls_http import make_verified_ssl_context
            ctx = make_verified_ssl_context()
        except Exception:
            pass

    results = []
    if args.beacon_id is not None:
        results.append(verify_beacon(args.rpc, args.beacon_id, ctx))
    else:
        newest = get_beacon(args.rpc, None, ctx)
        if not newest:
            print("no beacons found")
            return 1
        tip = int(newest[0]["beacon_id"])
        for bid in range(tip, max(tip - args.latest, 0), -1):
            results.append(verify_beacon(args.rpc, bid, ctx))

    if args.json:
        print(json.dumps({"results": results, "all_ok": all(r.get("ok") for r in results)}, indent=1))
    ok = all(r.get("ok") for r in results)
    if not args.json:
        print(f"{sum(1 for r in results if r.get('ok'))}/{len(results)} beacons verified")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
