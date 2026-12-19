#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Shared hybrid-signing wiring for qrn_engine services (guardian ack, crank, prune,
generator ticket service).

Config-driven backend selection, backward compatible: if the service config carries
`pq_seed_file`, the service signs hybrid (K1 via loopback keosd — key custody unchanged —
plus ML-DSA-65 from the seed file) through the direct-RPC backend. Without it the legacy
cleos backend is constructed exactly as before, so rolling out new code ahead of the
account migration is behavior-preserving.

Two failure-shape rules baked in:
  - the seed file MUST exist and be exactly 32 bytes at service start. Auto-creating a
    missing seed would sign with a key the chain has never heard of — pushes would fail
    with unsatisfied_authorization while the service looks healthy. Fail loud at boot.
  - the K1 pubkey is discovered from chain truth (get_account), never from config —
    a config-copied pubkey that drifted from the authority would produce the same silent
    failure shape.
"""

from __future__ import annotations

import json
import logging
import pathlib
import urllib.request
from typing import Any, Dict, Optional

log = logging.getLogger("sp8de.hybrid_wiring")


def load_pq_seed_strict(path: pathlib.Path) -> bytes:
    raw = pathlib.Path(path).read_bytes()
    if len(raw) != 32:
        raise ValueError(f"pq seed file {path} must be exactly 32 bytes, got {len(raw)} — refusing to start")
    return raw


def discover_k1_pubkey(rpc_url: str, account: str, timeout: float = 15.0) -> str:
    """The account's classical key from its ACTIVE authority, read from chain truth.
    Hybrid authorities carry typed keys — filter to the classical secp256k1 entry."""
    req = urllib.request.Request(
        rpc_url.rstrip("/") + "/v1/chain/get_account",
        data=json.dumps({"account_name": account}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        acct = json.load(resp)
    for perm in acct.get("permissions", []):
        if perm.get("perm_name") != "active":
            continue
        for k in perm.get("required_auth", {}).get("keys", []):
            key = str(k.get("key", ""))
            if key.startswith("EOS") or key.startswith("PUB_K1_"):
                return key
    raise ValueError(f"no classical K1 key found in {account}@active — cannot select keosd signing key")


def _ensure_pq_lib_path() -> None:
    """The fleet container's libquantelope_core.so rides the /qrn bind-mount (no image
    rebuild needed); the bridge's own candidates don't cover that layout. An explicit
    config/env override always wins — this only fills the gap."""
    import os
    if os.environ.get("QUANTELOPE_CORE_LIB"):
        return
    for candidate in ("/qrn/lib/libquantelope_core.so", "/app/lib/libquantelope_core.so"):
        if pathlib.Path(candidate).exists():
            os.environ["QUANTELOPE_CORE_LIB"] = candidate
            return


def make_direct_backend(cfg: Dict[str, Any], actor: str, contract: str = "qrandom.para",
                        scan_pages: int = 40) -> Any:
    """DirectRpcChainBackend in keosd-custody mode from a service config dict.
    Uses cfg keys: rpc_url, wallet_url, pq_seed_file. contract_account optional."""
    _ensure_pq_lib_path()
    from infra.qrn_engine.direct_rpc_backend import DirectRpcChainBackend
    rpc_url = str(cfg["rpc_url"])
    wallet_url = str(cfg.get("wallet_url") or cfg.get("keosd_url") or "")
    if not wallet_url:
        raise ValueError("config needs wallet_url (loopback keosd) for hybrid signing")
    seed = load_pq_seed_strict(pathlib.Path(cfg["pq_seed_file"]))
    k1_pub = str(cfg.get("k1_pubkey") or "") or discover_k1_pubkey(rpc_url, actor)
    log.info("hybrid signing wired for %s: k1=%s… via keosd, ML-DSA seed %s", actor, k1_pub[:16], cfg["pq_seed_file"])
    return DirectRpcChainBackend(
        rpc_url,
        key32=None,
        contract=str(cfg.get("contract_account", contract)),
        pq_seed32=seed,
        keosd_url=wallet_url,
        k1_pubkey=k1_pub,
        scan_pages=scan_pages,
    )


def wants_hybrid(cfg: Dict[str, Any]) -> bool:
    return bool(cfg.get("pq_seed_file"))
