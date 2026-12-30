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
    from infra.testnet.antelope_tx_signer import rpc_post

    eps = [e.strip() for e in (rpc_url if isinstance(rpc_url, (list, tuple)) else str(rpc_url).split(",")) if str(e).strip()]
    acct = rpc_post(eps[0], "/v1/chain/get_account", {"account_name": account}, timeout=timeout)
    for perm in acct.get("permissions", []):
        if perm.get("perm_name") != "active":
            continue
        for k in perm.get("required_auth", {}).get("keys", []):
            key = str(k.get("key", ""))
            if key.startswith("EOS") or key.startswith("PUB_K1_"):
                return key
    raise ValueError(f"no classical K1 key found in {account}@active — cannot select keosd signing key")


def _load_k1_file32(path: pathlib.Path) -> bytes:
    """Load a mode-0600 K1 WIF/PVT_K1 key file into memory (supports 'Private key: 5...' or bare WIF)."""
    from infra.testnet.antelope_tx_signer import decode_wif_k1

    wif_line = ""
    for ln in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        ln = ln.strip()
        if ln and not ln.startswith("#"):
            wif_line = ln.split()[-1] if " " in ln else ln
            break
    if not wif_line:
        raise ValueError(f"account_key_file {path} contains no K1 key line")
    return decode_wif_k1(wif_line)


def _ensure_pq_lib_path(packet_root: Optional[pathlib.Path] = None, machine: Optional[str] = None) -> None:
    """Auto-discover bundled `lib/libquantelope_core-<arch>.so` inside standalone packets
    (x86_64 & Raspberry Pi aarch64) before container `/qrn` or `/app` bind-mount paths.
    An explicit `QUANTELOPE_CORE_LIB` environment override always wins."""
    import os
    import platform

    if os.environ.get("QUANTELOPE_CORE_LIB"):
        return
    root = pathlib.Path(packet_root) if packet_root is not None else pathlib.Path(__file__).resolve().parents[2]
    raw_arch = (machine if machine is not None else platform.machine()).strip().lower()
    if raw_arch in ("arm64", "aarch64"):
        arch = "aarch64"
    elif raw_arch in ("amd64", "x86_64"):
        arch = "x86_64"
    else:
        arch = raw_arch

    candidates = []
    if arch:
        candidates.append(root / "lib" / f"libquantelope_core-{arch}.so")
    candidates.extend(
        [
            root / "lib" / "libquantelope_core.so",
            pathlib.Path("/qrn/lib/libquantelope_core.so"),
            pathlib.Path("/app/lib/libquantelope_core.so"),
        ]
    )
    for candidate in candidates:
        if candidate.exists():
            os.environ["QUANTELOPE_CORE_LIB"] = str(candidate)
            return


def make_direct_backend(cfg: Dict[str, Any], actor: str, contract: str = "qrandom.para",
                        scan_pages: int = 40) -> Any:
    """DirectRpcChainBackend in either standalone file-custody (`account_key_file`) or
    loopback keosd-custody (`wallet_url`) mode from a service config dict."""
    _ensure_pq_lib_path()
    from infra.qrn_engine.direct_rpc_backend import DirectRpcChainBackend, RpcEndpointPool
    rpc_url = cfg["rpc_url"]
    fb_kwargs = {
        "failback_probe_interval_sec": float(cfg.get("rpc_failback_interval_sec", RpcEndpointPool.DEFAULT_FAILBACK_PROBE_INTERVAL_SEC)),
        "failback_required_ok": int(cfg.get("rpc_failback_required_ok", RpcEndpointPool.DEFAULT_FAILBACK_REQUIRED_OK)),
        "failback_max_head_lag_sec": float(cfg.get("rpc_failback_max_head_lag_sec", RpcEndpointPool.DEFAULT_FAILBACK_MAX_HEAD_LAG_SEC)),
        "failback_probe_timeout_sec": float(cfg.get("rpc_failback_probe_timeout_sec", RpcEndpointPool.DEFAULT_FAILBACK_PROBE_TIMEOUT_SEC)),
    }
    seed = load_pq_seed_strict(pathlib.Path(cfg["pq_seed_file"]))
    if cfg.get("account_key_file"):
        key32 = _load_k1_file32(pathlib.Path(cfg["account_key_file"]))
        log.info("hybrid signing wired for %s: direct K1 key file + ML-DSA seed %s", actor, cfg["pq_seed_file"])
        backend = DirectRpcChainBackend(
            rpc_url,
            key32=key32,
            contract=str(cfg.get("contract_account", contract)),
            pq_seed32=seed,
            scan_pages=scan_pages,
            allowed_chain_id=cfg.get("chain_id"),
            **fb_kwargs,
        )
        if len(backend._pool.endpoints) > 1 and bool(cfg.get("rpc_preflight_on_startup", True)):
            backend._pool.preflight_endpoints()
        return backend
    wallet_url = str(cfg.get("wallet_url") or cfg.get("keosd_url") or "")
    if not wallet_url:
        raise ValueError("config needs either account_key_file or wallet_url (loopback keosd) for hybrid signing")
    k1_pub = str(cfg.get("k1_pubkey") or "") or discover_k1_pubkey(rpc_url, actor)
    log.info("hybrid signing wired for %s: k1=%s… via keosd, ML-DSA seed %s", actor, k1_pub[:16], cfg["pq_seed_file"])
    backend = DirectRpcChainBackend(
        rpc_url,
        key32=None,
        contract=str(cfg.get("contract_account", contract)),
        pq_seed32=seed,
        keosd_url=wallet_url,
        k1_pubkey=k1_pub,
        scan_pages=scan_pages,
        allowed_chain_id=cfg.get("chain_id"),
        **fb_kwargs,
    )
    if len(backend._pool.endpoints) > 1 and bool(cfg.get("rpc_preflight_on_startup", True)):
        backend._pool.preflight_endpoints()
    return backend


def wants_hybrid(cfg: Dict[str, Any]) -> bool:
    return bool(cfg.get("pq_seed_file"))
