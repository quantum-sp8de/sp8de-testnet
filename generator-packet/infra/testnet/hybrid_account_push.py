#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Hybrid K1(keosd) + ML-DSA-65(seed file) transaction push for operator accounts.

The K1 private keys of the system/contract accounts live only inside the local operator
`bots` keosd wallet — never exported. This module gets the K1 signature from
keosd's `sign_transaction` API and adds the ML-DSA-65 co-signature from a local
32-byte seed file, then pushes both signatures in one transaction.

Zero-key-visibility: nothing key-shaped is ever printed, logged, or placed on argv.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import struct
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

CHAIN_CANONICAL = "225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296"


def rpc_post(url: str, path: str, payload: Any, timeout: float = 20.0) -> Any:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url + path, data=data, headers={"Content-Type": "application/json", "User-Agent": "sp8de-testnet-client/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
            e = body.get("error", {}) if isinstance(body, dict) else {}
            detail = str(e.get("details") or e.get("what") or e.get("name") or body)[:2000]
            name = str(e.get("name", "chain_error"))
        except Exception:
            name, detail = "http_error", raw[:2000]
        raise RuntimeError(f"HTTP {err.code} {name}: {detail}") from err


def _post_noerr(url: str, path: str, payload: Any, timeout: float = 20.0) -> Tuple[int, Any]:
    """Like rpc_post but returns (http_status, body) instead of raising — for negative probes."""
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url + path, data=data, headers={"Content-Type": "application/json", "User-Agent": "sp8de-testnet-client/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), json.loads(resp.read().decode())
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            return int(err.code), json.loads(raw)
        except Exception:
            return int(err.code), {"error": raw[:1000]}


def name_to_u64(name: str) -> int:
    alphabet = ".12345abcdefghijklmnopqrstuvwxyz"
    value = 0
    for i in range(13):
        c = alphabet.index(name[i]) if i < len(name) else 0
        if i < 12:
            value |= (c & 0x1F) << (64 - 5 * (i + 1))
        else:
            value |= c
    return value


def pack_varuint32(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def pack_name(name: str) -> bytes:
    return struct.pack("<Q", name_to_u64(name))


def pack_action(account: str, name: str, actor: str, permission: str, data: bytes) -> bytes:
    return (
        pack_name(account)
        + pack_name(name)
        + pack_varuint32(1)
        + pack_name(actor)
        + pack_name(permission)
        + pack_varuint32(len(data))
        + data
    )


def build_trx(info: Dict[str, Any], packed_actions: Sequence[bytes], expire_sec: int = 120) -> Tuple[bytes, Dict[str, Any]]:
    """Build binary + json forms of the same transaction from get_info."""
    blk_id = bytes.fromhex(str(info.get("last_irreversible_block_id") or info["head_block_id"]))
    ref_num = int.from_bytes(blk_id[:4], "big") & 0xFFFF
    ref_prefix = int.from_bytes(blk_id[8:12], "little")
    head_ts = str(info["head_block_time"]).split("+")[0].split(".")[0]
    exp_dt = dt.datetime.fromisoformat(head_ts) + dt.timedelta(seconds=expire_sec)
    expiration = exp_dt.strftime("%Y-%m-%dT%H:%M:%S")
    exp_epoch = int(exp_dt.replace(tzinfo=dt.timezone.utc).timestamp())

    packed = struct.pack("<I", exp_epoch)
    packed += struct.pack("<H", ref_num)
    packed += struct.pack("<I", ref_prefix)
    packed += pack_varuint32(0)  # max_net_usage_words
    packed += b"\x00"  # max_cpu_usage_ms
    packed += b"\x00"  # delay_sec
    packed += pack_varuint32(0)  # context-free actions
    packed += pack_varuint32(len(packed_actions))
    for pa in packed_actions:
        packed += pa
    packed += pack_varuint32(0)  # transaction extensions

    trx_json = {
        "expiration": expiration,
        "ref_block_num": ref_num,
        "ref_block_prefix": ref_prefix,
        "max_net_usage_words": 0,
        "max_cpu_usage_ms": 0,
        "delay_sec": 0,
        "context_free_actions": [],
        "actions": [],
        "transaction_extensions": [],
    }
    return packed, trx_json


def action_json(account: str, name: str, actor: str, permission: str, data: bytes) -> Dict[str, Any]:
    return {
        "account": account,
        "name": name,
        "authorization": [{"actor": actor, "permission": permission}],
        "data": data.hex(),
    }


def tx_digest(chain_id_hex: str, packed_trx: bytes) -> bytes:
    return hashlib.sha256(bytes.fromhex(chain_id_hex) + packed_trx + b"\x00" * 32).digest()


def keosd_sign(keosd_url: str, trx_json: Dict[str, Any], packed_actions: Sequence[Tuple[str, str, str, str, bytes]],
               k1_pubkeys: Sequence[str], chain_id: str, timeout: float = 20.0) -> List[str]:
    """Get K1 signatures from keosd. trx_json comes back from build_trx with empty actions;
    we fill them here so the signed digest matches the packed binary form exactly."""
    tj = dict(trx_json)
    tj["actions"] = [action_json(a, n, act, perm, data) for a, n, act, perm, data in packed_actions]
    res = rpc_post(keosd_url, "/v1/wallet/sign_transaction", [tj, list(k1_pubkeys), chain_id], timeout=timeout)
    sigs = res.get("signatures") if isinstance(res, dict) else None
    if not sigs:
        raise RuntimeError(f"keosd sign_transaction returned no signatures: {str(res)[:300]}")
    return [str(s) for s in sigs]


def push_hybrid(
    rpc_url: str,
    keosd_url: str,
    actions: Sequence[Tuple[str, str, str, str, bytes]],
    k1_pubkeys: Sequence[str],
    pq_signer: Optional[Callable[[bytes], str]],
    *,
    expire_sec: int = 120,
    timeout: float = 25.0,
    k1_only: bool = False,
    allowed_chain_id: str = CHAIN_CANONICAL,
) -> Tuple[int, Any]:
    """Build, sign (keosd K1 + optional ML-DSA) and push. Returns (http_status, response).
    Non-2xx responses are returned, not raised — callers decide (negative probes need them).
    The chain_id pin is fail-closed on the canonical production chain; overriding it is a
    deliberate per-callsite act for devnet validation, never a config accident."""
    info = rpc_post(rpc_url, "/v1/chain/get_info", {}, timeout=timeout)
    chain_id = str(info["chain_id"]).lower()
    if chain_id != str(allowed_chain_id).lower():
        raise RuntimeError("refusing to sign for non-canonical chain_id")
    packed, trx_json = build_trx(info, [pack_action(a, n, act, perm, d) for a, n, act, perm, d in actions], expire_sec)
    sigs = keosd_sign(keosd_url, trx_json, actions, k1_pubkeys, chain_id, timeout=timeout)
    if pq_signer is not None and not k1_only:
        sigs.append(str(pq_signer(tx_digest(chain_id, packed))))
    body = {
        "signatures": sigs,
        "compression": "none",
        "packed_context_free_data": "",
        "packed_trx": packed.hex(),
    }
    return _post_noerr(rpc_url, "/v1/chain/push_transaction", body, timeout=timeout)


def noop_action(actor: str, permission: str = "active") -> Tuple[str, str, str, str, bytes]:
    return ("eosio", "noop", actor, permission, pack_name(actor))


def get_permission_auth(rpc_url: str, account: str, permission: str, timeout: float = 15.0) -> Dict[str, Any]:
    acct = rpc_post(rpc_url, "/v1/chain/get_account", {"account_name": account}, timeout=timeout)
    for p in acct.get("permissions", []):
        if p.get("perm_name") == permission:
            return p.get("required_auth", {})
    raise RuntimeError(f"permission {permission} not found on {account}")


def is_hybrid(auth: Dict[str, Any]) -> bool:
    return int(auth.get("threshold", 0)) >= 2 and any("MLDSA" in str(k.get("key", "")) for k in auth.get("keys", []))


def is_classical_single_key(auth: Dict[str, Any]) -> bool:
    keys = auth.get("keys", [])
    return (
        int(auth.get("threshold", 0)) == 1
        and len(keys) == 1
        and int(keys[0].get("weight", 0)) == 1
        and not str(keys[0].get("key", "")).startswith("PUB_MLDSA")
    )


def is_classical(auth: Dict[str, Any]) -> bool:
    """threshold-1 with only classical weight-1 keys — the pre-migration shape.
    Covers both the common single-key case and threshold-1 multi-key redundancy
    (e.g. spade.faucet active with two independent K1 keys)."""
    keys = auth.get("keys", [])
    return (
        int(auth.get("threshold", 0)) == 1
        and len(keys) >= 1
        and all(int(k.get("weight", 0)) == 1 for k in keys)
        and not any(str(k.get("key", "")).startswith("PUB_MLDSA") for k in keys)
    )


def migrated_authority_bytes(current_auth: Dict[str, Any], pq_pub: str, threshold: int = 2) -> bytes:
    """hybrid authority: existing keys (w1) + pq key (w1), existing account entries
    re-weighted to the threshold so eosio.code inline actions still satisfy it alone.
    threshold=2 is the final state; threshold=1 is the zero-downtime transitional state
    (either key alone suffices — never weaker than the classical-only state it replaces)."""
    import sys
    import os
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    from infra.boot.savanna.bootstrap_quantelope_cluster import pack_authority

    key_weights = [(str(k["key"]), 1) for k in current_auth.get("keys", [])]
    if not any(str(k).startswith("PUB_MLDSA") for k, _w in key_weights):
        key_weights.append((str(pq_pub), 1))
    account_weights = [
        (str(a["permission"]["actor"]), str(a["permission"]["permission"]), threshold)
        for a in current_auth.get("accounts", [])
    ]
    return pack_authority(threshold, key_weights, account_weights)
