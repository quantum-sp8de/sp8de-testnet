#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Minimal Antelope transaction signer for local NIST P-256/R1 enclave keys.

The private key never leaves the caller's machine. Only the packed transaction
and public SIG_R1 signature are sent to the chain RPC endpoint.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import urllib.request
from datetime import datetime
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from infra.devreg.hsm_signer import P256_ORDER, p256_pubkey_to_raw64
from infra.devreg.two_tier_registry import raw64_sig_to_compact_eos_r1
from infra.testnet.antelope_tx_signer import (
    CANONICAL_CHAIN_ID,
    compute_tapos,
    pack_action,
    pack_submitbatch2_data,
    pack_submitbatch_data,
    pack_transaction,
)


def rpc_post(
    rpc_url: str,
    path: str,
    payload: dict[str, Any],
    timeout: float = 20.0,
    ssl_context: Any = None,
    max_response_bytes: int = 8 * 1024 * 1024,
) -> dict[str, Any]:
    if ssl_context is None and rpc_url.strip().lower().startswith("https://"):
        from infra.testnet.tls_http import make_verified_ssl_context

        ssl_context = make_verified_ssl_context()
    req = urllib.request.Request(
        rpc_url.rstrip("/") + path,
        data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "sp8de-testnet-client/1.0"},
        method="POST",
    )
    eff_timeout = max(0.5, float(timeout))
    cap = max(1024, int(max_response_bytes))
    with urllib.request.urlopen(req, timeout=eff_timeout, context=ssl_context) as resp:
        raw = resp.read(cap + 1)
        if len(raw) > cap:
            raise RuntimeError(f"RPC response exceeded {cap} bytes limit")
        return json.loads(raw.decode("utf-8"))


def load_r1_private_key(pem_path: str | pathlib.Path) -> ec.EllipticCurvePrivateKey:
    priv = serialization.load_pem_private_key(pathlib.Path(pem_path).read_bytes(), password=None)
    if not isinstance(priv, ec.EllipticCurvePrivateKey) or not isinstance(priv.curve, ec.SECP256R1):
        raise TypeError("key must be an unencrypted NIST P-256/R1 PEM")
    return priv


def sign_digest_r1(priv_key: ec.EllipticCurvePrivateKey, digest32: bytes) -> str:
    if len(digest32) != 32:
        raise ValueError("digest32 must be exactly 32 bytes")
    der_sig = priv_key.sign(digest32, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r_val, s_val = utils.decode_dss_signature(der_sig)
    if s_val > P256_ORDER // 2:
        s_val = P256_ORDER - s_val
    sig64 = r_val.to_bytes(32, "big") + s_val.to_bytes(32, "big")
    pub64 = p256_pubkey_to_raw64(priv_key.public_key())
    return raw64_sig_to_compact_eos_r1(sig64, pub64, digest32)


def sign_and_push_r1_action(
    *,
    rpc_url: str,
    priv_key: ec.EllipticCurvePrivateKey,
    contract: str,
    action_name: str,
    action_data: bytes,
    actor: str,
    permission: str = "active",
    expire_seconds: int = 60,
    timeout: float = 20.0,
    require_canonical_chain: bool = True,
    expected_chain_id: str | None = None,
    ssl_context: Any = None,
) -> dict[str, Any]:
    info = rpc_post(rpc_url, "/v1/chain/get_info", {}, timeout=timeout, ssl_context=ssl_context)
    chain_id = str(info.get("chain_id") or "").lower()
    if expected_chain_id is not None:
        if chain_id != expected_chain_id.strip().lower():
            raise RuntimeError("refusing to sign for mismatched expected_chain_id")
    elif require_canonical_chain and chain_id != CANONICAL_CHAIN_ID:
        raise RuntimeError(f"refusing to sign non-canonical chain_id {chain_id}")
    tapos_blk_id = str(info.get("last_irreversible_block_id") or info["head_block_id"])
    ref_num, ref_prefix = compute_tapos(tapos_blk_id)
    head_time = str(info["head_block_time"])
    if head_time.endswith("Z"):
        head_time = head_time[:-1] + "+00:00"
    elif "+" not in head_time[10:] and "-" not in head_time[10:]:
        head_time += "+00:00"
    expiration = int(datetime.fromisoformat(head_time).timestamp()) + int(expire_seconds)

    packed_action = pack_action(contract, action_name, actor, permission, action_data)
    packed_trx = pack_transaction(
        expiration_sec=expiration,
        ref_block_num=ref_num,
        ref_block_prefix=ref_prefix,
        packed_action=packed_action,
    )
    digest = hashlib.sha256(bytes.fromhex(chain_id) + packed_trx + b"\x00" * 32).digest()
    sig_r1 = sign_digest_r1(priv_key, digest)
    push_body = {
        "signatures": [sig_r1],
        "compression": "none",
        "packed_context_free_data": "",
        "packed_trx": packed_trx.hex(),
    }
    return rpc_post(rpc_url, "/v1/chain/push_transaction", push_body, timeout=timeout, ssl_context=ssl_context)


def sign_and_push_submitbatch_r1(
    *,
    rpc_url: str,
    priv_key: ec.EllipticCurvePrivateKey,
    action_dict: dict[str, Any],
    expire_seconds: int = 120,
    timeout: float = 30.0,
    ssl_context: Any = None,
) -> dict[str, Any]:
    generator = str(action_dict["generator"])
    return sign_and_push_r1_action(
        rpc_url=rpc_url,
        priv_key=priv_key,
        contract="qrandom.para",
        action_name="submitbatch",
        action_data=pack_submitbatch_data(action_dict),
        actor=generator,
        permission="active",
        expire_seconds=expire_seconds,
        timeout=timeout,
        ssl_context=ssl_context,
    )


def sign_and_push_submitbatch2_r1(
    *,
    rpc_url: str,
    priv_key: ec.EllipticCurvePrivateKey,
    action_dict: dict[str, Any],
    contract: str = "qrandom.para",
    expire_seconds: int = 120,
    timeout: float = 30.0,
    require_canonical_chain: bool = True,
    ssl_context: Any = None,
) -> dict[str, Any]:
    generator = str(action_dict["generator"])
    return sign_and_push_r1_action(
        rpc_url=rpc_url,
        priv_key=priv_key,
        contract=contract,
        action_name="submitbatch2",
        action_data=pack_submitbatch2_data(action_dict),
        actor=generator,
        permission="active",
        expire_seconds=expire_seconds,
        timeout=timeout,
        require_canonical_chain=require_canonical_chain,
        ssl_context=ssl_context,
    )
