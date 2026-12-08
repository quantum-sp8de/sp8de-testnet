# SPDX-License-Identifier: Apache-2.0
"""Implementation of `sp8de vault` (`sp8de_cli/cmd_vault.py`).

Provides Self-Securing Post-Quantum Data & Anti-Ransomware Backup commands:
  - `init`:       Create write-only KEM public bundle (`vault_pub.json`), sealed `dk`,
                  and `(t, n)` Feldman VSS custodian shares.
  - `seal`:       Encrypt a file or directory using ONLY `vault_pub.json` (`ek`),
                  computing a `SP8DE_QRING_NODE_V1` Merkle root and optional
                  unsigned `spade.cert::notarize` `esr://` receipt.
  - `verify`:     Verify snapshot ciphertext SHA-256 and chunk Merkle root offline
                  with zero decryption keys (`--simulate-tamper` tests 1-bit flip).
  - `restore`:    Verify snapshot Merkle root + `(t, n)` Feldman shares, unwrap `dk`,
                  decapsulate DEK, and restore files safely.
  - `freeze-esr`: Emit unsigned `spade.cert::emergfreeze` `esr://` for 1.0s revocation.

Enforces Zero-Key-Visibility (`HR-01`): never logs or echoes private keys or share scalars.
"""

from __future__ import annotations

import hashlib
from typing import Any, List

from infra.cyber_sdk.pqc_self_securing_vault import (
    DEFAULT_CHUNK_SIZE,
    init_vault,
    restore_backup,
    seal_backup,
    verify_backup,
)
from sp8de_cli import CANONICAL_CHAIN_ID
from sp8de_cli.cmd_pqc_cert import build_emergfreeze_esr
from sp8de_cli.output import emit_result


def run_vault_init(args: Any, *, json_mode: bool) -> int:
    try:
        res = init_vault(
            args.out_dir,
            threshold_t=int(args.threshold),
            total_n=int(args.shares),
            kem_mode=str(args.kem),
            account=str(args.account),
        )
    except (ValueError, RuntimeError, OSError) as exc:
        return emit_result({"ok": False, "subcommand": "vault init", "error": str(exc)}, json_mode=json_mode, exit_code=2)
    res["subcommand"] = "vault init"
    return emit_result(res, json_mode=json_mode, exit_code=0)


def run_vault_seal(args: Any, *, json_mode: bool) -> int:
    try:
        res = seal_backup(
            args.input,
            args.pub,
            args.out_dir,
            chunk_size=int(args.chunk_size),
            signer_account=getattr(args, "signer", None),
            beacon_q_hex=getattr(args, "beacon_q", None),
            beacon_block_num=int(getattr(args, "block_num", 1)),
            chain_id=getattr(args, "chain_id", CANONICAL_CHAIN_ID),
        )
    except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
        return emit_result({"ok": False, "subcommand": "vault seal", "error": str(exc)}, json_mode=json_mode, exit_code=2)
    res["subcommand"] = "vault seal"
    return emit_result(res, json_mode=json_mode, exit_code=0)


def run_vault_verify(args: Any, *, json_mode: bool) -> int:
    try:
        res = verify_backup(
            args.manifest,
            args.payload,
            simulate_tamper=bool(getattr(args, "simulate_tamper", False)),
        )
    except (FileNotFoundError, ValueError, KeyError, OSError) as exc:
        return emit_result({"ok": False, "subcommand": "vault verify", "error": str(exc)}, json_mode=json_mode, exit_code=2)
    res["subcommand"] = "vault verify"
    exit_code = 0 if res.get("verified") else 1
    return emit_result(res, json_mode=json_mode, exit_code=exit_code)


def run_vault_restore(args: Any, *, json_mode: bool) -> int:
    raw_shares = str(args.shares or "")
    share_paths: List[str] = [s.strip() for s in raw_shares.split(",") if s.strip()]
    if not share_paths:
        return emit_result(
            {"ok": False, "subcommand": "vault restore", "error": "Provide comma-separated share paths via --shares"},
            json_mode=json_mode,
            exit_code=2,
        )
    try:
        res = restore_backup(
            args.manifest,
            args.payload,
            args.sealed_dk,
            share_paths,
            args.out,
        )
    except (FileNotFoundError, ValueError, KeyError, RuntimeError, OSError) as exc:
        return emit_result({"ok": False, "subcommand": "vault restore", "error": str(exc)}, json_mode=json_mode, exit_code=2)
    res["subcommand"] = "vault restore"
    return emit_result(res, json_mode=json_mode, exit_code=0)


def run_vault_freeze_esr(args: Any, *, json_mode: bool) -> int:
    try:
        reason_sha256 = (
            getattr(args, "reason_hash", None)
            or hashlib.sha256(b"sp8de.pqvault:emergency-freeze").hexdigest()
        )
        uri = build_emergfreeze_esr(
            actor=args.actor,
            account=args.target,
            reason_hash_hex=reason_sha256,
            chain_id=getattr(args, "chain_id", CANONICAL_CHAIN_ID),
        )
    except ValueError as exc:
        return emit_result({"ok": False, "subcommand": "vault freeze-esr", "error": str(exc)}, json_mode=json_mode, exit_code=2)
    payload = {
        "ok": True,
        "subcommand": "vault freeze-esr",
        "unsigned": True,
        "contract": "spade.cert",
        "action": "emergfreeze",
        "actor": args.actor,
        "target": args.target,
        "reason_sha256": reason_sha256,
        "esr_uri": uri,
    }
    return emit_result(payload, json_mode=json_mode, exit_code=0)


__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "run_vault_freeze_esr",
    "run_vault_init",
    "run_vault_restore",
    "run_vault_seal",
    "run_vault_verify",
]
