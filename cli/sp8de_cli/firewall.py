# SPDX-License-Identifier: Apache-2.0
"""CLI-Wide `SecretFirewall` Enforcement (`sp8de_cli/firewall.py`).

Enforces Zero-Key-Visibility (`HR-01`) across ALL CLI arguments, environment overrides,
file inputs, and rendered outputs:
  - Rejects any WIF (`5H`/`5J`/`5K`), `PVT_R1_`/`PVT_K1_`/`PVT_WA_`, `PW5`, PEM private key,
    raw 64-hex private scalar, Base64/hex-smuggled key, or 12..24-word BIP-39 phrase
    with exit code `2` and ZERO echo of secret bytes!
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, Mapping, Optional, Sequence

from onboarding.secret_firewall import (
    COMPROMISE_WARNING,
    OutputSecretScrubber,
    SecretFirewall,
    SecretInterceptResult,
    _detect_ascii_key_core,
    detect_secret_pattern,
)

EXIT_SECRET_REJECTED: int = 2

CLI_SECRET_FIREWALL = SecretFirewall()

# Public digest / commitment CLI flags whose 64-hex argument is a public hash or salt, not a private key
_PUBLIC_HEX64_FLAGS = frozenset(
    {
        "--chain-id",
        "--commitment",
        "--table-salt",
        "--merkle-root",
        "--expected-sha256",
        "--root-hash",
        "--artifact-hash",
        "--beacon-q",
        "--memo-hash",
        "--reason-hash",
        "--digest",
        "--policy-hash",
    }
)
_PUBLIC_CSV_HEX64_FLAGS = frozenset({"--hashes"})
_BARE_CSV_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}(?:,[0-9a-fA-F]{64})+$")
_BARE_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# Public JSON keys whose 64-hex string value is a public digest/commitment/pubkey
_PUBLIC_JSON_HEX64_KEY_RE = re.compile(
    r'"(?:[a-z0-9_]*(?:sha256|digest|merkle_root|merkle_root_hex|commitment|commitment_32b|'
    r'chain_id|table_salt|table_salt_32b|h_shoe|shoe_hash|stick_raw_pubkey_64b|block_id|'
    r'previous_block_id|trx_id|txid|code_hash|seed_commit)[a-z0-9_]*)"\s*:\s*"([0-9a-fA-F]{64})"',
    re.IGNORECASE,
)


def _prepare_argv_for_scan(raw_argv: Sequence[str]) -> str:
    """Join CLI tokens for SecretFirewall inspection while tagging explicit public hash flags."""
    normalized_tokens: list[str] = []
    i = 0
    n = len(raw_argv)
    while i < n:
        tok = str(raw_argv[i])
        if tok in _PUBLIC_HEX64_FLAGS and (i + 1) < n:
            nxt = str(raw_argv[i + 1])
            normalized_tokens.append(tok)
            if _BARE_HEX64_RE.fullmatch(nxt):
                normalized_tokens.append(f"sha256:{nxt}")
            else:
                normalized_tokens.append(nxt)
            i += 2
            continue
        if tok in _PUBLIC_CSV_HEX64_FLAGS and (i + 1) < n:
            nxt = str(raw_argv[i + 1])
            normalized_tokens.append(tok)
            if _BARE_CSV_HEX64_RE.fullmatch(nxt):
                normalized_tokens.append(",".join(f"sha256:{p}" for p in nxt.split(",")))
            else:
                normalized_tokens.append(nxt)
            i += 2
            continue
        if "=" in tok:
            flag_part, val_part = tok.split("=", 1)
            if flag_part in _PUBLIC_HEX64_FLAGS and _BARE_HEX64_RE.fullmatch(val_part):
                normalized_tokens.append(f"{flag_part}=sha256:{val_part}")
                i += 1
                continue
        normalized_tokens.append(tok)
        i += 1
    return " ".join(normalized_tokens)


def inspect_cli_inputs(
    raw_argv: Sequence[str],
    *,
    environ: Optional[Mapping[str, str]] = None,
    session_tag: str = "sp8de_cli",
) -> SecretInterceptResult:
    """Scan all CLI arguments and SP8DE env inputs via `SecretFirewall` before execution."""
    for token in raw_argv:
        # Check individual token first (catches exact WIF/PVT/PW5/PEM/hex64)
        if not (_BARE_HEX64_RE.fullmatch(token) or _BARE_CSV_HEX64_RE.fullmatch(token)):
            res_tok = CLI_SECRET_FIREWALL.inspect_wire_inputs(
                raw_body=str(token),
                session_tag=session_tag,
            )
            if res_tok.blocked:
                return res_tok

    joined_scan = _prepare_argv_for_scan(raw_argv)
    res_joined = CLI_SECRET_FIREWALL.inspect_wire_inputs(
        raw_body=joined_scan,
        session_tag=session_tag,
    )
    if res_joined.blocked:
        return res_joined

    env_map = os.environ if environ is None else environ
    for env_key in ("SP8DE_DOCTOR_JSON", "SP8DE_EXTRA_ARGS"):
        env_val = env_map.get(env_key, "")
        if env_val:
            res_env = CLI_SECRET_FIREWALL.inspect_wire_inputs(
                raw_body=env_val,
                session_tag=f"{session_tag}:{env_key}",
            )
            if res_env.blocked:
                return res_env

    return SecretInterceptResult(blocked=False)


def inspect_file_for_secrets(file_path: Path, *, session_tag: str = "sp8de_cli_file") -> SecretInterceptResult:
    """Scan an input file (`--spec`, `--doctor-file`, `--diagnose-file`) before processing."""
    if not file_path.is_file():
        return SecretInterceptResult(blocked=False)
    text = file_path.read_text(encoding="utf-8", errors="replace")
    # Mask known public sha256 JSON fields before scanning raw text
    masked = _PUBLIC_JSON_HEX64_KEY_RE.sub(
        lambda m: m.group(0).replace(m.group(1), "0" * 64),
        text,
    )
    return CLI_SECRET_FIREWALL.inspect_wire_inputs(raw_body=masked, session_tag=session_tag)


_BIP39_PURE_PHRASE_RE = re.compile(r"^\s*[a-z]{3,8}(?:\s+[a-z]{3,8}){11,23}\s*$")


def _check_string_leaf_for_outbound_secret(val: str) -> Optional[str]:
    core = _detect_ascii_key_core(val)
    if core is not None:
        return core
    if _BIP39_PURE_PHRASE_RE.fullmatch(val.lower()):
        hit = detect_secret_pattern(val)
        if hit is not None:
            return hit
    return None


def _walk_json_for_outbound_secrets(node: Any, parent_key: str = "") -> Optional[str]:
    if isinstance(node, Mapping):
        for k, v in node.items():
            hit = _walk_json_for_outbound_secrets(v, str(k).lower())
            if hit is not None:
                return hit
        return None
    if isinstance(node, (list, tuple)):
        for item in node:
            hit = _walk_json_for_outbound_secrets(item, parent_key)
            if hit is not None:
                return hit
        return None
    if isinstance(node, str):
        # Allow known public digest/hash/pubkey fields, inspect everything else
        if any(
            tag in parent_key
            for tag in (
                "sha256",
                "digest",
                "merkle_root",
                "commitment",
                "chain_id",
                "table_salt",
                "h_shoe",
                "shoe_hash",
                "stick_raw_pubkey",
                "block_id",
                "trx_id",
                "txid",
                "code_hash", "root_ca_pubkey_hash", "artifact_hash", "qrng_beacon_q", "memo_hash", "reason_hash", "policy_hash", "leaf_hash", "qrng_challenge", "new_ring_root",
            )
        ):
            return _detect_ascii_key_core(node)
        if node.startswith("esr://"):
            return None
        return _check_string_leaf_for_outbound_secret(node)
    return None


def inspect_outbound_text(text: str) -> Optional[str]:
    """Return matched secret pattern type if outbound text contains any secret, else None."""
    if not text:
        return None
    core_hit = _detect_ascii_key_core(text)
    if core_hit is not None:
        return core_hit
    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            return _walk_json_for_outbound_secrets(parsed)
        except json.JSONDecodeError:
            pass
    for line in text.splitlines():
        leaf_hit = _check_string_leaf_for_outbound_secret(line.strip())
        if leaf_hit is not None:
            return leaf_hit
    return None


def scrub_outbound_text(text: str) -> str:
    """Scrub any accidental secret from outbound text with zero echo."""
    if inspect_outbound_text(text) is not None:
        return OutputSecretScrubber.SAFE_REPLACEMENT
    return text


def emit_firewall_rejection(pattern_type: str, *, json_mode: bool = False) -> int:
    """Emit a strictly non-echoing SecretFirewall rejection and return exit code 2."""
    safe_kind = re.sub(r"[^a-z0-9_:-]", "", str(pattern_type or "secret_material").lower()) or "secret_material"
    payload: Dict[str, Any] = {
        "ok": False,
        "blocked": True,
        "exit_code": EXIT_SECRET_REJECTED,
        "error": "SECRET_FIREWALL_BLOCKED",
        "pattern_type": safe_kind,
        "message": COMPROMISE_WARNING,
    }
    if json_mode:
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        sys.stdout.flush()
    else:
        sys.stderr.write(f"[BLOCKED] SecretFirewall ({safe_kind}): {COMPROMISE_WARNING}\n")
        sys.stderr.flush()
    return EXIT_SECRET_REJECTED
