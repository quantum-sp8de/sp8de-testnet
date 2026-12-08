#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic SP8DE Provably Fair Game Scaffolder (`scaffold_sp8de_game.py`).

Generates a complete, zero-float, zero-modulo-bias SP8DE game package from a
`sp8de.game.json` specification (or CLI flags), supporting 6 archetypes:
  - `roulette`      (European/French single-zero 0..36 + optional La Partage)
  - `plinko`        (8/12/16-row photonic bit-deflection pyramid)
  - `crash`         (Non-abortable __uint128_t inverse-CDF multiplier curve)
  - `hilo`          (52-card unbiased draw with exact integer rank odds)
  - `lottery`       (4-digit 0000..9999 multi-tier suffix prize schedule)
  - `custom_modulo` (Configurable M in 2..1,000,000 win-under threshold game)

Outputs inside `--out <dir>`:
  1. `sp8de.game.json` (normalized deterministic manifest)
  2. `contract/include/<contract_name>/<contract_name>.hpp` (C++17, 0 floats)
  3. `contract/src/<contract_name>.cpp` (4-mode EntropyPoolMode + Quarter-Kelly + @spade.play)
  4. `contract/<contract_name>.abi` (Antelope eosio::abi/1.2)
  5. `contract/tests/<contract_name>_tests.cpp` (Native C++17 host unit tests)
  6. `CMakeLists.txt` + `scripts/build_and_test.py` (Zig WASM32 + native C++17 test runner)
  7. `android/<PascalName>Screen.kt` (Jetpack Compose Matte-Carbon Canvas + Trust Badge + @spade.play)
  8. `web/<PascalName>ArcadeCard.tsx` (React + TypeScript strict-CSP, 0 innerHTML, 0 CDNs)

Security invariants:
  - Zero external pip dependencies (Python 3.10+ stdlib only).
  - Zero `shell=True`, `os.system`, or `os.popen` (`VULN-01`).
  - Pre-execution `SecretFirewall` check on CLI args and spec JSON (`HR-01`, exit 30).
  - Randomness balances strictly described as prepaid non-transferable utility credits
    with stable utility pricing (`HR-04`).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import pathlib
import re
import sys
import zlib
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

CANONICAL_CHAIN_ID = "5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9"
EXIT_OK = 0
EXIT_INVALID_SPEC = 2
EXIT_SECRET_DETECTED = 30

SUPPORTED_ARCHETYPES: Tuple[str, ...] = (
    "roulette",
    "plinko",
    "crash",
    "hilo",
    "lottery",
    "custom_modulo",
)

DEFAULT_PLINKO_16_BPS: Tuple[int, ...] = (
    1100000,
    180000,
    45000,
    18000,
    13000,
    11000,
    10000,
    9000,
    7000,
    9000,
    10000,
    11000,
    13000,
    18000,
    45000,
    180000,
    1100000,
)

DEFAULT_PLINKO_12_BPS: Tuple[int, ...] = (
    320000,
    90000,
    30000,
    15000,
    11000,
    9000,
    7000,
    9000,
    11000,
    15000,
    30000,
    90000,
    320000,
)

DEFAULT_PLINKO_8_BPS: Tuple[int, ...] = (
    120000,
    40000,
    16000,
    10000,
    6000,
    10000,
    16000,
    40000,
    120000,
)

# Self-scan-clean secret detectors (HR-01)
_PEM_DASH = "-" * 5
_RX_WIF = re.compile(r"(?<![A-Za-z0-9_])5[HJK][1-9A-HJ-NP-Za-km-z]{49}(?![A-Za-z0-9_])")
_RX_PVT = re.compile(r"\bPVT_(?:K1|R1|WA)_[1-9A-HJ-NP-Za-km-z]{40,60}\b")
_RX_PW5 = re.compile(r"\bPW5[1-9A-HJ-NP-Za-km-z]{45,60}\b")
_RX_PEM = re.compile(_PEM_DASH + r"BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY" + _PEM_DASH)
_RX_EOS_NAME = re.compile(r"^[a-z1-5.]{1,12}$")
_RX_CPP_IDENT = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
_RX_DOMAIN_TAG = re.compile(r"^[A-Z0-9_]{4,32}$")


def detect_secret_in_text(text: str) -> Optional[str]:
    if _RX_WIF.search(text):
        return "eos_wif_private_key"
    if _RX_PVT.search(text):
        return "eos_pvt_private_key"
    if _RX_PW5.search(text):
        return "keosd_wallet_password"
    if _RX_PEM.search(text):
        return "pem_private_key"
    return None


def exact_u32_reject_limit(modulus: int) -> int:
    if modulus < 2 or modulus > 1_000_000:
        raise ValueError(f"modulus must be in [2, 1000000], got {modulus}")
    return (0x100000000 // modulus) * modulus


def _to_pascal_case(slug: str) -> str:
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", slug) if p]
    if not parts:
        return "Sp8deQuantumGame"
    out = "".join(p[:1].upper() + p[1:] for p in parts)
    return ("G" + out) if out[0].isdigit() else out


def _default_plinko_bps(rows: int) -> List[int]:
    if rows == 8:
        return list(DEFAULT_PLINKO_8_BPS)
    if rows == 12:
        return list(DEFAULT_PLINKO_12_BPS)
    return list(DEFAULT_PLINKO_16_BPS)


def compute_theoretical_rtp_bps(spec: Mapping[str, Any]) -> int:
    arch = str(spec["archetype"])
    modulus = int(spec["modulus"])
    edge_bps = int(spec["house_edge_bps"])
    if arch == "roulette":
        if bool(spec.get("la_partage", True)) and modulus == 37:
            # Even-money bet with French La Partage: (18 * 20000 + 1 * 5000) / 37 = 365000 / 37 = 9864 bps
            return (18 * 20000 + 5000) // 37
        # Straight / standard single-zero bet: 360000 / modulus
        return 360000 // modulus
    if arch == "plinko":
        rows = int(spec["rows"])
        table = [int(x) for x in spec["plinko_payout_bps"]]
        total_num = sum(math.comb(rows, k) * table[k] for k in range(rows + 1))
        return total_num // (1 << rows)
    if arch == "crash":
        # Default 2.00x (20000 bps) auto-cashout target
        rtp_bps = 10000 - edge_bps
        target_bps = 20000
        win_outcomes = (modulus * rtp_bps) // target_bps
        return (win_outcomes * target_bps) // modulus
    if arch == "hilo":
        # Default base_rank = 6 ('8'), HIGHER -> 24 winning cards out of 52
        rtp_bps = 10000 - edge_bps
        mult_bps = (52 * rtp_bps) // 24
        return (24 * mult_bps) // 52
    if arch == "lottery":
        # 4-digit lottery exact suffix schedule: (1*50000000 + 9*2500000 + 90*200000 + 900*8000) / 10000 = 9770 bps
        return (1 * 50000000 + 9 * 2500000 + 90 * 200000 + 900 * 8000) // 10000
    # custom_modulo: default win_under = modulus // 2
    win_under = max(1, modulus // 2)
    mult_bps = (modulus * (10000 - edge_bps)) // win_under
    return (win_under * mult_bps) // modulus


def _build_unsigned_esr_uri(contract_account: str, action_name: str, hex_payload_preview: str) -> str:
    """Build deterministic unsigned EEP-7 esr:// preview URI (zero private keys)."""
    envelope = json.dumps(
        {
            "chain_id": CANONICAL_CHAIN_ID,
            "req": ["action", {"account": contract_account, "name": action_name, "data": hex_payload_preview}],
            "unsigned": True,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    compressed = zlib.compress(envelope, level=9)[2:-4]
    token = base64.urlsafe_b64encode(b"\x02" + compressed).decode("ascii").rstrip("=")
    return f"esr://{token}"


def normalize_and_validate_spec(raw: Mapping[str, Any]) -> Dict[str, Any]:
    archetype = str(raw.get("archetype", "roulette")).strip().lower()
    if archetype not in SUPPORTED_ARCHETYPES:
        raise ValueError(f"Unsupported archetype {archetype!r}; must be one of {SUPPORTED_ARCHETYPES}")

    slug_default = f"quantum_{archetype}"
    game_slug = re.sub(r"[^a-z0-9_]+", "_", str(raw.get("game_slug", slug_default)).strip().lower()).strip("_")
    if not game_slug:
        game_slug = slug_default

    title = str(raw.get("title") or f"SP8DE {_to_pascal_case(game_slug)}").strip()
    contract_name = str(raw.get("contract_name") or f"sp8de_{archetype[:6]}").strip().lower()
    if not _RX_CPP_IDENT.fullmatch(contract_name):
        raise ValueError(f"Invalid contract_name {contract_name!r}; expected lowercase C++ identifier")

    contract_account = str(raw.get("contract_account") or "spade.arcade").strip().lower()
    if not _RX_EOS_NAME.fullmatch(contract_account):
        raise ValueError(f"Invalid 12-char Antelope contract_account {contract_account!r}")

    token_contract = str(raw.get("token_contract") or "eosio.token").strip().lower()
    if not _RX_EOS_NAME.fullmatch(token_contract):
        raise ValueError(f"Invalid token_contract {token_contract!r}")

    rows = int(raw.get("rows", 16))
    if archetype == "plinko":
        if rows not in (8, 12, 16):
            raise ValueError(f"Plinko rows must be 8, 12, or 16, got {rows}")
        modulus = 1 << rows
        plinko_bps = [int(v) for v in raw.get("plinko_payout_bps", _default_plinko_bps(rows))]
        if len(plinko_bps) != rows + 1 or any(v < 0 for v in plinko_bps):
            raise ValueError(f"plinko_payout_bps must contain exactly {rows + 1} non-negative integer bps entries")
    else:
        rows = int(raw.get("rows", 0))
        default_mod = {
            "roulette": 37,
            "crash": 1000000,
            "hilo": 52,
            "lottery": 10000,
            "custom_modulo": 100,
        }[archetype]
        modulus = int(raw.get("modulus", default_mod))
        if archetype == "hilo" and modulus != 52:
            raise ValueError("hilo archetype requires modulus == 52")
        if archetype == "lottery" and modulus != 10000:
            raise ValueError("lottery archetype requires modulus == 10000")
        plinko_bps = list(DEFAULT_PLINKO_16_BPS)

    reject_limit = exact_u32_reject_limit(modulus)

    house_edge_bps = int(raw.get("house_edge_bps", 135 if archetype == "roulette" else 150))
    if house_edge_bps < 0 or house_edge_bps > 2000:
        raise ValueError(f"house_edge_bps must be in [0, 2000], got {house_edge_bps}")

    protocol_fee_bps = int(raw.get("protocol_fee_bps", 0))
    if protocol_fee_bps < 0 or protocol_fee_bps > 500:
        raise ValueError(f"protocol_fee_bps must be in [0, 500], got {protocol_fee_bps}")

    max_exposure_bps = int(raw.get("max_exposure_bps", 2500))
    if max_exposure_bps < 1 or max_exposure_bps > 2500:
        raise ValueError(f"max_exposure_bps must be in [1, 2500] (Quarter-Kelly ceiling), got {max_exposure_bps}")

    default_max_payout = {
        "roulette": 360000,
        "plinko": max(plinko_bps),
        "crash": 1000000,
        "hilo": (52 * (10000 - house_edge_bps)) // 4,
        "lottery": 50000000,
        "custom_modulo": modulus * (10000 - house_edge_bps),
    }[archetype]
    max_payout_bps = int(raw.get("max_payout_bps", default_max_payout))
    if max_payout_bps < 10000:
        raise ValueError(f"max_payout_bps must be >= 10000 (1.00x), got {max_payout_bps}")

    min_wager_units = int(raw.get("min_wager_units", 1000))
    max_wager_units = int(raw.get("max_wager_units", 5000000))
    if min_wager_units <= 0 or max_wager_units < min_wager_units:
        raise ValueError("Invalid min_wager_units / max_wager_units bounds")

    default_pool_mode = int(raw.get("default_pool_mode", 0))
    if default_pool_mode not in (0, 1, 2, 3):
        raise ValueError(f"default_pool_mode must be 0, 1, 2, or 3, got {default_pool_mode}")

    min_quorum_k = int(raw.get("min_quorum_k", 2 if default_pool_mode == 2 else 1))
    if min_quorum_k < 1 or min_quorum_k > 16:
        raise ValueError(f"min_quorum_k must be in [1, 16], got {min_quorum_k}")

    domain_tag = str(raw.get("domain_tag") or f"SP8DE_{archetype.upper()[:12]}_V1").strip().upper()
    if not _RX_DOMAIN_TAG.fullmatch(domain_tag):
        raise ValueError(f"Invalid domain_tag {domain_tag!r}; expected [A-Z0-9_]{{4,32}}")

    la_partage = bool(raw.get("la_partage", archetype == "roulette" and modulus == 37))

    normalized: Dict[str, Any] = {
        "schema_version": "1.0.0",
        "canonical_chain_id": CANONICAL_CHAIN_ID,
        "game_slug": game_slug,
        "pascal_name": _to_pascal_case(game_slug),
        "title": title,
        "archetype": archetype,
        "contract_name": contract_name,
        "contract_account": contract_account,
        "token_contract": token_contract,
        "token_symbol": "4,SPX",
        "modulus": modulus,
        "reject_limit_u32": reject_limit,
        "rows": rows if archetype == "plinko" else 0,
        "plinko_payout_bps": plinko_bps if archetype == "plinko" else [],
        "la_partage": la_partage,
        "house_edge_bps": house_edge_bps,
        "protocol_fee_bps": protocol_fee_bps,
        "max_exposure_bps": max_exposure_bps,
        "max_payout_bps": max_payout_bps,
        "min_wager_units": min_wager_units,
        "max_wager_units": max_wager_units,
        "default_pool_mode": default_pool_mode,
        "min_quorum_k": min_quorum_k,
        "domain_tag": domain_tag,
        "session_permission": "spade.play",
        "max_session_ttl_sec": 7200,
        "utility_credit_model": "prepaid non-transferable utility credits with stable utility pricing",
        "entropy_pool_modes": {
            "0": "PUBLIC_REPUTATION_POOL",
            "1": "OWN_DEVICES_ONLY",
            "2": "FRIENDS_AND_FAMILY_QUORUM",
            "3": "HYBRID_PUBLIC_XOR_FRIENDS",
        },
        "pool_dev_commitment_tag": "SP8DE_POOL_DEV_V1",
        "hybrid_pool_tag": "SP8DE_HYBRID_POOL_V1",
    }
    normalized["theoretical_rtp_bps"] = compute_theoretical_rtp_bps(normalized)
    normalized["unsigned_launch_esr"] = _build_unsigned_esr_uri(
        contract_account,
        "createtable",
        f"pool_mode={default_pool_mode};kelly_bps={max_exposure_bps}",
    )
    return normalized


def _render_archetype_cpp_math(spec: Mapping[str, Any]) -> str:
    arch = str(spec["archetype"])
    modulus = int(spec["modulus"])
    edge_bps = int(spec["house_edge_bps"])
    max_payout_bps = int(spec["max_payout_bps"])

    if arch == "roulette":
        return f"""
    // Archetype: Quantum European / French Roulette (`0..{modulus - 1}`)
    // choice_param: bet_type (`0=STRAIGHT 36x`, `1=SPLIT 18x`, `2=STREET 12x`, `3=CORNER 9x`,
    //                         `4=SIX_LINE 6x`, `5=DOZEN_COL 3x`, `6=EVEN_MONEY 2x + La Partage`)
    // choice_mask:  64-bit pocket bitmask (`(1ULL << pocket)` set for covered pockets `0..{modulus - 1}`)
    static uint32_t popcount_u64(uint64_t mask) noexcept {{
        uint32_t c = 0U;
        while (mask != 0ULL) {{
            mask &= (mask - 1ULL);
            ++c;
        }}
        return c;
    }}

    static uint64_t expected_gross_mult_bps(uint32_t bet_type, uint32_t covered) {{
        switch (bet_type) {{
            case 0U: eosio::check(covered == 1U, "STRAIGHT requires 1 pocket"); return 360000ULL;
            case 1U: eosio::check(covered == 2U, "SPLIT requires 2 pockets"); return 180000ULL;
            case 2U: eosio::check(covered == 3U, "STREET requires 3 pockets"); return 120000ULL;
            case 3U: eosio::check(covered == 4U, "CORNER requires 4 pockets"); return 90000ULL;
            case 4U: eosio::check(covered == 6U, "SIX_LINE requires 6 pockets"); return 60000ULL;
            case 5U: eosio::check(covered == 12U, "DOZEN_COL requires 12 pockets"); return 30000ULL;
            case 6U: eosio::check(covered == 18U, "EVEN_MONEY requires 18 pockets"); return 20000ULL;
            default: eosio::check(false, "unsupported roulette bet_type"); return 0ULL;
        }}
    }}

    static int64_t compute_outcome_payout(
        uint32_t outcome,
        int64_t wager_units,
        uint32_t choice_param,
        uint64_t choice_mask,
        bool la_partage,
        uint16_t /*house_edge_bps*/
    ) {{
        const uint64_t valid_domain_mask = (OUTCOME_MODULUS >= 64U)
            ? ~0ULL
            : ((1ULL << OUTCOME_MODULUS) - 1ULL);
        const uint64_t clean_mask = choice_mask & valid_domain_mask;
        const uint32_t covered = popcount_u64(clean_mask);
        const uint64_t gross_bps = expected_gross_mult_bps(choice_param, covered);
        if (choice_param == 6U) {{
            eosio::check((clean_mask & 1ULL) == 0ULL, "EVEN_MONEY mask cannot include pocket 0");
            if (outcome == 0U && la_partage) {{
                return wager_units / 2LL;
            }}
        }}
        if (((clean_mask >> outcome) & 1ULL) != 0ULL) {{
            return static_cast<int64_t>((static_cast<__uint128_t>(wager_units) * gross_bps) / 10000ULL);
        }}
        return 0LL;
    }}

    static int64_t compute_worst_case_liability(
        int64_t wager_units,
        uint32_t choice_param,
        uint64_t choice_mask,
        bool la_partage,
        uint16_t house_edge_bps
    ) {{
        int64_t worst_net = 0LL;
        for (uint32_t p = 0U; p < OUTCOME_MODULUS; ++p) {{
            const int64_t gross = compute_outcome_payout(p, wager_units, choice_param, choice_mask, la_partage, house_edge_bps);
            const int64_t net = (gross > wager_units) ? (gross - wager_units) : 0LL;
            if (net > worst_net) worst_net = net;
        }}
        return worst_net;
    }}
"""

    if arch == "plinko":
        rows = int(spec["rows"])
        bps_list = ", ".join(f"{int(v)}ULL" for v in spec["plinko_payout_bps"])
        return f"""
    // Archetype: Quantum {rows}-Row Photonic Plinko (`M = {1 << rows}`)
    static constexpr uint32_t PLINKO_ROWS = {rows}U;
    static constexpr uint64_t PLINKO_PAYOUT_BPS[{rows + 1}] = {{ {bps_list} }};

    static uint32_t popcount_bits(uint32_t val, uint32_t bit_count) noexcept {{
        uint32_t mask = (bit_count >= 32U) ? ~0U : ((1U << bit_count) - 1U);
        uint32_t v = val & mask;
        uint32_t c = 0U;
        while (v != 0U) {{
            v &= (v - 1U);
            ++c;
        }}
        return c;
    }}

    static int64_t compute_outcome_payout(
        uint32_t outcome,
        int64_t wager_units,
        uint32_t /*choice_param*/,
        uint64_t /*choice_mask*/,
        bool /*la_partage*/,
        uint16_t /*house_edge_bps*/
    ) {{
        const uint32_t bucket = popcount_bits(outcome, PLINKO_ROWS);
        eosio::check(bucket <= PLINKO_ROWS, "plinko bucket out of bounds");
        const uint64_t mult_bps = PLINKO_PAYOUT_BPS[bucket];
        return static_cast<int64_t>((static_cast<__uint128_t>(wager_units) * mult_bps) / 10000ULL);
    }}

    static int64_t compute_worst_case_liability(
        int64_t wager_units,
        uint32_t /*choice_param*/,
        uint64_t /*choice_mask*/,
        bool /*la_partage*/,
        uint16_t /*house_edge_bps*/
    ) {{
        uint64_t max_bps = 0ULL;
        for (uint32_t i = 0U; i <= PLINKO_ROWS; ++i) {{
            if (PLINKO_PAYOUT_BPS[i] > max_bps) max_bps = PLINKO_PAYOUT_BPS[i];
        }}
        const int64_t max_gross = static_cast<int64_t>((static_cast<__uint128_t>(wager_units) * max_bps) / 10000ULL);
        return (max_gross > wager_units) ? (max_gross - wager_units) : 0LL;
    }}
"""

    if arch == "crash":
        return f"""
    // Archetype: Quantum Non-Abortable Crash (`M = {modulus}`, pure `__uint128_t` inverse CDF)
    // choice_param: player auto-cashout target in bps (`10100 .. {max_payout_bps}`)
    static constexpr uint64_t MAX_CRASH_PAYOUT_BPS = {max_payout_bps}ULL;

    static uint64_t derive_crash_Curve_bps(uint32_t outcome, uint16_t house_edge_bps) noexcept {{
        const uint64_t rtp_bps = 10000ULL - static_cast<uint64_t>(house_edge_bps);
        const uint64_t denom = static_cast<uint64_t>(OUTCOME_MODULUS) - static_cast<uint64_t>(outcome);
        const uint64_t raw_bps = static_cast<uint64_t>(
            (static_cast<__uint128_t>(OUTCOME_MODULUS) * static_cast<__uint128_t>(rtp_bps)) /
            static_cast<__uint128_t>(denom)
        );
        if (raw_bps < 10000ULL) return 10000ULL;
        return (raw_bps > MAX_CRASH_PAYOUT_BPS) ? MAX_CRASH_PAYOUT_BPS : raw_bps;
    }}

    static int64_t compute_outcome_payout(
        uint32_t outcome,
        int64_t wager_units,
        uint32_t choice_param,
        uint64_t /*choice_mask*/,
        bool /*la_partage*/,
        uint16_t house_edge_bps
    ) {{
        eosio::check(choice_param >= 10100U && choice_param <= MAX_CRASH_PAYOUT_BPS, "crash target_bps out of bounds");
        const uint64_t crash_bps = derive_crash_Curve_bps(outcome, house_edge_bps);
        if (crash_bps >= static_cast<uint64_t>(choice_param)) {{
            return static_cast<int64_t>((static_cast<__uint128_t>(wager_units) * choice_param) / 10000ULL);
        }}
        return 0LL;
    }}

    static int64_t compute_worst_case_liability(
        int64_t wager_units,
        uint32_t choice_param,
        uint64_t /*choice_mask*/,
        bool /*la_partage*/,
        uint16_t /*house_edge_bps*/
    ) {{
        eosio::check(choice_param >= 10100U && choice_param <= MAX_CRASH_PAYOUT_BPS, "crash target_bps out of bounds");
        const int64_t gross = static_cast<int64_t>((static_cast<__uint128_t>(wager_units) * choice_param) / 10000ULL);
        return (gross > wager_units) ? (gross - wager_units) : 0LL;
    }}
"""

    if arch == "hilo":
        return f"""
    // Archetype: Quantum 52-Card Hi-Lo Duel (`M = 52`, `rank = outcome % 13`, `suit = outcome / 13`)
    // choice_param: `base_rank` in `0..12` (`2..A`)
    // choice_mask:  direction (`0 = LOWER`, `1 = HIGHER`, `2 = EXACT_RANK`)
    static uint32_t winning_card_count(uint32_t base_rank, uint64_t direction) {{
        eosio::check(base_rank <= 12U, "base_rank must be in 0..12");
        if (direction == 0ULL) {{
            eosio::check(base_rank >= 1U, "LOWER requires base_rank >= 1");
            return 4U * base_rank;
        }}
        if (direction == 1ULL) {{
            eosio::check(base_rank <= 11U, "HIGHER requires base_rank <= 11");
            return 4U * (12U - base_rank);
        }}
        eosio::check(direction == 2ULL, "direction must be 0 (LOWER), 1 (HIGHER), or 2 (EXACT)");
        return 4U;
    }}

    static int64_t compute_outcome_payout(
        uint32_t outcome,
        int64_t wager_units,
        uint32_t choice_param,
        uint64_t choice_mask,
        bool /*la_partage*/,
        uint16_t house_edge_bps
    ) {{
        const uint32_t win_cards = winning_card_count(choice_param, choice_mask);
        const uint64_t rtp_bps = 10000ULL - static_cast<uint64_t>(house_edge_bps);
        const uint64_t mult_bps = (52ULL * rtp_bps) / static_cast<uint64_t>(win_cards);
        const uint32_t drawn_rank = outcome % 13U;
        const bool won = (choice_mask == 0ULL && drawn_rank < choice_param)
                      || (choice_mask == 1ULL && drawn_rank > choice_param)
                      || (choice_mask == 2ULL && drawn_rank == choice_param);
        if (!won) return 0LL;
        return static_cast<int64_t>((static_cast<__uint128_t>(wager_units) * mult_bps) / 10000ULL);
    }}

    static int64_t compute_worst_case_liability(
        int64_t wager_units,
        uint32_t choice_param,
        uint64_t choice_mask,
        bool /*la_partage*/,
        uint16_t house_edge_bps
    ) {{
        const uint32_t win_cards = winning_card_count(choice_param, choice_mask);
        const uint64_t rtp_bps = 10000ULL - static_cast<uint64_t>(house_edge_bps);
        const uint64_t mult_bps = (52ULL * rtp_bps) / static_cast<uint64_t>(win_cards);
        const int64_t gross = static_cast<int64_t>((static_cast<__uint128_t>(wager_units) * mult_bps) / 10000ULL);
        return (gross > wager_units) ? (gross - wager_units) : 0LL;
    }}
"""

    if arch == "lottery":
        return """
    // Archetype: Quantum 4-Digit Power Lottery (`M = 10000`, `0000..9999`)
    // Tier 1 (exact 4 digits): 5000.00x (`50000000 bps`)
    // Tier 2 (last 3 digits):   250.00x (`2500000 bps`)
    // Tier 3 (last 2 digits):    20.00x (`200000 bps`)
    // Tier 4 (last 1 digit):      0.80x (`8000 bps`)
    static int64_t compute_outcome_payout(
        uint32_t outcome,
        int64_t wager_units,
        uint32_t choice_param,
        uint64_t /*choice_mask*/,
        bool /*la_partage*/,
        uint16_t /*house_edge_bps*/
    ) {
        eosio::check(choice_param < 10000U, "lottery ticket pick must be in 0..9999");
        uint64_t mult_bps = 0ULL;
        if (outcome == choice_param) {
            mult_bps = 50000000ULL;
        } else if ((outcome % 1000U) == (choice_param % 1000U)) {
            mult_bps = 2500000ULL;
        } else if ((outcome % 100U) == (choice_param % 100U)) {
            mult_bps = 200000ULL;
        } else if ((outcome % 10U) == (choice_param % 10U)) {
            mult_bps = 8000ULL;
        }
        if (mult_bps == 0ULL) return 0LL;
        return static_cast<int64_t>((static_cast<__uint128_t>(wager_units) * mult_bps) / 10000ULL);
    }

    static int64_t compute_worst_case_liability(
        int64_t wager_units,
        uint32_t choice_param,
        uint64_t /*choice_mask*/,
        bool /*la_partage*/,
        uint16_t /*house_edge_bps*/
    ) {
        eosio::check(choice_param < 10000U, "lottery ticket pick must be in 0..9999");
        const int64_t max_gross = static_cast<int64_t>((static_cast<__uint128_t>(wager_units) * 50000000ULL) / 10000ULL);
        return (max_gross > wager_units) ? (max_gross - wager_units) : 0LL;
    }
"""

    # custom_modulo
    return f"""
    // Archetype: Custom Quantum Modulo (`M = {modulus}`, win if `outcome < choice_param`)
    static int64_t compute_outcome_payout(
        uint32_t outcome,
        int64_t wager_units,
        uint32_t choice_param,
        uint64_t /*choice_mask*/,
        bool /*la_partage*/,
        uint16_t house_edge_bps
    ) {{
        eosio::check(choice_param >= 1U && choice_param < OUTCOME_MODULUS, "win_under threshold out of bounds");
        const uint64_t rtp_bps = 10000ULL - static_cast<uint64_t>(house_edge_bps);
        const uint64_t mult_bps = (static_cast<uint64_t>(OUTCOME_MODULUS) * rtp_bps) / static_cast<uint64_t>(choice_param);
        if (outcome >= choice_param) return 0LL;
        return static_cast<int64_t>((static_cast<__uint128_t>(wager_units) * mult_bps) / 10000ULL);
    }}

    static int64_t compute_worst_case_liability(
        int64_t wager_units,
        uint32_t choice_param,
        uint64_t /*choice_mask*/,
        bool /*la_partage*/,
        uint16_t house_edge_bps
    ) {{
        eosio::check(choice_param >= 1U && choice_param < OUTCOME_MODULUS, "win_under threshold out of bounds");
        const uint64_t rtp_bps = 10000ULL - static_cast<uint64_t>(house_edge_bps);
        const uint64_t mult_bps = (static_cast<uint64_t>(OUTCOME_MODULUS) * rtp_bps) / static_cast<uint64_t>(choice_param);
        const int64_t gross = static_cast<int64_t>((static_cast<__uint128_t>(wager_units) * mult_bps) / 10000ULL);
        return (gross > wager_units) ? (gross - wager_units) : 0LL;
    }}
"""


def render_contract_hpp(spec: Mapping[str, Any]) -> str:
    cname = str(spec["contract_name"])
    caccount = str(spec["contract_account"])
    tok_contract = str(spec["token_contract"])
    modulus = int(spec["modulus"])
    edge_bps = int(spec["house_edge_bps"])
    fee_bps = int(spec["protocol_fee_bps"])
    max_exp_bps = int(spec["max_exposure_bps"])
    min_wager = int(spec["min_wager_units"])
    max_wager = int(spec["max_wager_units"])
    domain_tag = str(spec["domain_tag"])
    arch_math = _render_archetype_cpp_math(spec)

    return f"""// SPDX-License-Identifier: Apache-2.0
// SP8DE Provably Fair Arcade Contract: `{spec["title"]}` (`{caccount}`)
// Generated deterministically by `sp8de-create-game/scripts/scaffold_sp8de_game.py`.
// Pure integer consensus math (`int64_t` / `uint64_t` / `__uint128_t` only — zero floats).
// Public randomness draws on `quant.random` / `qrandom.para` consume prepaid non-transferable
// utility credits with stable utility pricing (`HR-04`).

#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <eosio/asset.hpp>
#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/singleton.hpp>
#include <eosio/system.hpp>
#include <eosio/time.hpp>

namespace {cname} {{

using eosio::operator""_n;

static constexpr eosio::symbol SPX_SYMBOL = eosio::symbol("SPX", 4);
static constexpr uint32_t OUTCOME_MODULUS = {modulus}U;
static constexpr uint64_t REJECT_LIMIT = (0x100000000ULL / static_cast<uint64_t>(OUTCOME_MODULUS)) * static_cast<uint64_t>(OUTCOME_MODULUS);
static_assert(OUTCOME_MODULUS >= 2U, "OUTCOME_MODULUS must be >= 2");
static_assert(REJECT_LIMIT % static_cast<uint64_t>(OUTCOME_MODULUS) == 0ULL, "REJECT_LIMIT must eliminate modulo bias");

static constexpr uint16_t DEFAULT_HOUSE_EDGE_BPS     = {edge_bps}U;
static constexpr uint16_t DEFAULT_PROTOCOL_FEE_BPS   = {fee_bps}U;
static constexpr uint16_t DEFAULT_MAX_EXPOSURE_BPS   = {max_exp_bps}U;
static constexpr uint16_t MAX_QUARTER_KELLY_BPS      = 2500U;
static constexpr uint32_t MAX_SESSION_TTL_SEC        = 7200U;
static constexpr int64_t  MIN_WAGER_UNITS            = {min_wager}LL;
static constexpr int64_t  MAX_WAGER_UNITS            = {max_wager}LL;
static constexpr int64_t  MIN_PUBLIC_REP_STAKE_UNITS = 1000000000LL; // 100,000.0000 SPX
static constexpr uint16_t MIN_PUBLIC_REP_QUALITY_BPS = 9500U;
static constexpr uint32_t MAX_CIRCLE_DEVICES         = 16U;

enum EntropyPoolMode : uint8_t {{
    PUBLIC_REPUTATION_POOL    = 0U,
    OWN_DEVICES_ONLY          = 1U,
    FRIENDS_AND_FAMILY_QUORUM = 2U,
    HYBRID_PUBLIC_XOR_FRIENDS = 3U
}};

static constexpr const char* DOMAIN_TAG_ROUND      = "{domain_tag}";
static constexpr const char* DOMAIN_TAG_POOL_DEV   = "SP8DE_POOL_DEV_V1";    // 17B + 32B salt + 33B pub_r1 = 82B
static constexpr const char* DOMAIN_TAG_HYBRID_MIX = "SP8DE_HYBRID_POOL_V1"; // 20B + 32B pub + 32B friends = 84B

struct [[eosio::table("config")]] game_config {{
    eosio::name admin_account         = "{caccount}"_n;
    eosio::name token_contract        = "{tok_contract}"_n;
    bool        paused                = false;
    uint16_t    protocol_fee_bps      = DEFAULT_PROTOCOL_FEE_BPS;
    uint64_t    next_table_id         = 1ULL;
    uint64_t    next_round_id         = 1ULL;
    int64_t     vault_available_units = 0LL;
    int64_t     total_wagered_units   = 0LL;
    int64_t     total_paid_units      = 0LL;
    int64_t     total_fee_units       = 0LL;

    EOSLIB_SERIALIZE(game_config,
        (admin_account)(token_contract)(paused)(protocol_fee_bps)
        (next_table_id)(next_round_id)(vault_available_units)
        (total_wagered_units)(total_paid_units)(total_fee_units))
}};
using config_singleton = eosio::singleton<"config"_n, game_config>;

struct [[eosio::table("tables")]] table_row {{
    uint64_t                        table_id               = 0ULL;
    eosio::name                     creator                = {{}};
    uint8_t                         pool_mode              = PUBLIC_REPUTATION_POOL;
    uint8_t                         min_quorum_k           = 1U;
    uint16_t                        max_exposure_bps       = DEFAULT_MAX_EXPOSURE_BPS;
    uint16_t                        house_edge_bps         = DEFAULT_HOUSE_EDGE_BPS;
    bool                            la_partage             = {"true" if spec["la_partage"] else "false"};
    bool                            active                 = true;
    eosio::checksum256              table_salt             = {{}};
    std::vector<std::vector<uint8_t>> approved_pubkeys_33b = {{}};
    std::vector<eosio::checksum256> approved_commitments   = {{}};

    uint64_t primary_key() const {{ return table_id; }}

    EOSLIB_SERIALIZE(table_row,
        (table_id)(creator)(pool_mode)(min_quorum_k)(max_exposure_bps)
        (house_edge_bps)(la_partage)(active)(table_salt)
        (approved_pubkeys_33b)(approved_commitments))
}};
using tables_index = eosio::multi_index<"tables"_n, table_row>;

struct [[eosio::table("sessions")]] play_session_row {{
    eosio::name          player                    = {{}};
    std::vector<uint8_t> session_pubkey_33b        = {{}};
    eosio::time_point_sec expires_at               = {{}};
    int64_t              max_wager_units           = MAX_WAGER_UNITS;
    bool                 transfer_rights_forbidden = true;

    uint64_t primary_key() const {{ return player.value; }}

    EOSLIB_SERIALIZE(play_session_row,
        (player)(session_pubkey_33b)(expires_at)(max_wager_units)(transfer_rights_forbidden))
}};
using sessions_index = eosio::multi_index<"sessions"_n, play_session_row>;

struct [[eosio::table("rounds")]] round_row {{
    uint64_t           round_id     = 0ULL;
    uint64_t           table_id     = 0ULL;
    eosio::name        player       = {{}};
    int64_t            wager_units  = 0LL;
    uint32_t           choice_param = 0U;
    uint64_t           choice_mask  = 0ULL;
    uint32_t           outcome      = 0U;
    int64_t            payout_units = 0LL;
    int64_t            fee_units    = 0LL;
    eosio::checksum256 pool_seed    = {{}};

    uint64_t primary_key() const {{ return round_id; }}

    EOSLIB_SERIALIZE(round_row,
        (round_id)(table_id)(player)(wager_units)(choice_param)
        (choice_mask)(outcome)(payout_units)(fee_units)(pool_seed))
}};
using rounds_index = eosio::multi_index<"rounds"_n, round_row>;

class [[eosio::contract("{cname}")]] {cname}_contract : public eosio::contract {{
public:
    using contract::contract;

    [[eosio::on_notify("*::transfer")]]
    void on_transfer(eosio::name from, eosio::name to, eosio::asset quantity, std::string memo);

    [[eosio::action]]
    void init(eosio::name admin_account, eosio::name token_contract, uint16_t protocol_fee_bps);

    [[eosio::action]]
    void setpause(bool paused);

    [[eosio::action]]
    void createtable(
        eosio::name creator,
        uint8_t pool_mode,
        uint8_t min_quorum_k,
        uint16_t max_exposure_bps,
        uint16_t house_edge_bps,
        bool la_partage,
        eosio::checksum256 table_salt,
        std::vector<std::vector<uint8_t>> initial_pubkeys_33b,
        std::vector<eosio::checksum256> initial_commitments
    );

    [[eosio::action]]
    void approvedev(
        uint64_t table_id,
        std::vector<uint8_t> pubkey_33b,
        eosio::checksum256 salted_commitment
    );

    [[eosio::action]]
    void revokedev(
        uint64_t table_id,
        std::vector<uint8_t> pubkey_33b,
        eosio::checksum256 salted_commitment
    );

    [[eosio::action]]
    void authsession(
        eosio::name player,
        std::vector<uint8_t> session_pubkey_33b,
        uint32_t ttl_sec,
        int64_t max_wager_units
    );

    [[eosio::action]]
    void submitround(
        uint64_t table_id,
        eosio::name player,
        int64_t wager_units,
        uint32_t choice_param,
        uint64_t choice_mask,
        eosio::checksum256 public_pool_draw,
        int64_t public_gen_staked_units,
        uint16_t public_gen_quality_bps,
        std::vector<std::vector<uint8_t>> signer_pubkeys_33b,
        std::vector<eosio::checksum256> device_entropy_32b
    );

    [[eosio::action]]
    void evroundsettl(
        uint64_t round_id,
        uint64_t table_id,
        eosio::name player,
        int64_t wager_units,
        uint32_t outcome,
        int64_t payout_units,
        int64_t fee_units,
        eosio::checksum256 pool_seed
    );

    // Vendor-unlinkable 82-byte commitment: SHA256("SP8DE_POOL_DEV_V1" || table_salt_32b || pub_r1_33b)
    static eosio::checksum256 compute_pool_dev_commitment(
        const eosio::checksum256& table_salt,
        const std::vector<uint8_t>& pub_r1_33b
    ) {{
        eosio::check(pub_r1_33b.size() == 33U, "PUB_R1_ compressed key must be 33 bytes");
        eosio::check(pub_r1_33b[0] == 0x02U || pub_r1_33b[0] == 0x03U, "invalid compressed P-256 prefix");
        std::array<uint8_t, 82> preimage{{}};
        std::memcpy(preimage.data(), DOMAIN_TAG_POOL_DEV, 17U);
        const auto salt_bytes = table_salt.extract_as_byte_array();
        std::memcpy(preimage.data() + 17U, salt_bytes.data(), 32U);
        std::memcpy(preimage.data() + 49U, pub_r1_33b.data(), 33U);
        return eosio::sha256(reinterpret_cast<const char*>(preimage.data()), preimage.size());
    }}

    static uint32_t sample_unbiased_outcome(uint64_t round_id, const eosio::checksum256& pool_seed) {{
        const size_t tag_len = std::strlen(DOMAIN_TAG_ROUND);
        const auto seed_bytes = pool_seed.extract_as_byte_array();
        std::vector<uint8_t> buf(tag_len + 8U + 32U + 4U, 0U);
        std::memcpy(buf.data(), DOMAIN_TAG_ROUND, tag_len);
        for (uint32_t i = 0U; i < 8U; ++i) {{
            buf[tag_len + i] = static_cast<uint8_t>((round_id >> (8U * i)) & 0xFFU);
        }}
        std::memcpy(buf.data() + tag_len + 8U, seed_bytes.data(), 32U);

        for (uint32_t attempt = 0U; attempt < 256U; ++attempt) {{
            for (uint32_t j = 0U; j < 4U; ++j) {{
                buf[tag_len + 40U + j] = static_cast<uint8_t>((attempt >> (8U * j)) & 0xFFU);
            }}
            const eosio::checksum256 digest = eosio::sha256(
                reinterpret_cast<const char*>(buf.data()),
                buf.size()
            );
            const auto d = digest.extract_as_byte_array();
            const uint32_t candidate =
                static_cast<uint32_t>(d[0]) |
                (static_cast<uint32_t>(d[1]) << 8U) |
                (static_cast<uint32_t>(d[2]) << 16U) |
                (static_cast<uint32_t>(d[3]) << 24U);
            if (static_cast<uint64_t>(candidate) < REJECT_LIMIT) {{
                return candidate % OUTCOME_MODULUS;
            }}
        }}
        eosio::check(false, "rejection sampler exhausted 256 attempts");
        return 0U;
    }}
{arch_math}
}};

}} // namespace {cname}
"""


def render_contract_cpp(spec: Mapping[str, Any]) -> str:
    cname = str(spec["contract_name"])
    return f"""// SPDX-License-Identifier: Apache-2.0
// SP8DE Provably Fair Arcade Contract Implementation (`{cname}.cpp`)
// Zero floating-point operations. Enforces Quarter-Kelly solvency, 4-mode EntropyPoolMode,
// salted `SP8DE_POOL_DEV_V1` commitments, and scoped `@spade.play` (`TTL <= 7200s`) sessions.

#include <{cname}/{cname}.hpp>

namespace {cname} {{

namespace {{

bool is_valid_compressed_p256(const std::vector<uint8_t>& pk) noexcept {{
    return pk.size() == 33U && (pk[0] == 0x02U || pk[0] == 0x03U);
}}

bool is_zero_checksum256(const eosio::checksum256& c) noexcept {{
    const auto arr = c.extract_as_byte_array();
    for (uint8_t b : arr) {{
        if (b != 0U) return false;
    }}
    return true;
}}

bool device_authorized_on_table(
    const table_row& tbl,
    const std::vector<uint8_t>& pk33
) {{
    if (!is_valid_compressed_p256(pk33)) return false;
    for (const auto& allowed_pk : tbl.approved_pubkeys_33b) {{
        if (allowed_pk == pk33) return true;
    }}
    if (!tbl.approved_commitments.empty()) {{
        const eosio::checksum256 cand = {cname}_contract::compute_pool_dev_commitment(tbl.table_salt, pk33);
        for (const auto& comm : tbl.approved_commitments) {{
            if (comm == cand) return true;
        }}
    }}
    return false;
}}

eosio::checksum256 mix_circle_devices(
    const table_row& tbl,
    const std::vector<std::vector<uint8_t>>& signer_pubkeys_33b,
    const std::vector<eosio::checksum256>& device_entropy_32b
) {{
    eosio::check(
        signer_pubkeys_33b.size() == device_entropy_32b.size(),
        "signer_pubkeys_33b and device_entropy_32b count mismatch"
    );
    const size_t k = signer_pubkeys_33b.size();
    eosio::check(k >= static_cast<size_t>(tbl.min_quorum_k), "circle device quorum k not met");
    eosio::check(k <= MAX_CIRCLE_DEVICES, "exceeds maximum circle device count");

    std::array<uint8_t, 32> xored{{}};
    for (size_t i = 0U; i < k; ++i) {{
        eosio::check(device_authorized_on_table(tbl, signer_pubkeys_33b[i]), "unapproved circle PUB_R1_ device");
        for (size_t prev = 0U; prev < i; ++prev) {{
            eosio::check(signer_pubkeys_33b[prev] != signer_pubkeys_33b[i], "duplicate circle PUB_R1_ in quorum");
        }}
        const auto ent = device_entropy_32b[i].extract_as_byte_array();
        bool non_zero = false;
        for (size_t b = 0U; b < 32U; ++b) {{
            if (ent[b] != 0U) non_zero = true;
            xored[b] ^= ent[b];
        }}
        eosio::check(non_zero, "zero device_entropy_32b contribution prohibited");
    }}

    // Domain-separated SHA-256 finalizer over XORed circle entropy + table_id
    std::array<uint8_t, 40> mix_buf{{}};
    for (uint32_t b = 0U; b < 8U; ++b) {{
        mix_buf[b] = static_cast<uint8_t>((tbl.table_id >> (8U * b)) & 0xFFU);
    }}
    std::memcpy(mix_buf.data() + 8U, xored.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(mix_buf.data()), mix_buf.size());
}}

eosio::checksum256 derive_table_pool_seed(
    const table_row& tbl,
    const eosio::checksum256& public_pool_draw,
    int64_t public_gen_staked_units,
    uint16_t public_gen_quality_bps,
    const std::vector<std::vector<uint8_t>>& signer_pubkeys_33b,
    const std::vector<eosio::checksum256>& device_entropy_32b
) {{
    if (tbl.pool_mode == PUBLIC_REPUTATION_POOL) {{
        eosio::check(!is_zero_checksum256(public_pool_draw), "missing public_pool_draw");
        eosio::check(
            public_gen_staked_units >= MIN_PUBLIC_REP_STAKE_UNITS,
            "public generator stake below 100,000.0000 SPX reputation floor"
        );
        eosio::check(
            public_gen_quality_bps >= MIN_PUBLIC_REP_QUALITY_BPS,
            "public generator NIST SP 800-22 quality below 9500 bps floor"
        );
        return public_pool_draw;
    }}

    if (tbl.pool_mode == OWN_DEVICES_ONLY || tbl.pool_mode == FRIENDS_AND_FAMILY_QUORUM) {{
        return mix_circle_devices(tbl, signer_pubkeys_33b, device_entropy_32b);
    }}

    eosio::check(tbl.pool_mode == HYBRID_PUBLIC_XOR_FRIENDS, "invalid EntropyPoolMode");
    eosio::check(!is_zero_checksum256(public_pool_draw), "missing public_pool_draw for hybrid mode");
    eosio::check(
        public_gen_staked_units >= MIN_PUBLIC_REP_STAKE_UNITS,
        "hybrid public generator stake below 100,000.0000 SPX floor"
    );
    eosio::check(
        public_gen_quality_bps >= MIN_PUBLIC_REP_QUALITY_BPS,
        "hybrid public generator quality below 9500 bps floor"
    );
    const eosio::checksum256 n_friends = mix_circle_devices(tbl, signer_pubkeys_33b, device_entropy_32b);
    const auto pub_bytes = public_pool_draw.extract_as_byte_array();
    const auto fr_bytes = n_friends.extract_as_byte_array();

    std::array<uint8_t, 84> hyb{{}};
    std::memcpy(hyb.data(), DOMAIN_TAG_HYBRID_MIX, 20U);
    std::memcpy(hyb.data() + 20U, pub_bytes.data(), 32U);
    std::memcpy(hyb.data() + 52U, fr_bytes.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(hyb.data()), hyb.size());
}}

}} // namespace

void {cname}_contract::on_transfer(eosio::name from, eosio::name to, eosio::asset quantity, std::string memo) {{
    if (to != get_self() || from == get_self()) {{
        return;
    }}
    config_singleton cfg_s(get_self(), get_self().value);
    eosio::check(cfg_s.exists(), "contract not initialized");
    auto cfg = cfg_s.get();
    eosio::check(!cfg.paused, "contract is paused");
    eosio::check(get_first_receiver() == cfg.token_contract, "untrusted token contract");
    eosio::check(quantity.symbol == SPX_SYMBOL, "only 4,SPX accepted");
    eosio::check(quantity.is_valid() && quantity.amount > 0LL, "deposit must be positive");
    eosio::check(memo == "vault_deposit", "expected memo 'vault_deposit'");

    cfg.vault_available_units += quantity.amount;
    cfg_s.set(cfg, get_self());
}}

void {cname}_contract::init(eosio::name admin_account, eosio::name token_contract, uint16_t protocol_fee_bps) {{
    require_auth(get_self());
    eosio::check(eosio::is_account(admin_account), "admin_account does not exist");
    eosio::check(eosio::is_account(token_contract), "token_contract does not exist");
    eosio::check(protocol_fee_bps <= 500U, "protocol_fee_bps exceeds 500 bps cap");

    config_singleton cfg_s(get_self(), get_self().value);
    game_config cfg = cfg_s.exists() ? cfg_s.get() : game_config{{}};
    cfg.admin_account = admin_account;
    cfg.token_contract = token_contract;
    cfg.protocol_fee_bps = protocol_fee_bps;
    cfg_s.set(cfg, get_self());
}}

void {cname}_contract::setpause(bool paused) {{
    config_singleton cfg_s(get_self(), get_self().value);
    eosio::check(cfg_s.exists(), "contract not initialized");
    auto cfg = cfg_s.get();
    require_auth(cfg.admin_account);
    cfg.paused = paused;
    cfg_s.set(cfg, get_self());
}}

void {cname}_contract::createtable(
    eosio::name creator,
    uint8_t pool_mode,
    uint8_t min_quorum_k,
    uint16_t max_exposure_bps,
    uint16_t house_edge_bps,
    bool la_partage,
    eosio::checksum256 table_salt,
    std::vector<std::vector<uint8_t>> initial_pubkeys_33b,
    std::vector<eosio::checksum256> initial_commitments
) {{
    require_auth(creator);
    config_singleton cfg_s(get_self(), get_self().value);
    eosio::check(cfg_s.exists(), "contract not initialized");
    auto cfg = cfg_s.get();
    eosio::check(!cfg.paused, "contract is paused");

    eosio::check(pool_mode <= HYBRID_PUBLIC_XOR_FRIENDS, "invalid pool_mode (expected 0..3)");
    eosio::check(max_exposure_bps >= 1U && max_exposure_bps <= MAX_QUARTER_KELLY_BPS, "Quarter-Kelly max_exposure_bps must be in 1..2500");
    eosio::check(house_edge_bps <= 2000U, "house_edge_bps must be <= 2000");
    eosio::check(min_quorum_k >= 1U && min_quorum_k <= MAX_CIRCLE_DEVICES, "min_quorum_k must be in 1..16");
    eosio::check(
        initial_pubkeys_33b.size() + initial_commitments.size() <= MAX_CIRCLE_DEVICES,
        "exceeds 16 approved circle devices"
    );

    for (const auto& pk : initial_pubkeys_33b) {{
        eosio::check(is_valid_compressed_p256(pk), "each approved PUB_R1_ must be 33-byte compressed P-256");
    }}
    for (const auto& comm : initial_commitments) {{
        eosio::check(!is_zero_checksum256(comm), "zero salted commitment prohibited");
    }}
    if (pool_mode != PUBLIC_REPUTATION_POOL) {{
        const size_t total_devs = initial_pubkeys_33b.size() + initial_commitments.size();
        eosio::check(total_devs >= static_cast<size_t>(min_quorum_k), "approved devices fewer than min_quorum_k");
    }}

    const uint64_t tid = cfg.next_table_id++;
    cfg_s.set(cfg, get_self());

    tables_index tbls(get_self(), get_self().value);
    tbls.emplace(creator, [&](auto& row) {{
        row.table_id             = tid;
        row.creator              = creator;
        row.pool_mode            = pool_mode;
        row.min_quorum_k         = min_quorum_k;
        row.max_exposure_bps     = max_exposure_bps;
        row.house_edge_bps       = house_edge_bps;
        row.la_partage           = la_partage;
        row.active               = true;
        row.table_salt           = table_salt;
        row.approved_pubkeys_33b = std::move(initial_pubkeys_33b);
        row.approved_commitments = std::move(initial_commitments);
    }});
}}

void {cname}_contract::approvedev(
    uint64_t table_id,
    std::vector<uint8_t> pubkey_33b,
    eosio::checksum256 salted_commitment
) {{
    tables_index tbls(get_self(), get_self().value);
    auto it = tbls.find(table_id);
    eosio::check(it != tbls.end(), "table not found");
    require_auth(it->creator);

    const bool has_pk = !pubkey_33b.empty();
    const bool has_cm = !is_zero_checksum256(salted_commitment);
    eosio::check(has_pk != has_cm, "provide either 33B PUB_R1_ or 32B salted SP8DE_POOL_DEV_V1 commitment");
    eosio::check(
        it->approved_pubkeys_33b.size() + it->approved_commitments.size() < MAX_CIRCLE_DEVICES,
        "table already has 16 approved devices"
    );

    tbls.modify(it, it->creator, [&](auto& row) {{
        if (has_pk) {{
            eosio::check(is_valid_compressed_p256(pubkey_33b), "invalid 33B compressed P-256 key");
            row.approved_pubkeys_33b.push_back(std::move(pubkey_33b));
        }} else {{
            row.approved_commitments.push_back(salted_commitment);
        }}
    }});
}}

void {cname}_contract::revokedev(
    uint64_t table_id,
    std::vector<uint8_t> pubkey_33b,
    eosio::checksum256 salted_commitment
) {{
    tables_index tbls(get_self(), get_self().value);
    auto it = tbls.find(table_id);
    eosio::check(it != tbls.end(), "table not found");
    require_auth(it->creator);

    tbls.modify(it, it->creator, [&](auto& row) {{
        if (!pubkey_33b.empty()) {{
            auto& vec = row.approved_pubkeys_33b;
            vec.erase(std::remove(vec.begin(), vec.end(), pubkey_33b), vec.end());
        }}
        if (!is_zero_checksum256(salted_commitment)) {{
            auto& cvec = row.approved_commitments;
            cvec.erase(std::remove(cvec.begin(), cvec.end(), salted_commitment), cvec.end());
        }}
    }});
}}

void {cname}_contract::authsession(
    eosio::name player,
    std::vector<uint8_t> session_pubkey_33b,
    uint32_t ttl_sec,
    int64_t max_wager_units
) {{
    require_auth(player);
    eosio::check(is_valid_compressed_p256(session_pubkey_33b), "session_pubkey_33b must be 33-byte compressed P-256");
    eosio::check(ttl_sec >= 1U && ttl_sec <= MAX_SESSION_TTL_SEC, "session TTL must be in 1..7200 seconds");
    eosio::check(max_wager_units >= MIN_WAGER_UNITS && max_wager_units <= MAX_WAGER_UNITS, "session max_wager_units out of bounds");

    const eosio::time_point_sec exp(eosio::current_time_point().sec_since_epoch() + ttl_sec);
    sessions_index sess(get_self(), get_self().value);
    auto it = sess.find(player.value);
    if (it == sess.end()) {{
        sess.emplace(player, [&](auto& row) {{
            row.player                    = player;
            row.session_pubkey_33b        = std::move(session_pubkey_33b);
            row.expires_at                = exp;
            row.max_wager_units           = max_wager_units;
            row.transfer_rights_forbidden = true;
        }});
    }} else {{
        sess.modify(it, player, [&](auto& row) {{
            row.session_pubkey_33b        = std::move(session_pubkey_33b);
            row.expires_at                = exp;
            row.max_wager_units           = max_wager_units;
            row.transfer_rights_forbidden = true;
        }});
    }}
}}

void {cname}_contract::submitround(
    uint64_t table_id,
    eosio::name player,
    int64_t wager_units,
    uint32_t choice_param,
    uint64_t choice_mask,
    eosio::checksum256 public_pool_draw,
    int64_t public_gen_staked_units,
    uint16_t public_gen_quality_bps,
    std::vector<std::vector<uint8_t>> signer_pubkeys_33b,
    std::vector<eosio::checksum256> device_entropy_32b
) {{
    // Zero-popup `@spade.play` scoped session verification (`TTL <= 7200s`, `0` transfer rights)
    eosio::require_auth(eosio::permission_level{{player, "spade.play"_n}});
    sessions_index sess(get_self(), get_self().value);
    auto sit = sess.find(player.value);
    eosio::check(sit != sess.end(), "missing @spade.play session registration");
    eosio::check(sit->transfer_rights_forbidden, "session key must hold zero transfer rights");
    eosio::check(
        eosio::current_time_point().sec_since_epoch() <= sit->expires_at.sec_since_epoch(),
        "@spade.play session expired (TTL > 7200s ceiling)"
    );
    eosio::check(wager_units <= sit->max_wager_units, "wager exceeds @spade.play session cap");

    eosio::check(wager_units >= MIN_WAGER_UNITS && wager_units <= MAX_WAGER_UNITS, "wager_units out of table bounds");

    config_singleton cfg_s(get_self(), get_self().value);
    eosio::check(cfg_s.exists(), "contract not initialized");
    auto cfg = cfg_s.get();
    eosio::check(!cfg.paused, "contract is paused");

    tables_index tbls(get_self(), get_self().value);
    auto tit = tbls.find(table_id);
    eosio::check(tit != tbls.end() && tit->active, "active table not found");

    // Quarter-Kelly pre-draw worst-case vault solvency lock
    const int64_t max_liability = compute_worst_case_liability(
        wager_units,
        choice_param,
        choice_mask,
        tit->la_partage,
        tit->house_edge_bps
    );
    const int64_t vault_available = cfg.vault_available_units;
    eosio::check(vault_available > 0LL, "vault_available must be positive");
    const __uint128_t max_allowed_liability =
        (static_cast<__uint128_t>(vault_available) * static_cast<__uint128_t>(tit->max_exposure_bps)) / 10000ULL;
    eosio::check(
        static_cast<__uint128_t>(max_liability) <= max_allowed_liability,
        "Quarter-Kelly vault solvency limit exceeded"
    );

    const eosio::checksum256 pool_seed = derive_table_pool_seed(
        *tit,
        public_pool_draw,
        public_gen_staked_units,
        public_gen_quality_bps,
        signer_pubkeys_33b,
        device_entropy_32b
    );

    const uint64_t rid = cfg.next_round_id++;
    const uint32_t outcome = sample_unbiased_outcome(rid, pool_seed);
    const int64_t fee_units = static_cast<int64_t>(
        (static_cast<__uint128_t>(wager_units) * static_cast<__uint128_t>(cfg.protocol_fee_bps)) / 10000ULL
    );
    const int64_t payout_units = compute_outcome_payout(
        outcome,
        wager_units,
        choice_param,
        choice_mask,
        tit->la_partage,
        tit->house_edge_bps
    );

    const int64_t net_vault_delta = (wager_units - fee_units) - payout_units;
    eosio::check(cfg.vault_available_units + net_vault_delta >= 0LL, "vault underflow guard");
    cfg.vault_available_units += net_vault_delta;
    cfg.total_wagered_units += wager_units;
    cfg.total_paid_units += payout_units;
    cfg.total_fee_units += fee_units;
    cfg_s.set(cfg, get_self());

    rounds_index rnds(get_self(), get_self().value);
    rnds.emplace(get_self(), [&](auto& r) {{
        r.round_id     = rid;
        r.table_id     = table_id;
        r.player       = player;
        r.wager_units  = wager_units;
        r.choice_param = choice_param;
        r.choice_mask  = choice_mask;
        r.outcome      = outcome;
        r.payout_units = payout_units;
        r.fee_units    = fee_units;
        r.pool_seed    = pool_seed;
    }});

    eosio::action(
        eosio::permission_level{{get_self(), "active"_n}},
        get_self(),
        "evroundsettl"_n,
        std::make_tuple(rid, table_id, player, wager_units, outcome, payout_units, fee_units, pool_seed)
    ).send();
}}

void {cname}_contract::evroundsettl(
    uint64_t /*round_id*/,
    uint64_t /*table_id*/,
    eosio::name player,
    int64_t /*wager_units*/,
    uint32_t /*outcome*/,
    int64_t /*payout_units*/,
    int64_t /*fee_units*/,
    eosio::checksum256 /*pool_seed*/
) {{
    require_auth(get_self());
    require_recipient(player);
}}

}} // namespace {cname}
"""


def render_contract_abi(spec: Mapping[str, Any]) -> str:
    abi_obj = {
        "version": "eosio::abi/1.2",
        "types": [],
        "structs": [
            {
                "name": "game_config",
                "base": "",
                "fields": [
                    {"name": "admin_account", "type": "name"},
                    {"name": "token_contract", "type": "name"},
                    {"name": "paused", "type": "bool"},
                    {"name": "protocol_fee_bps", "type": "uint16"},
                    {"name": "next_table_id", "type": "uint64"},
                    {"name": "next_round_id", "type": "uint64"},
                    {"name": "vault_available_units", "type": "int64"},
                    {"name": "total_wagered_units", "type": "int64"},
                    {"name": "total_paid_units", "type": "int64"},
                    {"name": "total_fee_units", "type": "int64"},
                ],
            },
            {
                "name": "table_row",
                "base": "",
                "fields": [
                    {"name": "table_id", "type": "uint64"},
                    {"name": "creator", "type": "name"},
                    {"name": "pool_mode", "type": "uint8"},
                    {"name": "min_quorum_k", "type": "uint8"},
                    {"name": "max_exposure_bps", "type": "uint16"},
                    {"name": "house_edge_bps", "type": "uint16"},
                    {"name": "la_partage", "type": "bool"},
                    {"name": "active", "type": "bool"},
                    {"name": "table_salt", "type": "checksum256"},
                    {"name": "approved_pubkeys_33b", "type": "bytes[]"},
                    {"name": "approved_commitments", "type": "checksum256[]"},
                ],
            },
            {
                "name": "play_session_row",
                "base": "",
                "fields": [
                    {"name": "player", "type": "name"},
                    {"name": "session_pubkey_33b", "type": "bytes"},
                    {"name": "expires_at", "type": "time_point_sec"},
                    {"name": "max_wager_units", "type": "int64"},
                    {"name": "transfer_rights_forbidden", "type": "bool"},
                ],
            },
            {
                "name": "round_row",
                "base": "",
                "fields": [
                    {"name": "round_id", "type": "uint64"},
                    {"name": "table_id", "type": "uint64"},
                    {"name": "player", "type": "name"},
                    {"name": "wager_units", "type": "int64"},
                    {"name": "choice_param", "type": "uint32"},
                    {"name": "choice_mask", "type": "uint64"},
                    {"name": "outcome", "type": "uint32"},
                    {"name": "payout_units", "type": "int64"},
                    {"name": "fee_units", "type": "int64"},
                    {"name": "pool_seed", "type": "checksum256"},
                ],
            },
            {
                "name": "init",
                "base": "",
                "fields": [
                    {"name": "admin_account", "type": "name"},
                    {"name": "token_contract", "type": "name"},
                    {"name": "protocol_fee_bps", "type": "uint16"},
                ],
            },
            {
                "name": "setpause",
                "base": "",
                "fields": [{"name": "paused", "type": "bool"}],
            },
            {
                "name": "createtable",
                "base": "",
                "fields": [
                    {"name": "creator", "type": "name"},
                    {"name": "pool_mode", "type": "uint8"},
                    {"name": "min_quorum_k", "type": "uint8"},
                    {"name": "max_exposure_bps", "type": "uint16"},
                    {"name": "house_edge_bps", "type": "uint16"},
                    {"name": "la_partage", "type": "bool"},
                    {"name": "table_salt", "type": "checksum256"},
                    {"name": "initial_pubkeys_33b", "type": "bytes[]"},
                    {"name": "initial_commitments", "type": "checksum256[]"},
                ],
            },
            {
                "name": "approvedev",
                "base": "",
                "fields": [
                    {"name": "table_id", "type": "uint64"},
                    {"name": "pubkey_33b", "type": "bytes"},
                    {"name": "salted_commitment", "type": "checksum256"},
                ],
            },
            {
                "name": "revokedev",
                "base": "",
                "fields": [
                    {"name": "table_id", "type": "uint64"},
                    {"name": "pubkey_33b", "type": "bytes"},
                    {"name": "salted_commitment", "type": "checksum256"},
                ],
            },
            {
                "name": "authsession",
                "base": "",
                "fields": [
                    {"name": "player", "type": "name"},
                    {"name": "session_pubkey_33b", "type": "bytes"},
                    {"name": "ttl_sec", "type": "uint32"},
                    {"name": "max_wager_units", "type": "int64"},
                ],
            },
            {
                "name": "submitround",
                "base": "",
                "fields": [
                    {"name": "table_id", "type": "uint64"},
                    {"name": "player", "type": "name"},
                    {"name": "wager_units", "type": "int64"},
                    {"name": "choice_param", "type": "uint32"},
                    {"name": "choice_mask", "type": "uint64"},
                    {"name": "public_pool_draw", "type": "checksum256"},
                    {"name": "public_gen_staked_units", "type": "int64"},
                    {"name": "public_gen_quality_bps", "type": "uint16"},
                    {"name": "signer_pubkeys_33b", "type": "bytes[]"},
                    {"name": "device_entropy_32b", "type": "checksum256[]"},
                ],
            },
            {
                "name": "evroundsettl",
                "base": "",
                "fields": [
                    {"name": "round_id", "type": "uint64"},
                    {"name": "table_id", "type": "uint64"},
                    {"name": "player", "type": "name"},
                    {"name": "wager_units", "type": "int64"},
                    {"name": "outcome", "type": "uint32"},
                    {"name": "payout_units", "type": "int64"},
                    {"name": "fee_units", "type": "int64"},
                    {"name": "pool_seed", "type": "checksum256"},
                ],
            },
        ],
        "actions": [
            {"name": name, "type": name, "ricardian_contract": ""}
            for name in (
                "init",
                "setpause",
                "createtable",
                "approvedev",
                "revokedev",
                "authsession",
                "submitround",
                "evroundsettl",
            )
        ],
        "tables": [
            {"name": "config", "index_type": "i64", "key_names": [], "key_types": [], "type": "game_config"},
            {"name": "tables", "index_type": "i64", "key_names": [], "key_types": [], "type": "table_row"},
            {"name": "sessions", "index_type": "i64", "key_names": [], "key_types": [], "type": "play_session_row"},
            {"name": "rounds", "index_type": "i64", "key_names": [], "key_types": [], "type": "round_row"},
        ],
        "ricardian_clauses": [],
        "variants": [],
    }
    return json.dumps(abi_obj, indent=2, sort_keys=True) + "\n"


def _default_test_choice_for_archetype(spec: Mapping[str, Any]) -> Tuple[int, str, int]:
    """Return `(choice_param, choice_mask_cpp_literal, high_mult_choice_param)` for unit tests."""
    arch = str(spec["archetype"])
    modulus = int(spec["modulus"])
    if arch == "roulette":
        # Even-money bet covering 18 odd pockets: 1,3,5,...,35 -> choice_param=6, straight on pocket 7 -> choice_param=0
        odd_mask = sum(1 << p for p in range(1, 36, 2))
        return 6, f"0x{odd_mask:016x}ULL", 0
    if arch == "plinko":
        return 0, "0ULL", 0
    if arch == "crash":
        return 20000, "0ULL", min(int(spec["max_payout_bps"]), 500000)
    if arch == "hilo":
        # base_rank = 6 ('8'), direction = 1 (HIGHER); high mult: direction = 2 (EXACT)
        return 6, "1ULL", 6
    if arch == "lottery":
        return 4242, "0ULL", 4242
    # custom_modulo
    return max(1, modulus // 2), "0ULL", 1


def render_contract_tests_cpp(spec: Mapping[str, Any]) -> str:
    cname = str(spec["contract_name"])
    caccount = str(spec["contract_account"])
    tok_contract = str(spec["token_contract"])
    arch = str(spec["archetype"])
    choice_param, choice_mask_lit, hi_param = _default_test_choice_for_archetype(spec)
    hi_mask_lit = "(1ULL << 7)" if arch == "roulette" else ("2ULL" if arch == "hilo" else choice_mask_lit)

    return f"""// SPDX-License-Identifier: Apache-2.0
// Native C++17 Unit Test Suite for `{cname}` (`{spec["title"]}`)
// Verifies:
//   1. Exact `REJECT_LIMIT == {spec["reject_limit_u32"]}ULL` zero-bias invariant (`REJECT_LIMIT % {spec["modulus"]} == 0`),
//   2. All 4 sovereign `EntropyPoolMode` options (`0=PUBLIC_REPUTATION_POOL`, `1=OWN_DEVICES_ONLY`
//      reused across 2 tables without re-bonding, `2=FRIENDS_AND_FAMILY_QUORUM` 2-of-3 salted
//      82-byte `SP8DE_POOL_DEV_V1` commitments, `3=HYBRID_PUBLIC_XOR_FRIENDS`),
//   3. Zero-popup `@spade.play` session (`TTL <= 7200s`, `0` transfer rights, expiry enforcement),
//   4. Quarter-Kelly pre-draw solvency lock (`max_liability <= vault_available * max_exposure_bps / 10000`),
//   5. Multi-round exact integer conservation (`vault_initial + sum_wagered == vault_final + sum_paid + sum_fee`).

#include <array>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <vector>

#include <{cname}/{cname}.hpp>

namespace {{

using namespace {cname};

template <typename Fn>
bool expect_throws(Fn&& fn) {{
    try {{
        fn();
        return false;
    }} catch (const std::exception&) {{
        return true;
    }}
}}

eosio::checksum256 make_seed(uint8_t tag_byte, uint64_t seq) {{
    std::array<uint8_t, 32> b{{}};
    b[0] = tag_byte;
    for (uint32_t i = 0U; i < 8U; ++i) {{
        b[1U + i] = static_cast<uint8_t>((seq >> (8U * i)) & 0xFFU);
        b[16U + i] = static_cast<uint8_t>(((seq * 0x9E3779B97F4A7C15ULL) >> (8U * i)) & 0xFFU);
    }}
    return eosio::checksum256(b);
}}

std::vector<uint8_t> make_compressed_p256(uint8_t prefix, uint8_t id_byte) {{
    std::vector<uint8_t> pk(33U, id_byte);
    pk[0] = prefix;
    return pk;
}}

void run_all_tests() {{
    static_assert(REJECT_LIMIT == {spec["reject_limit_u32"]}ULL, "REJECT_LIMIT mismatch");
    static_assert(REJECT_LIMIT % OUTCOME_MODULUS == 0ULL, "modulo bias detected");

    const eosio::name self_acct    = "{caccount}"_n;
    const eosio::name token_acct   = "{tok_contract}"_n;
    const eosio::name creator_acct = "host11111111"_n;
    const eosio::name player_acct  = "player111111"_n;
    const eosio::name lp_acct      = "vaultlp11111"_n;

    {cname}_contract game(self_acct, self_acct);
    {cname}_contract game_tok(self_acct, token_acct);
    {cname}_contract game_fake_tok(self_acct, "faketoken111"_n);

    eosio::test_env::mock_now_sec() = 1800000000U;
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();

    // 1. Initialize & fund bankroll vault (`2,000.0000 SPX` = `20,000,000` units)
    eosio::test_env::set_auth(self_acct);
    game.init(self_acct, token_acct, {spec["protocol_fee_bps"]}U);

    eosio::check(expect_throws([&]() {{
        game_fake_tok.on_transfer(lp_acct, self_acct, eosio::asset(20000000LL, SPX_SYMBOL), "vault_deposit");
    }}), "untrusted token contract must throw");

    const int64_t initial_vault = 200000000LL; // 20,000.0000 SPX
    game_tok.on_transfer(lp_acct, self_acct, eosio::asset(initial_vault, SPX_SYMBOL), "vault_deposit");

    // 2. Create tables across ALL 4 sovereign EntropyPoolMode modes (`0, 1, 2, 3`)
    const auto own_dev_pk   = make_compressed_p256(0x02U, 0x11U);
    const auto friend_pk_1  = make_compressed_p256(0x03U, 0x22U);
    const auto friend_pk_2  = make_compressed_p256(0x02U, 0x33U);
    const auto friend_pk_3  = make_compressed_p256(0x03U, 0x44U);
    const auto outsider_pk  = make_compressed_p256(0x02U, 0x99U);
    const auto table_salt   = make_seed(0xA5U, 777ULL);

    const auto comm_1 = {cname}_contract::compute_pool_dev_commitment(table_salt, friend_pk_1);
    const auto comm_2 = {cname}_contract::compute_pool_dev_commitment(table_salt, friend_pk_2);
    const auto comm_3 = {cname}_contract::compute_pool_dev_commitment(table_salt, friend_pk_3);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(creator_acct);

    // Reject >2500 bps Quarter-Kelly exposure
    eosio::check(expect_throws([&]() {{
        game.createtable(creator_acct, PUBLIC_REPUTATION_POOL, 1U, 2501U, DEFAULT_HOUSE_EDGE_BPS, {"true" if spec["la_partage"] else "false"}, table_salt, {{}}, {{}});
    }}), "exposure > 2500 bps must be rejected");

    // Table 1: Mode 0 (PUBLIC_REPUTATION_POOL)
    game.createtable(creator_acct, PUBLIC_REPUTATION_POOL, 1U, {spec["max_exposure_bps"]}U, DEFAULT_HOUSE_EDGE_BPS, {"true" if spec["la_partage"] else "false"}, table_salt, {{}}, {{}});

    // Table 2 & Table 3: Mode 1 (OWN_DEVICES_ONLY) reusing the EXACT same `own_dev_pk` across two tables!
    game.createtable(creator_acct, OWN_DEVICES_ONLY, 1U, {spec["max_exposure_bps"]}U, DEFAULT_HOUSE_EDGE_BPS, {"true" if spec["la_partage"] else "false"}, table_salt, {{own_dev_pk}}, {{}});
    game.createtable(creator_acct, OWN_DEVICES_ONLY, 1U, {spec["max_exposure_bps"]}U, DEFAULT_HOUSE_EDGE_BPS, {"true" if spec["la_partage"] else "false"}, table_salt, {{own_dev_pk}}, {{}});

    // Table 4: Mode 2 (FRIENDS_AND_FAMILY_QUORUM 2-of-3 via salted 82B `SP8DE_POOL_DEV_V1` commitments)
    game.createtable(creator_acct, FRIENDS_AND_FAMILY_QUORUM, 2U, {spec["max_exposure_bps"]}U, DEFAULT_HOUSE_EDGE_BPS, {"true" if spec["la_partage"] else "false"}, table_salt, {{}}, {{comm_1, comm_2, comm_3}});

    // Table 5: Mode 3 (HYBRID_PUBLIC_XOR_FRIENDS)
    game.createtable(creator_acct, HYBRID_PUBLIC_XOR_FRIENDS, 1U, {spec["max_exposure_bps"]}U, DEFAULT_HOUSE_EDGE_BPS, {"true" if spec["la_partage"] else "false"}, table_salt, {{}}, {{comm_1}});

    // 3. Register `@spade.play` session (`TTL <= 7200s`, 0 transfer rights)
    const auto session_pk = make_compressed_p256(0x02U, 0x55U);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct);
    eosio::check(expect_throws([&]() {{
        game.authsession(player_acct, session_pk, 7201U, MAX_WAGER_UNITS);
    }}), "TTL > 7200s must throw");
    game.authsession(player_acct, session_pk, 3600U, MAX_WAGER_UNITS);

    // Switch to zero-popup `player@spade.play` authority only (NOT `player@active`)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(player_acct, "spade.play"_n);

    // 4. Negative security & solvency checks
    // 4a. Low-reputation public generator (< 100,000.0000 SPX) rejected on Mode 0
    eosio::check(expect_throws([&]() {{
        game.submitround(1ULL, player_acct, {spec["min_wager_units"]}LL, {choice_param}U, {choice_mask_lit}, make_seed(0x01U, 1ULL), 999999999LL, 9800U, {{}}, {{}});
    }}), "under-staked public generator must be rejected");

    // 4b. Unapproved outsider key or 1-of-3 (< quorum 2) rejected on Mode 2
    eosio::check(expect_throws([&]() {{
        game.submitround(4ULL, player_acct, {spec["min_wager_units"]}LL, {choice_param}U, {choice_mask_lit}, eosio::checksum256{{}}, 0LL, 0U, {{friend_pk_1}}, {{make_seed(0x02U, 1ULL)}});
    }}), "below-quorum Friends & Family submission must throw");
    eosio::check(expect_throws([&]() {{
        game.submitround(4ULL, player_acct, {spec["min_wager_units"]}LL, {choice_param}U, {choice_mask_lit}, eosio::checksum256{{}}, 0LL, 0U, {{friend_pk_1, outsider_pk}}, {{make_seed(0x02U, 1ULL), make_seed(0x03U, 2ULL)}});
    }}), "unapproved outsider PUB_R1_ must throw");

    // 4c. Quarter-Kelly solvency guard: tiny exposure table (`1 bps` of `20,000 SPX` = `2.0000 SPX` = `20,000` units)
    eosio::test_env::set_auth(creator_acct);
    game.createtable(creator_acct, PUBLIC_REPUTATION_POOL, 1U, 1U, DEFAULT_HOUSE_EDGE_BPS, {"true" if spec["la_partage"] else "false"}, table_salt, {{}}, {{}});
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(player_acct, "spade.play"_n);
    eosio::check(expect_throws([&]() {{
        game.submitround(6ULL, player_acct, {min(int(spec["max_wager_units"]), 1000000)}LL, {hi_param}U, {hi_mask_lit}, make_seed(0x09U, 9ULL), MIN_PUBLIC_REP_STAKE_UNITS, 9900U, {{}}, {{}});
    }}), "Quarter-Kelly breach must throw");

    // 5. Execute live rounds across all 4 modes (including both reusable Mode 1 tables) & verify conservation
    const int64_t wager = {max(int(spec["min_wager_units"]), 2000)}LL;

    // Mode 0
    for (uint64_t r = 1ULL; r <= 10ULL; ++r) {{
        game.submitround(1ULL, player_acct, wager, {choice_param}U, {choice_mask_lit}, make_seed(0x10U, r), MIN_PUBLIC_REP_STAKE_UNITS, 9920U, {{}}, {{}});
    }}
    // Mode 1 (reusable own_dev_pk on BOTH Table 2 and Table 3)
    game.submitround(2ULL, player_acct, wager, {choice_param}U, {choice_mask_lit}, eosio::checksum256{{}}, 0LL, 0U, {{own_dev_pk}}, {{make_seed(0x20U, 1ULL)}});
    game.submitround(3ULL, player_acct, wager, {choice_param}U, {choice_mask_lit}, eosio::checksum256{{}}, 0LL, 0U, {{own_dev_pk}}, {{make_seed(0x21U, 2ULL)}});
    // Mode 2 (2-of-3 salted `SP8DE_POOL_DEV_V1` commitment reveal)
    game.submitround(4ULL, player_acct, wager, {choice_param}U, {choice_mask_lit}, eosio::checksum256{{}}, 0LL, 0U, {{friend_pk_1, friend_pk_3}}, {{make_seed(0x30U, 3ULL), make_seed(0x31U, 4ULL)}});
    // Mode 3 (Hybrid Public Rep XOR Friends)
    game.submitround(5ULL, player_acct, wager, {choice_param}U, {choice_mask_lit}, make_seed(0x40U, 5ULL), MIN_PUBLIC_REP_STAKE_UNITS, 9950U, {{friend_pk_1}}, {{make_seed(0x41U, 6ULL)}});

    // 6. Verify `@spade.play` session expiration after TTL (`> 3600s`)
    eosio::test_env::mock_now_sec() += 3601U;
    eosio::check(expect_throws([&]() {{
        game.submitround(1ULL, player_acct, wager, {choice_param}U, {choice_mask_lit}, make_seed(0x50U, 99ULL), MIN_PUBLIC_REP_STAKE_UNITS, 9920U, {{}}, {{}});
    }}), "expired @spade.play session must throw");

    // 7. Exact integer conservation check across all 14 settled rounds
    config_singleton cfg_s(self_acct, self_acct.value);
    const auto final_cfg = cfg_s.get();
    eosio::check(final_cfg.next_round_id == 15ULL, "expected 14 settled rounds");
    const int64_t lhs = initial_vault + final_cfg.total_wagered_units;
    const int64_t rhs = final_cfg.vault_available_units + final_cfg.total_paid_units + final_cfg.total_fee_units;
    eosio::check(lhs == rhs, "integer conservation invariant violated");
}}

}} // namespace

int main() {{
    run_all_tests();
    std::cout << "[PASS] {cname}_tests: 4 EntropyPoolMode modes, REJECT_LIMIT={spec["reject_limit_u32"]}, Quarter-Kelly, @spade.play TTL, and integer conservation verified.\\n";
    return 0;
}}
"""


def render_cmakelists(spec: Mapping[str, Any]) -> str:
    cname = str(spec["contract_name"])
    return f"""# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20)
project({cname}_project VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
enable_testing()

set(SP8DE_TEST_SDK_INCLUDE "" CACHE PATH "Path to SP8DE C++17 test_sdk/include")
if(NOT SP8DE_TEST_SDK_INCLUDE)
    if(EXISTS "${{CMAKE_CURRENT_SOURCE_DIR}}/sdk/test_sdk/include/eosio/eosio.hpp")
        set(SP8DE_TEST_SDK_INCLUDE "${{CMAKE_CURRENT_SOURCE_DIR}}/sdk/test_sdk/include")
    elseif(DEFINED ENV{{SP8DE_REPO_ROOT}} AND EXISTS "$ENV{{SP8DE_REPO_ROOT}}/code/EOS-smart-contracts/test_sdk/include/eosio/eosio.hpp")
        set(SP8DE_TEST_SDK_INCLUDE "$ENV{{SP8DE_REPO_ROOT}}/code/EOS-smart-contracts/test_sdk/include")
    endif()
endif()

if(NOT MSVC)
    add_compile_options(-O2 -Wall -Wextra -Wno-attributes)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        add_compile_options(-fpermissive)
    endif()
endif()

add_executable({cname}_host_tests
    contract/src/{cname}.cpp
    contract/tests/{cname}_tests.cpp
)
target_include_directories({cname}_host_tests PRIVATE
    ${{SP8DE_TEST_SDK_INCLUDE}}
    ${{CMAKE_CURRENT_SOURCE_DIR}}/contract/include
)
target_compile_definitions({cname}_host_tests PRIVATE SP8DE_TEST_SDK_ALLOW_SYNTHETIC_DEFAULT=1)
add_test(NAME {cname}_host_tests COMMAND {cname}_host_tests)
"""


def render_build_and_test_py(spec: Mapping[str, Any], default_repo_root: pathlib.Path) -> str:
    cname = str(spec["contract_name"])
    repo_hint = default_repo_root.as_posix()
    return f"""#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
\"\"\"Standalone WASM32 (`0` WASI imports) + Native C++17 Unit Test Runner for `{cname}`.\"\"\"

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Tuple

WASM_MAGIC_V1 = b"\\x00asm\\x01\\x00\\x00\\x00"
ALLOWED_ANTELOPE_ENV_IMPORTS = frozenset({{
    "eosio_assert", "eosio_assert_message", "eosio_assert_code", "eosio_exit",
    "current_time", "action_data_size", "read_action_data", "require_recipient",
    "require_auth", "require_auth2", "has_auth", "is_account", "send_inline",
    "send_context_free_inline", "tapos_block_num", "tapos_block_prefix",
    "sha256", "assert_sha256", "sha1", "sha512", "ripemd160", "assert_ripemd160",
    "recover_key", "assert_recover_key",
    "db_store_i64", "db_update_i64", "db_remove_i64", "db_get_i64",
    "db_next_i64", "db_previous_i64", "db_find_i64", "db_lowerbound_i64",
    "db_upperbound_i64", "db_end_i64",
    "db_idx64_store", "db_idx64_update", "db_idx64_remove", "db_idx64_next",
    "db_idx64_previous", "db_idx64_find_primary", "db_idx64_find_secondary",
    "db_idx64_lowerbound", "db_idx64_upperbound", "db_idx64_end",
    "db_idx128_store", "db_idx128_update", "db_idx128_remove", "db_idx128_next",
    "db_idx128_previous", "db_idx128_find_primary", "db_idx128_find_secondary",
    "db_idx128_lowerbound", "db_idx128_upperbound", "db_idx128_end",
    "db_idx256_store", "db_idx256_update", "db_idx256_remove", "db_idx256_next",
    "db_idx256_previous", "db_idx256_find_primary", "db_idx256_find_secondary",
    "db_idx256_lowerbound", "db_idx256_upperbound", "db_idx256_end",
}})

DISPATCH_CPP = r\"\"\"// Auto-generated Antelope WASM32 `apply` dispatcher for `{cname}`
#include <eosio/wasm_rt.hpp>
#include <{cname}/{cname}.hpp>

extern "C" [[clang::export_name("apply")]]
void apply(uint64_t receiver, uint64_t code, uint64_t action) {{
    using contract_t = {cname}::{cname}_contract;
    if (code == receiver) {{
        switch (action) {{
            case ::eosio::name("init").value:
                ::eosio::execute_action(::eosio::name(receiver), ::eosio::name(code), &contract_t::init);
                break;
            case ::eosio::name("setpause").value:
                ::eosio::execute_action(::eosio::name(receiver), ::eosio::name(code), &contract_t::setpause);
                break;
            case ::eosio::name("createtable").value:
                ::eosio::execute_action(::eosio::name(receiver), ::eosio::name(code), &contract_t::createtable);
                break;
            case ::eosio::name("approvedev").value:
                ::eosio::execute_action(::eosio::name(receiver), ::eosio::name(code), &contract_t::approvedev);
                break;
            case ::eosio::name("revokedev").value:
                ::eosio::execute_action(::eosio::name(receiver), ::eosio::name(code), &contract_t::revokedev);
                break;
            case ::eosio::name("authsession").value:
                ::eosio::execute_action(::eosio::name(receiver), ::eosio::name(code), &contract_t::authsession);
                break;
            case ::eosio::name("submitround").value:
                ::eosio::execute_action(::eosio::name(receiver), ::eosio::name(code), &contract_t::submitround);
                break;
            case ::eosio::name("evroundsettl").value:
                ::eosio::execute_action(::eosio::name(receiver), ::eosio::name(code), &contract_t::evroundsettl);
                break;
            default:
                break;
        }}
        return;
    }}
    if (code != receiver && action == ::eosio::name("transfer").value) {{
        ::eosio::execute_action(::eosio::name(receiver), ::eosio::name(code), &contract_t::on_transfer);
        return;
    }}
}}
\"\"\"


def _read_leb128_u32(buf: bytes, off: int) -> Tuple[int, int]:
    res = 0
    shift = 0
    while True:
        b = buf[off]
        off += 1
        res |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return res, off
        shift += 7


def _read_name(buf: bytes, off: int) -> Tuple[str, int]:
    ln, off = _read_leb128_u32(buf, off)
    return buf[off : off + ln].decode("utf-8"), off + ln


def _skip_limits(buf: bytes, off: int) -> int:
    flags = buf[off]
    off += 1
    _, off = _read_leb128_u32(buf, off)
    if flags & 0x01:
        _, off = _read_leb128_u32(buf, off)
    return off


def validate_antelope_wasm(wasm_bytes: bytes) -> Dict[str, Any]:
    if len(wasm_bytes) < 8 or wasm_bytes[:8] != WASM_MAGIC_V1:
        raise ValueError("Invalid WebAssembly 1.0 magic header")
    off = 8
    imports: List[Tuple[str, str, int]] = []
    exports: Dict[str, int] = {{}}
    while off < len(wasm_bytes):
        sec_id = wasm_bytes[off]
        off += 1
        sec_len, off = _read_leb128_u32(wasm_bytes, off)
        sec_end = off + sec_len
        if sec_id == 2:
            cur = off
            cnt, cur = _read_leb128_u32(wasm_bytes, cur)
            for _ in range(cnt):
                mod_name, cur = _read_name(wasm_bytes, cur)
                fld_name, cur = _read_name(wasm_bytes, cur)
                kind = wasm_bytes[cur]
                cur += 1
                if kind == 0:
                    _, cur = _read_leb128_u32(wasm_bytes, cur)
                elif kind == 1:
                    cur = _skip_limits(wasm_bytes, cur + 1)
                elif kind == 2:
                    cur = _skip_limits(wasm_bytes, cur)
                elif kind == 3:
                    cur += 2
                imports.append((mod_name, fld_name, kind))
        elif sec_id == 7:
            cur = off
            cnt, cur = _read_leb128_u32(wasm_bytes, cur)
            for _ in range(cnt):
                exp_name, cur = _read_name(wasm_bytes, cur)
                kind = wasm_bytes[cur]
                cur += 1
                _, cur = _read_leb128_u32(wasm_bytes, cur)
                exports[exp_name] = kind
        off = sec_end

    if exports.get("apply") != 0:
        raise ValueError(f"Missing exported `apply` entrypoint: {{exports}}")
    wasi_or_illegal = [
        f"{{m}}.{{f}}" for m, f, k in imports
        if m != "env" or k != 0 or f not in ALLOWED_ANTELOPE_ENV_IMPORTS
    ]
    if wasi_or_illegal:
        raise ValueError(f"Illegal non-Antelope / WASI imports detected: {{wasi_or_illegal}}")
    return {{
        "wasm_size_bytes": len(wasm_bytes),
        "wasm_sha256": hashlib.sha256(wasm_bytes).hexdigest(),
        "exports": sorted(exports.keys()),
        "env_imports": sorted(f for _, f, _ in imports),
        "wasi_imports_count": 0,
    }}


def resolve_zig(explicit: str | None) -> pathlib.Path:
    cands: List[pathlib.Path] = []
    if explicit:
        cands.append(pathlib.Path(explicit))
    if os.environ.get("SP8DE_ZIG_EXE"):
        cands.append(pathlib.Path(os.environ["SP8DE_ZIG_EXE"]))
    cands.extend([
        pathlib.Path("/opt/sp8de/Documents/POKERG/tools/zig-linux/zig"),
        pathlib.Path("{repo_hint}").parent / "tools" / "zig-linux" / "zig",
        pathlib.Path("{repo_hint}").parent / "tools" / "zig" / "zig",
    ])
    w = shutil.which("zig")
    if w:
        cands.append(pathlib.Path(w))
    for c in cands:
        if c.is_file():
            return c.resolve()
    raise FileNotFoundError("Could not locate `zig` executable")


def resolve_headers(project_root: pathlib.Path, explicit_repo: str | None) -> Tuple[pathlib.Path, pathlib.Path]:
    roots: List[pathlib.Path] = []
    if explicit_repo:
        roots.append(pathlib.Path(explicit_repo))
    if os.environ.get("SP8DE_REPO_ROOT"):
        roots.append(pathlib.Path(os.environ["SP8DE_REPO_ROOT"]))
    roots.extend([
        project_root / "sdk",
        pathlib.Path("{repo_hint}"),
        pathlib.Path("/opt/sp8de/Documents/POKERG/POKERG"),
    ])
    for r in roots:
        shim_a = r / "wasm_cdt_shim" / "include"
        test_a = r / "test_sdk" / "include"
        if (shim_a / "eosio" / "eosio.hpp").is_file() and (test_a / "eosio" / "eosio.hpp").is_file():
            return shim_a.resolve(), test_a.resolve()
        shim_b = r / "code" / "EOS-smart-contracts" / "wasm_cdt_shim" / "include"
        test_b = r / "code" / "EOS-smart-contracts" / "test_sdk" / "include"
        if (shim_b / "eosio" / "eosio.hpp").is_file() and (test_b / "eosio" / "eosio.hpp").is_file():
            return shim_b.resolve(), test_b.resolve()
    raise FileNotFoundError("Could not locate SP8DE `wasm_cdt_shim/include` and `test_sdk/include` headers")


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compile `{cname}` to standalone Antelope WASM32 & run C++17 unit tests")
    parser.add_argument("--zig", default=None, help="Explicit path to zig executable")
    parser.add_argument("--sp8de-root", default=None, help="Explicit path to SP8DE repo or SDK root")
    parser.add_argument("--json", action="store_true", help="Print structured JSON build & test report")
    args = parser.parse_args(argv)

    project_root = pathlib.Path(__file__).resolve().parents[1]
    zig_exe = resolve_zig(args.zig)
    shim_inc, test_inc = resolve_headers(project_root, args.sp8de_root)
    zig_lib = zig_exe.parent / "lib"

    build_dir = project_root / "build"
    build_dir.mkdir(parents=True, exist_ok=True)
    wasm_out = build_dir / "{cname}.wasm"
    abi_src = project_root / "contract" / "{cname}.abi"
    abi_out = build_dir / "{cname}.abi"

    with tempfile.TemporaryDirectory(prefix="sp8de_zig_tmp_") as tmp_s:
        tmp_dir = pathlib.Path(tmp_s)
        local_cache = tmp_dir / "zig_local_cache"
        local_cache.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["ZIG_LOCAL_CACHE_DIR"] = str(local_cache)

        dispatch_cpp = tmp_dir / "{cname}_dispatch.cpp"
        dispatch_cpp.write_text(DISPATCH_CPP, encoding="utf-8")

        wasm_cmd: List[str] = [
            str(zig_exe), "c++",
            "-target", "wasm32-freestanding",
            "-mcpu=mvp",
            "-std=c++17",
            "-Oz",
            "-fno-exceptions",
            "-fno-rtti",
            "-Wno-attributes",
            "-D__wasi__=1",
            "-D_LIBCPP_HAS_MUSL_LIBC",
            "-D_LIBCPP_DISABLE_EXTERN_TEMPLATE",
            "-D_LIBCPP_DISABLE_VISIBILITY_ANNOTATIONS",
            "-D_LIBCPP_HAS_NO_VENDOR_AVAILABILITY_ANNOTATIONS",
            "-D_LIBCXXABI_DISABLE_VISIBILITY_ANNOTATIONS",
            "-D_LIBCPP_HAS_NO_THREADS",
            "-D_LIBCPP_PSTL_BACKEND_SERIAL",
            "-D_LIBCPP_ABI_VERSION=1",
            "-D_LIBCPP_ABI_NAMESPACE=__1",
            "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE",
            f"-I{{shim_inc}}",
            f"-I{{project_root / 'contract' / 'include'}}",
        ]
        if (zig_lib / "libcxx" / "include").is_dir():
            wasm_cmd.extend([
                f"-I{{zig_lib / 'libcxx' / 'include'}}",
                f"-I{{zig_lib / 'libcxxabi' / 'include'}}",
                "-isystem", str(zig_lib / "libc" / "include" / "wasm-wasi-musl"),
                "-isystem", str(zig_lib / "libc" / "include" / "generic-musl"),
            ])
        wasm_cmd.extend([
            "-Wl,--no-entry",
            "-Wl,--export=apply",
            "-Wl,-z,stack-size=8192",
            "-Wl,--gc-sections",
            "-Wl,--strip-all",
            str(project_root / "contract" / "src" / "{cname}.cpp"),
            str(dispatch_cpp),
            "-o", str(wasm_out),
        ])
        proc_w = subprocess.run(wasm_cmd, capture_output=True, text=True, env=env, check=False)
        if proc_w.returncode != 0:
            raise RuntimeError(f"WASM32 compile failed:\\n{{proc_w.stderr}}\\n{{proc_w.stdout}}")

        wasm_info = validate_antelope_wasm(wasm_out.read_bytes())
        shutil.copyfile(abi_src, abi_out)

        # Compile and run native C++17 unit test executable
        test_bin = tmp_dir / "{cname}_host_tests"
        host_cxx = shutil.which("g++") or shutil.which("clang++")
        if host_cxx:
            test_cmd = [
                host_cxx, "-std=c++17", "-O2", "-fpermissive", "-Wno-attributes",
                "-DSP8DE_TEST_SDK_ALLOW_SYNTHETIC_DEFAULT=1",
                f"-I{{test_inc}}",
                f"-I{{project_root / 'contract' / 'include'}}",
                str(project_root / "contract" / "src" / "{cname}.cpp"),
                str(project_root / "contract" / "tests" / "{cname}_tests.cpp"),
                "-o", str(test_bin),
            ]
        else:
            test_cmd = [
                str(zig_exe), "c++", "-std=c++17", "-O2", "-Wno-attributes",
                "-DSP8DE_TEST_SDK_ALLOW_SYNTHETIC_DEFAULT=1",
                f"-I{{test_inc}}",
                f"-I{{project_root / 'contract' / 'include'}}",
                str(project_root / "contract" / "src" / "{cname}.cpp"),
                str(project_root / "contract" / "tests" / "{cname}_tests.cpp"),
                "-o", str(test_bin),
            ]
        proc_tc = subprocess.run(test_cmd, capture_output=True, text=True, env=env, check=False)
        if proc_tc.returncode != 0:
            raise RuntimeError(f"Native C++17 test compile failed:\\n{{proc_tc.stderr}}\\n{{proc_tc.stdout}}")

        proc_tr = subprocess.run([str(test_bin)], capture_output=True, text=True, env=env, check=False)
        if proc_tr.returncode != 0:
            raise RuntimeError(f"Native C++17 unit test failed:\\n{{proc_tr.stderr}}\\n{{proc_tr.stdout}}")

    report = {{
        "ok": True,
        "contract": "{cname}",
        "wasm_path": str(wasm_out),
        "abi_path": str(abi_out),
        **wasm_info,
        "abi_sha256": hashlib.sha256(abi_out.read_bytes()).hexdigest(),
        "unit_test_passed": True,
        "unit_test_stdout": proc_tr.stdout.strip(),
    }}
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"[PASS] {{report['contract']}}.wasm ({{report['wasm_size_bytes']}} B, 0 WASI imports) + native C++17 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"""


def render_kotlin_compose_screen(spec: Mapping[str, Any]) -> str:
    pascal = str(spec["pascal_name"])
    caccount = str(spec["contract_account"])
    title = str(spec["title"])
    arch = str(spec["archetype"])
    modulus = int(spec["modulus"])
    reject_lim = int(spec["reject_limit_u32"])
    kelly_bps = int(spec["max_exposure_bps"])
    pool_mode = int(spec["default_pool_mode"])
    esr_uri = str(spec["unsigned_launch_esr"])

    return f"""// SPDX-License-Identifier: Apache-2.0
package com.spade.arcade.generated

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// SP8DE Block-1 Matte-Carbon & Photonic Ice-Teal Palette (Zero AI-Slop Gradients)
private val CarbonBg = Color(0xFF0B0E13)
private val CarbonSurface = Color(0xFF121720)
private val PhotonicTeal = Color(0xFFC2EDE9)
private val FrostText = Color(0xFFE8EEF5)
private val MutedSlate = Color(0xFF8B98A9)

enum class Sp8deEntropyPoolMode(val code: Int, val badgeLabel: String, val detail: String) {{
    PUBLIC_REPUTATION_POOL(0, "High-Rep Public Pool", ">= 100,000.0000 SPX · >= 9500 bps NIST SP 800-22"),
    OWN_DEVICES_ONLY(1, "Creator Own Reusable Stick", "Local :7852 PUB_R1_ · Reusable across tables"),
    FRIENDS_AND_FAMILY_QUORUM(2, "Friends & Family Quorum", "Salted SHA256(SP8DE_POOL_DEV_V1 || salt || pub_r1)"),
    HYBRID_PUBLIC_XOR_FRIENDS(3, "Hybrid Public XOR Friends", "SHA256(SP8DE_HYBRID_POOL_V1 || N_pub || N_friends)")
}}

data class SpadePlayActionEnvelope(
    val contractAccount: String,
    val actionName: String,
    val actor: String,
    val permission: String = "spade.play",
    val maxSessionTtlSec: Int = 7200,
    val transferRightsForbidden: Boolean = true,
    val tableId: Long,
    val wagerUnits: Long,
    val choiceParam: Int,
    val poolMode: Int
)

object {pascal}SessionBuilder {{
    const val UNSIGNED_TABLE_LAUNCH_ESR: String = "{esr_uri}"

    fun buildSubmitRoundAction(
        playerAccount: String,
        tableId: Long,
        wagerUnits: Long,
        choiceParam: Int,
        poolMode: Int
    ): SpadePlayActionEnvelope {{
        require(wagerUnits >= {spec["min_wager_units"]}L && wagerUnits <= {spec["max_wager_units"]}L) {{
            "wagerUnits outside configured table limits"
        }}
        return SpadePlayActionEnvelope(
            contractAccount = "{caccount}",
            actionName = "submitround",
            actor = playerAccount,
            permission = "spade.play",
            maxSessionTtlSec = 7200,
            transferRightsForbidden = true,
            tableId = tableId,
            wagerUnits = wagerUnits,
            choiceParam = choiceParam,
            poolMode = poolMode
        )
    }}
}}

@Composable
fun {pascal}Screen(
    playerAccount: String = "player111111",
    tableId: Long = 1L,
    onDispatchSpadePlayAction: (SpadePlayActionEnvelope) -> Unit = {{}},
    onOpenUnsignedEsr: (String) -> Unit = {{}}
) {{
    var selectedPoolMode by remember {{ mutableIntStateOf({pool_mode}) }}
    var wagerUnits by remember {{ mutableLongStateOf({max(int(spec["min_wager_units"]), 10000)}L) }}
    var lastOutcome by remember {{ mutableIntStateOf(0) }}
    val modeMeta = Sp8deEntropyPoolMode.entries.firstOrNull {{ it.code == selectedPoolMode }}
        ?: Sp8deEntropyPoolMode.PUBLIC_REPUTATION_POOL

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(CarbonBg)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {{
        // Header + On-Chain Pool Reputation Trust Badge
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {{
            Column {{
                Text(
                    text = "{title}",
                    color = FrostText,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "{caccount} · Archetype: {arch} · M={modulus} · REJECT_LIMIT={reject_lim}",
                    color = MutedSlate,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace
                )
            }}
            Box(
                modifier = Modifier
                    .border(1.dp, PhotonicTeal, RoundedCornerShape(8.dp))
                    .background(CarbonSurface, RoundedCornerShape(8.dp))
                    .clickable {{ selectedPoolMode = (selectedPoolMode + 1) % 4 }}
                    .padding(horizontal = 10.dp, vertical = 6.dp)
            ) {{
                Text(
                    text = modeMeta.badgeLabel,
                    color = PhotonicTeal,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }}
        }}

        Text(
            text = "${{modeMeta.detail}} · Quarter-Kelly cap: {kelly_bps} bps · Prepaid non-transferable utility credits (stable utility pricing)",
            color = MutedSlate,
            fontSize = 11.sp
        )

        // Matte-Carbon Photonic Canvas Stage
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(220.dp)
                .border(1.dp, Color(0xFF1F2937), RoundedCornerShape(12.dp))
                .background(CarbonSurface, RoundedCornerShape(12.dp))
                .padding(12.dp),
            contentAlignment = Alignment.Center
        ) {{
            Canvas(modifier = Modifier.fillMaxSize()) {{
                val cx = size.width / 2f
                val cy = size.height / 2f
                val radius = size.minDimension * 0.38f
                drawCircle(
                    color = Color(0xFF1E2633),
                    radius = radius,
                    center = Offset(cx, cy),
                    style = Stroke(width = 6f)
                )
                drawCircle(
                    color = PhotonicTeal,
                    radius = radius * 0.72f,
                    center = Offset(cx, cy),
                    style = Stroke(width = 2.5f)
                )
                val markerAngleRad = ((lastOutcome % {modulus}).toFloat() / {modulus}.toFloat()) * 6.2831855f
                val mx = cx + kotlin.math.cos(markerAngleRad) * (radius * 0.72f)
                val my = cy + kotlin.math.sin(markerAngleRad) * (radius * 0.72f)
                drawCircle(color = PhotonicTeal, radius = 8f, center = Offset(mx, my))
            }}
            Text(
                text = "OUTCOME #$lastOutcome",
                color = PhotonicTeal,
                fontSize = 22.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold
            )
        }}

        Spacer(modifier = Modifier.height(4.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {{
            Button(
                onClick = {{
                    val env = {pascal}SessionBuilder.buildSubmitRoundAction(
                        playerAccount = playerAccount,
                        tableId = tableId,
                        wagerUnits = wagerUnits,
                        choiceParam = 1,
                        poolMode = selectedPoolMode
                    )
                    lastOutcome = (lastOutcome + 7) % {modulus}
                    onDispatchSpadePlayAction(env)
                }},
                colors = ButtonDefaults.buttonColors(containerColor = PhotonicTeal, contentColor = CarbonBg),
                modifier = Modifier.weight(1f)
            ) {{
                Text("Play (@spade.play <15ms · 0 Popups)", fontWeight = FontWeight.Bold)
            }}

            Button(
                onClick = {{ onOpenUnsignedEsr({pascal}SessionBuilder.UNSIGNED_TABLE_LAUNCH_ESR) }},
                colors = ButtonDefaults.buttonColors(containerColor = CarbonSurface, contentColor = FrostText),
                modifier = Modifier.weight(1f)
            ) {{
                Text("Unsigned EEP-7 esr:// Buy-In")
            }}
        }}
    }}
}}
"""


def render_react_web_component(spec: Mapping[str, Any]) -> str:
    pascal = str(spec["pascal_name"])
    caccount = str(spec["contract_account"])
    title = str(spec["title"])
    arch = str(spec["archetype"])
    modulus = int(spec["modulus"])
    reject_lim = int(spec["reject_limit_u32"])
    kelly_bps = int(spec["max_exposure_bps"])
    rtp_bps = int(spec["theoretical_rtp_bps"])
    pool_mode = int(spec["default_pool_mode"])
    esr_uri = str(spec["unsigned_launch_esr"])

    return f"""// SPDX-License-Identifier: Apache-2.0
// Strict-CSP React + TypeScript Arcade Component (`{pascal}ArcadeCard.tsx`)
// Enforces `default-src 'self'`: 0 DOM HTML-injection sinks, 0 external CDNs, 0 private keys.
// Randomness draws settle via prepaid non-transferable utility credits with stable utility pricing.

import React, {{ useEffect, useRef, useState }} from "react";

export type EntropyPoolModeCode = 0 | 1 | 2 | 3;

export interface SpadePlayActionIntent {{
  readonly contract: string;
  readonly action: "submitround";
  readonly actor: string;
  readonly permission: "spade.play";
  readonly maxTtlSec: 7200;
  readonly transferRightsForbidden: true;
  readonly data: {{
    readonly table_id: string;
    readonly player: string;
    readonly wager_units: string;
    readonly choice_param: number;
    readonly pool_mode: EntropyPoolModeCode;
  }};
}}

const POOL_MODE_LABELS: Record<EntropyPoolModeCode, {{ title: string; subtitle: string }}> = {{
  0: {{
    title: "0 · High-Reputation Public Pool",
    subtitle: ">= 100,000.0000 SPX bonded · >= 9500 bps NIST SP 800-22",
  }},
  1: {{
    title: "1 · Creator Own Reusable Device",
    subtitle: "Local 127.0.0.1:7852 PUB_R1_ · Reusable across multiple tables",
  }},
  2: {{
    title: "2 · Friends & Family Quorum (k-of-m)",
    subtitle: "Vendor-unlinkable SHA256('SP8DE_POOL_DEV_V1' || salt || pub_r1)",
  }},
  3: {{
    title: "3 · Hybrid Public XOR Friends",
    subtitle: "SHA256('SP8DE_HYBRID_POOL_V1' || N_public_rep || N_friends)",
  }},
}};

export const UNSIGNED_LAUNCH_ESR = "{esr_uri}";
export const OUTCOME_MODULUS = {modulus}n;
export const REJECT_LIMIT_U32 = {reject_lim}n;

export interface {pascal}ArcadeCardProps {{
  readonly playerAccount?: string;
  readonly tableId?: bigint;
  readonly onSubmitSpadePlay?: (intent: SpadePlayActionIntent) => void;
}}

export const {pascal}ArcadeCard: React.FC<{pascal}ArcadeCardProps> = ({{
  playerAccount = "player111111",
  tableId = 1n,
  onSubmitSpadePlay,
}}) => {{
  const [poolMode, setPoolMode] = useState<EntropyPoolModeCode>({pool_mode});
  const [wagerUnits, setWagerUnits] = useState<bigint>({max(int(spec["min_wager_units"]), 10000)}n);
  const [outcome, setOutcome] = useState<number>(0);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {{
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const w = canvas.width;
    const h = canvas.height;
    ctx.fillStyle = "#0B0E13";
    ctx.fillRect(0, 0, w, h);

    ctx.strokeStyle = "#1E2633";
    ctx.lineWidth = 4;
    ctx.beginPath();
    ctx.arc(w / 2, h / 2, 68, 0, Math.PI * 2);
    ctx.stroke();

    const angle = ((outcome % {modulus}) / {modulus}) * Math.PI * 2;
    const bx = w / 2 + Math.cos(angle) * 52;
    const by = h / 2 + Math.sin(angle) * 52;
    ctx.fillStyle = "#C2EDE9";
    ctx.beginPath();
    ctx.arc(bx, by, 7, 0, Math.PI * 2);
    ctx.fill();

    ctx.fillStyle = "#E8EEF5";
    ctx.font = "bold 16px monospace";
    ctx.textAlign = "center";
    ctx.fillText(`#${{outcome}} / M=${{{modulus}}}`, w / 2, h / 2 + 6);
  }}, [outcome]);

  const handlePlay = () => {{
    const intent: SpadePlayActionIntent = {{
      contract: "{caccount}",
      action: "submitround",
      actor: playerAccount,
      permission: "spade.play",
      maxTtlSec: 7200,
      transferRightsForbidden: true,
      data: {{
        table_id: tableId.toString(),
        player: playerAccount,
        wager_units: wagerUnits.toString(),
        choice_param: 1,
        pool_mode: poolMode,
      }},
    }};
    setOutcome((prev) => (prev + 11) % {modulus});
    if (onSubmitSpadePlay) {{
      onSubmitSpadePlay(intent);
    }}
  }};

  return (
    <section
      style={{{{
        backgroundColor: "#0B0E13",
        color: "#E8EEF5",
        border: "1px solid #1F2937",
        borderRadius: "12px",
        padding: "16px",
        fontFamily: "system-ui, sans-serif",
      }}}}
    >
      <header style={{{{ display: "flex", justifyContent: "space-between", alignItems: "center" }}}}>
        <div>
          <h2 style={{{{ margin: 0, fontSize: "18px" }}}}>{title}</h2>
          <small style={{{{ color: "#8B98A9", fontFamily: "monospace" }}}}>
            {caccount} · {arch} · RTP {(rtp_bps / 100):.2f}% · Kelly cap {kelly_bps} bps
          </small>
        </div>
        <button
          type="button"
          onClick={{() => setPoolMode(((poolMode + 1) % 4) as EntropyPoolModeCode)}}
          style={{{{
            backgroundColor: "#121720",
            color: "#C2EDE9",
            border: "1px solid #C2EDE9",
            borderRadius: "8px",
            padding: "6px 10px",
            cursor: "pointer",
          }}}}
        >
          {{POOL_MODE_LABELS[poolMode].title}}
        </button>
      </header>

      <p style={{{{ color: "#8B98A9", fontSize: "12px", marginTop: "8px" }}}}>
        {{POOL_MODE_LABELS[poolMode].subtitle}} · REJECT_LIMIT={reject_lim} · Settled via prepaid
        non-transferable utility credits with stable utility pricing.
      </p>

      <canvas
        ref={{canvasRef}}
        width={{420}}
        height={{176}}
        style={{{{ width: "100%", borderRadius: "8px", border: "1px solid #1E2633" }}}}
      />

      <div style={{{{ display: "flex", gap: "8px", marginTop: "12px", alignItems: "center" }}}}>
        <input
          type="number"
          min={{{spec["min_wager_units"]}}}
          max={{{spec["max_wager_units"]}}}
          value={{wagerUnits.toString()}}
          onChange={{(e) => setWagerUnits(BigInt(e.target.value || "{spec["min_wager_units"]}"))}}
          style={{{{
            backgroundColor: "#121720",
            color: "#E8EEF5",
            border: "1px solid #2D3748",
            borderRadius: "6px",
            padding: "8px",
            width: "140px",
          }}}}
        />
        <button
          type="button"
          onClick={{handlePlay}}
          style={{{{
            backgroundColor: "#C2EDE9",
            color: "#0B0E13",
            border: "none",
            borderRadius: "6px",
            padding: "8px 14px",
            fontWeight: 700,
            cursor: "pointer",
          }}}}
        >
          Play (@spade.play · 0 Popups)
        </button>
        <a
          href={{UNSIGNED_LAUNCH_ESR}}
          style={{{{
            backgroundColor: "#121720",
            color: "#C2EDE9",
            border: "1px solid #2D3748",
            borderRadius: "6px",
            padding: "8px 12px",
            textDecoration: "none",
            fontSize: "13px",
          }}}}
        >
          EEP-7 esr:// Launch
        </a>
      </div>
    </section>
  );
}};
"""


def _write_lf(path: pathlib.Path, content: str, *, executable: bool = False) -> Dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = content.replace("\r\n", "\n").encode("utf-8")
    path.write_bytes(raw)
    if executable:
        try:
            path.chmod(0o755)
        except OSError:
            pass
    return {
        "path": path.as_posix(),
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def scaffold_game(raw_spec: Mapping[str, Any], out_dir: pathlib.Path) -> Dict[str, Any]:
    spec = normalize_and_validate_spec(raw_spec)
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    cname = spec["contract_name"]
    pascal = spec["pascal_name"]
    repo_root = pathlib.Path(__file__).resolve().parents[4]

    files_written: List[Dict[str, Any]] = []
    files_written.append(
        _write_lf(out_dir / "sp8de.game.json", json.dumps(spec, indent=2, sort_keys=True) + "\n")
    )
    files_written.append(
        _write_lf(out_dir / "contract" / "include" / cname / f"{cname}.hpp", render_contract_hpp(spec))
    )
    files_written.append(
        _write_lf(out_dir / "contract" / "src" / f"{cname}.cpp", render_contract_cpp(spec))
    )
    files_written.append(
        _write_lf(out_dir / "contract" / f"{cname}.abi", render_contract_abi(spec))
    )
    files_written.append(
        _write_lf(out_dir / "contract" / "tests" / f"{cname}_tests.cpp", render_contract_tests_cpp(spec))
    )
    files_written.append(
        _write_lf(out_dir / "CMakeLists.txt", render_cmakelists(spec))
    )
    files_written.append(
        _write_lf(
            out_dir / "scripts" / "build_and_test.py",
            render_build_and_test_py(spec, repo_root),
            executable=True,
        )
    )
    files_written.append(
        _write_lf(out_dir / "android" / f"{pascal}Screen.kt", render_kotlin_compose_screen(spec))
    )
    files_written.append(
        _write_lf(out_dir / "web" / f"{pascal}ArcadeCard.tsx", render_react_web_component(spec))
    )

    return {
        "ok": True,
        "out_dir": out_dir.as_posix(),
        "game_slug": spec["game_slug"],
        "archetype": spec["archetype"],
        "contract_name": cname,
        "contract_account": spec["contract_account"],
        "modulus": spec["modulus"],
        "reject_limit_u32": spec["reject_limit_u32"],
        "max_exposure_bps": spec["max_exposure_bps"],
        "theoretical_rtp_bps": spec["theoretical_rtp_bps"],
        "files_generated": len(files_written),
        "files": files_written,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    joined_cli = "\n".join(raw_argv)
    sec_hit = detect_secret_in_text(joined_cli)
    if sec_hit is not None:
        print(
            json.dumps({"ok": False, "error": "SECRET_FIREWALL_BLOCKED", "pattern": sec_hit}),
            file=sys.stderr,
        )
        return EXIT_SECRET_DETECTED

    parser = argparse.ArgumentParser(
        prog="scaffold_sp8de_game",
        description="Scaffold a complete provably fair SP8DE C++17 WASM contract, Compose UI, and React Web component.",
    )
    parser.add_argument("--spec", type=pathlib.Path, default=None, help="Path to sp8de.game.json specification")
    parser.add_argument("--out", type=pathlib.Path, required=True, help="Target output directory")
    parser.add_argument("--archetype", choices=SUPPORTED_ARCHETYPES, default=None, help="Optional archetype override")
    parser.add_argument("--game-slug", default=None, help="Optional game_slug override")
    parser.add_argument("--title", default=None, help="Optional human-readable game title override")
    parser.add_argument("--contract-name", default=None, help="Optional C++ contract identifier override")
    parser.add_argument("--contract-account", default=None, help="Optional 12-char Antelope contract account override")
    parser.add_argument("--modulus", type=int, default=None, help="Optional outcome modulus M override")
    parser.add_argument("--rows", type=int, default=None, help="Optional Plinko row count (8, 12, or 16)")
    parser.add_argument("--house-edge-bps", type=int, default=None, help="Optional house edge in bps (0..2000)")
    parser.add_argument("--max-exposure-bps", type=int, default=None, help="Optional Quarter-Kelly cap in bps (1..2500)")
    parser.add_argument("--max-payout-bps", type=int, default=None, help="Optional max payout multiplier in bps")
    parser.add_argument("--default-pool-mode", type=int, choices=(0, 1, 2, 3), default=None, help="Default EntropyPoolMode (0..3)")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON summary")
    args = parser.parse_args(raw_argv)

    raw_spec: Dict[str, Any] = {}
    if args.spec is not None:
        if not args.spec.is_file():
            print(json.dumps({"ok": False, "error": f"Spec file not found: {args.spec}"}), file=sys.stderr)
            return EXIT_INVALID_SPEC
        spec_text = args.spec.read_text(encoding="utf-8")
        spec_sec = detect_secret_in_text(spec_text)
        if spec_sec is not None:
            print(
                json.dumps({"ok": False, "error": "SECRET_FIREWALL_BLOCKED", "pattern": spec_sec}),
                file=sys.stderr,
            )
            return EXIT_SECRET_DETECTED
        raw_spec = json.loads(spec_text)

    overrides = {
        "archetype": args.archetype,
        "game_slug": args.game_slug,
        "title": args.title,
        "contract_name": args.contract_name,
        "contract_account": args.contract_account,
        "modulus": args.modulus,
        "rows": args.rows,
        "house_edge_bps": args.house_edge_bps,
        "max_exposure_bps": args.max_exposure_bps,
        "max_payout_bps": args.max_payout_bps,
        "default_pool_mode": args.default_pool_mode,
    }
    for k, v in overrides.items():
        if v is not None:
            raw_spec[k] = v

    try:
        result = scaffold_game(raw_spec, args.out)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return EXIT_INVALID_SPEC

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"[OK] Scaffolded {result['game_slug']} ({result['archetype']}, M={result['modulus']}, "
            f"REJECT_LIMIT={result['reject_limit_u32']}) -> {result['out_dir']} ({result['files_generated']} files)"
        )
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
