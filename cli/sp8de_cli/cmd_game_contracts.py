# SPDX-License-Identifier: Apache-2.0
"""Implementation of `sp8de game` and `sp8de contracts` (`sp8de_cli/cmd_game_contracts.py`)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from sp8de_cli import (
    C07_AUDIT_STATUS,
    CANONICAL_CHAIN_ID,
    REPO_ROOT,
    UTILITY_CREDIT_MODEL,
)
from sp8de_cli.arcade_fallback import run_builtin_arcade_property_fuzzer
from sp8de_cli.cmd_version_doctor import verify_m8_freeze_manifest
from sp8de_cli.esr import ENTROPY_POOL_MODES, build_launch_table_esr
from sp8de_cli.firewall import emit_firewall_rejection, inspect_file_for_secrets
from sp8de_cli.output import AnsiStyle, emit_result, render_kv_panel, render_table

CREATE_GAME_SKILL_DIR = REPO_ROOT / "agent_skills" / "skills" / "sp8de-create-game"
SCAFFOLD_SCRIPT = CREATE_GAME_SKILL_DIR / "scripts" / "scaffold_sp8de_game.py"
AUDIT_GAME_SCRIPT = CREATE_GAME_SKILL_DIR / "scripts" / "audit_sp8de_game.py"
EXAMPLES_DIR = CREATE_GAME_SKILL_DIR / "examples"

BUILTIN_GAME_TEMPLATES: Tuple[Dict[str, Any], ...] = (
    {
        "template_id": "roulette",
        "spec_file": "quantum_roulette.game.json",
        "title": "Quantum European Roulette (La Partage)",
        "archetype": "roulette",
        "contract_account": "spade.roul",
        "modulus": 37,
        "default_pool_mode": 0,
        "summary": "37-pocket single-zero wheel with French La Partage half-refund & bitmask Quarter-Kelly lock",
    },
    {
        "template_id": "plinko",
        "spec_file": "quantum_plinko.game.json",
        "title": "Quantum 16-Row Photonic Plinko",
        "archetype": "plinko",
        "contract_account": "plinko.spade",
        "modulus": 65536,
        "default_pool_mode": 3,
        "summary": "8/12/16-row photonic bit-deflection pyramid up to 110x in Hybrid Pool Mode 3",
    },
    {
        "template_id": "crash",
        "spec_file": "quantum_crash.game.json",
        "title": "Quantum Non-Abortable Crash",
        "archetype": "crash",
        "contract_account": "crash.spade",
        "modulus": 1000000,
        "default_pool_mode": 0,
        "summary": "128-bit integer inverse-CDF multiplier curve with Feldman VSS seed commitment",
    },
    {
        "template_id": "hilo",
        "spec_file": "quantum_hilo.game.json",
        "title": "Quantum Hi-Lo Card Duel",
        "archetype": "hilo",
        "contract_account": "hilo.spade",
        "modulus": 52,
        "default_pool_mode": 2,
        "summary": "52-card unbiased rejection-sampled draw with Friends-&-Family Quorum (Mode 2)",
    },
    {
        "template_id": "lottery",
        "spec_file": "quantum_lottery.game.json",
        "title": "Quantum 4-Digit Power Lottery",
        "archetype": "lottery",
        "contract_account": "lotto.spade",
        "modulus": 10000,
        "default_pool_mode": 1,
        "summary": "0000..9999 exact suffix multi-tier jackpot schedule with Own-Devices Mode 1",
    },
    {
        "template_id": "custom_modulo",
        "spec_file": "custom_modulo.game.json",
        "title": "Quantum Custom Modulo 100 Under-Over",
        "archetype": "custom_modulo",
        "contract_account": "modulo.spade",
        "modulus": 100,
        "default_pool_mode": 0,
        "summary": "Configurable M in 2..1,000,000 win-under game with exact REJECT_LIMIT guard",
    },
    {
        "template_id": "chess",
        "spec_file": "grandmaster_chess.game.json",
        "title": "Grandmaster Quantum Chess (Per-Move Spin)",
        "archetype": "custom_modulo",
        "contract_account": "chess.spade",
        "modulus": 6,
        "default_pool_mode": 0,
        "summary": "AI-ready stochastic chess with bet stakes where zero-bias Quantum Spin decides piece class & step mode each move",
    },
)

TWELVE_WASM_CONTRACTS: Tuple[Tuple[str, str, str, bool], ...] = (
    ("qrandom_paradice", "qrandom.para", "code/EOS-smart-contracts/qrandom_paradice", False),
    ("paradice", "paradice.app", "code/EOS-smart-contracts/paradice", False),
    ("agentguard", "spade.guard", "code/EOS-smart-contracts/agentguard", False),
    ("l1guardian", "spade.l1g", "code/EOS-smart-contracts/l1guardian", False),
    ("sp8de_htlc", "spade.htlc", "code/EOS-smart-contracts/sp8de_htlc", False),
    ("spadegov", "spade.gov", "code/EOS-smart-contracts/spadegov", False),
    ("sp8de_roulette", "spade.roul", "code/EOS-smart-contracts/sp8de_roulette", False),
    ("sp8de_arcade", "spade.arcade", "code/EOS-smart-contracts/sp8de_arcade", False),
    ("sp8de_blackjack", "spade.bj21", "code/EOS-smart-contracts/sp8de_blackjack", False),
    ("spade_cert", "spade.cert", "code/EOS-smart-contracts/spade_cert", False),
    ("qrandom", "quant.random", "code/EOS-smart-contracts/qrandom", True),
    ("spxmigrate", "spade.migr", "code/EOS-smart-contracts/spxmigrate", True),
    ("sp8depoker", "spade.poker", "code/EOS-smart-contracts/sp8depoker", True),
)


# ---------------------------------------------------------------------------
# `sp8de game {templates|scaffold|audit|launch-esr}`
# ---------------------------------------------------------------------------

def run_game_templates(args: Any, *, json_mode: bool) -> int:
    templates_out: List[Dict[str, Any]] = []
    for tmpl in BUILTIN_GAME_TEMPLATES:
        spec_path = EXAMPLES_DIR / tmpl["spec_file"]
        entry = dict(tmpl)
        entry["spec_path"] = spec_path.relative_to(REPO_ROOT).as_posix() if spec_path.is_file() else None
        entry["entropy_pool_mode_name"] = ENTROPY_POOL_MODES[int(tmpl["default_pool_mode"])]
        entry["reject_limit_u32"] = (0x100000000 // int(tmpl["modulus"])) * int(tmpl["modulus"])
        templates_out.append(entry)

    payload: Dict[str, Any] = {
        "ok": True,
        "subcommand": "game templates",
        "template_count": len(templates_out),
        "templates": templates_out,
        "utility_credit_model": UTILITY_CREDIT_MODEL,
    }

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        rows = [
            (
                t["template_id"],
                t["title"],
                str(t["modulus"]),
                f"{t['default_pool_mode']} ({t['entropy_pool_mode_name']})",
                t["contract_account"],
            )
            for t in d["templates"]
        ]
        return render_table(
            ("Template", "Title", "Modulus M", "Default Pool Mode", "Account"),
            rows,
            title=f"SP8DE Provably Fair Game Templates ({d['template_count']} Built-In)",
            style=st,
        )

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0)


def run_game_scaffold(args: Any, *, json_mode: bool) -> int:
    out_dir = Path(args.out).resolve()
    cmd: List[str] = [sys.executable, str(SCAFFOLD_SCRIPT), "--out", str(out_dir), "--json"]

    spec_arg = getattr(args, "spec", None)
    tmpl_arg = getattr(args, "template", None)
    if spec_arg:
        spec_path = Path(spec_arg)
        sec = inspect_file_for_secrets(spec_path, session_tag="game_scaffold_spec")
        if sec.blocked:
            return emit_firewall_rejection(sec.pattern_type or "secret", json_mode=json_mode)
        cmd.extend(["--spec", str(spec_path)])
    elif tmpl_arg:
        matched = next((t for t in BUILTIN_GAME_TEMPLATES if t["template_id"] == tmpl_arg), None)
        if matched is None:
            return emit_result(
                {"ok": False, "subcommand": "game scaffold", "error": f"Unknown template {tmpl_arg!r}"},
                json_mode=json_mode,
                exit_code=2,
            )
        spec_file = EXAMPLES_DIR / matched["spec_file"]
        if spec_file.is_file():
            cmd.extend(["--spec", str(spec_file)])
        else:
            cmd.extend(["--archetype", matched["archetype"]])

    flag_map = (
        ("archetype", "--archetype"),
        ("game_slug", "--game-slug"),
        ("title", "--title"),
        ("contract_name", "--contract-name"),
        ("contract_account", "--contract-account"),
        ("modulus", "--modulus"),
        ("rows", "--rows"),
        ("house_edge_bps", "--house-edge-bps"),
        ("max_exposure_bps", "--max-exposure-bps"),
        ("max_payout_bps", "--max-payout-bps"),
        ("default_pool_mode", "--default-pool-mode"),
    )
    for attr_name, cli_flag in flag_map:
        val = getattr(args, attr_name, None)
        if val is not None:
            cmd.extend([cli_flag, str(val)])

    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode == 30:
        return emit_firewall_rejection("secret_in_game_scaffold", json_mode=json_mode)

    raw = (proc.stdout or "").strip() or (proc.stderr or "").strip()
    try:
        data = json.loads(raw) if raw else {"ok": proc.returncode == 0}
    except json.JSONDecodeError:
        data = {"ok": proc.returncode == 0, "detail": raw}

    if isinstance(data, dict) and isinstance(data.get("files"), list):
        for f_entry in data["files"]:
            if isinstance(f_entry, dict) and "sha256" in f_entry and not str(f_entry["sha256"]).startswith("sha256:"):
                f_entry["sha256"] = f"sha256:{f_entry['sha256']}"
    data["subcommand"] = "game scaffold"

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        if not d.get("ok"):
            return render_kv_panel("Game Scaffold Failed", [("Error", d.get("error", ""))], style=st)
        return render_kv_panel(
            f"Scaffolded SP8DE Game: {d.get('game_slug')}",
            [
                ("Archetype / Contract", f"{d.get('archetype')} · {d.get('contract_name')} ({d.get('contract_account')})"),
                ("Modulus / REJECT_LIMIT", f"M={d.get('modulus')} · REJECT_LIMIT={d.get('reject_limit_u32')}"),
                ("Quarter-Kelly Cap", f"{d.get('max_exposure_bps')} bps (<= 2500 bps)"),
                ("Theoretical RTP", f"{d.get('theoretical_rtp_bps')} bps"),
                ("Files Generated", f"{d.get('files_generated')} files -> {d.get('out_dir')}"),
            ],
            style=st,
        )

    return emit_result(data, json_mode=json_mode, human_renderer=_render, exit_code=0 if proc.returncode == 0 else proc.returncode)


def run_game_audit(args: Any, *, json_mode: bool) -> int:
    rounds = int(getattr(args, "rounds", 100_000))
    self_test = bool(getattr(args, "self_test", False))
    project_dir = getattr(args, "project_dir", None)

    if not self_test and not project_dir:
        return emit_result(
            {
                "ok": False,
                "subcommand": "game audit",
                "error": "Provide --project-dir <dir> or pass --self-test for clean-room 100,000-round verification.",
            },
            json_mode=json_mode,
            exit_code=2,
        )

    if self_test:
        tmpl_name = getattr(args, "template", None) or "roulette"
        matched = next((t for t in BUILTIN_GAME_TEMPLATES if t["template_id"] == tmpl_name), BUILTIN_GAME_TEMPLATES[0])
        spec_file = EXAMPLES_DIR / matched["spec_file"]
        with tempfile.TemporaryDirectory(prefix="sp8de_game_audit_selftest_") as tmp_str:
            tmp_dir = Path(tmp_str) / matched["template_id"]
            scaf_cmd = [sys.executable, str(SCAFFOLD_SCRIPT), "--out", str(tmp_dir), "--json"]
            if spec_file.is_file():
                scaf_cmd.extend(["--spec", str(spec_file)])
            else:
                scaf_cmd.extend(["--archetype", matched["archetype"]])
            scaf_proc = subprocess.run(scaf_cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=45, check=False)
            if scaf_proc.returncode != 0:
                return emit_result(
                    {"ok": False, "subcommand": "game audit", "error": f"Self-test scaffold failed: {scaf_proc.stderr}"},
                    json_mode=json_mode,
                    exit_code=1,
                )
            aud_proc = subprocess.run(
                [sys.executable, str(AUDIT_GAME_SCRIPT), "--project-dir", str(tmp_dir), "--rounds", str(rounds), "--json"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            data = json.loads(aud_proc.stdout) if (aud_proc.stdout or "").strip() else {"ok": False}
            data["mode"] = "self_test"
            data["project_dir"] = f"<ephemeral:{matched['template_id']}>"
            rc = aud_proc.returncode
    else:
        aud_proc = subprocess.run(
            [sys.executable, str(AUDIT_GAME_SCRIPT), "--project-dir", str(Path(project_dir).resolve()), "--rounds", str(rounds), "--json"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        if aud_proc.returncode == 30:
            return emit_firewall_rejection("secret_in_game_audit", json_mode=json_mode)
        raw = (aud_proc.stdout or "").strip() or (aud_proc.stderr or "").strip()
        data = json.loads(raw) if raw else {"ok": False}
        rc = aud_proc.returncode

    data["subcommand"] = "game audit"

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        mc = d.get("monte_carlo") or {}
        sc = d.get("static_checks") or {}
        return render_kv_panel(
            f"SP8DE Clean-Room Game Audit: {d.get('game_slug', 'unknown')}",
            [
                ("Audit Verdict", st.badge(bool(d.get("ok")))),
                ("Archetype / Contract", f"{d.get('archetype')} · {d.get('contract_name')}"),
                ("Static Checks", f"0-floats={sc.get('zero_cpp_floats')} · reject_limit={sc.get('exact_reject_limit')} · kelly={sc.get('quarter_kelly_guard')}"),
                ("Monte Carlo Rounds", f"{mc.get('rounds', rounds):,}"),
                ("Conservation Delta", f"{mc.get('conservation_delta', 'N/A')} atomic units (passed={mc.get('conservation_passed')})"),
                ("Chi-Squared Uniformity", f"p={mc.get('chi2_p_value', 'N/A')} (passed={mc.get('uniformity_passed')})"),
                ("Blocking Findings", str(d.get("findings_count", 0))),
            ],
            style=st,
        )

    return emit_result(data, json_mode=json_mode, human_renderer=_render, exit_code=0 if rc == 0 else rc)


def run_game_launch_esr(args: Any, *, json_mode: bool) -> int:
    try:
        res = build_launch_table_esr(
            owner=args.owner,
            contract=args.contract,
            pool_mode=args.pool_mode,
            min_bet_spx=args.min_bet_spx,
            max_bet_spx=args.max_bet_spx,
            initial_vault_spx=args.initial_vault_spx,
            max_exposure_bps=args.max_exposure_bps,
            la_partage=not bool(args.no_la_partage),
            min_quorum_k=args.min_quorum_k,
            table_salt_hex=args.table_salt or "",
            device_pubkey=args.pubkey,
            device_label=args.label,
            chain_id=args.chain_id,
        )
    except ValueError as exc:
        return emit_result({"ok": False, "subcommand": "game launch-esr", "error": str(exc)}, json_mode=json_mode, exit_code=2)

    res["subcommand"] = "game launch-esr"
    return emit_result(res, json_mode=json_mode, exit_code=0)


# ---------------------------------------------------------------------------
# `sp8de contracts {list|build|audit|fuzz}`
# ---------------------------------------------------------------------------

def _find_compiled_wasm_for_contract(contract_name: str) -> Optional[Path]:
    search_paths = (
        REPO_ROOT / "build" / "wasm32_contracts" / f"{contract_name}.wasm",
        REPO_ROOT / "artifacts" / "contracts" / "v21_arcade" / f"{contract_name}.wasm",
        REPO_ROOT / "ide" / "vscode-sp8de-agent" / "resources" / "contracts" / f"{contract_name}.wasm",
    )
    for p in search_paths:
        if p.is_file():
            return p
    return None


def run_contracts_list(args: Any, *, json_mode: bool) -> int:
    contracts_info: List[Dict[str, Any]] = []
    all_sources_present = True

    for cname, acct, rel_dir, is_m8 in TWELVE_WASM_CONTRACTS:
        cdir = REPO_ROOT / rel_dir
        hpp = cdir / "include" / cname / f"{cname}.hpp"
        cpp = cdir / "src" / f"{cname}.cpp"
        abi = cdir / f"{cname}.abi"
        src_ok = hpp.is_file() and cpp.is_file() and abi.is_file()
        if not src_ok:
            all_sources_present = False

        abi_sha = f"sha256:{hashlib.sha256(abi.read_bytes()).hexdigest()}" if abi.is_file() else None
        wasm_path = _find_compiled_wasm_for_contract(cname)
        if wasm_path is not None:
            wb = wasm_path.read_bytes()
            wasm_sha: Optional[str] = f"sha256:{hashlib.sha256(wb).hexdigest()}"
            wasm_size = len(wb)
        else:
            wasm_sha = None
            wasm_size = 0

        contracts_info.append(
            {
                "contract": cname,
                "account": acct,
                "directory": rel_dir,
                "frozen_m8": is_m8,
                "sources_and_abi_present": src_ok,
                "abi_sha256": abi_sha,
                "wasm_compiled": wasm_path is not None,
                "wasm_size_bytes": wasm_size,
                "wasm_sha256": wasm_sha,
            }
        )

    m8 = verify_m8_freeze_manifest(REPO_ROOT)
    payload: Dict[str, Any] = {
        "ok": all_sources_present and bool(m8["intact"]),
        "subcommand": "contracts list",
        "canonical_chain_id": CANONICAL_CHAIN_ID,
        "wasm_contract_count": len(contracts_info),
        "m8_freeze": m8,
        "contracts": contracts_info,
        "c07_external_security_audit": C07_AUDIT_STATUS,
    }

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        rows = []
        for c in d["contracts"]:
            w_cell = (
                f"{c['wasm_size_bytes']:,} B ({c['wasm_sha256'][:19]}...)"
                if c["wasm_compiled"] and c["wasm_sha256"]
                else "run `sp8de contracts build`"
            )
            rows.append(
                (
                    c["contract"],
                    c["account"],
                    "M8 FROZEN" if c["frozen_m8"] else "Active v2.4",
                    st.badge(c["sources_and_abi_present"]),
                    w_cell,
                )
            )
        return render_table(
            ("Contract (13)", "Account", "Tier", "Src+ABI", "WASM32 Binary"),
            rows,
            title=f"SP8DE 13 Antelope C++17 WASM32 Smart Contracts (M8={d['m8_freeze']['status']})",
            style=st,
        )

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0 if payload["ok"] else 1)


def run_contracts_build(args: Any, *, json_mode: bool) -> int:
    build_script = REPO_ROOT / "scripts" / "build_contracts_wasm32_zig.py"
    out_dir = Path(args.out_dir).resolve() if getattr(args, "out_dir", None) else (REPO_ROOT / "build" / "wasm32_contracts")

    cmd = [sys.executable, str(build_script), "--out-dir", str(out_dir), "--json"]
    if getattr(args, "zig", None):
        cmd.extend(["--zig", str(args.zig)])

    t0 = time.monotonic()
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=240, check=False)
    elapsed_ms = int((time.monotonic() - t0) * 1000)

    if proc.returncode != 0:
        err = {
            "ok": False,
            "subcommand": "contracts build",
            "elapsed_ms": elapsed_ms,
            "error": ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[-800:],
        }
        return emit_result(err, json_mode=json_mode, exit_code=proc.returncode or 1)

    manifest = json.loads(proc.stdout)
    for c in manifest.get("contracts", []):
        if "wasm_sha256" in c and not str(c["wasm_sha256"]).startswith("sha256:"):
            c["wasm_sha256"] = f"sha256:{c['wasm_sha256']}"
        if "abi_sha256" in c and not str(c["abi_sha256"]).startswith("sha256:"):
            c["abi_sha256"] = f"sha256:{c['abi_sha256']}"

    m8 = verify_m8_freeze_manifest(REPO_ROOT)
    payload: Dict[str, Any] = {
        "ok": bool(m8["intact"]) and int(manifest.get("contracts_built", 0)) == 13,
        "subcommand": "contracts build",
        "elapsed_ms": elapsed_ms,
        "out_dir": out_dir.as_posix(),
        "contracts_built": manifest.get("contracts_built", 0),
        "target": manifest.get("target", "wasm32-freestanding"),
        "m8_freeze_intact": m8["intact"],
        "contracts": manifest.get("contracts", []),
    }

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        rows = [
            (
                f"{c['contract']}.wasm",
                f"{c['wasm_size_bytes']:,} B",
                str(c.get("actions_dispatched", 0)),
                c["wasm_sha256"][:27] + "...",
            )
            for c in d["contracts"]
        ]
        return render_table(
            ("WASM32 Binary", "Bytes", "Actions", "SHA-256"),
            rows,
            title=f"Built {d['contracts_built']}/13 Antelope WASM32 Contracts in {d['elapsed_ms']} ms",
            style=st,
        )

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0 if payload["ok"] else 1)


def run_contracts_audit(args: Any, *, json_mode: bool) -> int:
    t0 = time.monotonic()
    wasm_dir = REPO_ROOT / "build" / "wasm32_contracts"
    if not (wasm_dir / "paradice.wasm").is_file():
        subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "build_contracts_wasm32_zig.py")],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
        )
    p_static = subprocess.run(
        [sys.executable, "-m", "security.contract_audit.cpp_static_analyzer", "--root", ".", "--profile", "paradice", "--json"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    p_public = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "run_public_contract_audit.py"), "--check"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)

    static_data = json.loads(p_static.stdout) if (p_static.stdout or "").strip().startswith("{") else {}
    m8 = verify_m8_freeze_manifest(REPO_ROOT)

    ok = (
        p_static.returncode == 0
        and p_public.returncode == 0
        and bool(static_data.get("passed", True))
        and int(static_data.get("total_blocking_findings", 0)) == 0
        and bool(m8["intact"])
    )

    payload: Dict[str, Any] = {
        "ok": ok,
        "subcommand": "contracts audit",
        "elapsed_ms": elapsed_ms,
        "cpp_static_analyzer": {
            "passed": p_static.returncode == 0 and bool(static_data.get("passed", False)),
            "contracts_analyzed": len(static_data.get("reports", [])),
            "blocking_findings": int(static_data.get("total_blocking_findings", 0)),
        },
        "public_contract_audit_check": {
            "passed": p_public.returncode == 0,
            "detail": ((p_public.stdout or "") + "\n" + (p_public.stderr or "")).strip()[-400:],
        },
        "m8_freeze": m8,
        "utility_credit_model": UTILITY_CREDIT_MODEL,
        "c07_external_security_audit": C07_AUDIT_STATUS,
    }

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        sa = d["cpp_static_analyzer"]
        pa = d["public_contract_audit_check"]
        return render_kv_panel(
            "SP8DE Smart Contract Static & Drift Audit",
            [
                ("Overall Verdict", st.badge(d["ok"])),
                ("cpp_static_analyzer", f"{st.badge(sa['passed'])} ({sa['contracts_analyzed']} targets, {sa['blocking_findings']} blocking)"),
                ("Public Dossier Drift", f"{st.badge(pa['passed'])} ({pa['detail']})"),
                ("M8 25/25 Freeze", f"{st.badge(d['m8_freeze']['intact'])} {d['m8_freeze']['status']}"),
                ("C-07 External Audit", d["c07_external_security_audit"]),
            ],
            style=st,
        )

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0 if ok else 1)


def _run_single_fuzz_target(target: str, iterations: int, seed: int) -> Dict[str, Any]:
    t0 = time.monotonic()
    if target == "poker":
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "security.contract_audit.poker_property_fuzzer",
                "--hands",
                str(iterations),
                "--seed",
                str(seed),
                "--json",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        summary = json.loads(proc.stdout) if (proc.stdout or "").strip().startswith("{") else {"passed": False}
        return {
            "target": "poker",
            "passed": proc.returncode == 0 and bool(summary.get("passed", False)),
            "engine": "security.contract_audit.poker_property_fuzzer",
            "iterations": iterations,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "summary": summary,
        }

    if target == "migration":
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "security.contract_audit.migration_fuzzer",
                "--trials",
                str(iterations),
                "--seed",
                str(seed),
                "--json",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        summary = json.loads(proc.stdout) if (proc.stdout or "").strip().startswith("{") else {"passed": False}
        return {
            "target": "migration",
            "passed": proc.returncode == 0 and bool(summary.get("passed", False)),
            "engine": "security.contract_audit.migration_fuzzer",
            "iterations": iterations,
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "summary": summary,
        }

    if target == "arcade":
        arcade_mod_file = REPO_ROOT / "security" / "contract_audit" / "arcade_property_fuzzer.py"
        has_arcade_mod = arcade_mod_file.is_file() or (
            importlib.util.find_spec("security.contract_audit.arcade_property_fuzzer") is not None
        )
        if has_arcade_mod:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "security.contract_audit.arcade_property_fuzzer",
                    "--iterations",
                    str(max(60, iterations)),
                    "--seed",
                    str(seed),
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=240,
                check=False,
            )
            summary = json.loads(proc.stdout) if (proc.stdout or "").strip().startswith("{") else {"passed": False}
            passed = proc.returncode == 0 and bool(summary.get("passed", summary.get("ok", False)))
            return {
                "target": "arcade",
                "passed": passed,
                "engine": "security.contract_audit.arcade_property_fuzzer",
                "iterations": iterations,
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                "summary": summary,
            }

        fallback = run_builtin_arcade_property_fuzzer(iterations=iterations, seed=seed)
        return {
            "target": "arcade",
            "passed": bool(fallback["passed"]),
            "engine": fallback["engine"],
            "iterations": fallback["iterations"],
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "summary": fallback,
        }

    raise ValueError(f"Unknown fuzz target: {target!r}")


def run_contracts_fuzz(args: Any, *, json_mode: bool) -> int:
    target = str(getattr(args, "target", "all")).strip().lower()
    iterations = max(10, int(getattr(args, "iterations", 250)))
    seed = int(getattr(args, "seed", 20261203))

    targets = ("poker", "migration", "arcade") if target == "all" else (target,)
    runs = [_run_single_fuzz_target(t, iterations=iterations, seed=seed) for t in targets]
    all_ok = all(r["passed"] for r in runs)

    payload: Dict[str, Any] = {
        "ok": all_ok,
        "passed": all_ok,
        "subcommand": "contracts fuzz",
        "target": target,
        "iterations_per_target": iterations,
        "seed": seed,
        "results": runs,
        "c07_external_security_audit": C07_AUDIT_STATUS,
    }

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        rows = [
            (r["target"], st.badge(r["passed"]), r["engine"], str(r["iterations"]), f"{r['elapsed_ms']} ms")
            for r in d["results"]
        ]
        return render_table(
            ("Target", "Status", "Fuzzer Engine", "Iterations", "Time"),
            rows,
            title="SP8DE Property & Differential Contract Fuzzing",
            style=st,
        )

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0 if all_ok else 1)
