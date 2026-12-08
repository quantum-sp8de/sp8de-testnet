# SPDX-License-Identifier: Apache-2.0
"""Implementation of `sp8de studio`, `sp8de verify`, and `sp8de completion` (`sp8de_cli/cmd_studio_verify.py`)."""

from __future__ import annotations

import json
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Mapping, Sequence
import urllib.error
import urllib.request

from sp8de_cli import (
    C07_AUDIT_STATUS,
    CANONICAL_CHAIN_ID,
    REPO_ROOT,
    UTILITY_CREDIT_MODEL,
)
from sp8de_cli.cmd_version_doctor import verify_m8_freeze_manifest
from sp8de_cli.completions import render_completion
from sp8de_cli.output import AnsiStyle, emit_result, render_kv_panel, render_table


def _load_gateway_defaults() -> Dict[str, Path]:
    try:
        from onboarding.site_gateway import (
            DEFAULT_CLAIM_WEB_DIR,
            DEFAULT_EXPLORER_WEB_DIR,
            DEFAULT_PARADICE_WEB_DIR,
            DEFAULT_SITE_DIR,
            DEFAULT_SPECTATOR_WEB_DIR,
        )
        return {
            "site_dir": DEFAULT_SITE_DIR,
            "studio_web_dir": DEFAULT_SITE_DIR / "studio",
            "paradice_dist_dir": DEFAULT_PARADICE_WEB_DIR,
            "spectator_web_dir": DEFAULT_SPECTATOR_WEB_DIR,
            "explorer_web_dir": DEFAULT_EXPLORER_WEB_DIR,
            "claim_web_dir": DEFAULT_CLAIM_WEB_DIR,
            "whitepaper_web_dir": DEFAULT_SITE_DIR / "whitepaper",
        }
    except Exception:
        site_dir = REPO_ROOT / "sp8de_16.07.2024_2"
        return {
            "site_dir": site_dir,
            "studio_web_dir": site_dir / "studio",
            "paradice_dist_dir": REPO_ROOT / "paradice_web" / "dist",
            "spectator_web_dir": REPO_ROOT / "spectator_web",
            "explorer_web_dir": REPO_ROOT / "explorer_web",
            "claim_web_dir": REPO_ROOT / "claim_web",
            "whitepaper_web_dir": site_dir / "whitepaper",
        }


def _build_studio_routes(base_url: str) -> Dict[str, str]:
    root = base_url.rstrip("/")
    return {
        "landing": f"{root}/",
        "studio": f"{root}/studio/",
        "arcade": f"{root}/arcade/",
        "colosseum": f"{root}/colosseum/",
        "spectator": f"{root}/spectator/",
        "explorer": f"{root}/explorer/",
        "whitepaper": f"{root}/whitepaper/",
        "claim": f"{root}/claim/",
    }


def run_studio_paths(args: Any, *, json_mode: bool) -> int:
    host = str(getattr(args, "host", "127.0.0.1")).strip()
    port = int(getattr(args, "port", 8088))
    base_url = f"http://{host}:{port}"

    dirs = _load_gateway_defaults()
    fs_status = {
        k: {
            "path": p.relative_to(REPO_ROOT).as_posix() if p.is_relative_to(REPO_ROOT) else p.as_posix(),
            "exists": p.exists(),
        }
        for k, p in dirs.items()
    }

    payload: Dict[str, Any] = {
        "ok": all(v["exists"] for k, v in fs_status.items() if k != "paradice_dist_dir"),
        "subcommand": "studio paths",
        "paradice_mode": True,
        "base_url": base_url,
        "routes": _build_studio_routes(base_url),
        "directories": fs_status,
    }

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        r_rows = [(name, url) for name, url in d["routes"].items()]
        d_rows = [(k, v["path"], st.badge(bool(v["exists"]))) for k, v in d["directories"].items()]
        t1 = render_table(("Surface", "URL"), r_rows, title="SP8DE Unified Studio & Portal Routes", style=st)
        t2 = render_table(("Bundle", "Workspace Path", "Present"), d_rows, title="Static Asset Directories", style=st)
        return f"{t1}\n\n{t2}"

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0)


def run_studio_serve(args: Any, *, json_mode: bool) -> int:
    host = str(getattr(args, "host", "127.0.0.1")).strip()
    port = int(getattr(args, "port", 8088))
    rpc_url = getattr(args, "rpc_url", None)
    self_test = bool(getattr(args, "self_test", False))

    if host not in ("127.0.0.1", "localhost"):
        return emit_result(
            {
                "ok": False,
                "subcommand": "studio serve",
                "error": f"Refused non-loopback bind host {host!r}; use 127.0.0.1 or localhost.",
            },
            json_mode=json_mode,
            exit_code=2,
        )

    from onboarding.site_gateway import UnifiedSiteGateway

    gw = UnifiedSiteGateway(
        host=host,
        port=0 if self_test else port,
        chain_rpc_url=rpc_url,
        paradice_mode=True,
    )

    if self_test:
        with gw:
            probed: Dict[str, int] = {}
            for route in (
                "/",
                "/studio/",
                "/explorer/",
                "/spectator/",
                "/whitepaper/SP8DE_White_Paper_Human.html",
            ):
                url = f"{gw.base_url}{route}"
                try:
                    with urllib.request.urlopen(url, timeout=3.0) as resp:
                        probed[route] = int(resp.status)
                except urllib.error.HTTPError as exc:
                    probed[route] = int(exc.code)
            all_200 = all(code == 200 for code in probed.values())
            report: Dict[str, Any] = {
                "ok": all_200,
                "subcommand": "studio serve",
                "mode": "self_test",
                "paradice_mode": True,
                "base_url": gw.base_url,
                "routes": _build_studio_routes(gw.base_url),
                "probed_http_status": probed,
            }
        return emit_result(report, json_mode=json_mode, exit_code=0 if report["ok"] else 1)

    stop_event = threading.Event()

    def _handle_sig(_sig: int, _frame: Any) -> None:
        stop_event.set()

    for sname in ("SIGINT", "SIGTERM"):
        sobj = getattr(signal, sname, None)
        if sobj is not None:
            try:
                signal.signal(sobj, _handle_sig)
            except (ValueError, OSError):
                pass

    with gw:
        banner = {
            "ok": True,
            "subcommand": "studio serve",
            "event": "listening",
            "paradice_mode": True,
            "base_url": gw.base_url,
            "routes": _build_studio_routes(gw.base_url),
        }
        if json_mode:
            sys.stdout.write(json.dumps(banner, indent=2, sort_keys=True) + "\n")
            sys.stdout.flush()
        else:
            st = AnsiStyle()
            sys.stdout.write(
                render_kv_panel(
                    f"SP8DE Studio & Unified Gateway Listening on {gw.base_url}",
                    [(k, v) for k, v in banner["routes"].items()],
                    style=st,
                )
                + "\nPress Ctrl+C to stop.\n"
            )
            sys.stdout.flush()

        while not stop_event.wait(0.25):
            pass
    return 0


# ---------------------------------------------------------------------------
# `sp8de verify [--quick|--full] [--json]`
# ---------------------------------------------------------------------------

def _run_verify_subprocess(name: str, cmd: Sequence[str], timeout_sec: int = 180) -> Dict[str, Any]:
    t0 = time.monotonic()
    proc = subprocess.run(
        list(cmd),
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    stdout_str = (proc.stdout or "").strip()
    parsed_json = None
    if stdout_str.startswith("{"):
        try:
            parsed_json = json.loads(stdout_str)
        except json.JSONDecodeError:
            parsed_json = None
    return {
        "name": name,
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "summary": parsed_json if parsed_json is not None else ((stdout_str + "\n" + (proc.stderr or "")).strip()[-600:]),
    }


def run_verify_cmd(args: Any, *, json_mode: bool) -> int:
    quick = bool(getattr(args, "quick", False)) and not bool(getattr(args, "full", False))
    py = sys.executable

    wasm_dir = REPO_ROOT / "build" / "wasm32_contracts"
    if not (wasm_dir / "paradice.wasm").is_file():
        subprocess.run(
            [py, str(REPO_ROOT / "scripts" / "build_contracts_wasm32_zig.py")],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
        )

    spin_cmd = [py, str(REPO_ROOT / "scripts" / "sp8de_full_spin_verify.py"), "--json"]
    if quick:
        spin_cmd.insert(2, "--quick")

    paper_cmd = [py, str(REPO_ROOT / "scripts" / "verify_paper_constants.py"), "--json"]
    gate_cmd = [
        py,
        str(REPO_ROOT / "security" / "audits" / "gate_scanner.py"),
        "--paradice-prod",
        "--require-m8-roots",
        "--json",
    ]

    steps: List[Dict[str, Any]] = [
        _run_verify_subprocess("sp8de_full_spin_verify", spin_cmd, timeout_sec=180 if quick else 360),
        _run_verify_subprocess("verify_paper_constants", paper_cmd, timeout_sec=90),
        _run_verify_subprocess("gate_scanner_paradice_m8", gate_cmd, timeout_sec=120),
    ]
    m8 = verify_m8_freeze_manifest(REPO_ROOT)
    overall_ok = all(s["ok"] for s in steps) and bool(m8["intact"])

    payload: Dict[str, Any] = {
        "ok": overall_ok,
        "subcommand": "verify",
        "mode": "quick" if quick else "full",
        "canonical_chain_id": CANONICAL_CHAIN_ID,
        "passed_steps": sum(1 for s in steps if s["ok"]),
        "total_steps": len(steps),
        "m8_freeze": m8,
        "steps": steps,
        "utility_credit_model": UTILITY_CREDIT_MODEL,
        "c07_external_security_audit": C07_AUDIT_STATUS,
    }

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        rows = [
            (s["name"], st.badge(s["ok"]), f"{s['elapsed_ms']} ms")
            for s in d["steps"]
        ]
        rows.append(("m8_frozen_25_files", st.badge(d["m8_freeze"]["intact"]), d["m8_freeze"]["status"]))
        return render_table(
            ("Verification Gate", "Status", "Duration / Detail"),
            rows,
            title=f"SP8DE Enterprise Verification Suite (mode={d['mode']})",
            style=st,
        )

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0 if overall_ok else 1)


# ---------------------------------------------------------------------------
# `sp8de completion {bash|zsh|powershell}`
# ---------------------------------------------------------------------------

def run_completion_cmd(args: Any, *, json_mode: bool) -> int:
    shell = str(getattr(args, "shell", "bash")).strip().lower()
    script_text = render_completion(shell)
    if json_mode:
        return emit_result(
            {
                "ok": True,
                "subcommand": f"completion {shell}",
                "shell": shell,
                "script": script_text,
            },
            json_mode=True,
            exit_code=0,
        )
    sys.stdout.write(script_text.rstrip("\n") + "\n")
    sys.stdout.flush()
    return 0
