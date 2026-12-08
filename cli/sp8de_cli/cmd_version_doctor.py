# SPDX-License-Identifier: Apache-2.0
"""Implementation of `sp8de version` and `sp8de doctor` (`sp8de_cli/cmd_version_doctor.py`)."""

from __future__ import annotations

import glob
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.request

from onboarding.doctor_probe import parse_doctor_json, probe_chain_account
from sp8de_cli import (
    C07_AUDIT_STATUS,
    CANONICAL_CHAIN_ID,
    DEFAULT_BRIDGE_ORIGIN,
    DEFAULT_HW_BRIDGE_URL,
    DEFAULT_OBSERVER_RPC,
    M8_AGGREGATE_MANIFEST_SHA256,
    M8_FROZEN_TOTAL_FILES,
    REPO_ROOT,
    UTILITY_CREDIT_MODEL,
    __version__,
)
from sp8de_cli.output import AnsiStyle, emit_result, render_kv_panel, render_table


def _git_metadata(repo_root: Path = REPO_ROOT) -> Dict[str, str]:
    git_bin = shutil.which("git")
    if not git_bin or not (repo_root / ".git").exists():
        return {"commit": "unknown", "commit_short": "unknown", "branch": "unknown"}
    commit = "unknown"
    branch = "unknown"
    try:
        r_sha = subprocess.run(
            [git_bin, "rev-parse", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=2.5,
            check=False,
        )
        if r_sha.returncode == 0 and r_sha.stdout.strip():
            commit = r_sha.stdout.strip()
    except Exception:
        pass
    try:
        r_br = subprocess.run(
            [git_bin, "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=2.5,
            check=False,
        )
        if r_br.returncode == 0 and r_br.stdout.strip():
            branch = r_br.stdout.strip()
    except Exception:
        pass
    return {
        "commit": commit,
        "commit_short": commit[:8] if commit != "unknown" else "unknown",
        "branch": branch,
    }


def verify_m8_freeze_manifest(repo_root: Path = REPO_ROOT) -> Dict[str, Any]:
    manifest_path = repo_root / "security" / "external_audit_pack" / "audit_bundle_manifest.json"
    if not manifest_path.is_file():
        return {
            "intact": False,
            "verified_files": 0,
            "total_files": M8_FROZEN_TOTAL_FILES,
            "aggregate_manifest_sha256": None,
            "expected_aggregate_sha256": f"sha256:{M8_AGGREGATE_MANIFEST_SHA256}",
            "mismatches": ["MISSING:security/external_audit_pack/audit_bundle_manifest.json"],
        }

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    frozen_bundle = data.get("frozen_bundle") if isinstance(data.get("frozen_bundle"), dict) else {}
    files = frozen_bundle.get("files") or data.get("files") or []
    expected_total = int(frozen_bundle.get("total_files", M8_FROZEN_TOTAL_FILES))
    agg_sha = str(frozen_bundle.get("aggregate_manifest_sha256", "")).strip().lower()

    mismatches: List[str] = []
    verified = 0
    if agg_sha != M8_AGGREGATE_MANIFEST_SHA256:
        mismatches.append(f"AGGREGATE_SHA_MISMATCH:{agg_sha}")
    if len(files) != expected_total:
        mismatches.append(f"COUNT_MISMATCH:expected={expected_total},actual={len(files)}")

    for entry in files:
        rel = str(entry.get("path", ""))
        expected_sha = str(entry.get("sha256", "")).lower()
        expected_size = entry.get("size_bytes")
        fpath = repo_root / rel
        if not fpath.is_file():
            mismatches.append(f"MISSING:{rel}")
            continue
        raw = fpath.read_bytes()
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != expected_sha:
            mismatches.append(f"MODIFIED:{rel}")
        elif expected_size is not None and len(raw) != int(expected_size):
            mismatches.append(f"SIZE_MISMATCH:{rel}")
        else:
            verified += 1

    intact = (
        len(mismatches) == 0
        and verified == expected_total
        and expected_total == M8_FROZEN_TOTAL_FILES
    )
    return {
        "intact": intact,
        "verified_files": verified,
        "total_files": expected_total,
        "status": f"{verified}/{expected_total}",
        "aggregate_manifest_sha256": f"sha256:{agg_sha}" if agg_sha else None,
        "expected_aggregate_sha256": f"sha256:{M8_AGGREGATE_MANIFEST_SHA256}",
        "mismatches": mismatches,
    }


def _digest_entry(path: Path, repo_root: Path) -> Dict[str, Any]:
    raw = path.read_bytes()
    try:
        rel = path.relative_to(repo_root).as_posix()
    except ValueError:
        rel = path.as_posix()
    return {
        "name": path.name,
        "path": rel,
        "size_bytes": len(raw),
        "sha256": f"sha256:{hashlib.sha256(raw).hexdigest()}",
    }


def collect_artifact_digests(repo_root: Path = REPO_ROOT) -> Dict[str, List[Dict[str, Any]]]:
    wasm_dirs = (
        repo_root / "build" / "wasm32_contracts",
        repo_root / "artifacts" / "contracts" / "v21_arcade",
        repo_root / "crypto" / "paradice_zk",
        repo_root / "ide" / "vscode-sp8de-agent" / "resources" / "contracts",
    )
    wasm_entries: List[Dict[str, Any]] = []
    seen_paths: set[str] = set()
    for d in wasm_dirs:
        if not d.is_dir():
            continue
        for wf in sorted(d.glob("*.wasm")):
            key = wf.resolve().as_posix()
            if key not in seen_paths:
                seen_paths.add(key)
                wasm_entries.append(_digest_entry(wf, repo_root))

    apk_entries: List[Dict[str, Any]] = []
    seen_apks: set[str] = set()
    for apk_root in (
        repo_root / "examples" / "sp8de-poker-android" / "app" / "build" / "outputs" / "apk",
        repo_root / "sp8de_16.07.2024_2" / "downloads",
        repo_root / "artifacts",
    ):
        if apk_root.is_dir():
            for apk in sorted(apk_root.rglob("*.apk")):
                key = apk.resolve().as_posix()
                if key not in seen_apks:
                    seen_apks.add(key)
                    apk_entries.append(_digest_entry(apk, repo_root))

    vsix_entries: List[Dict[str, Any]] = []
    seen_vsix: set[str] = set()
    for vsix_dir in (repo_root / "ide" / "vscode-sp8de-agent", repo_root / "dist", repo_root / "artifacts"):
        if vsix_dir.is_dir():
            # Never recurse into node_modules/ inside the VS Code extension tree.
            matches = (
                vsix_dir.glob("*.vsix")
                if vsix_dir.name == "vscode-sp8de-agent"
                else vsix_dir.rglob("*.vsix")
            )
            for vsix in sorted(matches):
                key = vsix.resolve().as_posix()
                if key not in seen_vsix:
                    seen_vsix.add(key)
                    vsix_entries.append(_digest_entry(vsix, repo_root))

    return {
        "wasm": wasm_entries,
        "apk": apk_entries,
        "vsix": vsix_entries,
    }


def build_version_report(repo_root: Path = REPO_ROOT) -> Dict[str, Any]:
    git_info = _git_metadata(repo_root)
    m8 = verify_m8_freeze_manifest(repo_root)
    artifacts = collect_artifact_digests(repo_root)
    return {
        "ok": bool(m8["intact"]),
        "package": "sp8de",
        "version": __version__,
        "python_version": platform.python_version(),
        "git_commit": git_info["commit"],
        "git_commit_short": git_info["commit_short"],
        "git_branch": git_info["branch"],
        "chain_id": CANONICAL_CHAIN_ID,
        "m8_freeze": m8,
        "artifacts": artifacts,
        "artifact_counts": {
            "wasm": len(artifacts["wasm"]),
            "apk": len(artifacts["apk"]),
            "vsix": len(artifacts["vsix"]),
        },
        "utility_credit_model": UTILITY_CREDIT_MODEL,
        "c07_external_security_audit": C07_AUDIT_STATUS,
    }


def _render_version_human(payload: Mapping[str, Any], st: AnsiStyle) -> str:
    m8 = payload["m8_freeze"]
    counts = payload["artifact_counts"]
    panel = render_kv_panel(
        f"SP8DE Unified CLI v{payload['version']}",
        [
            ("Package / Version", f"{payload['package']} {payload['version']} (Python {payload['python_version']})"),
            ("Git Commit", f"{payload['git_commit_short']} ({payload['git_branch']})"),
            ("Canonical chain_id", payload["chain_id"]),
            ("M8 25-File Freeze", f"{st.badge(m8['intact'])} {m8['status']} ({m8['aggregate_manifest_sha256']})"),
            ("Installed Digests", f"WASM={counts['wasm']} | APK={counts['apk']} | VSIX={counts['vsix']}"),
            ("Utility Credits", payload["utility_credit_model"]),
            ("C-07 External Audit", payload["c07_external_security_audit"]),
        ],
        style=st,
    )
    sections = [panel]
    for kind, label in (("wasm", "WASM Digests"), ("apk", "Android APK Digests"), ("vsix", "VS Code VSIX Digests")):
        items = payload["artifacts"].get(kind) or []
        if items:
            rows = [(it["path"], f"{it['size_bytes']:,} B", it["sha256"][:27] + "...") for it in items[:16]]
            sections.append(render_table(("Artifact Path", "Size", "SHA-256"), rows, title=label, style=st))
    return "\n\n".join(sections)


def run_version_cmd(args: Any, *, json_mode: bool) -> int:
    report = build_version_report()
    return emit_result(
        report,
        json_mode=json_mode,
        human_renderer=_render_version_human,
        exit_code=0 if report["ok"] else 1,
    )


# ---------------------------------------------------------------------------
# COM6 / BTHENUM Serial Discovery & `sp8de doctor`
# ---------------------------------------------------------------------------

def prioritize_qcicada_serial_ports(
    port_descriptors: Iterable[Mapping[str, str]],
) -> Dict[str, List[str]]:
    """Filter & prioritize serial ports preserving `d40f4f0f` COM6 & `BTHENUM` Bluetooth rules.

    Rules:
      1. Skip any Bluetooth virtual serial port (`BTHENUM`, `BTHMODEM`, `BLUETOOTH` in `hwid`/`description`/`key`).
      2. Prioritize FTDI / USB (`FTDI`, `USB`, `VID:PID=`, `VCP`, `USBSER`, `SILABSER`, `CH34`, `/dev/ttyUSB`, `/dev/ttyACM`)
         ahead of generic motherboard UARTs, placing `COM6` at index 0 whenever `COM6` is among FTDI/USB ports!
    """
    from infra.devreg.two_tier_registry import normalize_qcicada_serial_port

    skipped_bluetooth: List[str] = []
    ftdi_usb_ports: List[str] = []
    other_ports: List[str] = []

    for desc_map in port_descriptors:
        raw_dev = str(desc_map.get("device", "")).strip()
        hwid = str(desc_map.get("hwid", "")).upper()
        desc = str(desc_map.get("description", "")).upper()
        reg_key = str(desc_map.get("registry_key", "")).upper()
        combined_meta = f"{hwid} {desc} {reg_key}"

        if any(bt in combined_meta for bt in ("BTHENUM", "BTHMODEM", "BLUETOOTH")):
            if raw_dev:
                skipped_bluetooth.append(raw_dev)
            continue

        try:
            norm = normalize_qcicada_serial_port(raw_dev)
        except ValueError:
            continue

        is_usb_ftdi = (
            norm.startswith(("/dev/ttyUSB", "/dev/ttyACM"))
            or any(tag in combined_meta for tag in ("FTDI", "USB", "VID:PID=", "VCP", "USBSER", "SILABSER", "CH34"))
        )
        target = ftdi_usb_ports if is_usb_ftdi else other_ports
        if norm not in ftdi_usb_ports and norm not in other_ports:
            target.append(norm)

    # Preserve explicit COM6 priority among FTDI/USB ports (d40f4f0f physical Windows stick convention)
    ftdi_usb_sorted = sorted(
        ftdi_usb_ports,
        key=lambda p: (0 if p.upper() == "COM6" else 1, p),
    )
    ordered = ftdi_usb_sorted + [p for p in other_ports if p not in ftdi_usb_sorted]
    return {
        "ordered_ports": ordered,
        "ftdi_usb_ports": ftdi_usb_sorted,
        "skipped_bluetooth_ports": skipped_bluetooth,
    }


def scan_host_serial_ports() -> Dict[str, Any]:
    """Scan Linux `/dev/ttyUSB*`/`/dev/ttyACM*` and Windows COM ports with `BTHENUM` skip & `COM6` priority."""
    descriptors: List[Dict[str, str]] = []
    for pattern in ("/dev/ttyUSB*", "/dev/ttyACM*"):
        for dev in sorted(glob.glob(pattern)):
            descriptors.append({"device": dev, "hwid": "USB", "description": "Linux USB Serial"})

    for symlink_dev in sorted(glob.glob("/dev/sp8de-qrng*")):
        try:
            resolved = os.path.realpath(symlink_dev)
            descriptors.append({"device": resolved, "hwid": "FTDI USB", "description": symlink_dev})
        except OSError:
            continue

    if os.name == "nt":
        try:
            import serial.tools.list_ports  # type: ignore

            for p in serial.tools.list_ports.comports():
                descriptors.append(
                    {
                        "device": str(getattr(p, "device", "") or ""),
                        "hwid": str(getattr(p, "hwid", "") or ""),
                        "description": str(getattr(p, "description", "") or ""),
                    }
                )
        except Exception:
            pass

        if not descriptors:
            try:
                import winreg  # type: ignore

                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DEVICEMAP\SERIALCOMM") as key:
                    idx = 0
                    while True:
                        try:
                            dev_name, val, _ = winreg.EnumValue(key, idx)
                            idx += 1
                            if isinstance(val, str):
                                descriptors.append(
                                    {
                                        "device": val,
                                        "hwid": "",
                                        "description": "",
                                        "registry_key": str(dev_name or ""),
                                    }
                                )
                        except OSError:
                            break
            except Exception:
                pass

    prioritized = prioritize_qcicada_serial_ports(descriptors)
    return {
        "qrng_devices": prioritized["ordered_ports"],
        "ftdi_usb_ports": prioritized["ftdi_usb_ports"],
        "skipped_bluetooth_ports": prioritized["skipped_bluetooth_ports"],
        "bthenum_filter_active": True,
        "com6_ftdi_priority": True,
    }


def probe_hw_bridge_health(
    bridge_url: str = DEFAULT_HW_BRIDGE_URL,
    *,
    origin: str = DEFAULT_BRIDGE_ORIGIN,
    timeout: float = 1.5,
    opener_fn: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Probe `:7852/health` sending `Origin: http://127.0.0.1:8088` (`d40f4f0f` CORS/token check)."""
    base = bridge_url.rstrip("/")
    health_url = f"{base}/health"
    req = urllib.request.Request(
        url=health_url,
        headers={
            "Accept": "application/json",
            "Origin": origin,
        },
        method="GET",
    )
    open_call = urllib.request.urlopen if opener_fn is None else opener_fn
    try:
        with open_call(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            raw = resp.read().decode("utf-8", errors="replace")
            body = json.loads(raw) if raw.strip() else {}
            return {
                "url": health_url,
                "origin_sent": origin,
                "reachable": True,
                "http_status": status,
                "origin_allowed": True,
                "token_required": False,
                "detail": body,
            }
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        # HTTP 401 on /health means the bridge IS running AND accepted Origin: http://127.0.0.1:8088,
        # and is enforcing X-SP8DE-Bridge-Token as designed! HTTP 403 indicates Origin/Host rejection.
        return {
            "url": health_url,
            "origin_sent": origin,
            "reachable": code in (200, 401, 403),
            "http_status": code,
            "origin_allowed": code != 403,
            "token_required": code == 401,
            "detail": "Listening (X-SP8DE-Bridge-Token enforced)" if code == 401 else f"HTTP {code}",
        }
    except Exception as exc:
        return {
            "url": health_url,
            "origin_sent": origin,
            "reachable": False,
            "http_status": None,
            "origin_allowed": None,
            "token_required": True,
            "detail": f"Offline ({type(exc).__name__})",
        }


def collect_doctor_report(
    *,
    rpc_url: str = DEFAULT_OBSERVER_RPC,
    bridge_url: str = DEFAULT_HW_BRIDGE_URL,
    account: Optional[str] = None,
    role_filter: Optional[str] = None,
    skip_network: bool = False,
) -> Dict[str, Any]:
    os_id = platform.system().lower()
    os_version_id = platform.release()
    os_codename = "unknown"
    os_release_path = Path("/etc/os-release")
    if os_release_path.is_file():
        kv: Dict[str, str] = {}
        for line in os_release_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if "=" in line:
                k, v = line.strip().split("=", 1)
                kv[k] = v.strip('"').strip("'")
        os_id = kv.get("ID", os_id).lower()
        os_version_id = kv.get("VERSION_ID", os_version_id)
        os_codename = kv.get("VERSION_CODENAME") or kv.get("UBUNTU_CODENAME") or "unknown"

    arch_raw = (platform.machine() or "unknown").lower()
    arch = "x86_64" if arch_raw in ("amd64", "x86_64") else ("arm64" if arch_raw in ("aarch64", "arm64") else arch_raw)
    is_root = bool(hasattr(os, "geteuid") and os.geteuid() == 0)

    groups_set: set[str] = set()
    id_bin = shutil.which("id")
    if id_bin:
        try:
            r_id = subprocess.run([id_bin, "-nG"], capture_output=True, text=True, timeout=1.5, check=False)
            groups_set = set((r_id.stdout or "").split())
        except Exception:
            pass
    in_dialout = ("dialout" in groups_set) or is_root or (os.name == "nt")
    in_docker = ("docker" in groups_set) or is_root

    rmd160_ok = False
    try:
        rmd160_ok = (
            hashlib.new("ripemd160", b"sp8de").hexdigest()
            == "733b007b08f52fa12e7cc534981ff97d7d16a4ec"
        )
    except Exception:
        rmd160_ok = False

    cpu_cores = os.cpu_count() or 1
    avx2_supported = False
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        try:
            avx2_supported = "avx2" in cpuinfo.read_text(encoding="utf-8", errors="ignore").lower()
        except Exception:
            pass

    mem_total_mb = 0
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    mem_total_mb = int(parts[1]) // 1024
                break

    try:
        disk_free_gb = round(shutil.disk_usage(REPO_ROOT).free / (1024 ** 3), 2)
    except Exception:
        disk_free_gb = 0.0

    serial_scan = scan_host_serial_ports()
    qrng_devices = serial_scan["qrng_devices"]

    tool_names = ("python3", "zig", "cmake", "ninja", "node", "npm", "forge", "docker", "nodeos", "cleos")
    tools = {t: shutil.which(t) for t in tool_names}

    services = {
        "sp8de-keosd": "not-found",
        "sp8de-node": "not-found",
        "sp8de-generator": "not-found",
    }
    systemctl_bin = shutil.which("systemctl")
    if systemctl_bin:
        for unit in tuple(services.keys()):
            try:
                r_svc = subprocess.run(
                    [systemctl_bin, "is-active", unit],
                    capture_output=True,
                    text=True,
                    timeout=1.2,
                    check=False,
                )
                val = (r_svc.stdout or "").strip()
                if val in ("active", "activating", "reloading", "failed"):
                    services[unit] = val
            except Exception:
                pass

    if skip_network:
        observer_probe: Dict[str, Any] = {
            "rpc_url": rpc_url,
            "chain_reachable": False,
            "skipped": True,
        }
        bridge_probe: Dict[str, Any] = {
            "url": f"{bridge_url.rstrip('/')}/health",
            "origin_sent": DEFAULT_BRIDGE_ORIGIN,
            "reachable": False,
            "skipped": True,
        }
    else:
        observer_probe = probe_chain_account(rpc_url, account=account, timeout=1.5)
        bridge_probe = probe_hw_bridge_health(bridge_url, origin=DEFAULT_BRIDGE_ORIGIN, timeout=1.5)

    failures: List[str] = []
    if not rmd160_ok:
        failures.append("OPENSSL_RMD160_DISABLED")
    if role_filter == "generator" and not in_dialout:
        failures.append("DIALOUT_MISSING")

    m8 = verify_m8_freeze_manifest(REPO_ROOT)
    if not m8["intact"]:
        failures.append("M8_FREEZE_MISMATCH")

    role_eligibility: Dict[str, Dict[str, Any]] = {
        "player": {
            "eligible": rmd160_ok,
            "requirements": "OpenSSL RIPEMD-160 + Anchor or :7852 @spade.play session",
        },
        "game_developer": {
            "eligible": rmd160_ok and bool(tools.get("python3")) and bool(tools.get("zig") or tools.get("cmake")),
            "requirements": "Python >= 3.10 + Zig WASM32 or CMake/C++17 toolchain",
        },
        "observer_node": {
            "eligible": cpu_cores >= 4 and mem_total_mb >= 7500 and disk_free_gb >= 8.0,
            "requirements": ">= 4 cores, >= 8 GB RAM, >= 8 GB free NVMe",
        },
        "validator_bp": {
            "eligible": cpu_cores >= 8 and mem_total_mb >= 15000 and disk_free_gb >= 15.0 and avx2_supported,
            "requirements": ">= 8 AVX2 cores, >= 16 GB RAM, >= 15 GB free NVMe",
        },
        "qcicada_generator": {
            "eligible": rmd160_ok and in_dialout,
            "hardware_attached": len(qrng_devices) > 0,
            "requirements": "dialout permission + physical qrng.xyz QCicada stick (0 OTP writes)",
        },
        "ai_agent_wallet": {
            "eligible": rmd160_ok,
            "bridge_listening": bool(bridge_probe.get("reachable")),
            "requirements": "Zero-Key-Visibility :7852 sp8de_hw_bridge + AgentPolicyProxy",
        },
    }

    report: Dict[str, Any] = {
        "ok": len(failures) == 0,
        "schema_version": 2,
        "cli_version": __version__,
        "canonical_chain_id": CANONICAL_CHAIN_ID,
        "os_id": os_id,
        "os_version_id": os_version_id,
        "os_codename": os_codename,
        "arch": arch,
        "is_root": is_root,
        "in_dialout_group": in_dialout,
        "in_docker_group": in_docker,
        "rmd160_supported": rmd160_ok,
        "cpu_cores": cpu_cores,
        "avx2_supported": avx2_supported,
        "mem_total_mb": mem_total_mb,
        "disk_free_gb": disk_free_gb,
        "qrng_devices": qrng_devices,
        "serial_scan": serial_scan,
        "observer_8888": observer_probe,
        "hw_bridge_7852": bridge_probe,
        "tools": tools,
        "services": services,
        "m8_freeze_intact": m8["intact"],
        "role_eligibility": role_eligibility,
        "detected_failures": failures,
        "utility_credit_model": UTILITY_CREDIT_MODEL,
    }
    # Guarantee strict round-trip compatibility with onboarding.doctor_probe.parse_doctor_json
    parsed_summary = parse_doctor_json(report)
    report["doctor_probe_validated"] = parsed_summary.schema_version == 2
    return report


def _render_doctor_human(payload: Mapping[str, Any], st: AnsiStyle) -> str:
    obs = payload["observer_8888"]
    br = payload["hw_bridge_7852"]
    obs_str = (
        "skipped (--skip-network)"
        if obs.get("skipped")
        else (
            f"{st.green('ONLINE')} head={obs.get('head_block_num')} lib={obs.get('last_irreversible_block_num')}"
            if obs.get("chain_reachable")
            else f"{st.yellow('OFFLINE')} ({obs.get('rpc_url')})"
        )
    )
    br_str = (
        "skipped (--skip-network)"
        if br.get("skipped")
        else (
            f"{st.green('LISTENING')} HTTP {br.get('http_status')} (Origin={br.get('origin_sent')})"
            if br.get("reachable")
            else f"{st.yellow('OFFLINE')} ({br.get('url')} · Origin={br.get('origin_sent')})"
        )
    )
    devs = payload["qrng_devices"]
    host_panel = render_kv_panel(
        f"SP8DE Read-Only Host Doctor (v{__version__})",
        [
            ("Overall Readiness", st.badge(payload["ok"])),
            ("OS / Arch", f"{payload['os_id']} {payload['os_version_id']} ({payload['os_codename']}) · {payload['arch']}"),
            ("CPU / RAM / Disk", f"{payload['cpu_cores']} cores (AVX2={payload['avx2_supported']}) · {payload['mem_total_mb']} MB · {payload['disk_free_gb']} GB free"),
            ("Groups & OpenSSL", f"dialout={payload['in_dialout_group']} · docker={payload['in_docker_group']} · ripemd160={st.badge(payload['rmd160_supported'])}"),
            ("Observer :8888", obs_str),
            ("HW Bridge :7852", br_str),
            ("QCicada USB/COM", ", ".join(devs) if devs else "none attached (BTHENUM skip + FTDI/COM6 priority active)"),
            ("M8 25/25 Freeze", st.badge(payload["m8_freeze_intact"])),
            ("Detected Failures", ", ".join(payload["detected_failures"]) if payload["detected_failures"] else "none"),
        ],
        style=st,
    )

    role_rows = []
    for role_name, info in payload["role_eligibility"].items():
        role_rows.append((role_name, st.badge(bool(info["eligible"]), "READY" if info["eligible"] else "MISSING"), info["requirements"]))
    role_table = render_table(("Role", "Eligibility", "Requirements"), role_rows, title="Role Eligibility Matrix", style=st)
    return f"{host_panel}\n\n{role_table}"


def run_doctor_cmd(args: Any, *, json_mode: bool) -> int:
    report = collect_doctor_report(
        rpc_url=getattr(args, "rpc_url", DEFAULT_OBSERVER_RPC),
        bridge_url=getattr(args, "bridge_url", DEFAULT_HW_BRIDGE_URL),
        account=getattr(args, "account", None),
        role_filter=getattr(args, "role", None),
        skip_network=bool(getattr(args, "skip_network", False)),
    )
    return emit_result(
        report,
        json_mode=json_mode,
        human_renderer=_render_doctor_human,
        exit_code=0 if report["ok"] else 1,
    )
