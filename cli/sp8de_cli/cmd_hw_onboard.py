# SPDX-License-Identifier: Apache-2.0
"""Implementation of `sp8de hw` and `sp8de onboard` (`sp8de_cli/cmd_hw_onboard.py`).

Preserves 100% of `d40f4f0f` COM6 & hardware enclave invariants:
  - `BTHENUM` Bluetooth serial skip + FTDI/USB `COM6` priority
  - `0x51` P-256 low-S ECDSA signature canonicalization & `0` OTP writes
  - `SP8DE_HWBATCH_LEAF_V1` Batch-A Merkle fleet allowlist audit
  - `?name=<acct>&account=<acct>` faucet query + `owner_pubkey`/`active_pubkey` + `@owner != @active`
  - `:7852/health` check with `Origin: http://127.0.0.1:8088`
  - Unsigned EEP-7 `esr://` builder across `transfer`, `stake`, `buy-credits`, `authsession`,
    `launch-table`, and `approve-dev` (`EntropyPoolMode` `0..3`).
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

from onboarding.doctor_probe import probe_chain_account
from sp8de_cli import (
    CANONICAL_CHAIN_ID,
    DEFAULT_BRIDGE_ORIGIN,
    DEFAULT_HW_BRIDGE_URL,
    DEFAULT_OBSERVER_RPC,
    UTILITY_CREDIT_MODEL,
)
from sp8de_cli.cmd_version_doctor import probe_hw_bridge_health, scan_host_serial_ports
from sp8de_cli.esr import (
    build_approve_dev_esr,
    build_authsession_esr,
    build_buy_credits_esr,
    build_launch_table_esr,
    build_stake_esr,
    build_transfer_esr,
    verify_and_decode_antelope_pubkey,
)
from sp8de_cli.firewall import EXIT_SECRET_REJECTED, emit_firewall_rejection, inspect_file_for_secrets
from sp8de_cli.output import AnsiStyle, emit_result, render_kv_panel, render_table

_STRICT_12CHAR_ACCOUNT_RE = re.compile(r"^[a-z1-5]{12}$")
_GENERAL_ACCOUNT_RE = re.compile(r"^[a-z1-5.]{1,12}$")


# ---------------------------------------------------------------------------
# `sp8de hw {status|test|bridge|fleet-audit}`
# ---------------------------------------------------------------------------

def run_hw_status(args: Any, *, json_mode: bool) -> int:
    from scripts.qcicada_usb_wait_and_verify import probe_port_waiting_state

    serial_scan = scan_host_serial_ports()
    explicit_dev = getattr(args, "device", None)
    candidate_ports = [explicit_dev] if explicit_dev else list(serial_scan["qrng_devices"])

    port_states: List[Dict[str, Any]] = []
    for port in candidate_ports:
        try:
            port_states.append(probe_port_waiting_state(port, timeout=1.2))
        except Exception as exc:
            port_states.append({"port": port, "state": "INVALID_PORT", "ready": False, "error": str(exc)})

    bridge_url = getattr(args, "bridge_url", DEFAULT_HW_BRIDGE_URL)
    bridge_report = probe_hw_bridge_health(bridge_url, origin=DEFAULT_BRIDGE_ORIGIN)
    enclave_pem = Path.home() / ".sp8de" / "keys" / "enclave_p256.pem"

    payload: Dict[str, Any] = {
        "ok": True,
        "subcommand": "hw status",
        "devices_detected": len(candidate_ports),
        "ready_devices": sum(1 for p in port_states if p.get("ready") is True),
        "ports": port_states,
        "serial_scan": serial_scan,
        "hw_bridge_7852": bridge_report,
        "persisted_enclave_key_exists": enclave_pem.is_file(),
        "otp_writes_performed": 0,
        "qc51_low_s_canonicalization": True,
    }

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        br = d["hw_bridge_7852"]
        kv = render_kv_panel(
            "SP8DE QCicada Hardware & :7852 Bridge Status",
            [
                ("Candidate USB/COM Ports", str(d["devices_detected"])),
                ("Ready QCicada Sticks", str(d["ready_devices"])),
                ("BTHENUM Skip / COM6 Prio", f"{d['serial_scan']['bthenum_filter_active']} / {d['serial_scan']['com6_ftdi_priority']}"),
                (":7852 Bridge Health", f"{st.badge(bool(br.get('reachable')), 'LISTENING' if br.get('reachable') else 'OFFLINE')} ({br.get('detail')})"),
                ("Persisted Enclave PEM", "present (~/.sp8de/keys/enclave_p256.pem)" if d["persisted_enclave_key_exists"] else "not initialized yet"),
                ("OTP Writes / 0x51 Low-S", f"{d['otp_writes_performed']} OTP writes · low-S={d['qc51_low_s_canonicalization']}"),
            ],
            style=st,
        )
        if d["ports"]:
            rows = [(p.get("port", ""), p.get("state", ""), str(p.get("ready", False))) for p in d["ports"]]
            return kv + "\n\n" + render_table(("Port", "State", "Ready"), rows, title="Probed Serial Endpoints", style=st)
        return kv

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0)


def run_hw_test(args: Any, *, json_mode: bool) -> int:
    from infra.devreg.two_tier_registry import P256_HALF_N, P256_N, canonicalize_p256_sig_low_s
    from scripts import qcicada_usb_wait_and_verify as qv

    if getattr(args, "self_test", False):
        rc, report = qv.run_self_test()
        # Explicitly verify 0x51 low-S canonicalization invariant in self-test
        sample_r = (17).to_bytes(32, "big")
        high_s = (P256_N - 42).to_bytes(32, "big")
        canon_sig = canonicalize_p256_sig_low_s(sample_r + high_s)
        s_after = int.from_bytes(canon_sig[32:], "big")
        low_s_ok = (1 <= s_after <= P256_HALF_N) and (s_after == 42)
        out_payload: Dict[str, Any] = {
            "ok": rc == 0 and bool(report.get("passed", True)) and low_s_ok,
            "subcommand": "hw test",
            "mode": "self_test",
            "otp_writes_performed": 0,
            "qc51_low_s_canonicalized": low_s_ok,
            "report": report,
        }
        return emit_result(out_payload, json_mode=json_mode, exit_code=0 if out_payload["ok"] else 1)

    cli_args: List[str] = ["--verify-device", "--sample-bytes", str(getattr(args, "sample_bytes", 1024)), "--json"]
    if getattr(args, "device", None):
        cli_args.extend(["--device", str(args.device)])
    if getattr(args, "expect_has_key", False):
        cli_args.append("--expect-has-key")

    buf_out = io.StringIO()
    buf_err = io.StringIO()
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        rc = qv.main(cli_args)
    if rc == 30:
        return emit_firewall_rejection("secret_in_hw_test", json_mode=json_mode)

    raw_json = buf_out.getvalue().strip()
    parsed = json.loads(raw_json) if raw_json else {"passed": rc == 0}
    parsed["ok"] = rc == 0
    parsed["subcommand"] = "hw test"
    parsed["otp_writes_performed"] = 0
    return emit_result(parsed, json_mode=json_mode, exit_code=0 if rc == 0 else rc)


def run_hw_bridge(args: Any, *, json_mode: bool) -> int:
    from infra.devreg.two_tier_registry import P256_HALF_N, P256_N, canonicalize_p256_sig_low_s
    from infra.hw_daemon import sp8de_hw_bridge as hwb
    from infra.hw_daemon.sp8de_hw_daemon import SealedHardwareEnclave

    host = str(getattr(args, "host", "127.0.0.1")).strip()
    port = int(getattr(args, "port", 7852))
    if host != "127.0.0.1":
        err = {
            "ok": False,
            "subcommand": "hw bridge",
            "error": f"BridgeBindSecurityError: sp8de_hw_bridge strictly binds 127.0.0.1 only (refused {host!r})",
        }
        return emit_result(err, json_mode=json_mode, exit_code=2)

    if getattr(args, "status_only", False):
        probe = probe_hw_bridge_health(f"http://{host}:{port}", origin=DEFAULT_BRIDGE_ORIGIN)
        probe["ok"] = bool(probe.get("reachable"))
        probe["subcommand"] = "hw bridge"
        return emit_result(probe, json_mode=json_mode, exit_code=0 if probe["ok"] else 1)

    if getattr(args, "self_test", False):
        import secrets

        enclave = SealedHardwareEnclave(
            ci_mock=False,
            owner_account="player111111",
            serial=317852,
            host_enclave_entropy=secrets.token_bytes(32),
        )
        token = secrets.token_urlsafe(24)
        bridge = hwb.Sp8deHardwareBridge(
            enclave,
            host="127.0.0.1",
            port=0,
            pairing_token=token,
            key_persisted=False,
            key_storage_mode="ephemeral_ram",
        )
        with bridge:
            live_url = f"http://127.0.0.1:{bridge.port}"
            unauth_probe = probe_hw_bridge_health(live_url, origin=DEFAULT_BRIDGE_ORIGIN)
            req = urllib.request.Request(
                f"{live_url}/health",
                headers={
                    "Accept": "application/json",
                    "Origin": DEFAULT_BRIDGE_ORIGIN,
                    "X-SP8DE-Bridge-Token": token,
                },
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                auth_status = int(resp.status)
                health_doc = json.loads(resp.read().decode("utf-8"))

        canon = canonicalize_p256_sig_low_s((9).to_bytes(32, "big") + (P256_N - 7).to_bytes(32, "big"))
        low_s_verified = int.from_bytes(canon[32:], "big") <= P256_HALF_N
        report = {
            "ok": auth_status == 200 and unauth_probe.get("http_status") == 401 and low_s_verified,
            "subcommand": "hw bridge",
            "mode": "self_test",
            "bind_host": "127.0.0.1",
            "ephemeral_port": bridge.port,
            "origin_verified": DEFAULT_BRIDGE_ORIGIN,
            "unauthenticated_status": unauth_probe.get("http_status"),
            "authenticated_status": auth_status,
            "pub_r1_key": enclave.pub_r1_key,
            "qc51_low_s_canonicalized": low_s_verified,
            "otp_writes_performed": 0,
            "health": health_doc,
        }
        return emit_result(report, json_mode=json_mode, exit_code=0 if report["ok"] else 1)

    bridge_argv: List[str] = ["--host", "127.0.0.1", "--port", str(port)]
    if getattr(args, "device", None):
        bridge_argv.extend(["--qcicada-device", str(args.device)])
    if getattr(args, "software_enclave", False):
        bridge_argv.append("--software-enclave")
    return int(hwb.main(bridge_argv))


def run_hw_fleet_audit(args: Any, *, json_mode: bool) -> int:
    from infra.devreg.hsm_signer import EphemeralMemoryP256Signer, eosio_r1_pubkey_from_raw64
    from infra.devreg.two_tier_registry import (
        BatchADeviceEntry,
        BatchAMerkleTree,
        QCicadaFleetTier,
        build_pubhwbatch_action,
        compute_hwbatch_leaf_v1,
    )
    from scripts import qcicada_usb_wait_and_verify as qv

    batch_id = int(getattr(args, "batch_id", 101))
    allowlist_path = getattr(args, "allowlist", None)

    if getattr(args, "self_test", False):
        ca_signer = EphemeralMemoryP256Signer()
        entries: List[BatchADeviceEntry] = []
        leaf_hexes: List[str] = []
        for idx in range(3):
            serial_u32 = 88001 + idx
            dev_signer = EphemeralMemoryP256Signer()
            raw64 = dev_signer.ca_public_key_raw64()
            entry = BatchADeviceEntry(
                device_serial=serial_u32,
                hw_major=1,
                hw_minor=8,
                raw_pubkey_64b=raw64,
            )
            entries.append(entry)
            leaf_hexes.append(f"sha256:{compute_hwbatch_leaf_v1(batch_id, serial_u32, 1, 8, raw64).hex()}")

        tree = BatchAMerkleTree(batch_id, entries)
        pub_act = build_pubhwbatch_action(
            batch_id=batch_id,
            tier=QCicadaFleetTier.TIER1_BATCH_A_MERKLE,
            merkle_root_32b=tree.merkle_root,
            device_count=tree.device_count,
            batch_label=f"batch-a-{batch_id}",
        )
        report: Dict[str, Any] = {
            "ok": True,
            "subcommand": "hw fleet-audit",
            "mode": "self_test",
            "domain_tag": "SP8DE_HWBATCH_LEAF_V1",
            "batch_id": batch_id,
            "device_count": len(entries),
            "all_devices_have_keys": True,
            "otp_writes_performed": 0,
            "ca_pub_r1": eosio_r1_pubkey_from_raw64(ca_signer.ca_public_key_raw64()),
            "leaf_digests": leaf_hexes,
            "merkle_root_sha256": f"sha256:{tree.merkle_root.hex()}",
            "pubhwbatch_action": pub_act,
        }
        return emit_result(report, json_mode=json_mode, exit_code=0)

    qv_args: List[str] = ["--batch-id", str(batch_id), "--json"]
    if allowlist_path:
        p = Path(allowlist_path)
        sec = inspect_file_for_secrets(p, session_tag="hw_fleet_allowlist")
        if sec.blocked:
            return emit_firewall_rejection(sec.pattern_type or "secret", json_mode=json_mode)
        qv_args.extend(["--audit-allowlist", str(p)])
    else:
        qv_args.extend(["--scan-all", "--sample-bytes", str(getattr(args, "sample_bytes", 1024))])
        if getattr(args, "expect_all_keyed", False):
            qv_args.append("--expect-all-keyed")

    buf_out = io.StringIO()
    buf_err = io.StringIO()
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        rc = qv.main(qv_args)
    if rc == 30:
        return emit_firewall_rejection("secret_in_fleet_audit", json_mode=json_mode)

    raw_out = buf_out.getvalue().strip()
    parsed = json.loads(raw_out) if raw_out else {"passed": rc == 0}
    if "merkle_root_hex" in parsed and not str(parsed["merkle_root_hex"]).startswith("sha256:"):
        parsed["merkle_root_sha256"] = f"sha256:{parsed.pop('merkle_root_hex')}"
    parsed["ok"] = rc == 0 and bool(parsed.get("passed", True))
    parsed["subcommand"] = "hw fleet-audit"
    parsed["domain_tag"] = "SP8DE_HWBATCH_LEAF_V1"
    parsed["otp_writes_performed"] = 0
    return emit_result(parsed, json_mode=json_mode, exit_code=0 if parsed["ok"] else rc)


# ---------------------------------------------------------------------------
# `sp8de onboard {status|ask|faucet-check|esr}`
# ---------------------------------------------------------------------------

def run_onboard_status(args: Any, *, json_mode: bool) -> int:
    rpc_url = getattr(args, "rpc_url", DEFAULT_OBSERVER_RPC)
    account = getattr(args, "account", None)
    skip_net = bool(getattr(args, "skip_network", False))

    enclave_pem = Path.home() / ".sp8de" / "keys" / "enclave_p256.pem"
    bridge = (
        {"reachable": False, "skipped": True, "origin_sent": DEFAULT_BRIDGE_ORIGIN}
        if skip_net
        else probe_hw_bridge_health(DEFAULT_HW_BRIDGE_URL, origin=DEFAULT_BRIDGE_ORIGIN)
    )
    chain_status = (
        {"rpc_url": rpc_url, "chain_reachable": False, "skipped": True, "account": account}
        if skip_net
        else probe_chain_account(rpc_url, account=account, timeout=1.5)
    )

    payload: Dict[str, Any] = {
        "ok": True,
        "subcommand": "onboard status",
        "canonical_chain_id": CANONICAL_CHAIN_ID,
        "account": account,
        "custody_architecture": {
            "cold_owner_key": "Anchor / offline vault (@owner != @active mandatory)",
            "hot_active_key": "Persisted :7852 enclave (~/.sp8de/keys/enclave_p256.pem, mode 0600)",
            "gameplay_session_key": "@spade.play ephemeral PUB_R1_ (TTL <= 7200s, 0 transfer rights)",
            "enclave_pem_present": enclave_pem.is_file(),
        },
        "hw_bridge_7852": bridge,
        "chain_probe": chain_status,
        "utility_credit_model": UTILITY_CREDIT_MODEL,
    }

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        cust = d["custody_architecture"]
        cp = d["chain_probe"]
        return render_kv_panel(
            "SP8DE 3-Key Non-Loss Onboarding Status",
            [
                ("Account", str(d["account"] or "(not specified — pass --account <12-char-name>)")),
                ("Canonical chain_id", d["canonical_chain_id"]),
                ("Cold @owner Custody", cust["cold_owner_key"]),
                ("Hot @active Enclave", f"{'READY' if cust['enclave_pem_present'] else 'UNINITIALIZED'} · {cust['hot_active_key']}"),
                ("Gameplay @spade.play", cust["gameplay_session_key"]),
                ("Chain RPC (:8888)", "REACHABLE" if cp.get("chain_reachable") else f"OFFLINE/SKIPPED ({cp.get('rpc_url')})"),
                ("Utility Credit Model", d["utility_credit_model"]),
            ],
            style=st,
        )

    return emit_result(payload, json_mode=json_mode, human_renderer=_render, exit_code=0)


def run_onboard_ask(args: Any, *, json_mode: bool) -> int:
    from onboarding import cli_ask

    ask_argv: List[str] = ["--json"]
    if getattr(args, "offline", False) or not getattr(args, "endpoint", None):
        ask_argv.append("--offline")
    if getattr(args, "endpoint", None):
        ask_argv.extend(["--endpoint", str(args.endpoint)])
    if getattr(args, "rpc_url", None):
        ask_argv.extend(["--rpc-url", str(args.rpc_url)])
    if getattr(args, "role_card", None):
        ask_argv.extend(["--role-card", str(args.role_card)])
    if getattr(args, "list_topics", False):
        ask_argv.append("--list-topics")
    if getattr(args, "topic", None):
        ask_argv.extend(["--topic", str(args.topic)])
    if getattr(args, "attach_doctor", False):
        ask_argv.append("--attach-doctor")
    if getattr(args, "doctor_file", None):
        p_doc = Path(args.doctor_file)
        sec = inspect_file_for_secrets(p_doc, session_tag="onboard_ask_doctor")
        if sec.blocked:
            return emit_firewall_rejection(sec.pattern_type or "secret", json_mode=json_mode)
        ask_argv.extend(["--doctor-file", str(p_doc)])
    if getattr(args, "diagnose_file", None):
        p_diag = Path(args.diagnose_file)
        sec = inspect_file_for_secrets(p_diag, session_tag="onboard_ask_diagnose")
        if sec.blocked:
            return emit_firewall_rejection(sec.pattern_type or "secret", json_mode=json_mode)
        ask_argv.extend(["--diagnose-file", str(p_diag)])
    if getattr(args, "session_id", None):
        ask_argv.extend(["--session-id", str(args.session_id)])

    question_words = list(getattr(args, "question", None) or [])
    if not question_words and not any(
        getattr(args, flg, None)
        for flg in ("role_card", "list_topics", "topic", "diagnose_file")
    ):
        question_words = ["How do I onboard to SP8DE safely with 3-key custody?"]
    ask_argv.extend(question_words)

    buf_out = io.StringIO()
    buf_err = io.StringIO()
    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
        rc = cli_ask.main(ask_argv)

    if rc == cli_ask.EXIT_SECRET_BLOCKED:
        return emit_firewall_rejection("secret_in_onboard_ask", json_mode=json_mode)

    raw_out = buf_out.getvalue().strip()
    if raw_out:
        try:
            payload = json.loads(raw_out)
        except json.JSONDecodeError:
            payload = {"reply": raw_out}
    else:
        payload = {"ok": rc == 0, "error": buf_err.getvalue().strip() or "Empty onboarding response"}

    if isinstance(payload, dict):
        payload.setdefault("ok", rc == 0 and not bool(payload.get("blocked")))
        payload.setdefault("subcommand", "onboard ask")

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        if "topics" in d and isinstance(d["topics"], list):
            rows = [(t.get("slug", ""), t.get("title", ""), t.get("summary", "")) for t in d["topics"]]
            return render_table(("Topic Slug", "Title", "Summary"), rows, title="SP8DE Knowledge Base Topics", style=st)
        return str(d.get("reply") or d.get("markdown") or json.dumps(dict(d), indent=2))

    return emit_result(
        payload,
        json_mode=json_mode,
        human_renderer=_render,
        exit_code=0 if rc == 0 else (EXIT_SECRET_REJECTED if rc == 30 else rc),
    )


def build_and_check_faucet_request(
    *,
    account: str,
    owner_pubkey: Optional[str] = None,
    active_pubkey: Optional[str] = None,
    role: str = "player",
    faucet_url: str = "http://127.0.0.1:8088",
    rpc_url: str = DEFAULT_OBSERVER_RPC,
    offline: bool = True,
    http_get_json_fn: Optional[Callable[[str], Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    """Validate 12-char account, `@owner != @active` pubkeys, and `?name=` faucet query (`d40f4f0f`)."""
    clean_acct = str(account or "").strip().lower()
    if not _STRICT_12CHAR_ACCOUNT_RE.fullmatch(clean_acct):
        return {
            "ok": False,
            "subcommand": "onboard faucet-check",
            "account": clean_acct,
            "error": "Account name must be exact 12 characters from [a-z1-5] (e.g. mynode111111).",
        }

    owner_clean = str(owner_pubkey or "").strip()
    active_clean = str(active_pubkey or "").strip()

    key_checks: Dict[str, Any] = {"checked": False}
    wire_registration_body: Optional[Dict[str, Any]] = None
    if owner_clean or active_clean:
        if not (owner_clean and active_clean):
            return {
                "ok": False,
                "subcommand": "onboard faucet-check",
                "account": clean_acct,
                "error": "Supply BOTH --owner-pubkey and --active-pubkey to verify 3-Key Non-Loss Custody.",
            }
        try:
            owner_info = verify_and_decode_antelope_pubkey(owner_clean)
            active_info = verify_and_decode_antelope_pubkey(active_clean)
        except ValueError as exc:
            return {
                "ok": False,
                "subcommand": "onboard faucet-check",
                "account": clean_acct,
                "error": str(exc),
            }
        if owner_clean == active_clean:
            return {
                "ok": False,
                "subcommand": "onboard faucet-check",
                "account": clean_acct,
                "owner_equals_active_rejected": True,
                "error": (
                    "Cold recovery safety rule (@owner != @active): @owner public key MUST differ "
                    "from hot @active public key. Keep @owner cold in Anchor and use persisted :7852 PUB_R1_ for @active."
                ),
            }
        key_checks = {
            "checked": True,
            "owner_curve": owner_info["curve"],
            "active_curve": active_info["curve"],
            "owner_not_equal_active": True,
        }
        # Exact d40f4f0f wire payload keys (`owner_pubkey`/`active_pubkey` + `owner_public_key`/`active_public_key`)
        wire_registration_body = {
            "account_name": clean_acct,
            "owner_pubkey": owner_clean,
            "active_pubkey": active_clean,
            "owner_public_key": owner_clean,
            "active_public_key": active_clean,
            "role": role,
        }

    base = faucet_url.strip().rstrip("/")
    enc = urllib.parse.quote(clean_acct, safe="")
    check_url = f"{base}/api/faucet/check-username?name={enc}&account={enc}"

    parsed_base = urllib.parse.urlparse(base)
    is_loopback = (parsed_base.hostname or "").lower() in ("127.0.0.1", "localhost", "::1")

    availability: Dict[str, Any] = {
        "checked_live": False,
        "available": None,
        "source": "offline_validation_only",
        "query_url": check_url,
    }
    if http_get_json_fn is not None:
        resp_data = dict(http_get_json_fn(check_url))
        availability = {
            "checked_live": True,
            "available": bool(resp_data.get("available", False)),
            "source": "faucet_api",
            "query_url": check_url,
            "detail": str(resp_data.get("reason") or resp_data.get("message") or ""),
        }
    elif not offline and is_loopback:
        try:
            req = urllib.request.Request(check_url, headers={"Accept": "application/json"}, method="GET")
            with urllib.request.urlopen(req, timeout=2.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            avail_flag = bool(data.get("available", False))
            if avail_flag:
                chain_p = probe_chain_account(rpc_url, account=clean_acct, timeout=1.5)
                if chain_p.get("account_exists") is True:
                    avail_flag = False
            availability = {
                "checked_live": True,
                "available": avail_flag,
                "source": "faucet_api",
                "query_url": check_url,
            }
        except Exception as exc:
            availability = {
                "checked_live": False,
                "available": None,
                "source": "loopback_unreachable",
                "query_url": check_url,
                "detail": f"{type(exc).__name__}",
            }

    return {
        "ok": True,
        "subcommand": "onboard faucet-check",
        "account": clean_acct,
        "role": role,
        "faucet_query_url": check_url,
        "uses_name_query_param": "?name=" in check_url,
        "key_validation": key_checks,
        "wire_registration_payload": wire_registration_body,
        "availability": availability,
    }


def run_onboard_faucet_check(args: Any, *, json_mode: bool) -> int:
    result = build_and_check_faucet_request(
        account=getattr(args, "account", ""),
        owner_pubkey=getattr(args, "owner_pubkey", None),
        active_pubkey=getattr(args, "active_pubkey", None),
        role=getattr(args, "role", "player"),
        faucet_url=getattr(args, "faucet_url", "http://127.0.0.1:8088"),
        rpc_url=getattr(args, "rpc_url", DEFAULT_OBSERVER_RPC),
        offline=bool(getattr(args, "offline", False)),
    )

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        if not d.get("ok"):
            return render_kv_panel(
                "Faucet & Custody Validation Failed",
                [("Account", d.get("account", "")), ("Error", d.get("error", ""))],
                style=st,
            )
        kv = d["key_validation"]
        av = d["availability"]
        return render_kv_panel(
            "SP8DE Faucet & 3-Key Custody Check",
            [
                ("Account (12-char)", d["account"]),
                ("Faucet Query URL", d["faucet_query_url"]),
                ("@owner != @active", str(kv.get("owner_not_equal_active", "pubkey flags not supplied"))),
                ("Live Availability", str(av.get("available")) if av.get("checked_live") else f"offline ({av.get('source')})"),
            ],
            style=st,
        )

    return emit_result(
        result,
        json_mode=json_mode,
        human_renderer=_render,
        exit_code=0 if result.get("ok") else 2,
    )


def run_onboard_esr(args: Any, *, json_mode: bool) -> int:
    intent = str(getattr(args, "esr_intent", "")).strip().lower()
    chain_id = str(getattr(args, "chain_id", CANONICAL_CHAIN_ID)).strip().lower()

    try:
        if intent == "transfer":
            res = build_transfer_esr(
                from_account=args.from_account,
                to_account=args.to_account,
                amount_spx=args.amount,
                memo=args.memo or "",
                token_contract=args.token_contract,
                symbol=getattr(args, "symbol", "SPX"),
                chain_id=chain_id,
            )
        elif intent == "stake":
            res = build_stake_esr(
                from_account=args.from_account,
                amount_spx=args.amount,
                target=args.target,
                vault_id=args.vault_id,
                to_account=args.to_account,
                memo=args.memo,
                symbol=getattr(args, "symbol", "SPX"),
                chain_id=chain_id,
            )
        elif intent == "buy-credits":
            res = build_buy_credits_esr(
                from_account=args.from_account,
                amount_spx=args.amount,
                credit_contract=args.credit_contract,
                memo=args.memo,
                symbol=getattr(args, "symbol", "SPX"),
                chain_id=chain_id,
            )
        elif intent == "authsession":
            res = build_authsession_esr(
                player=args.player,
                table_id=args.table_id,
                session_pubkey=args.session_pubkey,
                ttl_sec=args.ttl_sec,
                max_bet_spx=args.max_bet_spx,
                contract=args.contract,
                seat_idx=args.seat_idx,
                chain_id=chain_id,
            )
        elif intent == "launch-table":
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
                chain_id=chain_id,
            )
        elif intent == "approve-dev":
            salted_opt: Optional[bool] = True if args.salted else (False if args.plaintext else None)
            res = build_approve_dev_esr(
                owner=args.owner,
                table_id=args.table_id,
                contract=args.contract,
                pool_mode=args.pool_mode,
                label=args.label,
                pubkey_r1=args.pubkey,
                table_salt_hex=args.table_salt or "",
                commitment_hex=args.commitment or "",
                salted=salted_opt,
                new_min_quorum_k=args.min_quorum_k,
                chain_id=chain_id,
            )
        else:
            raise ValueError(f"Unsupported esr intent: {intent!r}")
    except ValueError as exc:
        err = {"ok": False, "subcommand": f"onboard esr {intent}", "error": str(exc)}
        return emit_result(err, json_mode=json_mode, exit_code=2)

    res["subcommand"] = f"onboard esr {intent}"

    def _render(d: Mapping[str, Any], st: AnsiStyle) -> str:
        items = [
            ("Intent", str(d.get("intent"))),
            ("Contract :: Action", f"{d.get('contract')}::{d.get('action')}"),
            ("Chain ID", str(d.get("chain_id"))),
        ]
        if "entropy_pool_mode_name" in d:
            items.append(("EntropyPoolMode", f"{d['entropy_pool_mode']} ({d['entropy_pool_mode_name']})"))
        if "quantity" in d:
            items.append(("Quantity", str(d["quantity"])))
        if d.get("commitment_sha256"):
            items.append(("Salted Commitment", str(d["commitment_sha256"])))
        items.append(("Unsigned esr:// URI", str(d["esr_uri"])))
        items.append(("Custody Note", str(d.get("custody_note", ""))))
        return render_kv_panel("Unsigned EEP-7 Signing Request (Zero-Key-Visibility)", items, style=st)

    return emit_result(res, json_mode=json_mode, human_renderer=_render, exit_code=0)
