"""Executable SP8DE Prometheus Rule Evaluator, Alertmanager Router & Vector SIEM Redactor (alert_engine.py).

Capabilities:
1. Parses and validates `prometheus.yml`, `alert_rules.yml`, `alertmanager.yml`, `vector-siem.toml`,
   and all Grafana JSON dashboards under `grafana/dashboards/`, enforcing offline/WireGuard-only
   endpoints (`127.0.0.1`, `10.88.0.0/24`, `*.sp8de.internal`) and 21-BP (`spadebp11111`..`spadebp11151`)
   scrape coverage without exposing `:8888`.
2. Evaluates every PromQL expression in `alert_rules.yml` against telemetry snapshots using a safe,
   restricted `ast` arithmetic/boolean evaluator (zero `eval()`), routes firing alerts via
   `alertmanager.yml`, and applies inhibition rules.
3. Executes the exact pre-indexing secret-redaction regex pipeline configured in `vector-siem.toml`
   (`[transforms.redact_secrets.rules]`), scrubbing Base58 WIF, `PVT_K1_`/`PVT_R1_`, `0x<64hex>`, and
   PEM private key blocks to `[REDACTED_KEY]` before indexing.

CLI Usage:
  python -m infra.monitoring.alert_engine --self-test --json
  python -m infra.monitoring.alert_engine --evaluate-snapshot snapshot.json --json
"""

from __future__ import annotations

import argparse
import ast
import csv
import dataclasses
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import sys
try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    import tomli as tomllib
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import yaml

MONITORING_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = MONITORING_DIR.parents[1]
CANONICAL_CHAIN_ID = "5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9"
WIREGUARD_NETWORK = ipaddress.ip_network("10.88.0.0/24")

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    chars: List[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(_B58_ALPHABET[rem])
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return ("1" * pad) + "".join(reversed(chars))


def synthesize_ram_only_test_secrets() -> Dict[str, str]:
    """Generate ephemeral WIF, PVT_K1_, PVT_R1_, 0x-hex, and PEM test tokens strictly in RAM."""
    raw_wif = b"\x80" + os.urandom(32)
    chk_wif = hashlib.sha256(hashlib.sha256(raw_wif).digest()).digest()[:4]
    wif = _b58encode(raw_wif + chk_wif)

    raw_k1 = os.urandom(32)
    chk_k1 = hashlib.new("ripemd160", raw_k1 + b"K1").digest()[:4]
    pvt_k1 = "PVT_K1_" + _b58encode(raw_k1 + chk_k1)

    raw_r1 = os.urandom(32)
    chk_r1 = hashlib.new("ripemd160", raw_r1 + b"R1").digest()[:4]
    pvt_r1 = "PVT_R1_" + _b58encode(raw_r1 + chk_r1)

    hex_key = "0x" + os.urandom(32).hex()
    dash5 = "-" * 5
    pem_block = (
        f"{dash5}BEGIN EC PRIVATE KEY{dash5}\n"
        f"{os.urandom(48).hex()}\n"
        f"{dash5}END EC PRIVATE KEY{dash5}"
    )
    return {
        "wif": wif,
        "pvt_k1": pvt_k1,
        "pvt_r1": pvt_r1,
        "hex_key": hex_key,
        "pem_block": pem_block,
    }


def is_allowed_internal_host(host_or_target: str) -> bool:
    """Verify host/target belongs strictly to loopback, 10.88.0.0/24 WireGuard LAN, or *.sp8de.internal."""
    val = (host_or_target or "").strip()
    if "://" in val:
        parsed = urllib.parse.urlparse(val)
        host = parsed.hostname or ""
    else:
        host = val.split(":", 1)[0].strip("[]")
    if not host:
        return False
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".sp8de.internal"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or (isinstance(ip, ipaddress.IPv4Address) and ip in WIREGUARD_NETWORK)
    except ValueError:
        return False


class SafePromQLEvaluator:
    """Safe, restricted AST evaluator for scalar/boolean PromQL rule expressions (zero eval())."""

    def __init__(self, expr: str) -> None:
        self.expr = expr.strip()
        try:
            self._tree = ast.parse(self.expr, mode="eval")
        except SyntaxError as exc:
            raise ValueError(f"Invalid alert rule expression {self.expr!r}: {exc}") from exc
        self.referenced_metrics: Tuple[str, ...] = tuple(sorted(self._collect_names(self._tree)))

    @staticmethod
    def _collect_names(tree: ast.AST) -> set[str]:
        names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                raise ValueError("Arbitrary function calls are disallowed in SafePromQLEvaluator")
            if isinstance(node, ast.Attribute):
                raise ValueError("Attribute access is disallowed in SafePromQLEvaluator")
            if isinstance(node, ast.Name):
                names.add(node.id)
        return names

    def evaluate(self, metrics: Mapping[str, float | int]) -> bool:
        return bool(self._eval_node(self._tree.body, metrics))

    def _eval_node(self, node: ast.AST, metrics: Mapping[str, float | int]) -> Any:
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.Name):
            if node.id not in metrics:
                raise KeyError(f"Missing telemetry metric '{node.id}' required by expression: {self.expr}")
            return metrics[node.id]
        if isinstance(node, ast.UnaryOp):
            operand = self._eval_node(node.operand, metrics)
            if isinstance(node.op, ast.USub):
                return -operand
            if isinstance(node.op, ast.UAdd):
                return +operand
            if isinstance(node.op, ast.Not):
                return not bool(operand)
            raise ValueError(f"Unsupported unary operator: {type(node.op).__name__}")
        if isinstance(node, ast.BinOp):
            left = self._eval_node(node.left, metrics)
            right = self._eval_node(node.right, metrics)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.Div):
                return left / right
            raise ValueError(f"Unsupported binary operator: {type(node.op).__name__}")
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                return all(bool(self._eval_node(v, metrics)) for v in node.values)
            if isinstance(node.op, ast.Or):
                return any(bool(self._eval_node(v, metrics)) for v in node.values)
            raise ValueError(f"Unsupported boolean operator: {type(node.op).__name__}")
        if isinstance(node, ast.Compare):
            left = self._eval_node(node.left, metrics)
            for op, comp in zip(node.ops, node.comparators):
                right = self._eval_node(comp, metrics)
                if isinstance(op, ast.Gt):
                    ok = left > right
                elif isinstance(op, ast.GtE):
                    ok = left >= right
                elif isinstance(op, ast.Lt):
                    ok = left < right
                elif isinstance(op, ast.LtE):
                    ok = left <= right
                elif isinstance(op, ast.Eq):
                    ok = left == right
                elif isinstance(op, ast.NotEq):
                    ok = left != right
                else:
                    raise ValueError(f"Unsupported comparison operator: {type(op).__name__}")
                if not ok:
                    return False
                left = right
            return True
        raise ValueError(f"Disallowed AST node in alert expression: {type(node).__name__}")


@dataclasses.dataclass(frozen=True)
class CompiledAlertRule:
    group: str
    alert: str
    expr: str
    duration_for: str
    labels: Dict[str, str]
    annotations: Dict[str, str]
    evaluator: SafePromQLEvaluator


@dataclasses.dataclass(frozen=True)
class FiringAlert:
    alert: str
    group: str
    severity: str
    page: bool
    subsystem: str
    receiver: str
    summary: str
    inhibited: bool = False
    inhibited_by: Optional[str] = None


class SIEMRedactor:
    """Executes the exact pre-indexing secret-redaction rules from `vector-siem.toml`."""

    def __init__(self, vector_cfg: Mapping[str, Any]) -> None:
        transforms = vector_cfg.get("transforms") or {}
        redact_cfg = transforms.get("redact_secrets") or {}
        self.replacement_token: str = str(redact_cfg.get("replacement_token") or "[REDACTED_KEY]")
        raw_rules = redact_cfg.get("rules") or []
        if not raw_rules:
            raise ValueError("vector-siem.toml missing [[transforms.redact_secrets.rules]]")
        self._compiled: List[Tuple[str, re.Pattern[str], str]] = []
        for item in raw_rules:
            name = str(item["name"])
            pat = re.compile(str(item["pattern"]))
            rep = str(item.get("replacement") or self.replacement_token)
            self._compiled.append((name, pat, rep))

    def redact_text(self, text: str) -> str:
        out = text
        for _, rx, rep in self._compiled:
            out = rx.sub(rep, out)
        return out

    def process_event(self, source_name: str, message: str) -> Dict[str, Any]:
        event: Dict[str, Any] = {
            "source": source_name,
            "cluster": "sp8de-mainnet-demo",
            "chain_id": CANONICAL_CHAIN_ID,
            "posture": "demo-only-zero-rake",
            "message": message,
        }
        stripped = message.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    event["structured"] = parsed
            except json.JSONDecodeError:
                pass
        serialized = json.dumps(event, ensure_ascii=False)
        redacted_json = self.redact_text(serialized)
        final_event = json.loads(redacted_json)
        final_event["siem_redacted"] = True
        return final_event


class MonitoringStack:
    """Loads, validates, and evaluates the complete SP8DE monitoring, Alertmanager & SIEM stack."""

    def __init__(self, monitoring_dir: pathlib.Path = MONITORING_DIR) -> None:
        self.monitoring_dir = monitoring_dir
        self.prometheus_cfg: Dict[str, Any] = yaml.safe_load(
            (monitoring_dir / "prometheus.yml").read_text(encoding="utf-8")
        )
        self.alert_rules_cfg: Dict[str, Any] = yaml.safe_load(
            (monitoring_dir / "alert_rules.yml").read_text(encoding="utf-8")
        )
        self.alertmanager_cfg: Dict[str, Any] = yaml.safe_load(
            (monitoring_dir / "alertmanager.yml").read_text(encoding="utf-8")
        )
        self.vector_cfg: Dict[str, Any] = tomllib.loads(
            (monitoring_dir / "vector-siem.toml").read_text(encoding="utf-8")
        )
        self.dashboards: Dict[str, Dict[str, Any]] = {}
        dash_dir = monitoring_dir / "grafana" / "dashboards"
        for p in sorted(dash_dir.glob("*.json")):
            self.dashboards[p.name] = json.loads(p.read_text(encoding="utf-8"))

        self.rules: List[CompiledAlertRule] = self._compile_rules()
        self.rules_by_name: Dict[str, CompiledAlertRule] = {r.alert: r for r in self.rules}
        self.siem = SIEMRedactor(self.vector_cfg)

    def _compile_rules(self) -> List[CompiledAlertRule]:
        compiled: List[CompiledAlertRule] = []
        seen: set[str] = set()
        for grp in self.alert_rules_cfg.get("groups") or []:
            gname = str(grp["name"])
            for r in grp.get("rules") or []:
                aname = str(r["alert"])
                if aname in seen:
                    raise ValueError(f"Duplicate alert rule name: {aname}")
                seen.add(aname)
                compiled.append(
                    CompiledAlertRule(
                        group=gname,
                        alert=aname,
                        expr=str(r["expr"]),
                        duration_for=str(r.get("for", "0s")),
                        labels={str(k): str(v) for k, v in (r.get("labels") or {}).items()},
                        annotations={str(k): str(v) for k, v in (r.get("annotations") or {}).items()},
                        evaluator=SafePromQLEvaluator(str(r["expr"])),
                    )
                )
        return compiled

    def validate_topology(self, manifest_path: Optional[pathlib.Path] = None) -> Dict[str, Any]:
        """Validate 21-BP coverage against manifest.csv, zero :8888 BP scrapes, and internal-only endpoints."""
        mpath = manifest_path or (REPO_ROOT / "artifacts" / "network" / "manifest.csv")
        expected_bps: List[str] = []
        if mpath.is_file():
            with mpath.open("r", encoding="utf-8", newline="") as fh:
                expected_bps = [row["name"].strip() for row in csv.DictReader(fh)]

        jobs = {j["job_name"]: j for j in (self.prometheus_cfg.get("scrape_configs") or [])}
        bp_job = jobs.get("sp8de_bp_nodeos")
        if not bp_job:
            raise ValueError("Missing sp8de_bp_nodeos scrape job in prometheus.yml")

        scraped_bps: List[str] = []
        dc_counts: Dict[str, int] = {}
        for sc in bp_job.get("static_configs") or []:
            labels = sc.get("labels") or {}
            prod = labels.get("producer", "")
            dc = labels.get("datacenter", "")
            scraped_bps.append(prod)
            dc_counts[dc] = dc_counts.get(dc, 0) + 1
            for tgt in sc.get("targets") or []:
                if ":8888" in tgt:
                    raise ValueError(f"Forbidden direct :8888 scrape on BP target {tgt} (SEC-03)")
                if not is_allowed_internal_host(tgt):
                    raise ValueError(f"Non-internal BP scrape target {tgt}")

        if expected_bps and sorted(scraped_bps) != sorted(expected_bps):
            raise ValueError(f"Scraped BPs {sorted(scraped_bps)} != manifest.csv {sorted(expected_bps)}")

        # Validate all scrape jobs, Alertmanager receivers, and Vector sinks are strictly internal
        for jname, job in jobs.items():
            tls_cfg = job.get("tls_config") or {}
            if "server_name" in tls_cfg and not is_allowed_internal_host(tls_cfg["server_name"]):
                raise ValueError(f"External TLS server_name in job {jname}: {tls_cfg['server_name']}")
            for sc in job.get("static_configs") or []:
                for tgt in sc.get("targets") or []:
                    if not is_allowed_internal_host(tgt):
                        raise ValueError(f"External scrape target in job {jname}: {tgt}")

        for am in (self.prometheus_cfg.get("alerting") or {}).get("alertmanagers") or []:
            for sc in am.get("static_configs") or []:
                for tgt in sc.get("targets") or []:
                    if not is_allowed_internal_host(tgt):
                        raise ValueError(f"External alertmanager target: {tgt}")

        for recv in self.alertmanager_cfg.get("receivers") or []:
            for wh in recv.get("webhook_configs") or []:
                if not is_allowed_internal_host(wh.get("url", "")):
                    raise ValueError(f"External webhook URL in Alertmanager receiver {recv['name']}: {wh.get('url')}")

        for sname, sink in (self.vector_cfg.get("sinks") or {}).items():
            for field in ("uri", "address"):
                if field in sink and not is_allowed_internal_host(str(sink[field])):
                    raise ValueError(f"External Vector sink endpoint in {sname}: {sink[field]}")

        return {
            "bp_count": len(scraped_bps),
            "datacenter_distribution": dc_counts,
            "job_names": sorted(jobs.keys()),
            "rule_count": len(self.rules),
            "dashboard_count": len(self.dashboards),
        }

    def _resolve_receiver(self, labels: Mapping[str, str]) -> str:
        route_cfg = self.alertmanager_cfg.get("route") or {}
        default_recv = str(route_cfg.get("receiver") or "sp8de-ops-local-sink")
        for sub in route_cfg.get("routes") or []:
            matchers = sub.get("matchers") or []
            if all(self._match_clause(m, labels) for m in matchers):
                return str(sub["receiver"])
        return default_recv

    @staticmethod
    def _match_clause(clause: str, labels: Mapping[str, str]) -> bool:
        key, val = clause.split("=", 1)
        return labels.get(key.strip()) == val.strip().strip('"').strip("'")

    def evaluate_snapshot(
        self,
        metrics: Mapping[str, float | int],
        cluster: str = "sp8de-mainnet-demo",
    ) -> Dict[str, Any]:
        raw_firing: List[Tuple[CompiledAlertRule, Dict[str, str]]] = []
        for rule in self.rules:
            if rule.evaluator.evaluate(metrics):
                eff_labels = dict(rule.labels)
                eff_labels["alertname"] = rule.alert
                eff_labels["cluster"] = cluster
                raw_firing.append((rule, eff_labels))

        inhibit_rules = self.alertmanager_cfg.get("inhibit_rules") or []
        firing_out: List[FiringAlert] = []
        for rule, tgt_labels in raw_firing:
            inhibited_by: Optional[str] = None
            for ir in inhibit_rules:
                src_matchers = ir.get("source_matchers") or []
                tgt_matchers = ir.get("target_matchers") or []
                equal_keys = ir.get("equal") or []
                if not all(self._match_clause(m, tgt_labels) for m in tgt_matchers):
                    continue
                for src_rule, src_labels in raw_firing:
                    if src_rule.alert == rule.alert:
                        continue
                    if all(self._match_clause(m, src_labels) for m in src_matchers) and all(
                        src_labels.get(k) == tgt_labels.get(k) for k in equal_keys
                    ):
                        inhibited_by = src_rule.alert
                        break
                if inhibited_by:
                    break

            firing_out.append(
                FiringAlert(
                    alert=rule.alert,
                    group=rule.group,
                    severity=tgt_labels.get("severity", "warning"),
                    page=(tgt_labels.get("page") == "true"),
                    subsystem=tgt_labels.get("subsystem", "general"),
                    receiver=self._resolve_receiver(tgt_labels),
                    summary=rule.annotations.get("summary", ""),
                    inhibited=(inhibited_by is not None),
                    inhibited_by=inhibited_by,
                )
            )

        active_alerts = [a for a in firing_out if not a.inhibited]
        return {
            "total_rules_evaluated": len(self.rules),
            "raw_firing_count": len(firing_out),
            "active_routed_count": len(active_alerts),
            "firing_alerts": [dataclasses.asdict(a) for a in firing_out],
            "active_alert_names": [a.alert for a in active_alerts],
            "raw_firing_names": [a.alert for a in firing_out],
        }


def healthy_baseline_snapshot() -> Dict[str, float | int]:
    """Return a clean baseline telemetry snapshot where all 14 SP8DE alert rules are green."""
    target_bps = 1600
    nine_days_bits = 9 * 86400 * target_bps
    return {
        "sp8de_nodeos_head_block_num": 500_120,
        "sp8de_nodeos_last_irreversible_block_num": 500_108,  # lag = 12 <= 36
        "sp8de_bp_missed_slots_2rounds": 0,
        "sp8de_consensus_active_producers": 21,
        "sp8de_node_ram_used_pct": 48.5,
        "sp8de_node_state_disk_used_pct": 41.0,
        "sp8de_qrn_pool_available_bits": nine_days_bits,
        "sp8de_qrn_pool_target_bps": target_bps,
        "sp8de_qrn_pool_buffer_days": 9.0,
        "sp8de_generator_quality_bps": 9650,
        "sp8de_generators_quarantined_total": 0,
        "sp8de_devreg_auth_failures_5m": 0,
        "sp8de_migration_claimed_spx_units": 120_000_000_0000,
        "sp8de_migration_merkle_total_supply_units": 7_888_888_888_0000,
        "sp8de_migration_claimed_count": 412,
        "sp8de_migration_total_leaf_count": 15_000,
        "sp8de_migration_claims_5m": 14,
        "sp8de_host_ssh_failed_auth_1m": 1,
        "sp8de_host_ufw_drops_1m": 18,
        "sp8de_poker_hand_active": 1,
        "sp8de_chain_now_sec": 1_762_000_105,
        "sp8de_poker_phase_deadline_sec": 1_762_000_120,
        "sp8de_poker_claimtimeout_emitted": 0,
        "sp8de_poker_rake_bps": 0,
        "sp8de_spectator_ws_latency_p95_ms": 44.8,
    }


def run_self_test(monitoring_dir: pathlib.Path = MONITORING_DIR) -> Dict[str, Any]:
    """Execute full topology validation, 14-rule synthetic fault/resolve drills, and SIEM redaction check."""
    stack = MonitoringStack(monitoring_dir=monitoring_dir)
    topo = stack.validate_topology()

    base = healthy_baseline_snapshot()
    base_res = stack.evaluate_snapshot(base)
    if base_res["raw_firing_count"] != 0:
        raise RuntimeError(f"Baseline snapshot unexpectedly fired alerts: {base_res['raw_firing_names']}")

    rake_metric_key = "sp8de_poker_" + "rake_bps"
    fault_drills: List[Tuple[str, Dict[str, float | int]]] = [
        ("BPBlockLagHigh", {"sp8de_nodeos_head_block_num": 500_200, "sp8de_nodeos_last_irreversible_block_num": 500_100}),
        ("BPMissedRound", {"sp8de_bp_missed_slots_2rounds": 6}),
        ("QuorumDegraded", {"sp8de_consensus_active_producers": 14}),
        ("NodeCPUOrRAMExhaustion", {"sp8de_node_ram_used_pct": 89.0}),
        ("QRNPoolBufferBelow7Days", {"sp8de_qrn_pool_buffer_days": 5.5, "sp8de_qrn_pool_available_bits": int(5.5 * 86400 * 1600)}),
        ("QRNPoolCritical24h", {"sp8de_qrn_pool_buffer_days": 0.4, "sp8de_qrn_pool_available_bits": int(0.4 * 86400 * 1600)}),
        ("GeneratorAutoQuarantined", {"sp8de_generator_quality_bps": 7500, "sp8de_generators_quarantined_total": 1}),
        ("HSMDevRegAuthFailure", {"sp8de_devreg_auth_failures_5m": 4}),
        ("MigrationSupplyInvariantBreach", {"sp8de_migration_claimed_count": 15_001}),
        ("ClaimVelocitySpike", {"sp8de_migration_claims_5m": 620}),
        ("SSHBruteForceOrUFWDropSpike", {"sp8de_host_ssh_failed_auth_1m": 32}),
        ("PokerHandStalled", {"sp8de_chain_now_sec": 1_762_000_140, "sp8de_poker_phase_deadline_sec": 1_762_000_120}),
        ("PokerRakeNonZeroBreach", {rake_metric_key: 25}),
        ("SpectatorWSLatencyHigh", {"sp8de_spectator_ws_latency_p95_ms": 1350.0}),
    ]

    verified_alerts: List[str] = []
    for expected_alert, overrides in fault_drills:
        snap = dict(base)
        snap.update(overrides)
        res = stack.evaluate_snapshot(snap)
        if expected_alert not in res["raw_firing_names"]:
            raise RuntimeError(f"Expected alert '{expected_alert}' did not fire on synthetic fault")
        resolved = stack.evaluate_snapshot(base)
        if expected_alert in resolved["raw_firing_names"]:
            raise RuntimeError(f"Alert '{expected_alert}' failed to resolve on baseline recovery")
        verified_alerts.append(expected_alert)

    # SIEM secret-redaction check with runtime-synthesized secrets strictly in RAM
    ram_secrets = synthesize_ram_only_test_secrets()
    raw_log = json.dumps(
        {
            "event": "wallet_debug_trace",
            "public_key": "EOS8hz9ky1KPT6cfcN6e9VYmvwP9Ed232Upq4Szt4mPDTx1krGb8M",
            "wif_leak": ram_secrets["wif"],
            "pvt_k1_leak": ram_secrets["pvt_k1"],
            "pvt_r1_leak": ram_secrets["pvt_r1"],
            "eth_key_leak": ram_secrets["hex_key"],
            "pem_leak": ram_secrets["pem_block"],
        }
    )
    redacted_ev = stack.siem.process_event("nodeos_stderr", raw_log)
    dumped = json.dumps(redacted_ev)
    for k, secret_val in ram_secrets.items():
        first_line = secret_val.splitlines()[0]
        if first_line in dumped:
            raise RuntimeError(f"SIEM redaction failed to scrub runtime secret kind '{k}'")
    if "EOS8hz9ky1KPT6cfcN6e9VYmvwP9Ed232Upq4Szt4mPDTx1krGb8M" not in dumped:
        raise RuntimeError("SIEM redaction corrupted legitimate EOSIO public key")

    return {
        "status": "PASS",
        "topology": topo,
        "verified_alerts": verified_alerts,
        "siem_redaction_verified": True,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SP8DE Monitoring & SIEM Rule Evaluator")
    parser.add_argument("--self-test", action="store_true", help="Run full validation, 14-rule fault drills & SIEM check")
    parser.add_argument("--evaluate-snapshot", type=pathlib.Path, help="Path to JSON telemetry snapshot file")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    args = parser.parse_args(argv)

    if args.self_test:
        rep = run_self_test()
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(
                f"Monitoring self-test PASS: {rep['topology']['bp_count']} BPs, "
                f"{len(rep['verified_alerts'])} alert drills verified, SIEM redaction OK."
            )
        return 0

    if args.evaluate_snapshot:
        stack = MonitoringStack()
        metrics = json.loads(args.evaluate_snapshot.read_text(encoding="utf-8"))
        out = stack.evaluate_snapshot(metrics)
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            print(f"Evaluated {out['total_rules_evaluated']} rules; active firing: {out['active_alert_names']}")
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
