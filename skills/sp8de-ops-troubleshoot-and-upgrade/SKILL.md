---
name: sp8de-ops-troubleshoot-and-upgrade
version: "1.0.0"
description: Day-2 SRE incident triage, deterministic log-to-fix decision tree, QCicada quarantine recovery, IR drill validation, and zero-downtime snapshot-backed rolling upgrades for SP8DE Savanna nodes and generators.
role: ops_sre
triggers:
  - "troubleshoot SP8DE node"
  - "SP8DE validator stopped producing blocks"
  - "QCicada USB disconnected or quarantined"
  - "upgrade sp8de-spring node safely"
  - "recover from LIB lag or fork"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url http://127.0.0.1:8888 --json"
---

# SP8DE Day-2 SRE Triage & Rolling Upgrades (`sp8de-ops-troubleshoot-and-upgrade`)

Structured incident-response runbook and safe upgrade procedure for SP8DE Observer nodes, Savanna Validators, `qrng.xyz` QCicada Generators, and Testnet Clusters.

## Trigger Conditions

Activate this skill whenever an operator reports:
- Node stalled, `head_block_num` frozen, missed block rounds (`BPMissedRound`), or Savanna finality lag (`head - lib > 4` / `BPBlockLagHigh`).
- `QCicada` USB device disconnected (`/dev/ttyUSB0` dropped) or `GeneratorAutoQuarantined` (`quality_bps < 8000`).
- Rolling upgrade to a newer pinned `ghcr.io/sp8de/sp8de-spring` release image or recovery from state database corruption.
- Incident-response drill execution (`IR-01`..`IR-04` via `infra/ir_drills/ir_drill_runner.py`).

## Role Card

- **Role:** `ops_sre` (Day-2 Operations, Incident Triage & Safe Rolling Upgrades)
- **Diagnostic Inputs:** Read-only `sp8de_doctor` JSON, sanitized container/systemd logs (`docker logs`, `journalctl`), Prometheus alert labels (`infra/monitoring/alert_rules.yml`), and `sp8de_deploy_verify.py --json` output.
- **Recovery Posture:** Golden Forensics Rule (capture volatile/state snapshots BEFORE wiping a suspected compromised host); never fall back to software PRNG when a QCicada generator degrades; demo tables maintain `rake = 0` and consumers settle via **prepaid non-transferable utility credits** with **stable utility pricing**.
- **Risks:** Sending `SIGKILL` (`kill -9`) to `nodeos` corrupts the Chainbase shared-memory state database and forces a full snapshot restore. Always stop `nodeos` with clean `SIGINT` (`TimeoutStopSec=120`).

## Zero-Key-Visibility Safety Contract

1. **Log Scrubbing (`HR-01`):** Before analyzing pasted logs or diagnostics, ensure zero `5H/5J/5K` WIFs, `PVT_R1_`/`PVT_K1_`/`PVT_BLS_`, `PW5`, PEM blocks, or `QUANTRA_APP_PSW` tokens appear. If any secret is detected, trigger `SecretFirewall` immediately and execute `IR-01` key rotation via offline `@owner` authority.
2. **Verified Artifact Upgrades Only (`HR-02`):** Zero pipe-to-shell commands (`curl` piped to `bash`). Every upgrade image must be version/digest-pinned (`ghcr.io/sp8de/sp8de-spring:<tag>@sha256:...`) and every recovery snapshot must pass `sha256sum -c` against `https://snapshots.testnet.sp8de.com/latest-manifest.json`.
3. **Hardening Regression Guard (`VULN-03`):** Never temporarily enable `eosio::producer_api_plugin` or `enable-stale-production = true` during debugging or upgrades.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Read-Only Triage Before Mutation):** Collect doctor output, verifier JSON, and exact log tail (`<= 100` lines, secret-free) before recommending any service restart, snapshot restore, or container swap.
- **HITL Checkpoint #2 (Maintenance Window & Fencing Confirmation):** For active Savanna Validators, confirm standby fencing (so two nodes NEVER run the same signing key simultaneously — zero equivocation) before stopping `nodeos` with `SIGINT` or switching images.
- **HITL Checkpoint #3 (Key Compromise Escalation — `IR-01`):** If unauthorized signing or key exposure is suspected, halt immediately and have human custodians execute `3-of-5` offline `@owner` rotation (`updateauth` + `regproducer` / `regfinkey`).

## Step-by-Step Deployment Commands

### 1. Deterministic Triage Decision Tree

Run read-only diagnostics first:

```bash
bash agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.sh --json
python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url http://127.0.0.1:8888 --json
```

Map exact symptoms to deterministic fixes (full catalog in `agent_skills/skills/sp8de-preflight-doctor/references/failure_catalog.md`):

| Alert / Symptom | Diagnostic Command | Deterministic Safe Action |
| :--- | :--- | :--- |
| **`BPBlockLagHigh` / LIB Lag `> 4` blocks** | `chronyc tracking && df -h /var/lib/sp8de` | Verify NTP skew `< 250 ms`, disk `< 85%`, P2P peering to `p2p.testnet.sp8de.com:9876`; if state DB dirty, restore from SHA-256-verified `.bin.zst` snapshot |
| **Missed Blocks (`BPMissedRound`)** | `docker logs --tail 100 sp8de-savanna_validator-<acct>` | Verify `PUB_BLS_` active via `eosio::actfinkey`, check CPU steal / NVMe IOPS; **never** set `enable-stale-production = true` |
| **QCicada USB Dropped (`could not open port`)** | `ls -l /dev/ttyUSB* /dev/ttyACM* && id sp8de-gen` | Re-seat USB onto powered port, re-apply `99-sp8de-qcicada.rules` via `sudo bash launcher/launch-generator.sh --hardened --from-step udev_and_user --account <acct>` |
| **`GeneratorAutoQuarantined` (`quality_bps < 8000`)** | `python3 -m security.entropy_verifier.cli --spot-check --json` | Move QCicada away from EMI/unpowered hub, test stream quality, confirm recovery `>= 9000 bps` before resuming pool submissions; promote hot spare if pool `< 7 days` (`QRNPoolBufferBelow7Days`) |
| **`ValueError: unsupported hash type rmd160`** | `python3 -c "import hashlib; hashlib.new('ripemd160', b'sp8de')"` | Point generator service to scoped `OPENSSL_CONF=/etc/sp8de/openssl-legacy.cnf` |
| **`VULN-03` (`producer_api` exposed)** | `grep -n "producer_api_plugin" /var/lib/sp8de/config/config.ini` | Remove plugin line, ensure `http-server-address = 127.0.0.1:8888`, restart cleanly via `SIGINT` |

### 2. Safe Snapshot-Backed Rolling Upgrade (`sp8de-spring`)

1. Pull and inspect the pinned target image digest BEFORE stopping the running node:

```bash
docker pull ghcr.io/sp8de/sp8de-spring:1.0.3
docker image inspect ghcr.io/sp8de/sp8de-spring:1.0.3 --format '{{index .RepoDigests 0}}'
```

2. Stop the running container cleanly with `SIGINT` (120s grace period — never `SIGKILL`):

```bash
docker stop --signal=SIGINT --time=120 <container_name>
```

3. Back up `/var/lib/sp8de/config/config.ini` (preserving `0600` permissions) and verify fresh snapshot SHA-256 if re-seeding state:

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://snapshots.testnet.sp8de.com/latest-manifest.json \
  -o /var/lib/sp8de/snapshots/latest-manifest.json
```

4. Re-launch via `launcher/sp8de-up.sh` (or `sudo bash launcher/launch-node.sh --verify-only` for systemd EOSIO 2.1 nodes — steady-state restarts NEVER hardcode `--genesis-json` once `blocks/blocks.log` exists):

```bash
bash launcher/sp8de-up.sh \
  --role <observer|savanna_validator> \
  --account <12char_account> \
  --data-dir /var/lib/sp8de
```

### 3. Rehearse Incident-Response Drills (Offline Verification)

```bash
python3 -m infra.ir_drills.ir_drill_runner --run-all --json
```

## Mandatory Post-Deploy Verification

An agent MUST NOT close an incident or upgrade ticket until `sp8de_deploy_verify.py` exits `0` with `"passed": true`:

```bash
python agent_skills/scripts/sp8de_deploy_verify.py \
  --role <observer|savanna_validator|generator> \
  --rpc-url http://127.0.0.1:8888 \
  --config-path /var/lib/sp8de/config/config.ini \
  --json
```

Required passing assertions:
- Canonical `chain_id` (`5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`), advancing `head_block_num`, Savanna finality lag `<= 4` blocks.
- `producer_api_blocked: true` and zero secrets in configuration or output (`SecretFirewall` clean).
- For generators: `<HBBI` certificate valid and NIST quality `>= 9000 bps` recovery threshold met.
