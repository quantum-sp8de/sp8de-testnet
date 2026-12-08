---
name: sp8de-preflight-doctor
version: "1.0.0"
description: Run a 100% read-only SP8DE host readiness audit (OS, CPU, RAM, NVMe, NTP clock skew, Docker Compose v2, QCicada USB/COM ports, OpenSSL rmd160, port availability, HTTPS reachability) to determine role eligibility before deploying any SP8DE node, validator, generator, or AI agent wallet.
role: preflight
triggers:
  - "check if my machine can run SP8DE"
  - "sp8de preflight"
  - "sp8de doctor"
  - "which SP8DE role should I run"
  - "check prerequisites for SP8DE validator or QCicada generator"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "bash agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.sh --json"
---

# SP8DE Preflight Doctor (`sp8de-preflight-doctor`)

Always run this skill **first** before deploying an SP8DE Observer, Savanna Validator, `qrng.xyz` QCicada Generator, Testnet Cluster, or AI Agent Wallet.

## Trigger Conditions

Activate this skill whenever an operator asks to:
- Audit a Linux, macOS, or Windows host for SP8DE readiness.
- Decide which SP8DE role fits their available hardware (VPS vs. desktop, with or without a physical `QCicada` USB stick).
- Diagnose missing prerequisites (Docker group permissions, `dialout` group, NTP clock skew `>= 250 ms`, OpenSSL 3.x `rmd160`, port collisions, or HTTPS reachability).

## Role Card

| Role | Minimum Hardware | Key / Custody Model | Economics & Posture |
| :--- | :--- | :--- | :--- |
| **Observer / P0 Verifier** | `2+ vCPU`, `8+ GB RAM`, `50+ GB SSD/NVMe` | Keyless (zero signing keys) | Read-only RPC/SHiP sync & `1.0 s` BLS QC verifier; zero stake required |
| **Savanna Validator (BP)** | `4-8 vCPU`, `16-32 GB RAM`, `200+ GB NVMe`, `< 250 ms` NTP skew | Hardware enclave `PUB_R1_` + sealed `0600` `PUB_BLS_` finalizer | Testnet `150,000.0000 SPX` faucet grant; mainnet BP schedule subject to stake & uptime SLA |
| **QCicada QRNG Generator** | Linux/Windows host + physical `qrng.xyz` `QCicada` USB stick | Local `sp8de-hw-daemon` enclave (`PUB_R1_`), `<HBBI` device cert | Mints `QRNG` for NIST-verified entropy (`>= 8000 bps`, recovery `>= 9000 bps`); `1,000 SPX` per-ticket bond / optional `50,000 SPX` FROST guardian bond; consumers use prepaid non-transferable utility credits with stable utility pricing |
| **Full Testnet Cluster** | `8+ vCPU`, `32+ GB RAM`, `250+ GB NVMe`, public IPv4 + DNS | Argon2id-sealed DevReg CA + per-BP isolated signing keys | Self-hosted 3-BP Savanna cluster + Caddy Auto-TLS + DevReg + Faucet + Explorer |
| **AI Agent Wallet (MCP)** | Any local workstation (`1+ vCPU`, `2+ GB RAM`) | Zero-Key-Visibility local enclave (`:7852`) + MCP Policy Proxy (`:7860`) | Sorted-pair SHA-256 Merkle allowlist, per-tx/24h SPX caps, 60s velocity cap, `1.0 s` `pauseagent` kill switch |

## Zero-Key-Visibility Safety Contract

1. **Read-Only Audit (`HR-01`):** `sp8de_doctor.sh` and `sp8de_doctor.ps1` never read `~/.sp8de/keys`, wallet files, `.env` secrets, or private keys. Never ask for, accept, echo, or log `5H/5J/5K` WIFs, `PVT_K1_`/`PVT_R1_`, `PW5` wallet passwords, PEM private keys, hex private keys, or BIP-39 seed phrases. If any secret is pasted, trigger `SecretFirewall` warning and advise immediate key rotation.
2. **Supply-Chain Integrity (`HR-02`):** Never emit pipe-to-shell commands (`curl` piped into `bash` or `wget` piped into `sh`) or plaintext `http://` binary fetches. All upstream checks use HTTPS TLS 1.2+.
3. **Network Hardening (`VULN-03`):** Verify required local ports (`8888`, `8080`, `7852`, `7855`, `7860`) are free for loopback-only binding (`127.0.0.1`), and never enable `eosio::producer_api_plugin`.
4. **Terminology Discipline (`HR-04`):** Refer to consumer randomness balances strictly as **prepaid non-transferable utility credits** with **stable utility pricing**.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Host Scope Approval):** Confirm the target host (local workstation vs. dedicated VPS) and whether outbound HTTPS checks to `*.testnet.sp8de.com` are permitted before running the doctor script.
- **HITL Checkpoint #2 (Role Selection & Remediation Consent):** Present the doctor JSON `role_eligibility` matrix and remediation commands to the human operator; wait for explicit confirmation before installing Docker, modifying user groups (`docker`, `dialout`), or installing `udev` rules.

## Step-by-Step Deployment Commands

### Linux / macOS (Bash)

```bash
bash agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.sh --json
```

For air-gapped or offline environments (skip outbound HTTPS checks):

```bash
bash agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.sh --json --skip-network
```

### Windows (PowerShell 5.1 / 7+)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.ps1 -Json
```

For offline checks on Windows:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.ps1 -Json -SkipNetwork
```

### Interpreting Doctor Output

- Inspect `role_eligibility.<role>.eligible` (`true` / `false`) and `remediation` commands.
- Cross-reference any failed check against `agent_skills/skills/sp8de-preflight-doctor/references/failure_catalog.md`.
- Do **not** proceed to a deployment skill until all blocking prerequisites for the chosen role pass (for example, NTP clock skew `< 250 ms` for Savanna validators, or physical `/dev/ttyUSB*` / `COM*` present for QRNG generators).

## Mandatory Post-Deploy Verification

Confirm preflight readiness by verifying the doctor JSON parses cleanly with zero unexpected errors, and once a downstream deployment completes, run the deterministic post-deploy verifier:

```bash
python agent_skills/scripts/sp8de_deploy_verify.py \
  --role observer \
  --rpc-url http://127.0.0.1:8888 \
  --json
```

Do not declare readiness or deployment complete until the doctor JSON reports `"ok": true` for the target role (and `sp8de_deploy_verify.py` returns exit code `0` with `"passed": true` post-deployment).
