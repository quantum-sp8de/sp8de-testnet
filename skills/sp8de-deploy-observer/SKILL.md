---
name: sp8de-deploy-observer
version: "1.0.0"
description: Deploy a keyless, read-only SP8DE Antelope Spring 1.0+ Savanna observer RPC/SHiP node (plus optional 1.0s BLS Quorum Certificate P0 verifier daemon) using SHA-256-verified snapshots and loopback-only API hardening.
role: observer
triggers:
  - "deploy an SP8DE observer node"
  - "run a read-only SP8DE RPC or SHiP node"
  - "sync SP8DE blockchain from snapshot"
  - "run paradice p0 verifier daemon"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url http://127.0.0.1:8888 --json"
---

# SP8DE Observer Node & P0 Verifier (`sp8de-deploy-observer`)

Deploy a keyless SP8DE Savanna read-only RPC/SHiP observer node (`ghcr.io/sp8de/sp8de-spring:1.0.3`) synced from a SHA-256-verified `.bin.zst` snapshot, with optional `paradice_p0_daemon` `1.0 s` BLS12-381 Quorum Certificate verification.

## Trigger Conditions

Activate this skill whenever an operator asks to:
- Sync a local or VPS read-only SP8DE observer node (`chain_api_plugin` + `state_history_plugin`).
- Verify SP8DE Savanna `1.0 s` 2-chain BLS12-381 Quorum Certificates locally via `p0_daemon.paradice_p0_daemon`.
- Mirror chain state for an explorer, indexer, or application backend without holding block-producing keys.

## Role Card

- **Role:** `observer` (Keyless Read-Only Node + Optional P0 BLS Verifier)
- **Hardware Minimum:** `2+ vCPU`, `8+ GB RAM`, `50+ GB SSD/NVMe` (`200+ GB NVMe` recommended if retaining full SHiP trace history)
- **Network Exposure:** Inbound `9876/tcp` (P2P only); RPC (`8888/tcp`) and SHiP (`8080/tcp`) bound strictly to `127.0.0.1`
- **Stake / Cost:** Zero stake required; zero signing keys; read-only verification. On-chain randomness consumers pay using **prepaid non-transferable utility credits** with **stable utility pricing** (`quant.random`).
- **Risks & Limits:** Observer nodes do not produce blocks or earn validator rewards. If reverse-proxying `8888/tcp` publicly via Caddy/Nginx, allowlist strictly `/v1/chain/*` read routes (`infra/caddy/Caddyfile`).

## Zero-Key-Visibility Safety Contract

1. **Keyless by Design (`HR-01`):** Observer nodes require **zero private keys**. Never pass WIF (`5H/5J/5K`), `PVT_R1_`/`PVT_K1_`, `PW5`, PEM keys, or BIP-39 seeds to `launcher/sp8de-up.sh` (which immediately exits `30` via `SecretFirewall` / argv guard on any secret pattern).
2. **Supply-Chain Verification (`HR-02`):** Never use pipe-to-shell installers (`curl` piped to `bash`). Always download `https://snapshots.testnet.sp8de.com/latest-manifest.json` over HTTPS TLS 1.2+ and verify `sha256sum -c` on the `.bin.zst` snapshot before decompression.
3. **Least-Privilege Network Hardening (`VULN-03`):** Never enable `eosio::producer_api_plugin`. Keep `http-server-address = 127.0.0.1:8888` and `state-history-endpoint = 127.0.0.1:8080`.
4. **Canonical Chain Identity:** Only accept state matching canonical SP8DE `chain_id` `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Preflight & Disk Confirmation):** Run `sp8de-preflight-doctor` and confirm `>= 2 vCPU`, `>= 8 GB RAM`, `>= 50 GB` free SSD/NVMe at `/var/lib/sp8de`, and Docker daemon availability before starting container download.
- **HITL Checkpoint #2 (Firewall & Reverse Proxy Review):** Confirm only `9876/tcp` is exposed publicly (plus `80/443/tcp` only if the human explicitly deploys a Caddy/Nginx reverse proxy).

## Step-by-Step Deployment Commands

### 1. Run Read-Only Preflight Doctor

```bash
bash agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.sh --json
```

Verify `role_eligibility.observer.eligible` is `true` and ports `9876`, `8888`, and `8080` are `available`.

### 2. Inspect Snapshot Manifest & Dry-Run Hardened `config.ini`

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://snapshots.testnet.sp8de.com/latest-manifest.json
```

Optionally preview the rendered hardened `config.ini` without writing files using `sp8de_deploy_mcp.py` (`sp8de_render_config_dryrun`) or Python:

```bash
python3 -c "from infra.node_starter.one_click_validator import NodeRole, render_savanna_nodeos_config; print(render_savanna_nodeos_config(role=NodeRole.OBSERVER, account_name='observer1111'))"
```

### 3. Launch Observer via Verified `launcher/sp8de-up.sh`

`launcher/sp8de-up.sh` enforces `umask 077`, verifies the `.bin.zst` snapshot SHA-256 against `latest-manifest.json`, writes mode `0600` `config.ini` bound strictly to `127.0.0.1:8888` and `127.0.0.1:8080`, and boots `ghcr.io/sp8de/sp8de-spring:1.0.3`:

```bash
bash launcher/sp8de-up.sh \
  --role observer \
  --data-dir /var/lib/sp8de
```

*(For legacy EOSIO 2.1 offline `.deb` observer clusters, use `sudo bash launcher/launch-node.sh --mode observer --hardened --data-dir /var/lib/sp8de-node` with a SHA-256-verified `--vendor-dir`.)*

### 4. (Optional) Start Local `1.0 s` Savanna P0 BLS Verifier Daemon

```bash
python3 -m p0_daemon.paradice_p0_daemon
```

## Mandatory Post-Deploy Verification

An agent MUST NOT declare deployment complete until this command exits `0` with `"passed": true`:

```bash
python agent_skills/scripts/sp8de_deploy_verify.py \
  --role observer \
  --rpc-url http://127.0.0.1:8888 \
  --config-path /var/lib/sp8de/config/config.ini \
  --json
```

Required passing assertions:
- `chain_id` equals `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`.
- `head_block_num` advances across consecutive samples.
- Savanna `1.0 s` finality active: `head_block_num - last_irreversible_block_num <= 4`.
- `producer_api_blocked` is `true` (`POST /v1/producer/paused` returns HTTP `403`/`404` and `eosio::producer_api_plugin` is absent from `config.ini`).
- `SecretFirewall` check passes with zero secret leakage.
