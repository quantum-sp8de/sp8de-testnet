---
name: sp8de-deploy-testnet-cluster
version: "1.0.0"
description: Bootstrap a self-hosted 3-BP SP8DE Savanna testnet cluster with Terraform GCP provisioning, Caddy v2 Auto-TLS across 7 subdomains, Argon2id-sealed DevReg CA, Faucet, Explorer, Paradice Web, and Day-1 contract/LP initialization.
role: testnet_cluster
triggers:
  - "deploy a full SP8DE testnet cluster"
  - "bootstrap 3-BP Savanna network"
  - "deploy testnet.sp8de.com stack with Caddy and Terraform"
  - "initialize DevReg CA and bootstrap_public_testnet"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.<your-domain> --json"
---

# SP8DE Full 3-BP Savanna Testnet Cluster (`sp8de-deploy-testnet-cluster`)

Deploy an end-to-end 3-Block-Producer SP8DE Savanna cluster (`sp8de-spring-bp1..bp3`), Caddy v2 Auto-TLS edge router (`{app,rpc,ws,devreg,faucet,snapshots,explorer}.<domain>`), Argon2id-sealed `DevReg` CA (`infra/devreg/hsm_signer.py`), Faucet sponsor, P0 BLS stream, Explorer, and Day-1 genesis bootstrapper.

## Trigger Conditions

Activate this skill whenever an operator or enterprise team asks to:
- Provision a dedicated 3-BP SP8DE Savanna testnet cluster on GCP (`infra/terraform/gcp_testnet/`) or a bare Ubuntu 24.04 VPS.
- Configure Caddy Auto-TLS (`infra/caddy/Caddyfile`) and `docker/docker-compose.testnet-public.yml`.
- Seal a fresh Protocol DevReg CA key envelope and run `infra.boot.savanna.bootstrap_public_testnet`.

## Role Card

- **Role:** `testnet_cluster` (Full Self-Hosted 3-BP Savanna Network Stack)
- **Hardware Minimum:** `8+ vCPU`, `32+ GB RAM`, `250+ GB NVMe SSD`, static public IPv4, DNS control over 7 subdomains (`app`, `rpc`, `ws`, `devreg`, `faucet`, `snapshots`, `explorer`)
- **Public Ports:** Strictly `80/tcp` (ACME/redirect), `443/tcp` (Caddy TLS 1.3), and `9876/tcp` (Savanna P2P). Internal `8888`, `8080`, `9443`, `9450`, `8765` stay isolated on the private `sp8de-testnet-net` Docker bridge.
- **Economics & Posture:** Testnet sandbox for validator, generator, and AI agent verification (`rake = 0` on demo tables, non-transferable **prepaid non-transferable utility credits** with **stable utility pricing** for `quant.random`).
- **Risks:** Compromise of the DevReg CA passphrase would allow unauthorized hardware certificates; always use a high-entropy passphrase (`>= 16` bytes) entered directly on the host outside AI agent visibility.

## Zero-Key-Visibility Safety Contract

1. **Zero Secrets in Compose, Terraform, or Agent Context (`HR-01`):** `docker/docker-compose.testnet-public.yml` contains zero plaintext keys or tokens. The Argon2id-sealed DevReg CA (`ca_sealed.json`) MUST be initialized interactively by the human on the server — NEVER pass the wrapping passphrase through AI chat, CLI `argv`, or git commits.
2. **Pinned Images & HTTPS Supply Chain (`HR-02`):** Zero pipe-to-shell commands (`curl` piped to `bash`). Use pinned container versions (`caddy:2.8.4-alpine`, `ghcr.io/sp8de/sp8de-spring:1.0.3`, `python:3.12-slim`) and verify artifacts via SHA-256.
3. **Edge RPC Allowlisting (`VULN-03`):** `infra/caddy/Caddyfile` blocks all admin routes and forwards ONLY explicit `/v1/chain/*` endpoints (`get_info`, `get_block`, `get_account`, `get_table_rows`, `get_currency_balance`, `get_abi`, `push_transaction`, `send_transaction2`), returning `HTTP 403` for `/v1/producer/*` and `/v1/net/*`. Never enable `eosio::producer_api_plugin`.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Domain, Cloud Project & Cost Approval):** Confirm custom domain (`<domain>`), GCP project ID (or bare Ubuntu VPS IP), and review `terraform plan` output before calling `terraform apply`.
- **HITL Checkpoint #2 (DNS A-Records Cutover):** Operator creates the 7 DNS A-records pointing `{app,rpc,ws,devreg,faucet,snapshots,explorer}.<domain>` to `testnet_public_ipv4` and verifies DNS propagation before Caddy requests Let's Encrypt TLS certificates.
- **HITL Checkpoint #3 (Interactive Argon2id DevReg CA Sealing):** Operator enters the `>= 16`-byte wrapping passphrase directly inside their private SSH session (`umask 077`, mode `0600` `/var/lib/sp8de-devreg/ca_sealed.json`) — the agent never sees the passphrase or CA scalar.

## Step-by-Step Deployment Commands

### 1. Run Preflight Doctor on Target Host

```bash
bash agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.sh --json
```

Verify `role_eligibility.testnet_cluster.eligible` is `true` (`>= 8 vCPU`, `>= 32 GB RAM`, `>= 200 GB NVMe`, Docker Engine + Docker Compose v2).

### 2. (Optional GCP Path) Provision Shielded VM & Least-Privilege Firewall

```bash
cd infra/terraform/gcp_testnet
terraform init
terraform plan -var="project_id=<YOUR_GCP_PROJECT_ID>"
# Pause for HITL Checkpoint #1 before applying:
terraform apply -var="project_id=<YOUR_GCP_PROJECT_ID>"
terraform output testnet_public_ipv4
```

### 3. Validate `infra/caddy/Caddyfile` & DNS Records

Verify all 7 subdomains resolve to your host IPv4, and validate Caddy syntax before booting:

```bash
docker run --rm \
  -v "$(pwd)/infra/caddy/Caddyfile:/etc/caddy/Caddyfile:ro" \
  caddy:2.8.4-alpine caddy validate --config /etc/caddy/Caddyfile
```

### 4. HITL Checkpoint #3 — Initialize Argon2id-Sealed DevReg CA (Human Terminal Only)

Execute interactively in the operator's private terminal (using `getpass`, never CLI argv or AI chat) to seal `/var/lib/sp8de-devreg/ca_sealed.json` with mode `0600` via `infra.devreg.hsm_signer.SealedEnvelopeCASigner`:

```bash
umask 077
python3 -c "import getpass, pathlib; from infra.devreg.hsm_signer import SealedEnvelopeCASigner; pw = getpass.getpass('DevReg CA wrap passphrase (>=16 chars): '); s = SealedEnvelopeCASigner.create_new(pathlib.Path('/var/lib/sp8de-devreg/ca_sealed.json'), pw); print('Sealed CA PUB_R1:', s.public_key_eos_r1)"
```

### 5. Boot 3-BP Savanna Cluster + Caddy Auto-TLS + Sidecars

```bash
docker compose -f docker/docker-compose.testnet-public.yml up -d
docker compose -f docker/docker-compose.testnet-public.yml ps
```

### 6. Run Day-1 Genesis Contract, LP & Guardian Bootstrapper

```bash
python3 -m infra.boot.savanna.bootstrap_public_testnet
```

## Mandatory Post-Deploy Verification

An agent MUST NOT declare cluster bootstrap complete until the edge RPC passes every cryptographic & network hardening check (exit `0`, `"passed": true`):

```bash
python agent_skills/scripts/sp8de_deploy_verify.py \
  --role observer \
  --rpc-url https://rpc.<your-domain> \
  --json
```

Required passing assertions:
- Edge `https://rpc.<your-domain>/v1/chain/get_info` returns canonical `chain_id` `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`.
- `head_block_num` advances across samples and Savanna finality lag `head - lib <= 4`.
- `POST https://rpc.<your-domain>/v1/producer/paused` returns `HTTP 403` (`producer_api_blocked: true`).
- `SecretFirewall` audit passes with zero secret leakage across logs and config.
