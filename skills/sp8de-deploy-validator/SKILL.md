---
name: sp8de-deploy-validator
version: "1.0.0"
description: Deploy a hardened SP8DE Antelope Spring 1.0+ Savanna 1.0s BLS12-381 Block Producer and Finalizer node with Zero-Key-Visibility HITL ceremonies, SHA-256 snapshot verification, Prometheus alerting, and cryptographic post-deploy audit.
role: savanna_validator
triggers:
  - "deploy an SP8DE validator"
  - "set up an SP8DE block producer"
  - "deploy a Savanna finalizer node"
  - "register regproducer and regfinkey"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python agent_skills/scripts/sp8de_deploy_verify.py --role savanna_validator --rpc-url http://127.0.0.1:8888 --account <12char> --json"
---

# SP8DE Savanna 1.0s BLS12-381 Block Producer & Finalizer (`sp8de-deploy-validator`)

Deploy a production-hardened SP8DE Savanna Validator (`ghcr.io/sp8de/sp8de-spring:1.0.3`) with hardware-isolated `PUB_R1_` block-signing identity, sealed `0600` `PUB_BLS_` finalizer key, and unsigned on-chain registration payloads (`eosio::regproducer`, `eosio::regfinkey`, `eosio::actfinkey`).

## Trigger Conditions

Activate this skill whenever an operator asks to:
- Deploy an SP8DE Block Producer (BP) or Savanna BLS12-381 Finalizer node on a Linux VPS or bare-metal server.
- Generate sealed finalizer keys and prepare `regproducer` / `regfinkey` / `actfinkey` transactions without exposing private keys to the AI agent.
- Configure host hardening, Chrony NTP sync, and Prometheus/Grafana alerting for a validator.

## Role Card

- **Role:** `savanna_validator` (Block Producer & 1.0s BLS12-381 Savanna Finalizer)
- **Hardware Minimum:** `4-8 vCPU`, `16-32 GB RAM`, `200+ GB NVMe SSD`, dedicated static IPv4, NTP/Chrony clock skew `< 250 ms` (mandatory for `500 ms` Savanna block intervals)
- **Network Exposure:** Public `9876/tcp` (P2P) only; SSH key-only on restricted CIDR; RPC (`127.0.0.1:8888`) and SHiP (`127.0.0.1:8080`) strictly loopback
- **Stake & Economics:**
  - Public Savanna Testnet (`*.testnet.sp8de.com`): `150,000.0000 SPX` validator grant sponsored via `https://faucet.testnet.sp8de.com` / Quantra Hub.
  - Mainnet / production: subject to active BP schedule ranking, stake requirements, uptime SLA, and unbonding/slashing rules; no guaranteed yield or APY promises. Randomness consumers settle using **prepaid non-transferable utility credits** with **stable utility pricing**.
- **Risks:** Equivocation (running the same producer/finalizer key on two active nodes simultaneously) causes double-signing faults; stale production (`enable-stale-production = true`) on a live network causes a local fork and is strictly forbidden.

## Zero-Key-Visibility Safety Contract

1. **Zero Private Key Exposure (`HR-01`):** The AI agent MUST NEVER read, ask for, accept, echo, log, or pass via CLI `argv` any `PVT_R1_`, `PVT_K1_`, `PVT_BLS_`, `5H/5J/5K` WIF, `PW5` password, PEM key, or BIP-39 mnemonic. `launcher/sp8de-up.sh` enforces `umask 077` and exits `30` on any secret in `argv`.
2. **Sealed Host Vault for BLS Finalizer Key:** Generate the BLS12-381 keypair inside a mode `0600` file owned by the unprivileged validator user, suppressing the private key from terminal stdout so the agent receives **only** `PUB_BLS_...` and `SIG_BLS_...` (Proof-of-Possession).
3. **Supply-Chain Integrity (`HR-02`):** Zero pipe-to-shell commands (`curl` piped to `bash`). Pin Docker image `ghcr.io/sp8de/sp8de-spring:1.0.3` (or digest `@sha256:...`) and verify `.bin.zst` snapshot SHA-256 from `https://snapshots.testnet.sp8de.com/latest-manifest.json` before boot.
4. **Admin API & Stale Production Bans (`VULN-03`):** `eosio::producer_api_plugin` MUST remain absent/disabled. `enable-stale-production = false` is mandatory on every synced validator.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Account & Hardware Enclave `PUB_R1_`):**
  Pause and ask the operator to create their 12-character `[a-z1-5]{12}` account (e.g., via Quantra Hub at `https://app.testnet.sp8de.com/quantra-hub` or local `sp8de-hw-daemon`) and share **only** their `account_name` and `PUB_R1_...` public key.
- **HITL Checkpoint #2 (Sealed `PUB_BLS_` Finalizer Key Ceremony):**
  Pause so the operator runs the key-generation command directly in their private host terminal, writing the private BLS scalar to a mode `0600` root/validator-only file (never printed to chat/agent stdout), and shares **only** `PUB_BLS_...` and `SIG_BLS_...` Proof-of-Possession.
- **HITL Checkpoint #3 (Transaction Signing):**
  The agent prepares unsigned JSON for `eosio::regproducer`, `eosio::regfinkey`, and `eosio::actfinkey`. The human reviews and signs these actions inside Quantra Hub or their hardware enclave.

## Step-by-Step Deployment Commands

### 1. Run Preflight Doctor & Host Hardening

```bash
bash agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.sh --json
```

Harden Ubuntu 24.04 LTS firewall, umask, and Chrony NTP (`< 250 ms` skew):

```bash
sudo apt-get update && sudo apt-get install -y chrony ufw zstd
sudo systemctl enable --now chrony
chronyc tracking
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw allow 9876/tcp
sudo ufw --force enable
```

### 2. HITL Checkpoint #2 — Generate Sealed BLS12-381 Finalizer Key (Human Terminal Only)

Execute directly on the host outside AI agent stdout capture so the private BLS scalar is sealed directly into a `0600` file and never echoed:

```bash
umask 077
sudo mkdir -p /var/lib/sp8de/vault
sudo chmod 0700 /var/lib/sp8de/vault
docker run --rm ghcr.io/sp8de/sp8de-spring:1.0.3 \
  spring-util bls create key --to-console \
  | sudo tee /var/lib/sp8de/vault/bls_finalizer.key >/dev/null
sudo chmod 0600 /var/lib/sp8de/vault/bls_finalizer.key
# Surface ONLY public key and Proof-of-Possession (never Private key line):
sudo grep -E '^(Public key|Proof of Possession):' /var/lib/sp8de/vault/bls_finalizer.key
```

### 3. Sync Verified Snapshot & Boot Savanna Validator (`launcher/sp8de-up.sh`)

Pass **only** public metadata (`--role`, `--account`, `--pub-r1`, `--data-dir`):

```bash
bash launcher/sp8de-up.sh \
  --role savanna_validator \
  --account <12char_account> \
  --pub-r1 <PUB_R1_PUBLIC_KEY> \
  --data-dir /var/lib/sp8de
```

Configure `signature-provider` / `finalizer-key` exclusively via a restricted mode `0600` host file mount inside `/var/lib/sp8de/config/` (never via CLI `argv` or world-readable config files).

*(For legacy EOSIO 2.1 21-BP manifest deployments, use `sudo bash launcher/launch-node.sh --mode join --node-id <id> --network https://rpc.testnet.sp8de.com --hardened --key-stdin` directly in the human terminal.)*

### 4. HITL Checkpoint #3 — Prepare Unsigned On-Chain Registration Payloads

Provide these unsigned JSON actions to the human for hardware-enclave / Quantra Hub signing (matching `infra/node_starter/one_click_validator.py`):

```json
[
  {
    "account": "eosio",
    "name": "regproducer",
    "authorization": [{"actor": "<12char_account>", "permission": "active"}],
    "data": {
      "producer": "<12char_account>",
      "producer_key": "<PUB_R1_PUBLIC_KEY>",
      "url": "https://<your-validator-domain>",
      "location": 840
    }
  },
  {
    "account": "eosio",
    "name": "regfinkey",
    "authorization": [{"actor": "<12char_account>", "permission": "active"}],
    "data": {
      "finalizer_name": "<12char_account>",
      "finalizer_key": "<PUB_BLS_PUBLIC_KEY>",
      "proof_of_possession": "<SIG_BLS_POP>"
    }
  },
  {
    "account": "eosio",
    "name": "actfinkey",
    "authorization": [{"actor": "<12char_account>", "permission": "active"}],
    "data": {
      "finalizer_name": "<12char_account>",
      "finalizer_key": "<PUB_BLS_PUBLIC_KEY>"
    }
  }
]
```

### 5. Enable Prometheus & Grafana Validator Alerts

Load `infra/monitoring/prometheus.yml` and `infra/monitoring/alert_rules.yml` (`BPBlockLagHigh`, `BPMissedRound`, `QuorumDegraded`, `NodeCPUOrRAMExhaustion`) to alert on missed blocks, LIB lag `> 6 s`, and disk usage `> 80%`.

## Mandatory Post-Deploy Verification

An agent MUST NOT declare deployment complete until this verifier exits `0` with `"passed": true`:

```bash
python agent_skills/scripts/sp8de_deploy_verify.py \
  --role savanna_validator \
  --rpc-url http://127.0.0.1:8888 \
  --account <12char_account> \
  --pub-bls <PUB_BLS_PUBLIC_KEY> \
  --sig-bls-pop <SIG_BLS_POP> \
  --config-path /var/lib/sp8de/config/config.ini \
  --json
```

Required passing assertions:
- Canonical `chain_id` matches `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`.
- `head_block_num` advancing and Savanna LIB lag `<= 4` blocks.
- `PUB_BLS_` + `SIG_BLS_` Proof-of-Possession cryptographically verified.
- `producer_api_blocked` is `true` and zero secrets exist in `config.ini`.
