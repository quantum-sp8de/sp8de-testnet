---
name: sp8de-community-onboarding
version: "1.0.0"
description: Guide any SP8DE community member from zero to active participant across account creation, 1:1 ERC-20 SPX Merkle claiming, 3-Key Non-Loss Custody (cold Anchor @owner + persisted enclave @active + QCicada silicon), role selection, and EEP-7 esr:// signing.
role: community_onboarding
triggers:
  - "onboard me to SP8DE from scratch"
  - "how do I join SP8DE or claim my SPX tokens"
  - "help me choose between player, observer, generator, or validator"
  - "how do I create an SP8DE account safely without losing my keys"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json"
---

# SP8DE Community Onboarding Copilot (`sp8de-community-onboarding`)

Welcome and guide community members across every participation path on SP8DE (`5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`): **Provably Fair Player**, **Keyless Observer**, **QCicada Photonic Generator**, **Savanna Validator**, **Governance Voter**, or **AI / dApp Builder**.

## Trigger Conditions

Activate this skill whenever a community member asks to:
- Get started with SP8DE from zero or pick the best participation role for their hardware and goals.
- Claim migrated `4,SPX` tokens 1:1 from Ethereum ERC-20 (`0x05aAaA829Afa407D83315cDED1d45EB16025910c`) via `spade.migr` and `/claim/`.
- Set up non-loss key custody using Greymass Anchor (`PUB_R1_` / `PUB_K1_`), bijective 24-word BIP-39 cold backup, and a persisted local enclave (`enclave_p256.pem`).
- Fund a testnet account via the faucet or sign transactions using `EEP-7` (`esr://`) signing links.

## Role Card

- **Role:** `community_onboarding` (Interactive Community Guide & Non-Loss Custody Mentor)
- **Participation Tracks:**
  1. **Player / Spectator (`0` hardware setup):** Play dealerless Six-Padlock Ristretto255 Mental Poker (`0,CHIP` demo tables with `rake = 0` on Track A, or Paradice v2 tables on Track B) and verify every shuffle in-browser via the `66 KB` WASM verifier.
  2. **Keyless Observer (`2+ vCPU`, `8+ GB RAM`, `50+ GB SSD`):** Sync a local read-only Savanna node (`127.0.0.1:8888`) with zero signing keys required.
  3. **QCicada Photonic Generator (`100,000.0000 SPX` bond + `QCicada` USB stick):** Stream hardware-attested optical shot-noise entropy (`>= 9,000 bps` NIST health) into `qrandom.para` via `reggenhw2` Proof-of-Possession.
  4. **Savanna 1.0s Validator (`4+ vCPU`, `16+ GB RAM`, `200+ GB NVMe`):** Produce `0.5 s` blocks and co-sign `1.0 s` 2-chain `BLS12-381` Quorum Certificates.
  5. **AI / dApp Builder (`127.0.0.1:7852` + `:7860`):** Consume quantum randomness using **prepaid non-transferable utility credits** with **stable utility pricing**, or wire autonomous agents through `spade.guard`.
- **Risks:** Losing an unbacked `@owner` key permanently locks account recovery; always complete the 3-Key Non-Loss Custody checks before staking `SPX` or registering hardware.

## Zero-Key-Visibility Safety Contract

1. **Zero Private Key Exposure (`HR-01`):** Never ask a community member to paste private keys (`5H/5J/5K`, `PVT_R1_`, `PVT_K1_`), `PW5` wallet passwords, `enclave_p256.pem` files, or 12/24-word BIP-39 mnemonics into chat. Only inspect 12-character `[a-z1-5.]{1,12}` account names and `PUB_R1_` / `PUB_K1_` public keys.
2. **Verified Downloads Only (`HR-02`):** Never suggest pipe-to-shell installers (`curl` piped to `bash` or `wget` piped to `sh`) or plaintext `http://` binary URLs. Always verify SHA-256 checksums (`sha256sum --check --strict`) against `SHA256SUMS` or `github_bundle_manifest.json`.
3. **Node & RPC Hygiene (`VULN-03`):** Keep local node RPC (`127.0.0.1:8888`) and hardware enclave (`127.0.0.1:7852`) strictly loopback-bound, and never enable `eosio::producer_api_plugin`.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Cold `@owner` Sovereignty Check):** Community member creates their `@owner` key inside Greymass Anchor or an offline 24-word BIP-39 vault, completes the 3-word recovery quiz, and verifies the `PUB_R1_` / `PUB_K1_` RIPEMD-160 checksum locally before creating their 12-character account.
- **HITL Checkpoint #2 (Persisted `@active` Enclave Key):** If operating a QCicada generator or AI wallet, the member starts the local `:7852` bridge with a persisted mode-`0600` `enclave_p256.pem` (`key_persisted: true`) so restarts never orphan `@active`.
- **HITL Checkpoint #3 (Unsigned `esr://` Transaction Review):** Every transfer, `gen_stake` deposit, `reggenhw2` hardware binding, or `/claim/` Merkle claim is reviewed and signed by the human inside Anchor, MetaMask (`personal_sign` for ETH burn proof), or Quantra Hub.

## Step-by-Step Deployment Commands

### 1. Check Public Savanna Network & Local Host Readiness

```bash
bash agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.sh --json
```

On Windows PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.ps1 -Json
```

### 2. Sync Latest Community Skills & Math Corpus from GitHub

```bash
python agent_skills/scripts/sp8de_sync_skills.py --status
```

### 3. Optional — Launch a Keyless Local Observer Node

```bash
bash launcher/sp8de-up.sh --role observer --data-dir /var/lib/sp8de
```

## Mandatory Post-Deploy Verification

Confirm public or local Savanna RPC connectivity, canonical `chain_id` (`5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`), `head - lib <= 4` finality lag, and `producer_api_plugin` absence (`exit 0`, `"passed": true`):

```bash
python agent_skills/scripts/sp8de_deploy_verify.py \
  --role observer \
  --rpc-url https://rpc.testnet.sp8de.com \
  --json
```
