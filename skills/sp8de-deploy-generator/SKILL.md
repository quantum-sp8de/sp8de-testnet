---
name: sp8de-deploy-generator
version: "1.0.0"
description: Deploy and enroll a physical qrng.xyz QCicada Photonic QRNG Generator (and optional bonded spade.l1g Taproot FROST Guardian) with udev isolation, <HBBI certificate verification, NIST SP 800-90B/22 health checks, and hardened systemd sandboxing.
role: generator
triggers:
  - "set up my QCicada USB stick"
  - "deploy an SP8DE QRNG generator"
  - "enroll qrng.xyz hardware device"
  - "become an SP8DE FROST L1 guardian"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python agent_skills/scripts/sp8de_deploy_verify.py --role generator --rpc-url https://rpc.testnet.sp8de.com --account <12char> --cert-payload-hex <144-hex> --json"
---

# SP8DE `qrng.xyz` QCicada Photonic QRNG Generator & FROST Guardian (`sp8de-deploy-generator`)

Connect, verify, enroll, and run a physical `qrng.xyz` (`QCicada`) photonic quantum entropy generator with Zero-Key-Visibility enrollment, canonical 72-byte `<HBBI` certificate validation (`SEC-07`), inline NIST SP 800-90B/22 health gating, and unprivileged `sp8de-gen` sandboxing.

## Trigger Conditions

Activate this skill whenever an operator asks to:
- Attach and enroll a physical `qrng.xyz` / `QCicada` USB stick on Linux (`/dev/ttyUSB0`, `/dev/ttyACM0`) or Windows (`COM*`).
- Run a continuous SP8DE quantum randomness generator submitting 256-bit signed frames to `quant.random`.
- Optionally register as a bonded `spade.l1g` Taproot FROST co-signing guardian.

## Role Card

- **Role:** `generator` (Physical `QCicada` Photonic QRNG Contributor + Optional `spade.l1g` FROST Guardian)
- **Hardware Required:** Physical `qrng.xyz` `QCicada` USB stick (software PRNG fallback is strictly forbidden by protocol); Ubuntu 20.04/22.04/24.04 (`x86_64`/`arm64`) or Windows workstation for Path A GUI enrollment
- **Quality Thresholds:** Inline NIST SP 800-90B (RCT/APT) + SP 800-22 verification; active threshold `quality_bps >= 8000` (auto-quarantine `< 8000 bps`), recovery threshold `>= 9000 bps`
- **Bonds & Economics:** `1,000 SPX` per-ticket generator bond (`100,000.0000 SPX` staked for strict production eligibility; `50,000.0000 SPX` optional `spade.l1g` FROST guardian bond). Generators mint `QRNG` for accepted verified entropy frames; consumers pay using **prepaid non-transferable utility credits** with **stable utility pricing**.
- **Risks:** Hardware dependency (USB power brownout or EMI noise can trigger `GeneratorAutoQuarantined`); never expose signing keys in CLI arguments or shell history.

## Zero-Key-Visibility Safety Contract

1. **Non-Secret Hardware Identity Only (`HR-01`):** Only read non-secret device metadata (`hw_info`, `serial`, `device_pubkey_64b`, canonical 72B `<HBBI` cert payload, and CA signature). NEVER ask for, echo, or pass `PVT_R1_`, `5H/5J/5K` WIF, `PW5`, or `--privkey` CLI flags.
2. **Offline / HTTPS SHA-256 Integrity (`HR-02`):** Zero pipe-to-shell patterns (`curl` piped to `bash`). Every vendored `.deb` (`qrng-chip-converter`, `python3-qcrypgrapher`, `python3-quantralib`, `python3-quantra`) and `ChipKeyConverter.jar` is verified against `SHA256SUMS` before installation.
3. **Least-Privilege Device Isolation:** Run the generator under unprivileged system user `sp8de-gen` (`Group=dialout`) with `/etc/udev/rules.d/99-sp8de-qcicada.rules` (`MODE="0660"`) and hardened systemd directives (`ProtectSystem=strict`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=`).
4. **Canonical `<HBBI` Certificate Enforcement (`SEC-07`):** Reject any legacy `<HHI` endian-mismatched certificate (`hwrev_maj == 0`) or non-canonical high-S ECDSA P-256 signature.
5. **RPC Hardening (`VULN-03`):** Any co-located or backing SP8DE node MUST keep `eosio::producer_api_plugin` disabled and loopback RPC/SHiP endpoints (`127.0.0.1:8888`, `127.0.0.1:8080`) unexposed.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Physical USB Verification):** Operator plugs in the `QCicada` stick and confirms its serial device path (`/dev/ttyUSB0` or `COM*`) via `sp8de-preflight-doctor`.
- **HITL Checkpoint #2 (Binding Path & Enclave Signing):**
  - **Path A (Recommended — Local Enclave / Quantra Hub):** Operator approves challenge-bound possession proof in `Quantra Hub` / `sp8de-hw-daemon` (`127.0.0.1:7852`) so `reggenerator` + `regdevice` + `regagent` sign inside the enclave.
  - **Path B (Headless Server CLI):** Operator supplies signing key strictly via interactive `--key-stdin` or mode `0600` `--key-file <path> --shred-key-file` directly in their private SSH session — **never** typed into AI chat.

## Step-by-Step Deployment Commands

### 1. Run Read-Only Preflight Doctor & Verify USB Stick

```bash
bash agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.sh --json
```

Confirm `qcicada_ports` lists `/dev/ttyUSB0` (or `/dev/ttyACM0`, or `COM*` on Windows) and `openssl_rmd160_ok` is `true` (or scoped `OPENSSL_CONF` is configured).

### 2. Choose Enrollment & Binding Path

#### Path A (Recommended — Local Enclave & `/api/devreg/bind-account`)

1. Start local hardware enclave daemon bound strictly to loopback `127.0.0.1:7852`:

```bash
python3 -m infra.hw_daemon.sp8de_hw_daemon
```

2. Optionally launch the 1-Click Node Starter sidecar on `127.0.0.1:7855` and open Quantra Hub (`https://app.testnet.sp8de.com/quantra-hub`):

```bash
python3 -m infra.node_starter.one_click_validator
```

3. Quantra Hub reads the stick's 72-byte `<HBBI` attestation, sponsors the 12-char `[a-z1-5]{12}` account via `https://faucet.testnet.sp8de.com`, calls `POST https://devreg.testnet.sp8de.com/api/devreg/bind-account`, and presents unsigned atomic `reggenerator` + `regdevice` + `regagent` actions (plus optional `spade.l1g::regguardian` with `50000.0000 SPX` stake) for human approval.

#### Path B (Headless Linux Server via `launcher/launch-generator.sh`)

Run a dry-run self-test first (verifies `SHA256SUMS`, OpenSSL `rmd160`, udev rule render, and hardened `sp8de-generator.service` without mutating host):

```bash
bash launcher/launch-generator.sh \
  --self-test \
  --account <12char_account> \
  --device /dev/ttyUSB0 \
  --network https://rpc.testnet.sp8de.com \
  --devreg-url https://devreg.testnet.sp8de.com
```

Then execute hardened installation in the human's private terminal (installs `99-sp8de-qcicada.rules`, unprivileged `sp8de-gen` user, SHA-256-verified `.deb` packages, HSM-backed DevReg cert enrollment, and sandboxed `sp8de-generator.service`):

```bash
sudo bash launcher/launch-generator.sh \
  --hardened \
  --device /dev/ttyUSB0 \
  --account <12char_account> \
  --network https://rpc.testnet.sp8de.com \
  --devreg-url https://devreg.testnet.sp8de.com \
  --key-stdin
```

*(Or use `--key-file /run/sp8de/active.key --shred-key-file` with mode `0600` instead of `--key-stdin`; use `--enroll-device-only` if enrolling hardware certificate before account creation; add `--strict-stake` to enforce `>= 100,000.0000 SPX` on-chain.)*

### 3. Run Inline NIST SP 800-90B + SP 800-22 Verification

Verify the local entropy verifier pipeline and (when capturing a sample stream) inspect raw stream quality:

```bash
python3 -m security.entropy_verifier.cli --spot-check --json
```

### 4. Confirm Hardened Systemd Unit (Headless Linux)

```bash
systemctl status sp8de-generator --no-pager
systemctl show sp8de-generator -p User -p Group -p ProtectSystem -p NoNewPrivileges -p PrivateTmp
```

## Mandatory Post-Deploy Verification

An agent MUST NOT declare generator deployment complete until this command exits `0` with `"passed": true`:

```bash
python agent_skills/scripts/sp8de_deploy_verify.py \
  --role generator \
  --rpc-url https://rpc.testnet.sp8de.com \
  --account <12char_account> \
  --cert-payload-hex <144_HEX_HBBI_CERT_PAYLOAD> \
  --json
```

*(Pass `--cert-sig-hex <128_hex>` and `--root-ca-pubkey <PUB_R1_or_128_hex>` when verifying the full Root CA signature locally.)*

Required passing assertions:
- Canonical `chain_id` matches `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9` and Savanna finality lag `<= 4`.
- 72-byte `<HBBI` QCicada certificate parses cleanly (`reserved == 0`, `hwrev_maj >= 1`, `serial_number >= 1`, valid on-curve NIST P-256 `PUB_R1_`).
- NIST quality `>= 8000 bps` (`>= 9000 bps` recovery), `quarantined == false`, and zero secrets leaked (`SecretFirewall` clean).
