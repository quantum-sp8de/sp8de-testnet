---
name: sp8de-qcicada-fleet-key-audit
version: "1.0.0"
description: Audit an entire inventory of qrng.xyz QCicada USB sticks (simultaneously via USB hub or one-by-one hot-plug) to verify 100% possess factory/legacy OTP P-256 keys (Batch-A) and build the on-chain SP8DE_HWBATCH_LEAF_V1 Merkle allowlist.
role: qcicada_fleet_auditor
triggers:
  - "verify all QCicada devices have a key"
  - "audit QCicada USB fleet for OTP keys"
  - "check if any QCicada stick is blank or unflashed"
  - "build Batch-A Merkle allowlist from QCicada sticks"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python scripts/qcicada_usb_wait_and_verify.py --scan-all --expect-all-keyed --sample-bytes 1024 --json"
---

# SP8DE `qrng.xyz` QCicada Fleet Key-Presence Auditor & `Batch-A` Merkle Builder (`sp8de-qcicada-fleet-key-audit`)

Verify across an entire box or hub of physical `qrng.xyz` (`QCicada`) USB sticks whether **every single device already holds a locked OTP NIST P-256 hardware key (`Tier-1 Batch-A`)**, quarantine any unexpected blank (`Tier-2 Batch-B`) stick with exit code `5` (`zero` OTP writes), and deterministically build the sorted-pair SHA-256 `SP8DE_HWBATCH_LEAF_V1:` Merkle allowlist + `quant.random::pubhwbatch` payload.

## Trigger Conditions

Activate this skill whenever an operator asks to:
- Verify their hypothesis that **all** `QCicada` USB devices in their inventory already have an internal hardware key (`0xF9` `DEV_CERTIFICATE` non-zero + `0xF7` valid P-256 `PUB_R1_` + live `0x51` ECDSA signature proof).
- Audit multiple `QCicada` sticks at once on a powered USB 3.0 hub (`--scan-all --expect-all-keyed`) or one-by-one through a single USB port (`--wait-for-device` + `--verify-device --append-allowlist` + `--audit-allowlist`).
- Generate the canonical `Batch-A` Merkle root (`SP8DE_HWBATCH_LEAF_V1:`) and `quant.random::pubhwbatch` action JSON for on-chain Layer-1 hardware batch registration.

## Role Card

- **Role:** `qcicada_fleet_auditor` (Read-Only Multi-Stick Key-Presence Verifier & Tier-1 `Batch-A` Allowlist Builder)
- **Hardware Required:** 1 or more physical `qrng.xyz` `QCicada` USB sticks (connected via powered USB 3.0 hub or tested sequentially in a single USB port on Linux or Windows)
- **Two-Tier Classification Rules (`qrandom_paradice`):**
  - **Tier 1 (`Batch-A` — Already Keyed / OTP-Locked):** `0xF9` `DEV_CERTIFICATE` is non-zero (`64B`), `0xF7` `DEV_AUTH_PUBKEY` is on NIST P-256 (`PUB_R1_...`), and live `0x51` 32-byte signed reads verify under `PUB_R1_`. OTP fuses are permanently one-time locked (`0xF0..0xF4` writes strictly forbidden); enrolled on-chain via `SP8DE_HWBATCH_LEAF_V1:` Merkle allowlist (`tier = 1`) with **zero** legacy factory CA private key required.
  - **Tier 2 (`Batch-B` — Blank / Unflashed):** `0xF9` `DEV_CERTIFICATE` is all-zero (`64 x 0x00`). Flagged immediately with exit code `5` (`EXIT_BLANK_KEYLESS_DEVICE`) when `--expect-all-keyed` or `--expect-has-key` is active so the operator can set it aside for offline `CA_V2` provisioning (`tier = 2`).
- **Economics Context:** Audited `Batch-A` sticks power `quant.random` entropy generation, where randomness consumers pay using **prepaid non-transferable utility credits** with **stable utility pricing**.

## Zero-Key-Visibility Safety Contract

1. **Zero Private Keys (`HR-01`):** Only public silicon identifiers (`device_serial`, `hw_major`, `hw_minor`, `raw_pubkey_64b`, `PUB_R1_`) and Merkle hashes are collected or written to the allowlist JSON. Never request, display, or pass `PVT_R1_`, `5H/5J/5K` WIFs, `PW5`, PEM keys, or BIP-39 mnemonics (`SecretFirewall` exits `30` on any violation).
2. **Physical OTP Write Immunity:** Every serial session is wrapped in `ReadOnlySerialTransportGuard` + `SafeQCicadaSession`, blocking `0xF0..0xF4` (`SET_AUTH`, `SET_ENC`, `SET_SERIAL`, `SET_HW_REV`, `SET_PROTOCOL_CA`) before any byte reaches the USB bus. Auditing a keyed stick can never wear, corrupt, or NACK-loop its OTP memory.
3. **Supply-Chain & Hash Integrity (`HR-02`):** Zero pipe-to-shell commands and zero `http://` binary fetches. Every `Batch-A` leaf uses domain-separated SHA-256 (`SP8DE_HWBATCH_LEAF_V1:` + `<QIBB` + `64B` raw P-256 pubkey = `100` bytes -> `32B` SHA-256).
4. **Host & Node Hardening (`VULN-01`, `VULN-03`):** Zero `shell=True` subprocess calls. Any SP8DE node receiving `pubhwbatch` MUST keep `eosio::producer_api_plugin` disabled and RPC/SHiP bound to `127.0.0.1`.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Choose Hub vs Sequential Single-Port Mode):** Ask the human operator whether all `QCicada` sticks are plugged into a powered USB hub simultaneously (**Workflow A**) or whether they will plug sticks in one-by-one into one USB port (**Workflow B**).
- **HITL Checkpoint #2 (Physical Labelling & Blank-Stick Quarantine):** For each stick audited, ask the operator to confirm the physical stick label matches `serial_number` (`QC...`). If exit code `5` (`BLANK_DEVICE_NO_HARDWARE_KEY`) occurs on any stick, pause and instruct the operator to physically separate that stick into a `"Batch-B Blank"` tray.
- **HITL Checkpoint #3 (Admin `pubhwbatch` Signing Airgap):** Output the unsigned `quant.random::pubhwbatch` action JSON (`merkle_root`, `device_count`, `tier: 1`) so the human admin signs it inside their airgapped wallet or enclave — never ask for `spade.admin` private keys in chat.

## Step-by-Step Deployment Commands

### Workflow A: All Sticks Plugged into a Powered USB Hub Simultaneously

1. Confirm every inserted stick is enumerated and awake (`DEVICE_READY_WAITING`):

```bash
python scripts/qcicada_usb_wait_and_verify.py --wait-for-device --timeout-sec 30 --json
```

2. Audit **all** connected `QCicada` ports in a single pass, enforcing `100%` hardware key presence (`--expect-all-keyed`) and writing the deterministic `Batch-A` Merkle allowlist:

```bash
python scripts/qcicada_usb_wait_and_verify.py \
  --scan-all \
  --expect-all-keyed \
  --sample-bytes 1024 \
  --batch-id 101 \
  --append-allowlist artifacts/hw_fleet/batch_a_allowlist.json \
  --json
```

- Exit `0`: `all_devices_have_keys == true`, `blank_batch_b_count == 0`, every stick's `0x51` P-256 ECDSA signatures and NIST SP 800-90B checks passed, and `artifacts/hw_fleet/batch_a_allowlist.json` now contains the verified `merkle_root_hex` + `pubhwbatch_action`.
- Exit `5`: At least one stick has an all-zero `0xF9` certificate (`blank_batch_b_count >= 1`). Inspect the `"blank_devices"` array in the JSON output to see the exact port and `serial_number`.

### Workflow B: Testing Sticks One-by-One in a Single USB Port

Repeat Steps 1–2 for each physical `QCicada` stick in the box:

1. Start the waiter and plug in the next `QCicada` stick:

```bash
python scripts/qcicada_usb_wait_and_verify.py \
  --wait-for-device \
  --timeout-sec 120 \
  --poll-ms 500 \
  --json
```

2. Once `"state": "DEVICE_READY_WAITING"` is returned, verify the stick's hardware key, live `0x51` P-256 signatures, and NIST SP 800-90B quality, appending it into `batch_a_allowlist.json`:

```bash
python scripts/qcicada_usb_wait_and_verify.py \
  --verify-device \
  --expect-has-key \
  --sample-bytes 1024 \
  --batch-id 101 \
  --append-allowlist artifacts/hw_fleet/batch_a_allowlist.json \
  --json
```

3. Unplug the verified stick, label it `Batch-A Verified`, and repeat from Step 1 for the next stick.

4. After the final stick is tested, audit and seal the complete accumulated `Batch-A` allowlist (verifies zero duplicate serials, zero duplicate P-256 public keys, valid on-curve `PUB_R1_` keys, and every leaf's sorted-pair SHA-256 Merkle proof against `qrandom_paradice` mirror):

```bash
python scripts/qcicada_usb_wait_and_verify.py \
  --audit-allowlist artifacts/hw_fleet/batch_a_allowlist.json \
  --batch-id 101 \
  --json
```

## Mandatory Post-Deploy Verification

An agent MUST NOT declare the `QCicada` fleet key audit complete until the fleet verification command exits `0` with `"passed": true`, `"all_devices_have_keys": true`, and `"blank_batch_b_count": 0`:

```bash
python scripts/qcicada_usb_wait_and_verify.py \
  --scan-all \
  --expect-all-keyed \
  --sample-bytes 1024 \
  --json
```

*(Or `--audit-allowlist artifacts/hw_fleet/batch_a_allowlist.json --batch-id 101 --json` exiting `0` with `"passed": true` when auditing sticks sequentially on a single USB port.)*

After `quant.random::pubhwbatch` and generator enrollment are submitted on-chain, also run `agent_skills/scripts/sp8de_deploy_verify.py --role generator --rpc-url https://rpc.testnet.sp8de.com --account <12char_account> --cert-payload-hex <144_hex> --json` to confirm end-to-end chain finality and generator health.
