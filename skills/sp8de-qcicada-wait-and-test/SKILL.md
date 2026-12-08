---
name: sp8de-qcicada-wait-and-test
version: "1.0.0"
description: Wait for a physical qrng.xyz QCicada USB stick to connect and enter READY waiting state, then run read-only Crypta Labs v1.8 hardware key, P-256 0x51 signature, and NIST SP 800-90B health verification with zero OTP writes.
role: qcicada_tester
triggers:
  - "wait for QCicada USB device"
  - "test if QCicada stick is waiting and working"
  - "verify connected QCicada USB hardware"
  - "run read-only QCicada 0x51 signed read test"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python scripts/qcicada_usb_wait_and_verify.py --verify-device --expect-has-key --sample-bytes 1024 --json"
---

# SP8DE `qrng.xyz` QCicada Read-Only USB Waiter & Live Hardware Verifier (`sp8de-qcicada-wait-and-test`)

Wait for a physical `qrng.xyz` (`QCicada`) photonic quantum entropy USB stick to be plugged in and reach `DEVICE_READY_WAITING` state, then execute a strictly read-only 6-gate Crypta Labs v1.8 hardware verification (`0x0B` identity, `0xF9`/`0xF7` OTP key presence, `0x07`/`0x01` SHA-256 conditioning & health status, dual anti-replay `0x51` P-256 signed quantum reads, and inline NIST SP 800-90B health checks) while physically blocking all `0xF0..0xF4` OTP write opcodes.

## Trigger Conditions

Activate this skill whenever an operator asks to:
- Wait until a `QCicada` USB stick is plugged in and confirm the device is awake, unblocked, and waiting (`DEVICE_READY_WAITING`) on Linux (`/dev/ttyACM*`, `/dev/ttyUSB*`) or Windows (`COM*`).
- Diagnose why a newly inserted `QCicada` USB stick is not responding (`PERMISSION_DENIED_DIALOUT`, `PORT_BUSY_OR_LOCKED` / `ModemManager`, or `STARTUP_TEST_IN_PROGRESS`).
- Test a connected `QCicada` USB stick in strictly read-only mode to confirm it possesses a locked internal NIST P-256 key (`PUB_R1_`), signs live 256-bit quantum frames (`0x51`), and passes NIST SP 800-90B health gates before generator enrollment.

## Role Card

- **Role:** `qcicada_tester` (Read-Only Physical `QCicada` USB Readiness & Cryptographic Hardware Verifier)
- **Hardware Required:** Physical `qrng.xyz` `QCicada` USB stick connected via Linux (`/dev/ttyACM0`, `/dev/ttyUSB0`) or Windows (`COM1..COM9`, `\\.\COM10+`); `1,000,000` baud 8N1 CDC-ACM / USB-Serial transport
- **Wire Opcodes Permitted (Read-Only Guard):** `0x01` (`GET_STATUS`), `0x04` (`START` volatile stream if stopped), `0x07` (`GET_CONFIG`), `0x09` (`GET_STATISTICS`), `0x0B` (`INFO`), `0x51` (`SIGNED_READ`), `0xF7` (`GET_DEV_AUTH_PUBKEY`), `0xF9` (`GET_DEV_CERTIFICATE`). All `0xF0..0xF4` OTP write opcodes are blocked in software before touching the serial wire.
- **Quality & Economics Context:** Enforces `postprocess == 0` (SHA-256 conditioning), `generate_on_error == 0`, zero voltage/NIST alarms, and inline NIST SP 800-90B health pass (`shannon_bits_per_byte >= 7.0`). Verified sticks enroll into `quant.random`, where consumers pay using **prepaid non-transferable utility credits** with **stable utility pricing**.

## Zero-Key-Visibility Safety Contract

1. **Zero Private Key Exposure (`HR-01`):** The internal NIST P-256 private key inside `QCicada` silicon is non-exportable. Only public silicon metadata (`serial_number`, `canonical_hw_id`, `PUB_R1_` public key, 64B `0xF9` certificate, and 32B `0x51` signed entropy frames) is read. `SecretFirewall` scans CLI arguments and exits `30` on any secret pattern.
2. **Zero OTP Fuse Writes (`OtpAlreadyLocked` & `ReadOnlySerialTransportGuard`):** `scripts/qcicada_usb_wait_and_verify.py` wraps every serial port in `ReadOnlySerialTransportGuard`, guaranteeing zero `0xF0..0xF4` OTP programming frames (`SET_AUTH`, `SET_ENC`, `SET_SERIAL`, `SET_HW_REV`, `SET_PROTOCOL_CA`) can ever be transmitted during waiting or testing.
3. **Offline / HTTPS SHA-256 Integrity (`HR-02`):** Zero pipe-to-shell commands and zero plaintext `http://` downloads. Any host udev or vendor `.deb` setup verifies SHA-256 digests against `launcher/vendor/SHA256SUMS`.
4. **Least-Privilege Host & RPC Hardening (`VULN-01`, `VULN-03`):** Zero `shell=True` subprocess calls. Any co-located SP8DE node MUST keep `eosio::producer_api_plugin` disabled and RPC (`127.0.0.1:8888`) / SHiP (`127.0.0.1:8080`) bound to loopback.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Linux `udev` / `dialout` Readiness, if on Linux):** Before plugging in the stick on a fresh Ubuntu host, if `--wait-for-device` reports `PERMISSION_DENIED_DIALOUT` or `PORT_BUSY_OR_LOCKED`, pause and ask the human operator to grant `dialout` access or stop `ModemManager` in their own terminal.
- **HITL Checkpoint #2 (Physical USB Insertion):** Start `--wait-for-device` first (or ask the operator to insert the `QCicada` USB stick) and wait for `"state": "DEVICE_READY_WAITING"` before running the 6-gate verification.
- **HITL Checkpoint #3 (Blank Stick Quarantine Alert):** If `--verify-device --expect-has-key` exits with code `5` (`BLANK_DEVICE_NO_HARDWARE_KEY`), STOP immediately and alert the human operator that this stick has an all-zero `0xF9` certificate (`Batch-B` blank) — never attempt OTP burning (`0xF4`) without explicit offline operator station approval.

## Step-by-Step Deployment Commands

### 1. Run Offline Self-Test First (Zero Hardware Needed)

Confirm the local Python environment, P-256 ECDSA verifier, NIST SP 800-90B gate, and `ReadOnlySerialTransportGuard` pass deterministically:

```bash
python scripts/qcicada_usb_wait_and_verify.py --self-test --json
```

### 2. Wait for the `QCicada` USB Stick to Enter `DEVICE_READY_WAITING` State

Run the hot-plug waiter before or after inserting the USB stick (polls `/dev/ttyACM*`, `/dev/ttyUSB*`, and Windows `COM*` every `500 ms` until power-on startup self-tests finish):

```bash
python scripts/qcicada_usb_wait_and_verify.py \
  --wait-for-device \
  --timeout-sec 120 \
  --poll-ms 500 \
  --json
```

*(To target a specific serial endpoint, add `--device /dev/ttyACM0` on Linux or `--device COM3` on Windows; for an instant non-blocking check, pass `--timeout-sec 0`.)*

Interpret the `"state"` field in the JSON response:
- `"DEVICE_READY_WAITING"`: Stick answered `0x0B` (`CICADA-QRNG`) and `0x01` (`startup_test_in_progress == 0`), zero health/voltage alarms, ready for full verification.
- `"STARTUP_TEST_IN_PROGRESS"`: Stick is powered on and finishing internal power-up health checks (waiter continues polling automatically until ready).
- `"PERMISSION_DENIED_DIALOUT"`: Linux user lacks serial permissions. Ask operator to install `99-sp8de-qcicada.rules` or run `sudo usermod -aG dialout $USER` and re-login.
- `"PORT_BUSY_OR_LOCKED"`: Another process (`ModemManager` or running `sp8de-generator.service`) holds the serial lock. Ask operator to run `sudo systemctl stop ModemManager` (or stop `sp8de-generator` during direct hardware diagnostics).

### 3. Execute Full 6-Gate Read-Only Hardware & Key Verification

Once `"state": "DEVICE_READY_WAITING"` is confirmed, run the 6-gate live hardware test enforcing hardware key presence (`--expect-has-key`):

```bash
python scripts/qcicada_usb_wait_and_verify.py \
  --verify-device \
  --expect-has-key \
  --sample-bytes 1024 \
  --json
```

*(Optionally pass `--device /dev/ttyACM0` and `--append-allowlist artifacts/hw_fleet/batch_a_allowlist.json --batch-id 101` to record the verified stick into the Tier-1 `Batch-A` Merkle allowlist.)*

What the 6 gates prove:
1. **Gate 1 (`silicon_info`):** Reads `0x0B` (`serial_number`, `device_serial`, `canonical_hw_id`, `hw_major >= 1` `SEC-07`).
2. **Gate 2 (`hardware_key_presence`):** Reads `0xF9` `DEV_CERTIFICATE` (non-zero 64B = OTP locked `Batch-A`) and `0xF7` `DEV_AUTH_PUBKEY` (valid on-curve NIST P-256 `PUB_R1_`). Fails closed with exit code `5` if blank!
3. **Gate 3 (`config_and_health`):** Verifies `0x07` `postprocess == 0` (SHA-256 conditioning enabled), `generate_on_error == 0`, and `0x01` zero voltage/RCT/APT/bitcount alarms.
4. **Gate 4 (`signed_quantum_reads`):** Streams `>= 32` signed `32-byte` (`256-bit`) quantum frames via `0x51`, proving anti-replay uniqueness (`frame_0 != frame_1`) and `100%` valid P-256 ECDSA signatures under the stick's silicon `PUB_R1_` public key.
5. **Gate 5 (`nist_sp800_90b`):** Runs Repetition Count Test (RCT), Adaptive Proportion Test (APT), and Shannon entropy (`>= 7.0` bits/byte) across the live `1,024-byte` (`8,192-bit`) sample.
6. **Gate 6 (`read_only_wire_audit`):** Confirms `otp_write_attempts == 0` across the entire session.

## Mandatory Post-Deploy Verification

An agent MUST NOT declare the `QCicada` stick verified and ready until this command exits `0` with `"passed": true` and `"has_hardware_key": true`:

```bash
python scripts/qcicada_usb_wait_and_verify.py \
  --verify-device \
  --expect-has-key \
  --sample-bytes 1024 \
  --json
```

When transitioning from standalone USB hardware testing to live on-chain generator deployment, also run the post-deploy chain & `<HBBI` verifier (`agent_skills/scripts/sp8de_deploy_verify.py --role generator --rpc-url https://rpc.testnet.sp8de.com --account <12char_account> --cert-payload-hex <144_hex> --json`) and confirm `"passed": true`.
