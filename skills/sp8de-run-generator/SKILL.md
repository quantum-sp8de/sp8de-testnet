---
name: sp8de-run-generator
description: Register and stream a QCicada USB quantum-entropy generator on the SP8DE Savanna testnet — device probe, factory allowlist request, DevReg enrollment, local enclave key generation, on-chain reggenerator, and live entropy streaming to qrandom.para. Load when a user has a QCicada stick and wants to become a QRNG generator.
---

# SP8DE Testnet — Run a QCicada QRNG Generator

Contributes live quantum entropy to `qrandom.para::randpool` on the public
testnet. Requires a **physical QCicada USB device**.

Prerequisite skill: `sp8de-join-testnet` (custody rules are absolute here —
the stick's keys can never leave the device, and the host enclave key is
generated locally and never exported).

## Current onboarding status — read first

Generator onboarding is **operator-assisted** on the public testnet. It is
not yet anonymous self-service:

- Operators must add the device public key/serial to the DevReg factory
  allowlist.
- Batch-A sticks use firmware that cannot sign arbitrary challenge digests;
  hardened DevReg currently requires an operator co-attestation step.
- `qrandom.para::reggenerator` is currently pushed by operators because it
  requires the testnet admin authority.
- Do **not** use the `/api/devreg/bind-account` `reggenerator_action` as-is:
  it historically references the stick public key, while `submitbatch` must
  be signed by the separate host enclave public key.

The user never sends private keys at any step. Only serials, public keys,
certificates, signatures, account names, and public entropy frames cross the
boundary.

## Architecture the user must understand first

```text
QCicada stick (USB serial)
  └─ firmware 0x51/0x52: signed quantum-entropy reads (device key is
     OTP-locked, NON-exportable, cannot sign arbitrary digests)
       └─ host enclave key (P-256, generated + stored ONLY on the user's
          machine — this is the on-chain device_pubkey)
            └─ submitbatch → qrandom.para::randpool
```

The stick proves hardware identity (signed frames / merkle leaf); the
**host enclave key is the on-chain submission signer**; the EOSIO account
active key authorizes the transaction envelope. These are three separate
keys. Explain this before starting — it prevents the #1 support confusion.

## Phase 1 — Probe the device (all local)

Linux:

```bash
lsusb | grep -i qcicada; ls /dev/ttyUSB* 2>/dev/null
```

If the user has repo/client access, run the read-only probe:

```bash
PYTHONPATH=$PWD:$PWD/code python3 scripts/qcicada_usb_wait_and_verify.py \
  --verify-device --expect-has-key --sample-bytes 1024 --batch-id 0 --json
```

If they do not have the client bundle, provide the sanitized public packet
or route them to the operators; do not send internal repo archives.

Record from the probe output:

| Field | Example | Notes |
|---|---|---|
| firmware serial | `QC0000000554` | some firmware prints QC + 10 digits |
| canonical serial | `QC00000554` | canonical form is `QC` + 8 digits: `f"QC{serial_int:08d}"` |
| `hw_id` | `CICADA-QRNG-1.1` | hardware revision/batch id |
| `raw_pubkey_hex` | 128 hex chars | device public key — PUBLIC, safe to share |
| batch/tier | Batch-A or Batch-B | determines enrollment path |

Serial canonicalization is mandatory. Example: firmware `QC0000000554`
canonicalizes to `QC00000554`. A wrong serial format can produce a DevReg
`403 not in factory allowlist` even when the device is allowlisted.

**Batch-B blank sticks** additionally need operator OTP burn/provisioning.
That is operator-assisted; route accordingly.

## Phase 2 — Account + testnet SPX

1. Open `https://faucet.testnet.sp8de.com` and complete the PoW-18 faucet
   flow in the user's browser.
2. If the faucet flow displays keys, they are for the user only. Import them
   into a LOCAL `keosd`/wallet on the user's machine — never paste them into
   chat or send them to operators.
3. Use a 12-character EOSIO account name matching `[a-z1-5]{12}`.
4. The testnet generator requirement is approximately `100,000.0000 SPX`;
   the faucet validator/generator grant is intended to cover this.
5. SPX balance is on `eosio.token` (not `quant.token`). Verify with:

```bash
curl -s -X POST https://rpc.testnet.sp8de.com/v1/chain/get_currency_balance \
  -H 'Content-Type: application/json' \
  -d '{"account":"<account>","code":"eosio.token","symbol":"SPX"}'
```

## Phase 3 — Request factory allowlisting (assisted, one-time)

Send the operators **only public data**:

```text
canonical_serial: QC00000554
firmware_serial:  QC0000000554   # if different, include for debugging
hw_id:            CICADA-QRNG-1.1
raw_pubkey_hex:   <128-hex device public key>
account:          <12-char generator account, if already created>
```

Operators update the live DevReg factory allowlist and confirm when the
device can enroll. For Batch-A sticks they also coordinate the required
operator co-attestation voucher. Never send any private key, wallet password,
enclave PEM, or owner key with this request.

## Phase 4 — DevReg enrollment (operator-coordinated)

Base URL: `https://devreg.testnet.sp8de.com`.

Valid enrollment routes are `POST /api/devreg/challenge` and
`POST /api/devreg/register` (the unprefixed `/challenge` and `/register`
forms are equivalent). `GET /` returning `{"error":"not_found"}` is normal.
There is no `/api/devices/register` route and no `/api/devreg/enroll` route.

The enrollment flow is:

1. `POST /api/devreg/challenge` with JSON body `{"serial_number":"QC########"}`.
2. Read a live device-signed `0x51` entropy frame locally.
3. Canonicalize the frame signature to low-S before submitting it.
4. `POST /api/devreg/register` with serial, hw_id, device public key,
   challenge id/proof, and — for hardened Batch-A enrollment — the operator
   co-attestation voucher arranged by the operators.
5. DevReg returns a CA-signed device certificate plus public keys only. It
   must never return private key material.

If repo/client access is available, the reference client is
`infra/testnet/enroll_qcicada.py`. It canonicalizes serials and low-S
signatures. Because the operator co-attestation key is operator custody,
external users should run enrollment only with the exact assisted flow the
operators provide.

## Phase 5 — Local enclave key + on-chain registration

1. **On the user's machine**, generate the enclave P-256 keypair. Persist it
   as `enclave_key.pem` mode `0600`. Never print or transmit the private key.
   The public packet includes `generate_enclave_key.py`, which writes the PEM
   locally and prints only the public key forms.
2. Send operators only:
   - generator account name
   - enclave public key (`PUB_R1_...`)
   - canonical device serial
3. Operators push `qrandom.para::reggenerator` using the **host enclave
   public key** as `device_pubkey`.
4. If the loopback bridge is used for site/extension proofs, start it with
   the persisted PEM so the same `PUB_R1_...` survives restarts:

```bash
python3 infra/hw_daemon/sp8de_hw_bridge.py \
  --owner-account <account> \
  --serial <device_serial_int> \
  --qcicada-device <COMx-or-/dev/ttyUSBx> \
  --enclave-key-file enclave_key.pem
```

5. Verify registration:

```bash
curl -s -X POST https://rpc.testnet.sp8de.com/v1/chain/get_table_rows \
  -H 'Content-Type: application/json' \
  -d '{"json":true,"code":"qrandom.para","scope":"qrandom.para","table":"generators","lower_bound":"<account>","upper_bound":"<account>","limit":1}'
```

Pass criteria: row exists, `owner` is the account, and `device_pubkey` is the
local enclave `PUB_R1_...` — not the stick public key.

## Phase 6 — Stream entropy

Reference implementation: `infra/testnet/qrng_streamer.py` when repo/client
access is available. It reads signed frames, builds the canonical digest, and
signs it with the local enclave key:

```text
digest = SHA256(
  "SP8DE_QCICADA_SUBMISSION_V1"
  || little-endian uint64 seq_num
  || little-endian uint32 value_count
  || little-endian uint16 values[16]
  || SHA256(frame_32b || device_sig_64b)
)
```

Then it submits `qrandom.para::submitbatch` with:

```json
{
  "generator": "<account>",
  "seq_num": 1,
  "values": [0, 0],
  "frame_digest": "<sha256 hex>",
  "hw_sig_r1": "SIG_R1_..."
}
```

Transport options:

- **Preferred:** local Antelope Spring `cleos` + local loopback `keosd`,
  pushing to `https://rpc.testnet.sp8de.com` (`direct-cleos` mode). The
  account key stays inside the user's wallet.
- **Alternative:** write signed public action JSONL locally and push it from
  a synced node the user controls. Do not use or disclose operator-internal
  VM/IAP bridge details.
- Old EOSIO 2.1-era cleos may fail to encode `SIG_R1_`; upgrade to Spring
  1.0.x or use the queue bridge.

`seq_num` must strictly increase. On restart, query the chain `generators`
row for `last_seq_num` and resume above it.

Verify on-chain:

```bash
curl -s -X POST https://rpc.testnet.sp8de.com/v1/chain/get_table_rows \
  -H 'Content-Type: application/json' \
  -d '{"json":true,"code":"qrandom.para","scope":"qrandom.para","table":"generators","lower_bound":"<account>","upper_bound":"<account>","limit":1}'

curl -s -X POST https://rpc.testnet.sp8de.com/v1/chain/get_table_rows \
  -H 'Content-Type: application/json' \
  -d '{"json":true,"code":"qrandom.para","scope":"qrandom.para","table":"randpool","limit":5,"reverse":true}'
```

Pass criteria: `last_seq_num` climbs, `lifetime_accepted` /
`accepted_in_epoch` rise, `quality_raw_bps` is high (typically 10000), and
`quarantined` remains `0`.

## Phase 7 — Persist (production hygiene)

- Run the streamer under a user systemd unit or equivalent service manager
  (`Restart=always`).
- Use a stable udev/by-id path for the stick so re-plugs do not change the
  device node.
- Alert if `last_seq_num` stalls for more than 5 minutes.
- Keep generator intervals reasonable; the on-chain randpool is bounded and
  can fill if there is no consumer demand.

## Key-custody checklist (verify with the user at the end)

- [ ] Stick OTP still locked; no key material was ever readable
- [ ] `enclave_key.pem` is mode `0600`, on the user machine only, never transmitted
- [ ] Faucet/devreg/eosio keys generated client-side; never pasted to operators or agents
- [ ] Only pubkeys/serials/certs/signatures crossed the boundary
- [ ] On-chain `generators.device_pubkey` == local enclave pubkey (verify on-chain)

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Probe fails / no device | USB permissions (`dialout` group), wrong `/dev/ttyUSB*`/`COM*`, hub power |
| `OtpAlreadyLockedError` | Batch-A stick — correct, key is sealed; do NOT attempt OTP burn |
| DevReg `403 not in factory allowlist` | Allowlist pending, wrong public key, or non-canonical serial format |
| DevReg `{"error":"not_found"}` | Wrong path/method: use POST `/api/devreg/challenge` or `/api/devreg/register`; no `/api/devices/register` or `/api/devreg/enroll` exists |
| DevReg `401` / invalid QC51 | Missing low-S canonicalization or missing operator co-attestation voucher |
| `submitbatch` rejected `sig` | Old cleos cannot encode `SIG_R1_`; use Spring cleos or queue bridge |
| `seq_num` errors | Must strictly increase; resync from `last_seq_num` on restart |
| `device_pubkey` mismatch | Registration used stick pubkey instead of host enclave pubkey; operators must re-register correctly |
| Entropy not in `randpool` | Contract account is `qrandom.para` (NOT `quant.random`) — verify table names |
