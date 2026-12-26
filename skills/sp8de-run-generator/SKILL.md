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
            ├─ submitbatch → qrandom.para::randpool     (consumer entropy lane)
            └─ committicket/revealticket → qrandom.para (beacon pipeline lane)
```

The stick proves hardware identity (signed frames / merkle leaf); the
**host enclave key is the on-chain submission signer**; the EOSIO account
active key authorizes the transaction envelope. These are three separate
keys. Explain this before starting — it prevents the #1 support confusion.

## THE SINGLE-OWNER INVARIANT — read before touching anything

**Exactly one process may ever own the serial port and the seq_num sequence
of a generator account.** This is not a preference — it is a correctness
invariant whose violation cost the network days of degraded throughput:

- `committicket` and `submitbatch` share one strictly-monotonic `seq_num`
  sequence per chip, tracked on-chain in `generators.last_seq_num`. Two
  concurrent processes WILL collide on sequence numbers.
- Worse, two processes interleaving reads **and writes** on one serial port
  corrupt each other's frames mid-stream — observed in production as sporadic
  `0x51` signed-read error bursts (`0x0E`, `0x87` responses) that degrade
  throughput for days while looking like hardware flakiness.
- This actually happened: a legacy systemd streamer (`qrng_streamer.py`)
  left running beside the merged daemon on one host. Both "worked" —
  neither crashed — while silently corrupting the stream. The tell was in
  the error statistics, not in any process state.

**Therefore:** before starting any streaming software, audit the host for
other processes or systemd units touching the same device or account
(`systemctl list-units | grep -i qrng`, `lsof /dev/ttyUSB*`). Retire or
disable anything you find. The merged daemon exists precisely because the
two lanes must live in one process — do not un-merge them.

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

1. Open `https://faucet-testnet.sp8de.com` and complete the PoW-18 faucet
   flow in the user's browser.
2. If the faucet flow displays keys, they are for the user only. Import them
   into a LOCAL `keosd`/wallet on the user's machine — never paste them into
   chat or send them to operators.
3. Use a 12-character EOSIO account name matching `[a-z1-5]{12}`.
4. The testnet generator requirement is approximately `100,000.0000 SPX`;
   the faucet validator/generator grant is intended to cover this.
5. SPX balance is on `eosio.token` (not `quant.token`). Verify with:

```bash
curl -s -X POST https://rpc-testnet.sp8de.com/v1/chain/get_currency_balance \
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

Base URL: `https://devreg-testnet.sp8de.com`.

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
curl -s -X POST https://rpc-testnet.sp8de.com/v1/chain/get_table_rows \
  -H 'Content-Type: application/json' \
  -d '{"json":true,"code":"qrandom.para","scope":"qrandom.para","table":"generators","lower_bound":"<account>","upper_bound":"<account>","limit":1}'
```

Pass criteria: row exists, `owner` is the account, and `device_pubkey` is the
local enclave `PUB_R1_...` — not the stick public key.

## Phase 6 — Stream entropy (pool lane AND ticket lane, one process)

Reference implementation: **`infra/qrn_engine/merged_qrng_daemon.py`** — the
production merged daemon. One process owns the serial port and services both
lanes from a single read loop:

- **pool lane** — `submitbatch` entropy frames into `randpool` (the consumer
  entropy supply)
- **ticket lane** — `committicket`/`revealticket` photonic frames into the
  beacon pipeline (the verifiable-randomness beacon supply, CTX-V2 scheme)

> **Legacy hazard:** `infra/testnet/qrng_streamer.py` still exists in the repo
> and in older tutorials. It is the pre-ticket-era, pool-only streamer.
> Running it means (a) your entropy never enters beacons, and (b) if anything
> else ever touches the same stick or account, you have built the dual-owner
> collision topology described above. Do not deploy it; treat it as
> reference material for the digest construction only.

For each batch the daemon reads signed frames, builds the canonical digest,
and signs it with the local enclave key:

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

- **Preferred:** the merged daemon's direct-RPC backend — pure-python signing,
  no cleos/keosd attack surface on the generator host at all. The account key
  is a WIF file local to the machine, held in memory only.
- **Alternative:** local Antelope Spring `cleos` + local loopback `keosd`,
  pushing to `https://rpc-testnet.sp8de.com` (`direct-cleos` mode). The
  account key stays inside the user's wallet.
- Old EOSIO 2.1-era cleos may fail to encode `SIG_R1_`; upgrade to Spring
  1.0.x or use the queue bridge.

`seq_num` must strictly increase **across both lanes** — they share one
sequence. On restart, query the chain `generators` row for `last_seq_num`
and resume above it (the merged daemon does this itself; if you build on the
legacy streamer for any reason, this resume logic is on you).

Verify on-chain:

```bash
curl -s -X POST https://rpc-testnet.sp8de.com/v1/chain/get_table_rows \
  -H 'Content-Type: application/json' \
  -d '{"json":true,"code":"qrandom.para","scope":"qrandom.para","table":"generators","lower_bound":"<account>","upper_bound":"<account>","limit":1}'

curl -s -X POST https://rpc-testnet.sp8de.com/v1/chain/get_table_rows \
  -H 'Content-Type: application/json' \
  -d '{"json":true,"code":"qrandom.para","scope":"qrandom.para","table":"randpool","limit":5,"reverse":true}'
```

Pass criteria: `last_seq_num` climbs, `lifetime_accepted` /
`accepted_in_epoch` rise, `quality_raw_bps` is high (typically 10000), and
`quarantined` remains `0`.

**Ticket-lane verification** (the merged daemon only): query the `tickets`
table — your account should appear as `generator_account` on rows that
progress `PENDING_VERIFY → COMMITTED → REVEALED` within a minute or so, and
your ticket ids should appear in `beacons.ticket_ids` as the crank draws:

```bash
curl -s -X POST https://rpc-testnet.sp8de.com/v1/chain/get_table_rows \
  -H 'Content-Type: application/json' \
  -d '{"json":true,"code":"qrandom.para","scope":"qrandom.para","table":"tickets","limit":10,"reverse":true}'
```

A small number of PENDING_VERIFY tickets expiring during guardian-fleet
restarts is normal-by-design (10 s ack window); persistent zero REVEALED
tickets is not — report it.

## Phase 7 — Persist (production hygiene)

- Run the merged daemon under a user systemd unit or equivalent service
  manager (`Restart=always`) — and make sure it is the ONLY unit referencing
  the stick or account. `Restart=always` on a forgotten legacy unit is
  exactly how the dual-owner collision came back after every manual kill.
- Use a stable udev/by-id path for the stick so re-plugs do not change the
  device node.
- Alert if `last_seq_num` stalls for more than 5 minutes — but verify chain
  truth, not process liveness: a running process means nothing, a climbing
  on-chain sequence means everything.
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
| `seq_num` errors | Must strictly increase **across both lanes**; resync from `last_seq_num` on restart. Recurring collisions after correct resume = a second process is live — hunt it down |
| Sporadic `0x51` signed-read error bursts (`0x0E`/`0x87`) with a healthy-looking stick | **Prime suspect: serial-port contention** — a second process interleaving on the same device. Audit systemd units and running processes before blaming hardware; this failure mode degraded a production stick for days while looking like flakiness |
| `device_pubkey` mismatch | Registration used stick pubkey instead of host enclave pubkey; operators must re-register correctly |
| Entropy not in `randpool` | Contract account is `qrandom.para` (NOT `quant.random`) — verify table names |
| Tickets stuck PENDING_VERIFY | Guardian ack window is 10 s; tickets committed while the guardian fleet restarts expire by design. If ALL tickets stick (not a few), report it — that is a fleet incident, not your fault |
