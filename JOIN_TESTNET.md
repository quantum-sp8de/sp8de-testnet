# SP8DE Savanna Testnet — External Joiner Guide
> **REBIRTH REVISION (2026-12-17):** chain reborn post-quantum-from-genesis — id `225325e62dbf0a96…` (endpoints in this guide already updated). Two load-bearing facts: **stock Spring nodeos cannot sync this chain** — use the quantelope docker image from `node-bundle/`; and DevReg is **not yet redeployed** — the generator-enrollment path below is accurate but unavailable until it lands. Node-running and randomness-consuming are fully live.



How to connect your own Linux machine to the public SP8DE testnet — either as a
**chain node** (sync/validate) or as a **QRNG generator** (QCicada entropy
hardware). Covers key custody, enrollment, and streaming.

---

## 0. Non-negotiable key-custody rules

| Secret | Where it lives | Who may see it |
|---|---|---|
| Your EOSIO account private key | **Your machine only** (keosd wallet / signer ini) | Nobody — not us, not other joiners |
| Your QCicada stick private key | **Inside the USB device** (OTP-locked after enrollment) | Nobody — it never leaves the silicon |
| Your generator enclave P-256 key | **Your machine only** (`enclave_key.pem`, mode 600) | Nobody — it signs submissions locally |
| Producer private key (validators) | **Your machine only** | Nobody |
| SP8DE DevReg CA private key | Sealed envelope on the testnet VM (Argon2id + AES-256-GCM) | Nobody — unwrapped only inside the devreg container at runtime |

**We will never ask for your private keys.** Enrollment uses only *public* keys
and *signatures* — everything we receive is either public data or a proof that
you control a key without revealing it.

---

## 1. Network endpoints

| Endpoint | URL / address | Purpose |
|---|---|---|
| Chain RPC | <https://rpc-testnet.sp8de.com> | `/v1/chain/*` queries, tx push |
| WebSocket (SHiP) | `wss://ws.testnet.sp8de.com` | live block/trace stream |
| P2P | `p2p-testnet.sp8de.com:9876` | Antelope peer protocol (open to world) |
| Explorer | <https://explorer.testnet.sp8de.com> | blocks, accounts, QRN pool, migration |
| DevReg | <https://devreg-testnet.sp8de.com> | device enrollment CA (`/api/devreg/*`) |
| Faucet | <https://faucet-testnet.sp8de.com> | testnet SPX/QRNG drip |
| App | <https://app.testnet.sp8de.com> | 5-game frontend (`/colosseum`, `/arcade`, `/build`, `/apk`, `/pqc`, `/studio`) |
| Chain ID | `225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296` | — |

> **CLI & Client Tooling (`v2.4.0`):** Use `./sp8de` (Linux/macOS) or `.\launcher\sp8de.cmd` (Windows) for read-only `doctor`, `hw status`, `hw test`, and `chain status` checks (`docs/CLI_REFERENCE.md`), Android Casino APK `v2.4.0` (`/apk`), and SP8DE Studio VSIX `v0.8.0` (`ide/vscode-sp8de-agent/sp8de-agent-0.8.0.vsix`). Note: external pre-mainnet audit `C-07` remains `OPEN — NOT YET COMPLETED`.

---

## 2. PATH A — Run a chain node (sync / validate)

### 2a. Sync-only node (no block production)

**Prerequisite — `nodeos`:** you need Antelope **Spring 1.0.x** (`nodeos --version`
must print `v1.0.x`). Install the official `.deb` from
https://github.com/AntelopeIO/spring/releases or build from source. (Verify with
`nodeos --version` — anything <1.0, e.g. EOSIO 2.1, will not sync.)

**Get the bundle:** `sp8de-quantra-node-bundle.tar.gz` is published for joiners
by the operators — request it via `@qrng_devreg_bot` on Telegram, or pack it
yourself from the repo: `tar czf sp8de-quantra-node-bundle.tar.gz -C infra/boot external_nodes/`.

**Ready-made bundle (Linux, systemd):** `infra/boot/external_nodes/` contains a
complete observer-node deploy — `genesis.json`, `sp8de-sync-node.ini`
(p2p seed + loopback RPC + `chain_api`/`state_history` plugins), a
first-boot-aware `nodeos` wrapper, a hardened systemd unit, and an idempotent
`deploy_quantra_node.sh` installer that verifies `get_info` convergence.

```bash
tar xzf sp8de-quantra-node-bundle.tar.gz
cd external_nodes
sudo ./deploy_quantra_node.sh     # requires nodeos (Antelope Spring 1.0.x) installed
```

The node holds **no keys** — it cannot produce blocks or sign anything.

Manual alternative — any Linux box with `nodeos` + `keosd` (Antelope Spring 1.0.3 recommended):

```bash
# config.ini essentials
agent-name = "yournode"

p2p-listen-endpoint = 0.0.0.0:9876
p2p-peer-address = p2p-testnet.sp8de.com:9876

read-mode = "speculative"        # or "head" for full validation later
http-server-address = 127.0.0.1:8888

# genesis/spec: use the live chain — sync from peers; chain_id is above.
# Enable the same plugin set as the seed BPs (state_history for /v1/ship).
```

Verify:

```bash
cleos -u https://rpc-testnet.sp8de.com get info
# compare head_block_num with the seed — you should converge within minutes
```

### 2b. Become a block producer

The producer schedule is governed on-chain (`eosio` schedule table). To produce
you need:

1. An EOSIO account named ≤12 chars (create via faucet-assisted bootstrap or ask us)
2. A producer keypair **generated on your machine** — never sent to us
3. `regproducer` + schedule update signed by `eosio` — **contact the testnet
   operators**; this is a governance action we perform once your pubkey is
   submitted. You only ever submit your *public* producer key.

Until scheduled, your node still serves RPC/SHiP to the network as a read replica.

---

## 3. PATH B — Run a QCicada QRNG generator

Streams signed quantum entropy into `qrandom.para::randpool`. Proven live with
`QC0000000111` on the reference host.

### Requirements

- Linux x86_64, USB port, `dialout` group membership
- A QCicada stick (`/dev/ttyUSB*`) — Tier-1 (factory-locked) or Tier-2 (blank)
- EOSIO account with **≥ 100,000.0000 SPX** staked/held (faucet covers testnet)
- ~30 minutes

### Step 1 — Probe the device (on your machine)

```bash
cd ~/pokerg   # repo checkout (request access or use the public mirror)
PYTHONPATH=$PWD:$PWD/code python3 scripts/qcicada_usb_wait_and_verify.py \
    --verify-device --expect-has-key --sample-bytes 1024 --batch-id 0 --json
```

Save the JSON. You need: `serial_number`, `device_serial`, `raw_pubkey_hex`,
`hw_major`, `hw_minor`, `tier`.

### Step 2 — Request factory allowlisting (one-time, assisted)

Send the operators **only** these *public* values (never keys):

```
serial_number   = QC00000XXXX
device_serial   = <int>
raw_pubkey_hex  = <128 hex chars — the stick's PUBLIC key>
hw_id           = CICADA-QRNG-1.1
```

We add the entry to the DevReg factory allowlist and restart the service
(seconds of downtime). This is the only manual gate — it prevents anonymous
sybil device registration. Everything after this is self-service.

### Step 3 — Enroll via DevReg (self-service, keys stay home)

```bash
# 1) challenge
curl -s https://devreg-testnet.sp8de.com/api/devreg/challenge \
  -H 'Content-Type: application/json' \
  -d '{"serial_number":"QC00000XXXX"}'

# 2) device-signed possession proof (0x51 frame + sig, "QC51"-prefixed 100B)
#    -> POST /api/devreg/register  {serial_number, hw_id, device_public_key,
#                                   challenge_id, challenge_signature}
#    DevReg verifies the live QC51 signature + allowlist, then returns a
#    CA-signed device certificate. CA private key NEVER leaves the VM.

# 3) bind to your EOS account (requires >=100k SPX on-chain)
#    -> POST /api/devreg/bind-account
#    returns a ready `reggenerator` action (admin-signed)
```

The reference client is `infra/devreg/patched_quantra_reg.py` and
`scripts/provision_or_enroll_qcicada.py` — both run entirely on your machine.

### Step 4 — Generator enclave key (generated locally, never exported)

```python
# Generates P-256 keypair -> enclave_key.pem (mode 600). This key signs
# every submitbatch; it is the on-chain device_pubkey. It never leaves disk.
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
priv = ec.generate_private_key(ec.SECP256R1())
open("enclave_key.pem","wb").write(priv.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()))
# chmod 600 enclave_key.pem
# derive pub_r1 via infra.devreg.hsm_signer.eosio_r1_pubkey_from_raw64
```

### Step 5 — Register on-chain

`qrandom.para::reggenerator` requires `spade.admin` authority — **send us your
enclave `pub_r1` + account name** (public values only); we push the action.
Alternatively the `/bind-account` response already contains the action payload
for our ops team to submit. Your account key signs nothing here — the action
is admin-signed, binding *your pubkey* to *your account*.

### Step 6 — Stream entropy

`infra/testnet/qrng_streamer.py` (reference implementation, runs on the operator host; pairs with `infra/testnet/paradice_dealer_daemon.py` for 24/7 Crash/Blackjack/Poker dealer automation):

```
loop:
  frame, sig = stick.read_signed_32b()        # fresh quantum entropy (0x51)
  values = frame -> 16 x uint16
  digest = SHA256("SP8DE_QCICADA_SUBMISSION_V2" || chain_id || LE64(self) || LE64(generator) || LE64(chip_id) || LE64(seq) || LE32(n) || values || frame_digest)
  hw_sig_r1 = enclave_sign(digest)            # local enclave key
  -> submitbatch2 {generator, seq_num, values, qc51_frame_32b, qc51_stick_sig_r1, hw_sig_r1}
     signed by YOUR EOS account key (stays on your machine / your keosd)
```

Submission transport options:
- Your own `cleos` ≥ Antelope 2.x/Spring (handles `SIG_R1_` signatures) +
  your keosd wallet unlocked, pushing to `https://rpc-testnet.sp8de.com`
- Or queue actions to the operator bridge (reference: `vm_tx_pusher.sh`
  pattern — actions are public data; signing happens with your key only)

Verify on-chain:

```
cleos -u https://rpc-testnet.sp8de.com get table qrandom.para qrandom.para generators <your_account>
# last_seq_num climbs; randpool rows grow; explorer shows your generator
```

---

## 4. What the operators can and cannot see

| They see | They never see |
|---|---|
| Your pubkeys, serials, signatures | Private keys (yours or ours) |
| Entropy frames + frame digests | Sealed CA passphrase / unwrapped CA key |
| On-chain actions & balances | keystore material, wallet files |

All secrets stay in: your keosd wallet, your `enclave_key.pem` (600), the
stick's OTP, and our Argon2id-sealed CA envelope. No key material is ever
transmitted, logged, or escrowed.

---

## 5. Troubleshooting

| Symptom | Fix |
|---|---|
| `NXDOMAIN` on `*.testnet.sp8de.com` | Local DNS negative cache — `ipconfig /flushdns` or wait ~1h |
| `cleos: Bad Cast string_type to Object` | Your cleos is EOSIO 2.1-era — upgrade to Antelope/Spring cleos for `SIG_R1_` actions |
| `unregistered generator` on submitbatch | `reggenerator` not yet pushed — check `generators` table |
| `seq_num must be strictly monotonic` | Persist `last_seq_num`; never reuse seq numbers |
| `non-monotonic bind nonce` | bump `bind_nonce_seq` on re-enrollment |
| Device not found | `ls /dev/ttyUSB*`, `sudo usermod -aG dialout $USER`, replug |
| DevReg `Serial not in factory allowlist` | Step 2 whitelist pending — contact operators |
