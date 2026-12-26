# SP8DE Quantelope Catalysis (`Catalysis 1.0s`) Testnet — External Joiner Guide

> **LIVE DUAL-TOKEN + PQC TESTNET (`2026-12-26`):** `Quantelope Catalysis (Catalysis 1.0s)`
> (`0.5 s` blocks, `1.0 s` Dual-QC BLS12-381 finality, `chain_id = 225325e62dbf0a96…`).
> Every account is **hybrid K1 + ML-DSA-65** (`threshold-2`); stock Spring `nodeos`
> **cannot sync it** — sync nodes run `quantelope-node:v1.2.2-pqc` from the release page.
>
> **All core services are LIVE:** hybrid accounts & `4,SPAX`/`4,QRC` faucet, `p2p-testnet.sp8de.com:9876`
> public seed, `https://devreg-testnet.sp8de.com` `CA_V2` hardware enrollment, encrypted R-30
> ticket shelf (`0` pre-draw plaintext bits, `5× ML-KEM-768` shares), live `La Fortuna`
> Hourly/Daily/Weekly jackpots, `45/10/15/15/15` QRC waterfall settlement, and `spade.cert`
> CNSA 2.0 rolling keyrings.

How to connect to the public SP8DE testnet — as a **randomness consumer**,
a **chain sync node / validator**, a **QCicada QRNG generator**, or a **Threshold Guardian**.
Covers key custody, enrollment, and encrypted streaming.

---

## 0. Non-negotiable key-custody rules

| Secret | Where it lives | Who may see it |
|---|---|---|
| Your account private keys (K1 + ML-DSA seed) | **Your machine only** | Nobody — not us, not other joiners |
| Your QCicada stick private key | **Inside the USB device** (OTP-locked after enrollment) | Nobody — it never leaves the silicon |
| Your generator enclave P-256 key | **Your machine only** (`enclave_key.pem`, mode 600) | Nobody — it signs submissions locally |
| Producer private key (validators) | **Your machine only** | Nobody |
| SP8DE DevReg CA private key | Sealed envelope, operator side (Argon2id + AES-256-GCM) | Nobody — unwrapped only inside the devreg container at runtime |

**We will never ask for your private keys.** Enrollment uses only *public* keys
and *signatures* — everything we receive is either public data or a proof that
you control a key without revealing it.

---

## 1. Network endpoints

| Endpoint | URL / address | Status |
|---|---|---|
| Chain RPC | <https://rpc-testnet.sp8de.com> | **live** — `/v1/chain/*` queries, tx push |
| Faucet | <https://faucet-testnet.sp8de.com> | **live** — hybrid accounts + `4,SPAX` / `4,QRC` + starter prepaid non-transferable utility credits |
| Explorer | <https://explorer-testnet.sp8de.com> | **live** — blocks, encrypted ticket shelf, `La Fortuna` beacons & jackpots, tokenomics |
| App (Paradice) | <https://app.sp8de.com> | **live** — frontend incl. `/pqc/` CNSA 2.0 ratchet console & `/gen1-rails/` Taproot workbench |
| P2P seed | `p2p-testnet.sp8de.com:9876` | **live** — sync your own `quantelope-node:v1.2.2-pqc` node |
| DevReg | <https://devreg-testnet.sp8de.com> | **live** — hardened `CA_V2` hardware enrollment (`--hardened`) |
| Chain ID | `225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296` | — |

Notes:

- There is currently **no public SHiP/WebSocket endpoint**. The RPC covers
  queries; if your integration needs streaming, tell us — it shapes what we
  expose next.
- Set a normal `User-Agent` header in scripts (anything except the python-urllib
  default) — the edge firewall blocks empty/library-default agents.

---

## 2. Accounts — hybrid from birth

Every account carries **threshold-2 authority**: one classical K1 key and one
ML-DSA-65 key, *both required* for every transaction. There is no classical-only
path on this chain — even the system accounts are hybrid.

### Step 1 — K1 keypair (in the quantelope image)

```bash
docker run --rm --entrypoint cleos quantelope-node:v1.0.3-pqc create key --to-console
# Private key: 5K...  (or PVT_K1_...)   <- KEEP SECRET, save to a file, mode 600
# Public key:  EOS... (or PUB_K1_...)   <- this goes to the faucet
```

Run twice — you want separate **active** (hot) and **owner** (cold) keys.

### Step 2 — ML-DSA-65 keypairs

```bash
docker run --rm --user "$(id -u):$(id -g)" --network none \
    -v "$PWD:/out" --entrypoint python3 \
    quantelope-node:v1.0.3-pqc /out/mldsa_keygen.py myaccount
```

(`mldsa_keygen.py` is in `hybrid/` here and on the release page. `--network none`
is deliberate: key generation never needs a network. The script refuses to
overwrite existing seed files — re-running for the same name would destroy keys.)

Output: `mldsa_active_pubkey=PUB_MLDSA65_…` / `mldsa_owner_pubkey=PUB_MLDSA65_…`
plus two seed files (mode 600). **Back up the owner seed offline** — it is the
cold recovery key for the PQ half of your account.

### Step 3 — Faucet claim

Open <https://faucet-testnet.sp8de.com> — the form takes all four public keys
(K1 active/owner + ML-DSA active/owner) and solves a small Hashcash proof-of-work
in your browser. Roles:

| role | grant | purpose |
|---|---|---|
| player | 5,000 SPX | consume randomness, try games |
| bot | 5,000 SPX | automated agents |
| generator | 1,000,000 SPX | QCicada operators (meets the ≥100k enrollment stake) |
| validator | 1,000,000 SPX | block-producer candidates |

API equivalent: `GET /api/faucet/challenge` then `POST /api/faucet/create-account`
with `pow_nonce` (hex), both K1 pubkeys, both `mldsa_*_pubkey` fields and a role.
The PoW preimage is `SP8DE_FAUCET_POW_WORK_V1:<challenge>:<account>:<nonce_hex>`,
sha256, count leading zero bits (18 required).

---

## 3. Signing hybrid transactions

cleos inside the image signs classical-only — hybrid accounts need both halves
signed. Use `hybrid/hybrid_push_standalone.py` (stdlib-only, verified on-chain
2026-12-18). Full guide: `hybrid/README.md`.

```bash
docker run --rm \
  -v /path/to/staged-keys:/keys:ro \
  -v /path/to/hybrid_push_standalone.py:/opt/hybrid_push.py:ro \
  --entrypoint python3 quantelope-node:v1.0.3-pqc /opt/hybrid_push.py \
  --account myaccount --permission active \
  --wif-file /keys/active.wif \
  --pq-seed-file /keys/active.mldsa65.seed \
  --contract eosio.token --action transfer \
  --data-json '{"from":"myaccount","to":"friendacct1","quantity":"0.0001 SPX","memo":"hi"}' \
  --rpc https://rpc-testnet.sp8de.com
```

It is generic over **all** contracts/actions — cleos does ABI packing (public
data), both signatures are produced locally, keys never touch argv or the network.
This covers randomness purchases, contract interactions, everything an account does.

**Verify chain truth, not the printed txid** — a txid only proves speculative
execution. Check balances or table state after pushing.

---

## 4. PATH A — Consume quantum randomness

The complete purchase loop — escrow SPX, buy credits, draw values,
cryptographically verify chain-of-custody back to the hardware frames — is
packaged in `consumer/` with its own README. No node required, just HTTPS to
the public RPC.

```bash
cd consumer
pip install -r requirements.txt
python consume.py --help
```

For hybrid accounts (all accounts on this chain), signing goes through
`hybrid_push_standalone.py` — the consumer bundle's integrated hybrid path
is being rebuilt on top of it; until then, the standalone tool executes the
same contract actions (`transfer` memo `cred_escrow` → `buycred` → `buyrandom`)
with explicit control. The verifier `consumer/verify_beacons.py` needs no
signing at all and is the fastest proof that the chain is real: it recomputes
beacon digests from public table rows.

---

## 5. PATH B — Run a chain node or become an external Validator

**Prerequisite:** `quantelope-node:v1.2.2-pqc` — stock Spring will reject hybrid blocks.
Everything else is in `node-bundle/`: byte-exact `genesis.json`, sync-node
`config.ini` (pre-configured for `p2p-testnet.sp8de.com:9876`), and
`docker-compose.syncnode.yml`. See `node-bundle/README.md` for sync setup and
**`node-bundle/VALIDATOR_AND_GUARDIAN_ONBOARDING.md`** for full external Block Producer
and Threshold Guardian onboarding.

Hardware guidance (measured on the reborn chain, x86_64):

| resource | sync node | validator |
|---|---|---|
| RAM | 2 GB min, 4 GB comfortable | 4 GB min |
| disk | chain is young — a few GB today, growing **~2.5 GB/day** measured on the live hybrid chain (Dec 2026); budget 40+ GB | same |
| CPU | 2 cores | 4 cores preferred — ML-DSA verification is heavier than K1 |
| bandwidth | trivial at testnet rates | low-latency matters |

The node holds **no keys** in sync mode — it cannot produce blocks or sign anything.

### Becoming a block producer

The producer schedule is governed on-chain. You need a validator-role account,
a producer keypair generated on your machine, and a `regproducer` + schedule
update signed by `eosio` — a governance action the operators perform once your
*public* producer key is submitted. Note the honest current state: the validator
mesh is operator-internal today; the external-validator onboarding path (mesh
connectivity, not just keys) is being built out with the first joiners.

---

## 6. PATH C — Run a QCicada QRNG generator (Encrypted-Tickets-Only)

**Live now** via `generator-packet/` and `https://devreg-testnet.sp8de.com` (`CA_V2`
Merkle allowlist). New joiners ship with `"enable_randpool": false` (0 pre-draw plaintext
bits; encrypted R-30 tickets with `5× ML-KEM-768` shares) and `"auto_claimreward": true`
enabled by default in `generator-packet/config.example.json`. Follow
`generator-packet/README.md` for self-service `reggenhw2` enrollment (requires
`>= 100,000.0000 SPAX` in `gen_stake` escrow).

## 6b. PATH D — Run an External Threshold Guardian (`ML-KEM-768`)

External operators can join the post-quantum threshold share-verification and recovery
committee using **`guardian-packet/`** (`guardian_ack_service.py` + `recovery_watch_service.py`).
Active guardians earn **`10%` of protocol `QRC` fees** via `qrandom.para::guardrewards`.
See `guardian-packet/README.md` and `node-bundle/VALIDATOR_AND_GUARDIAN_ONBOARDING.md`.

### Requirements

- Linux x86_64, USB port, `dialout` group membership
- A QCicada stick (`/dev/ttyUSB*`) — Tier-1 (factory-locked) or Tier-2 (blank)
- **generator-role account** — the faucet grant (1M SPX) satisfies the
  ≥ 100,000.0000 SPX enrollment stake
- ~30 minutes once DevReg is live

### The flow (what will happen once live)

1. **Probe the device** locally — capture `serial_number`, `device_serial`,
   `raw_pubkey_hex` (the stick's PUBLIC key), hw version, tier. Nothing secret
   leaves the machine.
2. **Factory allowlisting** (one-time, assisted): send those *public* values to
   the operators. This is the only manual gate — it prevents anonymous sybil
   device registration.
3. **Enroll via DevReg** (self-service): challenge → device-signed possession
   proof (0x51 frame) → CA-signed device certificate. The CA key never leaves
   the sealed envelope. The Telegram bot `@qrng_devreg_bot` front-ends this.
4. **Enclave key**: a P-256 keypair generated on your machine signs every
   submission; it never leaves your disk.
5. **On-chain binding**: `qrandom.para::reggenerator` is **admin-signed** — the
   action binds your enclave pubkey to your account; your account key signs
   nothing at enrollment time. **Hybrid status is fully compatible** — confirmed:
   enrollment does not require your account to transact at all.
6. **Stream entropy**: `submitbatch2` actions carry frames + signatures.
   These *are* signed by your account — for hybrid accounts that means the
   hybrid signing path (`hybrid/hybrid_push_standalone.py` logic, run in a
   loop). A streaming daemon wrapping the standalone signer is in progress;
   early generator operators get the reference loop directly.

Verify on-chain once streaming:

```bash
cleos -u https://rpc-testnet.sp8de.com get table qrandom.para qrandom.para generators
# your account's last_seq_num climbs; randpool rows grow
```

---

## 7. What the operators can and cannot see

| They see | They never see |
|---|---|
| Your pubkeys, serials, signatures | Private keys (yours or ours) |
| Entropy frames + frame digests | Sealed CA passphrase / unwrapped CA key |
| On-chain actions & balances | keystore material, wallet files |

All secrets stay in: your key files, your `enclave_key.pem` (600), the stick's
OTP, and our Argon2id-sealed CA envelope. No key material is ever transmitted,
logged, or escrowed.

---

## 8. Troubleshooting

| Symptom | Fix |
|---|---|
| `NXDOMAIN` on a `*-testnet.sp8de.com` name that should exist | negative DNS cache — `ipconfig /flushdns` (Windows) or restart resolver; verify with `nslookup <name> 8.8.8.8` |
| `unsatisfied_authorization` pushing a tx | missing one half of the hybrid signature — use `hybrid_push_standalone.py`, check you're signing for the right permission |
| `assertion failure … cannot transfer to self` | signatures were ACCEPTED — the contract rejected the action logic; fix the action data |
| txid printed but nothing changed on-chain | speculative execution raced — the tx expired before inclusion; retry (fresh TAPOS each run) |
| `Error … ripemd160` inside the image | you are on an old copy of the signer — current `hybrid_push_standalone.py` carries a pure-python fallback |
| Permission denied reading `/keys/...` in docker | the container runs as uid 10001 — stage key copies with `chmod 644` in a scratch dir |
| `mldsa_keygen` refuses to run | seed files for that name already exist — it is protecting your keys; move them aside only if you truly mean to rotate |
| Device not found | `ls /dev/ttyUSB*`, `sudo usermod -aG dialout $USER`, replug |
| `unregistered generator` on submitbatch | `reggenerator` not yet pushed — check the `generators` table |

---

## 9. Staying current

- Watch the release page — the chain is mid-upgrade to the `v1.2.2`-based
  quantelope image. **No chain restart: accounts, keys and history are
  preserved** — it is an in-place binary upgrade, validators swap images and
  continue on the same chain. Your accounts are unaffected; only the node
  software version changes.
- When the image tag moves, re-pull `node-bundle` config diffs — consensus-relevant
  defaults ride with the bundle.
