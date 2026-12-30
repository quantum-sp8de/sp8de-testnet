# SP8DE Generator Packet — QCicada self-service enrollment + streaming daemon

Everything a QCicada owner needs to become a staked, hardware-bound entropy generator
on the SP8DE Quantelope Catalysis (`Catalysis 1.0s`) public testnet (chain id `225325e62dbf…c3296`).

## What this is

- **`scripts/sp8de_gen_enroll.py`** — self-service enrollment client. Probes your stick,
  runs the DevReg round-trip (factory-batch merkle proof + CA_V2 co-attestation voucher +
  live `0x51` possession proof), signs the enclave binding, and pushes `reggenhw2`
  hybrid-signed (K1 + ML-DSA-65). Your stake is locked from real escrowed `4,SPAX`.
- **`infra/qrn_engine/merged_qrng_daemon.py`** — the production streaming daemon
  (the same code that runs the live fleet). Runs the encrypted R-30 ticket lifecycle
  (`5× ML-KEM-768` shares, `0` pre-draw plaintext bits) with hardware-bound signing,
  ships with `"enable_randpool": false` (encrypted-tickets-only, zero plaintext `randpool`
  uploads) and `"auto_claimreward": true` (periodic sweep of `QRC` epoch & `La Fortuna`
  jackpot rewards) enabled by default in `config.example.json`.
- **`lib/`** — prebuilt `libquantelope_core` shared libraries for hybrid signing:
  x86-64 and aarch64 (RPi) Linux, both rebuilt from the spring-tree source and
  symbol-verified (build recipe at the bottom if you prefer your own).

## Requirements

- Linux (`x86_64` or Raspberry Pi `aarch64`, `glibc >= 2.25`) or Windows 10/11 with **Python `>= 3.10`** (`3.10–3.15`; verified on Ubuntu 22.04/24.04/26.04 and Debian 13 across `x86_64` & Raspberry Pi `aarch64` with OpenSSL `3.0–3.5`, auto-detecting `./lib/libquantelope_core-<arch>.so` with zero `QUANTELOPE_CORE_LIB` env var required)
- `pip install -r requirements.txt`
- A QCicada stick, Batch-A OTP-locked (factory-provisioned), plugged into a USB port
- Your 12-char EOSIO account, hybrid threshold-2 (K1 + ML-DSA-65) — both key files:
  - K1 in WIF text form (`k1.key`)
  - ML-DSA-65 seed (`pq.seed`) — either 32 raw bytes or 64 hex chars; both formats
    load identically, anything else is rejected loudly
- `4,SPAX` for staking: minimum **100,000.0000 SPAX** per generator, deposited to escrow
  before enrollment (see step 2)

## Single-owner invariant — read before touching anything

Exactly one process may own a stick's serial port and sequence numbers, ever.
Stop any running daemon before probing or enrolling. Two processes reading the same
stick corrupt the entropy stream and will get the generator quarantined.

## Step 0 — probe (no chain interaction, nothing consumed)

```
python scripts/sp8de_gen_enroll.py --probe-only --port /dev/ttyUSB0 --account youracct1234
```

`--port` accepts `/dev/ttyUSB*`, `/dev/ttyACM*`, stable `/dev/serial/by-id/*` aliases
(recommended — they survive replugs and enumeration reorder), or `COM1..9`/`\\.\COM10+`
on Windows.

Expected: serial number, `CICADA-QRNG-1.1` hw id, `otp_locked=True`, and the stick's
raw public key. Verify the serial matches the factory allowlist entry you were given.

## Step 1 — verify your keys

Your account must exist on-chain with hybrid active authority. The K1 key you hold
must match one of the account's active keys. Nothing in this packet ever transmits
your private keys — all signing is local.

## Step 2 — deposit the stake escrow

Transfer at least 100,000.0000 SPAX to `qrandom.para` on `eosio.token` with memo
exactly:

```
gen_stake
```

The enroll client verifies the escrow before touching the chain and tells you the
exact shortfall if it's missing.

## Step 3 — enroll

```
python scripts/sp8de_gen_enroll.py \
  --port /dev/ttyUSB0 \
  --account youracct1234 \
  --k1-key-file ./k1.key \
  --pq-seed-file ./pq.seed \
  --devreg https://devreg-testnet.sp8de.com \
  --rpc https://rpc-testnet.sp8de.com
```

What happens, in order: fresh challenge from DevReg; one live qc51 frame read from the
stick (single-use — consumed as your possession proof); DevReg verifies the factory
merkle proof, your account key binding, and your escrow; the CA signs your enrollment
voucher; the enclave key (generated locally in `sp8de-gen-<account>/enclave.key`, 0600)
signs the device binding; the client pushes `reggenhw2` hybrid-signed and verifies the
generator row on-chain. Nothing is reported as success unless the chain shows it.

## Step 4 — run the daemon

Copy `config.example.json` to `config.json`, fill in your values, then:

```
QUANTELOPE_CORE_LIB=./lib/libquantelope_core-x86_64.so \
  python infra/qrn_engine/merged_qrng_daemon.py --config config.json
```

(On aarch64 use the arm64 library file instead.)

You are live: encrypted tickets (`SEALED_ENCRYPTED`) and post-draw verified `La Fortuna`
beacons appear under your account in https://explorer-testnet.sp8de.com/ within minutes.
Unbought legacy `randpool` uploads earn `0 QRC`; keeping `"enable_randpool": false`
ensures zero pre-draw plaintext exposure while earning full `15%` direct ticket-sale
rewards plus eligibility for the Hourly (30%), Daily (45%), and Weekly (25%) `La Fortuna`
`QRC` jackpots (automatically swept when `"auto_claimreward": true`).

### Local observer failover & automatic failback (`rpc_url` list form)

`"rpc_url"` accepts either a single URL string or an ordered priority list of endpoints
(recommended when you run a local observer or SSH-tunneled `quanteloped` node):

```json
{
  "rpc_url": [
    "http://localhost:8888",
    "https://rpc-testnet.sp8de.com"
  ],
  "rpc_failback_interval_sec": 20.0,
  "rpc_failback_required_ok": 3,
  "rpc_failback_max_head_lag_sec": 30.0,
  "rpc_failback_probe_timeout_sec": 3.0
}
```

- **Host-header / `http-alias` requirement (`localhost:8888`, never `127.0.0.1:8888`):**
  `quanteloped` validates the HTTP `Host` header against its configured `http-alias`
  hostnames and rejects IP-literal `Host` headers (such as `http://127.0.0.1:8888`) with
  `HTTP 400 Disallowed HTTP HOST header in the request`. Always use a hostname URL whose
  `Host` matches your node's `http-alias` (for example `http://localhost:8888`). At startup,
  `RpcEndpointPool.preflight_endpoints()` probes every configured `rpc_url` entry with
  `/v1/chain/get_info` and logs a warning for any rejected or unreachable endpoint, and
  `HTTP 400 Disallowed HTTP HOST header` automatically fails over to the next endpoint
  rather than stalling reveals.
- **Non-blocking background failback:** If a transient local blip moves traffic onto a
  fallback endpoint, a background daemon thread probes higher-priority endpoints off the
  read/push path every `rpc_failback_interval_sec` (`20.0 s` default, `<= 0` disables
  failback) and promotes the preferred endpoint back once it answers
  `rpc_failback_required_ok` (`3` default) consecutive `get_info` checks with a fresh UTC
  `head_block_time` (`<= 30.0 s` lag).

## arm64 (RPi400) notes

The Python is architecture-independent; the only native dependency is
`libquantelope_core` (ML-DSA-65 signing). `lib/libquantelope_core-aarch64.so` is
included in this packet — cross-built aarch64, symbol-verified at full parity with the
production x86-64 library. To rebuild from source instead (the source of truth is the
spring tree — `pqc_core.cpp` is the API layer and is required):

```
g++ -O3 -fPIC -shared -std=c++20 -fno-fast-math -o libquantelope_core.so \
  spring/libraries/sp8de_pqc/src/sp8de_pqc.cpp \
  spring/libraries/sp8de_pqc/src/sp8de_mldsa.cpp \
  spring/libraries/sp8de_pqc/src/sp8de_wots_ratchet.cpp \
  spring/libraries/sp8de_pqc/src/pqc_core.cpp \
  -I spring/libraries/sp8de_pqc/include -I spring/libraries/sp8de_pqc/src -pthread
```

## Troubleshooting

- **`INSUFFICIENT ESCROW`** — the memo must be exactly `gen_stake` (or
  `gen_stake:<account>`); check the transfer landed before enrolling.
- **challenge/possession failures** — re-run; each attempt consumes a fresh qc51 frame
  by design. Persistent failure means the stick is not the one registered in the
  factory batch (serial/pubkey mismatch).
- **serial permission errors on Linux** — add your user to the `dialout` group.
- **the daemon logs rejections after enrollment** — the most common cause is a second
  process owning the stick; see the single-owner invariant above.
