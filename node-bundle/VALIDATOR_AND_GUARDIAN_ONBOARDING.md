# External Validator & Threshold Guardian Onboarding — Quantelope Catalysis Testnet

This runbook moves the SP8DE public testnet from single-operator (`T-0`) block production
and guardianship to a **multi-operator external validator and threshold-guardian mesh**.

> **Zero-Key-Visibility Rule:** Never transmit any private key (`5H/5J/5K`, `PVT_K1_`,
> `PVT_R1_`, `PVT_BLS_`, `*.pq_seed.bin`, `*.mlkem_seed.bin`, or wallet password). Every
> step below exchanges **public keys and signed transactions only**.

---

## Track A — External Block Producer (Validator) Onboarding

### 1. Prerequisites
- Linux x86_64 host (4+ vCPU, 4+ GB RAM, 40+ GB NVMe/SSD) with Docker Compose v2
- Synced `quantelope-node:v1.2.2-pqc` observer node (see `./README.md`) at
  `head_block_num` within `<= 3` blocks of `https://rpc-testnet.sp8de.com/v1/chain/get_info`
- Hybrid threshold-2 (`K1 + ML-DSA-65`) validator account created via
  `https://faucet-testnet.sp8de.com/` (`validator` role)

### 2. Generate Local Block-Signing & Catalysis BLS12-381 Finalizer Keys
Generate all keys **locally on your validator host** (`--network none`):
```bash
# 1. Block-signing K1 keypair
docker run --rm --network none --entrypoint cleos quantelope-node:v1.2.2-pqc create key --to-console

# 2. Catalysis 1.0s BLS12-381 finalizer keypair
docker run --rm --network none --entrypoint spring-util quantelope-node:v1.2.2-pqc bls create key --to-console
```
Store the private keys in `0600` local custody only. Never enable `eosio::producer_api_plugin`
or `enable-stale-production = true`.

### 3. Register Producer On-Chain & Set Staker Commission
1. Register your producer public key via `eosio::regproducer` (or `regprod2`) using
   `../hybrid/hybrid_push_standalone.py`.
2. Register your `BLS12-381` finalizer public key + proof-of-possession via
   `eosio::regfinkey` and activate via `eosio::actfinkey`.
3. Configure your `45%` QRC BP + `SPAX` voter-staker commission (default `2000` bps = 20%
   BP commission / 80% `SPAX` staker dividend pool):
   ```bash
   # qrandom.para::setbpcomm(bp_account, commission_bps)
   ```
4. Submit your **public** producer account name, `PUB_K1_`/`PUB_MLDSA65_`, `PUB_BLS_`, and
   verified sync uptime to the testnet operators for inclusion in the next `setprods` /
   `setfinalizers` schedule rotation.

### 4. Rewards & Verification
- Active schedule BPs earn **`45%` of protocol `QRC` fees** (`qrandom.para::bpstakers` +
  `stakerdivs`), distributed automatically every 6 hours (`syncbpstats` + `distribute`)
  weighted by live blocks produced.
- Claim BP rewards via `qrandom.para::claimbprew(yourbpacct, yourbpacct)`.

---

## Track B — External Threshold Guardian Onboarding (`ML-KEM-768`)

### 1. Prerequisites
- Any always-on Linux host (x86_64 or ARM64/Raspberry Pi, 2 GB RAM) — **no full node required**
- Distinct `operator_group_id` from existing lab/community guardians
- Hybrid account (`K1 + ML-DSA-65`) funded with `SPAX` for RAM/CPU

### 2. Publish Your `ML-KEM-768` Encapsulation Key & Start Ack Daemon
1. Follow `../guardian-packet/README.md` to generate your local `64-byte` ML-KEM-768 seed
   (`0600`, offline) and derive your public `1,184-byte` encapsulation key (`mlkem_ek`).
2. Once added to `qrandom.para::validators`, publish `mlkem_ek` on-chain via
   `qrandom.para::setvalkey(yourguard111, mlkem_ek)`.
3. Run `guardian_ack_service.py` (verifying `5× ML-KEM-768` Feldman VSS shares in `< 10 s`)
   and `recovery_watch_service.py` (3-of-5 fallback recovery).

### 3. Rewards & Mainnet Committee Roadmap (`Issue #12`)
- Guardians earn **`10%` of all protocol `QRC` fees** via `qrandom.para::guardrewards`
  plus forfeited generator ticket fees on recovered non-reveals.
- **Public Testnet (`N = 5`):** Fixed 5-guardian committee (`t = 3`, `5/5` acks).
- **Pre-Mainnet Target (`N >= 21` independent operators):** Per-ticket `(n = 5, t = 3)`
  committees drawn deterministically from epoch `La Fortuna` beacon digests, enforcing
  `<= 1` guardian per `operator_group_id`, excluding the ticket generator's own group,
  and adding framing-proof guardian-signed share-leak slashing (`SP8DE_GUARD_SHARE_V1`).
