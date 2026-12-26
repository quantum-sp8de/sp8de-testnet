# External Validator & Threshold Guardian Onboarding — Quantelope Catalysis Testnet

This runbook moves the SP8DE public testnet from single-operator (`T-0`) block production
and guardianship to a **multi-operator external validator and threshold-guardian mesh**.

> **Zero-Key-Visibility Rule (`HR-01`):** Never transmit any private key (`5H/5J/5K`,
> `PVT_K1_`, `PVT_R1_`, `PVT_BLS_`, `*.pq_seed.bin`, `*.mlkem_seed.bin`, or wallet
> password). Every step below exchanges **public keys and signed transactions only**.

---

## Track A — External Block Producer (Validator) Onboarding

### 1. Prerequisites & Validator Account Provisioning
- Linux x86_64 host (4+ vCPU, 4+ GB RAM, 40+ GB NVMe/SSD) with Docker Compose v2.
- Synced `quantelope-node:v1.2.2-pqc` observer node (see `./README.md`) at
  `head_block_num` within `<= 3` blocks of `https://rpc-testnet.sp8de.com/v1/chain/get_info`.
- **Hybrid threshold-2 (`K1 + ML-DSA-65`) validator account (`12` chars `[a-z1-5]{12}`):**
  - Per `R-09` Faucet Sybil hardening, unauthenticated Faucet calls cap grants at the
    `player` tier (`5,000.0000 SPAX` + `50.0000 SPAX` delegated CPU/NET).
  - You can **either** create a hybrid threshold-2 account permissionlessly via
    `https://faucet-testnet.sp8de.com/` (`player` role — already receives `5,000.0000 SPAX`
    + `50.0000 SPAX` staked bandwidth, which is sufficient for `regproducer` + `regpqfinkey`),
    **or** submit your desired 12-char account name + **public** `PUB_K1_` and `PUB_MLDSA65_`
    owner/active keys to the testnet operators (`quantum-sp8de`) for operator-sponsored creation.

### 2. Generate Local Hybrid Block-Signing & Catalysis PQ-Finalizer Keys
Generate all keys **locally on your validator host** (`--network none`). Live `eosio`
(`contracts/quantelope_system/`, `code_hash = 8e1c5ace…`) requires:
1. **Classical K1 block-signing key** (`PUB_K1_...` / `EOS...`)
2. **ML-DSA-65 post-quantum block-signing key** (`PUB_MLDSA65_...`, curve tag `3`, 32-byte seed `0600`)
3. **BLS12-381 Catalysis finalizer key** (`96-byte` raw G1 affine public key + PoP)
4. **ML-DSA-65 Catalysis PQ-finalizer key + on-chain FIPS-204 PoP** (`1,952-byte` raw pk + `3,309-byte` `pq_pop_sig_3309b`)

```bash
# 1. Classical K1 block-signing keypair
docker run --rm --network none --entrypoint cleos quantelope-node:v1.2.2-pqc create key --to-console

# 2. ML-DSA-65 block-signing seed (0600) + PUB_MLDSA65_... public key
python3 ../consumer/infra/testnet/hybrid_pq_signing.py --create-seed ./bp_block_pq.seed

# 3. Catalysis 1.0s BLS12-381 finalizer keypair (extract 96-byte raw G1 affine pubkey hex)
docker run --rm --network none --entrypoint spring-util quantelope-node:v1.2.2-pqc bls create key --to-console

# 4. Catalysis ML-DSA-65 PQ-finalizer key + 3309-byte PoP bound to your 64-bit Antelope account integer:
#    Preimage verified by eosio::regpqfinkey (quantelope_system.cpp:546-567):
#      SHA256("QUANTELOPE_PQFIN_POP_V1" || LE64(producer.value) || pq_raw_pk_1952b)
#      with FIPS-204 context "sp8de.qc.pop:v1"
PRODUCER_U64=$(python3 -c '
from infra.testnet.antelope_tx_signer import pack_name
import struct
print(struct.unpack("<Q", pack_name("yourbpacct11"))[0])
')
docker run --rm --network none -v "$PWD:/keys" --entrypoint quantelope-pqc \
  quantelope-node:v1.2.2-pqc pqc create-key \
  --seal-file /keys/pq_finalizer.seed \
  --finalizer-u64 "$PRODUCER_U64"
```

Configure both block-signing providers and finalizer providers in your local `config.ini`
(`0600` files, never `eosio::producer_api_plugin`, never `enable-stale-production = true`):
```ini
producer-name = yourbpacct11
signature-provider = <PUB_K1_...>=KEY:<5K_WIF...>
signature-provider = <PUB_MLDSA65_...>=FILE:/run/quantelope-bp-keys/bp_block_pq.seed
bls-finalizer-provider = <PUB_BLS_...>=KEY:<PVT_BLS_...>
pq-finalizer-provider = <PUB_BLS_...>=FILE:/run/quantelope-bp-keys/pq_finalizer.seed
```

### 3. Register Producer & PQ Finalizer On-Chain (`eosio` `8e1c5ace…`)
Push actions signed with your validator account's hybrid `K1 + ML-DSA-65` `@active` authority:

| Step | Contract :: Action | Exact ABI Fields (`contracts/quantelope_system/quantelope_system.abi`) |
|---|---|---|
| **1** | `eosio::regproducer` | `{ "producer": "yourbpacct11", "classical_key": "PUB_K1_...", "pq_block_key": "PUB_MLDSA65_...", "url": "https://...", "location": 0 }` |
| **2** | `eosio::regpqfinkey` | `{ "producer": "yourbpacct11", "finalizer_bls_96b": "<192-hex>", "pq_raw_pk_1952b": "<3904-hex>", "pq_pop_sig_3309b": "<6618-hex>" }` *(Note: `regfinkey` is legacy pre-Catalysis only and rejects once PQ finalizers are active; `regprod2` and `actfinkey` do not exist.)* |
| **3** | `qrandom.para::setbpcomm` | `{ "bp_account": "yourbpacct11", "commission_bps": 2000 }` *(optional; `0..5000` bps on third-party `bp_stake:<bp>` backers; **do not** send `bp_stake:<yourbpacct11>` from your own BP account — when `total_staked_spax == 0`, the BP receives `100%` directly via `claimbprew`)* |
| **4** | `eosio::approveprod` *(Operator)* | Submit your account name and public registration txids to testnet operators. Once sync health is confirmed, `eosio::approveprod(yourbpacct11, true)` **automatically invokes `push_schedules_internal`** (`set_finalizers` + `set_proposed_producers_ex`) in the same transaction. |

### 4. Finality Quorum, Correlated-Host Safety & Rewards
- **Catalysis Dual-QC BFT Safety:** Finality requires `> 2/3` finalizer weight (`threshold = floor(2 * sum_w / 3) + 1` for `N >= 4`). Two conflicting finalized chains are impossible unless `> 1/3` of finalizer weight equivocates. If a network partition or correlated host outage drops `>= 1/3` of active finalizers simultaneously, block production continues speculatively while `last_irreversible_block_num` pauses cleanly until quorum reconnects. **When onboarding multiple VMs running on a single physical host, coordinate phased admission (`1` VM first, then weighted/multi-host expansion) so a single host reboot cannot stall network finality.**
- **Rewards (`45%` BP + `SPAX` Staker Pool):** Settled automatically every **6 hours** via `sp8de-tokenomics-epoch.timer` (`syncbpstats` + `distribute`). Claim via `qrandom.para::claimbprew(yourbpacct11, yourbpacct11)`.

---

## Track B — External Threshold Guardian Onboarding (`ML-KEM-768` & `50,000 SPAX` Bond)

### 1. Prerequisites & `50,000.0000 SPAX` Guardian Bond (`spaxgate`)
- Always-on Linux host (`x86_64` or `ARM64`, 2+ GB RAM) with distinct `operator_group_id`.
- Hybrid threshold-2 (`K1 + ML-DSA-65`) guardian account.
- **`50,000.0000 SPAX` Bond Gate:** Both `spade.l1g` (`contracts/l1guardian/`, `code_hash = 7aeb68c1…`) and `qrandom.para::spaxgate` (`enforce_guardian_spax_bond = 1`, `min_guardian_spax_units = 500,000,000`) require **`>= 50,000.0000 SPAX`** bonded in `spade.l1g::guardians` (`status == ACTIVE`) before `qrandom.para::ackticket` or `guardrewards` payouts are accepted.

### 2. Liveness Policy & Per-Ticket Committee Rollout (`Issue #12`)
- Under the initial `T-0` fixed `5/5` set (`qntvalguard1..5`), adding a 6th mandatory guardian before per-ticket committee selection is active would turn `5/5` into `6/6` (reducing network availability).
- Therefore, **external guardians onboard directly into the Wave-1 Per-Ticket `(n = 5, t = 3)` Committee + Liveness-Exclusion upgrade** (`TICKET_PENDING_TTL_SEC = 30 s` for V4 tickets; automatic committee exclusion after `N` missed acks in `M` minutes with automatic re-inclusion on next healthy ack), ensuring no single unreachable guardian can ever halt network beacon generation.
