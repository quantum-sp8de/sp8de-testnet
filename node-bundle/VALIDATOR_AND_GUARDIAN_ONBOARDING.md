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
  - **Public P2P Mesh (`p2p-testnet.sp8de.com` via Cloudflare Tunnel TCP):** External nodes without a private mesh share can connect over TLS via `cloudflared access tcp --hostname p2p-testnet.sp8de.com --url 127.0.0.1:19876` and set `p2p-peer-address = 127.0.0.1:19876` in `config.ini` (both `p2p-testnet.sp8de.com` and the Tailscale seed run with `--vote-threads` enabled so Dual-QC finalizer votes propagate bi-directionally; if you place your own local non-producing relay/observer node in front of a validator, pass `--vote-threads=2` on that relay too because `nodeos` defaults `vote-threads` to `0` on non-producer nodes and drops P2P finalizer votes otherwise).
- **Hybrid threshold-2 (`K1 + ML-DSA-65`) validator account (`12` chars `[a-z1-5]{12}`) + `100,000.0000 SPAX` Validator Own-Bond (`valgate`):**
  - Per `R-09` Faucet Sybil hardening, unauthenticated Faucet calls cap grants at the
    `player` tier (`5,000.0000 SPAX` + `50.0000 SPAX` delegated CPU/NET).
  - Live `eosio::valgate` and `qrandom.para::bpgate` enforce **`>= 100,000.0000 SPAX`** validator own-bond (`eosio::voters[producer].staked + qrandom.para::stakerdivs(producer)[producer].staked_spax >= 1,000,000,000`) and `max_validators_per_group = 1` per `operator_group_id`. Create your hybrid threshold-2 account via Faucet (`regproducer` + `regpqfinkey` + `setprodgroup` work immediately with `50.0000 SPAX` bandwidth), and request operator testnet bond delegation (`100,000.0000 SPAX`) or self-stake `>= 100,000.0000 SPAX` prior to `eosio::approveprod`.

### 2. Generate Local Hybrid Block-Signing & Catalysis PQ-Finalizer Keys
Generate all keys **locally on your validator host** (`--network none`). Live `eosio`
(`contracts/quantelope_system/`, `code_hash = 82bac867…`) requires:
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
signature-provider = <PUB_BLS_...>=KEY:<PVT_BLS_...>
pq-finalizer-provider = <PUB_BLS_...>=FILE:/run/quantelope-bp-keys/pq_finalizer.seed
```

### 3. Register Producer, Operator Group & PQ Finalizer On-Chain (`eosio` `82bac867…`)
Push actions signed with your validator account's hybrid `K1 + ML-DSA-65` `@active` authority:

| Step | Contract :: Action | Exact ABI Fields (`contracts/quantelope_system/quantelope_system.abi`) |
|---|---|---|
| **1** | `eosio::regproducer` | `{ "producer": "yourbpacct11", "classical_key": "PUB_K1_...", "pq_block_key": "PUB_MLDSA65_...", "url": "https://...", "location": 0 }` |
| **2** | `eosio::setprodgroup` | `{ "caller": "yourbpacct11", "producer": "yourbpacct11", "operator_group_id": "yourop.grp" }` *(tags single-host/operator correlation group before approval; `valgate` caps active finalizers to `max_validators_per_group = 1` so one host reboot never stalls network finality)* |
| **3** | `eosio::regpqfinkey` | `{ "producer": "yourbpacct11", "finalizer_bls_96b": "<192-hex>", "pq_raw_pk_1952b": "<3904-hex>", "pq_pop_sig_3309b": "<6618-hex>" }` *(Note: `regfinkey` is legacy pre-Catalysis only and rejects once PQ finalizers are active; `regprod2` and `actfinkey` do not exist.)* |
| **4** | `qrandom.para::setbpcomm` | `{ "bp_account": "yourbpacct11", "commission_bps": 2000 }` *(optional; `0..5000` bps on `bp_stake:<bp>` backers. Both `eosio::voters[bp].staked` and self-staked `bp_stake:<yourbpacct11>` count toward the `100,000.0000 SPAX` own-bond, and `claimbprew(yourbpacct11, yourbpacct11)` in `qrandom.para` `6566baa0…` atomically settles and claims **both** `commission_bps` and any self-staked dividend)* |
| **5** | `eosio::approveprod` *(Operator)* | Submit your account name and public registration txids to testnet operators. Once sync health and `>= 100,000.0000 SPAX` own-bond are confirmed, `eosio::approveprod(yourbpacct11, true)` **automatically invokes `push_schedules_internal`** (`set_finalizers` + `set_proposed_producers_ex`) in the same transaction. |

### 4. Finality Quorum, Correlated-Host Safety & Rewards
- **Catalysis Dual-QC BFT Safety:** Finality requires `> 2/3` finalizer weight (`threshold = floor(2 * sum_w / 3) + 1` for `N >= 4`). Two conflicting finalized chains are impossible unless `> 1/3` of finalizer weight equivocates. If a network partition or correlated host outage drops `>= 1/3` of active finalizers simultaneously, block production continues speculatively while `last_irreversible_block_num` pauses cleanly until quorum reconnects. **When onboarding multiple VMs running on a single physical host, coordinate phased admission (`1` VM first, then weighted/multi-host expansion) so a single host reboot cannot stall network finality.**
- **Rewards (`45%` BP + `SPAX` Staker Pool):** Settled automatically every **6 hours** via `sp8de-tokenomics-epoch.timer` (`syncbpstats2` weighting blocks produced + Dual-QC finality participation, `qc_weight_bps = 5000`, + `distribute`). Claim via `qrandom.para::claimbprew(yourbpacct11, yourbpacct11)`.

---

## Track B — External Threshold Guardian Onboarding (`ML-KEM-768` & `50,000 SPAX` Bond)

### 1. Prerequisites & `50,000.0000 SPAX` Guardian Bond (`spaxgate`)
- Always-on Linux host (`x86_64` or `ARM64`, 2+ GB RAM) with distinct `operator_group_id`.
- Hybrid threshold-2 (`K1 + ML-DSA-65`) guardian account.
- **`50,000.0000 SPAX` Bond Gate:** Both `spade.l1g` (`contracts/l1guardian/`, `code_hash = 7aeb68c1…`) and `qrandom.para::spaxgate` (`enforce_guardian_spax_bond = 1`, `min_guardian_spax_units = 500,000,000`) require **`>= 50,000.0000 SPAX`** bonded in `spade.l1g::guardians` (`status == ACTIVE`) before `qrandom.para::ackticket` or `guardrewards` payouts are accepted.

### 2. Live Per-Ticket `(n = 5, t = 3)` `La Fortuna` Committees & Auto-Liveness Exclusion (`qrandom.para` `6566baa0…`, `Issue #12`)
- Live `qrandom.para::guardcfg` (`enable_rotating_committees = 1, committee_size_n = 5, ack_quorum = 5, max_per_operator_group = 2, miss_exclude_threshold = 3, exclusion_cooldown_sec = 300`) selects a race-free deterministic `n = 5` committee per ticket via `SP8DE_GUARD_COMM_V1` (`t = 3` recovery threshold), recording each ticket's committee in `qrandom.para::tktcommittee`.
- Expired `PENDING_VERIFY` tickets (`30 s` V4 ack window) are swept automatically on `committkt3`/`committkt4` (or `sweepguardlv`), auto-excluding any guardian after `3` consecutive missed acks (`guardhb(guardian)` clears exclusion immediately upon recovery), while epoch `10%` `guardrewards` distribute pro-rata by `guardmeta.epoch_acks`.
- External guardians can now enroll directly (`qrandom.para::regvalidator` + `setvalkey` + `setguardgrp`) without turning `5/5` into a `6/6` single-point-of-failure quorum.
