# External Validator & Threshold Guardian Onboarding — Quantelope Catalysis Testnet

This runbook moves the SP8DE public testnet from single-operator (`T-0`) block production
and guardianship to a **multi-operator external validator and threshold-guardian mesh**.

> **Zero-Key-Visibility Rule (`HR-01`):** Never transmit any private key (`5H/5J/5K`,
> `PVT_K1_`, `PVT_R1_`, `PVT_BLS_`, `*.pq_seed.bin`, `*.mlkem_seed.bin`, or wallet
> password). Every step below exchanges **public keys and signed transactions only**.

---

## Track A — External Block Producer (Validator) Onboarding

### 1. Prerequisites, P2P Connectivity & `100,000.0000 SPAX` Own-Bond
- Linux x86_64 host (4+ vCPU, 4+ GB RAM, 40+ GB NVMe/SSD) with Docker Compose v2.
- Synced `quantelope-node:v1.2.2-pqc` node at `head_block_num` within `<= 3` blocks of
  `https://rpc-testnet.sp8de.com/v1/chain/get_info`.
  - **Public P2P Mesh (`p2p-testnet.sp8de.com` via Cloudflare Tunnel TCP):**
    Run `cloudflared access tcp --hostname p2p-testnet.sp8de.com --url 127.0.0.1:19876`.
    - **Docker Bridge vs Host Networking Note:** If your `quantelope-node` container runs
      with `--network host`, set `p2p-peer-address = 127.0.0.1:19876`. If your container
      runs on Docker's default bridge network (`172.17.0.0/16`), `127.0.0.1` inside the
      container refers to the container itself — bind `cloudflared` to the Docker bridge
      gateway (`--url 172.17.0.1:19876`, allowing `ufw allow in on docker0 to any port 19876 proto tcp`)
      and set `p2p-peer-address = 172.17.0.1:19876` (or run `cloudflared` as a sidecar
      service in the same `docker-compose.yml` network).
    - **Local Relay Vote Propagation (`--vote-threads`):** Both SP8DE public relays run
      with `--vote-threads` enabled so Dual-QC finalizer votes propagate bi-directionally.
      If you place your own non-producing relay/observer node in front of your validator,
      pass `--vote-threads=2` on that relay (`nodeos` defaults `vote-threads = 0` on
      non-producers and drops P2P finalizer votes otherwise).
- **Hybrid threshold-2 (`K1 + ML-DSA-65`) validator account (`12` chars `[a-z1-5]{12}`) + `100,000.0000 SPAX` Validator Own-Bond (`valgate`):**
  - Live `eosio::valgate` and `qrandom.para::bpgate` enforce **`>= 100,000.0000 SPAX`**
    validator own-bond (`eosio::voters[producer].staked + qrandom.para::stakerdivs(producer)[producer].staked_spax >= 1,000,000,000`)
    and `max_validators_per_group = 1` per `operator_group_id`.
  - **72-Hour Unstaking (`eosio::undelegatebw` + `eosio::refund`):** Excess CPU/NET stake
    above `100,000.0000 SPAX` (or full stake on unapproved, unslashed accounts) can be
    unstaked at any time via `eosio::undelegatebw(from, receiver, unstake_net_quantity, unstake_cpu_quantity)`
    and claimed after `72 hours` (`259,200 s`) via `eosio::refund(owner)`. Any **approved
    or slashed** validator (`producers.approved` or `prodmeta.slashed`) cannot unbond
    below the `100,000.0000 SPAX` `valgate` floor (and pending `refund` payouts are frozen
    while `slashed`); full unbonding below `100,000.0000 SPAX` requires `eosio::rmvproducer`
    (or `approveprod(producer, false)` while unslashed) followed by the `72-hour` refund delay
    *(keep `>= 1.0000 SPAX` CPU/NET staked when self-paying transaction bandwidth so your
    account retains NET/CPU quota for `undelegatebw` and the subsequent `eosio::refund` call)*.

### 2. One-Shot Offline Validator Key Generation (`sp8de_validator_keygen.py`)
Generate all 4 validator keys locally (`--network none`) in a single command with zero
private keys printed to stdout (`HR-01`):
1. **Classical K1 block-signing key** (`bp_block_k1.wif`, `0600`)
2. **ML-DSA-65 post-quantum block-signing seed** (`bp_block_pq.seed`, `0600`)
3. **BLS12-381 Catalysis finalizer key + G2 PoP** (`bp_finalizer_bls.key`, `0600` -> `96B` `finalizer_bls_96b` + `192B` `bls_pop_192b`)
4. **ML-DSA-65 Catalysis PQ-finalizer seed + FIPS-204 PoP** (`pq_finalizer.seed`, `0600` -> `1,952B` `pq_raw_pk_1952b` + `3,309B` `pq_pop_sig_3309b`)

```bash
python3 ./sp8de_validator_keygen.py \
  --producer yourbpacct11 \
  --operator-group yourop.grp \
  --url https://validator.example.org \
  --out-dir ./bp-keys
```

This creates:
- `./bp-keys/validator_registration.json` (`0644`, **public-only** ready-to-push JSON payloads for `eosio::regproducer`, `eosio::setprodgroup`, and `eosio::regpqfinkey2`), and
- `./bp-keys/validator_producer.ini` (`0600`, containing your 4 `signature-provider` / `pq-finalizer-provider` lines).

> **CRITICAL — Antelope Appbase `--config` Replacement Semantics:**
> Never pass `--config=/keys/validator_producer.ini` to `nodeos`! In Antelope `appbase`,
> `--config=<file>` **replaces** `config.ini` rather than merging an overlay (causing
> `nodeos` to miss `chain_plugin`, P2P peers, and features). Always **append**
> `validator_producer.ini` into your node's main `data/config.ini` (`chmod 600 data/config.ini`)
> and mount `./bp-keys:/run/quantelope-bp-keys:ro` into the container:
> ```ini
> producer-name = yourbpacct11
> signature-provider = <PUB_K1_...>=KEY:<5K_WIF...>
> signature-provider = <PUB_MLDSA65_...>=FILE:/run/quantelope-bp-keys/bp_block_pq.seed
> signature-provider = <PUB_BLS_...>=KEY:<PVT_BLS_...>
> pq-finalizer-provider = <PUB_BLS_...>=FILE:/run/quantelope-bp-keys/pq_finalizer.seed
> ```
> *(Never enable `eosio::producer_api_plugin` or `enable-stale-production = true`.)*

### 3. Register Producer, Operator Group & Dual-PoP Finalizer Keys On-Chain (`eosio`)
Push the actions generated in `./bp-keys/validator_registration.json` signed with your
validator account's hybrid `K1 + ML-DSA-65` `@active` authority:

| Step | Contract :: Action | Exact ABI Fields (`quantelope_system.abi`) |
|---|---|---|
| **1** | `eosio::regproducer` | `{ "producer": "yourbpacct11", "classical_key": "EOS...", "pq_block_key": "PUB_MLDSA65_...", "url": "https://...", "location": 0 }` |
| **2** | `eosio::setprodgroup` | `{ "caller": "yourbpacct11", "producer": "yourbpacct11", "operator_group_id": "yourop.grp" }` *(tags single-host/operator correlation group before approval; `valgate` caps active finalizers to `max_validators_per_group = 1`)* |
| **3** | `eosio::regpqfinkey2` | `{ "producer": "yourbpacct11", "finalizer_bls_96b": "<192-hex>", "bls_pop_192b": "<384-hex>", "pq_raw_pk_1952b": "<3904-hex>", "pq_pop_sig_3309b": "<6618-hex>" }` *(verifies **both** BLS12-381 G2 Proof-of-Possession via `bls_pairing` under `BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_` **and** FIPS-204 `ML-DSA-65` PoP via `assert_mldsa65` on-chain!)* |
| **4** | `qrandom.para::setbpcomm` | `{ "bp_account": "yourbpacct11", "commission_bps": 2000 }` *(optional; `0..5000` bps on `bp_stake:<bp>` backers)* |
| **5** | `eosio::approveprod` *(Operator)* | Submit your account name and public registration txids to testnet operators. Once sync health and `>= 100,000.0000 SPAX` own-bond are confirmed, `eosio::approveprod(yourbpacct11, true)` atomically updates the active producer schedule and Dual-QC finalizer policy. |

---

## Track B — External Threshold Guardian Onboarding (`ML-KEM-768` & `50,000 SPAX` Bond)

1. **Bond Gate (`50,000.0000 SPAX`):** Both `spade.l1g` and `qrandom.para::spaxgate`
   require `>= 50,000.0000 SPAX` bonded in `spade.l1g::guardians` (`status == ACTIVE`).
2. **Guardian Daemon Enrollment & `ackticket` Loop (`guardian-packet`):**
   - Configure `guardian_config.json` with `"account_key_file": "/path/to/account_k1.wif"`
     (file-based `0600` K1 custody — no `keosd` required) and `"pq_seed_file": "/path/to/account_pq.seed"`.
   - Generate your sealed `ML-KEM-768` keypair (`0600`), register `qrandom.para::setvalkey(validator, 1, ek_1184b)`,
     and start `guardian_ack_service.py`.
   - Live `qrandom.para::guardcfg` (`committee_size_n = 5, ack_quorum = 5, max_per_operator_group = 2`)
     rotates enrolled guardians deterministically per ticket via `SP8DE_GUARD_COMM_V1`
     into `qrandom.para::tktcommittee`, distributing the `10%` `QRC` guardian waterfall
     pro-rata by `guardmeta.epoch_acks`.

### 3. Phase 1 Guardian Trust Model & Federated-Recovery Roadmap

- **Phase 1 Custody Disclosure:** During Phase 1 public testnet onboarding, the SP8DE
  Foundation operates `5` of the `7` active bonded guardians (`qntvalguard1..5`) and
  co-custodies their `ML-KEM-768` decapsulation seeds in a single Foundation recovery watcher
  instance to guarantee non-blocking `recovticket` fallback if a generator disconnects after
  `assignbeacon`. External guardians generate and retain their own keys locally (`0600`) and
  never share them with the Foundation.
- **Security Boundary:** Hardware `QCicada` `0x51` P-256 origin signatures and pre-draw
  `seed_commit = SHA256(seed)` commitments are enforced cryptographically on-chain (no
  guardian combination can forge or alter a ticket's output), whereas **pre-draw secrecy**
  against the Foundation assumes Foundation honesty in Phase 1 until external operators hold
  a supermajority of committee slots and recovery is federated.
- **Federated-Recovery Roadmap (Phase 2 / Pre-Mainnet):**
  1. Onboard `>= 3` independent external guardian operator groups so `max_per_operator_group < t = 3`
     strictly prevents any single operator (including the Foundation) from holding `t` shares
     in any `n = 5` ticket committee.
  2. Transition `recovticket` from single-watcher multi-share submission to federated
     post-deadline partial-share publication, where each independent guardian node decrypts
     and submits only its own Shamir share after `reveal_deadline` expires, eliminating any
     multi-key recovery custody host.
