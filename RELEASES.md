# Contract Releases — SP8DE Quantelope Public Testnet

Live chain: **Quantelope Catalysis (`Catalysis 1.0s`)** (`quantelope-node:v1.2.2-pqc`, `0.5 s` blocks, `1.0 s` Dual-QC BLS12-381 finality + `K1 + ML-DSA-65` hybrid threshold-2 accounts)
Canonical `chain_id`: `225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296`
Public RPC: <https://rpc-testnet.sp8de.com>
Public Explorer & Live Contract Audit: <https://explorer-testnet.sp8de.com> (`/api/v2/contracts-audit`)

Each SP8DE-compiled contract below builds deterministically from `contracts/` via `zig 0.14.0` (`wasm32-freestanding -std=c++17 -O2 -fno-exceptions -fno-rtti -Wl,--no-entry -Wl,--export=apply`) to the **exact** live `/v1/chain/get_code_hash` SHA-256 digest on-chain (`15/15` deployed accounts).

---

## Wave-2.3 REX, System, Solvency & `RpcEndpointPool` Failback Bundle — **LIVE Since `2026-12-30` (`LIB = 2,190,946`)**

> **Status:** **DEPLOYED.** Live on-chain `eosio` (`e927963baf905797d5abd29ac2646a1fd9fb0ef5f88789b70a5489a95d2ba6ad`, `31` actions / `12` tables), `eosio.rex` (`5406ab9d7a8dcd261094c819b84aa2886ebaad6f9c8c7c005fdb9a3b07bfe6a3`, `17` actions / `8` tables), and `qrandom.para` (`7c6978f1c64ddb2fe554a3335cac17b21022f7cb1d1a01bbf2024f2052e965ea`, `97` actions / `54` tables), plus `generator-packet` & `guardian-packet` `RpcEndpointPool` primary failback (`#12`).

1. **`RpcEndpointPool` Background Primary Failback, `HTTP 400` Host-Header Failover & Startup Preflight (`generator-packet` & `guardian-packet`, `#12`):**
   - Adds non-blocking background primary failback probing (`rpc_failback_interval_sec = 20.0`, `rpc_failback_required_ok = 3`, `rpc_failback_max_head_lag_sec = 30.0`, `rpc_failback_probe_timeout_sec = 3.0`) off the read/push path so daemons using `"rpc_url": ["http://localhost:8888", "https://rpc-testnet.sp8de.com"]` automatically return to the preferred local endpoint after transient restarts or tunnel reconnects.
   - Classifies `HTTP 400 Disallowed HTTP HOST header` as an endpoint/infrastructure failure (`is_infra_rpc_failure -> True`) so an IP-literal/mis-aliased endpoint fails over instead of stalling reveals, and probes all configured `rpc_url` entries via `preflight_endpoints()` at startup.
2. **Quantelope System (`eosio`) Resource-Limit, Consensus Cross-Check & Schedule Hardening (`contracts/quantelope_system/`):**
   - Preserves `-1` unlimited CPU/NET dimensions across ordinary `delegatebw`/`undelegatebw` and `rexrentres`, tracks additive/idempotent inbound delegations via `inbnddel` + `inbndsrc` + `unlimsnap` (`syncinbnd`, `setacctwgt`), restricts `syncbpvotes` to authorized callers with `prodschhash` schedule-digest idempotence, and cross-checks `<= 256`-staker `qrandom.para::stakerdivs` sums inside `get_effective_producer_votes`.
3. **Quantelope REX (`eosio.rex`) & `qrandom.para` Custody, Slippage, TWAP & `1e12` Ceiling-Dust Hardening (`contracts/quantelope_rex/`, `contracts/qrandom_paradice/`):**
   - Blocks third-party `rex_stake` maturity-reset griefing (`MIN_MATURITY_SEC = 3600`), scales PowerUp fees & minimum floors by `rental_period_sec / 86400`, keeps user exits open while paused, adds 4-part `refillqrc:<beneficiary>:<min_qrc_out>:<min_credits>` slippage/credit protection and `sampletwap` (`300 s` spacing, `<= 25%` blend cap) + `+/- 15%` step-capped `resolve_price_units`.
   - Adds permanent `latchammmig` (`ammmig`), `1e12` ceiling-reserved dividend dust (`0` double-counting across non-divisible vaults/pools), `solvency_topup`, multi-row custody-checked `backfillcred`, and governed-admin/verifier on-chain audits (`eosio.rex::auditrex`, `qrandom.para::auditbpstake`, `qrandom.para::auditsolv`).

---

## `#16` BP Election Weight, Default-Closed Pool Consent & `96 h` Commission Timelock Bundle — **LIVE Since `2026-12-29` (`LIB = 2,096,901`)**

> **Status:** **DEPLOYED.** Live on-chain `eosio` (`0f9f4c8726834e4ff7f9e56e7c0b42cd15d61657552fed4594b7a8e4b7e55de6`, `28` actions / `7` tables, `tx f059d8a4ab00043cdb2a21028fe6c4d7029cda0d6aca60f02da87aa90fd9faed`) and `qrandom.para` (`d9b92fd982713eb5ec815e0465ad05c19c16050a36dfc0b0255e8e4ebc45c9d0`, `93` actions / `53` tables, `tx 428b711f7a388fd9ecc948763fa1d0dd1df999be141fa42945154158fb9f6428`).

1. **`bp_stake:<bp>` -> `1:1` Producer Schedule Election Weight (`eosio` + `qrandom.para`, `#16`):**
   - `quantelope_system::collect_scheduled_candidates` now adds `qrandom.para::bpstakers[bp].total_staked_spax` `1:1` into each candidate's effective election ranking while keeping `eosio::valgate` (`>= 100,000.0000 SPAX`) strictly on the validator's own slashable bond (`eosio::voters[bp].staked + qrandom.para::stakerdivs(bp)[bp].staked_spax`).
   - Adds `eosio::syncbpvotes(caller)`, automatically dispatched inline by `qrandom.para` whenever `bp_stake:<bp>` or `unstakebp` updates a producer's staked pool while Catalysis consensus is active.
2. **Default-Closed Producer Pool Consent & Saturation Cap (`bppoolcfg` table, `setbppoolcfg`, `#16`):**
   - Adds BP-authorized `qrandom.para::setbppoolcfg(bp_account, accept_external_stake, max_external_spax_units)` (`bppoolcfg` table). Unconfigured pools (no `bppoolcfg` row yet) now default to **closed** (`accept_external_stake == false`, matching generator `bondvaults`) so unconsented third-party deposits cannot flip active vs. standby validators in multi-node operator groups; BPs opt in explicitly via `setbppoolcfg(bp, true, max_external_spax_units)`. BP self-stake (`from == bp_account`) and staker claims/exits remain always permitted.
3. **`DEFAULT_BP_COMMISSION_BPS = 5000` (`50%` Max), `96 h` Timelocked Increases (`<= +1,000 bps` Step) & Exit-Only `unstakebp(x > 0)` (`bpunbonds`, `#16`):**
   - Sets `DEFAULT_BP_COMMISSION_BPS = 5000` (`50%` = `MAX_BP_COMMISSION_BPS`) on newly created `bpstakers` rows so a BP's initial commission choice (`0..5000 bps`) applies **immediately** as a decrease (`commission_bps <= current`), while any subsequent commission *increase* enforces `commission_bps - current <= 1000` (`+10%` max step) and queues in `bppoolcfg` (`has_pending_commission = true`, `pending_commission_bps`, `commission_effective_at = now + 345,600 s` / `96 h`), promoting automatically in `distribute` or via `applybpcomm(caller, bp_account)` once matured.
   - Replaces deposit-timestamp locks with 2-step exit-initiated unbonding: `unstakebp(staker, bp_account, spax_units)` with `spax_units > 0` **always** initiates a new `72 h` exit from active `staked_spax` into `bpunbonds` (even if a matured `bpunbonds` row already exists) and immediately erases zero-balance `stakerdivs` rows (`0` RAM leak), while matured unbonds are released exclusively via `claimbpunbnd(staker, bp_account)` (or `unstakebp(..., 0)`).

---

## Quantelope REX (`eosio.rex`) & Built-In `QRC <-> SPAX` AMM Bundle — **LIVE Since `2026-12-28` (`15/15` Deployed WASM32)**

> **Status:** **DEPLOYED.** Live on-chain `eosio.rex` (`952ee5624c20b36abfb5949f2b0338b5aff0f277ff64801ab8fbe56352395986`, `13` actions / `8` tables), superseded on `eosio` (`05d73a38… -> 0f9f4c87…`) and `qrandom.para` (`a068fe32… -> 74bfa853…`) by the `#16` bundle above.

1. **Dedicated Quantelope REX + `24h` PowerUp Resource Market (`contracts/quantelope_rex/`, `eosio.rex`):**
   - `SPAX` stakers (`rex_stake` / `buyrex`, `72h` maturity, `1,000` dead REX shares locked to `eosio.null`) earn auto-compounding yield from `24h` PowerUp CPU/NET burst rentals (`powerup`, payable in `SPAX` or `QRC`) plus `20%` of L1 RAM fees (`ramfee_rex_pool`), delegating resources via `eosio::rexrentres` strictly isolated from `eosio::voters` and validator own-bonds.
2. **Canonical `QRC <-> SPAX` `30-bps` Constant-Product AMM & `1h` Pre-Swap EMA-TWAP Oracle (`eosio.rex` + `qrandom.para`):**
   - Moves the canonical `QRC <-> SPAX` `30-bps` AMM into `eosio.rex` (`1,000` dead LP shares locked to `eosio.null`), computes manipulation-resistant `1h` pre-swap integer EMA-TWAP (`twap_qrc_per_spax_e8`) + Q32 cumulative price accumulators, adds 1-step `refillqrc` (`SPAX -> AMM -> QRC -> qrandom.para::buycred_auto`), closes direct `SPAX` `buycred`, and removes the dead legacy `"issue"_n` branch from `qrandom.para` (`0` `issue` calls).

---

## Wave-2 `qrandom.para` Bundle — **LIVE Since `2026-12-28` (Block `1,820,859`)**

> **Status:** **DEPLOYED.** Live on-chain `qrandom.para` `code_hash = 8b6c56a1050086609e6f813fde1a7491ccfe5610a189a90cd44854694b2c9e85` (`531,645 B`, `89` actions / `51` tables) since the zero-downtime in-place upgrade at chain block `1,820,859` on `2026-12-28` (`14/14` contracts verified unchanged otherwise). Following fleet migration to `committkt5`, `guardcfg2` is now locked to `{require_committee_hash = true, exclude_own_group = true, max_exclusion_cooldown_sec = 7200}` (`tx 8da7c1885031874886c009e0449920090191b3fcf8a46d3dcaa13fa9f22b8526`), retiring legacy `committkt4` without `committee_hash`.

1. **Pre-Commit Committee Binding (`committkt5` + `committee_hash`, `#12`):**
   - Adds `committkt5` (`committkt4` fields + `checksum256 committee_hash = SHA256("SP8DE_TKT_COMM_HASH_V1" || LE64(g_0) || ... || LE64(g_{n-1}))` over the canonical `uint64`-sorted committee). After running the pre-commit expiry sweep, `qrandom.para` recomputes the expected committee and rejects any stale off-chain view atomically (`"committkt5 committee_hash mismatch — refresh guardmeta and retry"`), eliminating unverifiable-share tickets across exclusion boundaries.
2. **Non-Skippable `SP8DE_GUARD_COMM_V2` Seed & Own-Group Guardian Exclusion (`#12`):**
   - `committkt5` derives its `La Fortuna` guardian committee seed from `genmeta[generator].last_ticket_seq + 1` under `"SP8DE_GUARD_COMM_V2"` (preventing caller `seq_num` skipping from steering committees) and skips guardians sharing the generator's `operator_group_id` whenever `>= n` live guardians exist outside that group (`guardcfg2.exclude_own_group = true`).
3. **Non-Resetting `guardhb` Miss Counter & Escalating Repeat-Exclusion Cooldown (`#12`):**
   - `guardhb` clears `auto_excluded` / `excluded_until` on reconnect without zeroing `consecutive_missed_acks` (only a verified `ackticket` resets `consecutive_missed_acks = 0`), and scales repeat exclusion cooldowns (`1x = 300 s` -> `6x = 1,800 s` -> `min(max_exclusion_cooldown_sec, 24x) = 7,200 s`).
4. **Validator Own-Bond Pool Weighting & `30%` Default Commission (`distribute`, `#16`):**
   - Counts a validator's own `eosio::voters[bp].staked` weight directly inside its `45%` BP pool split (`100%` direct to `bp_account`, `0%` commission leak to external backers) so `commission_bps` applies strictly to external `bp_stake:<bp>` backers, and updates `DEFAULT_BP_COMMISSION_BPS` for new producer rows to `3000` (`30%`).
5. **Off-Chain Fast Reveal Watcher, Explicit `V1`/`V2` Committee Pinning & Tier-1 Probation Auto-Heal (`generator-packet`, `#12`):**
   - Adds a dedicated `1.2 s` thread-safe background reveal watcher (`start_fast_reveal_watcher`, zero USB serial port access), near-deadline (`<= 8 s`) `REVEAL_RECHECK_HOLD_SEC` bypass for dropped P2P transactions, and `p50` / `p99` reveal latency telemetry.
   - Pins explicit `use_v2=use_tkt5` on `select_ticket_committee_for_commit` (keeping non-`committkt5` callers on `SP8DE_GUARD_COMM_V1`), automatically emits `submitbatch3` liveness frames (`_maybe_probation_heal`, burned on-chain with zero `randpool` insertion) whenever `genmeta.tier == 1` even if `enable_randpool = false` and `batch_version = 2`, and sets `eos-vm-oc-enable = all` + `max-transaction-time = 500` in `node-bundle/config/config.ini`.

---

## 0. Current Live `15/15` Contract Release (`2026-12-30` Wave-2.3 REX/System/Solvency Hardening + `#16` BP Election/Pool/Commission)

| On-Chain Account | Source Tree (`contracts/`) | ABI (`act / tbl`) | Live `code_hash` (`/v1/chain/get_code_hash`) |
|---|---|---|---|
| `eosio` | `contracts/quantelope_system/` | `31 / 12` | `e927963baf905797d5abd29ac2646a1fd9fb0ef5f88789b70a5489a95d2ba6ad` |
| `eosio.rex` | `contracts/quantelope_rex/` | `17 / 8` | `5406ab9d7a8dcd261094c819b84aa2886ebaad6f9c8c7c005fdb9a3b07bfe6a3` |
| `eosio.token` | *(stock Antelope reference token: `4,SPAX` / `4,QRC`)* | `6 / 2` | `1131248e7654a98bd27c7deb2ea0fdbf85dd65e663730784cc32708d6869ddcb` |
| `qrandom.para` | `contracts/qrandom_paradice/` | `97 / 54` | `7c6978f1c64ddb2fe554a3335cac17b21022f7cb1d1a01bbf2024f2052e965ea` |
| `paradice.app` | `contracts/paradice/` | `109 / 30` | `aa3a165537df50898c987e9da20962f448fe5a005ecd63dfde558c06f8bb6a13` |
| `spade.migr` | `contracts/spade_migr/` | `13 / 7` | `c645361f679e5747dd1890ab77cbf7731c011a1737e243bc634165ec745676de` |
| `spade.cert` | `contracts/spade_cert/` | `19 / 7` | `9c6c5b1dde65f48b323df259ae44cda1e035f0c71eb951bdd50dc0dd36658f9d` |
| `spade.gov` | `contracts/spadegov/` | `21 / 9` | `212c4f25efeba828baae1d41a1a50b232b895a1008318d14e3fd70f71db63247` |
| `spade.guard` | `contracts/agentguard/` | `14 / 5` | `eb2dcf857300965aea1a82a295b1e8d75bf342c544049370cb9362bccdb5ddd9` |
| `spade.l1g` | `contracts/l1guardian/` | `17 / 10` | `7aeb68c147da807c13b21c1d4848171ffc7b3fd55a13d49bef1c7741abbf528d` |
| `spade.htlc` | `contracts/sp8de_htlc/` | `15 / 4` | `6db469ecf5439da936732fcd5fcc1672a8255812c0d59f6c630af9f3c12a6426` |
| `spade.roul` | `contracts/sp8de_roulette/` | `20 / 8` | `1cec3af085fdfa9c0df640382dc508f8d2fade12cea8bd75b7c16cc23e6ba619` |
| `spade.bj21` | `contracts/sp8de_blackjack/` | `29 / 8` | `7e51f1fb93bf51a8ce53b5172625587a2662194033e40eda0d066e120a9ce5b8` |
| `spade.arcade` | `contracts/sp8de_arcade/` | `30 / 11` | `1372fa30e9c5145c8ae878b153e9d5931c9f0f2147a4298e0cc9c360010a3a44` |
| `spade.chess` | `contracts/sp8de_chess/` | `21 / 7` | `4bc30cb7bfe80d87cd9ed07bc0e19f1d0af0af60e78e58f058a089e92bff56b9` |

### What Shipped in Wave 1 & Multi-Operator Hardening (`eosio` `31cf544f…`, `qrandom.para` `6566baa0…`, `spade.migr` `c645361f…`, `spade.arcade` `1372fa30…`)
0a. **72-Hour Validator Unbonding, Approved/Slashed Bond Floor, On-Chain BLS12-381 G2 PoP & Packet Hardening (`eosio` `31cf544f…`):**
   - Adds `eosio::undelegatebw` + `eosio::refund` (`refunds` table, `REFUND_DELAY_SEC = 259,200 s`), enforces the `100,000.0000 SPAX` `valgate` own-bond floor across **all approved or slashed** producers (`producers.approved || prodmeta.slashed`), freezes `eosio::refund` while `prodmeta.slashed == true`, and adds `eosio::regpqfinkey2` verifying both prime-order BLS12-381 G2 Proof-of-Possession (`BLS_PRIMITIVES2` `bls_g1_weighted_sum` / `bls_g2_weighted_sum` + RFC 9380 `XMD:SHA-256` + `bls_pairing`) and FIPS-204 `ML-DSA-65` PoP on-chain.
   - Ships standalone OpenSSL-3-safe `node-bundle/sp8de_validator_keygen.py` (`--network none`), `vote-threads = 2` relay defaults in `node-bundle/config/config.ini`, `10.0 s` read-after-write `revealtkt2` hold + pre-sweep committee projection in `generator-packet/`, and automatic `guardhb` reconnect recovery in `guardian-packet/`.
0. **`spade.arcade` Rake-Surplus Reconciliation & Solvency Guard (`1372fa30…`):**
   - Adds `syncrake(admin)` and an explicit `claimrake` obligation-surplus check (`onchain_token_balance >= balances + table_vaults + pending_wagers + sweep`) so player balances and LP vaults are strictly prioritized and `accrued_rake_spx` reconciles cleanly to `0` conservation diff.
1. **Symmetric Validator `100,000.0000 SPAX` Own-Bond, Operator Diversity & `claimbprew` Self-Stake Fix (`eosio` + `qrandom.para`):**
   - `eosio` (`valgate` singleton + `prodmeta` table; `setvalgate`, `setprodgroup`, `slashprod`): Enforces `>= 100,000.0000 SPAX` validator own-bond (`eosio::voters[bp].staked + qrandom.para::stakerdivs(bp)[bp].staked_spax`), `max_validators_per_group = 1` active finalizer diversity per `operator_group_id`, and `>= 3` active finalizers safety floor.
   - `qrandom.para` (`bpgate` singleton + `bpqcstats` table; `setbpgate`, `syncbpstats2`, `claimbprew`): Weights the `45%` BP + staker pool by blocks produced and Catalysis Dual-QC finality participation (`qc_weight_bps = 5000`), excludes under-bonded or slashed BPs, and fixes `claimbprew(bp_account, bp_account)` so a self-staked BP atomically settles and claims **both** its `commission_bps` share and its own `stakerdivs[bp_account]` dividend.
2. **Per-Ticket `(n = 5, t = 3)` `La Fortuna` Guardian Committees & `30 s` Auto-Liveness Exclusion (`qrandom.para`):**
   - `guardcfg` singleton + `guardmeta` & `tktcommittee` tables (`setguardcfg`, `setguardgrp`, `guardhb`, `sweepguardlv`): Selects a race-free deterministic `n = 5` committee per ticket (`SP8DE_GUARD_COMM_V1`, `max_per_operator_group = 2 < threshold_t = 3`), automatically sweeps expired `30 s` `PENDING_VERIFY` tickets to exclude unresponsive guardians (`guardhb` clears exclusion immediately on recovery), and weights epoch `10%` `guardrewards` pro-rata by `guardmeta.epoch_acks`.
3. **Burn-Attested Tranche Migration (`spade.migr` Option B — Published Pre-Lock for Review):**
   - `burnoracles` singleton + `burnvotes` & `holderburns` tables (`setburncfg`, `attestburn`, `claimtranche`): Adds `3-of-5` threshold Ethereum/Sepolia burn-or-lock receipt attestation (`SP8DE_ETH_BURN_V1` indexed `byreceipt`) and cumulative EIP-191 tranche claims with monotonic per-holder `expected_nonce` (`spade.migr::config` intentionally left uninitialized pending external review before `initroot` / `lockroot`).

### Previously Shipped (`2026-12-26` `SPAX` Gate & 2-Step `reqbeacon`)
1. **Protocol-Wide `SPAX` Staking & Bond Gate (`spaxgate` singleton, `setspaxgate`):**
   - **Guardian `50,000.0000 SPAX` Bond Gate (`enforce_guardian_spax_bond = 1`):** Cross-reads `spade.l1g::guardians` so only active bonded guardians (`>= 50,000.0000 SPAX`) can call `ackticket` or accrue `10%` `guardrewards`.
   - **Consumer `>= 1.0000 SPAX` Stake Gate (`enforce_consumer_spax_stake = 1`):** Requires `>= 1.0000 SPAX` staked across `eosio::voters`, `spade.gov::govstakes`, `qrandom.para::bondbackers`, or `spade.l1g::guardians` before purchasing or consuming randomness (`buycred`, `reqbeacon`, `draw5`, etc.). Faucet-created accounts automatically receive `50.0000 SPAX` staked (`10` NET + `40` CPU via `eosio::delegatebw` with `transfer=true`).
2. **2-Step Encrypted Beacon Request Enforcement (`enforce_two_step_reqbeacon = 1`):**
   - Direct 1-step `assignbeacon` is restricted to `qntcrank1111` / admin / verifier. External consumers use the commit-after-request 2-step lane (`reqbeacon` → post-request anchor beacon → `fulfillreq` → `drawbeacon`), implemented end-to-end in `consumer/infra/qrn_engine/qrng_consumer.py` (`stake` + `reqbeacon` subcommands).
3. **Commit-Before-Bet Beacon Provenance (`beaconmeta` table) & Inactive BP Pruning (`prunebpstkr`):**
   - `qrandom.para::beaconmeta` records exact `assigned_at` and `distinct_group_count` per drawn beacon, and `sp8de_game_sdk` (`entropy_pool_policy.hpp`) verifies both pre-bet ticket commitment (`[CRIT-02]`) and post-bet `beaconmeta.assigned_at` across Roulette, Blackjack, Arcade, and Chess.
   - `prunebpstkr` cleans stale `0-stake` non-producer rows from `bpstakers`.
4. **Full System & L1 Guardian Sources Published (`eosio` `8e1c5ace…` & `spade.l1g` `7aeb68c1…`):**
   - `contracts/quantelope_system/` (`regproducer`, `regpqfinkey` FIPS-204 `QUANTELOPE_PQFIN_POP_V1` verification, `approveprod` automatic schedule push, `delegatebw` `transfer` semantics) and `contracts/l1guardian/` (3-of-5 FROST Taproot guardian `50,000.0000 SPAX` bond & fraud-proof slashing) are now published alongside updated `node-bundle/VALIDATOR_AND_GUARDIAN_ONBOARDING.md`.
