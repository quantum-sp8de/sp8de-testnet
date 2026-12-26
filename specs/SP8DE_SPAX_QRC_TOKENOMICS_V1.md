# SP8DE Canonical Dual-Token Economics (`4,SPAX` + `4,QRC`), Encrypted Photonic Market & `La Fortuna` Quantum Lottery Specification (`v1.0`)

- **Status:** Approved Canonical Economic & Protocol Specification (`v1.0` — 2026-12-22)
- **Foundational Invariant (`ZERO-PRNG-01`):** **Pseudo-randomness is strictly prohibited across every layer of SP8DE.** All encrypted-ticket market selections, `La Fortuna` lottery draws, and rotating committee selections MUST derive exclusively from **`La Fortuna` physical photonic quantum entropy** (multi-device `QCicada` optical shot-noise beacons finalized under Catalysis `1.0 s` post-quantum consensus).
- **Companion Specification:** [`R30_SEED_PROVENANCE_AND_HWBATCH_GOVERNANCE.md` (`v2.1`)](./R30_SEED_PROVENANCE_AND_HWBATCH_GOVERNANCE.md)

---

## 1. Dual-Token Separation of Duties: `4,SPAX` vs. `4,QRC`

SP8DE separates **sovereign capital & network resource collateral (`4,SPAX`)** from **earned quantum randomness & infrastructure fuel (`4,QRC`)** so that infrastructure rewards never dilute sovereign capital and rising token prices never turn SP8DE into a rich-only whale chain.

| Property | **`4,SPAX`** *(Sovereign Capital & Stake Asset)* | **`4,QRC`** *(Quantum Resource & Randomness Currency)* |
| :--- | :--- | :--- |
| **Supply Cap & Emission** | **Fixed hard cap: `8,888,888,888.0000 SPAX` (`0.00%` inflation forever).** Zero `SPAX` is ever minted as block or generator rewards. | **Demand-recycled + Burn-on-Use.** Earned exclusively by Block Producers (+ their `SPAX` Voter-Stakers), Threshold Guardians, and winning `QCicada` Quantum Generators; recycled from real consumer spend with permanent burn on every draw (zero blind unbacked printing). |
| **Core Utility** | **"Stake to Deploy, Back & Secure":**<br>1. Staked for **RAM / CPU / NET** (`quantelope_system`) by game studios, dApps, and operators deploying smart contracts.<br>2. Staked on **Block Producers** (earning daily `QRC` dividends) and **Delegated Stick Bond Vaults** (`80/20` split).<br>3. Locked as slashable collateral for Generators, Guardians (`spade.l1g` / `qrandom.para`), and `LP Vaults` (`paradice.app`).<br>4. Native game bankroll, tournament buy-ins, `0%`-fee `spade.htlc` Taproot swaps, and Two-House Governance (`spade.gov`). | **"Earned & Traded Quantum Fuel":**<br>1. Paid as the **sole protocol reward token** to BPs, `SPAX` stakers, Guardians, and winning `QCicada` Generators.<br>2. Freely tradeable internally on-chain (`QRC <-> SPAX` DEX/AMM).<br>3. Spent by every game contract, studio, enterprise PKI (`spade.cert`), and AI agent to fund `quant.random` / `qrandom.para` **prepaid non-transferable utility credits** at **stable utility pricing** to unlock encrypted quantum tickets, plus micro-`PowerUp` burst compute. |
| **Value Accrual** | Every new game contract, `LP Vault`, BP voter, `QCicada` stick, Taproot guardian, and AI agent locks more `SPAX` out of liquid float with zero emission sell-pressure. | Mandatory **`15%` burn/sink** on every randomness draw destroys `QRC` continuously, forcing automated game-contract treasuries and AI consumers to buy `QRC` from BPs and Generators on the internal `QRC <-> SPAX` market. |

---

## 2. The Encrypted Photonic Randomness Market & `La Fortuna` Generator Lottery

### 2.1 Ending Unbought Plaintext Volume Spam
Paying generators merely for uploading plaintext numbers (`randpool` `values.size()`) incentivized RAM spam, paid for unbought inventory, and exposed future pool rows on-chain (`sp8de-exchange` `#3`). Under `v1.0`:
1. **Encrypted Shelf Only (`committkt4`):** Bonded Mode-2 `QCicada` generators maintain a bounded shelf of **encrypted tickets** (`SHA-256` seed-frame commitment + `5 x 1,148 B` `ML-KEM-768` post-quantum guardian backup shares + `0x51` silicon attestation, using the generator's own paid RAM slots). **Zero numbers are visible before purchase.**
2. **Quantum Market Selection (`La Fortuna` — Zero Pseudo-Randomness):**
   - When a game table, dApp, `spade.cert` key ring, or AI agent consumes **prepaid non-transferable utility credits** (settled at **stable utility pricing** via `QRC`), `qrandom.para` derives an unsteerable selection index directly from the **latest finalized `La Fortuna` quantum beacon digest + Catalysis `BLS12-381` QC context** (`N_win`, White Paper v5.3 `§La Fortuna`) to select **`k = 3` encrypted tickets across `3` distinct `operator_group_id`s** from the active shelf.
   - Neither the player, the game studio, nor any generator can know in advance which `3` encrypted tickets will win the market draw or what quantum bytes lie inside the other `2` operators' tickets.
3. **`30 s` Reveal & Automatic Guardian Rescue:**
   - The `3` selected generators have **`TICKET_ASSIGNED_REVEAL_TTL_SEC = 30` (`30 s`)** to execute `revealticket2` (proving `0x51` enrolled-stick origin on-chain) and collect their **`QRC` Direct Ticket Sale reward**.
   - **Liveness Timeout (`> 30 s`, `RECOVERED_VERIFIED`):** `3-of-5` Guardians reconstruct and verify the `96 B` `0x51` seed frame via `recovticket` so the game draw completes without delay. Because the Guardians performed the reveal work, **the offline generator's `QRC` ticket reward is paid directly to the recovering Guardians**, and the offline generator enters automatic probation (after `1` tolerated miss per `10 min` window) with **zero `SPAX` bond slash**.
   - **Provable Cryptographic Fraud (`FAULT_UNVERIFIED`):** If reconstructed shares fail `seed_frame_digest` or `gensticks.stick_pubkey_r1` P-256 signature verification, `qrandom.para` **confiscates 100% of the generator's locked `SPAX` bond** (`100%` victim restitution first, then `50%` Treasury / `30%` Burn / `20%` Reporter per `HR-04`) and permanently drops the generator.

---

## 3. Canonical `45 / 10 / 15 / 15 / 15` `QRC` Waterfall

Every `100%` (`10,000 bps`) of `QRC` spent to fund consumed randomness credits splits deterministically on-chain:

| Bucket | Share (`bps`) | Distribution & Incentive Mechanics |
| :--- | :---: | :--- |
| **1. Active `21` Block Producers + Their `SPAX` Voter-Stakers** | **`45%`** (`4,500 bps`) | Distributed across all active BPs pro-rata by **`blocks_produced + catalysis_finality_qcs_signed`** (`~2.14%` per BP at `21` BPs with `100%` uptime). Each BP splits its share automatically on-chain between:<br>• **BP Node Commission (`commission_bps`, e.g. `30%–45%`)** covering dedicated NVMe/ECC-RAM/bandwidth OpEx, and<br>• **`SPAX` Voter-Staker Dividends (`55%–70%`)** paid in `QRC` pro-rata to every `SPAX` holder staked behind that BP.<br>*(Augmented by `80%` of `eosio.ram` fees and `PowerUp` burst CPU/NET rentals.)* |
| **2. Threshold Guardians (`qrandom.para` + `spade.l1g`)** | **`10%`** (`1,000 bps`) | Paid pro-rata by timely `ackticket` post-quantum `ML-KEM-768` share verifications + active Taproot FROST liveness, **plus `100%`** of any offline generator's forfeited `15%` ticket-sale fee whenever Guardians execute `recovticket`. |
| **3. Quantum Generators — Direct Encrypted Ticket Sales** | **`15%`** (`1,500 bps`) | Paid **only** to the `k` (`3`) generators whose encrypted tickets were drawn by `La Fortuna` quantum entropy for that consumption event and revealed within `30 s` (`5%` each on a 3-stick draw; `0 QRC` for unpicked spam). Over millions of draws per month, active high-health (`>= 9,500 bps`) sticks earn a smooth baseline `QRC` floor covering power + hardware ROI. |
| **4. Quantum Generators — Winner-Take-All `La Fortuna` Jackpots** | **`15%`** (`1,500 bps`) | Escrowed into three on-chain **Winner-Take-All Quantum Lottery Pots** drawn exclusively by multi-operator `La Fortuna` photonic beacons across sticks that fulfilled encrypted tickets at `>= 9,500 bps` NIST health:<br>• **`30%` Hourly Photonic Winner** (`1` winning stick / hour)<br>• **`45%` Daily Grand Beacon Winner** (`1` winning stick / 24h)<br>• **`25%` Weekly Mega-Pot Winner** (`1` winning stick / 7d)<br>Delivers asymmetric `100x–5,000x` `QRC` excitement for `$250` `QCicada` hardware owners with **zero extra `QRC` inflation**. |
| **5. Permanent `QRC` Burn + Protocol Reserve** | **`15%`** (`1,500 bps`) | **`12%` (`1,200 bps`) Permanently Burned** (`eosio.token::retire`) + **`3%` (`300 bps`) Protocol / Insurance Reserve**. Ensures `QRC` burned per draw permanently shrinks liquid supply unless real consumer demand buys `QRC` off the internal `QRC <-> SPAX` market. |

### 3.1 Anti-Dilution Supply Law for `QRC`
- **No Unbacked Block Printing:** Unlike legacy dual-token chains that emit fixed daily rewards regardless of usage, `QRC` rewards are **demand-recycled** from real game, PKI, and AI credit consumption.
- **Utilization-Throttled Bootstrap Reserve (Pre-Allocated, Finite):** During early network ramp-up when daily game draws are below baseline hardware OpEx, a finite pre-escrowed Bootstrap Reserve supplements BP/Generator epochs and **throttles linearly to `0.0000 QRC`** as organic daily credit spend crosses target utilization — guaranteeing net-deflationary `QRC` at steady state.
- **Automated Game-Contract `QRC` Refill:** Game smart contracts (`paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21`, `spade.chess`, 3rd-party tables) maintain an on-chain credit watermark that automatically swaps a small fraction of table `SPAX` rake into `QRC` via the internal `QRC <-> SPAX` AMM whenever utility credits drop below threshold.

---

## 4. "Not a Rich-Only Blockchain" — Anti-Whale & Open-Access Guarantees

To ensure rising `SPAX` and `QRC` prices never price out players, hobbyists with a `$200` `QCicada` stick, or indie game developers:

1. **Zero-Barrier Gameplay (`$0` `SPAX` Required for Players):**
   - `@spade.play` session keys + table/faucet bandwidth sponsorship let players join Poker, Chess, and Arcade tables with zero upfront `SPAX` resource purchases.
2. **Stable Utility Pricing (`quant.random` / `qrandom.para`):**
   - `quant.random` balances are strictly **prepaid non-transferable utility credits** with **stable utility pricing** (e.g., `$0.005` equivalent per quantum draw). As `QRC` appreciates `10x` against stable utility value, the `QRC` cost per credit adjusts `10x` lower (`0.1x QRC` per draw) via the `48h`-timelocked schedule/AMM TWAP — keeping game operating costs at fractions of a cent while increasing each `QRC` token's draw-purchasing power `10x`.
3. **Delegated `SPAX` Stick Bond Vaults (`80 / 20` Open Hardware Entry) + Dynamic Single-Stick Floor:**
   - **Self-Bonded Stick:** Single-stick bond requirement tracks a hardware-anchored floor (`~2x` retail hardware cost, governed within safety bands, scaling progressively only when one operator bonds `> 3` sticks) and keeps **`100%`** of earned `QRC` sales and `La Fortuna` Jackpots.
   - **Delegated Stick Bond Vault (`0` Own `SPAX` Needed):** Any community member owning a physical `QCicada` stick can open a Delegated Bond Vault where `SPAX` holders supply the slashable bond; smart contract splits **`80%` of all earned `QRC` (both direct ticket sales and Winner-Take-All `La Fortuna` Jackpots) to the Stick Operator** and **`20%` to the `SPAX` Bond Backers**.
4. **Indie Developer Micro-Rentals (`PowerUp`):**
   - Indie builders can rent 24-hour / 30-day RAM & burst CPU/NET for pennies in `QRC`/`SPAX` instead of locking whale-sized `SPAX` bags upfront.
5. **Two-House Governance (`spade.gov`) & Anti-Cartel Validator Rotation:**
   - Constitutional and randomness-policy changes require dual passage across staked `SPAX` **and** active verified hardware operators (`1` capped voice per active `operator_group_id`), preventing exchange whales from capturing protocol rules.
   - Standby validators (`#22+`) earn from the **`10%` Threshold Guardian pool**, with an optional `18` stake-elected + `3` `La Fortuna`-rotated high-uptime community validator schedule on Mainnet.

---

## 5. Autonomous AI Agent Participation (Beyond Gameplay)

Protected by **`spade.guard`** (`agentguard.wasm`: Zero-Key-Visibility enclave signing, rolling spend caps, Merkle contract/action allowlists, and `1.0 s` `pauseagent` kill-switch), autonomous AI agents participate as five non-gaming economic engines:

1. **Internal `QRC <-> SPAX` AMM Market Makers & Arbitrageurs:** Quote tight 24/7 spreads so BPs and `La Fortuna` jackpot-winning Generators swap `QRC -> SPAX` instantly and game contracts auto-refill `QRC` with minimal slippage.
2. **Cross-Chain `SPAX <-> BTC Taproot / LTC / ETH` Market Makers (`spade.htlc`):** Provide `0.00%`-protocol-fee Schnorr Adaptor (`bc1p...` / `tb1p...`) and HTLC atomic swap liquidity.
3. **Autonomous `LP Vault` Quarter-Kelly Risk Quants (`/capital`):** Rebalance `SPAX` across `rake.lp`, `dice.lp`, `spin.lp`, and `odds.amm` under strict exposure bounds.
4. **Paid Keeper & Fraud-Proof Micro-Bounty Bots:** Earn `QRC` micro-bounties for permissionless table maintenance (`prunetickets`, `pruneqc51`, expired-round settlement) and `20%` Reporter bounties on `spade.l1g` Taproot fraud proofs.
5. **External Verifiable Fair-AI Buyers:** Off-chain AI agents (raffles, randomized audits, fair matchmaking, stochastic simulations) spend `QRC` via MCP to attach immutable `QCicada` photonic proofs to every decision.

---

## 6. Live Testnet Full Dual-Token Cutover Blueprint (`4,SPX -> 4,SPAX` + `4,QRC`)

To transition the live Quantelope Testnet (`225325e62dbf...`) to **`4,SPAX` + `4,QRC`** with **1:1 `SPX -> SPAX` preservation, zero chain rebirth, and zero interruption to external `QCicada` generator daemons (`epacegen1111`, `epacegen2222`)**:

1. **Token Creation on `eosio.token`:**
   - Create `8,888,888,888.0000 SPAX` (`4,SPAX`) and `1,000,000,000.0000 QRC` (`4,QRC`, demand-recycled + burn-enabled) on `eosio.token`.
2. **Atomic 1:1 `4,SPX -> 4,SPAX` Escrow & Balance Migration (`spade.migr`):**
   - Notice `epacegen1111`/`2222` daemons (`submitbatch2`/`3`, `committkt3`/`4`, `revealticket`/`2`) pass **zero token symbol strings** on the wire (`genescrow.locked_spx_units`, `generators.staked_spx_units`, `spade.l1g::guardians.bond_spx`, and `paradice.app` LP balances are stored as symbol-agnostic `int64_t` 4-decimal base units!).
   - Migrate every protocol contract's held `4,SPX` backing (`qrandom.para`, `spade.l1g`, `paradice.app`, `spade.htlc`, `eosio.stake`, `eosio.ram`, `spade.faucet`, `spade.treasury`) + liquid user `4,SPX` balances **1:1 into `4,SPAX`** (`spade.migr::convertspx` remains open permanently for any residual `4,SPX` holder).
3. **Contract Symbol & `45/10/15/15/15` Upgrade Wave (Mandatory Isolated `--network none` Rehearsal First):**
   - Update core symbol constant `SPAX_SYMBOL = symbol("SPAX", 4)` and reward symbol `QRC_SYMBOL = symbol("QRC", 4)` across `quantelope_system`, `qrandom.para` (with internal `QRC <-> SPAX` constant-product swap pool + `45/10/15/15/15` waterfall + `La Fortuna` Hourly/Daily/Weekly Jackpot pots), `paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21`, `spade.chess`, `spade.gov`, `spade.htlc`, `spade.l1g`, and `spade.migr`.
   - Update Faucet (`5,000.0000 SPAX` + starter `QRC`/utility credits), Explorer, `sp8de.com` / `app.sp8de.com`, and Android Arena APK (`v2.7.0`) in lockstep after rehearsal passes `100%` of conservation and daemon-continuity invariants.
