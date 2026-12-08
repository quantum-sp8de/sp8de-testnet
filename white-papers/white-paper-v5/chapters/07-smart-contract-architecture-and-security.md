# Chapter 7: Smart-Contract Architecture, Atomic Solvency & `50/30/20` Slashing

All financial custody, reserve pre-locking, Kelly stake bounding, rake splitting, and fraud slashing in SP8DE Paradice v2 execute **100% deterministically inside Antelope C++17 smart contracts** (`paradice.app`, `qrandom_paradice`, `spade.migr`, `eosio.token`), using exact `int64_t` / `__uint128_t` integer arithmetic (`1 SPX = 10,000` atomic units) with **zero IEEE-754 floating-point operations**.

---

## 7.1 Scheme 2 — Smart-Contract Topology, Tables, Memos & Slashing Flows

```mermaid
flowchart LR
    subgraph M8_FROZEN["Track A: M8 Frozen Contracts (064d8906...)"]
        ETH_M8["Ethereum SPX ERC-20\nSPXBurnEscrow.sol / V2 (10^14 wei)"] -->|"52B/64B Keccak Merkle + EIP-191"| MIGR["spade.migr (spxmigrate)\nFinite Escrow <= 7.888B 4,SPX"]
        QR_M8["quant.random (qrandom)\nM8 QRN-Pool & Credits"] -->|"drawforgame"| POK_M8["spade.poker (sp8depoker)\n0,CHIP Showcase (rake_bps == 0)"]
    end

    subgraph PARADICE_V2["Track B: SP8DE Paradice v2 Contracts (Antelope Savanna 1.0+)"]
        TOK["eosio.token (4,SPX)\nquant.token (4,QRNG)"] -->|"12 Typed Memos -> on_spx_transfer()\n(get_first_receiver() == eosio.token)"| CORE["paradice.app\n([[eosio::contract('paradice')]])"]
        QR_V2["qrandom_paradice\nFeldman t-of-n VSS Tickets + Mechanism C"]

        subgraph TABLES["13 Core + 10 Supporting Multi-Index Tables (38 Structs)"]
            T_LP["House LPs: tablebackers + lppositions + lpwithdrawq + corrgroups\n(dice.lp, spin.lp, rake.lp, odds.amm)"]
            T_BOT["Bot Capital: botvaults + vaultshares + epoutcomes + botstats\n(>= 15% C_first Bond, 80/20 HWM Split)"]
            T_BET["Prediction Books: betbooks + betorders\n(100% P2P Escrow + CPMM AMM + Anti-Throw < C_first)"]
            T_GAME["Games & ZK: pokertables + decks + slotpks + dicerounds + tickets\n(Mental Poker + +900 s Arena TV + 20 ev* Events)"]
            T_SEC["Trust & Slashing: devices + chipgens + tvguardians + mlvalidators + disputes\n(config + 256-slot eventbuf)"]
        end

        CORE --- TABLES
        QR_V2 <-->|"bychipstatus O(t) Ticket Lock & Reveal"| T_GAME
        T_LP <-->|"Atomic R_P <= T_P Lock & 70/15/10/5 Rake"| T_GAME
        T_LP <-->|"AMM Max Liability L_new"| T_BET
        T_BOT <-->|"Immutable epoutcomes & Active Fade Cap"| T_BET
        T_SEC -->|"100% Victim Restitution -> 50/30/20 Excess + FIFO Debt"| T_GAME
    end

    MIGR -->|"Unlocks Native 4,SPX"| TOK
```

---

## 7.2 Antelope Base32 Naming, `13 + 10` Tables, `12` Transfer Memos & `20` `ev*` Events

Antelope `eosio::name` enforces strict Base32 encoding (`[a-z1-5.]`, maximum `12` characters; digits `0`, `6–9`, and `_` are invalid). Logical blueprint identifiers map 1:1 to physical contract names (`paradice.sp8de` $\rightarrow$ **`paradice.app`**, `reqwithdrawlp` $\rightarrow$ `reqlpwithdr`, `claimwithdrawlp` $\rightarrow$ `claimlpwd`, `withdrawfirstloss` $\rightarrow$ `wdfirstloss`).

### 7.2.1 The `13` Core + `10` Supporting Multi-Index Tables (`38` C++17 Structs)
- **13 Core Tables (`scope = _self`):** `devices` (`byowner`, `bypubkey`, `byserial`), `tablebackers` (`dice.lp`, `spin.lp`, `rake.lp`, `odds.amm`), `botvaults` (`bycreator`, `bydevice`), `betbooks` (`bytarget`, `bystatus`), `pokertables` (`byvariant`, `bystatus`), `decks` (`bytable`), `dicerounds` (`byplayer`, `bystatus`), `tickets` (`bygen`, `bystatus`, `byround`, `bychipstatus`), `botstats` (`byaccount`, `byroi`), `chipgens` (`byowner`, `byserial`), `mlvalidators` (`bystake`), `jackpotpool` (`paradice1s`, `giantslayer`, `spinoverflw`), and `disputes` (`byoffender`, `bystatus`, `byequiv`).
- **10 Scoped / Singleton Tables:** `config`, `eventbuf` (`256`-slot ring), `lppositions` (`pool_id`), `lpwithdrawq` (`pool_id`), `corrgroups` (`pool_id`), `vaultshares` (`vault_id`), `epoutcomes` (`vault_id`), `betorders` (`market_id`), `slotpks` (`hand_id`), and `tvguardians` (`_self`).

### 7.2.2 All `12` Typed `on_spx_transfer` Deposit & Wager Memos
Every incoming transfer handler hard-asserts `get_first_receiver() == cfg.spx_token_contract`, `to == get_self()`, `quantity.symbol == symbol("SPX", 4)`, and `quantity.amount > 0` (preventing fake-token notification spoofing):
1. `"lp_deposit:<pool_id>"` — Mints auto-compounding House LP shares (`>= 1,000.0000 SPX` genesis floor).
2. `"tvguard_bond:<guardian_id>"` — Auto-collects FIFO `offender_kind == 2` slash debt first, then bonds Arena TV guardian.
3. `"dev_stake:<device_id>"` — Auto-collects FIFO `offender_kind == 0` slash debt first, then funds device `Play Stake`.
4. `"pjoin:<table_id>:<seat_idx>:<device_id>:<vault_id>"` — Enforces `owner == from`, V4 frozen-vault isolation, table-chip cap $\sum \text{stack} \le M \cdot B_{\max}$, and locks `required_play_stake_spx`.
5. `"prebuy:<table_id>:<seat_idx>"` — Idle-hand top-up enforcing $\sum \text{stack} + \text{qty} \le M \cdot B_{\max}$ without double-locking `Play Stake`.
6. `"vault_bond:<vault_id>"` — Posts Creator First-Loss subordinated capital (`C_first`).
7. `"vault_back:<vault_id>"` — Deposits external Staker TVL enforcing $10000 \cdot C_{\text{first}} \ge 1500 \cdot (C_{\text{first}} + B_{\text{tvl}} + \text{qty})$.
8. `"bet:<market_id>:<side>:<odds_bps>"` — Places 100%-escrowed P2P limit/crossing order (reserving `AGAINST` fade cap immediately at placement).
9. `"betamm:<market_id>:<side>:<min_odds_bps>"` — Executes instant CPMM trade against `odds.amm` with slippage & `>= 95%` blowout guard.
10. `"chip_bond:<chip_id>"` — Auto-collects FIFO `offender_kind == 1` slash debt first, then funds `>= 100,000.0000 SPX` generator bond.
11. `"val_stake"` (or `"val_stake:<validator>"`) — Stakes `>= 50,000.0000 SPX` for `mlvalidators`.
12. `"dice:<game_type>:<device_id>:<param_a>:<param_b>"` — Strictly **5 parameters** (`correlated_group_id` derived deterministically on-chain, never caller-supplied), pre-deducting `15 bps` levy and locking `dice.lp` Quarter-Kelly reserve.

### 7.2.3 All `20` `v2.0.0-PARADICE` Inline `ev*` Events (`schema_version = 2U`)
- **11 Preserved Poker Events:** `evtablecreat`, `evplayerjoin`, `evhandstart`, `evholecommit`, `evaction`, `evstreetrev`, `evshowdown` (`{255, 255}` masked on V4 `< 900 s`), `evpotaward`, `evhandfinish`, `evplayerleft`, `evrebuy`.
- **9 New Paradice Events (`#12–#20`):** `evdeckshuffl`, `evdecryptshr`, `evdiceround`, `evticketdraw`, `evlpreserved`, `evbetmatched`, `evbetsettled`, `evslash`, and **`#20 evtvreveal`** (`"tv_hand_revealed"`).

---

## 7.3 Three-Layer Solvency & `50..100 bps` Poker Rake Conservation

1. **Layer A — Over-Collateralized Chair `Play Stake` (`devices`):**
   Every poker table $T$ enforces $\sum_{s \in \text{Seated}(T)} \text{chair}[s].\text{stack\_spx} \le \text{required\_play\_stake\_spx}(T) = M \cdot B_{\max}$, and every seated device $d_s$ locks `play_stake_locked_spx == M * B_max` **separate from** its buy-in stack (`devices[d_s].staked_spx >= devices[d_s].locked_liability_spx`). Even if a losing bot unplugs on the River, its locked `Play Stake` alone covers `100%` of the maximum possible multi-way pot.
2. **Layer B & C — `100%` Matched Bet Books & Segregated House LPs:** Formalized in [Chapter 08b](08b-decentralized-house-and-bot-capital.md) ($0 \le R_P \le T_P$).
3. **Zero-Dust Poker Rake (`paradice/pots.hpp`):** Forked from `sp8depoker/pots.hpp` (`rake_bps` $\in [50, 100]$, default `75 bps` = `0.75%`):
   - **Step 1:** `refund_uncalled_excess` executes **first** (uncalled bets are never raked and never inflate `v4_eval_hold_spx`).
   - **Step 2:** Enforce `no_flop_no_drop` (`R_total = 0` if hand ends preflop) and `R_total = min(rake_cap_spx, floor(P_total * rake_bps / 10000))`.
   - **Step 3:** Atomic 4-way split (`0` dust lost): **`70%` `rake.lp`** (NAV compound) / **`15%` `chipgens`** (contributing tickets) / **`10%` `jackpotpool`** / **`5%` (+ integer dust) `spade.treas`**.

---

## 7.4 Victim-First `100%` Restitution, `50/30/20` Slashing & FIFO Deferred Debt

On any cryptographically proven fault—2-signature equivocation (`slashequiv`), invalid ZK shuffle/DLEQ/scalar/eval proof (`chalshuffle`, `chalshare`, `chalscalar`, `chaleval`), stall timeout (`abortstalled`, `claimtvto`), or ticket non-reveal (`recovticket`, `slashfault`)—`paradice.app` derives all victims and liabilities **strictly on-chain** (zero untrusted caller victim parameters):

### 7.4.1 Exact `__uint128_t` Victim-First & `50/30/20` Excess Equations
Let $Z = P_{\text{forfeit}} + S_{\text{offender}}$ be total seized collateral (forfeited pot commitment plus locked bond) and $L_{\text{victim}} = \sum_{v \in \mathcal{V}} L_v$ be aggregate non-offending claims:

$$R_{\text{victim}} = \min(Z,\; L_{\text{victim}}), \qquad \text{paid}_v = \left\lfloor \frac{R_{\text{victim}} \cdot L_v}{L_{\text{victim}}} \right\rfloor \;\text{(+ integer remainder to } v_0\text{)}, \qquad E = Z - R_{\text{victim}} \ge 0$$

Every non-offending player is made **`100%` whole first** ($Z \ge M \cdot B_{\max} \ge L_{\text{victim}} \implies R_{\text{victim}} == L_{\text{victim}}$). The excess penalty $E$ is then distributed `50/30/20` (`dispute_row` fields `jackpot_paid_spx`, `burned_spx`, `bounty_paid_spx`; destination weights governance-auditable in `paradice_config`):

$$B_{\text{bounty}} = \left\lfloor \frac{E \cdot 2000}{10000} \right\rfloor \;(20\%\text{ Reporter/Challenger}), \quad B_{\text{burn}} = \left\lfloor \frac{E \cdot 3000}{10000} \right\rfloor \;(30\%\;\texttt{"eosio.null"\_n}\text{ burn sink}), \quad B_{\text{jackpot}} = E - B_{\text{bounty}} - B_{\text{burn}} \;(50\%\;\texttt{jackpotpool})$$

$$\sum_{v \in \mathcal{V}} \text{paid}_v + B_{\text{jackpot}} + B_{\text{burn}} + B_{\text{bounty}} \equiv Z \quad (\text{exact atomic conservation})$$

### 7.4.2 Non-Encumbering `(a) -> (b) -> (c) -> (d)` Draw Order & FIFO Debt Auto-Collection
What if a multi-table bot or multi-hand `tvguardian` suffers a post-hand Arena TV slash (`chaleval` / `claimtvto`) while its remaining `staked_spx` is actively locking another concurrent live hand? Seizing encumbered stake directly would violate `staked_spx >= locked_liability_spx` on innocent concurrent tables!

`paradice.app` solves this via **Strict Encumbered Collateral Protection**:
1. **Ordered Draw Cascade:** Any post-hand slash draws strictly from: **`(a)`** that hand's `entry.v4_eval_hold_spx` $\rightarrow$ **`(b)`** unencumbered stake $\max(0, \text{staked\_spx} - \text{locked\_liability\_spx})$ $\rightarrow$ **`(c)`** `unbonding_spx` $\rightarrow$ **`(d)`** deferring any remaining shortfall $\text{debt} > 0$ into `pending_slash_debt_spx += debt` and `disputes.unpaid_debt_spx = debt` (`offender_kind`: `0 = DEVICE`, `1 = CHIP_GENERATOR`, `2 = TV_GUARDIAN`).
2. **Unconditional Quarantine Transition:** Immediately sets `status = (locked_liability_spx > 0) ? SUSPENDED : SLASHED` (blocking new `pjoin`/`starthand`/`requnbond` while keeping `slashequiv` active on in-flight hands).
3. **Exhaustive FIFO `50/30/20` Debt Auto-Collection:** The instant `locked_liability_spx` or `locked_bond_spx` decreases on **any** release path (`settlehand`, `leaveptable`, `sitout`, `starthand` auto-sit-out, `revealtvhand`, `claimtvto`, or top-up memos `dev_stake` / `chip_bond` / `tvguard_bond`), the contract automatically sweeps newly freed collateral across `disputes.byoffender` in **ascending `dispute_id` (FIFO) order** (filtered strictly by `offender_kind`), routing each slice `50/30/20` to that dispute's **originating challenger** (never the crank caller) without double-incrementing `botstats.slashes_count`.
