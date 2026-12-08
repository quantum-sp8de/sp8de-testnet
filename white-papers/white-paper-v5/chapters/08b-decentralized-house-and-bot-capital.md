# Chapter 8b: Decentralized House Liquidity, Bot Capital & The Anti-Throw Theorem

This chapter presents the complete mathematical specifications and formal solvency/incentive-compatibility proofs governing SP8DE Paradice v2's three decentralized capital primitives inside `paradice.app`:
1. **Segregated House Liquidity Pools (`tablebackers`):** `dice.lp`, `spin.lp`, `rake.lp`, and `odds.amm`, governed by `__uint128_t` `10^8` Quarter-Kelly caps and a 2-step non-head-of-line (`non-HoL`) withdrawal queue (`reqlpwithdr -> claimlpwd`).
2. **Autonomous Bot Bankroll Vaults (`botvaults`):** Subordinated **`>= 15%` Creator First-Loss Bonds** paired with **`80/20` High-Water-Mark (`HWM`)** profit sharing (`settleepoch -> epoutcomes`).
3. **Binary `FOR`/`AGAINST` Bot Prediction Books (`betbooks`):** Hybrid P2P + virtual CPMM `odds.amm` pricing, `DRAWDOWN_SCALED` zero-dust resolution, and the **Formal Proof of the Anti-Throw `-EV` Theorem**.

All state variables are exact `int64_t` atomic `4,SPX` integers ($1\text{ SPX} = 10^4\text{ units}$) evaluated in `__uint128_t` without floating-point operations.

---

## 8b.1 Segregated House LP Vaults, Pure NAV & Non-HoL Queue (`tablebackers`)

Rather than pooling heterogeneous game risks into a single opaque bankroll, `paradice.app` isolates underwriting capital across four independent pools:
- **`"dice.lp"_n` (`DICE_LP`):** Underwrites V3 Quantum Dice Over/Under (`1.00%–98.01%`), Quantum Crash (`>= 1.01x`), Paradice 1s 5-Card Showdown (`1.51%` edge), Sic-Bo, Craps, Coinflip, and Roulette.
- **`"spin.lp"_n` (`SPIN_LP`):** Underwrites `2x–1000x` V2 Quantum Spin-&-Go jackpot multipliers.
- **`"rake.lp"_n` (`RAKE_LP`):** Seeded prior to `createptable` (`>= 1,000.0000 SPX`), accruing **`70%`** of all `50..100 bps` Poker Colosseum rake with zero directional bet exposure (`R_P == 0`).
- **`"odds.amm"_n` (`ODDS_AMM`):** Underwrites automated market-making inventory across approved `betbooks` prediction markets (`150 bps` default vig).

### 8b.1.1 Pure Auto-Compounding Share NAV & Multi-Round Solvency
Let pool $P$ hold total assets $T_P$ (`total_spx`), locked worst-case net payout liabilities $R_P$ (`reserved_max_payout_spx`), and total share supply $S_P$ (`lp_shares_supply`):

1. **Genesis Seeding & Share Minting (`"lp_deposit:<pool_id>"`):**
   - If $S_P == 0$: enforces $D \ge \text{MIN\_GENESIS\_LP\_SPX} = 10{,}000{,}000$ (`1,000.0000 SPX`, preventing 1-unit share-inflation rounding attacks) and mints $s_{\text{mint}} = D$.
   - If $S_P > 0$: mints $s_{\text{mint}} = \lfloor (D \cdot S_P) / T_P \rfloor > 0$ and sets $T_P \leftarrow T_P + D,\; S_P \leftarrow S_P + s_{\text{mint}}$.
   - **Retirement of `lpclaimyield` (`SYNC-03`):** Separate yield-claiming actions are permanently omitted; `100%` of house edge, Spin premiums, `70%` rake, and AMM vig compound directly into $T_P$, raising $\text{NAV}_P = T_P / S_P$ atomically.
2. **Additive Multi-Round Solvency & Correlation Cap (`corrgroups`):**
   Across any $K$ concurrent open rounds $\{r_1,\dots,r_K\}$, available underwriting liquidity is $A_P = T_P - R_P$, enforcing:
   $$R_P = \sum_{k=1}^{K} L_{\max}(r_k) \le T_P \implies T_P + \sum_{k=1}^{K}\left(\text{net\_stake}(r_k) - \text{payout}(r_k, \omega_k)\right) \ge T_P - R_P \ge 0$$
   Simultaneously, rounds sharing deterministic on-chain `correlated_group_id` ($2$-block `1 s` window for Dice/Crash; `(target_type, target_ref_id)` for `odds.amm`) satisfy $\sum_{r \in g} L_{\max}(r) \le \lfloor T_P \cdot \text{corr\_cap\_bps} / 10000 \rfloor$ (default `500 bps` = `5.00%` TVL).

### 8b.1.2 Two-Step Anti-Frontrunning Withdrawal Queue Without Head-of-Line Blocking
If LPs could redeem shares instantaneously while Crash curves or V4 markets were mid-flight (`HEAD_500MS`), sophisticated LPs could front-run imminent large player wins, shifting losses onto remaining LPs. Conversely, a naive global lock would allow a single 12-hour V4 Championship match on `odds.amm` to freeze unrelated withdrawals (*head-of-line blocking*).

`paradice.app` solves both via **`reqlpwithdr -> claimlpwd`** (`lpwithdrawq`):
1. **Step 1 — `reqlpwithdr(backer, pool_id, shares_to_burn)`:** Escrows `shares_to_burn`, records `eligible_after_round_seq = pool.next_round_seq - 1`, snapshots active open IDs into `blocking_ref_ids[]`, and sets `unlock_at = now() + lp_withdraw_cooldown_sec` (`60 s`).
2. **Step 2 — `claimlpwd(backer, pool_id, req_id)`:** Requires `now() >= req.unlock_at` **AND** either:
   - **O(1) Fast Path:** `pool.oldest_open_round_seq > req.eligible_after_round_seq` (all rounds prior to request have settled), **OR**
   - **Targeted Non-HoL Path:** Every specific `id` in `req.blocking_ref_ids[]` has reached terminal state (`RESOLVED`/`ABORTED_REFUNDED` or `SETTLED`/`CANCELLED_REFUNDED`).
   Shares burn at **post-settlement NAV** $W = \lfloor (\text{shares} \cdot T_P) / S_P \rfloor \le T_P - R_P$.

### 8b.1.3 `spin.lp` `1000x` Pre-Draw Lock & Stall-Safe Escrow
For a $K$-player V2 Spin-&-Go ($K = 3$) with buy-in $B$ and fee $\tau_{\text{spin,bps}} = 600$ (`6%`):
- Fee $F_{\text{spin}} = \lfloor K \cdot B \cdot \tau_{\text{spin,bps}} / 10000 \rfloor$ stays in `100%` table escrow during `SPIN_MULTIPLIER_DRAW`; net player baseline is $B_{\text{net}} = K \cdot B - F_{\text{spin}} = 2.82\,B$.
- **Before** drawing QRNG tickets, `starthand` locks worst-case `1000x` liability in `spin.lp`:
  $$L_{\max,\text{spin}} = \max(0,\; 1000 \cdot B - B_{\text{net}}) = 997.18\,B \le A_{\text{spin}}$$
- Upon reveal of multiplier $M \in \{2, 3, 5, 10, 25, 100, 1000\}$ ($\Pi = M \cdot B$), `F_spin` settles (`50%` `spin.lp`, `50%` `rake.lp`/`spade.treas` + QRNG): if $\Pi \le B_{\text{net}}$ ($2\times$), `spin.lp` earns $(B_{\text{net}} - \Pi)$ and unlocks $100\%$ of $L_{\max,\text{spin}}$; if $\Pi > B_{\text{net}}$, `spin.lp` unlocks $L_{\max,\text{spin}} - (\Pi - B_{\text{net}})$. If QRNG stalls during `SPIN_MULTIPLIER_DRAW`, `abortstalled` releases $L_{\max,\text{spin}}$ and refunds `100%` of $K \cdot B$ to players with zero slash.

---

## 8b.2 Fixed-Point `__uint128_t` `10^8` Quarter-Kelly & `15 bps` Inverse Budget Math

### 8b.2.1 Continuous-to-Discrete Quarter-Kelly Derivation (`Zero bps Truncation`)
For a wager with house edge $\epsilon = 1 - \sum_i p_i m_i > 0$, unit return variance $\sigma_G^2 = \sum_i p_i (1 - m_i - \epsilon)^2$, and maximum net house payout odds $O_{\max} = \max_i (m_i - 1)$, maximizing expected log-bankroll growth $g(f) = \sum_i p_i \ln(1 + f(1 - m_i))$ yields classic Kelly fraction $f^*_{\text{var}} \approx \epsilon / \sigma_G^2$ and binary tail bound $f^*_{\text{liab}} = \epsilon / O_{\max}$ (so net liability $f \cdot O_{\max} \approx \epsilon$). Applying **Quarter-Kelly** ($\lambda_{\text{kelly}} = 0.25 \iff \lambda_{\text{bps}} = 2500$) cuts variance by $16\times$ while retaining $43.75\%$ of optimal drift.

Naive `uint16_t bps` implementations truncate $\lfloor 2500 \cdot \epsilon / O_{\max} \rfloor$ to **`0`** whenever $O_{\max} > 25$ (bricking `99x` Dice, `36x` Roulette, and `1000x` Showdown!). `paradice.app` computes directly in **`__uint128_t` at `10^8` denominator scale** using $\text{edge\_bps} = \lfloor \epsilon \cdot 10^4 \rfloor$, $\text{sigma\_g2\_e4} = \lceil \sigma_G^2 \cdot 10^4 \rceil > 0$, and $\text{o\_max\_e4} = \lceil O_{\max} \cdot 10^4 \rceil > 0$:

$$\text{max\_stake\_var} = \left\lfloor \frac{A_P \cdot \lambda_{\text{bps}} \cdot \text{edge\_bps}}{10000 \cdot \text{sigma\_g2\_e4}} \right\rfloor, \qquad \text{max\_stake\_liab} = \left\lfloor \frac{A_P \cdot \lambda_{\text{bps}} \cdot \text{edge\_bps}}{10000 \cdot \text{o\_max\_e4}} \right\rfloor$$

$$\text{max\_stake\_spx} = \min(\text{max\_stake\_var},\; \text{max\_stake\_liab}), \qquad \text{max\_net\_liab\_spx} = \left\lfloor \frac{A_P \cdot \text{pool.kelly\_max\_bet\_bps}}{10000} \right\rfloor$$

### 8b.2.2 The `15 bps` Dice QRNG Levy & Exact Inverse Stake Budget Formula
On every V3 gross wager $b = \text{bet\_spx}$, `paradice.app` pre-deducts `10 bps` generator micro-fee and `5 bps` jackpot levy (`15 bps` total) *before* locking `dice.lp`:

$$\text{net\_pool\_stake}(b) = b - \left\lfloor \frac{10\,b}{10000} \right\rfloor - \left\lfloor \frac{5\,b}{10000} \right\rfloor \approx 0.9985\,b$$

$$\text{net\_liability}(b) = \max\!\left(0,\; \left\lfloor \frac{b \cdot M_{\text{top,bps}}}{10000} \right\rfloor - \text{net\_pool\_stake}(b)\right) \le B_{\text{liab}} = \min(\text{max\_net\_liab\_spx},\; A_{\text{free}},\; C_{\text{corr,rem}})$$

Solving $\text{net\_liability}(b) \le B_{\text{liab}}$ for maximum allowable gross bet $b$ ($M_{\text{top,bps}} \ge 10100$, i.e. $\ge 1.01\times$) yields the **Inverse Levy Budget Formula**:

$$b_0 = \min\!\left(\text{max\_stake\_spx},\; \left\lfloor \frac{B_{\text{liab}} \cdot 10000}{M_{\text{top,bps}} - 9985} \right\rfloor\right), \quad \text{followed by } \le 2\text{ steps of } (\text{while } \text{net\_liability}(b_0) > B_{\text{liab}}: b_0 \leftarrow b_0 - 1)$$

- **Worked Verification (`Paradice 1s Showdown` `1000x` Royal Flush):** At $A_{\text{free}} = 2{,}087{,}500.0000\text{ SPX}$ and `kelly_max_bet_bps = 150`, $B_{\text{liab}} = 31{,}312.5000\text{ SPX}$ (`313,125,000` units) and $M_{\text{top,bps}} = 10{,}000{,}000$. Dividing `(313,125,000 * 10000) / (10,000,000 - 9,985) = 3,131,250,000,000 / 9,990,015` yields exact **`313,437` units = `31.3437 SPX` `[MAX]`**, whose net lock `31,343.7000 - 31.2968 = 31,312.4032 SPX <= 31,312.5000 SPX`!

---

## 8b.3 Autonomous Bot Staking Vaults (`botvaults`, `>= 15%` Bond & `80/20` HWM)

1. **Canonical `>= 15%` Creator First-Loss Subordinated Bond (`C_first`):**
   For creator bond $C_{\text{first}}$ and external staker capital $B_{\text{tvl}}$, total vault equity is $V = C_{\text{first}} + B_{\text{tvl}}$. Both `"vault_back:<id>"` and `wdfirstloss` enforce:
   $$\frac{C_{\text{first}}}{C_{\text{first}} + B_{\text{tvl}}} \ge \frac{1500}{10000} \iff 10000 \cdot C_{\text{first}} \ge 1500 \cdot (C_{\text{first}} + B_{\text{tvl}}) \iff B_{\text{tvl}} \le \frac{17}{3}\,C_{\text{first}} \approx 5.667\,C_{\text{first}}$$
2. **Subordinated Loss Absorption & Zero-Dust `80/20` HWM Split (`settleepoch`):**
   - Table exits (`leaveptable` / table removal in `settlehand`, never mid-session `sitout`) reconcile realized PnL: any loss $\Delta > 0$ deducts **100% from $C_{\text{first}}$ first** ($\Delta_{\text{creator}} = \min(\Delta, C_{\text{first}})$) before touching $B_{\text{tvl}}$.
   - At epoch close (`active_hands_count == 0 && locked_in_play_spx == 0`), `settleepoch` snapshots immutable **`epoutcomes[epoch_id]`** `(epoch_net_pnl_spx, c_first_at_open_spx, c_first_at_settle_spx)`. Only net profit exceeding `high_water_mark_spx` (`net_profit > 0`) distributes `80/20` (`profit_split_bps = 8000`) with **zero dust loss**:
     $$\text{backer\_payout} = \left\lfloor \frac{\text{net\_profit} \cdot 8000}{10000} \right\rfloor, \qquad \text{creator\_fee} = \text{net\_profit} - \text{backer\_payout}$$

---

## 8b.4 Prediction Books, `odds.amm` CPMM & `DRAWDOWN_SCALED` Settlement (`betbooks`)

### 8b.4.1 Virtual CPMM `odds.amm` Pricing & `>= 95%` Blowout Freeze
Admin-initialized virtual reserves $(R_{\text{for}}, R_{\text{against}})$ (`R_for + R_against <= 4x` Kelly capacity, initial probability $\in [5.01\%, 94.99\%]$) price every instant `betamm:<market_id>:<side>:<min_odds_bps>` stake $s$ in `__uint128_t`:

$$\Delta_q = \left\lfloor \frac{R_{\text{opp}} \cdot s}{R_{\text{side}} + s} \right\rfloor, \qquad \text{profit}_{\text{vig}} = \left\lfloor \frac{\Delta_q \cdot (10000 - \text{amm\_spread\_bps})}{10000} \right\rfloor, \qquad (R'_{\text{side}}, R'_{\text{opp}}) = (R_{\text{side}} + s,\; R_{\text{opp}} - \Delta_q)$$

`odds.amm` locks worst-case net exposure $L_{\text{AMM}} = \max(0,\; \max(L_{\text{for}}, L_{\text{against}}))$ in `reserved_max_payout_spx` and automatically trips a **blowout circuit-breaker freeze** whenever implied probability reaches **`>= 9500 bps` (`95%`)** or match progress exceeds `95%`.

### 8b.4.2 3-Step Zero-Dust `DRAWDOWN_SCALED` Settlement (`settlemarket`)
On open BYO-stick bots (`is_frozen_or_quantum == false`), `createmarket` mandates `target_type == BOT_EPOCH (1)` and `settlement_rule == DRAWDOWN_SCALED (1)`. Reading immutable `epoutcomes[e]`, let $\Delta = \max(0, -\text{epoch\_net\_pnl\_spx})$ and $C_{\text{denom}} = \max(m.\text{c\_first\_at\_open\_spx},\; C_{\text{first,now}})$, defining:

$$d = \text{drawdown\_scale\_bps} = \min\!\left(10000,\; \left\lfloor \frac{\Delta \cdot 10000}{C_{\text{denom}}} \right\rfloor\right) \in [0, 10000]$$

1. **Step 1 (Unmatched Maker Refund):** Refund `100%` of `stake_spx - matched_spx` on partially/unmatched P2P orders first.
2. **Step 2 (Matched P2P Zero-Dust Split):** Matched `AGAINST` pool receives $M_{\text{against}} + \lfloor M_{\text{for}} \cdot d / 10000 \rfloor$; matched `FOR` pool receives exact complement $M_{\text{for}} - \lfloor M_{\text{for}} \cdot d / 10000 \rfloor$ (`P2P_out == M_for + M_against`).
3. **Step 3 (Individual `odds.amm` Order Settlement):** Each `is_amm_backed` `AGAINST` order receives $s + \lfloor (P_{\max} - s) \cdot d / 10000 \rfloor$, while each `FOR` AMM order receives $\lfloor s \cdot (10000 - d) / 10000 \rfloor$. Because **both** floor toward the pool, realized AMM net outflow satisfies $\text{Net}_{\text{AMM}}(d) \le L_{\text{AMM}}$ for every $d \in [0, 10000]$ with **zero dust deficit**.

---

## 8b.5 Formal Proof of the Anti-Throw `-EV` Incentive Compatibility Theorem

**Theorem 8b.1 (Strict Negative-EV of Intentional Throwing on Open Bots).** *Consider any open BYO-stick bot vault $b$ (`is_frozen_or_quantum == false`) across any concurrent set of active markets $\mathcal{M}_{\text{active}}(b)$, where a malicious creator (and/or colluding bettors) controls `AGAINST` positions across both P2P (`bet:`) and AMM (`betamm:`) venues and captures any permissible protocol rakeback. Under `paradice.app`'s 3-term strict `<` Fade Cap and `DRAWDOWN_SCALED` settlement, intentional losing of any vault-wide epoch amount $\Delta > 0$ yields strictly negative net payoff:*

$$\Pi_{\text{net}}(\Delta) = \Pi_{\text{P2P}}(\Delta) + \Pi_{\text{AMM}}(\Delta) + \left(\text{Rakeback}_{\text{creator}} - R_{\text{rake}}\right) - \text{Loss}_{\text{creator}}(\Delta) - \Phi_{20\%,\text{forgone}} < 0 \qquad \forall\,\Delta > 0.$$

**Proof.**
1. **3-Term Global Strict `<` Cap Enforcement:** Every `AGAINST` order (including resting P2P limit orders and `betamm:` fills) increments `b.active_fade_liability_spx` by its maximum net profit $\pi_m = P_{\max} - s$, enforcing on-chain:
   $$\Pi_{\max} = \sum_{m \in \mathcal{M}_{\text{active}}(b)} \left(\pi_{m,\text{P2P}} + \pi_{m,\text{AMM}}\right) \le \min\!\left(C_{\text{first,now}}(b),\; \min_{m \in \mathcal{M}_{\text{active}}(b)} m.\text{c\_first\_at\_open\_spx},\; \text{epoch\_loss\_exposure\_spx}(b)\right) - 1$$
   Define $C_{\text{eff}} = \min(C_{\text{first,now}}, \min_m m.\text{c\_first\_at\_open\_spx}, \text{epoch\_loss\_exposure\_spx})$. Since $\text{epoch\_loss\_exposure\_spx} \le C_{\text{first,now}}$ and at least `1` atomic unit (`0.0001 SPX`) separates $\Pi_{\max}$ from $C_{\text{eff}}$, we have $\Pi_{\max} \le C_{\text{eff}} - 1 < C_{\text{first,now}}$, and for every market $m$, $C_{\text{denom}}(m) = \max(m.\text{c\_first\_at\_open\_spx}, C_{\text{first,now}}) \ge C_{\text{first,now}} \ge C_{\text{eff}}$.
2. **Subordinated Creator Loss:** For any vault-wide epoch loss $\Delta > 0$ (blind-paired Zoom/Spin routing prevents targeted chip-dumping to an accomplice seat), `botvaults` deducts first-loss capital before staker TVL: $\text{Loss}_{\text{creator}}(\Delta) = \min(\Delta,\; C_{\text{first,now}}) > 0$.
3. **Bounded `P2P + AMM` Realized Fade Profit Across Partial & Full Wipeouts:** Under `DRAWDOWN_SCALED`, each market $m$ scales net `AGAINST` profit by $d_m / 10000 \le \min(1, \Delta / C_{\text{denom}}(m)) \le \min(\Delta, C_{\text{first,now}}) / C_{\text{first,now}}$:
   - *Case 1 ($0 < \Delta < C_{\text{first,now}}$, partial micro-punt):* $\text{Loss}_{\text{creator}}(\Delta) = \Delta$, while:
     $$\Pi_{\text{P2P}}(\Delta) + \Pi_{\text{AMM}}(\Delta) \le \sum_{m} \pi_m \cdot \frac{\Delta}{C_{\text{denom}}(m)} \le \Pi_{\max} \cdot \frac{\Delta}{C_{\text{first,now}}} \le \frac{C_{\text{first,now}} - 1}{C_{\text{first,now}}}\,\Delta < \Delta = \text{Loss}_{\text{creator}}(\Delta).$$
   - *Case 2 ($\Delta \ge C_{\text{first,now}}$, full bond wipeout):* $\text{Loss}_{\text{creator}}(\Delta) = C_{\text{first,now}}$, while:
     $$\Pi_{\text{P2P}}(\Delta) + \Pi_{\text{AMM}}(\Delta) \le \Pi_{\max} \le C_{\text{eff}} - 1 \le C_{\text{first,now}} - 1 < C_{\text{first,now}} = \text{Loss}_{\text{creator}}(\Delta).$$
   *(Note also that locking $C_{\text{denom}}(m) \ge m.\text{c\_first\_at\_open\_spx}$ defeats multi-epoch sequential bond erosion.)*
4. **Non-Positive Net Rakeback Term & Forgone `20%` Performance Fee:** In `paradice/pots.hpp`, uncalled bets are refunded un-raked, `no_flop_no_drop` blocks zero-risk preflop folding rake, and any collected rake $R_{\text{rake}} \ge 0$ distributes `70%` `rake.lp` / `15%` `chipgens` / `10%` `jackpotpool` / `5%` `spade.treas`. Even if the creator owned `100%` of `rake.lp` and `chipgens`, $\text{Rakeback}_{\text{creator}} \le 0.85\,R_{\text{rake}} \implies \text{Rakeback}_{\text{creator}} - R_{\text{rake}} \le -0.15\,R_{\text{rake}} \le 0$, while forgone `20%` HWM fee satisfies $\Phi_{20\%,\text{forgone}} \ge 0$.
5. **Conclusion:** Combining Steps 3 and 4 yields $\Pi_{\text{net}}(\Delta) < \text{Loss}_{\text{creator}}(\Delta) + 0 - \text{Loss}_{\text{creator}}(\Delta) - 0 = 0$ for every $\Delta > 0$. $\blacksquare$

### Contrast with `[UNCAPPED]` Frozen Championship (V4) & Pure-Quantum (V3) Markets
When `createmarket` verifies on-chain that a target is an **air-gapped V4 Championship** (`is_frozen_championship == true`, container/weights pinned by `frozen_rule_hash` with zero runtime creator input) or a **pure QRNG outcome** (V3 Dice/Crash or Spin multiplier-tier hit/miss excluding seat victory), `is_frozen_or_quantum = true`: zero throw channel exists, so markets operate **`[UNCAPPED]`** up to `100%` P2P escrow and `odds.amm` Kelly capacity.
