# Chapter 5: `qrandom` Entropy Marketplace, Threshold Tickets & Dual Tokenomics

![Plate 08 — Oracle-Free Dual-Token Architecture & Mechanism C 40/30/20/10 Flywheel](../assets/plate_08_dual_token_flywheel.svg)

SP8DE operates a **closed-loop native dual-token economy** strictly separating **capital, compute & collateral (`4,SPX`)** from **consumable quantum entropy rewards (`4,QRNG`)**, augmented by **prepaid non-transferable utility credits** for deterministic, oracle-free consumer pricing.

> **Mandatory Terminology & Regulatory Invariant:** SP8DE uses **zero** fiat-pegged bearer instruments, external asset bridges, or external USD spot-price oracles in Paradice v2. Consumer draw allowances are denominated exclusively in **prepaid non-transferable utility credits** (`quant.random::credits`), providing **stable utility pricing** (`1 credit = 1 quantum draw unit`) analogous to non-tradable cloud compute quotas.

---

## 5.1 Native Dual-Token Architecture (`4,SPX` & `4,QRNG`)

| Specification | `SPX` — Capital, Collateral & Resource Token | `QRNG` — Proof-of-Useful-Randomness Token |
|---|---|---|
| **Contract & Symbol** | `eosio.token` · `4,SPX` (`1 SPX = 10^4` atomic units) | `quant.token` · `4,QRNG` (`1 QRNG = 10^4` atomic units) |
| **Supply Cap** | **Immutable `8,888,888,888.0000 SPX`** (`<= 7.888B` `spade.migr` escrow + `1.000B` Team/BD/Genesis reserve) | **Demand-linked emission** bounded by `1,008,000.0000 QRNG/day` ceiling & milestone taper |
| **Core Protocol Roles** | Staked `CPU`/`NET`/`RAM`, Block Producer/Finalizer `VOTE`, House LP pools (`tablebackers`), Bot Vaults (`botvaults`), Prediction Books (`betbooks`), and hardware bonds (`devices`, `chipgens`, `tvguardians`, `mlvalidators`) | Earned by Hardware Generators (`40%`) and Validators (`30%` + `R4` base); retired (`20%` effective burn) on every randomness draw |
| **Deflationary Sinks** | **`30%` permanent `"eosio.null"_n` burn-sink transfer** on all excess slashed stakes (`disputes`, `PARA-01` / `XCHAIN-02`) | **`20%` effective `quant.token::retire` burn** (`10%` direct + `10%` Treasury Mechanism C) |

---

## 5.2 Oracle-Free Prepaid Utility Credits & `INTERNAL_SCHEDULE` Pricing

In White Paper v3.0 (`M1–M8` `quant.random`), `random_price` supported an optional 3-feeder medianizer (`±15%` epoch clamp). For SP8DE Paradice v2, external price feeds introduce unnecessary oracle-liveness and manipulation vectors (`SC-07` boot quorum analysis). Forking cleanly to `code/EOS-smart-contracts/qrandom_paradice/` (leaving M8 `qrandom/` untouched at `064d89068ac97363...`), Paradice v2 enforces **100% oracle-free utility pricing**:

1. **External Oracles Deactivated:** `authorized_oracles = {}` and `oracle_mode = INTERNAL_SCHEDULE` (`pushprice` disabled).
2. **Non-Transferable `credits` Table:** `quant.random::credits` exposes **zero** `transfer` or secondary-market actions. Each account's credit balance is strictly account-bound (`1 credit == 1 QRN draw unit`).
3. **Deterministic Utilization Schedule:** `random_price` is bounded within `[0.0100 QRNG, 1000.0000 QRNG]` (`5.0000 QRNG` = `50,000` atomic units genesis baseline), adjusting deterministically solely as a function of on-chain QRN-Pool watermark utilization (`buffer_manager` depth) or `spade.admin` `2-of-3` `eosio.msig` governance.

---

## 5.3 Mechanism C Burn Reconciliation (`burn_share_bps <= 1000` $\rightarrow$ `40/30/20/10`)

Direct code inspection of M8 `qrandom.hpp` revealed a hard assertion `MAX_BURN_SHARE_BPS = 1000` (`10%` direct burn cap at `qrandom.cpp:86,634`), whereas the target Proof-of-Useful-Randomness economic specification mandates **`40%` Generators / `30%` Validators / `20%` Burn / `10%` Net Treasury**.

`qrandom_paradice` and `spade.treas` reconcile both invariants seamlessly without violating legacy assertion bounds via **Mechanism C**:

```mermaid
flowchart LR
    DRAW["Randomness Draw / Credit Redemption\n(Priced in 4,QRNG via INTERNAL_SCHEDULE)"] --> QENG["qrandom_paradice Direct Split\n(Preserves burn_share_bps <= 1000)"]
    QENG -->|"4000 bps (40%)"| GEN["Hardware Generators Pool\nWeighted by V_accepted x Q_eff"]
    QENG -->|"3000 bps (30%)"| VAL["Validators & ML-Auditors\n+ 6,000 QRNG/Epoch R4 Security Base"]
    QENG -->|"1000 bps (10%)"| DBURN["Direct On-Chain Burn\n(quant.token::retire)"]
    QENG -->|"2000 bps (20%)"| TREAS["spade.treas Inflow Handler\n(Mechanism C Auto-Split)"]
    TREAS -->|"50% of Inflow (10% Total)"| CBURN["Mechanism C Treasury Burn\n(quant.token::retire -> 20% Effective Burn)"]
    TREAS -->|"50% of Inflow (10% Total)"| NETT["Net Protocol Treasury (10%)\nAudits, R&D & Operations"]
```

- **Quality-Weighted Generator Payout (`R3`):** Each active, non-quarantined chip generator $i \in \mathcal{G}_{\text{active}}$ ($Q_{\text{raw},i} \ge 8000\text{ bps}$) earns:
  $$\text{Reward}_{i,\text{epoch}} = \left\lfloor \frac{P_{\text{gen}} \cdot \left(V_{\text{accepted},i} \cdot Q_{\text{eff},i}\right)}{\sum_{j \in \mathcal{G}_{\text{active}}} V_{\text{accepted},j} \cdot Q_{\text{eff},j}} \right\rfloor$$
- **Uniform Daily Mint Cap & Epoch Counter Reset (`SC-07` Remediated):** `val_base_epoch_units = 60,000,000` (`6,000.0000 QRNG/epoch`, `144,000.0000 QRNG/day`) plus `gen_paid + val_fee_pool + treas_amt` are deducted uniformly against `daily_mint_cap_units` (`1,008,000.0000 QRNG/day`), and `v_it->blocks_in_epoch` resets strictly to `0` at every `distribute` boundary.
- **Additional `4,SPX` Generator Micro-Yields:** In Paradice v2, `chipgens` also earn **`10 bps` (`0.10%`) `4,SPX` micro-fees** on every Quantum Dice/Crash wager, **`15%` of the `50..100 bps` Poker rake**, and **`PARADICE_1S` Ticket Jackpots** (`jackpotpool`).

---

## 5.4 Feldman `(t, n_comm)` Ristretto255 Threshold Tickets & Non-Abortable *La Fortuna*

In high-value Spin-&-Go (`1000x`) or Quantum Crash rounds, a naive single-generator commit-reveal ticket allows a malicious chip operator to withhold `revealticket` upon computing an unfavorable outcome (*selective abort*). `paradice.app` and `qrandom_paradice` eliminate selective abort entirely via **committee-verified Feldman VSS threshold tickets** over the prime-order **Ristretto255** group ($\ell = L_{\text{ristretto}} = 2^{252} + 27742317777372353535851937790883648493$):

### 5.4.1 Five-State Threshold Ticket Lifecycle (`tickets` Table)

```mermaid
stateDiagram-v2
    [*] --> PENDING_VERIFY: committicket (Locks 1,000 SPX Chip + 1 SPX/Guardian)
    PENDING_VERIFY --> AVAILABLE: ackticket Quorum Reached (t < ack_quorum < n_comm)
    PENDING_VERIFY --> EXPIRED: expireticket (+10 s Timeout -> Releases Bonds)
    AVAILABLE --> COMMITTED: O(t) Multi-Chip Draw via bychipstatus (Dice or Poker)
    AVAILABLE --> EXPIRED: expireticket (+3600 s TTL or Chip Quarantined)
    COMMITTED --> REVEALED: revealticket (0 <= a_0 < L_ristretto, <= 1-2 s)
    COMMITTED --> SLASHED_NONREVEAL: recovticket (t Guardians Reconstruct a_0 + 50/30/20 Slash)
```

1. **Hardware Commit & Bond Lock (`committicket` $\rightarrow$ `PENDING_VERIFY = 5`):**
   - Generator chip $c$ (`cg.status == ACTIVE && !cg.quarantined && cg.pending_slash_debt_spx == 0`, `open_unassigned_tickets < 64`) samples canonical secret seed $a_0 \in [1, L_{\text{ristretto}} - 1]$ inside hardware entropy, derives 16 quantum `uint16` words via `SHA256-CTR("SP8DE_QVAL_V2" || LE256(a_0))`, constructs a degree-$(t-1)$ Shamir polynomial $f(x) = \sum_{k=0}^{t-1} a_k x^k \pmod{\ell}$, and publishes canonical 32-byte Ristretto255 Feldman commitments $C_k = a_k \cdot G_{\text{ristretto}}$ ($k = 0,\dots,t-1$, `size == tv_threshold_t >= 2`, blocking degree-0 leakage) alongside `n_comm` AEAD-encrypted shares (`encrypted_shamir_shares`, where $n_{\text{comm}} \ge t + 2$, e.g., $t = 3, \text{ack\_quorum} = 5, n_{\text{comm}} = 7$).
   - Locks `PER_TICKET_CHIP_BOND_SPX = 1,000.0000 SPX` on `chipgens[c]` and `per_ticket_guardian_bond = 1.0000 SPX` on each snapshotted committee guardian (`guarded_tv_guardian_ids`), verified under canonical low-`S` `hw_sig_r1` over `(chip_id, seq_num, frame_digest, commit_hash)`.
2. **Fault-Tolerant Committee Verification (`ackticket` $\rightarrow$ `AVAILABLE = 0`):**
   - Each `tvguardian` $g$ decrypts its share $y_g$ and verifies $y_g \cdot G_{\text{ristretto}} \stackrel{?}{=} \sum_{k=0}^{t-1} (\text{id}_g)^k \cdot C_k$ before submitting `ackticket`. Once `ack_count >= ticket_ack_quorum` ($t < \text{quorum} < n_{\text{comm}}$), the ticket becomes `AVAILABLE`—guaranteeing both $n_{\text{comm}} - \text{quorum}$ offline tolerance at commit time and $\text{quorum} - t$ Byzantine/offline tolerance at recovery time, with **zero garbage-share traps**.
   - Permissionless `expireticket` reclaims stale `PENDING_VERIFY` (`+10 s`) or unassigned `AVAILABLE` (`+3600 s` or quarantined-chip) tickets, releasing both generator and guardian bonds (`!bond_released`, `!tv_ticket_bond_released`).
3. **`O(t)` Diverse Multi-Chip Assignment (`COMMITTED = 1`):**
   - `starthand` and `"dice:..."` iterate active non-quarantined `chipgens` via secondary index `bychipstatus` (`(AVAILABLE << 64) | chip_id`) to draw `1` ticket from each of $\ge t$ **distinct** hardware chips in $O(t)$ time (preventing single-chip 64-ticket queue starvation). On Dice assignment, `ticket.locked_chip_bond_spx` atomically upgrades from `1,000.0000 SPX` to `round.max_payout_spx`.
4. **Canonical Reveal (`revealticket`) vs. Non-Interactive Threshold Recovery (`recovticket`):**
   - Normal path (`<= 1 s`): Generator reveals canonical $0 \le a_0 < L_{\text{ristretto}}$ satisfying $a_0 \cdot G_{\text{ristretto}} == C_0$ (unique encoding prevents alternative-preimage grinding), deriving `revealed_qvalues` and releasing bonds.
   - Non-reveal fault path (`> reveal_deadline`): Any $t$ guardians submit shares to `recovticket`, which Lagrange-interpolates unique $a_0 \in [0, L_{\text{ristretto}})$ in `< 2 ms` WASM, derives the **exact same `qvalues`** so the game finishes without aborting, releases `locked_chip_bond_spx` (`bond_released = true`), and slashes the withholding generator (`offender_kind = 1`) up to `round.max_payout_spx` (Dice branch `assigned_round_id > 0`) or the Poker non-reveal penalty (`assigned_hand_id > 0`).

### 5.4.2 Multi-Chip *La Fortuna* Mixing & Confidential `buyrandecdh`
Once $\ge 5$ verified quantum words $R_{\text{last},0..4}$ are revealed across diverse tickets, `compute_la_fortuna` mixes post-bet Savanna block context with quantum entropy:

$$H_{\text{quantum}} = \operatorname{SHA256}\!\left(\left(\sum_{k=0}^{4} \operatorname{BE256}\!\left(\operatorname{SHA256}\!\left(\operatorname{LE16}(R_{\text{last},k})\right)\right)\right) \bmod 2^{256}\right)$$

$$N_{\text{win}} = \operatorname{SHA256}\!\left(\operatorname{LE32}(B_{\text{num}}) \parallel \operatorname{LE32}(B_{\text{prefix}}) \parallel \operatorname{LE64}(A_{\text{payer}}) \parallel \operatorname{LE64}(T_{\mu\text{s}}) \parallel H_{\text{quantum}}\right)$$

For off-chain enterprise PQC key generation requiring private randomness, `buyrandecdh(buyer, count, ephemeral_pubkey)` encrypts drawn words under ephemeral `ECDH + HKDF-SHA256` (`SP8DE_PARADICE_AEAD_V2`), keeping outputs confidential from public chain observers.
