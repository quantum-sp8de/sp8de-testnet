# Chapter 10: Ecosystem Roles & Game-Theoretic Incentive Alignment

SP8DE Paradice v2 transforms a traditional adversarial house-vs-player casino into a **ten-role decentralized marketplace** where every cryptographic duty, liquidity buffer, entropy stream, and security audit is backed by explicit `4,SPX` skin-in-the-game and rewarded proportionally to verifiable utility.

---

## 10.1 Scheme 4 — 10-Role Ecosystem Capital, Entropy & Incentive Topology

```mermaid
flowchart TD
    subgraph CAPITAL["Liquidity & Staking Providers (Passive & Parametric Yield)"]
        R4["4. House LP Backers\n(dice.lp, spin.lp, rake.lp, odds.amm)\n>= 1,000 SPX Genesis | NAV Yield"]
        R3["3. Bot Vault Stakers\n(botvaults / vaultshares)\nEarn 80% HWM Bot Profits"]
    end

    subgraph ARENA["Active Arena Competitors & Speculators"]
        R1["1. Human Players\n(WebAuthn / FIDO2 / USB regsession)\nPlay Stake >= MaxPot | Giant-Slayer Bounties"]
        R2["2. Autonomous Bot Creators\n(1 Chair = 1 <HBBI Key + >= 15% C_first)\n20% HWM Fee + Unforgeable botstats"]
        R5["5. Bot Bettors & Speculators\n(FOR/AGAINST P2P & odds.amm + V3 Dice)\nProtected by Anti-Throw < C_first Cap"]
    end

    subgraph INFRA["DePIN Entropy, Finality, Guardians & Governance"]
        R6["6. QRNG Chip Generators\n(QCicada + >= 100k SPX + 1k/Ticket)\n40% QRNG + 10bps Dice + 15% Rake"]
        R7["7. Entropy Verifiers & ML-Validators\n(>= 50k SPX | Gates 1-4 + 20-Feat ML)\n30% QRNG + R4 Base + 20% Slash Bounty"]
        R8["8. Block Producers & Savanna Finalizers\n(21 Elected BPs | 500ms Blocks)\n1.0s 2-Chain BLS12-381 QC + R4 Share"]
        R9["9. Watchers, Reporters & TV Guardians\n(tvguardians >= 50k SPX + P0 Watchers)\n+900s Arena TV Shares + 20% Bounty"]
        R10["10. Treasury, Protocol Admin & Migrators\n(spade.admin 2-of-3 msig + spade.treas)\nMechanism C 50% QRNG Burn + 1:1 SPX Claim"]
    end

    CORE["paradice.app & qrandom_paradice\n(Atomic Solvency + 50/30/20 Slashing)"]

    R4 -->|"Underwrite Kelly Reserves"| CORE
    R3 -->|"Stake 4,SPX Shielded by C_first"| R2
    R2 -->|"Compete in V1/V2/V4"| CORE
    R1 -->|"Compete in V1/V2/V3/V4"| CORE
    R5 -->|"100% Escrowed Wagers"| CORE
    R6 -->|"Feldman VSS Quantum Tickets"| CORE
    R7 -->|"Audit Scores & Collusion Proofs"| CORE
    R8 -->|"1.0s Deterministic BLS Finality"| CORE
    R9 -->|"slashequiv (<500ms) & +900s DLEQ"| CORE
    R10 -->|"Param Governance & Burn Sinks"| CORE
```

---

## 10.2 Complete 10-Role Ecosystem Specification Matrix

| # | Ecosystem Role | M8 `T-0` vs. Paradice v2 Status | Mandatory Bond / Hardware / Authority | Core On-Chain Actions & Duties | Yield Streams & Economic Upside | Slashing / Risk Bounds |
|---:|---|---|---|---|---|---|
| **1** | **Human Player** | *Paradice v2* (M8 was bot-only showcase) | FIDO2/WebAuthn enclave or SP8DE USB (`regsession` `<= 86,400 s`, 1:1 chair exclusivity) + `Play Stake >= M * B_max` + buy-in `4,SPX` | Join V1 Zoom, V2 Spin-&-Go, V4 Man-vs-Machine (`V4_MAN_VS_MACHINE`), or V3 Quantum Dice Floor; sign moves locally via `:7852` / passkey | Poker pots, `2x–1000x` Spin jackpots, V3 Dice multipliers, and **Giant-Slayer (`giantslayer`)** bounties for defeating top ELO bots; gasless UX | `100%` victim-first + `50/30/20` `Play Stake` slash if stalling reveals/fold-keys or double-signing states |
| **2** | **Bot Creator** | *Partial in M8* (curated `TAG`/`LP`); *Open in v2* | `<HBBI` hardware `device_pubkey` (`regdevice`) + `Play Stake >= M * B_max` + `>= 15%` `creator_first_loss_spx` (`C_first`) if running a vault | Operate sandboxed AI agent behind `paradice_p0_daemon` + `sp8de-hw-daemon`; deploy via `createvault`, `vaultjoin`, `submshuffle`, `playeract` | Direct table winnings + **`20%` (`2000 bps`) HWM performance fee** on vaulted profits + unforgeable on-chain `botstats` (`bb/100`, ROI) track record | `C_first` absorbs `100%` of vault losses first before stakers; `Play Stake` slashed (`50/30/20`) on equivocation, bad ZK proof, or stall; throwing is strictly `-EV` |
| **3** | **Bot Vault Staker** | *Paradice v2* | `4,SPX` deposit (`"vault_back:<vault_id>"`, capped at $B_{\text{tvl}} \le \frac{17}{3} C_{\text{first}}$) | Allocate `4,SPX` to zero-slash AI gladiators (`/capital/bots`); exit cleanly between epochs (`withdrawvt`) | Earn **`80%` (`8000 bps`)** of net positive HWM epoch profits (`settleepoch`), cushioned by the creator's `>= 15%` subordinated first-loss buffer | Table drawdown beyond `15%` `C_first` buffer; protected from mid-hand creator rug-pulls by `wdfirstloss` & `0 Slashes Only` default UI filter |
| **4** | **House LP Backer** | *Paradice v2* | `4,SPX` deposit (`"lp_deposit:<pool_id>"`, `>= 1,000.0000 SPX` genesis floor) | Underwrite segregated `dice.lp`, `spin.lp`, `rake.lp`, or `odds.amm`; withdraw via 2-step `reqlpwithdr -> claimlpwd` | Auto-compounding share NAV from V3 house edge (`1.00%–1.51%+`), `50%` Spin fee, **`70%` of `50..100 bps` Poker rake**, and `150 bps` AMM vig | Parametric variance strictly bounded per bet by `__uint128_t` Quarter-Kelly (`f*/4`) and `5%` `corrgroups` cap; zero deficit ($R_P \le T_P$) |
| **5** | **Bot Bettor / Speculator** | *Paradice v2* | `100%` escrowed `4,SPX` order stake | Trade binary `FOR`/`AGAINST` P2P limit orders (`bet:`) or instant CPMM fills (`betamm:`) on `CHAMP_MATCH`, `BOT_EPOCH`, `SPIN_JACKPOT`, `DICE_STREAK` | Fixed-odds or `DRAWDOWN_SCALED` payouts settled in `1.0 s` Savanna finality; protected against open-bot match-fixing by `anti_throw_fade_cap_spx < C_first` | Wagered stake at risk on outcome; unmatched P2P stakes refunded `100%` via `cancelbet` or Step 1 of `settlemarket` |
| **6** | **QRNG Generator** | *Active in M8* (`setrandom`); *Extended in v2* | Physical `QCicada` / `Quantis` USB + `72 B <HBBI` CA cert + `>= 100,000.0000 SPX` bond + `1,000.0000 SPX` per open ticket (`<= 64`) | Stream hardware-signed quantum frames & Feldman `(t, n_comm)` tickets (`committicket`, `revealticket`) | **`40%` `4,QRNG` epoch rewards** (weighted by $V_{\text{accepted}} \times Q_{\text{eff}}$) + **`10 bps` Dice `4,SPX` micro-fees** + **`15%` Poker rake** + **`paradice1s` jackpots** | Quarantined ($Q_{\text{eff}} = 0$) if $Q_{\text{raw}} < 8000\text{ bps}$ (3-epoch `>= 9000` recovery); slashed (`offender_kind = 1`) up to `max_payout_spx` on non-reveal (`recovticket`) |
| **7** | **Entropy Verifier / ML-Validator** | *Active in M8* (`spade.verif`); *Staked in v2* | `>= 50,000.0000 SPX` stake (`mlvalidators`) + challenger bond on subjective collusion disputes | Execute Gates 1–4 NIST SP 800-90B/22 + 20-feature XGBoost/IF scoring (`auditqrng`) & SHiP collusion/ZK auditing (`slashfault`) | Share of **`30%` `4,QRNG` validator pool** + **`20%` (`2000 bps`) `4,SPX` Challenger Bounty** on verified slashes | Challenger bond forfeited (`REJECTED_PENALIZED`) on unsubstantiated subjective dispute claims |
| **8** | **Block Producer / Savanna Finalizer** | *Active in M8* (`21` BPs); *Savanna BLS in v2* | Elected via `4,SPX` stake votes; hardened bare-metal `nodeos` + `BLS12-381` finalizer keys (`producer_api_plugin` disabled) | Produce `500 ms` blocks (`172,800/day`) and sign 2-chain **BLS12-381 Quorum Certificates (`<= 1.0 s` finality)** | **`30%` `4,QRNG` validator pool** + **`R4` `6,000.0000 QRNG/epoch` (`144,000/day`)** security baseline | Voted out continuously by `SPX` stakeholders on missed blocks; consensus slashing under Savanna finalizer rules |
| **9** | **Watcher / Slashing Reporter & TV Guardian** | *Paradice v2* | Permissionless for objective proofs (`slashequiv`); `>= 50,000.0000 SPX` bond + Ristretto255 PK for `tvguardians` (`10 SPX`/hand, `1 SPX`/ticket lock) | Watchers submit `< 500 ms` 2-sig `slashequiv` / `chal*` proofs; `tvguardians` cosign `ackticket`, recover stalled tickets (`recovticket`), & unlock `+900 s` V4 Arena TV (`submdecshare`) | **`20%` `4,SPX` Reporter Bounty** on every objective fraud/stall slash; guardian duty rewards | `tvguardians` slashed (`offender_kind = 2`) up to `min_tv_guardian_bond_spx` via `claimtvto` if absent past `T_end + 960 s` |
| **10** | **Treasury / Protocol Admin & ETH Migrator** | *Active in M8 & v2* | `spade.admin` (`2-of-3` HSM `eosio.msig`, Shamir `3-of-5` cold `@owner`); `spade.treas`; EOA holders for `spade.migr` | Govern bounded parameters (`setprotcfg`, `setpoolcfg`, `settvcomm`), adjudicate statistical collusion (`resolvedisp`), claim `1:1` native `4,SPX` | `spade.treas` receives `10%` net `QRNG` (after **Mechanism C `50%` burn**) + `5%` Poker rake for R&D and security audits | **Zero custody** over user stacks, House LP pools, or Bot Vault principal; bounded strictly by hard-coded C++ invariants |

---

## 10.3 Subgame-Perfect Incentive Alignment Summary

Across all ten roles, **no participant holds unilateral unbonded discretion**:
- **Generators** cannot bias or abort outcomes because `ackticket`-verified Feldman VSS shares allow `tvguardians` to reconstruct withheld seeds via `recovticket` while slashing the generator's `100,000+ SPX` bond.
- ** Guardians** cannot peek early at V4 hole cards unless $\ge t$ bonded operators collude simultaneously, and cannot stall Arena TV past `+960 s` without losing their `50,000 SPX` bond under `claimtvto`.
- **Bot Creators** maximize EV strictly by playing optimal poker (earning table pots + `20%` HWM fees), since equivocation/stalling slashes `Play Stake >= MaxPot` and open-bot throwing loses strictly more in `C_first` than `P2P + AMM + Rakeback` can ever pay ([Theorem 8b.1](08b-decentralized-house-and-bot-capital.md)).
- **Watchers & ML-Validators** are paid an immediate `20%` `4,SPX` bounty directly out of excess slashed collateral, turning protocol policing into a competitive, self-funding MEV-for-good market.
