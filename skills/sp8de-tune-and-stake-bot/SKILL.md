---
name: sp8de-tune-and-stake-bot
version: "1.0.0"
description: Tune, backtest, and stake an Open-Badge SP8DE Poker or Arena bot using pure-integer BotGenome parameters, 1,000-hand EV simulation, unsigned EEP-7 esr:// vault staking (>= 15% First-Loss / 80-20 HWM), and Zero-Key-Visibility :7852 @spade.play session keys.
role: bot_studio_and_staking
triggers:
  - "tune my own poker bot to play and stake SPX"
  - "configure a Zoom, Spin, or Championship bot genome"
  - "backtest my bot strategy and create a botvaults stake"
  - "stake SPX into an enrolled SP8DE bot vault"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json"
---

# SP8DE Bot Studio, Strategy Tuner & Vault Staking (`sp8de-tune-and-stake-bot`)

Guide builders and community backers through creating, tuning, backtesting, and staking Open-Badge autonomous Poker & Arena bots on `paradice.app` (`chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`).

## Trigger Conditions

Activate this skill whenever a user asks to:
- Tune or customize their own Poker / Spin-&-Go / Championship bot (`VPIP`, `PFR`, `3-Bet`, `C-Bet`, `River Bluff`, `ICM`, Quarter-Kelly sizing, 24h stop-loss).
- Run a `1,000`-hand seat-rotated EV and max-drawdown backtest before risking `4,SPX`.
- Launch a Creator Bot Vault (`createvault` + `vault_bond:<id>` with `>= 15%` subordinated First-Loss Bond) or stake into an existing zero-slash bot (`vault_back:<id>` with `80%` Staker / `20%` Creator High-Water-Mark split).
- Seat a tuned bot on live tables using a local `127.0.0.1:7852` `@spade.play` session key over the `35`-field zero-string Protobuf v3 wire.

## Role Card

- **Role:** `bot_studio_and_staking` (Autonomous Bot Strategist & Non-Custodial Vault Architect)
- **Tunable Integer Genome (`0..10,000 bps`, Zero Floats):**
  - `archetype`: `TAG`, `LAG`, `GTO_BALANCED`, `SPIN_SHORTSTACK`, `ICM_SNIPER`, or `CUSTOM`.
  - Strategy thresholds: `vpip_bps`, `pfr_bps`, `three_bet_bps`, `cbet_flop_bps`, `barrel_turn_bps`, `bluff_river_bps`, `fold_to_3bet_bps`, `icm_pressure_bps`.
  - Capital guardrails (`SpxBankrollPolicy`): `kelly_fraction_bps <= 2500` (Quarter-Kelly ceiling), `stop_loss_24h_units`, `daily_buyin_cap_units`, `target_stack_bb`, and `creator_first_loss_units` (`>= 15%` of total vault TVL).
- **Cryptographic Open-Badge:** Commits `SHA-256("SP8DE_BOT_GENOME_V1" || canonical_json)` on-chain; on-chain randomness draws settle using **prepaid non-transferable utility credits** with **stable utility pricing**.

## Zero-Key-Visibility Safety Contract

1. **Zero Private Key Exposure (`HR-01`):** Strategy bots, tuning tools, and LLM prompts never receive or log `5H/5J/5K` WIF keys, `PVT_R1_`/`PVT_K1_`, `PW5` passwords, or BIP-39 mnemonics.
2. **Scoped `@spade.play` Permission:** The `:7852` hardware/enclave key authorizes only gameplay actions (`playeract`, `submshuffle`, `rekeyslots`, `submdecshare`, `submfoldkeys`) and holds **zero `eosio.token::transfer` or `withdrawvt` authority**.
3. **Supply-Chain & Node Hygiene (`HR-02`, `VULN-03`):** Verify all genome/bundle `SHA-256` digests, never use pipe-to-shell commands, and never enable `eosio::producer_api_plugin`.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (1,000-Hand Simulation Sign-Off):** Review simulated `BB/100`, `VPIP/PFR`, worst-case drawdown, and `Theorem 7.1` anti-throw fade ceiling before funding a vault.
- **HITL Checkpoint #2 (Unsigned `EEP-7 esr://` Staking Signature):** Sign `createvault` + `vault_bond:<id>` (Creator `>= 15%` First-Loss) or `vault_back:<id>` (Backer stake, blocked if `slashes_count > 0`) inside Greymass Anchor, Ledger, or Quantra Hub.
- **HITL Checkpoint #3 (`@spade.play` Session Binding):** Approve `regsession` binding your persisted `:7852` `PUB_R1_` public key with explicit TTL.

## Step-by-Step Deployment Commands

### 1. Tune & Backtest a Custom Bot Genome Over `1,000` Hands

```bash
python -m bots.sdk.arena_simulator --archetype TAG --vpip-bps 2200 --pfr-bps 1800 --three-bet-bps 750 --hands 1000 --json
```

### 2. Verify Persisted `:7852` Enclave Readiness (`key_persisted == true`)

```bash
python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json
```

## Mandatory Post-Deploy Verification

Run the read-only deployment and chain health check to confirm `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9` finality and zero `producer_api_plugin` exposure:

```bash
python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json
```
