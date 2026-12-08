---
name: sp8de-create-game
version: "1.1.0"
description: Build, scaffold, compile, and mathematically verify a provably fair SP8DE C++17 Antelope WASM game, Kotlin Jetpack Compose Canvas UI, and strict-CSP React Web component from a single prompt via sp8de game scaffold/audit or standalone scripts with zero floats, exact rejection sampling, Quarter-Kelly solvency locks, 4-mode sovereign entropy pools, and @spade.play session signing.
role: arcade_game_builder
triggers:
  - "create a provably fair SP8DE game from one prompt"
  - "scaffold a Quantum Roulette, Plinko, Crash, Hi-Lo, or Lottery contract and UI"
  - "run sp8de game scaffold and sp8de game audit for 100k-round conservation"
  - "audit my SP8DE game for zero modulo bias, float bans, and 100k-round conservation"
  - "configure EntropyPoolMode for Public Reputation, Own Devices, or Friends and Family quorum"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python agent_skills/skills/sp8de-create-game/scripts/audit_sp8de_game.py --project-dir . --rounds 100000 --json"
---

# SP8DE Provably Fair Game Builder Skill (`sp8de-create-game`)

Deterministic Apache-2.0 engineering blueprint teaching **Antigravity CLI (`agy`)**, **Antigravity IDE**, **Claude Code**, **Cursor**, and **Codex** how to scaffold, compile, and verify a complete provably fair SP8DE game (`C++17` Antelope WASM32 smart contract + `Kotlin` Jetpack Compose `Canvas` screen + strict-CSP `React + TypeScript` Web component) from a single natural-language prompt on `chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`.

## Trigger Conditions

Activate this skill whenever a developer, game creator, or club operator asks an AI coding agent to:
- Create a new provably fair casino, arcade, card, dice, wheel, crash, plinko, or lottery game on SP8DE from a single prompt.
- Generate a `sp8de.game.json` manifest and scaffold C++17 WASM contracts (`roulette`, `plinko`, `crash`, `hilo`, `lottery`, or `custom_modulo`), Kotlin Jetpack Compose `Canvas` screens, and strict-CSP React + TypeScript components.
- Configure per-table `EntropyPoolMode` (`0=PUBLIC_REPUTATION_POOL`, `1=OWN_DEVICES_ONLY`, `2=FRIENDS_AND_FAMILY_QUORUM`, `3=HYBRID_PUBLIC_XOR_FRIENDS`) with salted `SP8DE_POOL_DEV_V1` vendor-unlinkable commitments.
- Verify a game repository for `0` floating-point instructions, `0` modulo bias (`REJECT_LIMIT`), Quarter-Kelly bankroll solvency, `SecretFirewall` compliance, and `100,000`-round integer conservation.

## Role Card

- **Role:** `arcade_game_builder` (Deterministic C++17 WASM, Mobile Compose & Strict-CSP Web Game Architect)
- **Supported Game Archetypes (`scaffold_sp8de_game.py`):**
  1. `roulette` — European/French single-zero (`M = 37`, `REJECT_LIMIT = 4,294,967,289`) multi-bet board with optional French *La Partage* (`50%` integer stake return on `0` for even-money bets -> `135 bps` house edge).
  2. `plinko` — `8`, `12`, or `16`-row photonic bit-steered pyramid (`M = 2^rows`, `b_r = (draw_u32 >> r) & 1`) mapped to symmetric integer `payout_bps` buckets.
  3. `crash` — Non-abortable inverse-CDF multiplier curve (`M = 1,000,000`, `REJECT_LIMIT = 4,294,000,000`, `crash_bps = (M * rtp_bps) / (M - u)`) with `< 15 ms` `@spade.play` cashouts.
  4. `hilo` — `52`-card unbiased draw (`M = 52`, `REJECT_LIMIT = 4,294,967,248`) with exact integer odds `(52 * rtp_bps) / winning_cards`.
  5. `lottery` — `4`-digit (`M = 10,000`, `REJECT_LIMIT = 4,294,960,000`) multi-tier suffix match (`5000x`, `250x`, `20x`, `0.8x`).
  6. `custom_modulo` — Arbitrary modulus `2 <= M <= 1,000,000` with exact `REJECT_LIMIT = (0x100000000ULL / M) * M` threshold payout math.
- **Randomness Accounting (`HR-04`):** Public quantum randomness draws on `quant.random` / `qrandom.para` settle strictly via **prepaid non-transferable utility credits** with **stable utility pricing**.

## Five Non-Negotiable Mathematical & Custody Invariants

Every generated contract and UI component MUST satisfy all five invariants before compilation is declared complete:

### 1. Pure-Integer Consensus Math (`0` Floats)
- Consensus C++17 `.hpp` and `.cpp` files MUST use `int64_t`, `uint64_t`, and `__uint128_t` exclusively (`0` `float`, `double`, `long double`, `<cmath>`, or decimal literals).
- Token amounts use integer `4,SPX` base units (`1.0000 SPX == 10,000` units) and basis points (`10,000 bps == 1.0000x`).

### 2. Exact Zero-Bias 32-Bit Rejection Sampling
- Never compute `raw_u32 % M` directly over $2^{32}$ when $2^{32} \bmod M \neq 0$.
- Define at compile time:
  ```cpp
  static constexpr uint64_t REJECT_LIMIT = (0x100000000ULL / static_cast<uint64_t>(M)) * static_cast<uint64_t>(M);
  static_assert(REJECT_LIMIT % static_cast<uint64_t>(M) == 0ULL, "modulo bias prohibited");
  ```
- Extract big-endian or little-endian `uint32_t candidate` from `SHA256(DOMAIN_TAG || round_id_le8 || pool_seed_32b || attempt_le4)`. Increment `attempt` until `candidate < REJECT_LIMIT`, then compute `outcome = candidate % M` (`0` statistical bias).

### 3. Quarter-Kelly Pre-Draw Vault Solvency Lock
- Before accepting a wager or drawing entropy, compute the worst-case net payout liability `max_liability` across every reachable outcome $\omega \in \{0, \dots, M - 1\}$ and enforce:
  ```cpp
  eosio::check(tbl.max_exposure_bps > 0U && tbl.max_exposure_bps <= 2500U, "Quarter-Kelly ceiling exceeded");
  const __uint128_t max_allowed = (static_cast<__uint128_t>(vault_available) * static_cast<__uint128_t>(tbl.max_exposure_bps)) / 10000ULL;
  eosio::check(static_cast<__uint128_t>(max_liability) <= max_allowed, "Quarter-Kelly vault solvency limit exceeded");
  ```

### 4. Four-Mode Sovereign Entropy Pool Policy & Vendor-Unlinkability (`G-UNLINK`)
Every scaffolded table supports all four `EntropyPoolMode` values (`0..3`) via `createtable`, `approvedev`, and `revokedev`:
- **`0 = PUBLIC_REPUTATION_POOL`:** Accepts entropy draws strictly from bonded `qrandom.para` generators satisfying `min_staked_spx >= 1000000000LL` (`100,000.0000 SPX`) and `quality_eff_bps >= 9500U`.
- **`1 = OWN_DEVICES_ONLY`:** Table creator binds `1..16` compressed `33B` `PUB_R1_` `:7852` enclave/device public keys and can **reuse those exact same devices across multiple tables** without re-bonding `100,000.0000 SPX` per table.
- **`2 = FRIENDS_AND_FAMILY_QUORUM` ($k$-of-$m$):** Table creator approves `1 <= min_quorum_k <= m <= 16` circle devices, supporting both plaintext `33B` `PUB_R1_` keys and salted commitments `SHA256("SP8DE_POOL_DEV_V1" || table_salt_32b || pub_r1_33b)` (`17 + 32 + 33 = 82` bytes) so external observers and the silicon vendor cannot correlate retail chip serials with private tables.
- **`3 = HYBRID_PUBLIC_XOR_FRIENDS`:** Derives `SHA256("SP8DE_HYBRID_POOL_V1" || n_public_rep_32b || n_friends_32b)` (`20 + 32 + 32 = 84` bytes), remaining unpredictable whenever either the public high-reputation pool OR at least one participating circle enclave is uncompromised.

### 5. Zero-Popup `@spade.play` Session Keys & Unsigned `EEP-7 esr://` Payloads
- Mid-game actions (`submitround`, `cashout`) verify a scoped `@spade.play` `PUB_R1_` session key (`TTL <= 7200s`, **zero `eosio.token::transfer` or vault withdrawal rights**).
- Value-bearing actions (player buy-in, bankroll deposit, `createtable`, `approvedev`, `setcode`) emit unsigned `EEP-7 esr://` URIs for out-of-band human signing.

## Zero-Key-Visibility Safety Contract

1. **Zero Private Key Exposure (`HR-01`):** `scaffold_sp8de_game.py`, `audit_sp8de_game.py`, and AI agents never generate, request, log, or store `5H/5J/5K` WIFs, `PVT_R1_`/`PVT_K1_`, `PW5` passwords, PEM private keys, or BIP-39 mnemonics (`SecretFirewall` enforced).
2. **Deterministic Subprocess & Supply-Chain Hygiene (`HR-02`, `VULN-01`):** Zero `shell=True`, `os.system`, or pipe-to-shell commands (`curl` piped to `bash` or `wget` piped to `sh`). Every generated artifact and `.wasm` binary is `SHA-256` hashed (`0` WASI imports).
3. **Strict-CSP UI & RPC Hardening (`VULN-03`):** Generated React/TypeScript components enforce `0` `.innerHTML`/`outerHTML`/`insertAdjacentHTML` sinks, `0` external CDNs (`default-src 'self'`), Matte-Carbon (`#0B0E13`, `#121720`, `#C2EDE9`) palette discipline, and `eosio::producer_api_plugin` strictly disabled on all Savanna RPC endpoints.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (100,000-Round Math & Solvency Audit):** Review the `audit_sp8de_game.py --json` report confirming `0` float findings, exact `REJECT_LIMIT`, $\chi^2$ uniformity `p > 0.01`, and `sum_wagered == sum_paid + sum_rake + vault_delta` (`0` rounding leak) before deploying.
- **HITL Checkpoint #2 (Unsigned `EEP-7 esr://` Table & Bankroll Launch):** Sign `setcode`/`setabi`, bankroll vault deposit, `createtable`, and `approvedev` (`SP8DE_POOL_DEV_V1` commitments) out-of-band in Greymass Anchor, Ledger, or Quantra Hub.
- **HITL Checkpoint #3 (`@spade.play` Session Binding):** Approve `authsession` (`TTL <= 7200s`, `0` transfer rights) once per session so subsequent spins/rounds sign silently in `< 15 ms`.

## Step-by-Step Deployment Commands

Both the unified offline-installable **`sp8de` CLI (`v2.2.0`)** and the standalone Apache-2.0 Python scripts (`scaffold_sp8de_game.py` / `audit_sp8de_game.py`) invoke the exact same deterministic clean-room engine (and can also be previewed interactively inside **SP8DE Studio `v0.7.0`** under **`⌨️ CLI & Audit Lab`** / Episode 7).

### 1. Scaffold a Provably Fair SP8DE Game (`sp8de game scaffold` or Standalone Script)

List built-in templates and scaffold from a `sp8de.game.json` manifest (e.g. `quantum_roulette.game.json` or `quantum_hilo.game.json`) via the unified `sp8de` CLI:

```bash
sp8de game templates --json

sp8de game scaffold \
  --spec agent_skills/skills/sp8de-create-game/examples/quantum_roulette.game.json \
  --out ./my_quantum_roulette \
  --json
```

Or invoke the standalone Python scaffolder directly (e.g. inside a standalone `dist/sp8de-create-game-github/` checkout):

```bash
python agent_skills/skills/sp8de-create-game/scripts/scaffold_sp8de_game.py \
  --spec agent_skills/skills/sp8de-create-game/examples/quantum_roulette.game.json \
  --out ./my_quantum_roulette \
  --json
```

### 2. Compile Standalone Antelope WASM32 (`0` WASI Imports) & Run Native C++17 Unit Tests

```bash
python ./my_quantum_roulette/scripts/build_and_test.py --json
```

### 3. Run the Static Security + `100,000`-Round Zero-Bias & Conservation Verifier (`sp8de game audit`)

Via the unified `sp8de` CLI (plus optional unsigned `EEP-7 esr://` table launch preview):

```bash
sp8de game audit \
  --project-dir ./my_quantum_roulette \
  --rounds 100000 \
  --json

sp8de game launch-esr \
  --project-dir ./my_quantum_roulette \
  --account gamemgr11111 \
  --table-id 101 \
  --pool-mode 0 \
  --json
```

Or via the standalone Python audit script:

```bash
python agent_skills/skills/sp8de-create-game/scripts/audit_sp8de_game.py \
  --project-dir ./my_quantum_roulette \
  --rounds 100000 \
  --json
```

## Mandatory Post-Deploy Verification

Confirm `ok == true` (`0` static findings, `0` integer conservation delta across `100,000` rounds via `sp8de game audit` or `audit_sp8de_game.py`) and verify read-only Savanna `1.0 s` chain health (`eosio::producer_api_plugin` absent):

```bash
sp8de game audit --project-dir ./my_quantum_roulette --rounds 100000 --json
python agent_skills/skills/sp8de-create-game/scripts/audit_sp8de_game.py --project-dir ./my_quantum_roulette --rounds 100000 --json
python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json
```
