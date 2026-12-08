# SP8DE White Paper v4.2 → v5.3 Changelog & Upgrade Ledger

**Document ID:** `WHITEPAPER_V5_CHANGELOG.md`
**Prior Editions Preserved Untouched:** `White paper V3/` (`M1–M8` Frozen Showcase) & `White paper V4/` (`v4.2`, pinned in `RELEASE_MANIFEST_PARADICE_V2.json`)
**Current Edition:** `White paper V5/` — **SP8DE White Paper v5.3 (`v2.4` Spin #4 Post-Quantum Edition) Institutional Suite**
**Last Updated:** `2026-12-05`

---

## 0.00 Version `v5.3` (`v2.4` account-name correction, `2026-12-05`)

| Upgrade Area | Prior State | Resolution |
|---|---|---|
| **1. Legal game-contract account names (supersedes row 0.3 below)** | Papers used `paradice.roul`, `paradice.arc`, `paradice.bj`. `paradice.roul` is **not** a legal Antelope name: it has 13 characters, and a 13th character may only be `.`, `1-5` or `a-j`. The CLI used `roul.spade` / `arcade.spade` / `bj21.spade`, and Android used `sp8de.*` (digit `8` is illegal). | Standardized on **`spade.roul`** (roulette), **`spade.arcade`** (plinko and crash) and **`spade.bj21`** (blackjack), matching the live `spade.*` protocol accounts (`spade.htlc`, `spade.l1g`, `spade.guard`, `spade.migr`, `spade.poker`, `spade.cert`, `spade.gov`). Applied to all EN, RU and DE papers, figures, HTML and PDF editions, the CLI, Android, web Studio, explorer, IDE extension, agent skills, Copilot corpus and `verify_paper_constants.py`. The poker, dice and LP contract stays `paradice.app`. None of the three accounts existed on chain yet, so nothing deployed was renamed. |

---

## 0.0 Version `v5.3` (`v2.3` → `v2.4` Spin #4 Post-Quantum & Quantum Ratchet Rewrite — `2026-12-03`)

| Upgrade Area | Prior `v2.3` State | `v2.4` Spin #4 Post-Quantum Resolution |
|---|---|---|
| **1. Cleanroom C++20 `libsp8de_pqc` Post-Quantum Suite** | Covered `ML-KEM-768` seed mixing only. | Added full cleanroom zero-dependency C++20 (`ASan+UBSan`) specification & measured native timings (`0.165–3.935 ms`): **NIST FIPS 203 `ML-KEM-768` & `ML-KEM-1024`** (CNSA 2.0 Level 5), **`X-Wing` Hybrid KEM** (`X25519 + ML-KEM-768`, `134 B` `SHA3-256` combiner), **NIST FIPS 204 `ML-DSA-65` & `ML-DSA-87`** (`q = 8,380,417`, `ctx = "spade.cert:v1"`), and **pure-`SHA-256` `WOTS+`** (`w = 16, n = 32, len = 67`, `pk = 32 B`, `sig = 2,144 B` — zero lattice and zero ECC assumptions). |
| **2. Continuous QRNG `2..5` Rolling Key Ratchet (`SP8DE_QRATCHET_V1` & `G-QRATCHET`)** | Long-lived account/CA keys relied on static P-256 / future PKI blueprint. | Formalized `SP8DE_QRATCHET_V1` (`2..5` active slots, `2-of-3` Standard / `3-of-5` Enterprise Vault presets, `>= 2` distinct cryptographic families, `k >= 2` `QCicada` XOR shares through FIPS 202 `SHAKE-256`, `32 B` sorted-pair Merkle root `SP8DE_QRING_SLOT_V1`/`NODE_V1`, dual auto-rotation every `5` actions or `300 s`, `133 B` `SP8DE_QRING_ROTATE_V1`, monotonic `wots_next_index` burn, `1.0 s` `emergfreeze`) and **Theorem 8.1 (`G-QRATCHET`)**. |
| **3. Shipped `spade.cert` (`13th` WASM32 / `18th` Audited Contract)** | Listed `spade.cert` as upcoming Spin #4 blueprint (`12` WASM32 + `5` EVM = `17` contracts). | Promoted **`spade.cert`** (`spade_cert.wasm` `63,710 B` `sha256:787c0ce6...`, `spade_cert.abi` `9,892 B` `sha256:e505c75e...`, `12` actions, `6` tables, `0` WASI, `0` floats, **100% Victim-First Restitution** + `50/30/20` excess split) across all EN, RU & DE flagship papers, Yellow Papers, and 18-contract Audit Dossiers. |
| **4. `Ristretto255` Constant-Time Hardening & Fail-Closed Client Verifier** | Mental Poker scalar multiplication used standard point multiplication. | Documented why ephemeral ~`60 s` `Ristretto255` stays for dealerless Mental Poker and recorded Spin #4 constant-time masked-table scalar hardening (`point_scalarmult_ct` -> updated `paradice.wasm` `910,596 B` & `qrandom_paradice.wasm` `222,288 B`) + fail-closed ABI v3 `zk-bls.worker.js`. |
| **5. `sp8de` CLI `v2.3.0` & Strict-CSP `/pqc` Console** | `sp8de` CLI `v2.2.0` without `pqc`/`cert` subcommands or `/pqc` UI. | Documented `sp8de` CLI `v2.3.0` (`pqc`, `cert`, `claim`, `chain`, `proof`, `agent`, `gov`, `--symbol SPAX\|SPX`) and the interactive Strict-CSP `/pqc` & `/cert` web console (offline SVG QR `esr://` + live browser WOTS+ tamper tests) while keeping `C-07: OPEN — NOT YET COMPLETED` explicit. |

---

## 0. Version `v5.3` (`v2.2` → `v2.3` English Suite Overhaul — `2026-12-03`)

| Upgrade Area | Prior `v2.2` State | `v2.3` English Suite Resolution |
|---|---|---|
| **1. Historical Gen I Lineage & Native L1 Rationale** | Listed `Gen I (2017–18)` as `Cardano PoS (~20 s blocks)` without explaining why Ethereum `ERC-20` was used or why execution moved off Ethereum. | Corrected across `SP8DE_White_Paper_v5.3.md` (`== v5_Narrative.md`) and `SP8DE_White_Paper_Human.md`: SP8DE designed `Khronos` for Cardano, **launched on Ethereum (`ERC-20`) because Cardano smart contracts were not built yet**, and moved real-time execution to **Antelope Spring `1.0.3` Savanna** (`0.5 s` blocks, `1.0 s` `BLS12-381` finality, `$0` marginal gas) while keeping `1:1` `spade.migr` claims and bridge-free EVM/BTC co-signing. |
| **2. *La Fortuna* Plain-English Walkthrough + Red `17` Example** | Described range mapping primarily via `SHA-256` formulas and C++ constants. | Standardized **La Fortuna** everywhere as SP8DE's end-to-end winning-number engine and added a zero-formula 5-step plain-English walkthrough + concrete Alice `10 SPAX` Red `17` Roulette example (`4,294,967,289` equal-ticket cutoff). |
| **3. *Paradice* Legal Antelope Contract Suite Naming** | Used placeholder `sp8de.roul`, `sp8de.arcade`, `sp8de.bj21` containing digit `8` (invalid in Antelope `a-z1-5.`). | Standardized legal 12-character **Paradice** account names across all English papers, audit generators, and Copilot corpus: **`paradice.app`**, **`paradice.roul`**, **`paradice.arc`**, and **`paradice.bj`** (`paradice_game_sdk`). |
| **4. **`4,SPAX` + `4,QRC`** Dual-Token Nomenclature** | Used legacy `4,SPX` (colliding with S&P 500 `$SPX` & `SPX6900`) and `4,QRNG`. | Upgraded paper & diagram nomenclature to **`4,SPAX`** (`8,888,888,888.0000 SPAX` recoverable network land, bonds & governance) and **`4,QRC`** (**Quantum Randomness Credits** — strictly *Credits*, never *Coins*, backing **prepaid non-transferable utility credits** with **stable utility pricing**), with transparent pre-Spin-4 C++ symbol parity notes. |
| **5. `1400px` Crisp Vector Diagrams & `8` Print-Ready PDFs** | Mixed older narrow SVGs and `6` print PDFs (excluding Narrative `v5.3`). | Added `6` crisp `1400px` vector diagrams (`assets/fig_v23_01..06_*.svg`), synced Spins #1–#3 + **Spin #4 `spade.cert`**, and rendered **`8` Black-Carbon & White-Blue A4 PDFs** (adding `SP8DE_White_Paper_v5_Narrative_{Black_Carbon,White_Blue}.pdf`). |

---

## 1. Version `v5.0` → `v5.3` Upgrade Summary (`2026-11-22` → `2026-11-28`)

| Upgrade Area | `v5.0`–`v5.2` State | `v5.3` Resolution |
|---|---|---|
| **1. Modern 2026 Readability & Tone Polish** | Combined narrative prose with inline C++ function/struct identifiers and dated casino metaphors (*"Glass Vaults"*, *"Welcome to the Glass Floor."*). | Rewrote **Volume I ([SP8DE_White_Paper_v5.3.md](SP8DE_White_Paper_v5.3.md) & [SP8DE_White_Paper_v5_Narrative.md](SP8DE_White_Paper_v5_Narrative.md))** in clean, crisp 2026 prose with zero `"Colosseum"` occurrences, zero `"Tournament"` headlines, *"Pre-Locked Liquidity Vaults"*, and the modern closing line: ***"Don't trust the black box. Verify the light."*** |
| **2. Dedicated Autonomous Bots & AI Agents Volume (`SP8DE-BOTS-v5.3`)** | Bot architecture, Bot Vault economics, multi-chain MCP policies, and `agent_skills/` were scattered across chapters and code comments. | Published **Volume III ([SP8DE_Bots_and_Agents_Paper_v5.3.md](SP8DE_Bots_and_Agents_Paper_v5.3.md))** + synchronized `/llms.txt` & `/llms-full.txt` feeds covering Zero-Key-Visibility rules, the `35`-field `0`-string `CanonicalGameState` Protobuf v3 wire, `bots/sdk/` templates, `80/20` Bot Vaults, `spade.guard` / `l1guardian` / `sp8de.htlc`, and the 9 canonical `AgentSkills`. |
| **3. Zero-Secret Key Registration & Account Sovereignty (§3.3 / YP §3.4)** | Lacked an end-to-end explanation of how keys register without private-key exposure, why hardware serials cannot be unregistered, and how ownership transfers work. | Documented the 3-tier public-key architecture (`reggenhw2`, `usedqc51`, `142 B` `SP8DE_ENCLAVE_VOUCHER_V1`, `183 B` `SP8DE_QRNG_ENCLAVE_BIND_V1`), permanent serial anti-Sybil history, and Antelope 12-character Account-Name decoupling (`eosio::updateauth` 8-key rotation & dedicated-account ownership transfer). |
| **4. Dual-Track Governance & Open `EEP-7 esr://` Signing (§3.5 / YP §8.6)** | Only described `eosio.msig` admin timelocks without direct stake-owner proposal/referendum mechanics or wallet standards. | Specified Track A (`eosio::voteproducer` + `15/21` `eosio.msig` + `48h` timelock) and Track B (`spade.gov`: `50,000 SPX` proposer floor, combined `govstakes` + `qrandom.para::generators` bond weight, `5%/60%` & `10%/66.67%` thresholds, anti-vote-hopping stake locks + `72h` unbonding) plus zero-CDN `Quantra Hub` and Greymass Anchor / Ledger `EEP-7 v2` (`esr://` + offline SVG QR) signing. |
| **5. Technical Yellow Paper, Non-Loss Custody & Audit Dossier Sync (`SP8DE-YP-v5.3` & `SP8DE-VAD-v5.3`)** | Volumes II and IV were pinned at `2026-11-21` (`12/12` contracts, `1,062 B` WASM stub, pre-testnet roadmap) without formal onboarding custody proofs or dual-theme v5.3 web editions. | Upgraded to `2026-11-28` (`8`-contract state machine, `G-HTLC`, `G-GOV` & `G-CUSTODY` security games, `KEY-LOSS-01..04` onboarding key-custody closures, `9/9` Antelope WASM32 contracts incl. `spadegov.wasm`, `14/14` static-analyzed contracts, `7/7` C++17 suites, `31/31` Prague EVM Foundry tests, `81/81` Vitest, `66,234 B` full-curve `paradice_verifier_full.wasm`, `sp8de-agent-0.2.0.vsix`, dual-theme `Carbon`/`White-Blue` HTML editions for all 4 volumes, live `*.testnet.sp8de.com`, and the 7 honest pre-mainnet closures). |
| **6. Sound-Tech Thesis, Landmark Experiment & Tokenomics Expansion (Vol. I & II)** | Needed crisp executive framing of why the six cryptographic pillars are independently sound, why SP8DE is a uniquely falsifiable physical-plus-AI experiment, and full `4,SPX` + `4,QRNG` supply/lock conservation equations. | Added *Why the Technology Is Sound*, *Why SP8DE Is a Landmark Open Experiment*, §3.2 *Dual-Token Economics: Supply Conservation, Capital Locks & Fee Waterfalls* (`8,888,888,888.0000 SPX` hard cap, 6 capital lock sinks, `40/30/20/10` + `50/30/20` waterfalls), and §3.3.4 *Non-Loss Onboarding Safety*. |

---

## 2. Prior `v4.2` → `v5.0` Upgrade Summary (`2026-11-22`)

- Added Chapter 00 (*Five Thousand Years of Unrigged Chance*), competitive VRF comparison matrix, native C++20 library benchmarks (`294.7×` `blst`, `63.6×` `NIST`, `33.1×` `ML-KEM-768`, `12.6×` `eval`), multi-volume split, and strict `HR-04` terminology compliance (*prepaid non-transferable utility credits* with *stable utility pricing*).
