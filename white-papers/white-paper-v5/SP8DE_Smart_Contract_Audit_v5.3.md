# SP8DE SMART CONTRACT SECURITY AUDIT & VERIFICATION DOSSIER (`SP8DE-AUDIT-v5.3`)
## *Deterministic Static Analysis, `250,000+` Differential Fuzzing, Integer Solvency & 18-Contract Digest Matrix*

**Document ID:** `SP8DE-AUDIT-v5.3` — Volume IV · Smart Contract Security & Public Testnet Verification (Expanded `v2.2` Dossier: `SP8DE_Smart_Contract_Audit_Dossier_v2.2.md`)
**Baseline:** Public Savanna Testnet (`*.testnet.sp8de.com` · `chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`)
**Companion Volumes:** [Volume I: Architecture (`SP8DE_White_Paper_v5.3.md`)](SP8DE_White_Paper_v5.3.md) · [Volume II: Yellow Paper (`SP8DE_Technical_Yellow_Paper_v5.md`)](SP8DE_Technical_Yellow_Paper_v5.md) · [Volume III: Bots & GitHub Schema (`SP8DE_Bots_and_Agents_Paper_v5.3.md`)](SP8DE_Bots_and_Agents_Paper_v5.3.md)

---

## 1. Audit Summary, `250,000+` Fuzz Gates & Immutable Track-A Boundary

- **Audited Targets:** `18` smart contracts (`13` C++17 Antelope WASM32 contracts + `5` Solidity `0.8.24` Prague EVM contracts).
- **Static Analyzer Blocking Findings (`CRITICAL` / `HIGH`):** `0` (`cpp_static_analyzer --profile paradice`).
- **Differential, Property & Foundry Fuzzing:** `250,000` Python property rounds (`arcade_property_fuzzer.py`, `0` unit leak) + `250,000` C++17 host differential rounds (`arcade_differential_fuzzer_tests`, `0` unit leak) + `39/39` Foundry EVM unit/fuzz suites (`Sp8deProtocolFuzz.t.sol`, `256` runs/property).
- **Track-A Frozen M8 Core (`25` Files):** `25 / 25` files bit-exact (`sha256:064d89068ac97363...`).
- **Floating-Point, Secret & Utility Credit Invariant:** `0` `float`/`double` instructions across all `13` consensus C++17 WASM32 contracts; `0` hardcoded secrets; `quant.random` / `qrandom.para` balances operate strictly as **prepaid non-transferable utility credits** with **stable utility pricing** (`HR-04`).
- **Honest External Audit Status (`C-07`):** External Third-Party Security Audit remains explicitly **`OPEN — NOT YET COMPLETED`**; this dossier records deterministic internal static, formal-property, and differential fuzz verification.

---

## 2. Complete 18-Contract Security & WASM32 / EVM Digest Matrix

| Contract | Chain / Account | Actions | Tables | Blocking | WASM32 / Solidity Build Digest | Verified Security Invariant |
| :--- | :--- | :-: | :-: | :-: | :--- | :--- |
| **`spxmigrate`** | `spade.migr` | `7` | `2` | `0` | `33,919 B` (`sha256:e489dcb6c3e0...`) | Zero `eosio.token::issue` permission; domain-separated 52B/64B Keccak-256 Merkle proof + low-S EIP-191 |
| **`qrandom`** | `quant.random` | `18` | `8` | `0` | `61,447 B` (`sha256:561b80abc64d...`) | Account-bound prepaid non-transferable utility credits with stable utility pricing (`HR-04`); R1-R7 40/30/20/10 |
| **`sp8depoker`** | `spade.poker` | `26` | `4` | `0` | `358,812 B` (`sha256:ca82ca942c89...`) | Zero-rake (`rake = 0`) demo `0,CHIP` showcase; FisherYates52 + La Fortuna commit-reveal |
| **`qrandom_paradice`** | `qrandom.para` | `53` | `21` | `0` | `243,492 B` (`sha256:bc1a3c20f902...`) | 2-tier `<HBBI` + Batch-A Merkle PoP (`reggenhw2`), 24h cooldown `rekeygen` (`C-02`), Feldman VSS tickets |
| **`paradice`** | `paradice.app` | `107` | `28` | `0` | `968,591 B` (`sha256:fe0d4d0030a9...`) | Per-slot Ristretto255 Mental Poker (`rekeyslots` 96B DLEQ `C-01`), `__uint128_t` Quarter-Kelly, 2.85x Spin rejection sampling (`C-05`), >=15% Bot Vaults |
| **`agentguard`** | `spade.guard` | `14` | `5` | `0` | `51,563 B` (`sha256:181b35eada43...`) | `SP8DE_INTENT_V1` policy constitution, bans `0xa22cb465` & `0x87517c45`, `1.0 s` `pauseagent`, 7d `@owner` recovery |
| **`l1guardian`** | `spade.l1g / spade.frost` | `15` | `7` | `0` | `101,846 B` (`sha256:f62ee63aa9d8...`) | BIP-327 2-nonce MuSig2 + RFC 9591 FROST, 50,000 SPX bond (`35d` unbond > `30d` escape), pure-C++17 BIP-340 slashing |
| **`sp8de_htlc`** | `spade.htlc` | `14` | `4` | `0` | `61,764 B` (`sha256:839aba13a7c1...`) | Immutable `protocol_fee_bps == 0` (`EOS-INV-HTLC-ZERO-FEE`), SHA-256 HTLC + 33B Schnorr adaptor swaps |
| **`spadegov`** | `spade.gov` | `18` | `6` | `0` | `56,254 B` (`sha256:b8d1e8e721a5...`) | `__uint128_t` quorum/supermajority, `govstakes + generators + govproxies`, `72h` anti-vote-hop cooldown, `>=48h` `eosio.msig` timelock |
| **`sp8de_roulette`** | `spade.roul` | `18` | `6` | `0` | `97,574 B` (`sha256:85ea13753981...`) | Zero-bias 37-pocket wheel (`REJECT_LIMIT_37 = 4,294,967,289`), French *La Partage*, Quarter-Kelly 37-pocket pre-lock, `EntropyPoolMode` `0..3`, `@spade.play` |
| **`sp8de_arcade`** | `spade.arcade` | `27` | `8` | `0` | `161,781 B` (`sha256:195864876528...`) | 16-bit photonic Plinko (`8R/12R/16R` exact `9900 bps` RTP) + Feldman VSS Crash (`__uint128_t` inverse-CDF `10,100..100,000,000` bps), Quarter-Kelly |
| **`sp8de_blackjack`** | `spade.bj21` | `27` | `6` | `0` | `142,824 B` (`sha256:58ac532b7d20...`) | Committed 312-card 6-deck shoe (`344B` `H_shoe` SHA-256 + cut-card `104..260` non-equivocation), S17 `3:2`/Split/Double conservation |
| **`spade_cert`** | `spade.cert` | `18` | `7` | `0` | `102,266 B` (`sha256:1817703aa099...`) | Spin #4 `2..5` rolling multi-family PQ key rings (FIPS 204 ML-DSA-65/87 + pure-SHA-256 WOTS+ + low-S P-256, `wots_next_index` anti-reuse, `1.0 s` `emergfreeze`) + §7.4 Enterprise PKI (`100%` Victim-First Restitution + `50/30/20` excess split) |
| **`Sp8deAgentPaymaster`** | `EVM ERC-4337 Paymaster` | `0` | `0` | `0` | `23,131 B .sol` (`sha256:e999d5d02fc6...`) | `ERC-7562`-compliant gas sponsorship with bounded deposit accounting |
| **`Sp8deAtomicSwap`** | `EVM HTLC / Adaptor` | `0` | `0` | `0` | `10,140 B .sol` (`sha256:679101028c75...`) | Immutable `0 bps` cross-chain ETH/ERC-20 HTLC with `code.length > 0` & SafeERC20 balance-delta checks |
| **`Sp8deQuantumSmartAccount`** | `EVM ERC-4337 v0.7` | `0` | `0` | `0` | `70,848 B .sol` (`sha256:230755d3344a...`) | `solc 0.8.24` ERC-4337 v0.7 verified via EIP-7951 P-256 (`0x0100`) + EIP-2537 BLS12-381 (`0x000b..0x0011`) + `C-04` parent link + 30d escape |
| **`SPXBurnEscrow`** | `EVM Track-A Frozen Escrow` | `0` | `0` | `0` | `5,877 B .sol` (`sha256:83ad2252f228...`) | Frozen Track-A M8 reference escrow (`064d8906...`) |
| **`SPXBurnEscrowV2`** | `EVM Migration Escrow v2` | `0` | `0` | `0` | `6,667 B .sol` (`sha256:fd00cd7b505d...`) | Zero-admin-drain 1:1 ERC-20 burn escrow with replay-protected destination account binding |

---

## 3. Code-Level Audit Closures Verified in `v5.3` / `v2.2`

| Closure ID | Status | Engineering Resolution |
| :--- | :--- | :--- |
| **`C-01`** | `CLOSED_IN_CODE` | paradice::rekeyslots verifies all 52 per-slot 96B Chaum-Pedersen DLEQ proofs on-chain |
| **`C-02`** | `CLOSED_IN_CODE` | qrandom_paradice::submitbatch verifies per-batch P-256 signatures + 24h cooldown rekeygen rotation via genkeyrots |
| **`C-04`** | `CLOSED_IN_CODE` | ShipStreamProcessor & Sp8deQuantumSmartAccount.sol enforce parent_block_id == qc1_block_id continuity |
| **`C-05`** | `CLOSED_IN_CODE` | 32-bit zero-bias rejection sampling across Spin (4,294,000,000) & Roulette 37-pocket wheel (4,294,967,289) |

---

## 4. Open Operational & External Review Gates Prior to Mainnet Cutover

| Gate ID | Category | Status | Requirement |
| :--- | :--- | :--- | :--- |
| **`C-03`** | `ops_decentralization` | `OPEN — OPERATIONAL GATE` | Enroll >= 3 independent geographic QCicada operators prior to mainnet |
| **`C-06`** | `governance_ceremony` | `OPEN — OPERATIONAL GATE` | Transition contract authority to 15/21 eosio.prods@active + >= 48h eosio.msig timelock |
| **`C-07`** | `external_review` | `OPEN — NOT YET COMPLETED` | External Third-Party Security Audit (OPEN — NOT YET COMPLETED): independent cryptographic & smart contract sign-off |

---

## 5. Independent Reproduction Commands (Public Testnet Reviewers)

External auditors and community engineers can reproduce every check locally:

```bash
# 1. Run static analyzer across all 13 C++17 WASM32 & 5 Solidity EVM contract targets
python3 -m security.contract_audit.cpp_static_analyzer --root . --profile paradice --json

# 2. Verify audit dossier & Track-A M8 25-file SHA-256 non-mutation
python3 scripts/run_public_contract_audit.py --check

# 3. Run 250,000-round Python & C++17 differential property fuzzers + Foundry EVM fuzz suite
python3 -m security.contract_audit.arcade_property_fuzzer --iterations 250000 --json
ctest --test-dir build_linux/contract_tests --output-on-failure
(cd contracts_eth && forge test)

# 4. Verify Zig WASM32 deterministic build & Workspace Hard-Rule Gate Scanner
python3 scripts/build_contracts_wasm32_zig.py
python3 security/audits/gate_scanner.py --require-m8-roots --paradice-prod --json
```
