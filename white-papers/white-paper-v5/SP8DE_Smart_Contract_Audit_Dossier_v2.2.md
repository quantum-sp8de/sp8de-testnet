# SP8DE Smart Contract Security Audit & Formal Fuzzing Dossier (`v2.2`)

### *13-Contract Antelope WASM32 (incl. Spin #4 `spade.cert`) & 5-Contract Prague EVM Digest Matrix, Static Gate Verification, `__uint128_t` Solvency Proofs & `500,000+` Differential / Foundry Fuzzing Results*

**Document ID:** `SP8DE-AUDIT-DOSSIER-v2.2` · Volume IV Expanded Technical Security & Verification Dossier (`v2.4` / Spin #4 `18`-Contract Update)
**Network Baseline:** December 2026 · Antelope Spring `1.0.3` Savanna (`chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`)
**Companion Volumes:** [Flagship White Paper (`SP8DE_White_Paper_Human.md`)](SP8DE_White_Paper_Human.md) · [Formal Yellow Paper (`SP8DE_Yellow_Paper_Formal.md`)](SP8DE_Yellow_Paper_Formal.md) · [Compact Audit Summary (`SP8DE_Smart_Contract_Audit_v5.3.md`)](SP8DE_Smart_Contract_Audit_v5.3.md)

> **Explicit External Audit Status Disclosure (`C-07: OPEN — NOT YET COMPLETED`):** This dossier documents SP8DE's deterministic internal static analysis, bit-exact `wasm32-freestanding` binary attestation across **13 Antelope WASM32 + 5 Solidity EVM (`18` total) contracts**, cleanroom `ASan+UBSan` C++20 post-quantum verification (`libsp8de_pqc`), mathematical conservation/unlinkability proofs, and `500,000+` automated property, differential, and Foundry EVM fuzzing campaigns. Gate **`C-07` (External Third-Party Security Audit)** remains explicitly **`OPEN — NOT YET COMPLETED`** and is a mandatory pre-cutover gate prior to mainnet value migration.

---

## 1. Audit Perimeter, Threat Assumptions & Immutable Track-A Boundary

### 1.1 Dual-Track Smart Contract Perimeter (`18` Contracts + Reusable Game SDK + `libsp8de_pqc`)
The `v2.4` (Spin #4) internal security verification encompasses every consensus smart contract and shared cryptographic library across SP8DE's Antelope Savanna L1 and Ethereum Prague (`solc 0.8.24` / `0.8.30`) execution layers:

- **Track A — Immutable Milestone M8 Frozen Core (`4` Contracts, `25 / 25` Files):** `spxmigrate` (`spade.migr`), `qrandom` (`quant.random`), `sp8depoker` (`spade.poker` zero-rake `0,CHIP` showcase), and `contracts_eth/SPXBurnEscrow.sol`. All `25` source, header, CMake, and test files (`705,642` bytes) are cryptographically pinned to aggregate SHA-256 digest `sha256:064d89068ac97363fae6d737f4cafbcb8506c09955c53cca271579480f552120` (`security/external_audit_pack/audit_bundle_manifest.json`) with `0` byte modifications permitted.
- **Track B — Active Production Core (`7` L1 Protocol Contracts incl. Spin #4 `spade.cert`):** `qrandom_paradice` (`qrandom.para`, CT `Ristretto255`), `paradice` (`paradice.app`, CT `Ristretto255`), **`spade_cert` (`spade.cert` — Spin #4 `2..5` rolling multi-family PQ key ratchet `ML-DSA-65/87` + `WOTS+` + `P-256` & Corporate PKI)**, `agentguard` (`spade.guard`), `l1guardian` (`spade.l1g` / `spade.frost`), `sp8de_htlc` (`spade.htlc`), and `spadegov` (`spade.gov`).
- **Track B — Modular Sovereign *Paradice* Suite (`3` L1 Contracts + Header SDK):** `sp8de_roulette` (`spade.roul`), `sp8de_arcade` (`spade.arcade` — Photonic Plinko & Feldman VSS Crash), and `sp8de_blackjack` (`spade.bj21` — Committed 312-Card 6-Deck Shoe), all built atop **La Fortuna** & `code/EOS-smart-contracts/sp8de_game_sdk/` (`paradice_game_sdk`) (`rejection_sampler.hpp`, `kelly_vault_guard.hpp`, `entropy_pool_policy.hpp`, `session_auth.hpp`).
- **Track B — Ethereum Prague EVM Suite (`4` Active Contracts):** `Sp8deQuantumSmartAccount.sol` (`ERC-4337 v0.7` + `EIP-7951` P-256 + `EIP-2537` BLS12-381), `Sp8deAgentPaymaster.sol` (`ERC-7562` bounded gas sponsorship), `Sp8deAtomicSwap.sol` (`0 bps` cross-chain SHA-256 HTLC), and `SPXBurnEscrowV2.sol` (quantum-aligned `1:1` burn escrow).

### 1.2 Non-Negotiable Protocol Safety Invariants
1. **Determinism (`EOS-FLOAT-01`):** `0` IEEE-754 `float`, `double`, `long double`, `<cmath>`, or `f32`/`f64` WebAssembly opcodes exist across all `13` Antelope C++17 contracts (`spade.cert` included) and `sp8de_game_sdk` headers; every payout, fee, quorum, PQ NTT/WOTS+ verifier, inverse-CDF, and Quarter-Kelly bound executes over exact integers (`int64_t`, `__uint128_t`).
2. **Dual-Token (`SPAX` / `QRC`) & Utility Credit Posture (`HR-04`):** Canonical protocol tickers **`4,SPAX`** (recoverable network land & slashable bonds; pre-Spin-4 C++ symbol `4,SPX`) and **`4,QRC`** (**Quantum Randomness Credits**, never "Coins"; pre-Spin-4 C++ symbol `4,QRNG`) preserve exact `1:1` integer units (`8,888,888,888.0000` cap). Both `quant.random` and `qrandom.para` quota ledgers (`credits` tables) operate strictly as account-bound **prepaid non-transferable utility credits** with **stable utility pricing**, exposing `0` `transfer`, `approve`, or secondary bearer-routing actions (`EOS-INV-QRANDOM-CREDITS`). **Spin #4 `spade.cert`** (`13th` WASM32 contract) is verified inside this exact static & differential audit perimeter with `0` third token.
3. **Zero-Key-Visibility (`HR-01`..`HR-02`, `VULN-01`..`VULN-03`):** `0` private keys in source, tests, or logs; `0` `shell=True` subprocess calls; `0` pipe-to-shell commands; `0` enabled `eosio::producer_api_plugin` directives.

---

## 2. Complete 18-Contract Binary, ABI & Source SHA-256 Digest Matrix

### 2.1 Antelope C++17 `wasm32-freestanding` Contracts (`13` Targets)
Compiled deterministically via `python3 scripts/build_contracts_wasm32_zig.py` (`zig c++ -target wasm32-freestanding -std=c++17 -O2 -fno-exceptions -fno-rtti -Wl,--no-entry -Wl,--export=apply`), verified for exact WebAssembly v1 header `\x00asm\x01\x00\x00\x00`, exported `apply(uint64_t, uint64_t, uint64_t)`, active data segment ceiling $\le 262,144\text{ B}$, and `0` WASI imports:

| Contract (`Account`) | Actions | Tables | `env` Imports | WASM Bytes & Full SHA-256 Digest | ABI Bytes & Full SHA-256 Digest |
| :--- | :-: | :-: | :-: | :--- | :--- |
| **`spxmigrate`** (`spade.migr`, *M8*) | `7` | `2` | `21` | `33,919 B`<br>`sha256:e489dcb6c3e0f8ee44a46b5a8cc73162563ab2c37b0775fbba2675fff133cb25` | `4,224 B`<br>`sha256:3272d6b761ca6882637f1a4e31bdb573a9a7dd4226fbbfa78bc2a29daeaa799e` |
| **`qrandom`** (`quant.random`, *M8*) | `18` | `8` | `16` | `61,447 B`<br>`sha256:561b80abc64ddb402fcc9080de8d49a495c17ee54964e77070a6e5bbd2dbdabc` | `11,887 B`<br>`sha256:b56512b48651637e6ff37f3b183ef0765bf2ab1a3cea4b945c146c9e1230d6e9` |
| **`sp8depoker`** (`spade.poker`, *M8*) | `26` | `4` | `18` | `358,812 B`<br>`sha256:ca82ca942c89a09b2e28922dd85064812f86ab4596c7adb3ce53788c1b5f9f43` | `25,769 B`<br>`sha256:db4efd9833ff6a1980c2ef3eb33469762ceabfac2df9a2978cd56633985dafd5` |
| **`qrandom_paradice`** (`qrandom.para`, *CT*) | `46` | `18` | `36` | `222,288 B`<br>`sha256:ec627f1e639f57e2e9de89c715266bc6beacd2fffa566267158d952aca501b93` | `31,052 B`<br>`sha256:a87e1c36f09e1740118a063a9a63caa4362aa8d5ef0172c21c122b0d3f5d6b0c` |
| **`paradice`** (`paradice.app`, *CT*) | `106` | `27` | `42` | `910,596 B`<br>`sha256:677f83e1f40e898ed7222b569f9d5cf27634d238d40ea702da8de8642c390657` | `135,019 B`<br>`sha256:2b70a5267e80f4ff4c030f85aee7ea273dc4848ac1e3383f93a117d4fd12aa48` |
| **`spade_cert`** (`spade.cert`, *Spin #4 PQ*) | `12` | `6` | `25` | `63,710 B`<br>`sha256:787c0ce66a42d8c323f042443b890bd61588c1634a3335ab60db56300092ee80` | `9,892 B`<br>`sha256:e505c75e23e70dd76887ad05715a57e6b0217f354210ef1d5aa7fd472947e78f` |
| **`agentguard`** (`spade.guard`) | `14` | `5` | `23` | `48,548 B`<br>`sha256:0ae84616e32c27f5d384d3a98689c45f116ee95413810ce9fbe7990bd4be73a2` | `9,305 B`<br>`sha256:b7230878a695c95cadbaa3bdc4337cd129818f53fb5b89102a43563714ba0315` |
| **`l1guardian`** (`spade.l1g`) | `15` | `6` | `33` | `81,678 B`<br>`sha256:a15d030c57b3ae60d82fa280b254808955e7edad6baf0c6d656f39db2de21e1a` | `9,618 B`<br>`sha256:f85245667ce3c377817a232162dbee279ef703067471906b59c3ebfde2de33fb` |
| **`sp8de_htlc`** (`spade.htlc`) | `14` | `4` | `29` | `60,107 B`<br>`sha256:03df65c46aef74be8ec18e57e36c65614f6f71065d55efa721ccdd39199e2664` | `7,715 B`<br>`sha256:948cdbae1849bab7e2c72af746b3a8cea4c959e534ebc33a3af0b2a89570253b` |
| **`spadegov`** (`spade.gov`) | `18` | `6` | `28` | `54,074 B`<br>`sha256:3f68cb7f1d01e895035355444420108e79a5cd98b5073a8b3af371bfa0eae315` | `10,297 B`<br>`sha256:422248c614f9274a68d090ac9c57eecb9844c04a0de02aeafecc16275e7bb511` |
| **`sp8de_roulette`** (`spade.roul`) | `13` | `5` | `31` | `68,930 B`<br>`sha256:220daead786ecdd255a0cad52671dfed0d4020534ee571611cb1c8437eee92d3` | `10,652 B`<br>`sha256:58ba85f367166da443fc3e222f1b1575bc89b11df81ad4fce91f0291d912b8c6` |
| **`sp8de_arcade`** (`spade.arcade`) | `20` | `7` | `33` | `101,826 B`<br>`sha256:03c81e84bf0c9c04bdd3d3c7c6a56e278d03216f2a05d9a88a6857ebb56a065a` | `15,654 B`<br>`sha256:c7715aa6bf7134f40211a13a9615bd441fb0e88d7a58364e1a4b2c6911b7cf36` |
| **`sp8de_blackjack`** (`spade.bj21`) | `21` | `6` | `28` | `114,193 B`<br>`sha256:acba44c3d6695e080d2ab98d60ee89b305479345c58f1a44e9074ad926601cdc` | `14,553 B`<br>`sha256:02e00281d1f72017efa85beea87138f3bbe8024c73ba44ec5d7960f0ab273ba2` |

Client zero-knowledge verifier module (`crypto/paradice_zk/paradice_verifier_full.wasm`): `74,968 B`, `sha256:b2bb51080d8e559a1ac40eb1269a8851bc74f48dc8ce83ab63b924d43cd5c4e1` (`0` WASI imports, fail-closed ABI v3 in `zk-bls.worker.js`). Total verified Antelope consensus surface: **`330` actions** and **`104` state tables** across **`13` WASM32 contracts** (`18` total with EVM) with **`0` blocking findings**.

### 2.2 Ethereum Prague EVM Solidity Contracts (`5` Targets)
Verified under `evm_version = "prague"` (`contracts_eth/foundry.toml`, `optimizer_runs = 200`) and `cpp_static_analyzer --profile paradice`:

| Solidity Contract | Target Role | Source Bytes & Full SHA-256 Digest | Blocking | Core Enforced Security Invariants |
| :--- | :--- | :--- | :-: | :--- |
| **`Sp8deQuantumSmartAccount.sol`** | `ERC-4337 v0.7` Smart Account | `61,891 B`<br>`sha256:d18ea7b97de5e04ce5f2747bc6cdd0614f18bb6a4e0b4dbf4f1e31c63ae50f6f` | `0` | Dual-root `EIP-7951` P-256 (`0x0100`, low-$S$) + `EIP-2537` BLS12-381 (`0x000b..0x0011`), `C-04` `qc2ParentBlockId == qc1BlockId`, unconditional `0xa22cb465` ban, `maxTxAllowance` cap, `30d + 7d` cold escape |
| **`Sp8deAgentPaymaster.sol`** | `ERC-4337` / `ERC-7562` Paymaster | `20,278 B`<br>`sha256:ee869506ebfda90817a5ae7c270637c3c1954b78521fb06a6caa043260b89c69` | `0` | `ERC-7562` validation purity (zero forbidden opcodes), per-op & epoch spend caps, low-$S$ voucher signature, pending-op withdrawal lock |
| **`Sp8deAtomicSwap.sol`** | Cross-Chain SHA-256 HTLC | `7,886 B`<br>`sha256:73779f44ad7aaf0bc17957dd0adcada687f9e9716f840eaa5f1bbe8671374653` | `0` | Immutable `0 bps` fee (`100%` settle/refund conservation), `[2h, 7d]` timelock bounds, `token.code.length > 0` EOA guard, `SP8DE_ATOMIC_SWAP_V1` sender/chain binding |
| **`SPXBurnEscrowV2.sol`** | Migration Burn Escrow v2 | `6,667 B`<br>`sha256:fd00cd7b505db27457cbd212f5b37e41b4a532584a7c2dd462414d7b6deeabad` | `0` | Quantum-aligned (`10^14` wei = `0.0001 SPX`) irreversible `0x...dEaD` burn sink, Base32 SP8DE destination validation, `0` admin rescue backdoors |
| **`SPXBurnEscrow.sol`** (*M8*) | Frozen Track-A Reference Escrow | `5,877 B`<br>`sha256:83ad2252f228867ca2f11c43099d6500b1fcb5130a499356e7114e1d65d3f219` | `0` | Frozen M8 reference burn escrow (`0` admin sweep/drain functions, routes strictly to `DEAD`) |

---

## 3. Automated Static Security & Hard-Rule Gate Verification

Every pull request and release spin executes `security.contract_audit.cpp_static_analyzer` (line-preserving lexer-masked AST/structural analyzer) and `security/audits/gate_scanner.py --paradice-prod --require-m8-roots`:

| Rule ID | Severity | Audited Scope | Enforced Structural Guarantee | `v2.2` Result |
| :--- | :-: | :--- | :--- | :-: |
| **`EOS-AUTH-01`** | `CRITICAL` | All `330` C++17 actions (`13` contracts) | Every `[[eosio::action]]` enforces `require_auth` / `require_active_only_auth` or documented cryptographic/deadline crank guard (`current_time_point() >= deadline`) | `0` findings |
| **`EOS-EVENT-AUTH`** | `CRITICAL` | All `ev*` inline receipts | Every inline event action (`evroulspin`, `evplinko`, `evcrash`, `evbjhand`, `evshoesettle`, `evdeckshuffl`, etc.) enforces `require_auth(get_self())` | `0` findings |
| **`EOS-NOTIFY-01` / `WILDCARD`** | `CRITICAL` | All `on_notify` handlers | Guards `to == get_self() && from != get_self()` (preventing self-reflection) and `get_first_receiver() == spx_token_contract` on `*::transfer` | `0` findings |
| **`EOS-FLOAT-01`** | `CRITICAL` | All `.hpp` / `.cpp` consensus | Zero `float`, `double`, `long double`, `<cmath>`, or floating-point literals | `0` findings |
| **`EOS-ABI-01`** | `HIGH` | All `13` `.abi` manifests (incl. `spade_cert.abi`) | Bidirectional 1:1 parity between C++ `[[eosio::action]]` / `[[eosio::table]]` declarations and `.abi` JSON definitions | `0` findings |
| **`EOS-INV-QRANDOM-CREDITS`** | `CRITICAL` | `qrandom`, `qrandom_paradice` | Zero credit transfer/approve actions; burn share $\le 1,000\text{ bps}$ with exact $4000 + 3000 + 2000 + 1000 = 10,000\text{ bps}$ conservation | `0` findings |
| **`EOS-INV-HTLC-ZERO-FEE`** | `CRITICAL` | `sp8de_htlc` | Immutable `PROTOCOL_FEE_BPS == 0` and cross-chain safety delta $\ge 3,600\text{ s}$ | `0` findings |
| **`SOL-DANGER-01` / `BACKDOOR-01`** | `CRITICAL` | All `5` `.sol` contracts | `pragma solidity ^0.8.24`; zero `selfdestruct`, `delegatecall`, or `tx.origin`; zero admin token drain backdoors in burn escrows | `0` findings |
| **`HR-01`..`HR-04` / `VULN-01`..`03`** | `CRITICAL` | `1,000+` workspace files | `0` WIF/PEM keys (`HR-01`), `0` pipe-to-shell (`HR-02`), `0` `shell=True` (`VULN-01`), `0` external `<script>` CDNs (`VULN-02`), `0` `producer_api_plugin` (`VULN-03`), `HR-04` utility-credit terminology | `0` findings |

---

## 4. Formal Conservation, Zero-Bias & Unlinkability Proofs

### 4.1 Exact 32-Bit Zero-Bias Rejection Sampling (`rejection_sampler.hpp`)
For any target modulus $M \in [2, 2^{31}]$, direct modular reduction $u \bmod M$ on a uniform 32-bit word $u \in [0, 2^{32} - 1]$ over-weights residues $0 \dots (2^{32} \bmod M) - 1$ whenever $M \nmid 2^{32}$. `sp8de_game_sdk::exact_u32_reject_limit(M)` defines:

$$L_M = \left\lfloor \frac{2^{32}}{M} \right\rfloor \cdot M = \left(\texttt{0x100000000ULL} / M\right) \cdot M$$

Accepting strictly $u < L_M$ maps exactly $\lfloor 2^{32} / M \rfloor$ distinct integers onto every residue $r \in \{0, \dots, M - 1\}$ (`0` modulo bias). On candidate rejection ($u \ge L_M$), `sample_unbiased_u32` deterministically counter-rehashes:

$$d_a = \operatorname{SHA256}\!\left(\texttt{domain\_tag} \parallel \operatorname{LE64}(\text{round\_id}) \parallel \text{seed}_{32} \parallel \operatorname{LE32}(a)\right), \quad a \in \{1, \dots, 255\}$$

For single-zero European/French Roulette ($M = 37$, pockets `0..36`):

$$L_{37} = \left\lfloor \frac{4,294,967,296}{37} \right\rfloor \cdot 37 = 116,080,197 \times 37 = 4,294,967,289$$

Thus `u32 = 4,294,967,288` accepts on `attempt = 0` onto pocket `36`, whereas all `7` tail integers `4,294,967,289 .. 4,294,967,295` are rejected and counter-rehashed. (Using `4,294,967,292 = 119,304,647 * 36` on `M = 37` is a classic off-by-three bug because $4,294,967,292 \equiv 3 \pmod{37}$, which would bias pockets `0, 1, 2`; both fuzzers inject this fault and confirm immediate detection.) Pinned compile-time `static_assert` bounds across SP8DE:
- `M = 36`: `REJECT_LIMIT_36 = 4,294,967,292`
- `M = 37` (`spade.roul`): `REJECT_LIMIT_37 = 4,294,967,289`
- `M = 38`: `REJECT_LIMIT_38 = 4,294,967,290`
- `M = 52` (`FisherYates52`): `REJECT_LIMIT_52 = 4,294,967,248`
- `M = 312` (`spade.bj21` 6-deck shoe): `REJECT_LIMIT_312 = 4,294,967,040`
- `M = 1,000,000` (`paradice.app` Spin `C-05`): `REJECT_LIMIT_U32 = 4,294,000,000`

### 4.2 Quarter-Kelly Solvency Pre-Lock & Zero-Leak Integer Settlement (`kelly_vault_guard.hpp`)
Before any entropy is drawn or committed cards are supplied, every table with vault balance $V_{\text{bal}}$ and active locked liability $L_{\text{locked}}$ computes $V_{\text{avail}} = V_{\text{bal}} - L_{\text{locked}}$ and worst-case net vault outflow $L_{\text{worst}} = \max(0,\, P_{\max} + R_{\text{fee}} - W)$, enforcing over 128-bit unsigned arithmetic (`kelly_bps` $\in [1, 2500]$):

$$L_{\text{worst}} \cdot 10,000 \le V_{\text{avail}} \cdot \text{kelly\_bps} \quad \land \quad L_{\text{worst}} \le V_{\text{avail}}$$

In `sp8de_roulette::spin`, $P_{\max}$ is computed by scanning all $37$ pockets $p \in \{0, \dots, 36\}$ across up to `32` simultaneous overlapping bet legs (`Straight 36x`, `Split 18x`, `Street 12x`, `Corner 9x`, `Six-Line 6x`, `Dozen/Column 3x`, `Even-Money 2x`). Upon resolution, `settle_round_conservation` computes over signed `__int128`:

$$\Delta V = W - P_{\text{gross}} - R_{\text{fee}}, \qquad V'_{\text{bal}} = V_{\text{bal}} + \Delta V \ge L_{\text{rem}}$$

and asserts the exact identity $W = P_{\text{gross}} + R_{\text{fee}} + \Delta V$, guaranteeing **`0` atomic unit creation or truncation leak** across:
- **French *La Partage* (`spade.roul`):** Even-money bets enforce `(stake_units & 1) == 0` at `spin` entry and return `stake_units / 2` on pocket `0` ($\text{RTP} = \frac{18 \times 2 + 1 \times 0.5}{37} = \frac{36.5}{37} \approx 98.6486\%$, house edge `1.35%`).
- **Photonic Plinko (`spade.arcade`):** Consumes `8`, `12`, or `16` raw conditioned photonic bits ($b_0 \dots b_{R-1}$) via popcount $k = \sum_{j=0}^{R-1} b_j \in [0, R]$. All `9` multiplier tables (`8R/12R/16R` $\times$ `LOW/MEDIUM/HIGH`) satisfy compile-time `static_assert` exactness:

$$\sum_{k=0}^{R} \operatorname{C}(R, k) \cdot M_{R,\text{risk}}[k] = 2^R \times 9,900\text{ bps} \quad (99.0000\%\text{ exact RTP})$$

- **Quantum Crash (`spade.arcade`):** Extracts unbiased `52`-bit $h_{52} = \operatorname{LE64}(\text{seed}_{\text{final}}) \gg 12 \in [0, 2^{52} - 1]$ (`0` modulo bias since $2^{52} \mid 2^{64}$) and evaluates over `__uint128_t`:

$$M_{\text{raw}} = \left\lfloor \frac{9,900 \cdot 2^{52}}{2^{52} - h_{52}} \right\rfloor, \qquad M_{\text{crash}} = 10,000 \text{ if } M_{\text{raw}} < 10,100 \text{ else } \min(M_{\text{raw}},\, M_{\max})$$

For every target $T \in [10,100,\, M_{\max}]$ (`1.01x .. 10,000.00x`, $M_{\max} \le 100,000,000\text{ bps}$), $\Pr[M_{\text{crash}} \ge T] = \lfloor 9,900 \cdot 2^{52} / T \rfloor / 2^{52}$, yielding `99.00%` RTP with an instant house crash frequency at `1.00x` (`10,000 bps`) of $1 - \frac{9900}{10100} = \frac{200}{10100} \approx 1.9802\%$. Non-abortable liveness is guaranteed via **252-bit prime-order Ristretto255 Feldman $(t, n)$ Verifiable Secret Sharing (`"SP8DE_CRASH_VSS_V2"` `50 B` commitment)** with non-overlapping `[betting_close_at, flight_end_at, reveal_deadline]` windows, `deterministic_elapsed_curve_bps` live cashout ceiling, and slashable `host_bond_spx` (alongside 2-step post-bet sequential `placespin`+`settlespin` and `placeplinko`+`settleplinko` beacons).
- **9-Level (`512`-Leaf) Merkle 6-Deck Blackjack (`spade.bj21`):** Before card `0` is dealt, `commitshoe` + `activateshoe` locks the **9-level (`512`-leaf) binary Merkle root** $H_{\text{shoe}}$ over `59-byte` card leaves `"SP8DE_BJ_CARD_V1"` (`"SP8DE_BJ_CSALT_V1"` `59 B` per-card salt) alongside `shoe_seed_commit` ($56\text{ B}$ `"SP8DE_BJ_SEED_V1"`) and post-commit table entropy draw $N_{\text{pool}}$ (`cut_card_index` $\in [104, 260]$). Every `supplycards` deal verifies 9-sibling Merkle inclusion synchronously on-chain, `withdrawlp` is blocked while any shoe is unrevealed, insurance pays `3x` gross (`2:1` net) even on player bust against dealer natural `21`, and `revealshoe` verifies the full $6 \times 52 = 312$ `fisher_yates_shoe_312` permutation.

### 4.3 Sovereign 4-Mode Entropy Pools, `G-UNLINK` & `@spade.play` Session Isolation
`entropy_pool_policy.hpp` implements four per-table `EntropyPoolMode` configurations across all Arcade and custom SDK games:
1. **`0 = PUBLIC_REPUTATION_POOL` (`83 B` `"SP8DE_PUB_POOL_V1"`):** Requires bonded `qrandom.para` generators with `staked_spx >= 100,000.0000 SPX` (`1,000,000,000` units), `quality_eff_bps >= 9500`, `!quarantined`, and strictly monotonic `public_pool_id > last_public_pool_id`.
2. **`1 = OWN_DEVICES_ONLY`:** Table owner binds `1..16` compressed `33-byte` `PUB_R1_` (`127.0.0.1:7852`) enclave keys, reusable across multiple owned tables with `0` additional `100k SPX` bond.
3. **`2 = FRIENDS_AND_FAMILY_QUORUM` (`82 B` `"SP8DE_POOL_DEV_V1"`):** Enforces $k$-of-$m$ ($1 \le k \le m \le 16$) distinct low-$S$ `PUB_R1_` signatures over `73-byte` `"SP8DE_DEV_DRAW_V1"` digests (`contract_self || table_id || round_id || raw_entropy_32b`). Salted slots store blank on-chain `pubkey_r1` and commit via:

$$C_{\text{slot}} = \operatorname{SHA256}\!\left(\texttt{"SP8DE\_POOL\_DEV\_V1"}_{17} \parallel \text{table\_salt}_{32} \parallel \text{pub\_r1}_{33}\right) \quad (17 + 32 + 33 = 82\text{ B})$$

Because `:7852` host enclave keys are generated independently of factory `QCicada` OTP silicon keys and blinded by `table_salt_32b`, a retail hardware vendor $\mathcal{A}_{\text{vendor}}$ knowing every factory serial and OTP public key has negligible advantage $\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) \le \operatorname{negl}(\lambda)$ in linking physical serials to private tables prior to reveal.
4. **`3 = HYBRID_PUBLIC_XOR_FRIENDS` (`84 B` `"SP8DE_HYBRID_POOL_V1"`):** Combines Mode 0 and Mode 2 draws via:

$$N_{\text{win}} = \operatorname{SHA256}\!\left(\texttt{"SP8DE\_HYBRID\_POOL\_V1"}_{20} \parallel N_{\text{public\_rep}, 32} \parallel N_{\text{friends}, 32}\right) \quad (20 + 32 + 32 = 84\text{ B})$$

Under the random-oracle property of SHA-256, if **either** the public reputation pool **or** at least one participating Friends-&-Family device contributes $\ge \lambda$ bits of min-entropy, an adversary fixing the opposing arm cannot bias $N_{\text{win}}$.

**`@spade.play` Privilege Firewall (`session_auth.hpp`):** Gameplay sessions minted via `authsession` enforce `require_active_only_auth(player)` (`player@active`), compressed `PUB_R1_` keys, `ttl_sec` $\in [1, 7200]$, `transfer_rights == 0`, `(allowed_actions_mask & 0xFFFF0000) == 0`, and `wager_spx <= max_bet_spx`. Every custody or admin action (`withdraw`, `withdrawlp`, `claimrake`, `authsession`, `revokesess`, `approvedev`, `revokedev`) unconditionally invokes `require_auth({actor, "active"_n})`, guaranteeing `0` token transfer or withdrawal authority under `player@spade.play`.

---

## 5. `500,000+` Differential, Property, Monte Carlo & Foundry Fuzzing Results

All fuzzing harnesses are deterministic, seeded, CI-reproducible, and committed in-tree:

| Suite / Executable | Target Contracts | Executed Rounds | Verified Cryptographic & Solvency Properties | Empirical Result |
| :--- | :--- | :-: | :--- | :-: |
| **`arcade_property_fuzzer.py`** (`security/contract_audit/`) | `sp8de_game_sdk`, `sp8de_roulette`, `sp8de_arcade`, `sp8de_blackjack` | **`250,000`** (`6` suites + `8` pytest fault-injection tests) | `M=37` tail `4,294,967,289..295` rehash + `M in 2..10^6`; `50,000` Quarter-Kelly `+1` rejections; `50,000` *La Partage* `1..10^12` wagers (`18.80 * 10^15` units); `9` Plinko schedules + `156` Feldman VSS recoveries; `893` `312`-card shoes + `3,568` tamper rejections; `30,000` `82B` salt/pubkey rejections + `7,500` Mode 3 hybrid spins ($\chi^2_{36} = 39.4653$) + `33,183` `@spade.play` blocks | **`PASS`** (`0` violations, `0` unit leak) |
| **`arcade_differential_fuzzer_tests`** (`code/EOS-smart-contracts/tests/`) | Live C++17 `sp8de_roulette`, `sp8de_arcade`, `sp8de_blackjack`, `qrandom_paradice` vs Clean-Room `__uint128_t` Oracle | **`250,000`** (`0` floats, real NIST P-256 ECDSA) | Bit-exact SDK vs clean-room differential parity across `50k` moduli, `50k` overlapping 37-pocket Kelly masks, `50k` `1..10^12` *La Partage* rounds, `40k` Crash/Plinko/Feldman VSS rounds, `30k` Blackjack Split/Double/Insurance hands + live equivocation revert, and `30k` Mode `0..3` + high-$S$ R1 malleability & `@spade.play` `withdraw` reverts | **`PASS`** (`467 ms`, `0` unit leak) |
| **`sp8de_arcade_monte_carlo_verifier`** (`sp8de_game_sdk/tests/`) | Roulette, Plinko, Crash, `52`-Card & `312`-Card Blackjack | **`500,000`** (`100,000` per game + `2,600` shoes) | Pearson $\chi^2$ uniformity ($p > 0.01$ across `df = 36`, `df = 16`, `df = 1`, `df = 51`, `df = 311`), analytical RTP convergence (`98.65%` *La Partage*, `99.00%` Plinko & Crash, `~99.4%` S17 `3:2` Blackjack), `0` conservation leaks | **`PASS`** (`370 ms`, `0` unit leak) |
| **`poker_property_fuzzer.py` & `migration_fuzzer.py`** | `sp8depoker`, `spxmigrate` (`local_chain` & reference) | **`840+` hands / adversarial trials** | `INV-CHIPS`, `INV-DECK`, `INV-COMMIT-REVEAL`, `INV-SCHEMA` across 2..6-seat side-pots + `11` Keccak-256 `52B/64B` Merkle & low-$S$ EIP-191 mutation classes | **`PASS`** (`0` violations) |
| **`sp8de_pqc_tests` & `spade_cert_tests`** (`cpp/libsp8de_pqc`, `code/EOS-smart-contracts/spade_cert/`) | Cleanroom C++20 `libsp8de_pqc` (`ASan+UBSan`) + WASM32 `spade.cert` + `test_pqc_ratchet_and_cli.py` | **Full Spin #4 PQ Suite** | `ML-KEM-768/1024`, `X-Wing`, `ML-DSA-65/87`, `WOTS+` (`w=16, len=67`), `SP8DE_QRATCHET_V1` `2..5` rolling rings, monotonic `wots_next_index` burn, `1.0 s` `emergfreeze`, `100%` Victim-First `slashca` (`50/30/20` excess), `Ristretto255` CT `point_scalarmult_ct` | **`PASS`** (`0` sanitizer errors, `0` leaks) |
| **`Sp8deProtocolFuzz.t.sol` + Foundry Suite** (`contracts_eth/test/`) | `Sp8deQuantumSmartAccount.sol`, `Sp8deAtomicSwap.sol`, `Sp8deAgentPaymaster.sol`, `SPXBurnEscrowV2.sol` | **`39 / 39` tests** (`7 x 256 = 1,792` fuzzed EVM runs) | `0 bps` ETH & ERC-20 `Sp8deAtomicSwap` conservation; unconditional `0xa22cb465` (`setApprovalForAll`) revert across `executeIntent`, `executeFromEntryPoint`, and `validateUserOp`; `maxTxAllowance` cap across `approve`/`increaseAllowance`/`transferFrom`/Permit2; `C-04` re-signed fork `qc2ParentBlockId != qc1BlockId` revert; `30d` delay + `7d` multi-token cold escape window | **`PASS`** (`1.23 s`, `0` failures) |

---

## 6. Audit Closure Ledger (`C-01`..`C-07`) & Pre-Mainnet Operational Gates

| Gate ID | Scope | Current Status | Technical Resolution or Required Pre-Mainnet Action |
| :--- | :--- | :--- | :--- |
| **`C-01`** | `paradice.app` Mental Poker | `CLOSED_IN_CODE` | `paradice::rekeyslots` verifies all `52` per-slot `96-byte` Chaum-Pedersen `SP8DE_DLEQ_V2` proofs on-chain (`paradice_tests` & `paradice_verifier_full.wasm` verified). |
| **`C-02`** | `qrandom.para` Key Lifecycle | `CLOSED_IN_CODE` | `submitbatch` enforces per-batch P-256 signature verification; `rekeygen` enforces `MIN_REKEYGEN_COOLDOWN_SEC = 86,400 s` (`24h`) cooldown and `101-byte` `"SP8DE_REKEYGEN_V1"` proof-of-possession. |
| **`C-04`** | Savanna 2-Chain Continuity | `CLOSED_IN_CODE` | `ShipStreamProcessor` (`p0_daemon/ship_ws_client.py`) and `Sp8deQuantumSmartAccount.sol::_verifySavannaBlockMerkleProof` enforce `parent_block_id == qc1_block_id` inside `finality_data_t` (`Sp8deProtocolFuzz.t.sol` fuzzed across `256` re-signed fork attempts). |
| **`C-05`** | Zero-Bias Rejection Sampling | `CLOSED_IN_CODE` | `paradice` Spin (`4,294,000,000` on $M = 10^6$) and `sp8de_game_sdk` (`4,294,967,289` on $M = 37$, generalized across $M \in [2, 10^6]$) eliminate `u32` modulo bias (`500,000+` differential/property rounds verified). |
| **`C-03`** | Hardware Operator Decentralization | `OPEN — OPERATIONAL GATE` | Enroll $\ge 3$ geographically and organizationally independent `QCicada` hardware generator operators prior to mainnet launch. |
| **`C-06`** | Multi-Sig Governance Cutover | `OPEN — OPERATIONAL GATE` | Transition contract `@active` / `@owner` authorities from testnet admin to `15/21` `eosio.prods@active` with $\ge 48\text{ h}$ (`172,800 s`) `eosio.msig` execution timelock. |
| **`C-07`** | **External Third-Party Security Audit** | **`OPEN — NOT YET COMPLETED`** | **Independent external third-party cryptographic & smart contract security audit (`13` `C++17` WASM32 incl. `spade.cert`, `libsp8de_pqc` `ML-KEM/ML-DSA/WOTS+/SP8DE_QRATCHET_V1`, `Ristretto255` CT ZK/DLEQ, `Solidity 0.8.24` Prague EVM, and `BIP-327`/`FROST` Taproot) + public community bug-hunt sign-off prior to mainnet value cutover.** |

---

## 7. Deterministic Auditor Reproduction Runbook

Any independent reviewer can reproduce 100% of binary digests, static checks, C++17 host suites, `250,000`-round differential/property fuzzers, and Foundry EVM fuzz campaigns offline from repository root:

```bash
# 1. Deterministic Zig wasm32-freestanding build & 18-contract static / M8 non-mutation check
python3 scripts/build_contracts_wasm32_zig.py
python3 -m security.contract_audit.cpp_static_analyzer --root . --profile paradice --json
python3 scripts/run_public_contract_audit.py --check --json

# 2. Native C++17 host contract tests + 100k Monte Carlo + 250k differential fuzzer (13/13 suites)
cmake -S code/EOS-smart-contracts -B build_linux/contract_tests -G Ninja
cmake --build build_linux/contract_tests --parallel
ctest --test-dir build_linux/contract_tests --output-on-failure

# 3. Python 250,000-round Arcade property fuzzer + pytest fault-injection suite
pytest security/contract_audit/tests/test_arcade_property_fuzzer.py
python3 -m security.contract_audit.arcade_property_fuzzer --iterations 250000 --json

# 4. Ethereum Prague Solidity unit & fuzz suite (39/39 tests, 256 runs per fuzz property)
(cd contracts_eth && forge test)

# 5. Workspace Hard-Rule & Supply-Chain Security Gate Scanner (0 findings)
python3 security/audits/gate_scanner.py --require-m8-roots --paradice-prod --json
```
