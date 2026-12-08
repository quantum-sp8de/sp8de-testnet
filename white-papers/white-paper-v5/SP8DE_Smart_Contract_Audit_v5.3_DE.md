# SP8DE SMART-CONTRACT-SICHERHEITSAUDIT & VERIFIZIERUNGSDOSSIER (`SP8DE-AUDIT-v5.3-DE`)
## *Deterministische statische Analyse, `250.000+` Differential-Fuzzing, Integer-Solvenz & 18-Verträge-Digest-Matrix*

**Dokument-ID:** `SP8DE-AUDIT-v5.3-DE` — Band IV · Smart-Contract-Sicherheit & Öffentliche Testnet-Verifizierung (`v2.4` Spin #4; Erweitertes Dossier: `SP8DE_Smart_Contract_Audit_Dossier_v2.2_DE.md`)  
**Netzwerk-Baseline:** Öffentliches Savanna-Testnet (`*.testnet.sp8de.com` · `chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`)  
**Begleitbände:** [Band I: Architektur (`SP8DE_White_Paper_v5.3_DE.md`)](SP8DE_White_Paper_v5.3_DE.md) · [Band II: Yellow Paper (`SP8DE_Technical_Yellow_Paper_v5.3_DE.md`)](SP8DE_Technical_Yellow_Paper_v5.3_DE.md) · [Band III: Bots & GitHub-Schema (`SP8DE_Bots_and_Agents_Paper_v5.3_DE.md`)](SP8DE_Bots_and_Agents_Paper_v5.3_DE.md)

---

## 1. Audit-Zusammenfassung, `250.000+` Fuzz-Tore & Unveränderliche Spur-A-Grenze

- **Geprüfte Ziele:** `18` Smart Contracts (`13` C++17 Antelope-WASM32-Verträge inkl. Spin #4 `spade.cert` + `5` Solidity `0.8.24` Prague-EVM-Verträge).
- **Blockierende Befunde des statischen Analysators (`CRITICAL` / `HIGH`):** `0` (`cpp_static_analyzer --profile paradice`).
- **Differential-, Property- & Foundry-Fuzzing:** `250.000` Python-Property-Runden (`arcade_property_fuzzer.py`, `0` Einheitsleck) + `250.000` C++17-Host-Differentialrunden (`arcade_differential_fuzzer_tests`, `0` Einheitsleck) + `39/39` Foundry-EVM-Unit-/Fuzz-Suites (`Sp8deProtocolFuzz.t.sol`, `256` Läufe/Eigenschaft) + `ASan+UBSan` C++20 `libsp8de_pqc` & `spade_cert_tests`.
- **Spur-A Eingefrorener M8-Kern (`25` Dateien):** `25 / 25` Dateien bitgenau identisch (`sha256:064d89068ac97363...`).
- **Gleitkomma-, Geheimnis- & Nutzungsguthaben-Invariante:** `0` `float`/`double`-Anweisungen über alle `13` Konsens-C++17-WASM32-Verträge; `0` fest kodierte Geheimnisse; Guthaben auf `quant.random` / `qrandom.para` arbeiten strikt als **nicht übertragbare Prepaid-Nutzungsguthaben** mit **stabiler Nutzungspreisgestaltung** (`HR-04`).
- **Ehrlicher Status des externen Audits (`C-07`):** Das unabhängige externe Drittpartei-Sicherheitsaudit bleibt explizit **`OFFEN — NOCH NICHT ABGESCHLOSSEN`**; dieses Dossier dokumentiert die deterministische interne statische, formale und Differential-Fuzz-Verifizierung.

---

## 2. Vollständige 18-Verträge Sicherheits- & WASM32-/EVM-Digest-Matrix

| Vertrag | Chain / Konto | Aktionen | Tabellen | Blockierend | WASM32 / Solidity Build-Digest | Verifizierte Sicherheitsinvariante |
| :--- | :--- | :-: | :-: | :-: | :--- | :--- |
| **`spxmigrate`** | `spade.migr` | `7` | `2` | `0` | `33.919 B` (`sha256:e489dcb6c3e0...`) | Keine `eosio.token::issue`-Berechtigung; domänengetrennter `52B/64B` Keccak-256-Merkle-Beweis + Low-S EIP-191 |
| **`qrandom`** | `quant.random` | `18` | `8` | `0` | `61.447 B` (`sha256:561b80abc64d...`) | Kontogebundene nicht übertragbare Prepaid-Nutzungsguthaben mit stabiler Nutzungspreisgestaltung (`HR-04`); R1-R7 `40/30/20/10` |
| **`sp8depoker`** | `spade.poker` | `26` | `4` | `0` | `358.812 B` (`sha256:ca82ca942c89...`) | Null-Rake (`rake = 0`) Demo `0,CHIP` Showcase; FisherYates52 + La Fortuna Commit-Reveal |
| **`qrandom_paradice`** | `qrandom.para` | `46` | `18` | `0` | `222.288 B` (`sha256:ec627f1e639f...`) | CT `Ristretto255`, 2-Stufen `<HBBI` + Batch-A Merkle-PoP (`reggenhw2`), `24h` Cooldown `rekeygen` (`C-02`), Feldman-VSS-Tickets |
| **`paradice`** | `paradice.app` | `106` | `27` | `0` | `910.596 B` (`sha256:677f83e1b4e6...`) | CT `Ristretto255` Mental Poker (`rekeyslots` `96B` DLEQ `C-01`), `__uint128_t` Quarter-Kelly, `2,85x` Spin (`C-05`), `>=15%` Bot Vaults |
| **`spade_cert`** | `spade.cert` | `12` | `6` | `0` | `63.710 B` (`sha256:787c0ce6ffe1...`) | Spin #4 `2..5` rollende PQ-Schlüsselringe (`ML-DSA-65/87`, reines `SHA-256` `WOTS+`, `P-256`, monotones `wots_next_index`, `1,0 s` `emergfreeze`) + Unternehmens-PKI & `100 %` Opfer-Zuerst `slashca` |
| **`agentguard`** | `spade.guard` | `14` | `5` | `0` | `48.548 B` (`sha256:0ae84616e32c...`) | `SP8DE_INTENT_V1` Policy-Verfassung, sperrt `0xa22cb465` & `0x87517c45`, `1,0 s` `pauseagent`, `7d` `@owner`-Wiederherstellung |
| **`l1guardian`** | `spade.l1g / spade.frost` | `15` | `6` | `0` | `81.678 B` (`sha256:a15d030c57b3...`) | BIP-327 2-Nonce MuSig2 + RFC 9591 FROST, `50.000 SPX`-Kaution (`35d` Entsperrung > `30d` Flucht), reines C++17 BIP-340-Slashing |
| **`sp8de_htlc`** | `spade.htlc` | `14` | `4` | `0` | `60.107 B` (`sha256:03df65c46aef...`) | Unveränderliches `protocol_fee_bps == 0` (`EOS-INV-HTLC-ZERO-FEE`), SHA-256 HTLC + `33B` Schnorr-Adaptor-Swaps |
| **`spadegov`** | `spade.gov` | `18` | `6` | `0` | `54.074 B` (`sha256:3f68cb7f1d01...`) | `__uint128_t` Quorum/Supermajorität, `govstakes + generators + govproxies`, `72h` Anti-Vote-Hopping, `>=48h` `eosio.msig` Zeitschloss |
| **`sp8de_roulette`** | `spade.roul` | `13` | `5` | `0` | `68.930 B` (`sha256:220daead786e...`) | Verzerrungsfreies 37-Fächer-Rad (`REJECT_LIMIT_37 = 4.294.967.289`), *La Partage*, Quarter-Kelly 37-Fächer-Vorsperre, `EntropyPoolMode` `0..3`, `@spade.play` |
| **`sp8de_arcade`** | `spade.arcade` | `20` | `7` | `0` | `101.826 B` (`sha256:03c81e8423fe...`) | 16-Bit-Photonen-Plinko (`8R/12R/16R` exakt `9900 bps` RTP) + Feldman-VSS-Crash (`__uint128_t` inverse CDF `10.100..100.000.000` bps), Quarter-Kelly |
| **`sp8de_blackjack`** | `spade.bj21` | `21` | `6` | `0` | `114.193 B` (`sha256:acba44c31b30...`) | Verpflichtender 312-Karten-6-Deck-Schuh (`344B` `H_shoe` SHA-256 + Schnittkarte `104..260`), S17 `3:2`/Split/Double Erhaltung |
| **`Sp8deAgentPaymaster`** | `EVM ERC-4337 Paymaster` | `0` | `0` | `0` | `20.278 B .sol` (`sha256:ee869506ebfd...`) | `ERC-7562`-konformes Gas-Sponsoring mit begrenzter Einzahlungsbuchhaltung |
| **`Sp8deAtomicSwap`** | `EVM HTLC / Adaptor` | `0` | `0` | `0` | `7.886 B .sol` (`sha256:73779f44ad7a...`) | Unveränderliches `0 bps` Cross-Chain ETH/ERC-20 HTLC mit `code.length > 0` & SafeERC20 Delta-Prüfung |
| **`Sp8deQuantumSmartAccount`** | `EVM ERC-4337 v0.7` | `0` | `0` | `0` | `61.891 B .sol` (`sha256:d18ea7b97de5...`) | `solc 0.8.24` ERC-4337 v0.7 geprüft via EIP-7951 P-256 (`0x0100`) + EIP-2537 BLS12-381 (`0x000b..0x0011`) + `C-04` Eltern-Link + `30d` Flucht |
| **`SPXBurnEscrow`** | `EVM Spur-A Eingefrorener Tresor` | `0` | `0` | `0` | `5.877 B .sol` (`sha256:83ad2252f228...`) | Eingefrorener Spur-A M8 Referenztresor (`064d8906...`) |
| **`SPXBurnEscrowV2`** | `EVM Migrations-Tresor v2` | `0` | `0` | `0` | `6.667 B .sol` (`sha256:fd00cd7b505d...`) | Admin-abzugsfreier 1:1 ERC-20-Burn-Tresor mit replay-geschützter Zielkontobindung |

---

## 3. Verifizierte Code-Audit-Abschlüsse in `v5.3` / `v2.2`

| Abschluss-ID | Status | Technische Lösung |
| :--- | :--- | :--- |
| **`C-01`** | `IM_CODE_GESCHLOSSEN` | `paradice::rekeyslots` verifiziert alle `52` Pro-Slot-`96B` Chaum-Pedersen-DLEQ-Beweise on-chain |
| **`C-02`** | `IM_CODE_GESCHLOSSEN` | `qrandom_paradice::submitbatch` prüft Pro-Batch-P-256-Signaturen + `24h` Cooldown `rekeygen`-Rotation via `genkeyrots` |
| **`C-04`** | `IM_CODE_GESCHLOSSEN` | `ShipStreamProcessor` & `Sp8deQuantumSmartAccount.sol` erzwingen `parent_block_id == qc1_block_id` Kontinuität |
| **`C-05`** | `IM_CODE_GESCHLOSSEN` | Verzerrungsfreie 32-Bit-Ablehnungsziehung über Spin (`4.294.000.000`) & 37-Fächer-Roulette (`4.294.967.289`) |

---

## 4. Offene Betriebs- & Externe Prüftore vor dem Mainnet-Cutover

| Tor-ID | Kategorie | Status | Anforderung |
| :--- | :--- | :--- | :--- |
| **`C-03`** | `ops_decentralization` | `OFFEN — BETRIEBSTOR` | Vor Mainnet-Start $\ge 3$ unabhängige geografische QCicada-Betreiber registrieren |
| **`C-06`** | `governance_ceremony` | `OFFEN — BETRIEBSTOR` | Überführung der Vertragsautorität an `15/21` `eosio.prods@active` + `>= 48h` `eosio.msig` Zeitschloss |
| **`C-07`** | `external_review` | `OFFEN — NOCH NICHT ABGESCHLOSSEN` | Externes Drittpartei-Sicherheitsaudit (`OPEN — NOT YET COMPLETED`): unabhängige Abnahme von Kryptographie & Smart Contracts |

---

## 5. Unabhängige Reproduktionsbefehle (Öffentliche Testnet-Prüfer)

Externe Auditoren und Community-Ingenieure können jede Prüfung lokal reproduzieren:

```bash
# 1. Statischer Analysator über alle 12 C++17 WASM32 & 5 Solidity EVM Verträge
python3 -m security.contract_audit.cpp_static_analyzer --root . --profile paradice --json

# 2. Audit-Dossier & Spur-A M8 25-Dateien-SHA-256-Unveränderlichkeit prüfen
python3 scripts/run_public_contract_audit.py --check

# 3. 250.000-Runden Python- & C++17-Differential-Property-Fuzzer + Foundry EVM-Fuzz-Suite
python3 -m security.contract_audit.arcade_property_fuzzer --iterations 250000 --json
ctest --test-dir build_linux/contract_tests --output-on-failure
(cd contracts_eth && forge test)

# 4. Deterministischen Zig-WASM32-Build & Workspace Hard-Rule Gate Scanner verifizieren
python3 scripts/build_contracts_wasm32_zig.py
python3 security/audits/gate_scanner.py --require-m8-roots --paradice-prod --json
```
