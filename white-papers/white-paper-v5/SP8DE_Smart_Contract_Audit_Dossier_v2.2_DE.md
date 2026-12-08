# SP8DE Smart-Contract-Sicherheitsaudit & Formales Fuzzing-Dossier (`v2.2` DE)

### *13-Verträge Antelope-WASM32 (inkl. Spin #4 `spade.cert`) & 5-Verträge Prague-EVM Digest-Matrix, Statische Torprüfung, `__uint128_t` Solvenzbeweise & `500.000+` Differential-/Foundry-Fuzzing-Ergebnisse*

**Dokument-ID:** `SP8DE-AUDIT-DOSSIER-v2.2-DE` · Band IV Erweitertes Technisches Sicherheits- & Verifizierungsdossier (`v2.4` / Spin #4 `18`-Verträge-Update)  
**Netzwerk-Baseline:** Dezember 2026 · Antelope Spring `1.0.3` Savanna (`chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`)  
**Begleitbände:** [Flaggschiff-Whitepaper (`SP8DE_White_Paper_Human_DE.md`)](SP8DE_White_Paper_Human_DE.md) · [Formales Yellow Paper (`SP8DE_Yellow_Paper_Formal_DE.md`)](SP8DE_Yellow_Paper_Formal_DE.md) · [Kompakte Audit-Zusammenfassung (`SP8DE_Smart_Contract_Audit_v5.3_DE.md`)](SP8DE_Smart_Contract_Audit_v5.3_DE.md)

> **Explizite Offenlegung zum externen Audit-Status (`C-07: OFFEN — NOCH NICHT ABGESCHLOSSEN`):** Dieses Dossier dokumentiert SP8DEs deterministische interne statische Analyse über **`18` Verträge (`13` Antelope WASM32 inkl. Spin #4 `spade.cert` + `5` Solidity EVM)**, `ASan+UBSan`-Prüfung von `libsp8de_pqc`, bitgenaue `wasm32-freestanding`-Binärtestierung, mathematische Erhaltungs-/Unverknüpfbarkeitsbeweise sowie `500.000+` automatisierte Property-, Differential- und Foundry-EVM-Fuzzing-Läufe. Tor **`C-07` (Unabhängiges externes Drittpartei-Sicherheitsaudit)** bleibt explizit **`OFFEN — NOCH NICHT ABGESCHLOSSEN`** (`OPEN — NOT YET COMPLETED`) und ist zwingendes Pre-Cutover-Tor vor einer Mainnet-Wertmigration.

---

## 1. Audit-Perimeter, Bedrohungsannahmen & Unveränderliche Spur-A-Grenze

### 1.1 Dual-Track Smart-Contract-Perimeter (`18` Verträge + Game-SDK + `libsp8de_pqc`)
Die interne `v2.4`-Sicherheitsverifizierung (Spin #4) umfasst jeden Konsens-Smart-Contract und jede gemeinsam genutzte Kryptographie-Bibliothek über SP8DEs Antelope Savanna L1 und Ethereum Prague (`solc 0.8.24` / `0.8.30`) Ausführungsebenen:

- **Spur A — Unveränderlicher Meilenstein-M8-Kern (`4` Verträge, `25 / 25` Dateien):** `spxmigrate` (`spade.migr`), `qrandom` (`quant.random`), `sp8depoker` (`spade.poker` Null-Rake `0,CHIP` Showcase) und `contracts_eth/SPXBurnEscrow.sol`. Alle `25` Quell-, Header-, CMake- und Testdateien (`705.642` Bytes) sind kryptographisch auf den Gesamt-SHA-256-Digest `sha256:064d89068ac97363fae6d737f4cafbcb8506c09955c53cca271579480f552120` (`security/external_audit_pack/audit_bundle_manifest.json`) mit `0` zulässigen Byte-Änderungen fixiert.
- **Spur B — Aktiver Produktionskern (`7` L1-Protokollverträge inkl. Spin #4 `spade.cert`):** `qrandom_paradice` (`qrandom.para`, CT `Ristretto255`), `paradice` (`paradice.app`, CT `Ristretto255`), **`spade_cert` (`spade.cert` — Spin #4 `2..5` rollender Multi-Familien-PQ-Ratchet `ML-DSA-65/87` + `WOTS+` + `P-256` & Unternehmens-PKI)**, `agentguard` (`spade.guard`), `l1guardian` (`spade.l1g` / `spade.frost`), `sp8de_htlc` (`spade.htlc`) und `spadegov` (`spade.gov`).
- **Spur B — Modulare Souveräne *Paradice*-Suite (`3` L1-Verträge + Header-SDK):** `sp8de_roulette` (`spade.roul`), `sp8de_arcade` (`spade.arcade` — Photonen-Plinko & Feldman-VSS-Crash) und `sp8de_blackjack` (`spade.bj21` — Verpflichtender 312-Karten 6-Deck-Schuh), sämtlich auf **La Fortuna** & `code/EOS-smart-contracts/sp8de_game_sdk/` (`paradice_game_sdk`) (`rejection_sampler.hpp`, `kelly_vault_guard.hpp`, `entropy_pool_policy.hpp`, `session_auth.hpp`) aufgebaut.
- **Spur B — Ethereum Prague EVM Suite (`4` aktive Verträge):** `Sp8deQuantumSmartAccount.sol` (`ERC-4337 v0.7` + `EIP-7951` P-256 + `EIP-2537` BLS12-381), `Sp8deAgentPaymaster.sol` (`ERC-7562` begrenztes Gas-Sponsoring), `Sp8deAtomicSwap.sol` (`0 bps` Cross-Chain SHA-256 HTLC) und `SPXBurnEscrowV2.sol` (quanten-ausgerichteter `1:1` Burn-Tresor).

### 1.2 Nicht verhandelbare Protokoll-Sicherheitsinvarianten
1. **Determinismus (`EOS-FLOAT-01`):** `0` IEEE-754 `float`, `double`, `long double`, `<cmath>` oder `f32`/`f64` WebAssembly-Opcodes existieren in allen `13` Antelope C++17-Verträgen (inkl. `spade.cert`) und `sp8de_game_sdk`-Headern; jede Auszahlung, Gebühr, Quorum, PQ-Prüfung und Quarter-Kelly-Schranke rechnet ausschließlich in `int64_t` und `__uint128_t`.
2. **Dual-Token (`SPAX` / `QRC`) & Nutzungsguthaben-Invariante (`HR-04`):** Kanonische Protokoll-Ticker **`4,SPAX`** (rückgewinnbares Netzwerk-Land & slashbare Kautionen; Pre-Spin-4 C++-Symbol `4,SPX`) und **`4,QRC`** (**Quanten-Zufallskredite**, niemals „Coins“/„Münzen“; Pre-Spin-4 C++-Symbol `4,QRNG`) wahren exakte `1:1`-Ganzzahleinheiten (`8.888.888.888,0000` Limit). Die `credits`-Tabellen von `quant.random` und `qrandom.para` arbeiten strikt als kontogebundene **nicht übertragbare Prepaid-Nutzungsguthaben** mit **stabiler Nutzungspreisgestaltung** bei `0` `transfer`-, `approve`- oder Weiterleitungsaktionen (`EOS-INV-QRANDOM-CREDITS`). **Spin #4 `spade.cert`** (`13.` WASM32) ist ohne dritten Token vollständig integriert.
3. **Zero-Key-Visibility (`HR-01`..`HR-02`, `VULN-01`..`VULN-03`):** `0` private Schlüssel in Quellcode, Tests oder Logs; `0` `shell=True`-Subprozessaufrufe; `0` Pipe-to-Shell-Kommandos; `0` aktivierte `eosio::producer_api_plugin`-Direktiven.

---

## 2. Vollständige 18-Verträge Binär-, ABI- & Quellcode-SHA-256-Digest-Matrix

### 2.1 Antelope C++17 `wasm32-freestanding`-Verträge (`13` Ziele)
Deterministisch kompiliert über `python3 scripts/build_contracts_wasm32_zig.py` (`zig c++ -target wasm32-freestanding -std=c++17 -O2 -fno-exceptions -fno-rtti -Wl,--no-entry -Wl,--export=apply`), geprüft auf exakten WebAssembly-v1-Header `\x00asm\x01\x00\x00\x00`, exportiertes `apply(uint64_t, uint64_t, uint64_t)`, aktive Datensegment-Grenze $\le 262.144\text{ B}$ und `0` WASI-Importe:

| Vertrag (`Konto`) | Aktionen | Tabellen | `env`-Importe | WASM-Bytes & vollständiger SHA-256-Digest | ABI-Bytes & vollständiger SHA-256-Digest |
| :--- | :-: | :-: | :-: | :--- | :--- |
| **`spxmigrate`** (`spade.migr`, *M8*) | `7` | `2` | `21` | `33.919 B`<br>`sha256:e489dcb6c3e0f8ee44a46b5a8cc73162563ab2c37b0775fbba2675fff133cb25` | `4.224 B`<br>`sha256:3272d6b761ca6882637f1a4e31bdb573a9a7dd4226fbbfa78bc2a29daeaa799e` |
| **`qrandom`** (`quant.random`, *M8*) | `18` | `8` | `16` | `61.447 B`<br>`sha256:561b80abc64ddb402fcc9080de8d49a495c17ee54964e77070a6e5bbd2dbdabc` | `11.887 B`<br>`sha256:b56512b48651637e6ff37f3b183ef0765bf2ab1a3cea4b945c146c9e1230d6e9` |
| **`sp8depoker`** (`spade.poker`, *M8*) | `26` | `4` | `18` | `358.812 B`<br>`sha256:ca82ca942c89a09b2e28922dd85064812f86ab4596c7adb3ce53788c1b5f9f43` | `25.769 B`<br>`sha256:db4efd9833ff6a1980c2ef3eb33469762ceabfac2df9a2978cd56633985dafd5` |
| **`qrandom_paradice`** (`qrandom.para`, *CT*) | `46` | `18` | `36` | `222.288 B`<br>`sha256:ec627f1e639f57e2e9de89c715266bc6beacd2fffa566267158d952aca501b93` | `31.052 B`<br>`sha256:a87e1c36f09e1740118a063a9a63caa4362aa8d5ef0172c21c122b0d3f5d6b0c` |
| **`paradice`** (`paradice.app`, *CT*) | `106` | `27` | `42` | `910.596 B`<br>`sha256:677f83e1f40e898ed7222b569f9d5cf27634d238d40ea702da8de8642c390657` | `135.019 B`<br>`sha256:2b70a5267e80f4ff4c030f85aee7ea273dc4848ac1e3383f93a117d4fd12aa48` |
| **`spade_cert`** (`spade.cert`, *Spin #4 PQ*) | `12` | `6` | `25` | `63.710 B`<br>`sha256:787c0ce66a42d8c323f042443b890bd61588c1634a3335ab60db56300092ee80` | `9.892 B`<br>`sha256:e505c75e23e70dd76887ad05715a57e6b0217f354210ef1d5aa7fd472947e78f` |
| **`agentguard`** (`spade.guard`) | `14` | `5` | `23` | `48.548 B`<br>`sha256:0ae84616e32c27f5d384d3a98689c45f116ee95413810ce9fbe7990bd4be73a2` | `9.305 B`<br>`sha256:b7230878a695c95cadbaa3bdc4337cd129818f53fb5b89102a43563714ba0315` |
| **`l1guardian`** (`spade.l1g`) | `15` | `6` | `33` | `81.678 B`<br>`sha256:a15d030c57b3ae60d82fa280b254808955e7edad6baf0c6d656f39db2de21e1a` | `9.618 B`<br>`sha256:f85245667ce3c377817a232162dbee279ef703067471906b59c3ebfde2de33fb` |
| **`sp8de_htlc`** (`spade.htlc`) | `14` | `4` | `29` | `60.107 B`<br>`sha256:03df65c46aef74be8ec18e57e36c65614f6f71065d55efa721ccdd39199e2664` | `7.715 B`<br>`sha256:948cdbae1849bab7e2c72af746b3a8cea4c959e534ebc33a3af0b2a89570253b` |
| **`spadegov`** (`spade.gov`) | `18` | `6` | `28` | `54.074 B`<br>`sha256:3f68cb7f1d01e895035355444420108e79a5cd98b5073a8b3af371bfa0eae315` | `10.297 B`<br>`sha256:422248c614f9274a68d090ac9c57eecb9844c04a0de02aeafecc16275e7bb511` |
| **`sp8de_roulette`** (`spade.roul`) | `13` | `5` | `31` | `68.930 B`<br>`sha256:220daead786ecdd255a0cad52671dfed0d4020534ee571611cb1c8437eee92d3` | `10.652 B`<br>`sha256:58ba85f367166da443fc3e222f1b1575bc89b11df81ad4fce91f0291d912b8c6` |
| **`sp8de_arcade`** (`spade.arcade`) | `20` | `7` | `33` | `101.826 B`<br>`sha256:03c81e84bf0c9c04bdd3d3c7c6a56e278d03216f2a05d9a88a6857ebb56a065a` | `15.654 B`<br>`sha256:c7715aa6bf7134f40211a13a9615bd441fb0e88d7a58364e1a4b2c6911b7cf36` |
| **`sp8de_blackjack`** (`spade.bj21`) | `21` | `6` | `28` | `114.193 B`<br>`sha256:acba44c3d6695e080d2ab98d60ee89b305479345c58f1a44e9074ad926601cdc` | `14.553 B`<br>`sha256:02e00281d1f72017efa85beea87138f3bbe8024c73ba44ec5d7960f0ab273ba2` |

Client-Zero-Knowledge-Verifizierermodul (`crypto/paradice_zk/paradice_verifier_full.wasm`): `74.968 B`, `sha256:b2bb51080d8e559a1ac40eb1269a8851bc74f48dc8ce83ab63b924d43cd5c4e1` (`0` WASI-Importe, fail-closed ABI v3). Gesamte verifizierte Antelope-Konsensoberfläche: **`330` Aktionen** und **`104` Zustandstabellen** (`13` WASM32 + `5` EVM = `18` Verträge) mit **`0` blockierenden Befunden**.

### 2.2 Ethereum Prague EVM Solidity-Verträge (`5` Ziele)
Geprüft unter `evm_version = "prague"` (`contracts_eth/foundry.toml`, `optimizer_runs = 200`) und `cpp_static_analyzer --profile paradice`:

| Solidity-Vertrag | Zielrolle | Quellcode-Bytes & vollständiger SHA-256-Digest | Blockierend | Durchgesetzte Kernsicherheitsinvarianten |
| :--- | :--- | :--- | :-: | :--- |
| **`Sp8deQuantumSmartAccount.sol`** | `ERC-4337 v0.7` Smart Account | `61.891 B`<br>`sha256:d18ea7b97de5e04ce5f2747bc6cdd0614f18bb6a4e0b4dbf4f1e31c63ae50f6f` | `0` | Dual-Root `EIP-7951` P-256 (`0x0100`, Low-$S$) + `EIP-2537` BLS12-381 (`0x000b..0x0011`), `C-04` `qc2ParentBlockId == qc1BlockId`, bedingungsloses `0xa22cb465`-Verbot, `maxTxAllowance`, `30d + 7d` Notausstieg |
| **`Sp8deAgentPaymaster.sol`** | `ERC-4337` / `ERC-7562` Paymaster | `20.278 B`<br>`sha256:ee869506ebfda90817a5ae7c270637c3c1954b78521fb06a6caa043260b89c69` | `0` | `ERC-7562`-Validierungsreinheit (null verbotene Opcodes), Pro-Op- & Epochenlimits, Low-$S$-Vouchersignatur, Auszahlungssperre |
| **`Sp8deAtomicSwap.sol`** | Cross-Chain SHA-256 HTLC | `7.886 B`<br>`sha256:73779f44ad7aaf0bc17957dd0adcada687f9e9716f840eaa5f1bbe8671374653` | `0` | Unveränderliche `0 bps` Gebühr (`100 %` Abwicklungs-/Erstattungserhaltung), `[2h, 7d]`-Zeitschlösser, `token.code.length > 0` Schutz, `SP8DE_ATOMIC_SWAP_V1` Bindung |
| **`SPXBurnEscrowV2.sol`** | Migrations-Burn-Tresor v2 | `6.667 B`<br>`sha256:fd00cd7b505db27457cbd212f5b37e41b4a532584a7c2dd462414d7b6deeabad` | `0` | Quanten-ausgerichtetes (`10^14` wei = `0,0001 SPX`) unwiderrufliches `0x...dEaD`-Burn-Ziel, Base32 SP8DE-Zielvalidierung, `0` Admin-Hintertüren |
| **`SPXBurnEscrow.sol`** (*M8*) | Eingefrorener Spur-A Referenztresor | `5.877 B`<br>`sha256:83ad2252f228867ca2f11c43099d6500b1fcb5130a499356e7114e1d65d3f219` | `0` | Eingefrorener M8 Referenz-Burn-Tresor (`0` Admin-Abzugsfunktionen, routet strikt nach `DEAD`) |

---

## 3. Automatisierte statische Sicherheits- & Hard-Rule-Torprüfung

Jeder Pull Request und jedes Release durchläuft `security.contract_audit.cpp_static_analyzer` (zeilenerhaltender lexikalischer AST-/Strukturanalysator) sowie `security/audits/gate_scanner.py --paradice-prod --require-m8-roots`:

| Regel-ID | Schweregrad | Geprüfter Umfang | Durchgesetzte strukturelle Garantie | `v2.2`-Ergebnis |
| :--- | :-: | :--- | :--- | :-: |
| **`EOS-AUTH-01`** | `CRITICAL` | Alle `330` C++17-Aktionen (`13` Verträge) | Jede `[[eosio::action]]` erzwingt `require_auth` / `require_active_only_auth` oder dokumentierte kryptographische/Deadline-Prüfung (`current_time_point() >= deadline`) | `0` Befunde |
| **`EOS-EVENT-AUTH`** | `CRITICAL` | Alle `ev*` Inline-Quittungen | Jede Event-Aktion (`evroulspin`, `evplinko`, `evcrash`, `evbjhand`, `evshoesettle`, `evdeckshuffl` usw.) erzwingt `require_auth(get_self())` | `0` Befunde |
| **`EOS-NOTIFY-01` / `WILDCARD`** | `CRITICAL` | Alle `on_notify`-Handler | Erzwingt `to == get_self() && from != get_self()` (kein Selbst-Echo) und `get_first_receiver() == spx_token_contract` auf `*::transfer` | `0` Befunde |
| **`EOS-FLOAT-01`** | `CRITICAL` | Alle `.hpp` / `.cpp` Konsensdateien | Null `float`, `double`, `long double`, `<cmath>` oder Gleitkommaliterale | `0` Befunde |
| **`EOS-ABI-01`** | `HIGH` | Alle `13` `.abi`-Manifeste (inkl. `spade_cert.abi`) | Bidirektionale 1:1-Parität zwischen C++ `[[eosio::action]]` / `[[eosio::table]]` und `.abi` JSON-Definitionen | `0` Befunde |
| **`EOS-INV-QRANDOM-CREDITS`** | `CRITICAL` | `qrandom`, `qrandom_paradice` | Null Guthaben-Transfer-/Approve-Aktionen; Burn-Anteil $\le 1.000\text{ bps}$ mit exakter $4000 + 3000 + 2000 + 1000 = 10.000\text{ bps}$-Erhaltung | `0` Befunde |
| **`EOS-INV-HTLC-ZERO-FEE`** | `CRITICAL` | `sp8de_htlc` | Unveränderliches `PROTOCOL_FEE_BPS == 0` und Cross-Chain-Sicherheitsdelta $\ge 3.600\text{ s}$ | `0` Befunde |
| **`SOL-DANGER-01` / `BACKDOOR-01`** | `CRITICAL` | Alle `5` `.sol`-Verträge | `pragma solidity ^0.8.24`; null `selfdestruct`, `delegatecall` oder `tx.origin`; null Admin-Abzugshintertüren | `0` Befunde |
| **`HR-01`..`HR-04` / `VULN-01`..`03`** | `CRITICAL` | `1.366+` Workspace-Dateien | `0` WIF/PEM-Keys (`HR-01`), `0` Pipe-to-Shell (`HR-02`), `0` `shell=True` (`VULN-01`), `0` externe `<script>`-CDNs (`VULN-02`), `0` `producer_api_plugin` (`VULN-03`), `HR-04`-konforme Terminologie | `0` Befunde |

---

## 4. Formale Erhaltungs-, Null-Bias- & Unverknüpfbarkeitsbeweise

### 4.1 Exakte 32-Bit Zero-Bias Ablehnungsziehung (`rejection_sampler.hpp`)
Für jeden Zielmodul $M \in [2, 2^{31}]$ übergewichtet die naive Modulo-Reduktion $u \bmod M$ auf einem gleichverteilten 32-Bit-Wort $u \in [0, 2^{32} - 1]$ die Reste $0 \dots (2^{32} \bmod M) - 1$, sobald $M \nmid 2^{32}$. `sp8de_game_sdk::exact_u32_reject_limit(M)` definiert:

$$L_M = \left\lfloor \frac{2^{32}}{M} \right\rfloor \cdot M = \left(\texttt{0x100000000ULL} / M\right) \cdot M$$

Strikte Akzeptanz von $u < L_M$ bildet exakt $\lfloor 2^{32} / M \rfloor$ verschiedene Ganzzahlen auf jeden Rest $r \in \{0, \dots, M - 1\}$ ab (`0` Modulo-Bias). Bei Überschreitung ($u \ge L_M$) rehashed `sample_unbiased_u32` deterministisch im Zählermodus:

$$d_a = \operatorname{SHA256}\!\left(\texttt{domain\_tag} \parallel \operatorname{LE64}(\text{round\_id}) \parallel \text{seed}_{32} \parallel \operatorname{LE32}(a)\right), \quad a \in \{1, \dots, 255\}$$

Für Europäisches/Französisches Roulette mit einfacher Null ($M = 37$, Fächer `0..36`):

$$L_{37} = \left\lfloor \frac{4.294.967.296}{37} \right\rfloor \cdot 37 = 116.080.197 \times 37 = 4.294.967.289$$

Somit wird `u32 = 4.294.967.288` bei `attempt = 0` auf Fach `36` angenommen, während alle `7` Spitzenwerte `4.294.967.289 .. 4.294.967.295` verworfen und neu gehasht werden. Fest verankerte `static_assert`-Konstanten:
- `M = 36`: `REJECT_LIMIT_36 = 4,294,967,292`
- `M = 37` (`spade.roul`): `REJECT_LIMIT_37 = 4,294,967,289`
- `M = 38`: `REJECT_LIMIT_38 = 4,294,967,290`
- `M = 52` (`FisherYates52`): `REJECT_LIMIT_52 = 4,294,967,248`
- `M = 312` (`spade.bj21` 6-Deck-Schuh): `REJECT_LIMIT_312 = 4,294,967,040`
- `M = 1.000.000` (`paradice.app` Spin `C-05`): `REJECT_LIMIT_U32 = 4,294,000,000`

### 4.2 Quarter-Kelly Solvenzvorsperre & verlustfreie Ganzzahl-Abwicklung (`kelly_vault_guard.hpp`)
Vor jeder Entropieziehung berechnet jeder Tisch mit Tresorbestand $V_{\text{bal}}$ und gesperrter Haftung $L_{\text{locked}}$ zunächst $V_{\text{avail}} = V_{\text{bal}} - L_{\text{locked}}$ sowie den maximalen Netto-Mittelabfluss $L_{\text{worst}} = \max(0,\, P_{\max} + R_{\text{fee}} - W)$ über 128-Bit vorzeichenlose Arithmetik (`kelly_bps` $\in [1, 2500]$):

$$L_{\text{worst}} \cdot 10.000 \le V_{\text{avail}} \cdot \text{kelly\_bps} \quad \land \quad L_{\text{worst}} \le V_{\text{avail}}$$

In `sp8de_roulette::spin` durchläuft $P_{\max}$ alle $37$ Fächer $p \in \{0, \dots, 36\}$ über bis zu `32` gleichzeitig gesetzte überlappende Wettbeine. Bei Abwicklung berechnet `settle_round_conservation` im vorzeichenbehafteten `__int128`:

$$\Delta V = W - P_{\text{gross}} - R_{\text{fee}}, \qquad V'_{\text{bal}} = V_{\text{bal}} + \Delta V \ge L_{\text{rem}}$$

und sichert $W = P_{\text{gross}} + R_{\text{fee}} + \Delta V$ (`0` Rundungslecks) über alle Spiele:
- **Französisches *La Partage* (`spade.roul`):** Gerade Einfache-Chancen-Einsätze erstatten bei Fach `0` exakt `stake_units / 2` ($\text{RTP} = \frac{36,5}{37} \approx 98,6486\,\%$, Hausvorteil `1,35 %`).
- **Photonen-Plinko (`spade.arcade`):** `8`, `12` oder `16` rohe Photonenbits ($b_0 \dots b_{R-1}$) via Popcount $k = \sum_{j=0}^{R-1} b_j$ mit `static_assert`-geprüfter Exaktheit $\sum_{k=0}^{R} \operatorname{C}(R, k) \cdot M_{R,\text{risk}}[k] = 2^R \times 9.900\text{ bps}$ (`99,0000 %` RTP).
- **Quantum Crash (`spade.arcade`):** Unverzerrte 52-Bit $h_{52} = \operatorname{LE64}(\text{seed}) \gg 12$ über $M_{\text{raw}} = \lfloor 9.900 \cdot 2^{52} / (2^{52} - h_{52}) \rfloor$ (`99,00 %` RTP) mit Feldman $(t, n)$-VSS über den 62-Bit sicheren Primmodul $P = 2Q + 1 = \texttt{0x3FFFFFFFFFFFD6BB}$.
- **Verpflichtender 6-Deck Blackjack (`spade.bj21`):** `344-Byte`-Commitment $H_{\text{shoe}} = \operatorname{SHA256}(\text{shoe}_{312} \parallel \text{salt}_{32})$, `cut_card_index` $\in [104, 260]$ und lückenlose Karten-für-Karten-Verifizierung in `revealshoe`.

### 4.3 Souveräne 4-Modi Entropiepools, `G-UNLINK` & `@spade.play` Privilegien-Firewall
- **`0 = PUBLIC_REPUTATION_POOL` (`83 B` `"SP8DE_PUB_POOL_V1"`):** `>= 100.000,0000 SPX`, `quality_eff_bps >= 9500`, `!quarantined`.
- **`1 = OWN_DEVICES_ONLY`:** `1..16` wiederverwendbare `:7852` `PUB_R1_`-Enklavenschlüssel ohne zusätzliche `100k SPX`-Kaution.
- **`2 = FRIENDS_AND_FAMILY_QUORUM` (`82 B` `"SP8DE_POOL_DEV_V1"`):** $C_{\text{slot}} = \operatorname{SHA256}(\texttt{"SP8DE\_POOL\_DEV\_V1"}_{17} \parallel \text{table\_salt}_{32} \parallel \text{pub\_r1}_{33})$ verbirgt Einzelhandel-Seriennummern kryptographisch vor dem Siliziumhersteller (`G-UNLINK`).
- **`3 = HYBRID_PUBLIC_XOR_FRIENDS` (`84 B` `"SP8DE_HYBRID_POOL_V1"`):** $N_{\text{win}} = \operatorname{SHA256}(\texttt{"SP8DE\_HYBRID\_POOL\_V1"}_{20} \parallel N_{\text{public\_rep},32} \parallel N_{\text{friends},32})$ — bleibt gleichverteilt, sobald *mindestens eine* Seite ehrlich bleibt.
- **`@spade.play` Privilegien-Firewall (`session_auth.hpp`):** `TTL <= 7.200 s`, `transfer_rights == 0`, `(allowed_actions_mask & 0xFFFF0000) == 0`; `withdraw`, `withdrawlp`, `claimrake`, `authsession`, `revokesess`, `approvedev`, `revokedev` verlangen bedingungslos `player@active`.

---

## 5. `500.000+` Differential-, Property-, Monte-Carlo- & Foundry-Fuzzing-Ergebnisse

| Suite / Programm | Zielverträge | Ausgeführte Runden | Verifizierte Eigenschaften | Empirisches Ergebnis |
| :--- | :--- | :-: | :--- | :-: |
| **`arcade_property_fuzzer.py`** (`security/contract_audit/`) | `sp8de_game_sdk`, `sp8de_roulette`, `sp8de_arcade`, `sp8de_blackjack` | **`250.000`** (`6` Suiten + `8` Fehler-Injektionstests) | `M=37` Tail-Rehash; `50.000` Kelly `+1` Ablehnungen; `50.000` *La Partage* `1..10^12`; `9` Plinko-Tabellen + `156` VSS-Rettungen; `893` `312`-Karten-Schuhe; `30.000` `82B` Salt-Prüfungen + `7.500` Mode-3-Spins ($\chi^2_{36} = 39,4653$) + `33.183` `@spade.play`-Sperren | **`BESTANDEN`** (`0` Verletzungen, `0` Leck) |
| **`arcade_differential_fuzzer_tests`** (`code/EOS-smart-contracts/tests/`) | Live C++17 `sp8de_{roulette,arcade,blackjack}`, `qrandom_paradice` vs Clean-Room `__uint128_t` Orakel | **`250.000`** (`0` Floats, echte NIST P-256 ECDSA) | Bitgenaue Parität über `50k` Moduli, `50k` 37-Fächer-Kelly-Masken, `50k` *La Partage*, `40k` Crash/Plinko/VSS, `30k` Blackjack-Hände, `30k` Mode-`0..3`- & High-$S$/`@spade.play`-Zurückweisungen | **`BESTANDEN`** (`467 ms`, `0` Leck) |
| **`sp8de_arcade_monte_carlo_verifier`** (`sp8de_game_sdk/tests/`) | Roulette, Plinko, Crash, `52`- & `312`-Karten-Blackjack | **`500.000`** (`100.000` je Spiel + `2.600` Schuhe) | Pearson $\chi^2$ Gleichverteilung ($p > 0,01$), analytische RTP-Konvergenz (`98,65 %`, `99,00 %`, `~99,4 %`), `0` Erhaltungsfehler | **`BESTANDEN`** (`370 ms`, `0` Leck) |
| **`poker_property_fuzzer.py` & `migration_fuzzer.py`** | `sp8depoker`, `spxmigrate` | **`840+` Hände / Angriffe** | `INV-CHIPS`, `INV-DECK`, `INV-COMMIT-REVEAL`, `INV-SCHEMA` + `11` Keccak-256 `52B/64B` & Low-$S$ EIP-191 Mutationsklassen | **`BESTANDEN`** (`0` Verletzungen) |
| **`sp8de_pqc_tests` & `spade_cert_tests`** (`cpp/libsp8de_pqc/`, `spade_cert/`) | `libsp8de_pqc`, `spade.cert`, `SP8DE_QRATCHET_V1` | **CT + `ASan+UBSan` (Spin #4)** | Vollständige `ML-KEM-768/1024`, `X-Wing` (`134 B`), `ML-DSA-65/87` (`q=8380417`), `WOTS+` (`w=16, len=67`), `2..5` `SP8DE_QRATCHET_V1` Ringrotation, `wots_next_index`-Wiederverwendungssperre, `1,0 s` `emergfreeze`, `100 %` Victim-First Restitution | **`BESTANDEN`** (`0` Fehler, `0` Leck) |
| **`Sp8deProtocolFuzz.t.sol` + Foundry** (`contracts_eth/test/`) | `Sp8deQuantumSmartAccount.sol`, `Sp8deAtomicSwap.sol`, `Sp8deAgentPaymaster.sol`, `SPXBurnEscrowV2.sol` | **`39 / 39` Tests** (`7 × 256 = 1.792` EVM-Fuzz-Läufe) | `0 bps` ETH/ERC-20 HTLC-Erhaltung; bedingungsloser `0xa22cb465`-Revert; `maxTxAllowance`-Schranke; `C-04` Fork-`qc2ParentBlockId != qc1BlockId`-Revert; `30d + 7d` Kaltflucht | **`BESTANDEN`** (`1,23 s`, `0` Fehler) |

---

## 6. Audit-Abschlussbuch (`C-01`..`C-07`) & Verbleibende Pre-Mainnet-Tore

| Tor-ID | Bereich | Aktueller Status | Technische Lösung bzw. erforderliche Maßnahme vor Mainnet |
| :--- | :--- | :--- | :--- |
| **`C-01`** | `paradice.app` Mental Poker | `IM_CODE_GESCHLOSSEN` | `paradice::rekeyslots` verifiziert alle `52` `96-Byte` Chaum-Pedersen `SP8DE_DLEQ_V2` Beweise on-chain (`paradice_tests`, CT `point_scalarmult_ct` & `paradice_verifier_full.wasm` geprüft). |
| **`C-02`** | `qrandom.para` Schlüssel-Lebenszyklus | `IM_CODE_GESCHLOSSEN` | `submitbatch` prüft Pro-Batch-P-256-Signaturen; `rekeygen` erzwingt `86.400 s` (`24h`) Cooldown und `101-Byte` `"SP8DE_REKEYGEN_V1"`. |
| **`C-04`** | Savanna 2-Ketten-Kontinuität | `IM_CODE_GESCHLOSSEN` | `ShipStreamProcessor` (`ship_ws_client.py`) und `Sp8deQuantumSmartAccount.sol::_verifySavannaBlockMerkleProof` erzwingen `parent_block_id == qc1_block_id` (`256` Fork-Angriffe abgewiesen). |
| **`C-05`** | Zero-Bias Ablehnungsziehung | `IM_CODE_GESCHLOSSEN` | `4.294.000.000` Spin ($M = 10^6$) & `4.294.967.289` Roulette ($M = 37$) + `buycred` Verbrennung-bei-Nutzung über `500.000+` Fuzz-Runden verifiziert. |
| **`C-03`** | Hardware-Dezentralisierung | `OFFEN — BETRIEBSTOR` | Vor Mainnet-Start $\ge 3$ geografisch und organisatorisch unabhängige `QCicada`-Betreiber aufnehmen. |
| **`C-06`** | Multisig-Governance-Cutover | `OFFEN — BETRIEBSTOR` | Überführung der Vertragsautoritäten auf `15/21` `eosio.prods@active` mit $\ge 48\text{ h}$ (`172.800 s`) `eosio.msig`-Ausführungszeitschloss. |
| **`C-07`** | **Externes Drittpartei-Sicherheitsaudit** | **`OFFEN — NOCH NICHT ABGESCHLOSSEN`** | **Verpflichtendes unabhängiges externes Kryptographie- & Smart-Contract-Sicherheitsaudit (`13` `C++17` WASM32 inkl. `spade.cert`, `libsp8de_pqc` PQC, `Ristretto255` ZK/DLEQ, `Solidity 0.8.24` Prague EVM, `BIP-327`/`FROST` Taproot) + Veröffentlichung des ungekürzten Berichts vor Mainnet-Wertstart.** |

---

## 7. Deterministisches Auditoren-Reproduktionshandbuch

```bash
# 1. Deterministischer Zig wasm32-freestanding Build & 18-Verträge Statik- / M8-Prüfung
python3 scripts/build_contracts_wasm32_zig.py
python3 -m security.contract_audit.cpp_static_analyzer --root . --profile paradice --json
python3 scripts/run_public_contract_audit.py --check --json

# 2. Native C++17 Host-Vertragstests + 100k Monte Carlo + 250k Differential-Fuzzer
cmake -S code/EOS-smart-contracts -B build_linux/contract_tests -G Ninja
cmake --build build_linux/contract_tests --parallel
ctest --test-dir build_linux/contract_tests --output-on-failure

# 3. Python 250.000-Runden Arcade Property Fuzzer + pytest Fehler-Injektion
pytest security/contract_audit/tests/test_arcade_property_fuzzer.py
python3 -m security.contract_audit.arcade_property_fuzzer --iterations 250000 --json

# 4. Ethereum Prague Solidity Unit- & Fuzz-Suite (39/39 Tests)
(cd contracts_eth && forge test)

# 5. Workspace Hard-Rule & Supply-Chain Security Gate Scanner (0 Befunde)
python3 security/audits/gate_scanner.py --require-m8-roots --paradice-prod --json
```
