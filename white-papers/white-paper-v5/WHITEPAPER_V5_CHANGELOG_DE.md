# SP8DE Whitepaper v4.2 → v5.3 Änderungsprotokoll & Upgrade-Register

**Dokument-ID:** `WHITEPAPER_V5_CHANGELOG_DE.md`  
**Unveränderte Vorgängerausgaben:** `White paper V3/` (`M1–M8` Eingefrorener Showcase) & `White paper V4/` (`v4.2`, fixiert in `RELEASE_MANIFEST_PARADICE_V2.json`)  
**Aktuelle Ausgabe:** `White paper V5/` — **SP8DE Whitepaper v5.3 Institutionelle Suite (Deutsche Edition `v2.4` Spin #4 Post-Quanten)**  
**Zuletzt aktualisiert:** `2026-12-05`

---

## 0.00 Korrektur der Spielvertrags-Kontonamen (`v2.4`, `2026-12-05`)

| Upgrade-Bereich | Vorheriger Stand | Auflösung |
|---|---|---|
| **Gültige Antelope-Kontonamen** | Die Papiere nutzten `paradice.roul`, `paradice.arc`, `paradice.bj`. `paradice.roul` ist **kein** gültiger Antelope-Name: 13 Zeichen, und ein 13. Zeichen darf nur `.`, `1-5` oder `a-j` sein. Die CLI nutzte `roul.spade` / `arcade.spade` / `bj21.spade`, Android `sp8de.*` (die Ziffer `8` ist unzulässig). | Vereinheitlicht auf **`spade.roul`** (Roulette), **`spade.arcade`** (Plinko und Crash) und **`spade.bj21`** (Blackjack), passend zu den laufenden `spade.*`-Konten. Angewendet auf alle EN/RU/DE-Papiere, Abbildungen, HTML- und PDF-Ausgaben, CLI, Android, Web-Studio, Explorer, IDE-Erweiterung, Agent-Skills, Copilot-Korpus und `verify_paper_constants.py`. Der Poker-, Würfel- und LP-Vertrag bleibt `paradice.app`. Keines der drei Konten existierte bereits on-chain. |

---

## 0.0 Version `v5.3` (`v2.3` → `v2.4` Spin #4 Post-Quanten-Kryptographie, Quanten-Ratchet & `spade.cert` — `2026-12-03`)

| Upgrade-Bereich | Vorheriger `v2.3`-Stand | `v2.4` Spin #4 Post-Quanten-Auflösung (EN · RU · DE) |
|---|---|---|
| **1. Cleanroom C++20 `libsp8de_pqc` Suite** | Umfasste nur `ML-KEM-768` Seeding. | Integriert `NIST FIPS 203 ML-KEM-768/1024` (CNSA 2.0 Level 5), Hybrid-KEM `X-Wing` (`X25519 + ML-KEM-768`, `SHA3-256` `\.//^\`), `NIST FIPS 204 ML-DSA-65/87` (`q = 8.380.417`, `ctx = "spade.cert:v1"`) und reines `SHA-256` `WOTS+` (`w=16, len=67`, `2.144 B`) samt Messwerten (`0,165–3,935 ms`). |
| **2. Kontinuierlicher QRNG `2..5`-Ratchet (`SP8DE_QRATCHET_V1` & `G-QRATCHET`)** | `spade.cert` war als künftige Spin-#4-Skizze gelistet. | Formalisiert `2..5` rollende Multi-Familien-Ringe (`2-aus-3` / `3-aus-5`, `>= 2` Familien), `SHAKE-256`-Mischung aus `k >= 2` `QCicada`-XOR-Anteilen, Auto-Rotation alle `5` Aktionen / `300 s` (`133 B` `SP8DE_QRING_ROTATE_V1`), monotones `wots_next_index`, `1,0 s` `emergfreeze` und Theorem 8.1 (`G-QRATCHET`). |
| **3. Eigenständiges `spade.cert` (`13.` WASM32 / `18` geprüfte Verträge)** | `12` WASM32 + `5` EVM = `17` Verträge. | Aufwertung auf **`18` Verträge** (`spade_cert.wasm` `63.710 B`, `spade_cert.abi` `9.892 B`, `12` Aktionen, `6` Tabellen, `100 %` Opfer-Zuerst `slashca`), aktualisierte CT-`Ristretto255`-Digests (`paradice.wasm` `910.596 B`, `qrandom_paradice.wasm` `222.288 B`), `sp8de`-CLI `v2.3.0` und Strict-CSP-Konsole `/pqc`. |

---

## 0. Version `v5.3` (`v2.2` → `v2.3` Dreisprachige Überarbeitung EN · RU · DE — `2026-12-03`)

| Upgrade-Bereich | Vorheriger `v2.2`-Stand | `v2.3`-Auflösung (EN · RU · DE) |
|---|---|---|
| **1. Historische Gen-I-Herkunft & Begründung der nativen L1** | Führte `Gen I (2017–18)` als `Cardano PoS (~20 s Blöcke)`, ohne zu erklären, warum Ethereum `ERC-20` genutzt wurde oder warum die Ausführung von Ethereum wegzog. | In `SP8DE_White_Paper_v5.3_DE.md` (`== v5_Narrative_DE.md`) und `SP8DE_White_Paper_Human_DE.md` klargestellt: SP8DE entwarf `Khronos` für Cardano, **startete auf Ethereum (`ERC-20`), weil Cardano noch keine Smart Contracts besaß**, und verlagerte die Echtzeitausführung auf **Antelope Spring `1.0.3` Savanna** (`0,5-s`-Blöcke, `1,0 s` `BLS12-381`-Finalität, `$0` Grenz-Gas) bei Erhalt von `1:1` `spade.migr` Claims und brückenfreier EVM/BTC-Ko-Signatur. |
| **2. *La Fortuna* Klartext-Erklärung + Rot-`17`-Beispiel** | Beschrieb Bereichsabbildungen vor allem durch `SHA-256`-Formeln und C++-Konstanten. | **La Fortuna** durchgängig als einheitliche SP8DE-Gewinnzahl-Maschine standardisiert; ergänzt um eine formelfreie 5-Schritte-Klartext-Erklärung + konkretes Beispiel von Alices `10 SPAX` auf Rot `17` beim Roulette (`4.294.967.289` Gleich-Los-Grenzwert). |
| **3. *Paradice* Rechtmäßige Antelope-Kontonamen** | Enthielt Platzhalter `sp8de.roul`, `sp8de.arcade`, `sp8de.bj21` mit Ziffer `8` (ungültig in Antelope `a-z1-5.`). | Standardisierung gültiger 12-stelliger **Paradice**-Kontonamen über alle EN/RU/DE-Papiere, Audit-Generatoren und den Copilot-Korpus: **`paradice.app`**, **`paradice.roul`**, **`paradice.arc`** und **`paradice.bj`** (`paradice_game_sdk`). |
| **4. **`4,SPAX` + `4,QRC`** Dual-Token-Nomenklatur** | Nutzte älteres `4,SPX` (Kollision mit S&P 500 `$SPX` & `SPX6900`) und `4,QRNG`. | Aufwertung der Papier- und Diagrammnomenklatur auf **`4,SPAX`** (`8.888.888.888,0000 SPAX` rückgewinnbares Netzwerk-Land, Kautionen & Governance) und **`4,QRC`** (**Quanten-Zufallskredite** — strikt *Kredite*, niemals *Münzen*, für **nicht übertragbare Prepaid-Nutzungsguthaben** mit **stabiler Nutzungspreisgestaltung**), samt transparenten Pre-Spin-4-C++-Hinweisen. |
| **5. `1400px` Vektordiagramme & `24` druckfertige PDFs** | Gemischte schmale SVGs und fehlende Narrative-/DE-PDF-Ausgaben. | `6` gestochen scharfe `1400px` deutsche Vektordiagramme (`assets/fig_v23_01..06_*_de.svg`) erstellt, Spins #1–#3 + **Spin #4 `spade.cert`** synchronisiert und **`8` deutsche `Black-Carbon` & `White-Blue` A4-PDFs** gerendert (`24` PDFs über EN + RU + DE). |

---

## 1. Zusammenfassung Upgrade `v5.0` → `v5.3`

| Upgrade-Bereich | Vorheriger `v5.0`–`v5.2`-Stand | `v5.3`-Lösung |
|---|---|---|
| **1. Moderne Lesbarkeit & bereinigte Terminologie** | Vermischte Prosa mit internen Funktionsnamen und veralteten Bezeichnungen. | Band I neu strukturiert mit „Vor-gesperrten Liquiditätstresoren“, `@spade.play` Sitzungsschlüsseln und dem Leitsatz: ***„Vertraue nicht der Black Box. Verifiziere das Licht.“*** |
| **2. Autonome Bots & KI-Agenten (`SP8DE-BOTS-v5.3`)** | Verteilte Spezifikation in Einzelkapiteln. | Band III + `/llms.txt` & `/llms-full.txt` Feeds: `Zero-Key-Visibility`, `35`-Feld-`0`-String-Protobuf-Leitung, `80/20` Bot Vaults, `spade.guard` / `l1guardian` / `sp8de.htlc` und `17` kanonische `AgentSkills` (+ `sp8de-create-game`). |
| **3. Zero-Secret-Schlüsselregistrierung & Kontosouveränität** | Fehlte vollständige Durchgängigkeit für `reggenhw2` & `authsession`. | 3-stufige Public-Key-Architektur (`reggenhw2`, `usedqc51`, `142 B` `SP8DE_ENCLAVE_VOUCHER_V1`, `183 B` `SP8DE_QRNG_ENCLAVE_BIND_V1`), unverlierbare BIP-39-Wiederherstellung (`G-CUSTODY`) und Antelope Account-Name-Entkopplung. |
| **4. Dual-Track-Governance & offenes `EEP-7 esr://`** | Beschrieb nur `eosio.msig`-Zeitschlösser. | Spur A (`15/21` `eosio.msig` + `48h` Zeitschloss) + Spur B (`spade.gov`: `50.000 SPAX` Schwelle, `5%/60%` & `10%/66,67%`, `72h` Cooldown) mit lokalem `EEP-7 v2` (`esr://`) QR-Signieren. |
| **5. Vollständige Audit-Matrix & Ehrliche `C-07`-Offenlegung** | Kleinere Testmatrizen ohne Spin-#4-Einordnung. | `17/17` geprüfte Verträge (`12` WASM32 + `5` EVM), `0` blockierende Befunde, `500.000+` Fuzz-Runden, `< 2 ms` Zig JNI Casino APK `v2.1`, Studio `v0.8.0`, `CLI v2.2.0` und offene Deklaration **`C-07: OFFEN — NOCH NICHT ABGESCHLOSSEN`**. |
