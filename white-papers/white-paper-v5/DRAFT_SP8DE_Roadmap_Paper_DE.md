# [INTERNER ENTWURF — NICHT VERÖFFENTLICHEN] SP8DE Ausführungs-Roadmap, Spin #4 Cutover & Pre-Mainnet-Abschlüsse

> **Status:** Unveröffentlichter interner Entwurf (`White paper V5/DRAFT_SP8DE_Roadmap_Paper_DE.md` · `v2.3`).  
> Nicht von `sp8de.com` verlinken oder nach `sp8de_16.07.2024_2/whitepaper/` veröffentlichen, bis das eigenständige Roadmap-Papier finalisiert ist.

---

## 1. Sieben Pre-Mainnet-Entwicklungs- & Audit-Abschlüsse (`C-01..C-07`)

1. **(C-01 — IM CODE GESCHLOSSEN):** Mental-Poker Pro-Slot-`DLEQ(G, PK_{j,s} - PK_{j,0}, C_{1,s}, W_{j,s})` (`5.024 B` Batch `SP8DE_REKEY_V2`), verifiziert in `paradice.cpp::rekeyslots`, `74.968 B` WASM und `< 2 ms` Zig JNI.
2. **(C-02 — IM CODE GESCHLOSSEN):** Pro-Batch-`QCicada`-P-256-Signaturprüfung + `24h` (`86.400 s`) `rekeygen`-Abkühlzeit (`genkeyrots`) unter Erhalt der append-only Hardware-Quarantäne-Historie.
3. **(C-03 — AKTIVER TESTNET-BETRIEB):** Physische `QCicada`-Hardware-Diversität vor Mainnet-Start auf $\ge 3$ unabhängige geografische Betreiber ausweiten.
4. **(C-04 — IM CODE GESCHLOSSEN):** Savanna 2-Ketten-QC-Elternblock-Kontinuität (`parent_block_id == qc1_block_id` im Spring `finality_data_t`), durchgesetzt über `p0_daemon` und `Sp8deQuantumSmartAccount.sol`.
5. **(C-05 — IM CODE GESCHLOSSEN):** Verzerrungsfreie **La-Fortuna**-32-Bit-Ablehnungsziehung (`4.294.000.000` Spin & Go `2,85x`; `4.294.967.289` Roulette `M = 37`) + Live-`buycred` Verbrennung-bei-Nutzung über `500.000+` Differential-/Property-Fuzz-Runden.
6. **(C-06 — VORBEREITETER GOVERNANCE-CUTOVER):** Überführung der Vertragsautoritäten vom aktiven `15-Min.` (`900 s`) Testnet-Multisig auf `15/21` `eosio.prods@active` + `>= 48h` (`172.800 s`) `eosio.msig`-Zeitschloss.
7. **(C-07 — OFFEN — NOCH NICHT ABGESCHLOSSEN):** Verpflichtendes unabhängiges externes Drittpartei-Kryptographie- und Smart-Contract-Sicherheitsaudit vor dem Mainnet-Wertstart.

---

## 2. Spin #4 Lieferumfang & Drei-Horizonte-Verlauf

* **Spin #4 (Unmittelbarer nächster Engineering-Meilenstein):**
  1. Bereitstellung von **`spade.cert`** (`regcorpca`, Tiefe-32-`pubcertbatch` für bis zu $2^{32}$ IoT-/mTLS-Zertifikate, `142B` `bindworkload`, `1,0 s` `quarantine`-Widerruf, `100 %` Opfer-Zuerst `slashca`, `$k \ge 2$` `ML-KEM-768`-Provisionierung und `SP8DE_SPACETIME_STAMP_V1`-Notarisierung).
  2. Live-`rpc.testnet.sp8de.com`-`push_transaction`-Signaturverdrahtung in der 5-Spiele-**Android-Casino-APK** und im Web-Portal `/arcade/`.
  3. Veröffentlichung des eigenständigen, abhängigkeitsfreien **`sp8de`-CLI** PyPI-Pakets sowie Durchführung der On-Chain-Symbolumstellung **`spade.{roul,arcade,bj21}`** + **`4,SPAX` / `4,QRC`** (*Quanten-Zufallskredite*).
* **Horizont 1 — Produktions-Mainnet & *Paradice*-Plattform:** Abschluss von `C-03`, `C-06` und dem externen Audit `C-07`; Start der 24/7-dealerless **Paradice**-Pools und segregierten Quarter-Kelly-Tresore.
* **Horizont 2 — Multi-Chain Autonome Finanzen & Unternehmens-PKI (`spade.cert`):** Skalierung brückenfreier EVM-`ERC-4337`-Smart-Accounts, Bitcoin/Litecoin-Taproot-Tresore, `0 bps` Atomic Swaps und Firmen-PKI auf Basis von **`4,SPAX`**-Kautionen und **`4,QRC`** als **nicht übertragbare Prepaid-Nutzungsguthaben** mit **stabiler Nutzungspreisgestaltung**.
* **Horizont 3 — Post-Quanten- & Bell-Test-Souveränität:** Verankerung schlupflochfreier Bell-Test-(`DI-QRNG`)-Beacons und Migration der L1-Signaturumschläge auf `FIPS 204 ML-DSA` / `FIPS 205 SLH-DSA`.
