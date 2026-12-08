# SP8DE: Physische photonische Entropie, Post-Quanten-Schlüssel-Ratchets und Dealerless Peer-to-Peer-Ausführung

### *Eine kryptographische Peer-to-Peer-Schlüssel-, Policy- und Spielebene auf Antelope Spring 1.0.3 Savanna*

**Dokument-ID:** `SP8DE-WP-HUMAN-DE` · Flaggschiff-Engineering-Whitepaper (Deutsche Ausgabe)  
**Netzwerk-Baseline:** `chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9` · Öffentliches Savanna-Testnet (`https://rpc.testnet.sp8de.com`)  
**Begleitspezifikationen:** [SP8DE Formales Technisches Yellow Paper (`SP8DE_Yellow_Paper_Formal_DE.md`)](SP8DE_Yellow_Paper_Formal_DE.md) · [18-Verträge WASM32 + EVM Sicherheitsaudit-Dossier (`SP8DE_Smart_Contract_Audit_Dossier_v2.2_DE.md`)](SP8DE_Smart_Contract_Audit_Dossier_v2.2_DE.md) · Apache-2.0 Open Source

---

## Zusammenfassung (Abstract)

Ein kryptographischer Schlüssel ist nichts anderes als eine geheime Zufallszahl, und jede Signatur-Nonce, jeder Gitter-Fehlervektor, jedes Einmal-Hash-Blatt, jede Zertifikatswurzel und jede verblendete Kartenziehung erbt exakt die Entropie und den Lebenszyklus des Zufalls, der sie erzeugt hat. Bitcoin ersetzte vertrauenswürdige Finanzintermediäre durch Public-Key-Signaturen und Konsens — doch digitale Infrastruktur versagt bis heute an dieser Wurzel: Software-Pseudozufallszahlengeneratoren (`PRNGs`) expandieren deterministische Seeds, die statistische Tests bestehen, für den Betreiber aber vollständig berechenbar bleiben; statische Einzelfamilien-Schlüssel (`secp256k1`, `NIST P-256` oder ein einzelnes Gitterverfahren) setzen mitgeschnittenen Verkehr rückwirkender Quantenwiederherstellung (`HNDL`) oder einem Monokultur-Bruch aus; und autonome Agenten, Cross-Chain-Brücken sowie zentrale Pokerserver mit rohen Geheimschlüsseln verwandeln ein einziges Speicherleck in Totalverlust. Das bloße Verlagern interaktiver Kartenrunden in einen naiven Smart Contract scheitert am entgegengesetzten Extrem, sobald fünfzehn Wallet-Popups pro Hand mobile Nutzung unmöglich machen.

**SP8DE** beseitigt diese Vertrauensannahmen auf **Antelope Spring `1.0.3` Savanna** (`0,5-s`-Blockintervalle, `1,0 s` Zwei-Ketten-`BLS12-381`-Quorum-Zertifikat-Finalität, `$0` Grenz-Gas über gestaktes `4,SPAX`):
1. **Physische photonische Entropie & Souveräne Gerätepools (`qrandom.para`, `sp8de_game_sdk`):** Versiegelte `QCicada` USB-Schrotrauschmodule von Crypta Labs registrieren sich mittels Zero-Secret NIST P-256 Proof-of-Possession (`reggenhw2`), durchlaufen vierstufige Inline-Prüfungen nach NIST SP 800-90B und SP 800-22 (`cpp/libsp8de_nist`) und speisen **La Fortuna**, unaufhaltbare $(t, n)$ Feldman-VSS-Beacons sowie vier Tisch-Richtlinien `EntropyPoolMode` (`0..3`: Öffentlicher Reputationspool, Eigene wiederverwendbare Geräte, $k$-aus-$m$ Freundeskreis mit `82-Byte` `"SP8DE_POOL_DEV_V1"` Chiphersteller-Unverknüpfbarkeit `G-UNLINK` und `"SP8DE_HYBRID_POOL_V1"` Dual-Quellen-Mix).
2. **Post-Quanten-Multi-Familien-Schlüssel-Ratchets (`SP8DE_QRATCHET_V1`) & `spade.cert` (`cpp/libsp8de_pqc`, `spade_cert.wasm`):** Abhängigkeitsfreies C++20 implementiert **NIST FIPS 203 `ML-KEM-768` & `ML-KEM-1024`**, Hybrid-**`X-Wing`**, **NIST FIPS 204 `ML-DSA-65` & `ML-DSA-87`** und reines **`SHA-256` `WOTS+`** (`w = 16, len = 67`, null Gitter- und null Kurvenannahmen). Der 13. Antelope-WASM32-Vertrag **`spade.cert`** (`63.710 B`, `12` Aktionen, `6` Tabellen, `0` WASI) rotiert **`2..5`-Slot-Ringe** (`>= 2` Familien) alle `5` Aktionen oder `300 s` aus `k >= 2` `QCicada`-XOR-Anteilen via `SHAKE-256` samt `wots_next_index`-Verbrennung, `1,0 s` `emergfreeze` und **100 % Opfer-Zuerst** Unternehmens-PKI (`/pqc`, `sp8de`-CLI `v2.3.0`).
3. **Zero-Key-Visibility-Policy & Brückenfreie Multi-Chain-Abwicklung (`spade.guard`, `Sp8deQuantumSmartAccount.sol`, `spade.l1g`, `spade.htlc`):** Ethereum Prague `ERC-4337 v0.7` Smart Accounts prüfen `288-Byte` Savanna `BLS12-381`-Quorum-Zertifikate via `EIP-2537` (`0x000f`) zusammen mit `EIP-7951` (`0x0100`) P-256 Enklavensignaturen; Bitcoin- und Litecoin-`BIP-341`-Taproot-Tresore kombinieren `BIP-327` ($\nu = 2$) `MuSig2` und `RFC 9591` `FROST` mit einseitigen `4.320`-Block `OP_CSV` Notausstiegen und `0 bps` Schnorr-Adaptor-Atomic-Swaps.
4. **Öffentlicher Stresstest — Konstantzeit-Mental-Poker & *Paradice*-Suite (`paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21`):** Spieler testen Zufall und Schlüsselisolation sekündlich um reale Einsätze: Mischen eines 52-Karten-Decks über konstantzeit-gehärtetes **RFC 9496 Ristretto255** ($\ell = 2^{252} + 27742317777372353535851937790883648493$, `point_scalarmult_ct`, `SPZK_SHUF_V2` und `96-Byte` `SP8DE_DLEQ_V2` `C-01` in `< 2 ms` via nativem Zig-JNI) neben *La-Partage*-Roulette (`4.294.967.289` Ablehnungsgrenze), 16-Bit-Photonen-Plinko, Feldman-VSS-Crash und 312-Karten-Blackjack in der **Android-Casino-APK `v2.2`** (`Proof Lab`) über `< 15 ms` Zero-Popup `PUB_R1_`-Sitzungsschlüssel (`authsession` auf `player@spade.play`, `TTL <= 7.200 s`, null Transferrecht).
5. **Exakte Ganzzahl-Erhaltung & `500.000+` Fuzzing-Runden:** Die gesamte Konsensarithmetik über **13 Antelope-WASM32-Verträge und 5 Solidity `0.8.24` Prague-EVM-Verträge (`18` geprüfte Verträge)** läuft in exakter Ganzzahlarithmetik (`0` Gleitkomma-Instruktionen). **`4,SPAX`** *(Pre-Spin-4 C++ `4,SPX`)* setzt eine feste Obergrenze von `8.888.888.888,0000` (`spade.migr` besitzt null `issue`-Berechtigung), während Ziehungen auf `quant.random` / `qrandom.para` strikt als **nicht übertragbare Prepaid-Nutzungsguthaben** (`4,QRC` *Quanten-Zufallskredite*) mit **stabiler Nutzungspreisgestaltung** unter einer erhaltenen `40 / 30 / 20 / 10` Verteilung abgerechnet werden.

---

## 1. Schlüssel sind Zufall: Warum Software-PRNGs, statische Kurven und Einzel-Relays scheitern

Jedes kryptographische Protokoll ist nur so stark wie die physikalische Unvorhersehbarkeit der Bits, aus denen seine Schlüssel und Zustandsübergänge entstehen, sowie die Isolation, die verhindert, dass diese Schlüssel starr bleiben oder ausgelesen werden. Vier wiederkehrende Fehlerklassen brechen bestehende Systeme:

### 1.1 Serverseitige PRNGs und nachträgliches Commit-Reveal
In klassischen Server-Spielen hasht der Betreiber einen Server-Seed $S_{\text{house}}$, nimmt Einsätze an und legt später $S_{\text{house}}$ offen. Das beweist lediglich, dass das Haus $S_{\text{house}}$ *nach* dem Festschreiben nicht verändert hat — es verhindert **nicht**, dass der Server $S_{\text{house}}$ während der Kartenverteilung kennt, Ergebnisse gegen Spielertendenzen simuliert oder Verbindungen bei negativer Equity selektiv trennt. Im Peer-to-Peer-Poker kennt jeder zentrale Server das komplette Deck im Klartext-RAM. Superuser-Skandale im kommerziellen Online-Poker entsprangen genau diesem einen Konstruktionsfehler.

### 1.2 Naive Block-Hash- und naive Commit-Reveal-Verzerrung
Vertraut man stattdessen auf Block-Hashes (`blockhash`, `prevrandao`, `tapos_block_prefix`), wandert der Manipulationsanreiz zu Validatoren und Letzt-Offenlegern. Kontrolliert ein Blockproduzent einen großen Pot oder eine `1000x`-Ziehung in Block $h$, kann er das Ergebnis vorab berechnen und Block $h$ verwerfen, sobald der Verlust die Blockbelohnung übersteigt. Im $n$-Parteien-Commit-Reveal ohne Schwellenwert-Wiederherstellung bricht der letzte Offenleger einfach ab, wenn der Abbruch günstiger als der Pot-Verlust ist.

### 1.3 Einzelbetreiber-VRF-Orakel und der Fehlschluss statistischer Tests
Eine Verifiable Random Function (`ECVRF`) erzeugt $(y, \pi) = \operatorname{VRF}_{sk}(\alpha)$. Obwohl `ECVRF` Manipulationen *bei festem $\alpha$* verhindert, bleiben drei strukturelle Schwächen:
1. **Betreiber-Vorausschau:** Das Orakel hält $sk$ dauerhaft im Speicher und kann $\operatorname{VRF}_{sk}(\alpha)$ vorab berechnen, um Einsätze zu verzögern, umzusortieren oder zu zensieren.
2. **Liveness-Monopol:** Stoppt das VRF-Relay bei einem ungünstigen Zustand, frieren laufende Pots ein.
3. **Der Fehlschluss statistischer Tests:** Anbieter werben oft mit bestandenen NIST SP 800-22 p-Werten als „Beweis für Quantenzufall“. Tatsächlich passieren `AES-256-CTR(key, counter)` und `ChaCha20` jeden einzelnen NIST SP 800-90B/22-Test ununterscheidbar, bleiben für Schlüsselinhaber aber zu 100 % deterministisch. Statistische Tests erkennen *Hardware-Drift und steckende Bits* — niemals physikalische Unvorhersehbarkeit für sich allein.

### 1.4 Die Modulo-Bias-Falle in Smart Contracts
Selbst bei perfekten 32-Bit-Zufallszahlen $u \in \{0, \dots, 2^{32}-1\}$ verzerrt `u % M` die Gewinnchancen messbar, wann immer $M \nmid 2^{32}$. Für Spin & Go ($M = 1.000.000$) gilt $2^{32} = 4.294.967.296 = 4.294 \times 10^6 + 967.296$, was `[0..967.295]` übergewichtet. Echte Fairness erfordert zwingend Ablehnungsziehung unterhalb des exakten Vielfachen $\lfloor 2^{32} / M \rfloor \cdot M$.

```text
Angriffsvektor                 Versagensmechanismus                         SP8DE Gegenmaßnahme
----------------------------   ------------------------------------------   -----------------------------------------------------------------
Zentraler PRNG / Server        Klartext-Deck & Seed sichtbar im RAM         Sechs-Schlösser Ristretto255 Mental Poker (0 Server-Klartext)
Abbruch durch Letzt-Offenl.    Letzter Teilnehmer behält ungünstiges Los    Feldman (t, n) VSS Tickets (`recovticket` in < 2 ms)
Einzel-VRF-Vorausschau         Statischer Geheimschlüssel berechnet vorab   Multi-Chip QCicada 0x51 Frames + La Fortuna 5-Strom-Mix
"Quanten"-Fake-Software        AES-CTR besteht NIST SP 800-22 Tests         Werksversiegeltes OTP P-256 `<HBBI` Zert. + `usedqc51` Schutz
Chip-Händler-Verfolgung        Fabrik verknüpft Seriennummern mit Tischen   `:7852` Enklaven-Trennung + `82B` `SP8DE_POOL_DEV_V1` (`G-UNLINK`)
Modulo-Reduktion (`u % 10^6`)  Spitzenrest `967.296` verschiebt Chancen     `REJECT_LIMIT_U32 = 4.294.000.000` + `SP8DE_SPIN_REJ_V1` CTR
Mobile Wallet-Popups           15 externe Signaturen je 6-Max-Hand          1-Tipp `esr://` Buy-in + `authsession` Keystore `PUB_R1_` (< 15 ms)
```

### 1.5 Netzwerkübergreifende Entropie- & Fairness-Vergleichsmatrix

| Technische Dimension | (a) Zentraler Server-PRNG / Commit-Reveal | (b) L1 Block-Hash-Orakel (`blockhash` / `prevrandao`) | (c) Einzelbetreiber- / Komitee-VRF (z. B. Chainlink VRF) | (d) SP8DE Öffentliche Gebundene Pools (`Modus 0`) | (e) SP8DE Souveräne Eigene / Freundeskreis- / Hybrid-Pools (`Modi 1, 2, 3`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Signatur- & Finalitätslatenz** | `< 50 ms` Server-Quittung; `0` On-Chain-Finalität während Spiel | `1`–`64+` L1-Blöcke (`12 s`–`12+ Min.`); Reorg-anfällig | `2`–`3+` asynchrone Callback-Blöcke (`2,5 s`–`36+ s`) + Gas je Anfrage | **`< 15 ms`** `@spade.play` Signatur; **`0,5 s`** Block; **`1,0 s`** Savanna 2-Ketten `BLS12-381` QC | **`< 15 ms`** `@spade.play` Signatur; **`0,5 s`** Block; **`1,0 s`** Savanna 2-Ketten `BLS12-381` QC |
| **Modulo-Bias-Schranke** | Unprüfbare Closed-Source-Logik; häufig `rand() % M` | Abhängig von dApp; naives `% M` verzerrt ungerade Moduli | Unverzerrtes 256-Bit-VRF, aber Konsument rechnet oft `% M` | **`0` Modulo-Bias:** exaktes $L_M = \lfloor 2^{32}/M \rfloor \cdot M$ (`4.294.000.000` Spin; `4.294.967.289` Roulette) | **`0` Modulo-Bias:** identisches $L_M = \lfloor 2^{32}/M \rfloor \cdot M$ + `SHA256-CTR`-Neuziehung |
| **Slashbare Sicherheit** | `0` On-Chain-Kaution; nur Betreiber-Kulanz | Nur Validator-Blockbelohnung; Abbruch lohnt bei großen Pots | Off-Chain-SLA; keine automatische Opfer-Entschädigung | **`>= 100.000,0000 SPAX`** je Generator + **100 % Opfer-Zuerst** (`50/30/20`) | **`0 SPAX`** Tisch-Kaution für Privatclubs (`Modi 1, 2`); volle **`>= 100.000 SPAX`** Public-Hälfte in `Modus 3` |
| **Physische Entropiewurzel** | Software-CSPRNG (`/dev/urandom` oder `MT19937`) | Lokale Validator-Software (`RANDAO` oder Block-Header) | Deterministisches `ECVRF` mit statischem Software-Key $sk$ | **`QCicada` Schrotrauschen** + `72B` `<HBBI` / `100B` `Batch-A` OTP P-256 + 4-Tore NIST (`>= 9.500 bps`) | Host `:7852` `QCicada`-Hardware + lokale Enklave (`Modi 1..3`) gemischt mit `>= 9.500 bps` Pool in `Modus 3` |
| **Vorausschau- & Abbruchschutz** | Haus sieht Seed/Karten im RAM | Blockproduzent prüft vorab & lässt Block aus | Einzel-Relay sieht vorab oder verweigert Callback | `5`-Strom *La Fortuna* + $(t, n)$ Feldman-VSS (`recovticket` `< 2 ms`); `Ristretto255` Poker | $k$-aus-$m$ Zirkel-XOR (`Modus 2`) oder `"SP8DE_HYBRID_POOL_V1"` (`Modus 3`): sicher ab **$\ge 1$** ehrlicher Quelle |
| **Wallet-Popups im Spiel** | `0` nur bei treuhänderischer Hinterlegung | `1` Popup je Einsatz/Aufdeckung (`10–15` je Hand) | `1` Popup je Einsatz + Wartezeit auf Callback | **`0` Popups im Spiel** per 1-Tipp `esr://` + `@spade.play` (`TTL <= 7.200 s`, `0` Transferrecht) | **`0` Popups im Spiel** via identischer Hardware-`@spade.play`-Firewall |
| **Händler-Unverknüpfbarkeit (`G-UNLINK`)** | Entfällt | Entfällt (kein QRNG-Silizium) | Entfällt (Software-Key) | Öffentliche `generators` offen prüfbar (`usedqc51` + `reggenhw2`) | **Bewiesen (`G-UNLINK`):** `:7852` `enclave_p256.pem` + `82B` gesalzenes `"SP8DE_POOL_DEV_V1"` |

### 1.6 Architektur-Evolution (2017–2026): Cardano-Entwurf → Ethereum ERC-20 → Native `1,0 s` Savanna-L1

![Abbildung 1a — SP8DE Architektur-Evolution: Cardano-Konzept über Ethereum-Token bis zur nativen Savanna-L1](assets/fig_v23_01_sp8de_lineage_de.svg)

SP8DEs Architektur entspringt neun Jahren realer Konsens-Abwägungen statt theoretischer Dogmen:
- **2017–2018 (Gen I — Entworfen für Cardano, gestartet auf Ethereum):** SP8DE veröffentlichte seine ursprüngliche `Khronos`-PVSS-Spezifikation für Cardano Ouroboros. Da **Cardano noch keine Smart Contracts gebaut hatte** (Alonzo startete erst Ende 2021), deployte SP8DE sein fest begrenztes `8.888.888.888`-Genesis-Angebot (`0x05aAaA829Afa407D83315cDED1d45EB16025910c`) stattdessen als Ethereum-`ERC-20`.
- **Warum Ethereum L1 keine Echtzeit-Karten und Quantenströme tragen konnte:** Sequentielle 6-Spieler-`Ristretto255`-Mischrunden, vier Straßen Pro-Slot-`DLEQ`-Aufdeckungen und kontinuierliche `256`-Wort-`QCicada`-Batches direkt auf Ethereum L1 kollidierten mit `12-s`-Blöcken (`12+ Min.` Finalität), `$10–$100+` Gas-Spitzen pro ZK-Hand und `15` Wallet-Popups je Hand.
- **Warum native Antelope Spring `1.0.3` Savanna + brückenfreie L1-Ko-Signatur gewannen (`Gen IV–V`):** Die eigene Savanna-L1 liefert **`0,5-s`-Blöcke**, **`1,0 s` 2-Ketten-`BLS12-381`-Finalität**, **`$0` Grenz-Gas** dank rückgewinnbarem gestaktem **`4,SPAX`**-Netzwerk-Land (`RAM/CPU/NET`) und `< 15 ms` `@spade.play`-Sitzungsschlüsseln — während `1:1` Zero-Mint `spade.migr` Claims für 2018-ETH-Inhaber sowie brückenfreie Ethereum- (`EIP-2537` + `EIP-7951` `Sp8deQuantumSmartAccount.sol`) und Bitcoin- (`BIP-327 MuSig2 + FROST` `spade.l1g`) Abwicklung erhalten bleiben.

---

## 2. Physische QCicada-Photonik-Entropie & Domänengetrennte Pools

![Abbildung 1 — Physische Photonik-Entropie & La Fortuna / Feldman VSS Pipeline](assets/fig_01_photonic_la_fortuna_pipeline.svg)

SP8DE bezieht rohe Entropie aus physischen **`qrng.xyz` `QCicada`** USB-Schrotrauschmodulen unter Kontrolle von `qrandom.para` (`code/EOS-smart-contracts/qrandom_paradice/include/qrandom_paradice/qrandom_paradice.hpp`).

### 2.1 Optisches Schrotrauschen & Silizium-Besitznachweis (`reggenhw2`)
In jedem `QCicada`-Stick beleuchtet ein Dauerstrich-Emitter eine Photodiode im Schrotrausch-Regime, in dem diskrete Photonenankünfte einer Poisson-Statistik gemäß der Bornschen Regel $P(i) = |\langle \phi_i | \psi \rangle|^2$ folgen. Entscheidend ist die Kopplung mit einem werkseitig in einmal-programmierbarem (`OTP`) Silizium versiegelten **NIST P-256 (`secp256r1`)** Schlüsselpaar, das ausschließlich `0x51`-Quantenframes signiert (`entropy_liveness_only`).

Für die Registrierung via `qrandom.para::reggenhw2` (`qrandom_paradice.hpp:954–971`) sperrt ein Betreiber **`100.000,0000 SPAX`** *(Pre-Spin-4 C++-Konstante `MIN_GENERATOR_STAKE_UNITS = 1.000.000.000` `4,SPX`-Einheiten mit Memo `gen_stake`)* und liefert vier Beweise gleichzeitig ohne Offenlegung eines geheimen Schlüssels:
1. **Zweistufige Silizium-Echtheit (`hwbatches`):** Entweder Stufe-1 `Batch-A` SHA-256 Merkle-Beweis über `100-Byte` `"SP8DE_HWBATCH_LEAF_V1:"` oder Stufe-2 `72-Byte` Little-Endian `<HBBI`-Zertifikat (`hw_major >= 1`) unter `138-Byte` `"SP8DE_HBBI_CERT_V2"` (`ristretto255_dleq.hpp:1580–1597`). Fehlgepackte alte `<HHI`-Header (`hw_major == 0`) werden abgewiesen.
2. **Live `0x51`-Frame Anti-Replay (`usedqc51`):** Frischer `32-Byte` Quantenframe mit Low-$S$-Signatur des OTP-Schlüssels, verbucht in `usedqc51` gegen Mehrfachnutzung über Konten hinweg.
3. **`142-Byte` DevReg Enklaven-Voucher (`SP8DE_ENCLAVE_VOUCHER_V1`):** Testiert `(chain_id_32b, contract_self, owner, device_serial, stick_comp33, enclave_comp33)`.
4. **`183-Byte` Host-Enklavenbindung (`SP8DE_QRNG_ENCLAVE_BIND_V1`):** Belegt Co-Signatur der persistierten Host-Enklave (`enclave_p256.pem`, Modus `0600`) auf exakt denselben `qc51_digest`.

Einmal eingetragen, ist `generators` (`qrandom_paradice.hpp:551–582`) **append-only**: Es existiert keine Lösungsaktion zur Verschleierung einer Quarantäne-Historie. Schlüsselrotationen erfolgen via `rekeygen` (`101-Byte` `"SP8DE_REKEYGEN_V1"`, Abschluss `C-02`) mit zwingender **`24h` (`86.400 s`) Abkühlzeit** (`genkeyrots`).

### 2.2 Vier-Tore-Inline-Gesundheitsprüfung & Automatische Quarantäne (`libsp8de_nist`)
Jede Einreichung (`submitbatch`, bis zu `256` `uint16`-Wörter) passiert den deterministischen C++20-Prüfer (`cpp/libsp8de_nist`, `63,6×` schneller als Python):
- **Tor 1 (Signatur & Kaution):** `staked_spx_units >= 1.000.000.000` (`100.000,0000`) + kanonische Low-$S$ `SIG_R1_` Signatur.
- **Tor 2 (Monotone Sequenz & Bloomfilter):** Streng wachsendes `seq_num > last_seq_num` + `16.384`-Ringpuffer + $2^{20}$-Bit 7-Hash SHA-256 Bloomfilter.
- **Tor 3 (Inline NIST SP 800-90B):** Repetition Count Test (`RCT C = 31`), Adaptive Proportion Test (`APT W = 512`), Shannon $H_1 \ge 7,90\text{ Bit/Byte}$ und MCV/Markov-Min-Entropie $H_\infty \ge 0,75\text{ Bit/Bit}$.
- **Tor 4 (Gleitendes 15-Test NIST SP 800-22 & Hysterese):** `163.840`-Bit-Fenster in Basispunkten (`0..10.000 bps`). Werte unter **`8.000 bps`** (`QUARANTINE_THRESHOLD_BPS = 8000`) lösen sofortige Quarantäne aus; Freigabe erfordert **`>= 9.000 bps`** über **`3` aufeinanderfolgende Epochen**. Off-Chain-Daemons puffern `7.056.000` geprüfte Quantenwörter (~7 Tage) ohne jeden `/dev/urandom`-Fallback.

### 2.3 Die *La-Fortuna*-Auswahlmaschine: Klartext-Erklärung & Byte-Exakte Spezifikation

Jeder Spieler oder Auditor versteht **La Fortuna** in fünf klaren Schritten ohne Formeln:
1. **Fünf echte Lichtrausch-USB-Sticks:** `QCicada`-Module messen Photonenankünfte, signieren Messwerte im OTP-Silizium und werden unter `< 8.000 bps` sofort gesperrt.
2. **Tisch-Poolwahl (`Modi 0..3`):** Öffentliche Tische fordern `>= 100.000 SPAX`-gebundene Generatoren ab `>= 9.500 bps` (**Modus 0**); private Clubs nutzen eigene `:7852`-Sticks (**Modus 1**), einen verblendeten $k$-aus-$m$-Freundeskreis (**Modus 2**, `G-UNLINK`) oder die Hybrid-Mischung (**Modus 3**), sodass **eine einzige ehrliche Quelle genügt**.
3. **Fünf-Strom-Quantenmischung:** Innerhalb eines `0,5-s`-Blocks kombiniert **La Fortuna** fünf frische Messungen (oder rekonstruiert ausgefallene Shamir-Shares via Wächterquorum gegen Abbruch).
4. **Moment- & Spielstempel:** Die Quantensumme wird an Blockhöhe, Zahlerkonto, Mikrosekunden-Zeitstempel und das jeweilige Spiel-Tag (`"SP8DE_ROULETTE_V1"`, `"SP8DE_SPIN_REJ_V1"`, `"SP8DE_DECK_V1"`) gekoppelt.
5. **Gleich-Los-Grenzwert (`Null Modulo-Bias`):** Statt naiver Restbildung über $2^{32} = 4.294.967.296$ Zahlen erzwingt **La Fortuna** $L_M = \lfloor 2^{32}/M \rfloor \cdot M$. Beim 37-Fächer-Roulette (`spade.roul`) sperrt Alices Wette von `10 SPAX` auf Rot `17` vorab `350 SPAX` im Quarter-Kelly-Tresor; **La Fortuna** akzeptiert das 32-Bit-Los `2.841.905.421` (`< L_37 = 4.294.967.289` = `116.080.197 × 37`, verwirft nur die `7` Restlose `4.294.967.289..295`), rechnet exakt `2.841.905.421 mod 37 = 17`, zahlt `360 SPAX` in `1,0 s` aus und lässt sich auf dem Smartphone im **Proof Lab** in `< 2 ms` nachweisen.

Formale *La-Fortuna*-Gleichung (`la_fortuna.hpp:50–83`, `draw5`) über `56-Byte`-Urbild:

$$N_{\text{win}} = \operatorname{SHA256}\!\Big(\operatorname{LE32}(B_{\text{num}}) \parallel \operatorname{LE32}(B_{\text{prefix}}) \parallel \operatorname{LE64}(A_{\text{payer}}) \parallel \operatorname{LE64}(T_{\mu\text{s}}) \parallel H_{\text{quantum}}\Big)$$

Dazu liefert `committicket -> drawbeacon` $(t, n)$ Feldman-VSS-Beacons (`3..32` Generatoren, `recovticket` in `< 2 ms`) und `paradice.cpp` erzwingt `REJECT_LIMIT_U32 = 4.294.000.000` für Spin & Go (`2,850000x` = `95,00 %` RTP).

---

## 3. Sechs-Schlösser Ristretto255 Mental Poker & Zero-Popup `authsession`-Schlüssel

![Abbildung 2 — Ristretto255 Sechs-Schlösser Mental Poker & Zero-Popup authsession Ablauf](assets/fig_02_six_padlock_authsession_flow.svg)

In **`paradice.app`** implementiert `ristretto255_dleq.hpp` volle **RFC 9496 Ristretto255**-Arithmetik über $\mathbb{F}_{2^{255}-19}$ (`5 × 51-Bit` Ganzzahlen, null Floats) mit kofaktorfreier Primordnung:

$$\ell = 2^{252} + 27742317777372353535851937790883648493$$

Jede Karte $c \in \{0, \dots, D-1\}$ ($D \in \{52, 36\}$) wird mittels doppeltem Elligator-2 auf $M_c = \operatorname{HashToRistretto255}(\texttt{"SP8DE\_CARD\_V2"}, \texttt{u8}(c))$ abgebildet (`0` bekannter diskreter Logarithmus zwischen Karten):
1. **Sequentielles Sperren & Mischen (`submshuffle`, `SPZK_SHUF_V2` `18.318 B`):** Bayer-Groth / Terelius-Wikström Grand-Product + ElGamal NIZK ohne Offenlegung von $\pi_j$.
2. **Pro-Slot-Neuschlüsselung (`rekeyslots`, Abschluss `C-01`):** `5.024 B` Batch-Beweis (`32B` `seat_pk_shuf_32b || 52 × 96B` `SP8DE_DLEQ_V2`) entkoppelt jeden Slot $PK_{j,s} = x_{j,s}G$ vom Mischschlüssel $PK_{j,0}$, sodass beim Fold (`ACT_FOLD`) nur ungenutzte Board-Skalare veröffentlicht werden und gefoldete Bluffs unter DDH für immer geschützt bleiben (`G-BLUFF`).
3. **Setup-freie Showdowns (`SP8DE_EVAL_V2`), `75 KB` Browser-WASM & `< 2 ms` Zig-JNI-Verifizierer:** **Abe–Ohkubo–Suzuki (`AOS`) 1-aus-$m$ Ring-DLEQ** belegt Äquivalenzrang `1..7462` (`G-EVAL`). Clients prüfen `paradice_verifier_full.wasm` (**`74.968 Bytes`**, `14` Exporte, `sha256:b2bb5108...`) bzw. in der 5-Spiele + **Proof Lab** **Android-Casino-APK `v2.2`** (Upgrade auf Basis von `versionName = "2.1.0-casino-polished"`) nativ über Zig-kompiliertes `libparadice_verifier_jni.so` (`arm64-v8a` & `x86_64`) in **`< 2 ms`** (`< 1 ms` Manipulationserkennung).
4. **Zero-Popup `authsession` (`55 B`, `TTL <= 7.200 s`):** Ein einziges `EEP-7 esr://`-Paket bindet den Keystore-`PUB_R1_sess` an `player@spade.play` (`0` Transfer-/Auszahlungsrechte) für `< 15 ms` Stillsignaturen aller Spielzüge.

---

## 4. Dezentrale Entropiemärkte, Händler-Unverknüpfbarkeit (`G-UNLINK`) & Modulare *Paradice*-Suite

![Abbildung 3 — Die Paradice Smart-Contract-Suite & segregierte Quarter-Kelly-Tresore](assets/fig_v23_03_paradice_contract_suite_de.svg)

- **Vier `EntropyPoolMode` (`0..3`):** `0 = PUBLIC_REPUTATION_POOL` (`>= 100.000 SPAX`, `>= 9.500 bps`), `1 = OWN_DEVICES_ONLY` (`1..16` wiederverwendbare `:7852`-Sticks ohne neue Kaution), `2 = FRIENDS_AND_FAMILY_QUORUM` (`82-Byte` gesalzene `"SP8DE_POOL_DEV_V1"` Commitments: Chiphersteller kann Seriennummern keinem Tisch zuordnen → `G-UNLINK`) und `3 = HYBRID_PUBLIC_XOR_FRIENDS` (`84-Byte` `"SP8DE_HYBRID_POOL_V1"` Dual-Arm-Mix).
- **Modulare *Paradice*-Spiele:** **`spade.roul`** ($L_{37} = 4.294.967.289$, Multi-Wetten, *La Partage* `1,35 %` Hausvorteil), **`spade.arcade`** (`8/12/16R` Photonen-Plinko `99,00 %` RTP & Feldman-VSS-Crash `99,00 %` RTP) und **`spade.bj21`** (`344-Byte` `H_shoe` 312-Karten 6-Deck Blackjack 21). Alle vier isolierten Tresore (`dice.lp`, `spin.lp`, `rake.lp`, `odds.amm`) sperren $\max_{\omega} \operatorname{Haftung}(\omega) \le \lfloor V_{\text{avail}} \cdot \text{kelly\_bps}/10000 \rfloor$ vorab in `__uint128_t` (`500.000+` Fuzz-Runden ohne Einheitsleck).

---

## 5. Savanna `1,0 s` BLS12-381 Finalität, Brückenfreie Multi-Chain-Schienen & 3-Schlüssel-Verwahrung

![Abbildung 4 — 3-Schlüssel-Non-Loss-Verwahrung, Savanna 1,0-s-Finalität & Brückenfreie Abwicklung](assets/fig_v23_04_savanna_multichain_custody_de.svg)

- **Savanna `1,0 s` Two-Chain-Finalität (`C-04`):** `0,5-s`-Blöcke + `>= 2/3+1` $\mathbb{G}_2$-Aggregate mit expliziter Verkettung `parent_block_id == qc1_block_id` im `120B` Spring `finality_data_t` (`libsp8de_bls`: `6,7 ms` Prüfung via `supranational/blst`, `294,7×` Speedup).
- **Brückenfreies Ethereum Prague (`ERC-4337 v0.7`):** `Sp8deQuantumSmartAccount.sol` verifiziert `EIP-7951` (`0x0100`) + `EIP-2537` (`0x000b..0x0011`, `288 B` Proof + Pairing), sperrt `0xa22cb465`/`0x87517c45` und garantiert einen **`30-Tage` Kalt-L1-Notausstieg**.
- **Brückenfreies Bitcoin & Litecoin Taproot (`spade.l1g` + `spade.htlc`):** `BIP-341` `P2TR` kombiniert 2-Nonce `BIP-327` `MuSig2` ($\nu = 2$) + `RFC 9591` `FROST` (`50.000 SPAX` Wächterkaution, `35d` Entsperrfrist > `4.320` BTC / `17.280` LTC `OP_CSV` Flucht), reines C++17 `BIP-340`-Slashing und `0 bps` SHA-256-/Schnorr-Adaptor-Atomic-Swaps.
- **Drei-Schlüssel-Non-Loss-Schutzschild (`G-CUSTODY`):** (1) Kaltes `@owner` (Greymass Anchor / Ledger / bijektives 24-Wörter Quanten-BIP-39 mit `RIPEMD-160` + 3-Wörter-Quiz / `.enc.json`), (2) persistierte `0600` `:7852` `enclave_p256.pem` / Keystore `@active` & `@spade.play`, (3) werksversiegeltes `QCicada` OTP-Silizium, überwacht durch den 4-schichtigen `SecretFirewall`.

---

## 6. Exakte Ganzzahl-Ökonomie (`4,SPAX` & `4,QRC`), Opfer-Zuerst-Slashing & Spin #4 `spade.cert`

![Abbildung 5 — Orakelfreie SPAX & QRC Dual-Token-Architektur](assets/fig_v23_05_dual_token_flywheel_de.svg)

1. **`4,SPAX` (`8.888.888.888,0000 SPAX` Fixlimit, Pre-Spin-4 C++ `4,SPX`):** Null-`issue`-Merkle-Tresor `spade.migr` (`<= 7.888.888.888,0000 SPAX` + `1,0 Mrd.` Ökosystemreserve), rückgewinnbares `RAM/CPU/NET`-Land, Hardware- (`100k`), FROST- (`50k`), Governance- (`50k`), Vault- (`>= 15 %`) und Spin-#4-CA-Kautionen.
2. **`4,QRC` (*Quanten-Zufallskredite*, Pre-Spin-4 C++ `4,QRNG`):** Kontogebundene **nicht übertragbare Prepaid-Nutzungsguthaben** mit **stabiler Nutzungspreisgestaltung** (`5,0000 QRC` Basispreis, `buycred` Verbrennung bei Nutzung) und exaktem **Mechanismus-C-Wasserfall**: **`40 %` Generatoren · `30 %` Validatoren · `20 %` Stillegung (`10 %` Direct Burn + `10 %` Mechanismus C) · `10 %` Netto-Schatzkammer (`spade.treas`)**.
3. **`100 %` Opfer-Zuerst-Slashing & Dual-Track-Governance (`spade.gov`):** Geschädigte erhalten `100 %` Schadensersatz zuerst; nur der verbleibende Rest teilt sich `50 %` Jackpot/Schatz · `30 %` permanenter Burn · `20 %` Melder. `spade.gov` erzwingt `5 %/60 %` bzw. `10 %/66,67 %`, `72h` Anti-Vote-Hopping und `>= 48h` `15/21` `eosio.msig`.

![Abbildung 6 — Spin #4 Post-Quanten-Ratchet & spade.cert Unternehmens-PKI, ML-KEM-1024/X-Wing & Raumzeit-Notar](assets/fig_v23_06_spade_cert_enterprise_pki_de.svg)

4. **Spin #4 Post-Quanten-Kryptographie, `2..5` Rollender Quanten-Ratchet (`SP8DE_QRATCHET_V1`) & `spade.cert` (`v2.4` ausgeliefert):**
   - **Warum ephemeres `Ristretto255` für Mental Poker bleibt (jetzt konstantzeit-gehärtet):** Dealerless Mental Poker benötigt kommutatives ElGamal ($E_{k_2}(E_{k_1}(M)) = E_{k_1}(E_{k_2}(M))$) über ephemere `~60-s`-Handschlüssel (immun gegen HNDL auf abgeschlossene Hände); Spin #4 härtet `ristretto255_dleq.hpp` durch konstantzeitige 4-Bit-Tabellenmultiplikation (`point_scalarmult_ct`) und schaltet `zk-bls.worker.js` strikt *fail-closed* (ABI v3, null stiller Fallback).
   - **Cleanroom C++20 `cpp/libsp8de_pqc` (`ASan+UBSan`, `0` Abhängigkeiten):** Implementiert **NIST FIPS 203 `ML-KEM-768`** (`0,341 ms`) & CNSA 2.0 Level 5 **`ML-KEM-1024`** (`ek=1.568 B, ct=1.568 B`, `0,489 ms`), Hybrid-KEM **`X-Wing`** (`X25519 + ML-KEM-768`, `pk=1.216 B, ct=1.120 B`, `SHA3-256`-Kombinierer `\.//^\`, `3,935 ms`), **NIST FIPS 204 `ML-DSA-65`** (`pk=1.952 B, sig=3.309 B`, `0,351 ms` Verify) & **`ML-DSA-87`** (`pk=2.592 B, sig=4.627 B`, `0,574 ms` Verify, `ctx = "spade.cert:v1"`) sowie reines **`SHA-256` `WOTS+`** (`w=16, n=32, len=67`, `pk=32 B, sig=2.144 B`, `0,333 ms` Verify — **null Gitter- und null ECC-Annahmen**).
   - **Kontinuierlicher QRNG-`2..5`-Schlüsselring (`SP8DE_QRATCHET_V1`) auf 13. WASM32-Vertrag `spade.cert` (`63.710 B`, `12` Aktionen, `6` Tabellen):** Verwaltet `n ∈ [2, 5]` aktive Slots mit Quorum `k ∈ [2, n]` (`2-aus-3` Standard Level 3 / `3-aus-5` Tresor CNSA 2.0 Level 5) über **`>= 2` unabhängige Familien** (`P-256` + `ML-DSA-65/87` + `WOTS+`) hinter einer einzigen `32-B`-Merkle-Wurzel (`62 B` `SP8DE_QRING_SLOT_V1`, `83 B` `SP8DE_QRING_NODE_V1`), rotiert alle **`5` Aktionen ODER `300 s`** mit `k >= 2` `QCicada`-XOR-Anteilen via `SHAKE-256` (`133 B` `SP8DE_QRING_ROTATE_V1`), erzwingt strikt monotones `wots_next_index`-Einmal-Verbrennen und bietet `1,0 s` `emergfreeze`. Zusätzlich bündelt `spade.cert` die gesamte Unternehmens-PKI (`regcorpca`, Tiefe-32 `pubcertbatch`, `bindworkload`, `1,0 s` `quarantine`, `SP8DE_SPACETIME_STAMP_V1` `notarize` und **100 % Opfer-Zuerst** `slashca` mit `50/30/20`-Restverteilung) auf **`4,SPAX`** + **`4,QRC`** ohne dritten Token — bedienbar über die Strict-CSP-Konsole **`/pqc` & `/cert`** sowie **`sp8de`-CLI `v2.3.0`**.

---

## 7. Ehrliche Pre-Mainnet-Sicherheitsgrenze (`C-01`..`C-07`) & 3-Minuten-Live-Verifizierung

| Tor | Bereich | Testnet-/Repository-Status (Dezember 2026) |
| :--- | :--- | :--- |
| **`C-01`** | Pro-Slot `rekeyslots` `96B` Chaum-Pedersen `DLEQ` (`SP8DE_REKEY_V2`) | **Im Code geschlossen & Host/WASM verifiziert** (`paradice.cpp:4608`, CT `point_scalarmult_ct`, `74.968 B` WASM) |
| **`C-02`** | Pro-Batch-P-256-Signaturen + `24h` (`86.400 s`) `rekeygen`-Abkühlzeit | **Im Code geschlossen & Host/WASM verifiziert** (`qrandom_paradice.hpp:790`, `qrandom_paradice.cpp:947`) |
| **`C-03`** | Geografische Multi-Host-`QCicada`-Diversität (`>= 3` unabhängige Betreiber) | **Aktiver Multi-Host-Testnet-Betrieb** (`sp8de-savanna-testnet-01` + `quantra`; `>= 3` vor Mainnet) |
| **`C-04`** | Savanna 2-Ketten-QC-Verknüpfung (`parent_block_id == qc1_block_id`) | **Im Code geschlossen & Foundry/CTest verifiziert** (`ship_ws_client.py:569`, `Sp8deQuantumSmartAccount.sol`) |
| **`C-05`** | Zero-Bias Spin (`4.294.000.000`) & Roulette (`4.294.967.289`) + `buycred` | **Im Code geschlossen & verifiziert** (`500.000+` Differential-/Property-Fuzz-Runden) |
| **`C-06`** | Multi-Operator `15/21` `eosio.prods@active` + `48h` (`172.800 s`) `eosio.msig` | **`15-Min.` (`900 s`) Testnet-`eosio.msig` aktiv; `48h` Pflicht beim Launch-Freeze / Mainnet** |
| **`C-07`** | Unabhängiges Externes Drittpartei-Sicherheitsaudit | **`OFFEN — NOCH NICHT ABGESCHLOSSEN` (`OPEN — NOT YET COMPLETED`, harte Mainnet-Schranke):** Interne statische Analyse (`0` blockierend über **13 WASM32 inkl. `spade.cert` + 5 EVM = 18 Verträge**), `ASan+UBSan` PQC-Suite (`libsp8de_pqc`), `500.000+` Fuzz-Runden und Foundry-Tests bestanden, **aber das externe Drittpartei-Audit ist noch ausstehend**. |

```bash
# Minute 1: Host-Check, Post-Quanten-Ratchet (`SP8DE_QRATCHET_V1`), Live 1,0 s Savanna-Finalität & RPC-Prüfung
./sp8de version --json && ./sp8de doctor --json
./sp8de pqc info --json && ./sp8de pqc ring-demo --slots 3 --threshold 2 --json
curl -sS https://rpc.testnet.sp8de.com/v1/chain/get_info | python3 -m json.tool

# Minute 2: Konstantenparität, 250k Fuzzer, statische Analyse & Security Gates
sha256sum crypto/paradice_zk/paradice_verifier_full.wasm
./sp8de contracts fuzz --target arcade --iterations 250000 --json
python3 scripts/verify_paper_constants.py
python3 security/audits/gate_scanner.py --require-m8-roots --paradice-prod --json

# Minute 3: Live QCicada Generatoren & Paradice Tabellen abfragen / Studio v0.8.0 starten
curl -sS https://rpc.testnet.sp8de.com/v1/chain/get_table_rows \
  -H "Content-Type: application/json" \
  -d '{"code":"qrandom.para","scope":"qrandom.para","table":"generators","json":true,"limit":10}' | python3 -m json.tool
```

### Rechtlicher & Technischer Hinweis
SP8DE ist dezentrale Open-Source-Protokollsoftware unter der Apache-2.0-Lizenz (Recht von England und Wales) und stellt keine Finanz-, Anlage- oder Rechtsberatung dar. **`4,SPAX`** *(Pre-Spin-4 `4,SPX`)* und **`4,QRC`** (**Quanten-Zufallskredite**, *Pre-Spin-4 `4,QRNG`*) dienen als Netzwerk-Nutzungstoken (`RAM/CPU/NET`, Kautionen, Governance); `quant.random` und `qrandom.para` verwalten strikt kontogebundene **nicht übertragbare Prepaid-Nutzungsguthaben** mit **stabiler Nutzungspreisgestaltung**.
