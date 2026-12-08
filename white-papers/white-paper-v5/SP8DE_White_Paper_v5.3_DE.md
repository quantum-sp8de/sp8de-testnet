# SP8DE: Ein Peer-to-Peer-System für photonische Entropie, Post-Quanten-Schlüssel-Ratchets und Policy-gesteuerte Ausführung

*Physischer Zufall, Multi-Familien-Schlüssellebenszyklus, brückenfreie Abwicklung und Dealerless-Verifikation auf Antelope Spring 1.0.3 Savanna*

**Dokument-ID:** `SP8DE-WP-v5.3-DE` · Architektur-Whitepaper (Deutsche Ausgabe)
**Netzwerk-Baseline:** `chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9` · Öffentliches Savanna-Testnet (`*.testnet.sp8de.com`) · Apache-2.0
**Begleitspezifikationen:** [Flaggschiff-Engineering-Whitepaper (`SP8DE_White_Paper_Human_DE.md`)](SP8DE_White_Paper_Human_DE.md) · [Band II: Technisches Yellow Paper (`SP8DE_Technical_Yellow_Paper_v5.3_DE.md`)](SP8DE_Technical_Yellow_Paper_v5.3_DE.md) · [Band III: Autonome Agenten & Schema (`SP8DE_Bots_and_Agents_Paper_v5.3_DE.md`)](SP8DE_Bots_and_Agents_Paper_v5.3_DE.md) · [Band IV: 18-Verträge Sicherheitsaudit-Dossier (`SP8DE_Smart_Contract_Audit_Dossier_v2.2_DE.md`)](SP8DE_Smart_Contract_Audit_Dossier_v2.2_DE.md)

---

## Zusammenfassung

![Tafel 1 — Deterministisches Räderwerk bricht; ein photonischer Strahlteiler nach der Bornschen Regel nicht.](assets/plate_v53_01_born_prism_carbon.webp)

Ein kryptographischer Schlüssel ist nichts anderes als eine geheime Zufallszahl, und jede Signatur-Nonce, jeder Gitter-Fehlervektor, jedes Einmal-Hash-Blatt, jede Zertifikatswurzel und jeder verblendete Zustandsübergang erbt exakt die Entropie und den Lebenszyklus des Zufalls, der sie erzeugt hat. Bestehende digitale Infrastruktur versagt an genau dieser Wurzel: Software-Pseudozufallsgeneratoren expandieren deterministischen Zustand, der statistische Testreihen besteht, für den Inhaber des Seeds jedoch vollständig berechenbar bleibt; langlebige Schlüssel auf einer einzelnen elliptischen Kurve oder einer einzelnen Gitterannahme setzen aufgezeichneten Verkehr rückwirkender Quantenwiederherstellung oder einem Monokultur-Bruch aus; und autonome Software-Agenten oder Cross-Chain-Brücken mit Zugriff auf rohe Privatschlüssel verwandeln ein einziges Speicherleck in unwiderruflichen Totalverlust.

Wir schlagen **SP8DE** vor, eine Peer-to-Peer-Ausführungsebene auf **Antelope Spring `1.0.3` Savanna** (`0,5-s`-Blöcke, `1,0 s` Zwei-Ketten-`BLS12-381`-Finalität, `$0` Grenz-Gas pro Aktion dank gestaktem `4,SPAX`-Compute und `4,QRC` **nicht übertragbaren Prepaid-Nutzungsguthaben** mit **stabiler Nutzungspreisgestaltung**). Versiegelte optische `QCicada`-Schrotrauschmodule speisen **La Fortuna** (`qrandom.para`); `SP8DE_QRATCHET_V1` und `spade.cert` rotieren kontinuierlich Multi-Familien-Post-Quanten-Schlüsselringe (`P-256`, `ML-DSA-65/87`, reines `SHA-256` `WOTS+`, `ML-KEM-1024`/`X-Wing`) mit `1,0-s`-Widerruf; `spade.guard`, `spade.l1g` und `spade.htlc` ko-signieren native Ethereum- und Bitcoin-Tresore ohne verwahrende Brücken; und Dealerless-Echtgeldspiele (*Paradice*) unterziehen Entropie und `@spade.play`-Schlüsselisolation sekündlich einem öffentlichen Stresstest.

| Protokollschicht | Referenzimplementierung | Durchgesetzte kryptographische Invariante |
| :--- | :--- | :--- |
| **Konsens & Finalität** | Antelope Spring `1.0.3` Savanna (`0,5-s`-Blöcke, 2-Ketten-`BLS12-381`-QC `C-04`) | `1,0 s` unwiderrufliche Finalität; `$0` Grenz-Gas pro Aktion über gestaktes `4,SPAX` |
| **Photonische Entropie & *La Fortuna*** | `QCicada` OTP P-256 Silizium + 4-Tore-C++20 `libsp8de_nist` + `qrandom.para` | `< 8.000 bps` Auto-Quarantäne; `G-UNLINK` Händler-Unverknüpfbarkeit; `0` Modulo-Bias ($L_M = \lfloor 2^{32}/M \rfloor \cdot M$) |
| **Post-Quanten-Schlüssel-Ratchet** | `cpp/libsp8de_pqc` (`ML-KEM-768/1024`, `X-Wing`, `ML-DSA-65/87`, `WOTS+`) + `spade.cert` (`63.710 B`) | `2..5` Multi-Familien-Slots (`>= 2` Familien), `k >= 2` QRNG `SHAKE-256` Ratchet (`5` Aktionen / `300 s`), `wots_next_index`, `1,0 s` `emergfreeze` |
| **Unternehmens-PKI & Notar** | `spade_cert.wasm` (`regcorpca`, `pubcertbatch`, `quarantine`, `notarize`, `slashca`) | Bis zu $2^{32}$ Zertifikate je `32-B`-Merkle-Wurzel; `SP8DE_SPACETIME_STAMP_V1`; `100 %` Opfer-Zuerst CA-Slashing |
| **Multi-Chain-Policy-Firewall** | `spade.guard` (`48.548 B`), `Sp8deQuantumSmartAccount.sol`, `spade.l1g`, `spade.htlc` | Null Brücken-TVL; `1,0 s` `pauseagent`; `30-Tage` EVM- & `4.320`-Block BTC-Notausstieg; `0 bps` Swaps |
| **Anreize & Governance** | `4,SPAX` (`8.888.888.888,0000` Limit, `spade.migr`) + `4,QRC` (*Quanten-Zufallskredite*) + `spade.gov` | Zero-Mint `1:1` Migration; `40/30/20/10` Wasserfall; `15/21` `eosio.msig` (`>= 48h`) + `72h` Stimmensperre |
| **Öffentlicher Stresstest** | `paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21` + `74.968 B` WASM & `< 2 ms` Zig JNI | Konstantzeit-`Ristretto255`; `< 15 ms` `@spade.play`-Isolation; `__uint128_t` Quarter-Kelly-Solvenz |
| **Verifikation & Audit-Tor** | `13` C++17 WASM32 + `5` Solidity Prague EVM Verträge (`500.000+` Fuzz-Runden) | `0` Gleitkomma-Instruktionen, `0` WASI-Importe; externes Audit **`C-07: OPEN — NOT YET COMPLETED`** |

---

## 1. Einleitung: Schlüssel sind Zufall

![Tafel 2 — Drei gebrochene Vertrauensmodelle vereint in einem 1,0-s-Savanna-Kern mit Drei-Schlüssel-Verwahrung.](assets/plate_v53_02_savanna_core_carbon.webp)

### 1.1 Der Konstruktionsfehler heutiger kryptographischer Systeme

Public-Key-Kryptographie ersetzte vertrauenswürdige Kuriere durch mathematische Einwegfunktionen, ließ jedoch die Erzeugung und Verwahrung des geheimen Schlüsselmaterials auf brüchigen Annahmen ruhen. Jede digitale Signatur, jede Schlüsselkapselung, jeder Zero-Knowledge-Blendfaktor und jeder Schwellenwertanteil reduziert sich darauf, eine unvorhersehbare ganze Zahl zu ziehen und unbefugtes Lesen oder Wiederverwenden auszuschließen. Drei strukturelle Schwächen treffen heute genau diesen Ursprung:

1. **Deterministische Software-Entropie und Einzelschlüssel-Orakel:** Betriebssystem-Pseudozufallszahlengeneratoren (`PRNGs`) sind deterministische Zustandsautomaten. `AES-256-CTR(key, counter)` und `ChaCha20` bestehen jeden statistischen Test in NIST SP 800-90B und SP 800-22 mit gleichverteilten p-Werten, bleiben jedoch für jeden Inhaber des `32-Byte`-Schlüssels zu `100 %` vorhersehbar. Ein Einzelbetreiber-VRF (`ECVRF`) beweist lediglich Konsistenz mit einem statischen öffentlichen Schlüssel; der Betreiber kann Ergebnisse vor der Transaktionsreihenfolge vorab berechnen oder unvorteilhafte Antworten zurückhalten.
2. **Statische Schlüssel unter Harvest-Now-Decrypt-Later (`HNDL`) und Monokultur-Risiko:** Langlebige Identitäten, X.509-Zertifikate und Tresorschlüssel auf statischen klassischen Kurven (`secp256k1`, `NIST P-256`, `X25519`) setzen heute mitgeschnittene Daten einer rückwirkenden Entschlüsselung durch Shors Algorithmus aus. Ein blinder Wechsel der gesamten Infrastruktur auf ein einziges Modul-Gitter-Verfahren (`ML-DSA` oder `ML-KEM` allein) erzeugt hingegen eine Ein-Annahmen-Monokultur: Ein einziger algebraischer Fortschritt in der Gitterreduktion würde sämtliche Konten gleichzeitig brechen. Schlüssel dürfen keine über Jahre ruhenden Einzelfamilien-Geheimnisse bleiben; sie müssen zu kurzlebigen Multi-Familien-Ringen werden, die laufend durch frische physische Entropie neu gespeist werden.
3. **Rohe Privatschlüssel in autonomer Software und Sammelbrücken:** Automatisierte Software-Agenten und Handelsbots signieren zunehmend kettenübergreifend. Übergibt man rohe Privatschlüssel (`WIF`, `PEM` oder BIP-39-Seeds) an einen Agentenprozess oder bündelt Kundengelder in verwahrenden Cross-Chain-Brücken, führt bereits eine einzige Prompt-Injection, ein Speicherauszug oder ein Koordinatorenbruch zum vollständigen Abfluss.

Benötigt wird ein kryptographisches Peer-to-Peer-Ausführungssystem, in dem Zufall aus testierten quantenoptischen Prozessen unabhängiger Betreiber stammt, Schlüssel alle wenigen Aktionen über mathematisch orthogonale Post-Quanten-Familien rotieren, externe Layer-1-Werte brückenfrei unter Zero-Key-Visibility-Richtlinien abgerechnet werden und Anwendungen mit realem Einsatz jede Invariante öffentlich unter Beweis stellen.

### 1.2 Sub-Sekunden-Konsens ohne Gas-Auktionen (`Savanna`, `C-04`)

Kontinuierliche `256`-Wort-Entropieströme, Schlüsselring-Rotationen alle `5` Aktionen, weltweite Zertifikatswiderrufe binnen `1,0 s` und sequentielle Mehrparteien-Kartenprotokolle lassen sich nicht auf `12-Sekunden`-Gas-Auktions-Chains betreiben, auf denen jeder Zero-Knowledge-Beweis zweistellige Dollarbeträge kostet und manuelle Wallet-Bestätigungen erzwingt. SP8DE nutzt eine dedizierte **Antelope Spring `1.0.3` Savanna** Layer-1:

- **`0,5-s`-Blöcke und `1,0 s` Zwei-Ketten-`BLS12-381`-Finalität (`C-04`):** Finalisierer registrieren `48-Byte` $\mathbb{G}_1$-Schlüssel unter RFC-9380-Besitznachweis (`"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"`) und signieren `0,5-s`-Blockdigests in $\mathbb{G}_2$ (`"EOSIO_SAVANNA_QC_V1"`). Sobald $\ge \lfloor \frac{2}{3} W_{\text{total}} \rfloor + 1$ Stimmgewicht zu $\sigma_{\text{agg}} \in \mathbb{G}_2$ aggregiert, erreicht Block $B_h$ bei $B_{h+2}$ (`1,0 s`) deterministische Unumkehrbarkeit über Zwei-Ketten-Quorum-Zertifikate (`QC_1`, `QC_2`) mit strikter Elternverkettung **`parent_block_id == qc1_block_id`** auf `finality_data_t` (geprüft in `6,7 ms` via `cpp/libsp8de_bls`).
- **`$0` Grenz-Gas durch rückgewinnbares Staked Compute (`4,SPAX`):** Gestaktes `4,SPAX` reserviert deterministische `RAM`-, `CPU`- und `NET`-Quoten. Rechenbandbreite regeneriert sich fortlaufend, statt bei jedem Beweis oder Ratchet-Schritt volatiles Gas zu verbrennen, während das Kapital beim Unstaking vollständig erhalten bleibt.

### 1.3 Drei-Schlüssel-Non-Loss-Verwahrung (`G-CUSTODY`)

Ein einzelner Schlüssel für kalte Wiederherstellung und hochfrequente Alltagssignaturen führt zwangsläufig zu Diebstahl oder Schlüsselverlust. SP8DE erzwingt **Zero-Key-Visibility** (`SecretFirewall` blockiert `5H/5J/5K`-WIFs, `PVT_R1_`/`PVT_K1_`, `PW5`, PEM-Header, rohe 64-Hex-Schlüssel und BIP-39-Phrasen vor Logs oder KI-Prompts) und teilt jedes Konto in drei streng getrennte Vollmachten:

1. **Kalte `@owner`-Wiederherstellungsvollmacht:** Offline **Greymass Anchor**, Ledger oder ein bijektiver 24-Wörter-Quanten-BIP-39-Tresor (`RIPEMD-160`-Prüfsummenschranke + obligatorischer 3-Wörter-Test oder `AES-256-GCM` `.enc.json`-Export vor Kontoerstellung), exklusiv berechtigt zu `eosio::updateauth` und dem `30-Tage`-Notausstieg auf externen Layer-1-Ketten.
2. **Persistiertes `@active` und fähigkeitsbegrenztes `@spade.play`:** Lokale Modus-`0600`-Enklavenschlüssel (`127.0.0.1:7852`, `O_CREAT | O_EXCL`-Persistenzprüfung) für Knotenoperationen sowie hardwaregeschützte `AndroidKeyStore`- / StrongBox-`PUB_R1_`-Sitzungsschlüssel (`authsession` auf `player@spade.play`, `TTL <= 7.200 s`, `< 15 ms` stille Signatur, **null** `eosio.token::transfer`- oder Auszahlungsrechte).
3. **Nicht exportierbares `QCicada` OTP-Silizium (`entropy_liveness_only`):** Werkseitig im USB-Stick verschmolzener NIST-P-256-Skalar, der ausschließlich `0x51`-Rohquantenframes signiert und keinerlei Konto- oder Token-Vollmacht besitzt. Generatoreinträge sind append-only an den 12-stelligen Antelope-Kontonamen gebunden, sodass `1,0 s` `updateauth`-Schlüsselwechsel die Quarantäne-Historie niemals löschen.

---

## 2. Physische photonische Entropie und *La Fortuna* (`qrandom.para`)

![Tafel 3 — Schnitt durch QCicada-Silizium: vier NIST-Tore und fünf unabhängige Ströme in einer La-Fortuna-Ziehung.](assets/plate_v53_03_photonic_fortuna_carbon.webp)

![Abbildung 1 — Photonische Entropie & La-Fortuna-Auswahlpipeline](assets/fig_v23_02_la_fortuna_engine_de.svg)

### 2.1 Fünfstufige Auswahlpipeline vom Silizium bis zur Chain

Jeder Ratchet-Seed, jeder Schwellenwert-Beacon, jede Kartenmischung und jede Ganzzahlziehung in SP8DE entstammt **La Fortuna** (`qrandom.para`) in fünf Schritten ohne Vertrauen in einen einzelnen Betreiber:

1. **Unabhängige optische Schrotrauschströme:** Betreiber verbinden physische `QCicada`-USB-Module, deren Dauerstrich-Emitter und Photodiode diskrete Photonenankünfte nach der Bornschen Regel ($P(i) = |\langle \phi_i | \psi \rangle|^2$) abtasten. Ein interner OTP-Chip signiert Messwerte im Silizium, und On-Chain-Gesundheitstore isolieren jede Drift sofort.
2. **Souveräne Pool-Richtlinie je Konsument (`EntropyPoolMode 0..3`):** Öffentliche Verträge ziehen aus gebundenen Generatoren mit je `>= 100.000,0000 SPAX` Kaution (**Modus 0**). Private Instanzen binden eigene `:7852`-Sticks (**Modus 1**), einen gesalzenen $k$-aus-$m$-Kreis (**Modus 2**, der Seriennummern selbst vor dem Chiphersteller verbirgt) oder mischen öffentlichen Pool und privaten Kreis per XOR (**Modus 3**), sodass eine einzige ehrliche Quelle Unvorhersehbarkeit garantiert.
3. **Fünf-Strom-Mischung und unaufhaltbare Ersatzanteile:** Innerhalb eines `0,5-s`-Blocks kombiniert **La Fortuna** fünf unverbrauchte Quantenwörter getrennter Ströme — oder rekonstruiert den vorab hinterlegten Feldman-Anteil eines schweigenden Betreibers in `< 2 ms`, damit niemand ein ungünstiges Ergebnis abbrechen kann.
4. **Kontext- und Domänenbindung:** Der gemischte Quantendigest wird mit Blocknummer, Blockpräfix, Zahlerkonto, Mikrosekunden-Zeitstempel und explizitem ASCII-Tag (`"SP8DE_QRATCHET_V1"`, `"SP8DE_ROULETTE_V1"`, `"SP8DE_SPIN_REJ_V1"`, `"SP8DE_DECK_V1"`) gehasht.
5. **Exakter Gleich-Los-Grenzwert (`Null Modulo-Bias`):** Da $2^{32} = 4.294.967.296$ nicht glatt durch beliebige Moduli $M$ teilbar ist, verzerrt `u % M` niedrige Restklassen. **La Fortuna** verwirft alle Werte $\ge L_M = \lfloor 2^{32}/M \rfloor \cdot M$ (`4.294.967.289` für $M = 37$ Roulette; `4.294.000.000` für $M = 10^6$ Spin) und zieht deterministisch per `SHA256-CTR` nach.

### 2.2 Silizium-Registrierung (`reggenhw2`), 4-Tore-NIST-Prüfung und Souveräne Pools (`G-UNLINK`)

Da statistische Tests nur die Ausgangsverteilung, nicht aber den physikalischen Ursprung prüfen, setzt `qrandom.para` vier On-Chain-Schranken durch:

- **Zero-Secret-Hardware-Registrierung (`reggenhw2`) und `24h`-Abkühlzeit (`C-02`):** Die Anmeldung sperrt **`100.000,0000 SPAX`** und verifiziert: (i) ein `72 B` `<HBBI`-Zertifikat (`hw_major >= 1`) unter `138 B` `"SP8DE_HBBI_CERT_V2"` oder ein `100 B` `Batch-A`-Merkle-Blatt (`"SP8DE_HWBATCH_LEAF_V1:"`), (ii) einen frischen stick-signierten `32 B` `0x51`-Frame in `usedqc51` gegen Replay, (iii) einen `142 B` DevReg-Voucher (`"SP8DE_ENCLAVE_VOUCHER_V1"`) sowie (iv) eine `183 B` Host-Enklavenbindung (`"SP8DE_QRNG_ENCLAVE_BIND_V1"`). Ein Host-Schlüsselwechsel per `rekeygen` (`101 B` `"SP8DE_REKEYGEN_V1"`) unterliegt `24 Stunden` (`86.400 s`, `MIN_REKEYGEN_COOLDOWN_SEC`) Sperrfrist in `genkeyrots`.
- **Vier-Tore-Inline-Gesundheitsautomat (`libsp8de_nist`, `63,6×` C++20-Speedup):** Jeder `256`-Wort-`submitbatch` (`"SP8DE_QCICADA_SUBMISSION_V1"`) prüft kanonische Low-$S$-`SIG_R1_`-Signaturen, streng monotones `seq_num` + `16.384`-Ringpuffer + $2^{20}$-Bit-Bloomfilter, Inline NIST SP 800-90B (`RCT`, `APT`, Min-Entropie $H_\infty \ge 0,75\text{ Bit/Bit}$) und gleitende 15-Test-SP-800-22-Fenster. Werte unter `< 8.000 bps` lösen sofortige Quarantäne aus (`quality_eff_bps = 0`); die Rückkehr erfordert `3` Folgeepochen `>= 9.000 bps` bei `7.056.000` Wörtern (~7 Tage) lokaler Reserve ohne `/dev/urandom`-Fallback.
- **Byte-exakte *La-Fortuna*-Gleichung, Feldman-VSS-Beacons und Ablehnungsziehung:** Sofort-Ziehungen (`qrandom.para::draw5`) entnehmen fünf unverbrauchte `uint16`-Wörter $r_0 \dots r_4$, summieren deren `SHA-256`-Digests modulo $2^{256}$ zu $H_{\text{quantum}}$ und hashen das `56-Byte`-Preimage:

$$N_{\text{win}} = \operatorname{SHA256}\!\Big(\operatorname{LE32}(B_{\text{num}}) \parallel \operatorname{LE32}(B_{\text{prefix}}) \parallel \operatorname{LE64}(A_{\text{payer}}) \parallel \operatorname{LE64}(T_{\mu\text{s}}) \parallel H_{\text{quantum}}\Big)$$

  Mehrbetreiber-Beacons (`committicket` $\to$ `drawbeacon` unter `"SP8DE_QRNG_BEACON_V2"`) verpflichten Ristretto255-Skalare $C_0 = a_0 \cdot G$ (`146 B` `"SP8DE_TICKET_HW_V3"`) samt `ChaCha20-Poly1305`-verschlüsselten $(t, n)$ Feldman-Anteilen; schweigt ein Gerät vor `reveal_deadline`, rekonstruieren $t$ Wächter $a_0$ per Lagrange-Interpolation in $\mathbb{Z}_\ell$ (`recovticket`, `< 2 ms`) und slashen die Kaution.
- **Vier souveräne Pool-Modi (`EntropyPoolMode = 0..3`) und Händler-Unverknüpfbarkeit (`G-UNLINK`):** Konsumenten wählen `Mode 0` (`PUBLIC_REPUTATION_POOL`, `>= 100.000 SPAX`, `>= 9.500 bps`), `Mode 1` (`OWN_DEVICES_ONLY`, `1..16` `:7852`-Enklaven, `0` Zusatzkaution), `Mode 2` (`FRIENDS_AND_FAMILY_QUORUM`, `82 B` gesalzene Commitments $C_i = \operatorname{SHA256}(\texttt{"SP8DE\_POOL\_DEV\_V1"} \parallel \text{salt}_{T,32\text{B}} \parallel PK_{\text{enclave},33\text{B}})$ für `G-UNLINK`-Schutz gegenüber dem Chiphersteller) oder `Mode 3` (`HYBRID_PUBLIC_XOR_FRIENDS`, `84 B` `"SP8DE_HYBRID_POOL_V1"`).

### 2.3 Schranken bei physischem USB-Abgriff und Silizium-Präparation

Greift ein Angreifer physisch auf einen `QCicada`-USB-Stick zu, um $d_{\text{hw}}$ auszulesen oder Rohzufallszahlen (`RN`) auf den `D+`/`D-`-Leitungen mitzuschneiden:

- **Begrenzter Schadensradius bei Chip-Öffnung:** $d_{\text{hw}}$ liegt nicht exportierbar in OTP-Silizium (`CKA_EXTRACTABLE = False`). Selbst bei destruktiver Laborpräparation besitzt $d_{\text{hw}}$ dank `entropy_liveness_only` null `@owner`-, `@active`- oder `transfer`-Vollmacht und kann vergangenes oder künftiges Photonenrauschen nicht vorhersagen ($d_{\text{hw}}$ ist ein Signaturschlüssel, kein PRNG-Seed).
- **Abhörsicherheit entlang aller Protokollpfade:**

| Angriffsvektor | Lokaler USB-Tap sieht `RN`? | Netto-Sicherheitswirkung | Durchgesetzte kryptographische Schranke |
| :--- | :--- | :--- | :--- |
| **1. Öffentliche Ziehungen (`draw5` / `drawbeacon`)** | Ja (`1` Stick) | **`0`-Bit Vorteil** bei $\ge 1$ unberührtem Peer-Stick | Mischt `5` Generatoren (`draw5`) bzw. $k \ge t$ Beacons (`Mode 0..3`); ein ehrlicher entfernter Stick erhält gleichverteilte `256` Bit. |
| **2. Selektives Abziehen nach `RN`-Einsicht** | Ja | **Unaufhaltbar & geslasht** | $C_0 = a_0 \cdot G$ + Feldman-VSS-Anteile sperren vor Einsatzbindung (`G-TICKET`); `recovticket` rekonstruiert $a_0$ in `< 2 ms` und slasht `100.000,0000 SPAX`. |
| **3. Sechs-Schlösser Mental Poker (`paradice.app`)** | Ja (`1` Platz) | **`0`-Bit Leck über ehrliche Plätze** | Sequentielle 52-Karten-`Ristretto255`-Neuverschlüsselung (`SPZK_SHUF_V2`) schützt Deck und gefoldete Karten (`G-BLUFF`) gegen $n - 1$ Kollaborateure. |
| **4. Host-Batch-Selektion vor Signatur** | Ja (Host-Root) | **Begrenzt; geschlossen vor Mainnet (`C-02`, `C-03`)** | Mehrstrom-Mix verhindert Einzelhost-Bias; `C-02` (Pro-Batch-`0x51`-Signaturen) und `C-03` ($\ge 3$ geografische Betreiber) schließen Substitution. |
| **5. Lokale Seed- & Ratchet-Ableitung** | Ja (USB-Bus) | **`0`-Bit Leck ohne OS-Kernel-Bruch** | `HKDF-SHA256` BIP-39 und `SHAKE-256` `SP8DE_QRATCHET_V1` mischen `QCicada`-Bytes mit OS-CSPRNG / Enklavenzustand und $k \ge 2$ Strömen. |

---

## 3. Post-Quanten-Multi-Familien-Schlüssel-Ratchets (`SP8DE_QRATCHET_V1`) und `spade.cert` PKI

![Tafel 4 — SP8DE_QRATCHET_V1: rollender Ring dreier unabhängiger Schlüsselfamilien; ein isolierter Knoten ist rot markiert.](assets/plate_v53_04_pqc_ratchet_carbon.webp)

![Abbildung 2 — Post-Quanten-Schlüssel-Ratchet & spade.cert Unternehmens-PKI, ML-KEM-1024/X-Wing & Raumzeit-Notar](assets/fig_v23_06_spade_cert_enterprise_pki_de.svg)

### 3.1 Beseitigung kryptographischer Monokultur (`cpp/libsp8de_pqc`)

Ein statisches Schlüsselpaar gefährdet rückwirkend jede Signatur und jeden Schlüsselaustausch, falls seine zugrundeliegende Härteannahme fällt; der bloße Austausch elliptischer Kurven gegen ein einzelnes Gitterverfahren ersetzt das Shor-Risiko durch eine Gitter-Monokultur. SP8DE implementiert eine abhängigkeitsfreie Cleanroom-C++20-Bibliothek (`cpp/libsp8de_pqc`, `ASan+UBSan`-geprüft) über drei mathematisch unabhängige Problemfamilien:

1. **Modul-Gitter- & Hybrid-Schlüsselkapselung:** **NIST FIPS 203 `ML-KEM-768`** (`ek=1.184 B, ct=1.088 B`, `0,341 ms` Enc+Dec), CNSA 2.0 Level 5 **`ML-KEM-1024`** (`ek=1.568 B, ct=1.568 B`, `0,489 ms` Enc+Dec) sowie **`X-Wing` Hybrid-KEM** (`X25519 + ML-KEM-768`, `pk=1.216 B, ct=1.120 B`, `SHA3-256`-Kombinierer mit Label `\.//^\`, `3,935 ms`), dessen `HNDL`-Vertraulichkeit hält, solange entweder X25519 oder Module-LWE schwierig bleibt.
2. **Modul-Gitter-Signaturen:** **NIST FIPS 204 `ML-DSA-65`** (Level 3: `pk=1.952 B, sig=3.309 B`, `0,351 ms` Verify) und **`ML-DSA-87`** (CNSA 2.0 Level 5: `pk=2.592 B, sig=4.627 B`, `0,574 ms` Verify) mit Domänenkontext `ctx = "spade.cert:v1"`.
3. **Gitter- und kurvenfreie Hash-Signaturen (`WOTS+`):** Reines `SHA-256` Winternitz-Einmalverfahren (`w = 16, n = 32, len = 67`, `pk=32 B, sig=2.144 B`, `0,333 ms` Verify), dessen Sicherheit allein auf der Urbildresistenz von `SHA-256` beruht und selbst einen gleichzeitigen Bruch von Kurven und Gittern übersteht.

### 3.2 Kontinuierliches photonisches Schlüsselring-Ratcheting (`SP8DE_QRATCHET_V1`)

Der eigenständige Antelope-WASM32-Vertrag **`spade.cert`** (`63.710 B`, `12` Aktionen, `6` Tabellen, `0` WASI-Importe, `0` Floats) ersetzt statische Konto- und CA-Schlüssel durch rollende **`2..5`-Slot-Multi-Familien-Ringe**:

- **Multi-Familien-Quorum hinter einer `32-B`-Wurzel:** Jeder Ring verpflichtet $n \in [2, 5]$ Slots mit Schwellenwert $k \in [2, n]$ (**`2-aus-3` Standardkonto** Level 3; **`3-aus-5` Tresor** CNSA 2.0 Level 5) unter einer `32-Byte` sortierten Merkle-Wurzel (`62 B` `"SP8DE_QRING_SLOT_V1"`, `83 B` `"SP8DE_QRING_NODE_V1"`). Die On-Chain-Prüfung (`verifyring`, `rotatering`) verlangt gültige Signaturen aus **`>= 2` verschiedenen Schlüsselfamilien** (`P-256` + `ML-DSA-65/87` + `SHA-256` `WOTS+`).
- **Photonische Forward- & Post-Compromise-Secrecy:** Alle **`5` Aktionen oder `300 s`** (konfigurierbar `1..1.000` Aktionen / `60..86.400 s`) mischt `rotatering` den Kettenschlüssel $CK_e$ mit $Q_{\text{mix}} = \bigoplus_{i=1}^{m} q_i$ ($m \ge 2$ unabhängige `QCicada`-Anteile) über FIPS 202 `SHAKE-256` und signiert den `133 B` `"SP8DE_QRING_ROTATE_V1"`-Übergangsdigest:

$$CK_{e+1} \parallel \text{seed}_0 \parallel \dots \parallel \text{seed}_{n-1} = \operatorname{SHAKE256}\!\Big(\texttt{"SP8DE\_QRATCHET\_V1"} \parallel CK_e \parallel Q_{\text{mix}} \parallel \operatorname{LE64}(e+1)\Big)$$

  Die Kompromittierung einer Epoche $e$ verrät null Information über Epoche $e + 1$, sobald mindestens ein beteiligter `QCicada`-Strom frische Photonenentropie liefert.
- **Monotones Einmal-Blatt-Verbrennen & `1,0-s`-Notstopp:** `spade.cert` erhöht `wots_next_index` streng monoton on-chain gegen jede Zweitsignatur und friert gefährdete Ringe per **`emergfreeze`** weltweit innerhalb eines **`1,0-s`**-Savanna-Finalitätsfensters ein.

### 3.3 Slashbare Unternehmens-PKI, `1,0-s`-Widerruf und Raumzeit-Notar (`spade.cert`)

Klassische X.509-Zertifizierungsstellen leiden unter mehrstündigen OCSP/CRL-Blindfenstern und tragen `$0` Haftung bei Fehlzertifizierungen. `spade.cert` bindet Unternehmens-Root-CAs (`regcorpca`) an slashbare **`>= 100.000,0000 SPAX`**-Kautionen, veröffentlicht bis zu $2^{32} \approx 4,29 \times 10^9$ IoT-, mTLS-, EV- oder Passkey-Blätter je `32-B`-Tiefe-32-Merkle-Wurzel (`pubcertbatch`), koppelt Enklaven- und KI-Workloads (`bindworkload`), widerruft kompromittierte Blätter binnen `1,0 s` (`quarantine`), notarisiert Artefakte im Intervall `[t_beacon, t_finality]` (`SP8DE_SPACETIME_STAMP_V1` in `notarize`) und erzwingt **`100 %` Opfer-Zuerst-Entschädigung** (`slashca`: `min(bond, victim_loss)` zuerst, Überschuss `50 %` Treasury / `30 %` Burn / `20 %` Melder in `__uint128_t`) — abgerechnet ausschließlich über `4,SPAX` und `4,QRC` **nicht übertragbare Prepaid-Nutzungsguthaben** via `/pqc` & `/cert` und `sp8de`-CLI `v2.3.0`.

---

## 4. Zero-Key-Visibility-Policy und brückenfreie Multi-Chain-Abwicklung (`spade.guard`, `spade.l1g`, `spade.htlc`)

![Tafel 5 — Die spade.guard-Firewall: feindliche Eingaben enden an der Sperre, geprüfte Schienen laufen brückenfrei weiter.](assets/plate_v53_05_multichain_firewall_carbon.webp)

![Abbildung 3 — Drei-Schlüssel-Verwahrung, Savanna 1,0-s-Finalität & Brückenfreie Multi-Chain-Schienen](assets/fig_v23_04_savanna_multichain_custody_de.svg)

### 4.1 On-Chain-Policy-Firewalls (`spade.guard`) und Zero-String-Agentenleitungen

Cross-Chain-Brücken scheitern an zentralen Wrapped-Asset-Töpfen; autonome KI-Wallets scheitern, sobald die Laufzeitumgebung den Signaturschlüssel lesen kann. SP8DE hält **null Omnibus-Brücken-TVL** und gewährt Agenten **null Einsicht in Privatschlüssel**:

- **Deterministische Ausgabenverfassungen (`agentguard.wasm`, `48.548 B`):** `spade.guard` erzwingt Einzeltransaktions- und rollende `24h`-Ausgabenlimits, sortierte SHA-256-Ziel-Allowlists, bedingungslose Selektorsperren für `setApprovalForAll` (`0xa22cb465`) und ungedeckeltes `Permit2` (`0x87517c45`) sowie einen sofortigen **`1,0 s` `pauseagent` Notausschalter**.
- **Zero-String-Binärleitung (`CanonicalGameState`):** Autonome Bots verarbeiten `LE32(len) || proto3 || LE32(CRC32C)`-Frames mit **`35` numerischen/Enum/`bytes32`-Feldern und `0` Textfeldern**, was textbasierte Prompt-Injections im Ausführungszustand ausschließt.

### 4.2 Natives Ethereum Prague (`EIP-2537` + `EIP-7951`), Bitcoin Taproot (`MuSig2` + `FROST`) und `0 bps` Atomic Swaps

Statt verpackte Schuldscheine zu prägen, ko-signiert das `1,0-s`-Savanna-Quorum souveräne Konten direkt auf deren nativen Layer-1-Blockchains:

- **Ethereum Prague `ERC-4337 v0.7` (`Sp8deQuantumSmartAccount.sol`):** Jeder externe Intent verifiziert on-chain **beide** Schlösser — eine Hardware-Enklaven-`P-256`-Signatur via `EIP-7951` (`0x0100`) und ein `288-Byte` Savanna `BLS12-381`-Quorum-Zertifikat via `EIP-2537` (`0x000b..0x0011`, Abschluss `C-04` `parent_block_id == qc1_block_id`):

$$e(\text{PK}_{\text{agg}},\; H_{\mathbb{G}_2}(m)) \cdot e(-G_1,\; \sigma_{\text{agg}}) = 1_{\mathbb{G}_T}$$

  Ein bedingungsloser **`30-Tage`-L1-Notausstieg** (`LIVENESS_ESCAPE_DELAY`) garantiert dem kalten Eigentümerschlüssel `100 %` Rückgewinnung selbst bei dauerhaftem Stillstand von SP8DE.
- **Bitcoin & Litecoin Taproot (`spade.l1g`, `81.678 B`):** Native `BIP-341` `P2TR` (`bc1p...` / `ltc1p...`) Tresore kombinieren Zwei-Nonce `BIP-327` `MuSig2` ($\nu = 2$, immun gegen parallele `ROS`-Angriffe) mit gebundenen `RFC 9591` `FROST`-Wächtern (`>= 50.000,0000 SPAX` Kaution, `35 Tage` / `3.024.000 s` Entsperrfrist strikt länger als der **`4.320`-Block BTC / `17.280`-Block LTC `OP_CSV` Skriptpfad-Notausstieg**) und reinem C++17 `BIP-340`-Betrugsslashing (`slashguard`).
- **Gebührenfreie `0 bps` Cross-Chain Atomic Swaps (`spade.htlc`, `60.107 B`):** Direkte `4,SPAX` ↔ BTC/LTC/ETH Abwicklung erfolgt über SHA-256-Hashlocks (`claimhtlc`) oder `33-Byte` Schnorr-Adaptor-Punkte ($t \cdot G = T$ in `claimadaptor`) mit unveränderlichem **`PROTOCOL_FEE_BPS = 0`** und `>= 3.600 s` Ablaufdelta.

---

## 5. Anreizkompatibilität, Staked Compute und Governance (`4,SPAX`, `4,QRC`, `spade.gov`)

![Tafel 7 — Fest begrenztes Staked Compute (links) und der 40 / 30 / 20 / 10 Wasserfall (rechts).](assets/plate_v53_07_token_manifold_carbon.webp)

![Abbildung 4 — Orakelfreie SPAX & QRC Dual-Token-Architektur](assets/fig_v23_05_dual_token_flywheel_de.svg)

### 5.1 Festes Kapitalangebot (`4,SPAX`) und prallose Migration (`spade.migr`)

Physische Hardwarebetreiber und Schwellenwertwächter handeln ehrlich, wenn Regelbrüche hinterlegtes Kapital vernichten und ehrliche Verfügbarkeit reale Nachfragegebühren statt Inflation einbringt. SP8DE trennt Sicherheitskapital und Entropieverbrauch strikt auf zwei native Vermögenswerte (ohne `$SPX`-Aktienindex-Kollision und ohne dritten Token):

- **Feste Obergrenze von `8.888.888.888,0000 SPAX` (`spade.migr`, `33.919 B`):** Bis zu `7.888.888.888,0000 SPAX` liegen vorab gedeckt in `spade.migr` (**null** `eosio.token::issue`-Recht) für `1:1` Keccak-256 Merkle-Claims von 2018-Ethereum-ERC-20-`SPX`-Inhabern (`0x05aAaA829Afa407D83315cDED1d45EB16025910c`, Snapshot `#26387083`; `1.000.000.000,0000 SPAX` Ökosystem-/Stiftungsreserve außerhalb des Snapshots):

$$\text{Claimed}_{\text{SPAX}} + \text{Balance}(\texttt{spade.migr}) = S_{\text{snapshot}} \le 7.888.888.888,0000\text{ SPAX}$$

- **Rückgewinnbares Compute & slashbare Kautionen:** Gestaktes `4,SPAX` reserviert `RAM/CPU/NET`-Bandbreite und sichert Kautionen in `qrandom.para` (`100.000,0000 SPAX` je Generator), `spade.cert` (`>= 100.000,0000 SPAX` je Firmen-CA), `spade.l1g` (`>= 50.000,0000 SPAX` je `FROST`-Wächter), `spade.gov` (`50.000,0000 SPAX` Antragsschwelle) sowie den Quarter-Kelly-Liquiditätstresoren.

### 5.2 Orakelfreie Nutzungsguthaben (`4,QRC`), `40/30/20/10`-Verteilung und Opfer-Zuerst-Slashing

Um Anwendungskosten ohne externe USD-Preis-Orakel (`oracle_mode = INTERNAL_SCHEDULE`) von Marktvolatilität zu entkoppeln, bepreisen `quant.random` und `qrandom.para` Ziehungen über **`4,QRC`** (*Quanten-Zufallskredite*) strikt als kontogebundene **nicht übertragbare Prepaid-Nutzungsguthaben** mit **stabiler Nutzungspreisgestaltung** (`5,0000 QRC` Basispreis je Quantenziehung, `0` Transferaktionen, atomares `buycred`-Burn-on-Use `C-05`). Jede Epoche teilt den Gebührenpool exakt in `__uint128_t`:
- **`40 %` (`4.000 bps`) Aktive `QCicada`-Generatoren** — anteilig nach $\text{accepted}_i \times \text{quality\_eff\_bps}_i$;
- **`30 %` (`3.000 bps`) Savanna-Validatoren** — anteilig nach finalisierten Blöcken;
- **`20 %` (`2.000 bps`) Dauerhafte Angebotsstilllegung** — `10 %` Direkt-Burn + `10 %` Mechanismus-C-Einzug;
- **`10 %` (`1.000 bps`) Netto-Protokollbetrieb** (`spade.treas`, absorbiert Ganzzahl-Rundungsreste für exakte Summenerhaltung).

Bei jedem nachgewiesenen Verstoß eines Generators, einer CA, eines Wächters oder Spielers gilt **`100 %` Opfer-Zuerst-Entschädigung**: Der belegte Schaden $\min(B_{\text{bond}}, L_{\text{victim}})$ fließt **zuerst** an Geschädigte; lediglich der Überschuss wird `50 %` Jackpot/Treasury · `30 %` Burn · `20 %` Melder aufgeteilt.

### 5.3 Zweigleisige On-Chain-Governance (`eosio.msig` und `spade.gov`)

1. **Zeitgesperrte Validator-Ausführung (`eosio.msig`):** Top-21 Savanna-Produzenten setzen Mainnet-Upgrades ausschließlich mit **`15/21` Zustimmung + `>= 48h` (`172.800 s`) Zeitschloss** um (`900 s` im Testnet), sodass Teilnehmer vor jeder Codeänderung ein garantiertes Ausstiegsfenster besitzen.
2. **Stake-gesperrte Referenden (`spade.gov`, `54.074 B`):** Das Stimmgewicht summiert `govstakes` + aktive `qrandom.para::generators`-Kautionen + `govproxies`. Standardanträge erfordern **`5 %` (`500 bps`) Quorum und `60 %` (`6.000 bps`) `JA/(JA+NEIN)`**; Verfassungsanträge **`10 %` (`1.000 bps`) Quorum und `66,67 %` (`6.667 bps`) `JA`**, verbunden mit einer Sperre bis `voting_ends_at` plus **`72h` (`259.200 s`) Entsperr-Abkühlzeit** (`G-GOV`). Stimmzettel werden extern per `EEP-7 v2` (`esr://`) in **Greymass Anchor** oder Ledger signiert.

---

## 6. Öffentlicher Stresstest: Dealerless Mental Poker und die *Paradice*-Suite (`paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21`)

![Tafel 6 — Sechs-Schlösser Mental Poker: fünf Schlösser öffnen sich im Showdown, das sechste bewahrt die abgelegte Karte.](assets/plate_v53_06_six_padlock_carbon.webp)

![Abbildung 5 — Die Paradice Smart-Contract-Suite & segregierte Quarter-Kelly-Tresore](assets/fig_v23_03_paradice_contract_suite_de.svg)

### 6.1 Warum Echtgeld-Spiele mit verdeckter Information den gesamten Stack beweisen

In passiven Unternehmensregistern können feine Entropiekorrelationen, Timing-Seitenkanäle oder fehlerhafte Sitzungsrechte jahrelang unbemerkt bleiben. An einem öffentlichen Kartentisch mit realem Einsatz setzen einander fremde Akteure jede Sekunde unmittelbare finanzielle Prämien darauf aus, die nächste Ziehung vorherzusagen, ein ungünstiges Aufdecken abzubrechen, ein gefoldetes Blatt zu lesen oder einen Sitzungsschlüssel zu missbrauchen. Der Betrieb von **Paradice** auf gültigen 12-stelligen Antelope-Base32-Konten (`paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21`) unterzieht *La Fortuna*, `libsp8de_nist`, die `1,0-s`-Savanna-Finalität und die `@spade.play`-Isolation einer lückenlosen öffentlichen Prüfung.

### 6.2 Konstantzeit-Sechs-Schlösser `Ristretto255` Mental Poker (`paradice.app`)

Zentrale Pokerserver halten die Deckpermutation im Klartext-RAM und ermöglichen dadurch Insider-Manipulationen. Aufbauend auf Shamir-Rivest-Adleman Mental Poker verteilt `paradice.app` (`910.596 B`) verdeckte Karten ohne Dealer über **RFC 9496 `Ristretto255`** mit Primordnung ($\ell = 2^{252} + 27742317777372353535851937790883648493$, frei vom Kofaktor-8-Leck roher Curve25519):

1. **Sequentielles Sperren und Mischen (`submshuffle`):** Sitzende Spieler ($2 \le n \le 6$) permutieren und re-verschlüsseln nacheinander alle `52` ElGamal-Chiffrate unter $PK_{\text{shuf}} = \sum_j PK_{j,0}$ samt `18.318 B` `SPZK_SHUF_V2`-NIZK-Mischbeweisen. Ein einziger ehrlicher Sitz hält das Deck gleichverteilt gegen $n - 1$ verbündete Gegner.
2. **Pro-Slot-Neuschlüsselung (`rekeyslots`, `C-01`) und ewiges Bluff-Geheimnis (`G-BLUFF`):** `rekeyslots` überführt jede Karte $s \in [0, 51]$ per `5.024 B` Chaum-Pedersen-Batchbeweis (`SP8DE_REKEY_V2`) auf einen eigenen Slotschlüssel $PK_{j,s} = x_{j,s}G$. Mitspieler liefern `96 B` `SP8DE_DLEQ_V2`-Entschlüsselungsanteile (`submdecshare`); beim Fold werden die eigenen Hole-Skalare $(x_{j,h_0}, x_{j,h_1})$ niemals gesendet und im RAM genullt, sodass Bluffs unter `DDH` dauerhaft unentschlüsselbar bleiben.
3. **Koexistenz von ephemerem `Ristretto255` und Post-Quanten-Ringen:** Dealerless-Kartenverteilung benötigt *kommutatives* ElGamal ($E_{k_2}(E_{k_1}(M)) = E_{k_1}(E_{k_2}(M))$), über das weder Gitter noch Hashes verfügen. Da Handschlüssel nur `~60 s` bis zur Pot-Abrechnung leben, greifen rückwirkende `HNDL`-Angriffe ins Leere; zugleich härtet `ristretto255_dleq.hpp` die Skalarmultiplikation konstantzeitig (`point_scalarmult_ct`), prüft Showdowns (`1..7462`) per `SP8DE_EVAL_V2`-Ringbeweis, erzwingt *fail-closed* Browser-WASM (`74.968 B` `paradice_verifier_full.wasm`) und verifiziert Beweise mobil in **`< 2 ms`** per nativem Zig-JNI in der **Casino-APK `v2.2`** (`Proof Lab`).

### 6.3 Modulare Sofortspiele, `< 15 ms` `@spade.play` und Quarter-Kelly-Tresore

- **`spade.roul` (`68.930 B`):** Europäisches und Französisches `0..36` *La Partage* Roulette (`"SP8DE_ROULETTE_V1"`, `50 %` Rückgabe auf einfachen Chancen bei `0` $\implies$ **`1,35 %`** Hausvorteil) unter exaktem Limit $L_{37} = 4.294.967.289$.
- **`spade.arcade` (`101.826 B`):** `8/12/16`-Reihen-Plinko aus `16` konditionierten `QCicada`-Photonenbits (`99,00 %` RTP) sowie unaufhaltbarer Feldman-VSS-Crash (`99,00 %` RTP `__uint128_t` inverse CDF mit `recovcrash` / `expireround`).
- **`spade.bj21` (`114.193 B`):** Verpflichtender `312`-Karten-6-Deck-Blackjack mit vorab gesperrtem `344-Byte`-Schuh `H_shoe = SHA256(shoe_312b || salt_32b)` (`insurebj`, `expirehand`) und Aufdeckung an der Schnittkarte.
- **Zero-Popup `@spade.play` & segregierte Quarter-Kelly-Solvenz:** Ein einziger `esr://`-Buy-in bindet einen Hardware-`PUB_R1_`-Schlüssel an `player@spade.play` (`< 15 ms` Signatur, `0` Popups, `0` Transferrecht). Vor jeder Ziehung sperren getrennte Tresore (`dice.lp`, `spin.lp`, `rake.lp`, `odds.amm`) `100 %` der maximalen Nettohaftung in `__uint128_t` (`kelly_bps = 2500`):

$$\max_{\omega \in \Omega} \operatorname{Liability}(\omega) \le \left\lfloor \frac{V_{\text{avail}} \cdot \text{kelly\_bps}}{10000} \right\rfloor$$

  Offene KI-**Bot Vaults** ergänzen `>= 15 %` Erstverlust-Kaution des Erstellers ($C_{\text{first}}$), `80/20` High-Water-Mark-Teilung und negativ-EV Anti-Throw-Wettschranken.

---

## 7. Berechnungen, Sicherheitsschranken, Evolution (`2017–2026`) & Pre-Mainnet-Tore (`C-07: OPEN`)

![Tafel 8 — Von antiken Würfeln zur nativen Savanna-Chain: die Entwicklung 2017–2026.](assets/plate_v53_08_lineage_monument_carbon.webp)

![Abbildung 6 — SP8DE Architektur-Evolution (2017–2026)](assets/fig_v23_01_sp8de_lineage_de.svg)

### 7.1 Wahrscheinlichkeitsschranken gegen Angreifer

Wir begrenzen die Erfolgswahrscheinlichkeit eines Angreifers beim Verzerren von Ziehungen, Fälschen rotierender Schlüsselringe oder Brechen der Tresorsolvenz ohne zentrale Koordinatoren:

1. **Unvorhersehbarkeit mehrquelliger Entropie und Null Modulo-Bias:** Kontrolliert oder belauscht ein Angreifer $c$ von $k$ in **La Fortuna** gemischten `QCicada`-Strömen (`k = 5` in `draw5`, bzw. $k \ge t$ in `drawbeacon`, `Mode 2–3` und `SP8DE_QRATCHET_V1`), so liefert für jedes $c \le k - 1$ mindestens ein ehrlicher optischer Generator frische Min-Entropie $H_\infty \ge 0,75\text{ Bit/Bit}$. Unter `SHA-256` / `SHAKE-256` als Zufallsorakel bei $q$ Anfragen und akzeptierten `32-Bit`-Losen $U \in [0, L_M - 1]$ mit $L_M = \lfloor 2^{32}/M \rfloor \cdot M$ gilt:

$$\operatorname{Adv}^{\text{predict}}_{\mathcal{A}}(c \le k - 1) \le \frac{q}{2^{256}}, \qquad \Delta_{\text{mod}}(M) = \max_{x, y \in [0, M-1]} \left|\Pr[Y = x] - \Pr[Y = y]\right| = 0$$

   Jede Restklasse $x \in \{0, \dots, M-1\}$ besitzt exakt $\lfloor 2^{32}/M \rfloor$ Lose; die Modulo-Abweichung ist identisch null.
2. **Multi-Familien-Ringfälschung und Forward-Secrecy-Schranke (`SP8DE_QRATCHET_V1`):** Seien $\varepsilon_{\text{ecc}}$, $\varepsilon_{\text{lat}}$ und $\varepsilon_{\text{hash}}$ die Einzel-Epochen-Fälschungswahrscheinlichkeiten (`<= 5` Aktionen oder `<= 300 s`) gegen `NIST P-256`, `ML-DSA-65/87` und einmaliges `SHA-256` `WOTS+`. Da `verifyring` mindestens zwei verschiedene Familien $F_1 \ne F_2$ erzwingt, folgt:

$$\Pr[\text{epoch forgery}] \le \max_{F_1 \ne F_2} \left(\varepsilon_{F_1} \cdot \varepsilon_{F_2}\right), \qquad \Pr[\text{epoch } e+1 \text{ compromise} \mid CK_e, c \le m - 1] \le \frac{q}{2^{256}}$$

   Selbst für einen Quantenangreifer mit $\varepsilon_{\text{ecc}} = 1$ erfordert das Fälschen eines `ML-DSA + WOTS+`-Rings den gleichzeitigen Bruch von Module-LWE/SIS und `SHA-256` innerhalb desselben `300-s`-Fensters, während ein ehrlicher `QCicada`-Anteil `CK_{e+1}` nach einem Speicherleck heilt.
3. **Zwei-Ketten-Finalität und Tresorsolvenz:** Die Umkehr eines `1,0 s` finalisierten Savanna-Blocks verlangt widersprüchliche $\mathbb{G}_2$-Stimmen von $\ge \lfloor \frac{1}{3} W_{\text{total}} \rfloor + 1$ Finalisierer-Stake (`G-FINAL`), und die vorab gesperrte `__uint128_t` Quarter-Kelly-Buchhaltung erzwingt $P(\text{vault shortfall}) = 0$ über `500.000+` Differential- und Monte-Carlo-Fuzz-Läufe.

### 7.2 Verifikationsmatrix der 18 Verträge und Architektur-Evolution (`2017–2026`)

| Prüfbereich | Ausgeführte Suite | Gemessenes Ergebnis |
| :--- | :--- | :--- |
| **Workspace-Sicherheitsscanner** | `gate_scanner.py --require-m8-roots --paradice-prod` | **BESTANDEN** — `1.366+` Dateien geprüft, `0` Befunde; 25-Dateien M8-Archiv intakt |
| **Statisches 18-Verträge-Audit** | `cpp_static_analyzer --profile paradice` (`13` WASM32 + `5` Solidity `0.8.24` EVM) | **BESTANDEN** — `18/18` Verträge, `0` Blocker, `0` WASI-Importe, `0` Floats |
| **Post-Quanten- & Ratchet-Tests** | `cpp/libsp8de_pqc` (`ASan+UBSan`) + `spade_cert_tests` (`63.710 B` WASM) | **BESTANDEN** — `ML-KEM-768/1024`, `X-Wing`, `ML-DSA-65/87`, `WOTS+`, `SP8DE_QRATCHET_V1` |
| **Differential- & EVM-Fuzzing** | `250k` Python + `250k` C++17 + `500k` Monte Carlo + Foundry `forge test` | **BESTANDEN** — `0` Einheits-Rundungsleck; `39/39` Foundry Prague EVM-Tests |
| **Client- & Mobil-Verifizierer** | `20` C++20-Libs + `74.968 B` WASM + `< 2 ms` Zig JNI (`Casino-APK v2.2`) | **BESTANDEN** — `blst` `294,7×`, `nist` `63,6×`, `pqc` `33,1×`, `eval` `12,6×` + 6-Tab Proof Lab |

SP8DE durchlief fünf Entwicklungsstufen entlang realer VM-, Latenz- und Hardwaregrenzen:
- **Gen I (2017–2018 — Cardano-Entwurf zu Ethereum `ERC-20`):** Ursprünglich (`Khronos` PVSS) für Cardano Ouroboros spezifiziert; da Cardano noch keine Smart Contracts besaß, startete das feste `8.888.888.888`-Angebot (`0x05aAaA829Afa407D83315cDED1d45EB16025910c`) als Ethereum `ERC-20`.
- **Gen II–III (2023–2026 — Optische Ströme & Cleanroom-Antelope):** Prototyp der `QCicada`-*La-Fortuna*-Ströme auf klassischem EOSIO (`180 s` LIB war für Echtzeit-Karten zu träge) und eingefrorene 25-Dateien-M8-Referenz (`spade.migr` `1:1` Zero-Mint; `spade.poker` Demo auf `0,CHIP`).
- **Gen IV–V (2026 — Native `1,0 s` Savanna, *Paradice* und `SP8DE_QRATCHET_V1`):** Umzug auf Antelope Spring `1.0.3` Savanna (`0,5-s`-Blöcke, `1,0 s` `BLS12-381`-QC, `$0` Grenz-Gas) mit `qrandom.para`, konstantzeitigem `paradice.app`, `spade.{roul,arcade,bj21}`, brückenfreien `spade.{guard,l1g,htlc}`, `spade.gov` und eigenständigem Post-Quanten-`spade.cert` (`sp8de`-CLI `v2.3.0`, Studio `v0.8.0`, `17` AgentSkills). *(Pre-Cutover-C++-Header bewahren die Konstanten `4,SPX` / `4,QRNG` mit `1:1`-Abbildung auf `4,SPAX` / `4,QRC` sowie die Artefaktnamen `sp8de_{roulette,arcade,blackjack}.wasm` auf `spade.{roul,arcade,bj21}`.)*

### 7.3 Ehrliche Pre-Mainnet-Sicherheitsgrenze (`C-01..C-07`)

Die Code-Abschlüsse **`C-01`** (`rekeyslots` `96 B` `DLEQ`), **`C-02`** (`24h` `rekeygen`-Abkühlzeit + Pro-Batch-P-256-Signaturen), **`C-04`** (`parent_block_id == qc1_block_id` Zwei-Ketten-QC-Bindung) und **`C-05`** (`4.294.000.000` Spin und `4.294.967.289` Roulette Ablehnungsziehung + `buycred`) sind im Repository geschlossen und verifiziert. Die Betriebstore **`C-03`** ($\ge 3$ unabhängige geografische `QCicada`-Betreiber) und **`C-06`** (`15/21` `eosio.prods@active` + `48h` `eosio.msig`) laufen im Testnet-Rollout auf `*.testnet.sp8de.com`. Tor **`C-07` (Unabhängiges Externes Drittpartei-Sicherheitsaudit für Kryptographie und Smart Contracts)** bleibt explizit **`OFFEN — NOCH NICHT ABGESCHLOSSEN` (`OPEN — NOT YET COMPLETED`)** und ist zwingende Vorbedingung vor jedem Mainnet-Wertstart.

---

## 8. Fazit & Literaturverzeichnis

Wir haben ein kryptographisches Ausführungssystem beschrieben, das dort ansetzt, wo Schlüssel tatsächlich entstehen: beim physischen Zufall. Indem SP8DE Entropie in optischem Schrotrausch-Silizium mehrerer Betreiber verankert (`QCicada` + *La Fortuna*), Schlüssel alle wenigen Aktionen über orthogonale Post-Quanten-Familien rotiert (`SP8DE_QRATCHET_V1` auf `spade.cert`), Ausgabenverfassungen ohne Schlüsseleinsicht und ohne verwahrende Brücken direkt auf Ethereum und Bitcoin durchsetzt (`spade.guard`, `spade.l1g`, `spade.htlc`), Betreiber über fest begrenztes Staked Compute (`4,SPAX`) und orakelfreie **nicht übertragbare Prepaid-Nutzungsguthaben** (`4,QRC`) vergütet und sämtliche Zeit-, Solvenz- und Geheimhaltungsinvarianten live in Dealerless-Spielen (*Paradice*) beweist, ersetzt das Protokoll zentrale Zufallsserver, statische Einzelfamilien-Schlüssel und Treuhandbrücken durch ein einziges `1,0-s`-Peer-to-Peer-System.

***Vertraue nicht der Black Box. Verifiziere das Licht.***

### Literaturverzeichnis

1. S. Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System," October 2008.
2. A. Shamir, "How to Share a Secret," *Communications of the ACM*, vol. 22, no. 11, pp. 612–613, 1979.
3. A. Shamir, R. L. Rivest, and L. M. Adleman, "Mental Poker," *MIT Laboratory for Computer Science Technical Memo TM-125*, 1979.
4. P. Feldman, "A Practical Scheme for Non-interactive Verifiable Secret Sharing," *Proc. 28th IEEE Symposium on Foundations of Computer Science (FOCS)*, pp. 427–438, 1987.
5. D. Chaum and T. P. Pedersen, "Wallet Databases with Observers," *Advances in Cryptology — CRYPTO '92*, LNCS 740, pp. 89–105, 1992.
6. M. S. Turan et al., "Recommendation for the Entropy Sources Used for Random Bit Generation," *NIST Special Publication 800-90B*, 2018.
7. National Institute of Standards and Technology, "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions (`SHAKE-256`)," *FIPS PUB 202*, 2015.
8. National Institute of Standards and Technology, "Module-Lattice-Based Key-Encapsulation Mechanism Standard (`ML-KEM`)," *FIPS PUB 203*, 2024.
9. National Institute of Standards and Technology, "Module-Lattice-Based Digital Signature Standard (`ML-DSA`)," *FIPS PUB 204*, 2024.
10. H. de Valence, J. Grigg, G. Tankersley, F. Valsorda, I. Lovecruft, and M. Hamburg, "The `ristretto255` and `decaf448` Groups," *IETF RFC 9496*, 2023.
11. J. Nick, T. Ruffing, and Y. Seurin, "MuSig2: Simple Two-Round Schnorr Multi-Signatures (`BIP-327`)," *Advances in Cryptology — CRYPTO 2021*, LNCS 12825, pp. 189–221, 2021.
12. C. Komlo and I. Goldberg, "Two-Round Threshold Schnorr Signatures with FROST," *IETF RFC 9591*, 2024.

---

### Rechtlicher & Regulatorischer Hinweis

**SP8DE** (`sp8de.com` · `qrng.xyz`) ist dezentrale Open-Source-Protokollsoftware nach dem Recht von England und Wales (Apache-2.0). Dieses Dokument dient ausschließlich der technischen Referenz und stellt weder Finanz-, Anlage-, Rechts- oder Steuerberatung noch ein Angebot zum Kauf oder Verkauf regulierter Finanzinstrumente dar. Natives **`4,SPAX`** *(Pre-Spin-4 C++-Symbol `4,SPX`)* und **`4,QRC`** (**Quanten-Zufallskredite**, *Pre-Spin-4 C++-Symbol `4,QRNG`*) sind reine Netzwerk-Nutzungstoken (`Utility Perimeter` nach UK FCA `PS19/22`); Guthaben auf **`quant.random`** und **`qrandom.para`** arbeiten strikt als kontogebundene **nicht übertragbare Prepaid-Nutzungsguthaben** (`INTERNAL_SCHEDULE`) mit **stabiler Nutzungspreisgestaltung**. Spur-A-Showcases (`spade.poker`) laufen im reinen Demo-Modus (`0,CHIP`).
