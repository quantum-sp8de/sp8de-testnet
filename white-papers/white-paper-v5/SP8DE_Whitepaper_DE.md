# SP8DE: Ein Peer-to-Peer-System für physikalische Zufälligkeit, fortgeschaltete Schlüssel und regelgebundene Ausführung

Forschungsgruppe des SP8DE-Protokolls
sp8de.com · qrng.xyz

---

## Zusammenfassung

Kryptographische Zahlungssysteme haben vertrauenswürdige Dritte bei der Verbuchung von Eigentum überflüssig gemacht, stützen sich jedoch bei den geheimen Zufallszahlen hinter jedem Schlüssel, jeder Signatur und jedem Zustandsübergang weiterhin auf angreifbare Grundlagen. Softwarebasierte Zufallszahlengeneratoren bestehen statistische Testreihen mühelos, bleiben aber für jeden, der ihren Startwert kennt, vollständig berechenbar. Statische Schlüssel, die auf einem einzigen mathematischen Problem beruhen, sind langfristig durch Quantencomputer oder einen einzelnen Durchbruch in der Kryptoanalyse gefährdet. Zugleich verwandeln autonome Programme und treuhänderische Cross-Chain-Brücken, die geheime Schlüssel im Arbeitsspeicher halten, ein einziges Speicherleck in einen unwiderruflichen Totalverlust. Wir stellen ein Peer-to-Peer-Ausführungsprotokoll vor, in dem geprüfte optische Schrotrauschmodule unabhängiger Betreiber ein Hauptbuch mit Ein-Sekunden-Finalität fortlaufend mit abbruchsicherer Quantenzufälligkeit versorgen. Diese physikalische Entropie speist kurzlebige Post-Quanten-Schlüsselringe aus mathematisch unabhängigen Verfahrensfamilien, die sich automatisch fortschalten und weltweit binnen einer Sekunde sperren lassen. Eng begrenzte Sitzungsschlüssel und On-Chain-Ausgabenregeln unterzeichnen Transaktionen direkt auf nativen Konten externer Layer-1-Blockchains ohne verwahrende Brücken, während Echtgeldspiele ohne zentralen Kartengeber unmittelbar auf dem Protokoll laufen und Unvorhersehbarkeit, Geheimhaltung sowie Zahlungsfähigkeit unter realen wirtschaftlichen Anreizen fortlaufend überprüfen.

---

## 1. Einleitung

Elektronisches Peer-to-Peer-Bargeld hat gezeigt, dass digitale Signaturen und dezentraler Konsens Finanzintermediäre ersetzen können [1]. Doch jede digitale Signatur, jeder Schlüsselaustausch, jeder Zufalls-Beacon und jeder Blendfaktor in Zero-Knowledge-Beweisen hängt von einer tieferliegenden Frage unterhalb des Hauptbuchs ab: Woher stammen geheime Zufallszahlen, wie lange bleiben daraus abgeleitete Schlüssel sicher, und wie kann Software im Auftrag eines Nutzers handeln, ohne unbeschränkte Hauptschlüssel im Speicher zu halten?

In der Praxis kehrt das Vertrauen in eine dritte Partei — oder ein einzelner katastrophaler Ausfallpunkt — in heutigen digitalen Systemen an drei Stellen unbemerkt zurück:

1. **Deterministischer Ursprung.** Computer sind deterministische Zustandsautomaten. Ein softwarebasierter Pseudozufallszahlengenerator (`PRNG`) wie `AES-256-CTR` oder `ChaCha20` besteht sämtliche Standardtests statistischer Prüfreihen mit gleichverteilten $p$-Werten und bleibt dennoch zu `100 %` vorhersehbar für jeden, der den `32-Byte`-Startwert besitzt. Ersetzt man einen lokalen `PRNG` durch eine Verifiable Random Function (`VRF`) eines einzelnen Betreibers, beweist dies lediglich, dass die Ausgabe zu einem festen öffentlichen Schlüssel passt: Wer den geheimen Schlüssel im Serverspeicher hält, kann Ergebnisse vor der Transaktionsreihenfolge vorausberechnen oder ungünstige Antworten schlicht zurückhalten. Ebenso erlauben einfache Block-Hash-Zufallsquellen Validatoren, unrentable Blöcke zu verwerfen, während naive Mehrparteien-Commit-Reveal-Verfahren dem letzten Teilnehmer gestatten, die Runde abzubrechen, sobald das Aufdecken einen Verlust bedeutet.
2. **Verwundbarkeit statischer Schlüssel.** Herkömmliche Public-Key-Infrastrukturen (`PKI`) und Blockchain-Konten erzeugen ein Schlüsselpaar einmalig und nutzen es jahrelang auf einer einzigen klassischen Kurve (`secp256k1`, `NIST P-256` oder `X25519`). Ein Angreifer, der verschlüsselten Datenverkehr heute mitschneidet, kann Chiffretexte archivieren und nachträglich entschlüsseln, sobald leistungsfähige Quantencomputer verfügbar sind (*„Jetzt aufzeichnen, später entschlüsseln“*, `Harvest-Now-Decrypt-Later`). Ein pauschaler Wechsel des gesamten Netzwerks auf ein einziges Post-Quanten-Gitterverfahren schafft jedoch eine gefährliche Monokultur: Ein einziger algebraischer Fortschritt würde sämtliche Konten gleichzeitig kompromittieren.
3. **Schlüsselverwahrung nach dem Alles-oder-nichts-Prinzip.** Sobald interaktive Anwendungen, autonome Agenten oder kettenübergreifende Dienste in hoher Frequenz signieren müssen, erzwingen gängige Architekturen einen unsicheren Kompromiss. Entweder muss der Nutzer unentwegt manuelle Wallet-Bestätigungen anklicken — was Echtzeitanwendungen unbrauchbar macht —, oder Anwendungen erhalten rohe Privatschlüssel im Arbeitsspeicher und bündeln Kundengelder in treuhänderischen Cross-Chain-Brücken. Ein einziger Prompt-Injection-Angriff, ein Speicherfehler oder ein Brückenbruch reicht dann aus, um das gesamte Guthaben abzuräumen.

Erforderlich ist daher ein kryptographisches Ausführungssystem, das von der Wurzel der Geheimhaltung her aufgebaut ist. Physikalische Entropie muss von unabhängigen Hardwarebetreibern unter laufender Qualitätskontrolle eingespeist werden; Schlüssel müssen als kurzlebige Ringe unabhängiger Verfahrensfamilien statt als starre Einzelziele arbeiten; Blöcke müssen binnen einer Sekunde ohne Gas-Auktionen endgültig werden; Software muss über eng begrenzte Vollmachten ohne verwahrende Brücken agieren; und jede Sicherheitsgarantie muss sich im offenen Betrieb unter realen Einsätzen sekündlich bewähren.

---

## 2. Physikalische Zufälligkeit ohne Vertrauen in einen einzelnen Generator

Da deterministische Software keine echte Unvorhersehbarkeit erzeugen kann, muss Entropie aus einem physikalischen Quantenprozess in das Hauptbuch gelangen, der sich nicht im Voraus simulieren lässt — und zwar so, dass niemals einem einzelnen Betreiber oder Chiphersteller allein vertraut werden muss.

### 2.1 Quantenoptisches Schrotrauschen und Echtheitsnachweis im Silizium

Physikalische Photonikmodule (`QCicada`) beleuchten einen Photodiodenübergang im Bereich des optischen Schrotrauschens, in dem einzelne Photonenankünfte einer Poisson-Statistik gemäß der Bornschen Regel der Quantenmechanik folgen:

$$P(i) = \left|\langle \phi_i \mid \psi \rangle\right|^{2}$$

Jedes Modul verbindet seine optische Messstrecke mit einem werkseitig in einmalig programmierbarem (`OTP`) Silizium versiegelten privaten Schlüssel der Kurve **NIST P-256** (`secp256r1`). Dieser Schlüssel lässt sich physisch nicht aus dem Chip auslesen und ist ausschließlich dafür verdrahtet, rohe optische Messpakete zu signieren (`entropy_liveness_only`). Er besitzt keinerlei Berechtigung, Konten wiederherzustellen oder Token zu übertragen.

Um einen öffentlichen Zufallsgenerator On-Chain anzumelden (`qrandom.para`), hinterlegt ein Betreiber eine einziehbare Sicherheitsleistung (`100.000 SPAX`) und weist die Echtheit der Hardware nach, ohne jemals einen privaten Schlüssel preiszugeben. Geprüft werden ein Hardwarezertifikat (oder ein Nachweis im Werks-Merkle-Baum), ein frisches, vom Modul selbst signiertes Quantendatenpaket — das dauerhaft gegen Wiederholungsangriffe protokolliert wird — sowie eine gegenseitige Bindungssignatur zu einem lokalen Enklavenschlüssel des Hostservers. Das Geräteregister erlaubt ausschließlich Neueinträge: Ein fehlerhaftes Modul lässt sich nicht löschen und mit bereinigter Historie neu registrieren, und ein Wechsel des Host-Enklavenschlüssels unterliegt einer verbindlichen Sperrfrist von `24 Stunden`.

### 2.2 Deterministische vierstufige Qualitäts- und Gesundheitsprüfung

Bestandene statistische Testreihen können für sich genommen niemals beweisen, dass ein Zahlenstrom quantenphysikalischen Ursprungs ist, denn ein verschlüsselter Zähler besteht exakt dieselben Tests. Die laufende statistische Prüfung erfüllt in SP8DE eine andere, unverzichtbare Ingenieursaufgabe: **gealterte Optik, festsitzende Bits, thermische Drift und wiederholte Datenpakete in Echtzeit zu erkennen.** Jedes eingereichte Paket durchläuft vier deterministische Prüfstufen:

1. **Kautions- und Signaturprüfung.** Prüft eine aktive Sicherheitsleistung mindestens in Höhe der Pflichtkaution sowie eine kanonische `P-256`-Signatur mit kleinem $S$-Wert.
2. **Reihenfolge- und Duplikatsprüfung.** Erzwingt streng aufsteigende Paketnummern in Verbindung mit einem Ringpuffer und einem Bloom-Filter zur Abwehr wiederholter Pakete.
3. **Laufende Prüfung nach NIST SP 800-90B.** Führt den Wiederholungstest (`RCT`), den adaptiven Anteiligkeitstest (`APT`), die Shannon-Byte-Entropie ($H_1 \ge 7{,}90$ Bit/Byte) und eine konservative Schätzung der Minimalentropie ($H_\infty \ge 0{,}75$ Bit/Bit) direkt beim Eingang aus [6].
4. **Gleitende Bewertung nach NIST SP 800-22 mit Hysterese.** Bewertet rollierende Datenfenster in Basispunkten (`0` bis `10.000 bps`). Fällt ein Generator unter `8.000 bps` oder meldet er einen Hardwarefehler, wird er sofort unter Quarantäne gestellt (`quality_eff = 0`) und von Ziehungen sowie Epochenvergütungen ausgeschlossen. Die Rückkehr in den aktiven Dienst setzt mindestens `9.000 bps` über drei aufeinanderfolgende Epochen voraus. Lokale Dienste halten einen mehrtägigen Vorrat vorab geprüfter Quantenwörter auf Festplatte bereit und verbieten jeden Rückgriff auf Software-Zufallsgeneratoren des Betriebssystems.

### 2.3 Mehrstrom-Mischung (*La Fortuna*), Schwellenwert-Absicherung und Verwerfungsziehung ohne Modulo-Verzerrung

Selbst echte Quantenhardware könnte im entscheidenden Augenblick vom Netz getrennt oder auf dem internen Bus ihres Hostrechners mitgelesen werden. Um Einzelbetreiber-Einfluss und nachträgliche Abbrüche auszuschließen, kombiniert das Auswahlwerk (**La Fortuna**) mehrere unabhängige Quellen, sichert hochwertige Ziehungen über Schwellenwertanteile ab und beseitigt Teilungsreste bei der Bereichsabbildung:

![Abbildung 1 — Pipeline der physikalischen Photonenentropie: Unabhängige Schrotrauschmodule durchlaufen vier deterministische Prüfstufen, werden über La Fortuna mit Feldman-VSS-Absicherung gemischt und über eine exakte Verwerfungsgrenze verzerrungsfrei abgebildet.](assets/fig_canon_01_entropy_pipeline_de.svg)

- **Mischung fünf unabhängiger Ströme:** Für Ziehungen innerhalb eines einzelnen Blocks entnimmt der Vertrag fünf ungenutzte Hardwarewörter aus getrennten Strömen, führt deren `SHA-256`-Digests modulo $2^{256}$ zu einem gemeinsamen Quantendigest $H_{\text{quantum}}$ zusammen und verknüpft die Ziehung mit Blockhöhe $B_{\text{num}}$, Blockpräfix $B_{\text{prefix}}$, aufrufendem Konto $A_{\text{payer}}$, Mikrosekunden-Zeitstempel $T_{\mu\text{s}}$ und einer eindeutigen ASCII-Zweckkennung:

$$N_{\text{win}} = \operatorname{SHA256}\!\Big(\operatorname{LE32}(B_{\text{num}}) \parallel \operatorname{LE32}(B_{\text{prefix}}) \parallel \operatorname{LE64}(A_{\text{payer}}) \parallel \operatorname{LE64}(T_{\mu\text{s}}) \parallel H_{\text{quantum}}\Big)$$

- **Abbruchsichere Schwellenwert-Beacons:** Für hohe Einsätze und die Fortschaltung von Schlüsselringen legt jeder beteiligte Generator vorab einen geheimen Skalar $a_0 \in [1, \ell - 1]$ über der Gruppe Ristretto255 primer Ordnung fest und veröffentlicht $(t, n)$-Polynomverpflichtungen $C_k = a_k \cdot G$ nach Feldmans Verifiable Secret Sharing (`VSS`) samt verschlüsselten Wächteranteilen [2, 4]. Verweigert ein Betreiber nach Einsicht fremder Eingaben die Offenlegung, rekonstruieren beliebige $t$ Wächter den vorab festgelegten Skalar $a_0$ eindeutig per Lagrange-Interpolation in $\mathbb{Z}_\ell$:

$$a_0 = \sum_{j=1}^{t} y_{i_j} \prod_{m \ne j} \frac{-i_m}{i_j - i_m} \pmod{\ell}, \qquad a_0 \cdot G = C_0$$

  Die Runde wird nahtlos mit exakt jenem Wert abgeschlossen, der vor Annahme der Einsätze feststand, und die Kaution des säumigen Betreibers wird eingezogen.
- **Exakte Verwerfungsgrenze (Null Modulo-Verzerrung):** Bildet man eine gleichverteilte `32-Bit`-Zahl $u \in [0, 2^{32}-1]$ mittels einfacher Restbildung (`u % M`) auf $\{0, \dots, M-1\}$ ab, werden kleinere Ergebnisse bevorzugt, sobald $M$ kein Teiler von $2^{32}$ ist. *La Fortuna* erzwingt daher die exakte Vielfachgrenze:

$$L_M = \left\lfloor \frac{2^{32}}{M} \right\rfloor \cdot M$$

  Jeder Wert $u \ge L_M$ wird verworfen und deterministisch über domänengetrenntes `SHA256-CTR` neu gezogen. Beim europäischen Roulette mit einer Null ($M = 37$) verwirft $L_{37} = 4.294.967.289$ lediglich die obersten $7$ Zahlen (`4.294.967.289..4.294.967.295`), sodass jedes der `37` Fächer exakt `116.080.197` gleichwahrscheinliche Trefferlose erhält. Auf einem Millionenraster ($M = 10^6$) garantiert $L_{10^6} = 4.294.000.000$ identische Wahrscheinlichkeiten über den gesamten Wertebereich.

---

## 3. Schlüssel als fortlaufender mehrfamiliärer Prozess

Ein kryptographischer Schlüssel ist im Kern eine geheime Zufallszahl, die über die Zeit hinweg aufbewahrt wird. Sobald ein Hauptbuch über kontinuierliche physikalische Entropie und Ein-Sekunden-Finalität verfügt, muss langfristige Autorität nicht mehr auf einem einzelnen unbeweglichen Schlüssel ruhen.

### 3.1 Überwindung kryptographischer Monokultur

SP8DE bildet langfristige Identitäten von Konten und Zertifizierungsstellen als **mehrfamiliären Schlüsselring** (`SP8DE_QRATCHET_V1`) ab, der On-Chain durch den Vertrag `spade.cert` geprüft wird. Statt die Sicherheit allein auf elliptische Kurven zu stützen — oder alles einer einzigen Gitterkonstruktion anzuvertrauen — bündelt jeder Ring $n \in [2, 5]$ aktive Schlüsselplätze hinter einer einzigen sortierten `32-Byte`-Merkle-Wurzel (typischerweise `2-aus-3` für Nutzerkonten und `3-aus-5` für institutionelle Tresore). Jede Autorisierung muss den Schwellenwert $k \in [2, n]$ über **mindestens zwei mathematisch unabhängige Signaturfamilien** hinweg erfüllen:

1. **Hardware-gestützte elliptische Kurve (`NIST P-256`):** Nicht exportierbare Signaturen aus Sicherheitschips oder lokalen Hardware-Enklaven mit bewährter klassischer Sicherheit und schneller Gerätebindung.
2. **Post-Quanten-Signaturen auf Modulgittern (`NIST FIPS 204 ML-DSA-65 / ML-DSA-87`):** Standardisierte Gittersignaturen über dem Modul $q = 8.380.417$ mit expliziter Protokollkontextbindung, resistent gegen Quantenangriffe unter den Annahmen Module-LWE und Module-SIS [9].
3. **Rein hashbasierte Einmalsignaturen (`SHA-256 WOTS+`):** Winternitz-Einmalsignaturen ($w = 16, n = 32, \text{len} = 67$), deren Sicherheit ausschließlich auf der Urbild- und Zweiturbildresistenz von `SHA-256` beruht — gänzlich ohne Annahmen über elliptische Kurven oder algebraische Gitter.

Für den vertraulichen Schlüsseltransport und die Übermittlung von Startwerten gegen nachträgliche Entschlüsselung aufgezeichneter Daten kombiniert das Protokoll **NIST FIPS 203 `ML-KEM-768` / `ML-KEM-1024`** mit der hybriden Schlüsselkapselung **`X-Wing`** (`X25519 + ML-KEM-768`, verknüpft über `SHA3-256`). Die Vertraulichkeit bleibt gewahrt, solange entweder das klassische Diffie–Hellman-Problem oder Module-LWE schwer lösbar ist [8].

### 3.2 Kontinuierliche photonische Schlüssel-Fortschaltung und Entwertung einmaliger Blätter

Wird ein statischer Schlüssel kompromittiert, steht das Konto auf unbestimmte Zeit offen; ein fortgeschalteter Schlüsselring begrenzt das Gefährdungsfenster auf wenige Minuten und stellt die Geheimhaltung selbsttätig wieder her. Alle $5$ Aktionen oder alle $300\text{ s}$ (innerhalb der Protokollgrenzen konfigurierbar) wechselt der Ring von Epoche $e$ zu Epoche $e + 1$, indem der aktuelle Kettenschlüssel $CK_e$ über FIPS 202 `SHAKE-256` mit frischer physikalischer Entropie $Q_{\text{mix}} = \bigoplus_{i=1}^{m} q_i$ aus $m \ge 2$ unabhängigen optischen Modulen gemischt wird [7]:

$$CK_{e+1} \parallel s_0 \parallel \dots \parallel s_{n-1} = \operatorname{SHAKE256}\!\Big(\texttt{"SP8DE\_QRATCHET\_V1"} \parallel CK_e \parallel Q_{\text{mix}} \parallel \operatorname{LE64}(e+1)\Big)$$

![Abbildung 2 — Kontinuierliche photonische Schlüssel-Fortschaltung: Jede Epoche verankert 2 bis 5 Schlüsselplätze verschiedener Familien hinter einer 32-Byte-Merkle-Wurzel, zählt WOTS+-Blattindizes streng monoton hoch und stellt die Geheimhaltung über unabhängige optische Ströme wieder her.](assets/fig_canon_02_qrng_ratchet_de.svg)

Da ein einmaliger `WOTS+`-Schlüssel niemals zwei verschiedene Nachrichten signieren darf, führt `spade.cert` On-Chain einen streng monoton wachsenden Zähler `wots_next_index`, der verbrauchte Hash-Blätter endgültig entwertet. Wird während einer laufenden Epoche ein Einbruch auf dem Host erkannt, sperrt eine Notfallsperre (`emergfreeze`) den gesamten Ring weltweit innerhalb von `1,0 s`.

### 3.3 Haftungsgebundene PKI, Ein-Sekunden-Widerruf und zeitgebundene Beglaubigung

Klassische X.509-Zertifizierungsstellen leiden unter zwei grundlegenden Schwächen: Widerrufslisten (`CRL` und `OCSP`) werden stundenlang zwischengespeichert — wobei nicht erreichbare Widerrufsserver im Zweifel oft als gültig behandelt werden —, und die ausstellende Stelle trägt bei Fehlzertifizierungen keinerlei automatische finanzielle Haftung. Auf Basis von `spade.cert` hinterlegen institutionelle Zertifizierungsstellen eine einziehbare Kaution (`>= 100.000 SPAX`), verankern bis zu $2^{32}$ (`4,29 Milliarden`) Einzelzertifikate unter einer einzigen `32-Byte`-Merkle-Wurzel der Tiefe `32`, koppeln Server-Enklaven oder autonome Dienste an verbindliche Ausgabengrenzen und widerrufen kompromittierte Zertifikate weltweit in `1,0 s`. Software-Builds und Prüfprotokolle lassen sich zudem in engen physikalischen Zeitfenstern `[t_beacon, t_finality]` zwischen einem unvorhersehbaren vorangegangenen Quanten-Beacon und einem unumkehrbaren Block beglaubigen. Nachgewiesene Fehlzertifizierungen führen zum automatischen Kautionsabzug mit `100 %` vorrangiger Geschädigtenentschädigung.

---

## 4. Konsenstakt und deterministische Ausführung

Ursprünglich im Jahr 2017 für Cardano entworfen und mangels damaliger Cardano-Smart-Contracts zunächst als `ERC-20`-Token auf Ethereum ausgegeben, wechselte SP8DE auf eine eigene Layer-1-Konsensmaschine, nachdem Praxistests gezeigt hatten, dass weder Chains mit `12-Sekunden`-Blöcken und Gas-Auktionen noch Netzwerke mit mehrminütiger Finalität kontinuierliche optische Datenströme, Post-Quanten-Schlüsselwechsel alle fünf Aktionen oder interaktive Mehrparteien-Kartenprotokolle tragen können.

SP8DE arbeitet auf dem Konsensprotokoll **Antelope Spring Savanna** mit drei tragenden Eigenschaften:

- **Halbsekunden-Blöcke und zweistufige (`2-Block`-) `BLS12-381`-Finalität in `1,0 s`:** Blöcke entstehen alle `0,5 s` auf einer einheitlichen Layer-1-Kette. Aktive Finalisierer registrieren öffentliche `48-Byte`-Schlüssel in $\mathbb{G}_1$ samt Besitznachweis nach RFC 9380 (zum Ausschluss kompensierender Fremdschlüssel) und signieren Block-Digests in $\mathbb{G}_2$. Erreicht das Stimmgewicht das Quorum $W_{\text{thresh}} = \lfloor \frac{2}{3} W_{\text{total}} \rfloor + 1$, werden die Signaturen zu einem kompakten Quorum-Zertifikat zusammengefasst, das mit einer einzigen bilinearen Paarungsprüfung verifiziert wird:

$$e\!\left(\text{PK}_{\text{agg}},\; H_{\mathbb{G}_2}(D_h)\right) \cdot e\!\left(-G_1,\; \sigma_{\text{agg}}\right) = 1_{\mathbb{G}_T}$$

  Ein Block $B_h$ wird mit Block $B_{h+2}$ (`2 × 0,5 s = 1,0 s`) endgültig unumkehrbar, sobald zwei unmittelbar aufeinanderfolgende Blöcke ($B_h$ und sein direkter Nachfolger $B_{h+1}$ mit `parent_block_id == qc1_block_id`) jeweils ein Quorum-Zertifikat (`QC_1`, `QC_2`) erhalten: Das erste Zertifikat bestätigt die Zweidrittel-Annahme, das zweite sperrt das Validatoren-Quorum unwiderruflich auf diesen Zweig.
- **Rückgewinnbare Rechenbandbreite statt Gas-Auktionen:** Anstatt für jede Aktion unberechenbare Gas-Gebühren zu versteigern, hinterlegen Teilnehmer `SPAX`, um sich laufend regenerierende Kontingente für Speicher, Rechenzeit und Netzwerkbandbreite (`RAM`, `CPU`, `NET`) zu reservieren. Die Kapazität erneuert sich fortlaufend, während die hinterlegte Summe beim Freigeben vollständig erhalten bleibt — hochfrequente Beweise und Schlüsselwechsel verursachen damit `$0` Grenzkosten pro Aktion.
- **Exakter Ganzzahl-Determinismus:** Sämtliche Berechnungen in den Verträgen — Kurven- und Gitterprüfungen, Gebührenverteilung, Verwerfungsziehung und Solvenzkontrollen — laufen ausschließlich in exakter Ganzzahlarithmetik (`int64` / `128-bit`) ohne jede Gleitkommaoperation, wodurch plattformbedingte Rundungsabweichungen ausgeschlossen sind.

---

## 5. Berechtigungstrennung und Abwicklung ohne Brücken

Der Verzicht auf vertrauenswürdige Vermittler verliert seinen Wert, wenn die tägliche Nutzung Teilnehmer dazu zwingt, ihren Hauptschlüssel einem Browser, einem Bot oder einer verwahrenden Brücke anzuvertrauen.

### 5.1 Dreistufige Schlüsselverwahrung ohne Kontoverlustrisiko

Jedes Konto trennt seinen dauerhaften, menschenlesbaren Kontonamen von drei strikt gegeneinander abgeschirmten kryptographischen Vollmachten:

1. **Kalter Wiederherstellungsschlüssel (`@owner`):** Ruht offline auf einer Hardware-Wallet oder als bijektive, aus Quantenentropie erzeugte 24-Wörter-BIP-39-Sicherung. Nur dieser Schlüssel darf Kontoberechtigungen ändern (`updateauth`) und den einseitigen Notausstieg auf externen Layer-1-Chains auslösen; er wird niemals mit laufenden Sitzungen verbunden.
2. **Operativer `@active`-Schlüssel und zweckgebundene `@spade.play`-Sitzungsschlüssel:** Lokale, hardwaregeschützte `P-256`-Schlüssel mit begrenzter Gültigkeitsdauer (`TTL <= 7.200 s`), die ausschließlich für eng definierte Einzelaktionen zugelassen sind — etwa Spielzüge, Mischbeweise oder Entropieeinreichungen. Ein solcher Sitzungsschlüssel signiert geräuschlos ohne Wallet-Popups, besitzt jedoch **keinerlei** Berechtigung, Token zu versenden, Tresorliquidität abzuheben oder Zugriffsrechte zu ändern.
3. **Versiegelter Modulschlüssel (`entropy_liveness_only`):** Dauerhaft im `QCicada`-Silizium verankert und allein zur Signatur optischer Messpakete fähig. Da die Reputation eines Geräts an den Kontonamen statt an einen starren Serverschlüssel gebunden ist, kann ein Betreiber einen kompromittierten Hostschlüssel binnen `1,0 s` austauschen, ohne die Betriebshistorie des Moduls zu verlieren.

### 5.2 Schlüsselabschirmung für KI-Agenten und textfreie Binärnachrichten

Autonome Handels- und Spielagenten verarbeiten laufend externe Zustandsdaten, in denen Freitextfelder versteckte Prompt-Injection-Befehle transportieren können. SP8DE setzt daher strikte **Schlüsselabschirmung (`Zero-Key-Visibility`)** durch: Geheime Schlüssel gelangen niemals in Sprachmodell-Prompts, Befehlszeilenargumente, Protokolldateien oder den Arbeitsspeicher der Strategie. Agentenprozesse lesen binäre Zustandsnachrichten, die ausschließlich aus Zahlenwerten, Aufzählungstypen und festen Hashes bestehen (`0` Textfelder, gesichert durch CRC32C-Prüfsummen), und geben lediglich unsignierte numerische Aktionsabsichten zurück. Eine lokale Enklave signiert erst dann, wenn eine On-Chain-Ausgabenfirewall (`spade.guard`) Einzeltransaktionslimits, rollierende `24-Stunden`-Budgets, per Merkle-Baum geprüfte Empfängerlisten, das Verbot unbegrenzter Token-Freigaben sowie den `1,0-s`-Notausschalter (`pauseagent`) bestätigt hat.

### 5.3 Direkte Abwicklung auf nativen Layer-1-Blockchains ohne Brücken

Treuhänderische Cross-Chain-Brücken werden regelmäßig Ziel neunstelliger Diebstähle, weil sie Kundeneinlagen in zentralen Wrapped-Token-Verträgen bündeln. SP8DE hält **null verwahrte Kundeneinlagen in Brücken**. Stattdessen unterzeichnet das `1,0-s`-Savanna-Finalitätsquorum als prüfbarer Mitunterzeichner nutzereigene Konten, die nativ auf ihren jeweiligen Heimat-Blockchains verbleiben:

![Abbildung 3 — Dreistufige Berechtigungstrennung und brückenfreie Abwicklung: Kalte Wiederherstellung bleibt offline, Agenten passieren eine On-Chain-Ausgabenfirewall, und native Ethereum- sowie Bitcoin-Tresore behalten einseitige L1-Ausstiegswege.](assets/fig_canon_03_custody_settlement_de.svg)

- **Native Ethereum-Smart-Accounts:** Ein `ERC-4337`-Konto prüft direkt in der Ethereum Virtual Machine sowohl eine `P-256`-Hardware-Enklavensignatur (`EIP-7951`) als auch ein `288 Byte` großes zweistufiges `BLS12-381`-Finalitätszertifikat von Savanna (`EIP-2537`). Ein bedingungsloser `30-Tage`-Zeitschloss-Ausstieg auf Ethereum selbst erlaubt dem kalten `@owner`-Schlüssel jederzeit die einseitige Rückholung von `100 %` aller nativen ETH- und ERC-20-Bestände — selbst wenn SP8DE dauerhaft stillstünde.
- **Native Bitcoin- und Litecoin-Taproot-Tresore:** `BIP-341`-Taproot-Tresore verbinden Zwei-Nonce-`BIP-327`-`MuSig2` ($\nu = 2$, zum Schutz gegen parallele `ROS`-Fälschungsangriffe [11]) mit kautionsgesicherten `RFC 9591` `FROST`-Schwellenwertwächtern (`spade.l1g`, Mindestkaution `50.000 SPAX` [12]). Die Freigabe einer Wächterkaution erfordert `35 Tage` Wartezeit — strikt länger als das einseitige `OP_CSV`-Wiederherstellungsfenster von `4.320` Bitcoin-Blöcken (`17.280` Litecoin-Blöcken) — und jede unbefugte Mitsignatur erzeugt einen öffentlich prüfbaren `BIP-340`-Betrugsnachweis, der die Kaution des Wächters einzieht.
- **Gebührenfreie atomare Tauschgeschäfte:** Direkte kettenübergreifende Tauschgeschäfte (`spade.htlc`) werden Peer-to-Peer über `SHA-256`-Hashsperren oder Schnorr-Adaptersignaturen ($t \cdot G = T$) zu einer dauerhaft auf `0 bps` festgelegten Protokollgebühr mit sicheren Ablaufabständen abgewickelt.

---

## 6. Wirtschaftliche Anreize und vorrangiger Geschädigtenschutz

In einem dezentralen Netzwerk ohne Gerichte oder Treuhänder handeln Hardwarebetreiber, Validatoren, Zertifizierungsstellen und Schwellenwertwächter genau dann dauerhaft ehrlich, wenn verlässlicher Betrieb wirtschaftlich stets lohnender ist als Betrug.

### 6.1 Fest begrenztes Sicherheitskapital und orakelfreie Nutzungsguthaben

Damit laufende kryptographische Operationen unabhängig von Kursschwankungen und angreifbaren externen US-Dollar-Preisfeeds bleiben, trennt SP8DE das Sicherheitskapital des Netzwerks strikt von der Verrechnungseinheit für Zufallsziehungen:

- **Kapital- und Sicherheitsgut mit fester Obergrenze (`SPAX`):** Das Gesamtangebot ist dauerhaft auf `8.888.888.888` Einheiten begrenzt. Über `15.000` bestehende Inhaber des Ethereum-`ERC-20`-Tokens migrieren im Verhältnis `1:1` über einen vorab vollständig gedeckten Keccak-256-Merkle-Treuhandvertrag (`spade.migr`), der keinerlei Berechtigung zur Nachprägung (`issue`) besitzt:

$$\text{Claimed}_{\text{SPAX}} + \text{Balance}(\texttt{spade.migr}) = S_{\text{snapshot}}$$

  Hinterlegte `SPAX` stellen regenerierende Rechenbandbreite bereit und decken einziehbare Sicherheitsleistungen für optische Generatoren, Zertifizierungsstellen, Taproot-Wächter, Governance-Antragsteller und getrennte Liquiditätstresore.
- **Nicht übertragbare Prepaid-Nutzungsguthaben (`QRC`):** Zufallsziehungen auf `quant.random` und `qrandom.para` werden in **Quanten-Zufallsguthaben (`QRC`)** abgerechnet, die strikt als kontogebundene **nicht übertragbare Prepaid-Nutzungsguthaben** mit **stabiler Nutzungspreisgestaltung** ausgestaltet sind (interner Gebührenplan, keinerlei Übertragungsfunktion zwischen Konten und atomare Entwertung beim Abruf).

### 6.2 Werterhaltende Gebührenverteilung, vorrangige Entschädigung und Governance

Am Ende jeder Epoche werden die vereinnahmten Nutzungsgebühren in exakter `128-bit`-Ganzzahlarithmetik nach einem vollständig werterhaltenden Schlüssel über `10.000 bps` (`100 %`) verteilt:

- **`40 %` (`4.000 bps`) an aktive optische Generatoren:** Anteilig nach akzeptiertem Entropievolumen, gewichtet mit der laufenden NIST-Qualitätsbewertung ($\text{accepted}_i \times \text{quality\_eff}_i$).
- **`30 %` (`3.000 bps`) an aktive Finalisierungs-Validatoren:** Anteilig nach mitfinalisierten Blöcken.
- **`20 %` (`2.000 bps`) zur dauerhaften Angebotsverknappung:** Bestehend aus `10 %` (`1.000 bps`) sofortiger Vernichtung zuzüglich der Hälfte des `20-%`-Bruttoanteils der Protokollkasse, die nach Mechanismus C dauerhaft stillgelegt wird.
- **`10 %` (`1.000 bps`) für den laufenden Protokollbetrieb:** Verbleiben in der Protokollkasse (einschließlich unteilbarer Ganzzahlreste, sodass jede kleinste Einheit exakt erhalten bleibt).

Begeht ein kautionspflichtiger Teilnehmer — Generator, Zertifizierungsstelle, Taproot-Wächter oder Spielplatz — einen nachweisbaren Protokollverstoß, greift die **`100-%`-vorrangige Geschädigtenentschädigung**: Zunächst wird der belegte unmittelbare Schaden betroffener Gegenparteien $\min(B_{\text{bond}}, L_{\text{victim}})$ vollständig ersetzt, bevor ein verbleibender Kautionsrest im Verhältnis `50 %` Protokollkasse, `30 %` dauerhafte Vernichtung und `20 %` Meldeprämie aufgeteilt wird.

Vertragsaktualisierungen unterliegen einer doppelten Rechenschaftspflicht. Die `21` gewählten Blockproduzenten können Codeänderungen nur mit einer `15/21`-Mehrheit und einer verbindlichen Mindestwartezeit von `>= 48 Stunden` (`eosio.msig`) aktivieren, sodass jedem Nutzer vor Inkrafttreten ein garantiertes Ausstiegsfenster bleibt. Parallel dazu erfordern stimmgewichtete Abstimmungen (`spade.gov`) `5 %` Beteiligung und `60 %` Zustimmung bei Standardparametern (`10 %` Beteiligung und `66,67 %` Zustimmung bei Verfassungsregeln), wobei eingesetzte Stimmanteile bis zum Abstimmungsende zuzüglich `72 Stunden` gesperrt bleiben, um mehrfaches Abstimmen über Kontengrenzen hinweg zu verhindern.

---

## 7. Vertraulichkeit und Schutz vor Nachverfolgung durch Chiphersteller

Physische Hardware birgt ein subtiles Datenschutzrisiko: Ein Chiphersteller oder Händler weiß, welche Seriennummer an welchen Käufer ausgeliefert wurde. Würden private Runden oder Unternehmensinstallationen ihre Werksseriennummern offen auf der Blockchain veröffentlichen, könnte der Hersteller private Netzwerke rekonstruieren und gezielt einzelne Rechner angreifen.

### 7.1 Vier souveräne Pool-Modi und Unverknüpfbarkeit

Anstatt alle Anwendungen in einen einzigen Zufallspool zu zwingen, lässt SP8DE jede Anwendung und jeden Tisch zwischen vier Entropierichtlinien wählen (`EntropyPoolMode 0..3`):

- **Modus 0 (Öffentlicher Reputationspool):** Bezieht Zufall ausschließlich von kautionsgesicherten öffentlichen Generatoren (`>= 100.000 SPAX` Kaution und `>= 9.500 bps` NIST-Gesundheitswert) — ausgelegt für offene Märkte unter Fremden.
- **Modus 1 (Eigene lokale Module des Veranstalters):** Bindet `1` bis `16` lokale Enklavenschlüssel, die ein Veranstalter über private Räume hinweg wiederverwenden kann, ohne für jeden Tisch gesonderte öffentliche Kautionen zu hinterlegen.
- **Modus 2 (Gesalzener privater $k$-aus-$m$-Kreis):** Mischt Beiträge aus $k$ von $m$ Mitgliedsgeräten, die über gesalzene Enklaven-Hashes $C_i = \operatorname{SHA256}(\text{domain} \parallel \text{salt}_T \parallel PK_{\text{enclave},i})$ registriert werden. Da Werksseriennummern und Chipschlüssel niemals On-Chain erscheinen, kann selbst der Hardwarehersteller ein ausgeliefertes Modul keinem privaten Kreis zuordnen.
- **Modus 3 (Hybride Kombination aus öffentlichem Pool und privatem Kreis):** Verknüpft eine `32-Byte`-Ziehung des öffentlichen Pools kryptographisch mit einer `32-Byte`-Ziehung des privaten Kreises. Das Ergebnis bleibt selbst dann vollkommen unvorhersehbar, wenn *sämtliche* öffentlichen Betreiber — oder *sämtliche* Mitglieder des privaten Kreises — kolludieren.

### 7.2 Sicherheitsgrenzen bei physischem Abhören am USB-Bus

Da optische Rohbytes auf dem internen USB-Bus eines Rechners unverschlüsselt übertragen werden, kann ein Angreifer mit physischem Messzugriff auf ein einzelnes USB-Kabel den Rohstrom dieses einen Moduls mitlesen. Die Architektur von SP8DE stellt sicher, dass das Abhören eines einzelnen Moduls keinerlei Vorhersagevorteil verschafft: Öffentliche und hybride Ziehungen mischen mehrere unabhängige entfernte Quellen (ein einziges unberührtes Modul bewahrt volle `256 Bit` Unvorhersehbarkeit); ein Abziehen des Moduls nach Sichtung eines ungünstigen Bytes scheitert an den vorab hinterlegten Feldman-VSS-Wächteranteilen; und die lokale Schlüssel-Fortschaltung verknüpft den Zustand der Host-Enklave stets mit $m \ge 2$ unabhängigen optischen Quellen.

---

## 8. Bewährungsprobe im offenen Wettstreit: Spiele ohne zentralen Geber

In einer ruhigen Unternehmensdatenbank kann eine feine Zufallskorrelation, ein Zeitseitenkanal oder ein Fehler in den Rechten eines Sitzungsschlüssels jahrelang unentdeckt bleiben. In offenen Spielen mit verdeckter Information und realen Einsätzen setzen einander misstrauende Teilnehmer hingegen sofort eine direkte Geldprämie auf jeden kleinsten Bruch einer Invariante aus — sei es das Erraten eines einzigen Zufallsbits, das Abbrechen einer Verlustrunde, das Einsehen gefoldeter Gegnerkarten, das Fälschen einer Sitzungssignatur oder das Überziehen eines Liquiditätspools um eine kleinste Einheit.

Der unmittelbare On-Chain-Betrieb geberloser Spiele (`paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21`) bildet daher das **durchgehende öffentliche Prüffeld** des Protokolls.

### 8.1 Mental Poker mit sechs Schlössern in konstanter Laufzeit

Zentrale Online-Pokerserver halten das gemischte Kartendeck im Klartext im Arbeitsspeicher — Insider-Skandale durch Einsicht in verdeckte Karten sind damit strukturell vorprogrammiert. Die Umsetzung von Shamir–Rivest–Adlemans Mental Poker [3] über der Gruppe **RFC 9496 Ristretto255** primer Ordnung ($\ell = 2^{252} + 27742317777372353535851937790883648493$, wodurch Kofaktor-8-Lecks von Curve25519 vollständig entfallen [10]) schafft den zentralen Kartengeber komplett ab:

1. **Reihum-Verschlüsseln und Mischen:** Unter dem gemeinsamen Tischschlüssel $PK_{\text{shuf}} = \sum_j PK_{j,0}$ mischt und re-randomisiert jeder sitzende Spieler $j$ nacheinander alle `52` Kartenchiffretexte und fügt einen Zero-Knowledge-Mischbeweis bei, der eine gültige Permutation ohne Preisgabe der Reihenfolge belegt. Bereits ein einziger ehrlicher Platz am Tisch garantiert ein gleichverteiltes Deck selbst gegen $n - 1$ verbündete Gegenspieler und sämtliche Validatoren.
2. **Eigener Schlüssel je Kartenposition und dauerhafte Bluff-Geheimhaltung:** Würde ein Spieler alle `52` Karten mit einem einzigen Geheimnis $x_{j,0}$ sperren, müsste er beim frühen Passen entweder spätere Gemeinschaftskarten blockieren oder sein eigenes Blatt preisgeben. Vor dem Austeilen stellt daher jeder Spieler jede Kartenposition $s \in [0, 51]$ über Differenzpunkte $W_{j,s} = (x_{j,s} - x_{j,0})C_{1,s}$ samt gebündelten Chaum–Pedersen-`DLEQ`-Beweisen auf ein eigenes unabhängiges Schloss $PK_{j,s} = x_{j,s}G$ um [5]:

$$\log_G\!\left(PK_{j,s} - PK_{j,0}\right) = \log_{C_{1,s}}\!\left(W_{j,s}\right)$$

   Um Spieler $j$ eine verdeckte Handkarte an Position $h$ auszuteilen, veröffentlichen die Mitspieler `DLEQ`-geprüfte Entschlüsselungsanteile $D_{i,h} = x_{i,h}C_{1,h}$, während Spieler $j$ sein eigenes letztes Schloss $x_{j,h}C_{1,h}$ lokal im Endgerät abzieht. Passt Spieler $j$ nach einem Bluff, gibt er **ausschließlich** die Schlüssel noch nicht aufgedeckter Gemeinschaftskarten frei und überschreibt seine eigenen Handkartenschlüssel sofort im lokalen Speicher — gepasste Bluffs bleiben unter der Decisional-Diffie–Hellman-Annahme (`DDH`) für immer unlesbar.

![Abbildung 4 — Sechs-Schlösser-Mental-Poker mit Einzelslot-Umschlüsselung: Spieler mischen und verschlüsseln nacheinander alle 52 Chiffretexte, trennen jede Kartenposition per Chaum-Pedersen-Beweis und geben beim Passen ausschließlich ungenutzte Board-Schlüssel frei.](assets/fig_canon_04_six_padlock_rekey_de.svg)

3. **Einrichtungsfreier Showdown und Zusammenspiel mit Post-Quanten-Ringen:** Beim Showdown prüft der Vertrag entweder direkt aufgedeckte Karten oder einrichtungsfreie `1-aus-m`-Ring-`DLEQ`-Beweise nach Abe–Ohkubo–Suzuki auf den exakten 7-Karten-Rang (`1..7462`). Alle Skalarmultiplikationen erfolgen in konstanter Laufzeit über maskierte Tabellen gegen Zeitseitenkanäle, und Client-Prüfer weisen fehlerhafte Beweise strikt ab. Geberloses Kartengeben erfordert *kommutative* Verschlüsselung — Alices Schloss muss sich vor oder nach Bobs Schloss öffnen lassen ($E_{k_2}(E_{k_1}(M)) = E_{k_1}(E_{k_2}(M))$) —, was Gitter- und Hashverfahren nicht bieten. Da flüchtige Handschlüssel nur rund `60 s` bis zur Pot-Abrechnung und Löschung existieren, kann auch ein künftiger Quantencomputer Jahrzehnte später abgeschlossene Hände nicht mehr verändern, während langlebige Konten, Zertifizierungsstellen und Tresore durch Post-Quanten-Ringe (`SP8DE_QRATCHET_V1`) geschützt sind.

### 8.2 Sofortspiele, vorab reservierte Quarter-Kelly-Tresore und Bot-Tresore

Sofortspiele — europäisches *La-Partage*-Roulette (`spade.roul`, $L_{37} = 4.294.967.289$), photonisches 16-Bit-Plinko und abbruchsicherer Feldman-VSS-Crash (`spade.arcade`) sowie hash-verpflichtetes 6-Deck-Blackjack mit `312` Karten (`spade.bj21`) — prüfen laufend *La Fortuna*, popup-freie `@spade.play`-Sitzungsschlüssel und exakte Tresorbuchhaltung. Vor jeder Zufallsziehung sperren getrennte Liquiditätstresore `100 %` der maximal möglichen Auszahlungshaftung in ganzzahligen Einheiten unter einer Quarter-Kelly-Obergrenze je Einzelwette (`kelly_bps = 2500`):

$$\max_{\omega \in \Omega} \operatorname{Liability}(\omega) \le \left\lfloor \frac{V_{\text{avail}} \cdot \text{kelly\_bps}}{10000} \right\rfloor$$

Offen gekennzeichnete **Bot-Tresore** verankern Strategie-Code-Hashes On-Chain, verlangen eine nachrangige Erstverlust-Kaution des Entwicklers von $C_{\text{first}} \ge 15\text{ \%}$, die Verluste vor externen Einlegern auffängt, teilen Nettogewinne oberhalb des Höchststands (`High-Water Mark`) im Verhältnis `80/20` und begrenzen mögliche Auszahlungen aus Gegenwetten strikt unterhalb von $C_{\text{first}}$, sodass absichtliches Verlieren einer Partie dem Entwickler stets einen Reinverlust einbringt.

---

## 9. Sicherheitsberechnungen

Wir bestimmen die oberen Schranken der Wahrscheinlichkeit, mit der ein Angreifer eine Zufallsziehung vorhersagt oder verzerrt, einen fortgeschalteten mehrfamiliären Schlüsselring fälscht, die Konsensfinalität oder Tresorsolvenz bricht oder aus vorsätzlicher Sabotage Gewinn zieht.

### 9.1 Unvorhersehbarkeit bei mehreren Quellen und exakte Verwerfungsziehung

Kontrolliert oder überwacht ein Angreifer physisch $c$ der $k$ unabhängigen optischen Module einer Ziehung ($k = 5$ bei Einzelblock-*La-Fortuna* bzw. $k \ge t$ bei Schwellenwert-Beacons und hybriden Pools), so speist für jedes $c \le k - 1$ mindestens ein ehrliches Modul frische Minimalentropie $H_\infty \ge 0{,}75$ Bit/Bit in das `256-Bit`-Hash-Urbild ein. Modelliert man `SHA-256` als Zufallsorakel mit höchstens $q$ Abfragen des Angreifers, gilt:

$$\operatorname{Adv}^{\text{predict}}_{\mathcal{A}}(c \le k - 1) \le \frac{q}{2^{256}}$$

Bei der Abbildung eines `32-Bit`-Worts auf den Modul $M$ über die exakte Grenze $L_M = \lfloor 2^{32} / M \rfloor \cdot M$ betragen die Verwerfungswahrscheinlichkeit eines Einzelversuchs und die erwartete Anzahl benötigter `32-Bit`-Wörter:

$$p_{\text{rej}}(M) = \frac{2^{32} \bmod M}{2^{32}}, \qquad \mathbb{E}[N_{\text{draws}}] = \frac{1}{1 - p_{\text{rej}}(M)}$$

Da jedem gültigen Ergebnis $x \in \{0, \dots, M-1\}$ exakt dieselbe ganzzahlige Anzahl $\lfloor 2^{32}/M \rfloor$ an `32-Bit`-Urbildern zugeordnet ist, ist die Modulo-Verzerrung identisch null:

$$\Delta_{\text{mod}}(M) = \max_{x, y \in \{0, \dots, M-1\}} \left|\Pr[Y = x] - \Pr[Y = y]\right| = 0$$

| Zielmodul $M$ | Exakte Grenze $L_M$ | Verworfener Rest | Einzel-Verwerfung $p_{\text{rej}}$ | Erwartete Ziehungen $\mathbb{E}[N]$ | Modulo-Verzerrung $\Delta_{\text{mod}}$ |
| :--- | :--- | :--- | :--- | :--- | :--- |
| $37$ (Ein-Null-Roulette) | `4.294.967.289` | `7` | $1{,}630 \times 10^{-9}$ | $1{,}000000002$ | $0$ |
| $52$ (Kartenposition) | `4.294.967.264` | `32` | $7{,}451 \times 10^{-9}$ | $1{,}000000007$ | $0$ |
| $1.000.000$ (Millionenraster) | `4.294.000.000` | `967.296` | $2{,}252 \times 10^{-4}$ | $1{,}00022526$ | $0$ |

Selbst auf einem Raster mit einer Million Ausgängen liegt der mittlere Mehraufwand durch Nachziehungen unter `0,023 %`, während die Modulo-Verzerrung exakt null bleibt.

### 9.2 Fälschungssicherheit mehrfamiliärer Ringe und Selbstheilung nach Kompromittierung

Seien $\varepsilon_{\text{ecc}}$, $\varepsilon_{\text{lat}}$ und $\varepsilon_{\text{hash}}$ die Erfolgswahrscheinlichkeiten eines Angreifers, innerhalb einer einzelnen aktiven Epoche ($\le 5$ Aktionen oder $\le 300\text{ s}$) eine Signatur der Verfahren `NIST P-256`, `ML-DSA-65/87` bzw. `SHA-256` `WOTS+` zu fälschen. Da jede gültige Autorisierung $k$ Signaturen aus mindestens zwei verschiedenen Verfahrensfamilien $F_1 \ne F_2$ verlangt, gilt für einen hybriden `2-aus-3`-Ring (`P-256`, `ML-DSA`, `WOTS+`):

$$\Pr[\text{forge}_{2\text{-of-}3}] \le \max_{F_1 \ne F_2}\!\left(\varepsilon_{F_1} \cdot \varepsilon_{F_2}\right)$$

Selbst gegenüber einem Quantenangreifer, der elliptische Kurven vollständig bricht ($\varepsilon_{\text{ecc}} = 1$), erfordert das Fälschen eines hybriden `2-aus-3`-Rings weiterhin den Bruch mindestens einer Post-Quanten-Familie ($\le \max(\varepsilon_{\text{lat}}, \varepsilon_{\text{hash}})$). In einem institutionellen `3-aus-5`-Ring mit höchstens einem klassischen Schlüsselplatz (oder einer rein post-quantenkryptographischen Paarung aus `ML-DSA` und `WOTS+`) muss jedes gültige Quorum sowohl eine Gittersignatur als auch eine Hashsignatur enthalten; die Fälschungswahrscheinlichkeit sinkt damit auf $\varepsilon_{\text{lat}} \cdot \varepsilon_{\text{hash}}$ und übersteht selbst den gleichzeitigen Ausfall elliptischer Kurven und einer Post-Quanten-Familie.

Erlangt ein Angreifer in Epoche $e$ zudem Zugriff auf den Kettenschlüssel $CK_e$ des Hosts, bleibt mindestens eines der $m \ge 2$ optischen Module, die beim Übergang zu Epoche $e + 1$ in $Q_{\text{mix}}$ einfließen, unkompromittiert ($c \le m - 1$), so gilt im Zufallsorakelmodell für `SHAKE-256`:

$$\Pr[\text{predict } CK_{e+1} \mid CK_e,\; c \le m - 1] \le \frac{q}{2^{256}}$$

Die Vertraulichkeit der Schlüssel stellt sich damit innerhalb eines einzigen Fortschaltschritts automatisch wieder her.

### 9.3 Widerspruchsfreiheit der Finalität, Zahlungsfähigkeit und ehrliches Gleichgewicht

1. **Sicherheit der zweistufigen (`2-Block`-) Finalität:** Da jedes Quorum-Zertifikat ein Stimmgewicht von mindestens $\lfloor \frac{2}{3} W_{\text{total}} \rfloor + 1$ erfordert, setzt die gleichzeitige Finalisierung zweier widersprüchlicher Blöcke auf derselben Höhe $h$ eine Schnittmenge doppelt signierender Finalisierer mit einem Mindestgewicht von

$$W_{\text{equiv}} \ge 2\left(\left\lfloor \frac{2}{3} W_{\text{total}} \right\rfloor + 1\right) - W_{\text{total}} \ge \left\lfloor \frac{1}{3} W_{\text{total}} \right\rfloor + 1$$

   voraus. Solange unehrliche Finalisierer strikt weniger als ein Drittel des gesamten Einsatzgewichts halten, hat eine widersprüchliche Finalisierung die Wahrscheinlichkeit $0$.
2. **Zahlungsfähigkeit durch Vorabreservierung:** Da jede angenommene Wette vor der Zufallsziehung die maximale Haftung $\max_{\omega \in \Omega} \operatorname{Liability}(\omega)$ aus der verfügbaren ganzzahligen Liquidität $V_{\text{avail}}$ sperrt — und das Einzelrisiko niemals die Quarter-Kelly-Grenze überschreitet — kann die Summe aller Auszahlungen den reservierten Tresorbestand niemals übersteigen:

$$\sum_{r} \operatorname{Payout}_r(\omega_r) \le \sum_{r} \max_{\omega \in \Omega} \operatorname{Liability}_r(\omega) \le V_{\text{escrowed}} \implies \Pr[\text{vault shortfall}] = 0$$

3. **Dominanz ehrlichen Verhaltens und Sabotageschutz:** Für jeden kautionspflichtigen Teilnehmer (Generator, Zertifizierungsstelle oder Taproot-Wächter) mit hinterlegter Sicherheit $B$ und maximal möglichem Einzelgewinn aus einem Regelbruch $G_{\text{cheat}}$ ist ehrliches Verhalten streng dominant, sobald $B > G_{\text{cheat}}$ gilt und der Kautionsabzug `100 %` vorrangige Geschädigtenentschädigung leistet. In Bot-Tresoren stellt die Deckelung gegnerischer Seitenwetten auf $P_{\text{against}} \le C_{\text{first}} - 1$ sicher, dass ein Entwickler beim absichtlichen Verlieren einer Partie stets einen sicheren Vermögensverlust erleidet:

$$\mathbb{E}\!\left[\Delta W_{\text{throw}}\right] = P_{\text{against}} - C_{\text{first}} \le -1 < 0$$

---

## 10. Schlussbetrachtung

Wir haben ein kryptographisches Peer-to-Peer-Ausführungssystem vorgestellt, das die Schwachstellen vertrauensbedürftiger Zufallsquellen und starrer Schlüsselverwahrung unterhalb klassischer Blockchains, Zertifizierungsstellen und autonomer Software behebt. Unvorhersehbarkeit gelangt unmittelbar aus unabhängigen, fortlaufend auf Drift geprüften optischen Schrotrauschmodulen in das Hauptbuch, wird abbruchsicher über Schwellenwertanteile gemischt und ohne jede Modulo-Verzerrung auf Zielbereiche abgebildet. Getragen von dieser physikalischen Entropie und einer deterministischen Ein-Sekunden-Finalität wandeln sich langlebige Schlüssel von unbeweglichen Einzelzielen zu selbstheilenden mehrfamiliären Post-Quanten-Ringen, die sich alle wenigen Aktionen fortschalten und weltweit binnen einer Sekunde sperren lassen. Zweckgebundene Sitzungsschlüssel und On-Chain-Ausgabenregeln ermöglichen Menschen wie autonomen Agenten die direkte Abwicklung nativer Werte auf externen Layer-1-Blockchains ohne verwahrende Brücken, während fest begrenztes Sicherheitskapital, orakelfreie nicht übertragbare Prepaid-Nutzungsguthaben, vorrangige Geschädigtenentschädigung und geberlose Echtgeldspiele jede Garantie unter realen wirtschaftlichen Einsätzen fortlaufend unter Beweis stellen.

---

## Literaturverzeichnis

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

*Begleitspezifikationen: Byte-genaue Nachrichtenformate, formale Sicherheitsspiele und Prüfwerte der kompilierten Verträge sind im Formalen Yellow Paper (`SP8DE_Yellow_Paper_Formal_DE.md`) dokumentiert; Bereitstellungsstatus, Fuzzing-Protokolle und der Stand des externen Sicherheitsaudits (`C-07`) sind im Smart-Contract-Audit-Dossier (`SP8DE_Smart_Contract_Audit_Dossier_v2.2_DE.md`) erfasst.*
