# SP8DE | FORMALES TECHNISCHES YELLOW PAPER (`SP8DE-YP-v5.3-DE`)
## *Kryptographische Sicherheitsspiele, byte-exakte Übertragungsprotokolle, Zero-Secret-Schlüsselregistrierung, zweigleisige Governance & native C++20-Architektur*

**Dokument-ID:** `SP8DE-YP-v5.3-DE` (Band II der SP8DE Whitepaper v5.3 Suite)  
**Verifizierte Baseline:** Dezember 2026 — Öffentliches Savanna-Testnet (`*.testnet.sp8de.com`), Audit 07 & Phase-7-Governance-Baseline (Apache-2.0)  
**Begleitbände:** [Band I: Protokollarchitektur (`SP8DE_White_Paper_v5.3_DE.md`)](SP8DE_White_Paper_v5.3_DE.md) · [Band III: Autonome Bots, KI-Agenten & GitHub-Schema (`SP8DE_Bots_and_Agents_Paper_v5.3_DE.md`)](SP8DE_Bots_and_Agents_Paper_v5.3_DE.md)

---

## 1. Formales Systemmodell & Acht-Verträge Zustandsübergangs-Algebra

Die SP8DE-Layer-1-Ausführungsmaschine wird als deterministischer, single-threaded, gleitkommafreier Zustandsautomat modelliert, der über exakten `int64_t` / `__uint128_t`-Ganzzahlen $\sigma_h$ auf Antelope Spring 1.0+ Savanna Blockhöhe $h$ ($\Delta_b = 500\text{ ms}$) operiert:

$$\sigma_{h+1} = \Upsilon\!\left(\sigma_h,\; T_h,\; \mathcal{E}_h\right)$$

wobei:
- $T_h$ die geordnete Sequenz authentifizierter Transaktionen von Nutzern, autonomen Agenten, Wächtern, Antragstellern und Relayer-Konten im Block $B_h$ ist;
- $\mathcal{E}_h$ die Menge der hardware-testierten, 4-Tore-NIST-geprüften photonischen Entropieframes und Feldman-VSS-Ticketübergänge beschreibt;
- $\sigma_h = (\sigma^{\text{tok}}_h,\; \sigma^{\text{qrng}}_h,\; \sigma^{\text{para}}_h,\; \sigma^{\text{guard}}_h,\; \sigma^{\text{l1}}_h,\; \sigma^{\text{htlc}}_h,\; \sigma^{\text{gov}}_h,\; \sigma^{\text{migr}}_h)$ den Zustand über acht kanonische Antelope-Konten partitioniert:
  1. `eosio.token` (**`4,SPAX`** fest gedeckeltes `8.888.888.888,0000 SPAX` Netzwerk-Land, Kaution & Governance; Pre-Spin-4 C++-Symbol `4,SPX`),
  2. `qrandom.para` (`qrandom_paradice`: `QCicada` Hardware-Register, **La-Fortuna**-Selektor, Feldman-VSS-Tickets, **`4,QRC`** *Quanten-Zufallskredite* als nicht übertragbare Prepaid-Nutzungsguthaben, `40/30/20/10`-Verteilung),
  3. `paradice.app` + modulare **Paradice**-Suite `spade.roul`, `spade.arcade`, `spade.bj21` (`paradice` & `paradice_game_sdk`: Ristretto255 Mental Poker, **La Fortuna** Null-Bias-Roulette/Plinko/Crash/Blackjack, 4 segregierte Quarter-Kelly-LPs, Bot Vaults),
  4. `spade.guard` (`agentguard`: `SP8DE_INTENT_V1` Multi-Chain-KI-Policy-Verfassung & `1,0 s` `pauseagent` Not-Aus),
  5. `spade.l1g` / `spade.frost` (`l1guardian`: Bitcoin/Litecoin Taproot `BIP-327` MuSig2 / `RFC 9591` FROST & reines C++17 `BIP-340` Schnorr-Slashing),
  6. `spade.htlc` / `sp8de.htlc` (`sp8de_htlc`: `0 bps` Protokollgebühr für Cross-Chain BTC/LTC/ETH/SPX Atomic Swaps),
  7. `spade.gov` (`spadegov`: Stake-gesperrte Referenden, Generator-Kautions-Aggregierung, Proxy-Delegation & `48h` `eosio.msig` Zeitschlösser),
  8. `spade.migr` (`spxmigrate`: Zero-`issue` `1:1` Ethereum ERC-20 Merkle-Migrations-Tresor).

### 1.1 Dual-Posture Isolationsinvariante
Zur Sicherung der kryptographischen Prüfbarkeit des Meilensteins `M1–M8` (`T-0`) parallel zu **SP8DE Paradice v2** erzwingt das Repository strikte Unveränderlichkeit von **Spur A** (`25` eingefrorene Quelldateien unter `code/EOS-smart-contracts/{spxmigrate, sp8depoker, qrandom}` und `contracts_eth/SPXBurnEscrow.sol`, `SHA-256: 064d8906...`). Alle produktiven Liquiditätspools, Ristretto255 Mental Poker, KI-Schienen, Zero-Fee Atomic Swaps und Stake-Governance laufen in **Spur B** (`17/17` Verträge mit `0` blockierenden Befunden).

---

## 2. Angreifermodell & Zehn Kryptographische Sicherheitsspiele

Sei $\mathcal{A}$ ein probabilistischer Polynomialzeit-Angreifer (PPT) und $\mathcal{Q}$ ein Quanten-Polynomialzeit-Angreifer für Post-Quanten-Schlüsselaustausch (Abschnitt 10):
1. **Konsens-Sicherheitsschranke:** Weniger als $\frac{1}{3}$ des aktiven Savanna-Finalisierer-Gewichts ist byzantinisch ($\sum_{i \in \mathcal{C}} w_i < \lfloor W_{\text{total}} / 3 \rfloor + 1$).
2. **Unehrliche Mehrheit am Pokertisch ($n - 1$ korrupte Plätze):** An einem $n$-Plätze-Tisch ($2 \le n \le 6$) darf $\mathcal{A}$ bis zu $n - 1$ gegnerische Plätze sowie alle Blockproduzenten/Zuschauer kontrollieren.
3. **Schwellenwert-Wächter-Schranke ($< t$ korrupt):** Für jedes `tvguardians`-Komitee ($2 \le t < q_{\text{ack}} < n_{\text{comm}}$) korrumpiert $\mathcal{A}$ höchstens $t - 1$ Wächter.
4. **Photonische Multi-Vendor-Diversität:** Bei jeder $(t, n)$-Schwelle ($k \ge t$) oder PQC-Seed-Ableitung ($k \ge 2$) liefert mindestens ein registrierter Chip frische physische Min-Entropie $H_\infty \ge 0,75\text{ Bit/Bit}$.
5. **Nicht-vertrauenswürdiger Host / Strategie-Sandbox:** Browser-DOMs, KI-Strategieprozesse und öffentliche Netze gelten als feindselig; geheime Skalare verlassen niemals `QCicada`-Silizium, `libsp8de_hsm` oder `EEP-7` Hardware-Wallets.

| Spiel-ID | Teilsystem | Kryptographisches Primitiv | Härteannahme | Formale Sicherheitsgarantie |
|---|---|---|---|---|
| **`G-FINAL`** | Savanna 2-Ketten-`QC` (`libsp8de_bls`) | IETF `BLS12-381` (`G2ProofOfPossession`, 48B $\mathbb{G}_1$, 96B $\mathbb{G}_2$) | co-CDH + RFC 9380 RO | **Keine widersprüchliche Finalität & Rogue-Key-Schutz:** Zwingendes `PopVerify`; zwei finale Blöcke auf Höhe $h$ erfordern $\ge 1/3$ Doppel-Signatur. |
| **`G-BLUFF`** | Pro-Slot Mental Poker (`libsp8de_zk`, `paradice`) | **Ristretto255** Primordnung ($\ell \approx 2^{252}$, RFC 9496) | DDH in $\mathbb{G}_{\text{Ristretto}}$ | **`IND-CPA` Ewige Bluff-Geheimhaltung:** `ACT_FOLD` offenbart nur $\{x_{j,s} : s \in U_{\text{undealt}}\}$; $\Pr[\mathcal{A}\text{ erkennt gefoldet }(c_0,c_1)] \le \frac{1}{2} + \operatorname{negl}(\lambda)$. |
| **`G-EVAL`** | Setup-freier Showdown (`SP8DE_EVAL_V2`) | **AOS 1-aus-`m` Ring Chaum–Pedersen DLEQ** | DL + Fiat–Shamir | **Beweiskraft & Spezial-HVZK:** Keine Fälschung von Rang $s' \ne \text{eval\_7}(c_0,c_1,\text{board})$ und `0` Bit Informationsleck jenseits der Äquivalenzklasse. |
| **`G-TICKET`** | Unaufhaltbare Tickets (`qrandom.para`) | **Feldman `(t, n_comm)` Shamir VSS** über Ristretto255 | DL + $< t$ korrupt | **Unabbrechbarkeit & eindeutige Rekonstruktion:** Jede $t$-Teilmenge rekonstruiert exakt $a_0 \cdot G = C_0$ via `recovticket` in `< 2 ms`. |
| **`G-L1`** | Brückenfreie EVM & BTC/LTC Schienen | EVM `EIP-7951` + `EIP-2537`; BTC `BIP-327` ($\nu=2$) + `FROST` | ECDLP + OMDL + Anti-ROS | **`EUF-CMA` Policy-Treue & Liveness:** `30 d` EVM & `4.320`-Block BTC `OP_CSV` bleiben durch kaltes `@owner` unilateral einlösbar. |
| **`G-HTLC`** | Zero-Fee Cross-Chain Swaps (`sp8de.htlc`, `Sp8deAtomicSwap.sol`) | SHA-256 HTLC + BIP-340 Schnorr Adaptor | SHA-256 Urbild + DL | **Atomare Werterhaltung & `0 bps` Gebühr:** Unveränderliches `protocol_fee_bps == 0` mit $\ge 3.600\text{ s}$ Sicherheitsabstand. |
| **`G-GOV`** | Stake-gesperrte Governance (`spade.gov` + `eosio.msig`) | `__uint128_t` Quorum/Supermajorität + Sperrfristen | Monotone Konsenszeit + `EUF-CMA` | **Null Vote-Hopping:** Jede gestakte Einheit stimmt höchstens einmal pro Antrag; `>= 172.800 s` (`48h`) Zeitschloss für Änderungen. |
| **`G-PQC`** | IoT-Seed-Provisionierung (`libsp8de_pqc`) | **NIST FIPS 203 `ML-KEM-768`** + Threshold-XOR ($k \ge 2$) | Module-LWE (Quantum RO) | **`IND-CCA2` Post-Quanten-Vertraulichkeit:** `ek=1184B, dk=2400B, ct=1088B, K=32B` schützt gegen HNDL und Einzelchip-Hintertüren. |
| **`G-CUSTODY`** | Non-Loss Onboarding (`Quantra Hub`, `sp8de-agent`) | Bijektives 2.048-Wort `BIP-39` + `O_CREAT\|O_EXCL` `0600` + `RIPEMD-160` | PRF + Atomare Persistenz | **Null unverlierbare Kontoerstellung:** Prüfsummen-, 3-Wort-Quiz-/`.enc.json`- und `key_persisted == true`-Schranken vor Broadcast. |
| **`G-UNLINK`** | Souveräne Gerätepools (`entropy_pool_policy.hpp`) | `:7852` `0600` Trennung + `82 B` `"SP8DE_POOL_DEV_V1"` & `84 B` `"SP8DE_HYBRID_POOL_V1"` | SHA-256 RO / PRF | **Händler-Unverknüpfbarkeit & `1`-aus-`$(k+1)$` Gleichverteilung:** $\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) \le q_{\text{RO}}/2^{256}$ und `0` Modulo-Bias. |

---

## 3. Physische Entropie-Pipeline, Zero-Secret-Registrierung & Kontosouveränität

- **Kanonisches `72`-Byte `<HBBI` Gerätezertifikat (`libsp8de_qcicada`):** `reserved_u16 == 0` (`2B`) || `hwrev_maj >= 1` (`1B`) || `hwrev_min` (`1B`) || `device_serial_le32 > 0` (`4B`) || `pubkey_x_be` (`32B`) || `pubkey_y_be` (`32B`), signiert über `138-Byte` `"SP8DE_HBBI_CERT_V2"` bzw. `100-Byte` Tier-1 `"SP8DE_HWBATCH_LEAF_V1:"` (Tiefe 32).
- **4-Tore-Gesundheits- & Hysterese-Engine (`libsp8de_nist`, `63,6×` C++20):** Tor 1 (`72B` `<HBBI` + `100.000,0000` Stake + Low-$S$ `SIG_R1`); Tor 2 (`seq_num > last_seq_num` + `16.384`-Ringpuffer + $2^{20}$-Bit Bloomfilter); Tor 3 (`RCT C=31`, `APT W=512`, $H_1 \ge 7,90$, $\min(H_{\infty,\text{MCV}}, H_{\infty,\text{Markov-128}}) \ge 0,75$); Tor 4 (`163.840`-Bit 15-Test SP 800-22; `< 8.000 bps` Quarantäne; `3` Epochen `>= 9.000 bps` Erholung; `7.056.000`-Wörter-Puffer).
- **Zero-Secret `reggenhw2` (`142B` / `183B` / `101B`):** Prüfungen über `0x51` + `usedqc51`, `142-Byte` `"SP8DE_ENCLAVE_VOUCHER_V1"`, `183-Byte` `"SP8DE_QRNG_ENCLAVE_BIND_V1"`, append-only `generators` und `101-Byte` `"SP8DE_REKEYGEN_V1"` (`86.400 s` / `24h` Abkühlzeit, `C-02`).

---

## 4. Savanna `1,0 s` BLS12-381 Finalität, *La Fortuna*, `4,SPAX`/`4,QRC` & Quarter-Kelly

1. **Strong 2-Chain Finality (`C-04`):** $W_{\text{thresh}} = \lfloor \frac{2}{3}\sum w_i \rfloor + 1$, `PopVerify` unter `BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`, `parent_block_id == qc1_block_id` im `120B` Spring `finality_data_t` (`6,7 ms` `supranational/blst`, `294,7×` Speedup).
2. **Feldman VSS & Mechanismus C (`40/30/20/10`):** `INTERNAL_SCHEDULE` ohne Preis-Orakel, kontogebundene **nicht übertragbare Prepaid-Nutzungsguthaben** mit **stabiler Nutzungspreisgestaltung** (`5,0000 QRC` / Pre-Spin-4 `5,0000 QRNG` Basispreis, `<= 201.600` Zyklen/Tag, `1.008.000/Tag` R5-Deckel). Verteilung: **`40 %` Generatoren** · **`30 %` Validatoren** · **`20 %` Stillegung** (`10 %` Direct Burn + `10 %` Mechanismus C `spade.treas`) · **`10 %` Netto-Betrieb**.
3. **`4,SPAX` Angebots- & Sperr-Erhaltung ($S_{\max} = 8.888.888.888,0000\text{ SPAX}$):**
   $$S_{\text{liquid}}(t) = S_{\text{ausgegeben}}(t) - D_{\text{burn}}(t) - \Big(L_{\text{RAM/CPU/NET}}(t) + L_{\text{gen}}(t) + L_{\text{frost}}(t) + L_{\text{gov}}(t) + L_{\text{LP}}(t) + L_{\text{bot}}(t)\Big)$$
4. **Ristretto255 Mental Poker (`C-01`, `SPZK_SHUF_V2` `18.318 B`, `rekeyslots` `5.024 B`, `SP8DE_EVAL_V2`), Quarter-Kelly Vorsperre & `Theorem 7.1`:**
   $$L_M = \left\lfloor \frac{2^{32}}{M} \right\rfloor \cdot M \quad (L_{37} = 4.294.967.289,\; L_{10^6} = 4.294.000.000), \qquad \max_{\omega \in \Omega} \operatorname{Haftung}(\omega) \le \left\lfloor \frac{V_{\text{avail}} \cdot 2500}{10000} \right\rfloor$$
   Mit **`100 %` Opfer-Zuerst-Entschädigung** und exakter `50 / 30 / 20` Überschussverteilung (`E_burn + E_bounty + E_jackpot == E`).

---

## 5. Multi-Chain-Schienen (`EIP-2537`, Taproot), Spin #4 `spade.cert` & Verifizierungsmatrix

- **Ethereum Prague (`ERC-4337 v0.7`, `Sp8deQuantumSmartAccount.sol`):** `EIP-7951` (`0x0100`) + `EIP-2537` (`0x000b..0x0011`), `288B` BLS QC + `C-04` Eltern-Link, Bann von `0xa22cb465`/`0x87517c45` und `30-Tage` Kalt-Flucht.
- **Taproot & Atomic Swaps:** `BIP-327` `MuSig2` ($\nu = 2$) + `FROST`, `4.320` BTC / `17.280` LTC `OP_CSV`, `35d` Entbondungsfrist, `PROTOCOL_FEE_BPS == 0`.
- **Spin #4 Post-Quanten-Kryptographie (`libsp8de_pqc`), `SP8DE_QRATCHET_V1` & `spade.cert` (`v2.4`):** Cleanroom-C++20 implementiert **FIPS 203 `ML-KEM-768` / `ML-KEM-1024`**, **`X-Wing`** (`134 B` `SHA3-256`-Kombinator mit `\.//^\`), **FIPS 204 `ML-DSA-65` / `ML-DSA-87`** ($q = 8.380.417$, `ctx = "spade.cert:v1"`) und **reines `SHA-256` `WOTS+`** ($w = 16, n = 32, \text{len} = 67$). Der eigenständige `13.` WASM32-Vertrag **`spade.cert`** (`63.710 B`, `12` Aktionen, `6` Tabellen, `0` WASI) erzwingt rollende **`2..5`-Schlüsselringe** (`62 B` `SP8DE_QRING_SLOT_V1`, `83 B` `SP8DE_QRING_NODE_V1`, `133 B` `SP8DE_QRING_ROTATE_V1`, Spiel **`G-QRATCHET`**) aus $k \ge 2$ `QCicada`-XOR-Anteilen via `SHAKE-256` (Rotation alle `5` Aktionen oder `300 s`, strikt monotoner `wots_next_index`-Burn, `< 1,0 s` `emergfreeze`) sowie Unternehmens-PKI (`regcorpca`, `pubcertbatch`, `142 B` `bindworkload`, `notarize`, `100 %` Opfer-Zuerst `slashca`) auf **`4,SPAX`** + **`4,QRC`**.
- **Verifizierte Suite (`v5.3` / `v2.4` Spin #4):** Konstantzeit-`Ristretto255` (`point_scalarmult_ct`), `74.968 B` Zero-Import WASM (`14` Exporte, fail-closed ABI v3) + `< 2 ms` Zig JNI (`Casino APK v2.1`), **`18/18` Verträge** (`13` WASM32 + `5` EVM, `330` Aktionen, `104` Tabellen, `0` blockierend), `ASan+UBSan` `sp8de_pqc_tests` & `spade_cert_tests`, `39/39` Foundry EVM, `250k+` Differential-/Property-Fuzzing, `500k` Monte Carlo, `sp8de` CLI `v2.3.0` + `/pqc` Konsole, `1.366+` Dateien `gate_scanner.py` (`0` Befunde), `C-07: OFFEN — NOCH NICHT ABGESCHLOSSEN`.
