# SP8DE: Formale Kryptographische, Konsens- & Protokollspezifikation

### *Domänengetrennte Binärschemata, Ristretto255 Mental-Poker-Beweise, Savanna 2-Ketten-BLS12-381-Finalität, Multi-Chain-Abwicklung & `__uint128_t`-Erhaltungsgesetze*

**Dokument-ID:** `SP8DE-YP-FORMAL-DE` · Flaggschiff Technisches Yellow Paper (`v2.4` Post-Quanten-Spezifikation Spin #4 auf Deutsch)  
**Netzwerk- & Release-Baseline:** Dezember 2026 (`v2.4` Spin #4 — **Paradice**-Suite `paradice.{app,roul,arc,bj}` · **La-Fortuna**-Selektor · **`SP8DE_QRATCHET_V1` & `spade.cert`** (`13` WASM32 + `5` EVM = `18` Verträge) · **`SPAX` & `QRC`** Dual-Token-Spezifikation · `sp8de`-CLI `v2.3.0` · Casino-APK `v2.1` · Studio `v0.8.0`) · Antelope Spring `1.0.3` Savanna (`chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`)  
**Begleitausgaben:** [SP8DE Flaggschiff-Whitepaper (`SP8DE_White_Paper_Human_DE.md`)](SP8DE_White_Paper_Human_DE.md) · [18-Verträge WASM32 + EVM Sicherheitsaudit-Dossier (`v2.2` / Spin #4 DE)](SP8DE_Smart_Contract_Audit_Dossier_v2.2_DE.md) · Automatisierter Verifizierer: `python3 scripts/verify_paper_constants.py`

---

## 1. Notation, Primitive & Deterministisches Zustandsübergangsmodell

### 1.1 Byte-Serialisierung & Verkettungskonventionen
Durchgängig in dieser Spezifikation:
- $A \parallel B$ bezeichnet **eindeutige Byte-Array-Verkettung** (niemals arithmetische Addition vor dem Hashen).
- $\operatorname{LE16}(x), \operatorname{LE32}(x), \operatorname{LE64}(x)$ stehen für `2-`, `4-` und `8-Byte` Little-Endian Ganzzahlen; $\operatorname{BE32}(x), \operatorname{BE256}(x)$ für Big-Endian.
- Sämtliche Konsensübergänge laufen single-threaded in `wasm32-freestanding` C++17 (`scripts/build_contracts_wasm32_zig.py`, `0` WASI-Importe, `0` IEEE-754 `f32`/`f64`-Instruktionen) über `int64_t` und `__uint128_t` (`1,0000` Token = $10^4$ Basiseinheiten; Basispunkt-Nenner $\text{BPS\_DENOM} = 10.000$).
- Globaler Ledgerzustand $\sigma_h$ auf Blockhöhe $h$ ($\Delta_b = 500\text{ ms}$) entwickelt sich gemäß $\sigma_{h+1} = \Upsilon(\sigma_h, T_h, \mathcal{E}_h)$ über neun kanonische L1-Kontendomänen (`eosio.token`, `qrandom.para`, `paradice.app` + `spade.{roul,arcade,bj21}`, `spade.cert`, `spade.guard`, `spade.l1g`, `spade.htlc`, `spade.gov`, `spade.migr`).

**Dual-Posture Isolationsinvariante (`Spur A` vs. `Spur B`, 13 WASM32 + 5 EVM = 18 Verträge):** Alle `25` eingefrorenen Milestone-M8-Dateien (`qrandom`, `spxmigrate`, `sp8depoker`, `SPXBurnEscrow.sol`, `705.642` B) bleiben bitgenau unverändert (`sha256:064d89068ac97363fae6d737f4cafbcb8506c09955c53cca271579480f552120`), geprüft durch `gate_scanner.py --require-m8-roots`.

---

## 2. Angreifermodell & Sicherheitsspiele (`G-FINAL`..`G-QRATCHET`)

Sei $\mathcal{A}$ ein `PPT`-Angreifer (und $\mathcal{Q}$ ein `QPT`-Angreifer für `ML-KEM-768` in Abschnitt 8.4) unter sechs expliziten Grenzen: (1) $\sum_{i \in \mathcal{C}} w_i < \lfloor W_{\text{total}}/3 \rfloor + 1$ byzantinische Savanna-Finalisierer; (2) bis zu $n-1$ korrupte Pokersitze; (3) höchstens $t-1$ korrupte Wächter in $(t, n_{\text{comm}})$; (4) mindestens eine ehrliche Entropiequelle mit $H_\infty \ge \lambda$ (bzw. $0,75\text{ Bit/Bit}$); (5) feindseliger Host/Browser ohne Zugriff auf `QCicada` OTP-Silizium, `:7852`/`AndroidKeyStore`-Enklaven oder kalte `EEP-7`-Wallets; (6) bösartiger Silizium-Hersteller $\mathcal{A}_{\text{vendor}}$ mit voller Kenntnis des Werksbuchs $\mathcal{L}_{\text{fab}} = \{(\text{serial}_j, PK_{\text{chip},j}, \text{cert}_j, \text{buyer}_j)\}$.

| Spiel | Zielmodul | Primitiv & Härte | Formale Sicherheitsgarantie & Vorteilsschranke |
| :--- | :--- | :--- | :--- |
| **`G-FINAL`** | Savanna 2-Ketten-QC (`libsp8de_bls`, `Sp8deQuantumSmartAccount.sol`) | `BLS12-381` (`G2ProofOfPossession`), co-CDH + RFC 9380 RO | `PopVerify` sperrt Rogue-Keys; Fork erfordert $\ge \lfloor W_{\text{total}}/3 \rfloor + 1$ Doppel-Signatur: $\operatorname{Adv}^{\text{fork}}_{\mathcal{A}}(\lambda) \le \operatorname{negl}(\lambda)$. |
| **`G-BLUFF`** | Pro-Slot Mental Poker (`paradice.cpp::rekeyslots`) | RFC 9496 **Ristretto255** ($\ell \approx 2^{252}$), `DDH` in $\mathbb{G}$ | Unabhängige Slot-Schlüssel $\{PK_{j,s}\}$ liefern nur $\{x_{j,s} : s \in U_{\text{undealt}}\}$ bei Fold: $\Pr[\mathcal{A} \text{ gewinnt}] \le \frac{1}{2} + \operatorname{negl}(\lambda)$. |
| **`G-EVAL`** | Zero-Knowledge Showdown (`eval_snark_verifier.hpp`) | **AOS 1-aus-$m$ Ring Chaum-Pedersen DLEQ** (`SP8DE_EVAL_V2`) | Spezial-HVZK & Soundness unter DL in $\mathbb{G}$ (SHA-512 RO, ohne Trusted Setup): `0` Bit Leck jenseits Rang $s \in [1, 7462]$. |
| **`G-TICKET`** | Unabbrechbare Tickets (`qrandom_paradice.hpp`) | **Feldman $(t, n_{\text{comm}})$ VSS** über Ristretto255 | $C_0 = a_0 G$ bindet eindeutiges $a_0$; jede $t$-Teilmenge gewinnt $a_0$ via `recovticket` in `< 2 ms` zurück. |
| **`G-SESSION`** | Begrenzte Spiel-Keys (`paradice.cpp::authsession`) | NIST P-256 (`SIG_R1_` Low-$S$), `EUF-CMA` | `PUB_R1_sess` (`player@spade.play`, `TTL <= 7200 s`) hält `0` Berechtigung für `eosio.token::transfer` oder Abhebungen. |
| **`G-L1`** | Brückenfreie EVM & Taproot (`Sp8deQuantumSmartAccount.sol`, `l1guardian`) | `EIP-7951` + `EIP-2537`; `BIP-327` ($\nu=2$) + `FROST` + `BIP-340` | Zwei-Nonce `OMDL`-Schutz gegen ROS; `BIP-340`-Betrugsbeweis; `30d` EVM & `4.320`-Block BTC `OP_CSV` Kaltflucht. |
| **`G-HTLC`** | Cross-Chain Swaps (`sp8de_htlc`, `Sp8deAtomicSwap.sol`) | SHA-256 Urbild + secp256k1 Adaptor DL | Atomare Werterhaltung bei unveränderlichem `PROTOCOL_FEE_BPS == 0` und $\Delta T_{\text{cross}} \ge 3.600\text{ s}$. |
| **`G-GOV`** | Zweigleisige Governance (`spadegov.hpp` + `eosio.msig`) | `__uint128_t` Schwellen + Sperrfristen | `locked_until_sec >= voting_ends_at` + `259.200 s` (`72h`) Sperre + `172.800 s` (`48h`) `eosio.msig` Zeitschloss. |
| **`G-PQC` / `G-CUSTODY`** | PQC-Transport & Verwahrung (`libsp8de_pqc`, `bip39_recovery.py`) | NIST FIPS 203 `ML-KEM-768/1024` + `X-Wing` + Bijektives `BIP-39` | `IND-CCA2` gegen $\mathcal{Q}$ (`k >= 2` XOR; `SHA3-256` `X-Wing`); null unverlierbare `@owner` / unpersistierte `:7852` (`0600`) Konten. |
| **`G-UNLINK`** | Souveräne Pools (`entropy_pool_policy.hpp`) | `:7852` P-256 Trennung + `82 B` `"SP8DE_POOL_DEV_V1"` & `84 B` `"SP8DE_HYBRID_POOL_V1"` | $\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) \le q_{\text{RO}}/2^{256}$; volle 256-Bit Gleichverteilung (`0` Modulo-Bias unter $L_M$). |
| **`G-QRATCHET`** | `2..5` Rollende PQ-Ringe (`spade.cert`, `libsp8de_pqc`) | Multi-Familien-Quorum (`ML-DSA-65/87` + reines `SHA-256` `WOTS+` + `P-256`) + `SHAKE-256` QRNG-Ratchet | `EUF-CMA`-Unfälschbarkeit selbst bei gleichzeitigem ECC- & Gitter-Bruch (monotones `wots_next_index`); Post-Compromise Forward Secrecy nach 1 Rotation mit $\ge 1$ ehrlichem `QCicada`. |

---

## 3. Photonische Entropie-Binärschemata, Pool-Automat & `G-UNLINK`-Beweis

### 3.1 Kanonische NIST P-256-Kurve, Low-$S$ & Exakte Wire-Layouts (`72B`/`100B`/`138B`/`142B`/`183B`/`101B`)
Alle `eosio::signature`-Prüfungen erzwingen Kurvenzugehörigkeit über $\mathbb{F}_{p_{256}}$ und strenges kanonisches Low-$S$:

$$N_{\text{P256}} = \texttt{0xFFFFFFFF\_00000000\_FFFFFFFF\_FFFFFFFF\_BCE6FAAD\_A7179E84\_F3B9CAC2\_FC632551}$$

$$1 \le r < N_{\text{P256}}, \qquad 1 \le s \le \lfloor N_{\text{P256}} / 2 \rfloor = \texttt{0x7FFFFFFF\_80000000\_7FFFFFFF\_FFFFFFFF\_DE737D56\_D38BCF42\_79DCE561\_7E3192A8}$$

```text
[1] 72-Byte `<HBBI` Hardware-Zertifikat:
    0x00..0x01 (2B reserved==0) || 0x02 (1B hw_major>=1) || 0x03 (1B hw_minor) ||
    0x04..0x07 (4B device_serial_le32>0) || 0x08..0x27 (32B X_be) || 0x28..0x47 (32B Y_be)
    Signiert über 138 B = "SP8DE_HBBI_CERT_V2" (18B) || chain_id (32B) || LE64(self) || LE64(owner) || cert_72b (72B)
[2] 100-Byte Tier-1 Batch-A Merkle-Blatt:
    100 B = "SP8DE_HWBATCH_LEAF_V1:" (22B) || LE64(batch_id) || LE32(serial) || maj (1B) || min (1B) || XY (64B)
[3] 142-Byte DevReg Enklaven-Voucher (`reggenhw2`):
    142 B = "SP8DE_ENCLAVE_VOUCHER_V1" (24B) || chain_id (32B) || LE64(self) || LE64(owner) || LE32(serial) || stick_comp33 (33B) || enclave_comp33 (33B)
[4] 183-Byte Host-Enklavenbindung (`reggenhw2`):
    183 B = "SP8DE_QRNG_ENCLAVE_BIND_V1" (26B) || chain_id (32B) || LE64(self) || LE64(owner) || LE64(chip) || LE32(serial) || stick_comp33 (33B) || nonce_32b (32B) || qc51_digest (32B)
[5] 166-Byte Schlüsselrotation (`C-02` `rekeygen`, 86.400 s Abkühlzeit):
    166 B = "SP8DE_REKEYGEN_V2" (17B) || chain_id (32B) || LE64(self) || LE64(owner) || LE32(serial) || stick_comp33 (33B) || nonce_32b (32B) || qc51_digest_32b (32B)
```

### 3.2 Vier-Tore-NIST-Automat, *La Fortuna*, Feldman VSS, `buycred` & `REJECT_LIMIT` (`C-05`)
- **Quarantäne-Hysterese:** $Q_{\text{raw}} < 8.000 \lor \text{hard\_fault} \implies \text{quarantined} = \texttt{true}$; Freigabe bei $Q_{\text{raw}} \ge 9.000$ über `3` aufeinanderfolgende Epochen (`7.056.000`-Wörter Puffer).
- ***La Fortuna* `draw5` (`la_fortuna.hpp:50–83`):**

$$H_{\text{quantum}} = \operatorname{SHA256}\!\left(\operatorname{BE256}\!\left(\sum_{k=0}^{4} \operatorname{BE256}\!\big(\operatorname{SHA256}(\operatorname{LE16}(r_k))\big) \bmod 2^{256}\right)\right)$$

$$N_{\text{win}} = \operatorname{SHA256}\!\Big(\operatorname{LE32}(B_{\text{num}}) \parallel \operatorname{LE32}(B_{\text{prefix}}) \parallel \operatorname{LE64}(A_{\text{payer}}) \parallel \operatorname{LE64}(T_{\mu\text{s}}) \parallel H_{\text{quantum}}\Big) \quad (56\text{ B})$$

- **Feldman $(t, n_{\text{comm}})$ VSS:** `146-Byte` `"SP8DE_TICKET_HW_V3"` über `"SP8DE_TICKET_V2"`, Horners-Regel $y_g G \stackrel{?}{=} C_0 + \sum x_g^k C_k$ (`68B`/`40B`/`36B`) und Lagrange-Wiederherstellung $a_0 = \sum y_i \prod \frac{-x_j}{x_i - x_j} \pmod{\ell}$ via `recovticket`.
- **Null-Bias Ablehnungsziehung (`C-05`):** $L_M = \lfloor 2^{32}/M \rfloor \cdot M$ (`REJECT_LIMIT_U32 = 4.294.000.000` mit `"SP8DE_SPIN_REJ_V1"` auf `0,0225 %` Rest; `REJECT_LIMIT_37 = 4.294.967.289` für $M = 37$ Roulette).
- **Live `buycred` Verbrennung-bei-Nutzung (`qrandom.para::credits` + `credledger`):** Nicht übertragbare Prepaid-Nutzungsguthaben (`INTERNAL_SCHEDULE`, `5,0000 QRNG` / `4,QRC` Basispreis, `<= 15 %` Schrittgrenze, `0` Transferaktionen) mit stabiler Nutzungspreisgestaltung.

### 3.3 Formales Theorem `G-UNLINK` (`82 B` `"SP8DE_POOL_DEV_V1"` & `84 B` `"SP8DE_HYBRID_POOL_V1"`)

$$C_i = \operatorname{SHA256}\!\Big(\underbrace{\texttt{"SP8DE\_POOL\_DEV\_V1"}}_{17\text{ B}} \;\parallel\; \underbrace{\text{salt}_T}_{32\text{ B}} \;\parallel\; \underbrace{PK_{\text{enclave}, i}}_{33\text{ B}}\Big) \quad (82\text{ B}), \qquad N_{\text{final}} = \operatorname{SHA256}\!\Big(\underbrace{\texttt{"SP8DE\_HYBRID\_POOL\_V1"}}_{20\text{ B}} \;\parallel\; N_{\text{pub},32} \parallel N_{\text{fr},32}\Big) \quad (84\text{ B})$$

**Theorem 3.1 (`G-UNLINK`).** *Im Random-Oracle-Modell für `SHA-256` ($\mathcal{O} : \{0,1\}^* \to \{0,1\}^{256}$, $\lambda = 256$) gilt bei fehlender Out-of-Band-Offenlegung von $(PK_{\text{enclave}}, \text{serial}_j)$: (1) $\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) \le q_{\text{RO}} / 2^{256} = \operatorname{negl}(\lambda)$, und (2) sobald mindestens ein Enklaven-/Pool-Teilnehmer $i^*$ bedingte Min-Entropie $H_\infty(X_{i^*} \mid \text{view}_{\mathcal{A}}) \ge \lambda$ einbringt, gilt $\operatorname{Adv}^{\text{G-UNLINK-MIX}}_{\mathcal{A}}(\lambda) \le q_{\text{RO}}/2^\lambda$ sowie exakter `0` Modulo-Bias unter $L_M$.* *Beweis:* $(sk_{\text{enclave}}, PK_{\text{enclave}})$ wird unabhängig von $(\text{serial}, sk_{\text{chip}})$ auf `:7852` erzeugt (`Adv = 0` auf Seriennummern-Zuordnung), und ungeöffnete `82 B` Salted Commitments über $\sigma_{T'} \stackrel{\$}{\leftarrow} \{0,1\}^{256}$ verraten ohne AskSalt-Treffer ($\le q_{\text{RO}}/2^{256}$) nichts; in `Mode 2` schützt XOR mit $X_{i^*}$ und in `Mode 3` erhaltende Konkatenation die volle Min-Entropie $\ge \lambda$, während $u_{32} < L_M$ die Restklassen exakt gleich besetzt ($\frac{\lfloor 2^{32}/M \rfloor}{\lfloor 2^{32}/M \rfloor M} = \frac{1}{M}$). $\blacksquare$

---

## 4. Ristretto255 Mental Poker (`C-01`), NIZK-Gleichungen & `authsession`

- **Gruppe & Kartencodierung (`ristretto255_dleq.hpp`):** $\ell = 2^{252} + 27742317777372353535851937790883648493$, $M_c = \operatorname{RistrettoFromUniform64}(\operatorname{SHA512}(\operatorname{LE16}(13) \parallel \texttt{"SP8DE\_CARD\_V2"} \parallel \texttt{u8}(c)))$.
- **`96-Byte` Chaum-Pedersen DLEQ (`SP8DE_DLEQ_V2`):** `R_1(32B) || R_2(32B) || z(32B)` mit $z \cdot G_1 == R_1 + c \cdot Y_1 \land z \cdot G_2 == R_2 + c \cdot Y_2$.
- **Voll-Deck Shuffle NIZK (`SPZK_SHUF_V2`):** $14 + (11D - 1)\cdot 32\text{ B}$ (`18.318 B` für $D = 52$) prüft 3-Runden Fiat-Shamir Bayer-Groth Grand-Product + ElGamal lineare Abbildung.
- **`rekeyslots` (`5.024 B`, Abschluss `C-01`) & `SP8DE_EVAL_V2` Ring-Showdown:**

$$\pi_{\text{DLEQ}}\!\left(G,\; PK_{j,s} - PK_{j,0},\; C^{(n)}_{1,s},\; W_{j,s}\right) = 1 \implies \tilde{C}_{2,s} = M_{\pi(s)} + \left(\sum_j x_{j,s}\right) C^{(n)}_{1,s}$$

- **`authsession` (`55 B`), `revokesess` (`17 B`), `expiressess` (`12 B`) & `217 B` `SP8DE_PARADICE_STATE_V1`:** Bindet Keystore `PUB_R1_sess` (`TTL <= 7.200 s`) an `player@spade.play` ohne jedes Transferrecht über Web (`74.968 B` WASM) und **Android-Casino-APK `v2.1`** (`< 2 ms` Zig JNI).

---

## 5. Savanna `1,0 s` BLS12-381 `C-04` & Brückenfreie `EIP-2537` / Taproot-Schienen

- **`120B` `finality_data_t` & `139B` Savanna QC Digest (`C-04`):** `parent_block_id == qc1_block_id`, `qc2Round == qc1Round + 1`, `action_mroot` Merkle-Nachweis und `288-Byte` `Mode B` (`signerBitmap(32B) || aggSigG2(256B)`) verifiziert auf Ethereum Prague per `EIP-2537` (`0x000b..0x0011`, `0x000f` Pairing $e(\text{PK}_{\text{agg}}, H_{\mathbb{G}_2}(m)) \cdot e(-G_1, \sigma_{\text{agg}}) = 1_{\mathbb{G}_T}$) + `EIP-7951` (`0x0100`), samt `30-Tage` Kaltflucht.
- **Taproot & `0 bps` Atomic Swaps:** `BIP-341` $Q = P_{\text{agg}} + \operatorname{int}(H_{\text{TapTweak}}(x(P_{\text{agg}}) \parallel m_{\text{CSV}})) G_{\text{k1}}$, `50.000,0000 SPX` Kaution (`35d` Entsperrung > `4.320` BTC / `17.280` LTC `OP_CSV`), `verify_bip340_schnorr_cpp`, `PROTOCOL_FEE_BPS = 0`.

---

## 6. `__uint128_t` Token-Erhaltung, Mechanismus C, Solvenz & Governance

- **Mechanismus C (`4000 / 3000 / 2000 / 1000` + `5000` bps):** Aus Gebührenpool $F$: $G_{\text{pool}} = 40\,\%$, $V_{\text{fee}} = 30\,\%$, $B_{\text{direct}} = 10\,\%$, $T_{\text{gross}} = 20\,\%$ + Rundungsreste, gefolgt von $B_{\text{mechC}} = \lfloor T_{\text{gross}}/2 \rfloor \implies$ **`40 %` Generatoren · `30 %` Validatoren · `20 %` Stillgelegt (`10 %` Direct + `10 %` Mechanismus C) · `10 %` Netto-Schatzkammer (`spade.treas`)**.
- **Quarter-Kelly & Theorem 7.1:** $\max_{\omega} \operatorname{Haftung}(\omega) \le \lfloor V_{\text{avail}} \cdot \text{kelly\_bps}/10000 \rfloor$; bei Bot Vaults ($C_{\text{sub}} \ge 15\,\%$, `80/20` HWM, $\Pi_{\max} \le C_{\text{sub,0}} - 1$) folgt $\Pi_{\text{net}}(\Delta) \le -1 < 0$.
- **Opfer-Zuerst `50/30/20` Slashing & `spade.gov`:** `(a)->(b)->(c)->(d)` Einzug; $R_{\text{victim}}$ zuerst (`100 %`), Überschuss $30\,\%$ Burn / $20\,\%$ Bounty / $50\,\%$ Jackpot; `50.000,0000 SPX` Antragsminimum, `72h` Cooldown, `>= 48h` (`172.800 s`) `eosio.msig`.
- **Post-Quanten-Suite (`cpp/libsp8de_pqc`), `SP8DE_QRATCHET_V1` & `spade.cert` (`63.710 B` WASM32, Spin #4):**
  - **KEMs:** `ML-KEM-768` (`ek=1.184 B, ct=1.088 B`, `0,341 ms`), CNSA 2.0 Level 5 `ML-KEM-1024` (`ek=1.568 B, dk=3.168 B, ct=1.568 B`, `0,489 ms`), Hybrid `X-Wing` (`X25519 + ML-KEM-768`, `pk=1.216 B, ct=1.120 B`, `3,935 ms`, `134 B` `SHA3-256` Kombinierer $\text{ss} = \operatorname{SHA3-256}(\text{ss}_M \parallel \text{ss}_X \parallel \text{ct}_X \parallel \text{pk}_X \parallel \texttt{0x5c2e2f2f5e5c})$).
  - **Zwei unabhängige PQ-Signaturfamilien:** NIST FIPS 204 `ML-DSA-65` (`pk=1.952 B, sig=3.309 B`, `0,351 ms`) & `ML-DSA-87` (`pk=2.592 B, sig=4.627 B`, `0,574 ms`, $q = 8.380.417$, `ctx = "spade.cert:v1"`) sowie reines **`SHA-256` `WOTS+`** (`w=16, n=32, len=67`, `pk=32 B, sig=2.144 B`, `0,333 ms`; `83 B` `SP8DE_WOTS_SK1` / `SP8DE_WOTS_F1`, `2.196 B` `SP8DE_WOTS_PK_V1` — null Gitter- und null ECC-Annahmen).
  - **Epochen-Ratchet (`SHAKE-256`, Rate `136 B`, Pad `0x1F`):**
    $$CK_{e+1} \parallel \text{seed}_0 \parallel \dots \parallel \text{seed}_{n-1} = \operatorname{SHAKE256}\!\Big(\texttt{"SP8DE\_QRATCHET\_V1"} \parallel CK_e \parallel Q_{\text{mix}} \parallel \text{chain\_id} \parallel \operatorname{LE64}(e) \parallel n \parallel |\text{acct}| \parallel \text{acct}\Big)$$
    über $n \in [2, 5]$ Slots (`62 B` `SP8DE_QRING_SLOT_V1`, `83 B` `SP8DE_QRING_NODE_V1` -> `32 B` `ring_merkle_root`, `113 B` `SP8DE_QRING_VERIFY_V1`, `141 B` `SP8DE_QRING_ROTATE_V1`, Auslöser `5` Aktionen / `300 s`, monotones `wots_next_index`, `1,0 s` `emergfreeze`), `7` Tabellen (`config`, `keyrings`, `caescrow`, `corpcas`, `certbatches`, `workloads`, `notarylog`), `18` Aktionen (`init`, `setsymbol`, `setpaused`, `initring`, `rotatering`, `verifyring`, `emergfreeze`, `regcorpca`, `pubcertbatch`, `revokebatch`, `cascaderev`, `checkbatch`, `withdrawesc`, `bindworkload`, `notarize`, `quarantine`, `unquarantine`, `slashca` mit **100 % Opfer-Zuerst** $R_{\text{victim}} = \min(B, L)$ + `50/30/20` in `__uint128_t`), sowie `Ristretto255` Konstantzeit-Härtung (`point_scalarmult_ct`) & *fail-closed* `zk-bls.worker.js`.
  - **Theorem 8.1 (`G-QRATCHET`):** Bei verpflichtendem `WOTS+` und streng monotonem `wots_next_index` reduziert sich Fälschung selbst bei gleichzeitigem Bruch von ECC & Gittern auf `SHA-256`-Invertierung ($\le O(q_{\text{QRO}}^2 / 2^{256})$), während $\ge 1$ ehrlicher `QCicada` in $Q_{\text{mix}}$ nach einer Rotation volle Post-Compromise Forward Secrecy wiederherstellt ($\le O(q_{\text{QRO}} / 2^{\lambda/2})$). $\blacksquare$

---

## 7. Deterministische 13-Verträge WASM32 + ABI Lock-Matrix & Pre-Mainnet-Tore (`C-01`..`C-07`)

| Artefakt (`wasm32-freestanding` / ABI) | Konto / Ziel | Bytes | Fixierter SHA-256 Digest |
| :--- | :--- | :--- | :--- |
| **`paradice.wasm`** (`106` Aktionen, CT `Ristretto255`) | `paradice.app` | `910.596 B` | `sha256:677f83e1f40e898ed7222b569f9d5cf27634d238d40ea702da8de8642c390657` |
| **`paradice.abi`** | `paradice.app` | `132.649 B` | `sha256:b1ecb2bca38d665c0ae18d2d140075f4e4f8fc42f9cf92c28d66304cd8a41f7b` |
| **`qrandom_paradice.wasm`** (`46` Aktionen, CT `Ristretto255`) | `qrandom.para` | `222.288 B` | `sha256:ec627f1e639f57e2e9de89c715266bc6beacd2fffa566267158d952aca501b93` |
| **`qrandom_paradice.abi`** | `qrandom.para` | `48.473 B` | `sha256:3388bbc051a90a0ff8c8967b7084f6381811d619e1a4a3d860c45bdb566ddf6c` |
| **`sp8de_roulette.wasm`** (`13` Aktionen) | `spade.roul` | `68.930 B` | `sha256:220daead786ecdd255a0cad52671dfed0d4020534ee571611cb1c8437eee92d3` |
| **`sp8de_roulette.abi`** | `spade.roul` | `18.789 B` | `sha256:0728064407567d2a5fd3b5e061cb68784b87bb96fd8b27c25d25282cd03da46e` |
| **`sp8de_arcade.wasm`** (`20` Aktionen) | `spade.arcade` | `101.826 B` | `sha256:03c81e84bf0c9c04bdd3d3c7c6a56e278d03216f2a05d9a88a6857ebb56a065a` |
| **`sp8de_arcade.abi`** | `spade.arcade` | `27.692 B` | `sha256:ae4bdd1b3380b00a71c7f8b950544ce52077d6661d802f5bfb3c557f1961c191` |
| **`sp8de_blackjack.wasm`** (`21` Aktionen) | `spade.bj21` | `114.193 B` | `sha256:acba44c3d6695e080d2ab98d60ee89b305479345c58f1a44e9074ad926601cdc` |
| **`sp8de_blackjack.abi`** | `spade.bj21` | `23.341 B` | `sha256:acd7adc97997e4f554506323099a24eb835c62e6a78c701f2cc907f2562662b1` |
| **`spade_cert.wasm`** (`18` Aktionen, Spin #4 PQ + PKI) | `spade.cert` | `63.710 B` | `sha256:787c0ce66a42d8c323f042443b890bd61588c1634a3335ab60db56300092ee80` |
| **`spade_cert.abi`** | `spade.cert` | `17.328 B` | `sha256:f8ce2322596183ae90da3b6a57100cc41bcc7a34c1e3cbbc38c60bd9a9d39212` |
| **`paradice_verifier_full.wasm`** (`14` Exporte) | Browser & Android | `74.968 B` | `sha256:b2bb51080d8e559a1ac40eb1269a8851bc74f48dc8ce83ab63b924d43cd5c4e1` |
| **`agentguard.wasm`** (`14` Aktionen) | `spade.guard` | `48.548 B` | `sha256:0ae84616e32c27f5d384d3a98689c45f116ee95413810ce9fbe7990bd4be73a2` |
| **`l1guardian.wasm`** (`15` Aktionen) | `spade.l1g` / `spade.frost` | `81.678 B` | `sha256:a15d030c57b3ae60d82fa280b254808955e7edad6baf0c6d656f39db2de21e1a` |
| **`sp8de_htlc.wasm`** (`14` Aktionen) | `spade.htlc` | `60.107 B` | `sha256:03df65c46aef74be8ec18e57e36c65614f6f71065d55efa721ccdd39199e2664` |
| **`spadegov.wasm`** (`18` Aktionen) | `spade.gov` | `54.074 B` | `sha256:3f68cb7f1d01e895035355444420108e79a5cd98b5073a8b3af371bfa0eae315` |
| **`qrandom.wasm`** *(Eingefroren M8)* | `quant.random` | `61.447 B` | `sha256:561b80abc64ddb402fcc9080de8d49a495c17ee54964e77070a6e5bbd2dbdabc` |
| **`spxmigrate.wasm`** *(Eingefroren M8)* | `spade.migr` | `33.919 B` | `sha256:e489dcb6c3e0f8ee44a46b5a8cc73162563ab2c37b0775fbba2675fff133cb25` |
| **`sp8depoker.wasm`** *(Eingefroren M8)* | Legacy M8 Referenz | `358.812 B` | `sha256:ca82ca942c89a09b2e28922dd85064812f86ab4596c7adb3ce53788c1b5f9f43` |

- **`C-01`, `C-02`, `C-04`, `C-05`:** **IM CODE GESCHLOSSEN & GETESTET** (Host C++17/C++20, CT `point_scalarmult_ct`, `ASan+UBSan` `libsp8de_pqc` + `spade.cert`, `74.968 B` WASM, `39/39` Foundry EVM, `500.000+` Fuzz-Runden).
- **`C-03` & `C-06`:** Testnet-Betrieb / Vorbereitung (`>= 3` unabhängige `QCicada`-Betreiber; `15/21` `eosio.prods@active` + `48h` `172.800 s` `eosio.msig` Zeitschloss vor Mainnet).
- **`C-07`:** **OFFEN — NOCH NICHT ABGESCHLOSSEN** (`OPEN — NOT YET COMPLETED`): Zwingende harte Pre-Mainnet-Schranke für ein unabhängiges externes Kryptographie- & Smart-Contract-Sicherheitsaudit über alle `18` Verträge (`13` WASM32 inkl. `spade.cert` + `5` EVM) und `libsp8de_pqc`.

```bash
python3 scripts/verify_paper_constants.py
python3 scripts/build_whitepaper_pdfs.py --check
./sp8de verify --quick --json
```
