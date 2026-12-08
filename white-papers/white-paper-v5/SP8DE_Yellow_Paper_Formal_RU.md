# SP8DE: формальная криптографическая, консенсусная и протокольная спецификация

### *Побайтовые схемы доменного разделения, доказательства Ristretto255 Mental Poker, двухцепочечная финализация Savanna BLS12-381, мультичейн-расчёты и законы сохранения `__uint128_t`*

**ID документа:** `SP8DE-YP-FORMAL-RU` · Флагманская техническая Yellow Paper (`v2.4` Постквантовая спецификация Spin #4 на русском языке)
**Базовый релиз и сеть:** Декабрь 2026 (`v2.4` Spin #4 — семейство **Paradice** `paradice.{app,roul,arc,bj}` · единый селектор **La Fortuna** · постквантовый стек **`SP8DE_QRATCHET_V1` и `spade.cert`** (`13` WASM32 + `5` EVM = `18` контрактов) · двухтокенная модель **`SPAX` и `QRC`** · `sp8de` CLI `v2.3.0` · Casino APK `v2.1` · Studio `v0.8.0`) · Antelope Spring `1.0.3` Savanna (`chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`)
**Сопутствующие издания:** [Флагманская Белая книга (`SP8DE_White_Paper_Human_RU.md`)](SP8DE_White_Paper_Human_RU.md) · [Досье аудита 18 смарт-контрактов (`SP8DE_Smart_Contract_Audit_Dossier_v2.2_RU.md`)](SP8DE_Smart_Contract_Audit_Dossier_v2.2_RU.md) · Автоматический верификатор: `python3 scripts/verify_paper_constants.py` (`/ ./sp8de verify --quick`)

---

## 1. Обозначения, примитивы и детерминированная модель переходов состояний

### 1.1 Соглашения о сериализации байтов и конкатенации
Во всей настоящей спецификации:
- $A \parallel B$ обозначает **однозначную конкатенацию массивов байтов** (никогда не арифметическое сложение в поле или кольце до хеширования).
- $\operatorname{LE16}(x), \operatorname{LE32}(x), \operatorname{LE64}(x)$ обозначают `2-`, `4-` и `8-байтные` беззнаковые целочисленные кодировки little-endian; $\operatorname{BE32}(x), \operatorname{BE256}(x)$ — кодировки big-endian.
- Все консенсусные переходы состояний исполняются внутри детерминированных однопоточных модулей C++17 `wasm32-freestanding` (`scripts/build_contracts_wasm32_zig.py`, `0` импортов WASI, `0` инструкций IEEE-754 `f32`/`f64`) над точными целыми числами `int64_t` и `__uint128_t` (`1.0000` токен = $10^4$ атомарных единиц; знаменатель базисных пунктов $\text{BPS\_DENOM} = 10,000$).
- Пусть $\sigma_h$ обозначает глобальное состояние реестра на высоте блока Antelope Spring `1.0.3` Savanna $h$ ($\Delta_b = 500\text{ мс}$):

$$\sigma_{h+1} = \Upsilon\!\left(\sigma_h,\; T_h,\; \mathcal{E}_h\right)$$

где $T_h$ — упорядоченная последовательность аутентифицированных транзакций в блоке $B_h$, $\mathcal{E}_h$ — последовательность аппаратно подписанных переходов фотонной энтропии, а $\sigma_h = (\sigma^{\text{tok}}_h, \sigma^{\text{qrng}}_h, \sigma^{\text{para}}_h, \sigma^{\text{guard}}_h, \sigma^{\text{l1}}_h, \sigma^{\text{htlc}}_h, \sigma^{\text{gov}}_h, \sigma^{\text{migr}}_h)$ разделяет состояние между каноническими аккаунтами L1:

| Аккаунт | Каталог исходного кода / Цель | Роль и консенсусный инвариант |
| :--- | :--- | :--- |
| **`eosio.token`** | Системный токен Antelope | Нативный **`4,SPAX`** ($S_{\max} = 8,888,888,888.0000\text{ SPAX} = 88,888,888,880,000$ ед.; до Spin #4 в C++ — символ `4,SPX` / `8,888,888,888.0000 SPX`) |
| **`qrandom.para`** | `code/EOS-smart-contracts/qrandom_paradice/` | Реестр PoP `QCicada` (`reggenhw2`, `rekeygen`), селектор **La Fortuna** + Feldman VSS, **`4,QRC`** (*Кредиты квантовой случайности*, в C++ до Spin #4 — `4,QRNG`) **предоплаченные непередаваемые утилитарные кредиты** |
| **`paradice.app`** | `code/EOS-smart-contracts/paradice/` | Канонический Ristretto255 Mental Poker (`rekeyslots`, `authsession`), Spin & Go, кости и 4 пула четверти Келли (`dice.lp`, `spin.lp`, `rake.lp`, `odds.amm`) |
| **`spade.roul` / `spade.arcade` / `spade.bj21`** | `code/EOS-smart-contracts/sp8de_{roulette,arcade,blackjack,game_sdk}/` | Модульное семейство **Paradice** (`paradice_game_sdk`: `EntropyPoolMode = 0..3`, рулетка `4,294,967,289`, 16-битный Plinko, Crash, 312-карточный Blackjack) |
| **`spade.cert`** | `code/EOS-smart-contracts/spade_cert/` | Spin #4: кольца `2..5` ротируемых PQ-ключей (`SP8DE_QRATCHET_V1`: `ML-DSA-65/87`, `WOTS+` `SHA-256`, `P-256`; `wots_next_index`; `1.0 с` `emergfreeze`) + корпоративная PKI и `100%` Victim-First `slashca` |
| **`spade.guard`** | `code/EOS-smart-contracts/agentguard/` | Конституция политик `SP8DE_INTENT_V1`, фильтр селекторов, стоп-кран `pauseagent` за `1.0 с`, восстановление `@owner` за `7 дн.` |
| **`spade.l1g`** | `code/EOS-smart-contracts/l1guardian/` | Сейфы Taproot Bitcoin/Litecoin `BIP-327` ($\nu=2$) `MuSig2` + `RFC 9591` `FROST` (`>= 50k SPAX` залог, анбонд `35 дн.`) |
| **`spade.htlc`** | `code/EOS-smart-contracts/sp8de_htlc/` | Кроссчейн SHA-256 HTLC и `33B` адаптор-свопы Шнорра (`PROTOCOL_FEE_BPS == 0`) |
| **`spade.gov`** | `code/EOS-smart-contracts/spadegov/` | Референдумы стейка + залогов генераторов (порог `50k SPAX`, охлаждение `72 ч`, таймлок `eosio.msig` `>= 48 ч`) |
| **`spade.migr`** | `code/EOS-smart-contracts/spxmigrate/` | Безэмиссионный (`0` прав `issue`) Keccak-256 Merkle-эскроу `1:1` со снимка Ethereum ERC-20 (`#26387083`) |

**Инвариант неизменности замороженного ядра (`13` WASM32 + `5` EVM = `18` контрактов):** Среди всех **13 смарт-контрактов Antelope C++17 `wasm32-freestanding`** (`10` активных модулей Track B, включая `spade_cert` + `3` замороженных модуля Milestone M8: `qrandom`, `spxmigrate`, `sp8depoker`) и **5 контрактов Solidity `0.8.24` Prague EVM** (`Sp8deQuantumSmartAccount.sol`, `Sp8deAtomicSwap.sol`, `Sp8deAgentPaymaster.sol`, `SPXBurnEscrowV2.sol` и замороженный M8 `SPXBurnEscrow.sol`) все `25` файлов Milestone M8 сохраняются побитово неизменными (`sha256:064d89068ac97363fae6d737f4cafbcb8506c09955c53cca271579480f552120`).

---

## 2. Модель нарушителя и определения криптографических игр безопасности (`G-FINAL`..`G-UNLINK`)

Пусть $\mathcal{A}$ — произвольный вероятностный полиномиальный (`PPT`) нарушитель (а $\mathcal{Q}$ — квантовый полиномиальный нарушитель для Раздела 8 `ML-KEM-768`) при шести явных допущениях:
1. **Византийский предел финализаторов:** Суммарный вес скомпрометированных финализаторов Savanna удовлетворяет $\sum_{i \in \mathcal{C}} w_i < \lfloor W_{\text{total}} / 3 \rfloor + 1$.
2. **Нечестное большинство за покерным столом:** За $n$-местным столом ($2 \le n \le 6$) $\mathcal{A}$ может контролировать до $n - 1$ чужих мест, все сетевые релееры и всех производителей блоков одновременно.
3. **Пороговый предел стражей:** В любом комитете $(t, n_{\text{comm}})$ с $2 \le t < q_{\text{ack}} \le n_{\text{comm}}$ скомпрометировано не более $t - 1$ стражей.
4. **Разнообразие фотонной энтропии:** В любом многогенераторном маяке ($k \ge 3$), клубном кворуме $(k, m)$ ($k \ge 1$), гибридном пуле `Mode 3` или постквантовом смесителе ($k \ge 2$) хотя бы один модуль `QCicada` или анклав `:7852` честен и вносит условную мин-энтропию $H_\infty \ge \lambda$ (сырая физическая мин-энтропия $H_\infty \ge 0.75\text{ бит/бит}$).
5. **Недоверенный хост и интерфейс:** DOM браузера, UI-потоки смартфона и процессы языковых моделей считаются враждебными; приватные скаляры изолированы в OTP-кремнии `QCicada`, `AndroidKeyStore` / `TPM 2.0` / `0600` анклавах (`127.0.0.1:7852`) или внешних холодных кошельках (`EEP-7 esr://`).
6. **Злонамеренный вендор кремния ($\mathcal{A}_{\text{vendor}}$):** В режимах `EntropyPoolMode = 1, 2, 3` производитель чипов знает все заводские серийные номера $\{\text{serial}_j\}$, все заводские OTP-ключи $\{PK_{\text{chip}, j}\}$, адреса доставки покупателей и весь публичный реестр SP8DE, при условии что участники не раскрывают ему свои локальные ключи `:7852` $PK_{\text{enclave}}$ по внешним каналам.

| Игра | Целевой модуль | Примитив и задача | Формальное свойство и оценка преимущества |
| :--- | :--- | :--- | :--- |
| **`G-FINAL`** | Savanna 2-Chain QC (`libsp8de_bls`, `Sp8deQuantumSmartAccount.sol`) | `BLS12-381` (`G2ProofOfPossession`), co-CDH + RFC 9380 RO | Обязательный `PopVerify` блокирует rogue-key; финализация двух конфликтующих блоков $B_h \ne B'_h$ требует $\ge \lfloor W_{\text{total}}/3 \rfloor + 1$ двойных подписей: $\operatorname{Adv}^{\text{fork}}_{\mathcal{A}}(\lambda) \le \operatorname{negl}(\lambda)$. |
| **`G-BLUFF`** | Послотовый Mental Poker (`paradice.cpp::rekeyslots`) | RFC 9496 **Ristretto255** ($\ell \approx 2^{252}$), `DDH` в $\mathbb{G}$ | Независимые ключи $\{PK_{j,s}\}$ гарантируют, что `ACT_FOLD` раскрывает только $\{x_{j,s} : s \in U_{\text{undealt}}\}$; различение сброшенных $(c_0, c_1)$ ограничено $\Pr[\mathcal{A} \text{ wins}] \le \frac{1}{2} + \operatorname{negl}(\lambda)$. |
| **`G-EVAL`** | Шоудаун с нулевым разглашением (`eval_snark_verifier.hpp`) | **Кольцевой 1-из-$m$ Chaum–Pedersen DLEQ (AOS)** (`SP8DE_EVAL_V2`) | Специальный HVZK и вычислительная корректность при DL в $\mathbb{G}$ (SHA-512 RO, `0` доверенной установки): подделка ранга $s' \ne \operatorname{eval\_7}(c_0, c_1, \text{board})$ пренебрежимо мала. |
| **`G-TICKET`** | Неотменяемая энтропия (`qrandom_paradice.hpp`) | **Схема Фельдмана $(t, n_{\text{comm}})$ VSS** над Ristretto255 | Обязательство $C_0 = a_0 G$ ($0 < a_0 < \ell$) однозначно фиксирует $a_0$; при $\text{ack\_count} \ge q_{\text{ack}} \ge t$ любые $t$ долей восстанавливают тот же $a_0$ в `recovticket`. |
| **`G-SESSION`** | Сессионные ключи (`paradice.cpp::authsession`) | NIST P-256 (`EIP-7951` / `SIG_R1_` low-$S$), `EUF-CMA` | Компрометация `PUB_R1_sess` (`player@spade.play`, `TTL <= 7200 с`) ограничена ходами за `table_id` до `revokesess`; вероятность вызова `eosio.token::transfer` тождественно равна `0`. |
| **`G-L1`** | Безмостовые EVM и Taproot (`Sp8deQuantumSmartAccount.sol`, `l1guardian`) | `EIP-7951` + `EIP-2537`; `BIP-327` ($\nu=2$) + `FROST` + `BIP-340` | Двухзамковая `EUF-CMA` + защита $\nu=2$ от атаки `ROS`; несанкционированная подпись стража даёт `64B` свидетельство слэшинга `BIP-340`; холодный выход `30 дн.` EVM и `4,320` блоков BTC. |
| **`G-HTLC`** | Кроссчейн-свопы (`sp8de_htlc`, `Sp8deAtomicSwap.sol`) | Прообраз SHA-256 + DL адаптора secp256k1 | Атомарная консервация стоимости при неизменяемом `PROTOCOL_FEE_BPS == 0` и межсетевом запасе времени $\Delta T_{\text{cross}} \ge 3,600\text{ с}$. |
| **`G-GOV`** | Двухконтурное управление (`spadegov.hpp` + `eosio.msig`) | Пороги `__uint128_t` + блокировка стейка | `locked_until_sec >= voting_ends_at` + охлаждение `259,200 с` (`72 ч`) ограничивают каждую единицу `SPAX` не более чем `1` голосом; исполнение ждёт $\ge 172,800\text{ с}$ (`48 ч`). |
| **`G-PQC` / `G-CUSTODY`** | Транспорт PQC и ключи (`libsp8de_pqc`, `bip39_recovery.py`) | NIST FIPS 203 `ML-KEM-768/1024` + гибридный `X-Wing` + биективный `BIP-39` | `IND-CCA2` секретность против $\mathcal{Q}$ (`k >= 2` QRNG XOR; `SHA3-256` комбинатор `X-Wing`); исключение неутрачиваемых `@owner` и непостоянных `:7852` (`O_CREAT\|O_EXCL` `0600`) ключей. |
| **`G-UNLINK`** | Суверенные пулы (`entropy_pool_policy.hpp`) | Разделение ключей `:7852` + `82 B` `"SP8DE_POOL_DEV_V1"` и `84 B` `"SP8DE_HYBRID_POOL_V1"` | Вендор чипов $\mathcal{A}_{\text{vendor}}$ не может связать серийные номера со столами ($\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) \le \operatorname{negl}(\lambda)$); `0` смещения при $L_M = \lfloor 2^{32}/M \rfloor \cdot M$. |
| **`G-QRATCHET`** | Кольца `2..5` PQ-ключей (`spade.cert`, `libsp8de_pqc`) | Кворум `>= 2` семейств (`ML-DSA-65/87` + чистый `SHA-256` `WOTS+` + `P-256`) + `SHAKE-256` QRNG-рэтчет | Многосемейная `EUF-CMA` стойкость против $\mathcal{Q}$ даже при одновременном взломе ECC и решёток (при обязательном `WOTS+` и монотонном `wots_next_index`); посткомпромиссная прямая секретность после одной ротации с $\ge 1$ честным `QCicada`. |

---

## 3. Побайтовые схемы фотонной энтропии, автомат суверенных пулов и теорема `G-UNLINK`

### 3.1 Каноническая кривая NIST P-256 и проверка low-$S$ подписей
Модули `qrandom_paradice.hpp` и `ristretto255_dleq.hpp` проверяют принадлежность точки кривой над $\mathbb{F}_{p_{256}}$ ($p_{256} = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1$, $Y^2 \equiv X^3 - 3X + B \pmod{p_{256}}$) и строгую каноничность нижней половины порядка группы:

$$N_{\text{P256}} = \texttt{0xFFFFFFFF\_00000000\_FFFFFFFF\_FFFFFFFF\_BCE6FAAD\_A7179E84\_F3B9CAC2\_FC632551}$$

$$N_{\text{P256}} / 2 = \texttt{0x7FFFFFFF\_80000000\_7FFFFFFF\_FFFFFFFF\_DE737D56\_D38BCF42\_79DCE561\_7E3192A8}$$

Каждая подпись `eosio::signature` (`66 байт`: `1B` вариант `0x01` + `1B` заголовок $h \in [31, 34]$ + `32B` $r_{\text{be}}$ + `32B` $s_{\text{be}}$) обязана удовлетворять $1 \le r < N_{\text{P256}}$, $1 \le s \le \lfloor N_{\text{P256}} / 2 \rfloor$ и `eosio::assert_recover_key(digest, sig, expected_pubkey)`.

### 3.2 Точные побайтовые раскладки: `72B` `<HBBI`, `100B` Batch-A, `138B` Cert, `142B` Voucher, `183B` Bind и `101B` `rekeygen`

```text
[1] 72-байтный аппаратный сертификат `<HBBI` (`qrandom_paradice.hpp:237-254`, `ristretto255_dleq.hpp:1651-1696`)
Смещение (Hex)   Байт    Поле              Тип и консенсусный инвариант
--------------   -----   ---------------   -------------------------------------------------------------------
0x00..0x01         2 B   reserved_zero     uint16_le == 0x0000
0x02               1 B   hw_major          uint8 >= 1  (отклоняет устаревшие `<HHI`, где байт 0x02 == 0)
0x03               1 B   hw_minor          uint8
0x04..0x07         4 B   device_serial     uint32_le > 0 (совпадает с серийным номером в `devbind`)
0x08..0x27        32 B   pubkey_x_be       Аффинная координата X NIST P-256 (big-endian, < p_256)
0x28..0x47        32 B   pubkey_y_be       Аффинная координата Y NIST P-256 (Y^2 == X^3 - 3X + B mod p_256)
--------------   -----   ---------------   -------------------------------------------------------------------
Итого = 72 B   | Подписывается CA над 138-байтным прообразом `SP8DE_HBBI_CERT_V2`:
  138 B = "SP8DE_HBBI_CERT_V2" (18B) || chain_id (32B) || LE64(self) (8B) || LE64(owner) (8B) || cert_72b (72B)

[2] 100-байтный Merkle-лист заводской партии Batch-A (`qrandom_paradice.hpp:192-210`)
  100 B = "SP8DE_HWBATCH_LEAF_V1:" (22B) || LE64(batch_id) (8B) || LE32(serial) (4B) || maj (1B) || min (1B) || XY (64B)
  Проверяется сортированными парами SHA-256 (`min(a,b) || max(a,b)`, `MAX_HWBATCH_MERKLE_DEPTH = 32`).

[3] 142-байтный ваучер анклава DevReg (`qrandom_paradice.hpp:344-377`, `reggenhw2`)
  142 B = "SP8DE_ENCLAVE_VOUCHER_V1" (24B) || chain_id (32B) || LE64(self) (8B) || LE64(owner) (8B) ||
          LE32(device_serial) (4B) || stick_comp33 (33B) || enclave_comp33 (33B)

[4] 183-байтный прообраз привязки хост-анклава (`qrandom_paradice.hpp:382-413`, `reggenhw2`)
  183 B = "SP8DE_QRNG_ENCLAVE_BIND_V1" (26B) || chain_id (32B) || LE64(self) (8B) || LE64(owner) (8B) ||
          LE64(chip_id) (8B) || LE32(serial) (4B) || stick_comp33 (33B) || nonce_32b (32B) || qc51_digest_32b (32B)

[5] 166-байтный прообраз ротации ключа анклава (`qrandom_paradice.hpp:497-526`, закрытие `C-02` `rekeygen`)
  166 B = "SP8DE_REKEYGEN_V2" (17B) || chain_id (32B) || LE64(self) (8B) || LE64(owner) (8B) || LE32(serial) (4B) || stick_comp33 (33B) || nonce_32b (32B) || qc51_digest_32b (32B)
  Проверяет `!quarantined`, уникальность `bypubkey` и `now >= last_rekey_at + MIN_REKEYGEN_COOLDOWN_SEC` (`86,400 с` = 24 ч) в `genkeyrots`.
```

### 3.3 Гистерезис NIST, точная формула *La Fortuna*, Feldman VSS и пороги отбора (`C-05`)
1. **Карантинный автомат (`qrandom_paradice.cpp:1520–1565`):**
   $$Q_{\text{raw}} < 8000 \lor \text{hard\_fault} \implies (\text{quarantined} \leftarrow \texttt{true},\; Q_{\text{eff}} \leftarrow 0,\; \text{streak} \leftarrow 0)$$
   $$\text{quarantined} \land Q_{\text{raw}} \ge 9000 \text{ в течение } 3 \text{ последовательных эпох } (e_{t} > e_{t-1}) \implies (\text{quarantined} \leftarrow \texttt{false},\; Q_{\text{eff}} \leftarrow Q_{\text{raw}})$$
2. **Побайтовая формула *La Fortuna* (`la_fortuna.hpp:50–83`):** Для высоты блока $B_{\text{num}}$, префикса $B_{\text{prefix}}$, плательщика $A_{\text{payer}}$, времени $T_{\mu\text{s}}$ и пяти квантовых слов `uint16` $r_0, \dots, r_4$:
   $$H_{\text{quantum}} = \operatorname{SHA256}\!\left(\operatorname{BE256}\!\left(\sum_{k=0}^{4} \operatorname{BE256}\!\big(\operatorname{SHA256}(\operatorname{LE16}(r_k))\big) \bmod 2^{256}\right)\right)$$
   $$N_{\text{win}} = \operatorname{SHA256}\!\Big(\underbrace{\operatorname{LE32}(B_{\text{num}}) \parallel \operatorname{LE32}(B_{\text{prefix}}) \parallel \operatorname{LE64}(A_{\text{payer}}) \parallel \operatorname{LE64}(T_{\mu\text{s}})}_{24\text{ B}} \;\parallel\; \underbrace{H_{\text{quantum}}}_{32\text{ B}}\Big) \quad (56\text{ B})$$
3. **Билеты Фельдмана $(t, n_{\text{comm}})$ VSS (`ristretto255_dleq.hpp:1336–1437`):** Коммит подписывает `146 B` `"SP8DE_TICKET_HW_V3"` над `commit_hash = SHA256("SP8DE_TICKET_V2" || LE64(chip_id) || LE64(seq_num) || C_0)` (`63 B`). Страж $x_g \ge 1$ проверяет долю по схеме Горнера $y_g \cdot G \stackrel{?}{=} C_0 + x_g \cdot (C_1 + x_g \cdot (C_2 + \dots))$, а `recovticket` восстанавливает $a_0$ в $\mathbb{Z}_\ell$:
   $$a_0 = \sum_{i=0}^{t-1} y_i \prod_{j=0,\, j \ne i}^{t-1} \frac{-x_j}{x_i - x_j} \pmod{\ell}, \qquad a_0 \cdot G == C_0$$
4. **Отбор *La Fortuna* без смещения по модулю (`rejection_sampler.hpp`, `C-05`):** Для любого модуля $M \in [2, 2^{31}]$ компилятор проверяет:
   $$L_M = \left\lfloor \frac{2^{32}}{M} \right\rfloor \cdot M \qquad \big(\texttt{static\_assert}(L_M \bmod M == 0)\big)$$
   Для Spin & Go ($M = 10^6$) $L_{10^6} = 4,294,000,000$ (`"SP8DE_SPIN_REJ_V1"` на хвосте `0.0225%`, $\mathbb{E}[M] = 2.850000\times = 95.00\%$ RTP); для европейской рулетки ($M = 37$ в `spade.roul`) $L_{37} = 116,080,197 \times 37 =$ **`4,294,967,289`** (отклоняются ровно `7` значений `4,294,967,289..295`).

### 3.4 Автомат четырёх режимов `EntropyPoolMode` (`0..3`) и Теорема 3.1 (`G-UNLINK`)

```text
[6] 82-байтное солёное обязательство клубного устройства (`entropy_pool_policy.hpp`, `EntropyPoolMode = 2, 3`)
  82 B = "SP8DE_POOL_DEV_V1" (17B) || table_salt_32b (32B) || enclave_comp33 (33B) -> C_i = SHA256(buf[0..81])

[7] 84-байтный прообраз гибридного смешивания (`entropy_pool_policy.hpp`, `EntropyPoolMode = 3`)
  84 B = "SP8DE_HYBRID_POOL_V1" (20B) || n_public_rep_32b (32B) || n_friends_32b (32B) -> N_final = SHA256(buf[0..83])
```

| `EntropyPoolMode` | Идентификатор | Условие допуска и кворума | Вычисление зерна раунда $N_{\text{final}} \in \{0,1\}^{256}$ |
| :--- | :--- | :--- | :--- |
| **`0`** | `PUBLIC_REPUTATION_POOL` | Залог $\ge 100,000\text{ SPAX}$, $\neg\text{quarantined}$, $Q_{\text{eff}} \ge 9500\text{ bps}$ | $N_{\text{public\_rep}}$ из `qrandom.para` **La Fortuna** `draw5` / `drawbeacon` |
| **`1`** | `OWN_DEVICES_ONLY` | $1 \le |\mathcal{D}_T| \le 16$ переиспользуемых `:7852` ключей `PUB_R1_` (`0` доп. залога) | Подписанный low-$S$ `SIG_R1_` вклад анклава с доменным тегом раунда |
| **`2`** | `FRIENDS_AND_FAMILY_QUORUM` | $1 \le k_{\min} \le m \le 16$ анклавов круга в $\mathcal{D}_T$ или солёном $\mathcal{C}_T$ (`82 B`) | $\operatorname{SHA256}(\texttt{"SP8DE\_POOL\_DRAW\_V1"} \parallel \operatorname{LE64}(\text{table\_id}) \parallel \operatorname{LE64}(\text{round\_id}) \parallel \bigoplus_{r=1}^{k} e_{i_r})$ |
| **`3`** | `HYBRID_PUBLIC_XOR_FRIENDS` | Валидный публичный `Mode 0` **и** валидный клубный `Mode 2` кворум | $\operatorname{SHA256}(\texttt{"SP8DE\_HYBRID\_POOL\_V1"} \parallel N_{\text{public\_rep}} \parallel N_{\text{friends}})$ (`84 B`) |

**Теорема 3.1 (Несвязуемость вендора `G-UNLINK` и равномерность при `1`-из-`$(k+1)$` честном узле).** *В модели случайного оракула `SHA-256` ($\lambda = 256$, не более $q_{\text{RO}}$ запросов оракула) при отсутствии раскрытия пары $(PK_{\text{enclave}}, \text{serial}_j)$ производителю $\mathcal{A}_{\text{vendor}}$ по внешним каналам:*
1. ***(Несвязуемость розничных серийных номеров со столами):*** $\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) \le \frac{q_{\text{RO}}}{2^{256}} = \operatorname{negl}(\lambda)$.
2. ***(Стойкость к сговору и `0` смещения по модулю):*** *В режимах `Mode 2` ($k \ge 1$) и `Mode 3`, если хотя бы один анклав или публичный генератор $i^*$ вносит условную мин-энтропию $H_\infty(X_{i^*} \mid \text{view}_{\mathcal{A}}) \ge \lambda$, то $\operatorname{Adv}^{\text{G-UNLINK-MIX}}_{\mathcal{A}}(\lambda) \le \frac{q_{\text{RO}}}{2^{\lambda}}$, а выход под порогом $L_M = \lfloor 2^{32}/M \rfloor \cdot M$ имеет условное смещение по модулю тождественно равное `0`.*

*Доказательство.* **(Часть 1):** Ключ $(sk_{\text{enclave}}, PK_{\text{enclave}}) \leftarrow \operatorname{KeyGen}(1^\lambda)$ генерируется в локальном анклаве `:7852` независимо от заводских данных $(\text{serial}_{\beta_b}, PK_{\text{chip}, \beta_b})$, а сырые фотонные байты хешируются локально без публикации `0x51`-подписей стика ончейн; для нераскрытых обязательств $C_i^{(T')}$ с независимой солью $\sigma_{T'} \in \{0,1\}^{256}$ вероятность попадания запроса $\mathcal{O}$ в прообраз с $\sigma_{T'}$ не превосходит $q_{\text{RO}} / 2^{256}$. **(Часть 2):** Операция XOR $Z = X_{i^*} \oplus \Delta$ в `Mode 2` и конкатенация в `84 B` прообразе `Mode 3` сохраняют условную мин-энтропию $\ge \lambda$, поэтому вероятность запроса точного прообраза $\le q_{\text{RO}} \cdot 2^{-\lambda}$. Наконец, множество $\{0, \dots, L_M - 1\}$ разбивается ровно на $M$ равномощных классов вычетов размера $L_M / M = \lfloor 2^{32}/M \rfloor$, откуда $\Pr[u_{32} \bmod M = r \mid u_{32} < L_M] = \frac{1}{M}$ тождественно. $\blacksquare$

---

## 4. Уравнения NIZK Ristretto255 Mental Poker (`C-01`) и раскладка `authsession`

### 4.1 Параметры группы RFC 9496, `96 B` `SP8DE_DLEQ_V2` и `18,318 B` `SPZK_SHUF_V2`
Арифметика `ristretto255_dleq.hpp` работает над $\mathbb{F}_{2^{255}-19}$ с простым порядком подгруппы $\ell = 2^{252} + 27742317777372353535851937790883648493$:
- **`96-байтный` Chaum–Pedersen DLEQ (`SP8DE_DLEQ_V2`):** Раскладка `R_1 (32B) || R_2 (32B) || z (32B)` ($z < \ell$, все точки неединичные канонические), вызов Фиата–Шамира $c = \operatorname{HashToScalar}(\texttt{"SP8DE\_DLEQ\_V2"}, G_1 \parallel Y_1 \parallel G_2 \parallel Y_2 \parallel R_1 \parallel R_2 \parallel \operatorname{LE32}(|\text{ctx}|) \parallel \text{ctx})$, проверка:
  $$z \cdot G_1 == R_1 + c \cdot Y_1 \quad \land \quad z \cdot G_2 == R_2 + c \cdot Y_2$$
- **Полное NIZK перемешивания колоды (`SPZK_SHUF_V2`):** Длина $14 + (11D - 1)\cdot 32\text{ байт}$ (**`18,318 байт`** при $D = 52$): проверяет открытия Педерсена, цепочку большого произведения Байера–Грота $(t \cdot z_{u,s} + z_{w,s} - e \cdot z) P_{s-1} + z_{\xi,s-1} H == T_{P,s-1} + e P_s$ и линейную связь шифротекстов Эль-Гамаля.
- **Послотовое выравнивание ключей (`rekeyslots`, закрытие `C-01`) и `SP8DE_EVAL_V2`:** Игрок $j$ подаёт `5,024 байта` (`32B` `seat_pk_shuf || 52 × 96B` DLEQ под `72 B` контекстом `"SP8DE_REKEY_V2"`), доказывая $\pi_{\text{DLEQ}}(G, PK_{j,s} - PK_{j,0}, C^{(n)}_{1,s}, W_{j,s}) = 1$, после чего сумма сдвигов алгебраически сокращает все ключи тасовки $x_{j,0}$:
  $$\tilde{C}_{2,s} = M_{\pi(s)} + \sum_{j} x_{j,0} C^{(n)}_{1,s} + \sum_{j} (x_{j,s} - x_{j,0}) C^{(n)}_{1,s} = M_{\pi(s)} + \left(\sum_{j} x_{j,s}\right) C^{(n)}_{1,s}$$
  Шоудаун `SP8DE_EVAL_V2` (`20B` заголовок + `32B` $c_0$ + $m \times 64\text{ B}$ ответов, $1 \le \text{score} \le 7462$, $m \le 2,162$) замыкает кольцо AOS `1-из-m` при $c_m == c_0$.

### 4.2 Побайтовая спецификация сессионных ключей `authsession` (`@spade.play`)
```text
Действие / Таблица              Байт     Поля и консенсусные ограничения
-----------------------------   ------   -------------------------------------------------------------------------
paradice.app::authsession         55 B   player (8B LE) || table_id (8B LE) || seat_index (1B) ||
                                         session_pubkey (34B: 0x01 R1 + 33B comp P-256) || ttl_sec (4B LE, 1..7200)
paradice.app::revokesess          17 B   player (8B LE) || table_id (8B LE) || seat_index (1B)
paradice.app::expiressess         12 B   caller (8B LE) || max_rows (4B LE)
Дайджест состояния хода          217 B   "SP8DE_PARADICE_STATE_V1" (23B) || chain_id (32B) || self (8B) || prev (32B) || body (122B)
```

---

## 5. Связность 2-Chain QC Savanna (`C-04`), спаривания `EIP-2537` и Taproot `MuSig2 + FROST`

Для блока $B_h$ контракт `Sp8deQuantumSmartAccount.sol` и `p0_daemon` вычисляют `120-байтный` дайджест `finality_data_t` и `139-байтный` дайджест подписи QC:

$$d_{\text{fin}} = \operatorname{SHA256}\!\Big(\operatorname{LE32}(\text{maj}) \parallel \operatorname{LE32}(\text{min}) \parallel \operatorname{LE64}(g_{\text{act}}) \parallel \operatorname{LE64}(g_{\text{pend}}) \parallel \text{action\_mroot}_{32\text{B}} \parallel \text{base\_digest}_{32\text{B}} \parallel \text{parent\_block\_id}_{32\text{B}}\Big) \quad (120\text{ B})$$

$$d_{\text{QC}} = \operatorname{SHA256}\!\Big(\texttt{"EOSIO\_SAVANNA\_QC\_V1"}\;(19\text{ B}) \parallel \operatorname{LE64}(g) \parallel \operatorname{LE64}(r) \parallel \operatorname{LE64}(h) \parallel \text{block\_id}_{32\text{B}} \parallel d_{\text{fin},32\text{B}} \parallel \text{pending\_policy}_{32\text{B}}\Big) \quad (139\text{ B})$$

**Закрытие `C-04`:** Принудительно проверяет `qc2Round == qc1Round + 1`, `qc2BlockNum == qc1BlockNum + 1` и **`parent_block_id == qc1_block_id`**. В режиме Mode B (`288 B`: `32B` `signerBitmap` + `256B` `aggSigG2`) прекомпайл `0x000f` (`BLS12_PAIRING`) проверяет `768-байтный` вход:

$$e\!\left(\sum_{i \in S} PK_i,\;\; H_{\mathbb{G}_2}(m)\right) \cdot e\!\left(-G_1,\;\; \sigma_{\text{agg}}\right) = 1_{\mathbb{G}_T}$$

одновременно с `0x0100` (`EIP-7951` P-256 low-$S$) и 30-дневным холодным выходом. На Bitcoin/Litecoin (`spade.l1g`) выходной ключ `P2TR` $Q = P_{\text{agg}} + \operatorname{int}(H_{\text{TapTweak}}(x(P_{\text{agg}}) \parallel m_{\text{CSV}})) \cdot G_{\text{k1}}$ объединяет двухнонсовый ($\nu = 2$) `BIP-327` `MuSig2` + `FROST` (`MIN_GUARDIAN_BOND_SPX = 50,000.0000 SPAX`, анбонд `3,024,000 с` = `35 дн.`) со скрипт-листом `4,320` блоков BTC (`17,280` LTC) `OP_CSV`, слэшингом долей $z_i \cdot G_{\text{k1}} == R_i + (\lambda_i \cdot e \bmod n_k) \cdot Y_i$ и свопами `spade.htlc` при **`PROTOCOL_FEE_BPS = 0`**.

---

## 6. Законы сохранения `__uint128_t`, Механизм C, платёжеспособность *Paradice* и Теорема 7.1

1. **Консервация Механизма C `4000 / 3000 / 2000 / 1000` bps (`qrandom_paradice.cpp:2095–2200`):** Для пула комиссий $F$ от погашенных **предоплаченных непередаваемых утилитарных кредитов** **`QRC`**:
   $$G_{\text{pool}} = \left\lfloor \frac{F \cdot 4000}{10000} \right\rfloor, \quad V_{\text{fee}} = \left\lfloor \frac{F \cdot 3000}{10000} \right\rfloor, \quad B_{\text{direct}} = \left\lfloor \frac{F \cdot 1000}{10000} \right\rfloor, \quad T_{\text{gross,0}} = F - G_{\text{pool}} - V_{\text{fee}} - B_{\text{direct}}$$
   Остатки целочисленного деления направляются в $T_{\text{gross}}$, обеспечивая точное равенство $\sum_i p^{\text{gen}}_i + \sum_v p^{\text{val}}_v + T_{\text{gross}} + B_{\text{direct}} \equiv F + V_{\text{eff}}$, после чего ровно половина $T_{\text{gross}}$ (`mech_c_burn_bps = 5000`) погашается через `quant.token::retire`, давая итог **`40%` Генераторы · `30%` Валидаторы · `20%` Погашено · `10%` Чистая казна** (`0` потерянных единиц).
2. **Многоисходная четверть Келли (`kelly_vault_guard.hpp`):** Для любого пространства исходов $\Omega$ (включая все `37` ячеек `spade.roul`) до генерации случайности резервируется $\max_{\omega \in \Omega} \operatorname{Liability}(\omega) \le \lfloor V_{\text{avail}} \cdot \text{kelly\_bps} / 10000 \rfloor$, проверенное на `500,000+` раундах дифференциального Python/C++17 и Foundry фаззинга.
3. **Теорема 7.1 (Строгая отрицательность матожидания намеренного слива бота).** *При залоге первого убытка $C_{\text{sub}} / (C_{\text{sub}} + B_{\text{tvl}}) \ge 0.15$ и потолке выплат $\Pi_{\max} \le \min(C_{\text{sub,t}}, \min_m C_{\text{sub,0}}(m), E_{\text{loss}}) - 1$ в режиме `DRAWDOWN_SCALED` $\alpha(\Delta) = \min(1, \Delta / C_{\text{sub,0}})$ любой намеренный убыток $\Delta > 0$ даёт $\Pi_{\text{net}}(\Delta) = \alpha(\Delta)\Pi_{\max} - \Delta_C \le -1\text{ ед.} < 0$.* $\blacksquare$
4. **Приоритетный слэшинг Victim-First `50/30/20`:** Из взысканного залога $S_{\text{collected}}$ сначала выплачивается $R_{\text{victim}} = \min(S_{\text{collected}}, L_{\text{victim}})$ (`100%`), а остаток $E = S_{\text{collected}} - R_{\text{victim}}$ делится на `30%` сжигание, `20%` премию репортёру и `50%` джекпот/казну.

---

## 7. Управление `spade.gov`, провод `EEP-7 esr://`, постквантовый рэтчет `SP8DE_QRATCHET_V1` и контракт `spade.cert`

1. **Математика `spade.gov`:** Порог инициативы `500,000,000` ед. (`50,000.0000 SPAX`); вес $W_{\text{eff}}(v) = S_{\text{gov}}(v) + B_{\text{gen}}(v) + D_{\text{proxy}}(v)$; проверка в `__uint128_t`: $(Y + N + A) \cdot 10000 \ge E_{\text{snap}} \cdot Q_{\text{bps}} \land Y \cdot 10000 \ge (Y + N) \cdot P_{\text{bps}}$ (`5%/60%` стандартные, `10%/66.67%` конституционные; охлаждение вывода `259,200 с` = `72 ч`; таймлок `172,800 с` = `48 ч`).
2. **Автономный C++20 постквантовый стек (`cpp/libsp8de_pqc`, Spin #4):**
   - **KEM:** `ML-KEM-768` (`ek=1,184 B, ct=1,088 B`, `0.341 мс`), CNSA 2.0 Level 5 `ML-KEM-1024` (`ek=1,568 B, dk=3,168 B, ct=1,568 B`, `0.489 мс`), гибридный `X-Wing` (`X25519 + ML-KEM-768`, `pk=1,216 B, sk=32 B, ct=1,120 B`, `3.935 мс`, `134 B` комбинатор $\text{ss} = \operatorname{SHA3-256}(\text{ss}_M \parallel \text{ss}_X \parallel \text{ct}_X \parallel \text{pk}_X \parallel \texttt{0x5c2e2f2f5e5c})$).
   - **Два независимых семейства PQ-подписей:** NIST FIPS 204 `ML-DSA-65` (`pk=1,952 B, sig=3,309 B`, `0.351 мс`) и `ML-DSA-87` (`pk=2,592 B, sig=4,627 B`, `0.574 мс`, $q = 8,380,417$, `ctx = "spade.cert:v1"`), а также чистый хешевый `WOTS+` (`w = 16, n = 32, len = 67`, `pk = 32 B`, `sig = 2,144 B`, `0.333 мс`; `83 B` `SP8DE_WOTS_SK1` / `SP8DE_WOTS_F1`, `2,196 B` `SP8DE_WOTS_PK_V1` — ноль допущений на решётки и кривые).
3. **Побайтовый рэтчет `SP8DE_QRATCHET_V1` и контракт `spade.cert` (`63,710 B` WASM32, `18` действий, `7` таблиц):**
   - **Вывод эпохи (`SHAKE-256`, rate `136 B`, pad `0x1F`):**
     $$CK_{e+1} \parallel \text{seed}_0 \parallel \dots \parallel \text{seed}_{n-1} = \operatorname{SHAKE256}\!\Big(\texttt{"SP8DE\_QRATCHET\_V1"} \parallel CK_e \parallel Q_{\text{mix}} \parallel \text{chain\_id} \parallel \operatorname{LE64}(e) \parallel n \parallel |\text{acct}| \parallel \text{acct}\Big)$$
     где $Q_{\text{mix}} = \bigoplus_{r=1}^m q_r$ ($m \ge 2$ независимых стиков `QCicada`), $n \in [2, 5]$, `62 B` лист `"SP8DE_QRING_SLOT_V1"`, `83 B` узел `"SP8DE_QRING_NODE_V1"` -> `32 B` `ring_merkle_root`, `113 B` дайджест проверки `"SP8DE_QRING_VERIFY_V1"`, `141 B` дайджест ротации `"SP8DE_QRING_ROTATE_V1"` (триггер `5` действий / `300 с`, монотонный `wots_next_index`, стоп-кран `emergfreeze` за `1.0 с`).
   - **Таблицы (`7`) и действия (`18`):** `config`, `keyrings`, `caescrow`, `corpcas`, `certbatches` (глубина 32 до $2^{32}$ сертификатов), `workloads`, `notarylog`; действия `init`, `setsymbol`, `setpaused`, `initring`, `rotatering`, `verifyring`, `emergfreeze`, `regcorpca`, `pubcertbatch`, `revokebatch`, `cascaderev`, `checkbatch`, `withdrawesc`, `bindworkload`, `notarize` (`SP8DE_SPACETIME_STAMP_V1`), `quarantine`, `unquarantine` и `slashca` (`100%` Victim-First $R_{\text{victim}} = \min(B, L)$, остаток `50/30/20` в `__uint128_t`).
   - **Усиление `Ristretto255`:** Скалярное умножение постоянного времени (`point_scalarmult_ct` в `ristretto255_dleq.hpp`) и отказобезопасный верификатор ABI v3 (`zk-bls.worker.js`).
   - **Теорема 8.1 (`G-QRATCHET`):** При обязательном `WOTS+` (`wots_next_index` строго монотонен) подделка даже при одновременном взломе ECC и решёток сводится к обращению `SHA-256` ($\le O(q_{\text{QRO}}^2 / 2^{256})$), а при $\ge 1$ честном `QCicada` в $Q_{\text{mix}}$ после одной ротации `rotatering` восстанавливается посткомпромиссная прямая секретность ($\le O(q_{\text{QRO}} / 2^{\lambda/2})$). $\blacksquare$

---

## 8. Детерминированная матрица 13 WASM32-контрактов и таблица закрытий (`C-01`..`C-07`)

### 8.1 Зафиксированные хеши `SHA-256` скомпилированных WASM32 и ABI (`0` импортов WASI)

| Артефакт (`wasm32-freestanding` / ABI) | Целевой аккаунт | Размер | Зафиксированный хеш SHA-256 |
| :--- | :--- | :--- | :--- |
| **`paradice.wasm`** (`106` действий, CT `Ristretto255`) | `paradice.app` | `910,596 B` | `sha256:677f83e1f40e898ed7222b569f9d5cf27634d238d40ea702da8de8642c390657` |
| **`paradice.abi`** | `paradice.app` | `132,649 B` | `sha256:b1ecb2bca38d665c0ae18d2d140075f4e4f8fc42f9cf92c28d66304cd8a41f7b` |
| **`qrandom_paradice.wasm`** (`46` действий, CT `Ristretto255`) | `qrandom.para` | `222,288 B` | `sha256:ec627f1e639f57e2e9de89c715266bc6beacd2fffa566267158d952aca501b93` |
| **`qrandom_paradice.abi`** | `qrandom.para` | `48,473 B` | `sha256:3388bbc051a90a0ff8c8967b7084f6381811d619e1a4a3d860c45bdb566ddf6c` |
| **`sp8de_roulette.wasm`** (`13` действий) | `spade.roul` | `68,930 B` | `sha256:220daead786ecdd255a0cad52671dfed0d4020534ee571611cb1c8437eee92d3` |
| **`sp8de_roulette.abi`** | `spade.roul` | `18,789 B` | `sha256:0728064407567d2a5fd3b5e061cb68784b87bb96fd8b27c25d25282cd03da46e` |
| **`sp8de_arcade.wasm`** (`20` действий) | `spade.arcade` | `101,826 B` | `sha256:03c81e84bf0c9c04bdd3d3c7c6a56e278d03216f2a05d9a88a6857ebb56a065a` |
| **`sp8de_arcade.abi`** | `spade.arcade` | `27,692 B` | `sha256:ae4bdd1b3380b00a71c7f8b950544ce52077d6661d802f5bfb3c557f1961c191` |
| **`sp8de_blackjack.wasm`** (`21` действие) | `spade.bj21` | `114,193 B` | `sha256:acba44c3d6695e080d2ab98d60ee89b305479345c58f1a44e9074ad926601cdc` |
| **`sp8de_blackjack.abi`** | `spade.bj21` | `23,341 B` | `sha256:acd7adc97997e4f554506323099a24eb835c62e6a78c701f2cc907f2562662b1` |
| **`spade_cert.wasm`** (`18` действий, Spin #4 PQ + PKI) | `spade.cert` | `63,710 B` | `sha256:787c0ce66a42d8c323f042443b890bd61588c1634a3335ab60db56300092ee80` |
| **`spade_cert.abi`** | `spade.cert` | `17,328 B` | `sha256:f8ce2322596183ae90da3b6a57100cc41bcc7a34c1e3cbbc38c60bd9a9d39212` |
| **`paradice_verifier_full.wasm`** (`14` экспортов) | Браузер и Android APK | `74,968 B` | `sha256:b2bb51080d8e559a1ac40eb1269a8851bc74f48dc8ce83ab63b924d43cd5c4e1` |
| **`agentguard.wasm`** (`14` действий) | `spade.guard` | `48,548 B` | `sha256:0ae84616e32c27f5d384d3a98689c45f116ee95413810ce9fbe7990bd4be73a2` |
| **`l1guardian.wasm`** (`15` действий) | `spade.l1g` / `spade.frost` | `81,678 B` | `sha256:a15d030c57b3ae60d82fa280b254808955e7edad6baf0c6d656f39db2de21e1a` |
| **`sp8de_htlc.wasm`** (`14` действий) | `spade.htlc` | `60,107 B` | `sha256:03df65c46aef74be8ec18e57e36c65614f6f71065d55efa721ccdd39199e2664` |
| **`spadegov.wasm`** (`18` действий) | `spade.gov` | `54,074 B` | `sha256:3f68cb7f1d01e895035355444420108e79a5cd98b5073a8b3af371bfa0eae315` |
| **`qrandom.wasm`** *(Замороженный архив M8)* | `quant.random` | `61,447 B` | `sha256:561b80abc64ddb402fcc9080de8d49a495c17ee54964e77070a6e5bbd2dbdabc` |
| **`spxmigrate.wasm`** *(Замороженный архив M8)* | `spade.migr` | `33,919 B` | `sha256:e489dcb6c3e0f8ee44a46b5a8cc73162563ab2c37b0775fbba2675fff133cb25` |
| **`sp8depoker.wasm`** *(Замороженный архив M8)* | Эталон M8 | `358,812 B` | `sha256:ca82ca942c89a09b2e28922dd85064812f86ab4596c7adb3ce53788c1b5f9f43` |

### 8.2 Таблица закрытий и внешнего аудита перед мейннетом (`C-01`..`C-07`)

| ID | Подсистема и инвариант | Статус верификации (Декабрь 2026) | Оставшееся требование перед мейннетом |
| :--- | :--- | :--- | :--- |
| **`C-01`** | `paradice.cpp::rekeyslots` послотовый `96B` DLEQ (`5,024B`) и `SP8DE_EVAL_V2` | **ЗАКРЫТО В КОДЕ И ПРОВЕРЕНО:** C++17 (CT `point_scalarmult_ct`), C++20, Python и `74,968 B` WASM / `< 2 мс` Zig JNI зелёные (`0` заглушек). | Включить в контур внешнего аудита (`C-07`). |
| **`C-02`** | Подписи пачек P-256 + охлаждение `24 ч` (`86,400 с`) `rekeygen` (`genkeyrots`) | **ЗАКРЫТО В КОДЕ И ПРОВЕРЕНО:** `MIN_REKEYGEN_COOLDOWN_SEC = 86400U`, `"SP8DE_REKEYGEN_V2"` (`166 B`) и `"SP8DE_QCICADA_SUBMISSION_V2"` проверены в CTest. | Нагрузочный прогон на многохостовых эпохах тестнета. |
| **`C-03`** | Географическое разнообразие генераторов `QCicada` (`>= 3` операторов) | **В ПРОЦЕССЕ (ТЕСТНЕТ):** Активна передача между `sp8de-savanna-testnet-01` и `quantra`. | Подключить $\ge 3$ независимых внешних операторов до генезиса мейннета. |
| **`C-04`** | Связность 2-Chain QC (`parent_block_id == qc1_block_id` в `finality_data_t`) | **ЗАКРЫТО В КОДЕ И ПРОВЕРЕНО:** Исполняется в `ship_ws_client.py` и `Sp8deQuantumSmartAccount.sol` (`forge test` зелёный). | Развернуть верификатор Prague в публичном Sepolia и мейннете. |
| **`C-05`** | Пороги **La Fortuna** `4,294,000,000` Spin и `4,294,967,289` Roulette + `buycred` | **ЗАКРЫТО В КОДЕ И ПРОВЕРЕНО:** `0` смещения по модулю и списание кредитов подтверждены на `500,000+` раундах. | Мониторинг живой телеметрии `epoch_fee_pool_units` и `spin.lp`. |
| **`C-06`** | Мультисиг `15/21` `eosio.prods@active` + таймлок `48 ч` (`172,800 с`) | **ПОДГОТОВЛЕНО (`15-мин` / `900 с` в тестнете):** `MIN_ADMIN_TIMELOCK_SEC = 172,800 с` зашит в `queue*`. | Переключить таймлок `eosio.msig` на **`48 часов` (`172,800 с`)** перед запуском `21` независимых BP. |
| **`C-07`** | **Независимый внешний криптографический и смарт-контрактный аудит безопасности** | **`OPEN — NOT YET COMPLETED` (ОТКРЫТО — ЕЩЁ НЕ ЗАВЕРШЁН):** Все внутренние статические и фаззинговые проверки по **18 контрактам (`13` WASM32 incl. `spade.cert` + `5` EVM)** и `ASan+UBSan` `libsp8de_pqc` пройдены с `0` блокирующих замечаний, **но подпись независимой внешней аудиторской фирмы ещё не получена**. | **ОБЯЗАТЕЛЬНЫЙ БЛОКЕР МЕЙННЕТА:** Завершить внешний аудит третьей стороной (`Ristretto255` CT, `libsp8de_pqc`, `spade.cert`, `G-QRATCHET`, EVM, Taproot) и опубликовать полный отчёт до запуска основной сети. |

---

### Команды воспроизводимой проверки спецификации и PDF
```bash
python3 scripts/verify_paper_constants.py
python3 scripts/build_whitepaper_pdfs.py --check
./sp8de verify --quick --json
```
