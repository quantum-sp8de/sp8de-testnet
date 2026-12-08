# SP8DE | ФОРМАЛЬНАЯ ТЕХНИЧЕСКАЯ СПЕЦИФИКАЦИЯ — YELLOW PAPER (`SP8DE-YP-v5.3-RU`)
## *Криптографические игры безопасности, побайтовые протоколы, бесконтактная регистрация ключей, двухконтурное управление и нативная архитектура C++20*

**ID документа:** `SP8DE-YP-v5.3-RU` (Том II комплекта SP8DE White Paper v5.3 · Русская редакция `v2.3`)
**Проверенный базовый контур:** Декабрь 2026 — Публичный тестнет Savanna (`*.testnet.sp8de.com`), семейство контрактов **Paradice**, селектор **La Fortuna**, двухтокенная модель **`SPAX` и `QRC`** (Apache-2.0)
**Сопутствующие тома:** [Том I: Архитектура протокола (`SP8DE_White_Paper_v5.3_RU.md`)](SP8DE_White_Paper_v5.3_RU.md) · [Флагман II: Полная формальная Yellow Paper (`SP8DE_Yellow_Paper_Formal_RU.md`)](SP8DE_Yellow_Paper_Formal_RU.md) · [Том III: Автономные боты, ИИ-агенты и схема GitHub (`SP8DE_Bots_and_Agents_Paper_v5.3_RU.md`)](SP8DE_Bots_and_Agents_Paper_v5.3_RU.md) · [Том IV: Аудит смарт-контрактов (`SP8DE_Smart_Contract_Audit_v5.3_RU.md`)](SP8DE_Smart_Contract_Audit_v5.3_RU.md)

---

## 1. Формальная системная модель и алгебра переходов состояний

Пусть исполнительное ядро SP8DE Layer-1 моделируется детерминированным однопоточным автоматом состояний без операций с плавающей точкой (`int64_t` / `__uint128_t`) над глобальным состоянием $\sigma_h$ на высоте блока Antelope Spring `1.0.3` Savanna $h$ ($\Delta_b = 500\text{ мс}$):

$$\sigma_{h+1} = \Upsilon\!\left(\sigma_h,\; T_h,\; \mathcal{E}_h\right)$$

где:
- $T_h$ — упорядоченная последовательность аутентифицированных транзакций пользователей, автономных ИИ-агентов, стражей, инициаторов референдумов и релееров в блоке $B_h$;
- $\mathcal{E}_h$ — последовательность аппаратно подписанных, прошедших 4 гейта NIST фотонных кадров квантовой энтропии и переходов билетов Фельдмана (`VSS`);
- $\sigma_h = (\sigma^{\text{tok}}_h,\; \sigma^{\text{qrng}}_h,\; \sigma^{\text{para}}_h,\; \sigma^{\text{guard}}_h,\; \sigma^{\text{l1}}_h,\; \sigma^{\text{htlc}}_h,\; \sigma^{\text{gov}}_h,\; \sigma^{\text{migr}}_h)$ разделяет состояние реестра между каноническими контрактами Antelope:
  1. `eosio.token` (**`4,SPAX`** с фиксированным потолком `8,888,888,888.0000 SPAX` — «земля сети» `RAM/CPU/NET`, залоговый капитал и актив управления; до перехода Spin #4 в C++ используется символ `4,SPX`),
  2. `qrandom.para` (`qrandom_paradice`: реестр чипов `QCicada`, селектор **La Fortuna**, билеты Фельдмана VSS, токен **`4,QRC`** — *Quantum Randomness Credits / Кредиты квантовой случайности*, обеспечивающий **предоплаченные непередаваемые утилитарные кредиты** с водопадом `40/30/20/10`),
  3. `paradice.app` и модульное семейство **Paradice** `spade.roul`, `spade.arcade`, `spade.bj21` (`paradice` и `paradice_game_sdk`: Ristretto255 Mental Poker, рулетка *La Partage*, 16-битный Plinko, Crash и 312-карточный Blackjack без смещения по модулю, 4 пула четверти Келли, хранилища ИИ-ботов и книги прогнозов),
  4. `spade.guard` (`agentguard`: мультичейн-конституция политик `SP8DE_INTENT_V1` и стоп-кран `pauseagent` за `1.0 с`),
  5. `spade.l1g` / `spade.frost` (`l1guardian`: Taproot-сейфы Bitcoin/Litecoin `BIP-327` MuSig2 + `RFC 9591` FROST и чистый C++17 слэшинг Шнорра `BIP-340`),
  6. `spade.htlc` (`sp8de_htlc`: атомарные кроссчейн-свопы BTC/LTC/ETH/SPAX с неизменяемой комиссией `protocol_fee_bps == 0`),
  7. `spade.gov` (`spadegov`: референдумы со стейк-блокировкой, суммирование залогов генераторов, прокси-делегирование и `48 ч` таймлоки `eosio.msig`),
  8. `spade.migr` (`spxmigrate`: безэмиссионный Merkle-эскроу `1:1` со снимка Ethereum ERC-20 без права `issue`).

### 1.1 Инвариант изоляции двух контуров (`Track A` и `Track B`)
Для сохранения проверяемости демонстрационного рубежа `M1–M8` (`T-0`) параллельно с боевым стеком **SP8DE Paradice v2**, репозиторий гарантирует побитовую неизменность **Track A** (`25` замороженных исходных файлов в `code/EOS-smart-contracts/{spxmigrate, sp8depoker, qrandom}` и `contracts_eth/SPXBurnEscrow.sol`, `sha256:064d8906...`). Все активные контракты **Track B** (`12` модулей C++17 WASM32 + `5` контрактов Solidity `0.8.24` Prague = `17/17` целей) проходят статический анализатор `cpp_static_analyzer --profile paradice` с **`0` блокирующих замечаний**.

---

## 2. Модель нарушителя и десять криптографических игр безопасности (`G-FINAL`..`G-UNLINK`)

Пусть $\mathcal{A}$ — произвольный вероятностный полиномиальный (`PPT`) нарушитель (а для Раздела 10 — квантовый нарушитель $\mathcal{Q}$) при шести явных граничных условиях: (1) византийский вес финализаторов Savanna строго меньше $\frac{1}{3}$ ($\sum_{i \in \mathcal{C}} w_i < \lfloor W_{\text{total}} / 3 \rfloor + 1$); (2) за $n$-местным покерным столом ($2 \le n \le 6$) скомпрометировано до $n - 1$ соперников и все валидаторы одновременно; (3) в комитете стражей $(t, n_{\text{comm}})$ скомпрометировано не более $t - 1$ участников; (4) хотя бы один физический модуль `QCicada` или анклав `:7852` в многочиповом вызове вносит свежую мин-энтропию $H_\infty \ge 0.75\text{ бит/бит}$; (5) DOM браузера и процессы ИИ считаются недоверенными; (6) компрометированный вендор кремния $\mathcal{A}_{\text{vendor}}$ знает все заводские серийные номера и OTP-ключи чипов, но не знает локальные ключи анклавов `:7852` $PK_{\text{enclave}}$.

| ID игры | Подсистема | Примитив и область | Допущение стойкости | Формальная гарантия безопасности |
|---|---|---|---|---|
| **`G-FINAL`** | Savanna 2-Chain `QC` (`libsp8de_bls`) | IETF `BLS12-381` (`G2ProofOfPossession`, `48B` $\mathbb{G}_1$, `96B` $\mathbb{G}_2$) | co-CDH + RFC 9380 RO | **Невозможность двойной финализации:** обязательный `PopVerify` блокирует атаку rogue-key; конфликт на высоте $h$ требует $\ge 1/3$ двойных подписей стейка. |
| **`G-BLUFF`** | Послотовый Mental Poker (`paradice.app`) | **Ristretto255** ($\ell = 2^{252} + 27742317777372353535851937790883648493$) | DDH в $\mathbb{G}_{\text{Ristretto}}$ | **Вечная `IND-CPA` тайна паса:** независимые скаляры $\{x_{j,s}\}_{s=0}^{D-1}$ при `ACT_FOLD` раскрывают только невышедшие слоты борда; преимущество различения $\le \operatorname{negl}(\lambda)$. |
| **`G-EVAL`** | Шоудаун без доверенной установки (`SP8DE_EVAL_V2`) | **Кольцевой 1-из-`m` Chaum–Pedersen DLEQ (AOS)** | DL + Fiat–Shamir (SHA-512) | **Корректность и HVZK:** невозможно подделать ранг $s' \ne \text{eval\_7}(c_0, c_1, \text{board})$, раскрывая `0` бит сверх класса эквивалентности $s \in [1, 7462]$. |
| **`G-TICKET`** | Неотменяемые билеты (`qrandom.para`) | **Пороговая схема Фельдмана `(t, n_comm)` VSS** над Ristretto255 | DL + $< t$ сговоров | **Защита от удержания:** точка $C_0 = a_0 G$ однозначно фиксирует $a_0$; при неявке любые $t$ стражей восстанавливают тот же $a_0$ в `recovticket` за `< 2 мс` со слэшингом. |
| **`G-L1`** | Безмостовые сейфы EVM и Taproot | EVM `EIP-7951` + `EIP-2537`; BTC `BIP-327` ($\nu=2$) + `FROST` + `BIP-340` | ECDLP + OMDL + Anti-ROS | **Соблюдение политик и автономный выход:** двухнонсовый MuSig2 блокирует атаку ROS; несанкционированная подпись стража слэшится по `BIP-340`; холодный выход `30 дн.` EVM / `4,320` блоков BTC. |
| **`G-HTLC`** | Атомарные свопы `0%` (`spade.htlc`) | SHA-256 HTLC + адаптор Шнорра `33 B` + `OP_CSV` | Прообраз SHA-256 + DL | **Атомарная консервация при `0 bps`:** расчёт обеих ног при `protocol_fee_bps == 0` либо чистый возврат по таймлоку без кастодиального риска. |
| **`G-GOV`** | Управление со стейк-замком (`spade.gov`) | `__uint128_t` кворум + `locked_until >= T_end` + `72 ч` + `48 ч` | Монотонность часов + `EUF-CMA` | **Запрет переброса голосов и окно выхода:** каждая единица `SPAX` голосует не более одного раза за предложение, а конституционные изменения ждут `>= 172,800 с` (`48 ч`). |
| **`G-PQC`** | Инициализация IoT-ключей (`libsp8de_pqc`) | **NIST FIPS 203 `ML-KEM-768`** + XOR ($k \ge 2$ чипов QRNG) | Module-LWE (Quantum RO) | **Постквантовая `IND-CCA2` секретность:** неявный отказ Фудзисаки–Окамото (`ek=1184B, dk=2400B, ct=1088B`) защищает от HNDL-атак против $\mathcal{Q}$. |
| **`G-CUSTODY`** | Неутрачиваемые ключи (`Quantra Hub`) | Биективный `BIP-39` (`PBKDF2` + `HKDF`) + `0600` анклав + `RIPEMD-160` | PRF + атомарная запись | **Нулевой риск сиротских аккаунтов:** проверка контрольной суммы `@owner` и запрет регистрации анклава `:7852` при `key_persisted == false`. |
| **`G-UNLINK`** | Суверенные пулы (`entropy_pool_policy.hpp`) | Изоляция `:7852` + `82 B` `"SP8DE_POOL_DEV_V1"` и `84 B` `"SP8DE_HYBRID_POOL_V1"` | SHA-256 RO / PRF | **Несвязуемость вендора чипов и `0` смещения:** $\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) \le q_{\text{RO}}/2^{256}$; точный отбор $L_M = \lfloor 2^{32}/M \rfloor \cdot M$ ($L_{37} = 4,294,967,289$). |

---

## 3. Аппаратный конвейер энтропии, бесконтактная регистрация `reggenhw2` и *La Fortuna*

1. **Канонический `72-байтный` сертификат `<HBBI` (`libsp8de_qcicada`):** `reserved(2B)=0x0000 || hwrev_maj(1B)>=1 || hwrev_min(1B) || device_serial_le(4B) || pubkey_x_be(32B) || pubkey_y_be(32B)`, заверенный корневым CA над `138-байтным` прообразом `"SP8DE_HBBI_CERT_V2"` (либо Tier-1 `100-байтный` Merkle-лист `"SP8DE_HWBATCH_LEAF_V1:"`).
2. **Четыре детерминированных гейта здоровья (`libsp8de_nist`, `63.6×` C++20):** (1) Проверка залога `>= 100,000.0000 SPAX` (`1,000,000,000` ед.) и low-$S$ подписи `SIG_R1_`; (2) `seq_num > last_seq_num` + кольцевой буфер `16,384` и фильтр Блума $2^{20}$ бит; (3) NIST SP 800-90B (`RCT` $C=31$, `APT` $W=512$, $H_1 \ge 7.90\text{ бит/байт}$, $H_\infty \ge 0.75\text{ бит/бит}$); (4) 15 тестов SP 800-22 на окне `163,840` бит: $Q_{\text{raw}} < 8000\text{ bps} \implies \text{quarantined} = \texttt{true}$, восстановление при $Q_{\text{raw}} \ge 9000\text{ bps}$ в течение **3 последовательных эпох**.
3. **Побайтовые прообразы регистрации `reggenhw2` и ротации `rekeygen` (`C-02`):**
   $$m_{\text{vouch}} = \operatorname{SHA256}\!\left(\texttt{"SP8DE\_ENCLAVE\_VOUCHER\_V1"} \parallel \text{chain\_id}_{32} \parallel \operatorname{LE64}(\text{self}) \parallel \operatorname{LE64}(\text{owner}) \parallel \operatorname{LE32}(\text{serial}) \parallel PK^{\text{comp33}}_{\text{stick}} \parallel PK^{\text{comp33}}_{\text{enclave}}\right) \quad (142\text{ B})$$
   $$m_{\text{bind}} = \operatorname{SHA256}\!\left(\texttt{"SP8DE\_QRNG\_ENCLAVE\_BIND\_V1"} \parallel \text{chain\_id}_{32} \parallel \operatorname{LE64}(\text{self}) \parallel \operatorname{LE64}(\text{owner}) \parallel \operatorname{LE64}(\text{chip}) \parallel \operatorname{LE32}(\text{serial}) \parallel PK^{\text{comp33}}_{\text{stick}} \parallel \text{nonce}_{32} \parallel H(\text{qc51})_{32}\right) \quad (183\text{ B})$$
   Ротация ключа анклава `rekeygen` (`101 B` `"SP8DE_REKEYGEN_V1"`) требует `now >= last_rekey_at + 86,400 с` (`24 ч`) в таблице `genkeyrots`.
4. **Единый селектор *La Fortuna* (`la_fortuna.hpp`, `rejection_sampler.hpp`):** Конкатенирует `24 B` контекста блока/плательщика/времени с `32 B` квантового аккумулятора $H_{\text{quantum}}$ (`56 B`) и отображает в диапазон $M$ через порог $L_M = \lfloor 2^{32}/M \rfloor \cdot M$ (`0` смещения по модулю).

---

## 4. Финализация Antelope Spring `1.0.3` Savanna за `1.0 с` (`BLS12-381`, `C-04`)

Активная политика финализаторов $\mathcal{P}_t = \{(p_i, w_i, PK^{\text{BLS}}_i \in \mathbb{G}_1)\}_{i=1}^{m}$ задаёт порог кворума $W_{\text{thresh}} = \lfloor \frac{2}{3}\sum_{i=1}^m w_i \rfloor + 1$ с обязательным `PopVerify` по тегу `BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`. Блок $B_h$ с дайджестом финализации $D_h$ достигает **строгой 2-цепочечной необратимости** на блоке $B_{h+2}$ (`1.0 с`) тогда и только тогда, когда:
1. `QC_1` в $B_{h+1}$ сертифицирует $D_h$ весом $\ge W_{\text{thresh}}$:
   $$e\!\left(G_1,\; \sigma_{\text{QC}_1}\right) = e\!\left(\sum_{i \in S_1} PK^{\text{BLS}}_i,\;\; H_{\mathbb{G}_2}(D_h)\right)$$
2. `QC_2` в $B_{h+2}$ напрямую продолжает $B_{h+1}$ с явной проверкой родительской ссылки **`parent_block_id == qc1_block_id`** внутри `120-байтной` структуры `finality_data_t` (`C-04`). Модуль `libsp8de_bls` (`supranational/blst @ 80e8ff50`) проверяет агрегированный сертификат за **`6.7 мс` (`294.7×` быстрее Python `py_ecc`)**.

---

## 5. `qrandom.para`: билеты Фельдмана VSS и двухтокенная консервация (`SPAX` и `QRC`)

1. **Пятифазный жизненный цикл билетов (`PENDING_VERIFY -> AVAILABLE -> COMMITTED -> REVEALED | SLASHED_NONREVEAL | EXPIRED`):** Чип публикует $t \ge 3$ обязательств Ristretto255 $C_k = a_k \cdot G$ и зашифрованные `ChaCha20-Poly1305` доли для $n_{\text{comm}}$ стражей (`q_ack >= 5`). При пропуске дедлайна раскрытия любые $t$ стражей восстанавливают единственный скаляр $a_0 = \sum_{j=1}^{t} y_{i_j} \prod_{m \ne j} \frac{-i_m}{i_j - i_m} \pmod{\ell}$ в `recovticket` за `< 2 мс`.
2. **Предоплаченные утилитарные кредиты `QRC` и Механизм C (`40/30/20/10`):** Режим `oracle_mode = INTERNAL_SCHEDULE` (`authorized_oracles = {}`) тарифицирует вызовы в привязанных к аккаунту **предоплаченных непередаваемых утилитарных кредитах** со **стабильным утилитарным ценообразованием** (база `5.0000 QRC`, списание при использовании в `buycred` `C-05`). Расчёт эпохи направляет **`40%` генераторам · `30%` валидаторам · `20%` безвозвратно из обращения (`10%` прямое сжигание + `10%` Механизм C) · `10%` чистый операционный резерв**.
3. **Закон сохранения `4,SPAX`:** При жёстком потолке $S_{\max} = 8,888,888,888.0000\text{ SPAX}$ (`88,888,888,880,000` атомарных единиц) и нулевом праве `issue` у `spade.migr` ликвидное обращение равно:
   $$S_{\text{liquid}}(t) = S_{\text{issued}}(t) - D_{\text{burn}}(t) - \Big(L_{\text{RAM/CPU/NET}}(t) + L_{\text{gen}}(t) + L_{\text{frost}}(t) + L_{\text{gov}}(t) + L_{\text{LP}}(t) + L_{\text{bot}}(t)\Big)$$

---

## 6. Послотовый Ristretto255 Mental Poker (`C-01`), `SP8DE_EVAL_V2` и сессии `authsession`

В группе простого порядка RFC 9496 Ristretto255 ($\mathbb{F}_{2^{255}-19}$) каждая карта отображается через Elligator-2 в $M_c = \operatorname{HashToRistretto255}(\texttt{"SP8DE\_CARD\_V2"} \parallel \texttt{u8}(c))$:
1. **Последовательная тасовка (`submshuffle`, `SPZK_SHUF_V2`):** Игрок $j$ применяет перестановку $\pi_j \in S_D$ и ослепление $\{r_{j,s}\}$:
   $$C^{(j+1)}_s = \left(C^{(j)}_{1,\pi_j(s)} + r_{j,s}G,\;\; C^{(j)}_{2,\pi_j(s)} + r_{j,s}PK_{\text{shuf}}\right)$$
   прикладывая полное 52-карточное доказательство Байера–Грота / Терелиуса–Викстрёма (`18,318 B`).
2. **Послотовая переключёвка (`rekeyslots`, `C-01`) и `96 B` `SP8DE_DLEQ_V2`:** Игроки публикуют $\{PK_{j,s}\}$ и сдвиги $W_{j,s} = (x_{j,s} - x_{j,0}) C^{(n)}_{1,s}$ с пакетом из `52 × 96 B` доказательств Шаума–Педерсена (`5,024 B`, контекст `"SP8DE_REKEY_V2"`). При `ACT_FOLD` раскрываются только невышедшие слоты борда $\{x_{j,s} : s \in U_{\text{undealt}}\}$, сохраняя сброшенные карманные карты нерасшифровываемыми навсегда.
3. **Кольцевой шоудаун (`SP8DE_EVAL_V2`) и сессии `@spade.play`:** Шоудаун проверяет замкнутое кольцо AOS `1-из-m` DLEQ ($c_m \equiv c_0 \pmod{\ell}$), а `authsession` (`55 B`, `TTL <= 7,200 с`) изолирует аппаратный ключ `PUB_R1_` на `player@spade.play` строго для игровых ходов (`< 15 мс`, `0` прав на `transfer`).

---

## 7. Формальная платёжеспособность четверти Келли (`__uint128_t`), модульный *Paradice* и Теорема 7.1

Во всех изолированных пулах $P \in \{\texttt{dice.lp}, \texttt{spin.lp}, \texttt{rake.lp}, \texttt{odds.amm}\}$ и модульных контрактах **Paradice** (`spade.roul`, `spade.arcade`, `spade.bj21`) многоисходный страж четверти Келли (`kelly_bps = 2500`) блокирует $\max_{\omega \in \Omega} \operatorname{Liability}(\omega) \le \lfloor V_{\text{avail}} \cdot \text{kelly\_bps} / 10000 \rfloor$ до розыгрыша энтропии, а для одноисходных ставок ограничивает $b_{\max}$ в точных единицах `__uint128_t`:

$$b_{\max} = \min\!\left(\left\lfloor \frac{A_P \cdot 2500 \cdot \text{edge\_bps}}{10000 \cdot \max(\sigma_{G,e4}^2,\; O_{\max,e4})} \right\rfloor,\;\; \left\lfloor \frac{B_{\text{liab}} \cdot 10000}{M_{\text{top,bps}} - 9985} \right\rfloor\right)$$

**Теорема 7.1 (Строгая убыточность намеренного проигрыша бота).** Для любого открытого хранилища бота $b$ с субординированным залогом создателя $C_{\text{first}} / (C_{\text{first}} + B_{\text{tvl}}) \ge 0.15$, распределением прибыли `80/20` выше HWM и пропорциональным расчётом `DRAWDOWN_SCALED` при потолке встречных выплат $\Pi_{\max} \le \min(C_{\text{first,now}}, \min_m c_{\text{first,open}}(m), \text{epoch\_loss\_exposure}) - 1$, любой намеренный проигрыш хранилища $\Delta > 0$ даёт создателю строго отрицательный чистый выигрыш $\Pi_{\text{net}}(\Delta) < 0$. $\blacksquare$

---

## 8. Мультичейн ИИ-рельсы, свопы `0 bps` и двухконтурное управление (`spade.gov` + `EEP-7 esr://`)

1. **Политики `spade.guard` и Ethereum Prague (`Sp8deQuantumSmartAccount.sol`, `solc 0.8.24`):** Смарт-аккаунты `ERC-4337 v0.7` проверяют подпись анклава `EIP-7951` P-256 (`0x0100`) и `288-байтный` кворум-сертификат Savanna `EIP-2537` BLS12-381 (`0x000b..0x0011`), блокируют `0xa22cb465` (`setApprovalForAll`) и безлимитный `0x87517c45` (`Permit2`), исполняют стоп-кран `pauseagent` за `1.0 с` и гарантируют **30-дневный холодный выход владельца на L1**.
2. **Bitcoin и Litecoin Taproot (`spade.l1g`) + свопы `0 bps` (`spade.htlc`):** Двухнонсовый ($\nu = 2$) **BIP-327 MuSig2** + **RFC 9591 FROST** (`>= 50,000.0000 SPAX` залог, анбонд `35 дн.` > `30 дн.` скрипт-выхода `4,320` блоков BTC / `17,280` LTC `OP_CSV`) с чистым C++17 слэшингом `verify_bip340_schnorr_cpp` и неизменяемым **`protocol_fee_bps == 0`** в `spade.htlc` и `Sp8deAtomicSwap.sol`.
3. **Управление `spade.gov` и провод `EEP-7 v2` (`esr://`):** Эффективный вес голоса $W_{\text{eff}}(v) = S_{\text{gov}}(v) + B_{\text{gen}}(v) + D_{\text{proxy}}(v)$ проверяет в `__uint128_t`:
   $$(Y + N + A) \cdot 10000 \ge E_{\text{snap}} \cdot Q_{\text{bps}} \quad \land \quad Y \cdot 10000 \ge (Y + N) \cdot P_{\text{bps}}$$
   при $(Q_{\text{bps}}, P_{\text{bps}}) = (500, 6000)$ для обычных и $(1000, 6667)$ для конституционных инициатив (`72 ч` охлаждение вывода, `>= 48 ч` таймлок исполнения) с генерацией локальных ISO/IEC 18004 SVG QR-кодов `esr://` (`0x82`, `Content-Security-Policy: default-src 'self'`).

---

## 9. Безстроковая изоляция ИИ и аппаратные сайдкары

Протокол `CanonicalGameState` (`proto/canonical_game_state.proto` + `libsp8de_wire`) содержит ровно **`35` числовых/перечислимых/`bytes32` полей и `0` строковых полей** в кадре `LE32(len) || proto3_bytes || LE32(CRC32C, poly 0x82F63B78)`, а мост `:7852` (`SP8DE_HW_AUTH_V2`) требует явного подтверждения оператором всех чувствительных действий.

---

## 10. Постквантовый стек (`libsp8de_pqc`), непрерывный рэтчет QRNG `2..5` (`SP8DE_QRATCHET_V1`) и `spade.cert` (Spin #4 / `v2.4`)

1. **Полная чистая библиотека `cpp/libsp8de_pqc` (C++20, `0` внешних зависимостей):** Реализует **NIST FIPS 203 `ML-KEM-768`** (`ek = 1,184 B`, `dk = 2,400 B`, `ct = 1,088 B`, `K = 32 B`, `0.165 / 0.341 мс`), **`ML-KEM-1024`** (`ek = 1,568 B`, `ct = 1,568 B`, уровень CNSA 2.0 Level 5, `0.489 мс`), гибрид **`X-Wing`** (`X25519 + ML-KEM-768`, `pk = 1,216 B`, `ct = 1,120 B`, `134 B` комбинатор `SHA3-256` с меткой `\.//^\` = `0x5c2e2f2f5e5c`), **NIST FIPS 204 `ML-DSA-65`** (`pk = 1,952 B`, `sig = 3,309 B`) и **`ML-DSA-87`** (`pk = 2,592 B`, `sig = 4,627 B`, $q = 8,380,417$, `ctx = "spade.cert:v1"`), а также чистый **`SHA-256` `WOTS+`** ($w = 16, n = 32, \text{len} = 67$, `pk = 32 B`, `sig = 2,144 B`, без предположений о решётках и эллиптических кривых).
2. **Непрерывный рэтчет колец `2..5` ключей (`SP8DE_QRATCHET_V1`, игра `G-QRATCHET`):** Каждая эпоха $e$ смешивает `SHAKE-256` с XOR-долями $k \ge 2$ физических модулей `QCicada` и генерирует кольцо `2..5` ключей нескольких семейств (`ML-DSA-65/87`, `WOTS+`, `P-256`), привязанное к единому `32 B` корню Меркла (`62 B` `"SP8DE_QRING_SLOT_V1"`, `83 B` `"SP8DE_QRING_NODE_V1"`, `133 B` `"SP8DE_QRING_ROTATE_V1"`), с автоматической ротацией каждые `5` действий или `300 с` и монотонным сжиганием `wots_next_index`.
3. **Автономный контракт `spade.cert` (`spade_cert.wasm`, `63,710 B`, `12` действий, `6` таблиц, `0` WASI):** Развёрнут как `13`-й контракт Antelope WASM32 (`18`-й в аудит-периметре) с поддержкой `regcorpca`, `pubcertbatch`, `bindworkload` (`142 B`), `notarize` (`SP8DE_SPACETIME_STAMP_V1`), `regkeyring`, `rotkeyring`, `signwithring`, `emergfreeze` (`< 1.0 с`), `quarantine` и `100%` Victim-First `slashca` на **`4,SPAX`** и **предоплаченных непередаваемых утилитарных кредитах** **`4,QRC`**, плюс константно-временной `Ristretto255` (`point_scalarmult_ct`) и fail-closed ABI v3 в `paradice.app` / `qrandom.para`.

---

## 11. Нативные ускорения C++20, верификаторы WASM/Zig JNI и матрица проверок (`v2.4` / Spin #4)

![Plate 09 — Native C++20 Empirical Speedups](assets/plate_09_cpp20_benchmarks.svg)

| Артефакт / Контур | Модуль | Проверенный статус (`Декабрь 2026` · Spin #4) |
|---|---|---|
| `libblst.a` + `sp8de_bls` | `cpp/libsp8de_bls` | **`294.7×` ускорение** (`6.7 мс` против `1,971.6 мс`); KAT-векторы IETF BLS12-381 |
| `sp8de_nist` | `cpp/libsp8de_nist` | **`63.6×` ускорение**; полный паритет SP 800-90B + 15 тестов SP 800-22 |
| `sp8de_pqc` | `cpp/libsp8de_pqc` | **Cleanroom C++20 `ASan+UBSan` PASS**: `ML-KEM-768/1024`, `X-Wing`, `ML-DSA-65/87`, `WOTS+`, `SP8DE_QRATCHET_V1` |
| `sp8de_eval` | `cpp/libsp8de_eval` | **`12.6×` ускорение**; дифференциальный прогон `23,000` раздач NLHE (`0` расхождений) |
| `paradice_verifier_full` | `crypto/paradice_zk/` + Android APK `v2.1` | **`74,968 B` WASM (`14` экспортов, `0` WASI, fail-closed ABI v3)** + **`< 2 мс` нативный Zig JNI** + CT `point_scalarmult_ct` |
| **Сборка C++17 и фаззинг** | `code/EOS-smart-contracts/` | **`13/13` WASM32 контрактов (вкл. `spade_cert` `63,710 B`) + `250k` Python + `250k` C++17 фаззеров** (`0` утечек) |
| **Статический анализатор** | `cpp_static_analyzer` | **`18/18` смарт-контрактов PASS** (`13` WASM32 + `5` EVM, `330` действий, `104` таблицы, `0` блокирующих) |
| **Тесты Prague EVM Foundry** | `contracts_eth/` | **`39/39` тестов PASS** (`256` прогонов фаззинга на каждое свойство в `Sp8deProtocolFuzz.t.sol`) |
| **CLI, Studio и консоль `/pqc`** | `sp8de_cli/` + `ide/` + `agent_skills/` | **`sp8de` CLI `v2.3.0` (апгрейд `v2.2.0`) + `/pqc` Strict-CSP + `SP8DE Studio v0.8.0` + `17` навыков `SKILL.md`** |
| **Сканер безопасности** | `gate_scanner.py` | **`1,366+` файлов проверено, `0` нарушений** (`--require-m8-roots --paradice-prod`) |

---

## 12. Телеметрия публичного тестнета Savanna и детерминированная публикация в GitHub

1. **Живой публичный тестнет Savanna (`*.testnet.sp8de.com`):** Antelope Spring `1.0.3` (блоки `0.5 с`, LIB `1.0 с`) с физическими оптическими модулями `QCicada` (`QC00000111` Linux, `QC00000554` Windows) при непрерывном индексе здоровья NIST SP 800-90B `10,000 bps`.
2. **Детерминированный пакет GitHub:** Все тома Белой книги и Yellow Paper (`whitepaper_manifest.json`), `17` канонических модулей `SKILL.md` и математический RAG-корпус (`sp8de_copilot_corpus.json`) закреплены хешами `SHA-256` в `agent_skills/github_bundle_manifest.json` при явном статусе внешнего аудита **`C-07: OPEN — NOT YET COMPLETED`**.
