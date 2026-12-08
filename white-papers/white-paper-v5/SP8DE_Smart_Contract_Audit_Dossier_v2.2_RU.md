# Досье аудита безопасности смарт-контрактов и формального фаззинга SP8DE (`v2.2` / `v2.3`)

### *Матрица дайджестов 13 контрактов Antelope WASM32 (вкл. Spin #4 `spade.cert`) и 5 контрактов Prague EVM, статическая верификация, доказательства платёжеспособности `__uint128_t` и результаты `500,000+` раундов дифференциального и Foundry фаззинга*

**ID документа:** `SP8DE-AUDIT-DOSSIER-v2.2-RU` · Флагман III · Расширенное техническое досье безопасности и верификации (Русская редакция `v2.4` / Spin #4)
**Базовый контур сети:** Декабрь 2026 · Antelope Spring `1.0.3` Savanna (`chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`)
**Сопутствующие тома:** [Флагманская Белая книга (`SP8DE_White_Paper_Human_RU.md`)](SP8DE_White_Paper_Human_RU.md) · [Формальная Yellow Paper (`SP8DE_Yellow_Paper_Formal_RU.md`)](SP8DE_Yellow_Paper_Formal_RU.md) · [Краткая сводка аудита (`SP8DE_Smart_Contract_Audit_v5.3_RU.md`)](SP8DE_Smart_Contract_Audit_v5.3_RU.md)

> **Явное раскрытие статуса внешнего аудита (`C-07: OPEN — NOT YET COMPLETED` / ОТКРЫТО — ЕЩЁ НЕ ЗАВЕРШЁН):** Настоящее досье фиксирует результаты детерминированного внутреннего статического анализа SP8DE по **`18` смарт-контрактам (`13` Antelope WASM32, включая Spin #4 `spade.cert`, + `5` Solidity EVM)**, `ASan+UBSan` проверки `libsp8de_pqc`, побитовой аттестации `wasm32-freestanding`, математических доказательств и `500,000+` раундов фаззинга. Этап **`C-07` (Внешний аудит безопасности независимой третьей стороной)** имеет явный статус **`OPEN — NOT YET COMPLETED`** и является обязательным жёстким условием перед запуском основной сети.

---

## 1. Периметр аудита, модель угроз и неизменяемая граница Track A

### 1.1 Двухконтурный периметр смарт-контрактов (`18` контрактов + игровой SDK + `libsp8de_pqc`)
Внутренняя верификация безопасности `v2.4` (Spin #4) охватывает все консенсусные смарт-контракты и криптографические библиотеки на уровнях Antelope Savanna L1 и Ethereum Prague (`solc 0.8.24` / `0.8.30`):

- **Track A — Неизменяемое замороженное ядро Milestone M8 (`4` контракта, `25 / 25` файлов):** `spxmigrate` (`spade.migr`), `qrandom` (`quant.random`), `sp8depoker` (`spade.poker` демонстрационный стол `0,CHIP` с `rake = 0`) и `contracts_eth/SPXBurnEscrow.sol`. Все `25` файлов исходного кода, заголовков, CMake и тестов (`705,642` байт) криптографически зафиксированы общим хешем `sha256:064d89068ac97363fae6d737f4cafbcb8506c09955c53cca271579480f552120` (`security/external_audit_pack/audit_bundle_manifest.json`) без единого изменённого байта.
- **Track B — Активное промышленное ядро (`7` протокольных контрактов L1, вкл. Spin #4 `spade.cert`):** `qrandom_paradice` (`qrandom.para`, CT `Ristretto255`), `paradice` (`paradice.app`, CT `Ristretto255`), **`spade_cert` (`spade.cert` — Spin #4 кольца `2..5` PQ-ключей `ML-DSA-65/87` + `WOTS+` + `P-256` и корпоративная PKI)**, `agentguard` (`spade.guard`), `l1guardian` (`spade.l1g` / `spade.frost`), `sp8de_htlc` (`spade.htlc`) и `spadegov` (`spade.gov`).
- **Track B — Модульное суверенное семейство *Paradice* (`3` контракта L1 + заголовочный SDK):** `sp8de_roulette` (`spade.roul`), `sp8de_arcade` (`spade.arcade` — фотонный Plinko и Feldman VSS Crash) и `sp8de_blackjack` (`spade.bj21` — 6-колодный шуз из 312 карт с предварительным коммитом), построенные на движке **La Fortuna** и `code/EOS-smart-contracts/sp8de_game_sdk/` (`paradice_game_sdk`: `rejection_sampler.hpp`, `kelly_vault_guard.hpp`, `entropy_pool_policy.hpp`, `session_auth.hpp`).
- **Track B — Стек Ethereum Prague EVM (`4` активных контракта):** `Sp8deQuantumSmartAccount.sol` (`ERC-4337 v0.7` + `EIP-7951` P-256 + `EIP-2537` BLS12-381), `Sp8deAgentPaymaster.sol` (`ERC-7562` спонсирование газа с лимитами), `Sp8deAtomicSwap.sol` (`0 bps` кроссчейн SHA-256 HTLC) и `SPXBurnEscrowV2.sol` (квантово-выровненный эскроу сжигания `1:1`).

### 1.2 Незыблемые инварианты безопасности протокола
1. **Детерминизм (`EOS-FLOAT-01`):** `0` типов IEEE-754 `float`, `double`, `long double`, `<cmath>` и опкодов WebAssembly `f32`/`f64` во всех `13` C++17 контрактах Antelope (включая `spade.cert`) и заголовках SDK; все выплаты, комиссии, кворумы, PQ-проверки и лимиты четверти Келли вычисляются строго над `int64_t` и `__uint128_t`.
2. **Двухтокенная модель (`SPAX` / `QRC`) и статус утилитарных кредитов (`HR-04`):** Канонические тикеры **`4,SPAX`** (возвратная «земля сети» и залоги; в C++ до Spin #4 — `4,SPX`) и **`4,QRC`** (**Quantum Randomness Credits / Кредиты квантовой случайности**, никогда не «монеты»; в C++ до Spin #4 — `4,QRNG`) сохраняют паритет единиц `1:1` (лимит `8,888,888,888.0000`). Таблицы квот `credits` в `quant.random` и `qrandom.para` работают строго как привязанные к аккаунту **предоплаченные непередаваемые утилитарные кредиты** со **стабильным утилитарным ценообразованием** (`0` действий `transfer` или `approve`, правило `EOS-INV-QRANDOM-CREDITS`). Контракт **Spin #4 `spade.cert`** (`13`-й WASM32) включён в этот периметр без третьего токена.
3. **Нулевая видимость ключей (`HR-01`..`HR-02`, `VULN-01`..`VULN-03`):** `0` приватных ключей в коде, тестах и логах; `0` вызовов `shell=True`; `0` pipe-to-shell инструкций; `0` включённых директив `eosio::producer_api_plugin`.

---

## 2. Полная матрица SHA-256 дайджестов 18 смарт-контрактов, ABI и исходников

### 2.1 Контракты Antelope C++17 `wasm32-freestanding` (`13` целей)
Детерминированная компиляция через `python3 scripts/build_contracts_wasm32_zig.py` (`zig c++ -target wasm32-freestanding -std=c++17 -O2 -fno-exceptions -fno-rtti -Wl,--no-entry -Wl,--export=apply`), проверенная на заголовок WebAssembly v1 `\x00asm\x01\x00\x00\x00`, экспорт `apply(uint64_t, uint64_t, uint64_t)`, сегмент данных $\le 262,144\text{ B}$ и **`0` импортов WASI**:

| Контракт (`Аккаунт`) | Действий | Таблиц | Импортов `env` | Размер WASM и полный хеш SHA-256 | Размер ABI и полный хеш SHA-256 |
| :--- | :-: | :-: | :-: | :--- | :--- |
| **`spxmigrate`** (`spade.migr`, *M8*) | `7` | `2` | `21` | `33,919 B`<br>`sha256:e489dcb6c3e0f8ee44a46b5a8cc73162563ab2c37b0775fbba2675fff133cb25` | `4,224 B`<br>`sha256:3272d6b761ca6882637f1a4e31bdb573a9a7dd4226fbbfa78bc2a29daeaa799e` |
| **`qrandom`** (`quant.random`, *M8*) | `18` | `8` | `16` | `61,447 B`<br>`sha256:561b80abc64ddb402fcc9080de8d49a495c17ee54964e77070a6e5bbd2dbdabc` | `11,887 B`<br>`sha256:b56512b48651637e6ff37f3b183ef0765bf2ab1a3cea4b945c146c9e1230d6e9` |
| **`sp8depoker`** (`spade.poker`, *M8*) | `26` | `4` | `18` | `358,812 B`<br>`sha256:ca82ca942c89a09b2e28922dd85064812f86ab4596c7adb3ce53788c1b5f9f43` | `25,769 B`<br>`sha256:db4efd9833ff6a1980c2ef3eb33469762ceabfac2df9a2978cd56633985dafd5` |
| **`qrandom_paradice`** (`qrandom.para`, *CT*) | `46` | `18` | `36` | `222,288 B`<br>`sha256:ec627f1e639f57e2e9de89c715266bc6beacd2fffa566267158d952aca501b93` | `31,052 B`<br>`sha256:a87e1c36f09e1740118a063a9a63caa4362aa8d5ef0172c21c122b0d3f5d6b0c` |
| **`paradice`** (`paradice.app`, *CT*) | `106` | `27` | `42` | `910,596 B`<br>`sha256:677f83e1f40e898ed7222b569f9d5cf27634d238d40ea702da8de8642c390657` | `135,019 B`<br>`sha256:2b70a5267e80f4ff4c030f85aee7ea273dc4848ac1e3383f93a117d4fd12aa48` |
| **`spade_cert`** (`spade.cert`, *Spin #4 PQ*) | `12` | `6` | `25` | `63,710 B`<br>`sha256:787c0ce66a42d8c323f042443b890bd61588c1634a3335ab60db56300092ee80` | `9,892 B`<br>`sha256:e505c75e23e70dd76887ad05715a57e6b0217f354210ef1d5aa7fd472947e78f` |
| **`agentguard`** (`spade.guard`) | `14` | `5` | `23` | `48,548 B`<br>`sha256:0ae84616e32c27f5d384d3a98689c45f116ee95413810ce9fbe7990bd4be73a2` | `9,305 B`<br>`sha256:b7230878a695c95cadbaa3bdc4337cd129818f53fb5b89102a43563714ba0315` |
| **`l1guardian`** (`spade.l1g`) | `15` | `6` | `33` | `81,678 B`<br>`sha256:a15d030c57b3ae60d82fa280b254808955e7edad6baf0c6d656f39db2de21e1a` | `9,618 B`<br>`sha256:f85245667ce3c377817a232162dbee279ef703067471906b59c3ebfde2de33fb` |
| **`sp8de_htlc`** (`spade.htlc`) | `14` | `4` | `29` | `60,107 B`<br>`sha256:03df65c46aef74be8ec18e57e36c65614f6f71065d55efa721ccdd39199e2664` | `7,715 B`<br>`sha256:948cdbae1849bab7e2c72af746b3a8cea4c959e534ebc33a3af0b2a89570253b` |
| **`spadegov`** (`spade.gov`) | `18` | `6` | `28` | `54,074 B`<br>`sha256:3f68cb7f1d01e895035355444420108e79a5cd98b5073a8b3af371bfa0eae315` | `10,297 B`<br>`sha256:422248c614f9274a68d090ac9c57eecb9844c04a0de02aeafecc16275e7bb511` |
| **`sp8de_roulette`** (`spade.roul`) | `13` | `5` | `31` | `68,930 B`<br>`sha256:220daead786ecdd255a0cad52671dfed0d4020534ee571611cb1c8437eee92d3` | `10,652 B`<br>`sha256:58ba85f367166da443fc3e222f1b1575bc89b11df81ad4fce91f0291d912b8c6` |
| **`sp8de_arcade`** (`spade.arcade`) | `20` | `7` | `33` | `101,826 B`<br>`sha256:03c81e84bf0c9c04bdd3d3c7c6a56e278d03216f2a05d9a88a6857ebb56a065a` | `15,654 B`<br>`sha256:c7715aa6bf7134f40211a13a9615bd441fb0e88d7a58364e1a4b2c6911b7cf36` |
| **`sp8de_blackjack`** (`spade.bj21`) | `21` | `6` | `28` | `114,193 B`<br>`sha256:acba44c3d6695e080d2ab98d60ee89b305479345c58f1a44e9074ad926601cdc` | `14,553 B`<br>`sha256:02e00281d1f72017efa85beea87138f3bbe8024c73ba44ec5d7960f0ab273ba2` |

Клиентский ZK-верификатор (`crypto/paradice_zk/paradice_verifier_full.wasm`): `74,968 B`, `sha256:b2bb51080d8e559a1ac40eb1269a8851bc74f48dc8ce83ab63b924d43cd5c4e1` (`0` WASI, fail-closed ABI v3). Суммарная проверенная поверхность консенсуса Antelope: **`330` действий** и **`104` таблицы состояний** (`13` WASM32 + `5` EVM = `18` контрактов) при **`0` блокирующих замечаний**.

### 2.2 Контракты Solidity Ethereum Prague EVM (`5` целей)

| Контракт Solidity | Назначение | Байт исходника и хеш SHA-256 | Блокир. | Ключевые проверяемые инварианты |
| :--- | :--- | :--- | :-: | :--- |
| **`Sp8deQuantumSmartAccount.sol`** | Смарт-аккаунт `ERC-4337 v0.7` | `61,891 B`<br>`sha256:d18ea7b97de5e04ce5f2747bc6cdd0614f18bb6a4e0b4dbf4f1e31c63ae50f6f` | `0` | Двойной корень `EIP-7951` P-256 (`0x0100`, low-$S$) + `EIP-2537` BLS12-381 (`0x000b..0x0011`), `C-04` `qc2ParentBlockId == qc1BlockId`, запрет `0xa22cb465`, потолок `maxTxAllowance`, выход `30д + 7д` |
| **`Sp8deAgentPaymaster.sol`** | Пеймастер `ERC-4337` / `ERC-7562` | `20,278 B`<br>`sha256:ee869506ebfda90817a5ae7c270637c3c1954b78521fb06a6caa043260b89c69` | `0` | Чистота валидации `ERC-7562` (`0` запрещённых опкодов), лимиты на операцию и эпоху, low-$S$ подпись ваучера |
| **`Sp8deAtomicSwap.sol`** | Кроссчейн SHA-256 HTLC | `7,886 B`<br>`sha256:73779f44ad7aaf0bc17957dd0adcada687f9e9716f840eaa5f1bbe8671374653` | `0` | Неизменяемая комиссия `0 bps` (`100%` консервация), таймлок `[2ч, 7д]`, проверка `token.code.length > 0`, домен `SP8DE_ATOMIC_SWAP_V1` |
| **`SPXBurnEscrowV2.sol`** | Эскроу сжигания миграции v2 | `6,667 B`<br>`sha256:fd00cd7b505db27457cbd212f5b37e41b4a532584a7c2dd462414d7b6deeabad` | `0` | Выравнивание `10^14` wei (`0.0001 SPAX`), необратимый адрес `0x...dEaD`, проверка Base32-аккаунта SP8DE, `0` админ-выводов |
| **`SPXBurnEscrow.sol`** (*M8*) | Замороженный эталон Track A | `5,877 B`<br>`sha256:83ad2252f228867ca2f11c43099d6500b1fcb5130a499356e7114e1d65d3f219` | `0` | Замороженный эталон M8 (`0` функций административного изъятия токенов) |

---

## 3. Автоматизированная проверка статических правил безопасности

| ID правила | Уровень | Проверенный объём | Структурная гарантия | Итог |
| :--- | :-: | :--- | :--- | :-: |
| **`EOS-AUTH-01`** | `CRITICAL` | Все `330` действий C++17 (`13` контрактов) | Каждое `[[eosio::action]]` проверяет `require_auth` / `require_active_only_auth` или криптографический дедлайн | `0` |
| **`EOS-EVENT-AUTH`** | `CRITICAL` | Все inline-квитанции `ev*` | Каждое событийное действие (`evroulspin`, `evplinko`, `evcrash`, `evbjhand` и др.) требует `require_auth(get_self())` | `0` |
| **`EOS-NOTIFY-01` / `WILDCARD`** | `CRITICAL` | Все обработчики `on_notify` | Проверка `to == get_self() && from != get_self()` и `get_first_receiver() == spx_token_contract` | `0` |
| **`EOS-FLOAT-01`** | `CRITICAL` | Все `.hpp` / `.cpp` консенсуса | Ноль типов и литералов `float`, `double`, `long double`, `<cmath>` | `0` |
| **`EOS-ABI-01`** | `HIGH` | Все `13` манифестов `.abi` (вкл. `spade_cert.abi`) | Двустороннее соответствие `1:1` между C++ декларациями и JSON-описаниями `.abi` | `0` |
| **`EOS-INV-QRANDOM-CREDITS`** | `CRITICAL` | `qrandom`, `qrandom_paradice` | Ноль действий передачи кредитов; точная сумма $4000 + 3000 + 2000 + 1000 = 10,000\text{ bps}$ | `0` |
| **`EOS-INV-HTLC-ZERO-FEE`** | `CRITICAL` | `sp8de_htlc` | Неизменяемый `PROTOCOL_FEE_BPS == 0` и межсетевая дельта таймлоков $\ge 3,600\text{ с}$ | `0` |
| **`SOL-DANGER-01` / `BACKDOOR-01`** | `CRITICAL` | Все `5` контрактов `.sol` | `pragma solidity ^0.8.24`; ноль `selfdestruct`, `delegatecall`, `tx.origin` и админ-бэкдоров | `0` |
| **`HR-01`..`HR-04` / `VULN-01`..`03`** | `CRITICAL` | `1,366` файлов репозитория | `0` ключей (`HR-01`), `0` pipe-to-shell (`HR-02`), `0` `shell=True` (`VULN-01`), `0` внешних CDN (`VULN-02`), `0` `producer_api_plugin` (`VULN-03`), соблюдение `HR-04` | `0` |

---

## 4. Формальные доказательства консервации, нулевого смещения и несвязуемости

### 4.1 Точная 32-битная выборка *La Fortuna* без смещения по модулю (`rejection_sampler.hpp`)
Для любого модуля $M \in [2, 2^{31}]$ функция `exact_u32_reject_limit(M)` задаёт точную границу кратности:

$$L_M = \left\lfloor \frac{2^{32}}{M} \right\rfloor \cdot M = \left(\texttt{0x100000000ULL} / M\right) \cdot M$$

Принятие строго $u < L_M$ отображает ровно $\lfloor 2^{32} / M \rfloor$ различных целых чисел в каждый класс вычетов $r \in \{0, \dots, M - 1\}$ (`0` смещения). При $u \ge L_M$ детерминированно вычисляется счётчик:

$$d_a = \operatorname{SHA256}\!\left(\texttt{domain\_tag} \parallel \operatorname{LE64}(\text{round\_id}) \parallel \text{seed}_{32} \parallel \operatorname{LE32}(a)\right), \quad a \in \{1, \dots, 255\}$$

Для европейской/французской рулетки ($M = 37$, сектора `0..36` в `spade.roul`):

$$L_{37} = \left\lfloor \frac{4,294,967,296}{37} \right\rfloor \cdot 37 = 116,080,197 \times 37 = 4,294,967,289$$

Все `7` хвостовых значений `4,294,967,289 .. 4,294,967,295` отклоняются и перехешируются. Закреплённые в `static_assert` константы протокола: `M = 36` (`4,294,967,292`), `M = 37` (`4,294,967,289`), `M = 38` (`4,294,967,290`), `M = 52` (`4,294,967,248`), `M = 312` (`4,294,967,040`), `M = 1,000,000` (`4,294,000,000`).

### 4.2 Предблокировка четверти Келли и расчёт без утечки единиц (`kelly_vault_guard.hpp`)
Перед генерацией случайности каждый стол проверяет в 128-битной беззнаковой арифметике (`kelly_bps` $\in [1, 2500]$):

$$L_{\text{worst}} \cdot 10,000 \le V_{\text{avail}} \cdot \text{kelly\_bps} \quad \land \quad L_{\text{worst}} \le V_{\text{avail}}$$

При расчёте `settle_round_conservation` вычисляет в знаковом `__int128` $\Delta V = W - P_{\text{gross}} - R_{\text{fee}}$ и проверяет тождество $W = P_{\text{gross}} + R_{\text{fee}} + \Delta V$, гарантируя **`0` утечек округления** во французском правиле *La Partage* (`spade.roul`, преимущество дома `1.35%`), всех `9` таблицах фотонного Plinko (`spade.arcade`, $\sum_{k=0}^{R} \operatorname{C}(R, k) \cdot M_{R,\text{risk}}[k] = 2^R \times 9,900\text{ bps}$), 52-битной обратной CDF Quantum Crash (`99.00%` RTP + восстановление Фельдмана VSS) и `344-байтном` обязательстве шуза Blackjack (`spade.bj21`, $H_{\text{shoe}} = \operatorname{SHA256}(\text{shoe}_{312} \parallel \text{salt}_{32})$).

### 4.3 Четыре режима пулов `EntropyPoolMode`, `G-UNLINK` и изоляция сессий `@spade.play`
Модуль `entropy_pool_policy.hpp` проверяет `Mode 0` (`83 B` `"SP8DE_PUB_POOL_V1"`, залог `>= 100k SPAX`, `>= 9,500 bps`), `Mode 1` (`1..16` собственных `:7852` ключей без доп. залога), `Mode 2` (`82 B` `"SP8DE_POOL_DEV_V1"` солёных обязательств, скрывающих серийные номера от вендора чипов по теореме `G-UNLINK`) и `Mode 3` (`84 B` `"SP8DE_HYBRID_POOL_V1"`), а `session_auth.hpp` блокирует любые вызовы `withdraw` / `transfer` с ключом `player@spade.play`.

---

## 5. Результаты `500,000+` раундов дифференциального, свойственного, Монте-Карло и Foundry фаззинга

| Набор / Исполняемый модуль | Целевые контракты | Выполнено раундов | Проверенные криптографические и финансовые свойства | Итог |
| :--- | :--- | :-: | :--- | :-: |
| **`arcade_property_fuzzer.py`** (`security/contract_audit/`) | `paradice_game_sdk`, `spade.roul`, `spade.arcade`, `spade.bj21` | **`250,000`** (`6` наборов + `8` тестов инъекции сбоев) | Отбраковка хвоста `M=37` `4,294,967,289..295` + `M in 2..10^6`; `50,000` отказов Келли `+1` ед.; `50,000` ставок *La Partage* `1..10^12`; `9` таблиц Plinko + `156` восстановлений VSS; `893` шуза по `312` карт + `3,568` атак подмены; `30,000` проверок `82B` соли + `33,183` блокировок `@spade.play` | **`PASS`** (`0` нарушений, `0` утечек) |
| **`arcade_differential_fuzzer_tests`** (`code/EOS-smart-contracts/tests/`) | Живые C++17 контракты против независимого эталона `__uint128_t` | **`250,000`** (`0` float, реальная ECDSA P-256) | Побитовое совпадение SDK и эталона на `50k` модулях, `50k` пересекающихся битовых масок Келли, `50k` *La Partage*, `40k` Crash/Plinko/VSS, `30k` раздач Blackjack Split/Double и `30k` атак пластичности high-$S$ R1 | **`PASS`** (`467 мс`, `0` утечек) |
| **`sp8de_arcade_monte_carlo_verifier`** (`sp8de_game_sdk/tests/`) | Рулетка, Plinko, Crash, колоды `52` и `312` карт | **`500,000`** (`100,000` на игру + `2,600` шузов) | Критерий равномерности Пирсона $\chi^2$ ($p > 0.01$), сходимость RTP (`98.65%` *La Partage*, `99.00%` Plinko и Crash, `~99.4%` S17 `3:2` Blackjack), `0` утечек консервации | **`PASS`** (`370 мс`, `0` утечек) |
| **`poker_property_fuzzer.py` и `migration_fuzzer.py`** | `sp8depoker`, `spxmigrate` | **`840+` раздач и мутаций** | `INV-CHIPS`, `INV-DECK`, `INV-COMMIT-REVEAL` на сайд-потах `2..6` мест + `11` классов мутаций `52B/64B` Keccak-256 Merkle и low-$S$ EIP-191 | **`PASS`** (`0` нарушений) |
| **`sp8de_pqc_tests` & `spade_cert_tests`** (`cpp/libsp8de_pqc/`, `spade_cert/`) | `libsp8de_pqc`, `spade.cert`, `SP8DE_QRATCHET_V1` | **CT + `ASan+UBSan` (Spin #4)** | Полные векторы `ML-KEM-768/1024`, `X-Wing` (`134 B`), `ML-DSA-65/87` (`q=8380417`), `WOTS+` (`w=16, len=67`), ротация колец `2..5` `SP8DE_QRATCHET_V1`, блокировка повтора `wots_next_index`, `1.0 с` `emergfreeze`, `100%` Victim-First Restitution | **`PASS`** (`0` сбоев, `0` утечек) |
| **`Sp8deProtocolFuzz.t.sol` + Foundry** (`contracts_eth/test/`) | Все активные контракты Prague EVM | **`39 / 39` тестов** (`7 × 256 = 1,792` прогона) | Консервация `0 bps` ETH/ERC-20 свопов; безусловный откат `0xa22cb465`; потолок `maxTxAllowance`; откат разрыва `C-04` `qc2ParentBlockId != qc1BlockId`; окно холодного выхода `30д + 7д` | **`PASS`** (`1.23 с`, `0` сбоев) |

---

## 6. Реестр закрытий аудита (`C-01`..`C-07`) и условия перед мейннетом

| ID | Область | Текущий статус | Техническое решение или обязательное действие перед мейннетом |
| :--- | :--- | :--- | :--- |
| **`C-01`** | `paradice.app` Mental Poker | `CLOSED_IN_CODE` | `paradice::rekeyslots` проверяет все `52` послотовых `96-байтных` доказательства `SP8DE_DLEQ_V2` ончейн (`74,968 B` WASM + `< 2 мс` Zig JNI + CT `point_scalarmult_ct`). |
| **`C-02`** | Ключи `qrandom.para` | `CLOSED_IN_CODE` | `submitbatch` проверяет подписи пачек P-256; `rekeygen` соблюдает охлаждение `MIN_REKEYGEN_COOLDOWN_SEC = 86,400 с` (`24 ч`). |
| **`C-04`** | Непрерывность 2-Chain Savanna | `CLOSED_IN_CODE` | `ShipStreamProcessor` и `Sp8deQuantumSmartAccount.sol` проверяют `parent_block_id == qc1_block_id` внутри `finality_data_t`. |
| **`C-05`** | Отбор без смещения и `buycred` | `CLOSED_IN_CODE` | Пороги **La Fortuna** `4,294,000,000` ($M = 10^6$) и `4,294,967,289` ($M = 37$) полностью устраняют смещение `u32`. |
| **`C-03`** | Децентрализация операторов | `OPEN — OPERATIONAL GATE` | Подключить $\ge 3$ географически и организационно независимых операторов оборудования `QCicada` до запуска мейннета. |
| **`C-06`** | Передача прав мультисигу | `OPEN — OPERATIONAL GATE` | Перевести права `@active` / `@owner` контрактов на `15/21` `eosio.prods@active` с таймлоком исполнения $\ge 48\text{ ч}$ (`172,800 с`). |
| **`C-07`** | **Внешний аудит третьей стороной** | **`OPEN — NOT YET COMPLETED`** | **Независимый внешний криптографический и смарт-контрактный аудит безопасности (`13` `C++17` WASM32 вкл. `spade.cert`, `libsp8de_pqc` PQC, `Ristretto255` ZK/DLEQ, `Solidity 0.8.24` Prague EVM, `BIP-327`/`FROST` Taproot) и публикация полного отчёта до запуска мейннета.** |

---

## 7. Детерминированный сценарий воспроизведения для аудитора

Любой независимый рецензент может воспроизвести 100% бинарных хешей, статических гейтов, хост-тестов C++17, `250,000` раундов дифференциального фаззинга и Foundry EVM тестов офлайн из корня репозитория:

```bash
# 1. Детерминированная сборка Zig wasm32-freestanding и статический аудит 18 контрактов + заморозка M8
python3 scripts/build_contracts_wasm32_zig.py
python3 -m security.contract_audit.cpp_static_analyzer --root . --profile paradice --json
python3 scripts/run_public_contract_audit.py --check --json

# 2. Нативные C++17 тесты контрактов + 100k Монте-Карло + 250k дифференциальный фаззер (13/13 наборов)
cmake -S code/EOS-smart-contracts -B build_linux/contract_tests -G Ninja
cmake --build build_linux/contract_tests --parallel
ctest --test-dir build_linux/contract_tests --output-on-failure

# 3. Python 250,000-раундовый фаззер свойств Paradice + pytest-инъекции ошибок
pytest security/contract_audit/tests/test_arcade_property_fuzzer.py
python3 -m security.contract_audit.arcade_property_fuzzer --iterations 250000 --json

# 4. Модульные и фазз-тесты Ethereum Prague Solidity (39/39 тестов, 256 прогонов на свойство)
(cd contracts_eth && forge test)

# 5. Общерепозиторный сканер жёстких правил безопасности (0 нарушений)
python3 security/audits/gate_scanner.py --require-m8-roots --paradice-prod --json
```
