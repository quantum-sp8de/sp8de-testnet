# СВОДНОЕ ДОСЬЕ АУДИТА СМАРТ-КОНТРАКТОВ SP8DE (`SP8DE-AUDIT-v5.3-RU`)
## *Детерминированный статический анализ, `250,000+` раундов дифференциального фаззинга, целочисленная платёжеспособность и матрица дайджестов 18 контрактов*

**ID документа:** `SP8DE-AUDIT-v5.3-RU` — Том IV · Аудит безопасности смарт-контрактов (Русская редакция `v2.4` Spin #4; расширенное досье: [SP8DE_Smart_Contract_Audit_Dossier_v2.2_RU.md](SP8DE_Smart_Contract_Audit_Dossier_v2.2_RU.md))
**Базовый контур:** Публичный тестнет Savanna (`*.testnet.sp8de.com` · `chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`)
**Сопутствующие тома:** [Том I: Архитектура (`SP8DE_White_Paper_v5.3_RU.md`)](SP8DE_White_Paper_v5.3_RU.md) · [Том II: Yellow Paper (`SP8DE_Technical_Yellow_Paper_v5.3_RU.md`)](SP8DE_Technical_Yellow_Paper_v5.3_RU.md) · [Том III: Боты и схема GitHub (`SP8DE_Bots_and_Agents_Paper_v5.3_RU.md`)](SP8DE_Bots_and_Agents_Paper_v5.3_RU.md)

---

## 1. Итоги аудита, гейты фаззинга `250,000+` и неизменяемое ядро Track A

- **Проверенные цели:** `18` смарт-контрактов (`13` контрактов C++17 Antelope WASM32, включая Spin #4 `spade.cert`, + `5` контрактов Solidity `0.8.24` Prague EVM).
- **Блокирующие замечания статического анализатора (`CRITICAL` / `HIGH`):** `0` (`cpp_static_analyzer --profile paradice`).
- **Дифференциальный, свойственный и Foundry фаззинг:** `250,000` раундов на Python (`arcade_property_fuzzer.py`, `0` утечек единиц) + `250,000` раундов дифференциального C++17 фаззинга (`arcade_differential_fuzzer_tests`, `0` утечек) + `39/39` тестов Foundry EVM (`Sp8deProtocolFuzz.t.sol`, `256` прогонов на свойство) + `ASan+UBSan` C++20 `libsp8de_pqc` & `spade_cert_tests`.
- **Замороженное ядро Track A Milestone M8 (`25` файлов):** `25 / 25` файлов побитово неизменны (`sha256:064d89068ac97363...`).
- **Инвариант целых чисел, ключей и утилитарных кредитов (`SPAX` / `QRC`):** `0` инструкций `float`/`double` во всех `13` консенсусных WASM32 контрактах; `0` зашитых секретов; балансы `quant.random` и `qrandom.para` функционируют строго как **предоплаченные непередаваемые утилитарные кредиты** со **стабильным утилитарным ценообразованием** (`HR-04`), обеспеченные **`4,QRC`** (*Кредиты квантовой случайности*).
- **Честный статус внешнего аудита (`C-07`):** Независимый внешний аудит безопасности имеет явный статус **`OPEN — NOT YET COMPLETED`** (ОТКРЫТО — ЕЩЁ НЕ ЗАВЕРШЁН).

---

## 2. Сводная матрица 18 смарт-контрактов (WASM32 и Solidity EVM)

| Контракт | Сеть / Аккаунт | Действий | Таблиц | Блокир. | Сборка WASM32 / Solidity | Проверенный инвариант безопасности |
| :--- | :--- | :-: | :-: | :-: | :--- | :--- |
| **`spxmigrate`** | `spade.migr` | `7` | `2` | `0` | `33,919 B` (`sha256:e489dcb6c3e0...`) | Ноль прав `eosio.token::issue`; 52B/64B Keccak-256 Merkle + low-S EIP-191 (`1:1` миграция в `SPAX`) |
| **`qrandom`** | `quant.random` | `18` | `8` | `0` | `61,447 B` (`sha256:561b80abc64d...`) | Предоплаченные непередаваемые утилитарные кредиты со стабильным утилитарным ценообразованием (`HR-04`); 40/30/20/10 |
| **`sp8depoker`** | `spade.poker` | `26` | `4` | `0` | `358,812 B` (`sha256:ca82ca942c89...`) | Демо-витрина M8 без рейка (`rake = 0`, `0,CHIP`); FisherYates52 + La Fortuna commit-reveal |
| **`qrandom_paradice`** | `qrandom.para` | `46` | `18` | `0` | `222,288 B` (`sha256:ec627f1e639f...`) | CT `Ristretto255`, 2-уровневый `<HBBI` + Batch-A PoP (`reggenhw2`), 24 ч `rekeygen` (`C-02`), билеты Фельдмана VSS, **La Fortuna** |
| **`paradice`** | `paradice.app` | `106` | `27` | `0` | `910,596 B` (`sha256:677f83e1b4e6...`) | CT `Ristretto255` Mental Poker (`rekeyslots` 96B DLEQ `C-01`), четверть Келли `__uint128_t`, 2.85x Spin (`C-05`), >=15% Bot Vaults |
| **`spade_cert`** | `spade.cert` | `12` | `6` | `0` | `63,710 B` (`sha256:787c0ce6ffe1...`) | Spin #4: кольца `2..5` ротируемых PQ-ключей (`ML-DSA-65/87`, `WOTS+` `SHA-256`, `P-256`, монотонный `wots_next_index`, `1.0 с` `emergfreeze`) + корпоративная PKI и `100%` Victim-First `slashca` |
| **`agentguard`** | `spade.guard` | `14` | `5` | `0` | `48,548 B` (`sha256:0ae84616e32c...`) | Политики `SP8DE_INTENT_V1`, запрет `0xa22cb465` и `0x87517c45`, `pauseagent` за `1.0 с`, восстановление `@owner` за 7 дн. |
| **`l1guardian`** | `spade.l1g / spade.frost` | `15` | `6` | `0` | `81,678 B` (`sha256:a15d030c57b3...`) | 2-нонсовый BIP-327 MuSig2 + RFC 9591 FROST, залог 50,000 SPAX (`35 дн.` анбонд > `30 дн.` выход), C++17 слэшинг BIP-340 |
| **`sp8de_htlc`** | `spade.htlc` | `14` | `4` | `0` | `60,107 B` (`sha256:03df65c46aef...`) | Неизменяемый `protocol_fee_bps == 0` (`EOS-INV-HTLC-ZERO-FEE`), SHA-256 HTLC + 33B адапторы Шнорра |
| **`spadegov`** | `spade.gov` | `18` | `6` | `0` | `54,074 B` (`sha256:3f68cb7f1d01...`) | Кворум `__uint128_t`, `govstakes + generators + govproxies`, `72 ч` охлаждение голосов, `>=48 ч` таймлок `eosio.msig` |
| **`sp8de_roulette`** | `spade.roul` | `13` | `5` | `0` | `68,930 B` (`sha256:220daead786e...`) | Колесо на 37 ячеек без смещения (`REJECT_LIMIT_37 = 4,294,967,289`), *La Partage*, предблокировка Келли, `Modes 0..3`, `@spade.play` |
| **`sp8de_arcade`** | `spade.arcade` | `20` | `7` | `0` | `101,826 B` (`sha256:03c81e8423fe...`) | 16-битный фотонный Plinko (`8R/12R/16R`, `9900 bps` RTP) + Feldman VSS Crash (`__uint128_t` обратная CDF), четверть Келли |
| **`sp8de_blackjack`** | `spade.bj21` | `21` | `6` | `0` | `114,193 B` (`sha256:acba44c31b30...`) | 6-колодный шуз из 312 карт (`344B` `H_shoe` SHA-256 + срезная карта `104..260`), точный расчёт S17 `3:2`/Split/Double |
| **`Sp8deAgentPaymaster`** | `EVM ERC-4337 Paymaster` | `0` | `0` | `0` | `20,278 B .sol` (`sha256:ee869506ebfd...`) | Спонсирование газа `ERC-7562` с ограниченными лимитами депозита |
| **`Sp8deAtomicSwap`** | `EVM HTLC / Adaptor` | `0` | `0` | `0` | `7,886 B .sol` (`sha256:73779f44ad7a...`) | Неизменяемый `0 bps` кроссчейн ETH/ERC-20 HTLC с проверкой `code.length > 0` и дельты балансов |
| **`Sp8deQuantumSmartAccount`** | `EVM ERC-4337 v0.7` | `0` | `0` | `0` | `61,891 B .sol` (`sha256:d18ea7b97de5...`) | `solc 0.8.24` ERC-4337 v0.7 через EIP-7951 P-256 (`0x0100`) + EIP-2537 BLS12-381 (`0x000b..0x0011`) + `C-04` + выход 30 дн. |
| **`SPXBurnEscrow`** | `EVM Track-A Frozen` | `0` | `0` | `0` | `5,877 B .sol` (`sha256:83ad2252f228...`) | Замороженный эталон Track A M8 (`064d8906...`) |
| **`SPXBurnEscrowV2`** | `EVM Migration Escrow v2` | `0` | `0` | `0` | `6,667 B .sol` (`sha256:fd00cd7b505d...`) | Безвозвратный эскроу сжигания `1:1` ERC-20 с защитой от повтора и привязкой аккаунта SP8DE |

---

## 3. Команды независимой проверки

```bash
python3 -m security.contract_audit.cpp_static_analyzer --root . --profile paradice --json
python3 scripts/run_public_contract_audit.py --check
python3 -m security.contract_audit.arcade_property_fuzzer --iterations 250000 --json
ctest --test-dir build_linux/contract_tests --output-on-failure
(cd contracts_eth && forge test)
python3 security/audits/gate_scanner.py --require-m8-roots --paradice-prod --json
```
