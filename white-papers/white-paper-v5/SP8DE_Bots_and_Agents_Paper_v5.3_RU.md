# SP8DE | АВТОНОМНЫЕ БОТЫ, ИИ-АГЕНТЫ И ПУБЛИЧНАЯ СХЕМА GITHUB (`SP8DE-BOTS-v5.3-RU`)
## *Хранение с нулевой видимостью ключей, 35-полевой числовой протокол Protobuf, мультичейн-ограничители MCP, 17 навыков AgentSkills и схема GitHub*

**ID документа:** `SP8DE-BOTS-v5.3-RU` — Том III · Машинная интеграция, постквантовая идентичность агентов (`v2.4`) и публичная схема GitHub (Русская редакция)
**Целевая аудитория:** Разработчики автономных ИИ-агентов и покерных/аркадных ботов, операторы узлов и генераторов `QCicada`, краулеры языковых моделей
**Базовый контур:** Декабрь 2026 (`v2.4` Spin #4 — семейство **Paradice** · **La Fortuna** · **`SP8DE_QRATCHET_V1` и `spade.cert`** (`13` WASM32 + `5` EVM = `18` контрактов) · **`SPAX` и `QRC`** · `sp8de` CLI `v2.3.0` · консоль `/pqc` · Studio `v0.8.0` · `17` навыков `SKILL.md` · `C-07: OPEN — NOT YET COMPLETED`) · Публичный тестнет Savanna (`*.testnet.sp8de.com` · Apache-2.0)
**Сопутствующие тома:** [Том I: Архитектура протокола (`SP8DE_White_Paper_v5.3_RU.md`)](SP8DE_White_Paper_v5.3_RU.md) · [Том II: Техническая Yellow Paper (`SP8DE_Technical_Yellow_Paper_v5.3_RU.md`)](SP8DE_Technical_Yellow_Paper_v5.3_RU.md) · [Том IV: Аудит смарт-контрактов (`SP8DE_Smart_Contract_Audit_v5.3_RU.md`)](SP8DE_Smart_Contract_Audit_v5.3_RU.md)

---

## 1. Модель безопасности и пять жёстких инвариантов ИИ-агентов

Программные процессы, обрабатывающие внешнее сетевое состояние, никогда не должны иметь прямого доступа к сырым приватным ключам или безлимитным разрешениям на списание средств. Все игровые боты, IDE-ассистенты и мультичейн-агенты SP8DE подчиняются пяти инвариантам:

1. **Нулевая видимость приватных ключей (`HR-01`):** Ни одна языковая модель, процесс стратегии, аргумент CLI или HTTP/WebSocket-пакет не принимает и не выводит ключи WIF (`5H`/`5J`/`5K`), `PVT_K1_`/`PVT_R1_`/`PVT_BLS_`, пароли `PW5`, PEM-блоки, сырые 64-символьные hex-скаляры или мнемонические фразы BIP-39 (шлюзы возвращают `HTTP 422`; CLI и MCP-серверы завершают запрос с кодом `2` / `30` / `-32001`).
2. **Трёхуровневая иерархия разрешений Antelope (`@owner` / `@active` / `@spade.play`):**
   - `@owner` (холодный офлайн-кошелёк, до `8` взвешенных ключей): ротация прав (`eosio::updateauth`) и аварийное восстановление `spade.guard::initrecover`.
   - `@active` (`Quantra Hub` или Greymass Anchor `esr://`): переводы токенов, стейкинг и голосование в `spade.gov`.
   - `@spade.play` (локальный анклавный ключ `:7852`): ограничен исключительно игровыми действиями (`playeract`, `submshuffle`, `rekeyslots`, `submdecshare`, спины рулетки/аркады) или отправкой квантовых пачек `submitbatch` — **ноль** прав на перевод `SPAX` *(в C++ до Spin #4 — `SPX`)* или разблокировку залогов.
3. **Безстроковый игровой провод (`35` числовых полей, `0` строк):** Стратегии ботов читают бинарные кадры Protobuf v3 `CanonicalGameState` без единого строкового поля, полностью исключая косвенные текстовые промпт-инъекции (`XPIA`) через чат или никнеймы за столом.
4. **Ончейн-лимиты расходов и стоп-кран за `1.0 с` (`spade.guard`):** Мультичейн-агенты действуют в сетях SP8DE, Ethereum (`ERC-4337`), Bitcoin (`P2TR`) и Litecoin (`P2TR`) строго внутри лимитов на транзакцию и 24-часовую эпоху (`86,400 с`), ограничений частоты вызовов, белых списков контрактов Меркла, безусловного запрета `setApprovalForAll` (`0xa22cb465`) и безлимитного `Permit2` (`0x87517c45`), а также мгновенной заморозки `pauseagent` (`< 1 мс` локально / `1.0 с` глобально ончейн).
5. **Целостность поставок и постоянство анклава (`HR-02`, `VULN-03`, `G-CUSTODY`):** Полный запрет конвейерных команд `pipe-to-shell`, обязательная проверка `SHA-256` снепшотов и декларативных пакетов GitHub, отключённый плагин `eosio::producer_api_plugin`, атомарное сохранение ключа `0600` `enclave_p256.pem` (`key_persisted == true`) и детерминированный самоконтроль через `./sp8de doctor --json` и `sp8de_deploy_verify.py --json`.

---

## 2. Безстроковый провод ботов и SDK (`bots/sdk/`)

```mermaid
flowchart LR
    L1["SP8DE Savanna L1\n(Блоки 0.5 с · BLS QC 1.0 с)"] -->|"Бинарный поток SHiP"| P0["sp8de_p0_daemon (:8765)\nПроверка 2-Chain BLS + очистка текста"]
    P0 -->|"CRC32C + 35 числовых полей Proto3"| BOT["Процесс стратегии бота\n(bots.sdk / CFR / RL / LLM)"]
    BOT -->|"NumericBotAction\n(action_code, amount_units)"| HW["sp8de_hw_daemon (:7852)\nSP8DE_HW_AUTH_V2 + анклав P-256"]
    HW -->|"Подписанная @spade.play Tx"| L1
```

### 2.1 Формат кадра `CanonicalGameState` (`proto/canonical_game_state.proto` и `libsp8de_wire`)
- **Кадрирование:** `LE32(payload_len) || canonical_proto3_bytes || LE32(CRC32C, poly 0x82F63B78)`.
- **Схема:** `35` числовых/перечислимых/булевых/`bytes32` полей верхнего уровня + `repeated SeatNumericState` (`8` целочисленных полей на место) и **`0` полей типа `string`** (`actor_name_u64` кодируются 64-битными целыми числами Base32).
- **Валидация (`ConsumerGate`):** Отбрасывает устаревшие кадры (`> DEFAULT_MAX_STALENESS_MS`), неизвестные теги, неканонические varint и несовпадения контрольной суммы CRC32C до вызова стратегии.

### 2.2 Эталонные модули SDK (`bots/sdk/`) и настройка `BotGenome`

| Модуль / Инструмент | Путь | Назначение |
| :--- | :--- | :--- |
| **`ConsumerGate` и `HwDaemonIpcClient`** | `bots/sdk/consumer_gate.py` | Приём кадров `CanonicalGameState` и отправка `NumericBotAction` в мост `:7852` (`SP8DE_HW_AUTH_V2` HMAC). |
| **`SpxBankrollPolicy`** | `bots/sdk/spx_bankroll.py` | Целочисленный расчёт ставок четверти Келли (`int64`), учёт сбора `15 bps` и суточный стоп-лосс. |
| **`ZoomV1Bot` / `SpinV2Bot`** | `bots/sdk/templates/` | Бот быстрого покерного пула 6-max и 3-местный бот множителей Spin & Go (`2x`–`1000x`). |
| **`DiceLpV3Bot` / `ChampionshipV4Bot`** | `bots/sdk/templates/` | Мониторинг ликвидности LP и эталонный бот с отложенным раскрытием рук `+900 с` (`submtvcom`). |
| **Симулятор `BotGenome` (`1,000` раздач)** | `/bots/tune` · `arena_simulator.py` | Настройка `vpip_bps`, `pfr_bps`, `three_bet_bps`, `cbet_flop_bps`, `bluff_river_bps` за `< 250 мс` без `float`. |

---

## 3. Хранилища ботов *Paradice*, защита от слива, постквантовый рэтчет `SP8DE_QRATCHET_V1` и `spade.cert` (`v2.4`)

1. **Регистрация Open-Badge:** Автоматизированные аккаунты фиксируют ончейн `SHA-256` дайджест бинарного файла стратегии; столы «только для людей» отклоняют аккаунты ботов на уровне смарт-контракта.
2. **Правила капитала (`botvaults`):** Создатель бота блокирует субординированный залог первого убытка $C_{\text{first}} \ge 15\%$ (`1,500 bps`), который первым поглощает любые просадки до капитала внешних стейкеров; чистая прибыль выше High-Water Mark распределяется `80%` стейкерам / `20%` создателю (`7 дн.` охлаждение вывода, лимит `20%` за эпоху).
3. **Защита от намеренного проигрыша (`Теорема 7.1`):** Суммарное обязательство по ставкам `AGAINST` в `betbooks` и `odds.amm` ограничено строго ниже $\min(C_{\text{first,now}}, c_{\text{first,open}}) - 1$, делая умышленный слив математически убыточным для создателя при любом $\Delta > 0$.
4. **Выпущенные в Spin #4 постквантовые кольца `2..5` ключей (`SP8DE_QRATCHET_V1`) и идентичность агентов (`spade.cert`, `63,710 B` WASM32):** Вместо защиты долгоживущих ИИ-агентов одним статическим классическим ключом (уязвимым к алгоритму Шора) или монокультурой одной решётки, **`spade.cert`** (`13`-й WASM32 / `18`-й аудированный контракт) объединяет чистый C++20 **`ML-KEM-768/1024`**, **`X-Wing`**, **`ML-DSA-65/87`**, чистый **`SHA-256` `WOTS+`** (`w = 16, n = 32, len = 67`) и аппаратный `P-256` в ротируемое кольцо `2..5` ключей (`initring`, `rotatering`, `verifyring`, `emergfreeze`) от $k \ge 2$ долей `QCicada` через `SHAKE-256` каждые `5` действий / `300 с`, с монотонным сжиганием `wots_next_index`, `142 B` суб-сертификатами `bindworkload`, отзывом `< 1.0 с` (`quarantine`/`emergfreeze`) и `100%` Victim-First `slashca`.

---

## 4. Мультичейн-рельсы агентов, постквантовые кольца и безключевое подписание

| Уровень | Компонент | Принудительное ограничение |
| :--- | :--- | :--- |
| **Локальный прокси политик** | `sp8de_mcp_proxy` (`:7860`) | Проверка Loopback + Bearer + `Host`/`Origin`; потолок `uint256` на `approve`; блокировка `0xa22cb465` и `0x87517c45`; заморозка `< 1 мс`. |
| **Ончейн-политика SP8DE** | `spade.guard` (`agentguard.wasm`) | Нонсы `SP8DE_INTENT_V1`, битовая маска сетей (`0x01..0x08`), лимиты на tx/24ч, белый список Меркла, `pauseagent` за `1.0 с`, восстановление `@owner` за `7 дн.`. |
| **Постквантовые кольца и PKI** | `spade.cert` (`spade_cert.wasm`, `63,710 B`) + `/pqc` | Кольца `2..5` ключей (`ML-DSA-65/87 + WOTS+ + P-256`, `SP8DE_QRATCHET_V1` + `k >= 2` `QCicada` XOR), KEM `X-Wing`/`ML-KEM-1024`, монотонный `wots_next_index`, `emergfreeze` за `1.0 с`, `100%` Victim-First `slashca`. |
| **Ethereum / EVM** | `Sp8deQuantumSmartAccount.sol` | `ERC-4337 v0.7` с двойной проверкой `EIP-7951` P-256 (`0x0100`) + `EIP-2537` `BLS12-381` (`0x000b..0x0011`) + холодный выход через `30 дн.`. |
| **Bitcoin и Litecoin** | `spade.l1g` / `spade.frost` (`l1guardian.wasm`) | `BIP-341` Taproot (`BIP-327` `MuSig2` $\nu=2$ + `RFC 9591` `FROST`) + выход `OP_CSV` (`4,320` BTC / `17,280` LTC) + слэшинг `BIP-340` (`35 дн.` анбонд). |
| **Атомарные свопы** | `spade.htlc` (`sp8de_htlc.wasm`) + `Sp8deAtomicSwap.sol` | SHA-256 HTLC и `33 B` адаптор-свопы Шнорра ($t \cdot G == T$) при неизменяемой комиссии **`protocol_fee_bps == 0`**. |
| **Управление** | `spade.gov` + `esrSigningRequest.ts` | Генерация неподписанных ссылок `EEP-7 v2` (`esr://`), подписываемых локально в `Quantra Hub`, Greymass Anchor или Ledger. |

---

## 5. Сетевые узлы, `sp8de` CLI `v2.3.0`, `17` канонических навыков и MCP-хаб

### 5.1 Публичные эндпоинты тестнета Savanna
- **`chain_id`:** `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`
- **HTTP RPC (`/v1/chain/*`):** `https://rpc.testnet.sp8de.com` · **P2P:** `p2p.testnet.sp8de.com:9876` · **WS:** `wss://ws.testnet.sp8de.com/ws/paradice`
- **Порталы:** `https://explorer.testnet.sp8de.com` · `https://faucet.testnet.sp8de.com` · `https://devreg.testnet.sp8de.com` · `https://app.testnet.sp8de.com` · `https://app.testnet.sp8de.com/pqc` (Консоль PQ Ratchet и `spade.cert`)
- **Индексы для LLM:** `https://sp8de.com/llms.txt` · `https://sp8de.com/llms-full.txt` · `https://qrng.xyz/llms.txt` · `https://qrng.xyz/llms-full.txt`

### 5.2 Единый `sp8de` CLI (`v2.3.0`), `SP8DE Studio v0.8.0` и каталог из `17` навыков `AgentSkills` (+ `sp8de-create-game`)

| # | Идентификатор навыка (`Skill Slug`) | Назначение | Обязательная команда проверки |
| :-: | :--- | :--- | :--- |
| 1 | `sp8de-community-onboarding` | Онбординг участника, миграция `1:1` в `SPAX` и защита 3 ключей | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 2 | `sp8de-protocol-and-math-explainer` | Тьютор по архитектуре v5.3, **La Fortuna**, **Paradice** и уравнениям | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 3 | `sp8de-preflight-doctor` | Безопасный аудит ОС, CPU, RAM, NTP, USB/COM6 и портов | `./sp8de doctor --json` |
| 4 | `sp8de-deploy-observer` | Безключевой RPC/SHiP узел наблюдения Savanna + демон `P0` | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 5 | `sp8de-deploy-validator` | Валидатор и финализатор `1.0 с` `BLS12-381` | `python agent_skills/scripts/sp8de_deploy_verify.py --role savanna_validator --json` |
| 6 | `sp8de-deploy-generator` | Фотонный генератор `QCicada` (`reggenhw2`) и страж FROST | `python agent_skills/scripts/sp8de_deploy_verify.py --role generator --json` |
| 7 | `sp8de-deploy-testnet-cluster` | Развёртывание кластера из 3 BP Savanna + Caddy Auto-TLS | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 8 | `sp8de-connect-ai-agent-wallet` | Мост `:7852` + MCP-прокси `:7860` + учение стоп-крана `pauseagent` | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 9 | `sp8de-ops-troubleshoot-and-upgrade` | Выход из карантина, устранение отставания LIB и обновление узлов | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 10 | `sp8de-qcicada-wait-and-test` | Ожидание подключения USB-стика и тест `0x51` + SP 800-90B без записи в OTP | `python scripts/qcicada_usb_wait_and_verify.py --verify-device --expect-has-key --json` |
| 11 | `sp8de-qcicada-fleet-key-audit` | Пакетный аудит парка стиков `QCicada` и сборка дерева Меркла `Batch-A` | `python scripts/qcicada_usb_wait_and_verify.py --scan-all --expect-all-keyed --json` |
| 12 | `sp8de-create-custom-game` (`+ sp8de-create-game`) | Генерация и 100k-аудит честных C++17 игр **Paradice** / **La Fortuna** (`Modes 0..3`, Келли, `@spade.play`) | `./sp8de game audit --self-test --json` |
| 13 | `sp8de-build-wasm-and-abi` | Детерминированная компиляция Zig `wasm32-freestanding` (`0` WASI, `0` float) и ABI | `python3 scripts/build_contracts_wasm32_zig.py` |
| 14 | `sp8de-run-security-audit` | Статический аудит `18` контрактов (`13` WASM32 вкл. `spade.cert` + `5` EVM) + `250,000` раундов фаззинга (`C-07: OPEN — NOT YET COMPLETED`) | `./sp8de contracts audit --json` |
| 15 | `sp8de-manage-entropy-pools` | Настройка пулов **La Fortuna** `EntropyPoolMode = 0..3` и `82 B` обязательств `G-UNLINK` | `./sp8de verify --quick --json` |
| 16 | `sp8de-governance-and-esr` | Сборка неподписанных пакетов `EEP-7 v2` (`esr://`), бюллетеней и `authsession` | `./sp8de esr transfer --from ............1 --to paradice.app --quantity "10.0000 SPX" --json` |
| 17 | `sp8de-studio-and-course-tutor` | Интерактивная среда **SP8DE Studio `v0.8.0`** (`sp8de-agent-0.8.0.vsix`) и **Курс (эпизоды 1–7)** | `./sp8de studio status --json` |

---

## 6. Схема публичной документации GitHub (`PUBLIC_GITHUB_DOCS_SCHEMA.json`)

Все публикуемые в GitHub тома Белой книги и Yellow Paper (`EN`, `RU`, `DE`), навыки `SKILL.md` и математический RAG-корпус из `18` тем подчиняются детерминированной схеме JSON Schema Draft 2020-12 в `agent_skills/PUBLIC_GITHUB_DOCS_SCHEMA.json`:
- **Манифест автосинхронизации (`agent_skills/github_bundle_manifest.json`):** Требует `declarative_only == true`; разрешены исключительно пути `.md`, `.mdc` и `.json` внутри `agent_skills/` и `White paper V5/` (исполняемые скрипты `.sh`, `.ps1`, `.py`, `.js` блокируются по принципу fail-closed).
- **Корпус знаний (`agent_skills/knowledge/sp8de_copilot_corpus.json`):** Содержит `18` выверенных математических и архитектурных записей (`plain_english`, `math_deep_dive`, `formulas`, `contracts_and_tables`), синхронно используемых расширением VS Code `sp8de-agent-0.8.0.vsix`, MCP-сервером `sp8de_agent_hub_mcp.py` и HTTP-шлюзом `/api/agent/knowledge`.

| Целевая ИИ-среда | Путь в репозитории GitHub | Команда подключения / синхронизации |
| :--- | :--- | :--- |
| **VS Code / Antigravity IDE (`Studio v0.8.0`)** | `agent_skills/github_bundle_manifest.json` | Автосинхронизация HTTPS в расширении `sp8de-agent-0.8.0.vsix` |
| **Google Antigravity (`AGY`)** | `agent_skills/adapters/antigravity/sp8de/` | `python agent_skills/scripts/sp8de_sync_skills.py --sync --target antigravity` |
| **Anthropic Claude Code** | `agent_skills/adapters/claude_code/` | `claude mcp add sp8de -- python agent_skills/mcp/sp8de_agent_hub_mcp.py --stdio` |
| **Cursor / Windsurf / Codex** | `agent_skills/adapters/cursor/` и `AGENTS.md` | `python agent_skills/scripts/sp8de_sync_skills.py --sync --target cursor` |
| **Devin** | `agent_skills/adapters/devin/*.devin.md` | `python agent_skills/scripts/sp8de_sync_skills.py --sync --target devin` |
| **ChatGPT / OpenAI Actions** | `agent_skills/adapters/chatgpt/openapi_sp8de_actions.json` | Импорт схемы OpenAPI `3.1.0` (`GET /api/agent/{knowledge,status,taproot,wallet,esr,skills}`) |
| **Поисковые и LLM-краулеры** | `/llms.txt` · `/llms-full.txt` · `/whitepaper/*.html` | Стандартный обход HTTPS со сверкой `SHA-256` по `whitepaper_manifest.json` |
