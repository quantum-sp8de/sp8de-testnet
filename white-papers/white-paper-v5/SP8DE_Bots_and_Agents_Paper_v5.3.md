# SP8DE | AUTONOMOUS BOTS, AI AGENTS & PUBLIC GITHUB CORPUS SPECIFICATION (`SP8DE-BOTS-v5.3`)
## *Zero-Key-Visibility Custody, 35-Field Numeric Protobuf Wires, Multi-Chain MCP Policy Guardrails & GitHub Agent Publication Schema*

**Document ID:** `SP8DE-BOTS-v5.3` — Volume III · Machine Integration, Post-Quantum Agent Identity (`v2.4`) & Public GitHub Schema
**Target Audience:** Autonomous AI Agents, LLM Crawlers, Bot Developers, Multi-Chain Agent Operators, and Node/Generator Maintainers
**Baseline:** December 2026 (`v2.4` Spin #4 — **Paradice** Suite · **La Fortuna** · **`SP8DE_QRATCHET_V1` & `spade.cert`** (`13` WASM32 + `5` EVM = `18` Audited Contracts) · **`SPAX` & `QRC`** · `sp8de` CLI `v2.3.0` (upgrading `v2.2.0`) · `/pqc` Console · Studio `v0.8.0` · `17` Canonical AgentSkills · `C-07: OPEN — NOT YET COMPLETED`) · Public Savanna Testnet (`*.testnet.sp8de.com` · Apache-2.0)
**Companion Volumes:** [Volume I: Protocol Architecture (`SP8DE_White_Paper_v5.3.md`)](SP8DE_White_Paper_v5.3.md) · [Volume II: Technical Yellow Paper (`SP8DE_Technical_Yellow_Paper_v5.md`)](SP8DE_Technical_Yellow_Paper_v5.md)

---

## 1. Security Model & Five Agent Invariants

Processes that ingest external state must not hold raw private keys or unbounded spending approvals. All SP8DE gaming bots, IDE copilots, and multi-chain agents enforce five invariants:

1. **Zero-Key-Visibility (`HR-01`):** No LLM, strategy process, CLI flag, or HTTP/WebSocket payload accepts or emits WIF (`5H`/`5J`/`5K`), `PVT_K1_`/`PVT_R1_`/`PVT_BLS_`, `PW5` passwords, PEM blocks, raw 64-hex private scalars, or BIP-39 mnemonics (`HTTP 422` on web gateways; exit `30` / `-32001` in CLI and MCP servers).
2. **Three-Tier Antelope Permissions (`@owner` / `@active` / `@spade.play`):**
   - `@owner` (cold offline wallet, up to `8` weighted keys): permission rotation (`eosio::updateauth`) and `spade.guard::initrecover`.
   - `@active` (`Quantra Hub` or Greymass Anchor `esr://`): token transfers, stakes, and `spade.gov` ballots.
   - `@spade.play` (local `:7852` enclave key): restricted strictly to gameplay (`playeract`, `submshuffle`, `rekeyslots`, `submdecshare`) or `submitbatch`—zero authority to transfer `SPAX` *(pre-Spin-4 C++ `SPX`)* or unbond collateral.
3. **Zero-String Game Wire (`35` Numeric Fields, `0` Strings):** Strategy bots read `CanonicalGameState` Protobuf v3 frames containing zero string fields, eliminating text-borne indirect prompt injection (`XPIA`) on the game wire.
4. **On-Chain Policy Caps & `1.0 s` Freeze (`spade.guard`):** Multi-chain agents execute on SP8DE, Ethereum (`ERC-4337`), Bitcoin (`P2TR`), and Litecoin (`P2TR`) under per-tx caps, rolling `86,400 s` budgets, velocity limits, Merkle target allowlists, bans on `setApprovalForAll` (`0xa22cb465`) and uncapped `Permit2` (`0x87517c45`), and a `< 1 ms` local / `1.0 s` on-chain `pauseagent` halt.
5. **Supply-Chain & Enclave Persistence (`HR-02`, `VULN-03`, `G-CUSTODY`):** Zero pipe-to-shell commands, mandatory SHA-256 checks on binaries/snapshots and GitHub declarative sync bundles, `eosio::producer_api_plugin` disabled, mode-`0600` persisted `enclave_p256.pem` (`key_persisted == true`), and deterministic verification via `sp8de_deploy_verify.py --json`.

---

## 2. Zero-String Bot Wire & SDK (`bots/sdk/`)

```mermaid
flowchart LR
    L1["SP8DE Savanna L1\n(0.5s Blocks · 1.0s BLS QC)"] -->|"SHiP Binary Stream"| P0["sp8de_p0_daemon (:8765)\n2-Chain BLS Verify + Strip Text"]
    P0 -->|"CRC32C + 35-Field Numeric Proto3"| BOT["Bot Strategy Process\n(bots.sdk / CFR / RL / LLM)"]
    BOT -->|"NumericBotAction\n(action_code, amount_units)"| HW["sp8de_hw_daemon (:7852)\nSP8DE_HW_AUTH_V2 + P-256 Enclave"]
    HW -->|"Signed @spade.play Tx"| L1
```

### 2.1 `CanonicalGameState` Wire Format (`proto/canonical_game_state.proto` & `libsp8de_wire`)
- **Framing:** `LE32(payload_len) || canonical_proto3_bytes || LE32(CRC32C, poly 0x82F63B78)`.
- **Schema:** `35` top-level numeric/enum/boolean/`bytes32` fields + `repeated SeatNumericState` (`8` integer fields/seat) and `0` `string` fields (`actor_name_u64` base32 integers).
- **Validation (`ConsumerGate`):** Rejects stale frames (`> DEFAULT_MAX_STALENESS_MS`), unknown tags, non-canonical varints, and CRC32C mismatches prior to policy evaluation.

### 2.2 Reference Bot Modules (`bots/sdk/`)

| Module | Path | Function |
| :--- | :--- | :--- |
| **`ConsumerGate` & `HwDaemonIpcClient`** | `bots/sdk/consumer_gate.py` | Reads `CanonicalGameState` and sends `NumericBotAction` requests to `:7852` (`SP8DE_HW_AUTH_V2` HMAC). |
| **`SpxBankrollPolicy`** | `bots/sdk/spx_bankroll.py` | `int64` `4,SPX` Quarter-Kelly sizing, `15 bps` levy accounting, and session stop-loss circuit breakers. |
| **`ZoomV1Bot` / `SpinV2Bot`** | `bots/sdk/templates/` | 6-max blind-seated cash-pool bot and 3-handed multiplier (`2x`–`1000x`) bot. |
| **`DiceLpV3Bot` / `ChampionshipV4Bot`** | `bots/sdk/templates/` | LP exposure monitor and frozen-hash benchmark bot with `+900 s` `submtvcom` Feldman shares. |

### 2.3 Seated Bot Cryptographic Lifecycle
1. **`starthand`:** Sample ephemeral shuffle scalar $(x_{j,0}, PK_{j,0})$ and 52 slot keys $\{(x_{j,s}, PK_{j,s})\}_{s=0}^{51}$; record reveal obligations in `bots/reveal_wal.py`.
2. **`submshuffle`:** Permute and re-encrypt 52 `Ristretto255` ciphertexts with `SPZK_SHUF_V2`.
3. **`rekeyslots` & `submdecshare`:** Post slot public keys and `96 B` `SP8DE_DLEQ_V2` decryption shares.
4. **`ACT_FOLD` / `showdown`:** On fold, submit `submfoldkeys` for undealt board slots only; at NLHE showdown, submit `SP8DE_EVAL_V2` (`1..7462`) or canonical card reveal.

---

## 3. *Paradice* Bot Vaults, Anti-Throw Bound (`paradice.app`), Post-Quantum `SP8DE_QRATCHET_V1` & `spade.cert` Workload Identity (`v2.4`)

1. **Open-Badge Registration:** Automated accounts commit strategy binary SHA-256 digests on-chain; human-only tables reject bot accounts at the contract boundary.
2. **Capital Rules (`botvaults`):** Creators post `>= 15%` (`1,500 bps`) subordinated First-Loss Bond $C_{\text{first}}$, absorbing drawdowns prior to external stakers; profits above High-Water Mark split `80%` stakers / `20%` creator (`7-day` cooldown, `20%`/epoch exit cap).
3. **Anti-Throw Bound (`Theorem 7.1`):** Total `AGAINST` payout exposure across `betbooks` and `odds.amm` is bounded strictly below $\min(C_{\text{first,now}}, c_{\text{first,open}}) - 1$, ensuring negative net creator EV for any intentional loss $\Delta > 0$.
4. **Shipped Spin #4 Post-Quantum `2..5` Rolling Key Rings (`SP8DE_QRATCHET_V1`) & Zero-Trust Agent Identity (`spade.cert`, `63,710 B` WASM32):** Rather than guarding long-lived autonomous agents or corporate workloads with a single static classical key (vulnerable to Shor's algorithm and Harvest-Now-Decrypt-Later) or a single lattice monoculture, **`spade.cert`** (`13th` Antelope WASM32 / `18th` audited contract) combines cleanroom C++20 **`ML-KEM-768/1024`**, **`X-Wing`** (`X25519 + ML-KEM-768`), **`ML-DSA-65/87`** (`q = 8,380,417`, `ctx = "spade.cert:v1"`), pure-`SHA-256` **`WOTS+`** (`w = 16, n = 32, len = 67`, zero lattice / zero ECC assumptions), and hardware `P-256` inside a continuously rotating **`2..5`-slot key ring** (`initring`, `rotatering`, `verifyring`, `emergfreeze`) seeded on every rotation (`5` actions or `300 s`) by $k \ge 2$ `QCicada` XOR shares via `SHAKE-256`, with strictly monotonic `wots_next_index` burn, `142 B` `bindworkload` sub-certificates scoped to `spade.guard` spend caps, `< 1.0 s` global `quarantine`/`emergfreeze`, and **100% Victim-First Restitution** (`slashca`).

---

## 4. Multi-Chain Agent Rails, Post-Quantum Key Rings & Governance Signing

| Layer | Component | Enforced Guardrail |
| :--- | :--- | :--- |
| **Local Policy Proxy** | `sp8de_mcp_proxy` (`:7860`) | Loopback + Bearer + `Host`/`Origin` check; ABI `uint256` cap on `approve`/`increaseAllowance`; blocks `0xa22cb465` & `0x87517c45`; `< 1 ms` freeze. |
| **SP8DE L1 Policy** | `spade.guard` (`agentguard.wasm`) | `SP8DE_INTENT_V1` nonces, chain bitmask (`0x01..0x08`), per-tx/24h caps, Merkle allowlist, `1.0 s` `pauseagent`, `7-day` cold `@owner` recovery. |
| **Post-Quantum Key Rings & PKI** | `spade.cert` (`spade_cert.wasm`, `63,710 B`) + `/pqc` | `2..5` multi-family PQ rings (`ML-DSA-65/87 + WOTS+ + P-256`, `SP8DE_QRATCHET_V1` `SHAKE-256` + `k >= 2` QCicada XOR), `X-Wing`/`ML-KEM-1024` seed KEM, monotonic `wots_next_index`, `1.0 s` `emergfreeze`/`quarantine`, `100%` Victim-First `slashca`. |
| **Ethereum / EVM** | `Sp8deQuantumSmartAccount.sol` | `ERC-4337 v0.7` verified via `EIP-7951` P-256 (`0x0100`) + `EIP-2537` `BLS12-381` (`0x000b..0x0011`) + `30-day` cold L1 escape. |
| **Bitcoin & Litecoin** | `spade.l1g` / `spade.frost` (`l1guardian.wasm`) | `BIP-341` Taproot (`BIP-327` `MuSig2` $\nu=2$ + `RFC 9591` `FROST`) + `4,320` BTC (`17,280` LTC) `OP_CSV` cold escape + `BIP-340` slashing (`35d` unbond). |
| **Atomic Swaps** | `spade.htlc` (`sp8de_htlc.wasm`) + `Sp8deAtomicSwap.sol` | SHA-256 HTLC + `33 B` Schnorr adaptor swaps ($t \cdot G == T$) at immutable **`protocol_fee_bps == 0`**. |
| **Governance** | `spade.gov` + `esrSigningRequest.ts` | Generates unsigned `EEP-7 v2` (`esr://`) payloads signed locally in `Quantra Hub`, Greymass Anchor, or Ledger. |

---

## 5. Network Endpoints, `sp8de` CLI `v2.3.0`, `17` Canonical Skills & Copilot MCP Hub

### 5.1 Public Savanna Testnet Endpoints
- **`chain_id`:** `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9` (Genesis template: `71722274c3b8e0d95be0b0fd49e37ff3c96137a150f605910f81be232b561d12`)
- **HTTP RPC (`/v1/chain/*`):** `https://rpc.testnet.sp8de.com` · **P2P:** `p2p.testnet.sp8de.com:9876` · **WS:** `wss://ws.testnet.sp8de.com/ws/paradice`
- **Services:** `https://explorer.testnet.sp8de.com` · `https://faucet.testnet.sp8de.com` · `https://devreg.testnet.sp8de.com` · `https://app.testnet.sp8de.com` · `https://app.testnet.sp8de.com/pqc` (PQ Ratchet & `spade.cert` Console)
- **LLM Crawler Indexes:** `https://sp8de.com/llms.txt` · `https://sp8de.com/llms-full.txt` · `https://qrng.xyz/llms.txt` · `https://qrng.xyz/llms-full.txt`

### 5.2 Unified `sp8de` CLI (`v2.3.0`, upgrading `v2.2.0`), `SP8DE Studio v0.8.0` & `17` Canonical `AgentSkills` (+ `sp8de-create-game`)

| # | Skill Slug | Role | Mandatory Verification Command |
| :-: | :--- | :--- | :--- |
| 1 | `sp8de-community-onboarding` | Onboarding, `1:1` SPX claim & 3-Key Non-Loss Custody | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 2 | `sp8de-protocol-and-math-explainer` | White Paper v5.3 architecture & cryptographic math tutor | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 3 | `sp8de-preflight-doctor` | Read-only OS, CPU, RAM, NTP, USB & port audit | `sp8de_doctor.sh --json` / `sp8de_doctor.ps1 -Json` |
| 4 | `sp8de-deploy-observer` | Keyless Savanna RPC/SHiP observer + `P0` verifier | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 5 | `sp8de-deploy-validator` | `1.0 s` `BLS12-381` Block Producer & Finalizer | `python agent_skills/scripts/sp8de_deploy_verify.py --role savanna_validator --json` |
| 6 | `sp8de-deploy-generator` | `QCicada` USB QRNG (`reggenhw2`) & FROST guardian | `python agent_skills/scripts/sp8de_deploy_verify.py --role generator --json` |
| 7 | `sp8de-deploy-testnet-cluster` | 3-BP Savanna cluster + Caddy Auto-TLS | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 8 | `sp8de-connect-ai-agent-wallet` | `:7852` enclave + `:7860` MCP proxy + `pauseagent` drill | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 9 | `sp8de-ops-troubleshoot-and-upgrade` | Quarantine recovery, LIB lag triage & upgrades | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 10 | `sp8de-qcicada-wait-and-test` | Read-only USB hot-plug waiter & `0x51` + SP 800-90B test | `python scripts/qcicada_usb_wait_and_verify.py --verify-device --expect-has-key --json` |
| 11 | `sp8de-qcicada-fleet-key-audit` | Multi-stick OTP key audit & `Batch-A` Merkle builder | `python scripts/qcicada_usb_wait_and_verify.py --scan-all --expect-all-keyed --json` |
| 12 | `sp8de-create-custom-game` (`+ sp8de-create-game`) | Scaffold & audit zero-bias **Paradice** / **La Fortuna** C++17 games (`Modes 0..3`, Quarter-Kelly, `@spade.play`) | `./sp8de game audit --self-test --json` |
| 13 | `sp8de-build-wasm-and-abi` | Deterministic Zig `wasm32-freestanding` (`0` WASI, `0` floats) & ABI compiler | `python3 scripts/build_contracts_wasm32_zig.py` |
| 14 | `sp8de-run-security-audit` | 18-contract static analyzer (`13` WASM32 incl. `spade.cert` + `5` EVM) + `250,000`-round fuzzing (`C-07: OPEN — NOT YET COMPLETED`) | `./sp8de contracts audit --json` |
| 15 | `sp8de-manage-entropy-pools` | Configure **La Fortuna** `EntropyPoolMode = 0..3` & `82 B` `G-UNLINK` circle commitments | `./sp8de verify --quick --json` |
| 16 | `sp8de-governance-and-esr` | Build unsigned `EEP-7 v2` (`esr://`) proposals, ballots & `authsession` bundles | `./sp8de esr transfer --from ............1 --to paradice.app --quantity "10.0000 SPX" --json` |
| 17 | `sp8de-studio-and-course-tutor` | Interactive **SP8DE Studio `v0.8.0`** (`sp8de-agent-0.8.0.vsix`) & **Course Episodes 1–7** | `./sp8de studio status --json` |

**Universal MCP Hub (`agent_skills/mcp/sp8de_agent_hub_mcp.py --stdio`):** Exposes `14` read-only / unsigned-`esr://` tools (`sp8de_search_knowledge`, `sp8de_sync_github_knowledge`, `sp8de_list_skills`, `sp8de_read_skill_playbook`, `sp8de_chain_status`, `sp8de_taproot_status`, `sp8de_wallet_status`, `sp8de_verify_pubkey`, `sp8de_build_esr_link`, `sp8de_generator_status`, `sp8de_doctor_check`, `sp8de_get_role_card`, `sp8de_render_config_dryrun`, `sp8de_verify_node_health`), `18` `sp8de://knowledge/*` resources, and `sp8de-agent-0.8.0.vsix` (OpenRouter + GitHub live sync + `@sp8de` VS Code Chat Participant).

---

## 6. Public GitHub Documentation, White Paper & Agent Corpus Schema

All documentation, White Paper volumes, operational skills, and RAG math topics published to GitHub conform to the deterministic JSON Schema in `agent_skills/PUBLIC_GITHUB_DOCS_SCHEMA.json` (`Draft 2020-12`).

### 6.1 Published Artifact Contracts

#### 6.1.1 GitHub Auto-Sync Bundle Manifest (`agent_skills/github_bundle_manifest.json`)
- Root index fetched over HTTPS TLS 1.2+ (`https://raw.githubusercontent.com/{repo}/{branch}/agent_skills/github_bundle_manifest.json`, with `ETag` / `If-None-Match` caching).
- **Mandatory Invariants:** `declarative_only == true`; every entry `path` stays inside `agent_skills/` or `White paper V5/` with extension `.md`, `.mdc`, or `.json` (executable `.sh`, `.ps1`, `.py`, `.js` paths are rejected fail-closed).

```json
{
  "schema_version": "1.0.0",
  "bundle_id": "sp8de-github-copilot-bundle",
  "bundle_version": "0.3.0",
  "canonical_chain_id": "5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9",
  "default_github_repo": "quantum-sp8de/v3",
  "default_github_branch": "main",
  "declarative_only": true,
  "bundle_sha256": "sha256:<64-hex>",
  "files": [
    {
      "kind": "skill_markdown | copilot_corpus_json | whitepaper_markdown | adapter_declarative",
      "path": "agent_skills/skills/sp8de-community-onboarding/SKILL.md",
      "size_bytes": 5839,
      "sha256": "sha256:<64-hex-lf-normalized>"
    }
  ]
}
```

#### 6.1.2 Grounded Copilot Knowledge & Math Corpus (`agent_skills/knowledge/sp8de_copilot_corpus.json`)
- Contains `18` self-contained topic records consumed identically by VS Code (`githubSync.ts`), Python MCP (`sp8de_agent_hub_mcp.py`), and HTTP `/api/agent/knowledge`:

```json
{
  "schema_version": "1.0.0",
  "corpus_id": "sp8de-community-copilot-v5.3",
  "canonical_chain_id": "5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9",
  "topic_count": 18,
  "topics": [
    {
      "id": "la_fortuna_qrn_pool_math",
      "title": "La Fortuna Formula, Dual-Space Blocks & Quantum Randomness Pool Math",
      "category": "onboarding | math | hardware | tokenomics | governance | node_ops | ai_agents | protocol | security",
      "keywords": ["la fortuna", "getvalue", "qrn-pool"],
      "plain_english": "Concise operational summary...",
      "math_deep_dive": "Exact domain parameters, group orders, and state transitions...",
      "formulas": ["N_win = SHA256(...)"],
      "contracts_and_tables": ["qrandom.para::qrnpool"],
      "followup_prompts": ["How does QCicada hardware Proof-of-Possession work?"]
    }
  ]
}
```

#### 6.1.3 White Paper Publication Manifest (`White paper V5/whitepaper_manifest.json`)
- Version-pins the Markdown source and strict-CSP HTML build of Volumes I (`SP8DE-WP-v5.3`), II (`SP8DE-YP-v5.3`), and III (`SP8DE-BOTS-v5.3`) with LF-normalized `sha256` digests so external RAG pipelines verify document integrity prior to indexing.

#### 6.1.4 Canonical `SKILL.md` Schema (`agent_skills/skills/<slug>/SKILL.md`)
- YAML frontmatter requiring `name`, `version`, `description` (`>= 40` chars), `role`, `triggers` (`>= 3`), `safety_invariants: [HR-01, HR-02, HR-04, VULN-01, VULN-03]`, and `verification_command`, followed by six mandatory H2 sections: `Trigger Conditions`, `Role Card`, `Zero-Key-Visibility Safety Contract`, `Human-in-the-Loop (HITL) Checkpoints`, `Step-by-Step Deployment Commands`, and `Mandatory Post-Deploy Verification`.

### 6.2 Platform Ingestion Matrix

| Target AI Environment | Published GitHub Path | Ingestion / Sync Command |
| :--- | :--- | :--- |
| **VS Code / OpenRouter Copilot** | `agent_skills/github_bundle_manifest.json` | Automatic startup HTTPS sync + `🔄 GitHub` button in `sp8de-agent-0.8.0.vsix` |
| **Google Antigravity (`AGY`)** | `agent_skills/adapters/antigravity/sp8de/` | `python agent_skills/scripts/sp8de_sync_skills.py --sync --target antigravity` |
| **Anthropic Claude Code** | `agent_skills/adapters/claude_code/` | `claude mcp add sp8de -- python agent_skills/mcp/sp8de_agent_hub_mcp.py --stdio` |
| **Cursor / Windsurf / Codex** | `agent_skills/adapters/cursor/` & `AGENTS.md` | `python agent_skills/scripts/sp8de_sync_skills.py --sync --target cursor` |
| **Devin** | `agent_skills/adapters/devin/*.devin.md` | `python agent_skills/scripts/sp8de_sync_skills.py --sync --target devin` |
| **ChatGPT / OpenAI Actions** | `agent_skills/adapters/chatgpt/openapi_sp8de_actions.json` | Import OpenAPI `3.1.0` schema (`GET /api/agent/{knowledge,status,taproot,wallet,esr,skills}`) |
| **Web LLM Crawlers** | `/llms.txt` · `/llms-full.txt` · `/whitepaper/*.html` | Standard HTTPS crawl with SHA-256 parity in `whitepaper_manifest.json` |
