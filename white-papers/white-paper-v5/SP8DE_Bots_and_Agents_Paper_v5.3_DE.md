# SP8DE | AUTONOME BOTS, KI-AGENTEN & ÖFFENTLICHES GITHUB-KORPUSSCHEMA (`SP8DE-BOTS-v5.3-DE`)
## *Zero-Key-Visibility-Verwahrung, 35-Feld-Numerisches Protobuf-Protokoll, Multi-Chain-MCP-Leitplanken & GitHub-Agenten-Publikationsschema*

**Dokument-ID:** `SP8DE-BOTS-v5.3-DE` — Band III · Maschinenintegration, Post-Quanten-Agentenidentität (`v2.4`) & Öffentliches GitHub-Schema  
**Zielgruppe:** Autonome KI-Agenten, LLM-Crawler, Bot-Entwickler, Multi-Chain-Agenten-Betreiber und Node-/Generator-Betreuer  
**Baseline:** Dezember 2026 (`v2.4` Spin #4 — **Paradice**-Suite · **La Fortuna** · **`SP8DE_QRATCHET_V1` & `spade.cert`** (`13` WASM32 + `5` EVM = `18` Verträge) · **`SPAX` & `QRC`** · `sp8de`-CLI `v2.3.0` · `/pqc`-Konsole · Studio `v0.8.0` · `17` Kanonische AgentSkills · `C-07: OPEN — NOT YET COMPLETED`) · Öffentliches Savanna-Testnet (`*.testnet.sp8de.com` · Apache-2.0)  
**Begleitbände:** [Band I: Protokollarchitektur (`SP8DE_White_Paper_v5.3_DE.md`)](SP8DE_White_Paper_v5.3_DE.md) · [Band II: Technisches Yellow Paper (`SP8DE_Technical_Yellow_Paper_v5.3_DE.md`)](SP8DE_Technical_Yellow_Paper_v5.3_DE.md)

---

## 1. Sicherheitsmodell & Fünf Agenten-Invarianten

Prozesse, die externe Zustände verarbeiten, dürfen weder rohe private Schlüssel noch unbegrenzte Ausgabevollmachten halten. Alle SP8DE-Spielbots, IDE-Copilots und Multi-Chain-Agenten erzwingen fünf Invarianten:

1. **Zero-Key-Visibility (`HR-01`):** Kein LLM, Strategieprozess, CLI-Parameter oder HTTP/WebSocket-Payload akzeptiert oder gibt WIF (`5H`/`5J`/`5K`), `PVT_K1_`/`PVT_R1_`/`PVT_BLS_`, `PW5`-Passwörter, PEM-Blöcke, rohe 64-Hex-Skalare oder BIP-39-Mnemoniken aus (`HTTP 422` auf Web-Gateways; Exit `30` / `-32001` in CLI und MCP-Servern).
2. **Dreistufige Antelope-Berechtigungen (`@owner` / `@active` / `@spade.play`):**
   - `@owner` (kalte Offline-Wallet, bis zu `8` gewichtete Schlüssel): Berechtigungsrotation (`eosio::updateauth`) und `spade.guard::initrecover`.
   - `@active` (`Quantra Hub` oder Greymass Anchor `esr://`): Token-Transfers, Staking und `spade.gov`-Abstimmungen.
   - `@spade.play` (lokaler `:7852`-Enklavenschlüssel): strikt beschränkt auf Spielzüge (`playeract`, `submshuffle`, `rekeyslots`, `submdecshare`) oder `submitbatch` — null Vollmacht zum Übertragen von `SPAX` *(Pre-Spin-4 C++ `SPX`)* oder Lösen von Sicherheiten.
3. **Zero-String Spielleitung (`35` numerische Felder, `0` Strings):** Strategie-Bots lesen `CanonicalGameState`-Protobuf-v3-Frames mit exakt `0` Textfeldern, wodurch textbasierte indirekte Prompt-Injection (`XPIA`) auf der Spielleitung unmöglich wird.
4. **On-Chain Ausgaben-Limits & `1,0 s` Stopp (`spade.guard`):** Multi-Chain-Agenten agieren auf SP8DE, Ethereum (`ERC-4337`), Bitcoin (`P2TR`) und Litecoin (`P2TR`) innerhalb von Pro-Transaktions-Obergrenzen, rollenden `86.400-s`-Budgets, Geschwindigkeitslimits, Merkle-Ziel-Allowlists, Verboten von `setApprovalForAll` (`0xa22cb465`) sowie ungedeckeltem `Permit2` (`0x87517c45`) und einem globalen `< 1 ms` lokalen / `1,0 s` On-Chain-Not-Aus (`pauseagent`).
5. **Lieferketten- & Enklavenpersistenz (`HR-02`, `VULN-03`, `G-CUSTODY`):** Verbot von Pipe-to-Shell-Kommandos, zwingende SHA-256-Prüfungen für Binärdateien/Snapshots und deklarative GitHub-Sync-Pakete, `eosio::producer_api_plugin` dauerhaft deaktiviert, mit Modus `0600` persistierte `enclave_p256.pem` (`key_persisted == true`) sowie deterministische Verifizierung via `sp8de_deploy_verify.py --json`.

---

## 2. Zero-String Bot-Leitung & SDK (`bots/sdk/`)

```mermaid
flowchart LR
    L1["SP8DE Savanna L1\n(0,5s Blöcke · 1,0s BLS QC)"] -->|"SHiP Binär-Stream"| P0["sp8de_p0_daemon (:8765)\n2-Ketten-BLS-Prüfung + Text entfernen"]
    P0 -->|"CRC32C + 35-Feld Num. Proto3"| BOT["Bot-Strategieprozess\n(bots.sdk / CFR / RL / LLM)"]
    BOT -->|"NumericBotAction\n(action_code, amount_units)"| HW["sp8de_hw_daemon (:7852)\nSP8DE_HW_AUTH_V2 + P-256 Enclave"]
    HW -->|"Signierte @spade.play Tx"| L1
```

### 2.1 `CanonicalGameState` Drahtformat (`proto/canonical_game_state.proto` & `libsp8de_wire`)
- **Framing:** `LE32(payload_len) || canonical_proto3_bytes || LE32(CRC32C, poly 0x82F63B78)`.
- **Schema:** `35` numerische/Enum-/Boolean/`bytes32`-Top-Level-Felder + `repeated SeatNumericState` (`8` Integer-Felder pro Sitz) und `0` `string`-Felder (`actor_name_u64` Base32-Integers).
- **Validierung (`ConsumerGate`):** Lehnt veraltete Frames (`> DEFAULT_MAX_STALENESS_MS`), unbekannte Tags, nicht-kanonische Varints und CRC32C-Abweichungen vor der Policy-Auswertung ab.

### 2.2 Referenz-Bot-Module (`bots/sdk/`)

| Modul | Pfad | Funktion |
| :--- | :--- | :--- |
| **`ConsumerGate` & `HwDaemonIpcClient`** | `bots/sdk/consumer_gate.py` | Liest `CanonicalGameState` und sendet `NumericBotAction`-Anfragen an `:7852` (`SP8DE_HW_AUTH_V2` HMAC). |
| **`SpxBankrollPolicy`** | `bots/sdk/spx_bankroll.py` | `int64` `4,SPX` Quarter-Kelly-Bemessung, `15 bps`-Abgabenbuchung und Sitzungs-Stop-Loss-Schutzschalter. |
| **`ZoomV1Bot` / `SpinV2Bot`** | `bots/sdk/templates/` | 6-Max Blind-Seat Cash-Pool-Bot und 3-Handed-Multiplikator-(`2x`–`1000x`)-Bot. |
| **`DiceLpV3Bot` / `ChampionshipV4Bot`** | `bots/sdk/templates/` | LP-Risiko-Monitor und eingefrorener Hash-Benchmark-Bot mit `+900 s` `submtvcom` Feldman-Shares. |

### 2.3 Kryptographischer Lebenszyklus eines platzierten Bots
1. **`starthand`:** Erzeugt flüchtigen Mischskalar $(x_{j,0}, PK_{j,0})$ sowie 52 Slot-Schlüssel $\{(x_{j,s}, PK_{j,s})\}_{s=0}^{51}$; protokolliert Offenlegungspflichten in `bots/reveal_wal.py`.
2. **`submshuffle`:** Permutiert und verschlüsselt 52 `Ristretto255`-Geheimtexte erneut mit `SPZK_SHUF_V2`.
3. **`rekeyslots` & `submdecshare`:** Veröffentlicht Slot-Public-Keys und `96 B` `SP8DE_DLEQ_V2` Entschlüsselungs-Shares.
4. **`ACT_FOLD` / `showdown`:** Bei Fold übermittelt er `submfoldkeys` ausschließlich für unaufgedeckte Board-Slots; beim NLHE-Showdown liefert er `SP8DE_EVAL_V2` (`1..7462`) oder die kanonische Kartenaufdeckung.

---

## 3. *Paradice* Bot Vaults, Anti-Throw-Schranke, Post-Quanten `SP8DE_QRATCHET_V1` & `spade.cert` Workload-Identität (`v2.4`)

1. **Offene Ausweis-Registrierung:** Automatisierte Konten hinterlegen den SHA-256-Digest ihrer Strategie-Binärdatei on-chain; reine Human-Tische weisen Bot-Konten an der Vertragsgrenze ab.
2. **Kapitalregeln (`botvaults`):** Ersteller stellen `>= 15 %` (`1.500 bps`) nachrangiges Erstverlustkapital ($C_{\text{first}}$), das Drawdowns vor externen Stakern auffängt; Gewinne über der High-Water-Mark teilen sich `80 %` Staker / `20 %` Ersteller (`7-Tage` Abkühlzeit, `20 %`/Epoche Ausstiegslimit).
3. **Anti-Throw-Schranke (`Theorem 7.1`):** Die gesamte `AGAINST`-Auszahlungsverpflichtung über `betbooks` und `odds.amm` bleibt strikt kleiner als $\min(C_{\text{first,now}}, c_{\text{first,open}}) - 1$, sodass jeder absichtliche Verlust $\Delta > 0$ einen negativen Nettowert für den Ersteller ergibt.
4. **Ausgelieferte Spin #4 Post-Quanten `2..5` rollende Schlüsselringe (`SP8DE_QRATCHET_V1`) & Zero-Trust Workload-Identität (`spade.cert`, `63.710 B` WASM32):** Statt langlebige KI-Agenten mit einem einzelnen statischen klassischen Schlüssel (anfällig für Shor) oder einer einzelnen Gitter-Monokultur zu schützen, vereint **`spade.cert`** (`13.` Antelope WASM32 / `18.` geprüfter Vertrag) Cleanroom-C++20 **`ML-KEM-768/1024`**, **`X-Wing`**, **`ML-DSA-65/87`**, reines **`SHA-256` `WOTS+`** (`w = 16, n = 32, len = 67`) und Hardware-`P-256` in einem kontinuierlich rotierenden `2..5`-Schlüsselring (`initring`, `rotatering`, `verifyring`, `emergfreeze`) aus $k \ge 2$ `QCicada`-XOR-Anteilen via `SHAKE-256` alle `5` Aktionen / `300 s`, mit monotonem `wots_next_index`-Burn, `142 B` `bindworkload`-Subzertifikaten für `spade.guard`, `< 1,0 s` globalem `quarantine`/`emergfreeze` und `100 %` Opfer-Zuerst `slashca`.

---

## 4. Multi-Chain Agenten-Schienen, Post-Quanten-Ringe & Governance-Signierung

| Ebene | Komponente | Durchgesetzte Leitplanke |
| :--- | :--- | :--- |
| **Lokaler Policy-Proxy** | `sp8de_mcp_proxy` (`:7860`) | Loopback + Bearer + `Host`/`Origin`-Prüfung; ABI-`uint256`-Limit für `approve`/`increaseAllowance`; sperrt `0xa22cb465` & `0x87517c45`; `< 1 ms` Freeze. |
| **SP8DE L1 Policy** | `spade.guard` (`agentguard.wasm`) | `SP8DE_INTENT_V1`-Nonces, Chain-Bitmaske (`0x01..0x08`), Pro-Tx/24h-Limits, Merkle-Allowlist, `1,0 s` `pauseagent`, `7d` Kalt-`@owner`-Rettung. |
| **Post-Quanten-Ringe & PKI** | `spade.cert` (`spade_cert.wasm`, `63.710 B`) + `/pqc` | `2..5` Multi-Familien-PQ-Ringe (`ML-DSA-65/87 + WOTS+ + P-256`, `SP8DE_QRATCHET_V1` + `k >= 2` `QCicada` XOR), `X-Wing`/`ML-KEM-1024` KEM, monotoner `wots_next_index`, `1,0 s` `emergfreeze`, `100 %` Opfer-Zuerst `slashca`. |
| **Ethereum / EVM** | `Sp8deQuantumSmartAccount.sol` | `ERC-4337 v0.7` verifiziert via `EIP-7951` P-256 (`0x0100`) + `EIP-2537` `BLS12-381` (`0x000b..0x0011`) + `30-Tage` Kalt-L1-Fluchtweg. |
| **Bitcoin & Litecoin** | `spade.l1g` / `spade.frost` (`l1guardian.wasm`) | `BIP-341` Taproot (`BIP-327` `MuSig2` $\nu=2$ + `RFC 9591` `FROST`) + `4.320` BTC (`17.280` LTC) `OP_CSV`-Notausstieg + `BIP-340`-Slashing (`35d` Sperrfrist). |
| **Atomic Swaps** | `spade.htlc` (`sp8de_htlc.wasm`) + `Sp8deAtomicSwap.sol` | SHA-256 HTLC + `33 B` Schnorr-Adaptor-Swaps ($t \cdot G == T$) bei unveränderlichem **`protocol_fee_bps == 0`**. |
| **Governance** | `spade.gov` + `esrSigningRequest.ts` | Erzeugt unsignierte `EEP-7 v2` (`esr://`) Payloads zum lokalen Signieren in `Quantra Hub`, Greymass Anchor oder Ledger. |

---

## 5. Netzwerk-Endpunkte, `sp8de`-CLI `v2.3.0`, `17` Kanonische Skills & Copilot-MCP-Hub

### 5.1 Öffentliche Savanna-Testnet-Endpunkte
- **`chain_id`:** `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9` (Genesis-Vorlage: `71722274c3b8e0d95be0b0fd49e37ff3c96137a150f605910f81be232b561d12`)
- **HTTP RPC (`/v1/chain/*`):** `https://rpc.testnet.sp8de.com` · **P2P:** `p2p.testnet.sp8de.com:9876` · **WS:** `wss://ws.testnet.sp8de.com/ws/paradice`
- **Dienste:** `https://explorer.testnet.sp8de.com` · `https://faucet.testnet.sp8de.com` · `https://devreg.testnet.sp8de.com` · `https://app.testnet.sp8de.com` · `https://app.testnet.sp8de.com/pqc` (PQ Ratchet & `spade.cert` Konsole)
- **LLM-Crawler-Indizes:** `https://sp8de.com/llms.txt` · `https://sp8de.com/llms-full.txt` · `https://qrng.xyz/llms.txt` · `https://qrng.xyz/llms-full.txt`

### 5.2 Einheitliches `sp8de`-CLI (`v2.3.0`), `SP8DE Studio v0.8.0` & `17` Kanonische `AgentSkills` (+ `sp8de-create-game`)

| # | Skill-Slug | Rolle | Verpflichtender Verifizierungsbefehl |
| :-: | :--- | :--- | :--- |
| 1 | `sp8de-community-onboarding` | Onboarding, `1:1` SPX-Claim & 3-Schlüssel-Verwahrung | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 2 | `sp8de-protocol-and-math-explainer` | Whitepaper v5.3 Architektur- & Kryptographie-Tutor | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 3 | `sp8de-preflight-doctor` | Nur-lesende OS-, CPU-, RAM-, NTP-, USB- & Port-Prüfung | `sp8de_doctor.sh --json` / `sp8de_doctor.ps1 -Json` |
| 4 | `sp8de-deploy-observer` | Schlüsselloser Savanna RPC/SHiP Observer + `P0`-Prüfer | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 5 | `sp8de-deploy-validator` | `1,0 s` `BLS12-381` Block Producer & Finalizer | `python agent_skills/scripts/sp8de_deploy_verify.py --role savanna_validator --json` |
| 6 | `sp8de-deploy-generator` | `QCicada` USB-QRNG (`reggenhw2`) & FROST-Wächter | `python agent_skills/scripts/sp8de_deploy_verify.py --role generator --json` |
| 7 | `sp8de-deploy-testnet-cluster` | 3-BP Savanna-Cluster + Caddy Auto-TLS | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 8 | `sp8de-connect-ai-agent-wallet` | `:7852`-Enklave + `:7860`-MCP-Proxy + `pauseagent`-Übung | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 9 | `sp8de-ops-troubleshoot-and-upgrade` | Quarantäne-Erholung, LIB-Verzugs-Triage & Upgrades | `python agent_skills/scripts/sp8de_deploy_verify.py --role observer --json` |
| 10 | `sp8de-qcicada-wait-and-test` | Nur-lesender USB-Hotplug-Wächter & `0x51` + SP 800-90B Test | `python scripts/qcicada_usb_wait_and_verify.py --verify-device --expect-has-key --json` |
| 11 | `sp8de-qcicada-fleet-key-audit` | Multi-Stick-OTP-Key-Audit & `Batch-A`-Merkle-Ersteller | `python scripts/qcicada_usb_wait_and_verify.py --scan-all --expect-all-keyed --json` |
| 12 | `sp8de-create-custom-game` (`+ sp8de-create-game`) | Erzeugt & prüft verzerrungsfreie **Paradice** / **La Fortuna** C++17-Spiele (`Modi 0..3`, Quarter-Kelly, `@spade.play`) | `./sp8de game audit --self-test --json` |
| 13 | `sp8de-build-wasm-and-abi` | Deterministischer Zig `wasm32-freestanding` (`0` WASI, `0` Floats) & ABI-Compiler | `python3 scripts/build_contracts_wasm32_zig.py` |
| 14 | `sp8de-run-security-audit` | 18-Verträge statischer Analysator (`13` WASM32 inkl. `spade.cert` + `5` EVM) + `250.000`-Runden-Fuzzing (`C-07: OPEN — NOT YET COMPLETED`) | `./sp8de contracts audit --json` |
| 15 | `sp8de-manage-entropy-pools` | Konfiguriert **La Fortuna** `EntropyPoolMode = 0..3` & `82 B` `G-UNLINK` Zirkel-Commitments | `./sp8de verify --quick --json` |
| 16 | `sp8de-governance-and-esr` | Erstellt unsignierte `EEP-7 v2` (`esr://`) Anträge, Stimmen & `authsession`-Pakete | `./sp8de esr transfer --from ............1 --to paradice.app --quantity "10.0000 SPX" --json` |
| 17 | `sp8de-studio-and-course-tutor` | Interaktives **SP8DE Studio `v0.8.0`** (`sp8de-agent-0.8.0.vsix`) & **Kurs-Episoden 1–7** | `./sp8de studio status --json` |

**Universeller MCP-Hub (`agent_skills/mcp/sp8de_agent_hub_mcp.py --stdio`):** Stellt `14` Nur-Lese- / unsignierte-`esr://`-Werkzeuge (`sp8de_search_knowledge`, `sp8de_sync_github_knowledge`, `sp8de_list_skills`, `sp8de_read_skill_playbook`, `sp8de_chain_status`, `sp8de_taproot_status`, `sp8de_wallet_status`, `sp8de_verify_pubkey`, `sp8de_build_esr_link`, `sp8de_generator_status`, `sp8de_doctor_check`, `sp8de_get_role_card`, `sp8de_render_config_dryrun`, `sp8de_verify_node_health`), `18` `sp8de://knowledge/*`-Ressourcen und `sp8de-agent-0.8.0.vsix` (OpenRouter + Live-GitHub-Sync + `@sp8de` VS Code Chat-Teilnehmer) bereit.

---

## 6. Öffentliches GitHub-Dokumentations-, Whitepaper- & Agenten-Korpussschema

Alle auf GitHub veröffentlichten Dokumentationen, Whitepaper-Bände, Betriebs-Skills und RAG-Mathematik-Themen entsprechen dem deterministischen JSON-Schema in `agent_skills/PUBLIC_GITHUB_DOCS_SCHEMA.json` (`Draft 2020-12`):

- **GitHub Auto-Sync-Paket-Manifest (`agent_skills/github_bundle_manifest.json`):** `declarative_only == true`; jeder Pfad liegt innerhalb `agent_skills/` oder `White paper V5/` mit den Endungen `.md`, `.mdc` oder `.json` (ausführbare `.sh`, `.ps1`, `.py`, `.js`-Pfade werden fail-closed abgewiesen).
- **Verankerter Copilot Wissens- & Mathematik-Korpus (`agent_skills/knowledge/sp8de_copilot_corpus.json`):** `18` in sich geschlossene Themeneinträge mit exakten Konstanten, Formeln und Verifizierungspfaden.
- **Whitepaper-Publikationsmanifest (`White paper V5/whitepaper_manifest.json`):** Pinnt Markdown-Quellen, Strict-CSP-HTML-Ausgaben und alle `24` druckfertigen A4-PDFs (EN · RU · DE) per LF-normalisiertem `sha256`.

### 6.1 Plattform-Integrationsmatrix

| Ziel-KI-Umgebung | Veröffentlichter GitHub-Pfad | Integrations-/Sync-Befehl |
| :--- | :--- | :--- |
| **VS Code / OpenRouter Copilot** | `agent_skills/github_bundle_manifest.json` | Automatischer HTTPS-Start-Sync + `🔄 GitHub` Button in `sp8de-agent-0.8.0.vsix` |
| **Google Antigravity (`AGY`)** | `agent_skills/adapters/antigravity/sp8de/` | `python agent_skills/scripts/sp8de_sync_skills.py --sync --target antigravity` |
| **Anthropic Claude Code** | `agent_skills/adapters/claude_code/` | `claude mcp add sp8de -- python agent_skills/mcp/sp8de_agent_hub_mcp.py --stdio` |
| **Cursor / Windsurf / Codex** | `agent_skills/adapters/cursor/` & `AGENTS.md` | `python agent_skills/scripts/sp8de_sync_skills.py --sync --target cursor` |
| **Devin** | `agent_skills/adapters/devin/*.devin.md` | `python agent_skills/scripts/sp8de_sync_skills.py --sync --target devin` |
| **ChatGPT / OpenAI Actions** | `agent_skills/adapters/chatgpt/openapi_sp8de_actions.json` | Import des OpenAPI-`3.1.0`-Schemas (`GET /api/agent/{knowledge,status,taproot,wallet,esr,skills}`) |
| **Web-LLM-Crawler** | `/llms.txt` · `/llms-full.txt` · `/whitepaper/*.html` | Standard-HTTPS-Crawl mit SHA-256-Parität in `whitepaper_manifest.json` |
