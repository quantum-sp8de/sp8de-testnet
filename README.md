# SP8DE Savanna Public Testnet (`v2.5.0`)

Start building and testing on the **SP8DE** quantum-entropy Layer-1 blockchain — an
[Antelope Spring 1.0.3 (Savanna)](https://github.com/AntelopeIO/spring) chain (`1.0 s` BLS12-381 finality)
secured by **QCicada** photonic QRNG hardware sticks and continuous post-quantum key ratchets.

This repository contains everything a developer, validator, generator operator, or AI agent needs
to join the public testnet, verify every cryptographic proof, and build provably fair games — including
the **6-game Paradice C++17 smart-contract suite** (now featuring **Grandmaster Quantum Chess `spade.chess`**),
the unified `sp8de` CLI (`v2.5.0`) & JavaScript/TypeScript SDK, 20+ agent skills, and the complete
multi-language **White Paper v5.3 & 11-Language Canonical Monograph Suite**.

> **Custody/core contracts** (`l1guardian`, `agentguard`, `sp8de_htlc`, `spade.cert`, `spxmigrate`) remain closed during the initial public testnet phase; **External Pre-Mainnet Security Audit (`C-07`):** `OPEN — NOT YET COMPLETED`.
> **Live Savanna Testnet Chain ID:** `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`

## Start testing in 60 seconds

| Step | Where |
|---|---|
| 1. Create a free account + get SPX | <https://faucet.testnet.sp8de.com> (1-click Hashcash PoW, 5,000.0000 SPX + 100 starter utility credits) |
| 2. Play the 6-game Paradice Suite (incl. Quantum Chess) | <https://app.testnet.sp8de.com/arcade/> |
| 3. Inspect blocks, QRN pool, & all paper editions (HTML + PDF) | <https://explorer.testnet.sp8de.com> · <https://explorer.testnet.sp8de.com/whitepaper/> |
| 4. Download Android Arena APK (`v2.5.0`) | <https://app.testnet.sp8de.com/apk/> |
| 5. Full joiner walkthrough | [`JOIN_TESTNET.md`](JOIN_TESTNET.md) |

Network endpoints:

| Endpoint | URL |
|---|---|
| Chain RPC | <https://rpc.testnet.sp8de.com> |
| P2P | `p2p.testnet.sp8de.com:9876` |
| WebSocket (SHiP / P0 BLS stream) | `wss://ws.testnet.sp8de.com/ws/paradice` |
| DevReg (QCicada `<HBBI` enrollment CA) | <https://devreg.testnet.sp8de.com> |
| Faucet | <https://faucet.testnet.sp8de.com> |
| Explorer & Papers Portal | <https://explorer.testnet.sp8de.com> |
| Paradice Web Arena & `/build` Hub | <https://app.testnet.sp8de.com> |
| Contract releases & live WASM hashes | [`RELEASES.md`](RELEASES.md) |

## What's in this repo

```
├── RELEASES.md          # live contract release record (deployed WASM hashes, upgrade history)
├── JOIN_TESTNET.md      # full joiner guide (PATH A observer/validator node / PATH B QCicada generator)
├── contracts/           # C++17 Antelope game smart contracts (paradice, qrandom_paradice, sp8de_roulette,
│                        #   sp8de_arcade, sp8de_blackjack, sp8de_chess, lottery, sp8de_game_sdk)
├── cli/                 # unified `sp8de` CLI v2.5.0 (`sp8de game chess`, `esr://` builders, doctor) + JS/TS SDK
├── skills/              # 20+ AI agent skills — run a node, enroll a QCicada, build a game, connect an agent wallet
├── white-papers/        # White Paper v5.3 (EN/RU/DE/ZH), Yellow Paper Formal, Audit Dossier v2.2,
│                        #   Bots & Agents v5.3, and 11-language Canonical & Narrative Monographs (MD + HTML)
└── node-bundle/         # ready-made keyless Savanna observer-node bundle (Linux + systemd)
```

### Run an observer node

```bash
# requires nodeos (Antelope Spring 1.0.x) — https://github.com/AntelopeIO/spring/releases
cd node-bundle
sudo ./deploy_quantra_node.sh
# converges to the public seed in minutes; loopback RPC on 127.0.0.1:8888
```

### Play or verify Grandmaster Quantum Chess (`spade.chess` / `SP8DE_CHESS_SPIN_V1`)

```bash
PYTHONPATH=cli python3 -m sp8de_cli game chess --self-test
PYTHONPATH=cli python3 -m sp8de_cli game chess --mode ai-vs-ai --max-plies 20
```

## Security posture

SP8DE enforces **Zero-Key-Visibility (`HR-01`)**: no private key ever transits a web gateway, CLI `argv`, or AI agent (`SecretFirewall` rejects WIF / `PVT_*` / PEM / BIP-39 before logs or prompts, and all token/stake/session actions emit unsigned EEP-7 `esr://` URIs). Balances on `quant.random` / `qrandom.para` (`4,QRC`) operate strictly as **prepaid non-transferable utility credits** with **stable utility pricing**.
