# SP8DE Savanna Public Testnet

Start building and testing on the **SP8DE** quantum-entropy gaming blockchain — an
[Antelope Spring 1.0.3 (Savanna)](https://github.com/AntelopeIO/spring) chain secured
by a fleet of **QCicada** photonic QRNG hardware sticks.

This repository contains everything a *new user* needs to get on the testnet — and
**deliberately does not yet contain the smart contracts** (those stay closed during the
first testnet week and will be published separately).

> **Testnet week 1.** Live chain ID:
> `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`

## Start testing in 60 seconds

| Step | Where |
|---|---|
| 1. Create a free account + get SPX | <https://faucet.testnet.sp8de.com> (1-click Hashcash PoW, ~100 SPX) |
| 2. Play the demo games | <https://app.testnet.sp8de.com/arcade/> |
| 3. Watch the network | <https://explorer.testnet.sp8de.com> |
| 4. Full walkthrough | [`JOIN_TESTNET.md`](JOIN_TESTNET.md) |

Network endpoints:

| Endpoint | URL |
|---|---|
| Chain RPC | `https://rpc.testnet.sp8de.com` |
| P2P | `p2p.testnet.sp8de.com:9876` |
| WebSocket (SHiP) | `wss://ws.testnet.sp8de.com` |
| DevReg (device enrollment) | `https://devreg.testnet.sp8de.com` |
| Faucet | `https://faucet.testnet.sp8de.com` |
| Explorer | `https://explorer.testnet.sp8de.com` |

## What's in this repo

```
├── JOIN_TESTNET.md      # the full joiner guide (PATH A node / PATH B generator)
├── skills/              # 20 agent skills — run a node, stream a QCicada, build a game, …
├── white-papers/        # white paper v5 source (markdown): yellow paper, audit, bots & agents
└── node-bundle/         # ready-made observer-node bundle (Linux + systemd)
```

### Run an observer node

```bash
# requires nodeos (Antelope Spring 1.0.x) — https://github.com/AntelopeIO/spring/releases
cd node-bundle
sudo ./deploy_quantra_node.sh
# converges to the public seed in minutes; loopback RPC on 127.0.0.1:8888
```

The node is **keyless** — it validates and serves RPC/SHiP but cannot produce blocks.

### Contribute quantum entropy (own a QCicada stick)

See [`skills/sp8de-run-generator`](skills/sp8de-run-generator/SKILL.md) — probe → allowlist →
DevReg enrollment → `reggenerator` → continuous `randpool` streaming.

### Build a game

See [`skills/sp8de-create-game`](skills/sp8de-create-game/SKILL.md) and the
`/build` developer hub at <https://app.testnet.sp8de.com/build/>.

## White papers

- `white-papers/white-paper-v5/SP8DE_Technical_Yellow_Paper_v5.md` — protocol & consensus
- `white-papers/white-paper-v5/SP8DE_Smart_Contract_Audit_v5.3.md` — contract security
- `white-papers/white-paper-v5/SP8DE_Bots_and_Agents_Paper_v5.3.md` — autonomous players
- `white-papers/white-paper-v5/chapters/` — narrative chapters (EN/DE/RU)

## Security posture (brief)

SP8DE is designed around **zero-key-visibility**: no private key ever transits a web
gateway, CLI, or AI agent (`SecretFirewall` rejects WIF / `PVT_*` / PEM / BIP-39 before
logs or prompts). Testnet utility credits (`4,QRC`) are prepaid and non-transferable.