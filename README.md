# SP8DE Public Testnet

Start building and testing on the **SP8DE** quantum-entropy Layer-1 blockchain — running
[Quantelope](https://github.com/quantum-sp8de/quantelope) consensus (a post-quantum fork of
AntelopeIO/spring `v1.0.3` — Savanna 1-second finality with **NIST FIPS 204 ML-DSA** hybrid
signatures at the consensus layer), secured by photonic QRNG entropy hardware.

> **Testnet rebirth — December 2025.** The chain was re-bootstrapped with post-quantum hybrid
> consensus active **from genesis**. The live chain ID is:
> `225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296`
>
> Documents in this repo predate the rebirth and are being updated — where they conflict
> with the facts below, the facts below win.

## What is live right now

| Endpoint | URL | Status |
|---|---|---|
| Chain RPC | <https://rpc-testnet.sp8de.com/v1/chain/get_info> | **live** — real-time head |

```bash
curl -s https://rpc-testnet.sp8de.com/v1/chain/get_info
```

Additional public edge services (faucet, explorer, web arena) are being re-provisioned
onto the reborn chain and will be listed here only once verified live.

## What's in this repo

```
├── JOIN_TESTNET.md      # joiner guide (chain node / QCicada QRNG generator) — rebirth update in progress
├── contracts/           # C++17 game smart contracts (paradice, qrandom_paradice, sp8de_roulette,
│                        #   sp8de_arcade, sp8de_blackjack, sp8de_chess, lottery, sp8de_game_sdk)
├── cli/                 # unified `sp8de` CLI + JavaScript/TypeScript SDK
├── skills/              # 20+ AI agent skills — run a node, enroll a QCicada, build a game, connect an agent wallet
├── white-papers/        # White Paper v5.3 (EN/RU/DE/ZH), Yellow Paper Formal, Audit Dossier,
│                        #   Bots & Agents v5.3, and 11-language Canonical & Narrative Monographs
└── node-bundle/         # observer-node bundle (Linux + systemd) — rebirth update in progress
```

## The chain core

The consensus implementation running on this testnet is developed in the open:
[quantum-sp8de/quantelope](https://github.com/quantum-sp8de/quantelope) — ML-DSA-65/87 hybrid
block signatures, `0x5051` post-quantum voting, 2-of-2 hybrid blocks, dual finality with an
enforced BFT supermajority floor, byte-exact differential tests against liboqs 0.12.0.

## Status

Public testnet phase — **experimental, not yet externally audited**.
Do not use for value you cannot afford to lose.
