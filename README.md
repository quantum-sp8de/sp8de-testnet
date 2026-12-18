# SP8DE Quantelope Public Testnet

Start building and testing on the **SP8DE** quantum-entropy Layer-1 blockchain — a
post-quantum Savanna chain (`1.0 s` finality) secured by **QCicada** photonic QRNG
hardware sticks, hybrid ML-DSA-65+K1 cryptography, and continuous post-quantum key ratchets.

> **REBIRTH NOTICE (December 2026):** the testnet was reborn post-quantum-from-genesis.
> Every block carries hybrid ML-DSA-65+K1 signatures with Dual-QC finality; entropy shares
> are ML-KEM-768 encrypted to on-chain validator keys. Chain ID **`225325e62dbf0a96…`**
> (below). The previous classical chain is retired history — accounts and state did not carry over.
>
> **Live chain ID:** `225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296`

| Endpoint | URL | Status |
|---|---|---|
| Chain RPC | <https://rpc-testnet.sp8de.com/v1/chain/get_info> | **live** — real-time head |

| Step | Where |
|---|---|
| 1. Create a free account + get SPX | <https://faucet-testnet.sp8de.com> (Hashcash PoW, starter SPX + utility credits) |
| 2. Verify live quantum beacons yourself | `python consumer/verify_beacons.py --rpc https://rpc-testnet.sp8de.com --latest 5` — no install beyond python |
| 3. Consume randomness in your app | [`consumer/README.md`](consumer/README.md) — full purchase + custody-verification loop |
| 4. Run a sync node | [`node-bundle/README.md`](node-bundle/README.md) — docker-based, quantelope build included |
| 5. Full joiner walkthrough | [`JOIN_TESTNET.md`](JOIN_TESTNET.md) |

## Network endpoints

| Endpoint | URL | Status |
|---|---|---|
| Chain RPC | <https://rpc-testnet.sp8de.com> | **live** |
| Faucet | <https://faucet-testnet.sp8de.com> | **live** |
| Quantum beacons | on-chain `qrandom.para` — flowing now | **live** |
| P2P seed | `p2p-testnet.sp8de.com:9876` | rolling out — check JOIN_TESTNET |
| DevReg (QCicada enrollment) | `https://devreg-testnet.sp8de.com` | not yet redeployed |
| Explorer / Paradice arena / snapshots | — | not yet redeployed on the reborn chain |

Only endpoints marked **live** exist. Anything else is honest work-in-progress —
services redeploy in the flattened naming form (`*-testnet.sp8de.com`) because
Cloudflare's certificate covers exactly one subdomain level.

## Important: client compatibility

**Stock Antelope Spring nodeos (incl. 1.0.5) CANNOT sync this chain** — blocks carry
hybrid ML-DSA-65+K1 signatures and `0x5051` Dual-QC finality extensions. Sync nodes
must run the **quantelope build** — distributed as a docker image (see
[`node-bundle/README.md`](node-bundle/README.md)).

Read-only clients are unaffected: stock cleos / eosjs / wharfkit work for all queries
and for transactions from **classical** accounts. Transactions from **hybrid** accounts
(K1 + ML-DSA-65 — what the faucet can create at birth) require quantelope signing
tooling or the reference python signer in `consumer/`.

**Script authors:** send a normal `User-Agent` header — the edge firewall rejects
library-default empty agents (python-urllib's default is blocked; cleos works as-is).

## What's in this repo

```
├── README.md            # this file — start here
├── JOIN_TESTNET.md      # full joiner guide (node operator / generator operator paths)
├── RELEASES.md          # contract release record (deployed WASM hashes, upgrade history)
├── consumer/            # reference randomness consumer (pure python) + standalone beacon verifier
├── node-bundle/         # dockerized sync-node kit — compose, config, byte-exact genesis.json
├── contracts/           # C++17 smart-contract sources (paradice suite, qrandom_paradice, chess, …)
├── cli/                 # `sp8de` CLI + JS/TS SDK — classical-account tooling (hybrid support landing)
└── skills/              # community agent skills — run a node/generator, consume randomness,
                         #   build games, connect an agent wallet

The canonical White Paper suite (v5.3, 11 languages) lives on the site: https://sp8de.com/whitepaper/
```

## Verify — don't trust

The beacons are cryptographic statements you can re-derive, not promises:

```bash
python consumer/verify_beacons.py --rpc https://rpc-testnet.sp8de.com --latest 5
# expect: 5/5 beacons verified
```

Each beacon recomputes byte-exact from the revealed seeds of its constituent tickets —
entropy committed by independent physical QCicada photonic sticks, ML-KEM-768 encrypted
to validator keys, commit-reveal enforced by consensus, ≥3 distinct physical chips per
beacon by consensus rule. The verifier is 145 lines of dependency-free python — read it.

## Security posture

SP8DE enforces **Zero-Key-Visibility (`HR-01`)**: no private key ever transits a web
gateway, CLI `argv`, or AI agent context. Balances on `qrandom.para` operate as prepaid
non-transferable utility credits. Pricing: SPX-denominated credits are a static 5.0000 SPX
per credit; QRNG-denominated pricing is an internal algorithmic market — it floats with
entropy-pool depth, so purchase timing matters (use the escrow path; the reference consumer
implements it race-free).

> **Custody/core contracts** (`l1guardian`, `agentguard`, `sp8de_htlc`, `spade.cert`,
> `spxmigrate`) remain closed during the public testnet phase; **External Pre-Mainnet
> Security Audit (`C-07`):** `OPEN — NOT YET COMPLETED`.
