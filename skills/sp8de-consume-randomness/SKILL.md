---
name: sp8de-consume-randomness
description: Consume verifiable quantum randomness from the SP8DE Savanna testnet — onboard an account, escrow SPX, buy credits, draw values, and cryptographically verify chain-of-custody back to the hardware frames. Load when a user wants to buy, draw, use, integrate, or verify quantum random numbers from qrandom.para (testnet.sp8de.com).
---

# SP8DE Testnet — Consume Verifiable Quantum Randomness

The third network role (besides node operator and generator operator): the
**randomness consumer**. You draw quantum random values on-chain and —
the entire point of the system — verify their chain-of-custody back to the
physical hardware frames yourself, without trusting anyone.

Prerequisite skill: `sp8de-join-testnet` (custody rules are absolute).
Reference implementation: `infra/qrn_engine/qrng_consumer.py` — one readable
file, pure-python, no cleos/keosd/node required. Everything below is what it
does and why.

## NON-NEGOTIABLE CUSTODY RULES

1. The consumer key is generated locally (`qrng_consumer.py keygen`), lives in
   a chmod-600 file on the consumer's own machine, and **never transits chat,
   argv, env, logs, or ssh stdout**. Only the public key ever leaves.
2. Never ask for or accept anyone else's keys. A pasted private key is a
   compromised key — tell the user to rotate it.
3. `key32` exists in process memory only for the lifetime of a signing call.

## The economy, exactly as deployed

| Concept | Truth on chain |
|---|---|
| Consumer currency | **SPX** (`eosio.token`), static price **5.0000 SPX per credit** |
| Alternative currency | QRNG (`quant.token`), **dynamic price** — floats with pool depth (observed 5.36–5.38 within minutes). Direct purchase races; use escrow. |
| Credit cost of a draw | **1 credit per value**, 1–256 values per draw |
| Escrow | Transfer SPX to `qrandom.para` memo `cred_escrow` — any amount, no price dependency. **This is the only reliable path.** |
| Conversion | `buycred(caller, beneficiary, credits)` debits escrow at execution-time price, remainder stays |
| Delivery | `buyrandom(buyer, count, memo)` → values appear in `randresults` rows, correlated by memo |
| Result lifetime | **`randresults` rows prune within hours.** Pin proof at draw time or lose verifiability. |

### The race you must not walk into

A direct transfer with memo `buycred` must be an **exact multiple** of the
current price. The QRNG price is recomputed from pool depth on every action —
it moves between the moment you compute it and the moment your tx executes.
The AGENTS.md operational record documents this failing in production. The
escrow path has no such window: deposit any amount, convert by action.

## The flow (what the reference tool does)

```text
keygen          → fresh K1 keypair, WIF file local-only, pubkey printable
status          → SPX balance, escrow, consumable credits, both prices
deposit         → transfer SPX → qrandom.para memo "cred_escrow", CONFIRMED on-chain
buycredits      → buycred action, CONFIRMED on-chain
draw            → buyrandom(count, unique memo) → delivery found by memo correlation
                  → custody verification at the consume-cursor frontier
                  → proof JSON pinned locally (the permanent artifact)
verify          → re-display a pinned proof
```

Every mutating step **proves its effect on chain state** before proceeding.
A pushed txid is speculative execution output, not evidence — transactions can
report success and never land. This is documented hard-won network knowledge,
not caution theater.

## Custody verification — what you are actually proving

`pop_quantum_values` consumes the randpool FIFO: ascending `pool_id`s, skipping
rows already consumed, ending with `consume_cursor` just past the final row it
took. The verifier scans consumed rows just below the cursor and requires the
delivered values to match the exact trailing ordered sequence — byte-exact,
in order, each row carrying:

- `generator` — which hardware stream produced it (e.g. `genqcicada54` —
  a photonic QCicada stick)
- `generator_seq` + `digest` — the physical frame it was cut from. Values from
  one frame share one digest: you can see quantum batching directly.

A match means: these exact u16s are the exact bits the hardware signed, moved
through the pool untouched, delivered to you. That is the verifiable-randomness
value proposition in one check.

### When verification inconclusively fails — and why that's correct

If another consumer's purchase interleaves inside the pinning window (seconds),
the trailing sequence belongs partly to them and the match fails. This is a
LOUD failure and means "retry promptly after draw", never "the randomness is
wrong". The operator's own background redemptions (`spade.admin` redeeming
~112–128 values at a time) are the usual interleaver on testnet. False passes
are impossible by construction; inconclusive windows are the price of honesty.

## Onboarding paths for the account itself

1. **Faucet (external-user path)** — `https://faucet-testnet.sp8de.com`
   sponsors account creation + an SPX grant, gated by proof-of-work
   (~18 bits — trivial compute, effective sybil friction). This is the path
   an unaffiliated user takes; it requires no operator relationship.
2. **Operator-assisted (testnet-internal)** — an existing funded account runs
   `cleos system newaccount` + transfers SPX. How `qntconsumer1` was bootstrapped
   for the reference proof.

Either way the outcome is identical: account + liquid SPX + locally-held key.

## Verified reference execution (2026-12-15)

`qntconsumer1` — created, funded 25.0000 SPX, and run entirely through
`qrng_consumer.py` direct-RPC signing:

```text
deposit     25.0000 SPX → escrow 0 → 250000 units      tx b76b6b04…
buycredits  5 credits    → escrow fully converted      tx 11782dfb…
draw        5 values     → [25078 60856 15554 524 52885], request_id 26505
custody     byte-exact: pool rows 5136033–5136037, all genqcicada54 seq 198398,
            one frame digest — consecutive rows, cursor exactly one past
conservation: final balances all zero — 25 SPX → 5 credits → 5 values, no remainder
```

Evidence: `artifacts/security/consumer-proof-qntconsumer1-draw1.json`
(pinned proof) and `artifacts/security/qrng-consumer-proof-of-life-20261215.md`.

## Integration guidance beyond the reference flow

- **draw5** exists for games: one action, fixed 5-value draw, emits `evdraw5`.
- **beacons** are the public randomness beacon lane — `qrng_beacon_verifier.py`
  recomputes beacon digests from public rows; use it when you need
  proof-the-construction rather than proof-of-your-draw.
- Values are **u16**. For uniform larger ranges use them as a bit source
  (rejection sampling or concatenation), never modulo-truncate naive — modulo
  bias is exactly the kind of quiet corruption this system exists to prevent.
- Testnet randomness is **not production-grade assurance**: generators are
  few, guardians share one failure domain, and nothing is economically final.
  Build integrations against it; do not bet real value on it.
