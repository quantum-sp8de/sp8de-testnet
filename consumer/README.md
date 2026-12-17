# Consume Verifiable Quantum Randomness — SP8DE Testnet

The complete purchase loop: get an account, escrow SPX, buy credits, draw
quantum random values, and **cryptographically verify their chain-of-custody
back to the physical hardware frames** — without trusting anyone, including us.

No cleos, no keosd, no node required — just Python 3.9+, HTTPS to the public
RPC, and a key that never leaves your machine.

## Setup (2 minutes)

```bash
cd examples/consumer
pip install -r requirements.txt    # base58 + ecdsa — pure python, no native builds
python consume.py --help
```

## Step 1 — account

Create your account at the faucet: **https://faucet-testnet.sp8de.com**

- Choose **classical** for your first pass (sign with this tool's K1 path alone)
- Choose **hybrid** when you specifically want post-quantum transaction flows
  (requires the quantelope PQ libraries — see the hybrid notes at the bottom)

Fund your key locally — this never leaves your machine:

```bash
python consume.py keygen --key-file mykey.wif
```

Then either create the account through the tool's faucet integration:

```bash
python consume.py faucet --key-file mykey.wif --account-name mytester1111 --classical
```

(account names: exactly 12 chars, lowercase a-z and digits 1-5)

or create it in the web UI and paste your public key (printed by keygen).

New accounts receive starter promo credits — you can draw immediately.

## Step 2 — the purchase loop

```bash
# where am I? balances, escrow, credits, live prices
python consume.py status --key-file mykey.wif --account mytester1111

# deposit SPX into the credit escrow (any amount — the race-free path)
python consume.py deposit --key-file mykey.wif --account mytester1111 --amount 25.0000

# convert escrow to credits at the execution-time price
python consume.py buycredits --key-file mykey.wif --account mytester1111 --credits 4

# draw 8 quantum random u16 values
python consume.py draw --key-file mykey.wif --account mytester1111 --count 8
```

Every mutating step proves its effect on chain state before proceeding — a
returned txid is speculative output, not evidence. The tool polls chain truth.

## Step 3 — what you just verified

The draw output pins a **proof JSON** locally. It contains the delivered values
matched byte-exact, in order, against consumed randpool rows at the chain's
consume-cursor frontier — each row carrying:

- `generator` — which physical hardware stream produced the value
  (a photonic QCicada stick)
- `generator_seq` + `digest` — the exact physical frame the bits were cut from.
  Values sharing one digest came from one quantum frame — you can literally
  see the batching.

Re-display any proof later:

```bash
python consume.py verify --proof-file <proof.json>
```

**Pin your proofs.** `randresults` rows prune within hours — the proof file is
the permanent artifact. Verification after pruning is impossible by design:
the chain keeps state bounded, you keep the evidence.

## The race you must not walk into

A direct transfer with memo `buycred` must be an exact multiple of the
execution-time price — which is recomputed from pool depth on **every action**
and will move between your calculation and your transaction landing. This is
documented production knowledge, not theory. The escrow path (`deposit` →
`buycredits`) has no such window — that's why it's the only path this tool uses.

## Economy reference

| Concept | Truth on chain |
|---|---|
| Consumer currency | SPX (`eosio.token`), static 5.0000 SPX per credit |
| Draw cost | 1 credit per value, 1–256 values per draw |
| Contract | `qrandom.para` |
| Delivery | `randresults` rows, correlated by your draw memo |
| Beacon verification | independent — see `../verify_beacons.py` |

## Hybrid accounts (post-quantum path)

If you created a hybrid-at-birth account (or want to upgrade with
`pq-upgrade`), signing requires the ML-DSA-65 native library from the
quantelope distribution — see `run-sync-node.md` for the docker image that
contains it. The consumer auto-detects hybrid authorities and co-signs when
the library is available. Classical accounts need nothing beyond base58+ecdsa.
