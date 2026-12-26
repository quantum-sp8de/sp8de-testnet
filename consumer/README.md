# Consume Verifiable Photonic Quantum Randomness — SP8DE Testnet

The complete consumer loop on **`Quantelope Catalysis (Catalysis 1.0s)`** (`chain_id = 225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296`):
get an account, verify your `SPAX` network-resource stake (`>= 1.0000 SPAX`), deposit `QRC` into escrow, convert `QRC` into **prepaid non-transferable utility credits** at **stable utility pricing**, request a **2-step encrypted `reqbeacon` quantum beacon** (anchoring sealed hardware tickets via the **`La Fortuna` selection formula**), and verify the hardware chain-of-custody locally.

No `cleos`, no `keosd`, and no local node required — just Python 3.9+, HTTPS to `https://rpc-testnet.sp8de.com`, and a key that never leaves your machine.

## Setup (2 minutes)

```bash
cd consumer
pip install -r requirements.txt    # base58 + ecdsa — pure Python, no native builds
python consume.py --help
```

## Step 1 — Account & `SPAX` Stake Gate

Create your account at the faucet: **`https://faucet-testnet.sp8de.com`**

- **Faucet-sponsored accounts** automatically receive `5,000.0000 SPAX` (including `50.0000 SPAX` already staked for NET/CPU via `eosio::delegatebw`), `5.0000 QRC`, and starter prepaid non-transferable utility credits.
- Choose **classical** for quick K1-only CLI testing, or **hybrid** (`K1 + ML-DSA-65` threshold-2) when testing post-quantum co-signing.

Generate a local K1 key (never leaves your machine, mode `0600` on POSIX):

```bash
python consume.py keygen --key-file mykey.wif
```

Create an account through the faucet CLI helper (12 chars, `[a-z1-5]{12}`):

```bash
python consume.py faucet --key-file mykey.wif --account-name mytester1111 --classical
```

Check your live `SPAX` / `QRC` balances, `spaxgate` staked `SPAX`, escrow, and utility credit balance:

```bash
python consume.py status --key-file mykey.wif --account mytester1111
```

If an account was created externally without `>= 1.0000 SPAX` staked in `eosio::voters`, stake `SPAX` first so `qrandom.para` `spaxgate` admits consumer actions:

```bash
python consume.py stake --key-file mykey.wif --account mytester1111 --net-spax 1.0000 --cpu-spax 4.0000
```

## Step 2 — Escrow `QRC` & Mint Utility Credits

```bash
# 1. Deposit QRC into your qrandom.para escrow balance (race-free 2-step credit path)
python consume.py deposit --key-file mykey.wif --account mytester1111 --amount 5.0000

# 2. Convert escrowed QRC into prepaid non-transferable utility credits at stable utility pricing
python consume.py buycredits --key-file mykey.wif --account mytester1111 --credits 5
```

Every mutating command polls on-chain table state (`credescrow`, `credits`, `voters`) after broadcast to prove finality rather than trusting speculative txids.

## Step 3 — 2-Step Encrypted `reqbeacon` Flow (Primary R-30 v2.1 Lane)

Unlike legacy plaintext pools, SP8DE R-30 v2.1 keeps physical `QCicada` photonic frames **ML-KEM-768 / ChaCha20-Poly1305 encrypted on the shelf (`qrandom.para::tickets`)** until after a consumer's block-hash anchor selects `k >= 3` independent sticks via the **`La Fortuna` selection formula**:

```bash
python consume.py reqbeacon --key-file mykey.wif --account mytester1111
```

Under the hood, `reqbeacon` executes and verifies the complete lifecycle:
1. **`qrandom.para::reqbeacon`** — debits `1` prepaid non-transferable utility credit (`1.0000 QRC` equivalent, distributed `45 / 10 / 15 / 15 / 15` across validators/stakers, threshold guardians, selected sticks, Winner-Take-All jackpots, and permanent `QRC` burn + reserve) and records a pending request in `beaconreqs`.
2. **`qrandom.para::fulfillreq`** — once the anchor block arrives, locks `k >= 3` distinct encrypted hardware tickets (`status = 1`) selected via the `La Fortuna` selection formula.
3. **Generator / Guardian Reveal Window** — waits for the selected `QCicada` sticks to reveal preimages matching their on-chain commitments (or `ML-KEM-768` 3-of-5 guardian threshold recovery if a stick goes offline).
4. **`qrandom.para::drawbeacon` (if not already cranked)** — finalizes the output digest into `beacons` + `beaconmeta` and writes a local **pinned proof JSON** (`proof-reqbeacon-<account>-req<id>.json`).

You can also run legacy `draw` (`--count 1..256`) and inspect any saved proof offline:

```bash
python consume.py verify --proof-file <proof.json>
```

## Economy & Contract Reference

| Concept | Live On-Chain Truth (`qrandom.para`) |
| :--- | :--- |
| Network stake & gate token | `4,SPAX` (`eosio.token`), `>= 1.0000 SPAX` staked required by `spaxgate` |
| Randomness & reward currency | `4,QRC` (`eosio.token`), converted into **prepaid non-transferable utility credits** at **stable utility pricing** |
| Primary encrypted draw lane | `reqbeacon` → `fulfillreq` → reveal → `drawbeacon` (`1` credit per beacon, `k >= 3` sealed `tickets`) |
| `QRC` fee waterfall | `45%` Validators/Stakers · `10%` Guardians · `15%` Chosen Generators · `15%` Jackpots · `12%` Burn + `3%` Reserve |
| Public RPC | `https://rpc-testnet.sp8de.com` |

## Hybrid Accounts (`K1 + ML-DSA-65`)

If you created a hybrid-at-birth account, transactions require both the K1 signature and the `ML-DSA-65` post-quantum co-signature from the `quantelope-node:v1.2.2-pqc` native library. Classical K1 accounts require only `base58` + `ecdsa`.
