---
name: sp8de-consume-randomness
description: Consume verifiable photonic quantum randomness from the SP8DE Quantelope Catalysis testnet — onboard a hybrid K1 + ML-DSA-65 account, verify >= 1.0000 SPAX stake (spaxgate), deposit SPAX/QRC into cred_escrow, convert prepaid non-transferable utility credits, and execute the 2-step encrypted beacon request flow (reqbeacon -> fulfillreq -> drawbeacon) with hardware-ticket provenance proofs.
---

# SP8DE Testnet — Consume Verifiable Photonic Quantum Randomness

The third network role (alongside validator and `QCicada` hardware generator): the
**randomness consumer**. You request and draw photonic quantum beacons on-chain
selected via the **`La Fortuna` selection formula** over encrypted hardware tickets,
and verify their chain-of-custody back to distinct physical `QCicada` sensors.

Reference implementation: `consumer/infra/qrn_engine/qrng_consumer.py` — pure Python,
zero `cleos`/`keosd`/local node required, supporting hybrid `K1 + ML-DSA-65` threshold-2
accounts natively.

## Non-Negotiable Custody Rules (`HR-01`)

1. Generate consumer keys locally (`qrng_consumer.py keygen` or `faucet`). WIF and
   `.pqseed` files stay `0600` on your own host and **never transit chat, argv, env,
   logs, or SSH stdout**.
2. Never ask for or accept anyone else's private keys.

## Live Dual-Token & `spaxgate` Economy (`qrandom.para` `d8301a5c…`)

| Concept | Live Chain Rule (`https://rpc-testnet.sp8de.com`) |
|---|---|
| Staking prerequisite (`spaxgate`) | **`>= 1.0000 SPAX` staked** (`eosio::voters`, `spade.gov::govstakes`, `bondbackers`, or `spade.l1g::guardians`). Faucet accounts start pre-staked with `50.0000 SPAX`; existing unstaked accounts run `qrng_consumer.py stake`. |
| Dual tokens (`eosio.token`) | **`4,SPAX`** (staking, bandwidth, escrow) and **`4,QRC`** (randomness & reward token, swappable on `qrandom.para::ammstate`). |
| Utility credits (`HR-04`) | **Prepaid non-transferable utility credits** with **stable utility pricing**, converted via `cred_escrow` + `buycred`. |
| Encrypted 2-step beacon draw | `reqbeacon(caller, context_id, k_count, context_32b)` → post-request anchor beacon → `fulfillreq(caller, caller, context_id)` → ticket reveals → `drawbeacon(caller, context_id, [], context_32b)`. |

## Reference CLI Flow (`consumer/infra/qrn_engine/qrng_consumer.py`)

```bash
# 1. Permissionless PoW faucet onboarding (creates hybrid K1 + ML-DSA-65 account pre-staked with 50 SPAX)
python consumer/infra/qrn_engine/qrng_consumer.py faucet \
  --account mycons111111 \
  --key-file ./active.wif \
  --owner-key-file ./owner.wif

# 2. Inspect SPAX/QRC balances, staked SPAX (spaxgate), and prepaid utility credits
python consumer/infra/qrn_engine/qrng_consumer.py status --account mycons111111

# 3. (Only if self-created without stake) Stake 10 SPAX NET + 40 SPAX CPU via eosio::delegatebw
python consumer/infra/qrn_engine/qrng_consumer.py --pq-seed-file ./active.wif.pqseed stake \
  --account mycons111111 --key-file ./active.wif --net-spax 10 --cpu-spax 40

# 4. Deposit SPAX (or --symbol QRC) to cred_escrow & convert prepaid non-transferable utility credits
python consumer/infra/qrn_engine/qrng_consumer.py --pq-seed-file ./active.wif.pqseed deposit \
  --account mycons111111 --key-file ./active.wif --spax 25.0
python consumer/infra/qrn_engine/qrng_consumer.py --pq-seed-file ./active.wif.pqseed buycredits \
  --account mycons111111 --key-file ./active.wif --credits 5

# 5. Execute the R-30 v2.1 2-step encrypted beacon draw & pin cryptographic proof JSON
python consumer/infra/qrn_engine/qrng_consumer.py --pq-seed-file ./active.wif.pqseed reqbeacon \
  --account mycons111111 --key-file ./active.wif --k-count 3 --proof ./beacon_proof.json

# 6. Re-verify pinned beacon proof offline
python consumer/infra/qrn_engine/qrng_consumer.py verify --proof ./beacon_proof.json
```
