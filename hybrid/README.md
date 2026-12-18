# Hybrid Transaction Signing — Tester Guide

Sign and push transactions for **threshold-2 hybrid accounts** (K1 + ML-DSA-65) on the
SP8DE Savanna public testnet. Verified live on-chain 2026-12-18 (pqpush111111, txid
`3e562cd05821787e05c1ed961ad27155704c7b402fa139a68853f2090d82541f`).

## What you need

1. The `quantelope-node:v1.0.3-pqc` docker image (already loaded)
2. Your K1 private key in a file (WIF or `PVT_K1_…` string, one per line is fine)
3. Your ML-DSA-65 seed file (64 hex chars = 32 bytes)
4. `hybrid_push_standalone.py` (this directory)

**Zero-key-visibility design:** keys are read from files only — never argv, never the
network. cleos is used exclusively for ABI packing (public data); all signing is local.

## Quick start — one docker command

**Key file permissions:** the container runs as uid 10001 (`sp8de`). Files mounted
with `-v` keep host ownership — a `chmod 600` file owned by you is unreadable inside.
Stage copies in a scratch dir with `chmod 644` (these are testnet keys; keep your
masters safe elsewhere). This is deliberate: the tool never relaxes your master copies.

```bash
docker run --rm \
  -v /path/to/your/staged-keys:/keys:ro \
  -v /path/to/hybrid_push_standalone.py:/opt/hybrid_push.py:ro \
  --entrypoint python3 quantelope-node:v1.0.3-pqc /opt/hybrid_push.py \
  --account epacegen1111 --permission active \
  --wif-file /keys/active.wif \
  --pq-seed-file /keys/active.mldsa65.seed \
  --contract eosio.token --action transfer \
  --data-json '{"from":"epacegen1111","to":"epacegen2222","quantity":"0.0001 SPX","memo":"test"}' \
  --rpc https://rpc-testnet.sp8de.com
```

Expected output:

```
digest 0b18b0b0… signed for epacegen1111@active
  classical signer pub: PUB_K1_…
  signatures: SIG_K1_… + SIG_MLDSA65_… (chain matches each to its authority key)
PUSHED — txid: …
```

**Verify chain truth, not the txid:** check the recipient balance or your account's
actions. A printed txid only proves speculative execution.

## Options

| flag | default | meaning |
|---|---|---|
| `--permission` | `active` | which permission to sign for |
| `--rpc` | `https://rpc-testnet.sp8de.com` | chain API endpoint |
| `--expire-sec` | 120 | TAPOS expiration window |
| `--dry-run` | off | sign but do not broadcast |

## How it works (for integrators)

1. `cleos convert pack_action_data` serializes your action data using the contract's
   on-chain ABI — generic over **all** contracts and actions, not just transfers.
2. The script assembles the binary transaction itself (TAPOS from chain head).
3. Digest = `sha256(chain_id_bytes ‖ packed_trx ‖ 32×0x00)`.
4. K1 signed in pure python (secp256k1, RFC6979 deterministic nonce, canonical low-S,
   recid recovery loop) — stdlib only, no external packages.
5. ML-DSA-65 signed via `libquantelope_core.so` (`quantelope_mldsa65_sign_tx`,
   keypair derived from your 32-byte seed, witness serialized to `SIG_MLDSA65_…`).
6. Both signatures ride in one `push_transaction` — the chain matches each signature
   to its authority key. Order doesn't matter.

## Running outside docker

Extract the library once and export the env var:

```bash
docker run --rm --entrypoint cat quantelope-node:v1.0.3-pqc \
  /usr/lib/libquantelope_core.so > libquantelope_core.so   # adjust in-image path if needed
export QUANTELOPE_CORE_LIB=$PWD/libquantelope_core.so
```

Then `python3 hybrid_push_standalone.py …` directly. You still need `cleos` on PATH
(copy it out of the image the same way) for ABI packing.

## Generating ML-DSA keys

Use `mldsa_keygen.py` (in the v1.0.3-pqc release assets). It prints
`mldsa_active_pubkey=PUB_MLDSA65_…` lines and writes `<acct>.active.mldsa65.seed` files.
The pubkey goes into the faucet's hybrid section; the seed file is what this signer needs.

## Failure modes worth knowing

- `unsatisfied_authorization` — wrong keys, or one signature missing/invalid.
- `assertion failure with message: …` — signatures were ACCEPTED; the contract itself
  rejected your action logic (e.g. `cannot transfer to self`). This is success for the
  signing layer — fix the action data.
- txid printed but nothing changed on-chain — speculative execution raced; the tx
  expired before inclusion. Retry (the tool picks fresh TAPOS each run).
