# Contract Releases — SP8DE Quantelope Public Testnet

Live chain: Quantelope Catalysis (`Catalysis 1.0s`, `quantelope-node:v1.2.2-pqc`, `1.0 s` Dual-QC BLS12-381 finality + ML-DSA-65 hybrid consensus)
Canonical `chain_id`: `225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296`
Public RPC: <https://rpc-testnet.sp8de.com>
Public Explorer: <https://explorer-testnet.sp8de.com>

This file tracks every live deployed contract WASM SHA-256 (`get_code_hash`) and ABI on the public testnet so external auditors and generator/validator operators always review exact live code.

---

## 0. Current Dual-Token + Encrypted-Shelf Release (2026-12-26)

| On-chain Account | Module | Live `code_hash` (`/v1/chain/get_code_hash`) | ABI (`act / tbl`) | Source Tree |
|---|---|---|---|---|
| `qrandom.para` | `qrandom_paradice` | `6c9f942e7e0118bdc4e0353743cb790ce9d6b268e54b5bd9129d5cedeadfef07` | `78 / 42` | `contracts/qrandom_paradice/` |
| `spade.migr` | `spade_migr` | `b1766daf3c9ede03351c2626c37d2ea655bf7271a308a85c044baef88d45b386` | `10 / 4` | `contracts/spade_migr/` |

### Highlights (2026-12-26)
- **`qrandom.para` (`6c9f942e…`, superseding earlier `672d7de8…`):** Full `4,SPAX` + `4,QRC` dual-token economy (`45/10/15/15/15` QRC fee waterfall, `QRC <-> SPAX` AMM `ammstate`, winner-take-all Hourly/Daily/Weekly `La Fortuna` jackpots, 80/20 Delegated Stick Bond Vaults `bondvaults`, BP+staker yield `bpstakers`/`stakerdivs`, skip-and-carry `credit_generator_or_vault_qrc`, V4 `committkt4`/`revealtkt2` Tier-B auto-releasing soft probation), plus **unsteerable `La Fortuna` ticket & jackpot selection hardening**:
  - `reqbeacon` + `fulfillreq` (`beaconreqs`, `lafortunasel`): monotonic selection counter `SP8DE_LAFORTUNA_SEL_V2` (`SHA256("SP8DE_LAFORTUNA_SEL_V2" || anchor_32b || LE64(assign_seq))`) with zero caller-supplied `context_32b` steering and pure 64-bit zero-bias rejection sampling;
  - `jpanchors` + `genactivity`: `drawbeacon` auto-latches the first post-`due_ts` finalized beacon digest per due jackpot tier, and `drawjackpot` filters eligibility strictly by recent encrypted ticket availability/reveals (`genactivity`, zero `submitbatch*` coupling) with exact `cadence_sec` schedule advancement.
- **`spade.migr` (`b1766daf…`):** Published for open pre-`init` audit (EIP-191 six-line domain-separated claim message, on-chain pure-C++ Keccak-256 + canonical EIP-2 low-S `secp256k1` recovery, sorted-pair Merkle proof verification, and `1:1 SPX -> SPAX` retirement).
- **External Joiner Packets:** `generator-packet/` synced with `"enable_randpool": false` (encrypted-tickets-only, `0` pre-draw plaintext bits) and `"auto_claimreward"` / `"auto_claimrewards"` dual-key config support; new `guardian-packet/` + `node-bundle/VALIDATOR_AND_GUARDIAN_ONBOARDING.md` + `specs/SP8DE_MAINNET_GUARDIAN_COMMITTEE_ROADMAP.md`.

---

## 1. Historical `qrandom.para` — `4125170e…` (deployed 2026-12-20)

| Field | Value |
|---|---|
| On-chain account | `qrandom.para` |
| `code_hash` (`/v1/chain/get_code_hash`) | `4125170e607dc96914333468ee99721a1006dda921cf6a6391acff69ed223819` |
| ABI | `contracts/qrandom_paradice/qrandom_paradice.abi` (`56` actions / `22` tables) |
| Source tree | `contracts/qrandom_paradice/` + `contracts/wasm_cdt_shim/` |

### What changed since `f2b32b88…` (2026-12-11)
1. **Post-Quantum V3 Ticket Commitments (`31e13be`):** Added `committicket3`, `committkt3`, `revealticket2`, and validator self-service ML-KEM-768 encapsulation key publication (`setvalkey`, `valkeys` table).
2. **Inline Zombie-Ticket Expiration (`b3b7c80`, `QRNG-08`):** Inline `EXPIRED` transition on un-acked tickets past deadline + `prunetickets` relaxation.
3. **Symbol-First `4,SPX` Transfer Dispatch (`78a5ba2`, deployed 2026-12-19 as `42213d7ea20a0b47c78ab59aade17a6307045c7e5890dfda5eb78af0e33cd3e2`):** Fixed `on_transfer` symbol dispatch when `token_contract == spx_token_contract == eosio.token` so `gen_stake`, `cred_escrow`, and `buycred` work natively in single-token `4,SPX` mode.
4. **Single-Token Native `4,SPX` 40/30/20/10 Waterfall & Mode-2 Hardware Provenance Reward Gate (`8630e58`, live `4125170e…`):**
   - On paid utility credit consumption (`debit_credits_and_accrue_fee`): `20%` of gross `SPX` is retired immediately (`10%` direct burn + `10%` Mechanism C burn = `50%` of `20%` treasury share), `10%` net treasury settles immediately, and `70%` accrues in `config.epoch_fee_pool_units`.
   - On `distribute(epoch_id)`: distributes strictly from escrowed `epoch_fee_pool_units` (`40%` generator pool / `30%` validator pool) in `4,SPX` with zero `4,QRNG` mint calls, and routes **100% of the generator reward pool exclusively to non-quarantined Mode-2 (`STICK_ATTEST_ENCLAVE_BOUND = 2`) hardware-bound QCicada sticks** whenever any Mode-2 stick exists on-chain.

---

## 2. Live `paradice.app` — `06af4236…` (deployed 2026-12-21)

| Field | Value |
|---|---|
| On-chain account | `paradice.app` |
| `code_hash` (`/v1/chain/get_code_hash`) | `06af42365e5b676f2e47c6840ace832a0d775b6179d979c874fc0551eb59788f` |
| WASM size | `1,025,608` bytes |
| ABI | `contracts/paradice/paradice.abi` (`106` actions / `27` tables) |
| Source tree | `contracts/paradice/` + `contracts/wasm_cdt_shim/` |

### What changed
1. **V1 6-Max Utility-Credit Gate:** `starthand` on V1 (`V1_BLIND_ZOOM`) tables draws solely via paid `qrandom.para` utility credits without requiring legacy `paradice.app::tickets` rows.
2. **WASM32 Native-`i64` Ristretto255 + Signed 6-Bit Pippenger MSM:** Replaced `__uint128_t` 51-bit limb field arithmetic (which lowered to software `__multi3` on `wasm32`) with pure native-`i64` 26-bit-split `GF(2^255 - 19)` arithmetic, word-folded `scalar_reduce_64`, `point_add_z1`, and a 43-window signed 6-bit Booth Pippenger multi-scalar multiplication so 52-card Chaum-Pedersen DLEQ batch verification (`rekeyslots`) executes comfortably inside the `350,000 us` Savanna transaction CPU budget.
3. **`wasm_cdt_shim` `multi_index::erase` End-Sentinel Fix:** Treated all negative `db_next_i64` sentinels (`-1`, `-2`) as `end()` during final-row table erasure in `settlehand`.

---

## 3. All Live Deployed Protocol Contracts (Verified 2026-12-21 via `/api/v2/contracts-audit`)

| Account | Module | ABI (`act / tbl`) | Live `code_hash` (`SHA-256`) |
|---|---|---|---|
| `eosio` | `quantelope_system` | `18 / 4` | `9f9f9c4443acb64a...` (verify full 64-hex via `/api/v2/contracts-audit`) |
| `eosio.token` | `eosio.token` | `4 / 2` | `63880d2f00b7c791...` |
| `qrandom.para` | `qrandom_paradice` | `56 / 22` | `4125170e607dc96914333468ee99721a1006dda921cf6a6391acff69ed223819` |
| `paradice.app` | `paradice` | `106 / 27` | `06af42365e5b676f2e47c6840ace832a0d775b6179d979c874fc0551eb59788f` |
| `spade.cert` | `spade_cert` | `18 / 7` | `1817703aa099a77f...` |
| `spade.gov` | `spadegov` | `18 / 6` | `b8d1e8e721a5a349...` |
| `spade.roul` | `sp8de_roulette` | `16 / 5` | live on-chain (`/v1/chain/get_code_hash`) |
| `spade.bj21` | `sp8de_blackjack` | `20 / 6` | live on-chain (`/v1/chain/get_code_hash`) |
| `spade.arcade` | `sp8de_arcade` | `24 / 7` | live on-chain (`/v1/chain/get_code_hash`) |
| `spade.chess` | `sp8de_chess` | `16 / 6` | live on-chain (`/v1/chain/get_code_hash`) |
