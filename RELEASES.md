# Contract Releases — SP8DE Quantelope Public Testnet

Live chain: **Quantelope Catalysis (`Catalysis 1.0s`)** (`quantelope-node:v1.2.2-pqc`, `0.5 s` blocks, `1.0 s` Dual-QC BLS12-381 finality + `K1 + ML-DSA-65` hybrid threshold-2 accounts)
Canonical `chain_id`: `225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296`
Public RPC: <https://rpc-testnet.sp8de.com>
Public Explorer & Live Contract Audit: <https://explorer-testnet.sp8de.com> (`/api/v2/contracts-audit`)

Every SP8DE-compiled contract below builds deterministically from `contracts/` via `zig 0.14.0` (`wasm32-freestanding -std=c++17 -O2 -fno-exceptions -fno-rtti -Wl,--no-entry -Wl,--export=apply`) to the **exact** live `/v1/chain/get_code_hash` SHA-256 digest on-chain (`14/14` deployed accounts).

---

## 0. Current Live `14/14` Contract Release (`2026-12-26` `SPAX` Gate & 2-Step `reqbeacon` Cutover)

| On-Chain Account | Source Tree (`contracts/`) | ABI (`act / tbl`) | Live `code_hash` (`/v1/chain/get_code_hash`) |
|---|---|---|---|
| `eosio` | `contracts/quantelope_system/` | `20 / 5` | `8e1c5ace816dcddae92120f3b17963d1f5044d8f01dedcbeb9e79df8835f66e4` |
| `eosio.token` | *(stock Antelope reference token: `4,SPAX` / `4,QRC`)* | `5 / 2` | `1131248e7654a98bc7eb1c58d74bc53fb49d0d6522e73b6992c3e91502967f82` |
| `qrandom.para` | `contracts/qrandom_paradice/` | `81 / 44` | `d8301a5ca9e67870d6af5ff21b358768ff729589a673d44c671aadc7ca4fd596` |
| `paradice.app` | `contracts/paradice/` | `109 / 30` | `aa3a165537df50898c987e9da20962f448fe5a005ecd63dfde558c06f8bb6a13` |
| `spade.migr` | `contracts/spade_migr/` | `10 / 4` | `b1766daf3c9ede03351c2626c37d2ea655bf7271a308a85c044baef88d45b386` |
| `spade.cert` | `contracts/spade_cert/` | `19 / 7` | `9c6c5b1dde65f48b323df259ae44cda1e035f0c71eb951bdd50dc0dd36658f9d` |
| `spade.gov` | `contracts/spadegov/` | `21 / 9` | `212c4f25efeba828baae1d41a1a50b232b895a1008318d14e3fd70f71db63247` |
| `spade.guard` | `contracts/agentguard/` | `14 / 5` | `eb2dcf857300965aea1a82a295b1e8d75bf342c544049370cb9362bccdb5ddd9` |
| `spade.l1g` | `contracts/l1guardian/` | `17 / 10` | `7aeb68c147da807c13b21c1d4848171ffc7b3fd55a13d49bef1c7741abbf528d` |
| `spade.htlc` | `contracts/sp8de_htlc/` | `15 / 4` | `6db469ecf5439da936732fcd5fcc1672a8255812c0d59f6c630af9f3c12a6426` |
| `spade.roul` | `contracts/sp8de_roulette/` | `20 / 8` | `1cec3af085fdfa9c0df640382dc508f8d2fade12cea8bd75b7c16cc23e6ba619` |
| `spade.bj21` | `contracts/sp8de_blackjack/` | `29 / 8` | `7e51f1fb93bf51a8ce53b5172625587a2662194033e40eda0d066e120a9ce5b8` |
| `spade.arcade` | `contracts/sp8de_arcade/` | `29 / 9` | `7513d74b33bc3b819249f38f7faac62d602f36f65a12740c588f2781e9403f36` |
| `spade.chess` | `contracts/sp8de_chess/` | `21 / 7` | `4bc30cb7bfe80d87cd9ed07bc0e19f1d0af0af60e78e58f058a089e92bff56b9` |

### What Shipped in `qrandom.para` (`d8301a5c…`) + Game SDK (`1cec3af0…` / `7513d74b…` / `7e51f1fb…` / `4bc30cb7…`)
1. **Protocol-Wide `SPAX` Staking & Bond Gate (`spaxgate` singleton, `setspaxgate`):**
   - **Guardian `50,000.0000 SPAX` Bond Gate (`enforce_guardian_spax_bond = 1`):** Cross-reads `spade.l1g::guardians` so only active bonded guardians (`>= 50,000.0000 SPAX`) can call `ackticket` or accrue `10%` `guardrewards`.
   - **Consumer `>= 1.0000 SPAX` Stake Gate (`enforce_consumer_spax_stake = 1`):** Requires `>= 1.0000 SPAX` staked across `eosio::voters`, `spade.gov::govstakes`, `qrandom.para::bondbackers`, or `spade.l1g::guardians` before purchasing or consuming randomness (`buycred`, `reqbeacon`, `draw5`, etc.). Faucet-created accounts automatically receive `50.0000 SPAX` staked (`10` NET + `40` CPU via `eosio::delegatebw` with `transfer=true`).
2. **2-Step Encrypted Beacon Request Enforcement (`enforce_two_step_reqbeacon = 1`):**
   - Direct 1-step `assignbeacon` is restricted to `qntcrank1111` / admin / verifier. External consumers use the commit-after-request 2-step lane (`reqbeacon` → post-request anchor beacon → `fulfillreq` → `drawbeacon`), implemented end-to-end in `consumer/infra/qrn_engine/qrng_consumer.py` (`stake` + `reqbeacon` subcommands).
3. **Commit-Before-Bet Beacon Provenance (`beaconmeta` table) & Inactive BP Pruning (`prunebpstkr`):**
   - `qrandom.para::beaconmeta` records exact `assigned_at` and `distinct_group_count` per drawn beacon, and `sp8de_game_sdk` (`entropy_pool_policy.hpp`) verifies both pre-bet ticket commitment (`[CRIT-02]`) and post-bet `beaconmeta.assigned_at` across Roulette, Blackjack, Arcade, and Chess.
   - `prunebpstkr` cleans stale `0-stake` non-producer rows from `bpstakers`.
4. **Full System & L1 Guardian Sources Published (`eosio` `8e1c5ace…` & `spade.l1g` `7aeb68c1…`):**
   - `contracts/quantelope_system/` (`regproducer`, `regpqfinkey` FIPS-204 `QUANTELOPE_PQFIN_POP_V1` verification, `approveprod` automatic schedule push, `delegatebw` `transfer` semantics) and `contracts/l1guardian/` (3-of-5 FROST Taproot guardian `50,000.0000 SPAX` bond & fraud-proof slashing) are now published alongside updated `node-bundle/VALIDATOR_AND_GUARDIAN_ONBOARDING.md`.
