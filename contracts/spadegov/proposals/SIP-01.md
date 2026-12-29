# SIP-01: Public Testnet Multi-Operator Parameters & `45 / 10 / 15 / 15 / 15` `QRC` Waterfall

- **On-Chain Proposal Account & ID:** `spade.gov::proposals` — `proposal_id = 1`
- **Creation Transaction:** `efb7224c4cc611338980b1f4c3b986ced7787ec9b3d0e52552c7d963507ba13c` (`2026-12-27T03:19:05Z`)
- **Voting Window:** `2026-12-27T03:19:05Z` → `2027-01-03T03:19:05Z` (`604,800 s` / `7 days`)
- **Category:** `1` (`TREASURY_GRANT` enum value in `spadegov.hpp`, used as an advisory Parameter Ratification Referendum; `quorum_bps = 500` [`5%`], `pass_bps = 6000` [`60%`])
- **On-Chain `content_hash` (`SHA-256`):** `162ca0b560692beada0df6744a3966546cbff6d580e3751248aac137b65a9734`
- **On-Chain `target_action_hash`:** `0000000000000000000000000000000000000000000000000000000000000000` *(advisory/ratification referendum over already-active Phase 1 parameters; no queued `eosio.msig` payload bound)*

> **Implementation Note (Contract-Truth Alignment):** On-chain `category = 1` maps to `proposal_category::TREASURY_GRANT` in `spadegov/include/spadegov/spadegov.hpp` (which enforces the exact same `STANDARD_QUORUM_BPS = 500` [`5%`] quorum and `STANDARD_PASS_BPS = 6000` [`60%`] pass thresholds as `STANDARD_PARAM = 0`). Because `target_action_hash` is all-zero (`0x00…00`), zero `eosio.msig` transfer is queued and Proposal `#1` operates strictly as an advisory ratification referendum over the creation-time (`2026-12-27T03:19:05Z`) Phase 1 baseline. The canonical 127-byte `content_hash` preimage in `SIP-01.preimage.txt` is unchanged.

## 1. Byte-Exact `content_hash` Verification

The exact 127-byte canonical preimage committed in `spade.gov::proposals[1].content_hash` is stored in `SIP-01.preimage.txt` (no trailing newline):

```bash
sha256sum contracts/spadegov/proposals/SIP-01.preimage.txt
# Expected:
# 162ca0b560692beada0df6744a3966546cbff6d580e3751248aac137b65a9734  contracts/spadegov/proposals/SIP-01.preimage.txt
```

Or directly via Python:

```python
import hashlib
preimage = b"SIP-01: Ratify Quantelope Catalysis 1.0s Multi-Operator Validator Bonds, n=5 Guardian Committees & 45/10/15/15/15 QRC Waterfall"
assert hashlib.sha256(preimage).hexdigest() == "162ca0b560692beada0df6744a3966546cbff6d580e3751248aac137b65a9734"
```

---

## 2. Ratified Phase 1 Multi-Operator Parameters

1. **Consensus & Validator Own-Bond Gate (`eosio::valgate` + `qrandom.para::bpgate`):**
   - `min_validator_spax_units = 1,000,000,000` (`100,000.0000 SPAX` own staked bond; locked while `approved || slashed` with 72-hour `undelegatebw` / `refund` unbonding).
   - `max_validators_per_group = 1` active scheduled Dual-QC finalizer per `operator_group_id` (additional approved validators in the same group form the live standby queue).
   - `qc_weight_bps = 5000`, `min_qc_participation_bps = 5000` (`50%` blocks produced + `50%` Catalysis Dual-QC signatures across the full 6-hour epoch).
2. **Per-Ticket Rotating `(n = 5, t = 3)` `La Fortuna` Guardian Committees (`qrandom.para::guardcfg` + `spaxgate`):**
   - `committee_size_n = 5`, `threshold_t = 3`, `ack_quorum = 5`, `max_per_operator_group = 2` (`< threshold_t = 3`).
   - `min_guardian_spax_units = 500,000,000` (`50,000.0000 SPAX` active `spade.l1g::guardians` bond).
   - `miss_exclude_threshold = 3`, `exclusion_cooldown_sec = 300` (`5 min` base guardian exclusion cooldown), alongside `V4_TICKET_PENDING_TTL_SEC = 30` (`30 s` `PENDING_VERIFY` ack deadline).
3. **Canonical `45 / 10 / 15 / 15 / 15` `QRC` Revenue Waterfall (`qrandom.para`):**
   - **`45%` (`4,500 bps`):** Active Block Producers + `SPAX` Voter-Stakers (`bpstakers` / `stakerdivs`).
   - **`10%` (`1,000 bps`):** Bonded Threshold Guardians (`guardrewards`, pro-rata by `guardmeta.epoch_acks` + forfeited non-reveal recovery bounties).
   - **`15%` (`1,500 bps`):** Physical `QCicada` Generators — Direct Encrypted Ticket Sales (`1/k` across the `k >= 3` sticks selected by the `La Fortuna` selection formula; `0 QRC` for unbought `randpool` uploads; `80/20` Open-Access Stick Bond Vaults supported).
   - **`15%` (`1,500 bps`):** Physical `QCicada` Generators — Winner-Take-All Quantum Jackpots (`30%` Hourly / `45%` Daily / `25%` Weekly).
   - **`15%` (`1,500 bps`):** Permanent `QRC` Burn (`12%`) + Protocol Reserve (`3%`).

---

## 3. Bicameral Governance Evaluation (`House 1` + `House 2`)

With `spade.gov::symcfg2.two_house_enabled = 1`, `finalizeprop(caller, 1)` evaluates both houses:
1. **House 1 — `SPAX` Stake & Hardware Bond House (`spade.gov::proposals` + `ballots`):**
   - Voters cast/update hybrid-signed `spade.gov::castvote(voter, 1, choice)` (`1 = YES`, `2 = NO`, `3 = ABSTAIN`) weighted by `govstakes` (`staked_at <= created_at`) plus active non-quarantined `qrandom.para::generators` bond weight.
2. **House 2 — Hardware Operator Group House (`spade.gov::castopvote` -> `ophousev` & `ophtally`):**
   - One active non-quarantined generator per distinct `qrandom.para::genmeta.operator_group_id` casts `spade.gov::castopvote(operator_account, 1, choice)`.
   - Requires `>= 50%` participation of active distinct operator groups and `yes_groups > no_groups`.
   - Inspect live House 2 tallies via:
     ```bash
     curl -s https://rpc-testnet.sp8de.com/v1/chain/get_table_rows \
       -H "User-Agent: SP8DE-Verifier/1.0" -H "Content-Type: application/json" \
       -d '{"json":true,"code":"spade.gov","scope":"spade.gov","table":"ophtally","limit":10}'
     curl -s https://rpc-testnet.sp8de.com/v1/chain/get_table_rows \
       -H "User-Agent: SP8DE-Verifier/1.0" -H "Content-Type: application/json" \
       -d '{"json":true,"code":"spade.gov","scope":"1","table":"ophousev","limit":20}'
     ```
