# SP8DE Pre-Mainnet Guardian Committee Roadmap (`Issue #12`)

> **Status:** Approved Pre-Mainnet Architecture Spec (`v1.0`, `2026-12-26`)
> **Scope:** Transitions `qrandom.para` from the Public Testnet `N = 5` fixed ML-KEM-768
> guardian set to dynamic per-ticket `(n = 5, t = 3)` multi-operator committees at
> `N >= 21` independent operators prior to Mainnet Genesis.

---

## 1. Public Testnet Baseline (`N = 5`, Live Today)

- `qrandom.para::validators` holds `5` registered ML-KEM-768 guardians (`qntvalguard1..5`).
- Every encrypted R-30 ticket carries `5 × 1,148-byte` ML-KEM-768 Feldman VSS shares
  (`ticket_commit_builder_v3.py`), verified on-chain via `ackticket` (`5/5` acks within
  `TICKET_PENDING_TTL_SEC = 10 s`).
- Offline generator liveness fallback uses `3`-of-`5` threshold share recovery (`recovticket`).
- External operators can join the testnet guardian pool today via `guardian-packet/` and
  `node-bundle/VALIDATOR_AND_GUARDIAN_ONBOARDING.md` (`10%` QRC fee waterfall via
  `guardrewards`).

---

## 2. Why Per-Ticket Committees Are Required for Mainnet

1. **Ticket payload size (`O(N)` → `O(1)`):** Encrypting one `1,148-byte` ML-KEM-768 share
   for every guardian scales linearly with `N`. At `N = 21` or `N = 50`, per-ticket bandwidth
   and RAM grow unnecessarily when only `n = 5` (`t = 3`) shares are needed per ticket.
2. **Collusion & operator independence:** Even when `k >= 3` `QCicada` generator sticks are
   drawn across distinct `operator_group_id`s via the `La Fortuna` selection formula, a
   beacon's pre-draw secrecy is bounded by the independence of the guardian committee holding
   its `t = 3` recovery threshold.

---

## 3. Target Pre-Mainnet Specification (`N >= 21` Independent Guardians)

### 3.1 Deterministic Per-Ticket `(n = 5, t = 3)` Committee Selection
- **Anchor:** Selected deterministically from the latest finalized epoch `La Fortuna`
  beacon digest (`qrandcfg2.latest_beacon_digest`), the generator account, and a strictly
  sequential non-skippable `ticket_seq` (`seq_num == last_seq_num + 1` or dedicated
  `ticket_seq` counter, eliminating committee-grinding via skipped sequence numbers):
  ```
  committee_seed = SHA256("SP8DE_GUARD_COMM_V1" || epoch_beacon_digest || generator_u64le || ticket_seq_u64le)
  ```
- **Operator Diversity Invariant:**
  - Every registered guardian carries a verified `operator_group_id` (matching generator
    operator-group tagging).
  - At most **1 guardian per `operator_group_id`** may appear in a ticket's `5`-guardian
    committee.
  - Any guardian sharing the ticket generator's own `operator_group_id` is **excluded** from
    that ticket's committee so a single operator can never combine its own stick with a
    guardian seat.
- **Exact Rejection Sampling:** Counter-mode `SHA256(committee_seed || step_u32le || ctr_u32le)`
  with zero modulo bias draws `n = 5` distinct operator groups from the active bonded
  guardian pool (`N >= 21`).

### 3.2 Framing-Proof Share-Leak Slashing (`SP8DE_GUARD_SHARE_V1`)
- To prevent premature collusion/decryption leaks prior to `assignbeacon` reveal deadlines,
  each guardian's decrypted share disclosure is signed under a domain-separated tag:
  ```
  SP8DE_GUARD_SHARE_V1 || chain_id || contract || ticket_id_u64le || guardian_u64le || share_scalar_32b
  ```
- Anyone presenting a valid guardian-signed share before `reveal_deadline` (without a valid
  non-reveal trigger) slashes that guardian's bonded `SPAX` stake (`100%`, Victim-First
  accounting) and removes the guardian from the active pool.

### 3.3 Multi-Operator `recovticket` Fee Routing & Bond-Scaled `k`
- **Recovery bounty routing:** Forfeited generator fees on `RECOVERED_VERIFIED` tickets
  route strictly to the `t = 3` guardians who submitted valid recovery shares for that
  ticket.
- **Bond-scaled `k` (high-value draws):** For high-value draws/pots, `assignbeacon` scales
  required distinct-operator tickets `k` (`3 → 5 → 9..32`, bounded by `MAX_BEACON_TICKETS`)
  relative to the `100,000 SPAX` bond per stick and records `beacons.distinct_group_count`
  explicitly on-chain.

---

## 4. Rollout Gate

| Milestone | Guardian Pool | Committee Shape | Gate |
| :--- | :--- | :--- | :--- |
| **Public Testnet (Live)** | `N = 5` | Fixed `(5, 3)` | Active today (`guardian-packet/` open for external onboarding) |
| **External Testnet Cohort** | `N = 7..15` | Multi-operator `(5, 3)` | `>= 3` independent external operators onboarded |
| **Pre-Mainnet Cutover** | `N >= 21` | Per-ticket `La Fortuna` `(5, 3)` + `SP8DE_GUARD_SHARE_V1` slashing | C++17 host tests + `--network none` full-state rehearsal + external security audit |
