# R-30: Seed Provenance, `committkt4` / `revealticket2`, Encrypted Ticket Market (`SPAX` + `QRC`), Fault Probation, and `hwbatches` Governance Specification

- **Status:** Finalized engineering specification for rehearsal (`v2.1` — incorporates external design-review refinements from `sp8de-exchange` Issues `#2`, `#3`, `#4`, `#9`, `#10`, `#11`, `#12` and canonical [`SP8DE_SPAX_QRC_TOKENOMICS_V1.md`](./SP8DE_SPAX_QRC_TOKENOMICS_V1.md))
- **Scope:** `qrandom.para`, `paradice.app` / house-game settlement, `infra/devreg/devreg_server.py`, `infra/devreg/two_tier_registry.py`, `infra/hw_daemon/sp8de_hw_bridge.py`, `infra/hw_daemon/sp8de_hw_daemon.py`, `cpp/daemons/sp8de_daemon_http.hpp`
- **Hard Protocol Rule (`ZERO-PRNG-01`):** Zero pseudo-randomness anywhere in SP8DE — every encrypted-ticket market draw and `La Fortuna` lottery selection uses strictly physical photonic quantum entropy.
- **Companion hardening already landed & live:**
  - Hardened DevReg `/bind-account` lock (`403`), `/health` minimal `{"status": "ok"}`, `usedqc51` serial-vs-`frame_id` lookup fix, and `hwbatches` `batch_id = 2` live (`5` Batch-A sticks)
  - Mandatory user confirmation gate on `:7852` (`/v1/sign`, `/v1/reggenhw2-proof`, `/api/hw/generate-bip39-24words`), `"reggenhw2"` in `HIGH_VALUE_ACTIONS`, and 13 unified canonical `ALLOWED_ORIGINS` across Python, C++, and VS Code Studio
  - Public `Tier-2 / Batch-B` client OTP burning and host `0xF0..0xF3` write opcodes disabled fail-closed in `two_tier_registry.py` and `provision_or_enroll_qcicada.py` (`#11`)
  - `R-35` public RPC physical isolation (`rpc-testnet.sp8de.com` -> DMZ edge `sp8de-observer-edge` / passive `sp8de-seed` backup) + `R-36` `1.0 req/s` read-only `sp8de-audit-rpc-proxy.service` on the core validator host

---

## 1. Executive Summary

This specification closes the architectural gap between **entropy leakage** (whether an on-chain attestation frame discloses the secret seed `a0`) and **entropy origin** (whether `a0` and `randpool` words were genuinely produced and signed by an enrolled physical QCicada photon source across independent operators).

It specifies:
1. **Leakage vs. Origin (`§2`)** and **Crypta Labs `v1.8` silicon facts (`§3`)**: zero external input to `0x51`, no planned `v2` challenge-response firmware (`#10`), factory-internal `0xF7` P-256 key generation (`0xF0..0xF3` strictly prohibited, `#11`), explicit pre-buffering limits, transaction freshness vs. Antelope TaPoS, and hardware/software supply-chain defense-in-depth.
2. **Ticket Provenance, Recovery & Beacon Redraw (`§4`)**: `committkt4` dual-digest binding (`seed_frame_digest != attest_frame_digest`, both burned in `usedqc51` at commit), `96 B` (`32B frame || 64B low-S R1 sig`) encrypted inside ML-KEM-768 guardian shares, on-chain P-256 verification in both `revealticket2` **and** `recovticket`, `FAULT_UNVERIFIED` hard slash + beacon exclusion, and mandatory `drawbeacon` full-set redraw on ticket exclusion (`#2`).
3. **Bounded Rolling `usedqc51` Anti-Replay Window (`§4.4`)**: sized to an explicit RAM budget (`floor_frame_id` / `pruneqc51` rolling window, never described as permanent retention) given empirical Mode-2 frame rates (`~1,100+ rows/hr` per two sticks, `#2`).
4. **On-Chain `submitbatch3` Derivation, Pool Caps & Commit-Before-Bet Game Settlement (`§5`)**: domain-separated SHA-256 `randpool` derivation, disabling `submitbatch2` for Mode-2 at cutover, `source_ver` + provenance tags on `randpool`, per-generator / per-`operator_group_id` batch-size & occupancy caps, and moving value-bearing house-game draws to commit-before-bet multi-operator beacons (`#3`).
5. **`operator_group_id` Beacon Diversity & Two-Tier Fault / Automatic Probation State Machine (`§6`)**: `k >= 3` distinct `operator_group_id`s per beacon (`#4`), `30 s` v4 post-assignment reveal window (`V4_TICKET_REVEAL_WINDOW_SEC = 30`, `§4.2`), strict separation of cryptographic/quality hard faults vs. liveness timeouts, and automatic in-contract evidence-based probation release (`>= 15 min`, `>= 200` clean frames, `>= 3` timely test ticket cycles) with zero admin/`reportqual` lock (`#9`).
6. **`pubhwbatch`, `CA_V2`, `revokestick`, and Retail Mainnet Trust Anchor (`§7`–`§8`)**.

---

## 2. Leakage vs. Origin Analysis

| Property | Question Answered | Status | Mechanism / Closure |
| --- | --- | --- | --- |
| **Leakage (`a0 != attest_frame`)** | Can an observer reading the commit-time attestation frame reconstruct the hidden commit-reveal seed `a0`? | **Closed** (`1642578`) | Two-frame separation: the `0x51` attestation frame published at commit is distinct from the secret seed frame; `a0` is never derivable from `attest_frame`. |
| **Ticket Origin (`a0` from enrolled QCicada)** | Can a host substitute CSPRNG/IDQ bytes in `revealticket` or commit unverifiable shares that enter a beacon via `recovticket`? | **Closed by `committkt4` + `revealticket2` + `recovticket` check** | Both direct reveals and guardian-recovered payloads must present a `96 B` (`32B || 64B sig`) seed frame matching `ticket.seed_frame_digest` and recovering to `gensticks.stick_pubkey_r1`. |
| **Pool Origin (`randpool` from `0x51` frame)** | Can a Mode-2 host sign a real `0x51` frame while supplying chosen `values[]` in `submitbatch2`? | **Closed by `submitbatch3`** | `submitbatch3` accepts only the `0x51` frame + stick sig + enclave sig and derives the 16 `uint16_t` `randpool` words deterministically on-chain via domain-separated SHA-256. |
| **Post-Bet Selective Submission (`randpool`)** | Can a fast generator pre-compute outcomes on buffered `0x51` frames and race to land the first post-bet `randpool` row? | **Closed by Commit-Before-Bet Beacons (`§5.3`)** | Value-bearing house-game draws consume beacons whose `k >= 3` tickets (distinct `operator_group_id`s) were committed **before** `bet_committed_at` and revealed **after** `bet_committed_at`. |

---

## 3. Crypta Labs `v1.8` Hardware Facts, Pre-Buffering Limits & Supply-Chain Model

### 3.1 Off-the-Shelf `v1.8` Silicon Facts (`#2`, `#10`, `#11`)
1. **`0x51` (`CMD_SIGNED_READ`) input & payload:** On Crypta Labs `QCicada v1.8` firmware (`SW 0x5000A`, `core 0x1000A`), opcode `0x51` accepts only a 2-byte length (`32 B`) and **zero host challenge/nonce bytes**. The stick signs **only** the 32 internal SHA-256-conditioned (`postprocess == 0`) photonic random bytes — there is no signed device counter or timestamp.
2. **No `v2` challenge-response firmware (`#10`):** No custom `v2` firmware exists or is planned with Crypta Labs. All SP8DE security guarantees on testnet and mainnet are engineered to hold strictly on off-the-shelf `v1.8` silicon without assuming future firmware changes.
3. **Factory-internal P-256 key generation & `0xF0..0xF3` prohibition (`#11`):**
   - Verified across Crypta Labs' official C&C driver (`qcicada_qcc.py`), our 2024 registration tools (`cert-chip-writer`), and all 7 live enrolled sticks (`551`, `567`, `110`, `111`, `534`, `554`, `573`): every stick arrives from Crypta Labs manufacture with its `dev_auth` P-256 keypair (`0xF7` `get_dev_auth_pubkey()`) **already generated inside the MCU**, and 2024 registration wrote only the 64-byte CA signature into `0xF4` (`protocol_ca`, `program=1`).
   - Because MCU ROM source is proprietary to Crypta Labs, SP8DE treats unlocked `0xF0..0xF3` opcodes as untrusted: **`0xF0..0xF3` are unconditionally refused in `SafeQCicadaSession`, and public/client `Tier-2 Batch-B` OTP burning is disabled (`two_tier_registry.py`, `provision_or_enroll_qcicada.py`)**. Mode-2 (`reggenhw2`) enrolls only already-locked `Batch-A` sticks included in an on-chain `pubhwbatch` Merkle root.
4. **Retired 2024 CA non-trust invariant (`#11` follow-up):**
   - Because the legacy 2024 client registration script briefly received the 2024 CA signing key in `/tmp` to burn `0xF4`, **any `0xF4` / `0xF9` signature under the 2024 CA is treated as zero cryptographic evidence of hardware authenticity**.
   - Device authenticity rests **exclusively** on inclusion of `(serial, hw_rev, stick_pubkey_r1)` in an on-chain `pubhwbatch` Merkle root + HSM-sealed 2026 `CA_V2` enrollment proof + live single-use `0x51` challenge signature.
   - Verified across all off-chain services: `sp8de-devreg` (`--hardened`, 2026 `CA_V2` + explicit `batcha1-registry.json` / `hwbatches` Merkle leaf check), `sp8de-faucet` (`qcicada_fastlane_enabled = false`), `:7852` hardware bridge (`EphemeralMemoryP256Signer` local session self-check only), and Explorer accept **zero** 2024 CA signatures.

### 3.2 Explicit Pre-Buffering Limits & Freshness vs. Antelope TaPoS (`#2` pts 5–6)
- **What `v1.8` single-stick provenance DOES prove:** Every accepted frame originated inside the enrolled physical QCicada stick's internal entropy + P-256 pipeline and has not been replayed within the active `usedqc51` rolling window.
- **What `v1.8` single-stick provenance CANNOT prevent:** A host can pre-read and buffer genuine `0x51` frames from its live stick hours earlier and submit/reveal them later (including after the stick disconnects).
- **Transaction freshness vs. pre-buffering (`#2` pt 6):** Outer Antelope transactions already enforce `trx.expiration` and TaPoS (`tapos_block_num` / `tapos_block_prefix`), while inner enclave preimages bind `chain_id`, `contract_self`, `generator`, and strictly monotonic `seq_num` (`seq_num > generators.last_seq_num`). Because the host controls its hot enclave key alongside any pre-buffered `0x51` frames, adding a duplicate TaPoS block prefix inside the enclave signature preimage adds nothing against host pre-buffering and is omitted; transaction-level replay/expiry is handled by Antelope TaPoS + `seq_num`.
- **Where pre-buffering IS defeated (`La Fortuna` limits):**
  1. `La Fortuna` (`SHA256(a0_1 || a0_2 || ... || a0_k || context)`) defeats pre-buffering **only** for multi-ticket beacons where `k >= 3` sticks belong to **distinct `operator_group_id`s (`§6.1`)** and at least one participating operator is honest.
  2. `La Fortuna` covers **beacons only**, never single-row `randpool` cursor draws (`§5.3`).

### 3.3 Supply-Chain Defense-in-Depth (`#11`)
A genuine factory key and certificate still cannot detect a physical or firmware implant placed between the photonic shot-noise source and the signing MCU prior to delivery. Protocol security therefore enforces three operational controls:
1. **Multi-operator, multi-batch mixing (`§5.3`, `§6.1`):** Value-bearing draws never trust a single stick or single operator; they mix `k >= 3` sticks from distinct `operator_group_id`s (sourced across independent batches/channels where possible).
2. **Reproducible & signed software supply chain:** `generator-packet` archives, the `:7852` local hardware bridge, Android APKs, and contract WASM32 builds publish pinned SHA-256 manifests (`RELEASES.md`, `/api/v2/contracts-audit`, `.apk.sha256`) and signed release tags so operators verify every update before running it near keys or sticks.
3. **Approved hardware procurement policy:** Only sticks procured directly from Crypta Labs (`qrng.xyz`) or named authorized distributors with intact tamper seals are eligible for `pubhwbatch` inclusion; grey-market or unsealed sticks are excluded.

---

## 4. Ticket Commit, Provenance Reveal, Guardian Recovery & Rolling `usedqc51`

### 4.1 `committkt4`: Dual `0x51` Digest Commit & Guardian Share Payload (`#2` pts 1–2)
At commit time (`qrandom.para::committkt4`), the generator draws **two distinct** `0x51` frames from its physical QCicada stick:
1. **Attestation frame (`attest_qc51_96b = attest_frame_32b || attest_sig_64b`):** Published in `committkt4` to prove live stick signature validity at commit; `attest_frame_digest = SHA256(attest_qc51_96b)`.
2. **Secret seed frame (`seed_qc51_96b = seed_frame_32b || seed_sig_64b`):** Kept private until reveal!
   - `seed_frame_digest = SHA256(seed_qc51_96b)` is stored in its own `checksum256 seed_frame_digest` field on the `tickets` row.
   - **Mandatory distinctness & commit-time burn:** Contract asserts `seed_frame_digest != attest_frame_digest`, asserts neither digest exists in `usedqc51`, and burns **both** digests into `usedqc51` atomically at **commit** time.
   - **Guardian ML-KEM-768 shares:** Instead of encrypting an unconstrained 32-byte `a0`, the generator threshold-splits and encrypts the full `96 B` `seed_qc51_96b` (`32B frame || 64B canonical low-S R1 sig`) across the 5 guardian shares so `recovticket` can enforce identical hardware-origin verification if the generator fails to reveal.
   - **Strict non-skippable per-chip ticket counter (`#12` forward-compatibility):** `committkt4` enforces `ticket_seq == gen.last_ticket_seq + 1` (separate from batch `seq_num`) so generators cannot skip ticket sequence numbers to steer future deterministic per-ticket `(5, 3)` guardian committee assignments.

### 4.2 Three Distinct Ticket Timers & `revealticket2` Provenance Verification (`#2`, `#9`)
`R-30 v2.1` cleanly separates the three lifecycle timers previously overloaded onto `TICKET_PENDING_TTL_SEC` (`10 s`) and `TICKET_AVAILABLE_TTL_SEC` (`3600 s`). **These separated `30 s` windows apply to v4 (`committkt4` / `ticket_format_ver = 4`) tickets only** — see the implementation-status note below:
1. **`V4_TICKET_PENDING_TTL_SEC = 30U` (`30 s`):** Window after `committkt4` for `5/5` Guardians to `ackticket` (`PENDING_VERIFY -> AVAILABLE`). Missing this window expires the ticket penalty-free.
2. **`TICKET_AVAILABLE_TTL_SEC = 3600U` (`3600 s`):** Unbound shelf-life of an `AVAILABLE` encrypted ticket waiting in the market to be purchased/assigned (all ticket formats).
3. **`V4_TICKET_REVEAL_WINDOW_SEC = 30U` (`30 s`):** Post-`assignbeacon` reveal deadline (`AVAILABLE -> COMMITTED`, `reveal_deadline = now + 30`). Covers ~10–15 daemon poll loops and 5 distinct BP 6-second turns while ensuring games and beacons never wait 1 hour for automatic `recovticket` guardian rescue.

**Implementation status & timer applicability per ticket format (`v2.1.1` clarification, `#2` follow-up):** In live `qrandom.para` (`code_hash = c7ad4fb4…`) the `30 s` windows above are implemented as the v4-only constants `V4_TICKET_PENDING_TTL_SEC = 30U` and `V4_TICKET_REVEAL_WINDOW_SEC = 30U` (`qrandom_paradice.hpp:59-60`). The specification constant name `TICKET_ASSIGNED_REVEAL_TTL_SEC` used in `§4.2`/`§6.2` corresponds to on-chain `V4_TICKET_REVEAL_WINDOW_SEC`; no constant of that exact name exists in the contract source. Legacy **v3** tickets (`committkt3`) instead keep the pre-v2.1 timers: `TICKET_PENDING_TTL_SEC = 10U` (`10 s` guardian ack window) and `TICKET_AVAILABLE_TTL_SEC = 3600U` reused as the post-`assignbeacon` reveal window (`1 h`). Per-format timer matrix:

| Timer | v3 (`committkt3`) | v4 (`committkt4`) |
| --- | --- | --- |
| Guardian ack window after commit | `10 s` (`TICKET_PENDING_TTL_SEC`) | `30 s` (`V4_TICKET_PENDING_TTL_SEC`) |
| Unbound market shelf-life | `3600 s` (`TICKET_AVAILABLE_TTL_SEC`) | `3600 s` (`TICKET_AVAILABLE_TTL_SEC`) |
| Post-`assignbeacon` reveal deadline | `3600 s` (`TICKET_AVAILABLE_TTL_SEC` reuse) | `30 s` (`V4_TICKET_REVEAL_WINDOW_SEC`) |

v3 tickets remain accepted during the transition window; the retirement timeline and migration path for external generator packets are governed by `§4.2` transition policy announced in the operator channel (see generator-packet `RELEASES.md`).

```cpp
ACTION revealticket2(
    eosio::name         generator,
    uint64_t            ticket_id,
    eosio::checksum256  seed_frame_32b,    // raw 32B frame from QCicada 0x51
    eosio::signature    seed_stick_sig_r1  // compact low-S SIG_R1_ (recovers to raw 64B sig + pubkey)
);
```
1. `require_auth(generator)`; assert ticket `ticket_id` belongs to `generator`, is `COMMITTED` (or `PROBATION_COMMITTED`), and `now < ticket.reveal_deadline` (`30 s` post-assignment window).
2. Extract canonical low-S `64 B` `(r || s)` from `seed_stick_sig_r1`, reconstruct `seed_qc51_96b = seed_frame_32b || sig_64b`, and assert `SHA256(seed_qc51_96b) == ticket.seed_frame_digest`.
3. Verify `eosio::assert_recover_key(sha256(seed_frame_32b), seed_stick_sig_r1, genstick.stick_pubkey_r1)` and assert `genstick.device_serial` is not in `revokedsticks`.
4. Derive `a0` deterministically on-chain (no caller-supplied `a0`):
   ```text
   a0 = SHA256("SP8DE_SEED_A0_V1:" || chain_id_32b || ticket_id_le64 || chip_id_le64 || ticket_seq_le64 || seed_qc51_96b)
   ```
5. If `generator` is in `PROBATION` (`§6.2`), increment `probation_ticket_cycles` and mark ticket `PROBATION_VERIFIED` (`0 QRC` reward, never eligible for `drawbeacon`). Otherwise mark `REVEALED`, credit the generator's **`15%` (`1/k`) Direct Encrypted Ticket Sale `QRC` reward** + record its `La Fortuna` Quantum Jackpot entry (`SP8DE_SPAX_QRC_TOKENOMICS_V1.md §3`).

### 4.3 `recovticket` & `drawbeacon`: Fixed Set (No Redraw), Fee Forfeiture on Timeout, Full Bond Confiscation on `FAULT_UNVERIFIED` (`#2`, `#9`)
1. **Why `drawbeacon` NEVER redraws on liveness non-reveal (`#2` correction):**
   - Because `assignbeacon` locks a fixed ticket set (selected via `La Fortuna` physical photonic entropy across distinct `operator_group_id`s) and `recovticket` reconstructs the **exact same pre-committed `seed_qc51_96b`** from `3-of-5` guardian shares after `30 s`, withholding a reveal **cannot** alter the beacon outcome.
   - Redrawing a fresh ticket set on non-reveal would *hand* a withholding generator a reroll option! Therefore, **`drawbeacon` keeps the fixed assigned ticket set and uses the guardian-recovered seed (`RECOVERED_VERIFIED`) with zero redraw**.
2. **`recovticket` hardware-origin verification & two-outcome resolution (never bricks `pendbeacons`):**
   - **Valid reconstructed `96 B` frame & P-256 stick signature (`RECOVERED_VERIFIED`):**
     - Genuine liveness timeout (could be ISP drop or external RPC/network DoS).
     - **Tokenomic resolution:** The offline generator earns **`0 QRC` — its `15%` (`1/k`) direct ticket-sale `QRC` reward is paid directly to the recovering Guardians** (`sp8de-recovery` always-on daemon SLA `< 5 s` past the `30 s` deadline).
     - **1-miss grace + Tier-B Probation (`§6.2`):** First non-reveal within a `10-minute` rolling window increments `recent_miss_count` without probation (absorbing shared RPC blips); a second miss enters **Tier-B Automatic Probation** — **zero `SPAX` bond slash and zero manual admin lock**.
   - **Invalid signature or `seed_frame_digest` mismatch after valid per-share `share_commitments` check (`FAULT_UNVERIFIED`):**
     - Provable cryptographic fraud (only the committing generator could have encrypted bad payload bytes under matching `share_commitments`).
     - **`recovticket` MUST NOT revert** (which previously bricked `pendbeacons` for `25 h`). Instead, it commits state:
       1. Marks the ticket `FAULT_UNVERIFIED` and sets `quarantined = 1` permanently.
       2. **Confiscates 100% of the generator's locked `SPAX` bond (`genescrow.locked_spx_units`)** per `HR-04` (`100%` victim restitution first, then **`50%` Treasury / `30%` Permanent Burn / `20%` Reporter/Recovery Submitter**).
       3. In `drawbeacon`: if `>= 3` verified tickets from distinct `operator_group_id`s remain in the assigned set, `drawbeacon` completes cleanly excluding the `FAULT_UNVERIFIED` ticket; if `< 3` remain, `drawbeacon` aborts that `pendbeacons` row and refunds the caller's utility credits so the caller can re-assign immediately.

### 4.4 `usedqc51` Bounded Rolling RAM Window (`#2` pt 3)
- **Empirical sizing:** On live testnet, two Mode-2 sticks generate `~1,100` `usedqc51` rows/hour (`60,110` rows in `53 h`; with 5–10 Mode-2 sticks, `~25–50 million` rows/year ≈ `4–8 GB/yr` of nodeos chainbase RAM if retained permanently).
- **Window design:** `usedqc51` is explicitly a **bounded rolling anti-replay window** (all contract headers and docs replace "permanent" with "rolling RAM-budgeted anti-replay window").
  - `config.max_usedqc51_rows` (default `250,000` rows ≈ `~42 MB` RAM budget, ~4–10 days at testnet fleet throughput) bounds total table occupancy.
  - `pruneqc51(max_delete)` advances `config.usedqc51_floor_id` in FIFO `frame_id` order whenever `active_rows > max_usedqc51_rows` (or `burned_at < now - window_ttl_sec`).
  - Replaying a frame older than the rolling window is equivalent in threat model to `v1.8` host pre-buffering (`§3.2`), which is defeated for all value-bearing draws by **commit-before-bet multi-operator beacons (`§5.3`)**, not by infinite single-frame history.

---

## 5. `submitbatch3`, `randpool` Share Caps & Commit-Before-Bet Game Settlement

### 5.1 `qrandom.para::submitbatch3` (`#2` pt 4)
- **Signature:** `submitbatch3(eosio::name owner, uint64_t seq_num, std::vector<uint8_t> qc51_frame_96b, eosio::signature enclave_sig_r1)` (zero caller-supplied `values[]` array).
- **Validation & Derivation:**
  1. Verifies `gensticks.attest_mode == 2`, active `hwbatches` leaf, non-revoked serial, single-use `usedqc51` burn of `SHA256(qc51_frame_96b)`, stick P-256 signature over `qc51_frame_96b[0..32]`, and enclave signature over `("SP8DE_BATCH_V3:" || chain_id || owner || seq_num || SHA256(qc51_frame_96b))`.
  2. Derives `BATCH_WORDS_V3 = 16` `uint16_t` pool words deterministically on-chain via domain-separated SHA-256 (never exposing raw `0x51` bytes):
     ```text
     digest_a = SHA256("SP8DE_RANDPOOL_V3:" || chain_id_32b || owner_u64 || seq_num_le64 || frame_32b)
     words[0..15] = unpack_16_le16(digest_a)
     ```
  3. **Mode-2 cutover & provenance tag:** Once `submitbatch3` activates, `submitbatch` and `submitbatch2` are rejected for Mode-2 accounts (`attest_mode == 2`). Each `randpool` row stores `source_ver = 3`, `attest_mode = 2`, `generator = owner`, and `operator_group_id` so consumers can require `source_ver == 3 && attest_mode == 2`.

### 5.2 Per-Generator & Per-Operator `randpool` Rate / Occupancy Caps (`#3`)
- Lower `MAX_SUBMIT_BATCH_VALUES` from `256` to **`16`** (`submitbatch3` fixed 16-word derivation).
- Enforce a sliding-window / active-pool occupancy cap: no single `generator` may exceed `25%` of unconsumed `randpool` rows and no single `operator_group_id` (`§6.1`) may exceed `40%` when `>= 3` operator groups are active (`POOL_OPERATOR_CAP_REACHED` soft-throttles excess submissions without penalty).

### 5.3 Encrypted Ticket Market Settlement & Canonical `SPAX` + `QRC` (`45/10/15/15/15`) Reward Alignment (`#3`)
- **Root-Cause Alignment (`SP8DE_SPAX_QRC_TOKENOMICS_V1.md`):**
  - Previously, `qrandom.para` incremented `accepted_in_epoch` solely on plaintext `randpool` uploads (`values.size()`), while arcade contracts peeked at `randpool` without consuming utility credits.
  - Under `R-30 v2.1` + `SP8DE_SPAX_QRC_TOKENOMICS_V1.md`:
    1. **Generator rewards move 100% off unbought `randpool` volume onto Chosen Encrypted Tickets + `La Fortuna` Quantum Jackpots (`15%` Direct Encrypted Ticket Sales + `15%` Winner-Take-All Hourly/Daily/Weekly `La Fortuna` Pots, paid in `4,QRC`)**, with **`45%`** to Active BPs + `SPAX` Voter-Stakers, **`10%`** to Threshold Guardians, and **`15%`** to Permanent `QRC` Burn + Reserve. Spamming unbought `randpool` batches earns **`0.0000 QRC`**.
    2. **Six-Padlock Mental Poker (`paradice.app`):** Continues multi-party Ristretto255 commutative ElGamal shuffle + DLEQ while debiting prepaid non-transferable utility credits (at stable utility pricing, funded in `QRC`) into the `45/10/15/15/15` waterfall.
    3. **Value-bearing House Games (`spade.roul`, `spade.arcade`, `spade.bj21`, `spade.chess` spin):** Consume **`La Fortuna` beacons (`beacons` table)** whose `k >= 3` encrypted tickets (across `>= 3` distinct `operator_group_id`s, selected by `La Fortuna` physical photonic entropy) were **`COMMITTED` before `bet_committed_block`** and **`REVEALED` after `bet_committed_block`**.
    4. **Micro-Stakes Fast Path (if retained for sub-second micro-rounds):** Capped at `max_fastpath_wager` (`<= 10.0000 SPAX`) with `source_ver == 3` and zero generator volume reward, documented explicitly alongside `redeemcred` in `consumer/README.md`.

### 5.4 Anti-Steering `La Fortuna` Selection (`SP8DE_LAFORTUNA_SEL_V2`, `reqbeacon`/`fulfillreq`) & Scheduled Active-Readiness Jackpot Draws (`#2`)
1. **Zero Caller-Chosen Selection Inputs (`SP8DE_LAFORTUNA_SEL_V2`):**
   - `select_lafortuna_tickets` derives its selection seed strictly from the finalized `anchor_32b` (`latest_beacon_digest`, or the post-request beacon digest in 2-step mode) and the contract's internal monotonic `lafortunasel.next_assign_seq` counter:
     `sel_seed = SHA256("SP8DE_LAFORTUNA_SEL_V2" (22B) || anchor_32b (32B) || LE64(assign_seq) (8B))`
     followed by 64-bit counter-mode zero-bias rejection sampling (`rem_2p64 = (UINT64_MAX - m + 1) % m`). Caller-chosen `context_id` and `context_32b` are excluded from ticket selection (`0` bits of offline caller grinding) and bound strictly into `pendbeacons` and the final `drawbeacon` digest.
   - **2-Step Future-Beacon-Anchored Assignment (`reqbeacon` -> `fulfillreq`):** High-value consumers may call `reqbeacon(caller, context_id, k_count, context_32b)`, which immediately debits utility credits and locks `min_after_beacon_id = config.next_beacon_id` (a future beacon that does not exist yet at commit time). Once `beacon_id == min_after_beacon_id` is finalized on-chain, permissionless `fulfillreq(caller, request_owner, context_id)` selects and binds `k_count` tickets using that post-request beacon digest.
2. **Scheduled Jackpot Latch (`jpanchors`) & Active Ticket Readiness (`genactivity`):**
   - Inside `drawbeacon`, the very first finalized beacon with `drawn_at >= last_drawn_at + cadence_sec` permanently latches `(tier_id, draw_count, beacon_id, anchor_digest)` in `jpanchors`, eliminating watcher-bot call-timing grinding even if `beacons` rows are subsequently pruned, and `drawjackpot` advances `last_drawn_at` by exact integer multiples of `cadence_sec` (zero schedule drift).
   - `genactivity` records `last_available_at` (on `ackticket` quorum) and `last_revealed_at` (on `revealticket`/`revealtkt2`); `drawjackpot` restricts candidates to non-quarantined, non-probation (`tier == 0`) generators with `quality_eff_bps >= 8000` that achieved real encrypted-ticket readiness inside `[due_ts - cadence_sec, now]`, selecting the winner via 64-bit zero-bias rejection sampling (`SP8DE_JACKPOT_V2_SEL`).

---

## 6. `operator_group_id` Diversity & Two-Tier Fault / Automatic Probation

### 6.1 `operator_group_id` Beacon Diversity (`#4`)
- Add `uint64_t operator_group_id` (or `eosio::name operator_group`) to `gensticks` / `generators` (populated at `reggenhw2` from the DevReg enrollment voucher / operator registry; defaults to `owner.value` only for distinct verified external registrants, while all internal SP8DE lab sticks share a single `operator_group = "spade.fleet"_n`).
- **Beacon assembly invariant (`drawbeacon`):** Every `k`-ticket beacon (`k >= 3`) MUST select tickets from **`k` distinct `operator_group_id`s** (at most 1 ticket per operator group per beacon) whenever `>= k` operator groups have available tickets, preventing one multi-stick operator from supplying an entire beacon.

### 6.2 `30 s` Assigned-Ticket Reveal Deadline, Probation Cycle Definition & Pre-Mainnet Guardian Committees (`#9`, `#12`)
1. **Separated Timers (`§4.2` — per-format matrix applies):** `V4_TICKET_PENDING_TTL_SEC = 30` (v4 guardian ack window after commit), `TICKET_AVAILABLE_TTL_SEC = 3600` (unbound market shelf-life, all formats), and **`V4_TICKET_REVEAL_WINDOW_SEC = 30` (`30 s`)** v4 post-`assignbeacon` reveal deadline. Liveness timeouts can be induced externally (ISP/RPC DoS or censorship) and MUST NOT trigger bond slashing or manual lockouts.
2. **Strict Two-Tier Fault Separation:**
   - **Tier A — Hard Quarantine (`quarantined = 1` + `100%` `genescrow.locked_*` `SPAX` bond confiscation per `HR-04`):** Triggered **only** by provable cryptographic or hardware-quality faults (invalid `0x51`/enclave signature, `recovticket` `FAULT_UNVERIFIED` bad shares, NIST SP 800-90B health-flag violation). Lifting Tier-A requires verifier/governance review (`< 24h` triage SLA).
   - **Tier B — Liveness Timeout (`RECOVERED_VERIFIED`) -> 1-Miss Grace + Automatic On-Chain Probation (`probation = 1`, NEVER escalates to manual Tier-A lock):**
     - First non-reveal in a `10-minute` rolling window forfeits that ticket's `QRC` fee to the recovering Guardians and records `recent_miss_count = 1`; a second miss within `10 minutes` sets `probation = 1`.
     - **Probation Ticket Cycle Definition (`#2` pt 6, `#9`):** Because probation tickets are never selected by `assignbeacon`, when a probation generator's `committkt4` reaches `5/5` guardian acks (`TICKET_PENDING_TTL_SEC = 30 s`), it transitions directly to `PROBATION_COMMITTED` with `reveal_deadline = now + TICKET_ASSIGNED_REVEAL_TTL_SEC` (`30 s`). Calling `revealticket2` before that `30 s` deadline verifies the `96 B` `0x51` seed frame on-chain, burns its digest in `usedqc51`, marks the row `PROBATION_VERIFIED` (`0 QRC` reward), and increments `probation_ticket_cycles`!
     - **During Probation:** `submitbatch3` frames are also verified and burned in `usedqc51` while discarded from `randpool` (`0 QRC`). Any failed batch or missed `30 s` `PROBATION_COMMITTED` reveal resets `probation_since = now`, `probation_clean_frames = 0`, and `probation_ticket_cycles = 0`.
     - **Automatic In-Contract Release:** Clears `probation = 0` automatically once `(now - probation_since) >= 900` (`>= 15 min`), `probation_clean_frames >= 200`, and `probation_ticket_cycles >= 3`.
     - **Observability:** `probation`, `probation_since`, `probation_clean_frames`, and `probation_ticket_cycles` are exposed on `qrandom.para::generators`.
   - **Client Daemon Safeguard (`#9`):** `GeneratorTicketService.maintain_depth()` defers new commits whenever `has_pending_reveal_obligations()` is true.
3. **Guardian Set Roadmap & Framing-Proof Share-Leak Slashing (`#12` — Pre-Mainnet External Validator Phase):**
   - **Testnet Today:** All 5 `qrandom.para::validators` (`qntvalguard1..5`) and `sp8de-recovery` run as always-on daemons on the core guardian host (`5/5` ack quorum = `max(5, 2*3 - 1)`), monitored by `sp8de-readiness-monitor.service`.
   - **Pre-Mainnet Multi-Operator `(5, 3)` Per-Ticket Committees:** Scheduled with External Validator/Guardian Onboarding (`N >= 21` pool, `<= 1` guardian per `operator_group_id`, excluding the generator's own `operator_group_id`), drawing each ticket's `(5, 3)` committee via `La Fortuna` epoch quantum beacon seed + the non-skippable `ticket_seq` counter (`§4.1`).
   - **Framing-Proof Premature Share-Leak Deterrent:** Although `compute_share_commitment_v3(ordinal, share32)` hashes `(ordinal, share32)` without salt, the **committing generator also knows every `share32`** at commit time — so slashing a guardian solely on raw `share32` appearing on-chain before `reveal_deadline` would allow a malicious generator to frame any honest guardian! Therefore, off-chain recovery exchanges require guardians to sign `"SP8DE_GUARD_SHARE_V1" || chain_id || ticket_id || ordinal || share32`, and `slashguardleak` slashes a guardian's `SPAX` bond **only** when a valid **guardian-signed** share message is presented before `ticket.reveal_deadline`.

---

## 7. `pubhwbatch`, `CA_V2`, `revokestick`, and Retail Mainnet Trust Anchor

### 7.1 `SP8DE_HWBATCH_LEAF_V1:` & Cold Threshold-2 (`K1 + ML-DSA-65`) Ceremony
- Unchanged 100-byte preimage -> sorted-pair SHA-256 Merkle root (`two_tier_registry.py::compute_hwbatch_leaf_v1`).
- Every leaf requires physical read-only verification (`otp_write_attempts == 0`, non-zero `0xF9`, valid `0xF7` P-256 point, verified live `0x51` low-S signature, NIST `postprocess == 0` & zero alarms).
- `pubhwbatch` requires cold threshold-2 (`K1 + ML-DSA-65`) governance authority; `CA_V2` remains sealed (`0600` Argon2id + AES-256-GCM or HSM) and never exports private keys.
- `revokestick(device_serial, reason)` permanently quarantines a compromised or retired individual serial without invalidating sibling leaves in the same `hwbatches` Merkle root.

### 7.2 Retail Mainnet Onboarding Trust Anchor (Direct Crypta Labs / Distributor Purchases — `#11`)
For community operators buying sticks directly from Crypta Labs or authorized distributors without physical transit through SP8DE's lab:
- **Path A (Manufacturer-Signed Batch Manifest — Zero Firmware Change on `v1.8`):** Crypta Labs signs an append-only batch manifest of `(serial, hw_rev, raw_pubkey_64b)` generated at the factory test jig under Crypta Labs' offline manufacturer key; SP8DE verifies Crypta Labs' signature and publishes the corresponding `pubhwbatch` Merkle root via threshold-2 governance. End-users enroll via `/challenge` + `/prepare-reggenhw2` with **zero** OTP writes to the stick.
- **Path B (Factory Root Certificate in `0xF9`):** Crypta Labs pre-burns its factory `protocol_ca` signature into `0xF9` before shipping; DevReg / `qrandom.para` verifies the factory `<HBBI` certificate directly against Crypta Labs' root public key + live `0x51` challenge proof, again with **zero** device writes by SP8DE or the user.

---

## 8. Rehearsal & Cutover Verification Checklist

- [x] External review questions on `#2`, `#3`, `#9`, `#10`, `#11` resolved and codified in `v2.0` spec.
- [x] Public/client `Tier-2 Batch-B` OTP burn & `0xF0..0xF3` disabled fail-closed in `two_tier_registry.py` and `provision_or_enroll_qcicada.py`.
- [x] `"reggenhw2"` added to `HIGH_VALUE_ACTIONS` (`sp8de_hw_daemon.py`) and 13 canonical origins unified in `cpp/daemons/sp8de_daemon_http.hpp`.
- [x] Client `GeneratorTicketService` reveal-before-commit obligation gate landed (`generator_ticket_service.py`).
- [x] Adversarial negative-test bench (`tests/test_bj_negative_bench_issue6.py`, `6/6` deterministic rejections) green.
- [ ] Implement `committkt4`, `revealticket2`, `submitbatch3`, `revokestick`, rolling `usedqc51` watermark, `operator_group_id` diversity, and automatic probation in `qrandom.para` C++ WASM32 + fresh-chain rehearsal (`R-18a`) before production cutover.
- [ ] Implement commit-before-bet multi-operator beacon settlement (`§5.3`) across value-bearing house-game contracts prior to mainnet.
