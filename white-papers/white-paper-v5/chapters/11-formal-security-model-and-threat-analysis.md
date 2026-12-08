# Chapter 11: Formal Security Model, Baseline Audit Remediations & Threat Analysis

SP8DE v5.0's security engineering rests on an explicit adversary model, end-to-end red-team verification (`T4-1..T4-6`), full remediation of all 16 post-M8 smart-contract and backend audit findings (`SC-01..SC-10`, `BE-01..BE-06`), and automated CI gate enforcement (`gate_scanner.py --paradice-prod`).

---

## 11.1 Formal Adversary Model & Trust Assumptions

1. **Consensus Finality Assumption:** Strictly fewer than $1/3$ of active Savanna finalizer voting weight is Byzantine; thus any block certified by two consecutive BLS12-381 Quorum Certificates (`QC_1`, `QC_2`, weight $\ge \lfloor \frac{2}{3}W \rfloor + 1$) cannot revert without cryptographic equivocation slashing.
2. **Dishonest-Majority Poker Table Safety ($n - 1$ Corrupt Seats):** At an $n$-seat Mental Poker table, even if **$n - 1$ opposing seats and all block producers collude**, they learn **zero bits** about honest seat $j$'s encrypted hole cards prior to showdown—and **zero bits forever** if seat $j$ folds (`playeract` `ACT_FOLD` reveals only independent non-hole board scalars $\{x_{j,s}\}$).
3. **Threshold Committee Honesty ($< t$ Corrupt `tvguardians`):** With $t < \text{ticket\_ack\_quorum} < n_{\text{comm}}$ ($n_{\text{comm}} \ge t + 2$, e.g., $t = 3, \text{quorum} = 5, n_{\text{comm}} = 7$), up to $t - 1$ curious guardians learn zero information about pre-reveal QRNG tickets or `< 900 s` V4 Arena TV hole cards, while up to $n_{\text{comm}} - t$ offline/faulty guardians cannot halt `recovticket` or `revealtvhand`.
4. **Untrusted Network, Browser DOM & Strategy Sandbox:** Network links, HTTP/WS gateways, and third-party ML checkpoints inside bot containers are treated as potentially hostile; private keys stay inside `<HBBI` silicon (`CKA_EXTRACTABLE = False`), and AI models receive only zero-string `CanonicalGameState` Protobuf frames.

---

## 11.2 Red-Team Threat & Verification Matrix (`T4-1..T4-6`)

| Threat ID | Adversarial Vector | Protocol & Client Countermeasure | Deterministic Verification Gate |
|---|---|---|---|
| **`T4-1`** | **Table Spoofing & Optimistic Microfork Honeypot** | `paradice_p0_daemon` blocks AI inference until 2-chain `1.0 s` BLS `QC` + `action_mroot` pass; `fork_rollback` truncates `pubsub.recent_events` synchronously across all `:8090` WS channels and aborts in-flight Proof Worker jobs. | Inject `HEAD_500MS` microfork $\rightarrow$ `0` AI moves leaked, `ROLLED_BACK` state restored cleanly across all 8 Zustand stores. |
| **`T4-2`** | **House LP Drain, `< 1.01x` Div-by-Zero & LP Exit Front-Running** | Atomic `R_P + L_max <= T_P` pre-lock, `__uint128_t` `10^8` Quarter-Kelly + `15 bps` levy inverse budget, `payout_mult_bps >= 10100`, and 2-step non-HoL `reqlpwithdr -> claimlpwd` post-settlement NAV queue. | Concurrent overflow bets revert with `0` deficit; in-flight LP exit forced through `lpwithdrawq` (`blocking_ref_ids`). |
| **`T4-3`** | **Open-Bot Match-Fixing ("Bet-Against & Throw") & AMM Blowout Sniping** | On-chain derived `is_frozen_or_quantum == false` forces `BOT_EPOCH` + `DRAWDOWN_SCALED` + 3-term `Max_Net_Fade_Payout < C_first` (including resting `AGAINST` orders); `odds.amm` freezes at `>= 95%` implied equity or `> 95%` match progress. | Excess fade order rejected pre-sign & on-chain; `>= 95%` CPMM quote trips `ERR_MARKET_LOCKED`. |
| **`T4-4`** | **State Equivocation vs. Unauthenticated MITM Packet Injection** | `122 B` domain-separated `canonical_body_n`; two valid low-`S` sigs on $H_a \ne H_b$ trigger `<= 500 ms` `slashequiv` (`100%` victim + `50/30/20`), whereas a single bad sig logs `DISPUTE_INVALID_STATE_SIG = 7` **without** slashing innocent seats. | Replay conflicting sigs $\rightarrow$ `evslash` in `1` block + Proof Drawer exports `50/30/20` JSON; single spoof packet dropped harmlessly. |
| **`T4-5`** | **Pre-`900 s` V4 Arena TV Scraping, WS Crash & `:7852` DNS Rebinding** | `/api/v2/arena/tv` returns `HTTP 425 Too Early` `< 900 s`; `_SENSITIVE_ACTION_KEYS` strips `tv_cipher`/`tv_key_shares`; `LEGACY_FY52_V1` disabled on V4; `since_seq.isdigit()` `HTTP 400`; `:7852` enforces `Host`+`Origin` allowlists + **first-WS-frame PIN/token** (`Sec-WebSocket-Protocol` forbidden). | Pre-`900 s` queries yield `{255, 255}` & `425`; spoofed `Origin`/`Host` on `:7852` rejected with `HTTP 403` / WS `4001`. |
| **`T4-6`** | **LLM Prompt Injection, DOM-XSS & Private-Key Smuggling** | Zero `string` fields in `CanonicalGameState`; ESLint `no-unsanitized` (zero unsafe DOM or dynamic-code sinks); Layer-1 `scanForSecretsClientSide` + 4-layer `SecretFirewall` (`HTTP 422`). | `<img onerror=...>` & secret payloads intercepted with `0` DOM execution, `0` bytes logged, and `0` P0 socket exposure. |

---

## 11.3 Component 1 Baseline Audit Remediation Ledger (`SC-01..10` & `BE-01..06`)

All 16 vulnerabilities uncovered during deep static/dynamic audit of the M1–M8 codebase are formally remediated in Component 1 hardening and designed out of `paradice.app` / `qrandom_paradice`:

### 11.3.1 Smart-Contract Remediations (`SC-01..SC-10`)

| ID | Audited Component | Defect Summary | Formal v4.0 / Component 1 Remediation |
|---|---|---|---|
| **`SC-01`** | `sp8depoker::finalizehand` | Indexing empty `street_la_fortuna[0]` & requiring `52` `slot_commits` deadlocks table after `COMMIT_PREFLOP` uncontested timeout fold win. | Guard `street_la_fortuna` / `slot_commits` when `end_reason == "uncontested_fold"`, matching `sp8depoker_vm.py` parity. |
| **`SC-02`** | `sp8depoker::abortstalled` | Missing `phase != SETTLED` check permits stalling `finalizehand` + `60 s` to reverse completed showdown chip payouts; VM omitted `PAUSED`/erase. | Enforce `eosio::check(hand.phase != SETTLED)` in `abortstalled`; synchronize `PAUSED` + `hands` erasure across C++ and Python VM. |
| **`SC-03`** | `sp8depoker::claimtimeout` | Ascending `seat_index` loop with `live_count > 1` gifts pot to highest-indexed seat when all remaining seats simultaneously fail reveal. | Symmetric all-staller detection (`refund/abort` in M8; `100%` victim-first + `50/30/20` offender slash in `paradice.app`). |
| **`SC-04`** | `commithole` vs `dealer_coord.py` | `dealer_coord.py` built vectors for `live_dealt` only while C++ asserted `size() == hand.players.size()` on `>= 3`-seat tables. | Pad folded-seat sentinels to full `hand.players.size()` in M8; superseded by per-seat `submtvcom` bitmask in `paradice.app`. |
| **`SC-05`** | `quant.random` (`reggenerator`/`setrandom`) | Trusted caller-supplied `staked_spx_units` integer and bare account auth without on-chain locked `4,SPX` or `<HBBI` P-256 sig check. | Escrowed `4,SPX` via `on_spx_transfer` (`chip_bond:`) + on-chain `<HBBI` CA & low-`S` `hw_sig_r1` verification (`committicket`). |
| **`SC-06`** | `quant.random` (`randpool`/`randresults`) | Consumed pool rows and `randresults` remained in EOS `RAM` forever without pruning. | Bounded `prunepool` / `pruneresults` actions + `expireticket` (`+10 s`/`+3600 s`) + immediate `slotpks` reclamation at `settlehand`/`revealtvhand`. |
| **`SC-07`** | `qrandom.cpp` vs `qrandom_vm.py` | Missing `val_base_epoch_units` & `blocks_in_epoch = 0` reset in C++; uncharged mint buckets & `< 3`-quote boot revert in VM; `64` vs `256` batch cap. | Full C++/VM economic parity: `6,000 QRNG` R4 base, `blocks_in_epoch = 0` reset, uniform `daily_mint_cap` deduction, `256U` batch cap. |
| **`SC-08`** | `spade.poker` (`spade.dealer`) | Central `spade.dealer` computed $S_0$ and encrypted all hole cards (`HOLE_COMMIT`). | Eliminated in `paradice.app` via N-party Ristretto255 Per-Slot Re-Masked ElGamal Mental Poker + Bayer-Groth shuffle NIZK. |
| **`SC-09`** | `lottery.hpp` | Passed `sizeof(std::string)` (WASM stack header size) instead of `.size()` into `sha256(...)`. | Quarantined under Legacy Exclusion **`L6`**; all `paradice.app` hashes use `.data(), .size()` or fixed `122 B` structs. |
| **`SC-10`** | `SPXBurnEscrow.sol` | Checked `amount == 0` without `amount % 10^14 == 0` or consecutive `..` dot rejection on-chain. | **`SPXBurnEscrowV2.sol`** enforces `QUANTUM_WEI = 1e14` (`SubQuantumDustAmount`) and rejects consecutive `..` dots ([Chapter 08](08-migration-bridge-and-supply-conservation.md)). |

### 11.3.2 Backend & Cryptography Remediations (`BE-01..BE-06`)

| ID | Audited Module | Defect Summary | Formal v4.0 / Component 1 Remediation |
|---|---|---|---|
| **`BE-01`** | `bots/qrng_noise.py` | Accepted high-`S` P-256 signatures (`s < N`) and used `(roll * total) // 10000` assuming `sum(weights) == 10000`. | Enforce canonical low-`S` (`1 <= s <= N // 2`) and exact `sum(weights)` denominator scaling. |
| **`BE-02`** | `bots/hole_crypto.py` & `runner.py` | Custom `_xor_keystream_34` XOR stream (`CR-A`); unfinalized RPC reads & `> 512`-event poll gaps. | Upgrade to **`SP8DE_PARADICE_AEAD_V2` (`ChaCha20-Poly1305`)** + `1.0 s` Savanna `BLS_FINAL_1S` gate via fail-closed `P0` IPC. |
| **`BE-03`** | `infra/devreg/` | Lock release across RPC stake check caused TOCTOU binding race; missing low-`S` on challenge sig; permissive non-hardened webhook default. | Atomic reservation/re-verification under lock, canonical low-`S` challenge check, and fail-closed webhook secret enforcement. |
| **`BE-04`** | `claim_portal/server.py` | Secret check omitted raw 64-hex private keys, WIF, and BIP-39 mnemonics. | Unified 4-layer `SecretFirewall` integration with explicit Merkle `proof[]` sibling allowlisting. |
| **`BE-05`** | `spectator/backend/` | SQLite `CHECK (schema_version = 1)` & `rake = 0` blocked v2; unguarded `int(since_seq)`; `index.html` fallback on missing `.js`/`.css`; no WS `Origin` cap. | Schema v2 DDL migration, `since_seq.isdigit()` `HTTP 400`, static asset `=404` guard, WS `Origin`/IP caps, & `recent_events` fork truncation. |
| **`BE-06`** | `code/quantrapy/` | Dynamic code evaluation on URL strings in `cleos.py` and swapped endianness format `'<'` in `convert_big_endian`. | Safe `getattr` + route allowlist (zero dynamic code evaluation) and audited endianness helpers. |

---

## 11.4 Sybil Ticket Diversity & Legacy Quarantine Enforcement (`L1–L8`)

- **Anti-Sybil Multi-Chip Entropy Diversity:** Even if an adversary registers a hardware chip, `committicket` caps `open_unassigned_tickets < 64` and locks `1,000.0000 SPX` per uncommitted ticket (`64,000 SPX` for 64 tickets on top of the `100,000 SPX` base bond), while `bychipstatus` forces every round to draw across **$\ge t$ distinct `ACTIVE` non-quarantined chips** in $O(t)$ time—preventing single-chip queue flooding from monopolizing *La Fortuna*.
- **Automated `gate_scanner.py --paradice-prod` CI Enforcement:** Continuously verifies zero private keys (`HR-01`), zero `curl|bash` or unpinned HTTP fetches (`HR-02`), zero prohibited fiat-pegged instrument terminology (`HR-04`), zero `shell=True` (`VULN-01`), zero external CDNs (`VULN-02`), zero `producer_api_plugin` (`VULN-03`), and zero references to quarantined legacy artifacts (`L1` `eosio.random.cpp`, `L2` `cipher.py`, `L3` `quantra-master`, `L4` `sp8de-keys-service`, `L5` `quantrapy-master/keys.py`, `L6` `lottery.hpp`, `L7` `ml-network`, `L8` quarantined credential files, `FE-A` unsafe DOM sinks, and `CR-A` retired XOR helpers).
