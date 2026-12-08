# SP8DE | FORMAL TECHNICAL YELLOW PAPER (`SP8DE-YP-v5.3`)
## *Cryptographic Security Games, Byte-Exact Wire Protocols, Zero-Secret Key Registration, Dual-Track Governance & Native C++20 Architecture*

**Document ID:** `SP8DE-YP-v5.3` (Volume II of the SP8DE White Paper v5.3 Suite)
**Verified Baseline:** December 2026 — Public Savanna Testnet (`*.testnet.sp8de.com`), Audit 07 & Phase 7 Governance Baseline (Apache-2.0)
**Companion Volumes:** [Volume I: Protocol Architecture (`SP8DE_White_Paper_v5.3.md`)](SP8DE_White_Paper_v5.3.md) · [Volume III: Autonomous Bots, AI Agents & GitHub Corpus Schema (`SP8DE_Bots_and_Agents_Paper_v5.3.md`)](SP8DE_Bots_and_Agents_Paper_v5.3.md)

---

## 1. Formal System Model & Nine-Domain State-Transition Algebra

Let the SP8DE Layer-1 execution engine be modeled as a deterministic, single-threaded, zero-floating-point state machine operating over exact `int64_t` / `__uint128_t` integer state $\sigma_h$ at Antelope Spring 1.0+ Savanna block height $h$ ($\Delta_b = 500\text{ ms}$):

$$\sigma_{h+1} = \Upsilon\!\left(\sigma_h,\; T_h,\; \mathcal{E}_h\right)$$

where:
- $T_h$ is the ordered sequence of authenticated user, autonomous agent, guardian, proposer, and relayer transactions accepted in block $B_h$;
- $\mathcal{E}_h$ is the set of hardware-attested, 4-gate NIST-verified photonic quantum entropy frames and Feldman VSS ticket transitions;
- $\sigma_h = (\sigma^{\text{tok}}_h,\; \sigma^{\text{qrng}}_h,\; \sigma^{\text{para}}_h,\; \sigma^{\text{cert}}_h,\; \sigma^{\text{guard}}_h,\; \sigma^{\text{l1}}_h,\; \sigma^{\text{htlc}}_h,\; \sigma^{\text{gov}}_h,\; \sigma^{\text{migr}}_h)$ partitions ledger state across nine canonical Antelope contract domains:
  1. `eosio.token` (**`4,SPAX`** fixed-cap `8,888,888,888.0000 SPAX` network land, collateral & governance asset; pre-Spin-4 C++ symbol `4,SPX`),
  2. `qrandom.para` (`qrandom_paradice`: `QCicada` hardware registry, **La Fortuna** selector, Feldman VSS tickets, **`4,QRC`** *Quantum Randomness Credits* backing prepaid non-transferable utility credits, `40/30/20/10` split),
  3. `paradice.app` + modular **Paradice** suite `spade.roul`, `spade.arcade`, `spade.bj21` (`paradice` & `paradice_game_sdk`: constant-time hardened Ristretto255 Mental Poker, **La Fortuna** zero-bias Roulette/Plinko/Crash/Blackjack, 4 segregated Quarter-Kelly LP vaults, AI Bot Vaults & prediction books),
  4. `spade.cert` (`spade_cert`: Spin #4 `2..5` rolling multi-family PQ key rings `SP8DE_QRATCHET_V1` combining `ML-DSA-65/87`, pure-`SHA-256` `WOTS+`, and `P-256` + Corporate PKI, `1.0 s` `emergfreeze`/`quarantine`, spacetime notary & `100%` Victim-First `slashca`),
  5. `spade.guard` (`agentguard`: `SP8DE_INTENT_V1` multi-chain AI policy constitution & `1.0 s` `pauseagent` circuit breaker),
  6. `spade.l1g` / `spade.frost` (`l1guardian`: Bitcoin/Litecoin Taproot `BIP-327` MuSig2 / `RFC 9591` FROST vaults & pure-C++17 `BIP-340` Schnorr slashing),
  7. `spade.htlc` / `sp8de.htlc` (`sp8de_htlc`: `0 bps` protocol-fee cross-chain BTC/LTC/ETH/SPX atomic swap settlements),
  8. `spade.gov` (`spadegov`: stake-locked referendums, generator-bond voting aggregation, proxy delegation & `48h` `eosio.msig` timelocks),
  9. `spade.migr` (`spxmigrate`: zero-`issue` `1:1` Ethereum ERC-20 Merkle migration escrow).

### 1.1 Dual-Posture Isolation Invariant
To preserve cryptographic auditability of the Milestone `M1–M8` (`T-0`) showcase alongside **SP8DE Paradice v2.4 (Spin #4)**, the repository enforces strict non-mutation of **Track A** (`25` frozen source files across `code/EOS-smart-contracts/{spxmigrate, sp8depoker, qrandom}` and `contracts_eth/SPXBurnEscrow.sol`, `SHA-256: 064d8906...`). All native `4,SPAX`/`4,SPX` liquidity pools, Ristretto255 Mental Poker tables, post-quantum `spade.cert` key rings, multi-chain AI rails, zero-fee atomic swaps, and stake-weighted governance reside cleanly inside **Track B** (`18/18` contracts — `13` Antelope WASM32 + `5` Solidity EVM — passing `cpp_static_analyzer --profile paradice` with `0` blocking findings).

---

## 2. Adversary Model & Eight Cryptographic Security Games

Let $\mathcal{A}$ be any probabilistic polynomial-time (PPT) adversary (and for Section 10 post-quantum seed provisioning, a quantum polynomial-time adversary $\mathcal{Q}$) operating under five explicit trust assumptions:
1. **Consensus Safety Bound:** Strictly less than $\frac{1}{3}$ of active Savanna finalizer voting weight is Byzantine ($\sum_{i \in \mathcal{C}} w_i < \lfloor W_{\text{total}} / 3 \rfloor + 1$).
2. **Dishonest-Majority Poker Table Bound ($n - 1$ Corrupt Seats):** At an $n$-seat table ($2 \le n \le 6$), $\mathcal{A}$ may corrupt up to $n - 1$ opposing seats and all block producers/spectators simultaneously.
3. **Threshold Guardian Bound ($< t$ Corrupt):** Across any `tvguardians` committee of size $n_{\text{comm}}$ with reconstruction threshold $t$ and verification quorum $q_{\text{ack}}$ satisfying $2 \le t < q_{\text{ack}} < n_{\text{comm}}$, $\mathcal{A}$ corrupts at most $t - 1$ guardians.
4. **Multi-Vendor Photonic Diversity Bound:** For any $k$-chip threshold draw ($k \ge t$) or PQC IoT seed derivation ($k \ge 2$), at least one participating registered hardware QRNG chip produces fresh physical min-entropy $H_\infty \ge 0.75\text{ bits/bit}$.
5. **Untrusted Host / Strategy Sandbox:** AI strategy processes, browser DOMs, and public HTTP/WS networks are treated as hostile; signing keys remain isolated inside `QCicada` silicon (`entropy_liveness_only`), `libsp8de_hsm` (`TPM 2.0` / `CNG` / `PKCS#11`), or `EEP-7` external hardware/desktop wallets (Greymass Anchor / Ledger).

### 2.1 Security Game Matrix

| Game ID | Subsystem | Cryptographic Primitive & Domain | Hardness Assumption | Formal Security Guarantee |
|---|---|---|---|---|
| **`G-FINAL`** | Savanna 2-Chain `QC` (`libsp8de_bls`) | IETF `BLS12-381` (`G2ProofOfPossession`, 48B $\mathbb{G}_1$, 96B $\mathbb{G}_2$) | co-CDH + RFC 9380 RO | **No Conflicting Finality & Rogue-Key Immunity:** Mandatory `PopVerify` blocks rogue-key cancellation; finalizing two conflicting blocks at height $h$ implies $\ge 1/3$ finalizer weight equivocated. |
| **`G-BLUFF`** | Per-Slot Mental Poker (`libsp8de_zk`, `paradice`) | Prime-order **Ristretto255** ($\ell = 2^{252} + 27742317777372353535851937790883648493$, RFC 9496) | DDH in $\mathbb{G}_{\text{Ristretto}}$ | **`IND-CPA` Permanent Folded-Bluff Secrecy:** Independent slot scalars $\{x_{j,s}\}_{s=0}^{D-1}$ ensure `ACT_FOLD` releases only $\{x_{j,s} : s \in U_{\text{undealt}}\}$; $\Pr[\mathcal{A}\text{ distinguishes folded }(c_0,c_1)] \le \frac{1}{2} + \operatorname{negl}(\lambda)$. |
| **`G-EVAL`** | Setup-Free Showdown (`SP8DE_EVAL_V2`) | **Abe–Ohkubo–Suzuki (AOS) 1-of-`m` Ring Chaum–Pedersen DLEQ** | DL + Fiat–Shamir (SHA-512) | **Soundness & Special HVZK (Zero Trusted Setup):** $\mathcal{A}$ cannot forge a rank $s' \ne \text{eval\_7cards}(c_0, c_1, \text{board})$ except with negligible probability; transcript reveals `0` bits beyond equivalence class of rank $s$. |
| **`G-TICKET`** | Anti-Withholding Tickets (`qrandom.para`) | **Feldman `(t, n_comm)` Shamir VSS** over Ristretto255 | DL + $< t$ corrupt guardians | **Non-Abortability & Unique Canonical Reveal:** Canonical $0 \le a_0 < \ell$ uniquely satisfies $a_0 \cdot G = C_0$; $q_{\text{ack}} > t$ ensures any non-reveal reconstructs identical $a_0$ via `recovticket` while slashing the generator. |
| **`G-L1`** | Bridge-Free EVM & BTC/LTC Rails | EVM `EIP-7951` + `EIP-2537`; BTC `BIP-327` ($\nu=2$) + `RFC 9591` FROST + `BIP-340` | ECDLP + OMDL + Anti-ROS | **`EUF-CMA` Policy Compliance & Sovereign Liveness:** 2-nonce MuSig2 neutralizes ROS; unauthorized BTC guardian co-sign yields a permissionless `BIP-340` fraud proof in `l1guardian`; `30 d` EVM & `4,320`-block `OP_CSV` escapes remain unilaterally spendable by cold `@owner`. |
| **`G-HTLC`** | Zero-Fee Cross-Chain Swaps (`sp8de.htlc`, `Sp8deAtomicSwap.sol`) | SHA-256 HTLC + BIP-340 Schnorr Adaptor + `OP_CSV` (`4,320` BTC / `17,280` LTC) | SHA-256 Preimage + Discrete Log | **Atomic Conservation & `0 bps` Fee Invariant:** Either preimage/adaptor witness settles both legs with `protocol_fee_bps == 0`, or deterministic timelock refunds principal cleanly with zero custodial seizure path. |
| **`G-GOV`** | Stake-Locked Governance (`spade.gov` + `eosio.msig`) | `__uint128_t` Quorum/Pass + `locked_until_sec >= voting_ends_at` + `+72h` Unbond + `+48h` Timelock | Consensus Clock Monotonicity + `EUF-CMA` | **Zero Flash-Vote Hopping & Public Exit Window:** A token unit staked in `govstakes` or `qrandom.para::generators` can contribute weight to at most one account per proposal window, and no constitutional or admin mutation executes in `< 172,800 s`. |
| **`G-PQC`** | PQC Transport & Seed Mixer (`libsp8de_pqc`) | **NIST FIPS 203 `ML-KEM-768` & `ML-KEM-1024`** + **`X-Wing`** (`X25519 + ML-KEM-768`) + $k \ge 2$ QRNG XOR | Module-LWE + X25519 (Quantum RO) | **`IND-CCA2` Post-Quantum & Hybrid Confidentiality:** Fujisaki–Okamoto implicit rejection (`ML-KEM-1024` CNSA 2.0 Level 5 + `X-Wing` `SHA3-256` combiner) defeats HNDL against $\mathcal{Q}$ while $k \ge 2$ XOR defeats single-chip backdoors. |
| **`G-QRATCHET`** | `2..5` Rolling PQ Key Ring (`spade.cert`, `libsp8de_pqc`) | Multi-Family Quorum (**`ML-DSA-65/87`** + **Pure-`SHA-256` `WOTS+`** + `P-256`) + `SHAKE-256` QRNG Ratchet (`SP8DE_QRATCHET_V1`) | Module-LWE/SIS + Pure `SHA-256` (Zero Lattice/ECC Failsafe) | **Multi-Family Unforgeability & Post-Compromise Forward Secrecy:** Enforces `>= 2` distinct families behind a `32 B` Merkle root, monotonic `wots_next_index` anti-reuse burn, `5`-action / `300 s` auto-rotation, and `1.0 s` `emergfreeze`. |
| **`G-CUSTODY`** | Non-Loss Onboarding Custody (`Quantra Hub`, `sp8de-agent`) | Bijective 2,048-word `BIP-39` (`PBKDF2-HMAC-SHA512` + `HKDF-SHA256`) + `O_CREAT\|O_EXCL` `0600` Enclave + `RIPEMD-160` | PRF + Bijective Encoding + Atomic Persistence | **Zero Unrecoverable Account Creation:** Every `@owner` public key registered at genesis corresponds either to a verified external hardware/Anchor wallet (`PUB_R1_`/`PUB_K1_`) or to a bit-exact 24-word BIP-39 mnemonic confirmed via quiz/encrypted `.enc.json` backup before broadcast, while `:7852` refuses enrollment unless `key_persisted == true`. |
| **`G-UNLINK`** | Sovereign Device Pools (`entropy_pool_policy.hpp`) | `:7852` `0600` Enclave Separation + `82 B` `"SP8DE_POOL_DEV_V1"` & `84 B` `"SP8DE_HYBRID_POOL_V1"` | SHA-256 RO / PRF | **Vendor-to-Owner Unlinkability & `1`-of-`$(k+1)$` Uniformity:** Silicon vendor $\mathcal{A}_{\text{vendor}}$ cannot link retail serials to private tables ($\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) \le q_{\text{RO}}/2^{256}$); $(k, m)$ & Hybrid `Mode 3` draws preserve `0` modulo bias ($L_M = \lfloor 2^{32}/M \rfloor \cdot M$, $L_{37} = 4,294,967,289$) whenever $\ge 1$ source has $H_\infty \ge \lambda$. |

---

## 3. Physical Entropy Pipeline, Zero-Secret Registration & Account Sovereignty

### 3.1 Born-Rule Photonics & Scientific Perimeter
Photonic QRNG modules (**`qrng.xyz` `QCicada`**, **ID Quantique `Quantis`**) sample optical shot noise governed by Born's rule $P(i) = |\langle \phi_i | \psi \rangle|^2$.
- **Explicit Scientific Honesty:** Passing NIST SP 800-90B or SP 800-22 statistical suites proves *operational hardware health and absence of statistical drift*—not physical quantum origin alone. SP8DE pairs attested hardware diversity with 4-gate live drift quarantine and multi-chip $(t, n)$ threshold mixing.

### 3.2 Canonical `72`-Byte `<HBBI` Device Certificate (`libsp8de_qcicada`)
```text
Byte Offset   Width    Field Name       Encoding & Consensus Invariant
-----------   -----    --------------   ----------------------------------------------------
0x00..0x01     2 B     reserved         uint16_le == 0x0000
0x02           1 B     hwrev_maj        uint8 >= 1  (rejects legacy mispacked <HHI headers)
0x03           1 B     hwrev_min        uint8
0x04..0x07     4 B     device_serial    uint32_le > 0
0x08..0x27    32 B     pubkey_x         NIST P-256 affine X (big-endian, on-curve verified)
0x28..0x47    32 B     pubkey_y         NIST P-256 affine Y (big-endian, on-curve verified)
-----------   -----    --------------   ----------------------------------------------------
Payload = 72 B | Attested by Protocol CA (NativeHardwareCASigner TPM/CNG/PKCS#11 or Argon2id v3)
```

### 3.3 Four-Gate Deterministic Health & Hysteresis Engine (`libsp8de_nist`, `63.6×` Native C++20)
1. **Gate 1 ($G_{\text{sig}} \in \{0,1\}$):** Valid `72 B` `<HBBI` CA cert (or Batch-A `SP8DE_HWBATCH_LEAF_V1` sorted-pair SHA-256 Merkle proof) + `staked_spx_units >= 1,000,000,000` (`100,000.0000 SPX`) + canonical low-`S` `SIG_R1` ($1 \le s \le \lfloor N_{\text{P256}} / 2 \rfloor$).
2. **Gate 2 ($G_{\text{replay}} \in \{0,1\}$):** Strictly monotonic `seq_num > last_seq_num` + `16,384`-entry ring buffer + $2^{20}$-bit `7`-hash SHA-256 Bloom filter.
3. **Gate 3 ($G_{\text{90B}} \in \{0,1\}$ — Inline NIST SP 800-90B):** `RCT` ($C = 31$), `APT` ($W = 512$), byte Shannon $H_1 \ge 7.90\text{ bits/byte}$, and $\min(H_{\infty,\text{MCV}}, H_{\infty,\text{Markov-128}}) \ge 0.75\text{ bits/bit}$.
4. **Gate 4 (Sliding `163,840`-Bit 15-Test NIST SP 800-22 + Hysteresis):** $Q_{\text{raw}} < 8000\text{ bps} \implies \text{quarantined} = \texttt{true}$; recovery requires $Q_{\text{raw}} \ge 9000\text{ bps}$ across **3 consecutive epochs**, backed by a `7,056,000`-word (~7-day) off-chain staging buffer (`0` `SystemRandom` fallback).

### 3.4 Zero-Secret Three-Tier Key Registration (`reggenhw2`) & Account-Name Sovereignty
Enrollment in `qrandom.para::reggenhw2` verifies two domain-separated NIST P-256 Proof-of-Possession preimages without exposing any private scalar:

1. **Sealed Stick Proof (`0x51` Frame + `usedqc51` Anti-Replay):** The OTP-sealed `QCicada` scalar $d_{\text{hw}}$ signs a fresh non-degenerate 32-byte quantum entropy frame inside USB silicon. `qrandom.para` records `(device_serial, frame_digest, owner, used_at)` in `usedqc51` so captured enrollment frames can never be replayed.
2. **`142`-Byte DevReg Enclave Voucher (`SP8DE_ENCLAVE_VOUCHER_V1`):**
   $$m_{\text{vouch}} = \operatorname{SHA256}\!\left(\texttt{"SP8DE\_ENCLAVE\_VOUCHER\_V1"} \parallel \text{chain\_id}_{32} \parallel \operatorname{LE64}(\text{self}) \parallel \operatorname{LE64}(\text{owner}) \parallel \operatorname{LE32}(\text{serial}) \parallel PK^{\text{comp33}}_{\text{stick}} \parallel PK^{\text{comp33}}_{\text{enclave}}\right)$$
3. **`183`-Byte Host Enclave Binding Preimage (`SP8DE_QRNG_ENCLAVE_BIND_V1`):**
   $$m_{\text{bind}} = \operatorname{SHA256}\!\left(\texttt{"SP8DE\_QRNG\_ENCLAVE\_BIND\_V1"} \parallel \text{chain\_id}_{32} \parallel \operatorname{LE64}(\text{self}) \parallel \operatorname{LE64}(\text{owner}) \parallel \operatorname{LE64}(\text{chip}) \parallel \operatorname{LE32}(\text{serial}) \parallel PK^{\text{comp33}}_{\text{stick}} \parallel \text{nonce}_{32} \parallel H(\text{qc51})_{32}\right)$$
4. **Permanent Serial Binding & Account-Name Decoupling:**
   - `generators` contains **zero unregister/erase action**: `(device_serial, chip_id, last_seq_num, quality_eff_bps, quarantined)` is append-only to prevent Sybil reputation laundering.
   - Because `generators.owner` binds to the `uint64` Antelope **Account Name** rather than a static public key, operators rotate compromised or upgraded keys in `1.0 s` via `eosio::updateauth` (up to `8` weighted keys per `@owner` / `@active` permission) or transfer a dedicated generator account (`genqcicada11`) atomically to a buyer while preserving the stick's full audit lineage.
5. **Non-Loss Key Custody & Bijective Recovery Invariant (`G-CUSTODY`):**
   - **Cold `@owner` Path A (External Wallet, Recommended):** Accepts a pre-existing `PUB_R1_` or `PUB_K1_` public key verified against its 4-byte `RIPEMD-160(comp33 || curve_tag)` checksum and valid curve point before `create-account` unlocks.
   - **Cold `@owner` Path B (Bijective 24-Word Quantum BIP-39):** Maps `256` physical `QCicada` bits onto the standard 2,048-word BIP-39 lexicon (`8-bit` SHA-256 checksum), derives $S_{64} = \operatorname{PBKDF2-HMAC-SHA512}(\text{mnemonic}, \texttt{"mnemonic"}, 2048)$, and computes $d_{\text{owner}} = (\operatorname{HKDF-SHA256}(S_{64}, \texttt{"SP8DE\_BIP39\_OWNER\_R1\_V1"}, \texttt{"sp8de/v2/cold-owner-p256-r1"}) \bmod (N_{\text{P256}} - 1)) + 1$ identically across Python (`bip39_recovery.py`) and browser TypeScript (`bip39OwnerCrypto.ts`), gated by a mandatory 3-word verification check (`#3, #12, #21`) or client-side `AES-256-GCM` `.enc.json` vault download before account creation unlocks.
   - **Hot `@active` Enclave Persistence:** Both `sp8de_hw_bridge.py` (`:7852`) and the `sp8de-agent` `0.3.0` IDE extension create `enclave_p256.pem` atomically (`O_CREAT | O_EXCL`, mode `0600`) and block onboarding whenever `key_persisted == false`.

---

## 4. Antelope Spring 1.0+ Savanna `1.0 s` 2-Chain BLS12-381 Finality

Active finalizer policy $\mathcal{P}_t = \{(p_i, w_i, PK^{\text{BLS}}_i \in \mathbb{G}_1)\}_{i=1}^{m}$ defines quorum threshold $W_{\text{thresh}} = \lfloor \frac{2}{3}\sum_{i=1}^m w_i \rfloor + 1$ with mandatory `PopVerify` under DST `BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`. Block $B_h$ with `finality_digest` $D_h$ reaches **Strong 2-Chain Finality** at $B_{h+2}$ (`1.0 s`) iff:
1. `QC_1` in $B_{h+1}$ certifies $D_h$ with $\sum_{i \in S_1} w_i \ge W_{\text{thresh}}$:
   $$e\!\left(G_1,\; \sigma_{\text{QC}_1}\right) = e\!\left(\sum_{i \in S_1} PK^{\text{BLS}}_i,\;\; H_{\mathbb{G}_2}(D_h)\right)$$
2. `QC_2` in $B_{h+2}$ directly extends $B_{h+1}$ (`parent_digest == D_h`), certifies $D_{h+1}$ with $\sum_{i \in S_2} w_i \ge W_{\text{thresh}}$, and advances `last_irreversible_block >= h`.

`libsp8de_bls` links vendored **`supranational/blst @ 80e8ff50`**, achieving **`6.7 ms` sign+verify latency (`294.7×` speedup over Python `py_ecc`)**.

---

## 5. `qrandom.para`: Feldman `(t, n_comm)` VSS Tickets & Mechanism C Tokenomics

1. **Five-State Non-Abortable Ticket Lifecycle (`PENDING_VERIFY -> AVAILABLE -> COMMITTED -> REVEALED | SLASHED_NONREVEAL | EXPIRED`):** Active chip $c$ samples $a_0 \in [1, \ell - 1]$, publishes $t$ Ristretto255 commitments $C_k = a_k \cdot G_{\text{ristretto}}$ and $n_{\text{comm}}$ `ChaCha20-Poly1305` (`SP8DE_PARADICE_AEAD_V2`) guardian shares, and reaches `AVAILABLE` once `ack_count >= q_ack`. If a chip fails to reveal within deadline, any $t$ guardians reconstruct unique $a_0 = \sum_{j=1}^{t} y_{i_j} \prod_{m \ne j} \frac{-i_m}{i_j - i_m} \pmod{\ell}$ via `recovticket` in `< 2 ms` and slash the withholding chip.
2. **Oracle-Free Prepaid Utility Credits & Mechanism C (`40/30/20/10`):** `oracle_mode = INTERNAL_SCHEDULE` (`authorized_oracles = {}`) prices draws in account-bound **prepaid non-transferable utility credits** delivering **stable utility pricing** (`5.0000 QRNG` baseline, `<= 201,600` scheduled settlement cycles/day). Every settled draw routes **`40%` Generators** (pro-rata by $w_i = \text{accepted\_in\_epoch}_i \times \text{quality\_eff\_bps}_i$) · **`30%` Validators** · **`20%` Retired** (`10%` direct burn + `10%` automated `spade.treas` retirement) · **`10%` Net Protocol Sustainability**.
3. **Dual-Token Supply Conservation & Capital Lock Algebra:** Let $S_{\max} = 8,888,888,888.0000\text{ SPX}$ (`88,888,888,880,000` `4,SPX` integer units). With `spade.migr` holding zero `issue` permission ($C_{\text{claimed}}(t) + B_{\text{migr}}(t) = S_{\text{merkle}} \le 7,888,888,888.0000\text{ SPX}$) and cumulative slashing/protocol burns $D_{\text{burn}}(t)$ monotonically non-decreasing, liquid circulating supply at block $t$ obeys:
   $$S_{\text{liquid}}(t) = S_{\text{issued}}(t) - D_{\text{burn}}(t) - \Big(L_{\text{RAM/CPU/NET}}(t) + L_{\text{gen}}(t) + L_{\text{frost}}(t) + L_{\text{gov}}(t) + L_{\text{LP}}(t) + L_{\text{bot}}(t)\Big)$$
   where $L_{\text{gen}} \ge 100,000\text{ SPX/stick}$, $L_{\text{frost}} \ge 50,000\text{ SPX/guardian}$ (`35d` unbond), $L_{\text{gov}}$ enforces `locked_until_sec >= voting_ends_at` + `72h` cooldown, and $L_{\text{bot}}$ enforces $C_{\text{first}} / (C_{\text{first}} + B_{\text{tvl}}) \ge 0.15$ (`7d` cooldown).

---

## 6. Per-Slot Ristretto255 Mental Poker, `SP8DE_EVAL_V2` & `+900 s` Delayed Broadcast

Let $\mathbb{G}$ be the RFC 9496 Ristretto255 prime-order group (`L_RISTRETTO_LE`, `FIELD_P = 2^255 - 19`). Card $c \in \{0,\dots,D-1\}$ ($D \in \{52, 36\}$) maps via Elligator-2 to $M_c = \operatorname{HashToRistretto255}(\texttt{"SP8DE\_CARD\_V2"} \parallel \texttt{u8}(c))$.

1. **Sequential Shuffle & Full-Deck NIZK (`submshuffle`, `SPZK_SHUF_V2`):** Seat $j$ applies quantum-seeded $\pi_j \in S_D$ and blinding scalars $\{r_{j,s}\}$:
   $$C^{(j+1)}_s = \left(C^{(j)}_{1,\pi_j(s)} + r_{j,s}G,\;\; C^{(j)}_{2,\pi_j(s)} + r_{j,s}PK_{\text{shuf}}\right)$$
   attaching a 52-card **Bayer–Groth / Terelius–Wikström Grand-Product + ElGamal Linear-Map NIZK** (`O(1)` `266 B` step bisection in `chalshuffle`).
2. **Per-Slot Re-Keying (`rekeyslots`) & `96 B` `SP8DE_DLEQ_V2` Hole Delivery:** Seats publish $\{PK_{j,s}\}$ and offsets $W_{j,s} = (x_{j,s} - x_{j,0}) C^{(n)}_{1,s}$, yielding independently keyed slots $\tilde{C}_s$. Peers $i \ne j$ post $D_{i,h} = x_{i,h}\tilde{C}_{1,h}$ with `96 B` Chaum–Pedersen DLEQ proofs; on `ACT_FOLD`, seat $j$ reveals only undealt board scalars $\{x_{j,s} : s \in U_{\text{undealt}}\}$, keeping folded hole cards undecryptable forever.
3. **Setup-Free Showdown (`SP8DE_EVAL_V2`, `eval_snark_verifier.hpp`):** `20 B` header (`"SP8DE_EVAL_V2\0" || LE16(rank) || LE32(m)`) followed by an **Abe–Ohkubo–Suzuki 1-of-$m$ Ring Chaum–Pedersen DLEQ** closed loop ($c_m \equiv c_0 \pmod{\ell}$, $m \le 2,162$ in NLHE).
4. **`+900 s` Delayed Broadcast (`submtvcom -> revealtvhand`):** Scheduled series contenders commit `tv_cipher` + Feldman shares at `HOLE_DEAL`; `/arena/tv` enforces `HTTP 425 Too Early` until `T_end + 900 s`, when $\ge t$ guardians post DLEQ shares to emit `evtvreveal`.

---

## 7. Formal Solvency, `__uint128_t` Quarter-Kelly & Anti-Throw Theorem

Across segregated pools $P \in \{\texttt{dice.lp}, \texttt{spin.lp}, \texttt{rake.lp}, \texttt{odds.amm}\}$ and modular Arcade vaults (`spade.roul`, `spade.arcade`, `spade.bj21`) with total capital $T_P$ and reserved worst-case liability $R_P = \sum_{k=1}^{K} L_{\max}(r_k) \le T_P$ (`5%` correlated-group cap), multi-outcome Quarter-Kelly (`kelly_bps = 2500`) enforces $\max_{\omega \in \Omega} \operatorname{Liability}(\omega) \le \lfloor V_{\text{avail}} \cdot \text{kelly\_bps} / 10000 \rfloor$ prior to entropy draw, while variance-parameterized single-outcome bets bound $b_{\max}$ in exact `__uint128_t` integer units (`15 bps` pre-bet levy):

$$b_{\max} = \min\!\left(\left\lfloor \frac{A_P \cdot 2500 \cdot \text{edge\_bps}}{10000 \cdot \max(\sigma_{G,e4}^2,\; O_{\max,e4})} \right\rfloor,\;\; \left\lfloor \frac{B_{\text{liab}} \cdot 10000}{M_{\text{top,bps}} - 9985} \right\rfloor\right)$$

**Theorem 7.1 (Strict Negative-EV of On-Venue Bot Throwing).** For any open bot vault $b$ maintaining subordinated Creator First-Loss Bond $C_{\text{first}} / (C_{\text{first}} + B_{\text{tvl}}) \ge 0.15$ and `80/20` HWM split, enforcing linear `DRAWDOWN_SCALED` settlement and strict global fade ceiling $\Pi_{\max} \le \min(C_{\text{first,now}}, \min_m c_{\text{first,open}}(m), \text{epoch\_loss\_exposure}) - 1$ guarantees strictly negative net creator payoff $\Pi_{\text{net}}(\Delta) < 0$ for every intentional vault loss $\Delta > 0$. $\blacksquare$

---

## 8. Multi-Chain AI Rails, Zero-Fee Atomic Swaps & Dual-Track Governance

### 8.1 SP8DE Policy Brain (`agentguard.hpp`)
Enforces `0`-indexed chain bitmask (`SP8DE=0x01, EVM=0x02, BTC=0x04, LTC=0x08`), `max_tx_units`, rolling `max_epoch_units` (`86,400 s`), `velocity_max_per_min`, sorted-pair SHA-256 Merkle `allowed_targets_root`, unconditional bans on `0xA22CB465` (`setApprovalForAll`) and uncapped `0x87517C45` (`Permit2`), `< 1 ms` local / `1.0 s` global `pauseagent`, and `604,800 s` (7-day) cold `@owner` recovery over canonical `SP8DE_INTENT_V1` digests.

### 8.2 Ethereum Prague Smart Accounts (`Sp8deQuantumSmartAccount.sol` & `Sp8deAgentPaymaster.sol`, `solc 0.8.24`)
Implements **ERC-4337 v0.7 `PackedUserOperation`** verified via **`EIP-7951` P-256 (`0x0100`)** and **`EIP-2537` BLS12-381 (`0x000b` `G1ADD`, `0x000c` subgroup check, `0x000d` `G2ADD`, `0x000f` `PAIRING`, `0x0011` `MAP_FP2_TO_G2`)** with `ERC-7562`-compliant paymaster sponsorship, phantom-token `code.length > 0` guards, and an unconditional **30-day L1 cold escape**.

### 8.3 Bitcoin & Litecoin Taproot (`libsp8de_taproot` + `l1guardian.hpp`)
Executes 2-nonce (`\nu = 2`) **BIP-327 MuSig2** + **RFC 9591 FROST** (`MIN_GUARDIAN_BOND_SPX = 50,000.0000 SPX`, `35-day` unbonding > `30-day` escape) with a **`4,320`-block BTC (`17,280`-block LTC) `OP_CHECKSEQUENCEVERIFY` (`OP_CSV`)** cold escape script leaf and pure-C++17 **`verify_bip340_schnorr_cpp`** slashing (`nonce_auth_sig_64b` anti-framing).

### 8.4 Zero-Mint `1:1` Migration (`spade.migr` + `SPXBurnEscrowV2.sol`)
`spade.migr` holds **zero `eosio.token::issue` authority** (`claimed_supply + escrow_balance == S_merkle <= 8,888,888,888.0000 SPX`), verifying domain-separated `52 B` leaves / `64 B` internal Keccak-256 Merkle proofs and low-`S` EIP-191 signatures.

### 8.5 Zero-Fee Cross-Chain Atomic Settlement (`sp8de.htlc` & `Sp8deAtomicSwap.sol`)
Enforces immutable **`protocol_fee_bps == 0`** (`EOS-INV-HTLC-ZERO-FEE` static-analyzer invariant) across native `4,SPX`, ETH/ERC-20 (`Sp8deAtomicSwap.sol`), Bitcoin (`4,320`-block `OP_CSV`), and Litecoin (`17,280`-block `OP_CSV`) via SHA-256 hashlocks (`openswap -> claimhtlc / refundhtlc`) and BIP-340 Schnorr adaptor claims (`claimadaptor`).

### 8.6 Dual-Track Governance (`spade.gov`) & Zero-CDN `EEP-7 esr://` Wire Specification
1. **Effective Voting Weight Aggregation (`spadegov.cpp`):** For voter $v$ on proposal $p$ closing at $T_{\text{end}}$:
   $$W_{\text{eff}}(v) = S_{\text{gov}}(v) + B_{\text{gen}}(v) + D_{\text{proxy}}(v)$$
   where $S_{\text{gov}}(v)$ is direct staked `4,SPX` in `spade.gov::govstakes` (with `delegate_proxy == ""`), $B_{\text{gen}}(v)$ is cross-contract non-quarantined `staked_spx_units` read from `qrandom.para::generators`, and $D_{\text{proxy}}(v)$ is active delegated stake in `spade.gov::govproxies`. Proposal creation enforces $S_{\text{gov}}(p) + B_{\text{gen}}(p) \ge 500,000,000\text{ units}$ (`50,000.0000 SPX`).
2. **Anti-Vote-Hopping & `__uint128_t` Quorum/Supermajority:**
   - Casting `castvote` (or delegating via `setproxy`) sets `locked_until_sec = max(locked_until_sec, voting_ends_at)` on both `govstakes` and `govproxies`; `requnstake` is rejected while `now < locked_until_sec` and imposes an additional `259,200 s` (`72h`) cooldown before `claimunstake`.
   - At `finalizeprop` ($t \ge T_{\text{end}}$), exact `__uint128_t` integer cross-multiplication checks:
     $$(Y + N + A) \cdot 10000 \ge E_{\text{snap}} \cdot Q_{\text{bps}} \quad \land \quad Y \cdot 10000 \ge (Y + N) \cdot P_{\text{bps}}$$
     with $(Q_{\text{bps}}, P_{\text{bps}}) = (500, 6000)$ for `STANDARD_PARAM`/`TREASURY_GRANT`/`VENDOR_CA` and $(1000, 6667)$ for `CONSTITUTIONAL`. Passed proposals enter `QUEUED_TIMELOCK` for `exec_timelock_sec >= 172,800 s` (`48h`) prior to `15/21` `eosio.prods@active` `eosio.msig` execution and `markexecuted`.
3. **Zero-CDN `EEP-7 v2` (`esr://`) & ISO/IEC 18004 SVG QR (`esrSigningRequest.ts`):**
   - Header byte `0x82` (`version = 2 | 0x80` raw-deflate flag) followed by RFC 1951 `BTYPE=00` stored blocks (`[isFinal, len_lo, len_hi, ~len_lo, ~len_hi, ...payload]`) over Antelope binary `(chain_id_variant=1, chain_id_32b, req_variant=1_actions[], flags=0x01_broadcast, callback="", info=[])`, encoded in unpadded Base64URL (`esr://...`).
   - Placeholder signer `............1` (`u64 = 1`) / `............2` (`u64 = 2`) auto-populates the user's active account inside Greymass Anchor Desktop, Anchor Mobile, and Ledger without external `cb.anchor.link` WebSocket relays (`Content-Security-Policy: default-src 'self'`).
   - `eosio::voteproducer` actions deduplicate up to `30` candidates and sort strictly ascending by `uint64` Antelope name encoding prior to serialization.

---

## 9. Zero-String AI Containment, Hardware Custody & Native Sidecars

1. **`CanonicalGameState` Protobuf v3 (`proto/canonical_game_state.proto` + `libsp8de_wire`):** Exactly **`35` typed numeric/enum/`bytes32` fields and `0` `string` fields**, framed as `LE32(len) || proto3_bytes || LE32(CRC32C, poly 0x82F63B78)` (`69/69` differential tests).
2. **Hardware Custody & Sidecars:** `QCicada` (`entropy_liveness_only`) is separated strictly from `libsp8de_hsm` (`TPM 2.0` / `CNG` / `PKCS#11`) and `Quantra Desktop Hub` (`sign_governance_digest` + `:7852` `SP8DE_HW_AUTH_V2` client-first HMAC WS auth with mandatory Ricardian operator confirmation on `reqlpwithdr`, `claimlpwd`, `claimvault`, `vaultcreate`, `regsession`, `govpropose`, `govvote`, `voteproducer`, `msigapprove`).

---

## 10. Post-Quantum Cyber SDK (`libsp8de_pqc`), `SP8DE_QRATCHET_V1` & Shipped `spade.cert` (`v2.4` / Spin #4)

1. **Cleanroom C++20 KEM & Signature Suite (`cpp/libsp8de_pqc`, Zero Dependencies, ASan+UBSan Verified):**
   - **KEMs:** NIST FIPS 203 **`ML-KEM-768`** (`ek=1,184 B, dk=2,400 B, ct=1,088 B`, `0.341 ms`), CNSA 2.0 Level 5 **`ML-KEM-1024`** (`ek=1,568 B, dk=3,168 B, ct=1,568 B`, `0.489 ms`), and **`X-Wing`** Hybrid KEM (`X25519 + ML-KEM-768`, `pk=1,216 B, ct=1,120 B`, `SHA3-256` combiner with label `\.//^\`, `3.935 ms`), XOR-mixed across $k \ge 2$ distinct hardware `QCicada` streams.
   - **Two Independent PQ Signature Families:** NIST FIPS 204 **`ML-DSA-65`** (`pk=1,952 B, sig=3,309 B`, `0.351 ms` verify) & **`ML-DSA-87`** (`pk=2,592 B, sig=4,627 B`, `0.574 ms` verify, `q = 8,380,417`, `ctx = "spade.cert:v1"`) paired with **pure-`SHA-256` `WOTS+`** (`w = 16, n = 32, len = 67`, `pk=32 B, sig=2,144 B`, `0.333 ms` verify, `83 B` `SP8DE_WOTS_F1`/`SK1`, `2,196 B` `SP8DE_WOTS_PK_V1` — zero lattice and zero elliptic-curve assumptions).
2. **Continuous QRNG `2..5` Rolling Key Ratchet (`SP8DE_QRATCHET_V1`):** Derives $CK_{e+1} \parallel \text{seed}_0 \dots \text{seed}_{n-1}$ via FIPS 202 `SHAKE-256` from prior $CK_e$ and $k \ge 2$ `QCicada` XOR shares $Q_{\text{mix}}$, commits $n \in [2, 5]$ slots (`62 B` `SP8DE_QRING_SLOT_V1`, `83 B` `SP8DE_QRING_NODE_V1`) behind a constant `32 B` `ring_merkle_root`, rotates every `5` actions or `300 s` (`133 B` `SP8DE_QRING_ROTATE_V1`), enforces strictly monotonic `wots_next_index` leaf burn, and supports `1.0 s` `emergfreeze`.
3. **Shipped `spade.cert` Contract (`63,710 B` WASM32, `12` Actions, `6` Tables) & Spacetime Notary:** Verifies `initring`/`rotatering`/`verifyring`/`emergfreeze` plus Enterprise PKI (`regcorpca`, depth-32 `pubcertbatch`, `bindworkload`, `< 1.0 s` `quarantine`, `SP8DE_SPACETIME_STAMP_V1` `notarize`, and **100% Victim-First** `slashca` with `50/30/20` excess split) settled purely with **`4,SPAX`** bonds and **`4,QRC`** **prepaid non-transferable utility credits** (`0` third token). Ephemeral `Ristretto255` Mental Poker stays hardened via constant-time `point_scalarmult_ct` and fail-closed ABI v3 `zk-bls.worker.js`.

---

## 11. Native C++20, Full-Curve WASM & Verification Matrix (`v5.3` / Spin #4 `v2.4`)

![Plate 09 — Native C++20 Empirical Speedups](assets/plate_09_cpp20_benchmarks.svg)

| Artifact / Suite | Module | Verified Status (`2026-12-03` Spin #4) |
|---|---|---|
| `libblst.a` + `sp8de_bls` | `cpp/libsp8de_bls` | **`294.7×` speedup** (`6.7 ms` vs `1,971.6 ms`); IETF BLS12-381 KATs |
| `sp8de_nist` | `cpp/libsp8de_nist` | **`63.6×` speedup**; inline SP 800-90B + 15-test SP 800-22 parity |
| `sp8de_pqc` | `cpp/libsp8de_pqc` | **`ASan+UBSan` Cleanroom C++20:** `ML-KEM-768/1024`, `X-Wing`, `ML-DSA-65/87`, `WOTS+`, `SP8DE_QRATCHET_V1` (`0.165–3.935 ms`) |
| `sp8de_eval` | `cpp/libsp8de_eval` | **`12.6×` speedup**; `23,000`-hand NLHE differential (`0` mismatches) |
| `paradice_verifier_full.wasm` | `paradice_web/public/wasm/` | **`74,968 B` zero-import WASM (`14` exports, fail-closed ABI v3) + `< 2 ms` Zig JNI (`Casino APK v2.1`)** — full-curve Ristretto255 `96 B` DLEQ, `68 B` Feldman & `SPZK_SHUF_V2` |
| **C++17 Host & Zig WASM32 Build** | `code/EOS-smart-contracts/` | **`13/13` WASM32 Contracts + `250k+` Differential Fuzzers** (`spade_cert.wasm` `63,710 B`, CT `paradice.wasm` `910,596 B`, `0` WASI imports, frozen M8 untouched) |
| **Static Contract Analyzer** | `cpp_static_analyzer` | **`18/18` Contracts Passed (`13` WASM32 incl. `spade.cert` + `5` EVM)** (`0` blocking findings) |
| **Prague EVM Foundry Tests** | `contracts_eth/` | **`39/39` Passed (`256` fuzz runs/property)** (`SPXBurnEscrowV2`, `Sp8deAtomicSwap`, `Sp8deAgentPaymaster`, `Sp8deQuantumSmartAccount`) |
| **Frontend, `/pqc` Console & CLI** | `paradice_web` + `sp8de_cli` + `agent_skills/` | **Strict-CSP `/pqc` & `/cert` console + `sp8de` CLI `v2.3.0` + `SP8DE Studio v0.8.0` (`sp8de-agent-0.8.0.vsix`)** (`0` corpus/manifest drift) |
| **Workspace Security Gate** | `gate_scanner.py` | **`1,200+` files scanned, `0` findings** (`--require-m8-roots --paradice-prod`) |

---

## 12. Live Public Savanna Testnet Telemetry & GitHub Publication Binding

1. **Live Public Savanna Testnet (`*.testnet.sp8de.com`):** Antelope Spring `1.0.3` (`0.5 s` blocks, `1.0 s` LIB) with two physical `QCicada` optical sticks (`QC00000111` Linux, `QC00000554` Windows) exceeding `1,027,552+` accepted `uint16` quantum words at `10,000 bps` continuous NIST SP 800-90B health.
2. **Deterministic GitHub Publication Bundle:** All three White Paper volumes (`whitepaper_manifest.json`), the `17` canonical `SKILL.md` modules (+ Apache-2.0 `sp8de-create-game`), and the `18`-topic mathematical corpus (`sp8de_copilot_corpus.json`) are SHA-256-indexed inside `agent_skills/github_bundle_manifest.json` under `agent_skills/PUBLIC_GITHUB_DOCS_SCHEMA.json` (formal schema in Volume III §6).
