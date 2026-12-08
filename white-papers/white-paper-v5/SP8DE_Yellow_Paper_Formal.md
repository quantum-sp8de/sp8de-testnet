# SP8DE: Formal Cryptographic, Consensus & Protocol Specification

### *Domain-Separated Wire Schemas, Ristretto255 Mental Poker Proofs, Post-Quantum `SP8DE_QRATCHET_V1` Key Rings & `spade.cert`, Savanna 2-Chain BLS12-381 Finality, Multi-Chain Settlement & `__uint128_t` Conservation Laws*

**Document ID:** `SP8DE-YP-FORMAL` · Flagship Technical Yellow Paper (`v2.4` Post-Quantum Cryptographer & Auditor Specification)
**Network & Release Baseline:** December 2026 (`v2.4` Spin #4 — **Paradice** Suite `paradice.{app,roul,arc,bj}` · **La Fortuna** Unified Selector · **`SP8DE_QRATCHET_V1` Post-Quantum Suite & `spade.cert`** (`13` WASM32 + `5` EVM = `18` Audited Contracts) · **`SPAX` & `QRC`** Dual-Token Specification · `sp8de` CLI `v2.3.0` (upgrading `v2.2.0`) · Casino APK `v2.1` · Studio `v0.8.0`) · Antelope Spring `1.0.3` Savanna (`chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`)
**Companion Editions:** [SP8DE Flagship White Paper (`SP8DE_White_Paper_Human.md`)](SP8DE_White_Paper_Human.md) · [18-Contract WASM32 + EVM Security Audit Dossier (`v2.2` / Spin #4)](SP8DE_Smart_Contract_Audit_Dossier_v2.2.md) · Automated Verifier: `python3 scripts/verify_paper_constants.py` (`/ ./sp8de verify --quick`)

---

## 1. Notation, Primitives & Deterministic State-Transition Model

### 1.1 Byte Serialization and Concatenation Conventions
Throughout this specification:
- $A \parallel B$ denotes **unambiguous byte-array concatenation** (never arithmetic field or integer addition prior to hashing).
- $\operatorname{LE16}(x), \operatorname{LE32}(x), \operatorname{LE64}(x)$ denote `2-`, `4-`, and `8-byte` unsigned little-endian integer encodings; $\operatorname{BE32}(x), \operatorname{BE256}(x)$ denote big-endian encodings.
- All consensus state transitions execute inside deterministic single-threaded `wasm32-freestanding` C++17 modules (`scripts/build_contracts_wasm32_zig.py`, `0` WASI imports, `0` IEEE-754 `f32`/`f64` instructions) over exact `int64_t` and `__uint128_t` integers (`1.0000` token = $10^4$ atomic units; basis-point denominator $\text{BPS\_DENOM} = 10,000$).
- Let $\sigma_h$ denote global ledger state at Antelope Spring `1.0.3` Savanna block height $h$ ($\Delta_b = 500\text{ ms}$):

$$\sigma_{h+1} = \Upsilon\!\left(\sigma_h,\; T_h,\; \mathcal{E}_h\right)$$

where $T_h$ is the ordered sequence of authenticated transactions in block $B_h$, $\mathcal{E}_h$ is the sequence of hardware-signed photonic entropy transitions, and $\sigma_h = (\sigma^{\text{tok}}_h, \sigma^{\text{qrng}}_h, \sigma^{\text{para}}_h, \sigma^{\text{cert}}_h, \sigma^{\text{guard}}_h, \sigma^{\text{l1}}_h, \sigma^{\text{htlc}}_h, \sigma^{\text{gov}}_h, \sigma^{\text{migr}}_h)$ partitions state across nine canonical L1 account domains:

| Account | Source Directory / Target | Role & Consensus Invariant |
| :--- | :--- | :--- |
| **`eosio.token`** | Antelope System Token | Native **`4,SPAX`** (`S_{\max} = 8,888,888,888.0000\text{ SPAX} = 88,888,888,880,000` units; pre-Spin-4 C++ symbol `4,SPX` / `8,888,888,888.0000 SPX`) |
| **`qrandom.para`** | `code/EOS-smart-contracts/qrandom_paradice/` | `QCicada` PoP registry (`reggenhw2`, `rekeygen`), **La Fortuna** + Feldman VSS, **`4,QRC`** (*Quantum Randomness Credits*, pre-Spin-4 `4,QRNG`) **prepaid non-transferable utility credits** |
| **`paradice.app`** | `code/EOS-smart-contracts/paradice/` | Canonical Ristretto255 Mental Poker (CT hardened `point_scalarmult_ct`, `rekeyslots`, `authsession`), 7 quantum games, 4 Quarter-Kelly vaults |
| **`spade.roul` / `spade.arcade` / `spade.bj21`** | `code/EOS-smart-contracts/sp8de_{roulette,arcade,blackjack,game_sdk}/` | Modular **Paradice** suite (`paradice_game_sdk`) (`EntropyPoolMode = 0..3`, `4,294,967,289` Roulette, 16-bit Plinko, Crash, 312-card Blackjack) |
| **`spade.cert`** | `code/EOS-smart-contracts/spade_cert/` | Spin #4 `2..5` rolling multi-family PQ key rings (`SP8DE_QRATCHET_V1`: `ML-DSA-65/87`, pure-`SHA-256` `WOTS+`, `P-256`; `wots_next_index` burn; `1.0 s` `emergfreeze`) + Corporate PKI, `1.0 s` `quarantine`, `notarize`, `100%` Victim-First `slashca` |
| **`spade.guard`** | `code/EOS-smart-contracts/agentguard/` | `SP8DE_INTENT_V1` policy constitution, selector firewall, `1.0 s` `pauseagent`, `7d` `@owner` recovery |
| **`spade.l1g`** | `code/EOS-smart-contracts/l1guardian/` | Bitcoin/Litecoin Taproot `BIP-327` ($\nu=2$) `MuSig2` + `RFC 9591` `FROST` (`>= 50k SPX` bond, `35d` unbond) |
| **`spade.htlc`** | `code/EOS-smart-contracts/sp8de_htlc/` | Cross-chain SHA-256 HTLC & `33B` Schnorr adaptor swaps (`PROTOCOL_FEE_BPS == 0`) |
| **`spade.gov`** | `code/EOS-smart-contracts/spadegov/` | Stake + generator-bond referendums (`50k SPX` floor, `72h` unbond, `>= 48h` `eosio.msig` timelock) |
| **`spade.migr`** | `code/EOS-smart-contracts/spxmigrate/` | Zero-`issue` `1:1` Ethereum ERC-20 (`#26387083`) Keccak-256 Merkle claim escrow |

**Dual-Posture Non-Mutation Invariant (`Track A` vs. `Track B`, 13 WASM32 + 5 EVM = 18 Audited Contracts):** Across all **13 Antelope `wasm32-freestanding` C++17 smart contracts** (`10` active Track-B modules: `paradice`, `qrandom_paradice`, `sp8de_roulette`, `sp8de_arcade`, `sp8de_blackjack`, `spade_cert`, `agentguard`, `l1guardian`, `sp8de_htlc`, `spadegov`; plus `3` frozen Milestone M8 modules: `qrandom`, `spxmigrate`, `sp8depoker`) and **5 Solidity `0.8.24` Prague EVM contracts** (`Sp8deQuantumSmartAccount.sol`, `Sp8deAtomicSwap.sol`, `Sp8deAgentPaymaster.sol`, `SPXBurnEscrowV2.sol`, and frozen M8 `SPXBurnEscrow.sol`), the `25` frozen Milestone M8 files remain bit-for-bit unmodified (`sha256:064d89068ac97363fae6d737f4cafbcb8506c09955c53cca271579480f552120`, verified via `gate_scanner.py --require-m8-roots` and `sp8de version --json`).

---

## 2. Adversary Model & Security Game Definitions (`G-FINAL`..`G-QRATCHET`)

Let $\mathcal{A}$ be any probabilistic polynomial-time (`PPT`) adversary (and $\mathcal{Q}$ a quantum polynomial-time adversary for Section 8.4–8.5 `ML-KEM-768/1024`, `X-Wing`, `ML-DSA-65/87`, `WOTS+`, and `SP8DE_QRATCHET_V1` protocols) subject to six explicit boundary assumptions:
1. **Byzantine Finalizer Bound:** Corrupted Savanna finalizer weight satisfies $\sum_{i \in \mathcal{C}} w_i < \lfloor W_{\text{total}} / 3 \rfloor + 1$.
2. **Dishonest-Majority Poker Coalition:** At an $n$-seat table ($2 \le n \le 6$), $\mathcal{A}$ may corrupt up to $n - 1$ opposing seats, all network relays, and all block producers simultaneously.
3. **Threshold Guardian Bound:** Across any $(t, n_{\text{comm}})$ guardian committee with $2 \le t < q_{\text{ack}} \le n_{\text{comm}}$, $\mathcal{A}$ corrupts at most $t - 1$ guardians.
4. **Photonic Entropy Diversity:** In any multi-generator beacon ($k \ge 3$), $(k, m)$ Friends-&-Family quorum ($k \ge 1$), Hybrid `Mode 3` pool, or PQC seed derivation ($k \ge 2$), at least one participating `QCicada` device or `:7852` host enclave is uncompromised and contributes conditional min-entropy $H_\infty \ge \lambda$ (or raw physical min-entropy $H_\infty \ge 0.75\text{ bits/bit}$).
5. **Hostile Host / UI Assumption:** Browser DOMs, mobile UI threads, and LLM agent runtimes are untrusted; private scalars remain confined to `QCicada` OTP silicon, `AndroidKeyStore` / `TPM 2.0` / `0600` enclaves (`127.0.0.1:7852`), or external cold wallets (`EEP-7 esr://`).
6. **Malicious Silicon Vendor / Supply-Chain Adversary ($\mathcal{A}_{\text{vendor}}$):** For Sovereign private pools (`EntropyPoolMode = 1, 2, 3`), $\mathcal{A}_{\text{vendor}}$ knows all factory-provisioned serials $\{\text{serial}_j\}$, all factory OTP P-256 public keys $\{PK_{\text{chip}, j}\}$, all retail buyer shipping mappings, and all public SP8DE transactions, provided table participants do not disclose their local `:7852` `enclave_p256.pem` public keys $PK_{\text{enclave}}$ out-of-band to $\mathcal{A}_{\text{vendor}}$.

| Game | Target Module | Primitive & Hardness | Formal Security Property & Advantage Bound |
| :--- | :--- | :--- | :--- |
| **`G-FINAL`** | Savanna 2-Chain QC (`libsp8de_bls`, `Sp8deQuantumSmartAccount.sol`) | `BLS12-381` (`G2ProofOfPossession`), co-CDH + RFC 9380 RO | Mandatory `PopVerify` blocks rogue-key cancellation; finalizing conflicting blocks $B_h \ne B'_h$ requires $\ge \lfloor W_{\text{total}}/3 \rfloor + 1$ double-signed stake: $\operatorname{Adv}^{\text{fork}}_{\mathcal{A}}(\lambda) \le \operatorname{negl}(\lambda)$. |
| **`G-BLUFF`** | Per-Slot Mental Poker (`paradice.cpp::rekeyslots`) | RFC 9496 **Ristretto255** ($\ell \approx 2^{252}$), `DDH` in $\mathbb{G}$ | Independent slot keys $\{PK_{j,s}\}$ ensure `ACT_FOLD` reveals only $\{x_{j,s} : s \in U_{\text{undealt}}\}$; distinguishing folded $(c_0, c_1)$ obeys $\Pr[\mathcal{A} \text{ wins}] \le \frac{1}{2} + \operatorname{negl}(\lambda)$. |
| **`G-EVAL`** | Zero-Knowledge Showdown (`eval_snark_verifier.hpp`) | **AOS 1-of-$m$ Ring Chaum-Pedersen DLEQ** (`SP8DE_EVAL_V2`) | Special HVZK & computational soundness under DL in $\mathbb{G}$ (SHA-512 RO, zero trusted setup): $\mathcal{A}$ cannot forge rank $s' \ne \operatorname{eval\_7}(c_0, c_1, \text{board})$ above $\operatorname{negl}(\lambda)$, leaking `0` bits beyond equivalence class $s$. |
| **`G-TICKET`** | Non-Abortable Entropy (`qrandom_paradice.hpp`) | **Feldman $(t, n_{\text{comm}})$ VSS** over Ristretto255 | Commitment $C_0 = a_0 G$ ($0 < a_0 < \ell$) uniquely binds $a_0$; once $\text{ack\_count} \ge q_{\text{ack}} \ge t$, any $t$ valid shares reconstruct identical $a_0$ via `recovticket`, eliminating last-revealer abort bias. |
| **`G-SESSION`** | Scoped Mobile/Web Keys (`paradice.cpp::authsession`) | NIST P-256 (`EIP-7951` / `SIG_R1_` low-$S$), `EUF-CMA` | Compromising `PUB_R1_sess` (`player@spade.play`, `TTL <= 7200 s`) permits at most bounded in-table actions on `table_id` prior to `revokesess`; capability to execute `eosio.token::transfer` or vault withdrawal is identically `0`. |
| **`G-L1`** | Bridge-Free EVM & Taproot (`Sp8deQuantumSmartAccount.sol`, `l1guardian`) | `EIP-7951` + `EIP-2537`; `BIP-327` ($\nu=2$) + `FROST` + `BIP-340` | Dual-lock `EUF-CMA` + two-nonce `OMDL` immunity against Drijvers `ROS`; unauthorized guardian co-sign yields a deterministic `64B` `BIP-340` slash witness; `30d` EVM and `4,320`-block BTC `OP_CSV` escapes remain unilaterally spendable by cold `@owner`. |
| **`G-HTLC`** | Cross-Chain Swaps (`sp8de_htlc`, `Sp8deAtomicSwap.sol`) | SHA-256 Preimage + secp256k1 Adaptor DL | Atomic value conservation with immutable `PROTOCOL_FEE_BPS == 0` and $\Delta T_{\text{cross}} \ge 3,600\text{ s}$ asymmetric expiry safety margin. |
| **`G-GOV`** | Dual-Track Governance (`spadegov.hpp` + `eosio.msig`) | `__uint128_t` Thresholds + Stake Locks | `locked_until_sec >= voting_ends_at` + `259,200 s` (`72h`) cooldown restricts each staked `4,SPX` unit to $\le 1$ ballot per proposal; constitutional execution requires $\ge 172,800\text{ s}$ (`48h`) `eosio.msig` timelock. |
| **`G-PQC` / `G-CUSTODY`** | PQC Transport & Custody (`libsp8de_pqc`, `bip39_recovery.py`) | NIST FIPS 203 `ML-KEM-768` / `ML-KEM-1024` + `X-Wing` (`X25519 + ML-KEM-768`) + Bijective `BIP-39` | `IND-CCA2` confidentiality against $\mathcal{Q}$ (`k >= 2` QRNG XOR; hybrid `SHA3-256` combiner survives break of either ECC or lattice); zero unrecoverable `@owner` or unpersisted `:7852` (`O_CREAT\|O_EXCL` `0600`) enrollment. |
| **`G-UNLINK`** | Sovereign Device Pools (`entropy_pool_policy.hpp`) | `:7852` P-256 Key Separation + `82 B` `"SP8DE_POOL_DEV_V1"` & `84 B` `"SP8DE_HYBRID_POOL_V1"` SHA-256 RO/PRF | Silicon vendor $\mathcal{A}_{\text{vendor}}$ cannot link retail serials to private tables ($\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) \le \operatorname{negl}(\lambda)$); $(k, m)$ & Hybrid `Mode 3` draws preserve full 256-bit uniformity (`0` modulo bias under $L_M = \lfloor 2^{32}/M \rfloor \cdot M$) if $\ge 1$ source has $H_\infty \ge \lambda$. |
| **`G-QRATCHET`** | `2..5` Rolling PQ Key Ring (`spade.cert`, `libsp8de_pqc`) | Multi-Family Quorum (`ML-DSA-65/87` + Pure-`SHA-256` `WOTS+` + `P-256`) + `SHAKE-256` QRNG Ratchet (`SP8DE_QRATCHET_V1`) | Multi-family `EUF-CMA` unforgeability holds against $\mathcal{Q}$ even if *all* ECC and *all* lattice schemes break simultaneously whenever `WOTS+` is mandatory (`wots_next_index` strictly monotonic); post-compromise forward secrecy restores after one `rotatering` epoch with $\ge 1$ honest `QCicada` stream (`Adv <= negl(lambda)`). |

---

## 3. Photonic Entropy Wire Schemas, Sovereign Pool Automaton & Vendor-Unlinkability (`G-UNLINK`)

### 3.1 Canonical NIST P-256 Curve & Low-$S$ Signature Verification
Both `qrandom_paradice.hpp:79–164` and `ristretto255_dleq.hpp:51–63, 1448–1646` enforce curve membership over $\mathbb{F}_{p_{256}}$ ($p_{256} = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1$, $Y^2 \equiv X^3 - 3X + B \pmod{p_{256}}$) and strict low-$S$ canonicality against group order:

$$N_{\text{P256}} = \texttt{0xFFFFFFFF\_00000000\_FFFFFFFF\_FFFFFFFF\_BCE6FAAD\_A7179E84\_F3B9CAC2\_FC632551}$$

$$N_{\text{P256}} / 2 = \texttt{0x7FFFFFFF\_80000000\_7FFFFFFF\_FFFFFFFF\_DE737D56\_D38BCF42\_79DCE561\_7E3192A8}$$

Every Antelope `eosio::signature` (`packed_sig.size() == 66`: `1B` variant `0x01` + `1B` header $h \in [31, 34]$ + `32B` $r_{\text{be}}$ + `32B` $s_{\text{be}}$) must satisfy $1 \le r < N_{\text{P256}}$, $1 \le s \le \lfloor N_{\text{P256}} / 2 \rfloor$, and `eosio::assert_recover_key(digest, sig, expected_pubkey)`.

### 3.2 Exact Wire Layouts: `72B` `<HBBI`, `100B` Batch-A, `138B` Cert, `142B` Voucher, `183B` Bind & `166B` `rekeygen`

```text
[1] 72-Byte `<HBBI` Hardware Certificate (`qrandom_paradice.hpp:237-254`, `ristretto255_dleq.hpp:1651-1696`)
Offset (Hex)   Bytes   Field             Type & Consensus Invariant
------------   -----   ---------------   -------------------------------------------------------------------
0x00..0x01       2 B   reserved_zero     uint16_le == 0x0000
0x02             1 B   hw_major          uint8 >= 1  (rejects legacy mispacked `<HHI` where byte 0x02 == 0)
0x03             1 B   hw_minor          uint8
0x04..0x07       4 B   device_serial     uint32_le > 0 (matches compressed pubkey parity & `devbind` serial)
0x08..0x27      32 B   pubkey_x_be       NIST P-256 affine X (big-endian, < p_256, non-zero)
0x28..0x47      32 B   pubkey_y_be       NIST P-256 affine Y (big-endian, Y^2 == X^3 - 3X + B mod p_256)
------------   -----   ---------------   -------------------------------------------------------------------
Total = 72 B   | Signed by Protocol/Vendor CA over 138-Byte `SP8DE_HBBI_CERT_V2` preimage:
  138 B = "SP8DE_HBBI_CERT_V2" (18B) || chain_id (32B) || LE64(self) (8B) || LE64(owner) (8B) || cert_72b (72B)

[2] 100-Byte Tier-1 Batch-A Factory OTP Merkle Leaf (`qrandom_paradice.hpp:192-210`)
  100 B = "SP8DE_HWBATCH_LEAF_V1:" (22B) || LE64(batch_id) (8B) || LE32(serial) (4B) || maj (1B) || min (1B) || XY (64B)
  Verified via sorted-pair SHA-256 (`min(a,b) || max(a,b)`, `MAX_HWBATCH_MERKLE_DEPTH = 32`).

[3] 142-Byte DevReg Enclave Voucher (`qrandom_paradice.hpp:344-377`, `reggenhw2`)
Offset (Dec)   Bytes   Field                     Description
------------   -----   -----------------------   -----------------------------------------------------------
  0 ..  23      24 B   domain_tag                ASCII `"SP8DE_ENCLAVE_VOUCHER_V1"` (no NUL)
 24 ..  55      32 B   chain_id_32b              `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`
 56 ..  63       8 B   contract_self_le64        `LE64("qrandom.para"_n.value)`
 64 ..  71       8 B   owner_le64                `LE64(owner.value)`
 72 ..  75       4 B   device_serial_le32        `LE32(device_serial)`
 76 .. 108      33 B   stick_comp33              `0x02/0x03 || X_be32` of OTP stick P-256 key
109 .. 141      33 B   enclave_comp33            `0x02/0x03 || X_be32` of persisted host enclave P-256 key
------------   -----   -----------------------   -----------------------------------------------------------
Total = 142 B  | Digest `m_vouch = SHA256(buf[0..141])` verified against `ca_v2_pubkey`.

[4] 183-Byte Host Enclave Binding Preimage (`qrandom_paradice.hpp:382-413`, `reggenhw2`)
Offset (Dec)   Bytes   Field                     Description
------------   -----   -----------------------   -----------------------------------------------------------
  0 ..  25      26 B   domain_tag                ASCII `"SP8DE_QRNG_ENCLAVE_BIND_V1"` (no NUL)
 26 ..  57      32 B   chain_id_32b              Canonical 32-byte Savanna `chain_id`
 58 ..  65       8 B   contract_self_le64        `LE64("qrandom.para"_n.value)`
 66 ..  73       8 B   owner_le64                `LE64(owner.value)`
 74 ..  81       8 B   chip_id_le64              `LE64(chip_id)`
 82 ..  85       4 B   device_serial_le32        `LE32(device_serial)`
 86 .. 118      33 B   stick_comp33              Compressed 33B stick P-256 public key
119 .. 150      32 B   nonce_32b                 Monotonic `LE64(seq)` prefix > `devbind.last_bind_nonce`
151 .. 182      32 B   qc51_digest_32b           `SHA256(qc51_frame_32b)` (recorded in `usedqc51`, >= 8 distinct bytes)
------------   -----   -----------------------   -----------------------------------------------------------
Total = 183 B  | Digest `m_bind = SHA256(buf[0..182])` signed by `enclave_pubkey`.

[5] 166-Byte Host Enclave Rotation Preimage (`qrandom_paradice.hpp:497-526`, Closure `C-02` `rekeygen`)
  166 B = "SP8DE_REKEYGEN_V2" (17B) || chain_id (32B) || LE64(self) (8B) || LE64(owner) (8B) || LE32(serial) (4B) || stick_comp33 (33B) || nonce_32b (32B) || qc51_digest_32b (32B)
  Enforces `!g_it->quarantined`, unique `bypubkey`, and `now >= last_rekey_at + MIN_REKEYGEN_COOLDOWN_SEC` (`86,400 s` = 24h) in `genkeyrots`.
```

### 3.3 Four-Gate NIST Automaton, *La Fortuna* Concatenation, Feldman VSS & `REJECT_LIMIT` (`C-05`)
1. **Batch Submission & Quality Hysteresis (`qrandom_paradice.cpp:42–60, 1520–1576`):**
   Each batch signs `SHA256("SP8DE_QCICADA_SUBMISSION_V2" (27B) || chain_id (32B) || LE64(self) (8B) || LE64(generator) (8B) || LE64(chip_id) (8B) || LE64(seq_num) (8B) || LE32(count) (4B) || LE16(v_0)...LE16(v_{k-1}) || frame_digest_32b)` (`1 <= count <= 256`). Quality scores $Q_{\text{raw}} \in [0, 10000]\text{ bps}$ obey:
   $$Q_{\text{raw}} < 8000 \lor \text{hard\_fault} \implies (\text{quarantined} \leftarrow \texttt{true},\; Q_{\text{eff}} \leftarrow 0,\; \text{streak} \leftarrow 0)$$
   $$\text{quarantined} \land Q_{\text{raw}} \ge 9000 \text{ for } 3 \text{ consecutive epochs } (e_{t} > e_{t-1}) \implies (\text{quarantined} \leftarrow \texttt{false},\; Q_{\text{eff}} \leftarrow Q_{\text{raw}})$$
2. **Exact *La Fortuna* Byte-Exact Formula (`la_fortuna.hpp:50–83`):**
   Given block number $B_{\text{num}}$, tapos block prefix $B_{\text{prefix}}$, payer $A_{\text{payer}}$, microsecond timestamp $T_{\mu\text{s}}$, and five `uint16` quantum words $r_0, \dots, r_4$:
   $$H_{\text{quantum}} = \operatorname{SHA256}\!\left(\operatorname{BE256}\!\left(\sum_{k=0}^{4} \operatorname{BE256}\!\big(\operatorname{SHA256}(\operatorname{LE16}(r_k))\big) \bmod 2^{256}\right)\right)$$
   $$N_{\text{win}} = \operatorname{SHA256}\!\Big(\underbrace{\operatorname{LE32}(B_{\text{num}}) \parallel \operatorname{LE32}(B_{\text{prefix}}) \parallel \operatorname{LE64}(A_{\text{payer}}) \parallel \operatorname{LE64}(T_{\mu\text{s}})}_{24\text{ B}} \;\parallel\; \underbrace{H_{\text{quantum}}}_{32\text{ B}}\Big) \quad (56\text{ B outer preimage})$$
   *(Note: Legacy `qrandom` stream-slice indexing uses recursive decimal digit-sum `GetValue(v) in [0, 24]` to index an 8-byte window inside a 32-byte digest without wraparound; all outer fields are strictly concatenated via `||`.)*
3. **Feldman $(t, n_{\text{comm}})$ VSS Tickets & Multi-Generator Beacon (`qrandom_paradice.hpp:417–437`, `ristretto255_dleq.hpp:1336–1437`):**
   Ticket commitment signs `146-byte` `"SP8DE_TICKET_HW_V3"` over `commit_hash = SHA256("SP8DE_TICKET_V2" (15B) || LE64(chip_id) || LE64(seq_num) || C_0)` (`63B`), where $C_k = a_k G \in \mathbb{G}$ ($k \in \{0, \dots, t-1\}$, $t \ge 3$, $q_{\text{ack}} = 5$). Guardian $x_g \ge 1$ verifies share $y_g = \sum_{k=0}^{t-1} a_k x_g^k \bmod \ell$ (`68B`, `40B`, or `36B` share wire) via Horner's rule:
   $$y_g \cdot G \stackrel{?}{=} C_0 + x_g \cdot (C_1 + x_g \cdot (C_2 + \dots))$$
   On non-reveal past `reveal_deadline` (`TICKET_PENDING_TTL_SEC = 10 s`, `DICE_CHIP_REVEAL_TTL_SEC = 2 s`), `recovticket` reconstructs $a_0$ in $\mathbb{Z}_\ell$:
   $$a_0 = \sum_{i=0}^{t-1} y_i \prod_{j=0,\, j \ne i}^{t-1} \frac{-x_j}{x_i - x_j} \pmod{\ell}, \qquad \text{verifying } a_0 \cdot G == C_0$$
   Multi-generator beacons (`drawbeacon`, $3 \le k \le 32$ distinct generator accounts) compute:
   $$B_{\text{beacon}} = \operatorname{SHA256}\!\left(\texttt{"SP8DE\_QRNG\_BEACON\_V2"}\;(20\text{ B}) \parallel t_1 \parallel \dots \parallel t_k \parallel \text{context}_{32\text{B}}\right)$$
4. **Zero-Bias Rejection Sampling (`paradice.cpp:3330–3390`, Closure `C-05`):**
   - General `sha256_ctr_stream::uniform(span)` (`la_fortuna.hpp:176–188`) computes exact threshold $\tau = (2^{32} - \text{span}) \bmod \text{span} = (\texttt{0U} - \text{span}) \bmod \text{span}$ and rejects $r < \tau$.
   - Spin & Go (`SPIN_BASIS = 1,000,000`, `SPIN_DEFAULT_FEE_BPS = 500`) enforces exact **`REJECT_LIMIT_U32 = 4,294,000,000`** ($\lfloor 2^{32} / 10^6 \rfloor \times 10^6$). If initial $u_{32} \ge 4,294,000,000$ (`0.0225%` tail), deterministic counter mode evaluates $\text{cand}_{\text{ctr}} = \operatorname{LE32}(\operatorname{SHA256}(\texttt{"SP8DE\_SPIN\_REJ\_V1"}\;(17\text{ B}) \parallel \operatorname{LE16}(q_0)\dots \parallel \texttt{u8}(\text{ctr}))[0..3])$ for $\text{ctr} \in [0, 63]$ until $\text{cand} < 4,294,000,000$, then sets $\text{roll} = \text{cand} \bmod 1,000,000$ across the actuarially exact 7-tier table (`50` at `1000x`, `500` at `100x`, `8,000` at `25x`, `28,000` at `10x`, `25,000` at `6x`, `121,550` at `4x`, `816,900` at `2x`; $\sum w_i = 10^6$, $\sum w_i M_i = 2,850,000 \implies \mathbb{E}[M] = 2.850000\times = 95.00\%$ of $3\times$ buy-in).
5. **Live `buycred` Burn-on-Use Utility Credit Accounting (`C-02` & `C-05`):**
   Consumers acquire **prepaid non-transferable utility credits** (`qrandom.para::credits` + companion `credledger` row tracking `available_qrng_escrow_units`, `available_spx_escrow_units`, `backed_qrng_units`, `backed_spx_units`, `burned_qrng_on_use_units`, `burned_spx_on_use_units`, `purchased_credits`, and `consumed_paid_credits`; zero credit-transfer action) at **stable utility pricing** (`DEFAULT_UTILITY_PRICE_UNITS = 50,000` = `5.0000 QRNG`, bounded by `[100, 10,000,000]` units, `DEFAULT_MAX_STEP_BPS = 1500`). Every entropy draw (`draw5`, `buyrandom`, `redeemcred`, `consumecred`, and cross-contract `paradice.app` table/dice draws via `buycred` / `debit_credits_and_accrue_fee`) atomically decrements `balance_credits -= credits_amount`, increments `lifetime_redeemed += credits_amount`, proportionally burns escrowed backing on use in `credledger`, and accrues `epoch_fee_pool_units += (__uint128_t)credits_amount * random_price.amount` (`qrandom_paradice.cpp:1367–1490`).

### 3.4 Four-Mode Sovereign `EntropyPoolMode` (`0..3`) State-Transition Automaton (`entropy_pool_policy.hpp`)

Every table or game instance $T$ across `paradice.app`, `spade.roul`, `spade.arcade`, and `spade.bj21` stores an immutable or host-governed policy tuple $\Pi_T = (\text{mode} \in \{0, 1, 2, 3\},\; \text{creator},\; \text{salt}_T \in \{0,1\}^{256},\; k_{\min} \in [1, 16],\; \mathcal{D}_T,\; \mathcal{C}_T)$ configured via `createtable` and mutated (prior to active hand/spin lock) exclusively by `require_auth(creator)` via `approvedev` and `revokedev`:

| `EntropyPoolMode` | Symbolic Identifier | Admission & Quorum Predicate | Round Seed Derivation $N_{\text{final}} \in \{0,1\}^{256}$ |
| :--- | :--- | :--- | :--- |
| **`0`** | `PUBLIC_REPUTATION_POOL` | $\forall g \in S_{\text{pub}}:\; \text{staked\_spx\_units}(g) \ge 1,000,000,000\;(100,000.0000\text{ SPX}) \land \neg\text{quarantined}(g) \land Q_{\text{eff}}(g) \ge 9500\text{ bps}$ | $N_{\text{public\_rep}}$ drawn from `qrandom.para` *La Fortuna* `draw5` or $(t, n)$ `drawbeacon` |
| **`1`** | `OWN_DEVICES_ONLY` | $1 \le |\mathcal{D}_T| \le 16$; creator binds compressed `33 B` `PUB_R1_` `:7852` enclave keys, **reusable across concurrent tables** $\{T_1,\dots,T_r\}$ with `0` extra `SPX` bond | Canonical low-$S$ `SIG_R1_` signed enclave draw $e_1$ mixed with block/round domain tag |
| **`2`** | `FRIENDS_AND_FAMILY_QUORUM` | $1 \le k_{\min} \le m \le 16$ distinct circle enclaves authorized in plaintext set $\mathcal{D}_T$ or salted `32 B` commitment set $\mathcal{C}_T$ (`82 B` `"SP8DE_POOL_DEV_V1"` preimage) | $N_{\text{friends}} = \operatorname{SHA256}\!\big(\texttt{"SP8DE\_POOL\_DRAW\_V1"} \parallel \operatorname{LE64}(\text{table\_id}) \parallel \operatorname{LE64}(\text{round\_id}) \parallel \bigoplus_{r=1}^{k} e_{i_r}\big)$ for $k \ge k_{\min}$ distinct verified enclaves |
| **`3`** | `HYBRID_PUBLIC_XOR_FRIENDS` | Requires **both** a valid `Mode 0` high-reputation public draw $N_{\text{public\_rep}}$ **and** a valid `Mode 2` $k$-of-$m$ circle draw $N_{\text{friends}}$ | $N_{\text{final}} = \operatorname{SHA256}\!\big(\texttt{"SP8DE\_HYBRID\_POOL\_V1"}\;(20\text{ B}) \parallel N_{\text{public\_rep},32\text{B}} \parallel N_{\text{friends},32\text{B}}\big)$ (`84 B` preimage) |

**Exact Zero-Bias Modulo Reduction (`rejection_sampler.hpp`):** For any finite target modulus $M \in [2, 2^{31}]$ (e.g., $M = 37$ for European single-zero Roulette `0..36` in `spade.roul`, $M = 1,000,000$ for Spin & Go), `exact_u32_reject_limit(M)` defines compile-time rejection threshold:

$$L_M = \left\lfloor \frac{2^{32}}{M} \right\rfloor \cdot M \qquad \big(\texttt{static\_assert}(L_M \bmod M == 0)\big)$$

Specifically, for $M = 37$, $L_{37} = \lfloor 4,294,967,296 / 37 \rfloor \times 37 = 116,080,197 \times 37 =$ **`4,294,967,289`** (rejecting only the `7` upper values `4,294,967,289..4,294,967,295`, tail probability $7 / 2^{32} \approx 1.63 \times 10^{-9}$; for reference $M = 38$ yields $L_{38} = 4,294,967,290$). Whenever candidate $u_{32} = \operatorname{LE32}(\operatorname{SHA256}(\text{domain} \parallel \operatorname{LE64}(\text{round\_id}) \parallel N_{\text{final}} \parallel \operatorname{LE32}(\text{attempt}))[0..3]) \ge L_M$, deterministic counter $\text{attempt} \in \{0, 1, \dots\}$ increments until $u_{32} < L_M$, returning $u_{32} \bmod M$ with conditional modulo bias identically **`0`**.

### 3.5 Formal Theorem & Security Game `G-UNLINK` (Vendor-to-Owner Unlinkability & Key-Separation Indistinguishability)

```text
[6] 82-Byte Salted Friends-&-Family Device Commitment (`entropy_pool_policy.hpp`, `EntropyPoolMode = 2, 3`)
Offset (Dec)   Bytes   Field                     Encoding & Unlinkability Invariant
------------   -----   -----------------------   -----------------------------------------------------------
  0 ..  16      17 B   domain_tag                ASCII `"SP8DE_POOL_DEV_V1"` (17 bytes, no NUL)
 17 ..  48      32 B   table_salt_32b            Per-table 256-bit high-entropy salt `salt_T`
 49 ..  81      33 B   enclave_comp33            Compressed 33-byte NIST P-256 `PUB_R1_` (`0x02/0x03 || X_be32`)
------------   -----   -----------------------   -----------------------------------------------------------
Total = 82 B   | Commitment `C_i = SHA256(buf[0..81])` (17 + 32 + 33 = 82 bytes exact preimage).

[7] 84-Byte Hybrid Public-XOR-Friends Mix Preimage (`entropy_pool_policy.hpp`, `EntropyPoolMode = 3`)
Offset (Dec)   Bytes   Field                     Encoding & Collusion-Resilience Invariant
------------   -----   -----------------------   -----------------------------------------------------------
  0 ..  19      20 B   domain_tag                ASCII `"SP8DE_HYBRID_POOL_V1"` (20 bytes, no NUL)
 20 ..  51      32 B   n_public_rep_32b          32-byte draw from bonded `qrandom.para` (`>= 100k SPX`, `>= 9500 bps`)
 52 ..  83      32 B   n_friends_32b             32-byte draw from k-of-m Friends-&-Family enclave quorum
------------   -----   -----------------------   -----------------------------------------------------------
Total = 84 B   | Output `N_final = SHA256(buf[0..83])` (20 + 32 + 32 = 84 bytes exact preimage).
```

**Adversary Definition ($\mathcal{A}_{\text{vendor}}$).** Let $\mathcal{A}_{\text{vendor}}$ be a PPT adversary modeling a malicious or compromised physical QRNG chip manufacturer, factory CA, and retail fulfillment operator. Prior to protocol execution, $\mathcal{A}_{\text{vendor}}$ possesses the complete manufacturing ledger $\mathcal{L}_{\text{fab}} = \{(\text{serial}_j,\; PK_{\text{chip}, j},\; \text{cert}_j,\; \text{buyer\_identity}_j)\}_{j=1}^{M_{\text{fab}}}$, may retain hardware/trapdoor knowledge of internal OTP chip scalars for a corrupted subset $\mathcal{B} \subset \{1, \dots, M_{\text{fab}}\}$, and passively/actively observes all public SP8DE Layer-1 blocks, `createtable` / `approvedev` transactions, and revealed game draws.

**Two-Layer Key-Separation Architecture:**
1. **Layer 1 (Host Enclave Isolation):** Each device owner generates an independent NIST P-256 keypair $(sk_{\text{enclave}}, PK_{\text{enclave}}) \leftarrow \operatorname{KeyGen}(1^\lambda)$ inside local mode-`0600` `enclave_p256.pem` behind `127.0.0.1:7852` (never transmitted to the factory CA, DevReg, or retail checkout, and never paired on-chain with `device_serial` or $PK_{\text{chip}}$ in `Modes 1, 2, 3` unless disclosed out-of-band by the owner). Inside `:7852`, each enclave contribution $e_i = \operatorname{SHA256}(\texttt{"SP8DE\_ENCLAVE\_MIX\_V1"} \parallel r^{\text{OS}}_i \parallel r^{\text{QCicada}}_i)$ mixes fresh host kernel entropy with raw `QCicada` photonic bytes.
2. **Layer 2 (`82 B` Salted Table Allowlist Commitment):** For private table $T$ with uniform salt $\text{salt}_T \stackrel{\$}{\leftarrow} \{0,1\}^{256}$, each circle enclave $i \in \{1, \dots, m\}$ is committed on-chain as:
   $$C_i = \operatorname{SHA256}\!\Big(\texttt{"SP8DE\_POOL\_DEV\_V1"}\;(17\text{ B}) \;\parallel\; \text{salt}_T\;(32\text{ B}) \;\parallel\; PK_{\text{enclave}, i}\;(33\text{ B})\Big) \quad (82\text{ B})$$

**Definition 3.1 (Security Game `G-UNLINK`).**
- **Experiment $\mathbf{Exp}^{\text{G-UNLINK-ID}}_{\mathcal{A}_{\text{vendor}}}(\lambda)$ (Vendor-to-Owner Unlinkability):** $\mathcal{A}_{\text{vendor}}$ outputs two distinct honest retail buyers $(\beta_0, \beta_1)$ from $\mathcal{L}_{\text{fab}}$. Challenger $\mathcal{C}$ samples $b \stackrel{\$}{\leftarrow} \{0,1\}$, initializes buyer $\beta_b$'s local `:7852` enclave $(sk_{\text{enclave}}, PK_{\text{enclave}}) \leftarrow \operatorname{KeyGen}(1^\lambda)$ and table salt $\text{salt}_T \stackrel{\$}{\leftarrow} \{0,1\}^{256}$, posts `82 B` commitment $C_i$ (and, in the post-reveal phase, reveals $(\text{salt}_T, PK_{\text{enclave}})$ or keeps unrevealed standby commitments hidden under $\text{salt}_{T'}$ across tables $T \ne T'$), and executes polynomial-many rounds. $\mathcal{A}_{\text{vendor}}$ outputs guess $b' \in \{0,1\}$ with advantage $\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) = \big|\Pr[b' = b] - \frac{1}{2}\big|$.
- **Experiment $\mathbf{Exp}^{\text{G-UNLINK-MIX}}_{\mathcal{A}}(\lambda)$ (`1`-of-`$(k+1)$` Corruption Resilience):** Adversary $\mathcal{A}$ (combining $\mathcal{A}_{\text{vendor}}$ with up to $k - 1$ corrupted circle participants in `Mode 2`, or corrupting either `100%` of public pool generators *or* `100%` of private circle participants in `Mode 3`) adaptively chooses corrupted shares while at least one honest enclave/generator $i^*$ contributes $X_{i^*}$ with conditional min-entropy $H_\infty(X_{i^*} \mid \text{view}_{\mathcal{A}}) \ge \lambda$. Challenger outputs $N_0 = N_{\text{final}}$ or $N_1 \stackrel{\$}{\leftarrow} \{0,1\}^{256}$; $\mathcal{A}$ guesses $d' \in \{0,1\}$ with advantage $\operatorname{Adv}^{\text{G-UNLINK-MIX}}_{\mathcal{A}}(\lambda) = \big|\Pr[d' = d] - \frac{1}{2}\big|$.

**Theorem 3.1 (`G-UNLINK` Vendor Unlinkability & `1`-of-`$(k+1)$` Uniformity).** *Model `SHA-256` as a Random Oracle $\mathcal{O} : \{0,1\}^* \to \{0,1\}^{256}$ (with $\lambda = 256$) against any adversary making at most $q_{\text{RO}}$ oracle queries, and assume owners do not disclose $(PK_{\text{enclave}}, \text{serial}_j)$ out-of-band to $\mathcal{A}_{\text{vendor}}$. Then:*
1. ***(Vendor-to-Owner & Cross-Table Unlinkability):*** $\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) \le \frac{q_{\text{RO}}}{2^{256}} = \operatorname{negl}(\lambda)$. *Specifically, for fresh $PK_{\text{enclave}} \leftarrow \operatorname{KeyGen}(1^\lambda)$, the distribution of $(\text{salt}_T, PK_{\text{enclave}}, C_i)$ is statistically independent of $(\text{serial}_{\beta_b}, PK_{\text{chip}, \beta_b})$ even after reveal ($\text{Adv} = 0$), and for reused $PK_{\text{enclave}}$ across unrevealed commitments $C_i^{(T')}$ with hidden $\text{salt}_{T'} \stackrel{\$}{\leftarrow} \{0,1\}^{256}$, distinguishing advantage is bounded by $q_{\text{RO}} / 2^{256}$.*
2. ***(`1`-of-`$(k+1)$` Corruption Resilience & Zero-Bias Output):*** *In $(k, m)$ Friends-&-Family (`Mode 2`, $k \ge 1$) or Hybrid (`Mode 3`), whenever at least one participating enclave or public generator $i^*$ contributes conditional min-entropy $H_\infty(X_{i^*} \mid \text{view}_{\mathcal{A}}) \ge \lambda$, final draw $N_{\text{final}}$ satisfies:*
   $$\operatorname{Adv}^{\text{G-UNLINK-MIX}}_{\mathcal{A}}(\lambda) \le \frac{q_{\text{RO}}}{2^{\lambda}} = \operatorname{negl}(\lambda)$$
   *and rejection-sampled draw $\text{Out}_M \in \{0, \dots, M-1\}$ under $L_M = \lfloor 2^{32}/M \rfloor \cdot M$ has statistical distance $\le \operatorname{negl}(\lambda)$ from uniform $U_M$ with conditional modulo bias identically `0`.*

*Proof.*
**(Part 1 — Unlinkability):** In `Modes 1, 2, 3`, $(sk_{\text{enclave}}, PK_{\text{enclave}})$ is sampled locally via $\operatorname{KeyGen}(1^\lambda)$ using host randomness without taking $(\text{serial}_{\beta_b}, sk_{\text{chip}, \beta_b}, \text{cert}_{\beta_b})$ as input, and raw `QCicada` bytes are hashed inside `:7852` without publishing `0x51` chip signatures on-chain. Thus the joint distribution of $(\text{salt}_T, PK_{\text{enclave}}, C_i, e_i)$ under $b = 0$ is identical to its distribution under $b = 1$, giving exact zero advantage on retail-serial linkage. Furthermore, whenever an operator reuses $PK_{\text{enclave}}$ across distinct tables $T \ne T'$ parameterized by independent $\sigma_{T'} \stackrel{\$}{\leftarrow} \{0,1\}^{256}$ (`table_salt_32b`) inside the `82 B` preimage $\texttt{"SP8DE\_POOL\_DEV\_V1"} \parallel \sigma_{T'} \parallel PK_{\text{enclave}}$ (domain-separated by its `17 B` ASCII prefix from all `100 B`, `101 B`, `138 B`, `142 B`, `183 B`, and `84 B` protocol preimages), $C_i^{(T')}$ is distributed uniformly in $\{0,1\}^{256}$ independent of $PK_{\text{enclave}}$ unless $\mathcal{A}_{\text{vendor}}$ queries $\mathcal{O}$ on a preimage containing $\sigma_{T'}$. By the union bound over $q_{\text{RO}}$ queries, this bad event $\mathsf{AskSalt}$ occurs with probability $\Pr[\mathsf{AskSalt}] \le q_{\text{RO}} / 2^{256}$, yielding $\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) \le q_{\text{RO}} / 2^{256}$.

**(Part 2 — `1`-of-`$(k+1)$` Corruption Resilience & Zero Modulo Bias):** Let $i^*$ be the honest participant with $H_\infty(X_{i^*} \mid \text{view}_{\mathcal{A}}) \ge \lambda$.
- In `Mode 2`, let $Z = \bigoplus_{r=1}^{k} e_{i_r} = X_{i^*} \oplus \big(\bigoplus_{r \ne r^*} e_{i_r}\big)$. For any value $y \in \{0,1\}^{256}$ and any adversarial choice of $\Delta = \bigoplus_{r \ne r^*} e_{i_r}$ determined by $\text{view}_{\mathcal{A}}$, $\Pr[Z = y \mid \text{view}_{\mathcal{A}}] = \Pr[X_{i^*} = y \oplus \Delta \mid \text{view}_{\mathcal{A}}] \le 2^{-H_\infty(X_{i^*} \mid \text{view}_{\mathcal{A}})} \le 2^{-\lambda}$, so $H_\infty(Z \mid \text{view}_{\mathcal{A}}) \ge \lambda$.
- In `Mode 3`, the `84 B` preimage concatenates $\texttt{"SP8DE\_HYBRID\_POOL\_V1"} \parallel N_{\text{public\_rep}} \parallel N_{\text{friends}}$; because concatenation never destroys min-entropy, $\max_{z} \Pr[(N_{\text{public\_rep}} \parallel N_{\text{friends}}) = z \mid \text{view}_{\mathcal{A}}] \le \min\!\big(2^{-H_\infty(N_{\text{public\_rep}} \mid \text{view}_{\mathcal{A}})},\; 2^{-H_\infty(N_{\text{friends}} \mid \text{view}_{\mathcal{A}})}\big) \le 2^{-\lambda}$ whenever *either* leg has conditional min-entropy $\ge \lambda$.
- Consequently, across all $q_{\text{RO}}$ Random Oracle queries made by $\mathcal{A}$, the probability that $\mathcal{A}$ ever queries the exact `Mode 2` or `84 B` `Mode 3` preimage is at most $\sum_{q=1}^{q_{\text{RO}}} 2^{-\lambda} = q_{\text{RO}} \cdot 2^{-\lambda}$. Conditioned on no query hitting that preimage, $N_{\text{final}} = \mathcal{O}(\text{preimage})$ is distributed identically to $U_{256}$.
- Finally, for uniformly random $u_{32} \in \{0, \dots, 2^{32}-1\}$, acceptance event $u_{32} < L_M = \lfloor 2^{32}/M \rfloor \cdot M$ partitions $\{0, \dots, L_M - 1\}$ into $M$ residue classes modulo $M$, each of exact integer cardinality $L_M / M = \lfloor 2^{32}/M \rfloor$. Thus $\forall r \in \{0, \dots, M-1\}$, $\Pr[u_{32} \bmod M = r \mid u_{32} < L_M] = \frac{\lfloor 2^{32}/M \rfloor}{\lfloor 2^{32}/M \rfloor \cdot M} = \frac{1}{M}$ identically (`0` modulo bias). $\blacksquare$

---

## 4. Ristretto255 Mental Poker (`C-01`), NIZK Equations & `authsession` Keys

### 4.1 RFC 9496 Group Parameters & Domain-Separated `hash_to_scalar`
`ristretto255_dleq.hpp` operates over $\mathbb{F}_p$ with $p = 2^{255} - 19$ (`5 x 51-bit` limbs, `MASK51 = (1ULL << 51) - 1`) and prime subgroup order:

$$\ell = 2^{252} + 27742317777372353535851937790883648493 \quad (\texttt{L\_RISTRETTO\_LE = ed d3 f5 5c ... 10})$$

- **Canonical Generator $G$:** `G_RISTRETTO_BYTES = e2f2ae0a_6abc4e71_a884a961_c500515f_58e30b6a_a582dd8d_b6a65945_e08d2d76` (`ristretto255_dleq.hpp:35–40`).
- **Pedersen Generator $H$:** $H = \operatorname{RistrettoFromUniform64}(\operatorname{SHA512}(\texttt{"SP8DE\_PARADICE\_PEDERSEN\_H\_V2"}))$ (unknown $\log_G H$).
- **Card Point Mapping ($c \in \{0, \dots, D-1\}$):** $M_c = \operatorname{RistrettoFromUniform64}(\operatorname{SHA512}(\operatorname{LE16}(13) \parallel \texttt{"SP8DE\_CARD\_V2"} \parallel \texttt{u8}(c)))$ via sum of two Elligator-2 evaluations.
- **Wide Scalar Hash (`ristretto255_dleq.hpp:486–521`):**
  $$\operatorname{HashToScalar}(\text{dom}, \text{data}) = \operatorname{ SHA512}\!\big(\operatorname{LE16}(|\text{dom}|) \parallel \text{dom} \parallel \text{data} \;[\parallel \operatorname{LE32}(\text{ctr})]\big) \bmod \ell$$
  reducing all `512 bits` modulo $\ell$ (bias $< 2^{-259}$; increments `ctr` if `non_zero == true` and result is $0$).
- **Spin #4 Constant-Time Scalar Hardening (`point_scalarmult_ct`) & Fail-Closed Client Verification:** Because dealerless Mental Poker requires commutative re-randomizable ElGamal ($E_{k_2}(E_{k_1}(M)) = E_{k_1}(E_{k_2}(M))$) over ephemeral ~`60 s` per-hand/per-slot scalars zeroized at settlement, `Ristretto255` remains the optimal poker group while Spin #4 upgrades `ristretto255_dleq.hpp` to constant-time 4-bit masked-table lookup (`point_scalarmult_ct`: precomputes $\{0\cdot P, \dots, 15\cdot P\}$ and scans all `16` entries per nibble with branchless bitwise masks, eliminating secret-dependent cache/branch timing leaks) and configures `paradice_web/public/assets/workers/zk-bls.worker.js` strictly **fail-closed** on ABI v3 (`paradice_verifier_full.wasm`, zero silent fallback if any export is missing).

### 4.2 `96-Byte` Chaum-Pedersen DLEQ (`SP8DE_DLEQ_V2`)
To prove $\log_{G_1}(Y_1) = \log_{G_2}(Y_2) = x$ under context bytes $\text{ctx}$ (`ristretto255_dleq.hpp:940–996`):
- **Wire Layout (`96 B`):** `R_1 (32B) || R_2 (32B) || z (32B)` where $R_1 = k G_1$, $R_2 = k G_2$, $z = (k + c \cdot x) \bmod \ell$.
- **Verifier Checks:** Reject if `proof.size() != 96`, if $z \ge \ell$ (`!le32_strictly_less`), or if any of $(G_1, Y_1, G_2, Y_2, R_1, R_2)$ fails `ristretto255_decode_non_identity` (strictly rejecting `0x00..00` identity and non-canonical encodings). Compute Fiat-Shamir challenge:
  $$c = \operatorname{HashToScalar}\!\left(\texttt{"SP8DE\_DLEQ\_V2"},\; G_1 \parallel Y_1 \parallel G_2 \parallel Y_2 \parallel R_1 \parallel R_2 \parallel \operatorname{LE32}(|\text{ctx}|) \parallel \text{ctx},\; \texttt{non\_zero=true}\right)$$
  Accept iff:
  $$z \cdot G_1 == R_1 + c \cdot Y_1 \quad \land \quad z \cdot G_2 == R_2 + c \cdot Y_2$$

### 4.3 Pre-Shuffle Key PoK (`commitshufpk`) & Full-Deck Shuffle NIZK (`SPZK_SHUF_V2` / `SPZK_SHUF_ENV2`)
In `SHUF_KEY_COMMIT` prior to shuffling, every dealt seat $j$ invokes `commitshufpk` (`174-byte` `"SP8DE_COMMITSHUFPK_V2"` sig digest) publishing $PK_{j,0} = x_{j,0}G$ with a **pre-shuffle `64-byte` Ristretto255 Schnorr Proof-of-Knowledge** (`prove_shufpk_pok_64b`), locking `joint_pk_shuf_32b` $= \sum_j PK_{j,0}$ on-chain so no rogue key can cancel honest keys. For deck size $D \in \{52, 36\}$, `verify_shuffle_nizk_v2` (`ristretto255_dleq.hpp:1017–1257`) then verifies that output ElGamal ciphertexts $\{(C'_{1,s}, C'_{2,s})\}_{s=0}^{D-1}$ are a valid permutation $\pi \in S_D$ and re-encryption $(C_{1,\pi(s)} + r_s G,\; C_{2,\pi(s)} + r_s PK_{\text{shuf}})$ of input ciphertexts:
- **Exact Proof Length & Mandatory `SPZK_SHUF_ENV2` Envelope:** $14 + (11D - 1)\cdot 32\text{ bytes}$ (**`18,318 bytes`** for $D = 52$; wrapped in mandatory `submshuffle` envelope `"SPZK_SHUF_ENV2" (14B) || pk_shuf_32b (32B) || LE16(ctx_len) || ctx || raw_SPZK_SHUF_V2` whose `pk_shuf_32b` must match on-chain `joint_pk_shuf_32b`, with canonical `49-byte` context reconstructed on-chain in `chalshuffle`).
- **3-Round Fiat-Shamir Challenges:**
  1. Commit permutation Pedersen vector $A_s = (\pi(s)+1)G + \alpha_s H$; derive $y = \operatorname{HashToScalar}(\texttt{"SP8DE\_SHUF\_FS1\_V2"}, \text{tr}_1)$ and per-card weights $w_i = \operatorname{HashToScalar}(\texttt{"SP8DE\_SHUF\_WEIGHT\_V2"}, y \parallel \operatorname{LE16}(i))$.
  2. Commit permuted weight vector $B_s = w_{\pi(s)}G + \beta_s H$; derive $(t, z) = \operatorname{HashToScalar}(\texttt{"SP8DE\_SHUF\_FS2\_\{T,Z\}\_V2"}, \text{tr}_2)$.
  3. Commit Grand-Product intermediates $P_1, \dots, P_{D-2}$ and blinding commitments $(T_A, T_B, T_P, T_{E1}, T_{E2})$; derive $e = \operatorname{HashToScalar}(\texttt{"SP8DE\_SHUF\_FS3\_E\_V2"}, \text{tr}_3)$ and check:
     - **Pedersen Openings ($\forall s$):** $z_{u,s}G + z_{\alpha,s}H == T_{A,s} + e A_s$ and $z_{w,s}G + z_{\beta,s}H == T_{B,s} + e B_s$.
     - **Bayer-Groth Grand-Product Chain:** With $P_0 = t A_0 + B_0 - z G$ and public terminal product $P_{D-1} = \big(\prod_{i=0}^{D-1} (t(i+1) + w_i - z) \bmod \ell\big) \cdot G$, verify $\forall s \in \{1,\dots,D-1\}$:
       $$(t \cdot z_{u,s} + z_{w,s} - e \cdot z) P_{s-1} + z_{\xi,s-1} H == T_{P,s-1} + e P_s$$
     - **ElGamal Linear-Combination Link:** With $S_{1,\text{in}} = \sum_{i=0}^{D-1} w_i C_{1,i}$ and $S_{2,\text{in}} = \sum_{i=0}^{D-1} w_i C_{2,i}$, verify:
       $$z_\rho G + \sum_{s=0}^{D-1} z_{w,s} C'_{1,s} == T_{E1} + e S_{1,\text{in}} \quad \land \quad z_\rho PK_{\text{shuf}} + \sum_{s=0}^{D-1} z_{w,s} C'_{2,s} == T_{E2} + e S_{2,\text{in}}$$

### 4.4 Per-Slot Shuffle-Key Offset Alignment (`rekeyslots`, Closure `C-01`) & `SP8DE_EVAL_V2`
After all $n$ dealt seats complete `submshuffle` under $PK_{\text{shuf}} = \sum_{j} PK_{j,0}$ ($PK_{j,0} = x_{j,0} G$), ciphertext $s$ equals $(C^{(n)}_{1,s},\; M_{\pi(s)} + (\sum_j x_{j,0}) C^{(n)}_{1,s})$. In `SLOT_REKEY` (`paradice.cpp:4608–4733`, closure **`C-01`**):
1. Each seat $j$ samples $D$ independent canonical non-zero scalars $\{x_{j,s}\}_{s=0}^{D-1}$, publishes slot public keys $PK_{j,s} = x_{j,s} G$ and offset points $W_{j,s} = (x_{j,s} - x_{j,0}) C^{(n)}_{1,s}$, and submits `dleq_batch_proof_bytes = seat_pk_shuf_32b (32B) || D * 96B_DLEQ` (**`5,024 bytes`** for $D = 52$).
2. On-chain `rekeyslots` verifies $\sum_{j \in \text{dealt}} PK_{j,0} == PK_{\text{shuf}}$ and checks, for every slot $s \in \{0, \dots, D-1\}$, the `96-byte` Chaum-Pedersen DLEQ proof under `72-byte` context $\text{ctx}_{j,s} = \texttt{"SP8DE\_REKEY\_V2"}\;(14\text{ B}) \parallel \text{chain\_id}_{32\text{B}} \parallel \operatorname{LE64}(\text{self}) \parallel \operatorname{LE64}(\text{table\_id}) \parallel \operatorname{LE64}(\text{hand\_id}) \parallel \texttt{u8}(\text{seat}_j) \parallel \texttt{u8}(s)$ before updating $C_{2,s}$:
   $$\pi_{\text{DLEQ}}\!\left(G,\;\; PK_{j,s} - PK_{j,0},\;\; C^{(n)}_{1,s},\;\; W_{j,s}\right) = 1$$
3. Applying $\tilde{C}_{2,s} \leftarrow C^{(n)}_{2,s} + \sum_{j} W_{j,s}$ cancels every shuffle scalar $x_{j,0}$ algebraically:
   $$\tilde{C}_{2,s} = M_{\pi(s)} + \sum_{j} x_{j,0} C^{(n)}_{1,s} + \sum_{j} (x_{j,s} - x_{j,0}) C^{(n)}_{1,s} = M_{\pi(s)} + \left(\sum_{j} x_{j,s}\right) C^{(n)}_{1,s}$$
4. **Card Reveal (`submdecshare`) & `SP8DE_EVAL_V2` Ring Showdown (`eval_snark_verifier.hpp:210–496`):**
   - Peer decryption shares $D_{i,s} = x_{i,s} C^{(n)}_{1,s}$ are verified against `slotpks` under `75-byte` context `"SP8DE_DECSHARE_V2" (17B) || chain_id (32B) || LE64(self) || LE64(table_id) || LE64(hand_id) || u8(seat_i) || u8(s)`.
   - On `ACT_FOLD`, seat $j$ reveals only $\{x_{j,s} : s \in U_{\text{undealt}}\}$ (`x_{j,s} * G == PK_{j,s}`); hole scalars $(x_{j,h_0}, x_{j,h_1})$ remain secret forever (`G-BLUFF`).
   - Showdown NIZK `SP8DE_EVAL_V2` (`20B` header `"SP8DE_EVAL_V2\0" (14B) || LE16(score) || LE32(m)` + `32B` $c_0$ + $m \times 64\text{ B}$ responses $(z_{0,i}, z_{1,i})$, $1 \le \text{score} \le 7462$, $m \le 2,162$ ordered candidate pairs) strips verified peer shares $R_{2,k} = \tilde{C}_{2,s_k} - \sum_{i \ne j} D_{i,s_k}$ ($k \in \{0,1\}$), builds the `264-byte` transcript prefix, and iterates $i = 0 \dots m-1$ under `"SP8DE_EVAL_V2_RING"`:
     $$A_{1,k}^{(i)} = z_{k,i} G - c_i PK_{j,s_k}, \qquad A_{2,k}^{(i)} = z_{k,i} C^{(n)}_{1,s_k} - c_i \big(R_{2,k} - M_{\text{cand}_{i,k}}\big)$$
     $$c_{i+1} = \operatorname{HashToScalar}\!\left(\texttt{"SP8DE\_EVAL\_V2\_RING"},\; \text{prefix}_{264\text{B}} \parallel \operatorname{LE32}(i) \parallel A_{1,0}^{(i)} \parallel A_{2,0}^{(i)} \parallel A_{1,1}^{(i)} \parallel A_{2,1}^{(i)}\right)$$
     accepting iff $c_m == c_0$.

### 4.5 `authsession` Gameplay-Scoped `PUB_R1_` Session Key Specification
To achieve `< 15 ms` zero-popup signing across the 5-game + **Proof Lab** **Android Casino APK `v2.1`** (`examples/sp8de-poker-android/`, `versionName = "2.1.0-casino-polished"` covering Poker, `0..36` Roulette, `2 x 8` `b0..b15` Plinko, Quantum Crash, and `312`-card Blackjack 21) and strict-CSP web routes without granting token-transfer authority (`paradice.cpp`, `paradice.abi`):

```text
Action / Table                  Packed Bytes   Wire Fields & Consensus Constraints
-----------------------------   ------------   -------------------------------------------------------------------------
paradice.app::authsession              55 B    player (8B LE) || table_id (8B LE) || seat_index (1B) ||
                                               session_pubkey (34B: 0x01 R1 + 33B comp P-256) || ttl_sec (4B LE, 1..7200)
paradice.app::revokesess               17 B    player (8B LE) || table_id (8B LE) || seat_index (1B)
paradice.app::expiressess              12 B    caller (8B LE) || max_rows (4B LE)
paradice.app::sessions table            —      (session_id: u64)(player: name)(table_id: u64)(seat_index: u8)
                                               (device_id: u64)(session_pubkey: public_key)(allowed_actions_mask: u32)
                                               (created_at: time_point_sec)(expires_at: time_point_sec)(status: u8 0/1/2)
```

- **1-Tap `EEP-7 esr://` Buy-In Bundle (`player@active`):** Atomically executes (1) `eosio::updateauth` (`player@spade.play`, parent `active`, key `PUB_R1_sess`) + `eosio::linkauth` restricted strictly to `["starthand", "submshuffle", "rekeyslots", "postholecom", "playeract", "submfoldkeys", "submdecshare", "showdown", "settlehand"]`, (2) `paradice.app::authsession`, and (3) `eosio.token::transfer` (`memo: "buyin:<table_id>:<seat_index>"`).
- **Dual-Layer Signature Verification & Capability Firewall:** Gameplay transactions carry outer `nodeos` authorization `player@spade.play` (`SHA256(chain_id_32b || packed_trx || 32B_zero_cfd)`) AND inner `device_sig` over the **`217-byte` `SP8DE_PARADICE_STATE_V1`** state preimage (`"SP8DE_PARADICE_STATE_V1" (23B) || chain_id (32B) || LE64("paradice.app"_n) (8B) || prev_state_hash (32B) || body_122 (122B)` = `217B`), verified via canonical low-$S$ `SIG_R1_` + `eosio::assert_recover_key` against `session_pubkey` while `status == 0 && now < expires_at`. `spade.play` / `session_pubkey` is rejected unconditionally on `eosio.token::transfer`, `leaveptable`, LP/vault withdrawals, `authsession`, `revokesess`, and admin actions.

---

## 5. Savanna `1.0 s` 2-Chain BLS12-381 QC Linkage (`C-04`) & `EIP-2537` Pairings

### 5.1 Antelope Spring `1.0.3` `finality_data_t` and 2-Chain Parent Linkage (`C-04`)
Let $\mathcal{P}_g = \{(v_i, w_i, PK^{\text{BLS}}_i \in \mathbb{G}_1)\}_{i=0}^{n-1}$ be active finalizer policy generation $g$ with quorum threshold $W_{\text{quorum}} = \lfloor \frac{2}{3} \sum_{i=0}^{n-1} w_i \rfloor + 1$ (`Sp8deQuantumSmartAccount.sol:1433`). Every committee key is validated for prime-order $\mathbb{G}_1$ subgroup membership (`EIP-2537` `0x000c` `G1MSM` scalar `1`, `Sp8deQuantumSmartAccount.sol:1465–1485`) and rogue-key Proof-of-Possession over `48-byte` compressed `pk48` under `BLS_POP_DST = "BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"`.

For block $B_h$ (`targetBlockNum`, `targetBlockId`, `pendingPolicyDigest`, and `120-byte` FC `<IIQQ` + `3 x 32B` Antelope Spring `finality_data_t` preimage), `Sp8deQuantumSmartAccount.sol:892–940` and `p0_daemon/bls_savanna_qc.py` compute the `32-byte` `finality_data_digest` and `139-byte` Savanna QC signing digest:

$$d_{\text{fin}} = \operatorname{SHA256}\!\Big(\operatorname{LE32}(\text{maj}) \parallel \operatorname{LE32}(\text{min}) \parallel \operatorname{LE64}(g_{\text{act}}) \parallel \operatorname{LE64}(g_{\text{pend}}) \parallel \text{action\_mroot}_{32\text{B}} \parallel \text{base\_digest}_{32\text{B}} \parallel \text{parent\_block\_id}_{32\text{B}}\Big) \quad (120\text{ B})$$

$$d_{\text{QC}} = \operatorname{SHA256}\!\Big(\texttt{"EOSIO\_SAVANNA\_QC\_V1"}\;(19\text{ B}) \parallel \operatorname{LE64}(g) \parallel \operatorname{LE64}(r) \parallel \operatorname{LE64}(h) \parallel \text{block\_id}_{32\text{B}} \parallel d_{\text{fin},32\text{B}} \parallel \text{pending\_policy}_{32\text{B}}\Big) \quad (139\text{ B})$$

**Closure `C-04` (2-Chain Parent & Round Continuity):** Both off-chain `ShipStreamProcessor` (`p0_daemon/ship_ws_client.py:569–582`) and on-chain Mode C `_verifySavannaBlockMerkleProof` (`Sp8deQuantumSmartAccount.sol:1225–1325`) enforce:
1. Consecutive QC rounds and heights: `qc2Round == qc1Round + 1`, `qc2BlockNum == qc1BlockNum + 1`, `qc1BlockId != qc2BlockId`, and explicit parent-link continuity **`parent_block_id == qc1_block_id`** (`qc2ParentBlockId == qc1BlockId` inside `finality_data_t`, triggering deterministic state rollback in SHiP or reverting `InvalidSavannaFinalityProof()` on EVM on any parent/Merkle/round mismatch).
2. `action_mroot` SHA-256 Merkle inclusion (`merkleSiblings.length <= 64`) of `evintentok` receipt leaf (`97-byte` packed payload over `129-byte` `"SP8DE_INTENT_V1"`).
3. Valid $\ge W_{\text{quorum}}$ `BLS12-381` aggregate signatures on **both** `qc1Digest` and `qc2Digest` under `BLS_SIG_DST = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"`.

### 5.2 `288-Byte` Mode B Proof Wire Layout & On-Chain `EIP-2537` (`0x000f`) Pairing Equation

```text
Mode B Savanna BLS12-381 Proof (`BLS_PROOF_LEN = 288 B`, `Sp8deQuantumSmartAccount.sol:123, 1027-1046`)
Byte Offset     Width     Field            Encoding & On-Chain Validation
-------------   -------   --------------   ---------------------------------------------------------------------
0x000 .. 0x01F    32 B    signerBitmap     uint256 bitmask != 0; `(signerBitmap >> n) == 0`; sum(w_i) >= quorum
0x020 .. 0x05F    64 B    sig_x_c0_fp64    16B zero pad || 48B big-endian F_p (< BLS_FP_P)
0x060 .. 0x09F    64 B    sig_x_c1_fp64    16B zero pad || 48B big-endian F_p (< BLS_FP_P)
0x0A0 .. 0x0DF    64 B    sig_y_c0_fp64    16B zero pad || 48B big-endian F_p (< BLS_FP_P)
0x0E0 .. 0x11F    64 B    sig_y_c1_fp64    16B zero pad || 48B big-endian F_p (< BLS_FP_P); non-zero G2 point
-------------   -------   --------------   ---------------------------------------------------------------------
Total = 288 B   | Paired with 96B header (`r_32b || s_32b || qcDigest_32b`) in ERC-4337 `userOp.signature` (384 B).
```

`Sp8deQuantumSmartAccount.sol` computes $H_{\mathbb{G}_2}(m)$ purely on-chain (`_hashBytesToG2WithDst`, lines `1162–1183`) via RFC 9380 `expand_message_xmd` (`SHA-256`, `256B` uniform output) -> `0x0005` `MODEXP` ($\bmod\; p_{\text{BLS}}$) -> two calls to `0x0011` (`BLS12_MAP_FP2_TO_G2`) -> `0x000d` (`BLS12_G2ADD`), aggregates $PK_{\text{agg}} = \sum_{i \in \text{bitmap}} PK_i \in \mathbb{G}_1$ via `0x000b` (`BLS12_G1ADD`), and passes the **`768-byte`** two-pair input `PK_agg (128B) || msgG2 (256B) || -G1 (128B) || aggSigG2 (256B)` to `0x000f` (`BLS12_PAIRING`):

$$e\!\left(\sum_{i \in S} PK_i,\;\; H_{\mathbb{G}_2}(m)\right) \cdot e\!\left(-G_1,\;\; \sigma_{\text{agg}}\right) = 1_{\mathbb{G}_T}$$

Simultaneously, `_verifyP256Precompile` (`0x0100` `EIP-7951`) verifies the hardware enclave signature $(r, s)$ with $1 \le s \le N_{\text{P256}}/2$. Calldata guardrails unconditionally revert `0xa22cb465` (`setApprovalForAll`), cap `0x095ea7b3` (`approve`), `0x39509351` (`increaseAllowance`), `0xa9059cbb` (`transfer`), `0x23b872dd` (`transferFrom`), and `0x87517c45` (`Permit2`) at `maxTxAllowance < 2^{256}-1`, enforce `KEY_ROTATION_DELAY = 7 days` (`604,800 s`), and provide unilateral cold-guardian recovery after `LIVENESS_ESCAPE_DELAY = 30 days` (`2,592,000 s`) for a `LIVENESS_ESCAPE_WINDOW = 7 days` multi-asset sweep.

---

## 6. Bridge-Free Taproot (`BIP-327 MuSig2` + `FROST`) & `0 bps` Atomic Swaps

In `code/EOS-smart-contracts/l1guardian/` (`spade.l1g` / `spade.frost`) and `cpp/libsp8de_taproot`:
1. **Taproot Output Key & `OP_CSV` Escape (`BIP-341`):** Let $P_{\text{agg}} = \operatorname{KeyAgg}(P_{\text{enclave}}, P_{\text{frost}})$ on `secp256k1` ($n_k = \texttt{0xFFFFFFFF\_FFFFFFFF\_FFFFFFFF\_FFFFFFFE\_BAAEDCE6\_AF48A03B\_BFD25E8C\_D0364141}$) and let script leaf $m_{\text{CSV}} = H_{\text{TapLeaf}}(\texttt{0xc0} \parallel \langle \Delta_{\text{CSV}}\;\texttt{OP\_CSV OP\_DROP}\; P_{\text{owner}}\;\texttt{OP\_CHECKSIG}\rangle)$ with $\Delta_{\text{CSV}} = 4,320$ blocks on Bitcoin (`17,280` blocks on Litecoin, ~30 days). The `P2TR` internal key tweaks to:
   $$Q = P_{\text{agg}} + \operatorname{int}\!\big(H_{\text{TapTweak}}(x(P_{\text{agg}}) \parallel m_{\text{CSV}})\big) \cdot G_{\text{k1}}$$
2. **Two-Nonce `BIP-327` + `RFC 9591` `FROST` ($\nu = 2$) & `BIP-340` Fraud-Proof Slashing:**
   Each guardian locks $\ge \texttt{MIN\_GUARDIAN\_BOND\_SPX} = 500,000,000$ units (`50,000.0000 SPX`) with `UNBOND_COOLDOWN_SEC = 3,024,000 s` (**`35 days` > `30-day` `OP_CSV`**). Co-signing uses two single-use nonces $R = R_1 + b R_2$ ($b = H_{\text{non}}(\dots)$, $\nu = 2$) over `TapSighash` authorized by `spade.guard::authutxoint`. If any guardian signs a sighash lacking a finalized `intentlog` entry, `slashguard` / `slashvault` verifies the `64-byte` `BIP-340` Schnorr signature in pure C++17 (`verify_bip340_schnorr_cpp`), and `slashshare` verifies rogue partial share $z_i$:
   $$z_i \cdot G_{\text{k1}} == R_i + (\lambda_i \cdot e \bmod n_k) \cdot Y_i$$
   bound by `64-byte` coordinator anti-framing signature `nonce_auth_sig_64b`.
3. **`0 bps` Cross-Chain Atomic Swaps (`sp8de_htlc.hpp` & `Sp8deAtomicSwap.sol`):**
   `spade.htlc` enforces immutable **`PROTOCOL_FEE_BPS = 0`** (`100%` principal conservation), `MIN_TIMELOCK_SEC = 1,800 s`, `MAX_TIMELOCK_SEC = 604,800 s`, and `MIN_CROSS_CHAIN_DELTA_SEC = 3,600 s`, settling either via SHA-256 preimage $H(p) == h$ (`claimhtlc`) or `33-byte` secp256k1 adaptor witness $t \cdot G_{\text{k1}} == T_{\text{adaptor}}$ (`claimadaptor`, completing Bitcoin Schnorr signature $s_{\text{btc}} = (s' + t) \bmod n_k$).

---

## 7. `__uint128_t` Token Conservation, Mechanism C, Solvency & Slashing Proofs

### 7.1 Gross->Net Mechanism C `4000 / 3000 / 2000 / 1000` bps Conservation (`qrandom_paradice.cpp:2095–2200`)
Let $F = \texttt{epoch\_fee\_pool\_units} \ge 0$ be the `4,QRNG` fee pool accrued from redeemed **prepaid non-transferable utility credits** in epoch $e$. Using default basis points `(gen_share_bps, val_share_bps, treasury_share_bps, burn_share_bps) = (4000, 3000, 2000, 1000)` (`burn_share_bps <= MAX_BURN_SHARE_BPS = 1000`) and `mech_c_burn_bps = 5000`:

$$G_{\text{pool}} = \left\lfloor \frac{F \cdot 4000}{10000} \right\rfloor, \quad V_{\text{fee}} = \left\lfloor \frac{F \cdot 3000}{10000} \right\rfloor, \quad B_{\text{direct}} = \left\lfloor \frac{F \cdot 1000}{10000} \right\rfloor, \quad T_{\text{gross,0}} = F - G_{\text{pool}} - V_{\text{fee}} - B_{\text{direct}}$$

Let $V_{\text{base}} = \min(\texttt{val\_base\_epoch\_units},\; \max(0, \texttt{daily\_mint\_cap\_units} - \texttt{minted\_utc\_today}))$ (`60,000,000` units = `6,000.0000 QRNG/epoch` capped by `DEFAULT_DAILY_CAP_UNITS = 10,080,000,000` = `1,008,000.0000 QRNG/day`), with $V_{\text{eff}} = V_{\text{base}}$ if $\sum_v \text{blocks}_v > 0$ else $0$, and $V_{\text{total}} = V_{\text{fee}} + V_{\text{eff}}$. Individual pro-rata payouts are computed in `__uint128_t`:

$$p^{\text{gen}}_i = \left\lfloor \frac{G_{\text{pool}} \cdot (\text{accepted}_i \cdot Q_{\text{eff},i})}{\sum_{j \in \mathcal{G}_{\text{active}}} \text{accepted}_j \cdot Q_{\text{eff},j}} \right\rfloor, \qquad p^{\text{val}}_v = \left\lfloor \frac{V_{\text{total}} \cdot \text{blocks}_v}{\sum_{u} \text{blocks}_u} \right\rfloor$$

Integer truncation remainders $d_{\text{gen}} = G_{\text{pool}} - \sum_i p^{\text{gen}}_i$ and $d_{\text{val}}$ route into $T_{\text{gross}} = T_{\text{gross,0}} + d_{\text{gen}} + d_{\text{val}}$, satisfying the on-chain assertion (`qrandom_paradice.cpp:2166–2169`):

$$\sum_i p^{\text{gen}}_i + \sum_v p^{\text{val}}_v + T_{\text{gross}} + B_{\text{direct}} \equiv F + V_{\text{eff}}$$

**Mechanism C Retirement (`mech_c_burn_bps = 5000`):** Exactly half of gross treasury inflow is retired immediately via `quant.token::retire`:

$$B_{\text{mechC}} = \left\lfloor \frac{T_{\text{gross}} \cdot 5000}{10000} \right\rfloor, \qquad T_{\text{net}} = T_{\text{gross}} - B_{\text{mechC}}, \qquad B_{\text{total}} = B_{\text{direct}} + B_{\text{mechC}}$$

yielding exact **`40%` Generators · `30%` Validators · `20%` Total Retired (`10%` Direct + `10%` Mechanism C) · `10%` Net Treasury** with `0` unallocated units.

### 7.2 Multi-Outcome Quarter-Kelly Solvency Lock, Modular Arcade Algebra & Theorem 7.1
Across segregated `paradice.app::tablebackers` pools $P \in \{\texttt{dice.lp}, \texttt{spin.lp}, \texttt{rake.lp}, \texttt{odds.amm}\}$ and modular Arcade vaults (`spade.roul`, `spade.arcade`, `spade.bj21`), worst-case open liability $R_P$ is pre-locked before draw resolution ($R_P \le T_P$, correlated-window cap `default_corr_cap_bps = 500` = `5%` over `CORR_WINDOW_BLOCKS = 2`).

1. **Multi-Outcome Quarter-Kelly Worst-Case Liability Invariant (`kelly_vault_guard.hpp`):**
   Let $\Omega$ denote the finite sample space of round outcomes (e.g., $\Omega = \{0, \dots, 36\}$ across all `37` single-zero pockets in `spade.roul` for a multi-bet vector $\vec{b} = \{(t_j, \text{mask}_j, s_j)\}$, or bucket indices $\{0, \dots, R\}$ in `spade.arcade`). Define net vault outflow on outcome $\omega \in \Omega$ as $\operatorname{Liability}(\omega) = \max\!\big(0,\; \sum_{j : \omega \in \text{mask}_j} \operatorname{Payout}(t_j, s_j, \omega) - \sum_j s_j\big)$, and let $V_{\text{avail}} = V_{\text{total}} - L_{\text{locked}}$ be unencumbered vault capital. Prior to drawing or revealing entropy, the contract enforces in exact `__uint128_t` integer arithmetic (`kelly_bps = 2500` Quarter-Kelly default):
   $$\max_{\omega \in \Omega} \operatorname{Liability}(\omega) \le \left\lfloor \frac{V_{\text{avail}} \cdot \text{kelly\_bps}}{10000} \right\rfloor$$
   and atomically reserves $L_{\text{locked}} \leftarrow L_{\text{locked}} + \max_{\omega \in \Omega} \operatorname{Liability}(\omega)$. On settlement at realized $\omega^* \in \Omega$, $L_{\text{locked}}$ releases $\max_{\omega \in \Omega} \operatorname{Liability}(\omega)$ and updates vault balance in exact units (`sum_wagered == sum_paid + sum_rake + vault_delta`, `0` rounding leak). For single-outcome variance-parameterized games on `paradice.app` (`15 bps` Dice levy), maximum wager $b_{\max}$ obeys:
   $$b_{\max} = \min\!\left(\left\lfloor \frac{A_P \cdot 2500 \cdot \text{edge\_bps}}{10000 \cdot \max(\sigma^2_{G,e4},\; O_{\max,e4})} \right\rfloor,\;\; \left\lfloor \frac{B_{\text{liab}} \cdot 10000}{M_{\text{top,bps}} - 9985} \right\rfloor\right)$$
2. **Modular Arcade Deterministic Payoff Equations (`spade.roul`, `spade.arcade`, `spade.bj21`):**
   - **European / French Roulette (`spade.roul`, `"SP8DE_ROULETTE_V1"`):** Enforces a **2-step sequential post-bet beacon** (`placespin` + `settlespin`, `submitted_at > placed_at`, earliest unconsumed `randpool` entry, `0 bps` cherry-picking; `105-byte` `"SP8DE_DEV_DRAW_V2"` ascending-`slot_id` shares in Modes `1..3`) and draws $\omega^* \in \{0, \dots, 36\}$ via $L_{37} = 4,294,967,289$. Standard inside/outside bets pay `(35:1, 17:1, 11:1, 8:1, 5:1, 2:1, 1:1)` (`1/37 = 2.7027%` edge); enabling French **La Partage** refunds $\lfloor s_j / 2 \rfloor$ on $\omega^* = 0$ for even-money `1:1` wagers, reducing exact house edge to $\frac{1}{74} \approx 1.3514\%$ (`98.65%` RTP).
   - **Photonic Plinko & 252-Bit Ristretto255 Feldman VSS Crash (`spade.arcade`):** Plinko ($R \in \{8, 12, 16\}$) runs **2-step sequential post-bet settlement** (`placeplinko` + `settleplinko`), extracting `16` conditioned photonic bits $b_r = (w_{\text{photonic}} \gg r) \mathbin{\&} 1$ into exact `9,900 bps` binomial multiplier tables $M_{R}[\sum_{r=0}^{R-1} b_r]$; Crash commits $C_0 = a_0 G$ under **252-bit Ristretto255 Feldman $(t, n)$ VSS (`"SP8DE_CRASH_VSS_V2"` `50-byte` commitment)** across non-overlapping `[betting_close_at, flight_end_at, reveal_deadline]` windows, bounds live `cashout` by `deterministic_elapsed_curve_bps`, locks slashable `host_bond_spx`, and maps final seed via `__uint128_t` inverse CDF at `9,900 bps` (`99.00%`) RTP.
   - **9-Level (`512`-Leaf) Merkle Blackjack (`spade.bj21`):** Locks a **9-level (`512`-leaf) binary Merkle shoe (`"SP8DE_BJ_CARD_V1"` `59-byte` card leaf + `"SP8DE_BJ_CSALT_V1"` `59-byte` salt)** (`commitshoe` + `activateshoe`, `6 x 52 = 312` cards permuted via unbiased *La Fortuna* Fisher-Yates), verifies 9-sibling Merkle inclusion synchronously on every `supplycards` deal, blocks `withdrawlp` while any shoe is unrevealed, pays exact `3:2` on natural `21` plus `2:1` (`3x` gross) insurance even when the player busts against dealer natural `21`, and verifies the full `312`-card permutation at `revealshoe`.
3. **`250,000+`-Round Differential Property & Foundry EVM Fuzzing Verification (`v2.2`):**
   Clean-room Python and C++17 differential property fuzzers (`security/contract_audit/arcade_property_fuzzer.py`, `code/EOS-smart-contracts/tests/arcade_differential_fuzzer_tests.cpp`, invoked via `sp8de contracts fuzz --target arcade --iterations 250000 --json`) together with `100,000`-round `sp8de game audit` $\chi^2$/conservation gates and Foundry EVM property suites (`contracts_eth/test/Sp8deProtocolFuzz.t.sol`) continuously assert across $\ge 250,000$ randomized state transitions:
   - Exact modulo rejection boundaries (`4,294,967,289..4,294,967,295` rejected on $M = 37$, general $L_M = \lfloor 2^{32}/M \rfloor \cdot M$ across $M \in [2, 10^6]$);
   - Quarter-Kelly pre-lock boundary ($\max_\omega \operatorname{Liability}(\omega) \cdot 10000 \le V_{\text{avail}} \cdot \text{kelly\_bps}$ accepted vs. $+1$ atomic unit deterministically rejected across randomized multi-bet overlapping `0..36` bitmasks);
   - French *La Partage* odd-stake half-refund exact conservation (`sum_wagered == sum_paid + sum_rake + vault_delta`, `0` unit leak across $1..10^{12}$ unit wagers) and `__uint128_t` overflow freedom across Crash inverse-CDF (`100..100,000,000 bps`) and Plinko `8R/12R/16R` schedules;
   - `312`-card Blackjack **9-level (`512`-leaf) `"SP8DE_BJ_CARD_V1"` Merkle** `supplycards` tamper rejection + `withdrawlp` unrevealed-shoe guard + `3x` bust-vs-natural insurance, **2-step sequential post-bet beacon** (`placespin`+`settlespin`, `placeplinko`+`settleplinko`) cherry-pick rejection, **252-bit Ristretto255 `"SP8DE_CRASH_VSS_V2"`** recovery & elapsed-curve `cashout` bounds, `105 B` `"SP8DE_DEV_DRAW_V2"` ascending-`slot_id` & `82 B` `"SP8DE_POOL_DEV_V1"` tamper rejection, `84 B` `"SP8DE_HYBRID_POOL_V1"` single-arm bias resistance, `125 B` `"SP8DE_PLAY_ACT_V1"` `@spade.play` per-table cumulative caps, and EVM `0 bps` swap conservation + `0xa22cb465` / `C-04` parent-link mismatch reverts.

**Theorem 7.1 (Strict Negative-EV of Intentional Bot Throwing).** *Let Open-Badge Bot Vault $b$ (`paradice.hpp:436–470`) hold Creator Subordinated Bond $C_{\text{sub}}$ (`creator_first_loss_spx`) and backer TVL $B_{\text{tvl}}$ enforcing `min_first_loss_bps = 1500` ($C_{\text{sub}} / (C_{\text{sub}} + B_{\text{tvl}}) \ge 0.15$) and `default_backer_bps = 8000` (`80/20` HWM split). If total `AGAINST` payout profit across all prediction markets linked to $b$ is capped strictly at $\Pi_{\max} \le \min(C_{\text{sub,t}}, \min_m C_{\text{sub,0}}(m), E_{\text{loss}}) - 1$ under linear `DRAWDOWN_SCALED` settlement $\alpha(\Delta) = \min(1, \Delta / C_{\text{sub,0}})$, then for every intentional vault loss $\Delta > 0$, net creator payoff $\Pi_{\text{net}}(\Delta) < 0$.*

*Proof.* Under subordinated tranches, any vault drawdown $\Delta > 0$ slashes $\Delta_C = \min(\Delta, C_{\text{sub,t}})$ directly out of the creator's subordinated collateral tranche prior to impacting $B_{\text{tvl}}$. Under proportional `DRAWDOWN_SCALED` settlement, even if a malicious operator holds `100%` of the counterparty `AGAINST` orderbook, realized prediction payoff satisfies $\alpha(\Delta) \cdot \Pi_{\max} \le \frac{\min(\Delta, C_{\text{sub,0}})}{C_{\text{sub,0}}} (C_{\text{sub,0}} - 1) < \min(\Delta, C_{\text{sub,t}}) = \Delta_C$. Consequently $\Pi_{\text{net}}(\Delta) = \alpha(\Delta)\Pi_{\max} - \Delta_C \le -1\text{ unit} < 0$. $\blacksquare$

### 7.3 Non-Encumbering `(a)->(b)->(c)->(d)` 100% Victim-First `50/30/20` Slashing
In `paradice.cpp:855–1135` (`slash_device_non_encumbering`) and `l1guardian.cpp`:
1. Unencumbered collateral is swept in strict order: `(a)` table `play_stake_locked_spx` -> `(b)` free `staked_spx - locked_liability_spx` -> `(c)` `unbonding_spx` -> `(d)` deferred FIFO `pending_slash_debt_spx` (preserving `staked_spx >= locked_liability_spx` on innocent concurrent tables).
2. **100% Victim-First Priority:** Harmed counterparties receive $R_{\text{victim}} = \min(S_{\text{collected}}, L_{\text{victim}})$ first (`"SP8DE Paradice 100% victim-first slash reimbursement"`).
3. **Exact `50 / 30 / 20` Excess Conservation (`paradice.cpp:860–889`):** Remaining excess $E = S_{\text{collected}} - R_{\text{victim}}$ allocates:
   $$E_{\text{burn}} = \left\lfloor \frac{E \cdot 3000}{10000} \right\rfloor, \qquad E_{\text{bounty}} = \left\lfloor \frac{E \cdot 2000}{10000} \right\rfloor, \qquad E_{\text{jackpot/treas}} = E - E_{\text{burn}} - E_{\text{bounty}}$$
   enforcing `E_burn + E_bounty + E_jackpot == E` to the single `0.0001 SPX` unit, with non-issuer contract burns $E_{\text{burn}}$ routed irreversibly via unspendable `"eosio.null"_n` burn-sink transfers (`PARA-01` / `XCHAIN-02`).

---

## 8. `spade.gov` Governance Math, `EEP-7 esr://`, Zero-String Wire & Post-Quantum `SP8DE_QRATCHET_V1`

1. **Dual-Track Governance (`spadegov.hpp:32–216`):**
   - Proposer stake floor: $S_{\text{gov}}(p) + B_{\text{gen}}(p) \ge \texttt{DEFAULT\_MIN\_PROPOSER\_UNITS} = 500,000,000$ (`50,000.0000 SPX`).
   - Effective voter weight: $W_{\text{eff}}(v) = S_{\text{gov}}(v) + B_{\text{gen}}(v) + D_{\text{proxy}}(v)$, reading non-quarantined `staked_spx_units` cross-contract from `qrandom.para::generators`.
   - Anti-vote-hopping lock: `castvote` / `setproxy` sets `locked_until_sec = max(locked_until_sec, voting_ends_at)`; `requnstake` requires `now >= locked_until_sec` and imposes `DEFAULT_UNSTAKE_COOLDOWN_SEC = 259,200 s` (`72h`).
   - Overflow-free `__uint128_t` `finalizeprop` check:
     $$(Y + N + A) \cdot 10000 \ge E_{\text{snap}} \cdot Q_{\text{bps}} \quad \land \quad Y \cdot 10000 \ge (Y + N) \cdot P_{\text{bps}}$$
     with $(Q_{\text{bps}}, P_{\text{bps}}) = (500, 6000)$ (`5%` / `60%`) for `STANDARD_PARAM`, `TREASURY_GRANT`, `VENDOR_CA` and $(1000, 6667)$ (`10%` / `66.67%`) for `CONSTITUTIONAL`, followed by `MIN_ADMIN_TIMELOCK_SEC = 172,800 s` (`48h`) `QUEUED_TIMELOCK` prior to `eosio.prods@active` `eosio.msig` execution (`900 s` / `15-min` active-build testnet timelock `[SC-CRIT-08]`, `172,800 s` / `48h` launch freeze & mainnet).
2. **Zero-CDN `EEP-7 v2` (`esr://`) Wire:** Header byte `0x82` + RFC 1951 stored deflate blocks (`BTYPE=00`) over `(chain_id_variant=1, chain_id_32b, req_variant=1_actions[], flags=0x01, callback="", info=[])` in Base64URL (`............1` signer placeholder), rendered to local ISO/IEC 18004 SVG QR codes under `Content-Security-Policy: default-src 'self'`.
3. **Zero-String `CanonicalGameState` (`proto/canonical_game_state.proto`, `cpp/libsp8de_wire`):** Exactly **`35` numeric/enum/`bytes32` fields and `0` `string` fields**, framed as `LE32(len) || proto3_bytes || LE32(CRC32C, poly 0x82F63B78)`.
4. **Cleanroom C++20 Post-Quantum Cryptographic Suite (`cpp/libsp8de_pqc`, `cpp/libsp8de_hsm`):**
   - **NIST FIPS 203 `ML-KEM-768` & `ML-KEM-1024` (`sp8de_pqc.cpp`):** Exact polynomial ring $R_q = \mathbb{Z}_{3329}[X]/(X^{256}+1)$:
     - `ML-KEM-768` (Level 3, $k = 3, d_u = 10, d_v = 4$): `ek = 1,184 B`, `dk = 2,400 B`, `ct = 1,088 B`, `SS = 32 B` (`0.165 ms` KeyGen, `0.341 ms` Enc+Dec).
     - `ML-KEM-1024` (CNSA 2.0 Level 5, $k = 4, d_u = 11, d_v = 5$): `ek = 1,568 B`, `dk = 3,168 B`, `ct = 1,568 B`, `SS = 32 B` (`0.489 ms` Enc+Dec).
   - **RFC 7748 `X25519` + `X-Wing` Hybrid KEM (`sp8de_pqc.cpp:570–700`):** Combines `X25519` Montgomery ladder with `ML-KEM-768` (`pk = 1,216 B` = `ek_M || pk_X`, `sk = 32 B` expanded via `SHAKE-256` to `96 B`, `ct = 1,120 B` = `ct_M || ct_X`, `SS = 32 B`, `3.935 ms` Enc+Dec) through the `134-byte` `SHA3-256` combiner (6-byte ASCII label `\.//^\` = `0x5c2e2f2f5e5c`):
     $$\text{ss} = \operatorname{SHA3-256}\!\Big(\text{ss}_M\;(32\text{ B}) \parallel \text{ss}_X\;(32\text{ B}) \parallel \text{ct}_X\;(32\text{ B}) \parallel \text{pk}_X\;(32\text{ B}) \parallel \texttt{0x5c2e2f2f5e5c}\;(6\text{ B})\Big)$$
     combined with $k \ge 2$ QRNG streams under `"SP8DE_PARADICE_AEAD_V2"` (`ChaCha20-Poly1305`) and `AntiKleptoSession` HKDF-tweaked RFC 6979 nonces.
   - **NIST FIPS 204 `ML-DSA-65` & `ML-DSA-87` (`sp8de_mldsa.cpp`, `pqc_wasm_verify.hpp`):** Cleanroom NTT over $\mathbb{Z}_q$ with $q = 8,380,417$, primitive root $1,753$, $d = 13$, $n = 256$, $\gamma_1 = 2^{19} = 524,288$, $\gamma_2 = (q-1)/32 = 261,888$, pure context `ctx = "spade.cert:v1"` (`13 B`):
     - `ML-DSA-65` (Level 3): `pk = 1,952 B`, `sk = 4,032 B`, `sig = 3,309 B` (`1.463 ms` sign / `0.351 ms` verify).
     - `ML-DSA-87` (CNSA 2.0 Level 5): `pk = 2,592 B`, `sk = 4,896 B`, `sig = 4,627 B` (`1.921 ms` sign / `0.574 ms` verify).
   - **Pure-Hash `WOTS+` (`w = 16, n = 32, len = 67`, `sp8de_wots_ratchet.cpp`, `pqc_wasm_verify.hpp`):** Zero elliptic-curve and zero lattice hardness assumptions (`pk = 32 B`, `sig = 67 × 32 = 2,144 B`, `0.333 ms` verify). Maps `32 B` message digest into $\text{len}_1 = 64$ 4-bit nibbles $d_0 \dots d_{63} \in [0, 15]$ plus `3`-nibble base-16 checksum $C = \sum_{i=0}^{63} (15 - d_i)$ ($\text{len} = 67$), advancing chain $c \in [0, 66]$ from `sk_c` by $d_c$ steps on sign and completing $15 - d_c$ steps on verify (`ct_equal_bytes`).

### 8.5 Continuous QRNG `2..5` Rolling PQ Key Ratchet (`SP8DE_QRATCHET_V1`), `spade.cert` Wire Schemas & Theorem 8.1

Shipped in **Spin #4 (`v2.4`)**, standalone `13th` Antelope WASM32 contract **`spade.cert`** (`code/EOS-smart-contracts/spade_cert/`, `spade_cert.wasm` = **`63,710 B`**, `spade_cert.abi` = **`17,328 B`**, `18` actions, `7` tables, `0` WASI imports, `0` floats) enforces bit-for-bit wire parity with `cpp/libsp8de_pqc` and `infra/cyber_sdk/pqc_ratchet_ring.py`:

```text
[8] Pure-SHA-256 WOTS+ (`w=16, n=32, len=67`, `sp8de_wots_ratchet.cpp` & `pqc_wasm_verify.hpp`)
  83 B   WOTS_SK1 : "SP8DE_WOTS_SK1" (14B) || sk_seed_32b (32B) || pub_seed_32b (32B) || LE32(leaf_idx) (4B) || u8(chain) (1B)
  83 B   WOTS_F1  : "SP8DE_WOTS_F1"  (13B) || pub_seed_32b (32B) || LE32(leaf_idx) (4B) || u8(chain) (1B) || u8(step) (1B) || in_32b (32B)
  2196 B WOTS_PK  : "SP8DE_WOTS_PK_V1" (16B) || pub_seed_32b (32B) || LE32(leaf_idx) (4B) || end_0..end_66 (67 * 32B) -> leaf_pk_32b

[9] SP8DE_QRATCHET_V1 2..5-Slot Sorted-Pair Merkle Ring, Verify & Rotation Preimages (`spade_cert.cpp`)
  62 B   QRING_SLOT   : "SP8DE_QRING_SLOT_V1" (19B) || u8(slot_idx) || u8(family_id) || u8(tier) || LE64(epoch) || SHA256(pk_bytes) (32B)
  83 B   QRING_NODE   : "SP8DE_QRING_NODE_V1" (19B) || min(a_32b, b_32b) (32B) || max(a_32b, b_32b) (32B) -> constant 32B ring_merkle_root
  113 B  QRING_VERIFY : "SP8DE_QRING_VERIFY_V1" (21B) || chain_id (32B) || LE64(self) (8B) || LE64(account) (8B) ||
                        LE64(epoch) (8B) || LE32(epoch_uses) (4B) || action_digest (32B)
  141 B  QRING_ROTATE : "SP8DE_QRING_ROTATE_V1" (21B) || chain_id (32B) || LE64(self) (8B) || LE64(account) (8B) ||
                        LE64(epoch) (8B) || new_ring_root (32B) || next_qrng_challenge (32B)
  Family Bitmask: FAMILY_P256 = 1 (0x01) | FAMILY_MLDSA = 2 (0x02) | FAMILY_WOTS_HASH = 4 (0x04) | FAMILY_XWING_KEM = 8 (0x08)
```

1. **Continuous QRNG-Seeded Epoch Ratchet KDF (`sp8de_qratchet_derive_epoch`, FIPS 202 `SHAKE-256`, rate `136 B`, pad `0x1F`):**
   Given prior chain key $CK_e \in \{0,1\}^{256}$, `k >= 2` independent bonded `QCicada` photonic shares mixed via $Q_{\text{mix}} = q_1 \oplus q_2 \oplus \dots \oplus q_m$, Savanna `chain_id`, account bytes `acct` ($1 \le |\text{acct}| \le 64$), epoch $e$, and slot count $n \in [2, 5]$:
   $$CK_{e+1} \parallel \text{seed}_0 \parallel \dots \parallel \text{seed}_{n-1} = \operatorname{SHAKE256}\!\Big(\texttt{"SP8DE\_QRATCHET\_V1"} \parallel CK_e \parallel Q_{\text{mix}} \parallel \text{chain\_id} \parallel \operatorname{LE64}(e) \parallel n \parallel |\text{acct}| \parallel \text{acct}\Big)$$
   Each slot $i \in \{0, \dots, n-1\}$ derives a fresh key pair in its assigned family from $\text{seed}_i$ (`2-of-3` Standard Level 3: `P-256 + ML-DSA-65 + WOTS+`; `3-of-5` Enterprise CNSA 2.0 Level 5: `P-256 + 2x ML-DSA-87 + 2x WOTS+`) and commits all $n$ slots into a single `32 B` sorted-pair `ring_merkle_root`.
2. **On-Chain `spade.cert` Multi-Index Tables (`7`) & Consensus Actions (`18`):**
   - **Tables:** `config` (singleton: `admin_account`, `qrandom_contract`, `token_contract`, `treasury_account`, `chain_id`, `min_ca_bond_units = 1,000,000,000` = `100,000.0000 SPAX`, `next_notary_id`, `paused`, `bond_symbol`), `keyrings(account, slot_count [2..5], threshold_k [2..slot_count], required_families [popcount >= 2], security_tier [0=ML-DSA-65, 1=ML-DSA-87], epoch, wots_next_index, epoch_wots_min_index, max_epoch_age_sec [60..86400, default 300], max_epoch_uses [1..256, default 5], epoch_uses, epoch_used_wots_leaves, ring_merkle_root, last_qrng_challenge, last_verified_digest, rotated_at, expires_at, status, quarantined_by_admin)`, `caescrow`, `corpcas`, `certbatches` (depth-32 sorted-pair SHA-256 Merkle roots up to $2^{32}$ certs), `workloads`, and `notarylog`.
   - **Actions (`18`):** `init`, `setsymbol`, `setpaused`, `initring`, `rotatering` (verifies multi-family quorum over `141 B` `SP8DE_QRING_ROTATE_V1`, enforces `new_ring_root != ring_merkle_root` and `next_qrng_challenge != last_qrng_challenge`, increments `epoch` and resets `epoch_uses = 0`), `verifyring` (verifies `113 B` `SP8DE_QRING_VERIFY_V1`, enforces `now <= expires_at`, `epoch_uses < max_epoch_uses`, `>= threshold_k` proofs across `>= 2` distinct families, and strictly monotonic epoch-scoped `wots_leaf_index >= epoch_wots_min_index` burning the leaf permanently), `emergfreeze` (`1.0 s` global ring freeze), `regcorpca`, `pubcertbatch`, `revokebatch`, `cascaderev`, `checkbatch`, `withdrawesc`, `bindworkload`, `notarize`, `quarantine`, `unquarantine`, and `slashca`.
   - **Exact Victim-First `slashca` Conservation (`spade_cert.cpp:619–630`):** For available CA bond $B = \text{bonded\_spax\_units}$ and verified victim harm $L$:
     $$R_{\text{victim}} = \min(B, L), \quad E = B - R_{\text{victim}}, \quad B_{\text{burn}} = \left\lfloor \frac{E \cdot 3000}{10000} \right\rfloor, \quad B_{\text{rep}} = \left\lfloor \frac{E \cdot 2000}{10000} \right\rfloor, \quad B_{\text{treas}} = E - B_{\text{burn}} - B_{\text{rep}}$$
     asserting $R_{\text{victim}} + B_{\text{burn}} + B_{\text{rep}} + B_{\text{treas}} \equiv B$ (`0` unit leak) while settling draws strictly in **`4,QRC`** **prepaid non-transferable utility credits** (`0` third token).
3. **$k \ge 2$ XOR-Blinded `ML-KEM-768/1024` & `X-Wing` Provisioning (`pqc_iot_seed.py`) & Un-Backdatable Spacetime Receipt (`spacetime_stamp.py`):**
   Endpoints encapsulate $m \ge 2$ independent `QCicada` shares under `ML-KEM-768`, `ML-KEM-1024`, or `X-Wing` and derive $K_{\text{seed}} = \operatorname{HKDF-SHA512}(q_1 \oplus \dots \oplus q_m \parallel \text{OS\_Entropy})$. Spacetime notarization binds artifact digest $d = \operatorname{SHA256}(\text{Artifact})$ to live beacon $Q_t$ and finalized Savanna block $(B_{\text{num}}, B_{\text{id}})$:
   $$\text{Receipt} = \operatorname{Sign}_{\text{CorpCert}}\!\left(\texttt{"SP8DE\_SPACETIME\_STAMP\_V1"} \parallel d_{32\text{B}} \parallel Q_{t,32\text{B}} \parallel \operatorname{LE64}(t_{\text{ms}}) \parallel \operatorname{LE64}(B_{\text{num}}) \parallel B_{\text{id},32\text{B}} \parallel \text{corp\_acct}_{8\text{B}}\right)$$
   preventing backdating prior to $t_{\text{beacon}}$ even after future key compromise.

**Theorem 8.1 (`G-QRATCHET` Multi-Family Unforgeability & Post-Compromise Forward Secrecy).** *Let ring $R$ on `spade.cert` enforce $n \in [2, 5]$, $2 \le k \le n$, and `popcount(required_families) >= 2` with `FAMILY_WOTS_HASH` included in `required_families` (or `FAMILY_MLDSA | FAMILY_WOTS_HASH`). Model `SHA-256` and `SHAKE-256` as Quantum Random Oracles against a QPT adversary $\mathcal{Q}$ making $q_{\text{QRO}}$ quantum queries.*
1. ***(Multi-Family Unforgeability Against Simultaneous ECC + Lattice Collapse):*** *Even if $\mathcal{Q}$ possesses an oracle that breaks `ECDLP` (`P-256`) and `Module-LWE`/`SIS` (`ML-DSA-65/87`) in unit time, any valid `verifyring` or `rotatering` proof set MUST include a `WOTS+` signature for an unburned `wots_leaf_index >= wots_next_index` bound to `ring_merkle_root`. Because `spade.cert` advances `wots_next_index` monotonically on every verified `WOTS+` use, $\mathcal{Q}$ observes at most one signature per leaf index; forging on a fresh digest reduces to second-preimage / one-wayness of `SHA-256` (`SP8DE_WOTS_F1` / `SP8DE_WOTS_PK_V1`), bounding $\operatorname{Adv}^{\text{forge}}_{\mathcal{Q}}(\lambda) \le O(q_{\text{QRO}}^2 / 2^{256}) = \operatorname{negl}(\lambda)$.*
2. ***(Post-Compromise Forward Secrecy After One Rotation):*** *Suppose $\mathcal{Q}$ compromises the entire host state $(CK_e, \{\text{sk}_{e,i}\})$ at epoch $e$, is evicted, and at epoch $e + 1$ at least one participating `QCicada` generator $r^*$ in $Q_{\text{mix}} = \bigoplus_{r=1}^{m} q_r$ is honest with $H_\infty(q_{r^*} \mid \text{view}_{\mathcal{Q}}) \ge \lambda$. Then $H_\infty(Q_{\text{mix}} \mid \text{view}_{\mathcal{Q}}) \ge \lambda$, so the `SHAKE-256` ratchet output $(CK_{e+1}, \text{seed}_0, \dots, \text{seed}_{n-1})$ is computationally indistinguishable from uniform to $\mathcal{Q}$ with advantage $\le O(q_{\text{QRO}} / 2^{\lambda / 2}) = \operatorname{negl}(\lambda)$.*

*Proof.* (1) By `spade_cert.cpp:228–302`, every accepted proof vector verifies `popcount_u8(verified_families) >= 2` and `(verified_families & row.required_families) == row.required_families`. Because `WOTS+` leaves are verified via `verify_wots_leaf_wasm` against `ring_merkle_root` (`62 B` `SP8DE_QRING_SLOT_V1` + `83 B` `SP8DE_QRING_NODE_V1`) and `row.wots_next_index` advances strictly past `item.wots_leaf_index` in the same atomic transaction, no leaf index ever signs two distinct digests. By the base-16 checksum $C = \sum_{i=0}^{63} (15 - d_i)$, any distinct digest $m' \ne m$ has at least one chain $c^*$ with $d'_{c^*} < d_{c^*}$, forcing $\mathcal{Q}$ to invert `SP8DE_WOTS_F1` or find a second preimage of `SP8DE_WOTS_PK_V1` / `SP8DE_QRING_NODE_V1` in `SHA-256`. (2) Because $Q_{\text{mix}} = q_{r^*} \oplus (\bigoplus_{r \ne r^*} q_r)$ preserves conditional min-entropy $\ge \lambda$ independent of corrupted shares and feeds directly into `SHAKE-256` (`SP8DE_QRATCHET_V1`), Grover-optimal QRO guessing succeeds with probability at most $O(q_{\text{QRO}} / 2^{\lambda/2})$. $\blacksquare$

---

## 9. Honest Security Assumptions, WASM32 Digest Matrix & Pre-Mainnet Closure Table

### 9.1 Explicit Cryptographic & Operational Assumptions
1. **Hardware Silicon Integrity:** If a physical `QCicada` stick's factory OTP die were Invasive-FIB-extracted, its `0x51` PoP could be forged; SP8DE bounds this risk via `100,000.0000 SPX` slashable operator bonds, inline 4-gate NIST drift quarantine (`< 8,000 bps`), and $k \ge 3$ multi-operator beacon mixing (`C-03`). Passing NIST SP 800-90B / 800-22 proves *statistical health*, not quantum origin in isolation.
2. **Algebraic & Post-Quantum Hardness:** Consensus finality assumes co-CDH in `BLS12-381` (`128-bit` security); ephemeral ~`60 s` Mental Poker bluff secrecy and showdowns assume `DDH` / `DL` in constant-time hardened `Ristretto255` (`point_scalarmult_ct`); session/enclave signatures assume `ECDLP` on NIST P-256 and `secp256k1` (`OMDL` for $\nu = 2$ `MuSig2`/`FROST`). Classical ECC primitives alone are **not** quantum-resistant against a cryptanalytically relevant Shor adversary $\mathcal{Q}$; therefore Spin #4 protects long-lived seed/channel transports via **NIST FIPS 203 `ML-KEM-768` / `ML-KEM-1024` & `X-Wing`** (`Module-LWE` + `X25519`) and protects long-lived account/CA authority via **`SP8DE_QRATCHET_V1` on `spade.cert`** requiring multi-family quorum proofs spanning **NIST FIPS 204 `ML-DSA-65/87`** and **pure-`SHA-256` `WOTS+`** (`G-QRATCHET`, zero lattice and zero ECC assumption).
3. **Client Verifier, Unified `sp8de` CLI (`v2.4.0`, upgrading `v2.2.0`/`v2.3.0`), `/pqc` Console, Studio (`v0.8.0`) & Contract Binary Pins:** Browser and Android clients (**Casino APK `v2.4.0`**, upgrading `2.1.0-casino-polished`, `examples/sp8de-poker-android/`) verify `crypto/paradice_zk/paradice_verifier_full.wasm` (`74,968 B`, `14` exports, `0` WASI imports, `sha256:b2bb51080d8e559a1ac40eb1269a8851bc74f48dc8ce83ab63b924d43cd5c4e1`, fail-closed ABI v3 in `zk-bls.worker.js`; pre-`C-01` APK baseline `66,234 B` `sha256:a83b7b48d943a6873b0c4d27fa4870ba55a31743cc3b0d04af91ace5d906102f`), with Android's 6-tab UI (**Proof Lab** + 5 games) executing native Zig-compiled `libparadice_verifier_jni.so` (`crypto/paradice_zk/paradice_verifier_full.c`, `< 2 ms` per proof across `arm64-v8a` and `x86_64`). Operators and builders audit host readiness, hardware keys, `SP8DE_QRATCHET_V1` key rings, unsigned `EEP-7 esr://` payloads, game scaffolds, and all **13** contract WASMs offline via the zero-dependency **`sp8de` CLI (`v2.4.0`)** (`pyproject.toml`, `SecretFirewall` exit-code-`2` key guard), the Strict-CSP **`/pqc` & `/cert` console**, and **`SP8DE Studio v0.8.0`** (`sp8de-agent-0.8.0.vsix` + `/studio/` 3-mode workspace with **Course Episodes 1–7** and **CLI & Audit Lab**).

### 9.2 Deterministic 13-Contract Compiled WASM32 & ABI SHA-256 Lock Matrix (`0` WASI Imports)

| Artifact (`wasm32-freestanding` / ABI) | Deployed Account / Target | Byte Size | Locked SHA-256 Digest |
| :--- | :--- | :--- | :--- |
| **`paradice.wasm`** (`106` actions, CT `Ristretto255`) | `paradice.app` | `910,596 B` | `sha256:677f83e1f40e898ed7222b569f9d5cf27634d238d40ea702da8de8642c390657` |
| **`paradice.abi`** | `paradice.app` | `132,649 B` | `sha256:b1ecb2bca38d665c0ae18d2d140075f4e4f8fc42f9cf92c28d66304cd8a41f7b` |
| **`qrandom_paradice.wasm`** (`46` actions, CT `Ristretto255`) | `qrandom.para` | `222,288 B` | `sha256:ec627f1e639f57e2e9de89c715266bc6beacd2fffa566267158d952aca501b93` |
| **`qrandom_paradice.abi`** | `qrandom.para` | `48,473 B` | `sha256:3388bbc051a90a0ff8c8967b7084f6381811d619e1a4a3d860c45bdb566ddf6c` |
| **`sp8de_roulette.wasm`** (`13` actions) | `spade.roul` | `68,930 B` | `sha256:220daead786ecdd255a0cad52671dfed0d4020534ee571611cb1c8437eee92d3` |
| **`sp8de_roulette.abi`** | `spade.roul` | `18,789 B` | `sha256:0728064407567d2a5fd3b5e061cb68784b87bb96fd8b27c25d25282cd03da46e` |
| **`sp8de_arcade.wasm`** (`20` actions) | `spade.arcade` | `101,826 B` | `sha256:03c81e84bf0c9c04bdd3d3c7c6a56e278d03216f2a05d9a88a6857ebb56a065a` |
| **`sp8de_arcade.abi`** | `spade.arcade` | `27,692 B` | `sha256:ae4bdd1b3380b00a71c7f8b950544ce52077d6661d802f5bfb3c557f1961c191` |
| **`sp8de_blackjack.wasm`** (`21` actions) | `spade.bj21` | `114,193 B` | `sha256:acba44c3d6695e080d2ab98d60ee89b305479345c58f1a44e9074ad926601cdc` |
| **`sp8de_blackjack.abi`** | `spade.bj21` | `23,341 B` | `sha256:acd7adc97997e4f554506323099a24eb835c62e6a78c701f2cc907f2562662b1` |
| **`spade_cert.wasm`** (`18` actions, `SP8DE_QRATCHET_V1` + PKI) | `spade.cert` | `63,710 B` | `sha256:787c0ce66a42d8c323f042443b890bd61588c1634a3335ab60db56300092ee80` |
| **`spade_cert.abi`** | `spade.cert` | `17,328 B` | `sha256:f8ce2322596183ae90da3b6a57100cc41bcc7a34c1e3cbbc38c60bd9a9d39212` |
| **`paradice_verifier_full.wasm`** (`14` exports) | Browser & Android Client | `74,968 B` | `sha256:b2bb51080d8e559a1ac40eb1269a8851bc74f48dc8ce83ab63b924d43cd5c4e1` |
| **`agentguard.wasm`** (`14` actions) | `spade.guard` | `48,548 B` | `sha256:0ae84616e32c27f5d384d3a98689c45f116ee95413810ce9fbe7990bd4be73a2` |
| **`l1guardian.wasm`** (`15` actions) | `spade.l1g` / `spade.frost` | `81,678 B` | `sha256:a15d030c57b3ae60d82fa280b254808955e7edad6baf0c6d656f39db2de21e1a` |
| **`sp8de_htlc.wasm`** (`14` actions) | `spade.htlc` | `60,107 B` | `sha256:03df65c46aef74be8ec18e57e36c65614f6f71065d55efa721ccdd39199e2664` |
| **`spadegov.wasm`** (`18` actions) | `spade.gov` | `54,074 B` | `sha256:3f68cb7f1d01e895035355444420108e79a5cd98b5073a8b3af371bfa0eae315` |
| **`qrandom.wasm`** *(Frozen M8 Archive)* | `quant.random` | `61,447 B` | `sha256:561b80abc64ddb402fcc9080de8d49a495c17ee54964e77070a6e5bbd2dbdabc` |
| **`spxmigrate.wasm`** *(Frozen M8 Archive)* | `spade.migr` | `33,919 B` | `sha256:e489dcb6c3e0f8ee44a46b5a8cc73162563ab2c37b0775fbba2675fff133cb25` |
| **`sp8depoker.wasm`** *(Frozen M8 Archive)* | Legacy M8 Reference | `358,812 B` | `sha256:ca82ca942c89a09b2e28922dd85064812f86ab4596c7adb3ce53788c1b5f9f43` |

### 9.3 Pre-Mainnet Closure & External Audit Disclosure Table (`C-01`..`C-07`)

| Closure ID | Subsystem & Invariant | Current Verification Status (December 2026) | Remaining Pre-Mainnet Requirement |
| :--- | :--- | :--- | :--- |
| **`C-01`** | `paradice.cpp::rekeyslots` per-slot `PK_{j,s} - PK_{j,0}` `96B` DLEQ (`5,024B` batch) & `SP8DE_EVAL_V2` | **CLOSED IN CODE & TESTED:** Host C++17 (CT `point_scalarmult_ct`), C++20, Python, and `74,968 B` fail-closed WASM 4-way differential suites green (`0` stubs). | Include in external third-party audit scope (`C-07`). |
| **`C-02`** | `qrandom_paradice` per-batch P-256 sigs + `24h` (`86,400 s`) `rekeygen` cooldown (`genkeyrots`) | **CLOSED IN CODE & TESTED:** `MIN_REKEYGEN_COOLDOWN_SEC = 86400U`, `"SP8DE_REKEYGEN_V2"` (`166 B`), and `"SP8DE_QCICADA_SUBMISSION_V2"` verified in CTests. | Live soak verification across multi-host testnet epochs. |
| **`C-03`** | Multi-operator geographic `QCicada` generator diversity (`>= 3` independent operators) | **IN PROGRESS (TESTNET OPS):** Multi-host streaming active across `sp8de-savanna-testnet-01` and `quantra`. | Enroll $\ge 3$ independent external geographic operators prior to mainnet genesis. |
| **`C-04`** | Savanna `1.0 s` 2-chain QC parent linkage (`parent_block_id == qc1_block_id` on Spring `finality_data_t`) | **CLOSED IN CODE & TESTED:** Enforced in `p0_daemon/ship_ws_client.py` and `Sp8deQuantumSmartAccount.sol` (`forge test` adversarial parent-mismatch tests green). | Deploy Prague `Sp8deQuantumSmartAccount` verifier suite to public Sepolia & mainnet. |
| **`C-05`** | Spin & Go `REJECT_LIMIT_U32 = 4,294,000,000` (`2.850000x` RTP) + live `buycred` burn-on-use accounting | **CLOSED IN CODE & TESTED:** Zero modulo bias & atomic credit debit verified in C++17 host tests. | Monitor live testnet `epoch_fee_pool_units` and `spin.lp` solvency telemetry. |
| **`C-06`** | Multi-operator BP decentralization + `eosio.prods@active` (`15/21` `eosio.msig` + `48h` timelock) | **STAGED (`15-min` / `900 s` active testnet `eosio.msig`):** `MIN_ADMIN_TIMELOCK_SEC = 172,800 s` enforced in contract `queue*` actions. | Flip `eosio.msig` timelock to **`48 hours` (`172,800 s`)** at launch freeze and onboard `21` independent mainnet BPs. |
| **`C-07`** | **Independent External Third-Party Cryptographic & Smart-Contract Security Audit** | **OPEN — NOT YET COMPLETED:** All internal static (`cpp_static_analyzer`, `gate_scanner`), `ASan+UBSan` C++20 PQC suites (`ML-KEM-768/1024`, `X-Wing`, `ML-DSA-65/87`, `WOTS+`, `SP8DE_QRATCHET_V1`), `250,000+` Python/C++17 differential property fuzz rounds, and Foundry EVM fuzz suites across all **13 WASM32 + 5 EVM (`18` total) contracts** pass with `0` blocking findings, **but no external third-party firm has signed off yet**. | **MANDATORY HARD BLOCKER FOR MAINNET:** Complete independent external cryptographic & smart-contract audit (`Ristretto255` CT NIZKs, `libsp8de_pqc`, `spade.cert`, `C-01..C-05`, `G-UNLINK`, `G-QRATCHET`, `EIP-2537` Solidity, `BIP-327`/`FROST` C++17) and publish full unredacted report prior to mainnet value launch. |

---

### Reproducible Specification & PDF Lock Commands
Every numeric constant, byte width (`62B` / `72B` / `75B` / `82B` / `83B` / `84B` / `100B` / `113B` / `138B` / `141B` / `142B` / `146B` / `166B` / `183B` / `217B` / `288B`), rejection threshold (`REJECT_LIMIT_U32 = 4,294,000,000` and Roulette `L_37 = 4,294,967,289`), `86,400 s` cooldown, `4000/3000/2000/1000` + `5000` bps split, domain separation string (`SP8DE_POOL_DEV_V1`, `SP8DE_HYBRID_POOL_V1`, `SP8DE_ROULETTE_V1`, `SP8DE_QRATCHET_V1`, `SP8DE_QRING_SLOT_V1`, `SP8DE_QRING_VERIFY_V1`, `SP8DE_QRING_ROTATE_V1`), `G-UNLINK` & `G-QRATCHET` specification, 13-contract WASM SHA-256 digest, and print-ready PDF manifest entry in both flagship papers is continuously asserted against C++17 and Solidity source code in CI via:

```bash
python3 scripts/verify_paper_constants.py
python3 scripts/build_whitepaper_pdfs.py --check
./sp8de verify --quick --json
```
