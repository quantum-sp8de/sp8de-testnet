# SP8DE: Physical Photonic Entropy, Post-Quantum Key Ratchets, and Dealerless Peer-to-Peer Execution

### *A Peer-to-Peer Cryptographic Key, Policy, and Adversarial Gaming Layer on Antelope Spring 1.0.3 Savanna*

**Document ID:** `SP8DE-WP-HUMAN` · Flagship Engineering White Paper (English Edition)
**Network Baseline:** `chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9` · Public Savanna Testnet (`https://rpc.testnet.sp8de.com`)
**Companion Specifications:** [SP8DE Formal Technical Yellow Paper (`SP8DE_Yellow_Paper_Formal.md`)](SP8DE_Yellow_Paper_Formal.md) · [18-Contract WASM32 + EVM Security Audit Dossier (`SP8DE_Smart_Contract_Audit_Dossier_v2.2.md`)](SP8DE_Smart_Contract_Audit_Dossier_v2.2.md) · Apache-2.0 Open Source

---

## Abstract

A cryptographic key is nothing more than a secret random number, and every signature nonce, lattice error vector, one-time hash leaf, certificate root, and blinded card draw inherits the exact entropy and lifecycle of the randomness that produced it. Bitcoin replaced trusted financial intermediaries with public-key signatures and consensus, yet modern digital infrastructure still fails at this root: software pseudo-random generators (`PRNGs`) expand deterministic seeds that pass statistical suites while remaining completely predictable to the operator; static single-family keys (`secp256k1`, `NIST P-256`, or a lone lattice primitive) expose recorded traffic to retroactive Harvest-Now-Decrypt-Later (`HNDL`) recovery or monoculture collapse; and autonomous software agents, cross-chain bridges, and online card rooms entrusted with raw secrets turn a single memory read into total loss. Moving interactive verification onto a naive smart contract fails on the opposite axis when fifteen wallet popups per minute render client signing unusable.

**SP8DE** resolves these failures without reintroducing custodial trust on **Antelope Spring `1.0.3` Savanna** (`0.5 s` block intervals, `1.0 s` two-chain `BLS12-381` Quorum Certificate finality, `$0` marginal per-action gas via staked `SPAX` compute):
1. **Physical Photonic Entropy & Sovereign Device Pools (`qrandom.para`, `sp8de_game_sdk`):** Sealed Crypta Labs `QCicada` USB optical shot-noise generators enroll via zero-secret NIST P-256 Proof-of-Possession (`reggenhw2`), pass inline four-gate NIST SP 800-90B and 15-test SP 800-22 health filters (`cpp/libsp8de_nist`), and feed domain-separated **La Fortuna** pools, non-abortable $(t, n)$ Feldman Verifiable Secret Sharing (`VSS`) beacons, and four selectable per-table `EntropyPoolMode` policies (`0..3`: High-Reputation Public Pool, Own Reusable Devices, $k$-of-$m$ Friends-&-Family Quorum with `82-byte` `"SP8DE_POOL_DEV_V1"` chip-vendor unlinkability `G-UNLINK`, and `"SP8DE_HYBRID_POOL_V1"` dual-source mixing).
2. **Post-Quantum Multi-Family Key Ratchets (`SP8DE_QRATCHET_V1`) & `spade.cert` (`cpp/libsp8de_pqc`, `spade_cert.wasm`):** Cleanroom, zero-dependency C++20 implements **NIST FIPS 203 `ML-KEM-768` & `ML-KEM-1024`** (CNSA 2.0 Level 5), **`X-Wing` Hybrid KEM** (`X25519 + ML-KEM-768`), **NIST FIPS 204 `ML-DSA-65` & `ML-DSA-87`**, and **pure-`SHA-256` `WOTS+`** (`w = 16, n = 32, len = 67`, zero lattice and zero elliptic-curve assumptions). Standalone Antelope WASM32 contract **`spade.cert`** (`63,710 B`, `12` actions, `6` tables, `0` WASI imports) enforces **`2..5` rolling multi-family key rings** re-seeded every `5` actions or `300 s` by $k \ge 2$ `QCicada` XOR shares via `SHAKE-256`, monotonic `wots_next_index` anti-reuse burn, `1.0 s` `emergfreeze`, and **100% Victim-First Restitution** corporate PKI via `/pqc` and `sp8de` CLI `v2.3.0` (`2.2.0` baseline).
3. **Zero-Key-Visibility Policy & Bridge-Free Multi-Chain Settlement (`spade.guard`, `Sp8deQuantumSmartAccount.sol`, `spade.l1g`, `spade.htlc`):** Ethereum Prague `ERC-4337 v0.7` smart accounts verify `288-byte` Savanna `BLS12-381` Quorum Certificates via `EIP-2537` (`0x000f`) alongside `EIP-7951` (`0x0100`) P-256 enclave signatures; Bitcoin and Litecoin `BIP-341` Taproot vaults combine `BIP-327` ($\nu = 2$) `MuSig2` and `RFC 9591` `FROST` with unilateral `4,320`-block `OP_CSV` cold escapes and `0 bps` Schnorr adaptor atomic swaps.
4. **Live Adversarial Proof — Constant-Time Mental Poker & the *Paradice* Suite (`paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21`):** Players test unpredictability and key isolation continuously for real stakes: shuffling a 52-card deck over constant-time hardened **RFC 9496 Ristretto255** ($\ell = 2^{252} + 27742317777372353535851937790883648493$, `point_scalarmult_ct`, fail-closed ABI v3 `zk-bls.worker.js`, `SPZK_SHUF_V2` shuffles, and `96-byte` `SP8DE_DLEQ_V2` `C-01` proofs verified in `< 2 ms` via native Zig JNI) alongside European *La Partage* Roulette (`4,294,967,289` rejection limit), 16-bit photonic Plinko, Feldman VSS Crash, and 312-card Blackjack in **Android Casino APK `v2.2`** (`Proof Lab`) via `< 15 ms` zero-popup `PUB_R1_` session keys (`authsession` on `player@spade.play`, `TTL <= 7,200 s`, zero transfer rights).
5. **Exact Integer Conservation & `250,000+` Differential Fuzzing:** All arithmetic across **13 Antelope WASM32 contracts and 5 Solidity `0.8.24` Prague EVM contracts (`18` audited contracts)** executes in exact integers (`0` floats). `SPX` (`SPAX`) enforces a fixed `8,888,888,888.0000 SPX` cap (`spade.migr` holds zero `issue` permission), while `quant.random` / `qrandom.para` `QRC` (**Quantum Randomness Credits**) draws settle strictly in **prepaid non-transferable utility credits** with **stable utility pricing** under a conserved `40 / 30 / 20 / 10` distribution.

---

## 1. Keys Are Randomness: Why Software PRNGs, Static Curves, and Trusted Relays Fail

Every cryptographic protocol is only as strong as the physical unpredictability of the bits that generate its keys and state transitions, and the isolation that prevents those keys from remaining static or exposed. Four recurring failure modes break existing implementations:

### 1.1 Server-Side PRNGs and Post-Hoc Commit-Reveal
In a traditional server-dealt game, the operator hashes a server seed $S_{\text{house}}$, accepts bets, and later reveals $S_{\text{house}}$. This proves only that the house did not alter $S_{\text{house}}$ *after* committing to it. It does **not** prevent the house from knowing $S_{\text{house}}$ while dealing cards, simulating outcomes against player tendencies, or selectively dropping client connections when a house bot faces negative equity. Worse, in peer-to-peer poker, any server that generates the deck permutation knows every player's hole cards in plaintext RAM. Superuser scandals in commercial online poker repeatedly stemmed from this single architectural defect: if plaintext deck state exists on a server, an insider, debugger, or memory compromise can read it.

### 1.2 Naive Block-Hash and Naive Commit-Reveal Bias
Replacing the server with a blockchain block header (`blockhash`, `prevrandao`, or `tapos_block_prefix`) shifts bias to validators and last-revealers. If a block producer controls a high-stakes pot or `1000x` multiplier draw in block $h$, the producer can compute the outcome locally and withhold block $h$ whenever the draw loses more than the forgone block reward. Similarly, in an $n$-party commit-reveal without threshold recovery, the final participant to reveal observes all $n - 1$ prior preimages, computes both outcomes (reveal vs. abort), and aborts whenever aborting carries a smaller penalty than losing the pot.

### 1.3 Single-Operator VRF Oracles and the Statistical Test Fallacy
A Verifiable Random Function (`ECVRF`) produces $(y, \pi) = \operatorname{VRF}_{sk}(\alpha)$ such that anyone with public key $PK = sk \cdot G$ can verify $\pi$. While `ECVRF` prevents the oracle from choosing between multiple valid outputs *once input $\alpha$ is fixed*, it suffers from three structural limits:
1. **Operator Lookahead:** The oracle holds $sk$ statically in memory. Before $\alpha$ is finalized on-chain—or whenever $\alpha$ depends on an oracle-sequenced request ID—anyone with read access to $sk$ can precompute $\operatorname{VRF}_{sk}(\alpha)$ before deciding whether to include, reorder, or censor a wager.
2. **Liveness Monopoly:** If the VRF relay halts or refuses to respond on an unfavorable state, in-flight pots stall unless a threshold committee can reconstruct the output.
3. **The Statistical Test Fallacy:** Vendors frequently claim quantum randomness by publishing passing NIST SP 800-22 p-values. As a matter of elementary cryptography, `AES-256-CTR(key, counter)` and `ChaCha20` pass every test in NIST SP 800-90B and SP 800-22 with indistinguishable p-values while remaining 100% deterministic to anyone holding the 32-byte key. Statistical tests detect *hardware degradation, stuck bits, and thermal bias*—never physical unpredictability by themselves.

### 1.4 The Modulo-Bias Trap in Smart Contracts
Even when given uniform 32-bit words $u \in \{0, \dots, 2^{32}-1\}$, contracts that compute `u % M` introduce measurable bias whenever $M \nmid 2^{32}$. For Spin & Go basis $M = 1,000,000$, $2^{32} = 4,294,967,296 = 4,294 \times 10^6 + 967,296$, over-weighting outcomes `[0..967,295]` relative to `[967,296..999,999]`. Eliminating bias requires strict rejection sampling below the largest exact multiple $\lfloor 2^{32} / M \rfloor \cdot M$.

```text
Threat Vector                 Failure Mechanism                           SP8DE Architectural Countermeasure
---------------------------   -----------------------------------------   ---------------------------------------------------------------
Centralized PRNG / Server     Plaintext deck & seed visible in RAM        Six-Padlock Ristretto255 Mental Poker (0 server plaintext)
Last-Revealer Abort           Final party withholds unfavorable reveal    Feldman (t, n) VSS tickets (`recovticket` reconstructs in <2 ms)
Single-Key VRF Lookahead      Static secret key precomputes outcomes      Multi-generator QCicada 0x51 frames + La Fortuna 5-stream mix
Fake "Quantum" Software Stream AES-CTR passes NIST SP 800-22 tests        Factory OTP P-256 silicon `<HBBI` cert + `usedqc51` anti-replay
Silicon Vendor Deanonymization Factory maps serials to private tables     `:7852` enclave key separation + `82B` `SP8DE_POOL_DEV_V1` (`G-UNLINK`)
Modulo Reduction (`u % 10^6`) Tail remainder `967,296` skews odds         `REJECT_LIMIT_U32 = 4,294,000,000` + `SP8DE_SPIN_REJ_V1` CTR
Mobile Wallet Signing Popups  15 external signatures per 6-max hand       1-Tap `esr://` buy-in + `authsession` Keystore `PUB_R1_` (<15 ms)
```

### 1.5 Cross-Network Entropy & Fairness Comparison Matrix

The table below compares five production randomness and dealing architectures across latency, range-mapping bias, slashable collateral, physical entropy origin, mid-game custody friction, and hardware supply-chain unlinkability (`G-UNLINK`):

| Engineering Dimension | (a) Centralized Server PRNG / Commit-Reveal | (b) L1 Block-Hash Oracles (`blockhash` / `prevrandao`) | (c) Single-Operator / Committee VRFs (e.g., Chainlink VRF) | (d) SP8DE Bonded Public Pools (`EntropyPoolMode = 0`) | (e) SP8DE Sovereign Own / Circle / Hybrid Pools (`EntropyPoolMode = 1, 2, 3`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Action Sign & Finality Latency** | `< 50 ms` custodial server ack; `0` on-chain finality during play | `1`–`64+` L1 blocks (`12 s`–`12+ min` finality); vulnerable to reorgs | `2`–`3+` asynchronous callback blocks (`2.5 s`–`36+ s`) + per-request gas | **`< 15 ms`** `@spade.play` hardware sign; **`0.5 s`** block; **`1.0 s`** Savanna 2-chain `BLS12-381` QC | **`< 15 ms`** `@spade.play` hardware sign; **`0.5 s`** block; **`1.0 s`** Savanna 2-chain `BLS12-381` QC |
| **Modulo Bias Bound** | Unverifiable closed-source mapping; frequent `rand() % M` skew | Application-dependent; naive `uint256(hash) % M` biases non-power-of-two $M$ | Unbiased 256-bit VRF output, but downstream consumer contracts often compute `vrf % M` | **`0` modulo bias:** exact $L_M = \lfloor 2^{32}/M \rfloor \cdot M$ rejection (`4,294,000,000` Spin; `4,294,967,289` Roulette) | **`0` modulo bias:** identical exact $L_M = \lfloor 2^{32}/M \rfloor \cdot M$ + `SHA256-CTR` rehash fallback |
| **Slashable Economic Security** | `0` on-chain bond; user recourse limited to off-chain operator solvency | Validator block reward only; profitable to withhold block when pot EV exceeds block subsidy | Off-chain SLA or coordinator stake; zero automatic victim-first pot restitution | **`>= 100,000.0000 SPX`** per generator + **100% Victim-First** restitution (`50/30/20` excess slash) | **`0 SPX`** per-table bond required for private clubs (`Modes 1, 2`); full **`>= 100,000.0000 SPX`** public leg in `Mode 3` |
| **Physical Entropy Root & Health** | Software CSPRNG (`/dev/urandom` or `MT19937`) seeded by house | Validator local software randomness (`RANDAO` BLS signature or block header) | Deterministic `ECVRF` evaluation over static software secret key $sk$ | **`QCicada` shot-noise** + `72B` `<HBBI` / `100B` `Batch-A` OTP P-256 + 4-gate NIST SP 800-90B/22 (`>= 9,500 bps`) | Host `:7852` `QCicada` hardware + local enclave entropy (`Modes 1..3`) mixed with `>= 9,500 bps` public pool in `Mode 3` |
| **Lookahead & Abort Resistance** | House sees plaintext seed/cards in RAM and can drop connections | Block producer previews outcome locally and can skip unfavorable block | Single relay precomputes $\operatorname{VRF}_{sk}(\alpha)$ or stalls callback unless threshold-recovered | `5`-stream *La Fortuna* + $(t, n)$ Feldman VSS (`recovticket` reconstructs in `< 2 ms`); `Ristretto255` Mental Poker | $k$-of-$m$ circle XOR (`Mode 2`) or `"SP8DE_HYBRID_POOL_V1"` (`Mode 3`): unpredictable if **$\ge 1$** source is honest |
| **Mid-Game Wallet Popups** | `0` popups only by surrendering funds to custodial house balance | `1` wallet signature popup per bet/reveal (`10–15` popups per poker hand) | `1` wallet popup per wager + asynchronous callback wait | **`0` mid-game popups** via 1-Tap `esr://` buy-in + scoped `@spade.play` (`TTL <= 7,200 s`, `0` transfer rights) | **`0` mid-game popups** via identical hardware-scoped `@spade.play` session capability firewall |
| **Chip-Vendor Unlinkability (`G-UNLINK`)** | N/A (operator controls seed directly) | N/A (no dedicated QRNG silicon) | N/A (software key) | Public `generators` bind serials transparently for public auditability (`usedqc51` + `reggenhw2`) | **Proven (`G-UNLINK`):** `:7852` `enclave_p256.pem` separation + `82B` salted `"SP8DE_POOL_DEV_V1"` hides serials from chip vendor |

### 1.6 Architectural Lineage (2017–2026): Cardano Design → Ethereum ERC-20 → Native `1.0 s` Savanna L1

![Figure 1a — SP8DE Architectural Lineage: Cardano Concept to Ethereum Token to Native Savanna L1](assets/fig_v23_01_sp8de_lineage.svg)

SP8DE's multi-chain architecture reflects nine years of practical consensus trade-offs rather than theoretical dogma:
- **2017–2018 (Gen I — Designed for Cardano, Launched on Ethereum):** SP8DE originally authored its `Khronos` PVSS randomness specification for Cardano Ouroboros. Because **Cardano smart contracts had not been built yet**, SP8DE deployed its fixed `8,888,888,888` genesis token (`0x05aAaA829Afa407D83315cDED1d45EB16025910c`) as an Ethereum `ERC-20` contract instead.
- **Why Ethereum Layer-1 Could Not Host Real-Time Cards or Continuous Quantum Streams:** Running sequential 6-player `Ristretto255` shuffles, four streets of per-slot `DLEQ` card reveals, and continuous `256`-word `QCicada` hardware batches directly on Ethereum L1 collided with `12 s` block times (`12+ min` finality), `$10–$100+` gas spikes per ZK hand, and `15` wallet signature popups per deal.
- **Why Native Antelope Spring `1.0.3` Savanna + Bridge-Free L1 Co-Signing Won (`Gen IV–V`):** Moving game and entropy execution onto SP8DE's dedicated Savanna Layer-1 delivers **`0.5 s` blocks**, **`1.0 s` 2-chain `BLS12-381` finality**, **`$0` marginal per-action gas** via recoverable staked **`SPAX`** network land (`RAM/CPU/NET`), and `< 15 ms` zero-popup `@spade.play` hardware session keys—while preserving `1:1` zero-mint `spade.migr` claims for 2018 Ethereum holders and bridge-free Ethereum (`EIP-2537` + `EIP-7951` `Sp8deQuantumSmartAccount.sol`) and Bitcoin (`BIP-327 MuSig2 + FROST` `spade.l1g`) settlement.

---

## 2. Physical QCicada Photonic Entropy & Domain-Separated Pools

![Figure 1 — Physical Photonic Entropy & La Fortuna / Feldman VSS Pipeline](assets/fig_01_photonic_la_fortuna_pipeline.svg)

SP8DE sources raw entropy from physical **Crypta Labs (`qrng.xyz`) `QCicada`** USB optical shot-noise modules governed by `qrandom.para` (`code/EOS-smart-contracts/qrandom_paradice/include/qrandom_paradice/qrandom_paradice.hpp`).

### 2.1 Optical Shot Noise and Silicon Proof-of-Possession (`reggenhw2`)
Inside each `QCicada` device, a continuous-wave photonic emitter illuminates a photodiode junction operating in the shot-noise regime, where discrete photon arrival counts follow Poisson statistics derived from Born's rule $P(i) = |\langle \phi_i | \psi \rangle|^2$. Crucially, the module pairs its optical entropy core with a factory-provisioned **NIST P-256 (`secp256r1`)** keypair sealed inside one-time-programmable (`OTP`) silicon. The private scalar never leaves the USB hardware; it is wired solely to sign `0x51` raw quantum frames.

To enroll a generator on-chain via `qrandom.para::reggenhw2` (`qrandom_paradice.hpp:954–971`), an operator locks **`100,000.0000 SPX`** (`MIN_GENERATOR_STAKE_UNITS = 1,000,000,000` `SPX` integer units via `eosio.token::transfer` memo `gen_stake`) and submits four cryptographic proofs simultaneously without transmitting any private key:
1. **Two-Tier Silicon Authenticity (`hwbatches`):** Either a Tier-1 `Batch-A` sorted-pair SHA-256 Merkle proof over `100-byte` leaf `"SP8DE_HWBATCH_LEAF_V1:"` (`qrandom_paradice.hpp:192–210`) for factory OTP sticks, or a Tier-2 `72-byte` little-endian `<HBBI` hardware certificate (`2B` zero reserved, `1B` `hw_major >= 1`, `1B` `hw_minor`, `4B` `uint32_le` `device_serial`, `64B` big-endian uncompressed `X || Y` P-256 point) verified under `138-byte` domain preimage `"SP8DE_HBBI_CERT_V2"` (`ristretto255_dleq.hpp:1580–1597`). Legacy mispacked `<HHI` headers with `hw_major == 0` are rejected unconditionally.
2. **Live `0x51` Frame Anti-Replay (`usedqc51`):** A fresh `32-byte` quantum frame signed directly by the stick's internal OTP P-256 key (`qc51_stick_sig_r1`, canonical low-$S$ `1 <= s <= P256_HALF_ORDER_BE`). `qrandom.para` records `(device_serial, frame_digest, owner, used_at)` in `usedqc51` (`qrandom_paradice.hpp:759–769`) so no captured enrollment frame can ever be replayed across accounts.
3. **`142-Byte` DevReg Enclave Voucher (`SP8DE_ENCLAVE_VOUCHER_V1`):** Attests `(chain_id_32b, contract_self, owner, device_serial, stick_comp33, enclave_comp33)` (`qrandom_paradice.hpp:344–377`).
4. **`183-Byte` Host Enclave Binding (`SP8DE_QRNG_ENCLAVE_BIND_V1`):** Proves the operator's persisted host enclave key (`enclave_p256.pem`, mode `0600`) co-signs the exact `qc51_digest` (`qrandom_paradice.hpp:382–413`).

Once enrolled, `generators` (`qrandom_paradice.hpp:551–582`) is **append-only**: there is no unregister action that could launder a quarantined stick's serial history. If an operator upgrades or replaces host hardware, `qrandom.para::rekeygen` (`qrandom_paradice.cpp:1218–1320`, closure `C-02`) rotates `device_pubkey` under `166-byte` Proof-of-Possession preimage `"SP8DE_REKEYGEN_V2"` (`qrandom_paradice.hpp:497–526`) subject to a mandatory **`24-hour` (`86,400 s`, `MIN_REKEYGEN_COOLDOWN_SEC`)** anti-churn cooldown tracked in companion table `genkeyrots`.

### 2.2 Four-Gate Inline Health Screening and Automatic Quarantine (`libsp8de_nist`)
Every submitted entropy batch (`submitbatch` / `submitbatch2`, `"SP8DE_QCICADA_SUBMISSION_V2"`, up to `MAX_SUBMIT_BATCH_VALUES = 256` `uint16` words per transaction) passes a four-gate deterministic C++20 verifier (`cpp/libsp8de_nist`, `63.6x` faster than Python reference):
- **Gate 1 (Signature & Stake):** Verifies `staked_spx_units >= 1,000,000,000` (`100,000.0000 SPX`) and canonical low-$S$ `SIG_R1_` signature via `eosio::assert_recover_key`.
- **Gate 2 (Monotonic Sequence & Bloom Deduplication):** Enforces strictly increasing `seq_num > last_seq_num` plus a `16,384`-digest ring buffer and $2^{20}$-bit 7-hash SHA-256 Bloom filter.
- **Gate 3 (Inline NIST SP 800-90B):** Runs Repetition Count Test (`RCT`, cutoff $C = 31$), Adaptive Proportion Test (`APT`, window $W = 512$), Shannon entropy $H_1 \ge 7.90\text{ bits/byte}$, and Most Common Value / Markov min-entropy $H_\infty \ge 0.75\text{ bits/bit}$.
- **Gate 4 (Sliding 15-Test NIST SP 800-22 & Hysteresis):** Evaluates `163,840`-bit windows in basis points (`0..10,000 bps`). Any generator dropping below **`8,000 bps`** (`QUARANTINE_THRESHOLD_BPS = 8000`) or triggering `hard_fault` is quarantined immediately (`quality_eff_bps = 0`, excluded from draws and epoch rewards). Returning to active service requires **`>= 9,000 bps`** (`RECOVERY_THRESHOLD_BPS = 9000`) across **`3` consecutive epochs** (`RECOVERY_REQUIRED_EPOCHS = 3`, `qrandom_paradice.cpp:1536–1560`). Off-chain daemons buffer `7,056,000` verified quantum words (~7 days) on disk and forbid any fallback to `/dev/urandom` or `SystemRandom`.

### 2.3 The *La Fortuna* Selection Engine: Plain-English Walkthrough & Byte-Exact Specification

Before stating the byte-level hash construction, any player or auditor can verify how **La Fortuna**—SP8DE's unified winning-number engine across **`paradice.app`**, **`spade.roul`**, **`spade.arcade`**, and **`spade.bj21`**—picks outcomes in five plain-English steps without formulas:
1. **Five Independent Light-Noise Sticks:** Physical `QCicada` USB optical modules count unpredictable photon arrivals, sign raw frames inside factory-sealed OTP silicon, and pass continuous NIST health gates (`< 8,000 bps` triggers instant quarantine).
2. **Table Hardware Pool Selection (`Modes 0..3`):** Public tables require `>= 100,000 SPAX`-bonded generators at `>= 9,500 bps` (**Mode 0**); private clubs bind their own reusable `:7852` sticks (**Mode 1**), a blinded $k$-of-$m$ circle (**Mode 2**, `G-UNLINK`), or XOR public + circle entropy (**Mode 3**) so **one honest source suffices**.
3. **Five-Stream Quantum Blend:** Inside a `0.5 s` block, **La Fortuna** combines five fresh quantum readings (or reconstructs any silent chip's pre-committed Shamir share via guardian quorum so nobody can abort an unfavorable roll).
4. **Moment & Game Stamp:** The quantum digest is bound to the exact block height, caller account, microsecond timestamp, and game-specific ASCII label (`"SP8DE_ROULETTE_V1"`, `"SP8DE_SPIN_REJ_V1"`, `"SP8DE_DECK_V1"`).
5. **Equal-Ticket Cutoff (`Zero Modulo Bias`):** Rather than taking a naive remainder over $2^{32} = 4,294,967,296$ values, **La Fortuna** enforces the exact multiple cutoff $L_M = \lfloor 2^{32}/M \rfloor \cdot M$. On 37-pocket Roulette (`spade.roul`), Alice's `10 SPAX` wager on Red `17` first pre-locks `350 SPAX` in the Quarter-Kelly vault; **La Fortuna** accepts 32-bit roll `2,841,905,421` because it falls below $L_{37} = 4,294,967,289$ (`116,080,197 × 37`, discarding only the `7` biased top integers `4,294,967,289..295`), maps cleanly to `2,841,905,421 mod 37 = 17`, settles `360 SPAX` in `1.0 s`, and verifies in `< 2 ms` inside her phone's **Proof Lab**.

SP8DE exposes two complementary on-chain **La Fortuna** consumption primitives:

1. **Single-Block *La Fortuna* Selector (`la_fortuna.hpp:50–83`, `qrandom.para::draw5`):**
   When a contract requests an immediate draw inside a `0.5 s` block, `qrandom.para` pops five unconsumed `uint16` words $r_{\text{last}}[0..4]$ from `randpool`, hashes each `LE16` word with `SHA-256`, accumulates their 256-bit big-endian sum modulo $2^{256}$ into `h_quantum = SHA256(sum_be)`, and hashes a `56-byte` outer preimage concatenating (`||`) block context, payer account, and microsecond timestamp:
   $$N_{\text{win}} = \operatorname{SHA256}\!\Big(\operatorname{LE32}(B_{\text{num}}) \parallel \operatorname{LE32}(B_{\text{prefix}}) \parallel \operatorname{LE64}(A_{\text{payer}}) \parallel \operatorname{LE64}(T_{\mu\text{s}}) \parallel H_{\text{quantum}}\Big)$$
   Downstream game phases never reuse raw $N_{\text{win}}$; every derivation prepends an explicit ASCII domain tag (`"SP8DE_CHAIN_V1"`, `"SP8DE_DECK_V1"`, `"SP8DE_STREET_V1"`, `"SP8DE_SLOT_SALT_V1"`, `"SP8DE_HOLE_V1"` in `la_fortuna.hpp:20–25`). Range mapping uses counter-mode `SHA256-CTR` rejection sampling (`sha256_ctr_stream::uniform`, `la_fortuna.hpp:157–188`), and `paradice.cpp::derive_spin_multiplier_from_qvalues` (`paradice.cpp:3330–3390`, closure `C-05`) enforces exact **`REJECT_LIMIT_U32 = 4,294,000,000`** ($\lfloor 2^{32} / 10^6 \rfloor \times 10^6$) with `"SP8DE_SPIN_REJ_V1"` counter fallback over the `0.0225%` tail (`>= 4,294,000,000`), guaranteeing zero modulo bias and an exact `2.850000x` (`95.00%` RTP / `500 bps` spread) Spin & Go expectation.
2. **Multi-Generator $(t, n)$ Feldman VSS Beacons (`qrandom.para::committicket` -> `drawbeacon`):**
   For high-value jackpot and PQC seed draws, each generator commits a secret scalar $a_0 \in [1, \ell - 1]$ over Ristretto255 alongside $t \ge 3$ Feldman polynomial commitments $C_k = a_k \cdot G$ (`"SP8DE_TICKET_V2"`, `"SP8DE_TICKET_HW_V3"` `146-byte` hardware signature preimage) and `ChaCha20-Poly1305` (`SP8DE_PARADICE_AEAD_V2`) encrypted Shamir shares acknowledged by $q_{\text{ack}} \ge 5$ guardians. `drawbeacon` mixes `3..32` distinct generators under `"SP8DE_QRNG_BEACON_V2"` (`qrandom_paradice.hpp:417–437`). If any chip fails to reveal $a_0$ before `reveal_deadline`, any $t$ guardians submit shares to `recovticket` (`ristretto255_dleq.hpp:1370–1437`), reconstructing the identical canonical $a_0$ via Lagrange interpolation in $\mathbb{Z}_\ell$ (`a_0 * G == C_0`) while slashing the withholding generator's bond. Unpredictability holds if **at least one** participating `QCicada` module is honest and uncompromised.

### 2.4 Physical USB Wiretap & Single-Stick Compromise Analysis

Auditors frequently ask what happens if a human adversary physically connects to a `QCicada` USB device to extract its private key ($d_{\text{hw}}$) or passively wiretap raw random numbers (`RN`) over the USB serial lines (`D+`/`D-`):

- **Silicon Key Isolation ($d_{\text{hw}}$) & Bounded Decap Blast Radius:** The factory-provisioned NIST P-256 scalar $d_{\text{hw}}$ is fused in OTP silicon (`CKA_EXTRACTABLE = False`) with no read-out opcode; USB commands return only public coordinates $(X_{32}, Y_{32})$ and `64-byte` signatures. Even under destructive laboratory silicon decapping, `entropy_liveness_only` custody separation ensures $d_{\text{hw}}$ possesses **zero** `@owner`, `@active`, or `eosio.token::transfer` authority and cannot predict past or future photon shot-noise draws ($d_{\text{hw}}$ is an ECDSA signing key, not a PRNG seed). Extracting $d_{\text{hw}}$ at most lets an attacker impersonate that single `device_serial`.
- **Plaintext USB-CDC Wiretapping (`D+`/`D-`):** Because raw quantum bytes cross the local USB serial bus unencrypted, a physical USB analyzer or root compromise on that generator host *can* observe that single stick's output. SP8DE's multi-source architecture ensures single-stick observation does not compromise network fairness or local keys:

| Threat Scenario | Physical Tap Sees Stick `RN`? | Protocol & Fund Impact | Enforced SP8DE Defense |
| :--- | :--- | :--- | :--- |
| **1. Public Network Draws (`qrandom.para` *La Fortuna* & Beacons)** | Yes (for that `1` stick) | **None (`0`-bit edge)** whenever $\ge 1$ other source is untampered | `draw5` hashes `5` distinct generators + post-bet block headers (`Mode 0`), and `drawbeacon` / `Modes 2–3` combine $k \ge t$ sources: even if $t - 1$ sticks (`4` of `5` in *La Fortuna*) are tapped, **one** untampered remote stick preserves uniform `256-bit` unpredictability. |
| **2. Selective Unplugging / Abort After Inspecting `RN`** | Yes | **None — non-abortable & slashed** | Threshold tickets pre-commit $C_0 = a_0 \cdot G$ + encrypted Feldman $(t, n_{\text{comm}})$ VSS shares (`G-TICKET`) prior to wager binding. Unplugging triggers `< 2 ms` guardian recovery (`recovticket`) and slashes the `100,000.0000 SPX` bond (`100%` victim-first + `50/30/20`). |
| **3. Six-Padlock Mental Poker (`paradice.app`)** | Yes (on `1` seat's stick) | **None against honest opponents** | Every seated player sequentially permutes and re-masks all `52` `Ristretto255` ciphertexts (`SPZK_SHUF_V2`). Tapping a generator stick—or $n - 1$ opposing seats—reveals `0` bits about an honest player's shuffle or folded hole cards (`G-BLUFF`). |
| **4. Host Cherry-Picking Batches Before Enclave Signing** | Yes (on operator's own host) | **Bounded now; closed pre-mainnet (`C-02`, `C-03`)** | Multi-stream mixing blocks single-host bias unless all active operators collude; pre-mainnet gates `C-02` (per-batch stick `0x51` signature verification) and `C-03` ($\ge 3$ independent geographic operators) eliminate host-side frame substitution. |
| **5. Local Seed / Session Key Generation on a Tapped USB Port** | Yes (raw USB bytes) | **Mitigated (`0`-bit leak without host OS compromise)** | Local key derivation (`HKDF-SHA256` BIP-39 & `SHAKE-256` `SP8DE_QRATCHET_V1`) mixes `QCicada` bytes with host OS CSPRNG / HSM enclave state (and $k \ge 2$ streams for PQC), so a passive physical USB tap learns zero bits without simultaneous OS kernel compromise. |

---

## 3. Six-Padlock Ristretto255 Mental Poker & Zero-Popup `authsession` Keys

![Figure 2 — Ristretto255 Six-Padlock Mental Poker & Zero-Popup authsession Keystore Flow](assets/fig_02_six_padlock_authsession_flow.svg)

In Shamir-Rivest-Adleman Mental Poker (1979), players metaphorically place individual padlocks on each card, shuffle the locked boxes, and remove peer padlocks one at a time to deal private cards without a dealer. Implementing this safely on a modern `0.5 s` blockchain required solving three cryptographic and usability obstacles inside canonical contract **`paradice.app`** (`code/EOS-smart-contracts/paradice/`). *(Note: `sp8depoker` / `spade.poker` is preserved untouched solely as part of the frozen 25-file M8 demo archive operating on `CHIP` with `rake = 0`.)*

### 3.1 Why Prime-Order RFC 9496 Ristretto255 Replaces Raw Curve25519
Raw twisted Edwards Curve25519 has group order $8 \cdot \ell$ (cofactor $h = 8$). If cards are embedded naively as curve points, cofactor bits leak `3 bits` of card identity across ElGamal re-encryptions or allow malleable non-canonical point encodings. `paradice.app` (`ristretto255_dleq.hpp`) implements full **RFC 9496 Ristretto255** quotient-group arithmetic over $\mathbb{F}_{2^{255}-19}$ (`5 x 51-bit` integer limbs, zero floating-point instructions), providing a cofactor-free group $\mathbb{G}$ of prime order:

$$\ell = 2^{252} + 27742317777372353535851937790883648493$$

Every card $c \in \{0, \dots, D-1\}$ ($D = 52$ for Hold'em/PLO, $D = 36$ for Short Deck) maps deterministically to a group element $M_c = \operatorname{HashToRistretto255}(\texttt{"SP8DE\_CARD\_V2"}, \texttt{u8}(c))$ via two-limb RFC 9496 §4.3.4 Elligator-2 (`ristretto255_dleq.hpp:842–932`), ensuring nobody knows the discrete logarithm $\log_G(M_c)$ between any two cards.

**Why Ephemeral `Ristretto255` Remains Ideal for Mental Poker — and Constant-Time Post-Quantum Hardening:** Dealerless Mental Poker mathematically requires *commutative* re-randomizable ElGamal encryption ($E_{k_2}(E_{k_1}(M)) = E_{k_1}(E_{k_2}(M))$) so any player can strip their padlock in any order without a central dealer—a property that lattice (`ML-KEM`) and hash (`WOTS+`) schemes do not possess. Crucially, every poker hand uses **ephemeral per-hand and per-slot keys** that live for roughly `60 seconds` and are zeroized immediately upon settlement, so a future Shor quantum computer executing a *Harvest-Now-Decrypt-Later* (`HNDL`) attack years later cannot steal funds from an already settled hand. To eliminate microarchitectural timing side-channels and client downgrade risks today, hardens `ristretto255_dleq.hpp` with constant-time 4-bit masked-table scalar multiplication (`point_scalarmult_ct`, zero secret-dependent branches or cache indexes) and enforces fail-closed ABI v3 verification inside `paradice_web/public/assets/workers/zk-bls.worker.js` (strictly rejecting missing exports with zero silent prefilter fallback). Meanwhile, every **long-lived** identity, key-exchange transport, vault authorization, and enterprise certificate layer upgrades directly to SP8DE's multi-family post-quantum ratchet in Section 7.4.

### 3.2 Sequential Shuffle (`SPZK_SHUF_V2`), Per-Slot Re-Keying (`C-01`), and Eternal Bluff Privacy
A 6-max hand on `paradice.app` executes through four cryptographic phases:

1. **Pre-Shuffle Schnorr Key Lock (`commitshufpk`) & Sequential Lock-and-Shuffle (`submshuffle` + `SPZK_SHUF_ENV2`):** Before card movement begins, every dealt seat $j$ executes `commitshufpk` (`174-byte` `"SP8DE_COMMITSHUFPK_V2"` digest) submitting $PK_{j,0} = x_{j,0}G$ with a **pre-shuffle `64-byte` Ristretto255 Schnorr Proof-of-Knowledge** (`prove_shufpk_pok_64b`, blocking rogue-key cancellation $PK_{\text{rogue}} = zG - PK_{0,0}$) to lock aggregate $PK_{\text{shuf}} = \sum_j PK_{j,0}$ (`joint_pk_shuf_32b`) on-chain. Each seated player $j$ then applies a quantum-seeded permutation $\pi_j \in S_D$ and fresh blinding scalars $\{r_{j,s}\}_{s=0}^{D-1}$:
   $$C^{(j+1)}_s = \left(C^{(j)}_{1,\pi_j(s)} + r_{j,s}G,\;\; C^{(j)}_{2,\pi_j(s)} + r_{j,s}PK_{\text{shuf}}\right)$$
   wrapped inside the mandatory **`SPZK_SHUF_ENV2`** envelope (`"SPZK_SHUF_ENV2" (14B) || pk_shuf_32b (32B) || LE16(ctx_len) || ctx || raw_SPZK_SHUF_V2`, verified against `joint_pk_shuf_32b` with canonical `49-byte` on-chain `chalshuffle` context) carrying the full-deck **Bayer-Groth / Terelius-Wikström Grand-Product + ElGamal Linear-Map NIZK** (`SPZK_SHUF_V2`, `14 + (11D - 1) * 32 = 18,318 bytes` for $D = 52$, `ristretto255_dleq.hpp:1017–1257`), proving that output ciphertexts are a valid re-encrypted bijection without revealing $\pi_j$. If even one seated player (or the 24/7 house sparring bot) uses genuine randomness, the deck permutation is uniform against $n - 1$ colluding opponents and all validators combined.
2. **Per-Slot Re-Keying (`rekeyslots`, Closure `C-01`):** If every card in a hand shared a single per-player secret key $x_{j,0}$, a player who folded preflop would still have to participate in decrypting the Flop, Turn, and River—or worse, revealing $x_{j,0}$ on disconnect would expose their folded bluff. In `paradice.cpp:5534–5558`, `rekeyslots` transitions every slot $s \in \{0, \dots, D-1\}$ from shuffle key $PK_{j,0} = x_{j,0}G$ ($\sum_j PK_{j,0} = PK_{\text{shuf}}$) to an independent slot public key $PK_{j,s} = x_{j,s}G$ by publishing offset points $W_{j,s} = (x_{j,s} - x_{j,0}) C_{1,s}$ and `dleq_batch_proof_bytes` (`32B` `seat_pk_shuf_32b || 52 x 96B` `SP8DE_DLEQ_V2` = `5,024 bytes` for $D = 52$) proving $\log_G(PK_{j,s} - PK_{j,0}) = \log_{C_{1,s}}(W_{j,s})$ under `72-byte` context `"SP8DE_REKEY_V2" || chain_id (32B) || LE64(self) || LE64(table_id) || LE64(hand_id) || seat || slot` before updating $C_{2,s} \leftarrow C_{2,s} + W_{j,s}$ and recording `slotpks` + `seat_commit_roots`.
3. **Private Dealing (`submdecshare`) & Folded-Hand `IND-CPA` Secrecy (`G-BLUFF`):**
   - To deal hole slot $h$ to seat $j$, every peer $i \ne j$ posts decryption share $D_{i,h} = x_{i,h} C_{1,h}$ with a `96-byte` `SP8DE_DLEQ_V2` proof (`75-byte` `"SP8DE_DECSHARE_V2"` context). Seat $j$ strips its own secret $x_{j,h} C_{1,h}$ locally in client RAM:
     $$M_h = C_{2,h} - \sum_{i \ne j} D_{i,h} - x_{j,h} C_{1,h}$$
   - When seat $j$ folds (`ACT_FOLD`), `paradice.app` requires seat $j$ to release slot scalars $\{x_{j,s}\}$ **only** for undealt board candidates ($s \in U_{\text{undealt}}$). Seat $j$'s hole-card scalars $(x_{j,h_0}, x_{j,h_1})$ are never transmitted on-chain and are zeroized after the hand. Under the Decisional Diffie-Hellman (`DDH`) assumption in Ristretto255, mucked bluffs remain undecryptable forever.
4. **Setup-Free Zero-Knowledge Showdowns (`SP8DE_EVAL_V2`), `75 KB` Browser WASM & `< 2 ms` Native Zig JNI Verifier:**
   At showdown, players either reveal hole shares directly or submit a setup-free **Abe-Ohkubo-Suzuki (`AOS`) 1-of-$m$ Ring Chaum-Pedersen DLEQ** proof (`eval_snark_verifier.hpp:210–417`, magic `"SP8DE_EVAL_V2\0"`, `20 + 32 + 64m` bytes) proving their hidden hole cards achieve exact 7-card equivalence score `1..7462` without revealing which specific suit/pair combination they held (`G-EVAL`). Every client audits the entire hand independently: browsers execute `crypto/paradice_zk/paradice_verifier_full.wasm` (**`74,968 bytes`**, `14` exports, zero WASI imports, `sha256:b2bb51080d8e559a1ac40eb1269a8851bc74f48dc8ce83ab63b924d43cd5c4e1`; `66,234 B` pre-`C-01` APK baseline `sha256:a83b7b48d943a6873b0c4d27fa4870ba55a31743cc3b0d04af91ace5d906102f`), while Android (`examples/sp8de-poker-android/`, **Casino APK `v2.2`** upgrading `versionName = "2.1.0-casino-polished"`) unifies all five provably fair games—Six-Padlock **Poker**, single-zero `0..36` **Roulette**, `2 x 8` (`b0..b7` / `b8..b15`) photonic **Plinko**, live-curve **Quantum Crash**, and `312`-card `H_shoe`-committed **Blackjack 21**—plus an interactive **Proof Lab** across scrollable Matte-Carbon (`#07090D`) and White-Blue (`#F6F9FC`) themes, preserving the startup `74,968 B` WASM SHA-256 pin and dispatching curve arithmetic through Zig-compiled native `libparadice_verifier_jni.so` (`arm64-v8a` and `x86_64` built from `crypto/paradice_zk/paradice_verifier_full.c`) to verify `<HBBI` P-256 certificates, `SPZK_SHUF_V2` shuffles, and `96-byte` `SP8DE_DLEQ_V2` reveals in **`< 2 ms`** on mobile silicon (`< 1 ms` tamper rejection).

### 3.3 Zero-Popup Mobile & Web Play via `authsession` Hardware `PUB_R1_` Keys
Cryptographic fairness means little if playing one 60-second poker hand triggers 15 wallet confirmation popups. Conversely, asking users to deposit funds into an off-chain server wallet reintroduces Mt. Gox / FTX custody risk.

SP8DE resolves this trade-off cleanly at the smart-contract boundary via **`paradice.app::authsession`** paired with hardware **NIST P-256 (`PUB_R1_`)** session keys:

```text
+---------------------------------------------------------------------------------------------------+
| 1-TAP SEAT ENTRY (Once per 2-Hour Session via Greymass Anchor `esr://` Deep-Link / QR)            |
|   Phone generates non-exportable P-256 key in Android Keystore / StrongBox -> `PUB_R1_sess`       |
|   User approves ONE `EEP-7 esr://` bundle: Buy-in SPX escrow + `paradice.app::authsession`        |
+-------------------------------------------------+-------------------------------------------------+
                                                  | 1.0 s Savanna BLS12-381 Finality
                                                  v
+---------------------------------------------------------------------------------------------------+
| SILENT MID-HAND EXECUTION (< 15 ms per Action — ZERO Wallet Popups)                               |
|   `PUB_R1_sess` signs `submshuffle`, `rekeyslots`, `submdecshare`, `playeract` (`bet/call/fold`)  |
|   Verified on-chain via canonical low-S `SIG_R1_` + `eosio::assert_recover_key`                   |
|   CAPABILITY FIREWALL: `PUB_R1_sess` CANNOT call `eosio.token::transfer`, withdraw, or unbond!    |
+---------------------------------------------------------------------------------------------------+
```

1. **Hardware Key Generation:** On Android (`examples/sp8de-poker-android/`) or desktop (`127.0.0.1:7852`), the client generates a non-exportable `secp256r1` (`P-256`) keypair inside hardware `AndroidKeyStore` (StrongBox with TEE fallback) and encodes the compressed `33-byte` public key with Antelope's `4-byte` `RIPEMD-160(pk33 || "R1")` checksum as `PUB_R1_...`.
2. **Single `EEP-7 esr://` Authorization:** The player taps once to open Greymass Anchor (via `esr://` URI, header `0x82` raw-deflate `EEP-7 v2`, zero external `cb.anchor.link` relay servers) and signs an atomic `player@active` bundle binding `player@spade.play` (`eosio::updateauth` + `eosio::linkauth` strictly for the `9` gameplay actions on `paradice.app`), invoking `paradice.app::authsession` (`55 bytes` packed: `player`, `table_id`, `seat_index`, `session_pubkey`, `ttl_sec` in `1..7,200 s`), and escrowing the table buy-in (`memo: "buyin:<table_id>:<seat_index>"`).
3. **Sub-`15 ms` Silent Signing with Strict Scope Isolation:** Throughout the session, every shuffle, `rekeyslots` batch proof, decryption share, and bet is signed silently by the hardware Keystore (`player@spade.play` outer transaction digest plus `217-byte` inner `"SP8DE_PARADICE_STATE_V1"` digest converted to canonical low-$S$ `65-byte` compact `SIG_R1_`) and verified by `paradice.cpp` via `eosio::assert_recover_key` against `sessions`. Because `spade.play` and `session_pubkey` hold **zero** `eosio.token::transfer`, `leaveptable`, LP withdrawal, vault admin, or `@active` account permission—even total compromise of the phone UI cannot transfer a single `0.0001 SPX` off the table. Players can revoke an active session key in `1.0 s` via `revokesess` (`17 bytes` packed), expired rows are pruned via `expiressess` (`12 bytes`), and 24/7 on-chain sparring bots (`sp8de_bot_runner`, C++20) keep `1v1` Heads-Up and `3-max` tables playable at any hour.

---

## 4. Decentralized Entropy Market Evolution, Vendor Unlinkability (`G-UNLINK`) & Modular *Paradice* Suite

A single one-size-fits-all randomness pool cannot serve both anonymous global high-stakes liquidity and sovereign private home games. Requiring a `100,000.0000 SPX` slashable generator bond to host a weekend poker club or indie arcade table prices out small creators; conversely, letting a public high-stakes table draw from an unbonded, unvetted USB key invites operator self-dealing. SP8DE resolves this market bifurcation natively in `code/EOS-smart-contracts/sp8de_game_sdk/include/sp8de_game_sdk/entropy_pool_policy.hpp` through four per-table **`EntropyPoolMode`** policies (`createtable`, `approvedev`, `revokedev`).

### 4.1 Market Evolution: High-Reputation Public Pools (`Mode 0`) vs. Sovereign Private Circles (`Modes 1, 2, 3`)

1. **Why Public High-Stakes Liquidity Converges on High-Reputation Public Pools (`EntropyPoolMode = 0 — PUBLIC_REPUTATION_POOL`):**
   Strangers competing for substantial `SPX` pots or underwriting public LP vaults do not know one another socially and cannot inspect a table creator's physical room. Consequently, public tables converge on **`EntropyPoolMode = 0`**, which restricts entropy draws at the consensus layer strictly to bonded `qrandom.para` generators satisfying **`min_staked_spx >= 100,000.0000 SPX`** (`1,000,000,000` atomic units), non-quarantined status, and continuous sliding-window NIST SP 800-90B / SP 800-22 effective health **`quality_eff_bps >= 9500`** (`95.00%+`). Because `qrandom.para::generators` is append-only (zero unregister action to launder quarantine history) and epoch payouts weight accepted throughput by `quality_eff_bps`, operators accumulate a verifiable multi-epoch empirical track record backed by **100% Victim-First** slashable collateral.
2. **Why Private Clubs, Home Games & Indie Creators Choose Sovereign Device Pools (`Modes 1, 2, 3`):**
   Private poker circles, community clubs, and independent game studios built with **`SP8DE Studio v0.8.0`** (`sp8de-agent-0.8.0.vsix` + unified `/studio/` 3-mode *Player & Node*, *Game Builder & Manager*, and *CLI & Audit Lab* workspace with interactive **Course Episodes 1–7**), the unified **`sp8de` CLI (`v2.2.0`)** (`sp8de game scaffold`, `sp8de game audit`), or the open-source `sp8de-create-game` skill already possess physical `QCicada` sticks (`:7852` enclaves) and want direct hardware sovereignty without locking `100,000.0000 SPX` per table or trusting external strangers:
   - **`EntropyPoolMode = 1` (`OWN_DEVICES_ONLY` — Reusable Across Tables):** The table host binds `1..16` compressed `33-byte` `PUB_R1_` `:7852` enclave keys they control and **reuses those exact same hardware devices across any number of concurrent tables** without re-bonding `100,000.0000 SPX` per table.
   - **`EntropyPoolMode = 2` (`FRIENDS_AND_FAMILY_QUORUM` — $k$-of-$m$ Approved Circle):** The host approves $1 \le m \le 16$ circle device keys belonging to themselves, friends, or club members with threshold quorum $1 \le k \le m$ (`min_quorum_k`). Each round mixes $k$ distinct circle contributions via XOR / *La Fortuna* domain separation, so no subset of $k - 1$ participants can predict or bias the draw.
   - **`EntropyPoolMode = 3` (`HYBRID_PUBLIC_XOR_FRIENDS`):** Combines a `32-byte` draw $N_{\text{public\_rep}}$ from the bonded `Mode 0` public pool with a `32-byte` draw $N_{\text{friends}}$ from the table's private circle under the `84-byte` domain-separated preimage:
     $$N_{\text{hybrid}} = \operatorname{SHA256}\!\Big(\texttt{"SP8DE\_HYBRID\_POOL\_V1"}\;(20\text{ B}) \;\parallel\; N_{\text{public\_rep},32\text{B}} \;\parallel\; N_{\text{friends},32\text{B}}\Big)$$
     Output remains computationally indistinguishable from uniform even if **100% of public generators** *or* **100% of private circle hosts** collude simultaneously.

### 4.2 Chip-Vendor Unlinkability (`G-UNLINK`): Defeating Supply-Chain Targeting

A subtle hardware supply-chain question arises whenever physical QRNG sticks are purchased from a commercial manufacturer: *if the silicon vendor (`Crypta Labs` / factory CA / distributor) recorded every factory `device_serial`, every OTP-sealed chip public key $PK_{\text{chip}}$, and every retail shipping address during manufacturing, could a compromised vendor deanonymize a private club's on-chain table or selectively trigger a firmware/silicon bias on that table?*

SP8DE eliminates this attack vector via a two-layer key-separation and salted-commitment architecture formalized as security game **`G-UNLINK`** in Companion Yellow Paper §3.5:
1. **Local Host Enclave Separation (`127.0.0.1:7852`):** In Sovereign `Modes 1, 2, 3`, private table draws authenticate under a locally generated host enclave key $PK_{\text{enclave}} \leftarrow \operatorname{KeyGen}(\text{P-256})$ stored in mode-`0600` `enclave_p256.pem` (`key_persisted == true`), while raw `QCicada` photonic bytes are mixed with host enclave randomness purely inside the local loopback boundary. Neither $PK_{\text{chip}}$, `<HBBI` `device_serial`, nor any `0x51` stick signature is ever posted to private table state or transmitted to the factory CA—provided the owner never discloses $(PK_{\text{enclave}}, \text{device\_serial})$ out-of-band to the vendor.
2. **`82-Byte` (`82 B`) Salted Circle Allowlist Commitments (`SP8DE_POOL_DEV_V1`):** Rather than listing circle members' `PUB_R1_` keys in plaintext on-chain, `Mode 2` and `Mode 3` tables commit each approved enclave $i \in \{1, \dots, m\}$ using a per-table `32-byte` random `table_salt` ($\text{salt}_T$):
   $$C_i = \operatorname{SHA256}\!\Big(\underbrace{\texttt{"SP8DE\_POOL\_DEV\_V1"}}_{17\text{ B}} \;\parallel\; \underbrace{\text{salt}_T}_{32\text{ B}} \;\parallel\; \underbrace{PK_{\text{enclave}, i}}_{33\text{ B}}\Big) \quad (17 + 32 + 33 = 82\text{ B preimage})$$
   Under the Random Oracle / PRF property of `SHA-256`, $\operatorname{Adv}^{\text{G-UNLINK}}_{\mathcal{A}_{\text{vendor}}}(\lambda) \le \operatorname{negl}(\lambda)$: external observers and the chip manufacturer cannot link private circle members across tables, map retail serial numbers to table IDs, or bias outcomes so long as at least one participating enclave/generator in a $(k, m)$ or `Mode 3` Hybrid draw contributes fresh min-entropy.

### 4.3 Modular Provably Fair *Paradice* Suite (`spade.roul`, `spade.arcade`, `spade.bj21`) & Quarter-Kelly Solvency

![Figure 3 — The Paradice Smart Contract Suite & Segregated Quarter-Kelly Vaults](assets/fig_v23_03_paradice_contract_suite.svg)

Beyond Six-Padlock Mental Poker and Spin & Go on `paradice.app`, SP8DE packages its rejection sampler (`sp8de_game_sdk/rejection_sampler.hpp`), `EntropyPoolMode` policy engine, `@spade.play` session verifier, and vault guard (`kelly_vault_guard.hpp`) into three standalone `wasm32-freestanding` C++17 contracts (`0` WASI imports, `0` `float`/`double` instructions):

| Contract & Account | Game Mechanics & Domain Separation | Zero-Bias & Fairness Invariant |
| :--- | :--- | :--- |
| **`sp8de_roulette`** (`spade.roul` — **Paradice Roulette**) | Single-zero `0..36` ($M = 37$) European / French wheel (`"SP8DE_ROULETTE_V1"`); **2-step sequential post-bet beacon** (`placespin` + `settlespin`, `submitted_at > placed_at`, earliest unconsumed `randpool` entry) over multi-bet vectors `(bet_type, mask_u64, stake_units)` signed via `@spade.play` (`SP8DE_PLAY_ACT_V1`, **La Partage** returning `50%` on `0` -> **`1.35%` house edge**) | Exact `u32` rejection limit $\lfloor 2^{32}/37 \rfloor \times 37 =$ **`4,294,967,289`** (`0` modulo bias; `0 bps` post-bet beacon cherry-picking) |
| **`sp8de_arcade`** (`spade.arcade` — **Paradice Plinko & Crash**) | **Quantum Plinko (`8`, `12`, `16` rows):** **2-step sequential post-bet beacon** (`placeplinko` + `settleplinko`) extracting 16 conditioned `QCicada` photonic bits (`b_0..b_15`: `0 = L`, `1 = R`) into `9,900 bps` (`99.00%` RTP) binomial schedules. **Quantum Crash:** **252-bit Ristretto255 Feldman $(t, n)$ VSS (`SP8DE_CRASH_VSS_V2` `50 B` commit)** mapped via `128-bit` inverse CDF (`99.00%` RTP) with non-overlapping `[betting_close_at, flight_end_at, reveal_deadline]` phases, elapsed-curve `cashout`, and slashable `host_bond_spx` | Bit-exact photonic path replay (`b_0..b_15`) and prime-order `SP8DE_CRASH_VSS_V2` non-abortable seed (`revealcrash` == `recovcrash`); `0` server-side bust manipulation |
| **`sp8de_blackjack`** (`spade.bj21` — **Paradice Blackjack 21**) | Committed 6-deck (`312`-card) *La Fortuna* Fisher-Yates blackjack (`commitshoe` + `activateshoe`); full hit / stand / double / split / `3:2` natural-21 + `2:1` (`3x` gross) insurance settlement even on player bust against dealer natural `21` | Commits **9-level (`512`-leaf) binary Merkle shoe (`SP8DE_BJ_CARD_V1` `59 B` card leaf + `SP8DE_BJ_CSALT_V1` `59 B` salt)** verified synchronously on every `supplycards` deal, blocks `withdrawlp` while any shoe is unrevealed, and verifies full `shoe_312b` at `revealshoe` |

**Multi-Outcome Quarter-Kelly Solvency Lock:** Before drawing or revealing entropy on any multi-bet round (such as scanning all `37` Roulette pockets $\omega \in \{0, \dots, 36\}$ simultaneously), `kelly_vault_guard.hpp` computes exact worst-case net vault liability across the entire outcome space $\Omega$ and locks it atomically in `128-bit` arithmetic (`kelly_bps = 2500` Quarter-Kelly default):

$$\max_{\omega \in \Omega} \operatorname{Liability}(\omega) \le \left\lfloor \frac{V_{\text{avail}} \cdot \text{kelly\_bps}}{10000} \right\rfloor$$

guaranteeing `sum_wagered == sum_paid + sum_rake + vault_delta` (`0` integer rounding leaks and `100%` pre-escrowed solvency verified across **`250,000+` differential/property fuzz rounds** in `security/contract_audit/arcade_property_fuzzer.py` and `arcade_differential_fuzzer_tests.cpp`, plus Foundry EVM fuzzing in `contracts_eth/test/Sp8deProtocolFuzz.t.sol` across all **12 WASM32 + 5 EVM contracts**).

---

## 5. Savanna `1.0 s` BLS12-381 Finality & Bridge-Free Multi-Chain Settlement

![Figure 3 — 3-Key Non-Loss Custody, Savanna 1.0s Finality & Bridge-Free Settlement](assets/fig_03_savanna_multichain_custody.svg)

Legacy EOSIO DPoS required ~180 seconds (~360 blocks) of pipelined two-thirds producer handoffs to reach Last Irreversible Block (`LIB`) finality—too slow for interactive card streets or cross-chain intent settlement. SP8DE runs **Antelope Spring `1.0.3` Savanna** consensus (`p0_daemon/bls_savanna_qc.py`, `cpp/libsp8de_bls`).

### 5.1 `0.5 s` Blocks and `1.0 s` Two-Chain BLS12-381 Quorum Certificates (`C-04`)
Active finalizers register `48-byte` compressed $\mathbb{G}_1$ public keys ($PK^{\text{BLS}}_i \in \mathbb{G}_1$) verified against rogue-key cancellation via Proof-of-Possession under IETF RFC 9380 domain separation tag `"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"`. Every `0.5 s` (`500 ms`), finalizers sign block finality digests in $\mathbb{G}_2$ (`SAVANNA_QC_DST = "EOSIO_SAVANNA_QC_V1"`). When signers $S$ accumulate voting weight $\sum_{i \in S} w_i \ge \lfloor \frac{2}{3} W_{\text{total}} \rfloor + 1$, their signatures aggregate algebraically into a single $\mathbb{G}_2$ point $\sigma_{\text{agg}} = \sum_{i \in S} \sigma_i$.

Block $B_h$ achieves deterministic **2-Chain Irreversible Finality** at block $B_{h+2}$ (**`1.0 second`**) when:
1. `QC_1` in $B_{h+1}$ certifies $B_h$ (`qc1_block_id`) with $\ge \frac{2}{3} + 1$ weight;
2. `QC_2` in $B_{h+2}$ certifies $B_{h+1}$ (`qc2_round == qc1_round + 1`) while enforcing explicit parent-chain continuity **`parent_block_id == qc1_block_id`** bound directly to Spring native `finality_data_t` (`p0_daemon/ship_ws_client.py:569–582` and `contracts_eth/Sp8deQuantumSmartAccount.sol:1185–1270`, closure `C-04`).

Reversing a finalized `1.0 s` block is mathematically impossible unless $\ge \frac{1}{3}$ of total finalizer stake commits cryptographically provable double-signing (`G-FINAL`). Linking `supranational/blst @ 80e8ff50` in `cpp/libsp8de_bls` verifies aggregate Quorum Certificates in **`6.7 ms`** (`294.7x` faster than Python `py_ecc`).

### 5.2 Bridge-Free Ethereum Prague Smart Accounts (`EIP-2537` + `EIP-7951`)
Cross-chain bridges have lost billions of dollars because they pool user funds inside multisig escrow contracts (`wrapped BTC` / `wrapped ETH`). SP8DE holds **zero omnibus bridge TVL**. Instead, SP8DE acts as a `1.0 s` policy co-signer (`spade.guard` / `agentguard.wasm`, `code/EOS-smart-contracts/agentguard/`) for sovereign accounts living natively on external Layer-1 chains.

On Ethereum Prague (`contracts_eth/Sp8deQuantumSmartAccount.sol`, `solc 0.8.24`), each user or AI agent owns an isolated **`ERC-4337 v0.7`** smart account (`PackedUserOperation`). Before executing any transaction (`executeIntent`, `executeIntentWithSavannaMerkleQc`, or `validateUserOp`), `Sp8deQuantumSmartAccount.sol` verifies **both** locks on-chain using native EVM precompiles:
- **Lock 1 — Hardware Enclave P-256 (`EIP-7951`, precompile `0x0100`):** Verifies a canonical low-$S$ (`s <= P256_HALF_N`) NIST P-256 signature from the user's local enclave over `"SP8DE_EVM_INTENT_V1"`.
- **Lock 2 — Savanna `BLS12-381` Quorum Certificate (`EIP-2537`, precompiles `0x000b..0x0011`):** Aggregates committee $\mathbb{G}_1$ keys via `0x000b` (`G1ADD`), checks prime-order subgroup membership via `0x000c` (`G1MSM`), hashes the domain-separated intent to $\mathbb{G}_2$ on-chain via RFC 9380 `expand_message_xmd` + `0x0005` (`MODEXP`) + `0x0011` (`MAP_FP2_TO_G2`) + `0x000d` (`G2ADD`), and verifies the **`288-byte`** Mode B proof (`32B` `signerBitmap || 256B` `aggSigG2`) or Mode C 2-chain `action_mroot` Merkle proof via `0x000f` (`PAIRING`):
  $$e(\text{PK}_{\text{agg}},\; H_{\mathbb{G}_2}(m)) \cdot e(-G_1,\; \sigma_{\text{agg}}) = 1_{\mathbb{G}_T}$$
- **On-Chain Guardrails & `30-Day` Cold Escape:** Both `spade.guard` and `Sp8deQuantumSmartAccount.sol` unconditionally block `setApprovalForAll` (`0xa22cb465`), cap `approve` (`0x095ea7b3`), `increaseAllowance` (`0x39509351`), and `Permit2` (`0x87517c45`) strictly at `maxTxAllowance`, enforce `1.0 s` `pauseagent` emergency freeze, and guarantee an unconditional **`30-day` (`LIVENESS_ESCAPE_DELAY`)** cold guardian L1 recovery hatch (`triggerColdEscape` -> `7-day` multi-token `claimColdEscape` window) so funds remain 100% recoverable even if SP8DE halted permanently.

### 5.3 Bridge-Free Bitcoin & Litecoin Taproot (`BIP-327 MuSig2` + `FROST` + `0 bps` Adaptor Swaps)
Bitcoin and Litecoin lack BLS12-381 precompiles, so SP8DE maps dual-root custody onto native **`BIP-341` Pay-to-Taproot (`P2TR`, `bc1p...` / `ltc1p...`)** outputs coordinated by `spade.l1g` / `spade.frost` (`code/EOS-smart-contracts/l1guardian/`):
- **Key-Path (`2-of-2` `MuSig2` + `t`-of-`n` `FROST`):** Combines the user's enclave key $P_{\text{enclave}}$ with SP8DE's bonded `RFC 9591` `FROST` guardian group key $P_{\text{frost}}$ (`MIN_GUARDIAN_BOND_SPX = 50,000.0000 SPX`) using **two-nonce `BIP-327` `MuSig2` ($\nu = 2$, $R = R_1 + b R_2$)**, provably defeating Drijvers et al. concurrent `ROS` forgery attacks. Guardians co-sign a `TapSighash` (`authutxoint`) **only** after `spade.guard` finalizes `evintentok` under a `1.0 s` Savanna QC.
- **Script-Path Cold Escape (`4,320` BTC / `17,280` LTC Blocks):** Tweaks the Taproot output key $Q = P_{\text{agg}} + H_{\text{TapTweak}}(x(P_{\text{agg}}) \parallel m_{\text{CSV}})G$ with a script leaf `<4320 OP_CHECKSEQUENCEVERIFY OP_DROP <P_cold_owner> OP_CHECKSIG>` (~30 days). Guardian unbonding requires **`35 days` (`UNBOND_COOLDOWN_SEC = 3,024,000 s`)**—strictly longer than the 30-day `OP_CSV` timelock—and any unauthorized guardian partial share or Schnorr signature is slashable directly on SP8DE via pure-C++17 `verify_bip340_schnorr_cpp` (`slashguard`, `slashshare`, `slashvault`).
- **`0 bps` Cross-Chain Atomic Swaps (`spade.htlc`, `code/EOS-smart-contracts/sp8de_htlc/`):** Peer-to-peer `SPX` <-> BTC/LTC/ETH swaps settle via SHA-256 hashlocks (`claimhtlc`) or `33-byte` Schnorr adaptor points ($t \cdot G == T$ in `claimadaptor`) with immutable **`PROTOCOL_FEE_BPS == 0`** (`0%` protocol rake, `>= 3,600 s` cross-chain expiry delta).

---

## 6. Three-Key Non-Loss Custody Architecture (`G-CUSTODY`)

Bitcoiners understand that a single key used simultaneously for cold storage and hot automated signing either gets stolen by malware or lost during setup. SP8DE enforces **Zero-Key-Visibility** (`onboarding/secret_firewall.py`) and partitions every participant's authority across three isolated cryptographic shields:

| Custody Shield | Key Type & Storage | Permitted Authority | Recovery / Loss Protection |
| :--- | :--- | :--- | :--- |
| **1. Cold `@owner`** | Greymass Anchor / Ledger (`PUB_R1_`/`PUB_K1_`) or offline 24-word BIP-39 vault | Account recovery (`eosio::updateauth`), `7d` enclave rotation, `30d` L1 cold escape | `RIPEMD-160` checksum gate + mandatory 3-word quiz (`#3, #12, #21`) or `AES-256-GCM` `.enc.json` export prior to account creation |
| **2. Hot `@active` / Session** | Mode-`0600` `enclave_p256.pem` (`127.0.0.1:7852`) or Android Keystore `PUB_R1_` | Node batch signing (`submitbatch`), policy intents, or scoped `authsession` gameplay | `O_CREAT \| O_EXCL` persistence gate (`key_persisted == true`); rotatable in `1.0 s` by `@owner` or `24h` `rekeygen` |
| **3. `QCicada` Silicon** | Factory OTP-sealed NIST P-256 key inside USB stick | Signs `0x51` raw quantum frames **only** (`entropy_liveness_only`) | Non-exportable hardware key; holds `0` token-spend or account authority |

Two engineering details eliminate silent key-loss traps during onboarding:
1. **Bit-Exact Bijective Quantum BIP-39 (`G-CUSTODY`):** When a user generates a cold `@owner` seed from `256` physical `QCicada` bits, SP8DE maps `256 bits + 8-bit SHA-256 checksum` onto the standard 2,048-word BIP-39 vocabulary, derives $S_{64} = \operatorname{PBKDF2-HMAC-SHA512}(\text{mnemonic}, \texttt{"mnemonic"}, 2048)$, and computes NIST P-256 `@owner` via `HKDF-SHA256` (`"SP8DE_BIP39_OWNER_R1_V1"`, info `"sp8de/v2/cold-owner-p256-r1"`) and `BIP-86` Taproot (`m/86'/0'/0'/0/0`) with bit-for-bit parity across Python and browser TypeScript.
2. **Progressive Sandbox-to-Vault Onboarding:** Newcomers can test SP8DE in 60 seconds using a persisted `:7852` enclave key and testnet faucet drip (`5,000.0000 SPX`), then upgrade `@owner` to cold Greymass Anchor via an unsigned `EEP-7 esr://` QR link without recreating their 12-character Antelope account. Four-layer `SecretFirewall` inspection blocks WIFs (`5H/5J/5K`), `PVT_R1_`/`PVT_K1_`, `PW5` passwords, PEM blocks, raw 64-hex keys, and BIP-39 phrases before any log, CLI, or AI prompt egress.

---

## 7. Exact Integer Tokenomics (`SPAX` & `QRC`), Victim-First Slashing & Governance

![Figure 5 — Oracle-Free SPAX & QRC Dual-Token Architecture](assets/fig_v23_05_dual_token_flywheel.svg)

Every consensus calculation across SP8DE's C++17 WASM contracts executes in deterministic `int64_t` and `128-bit` integer units (`1.0000` token = `10,000` units; `cpp_static_analyzer` blocks `float`/`double` instructions at compile/audit time). To avoid ticker collisions with the S&P 500 equity index (`$SPX`) and unrelated meme tokens while reflecting each asset's exact ledger role, SP8DE's canonical dual-token symbols are **`SPAX`** (recoverable network land, slashable security bonds, LP capital & governance) and **`QRC`** (**Quantum Randomness Credits** — strictly **Credits**, never "Coins", backing `quant.random` / `qrandom.para` **prepaid non-transferable utility credits** with **stable utility pricing**). *(Engineering Parity Note: legacy compiled C++17 headers and M8 frozen contracts store symbol constants `SPX` and `QRNG`—such as `8,888,888,888.0000 SPX`, `100,000.0000 SPX`, `50,000.0000 SPX`, and `5.0000 QRNG`—which map `1:1` to `SPAX` and `QRC` at the symbol cutover with zero unit or supply change.)*

### 7.1 `SPAX` (`8,888,888,888.0000` Fixed Cap, legacy `SPX`) and Zero-Mint `1:1` Migration (`spade.migr`)
`SPX` is the capital, resource-staking (`RAM/CPU/NET`), collateral-bonding, and governance token of SP8DE with a hard genesis ceiling of **`8,888,888,888.0000 SPX`** (`88,888,888,880,000` integer units):
- **Zero-`issue` Merkle Escrow (`code/EOS-smart-contracts/spxmigrate/`):** Holders of legacy Ethereum ERC-20 SPX (`0x05aAaA829Afa407D83315cDED1d45EB16025910c`, snapshot block `#26387083`) claim native `SPX` `1:1` (`units_4dec = floor(wei / 10^14)`) via domain-separated `52-byte` Keccak-256 Merkle proofs and low-$S$ `EIP-191` signatures. `spade.migr` holds **zero `eosio.token::issue` authority**; `<= 7,888,888,888.0000 SPX` sits pre-funded in escrow (`1,000,000,000.0000 SPX` team/ecosystem reserve excluded from snapshot), conserving `claimed_supply + balance(spade.migr) == S_merkle` to `0.0001 SPX`.
- **Structural Collateral Sinks:** Active network participation locks `SPX` across `100,000.0000 SPX` per `QCicada` generator (`qrandom.para`), `>= 50,000.0000 SPX` per Taproot `FROST` guardian (`35d` unbond), `50,000.0000 SPX` per governance proposer (`72h` unstake cooldown), segregated Quarter-Kelly LP vaults (`dice.lp`, `spin.lp`, `rake.lp`, `odds.amm`), and `>= 15%` subordinated Creator First-Loss bonds in Open-Badge AI Bot Vaults (`80 / 20` High-Water-Mark split with negative-EV Anti-Throw fade caps).

### 7.2 `QRC` (*Quantum Randomness Credits*, legacy `QRNG`), Prepaid Utility Credits & `40 / 30 / 20 / 10` Conservation
To decouple dApp engineering costs from token market volatility without external USD price feeds (`oracle_mode = INTERNAL_SCHEDULE`, `authorized_oracles = {}`), `quant.random` and `qrandom.para` price randomness strictly in account-bound **prepaid non-transferable utility credits** with **stable utility pricing** (`DEFAULT_UTILITY_PRICE_UNITS = 50,000` = `5.0000 QRNG` baseline, bounded within `[0.0100, 1000.0000 QRNG]` with `<= 15%` step adjustment around `target_pool_depth = 2,048`). The `credits` table (`qrandom_paradice.hpp:613–629`) intentionally implements **zero transfer action**, and live `buycred` / `debit_credits_and_accrue_fee` burn-on-use accounting debits `balance_credits` atomically as draws execute (`qrandom_paradice.cpp:1367–1400`, closure `C-05`).

At epoch settlement (`qrandom_paradice.cpp:2095–2200`), demand-backed fee pool $P$ (`epoch_fee_pool_units`) splits in exact `128-bit` arithmetic under **Mechanism C** (`gen_share_bps = 4000`, `val_share_bps = 3000`, `treasury_share_bps = 2000`, `burn_share_bps = 1000`, `mech_c_burn_bps = 5000`):

```text
Demand Fee Pool P (100.00% = 10,000 bps, exact 0.0001 QRNG integer units)
  ├── 40.00% (4,000 bps) -> Active QCicada Generators (pro-rata by accepted_in_epoch_i * quality_eff_bps_i)
  ├── 30.00% (3,000 bps) -> Savanna Validators (pro-rata by blocks_in_epoch_v; + bounded R4 base <= R5 1.008M/day cap)
  ├── 10.00% (1,000 bps) -> Direct Immediate Burn (hard-capped <= MAX_BURN_SHARE_BPS = 1,000 bps)
  └── 20.00% (2,000 bps) -> Gross Treasury (absorbs integer rounding dust so sum == P exactly)
         ├── 50% of Gross Treasury (= 10.00% of P) -> Retired via `quant.token::retire` (Mechanism C)
         └── 50% of Gross Treasury (= 10.00% of P) -> Net Protocol Operations (`spade.treas`)
  -------------------------------------------------------------------------------------------------------
  NET EFFECTIVE SPLIT: 40% Generators | 30% Validators | 20% Total Retired | 10% Net Operations
```

### 7.3 100% Victim-First Slashing and Dual-Track Governance (`spade.gov`)
On most proof-of-stake protocols, when a participant stalls or submits a fraudulent proof, the protocol burns or confiscates their bond while the harmed counterparty absorbs the loss. Across `paradice.app` (`paradice.cpp:830–1135`) and `spade.l1g`, SP8DE enforces **100% Victim-First Restitution**:
1. Provable counterparty harm $R_{\text{victim}} = \min(B_{\text{bond}}, L_{\text{victim}})$ is paid **first** (`100%` priority) directly to the stalled table's honest players or harmed vault owner.
2. Only the remaining excess $E = B_{\text{bond}} - R_{\text{victim}}$ splits **`50%` Paradice Jackpot (`paradice.app`) / Protocol Treasury (`spade.l1g`) · `30%` Permanent `SPX` Burn · `20%` Permissionless Challenger Bounty** (`out_burn + out_bounty + out_jackpot == E`).

Protocol upgrades follow **Dual-Track Governance** (`code/EOS-smart-contracts/spadegov/`):
- **Stake + Hardware-Bond Referendums (`spade.gov`):** Voter weight sums `govstakes` + non-quarantined `qrandom.para::generators` SPX bond + `govproxies` (`DEFAULT_MIN_PROPOSER_UNITS = 50,000.0000 SPX`). Standard/treasury/CA proposals require **`5%` (`500 bps`) quorum and `60%` (`6000 bps`) `YES/(YES+NO)`**; constitutional proposals require **`10%` (`1000 bps`) quorum and `66.67%` (`6667 bps`) `YES`**. Voting locks stake until `voting_ends_at` plus a **`72-hour` (`259,200 s`)** unbonding cooldown to prevent flash-loan or multi-account vote hopping (`G-GOV`).
- **Timelocked Multisig Execution (`eosio.msig`):** Active contracts run under `eosio.prods@active` multisig (`15-minute` / `900 s` timelock during active testnet iteration `[SC-CRIT-08]`, raised to **`48 hours` (`172,800 s`, `MIN_ADMIN_TIMELOCK_SEC`)** at public launch freeze and mainnet `15/21` producer cutover), giving every participant a 48-hour withdrawal period prior to any WASM binary upgrade taking effect.

### 7.4 Post-Quantum Cryptography, Continuous QRNG `2..5` Key Ratchet (`SP8DE_QRATCHET_V1`) & `spade.cert` (`v2.4` / Shipped)

![Figure 6 — Post-Quantum Key Ratchet & spade.cert Corporate PKI, ML-KEM-1024/X-Wing & Spacetime Notary](assets/fig_v23_06_spade_cert_enterprise_pki.svg)

Classical elliptic curves (`secp256k1`, `NIST P-256`, `X25519`) paired with simple XOR mixing are insufficient for long-lived cryptographic identities and encrypted transports in the post-quantum era: a cryptanalytically relevant quantum computer running Shor's algorithm breaks classical discrete logarithms in polynomial time, while trusting any *single* new lattice algorithm alone introduces monoculture risk if cryptanalysts later find a structural shortcut in module lattices.

**SP8DE (`v2.4`)** solves both threats at the protocol root by combining **three mathematically independent cryptographic families**—hardware `NIST P-256` silicon, **NIST FIPS 203 / 204** module lattices (`ML-KEM-768/1024`, `X-Wing`, `ML-DSA-65/87`), and **pure-`SHA-256` `WOTS+`** (which requires *zero* lattice assumptions and *zero* elliptic-curve assumptions)—inside a continuously rotating **`2..5`-slot QRNG-seeded key ring (`SP8DE_QRATCHET_V1`)** enforced natively on-chain by standalone Antelope WASM32 contract **`spade.cert`** (`13th` Antelope contract / `18th` audited contract, `63,710 B`, `0` WASI imports, `0` floats).

#### 7.4.1 Cleanroom C++20 Post-Quantum Suite (`cpp/libsp8de_pqc`) & Measured Native Speed
Every primitive in `cpp/libsp8de_pqc` (`include/sp8de_pqc.h`) is cleanroom freestanding C++20 with zero external cryptographic dependencies (`ASan` + `UBSan` verified, zeroized secret buffers via `SecureBuffer`), exposed across Python (`infra/cyber_sdk/native_pqc.py`, `pqc_ratchet_ring.py`), CLI (`sp8de` `v2.3.0`), and WASM32 (`code/EOS-smart-contracts/spade_cert/include/spade_cert/pqc_wasm_verify.hpp`):

| Primitive & Standard | Cryptographic Family | Security Level | Key / Proof Sizes (`B`) | Measured C++20 Latency | Role in SP8DE `v2.4` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`ML-KEM-768`** (NIST FIPS 203) | Module-LWE Lattice ($k=3$) | NIST Level 3 | `ek=1,184` · `dk=2,400` · `ct=1,088` · `ss=32` | `0.165 ms` KeyGen · `0.341 ms` Enc+Dec | Standard post-quantum seed & channel KEM |
| **`ML-KEM-1024`** (NIST FIPS 203) | Module-LWE Lattice ($k=4$) | **CNSA 2.0 Level 5** | `ek=1,568` · `dk=3,168` · `ct=1,568` · `ss=32` | `0.489 ms` Encaps+Decaps | High-assurance enterprise & treasury KEM |
| **`X-Wing`** (`X25519 + ML-KEM-768`) | Hybrid ECC + Module-LWE | Classical + Level 3 | `pk=1,216` · `sk=32` · `ct=1,120` · `ss=32` | `3.935 ms` Encaps+Decaps | Hybrid HNDL-proof transport (`SHA3-256` combiner with label `\.//^\`) |
| **`ML-DSA-65`** (NIST FIPS 204) | Module-LWE / SIS Lattice | NIST Level 3 | `pk=1,952` · `sk=4,032` · `sig=3,309` | `1.463 ms` Sign · `0.351 ms` Verify | Fast post-quantum account & CA signatures (`ctx = "spade.cert:v1"`) |
| **`ML-DSA-87`** (NIST FIPS 204) | Module-LWE / SIS Lattice | **CNSA 2.0 Level 5** | `pk=2,592` · `sk=4,896` · `sig=4,627` | `1.921 ms` Sign · `0.574 ms` Verify | CNSA 2.0 vault, treasury & corporate Root CA signatures |
| **`WOTS+`** (`w=16, n=32, len=67`) | **Pure `SHA-256` Hash** | **Zero Lattice / Zero ECC** | `pk=32` · `sig=2,144` (`67 x 32 B`) | `0.333 ms` Verify | One-time hash-only failsafe surviving total ECC + lattice collapse |

#### 7.4.2 Continuous QRNG-Seeded `2..5` Rolling Multi-Family Key Ring (`SP8DE_QRATCHET_V1`)
Instead of guarding a high-value account, AI agent policy, or corporate CA with one static key pair for years, `SP8DE_QRATCHET_V1` maintains **`n ∈ [2, 5]` active key slots** simultaneously across **`>= 2` distinct cryptographic families**, rotating the entire ring automatically using live photonic `QCicada` entropy:

```text
+---------------------------------------------------------------------------------------------------+
| CONTINUOUS QRNG-SEEDED 2..5 ROLLING MULTI-FAMILY KEY RING (`SP8DE_QRATCHET_V1` on `spade.cert`)   |
|   Live Photonic Seeds:  Q_mix = q_1 XOR q_2 XOR ... XOR q_m   (k >= 2 independent QCicada chips)  |
|   Ratchet KDF (FIPS 202 SHAKE-256):                                                               |
|     CK_{e+1} || seed_0 .. seed_{n-1} = SHAKE256("SP8DE_QRATCHET_V1" || CK_e || Q_mix || ...)      |
+-------------------------------------------------+-------------------------------------------------+
                                                  | Commits 2..5 slots into ONE 32B Merkle Root
                                                  v
+---------------------------------------------------------------------------------------------------+
| ON-CHAIN `spade.cert::keyrings` STATE (`32 B` `ring_merkle_root`, `62 B` Slot Leaf, `83 B` Node)  |
|   Standard Account (2-of-3, Level 3):   [Slot 0: P-256] + [Slot 1: ML-DSA-65] + [Slot 2: WOTS+]   |
|   Enterprise Vault (3-of-5, Level 5):   [P-256] + [2x ML-DSA-87] + [2x WOTS+ One-Time Leaves]     |
|   Dual Auto-Rotation Trigger:  Every `5` actions OR `300 s` (bounds: 1..1,000 acts / 60..86,400s) |
|   Anti-Reuse & Kill-Switch:    Monotonic `wots_next_index` burn + `1.0 s` `emergfreeze`           |
+---------------------------------------------------------------------------------------------------+
```

1. **Multi-Family Quorum Enforcement (`spade.cert::verifyring` & `rotatering`):** Every authorized action or epoch rollover requires at least `threshold_k ∈ [2, n]` valid slot proofs whose `62-byte` `"SP8DE_QRING_SLOT_V1"` leaves verify against the on-chain `32-byte` sorted-pair `"SP8DE_QRING_NODE_V1"` (`83 B`) `ring_merkle_root`, AND whose verified keys span **`>= 2` distinct cryptographic families** (`FAMILY_P256 = 1`, `FAMILY_MLDSA = 2`, `FAMILY_WOTS_HASH = 4`). Even if an attacker broke *both* elliptic curves and module lattices simultaneously, forging a ring that mandates `WOTS+` requires inverting `SHA-256`.
2. **Post-Compromise Forward Secrecy via `k >= 2` QRNG XOR Ratcheting:** Every **`5` actions OR `300 s`** (configurable `max_epoch_uses ∈ [1, 1000]`, `max_epoch_age_sec ∈ [60, 86,400]`), the ring signs the `133-byte` `"SP8DE_QRING_ROTATE_V1"` transition digest bound to fresh `qrandom.para` beacon entropy (`next_qrng_challenge != last_qrng_challenge`) and advances `epoch -> epoch + 1`. Because each new epoch derives fresh slot keys by mixing the prior chain key $CK_e$ with $k \ge 2$ independent photonic `QCicada` XOR shares $Q_{\text{mix}}$ through `SHAKE-256`, compromising an old epoch reveals nothing about future keys once a single honest `QCicada` chip contributes to the next rotation.
3. **Strict Monotonic `WOTS+` One-Time Burn & `1.0 s` `emergfreeze`:** Because Winternitz one-time signatures must never sign two distinct digests with the same leaf, `spade.cert` tracks `wots_next_index` strictly monotonically on-chain—any attempt to reuse a burned leaf index reverts unconditionally. If an operator detects host compromise, `spade.cert::emergfreeze` freezes the keyring globally inside one **`1.0 s`** Savanna finality window.

#### 7.4.3 Standalone `spade.cert` Corporate PKI, `1.0 s` Revocation & Spacetime Notary (`63,710 B` WASM32)
In addition to the `2..5`-slot PQ key ratchet (`initring`, `rotatering`, `verifyring`, `emergfreeze`), **`spade.cert`** (`code/EOS-smart-contracts/spade_cert/`, `12` actions, `6` tables: `config`, `keyrings`, `corpcas`, `certbatches`, `workloads`, `notarylog`) ships the complete on-chain Enterprise PKI, Certificate Transparency (`CT`), and Spacetime Notary state machine isomorphic to `qrandom.para`:

| Existing SP8DE Primitive *(Implemented in Repo)* | Hardware / Agent Role | Shipped `spade.cert` On-Chain Contract Action (`spade_cert.wasm`, `63,710 B`) |
| :--- | :--- | :--- |
| **`<HBBI` `72B` Cert + Low-$S$ P-256 / `ML-DSA`** (`infra/devreg/hsm_signer.py`) | Verifies Root CA signature over `(hw_maj, hw_min, serial_u32, pubkey_64b)` | **`regcorpca`:** Binds an enterprise namespace (`corp.acme`) and slashable **`>= 100,000.0000 SPAX`** assurance bond to its Level 3 / CNSA 2.0 Root CA |
| **`SP8DE_HWBATCH_LEAF_V1:` Depth-32 Merkle Tree** (`two_tier_registry.py`) | Enrolls up to $2^{32}$ factory OTP `QCicada` sticks in one `32B` root (`pubhwbatch`) | **`pubcertbatch`:** Issues up to **4.29 billion** IoT sensor, EV, mTLS pod, or employee passkey certs per `32B` root ($O(\log N)$ proof) |
| **`SP8DE_ENCLAVE_VOUCHER_V1` (`142B`)** (`qrandom.para`) | Delegates signing from `stick_xy_64b` to host `enclave_xy_64b` bound to `chain_id` | **`bindworkload`:** Binds Kubernetes enclaves, smart contracts, or corporate AI agents to `spade.guard` policy hashes |
| **Quarantine Automaton & `pauseagent`** (`qrandom.para`, `spade.guard`) | Quarantines drifted chips (`< 8,000 bps`) or freezes rogue agents in `1.0 s` | **`quarantine` / `emergfreeze`:** Eliminates multi-hour OCSP/CRL soft-fail blind spots; browsers (`74,968 B` WASM) & EVM (`EIP-2537`) reject revoked certs in `1.0 s` |
| **`ML-KEM-1024` / `X-Wing` $k \ge 2$ Seed Mixer** (`cpp/libsp8de_pqc`, `pqc_iot_seed.py`) | Delivers XOR-blinded photonic shares across $\ge 2$ certified `QCicada` sticks | **`initring` / `rotatering` / `verifyring`:** Enforces continuous `2..5`-slot PQ key rotation (`ML-DSA-65/87 + WOTS+ + P-256`) with zero single-chip visibility |
| **`SP8DE_SPACETIME_STAMP_V1` Notary** (`spacetime_stamp.py`) | Bounds artifacts inside `[t_beacon, t_finality]` via quantum beacon $Q_t$ + Savanna QC | **`notarize` & `slashca`:** Un-backdatable CI/CD, SBOM & C2PA notarization plus **100% Victim-First Restitution** (`min(bond, victim_loss)`, excess split `50%` Treasury / `30%` Burn / `20%` Reporter in `128-bit`) |

Critically, `spade.cert` introduces **zero third token**: enterprises stake recoverable **`SPAX`** (`SPX`) once for deterministic `RAM/CPU/NET` + CA assurance collateral and consume `quant.random` / `qrandom.para` **prepaid non-transferable utility credits** (`QRC`) with **stable utility pricing** across millions of daily certificate and key-ring rotations, routing `40%` of demand fees continuously to active `QCicada` hardware custodians. Operators and developers interact with `spade.cert` without touching private keys through the Strict-CSP **`/pqc` & `/cert` web console** in `paradice_web` (offline SVG QR `esr://` transactions + live browser `WOTS+` and 1-bit tamper verification) and **`sp8de` CLI `v2.4.0`** (`./sp8de pqc selftest`, `./sp8de pqc ring-init`, `./sp8de pqc ring-rotate`, `./sp8de pqc ring-verify`, `./sp8de cert ca-esr`, `./sp8de cert quarantine-esr --freeze`).

---

## 8. Honest Security Perimeter & Pre-Mainnet Closure Status (`C-01`..`C-07`)

Engineering credibility requires stating clearly what is verified in code today versus what operational and external audit gates remain before unrestricted mainnet capital deployment:

| Gate | Scope | Testnet / Repository Status (December 2026) |
| :--- | :--- | :--- |
| **`C-01`** | Per-slot `rekeyslots` `96B` Chaum-Pedersen `DLEQ` (`SP8DE_REKEY_V2`) & showdown proofs | **Closed in Code & Host/WASM Verified** (`paradice.cpp:4608`, `74,968 B` `14`-export WASM) |
| **`C-02`** | Per-batch hardware P-256 sigs + `24h` (`86,400 s`) `rekeygen` cooldown (`genkeyrots`) | **Closed in Code & Host/WASM Verified** (`qrandom_paradice.hpp:790`, `qrandom_paradice.cpp:947`) |
| **`C-03`** | Multi-host geographic `QCicada` hardware diversity (`>= 3` independent operators) | **Multi-Host Testnet Rollout Active** (`sp8de-savanna-testnet-01` + `quantra`; `>= 3` operators required pre-mainnet) |
| **`C-04`** | Savanna 2-chain QC parent linkage (`parent_block_id == qc1_block_id` on Spring `finality_data_t`) | **Closed in Code & Foundry/CTest Verified** (`ship_ws_client.py:569`, `Sp8deQuantumSmartAccount.sol`) |
| **`C-05`** | Zero-bias Spin & Go `REJECT_LIMIT_U32 = 4,294,000,000` (`2.85x`) + live `buycred` burn-on-use | **Closed in Code & Host/WASM Verified** (`paradice.cpp:3334`, `qrandom_paradice.cpp:1367`) |
| **`C-06`** | Multi-operator `15/21` `eosio.prods@active` + `48h` (`172,800 s`) `eosio.msig` freeze | **`15-min` (`900 s`) Testnet `eosio.msig` Active; `48h` (`172,800 s`) Required at Launch Freeze / Mainnet** |
| **`C-07`** | Independent External Third-Party Cryptographic & Smart-Contract Security Audit | **`OPEN — NOT YET COMPLETED` (Pre-Mainnet Hard Blocker):** Internal static analyzer (`0` blocking across 13 WASM32 + 5 EVM = 18 audited contracts, including `spade.cert`), `ASan+UBSan` cleanroom C++20 PQC suites (`ML-KEM-768/1024`, `X-Wing`, `ML-DSA-65/87`, `WOTS+`, `SP8DE_QRATCHET_V1`), `250,000+` differential/property fuzz rounds, and Foundry EVM fuzz suites pass, **but independent external third-party security audit is `OPEN — NOT YET COMPLETED` and mandatory prior to mainnet launch** |

---

## 9. 3-Minute Live Verification Walkthrough

Do not trust prose claims. Any engineer with `curl`, `python3`, `sha256sum`, or the offline-installable **`sp8de` CLI (`v2.4.0`, upgrading `v2.2.0`/`v2.3.0`)** (`pip install --no-build-isolation --no-deps -e .`, zero mandatory third-party PyPI runtime dependencies, `SecretFirewall` exit-code-`2` credential rejection) can inspect deterministic Savanna `1.0 s` finality, `producer_api_plugin` isolation, PQC `SP8DE_QRATCHET_V1` epoch ratchets, source-to-paper constant parity, `250,000+` differential contract fuzzing, and the client Ristretto255 WASM verifier in under three minutes (zero private keys, zero pipe-to-shell scripts):

### Minute 1 — Verify Host Readiness, Live `1.0 s` Savanna Finality & Post-Quantum Key Ratchet (`SP8DE_QRATCHET_V1`)
Run the read-only `sp8de doctor` host audit (preserving FTDI/USB `COM6` detection while skipping `BTHENUM` virtual serial ports), run a local `2..5`-slot post-quantum key-ring rotation demo (`ML-DSA-65/87 + WOTS+ + P-256`) and `X-Wing` / `ML-KEM-1024` KEM check, query the public Savanna testnet RPC (`chain_id == 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`), confirm `head_block_num - last_irreversible_block_num <= 4` (`1.0 s` 2-chain BLS12-381 finality), and verify `eosio::producer_api_plugin` returns HTTP `404`:

```bash
./sp8de version --json
./sp8de doctor --json
./sp8de pqc selftest --json
./sp8de pqc ring-init --account alice1111111 --slots 3 --threshold 2 --json
./sp8de pqc ring-rotate --account alice1111111 --slots 5 --threshold 3 --tier cnsa2 --json
curl -sS https://rpc.testnet.sp8de.com/v1/chain/get_info | python3 -m json.tool
python3 agent_skills/scripts/sp8de_deploy_verify.py \
  --role observer \
  --rpc-url https://rpc.testnet.sp8de.com \
  --json
```

### Minute 2 — Verify Zero Constant Drift, 13-Contract WASM SHA-256 (`spade.cert` Included), `250,000+` Fuzzers & Security Gates Locally
From a clean clone of the repository, verify that every byte size (`62B`/`72B`/`82B`/`83B`/`84B`/`133B`/`142B`/`183B`/`288B`), `REJECT_LIMIT = 4,294,000,000` (and Roulette `4,294,967,289`), `86,400 s` cooldown, `4000/3000/2000/1000` bps split, domain tag, print-ready PDF manifest digest, and `74,968 B` Ristretto255 WASM digest (`paradice.wasm` `910,596 B`, `qrandom_paradice.wasm` `222,288 B`, `spade_cert.wasm` `63,710 B`, `sp8de_roulette.wasm` `68,930 B`, `sp8de_arcade.wasm` `101,826 B`, `sp8de_blackjack.wasm` `114,193 B`) matches C++17 and Solidity source with zero security findings:

```bash
sha256sum crypto/paradice_zk/paradice_verifier_full.wasm
./sp8de contracts fuzz --target arcade --iterations 250000 --json
./sp8de game audit --self-test --json
python3 scripts/verify_paper_constants.py
python3 security/audits/gate_scanner.py --paradice-prod --json
python3 -m security.contract_audit.cpp_static_analyzer --root . --profile paradice --json
```

### Minute 3 — Inspect Live `QCicada` Hardware, `/pqc` Console, Studio `v0.8.0`, or Casino APK `v2.2`
Query live registered `QCicada` generators on `qrandom.para`, active tables on `paradice.app`, and PQ key rings on `spade.cert`, open the Strict-CSP **`/pqc` & `/cert` console** to verify browser `WOTS+` signatures and unsigned `esr://` ring-rotation QR links, launch unified **`SP8DE Studio v0.8.0`** (`./sp8de studio serve --host 127.0.0.1 --port 8088` for Episodes 1–7 & the **CLI & Audit Lab**), or open the **Proof Lab** tab in the 5-game **Android Casino APK `v2.2`** (`examples/sp8de-poker-android/`) to run `< 2 ms` native Zig JNI + `74,968 B` WASM verification over `<HBBI` P-256 hardware signatures and `96-byte` `SP8DE_DLEQ_V2` card reveals:

```bash
curl -sS https://rpc.testnet.sp8de.com/v1/chain/get_table_rows \
  -H "Content-Type: application/json" \
  -d '{"code":"qrandom.para","scope":"qrandom.para","table":"generators","json":true,"limit":10}' \
  | python3 -m json.tool

curl -sS https://rpc.testnet.sp8de.com/v1/chain/get_table_rows \
  -H "Content-Type: application/json" \
  -d '{"code":"paradice.app","scope":"paradice.app","table":"pokertables","json":true,"limit":5}' \
  | python3 -m json.tool
```

---

### Legal & Technical Perimeter Notice
SP8DE is open-source cryptographic protocol software released under the Apache-2.0 license. This white paper is an engineering specification and does not constitute financial, legal, or investment advice, nor an offer of any security or regulated instrument. Native **`SPAX`** *(legacy symbol `SPX`)* and **`QRC`** (**Quantum Randomness Credits**, *legacy symbol `QRNG`*) are network utility tokens used for Staked Compute (`RAM/CPU/NET`), slashable hardware/guardian bonds, and protocol governance; `quant.random` and `qrandom.para` balances operate strictly as account-bound **prepaid non-transferable utility credits** with **stable utility pricing**.
