# SP8DE: A Peer-to-Peer Photonic Entropy, Post-Quantum Key Ratchet, and Policy-Gated Execution System

*Physical Randomness, Multi-Family Key Lifecycle, Bridge-Free Settlement, and Dealerless Verification on Antelope Spring 1.0.3 Savanna*

**Document ID:** `SP8DE-WP-v5.3` · Architectural White Paper (English Edition)
**Network Baseline:** `chain_id: 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9` · Public Savanna Testnet (`*.testnet.sp8de.com`) · Apache-2.0 Open Source
**Companion Specifications:** [Flagship Engineering White Paper (`SP8DE_White_Paper_Human.md`)](SP8DE_White_Paper_Human.md) · [Volume II: Technical Yellow Paper (`SP8DE_Technical_Yellow_Paper_v5.md`)](SP8DE_Technical_Yellow_Paper_v5.md) · [Volume III: Autonomous Agents & Schema (`SP8DE_Bots_and_Agents_Paper_v5.3.md`)](SP8DE_Bots_and_Agents_Paper_v5.3.md) · [Volume IV: 18-Contract Security Audit Dossier (`SP8DE_Smart_Contract_Audit_Dossier_v2.2.md`)](SP8DE_Smart_Contract_Audit_Dossier_v2.2.md)

---

## Abstract

![Plate 1 — Deterministic clockwork fractures; a Born-rule photonic beam-splitter does not.](assets/plate_v53_01_born_prism_carbon.webp)

A cryptographic key is nothing more than a secret random number, and every signature nonce, lattice error vector, one-time hash leaf, certificate root, and blinded state transition inherits the exact entropy and lifecycle of the randomness that produced it. Existing digital infrastructure fails at this root: software pseudo-random generators expand deterministic state that passes statistical suites while remaining completely predictable to the seed holder; long-lived keys resting on a single classical curve or a single lattice assumption expose recorded traffic to retroactive quantum recovery or monoculture failure; and autonomous software agents or cross-chain bridges entrusted with raw private keys turn one memory compromise into irreversible loss.

We propose **SP8DE**, a peer-to-peer execution layer on **Antelope Spring `1.0.3` Savanna** (`0.5 s` blocks, `1.0 s` two-chain `BLS12-381` finality, `$0` marginal per-action gas via staked `4,SPAX` compute and `4,QRC` **prepaid non-transferable utility credits** with **stable utility pricing**). Sealed `QCicada` optical shot-noise modules feed **La Fortuna** (`qrandom.para`) with non-abortable multi-source entropy; `SP8DE_QRATCHET_V1` and `spade.cert` continuously re-seed multi-family post-quantum key rings (`P-256`, `ML-DSA-65/87`, pure-`SHA-256` `WOTS+`, `ML-KEM-1024`/`X-Wing`) with `1.0 s` revocation; `spade.guard`, `spade.l1g`, and `spade.htlc` co-sign native Ethereum and Bitcoin vaults without custodial bridges; and dealerless real-stakes games (*Paradice*) subject the entire entropy and `@spade.play` key-isolation stack to continuous public verification.

| Protocol Layer | Reference Implementation | Enforced Cryptographic Invariant |
| :--- | :--- | :--- |
| **Consensus & Finality** | Antelope Spring `1.0.3` Savanna (`0.5 s` blocks, 2-chain `BLS12-381` QC `C-04`) | `1.0 s` irreversible finality; `$0` marginal per-action gas via staked `4,SPAX` compute |
| **Photonic Entropy & *La Fortuna*** | `QCicada` OTP P-256 silicon + 4-gate C++20 `libsp8de_nist` + `qrandom.para` | `< 8,000 bps` auto-quarantine; `G-UNLINK` vendor privacy; `0` modulo bias ($L_M = \lfloor 2^{32}/M \rfloor \cdot M$) |
| **Post-Quantum Key Ratchet** | `cpp/libsp8de_pqc` (`ML-KEM-768/1024`, `X-Wing`, `ML-DSA-65/87`, `WOTS+`) + `spade.cert` (`63,710 B`) | `2..5` multi-family slots (`>= 2` families), `k >= 2` QRNG `SHAKE-256` ratchet (`5` acts / `300 s`), `wots_next_index` burn, `1.0 s` `emergfreeze` |
| **Enterprise PKI & Notary** | `spade_cert.wasm` (`regcorpca`, `pubcertbatch`, `quarantine`, `notarize`, `slashca`) | $2^{32}$ certs per `32 B` Merkle root; `SP8DE_SPACETIME_STAMP_V1`; `100%` Victim-First CA slashing |
| **Multi-Chain Policy Firewall** | `spade.guard` (`48,548 B`), `Sp8deQuantumSmartAccount.sol`, `spade.l1g`, `spade.htlc` | Zero bridge custody; `1.0 s` `pauseagent`; `30-day` EVM & `4,320`-block BTC cold escape; `0 bps` swaps |
| **Incentives & Governance** | `4,SPAX` (`8,888,888,888.0000` cap, `spade.migr`) + `4,QRC` (*Quantum Randomness Credits*) + `spade.gov` | Zero-mint `1:1` migration; `40/30/20/10` credit waterfall; `15/21` `eosio.msig` (`>= 48h`) + `72h` vote lock |
| **Live Adversarial Proof** | `paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21` + `74,968 B` WASM & `< 2 ms` Zig JNI | Constant-time `Ristretto255` dealing; `< 15 ms` `@spade.play` isolation; `__uint128_t` Quarter-Kelly solvency |
| **Verification & Audit Gate** | `13` C++17 WASM32 + `5` Solidity Prague EVM contracts (`500,000+` fuzz rounds) | `0` float instructions, `0` WASI imports; external audit gate **`C-07: OPEN — NOT YET COMPLETED`** |

---

## 1. Introduction: Keys Are Randomness

![Plate 2 — Three fractured trust models resolved into one 1.0 s Savanna core with three-key custody.](assets/plate_v53_02_savanna_core_carbon.webp)

### 1.1 The Root Flaw in Contemporary Cryptographic Systems

Public-key cryptography replaced trusted couriers with mathematical trapdoors, yet left the generation and custody of secret material resting on fragile assumptions. Every digital signature, key encapsulation, zero-knowledge blinding factor, and threshold share reduces to picking an unpredictable integer and preventing unauthorized parties from reading or reusing it. Today, three structural failures converge on that single point of origin:

1. **Deterministic Software Entropy and Single-Key Oracles:** Operating-system pseudo-random number generators (`PRNGs`) are deterministic state machines. As a matter of elementary cryptography, `AES-256-CTR(key, counter)` and `ChaCha20` pass every statistical test in NIST SP 800-90B and SP 800-22 with uniform p-values while remaining `100%` predictable to anyone holding the `32-byte` seed. Replacing a local `PRNG` with a single-operator Verifiable Random Function (`ECVRF`) proves only consistency with a static public key; an operator holding the secret key in memory can precompute outcomes prior to sequencing or withhold unfavorable callbacks.
2. **Static Keys Under Harvest-Now-Decrypt-Later (`HNDL`) and Monoculture Risk:** Long-lived identities, corporate X.509 certificates, and treasury keys anchored to static classical curves (`secp256k1`, `NIST P-256`, `X25519`) expose ciphertext and public keys recorded today to retroactive recovery under Shor's algorithm. Conversely, migrating an entire protocol to a single post-quantum module-lattice family (`ML-DSA` or `ML-KEM` alone) creates a single-assumption monoculture: a structural lattice reduction breakthrough would compromise every participant simultaneously. Keys cannot remain static single-family secrets held for years; they must become short-lived, multi-family quorums continuously re-seeded by fresh physical entropy.
3. **Raw Private Keys in Autonomous Software and Omnibus Bridges:** Automated agents and bots increasingly execute transactions across multiple blockchains. Handing raw private keys (`WIF`, `PEM`, or BIP-39 mnemonics) to an autonomous process—or pooling user assets inside omnibus cross-chain bridge contracts—ensures that a single prompt injection, memory disclosure, or coordinator compromise drains the entire balance.

What is needed is a peer-to-peer cryptographic execution system in which entropy originates in attested physical quantum processes across independent operators, keys ratchet forward across mathematically orthogonal post-quantum families every few actions, external Layer-1 assets settle natively under zero-key-visibility policy proofs rather than custodial bridges, and real-value adversarial applications continuously test every invariant in public.

### 1.2 Sub-Second Consensus Without Gas Auctions (`Savanna`, `C-04`)

Streaming `256`-word hardware entropy batches, rotating post-quantum key rings every `5` actions, propagating certificate revocations globally in `1.0 s`, and executing sequential multi-party card protocols cannot operate on `12-second` gas-auction chains where each zero-knowledge proof costs tens of dollars and requires manual wallet confirmations. SP8DE executes on a dedicated **Antelope Spring `1.0.3` Savanna** Layer-1:

- **`0.5 s` Blocks and `1.0 s` Two-Chain `BLS12-381` Finality (`C-04`):** Validator finalizers register `48-byte` $\mathbb{G}_1$ public keys under RFC 9380 Proof-of-Possession (`"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"`) and sign `0.5 s` block digests in $\mathbb{G}_2$ (`"EOSIO_SAVANNA_QC_V1"`). Once $\ge \lfloor \frac{2}{3} W_{\text{total}} \rfloor + 1$ stake weight aggregates into $\sigma_{\text{agg}} \in \mathbb{G}_2$, block $B_h$ reaches deterministic irreversibility at $B_{h+2}$ (`1.0 s`) via two-chain Quorum Certificates (`QC_1`, `QC_2`) enforcing explicit parent linkage **`parent_block_id == qc1_block_id`** on native `finality_data_t` (verified in `6.7 ms` via `cpp/libsp8de_bls`).
- **`$0` Marginal Gas via Recoverable Staked Compute (`4,SPAX`):** Participants stake `4,SPAX` to reserve deterministic `RAM`, `CPU`, and `NET` quotas. Bandwidth regenerates continuously rather than burning volatile gas on each proof or ratchet step, while capital remains `100%` recoverable upon unstaking.

### 1.3 Three-Key Non-Loss Custody (`G-CUSTODY`)

Using one private key simultaneously for cold recovery and high-frequency execution guarantees either operational paralysis or key theft. SP8DE enforces **Zero-Key-Visibility** (`SecretFirewall` rejecting `5H/5J/5K` WIFs, `PVT_R1_`/`PVT_K1_`, `PW5`, PEM headers, raw 64-hex secrets, and BIP-39 seeds before logs or prompts) and partitions every account across three isolated authorities:

1. **Cold `@owner` Recovery Authority:** Offline **Greymass Anchor**, Ledger, or bijective 24-word quantum BIP-39 vault (`RIPEMD-160` checksum gate + mandatory 3-word verification quiz or `AES-256-GCM` `.enc.json` backup before account creation), holding exclusive `eosio::updateauth` recovery and `30-day` external Layer-1 escape rights.
2. **Hot Persisted `@active` and Capability-Scoped `@spade.play`:** Mode-`0600` host enclave keys (`127.0.0.1:7852`, `O_CREAT | O_EXCL` persistence check) for node operations, paired with hardware-backed `AndroidKeyStore` / StrongBox `PUB_R1_` session keys (`authsession` bound to `player@spade.play`, `TTL <= 7,200 s`, `< 15 ms` silent signing, **zero** `eosio.token::transfer` or withdrawal authority).
3. **Non-Exportable `QCicada` OTP Silicon (`entropy_liveness_only`):** Factory-fused NIST P-256 hardware scalar inside the USB module wired solely to sign `0x51` raw quantum frames, possessing **zero** account or token-spend permission. Hardware records bind append-only to the 12-character Antelope account name rather than a static key, allowing `1.0 s` `updateauth` key rotation without erasing device audit history.

---

## 2. Physical Photonic Entropy and *La Fortuna* (`qrandom.para`)

![Plate 3 — Cutaway of QCicada silicon: four NIST gates and five independent streams mixed into one La Fortuna draw.](assets/plate_v53_03_photonic_fortuna_carbon.webp)

![Figure 1 — Photonic Entropy & La Fortuna Selection Pipeline](assets/fig_v23_02_la_fortuna_engine.svg)

### 2.1 Five-Step Physical-to-Chain Selection Pipeline

Every key-ratchet seed, threshold beacon, card permutation, and integer draw in SP8DE originates in **La Fortuna** (`qrandom.para`). Its end-to-end execution follows five steps that require no trust in a single operator:

1. **Independent Optical Shot-Noise Streams:** Operators connect physical `QCicada` USB modules whose continuous-wave emitter and photodiode sample discrete photon arrivals governed by Born's rule ($P(i) = |\langle \phi_i | \psi \rangle|^2$). An internal OTP-sealed chip signs raw frames inside silicon, and on-chain health gates quarantine any degraded device automatically.
2. **Per-Consumer Sovereign Pool Policy (`EntropyPoolMode 0..3`):** Public contracts draw from bonded public generators staking `>= 100,000.0000 SPAX` each (**Mode 0**). Private deployments can bind their own `:7852` sticks (**Mode 1**), a salted $k$-of-$m$ circle (**Mode 2**, hiding retail serial numbers even from the silicon manufacturer), or XOR the public pool with a private circle (**Mode 3**) so a single honest source guarantees unpredictability.
3. **Five-Stream Mixing and Non-Abortable Backup Shares:** Within a `0.5 s` block, **La Fortuna** combines five unconsumed quantum readings across distinct streams—or reconstructs a silent generator's pre-committed Feldman share in `< 2 ms` so no operator can abort an unfavorable outcome.
4. **Contextual Domain Binding:** The mixed quantum digest is hashed with the current block number, block prefix, caller account, microsecond timestamp, and explicit ASCII domain tag (`"SP8DE_QRATCHET_V1"`, `"SP8DE_ROULETTE_V1"`, `"SP8DE_SPIN_REJ_V1"`, `"SP8DE_DECK_V1"`), preventing cross-table or cross-epoch replay.
5. **Exact Rejection Cutoff (`Zero Modulo Bias`):** Because $2^{32} = 4,294,967,296$ is not divisible by arbitrary moduli $M$, naive `u % M` reduction over-weights low residues. **La Fortuna** discards values $\ge L_M = \lfloor 2^{32}/M \rfloor \cdot M$ (`4,294,967,289` for $M = 37$ Roulette; `4,294,000,000` for $M = 10^6$ Spin) and re-draws via deterministic `SHA256-CTR`, giving every outcome identical probability.

### 2.2 Silicon Enrollment (`reggenhw2`), 4-Gate NIST Screening, and Sovereign Pools (`G-UNLINK`)

Because statistical tests verify output distribution rather than physical origin, `qrandom.para` enforces four on-chain controls:

- **Zero-Secret Hardware Enrollment (`reggenhw2`) and `24h` Cooldown (`C-02`):** Registering a public generator locks **`100,000.0000 SPAX`** and verifies: (i) a `72 B` little-endian `<HBBI` hardware certificate (`hw_major >= 1`) under `138 B` domain preimage `"SP8DE_HBBI_CERT_V2"` or a `100 B` factory `Batch-A` Merkle leaf (`"SP8DE_HWBATCH_LEAF_V1:"`), (ii) a live stick-signed `32 B` `0x51` quantum frame recorded permanently in `usedqc51` against replay, (iii) a `142 B` DevReg voucher (`"SP8DE_ENCLAVE_VOUCHER_V1"`), and (iv) a `183 B` host enclave binding (`"SP8DE_QRNG_ENCLAVE_BIND_V1"`). Host enclave rotation via `rekeygen` (`101 B` `"SP8DE_REKEYGEN_V1"`) enforces a mandatory `24-hour` (`86,400 s`, `MIN_REKEYGEN_COOLDOWN_SEC`) cooldown in `genkeyrots`.
- **Four-Gate Inline Health Automaton (`libsp8de_nist`, `63.6×` C++20 Speedup):** Every `256`-word `submitbatch` (`"SP8DE_QCICADA_SUBMISSION_V1"`) checks canonical low-$S$ `SIG_R1_` signatures, strictly monotonic `seq_num` + `16,384`-digest ring buffer + $2^{20}$-bit Bloom filter, inline NIST SP 800-90B (`RCT`, `APT`, min-entropy $H_\infty \ge 0.75\text{ bits/bit}$), and sliding 15-test SP 800-22 windows. Any generator below `< 8,000 bps` enters immediate quarantine (`quality_eff_bps = 0`); resuming service requires `3` consecutive epochs `>= 9,000 bps`, backed by a `7,056,000`-word (~7-day) local disk reserve with zero `/dev/urandom` fallback.
- **Byte-Exact *La Fortuna* Draw, Feldman VSS Beacons, and Rejection Sampling:** Immediate single-block draws (`qrandom.para::draw5`) pop five unconsumed `uint16` words $r_0 \dots r_4$, accumulate their `SHA-256` digests modulo $2^{256}$ into $H_{\text{quantum}}$, and hash the `56-byte` preimage:

$$N_{\text{win}} = \operatorname{SHA256}\!\Big(\operatorname{LE32}(B_{\text{num}}) \parallel \operatorname{LE32}(B_{\text{prefix}}) \parallel \operatorname{LE64}(A_{\text{payer}}) \parallel \operatorname{LE64}(T_{\mu\text{s}}) \parallel H_{\text{quantum}}\Big)$$

  High-value beacons (`committicket` $\to$ `drawbeacon` under `"SP8DE_QRNG_BEACON_V2"`) pre-commit Ristretto255 scalars $C_0 = a_0 \cdot G$ (`146 B` `"SP8DE_TICKET_HW_V3"`) with `ChaCha20-Poly1305` encrypted $(t, n)$ Feldman VSS shares; if any device stalls before `reveal_deadline`, $t$ guardians invoke `recovticket` to reconstruct the exact $a_0$ via Lagrange interpolation in $\mathbb{Z}_\ell$ (`< 2 ms`) and slash the defaulter's bond. Downstream mapping enforces $L_M = \lfloor 2^{32}/M \rfloor \cdot M$.
- **Four Sovereign Pool Modes (`EntropyPoolMode = 0..3`) and Vendor Unlinkability (`G-UNLINK`):** Consumers select `Mode 0` (`PUBLIC_REPUTATION_POOL`, `>= 100,000 SPAX`, `>= 9,500 bps`), `Mode 1` (`OWN_DEVICES_ONLY`, `1..16` reusable `:7852` enclaves with `0` extra table bond), `Mode 2` (`FRIENDS_AND_FAMILY_QUORUM`, `82 B` salted commitments $C_i = \operatorname{SHA256}(\texttt{"SP8DE\_POOL\_DEV\_V1"} \parallel \text{salt}_{T,32\text{B}} \parallel PK_{\text{enclave},33\text{B}})$ so even the silicon vendor cannot link factory serials to private tables under `G-UNLINK`), or `Mode 3` (`HYBRID_PUBLIC_XOR_FRIENDS`, `84 B` `"SP8DE_HYBRID_POOL_V1"` mixing `32 B` public + `32 B` private circle draws).

### 2.3 Physical USB Wiretap and Silicon Decapping Bounds

If an adversary physically probes a `QCicada` USB device to extract its hardware scalar $d_{\text{hw}}$ or passively taps raw random numbers (`RN`) on the USB `D+`/`D-` lines:

- **Bounded Decapping Blast Radius:** $d_{\text{hw}}$ is fused in non-exportable OTP silicon (`CKA_EXTRACTABLE = False`) with no read-out opcode. Even under destructive laboratory decapping, `entropy_liveness_only` ensures $d_{\text{hw}}$ holds zero `@owner`, `@active`, or `transfer` rights and cannot predict past or future optical shot noise ($d_{\text{hw}}$ is an authentication key, not a PRNG seed).
- **Wiretap Isolation Across Protocol Paths:**

| Attack Vector | Local USB Tap Sees `RN`? | Net Security Impact | Enforced Cryptographic Bound |
| :--- | :--- | :--- | :--- |
| **1. Public Draws (`draw5` / `drawbeacon`)** | Yes (`1` stick) | **`0`-bit advantage** if $\ge 1$ peer stick is untampered | Mixes `5` generators (`draw5`) or $k \ge t$ beacons (`Mode 0..3`); one honest remote stick preserves uniform `256-bit` output. |
| **2. Selective Unplugging / Abort** | Yes | **Non-abortable & slashed** | `C_0 = a_0 * G` + Feldman VSS shares lock before bets bind (`G-TICKET`); `recovticket` reconstructs $a_0$ in `< 2 ms` and slashes `100,000.0000 SPAX`. |
| **3. Six-Padlock Mental Poker (`paradice.app`)** | Yes (`1` seat) | **`0`-bit leak on honest seats** | Sequential 52-card `Ristretto255` re-encryption (`SPZK_SHUF_V2`) hides deck order and folded hole cards (`G-BLUFF`) against $n - 1$ colluders. |
| **4. Host Batch Cherry-Picking** | Yes (host root) | **Bounded; closed pre-mainnet (`C-02`, `C-03`)** | Multi-stream mixing blocks single-host bias; `C-02` (per-batch `0x51` sigs) and `C-03` ($\ge 3$ geographic operators) close host frame substitution. |
| **5. Local Key / Ratchet Seeding** | Yes (USB bus) | **`0`-bit leak without OS kernel breach** | `HKDF-SHA256` BIP-39 and `SHAKE-256` `SP8DE_QRATCHET_V1` mix `QCicada` bytes with host OS CSPRNG / enclave state and $k \ge 2$ streams. |

---

## 3. Post-Quantum Multi-Family Key Ratchets (`SP8DE_QRATCHET_V1`) and `spade.cert` PKI

![Plate 4 — SP8DE_QRATCHET_V1: a rolling ring of three independent key families; one quarantined node is shown in red.](assets/plate_v53_04_pqc_ratchet_carbon.webp)

![Figure 2 — Post-Quantum Key Ratchet & spade.cert Corporate PKI, ML-KEM-1024/X-Wing & Spacetime Notary](assets/fig_v23_06_spade_cert_enterprise_pki.svg)

### 3.1 Eliminating Cryptographic Monoculture (`cpp/libsp8de_pqc`)

A static key pair exposes every historical signature and key exchange if its underlying hardness assumption falls. Pivoting from elliptic curves to a single lattice primitive merely trades Shor's algorithm risk for lattice monoculture risk. SP8DE implements a zero-dependency, freestanding cleanroom C++20 post-quantum library (`cpp/libsp8de_pqc`, `ASan+UBSan` verified) spanning three mathematically independent hardness families:

1. **Module-Lattice & Hybrid Key Encapsulation:** **NIST FIPS 203 `ML-KEM-768`** (`ek=1,184 B, ct=1,088 B`, `0.341 ms` Enc+Dec), CNSA 2.0 Level 5 **`ML-KEM-1024`** (`ek=1,568 B, ct=1,568 B`, `0.489 ms` Enc+Dec), and **`X-Wing` Hybrid KEM** (`X25519 + ML-KEM-768`, `pk=1,216 B, ct=1,120 B`, `SHA3-256` combiner with label `\.//^\`, `3.935 ms`), ensuring `HNDL` confidentiality holds if either X25519 or Module-LWE remains hard.
2. **Module-Lattice Signatures:** **NIST FIPS 204 `ML-DSA-65`** (Level 3: `pk=1,952 B, sig=3,309 B`, `0.351 ms` verify) and **`ML-DSA-87`** (CNSA 2.0 Level 5: `pk=2,592 B, sig=4,627 B`, `0.574 ms` verify) bound to explicit domain context `ctx = "spade.cert:v1"`.
3. **Zero-Lattice, Zero-Curve Hash Signatures (`WOTS+`):** Pure-`SHA-256` Winternitz One-Time Signatures (`w = 16, n = 32, len = 67`, `pk=32 B, sig=2,144 B`, `0.333 ms` verify), whose security rests solely on `SHA-256` preimage and second-preimage resistance—surviving even a simultaneous collapse of elliptic curves and algebraic lattices.

### 3.2 Continuous Photonic Key-Ring Ratcheting (`SP8DE_QRATCHET_V1`)

Standalone Antelope WASM32 contract **`spade.cert`** (`63,710 B`, `12` actions, `6` tables, `0` WASI imports, `0` floats) replaces static account and CA keys with rolling **`2..5`-slot multi-family rings**:

- **Multi-Family Quorum Behind One `32 B` Root:** Each ring commits $n \in [2, 5]$ active key slots with threshold $k \in [2, n]$ (**`2-of-3` Standard Account** at Level 3; **`3-of-5` Enterprise Vault** at CNSA 2.0 Level 5) into a single `32-byte` sorted-pair Merkle root (`62 B` `"SP8DE_QRING_SLOT_V1"` leaf, `83 B` `"SP8DE_QRING_NODE_V1"` internal node). On-chain verification (`verifyring`, `rotatering`) requires valid signatures spanning **`>= 2` distinct cryptographic families** (`P-256` silicon + `ML-DSA-65/87` lattice + `SHA-256` `WOTS+`).
- **Photonic Forward & Post-Compromise Ratchet:** Every **`5` actions or `300 s`** (configurable `1..1,000` actions / `60..86,400 s`), `rotatering` mixes prior chain key $CK_e$ with $Q_{\text{mix}} = \bigoplus_{i=1}^{m} q_i$ ($m \ge 2$ independent `QCicada` shares) through FIPS 202 `SHAKE-256` and signs the `133 B` `"SP8DE_QRING_ROTATE_V1"` transition digest:

$$CK_{e+1} \parallel \text{seed}_0 \parallel \dots \parallel \text{seed}_{n-1} = \operatorname{SHAKE256}\!\Big(\texttt{"SP8DE\_QRATCHET\_V1"} \parallel CK_e \parallel Q_{\text{mix}} \parallel \operatorname{LE64}(e+1)\Big)$$

  Compromising epoch $e$ yields zero information about epoch $e + 1$ whenever at least one participating `QCicada` stream contributes fresh photonic entropy.
- **Monotonic One-Time Leaf Burn & `1.0 s` Freeze:** `spade.cert` increments `wots_next_index` strictly monotonically on-chain so no `WOTS+` leaf can ever sign twice, while **`emergfreeze`** halts any compromised ring globally inside one **`1.0 s`** Savanna finality window.

### 3.3 Slashable Corporate PKI, `1.0 s` Revocation, and Spacetime Notary (`spade.cert`)

Legacy X.509 Certificate Authorities suffer multi-hour OCSP/CRL soft-fail windows and carry `$0` cryptographic liability when misissuing certificates. `spade.cert` binds corporate Root CAs (`regcorpca`) to slashable **`>= 100,000.0000 SPAX`** bonds, publishes up to $2^{32} \approx 4.29 \times 10^9$ IoT, mTLS, EV, or passkey leaves per `32 B` depth-32 Merkle root (`pubcertbatch`), binds enclave/agent workloads (`bindworkload`), revokes compromised leaves globally in `1.0 s` (`quarantine`), notarizes build artifacts inside `[t_beacon, t_finality]` (`SP8DE_SPACETIME_STAMP_V1` in `notarize`), and enforces **`100%` Victim-First Restitution** (`slashca`: `min(bond, victim_loss)` paid first, excess split `50%` Treasury / `30%` Burn / `20%` Reporter in `__uint128_t`)—settled strictly in staked `4,SPAX` and `4,QRC` **prepaid non-transferable utility credits** via the Strict-CSP `/pqc` & `/cert` console and `sp8de` CLI `v2.3.0`.

---

## 4. Zero-Key-Visibility Policy and Bridge-Free Multi-Chain Settlement (`spade.guard`, `spade.l1g`, `spade.htlc`)

![Plate 5 — The spade.guard firewall: hostile input stops at the slab, policy-approved rails continue without bridges.](assets/plate_v53_05_multichain_firewall_carbon.webp)

![Figure 3 — Three-Key Custody, Savanna 1.0s BLS Finality & Bridge-Free Multi-Chain Rails](assets/fig_v23_04_savanna_multichain_custody.svg)

### 4.1 On-Chain Policy Firewalls (`spade.guard`) and Zero-String Agent Wires

Cross-chain bridges fail because they pool user capital inside custodial wrapped-token contracts; autonomous AI wallets fail because the agent process can read the signing key. SP8DE holds **zero omnibus bridge TVL** and grants agents **zero private-key visibility**:

- **Deterministic Spending Constitutions (`agentguard.wasm`, `48,548 B`):** `spade.guard` enforces per-transaction and rolling `24h` spending ceilings, sorted-pair SHA-256 target allowlists, unconditional selector bans on `setApprovalForAll` (`0xa22cb465`) and uncapped `Permit2` (`0x87517c45`), and an instant **`1.0 s` `pauseagent` kill-switch**. The agent submits unsigned intents over localhost; signing occurs only after both local `sp8de-hw-daemon` and `spade.guard` verify policy compliance.
- **Zero-String Binary Wire (`CanonicalGameState`):** Autonomous bots ingest `LE32(len) || proto3 || LE32(CRC32C)` frames containing **`35` numeric/enum/`bytes32` fields and `0` string fields**, eliminating text-borne prompt injection across execution state.

### 4.2 Native Ethereum Prague (`EIP-2537` + `EIP-7951`), Bitcoin Taproot (`MuSig2` + `FROST`), and `0 bps` Atomic Swaps

Rather than minting wrapped IOUs, SP8DE's `1.0 s` Savanna quorum co-signs sovereign accounts that remain natively on their home Layer-1 chains:

- **Ethereum Prague `ERC-4337 v0.7` (`Sp8deQuantumSmartAccount.sol`):** Every external intent verifies **both** a hardware enclave `P-256` signature via `EIP-7951` (`0x0100`) and a `288-byte` Savanna `BLS12-381` Quorum Certificate via `EIP-2537` (`0x000b..0x0011`, closure `C-04` enforcing `parent_block_id == qc1_block_id`):

$$e(\text{PK}_{\text{agg}},\; H_{\mathbb{G}_2}(m)) \cdot e(-G_1,\; \sigma_{\text{agg}}) = 1_{\mathbb{G}_T}$$

  An unconditional **`30-day` L1 cold escape** (`LIVENESS_ESCAPE_DELAY`) ensures the human owner's cold key reclaims `100%` of native ETH/ERC-20 balances even if SP8DE halted permanently.
- **Bitcoin & Litecoin Taproot (`spade.l1g`, `81,678 B`):** Native `BIP-341` `P2TR` (`bc1p...` / `ltc1p...`) vaults pair two-nonce `BIP-327` `MuSig2` ($\nu = 2$, defeating concurrent `ROS` forgery) with bonded `RFC 9591` `FROST` guardians (`>= 50,000.0000 SPAX` bond, `35-day` / `3,024,000 s` unbond cooldown strictly exceeding the **`4,320`-block BTC / `17,280`-block LTC `OP_CSV` script-path cold escape**) and pure-C++17 `BIP-340` fraud-proof slashing (`slashguard`).
- **`0 bps` Cross-Chain Atomic Swaps (`spade.htlc`, `60,107 B`):** Peer-to-peer `4,SPAX` ↔ BTC/LTC/ETH settlement executes via SHA-256 hashlocks (`claimhtlc`) or `33-byte` Schnorr adaptor points ($t \cdot G = T$ in `claimadaptor`) with immutable **`PROTOCOL_FEE_BPS = 0`** and `>= 3,600 s` cross-chain expiry deltas.

---

## 5. Incentive Alignment, Staked Compute, and Governance (`4,SPAX`, `4,QRC`, `spade.gov`)

![Plate 7 — Fixed-supply network land (left) and the 40 / 30 / 20 / 10 waterfall (right); the 30 % channel loops back beneath the foundation.](assets/plate_v53_07_token_manifold_carbon.webp)

![Figure 4 — Oracle-Free SPAX & QRC Dual-Token Architecture](assets/fig_v23_05_dual_token_flywheel.svg)

### 5.1 Fixed Capital Supply (`4,SPAX`) and Zero-Mint Migration (`spade.migr`)

Physical hardware operators and threshold guardians remain honest only when misbehavior destroys bonded capital while honest uptime earns non-inflationary demand fees. SP8DE separates capital collateral from entropy consumption across exactly two native assets (eliminating `$SPX` equity-index ticker collisions without introducing a third token):

- **Fixed `8,888,888,888.0000 SPAX` Ceiling (`spade.migr`, `33,919 B`):** Up to `7,888,888,888.0000 SPAX` sits pre-funded inside `spade.migr` (**zero** `eosio.token::issue` permission) for `1:1` Keccak-256 Merkle claims by 2018 Ethereum ERC-20 `SPX` holders (`0x05aAaA829Afa407D83315cDED1d45EB16025910c`, snapshot `#26387083`; `1,000,000,000.0000 SPAX` ecosystem/foundation reserve excluded from snapshot):

$$\text{Claimed}_{\text{SPAX}} + \text{Balance}(\texttt{spade.migr}) = S_{\text{snapshot}} \le 7,888,888,888.0000\text{ SPAX}$$

- **Recoverable Compute & Slashable Assurance Sinks:** Staking `4,SPAX` allocates `RAM/CPU/NET` bandwidth and underwrites slashable bonds across `qrandom.para` (`100,000.0000 SPAX` per generator), `spade.cert` (`>= 100,000.0000 SPAX` per corporate CA), `spade.l1g` (`>= 50,000.0000 SPAX` per `FROST` guardian), `spade.gov` (`50,000.0000 SPAX` proposer floor), and segregated Quarter-Kelly liquidity vaults.

### 5.2 Oracle-Free Utility Credits (`4,QRC`), `40/30/20/10` Settlement, and Victim-First Slashing

To insulate application costs from market volatility without external USD price oracles (`oracle_mode = INTERNAL_SCHEDULE`), `quant.random` and `qrandom.para` price draws strictly in **`4,QRC`** (*Quantum Randomness Credits*) backing account-bound **prepaid non-transferable utility credits** with **stable utility pricing** (`5.0000 QRC` baseline per quantum draw, `0` credit-transfer actions, atomic `buycred` burn-on-use `C-05`). Every epoch distributes collected fees in exact `__uint128_t` arithmetic:
- **`40%` (`4,000 bps`) Active `QCicada` Generators** — pro-rata by $\text{accepted}_i \times \text{quality\_eff\_bps}_i$;
- **`30%` (`3,000 bps`) Savanna Validators** — pro-rata by finalized block production;
- **`20%` (`2,000 bps`) Permanent Supply Retirement** — `10%` immediate burn + `10%` Mechanism C retirement;
- **`10%` (`1,000 bps`) Net Protocol Operations** (`spade.treas`, absorbing integer rounding dust so sum conservation is exact).

Whenever any bonded generator, CA, guardian, or poker seat commits a provable fault, SP8DE enforces **`100%` Victim-First Restitution**: verified counterparty loss $\min(B_{\text{bond}}, L_{\text{victim}})$ is paid **first** to harmed users, and only the remaining excess splits `50%` Jackpot/Treasury · `30%` Burn · `20%` Challenger Bounty.

### 5.3 Dual-Track On-Chain Governance (`eosio.msig` and `spade.gov`)

1. **Timelocked Producer Execution (`eosio.msig`):** Top-21 Savanna producers elected via `eosio::voteproducer` execute upgrades only under **`15/21` approval + `>= 48-hour` (`172,800 s`) mainnet timelock** (`900 s` on testnet), giving users an unconditional exit window before code changes take effect.
2. **Stake-Locked Referendums (`spade.gov`, `54,074 B`):** Voting weight sums `govstakes` + non-quarantined `qrandom.para::generators` `SPAX` bonds + `govproxies`. Standard proposals require **`5%` (`500 bps`) quorum and `60%` (`6,000 bps`) `YES/(YES+NO)`**; constitutional proposals require **`10%` (`1,000 bps`) quorum and `66.67%` (`6,667 bps`) `YES`**, locking stake until `voting_ends_at` plus a **`72-hour` (`259,200 s`) anti-vote-hop cooldown** (`G-GOV`). Ballots sign out-of-band via `EEP-7 v2` (`esr://`) QR links in **Greymass Anchor** or Ledger.

---

## 6. Live Adversarial Proof: Dealerless Mental Poker and the *Paradice* Suite (`paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21`)

![Plate 6 — Six-padlock Mental Poker: five padlocks open for the showdown, the sixth stays locked so a mucked card stays private.](assets/plate_v53_06_six_padlock_carbon.webp)

![Figure 5 — The Paradice Smart Contract Suite & Segregated Quarter-Kelly Vaults](assets/fig_v23_03_paradice_contract_suite.svg)

### 6.1 Why Real-Stakes Hidden-Information Games Prove the Stack

In passive enterprise registries, a subtle PRNG correlation, timing leak, or session-key privilege bug can remain undetected for years. In a public, real-stakes card room, mutually distrusting strangers place immediate financial bounties on predicting the next draw, stalling an unfavorable reveal, reading a mucked hand, or spoofing a session signature every second. Deploying **Paradice** on valid 12-character Antelope Base32 accounts (`paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21`) subjects *La Fortuna*, `libsp8de_nist`, `1.0 s` Savanna finality, and `@spade.play` key isolation to continuous live adversarial verification.

### 6.2 Constant-Time Six-Padlock `Ristretto255` Mental Poker (`paradice.app`)

Centralized poker servers hold the deck permutation in plaintext RAM, enabling insider superuser exploits. Following Shamir-Rivest-Adleman Mental Poker, `paradice.app` (`910,596 B`) deals hidden cards without a dealer over prime-order **RFC 9496 `Ristretto255`** ($\ell = 2^{252} + 27742317777372353535851937790883648493$, eliminating Curve25519 cofactor-8 leakage):

1. **Sequential Lock-and-Shuffle (`submshuffle`):** Seated players ($2 \le n \le 6$) sequentially permute and re-encrypt all `52` ElGamal ciphertexts under aggregate key $PK_{\text{shuf}} = \sum_j PK_{j,0}$, attaching `18,318 B` `SPZK_SHUF_V2` NIZK shuffle proofs. One honest player renders the permutation uniform against $n - 1$ colluding peers.
2. **Per-Slot Re-Keying (`rekeyslots`, `C-01`) and Eternal Bluff Secrecy (`G-BLUFF`):** `rekeyslots` transitions each card $s \in [0, 51]$ to an independent slot key $PK_{j,s} = x_{j,s}G$ via `5,024 B` batch Chaum-Pedersen proofs (`SP8DE_REKEY_V2`). Peers post `96 B` `SP8DE_DLEQ_V2` decryption shares (`submdecshare`) for target hole slots; when a player folds, their hole scalars $(x_{j,h_0}, x_{j,h_1})$ are never broadcast and are zeroized in RAM, keeping folded bluffs undecryptable forever under `DDH`.
3. **Why Ephemeral `Ristretto255` Coexists With Post-Quantum Rings:** Dealerless card dealing requires *commutative* ElGamal ($E_{k_2}(E_{k_1}(M)) = E_{k_1}(E_{k_2}(M))$), which lattices and hashes lack. Because hand keys live only `~60 s` before pot settlement and zeroization, retroactive `HNDL` attacks cannot alter settled hands; meanwhile, `ristretto255_dleq.hpp` enforces constant-time 4-bit masked-table scalar multiplication (`point_scalarmult_ct`), setup-free `SP8DE_EVAL_V2` (`1..7462`) ring showdowns, fail-closed ABI v3 browser verification (`74,968 B` `paradice_verifier_full.wasm`), and **`< 2 ms`** native Zig JNI verification inside **Casino APK `v2.2`** (`Proof Lab`).

### 6.3 Modular Instant Games, `< 15 ms` `@spade.play`, and Quarter-Kelly Vaults

- **`spade.roul` (`68,930 B`):** Single-zero `0..36` European and French *La Partage* Roulette (`"SP8DE_ROULETTE_V1"`, returning `50%` on even-money `0` for a **`1.35%`** house edge) under exact cutoff $L_{37} = 4,294,967,289$.
- **`spade.arcade` (`101,826 B`):** `8/12/16`-row Plinko steered by `16` raw conditioned `QCicada` bits (`99.00%` RTP) and non-abortable Feldman VSS Crash (`99.00%` RTP `__uint128_t` inverse CDF with `recovcrash` / `expireround` liveness recovery).
- **`spade.bj21` (`114,193 B`):** Committed `312`-card 6-deck Blackjack locking `344-byte` `H_shoe = SHA256(shoe_312b || salt_32b)` pre-deal (`insurebj`, `expirehand`) and revealing `shoe_312b + salt_32b` at the cut card.
- **Zero-Popup `@spade.play` & Segregated Quarter-Kelly Solvency:** A single `esr://` buy-in binds a hardware `PUB_R1_` key to `player@spade.play` (`< 15 ms` signing, `0` popups, `0` transfer rights). Before any entropy draw, segregated vaults (`dice.lp`, `spin.lp`, `rake.lp`, `odds.amm`) pre-lock `100%` worst-case liability in `__uint128_t` (`kelly_bps = 2500`):

$$\max_{\omega \in \Omega} \operatorname{Liability}(\omega) \le \left\lfloor \frac{V_{\text{avail}} \cdot \text{kelly\_bps}}{10000} \right\rfloor$$

  Open-Badge AI **Bot Vaults** add `>= 15%` Creator First-Loss bonds ($C_{\text{first}}$), `80/20` high-water-mark splits, and negative-EV Anti-Throw wager caps.

---

## 7. Calculations, Security Bounds, Lineage (`2017–2026`) & Pre-Mainnet Gates (`C-07: OPEN`)

![Plate 8 — From ancient dice to the native Savanna chain: the 2017–2026 lineage.](assets/plate_v53_08_lineage_monument_carbon.webp)

![Figure 6 — SP8DE Architectural Lineage (2017–2026)](assets/fig_v23_01_sp8de_lineage.svg)

### 7.1 Adversarial Probability Bounds

We bound an attacker's probability of biasing outcomes, forging a ratcheted key ring, or violating vault solvency without relying on trusted coordinators:

1. **Multi-Source Entropy Unpredictability and Zero Modulo Bias:** Suppose an adversary controls or wiretaps $c$ of the $k$ `QCicada` hardware streams mixed in *La Fortuna* (`k = 5` in `draw5`, or $k \ge t$ in `drawbeacon`, `Mode 2–3`, and `SP8DE_QRATCHET_V1`). Whenever $c \le k - 1$, at least one honest optical generator contributes fresh min-entropy $H_\infty \ge 0.75\text{ bits/bit}$. Modeling `SHA-256` / `SHAKE-256` over `256`-bit conditioned pools as a random oracle queried $q$ times, and mapping accepted `32-bit` tickets $U \in [0, L_M - 1]$ where $L_M = \lfloor 2^{32}/M \rfloor \cdot M$:

$$\operatorname{Adv}^{\text{predict}}_{\mathcal{A}}(c \le k - 1) \le \frac{q}{2^{256}}, \qquad \Delta_{\text{mod}}(M) = \max_{x, y \in [0, M-1]} \left|\Pr[Y = x] - \Pr[Y = y]\right| = 0$$

   Every residue $x \in \{0, \dots, M-1\}$ receives the exact integer ticket count $\lfloor 2^{32}/M \rfloor$, reducing modulo skew identically to zero.
2. **Multi-Family Key-Ring Forgery and Forward-Secrecy Bound (`SP8DE_QRATCHET_V1`):** Let $\varepsilon_{\text{ecc}}$, $\varepsilon_{\text{lat}}$, and $\varepsilon_{\text{hash}}$ denote an attacker's single-epoch (`<= 5` actions or `<= 300 s`) forgery probabilities against `NIST P-256`, `ML-DSA-65/87`, and one-time `SHA-256` `WOTS+`. Because `verifyring` enforces signatures across at least two distinct families $F_1 \ne F_2$:

$$\Pr[\text{epoch forgery}] \le \max_{F_1 \ne F_2} \left(\varepsilon_{F_1} \cdot \varepsilon_{F_2}\right), \qquad \Pr[\text{epoch } e+1 \text{ compromise} \mid CK_e, c \le m - 1] \le \frac{q}{2^{256}}$$

   Even under a quantum adversary with $\varepsilon_{\text{ecc}} = 1$, forging a `ML-DSA + WOTS+` ring requires breaking both Module-LWE/SIS and `SHA-256` inside the same `300 s` window, while one honest `QCicada` share heals `CK_{e+1}` after host state exposure.
3. **Two-Chain Finality and Vault Solvency:** Reversing a `1.0 s` finalized Savanna block requires $\ge \lfloor \frac{1}{3} W_{\text{total}} \rfloor + 1$ staked finalizer weight to sign conflicting $\mathbb{G}_2$ votes (`G-FINAL`), and pre-locked `__uint128_t` Quarter-Kelly accounting enforces $P(\text{vault shortfall}) = 0$ across `500,000+` differential and Monte Carlo fuzz iterations.

### 7.2 Verification Baseline and Architectural Lineage (`2017–2026`)

| Verification Target | Executed Suite | Recorded Result |
| :--- | :--- | :--- |
| **Workspace Gate Scanner** | `gate_scanner.py --require-m8-roots --paradice-prod` | **PASS** — `1,366+` files scanned, `0` findings; 25-file M8 archive intact |
| **18-Contract Static Audit** | `cpp_static_analyzer --profile paradice` (`13` WASM32 + `5` Solidity `0.8.24` EVM) | **PASS** — `18/18` contracts, `0` blocking findings, `0` WASI imports, `0` floats |
| **Post-Quantum & Ratchet Tests** | `cpp/libsp8de_pqc` (`ASan+UBSan`) + `spade_cert_tests` (`63,710 B` WASM) | **PASS** — `ML-KEM-768/1024`, `X-Wing`, `ML-DSA-65/87`, `WOTS+`, `SP8DE_QRATCHET_V1` |
| **Differential & EVM Fuzzing** | `250k` Python + `250k` C++17 + `500k` Monte Carlo + Foundry `forge test` | **PASS** — `0` integer unit rounding leak; `39/39` Foundry Prague EVM tests |
| **Client & Mobile Verifiers** | `20` C++20 native libs + `74,968 B` WASM + `< 2 ms` Zig JNI (`Casino APK v2.2`) | **PASS** — `blst` `294.7×`, `nist` `63.6×`, `pqc` `33.1×`, `eval` `12.6×` + 6-tab Proof Lab |

SP8DE evolved across five engineering iterations dictated by virtual-machine availability, finality latency, and hardware attestation:
- **Gen I (2017–2018 — Cardano Concept to Ethereum `ERC-20`):** Originally designed (`Khronos` PVSS) for Cardano Ouroboros; because Cardano smart contracts did not yet exist, SP8DE launched its fixed `8,888,888,888` supply (`0x05aAaA829Afa407D83315cDED1d45EB16025910c`) on Ethereum `ERC-20`.
- **Gen II–III (2023–2026 — Optical Streams & Cleanroom Antelope):** Prototyped `QCicada` *La Fortuna* streams on classic EOSIO (`180 s` LIB proved too slow for interactive cards) and established the frozen 25-file M8 baseline (`spade.migr` zero-mint `1:1` escrow; `spade.poker` demo on `0,CHIP`).
- **Gen IV–V (2026 — Native `1.0 s` Savanna, *Paradice*, and `SP8DE_QRATCHET_V1`):** Migrated execution to Antelope Spring `1.0.3` Savanna (`0.5 s` blocks, `1.0 s` `BLS12-381` QC, `$0` marginal gas), deploying `qrandom.para`, constant-time `paradice.app`, `spade.{roul,arcade,bj21}`, bridge-free `spade.{guard,l1g,htlc}`, `spade.gov`, and standalone post-quantum `spade.cert` (`sp8de` CLI `v2.3.0`, Studio `v0.8.0`, `17` AgentSkills). *(Pre-cutover C++ headers retain symbol constants `4,SPX` / `4,QRNG` mapping `1:1` to `4,SPAX` / `4,QRC` and WASM filenames `sp8de_{roulette,arcade,blackjack}.wasm` deploying onto `spade.{roul,arcade,bj21}`.)*

### 7.3 Honest Pre-Mainnet Closure Gates (`C-01..C-07`)

Code-level gates **`C-01`** (`rekeyslots` `96 B` `DLEQ`), **`C-02`** (`24h` `rekeygen` cooldown + per-batch P-256 signatures), **`C-04`** (`parent_block_id == qc1_block_id` two-chain Savanna QC linkage), and **`C-05`** (`4,294,000,000` Spin and `4,294,967,289` Roulette rejection sampling + live `buycred` burn-on-use) are closed and verified in-tree. Operational gates **`C-03`** ($\ge 3$ independent geographic `QCicada` operators) and **`C-06`** (`15/21` `eosio.prods@active` + `48h` `eosio.msig` cutover) are staged on `*.testnet.sp8de.com`. Gate **`C-07` (Independent External Third-Party Cryptographic & Smart-Contract Security Audit)** remains explicitly **`OPEN — NOT YET COMPLETED`** and stands as an unconditional blocker prior to mainnet value launch.

---

## 8. Conclusion & References

We have proposed a cryptographic execution system that begins where keys actually begin: physical randomness. By anchoring entropy in multi-operator optical shot-noise silicon (`QCicada` + *La Fortuna*), ratcheting keys every few actions across orthogonal post-quantum families (`SP8DE_QRATCHET_V1` on `spade.cert`), enforcing zero-key-visibility spending constitutions across native Ethereum and Bitcoin without custodial bridges (`spade.guard`, `spade.l1g`, `spade.htlc`), aligning hardware operators through fixed-cap staked compute (`4,SPAX`) and oracle-free **prepaid non-transferable utility credits** (`4,QRC`), and proving every timing, solvency, and privacy invariant live inside dealerless real-stakes games (*Paradice*), SP8DE eliminates trusted randomness servers, static single-family keys, and custodial bridges in a single `1.0 s` peer-to-peer protocol.

***Don't trust the black box. Verify the light.***

### References

1. S. Nakamoto, "Bitcoin: A Peer-to-Peer Electronic Cash System," October 2008.
2. A. Shamir, "How to Share a Secret," *Communications of the ACM*, vol. 22, no. 11, pp. 612–613, 1979.
3. A. Shamir, R. L. Rivest, and L. M. Adleman, "Mental Poker," *MIT Laboratory for Computer Science Technical Memo TM-125*, 1979.
4. P. Feldman, "A Practical Scheme for Non-interactive Verifiable Secret Sharing," *Proc. 28th IEEE Symposium on Foundations of Computer Science (FOCS)*, pp. 427–438, 1987.
5. D. Chaum and T. P. Pedersen, "Wallet Databases with Observers," *Advances in Cryptology — CRYPTO '92*, LNCS 740, pp. 89–105, 1992.
6. M. S. Turan et al., "Recommendation for the Entropy Sources Used for Random Bit Generation," *NIST Special Publication 800-90B*, 2018.
7. National Institute of Standards and Technology, "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions (`SHAKE-256`)," *FIPS PUB 202*, 2015.
8. National Institute of Standards and Technology, "Module-Lattice-Based Key-Encapsulation Mechanism Standard (`ML-KEM`)," *FIPS PUB 203*, 2024.
9. National Institute of Standards and Technology, "Module-Lattice-Based Digital Signature Standard (`ML-DSA`)," *FIPS PUB 204*, 2024.
10. H. de Valence, J. Grigg, G. Tankersley, F. Valsorda, I. Lovecruft, and M. Hamburg, "The `ristretto255` and `decaf448` Groups," *IETF RFC 9496*, 2023.
11. J. Nick, T. Ruffing, and Y. Seurin, "MuSig2: Simple Two-Round Schnorr Multi-Signatures (`BIP-327`)," *Advances in Cryptology — CRYPTO 2021*, LNCS 12825, pp. 189–221, 2021.
12. C. Komlo and I. Goldberg, "Two-Round Threshold Schnorr Signatures with FROST," *IETF RFC 9591*, 2024.

---

### Legal & Regulatory Notice

**SP8DE** (`sp8de.com` · `qrng.xyz`) is open-source decentralized protocol software governed under the laws of England and Wales (Apache-2.0). This document is provided strictly for technical and architectural reference and does not constitute financial, investment, legal, or tax advice, nor an offer or solicitation to buy or sell any security or regulated instrument. Native **`4,SPAX`** *(legacy ERC-20 / pre-Spin-4 C++ symbol `4,SPX`)* and **`4,QRC`** (**Quantum Randomness Credits**, *pre-Spin-4 C++ symbol `4,QRNG`*) are utility tokens used for staked network compute (`RAM`, `NET`, `CPU`), slashable hardware/guardian collateral, protocol governance, and verified quantum entropy settlement (UK FCA `PS19/22` utility perimeter). Neither token constitutes equity, debt, electronic money, or a fiat-pegged bearer instrument; **`quant.random`** and **`qrandom.para`** balances operate strictly as account-bound **prepaid non-transferable utility credits** (`INTERNAL_SCHEDULE`) providing **stable utility pricing**. Track A showcase tables (`spade.poker`) operate strictly in non-monetary demo mode (`0,CHIP`).
