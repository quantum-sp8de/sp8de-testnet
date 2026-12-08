# SP8DE: A Peer-to-Peer System for Physical Randomness, Ratcheted Keys, and Policy-Gated Execution

SP8DE Protocol Research
sp8de.com · qrng.xyz

---

## Abstract

Cryptographic payment systems removed trusted third parties from recording ownership, yet they still rely on vulnerable foundations for the secret random numbers behind every key, signature, and state transition. Software random number generators pass statistical tests while remaining completely predictable to anyone who knows their initial seed. Static keys built on a single mathematical problem remain exposed to retroactive quantum decryption or a single cryptographic breakthrough. Meanwhile, autonomous software and cross-chain bridges that hold raw private keys in memory turn a single breach into irreversible loss. We propose a peer-to-peer execution protocol in which verified optical shot-noise hardware operated by independent parties continuously supplies non-abortable quantum randomness to a ledger with one-second finality. This physical entropy drives short-lived post-quantum key rings built across independent mathematical families, rotating automatically and revoking globally within one second. Strictly scoped session keys and on-chain spending rules co-sign native accounts on external Layer-1 blockchains without custodial bridges, while real-stakes games without a central dealer run directly on the protocol as a continuous live test of unpredictability, privacy, and solvency.

---

## 1. Introduction

Peer-to-peer electronic cash showed that digital signatures and decentralized consensus can replace financial intermediaries [1]. Yet every digital signature, key exchange, randomness beacon, and zero-knowledge blinding factor depends on a deeper question beneath the ledger itself: where secret random numbers come from, how long keys remain safe after creation, and how software can act on a user's behalf without holding unrestricted master keys in memory.

In practice, modern digital infrastructure quietly reintroduces a trusted third party—or a single point of total failure—at three boundaries:

1. **Deterministic Origin.** Computers are deterministic state machines. A software pseudo-random number generator (`PRNG`), such as `AES-256-CTR` or `ChaCha20`, passes every test in standard statistical suites with uniform $p$-values while remaining `100%` predictable to anyone holding its `32-byte` seed. Replacing a local `PRNG` with a single-operator Verifiable Random Function (`VRF`) proves only that an output matches a static public key; an operator holding the secret key in server memory can precompute outcomes before ordering transactions or withhold unfavorable responses. Likewise, simple block-hash beacons allow block producers to discard unprofitable blocks, and naive multi-party commit-reveal schemes allow the last participant to abort whenever revealing produces a loss.
2. **Static Key Fragility.** Traditional public-key infrastructure (`PKI`) and blockchain accounts generate a key pair once and use it for years on a single classical curve (`secp256k1`, `NIST P-256`, or `X25519`). An adversary recording encrypted traffic today can archive ciphertexts for retroactive decryption once a cryptographically relevant quantum computer matures (*Harvest-Now-Decrypt-Later*). Yet migrating an entire network to a single post-quantum lattice scheme creates a dangerous monoculture: a single algebraic breakthrough would compromise every account at once.
3. **All-or-Nothing Execution Custody.** Whenever interactive applications, autonomous agents, or cross-chain services must sign transactions rapidly, conventional designs force an unsafe trade-off. Either users must approve constant manual wallet prompts—making real-time execution unusable—or applications hold raw private keys in memory and pool user assets inside custodial cross-chain bridges. A single prompt-injection attack, memory leak, or bridge compromise can drain the entire balance.

What is needed is a peer-to-peer execution system built from the root of secrecy upward. Physical entropy must enter from independent hardware operators under continuous health screening; keys must operate as short-lived multi-family rings rather than static targets; blocks must finalize within one second without gas auctions; software must act through scoped permissions without custodial bridges; and every guarantee must face continuous public testing under real economic stakes.

---

## 2. Physical Entropy Without a Trusted Generator

Because deterministic software cannot invent true unpredictability, entropy must enter the ledger from a physical quantum process that cannot be simulated ahead of time, while ensuring that no single operator or chip manufacturer ever has to be trusted alone.

### 2.1 Optical Shot Noise and Silicon Proof-of-Possession

Physical photonic modules (`QCicada`) illuminate a photodiode junction in the optical shot-noise regime, where discrete photon arrival counts follow Poisson statistics governed by Born's rule:

$$P(i) = \left|\langle \phi_i \mid \psi \rangle\right|^{2}$$

Each module pairs its optical core with a factory-fused **NIST P-256** (`secp256r1`) private key sealed inside one-time-programmable (`OTP`) silicon. This key cannot be exported outside the chip and is wired solely to sign raw quantum output frames (`entropy_liveness_only`). It holds zero authority to recover accounts or transfer tokens.

To register a public entropy generator on-chain (`qrandom.para`), an operator posts a slashable collateral bond (`100,000 SPAX`) and proves hardware authenticity without revealing any private key. Registration verifies a hardware certificate (or factory Merkle inclusion proof), a fresh quantum data frame signed by the hardware module itself and logged permanently against replay, and a mutual binding signature from a persisted local host enclave key. The device registry is strictly append-only—no unregister action exists to erase a faulty device's history—and rotating a host enclave key requires a mandatory `24-hour` cooldown.

### 2.2 Deterministic Four-Gate Health Screening

Passing statistical test suites cannot by itself prove that a number stream comes from quantum physics, because an encrypted counter passes the very same tests. Statistical screening serves a different, essential engineering role: detecting degraded optics, stuck bits, thermal drift, and replayed frames in real time. Every submitted batch passes four deterministic gates:

1. **Signature and Bond Gate.** Verifies active collateral at or above the required minimum and a canonical low-$S$ `P-256` signature.
2. **Sequence and Deduplication Gate.** Enforces strictly increasing sequence numbers alongside a sliding digest ring buffer and a Bloom filter to reject replayed frames.
3. **Inline NIST SP 800-90B Gate.** Runs the Repetition Count Test (`RCT`), Adaptive Proportion Test (`APT`), Shannon byte entropy ($H_1 \ge 7.90$ bits/byte), and conservative min-entropy ($H_\infty \ge 0.75$ bits/bit) [6].
4. **Sliding NIST SP 800-22 Hysteresis Gate.** Scores rolling windows in basis points (`0` to `10,000 bps`). Any generator dropping below `8,000 bps` or reporting a hardware fault enters immediate quarantine (`quality_eff = 0`) and is excluded from draws and epoch rewards. Returning to active service requires scoring at least `9,000 bps` across three consecutive epochs. Local daemons maintain a multi-day disk reserve of pre-verified quantum words and strictly forbid fallback to operating-system software PRNGs.

### 2.3 Multi-Stream Mixing (*La Fortuna*), Threshold Backup, and Zero Modulo Bias

Even genuine quantum hardware could be unplugged at a convenient moment or monitored on its local host bus. To prevent single-operator bias and last-moment walkouts, the protocol's randomness selector (**La Fortuna**) combines multiple independent streams, backs high-value draws with threshold recovery, and removes integer rounding bias:

![Figure 1 — Physical photonic entropy pipeline: independent optical shot-noise modules pass four deterministic health gates, mix across streams with Feldman VSS backup, and map through an exact rejection cutoff.](assets/fig_canon_01_entropy_pipeline.svg)

- **Five-Stream Mixing:** For single-block draws, the contract draws five unused hardware words from distinct streams, combines their `SHA-256` digests modulo $2^{256}$ into an aggregate quantum digest $H_{\text{quantum}}$, and binds the draw to block height $B_{\text{num}}$, block prefix $B_{\text{prefix}}$, caller account $A_{\text{payer}}$, microsecond timestamp $T_{\mu\text{s}}$, and an explicit ASCII purpose tag:

$$N_{\text{win}} = \operatorname{SHA256}\!\Big(\operatorname{LE32}(B_{\text{num}}) \parallel \operatorname{LE32}(B_{\text{prefix}}) \parallel \operatorname{LE64}(A_{\text{payer}}) \parallel \operatorname{LE64}(T_{\mu\text{s}}) \parallel H_{\text{quantum}}\Big)$$

- **Non-Abortable Threshold Beacons:** For high-value draws and key-ratchet seeds, each participating generator pre-commits a secret scalar $a_0 \in [1, \ell - 1]$ over prime-order Ristretto255 together with $(t, n)$ Feldman Verifiable Secret Sharing (`VSS`) polynomial commitments $C_k = a_k \cdot G$ and encrypted guardian shares [2, 4]. If an operator withholds its reveal after observing opposing inputs, any $t$ guardians reconstruct the unique pre-committed scalar $a_0$ via Lagrange interpolation in $\mathbb{Z}_\ell$:

$$a_0 = \sum_{j=1}^{t} y_{i_j} \prod_{m \ne j} \frac{-i_m}{i_j - i_m} \pmod{\ell}, \qquad a_0 \cdot G = C_0$$

  The round finishes seamlessly with the exact value committed before wagers locked, and the withholding operator's bond is slashed.
- **Exact Rejection Cutoff (Zero Modulo Bias):** Mapping a uniform `32-bit` integer $u \in [0, 2^{32}-1]$ into $\{0, \dots, M-1\}$ using naive remainder arithmetic (`u % M`) favors lower numbers whenever $M$ does not divide $2^{32}$ evenly. *La Fortuna* enforces the exact multiple cutoff:

$$L_M = \left\lfloor \frac{2^{32}}{M} \right\rfloor \cdot M$$

  Any value $u \ge L_M$ is discarded and deterministically redrawn via domain-separated `SHA256-CTR`. For single-zero Roulette ($M = 37$), $L_{37} = 4{,}294{,}967{,}289$ discards only the top $7$ integers (`4,294,967,289..4,294,967,295`), giving every pocket an identical `116,080,197` winning tickets. For million-basis draws ($M = 10^6$), $L_{10^6} = 4{,}294{,}000{,}000$ guarantees equal probability across the entire range.

---

## 3. Keys as a Rolling Multi-Family Process

A cryptographic key is simply a secret random number kept alive over time. Once a ledger possesses continuous physical entropy and one-second finality, long-lived authority no longer needs to rest on a single static key.

### 3.1 Eliminating Cryptographic Monoculture

SP8DE represents long-lived account and Certificate Authority identity as a **multi-family key ring** (`SP8DE_QRATCHET_V1`) enforced on-chain by `spade.cert`. Rather than relying on elliptic curves alone—or entrusting everything to a single lattice construction—each ring commits $n \in [2, 5]$ active key slots behind one `32-byte` sorted Merkle root (typically `2-of-3` for user accounts and `3-of-5` for institutional vaults). Every authorization must satisfy threshold $k \in [2, n]$ across **at least two mathematically independent signature families**:

1. **Hardware Elliptic Curve (`NIST P-256`):** Non-exportable local silicon or hardware enclave signatures providing fast device attestation and proven classical security.
2. **Module-Lattice Post-Quantum Signatures (`NIST FIPS 204 ML-DSA-65 / ML-DSA-87`):** Standardized lattice signatures over modulus $q = 8{,}380{,}417$ bound to explicit protocol context, resisting quantum attacks under Module-LWE and Module-SIS [9].
3. **Hash-Only One-Time Signatures (`SHA-256 WOTS+`):** Winternitz One-Time Signatures ($w = 16, n = 32, \text{len} = 67$) whose security rests exclusively on `SHA-256` preimage and second-preimage resistance—carrying zero elliptic-curve and zero lattice assumptions.

For confidential key transport and seed delivery against Harvest-Now-Decrypt-Later recording, the protocol pairs **NIST FIPS 203 `ML-KEM-768` / `ML-KEM-1024`** with **`X-Wing`** hybrid key encapsulation (`X25519 + ML-KEM-768` combined via `SHA3-256`), preserving secrecy as long as either classical Diffie–Hellman or Module-LWE holds [8].

### 3.2 Continuous Photonic Ratcheting and Monotonic Leaf Burn

Exposing a static key compromises an account indefinitely; a ratcheted key ring confines exposure to a brief window and heals automatically. Every $5$ actions or $300\text{ s}$ (configurable within protocol bounds), the ring advances from epoch $e$ to epoch $e + 1$ by mixing the current chain key $CK_e$ with fresh physical entropy $Q_{\text{mix}} = \bigoplus_{i=1}^{m} q_i$ drawn from $m \ge 2$ independent optical modules through FIPS 202 `SHAKE-256` [7]:

$$CK_{e+1} \parallel s_0 \parallel \dots \parallel s_{n-1} = \operatorname{SHAKE256}\!\Big(\texttt{"SP8DE\_QRATCHET\_V1"} \parallel CK_e \parallel Q_{\text{mix}} \parallel \operatorname{LE64}(e+1)\Big)$$

![Figure 2 — Continuous photonic key ratchet: each epoch commits 2 to 5 multi-family slots behind a 32-byte Merkle root, burns WOTS+ leaf indices monotonically, and heals forward via independent optical streams.](assets/fig_canon_02_qrng_ratchet.svg)

Because a one-time `WOTS+` key must never sign two distinct messages, `spade.cert` enforces a strictly increasing `wots_next_index` counter on-chain so spent hash leaves are retired permanently. If host compromise is detected mid-epoch, an emergency freeze (`emergfreeze`) halts the ring globally within `1.0 s`.

### 3.3 Accountable PKI, One-Second Revocation, and Time-Bounded Notarization

Conventional X.509 Certificate Authorities suffer from two structural weaknesses: revocation lists (`CRL` and `OCSP`) cache stale state for hours—often defaulting to trust when revocation servers fail to respond—and issuing authorities bear zero automatic financial penalty for misissuance. Using `spade.cert`, institutional Certificate Authorities post a slashable bond (`>= 100,000 SPAX`), anchor up to $2^{32}$ (`4.29 billion`) leaf certificates under a single `32-byte` depth-32 Merkle root, bind server enclaves or autonomous workloads to explicit spending limits, and revoke compromised certificates globally in `1.0 s`. Software builds and audit records can also be notarized inside verifiable physical time bounds `[t_beacon, t_finality]` linking an unforecastable prior quantum beacon to an irreversible block. Provable CA misissuance triggers automatic bond slashing with `100%` Victim-First restitution.

---

## 4. Consensus Clock and Deterministic Execution

Originally designed in 2017 for Cardano and launched as an Ethereum `ERC-20` token before Cardano smart contracts existed, SP8DE moved to a dedicated Layer-1 consensus engine once engineering tests demonstrated that `12-second` gas-auction chains and multi-minute finality chains cannot sustain continuous optical streams, five-action post-quantum key rotations, or interactive multi-party card protocols.

SP8DE executes on **Antelope Spring Savanna** consensus with three core properties:

- **Half-Second Blocks and Two-Step (`2-Block`) `BLS12-381` Finality (`1.0 s`):** Blocks are produced every `0.5 s` on a single Layer-1 chain. Active finalizers register `48-byte` $\mathbb{G}_1$ public keys with RFC 9380 Proof-of-Possession (preventing rogue-key cancellation) and sign block digests in $\mathbb{G}_2$. Once signing weight reaches quorum $W_{\text{thresh}} = \lfloor \frac{2}{3} W_{\text{total}} \rfloor + 1$, signatures aggregate into a compact Quorum Certificate verified by a single bilinear pairing check:

$$e\!\left(\text{PK}_{\text{agg}},\; H_{\mathbb{G}_2}(D_h)\right) \cdot e\!\left(-G_1,\; \sigma_{\text{agg}}\right) = 1_{\mathbb{G}_T}$$

  Block $B_h$ becomes permanently irreversible at block $B_{h+2}$ (`2 × 0.5 s = 1.0 s`) once **two consecutive certified blocks** (`QC_1` on $B_h$ and `QC_2` on its direct child $B_{h+1}$, with `parent_block_id == qc1_block_id`) lock the validator quorum: the first certificate proves two-thirds receipt, and the second locks the quorum onto $B_h$ so no competing branch can ever finalize.
- **Recoverable Staked Bandwidth Instead of Gas Auctions:** Rather than paying unpredictable per-action gas fees, participants stake `SPAX` to reserve regenerating `RAM`, `CPU`, and `NET` quotas. Compute capacity replenishes continuously while principal remains fully recoverable upon unstaking, keeping high-frequency proofs and key rotations at `$0` marginal gas cost.
- **Exact Integer Determinism:** Every on-chain calculation—curve and lattice verification, fee distribution, rejection sampling, and vault solvency checks—runs strictly in exact integer arithmetic (`int64` / `128-bit`) with zero floating-point instructions, eliminating cross-platform rounding divergence.

---

## 5. Capability Isolation and Bridge-Free Settlement

Removing trusted intermediaries loses its value if everyday usability forces participants to expose their master private key to a web browser, an automated bot, or a custodial bridge.

### 5.1 Three-Tier Non-Loss Custody

Every account separates its permanent human-readable account name from three strictly isolated cryptographic authorities:

1. **Cold `@owner` Recovery Key:** Stored offline in a hardware wallet or a bijective 24-word quantum-seeded BIP-39 backup. Holds exclusive authority to rotate account permissions (`updateauth`) and trigger emergency exits on external Layer-1 chains; never connects to live sessions.
2. **Operational `@active` and Scoped `@spade.play` Session Keys:** Local hardware-backed `P-256` keys (`TTL <= 7,200 s`) authorized solely for specific bounded actions—such as game moves, shuffle proofs, or entropy submissions. A scoped session key signs silently without wallet popups while holding **zero** authority to transfer tokens, withdraw vault funds, or modify permissions.
3. **Sealed Hardware Frame Key (`entropy_liveness_only`):** Permanently fused inside `QCicada` silicon solely to sign raw optical frames. Because device reputation binds to the account name rather than a static server key, an operator can rotate a compromised host key in `1.0 s` without losing device history.

### 5.2 Zero-Key-Visibility Agent Policies and Binary Messages

Autonomous trading and gaming agents routinely process external state where free-form text can hide prompt-injection attacks. SP8DE enforces **Zero-Key-Visibility**: raw private keys never enter model prompts, command-line arguments, logs, or strategy memory. Agent processes consume binary state messages composed exclusively of numeric, enumerated, and fixed-hash fields (`0` text string fields, protected by CRC32C checksums) and output unsigned numeric action intents. A local enclave signs an intent only after an on-chain policy firewall (`spade.guard`) verifies per-transaction caps, rolling `24-hour` spending budgets, Merkle-verified recipient allowlists, bans on unlimited token approvals, and a `1.0 s` emergency pause switch (`pauseagent`).

### 5.3 Bridge-Free Native Layer-1 Settlement

Custodial cross-chain bridges suffer recurring nine-figure thefts because they pool user deposits inside central wrapped-token contracts. SP8DE holds zero user funds in custodial bridges. Instead, its `1.0 s` Savanna finality quorum co-signs user-owned accounts that remain natively on their home Layer-1 blockchains:

![Figure 3 — Three-tier capability isolation and bridge-free settlement: cold recovery stays offline, scoped agents pass an on-chain policy firewall, and native Ethereum and Bitcoin vaults retain unilateral L1 escape hatches.](assets/fig_canon_03_custody_settlement.svg)

- **Native Ethereum Smart Accounts:** An `ERC-4337` smart account verifies both a hardware enclave `P-256` signature (`EIP-7951`) and a `288-byte` two-step Savanna `BLS12-381` Quorum Certificate (`EIP-2537`) directly inside the Ethereum Virtual Machine. An unconditional `30-day` Layer-1 timelock escape allows the cold `@owner` key to recover `100%` of native ETH and ERC-20 balances unilaterally even if SP8DE stopped permanently.
- **Native Bitcoin and Litecoin Taproot Vaults:** `BIP-341` Taproot vaults combine two-nonce `BIP-327` `MuSig2` ($\nu = 2$, preventing concurrent `ROS` forgery [11]) with bonded `RFC 9591` `FROST` threshold guardians (`spade.l1g`, minimum `50,000 SPAX` bond [12]). Guardian unbonding enforces a `35-day` delay—strictly longer than the `4,320`-block Bitcoin (`17,280`-block Litecoin) `OP_CSV` script-path recovery timelock—and any unauthorized co-signature produces an on-chain `BIP-340` fraud proof that slashes the guardian's bond.
- **Zero-Fee Atomic Swaps:** Direct cross-chain swaps (`spade.htlc`) settle peer-to-peer through `SHA-256` hashlocks or Schnorr adaptor signatures ($t \cdot G = T$) at a permanently fixed `0 bps` protocol fee with safe cross-chain expiry margins.

---

## 6. Incentives and Victim-First Accountability

In a decentralized network without courts or custodians, hardware operators, validators, Certificate Authorities, and threshold guardians remain honest only when honest uptime consistently pays more than cheating.

### 6.1 Fixed Collateral Supply and Oracle-Free Utility Credits

To keep core protocol operations insulated from market volatility and fragile external USD price feeds, SP8DE separates network capital from entropy consumption across two native units:

- **Fixed-Cap Collateral and Compute (`SPAX`):** Maximum supply is permanently fixed at `8,888,888,888` units. Over `15,000` existing Ethereum `ERC-20` token holders migrate `1:1` through a pre-funded Keccak-256 Merkle escrow contract (`spade.migr`) that possesses zero token-minting (`issue`) authority:

$$\text{Claimed}_{\text{SPAX}} + \text{Balance}(\texttt{spade.migr}) = S_{\text{snapshot}}$$

  Staked `SPAX` allocates regenerating network bandwidth and underwrites slashable security bonds across optical generators, Certificate Authorities, Taproot guardians, governance proposers, and segregated liquidity vaults.
- **Prepaid Non-Transferable Utility Credits (`QRC`):** Randomness draws on `quant.random` and `qrandom.para` are priced in **Quantum Randomness Credits (`QRC`)**, which function strictly as account-bound **prepaid non-transferable utility credits** with **stable utility pricing** (governed by an internal schedule, with zero peer-to-peer transfer actions and atomic burn upon consumption).

### 6.2 Conserved Fee Waterfall, Victim-First Slashing, and Governance

At each epoch boundary, collected utility fees are distributed in exact `128-bit` integer arithmetic across a conserved `10,000 bps` (`100%`) schedule:

- **`40%` (`4,000 bps`) Active Optical Generators:** Paid proportionally to accepted entropy volume weighted by live NIST quality score ($\text{accepted}_i \times \text{quality\_eff}_i$).
- **`30%` (`3,000 bps`) Active Finalizer Validators:** Paid proportionally to finalized block participation.
- **`20%` (`2,000 bps`) Permanent Supply Retirement:** Comprising `10%` (`1,000 bps`) immediate burn plus half of the `20%` (`2,000 bps`) gross treasury share permanently retired under Mechanism C.
- **`10%` (`1,000 bps`) Net Protocol Operations:** Directed to treasury (absorbing any integer division remainder so every atomic unit is conserved).

Whenever a bonded participant—generator, CA, Taproot guardian, or game seat—commits a provable protocol violation, slashing enforces **`100%` Victim-First Restitution**: verified direct loss $\min(B_{\text{bond}}, L_{\text{victim}})$ is paid to harmed counterparties *first*, before any remaining bond is divided `50%` to treasury, `30%` to permanent burn, and `20%` to the reporter submitting the proof.

Contract upgrades require dual-track accountability. Top-21 elected producers can deploy contract changes only with `15/21` supermajority approval and a mandatory `>= 48-hour` timelock (`eosio.msig`), giving every user an unconditional window to exit before new code takes effect. In parallel, stake-weighted referendums (`spade.gov`) require `5%` turnout and `60%` approval for standard parameters (`10%` turnout and `66.67%` approval for constitutional rules) while locking voted stake until polling closes plus `72 hours` to prevent repeat voting across accounts.

---

## 7. Privacy and Unlinkability

Using physical hardware introduces a subtle privacy risk: a chip manufacturer or distributor knows which serial number shipped to which buyer. If private clubs or enterprise deployments published factory serial numbers on-chain, the hardware vendor could map private relationships and target specific hosts.

### 7.1 Sovereign Pool Modes and Vendor Unlinkability

Rather than forcing all users into a single randomness pool, SP8DE lets each application or table select among four entropy policies (`EntropyPoolMode 0..3`):

- **Mode 0 (High-Reputation Public Pool):** Draws exclusively from bonded public generators (`>= 100,000 SPAX` bond and `>= 9,500 bps` NIST health score), suited for open markets among strangers.
- **Mode 1 (Operator's Own Local Devices):** Binds `1` to `16` local enclave keys that an organizer can reuse across private rooms without posting separate public generator bonds.
- **Mode 2 (Salted $k$-of-$m$ Private Circle):** Mixes entropy from $k$ of $m$ member devices registered via salted enclave commitments $C_i = \operatorname{SHA256}(\text{domain} \parallel \text{salt}_T \parallel PK_{\text{enclave},i})$. Because factory serial numbers and chip keys never appear on-chain, even the hardware manufacturer cannot link a retail hardware module to a private circle.
- **Mode 3 (Hybrid Public XOR Private Circle):** Combines a `32-byte` public pool draw with a `32-byte` private circle draw through cryptographic hashing. The result stays completely unpredictable even if *every* public operator—or *every* private circle member—colludes.

### 7.2 Physical USB Wiretap Bounds

Because raw optical bytes travel across a host's internal USB bus unencrypted, an attacker placing a hardware probe on one machine's USB line can observe that single module's raw output. SP8DE ensures that tapping a single hardware module yields zero predictive advantage: public and hybrid draws mix multiple independent remote streams (one untampered module preserves full `256-bit` unpredictability); unplugging a module after seeing an unfavorable byte fails against pre-committed Feldman VSS guardian shares; and local key ratcheting combines host enclave state with $m \ge 2$ independent optical sources.

---

## 8. Adversarial Verification Through Dealerless Games

In a passive corporate database, a subtle randomness correlation, timing leak, or session-key permission flaw can stay hidden for years. In open, real-stakes games of hidden information, distrustful strangers place an instant cash bounty on breaking any invariant—guessing a single bit of entropy, aborting a losing reveal, reading an opponent's folded cards, forging a session signature, or overdrawing a pool by one atomic unit.

Running a dealerless game suite directly on-chain (`paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21`) therefore serves as the protocol's **continuous adversarial proving ground**.

### 8.1 Constant-Time Six-Padlock Mental Poker

Centralized online poker servers store the shuffled deck in plaintext server memory, making insider card-viewing scandals an architectural certainty. Implementing Shamir–Rivest–Adleman Mental Poker [3] over prime-order **RFC 9496 Ristretto255** ($\ell = 2^{252} + 27742317777372353535851937790883648493$, eliminating Curve25519 cofactor-8 bit leakage [10]) removes the central dealer completely:

1. **Sequential Lock-and-Shuffle:** Under the table's combined public key $PK_{\text{shuf}} = \sum_j PK_{j,0}$, each seated player $j$ takes a turn shuffling and re-encrypting all `52` card ciphertexts while posting a zero-knowledge shuffle proof certifying a valid permutation without revealing card order. A single honest player guarantees a uniform deck even if all remaining $n - 1$ opponents and every validator collude.
2. **Per-Slot Re-Keying and Permanent Bluff Privacy:** If a player locked all `52` cards with one shared secret $x_{j,0}$, folding early would either stall future community cards or expose their folded hand. Before dealing begins, each player switches every card position $s \in [0, 51]$ to its own independent lock $PK_{j,s} = x_{j,s}G$ by publishing offset points $W_{j,s} = (x_{j,s} - x_{j,0})C_{1,s}$ with batch Chaum–Pedersen `DLEQ` proofs [5]:

$$\log_G\!\left(PK_{j,s} - PK_{j,0}\right) = \log_{C_{1,s}}\!\left(W_{j,s}\right)$$

   To deal a private hole card at position $h$ to player $j$, opponents post `DLEQ`-verified unlock shares $D_{i,h} = x_{i,h}C_{1,h}$, and player $j$ removes their own final lock $x_{j,h}C_{1,h}$ locally in client memory. When folding a hand, player $j$ reveals keys **only** for undealt community board slots and erases their private hole-card keys in local RAM—leaving folded bluffs mathematically unreadable forever under the Decisional Diffie–Hellman (`DDH`) assumption.

![Figure 4 — Six-padlock Mental Poker with per-slot re-keying: players sequentially lock and shuffle all 52 ciphertexts, re-key each card slot independently via Chaum-Pedersen proofs, and release only undealt board keys upon folding.](assets/fig_canon_04_six_padlock_rekey.svg)

3. **Setup-Free Showdowns and Coexistence With Post-Quantum Rings:** Showdowns verify either direct card reveals or setup-free Abe–Ohkubo–Suzuki `1-of-m` ring `DLEQ` proofs establishing exact 7-card hand rank (`1..7462`). All scalar multiplications use constant-time masked-table arithmetic to prevent timing side-channels, and client verifiers reject malformed proofs fail-closed. Dealerless card dealing requires *commutative* encryption—unlocking Alice's lock before or after Bob's ($E_{k_2}(E_{k_1}(M)) = E_{k_1}(E_{k_2}(M))$)—which lattice and hash schemes do not support. Because ephemeral hand keys live for roughly `60 s` before pot settlement and memory erasure, a quantum computer decades later cannot alter settled hands, while long-lived accounts, CAs, and vaults remain protected by post-quantum `SP8DE_QRATCHET_V1` rings.

### 8.2 Instant Games, Pre-Locked Quarter-Kelly Vaults, and Bot Vaults

Instant games—single-zero *La Partage* Roulette (`spade.roul`, $L_{37} = 4{,}294{,}967{,}289$), 16-bit photonic Plinko and non-abortable Feldman VSS Crash (`spade.arcade`), and 6-deck `312`-card hash-committed Blackjack (`spade.bj21`)—continuously exercise *La Fortuna*, popup-free `@spade.play` session keys, and exact vault accounting. Before requesting randomness, segregated liquidity vaults pre-lock `100%` of worst-case payout liability in integer units under a Quarter-Kelly single-bet exposure limit (`kelly_bps = 2500`):

$$\max_{\omega \in \Omega} \operatorname{Liability}(\omega) \le \left\lfloor \frac{V_{\text{avail}} \cdot \text{kelly\_bps}}{10000} \right\rfloor$$

Open-Badge **Bot Vaults** record strategy code hashes on-chain, require a subordinated Creator First-Loss Bond $C_{\text{first}} \ge 15\%$ that absorbs losses ahead of external depositors, split net profits above a High-Water Mark `80/20`, and cap opposing side-bet payouts strictly below $C_{\text{first}}$ so deliberately losing a match always costs the bot creator money.

---

## 9. Calculations

We bound the probability that an adversary predicts or biases an entropy draw, forges a ratcheted multi-family key ring, breaks consensus finality or vault solvency, or profits from intentional sabotage.

### 9.1 Multi-Source Unpredictability and Exact Rejection Sampling

Suppose an adversary controls or physically taps $c$ of the $k$ independent optical modules contributing to a draw ($k = 5$ in single-block *La Fortuna*, or $k \ge t$ in threshold beacons and hybrid pools). Whenever $c \le k - 1$, at least one honest optical module contributes fresh min-entropy $H_\infty \ge 0.75$ bits/bit into the `256-bit` hash input. Modeling `SHA-256` as a random oracle queried at most $q$ times by the adversary:

$$\operatorname{Adv}^{\text{predict}}_{\mathcal{A}}(c \le k - 1) \le \frac{q}{2^{256}}$$

When mapping a `32-bit` draw into modulus $M$ using the exact cutoff $L_M = \lfloor 2^{32} / M \rfloor \cdot M$, the single-draw rejection probability and expected number of `32-bit` words consumed are:

$$p_{\text{rej}}(M) = \frac{2^{32} \bmod M}{2^{32}}, \qquad \mathbb{E}[N_{\text{draws}}] = \frac{1}{1 - p_{\text{rej}}(M)}$$

Because every accepted outcome $x \in \{0, \dots, M-1\}$ maps to the exact same integer count $\lfloor 2^{32}/M \rfloor$ of `32-bit` inputs, modulo bias is identically zero:

$$\Delta_{\text{mod}}(M) = \max_{x, y \in \{0, \dots, M-1\}} \left|\Pr[Y = x] - \Pr[Y = y]\right| = 0$$

| Target Modulus $M$ | Exact Cutoff $L_M$ | Rejected Tail | Single-Draw Reject Probability $p_{\text{rej}}$ | Expected Draws $\mathbb{E}[N]$ | Modulo Bias $\Delta_{\text{mod}}$ |
| :--- | :--- | :--- | :--- | :--- | :--- |
| $37$ (Single-Zero Roulette) | `4,294,967,289` | `7` | $1.630 \times 10^{-9}$ | $1.000000002$ | $0$ |
| $52$ (Card Position) | `4,294,967,264` | `32` | $7.451 \times 10^{-9}$ | $1.000000007$ | $0$ |
| $1{,}000{,}000$ (Million-Point Grid) | `4,294,000,000` | `967,296` | $2.252 \times 10^{-4}$ | $1.00022526$ | $0$ |

Even across a one-million-outcome grid, expected redraw overhead stays below `0.023%` while modulo bias remains strictly zero.

### 9.2 Multi-Family Ratchet Forgery and Post-Compromise Healing

Let $\varepsilon_{\text{ecc}}$, $\varepsilon_{\text{lat}}$, and $\varepsilon_{\text{hash}}$ denote an adversary's forgery probabilities within a single active epoch ($\le 5$ actions or $\le 300\text{ s}$) against `NIST P-256`, `ML-DSA-65/87`, and one-time `SHA-256` `WOTS+`, respectively. Because every valid authorization must include $k$ signatures spanning at least two distinct families $F_1 \ne F_2$, a `2-of-3` hybrid ring (`P-256`, `ML-DSA`, `WOTS+`) satisfies:

$$\Pr[\text{forge}_{2\text{-of-}3}] \le \max_{F_1 \ne F_2}\!\left(\varepsilon_{F_1} \cdot \varepsilon_{F_2}\right)$$

Even against a quantum adversary capable of breaking elliptic curves completely ($\varepsilon_{\text{ecc}} = 1$), forging a `2-of-3` hybrid ring still requires breaking at least one post-quantum family ($\le \max(\varepsilon_{\text{lat}}, \varepsilon_{\text{hash}})$). In a `3-of-5` institutional ring containing at most one classical key (or a pure post-quantum pairing of `ML-DSA` and `WOTS+`), every valid quorum must include both a lattice signature and a hash signature, tightening the forgery bound to $\varepsilon_{\text{lat}} \cdot \varepsilon_{\text{hash}}$ and surviving even a simultaneous failure of elliptic curves and one post-quantum family.

Furthermore, if an attacker steals the host's chain key $CK_e$ during epoch $e$, as long as at least one of the $m \ge 2$ optical modules feeding $Q_{\text{mix}}$ at epoch $e + 1$ remains uncompromised ($c \le m - 1$), predicting the next chain key under the random oracle model for `SHAKE-256` is bounded by:

$$\Pr[\text{predict } CK_{e+1} \mid CK_e,\; c \le m - 1] \le \frac{q}{2^{256}}$$

Key secrecy therefore heals automatically within a single rotation step.

### 9.3 Consensus Finality Safety, Solvency, and Honest Equilibrium

1. **Two-Block Finality Safety:** Because each Quorum Certificate requires stake weight $\ge \lfloor \frac{2}{3} W_{\text{total}} \rfloor + 1$, finalizing two conflicting blocks at the same height $h$ requires an overlapping subset of finalizers holding at least:

$$W_{\text{equiv}} \ge 2\left(\left\lfloor \frac{2}{3} W_{\text{total}} \right\rfloor + 1\right) - W_{\text{total}} \ge \left\lfloor \frac{1}{3} W_{\text{total}} \right\rfloor + 1$$

   Whenever dishonest finalizers hold strictly less than one-third of total staked weight, conflicting finality has probability $0$.
2. **Pre-Locked Vault Solvency:** Because every accepted wager locks $\max_{\omega \in \Omega} \operatorname{Liability}(\omega)$ from available integer liquidity $V_{\text{avail}}$ before randomness is drawn—and single-wager risk never exceeds the Quarter-Kelly limit—total payouts can never exceed escrowed vault reserves:

$$\sum_{r} \operatorname{Payout}_r(\omega_r) \le \sum_{r} \max_{\omega \in \Omega} \operatorname{Liability}_r(\omega) \le V_{\text{escrowed}} \implies \Pr[\text{vault shortfall}] = 0$$

3. **Honest Dominance and Anti-Sabotage Equilibrium:** For any bonded participant (generator, CA, or Taproot guardian) posting collateral $B$ against maximum single-fault gain $G_{\text{cheat}}$, honest execution strictly dominates whenever $B > G_{\text{cheat}}$ and slashing pays `100%` Victim-First restitution. In Bot Vaults, bounding opposing side-bet payout $P_{\text{against}} \le C_{\text{first}} - 1$ guarantees that a creator who deliberately loses a match always incurs a net loss:

$$\mathbb{E}\!\left[\Delta W_{\text{throw}}\right] = P_{\text{against}} - C_{\text{first}} \le -1 < 0$$

---

## 10. Conclusion

We have presented a peer-to-peer cryptographic execution system that solves the trusted-origin and static-custody weaknesses beneath conventional blockchains, certificate authorities, and autonomous software. Unpredictability enters the ledger directly from independent optical shot-noise hardware screened continuously against drift, mixed with threshold recovery against selective walkouts, and mapped to target ranges with zero modulo bias. Driven by that physical entropy and one-second deterministic finality, long-lived keys evolve from static single-algorithm targets into self-healing, multi-family post-quantum rings that rotate every few actions and revoke globally within one second. Scoped session authorities and on-chain policy firewalls let humans and autonomous agents settle native assets across external Layer-1 chains without custodial bridges, while fixed collateral, oracle-free prepaid non-transferable utility credits, Victim-First restitution, and live dealerless games keep every guarantee continuously verified under real economic stakes.

---

## References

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

*Companion specifications: formal wire layouts, security games, and pinned contract digests are documented in the SP8DE Formal Yellow Paper (`SP8DE_Yellow_Paper_Formal.md`); deployment status, fuzzing logs, and external audit gates (`C-07`) are tracked in the Smart Contract Audit Dossier (`SP8DE_Smart_Contract_Audit_Dossier_v2.2.md`).*
