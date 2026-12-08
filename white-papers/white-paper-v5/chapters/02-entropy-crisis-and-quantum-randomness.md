# Chapter 2: The Entropy Crisis (2018–2026) & Photonic Quantum Randomness

![Plate 06 — Shattering Clockwork PRNG vs. Born-Rule Photonic Beam-Splitter](../assets/plate_06_prng_vs_born_rule.jpg)

Cryptographic protocols, digital asset custody, and provably fair games rely on an implicit axiom: **that secret keys, nonces, and game seeds are drawn from uniform, unpredictable distributions.** Over the past decade, failures of that single axiom—cataloged under `CWE-330` (*Use of Insufficiently Random Values*) and `CWE-338` (*Use of Cryptographically Weak PRNG*)—have caused billions of dollars in irreversible losses across both Web2 infrastructure and Web3 smart contracts.

---

## 2.1 Empirical Taxonomy of RNG Cyber-Attacks (2018–2026)

| Year | Incident / Vulnerability | Attack Surface | Documented Impact | Root Cryptographic / Entropy Defect |
|---:|---|---|---|---|
| **2018** | **`EOS.WIN` & 8 EOS Casinos** *(PeckShield)* | On-Chain Casino RNG | **`170,503.5 EOS`** drained | Outcome derived from observable `txid`, block height, block prefix, and deferred-tx slot ordering. |
| **2021** | **Larva Labs *Meebits*** | Smart-Contract Mint RNG | **`~\$765,000`** sniped | Deterministic on-chain state paired with proxy-contract `revert()` ("rerolling" unfavorable traits). |
| **2021–23** | **Global IoT RNG Fiasco** *(Bishop Fox)* | Embedded Hardware RNG | Millions of weak device keys | Unchecked raw hardware peripheral reads lacking continuous `NIST SP 800-90B` health screening. |
| **2022** | **Profanity Vanity Exploit** *(Wintermute)* | Wallet Key Generation | **`\$160,000,000+`** drained | `MT19937` PRNG seeded from a single 32-bit `std::random_device` word ($2^{32}$ brute-force space). |
| **2023** | **Chrome / V8 `Math.random()` Crack** | JS Runtime (`xorshift128+`) | Full state recovery in `< 10 ms` | 5 consecutive float outputs solved via Microsoft `Z3` SMT theorem prover to predict all future rolls. |
| **2023** | **Trust Wallet WASM** *(`CVE-2023-31290`)* | Browser Extension Keygen | **`~\$170,000`** swept | WebAssembly wallet core seeded `MT19937` with 32-bit entropy. |
| **2023–24** | **"Milk Sad"** *(`Libbitcoin bx`, `CVE-2023-39910`)* | Multi-Chain BIP-39 Seeds | **Multi-million USD** cross-chain | `bx seed` initialized Mersenne Twister solely with 32-bit Unix epoch seconds. |
| **2023** | **"Randstorm"** *(Unciphered)* | Legacy Browser Wallets | **`\$1.4B – \$2.1B`** at risk | `JSBN SecureRandom()` silently degraded to weak browser `Math.random()` state (`2011–2015`). |
| **2024** | **PuTTY NIST P-521 Bias** *(`CVE-2024-31497`)* | ECDSA Signature Nonces | Full key extraction in `~60` sigs | Top **9 bits** of 521-bit deterministic ECDSA nonces biased to zero, defeated via LLL/BKZ lattice reduction. |
| **2025–26** | **"Ill Bloom" (`CVE-2026-71851`) & `glibc` Fork (`CVE-2025-0577`)** | Wallet SDKs & OS `getrandom()` | Automated multi-chain sweeps | `CryptoJS.lib.WordArray.random()` fallback to `Math.random()` Multiply-With-Carry; post-fork PRNG buffer reuse. |

### Four Structural Lessons Enforced Across SP8DE v5.0
1. **Block Headers Are Public Coordination Anchors, Never Standalone Entropy:** High-speed `0.5 s` blocks (`EOS.WIN` lesson) require mixing post-commitment block headers with **independent hardware-signed quantum words** via *La Fortuna* and threshold Shamir secrets.
2. **Eliminate Silent Software Fallbacks (`prng_fallback_used == False`):** *Randstorm* and *Ill Bloom* occurred because libraries degraded silently to `Math.random()` or OS PRNGs when primary entropy failed. SP8DE's `buffer_manager.py` and `paradice.app` enforce a strict **fail-closed pause**—forbidding `SystemRandom` (`L3` exclusion) under all operating conditions.
3. **Eliminate Narrow Seeds & Biased Nonces:** Hardware signing inside `sp8de-hw-daemon` uses RFC 6979 deterministic + quantum-hedged nonces with strict canonical **low-`S` (`1 <= s <= N/2`)** enforcement, while card/dice sampling uses 32-bit rejection sampling (`< 2^32 - (2^32 mod span)`), guaranteeing zero modulo or lattice bias.
4. **Continuous Runtime Health Screening Over One-Time Lab Certificates:** As *Bishop Fox* proved, physical sensors can suffer thermal drift, optical degradation, or undervoltage faults years after factory certification. Every single quantum frame must pass inline health verification *before* entering on-chain state.

---

## 2.2 Quantum Photonics & Born-Rule Indeterminacy

Classical True Random Number Generators (TRNGs) sample chaotic macroscopic processes—such as avalanche diode thermal noise or ring-oscillator jitter—whose underlying Hamiltonian evolution remains classically deterministic and potentially susceptible to electromagnetic injection or substrate coupling.

**Photonic Quantum Random Number Generators (QRNGs)** extract entropy directly from elementary quantum-optical processes governed by **Born's rule**. For a prepared photonic state $|\psi\rangle = \sum_i c_i |\phi_i\rangle$ measured in orthonormal detector basis $\{|\phi_i\rangle\}$, the probability of observing outcome $i$ is:

$$P(i) = |\langle \phi_i | \psi \rangle|^2$$

Under standard quantum mechanics (validated via Bell-inequality violations ruling out local hidden-variable theories), individual measurement outcomes possess **intrinsic physical indeterminacy** prior to photodetection:
- **`qrng.xyz` (`Crypta Labs QCicada`) Silicon:** Compact USB photonic modules measuring calibrated optical shot-noise fluctuations across high-sensitivity photodiode arrays at megabit-per-second throughput, paired with hardware `NIST P-256` (`secp256r1`) cryptographic signing and laboratory certification under **NIST SP 800-90B**, **NIST SP 800-22**, and **`TESTU01` (`BigCrush`)**.
- **Enterprise Multi-Vendor Support:** Native driver compatibility with Swiss **ID Quantique (`Quantis`)** PCIe/USB photonic appliances (`pyquantis`), preventing single-vendor hardware monoculture.

---

## 2.3 The 4-Gate Continuous NIST Immune System & 20-Feature ML Drift Layer

In White Paper v5.0, SP8DE upgrades the M5 `PerSubmissionEntropyDaemon` into **Pipeline A of `paradice_ml_validator`** ([Chapter 09](09-system-build-offchain-ui-and-p0-verification.md)), enforcing four sequential deterministic consensus gates plus an advisory machine-learning drift detector on every generator submission:

```mermaid
flowchart LR
    CHIP["QCicada / Quantis USB\n(Photonic Core + Sealed P-256)"] -->|"32B+ Frame + SIG_R1"| G1["Gate 1 (G_sig): 72B <HBBI CA Cert\n+ Low-S P-256 Sig + >= 100k SPX Bond"]
    G1 -->|"Valid"| G2["Gate 2 (G_replay): Monotonic seq_num\n+ 16,384-Ring + 2^20-Bit 7-Hash Bloom"]
    G2 -->|"Fresh"| G3["Gate 3 (G_90B): Inline NIST SP 800-90B\nRCT + APT + Shannon >= 7.90 + H_inf >= 0.75"]
    G3 -->|"Pass"| POOL["quant.random / qrandom_paradice\n(QRN-Pool & Feldman VSS Tickets)"]
    G3 -->|"Hard Fault"| QUAR["Immediate auditqrng(0 bps, hard_fault=true)\nInstant On-Chain Quarantine"]
    POOL --> G4["Gate 4: 163,840-Bit Sliding Window\n15-Test NIST SP 800-22 + 20-Feature XGBoost/IF"]
    G4 -->|"Quality Update"| HYST["Q_raw < 8000 bps -> Quarantined\n3x Consecutive >= 9000 bps -> Restored"]
```

### Formal Gate Equations & Thresholds
1. **Gate 1 (`G_sig` $\in \{0,1\}$) — Hardware Provenance & Canonical Low-`S`:** Verifies the 72-byte `<HBBI` certificate signed by **Protocol CA (`NativeHardwareCASigner` TPM/CNG/PKCS#11 or Argon2id v3)**, active on-chain bond `bond_spx >= 100,000.0000 SPX`, and canonical low-`S` ECDSA-P256 signature (`1 <= s <= P256_ORDER / 2`) over `"SP8DE_QCICADA_SUBMISSION_V1" || u8(len(acct)) || acct || u32be(serial) || u64be(seq_num) || u16be(len(raw)) || raw` (`len(raw) >= 32 B`).
2. **Gate 2 (`G_replay` $\in \{0,1\}$) — Anti-Replay & Sequence Monotonicity:** Requires `seq_num > last_seq_num` and zero collision against both a `16,384`-digest sliding ring buffer and a $2^{20}$-bit, 7-hash SHA-256 Bloom filter.
3. **Gate 3 (`G_90B` $\in \{0,1\}$) — Inline Per-Packet NIST SP 800-90B Health:**
   - **Repetition Count Test (`RCT`):** Cutoff $C = 31$ ($\alpha = 2^{-30}$), catching stuck optical lines instantaneously.
   - **Adaptive Proportion Test (`APT`):** Window $W = 512$ bits ($C = 325$ binary / $311$ byte-level), detecting localized bias bursts.
   - **Min-Entropy & Byte Density:** Enforces empirical byte Shannon entropy $H_1 \ge 7.90\text{ bits/byte}$ and non-IID min-entropy:
     $$H_\infty = \min\!\left(H_{\infty,\text{MCV}},\; H_{\infty,\text{Markov-128}}\right) \ge 0.75\text{ bits/bit}$$
     Any Gate 3 failure blocks pool insertion (`0` degraded bits written) and dispatches an immediate emergency quarantine (`quality_raw_bps = 0, hard_fault = true`).
4. **Gate 4 — 15-Test NIST SP 800-22 Sliding Window & Hysteresis State Machine:** Across `4 × 40,960 = 163,840`-bit windows, validators evaluate all 15 NIST SP 800-22 Rev. 1a tests (`Monobit`, `Block Frequency`, `Runs`, `Longest Run`, `Binary Matrix Rank`, `DFT Spectral`, `Non-Overlapping Template`, `Overlapping Template`, `Maurer's Universal`, `Linear Complexity`, `Serial`, `Approximate Entropy`, `Cumulative Sums`, `Random Excursions`, `Random Excursions Variant`) to compute consensus-deterministic integer quality in basis points (`0..10000`):

$$Q_{\text{raw}} = G_{\text{sig}} \cdot G_{\text{replay}} \cdot G_{\text{90B}} \cdot \left\lfloor 10000 \cdot \left(0.50\, S_{\text{pass}} + 0.30\, S_{\text{unif}} + 0.20\, S_{\text{fresh}}\right) + 0.5 \right\rfloor$$

   - **Quarantine Rule:** $Q_{\text{raw}} < 8000\text{ bps} \implies \text{quarantined} = \texttt{true},\; Q_{\text{eff}} = 0,\; \text{recovery\_streak} = 0$.
   - **3-Epoch Hysteresis Recovery:** While quarantined, $Q_{\text{eff}}$ remains `0` until the device achieves $Q_{\text{raw}} \ge 9000\text{ bps}$ across **three consecutive epochs** ($\text{recovery\_streak}: 0 \to 1 \to 2 \to 3$); any epoch $< 9000\text{ bps}$ resets the streak to `0`.
   - **20-Feature ML Early-Warning Layer:** In parallel, a SHA-256-pinned **XGBoost / Isolation-Forest** model scores `[15 SP 800-22 p-values, H_MCV, H_Markov_128, byte_shannon, S_pass, S_unif]` to raise early `GeneratorMLDriftWarning` telemetry and trigger $10^6$-bit deep audits without introducing floating-point consensus non-determinism.

---

## 2.4 The 7-Day `QRN-Pool` Buffer & Zero-Latency Hot-Spare Failover

To guarantee uninterrupted casino and enterprise liveness across regional fiber cuts or hardware maintenance without ever resorting to software PRNGs:
- **7-Day Rolling Depth (`7,056,000` `uint16` Words):** Sized for `201,600` 5-word *La Fortuna* draws/day (`1,411,200` draws over 7 days), monitored under four deterministic watermarks: `CRITICAL (< 3.0 d)`, `LOW (< 7.0 d)`, `TARGET (7.0–8.5 d)`, and `HIGH (>= 8.5 d)`.
- **Pre-Staked Hot Spares (`qcicada.sp1`, `qcicada.sp2`):** Bonded with `150,000.0000 SPX` each and promoted automatically by `buffer_manager.py` in `promotion_latency_epochs == 0` whenever active supply dips below `LOW`—verified in live `IR-03` drills sustaining **`20.004` days (`4.03M+` draws)** of continuous quantum reserve.
