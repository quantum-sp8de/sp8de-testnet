# [INTERNAL DRAFT — DO NOT PUBLISH] SP8DE Execution Roadmap, Spin #4 Cutover & Pre-Mainnet Closures

> **Status:** Unpublished Internal Draft (`White paper V5/DRAFT_SP8DE_Roadmap_Paper.md` · `v2.3`).  
> Do not link from `sp8de.com` or publish to `sp8de_16.07.2024_2/whitepaper/` until the standalone Roadmap Paper is finalized.

---

## 1. Seven Pre-Mainnet Engineering & Audit Closures (`C-01..C-07`)

1. **(C-01 — CLOSED IN CODE):** Mental Poker per-slot `DLEQ(G, PK_{j,s} - PK_{j,0}, C_{1,s}, W_{j,s})` (`5,024 B` batch `SP8DE_REKEY_V2`) verified in `paradice.cpp::rekeyslots`, `74,968 B` WASM, and `< 2 ms` Zig JNI.
2. **(C-02 — CLOSED IN CODE):** Per-batch `QCicada` P-256 signature checks + `24h` (`86,400 s`) `rekeygen` cooldown (`genkeyrots`) preserving append-only hardware quarantine history.
3. **(C-03 — ACTIVE TESTNET OPS):** Expand physical `QCicada` hardware diversity to $\ge 3$ independent geographic operators prior to mainnet launch.
4. **(C-04 — CLOSED IN CODE):** Savanna 2-chain QC parent-block continuity (`parent_block_id == qc1_block_id` on Spring `finality_data_t`) enforced across `p0_daemon` and `Sp8deQuantumSmartAccount.sol`.
5. **(C-05 — CLOSED IN CODE):** Zero-bias **La Fortuna** 32-bit rejection sampling (`4,294,000,000` Spin & Go `2.85x`; `4,294,967,289` Roulette `M = 37`) + live `buycred` burn-on-use accounting across `500,000+` differential/property fuzz rounds.
6. **(C-06 — STAGED GOVERNANCE CUTOVER):** Transition contract authorities from `15-min` (`900 s`) active testnet multisig to `15/21` `eosio.prods@active` + `>= 48h` (`172,800 s`) `eosio.msig` timelock.
7. **(C-07 — OPEN — NOT YET COMPLETED):** Mandatory independent external third-party cryptographic and smart-contract security audit prior to mainnet value launch.

---

## 2. Spin #4 Deliverables & Three-Horizon Trajectory

* **Spin #4 (Immediate Next Engineering Milestone):**
  1. Deploy **`spade.cert`** (`regcorpca`, depth-32 `pubcertbatch` for up to $2^{32}$ IoT/mTLS certs, `142B` `bindworkload`, `1.0 s` `quarantine` revocation, `100%` Victim-First `slashca`, `$k \ge 2$` `ML-KEM-768` provisioning, and `SP8DE_SPACETIME_STAMP_V1` notarization).
  2. Wire live `rpc.testnet.sp8de.com` `push_transaction` signing across the 5-game **Android Casino APK** and web `/arcade/`.
  3. Publish standalone zero-dependency **`sp8de` CLI** PyPI distribution and execute the on-chain **`spade.{roul,arcade,bj21}`** + **`4,SPAX` / `4,QRC`** (*Quantum Randomness Credits*) symbol cutover.
* **Horizon 1 — Production Mainnet & *Paradice* Venue:** Close `C-03`, `C-06`, and `C-07` external audit; launch 24/7 dealerless **Paradice** pools and segregated Quarter-Kelly vaults.
* **Horizon 2 — Multi-Chain Autonomous Finance & Enterprise PKI (`spade.cert`):** Scale bridge-free EVM `ERC-4337` smart accounts, Bitcoin/Litecoin Taproot vaults, `0 bps` atomic swaps, and corporate PKI backed by **`4,SPAX`** bonds and **`4,QRC`** **prepaid non-transferable utility credits** with **stable utility pricing**.
* **Horizon 3 — Post-Quantum & Bell-Test Sovereignty:** Anchor loophole-free Bell-test (`DI-QRNG`) beacons and transition L1 signature envelopes to `FIPS 204 ML-DSA` / `FIPS 205 SLH-DSA`.
