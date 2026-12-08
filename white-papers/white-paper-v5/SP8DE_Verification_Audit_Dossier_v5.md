# SP8DE | VERIFICATION, MANIFEST & AUDIT DOSSIER (`SP8DE-VAD-v5.3`)
## *Cryptographic Release Attestations, Audit 07 & Phase 7 Traceability, Reproducible CI Gates & Pre-Mainnet Perimeter*

**Document ID:** `SP8DE-VAD-v5.3` (Volume IV of the SP8DE White Paper v5.3 Suite)
**Verified Snapshot Date:** `2026-11-28` (Live Savanna Testnet, Audit 07 & Phase 7 Governance Baseline)
**Companion Volumes:** [Volume I: Narrative White Paper (`SP8DE_White_Paper_v5.3.md`)](SP8DE_White_Paper_v5.3.md) · [Volume II: Technical Yellow Paper (`SP8DE_Technical_Yellow_Paper_v5.md`)](SP8DE_Technical_Yellow_Paper_v5.md) · [Volume III: Autonomous Bots & AI Agents Paper (`SP8DE_Bots_and_Agents_Paper_v5.3.md`)](SP8DE_Bots_and_Agents_Paper_v5.3.md)

---

## 1. Dual-Posture Cryptographic Release Integrity

SP8DE maintains strict isolation between the immutable **Track A (`M1–M8 / T-0`) Foundation** and **Track B (`Paradice v2`, Live Savanna Testnet, Multi-Chain AI Rails & Phase 7 Governance)**:

| Attestation Scope | Repository Paths | Verified Count | Integrity Invariant | Status (`2026-11-28`) |
|---|---|---:|---|---|
| **Frozen M8 Contract Core** | `code/EOS-smart-contracts/{spxmigrate,sp8depoker,qrandom}` + `contracts_eth/SPXBurnEscrow.sol` | `25` files | `SHA-256: 064d8906...` | **UNMODIFIED (`0` drift)** |
| **T-0 Release Manifest** | `RELEASE_MANIFEST_T0.json` (`M1–M8` showcase stack) | `134` files | `Merkle: c00a629c...` | **PASSED (`0` findings)** |
| **Vendored C/C++ Crypto Pins** | `cpp/third_party/SHA256SUMS` (`supranational/blst @ 80e8ff50`, `secp256k1 v0.7.1 @ 1a53f496`) | Pinned | Verified via `SHA256SUMS` | **LOCKED & VERIFIED** |
| **Track B Paradice & Governance** | `paradice`, `qrandom_paradice`, `agentguard`, `l1guardian`, `sp8de_htlc`, `spadegov`, `contracts_eth/Sp8de*.sol` | `14` contracts | `cpp_static_analyzer --profile paradice` | **PASSED (`0` blocking)** |

---

## 2. Reproducible Automated Verification Gate Matrix (`v5.3`)

Every engineering claim across Volumes I, II, and III is backed by deterministic local verification commands executable against the repository root:

| Verification Gate | Exact Verification Command | Recorded Result (`2026-11-28`) |
|---|---|---|
| **Full-Workspace Security Gate** | `python security/audits/gate_scanner.py --root . --require-m8-roots --paradice-prod --json` | **PASS (`1,071+` files scanned across `46` roots, `0` findings)** |
| **C++17 & Solidity Static Analyzer** | `python -m security.contract_audit.cpp_static_analyzer --root . --profile paradice` | **PASS (`14/14` contracts incl. `spadegov` & `sp8de_htlc`, `0` blocking)** |
| **Antelope C++17 Host & WASM32** | `ctest --output-on-failure && python scripts/build_contracts_wasm32_zig.py --json` | **PASS (`7/7` host executables + `9/9` WASM32 contracts incl. `spadegov.wasm` `54,074 B`, `0` WASI)** |
| **Ethereum Prague EVM Suite** | `forge test` (`SPXBurnEscrowV2`, `Sp8deAtomicSwap`, `Sp8deAgentPaymaster`, `Sp8deQuantumSmartAccount`) | **PASS (`31/31` tests, `0` skipped)** |
| **Native C++20 Core & Sidecars** | `ctest` across `20` C++20 libraries & `4` native HTTP/WS sidecar daemons (`:7852`, `:7855`, `:7860`, `:8765`) | **PASS (`20/20` library suites + static `.exe` builds)** |
| **Frontend, Non-Loss Custody & IDE** | `npm --prefix paradice_web run test && npm --prefix ide/vscode-sp8de-agent run package` | **PASS (`81/81` Vitest incl. `bip39_recovery` bit-exact `PUB_R1` parity, `esr://` & `66 KB` WASM + `sp8de-agent-0.2.0.vsix`)** |
| **Rust Quantra Desktop Hub** | `cargo test --manifest-path desktop/quantra_hub/src-tauri/Cargo.toml` | **PASS (`2/2` tests, `sign_governance_digest` IPC verified)** |
| **AgentSkills & Multi-Site SEO** | `python scripts/build_agent_skills.py --check && python scripts/build_seo_assets.py --check` | **PASS (`0` skill drift; `37` SEO & `llms.txt` files `0` drift)** |

---

## 3. Audit Remediation Traceability (`Phases 0–7`)

1. **Baseline & Phase 1–4A Closures (`SC-01..10`, `BE-01..06`, `C1–C8`):** Fixed `COMMIT_PREFLOP` bounds, seat-timeout fairness, bounded Antelope RAM pruning (`prunepool`/`prunetickets`/`pruneprops`), `ChaCha20-Poly1305` (`SP8DE_PARADICE_AEAD_V2`), 4-layer `SecretFirewall`, native `blst` (`294.7×`), `libsecp256k1 v0.7.1` 2-nonce MuSig2 + FROST, `libsp8de_hsm` (`TPM 2.0` / `CNG` / `PKCS#11`), `AntiKleptoSession`, and FIPS 203 `ML-KEM-768` (`33.1×`).
2. **Audit 07 & Phase 6 Hardening (`2026-11-25` – `2026-11-27`):**
   - **Phase 6A (`reggenhw2` & `usedqc51`):** Enforced live `0x51` `QCicada` frame Proof-of-Possession, persistent `usedqc51` frame anti-replay, `142 B` `SP8DE_ENCLAVE_VOUCHER_V1`, and `183 B` `SP8DE_QRNG_ENCLAVE_BIND_V1` binding.
   - **Phase 6B–6D (EVM Prague & Taproot Slashing):** Enforced explicit `EIP-2537` G1 subgroup checks (`0x000c`), `ERC-7562`-clean `Sp8deAgentPaymaster`, `token.code.length > 0` guards, `l1guardian::regvault` BIP-341 TapTweak verification, `35-day` guardian unbonding (`> 30-day` `OP_CSV` escape), `nonce_auth_sig_64b` anti-framing in `slashshare`, and `sp8de_htlc` `0 bps` cross-chain swaps.
3. **Phase 7 Governance, Non-Loss Key Custody & Branded IDE Extension (`2026-11-28` – `2026-11-29`):**
   - Implemented `spade.gov` (`spadegov.wasm`, `54,074 B`, `50,000.0000 SPX` proposer floor, cross-contract `qrandom.para::generators` bond weight, `__uint128_t` `5%/60%` & `10%/66.67%` thresholds, `locked_until_sec >= voting_ends_at` + `72h` unbonding anti-vote-hopping, `>= 48h` `eosio.msig` timelock) and zero-CDN `EEP-7 v2` (`esr://`) + ISO/IEC 18004 SVG QR + `Quantra Hub` enclave signing.
   - Remediated onboarding key-loss vectors (`KEY-LOSS-01..04`): replaced synthetic `@owner` fallback and 256-word truncation with 100% bijective 2,048-word BIP-39 + bit-exact NIST P-256 `PUB_R1_` & `BIP-86` Taproot derivation, mandatory 3-word quiz / offline `AES-256-GCM` vault check, external Greymass Anchor `RIPEMD-160` checksum verifier, atomic create-once `enclave_p256.pem` (`key_persisted` gate), `/claim/` destination account verification, and packaged `sp8de-agent-0.2.0.vsix`.

---

## 4. Verified Security Perimeter & Seven Pre-Mainnet Gates

![Plate 10 — Verified Execution Roadmap](assets/plate_10_three_horizon_roadmap.svg)

| Domain | Verified Today (`v5.3` Testnet Baseline) | Pre-Mainnet Closure / Explicit Boundary |
|---|---|---|
| **Photonic Entropy** | 2 live physical `QCicada` sticks (`QC00000111`, `QC00000554`) at `10,000 bps` health; `reggenhw2` PoP enrollment. | Close **(C-02)** per-batch hardware signing + cooldown `rekeygen` and **(C-03)** $\ge 3$ geographic operators over unified RNG bus; NIST tests verify *health*, not quantum origin alone. |
| **Mental Poker & Browser WASM** | Full-curve `66,234 B` `paradice_verifier_full.wasm` (`ABI v3`) verifies Ristretto255 DLEQ, Feldman & `SPZK_SHUF_V2` in browser. | Close **(C-01)** `rekeyslots` `PK_{j,i} - PK_{j,0}` DLEQ offset alignment for unstubbed live ElGamal showdowns. |
| **Savanna Light-Client & Swaps** | `0.5 s` blocks, `1.0 s` LIB, `sp8de.htlc` `0 bps` fee, `31/31` Prague EVM tests. | Close **(C-04)** explicit `parent_block_id == qc1_block_id` Spring `finality_data_t` digest linkage and **(C-05)** Spin & Go rejection sampling + live `buycred` burn sink. |
| **Governance & Authority Lock** | `spade.gov` C++17 suite + `/governance` `esr://` Anchor/Ledger + Quantra Hub live. | Close **(C-06)** multi-operator BP decentralization + `eosio.prods@active` (`15/21` `eosio.msig` + `48h` timelock) lock and **(C-07)** independent third-party security audit. |
