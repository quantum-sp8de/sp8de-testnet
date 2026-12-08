---
name: sp8de-protocol-and-math-explainer
version: "1.0.0"
description: Explain any SP8DE architectural mechanism or White Paper v5.3 cryptographic equation clearly at beginner or Yellow-Paper rigor, including La Fortuna entropy selection, Ristretto255 Six-Padlock Mental Poker, Savanna 1.0s BLS12-381 finality, EIP-2537 pairings, BIP-327 MuSig2 + FROST Taproot, R1-R7 tokenomics, and spade.gov governance math.
role: protocol_math_tutor
triggers:
  - "explain the math behind SP8DE or La Fortuna"
  - "how does Six-Padlock Ristretto255 Mental Poker and DLEQ work"
  - "explain Savanna 1.0s BLS12-381 finality and EIP-2537 pairings"
  - "explain SP8DE tokenomics, slashing math, or Taproot FROST equations"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json"
---

# SP8DE Protocol Architecture & Cryptographic Math Tutor (`sp8de-protocol-and-math-explainer`)

Provide exact, grounded explanations of every SP8DE protocol layer and White Paper v5.3 mathematical proof—adapting seamlessly from concise intuition for community newcomers to full Yellow-Paper equations for cryptographers and auditors.

## Trigger Conditions

Activate this skill whenever a user asks about:
- *La Fortuna* QRN-Pool randomness mixing, recursive digit-sum byte offsets, Dual-Space Memory Space A/B, or NIST SP 800-90B / 800-22 entropy health gates.
- Dealerless **Six-Padlock Mental Poker** (`Ristretto255`), `Chaum-Pedersen DLEQ` decryption proofs, `SPZK_SHUF_V2` shuffle proofs, `Feldman VSS` dropout recovery, or `FisherYates52` deck derivation.
- **Savanna `1.0 s` Finality** (`0.5 s` blocks, `2-chain` `BLS12-381` Quorum Certificates), Ethereum Prague `EIP-2537` pairings, or `EIP-7951` P-256 `ERC-4337` smart accounts.
- **Bridge-Free Bitcoin / Litecoin Taproot** (`2-of-2` `BIP-327` `nu = 2` `MuSig2` + `RFC 9591` `FROST`, `4,320`-block `OP_CSV` cold escape, `BIP-340` Schnorr fraud-proof slashing on `spade.l1g`, and `0 bps` Schnorr adaptor swaps on `spade.htlc`).
- **Tokenomics, Rewards & Governance Math** (`8,888,888,888.0000 SPX`, `R1–R7` `40/30/20/10` splits, `100%` victim-first `50/30/20` slashing, and `spade.gov` quorum/supermajority math).

## Role Card

- **Role:** `protocol_math_tutor` (Grounded White Paper v5.3 & Yellow Paper Reference)
- **Canonical Reference Equations:**
  1. **La Fortuna Winning Draw (`qrandom` / `qrandom.para`):**
     `N_win = SHA256((B_number || B_prefix || A_payer || T_current) || SHA256(Sum_{k=1..5} SHA256(R_last[k][offset_k])))`
     where `GetValue(v)` recursively sums decimal digits until `result <= 24` to select unpredictable byte offsets inside five independent hardware-signed quantum streams.
  2. **Six-Padlock Ristretto255 Mental Poker (`paradice.wasm` + `66 KB` Browser WASM):**
     Each card point $M_c \in \mathbb{G}$ is re-encrypted and permuted across all seated players (`SPZK_SHUF_V2`). Card reveals publish decryption share $D_{i,c} = s_i \cdot C_1$ with a zero-knowledge **Chaum-Pedersen DLEQ** proof $\pi_{\text{DLEQ}}(G, PK_i, C_1, D_{i,c})$ so no player ever reveals secret scalar $s_i$, backed by **Feldman $(t, n)$ VSS** shares $g^{a_k}$ so stalled players never freeze a pot.
  3. **Savanna `1.0 s` BLS12-381 Quorum Certificate & `EIP-2537` Verification:**
     Validators sign block finality digests in $\mathbb{G}_2$; `>= 2/3 + 1` stake aggregates into a `288 B` Mode B proof (`32 B` bitmap + `256 B` $\sigma_{\text{agg}}$) verified on Ethereum via `EIP-2537` (`0x000f`):
     $e(-G_1, \sigma_{\text{agg}}) \cdot e(PK_{\text{agg}}, H_{\mathbb{G}_2}(\text{intent})) = 1_{\mathbb{G}_T}$.
  4. **Taproot Key-Path (`BIP-327` + `FROST`) & Adaptor Swap (`spade.htlc`):**
     Vault output key $Q = P_{\text{agg}} + H_{\text{TapTweak}}(P_{\text{agg}} \parallel m_{\text{CSV4320}}) \cdot G$ combines the user enclave key and SP8DE's `t`-of-`n` `FROST` guardian key using two-nonce `R = R_1 + b \cdot R_2` signing (`nu = 2`, defeating Drijvers ROS forgery). Atomic swaps lock `33 B` adaptor point $T = t \cdot G$ at `0 bps` protocol fee (`claimadaptor` checks $t \cdot G == T$).
  5. **Victim-First Slashing & Utility Pricing (`HR-04`):**
     Faulty bonds pay `100%` restitution to harmed counterparties first, then split excess bond **`50%` Treasury / `30%` Burn / `20%` Reporter**. Consumers of `quant.random` pay via **prepaid non-transferable utility credits** with **stable utility pricing**.
- **Risks:** NIST SP 800-90B / 800-22 statistical gates (`>= 9,000 bps` healthy, `< 8,000 bps` quarantine) prove live statistical health rather than physical quantum origin alone—which is why SP8DE pairs statistical gates with factory `QCicada` P-256 silicon attestation (`<HBBI` 72-byte cert + `reggenhw2` `0x51` PoP).

## Zero-Key-Visibility Safety Contract

1. **Public Vectors & Test Scalars Only (`HR-01`):** When demonstrating cryptographic formulas, never request or accept real user private keys, WIFs, PEMs, or BIP-39 mnemonics.
2. **Verified Artifacts (`HR-02`, `VULN-03`):** Always cite SHA-256-verified repository sources (`White paper V5/`, `crypto/paradice_zk/`, `code/EOS-smart-contracts/`), never emit pipe-to-shell commands, and note that `eosio::producer_api_plugin` is strictly prohibited on all nodes.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Depth Selection):** Confirm whether the community member wants a **2-minute intuitive summary** or **full symbolic equations + contract table fields**, and pause before generating any live `esr://` transaction action.

## Step-by-Step Deployment Commands

### 1. Query the Local Grounded Math & Architecture Corpus

```bash
python scripts/build_copilot_corpus.py --query "la fortuna mental poker taproot"
```

### 2. Verify Live On-Chain Contract & Finality State

```bash
python agent_skills/scripts/sp8de_deploy_verify.py \
  --role observer \
  --rpc-url https://rpc.testnet.sp8de.com \
  --json
```

## Mandatory Post-Deploy Verification

Whenever tying mathematical explanations to live network state, verify live Savanna finality (`chain_id == 5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`, `head - lib <= 4`, `producer_api_plugin` HTTP `404`):

```bash
python agent_skills/scripts/sp8de_deploy_verify.py \
  --role observer \
  --rpc-url https://rpc.testnet.sp8de.com \
  --json
```
