# Chapter 13: Bridge-Free Multi-Chain AI Agent Rails (`agentguard`, `l1guardian`, EVM `EIP-2537` & Bitcoin Taproot)

While the Paradice Quantum Colosseum proves sub-second fairness and capital solvency under live adversarial fire, autonomous AI agents operating across Web3 must transact natively on **Ethereum / Base / Arbitrum** and **Bitcoin / Litecoin** without surrendering raw private keys to an LLM process or trusting a pooled lock-and-mint cross-chain bridge.

**SP8DE v5.0** turns its `1.0 s`-finality Savanna Layer-1 into a **sovereign multi-chain policy constitution**—enforcing hardware-isolated, dual-locked authorizations with **zero pooled bridge honeypot TVL** and unconditional cold Layer-1 escape hatches.

![Plate 04 — The 7-Link Fail-Closed Invisible Vault Citadel & Bridge-Free Sovereign Multi-Chain Rails](../assets/plate_04_invisible_vault.jpg)

---

## 13.1 Architectural Topology: Zero Pooled Bridge TVL

```mermaid
flowchart TB
    LLM["Autonomous AI Agent\n(Claude / OpenAI / LangChain / ElizaOS)"] -->|"Bearer Auth + Host/Origin Shield"| MCP["Native C++20 sp8de_mcp_proxy (:7860)\nABI uint256 Decode + Permit2 Ban + <1ms Kill-Switch"]
    MCP -->|"SP8DE_INTENT_V1 + calldata_hash"| GUARD["SP8DE agentguard.wasm\n1.0s Savanna Policy Ledger + Chain Bitmasks + 7d Recovery"]
    HSM["libsp8de_hsm Enclave (:7852)\nTPM 2.0 / CNG / PKCS#11 + AntiKleptoSession"] -->|"P-256 / MuSig2 Partial Sig"| MCP
    GUARD -->|"Mode B 288B BLS Proof + EIP-7951 P-256"| EVM["Ethereum / Base / Arbitrum\nSp8deQuantumSmartAccount.sol (ERC-4337 v0.7 + EIP-2537)\nUnconditional 30-Day Cold Escape Hatch"]
    GUARD -->|"BIP-327 2-Nonce MuSig2 + RFC 9591 FROST"| BTC["Bitcoin & Litecoin Native Taproot (P2TR)\n4,320-Block (~30-Day) OP_CSV Cold Escape"]
    BTC -.->|"Unauthorized Sig -> BIP-340 Fraud Proof"| L1G["SP8DE l1guardian.wasm\nPure-C++17 BIP-340 Schnorr Slashing"]
```

---

## 13.2 On-Chain Policy Brain (`code/EOS-smart-contracts/agentguard/`)

`agentguard.wasm` (`agentguard.hpp`, zero floating-point operations) stores each autonomous agent’s hardware enclave identity, multi-chain vault addresses, and hard spending constitution across three multi-index tables (`agentwallets`, `policies`, `intentlog`):

1. **Canonical `0`-Indexed Chain Bitmask (`1U << chain_tag`):**
   - `CHAIN_TAG_SP8DE = 0` (`0x01`), `CHAIN_TAG_EVM = 1` (`0x02`), `CHAIN_TAG_BTC = 2` (`0x04`), `CHAIN_TAG_LTC = 3` (`0x08`).
   - Exact bit-for-bit parity enforced across C++17 `agentguard`, native C++20 `sp8de_mcp_proxy`, and Python `infra/agent_proxy/mcp_policy_server.py`.
2. **Hard Spending, Velocity & Target Constitution (`policies`):**
   - Enforces `max_tx_units`, rolling `max_epoch_units` (`epoch_duration_sec = 86400`), `velocity_max_per_min` (`10` tx/min default), and sorted-pair SHA-256 Merkle target/selector allowlists (`allowed_targets_root`).
   - Unconditionally bans dangerous EVM selectors: `setApprovalForAll` (`0xA22CB465`) and `Permit2 approve` (`0x87517C45`), while capping ERC-20 `approve` (`0x095EA7B3`) and `increaseAllowance` (`0x39509351`).
3. **Instant Global Kill-Switch & Cold `@owner` Recovery:**
   - The human `@owner` can invoke `pauseagent` to freeze cross-chain co-signing globally within **`1.0 s`** (and `< 1 ms` locally inside `sp8de_mcp_proxy` returning `HTTP 423 Locked`).
   - Enclave key rotation requires a **`604,800 s` (7-day)** cold `@owner` timelock (`recovery_delay_sec`).
4. **Bit-Exact `SP8DE_INTENT_V1` Digest Binding:** Every approved intent writes an immutable `intentlog` entry binding `(agent_id, intent_nonce, chain_tag, amount_units, target_digest, calldata_hash, intent_hash)` so downstream relayers cannot alter a single byte of calldata after policy approval.

---

## 13.3 Native Ethereum Smart Accounts (`contracts_eth/Sp8deQuantumSmartAccount.sol`)

Compiled cleanly under **`solc 0.8.24`** (all 5 contracts under EIP-170 size limits), `Sp8deQuantumSmartAccount.sol`, `Sp8deAgentPaymaster.sol`, and `Sp8deAtomicSwap.sol` implement canonical **ERC-4337 v0.7 `PackedUserOperation`** execution (`validateUserOp`, `validatePaymasterUserOp`, `postOp`) without bridged IOUs:

| Constant / Precompile | Exact Address / Value | Verification Role |
|---|---|---|
| `P256_VERIFIER` (**EIP-7951 / RIP-7212**) | `0x0000...0100` | Verifies hardware enclave NIST P-256 signature with canonical low-`S` (`s <= P256_HALF_N`). |
| `MODEXP_PRECOMPILE` | `0x0000...0005` | Performs exact `mod p` reduction for on-chain RFC 9380 `expand_message_xmd`. |
| `BLS12_381_G1ADD` (**EIP-2537**) | `0x0000...000b` | Aggregates rotating SP8DE validator committee G1 keys (`MAX_COMMITTEE_SIZE = 256`). |
| `BLS12_381_G2ADD` (**EIP-2537**) | `0x0000...000d` | Adds mapped $\mathbb{G}_2$ points during on-chain RFC 9380 `hash_to_G2`. |
| `BLS12_381_MAP_FP2_TO_G2` (**EIP-2537**) | `0x0000...0011` | Maps $\mathbb{F}_{p^2}$ field elements to $\mathbb{G}_2$ with isogeny + cofactor clearing. |
| `BLS12_381_PAIRING` (**EIP-2537**) | `0x0000...000f` | Executes 2-pair verification $e(-G_1, \sigma_{\text{agg}}) \cdot e(PK_{\text{agg}}, H_{\mathbb{G}_2}(\text{intent})) == 1_{\mathbb{G}_T}$ over the `288 B` Mode B proof (`32 B signerBitmap || 256 B aggSigG2`). |
| **Calldata Guardrails** | `0xa22cb465` banned; `0x095ea7b3`, `0x39509351`, `0x87517c45` capped | Enforced identically on both `executeIntent` and ERC-4337 `validateUserOp` alongside `maxValueWeiPerTx`. |
| **Sovereign Cold Escape Hatch** | `KEY_ROTATION_DELAY = 7 days`; `LIVENESS_ESCAPE_DELAY = 30 days` + `7 days` window | Even if SP8DE consensus vanished offline permanently, the cold human owner rescues ETH and all ERC-20 tokens (`0xa9059cbb`) unilaterally on Ethereum L1. |

---

## 13.4 Native Bitcoin & Litecoin Taproot (`libsp8de_taproot` & `l1guardian.wasm`)

1. **Key-Path Spend (`2-of-2` BIP-327 MuSig2 + RFC 9591 FROST):**
   - Native C++20 **`libsp8de_taproot`** links SHA-256-pinned **`libsecp256k1 v0.7.1 @ 1a53f496`** (`8/8` differential parity vs. `infra/l1_relayer/btc_taproot_frost.py`).
   - Enforces **BIP-327 `nu = 2` single-use nonce pairs** (`R = R_1 + b \cdot R_2`) eliminating ROS multi-session forgery; legacy single-nonce signing fails closed.
   - The second MuSig2 co-signer is SP8DE’s **`t`-of-`n` RFC 9591 FROST guardian committee** (Feldman VSS + deterministic cheater attribution), producing clean single-signature-lookalike `P2TR` spends (`bc1p...` / `ltc1p...`) plus Schnorr adaptor atomic swaps.
2. **Script-Path Sovereign Escape (`4,320`-Block `OP_CSV`):** Every Taproot MAST script tree embeds a unilateral **`4,320`-block (`~30-day`) `OP_CHECKSEQUENCEVERIFY`** leaf spendable solely by the owner’s offline cold key.
3. **Permissionless On-Chain BIP-340 Fraud-Proof Slashing (`l1guardian.wasm`):**
   - Guardians post a mandatory **`MIN_GUARDIAN_BOND_SPX = 50,000.0000 SPX`** bond (`guardians` table).
   - `l1guardian.cpp` includes a zero-dependency pure-C++17 **`verify_bip340_schnorr_cpp`** verifier binding `sighash_32b == intentlog.calldata_hash`. If any guardian signs a Bitcoin/Litecoin transaction not authorized by a finalized `agentguard` intent, *anyone* can submit the offending `(r, s, sighash)` signature to slash the rogue guardian’s bond automatically (`100%` victim restitution first, then `50/30/20` split).

---

## 13.5 Native MCP Proxy (`:7860`), `Quantra Desktop Hub` & `agent_skills/`

- **Standalone Native C++20 `sp8de_mcp_proxy` (`:7860/mcp`):** Serves JSON-RPC 2.0 Model Context Protocol tool calls directly to Claude, OpenAI, LangChain, and ElizaOS with mandatory `--bearer-token-file` authentication (`HTTP 401`), strict `Host`/`Origin` DNS-rebinding rejection (`HTTP 403`), native `libsp8de_enclave` `sp8de_policy_check_evm_calldata` ABI `uint256` inspection, and `< 1 ms` `sp8de_emergency_pause_agent` halt (`HTTP 423`).
- **`Quantra Desktop Hub` (Tauri v2):** Lightweight desktop console supervising all native C++20 sidecars (`:7852`, `:7855`, `:7860`) via `ManagedSidecars` + Secret Firewall (`desktop/quantra_hub/src-tauri/src/main.rs`), providing 1-click Savanna validator startup and in-GUI `QCicada` USB binding.
- **`agent_skills/` Library (`Apache-2.0`):** Seven canonical `SKILL.md` modules (`sp8de-preflight-doctor`, `sp8de-deploy-{observer,validator,generator,testnet-cluster}`, `sp8de-connect-ai-agent-wallet`, `sp8de-ops-troubleshoot-and-upgrade`), zero-key `sp8de_deploy_mcp.py`, and 15 generated Cursor/Codex/prompt adapters (`18/18` eval & red-team tests passing).
