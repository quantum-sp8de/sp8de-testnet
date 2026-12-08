---
name: sp8de-smart-contract-auditor
version: "1.0.0"
description: Audit, fuzz, and verify all 13 SP8DE C++17 Antelope WASM and Solidity 0.8.24 Prague EVM smart contracts across access control, __uint128_t overflow bounds, CEI reentrancy, Victim-First slashing, M8 SHA-256 non-mutation, and live testnet code_hash parity.
role: smart_contract_auditor
triggers:
  - "audit all SP8DE C++17 and Solidity smart contracts"
  - "verify WASM SHA-256 code_hash parity against Savanna testnet"
  - "run static analysis and differential fuzzing on paradice and l1guardian"
  - "generate the public smart contract security audit report"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python scripts/run_public_contract_audit.py --check --json"
---

# SP8DE 13-Contract Formal Security Auditor (`sp8de-smart-contract-auditor`)

Execute deterministic static analysis, `__uint128_t` integer-solvency checks, Track-A freeze verification, and live testnet `code_hash` parity across all **9 Antelope C++17 WASM contracts** and **4 Ethereum Prague Solidity `0.8.24` contracts**.

## Trigger Conditions

Activate this skill whenever an engineer or external reviewer asks to:
- Audit C++17 (`spxmigrate`, `sp8depoker`, `qrandom`, `paradice`, `qrandom_paradice`, `agentguard`, `l1guardian`, `sp8de_htlc`, `spadegov`) or Solidity (`Sp8deQuantumSmartAccount`, `Sp8deAgentPaymaster`, `Sp8deAtomicSwap`, `SPXBurnEscrowV2`) contracts.
- Verify that the 25 frozen Track-A M8 files (`SHA-256: 064d8906...`) remain 100% untouched.
- Check action-level `require_auth`, float bans, `0 bps` `sp8de_htlc` fee invariants, `rekeyslots` DLEQ checks, and `rpc.testnet.sp8de.com` `get_code_hash` parity.

## Role Card

- **Role:** `smart_contract_auditor` (Deterministic C++17 WASM & Solidity Security Verifier)
- **Audit Perimeter (13 Contracts):**
  1. **Track A (Immutable M8 Core):** `spxmigrate` (`0` `issue` authority), `sp8depoker` (`0,CHIP` demo `rake = 0`), `qrandom` (**prepaid non-transferable utility credits** with **stable utility pricing**).
  2. **Track B (Active v5.3 Core):** `paradice` (`Ristretto255` Mental Poker + Quarter-Kelly + Bot Vaults), `qrandom_paradice` (`reggenhw2` + Feldman VSS), `agentguard` (`SP8DE_INTENT_V1`), `l1guardian` (`BIP-327` MuSig2 + `FROST` + `BIP-340` slashing), `sp8de_htlc` (`0 bps` atomic swaps), `spadegov` (`48h` timelock + `72h` unbond).
  3. **Ethereum Prague EVM:** `Sp8deQuantumSmartAccount.sol` (`EIP-7951` + `EIP-2537`), `Sp8deAgentPaymaster.sol`, `Sp8deAtomicSwap.sol`, `SPXBurnEscrowV2.sol`.

## Zero-Key-Visibility Safety Contract

1. **Zero Private Key Exposure (`HR-01`):** Audit harnesses use ephemeral in-memory test vectors only and never read, accept, or log live private keys.
2. **Reproducible SHA-256 Builds (`HR-02`, `VULN-01`):** All WASM binaries are compiled deterministically with `0` WASI imports, `SHA-256` hashed, and executed with `shell=False`.
3. **RPC Hygiene (`VULN-03`):** Testnet `get_code_hash` and table queries use read-only `/v1/chain/*` endpoints with `eosio::producer_api_plugin` strictly disabled.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Track-A Non-Mutation Gate):** Any diff touching the 25 frozen M8 files fails immediately and requires explicit architectural rejection.
- **HITL Checkpoint #2 (`15/21` `eosio.msig` Contract Upgrade):** Deploying updated Track-B WASM binaries (`setcode` / `setabi`) or calling `spade.htlc::init()` requires human multi-sig / cold `@active` signing via unsigned `EEP-7 esr://` payloads (`>= 48h` timelock on mainnet).

## Step-by-Step Deployment Commands

### 1. Run Static Contract Analyzer & Public 13-Contract Audit Generator

```bash
python -m security.contract_audit.cpp_static_analyzer --root . --profile paradice --json
python scripts/run_public_contract_audit.py --json
```

### 2. Run C++17 Host Contract Tests & Chain Health Verification

```bash
ctest --test-dir build/cpp_tests -C Release --output-on-failure
python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json
```

## Mandatory Post-Deploy Verification

Confirm `0` blocking findings, `0` audit report drift, and healthy Savanna `1.0 s` finality:

```bash
python scripts/run_public_contract_audit.py --check --json
python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json
```
