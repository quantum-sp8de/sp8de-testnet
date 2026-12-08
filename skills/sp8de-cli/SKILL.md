---
name: sp8de-cli
version: "2.2.0"
description: "Operate the unified offline-installable sp8de CLI v2.2.0 across host doctor checks, QCicada read-only hardware & Batch-A fleet audits, 3-Key Non-Loss onboarding & unsigned EEP-7 esr:// building, provably fair game scaffolding & 100k-round Monte Carlo audits, 12-contract WASM32 builds & property fuzzing, and Studio v0.7.0 local gateway serving."
role: developer_and_operator_cli
triggers:
  - "run the sp8de CLI"
  - "install sp8de CLI offline"
  - "build unsigned esr:// URI from CLI"
  - "run sp8de doctor or sp8de contracts fuzz"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python3 -m sp8de_cli verify --quick --json"
---

# Unified `sp8de` CLI Copilot (`v2.2.0`)

## Trigger Conditions

Activate this skill whenever an operator, player, or smart-contract developer wants to install or run the unified `sp8de` (`v2.2.0`) CLI for host diagnostics, `qrng.xyz` QCicada USB verification, `:7852` hardware bridge operation, 3-Key Non-Loss onboarding, unsigned `EEP-7 esr://` URI generation, provably fair game scaffolding/auditing, 12-contract Zig WASM32 compilation & fuzzing, or local Studio serving.

## Role Card

- **Target Surface:** Unified `sp8de` CLI (`pyproject.toml`, `./sp8de`, `sp8de.cmd`, `sp8de_cli/`).
- **Canonical Savanna `chain_id`:** `5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`.
- **Track-A M8 Freeze:** `25/25` frozen files verified (`sha256:064d89068ac97363fae6d737f4cafbcb8506c09955c53cca271579480f552120`).
- **Randomness Credit Model (`HR-04`):** `quant.random` and `qrandom.para` balances are strictly **prepaid non-transferable utility credits** with **stable utility pricing**.
- **Audit Status (`C-07`):** Internal static analysis and property fuzzers run locally; `C-07` External Third-Party Security Audit remains `OPEN — NOT YET COMPLETED`.

## Zero-Key-Visibility Safety Contract

1. **CLI-Wide `SecretFirewall` (`HR-01`):** Never pass private keys (`5H/5J/5K` WIF, `PVT_R1_`/`PVT_K1_`, `PW5`, PEM blocks, raw 64-hex scalars, or BIP-39 mnemonics) to `sp8de`. `sp8de` intercepts all secrets in RAM before `argparse`, logs zero secret bytes, and exits `2`.
2. **Supply-Chain & Subprocess Hygiene (`HR-02` / `VULN-01`):** Zero pipe-to-shell commands and zero `shell=True` calls. Always verify SHA-256 digests (`sp8de version --json`).
3. **Node & Hardware Isolation (`VULN-03`):** Never enable `eosio::producer_api_plugin`. Keep `:7852` (`sp8de hw bridge`) and `:8088` (`sp8de studio serve`) bound strictly to `127.0.0.1` loopback, with `0` OTP writes on physical QCicada sticks.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint 1 — Cold `@owner` vs Hot `@active` Separation:** Before creating a faucet account (`sp8de onboard faucet-check`), confirm the human holds `@owner` cold in Greymass Anchor while `@active` points to a distinct `PUB_R1_` public key (`@owner != @active`).
- **HITL Checkpoint 2 — Out-of-Band `esr://` Signing:** Every `sp8de onboard esr` and `sp8de game launch-esr` invocation emits an **unsigned** `esr://` URI. Pause for the human operator to review and sign inside Anchor or Quantra Hub.

## Step-by-Step Deployment Commands

### 1. Offline Editable Install & Version/M8 Check

```bash
python3 -m pip install --no-build-isolation --no-deps -e .
sp8de version --json
sp8de doctor --skip-network --json
```

### 2. QCicada Hardware, `:7852` Bridge & Batch-A Fleet Audit

```bash
sp8de hw status --json
sp8de hw test --self-test --json
sp8de hw bridge --self-test --json
sp8de hw fleet-audit --self-test --batch-id 101 --json
```

### 3. Onboarding, Faucet Validation & Unsigned `esr://` Generation

```bash
sp8de onboard status --skip-network --json
sp8de onboard ask --list-topics --json
sp8de onboard esr buy-credits --from alice1111111 --amount 10.0000 --credit-contract qrandom.para --json
```

### 4. Provably Fair Game Scaffolding, 100k-Round Audit & 12-Contract Fuzzing

```bash
sp8de game templates --json
sp8de game audit --self-test --json
sp8de contracts list --json
sp8de contracts fuzz --target arcade --iterations 500 --json
sp8de studio serve --self-test --json
```

## Mandatory Post-Deploy Verification

Run both the unified CLI verifier and node/cert deployment verifier before declaring completion:

```bash
sp8de verify --quick --json
python3 agent_skills/scripts/sp8de_deploy_verify.py --self-test --json
```
