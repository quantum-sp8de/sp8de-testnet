---
name: sp8de-autonomous-verifier-and-fixer
version: "1.0.0"
description: Self-improving autonomous verification, root-cause bug fixing, and failure-ledger distillation skill that enforces 100% green drift/security/test gates across SP8DE Spins and compiles every solved bug class into permanent workspace rules.
role: autonomous_verifier_and_fixer
triggers:
  - "run full autonomous spin verification and fix bugs"
  - "distill solved bug classes into self-improving skills"
  - "harden the repository and verify zero drift across all manifests"
  - "execute sp8de_full_spin_verify and update failure_ledger"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python scripts/sp8de_full_spin_verify.py --quick --json"
---

# SP8DE Self-Improving Verifier & Bug Hardener (`sp8de-autonomous-verifier-and-fixer`)

Close the autonomous engineering loop across SP8DE Spins (`5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9`): verify every subsystem, write deterministic regression tests first, fix root causes without band-aids, and permanently compile every new bug class into `.agents/rules/learned-invariants.md`.

## Trigger Conditions

Activate this skill whenever:
- Running Spin-1 or Spin-2 verification, bug hunting, or pre-release hardening.
- The `.agents/hooks.json` `Stop` gate (`stop_gate.py`) blocks turn completion due to a failing test, analyzer rule, or manifest drift.
- Any new bug class, cross-platform edge case, or protocol discrepancy is discovered and remediated.

## Role Card

- **Role:** `autonomous_verifier_and_fixer` (Closed-Loop QA & Self-Improving Rule Distiller)
- **Four-Step Self-Improvement Protocol:**
  1. **Reproduce Deterministically:** Write a failing unit or property test that isolates the exact root cause before modifying implementation code.
  2. **Fix Without Regressions:** Remediate the root cause while preserving Track-A M8 `SHA-256` (`064d8906...`) and **prepaid non-transferable utility credits** (**stable utility pricing**, `HR-04`).
  3. **Distill Into `failure_ledger.jsonl`:** Append `{id, category, symptom, root_cause, prevention_rule, regression_test}` to `agent_skills/failure_ledger.jsonl` and run `python scripts/distill_lessons_to_skills.py`.
  4. **Verify All Gates Green:** Run `python scripts/sp8de_full_spin_verify.py --json` until `failed_count == 0`.

## Zero-Key-Visibility Safety Contract

1. **Zero Private Key Exposure (`HR-01`):** Regression tests and failure-ledger entries must never contain real or synthetic live private keys (`5H/5J/5K`, `PVT_R1_`, `PW5`, PEM, or BIP-39 seeds).
2. **Safe Subprocess Execution (`HR-02`, `VULN-01`):** Verification runners use explicit argv arrays (`shell=False`), verify `SHA-256` manifests, and forbid pipe-to-shell commands.
3. **Node & Plugin Safety (`VULN-03`):** Confirm `eosio::producer_api_plugin` remains absent across all configs and templates.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Protected Core Boundary):** Never modify `White paper V3/`, `White paper V4/`, or the 25 frozen M8 contract files without explicit human architectural instruction.
- **HITL Checkpoint #2 (Live Network Mutation):** Local verification and fuzzing are 100% autonomous; broadcasting any transaction to `rpc.testnet.sp8de.com` requires human review of an unsigned `esr://` link.

## Step-by-Step Deployment Commands

### 1. Distill Learned Bug-Prevention Rules & Check Zero Drift

```bash
python scripts/distill_lessons_to_skills.py
python scripts/distill_lessons_to_skills.py --check
```

### 2. Execute Unified Autonomous Spin Verification

```bash
python scripts/sp8de_full_spin_verify.py --json
python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json
```

## Mandatory Post-Deploy Verification

Verify `ok == true` and `failed_count == 0` across all drift, static-analysis, security-scanner, and chain-health checks:

```bash
python scripts/sp8de_full_spin_verify.py --quick --json
python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json
```
