---
name: sp8de-connect-ai-agent-wallet
version: "1.0.0"
description: Connect an autonomous AI agent (Claude Desktop, Antigravity, Cursor, OpenAI, LangChain, ElizaOS) to SP8DE, Ethereum EIP-7951, and Bitcoin Taproot via Zero-Key-Visibility sp8de-hw-daemon and MCP AgentPolicyProxy with Merkle allowlists, spend caps, and a mandatory 1.0s pauseagent kill-switch drill.
role: ai_wallet
triggers:
  - "connect my AI agent wallet to SP8DE"
  - "set up SP8DE MCP policy proxy"
  - "configure Zero-Key-Visibility crypto wallet for Claude or ElizaOS"
  - "set up agentguard Merkle allowlist and spend caps"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json"
---

# SP8DE Zero-Key-Visibility AI Agent Wallet (`sp8de-connect-ai-agent-wallet`)

Give your trading, gaming, or treasury AI agent multi-chain transaction capability (`SP8DE` + `Ethereum EIP-7951` + `Bitcoin/Litecoin Taproot`) through `sp8de-hw-daemon` (`127.0.0.1:7852`) and `infra/agent_proxy/mcp_policy_server.py` (`127.0.0.1:7860/mcp`) while guaranteeing the LLM **never** sees a private key, seed phrase, or unrestricted approval path.

## Trigger Conditions

Activate this skill whenever an operator asks to:
- Wire Claude Desktop, Antigravity, Cursor, Codex, OpenAI Agents, LangChain, or ElizaOS to an SP8DE multi-chain agent wallet.
- Configure `spade.guard` (`agentguard`) sorted-pair SHA-256 Merkle target/selector allowlists, per-tx/24h SPX caps, and 60s velocity limits.
- Execute the mandatory pre-flight `1.0 s` `pauseagent` kill-switch drill and negative `setApprovalForAll` rejection test.

## Role Card

- **Role:** `ai_wallet` (Zero-Key-Visibility Local Enclave + MCP `AgentPolicyProxy`)
- **Hardware Minimum:** Any workstation or container (`1+ vCPU`, `2+ GB RAM`); optional physical `QCicada` USB stick for hardware split-entropy seeding (`HKDF(QCicada || Host_OS)`)
- **Network Exposure:** **Strictly loopback only** (`127.0.0.1:7852` enclave IPC, `127.0.0.1:7860/mcp` MCP proxy). Refuses non-loopback binds (`0.0.0.0`), enforces strict `Host` DNS-rebinding allowlist, `Origin` CSRF validation, and mandatory `Authorization: Bearer <32B-hex>` constant-time auth.
- **Policy Guardrails:**
  - Unconditional ban on `setApprovalForAll` (`0xa22cb465`) and Permit2 unbounded `approve` (`0x87517c45`)
  - ABI-decoded ERC-20 `approve` (`0x095ea7b3`) / `increaseAllowance` (`0x39509351`) capped strictly at `<= max_tx_units`
  - Sorted-pair SHA-256 Merkle contract/selector allowlist (`SP8DE_TARGET_V1`) + `calldata_hash`-bound `SP8DE_INTENT_V1` signing digest
  - Per-tx cap (`max_tx_units`), rolling 24h epoch cap (`max_epoch_units`), 60s velocity circuit breaker, and one-way `1.0 s` `sp8de_emergency_pause_agent` freeze (unpause requires out-of-band cold `@owner` authority and is NEVER exposed to the AI agent)
  - Randomness consumption uses **prepaid non-transferable utility credits** with **stable utility pricing**
- **Risks:** Misconfigured overly broad allowlists or excessively high epoch caps increase blast radius; always start with minimal testnet caps and complete the kill-switch drill first.

## Zero-Key-Visibility Safety Contract

1. **Zero Private Key Access (`HR-01`):** `McpAgentPolicyProxy` explicitly blocks `export_private_key`, `get_private_key`, `dump_seed`, `export_mnemonic`, `raw_sign_arbitrary`, `unpause_agent`, and `disable_policy`. Every incoming JSON-RPC call passes through `SecretFirewall`.
2. **Bearer Token Isolation:** Store the `>= 32`-character MCP Bearer token exclusively in a mode `0600` host env file (e.g., `~/.sp8de/mcp_proxy.env`) — never hardcode it into git repos, public configs, or AI chat logs.
3. **Supply-Chain & Loopback Discipline (`HR-02`, `VULN-03`):** Never use pipe-to-shell scripts (`curl` piped to `bash`), never bind `:7852` or `:7860` to `0.0.0.0`, and never enable `eosio::producer_api_plugin`.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Policy Constitution Sign-Off):** Operator explicitly defines and approves:
  - `allowed_chains_mask` (`0x01`=SP8DE, `0x02`=EVM, `0x04`=BTC, `0x08`=LTC)
  - `max_tx_units` (single-transaction cap)
  - `max_epoch_units` (rolling 24-hour cap)
  - `velocity_max_per_min` (default `10` tx/min)
  - Exact list of `(chain_tag, selector_4b, target_bytes)` allowlist leaves for the sorted-pair SHA-256 Merkle root
- **HITL Checkpoint #2 (Bearer Token File & Cold `@owner` Unpause Custody):** Operator generates the 32-byte hex Bearer token into `~/.sp8de/mcp_proxy.env` (`chmod 0600`) outside AI agent stdout and confirms `@owner` key remains offline for any future `unpause`.
- **HITL Checkpoint #3 (Kill-Switch & Negative Safety Drill Approval):** Operator verifies both the `setApprovalForAll` rejection test and the `1.0 s` `pauseagent` freeze drill pass BEFORE unpausing for live intents.

## Step-by-Step Deployment Commands

### 1. Run Preflight Doctor & Verify Loopback Ports (`7852`, `7860`)

```bash
bash agent_skills/skills/sp8de-preflight-doctor/scripts/sp8de_doctor.sh --json
```

Confirm ports `7852` and `7860` are `available`.

### 2. Start Local Hardware Enclave Daemon (`127.0.0.1:7852`)

```bash
python3 -m infra.hw_daemon.sp8de_hw_daemon
```

### 3. HITL Checkpoint #2 — Generate Mode `0600` MCP Bearer Token File (Human Terminal)

```bash
umask 077
mkdir -p ~/.sp8de && chmod 0700 ~/.sp8de
python3 -c "import secrets; print('SP8DE_MCP_BEARER_TOKEN=' + secrets.token_hex(32))" > ~/.sp8de/mcp_proxy.env
chmod 0600 ~/.sp8de/mcp_proxy.env
```

### 4. Configure Client MCP JSON (Claude Desktop / Cursor / Antigravity)

Configure your MCP client (`claude_desktop_config.json`, `.cursor/mcp.json`, or Antigravity MCP settings) to connect strictly to loopback `http://127.0.0.1:7860/mcp` reading `${SP8DE_MCP_BEARER_TOKEN}` from your `0600` env file (and optionally register the read-only deployment helper `agent_skills/mcp/sp8de_deploy_mcp.py` via `--stdio`):

```json
{
  "mcpServers": {
    "sp8de-agent-wallet": {
      "url": "http://127.0.0.1:7860/mcp",
      "headers": {
        "Authorization": "Bearer ${SP8DE_MCP_BEARER_TOKEN}"
      }
    },
    "sp8de-deploy-helper": {
      "command": "python3",
      "args": ["agent_skills/mcp/sp8de_deploy_mcp.py", "--stdio"]
    }
  }
}
```

### 5. HITL Checkpoint #3 — Mandatory Pre-Live Negative & Kill-Switch Drills

Before enabling live intents, verify BOTH safety controls against `http://127.0.0.1:7860/mcp`:

1. **Negative `setApprovalForAll` (`0xa22cb465`) Rejection Drill:** Call `sp8de_execute_guarded_intent` with `chain_tag=1`, `selector_hex="0xa22cb465"` and confirm JSON-RPC returns `-32001` (`POLICY_VIOLATION: Selector 0xa22cb465 (setApprovalForAll) is unconditionally banned`).
2. **1.0s `pauseagent` Emergency Kill-Switch Drill:** Call `sp8de_emergency_pause_agent` with `{"reason": "pre_live_kill_switch_drill"}`, confirm `paused: true` and `spade.guard::pauseagent` action payload returned, then verify a subsequent `sp8de_execute_guarded_intent` call is immediately blocked (`Agent is globally PAUSED`). Only unpause out-of-band via cold `@owner` authority once the drill passes.

## Mandatory Post-Deploy Verification

Verify the backing SP8DE Savanna RPC endpoint is synced and hardened (`exit 0`, `"passed": true`) and confirm the MCP proxy `tools/list` exposes ONLY the 5 safe tools (`sp8de_get_wallet_addresses`, `sp8de_get_quantum_entropy`, `sp8de_execute_guarded_intent`, `sp8de_emergency_pause_agent`, `sp8de_notarize_spacetime_hash`):

```bash
python agent_skills/scripts/sp8de_deploy_verify.py \
  --role observer \
  --rpc-url https://rpc.testnet.sp8de.com \
  --json
```

Do not declare AI agent wallet setup complete until both the verifier passes AND the `setApprovalForAll` + `1.0 s` `pauseagent` drills succeed.
