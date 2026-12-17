---
name: sp8de-join-testnet
description: Onboard a user to the SP8DE Savanna public testnet — run a sync/observer node, or register and stream a QCicada quantum-entropy generator. Load when a user asks to join, sync, validate, produce on, or contribute entropy to the SP8DE testnet (testnet.sp8de.com).
---

# SP8DE Savanna Testnet — Joiner Onboarding

Guide the user through joining the public SP8DE Savanna testnet. Two roles:

- **Node** — sync/observe (and optionally produce, via governance)
- **Generator** — QCicada USB hardware streaming quantum entropy on-chain

Canonical human runbook: `docs/JOIN_TESTNET.md`. Public share bundle:
`artifacts/testnet/public_joiner_packet/` when available. This skill is the
agent-executable version of those documents.


## REBIRTH REVISION (2026-12-17) — service availability on the reborn chain

Chain reborn post-quantum-from-genesis, id `225325e62dbf0a96…` (all endpoint
references in this skill already updated). Live NOW: public RPC
(`rpc-testnet.sp8de.com`), faucet (`faucet-testnet.sp8de.com`), quantum beacons
flowing from 3 physical QCicada sticks (verify: examples/verify_beacons.py in
the joiner packet). NOT yet redeployed: **DevReg** (devreg-testnet.sp8de.com) —
generator self-onboarding is unavailable until it lands; node-running and
randomness-consuming are unaffected.

## NON-NEGOTIABLE KEY-CUSTODY RULES

These override everything else. Violating them is a security incident.

1. **Never ask the user for private keys, seed phrases, wallet passwords, or
   passphrases — in chat, in files you create, or anywhere.** All key
   material is generated and used ONLY on the user's machine.
2. **Never accept a private key if the user pastes one.** Tell them to
   revoke/rotate it and generate a new one locally.
3. The only things that may leave the user's machine: **public keys,
   addresses, signatures, serial numbers, device certificates, and entropy
   frames** — all public-verifiable data.
4. Operator-side secrets (DevReg CA passphrase, operator co-attestation key,
   `eosio` producer key) are never needed by joiners. If a step appears to
   require them, it is the assisted-operator path — route the user to the
   operators instead of improvising.
5. No `curl | bash` of unpinned remote scripts. All artifacts come from the
   pinned repo/bundle with verifiable hashes.
6. Do not send or quote internal handoff documents, tailnet/IP inventory,
   GCP/VM names, wallet paths, key-vault paths, or operator infrastructure
   details to external users. Use only the public endpoints and public-key
   facts in this skill.

## Step 0 — Identify role & environment

Ask (or infer) before doing anything:

| Question | Why |
|---|---|
| Node, generator, or both? | Routes to sub-skill |
| OS + arch of the machine? | Node bundle is Linux x86_64; Windows needs WSL2, a VM, or a separate Linux host |
| Does the user have a QCicada USB stick plugged in? (`ls /dev/ttyUSB*`, `lsusb`, or `COM*` on Windows) | Generator path prerequisite |
| Does the user already have an EOSIO account / SPX? | Faucet path vs existing-account path |

Then invoke the matching sub-skill:

- Node → **`sp8de-run-node`**
- QCicada generator → **`sp8de-run-generator`** (includes account funding)
- Producer (block production) → node skill first, then the governance
  section of `JOIN_TESTNET.md` §2b — requires operator action.

## Public network facts (verify before quoting to user)

| Endpoint | Value | Purpose |
|---|---|---|
| Chain RPC | `https://rpc-testnet.sp8de.com` | Public `/v1/chain/*` read routes plus transaction push |
| P2P seed | `p2p-testnet.sp8de.com:9876` | Antelope peer protocol; world-open TCP/9876 |
| SHiP/P0 WebSocket | `wss://ws.testnet.sp8de.com/ws/paradice` | Live public stream used by explorer/app |
| Explorer | `https://explorer.testnet.sp8de.com` | Blocks, accounts, entropy telemetry |
| Faucet | `https://faucet-testnet.sp8de.com` | Testnet account/SPX bootstrap, PoW-18 |
| DevReg | `https://devreg.testnet.sp8de.com` | QCicada device enrollment API |
| App | `https://app.testnet.sp8de.com` | Public testnet app / Quantra Hub |
| Live `chain_id` | `225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296` | Must match exactly |

Public RPC paths currently allowlisted at the edge:

```text
POST /v1/chain/get_info
POST /v1/chain/get_block
POST /v1/chain/get_account
POST /v1/chain/get_table_rows
POST /v1/chain/get_currency_balance
POST /v1/chain/get_abi
POST /v1/chain/push_transaction
POST /v1/chain/send_transaction2
```

Everything else may return `403 forbidden_rpc_path`; that is expected edge
hardening, not a user error.

Always verify liveness first:

```bash
curl -s https://rpc-testnet.sp8de.com/v1/chain/get_info
```

The response must contain the exact chain ID above and a positive, advancing
`head_block_num`. If it fails, the testnet is down or unreachable — inform
the user; do not proceed with onboarding steps that depend on it.

## Golden rules for the agent

- **Verify every step.** After each install/config action, run the
  verification command and show the user the output. Never declare success
  on assumption.
- **One command at a time** for irreversible or system-level actions
  (package installs, systemd, firewall). Explain what it does first.
- **Give the user the escape hatch:** every flow should end with "how to
  check it's working" and "how to undo".
- **Never paste secrets into the repo, issues, or chat.** If a tool prints a
  private key, have the user confirm it stays local and move on.
- When the user is on **Windows**: nodeos/keosd/QCicada serial integration is
  most reliable on Linux. Recommend WSL2 (`wsl --install`) or a spare Linux
  box/VM. QCicada USB passthrough to WSL2 requires `usbipd-win`.
