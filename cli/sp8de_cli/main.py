# SPDX-License-Identifier: Apache-2.0
"""Main Router & Argument Parser for Unified `sp8de` CLI (`sp8de_cli/main.py`).

Universal `--json` support:
  `--json` is accepted before the group (`sp8de --json doctor`), between group and
  subcommand (`sp8de hw --json status`), or after the subcommand (`sp8de hw status --json`).

Zero-Key-Visibility (`HR-01`):
  `SecretFirewall` inspects all raw CLI arguments BEFORE `argparse` or subcommand dispatch.
  Any WIF (`5H/5J/5K`), `PVT_R1_`/`PVT_K1_`, `PW5`, PEM, raw 64-hex private key, or
  BIP-39 phrase is rejected immediately with exit code `2` and zero echo.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any, Callable, List, Optional, Sequence

from onboarding.role_cards import ROLE_CARDS
from sp8de_cli import CANONICAL_CHAIN_ID, DEFAULT_HW_BRIDGE_URL, DEFAULT_OBSERVER_RPC, __version__
from sp8de_cli.cmd_chess import run_game_chess
from sp8de_cli.cmd_game_contracts import (
    BUILTIN_GAME_TEMPLATES,
    run_contracts_audit,
    run_contracts_build,
    run_contracts_fuzz,
    run_contracts_list,
    run_game_audit,
    run_game_launch_esr,
    run_game_scaffold,
    run_game_templates,
)
from sp8de_cli.cmd_hw_onboard import (
    run_hw_bridge,
    run_hw_fleet_audit,
    run_hw_status,
    run_hw_test,
    run_onboard_ask,
    run_onboard_esr,
    run_onboard_faucet_check,
    run_onboard_status,
)
from sp8de_cli.cmd_studio_verify import (
    run_completion_cmd,
    run_studio_paths,
    run_studio_serve,
    run_verify_cmd,
)
from sp8de_cli.cmd_version_doctor import run_doctor_cmd, run_version_cmd
from sp8de_cli.cmd_pqc_cert import (
    run_cert_batch_root,
    run_cert_ca_esr,
    run_cert_inspect,
    run_cert_notarize_esr,
    run_cert_quarantine_esr,
    run_pqc_bench,
    run_pqc_ring_init,
    run_pqc_ring_rotate,
    run_pqc_ring_verify,
    run_pqc_selftest,
)
from sp8de_cli.cmd_ops_chain import (
    run_agent_pause_drill,
    run_agent_regagent_esr,
    run_agent_status,
    run_chain_account,
    run_chain_bls_qc,
    run_chain_qrn_pool,
    run_chain_status,
    run_claim_check,
    run_claim_eip191_msg,
    run_claim_merkle_proof,
    run_gov_proposals,
    run_gov_validators,
    run_gov_vote_esr,
    run_proof_verify,
)
from sp8de_cli.cmd_vault import (
    DEFAULT_CHUNK_SIZE,
    run_vault_freeze_esr,
    run_vault_init,
    run_vault_restore,
    run_vault_seal,
    run_vault_verify,
)
from sp8de_cli.firewall import emit_firewall_rejection, inspect_cli_inputs


def _make_json_parent() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON output",
    )
    return parent


def build_parser() -> argparse.ArgumentParser:
    json_parent = _make_json_parent()
    parser = argparse.ArgumentParser(
        prog="sp8de",
        parents=[json_parent],
        description=(
            f"SP8DE Unified Developer & Operator CLI v{__version__} "
            "(Zero-Key-Visibility · Savanna 1.0s L1 · QCicada QRNG · Provably Fair Arcade & Poker)"
        ),
    )
    parser.add_argument(
        "-V",
        "--version",
        action="store_true",
        help="Show SP8DE CLI version and canonical chain_id",
    )

    sub = parser.add_subparsers(dest="group", metavar="<command>")

    # 1. `sp8de version`
    p_ver = sub.add_parser(
        "version",
        parents=[json_parent],
        help=f"Show CLI v{__version__} version, git commit, canonical chain_id, M8 25/25 freeze, and WASM/APK/VSIX digests",
    )
    p_ver.set_defaults(_handler=run_version_cmd)

    # 2. `sp8de doctor`
    p_doc = sub.add_parser(
        "doctor",
        parents=[json_parent],
        help="Run read-only host, :8888 observer, :7852 bridge, and COM6/USB readiness audit",
    )
    p_doc.add_argument("--rpc-url", default=DEFAULT_OBSERVER_RPC, help="Read-only observer HTTP RPC URL (default: http://127.0.0.1:8888)")
    p_doc.add_argument("--bridge-url", default=DEFAULT_HW_BRIDGE_URL, help="Local hardware bridge URL (default: http://127.0.0.1:7852)")
    p_doc.add_argument("--account", default=None, help="Optional 12-char SP8DE account name to probe")
    p_doc.add_argument("--role", choices=("player", "generator", "node"), default=None, help="Optional target role filter")
    p_doc.add_argument("--skip-network", action="store_true", help="Skip loopback :8888 and :7852 HTTP probes")
    p_doc.set_defaults(_handler=run_doctor_cmd)

    # 3. `sp8de hw {status|test|bridge|fleet-audit}`
    p_hw = sub.add_parser(
        "hw",
        parents=[json_parent],
        help="Inspect and verify physical qrng.xyz QCicada USB sticks and :7852 hardware bridge (0 OTP writes)",
    )
    hw_sub = p_hw.add_subparsers(dest="hw_cmd", required=True, metavar="{status|test|bridge|fleet-audit}")

    p_hw_status = hw_sub.add_parser("status", parents=[json_parent], help="Show USB/COM6 port status and :7852 bridge health")
    p_hw_status.add_argument("--device", default=None, help="Optional explicit serial port (/dev/ttyUSB0, COM6)")
    p_hw_status.add_argument("--bridge-url", default=DEFAULT_HW_BRIDGE_URL, help="Hardware bridge URL")
    p_hw_status.set_defaults(_handler=run_hw_status)

    p_hw_test = hw_sub.add_parser("test", parents=[json_parent], help="Run read-only 0x51 low-S P-256 signature & NIST SP 800-90B check")
    p_hw_test.add_argument("--device", default=None, help="Explicit QCicada serial port")
    p_hw_test.add_argument("--sample-bytes", type=int, default=1024, help="Signed quantum sample bytes (default: 1024)")
    p_hw_test.add_argument("--expect-has-key", action="store_true", help="Require locked Batch-A OTP hardware key")
    p_hw_test.add_argument("--self-test", action="store_true", help="Run deterministic offline MockQCicada self-test")
    p_hw_test.set_defaults(_handler=run_hw_test)

    p_hw_bridge = hw_sub.add_parser("bridge", parents=[json_parent], help="Start or self-test loopback 127.0.0.1:7852 hardware bridge")
    p_hw_bridge.add_argument("--host", default="127.0.0.1", help="Loopback bind host (strictly 127.0.0.1)")
    p_hw_bridge.add_argument("--port", type=int, default=7852, help="Loopback TCP port (default: 7852)")
    p_hw_bridge.add_argument("--device", default=None, help="Optional QCicada serial device path")
    p_hw_bridge.add_argument("--software-enclave", action="store_true", help="Allow OS CSPRNG enclave when USB stick is absent")
    p_hw_bridge.add_argument("--status-only", action="store_true", help="Probe running :7852 bridge with Origin: http://127.0.0.1:8088")
    p_hw_bridge.add_argument("--self-test", action="store_true", help="Bind ephemerally, verify CORS/token/low-S, and exit")
    p_hw_bridge.set_defaults(_handler=run_hw_bridge)

    p_hw_fleet = hw_sub.add_parser("fleet-audit", parents=[json_parent], help="Verify Batch-A QCicada keys & build SP8DE_HWBATCH_LEAF_V1 Merkle root")
    p_hw_fleet.add_argument("--allowlist", default=None, help="Path to Batch-A allowlist JSON file")
    p_hw_fleet.add_argument("--batch-id", type=int, default=101, help="On-chain hwbatches batch_id (default: 101)")
    p_hw_fleet.add_argument("--sample-bytes", type=int, default=1024, help="Bytes per 0x51 sample")
    p_hw_fleet.add_argument("--expect-all-keyed", action="store_true", help="Fail if any stick lacks a locked OTP P-256 key")
    p_hw_fleet.add_argument("--self-test", action="store_true", help="Run deterministic 3-stick SP8DE_HWBATCH_LEAF_V1 Merkle self-test")
    p_hw_fleet.set_defaults(_handler=run_hw_fleet_audit)

    # 4. `sp8de onboard {status|ask|faucet-check|esr}`
    p_onb = sub.add_parser(
        "onboard",
        parents=[json_parent],
        help="3-Key Non-Loss onboarding, Copilot Q&A, faucet verification, and unsigned EEP-7 esr:// builder",
    )
    onb_sub = p_onb.add_subparsers(dest="onboard_cmd", required=True, metavar="{status|ask|faucet-check|esr}")

    p_onb_status = onb_sub.add_parser("status", parents=[json_parent], help="Check 3-Key custody readiness and account balances")
    p_onb_status.add_argument("--account", default=None, help="Optional 12-char SP8DE account")
    p_onb_status.add_argument("--rpc-url", default=DEFAULT_OBSERVER_RPC, help="Read-only SP8DE RPC URL")
    p_onb_status.add_argument("--skip-network", action="store_true", help="Skip loopback HTTP probes")
    p_onb_status.set_defaults(_handler=run_onboard_status)

    p_onb_ask = onb_sub.add_parser("ask", parents=[json_parent], help="Query SP8DE Onboarding Copilot & Knowledge Base")
    p_onb_ask.add_argument("--role-card", choices=tuple(ROLE_CARDS.keys()), default=None, help="Display mandatory Role Card")
    p_onb_ask.add_argument("--list-topics", action="store_true", help="List structured Knowledge Base topics")
    p_onb_ask.add_argument("--topic", default=None, help="Render Knowledge Base topic by slug")
    p_onb_ask.add_argument("--diagnose-file", default=None, help="Scan and diagnose a local log file")
    p_onb_ask.add_argument("--attach-doctor", action="store_true", help="Attach local doctor snapshot")
    p_onb_ask.add_argument("--doctor-file", default=None, help="Attach saved doctor JSON file")
    p_onb_ask.add_argument("--endpoint", default=None, help="Optional onboarding HTTP endpoint")
    p_onb_ask.add_argument("--rpc-url", default=None, help="Optional read-only RPC URL")
    p_onb_ask.add_argument("--session-id", default=None, help="Optional multi-turn session ID")
    p_onb_ask.add_argument("--offline", action="store_true", help="Run strictly in-process offline")
    p_onb_ask.add_argument("question", nargs="*", help="Question for the SP8DE Onboarding Copilot")
    p_onb_ask.set_defaults(_handler=run_onboard_ask)

    p_onb_faucet = onb_sub.add_parser(
        "faucet-check",
        parents=[json_parent],
        help="Validate 12-char account, ?name= faucet query, and @owner != @active public keys",
    )
    p_onb_faucet.add_argument("--account", required=True, help="12-character [a-z1-5]{12} account name")
    p_onb_faucet.add_argument("--owner-pubkey", default=None, help="Cold @owner PUB_R1_/PUB_K1_/EOS public key")
    p_onb_faucet.add_argument("--active-pubkey", default=None, help="Hot @active PUB_R1_/PUB_K1_/EOS public key (must differ from @owner)")
    p_onb_faucet.add_argument("--role", choices=("player", "bot"), default="player", help="Target faucet account role")
    p_onb_faucet.add_argument("--faucet-url", default="http://127.0.0.1:8088", help="Faucet base URL")
    p_onb_faucet.add_argument("--rpc-url", default=DEFAULT_OBSERVER_RPC, help="Read-only RPC URL")
    p_onb_faucet.add_argument("--offline", action="store_true", help="Validate format & keys offline without HTTP calls")
    p_onb_faucet.set_defaults(_handler=run_onboard_faucet_check)

    p_onb_esr = onb_sub.add_parser(
        "esr",
        parents=[json_parent],
        help="Build unsigned EEP-7 esr:// URIs (transfer, stake, buy-credits, authsession, launch-table, approve-dev)",
    )
    esr_sub = p_onb_esr.add_subparsers(
        dest="esr_intent",
        required=True,
        metavar="{transfer|stake|buy-credits|authsession|launch-table|approve-dev}",
    )

    p_esr_tx = esr_sub.add_parser("transfer", parents=[json_parent], help="Unsigned SPX transfer esr://")
    p_esr_tx.add_argument("--from", dest="from_account", required=True, help="Sender account")
    p_esr_tx.add_argument("--to", dest="to_account", required=True, help="Recipient account")
    p_esr_tx.add_argument("--amount", required=True, help="SPX amount (e.g. '25.0000')")
    p_esr_tx.add_argument("--memo", default="", help="Transfer memo")
    p_esr_tx.add_argument("--token-contract", default="eosio.token", help="Token contract (default: eosio.token)")
    p_esr_tx.add_argument("--symbol", choices=("SPAX", "SPX"), default="SPX", help="Asset symbol (SPAX or SPX)")
    p_esr_tx.add_argument("--chain-id", default=CANONICAL_CHAIN_ID, help="Target chain_id")
    p_esr_tx.set_defaults(_handler=run_onboard_esr)

    p_esr_stake = esr_sub.add_parser("stake", parents=[json_parent], help="Unsigned generator/vault/governance stake esr://")
    p_esr_stake.add_argument("--from", dest="from_account", required=True, help="Staker account")
    p_esr_stake.add_argument("--amount", default="100000.0000", help="SPX stake amount (default: 100000.0000)")
    p_esr_stake.add_argument("--target", choices=("generator", "vault_bond", "vault_back", "gov"), default="generator")
    p_esr_stake.add_argument("--vault-id", type=int, default=1, help="Bot vault ID when staking into paradice.app")
    p_esr_stake.add_argument("--to", dest="to_account", default=None, help="Optional explicit destination contract")
    p_esr_stake.add_argument("--memo", default=None, help="Optional explicit stake memo")
    p_esr_stake.add_argument("--symbol", choices=("SPAX", "SPX"), default="SPX", help="Asset symbol (SPAX or SPX)")
    p_esr_stake.add_argument("--chain-id", default=CANONICAL_CHAIN_ID, help="Target chain_id")
    p_esr_stake.set_defaults(_handler=run_onboard_esr)

    p_esr_cred = esr_sub.add_parser(
        "buy-credits",
        parents=[json_parent],
        help="Unsigned esr:// to purchase prepaid non-transferable utility credits with stable utility pricing",
    )
    p_esr_cred.add_argument("--from", dest="from_account", required=True, help="Buyer account")
    p_esr_cred.add_argument("--amount", default="10.0000", help="SPX amount (default: 10.0000)")
    p_esr_cred.add_argument("--credit-contract", choices=("qrandom.para", "quant.random"), default="qrandom.para")
    p_esr_cred.add_argument("--memo", default="buy_credits", help="Credit purchase memo")
    p_esr_cred.add_argument("--symbol", choices=("SPAX", "SPX"), default="SPX", help="Payment asset symbol (SPAX or SPX)")
    p_esr_cred.add_argument("--chain-id", default=CANONICAL_CHAIN_ID, help="Target chain_id")
    p_esr_cred.set_defaults(_handler=run_onboard_esr)

    p_esr_sess = esr_sub.add_parser("authsession", parents=[json_parent], help="Unsigned @spade.play gameplay session esr://")
    p_esr_sess.add_argument("--player", required=True, help="Player account")
    p_esr_sess.add_argument("--table-id", type=int, default=1, help="Table ID (default: 1)")
    p_esr_sess.add_argument("--session-pubkey", required=True, help="Compressed PUB_R1_ ephemeral session public key")
    p_esr_sess.add_argument("--ttl-sec", type=int, default=3600, help="Session TTL seconds (1..7200, default: 3600)")
    p_esr_sess.add_argument("--max-bet-spx", default="50.0000", help="Per-round max bet cap (default: 50.0000)")
    p_esr_sess.add_argument("--contract", default="spade.roul", help="Game contract account (e.g. spade.roul, paradice.app)")
    p_esr_sess.add_argument("--seat-idx", type=int, default=None, help="Seat index (0..8) for paradice.app poker tables")
    p_esr_sess.add_argument("--chain-id", default=CANONICAL_CHAIN_ID, help="Target chain_id")
    p_esr_sess.set_defaults(_handler=run_onboard_esr)

    p_esr_lt = esr_sub.add_parser("launch-table", parents=[json_parent], help="Unsigned createtable esr:// across EntropyPoolMode 0..3")
    p_esr_lt.add_argument("--owner", required=True, help="Table creator account")
    p_esr_lt.add_argument("--contract", default="spade.roul", help="Target game contract (default: spade.roul)")
    p_esr_lt.add_argument("--pool-mode", type=int, choices=(0, 1, 2, 3), default=0, help="EntropyPoolMode (0..3)")
    p_esr_lt.add_argument("--min-bet-spx", default="1.0000", help="Minimum wager in SPX")
    p_esr_lt.add_argument("--max-bet-spx", default="100.0000", help="Maximum wager in SPX")
    p_esr_lt.add_argument("--initial-vault-spx", default="10000.0000", help="Initial bankroll vault SPX")
    p_esr_lt.add_argument("--max-exposure-bps", type=int, default=2500, help="Quarter-Kelly cap bps (1..2500)")
    p_esr_lt.add_argument("--no-la-partage", action="store_true", help="Disable French La Partage half-refund")
    p_esr_lt.add_argument("--min-quorum-k", type=int, default=1, help="Minimum device quorum k (1..16)")
    p_esr_lt.add_argument("--table-salt", default="", help="Optional 32-byte hex table salt for Modes 2 & 3")
    p_esr_lt.add_argument("--pubkey", default=None, help="Optional initial PUB_R1_ pool device public key")
    p_esr_lt.add_argument("--label", default="primary-qcicada", help="Initial device label")
    p_esr_lt.add_argument("--chain-id", default=CANONICAL_CHAIN_ID, help="Target chain_id")
    p_esr_lt.set_defaults(_handler=run_onboard_esr)

    p_esr_dev = esr_sub.add_parser("approve-dev", parents=[json_parent], help="Unsigned approvedev esr:// across EntropyPoolMode 0..3")
    p_esr_dev.add_argument("--owner", required=True, help="Table owner account")
    p_esr_dev.add_argument("--table-id", type=int, default=1, help="Target table ID")
    p_esr_dev.add_argument("--contract", default="spade.roul", help="Target game contract")
    p_esr_dev.add_argument("--pool-mode", type=int, choices=(0, 1, 2, 3), default=1, help="EntropyPoolMode (0..3)")
    p_esr_dev.add_argument("--label", default="friend-qcicada-01", help="Device slot label (<= 48 chars)")
    p_esr_dev.add_argument("--pubkey", default=None, help="Compressed PUB_R1_ public key")
    p_esr_dev.add_argument("--table-salt", default="", help="32-byte hex table salt for 82B SP8DE_POOL_DEV_V1 commitment")
    p_esr_dev.add_argument("--commitment", default="", help="Pre-computed 32-byte SP8DE_POOL_DEV_V1 commitment")
    p_esr_dev.add_argument("--salted", action="store_true", help="Force salted G-UNLINK commitment mode")
    p_esr_dev.add_argument("--plaintext", action="store_true", help="Force plaintext PUB_R1_ mode")
    p_esr_dev.add_argument("--min-quorum-k", type=int, default=1, help="Updated min_quorum_k (1..16)")
    p_esr_dev.add_argument("--chain-id", default=CANONICAL_CHAIN_ID, help="Target chain_id")
    p_esr_dev.set_defaults(_handler=run_onboard_esr)

    # 5. `sp8de game {templates|scaffold|audit|launch-esr}`
    p_game = sub.add_parser(
        "game",
        parents=[json_parent],
        help="Scaffold, audit (100,000-round Monte Carlo + zero-float C++17), and launch provably fair SP8DE games",
    )
    game_sub = p_game.add_subparsers(dest="game_cmd", required=True, metavar="{templates|scaffold|audit|launch-esr|chess}")

    p_g_tmpl = game_sub.add_parser("templates", parents=[json_parent], help="List built-in provably fair game templates")
    p_g_tmpl.set_defaults(_handler=run_game_templates)

    template_ids = tuple(t["template_id"] for t in BUILTIN_GAME_TEMPLATES)
    archetype_ids = ("roulette", "plinko", "crash", "hilo", "lottery", "custom_modulo")
    p_g_scaf = game_sub.add_parser("scaffold", parents=[json_parent], help="Scaffold C++17 WASM contract, Compose UI & React card")
    p_g_scaf.add_argument("--out", required=True, help="Output directory for generated game package")
    p_g_scaf.add_argument("--template", choices=template_ids, default=None, help="Built-in game template")
    p_g_scaf.add_argument("--spec", default=None, help="Custom sp8de.game.json path")
    p_g_scaf.add_argument("--archetype", choices=archetype_ids, default=None, help="Archetype override")
    p_g_scaf.add_argument("--game-slug", default=None, help="Game slug override")
    p_g_scaf.add_argument("--title", default=None, help="Human-readable game title")
    p_g_scaf.add_argument("--contract-name", default=None, help="C++ contract identifier")
    p_g_scaf.add_argument("--contract-account", default=None, help="12-char Antelope contract account")
    p_g_scaf.add_argument("--modulus", type=int, default=None, help="Outcome modulus M (2..1,000,000)")
    p_g_scaf.add_argument("--rows", type=int, choices=(8, 12, 16), default=None, help="Plinko row count")
    p_g_scaf.add_argument("--house-edge-bps", type=int, default=None, help="House edge in bps (0..2000)")
    p_g_scaf.add_argument("--max-exposure-bps", type=int, default=None, help="Quarter-Kelly cap bps (1..2500)")
    p_g_scaf.add_argument("--max-payout-bps", type=int, default=None, help="Max payout multiplier bps")
    p_g_scaf.add_argument("--default-pool-mode", type=int, choices=(0, 1, 2, 3), default=None, help="Default EntropyPoolMode")
    p_g_scaf.set_defaults(_handler=run_game_scaffold)

    p_g_aud = game_sub.add_parser("audit", parents=[json_parent], help="Run clean-room C++17 static & 100,000-round conservation/chi2 audit")
    p_g_aud.add_argument("--project-dir", default=None, help="Path to scaffolded game directory")
    p_g_aud.add_argument("--rounds", type=int, default=100_000, help="Monte Carlo rounds (default: 100000)")
    p_g_aud.add_argument("--self-test", action="store_true", help="Scaffold an ephemeral template and run full 100k-round audit")
    p_g_aud.add_argument("--template", choices=template_ids, default="roulette", help="Template used with --self-test")
    p_g_aud.set_defaults(_handler=run_game_audit)

    p_g_lesr = game_sub.add_parser("launch-esr", parents=[json_parent], help="Build unsigned EEP-7 createtable esr:// launcher")
    p_g_lesr.add_argument("--owner", required=True, help="Table owner account")
    p_g_lesr.add_argument("--contract", default="spade.roul", help="Game contract account")
    p_g_lesr.add_argument("--pool-mode", type=int, choices=(0, 1, 2, 3), default=0, help="EntropyPoolMode (0..3)")
    p_g_lesr.add_argument("--min-bet-spx", default="1.0000", help="Min wager SPX")
    p_g_lesr.add_argument("--max-bet-spx", default="100.0000", help="Max wager SPX")
    p_g_lesr.add_argument("--initial-vault-spx", default="10000.0000", help="Initial bankroll SPX")
    p_g_lesr.add_argument("--max-exposure-bps", type=int, default=2500, help="Quarter-Kelly cap bps (1..2500)")
    p_g_lesr.add_argument("--no-la-partage", action="store_true", help="Disable French La Partage")
    p_g_lesr.add_argument("--min-quorum-k", type=int, default=1, help="Min quorum k (1..16)")
    p_g_lesr.add_argument("--table-salt", default="", help="Optional 32-byte hex table salt")
    p_g_lesr.add_argument("--pubkey", default=None, help="Optional initial PUB_R1_ device pubkey")
    p_g_lesr.add_argument("--label", default="primary-qcicada", help="Initial device label")
    p_g_lesr.add_argument("--chain-id", default=CANONICAL_CHAIN_ID, help="Target chain_id")
    p_g_lesr.set_defaults(_handler=run_game_launch_esr)

    p_g_chess = game_sub.add_parser(
        "chess",
        parents=[json_parent],
        help="Play or verify Grandmaster Quantum Chess (SP8DE_CHESS_SPIN_V1) with per-move Quantum Spin & stake",
    )
    p_g_chess.add_argument("--mode", choices=("human-vs-ai", "ai-vs-ai"), default="human-vs-ai", help="Match mode")
    p_g_chess.add_argument("--bet", choices=("white", "black", "draw"), default="white", help="Backed side for AI vs AI mode")
    p_g_chess.add_argument("--stake", default="5.0000", help="SPX stake amount (default: 5.0000)")
    p_g_chess.add_argument("--depth", type=int, choices=(1, 2, 3), default=2, help="Grandmaster AI search depth (1..3)")
    p_g_chess.add_argument("--match-id", type=int, default=6101, help="Deterministic match ID (default: 6101)")
    p_g_chess.add_argument("--pool-mode", type=int, choices=(0, 1, 2, 3), default=0, help="EntropyPoolMode (0..3)")
    p_g_chess.add_argument("--max-plies", type=int, default=20, help="Max plies for AI vs AI simulation (default: 20)")
    p_g_chess.add_argument("--moves", default=None, help="Comma-separated human moves (e.g. 'Ng1-f3,auto')")
    p_g_chess.add_argument("--spin-only", action="store_true", help="Inspect initial Quantum Move Spin without playing")
    p_g_chess.add_argument("--resign", action="store_true", help="Resign match after executing provided moves")
    p_g_chess.add_argument("--interactive", action="store_true", help="Run interactive terminal match loop")
    p_g_chess.add_argument("--emit-esr", action="store_true", help="Emit unsigned EEP-7 esr:// URI for spade.chess::startchess")
    p_g_chess.add_argument("--player", default="hero.spade", help="Player account for --emit-esr (default: hero.spade)")
    p_g_chess.add_argument("--table-id", type=int, default=1, help="Table ID for --emit-esr (default: 1)")
    p_g_chess.add_argument("--self-test", action="store_true", help="Verify SP8DE_CHESS_SPIN_V1 TS/Kotlin/Python parity")
    p_g_chess.set_defaults(_handler=run_game_chess)

    # 6. `sp8de contracts {list|build|audit|fuzz}`
    p_con = sub.add_parser(
        "contracts",
        parents=[json_parent],
        help="List, build (Zig WASM32), static-audit, and property-fuzz all 13 WASM32 + 5 EVM SP8DE smart contracts",
    )
    con_sub = p_con.add_subparsers(dest="contracts_cmd", required=True, metavar="{list|build|audit|fuzz}")

    p_c_list = con_sub.add_parser("list", parents=[json_parent], help="List & verify all 13 WASM32 contracts + ABIs + M8 freeze")
    p_c_list.set_defaults(_handler=run_contracts_list)

    p_c_build = con_sub.add_parser("build", parents=[json_parent], help="Compile all 13 Antelope WASM32 contracts via Zig")
    p_c_build.add_argument("--out-dir", default=None, help="Output directory (default: build/wasm32_contracts)")
    p_c_build.add_argument("--zig", default=None, help="Optional explicit zig binary path")
    p_c_build.set_defaults(_handler=run_contracts_build)

    p_c_aud = con_sub.add_parser("audit", parents=[json_parent], help="Run cpp_static_analyzer & run_public_contract_audit.py --check")
    p_c_aud.set_defaults(_handler=run_contracts_audit)

    p_c_fuzz = con_sub.add_parser("fuzz", parents=[json_parent], help="Run property & differential contract fuzzers")
    p_c_fuzz.add_argument("--target", choices=("poker", "migration", "arcade", "all"), default="all", help="Fuzz target")
    p_c_fuzz.add_argument("--iterations", type=int, default=250, help="Iterations / hands / trials per target (default: 250)")
    p_c_fuzz.add_argument("--seed", type=int, default=20261203, help="Deterministic PRNG seed")
    p_c_fuzz.set_defaults(_handler=run_contracts_fuzz)

    # 7. `sp8de studio {serve|paths}`
    p_stu = sub.add_parser(
        "studio",
        parents=[json_parent],
        help="Serve UnifiedSiteGateway (/studio/, /arcade/, /colosseum/, /explorer/, /whitepaper/)",
    )
    stu_sub = p_stu.add_subparsers(dest="studio_cmd", required=True, metavar="{serve|paths}")

    p_s_serve = stu_sub.add_parser("serve", parents=[json_parent], help="Start local UnifiedSiteGateway(..., paradice_mode=True)")
    p_s_serve.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1)")
    p_s_serve.add_argument("--port", type=int, default=8088, help="HTTP port (default: 8088)")
    p_s_serve.add_argument("--rpc-url", default=None, help="Optional read-only SP8DE chain RPC URL")
    p_s_serve.add_argument("--self-test", action="store_true", help="Bind ephemerally, probe routes, and exit")
    p_s_serve.set_defaults(_handler=run_studio_serve)

    p_s_paths = stu_sub.add_parser("paths", parents=[json_parent], help="Show studio/arcade/colosseum/explorer/whitepaper routes & dirs")
    p_s_paths.add_argument("--host", default="127.0.0.1", help="Host for URL preview (default: 127.0.0.1)")
    p_s_paths.add_argument("--port", type=int, default=8088, help="Port for URL preview (default: 8088)")
    p_s_paths.set_defaults(_handler=run_studio_paths)

    # 8. `sp8de verify [--quick|--full]`
    p_ver_gates = sub.add_parser(
        "verify",
        parents=[json_parent],
        help="Run sp8de_full_spin_verify, verify_paper_constants, and gate_scanner (--paradice-prod --require-m8-roots)",
    )
    mode_grp = p_ver_gates.add_mutually_exclusive_group()
    mode_grp.add_argument("--quick", action="store_true", help="Fast drift + static + M8 + gate_scanner verification")
    mode_grp.add_argument("--full", action="store_true", help="Full Spin sign-off verification")
    p_ver_gates.set_defaults(_handler=run_verify_cmd)

    # 9. `sp8de completion {bash|zsh|powershell}`
    p_comp = sub.add_parser(
        "completion",
        parents=[json_parent],
        help="Emit shell tab-completion script (bash, zsh, powershell)",
    )
    p_comp.add_argument("shell", choices=("bash", "zsh", "powershell"), help="Target shell")
    p_comp.set_defaults(_handler=run_completion_cmd)


    # 10. `sp8de pqc {selftest|ring-init|ring-rotate|ring-verify|bench}`
    p_pqc = sub.add_parser(
        "pqc",
        parents=[json_parent],
        help="Spin #4 Post-Quantum Cryptography (ML-KEM-1024, X-Wing, ML-DSA-65/87, WOTS+, 2..5 Quantum Ratchet Ring)",
    )
    pqc_sub = p_pqc.add_subparsers(dest="pqc_cmd", required=True, metavar="{selftest|ring-init|ring-rotate|ring-verify|bench}")

    p_pqc_st = pqc_sub.add_parser("selftest", parents=[json_parent], help="Verify ML-KEM-768/1024, X-Wing, ML-DSA-65/87, WOTS+, and 3-of-5 ratchet")
    p_pqc_st.set_defaults(_handler=run_pqc_selftest)

    p_pqc_init = pqc_sub.add_parser("ring-init", parents=[json_parent], help="Generate 2..5 multi-family PQ key ring & unsigned spade.cert::initring esr://")
    p_pqc_init.add_argument("--account", required=True, help="Target SP8DE account name")
    p_pqc_init.add_argument("--slots", type=int, choices=(2, 3, 4, 5), default=3, help="Rolling key-pair slot count (2..5, default: 3)")
    p_pqc_init.add_argument("--threshold", type=int, choices=(2, 3, 4, 5), default=2, help="Quorum threshold k (2..slots, default: 2)")
    p_pqc_init.add_argument("--tier", choices=("level3", "cnsa2"), default="level3", help="PQ tier: level3 (ML-DSA-65) or cnsa2 (ML-DSA-87)")
    p_pqc_init.add_argument("--max-age-sec", type=int, default=300, help="Epoch wall-clock TTL seconds (60..86400, default: 300)")
    p_pqc_init.add_argument("--max-uses", type=int, default=5, help="Max verified actions per epoch (1..1000, default: 5)")
    p_pqc_init.add_argument("--chain-id", default=CANONICAL_CHAIN_ID, help="Target chain_id")
    p_pqc_init.set_defaults(_handler=run_pqc_ring_init)

    p_pqc_rot = pqc_sub.add_parser("ring-rotate", parents=[json_parent], help="Run multi-generator QCicada XOR epoch rotation & verify WOTS+ burn")
    p_pqc_rot.add_argument("--account", required=True, help="Target SP8DE account name")
    p_pqc_rot.add_argument("--slots", type=int, choices=(2, 3, 4, 5), default=5, help="Rolling key-pair slot count (2..5, default: 5)")
    p_pqc_rot.add_argument("--threshold", type=int, choices=(2, 3, 4, 5), default=3, help="Quorum threshold k (default: 3)")
    p_pqc_rot.add_argument("--tier", choices=("level3", "cnsa2"), default="cnsa2", help="PQ tier")
    p_pqc_rot.add_argument("--chain-id", default=CANONICAL_CHAIN_ID, help="Target chain_id")
    p_pqc_rot.set_defaults(_handler=run_pqc_ring_rotate)

    p_pqc_ver = pqc_sub.add_parser("ring-verify", parents=[json_parent], help="Verify multi-family PQ ring proof & 1-bit tamper rejection")
    p_pqc_ver.add_argument("--account", required=True, help="Target SP8DE account name")
    p_pqc_ver.add_argument("--digest", default="", help="Optional 64-hex 32-byte digest")
    p_pqc_ver.add_argument("--slots", type=int, choices=(2, 3, 4, 5), default=3)
    p_pqc_ver.add_argument("--threshold", type=int, choices=(2, 3, 4, 5), default=2)
    p_pqc_ver.add_argument("--tier", choices=("level3", "cnsa2"), default="level3")
    p_pqc_ver.add_argument("--chain-id", default=CANONICAL_CHAIN_ID)
    p_pqc_ver.set_defaults(_handler=run_pqc_ring_verify)

    p_pqc_bench = pqc_sub.add_parser("bench", parents=[json_parent], help="Benchmark native C++20 ML-KEM-1024, X-Wing, ML-DSA-65/87 & WOTS+")
    p_pqc_bench.add_argument("--iterations", type=int, default=5, help="Benchmark runs per primitive (1..50)")
    p_pqc_bench.set_defaults(_handler=run_pqc_bench)

    # 11. `sp8de cert {ca-esr|batch-root|notarize-esr|quarantine-esr|inspect}`
    p_cert = sub.add_parser(
        "cert",
        parents=[json_parent],
        help="Enterprise PKI, Certificate Transparency & QRNG Notarization via spade.cert (unsigned esr://)",
    )
    cert_sub = p_cert.add_subparsers(dest="cert_cmd", required=True, metavar="{ca-esr|batch-root|notarize-esr|quarantine-esr|inspect}")

    p_c_ca = cert_sub.add_parser("ca-esr", parents=[json_parent], help="Unsigned spade.cert::regcorpca esr://")
    p_c_ca.add_argument("--corp", required=True, help="Corporate CA account")
    p_c_ca.add_argument("--org", required=True, help="Organization namespace (e.g. acme.enterprise.sp8de)")
    p_c_ca.add_argument("--root-hash", required=True, help="64-hex SHA-256 of root CA public key")
    p_c_ca.add_argument("--bond", default="100000.0000", help="Bonded SPAX amount (default: 100000.0000)")
    p_c_ca.add_argument("--tier", choices=("level3", "cnsa2"), default="cnsa2")
    p_c_ca.add_argument("--chain-id", default=CANONICAL_CHAIN_ID)
    p_c_ca.set_defaults(_handler=run_cert_ca_esr)

    p_c_br = cert_sub.add_parser("batch-root", parents=[json_parent], help="Compute sorted-pair cert batch Merkle root (+ optional pubcertbatch esr://)")
    p_c_br.add_argument("--hashes", required=True, help="Comma-separated 64-hex certificate leaf hashes")
    p_c_br.add_argument("--corp", default=None, help="Optional corporate CA account to emit pubcertbatch esr://")
    p_c_br.add_argument("--batch-id", type=int, default=1)
    p_c_br.add_argument("--ttl-sec", type=int, default=86400)
    p_c_br.add_argument("--chain-id", default=CANONICAL_CHAIN_ID)
    p_c_br.set_defaults(_handler=run_cert_batch_root)

    p_c_not = cert_sub.add_parser("notarize-esr", parents=[json_parent], help="Unsigned spade.cert::notarize esr:// anchored to QRNG beacon Q_t")
    p_c_not.add_argument("--signer", required=True, help="Signer account")
    p_c_not.add_argument("--artifact-hash", required=True, help="64-hex artifact SHA-256")
    p_c_not.add_argument("--beacon-q", required=True, help="64-hex QRNG beacon Q_t")
    p_c_not.add_argument("--block-num", type=int, required=True, help="Savanna block number of beacon Q_t")
    p_c_not.add_argument("--memo-hash", default="")
    p_c_not.add_argument("--chain-id", default=CANONICAL_CHAIN_ID)
    p_c_not.set_defaults(_handler=run_cert_notarize_esr)

    p_c_q = cert_sub.add_parser("quarantine-esr", parents=[json_parent], help="1.0s unsigned spade.cert::quarantine or emergfreeze esr://")
    p_c_q.add_argument("--actor", required=True, help="Authorized actor account")
    p_c_q.add_argument("--target", required=True, help="Target CA, workload, or keyring account")
    p_c_q.add_argument("--reason-code", type=int, default=1, help="Quarantine reason code (1..255)")
    p_c_q.add_argument("--freeze", action="store_true", help="Emit emergfreeze instead of quarantine")
    p_c_q.add_argument("--reason-hash", default="")
    p_c_q.add_argument("--chain-id", default=CANONICAL_CHAIN_ID)
    p_c_q.set_defaults(_handler=run_cert_quarantine_esr)

    p_c_ins = cert_sub.add_parser("inspect", parents=[json_parent], help="Read-only inspection of spade.cert tables")
    p_c_ins.add_argument("--account", default=None)
    p_c_ins.add_argument("--rpc-url", default=DEFAULT_OBSERVER_RPC)
    p_c_ins.add_argument("--offline", action="store_true")
    p_c_ins.set_defaults(_handler=run_cert_inspect)

    # 12. `sp8de claim {check|merkle-proof|eip191-msg}`
    p_clm = sub.add_parser("claim", parents=[json_parent], help="1:1 ERC-20 SPX -> Native SPAX/SPX Merkle claim tools (zero private keys)")
    clm_sub = p_clm.add_subparsers(dest="claim_cmd", required=True, metavar="{check|merkle-proof|eip191-msg}")

    p_clm_chk = clm_sub.add_parser("check", parents=[json_parent], help="Check ERC-20 SPX claim status")
    p_clm_chk.add_argument("--eth-addr", required=True)
    p_clm_chk.add_argument("--rpc-url", default=DEFAULT_OBSERVER_RPC)
    p_clm_chk.add_argument("--offline", action="store_true")
    p_clm_chk.set_defaults(_handler=run_claim_check)

    p_clm_mp = clm_sub.add_parser("merkle-proof", parents=[json_parent], help="Compute SP8DE_MIGR_LEAF_V1 claim leaf digest")
    p_clm_mp.add_argument("--eth-addr", required=True)
    p_clm_mp.add_argument("--amount", required=True)
    p_clm_mp.add_argument("--symbol", choices=("SPAX", "SPX"), default="SPAX")
    p_clm_mp.set_defaults(_handler=run_claim_merkle_proof)

    p_clm_msg = clm_sub.add_parser("eip191-msg", parents=[json_parent], help="Generate unsigned domain-separated EIP-191 claim message")
    p_clm_msg.add_argument("--eth-addr", required=True)
    p_clm_msg.add_argument("--sp8de-account", required=True)
    p_clm_msg.add_argument("--amount", required=True)
    p_clm_msg.add_argument("--symbol", choices=("SPAX", "SPX"), default="SPAX")
    p_clm_msg.add_argument("--chain-id", default=CANONICAL_CHAIN_ID)
    p_clm_msg.set_defaults(_handler=run_claim_eip191_msg)

    # 13. `sp8de chain {status|account|qrn-pool|bls-qc}`
    p_chn = sub.add_parser("chain", parents=[json_parent], help="Read-only Savanna 1.0s observer RPC & QRNG pool inspector")
    chn_sub = p_chn.add_subparsers(dest="chain_cmd", required=True, metavar="{status|account|qrn-pool|bls-qc}")

    for sc_name, sc_help, sc_fn in (
        ("status", "Show head block, LIB, producer, and chain_id", run_chain_status),
        ("qrn-pool", "Inspect active qrandom.para QCicada generators", run_chain_qrn_pool),
        ("bls-qc", "Inspect Savanna BLS12-381 2-chain finality lag", run_chain_bls_qc),
    ):
        sp = chn_sub.add_parser(sc_name, parents=[json_parent], help=sc_help)
        sp.add_argument("--rpc-url", default=DEFAULT_OBSERVER_RPC)
        sp.add_argument("--offline", action="store_true")
        sp.set_defaults(_handler=sc_fn)

    p_chn_ac = chn_sub.add_parser("account", parents=[json_parent], help="Inspect account balance and permission hierarchy")
    p_chn_ac.add_argument("--account", required=True)
    p_chn_ac.add_argument("--rpc-url", default=DEFAULT_OBSERVER_RPC)
    p_chn_ac.add_argument("--offline", action="store_true")
    p_chn_ac.set_defaults(_handler=run_chain_account)

    # 14. `sp8de proof verify`
    p_prf = sub.add_parser("proof", parents=[json_parent], help="Standalone cryptographic proof verification (WOTS+, ML-DSA, X-Wing, DLEQ)")
    prf_sub = p_prf.add_subparsers(dest="proof_cmd", required=True, metavar="{verify}")
    p_prf_v = prf_sub.add_parser("verify", parents=[json_parent], help="Verify cryptographic proof suite")
    p_prf_v.add_argument("--type", choices=("all", "wots", "mldsa65", "mldsa87", "xwing", "dleq"), default="all")
    p_prf_v.set_defaults(_handler=run_proof_verify)

    # 15. `sp8de agent {status|regagent-esr|pause-drill}`
    p_agt = sub.add_parser("agent", parents=[json_parent], help="AI Agent PolicyProxy (spade.guard) status, registration & 1.0s pauseagent drill")
    agt_sub = p_agt.add_subparsers(dest="agent_cmd", required=True, metavar="{status|regagent-esr|pause-drill}")

    p_ag_st = agt_sub.add_parser("status", parents=[json_parent], help="Inspect spade.guard agent wallet status")
    p_ag_st.add_argument("--account", default=None)
    p_ag_st.add_argument("--rpc-url", default=DEFAULT_OBSERVER_RPC)
    p_ag_st.add_argument("--offline", action="store_true")
    p_ag_st.set_defaults(_handler=run_agent_status)

    p_ag_reg = agt_sub.add_parser("regagent-esr", parents=[json_parent], help="Unsigned spade.guard::regagent esr://")
    p_ag_reg.add_argument("--owner", required=True)
    p_ag_reg.add_argument("--agent", required=True)
    p_ag_reg.add_argument("--policy-hash", required=True)
    p_ag_reg.add_argument("--daily-cap", default="500.0000")
    p_ag_reg.add_argument("--symbol", choices=("SPAX", "SPX"), default="SPAX")
    p_ag_reg.add_argument("--chain-id", default=CANONICAL_CHAIN_ID)
    p_ag_reg.set_defaults(_handler=run_agent_regagent_esr)

    p_ag_pd = agt_sub.add_parser("pause-drill", parents=[json_parent], help="1.0s spade.guard::pauseagent emergency kill-switch esr://")
    p_ag_pd.add_argument("--actor", required=True)
    p_ag_pd.add_argument("--agent", required=True)
    p_ag_pd.add_argument("--chain-id", default=CANONICAL_CHAIN_ID)
    p_ag_pd.set_defaults(_handler=run_agent_pause_drill)

    # 16. `sp8de gov {proposals|validators|vote-esr}`
    p_gov = sub.add_parser("gov", parents=[json_parent], help="spade.gov governance proposals, validators & unsigned castvote esr://")
    gov_sub = p_gov.add_subparsers(dest="gov_cmd", required=True, metavar="{proposals|validators|vote-esr}")

    p_gv_p = gov_sub.add_parser("proposals", parents=[json_parent], help="List active spade.gov proposals")
    p_gv_p.add_argument("--rpc-url", default=DEFAULT_OBSERVER_RPC)
    p_gv_p.add_argument("--offline", action="store_true")
    p_gv_p.set_defaults(_handler=run_gov_proposals)

    p_gv_v = gov_sub.add_parser("validators", parents=[json_parent], help="List Savanna block producers / finalizers")
    p_gv_v.add_argument("--rpc-url", default=DEFAULT_OBSERVER_RPC)
    p_gv_v.add_argument("--offline", action="store_true")
    p_gv_v.set_defaults(_handler=run_gov_validators)

    p_gv_vt = gov_sub.add_parser("vote-esr", parents=[json_parent], help="Unsigned spade.gov::castvote esr://")
    p_gv_vt.add_argument("--voter", required=True)
    p_gv_vt.add_argument("--proposal-id", type=int, required=True)
    p_gv_vt.add_argument("--choice", choices=("yes", "no", "abstain"), default="yes")
    p_gv_vt.add_argument("--chain-id", default=CANONICAL_CHAIN_ID)
    p_gv_vt.set_defaults(_handler=run_gov_vote_esr)

    # 17. `sp8de vault {init|seal|verify|restore|freeze-esr}`
    p_vlt = sub.add_parser(
        "vault",
        parents=[json_parent],
        help="Self-securing post-quantum data & anti-ransomware backups (ML-KEM / X-Wing + Feldman VSS + spade.cert)",
    )
    vlt_sub = p_vlt.add_subparsers(dest="vault_cmd", required=True, metavar="{init|seal|verify|restore|freeze-esr}")

    p_vlt_init = vlt_sub.add_parser("init", parents=[json_parent], help="Initialize PQ vault (vault_pub.json + sealed_dk + Feldman shares)")
    p_vlt_init.add_argument("--out-dir", required=True, help="Output directory for vault bundles and custodian shares")
    p_vlt_init.add_argument("--threshold", type=int, default=2, help="Feldman VSS threshold t (2..shares)")
    p_vlt_init.add_argument("--shares", type=int, default=3, help="Total Feldman VSS shares n (2..15)")
    p_vlt_init.add_argument("--kem", choices=("auto", "xwing", "mlkem1024", "mlkem768"), default="auto")
    p_vlt_init.add_argument("--account", default="alice1111111", help="Associated SP8DE Antelope account")
    p_vlt_init.set_defaults(_handler=run_vault_init)

    p_vlt_seal = vlt_sub.add_parser("seal", parents=[json_parent], help="Encrypt file or directory using ONLY vault_pub.json (write-only)")
    p_vlt_seal.add_argument("--input", required=True, help="Source file or directory to seal")
    p_vlt_seal.add_argument("--pub", required=True, help="Path to public-only vault_pub.json")
    p_vlt_seal.add_argument("--out-dir", required=True, help="Output directory for snapshot.sp8vault.json and .bin")
    p_vlt_seal.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE, help="Chunk size in bytes (1024..16777216)")
    p_vlt_seal.add_argument("--signer", default=None, help="Optional Antelope account to emit spade.cert::notarize esr://")
    p_vlt_seal.add_argument("--beacon-q", default=None, help="Optional 64-hex qrandom.para beacon digest")
    p_vlt_seal.add_argument("--block-num", type=int, default=1, help="Beacon block number for notarization")
    p_vlt_seal.add_argument("--chain-id", default=CANONICAL_CHAIN_ID)
    p_vlt_seal.set_defaults(_handler=run_vault_seal)

    p_vlt_ver = vlt_sub.add_parser("verify", parents=[json_parent], help="Verify snapshot Merkle root and SHA-256 offline (zero decryption keys)")
    p_vlt_ver.add_argument("--manifest", required=True, help="Path to snapshot.sp8vault.json")
    p_vlt_ver.add_argument("--payload", required=True, help="Path to snapshot.sp8vault.bin")
    p_vlt_ver.add_argument("--simulate-tamper", action="store_true", help="Flip 1 bit in memory to verify fail-closed detection")
    p_vlt_ver.set_defaults(_handler=run_vault_verify)

    p_vlt_rst = vlt_sub.add_parser("restore", parents=[json_parent], help="Verify Merkle root + (t, n) Feldman shares and restore snapshot")
    p_vlt_rst.add_argument("--manifest", required=True, help="Path to snapshot.sp8vault.json")
    p_vlt_rst.add_argument("--payload", required=True, help="Path to snapshot.sp8vault.bin")
    p_vlt_rst.add_argument("--sealed-dk", required=True, help="Path to sealed_dk.json")
    p_vlt_rst.add_argument("--shares", required=True, help="Comma-separated paths to >= t .sp8share.json files")
    p_vlt_rst.add_argument("--out", required=True, help="Destination file or directory path")
    p_vlt_rst.set_defaults(_handler=run_vault_restore)

    p_vlt_frz = vlt_sub.add_parser("freeze-esr", parents=[json_parent], help="Emit unsigned spade.cert::emergfreeze esr:// for 1.0s revocation")
    p_vlt_frz.add_argument("--actor", required=True)
    p_vlt_frz.add_argument("--target", required=True)
    p_vlt_frz.add_argument("--reason-hash", default=None)
    p_vlt_frz.add_argument("--chain-id", default=CANONICAL_CHAIN_ID)
    p_vlt_frz.set_defaults(_handler=run_vault_freeze_esr)

    return parser


def _extract_global_json_flag(raw_argv: Sequence[str]) -> bool:
    for tok in raw_argv:
        if tok == "--":
            break
        if tok == "--json":
            return True
    return False


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv: List[str] = list(sys.argv[1:] if argv is None else argv)
    json_requested = _extract_global_json_flag(raw_argv)

    # Layer-1 CLI-wide SecretFirewall check BEFORE argparse (zero echo on error!)
    intercept = inspect_cli_inputs(raw_argv)
    if intercept.blocked:
        return emit_firewall_rejection(
            intercept.pattern_type or "secret_material",
            json_mode=json_requested,
        )

    parser = build_parser()
    if not raw_argv:
        parser.print_help()
        return 0

    args = parser.parse_args(raw_argv)
    json_mode = json_requested or bool(getattr(args, "json", False))

    if getattr(args, "version", False) and not getattr(args, "group", None):
        return run_version_cmd(args, json_mode=json_mode)

    handler: Optional[Callable[..., int]] = getattr(args, "_handler", None)
    if handler is None:
        parser.print_help()
        return 2

    return int(handler(args, json_mode=json_mode))


if __name__ == "__main__":
    raise SystemExit(main())
