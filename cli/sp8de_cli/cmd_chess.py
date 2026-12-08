# SPDX-License-Identifier: Apache-2.0
"""Implementation of `sp8de game chess` (`sp8de_cli/cmd_chess.py`)."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence

from sp8de_cli.esr import ENTROPY_POOL_MODES, build_chess_start_esr, parse_spx_units
from sp8de_cli.output import AnsiStyle, emit_result, render_kv_panel, render_table
from sp8de_cli.quantum_chess import (
    PIECE_LABELS,
    ChessMatchState,
    QuantumChessSpinResult,
    apply_chess_move,
    choose_grandmaster_move,
    create_new_chess_match,
    find_allowed_move_by_token,
    format_spx_units,
    parse_square_name,
    render_board_ascii,
    resign_chess_match,
    settle_quantum_chess_match,
    spin_quantum_chess_step,
)

GOLDEN_MATCH_ID = 6101
GOLDEN_BOARD_HASH_HEX = "3ac2cec55ca308bdabdd2c1283b68c12e70a775d006c329d6af6b32268ee3fa2"
GOLDEN_SPIN_SEED_HEX = "f6b4a546fa6b2cd6411a423d88cd890535ed3bd64cb46235779ec235cec6b369"
GOLDEN_FORCED_PIECE = 2
GOLDEN_STEP_MODE = "FORCED_GAMBIT"
GOLDEN_RAW_U32 = 1975223653
GOLDEN_ALLOWED = ["Nb1-c3", "Ng1-f3"]


def _serialize_spin(spin: Optional[QuantumChessSpinResult]) -> Optional[Dict[str, Any]]:
    if spin is None:
        return None
    return {
        "match_id": spin.match_id,
        "ply": spin.ply,
        "pool_mode": spin.pool_mode,
        "pool_mode_name": ENTROPY_POOL_MODES.get(spin.pool_mode, "PUBLIC_REPUTATION_POOL"),
        "board_hash_hex": spin.board_hash_hex,
        "spin_seed_hex": spin.spin_seed_hex,
        "available_piece_classes": [
            {"code": c, "label": PIECE_LABELS[c]} for c in spin.available_piece_classes
        ],
        "forced_piece_code": spin.forced_piece,
        "forced_piece": PIECE_LABELS[spin.forced_piece],
        "step_mode": spin.step_mode,
        "step_mode_summary": spin.step_mode_summary,
        "piece_sample": {
            "index": spin.piece_sample.index,
            "modulus": spin.piece_sample.modulus,
            "raw_u32": spin.piece_sample.raw_u32,
            "cutoff_lm": spin.piece_sample.cutoff_lm,
            "rehash_count": spin.piece_sample.rehash_count,
            "digest_hex": spin.piece_sample.digest_hex,
        },
        "mode_sample": {
            "index": spin.mode_sample.index,
            "modulus": spin.mode_sample.modulus,
            "raw_u32": spin.mode_sample.raw_u32,
            "cutoff_lm": spin.mode_sample.cutoff_lm,
            "rehash_count": spin.mode_sample.rehash_count,
            "digest_hex": spin.mode_sample.digest_hex,
        },
        "allowed_moves": [mv.notation for mv in spin.allowed_moves],
    }


def _serialize_match(match: ChessMatchState, *, nodes_searched: int = 0) -> Dict[str, Any]:
    settlement_dict: Optional[Dict[str, Any]] = None
    if match.settlement is not None:
        s = match.settlement
        settlement_dict = {
            "terminal_status": s.terminal_status,
            "winner_side": s.winner_side,
            "payout_bps": s.payout_bps,
            "gross_payout_units": s.gross_payout_units,
            "gross_payout_spx": format_spx_units(s.gross_payout_units),
            "net_delta_units": s.net_delta_units,
            "net_delta_spx": format_spx_units(s.net_delta_units),
            "blitz_bonus_count": s.blitz_bonus_count,
            "speed_mate_bonus_applied": s.speed_mate_bonus_applied,
        }

    return {
        "ok": True,
        "subcommand": "game chess",
        "domain_tag": "SP8DE_CHESS_SPIN_V1",
        "match_id": match.match_id,
        "game_mode": match.game_mode,
        "bet_side": match.bet_side,
        "stake_units": match.stake_units,
        "stake_spx": format_spx_units(match.stake_units),
        "pool_mode": match.pool_mode,
        "pool_mode_name": ENTROPY_POOL_MODES.get(match.pool_mode, "PUBLIC_REPUTATION_POOL"),
        "turn": match.turn,
        "ply": match.ply,
        "status": match.status,
        "in_check": match.in_check,
        "eval_cp_white": match.eval_cp_white,
        "white_blitz_hits": match.white_blitz_hits,
        "black_blitz_hits": match.black_blitz_hits,
        "nodes_searched": nodes_searched,
        "board_ascii": render_board_ascii(match.board),
        "current_spin": _serialize_spin(match.current_spin),
        "history": [
            {
                "ply": e.ply,
                "color": e.color,
                "notation": e.notation,
                "forced_piece": PIECE_LABELS[e.forced_piece],
                "step_mode": e.step_mode,
                "gave_check": e.gave_check,
                "was_capture": e.was_capture,
                "blitz_bonus_triggered": e.blitz_bonus_triggered,
                "spin_digest_hex": e.spin_digest_hex,
                "eval_cp_white": e.eval_cp_white,
            }
            for e in match.history
        ],
        "settlement": settlement_dict,
    }


def _render_chess_human(d: Mapping[str, Any], st: AnsiStyle) -> str:
    if not d.get("ok"):
        return render_kv_panel("Grandmaster Quantum Chess Error", [("Error", str(d.get("error", "")))], style=st)
    if d.get("mode") == "emit_esr":
        esr_info = d.get("esr") or {}
        rows = [
            ("Contract / Action", f"{esr_info.get('contract')}::{esr_info.get('action')}"),
            ("Player / Permission", f"{esr_info.get('player')}@{esr_info.get('permission')}"),
            ("Table / Stake", f"#{esr_info.get('table_id')} · {esr_info.get('wager_spx')}"),
            ("Payload Hash", str(esr_info.get("payload_hash_sha256", ""))[:36] + "..."),
            ("Unsigned esr://", str(esr_info.get("esr_uri", ""))),
        ]
        return render_kv_panel("SP8DE Grandmaster Chess Unsigned EEP-7 esr://", rows, style=st)
    if d.get("mode") == "self_test":
        rows = [
            ("Verdict", st.badge(bool(d.get("ok")))),
            ("Golden Vector Match", str(d.get("golden_vector_matched"))),
            ("boardHash32", str(d.get("board_hash_hex", ""))[:32] + "..."),
            ("spinSeed32", str(d.get("spin_seed_hex", ""))[:32] + "..."),
            ("Check-Evasion Spins", f"{d.get('check_evasion_spins_verified')} plies (0 deadlocks)"),
            ("AI Arena Sample Plies", str(d.get("ai_sample_plies"))),
            ("Settlement Conservation", f"{d.get('settlement_check_gross_spx')} ({d.get('settlement_check_bps')} bps)"),
        ]
        return render_kv_panel("SP8DE Grandmaster Quantum Chess Self-Test", rows, style=st)

    lines: List[str] = [
        render_kv_panel(
            f"Grandmaster Quantum Chess · Match #{d['match_id']}",
            [
                ("Mode / Backed", f"{d['game_mode']} · {d['bet_side']}"),
                ("Stake", str(d["stake_spx"])),
                ("Status / Turn", f"{d['status']} · Ply {d['ply']} ({d['turn']})"),
                ("Eval (White)", f"{int(d['eval_cp_white']):+d} cp"),
            ],
            style=st,
        ),
        "",
        str(d.get("board_ascii", "")),
    ]
    spin = d.get("current_spin")
    if isinstance(spin, dict):
        lines.append("")
        lines.append(
            render_kv_panel(
                "Active Quantum Move Spin (SP8DE_CHESS_SPIN_V1)",
                [
                    ("Spun Piece / Mode", f"{spin['forced_piece']} · {spin['step_mode']}"),
                    ("Rule", str(spin["step_mode_summary"])),
                    ("Allowed Moves", ", ".join(spin.get("allowed_moves", []))),
                    ("Zero-Bias Proof", f"u32={spin['piece_sample']['raw_u32']} < L_{spin['piece_sample']['modulus']}={spin['piece_sample']['cutoff_lm']}"),
                ],
                style=st,
            )
        )
    hist = d.get("history") or []
    if hist:
        lines.append("")
        lines.append(
            render_table(
                ("Ply", "Side", "Move", "Spun Piece", "Mode", "Eval"),
                [
                    (str(h["ply"]), str(h["color"]), str(h["notation"]), str(h["forced_piece"]), str(h["step_mode"]), f"{int(h['eval_cp_white']):+d}")
                    for h in hist[-12:]
                ],
                title="Move & Quantum Spin Log (latest)",
                style=st,
            )
        )
    sett = d.get("settlement")
    if isinstance(sett, dict):
        lines.append("")
        lines.append(
            render_kv_panel(
                "Settlement",
                [
                    ("Terminal", str(sett["terminal_status"])),
                    ("Winner", str(sett.get("winner_side") or "NONE")),
                    ("Payout", f"{sett['gross_payout_spx']} ({sett['payout_bps']} bps, net {sett['net_delta_spx']})"),
                ],
                style=st,
            )
        )
    return "\n".join(lines)


def _run_self_test(*, json_mode: bool) -> int:
    m0 = create_new_chess_match(
        match_id=GOLDEN_MATCH_ID,
        game_mode="HUMAN_VS_AI",
        bet_side="WHITE",
        stake_units=50_000,
        pool_mode=0,
    )
    spin = m0.current_spin
    assert spin is not None
    golden_ok = (
        spin.board_hash_hex == GOLDEN_BOARD_HASH_HEX
        and spin.spin_seed_hex == GOLDEN_SPIN_SEED_HEX
        and spin.forced_piece == GOLDEN_FORCED_PIECE
        and spin.step_mode == GOLDEN_STEP_MODE
        and spin.piece_sample.raw_u32 == GOLDEN_RAW_U32
        and [mv.notation for mv in spin.allowed_moves] == GOLDEN_ALLOWED
    )

    check_board = [0] * 64
    check_board[parse_square_name("e1")] = 6
    check_board[parse_square_name("c2")] = 3
    check_board[parse_square_name("a1")] = 4
    check_board[parse_square_name("e8")] = -4
    check_board[parse_square_name("h8")] = -6
    for ply in range(1, 21):
        cs = spin_quantum_chess_step(
            match_id=777,
            ply=ply,
            pool_mode=0,
            board=check_board,
            turn="W",
            castling_mask=0,
            ep_square=None,
            halfmove_clock=0,
        )
        if cs.available_piece_classes != (3, 6) or not cs.allowed_moves:
            golden_ok = False
            break
        if cs.piece_sample.raw_u32 >= cs.piece_sample.cutoff_lm or cs.mode_sample.raw_u32 >= cs.mode_sample.cutoff_lm:
            golden_ok = False
            break

    ai_match = create_new_chess_match(
        match_id=6102,
        game_mode="AI_VS_AI",
        bet_side="WHITE",
        stake_units=50_000,
        pool_mode=0,
    )
    for _ in range(4):
        if ai_match.status != "IN_PROGRESS" or ai_match.current_spin is None:
            break
        best_mv, _, _ = choose_grandmaster_move(
            board=ai_match.board,
            turn=ai_match.turn,
            castling_mask=ai_match.castling_mask,
            ep_square=ai_match.ep_square,
            allowed_moves=ai_match.current_spin.allowed_moves,
            depth=2,
        )
        ai_match = apply_chess_move(ai_match, best_mv)

    sett = settle_quantum_chess_match(
        status="WHITE_CHECKMATE",
        game_mode="HUMAN_VS_AI",
        bet_side="WHITE",
        stake_units=100_000,
        ply=24,
        white_blitz_hits=10,
        black_blitz_hits=0,
        eval_cp_white=900,
    )
    ok = bool(golden_ok and ai_match.ply == 4 and sett.payout_bps == 25_000 and sett.gross_payout_units == 250_000)
    payload: Dict[str, Any] = {
        "ok": ok,
        "subcommand": "game chess",
        "mode": "self_test",
        "golden_vector_matched": golden_ok,
        "board_hash_hex": spin.board_hash_hex,
        "spin_seed_hex": spin.spin_seed_hex,
        "forced_piece": PIECE_LABELS[spin.forced_piece],
        "step_mode": spin.step_mode,
        "allowed_moves": [mv.notation for mv in spin.allowed_moves],
        "check_evasion_spins_verified": 20,
        "ai_sample_plies": ai_match.ply,
        "settlement_check_bps": sett.payout_bps,
        "settlement_check_gross_spx": format_spx_units(sett.gross_payout_units),
    }
    return emit_result(payload, json_mode=json_mode, human_renderer=_render_chess_human, exit_code=0 if ok else 1)


def run_game_chess(args: Any, *, json_mode: bool) -> int:
    if bool(getattr(args, "self_test", False)):
        return _run_self_test(json_mode=json_mode)

    try:
        stake_units, _ = parse_spx_units(getattr(args, "stake", "5.0000"), symbol="SPX")
    except ValueError as exc:
        return emit_result({"ok": False, "subcommand": "game chess", "error": str(exc)}, json_mode=json_mode, exit_code=2)

    raw_mode = str(getattr(args, "mode", "human-vs-ai")).strip().lower()
    game_mode = "AI_VS_AI" if raw_mode == "ai-vs-ai" else "HUMAN_VS_AI"
    bet_side = str(getattr(args, "bet", "white")).strip().upper()
    if bet_side not in ("WHITE", "BLACK", "DRAW"):
        bet_side = "WHITE"
    if game_mode == "HUMAN_VS_AI" and bet_side == "DRAW":
        bet_side = "WHITE"
    match_id = int(getattr(args, "match_id", GOLDEN_MATCH_ID))
    pool_mode = int(getattr(args, "pool_mode", 0))
    depth = int(getattr(args, "depth", 2))
    max_plies = max(1, min(160, int(getattr(args, "max_plies", 20))))

    if bool(getattr(args, "emit_esr", False)):
        try:
            mode_code = 1 if game_mode == "AI_VS_AI" else 0
            side_code = 0 if bet_side == "WHITE" else (1 if bet_side == "BLACK" else 2)
            esr_doc = build_chess_start_esr(
                player=str(getattr(args, "player", "hero.spade")).strip() or "hero.spade",
                stake_spx=getattr(args, "stake", "5.0000"),
                table_id=int(getattr(args, "table_id", 1)),
                game_mode=mode_code,
                bet_side=side_code,
            )
        except ValueError as exc:
            return emit_result({"ok": False, "subcommand": "game chess", "error": str(exc)}, json_mode=json_mode, exit_code=2)
        return emit_result(
            {
                "ok": True,
                "subcommand": "game chess",
                "mode": "emit_esr",
                "contract": "spade.chess",
                "esr": esr_doc,
            },
            json_mode=json_mode,
            human_renderer=_render_chess_human,
            exit_code=0,
        )

    match = create_new_chess_match(
        match_id=match_id,
        game_mode=game_mode,
        bet_side=bet_side,
        stake_units=stake_units,
        pool_mode=pool_mode,
    )

    if bool(getattr(args, "spin_only", False)):
        return emit_result(_serialize_match(match), json_mode=json_mode, human_renderer=_render_chess_human, exit_code=0)

    total_nodes = 0

    if bool(getattr(args, "interactive", False)) and not json_mode:
        print(render_board_ascii(match.board))
        while match.status == "IN_PROGRESS" and match.current_spin is not None:
            spin = match.current_spin
            allowed_str = ", ".join(mv.notation for mv in spin.allowed_moves)
            print(f"\nPly {match.ply + 1} ({match.turn}) | Spin: {spin.step_mode} {PIECE_LABELS[spin.forced_piece]} | Allowed: {allowed_str}")
            try:
                cmd = input("chess> [move | auto | resign]: ").strip()
            except EOFError:
                break
            if cmd.lower() == "resign":
                match = resign_chess_match(match)
                break
            if cmd.lower() in ("auto", ""):
                chosen, _, nodes = choose_grandmaster_move(
                    board=match.board,
                    turn=match.turn,
                    castling_mask=match.castling_mask,
                    ep_square=match.ep_square,
                    allowed_moves=spin.allowed_moves,
                    depth=depth,
                )
                total_nodes += nodes
            else:
                chosen = find_allowed_move_by_token(spin.allowed_moves, cmd)
                if chosen is None:
                    print(f"Illegal or spin-forbidden move {cmd!r}. Allowed: {allowed_str}")
                    continue
            match = apply_chess_move(match, chosen)
            if match.status == "IN_PROGRESS" and game_mode == "HUMAN_VS_AI" and match.turn == "B" and match.current_spin is not None:
                ai_mv, _, ai_nodes = choose_grandmaster_move(
                    board=match.board,
                    turn=match.turn,
                    castling_mask=match.castling_mask,
                    ep_square=match.ep_square,
                    allowed_moves=match.current_spin.allowed_moves,
                    depth=depth,
                )
                total_nodes += ai_nodes
                match = apply_chess_move(match, ai_mv)
            print(render_board_ascii(match.board))
        return emit_result(_serialize_match(match, nodes_searched=total_nodes), json_mode=False, human_renderer=_render_chess_human, exit_code=0)

    if game_mode == "AI_VS_AI":
        for _ in range(max_plies):
            if match.status != "IN_PROGRESS" or match.current_spin is None:
                break
            chosen, _, nodes = choose_grandmaster_move(
                board=match.board,
                turn=match.turn,
                castling_mask=match.castling_mask,
                ep_square=match.ep_square,
                allowed_moves=match.current_spin.allowed_moves,
                depth=depth,
            )
            total_nodes += nodes
            match = apply_chess_move(match, chosen)
    else:
        moves_arg = getattr(args, "moves", None)
        if moves_arg:
            tokens: Sequence[str] = [t.strip() for t in str(moves_arg).split(",") if t.strip()]
            for tok in tokens:
                if match.status != "IN_PROGRESS" or match.current_spin is None:
                    break
                if tok.lower() == "auto":
                    chosen, _, nodes = choose_grandmaster_move(
                        board=match.board,
                        turn=match.turn,
                        castling_mask=match.castling_mask,
                        ep_square=match.ep_square,
                        allowed_moves=match.current_spin.allowed_moves,
                        depth=depth,
                    )
                    total_nodes += nodes
                else:
                    chosen = find_allowed_move_by_token(match.current_spin.allowed_moves, tok)
                    if chosen is None:
                        allowed = [mv.notation for mv in match.current_spin.allowed_moves]
                        return emit_result(
                            {
                                "ok": False,
                                "subcommand": "game chess",
                                "error": f"Move {tok!r} is illegal or forbidden by active Quantum Move Spin",
                                "allowed_moves": allowed,
                            },
                            json_mode=json_mode,
                            exit_code=2,
                        )
                match = apply_chess_move(match, chosen)
                if match.status == "IN_PROGRESS" and match.turn == "B" and match.current_spin is not None:
                    ai_mv, _, ai_nodes = choose_grandmaster_move(
                        board=match.board,
                        turn=match.turn,
                        castling_mask=match.castling_mask,
                        ep_square=match.ep_square,
                        allowed_moves=match.current_spin.allowed_moves,
                        depth=depth,
                    )
                    total_nodes += ai_nodes
                    match = apply_chess_move(match, ai_mv)
        if bool(getattr(args, "resign", False)) and match.status == "IN_PROGRESS":
            match = resign_chess_match(match)

    return emit_result(
        _serialize_match(match, nodes_searched=total_nodes),
        json_mode=json_mode,
        human_renderer=_render_chess_human,
        exit_code=0,
    )
