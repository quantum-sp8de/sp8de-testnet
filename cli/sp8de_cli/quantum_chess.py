# SPDX-License-Identifier: Apache-2.0
"""Bit-Exact Grandmaster Quantum Chess Engine (`SP8DE_CHESS_SPIN_V1`) for `sp8de_cli`.

Implements pure-integer FIDE chess rules, zero-bias SHA-256 Quantum Move Spin
matching Web TypeScript (`quantumChessEngine.ts`) and Android Kotlin (`QuantumChessEngine.kt`)
bit-for-bit, Negamax Alpha-Beta Grandmaster AI, and zero-float integer stake settlement.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct
from typing import Dict, List, Optional, Sequence, Tuple

CHESS_BASE_WIN_BPS: int = 19_800
CHESS_BLITZ_BONUS_BPS: int = 500
CHESS_SPEED_MATE_BONUS_BPS: int = 1_000
CHESS_MAX_PAYOUT_BPS: int = 25_000
CHESS_DRAW_PUSH_BPS: int = 10_000
CHESS_AI_DRAW_PAYOUT_BPS: int = 45_000
CHESS_MAX_PLIES: int = 160
CHESS_ADJUDICATION_CP_THRESHOLD: int = 300

PIECE_LABELS: Dict[int, str] = {
    1: "Pawn",
    2: "Knight",
    3: "Bishop",
    4: "Rook",
    5: "Queen",
    6: "King",
}

PIECE_GLYPHS_WHITE: Dict[int, str] = {1: "♙", 2: "♘", 3: "♗", 4: "♖", 5: "♕", 6: "♔"}
PIECE_GLYPHS_BLACK: Dict[int, str] = {1: "♟", 2: "♞", 3: "♝", 4: "♜", 5: "♛", 6: "♚"}
PIECE_ASCII_WHITE: Dict[int, str] = {1: "P", 2: "N", 3: "B", 4: "R", 5: "Q", 6: "K"}
PIECE_ASCII_BLACK: Dict[int, str] = {1: "p", 2: "n", 3: "b", 4: "r", 5: "q", 6: "k"}

INITIAL_BOARD: Tuple[int, ...] = (
    -4, -2, -3, -5, -6, -3, -2, -4,
    -1, -1, -1, -1, -1, -1, -1, -1,
     0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,
     1,  1,  1,  1,  1,  1,  1,  1,
     4,  2,  3,  5,  6,  3,  2,  4,
)

PIECE_VALUES_CP: Tuple[int, ...] = (0, 100, 320, 330, 500, 900, 20_000)

PST_PAWN: Tuple[int, ...] = (
     0,  0,  0,  0,  0,  0,  0,  0,
    50, 50, 50, 50, 50, 50, 50, 50,
    10, 10, 20, 30, 30, 20, 10, 10,
     5,  5, 10, 25, 25, 10,  5,  5,
     0,  0,  0, 20, 20,  0,  0,  0,
     5, -5,-10,  0,  0,-10, -5,  5,
     5, 10, 10,-20,-20, 10, 10,  5,
     0,  0,  0,  0,  0,  0,  0,  0,
)

PST_KNIGHT: Tuple[int, ...] = (
    -50,-40,-30,-30,-30,-30,-40,-50,
    -40,-20,  0,  0,  0,  0,-20,-40,
    -30,  0, 10, 15, 15, 10,  0,-30,
    -30,  5, 15, 20, 20, 15,  5,-30,
    -30,  0, 15, 20, 20, 15,  0,-30,
    -30,  5, 10, 15, 15, 10,  5,-30,
    -40,-20,  0,  5,  5,  0,-20,-40,
    -50,-40,-30,-30,-30,-30,-40,-50,
)

PST_BISHOP: Tuple[int, ...] = (
    -20,-10,-10,-10,-10,-10,-10,-20,
    -10,  0,  0,  0,  0,  0,  0,-10,
    -10,  0,  5, 10, 10,  5,  0,-10,
    -10,  5,  5, 10, 10,  5,  5,-10,
    -10,  0, 10, 10, 10, 10,  0,-10,
    -10, 10, 10, 10, 10, 10, 10,-10,
    -10,  5,  0,  0,  0,  0,  5,-10,
    -20,-10,-10,-10,-10,-10,-10,-20,
)

PST_ROOK: Tuple[int, ...] = (
     0,  0,  0,  0,  0,  0,  0,  0,
     5, 10, 10, 10, 10, 10, 10,  5,
    -5,  0,  0,  0,  0,  0,  0, -5,
    -5,  0,  0,  0,  0,  0,  0, -5,
    -5,  0,  0,  0,  0,  0,  0, -5,
    -5,  0,  0,  0,  0,  0,  0, -5,
    -5,  0,  0,  0,  0,  0,  0, -5,
     0,  0,  0,  5,  5,  0,  0,  0,
)

PST_QUEEN: Tuple[int, ...] = (
    -20,-10,-10, -5, -5,-10,-10,-20,
    -10,  0,  0,  0,  0,  0,  0,-10,
    -10,  0,  5,  5,  5,  5,  0,-10,
     -5,  0,  5,  5,  5,  5,  0, -5,
      0,  0,  5,  5,  5,  5,  0, -5,
    -10,  5,  5,  5,  5,  5,  0,-10,
    -10,  0,  5,  0,  0,  0,  0,-10,
    -20,-10,-10, -5, -5,-10,-10,-20,
)

PST_KING: Tuple[int, ...] = (
    -30,-40,-40,-50,-50,-40,-40,-30,
    -30,-40,-40,-50,-50,-40,-40,-30,
    -30,-40,-40,-50,-50,-40,-40,-30,
    -30,-40,-40,-50,-50,-40,-40,-30,
    -20,-30,-30,-40,-40,-30,-30,-20,
    -10,-20,-20,-20,-20,-20,-20,-10,
     20, 20,  0,  0,  0,  0, 20, 20,
     20, 30, 10,  0,  0, 10, 30, 20,
)

PST_BY_TYPE: Tuple[Tuple[int, ...], ...] = (
    PST_PAWN,
    PST_PAWN,
    PST_KNIGHT,
    PST_BISHOP,
    PST_ROOK,
    PST_QUEEN,
    PST_KING,
)

KNIGHT_DELTAS: Tuple[Tuple[int, int], ...] = (
    (-2, -1), (-2, 1), (-1, -2), (-1, 2),
    (1, -2), (1, 2), (2, -1), (2, 1),
)
BISHOP_DIRS: Tuple[Tuple[int, int], ...] = ((-1, -1), (-1, 1), (1, -1), (1, 1))
ROOK_DIRS: Tuple[Tuple[int, int], ...] = ((-1, 0), (1, 0), (0, -1), (0, 1))
KING_DELTAS: Tuple[Tuple[int, int], ...] = (
    (-1, -1), (-1, 0), (-1, 1),
    (0, -1),           (0, 1),
    (1, -1),  (1, 0),  (1, 1),
)
QUEEN_DIRS: Tuple[Tuple[int, int], ...] = BISHOP_DIRS + ROOK_DIRS
PROMO_ORDER: Tuple[int, ...] = (5, 4, 3, 2)


@dataclass(frozen=True)
class ChessMove:
    from_sq: int
    to_sq: int
    piece_type: int
    captured: int
    promotion: int
    is_en_passant: bool
    is_castling: Optional[str]
    notation: str


@dataclass(frozen=True)
class ZeroBiasChessSample:
    index: int
    modulus: int
    raw_u32: int
    cutoff_lm: int
    rehash_count: int
    digest_hex: str


@dataclass(frozen=True)
class QuantumChessSpinResult:
    match_id: int
    ply: int
    pool_mode: int
    board_hash_hex: str
    spin_seed_hex: str
    available_piece_classes: Tuple[int, ...]
    forced_piece: int
    step_mode: str
    step_mode_summary: str
    piece_sample: ZeroBiasChessSample
    mode_sample: ZeroBiasChessSample
    allowed_moves: Tuple[ChessMove, ...]


@dataclass(frozen=True)
class ChessMoveLogEntry:
    ply: int
    color: str
    notation: str
    forced_piece: int
    step_mode: str
    gave_check: bool
    was_capture: bool
    blitz_bonus_triggered: bool
    spin_digest_hex: str
    eval_cp_white: int


@dataclass(frozen=True)
class ChessSettlementSummary:
    terminal_status: str
    winner_side: Optional[str]
    payout_bps: int
    gross_payout_units: int
    net_delta_units: int
    blitz_bonus_count: int
    speed_mate_bonus_applied: bool


@dataclass(frozen=True)
class ChessMatchState:
    match_id: int
    game_mode: str  # "HUMAN_VS_AI" | "AI_VS_AI"
    bet_side: str   # "WHITE" | "BLACK" | "DRAW"
    stake_units: int
    pool_mode: int
    board: Tuple[int, ...]
    turn: str       # "W" | "B"
    castling_mask: int
    ep_square: Optional[int]
    halfmove_clock: int
    ply: int
    last_move_from: Optional[int]
    last_move_to: Optional[int]
    in_check: bool
    white_blitz_hits: int
    black_blitz_hits: int
    position_counts: Dict[str, int]
    current_spin: Optional[QuantumChessSpinResult]
    history: Tuple[ChessMoveLogEntry, ...]
    status: str
    eval_cp_white: int
    settlement: Optional[ChessSettlementSummary]


def format_spx_units(units: int, symbol: str = "SPX") -> str:
    sign = "-" if units < 0 else ""
    a = abs(int(units))
    return f"{sign}{a // 10_000}.{a % 10_000:04d} {symbol}"


def square_name(sq: int) -> str:
    return f"{chr(97 + (sq & 7))}{8 - (sq >> 3)}"


def parse_square_name(name: str) -> int:
    clean = str(name or "").strip().lower()
    if len(clean) != 2 or not ("a" <= clean[0] <= "h") or not ("1" <= clean[1] <= "8"):
        raise ValueError(f"Invalid algebraic square: {name!r}")
    file_idx = ord(clean[0]) - 97
    rank_idx = 8 - (ord(clean[1]) - 48)
    return rank_idx * 8 + file_idx


def _build_move_notation(
    from_sq: int,
    to_sq: int,
    piece_type: int,
    captured: int,
    promotion: int,
    is_castling: Optional[str],
) -> str:
    if is_castling == "K":
        return "O-O"
    if is_castling == "Q":
        return "O-O-O"
    prefix = "" if piece_type == 1 else ("", "", "N", "B", "R", "Q", "K")[piece_type]
    sep = "x" if captured != 0 else "-"
    promo = "" if promotion == 0 else f"={('', '', 'N', 'B', 'R', 'Q', 'K')[promotion]}"
    return f"{prefix}{square_name(from_sq)}{sep}{square_name(to_sq)}{promo}"


def is_square_attacked_by(board: Sequence[int], sq: int, attacker: str) -> bool:
    r = sq >> 3
    c = sq & 7
    sign = 1 if attacker == "W" else -1

    pawn_dir = 1 if attacker == "W" else -1
    pr = r + pawn_dir
    if 0 <= pr < 8:
        if c - 1 >= 0 and board[pr * 8 + c - 1] == sign:
            return True
        if c + 1 < 8 and board[pr * 8 + c + 1] == sign:
            return True

    for dr, dc in KNIGHT_DELTAS:
        nr, nc = r + dr, c + dc
        if 0 <= nr < 8 and 0 <= nc < 8 and board[nr * 8 + nc] == sign * 2:
            return True

    for dr, dc in KING_DELTAS:
        nr, nc = r + dr, c + dc
        if 0 <= nr < 8 and 0 <= nc < 8 and board[nr * 8 + nc] == sign * 6:
            return True

    for dr, dc in BISHOP_DIRS:
        nr, nc = r + dr, c + dc
        while 0 <= nr < 8 and 0 <= nc < 8:
            p = board[nr * 8 + nc]
            if p != 0:
                if p == sign * 3 or p == sign * 5:
                    return True
                break
            nr += dr
            nc += dc

    for dr, dc in ROOK_DIRS:
        nr, nc = r + dr, c + dc
        while 0 <= nr < 8 and 0 <= nc < 8:
            p = board[nr * 8 + nc]
            if p != 0:
                if p == sign * 4 or p == sign * 5:
                    return True
                break
            nr += dr
            nc += dc

    return False


def find_king_square(board: Sequence[int], color: str) -> int:
    target = 6 if color == "W" else -6
    for i in range(64):
        if board[i] == target:
            return i
    return -1


def is_king_in_check(board: Sequence[int], color: str) -> bool:
    ksq = find_king_square(board, color)
    if ksq < 0:
        return False
    return is_square_attacked_by(board, ksq, "B" if color == "W" else "W")


def _apply_raw_move(
    board: Sequence[int],
    castling_mask: int,
    move: ChessMove,
    color: str,
    halfmove_clock: int,
) -> Tuple[Tuple[int, ...], int, Optional[int], int]:
    nxt = list(board)
    sign = 1 if color == "W" else -1
    next_castling = castling_mask
    next_ep: Optional[int] = None

    nxt[move.from_sq] = 0
    if move.is_en_passant:
        cap_sq = move.to_sq + 8 if color == "W" else move.to_sq - 8
        nxt[cap_sq] = 0

    if move.is_castling == "K":
        if color == "W":
            nxt[63] = 0
            nxt[61] = 4
        else:
            nxt[7] = 0
            nxt[5] = -4
    elif move.is_castling == "Q":
        if color == "W":
            nxt[56] = 0
            nxt[59] = 4
        else:
            nxt[0] = 0
            nxt[3] = -4

    placed = sign * (move.promotion if move.promotion != 0 else move.piece_type)
    nxt[move.to_sq] = placed

    if move.piece_type == 1 and abs((move.to_sq >> 3) - (move.from_sq >> 3)) == 2:
        next_ep = (move.from_sq + move.to_sq) >> 1

    if move.piece_type == 6:
        next_castling &= 0x0C if color == "W" else 0x03
    if move.from_sq == 63 or move.to_sq == 63:
        next_castling &= ~1
    if move.from_sq == 56 or move.to_sq == 56:
        next_castling &= ~2
    if move.from_sq == 7 or move.to_sq == 7:
        next_castling &= ~4
    if move.from_sq == 0 or move.to_sq == 0:
        next_castling &= ~8

    next_halfmove = 0 if (move.piece_type == 1 or move.captured != 0) else halfmove_clock + 1
    return tuple(nxt), next_castling, next_ep, next_halfmove


def generate_legal_moves(
    board: Sequence[int],
    turn: str,
    castling_mask: int,
    ep_square: Optional[int],
) -> List[ChessMove]:
    sign = 1 if turn == "W" else -1
    enemy = "B" if turn == "W" else "W"
    pseudo: List[ChessMove] = []

    for sq in range(64):
        p = board[sq]
        if p == 0 or (p < 0 if turn == "W" else p > 0):
            continue
        pt = abs(p)
        r, c = sq >> 3, sq & 7

        if pt == 1:
            direction = -1 if turn == "W" else 1
            start_rank = 6 if turn == "W" else 1
            promo_rank = 0 if turn == "W" else 7
            one_r = r + direction
            if 0 <= one_r < 8:
                one_sq = one_r * 8 + c
                if board[one_sq] == 0:
                    if one_r == promo_rank:
                        for pr in PROMO_ORDER:
                            pseudo.append(ChessMove(sq, one_sq, 1, 0, pr, False, None, _build_move_notation(sq, one_sq, 1, 0, pr, None)))
                    else:
                        pseudo.append(ChessMove(sq, one_sq, 1, 0, 0, False, None, _build_move_notation(sq, one_sq, 1, 0, 0, None)))
                        if r == start_rank:
                            two_sq = (r + 2 * direction) * 8 + c
                            if board[two_sq] == 0:
                                pseudo.append(ChessMove(sq, two_sq, 1, 0, 0, False, None, _build_move_notation(sq, two_sq, 1, 0, 0, None)))
                for dc in (-1, 1):
                    nc = c + dc
                    if not (0 <= nc < 8):
                        continue
                    cap_sq = one_r * 8 + nc
                    target = board[cap_sq]
                    if target != 0 and target * sign < 0:
                        if one_r == promo_rank:
                            for pr in PROMO_ORDER:
                                pseudo.append(ChessMove(sq, cap_sq, 1, target, pr, False, None, _build_move_notation(sq, cap_sq, 1, target, pr, None)))
                        else:
                            pseudo.append(ChessMove(sq, cap_sq, 1, target, 0, False, None, _build_move_notation(sq, cap_sq, 1, target, 0, None)))
                    elif ep_square is not None and cap_sq == ep_square:
                        ep_cap = -sign
                        pseudo.append(ChessMove(sq, cap_sq, 1, ep_cap, 0, True, None, _build_move_notation(sq, cap_sq, 1, ep_cap, 0, None)))
        elif pt == 2:
            for dr, dc in KNIGHT_DELTAS:
                nr, nc = r + dr, c + dc
                if 0 <= nr < 8 and 0 <= nc < 8:
                    to = nr * 8 + nc
                    target = board[to]
                    if target == 0 or target * sign < 0:
                        pseudo.append(ChessMove(sq, to, 2, target, 0, False, None, _build_move_notation(sq, to, 2, target, 0, None)))
        elif pt in (3, 4, 5):
            dirs = BISHOP_DIRS if pt == 3 else (ROOK_DIRS if pt == 4 else QUEEN_DIRS)
            for dr, dc in dirs:
                nr, nc = r + dr, c + dc
                while 0 <= nr < 8 and 0 <= nc < 8:
                    to = nr * 8 + nc
                    target = board[to]
                    if target == 0:
                        pseudo.append(ChessMove(sq, to, pt, 0, 0, False, None, _build_move_notation(sq, to, pt, 0, 0, None)))
                    else:
                        if target * sign < 0:
                            pseudo.append(ChessMove(sq, to, pt, target, 0, False, None, _build_move_notation(sq, to, pt, target, 0, None)))
                        break
                    nr += dr
                    nc += dc
        elif pt == 6:
            for dr, dc in KING_DELTAS:
                nr, nc = r + dr, c + dc
                if 0 <= nr < 8 and 0 <= nc < 8:
                    to = nr * 8 + nc
                    target = board[to]
                    if target == 0 or target * sign < 0:
                        pseudo.append(ChessMove(sq, to, 6, target, 0, False, None, _build_move_notation(sq, to, 6, target, 0, None)))
            if turn == "W" and sq == 60:
                if (
                    (castling_mask & 1) != 0
                    and board[61] == 0 and board[62] == 0 and board[63] == 4
                    and not is_square_attacked_by(board, 60, enemy)
                    and not is_square_attacked_by(board, 61, enemy)
                    and not is_square_attacked_by(board, 62, enemy)
                ):
                    pseudo.append(ChessMove(60, 62, 6, 0, 0, False, "K", "O-O"))
                if (
                    (castling_mask & 2) != 0
                    and board[59] == 0 and board[58] == 0 and board[57] == 0 and board[56] == 4
                    and not is_square_attacked_by(board, 60, enemy)
                    and not is_square_attacked_by(board, 59, enemy)
                    and not is_square_attacked_by(board, 58, enemy)
                ):
                    pseudo.append(ChessMove(60, 58, 6, 0, 0, False, "Q", "O-O-O"))
            elif turn == "B" and sq == 4:
                if (
                    (castling_mask & 4) != 0
                    and board[5] == 0 and board[6] == 0 and board[7] == -4
                    and not is_square_attacked_by(board, 4, enemy)
                    and not is_square_attacked_by(board, 5, enemy)
                    and not is_square_attacked_by(board, 6, enemy)
                ):
                    pseudo.append(ChessMove(4, 6, 6, 0, 0, False, "K", "O-O"))
                if (
                    (castling_mask & 8) != 0
                    and board[3] == 0 and board[2] == 0 and board[1] == 0 and board[0] == -4
                    and not is_square_attacked_by(board, 4, enemy)
                    and not is_square_attacked_by(board, 3, enemy)
                    and not is_square_attacked_by(board, 2, enemy)
                ):
                    pseudo.append(ChessMove(4, 2, 6, 0, 0, False, "Q", "O-O-O"))

    return [mv for mv in pseudo if not is_king_in_check(_apply_raw_move(board, castling_mask, mv, turn, 0)[0], turn)]


def is_insufficient_material(board: Sequence[int]) -> bool:
    w_minors = 0
    b_minors = 0
    w_bishop_col = -1
    b_bishop_col = -1
    for sq in range(64):
        p = board[sq]
        if p == 0 or p == 6 or p == -6:
            continue
        a = abs(p)
        if a in (1, 4, 5):
            return False
        if p > 0:
            w_minors += 1
            if a == 3:
                w_bishop_col = ((sq >> 3) + (sq & 7)) & 1
        else:
            b_minors += 1
            if a == 3:
                b_bishop_col = ((sq >> 3) + (sq & 7)) & 1
    if w_minors == 0 and b_minors == 0:
        return True
    if w_minors <= 1 and b_minors == 0:
        return True
    if b_minors <= 1 and w_minors == 0:
        return True
    if w_minors == 1 and b_minors == 1 and w_bishop_col >= 0 and b_bishop_col >= 0:
        return w_bishop_col == b_bishop_col
    return False


def compute_position_repetition_key(
    board: Sequence[int],
    turn: str,
    castling_mask: int,
    ep_square: Optional[int],
) -> str:
    raw = struct.pack(
        "<64b3B",
        *board,
        1 if turn == "W" else 0,
        castling_mask & 0x0F,
        255 if ep_square is None else (ep_square & 0xFF),
    )
    return raw.hex()


def compute_board_hash32(
    board: Sequence[int],
    turn: str,
    castling_mask: int,
    ep_square: Optional[int],
    halfmove_clock: int,
) -> bytes:
    payload = struct.pack(
        "<64b3BH",
        *board,
        1 if turn == "W" else 0,
        castling_mask & 0xFF,
        255 if ep_square is None else (ep_square & 0xFF),
        halfmove_clock & 0xFFFF,
    )
    return hashlib.sha256(payload).digest()


def sample_uniform_zero_bias(seed32: bytes, sub_tag_byte: int, modulus_m: int) -> ZeroBiasChessSample:
    if modulus_m < 1:
        raise ValueError(f"Modulus M must be positive integer, got {modulus_m}")
    cutoff_lm = (0x1_0000_0000 // modulus_m) * modulus_m
    rehash_count = 0
    while True:
        digest = hashlib.sha256(seed32 + struct.pack("<BI", sub_tag_byte & 0xFF, rehash_count)).digest()
        words = struct.unpack("<8I", digest)
        for cand in words:
            if cand < cutoff_lm:
                return ZeroBiasChessSample(
                    index=cand % modulus_m,
                    modulus=modulus_m,
                    raw_u32=cand,
                    cutoff_lm=cutoff_lm,
                    rehash_count=rehash_count,
                    digest_hex=digest.hex(),
                )
        rehash_count += 1


def spin_quantum_chess_step(
    *,
    match_id: int,
    ply: int,
    pool_mode: int,
    board: Sequence[int],
    turn: str,
    castling_mask: int,
    ep_square: Optional[int],
    halfmove_clock: int,
    n_pool_32b: Optional[bytes] = None,
    legal_moves: Optional[Sequence[ChessMove]] = None,
) -> QuantumChessSpinResult:
    legal = list(legal_moves) if legal_moves is not None else generate_legal_moves(board, turn, castling_mask, ep_square)
    if not legal:
        raise ValueError("Cannot spin quantum move step on a terminal position (0 legal moves)")

    n_pool = (
        n_pool_32b
        if n_pool_32b is not None
        else hashlib.sha256(f"sp8de-chess-npool-{match_id}-{ply}-{pool_mode}".encode("utf-8")).digest()
    )
    board_hash32 = compute_board_hash32(board, turn, castling_mask, ep_square, halfmove_clock)
    spin_seed32 = hashlib.sha256(
        b"SP8DE_CHESS_SPIN_V1"
        + struct.pack("<QIB", match_id & 0xFFFFFFFFFFFFFFFF, ply & 0xFFFFFFFF, pool_mode & 0xFF)
        + board_hash32
        + n_pool
    ).digest()

    available_classes = tuple(sorted({mv.piece_type for mv in legal}))
    piece_sample = sample_uniform_zero_bias(spin_seed32, 0x01, len(available_classes))
    forced_piece = available_classes[piece_sample.index]

    mode_sample = sample_uniform_zero_bias(spin_seed32, 0x02, 6)
    if mode_sample.index == 3:
        step_mode = "DOUBLE_TEMPO"
    elif mode_sample.index == 4:
        step_mode = "FORCED_GAMBIT"
    elif mode_sample.index == 5:
        step_mode = "QUANTUM_DESTINY"
    else:
        step_mode = "PRECISION"

    class_moves = [mv for mv in legal if mv.piece_type == forced_piece]
    if step_mode == "FORCED_GAMBIT" and len(class_moves) > 2:
        pick1 = sample_uniform_zero_bias(spin_seed32, 0x03, len(class_moves)).index
        remaining = [mv for idx, mv in enumerate(class_moves) if idx != pick1]
        pick2 = sample_uniform_zero_bias(spin_seed32, 0x04, len(remaining)).index
        allowed_moves = (class_moves[pick1], remaining[pick2])
    elif step_mode == "QUANTUM_DESTINY" and len(class_moves) > 1:
        pick = sample_uniform_zero_bias(spin_seed32, 0x05, len(class_moves)).index
        allowed_moves = (class_moves[pick],)
    else:
        allowed_moves = tuple(class_moves)

    label = PIECE_LABELS[forced_piece]
    if step_mode == "PRECISION":
        summary = f"Free Choice — Move any legal {label}"
    elif step_mode == "DOUBLE_TEMPO":
        summary = f"Quantum Blitz — {label} capture or check adds +5% (+500 bps) pot boost"
    elif step_mode == "FORCED_GAMBIT":
        plural = "s" if len(allowed_moves) > 1 else ""
        summary = f"Gambit Lock — Spin narrowed to {len(allowed_moves)} {label} candidate{plural}"
    else:
        summary = f"Destiny Step — Spin locked {allowed_moves[0].notation}"

    return QuantumChessSpinResult(
        match_id=match_id,
        ply=ply,
        pool_mode=pool_mode,
        board_hash_hex=board_hash32.hex(),
        spin_seed_hex=spin_seed32.hex(),
        available_piece_classes=available_classes,
        forced_piece=forced_piece,
        step_mode=step_mode,
        step_mode_summary=summary,
        piece_sample=piece_sample,
        mode_sample=mode_sample,
        allowed_moves=allowed_moves,
    )


def evaluate_board_cp(board: Sequence[int]) -> int:
    score = 0
    for sq in range(64):
        p = board[sq]
        if p == 0:
            continue
        abs_type = abs(p)
        pst = PST_BY_TYPE[abs_type]
        if p > 0:
            score += PIECE_VALUES_CP[abs_type] + pst[sq]
        else:
            mirrored = (7 - (sq >> 3)) * 8 + (sq & 7)
            score -= PIECE_VALUES_CP[abs_type] + pst[mirrored]
    return score


def _order_moves(moves: Sequence[ChessMove]) -> List[ChessMove]:
    return sorted(
        moves,
        key=lambda mv: (
            (PIECE_VALUES_CP[abs(mv.captured)] * 10 - PIECE_VALUES_CP[mv.piece_type] if mv.captured != 0 else 0)
            + (PIECE_VALUES_CP[mv.promotion] if mv.promotion != 0 else 0)
        ),
        reverse=True,
    )


def _negamax(
    board: Sequence[int],
    turn: str,
    castling_mask: int,
    ep_square: Optional[int],
    depth: int,
    alpha: int,
    beta: int,
    ply_from_root: int,
    nodes_counter: List[int],
) -> int:
    nodes_counter[0] += 1
    if depth <= 0:
        raw = evaluate_board_cp(board)
        return raw if turn == "W" else -raw

    moves = generate_legal_moves(board, turn, castling_mask, ep_square)
    if not moves:
        return (-100_000 + ply_from_root) if is_king_in_check(board, turn) else 0

    ordered = _order_moves(moves)
    next_turn = "B" if turn == "W" else "W"
    best = -200_000
    a = alpha
    for mv in ordered:
        nxt_board, nxt_castling, nxt_ep, _ = _apply_raw_move(board, castling_mask, mv, turn, 0)
        val = -_negamax(nxt_board, next_turn, nxt_castling, nxt_ep, depth - 1, -beta, -a, ply_from_root + 1, nodes_counter)
        if val > best:
            best = val
        if best > a:
            a = best
        if a >= beta:
            break
    return best


def choose_grandmaster_move(
    *,
    board: Sequence[int],
    turn: str,
    castling_mask: int,
    ep_square: Optional[int],
    allowed_moves: Sequence[ChessMove],
    depth: int = 2,
) -> Tuple[ChessMove, int, int]:
    if not allowed_moves:
        raise ValueError("choose_grandmaster_move requires >= 1 allowed move")
    clamped = max(1, min(4, int(depth)))
    ordered = _order_moves(allowed_moves)
    if len(ordered) == 1:
        nxt_board, _, _, _ = _apply_raw_move(board, castling_mask, ordered[0], turn, 0)
        return ordered[0], evaluate_board_cp(nxt_board), 1

    next_turn = "B" if turn == "W" else "W"
    nodes_counter = [0]
    best_move = ordered[0]
    best_score = -200_000
    alpha = -200_000
    beta = 200_000

    for mv in ordered:
        nxt_board, nxt_castling, nxt_ep, _ = _apply_raw_move(board, castling_mask, mv, turn, 0)
        score = -_negamax(nxt_board, next_turn, nxt_castling, nxt_ep, clamped - 1, -beta, -alpha, 1, nodes_counter)
        if score > best_score:
            best_score = score
            best_move = mv
        if score > alpha:
            alpha = score

    eval_white = best_score if turn == "W" else -best_score
    return best_move, eval_white, nodes_counter[0]


def settle_quantum_chess_match(
    *,
    status: str,
    game_mode: str,
    bet_side: str,
    stake_units: int,
    ply: int,
    white_blitz_hits: int,
    black_blitz_hits: int,
    eval_cp_white: int,
) -> ChessSettlementSummary:
    winner_side: Optional[str] = None
    if status == "WHITE_CHECKMATE":
        winner_side = "WHITE"
    elif status == "BLACK_CHECKMATE":
        winner_side = "BLACK"
    elif status == "RESIGNED":
        winner_side = "BLACK" if game_mode == "HUMAN_VS_AI" else None
    elif status in ("STALEMATE", "DRAW_FIFTY_MOVE", "DRAW_INSUFFICIENT_MATERIAL", "DRAW_THREEFOLD"):
        winner_side = "DRAW"
    elif status == "DRAW_ADJUDICATED":
        if eval_cp_white >= CHESS_ADJUDICATION_CP_THRESHOLD:
            winner_side = "WHITE"
        elif eval_cp_white <= -CHESS_ADJUDICATION_CP_THRESHOLD:
            winner_side = "BLACK"
        else:
            winner_side = "DRAW"

    backed_side = "WHITE" if game_mode == "HUMAN_VS_AI" else bet_side
    blitz_count = (
        white_blitz_hits
        if backed_side == "WHITE"
        else (black_blitz_hits if backed_side == "BLACK" else max(white_blitz_hits, black_blitz_hits))
    )

    payout_bps = 0
    speed_mate = False
    if winner_side is not None:
        if game_mode == "HUMAN_VS_AI":
            if winner_side == "WHITE":
                payout_bps = CHESS_BASE_WIN_BPS + blitz_count * CHESS_BLITZ_BONUS_BPS
                if ply <= 30:
                    payout_bps += CHESS_SPEED_MATE_BONUS_BPS
                    speed_mate = True
                if payout_bps > CHESS_MAX_PAYOUT_BPS:
                    payout_bps = CHESS_MAX_PAYOUT_BPS
            elif winner_side == "DRAW":
                payout_bps = CHESS_DRAW_PUSH_BPS
        elif winner_side == backed_side:
            if backed_side == "DRAW":
                payout_bps = CHESS_AI_DRAW_PAYOUT_BPS
            else:
                payout_bps = CHESS_BASE_WIN_BPS + blitz_count * CHESS_BLITZ_BONUS_BPS
                if status in ("WHITE_CHECKMATE", "BLACK_CHECKMATE") and ply <= 30:
                    payout_bps += CHESS_SPEED_MATE_BONUS_BPS
                    speed_mate = True
                if payout_bps > CHESS_MAX_PAYOUT_BPS:
                    payout_bps = CHESS_MAX_PAYOUT_BPS

    gross_payout = (stake_units * payout_bps) // 10_000
    net_delta = gross_payout - stake_units
    return ChessSettlementSummary(
        terminal_status=status,
        winner_side=winner_side,
        payout_bps=payout_bps,
        gross_payout_units=gross_payout,
        net_delta_units=net_delta,
        blitz_bonus_count=blitz_count,
        speed_mate_bonus_applied=speed_mate,
    )


def create_new_chess_match(
    *,
    match_id: int,
    game_mode: str,
    bet_side: str,
    stake_units: int,
    pool_mode: int = 0,
    n_pool_32b: Optional[bytes] = None,
) -> ChessMatchState:
    if stake_units <= 0:
        raise ValueError("Chess stake must be positive")
    board = INITIAL_BOARD
    pos_key = compute_position_repetition_key(board, "W", 0x0F, None)
    spin = spin_quantum_chess_step(
        match_id=match_id,
        ply=1,
        pool_mode=pool_mode,
        board=board,
        turn="W",
        castling_mask=0x0F,
        ep_square=None,
        halfmove_clock=0,
        n_pool_32b=n_pool_32b,
    )
    return ChessMatchState(
        match_id=match_id,
        game_mode=game_mode,
        bet_side="WHITE" if game_mode == "HUMAN_VS_AI" else bet_side,
        stake_units=stake_units,
        pool_mode=pool_mode,
        board=board,
        turn="W",
        castling_mask=0x0F,
        ep_square=None,
        halfmove_clock=0,
        ply=0,
        last_move_from=None,
        last_move_to=None,
        in_check=False,
        white_blitz_hits=0,
        black_blitz_hits=0,
        position_counts={pos_key: 1},
        current_spin=spin,
        history=(),
        status="IN_PROGRESS",
        eval_cp_white=0,
        settlement=None,
    )


def apply_chess_move(
    match: ChessMatchState,
    move: ChessMove,
    n_pool_32b: Optional[bytes] = None,
) -> ChessMatchState:
    if match.status != "IN_PROGRESS":
        raise ValueError(f"Match #{match.match_id} is already finished ({match.status})")
    spin = match.current_spin
    if spin is None:
        raise ValueError("No active Quantum Move Spin for current ply")
    if not any(m.from_sq == move.from_sq and m.to_sq == move.to_sq and m.promotion == move.promotion for m in spin.allowed_moves):
        raise ValueError(
            f"Move {move.notation} is forbidden by active Quantum Move Spin ({PIECE_LABELS[spin.forced_piece]} / {spin.step_mode})"
        )

    next_ply = match.ply + 1
    nxt_board, nxt_castling, nxt_ep, nxt_halfmove = _apply_raw_move(
        match.board, match.castling_mask, move, match.turn, match.halfmove_clock
    )
    next_turn = "B" if match.turn == "W" else "W"
    opp_in_check = is_king_in_check(nxt_board, next_turn)
    was_capture = move.captured != 0
    blitz_triggered = spin.step_mode == "DOUBLE_TEMPO" and (was_capture or opp_in_check)

    next_w_blitz = match.white_blitz_hits + 1 if (match.turn == "W" and blitz_triggered) else match.white_blitz_hits
    next_b_blitz = match.black_blitz_hits + 1 if (match.turn == "B" and blitz_triggered) else match.black_blitz_hits

    eval_cp = evaluate_board_cp(nxt_board)
    pos_key = compute_position_repetition_key(nxt_board, next_turn, nxt_castling, nxt_ep)
    next_rep = match.position_counts.get(pos_key, 0) + 1
    next_counts = {**match.position_counts, pos_key: next_rep}

    opp_legal = generate_legal_moves(nxt_board, next_turn, nxt_castling, nxt_ep)
    if not opp_legal:
        next_status = ("WHITE_CHECKMATE" if match.turn == "W" else "BLACK_CHECKMATE") if opp_in_check else "STALEMATE"
    elif nxt_halfmove >= 100:
        next_status = "DRAW_FIFTY_MOVE"
    elif next_rep >= 3:
        next_status = "DRAW_THREEFOLD"
    elif is_insufficient_material(nxt_board):
        next_status = "DRAW_INSUFFICIENT_MATERIAL"
    elif next_ply >= CHESS_MAX_PLIES:
        next_status = "DRAW_ADJUDICATED"
    else:
        next_status = "IN_PROGRESS"

    if next_status in ("WHITE_CHECKMATE", "BLACK_CHECKMATE"):
        notation = f"{move.notation}#"
    elif opp_in_check:
        notation = f"{move.notation}+"
    else:
        notation = move.notation

    entry = ChessMoveLogEntry(
        ply=next_ply,
        color=match.turn,
        notation=notation,
        forced_piece=spin.forced_piece,
        step_mode=spin.step_mode,
        gave_check=opp_in_check,
        was_capture=was_capture,
        blitz_bonus_triggered=blitz_triggered,
        spin_digest_hex=spin.spin_seed_hex,
        eval_cp_white=eval_cp,
    )

    if next_status != "IN_PROGRESS":
        settlement = settle_quantum_chess_match(
            status=next_status,
            game_mode=match.game_mode,
            bet_side=match.bet_side,
            stake_units=match.stake_units,
            ply=next_ply,
            white_blitz_hits=next_w_blitz,
            black_blitz_hits=next_b_blitz,
            eval_cp_white=eval_cp,
        )
        return ChessMatchState(
            match_id=match.match_id,
            game_mode=match.game_mode,
            bet_side=match.bet_side,
            stake_units=match.stake_units,
            pool_mode=match.pool_mode,
            board=nxt_board,
            turn=next_turn,
            castling_mask=nxt_castling,
            ep_square=nxt_ep,
            halfmove_clock=nxt_halfmove,
            ply=next_ply,
            last_move_from=move.from_sq,
            last_move_to=move.to_sq,
            in_check=opp_in_check,
            white_blitz_hits=next_w_blitz,
            black_blitz_hits=next_b_blitz,
            position_counts=next_counts,
            current_spin=None,
            history=match.history + (entry,),
            status=next_status,
            eval_cp_white=eval_cp,
            settlement=settlement,
        )

    next_spin = spin_quantum_chess_step(
        match_id=match.match_id,
        ply=next_ply + 1,
        pool_mode=match.pool_mode,
        board=nxt_board,
        turn=next_turn,
        castling_mask=nxt_castling,
        ep_square=nxt_ep,
        halfmove_clock=nxt_halfmove,
        n_pool_32b=n_pool_32b,
        legal_moves=opp_legal,
    )
    return ChessMatchState(
        match_id=match.match_id,
        game_mode=match.game_mode,
        bet_side=match.bet_side,
        stake_units=match.stake_units,
        pool_mode=match.pool_mode,
        board=nxt_board,
        turn=next_turn,
        castling_mask=nxt_castling,
        ep_square=nxt_ep,
        halfmove_clock=nxt_halfmove,
        ply=next_ply,
        last_move_from=move.from_sq,
        last_move_to=move.to_sq,
        in_check=opp_in_check,
        white_blitz_hits=next_w_blitz,
        black_blitz_hits=next_b_blitz,
        position_counts=next_counts,
        current_spin=next_spin,
        history=match.history + (entry,),
        status="IN_PROGRESS",
        eval_cp_white=eval_cp,
        settlement=None,
    )


def resign_chess_match(match: ChessMatchState) -> ChessMatchState:
    if match.status != "IN_PROGRESS":
        return match
    settlement = settle_quantum_chess_match(
        status="RESIGNED",
        game_mode=match.game_mode,
        bet_side=match.bet_side,
        stake_units=match.stake_units,
        ply=match.ply,
        white_blitz_hits=match.white_blitz_hits,
        black_blitz_hits=match.black_blitz_hits,
        eval_cp_white=match.eval_cp_white,
    )
    return ChessMatchState(
        match_id=match.match_id,
        game_mode=match.game_mode,
        bet_side=match.bet_side,
        stake_units=match.stake_units,
        pool_mode=match.pool_mode,
        board=match.board,
        turn=match.turn,
        castling_mask=match.castling_mask,
        ep_square=match.ep_square,
        halfmove_clock=match.halfmove_clock,
        ply=match.ply,
        last_move_from=match.last_move_from,
        last_move_to=match.last_move_to,
        in_check=match.in_check,
        white_blitz_hits=match.white_blitz_hits,
        black_blitz_hits=match.black_blitz_hits,
        position_counts=match.position_counts,
        current_spin=None,
        history=match.history,
        status="RESIGNED",
        eval_cp_white=match.eval_cp_white,
        settlement=settlement,
    )


def find_allowed_move_by_token(allowed_moves: Sequence[ChessMove], token: str) -> Optional[ChessMove]:
    clean = str(token or "").strip()
    if not clean:
        return None
    norm = clean.lower().replace("→", "").replace("->", "").replace("-", "").replace("x", "")
    for mv in allowed_moves:
        if mv.notation.lower() == clean.lower():
            return mv
        coord = f"{square_name(mv.from_sq)}{square_name(mv.to_sq)}"
        if norm == coord and mv.promotion in (0, 5):
            return mv
    for mv in allowed_moves:
        coord = f"{square_name(mv.from_sq)}{square_name(mv.to_sq)}"
        if norm == coord:
            return mv
    return None


def render_board_ascii(board: Sequence[int], *, use_unicode: bool = False) -> str:
    lines: List[str] = ["  +-----------------+"]
    for rank in range(8):
        row_cells: List[str] = []
        for file_idx in range(8):
            p = board[rank * 8 + file_idx]
            if p == 0:
                row_cells.append("·" if ((rank + file_idx) & 1) == 0 else ".")
            elif p > 0:
                row_cells.append(PIECE_GLYPHS_WHITE[p] if use_unicode else PIECE_ASCII_WHITE[p])
            else:
                row_cells.append(PIECE_GLYPHS_BLACK[-p] if use_unicode else PIECE_ASCII_BLACK[-p])
        lines.append(f"{8 - rank} | {' '.join(row_cells)} |")
    lines.append("  +-----------------+")
    lines.append("    a b c d e f g h")
    return "\n".join(lines)
