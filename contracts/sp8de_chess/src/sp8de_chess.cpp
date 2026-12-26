// SPDX-License-Identifier: Apache-2.0
// SP8DE Grandmaster Quantum Chess Smart Contract Implementation (`sp8de_chess.cpp`).
// Strictly integer arithmetic (`int8_t`, `int64_t`, `uint64_t`, `__int128`, `__uint128_t`); zero floats.

#include <sp8de_chess/sp8de_chess.hpp>

#include <cstring>

namespace sp8de_chess {

namespace {

inline eosio::time_point_sec now_sec_chess() {
    return eosio::time_point_sec(eosio::current_time_point().sec_since_epoch());
}

inline uint64_t parse_memo_u64_chess(const std::string& s, size_t start_pos) {
    eosio::check(start_pos < s.size(), "missing numeric table_id in transfer memo");
    uint64_t v = 0ULL;
    for (size_t i = start_pos; i < s.size(); ++i) {
        const char c = s[i];
        eosio::check(c >= '0' && c <= '9', "non-digit character in transfer memo table_id");
        const uint64_t d = static_cast<uint64_t>(c - '0');
        eosio::check(v <= (0xFFFFFFFFFFFFFFFFULL - d) / 10ULL, "u64 overflow in memo");
        v = v * 10ULL + d;
    }
    return v;
}

inline void credit_player_balance_chess(eosio::name self, eosio::name player, int64_t delta_spx, eosio::name ram_payer) {
    if (delta_spx <= 0LL) return;
    balances_table bals(self, self.value);
    auto it = bals.find(player.value);
    if (it == bals.end()) {
        bals.emplace(ram_payer, [&](auto& row) {
            row.player      = player;
            row.balance_spx = delta_spx;
        });
    } else {
        bals.modify(it, eosio::same_payer, [&](auto& row) {
            row.balance_spx = sp8de_game_sdk::checked_add_i64(row.balance_spx, delta_spx, "player balance overflow");
        });
    }
}

inline void debit_player_balance_chess(eosio::name self, eosio::name player, int64_t amount_spx) {
    eosio::check(amount_spx > 0LL, "debit amount must be positive");
    balances_table bals(self, self.value);
    auto it = bals.find(player.value);
    eosio::check(it != bals.end() && it->balance_spx >= amount_spx, "insufficient player SPX balance");
    bals.modify(it, eosio::same_payer, [&](auto& row) {
        row.balance_spx -= amount_spx;
    });
}

struct raw_board_step {
    std::vector<int8_t> board         = {};
    uint8_t             castling_mask = 0U;
    uint8_t             ep_square     = 255U;
    uint16_t            halfmove      = 0U;
};

inline raw_board_step apply_raw_chess_move(
    const std::vector<int8_t>& board,
    uint8_t                    castling_mask,
    const chess_legal_move&    mv,
    bool                       turn_white,
    uint16_t                   halfmove_clock
) {
    raw_board_step out{};
    out.board = board;
    out.castling_mask = castling_mask;
    out.ep_square = 255U;

    const int8_t sign = turn_white ? static_cast<int8_t>(1) : static_cast<int8_t>(-1);
    const int8_t moving = out.board[mv.from_sq];
    out.board[mv.from_sq] = 0;

    if (mv.is_ep) {
        const uint8_t cap_sq = turn_white
            ? static_cast<uint8_t>(mv.to_sq + 8U)
            : static_cast<uint8_t>(mv.to_sq - 8U);
        out.board[cap_sq] = 0;
    }

    if (mv.promotion != 0U) {
        out.board[mv.to_sq] = static_cast<int8_t>(sign * static_cast<int8_t>(mv.promotion));
    } else {
        out.board[mv.to_sq] = moving;
    }

    if (mv.castling == 1U) {
        if (turn_white) {
            out.board[61U] = out.board[63U];
            out.board[63U] = 0;
        } else {
            out.board[5U] = out.board[7U];
            out.board[7U] = 0;
        }
    } else if (mv.castling == 2U) {
        if (turn_white) {
            out.board[59U] = out.board[56U];
            out.board[56U] = 0;
        } else {
            out.board[3U] = out.board[0U];
            out.board[0U] = 0;
        }
    }

    if (mv.from_sq == 60U || mv.to_sq == 60U) out.castling_mask = static_cast<uint8_t>(out.castling_mask & ~3U);
    if (mv.from_sq == 63U || mv.to_sq == 63U) out.castling_mask = static_cast<uint8_t>(out.castling_mask & ~1U);
    if (mv.from_sq == 56U || mv.to_sq == 56U) out.castling_mask = static_cast<uint8_t>(out.castling_mask & ~2U);
    if (mv.from_sq == 4U  || mv.to_sq == 4U)  out.castling_mask = static_cast<uint8_t>(out.castling_mask & ~12U);
    if (mv.from_sq == 7U  || mv.to_sq == 7U)  out.castling_mask = static_cast<uint8_t>(out.castling_mask & ~4U);
    if (mv.from_sq == 0U  || mv.to_sq == 0U)  out.castling_mask = static_cast<uint8_t>(out.castling_mask & ~8U);

    if (mv.piece_type == 1U) {
        const int diff = static_cast<int>(mv.to_sq) - static_cast<int>(mv.from_sq);
        if (diff == 16 || diff == -16) {
            out.ep_square = static_cast<uint8_t>((static_cast<uint32_t>(mv.from_sq) + static_cast<uint32_t>(mv.to_sq)) / 2U);
        }
    }

    if (mv.piece_type == 1U || mv.captured != 0 || mv.is_ep) {
        out.halfmove = 0U;
    } else {
        out.halfmove = static_cast<uint16_t>(halfmove_clock + 1U);
    }
    return out;
}

inline int64_t compute_chess_terminal_payout_bps(
    uint8_t  game_mode,
    uint8_t  bet_side,
    uint8_t  terminal_status,
    uint32_t ply,
    uint16_t white_blitz_hits,
    uint16_t black_blitz_hits
) {
    if (terminal_status == STATUS_EXPIRED_REFUNDED) {
        return CHESS_BPS_DENOM;
    }

    // Determine winner side: 0=WHITE, 1=BLACK, 2=DRAW
    uint8_t winner_side = CHESS_BET_DRAW;
    if (terminal_status == STATUS_WHITE_CHECKMATE) {
        winner_side = CHESS_BET_WHITE;
    } else if (terminal_status == STATUS_BLACK_CHECKMATE) {
        winner_side = CHESS_BET_BLACK;
    } else if (terminal_status == STATUS_RESIGNED) {
        // Resigning player loses their backed side (or loses DRAW pick)
        if (bet_side == CHESS_BET_WHITE) {
            winner_side = CHESS_BET_BLACK;
        } else if (bet_side == CHESS_BET_BLACK) {
            winner_side = CHESS_BET_WHITE;
        } else {
            winner_side = CHESS_BET_WHITE;
        }
    }

    if (winner_side == CHESS_BET_DRAW) {
        if (game_mode == CHESS_MODE_AI_VS_AI && bet_side == CHESS_BET_DRAW) {
            return CHESS_AI_DRAW_PAYOUT_BPS;
        }
        if (game_mode == CHESS_MODE_HUMAN_VS_AI && bet_side != CHESS_BET_DRAW) {
            return CHESS_DRAW_PUSH_BPS;
        }
        return 0LL;
    }

    if (bet_side != winner_side) {
        return 0LL;
    }

    const uint16_t blitz_hits = (winner_side == CHESS_BET_WHITE) ? white_blitz_hits : black_blitz_hits;
    const bool is_mate = (terminal_status == STATUS_WHITE_CHECKMATE || terminal_status == STATUS_BLACK_CHECKMATE);
    const int64_t speed_bonus = (is_mate && ply <= CHESS_SPEED_MATE_MAX_PLIES) ? CHESS_SPEED_MATE_BONUS_BPS : 0LL;
    int64_t bps = CHESS_BASE_WIN_BPS + (static_cast<int64_t>(blitz_hits) * CHESS_BLITZ_BONUS_BPS) + speed_bonus;
    if (bps > CHESS_MAX_PAYOUT_BPS) {
        bps = CHESS_MAX_PAYOUT_BPS;
    }
    return bps;
}

} // namespace

bool is_square_attacked_by(const std::vector<int8_t>& board, uint8_t sq, bool by_white) {
    const int r = static_cast<int>(sq >> 3U);
    const int c = static_cast<int>(sq & 7U);
    const int8_t sign = by_white ? static_cast<int8_t>(1) : static_cast<int8_t>(-1);

    // Pawn attacks
    const int pawn_src_r = by_white ? (r + 1) : (r - 1);
    if (pawn_src_r >= 0 && pawn_src_r < 8) {
        if (c - 1 >= 0 && board[static_cast<size_t>(pawn_src_r * 8 + (c - 1))] == sign) return true;
        if (c + 1 < 8  && board[static_cast<size_t>(pawn_src_r * 8 + (c + 1))] == sign) return true;
    }

    // Knight attacks
    static constexpr int KNIGHT_DR[8] = {-2, -2, -1, -1, 1, 1, 2, 2};
    static constexpr int KNIGHT_DC[8] = {-1,  1, -2,  2,-2, 2,-1, 1};
    for (size_t k = 0U; k < 8U; ++k) {
        const int nr = r + KNIGHT_DR[k];
        const int nc = c + KNIGHT_DC[k];
        if (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
            if (board[static_cast<size_t>(nr * 8 + nc)] == static_cast<int8_t>(2 * sign)) return true;
        }
    }

    // King attacks
    static constexpr int KING_DR[8] = {-1, -1, -1, 0, 0, 1, 1, 1};
    static constexpr int KING_DC[8] = {-1,  0,  1,-1, 1,-1, 0, 1};
    for (size_t k = 0U; k < 8U; ++k) {
        const int nr = r + KING_DR[k];
        const int nc = c + KING_DC[k];
        if (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
            if (board[static_cast<size_t>(nr * 8 + nc)] == static_cast<int8_t>(6 * sign)) return true;
        }
    }

    // Diagonal rays (Bishop / Queen)
    static constexpr int DIAG_DR[4] = {-1, -1, 1, 1};
    static constexpr int DIAG_DC[4] = {-1,  1,-1, 1};
    for (size_t d = 0U; d < 4U; ++d) {
        int nr = r + DIAG_DR[d];
        int nc = c + DIAG_DC[d];
        while (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
            const int8_t p = board[static_cast<size_t>(nr * 8 + nc)];
            if (p != 0) {
                if (p == static_cast<int8_t>(3 * sign) || p == static_cast<int8_t>(5 * sign)) return true;
                break;
            }
            nr += DIAG_DR[d];
            nc += DIAG_DC[d];
        }
    }

    // Orthogonal rays (Rook / Queen)
    static constexpr int ORTH_DR[4] = {-1, 1, 0, 0};
    static constexpr int ORTH_DC[4] = { 0, 0,-1, 1};
    for (size_t d = 0U; d < 4U; ++d) {
        int nr = r + ORTH_DR[d];
        int nc = c + ORTH_DC[d];
        while (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
            const int8_t p = board[static_cast<size_t>(nr * 8 + nc)];
            if (p != 0) {
                if (p == static_cast<int8_t>(4 * sign) || p == static_cast<int8_t>(5 * sign)) return true;
                break;
            }
            nr += ORTH_DR[d];
            nc += ORTH_DC[d];
        }
    }

    return false;
}

bool is_king_in_check(const std::vector<int8_t>& board, bool white_king) {
    const int8_t target = white_king ? static_cast<int8_t>(6) : static_cast<int8_t>(-6);
    for (uint8_t sq = 0U; sq < 64U; ++sq) {
        if (board[sq] == target) {
            return is_square_attacked_by(board, sq, !white_king);
        }
    }
    return false;
}

std::vector<chess_legal_move> generate_legal_chess_moves(
    const std::vector<int8_t>& board,
    bool                       turn_white,
    uint8_t                    castling_mask,
    uint8_t                    ep_square
) {
    eosio::check(board.size() == CHESS_BOARD_SQUARES, "chess board must have 64 squares");
    const int8_t sign = turn_white ? static_cast<int8_t>(1) : static_cast<int8_t>(-1);
    const bool enemy_white = !turn_white;
    std::vector<chess_legal_move> pseudo;
    pseudo.reserve(48U);

    static constexpr uint8_t PROMOS[4] = {5U, 4U, 3U, 2U};

    for (uint8_t sq = 0U; sq < 64U; ++sq) {
        const int8_t p = board[sq];
        if (p == 0 || (turn_white && p < 0) || (!turn_white && p > 0)) continue;
        const uint8_t abs_t = abs_piece_code(p);
        const int r = static_cast<int>(sq >> 3U);
        const int c = static_cast<int>(sq & 7U);

        if (abs_t == 1U) {
            const int dir = turn_white ? -1 : 1;
            const int start_r = turn_white ? 6 : 1;
            const int promo_r = turn_white ? 0 : 7;
            const int nr = r + dir;
            if (nr >= 0 && nr < 8) {
                const uint8_t one_sq = static_cast<uint8_t>(nr * 8 + c);
                if (board[one_sq] == 0) {
                    if (nr == promo_r) {
                        for (uint8_t pr : PROMOS) {
                            pseudo.push_back(chess_legal_move{sq, one_sq, 1U, 0, pr, false, 0U});
                        }
                    } else {
                        pseudo.push_back(chess_legal_move{sq, one_sq, 1U, 0, 0U, false, 0U});
                        if (r == start_r) {
                            const uint8_t two_sq = static_cast<uint8_t>((r + 2 * dir) * 8 + c);
                            if (board[two_sq] == 0) {
                                pseudo.push_back(chess_legal_move{sq, two_sq, 1U, 0, 0U, false, 0U});
                            }
                        }
                    }
                }
                for (int dc = -1; dc <= 1; dc += 2) {
                    const int nc = c + dc;
                    if (nc < 0 || nc >= 8) continue;
                    const uint8_t cap_sq = static_cast<uint8_t>(nr * 8 + nc);
                    const int8_t target = board[cap_sq];
                    if (target != 0 && ((turn_white && target < 0) || (!turn_white && target > 0))) {
                        if (nr == promo_r) {
                            for (uint8_t pr : PROMOS) {
                                pseudo.push_back(chess_legal_move{sq, cap_sq, 1U, target, pr, false, 0U});
                            }
                        } else {
                            pseudo.push_back(chess_legal_move{sq, cap_sq, 1U, target, 0U, false, 0U});
                        }
                    } else if (ep_square == cap_sq) {
                        pseudo.push_back(chess_legal_move{sq, cap_sq, 1U, static_cast<int8_t>(-sign), 0U, true, 0U});
                    }
                }
            }
        } else if (abs_t == 2U) {
            static constexpr int KNIGHT_DR[8] = {-2, -2, -1, -1, 1, 1, 2, 2};
            static constexpr int KNIGHT_DC[8] = {-1,  1, -2,  2,-2, 2,-1, 1};
            for (size_t k = 0U; k < 8U; ++k) {
                const int nr = r + KNIGHT_DR[k];
                const int nc = c + KNIGHT_DC[k];
                if (nr < 0 || nr >= 8 || nc < 0 || nc >= 8) continue;
                const uint8_t to = static_cast<uint8_t>(nr * 8 + nc);
                const int8_t target = board[to];
                if (target == 0 || ((turn_white && target < 0) || (!turn_white && target > 0))) {
                    pseudo.push_back(chess_legal_move{sq, to, 2U, target, 0U, false, 0U});
                }
            }
        } else if (abs_t == 3U || abs_t == 4U || abs_t == 5U) {
            static constexpr int ALL_DR[8] = {-1, -1, 1, 1, -1, 1, 0, 0};
            static constexpr int ALL_DC[8] = {-1,  1,-1, 1,  0, 0,-1, 1};
            const size_t d_start = (abs_t == 4U) ? 4U : 0U;
            const size_t d_end   = (abs_t == 3U) ? 4U : 8U;
            for (size_t d = d_start; d < d_end; ++d) {
                int nr = r + ALL_DR[d];
                int nc = c + ALL_DC[d];
                while (nr >= 0 && nr < 8 && nc >= 0 && nc < 8) {
                    const uint8_t to = static_cast<uint8_t>(nr * 8 + nc);
                    const int8_t target = board[to];
                    if (target == 0) {
                        pseudo.push_back(chess_legal_move{sq, to, abs_t, 0, 0U, false, 0U});
                    } else {
                        if ((turn_white && target < 0) || (!turn_white && target > 0)) {
                            pseudo.push_back(chess_legal_move{sq, to, abs_t, target, 0U, false, 0U});
                        }
                        break;
                    }
                    nr += ALL_DR[d];
                    nc += ALL_DC[d];
                }
            }
        } else if (abs_t == 6U) {
            static constexpr int KING_DR[8] = {-1, -1, -1, 0, 0, 1, 1, 1};
            static constexpr int KING_DC[8] = {-1,  0,  1,-1, 1,-1, 0, 1};
            for (size_t k = 0U; k < 8U; ++k) {
                const int nr = r + KING_DR[k];
                const int nc = c + KING_DC[k];
                if (nr < 0 || nr >= 8 || nc < 0 || nc >= 8) continue;
                const uint8_t to = static_cast<uint8_t>(nr * 8 + nc);
                const int8_t target = board[to];
                if (target == 0 || ((turn_white && target < 0) || (!turn_white && target > 0))) {
                    pseudo.push_back(chess_legal_move{sq, to, 6U, target, 0U, false, 0U});
                }
            }
            if (turn_white && sq == 60U) {
                if ((castling_mask & 1U) != 0U && board[61U] == 0 && board[62U] == 0 && board[63U] == 4 &&
                    !is_square_attacked_by(board, 60U, enemy_white) &&
                    !is_square_attacked_by(board, 61U, enemy_white) &&
                    !is_square_attacked_by(board, 62U, enemy_white)) {
                    pseudo.push_back(chess_legal_move{60U, 62U, 6U, 0, 0U, false, 1U});
                }
                if ((castling_mask & 2U) != 0U && board[59U] == 0 && board[58U] == 0 && board[57U] == 0 && board[56U] == 4 &&
                    !is_square_attacked_by(board, 60U, enemy_white) &&
                    !is_square_attacked_by(board, 59U, enemy_white) &&
                    !is_square_attacked_by(board, 58U, enemy_white)) {
                    pseudo.push_back(chess_legal_move{60U, 58U, 6U, 0, 0U, false, 2U});
                }
            } else if (!turn_white && sq == 4U) {
                if ((castling_mask & 4U) != 0U && board[5U] == 0 && board[6U] == 0 && board[7U] == -4 &&
                    !is_square_attacked_by(board, 4U, enemy_white) &&
                    !is_square_attacked_by(board, 5U, enemy_white) &&
                    !is_square_attacked_by(board, 6U, enemy_white)) {
                    pseudo.push_back(chess_legal_move{4U, 6U, 6U, 0, 0U, false, 1U});
                }
                if ((castling_mask & 8U) != 0U && board[3U] == 0 && board[2U] == 0 && board[1U] == 0 && board[0U] == -4 &&
                    !is_square_attacked_by(board, 4U, enemy_white) &&
                    !is_square_attacked_by(board, 3U, enemy_white) &&
                    !is_square_attacked_by(board, 2U, enemy_white)) {
                    pseudo.push_back(chess_legal_move{4U, 2U, 6U, 0, 0U, false, 2U});
                }
            }
        }
    }

    std::vector<chess_legal_move> legal;
    legal.reserve(pseudo.size());
    for (const auto& mv : pseudo) {
        const auto next = apply_raw_chess_move(board, castling_mask, mv, turn_white, 0U);
        if (!is_king_in_check(next.board, turn_white)) {
            legal.push_back(mv);
        }
    }
    return legal;
}

bool is_insufficient_chess_material(const std::vector<int8_t>& board) {
    uint32_t w_minors = 0U;
    uint32_t b_minors = 0U;
    int w_bishop_color = -1;
    int b_bishop_color = -1;
    for (uint8_t sq = 0U; sq < 64U; ++sq) {
        const int8_t p = board[sq];
        if (p == 0 || p == 6 || p == -6) continue;
        const uint8_t abs_t = abs_piece_code(p);
        if (abs_t == 1U || abs_t == 4U || abs_t == 5U) return false;
        if (p > 0) {
            ++w_minors;
            if (abs_t == 3U) w_bishop_color = static_cast<int>(((sq >> 3U) + (sq & 7U)) & 1U);
        } else {
            ++b_minors;
            if (abs_t == 3U) b_bishop_color = static_cast<int>(((sq >> 3U) + (sq & 7U)) & 1U);
        }
    }
    if (w_minors == 0U && b_minors == 0U) return true;
    if (w_minors <= 1U && b_minors == 0U) return true;
    if (b_minors <= 1U && w_minors == 0U) return true;
    if (w_minors == 1U && b_minors == 1U && w_bishop_color >= 0 && b_bishop_color >= 0) {
        return w_bishop_color == b_bishop_color;
    }
    return false;
}

chess_spin_outcome evaluate_quantum_chess_spin_v1(
    uint64_t                              match_id,
    uint32_t                              ply,
    uint8_t                               pool_mode,
    const std::vector<int8_t>&            board,
    bool                                  turn_white,
    uint8_t                               castling_mask,
    uint8_t                               ep_square,
    uint16_t                              halfmove_clock,
    const eosio::checksum256&             n_pool_32b,
    const std::vector<chess_legal_move>&  legal_moves
) {
    eosio::check(!legal_moves.empty(), "cannot evaluate quantum chess spin with 0 legal moves");

    chess_spin_outcome out{};
    out.board_hash_32b = compute_chess_board_hash_v1(board, turn_white, castling_mask, ep_square, halfmove_clock);
    out.spin_seed_32b  = compute_chess_spin_seed_v1(match_id, ply, pool_mode, out.board_hash_32b, n_pool_32b);

    uint8_t present_mask = 0U;
    for (const auto& mv : legal_moves) {
        if (mv.piece_type >= 1U && mv.piece_type <= 6U) {
            present_mask = static_cast<uint8_t>(present_mask | (1U << mv.piece_type));
        }
    }
    std::vector<uint8_t> avail_classes;
    avail_classes.reserve(6U);
    for (uint8_t pt = 1U; pt <= 6U; ++pt) {
        if ((present_mask & (1U << pt)) != 0U) {
            avail_classes.push_back(pt);
        }
    }
    eosio::check(!avail_classes.empty(), "no legal chess piece classes available");

    const auto piece_sample = sample_chess_zero_bias_v1(
        out.spin_seed_32b, 1U, static_cast<uint32_t>(avail_classes.size())
    );
    out.forced_piece   = avail_classes[piece_sample.index];
    out.piece_raw_u32  = piece_sample.raw_u32;
    out.piece_rehashes = piece_sample.rehash_count;
    out.piece_digest   = piece_sample.digest;

    const auto mode_sample = sample_chess_zero_bias_v1(out.spin_seed_32b, 2U, 6U);
    if (mode_sample.index == 3U) {
        out.step_mode = STEP_MODE_DOUBLE_TEMPO;
    } else if (mode_sample.index == 4U) {
        out.step_mode = STEP_MODE_FORCED_GAMBIT;
    } else if (mode_sample.index == 5U) {
        out.step_mode = STEP_MODE_QUANTUM_DESTINY;
    } else {
        out.step_mode = STEP_MODE_PRECISION;
    }

    std::vector<chess_legal_move> class_moves;
    for (const auto& mv : legal_moves) {
        if (mv.piece_type == out.forced_piece) {
            class_moves.push_back(mv);
        }
    }
    eosio::check(!class_moves.empty(), "forced piece class must have at least 1 legal move");

    if (out.step_mode == STEP_MODE_FORCED_GAMBIT && class_moves.size() > 2U) {
        const uint32_t pick1 = sample_chess_zero_bias_v1(
            out.spin_seed_32b, 3U, static_cast<uint32_t>(class_moves.size())
        ).index;
        std::vector<chess_legal_move> rem;
        rem.reserve(class_moves.size() - 1U);
        for (size_t i = 0U; i < class_moves.size(); ++i) {
            if (i != static_cast<size_t>(pick1)) {
                rem.push_back(class_moves[i]);
            }
        }
        const uint32_t pick2 = sample_chess_zero_bias_v1(
            out.spin_seed_32b, 4U, static_cast<uint32_t>(rem.size())
        ).index;
        out.allowed_move_ids.push_back(pack_move_squares(class_moves[pick1].from_sq, class_moves[pick1].to_sq));
        out.allowed_move_ids.push_back(pack_move_squares(rem[pick2].from_sq, rem[pick2].to_sq));
    } else if (out.step_mode == STEP_MODE_QUANTUM_DESTINY && class_moves.size() > 1U) {
        const uint32_t pick = sample_chess_zero_bias_v1(
            out.spin_seed_32b, 5U, static_cast<uint32_t>(class_moves.size())
        ).index;
        out.allowed_move_ids.push_back(pack_move_squares(class_moves[pick].from_sq, class_moves[pick].to_sq));
    } else {
        for (const auto& mv : class_moves) {
            const uint16_t packed = pack_move_squares(mv.from_sq, mv.to_sq);
            bool seen = false;
            for (uint16_t existing : out.allowed_move_ids) {
                if (existing == packed) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                out.allowed_move_ids.push_back(packed);
            }
        }
    }

    return out;
}

void sp8de_chess_contract::require_chess_gameplay_auth(
    eosio::name player,
    uint64_t    table_id,
    int64_t     wager_spx
) {
    eosio::require_auth(player);
    sessions_table sess(get_self(), get_self().value);
    sp8de_game_sdk::authorize_gameplay_action(
        sess, player, table_id, sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx, now_sec_chess()
    );
}

void sp8de_chess_contract::on_transfer(
    eosio::name  from,
    eosio::name  to,
    eosio::asset quantity,
    std::string  memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_chess is paused");
    eosio::check(get_first_receiver() == cfg.spx_token_contract, "unexpected token contract");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    eosio::check(
        sc.migrated_to_spax
            ? (quantity.symbol == SPAX_SYMBOL)
            : (quantity.symbol == SPX_SYMBOL || quantity.symbol == SPAX_SYMBOL),
        "deposit symbol must match active core symbol (4,SPAX)"
    );
    eosio::check(quantity.is_valid() && quantity.amount >= sp8de_game_sdk::MIN_ARCADE_STAKE_UNITS, "deposit too small");
    eosio::check(memo.size() <= 128U, "transfer memo exceeds 128 bytes");

    if (memo.rfind("lp_deposit:", 0U) == 0U) {
        const uint64_t table_id = parse_memo_u64_chess(memo, 11U);
        chess_tables_table tbls(get_self(), get_self().value);
        auto t_it = tbls.find(table_id);
        eosio::check(t_it != tbls.end(), "chess table not found for lp_deposit");
        eosio::check(t_it->owner == from, "only table owner can fund table LP bankroll");
        tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.vault_balance_spx = sp8de_game_sdk::checked_add_i64(row.vault_balance_spx, quantity.amount, "vault balance overflow");
        });
        return;
    }

    credit_player_balance_chess(get_self(), from, quantity.amount, get_self());
}

void sp8de_chess_contract::init(
    eosio::name admin_account,
    eosio::name spx_token_contract,
    eosio::name qrandom_contract,
    eosio::name treasury_account
) {
    if (!eosio::has_auth(get_self())) {
        eosio::require_auth(admin_account);
    }
    eosio::check(eosio::is_account(admin_account), "admin_account does not exist");
    eosio::check(eosio::is_account(spx_token_contract), "spx_token_contract does not exist");
    eosio::check(eosio::is_account(qrandom_contract), "qrandom_contract does not exist");
    eosio::check(eosio::is_account(treasury_account), "treasury_account does not exist");

    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "sp8de_chess already initialized");

    chess_config cfg{};
    cfg.admin_account      = admin_account;
    cfg.spx_token_contract = spx_token_contract;
    cfg.qrandom_contract   = qrandom_contract;
    cfg.treasury_account   = treasury_account;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_chess_contract::setchainid(eosio::name admin, eosio::checksum256 chain_id) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "unauthorized admin");
    eosio::check(!sp8de_game_sdk::is_zero_bytes_sdk(chain_id.data(), 32U), "chain_id cannot be zero");
    cfg.chain_id = chain_id;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_chess_contract::setpause(eosio::name admin, bool paused) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "unauthorized admin");
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_chess_contract::createtable(
    eosio::name                          owner,
    int64_t                              min_bet_spx,
    int64_t                              max_bet_spx,
    uint16_t                             max_exposure_bps,
    uint16_t                             rake_bps,
    int64_t                              initial_vault_spx,
    sp8de_game_sdk::table_entropy_policy entropy_policy
) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_chess is paused");
    eosio::check(min_bet_spx >= sp8de_game_sdk::MIN_ARCADE_STAKE_UNITS, "min_bet_spx below floor");
    eosio::check(max_bet_spx >= min_bet_spx, "max_bet_spx below min_bet_spx");
    eosio::check(
        max_exposure_bps >= 1U && max_exposure_bps <= sp8de_game_sdk::MAX_QUARTER_KELLY_BPS,
        "max_exposure_bps must be in 1..2500"
    );
    eosio::check(rake_bps <= sp8de_game_sdk::MAX_PROTOCOL_RAKE_BPS, "rake_bps exceeds 500 bps cap");
    eosio::check(
        initial_vault_spx >= sp8de_game_sdk::MIN_VAULT_SEED_SPX_UNITS,
        "initial_vault_spx below minimum vault seed"
    );

    sp8de_game_sdk::validate_initial_entropy_policy(entropy_policy);
    debit_player_balance_chess(get_self(), owner, initial_vault_spx);

    const uint64_t table_id = cfg.next_table_id++;
    chess_tables_table tbls(get_self(), get_self().value);
    tbls.emplace(owner, [&](auto& row) {
        row.table_id          = table_id;
        row.owner             = owner;
        row.min_bet_spx       = min_bet_spx;
        row.max_bet_spx       = max_bet_spx;
        row.max_exposure_bps  = max_exposure_bps;
        row.rake_bps          = rake_bps;
        row.vault_balance_spx = initial_vault_spx;
        row.entropy_policy    = entropy_policy;
        row.active            = true;
    });
    cfg_tbl.set(cfg, get_self());
}

void sp8de_chess_contract::pausetable(eosio::name owner, uint64_t table_id, bool active) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    chess_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "chess table not found");
    eosio::check(t_it->owner == owner, "only table owner can toggle table active state");
    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.active = active;
    });
}

void sp8de_chess_contract::approvedev(
    eosio::name        owner,
    uint64_t           table_id,
    std::string        label,
    bool               is_salted,
    eosio::public_key  pubkey_r1,
    eosio::checksum256 commitment_32b,
    uint8_t            new_min_quorum_k
) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    chess_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "chess table not found");
    eosio::check(t_it->owner == owner, "only table owner can approve pool devices");
    eosio::check(t_it->locked_liability_spx == 0LL, "cannot mutate device pool while liability is locked");

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        sp8de_game_sdk::approve_pool_device(
            row.entropy_policy, label, is_salted, pubkey_r1, commitment_32b, new_min_quorum_k
        );
    });
}

void sp8de_chess_contract::revokedev(
    eosio::name owner,
    uint64_t    table_id,
    uint8_t     slot_id,
    uint8_t     new_min_quorum_k
) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    chess_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "chess table not found");
    eosio::check(t_it->owner == owner, "only table owner can revoke pool devices");
    eosio::check(t_it->locked_liability_spx == 0LL, "cannot mutate device pool while liability is locked");

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        sp8de_game_sdk::revoke_pool_device(row.entropy_policy, slot_id, new_min_quorum_k);
    });
}

void sp8de_chess_contract::authsession(
    eosio::name       player,
    uint64_t          table_id,
    eosio::public_key session_pubkey,
    uint32_t          ttl_sec,
    int64_t           max_bet_spx
) {
    eosio::require_auth(eosio::permission_level{player, "active"_n});
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_chess is paused");
    eosio::check(table_id > 0ULL, "session table_id must be > 0 (wildcard table_id == 0 banned)");
    chess_tables_table tbls(get_self(), get_self().value);
    eosio::check(tbls.find(table_id) != tbls.end(), "chess table not found");

    sessions_table sess(get_self(), get_self().value);
    const uint64_t sid = cfg.next_session_id++;
    sp8de_game_sdk::mint_spade_play_session(
        sess,
        sid,
        player,
        table_id,
        session_pubkey,
        ttl_sec,
        max_bet_spx,
        sp8de_game_sdk::SESS_PERM_SPIN_OR_BET | sp8de_game_sdk::SESS_PERM_CARD_PLAY,
        now_sec_chess()
    );
    cfg_tbl.set(cfg, get_self());
}

void sp8de_chess_contract::revokesess(eosio::name player, uint64_t table_id) {
    eosio::require_auth(eosio::permission_level{player, "active"_n});
    sessions_table sess(get_self(), get_self().value);
    sp8de_game_sdk::revoke_spade_play_session(sess, player, table_id, now_sec_chess());
}

void sp8de_chess_contract::start_chess_match_internal(
    eosio::name             player,
    uint64_t                table_id,
    uint8_t                 game_mode,
    uint8_t                 bet_side,
    int64_t                 wager_spx,
    eosio::checksum256      shares_commit,
    bool                    use_signed_session,
    const eosio::signature& session_sig_r1
) {
    eosio::require_auth(player);
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_chess is paused");
    eosio::check(
        game_mode == CHESS_MODE_HUMAN_VS_AI || game_mode == CHESS_MODE_AI_VS_AI,
        "invalid chess game_mode"
    );
    eosio::check(bet_side <= CHESS_BET_DRAW, "invalid chess bet_side");
    if (game_mode == CHESS_MODE_HUMAN_VS_AI) {
        eosio::check(bet_side != CHESS_BET_DRAW, "DRAW bet_side is only selectable in AI_VS_AI mode");
    }

    chess_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end() && t_it->active, "chess table not active");
    eosio::check(
        wager_spx >= t_it->min_bet_spx && wager_spx <= t_it->max_bet_spx,
        "chess match wager outside table min/max limits"
    );

    if (use_signed_session) {
        eosio::check(
            !sp8de_game_sdk::is_zero_bytes_sdk(cfg.chain_id.data(), 32U),
            "chain_id must be configured via setchainid before startchesss"
        );
        sessions_table sess(get_self(), get_self().value);
        const auto payload_hash = compute_chess_start_payload_hash_v1(
            game_mode, bet_side, wager_spx, shares_commit
        );
        sp8de_game_sdk::authorize_signed_gameplay_action(
            sess, cfg.chain_id, get_self(), player, table_id,
            sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx, now_sec_chess(),
            payload_hash, session_sig_r1
        );
    } else {
        require_chess_gameplay_auth(player, table_id, wager_spx);
    }

    if (t_it->entropy_policy.entropy_mode != sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP) {
        eosio::check(
            !sp8de_game_sdk::is_zero_bytes_sdk(shares_commit.data(), 32U),
            "device-circle entropy modes require pre-committed non-zero shares_commit"
        );
    }

    const int64_t rake_spx = sp8de_game_sdk::compute_protocol_rake_spx(wager_spx, t_it->rake_bps);
    const int64_t worst_case_liability = compute_chess_worst_case_liability(
        game_mode, bet_side, wager_spx, rake_spx
    );
    const int64_t vault_available = sp8de_game_sdk::compute_vault_available_spx(
        t_it->vault_balance_spx, t_it->locked_liability_spx
    );
    sp8de_game_sdk::check_quarter_kelly_solvency(
        worst_case_liability, vault_available, t_it->max_exposure_bps
    );

    debit_player_balance_chess(get_self(), player, wager_spx);

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.locked_liability_spx = sp8de_game_sdk::checked_add_i64(
            row.locked_liability_spx, worst_case_liability, "chess locked_liability_spx overflow"
        );
    });

    const uint64_t match_id = cfg.next_match_id++;
    const uint64_t min_pool_id = sp8de_game_sdk::next_head_pool_id(
        cfg.qrandom_contract, t_it->entropy_policy.last_public_pool_id
    );
    const auto committed_at = now_sec_chess();
    cfg_tbl.set(cfg, get_self());

    std::vector<int8_t> init_board(INITIAL_CHESS_BOARD.begin(), INITIAL_CHESS_BOARD.end());

    chess_matches_table matches(get_self(), get_self().value);
    matches.emplace(get_self(), [&](auto& row) {
        row.match_id             = match_id;
        row.table_id             = table_id;
        row.player               = player;
        row.game_mode            = game_mode;
        row.bet_side             = bet_side;
        row.wager_spx            = wager_spx;
        row.rake_spx             = rake_spx;
        row.worst_case_liability = worst_case_liability;
        row.board                = std::move(init_board);
        row.turn_white           = true;
        row.castling_mask        = 15U;
        row.ep_square            = 255U;
        row.halfmove_clock       = 0U;
        row.ply                  = 0U;
        row.white_blitz_hits     = 0U;
        row.black_blitz_hits     = 0U;
        row.phase                = MATCH_PHASE_AWAITING_SPIN;
        row.status               = STATUS_IN_PROGRESS;
        row.forced_piece         = 0U;
        row.step_mode            = STEP_MODE_PRECISION;
        row.spin_committed_at    = committed_at;
        row.min_pool_id          = min_pool_id;
        row.shares_commit        = shares_commit;
    });
}

void sp8de_chess_contract::startchess(
    eosio::name        player,
    uint64_t           table_id,
    uint8_t            game_mode,
    uint8_t            bet_side,
    int64_t            wager_spx,
    eosio::checksum256 shares_commit
) {
    eosio::require_auth(player);
    start_chess_match_internal(
        player, table_id, game_mode, bet_side, wager_spx, shares_commit, false, eosio::signature{}
    );
}

void sp8de_chess_contract::startchesss(
    eosio::name        player,
    uint64_t           table_id,
    uint8_t            game_mode,
    uint8_t            bet_side,
    int64_t            wager_spx,
    eosio::checksum256 shares_commit,
    eosio::signature   session_sig_r1
) {
    eosio::require_auth(player);
    start_chess_match_internal(
        player, table_id, game_mode, bet_side, wager_spx, shares_commit, true, session_sig_r1
    );
}

void sp8de_chess_contract::settlespin(
    eosio::name                         caller,
    uint64_t                            match_id,
    sp8de_game_sdk::entropy_draw_bundle entropy_draw
) {
    eosio::require_auth(caller);
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_chess is paused");

    chess_matches_table matches(get_self(), get_self().value);
    auto m_it = matches.find(match_id);
    eosio::check(m_it != matches.end(), "chess match not found");
    eosio::check(m_it->phase == MATCH_PHASE_AWAITING_SPIN, "chess match is not awaiting a quantum spin");

    const auto now = now_sec_chess();
    eosio::check(now > m_it->spin_committed_at, "settlespin requires strictly future block timestamp");
    eosio::check(
        now.sec_since_epoch() < m_it->spin_committed_at.sec_since_epoch() + CHESS_SPIN_SETTLE_TTL_SEC,
        "pending chess spin settlement window expired; call expirechess"
    );

    chess_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(m_it->table_id);
    eosio::check(t_it != tbls.end(), "chess table not found");

    const uint32_t target_ply = m_it->ply + 1U;
    const uint64_t spin_round_nonce = (match_id << 12U) ^ static_cast<uint64_t>(target_ply);

    auto updated_policy = t_it->entropy_policy;
    if (updated_policy.entropy_mode == sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP ||
        updated_policy.entropy_mode == sp8de_game_sdk::ENTROPY_MODE_HYBRID_PUB_FRIENDS) {
        symcfg2_singleton sc_tbl(get_self(), get_self().value);
        const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
        const int64_t rake_before = cfg.accrued_rake_spx;
        sp8de_game_sdk::consume_or_refill_utility_credits(
            cfg.qrandom_contract, cfg.spx_token_contract, get_self(), m_it->player, 1ULL,
            spin_round_nonce, sc.auto_refill_enabled, sc.min_credit_watermark, sc.refill_spax_units,
            sc.migrated_to_spax, cfg.accrued_rake_spx
        );
        if (cfg.accrued_rake_spx != rake_before) {
            cfg_tbl.set(cfg, get_self());
        }
    }
    const eosio::checksum256 n_pool_32b = sp8de_game_sdk::resolve_table_entropy_draw(
        cfg.qrandom_contract,
        get_self(),
        m_it->table_id,
        spin_round_nonce,
        updated_policy,
        entropy_draw,
        m_it->min_pool_id,
        m_it->spin_committed_at,
        cfg.chain_id,
        m_it->shares_commit
    );

    const auto legal = generate_legal_chess_moves(
        m_it->board, m_it->turn_white, m_it->castling_mask, m_it->ep_square
    );
    const auto spin = evaluate_quantum_chess_spin_v1(
        match_id,
        target_ply,
        updated_policy.entropy_mode,
        m_it->board,
        m_it->turn_white,
        m_it->castling_mask,
        m_it->ep_square,
        m_it->halfmove_clock,
        n_pool_32b,
        legal
    );

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.spins_completed += 1ULL;
        row.entropy_policy   = updated_policy;
    });

    matches.modify(m_it, eosio::same_payer, [&](auto& row) {
        row.phase             = MATCH_PHASE_AWAITING_MOVE;
        row.forced_piece      = spin.forced_piece;
        row.step_mode         = spin.step_mode;
        row.allowed_move_ids  = spin.allowed_move_ids;
        row.spin_committed_at = now;
        row.last_spin_seed    = spin.spin_seed_32b;
        row.last_proof_digest = spin.piece_digest;
    });

    chess_move_event ev{};
    ev.match_id         = match_id;
    ev.table_id         = m_it->table_id;
    ev.player           = m_it->player;
    ev.ply              = target_ply;
    ev.phase            = MATCH_PHASE_AWAITING_MOVE;
    ev.status           = STATUS_IN_PROGRESS;
    ev.forced_piece     = spin.forced_piece;
    ev.step_mode        = spin.step_mode;
    ev.from_sq          = 255U;
    ev.to_sq            = 255U;
    ev.wager_spx        = m_it->wager_spx;
    ev.gross_payout_spx = 0LL;
    ev.spin_seed        = spin.spin_seed_32b;
    ev.proof_digest     = spin.piece_digest;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evchessmove"_n,
        ev
    ).send();
}

void sp8de_chess_contract::finalize_chess_match_settlement(
    chess_config&                       cfg,
    chess_config_singleton&             cfg_tbl,
    chess_tables_table&                 tbls,
    chess_tables_table::const_iterator  t_it,
    chess_matches_table&                matches,
    chess_matches_table::const_iterator m_it,
    uint8_t                             terminal_status,
    uint8_t                             from_sq,
    uint8_t                             to_sq,
    uint8_t                             promotion,
    eosio::time_point_sec               now
) {
    const int64_t payout_bps = compute_chess_terminal_payout_bps(
        m_it->game_mode,
        m_it->bet_side,
        terminal_status,
        m_it->ply,
        m_it->white_blitz_hits,
        m_it->black_blitz_hits
    );
    const __int128 gross_128 =
        (static_cast<__int128>(m_it->wager_spx) * static_cast<__int128>(payout_bps)) /
        static_cast<__int128>(CHESS_BPS_DENOM);
    eosio::check(
        gross_128 >= 0 && gross_128 <= static_cast<__int128>(sp8de_game_sdk::SDK_MAX_I64),
        "chess gross payout overflow"
    );
    const int64_t gross_payout_spx = static_cast<int64_t>(gross_128);
    const int64_t remaining_locked = sp8de_game_sdk::checked_sub_i64(
        t_it->locked_liability_spx, m_it->worst_case_liability, "chess locked_liability_spx underflow"
    );
    int64_t next_vault_balance = t_it->vault_balance_spx;
    sp8de_game_sdk::settle_round_conservation(
        m_it->wager_spx, gross_payout_spx, m_it->rake_spx, next_vault_balance, remaining_locked
    );

    const uint64_t           match_id     = m_it->match_id;
    const uint64_t           table_id     = m_it->table_id;
    const eosio::name        match_player = m_it->player;
    const uint32_t           final_ply    = m_it->ply;
    const uint8_t            forced_piece = m_it->forced_piece;
    const uint8_t            step_mode    = m_it->step_mode;
    const int64_t            wager_spx    = m_it->wager_spx;
    const int64_t            rake_spx     = m_it->rake_spx;
    const eosio::checksum256 spin_seed    = m_it->last_spin_seed;
    const eosio::checksum256 proof_digest = m_it->last_proof_digest;

    // Erase settled match immediately (`0` RAM leak)
    matches.erase(m_it);

    if (gross_payout_spx > 0LL) {
        credit_player_balance_chess(get_self(), match_player, gross_payout_spx, get_self());
    }
    cfg.accrued_rake_spx = sp8de_game_sdk::checked_add_i64(
        cfg.accrued_rake_spx, rake_spx, "accrued_rake_spx overflow"
    );

    chess_move_log_table mlog(get_self(), get_self().value);
    if (cfg.next_move_log_id > MAX_CHESS_MOVE_LOG_ROWS && mlog.begin() != mlog.end()) {
        mlog.erase(mlog.begin());
    }
    const uint64_t log_id = cfg.next_move_log_id++;
    cfg_tbl.set(cfg, get_self());

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.vault_balance_spx    = next_vault_balance;
        row.locked_liability_spx = remaining_locked;
        row.matches_completed   += 1ULL;
        row.cumulative_wager_spx = sp8de_game_sdk::checked_add_i64(row.cumulative_wager_spx, wager_spx);
        row.cumulative_paid_spx  = sp8de_game_sdk::checked_add_i64(row.cumulative_paid_spx, gross_payout_spx);
        row.cumulative_rake_spx  = sp8de_game_sdk::checked_add_i64(row.cumulative_rake_spx, rake_spx);
    });

    mlog.emplace(get_self(), [&](auto& row) {
        row.log_id           = log_id;
        row.match_id         = match_id;
        row.table_id         = table_id;
        row.player           = match_player;
        row.ply              = final_ply;
        row.forced_piece     = forced_piece;
        row.step_mode        = step_mode;
        row.from_sq          = from_sq;
        row.to_sq            = to_sq;
        row.promotion        = promotion;
        row.status           = terminal_status;
        row.gross_payout_spx = gross_payout_spx;
        row.spin_seed        = spin_seed;
        row.proof_digest     = proof_digest;
        row.logged_at        = now;
    });

    chess_move_event ev{};
    ev.match_id         = match_id;
    ev.table_id         = table_id;
    ev.player           = match_player;
    ev.ply              = final_ply;
    ev.phase            = MATCH_PHASE_SETTLED;
    ev.status           = terminal_status;
    ev.forced_piece     = forced_piece;
    ev.step_mode        = step_mode;
    ev.from_sq          = from_sq;
    ev.to_sq            = to_sq;
    ev.wager_spx        = wager_spx;
    ev.gross_payout_spx = gross_payout_spx;
    ev.spin_seed        = spin_seed;
    ev.proof_digest     = proof_digest;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evchessmove"_n,
        ev
    ).send();
}

void sp8de_chess_contract::playchess(
    eosio::name        player,
    uint64_t           match_id,
    uint8_t            from_sq,
    uint8_t            to_sq,
    uint8_t            promotion,
    eosio::checksum256 shares_commit
) {
    eosio::require_auth(player);
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_chess is paused");
    eosio::check(from_sq < 64U && to_sq < 64U, "chess squares must be in 0..63");
    eosio::check(
        promotion == 0U || (promotion >= 2U && promotion <= 5U),
        "chess promotion must be 0 or 2..5 (N/B/R/Q)"
    );

    chess_matches_table matches(get_self(), get_self().value);
    auto m_it = matches.find(match_id);
    eosio::check(m_it != matches.end(), "chess match not found");
    eosio::check(m_it->phase == MATCH_PHASE_AWAITING_MOVE, "chess match is awaiting settlespin, not playchess");

    chess_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(m_it->table_id);
    eosio::check(t_it != tbls.end(), "chess table not found");

    const bool is_ai_ply =
        (m_it->game_mode == CHESS_MODE_AI_VS_AI) ||
        (m_it->game_mode == CHESS_MODE_HUMAN_VS_AI &&
         ((m_it->turn_white && m_it->bet_side != CHESS_BET_WHITE) ||
          (!m_it->turn_white && m_it->bet_side != CHESS_BET_BLACK)));

    if (is_ai_ply) {
        eosio::check(player == t_it->owner, "house/AI ply must be submitted by table owner");
    } else {
        eosio::check(m_it->player == player, "only match player can submit chess moves");
    }

    sessions_table sess(get_self(), get_self().value);
    const auto now = now_sec_chess();
    sp8de_game_sdk::authorize_gameplay_action(
        sess, player, m_it->table_id, sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, 0LL, now
    );

    const uint16_t packed_choice = pack_move_squares(from_sq, to_sq);
    bool allowed_by_spin = false;
    for (uint16_t id : m_it->allowed_move_ids) {
        if (id == packed_choice) {
            allowed_by_spin = true;
            break;
        }
    }
    eosio::check(allowed_by_spin, "move (from_sq, to_sq) is not allowed by current quantum chess spin");

    const auto legal = generate_legal_chess_moves(
        m_it->board, m_it->turn_white, m_it->castling_mask, m_it->ep_square
    );
    bool found_legal = false;
    chess_legal_move chosen{};
    for (const auto& mv : legal) {
        if (mv.from_sq == from_sq && mv.to_sq == to_sq && mv.piece_type == m_it->forced_piece) {
            const uint8_t eff_promo = (mv.promotion != 0U && promotion == 0U) ? 5U : promotion;
            if (mv.promotion == eff_promo) {
                chosen = mv;
                found_legal = true;
                break;
            }
        }
    }
    eosio::check(found_legal, "chess move violates FIDE legality or quantum forced_piece");

    const bool mover_white = m_it->turn_white;
    const bool next_turn_white = !mover_white;
    const auto stepped = apply_raw_chess_move(
        m_it->board, m_it->castling_mask, chosen, mover_white, m_it->halfmove_clock
    );
    const uint32_t next_ply = m_it->ply + 1U;
    const bool gave_check = is_king_in_check(stepped.board, next_turn_white);
    const bool was_capture = (chosen.captured != 0 || chosen.is_ep);
    const bool blitz_hit = (m_it->step_mode == STEP_MODE_DOUBLE_TEMPO) && (was_capture || gave_check);

    const auto next_legal = generate_legal_chess_moves(
        stepped.board, next_turn_white, stepped.castling_mask, stepped.ep_square
    );

    uint8_t next_status = STATUS_IN_PROGRESS;
    if (next_legal.empty()) {
        if (gave_check) {
            next_status = mover_white ? STATUS_WHITE_CHECKMATE : STATUS_BLACK_CHECKMATE;
        } else {
            next_status = STATUS_STALEMATE;
        }
    } else if (stepped.halfmove >= 100U) {
        next_status = STATUS_DRAW_FIFTY_MOVE;
    } else if (is_insufficient_chess_material(stepped.board)) {
        next_status = STATUS_DRAW_INSUFFICIENT_MATERIAL;
    } else if (next_ply >= CHESS_MAX_PLIES) {
        next_status = STATUS_DRAW_MAX_PLIES;
    }

    matches.modify(m_it, eosio::same_payer, [&](auto& row) {
        row.board          = stepped.board;
        row.turn_white     = next_turn_white;
        row.castling_mask  = stepped.castling_mask;
        row.ep_square      = stepped.ep_square;
        row.halfmove_clock = stepped.halfmove;
        row.ply            = next_ply;
        if (blitz_hit) {
            if (mover_white) row.white_blitz_hits += 1U;
            else row.black_blitz_hits += 1U;
        }
    });

    if (next_status != STATUS_IN_PROGRESS) {
        finalize_chess_match_settlement(
            cfg, cfg_tbl, tbls, t_it, matches, m_it, next_status, from_sq, to_sq, chosen.promotion, now
        );
        return;
    }

    if (t_it->entropy_policy.entropy_mode != sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP) {
        eosio::check(
            !sp8de_game_sdk::is_zero_bytes_sdk(shares_commit.data(), 32U),
            "device-circle entropy modes require non-zero shares_commit for next ply spin"
        );
    }

    const uint64_t next_min_pool_id = sp8de_game_sdk::next_head_pool_id(
        cfg.qrandom_contract, t_it->entropy_policy.last_public_pool_id
    );

    matches.modify(m_it, eosio::same_payer, [&](auto& row) {
        row.phase             = MATCH_PHASE_AWAITING_SPIN;
        row.forced_piece      = 0U;
        row.step_mode         = STEP_MODE_PRECISION;
        row.allowed_move_ids.clear();
        row.spin_committed_at = now;
        row.min_pool_id       = next_min_pool_id;
        row.shares_commit     = shares_commit;
    });
}

void sp8de_chess_contract::resignchess(eosio::name player, uint64_t match_id) {
    eosio::require_auth(player);
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_chess is paused");

    chess_matches_table matches(get_self(), get_self().value);
    auto m_it = matches.find(match_id);
    eosio::check(m_it != matches.end(), "chess match not found");
    eosio::check(m_it->player == player, "only match player can resign chess match");

    chess_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(m_it->table_id);
    eosio::check(t_it != tbls.end(), "chess table not found");

    finalize_chess_match_settlement(
        cfg, cfg_tbl, tbls, t_it, matches, m_it, STATUS_RESIGNED, 255U, 255U, 0U, now_sec_chess()
    );
}

void sp8de_chess_contract::expirechess(eosio::name caller, uint64_t match_id) {
    eosio::require_auth(caller);
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    auto cfg = cfg_tbl.get();

    chess_matches_table matches(get_self(), get_self().value);
    auto m_it = matches.find(match_id);
    eosio::check(m_it != matches.end(), "chess match not found");
    eosio::check(
        m_it->phase == MATCH_PHASE_AWAITING_SPIN || m_it->phase == MATCH_PHASE_AWAITING_MOVE,
        "only matches awaiting stalled spin or stalled move can expire"
    );

    const auto now = now_sec_chess();
    eosio::check(
        now.sec_since_epoch() >= m_it->spin_committed_at.sec_since_epoch() + CHESS_SPIN_TTL_SEC,
        "cannot expire chess match before 120s TTL window"
    );

    chess_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(m_it->table_id);
    eosio::check(t_it != tbls.end(), "chess table not found");

    if (m_it->phase == MATCH_PHASE_AWAITING_MOVE) {
        const bool is_ai_ply =
            (m_it->game_mode == CHESS_MODE_AI_VS_AI) ||
            (m_it->game_mode == CHESS_MODE_HUMAN_VS_AI &&
             ((m_it->turn_white && m_it->bet_side != CHESS_BET_WHITE) ||
              (!m_it->turn_white && m_it->bet_side != CHESS_BET_BLACK)));
        if (!is_ai_ply) {
            finalize_chess_match_settlement(
                cfg, cfg_tbl, tbls, t_it, matches, m_it, STATUS_RESIGNED, 255U, 255U, 0U, now
            );
            return;
        }
    }

    const eosio::name refund_player = m_it->player;
    const int64_t     refund_wager  = m_it->wager_spx;
    const int64_t     unlock_liab   = m_it->worst_case_liability;

    matches.erase(m_it);

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.locked_liability_spx = sp8de_game_sdk::checked_sub_i64(
            row.locked_liability_spx, unlock_liab, "chess locked_liability_spx underflow on expire"
        );
    });

    credit_player_balance_chess(get_self(), refund_player, refund_wager, get_self());
}

void sp8de_chess_contract::withdraw(eosio::name player, eosio::asset quantity) {
    eosio::require_auth(eosio::permission_level{player, "active"_n});
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    const auto cfg = cfg_tbl.get();
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    eosio::check(
        (sc.migrated_to_spax
            ? (quantity.symbol == SPAX_SYMBOL)
            : (quantity.symbol == SPX_SYMBOL || quantity.symbol == SPAX_SYMBOL)) &&
            quantity.is_valid() && quantity.amount > 0LL,
        "invalid active core symbol withdraw asset"
    );

    debit_player_balance_chess(get_self(), player, quantity.amount);

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), player, quantity, std::string("sp8de_chess withdraw"))
    ).send();
}

void sp8de_chess_contract::withdrawlp(eosio::name owner, uint64_t table_id, eosio::asset quantity) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    const auto cfg = cfg_tbl.get();
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    eosio::check(
        (sc.migrated_to_spax
            ? (quantity.symbol == SPAX_SYMBOL)
            : (quantity.symbol == SPX_SYMBOL || quantity.symbol == SPAX_SYMBOL)) &&
            quantity.is_valid() && quantity.amount > 0LL,
        "invalid active core symbol LP withdraw asset"
    );

    chess_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "chess table not found");
    eosio::check(t_it->owner == owner, "only table owner can withdraw LP bankroll");
    const int64_t avail = sp8de_game_sdk::compute_vault_available_spx(t_it->vault_balance_spx, t_it->locked_liability_spx);
    eosio::check(quantity.amount <= avail, "withdrawlp exceeds unlocked vault balance");

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.vault_balance_spx -= quantity.amount;
    });

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), owner, quantity, std::string("sp8de_chess LP withdraw"))
    ).send();
}

void sp8de_chess_contract::claimrake(eosio::name admin) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin can sweep accrued treasury rake");
    eosio::check(cfg.accrued_rake_spx > 0LL, "zero accrued rake");

    const int64_t sweep = cfg.accrued_rake_spx;
    cfg.accrued_rake_spx = 0LL;
    cfg_tbl.set(cfg, get_self());

    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::symbol core_sym = sc.migrated_to_spax ? SPAX_SYMBOL : SPX_SYMBOL;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), cfg.treasury_account, eosio::asset(sweep, core_sym), std::string("chess protocol rake"))
    ).send();
}

void sp8de_chess_contract::evchessmove(chess_move_event /*payload*/) {
    eosio::require_auth(get_self());
}

void sp8de_chess_contract::migratesym(eosio::name caller) {
    eosio::require_auth(eosio::permission_level{caller, "active"_n});
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "migratesym requires admin authority");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    sc.migrated_to_spax      = true;
    sc.active_core_symbol    = SPAX_SYMBOL;
    sc.active_utility_symbol = QRC_SYMBOL;
    sc_tbl.set(sc, get_self());
}

void sp8de_chess_contract::setautorefil(
    eosio::name caller,
    bool        enabled,
    uint64_t    min_watermark,
    int64_t     refill_spax_units
) {
    eosio::require_auth(eosio::permission_level{caller, "active"_n});
    chess_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_chess not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "setautorefil requires admin authority");
    eosio::check(refill_spax_units > 0LL, "refill_spax_units must be positive");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    sc.auto_refill_enabled  = enabled;
    sc.min_credit_watermark = min_watermark;
    sc.refill_spax_units    = refill_spax_units;
    sc_tbl.set(sc, get_self());
}

} // namespace sp8de_chess
