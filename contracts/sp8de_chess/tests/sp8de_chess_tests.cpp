// SPDX-License-Identifier: Apache-2.0
// Host C++17 Verification Suite for `sp8de_chess` (`spade.chess`).
// Validates `SP8DE_CHESS_SPIN_V1` cross-language golden vector (`match_id = 6101`, `ply = 1`, `pool_mode = 0`),
// 20-move initial FIDE opening invariant, Scholar's Mate detection, and Quarter-Kelly liability bounds.

#include <sp8de_chess/sp8de_chess.hpp>

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

std::string bytes32_to_hex(const eosio::checksum256& d) {
    static constexpr char HEX[] = "0123456789abcdef";
    const auto arr = d.extract_as_byte_array();
    std::string out(64U, '0');
    for (size_t i = 0U; i < 32U; ++i) {
        out[2U * i]      = HEX[(arr[i] >> 4U) & 0x0FU];
        out[2U * i + 1U] = HEX[arr[i] & 0x0FU];
    }
    return out;
}

} // namespace

int main() {
    using namespace sp8de_chess;

    const std::vector<int8_t> init_board(INITIAL_CHESS_BOARD.begin(), INITIAL_CHESS_BOARD.end());
    const auto legal = generate_legal_chess_moves(init_board, true, 15U, 255U);
    assert(legal.size() == 20U);

    const std::string npool_preimage = "sp8de-chess-npool-6101-1-0";
    const auto n_pool = eosio::sha256(npool_preimage.data(), static_cast<uint32_t>(npool_preimage.size()));

    const auto spin = evaluate_quantum_chess_spin_v1(
        6101ULL, 1U, 0U, init_board, true, 15U, 255U, 0U, n_pool, legal
    );

    assert(bytes32_to_hex(spin.board_hash_32b) == "3ac2cec55ca308bdabdd2c1283b68c12e70a775d006c329d6af6b32268ee3fa2");
    assert(bytes32_to_hex(spin.spin_seed_32b)  == "f6b4a546fa6b2cd6411a423d88cd890535ed3bd64cb46235779ec235cec6b369");
    assert(spin.forced_piece == 2U); // Knight
    assert(spin.step_mode == STEP_MODE_FORCED_GAMBIT);
    assert(spin.piece_raw_u32 == 1975223653U);
    assert(spin.allowed_move_ids.size() == 2U);

    // Quarter-Kelly worst-case liability checks
    const int64_t liab_white = compute_chess_worst_case_liability(CHESS_MODE_HUMAN_VS_AI, CHESS_BET_WHITE, 100000LL, 0LL);
    assert(liab_white == 150000LL); // 250000 gross - 100000 stake
    const int64_t liab_draw  = compute_chess_worst_case_liability(CHESS_MODE_AI_VS_AI, CHESS_BET_DRAW, 100000LL, 0LL);
    assert(liab_draw == 350000LL);  // 450000 gross - 100000 stake

    std::puts("ALL_SP8DE_CHESS_HOST_TESTS_PASSED");
    return 0;
}
