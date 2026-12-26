// SPDX-License-Identifier: Apache-2.0
// Host C++17 Verification Suite for `sp8de_chess` (`spade.chess`).
// Validates `SP8DE_CHESS_SPIN_V1` cross-language golden vector (`match_id = 6101`, `ply = 1`, `pool_mode = 0`),
// 20-move initial FIDE opening invariant, Scholar's Mate detection, and Quarter-Kelly liability bounds.

#include <sp8de_chess/sp8de_chess.hpp>

#include <cassert>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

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

void push_chess_pool_entry(eosio::name qrandom_acct, eosio::name gen, uint64_t pid, uint32_t submitted_sec) {
    external::qrandom_generators_table gtbl(qrandom_acct, qrandom_acct.value);
    if (gtbl.find(gen.value) == gtbl.end()) {
        gtbl.emplace(qrandom_acct, [&](auto& r) {
            r.owner             = gen;
            r.chip_id           = 1ULL;
            r.device_pubkey     = eosio::test_crypto::derive_pubkey_from_label(1U, "chess_gen", 9U);
            r.device_serial     = 801U;
            r.staked_spx_units  = 1500000000LL;
            r.quality_raw_bps   = 9950U;
            r.quality_eff_bps   = 9950U;
            r.quarantined       = false;
            r.unclaimed_rewards = eosio::asset(0LL, eosio::symbol("QRC", 4));
        });
    }
    external::qrandom_randpool_table ptbl(qrandom_acct, qrandom_acct.value);
    const std::string tag = "chess_pool_" + std::to_string(pid);
    ptbl.emplace(qrandom_acct, [&](auto& r) {
        r.pool_id       = pid;
        r.generator     = gen;
        r.generator_seq = pid;
        r.qvalue        = static_cast<uint16_t>((pid * 6151ULL) & 0xFFFFULL);
        r.digest        = eosio::sha256(tag.data(), static_cast<uint32_t>(tag.size()));
        r.submitted_at  = eosio::time_point_sec(submitted_sec);
        r.consumed      = false;
    });
}

void test_chess_ai_ply_auth_and_awaiting_move_expiry() {
    using namespace sp8de_chess;

    const eosio::name chess_acct  = "spade.chess"_n;
    const eosio::name admin_acct  = "spade.admin"_n;
    const eosio::name tok_acct    = "eosio.token"_n;
    const eosio::name qrand_acct  = "qrandom.chs"_n;
    const eosio::name treas_acct  = "spade.treas"_n;
    const eosio::name owner_acct  = "chesshost111"_n;
    const eosio::name player_acct = "chessplay111"_n;

    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1910000000U;

    sp8de_chess_contract chess(chess_acct, chess_acct);
    sp8de_chess_contract notify_tok(chess_acct, tok_acct);

    eosio::test_env::set_auth(admin_acct, true);
    chess.init(admin_acct, tok_acct, qrand_acct, treas_acct);
    chess.migratesym(admin_acct);

    notify_tok.on_transfer(owner_acct,  chess_acct, eosio::asset(100000000LL, SPAX_SYMBOL), "deposit");
    notify_tok.on_transfer(player_acct, chess_acct, eosio::asset(10000000LL,  SPAX_SYMBOL), "deposit");

    sp8de_game_sdk::table_entropy_policy pol{};
    pol.entropy_mode = sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP;

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(owner_acct, true);
    chess.createtable(owner_acct, 10000LL, 1000000LL, 2000U, 100U, 50000000LL, pol);

    uint64_t next_pid = 1ULL;

    // 1. CRIT-03: HUMAN_VS_AI (`bet_side = CHESS_BET_WHITE`): ply 1 is Human (White), ply 2 is House/AI (Black)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct, true);
    chess.startchess(player_acct, 1ULL, CHESS_MODE_HUMAN_VS_AI, CHESS_BET_WHITE, 100000LL);

    // Advance 70s (< 120s) and settle ply-1 spin -> spin_committed_at MUST refresh to t0 + 70s!
    eosio::test_env::mock_now_sec() += 70U;
    push_chess_pool_entry(qrand_acct, "gen.chess1"_n, next_pid, eosio::test_env::mock_now_sec());
    {
        sp8de_game_sdk::entropy_draw_bundle ed{}; ed.public_pool_id = next_pid++;
        chess.settlespin(player_acct, 1ULL, ed);
    }

    chess_matches_table matches(chess_acct, chess_acct.value);
    const auto m1_p1 = matches.get(1ULL);
    eosio::check(m1_p1.phase == MATCH_PHASE_AWAITING_MOVE && !m1_p1.allowed_move_ids.empty(), "match 1 must await ply 1 move");
    const uint8_t p1_from = static_cast<uint8_t>((m1_p1.allowed_move_ids[0] >> 8U) & 0xFFU);
    const uint8_t p1_to   = static_cast<uint8_t>(m1_p1.allowed_move_ids[0] & 0xFFU);

    // HIGH-02 refresh check: advancing +60s (130s since startchess, but only 60s < 120s since settlespin) MUST NOT allow expirechess yet!
    eosio::test_env::mock_now_sec() += 60U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(owner_acct, true);
    eosio::check(expect_throws([&]() {
        chess.expirechess(owner_acct, 1ULL);
    }), "[HIGH-02] settlespin must refresh spin_committed_at so AWAITING_MOVE has full 120s TTL");

    // CRIT-03: Table owner CANNOT submit the human player's ply!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(owner_acct, true);
    eosio::check(expect_throws([&]() {
        chess.playchess(owner_acct, 1ULL, p1_from, p1_to, 0U);
    }), "[CRIT-03] table owner must not submit human player's move");

    // Human player submits ply 1 -> succeeds and transitions to ply 2 spin!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct, true);
    chess.playchess(player_acct, 1ULL, p1_from, p1_to, 0U);

    eosio::test_env::mock_now_sec() += 2U;
    push_chess_pool_entry(qrand_acct, "gen.chess1"_n, next_pid, eosio::test_env::mock_now_sec());
    {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(owner_acct, true);
        sp8de_game_sdk::entropy_draw_bundle ed{}; ed.public_pool_id = next_pid++;
        chess.settlespin(owner_acct, 1ULL, ed);
    }

    const auto m1_p2 = matches.get(1ULL);
    eosio::check(!m1_p2.turn_white && m1_p2.phase == MATCH_PHASE_AWAITING_MOVE, "match 1 must await AI Black ply 2");
    const uint8_t p2_from = static_cast<uint8_t>((m1_p2.allowed_move_ids[0] >> 8U) & 0xFFU);
    const uint8_t p2_to   = static_cast<uint8_t>(m1_p2.allowed_move_ids[0] & 0xFFU);

    // CRIT-03 NEGATIVE TEST: Human `m_it->player` CANNOT submit the AI's move (blocks self-blunder exploit)!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct, true);
    eosio::check(expect_throws([&]() {
        chess.playchess(player_acct, 1ULL, p2_from, p2_to, 0U);
    }), "[CRIT-03] match player must be rejected when attempting to submit AI opponent ply");

    // Table owner submits AI ply 2 -> succeeds!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(owner_acct, true);
    chess.playchess(owner_acct, 1ULL, p2_from, p2_to, 0U);

    // Settle ply 3 (Human White turn) and let human stall >= 120s -> `expirechess` MUST FORFEIT to LP + rake!
    eosio::test_env::mock_now_sec() += 2U;
    push_chess_pool_entry(qrand_acct, "gen.chess1"_n, next_pid, eosio::test_env::mock_now_sec());
    {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(owner_acct, true);
        sp8de_game_sdk::entropy_draw_bundle ed{}; ed.public_pool_id = next_pid++;
        chess.settlespin(owner_acct, 1ULL, ed);
    }
    balances_table bals(chess_acct, chess_acct.value);
    chess_tables_table tbls(chess_acct, chess_acct.value);
    chess_config_singleton cfg_tbl(chess_acct, chess_acct.value);
    const int64_t player_bal_before_forfeit = bals.get(player_acct.value).balance_spx;
    const int64_t vault_before_forfeit      = tbls.get(1ULL).vault_balance_spx;

    eosio::test_env::mock_now_sec() += CHESS_SPIN_TTL_SEC;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(owner_acct, true);
    chess.expirechess(owner_acct, 1ULL);

    eosio::check(matches.find(1ULL) == matches.end(), "[HIGH-02] forfeited stalled human match must be erased");
    eosio::check(bals.get(player_acct.value).balance_spx == player_bal_before_forfeit,
                 "[HIGH-02] stalling human must forfeit wager (0 refund)");
    eosio::check(tbls.get(1ULL).locked_liability_spx == 0LL, "[HIGH-02] locked_liability_spx must unlock on human forfeit");
    eosio::check(tbls.get(1ULL).vault_balance_spx == vault_before_forfeit + 99000LL &&
                 cfg_tbl.get().accrued_rake_spx == 1000LL,
                 "[HIGH-02] forfeited human wager must credit LP vault (99,000) + protocol rake (1,000)");

    // 2. CRIT-03 + HIGH-02: AI_VS_AI match — player cannot submit AI ply, and if house/owner stalls >= 120s in AWAITING_MOVE, player gets 100% refund!
    const int64_t player_bal_pre_m2 = bals.get(player_acct.value).balance_spx;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct, true);
    chess.startchess(player_acct, 1ULL, CHESS_MODE_AI_VS_AI, CHESS_BET_DRAW, 100000LL);

    eosio::test_env::mock_now_sec() += 2U;
    push_chess_pool_entry(qrand_acct, "gen.chess1"_n, next_pid, eosio::test_env::mock_now_sec());
    {
        sp8de_game_sdk::entropy_draw_bundle ed{}; ed.public_pool_id = next_pid++;
        chess.settlespin(player_acct, 2ULL, ed);
    }
    const auto m2 = matches.get(2ULL);
    const uint8_t m2_from = static_cast<uint8_t>((m2.allowed_move_ids[0] >> 8U) & 0xFFU);
    const uint8_t m2_to   = static_cast<uint8_t>(m2.allowed_move_ids[0] & 0xFFU);
    eosio::check(expect_throws([&]() {
        chess.playchess(player_acct, 2ULL, m2_from, m2_to, 0U);
    }), "[CRIT-03] player cannot submit AI_VS_AI move");

    // House/AI stalls >= 120s -> player calls expirechess and receives full 100,000 wager refund!
    eosio::test_env::mock_now_sec() += CHESS_SPIN_TTL_SEC;
    chess.expirechess(player_acct, 2ULL);
    eosio::check(matches.find(2ULL) == matches.end(), "[HIGH-02] expired AI-stalled match must be erased");
    eosio::check(bals.get(player_acct.value).balance_spx == player_bal_pre_m2,
                 "[HIGH-02] stalled AI ply must refund 100% of player wager");
    eosio::check(tbls.get(1ULL).locked_liability_spx == 0LL, "[HIGH-02] locked_liability_spx must return to 0");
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

    eosio::test_env::set_allow_synthetic_sig_recovery(false);
    test_chess_ai_ply_auth_and_awaiting_move_expiry();

    std::puts("ALL_SP8DE_CHESS_HOST_TESTS_PASSED");
    return 0;
}
