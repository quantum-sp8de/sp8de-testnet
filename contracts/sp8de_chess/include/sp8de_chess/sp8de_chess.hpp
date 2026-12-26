// SPDX-License-Identifier: Apache-2.0
// SP8DE Grandmaster Quantum Chess Smart Contract (`spade.chess` / `sp8de_chess.hpp`).
// 2-step quantum move-spin commit-settle (`startchess` / `playchess` -> post-commit `qrandom.para`
// or 4-mode enclave entropy -> `settlespin` / `expirechess`), FIDE-legal move & checkmate engine,
// `SP8DE_CHESS_SPIN_V1` zero-bias rejection sampling (`cutoff = floor(2^32 / M) * M`), `@spade.play`
// `125B SP8DE_PLAY_ACT_V1` session authorization, and Quarter-Kelly LP liability lock.
// Strictly integer arithmetic (`int8_t`, `int64_t`, `uint64_t`, `__int128`, `__uint128_t`); zero floats.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <eosio/asset.hpp>
#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/singleton.hpp>
#include <eosio/system.hpp>
#include <eosio/time.hpp>

#include <sp8de_game_sdk/sp8de_game_sdk.hpp>

namespace sp8de_chess {

static constexpr eosio::symbol SPX_SYMBOL                   = eosio::symbol("SPX", 4);
static constexpr eosio::symbol SPAX_SYMBOL                  = eosio::symbol("SPAX", 4);
static constexpr eosio::symbol QRC_SYMBOL                   = eosio::symbol("QRC", 4);
static constexpr uint32_t      CHESS_BOARD_SQUARES          = 64U;
static constexpr uint32_t      CHESS_SPIN_SETTLE_TTL_SEC    = 120U;
static constexpr uint32_t      CHESS_SPIN_TTL_SEC           = CHESS_SPIN_SETTLE_TTL_SEC;
static constexpr uint32_t      CHESS_MAX_PLIES              = 160U;
static constexpr uint32_t      CHESS_SPEED_MATE_MAX_PLIES   = 30U;
static constexpr uint32_t      MAX_CHESS_MOVE_LOG_ROWS      = 256U;

// Pure integer basis-point payout constants (10000 bps = 1x stake)
static constexpr int64_t CHESS_BPS_DENOM             = 10000LL;
static constexpr int64_t CHESS_BASE_WIN_BPS          = 19800LL; // 9900 bps symmetric RTP base
static constexpr int64_t CHESS_BLITZ_BONUS_BPS       = 500LL;   // +500 bps per DOUBLE_TEMPO capture/check
static constexpr int64_t CHESS_SPEED_MATE_BONUS_BPS  = 1000LL;  // +1000 bps for checkmate <= 30 plies
static constexpr int64_t CHESS_MAX_PAYOUT_BPS        = 25000LL; // 25000 bps hard cap on side win
static constexpr int64_t CHESS_DRAW_PUSH_BPS         = 10000LL; // 10000 bps push in HUMAN_VS_AI
static constexpr int64_t CHESS_AI_DRAW_PAYOUT_BPS    = 45000LL; // 45000 bps for DRAW pick in AI_VS_AI

// Game Modes
static constexpr uint8_t CHESS_MODE_HUMAN_VS_AI = 0U;
static constexpr uint8_t CHESS_MODE_AI_VS_AI    = 1U;

// Bet Sides
static constexpr uint8_t CHESS_BET_WHITE = 0U;
static constexpr uint8_t CHESS_BET_BLACK = 1U;
static constexpr uint8_t CHESS_BET_DRAW  = 2U;

// Quantum Step Modes
static constexpr uint8_t STEP_MODE_PRECISION       = 0U;
static constexpr uint8_t STEP_MODE_DOUBLE_TEMPO    = 1U;
static constexpr uint8_t STEP_MODE_FORCED_GAMBIT   = 2U;
static constexpr uint8_t STEP_MODE_QUANTUM_DESTINY = 3U;

// Match Phase Lifecycle
static constexpr uint8_t MATCH_PHASE_AWAITING_SPIN = 0U;
static constexpr uint8_t MATCH_PHASE_AWAITING_MOVE = 1U;
static constexpr uint8_t MATCH_PHASE_SETTLED       = 2U;
static constexpr uint8_t MATCH_PHASE_EXPIRED       = 3U;

// Terminal Status Codes
static constexpr uint8_t STATUS_IN_PROGRESS                = 0U;
static constexpr uint8_t STATUS_WHITE_CHECKMATE            = 1U;
static constexpr uint8_t STATUS_BLACK_CHECKMATE            = 2U;
static constexpr uint8_t STATUS_STALEMATE                  = 3U;
static constexpr uint8_t STATUS_DRAW_FIFTY_MOVE            = 4U;
static constexpr uint8_t STATUS_DRAW_INSUFFICIENT_MATERIAL = 5U;
static constexpr uint8_t STATUS_DRAW_MAX_PLIES             = 6U;
static constexpr uint8_t STATUS_RESIGNED                   = 7U;
static constexpr uint8_t STATUS_EXPIRED_REFUNDED           = 8U;

static constexpr char CHESS_SPIN_DOMAIN_TAG[] = "SP8DE_CHESS_SPIN_V1"; // 19 bytes
static constexpr char CHESS_BET_DOMAIN_TAG[]  = "SP8DE_CHESS_BET_V1";  // 18 bytes

static_assert(sizeof(CHESS_SPIN_DOMAIN_TAG) - 1U == 19U, "SP8DE_CHESS_SPIN_V1 tag must be 19 bytes");
static_assert(sizeof(CHESS_BET_DOMAIN_TAG) - 1U == 18U, "SP8DE_CHESS_BET_V1 tag must be 18 bytes");

static constexpr std::array<int8_t, 64> INITIAL_CHESS_BOARD = {
    -4, -2, -3, -5, -6, -3, -2, -4,
    -1, -1, -1, -1, -1, -1, -1, -1,
     0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,
     0,  0,  0,  0,  0,  0,  0,  0,
     1,  1,  1,  1,  1,  1,  1,  1,
     4,  2,  3,  5,  6,  3,  2,  4
};

struct chess_legal_move {
    uint8_t from_sq    = 0U;
    uint8_t to_sq      = 0U;
    uint8_t piece_type = 0U; // 1=P, 2=N, 3=B, 4=R, 5=Q, 6=K
    int8_t  captured   = 0;
    uint8_t promotion  = 0U; // 0 or 2..5
    bool    is_ep      = false;
    uint8_t castling   = 0U; // 0=none, 1=K, 2=Q
};

struct chess_zero_bias_sample {
    uint32_t           index        = 0U;
    uint32_t           raw_u32      = 0U;
    uint32_t           rehash_count = 0U;
    eosio::checksum256 digest       = {};
};

struct chess_spin_outcome {
    eosio::checksum256            board_hash_32b   = {};
    eosio::checksum256            spin_seed_32b    = {};
    uint8_t                       forced_piece     = 0U;
    uint8_t                       step_mode        = STEP_MODE_PRECISION;
    uint32_t                      piece_raw_u32    = 0U;
    uint32_t                      piece_rehashes   = 0U;
    eosio::checksum256            piece_digest     = {};
    std::vector<uint16_t>         allowed_move_ids = {}; // packed `(from_sq << 8) | to_sq`
};

inline constexpr uint8_t abs_piece_code(int8_t p) noexcept {
    return p < 0 ? static_cast<uint8_t>(-p) : static_cast<uint8_t>(p);
}

inline constexpr uint16_t pack_move_squares(uint8_t from_sq, uint8_t to_sq) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(from_sq) << 8U) | static_cast<uint16_t>(to_sq));
}

// Signed `@spade.play` payload hash (`60B` preimage):
//   SHA256("SP8DE_CHESS_BET_V1"(18B) || uint8(game_mode) || uint8(bet_side) ||
//          LE64(uint64_t(wager_spx)) || shares_commit_32b)
inline eosio::checksum256 compute_chess_start_payload_hash_v1(
    uint8_t                   game_mode,
    uint8_t                   bet_side,
    int64_t                   wager_spx,
    const eosio::checksum256& shares_commit = eosio::checksum256{}
) {
    uint8_t buf[18U + 1U + 1U + 8U + 32U] = {0U};
    static_assert(sizeof(buf) == 60U, "SP8DE_CHESS_BET_V1 preimage must be exact 60 bytes");
    std::memcpy(buf + 0U, CHESS_BET_DOMAIN_TAG, 18U);
    buf[18U] = game_mode;
    buf[19U] = bet_side;
    sp8de_game_sdk::write_le64_sdk(buf + 20U, static_cast<uint64_t>(wager_spx));
    const auto sc = shares_commit.extract_as_byte_array();
    std::memcpy(buf + 28U, sc.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline int64_t compute_chess_worst_case_liability(
    uint8_t game_mode,
    uint8_t bet_side,
    int64_t wager_spx,
    int64_t rake_spx
) {
    eosio::check(wager_spx > 0LL && rake_spx >= 0LL, "invalid chess liability inputs");
    const int64_t max_bps = (game_mode == CHESS_MODE_AI_VS_AI && bet_side == CHESS_BET_DRAW)
        ? CHESS_AI_DRAW_PAYOUT_BPS
        : CHESS_MAX_PAYOUT_BPS;
    const __int128 max_gross_128 =
        (static_cast<__int128>(wager_spx) * static_cast<__int128>(max_bps)) / static_cast<__int128>(CHESS_BPS_DENOM);
    const __int128 outflow_128 = max_gross_128 + static_cast<__int128>(rake_spx);
    const __int128 net_128 = (outflow_128 > static_cast<__int128>(wager_spx))
        ? (outflow_128 - static_cast<__int128>(wager_spx))
        : static_cast<__int128>(0);
    eosio::check(
        net_128 >= 0 && net_128 <= static_cast<__int128>(sp8de_game_sdk::SDK_MAX_I64),
        "chess worst-case liability overflow"
    );
    return static_cast<int64_t>(net_128);
}

// Exact `69B` board hash matching TypeScript, Kotlin, and Python:
//   SHA256(board_64b || uint8(turn_white ? 1 : 0) || uint8(castling_mask) || uint8(ep_square) || LE16(halfmove_clock))
inline eosio::checksum256 compute_chess_board_hash_v1(
    const std::vector<int8_t>& board,
    bool                       turn_white,
    uint8_t                    castling_mask,
    uint8_t                    ep_square,
    uint16_t                   halfmove_clock
) {
    eosio::check(board.size() == CHESS_BOARD_SQUARES, "chess board vector must contain 64 squares");
    uint8_t buf[64U + 1U + 1U + 1U + 2U] = {0U};
    static_assert(sizeof(buf) == 69U, "chess board hash preimage must be exact 69 bytes");
    for (size_t i = 0U; i < 64U; ++i) {
        buf[i] = static_cast<uint8_t>(board[i]);
    }
    buf[64U] = turn_white ? 1U : 0U;
    buf[65U] = castling_mask;
    buf[66U] = ep_square;
    sp8de_game_sdk::write_le16_sdk(buf + 67U, halfmove_clock);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Exact `96B` `SP8DE_CHESS_SPIN_V1` seed preimage:
//   SHA256("SP8DE_CHESS_SPIN_V1"(19B) || LE64(match_id) || LE32(ply) || uint8(pool_mode) || board_hash_32b || n_pool_32b)
inline eosio::checksum256 compute_chess_spin_seed_v1(
    uint64_t                  match_id,
    uint32_t                  ply,
    uint8_t                   pool_mode,
    const eosio::checksum256& board_hash_32b,
    const eosio::checksum256& n_pool_32b
) {
    uint8_t buf[19U + 8U + 4U + 1U + 32U + 32U] = {0U};
    static_assert(sizeof(buf) == 96U, "SP8DE_CHESS_SPIN_V1 seed preimage must be exact 96 bytes");
    std::memcpy(buf + 0U, CHESS_SPIN_DOMAIN_TAG, 19U);
    sp8de_game_sdk::write_le64_sdk(buf + 19U, match_id);
    sp8de_game_sdk::write_le32_sdk(buf + 27U, ply);
    buf[31U] = pool_mode;
    const auto bh = board_hash_32b.extract_as_byte_array();
    std::memcpy(buf + 32U, bh.data(), 32U);
    const auto np = n_pool_32b.extract_as_byte_array();
    std::memcpy(buf + 64U, np.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Exact `37B` sub-tagged zero-bias rejection sampler (`SHA256(seed_32b || sub_tag_u8 || rehash_le32)`):
inline chess_zero_bias_sample sample_chess_zero_bias_v1(
    const eosio::checksum256& seed_32b,
    uint8_t                   sub_tag,
    uint32_t                  modulus_m
) {
    eosio::check(modulus_m > 0U, "chess spin modulus must be positive");
    const uint64_t cutoff_lm = sp8de_game_sdk::exact_u32_reject_limit(modulus_m);
    const auto sb = seed_32b.extract_as_byte_array();
    for (uint32_t rehash = 0U; rehash < sp8de_game_sdk::MAX_REJECTION_REHASH_ATTEMPTS; ++rehash) {
        uint8_t buf[32U + 1U + 4U] = {0U};
        std::memcpy(buf + 0U, sb.data(), 32U);
        buf[32U] = sub_tag;
        sp8de_game_sdk::write_le32_sdk(buf + 33U, rehash);
        const auto digest = eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
        const auto db = digest.extract_as_byte_array();
        for (size_t w = 0U; w < 8U; ++w) {
            const uint32_t cand = sp8de_game_sdk::read_le32_sdk(db.data() + (w * 4U));
            if (static_cast<uint64_t>(cand) < cutoff_lm) {
                return chess_zero_bias_sample{cand % modulus_m, cand, rehash, digest};
            }
        }
    }
    eosio::check(false, "chess zero-bias sampler exceeded MAX_REJECTION_REHASH_ATTEMPTS");
    return chess_zero_bias_sample{};
}

bool is_square_attacked_by(const std::vector<int8_t>& board, uint8_t sq, bool by_white);
bool is_king_in_check(const std::vector<int8_t>& board, bool white_king);
std::vector<chess_legal_move> generate_legal_chess_moves(
    const std::vector<int8_t>& board,
    bool                       turn_white,
    uint8_t                    castling_mask,
    uint8_t                    ep_square
);
bool is_insufficient_chess_material(const std::vector<int8_t>& board);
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
);

struct [[eosio::table("config")]] chess_config {
    eosio::name        admin_account      = "spade.admin"_n;
    eosio::name        spx_token_contract = "eosio.token"_n;
    eosio::name        qrandom_contract   = "qrandom.para"_n;
    eosio::name        treasury_account   = "spade.treas"_n;
    uint64_t           next_table_id      = 1ULL;
    uint64_t           next_match_id      = 1ULL;
    uint64_t           next_move_log_id   = 1ULL;
    uint64_t           next_session_id    = 1ULL;
    int64_t            accrued_rake_spx   = 0LL;
    bool               paused             = false;
    eosio::checksum256 chain_id           = {};

    EOSLIB_SERIALIZE(chess_config,
        (admin_account)(spx_token_contract)(qrandom_contract)(treasury_account)
        (next_table_id)(next_match_id)(next_move_log_id)(next_session_id)(accrued_rake_spx)(paused)(chain_id))
};
using chess_config_singleton = eosio::singleton<"config"_n, chess_config>;

struct [[eosio::table("balances")]] player_balance_row {
    eosio::name player      = {};
    int64_t     balance_spx = 0LL;

    uint64_t primary_key() const { return player.value; }

    EOSLIB_SERIALIZE(player_balance_row, (player)(balance_spx))
};
using balances_table = eosio::multi_index<"balances"_n, player_balance_row>;

using sessions_table = eosio::multi_index<"sessions"_n, sp8de_game_sdk::arcade_session_row,
    eosio::indexed_by<"byplayertbl"_n, eosio::const_mem_fun<sp8de_game_sdk::arcade_session_row, __uint128_t, &sp8de_game_sdk::arcade_session_row::by_player_table>>,
    eosio::indexed_by<"bypubkey"_n,    eosio::const_mem_fun<sp8de_game_sdk::arcade_session_row, eosio::checksum256, &sp8de_game_sdk::arcade_session_row::by_pubkey>>
>;

struct [[eosio::table("tables")]] chess_table_row {
    uint64_t                             table_id             = 0ULL;
    eosio::name                          owner                = {};
    int64_t                              min_bet_spx          = sp8de_game_sdk::MIN_ARCADE_STAKE_UNITS;
    int64_t                              max_bet_spx          = 100000000LL;
    uint16_t                             max_exposure_bps     = sp8de_game_sdk::DEFAULT_MAX_EXPOSURE_BPS;
    uint16_t                             rake_bps             = 0U;
    int64_t                              vault_balance_spx    = 0LL;
    int64_t                              locked_liability_spx = 0LL;
    uint64_t                             matches_completed    = 0ULL;
    uint64_t                             spins_completed      = 0ULL;
    int64_t                              cumulative_wager_spx = 0LL;
    int64_t                              cumulative_paid_spx  = 0LL;
    int64_t                              cumulative_rake_spx  = 0LL;
    sp8de_game_sdk::table_entropy_policy entropy_policy       = {};
    bool                                 active               = true;

    uint64_t primary_key() const { return table_id; }
    uint64_t by_owner() const { return owner.value; }

    EOSLIB_SERIALIZE(chess_table_row,
        (table_id)(owner)(min_bet_spx)(max_bet_spx)(max_exposure_bps)(rake_bps)
        (vault_balance_spx)(locked_liability_spx)(matches_completed)(spins_completed)
        (cumulative_wager_spx)(cumulative_paid_spx)(cumulative_rake_spx)
        (entropy_policy)(active))
};
using chess_tables_table = eosio::multi_index<"tables"_n, chess_table_row,
    eosio::indexed_by<"byowner"_n, eosio::const_mem_fun<chess_table_row, uint64_t, &chess_table_row::by_owner>>
>;

struct [[eosio::table("matches")]] chess_match_row {
    uint64_t              match_id             = 0ULL;
    uint64_t              table_id             = 0ULL;
    eosio::name           player               = {};
    uint8_t               game_mode            = CHESS_MODE_HUMAN_VS_AI;
    uint8_t               bet_side             = CHESS_BET_WHITE;
    int64_t               wager_spx            = 0LL;
    int64_t               rake_spx             = 0LL;
    int64_t               worst_case_liability = 0LL;
    std::vector<int8_t>   board                = {};
    bool                  turn_white           = true;
    uint8_t               castling_mask        = 15U;
    uint8_t               ep_square            = 255U;
    uint16_t              halfmove_clock       = 0U;
    uint32_t              ply                  = 0U;
    uint16_t              white_blitz_hits     = 0U;
    uint16_t              black_blitz_hits     = 0U;
    uint8_t               phase                = MATCH_PHASE_AWAITING_SPIN;
    uint8_t               status               = STATUS_IN_PROGRESS;
    uint8_t               forced_piece         = 0U;
    uint8_t               step_mode            = STEP_MODE_PRECISION;
    std::vector<uint16_t> allowed_move_ids     = {};
    eosio::checksum256    last_spin_seed       = {};
    eosio::checksum256    last_proof_digest    = {};
    eosio::time_point_sec spin_committed_at    = {};
    uint64_t              min_pool_id          = 0ULL;
    eosio::checksum256    shares_commit        = {};
    int64_t               gross_payout_spx     = 0LL;

    uint64_t primary_key() const { return match_id; }
    uint64_t by_player() const { return player.value; }
    uint64_t by_table() const { return table_id; }

    EOSLIB_SERIALIZE(chess_match_row,
        (match_id)(table_id)(player)(game_mode)(bet_side)(wager_spx)(rake_spx)(worst_case_liability)
        (board)(turn_white)(castling_mask)(ep_square)(halfmove_clock)(ply)
        (white_blitz_hits)(black_blitz_hits)(phase)(status)(forced_piece)(step_mode)(allowed_move_ids)
        (last_spin_seed)(last_proof_digest)(spin_committed_at)(min_pool_id)(shares_commit)(gross_payout_spx))
};
using chess_matches_table = eosio::multi_index<"matches"_n, chess_match_row,
    eosio::indexed_by<"byplayer"_n, eosio::const_mem_fun<chess_match_row, uint64_t, &chess_match_row::by_player>>,
    eosio::indexed_by<"bytable"_n,  eosio::const_mem_fun<chess_match_row, uint64_t, &chess_match_row::by_table>>
>;

struct [[eosio::table("movelog")]] chess_move_log_row {
    uint64_t              log_id            = 0ULL;
    uint64_t              match_id          = 0ULL;
    uint64_t              table_id          = 0ULL;
    eosio::name           player            = {};
    uint32_t              ply               = 0U;
    uint8_t               forced_piece      = 0U;
    uint8_t               step_mode         = 0U;
    uint8_t               from_sq           = 255U;
    uint8_t               to_sq             = 255U;
    uint8_t               promotion         = 0U;
    uint8_t               status            = STATUS_IN_PROGRESS;
    int64_t               gross_payout_spx  = 0LL;
    eosio::checksum256    spin_seed         = {};
    eosio::checksum256    proof_digest      = {};
    eosio::time_point_sec logged_at         = {};

    uint64_t primary_key() const { return log_id; }
    uint64_t by_match() const { return match_id; }

    EOSLIB_SERIALIZE(chess_move_log_row,
        (log_id)(match_id)(table_id)(player)(ply)(forced_piece)(step_mode)
        (from_sq)(to_sq)(promotion)(status)(gross_payout_spx)(spin_seed)(proof_digest)(logged_at))
};
using chess_move_log_table = eosio::multi_index<"movelog"_n, chess_move_log_row,
    eosio::indexed_by<"bymatch"_n, eosio::const_mem_fun<chess_move_log_row, uint64_t, &chess_move_log_row::by_match>>
>;

struct [[eosio::table("symcfg2")]] sym_cfg2_row {
    bool          migrated_to_spax      = false;
    eosio::symbol active_core_symbol    = SPX_SYMBOL;
    eosio::symbol active_utility_symbol = QRC_SYMBOL;
    bool          auto_refill_enabled   = false;
    uint64_t      min_credit_watermark  = 5ULL;
    int64_t       refill_spax_units     = 100000LL;

    EOSLIB_SERIALIZE(
        sym_cfg2_row,
        (migrated_to_spax)(active_core_symbol)(active_utility_symbol)
        (auto_refill_enabled)(min_credit_watermark)(refill_spax_units)
    )
};
using symcfg2_singleton = eosio::singleton<"symcfg2"_n, sym_cfg2_row>;

struct chess_move_event {
    uint64_t           match_id         = 0ULL;
    uint64_t           table_id         = 0ULL;
    eosio::name        player           = {};
    uint32_t           ply              = 0U;
    uint8_t            phase            = 0U;
    uint8_t            status           = 0U;
    uint8_t            forced_piece     = 0U;
    uint8_t            step_mode        = 0U;
    uint8_t            from_sq          = 255U;
    uint8_t            to_sq            = 255U;
    int64_t            wager_spx        = 0LL;
    int64_t            gross_payout_spx = 0LL;
    eosio::checksum256 spin_seed        = {};
    eosio::checksum256 proof_digest     = {};

    EOSLIB_SERIALIZE(chess_move_event,
        (match_id)(table_id)(player)(ply)(phase)(status)(forced_piece)(step_mode)
        (from_sq)(to_sq)(wager_spx)(gross_payout_spx)(spin_seed)(proof_digest))
};

class [[eosio::contract("sp8de_chess")]] sp8de_chess_contract : public eosio::contract {
public:
    using contract::contract;

    [[eosio::on_notify("*::transfer")]]
    void on_transfer(eosio::name from, eosio::name to, eosio::asset quantity, std::string memo);

    [[eosio::action]]
    void init(
        eosio::name admin_account,
        eosio::name spx_token_contract,
        eosio::name qrandom_contract,
        eosio::name treasury_account
    );

    [[eosio::action]]
    void setchainid(eosio::name admin, eosio::checksum256 chain_id);

    [[eosio::action]]
    void setpause(eosio::name admin, bool paused);

    [[eosio::action]]
    void createtable(
        eosio::name                          owner,
        int64_t                              min_bet_spx,
        int64_t                              max_bet_spx,
        uint16_t                             max_exposure_bps,
        uint16_t                             rake_bps,
        int64_t                              initial_vault_spx,
        sp8de_game_sdk::table_entropy_policy entropy_policy
    );

    [[eosio::action]]
    void pausetable(eosio::name owner, uint64_t table_id, bool active);

    [[eosio::action]]
    void approvedev(
        eosio::name        owner,
        uint64_t           table_id,
        std::string        label,
        bool               is_salted,
        eosio::public_key  pubkey_r1,
        eosio::checksum256 commitment_32b,
        uint8_t            new_min_quorum_k
    );

    [[eosio::action]]
    void revokedev(
        eosio::name owner,
        uint64_t    table_id,
        uint8_t     slot_id,
        uint8_t     new_min_quorum_k
    );

    [[eosio::action]]
    void authsession(
        eosio::name       player,
        uint64_t          table_id,
        eosio::public_key session_pubkey,
        uint32_t          ttl_sec,
        int64_t           max_bet_spx
    );

    [[eosio::action]]
    void revokesess(eosio::name player, uint64_t table_id);

    [[eosio::action]]
    void startchess(
        eosio::name        player,
        uint64_t           table_id,
        uint8_t            game_mode,
        uint8_t            bet_side,
        int64_t            wager_spx,
        eosio::checksum256 shares_commit = eosio::checksum256{}
    );

    [[eosio::action]]
    void startchesss(
        eosio::name        player,
        uint64_t           table_id,
        uint8_t            game_mode,
        uint8_t            bet_side,
        int64_t            wager_spx,
        eosio::checksum256 shares_commit,
        eosio::signature   session_sig_r1
    );

    [[eosio::action]]
    void settlespin(
        eosio::name                         caller,
        uint64_t                            match_id,
        sp8de_game_sdk::entropy_draw_bundle entropy_draw
    );

    [[eosio::action]]
    void playchess(
        eosio::name        player,
        uint64_t           match_id,
        uint8_t            from_sq,
        uint8_t            to_sq,
        uint8_t            promotion,
        eosio::checksum256 shares_commit = eosio::checksum256{}
    );

    [[eosio::action]]
    void resignchess(eosio::name player, uint64_t match_id);

    [[eosio::action]]
    void expirechess(eosio::name caller, uint64_t match_id);

    [[eosio::action]]
    void withdraw(eosio::name player, eosio::asset quantity);

    [[eosio::action]]
    void withdrawlp(eosio::name owner, uint64_t table_id, eosio::asset quantity);

    [[eosio::action]]
    void claimrake(eosio::name admin);

    [[eosio::action]]
    void evchessmove(chess_move_event payload);

    [[eosio::action]]
    void migratesym(eosio::name caller);

    [[eosio::action]]
    void setautorefil(
        eosio::name caller,
        bool        enabled,
        uint64_t    min_watermark,
        int64_t     refill_spax_units
    );

private:
    void require_chess_gameplay_auth(
        eosio::name player,
        uint64_t    table_id,
        int64_t     wager_spx
    );

    void start_chess_match_internal(
        eosio::name             player,
        uint64_t                table_id,
        uint8_t                 game_mode,
        uint8_t                 bet_side,
        int64_t                 wager_spx,
        eosio::checksum256      shares_commit,
        bool                    use_signed_session,
        const eosio::signature& session_sig_r1
    );

    void finalize_chess_match_settlement(
        chess_config&                    cfg,
        chess_config_singleton&          cfg_tbl,
        chess_tables_table&              tbls,
        chess_tables_table::const_iterator t_it,
        chess_matches_table&             matches,
        chess_matches_table::const_iterator m_it,
        uint8_t                          terminal_status,
        uint8_t                          from_sq,
        uint8_t                          to_sq,
        uint8_t                          promotion,
        eosio::time_point_sec            now
    );
};

} // namespace sp8de_chess
