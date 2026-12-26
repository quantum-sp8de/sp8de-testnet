// SPDX-License-Identifier: Apache-2.0
// SP8DE Quantum European / French Roulette Smart Contract (`spade.roul`).
// 2-step commit-settle (`placespin` -> post-bet quantum entropy -> `settlespin` / `expirespin`) on a
// single-zero `0..36` wheel (`SHA256("SP8DE_ROULETTE_V1" || round_id || N_win)` with exact zero-bias
// `REJECT_LIMIT_37 = 4,294,967,289` rejection sampling), configurable French La Partage (`50%` stake
// returned on `0` for even-money bets), 4-mode `EntropyPoolMode` policy, and Quarter-Kelly liability lock.
// Strictly integer arithmetic (`int64_t`, `uint64_t`, `__uint128_t`); zero floating-point operations.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <eosio/asset.hpp>
#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/singleton.hpp>
#include <eosio/system.hpp>
#include <eosio/time.hpp>

#include <sp8de_game_sdk/sp8de_game_sdk.hpp>

namespace sp8de_roulette {

static constexpr eosio::symbol SPX_SYMBOL                 = eosio::symbol("SPX", 4);
static constexpr eosio::symbol SPAX_SYMBOL                = eosio::symbol("SPAX", 4);
static constexpr eosio::symbol QRC_SYMBOL                 = eosio::symbol("QRC", 4);
static constexpr uint32_t      ROULETTE_WHEEL_POCKETS     = 37U; // Single-zero European/French 0..36
static constexpr uint64_t      ROULETTE_REJECT_LIMIT_37   = 4294967289ULL; // (1ULL << 32) / 37ULL * 37ULL
static constexpr uint64_t      ROULETTE_VALID_POCKET_MASK = (1ULL << 37U) - 1ULL;
static constexpr size_t        MAX_BETS_PER_SPIN          = 32U;
static constexpr uint32_t      MAX_SPIN_LOG_ROWS          = 256U;
static constexpr uint32_t      ROULETTE_SETTLE_TTL_SEC    = 120U;

static_assert(ROULETTE_REJECT_LIMIT_37 == sp8de_game_sdk::REJECT_LIMIT_37 && (ROULETTE_REJECT_LIMIT_37 % 37ULL) == 0ULL,
    "ROULETTE_REJECT_LIMIT_37 must equal exact 37-pocket zero-bias threshold 4294967289");

static constexpr char ROULETTE_DOMAIN_TAG[] = "SP8DE_ROULETTE_V1"; // 17 bytes

// Canonical Roulette Bet Classes
static constexpr uint8_t BET_STRAIGHT        = 0U; // 1 pocket   -> 35:1 profit (36x gross return)
static constexpr uint8_t BET_SPLIT           = 1U; // 2 pockets  -> 17:1 profit (18x gross return)
static constexpr uint8_t BET_STREET          = 2U; // 3 pockets  -> 11:1 profit (12x gross return)
static constexpr uint8_t BET_CORNER          = 3U; // 4 pockets  ->  8:1 profit ( 9x gross return)
static constexpr uint8_t BET_SIX_LINE        = 4U; // 6 pockets  ->  5:1 profit ( 6x gross return)
static constexpr uint8_t BET_DOZEN_OR_COLUMN = 5U; // 12 pockets ->  2:1 profit ( 3x gross return)
static constexpr uint8_t BET_EVEN_MONEY      = 6U; // 18 pockets ->  1:1 profit ( 2x gross return; half stake on 0 if La Partage)

// Exact 37-bit pocket masks for European/French `0..36` felt validation
static constexpr uint64_t MASK_DOZEN_1 = 0x0000001FFEULL; // pockets 1..12
static constexpr uint64_t MASK_DOZEN_2 = 0x0001FFE000ULL; // pockets 13..24
static constexpr uint64_t MASK_DOZEN_3 = 0x1FFE000000ULL; // pockets 25..36

static constexpr uint64_t MASK_COL_1 =
    (1ULL << 1U)  | (1ULL << 4U)  | (1ULL << 7U)  | (1ULL << 10U) | (1ULL << 13U) | (1ULL << 16U) |
    (1ULL << 19U) | (1ULL << 22U) | (1ULL << 25U) | (1ULL << 28U) | (1ULL << 31U) | (1ULL << 34U);
static constexpr uint64_t MASK_COL_2 =
    (1ULL << 2U)  | (1ULL << 5U)  | (1ULL << 8U)  | (1ULL << 11U) | (1ULL << 14U) | (1ULL << 17U) |
    (1ULL << 20U) | (1ULL << 23U) | (1ULL << 26U) | (1ULL << 29U) | (1ULL << 32U) | (1ULL << 35U);
static constexpr uint64_t MASK_COL_3 =
    (1ULL << 3U)  | (1ULL << 6U)  | (1ULL << 9U)  | (1ULL << 12U) | (1ULL << 15U) | (1ULL << 18U) |
    (1ULL << 21U) | (1ULL << 24U) | (1ULL << 27U) | (1ULL << 30U) | (1ULL << 33U) | (1ULL << 36U);

static constexpr uint64_t MASK_RED =
    (1ULL << 1U)  | (1ULL << 3U)  | (1ULL << 5U)  | (1ULL << 7U)  | (1ULL << 9U)  | (1ULL << 12U) |
    (1ULL << 14U) | (1ULL << 16U) | (1ULL << 18U) | (1ULL << 19U) | (1ULL << 21U) | (1ULL << 23U) |
    (1ULL << 25U) | (1ULL << 27U) | (1ULL << 30U) | (1ULL << 32U) | (1ULL << 34U) | (1ULL << 36U);

static constexpr uint64_t MASK_BLACK =
    (1ULL << 2U)  | (1ULL << 4U)  | (1ULL << 6U)  | (1ULL << 8U)  | (1ULL << 10U) | (1ULL << 11U) |
    (1ULL << 13U) | (1ULL << 15U) | (1ULL << 17U) | (1ULL << 20U) | (1ULL << 22U) | (1ULL << 24U) |
    (1ULL << 26U) | (1ULL << 28U) | (1ULL << 29U) | (1ULL << 31U) | (1ULL << 33U) | (1ULL << 35U);

static constexpr uint64_t MASK_ODD =
    (1ULL << 1U)  | (1ULL << 3U)  | (1ULL << 5U)  | (1ULL << 7U)  | (1ULL << 9U)  | (1ULL << 11U) |
    (1ULL << 13U) | (1ULL << 15U) | (1ULL << 17U) | (1ULL << 19U) | (1ULL << 21U) | (1ULL << 23U) |
    (1ULL << 25U) | (1ULL << 27U) | (1ULL << 29U) | (1ULL << 31U) | (1ULL << 33U) | (1ULL << 35U);

static constexpr uint64_t MASK_EVEN =
    (1ULL << 2U)  | (1ULL << 4U)  | (1ULL << 6U)  | (1ULL << 8U)  | (1ULL << 10U) | (1ULL << 12U) |
    (1ULL << 14U) | (1ULL << 16U) | (1ULL << 18U) | (1ULL << 20U) | (1ULL << 22U) | (1ULL << 24U) |
    (1ULL << 26U) | (1ULL << 28U) | (1ULL << 30U) | (1ULL << 32U) | (1ULL << 34U) | (1ULL << 36U);

static constexpr uint64_t MASK_MANQUE_LOW = 0x000007FFFEULL; // pockets 1..18
static constexpr uint64_t MASK_PASSE_HIGH = 0x1FFFF80000ULL; // pockets 19..36

static_assert((MASK_RED & MASK_BLACK) == 0ULL && (MASK_RED | MASK_BLACK) == 0x1FFFFFFFFEULL,
    "Red and Black masks must partition 1..36 cleanly");
static_assert((MASK_ODD & MASK_EVEN) == 0ULL && (MASK_ODD | MASK_EVEN) == 0x1FFFFFFFFEULL,
    "Odd and Even masks must partition 1..36 cleanly");
static_assert((MASK_MANQUE_LOW & MASK_PASSE_HIGH) == 0ULL && (MASK_MANQUE_LOW | MASK_PASSE_HIGH) == 0x1FFFFFFFFEULL,
    "Manque (1..18) and Passe (19..36) masks must partition 1..36 cleanly");

struct roulette_bet_leg {
    uint8_t  bet_type    = BET_STRAIGHT;
    uint64_t mask_u64    = 0ULL;
    int64_t  stake_units = 0LL;

    EOSLIB_SERIALIZE(roulette_bet_leg, (bet_type)(mask_u64)(stake_units))
};

inline constexpr uint32_t popcount64_roul(uint64_t x) noexcept {
    uint32_t c = 0U;
    while (x != 0ULL) {
        x &= (x - 1ULL);
        ++c;
    }
    return c;
}

inline bool is_valid_roulette_bet_mask(uint8_t bet_type, uint64_t mask) noexcept {
    if (mask == 0ULL || (mask & ~ROULETTE_VALID_POCKET_MASK) != 0ULL) {
        return false;
    }
    const uint32_t cnt = popcount64_roul(mask);
    switch (bet_type) {
        case BET_STRAIGHT:
            return cnt == 1U;

        case BET_SPLIT: {
            if (cnt != 2U) return false;
            uint32_t a = 37U, b = 37U;
            for (uint32_t p = 0U; p < 37U; ++p) {
                if ((mask & (1ULL << p)) != 0ULL) {
                    if (a == 37U) a = p;
                    else b = p;
                }
            }
            if (a == 0U) return (b >= 1U && b <= 3U);
            if (b == a + 1U && (a % 3U) != 0U) return true;
            if (b == a + 3U && b <= 36U) return true;
            return false;
        }

        case BET_STREET: {
            if (cnt != 3U) return false;
            if (mask == ((1ULL << 0U) | (1ULL << 1U) | (1ULL << 2U))) return true;
            if (mask == ((1ULL << 0U) | (1ULL << 2U) | (1ULL << 3U))) return true;
            for (uint32_t r = 0U; r < 12U; ++r) {
                const uint32_t base = 3U * r + 1U;
                const uint64_t row_m = (1ULL << base) | (1ULL << (base + 1U)) | (1ULL << (base + 2U));
                if (mask == row_m) return true;
            }
            return false;
        }

        case BET_CORNER: {
            if (cnt != 4U) return false;
            if (mask == ((1ULL << 0U) | (1ULL << 1U) | (1ULL << 2U) | (1ULL << 3U))) return true;
            for (uint32_t n = 1U; n <= 32U; ++n) {
                if ((n % 3U) == 0U) continue;
                const uint64_t sq = (1ULL << n) | (1ULL << (n + 1U)) | (1ULL << (n + 3U)) | (1ULL << (n + 4U));
                if (mask == sq) return true;
            }
            return false;
        }

        case BET_SIX_LINE: {
            if (cnt != 6U) return false;
            for (uint32_t r = 0U; r <= 10U; ++r) {
                const uint32_t base = 3U * r + 1U;
                uint64_t sl = 0ULL;
                for (uint32_t k = 0U; k < 6U; ++k) {
                    sl |= (1ULL << (base + k));
                }
                if (mask == sl) return true;
            }
            return false;
        }

        case BET_DOZEN_OR_COLUMN:
            return mask == MASK_DOZEN_1 || mask == MASK_DOZEN_2 || mask == MASK_DOZEN_3 ||
                   mask == MASK_COL_1   || mask == MASK_COL_2   || mask == MASK_COL_3;

        case BET_EVEN_MONEY:
            return mask == MASK_RED        || mask == MASK_BLACK ||
                   mask == MASK_ODD        || mask == MASK_EVEN  ||
                   mask == MASK_MANQUE_LOW || mask == MASK_PASSE_HIGH;

        default:
            return false;
    }
}

inline constexpr uint32_t gross_return_multiplier_roul(uint8_t bet_type) noexcept {
    switch (bet_type) {
        case BET_STRAIGHT:        return 36U;
        case BET_SPLIT:           return 18U;
        case BET_STREET:          return 12U;
        case BET_CORNER:          return 9U;
        case BET_SIX_LINE:        return 6U;
        case BET_DOZEN_OR_COLUMN: return 3U;
        case BET_EVEN_MONEY:      return 2U;
        default:                  return 0U;
    }
}

inline __int128 evaluate_roulette_bets_for_pocket_i128(
    const std::vector<roulette_bet_leg>& bets,
    uint8_t                              pocket,
    bool                                 la_partage
) {
    eosio::check(pocket < ROULETTE_WHEEL_POCKETS, "pocket out of range 0..36");
    __int128 total_gross = 0;
    const uint64_t p_bit = (1ULL << pocket);
    for (const auto& leg : bets) {
        eosio::check(leg.stake_units > 0LL, "roulette leg stake_units must be positive");
        if ((leg.mask_u64 & p_bit) != 0ULL) {
            total_gross += static_cast<__int128>(leg.stake_units) *
                           static_cast<__int128>(gross_return_multiplier_roul(leg.bet_type));
        } else if (pocket == 0U && la_partage && leg.bet_type == BET_EVEN_MONEY) {
            total_gross += static_cast<__int128>(leg.stake_units / 2LL);
        }
        eosio::check(
            total_gross >= 0 && total_gross <= static_cast<__int128>(sp8de_game_sdk::SDK_MAX_I64),
            "roulette gross payout overflow"
        );
    }
    return total_gross;
}

inline int64_t evaluate_roulette_bets_for_pocket(
    const std::vector<roulette_bet_leg>& bets,
    uint8_t                              pocket,
    bool                                 la_partage
) {
    const __int128 total_gross = evaluate_roulette_bets_for_pocket_i128(bets, pocket, la_partage);
    eosio::check(
        total_gross >= 0 && total_gross <= static_cast<__int128>(sp8de_game_sdk::SDK_MAX_I64),
        "roulette gross payout overflow"
    );
    return static_cast<int64_t>(total_gross);
}

inline int64_t compute_roulette_worst_case_liability(
    const std::vector<roulette_bet_leg>& bets,
    bool                                 la_partage,
    int64_t                              total_wager_spx,
    int64_t                              rake_spx
) {
    eosio::check(total_wager_spx > 0LL && rake_spx >= 0LL, "invalid roulette liability inputs");
    __int128 max_pocket_liab_128 = 0;
    for (uint8_t p = 0U; p < ROULETTE_WHEEL_POCKETS; ++p) {
        const __int128 gross_p_128 = evaluate_roulette_bets_for_pocket_i128(bets, p, la_partage);
        const __int128 outflow_128 = gross_p_128 + static_cast<__int128>(rake_spx);
        eosio::check(outflow_128 >= 0, "roulette pocket outflow overflow");
        const __int128 net_p_128 = (outflow_128 > static_cast<__int128>(total_wager_spx))
            ? (outflow_128 - static_cast<__int128>(total_wager_spx))
            : static_cast<__int128>(0);
        if (net_p_128 > max_pocket_liab_128) {
            max_pocket_liab_128 = net_p_128;
        }
    }
    eosio::check(
        max_pocket_liab_128 >= 0 && max_pocket_liab_128 <= static_cast<__int128>(sp8de_game_sdk::SDK_MAX_I64),
        "roulette worst-case pocket liability int64 overflow"
    );
    return static_cast<int64_t>(max_pocket_liab_128);
}

struct [[eosio::table("config")]] roulette_config {
    eosio::name        admin_account      = "spade.admin"_n;
    eosio::name        spx_token_contract = "eosio.token"_n;
    eosio::name        qrandom_contract   = "qrandom.para"_n;
    eosio::name        treasury_account   = "spade.treas"_n;
    uint64_t           next_table_id      = 1ULL;
    uint64_t           next_round_id      = 1ULL;
    uint64_t           next_spin_log_id   = 1ULL;
    uint64_t           next_session_id    = 1ULL;
    int64_t            accrued_rake_spx   = 0LL;
    bool               paused             = false;
    eosio::checksum256 chain_id           = {};

    EOSLIB_SERIALIZE(roulette_config,
        (admin_account)(spx_token_contract)(qrandom_contract)(treasury_account)
        (next_table_id)(next_round_id)(next_spin_log_id)(next_session_id)(accrued_rake_spx)(paused)(chain_id))
};
using roulette_config_singleton = eosio::singleton<"config"_n, roulette_config>;

struct [[eosio::table("balances")]] player_balance_row {
    eosio::name player      = {};
    int64_t     balance_spx = 0LL;

    uint64_t primary_key() const { return player.value; }

    EOSLIB_SERIALIZE(player_balance_row, (player)(balance_spx))
};
using balances_table = eosio::multi_index<"balances"_n, player_balance_row>;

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

using sessions_table = eosio::multi_index<"sessions"_n, sp8de_game_sdk::arcade_session_row,
    eosio::indexed_by<"byplayertbl"_n, eosio::const_mem_fun<sp8de_game_sdk::arcade_session_row, __uint128_t, &sp8de_game_sdk::arcade_session_row::by_player_table>>,
    eosio::indexed_by<"bypubkey"_n,    eosio::const_mem_fun<sp8de_game_sdk::arcade_session_row, eosio::checksum256, &sp8de_game_sdk::arcade_session_row::by_pubkey>>
>;

struct [[eosio::table("tables")]] roulette_table_row {
    uint64_t                             table_id             = 0ULL;
    eosio::name                          owner                = {};
    bool                                 la_partage           = true;
    int64_t                              min_bet_spx          = sp8de_game_sdk::MIN_ARCADE_STAKE_UNITS;
    int64_t                              max_bet_spx          = 100000000LL;
    uint16_t                             max_exposure_bps     = sp8de_game_sdk::DEFAULT_MAX_EXPOSURE_BPS;
    uint16_t                             rake_bps             = 0U;
    int64_t                              vault_balance_spx    = 0LL;
    int64_t                              locked_liability_spx = 0LL;
    uint64_t                             spins_completed      = 0ULL;
    int64_t                              cumulative_wager_spx = 0LL;
    int64_t                              cumulative_paid_spx  = 0LL;
    int64_t                              cumulative_rake_spx  = 0LL;
    sp8de_game_sdk::table_entropy_policy entropy_policy       = {};
    bool                                 active               = true;

    uint64_t primary_key() const { return table_id; }
    uint64_t by_owner() const { return owner.value; }

    EOSLIB_SERIALIZE(roulette_table_row,
        (table_id)(owner)(la_partage)(min_bet_spx)(max_bet_spx)(max_exposure_bps)(rake_bps)
        (vault_balance_spx)(locked_liability_spx)(spins_completed)
        (cumulative_wager_spx)(cumulative_paid_spx)(cumulative_rake_spx)
        (entropy_policy)(active))
};
using roulette_tables_table = eosio::multi_index<"tables"_n, roulette_table_row,
    eosio::indexed_by<"byowner"_n, eosio::const_mem_fun<roulette_table_row, uint64_t, &roulette_table_row::by_owner>>
>;

// 2-step pending spin commitment table (`QRNG-01`, `QRNG-02`, `GAME-06`), erased on `settlespin` or `expirespin` (`0` RAM leak)
struct [[eosio::table("pendspins")]] pending_spin_row {
    uint64_t                      round_id             = 0ULL;
    eosio::name                   player               = {};
    uint64_t                      table_id             = 0ULL;
    std::vector<roulette_bet_leg> bets                 = {};
    int64_t                       total_wager_spx      = 0LL;
    int64_t                       rake_spx             = 0LL;
    int64_t                       worst_case_liability = 0LL;
    eosio::time_point_sec         committed_at         = {};
    uint64_t                      min_pool_id          = 0ULL;
    eosio::checksum256            shares_commit        = {};

    uint64_t primary_key() const { return round_id; }
    uint64_t by_table() const { return table_id; }

    EOSLIB_SERIALIZE(pending_spin_row,
        (round_id)(player)(table_id)(bets)(total_wager_spx)(rake_spx)
        (worst_case_liability)(committed_at)(min_pool_id)(shares_commit))
};
using pending_spins_table = eosio::multi_index<"pendspins"_n, pending_spin_row,
    eosio::indexed_by<"bytable"_n, eosio::const_mem_fun<pending_spin_row, uint64_t, &pending_spin_row::by_table>>
>;

struct [[eosio::table("spinlog")]] roulette_spin_row {
    uint64_t              round_id         = 0ULL;
    uint64_t              table_id         = 0ULL;
    eosio::name           player           = {};
    uint8_t               entropy_mode     = 0U;
    uint8_t               winning_pocket   = 0U;
    uint32_t              u32_sample       = 0U;
    uint32_t              reject_attempts  = 0U;
    int64_t               total_wager_spx  = 0LL;
    int64_t               gross_payout_spx = 0LL;
    int64_t               rake_spx         = 0LL;
    int64_t               vault_delta_spx  = 0LL;
    eosio::checksum256    n_win            = {};
    eosio::checksum256    proof_digest     = {};
    eosio::time_point_sec resolved_at      = {};

    uint64_t primary_key() const { return round_id; }
    uint64_t by_table() const { return table_id; }

    EOSLIB_SERIALIZE(roulette_spin_row,
        (round_id)(table_id)(player)(entropy_mode)(winning_pocket)(u32_sample)(reject_attempts)
        (total_wager_spx)(gross_payout_spx)(rake_spx)(vault_delta_spx)(n_win)(proof_digest)(resolved_at))
};
using spin_log_table = eosio::multi_index<"spinlog"_n, roulette_spin_row,
    eosio::indexed_by<"bytable"_n, eosio::const_mem_fun<roulette_spin_row, uint64_t, &roulette_spin_row::by_table>>
>;

struct roulette_spin_event {
    uint64_t           round_id         = 0ULL;
    uint64_t           table_id         = 0ULL;
    eosio::name        player           = {};
    uint8_t            entropy_mode     = 0U;
    bool               la_partage       = true;
    uint8_t            winning_pocket   = 0U;
    uint32_t           u32_sample       = 0U;
    uint32_t           reject_attempts  = 0U;
    int64_t            total_wager_spx  = 0LL;
    int64_t            gross_payout_spx = 0LL;
    int64_t            rake_spx         = 0LL;
    int64_t            vault_delta_spx  = 0LL;
    eosio::checksum256 proof_digest     = {};

    EOSLIB_SERIALIZE(roulette_spin_event,
        (round_id)(table_id)(player)(entropy_mode)(la_partage)(winning_pocket)(u32_sample)
        (reject_attempts)(total_wager_spx)(gross_payout_spx)(rake_spx)(vault_delta_spx)(proof_digest))
};

class [[eosio::contract("sp8de_roulette")]] sp8de_roulette_contract : public eosio::contract {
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
        bool                                 la_partage,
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
    void placespin(
        eosio::name                   player,
        uint64_t                      table_id,
        std::vector<roulette_bet_leg> bets,
        eosio::checksum256            shares_commit = eosio::checksum256{}
    );

    [[eosio::action]]
    void placespins(
        eosio::name                   player,
        uint64_t                      table_id,
        std::vector<roulette_bet_leg> bets,
        eosio::checksum256            shares_commit,
        eosio::signature              session_sig_r1
    );

    [[eosio::action]]
    void settlespin(
        eosio::name                         caller,
        uint64_t                            round_id,
        sp8de_game_sdk::entropy_draw_bundle entropy_draw
    );

    [[eosio::action]]
    void expirespin(eosio::name caller, uint64_t round_id);

    [[eosio::action]]
    void spin(
        eosio::name                         player,
        uint64_t                            table_id,
        std::vector<roulette_bet_leg>       bets,
        sp8de_game_sdk::entropy_draw_bundle entropy_draw
    );

    [[eosio::action]]
    void withdraw(eosio::name player, eosio::asset quantity);

    [[eosio::action]]
    void withdrawlp(eosio::name owner, uint64_t table_id, eosio::asset quantity);

    [[eosio::action]]
    void claimrake(eosio::name admin);

    [[eosio::action]]
    void evroulspin(roulette_spin_event payload);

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
    void require_roulette_gameplay_auth(
        eosio::name player,
        uint64_t    table_id,
        int64_t     wager_spx
    );

    void commit_roulette_spin_internal(
        eosio::name                   player,
        uint64_t                      table_id,
        std::vector<roulette_bet_leg> bets,
        eosio::checksum256            shares_commit,
        bool                          use_signed_session,
        const eosio::signature&       session_sig_r1
    );
};

} // namespace sp8de_roulette
