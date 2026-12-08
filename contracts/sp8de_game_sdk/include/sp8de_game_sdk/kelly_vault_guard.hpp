// SPDX-License-Identifier: Apache-2.0
// SP8DE Reusable Game Backend SDK â€” Quarter-Kelly Vault Solvency & Integer Conservation Guard (`kelly_vault_guard.hpp`).
// Enforces pre-round worst-case liability locks (`max_liability <= (__uint128_t)vault_available * max_exposure_bps / 10000`)
// and exact atomic conservation (`wager_spx == gross_payout_spx + rake_spx + vault_delta_spx`, 0 rounding leaks).
// Strictly integer arithmetic (`int64_t`, `uint64_t`, `__uint128_t`); zero floating-point operations.

#pragma once

#include <cstdint>

#include <eosio/check.hpp>

namespace sp8de_game_sdk {

static constexpr uint16_t BPS_DENOM                  = 10000U;
static constexpr uint16_t DEFAULT_MAX_EXPOSURE_BPS   = 250U;     // 2.50% per-round bankroll exposure default
static constexpr uint16_t MAX_QUARTER_KELLY_BPS      = 2500U;    // 25.00% Quarter-Kelly hard exposure ceiling
static constexpr uint16_t MAX_PROTOCOL_RAKE_BPS      = 500U;     // 5.00% max configurable protocol rake on house tables
using sp8de_u128 = __uint128_t;

static constexpr int64_t  MIN_SPX_STAKE_UNITS        = 1000LL;   // 0.1000 SPX protocol stake floor
static constexpr int64_t  MIN_LP_DEPOSIT_UNITS       = 10000LL;  // 1.0000 SPX LP deposit floor
static constexpr uint32_t MIN_GOV_TIMELOCK_SEC       = 172800U;  // 48h governance timelock floor
static constexpr int64_t  MIN_ARCADE_STAKE_UNITS     = 100LL;    // 0.0100 SPX minimum wager
static constexpr int64_t  MIN_VAULT_SEED_SPX_UNITS   = 100000LL; // 10.0000 SPX minimum table bankroll seed
static constexpr int64_t  SDK_MAX_I64                = 0x7FFFFFFFFFFFFFFFLL;

inline int64_t checked_add_i64(int64_t a, int64_t b, const char* err_msg = "int64 addition overflow") {
    eosio::check(a >= 0LL && b >= 0LL, "negative operand in checked_add_i64");
    const __uint128_t sum = static_cast<__uint128_t>(static_cast<uint64_t>(a)) +
                            static_cast<__uint128_t>(static_cast<uint64_t>(b));
    eosio::check(sum <= static_cast<__uint128_t>(0x7FFFFFFFFFFFFFFFULL), err_msg);
    return static_cast<int64_t>(sum);
}

inline int64_t checked_sub_i64(int64_t a, int64_t b, const char* err_msg = "int64 subtraction underflow") {
    eosio::check(a >= 0LL && b >= 0LL && a >= b, err_msg);
    return a - b;
}

inline int64_t mul_bps_floor(int64_t amount, uint32_t bps) {
    eosio::check(amount >= 0LL, "negative amount in mul_bps_floor");
    const __uint128_t prod = static_cast<__uint128_t>(static_cast<uint64_t>(amount)) *
                             static_cast<__uint128_t>(bps);
    const __uint128_t quot = prod / static_cast<__uint128_t>(BPS_DENOM);
    eosio::check(quot <= static_cast<__uint128_t>(0x7FFFFFFFFFFFFFFFULL), "mul_bps_floor int64 overflow");
    return static_cast<int64_t>(quot);
}

inline int64_t compute_vault_available_spx(int64_t vault_balance_spx, int64_t locked_liability_spx) {
    eosio::check(vault_balance_spx >= 0LL, "vault_balance_spx cannot be negative");
    eosio::check(locked_liability_spx >= 0LL, "locked_liability_spx cannot be negative");
    eosio::check(vault_balance_spx >= locked_liability_spx, "vault_balance_spx below locked_liability_spx");
    return vault_balance_spx - locked_liability_spx;
}

inline int64_t compute_max_kelly_liability_spx(int64_t vault_available, uint16_t max_exposure_bps) {
    eosio::check(vault_available >= 0LL, "vault_available cannot be negative");
    eosio::check(
        max_exposure_bps >= 1U && max_exposure_bps <= MAX_QUARTER_KELLY_BPS,
        "max_exposure_bps must be in 1..2500 (Quarter-Kelly ceiling)"
    );
    const __uint128_t cap =
        (static_cast<__uint128_t>(vault_available) * static_cast<__uint128_t>(max_exposure_bps)) /
        static_cast<__uint128_t>(BPS_DENOM);
    return static_cast<int64_t>(cap);
}

// Pre-round Quarter-Kelly solvency invariant:
//   max_liability <= (__uint128_t)vault_available * max_exposure_bps / 10000
inline void check_quarter_kelly_solvency(
    int64_t  max_liability,
    int64_t  vault_available,
    uint16_t max_exposure_bps
) {
    eosio::check(max_liability >= 0LL, "max_liability cannot be negative");
    eosio::check(vault_available > 0LL, "table LP vault has zero available liquidity");
    eosio::check(
        max_exposure_bps >= 1U && max_exposure_bps <= MAX_QUARTER_KELLY_BPS,
        "max_exposure_bps must be in 1..2500 (Quarter-Kelly ceiling)"
    );
    const __uint128_t max_allowed =
        (static_cast<__uint128_t>(vault_available) * static_cast<__uint128_t>(max_exposure_bps)) /
        static_cast<__uint128_t>(BPS_DENOM);
    eosio::check(
        static_cast<__uint128_t>(max_liability) <= max_allowed,
        "worst-case round liability exceeds Quarter-Kelly vault exposure cap"
    );
    eosio::check(max_liability <= vault_available, "worst-case round liability exceeds vault_available");
}

inline int64_t compute_protocol_rake_spx(int64_t wager_spx, uint16_t rake_bps) {
    eosio::check(wager_spx > 0LL, "wager_spx must be positive");
    eosio::check(rake_bps <= MAX_PROTOCOL_RAKE_BPS, "rake_bps exceeds MAX_PROTOCOL_RAKE_BPS (500 bps)");
    if (rake_bps == 0U) {
        return 0LL;
    }
    const __uint128_t r =
        (static_cast<__uint128_t>(wager_spx) * static_cast<__uint128_t>(rake_bps)) /
        static_cast<__uint128_t>(BPS_DENOM);
    return static_cast<int64_t>(r);
}

// Worst-case net vault outflow if the round resolves to `max_gross_payout_spx`:
//   vault_delta = wager_spx - max_gross_payout_spx - rake_spx
//   worst_case_net_liability = max(0, max_gross_payout_spx + rake_spx - wager_spx)
inline int64_t compute_worst_case_net_liability_i128(
    int64_t  wager_spx,
    __int128 max_gross_payout_128,
    int64_t  rake_spx
) {
    eosio::check(wager_spx > 0LL && max_gross_payout_128 >= 0 && rake_spx >= 0LL, "invalid liability inputs");
    eosio::check(
        max_gross_payout_128 <= static_cast<__int128>(SDK_MAX_I64),
        "max_gross_payout_128 int64 overflow"
    );
    const __int128 outflow = max_gross_payout_128 + static_cast<__int128>(rake_spx);
    if (outflow <= static_cast<__int128>(wager_spx)) {
        return 0LL;
    }
    const __int128 net = outflow - static_cast<__int128>(wager_spx);
    eosio::check(net <= static_cast<__int128>(SDK_MAX_I64), "net liability int64 overflow");
    return static_cast<int64_t>(net);
}

inline int64_t compute_worst_case_net_liability(
    int64_t wager_spx,
    int64_t max_gross_payout_spx,
    int64_t rake_spx
) {
    return compute_worst_case_net_liability_i128(
        wager_spx, static_cast<__int128>(max_gross_payout_spx), rake_spx
    );
}

struct round_conservation_settlement {
    int64_t wager_spx        = 0LL;
    int64_t gross_payout_spx = 0LL;
    int64_t rake_spx         = 0LL;
    int64_t vault_delta_spx  = 0LL;
};

// Exact integer conservation settlement:
//   vault_delta_spx = wager_spx - gross_payout_spx - rake_spx
//   Guarantees `wager_spx == gross_payout_spx + rake_spx + vault_delta_spx` (0 rounding leaks)
//   and updates `vault_balance_spx` atomically while verifying `vault_balance_spx >= locked_after`.
inline round_conservation_settlement settle_round_conservation(
    int64_t  wager_spx,
    int64_t  gross_payout_spx,
    int64_t  rake_spx,
    int64_t& vault_balance_spx,
    int64_t  remaining_locked_liability_spx
) {
    eosio::check(wager_spx > 0LL, "wager_spx must be positive");
    eosio::check(gross_payout_spx >= 0LL, "gross_payout_spx cannot be negative");
    eosio::check(rake_spx >= 0LL, "rake_spx cannot be negative");
    eosio::check(remaining_locked_liability_spx >= 0LL, "remaining_locked_liability_spx cannot be negative");

    const __int128 delta128 =
        static_cast<__int128>(wager_spx) -
        static_cast<__int128>(gross_payout_spx) -
        static_cast<__int128>(rake_spx);
    const __int128 next_vault128 = static_cast<__int128>(vault_balance_spx) + delta128;
    eosio::check(
        next_vault128 >= static_cast<__int128>(remaining_locked_liability_spx),
        "vault solvency invariant violated during round settlement"
    );
    eosio::check(
        next_vault128 <= static_cast<__int128>(0x7FFFFFFFFFFFFFFFULL),
        "vault_balance_spx int64 overflow"
    );

    const int64_t vault_delta = static_cast<int64_t>(delta128);
    eosio::check(
        static_cast<__int128>(gross_payout_spx) + static_cast<__int128>(rake_spx) + static_cast<__int128>(vault_delta) ==
            static_cast<__int128>(wager_spx),
        "conservation leak detected: wager_spx != gross_payout_spx + rake_spx + vault_delta_spx"
    );
    vault_balance_spx = static_cast<int64_t>(next_vault128);

    return round_conservation_settlement{
        wager_spx,
        gross_payout_spx,
        rake_spx,
        vault_delta
    };
}

} // namespace sp8de_game_sdk
