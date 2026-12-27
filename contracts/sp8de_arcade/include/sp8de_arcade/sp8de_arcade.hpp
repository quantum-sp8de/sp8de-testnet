// SPDX-License-Identifier: Apache-2.0
// SP8DE Quantum Plinko & Quantum Crash Smart Contract (`spade.arcade`).
//   1. Quantum Plinko (`8`, `12`, `16` rows; `LOW`, `MEDIUM`, `HIGH` risk): 2-step commit-settle
//      (`placeplinko` -> post-bet sequential quantum entropy -> `settleplinko` / `expireplinko`) with
//      exact `9900 bps` binomial multiplier tables and dedicated `next_plinko_log_id` ring buffer.
//   2. Quantum Crash: non-abortable 252-bit prime-order Ristretto255 Feldman `(t, n)` VSS (`GAME-01`),
//      non-overlapping `[open, betting_close_at, flight_end_at, reveal_deadline]` phases (`GAME-03`),
//      elapsed-time cashout curve (`deterministic_elapsed_curve_bps`), slashable `host_bond_spx`,
//      post-cutoff sequential entropy (`QRNG-01`, `QRNG-02`, `GAME-06`), and `crashbets` RAM cleanup (`GAME-07`).
// Strictly integer arithmetic (`int64_t`, `uint64_t`, `__uint128_t`); zero floating-point operations.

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

#if __has_include("../../../paradice/include/paradice/ristretto255_dleq.hpp")
#include "../../../paradice/include/paradice/ristretto255_dleq.hpp"
#elif __has_include("../../paradice/include/paradice/ristretto255_dleq.hpp")
#include "../../paradice/include/paradice/ristretto255_dleq.hpp"
#else
#include <paradice/ristretto255_dleq.hpp>
#endif

namespace external {

struct arcade_token_account_view {
    eosio::asset balance;

    uint64_t primary_key() const { return balance.symbol.code().raw(); }

    EOSLIB_SERIALIZE(arcade_token_account_view, (balance))
};
using arcade_token_accounts_table = eosio::multi_index<"accounts"_n, arcade_token_account_view>;

} // namespace external

namespace sp8de_arcade {

static constexpr eosio::symbol SPX_SYMBOL                         = eosio::symbol("SPX", 4);
static constexpr eosio::symbol SPAX_SYMBOL                        = eosio::symbol("SPAX", 4);
static constexpr eosio::symbol QRC_SYMBOL                         = eosio::symbol("QRC", 4);
static constexpr uint8_t       RISK_LOW                           = 0U;
static constexpr uint8_t       RISK_MEDIUM                        = 1U;
static constexpr uint8_t       RISK_HIGH                          = 2U;

static constexpr uint32_t      CRASH_RTP_BPS                      = 9900U;      // 99.00% RTP (1.00% house edge)
static constexpr uint32_t      CRASH_HOUSE_POINT_BPS              = 10000U;     // 1.00x instant house crash point
static constexpr uint32_t      CRASH_MIN_CASHOUT_BPS              = 10100U;     // 1.01x minimum player cashout target
static constexpr uint32_t      CRASH_MAX_MULT_CEILING_BPS         = 100000000U; // 10,000.00x hard ceiling
static constexpr uint32_t      CRASH_DEFAULT_MAX_BPS              = 10000000U;  // 1,000.00x default max crash multiplier
static constexpr uint32_t      CRASH_EMERGENCY_REFUND_GRACE_SEC   = 300U;       // 300s post-deadline VSS grace before slash/refund
static constexpr uint32_t      PLINKO_SETTLE_TTL_SEC              = 120U;       // 120s 2-step Plinko settle window
static constexpr uint32_t      MAX_ARCADE_LOG_ROWS                = 256U;
static constexpr uint32_t      MAX_BETS_PER_CRASH_ROUND           = 128U;

static constexpr uint8_t       CRASH_STATUS_OPEN                  = 0U;
static constexpr uint8_t       CRASH_STATUS_RESOLVED              = 1U;
static constexpr uint8_t       CRASH_STATUS_EXPIRED               = 2U;

static constexpr char PLINKO_DOMAIN_TAG[]       = "SP8DE_PLINKO_V1";      // 15 bytes
static constexpr char CRASH_VSS_COMMIT_TAG_V2[] = "SP8DE_CRASH_VSS_V2";   // 18 bytes
static constexpr char CRASH_FINAL_SEED_TAG[]    = "SP8DE_CRASH_FINAL_V1"; // 20 bytes

// ============================================================================
// Quantum Plinko Exact 9900-bps Binomial Multiplier Tables (`10000 bps = 1.00x`)
// ============================================================================
static constexpr std::array<uint32_t, 9>  PLINKO_8_LOW_BPS  = {49200U, 21000U, 12000U, 9000U, 6000U, 9000U, 12000U, 21000U, 49200U};
static constexpr std::array<uint32_t, 9>  PLINKO_8_MED_BPS  = {131200U, 30000U, 13000U, 7000U, 4000U, 7000U, 13000U, 30000U, 131200U};
static constexpr std::array<uint32_t, 9>  PLINKO_8_HIGH_BPS = {217200U, 42000U, 15000U, 4000U, 2000U, 4000U, 15000U, 42000U, 217200U};

static constexpr std::array<uint32_t, 13> PLINKO_12_LOW_BPS  = {309200U, 45000U, 19000U, 13000U, 10000U, 9000U, 7000U, 9000U, 10000U, 13000U, 19000U, 45000U, 309200U};
static constexpr std::array<uint32_t, 13> PLINKO_12_MED_BPS  = {760200U, 100000U, 35000U, 18000U, 11000U, 6000U, 4000U, 6000U, 11000U, 18000U, 35000U, 100000U, 760200U};
static constexpr std::array<uint32_t, 13> PLINKO_12_HIGH_BPS = {3562200U, 180000U, 52000U, 18000U, 7000U, 3500U, 2000U, 3500U, 7000U, 18000U, 52000U, 180000U, 3562200U};

static constexpr std::array<uint32_t, 17> PLINKO_16_LOW_BPS  = {5288800U, 120000U, 40000U, 20000U, 14000U, 11500U, 9800U, 8800U, 7200U, 8800U, 9800U, 11500U, 14000U, 20000U, 40000U, 120000U, 5288800U};
static constexpr std::array<uint32_t, 17> PLINKO_16_MED_BPS  = {7998200U, 400000U, 120000U, 50000U, 25000U, 15000U, 10000U, 5000U, 3000U, 5000U, 10000U, 15000U, 25000U, 50000U, 120000U, 400000U, 7998200U};
static constexpr std::array<uint32_t, 17> PLINKO_16_HIGH_BPS = {26949200U, 1200000U, 260000U, 80000U, 30000U, 12000U, 6000U, 3000U, 2000U, 3000U, 6000U, 12000U, 30000U, 80000U, 260000U, 1200000U, 26949200U};

constexpr uint64_t binom_u64(uint32_t n, uint32_t k) noexcept {
    if (k > n) return 0ULL;
    if (k == 0U || k == n) return 1ULL;
    uint64_t res = 1ULL;
    for (uint32_t i = 1U; i <= k; ++i) {
        res = (res * (n - k + i)) / i;
    }
    return res;
}

template <size_t Buckets>
constexpr uint64_t plinko_weighted_bps_sum(const std::array<uint32_t, Buckets>& tbl) noexcept {
    constexpr uint32_t R = static_cast<uint32_t>(Buckets - 1U);
    uint64_t sum = 0ULL;
    for (uint32_t k = 0U; k <= R; ++k) {
        sum += binom_u64(R, k) * static_cast<uint64_t>(tbl[k]);
    }
    return sum;
}

static_assert(plinko_weighted_bps_sum(PLINKO_8_LOW_BPS)   == (1ULL << 8U)  * 9900ULL, "Plinko 8 LOW must equal exact 9900 bps RTP");
static_assert(plinko_weighted_bps_sum(PLINKO_8_MED_BPS)   == (1ULL << 8U)  * 9900ULL, "Plinko 8 MED must equal exact 9900 bps RTP");
static_assert(plinko_weighted_bps_sum(PLINKO_8_HIGH_BPS)  == (1ULL << 8U)  * 9900ULL, "Plinko 8 HIGH must equal exact 9900 bps RTP");
static_assert(plinko_weighted_bps_sum(PLINKO_12_LOW_BPS)  == (1ULL << 12U) * 9900ULL, "Plinko 12 LOW must equal exact 9900 bps RTP");
static_assert(plinko_weighted_bps_sum(PLINKO_12_MED_BPS)  == (1ULL << 12U) * 9900ULL, "Plinko 12 MED must equal exact 9900 bps RTP");
static_assert(plinko_weighted_bps_sum(PLINKO_12_HIGH_BPS) == (1ULL << 12U) * 9900ULL, "Plinko 12 HIGH must equal exact 9900 bps RTP");
static_assert(plinko_weighted_bps_sum(PLINKO_16_LOW_BPS)  == (1ULL << 16U) * 9900ULL, "Plinko 16 LOW must equal exact 9900 bps RTP");
static_assert(plinko_weighted_bps_sum(PLINKO_16_MED_BPS)  == (1ULL << 16U) * 9900ULL, "Plinko 16 MED must equal exact 9900 bps RTP");
static_assert(plinko_weighted_bps_sum(PLINKO_16_HIGH_BPS) == (1ULL << 16U) * 9900ULL, "Plinko 16 HIGH must equal exact 9900 bps RTP");

inline uint32_t lookup_plinko_multiplier_bps(uint8_t rows, uint8_t risk_level, uint8_t bucket) {
    eosio::check(bucket <= rows, "plinko bucket out of bounds");
    eosio::check(risk_level <= RISK_HIGH, "plinko risk_level must be 0 (LOW), 1 (MEDIUM), or 2 (HIGH)");
    if (rows == 8U) {
        if (risk_level == RISK_LOW)    return PLINKO_8_LOW_BPS[bucket];
        if (risk_level == RISK_MEDIUM) return PLINKO_8_MED_BPS[bucket];
        return PLINKO_8_HIGH_BPS[bucket];
    }
    if (rows == 12U) {
        if (risk_level == RISK_LOW)    return PLINKO_12_LOW_BPS[bucket];
        if (risk_level == RISK_MEDIUM) return PLINKO_12_MED_BPS[bucket];
        return PLINKO_12_HIGH_BPS[bucket];
    }
    if (rows == 16U) {
        if (risk_level == RISK_LOW)    return PLINKO_16_LOW_BPS[bucket];
        if (risk_level == RISK_MEDIUM) return PLINKO_16_MED_BPS[bucket];
        return PLINKO_16_HIGH_BPS[bucket];
    }
    eosio::check(false, "plinko rows must be 8, 12, or 16");
    return 0U;
}

inline uint8_t compute_plinko_bucket_from_bits16(uint16_t photonic_bits16, uint8_t rows) {
    eosio::check(rows == 8U || rows == 12U || rows == 16U, "plinko rows must be 8, 12, or 16");
    const uint32_t mask = (rows == 16U) ? 0xFFFFU : ((1U << rows) - 1U);
    uint32_t v = static_cast<uint32_t>(photonic_bits16) & mask;
    uint8_t right_steps = 0U;
    while (v != 0U) {
        v &= (v - 1U);
        ++right_steps;
    }
    return right_steps;
}

// ============================================================================
// Pure-Integer `__uint128_t` Quantum Crash Inverse CDF & Elapsed Flight Curve
// ============================================================================
inline uint32_t derive_crash_multiplier_bps(
    const eosio::checksum256& seed_final_32b,
    uint32_t                  max_crash_mult_bps
) {
    eosio::check(max_crash_mult_bps >= CRASH_MIN_CASHOUT_BPS, "max_crash_mult_bps must be >= 10100");
    const auto bytes = seed_final_32b.extract_as_byte_array();
    const uint64_t u64_raw = sp8de_game_sdk::read_le64_sdk(bytes.data());
    static constexpr uint64_t R_52 = (1ULL << 52U);
    const uint64_t h52 = u64_raw >> 12U;
    const uint64_t denom = R_52 - h52;

    const __uint128_t numer = static_cast<__uint128_t>(CRASH_RTP_BPS) * static_cast<__uint128_t>(R_52);
    const __uint128_t raw_bps = numer / static_cast<__uint128_t>(denom);

    if (raw_bps < static_cast<__uint128_t>(CRASH_MIN_CASHOUT_BPS)) {
        return CRASH_HOUSE_POINT_BPS;
    }
    if (raw_bps > static_cast<__uint128_t>(max_crash_mult_bps)) {
        return max_crash_mult_bps;
    }
    return static_cast<uint32_t>(raw_bps);
}

// Deterministic pure-integer flight curve bounding live `cashout_mult_bps` by elapsed seconds since `betting_close_at`
// (`GAME-03` â€” eliminates mempool front-running and arbitrary caller-chosen multiplier claims):
//   curve_bps(dt) = min(100,000,000, 10,500 + 2,500 * dt + 500 * dt^2)
inline constexpr uint32_t deterministic_elapsed_curve_bps(uint32_t elapsed_sec) noexcept {
    const uint64_t dt = (elapsed_sec > 15000U) ? 15000ULL : static_cast<uint64_t>(elapsed_sec);
    const uint64_t val = 10500ULL + (2500ULL * dt) + (500ULL * dt * dt);
    return (val > static_cast<uint64_t>(CRASH_MAX_MULT_CEILING_BPS))
        ? CRASH_MAX_MULT_CEILING_BPS
        : static_cast<uint32_t>(val);
}

struct feldman_share_input {
    uint32_t           x_index     = 0U;
    eosio::checksum256 share_y_32b = {};

    EOSLIB_SERIALIZE(feldman_share_input, (x_index)(share_y_32b))
};

// ============================================================================
// Non-Abortable 252-Bit Prime-Order Ristretto255 Feldman `(t, n)` VSS (`GAME-01`)
// ============================================================================
namespace feldman_vss {

inline eosio::checksum256 derive_scalar_from_tag(const char* tag, size_t tag_len) {
    const auto h64 = paradice::ristretto::sha512_64b(reinterpret_cast<const uint8_t*>(tag), tag_len);
    auto sc = paradice::ristretto::scalar_reduce_64(h64);
    if (paradice::ristretto::is_all_zero_32b(sc.data())) {
        sc[0] = 1U;
    }
    return eosio::checksum256(sc);
}

inline bool is_valid_canonical_scalar(const eosio::checksum256& s, bool allow_zero = false) noexcept {
    const auto arr = s.extract_as_byte_array();
    const std::vector<uint8_t> vec(arr.begin(), arr.end());
    return allow_zero
        ? paradice::ristretto::is_canonical_scalar_32b(vec)
        : paradice::ristretto::is_nonzero_canonical_scalar_32b(vec);
}

// Computes Ristretto255 coefficient commitment `C_j = a_j * G_ristretto` (`32B` canonical point).
inline eosio::checksum256 compute_coeff_commitment(const eosio::checksum256& coeff_scalar_le) {
    eosio::check(
        is_valid_canonical_scalar(coeff_scalar_le, false),
        "Feldman VSS polynomial coefficient must be canonical non-zero Ristretto255 scalar < L"
    );
    const auto sc = coeff_scalar_le.extract_as_byte_array();
    const auto pt = paradice::ristretto::scalarmult_base_bytes(sc.data());
    const eosio::checksum256 out(pt);
    eosio::check(
        paradice::ristretto::ristretto255_is_canonical_non_identity(out),
        "Feldman VSS coefficient commitment resolved to non-canonical or identity point"
    );
    return out;
}

// Evaluates Shamir polynomial `f(x) = sum_{j=0..t-1} a_j * x^j mod L_ristretto` at `x_index >= 1`.
inline eosio::checksum256 evaluate_shamir_share(
    uint32_t                               x_index,
    const std::vector<eosio::checksum256>& coeffs_le
) {
    eosio::check(x_index >= 1U && coeffs_le.size() >= 2U, "Shamir VSS requires x_index >= 1 and degree >= 1 (t >= 2)");
    paradice::ristretto::bytes32 y_acc  = {0U};
    paradice::ristretto::bytes32 x_pow  = paradice::ristretto::u64_to_scalar_le(1ULL);
    const paradice::ristretto::bytes32 x_sc = paradice::ristretto::u64_to_scalar_le(static_cast<uint64_t>(x_index));

    for (size_t j = 0U; j < coeffs_le.size(); ++j) {
        eosio::check(
            is_valid_canonical_scalar(coeffs_le[j], (j > 0U && j + 1U < coeffs_le.size())),
            "non-canonical or zero leading/secret scalar in Shamir polynomial"
        );
        const auto aj = coeffs_le[j].extract_as_byte_array();
        const auto term = paradice::ristretto::sc_mul_mod_l(aj, x_pow);
        y_acc = paradice::ristretto::sc_add_mod_l(y_acc, term);
        x_pow = paradice::ristretto::sc_mul_mod_l(x_pow, x_sc);
    }
    return eosio::checksum256(y_acc);
}

inline bool verify_feldman_share(
    uint32_t                               x_index,
    const eosio::checksum256&              share_y_32b,
    const std::vector<eosio::checksum256>& vss_commitments
) {
    if (x_index == 0U || vss_commitments.size() < 2U) {
        return false;
    }
    if (!paradice::ristretto::ristretto255_is_canonical_non_identity(vss_commitments[0U]) ||
        !paradice::ristretto::ristretto255_is_canonical_non_identity(vss_commitments.back())) {
        return false;
    }
    const auto yb = share_y_32b.extract_as_byte_array();
    const std::vector<uint8_t> y_vec(yb.begin(), yb.end());
    return paradice::ristretto::verify_feldman_vss_share(static_cast<uint64_t>(x_index), y_vec, vss_commitments);
}

inline eosio::checksum256 reconstruct_secret_ristretto(
    uint8_t                                 threshold_t,
    const std::vector<eosio::checksum256>&  vss_commitments,
    const std::vector<feldman_share_input>& shares
) {
    eosio::check(threshold_t >= 2U && vss_commitments.size() == threshold_t, "invalid threshold_t vs vss_commitments");
    eosio::check(
        paradice::ristretto::ristretto255_is_canonical_non_identity(vss_commitments[0U]) &&
        paradice::ristretto::ristretto255_is_canonical_non_identity(vss_commitments[threshold_t - 1U]),
        "vss_commitments[0] and vss_commitments[t-1] must be canonical non-identity Ristretto255 points"
    );
    eosio::check(shares.size() >= threshold_t, "insufficient Feldman VSS shares for threshold_t");

    std::vector<std::vector<uint8_t>> wire_shares;
    wire_shares.reserve(shares.size());
    for (const auto& sh : shares) {
        std::vector<uint8_t> raw(36U, 0U);
        sp8de_game_sdk::write_le32_sdk(raw.data(), sh.x_index);
        const auto yb = sh.share_y_32b.extract_as_byte_array();
        std::memcpy(raw.data() + 4U, yb.data(), 32U);
        wire_shares.push_back(std::move(raw));
    }

    const std::vector<uint8_t> sec_vec = paradice::ristretto::reconstruct_shamir_vss_seed_32b(
        wire_shares, vss_commitments, threshold_t
    );
    eosio::check(sec_vec.size() == 32U && paradice::ristretto::is_nonzero_canonical_scalar_32b(sec_vec), "invalid recovered Ristretto255 secret");
    std::array<uint8_t, 32> sec_arr{};
    std::memcpy(sec_arr.data(), sec_vec.data(), 32U);
    return eosio::checksum256(sec_arr);
}

} // namespace feldman_vss

// Canonical Crash round commitment (`50B` preimage, `GAME-01`):
//   SHA256("SP8DE_CRASH_VSS_V2" (18B) || C_0_32b (32B))
// Because `C_0 = s * G_ristretto` in a prime-order group, `revealcrash` and `recovcrash` can NEVER disagree!
inline eosio::checksum256 compute_crash_seed_commit_v2(const eosio::checksum256& vss_c0) {
    uint8_t buf[18U + 32U] = {0U};
    static_assert(sizeof(buf) == 50U, "SP8DE_CRASH_VSS_V2 preimage must be exact 50 bytes");
    std::memcpy(buf + 0U, CRASH_VSS_COMMIT_TAG_V2, 18U);
    const auto c0b = vss_c0.extract_as_byte_array();
    std::memcpy(buf + 18U, c0b.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline eosio::checksum256 compute_crash_final_seed(
    uint64_t                  round_id,
    const eosio::checksum256& vss_secret_32b,
    const eosio::checksum256& n_pool_32b
) {
    uint8_t buf[20U + 8U + 32U + 32U] = {0U};
    static_assert(sizeof(buf) == 92U, "SP8DE_CRASH_FINAL_V1 preimage must be 92 bytes");
    std::memcpy(buf + 0U, CRASH_FINAL_SEED_TAG, 20U);
    sp8de_game_sdk::write_le64_sdk(buf + 20U, round_id);
    const auto sb = vss_secret_32b.extract_as_byte_array();
    const auto pb = n_pool_32b.extract_as_byte_array();
    std::memcpy(buf + 28U, sb.data(), 32U);
    std::memcpy(buf + 60U, pb.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// ============================================================================
// Contract State Tables & Events
// ============================================================================
struct [[eosio::table("config")]] arcade_config {
    eosio::name        admin_account      = "spade.admin"_n;
    eosio::name        spx_token_contract = "eosio.token"_n;
    eosio::name        qrandom_contract   = "qrandom.para"_n;
    eosio::name        treasury_account   = "spade.treas"_n;
    uint64_t           next_table_id      = 1ULL;
    uint64_t           next_round_id      = 1ULL;
    uint64_t           next_plinko_log_id = 1ULL;
    uint64_t           next_bet_id        = 1ULL;
    uint64_t           next_session_id    = 1ULL;
    int64_t            accrued_rake_spx   = 0LL;
    bool               paused             = false;
    eosio::checksum256 chain_id           = {};

    EOSLIB_SERIALIZE(arcade_config,
        (admin_account)(spx_token_contract)(qrandom_contract)(treasury_account)
        (next_table_id)(next_round_id)(next_plinko_log_id)(next_bet_id)(next_session_id)
        (accrued_rake_spx)(paused)(chain_id))
};
using arcade_config_singleton = eosio::singleton<"config"_n, arcade_config>;

struct [[eosio::table("balances")]] arcade_balance_row {
    eosio::name player      = {};
    int64_t     balance_spx = 0LL;

    uint64_t primary_key() const { return player.value; }

    EOSLIB_SERIALIZE(arcade_balance_row, (player)(balance_spx))
};
using arcade_balances_table = eosio::multi_index<"balances"_n, arcade_balance_row>;

using sessions_table = eosio::multi_index<"sessions"_n, sp8de_game_sdk::arcade_session_row,
    eosio::indexed_by<"byplayertbl"_n, eosio::const_mem_fun<sp8de_game_sdk::arcade_session_row, __uint128_t, &sp8de_game_sdk::arcade_session_row::by_player_table>>,
    eosio::indexed_by<"bypubkey"_n,    eosio::const_mem_fun<sp8de_game_sdk::arcade_session_row, eosio::checksum256, &sp8de_game_sdk::arcade_session_row::by_pubkey>>
>;

struct [[eosio::table("tables")]] arcade_table_row {
    uint64_t                             table_id             = 0ULL;
    eosio::name                          owner                = {};
    int64_t                              min_bet_spx          = sp8de_game_sdk::MIN_ARCADE_STAKE_UNITS;
    int64_t                              max_bet_spx          = 100000000LL;
    uint32_t                             max_crash_mult_bps   = CRASH_DEFAULT_MAX_BPS;
    uint16_t                             max_exposure_bps     = sp8de_game_sdk::DEFAULT_MAX_EXPOSURE_BPS;
    uint16_t                             rake_bps             = 0U;
    int64_t                              vault_balance_spx    = 0LL;
    int64_t                              locked_liability_spx = 0LL;
    uint64_t                             rounds_completed     = 0ULL;
    int64_t                              cumulative_wager_spx = 0LL;
    int64_t                              cumulative_paid_spx  = 0LL;
    int64_t                              cumulative_rake_spx  = 0LL;
    sp8de_game_sdk::table_entropy_policy entropy_policy       = {};
    bool                                 active               = true;

    uint64_t primary_key() const { return table_id; }
    uint64_t by_owner() const { return owner.value; }

    EOSLIB_SERIALIZE(arcade_table_row,
        (table_id)(owner)(min_bet_spx)(max_bet_spx)(max_crash_mult_bps)(max_exposure_bps)(rake_bps)
        (vault_balance_spx)(locked_liability_spx)(rounds_completed)
        (cumulative_wager_spx)(cumulative_paid_spx)(cumulative_rake_spx)
        (entropy_policy)(active))
};
using arcade_tables_table = eosio::multi_index<"tables"_n, arcade_table_row,
    eosio::indexed_by<"byowner"_n, eosio::const_mem_fun<arcade_table_row, uint64_t, &arcade_table_row::by_owner>>
>;

// 2-step pending Plinko commitment table (`QRNG-01`, `QRNG-02`, `GAME-06`), erased on settle/expire (`0` RAM leak)
struct [[eosio::table("pendplinkos")]] pending_plinko_row {
    uint64_t              round_id             = 0ULL;
    eosio::name           player               = {};
    uint64_t              table_id             = 0ULL;
    uint8_t               rows                 = 16U;
    uint8_t               risk_level           = RISK_MEDIUM;
    int64_t               wager_spx            = 0LL;
    int64_t               rake_spx             = 0LL;
    int64_t               worst_case_liability = 0LL;
    eosio::time_point_sec committed_at         = {};
    uint64_t              min_pool_id          = 0ULL;
    eosio::checksum256    shares_commit        = {};

    uint64_t primary_key() const { return round_id; }
    uint64_t by_table() const { return table_id; }

    EOSLIB_SERIALIZE(pending_plinko_row,
        (round_id)(player)(table_id)(rows)(risk_level)(wager_spx)(rake_spx)
        (worst_case_liability)(committed_at)(min_pool_id)(shares_commit))
};
using pending_plinkos_table = eosio::multi_index<"pendplinkos"_n, pending_plinko_row,
    eosio::indexed_by<"bytable"_n, eosio::const_mem_fun<pending_plinko_row, uint64_t, &pending_plinko_row::by_table>>
>;

struct [[eosio::table("plinkolog")]] plinko_drop_row {
    uint64_t              log_id           = 0ULL;
    uint64_t              round_id         = 0ULL;
    uint64_t              table_id         = 0ULL;
    eosio::name           player           = {};
    uint8_t               rows             = 16U;
    uint8_t               risk_level       = RISK_MEDIUM;
    uint16_t              photonic_bits16  = 0U;
    uint8_t               bucket           = 0U;
    uint32_t              multiplier_bps   = 0U;
    int64_t               wager_spx        = 0LL;
    int64_t               gross_payout_spx = 0LL;
    int64_t               rake_spx         = 0LL;
    int64_t               vault_delta_spx  = 0LL;
    eosio::checksum256    proof_digest     = {};
    eosio::time_point_sec resolved_at      = {};

    uint64_t primary_key() const { return log_id; }

    EOSLIB_SERIALIZE(plinko_drop_row,
        (log_id)(round_id)(table_id)(player)(rows)(risk_level)(photonic_bits16)(bucket)(multiplier_bps)
        (wager_spx)(gross_payout_spx)(rake_spx)(vault_delta_spx)(proof_digest)(resolved_at))
};
using plinko_log_table = eosio::multi_index<"plinkolog"_n, plinko_drop_row>;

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

struct [[eosio::table("crashrounds")]] crash_round_row {
    uint64_t                        round_id             = 0ULL;
    uint64_t                        table_id             = 0ULL;
    eosio::name                     host                 = {};
    eosio::checksum256              seed_commit          = {};
    std::vector<eosio::checksum256> vss_commitments      = {};
    uint8_t                         threshold_t          = 2U;
    int64_t                         host_bond_spx        = 0LL;
    int64_t                         locked_liability_spx = 0LL;
    uint64_t                        min_pool_id          = 0ULL;
    eosio::checksum256              shares_commit        = {};
    uint32_t                        crash_mult_bps       = 0U;
    eosio::checksum256              final_seed           = {};
    eosio::time_point_sec           betting_close_at     = {};
    eosio::time_point_sec           flight_end_at        = {};
    eosio::time_point_sec           reveal_deadline      = {};
    bool                            recovered_via_vss    = false;
    uint8_t                         status               = CRASH_STATUS_OPEN;

    uint64_t primary_key() const { return round_id; }
    uint64_t by_table() const { return table_id; }

    EOSLIB_SERIALIZE(crash_round_row,
        (round_id)(table_id)(host)(seed_commit)(vss_commitments)(threshold_t)
        (host_bond_spx)(locked_liability_spx)(min_pool_id)(shares_commit)
        (crash_mult_bps)(final_seed)(betting_close_at)(flight_end_at)(reveal_deadline)
        (recovered_via_vss)(status))
};
using crash_rounds_table = eosio::multi_index<"crashrounds"_n, crash_round_row,
    eosio::indexed_by<"bytable"_n, eosio::const_mem_fun<crash_round_row, uint64_t, &crash_round_row::by_table>>
>;

struct [[eosio::table("crashbets")]] crash_bet_row {
    uint64_t    bet_id               = 0ULL;
    uint64_t    round_id             = 0ULL;
    uint64_t    table_id             = 0ULL;
    eosio::name player               = {};
    int64_t     wager_spx            = 0LL;
    int64_t     rake_spx             = 0LL;
    uint32_t    target_cashout_bps   = 0U;
    int64_t     locked_liability_spx = 0LL;
    int64_t     gross_payout_spx     = 0LL;
    bool        cashed_out_early     = false;
    bool        settled              = false;

    uint64_t primary_key() const { return bet_id; }
    uint64_t by_round() const { return round_id; }

    EOSLIB_SERIALIZE(crash_bet_row,
        (bet_id)(round_id)(table_id)(player)(wager_spx)(rake_spx)(target_cashout_bps)
        (locked_liability_spx)(gross_payout_spx)(cashed_out_early)(settled))
};
using crash_bets_table = eosio::multi_index<"crashbets"_n, crash_bet_row,
    eosio::indexed_by<"byround"_n, eosio::const_mem_fun<crash_bet_row, uint64_t, &crash_bet_row::by_round>>
>;

struct plinko_drop_event {
    uint64_t           round_id         = 0ULL;
    uint64_t           table_id         = 0ULL;
    eosio::name        player           = {};
    uint8_t            rows             = 16U;
    uint8_t            risk_level       = RISK_MEDIUM;
    uint16_t           photonic_bits16  = 0U;
    uint8_t            bucket           = 0U;
    uint32_t           multiplier_bps   = 0U;
    int64_t            wager_spx        = 0LL;
    int64_t            gross_payout_spx = 0LL;
    int64_t            rake_spx         = 0LL;
    int64_t            vault_delta_spx  = 0LL;
    eosio::checksum256 proof_digest     = {};

    EOSLIB_SERIALIZE(plinko_drop_event,
        (round_id)(table_id)(player)(rows)(risk_level)(photonic_bits16)(bucket)(multiplier_bps)
        (wager_spx)(gross_payout_spx)(rake_spx)(vault_delta_spx)(proof_digest))
};

struct crash_resolve_event {
    uint64_t           round_id          = 0ULL;
    uint64_t           table_id          = 0ULL;
    uint32_t           crash_mult_bps    = 0U;
    int64_t            total_wager_spx   = 0LL;
    int64_t            total_paid_spx    = 0LL;
    int64_t            total_rake_spx    = 0LL;
    int64_t            vault_delta_spx   = 0LL;
    bool               recovered_via_vss = false;
    eosio::checksum256 final_seed        = {};

    EOSLIB_SERIALIZE(crash_resolve_event,
        (round_id)(table_id)(crash_mult_bps)(total_wager_spx)(total_paid_spx)
        (total_rake_spx)(vault_delta_spx)(recovered_via_vss)(final_seed))
};

class [[eosio::contract("sp8de_arcade")]] sp8de_arcade_contract : public eosio::contract {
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
        uint32_t                             max_crash_mult_bps,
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
    void placeplinko(
        eosio::name        player,
        uint64_t           table_id,
        uint8_t            rows,
        uint8_t            risk_level,
        int64_t            wager_spx,
        eosio::checksum256 shares_commit = eosio::checksum256{}
    );

    [[eosio::action]]
    void placeplinkos(
        eosio::name        player,
        uint64_t           table_id,
        uint8_t            rows,
        uint8_t            risk_level,
        int64_t            wager_spx,
        eosio::checksum256 shares_commit,
        eosio::signature   session_sig_r1
    );

    [[eosio::action]]
    void settleplinko(
        eosio::name                         caller,
        uint64_t                            round_id,
        sp8de_game_sdk::entropy_draw_bundle entropy_draw
    );

    [[eosio::action]]
    void expireplinko(eosio::name caller, uint64_t round_id);

    [[eosio::action]]
    void dropplinko(
        eosio::name                         player,
        uint64_t                            table_id,
        uint8_t                             rows,
        uint8_t                             risk_level,
        int64_t                             wager_spx,
        sp8de_game_sdk::entropy_draw_bundle entropy_draw
    );

    [[eosio::action]]
    void openround(
        eosio::name                     host,
        uint64_t                        table_id,
        eosio::checksum256              seed_commit,
        std::vector<eosio::checksum256> vss_commitments,
        uint8_t                         threshold_t,
        uint32_t                        betting_window_sec,
        uint32_t                        flight_window_sec,
        uint32_t                        reveal_window_sec,
        eosio::checksum256              shares_commit = eosio::checksum256{}
    );

    [[eosio::action]]
    void placecrash(
        eosio::name player,
        uint64_t    round_id,
        int64_t     wager_spx,
        uint32_t    target_cashout_bps
    );

    [[eosio::action]]
    void placecrashs(
        eosio::name      player,
        uint64_t         round_id,
        int64_t          wager_spx,
        uint32_t         target_cashout_bps,
        eosio::signature session_sig_r1
    );

    [[eosio::action]]
    void cashout(
        eosio::name player,
        uint64_t    bet_id,
        uint32_t    cashout_mult_bps
    );

    [[eosio::action]]
    void revealcrash(
        eosio::name                         caller,
        uint64_t                            round_id,
        eosio::checksum256                  vss_secret_32b,
        sp8de_game_sdk::entropy_draw_bundle entropy_draw
    );

    [[eosio::action]]
    void recovcrash(
        eosio::name                         caller,
        uint64_t                            round_id,
        std::vector<feldman_share_input>    shares,
        sp8de_game_sdk::entropy_draw_bundle entropy_draw
    );

    [[eosio::action]]
    void expireround(
        eosio::name caller,
        uint64_t    round_id
    );

    [[eosio::action]]
    void quickcrash(
        eosio::name                         player,
        uint64_t                            table_id,
        int64_t                             wager_spx,
        uint32_t                            target_cashout_bps,
        sp8de_game_sdk::entropy_draw_bundle entropy_draw
    );

    [[eosio::action]]
    void withdraw(eosio::name player, eosio::asset quantity);

    [[eosio::action]]
    void withdrawlp(eosio::name owner, uint64_t table_id, eosio::asset quantity);

    [[eosio::action]]
    void claimrake(eosio::name admin);

    [[eosio::action]]
    void syncrake(eosio::name admin);

    [[eosio::action]]
    void evplinko(plinko_drop_event payload);

    [[eosio::action]]
    void evcrash(crash_resolve_event payload);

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
    void require_arcade_gameplay_auth(
        eosio::name player,
        uint64_t    table_id,
        uint32_t    perm_bit,
        int64_t     wager_spx
    );

    void commit_plinko_internal(
        eosio::name             player,
        uint64_t                table_id,
        uint8_t                 rows,
        uint8_t                 risk_level,
        int64_t                 wager_spx,
        eosio::checksum256      shares_commit,
        bool                    use_signed_session,
        const eosio::signature& session_sig_r1
    );

    void place_crash_bet_internal(
        eosio::name             player,
        uint64_t                round_id,
        int64_t                 wager_spx,
        uint32_t                target_cashout_bps,
        bool                    use_signed_session,
        const eosio::signature& session_sig_r1
    );

    void settle_crash_round_internal(
        arcade_config&                             cfg,
        arcade_config_singleton&                   cfg_tbl,
        uint64_t                                   round_id,
        const eosio::checksum256&                  vss_secret_32b,
        const sp8de_game_sdk::entropy_draw_bundle& entropy_draw,
        bool                                       recovered_via_vss
    );
};

} // namespace sp8de_arcade
