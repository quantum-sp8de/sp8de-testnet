// SPDX-License-Identifier: Apache-2.0
// Quantelope Resource Exchange & Built-In QRC <-> SPAX AMM (`eosio.rex` / `quantelope_rex.wasm`).
// Implements:
//   1. Hybrid REX + 24h PowerUp Instant CPU/NET Resource Rental Market:
//        - SPAX holders stake into REX (`rex_stake` / `buyrex`, 72h maturity) and earn
//          auto-compounding yield from 24h CPU/NET rentals + 20% L1 RAM fee routing (`ramfee_rex_pool`).
//        - Users/dApps rent 24h CPU/NET burst capacity (`powerup`) paying in SPAX OR QRC
//          (QRC automatically swaps via the built-in AMM into SPAX fees for REX stakers).
//        - Delegated resource limits call `eosio::rexrentres` strictly without mutating
//          `eosio::voters` or validator own-bonds.
//        - Permissionless `expireloans` keeper reclaims expired 24h loans & frees liquidity.
//   2. Canonical Built-In `QRC <-> SPAX` Constant-Product AMM & Manipulation-Resistant EMA-TWAP Oracle:
//        - Permanently locks `1,000` dead LP shares to `eosio.null` on `amminit` (zero drain-to-0).
//        - Pre-swap 1-hour integer EMA-TWAP (`twap_qrc_per_spax_e8`) + Uniswap-V2 cumulative Q32 accumulators.
//        - 1-step `swapqrc[:min_out]`, `refillqrc[:beneficiary]` (`SPAX -> AMM -> QRC -> qrandom.para::buycred_auto`),
//          `addammliq`, `remammliq`, and `withdrawesc`.
// Strictly integer arithmetic (__uint128_t); zero floating-point operations; zero token minting.

#pragma once

#include <algorithm>
#include <cstdint>
#include <string>
#include <tuple>
#include <vector>

#include <eosio/asset.hpp>
#include <eosio/eosio.hpp>
#include <eosio/singleton.hpp>
#include <eosio/system.hpp>
#include <eosio/time.hpp>

namespace quantelope_rex {

static constexpr eosio::symbol SPAX_SYMBOL               = eosio::symbol("SPAX", 4);
static constexpr eosio::symbol QRC_SYMBOL                = eosio::symbol("QRC", 4);

static constexpr int64_t  MIN_DEAD_REX_SHARES            = 1000LL;        // Permanently locked to eosio.null
static constexpr int64_t  MIN_DEAD_LP_SHARES             = 1000LL;        // Permanently locked to eosio.null
static constexpr int64_t  DEFAULT_MIN_REX_DEPOSIT_UNITS  = 10000LL;       // 1.0000 SPAX
static constexpr int64_t  MIN_RENTAL_FEE_UNITS           = 100LL;         // 0.0100 SPAX floor per 24h rental
static constexpr uint32_t DEFAULT_RENTAL_PERIOD_SEC      = 86400U;        // 24 hours PowerUp rental window
static constexpr uint32_t MIN_RENTAL_PERIOD_SEC          = 3600U;         // 1 hour floor
static constexpr uint32_t MAX_RENTAL_PERIOD_SEC          = 2592000U;      // 30 days ceiling
static constexpr uint32_t DEFAULT_MATURITY_SEC           = 259200U;       // 72 hours REX unstake maturity
static constexpr uint32_t MAX_MATURITY_SEC               = 2592000U;      // 30 days ceiling
static constexpr uint16_t DEFAULT_CPU_RENTAL_FEE_BPS     = 50U;           // 0.50% / 24h base rate
static constexpr uint16_t DEFAULT_NET_RENTAL_FEE_BPS     = 25U;           // 0.25% / 24h base rate
static constexpr uint16_t MAX_BASE_RENTAL_FEE_BPS        = 2000U;         // 20% base ceiling
static constexpr uint16_t MAX_EFF_RENTAL_FEE_BPS         = 5000U;         // 50% effective ceiling
static constexpr uint16_t DEFAULT_MAX_UTILIZATION_BPS    = 8000U;         // 80% max lent cap (>= 20% instant exit)
static constexpr uint16_t DEFAULT_AMM_FEE_BPS            = 30U;           // 0.30% constant-product swap fee
static constexpr uint16_t MAX_AMM_FEE_BPS                = 1000U;         // 10.00% governance cap
static constexpr uint64_t TWAP_EMA_WINDOW_SEC            = 3600ULL;       // 1-hour integer EMA-TWAP smoothing window
static constexpr uint32_t MAX_EXPIRE_BATCH               = 64U;           // Bounded keeper sweep per tx
static constexpr uint32_t AUTO_EXPIRE_LAZY_LIMIT         = 4U;            // Lazy expiry before powerup/sellrex

struct [[eosio::table("rexconfig")]] rex_config_row {
    eosio::name admin_account         = "spade.admin"_n;
    eosio::name system_contract       = "eosio"_n;
    eosio::name token_contract        = "eosio.token"_n;
    eosio::name qrandom_contract      = "qrandom.para"_n;
    uint32_t    rental_period_sec     = DEFAULT_RENTAL_PERIOD_SEC;
    uint32_t    maturity_sec          = DEFAULT_MATURITY_SEC;
    int64_t     min_rex_deposit_units = DEFAULT_MIN_REX_DEPOSIT_UNITS;
    uint16_t    cpu_rental_fee_bps    = DEFAULT_CPU_RENTAL_FEE_BPS;
    uint16_t    net_rental_fee_bps    = DEFAULT_NET_RENTAL_FEE_BPS;
    uint16_t    max_utilization_bps   = DEFAULT_MAX_UTILIZATION_BPS;
    bool        paused                = false;

    EOSLIB_SERIALIZE(
        rex_config_row,
        (admin_account)(system_contract)(token_contract)(qrandom_contract)
        (rental_period_sec)(maturity_sec)(min_rex_deposit_units)
        (cpu_rental_fee_bps)(net_rental_fee_bps)(max_utilization_bps)(paused)
    )
};
using rexconfig_singleton = eosio::singleton<"rexconfig"_n, rex_config_row>;

struct [[eosio::table("rexpool")]] rex_pool_row {
    int64_t  total_lent_spax      = 0LL;
    int64_t  total_unlent_spax    = 0LL;
    int64_t  total_rent_fees_spax = 0LL;
    int64_t  total_ram_fees_spax  = 0LL;
    int64_t  total_rex_shares     = 0LL;
    uint64_t active_loans_count   = 0ULL;
    uint64_t next_loan_id         = 1ULL;

    EOSLIB_SERIALIZE(
        rex_pool_row,
        (total_lent_spax)(total_unlent_spax)(total_rent_fees_spax)(total_ram_fees_spax)
        (total_rex_shares)(active_loans_count)(next_loan_id)
    )
};
using rexpool_singleton = eosio::singleton<"rexpool"_n, rex_pool_row>;

struct [[eosio::table("rexbal")]] rex_balance_row {
    eosio::name           owner        = {};
    int64_t               rex_shares   = 0LL;
    int64_t               deposit_spax = 0LL;
    eosio::time_point_sec matured_at   = {};

    uint64_t primary_key() const noexcept { return owner.value; }

    EOSLIB_SERIALIZE(rex_balance_row, (owner)(rex_shares)(deposit_spax)(matured_at))
};
using rexbal_table = eosio::multi_index<"rexbal"_n, rex_balance_row>;

struct [[eosio::table("rexloans")]] rex_loan_row {
    uint64_t              loan_id         = 0ULL;
    eosio::name           payer           = {};
    eosio::name           receiver        = {};
    int64_t               cpu_weight_spax = 0LL;
    int64_t               net_weight_spax = 0LL;
    int64_t               fee_paid_spax   = 0LL;
    eosio::time_point_sec created_at      = {};
    eosio::time_point_sec expires_at      = {};

    uint64_t primary_key() const noexcept { return loan_id; }
    uint64_t by_expires() const noexcept { return static_cast<uint64_t>(expires_at.sec_since_epoch()); }

    EOSLIB_SERIALIZE(
        rex_loan_row,
        (loan_id)(payer)(receiver)(cpu_weight_spax)(net_weight_spax)(fee_paid_spax)(created_at)(expires_at)
    )
};
using rexloans_table = eosio::multi_index<
    "rexloans"_n,
    rex_loan_row,
    eosio::indexed_by<"byexpires"_n, eosio::const_mem_fun<rex_loan_row, uint64_t, &rex_loan_row::by_expires>>
>;

// Exact 9-field wire parity with `qrandom.para::ammstate` so cross-contract readers
// (`qrandom.para` TWAP utility pricing, Explorer, Paradice Web) deserialize identically.
struct [[eosio::table("ammstate")]] amm_state_row {
    bool                  initialized          = false;
    int64_t               qrc_reserve          = 0LL;
    int64_t               spax_reserve         = 0LL;
    int64_t               total_lp_shares      = 0LL;
    uint16_t              fee_bps              = DEFAULT_AMM_FEE_BPS;
    uint64_t              cum_qrc_price_q32    = 0ULL;
    uint64_t              cum_spax_price_q32   = 0ULL;
    eosio::time_point_sec last_twap_ts         = {};
    uint64_t              twap_qrc_per_spax_e8 = 0ULL;

    EOSLIB_SERIALIZE(
        amm_state_row,
        (initialized)(qrc_reserve)(spax_reserve)(total_lp_shares)(fee_bps)
        (cum_qrc_price_q32)(cum_spax_price_q32)(last_twap_ts)(twap_qrc_per_spax_e8)
    )
};
using ammstate_singleton = eosio::singleton<"ammstate"_n, amm_state_row>;

struct [[eosio::table("ammstats")]] amm_stats_row {
    int64_t  volume_qrc_total  = 0LL;
    int64_t  volume_spax_total = 0LL;
    int64_t  fee_qrc_total     = 0LL;
    int64_t  fee_spax_total    = 0LL;
    uint64_t swap_count        = 0ULL;

    EOSLIB_SERIALIZE(
        amm_stats_row,
        (volume_qrc_total)(volume_spax_total)(fee_qrc_total)(fee_spax_total)(swap_count)
    )
};
using ammstats_singleton = eosio::singleton<"ammstats"_n, amm_stats_row>;

struct [[eosio::table("ammlps")]] amm_lp_row {
    eosio::name provider  = {};
    int64_t     lp_shares = 0LL;

    uint64_t primary_key() const noexcept { return provider.value; }

    EOSLIB_SERIALIZE(amm_lp_row, (provider)(lp_shares))
};
using ammlps_table = eosio::multi_index<"ammlps"_n, amm_lp_row>;

struct [[eosio::table("ammescrow")]] amm_escrow_row {
    eosio::name owner      = {};
    int64_t     qrc_units  = 0LL;
    int64_t     spax_units = 0LL;

    uint64_t primary_key() const noexcept { return owner.value; }

    EOSLIB_SERIALIZE(amm_escrow_row, (owner)(qrc_units)(spax_units))
};
using ammescrow_table = eosio::multi_index<"ammescrow"_n, amm_escrow_row>;

class [[eosio::contract("quantelope_rex")]] quantelope_rex_contract : public eosio::contract {
public:
    using contract::contract;

    // ------------------------------------------------------------------------
    // Governance & Admin Actions
    // ------------------------------------------------------------------------
    [[eosio::action]]
    void initrex(
        eosio::name admin_account,
        eosio::name system_contract,
        eosio::name token_contract,
        eosio::name qrandom_contract
    );

    [[eosio::action]]
    void setrexcfg(
        eosio::name caller,
        uint32_t    rental_period_sec,
        uint32_t    maturity_sec,
        int64_t     min_rex_deposit_units,
        uint16_t    cpu_rental_fee_bps,
        uint16_t    net_rental_fee_bps,
        uint16_t    max_utilization_bps
    );

    [[eosio::action]]
    void setrexpause(eosio::name caller, bool paused);

    // ------------------------------------------------------------------------
    // REX Resource Exchange & 24h PowerUp CPU/NET Rental Actions
    // ------------------------------------------------------------------------
    [[eosio::action]]
    void buyrex(eosio::name owner, eosio::asset amount_spax);

    [[eosio::action]]
    void sellrex(eosio::name owner, int64_t rex_shares);

    [[eosio::action]]
    void withdrawrex(eosio::name owner, eosio::asset amount_spax);

    [[eosio::action]]
    void powerup(
        eosio::name  payer,
        eosio::name  receiver,
        int64_t      cpu_weight_spax,
        int64_t      net_weight_spax,
        eosio::asset max_fee_spax
    );

    [[eosio::action]]
    void expireloans(eosio::name caller, uint32_t max_count);

    // ------------------------------------------------------------------------
    // Canonical Built-In QRC <-> SPAX Constant-Product AMM Actions
    // ------------------------------------------------------------------------
    [[eosio::action]]
    void amminit(
        eosio::name  caller,
        eosio::asset init_qrc,
        eosio::asset init_spax,
        uint16_t     fee_bps
    );

    [[eosio::action]]
    void swapqrc(
        eosio::name  trader,
        eosio::asset quantity_in,
        eosio::asset min_out
    );

    [[eosio::action]]
    void addammliq(
        eosio::name  provider,
        eosio::asset max_qrc,
        eosio::asset max_spax
    );

    [[eosio::action]]
    void remammliq(eosio::name provider, int64_t lp_shares);

    [[eosio::action]]
    void withdrawesc(eosio::name owner, eosio::asset quantity);

    // ------------------------------------------------------------------------
    // Token Transfer Notification Dispatcher (`eosio.token::transfer`)
    // ------------------------------------------------------------------------
    [[eosio::on_notify("eosio.token::transfer")]]
    void on_transfer(
        eosio::name  from,
        eosio::name  to,
        eosio::asset quantity,
        std::string  memo
    );

private:
    static eosio::time_point_sec now_sec() noexcept {
        return eosio::time_point_sec(
            static_cast<uint32_t>(eosio::current_time_point().sec_since_epoch())
        );
    }

    static uint64_t isqrt_u128(__uint128_t x) noexcept;
    static void update_amm_twap(amm_state_row& amm, eosio::time_point_sec now) noexcept;
    static int64_t compute_rental_fee_spax(
        const rex_config_row& cfg,
        const rex_pool_row&   pool,
        int64_t               cpu_weight_spax,
        int64_t               net_weight_spax
    );

    void stake_rex_internal(
        const rex_config_row& cfg,
        eosio::name           beneficiary,
        int64_t               amount_spax_units,
        eosio::name           ram_payer
    );

    uint32_t expire_overdue_loans_internal(
        const rex_config_row& cfg,
        rex_pool_row&         pool,
        uint32_t              max_count
    );

    void open_powerup_loan_internal(
        const rex_config_row& cfg,
        rex_pool_row&         pool,
        eosio::name           payer,
        eosio::name           receiver,
        int64_t               cpu_weight_spax,
        int64_t               net_weight_spax,
        int64_t               fee_spax,
        eosio::name           ram_payer
    );

    eosio::asset execute_amm_swap_internal(
        amm_state_row&        amm,
        amm_stats_row&        stats,
        const eosio::asset&   qty_in,
        int64_t               min_out_units,
        eosio::time_point_sec now
    );
};

} // namespace quantelope_rex
