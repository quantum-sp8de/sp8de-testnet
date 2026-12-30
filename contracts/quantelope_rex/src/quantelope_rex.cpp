// SPDX-License-Identifier: Apache-2.0
// Quantelope Resource Exchange & Built-In QRC <-> SPAX AMM (`eosio.rex` / `quantelope_rex.wasm`).
// Pure __uint128_t integer arithmetic; zero floating-point operations; CEI-ordered mutations.

#include <quantelope_rex/quantelope_rex.hpp>

#include <limits>

namespace quantelope_rex {

namespace {

inline eosio::name effective_ram_payer(eosio::name self, eosio::name requested) noexcept {
#ifdef SP8DE_ACTIVE_WASM32_RAM_SELF_PAYER
    (void)requested;
    return self;
#else
    (void)self;
    return requested;
#endif
}

inline int64_t parse_positive_i64_str(const std::string& s, const char* err_msg) {
    eosio::check(!s.empty() && s.size() <= 19U, err_msg);
    uint64_t acc = 0ULL;
    for (char ch : s) {
        eosio::check(ch >= '0' && ch <= '9', err_msg);
        const uint64_t d = static_cast<uint64_t>(ch - '0');
        eosio::check(acc <= (static_cast<uint64_t>(eosio::asset::max_amount) - d) / 10ULL, err_msg);
        acc = acc * 10ULL + d;
    }
    return static_cast<int64_t>(acc);
}

inline eosio::name parse_account_str(const std::string& s, const char* err_msg) {
    eosio::check(!s.empty() && s.size() <= 12U, err_msg);
    const eosio::name acct(s);
    eosio::check(acct != eosio::name{} && eosio::is_account(acct), err_msg);
    return acct;
}

} // namespace

uint64_t quantelope_rex_contract::isqrt_u128(__uint128_t x) noexcept {
    if (x == 0U) return 0ULL;
    int bits = 0;
    __uint128_t t = x;
    while (t > 0U) {
        t >>= 1U;
        ++bits;
    }
    __uint128_t r    = static_cast<__uint128_t>(1U) << ((bits + 1) / 2);
    __uint128_t prev = 0U;
    while (true) {
        const __uint128_t next = (r + x / r) >> 1U;
        if (next >= r || next == prev) break;
        prev = r;
        r    = next;
    }
    while ((r + 1U) * (r + 1U) <= x) ++r;
    while (r * r > x) --r;
    return static_cast<uint64_t>(r);
}

void quantelope_rex_contract::update_amm_twap(
    amm_state_row&        amm,
    eosio::time_point_sec now
) noexcept {
    if (amm.qrc_reserve <= 0LL || amm.spax_reserve <= 0LL) {
        amm.last_twap_ts = now;
        return;
    }

    const __uint128_t raw_spot_e8 =
        (static_cast<__uint128_t>(amm.qrc_reserve) * 100000000ULL) /
        static_cast<__uint128_t>(amm.spax_reserve);
    const uint64_t spot_e8 = (raw_spot_e8 < static_cast<__uint128_t>(MIN_TWAP_SPOT_E8))
        ? MIN_TWAP_SPOT_E8
        : ((raw_spot_e8 > static_cast<__uint128_t>(MAX_TWAP_SPOT_E8))
            ? MAX_TWAP_SPOT_E8
            : static_cast<uint64_t>(raw_spot_e8));

    if (amm.last_twap_ts.sec_since_epoch() == 0U || amm.twap_qrc_per_spax_e8 == 0ULL) {
        amm.twap_qrc_per_spax_e8 = spot_e8;
        amm.last_twap_ts         = now;
        return;
    }

    if (now.sec_since_epoch() > amm.last_twap_ts.sec_since_epoch()) {
        const uint64_t dt_raw = static_cast<uint64_t>(
            now.sec_since_epoch() - amm.last_twap_ts.sec_since_epoch()
        );
        const uint64_t dt_acc = (dt_raw > 31536000ULL) ? 31536000ULL : dt_raw;
        static constexpr __uint128_t MAX_Q32_RATE = (static_cast<__uint128_t>(1ULL) << 60U);

        // Pre-swap Uniswap-V2 style Q32 cumulative price accumulators with saturating conversion
        // (zero unchecked static_cast<uint64_t> overflow/truncation on extreme ratios or long idle windows).
        __uint128_t spot_qrc_per_spax_q32 =
            (static_cast<__uint128_t>(amm.qrc_reserve) << 32U) /
            static_cast<__uint128_t>(amm.spax_reserve);
        if (spot_qrc_per_spax_q32 > MAX_Q32_RATE) {
            spot_qrc_per_spax_q32 = MAX_Q32_RATE;
        }
        __uint128_t spot_spax_per_qrc_q32 =
            (static_cast<__uint128_t>(amm.spax_reserve) << 32U) /
            static_cast<__uint128_t>(amm.qrc_reserve);
        if (spot_spax_per_qrc_q32 > MAX_Q32_RATE) {
            spot_spax_per_qrc_q32 = MAX_Q32_RATE;
        }
        const __uint128_t prod_qrc  = spot_qrc_per_spax_q32 * static_cast<__uint128_t>(dt_acc);
        const __uint128_t prod_spax = spot_spax_per_qrc_q32 * static_cast<__uint128_t>(dt_acc);
        const uint64_t delta_qrc = (prod_qrc > static_cast<__uint128_t>(UINT64_MAX))
            ? UINT64_MAX
            : static_cast<uint64_t>(prod_qrc);
        const uint64_t delta_spax = (prod_spax > static_cast<__uint128_t>(UINT64_MAX))
            ? UINT64_MAX
            : static_cast<uint64_t>(prod_spax);
        amm.cum_qrc_price_q32 = (delta_qrc > UINT64_MAX - amm.cum_qrc_price_q32)
            ? UINT64_MAX
            : (amm.cum_qrc_price_q32 + delta_qrc);
        amm.cum_spax_price_q32 = (delta_spax > UINT64_MAX - amm.cum_spax_price_q32)
            ? UINT64_MAX
            : (amm.cum_spax_price_q32 + delta_spax);

        // Manipulation-resistant 1-hour integer EMA-TWAP using PRE-SWAP reserves:
        // single-block swaps (dt == 0) move twap_qrc_per_spax_e8 by exactly zero;
        // single post-idle observations cap blend weight at MAX_TWAP_SINGLE_OBS_SEC (900s = 25%)
        // so an attacker cannot wait >=1h idle and snap TWAP 100% to manipulated spot in 1 sample.
        const uint64_t w = (dt_raw >= MAX_TWAP_SINGLE_OBS_SEC) ? MAX_TWAP_SINGLE_OBS_SEC : dt_raw;
        const __uint128_t blended =
            (static_cast<__uint128_t>(amm.twap_qrc_per_spax_e8) * (TWAP_EMA_WINDOW_SEC - w) +
             static_cast<__uint128_t>(spot_e8) * w) /
            TWAP_EMA_WINDOW_SEC;
        const uint64_t clamped_blend = (blended < static_cast<__uint128_t>(MIN_TWAP_SPOT_E8))
            ? MIN_TWAP_SPOT_E8
            : ((blended > static_cast<__uint128_t>(MAX_TWAP_SPOT_E8))
                ? MAX_TWAP_SPOT_E8
                : static_cast<uint64_t>(blended));
        amm.twap_qrc_per_spax_e8 = clamped_blend;
        amm.last_twap_ts         = now;
    }
}

int64_t quantelope_rex_contract::get_contract_token_balance_units(
    eosio::name   token_contract,
    eosio::symbol sym
) const {
    external::token_accounts_view_table accts(token_contract, get_self().value);
    auto it = accts.find(sym.code().raw());
    if (it == accts.end() || it->balance.symbol != sym || it->balance.amount <= 0LL) {
        return 0LL;
    }
    return it->balance.amount;
}

int64_t quantelope_rex_contract::compute_rental_fee_spax(
    const rex_config_row& cfg,
    const rex_pool_row&   pool,
    int64_t               cpu_weight_spax,
    int64_t               net_weight_spax
) {
    eosio::check(cpu_weight_spax >= 0LL && net_weight_spax >= 0LL, "rental weights must be non-negative");
    eosio::check(
        cpu_weight_spax <= eosio::asset::max_amount - net_weight_spax,
        "rental weight overflow"
    );
    const int64_t borrow_weight = cpu_weight_spax + net_weight_spax;
    eosio::check(borrow_weight > 0LL, "must rent positive CPU or NET weight");

    eosio::check(
        pool.total_unlent_spax >= 0LL &&
        pool.total_lent_spax >= 0LL &&
        pool.total_unlent_spax <= eosio::asset::max_amount - pool.total_lent_spax,
        "REX pool accounting invariant violated"
    );
    const int64_t total_pool = pool.total_unlent_spax + pool.total_lent_spax;
    eosio::check(total_pool > 0LL && pool.total_rex_shares > 0LL, "REX pool is empty");
    eosio::check(pool.total_unlent_spax >= borrow_weight, "insufficient unlent SPAX in REX pool");

    const __uint128_t next_lent = static_cast<__uint128_t>(pool.total_lent_spax) +
                                  static_cast<__uint128_t>(borrow_weight);
    const __uint128_t cap_lent  = (static_cast<__uint128_t>(total_pool) *
                                   static_cast<__uint128_t>(cfg.max_utilization_bps)) / 10000U;
    eosio::check(next_lent <= cap_lent, "rental would exceed REX max_utilization_bps liquidity cap");

    const __uint128_t util_bps = (next_lent * 10000U) / static_cast<__uint128_t>(total_pool);

    auto effective_bps = [&](uint16_t base_bps) -> uint64_t {
        const __uint128_t eff = static_cast<__uint128_t>(base_bps) +
            (static_cast<__uint128_t>(base_bps) * util_bps * 3U) / 10000U;
        return static_cast<uint64_t>(
            eff > static_cast<__uint128_t>(MAX_EFF_RENTAL_FEE_BPS) ? MAX_EFF_RENTAL_FEE_BPS : eff
        );
    };

    const uint64_t eff_cpu_bps = effective_bps(cfg.cpu_rental_fee_bps);
    const uint64_t eff_net_bps = effective_bps(cfg.net_rental_fee_bps);

    // Scale 24h effective bps by `rental_period_sec / 86400` using __uint128_t ceiling rounding:
    //   fee_dim = ceil(weight * eff_bps * rental_period_sec / (10000 * 86400))
    // At the default 86400s (24h) window this reduces identically to ceil(weight * eff_bps / 10000).
    eosio::check(
        cfg.rental_period_sec >= MIN_RENTAL_PERIOD_SEC && cfg.rental_period_sec <= MAX_RENTAL_PERIOD_SEC,
        "invalid rental_period_sec in rexconfig"
    );
    static constexpr __uint128_t FEE_DENOM_24H =
        static_cast<__uint128_t>(10000ULL) * static_cast<__uint128_t>(DEFAULT_RENTAL_PERIOD_SEC);
    const __uint128_t period_u128 = static_cast<__uint128_t>(cfg.rental_period_sec);

    const __uint128_t cpu_fee = (cpu_weight_spax > 0LL)
        ? ((static_cast<__uint128_t>(cpu_weight_spax) * eff_cpu_bps * period_u128 + (FEE_DENOM_24H - 1U)) / FEE_DENOM_24H)
        : 0U;
    const __uint128_t net_fee = (net_weight_spax > 0LL)
        ? ((static_cast<__uint128_t>(net_weight_spax) * eff_net_bps * period_u128 + (FEE_DENOM_24H - 1U)) / FEE_DENOM_24H)
        : 0U;
    const __uint128_t total_fee = cpu_fee + net_fee;
    eosio::check(total_fee <= static_cast<__uint128_t>(eosio::asset::max_amount), "rental fee overflow");
    const int64_t fee_i64 = static_cast<int64_t>(total_fee);
    // Scale 24h minimum fee floor (MIN_RENTAL_FEE_UNITS = 100 units / 24h) proportionally by rental_period_sec / 86400
    // with ceiling division and an absolute 1-unit (0.0001 SPAX) minimum.
    const __uint128_t scaled_floor_u128 =
        (static_cast<__uint128_t>(MIN_RENTAL_FEE_UNITS) * period_u128 +
         static_cast<__uint128_t>(DEFAULT_RENTAL_PERIOD_SEC - 1U)) /
        static_cast<__uint128_t>(DEFAULT_RENTAL_PERIOD_SEC);
    const int64_t min_floor = (scaled_floor_u128 < 1U) ? 1LL : static_cast<int64_t>(scaled_floor_u128);
    return (fee_i64 < min_floor) ? min_floor : fee_i64;
}

void quantelope_rex_contract::initrex(
    eosio::name admin_account,
    eosio::name system_contract,
    eosio::name token_contract,
    eosio::name qrandom_contract
) {
    eosio::require_auth(get_self());
    eosio::check(eosio::is_account(admin_account), "admin_account does not exist");
    eosio::check(eosio::is_account(system_contract), "system_contract does not exist");
    eosio::check(eosio::is_account(token_contract), "token_contract does not exist");
    eosio::check(eosio::is_account(qrandom_contract), "qrandom_contract does not exist");

    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "quantelope_rex already initialized");

    rex_config_row cfg{};
    cfg.admin_account    = admin_account;
    cfg.system_contract  = system_contract;
    cfg.token_contract   = token_contract;
    cfg.qrandom_contract = qrandom_contract;
    cfg_tbl.set(cfg, get_self());

    rexpool_singleton pool_tbl(get_self(), get_self().value);
    if (!pool_tbl.exists()) {
        pool_tbl.set(rex_pool_row{}, get_self());
    }
    ammstats_singleton stats_tbl(get_self(), get_self().value);
    if (!stats_tbl.exists()) {
        stats_tbl.set(amm_stats_row{}, get_self());
    }
}

void quantelope_rex_contract::setrexcfg(
    eosio::name caller,
    uint32_t    rental_period_sec,
    uint32_t    maturity_sec,
    int64_t     min_rex_deposit_units,
    uint16_t    cpu_rental_fee_bps,
    uint16_t    net_rental_fee_bps,
    uint16_t    max_utilization_bps
) {
    eosio::require_auth(caller);
    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "setrexcfg requires admin or self authority");

    // NOTE (Pre-Mainnet Governance Roadmap): `setrexcfg` and `setrexpause` are direct admin/self actions
    // on Phase-1 Testnet; before Mainnet Genesis, `admin_account` transitions to `spade.gov` / `eosio.msig`
    // (>= 48h timelock on parameter updates and unpause, emergency guardian break on pause).
    eosio::check(
        rental_period_sec >= MIN_RENTAL_PERIOD_SEC && rental_period_sec <= MAX_RENTAL_PERIOD_SEC,
        "rental_period_sec out of bounds (1h..30d)"
    );
    eosio::check(
        maturity_sec >= MIN_MATURITY_SEC && maturity_sec <= MAX_MATURITY_SEC,
        "maturity_sec out of bounds (1h..30d; zero maturity forbidden)"
    );
    eosio::check(min_rex_deposit_units >= MIN_DEAD_REX_SHARES * 2LL, "min_rex_deposit_units too small");
    eosio::check(cpu_rental_fee_bps > 0U && cpu_rental_fee_bps <= MAX_BASE_RENTAL_FEE_BPS, "cpu_rental_fee_bps out of bounds");
    eosio::check(net_rental_fee_bps > 0U && net_rental_fee_bps <= MAX_BASE_RENTAL_FEE_BPS, "net_rental_fee_bps out of bounds");
    eosio::check(max_utilization_bps >= 1000U && max_utilization_bps <= 9500U, "max_utilization_bps must be in 1000..9500");

    cfg.rental_period_sec     = rental_period_sec;
    cfg.maturity_sec          = maturity_sec;
    cfg.min_rex_deposit_units = min_rex_deposit_units;
    cfg.cpu_rental_fee_bps    = cpu_rental_fee_bps;
    cfg.net_rental_fee_bps    = net_rental_fee_bps;
    cfg.max_utilization_bps   = max_utilization_bps;
    cfg_tbl.set(cfg, get_self());
}

void quantelope_rex_contract::setrexpause(eosio::name caller, bool paused) {
    eosio::require_auth(caller);
    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "setrexpause requires admin or self authority");
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void quantelope_rex_contract::stake_rex_internal(
    const rex_config_row& cfg,
    eosio::name           beneficiary,
    int64_t               amount_spax_units,
    eosio::name           ram_payer
) {
    eosio::check(beneficiary != "eosio.null"_n, "cannot stake REX for eosio.null");
    eosio::check(
        amount_spax_units >= cfg.min_rex_deposit_units && amount_spax_units > MIN_DEAD_REX_SHARES,
        "REX deposit below minimum threshold"
    );

    rexpool_singleton pool_tbl(get_self(), get_self().value);
    auto pool = pool_tbl.get_or_default(rex_pool_row{});
    const eosio::name payer = effective_ram_payer(get_self(), ram_payer);
    rexbal_table bals(get_self(), get_self().value);

    int64_t user_shares = 0LL;
    if (pool.total_rex_shares == 0LL) {
        eosio::check(
            pool.total_unlent_spax <= eosio::asset::max_amount - amount_spax_units,
            "REX pool unlent overflow"
        );
        pool.total_unlent_spax += amount_spax_units;
        pool.total_rex_shares   = amount_spax_units;
        user_shares             = amount_spax_units - MIN_DEAD_REX_SHARES;

        // Permanently lock MIN_DEAD_REX_SHARES (1,000) to eosio.null to prevent
        // first-depositor share-inflation / drain-to-zero attacks.
        auto null_it = bals.find("eosio.null"_n.value);
        if (null_it == bals.end()) {
            bals.emplace(get_self(), [&](auto& r) {
                r.owner        = "eosio.null"_n;
                r.rex_shares   = MIN_DEAD_REX_SHARES;
                r.deposit_spax = 0LL;
                r.matured_at   = eosio::time_point_sec(0U);
            });
        } else {
            bals.modify(null_it, eosio::same_payer, [&](auto& r) {
                r.rex_shares += MIN_DEAD_REX_SHARES;
            });
        }
    } else {
        const int64_t total_pool = pool.total_unlent_spax + pool.total_lent_spax;
        eosio::check(total_pool > 0LL, "REX pool invariant violated");
        const __uint128_t minted =
            (static_cast<__uint128_t>(amount_spax_units) *
             static_cast<__uint128_t>(pool.total_rex_shares)) /
            static_cast<__uint128_t>(total_pool);
        eosio::check(minted > 0U && minted <= static_cast<__uint128_t>(eosio::asset::max_amount), "REX share calculation overflow");
        user_shares = static_cast<int64_t>(minted);
        eosio::check(
            pool.total_unlent_spax <= eosio::asset::max_amount - amount_spax_units &&
            pool.total_rex_shares <= eosio::asset::max_amount - user_shares,
            "REX pool overflow"
        );
        pool.total_unlent_spax += amount_spax_units;
        pool.total_rex_shares  += user_shares;
    }
    pool_tbl.set(pool, get_self());

    const eosio::time_point_sec now = now_sec();
    const eosio::time_point_sec next_mat(now.sec_since_epoch() + cfg.maturity_sec);

    auto it = bals.find(beneficiary.value);
    if (it == bals.end()) {
        bals.emplace(payer, [&](auto& r) {
            r.owner        = beneficiary;
            r.rex_shares   = user_shares;
            r.deposit_spax = 0LL;
            r.matured_at   = next_mat;
        });
    } else {
        eosio::check(it->rex_shares <= eosio::asset::max_amount - user_shares, "user REX shares overflow");
        bals.modify(it, eosio::same_payer, [&](auto& r) {
            r.rex_shares += user_shares;
            if (next_mat.sec_since_epoch() > r.matured_at.sec_since_epoch()) {
                r.matured_at = next_mat;
            }
        });
    }
}

uint32_t quantelope_rex_contract::expire_overdue_loans_internal(
    const rex_config_row& cfg,
    rex_pool_row&         pool,
    uint32_t              max_count
) {
    const uint32_t now_u = now_sec().sec_since_epoch();
    rexloans_table loans(get_self(), get_self().value);
    auto exp_idx = loans.get_index<"byexpires"_n>();

    uint32_t settled = 0U;
    while (settled < max_count) {
        auto it = exp_idx.begin();
        if (it == exp_idx.end() || it->expires_at.sec_since_epoch() > now_u) {
            break;
        }
        const eosio::name receiver = it->receiver;
        const int64_t     cpu_w    = it->cpu_weight_spax;
        const int64_t     net_w    = it->net_weight_spax;
        const int64_t     tot_w    = cpu_w + net_w;

        eosio::check(pool.total_lent_spax >= tot_w, "REX lent accounting underflow");
        pool.total_lent_spax   -= tot_w;
        pool.total_unlent_spax += tot_w;
        if (pool.active_loans_count > 0ULL) {
            pool.active_loans_count -= 1ULL;
        }

        exp_idx.erase(it);
        ++settled;

        if (eosio::is_account(cfg.system_contract)) {
            eosio::action(
                eosio::permission_level{get_self(), "active"_n},
                cfg.system_contract,
                "rexrentres"_n,
                std::make_tuple(receiver, -net_w, -cpu_w)
            ).send();
        }
    }
    return settled;
}

void quantelope_rex_contract::open_powerup_loan_internal(
    const rex_config_row& cfg,
    rex_pool_row&         pool,
    eosio::name           payer,
    eosio::name           receiver,
    int64_t               cpu_weight_spax,
    int64_t               net_weight_spax,
    int64_t               fee_spax,
    eosio::name           ram_payer
) {
    const int64_t borrow_weight = cpu_weight_spax + net_weight_spax;
    eosio::check(pool.total_unlent_spax >= borrow_weight, "insufficient unlent SPAX in REX pool");
    eosio::check(
        pool.total_lent_spax <= eosio::asset::max_amount - borrow_weight &&
        pool.total_rent_fees_spax <= eosio::asset::max_amount - fee_spax &&
        pool.total_unlent_spax - borrow_weight <= eosio::asset::max_amount - fee_spax,
        "REX pool loan accounting overflow"
    );

    const uint64_t loan_id = pool.next_loan_id++;
    pool.total_unlent_spax    = (pool.total_unlent_spax - borrow_weight) + fee_spax;
    pool.total_lent_spax     += borrow_weight;
    pool.total_rent_fees_spax += fee_spax;
    pool.active_loans_count  += 1ULL;

    const eosio::time_point_sec now = now_sec();
    const eosio::time_point_sec exp(now.sec_since_epoch() + cfg.rental_period_sec);

    rexloans_table loans(get_self(), get_self().value);
    loans.emplace(effective_ram_payer(get_self(), ram_payer), [&](auto& r) {
        r.loan_id         = loan_id;
        r.payer           = payer;
        r.receiver        = receiver;
        r.cpu_weight_spax = cpu_weight_spax;
        r.net_weight_spax = net_weight_spax;
        r.fee_paid_spax   = fee_spax;
        r.created_at      = now;
        r.expires_at      = exp;
    });

    if (eosio::is_account(cfg.system_contract)) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.system_contract,
            "rexrentres"_n,
            std::make_tuple(receiver, net_weight_spax, cpu_weight_spax)
        ).send();
    }
}

void quantelope_rex_contract::buyrex(eosio::name owner, eosio::asset amount_spax) {
    eosio::require_auth(owner);
    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "quantelope_rex is paused");
    eosio::check(
        amount_spax.is_valid() && amount_spax.symbol == SPAX_SYMBOL && amount_spax.amount > 0LL,
        "amount_spax must be positive 4,SPAX"
    );

    rexbal_table bals(get_self(), get_self().value);
    auto it = bals.find(owner.value);
    eosio::check(
        it != bals.end() && it->deposit_spax >= amount_spax.amount,
        "insufficient rex_fund deposit_spax balance"
    );
    bals.modify(it, eosio::same_payer, [&](auto& r) {
        r.deposit_spax -= amount_spax.amount;
    });

    stake_rex_internal(cfg, owner, amount_spax.amount, owner);
}

void quantelope_rex_contract::sellrex(eosio::name owner, int64_t rex_shares) {
    eosio::require_auth(owner);
    eosio::check(owner != "eosio.null"_n, "cannot sell permanently locked eosio.null REX shares");
    eosio::check(rex_shares > 0LL, "rex_shares must be positive");

    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    const auto cfg = cfg_tbl.get();
    // User exits (`sellrex`, `withdrawrex`, `remammliq`, `withdrawesc`) are intentionally permitted while paused;
    // `cfg.paused` blocks only new risk intake (`rex_stake`, `rex_fund`, `buyrex`, `swapqrc`, `addammliq`, `powerup`, `refillqrc`).

    rexbal_table bals(get_self(), get_self().value);
    auto it = bals.find(owner.value);
    eosio::check(it != bals.end() && it->rex_shares >= rex_shares, "insufficient REX shares");
    eosio::check(
        now_sec().sec_since_epoch() >= it->matured_at.sec_since_epoch(),
        "REX maturity cooldown has not elapsed"
    );

    rexpool_singleton pool_tbl(get_self(), get_self().value);
    auto pool = pool_tbl.get_or_default(rex_pool_row{});
    (void)expire_overdue_loans_internal(cfg, pool, AUTO_EXPIRE_LAZY_LIMIT);

    eosio::check(
        pool.total_rex_shares > MIN_DEAD_REX_SHARES &&
        pool.total_rex_shares - rex_shares >= MIN_DEAD_REX_SHARES,
        "cannot redeem below MIN_DEAD_REX_SHARES floor"
    );

    const int64_t total_pool = pool.total_unlent_spax + pool.total_lent_spax;
    const int64_t payout_spax = static_cast<int64_t>(
        (static_cast<__uint128_t>(rex_shares) * static_cast<__uint128_t>(total_pool)) /
        static_cast<__uint128_t>(pool.total_rex_shares)
    );
    eosio::check(payout_spax > 0LL, "REX redemption amount too small");
    eosio::check(
        pool.total_unlent_spax >= payout_spax,
        "insufficient unlent REX liquidity; call expireloans or redeem a smaller tranche"
    );

    // CEI: mutate pool and user shares BEFORE sending SPAX inline transfer
    pool.total_unlent_spax -= payout_spax;
    pool.total_rex_shares  -= rex_shares;
    pool_tbl.set(pool, get_self());

    bals.modify(it, eosio::same_payer, [&](auto& r) {
        r.rex_shares -= rex_shares;
    });

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(
            get_self(),
            owner,
            eosio::asset(payout_spax, SPAX_SYMBOL),
            std::string("Quantelope REX sellrex SPAX settlement")
        )
    ).send();
}

void quantelope_rex_contract::withdrawrex(eosio::name owner, eosio::asset amount_spax) {
    eosio::require_auth(owner);
    eosio::check(
        amount_spax.is_valid() && amount_spax.symbol == SPAX_SYMBOL && amount_spax.amount > 0LL,
        "amount_spax must be positive 4,SPAX"
    );

    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    const auto cfg = cfg_tbl.get();

    rexbal_table bals(get_self(), get_self().value);
    auto it = bals.find(owner.value);
    eosio::check(it != bals.end() && it->deposit_spax >= amount_spax.amount, "insufficient rex_fund deposit_spax");

    bals.modify(it, eosio::same_payer, [&](auto& r) {
        r.deposit_spax -= amount_spax.amount;
    });

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(
            get_self(),
            owner,
            amount_spax,
            std::string("Quantelope REX deposit_spax withdrawal")
        )
    ).send();
}

void quantelope_rex_contract::powerup(
    eosio::name  payer,
    eosio::name  receiver,
    int64_t      cpu_weight_spax,
    int64_t      net_weight_spax,
    eosio::asset max_fee_spax
) {
    eosio::require_auth(payer);
    eosio::check(eosio::is_account(receiver), "receiver account does not exist");
    eosio::check(
        max_fee_spax.is_valid() && max_fee_spax.symbol == SPAX_SYMBOL && max_fee_spax.amount > 0LL,
        "max_fee_spax must be positive 4,SPAX"
    );

    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "quantelope_rex is paused");

    rexpool_singleton pool_tbl(get_self(), get_self().value);
    auto pool = pool_tbl.get_or_default(rex_pool_row{});
    (void)expire_overdue_loans_internal(cfg, pool, AUTO_EXPIRE_LAZY_LIMIT);

    const int64_t fee_spax = compute_rental_fee_spax(cfg, pool, cpu_weight_spax, net_weight_spax);
    eosio::check(fee_spax <= max_fee_spax.amount, "powerup fee exceeds max_fee_spax slippage cap");

    rexbal_table bals(get_self(), get_self().value);
    auto b_it = bals.find(payer.value);
    eosio::check(b_it != bals.end() && b_it->deposit_spax >= fee_spax, "insufficient rex_fund deposit_spax for powerup");
    bals.modify(b_it, eosio::same_payer, [&](auto& r) {
        r.deposit_spax -= fee_spax;
    });

    open_powerup_loan_internal(cfg, pool, payer, receiver, cpu_weight_spax, net_weight_spax, fee_spax, payer);
    pool_tbl.set(pool, get_self());
}

void quantelope_rex_contract::expireloans(eosio::name caller, uint32_t max_count) {
    eosio::require_auth(caller);
    eosio::check(max_count >= 1U && max_count <= MAX_EXPIRE_BATCH, "max_count must be in 1..64");

    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    const auto cfg = cfg_tbl.get();

    rexpool_singleton pool_tbl(get_self(), get_self().value);
    auto pool = pool_tbl.get_or_default(rex_pool_row{});
    const uint32_t settled = expire_overdue_loans_internal(cfg, pool, max_count);
    eosio::check(settled > 0U, "no expired REX loans to settle");
    pool_tbl.set(pool, get_self());
}

eosio::asset quantelope_rex_contract::execute_amm_swap_internal(
    amm_state_row&        amm,
    amm_stats_row&        stats,
    const eosio::asset&   qty_in,
    int64_t               min_out_units,
    eosio::time_point_sec now
) {
    eosio::check(amm.initialized, "REX QRC/SPAX AMM not initialized");
    eosio::check(qty_in.is_valid() && qty_in.amount > 0LL, "AMM swap input must be positive");
    eosio::check(min_out_units > 0LL, "min_out must be positive");

    // Pre-swap TWAP update (Uniswap-V2 manipulation resistance)
    update_amm_twap(amm, now);

    const bool in_is_qrc = (qty_in.symbol == QRC_SYMBOL);
    eosio::check(in_is_qrc || qty_in.symbol == SPAX_SYMBOL, "AMM supports 4,QRC <-> 4,SPAX only");

    const __uint128_t res_in  = static_cast<__uint128_t>(in_is_qrc ? amm.qrc_reserve : amm.spax_reserve);
    const __uint128_t res_out = static_cast<__uint128_t>(in_is_qrc ? amm.spax_reserve : amm.qrc_reserve);
    eosio::check(res_in > 0U && res_out > 0U, "AMM reserves depleted");

    const __uint128_t amt_in_fee = static_cast<__uint128_t>(qty_in.amount) *
                                   static_cast<__uint128_t>(10000U - amm.fee_bps);
    const __uint128_t numer = res_out * amt_in_fee;
    const __uint128_t denom = res_in * 10000U + amt_in_fee;
    const int64_t out_units = static_cast<int64_t>(numer / denom);
    eosio::check(out_units > 0LL && static_cast<__uint128_t>(out_units) < res_out, "AMM insufficient output liquidity");
    eosio::check(out_units >= min_out_units, "AMM slippage: output below min_out");

    const int64_t fee_units = static_cast<int64_t>(
        (static_cast<__uint128_t>(qty_in.amount) * static_cast<__uint128_t>(amm.fee_bps)) / 10000U
    );

    if (in_is_qrc) {
        eosio::check(amm.qrc_reserve <= eosio::asset::max_amount - qty_in.amount, "AMM QRC reserve overflow");
        amm.qrc_reserve  += qty_in.amount;
        amm.spax_reserve -= out_units;
        if (stats.volume_qrc_total <= eosio::asset::max_amount - qty_in.amount) {
            stats.volume_qrc_total += qty_in.amount;
        }
        if (stats.fee_qrc_total <= eosio::asset::max_amount - fee_units) {
            stats.fee_qrc_total += fee_units;
        }
    } else {
        eosio::check(amm.spax_reserve <= eosio::asset::max_amount - qty_in.amount, "AMM SPAX reserve overflow");
        amm.spax_reserve += qty_in.amount;
        amm.qrc_reserve  -= out_units;
        if (stats.volume_spax_total <= eosio::asset::max_amount - qty_in.amount) {
            stats.volume_spax_total += qty_in.amount;
        }
        if (stats.fee_spax_total <= eosio::asset::max_amount - fee_units) {
            stats.fee_spax_total += fee_units;
        }
    }
    eosio::check(
        static_cast<__uint128_t>(amm.qrc_reserve) * MAX_AMM_RESERVE_RATIO >= static_cast<__uint128_t>(amm.spax_reserve) &&
        static_cast<__uint128_t>(amm.spax_reserve) * MAX_AMM_RESERVE_RATIO >= static_cast<__uint128_t>(amm.qrc_reserve),
        "AMM swap exceeds extreme reserve ratio safety bound"
    );
    stats.swap_count += 1ULL;

    return eosio::asset(out_units, in_is_qrc ? SPAX_SYMBOL : QRC_SYMBOL);
}

void quantelope_rex_contract::amminit(
    eosio::name  caller,
    eosio::asset init_qrc,
    eosio::asset init_spax,
    uint16_t     fee_bps
) {
    eosio::require_auth(caller);
    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "amminit requires admin or self authority");
    eosio::check(caller != "eosio.null"_n, "invalid amminit caller");
    eosio::check(init_qrc.is_valid() && init_qrc.symbol == QRC_SYMBOL && init_qrc.amount > 0LL, "init_qrc must be positive 4,QRC");
    eosio::check(init_spax.is_valid() && init_spax.symbol == SPAX_SYMBOL && init_spax.amount > 0LL, "init_spax must be positive 4,SPAX");
    eosio::check(fee_bps <= MAX_AMM_FEE_BPS, "fee_bps exceeds MAX_AMM_FEE_BPS (1000)");

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    auto amm = amm_tbl.get_or_default(amm_state_row{});
    eosio::check(!amm.initialized, "REX AMM already initialized");
    eosio::check(
        static_cast<__uint128_t>(init_qrc.amount) * MAX_AMM_RESERVE_RATIO >= static_cast<__uint128_t>(init_spax.amount) &&
        static_cast<__uint128_t>(init_spax.amount) * MAX_AMM_RESERVE_RATIO >= static_cast<__uint128_t>(init_qrc.amount),
        "amminit reserve ratio exceeds MAX_AMM_RESERVE_RATIO"
    );

    // Debit caller's amm_in escrow INDEPENDENTLY per token (handles QRC-only, SPAX-only, mixed escrow+amm_seed,
    // or full escrow seeding cleanly) so caller can never double-withdraw tokens backing AMM reserves.
    ammescrow_table esc_tbl(get_self(), get_self().value);
    auto esc_it = esc_tbl.find(caller.value);
    if (esc_it != esc_tbl.end()) {
        const int64_t deb_qrc  = std::min(esc_it->qrc_units, init_qrc.amount);
        const int64_t deb_spax = std::min(esc_it->spax_units, init_spax.amount);
        if (deb_qrc > 0LL || deb_spax > 0LL) {
            esc_tbl.modify(esc_it, eosio::same_payer, [&](auto& r) {
                r.qrc_units  -= deb_qrc;
                r.spax_units -= deb_spax;
            });
        }
    }

    // Enforce full shared-custody backing: actual contract token balances MUST cover init_qrc / init_spax
    // PLUS all residual ammescrow, rexpool.total_unlent_spax, and rexbal.deposit_spax liabilities!
    int64_t rem_esc_qrc  = 0LL;
    int64_t rem_esc_spax = 0LL;
    for (auto it = esc_tbl.begin(); it != esc_tbl.end(); ++it) {
        eosio::check(
            it->qrc_units >= 0LL && rem_esc_qrc <= eosio::asset::max_amount - it->qrc_units &&
            it->spax_units >= 0LL && rem_esc_spax <= eosio::asset::max_amount - it->spax_units,
            "AMM escrow sum overflow"
        );
        rem_esc_qrc  += it->qrc_units;
        rem_esc_spax += it->spax_units;
    }
    rexpool_singleton pool_tbl(get_self(), get_self().value);
    const auto pool = pool_tbl.get_or_default(rex_pool_row{});
    eosio::check(pool.total_unlent_spax >= 0LL && pool.total_lent_spax >= 0LL, "invalid REX pool state");

    int64_t total_dep_spax = 0LL;
    rexbal_table bals(get_self(), get_self().value);
    for (auto bit = bals.begin(); bit != bals.end(); ++bit) {
        eosio::check(
            bit->deposit_spax >= 0LL && total_dep_spax <= eosio::asset::max_amount - bit->deposit_spax,
            "REX deposit_spax sum overflow"
        );
        total_dep_spax += bit->deposit_spax;
    }

    eosio::check(init_qrc.amount <= eosio::asset::max_amount - rem_esc_qrc, "required QRC custody overflow");
    const int64_t required_qrc = init_qrc.amount + rem_esc_qrc;

    const __uint128_t required_spax_u128 =
        static_cast<__uint128_t>(init_spax.amount) +
        static_cast<__uint128_t>(pool.total_unlent_spax) +
        static_cast<__uint128_t>(pool.total_lent_spax) +
        static_cast<__uint128_t>(rem_esc_spax) +
        static_cast<__uint128_t>(total_dep_spax);
    eosio::check(required_spax_u128 <= static_cast<__uint128_t>(eosio::asset::max_amount), "required SPAX custody overflow");
    const int64_t required_spax = static_cast<int64_t>(required_spax_u128);

    const int64_t actual_qrc  = get_contract_token_balance_units(cfg.token_contract, QRC_SYMBOL);
    const int64_t actual_spax = get_contract_token_balance_units(cfg.token_contract, SPAX_SYMBOL);
    eosio::check(
        actual_qrc >= required_qrc,
        "amminit rejected: contract QRC balance insufficient to cover init_qrc plus residual ammescrow"
    );
    eosio::check(
        actual_spax >= required_spax,
        "amminit rejected: contract SPAX balance insufficient to cover init_spax plus REX pool and residual escrow"
    );

    const uint64_t total_shares_u64 = isqrt_u128(
        static_cast<__uint128_t>(init_qrc.amount) * static_cast<__uint128_t>(init_spax.amount)
    );
    eosio::check(
        total_shares_u64 > static_cast<uint64_t>(MIN_DEAD_LP_SHARES) &&
        total_shares_u64 <= static_cast<uint64_t>(eosio::asset::max_amount),
        "initial AMM liquidity too small (must exceed 1,000 dead LP shares)"
    );
    const int64_t total_shares = static_cast<int64_t>(total_shares_u64);
    const int64_t caller_shares = total_shares - MIN_DEAD_LP_SHARES;

    amm.initialized     = true;
    amm.qrc_reserve     = init_qrc.amount;
    amm.spax_reserve    = init_spax.amount;
    amm.total_lp_shares = total_shares;
    amm.fee_bps         = fee_bps;
    update_amm_twap(amm, now_sec());
    amm_tbl.set(amm, get_self());

    ammlps_table lps(get_self(), get_self().value);
    // Permanently lock MIN_DEAD_LP_SHARES (1,000) to eosio.null (pool can never be drained to 0)
    auto null_it = lps.find("eosio.null"_n.value);
    if (null_it == lps.end()) {
        lps.emplace(get_self(), [&](auto& r) {
            r.provider  = "eosio.null"_n;
            r.lp_shares = MIN_DEAD_LP_SHARES;
        });
    } else {
        lps.modify(null_it, eosio::same_payer, [&](auto& r) {
            r.lp_shares += MIN_DEAD_LP_SHARES;
        });
    }

    auto lp_it = lps.find(caller.value);
    if (lp_it == lps.end()) {
        lps.emplace(effective_ram_payer(get_self(), caller), [&](auto& r) {
            r.provider  = caller;
            r.lp_shares = caller_shares;
        });
    } else {
        lps.modify(lp_it, eosio::same_payer, [&](auto& r) {
            r.lp_shares += caller_shares;
        });
    }
}

void quantelope_rex_contract::swapqrc(
    eosio::name  trader,
    eosio::asset quantity_in,
    eosio::asset min_out
) {
    eosio::require_auth(trader);
    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "quantelope_rex is paused");
    eosio::check(min_out.is_valid() && min_out.amount > 0LL, "min_out must be positive");

    ammescrow_table esc_tbl(get_self(), get_self().value);
    auto esc_it = esc_tbl.find(trader.value);
    eosio::check(esc_it != esc_tbl.end(), "deposit via amm_in before calling swapqrc");

    if (quantity_in.symbol == QRC_SYMBOL) {
        eosio::check(min_out.symbol == SPAX_SYMBOL, "min_out must be 4,SPAX");
        eosio::check(esc_it->qrc_units >= quantity_in.amount, "insufficient escrowed 4,QRC");
        esc_tbl.modify(esc_it, eosio::same_payer, [&](auto& r) {
            r.qrc_units -= quantity_in.amount;
        });
    } else if (quantity_in.symbol == SPAX_SYMBOL) {
        eosio::check(min_out.symbol == QRC_SYMBOL, "min_out must be 4,QRC");
        eosio::check(esc_it->spax_units >= quantity_in.amount, "insufficient escrowed 4,SPAX");
        esc_tbl.modify(esc_it, eosio::same_payer, [&](auto& r) {
            r.spax_units -= quantity_in.amount;
        });
    } else {
        eosio::check(false, "swapqrc supports 4,QRC <-> 4,SPAX only");
    }

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    auto amm = amm_tbl.get_or_default(amm_state_row{});
    ammstats_singleton stats_tbl(get_self(), get_self().value);
    auto stats = stats_tbl.get_or_default(amm_stats_row{});

    const eosio::asset out_asset = execute_amm_swap_internal(amm, stats, quantity_in, min_out.amount, now_sec());
    amm_tbl.set(amm, get_self());
    stats_tbl.set(stats, get_self());

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), trader, out_asset, std::string("Quantelope REX AMM swapqrc settlement"))
    ).send();
}

void quantelope_rex_contract::add_amm_liquidity_internal(
    eosio::name  provider,
    eosio::asset max_qrc,
    eosio::asset max_spax,
    int64_t      min_shares
) {
    eosio::require_auth(provider);
    eosio::check(provider != "eosio.null"_n, "cannot add liquidity as eosio.null");
    eosio::check(max_qrc.is_valid() && max_qrc.symbol == QRC_SYMBOL && max_qrc.amount > 0LL, "max_qrc must be positive 4,QRC");
    eosio::check(max_spax.is_valid() && max_spax.symbol == SPAX_SYMBOL && max_spax.amount > 0LL, "max_spax must be positive 4,SPAX");
    eosio::check(min_shares > 0LL, "min_shares must be positive");

    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "quantelope_rex is paused");

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    auto amm = amm_tbl.get_or_default(amm_state_row{});
    eosio::check(amm.initialized && amm.total_lp_shares >= MIN_DEAD_LP_SHARES, "REX AMM not initialized");
    update_amm_twap(amm, now_sec());

    const __uint128_t s_qrc =
        (static_cast<__uint128_t>(max_qrc.amount) * static_cast<__uint128_t>(amm.total_lp_shares)) /
        static_cast<__uint128_t>(amm.qrc_reserve);
    const __uint128_t s_spax =
        (static_cast<__uint128_t>(max_spax.amount) * static_cast<__uint128_t>(amm.total_lp_shares)) /
        static_cast<__uint128_t>(amm.spax_reserve);
    const __uint128_t minted_u128 = (s_qrc < s_spax) ? s_qrc : s_spax;
    eosio::check(
        minted_u128 > 0U && minted_u128 <= static_cast<__uint128_t>(eosio::asset::max_amount),
        "insufficient liquidity amounts for LP shares"
    );
    const int64_t minted_shares = static_cast<int64_t>(minted_u128);
    eosio::check(minted_shares >= min_shares, "addammliq slippage: minted LP shares below min_shares");

    const int64_t used_qrc = static_cast<int64_t>(
        (static_cast<__uint128_t>(minted_shares) * static_cast<__uint128_t>(amm.qrc_reserve) +
         static_cast<__uint128_t>(amm.total_lp_shares - 1LL)) /
        static_cast<__uint128_t>(amm.total_lp_shares)
    );
    const int64_t used_spax = static_cast<int64_t>(
        (static_cast<__uint128_t>(minted_shares) * static_cast<__uint128_t>(amm.spax_reserve) +
         static_cast<__uint128_t>(amm.total_lp_shares - 1LL)) /
        static_cast<__uint128_t>(amm.total_lp_shares)
    );
    eosio::check(used_qrc <= max_qrc.amount && used_spax <= max_spax.amount, "LP deposit rounding overflow");

    ammescrow_table esc_tbl(get_self(), get_self().value);
    auto esc_it = esc_tbl.find(provider.value);
    eosio::check(
        esc_it != esc_tbl.end() &&
        esc_it->qrc_units >= used_qrc &&
        esc_it->spax_units >= used_spax,
        "insufficient amm_in escrow for addammliq"
    );
    esc_tbl.modify(esc_it, eosio::same_payer, [&](auto& r) {
        r.qrc_units  -= used_qrc;
        r.spax_units -= used_spax;
    });

    eosio::check(
        amm.qrc_reserve <= eosio::asset::max_amount - used_qrc &&
        amm.spax_reserve <= eosio::asset::max_amount - used_spax &&
        amm.total_lp_shares <= eosio::asset::max_amount - minted_shares,
        "AMM reserve overflow"
    );
    amm.qrc_reserve     += used_qrc;
    amm.spax_reserve    += used_spax;
    amm.total_lp_shares += minted_shares;
    amm_tbl.set(amm, get_self());

    ammlps_table lps(get_self(), get_self().value);
    auto lp_it = lps.find(provider.value);
    if (lp_it == lps.end()) {
        lps.emplace(effective_ram_payer(get_self(), provider), [&](auto& r) {
            r.provider  = provider;
            r.lp_shares = minted_shares;
        });
    } else {
        lps.modify(lp_it, eosio::same_payer, [&](auto& r) {
            r.lp_shares += minted_shares;
        });
    }
}

void quantelope_rex_contract::addammliq(
    eosio::name  provider,
    eosio::asset max_qrc,
    eosio::asset max_spax
) {
    add_amm_liquidity_internal(provider, max_qrc, max_spax, 1LL);
}

void quantelope_rex_contract::addammliq2(
    eosio::name  provider,
    eosio::asset max_qrc,
    eosio::asset max_spax,
    int64_t      min_shares
) {
    add_amm_liquidity_internal(provider, max_qrc, max_spax, min_shares);
}

void quantelope_rex_contract::remove_amm_liquidity_internal(
    eosio::name provider,
    int64_t     lp_shares,
    int64_t     min_qrc_units,
    int64_t     min_spax_units
) {
    eosio::require_auth(provider);
    eosio::check(provider != "eosio.null"_n, "cannot remove permanently locked eosio.null LP shares");
    eosio::check(lp_shares > 0LL, "lp_shares must be positive");
    eosio::check(min_qrc_units > 0LL && min_spax_units > 0LL, "minimum LP withdrawal floors must be positive");

    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    const auto cfg = cfg_tbl.get();
    // User exits (`remammliq` / `remammliq2`) remain allowed when `cfg.paused == true`.

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    auto amm = amm_tbl.get_or_default(amm_state_row{});
    eosio::check(amm.initialized && amm.total_lp_shares > lp_shares, "REX AMM LP shares exceed withdrawable supply");
    update_amm_twap(amm, now_sec());

    ammlps_table lps(get_self(), get_self().value);
    auto lp_it = lps.find(provider.value);
    eosio::check(lp_it != lps.end() && lp_it->lp_shares >= lp_shares, "insufficient LP shares");

    const int64_t rem_shares = amm.total_lp_shares - lp_shares;
    eosio::check(
        rem_shares >= MIN_DEAD_LP_SHARES,
        "remaining AMM LP shares must stay >= 1000 permanently locked dead shares"
    );

    const int64_t out_qrc = static_cast<int64_t>(
        (static_cast<__uint128_t>(lp_shares) * static_cast<__uint128_t>(amm.qrc_reserve)) /
        static_cast<__uint128_t>(amm.total_lp_shares)
    );
    const int64_t out_spax = static_cast<int64_t>(
        (static_cast<__uint128_t>(lp_shares) * static_cast<__uint128_t>(amm.spax_reserve)) /
        static_cast<__uint128_t>(amm.total_lp_shares)
    );
    eosio::check(out_qrc > 0LL && out_spax > 0LL, "removed liquidity too small");
    eosio::check(out_qrc >= min_qrc_units && out_spax >= min_spax_units, "remammliq slippage: output below min_qrc/min_spax");
    eosio::check(out_qrc < amm.qrc_reserve && out_spax < amm.spax_reserve, "cannot drain AMM reserves to zero");

    // CEI: update reserves and LP shares BEFORE sending transfers
    amm.qrc_reserve     -= out_qrc;
    amm.spax_reserve    -= out_spax;
    amm.total_lp_shares  = rem_shares;
    amm_tbl.set(amm, get_self());

    lps.modify(lp_it, eosio::same_payer, [&](auto& r) {
        r.lp_shares -= lp_shares;
    });

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), provider, eosio::asset(out_qrc, QRC_SYMBOL), std::string("Quantelope REX AMM remammliq QRC"))
    ).send();
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), provider, eosio::asset(out_spax, SPAX_SYMBOL), std::string("Quantelope REX AMM remammliq SPAX"))
    ).send();
}

void quantelope_rex_contract::remammliq(eosio::name provider, int64_t lp_shares) {
    remove_amm_liquidity_internal(provider, lp_shares, 1LL, 1LL);
}

void quantelope_rex_contract::remammliq2(
    eosio::name  provider,
    int64_t      lp_shares,
    eosio::asset min_qrc,
    eosio::asset min_spax
) {
    eosio::check(
        min_qrc.is_valid() && min_qrc.symbol == QRC_SYMBOL && min_qrc.amount > 0LL &&
        min_spax.is_valid() && min_spax.symbol == SPAX_SYMBOL && min_spax.amount > 0LL,
        "min_qrc must be positive 4,QRC and min_spax must be positive 4,SPAX"
    );
    remove_amm_liquidity_internal(provider, lp_shares, min_qrc.amount, min_spax.amount);
}

void quantelope_rex_contract::withdrawesc(eosio::name owner, eosio::asset quantity) {
    eosio::require_auth(owner);
    eosio::check(
        quantity.is_valid() && quantity.amount > 0LL &&
        (quantity.symbol == QRC_SYMBOL || quantity.symbol == SPAX_SYMBOL),
        "quantity must be positive 4,QRC or 4,SPAX"
    );

    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    const auto cfg = cfg_tbl.get();

    ammescrow_table esc_tbl(get_self(), get_self().value);
    auto esc_it = esc_tbl.find(owner.value);
    eosio::check(esc_it != esc_tbl.end(), "no AMM escrow found for owner");

    if (quantity.symbol == QRC_SYMBOL) {
        eosio::check(esc_it->qrc_units >= quantity.amount, "insufficient escrowed 4,QRC");
        esc_tbl.modify(esc_it, eosio::same_payer, [&](auto& r) {
            r.qrc_units -= quantity.amount;
        });
    } else {
        eosio::check(esc_it->spax_units >= quantity.amount, "insufficient escrowed 4,SPAX");
        esc_tbl.modify(esc_it, eosio::same_payer, [&](auto& r) {
            r.spax_units -= quantity.amount;
        });
    }

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), owner, quantity, std::string("Quantelope REX AMM escrow withdrawal"))
    ).send();
}

void quantelope_rex_contract::sampletwap(eosio::name caller) {
    eosio::require_auth(caller);
    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    auto amm = amm_tbl.get_or_default(amm_state_row{});
    eosio::check(amm.initialized && amm.qrc_reserve > 0LL && amm.spax_reserve > 0LL, "REX AMM not initialized");

    const eosio::time_point_sec now = now_sec();
    if (amm.last_twap_ts.sec_since_epoch() > 0U) {
        eosio::check(
            now.sec_since_epoch() >= amm.last_twap_ts.sec_since_epoch() + MIN_TWAP_SAMPLE_SPACING_SEC,
            "sampletwap requires >= 300s spacing since last TWAP observation"
        );
    }

    update_amm_twap(amm, now);
    amm_tbl.set(amm, get_self());
}

void quantelope_rex_contract::auditrex(eosio::name caller) {
    eosio::require_auth(caller);
    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::name verifier_acct = {};
    if (cfg.qrandom_contract != eosio::name{} && eosio::is_account(cfg.qrandom_contract)) {
        external::qrandom_config_singleton_view qcfg_tbl(cfg.qrandom_contract, cfg.qrandom_contract.value);
        if (qcfg_tbl.exists()) {
            verifier_acct = qcfg_tbl.get().verifier_account;
        }
    }
    const bool is_verifier = (verifier_acct != eosio::name{} && caller == verifier_acct);
    eosio::check(
        caller == get_self() ||
        caller == cfg.admin_account ||
        is_verifier ||
        caller == cfg.system_contract,
        "auditrex requires admin, verifier, or system authority"
    );

    rexpool_singleton pool_tbl(get_self(), get_self().value);
    const auto pool = pool_tbl.get_or_default(rex_pool_row{});
    eosio::check(
        pool.total_unlent_spax >= 0LL && pool.total_lent_spax >= 0LL && pool.total_rex_shares >= 0LL,
        "auditrex failed: negative REX pool field"
    );

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    const auto amm = amm_tbl.get_or_default(amm_state_row{});
    if (amm.initialized) {
        eosio::check(
            amm.qrc_reserve > 0LL && amm.spax_reserve > 0LL && amm.total_lp_shares >= MIN_DEAD_LP_SHARES,
            "auditrex failed: invalid initialized AMM reserves/shares"
        );
    }

    int64_t sum_esc_qrc  = 0LL;
    int64_t sum_esc_spax = 0LL;
    ammescrow_table esc_tbl(get_self(), get_self().value);
    for (auto it = esc_tbl.begin(); it != esc_tbl.end(); ++it) {
        eosio::check(
            it->qrc_units >= 0LL && sum_esc_qrc <= eosio::asset::max_amount - it->qrc_units &&
            it->spax_units >= 0LL && sum_esc_spax <= eosio::asset::max_amount - it->spax_units,
            "auditrex failed: invalid ammescrow row"
        );
        sum_esc_qrc  += it->qrc_units;
        sum_esc_spax += it->spax_units;
    }

    int64_t sum_dep_spax   = 0LL;
    int64_t sum_rex_shares = 0LL;
    rexbal_table bals(get_self(), get_self().value);
    for (auto it = bals.begin(); it != bals.end(); ++it) {
        eosio::check(
            it->deposit_spax >= 0LL && sum_dep_spax <= eosio::asset::max_amount - it->deposit_spax &&
            it->rex_shares >= 0LL && sum_rex_shares <= eosio::asset::max_amount - it->rex_shares,
            "auditrex failed: invalid rexbal row"
        );
        sum_dep_spax   += it->deposit_spax;
        sum_rex_shares += it->rex_shares;
    }
    eosio::check(sum_rex_shares == pool.total_rex_shares, "auditrex failed: rexbal shares sum != rexpool.total_rex_shares");

    int64_t  sum_lent_spax = 0LL;
    uint64_t count_loans   = 0ULL;
    rexloans_table loans(get_self(), get_self().value);
    for (auto it = loans.begin(); it != loans.end(); ++it) {
        eosio::check(
            it->cpu_weight_spax >= 0LL && it->net_weight_spax >= 0LL &&
            it->cpu_weight_spax <= eosio::asset::max_amount - it->net_weight_spax,
            "auditrex failed: invalid rexloans row"
        );
        const int64_t lw = it->cpu_weight_spax + it->net_weight_spax;
        eosio::check(sum_lent_spax <= eosio::asset::max_amount - lw, "auditrex failed: lent sum overflow");
        sum_lent_spax += lw;
        ++count_loans;
    }
    eosio::check(
        sum_lent_spax == pool.total_lent_spax && count_loans == pool.active_loans_count,
        "auditrex failed: rexloans sum/count != rexpool lent accounting"
    );

    if (amm.initialized) {
        int64_t sum_lp_shares = 0LL;
        ammlps_table lps(get_self(), get_self().value);
        for (auto it = lps.begin(); it != lps.end(); ++it) {
            eosio::check(
                it->lp_shares >= 0LL && sum_lp_shares <= eosio::asset::max_amount - it->lp_shares,
                "auditrex failed: invalid ammlps row"
            );
            sum_lp_shares += it->lp_shares;
        }
        eosio::check(sum_lp_shares == amm.total_lp_shares, "auditrex failed: ammlps sum != amm.total_lp_shares");
    }

    const __uint128_t req_qrc_u128 =
        static_cast<__uint128_t>(amm.initialized ? amm.qrc_reserve : 0LL) +
        static_cast<__uint128_t>(sum_esc_qrc);
    eosio::check(req_qrc_u128 <= static_cast<__uint128_t>(eosio::asset::max_amount), "auditrex failed: required QRC overflow");
    const int64_t req_qrc = static_cast<int64_t>(req_qrc_u128);

    const __uint128_t req_spax_u128 =
        static_cast<__uint128_t>(amm.initialized ? amm.spax_reserve : 0LL) +
        static_cast<__uint128_t>(pool.total_unlent_spax) +
        static_cast<__uint128_t>(pool.total_lent_spax) +
        static_cast<__uint128_t>(sum_esc_spax) +
        static_cast<__uint128_t>(sum_dep_spax);
    eosio::check(req_spax_u128 <= static_cast<__uint128_t>(eosio::asset::max_amount), "auditrex failed: required SPAX overflow");
    const int64_t req_spax = static_cast<int64_t>(req_spax_u128);

    const int64_t bal_qrc  = get_contract_token_balance_units(cfg.token_contract, QRC_SYMBOL);
    const int64_t bal_spax = get_contract_token_balance_units(cfg.token_contract, SPAX_SYMBOL);
    eosio::check(bal_qrc >= req_qrc, "auditrex shortfall: contract QRC balance < AMM QRC reserve + ammescrow");
    eosio::check(
        bal_spax >= req_spax,
        "auditrex shortfall: contract SPAX balance < AMM SPAX reserve + rexpool(unlent + lent) + ammescrow + rexbal.deposit_spax"
    );
}

void quantelope_rex_contract::on_transfer(
    eosio::name  from,
    eosio::name  to,
    eosio::asset quantity,
    std::string  memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }

    rexconfig_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "quantelope_rex not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(get_first_receiver() == cfg.token_contract, "unexpected token contract");
    eosio::check(
        quantity.is_valid() && quantity.amount > 0LL &&
        (quantity.symbol == SPAX_SYMBOL || quantity.symbol == QRC_SYMBOL),
        "quantelope_rex accepts positive 4,SPAX or 4,QRC only"
    );
    eosio::check(memo.size() <= 128U, "memo exceeds 128 bytes");

    // 1. Seed reserves prior to amminit / migration from qrandom.para
    if (memo == "amm_seed") {
        return;
    }

    // 2. 20% L1 RAM fee intake from eosio::buyram / eosio::buyrambytes (always allowed even if paused)
    if (memo == "ramfee_rex_pool") {
        eosio::check(quantity.symbol == SPAX_SYMBOL, "ramfee_rex_pool requires 4,SPAX");
        rexpool_singleton pool_tbl(get_self(), get_self().value);
        auto pool = pool_tbl.get_or_default(rex_pool_row{});
        eosio::check(
            pool.total_unlent_spax <= eosio::asset::max_amount - quantity.amount &&
            pool.total_ram_fees_spax <= eosio::asset::max_amount - quantity.amount,
            "REX RAM fee pool overflow"
        );
        pool.total_unlent_spax   += quantity.amount;
        pool.total_ram_fees_spax += quantity.amount;
        pool_tbl.set(pool, get_self());
        return;
    }

    eosio::check(!cfg.paused, "quantelope_rex is paused");

    // 3. AMM Escrow Deposit (`amm_in` or `amm_in:<beneficiary>`)
    if (memo == "amm_in" || memo.rfind("amm_in:", 0U) == 0U) {
        const eosio::name ben = (memo == "amm_in")
            ? from
            : parse_account_str(memo.substr(7U), "invalid amm_in beneficiary account");
        ammescrow_table esc_tbl(get_self(), get_self().value);
        auto esc_it = esc_tbl.find(ben.value);
        if (esc_it == esc_tbl.end()) {
            esc_tbl.emplace(get_self(), [&](auto& r) {
                r.owner      = ben;
                r.qrc_units  = (quantity.symbol == QRC_SYMBOL) ? quantity.amount : 0LL;
                r.spax_units = (quantity.symbol == SPAX_SYMBOL) ? quantity.amount : 0LL;
            });
        } else {
            if (quantity.symbol == QRC_SYMBOL) {
                eosio::check(esc_it->qrc_units <= eosio::asset::max_amount - quantity.amount, "AMM QRC escrow overflow");
                esc_tbl.modify(esc_it, eosio::same_payer, [&](auto& r) { r.qrc_units += quantity.amount; });
            } else {
                eosio::check(esc_it->spax_units <= eosio::asset::max_amount - quantity.amount, "AMM SPAX escrow overflow");
                esc_tbl.modify(esc_it, eosio::same_payer, [&](auto& r) { r.spax_units += quantity.amount; });
            }
        }
        return;
    }

    // 4. 1-Step Constant-Product AMM Swap (`swapqrc` or `swapqrc:<min_out>`)
    if (memo == "swapqrc" || memo.rfind("swapqrc:", 0U) == 0U) {
        const int64_t min_out = (memo == "swapqrc")
            ? 1LL
            : parse_positive_i64_str(memo.substr(8U), "invalid swapqrc min_out");
        ammstate_singleton amm_tbl(get_self(), get_self().value);
        auto amm = amm_tbl.get_or_default(amm_state_row{});
        ammstats_singleton stats_tbl(get_self(), get_self().value);
        auto stats = stats_tbl.get_or_default(amm_stats_row{});

        const eosio::asset out_asset = execute_amm_swap_internal(amm, stats, quantity, min_out, now_sec());
        amm_tbl.set(amm, get_self());
        stats_tbl.set(stats, get_self());

        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "transfer"_n,
            std::make_tuple(
                get_self(),
                from,
                out_asset,
                std::string(quantity.symbol == SPAX_SYMBOL ? "Quantelope REX SPAX->QRC AMM swap" : "Quantelope REX QRC->SPAX AMM swap")
            )
        ).send();
        return;
    }

    // 5. 1-Step Utility Credit Top-Up (`refillqrc` or `refillqrc:<beneficiary>[:<min_qrc_out_units>[:<min_credits>]]`)
    // Swaps SPAX -> QRC via REX AMM and forwards QRC to qrandom.para (`buycred_auto:<ben>[:<min_credits>]`)
    // so 100% of paid utility credits feed the 45/10/15/15/15 QRC waterfall (0 SPAX burned).
    if (memo == "refillqrc" || memo.rfind("refillqrc:", 0U) == 0U) {
        eosio::check(quantity.symbol == SPAX_SYMBOL, "refillqrc requires 4,SPAX input");
        eosio::name ben                = from;
        int64_t     min_out            = 1LL;
        int64_t     min_credits        = 0LL;
        bool        has_min_cr         = false;
        bool        unprotected_legacy = false;
        if (memo == "refillqrc") {
            unprotected_legacy = true;
        } else {
            const size_t colon2 = memo.find(':', 10U);
            if (colon2 == std::string::npos) {
                ben = parse_account_str(memo.substr(10U), "invalid refillqrc beneficiary account");
                unprotected_legacy = true;
            } else {
                ben = parse_account_str(
                    memo.substr(10U, colon2 - 10U), "invalid refillqrc beneficiary account"
                );
                const size_t colon3 = memo.find(':', colon2 + 1U);
                if (colon3 == std::string::npos) {
                    min_out = parse_positive_i64_str(
                        memo.substr(colon2 + 1U), "invalid refillqrc min_qrc_out_units"
                    );
                    eosio::check(min_out > 0LL, "invalid refillqrc min_qrc_out_units");
                } else {
                    eosio::check(
                        memo.find(':', colon3 + 1U) == std::string::npos,
                        "expected refillqrc:<beneficiary>:<min_qrc_out_units>:<min_credits>"
                    );
                    min_out = parse_positive_i64_str(
                        memo.substr(colon2 + 1U, colon3 - colon2 - 1U),
                        "invalid refillqrc min_qrc_out_units"
                    );
                    min_credits = parse_positive_i64_str(
                        memo.substr(colon3 + 1U),
                        "invalid refillqrc min_credits"
                    );
                    eosio::check(min_out > 0LL, "invalid refillqrc min_qrc_out_units");
                    eosio::check(min_credits > 0LL, "invalid refillqrc min_credits");
                    has_min_cr = true;
                }
            }
        }

        (void)unprotected_legacy;
        ammstate_singleton amm_tbl(get_self(), get_self().value);
        auto amm = amm_tbl.get_or_default(amm_state_row{});
        ammstats_singleton stats_tbl(get_self(), get_self().value);
        auto stats = stats_tbl.get_or_default(amm_stats_row{});

        const eosio::asset out_qrc = execute_amm_swap_internal(amm, stats, quantity, min_out, now_sec());
        amm_tbl.set(amm, get_self());
        stats_tbl.set(stats, get_self());

        std::string qrp_memo = std::string("buycred_auto:") + ben.to_string();
        if (has_min_cr) {
            qrp_memo += ":" + std::to_string(min_credits);
        }

        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "transfer"_n,
            std::make_tuple(
                get_self(),
                cfg.qrandom_contract,
                out_qrc,
                qrp_memo
            )
        ).send();
        return;
    }

    // 6. 1-Step 24h PowerUp CPU/NET Rental (`powerup:<receiver>:<cpu_u>:<net_u>`)
    // Accepts SPAX directly OR QRC (auto-swapped QRC -> SPAX via built-in REX AMM!).
    if (memo.rfind("powerup:", 0U) == 0U) {
        const size_t p1 = memo.find(':', 8U);
        eosio::check(p1 != std::string::npos, "expected powerup:<receiver>:<cpu_units>:<net_units>");
        const size_t p2 = memo.find(':', p1 + 1U);
        eosio::check(p2 != std::string::npos, "expected powerup:<receiver>:<cpu_units>:<net_units>");

        const eosio::name receiver = parse_account_str(
            memo.substr(8U, p1 - 8U), "invalid powerup receiver account"
        );
        const int64_t cpu_w = parse_positive_i64_str(
            memo.substr(p1 + 1U, p2 - p1 - 1U), "invalid powerup cpu_units"
        );
        const int64_t net_w = parse_positive_i64_str(
            memo.substr(p2 + 1U), "invalid powerup net_units"
        );

        rexpool_singleton pool_tbl(get_self(), get_self().value);
        auto pool = pool_tbl.get_or_default(rex_pool_row{});
        (void)expire_overdue_loans_internal(cfg, pool, AUTO_EXPIRE_LAZY_LIMIT);

        const int64_t fee_spax = compute_rental_fee_spax(cfg, pool, cpu_w, net_w);

        int64_t paid_spax = 0LL;
        if (quantity.symbol == SPAX_SYMBOL) {
            paid_spax = quantity.amount;
        } else {
            // Auto-swap QRC -> SPAX through built-in REX AMM to pay REX stakers in SPAX
            ammstate_singleton amm_tbl(get_self(), get_self().value);
            auto amm = amm_tbl.get_or_default(amm_state_row{});
            ammstats_singleton stats_tbl(get_self(), get_self().value);
            auto stats = stats_tbl.get_or_default(amm_stats_row{});
            const eosio::asset spax_out = execute_amm_swap_internal(amm, stats, quantity, fee_spax, now_sec());
            amm_tbl.set(amm, get_self());
            stats_tbl.set(stats, get_self());
            paid_spax = spax_out.amount;
        }

        eosio::check(paid_spax >= fee_spax, "payment insufficient for 24h REX powerup rental fee");
        open_powerup_loan_internal(cfg, pool, from, receiver, cpu_w, net_w, fee_spax, get_self());
        pool_tbl.set(pool, get_self());

        const int64_t refund_spax = paid_spax - fee_spax;
        if (refund_spax > 0LL) {
            eosio::action(
                eosio::permission_level{get_self(), "active"_n},
                cfg.token_contract,
                "transfer"_n,
                std::make_tuple(
                    get_self(),
                    from,
                    eosio::asset(refund_spax, SPAX_SYMBOL),
                    std::string("Quantelope REX powerup change refund")
                )
            ).send();
        }
        return;
    }

    // 7. Direct REX Staking (`rex_stake` or `rex_stake:<self>`)
    if (memo == "rex_stake" || memo.rfind("rex_stake:", 0U) == 0U) {
        eosio::check(quantity.symbol == SPAX_SYMBOL, "rex_stake requires 4,SPAX");
        const eosio::name ben = (memo == "rex_stake")
            ? from
            : parse_account_str(memo.substr(10U), "invalid rex_stake beneficiary account");
        eosio::check(
            ben == from,
            "third-party rex_stake disabled to prevent maturity-reset griefing; transfer SPAX or use rex_fund:<beneficiary>"
        );
        stake_rex_internal(cfg, ben, quantity.amount, get_self());
        return;
    }

    // 8. REX Liquid Fund Deposit (`rex_fund` or `rex_fund:<beneficiary>`)
    if (memo == "rex_fund" || memo.rfind("rex_fund:", 0U) == 0U) {
        eosio::check(quantity.symbol == SPAX_SYMBOL, "rex_fund requires 4,SPAX");
        const eosio::name ben = (memo == "rex_fund")
            ? from
            : parse_account_str(memo.substr(9U), "invalid rex_fund beneficiary account");
        eosio::check(ben != "eosio.null"_n, "cannot fund eosio.null");
        rexbal_table bals(get_self(), get_self().value);
        auto it = bals.find(ben.value);
        if (it == bals.end()) {
            bals.emplace(get_self(), [&](auto& r) {
                r.owner        = ben;
                r.rex_shares   = 0LL;
                r.deposit_spax = quantity.amount;
                r.matured_at   = eosio::time_point_sec(0U);
            });
        } else {
            eosio::check(it->deposit_spax <= eosio::asset::max_amount - quantity.amount, "deposit_spax overflow");
            bals.modify(it, eosio::same_payer, [&](auto& r) {
                r.deposit_spax += quantity.amount;
            });
        }
        return;
    }

    eosio::check(
        false,
        "unknown eosio.rex memo: expected rex_stake, rex_fund, ramfee_rex_pool, powerup:<rx>:<cpu>:<net>, swapqrc[:min], refillqrc[:ben[:min_qrc_out[:min_credits]]], amm_in[:ben], or amm_seed"
    );
}

} // namespace quantelope_rex
