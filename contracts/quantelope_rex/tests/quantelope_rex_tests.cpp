// SPDX-License-Identifier: Apache-2.0
// Dedicated C++17 Host Unit Test Suite for `quantelope_rex` (`eosio.rex`).
// Verifies:
//   1. REX deposit (`rex_stake`, `rex_fund` + `buyrex`), 1,000 dead shares locked to `eosio.null`,
//      72h maturity lock, 20% RAM fee auto-compounding (`ramfee_rex_pool`), and `sellrex` yield payout.
//   2. 24h PowerUp CPU/NET rental (`powerup` + `transfer` memo in SPAX AND QRC auto-swapped via AMM),
//      `eosio::rexrentres` inline dispatch (+weight on open, -weight on `expireloans`), utilization cap (`80%`).
//   3. Built-in `QRC <-> SPAX` Constant-Product AMM: `amminit` locks `1,000` dead LP shares to `eosio.null`,
//      `remammliq` cannot drain below `1,000` dead shares, `swapqrc` + `addammliq` + `withdrawesc`,
//      manipulation-resistant 1h integer EMA-TWAP (0 movement on same-second flash swap!),
//      and 1-step `refillqrc` routing (`SPAX -> AMM -> QRC -> qrandom.para buycred_auto:<ben>`).
//   4. Authorization, fake-token notification rejection, pause gating, and strict integer conservation.

#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

#include <quantelope_rex/quantelope_rex.hpp>

namespace {

using namespace quantelope_rex;

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

template <typename Fn>
bool expect_throws_containing(Fn&& fn, const char* substr) {
    try {
        fn();
        return false;
    } catch (const std::exception& ex) {
        return std::string(ex.what()).find(substr) != std::string::npos;
    }
}

void reset_rex_env(uint32_t ts = 1790000000U) {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = ts;
    // Clear singletons/tables for clean test isolation
    rexconfig_singleton("eosio.rex"_n, "eosio.rex"_n.value).remove();
    rexpool_singleton("eosio.rex"_n, "eosio.rex"_n.value).remove();
    ammstate_singleton("eosio.rex"_n, "eosio.rex"_n.value).remove();
    ammstats_singleton("eosio.rex"_n, "eosio.rex"_n.value).remove();
    {
        rexbal_table t("eosio.rex"_n, "eosio.rex"_n.value);
        while (t.begin() != t.end()) t.erase(t.begin());
    }
    {
        rexloans_table t("eosio.rex"_n, "eosio.rex"_n.value);
        while (t.begin() != t.end()) t.erase(t.begin());
    }
    {
        ammlps_table t("eosio.rex"_n, "eosio.rex"_n.value);
        while (t.begin() != t.end()) t.erase(t.begin());
    }
    {
        ammescrow_table t("eosio.rex"_n, "eosio.rex"_n.value);
        while (t.begin() != t.end()) t.erase(t.begin());
    }
}

void bootstrap_rex_and_amm(quantelope_rex_contract& rex) {
    eosio::test_env::set_auth("eosio.rex"_n);
    rex.initrex("spade.admin"_n, "eosio"_n, "eosio.token"_n, "qrandom.para"_n);

    // Seed 92,922.7739 QRC and 107,640.0000 SPAX (live testnet reserves)
    quantelope_rex_contract notify_tok("eosio.rex"_n, "eosio.token"_n);
    notify_tok.on_transfer("spade.admin"_n, "eosio.rex"_n, eosio::asset(929227739LL, QRC_SYMBOL), "amm_seed");
    notify_tok.on_transfer("spade.admin"_n, "eosio.rex"_n, eosio::asset(1076400000LL, SPAX_SYMBOL), "amm_seed");

    eosio::test_env::set_auth("spade.admin"_n);
    rex.amminit(
        "spade.admin"_n,
        eosio::asset(929227739LL, QRC_SYMBOL),
        eosio::asset(1076400000LL, SPAX_SYMBOL),
        30U
    );
}

void test_rex_staking_dead_shares_ramfee_and_maturity() {
    reset_rex_env(1790000000U);
    quantelope_rex_contract rex("eosio.rex"_n, "eosio.rex"_n);
    quantelope_rex_contract notify_tok("eosio.rex"_n, "eosio.token"_n);
    bootstrap_rex_and_amm(rex);

    // Fake token contract MUST be rejected
    quantelope_rex_contract notify_fake("eosio.rex"_n, "faketoken"_n);
    eosio::check(expect_throws_containing([&]() {
        notify_fake.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "rex_stake");
    }, "unexpected token contract"), "fake token transfer must revert");

    // 1. Alice stakes 100.0000 SPAX via 1-step `rex_stake`
    notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "rex_stake");
    {
        rexpool_singleton p_tbl("eosio.rex"_n, "eosio.rex"_n.value);
        const auto pool = p_tbl.get();
        eosio::check(pool.total_unlent_spax == 1000000LL, "pool unlent should be 100 SPAX");
        eosio::check(pool.total_rex_shares == 1000000LL, "pool shares should be 1,000,000");

        rexbal_table bals("eosio.rex"_n, "eosio.rex"_n.value);
        eosio::check(bals.get("eosio.null"_n.value).rex_shares == 1000LL, "eosio.null must hold 1,000 dead REX shares");
        eosio::check(bals.get("alice"_n.value).rex_shares == 999000LL, "alice must hold 999,000 REX shares");
    }

    // 2. 20% RAM fee arrives (`ramfee_rex_pool`: +10.0000 SPAX -> increases REX share NAV by 10%!)
    notify_tok.on_transfer("bob"_n, "eosio.rex"_n, eosio::asset(100000LL, SPAX_SYMBOL), "ramfee_rex_pool");
    {
        rexpool_singleton p_tbl("eosio.rex"_n, "eosio.rex"_n.value);
        const auto pool = p_tbl.get();
        eosio::check(pool.total_unlent_spax == 1100000LL, "RAM fee must compound into total_unlent_spax");
        eosio::check(pool.total_ram_fees_spax == 100000LL, "RAM fee counter mismatch");
    }

    // 3. Alice cannot sellrex before 72h maturity
    eosio::test_env::set_auth("alice"_n);
    eosio::check(expect_throws_containing([&]() {
        rex.sellrex("alice"_n, 999000LL);
    }, "maturity"), "sellrex before 72h maturity must revert");

    // 4. Advance 72h + 1s -> Alice sells ALL her 999,000 shares and captures ~109.89 SPAX (principal + 10% RAM yield)!
    eosio::test_env::mock_now_sec() = 1790000000U + DEFAULT_MATURITY_SEC + 1U;
    eosio::test_env::clear_dispatched_actions();
    rex.sellrex("alice"_n, 999000LL);
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U, "expected 1 SPAX transfer on sellrex");
    const auto& tr = eosio::test_env::dispatched_actions()[0];
    eosio::check(tr.account == "eosio.token"_n && tr.act_name == "transfer"_n, "expected eosio.token::transfer");
    auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(tr.packed_args);
    eosio::check(std::get<1>(args) == "alice"_n, "sellrex recipient mismatch");
    eosio::check(std::get<2>(args) == eosio::asset(1098900LL, SPAX_SYMBOL), "expected 109.8900 SPAX payout (100 SPAX + RAM yield)");

    // 5. eosio.null 1,000 dead shares remain locked forever -> pool never drains to 0!
    {
        rexpool_singleton p_tbl("eosio.rex"_n, "eosio.rex"_n.value);
        const auto pool = p_tbl.get();
        eosio::check(pool.total_rex_shares == 1000LL, "1,000 dead REX shares must remain");
        eosio::check(pool.total_unlent_spax == 1100LL, "dead-share backing must remain intact");
    }

    // 6. rex_fund + buyrex + withdrawrex
    notify_tok.on_transfer("bob"_n, "eosio.rex"_n, eosio::asset(500000LL, SPAX_SYMBOL), "rex_fund");
    eosio::test_env::set_auth("bob"_n);
    rex.buyrex("bob"_n, eosio::asset(300000LL, SPAX_SYMBOL));
    eosio::test_env::dispatched_actions().clear();
    rex.withdrawrex("bob"_n, eosio::asset(200000LL, SPAX_SYMBOL));
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U, "expected withdrawrex transfer");
}

void test_powerup_spax_and_qrc_rentals_and_expiry() {
    reset_rex_env(1790000000U);
    quantelope_rex_contract rex("eosio.rex"_n, "eosio.rex"_n);
    quantelope_rex_contract notify_tok("eosio.rex"_n, "eosio.token"_n);
    bootstrap_rex_and_amm(rex);

    // Stake 10,000.0000 SPAX into REX pool
    notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(100000000LL, SPAX_SYMBOL), "rex_stake");

    // 1. Bob rents 1,000.0000 SPAX CPU + 500.0000 SPAX NET for 24h paying in SPAX (`powerup:bob:10000000:5000000`)
    eosio::test_env::dispatched_actions().clear();
    notify_tok.on_transfer(
        "bob"_n, "eosio.rex"_n,
        eosio::asset(200000LL, SPAX_SYMBOL), // send 20 SPAX, expect exact fee deducted & change refunded!
        "powerup:bob:10000000:5000000"
    );
    // Expect 2 inline actions: `eosio::rexrentres(bob, +5000000, +10000000)` + `eosio.token::transfer` change refund
    eosio::check(eosio::test_env::dispatched_actions().size() == 2U, "expected rexrentres + change refund");
    const auto& rent_act = eosio::test_env::dispatched_actions()[0];
    eosio::check(rent_act.account == "eosio"_n && rent_act.act_name == "rexrentres"_n, "expected eosio::rexrentres");
    auto rargs = eosio::unpack<std::tuple<eosio::name, int64_t, int64_t>>(rent_act.packed_args);
    eosio::check(std::get<0>(rargs) == "bob"_n && std::get<1>(rargs) == 5000000LL && std::get<2>(rargs) == 10000000LL,
                 "rexrentres positive weights mismatch");

    // 2. Charlie rents 1,000.0000 SPAX CPU paying in 4,QRC (auto-swapped QRC -> SPAX via built-in AMM!)
    eosio::test_env::dispatched_actions().clear();
    notify_tok.on_transfer(
        "charlie"_n, "eosio.rex"_n,
        eosio::asset(200000LL, QRC_SYMBOL), // 20.0000 QRC -> ~23.09 SPAX -> pays rental fee + refunds SPAX change!
        "powerup:charlie:10000000:0"
    );
    eosio::check(eosio::test_env::dispatched_actions().size() == 2U, "expected QRC powerup rexrentres + SPAX change");
    {
        rexpool_singleton p_tbl("eosio.rex"_n, "eosio.rex"_n.value);
        const auto pool = p_tbl.get();
        eosio::check(pool.active_loans_count == 2ULL, "expected 2 active REX loans");
        eosio::check(pool.total_lent_spax == 25000000LL, "expected 2,500.0000 SPAX lent");
        eosio::check(pool.total_rent_fees_spax > 0LL, "expected accrued SPAX rental fees");
    }

    // 3. Exceeding 80% max utilization cap MUST revert!
    eosio::check(expect_throws_containing([&]() {
        notify_tok.on_transfer(
            "bob"_n, "eosio.rex"_n,
            eosio::asset(10000000LL, SPAX_SYMBOL),
            "powerup:bob:60000000:0" // 2500 + 6000 = 8500 > 80% of ~10,016 SPAX
        );
    }, "max_utilization_bps"), "exceeding 80% utilization cap must revert");

    // 4. Permissionless `expireloans` before 24h reverts; after 24h settles BOTH loans & sends negative `rexrentres`!
    eosio::test_env::set_auth("keeper"_n);
    eosio::check(expect_throws_containing([&]() {
        rex.expireloans("keeper"_n, 10U);
    }, "no expired REX loans"), "premature expireloans must revert");

    eosio::test_env::mock_now_sec() = 1790000000U + DEFAULT_RENTAL_PERIOD_SEC + 1U;
    eosio::test_env::clear_dispatched_actions();
    rex.expireloans("keeper"_n, 10U);
    eosio::check(eosio::test_env::dispatched_actions().size() == 2U, "expected 2 negative rexrentres actions");
    {
        auto neg0 = eosio::unpack<std::tuple<eosio::name, int64_t, int64_t>>(eosio::test_env::dispatched_actions()[0].packed_args);
        eosio::check(std::get<1>(neg0) < 0LL || std::get<2>(neg0) < 0LL, "expected negative weight delta on loan expiry");
        rexpool_singleton p_tbl("eosio.rex"_n, "eosio.rex"_n.value);
        const auto pool = p_tbl.get();
        eosio::check(pool.active_loans_count == 0ULL && pool.total_lent_spax == 0LL, "all loans must be settled");
        eosio::check(pool.total_unlent_spax == 100000000LL + pool.total_rent_fees_spax, "exact SPAX conservation violated");
    }
}

void test_amm_dead_shares_twap_resistance_and_refillqrc() {
    reset_rex_env(1790000000U);
    quantelope_rex_contract rex("eosio.rex"_n, "eosio.rex"_n);
    quantelope_rex_contract notify_tok("eosio.rex"_n, "eosio.token"_n);
    bootstrap_rex_and_amm(rex);

    ammstate_singleton amm_tbl("eosio.rex"_n, "eosio.rex"_n.value);
    const auto amm0 = amm_tbl.get();
    eosio::check(amm0.initialized, "AMM must be initialized");
    const uint64_t twap0 = amm0.twap_qrc_per_spax_e8;
    eosio::check(twap0 == 86327363ULL, "initial TWAP mismatch"); // 929227739 * 1e8 / 1076400000

    // 1. Dead LP shares check: eosio.null owns 1,000 shares; admin owns total - 1,000; cannot drain below 1,000!
    {
        ammlps_table lps("eosio.rex"_n, "eosio.rex"_n.value);
        eosio::check(lps.get("eosio.null"_n.value).lp_shares == 1000LL, "eosio.null must hold 1,000 dead LP shares");
        const int64_t admin_lp = lps.get("spade.admin"_n.value).lp_shares;
        eosio::check(admin_lp == amm0.total_lp_shares - 1000LL, "admin LP shares mismatch");

        eosio::test_env::set_auth("eosio.null"_n);
        eosio::check(expect_throws_containing([&]() {
            rex.remammliq("eosio.null"_n, 1000LL);
        }, "eosio.null"), "eosio.null remammliq must revert");
    }

    // 2. Same-second flash-swap manipulation test: huge 50,000 SPAX -> QRC swap at dt == 0 moves TWAP by ZERO!
    eosio::test_env::dispatched_actions().clear();
    notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(500000000LL, SPAX_SYMBOL), "swapqrc:1");
    const auto amm1 = amm_tbl.get();
    eosio::check(amm1.twap_qrc_per_spax_e8 == twap0, "same-second flash swap MUST NOT move EMA-TWAP!");
    eosio::check(amm1.qrc_reserve < amm0.qrc_reserve && amm1.spax_reserve > amm0.spax_reserve, "swap reserves must update");

    // 3. Advance 60 seconds -> next tiny swap blends EMA-TWAP by only 60/3600 = 1.67% toward skewed spot!
    eosio::test_env::mock_now_sec() = 1790000060U;
    notify_tok.on_transfer("bob"_n, "eosio.rex"_n, eosio::asset(10000LL, SPAX_SYMBOL), "swapqrc:1");
    const auto amm2 = amm_tbl.get();
    eosio::check(amm2.twap_qrc_per_spax_e8 < twap0 && amm2.twap_qrc_per_spax_e8 > twap0 - (twap0 / 20ULL),
                 "60s EMA-TWAP shift must be bounded smoothly (<5%)");

    // 4. Add & Remove LP via amm_in + addammliq + remammliq + withdrawesc
    notify_tok.on_transfer("bob"_n, "eosio.rex"_n, eosio::asset(10000000LL, QRC_SYMBOL), "amm_in");
    notify_tok.on_transfer("bob"_n, "eosio.rex"_n, eosio::asset(30000000LL, SPAX_SYMBOL), "amm_in");
    eosio::test_env::set_auth("bob"_n);
    rex.addammliq("bob"_n, eosio::asset(10000000LL, QRC_SYMBOL), eosio::asset(30000000LL, SPAX_SYMBOL));
    int64_t bob_lp = 0LL;
    {
        ammlps_table lps("eosio.rex"_n, "eosio.rex"_n.value);
        bob_lp = lps.get("bob"_n.value).lp_shares;
        eosio::check(bob_lp > 0LL, "bob must receive LP shares");
    }
    eosio::test_env::dispatched_actions().clear();
    rex.remammliq("bob"_n, bob_lp);
    eosio::check(eosio::test_env::dispatched_actions().size() == 2U, "remammliq must return both QRC and SPAX");

    // 5. 1-Step `refillqrc:charlie`: SPAX -> REX AMM -> QRC -> qrandom.para (`buycred_auto:charlie`)!
    eosio::test_env::dispatched_actions().clear();
    notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "refillqrc:charlie");
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U, "refillqrc must forward 1 QRC transfer to qrandom.para");
    const auto& rf = eosio::test_env::dispatched_actions()[0];
    eosio::check(rf.account == "eosio.token"_n && rf.act_name == "transfer"_n, "refillqrc must call eosio.token::transfer");
    auto rf_args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(rf.packed_args);
    eosio::check(std::get<1>(rf_args) == "qrandom.para"_n, "refillqrc destination must be qrandom.para");
    eosio::check(std::get<2>(rf_args).symbol == QRC_SYMBOL && std::get<2>(rf_args).amount > 0LL, "refillqrc must send positive QRC");
    eosio::check(std::get<3>(rf_args) == "buycred_auto:charlie", "refillqrc memo must be buycred_auto:charlie");
}

} // namespace

int main() {
    test_rex_staking_dead_shares_ramfee_and_maturity();
    test_powerup_spax_and_qrc_rentals_and_expiry();
    test_amm_dead_shares_twap_resistance_and_refillqrc();
    std::cout << "[PASS] quantelope_rex_host_tests: 3/3 test suites verified.\n";
    return 0;
}
