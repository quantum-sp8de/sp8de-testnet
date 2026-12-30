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
    {
        external::token_accounts_view_table t("eosio.token"_n, "eosio.rex"_n.value);
        while (t.begin() != t.end()) t.erase(t.begin());
    }
}

void set_mock_rex_token_balance(eosio::symbol sym, int64_t units) {
    external::token_accounts_view_table t("eosio.token"_n, "eosio.rex"_n.value);
    auto it = t.find(sym.code().raw());
    if (it == t.end()) {
        t.emplace("eosio.token"_n, [&](auto& r) {
            r.balance = eosio::asset(units, sym);
        });
    } else {
        t.modify(it, eosio::same_payer, [&](auto& r) {
            r.balance = eosio::asset(units, sym);
        });
    }
}

void add_mock_rex_token_balance(eosio::asset qty) {
    external::token_accounts_view_table t("eosio.token"_n, "eosio.rex"_n.value);
    auto it = t.find(qty.symbol.code().raw());
    const int64_t cur = (it == t.end()) ? 0LL : it->balance.amount;
    set_mock_rex_token_balance(qty.symbol, cur + qty.amount);
}

void bootstrap_rex_and_amm(quantelope_rex_contract& rex) {
    eosio::test_env::set_auth("eosio.rex"_n);
    rex.initrex("spade.admin"_n, "eosio"_n, "eosio.token"_n, "qrandom.para"_n);

    // Seed 92,922.7739 QRC and 107,640.0000 SPAX (live testnet reserves)
    quantelope_rex_contract notify_tok("eosio.rex"_n, "eosio.token"_n);
    add_mock_rex_token_balance(eosio::asset(929227739LL, QRC_SYMBOL));
    notify_tok.on_transfer("spade.admin"_n, "eosio.rex"_n, eosio::asset(929227739LL, QRC_SYMBOL), "amm_seed");
    add_mock_rex_token_balance(eosio::asset(1076400000LL, SPAX_SYMBOL));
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

void test_high1_rex_stake_griefing_and_medium4_refillqrc_slippage() {
    reset_rex_env(1790000000U);
    quantelope_rex_contract rex("eosio.rex"_n, "eosio.rex"_n);
    quantelope_rex_contract notify_tok("eosio.rex"_n, "eosio.token"_n);
    bootstrap_rex_and_amm(rex);

    // 1. HIGH-1: Alice stakes 100.0000 SPAX -> matured_at = 1790000000 + 72h
    notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "rex_stake");
    rexbal_table bals("eosio.rex"_n, "eosio.rex"_n.value);
    const uint32_t alice_mat_orig = bals.get("alice"_n.value).matured_at.sec_since_epoch();

    // Advance 71 hours -> third-party attacker attempts 1.0000 SPAX `rex_stake:alice` maturity-reset griefing -> MUST REVERT!
    eosio::test_env::mock_now_sec() = 1790000000U + DEFAULT_MATURITY_SEC - 3600U;
    eosio::check(expect_throws_containing([&]() {
        notify_tok.on_transfer("attacker"_n, "eosio.rex"_n, eosio::asset(10000LL, SPAX_SYMBOL), "rex_stake:alice");
    }, "third-party rex_stake disabled"), "[HIGH-1] third-party rex_stake:<victim> must revert");

    // Alice's matured_at is untouched; third-party `rex_fund:alice` still works without modifying matured_at!
    notify_tok.on_transfer("bob"_n, "eosio.rex"_n, eosio::asset(50000LL, SPAX_SYMBOL), "rex_fund:alice");
    eosio::check(bals.get("alice"_n.value).matured_at.sec_since_epoch() == alice_mat_orig,
                 "[HIGH-1] Alice matured_at must remain unchanged");
    eosio::check(bals.get("alice"_n.value).deposit_spax == 50000LL,
                 "[HIGH-1] third-party rex_fund:alice must credit deposit_spax");

    // Advance past 72h -> Alice sells her shares cleanly!
    eosio::test_env::mock_now_sec() = 1790000000U + DEFAULT_MATURITY_SEC + 1U;
    eosio::test_env::set_auth("alice"_n);
    rex.sellrex("alice"_n, bals.get("alice"_n.value).rex_shares);

    // Self rex_stake:alice still works AND never moves matured_at backwards even if maturity_sec shrinks
    notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "rex_stake:alice");
    const uint32_t long_mat = bals.get("alice"_n.value).matured_at.sec_since_epoch();
    eosio::test_env::set_auth("spade.admin"_n);
    rex.setrexcfg("spade.admin"_n, DEFAULT_RENTAL_PERIOD_SEC, 3600U, DEFAULT_MIN_REX_DEPOSIT_UNITS,
                  DEFAULT_CPU_RENTAL_FEE_BPS, DEFAULT_NET_RENTAL_FEE_BPS, DEFAULT_MAX_UTILIZATION_BPS);
    notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(100000LL, SPAX_SYMBOL), "rex_stake");
    eosio::check(bals.get("alice"_n.value).matured_at.sec_since_epoch() == long_mat,
                 "[HIGH-1] matured_at must remain monotonic when maturity_sec decreases");

    // 2. MEDIUM-4: `refillqrc[:ben[:min_qrc_out_units]]` backwards-compatibility + slippage floor + malformed rejection
    eosio::test_env::clear_dispatched_actions();
    notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "refillqrc:charlie:500000");
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U,
                 "[MEDIUM-4] refillqrc with satisfiable min_out must succeed");
    {
        auto rf = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(
            eosio::test_env::dispatched_actions()[0].packed_args
        );
        eosio::check(std::get<2>(rf).amount >= 500000LL && std::get<3>(rf) == "buycred_auto:charlie",
                     "[MEDIUM-4] refillqrc:charlie:<min> must forward buycred_auto:charlie");
    }

    eosio::check(expect_throws_containing([&]() {
        notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "refillqrc:charlie:999999999");
    }, "slippage"), "[MEDIUM-4] refillqrc above output must revert on slippage");

    eosio::check(expect_throws([&]() {
        notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "refillqrc:charlie:");
    }), "[MEDIUM-4] trailing colon without min_out must revert");

    eosio::check(expect_throws([&]() {
        notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "refillqrc:charlie:0");
    }), "[MEDIUM-4] zero min_out must revert");

    eosio::check(expect_throws([&]() {
        notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "refillqrc:charlie:abc");
    }), "[MEDIUM-4] non-numeric min_out must revert");

    // 4-part refillqrc:<ben>:<min_qrc_out>:<min_credits> forwards buycred_auto:<ben>:<min_credits>
    eosio::test_env::clear_dispatched_actions();
    notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "refillqrc:charlie:500000:10");
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U, "[W2-P1] 4-part refillqrc must forward 1 transfer");
    {
        auto rf4 = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(
            eosio::test_env::dispatched_actions()[0].packed_args
        );
        eosio::check(std::get<3>(rf4) == "buycred_auto:charlie:10",
                     "[W2-P1] 4-part refillqrc must forward buycred_auto:charlie:10");
    }
    eosio::check(expect_throws([&]() {
        notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "refillqrc:charlie:500000:0");
    }), "[W2-P1] zero min_credits must revert");
    eosio::check(expect_throws([&]() {
        notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(1000000LL, SPAX_SYMBOL), "refillqrc:charlie:500000:10:99");
    }), "[W2-P1] extra colon in refillqrc must revert");
}

void test_wave2_amminit_escrow_rental_scaling_pause_exits_twap_and_auditrex() {
    // 1. AMM init independent escrow debit & actual token balance backing invariant:
    //    (a) QRC-only escrow + SPAX direct seed; (b) SPAX-only escrow + QRC direct seed;
    //    (c) mixed partial escrow + direct seed; (d) insufficient balance / residual escrow double-claim attempt!
    {
        // (a) QRC-only escrow + SPAX direct seed
        reset_rex_env(1790000000U);
        quantelope_rex_contract rex("eosio.rex"_n, "eosio.rex"_n);
        quantelope_rex_contract notify_tok("eosio.rex"_n, "eosio.token"_n);
        eosio::test_env::set_auth("eosio.rex"_n);
        rex.initrex("spade.admin"_n, "eosio"_n, "eosio.token"_n, "qrandom.para"_n);

        add_mock_rex_token_balance(eosio::asset(10000000LL, QRC_SYMBOL));
        notify_tok.on_transfer("spade.admin"_n, "eosio.rex"_n, eosio::asset(10000000LL, QRC_SYMBOL), "amm_in");
        add_mock_rex_token_balance(eosio::asset(20000000LL, SPAX_SYMBOL));
        notify_tok.on_transfer("spade.admin"_n, "eosio.rex"_n, eosio::asset(20000000LL, SPAX_SYMBOL), "amm_seed");

        eosio::test_env::set_auth("spade.admin"_n);
        rex.amminit("spade.admin"_n, eosio::asset(10000000LL, QRC_SYMBOL), eosio::asset(20000000LL, SPAX_SYMBOL), 30U);
        ammescrow_table esc("eosio.rex"_n, "eosio.rex"_n.value);
        eosio::check(esc.get("spade.admin"_n.value).qrc_units == 0LL && esc.get("spade.admin"_n.value).spax_units == 0LL,
                     "[W2-AMM] QRC-only escrow must be debited to 0 on amminit (no double-withdrawal)");
        rex.auditrex("spade.admin"_n);
    }
    {
        // (b) SPAX-only escrow + QRC direct seed + third-party residual escrow without extra token backing MUST REVERT!
        reset_rex_env(1790000000U);
        quantelope_rex_contract rex("eosio.rex"_n, "eosio.rex"_n);
        quantelope_rex_contract notify_tok("eosio.rex"_n, "eosio.token"_n);
        eosio::test_env::set_auth("eosio.rex"_n);
        rex.initrex("spade.admin"_n, "eosio"_n, "eosio.token"_n, "qrandom.para"_n);

        add_mock_rex_token_balance(eosio::asset(10000000LL, QRC_SYMBOL));
        notify_tok.on_transfer("bob"_n, "eosio.rex"_n, eosio::asset(10000000LL, QRC_SYMBOL), "amm_in");
        add_mock_rex_token_balance(eosio::asset(20000000LL, SPAX_SYMBOL));
        notify_tok.on_transfer("spade.admin"_n, "eosio.rex"_n, eosio::asset(20000000LL, SPAX_SYMBOL), "amm_in");

        // Admin tries to initialize AMM using Bob's escrowed 1,000 QRC without seeding admin QRC -> MUST REVERT!
        eosio::test_env::set_auth("spade.admin"_n);
        eosio::check(expect_throws_containing([&]() {
            rex.amminit("spade.admin"_n, eosio::asset(10000000LL, QRC_SYMBOL), eosio::asset(20000000LL, SPAX_SYMBOL), 30U);
        }, "QRC balance insufficient"), "[W2-AMM] amminit must reject when residual third-party escrow claims the QRC");

        // Once admin actually transfers 1,000 QRC via amm_seed (mixed SPAX escrow + QRC seed), amminit succeeds and auditrex passes!
        add_mock_rex_token_balance(eosio::asset(10000000LL, QRC_SYMBOL));
        notify_tok.on_transfer("spade.admin"_n, "eosio.rex"_n, eosio::asset(10000000LL, QRC_SYMBOL), "amm_seed");
        rex.amminit("spade.admin"_n, eosio::asset(10000000LL, QRC_SYMBOL), eosio::asset(20000000LL, SPAX_SYMBOL), 30U);
        ammescrow_table esc("eosio.rex"_n, "eosio.rex"_n.value);
        eosio::check(esc.get("spade.admin"_n.value).spax_units == 0LL && esc.get("bob"_n.value).qrc_units == 10000000LL,
                     "[W2-AMM] admin SPAX escrow debited to 0 while Bob's 1,000 QRC escrow stays intact and backed");
        rex.auditrex("spade.admin"_n);
    }

    // 2. Rental period fee scaling (1h / 24h / 30d), maturity_sec=0 rejection, pause-safe exits, addammliq2/remammliq2, sampletwap & auditrex shortfall!
    reset_rex_env(1790000000U);
    quantelope_rex_contract rex("eosio.rex"_n, "eosio.rex"_n);
    quantelope_rex_contract notify_tok("eosio.rex"_n, "eosio.token"_n);
    bootstrap_rex_and_amm(rex);

    // Zero maturity MUST be rejected by setrexcfg!
    eosio::test_env::set_auth("spade.admin"_n);
    eosio::check(expect_throws_containing([&]() {
        rex.setrexcfg("spade.admin"_n, DEFAULT_RENTAL_PERIOD_SEC, 0U, DEFAULT_MIN_REX_DEPOSIT_UNITS,
                      DEFAULT_CPU_RENTAL_FEE_BPS, DEFAULT_NET_RENTAL_FEE_BPS, DEFAULT_MAX_UTILIZATION_BPS);
    }, "zero maturity forbidden"), "[W2-REX] maturity_sec=0 must revert");

    // Seed REX pool with 10,000.0000 SPAX + Alice deposit_spax 5,000.0000 SPAX
    add_mock_rex_token_balance(eosio::asset(100000000LL, SPAX_SYMBOL));
    notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(100000000LL, SPAX_SYMBOL), "rex_stake");
    add_mock_rex_token_balance(eosio::asset(50000000LL, SPAX_SYMBOL));
    notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(50000000LL, SPAX_SYMBOL), "rex_fund");

    // Measure 1h (3600s), 24h (86400s), and 30d (2592000s) rental fees on identical pool state for 1,000.0000 SPAX CPU
    auto quote_via_loan = [&](uint32_t period_sec) -> int64_t {
        eosio::test_env::set_auth("spade.admin"_n);
        rex.setrexcfg("spade.admin"_n, period_sec, DEFAULT_MATURITY_SEC, DEFAULT_MIN_REX_DEPOSIT_UNITS,
                      DEFAULT_CPU_RENTAL_FEE_BPS, DEFAULT_NET_RENTAL_FEE_BPS, DEFAULT_MAX_UTILIZATION_BPS);
        rexbal_table bals("eosio.rex"_n, "eosio.rex"_n.value);
        const int64_t pre = bals.get("alice"_n.value).deposit_spax;
        eosio::test_env::set_auth("alice"_n);
        rex.powerup("alice"_n, "bob"_n, 10000000LL, 0LL, eosio::asset(50000000LL, SPAX_SYMBOL));
        const int64_t post = bals.get("alice"_n.value).deposit_spax;
        // Advance past period_sec and expire loan so pool utilization resets cleanly!
        eosio::test_env::mock_now_sec() += period_sec + 1U;
        rex.expireloans("alice"_n, 10U);
        return pre - post;
    };
    const int64_t fee_1h  = quote_via_loan(3600U);
    const int64_t fee_24h = quote_via_loan(86400U);
    const int64_t fee_30d = quote_via_loan(2592000U);
    // 24h fee is ~24x 1h fee, and 30d fee is ~30x 24h fee!
    eosio::check(fee_1h > MIN_RENTAL_FEE_UNITS && fee_24h >= fee_1h * 23LL && fee_24h <= fee_1h * 25LL,
                 "[W2-REX] 24h rental fee must scale ~24x relative to 1h fee");
    eosio::check(fee_30d >= fee_24h * 29LL && fee_30d <= fee_24h * 31LL,
                 "[W2-REX] 30d rental fee must scale ~30x relative to 24h fee");

    // Sub-floor minimum fee scaling (1 unit CPU rental -> ceil(100 * period / 86400) = 5 / 100 / 3000 units)
    auto quote_tiny_loan = [&](uint32_t period_sec) -> int64_t {
        eosio::test_env::set_auth("spade.admin"_n);
        rex.setrexcfg("spade.admin"_n, period_sec, DEFAULT_MATURITY_SEC, DEFAULT_MIN_REX_DEPOSIT_UNITS,
                      DEFAULT_CPU_RENTAL_FEE_BPS, DEFAULT_NET_RENTAL_FEE_BPS, DEFAULT_MAX_UTILIZATION_BPS);
        rexbal_table bals("eosio.rex"_n, "eosio.rex"_n.value);
        const int64_t pre = bals.get("alice"_n.value).deposit_spax;
        eosio::test_env::set_auth("alice"_n);
        rex.powerup("alice"_n, "bob"_n, 1LL, 0LL, eosio::asset(50000LL, SPAX_SYMBOL));
        const int64_t post = bals.get("alice"_n.value).deposit_spax;
        eosio::test_env::mock_now_sec() += period_sec + 1U;
        rex.expireloans("alice"_n, 10U);
        return pre - post;
    };
    eosio::check(
        quote_tiny_loan(3600U) == 5LL && quote_tiny_loan(86400U) == 100LL && quote_tiny_loan(2592000U) == 3000LL,
        "[W2.1-REX] minimum rental fee floor must scale proportionally across 1h (5), 24h (100), and 30d (3000)"
    );
    eosio::test_env::set_auth("spade.admin"_n);
    rex.setrexcfg("spade.admin"_n, DEFAULT_RENTAL_PERIOD_SEC, DEFAULT_MATURITY_SEC, DEFAULT_MIN_REX_DEPOSIT_UNITS,
                  DEFAULT_CPU_RENTAL_FEE_BPS, DEFAULT_NET_RENTAL_FEE_BPS, DEFAULT_MAX_UTILIZATION_BPS);

    // addammliq2 and remammliq2 slippage floors
    add_mock_rex_token_balance(eosio::asset(5000000LL, QRC_SYMBOL));
    notify_tok.on_transfer("bob"_n, "eosio.rex"_n, eosio::asset(5000000LL, QRC_SYMBOL), "amm_in");
    add_mock_rex_token_balance(eosio::asset(10000000LL, SPAX_SYMBOL));
    notify_tok.on_transfer("bob"_n, "eosio.rex"_n, eosio::asset(10000000LL, SPAX_SYMBOL), "amm_in");
    eosio::test_env::set_auth("bob"_n);
    eosio::check(expect_throws_containing([&]() {
        rex.addammliq2("bob"_n, eosio::asset(5000000LL, QRC_SYMBOL), eosio::asset(10000000LL, SPAX_SYMBOL), 999999999999LL);
    }, "min_shares"), "[W2-AMM] addammliq2 must revert when minted shares < min_shares");
    rex.addammliq2("bob"_n, eosio::asset(5000000LL, QRC_SYMBOL), eosio::asset(10000000LL, SPAX_SYMBOL), 1000LL);
    ammlps_table lps("eosio.rex"_n, "eosio.rex"_n.value);
    const int64_t bob_shares = lps.get("bob"_n.value).lp_shares;

    // Pause contract: new risk MUST revert, while user exits (sellrex, withdrawrex, remammliq2, withdrawesc) MUST SUCCEED!
    eosio::test_env::set_auth("spade.admin"_n);
    rex.setrexpause("spade.admin"_n, true);
    eosio::check(expect_throws_containing([&]() {
        notify_tok.on_transfer("bob"_n, "eosio.rex"_n, eosio::asset(10000LL, SPAX_SYMBOL), "rex_stake");
    }, "paused"), "[W2-PAUSE] rex_stake must revert while paused");
    eosio::check(expect_throws_containing([&]() {
        notify_tok.on_transfer("bob"_n, "eosio.rex"_n, eosio::asset(10000LL, SPAX_SYMBOL), "swapqrc:1");
    }, "paused"), "[W2-PAUSE] swapqrc must revert while paused");

    // Exits succeed while paused (advance past Alice maturity first)
    eosio::test_env::mock_now_sec() += DEFAULT_MATURITY_SEC + 10U;
    eosio::test_env::set_auth("alice"_n);
    rex.sellrex("alice"_n, 100000LL);
    rex.withdrawrex("alice"_n, eosio::asset(10000LL, SPAX_SYMBOL));
    eosio::test_env::set_auth("bob"_n);
    eosio::check(expect_throws_containing([&]() {
        rex.remammliq2("bob"_n, bob_shares, eosio::asset(999999999LL, QRC_SYMBOL), eosio::asset(1LL, SPAX_SYMBOL));
    }, "min_qrc"), "[W2-AMM] remammliq2 must enforce min_qrc/min_spax");
    rex.remammliq2("bob"_n, bob_shares, eosio::asset(1LL, QRC_SYMBOL), eosio::asset(1LL, SPAX_SYMBOL));
    ammescrow_table esc("eosio.rex"_n, "eosio.rex"_n.value);
    if (esc.find("bob"_n.value) != esc.end() && esc.get("bob"_n.value).spax_units > 0LL) {
        rex.withdrawesc("bob"_n, eosio::asset(esc.get("bob"_n.value).spax_units, SPAX_SYMBOL));
    }

    // Permissionless sampletwap updates last_twap_ts & caps single post-idle EMA step at <=25% (900/3600),
    // and enforces >= 300s spacing against rapid spam!
    eosio::test_env::set_auth("spade.admin"_n);
    rex.setrexpause("spade.admin"_n, false);
    // Move spot reserves before idle window so spot != prev_twap
    add_mock_rex_token_balance(eosio::asset(100000000LL, SPAX_SYMBOL));
    notify_tok.on_transfer("alice"_n, "eosio.rex"_n, eosio::asset(100000000LL, SPAX_SYMBOL), "swapqrc:1");
    ammstate_singleton amm_tbl("eosio.rex"_n, "eosio.rex"_n.value);
    const uint64_t twap_pre_idle = amm_tbl.get().twap_qrc_per_spax_e8;
    const uint64_t spot_post_swap = static_cast<uint64_t>(
        (static_cast<__uint128_t>(amm_tbl.get().qrc_reserve) * 100000000ULL) /
        static_cast<__uint128_t>(amm_tbl.get().spax_reserve)
    );
    eosio::check(spot_post_swap < twap_pre_idle, "[W2.1-TWAP] spot must differ from pre-idle TWAP");

    const uint32_t idle_ts = eosio::test_env::mock_now_sec() + 7200U; // > 1h idle
    eosio::test_env::mock_now_sec() = idle_ts;
    eosio::test_env::set_auth("keeper"_n);
    rex.sampletwap("keeper"_n);
    const uint64_t twap_after_one_sample = amm_tbl.get().twap_qrc_per_spax_e8;
    const uint64_t expected_25pct_blend = static_cast<uint64_t>(
        (static_cast<__uint128_t>(twap_pre_idle) * 2700ULL + static_cast<__uint128_t>(spot_post_swap) * 900ULL) / 3600ULL
    );
    eosio::check(
        amm_tbl.get().last_twap_ts.sec_since_epoch() == idle_ts &&
        twap_after_one_sample == expected_25pct_blend &&
        twap_after_one_sample > spot_post_swap,
        "[W2.1-TWAP] single sampletwap after >=1h idle must blend at most 25% (never snap 100% to manipulated spot)"
    );
    eosio::test_env::mock_now_sec() = idle_ts + 60U; // < 300s spacing!
    eosio::check(expect_throws_containing([&]() {
        rex.sampletwap("keeper"_n);
    }, "300s spacing"), "[W2.1-TWAP] sampletwap within <300s must revert");

    // auditrex authorization guard: random permissionless caller MUST be rejected (anti-DoS)!
    eosio::check(expect_throws_containing([&]() {
        rex.auditrex("keeper"_n);
    }, "auditrex requires admin"), "[W2.1-DOS] unauthorized auditrex caller must revert");

    // HIGH: Open an active PowerUp loan (pool.total_lent_spax > 0) and prove auditrex requires BOTH unlent AND lent SPAX!
    eosio::test_env::set_auth("alice"_n);
    rex.powerup("alice"_n, "bob"_n, 25000000LL, 5000000LL, eosio::asset(10000000LL, SPAX_SYMBOL)); // 3,000.0000 SPAX lent!
    rexpool_singleton p_tbl("eosio.rex"_n, "eosio.rex"_n.value);
    eosio::check(p_tbl.get().total_lent_spax == 30000000LL, "[W2.1-HIGH] active loan must set total_lent_spax == 3,000.0000 SPAX");

    // Sync exact backing balance (AMM + unlent + lent + escrow + deposit_spax) -> auditrex passes!
    {
        int64_t esc_q = 0, esc_s = 0, dep_s = 0;
        for (const auto& r : ammescrow_table("eosio.rex"_n, "eosio.rex"_n.value)) {
            esc_q += r.qrc_units;
            esc_s += r.spax_units;
        }
        for (const auto& r : rexbal_table("eosio.rex"_n, "eosio.rex"_n.value)) {
            dep_s += r.deposit_spax;
        }
        const int64_t exact_qrc  = amm_tbl.get().qrc_reserve + esc_q;
        const int64_t exact_spax = amm_tbl.get().spax_reserve + p_tbl.get().total_unlent_spax + p_tbl.get().total_lent_spax + esc_s + dep_s;
        set_mock_rex_token_balance(QRC_SYMBOL, exact_qrc);
        set_mock_rex_token_balance(SPAX_SYMBOL, exact_spax);
        eosio::test_env::set_auth("spade.admin"_n);
        rex.auditrex("spade.admin"_n);

        // Removing total_lent_spax (or even 1 single unit of lent SPAX!) MUST cause auditrex to fail!
        set_mock_rex_token_balance(SPAX_SYMBOL, exact_spax - 1LL);
        eosio::check(expect_throws_containing([&]() {
            rex.auditrex("spade.admin"_n);
        }, "auditrex shortfall"), "[W2.1-HIGH] auditrex must fail when SPAX balance is short of total_lent_spax by even 1 unit");
        set_mock_rex_token_balance(SPAX_SYMBOL, exact_spax - p_tbl.get().total_lent_spax);
        eosio::check(expect_throws_containing([&]() {
            rex.auditrex("spade.admin"_n);
        }, "auditrex shortfall"), "[W2.1-HIGH] auditrex must include rexpool.total_lent_spax in SPAX custody requirement");
        set_mock_rex_token_balance(SPAX_SYMBOL, exact_spax);
        rex.auditrex("spade.admin"_n);

        // Wave-2.2 Governance Hygiene & Verifier Authority Check:
        //   1. Seed qrandom.para::config with a distinct rotated verifier (`"dao.verif"_n`) and rotated admin (`"dao.admin"_n`).
        //   2. Rotate rexconfig.admin_account to `"dao.admin"_n`.
        //   3. Assert `"dao.verif"_n` (qrandom verifier_account) and `"dao.admin"_n` SUCCEED on auditrex,
        //      while rotated-out legacy `"spade.admin"_n` and `"spade.ops"_n` BOTH REVERT!
        {
            external::qrandom_config_singleton_view qcfg_tbl("qrandom.para"_n, "qrandom.para"_n.value);
            external::qrandom_config_view qcfg{};
            qcfg.admin_account    = "dao.admin"_n;
            qcfg.verifier_account = "dao.verif"_n;
            qcfg_tbl.set(qcfg, "qrandom.para"_n);

            rexconfig_singleton rcfg_tbl("eosio.rex"_n, "eosio.rex"_n.value);
            auto rcfg = rcfg_tbl.get();
            rcfg.admin_account = "dao.admin"_n;
            rcfg_tbl.set(rcfg, "eosio.rex"_n);

            eosio::test_env::set_auth("dao.verif"_n);
            rex.auditrex("dao.verif"_n);
            eosio::test_env::set_auth("dao.admin"_n);
            rex.auditrex("dao.admin"_n);

            eosio::test_env::set_auth("spade.admin"_n);
            eosio::check(expect_throws_containing([&]() {
                rex.auditrex("spade.admin"_n);
            }, "auditrex requires admin, verifier, or system authority"),
                "[W2.2-AUTH] rotated-out spade.admin must NOT retain hardcoded auditrex authority");

            eosio::test_env::set_auth("spade.ops"_n);
            eosio::check(expect_throws_containing([&]() {
                rex.auditrex("spade.ops"_n);
            }, "auditrex requires admin, verifier, or system authority"),
                "[W2.2-AUTH] spade.ops must NOT hold hardcoded auditrex authority");

            // Restore spade.admin for final custody test below
            rcfg.admin_account = "spade.admin"_n;
            rcfg_tbl.set(rcfg, "eosio.rex"_n);
        }
    }

    // auditrex also detects QRC token custody shortfall loudly!
    set_mock_rex_token_balance(QRC_SYMBOL, 100LL);
    eosio::test_env::set_auth("spade.admin"_n);
    eosio::check(expect_throws_containing([&]() {
        rex.auditrex("spade.admin"_n);
    }, "auditrex shortfall"), "[W2-CUSTODY] auditrex must detect QRC token custody shortfall");
}

} // namespace

int main() {
    test_rex_staking_dead_shares_ramfee_and_maturity();
    test_powerup_spax_and_qrc_rentals_and_expiry();
    test_amm_dead_shares_twap_resistance_and_refillqrc();
    test_high1_rex_stake_griefing_and_medium4_refillqrc_slippage();
    test_wave2_amminit_escrow_rental_scaling_pause_exits_twap_and_auditrex();
    std::cout << "[PASS] quantelope_rex_host_tests: 5/5 test suites verified.\n";
    return 0;
}
