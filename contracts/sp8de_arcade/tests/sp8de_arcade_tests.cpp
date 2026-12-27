// SPDX-License-Identifier: Apache-2.0
// Comprehensive Native C++17 Unit & Security Regression Tests for `sp8de_arcade` (`spade.arcade`).

#include <array>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include <qrandom_paradice/qrandom_paradice.hpp>
#include <sp8de_arcade/sp8de_arcade.hpp>

namespace {

using namespace sp8de_arcade;

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

void ensure_arcade_generator(eosio::name qrandom_acct, eosio::name gen) {
    external::qrandom_generators_table gtbl(qrandom_acct, qrandom_acct.value);
    if (gtbl.find(gen.value) == gtbl.end()) {
        gtbl.emplace(qrandom_acct, [&](auto& r) {
            r.owner             = gen;
            r.chip_id           = 2ULL;
            r.device_pubkey     = eosio::test_crypto::derive_pubkey_from_label(1U, "arc_gen", 7U);
            r.device_serial     = 802U;
            r.staked_spx_units  = 2000000000LL;
            r.quality_raw_bps   = 9975U;
            r.quality_eff_bps   = 9975U;
            r.quarantined       = false;
            r.unclaimed_rewards = eosio::asset(0LL, eosio::symbol("QRNG", 4));
        });
    }
}

void push_arcade_pool_entry(eosio::name qrandom_acct, eosio::name gen, uint64_t pid, uint32_t submitted_sec) {
    ensure_arcade_generator(qrandom_acct, gen);
    external::qrandom_randpool_table ptbl(qrandom_acct, qrandom_acct.value);
    const std::string tag = "arcade_pool_" + std::to_string(pid);
    ptbl.emplace(qrandom_acct, [&](auto& r) {
        r.pool_id       = pid;
        r.generator     = gen;
        r.generator_seq = pid;
        r.qvalue        = static_cast<uint16_t>((pid * 4243ULL) & 0xFFFFULL);
        r.digest        = eosio::sha256(tag.data(), static_cast<uint32_t>(tag.size()));
        r.submitted_at  = eosio::time_point_sec(submitted_sec);
        r.consumed      = false;
    });
}

void test_plinko_bit_deflections_and_crash_cdf_boundaries() {
    eosio::check(compute_plinko_bucket_from_bits16(0x0000U, 16U) == 0U, "all-0 bits must hit outer left bucket 0");
    eosio::check(compute_plinko_bucket_from_bits16(0xFFFFU, 16U) == 16U, "all-1 bits must hit outer right bucket 16");
    eosio::check(compute_plinko_bucket_from_bits16(0xAAAAU, 8U)  == 4U, "0xAA low 8 bits must hit center bucket 4");
    eosio::check(compute_plinko_bucket_from_bits16(0x0FFFU, 12U) == 12U, "12 one-bits must hit bucket 12");

    std::array<uint8_t, 32> zero_arr = {0U};
    eosio::check(
        derive_crash_multiplier_bps(eosio::checksum256(zero_arr), CRASH_DEFAULT_MAX_BPS) == CRASH_HOUSE_POINT_BPS,
        "h52 == 0 must resolve to 1.00x (10000 bps) instant house crash"
    );

    std::array<uint8_t, 32> max_arr{};
    max_arr.fill(0xFFU);
    eosio::check(
        derive_crash_multiplier_bps(eosio::checksum256(max_arr), 2500000U) == 2500000U,
        "extreme tail h52 must clamp cleanly to max_crash_mult_bps"
    );

    eosio::check(deterministic_elapsed_curve_bps(0U) == 10500U, "elapsed=0 curve cap mismatch");
    eosio::check(deterministic_elapsed_curve_bps(2U) == 17500U, "elapsed=2s curve cap mismatch");
    eosio::check(deterministic_elapsed_curve_bps(5U) == 35500U, "elapsed=5s curve cap mismatch");
}

eosio::signature sign_plinko_sess(
    const eosio::checksum256& chain_id,
    eosio::name               arc_acct,
    eosio::name               player,
    uint64_t                  table_id,
    uint64_t                  session_id,
    const char*               key_label,
    uint8_t                   rows,
    uint8_t                   risk_level,
    int64_t                   wager_spx,
    const eosio::checksum256& shares_commit = eosio::checksum256{}
) {
    const auto ph  = sp8de_game_sdk::compute_plinko_bet_payload_hash_v1(rows, risk_level, wager_spx, shares_commit);
    const auto dig = sp8de_game_sdk::compute_signed_session_action_digest_v1(
        chain_id, arc_acct, player, table_id, session_id,
        sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx, ph
    );
    return eosio::test_crypto::sign_digest_from_label(1U, key_label, std::strlen(key_label), dig, true);
}

eosio::signature sign_crash_sess(
    const eosio::checksum256& chain_id,
    eosio::name               arc_acct,
    eosio::name               player,
    uint64_t                  table_id,
    uint64_t                  session_id,
    const char*               key_label,
    uint64_t                  round_id,
    int64_t                   wager_spx,
    uint32_t                  target_cashout_bps
) {
    const auto ph  = sp8de_game_sdk::compute_crash_bet_payload_hash_v1(round_id, wager_spx, target_cashout_bps);
    const auto dig = sp8de_game_sdk::compute_signed_session_action_digest_v1(
        chain_id, arc_acct, player, table_id, session_id,
        sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx, ph
    );
    return eosio::test_crypto::sign_digest_from_label(1U, key_label, std::strlen(key_label), dig, true);
}

void test_arcade_2step_plinko_and_ristretto255_vss_crash() {
    const eosio::name arc_acct   = "spade.arcade"_n;
    const eosio::name admin_acct = "spade.admin"_n;
    const eosio::name token_acct = "eosio.token"_n;
    const eosio::name qrand_acct = "qrandom.para"_n;
    const eosio::name treas_acct = "spade.treas"_n;
    const eosio::name host_acct  = "arcade.host"_n;
    const eosio::name alice_acct = "alice.play"_n;
    const eosio::name bob_acct   = "bob.play"_n;
    const eosio::name crank_acct = "vss.guardian"_n;

    push_arcade_pool_entry(qrand_acct, "gen.arc1"_n, 1ULL, 1800000000U);

    sp8de_arcade_contract arc(arc_acct, token_acct);
    eosio::test_env::mock_now_sec() = 1800000000U;

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    arc.init(admin_acct, token_acct, qrand_acct, treas_acct);
    arc.setchainid(admin_acct, eosio::sha256("sp8de_arcade_chain", 18U));

    // Fund host (`50,000.0000 SPX`), Alice (`1,000.0000 SPX`), Bob (`1,000.0000 SPX`)
    arc.on_transfer(host_acct,  arc_acct, eosio::asset(500000000LL, SPX_SYMBOL), "deposit");
    arc.on_transfer(alice_acct, arc_acct, eosio::asset(10000000LL,  SPX_SYMBOL), "deposit");
    arc.on_transfer(bob_acct,   arc_acct, eosio::asset(10000000LL,  SPX_SYMBOL), "deposit");

    sp8de_game_sdk::table_entropy_policy pol{};
    pol.entropy_mode = sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP;

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(host_acct);
    arc.createtable(host_acct, 100LL, 5000000LL, 5000000U, 2500U, 20U, 500000000LL, pol);

    const auto alice_pk = eosio::test_crypto::derive_pubkey_from_label(1U, "alice_arc_sess", 14U);
    const auto bob_pk   = eosio::test_crypto::derive_pubkey_from_label(1U, "bob_arc_sess", 12U);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct);
    arc.authsession(alice_acct, 1ULL, alice_pk, 7200U, 1000000LL);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bob_acct);
    arc.authsession(bob_acct, 1ULL, bob_pk, 7200U, 1000000LL);

    // 1. Legacy 1-tx `dropplinko` and `quickcrash` MUST revert unconditionally (`QRNG-01`, `GAME-06`)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(alice_acct, "spade.play"_n, true);
    sp8de_game_sdk::entropy_draw_bundle d_old{}; d_old.public_pool_id = 1ULL;
    eosio::check(expect_throws([&]() {
        arc.dropplinko(alice_acct, 1ULL, 8U, RISK_LOW, 10000LL, d_old);
    }), "legacy 1-tx dropplinko must revert");
    eosio::check(expect_throws([&]() {
        arc.quickcrash(alice_acct, 1ULL, 10000LL, 20000U, d_old);
    }), "legacy 1-tx quickcrash must revert");

    const auto arc_chain_id = eosio::sha256("sp8de_arcade_chain", 18U);

    // Unsigned `placeplinko` under `@spade.play` MUST revert (`GAME-05` / `CUST-08`)!
    eosio::check(expect_throws([&]() {
        arc.placeplinko(alice_acct, 1ULL, 8U, RISK_LOW, 20000LL);
    }), "unsigned placeplinko under @spade.play must revert");
    eosio::check(expect_throws([&]() {
        const auto bad_sig = sign_plinko_sess(arc_chain_id, arc_acct, alice_acct, 1ULL, 1ULL, "bob_arc_sess", 8U, RISK_LOW, 20000LL);
        arc.placeplinkos(alice_acct, 1ULL, 8U, RISK_LOW, 20000LL, eosio::checksum256{}, bad_sig);
    }), "placeplinkos signed by wrong session key must revert");

    // 2. 2-step Quantum Plinko across (8,12,16) rows & risks + anti-cherrypick + dedicated `next_plinko_log_id`
    uint64_t next_pid = 2ULL;
    const uint8_t row_choices[3] = {8U, 12U, 16U};
    for (uint8_t idx = 0U; idx < 3U; ++idx) {
        if (idx == 2U) {
            // Direct `@active` fallback on unsigned `placeplinko` MUST continue working!
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(alice_acct);
            arc.placeplinko(alice_acct, 1ULL, row_choices[idx], idx, 20000LL); // round_id = 3
        } else {
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth_perm(alice_acct, "spade.play"_n, true);
            const auto psig = sign_plinko_sess(
                arc_chain_id, arc_acct, alice_acct, 1ULL, 1ULL, "alice_arc_sess", row_choices[idx], idx, 20000LL
            );
            arc.placeplinkos(alice_acct, 1ULL, row_choices[idx], idx, 20000LL, eosio::checksum256{}, psig); // round_id = 1, 2
        }

        eosio::test_env::mock_now_sec() += 1U;
        push_arcade_pool_entry(qrand_acct, "gen.arc1"_n, next_pid, eosio::test_env::mock_now_sec());
        push_arcade_pool_entry(qrand_acct, "gen.arc1"_n, next_pid + 1ULL, eosio::test_env::mock_now_sec());

        // Cherry-picking `next_pid + 1` while `next_pid` is unconsumed MUST revert (`QRNG-02`)!
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(host_acct);
        sp8de_game_sdk::entropy_draw_bundle d_skip{}; d_skip.public_pool_id = next_pid + 1ULL;
        eosio::check(expect_throws([&]() {
            arc.settleplinko(host_acct, idx + 1ULL, d_skip);
        }), "Plinko cherry-picking next_pid+1 must revert");

        sp8de_game_sdk::entropy_draw_bundle d_ok{}; d_ok.public_pool_id = next_pid;
        arc.settleplinko(host_acct, idx + 1ULL, d_ok);
        next_pid += 2ULL;
    }

    pending_plinkos_table pplinkos(arc_acct, arc_acct.value);
    eosio::check(pplinkos.begin() == pplinkos.end(), "settled pendplinkos rows must be erased");
    plinko_log_table plog(arc_acct, arc_acct.value);
    eosio::check(plog.find(1ULL) != plog.end() && plog.find(3ULL) != plog.end(), "dedicated next_plinko_log_id 1..3 must exist");

    // 3. Ristretto255 Feldman VSS Crash Round #4: host normal `revealcrash` + non-overlapping phase checks (`GAME-01`, `GAME-03`)
    const std::vector<eosio::checksum256> coeffs4 = {
        feldman_vss::derive_scalar_from_tag("crash_r4_secret_a0", 18U),
        feldman_vss::derive_scalar_from_tag("crash_r4_slope_a1", 17U),
    };
    const std::vector<eosio::checksum256> vss_comm4 = {
        feldman_vss::compute_coeff_commitment(coeffs4[0]),
        feldman_vss::compute_coeff_commitment(coeffs4[1]),
    };
    const auto commit4 = compute_crash_seed_commit_v2(vss_comm4[0]);

    // Forged non-canonical Ristretto255 point OR identity leading coefficient OR mismatched `seed_commit` MUST revert!
    std::array<uint8_t, 32> odd_noncanon = {0U}; odd_noncanon[0] = 0x01U;
    std::array<uint8_t, 32> ident_zero   = {0U};
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(host_acct);
    eosio::check(expect_throws([&]() {
        arc.openround(host_acct, 1ULL, commit4, {eosio::checksum256(odd_noncanon), vss_comm4[1]}, 2U, 10U, 10U, 30U);
    }), "non-canonical C_0 must revert on openround");
    eosio::check(expect_throws([&]() {
        arc.openround(host_acct, 1ULL, commit4, {vss_comm4[0], eosio::checksum256(ident_zero)}, 2U, 10U, 10U, 30U);
    }), "identity C_{t-1} degree downgrade must revert on openround");
    eosio::check(expect_throws([&]() {
        arc.openround(host_acct, 1ULL, eosio::sha256("fake_commit", 11U), vss_comm4, 2U, 10U, 10U, 30U);
    }), "seed_commit mismatching SHA256(SP8DE_CRASH_VSS_V2 || C_0) must revert");

    // Open Crash Round #4 (`betting=10s`, `flight=10s`, `reveal=30s`)
    arc.openround(host_acct, 1ULL, commit4, vss_comm4, 2U, 10U, 10U, 30U);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(alice_acct, "spade.play"_n, true);
    eosio::check(expect_throws([&]() {
        arc.placecrash(alice_acct, 4ULL, 50000LL, 30000U);
    }), "unsigned placecrash under @spade.play must revert");
    const auto csig4 = sign_crash_sess(arc_chain_id, arc_acct, alice_acct, 1ULL, 1ULL, "alice_arc_sess", 4ULL, 50000LL, 30000U);
    arc.placecrashs(alice_acct, 4ULL, 50000LL, 30000U, csig4); // Bet #1: 3.00x target

    // Cashout BEFORE `betting_close_at` MUST revert!
    eosio::check(expect_throws([&]() {
        arc.cashout(alice_acct, 1ULL, 12000U);
    }), "cashout during betting window before betting_close_at must revert");

    // Advance into flight phase (`betting_close_at + 2s` -> curve cap = `17500` bps = `1.75x`)
    eosio::test_env::mock_now_sec() += 12U;

    // Late `placecrashs` AFTER `betting_close_at` MUST revert!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(bob_acct, "spade.play"_n, true);
    eosio::check(expect_throws([&]() {
        const auto late_sig = sign_crash_sess(arc_chain_id, arc_acct, bob_acct, 1ULL, 2ULL, "bob_arc_sess", 4ULL, 30000LL, 20000U);
        arc.placecrashs(bob_acct, 4ULL, 30000LL, 20000U, late_sig);
    }), "placecrashs after betting_close_at must revert");

    // Cashout claiming `25000` bps (`2.50x` > `17500` bps curve at `dt=2s`) MUST revert (`GAME-03`)!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(alice_acct, "spade.play"_n, true);
    eosio::check(expect_throws([&]() {
        arc.cashout(alice_acct, 1ULL, 25000U);
    }), "cashout_mult_bps exceeding deterministic_elapsed_curve_bps(2s) must revert");

    // Valid live cashout at `15000` bps (`1.50x <= 1.75x`) SUCCEEDS!
    arc.cashout(alice_acct, 1ULL, 15000U);

    // Host `revealcrash` BEFORE `flight_end_at` MUST revert!
    push_arcade_pool_entry(qrand_acct, "gen.arc1"_n, next_pid, eosio::test_env::mock_now_sec());
    sp8de_game_sdk::entropy_draw_bundle d_r4{}; d_r4.public_pool_id = next_pid;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(host_acct);
    eosio::check(expect_throws([&]() {
        arc.revealcrash(host_acct, 4ULL, coeffs4[0], d_r4);
    }), "revealcrash before flight_end_at must revert");

    // Advance to `flight_end_at` (`+8s`): cashout is now closed, and non-host `revealcrash` before `reveal_deadline` MUST revert!
    eosio::test_env::mock_now_sec() += 8U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(alice_acct, "spade.play"_n, true);
    eosio::check(expect_throws([&]() {
        arc.cashout(alice_acct, 1ULL, 12000U);
    }), "cashout at/after flight_end_at must revert (zero mempool front-running)");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(crank_acct);
    eosio::check(expect_throws([&]() {
        arc.revealcrash(crank_acct, 4ULL, coeffs4[0], d_r4);
    }), "non-host revealcrash before reveal_deadline must revert");

    // Host `revealcrash` SUCCEEDS and erases `crashbets` row (`0` RAM leak, `GAME-07`)!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(host_acct);
    arc.revealcrash(host_acct, 4ULL, coeffs4[0], d_r4);
    ++next_pid;

    crash_bets_table cbets(arc_acct, arc_acct.value);
    eosio::check(cbets.begin() == cbets.end(), "settled crashbets rows must be erased");

    // 4. Ristretto255 2-of-3 Feldman VSS Guardian Recovery (`recovcrash` on Round #5 when host withholds reveal!)
    const std::vector<eosio::checksum256> coeffs5 = {
        feldman_vss::derive_scalar_from_tag("crash_r5_secret_a0", 18U),
        feldman_vss::derive_scalar_from_tag("crash_r5_slope_a1", 17U),
    };
    const std::vector<eosio::checksum256> vss_comm5 = {
        feldman_vss::compute_coeff_commitment(coeffs5[0]),
        feldman_vss::compute_coeff_commitment(coeffs5[1]),
    };
    const auto commit5 = compute_crash_seed_commit_v2(vss_comm5[0]);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(host_acct);
    arc.openround(host_acct, 1ULL, commit5, vss_comm5, 2U, 10U, 10U, 20U);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(bob_acct, "spade.play"_n, true);
    const auto csig5 = sign_crash_sess(arc_chain_id, arc_acct, bob_acct, 1ULL, 2ULL, "bob_arc_sess", 5ULL, 40000LL, 25000U);
    arc.placecrashs(bob_acct, 5ULL, 40000LL, 25000U, csig5); // Bet #2

    const feldman_share_input sh1{1U, feldman_vss::evaluate_shamir_share(1U, coeffs5)};
    const feldman_share_input sh3{3U, feldman_vss::evaluate_shamir_share(3U, coeffs5)};
    eosio::check(feldman_vss::verify_feldman_share(sh1.x_index, sh1.share_y_32b, vss_comm5), "Ristretto255 VSS share 1 invalid");
    eosio::check(feldman_vss::verify_feldman_share(sh3.x_index, sh3.share_y_32b, vss_comm5), "Ristretto255 VSS share 3 invalid");

    // Advance past `betting_close_at` (`+11s`) and push post-cutoff entropy
    eosio::test_env::mock_now_sec() += 11U;
    push_arcade_pool_entry(qrand_acct, "gen.arc1"_n, next_pid, eosio::test_env::mock_now_sec());
    sp8de_game_sdk::entropy_draw_bundle d_r5{}; d_r5.public_pool_id = next_pid;

    // `recovcrash` before `reveal_deadline` MUST revert
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(crank_acct);
    eosio::check(expect_throws([&]() {
        arc.recovcrash(crank_acct, 5ULL, {sh1, sh3}, d_r5);
    }), "recovcrash before reveal_deadline must revert");

    // Advance past `reveal_deadline` (`+30s` total `>= 40s`): corrupted share MUST revert, valid 2-of-3 recovers exact `C_0` secret!
    eosio::test_env::mock_now_sec() += 30U;
    feldman_share_input bad_sh3 = sh3;
    auto bad_b = bad_sh3.share_y_32b.extract_as_byte_array();
    bad_b[0] ^= 0x01U;
    bad_sh3.share_y_32b = eosio::checksum256(bad_b);
    eosio::check(expect_throws([&]() {
        arc.recovcrash(crank_acct, 5ULL, {sh1, bad_sh3}, d_r5);
    }), "tampered Ristretto255 Feldman VSS share must revert");

    arc.recovcrash(crank_acct, 5ULL, {sh1, sh3}, d_r5);
    ++next_pid;

    crash_rounds_table crounds(arc_acct, arc_acct.value);
    eosio::check(crounds.get(5ULL).recovered_via_vss && crounds.get(5ULL).status == CRASH_STATUS_RESOLVED, "Round #5 must resolve via Ristretto255 VSS");
    eosio::check(cbets.begin() == cbets.end(), "recovered crashbets rows must be erased");

    // 5. Round #6 Total Blackout (`expireround` after `reveal_deadline + 300s`): slashes `host_bond_spx` to compensate players & erases `crashbets`!
    arcade_tables_table tbls(arc_acct, arc_acct.value);
    arcade_balances_table bals(arc_acct, arc_acct.value);
    arcade_config_singleton cfg_tbl(arc_acct, arc_acct.value);

    const int64_t alice_pre_r6 = bals.get(alice_acct.value).balance_spx;
    const int64_t bob_pre_r6   = bals.get(bob_acct.value).balance_spx;
    const int64_t vault_pre_r6 = tbls.get(1ULL).vault_balance_spx;

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(host_acct);
    arc.openround(host_acct, 1ULL, commit5, vss_comm5, 2U, 10U, 10U, 20U); // total 40s to reveal_deadline, host_bond = 100,000

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(alice_acct, "spade.play"_n, true);
    const auto csig6_a = sign_crash_sess(arc_chain_id, arc_acct, alice_acct, 1ULL, 1ULL, "alice_arc_sess", 6ULL, 25000LL, 40000U);
    arc.placecrashs(alice_acct, 6ULL, 25000LL, 40000U, csig6_a);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bob_acct);
    arc.placecrash(bob_acct, 6ULL, 75000LL, 22000U);

    // Before `40s + 300s = 340s`, `expireround` MUST revert
    eosio::test_env::mock_now_sec() += 339U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(crank_acct);
    eosio::check(expect_throws([&]() {
        arc.expireround(crank_acct, 6ULL);
    }), "expireround before reveal_deadline + 300s must revert");

    eosio::test_env::mock_now_sec() += 1U;
    arc.expireround(crank_acct, 6ULL);

    eosio::check(crounds.get(6ULL).status == CRASH_STATUS_EXPIRED, "Round #6 must be CRASH_STATUS_EXPIRED");
    eosio::check(cbets.begin() == cbets.end(), "expired crashbets rows must be erased");
    // Host bond (`100,000` units) slashed pro-rata: Alice (`25%` -> `+25,000`), Bob (`75%` -> `+75,000`)!
    eosio::check(bals.get(alice_acct.value).balance_spx == alice_pre_r6 + 25000LL, "Alice must receive principal + pro-rata slashed host bond");
    eosio::check(bals.get(bob_acct.value).balance_spx   == bob_pre_r6   + 75000LL, "Bob must receive principal + pro-rata slashed host bond");
    eosio::check(tbls.get(1ULL).vault_balance_spx       == vault_pre_r6 - 100000LL, "host vault must be slashed by host_bond_spx");
    eosio::check(tbls.get(1ULL).locked_liability_spx    == 0LL, "all locked liability must be released");

    // Verify exact global SPX conservation across Alice + Bob + Host Vault + Treasury Rake!
    const auto trow = tbls.get(1ULL);
    const auto cfg  = cfg_tbl.get();
    const int64_t vault_delta = trow.vault_balance_spx - 500000000LL;
    eosio::check(
        trow.cumulative_wager_spx == trow.cumulative_paid_spx + trow.cumulative_rake_spx + vault_delta,
        "Arcade table cumulative conservation invariant failed"
    );
    eosio::check(
        (500000000LL + 10000000LL + 10000000LL) ==
        (trow.vault_balance_spx + bals.get(alice_acct.value).balance_spx + bals.get(bob_acct.value).balance_spx + cfg.accrued_rake_spx),
        "Global SPX conservation across Alice + Bob + Vault + Rake failed"
    );

    // 6. MED-01: Cap `MAX_BETS_PER_CRASH_ROUND = 128U` to prevent 30ms CPU-brick in revealcrash / expireround!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(host_acct);
    arc.openround(host_acct, 1ULL, commit5, vss_comm5, 2U, 30U, 10U, 20U); // Round #7

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bob_acct);
    for (uint32_t i = 0U; i < MAX_BETS_PER_CRASH_ROUND; ++i) {
        arc.placecrash(bob_acct, 7ULL, 100LL, 10100U);
    }
    eosio::check(expect_throws([&]() {
        arc.placecrash(bob_acct, 7ULL, 100LL, 10100U);
    }), "[MED-01] 129th Crash bet must revert at MAX_BETS_PER_CRASH_ROUND (128)");

    eosio::test_env::mock_now_sec() += 41U;
    push_arcade_pool_entry(qrand_acct, "gen.arc1"_n, next_pid, eosio::test_env::mock_now_sec());
    sp8de_game_sdk::entropy_draw_bundle d_r7{}; d_r7.public_pool_id = next_pid++;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(host_acct);
    arc.revealcrash(host_acct, 7ULL, coeffs5[0U], d_r7);
    eosio::check(cbets.begin() == cbets.end(), "[MED-01] all 128 Crash bets must settle and erase cleanly");

    // 7. syncrake solvency guard: reconciles overstated historical accrued_rake_spx to exact token surplus
    const auto trow_end = tbls.get(1ULL);
    const int64_t end_obligations =
        trow_end.vault_balance_spx + bals.get(alice_acct.value).balance_spx + bals.get(bob_acct.value).balance_spx;
    cfg_tbl.set([&]() {
        auto c = cfg_tbl.get();
        c.accrued_rake_spx = 64900000LL;
        return c;
    }(), arc_acct);

    external::arcade_token_accounts_table tok_tbl(cfg_tbl.get().spx_token_contract, arc_acct.value);
    tok_tbl.emplace(arc_acct, [&](auto& r) {
        r.balance = eosio::asset(end_obligations + 34900000LL, SPX_SYMBOL);
    });

    // Non-admin syncrake must revert, and raw claimrake before syncrake must revert on solvency check!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct);
    eosio::check(expect_throws([&]() {
        arc.syncrake(alice_acct);
    }), "non-admin syncrake must revert");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth("spade.admin"_n);
    eosio::check(expect_throws([&]() {
        arc.claimrake("spade.admin"_n);
    }), "claimrake exceeding token surplus above obligations must revert before syncrake");

    arc.syncrake("spade.admin"_n);
    eosio::check(cfg_tbl.get().accrued_rake_spx == 34900000LL, "syncrake must reconcile accrued_rake_spx to exact 3,490.0000 surplus");
}

} // namespace

int main() {
    eosio::test_env::set_allow_synthetic_sig_recovery(false);
    test_plinko_bit_deflections_and_crash_cdf_boundaries();
    test_arcade_2step_plinko_and_ristretto255_vss_crash();
    std::cout << "[PASS] sp8de_arcade_host_tests (2-step Plinko, 252-bit Ristretto255 Feldman VSS Crash, phase cutoffs, elapsed curve, host bond slash, 0 RAM leak)\n";
    return 0;
}
