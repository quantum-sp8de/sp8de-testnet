// SPDX-License-Identifier: Apache-2.0
// Comprehensive Native C++17 Unit & Security Regression Tests for `sp8de_roulette` (`spade.roul`).

#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include <qrandom_paradice/qrandom_paradice.hpp>
#include <sp8de_roulette/sp8de_roulette.hpp>

namespace {

using namespace sp8de_roulette;

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

void ensure_high_rep_generator(eosio::name qrandom_acct, eosio::name gen) {
    external::qrandom_generators_table gtbl(qrandom_acct, qrandom_acct.value);
    if (gtbl.find(gen.value) == gtbl.end()) {
        gtbl.emplace(qrandom_acct, [&](auto& r) {
            r.owner             = gen;
            r.chip_id           = 1ULL;
            r.device_pubkey     = eosio::test_crypto::derive_pubkey_from_label(1U, "roul_gen", 8U);
            r.device_serial     = 701U;
            r.staked_spx_units  = 1500000000LL;
            r.quality_raw_bps   = 9950U;
            r.quality_eff_bps   = 9950U;
            r.quarantined       = false;
            r.unclaimed_rewards = eosio::asset(0LL, eosio::symbol("QRNG", 4));
        });
    }
}

void push_pool_entry(eosio::name qrandom_acct, eosio::name gen, uint64_t pid, uint32_t submitted_sec) {
    ensure_high_rep_generator(qrandom_acct, gen);
    external::qrandom_randpool_table ptbl(qrandom_acct, qrandom_acct.value);
    const std::string tag = "roul_pool_" + std::to_string(pid);
    ptbl.emplace(qrandom_acct, [&](auto& r) {
        r.pool_id       = pid;
        r.generator     = gen;
        r.generator_seq = pid;
        r.qvalue        = static_cast<uint16_t>((pid * 1337ULL) & 0xFFFFULL);
        r.digest        = eosio::sha256(tag.data(), static_cast<uint32_t>(tag.size()));
        r.submitted_at  = eosio::time_point_sec(submitted_sec);
        r.consumed      = false;
    });
}

void test_bet_mask_geometry_and_la_partage_payouts() {
    eosio::check(is_valid_roulette_bet_mask(BET_STRAIGHT, (1ULL << 0U)), "Straight 0 must be valid");
    eosio::check(is_valid_roulette_bet_mask(BET_STRAIGHT, (1ULL << 17U)), "Straight 17 must be valid");
    eosio::check(is_valid_roulette_bet_mask(BET_SPLIT, (1ULL << 0U) | (1ULL << 2U)), "Split 0-2 must be valid");
    eosio::check(is_valid_roulette_bet_mask(BET_SPLIT, (1ULL << 17U) | (1ULL << 20U)), "Vertical split 17-20 must be valid");
    eosio::check(is_valid_roulette_bet_mask(BET_STREET, (1ULL << 1U) | (1ULL << 2U) | (1ULL << 3U)), "Street 1-2-3 valid");
    eosio::check(is_valid_roulette_bet_mask(BET_CORNER, (1ULL << 0U) | (1ULL << 1U) | (1ULL << 2U) | (1ULL << 3U)), "First-Four valid");
    eosio::check(is_valid_roulette_bet_mask(BET_CORNER, (1ULL << 17U) | (1ULL << 18U) | (1ULL << 20U) | (1ULL << 21U)), "Corner 17-18-20-21 valid");
    eosio::check(is_valid_roulette_bet_mask(BET_SIX_LINE, 0x7EULL), "Six-Line 1..6 valid");
    eosio::check(is_valid_roulette_bet_mask(BET_DOZEN_OR_COLUMN, MASK_DOZEN_2), "Dozen 2 valid");
    eosio::check(is_valid_roulette_bet_mask(BET_DOZEN_OR_COLUMN, MASK_COL_3), "Column 3 valid");
    eosio::check(is_valid_roulette_bet_mask(BET_EVEN_MONEY, MASK_RED), "Red valid");
    eosio::check(is_valid_roulette_bet_mask(BET_EVEN_MONEY, MASK_BLACK), "Black valid");

    eosio::check(!is_valid_roulette_bet_mask(BET_STRAIGHT, 0x3ULL), "2-bit Straight must be rejected");
    eosio::check(!is_valid_roulette_bet_mask(BET_STRAIGHT, (1ULL << 37U)), "Pocket 37 out-of-range must be rejected");
    eosio::check(!is_valid_roulette_bet_mask(BET_SPLIT, (1ULL << 3U) | (1ULL << 4U)), "Row-wrap Split 3-4 must be rejected");
    eosio::check(!is_valid_roulette_bet_mask(BET_CORNER, (1ULL << 3U) | (1ULL << 4U) | (1ULL << 6U) | (1ULL << 7U)), "Row-wrap Corner must be rejected");
    eosio::check(!is_valid_roulette_bet_mask(BET_EVEN_MONEY, MASK_RED | 1ULL), "Even-money mask including 0 must be rejected");

    const std::vector<roulette_bet_leg> multi = {
        {BET_STRAIGHT,        (1ULL << 17U),                                                 1000LL},
        {BET_SPLIT,           (1ULL << 17U) | (1ULL << 20U),                                 1000LL},
        {BET_STREET,          (1ULL << 16U) | (1ULL << 17U) | (1ULL << 18U),                 1000LL},
        {BET_CORNER,          (1ULL << 17U) | (1ULL << 18U) | (1ULL << 20U) | (1ULL << 21U), 1000LL},
        {BET_SIX_LINE,        (0x3FULL << 16U),                                              1000LL},
        {BET_DOZEN_OR_COLUMN, MASK_DOZEN_2,                                                  1000LL},
        {BET_EVEN_MONEY,      MASK_BLACK,                                                    2000LL},
    };
    const int64_t hit17 = evaluate_roulette_bets_for_pocket(multi, 17U, true);
    eosio::check(hit17 == 36000LL + 18000LL + 12000LL + 9000LL + 6000LL + 3000LL + 4000LL, "7-class hit17 payout mismatch");
    eosio::check(evaluate_roulette_bets_for_pocket(multi, 0U, true) == 1000LL, "La Partage pocket 0 mismatch");
    eosio::check(evaluate_roulette_bets_for_pocket(multi, 0U, false) == 0LL, "European pocket 0 mismatch");

    // SDK-LOW-01: Multi-leg __int128 pocket liability accumulation & saturation/overflow check
    const int64_t wc_multi = compute_roulette_worst_case_liability(multi, true, 8000LL, 20LL);
    eosio::check(wc_multi == (hit17 + 20LL - 8000LL), "SDK-LOW-01 multi-leg worst-case liability mismatch");
    const std::vector<roulette_bet_leg> huge_legs = {
        {BET_STRAIGHT, (1ULL << 17U), 0x0600000000000000LL},
        {BET_SPLIT,    (1ULL << 17U) | (1ULL << 20U), 0x0600000000000000LL},
    };
    eosio::check(expect_throws([&]() {
        (void)compute_roulette_worst_case_liability(huge_legs, true, 1000LL, 0LL);
    }), "SDK-LOW-01: multi-leg pocket payout exceeding int64 max must revert cleanly without UB");
}

eosio::signature sign_roulette_session_spin(
    const eosio::checksum256&            chain_id,
    eosio::name                          roul_acct,
    eosio::name                          player,
    uint64_t                             table_id,
    uint64_t                             session_id,
    const char*                          key_label,
    const std::vector<roulette_bet_leg>& bets,
    const eosio::checksum256&            shares_commit = eosio::checksum256{},
    bool                                 use_mask64_variant = false
) {
    int64_t total_wager = 0LL;
    for (const auto& b : bets) {
        total_wager += b.stake_units;
    }
    const auto ph = use_mask64_variant
        ? sp8de_game_sdk::compute_roulette_bets_mask64_payload_hash_v1(bets, shares_commit)
        : sp8de_game_sdk::compute_roulette_bets_payload_hash_v1(bets, shares_commit);
    const auto dig = sp8de_game_sdk::compute_signed_session_action_digest_v1(
        chain_id, roul_acct, player, table_id, session_id,
        sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, total_wager, ph
    );
    return eosio::test_crypto::sign_digest_from_label(1U, key_label, std::strlen(key_label), dig, true);
}

void test_roulette_2step_post_bet_entropy_anti_cherrypick_and_expiry() {
    const eosio::name roul_acct   = "spade.roul"_n;
    const eosio::name admin_acct  = "spade.admin"_n;
    const eosio::name token_acct  = "eosio.token"_n;
    const eosio::name qrand_acct  = "qrandom.para"_n;
    const eosio::name treas_acct  = "spade.treas"_n;
    const eosio::name host_acct   = "club.host"_n;
    const eosio::name player_acct = "player.one"_n;

    // Pre-existing pool entry before bet (`pool_id = 1`, `submitted_at = 1800000000`)
    push_pool_entry(qrand_acct, "gen.roul1"_n, 1ULL, 1800000000U);

    sp8de_roulette_contract roul(roul_acct, token_acct);
    sp8de_roulette_contract roul_fake(roul_acct, "fake.token"_n);

    eosio::test_env::mock_now_sec() = 1800000000U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    roul.init(admin_acct, token_acct, qrand_acct, treas_acct);
    roul.setchainid(admin_acct, eosio::sha256("sp8de_roul_chain", 16U));

    eosio::check(expect_throws([&]() {
        roul_fake.on_transfer(player_acct, roul_acct, eosio::asset(100000LL, SPX_SYMBOL), "deposit");
    }), "fake token transfer must revert");

    roul.on_transfer(host_acct,   roul_acct, eosio::asset(100000000LL, SPX_SYMBOL), "deposit");
    roul.on_transfer(player_acct, roul_acct, eosio::asset(10000000LL,  SPX_SYMBOL), "deposit");

    sp8de_game_sdk::table_entropy_policy pol{};
    pol.entropy_mode = sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP;

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(host_acct);
    roul.createtable(host_acct, true, 100LL, 5000000LL, 250U, 25U, 100000000LL, pol);

    const auto sess_pk = eosio::test_crypto::derive_pubkey_from_label(1U, "player_roul_sess", 16U);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct);
    // Wildcard `table_id == 0` MUST revert (`GAME-05`)
    eosio::check(expect_throws([&]() {
        roul.authsession(player_acct, 0ULL, sess_pk, 3600U, 500000LL);
    }), "wildcard table_id == 0 authsession must revert");
    roul.authsession(player_acct, 1ULL, sess_pk, 3600U, 500000LL);

    // Switch strictly to `player.one@spade.play`
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);

    eosio::check(expect_throws([&]() {
        roul.withdraw(player_acct, eosio::asset(10000LL, SPX_SYMBOL));
    }), "@spade.play must never be able to call withdraw");

    // 1. Legacy 1-tx `spin(...)` MUST revert unconditionally (`QRNG-01`, `GAME-06`)
    sp8de_game_sdk::entropy_draw_bundle d_legacy{};
    d_legacy.public_pool_id = 1ULL;
    eosio::check(expect_throws([&]() {
        roul.spin(player_acct, 1ULL, {{BET_STRAIGHT, (1ULL << 7U), 2000LL}}, d_legacy);
    }), "legacy 1-tx spin must be disabled");

    const auto roul_chain_id = eosio::sha256("sp8de_roul_chain", 16U);

    // 2. Unsigned `placespin` under `@spade.play` MUST revert (`GAME-05` / `CUST-08`)!
    std::vector<roulette_bet_leg> legs1 = {
        {BET_STRAIGHT, (1ULL << 17U), 2000LL},
        {BET_EVEN_MONEY, MASK_RED, 10000LL},
    };
    eosio::check(expect_throws([&]() {
        roul.placespin(player_acct, 1ULL, legs1);
    }), "unsigned placespin under @spade.play must revert");

    // Wrong session signature on `placespins` MUST revert!
    eosio::check(expect_throws([&]() {
        const auto bad_sig = sign_roulette_session_spin(
            roul_chain_id, roul_acct, player_acct, 1ULL, 1ULL, "wrong_roul_sess", legs1
        );
        roul.placespins(player_acct, 1ULL, legs1, eosio::checksum256{}, bad_sig);
    }), "placespins with wrong session signature must revert");

    // Quarter-Kelly violation on `placespins` MUST revert
    eosio::check(expect_throws([&]() {
        const std::vector<roulette_bet_leg> kelly_legs = {{BET_STRAIGHT, (1ULL << 7U), 100000LL}};
        const auto k_sig = sign_roulette_session_spin(
            roul_chain_id, roul_acct, player_acct, 1ULL, 1ULL, "player_roul_sess", kelly_legs
        );
        roul.placespins(player_acct, 1ULL, kelly_legs, eosio::checksum256{}, k_sig);
    }), "placespins exceeding Quarter-Kelly 2.5% vault exposure cap must revert");

    // 3. `placespins` -> test same-second revert, pre-bet `pool_id=1` revert, and cherry-pick `pool_id=3` revert!
    const auto sig1 = sign_roulette_session_spin(
        roul_chain_id, roul_acct, player_acct, 1ULL, 1ULL, "player_roul_sess", legs1
    );
    roul.placespins(player_acct, 1ULL, legs1, eosio::checksum256{}, sig1); // round_id = 1, committed_at = 1800000000, min_pool_id = 2

    // Same-block / same-second settle (`now == committed_at`) MUST revert!
    push_pool_entry(qrand_acct, "gen.roul1"_n, 2ULL, 1800000001U);
    push_pool_entry(qrand_acct, "gen.roul1"_n, 3ULL, 1800000001U);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(host_acct);
    sp8de_game_sdk::entropy_draw_bundle d_p2{};
    d_p2.public_pool_id = 2ULL;
    eosio::check(expect_throws([&]() {
        roul.settlespin(host_acct, 1ULL, d_p2);
    }), "same-second settlespin must revert");

    eosio::test_env::mock_now_sec() = 1800000001U;

    // Pre-bet `pool_id = 1` MUST revert!
    sp8de_game_sdk::entropy_draw_bundle d_p1{};
    d_p1.public_pool_id = 1ULL;
    eosio::check(expect_throws([&]() {
        roul.settlespin(host_acct, 1ULL, d_p1);
    }), "pre-bet pool_id=1 must revert");

    // Cherry-picking `pool_id = 3` while `pool_id = 2` is unconsumed MUST revert (`QRNG-02`)!
    sp8de_game_sdk::entropy_draw_bundle d_p3{};
    d_p3.public_pool_id = 3ULL;
    eosio::check(expect_throws([&]() {
        roul.settlespin(host_acct, 1ULL, d_p3);
    }), "cherry-picking pool_id=3 while pool_id=2 is unconsumed must revert");

    // Sequential `pool_id = 2` SUCCEEDS and erases `pendspins[1]` (`0` RAM leak)!
    roul.settlespin(host_acct, 1ULL, d_p2);
    pending_spins_table pspins(roul_acct, roul_acct.value);
    eosio::check(pspins.find(1ULL) == pspins.end(), "settled pendspins row must be erased");

    // 4. Execute 9 more 2-step spins under `@spade.play` + 1 expired spin (`expirespin` after 120s -> 100% refund)
    const int64_t start_player = 10000000LL;
    const int64_t start_vault  = 100000000LL;

    for (uint64_t i = 2ULL; i <= 10ULL; ++i) {
        std::vector<roulette_bet_leg> legs = {
            {BET_STRAIGHT,        (1ULL << (i % 37ULL)), 2000LL},
            {BET_DOZEN_OR_COLUMN, MASK_DOZEN_1,          4000LL},
            {BET_EVEN_MONEY,      MASK_RED,              10000LL},
        };
        if (i == 10ULL) {
            // Direct `@active` call to unsigned `placespin` MUST continue working even with active session!
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(player_acct);
            roul.placespin(player_acct, 1ULL, legs);
        } else {
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);
            const auto sig_i = sign_roulette_session_spin(
                roul_chain_id, roul_acct, player_acct, 1ULL, 1ULL, "player_roul_sess", legs,
                eosio::checksum256{}, (i == 9ULL)
            );
            roul.placespins(player_acct, 1ULL, legs, eosio::checksum256{}, sig_i);
        }

        const uint64_t next_pid = i + 2ULL; // pid 3 is already available for i=2; push fresh post-bet entries
        eosio::test_env::mock_now_sec() += 1U;
        push_pool_entry(qrand_acct, "gen.roul1"_n, next_pid, eosio::test_env::mock_now_sec());

        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(host_acct);
        sp8de_game_sdk::entropy_draw_bundle draw{};
        // Notice: at i=2, `min_pool_id` was `4` (since `pool_id=3` existed BEFORE `placespin(i=2)`!), so `next_pid = 4`!
        draw.public_pool_id = next_pid;
        roul.settlespin(host_acct, i, draw);
    }

    // Test `expirespin` refund + RAM erase when entropy fails to arrive within 120s
    balances_table bals(roul_acct, roul_acct.value);
    const int64_t bal_before_exp = bals.get(player_acct.value).balance_spx;

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);
    const std::vector<roulette_bet_leg> exp_legs = {{BET_EVEN_MONEY, MASK_BLACK, 10000LL}};
    const auto exp_sig = sign_roulette_session_spin(
        roul_chain_id, roul_acct, player_acct, 1ULL, 1ULL, "player_roul_sess", exp_legs
    );
    roul.placespins(player_acct, 1ULL, exp_legs, eosio::checksum256{}, exp_sig); // round_id = 11
    eosio::check(bals.get(player_acct.value).balance_spx == bal_before_exp - 10000LL, "wager must be locked on placespin");

    // Early `expirespin` before 120s MUST revert
    eosio::test_env::mock_now_sec() += 119U;
    eosio::check(expect_throws([&]() {
        roul.expirespin(player_acct, 11ULL);
    }), "expirespin before 120s must revert");

    eosio::test_env::mock_now_sec() += 1U; // +120s
    roul.expirespin(player_acct, 11ULL);
    eosio::check(bals.get(player_acct.value).balance_spx == bal_before_exp, "expirespin must refund 100% of wager");
    eosio::check(pspins.begin() == pspins.end(), "pendspins table must have 0 remaining rows");

    roulette_tables_table tbls(roul_acct, roul_acct.value);
    roulette_config_singleton cfg_tbl(roul_acct, roul_acct.value);
    const auto p_bal = bals.get(player_acct.value).balance_spx;
    const auto t_row = tbls.get(1ULL);
    const auto cfg   = cfg_tbl.get();

    eosio::check(t_row.locked_liability_spx == 0LL, "all locked_liability_spx must be released");
    eosio::check(t_row.spins_completed == 10ULL, "expected 10 completed spins");
    const int64_t vault_delta = t_row.vault_balance_spx - start_vault;
    eosio::check(
        t_row.cumulative_wager_spx == t_row.cumulative_paid_spx + t_row.cumulative_rake_spx + vault_delta,
        "Roulette contract cumulative conservation failed"
    );
    eosio::check(
        (start_player + start_vault) == (p_bal + t_row.vault_balance_spx + cfg.accrued_rake_spx),
        "Global SPX conservation across player + LP vault + accrued rake failed"
    );
}

void test_m1_roulette_spax_commit_before_bet_beacon_and_refillqrc() {
    // CRIT-01: Static + runtime byte-for-byte Chainbase layout parity between `qrandom_paradice::entropytickets` and `external::qrandom_ticket_view`
    static_assert(
        sizeof(external::qrandom_ticket_view) == sizeof(qrandom_paradice::qrandom_paradice_contract::entropytickets),
        "CRIT-01: qrandom_ticket_view size mismatch against qrandom_paradice::entropytickets"
    );
    {
        qrandom_paradice::qrandom_paradice_contract::entropytickets real_tkt{};
        real_tkt.ticket_id                = 777ULL;
        real_tkt.generator_account        = "epacegen1111"_n;
        real_tkt.chip_id                  = 567ULL;
        real_tkt.seq_num                  = 42ULL;
        real_tkt.commit_hash              = eosio::sha256("crit01_commit", 13U);
        real_tkt.vss_commitments          = {eosio::sha256("crit01_vss0", 11U), eosio::sha256("crit01_vss1", 11U)};
        real_tkt.encrypted_shamir_shares  = {{0x11U, 0x22U, 0x33U}, {0x44U, 0x55U}};
        real_tkt.encrypted_ticket_payload = {0xAAU, 0xBBU, 0xCCU, 0xDDU};
        real_tkt.revealed_qvalues         = {1234U, 5678U, 9012U};
        real_tkt.revealed_ticket_32b      = eosio::sha256("crit01_rev32", 12U);
        real_tkt.frame_digest             = eosio::sha256("crit01_frame", 12U);
        const auto d_sig                  = eosio::sha256("crit01_sig", 10U);
        real_tkt.hw_sig_r1                = eosio::test_crypto::sign_digest_from_label(1U, "crit01_hw", 9U, d_sig, true);
        real_tkt.acked_guardians          = {"qntvalguard1"_n, "qntvalguard2"_n};
        real_tkt.ack_count                = 2U;
        real_tkt.context_id               = 987654321ULL;
        real_tkt.committed_at             = eosio::time_point_sec(1989999990U);
        real_tkt.reveal_deadline          = eosio::time_point_sec(1990000120U);
        real_tkt.status                   = 2U;
        real_tkt.beacon_consumed          = true;

        const auto packed_real = eosio::pack(real_tkt);
        const auto unpacked_vw = eosio::unpack<external::qrandom_ticket_view>(packed_real);
        eosio::check(eosio::pack(unpacked_vw) == packed_real, "[CRIT-01] qrandom_ticket_view binary pack mismatch");
        eosio::check(
            unpacked_vw.ticket_id == real_tkt.ticket_id &&
            unpacked_vw.revealed_qvalues == real_tkt.revealed_qvalues &&
            unpacked_vw.revealed_ticket_32b == real_tkt.revealed_ticket_32b &&
            unpacked_vw.frame_digest == real_tkt.frame_digest &&
            unpacked_vw.acked_guardians == real_tkt.acked_guardians &&
            unpacked_vw.ack_count == real_tkt.ack_count &&
            unpacked_vw.context_id == real_tkt.context_id &&
            unpacked_vw.committed_at == real_tkt.committed_at &&
            unpacked_vw.reveal_deadline == real_tkt.reveal_deadline &&
            unpacked_vw.status == real_tkt.status &&
            unpacked_vw.beacon_consumed == real_tkt.beacon_consumed,
            "[CRIT-01] qrandom_ticket_view field deserialization drift"
        );
    }

    const eosio::name roul_acct   = "spade.roulm1"_n;
    const eosio::name admin_acct  = "spade.admin"_n;
    const eosio::name tok_acct    = "eosio.token"_n;
    const eosio::name qrand_acct  = "qrandom.rm1"_n;
    const eosio::name treas_acct  = "spade.treas"_n;
    const eosio::name host_acct   = "roulhostm111"_n;
    const eosio::name player_acct = "roulplaym111"_n;

    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1990000000U;

    sp8de_roulette_contract roul(roul_acct, roul_acct);
    sp8de_roulette_contract notify_tok(roul_acct, tok_acct);

    eosio::test_env::set_auth(admin_acct, true);
    roul.init(admin_acct, tok_acct, qrand_acct, treas_acct);
    roul.setchainid(admin_acct, eosio::sha256("m1-roul-chain", 13U));
    roul.migratesym(admin_acct);
    roul.setautorefil(admin_acct, true, 5ULL, 200000LL);

    // Seed qrandom external tables (0 credit balance on contract) + commit-before-bet tickets
    {
        external::qrandom_credits_table creds(qrand_acct, qrand_acct.value);
        creds.emplace(qrand_acct, [&](auto& r) { r.owner = roul_acct; r.balance_credits = 0ULL; });
        external::qrandom_tickets_table tks(qrand_acct, qrand_acct.value);
        for (uint64_t tid = 1ULL; tid <= 6ULL; ++tid) {
            tks.emplace(qrand_acct, [&](auto& r) {
                r.ticket_id    = tid;
                r.committed_at = eosio::time_point_sec(1989999990U); // committed BEFORE bet!
            });
        }
    }

    notify_tok.on_transfer(host_acct,   roul_acct, eosio::asset(100000000LL, SPAX_SYMBOL), "deposit");
    notify_tok.on_transfer(player_acct, roul_acct, eosio::asset(50000000LL,  SPAX_SYMBOL), "deposit");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(host_acct, true);
    sp8de_game_sdk::table_entropy_policy pol{};
    pol.entropy_mode = sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP;
    roul.createtable(host_acct, true, 10000LL, 30000000LL, 2000U, 100U, 50000000LL, pol);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct, true);
    // Wager 25,000,000 units at 100 bps rake -> spin_rake = 250,000 >= refill_spax_units (200,000) once settled!
    roul.placespin(player_acct, 1ULL, {roulette_bet_leg{BET_EVEN_MONEY, MASK_RED, 2500000LL}}, eosio::checksum256{});

    // Advance time strictly past bet placement & draw TWO post-bet beacons (#1 and #2) plus colliding randpool #1
    eosio::test_env::mock_now_sec() += 10U;
    push_pool_entry(qrand_acct, "gen.roulm1"_n, 1ULL, eosio::test_env::mock_now_sec());
    {
        external::qrandom_beacons_table btbl(qrand_acct, qrand_acct.value);
        external::qrandom_beaconmeta_table bmtbl(qrand_acct, qrand_acct.value);
        btbl.emplace(qrand_acct, [&](auto& r) {
            r.beacon_id          = 1ULL;
            r.ticket_ids         = {1ULL, 2ULL, 3ULL};
            r.generator_accounts = {"epacegen1111"_n, "epacegen2222"_n, "fleetstick11"_n};
            r.beacon_digest      = eosio::sha256("m1_roul_beacon1", 15U);
            r.drawn_at           = eosio::time_point_sec(eosio::test_env::mock_now_sec());
        });
        bmtbl.emplace(qrand_acct, [&](auto& mr) {
            mr.beacon_id            = 1ULL;
            mr.assigned_at          = eosio::time_point_sec(eosio::test_env::mock_now_sec() - 2U);
            mr.distinct_group_count = 3U;
        });
        btbl.emplace(qrand_acct, [&](auto& r) {
            r.beacon_id          = 2ULL;
            r.ticket_ids         = {4ULL, 5ULL, 6ULL};
            r.generator_accounts = {"epacegen1111"_n, "epacegen2222"_n, "fleetstick11"_n};
            r.beacon_digest      = eosio::sha256("m1_roul_beacon2", 15U);
            r.drawn_at           = eosio::time_point_sec(eosio::test_env::mock_now_sec() + 1U);
        });
        bmtbl.emplace(qrand_acct, [&](auto& mr) {
            mr.beacon_id            = 2ULL;
            mr.assigned_at          = eosio::time_point_sec(eosio::test_env::mock_now_sec() - 1U);
            mr.distinct_group_count = 3U;
        });
    }

    // HIGH-03: With accrued_rake_spx == 0 and 0 credits on player & contract, settlespin MUST revert (never spend LP/player escrow!)
    sp8de_game_sdk::entropy_draw_bundle ed_bcn1{};
    ed_bcn1.public_pool_id = sp8de_game_sdk::PUBLIC_BEACON_ID_FLAG | 1ULL;
    eosio::check(expect_throws([&]() {
        roul.settlespin(player_acct, 1ULL, ed_bcn1);
    }), "[HIGH-03] settlespin must never spend pooled player/LP escrow on refillqrc when accrued_rake_spx < refill_spax_units");

    // HIGH-03: Grant valid `promocreds` to `player_acct` (`expires_at > now`) -> preferred_consumer succeeds with ZERO refillqrc!
    {
        external::qrandom_promocreds_table pcreds(qrand_acct, qrand_acct.value);
        pcreds.emplace(qrand_acct, [&](auto& r) {
            r.owner                 = player_acct;
            r.promo_balance_credits = 1ULL;
            r.expires_at            = eosio::time_point_sec(eosio::test_env::mock_now_sec() + 300U);
        });
    }

    // CRIT-02: Cherry-picking beacon #2 while beacon #1 is an earlier post-bet beacon MUST revert!
    sp8de_game_sdk::entropy_draw_bundle ed_bcn2{};
    ed_bcn2.public_pool_id = sp8de_game_sdk::PUBLIC_BEACON_ID_FLAG | 2ULL;
    eosio::check(expect_throws([&]() {
        roul.settlespin(player_acct, 1ULL, ed_bcn2);
    }), "[CRIT-02] skipping first post-bet beacon #1 to cherry-pick beacon #2 must revert");

    // CRIT-02: Pruned ticket inside beacon #1 MUST revert (`t_it != tks_tbl.end()`)!
    {
        external::qrandom_tickets_table tks(qrand_acct, qrand_acct.value);
        tks.erase(tks.find(2ULL));
    }
    eosio::check(expect_throws([&]() {
        roul.settlespin(player_acct, 1ULL, ed_bcn1);
    }), "[CRIT-02] pruned beacon ticket must revert instead of skipping committed_at verification");
    {
        external::qrandom_tickets_table tks(qrand_acct, qrand_acct.value);
        tks.emplace(qrand_acct, [&](auto& r) {
            r.ticket_id    = 2ULL;
            r.committed_at = eosio::time_point_sec(1989999990U);
        });
    }

    // Settle spin #1 via `PUBLIC_BEACON_ID_FLAG | 1ULL` (bypasses colliding `randpool` #1 and uses player's promocreds!)
    eosio::test_env::clear_dispatched_actions();
    roul.settlespin(player_acct, 1ULL, ed_bcn1);
    {
        const auto& acts1 = eosio::test_env::dispatched_actions();
        eosio::check(acts1.size() >= 1U && acts1[0U].act_name == "consumecred"_n,
                     "[HIGH-03] valid preferred_consumer promocreds must consume directly without refillqrc");
        sp8de_game_sdk::table_beacon_watermarks_table bwm(roul_acct, roul_acct.value);
        eosio::check(bwm.get(1ULL).last_beacon_id == 1ULL, "[CRIT-02] tablebcn watermark must record beacon_id = 1");
        roulette_tables_table tbls(roul_acct, roul_acct.value);
        eosio::check(tbls.get(1ULL).entropy_policy.last_public_pool_id == 0ULL,
                     "[CRIT-02] beacon settlement must not overwrite randpool policy.last_public_pool_id");
    }

    // Spin #2: expire player's promocreds (`now == expires_at` -> ineligible); contract now has `accrued_rake_spx == 25,000` ->
    // boost accrued_rake_spx via a second promo spin or check 25,000 * 8 spins -> easier: 1 spin of 20,000,000 wager at 100 bps = 200,000 rake!
    {
        // Top up vault so 20,000,000 wager fits Quarter-Kelly (20% of 150,000,000 = 30,000,000 max liability)
        notify_tok.on_transfer(host_acct, roul_acct, eosio::asset(100000000LL, SPAX_SYMBOL), "lp_deposit:1");
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(player_acct, true);
        roul.placespin(player_acct, 1ULL, {roulette_bet_leg{BET_EVEN_MONEY, MASK_RED, 20000000LL}}, eosio::checksum256{});
        eosio::test_env::mock_now_sec() += 5U;
        external::qrandom_beacons_table btbl(qrand_acct, qrand_acct.value);
        external::qrandom_beaconmeta_table bmtbl(qrand_acct, qrand_acct.value);
        btbl.modify(btbl.find(2ULL), eosio::same_payer, [&](auto& r) {
            r.drawn_at = eosio::time_point_sec(eosio::test_env::mock_now_sec());
        });
        bmtbl.modify(bmtbl.find(2ULL), eosio::same_payer, [&](auto& mr) {
            mr.assigned_at = eosio::time_point_sec(eosio::test_env::mock_now_sec() - 2U);
        });
        roul.settlespin(player_acct, 2ULL, ed_bcn2);
    }

    // Now `cfg.accrued_rake_spx == 225,000 >= 200,000`! Expire `player_acct` promocreds (`expires_at = now`) and run Spin #3:
    {
        external::qrandom_promocreds_table pcreds(qrand_acct, qrand_acct.value);
        pcreds.modify(pcreds.find(player_acct.value), eosio::same_payer, [&](auto& r) {
            r.promo_balance_credits = 0ULL;
            r.expires_at            = eosio::time_point_sec(eosio::test_env::mock_now_sec());
        });
    }
    roulette_config_singleton cfg_tbl(roul_acct, roul_acct.value);
    const int64_t rake_before_s3 = cfg_tbl.get().accrued_rake_spx;
    eosio::check(rake_before_s3 >= 200000LL, "[HIGH-03] accrued_rake_spx must cover refill_spax_units");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct, true);
    roul.placespin(player_acct, 1ULL, {roulette_bet_leg{BET_EVEN_MONEY, MASK_RED, 50000LL}}, eosio::checksum256{});
    eosio::test_env::mock_now_sec() += 10U;
    {
        external::qrandom_beacons_table btbl(qrand_acct, qrand_acct.value);
        external::qrandom_beaconmeta_table bmtbl(qrand_acct, qrand_acct.value);
        btbl.emplace(qrand_acct, [&](auto& r) {
            r.beacon_id          = 3ULL;
            r.ticket_ids         = {1ULL, 2ULL, 3ULL};
            r.generator_accounts = {"epacegen1111"_n, "epacegen2222"_n, "fleetstick11"_n};
            r.beacon_digest      = eosio::sha256("m1_roul_beacon3", 15U);
            r.drawn_at           = eosio::time_point_sec(eosio::test_env::mock_now_sec());
        });
        bmtbl.emplace(qrand_acct, [&](auto& mr) {
            mr.beacon_id            = 3ULL;
            mr.assigned_at          = eosio::time_point_sec(eosio::test_env::mock_now_sec() - 2U);
            mr.distinct_group_count = 3U;
        });
    }

    sp8de_game_sdk::entropy_draw_bundle ed3{};
    ed3.public_pool_id = 3ULL; // unflagged fallback when randpool has no pool_id == 3
    eosio::test_env::clear_dispatched_actions();
    roul.settlespin(player_acct, 3ULL, ed3);
    const auto& acts = eosio::test_env::dispatched_actions();
    eosio::check(acts.size() >= 2U && acts[0U].act_name == "transfer"_n && acts[1U].act_name == "consumecred"_n,
                 "[M1/HIGH-03] low credits with sufficient accrued_rake_spx must trigger SPAX refillqrc + consumecred");
    const auto rargs = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0U].packed_args);
    eosio::check(std::get<2>(rargs).symbol == SPAX_SYMBOL && std::get<3>(rargs).rfind("refillqrc:", 0U) == 0U,
                 "[M1] refillqrc dispatch must send 4,SPAX");
    // Spin #3 rake is 1% of 50,000 = 500 units; accrued_rake_spx must have atomically deducted 200,000 and added 500!
    eosio::check(cfg_tbl.get().accrued_rake_spx == rake_before_s3 - 200000LL + 500LL,
                 "[HIGH-03] refillqrc must atomically deduct refill_spax_units from cfg.accrued_rake_spx");
}

} // namespace

int main() {
    eosio::test_env::set_allow_synthetic_sig_recovery(false);
    test_bet_mask_geometry_and_la_partage_payouts();
    test_roulette_2step_post_bet_entropy_anti_cherrypick_and_expiry();
    test_m1_roulette_spax_commit_before_bet_beacon_and_refillqrc();
    std::cout << "[PASS] sp8de_roulette_host_tests (2-step post-bet entropy, anti-cherrypick, 120s expiry refund, La Partage, conservation)\n";
    return 0;
}
