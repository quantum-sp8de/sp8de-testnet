// SPDX-License-Identifier: Apache-2.0
// Comprehensive Native C++17 Unit & Security Regression Tests for `sp8de_game_sdk` (`sp8de_game_sdk_tests.cpp`).

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include <qrandom_paradice/qrandom_paradice.hpp>
#include <sp8de_game_sdk/solvency_math.hpp>
#include <sp8de_game_sdk/sp8de_game_sdk.hpp>

namespace {

using namespace sp8de_game_sdk;

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

eosio::public_key make_r1_pk(const char* label) {
    return eosio::test_crypto::derive_pubkey_from_label(1U, label, std::strlen(label));
}

eosio::public_key make_k1_pk(const char* label) {
    return eosio::test_crypto::derive_pubkey_from_label(0U, label, std::strlen(label));
}

eosio::signature sign_r1(const char* label, const eosio::checksum256& digest, bool low_s = true) {
    return eosio::test_crypto::sign_digest_from_label(1U, label, std::strlen(label), digest, low_s);
}

device_entropy_share make_signed_share(
    uint8_t                   slot_id,
    const char*               key_label,
    eosio::name               contract_self,
    uint64_t                  table_id,
    uint64_t                  round_id,
    const std::string&        entropy_tag,
    const eosio::checksum256& chain_id = eosio::checksum256{}
) {
    device_entropy_share sh{};
    sh.slot_id         = slot_id;
    sh.device_pubkey   = make_r1_pk(key_label);
    sh.raw_entropy_32b = eosio::sha256(entropy_tag.data(), static_cast<uint32_t>(entropy_tag.size()));
    const auto dig     = compute_device_draw_digest_v2(chain_id, contract_self, table_id, round_id, sh.raw_entropy_32b);
    sh.sig_r1          = sign_r1(key_label, dig, true);
    return sh;
}

void seed_mock_qrandom_generator_and_pool(
    eosio::name qrandom_acct,
    eosio::name gen_owner,
    uint64_t    pool_id,
    int64_t     staked_spx,
    uint16_t    quality_eff_bps,
    bool        quarantined,
    bool        consumed = false,
    uint32_t    submitted_sec = 1800000000U
) {
    qrandom_paradice::qrandom_paradice_contract::generator_info real_gen{};
    real_gen.owner            = gen_owner;
    real_gen.chip_id          = 1ULL;
    real_gen.device_pubkey    = make_r1_pk("pub_gen_hw_stick");
    real_gen.device_serial    = 1001U;
    real_gen.staked_spx_units = staked_spx;
    real_gen.quality_raw_bps  = quality_eff_bps;
    real_gen.quality_eff_bps  = quality_eff_bps;
    real_gen.quarantined      = quarantined;

    external::qrandom_generator_view view_gen = eosio::unpack<external::qrandom_generator_view>(eosio::pack(real_gen));
    eosio::check(eosio::pack(real_gen) == eosio::pack(view_gen), "qrandom_generator_view binary layout drift");

    external::qrandom_generators_table gtbl(qrandom_acct, qrandom_acct.value);
    auto git = gtbl.find(gen_owner.value);
    if (git == gtbl.end()) {
        gtbl.emplace(qrandom_acct, [&](auto& r) { r = view_gen; });
    } else {
        gtbl.modify(git, eosio::same_payer, [&](auto& r) { r = view_gen; });
    }

    const std::string tag = "pool_entry_" + std::to_string(pool_id);
    qrandom_paradice::qrandom_paradice_contract::randpool_entry real_pool{};
    real_pool.pool_id       = pool_id;
    real_pool.generator     = gen_owner;
    real_pool.generator_seq = pool_id;
    real_pool.qvalue        = static_cast<uint16_t>((pool_id * 7919ULL) & 0xFFFFULL);
    real_pool.digest        = eosio::sha256(tag.data(), static_cast<uint32_t>(tag.size()));
    real_pool.submitted_at  = eosio::time_point_sec(submitted_sec);
    real_pool.consumed      = consumed;

    external::qrandom_pool_view view_pool = eosio::unpack<external::qrandom_pool_view>(eosio::pack(real_pool));
    eosio::check(eosio::pack(real_pool) == eosio::pack(view_pool), "qrandom_pool_view binary layout drift");

    external::qrandom_randpool_table ptbl(qrandom_acct, qrandom_acct.value);
    auto pit = ptbl.find(pool_id);
    if (pit == ptbl.end()) {
        ptbl.emplace(qrandom_acct, [&](auto& r) { r = view_pool; });
    } else {
        ptbl.modify(pit, eosio::same_payer, [&](auto& r) { r = view_pool; });
    }
}

void test_rejection_sampler_and_solvency_math_dedup() {
    eosio::check(REJECT_LIMIT_37 == 4294967289ULL, "REJECT_LIMIT_37 must equal 4,294,967,289");
    eosio::check(compute_u32_reject_limit(37U) == REJECT_LIMIT_37, "solvency_math deduplicated reject limit mismatch");
    eosio::check(compute_quarter_kelly_cap(10000000LL, 250U) == 250000LL, "solvency_math deduplicated Kelly cap mismatch");
    eosio::check(checked_add_i64(100LL, 250LL) == 350LL, "checked_add_i64 basic addition mismatch");
    eosio::check(expect_throws([]() {
        (void)checked_add_i64(0x7FFFFFFFFFFFFFFFLL, 1LL);
    }), "checked_add_i64 overflow must throw (GAME-08)");

    sha256_ctr_prng prng(eosio::sha256("bounded_ctr_prng_seed", 21U));
    for (uint32_t i = 0U; i < 64U; ++i) {
        const uint32_t r = prng.uniform(37U);
        eosio::check(r < 37U, "sha256_ctr_prng uniform out of bounds");
    }

    const auto seed = eosio::sha256("boundary_test_seed", 18U);
    const auto d0   = compute_rejection_round_digest("SP8DE_ROULETTE_V1", 17U, 42ULL, seed, 0U);

    const auto ok_edge = sample_unbiased_from_candidate_or_rehash(
        4294967288U, d0, "SP8DE_ROULETTE_V1", 17U, 42ULL, seed, 37U
    );
    eosio::check(ok_edge.attempt == 0U && ok_edge.outcome == 36U, "4,294,967,288 boundary mismatch");

    const auto rej_lo = sample_unbiased_from_candidate_or_rehash(
        4294967289U, d0, "SP8DE_ROULETTE_V1", 17U, 42ULL, seed, 37U
    );
    eosio::check(rej_lo.attempt >= 1U && rej_lo.outcome < 37U, "4,294,967,289 must counter-rehash");
}

void test_p256_curve_validation_and_spade_play_sessions() {
    // 1. Valid NIST P-256 generator G_x MUST pass `validate_compressed_pub_r1`
    static constexpr std::array<uint8_t, 32> GX_BE = {
        0x6BU,0x17U,0xD1U,0xF2U,0xE1U,0x2CU,0x42U,0x47U,
        0xF8U,0xBCU,0xE6U,0xE5U,0x63U,0xA4U,0x40U,0xF2U,
        0x77U,0x03U,0x7DU,0x81U,0x2DU,0xEBU,0x33U,0xA0U,
        0xF4U,0xA1U,0x39U,0x45U,0xD8U,0x98U,0xC2U,0x96U
    };
    eosio::public_key g_pk{};
    g_pk.curve   = 1U;
    g_pk.data[0] = 0x03U;
    std::memcpy(g_pk.data.data() + 1U, GX_BE.data(), 32U);
    validate_compressed_pub_r1(g_pk);

    // 2. X >= P_256 (`0xFF..FF`) MUST fail `validate_compressed_pub_r1` (`GAME-05` / `CUST-08`)
    eosio::public_key overflow_x_pk{};
    overflow_x_pk.curve   = 1U;
    overflow_x_pk.data[0] = 0x02U;
    std::memset(overflow_x_pk.data.data() + 1U, 0xFF, 32U);
    eosio::check(expect_throws([&]() {
        validate_compressed_pub_r1(overflow_x_pk);
    }), "X >= P_256 must fail validate_compressed_pub_r1");

    // 3. Quadratic non-residue X on P-256 twist (`X = 2`: `2^3 - 6 + B = B + 2`, find first non-residue in 1..20)
    bool found_twist_reject = false;
    for (uint8_t cand_x = 1U; cand_x <= 32U; ++cand_x) {
        eosio::public_key twist_pk{};
        twist_pk.curve    = 1U;
        twist_pk.data[0]  = 0x02U;
        twist_pk.data[32] = cand_x;
        if (expect_throws([&]() { validate_compressed_pub_r1(twist_pk); })) {
            found_twist_reject = true;
            break;
        }
    }
    eosio::check(found_twist_reject, "off-curve twist X coordinate must fail Euler criterion in validate_compressed_pub_r1");

    // 4. `@spade.play` session lifecycle, wildcard ban, cumulative cap, `@active` fallback & erase cleanup
    using sdk_sess_tbl = eosio::multi_index<"sessions"_n, arcade_session_row,
        eosio::indexed_by<"byplayertbl"_n, eosio::const_mem_fun<arcade_session_row, __uint128_t, &arcade_session_row::by_player_table>>,
        eosio::indexed_by<"bypubkey"_n,    eosio::const_mem_fun<arcade_session_row, eosio::checksum256, &arcade_session_row::by_pubkey>>
    >;
    const eosio::name self  = "sdk.sess"_n;
    const eosio::name alice = "alice1111111"_n;
    sdk_sess_tbl sess(self, self.value);

    const auto r1_pk = make_r1_pk("alice_enclave_7852");
    const auto k1_pk = make_k1_pk("alice_legacy_k1");
    const eosio::time_point_sec t0(1800000000U);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice);

    // Wildcard `table_id == 0` MUST revert (`GAME-05` chip-dumping ban!)
    eosio::check(expect_throws([&]() {
        mint_spade_play_session(sess, 1ULL, alice, 0ULL, r1_pk, 3600U, 50000LL, SESS_PERM_SPIN_OR_BET, t0);
    }), "wildcard table_id == 0 session must be rejected");

    eosio::check(expect_throws([&]() {
        mint_spade_play_session(sess, 1ULL, alice, 1ULL, r1_pk, 7201U, 50000LL, SESS_PERM_SPIN_OR_BET, t0);
    }), "TTL > 7200s must fail");
    eosio::check(expect_throws([&]() {
        mint_spade_play_session(sess, 1ULL, alice, 1ULL, k1_pk, 3600U, 50000LL, SESS_PERM_SPIN_OR_BET, t0);
    }), "PUB_K1 session key must fail");

    // Mint session with `max_bet_spx = 50,000` and `max_cumulative_wager_spx = 80,000`
    mint_spade_play_session(sess, 1ULL, alice, 1ULL, r1_pk, 7200U, 50000LL, SESS_PERM_SPIN_OR_BET, t0, 80000LL);

    // Switch strictly to `alice@spade.play` (0 `@active` authority)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(alice, "spade.play"_n, true);

    eosio::check(expect_throws([&]() {
        require_active_only_auth(alice);
    }), "@spade.play must never satisfy require_active_only_auth");

    // Unsigned positive-wager `authorize_gameplay_action` under `@spade.play` MUST revert (`GAME-05` / `CUST-08`)!
    eosio::check(expect_throws([&]() {
        authorize_gameplay_action(sess, alice, 1ULL, SESS_PERM_SPIN_OR_BET, 50000LL, eosio::time_point_sec(1800003600U));
    }), "unsigned @spade.play positive wager must revert");

    // Zero-wager follow-up action (`wager_spx == 0LL`) under `@spade.play` continues to succeed!
    authorize_gameplay_action(sess, alice, 1ULL, SESS_PERM_SPIN_OR_BET, 0LL, eosio::time_point_sec(1800003600U));
    eosio::check(lookup_active_session_id(sess, alice, 1ULL) == 1ULL, "lookup_active_session_id must resolve session 1");

    // Signed session action verification (`authorize_signed_session_action`)
    const auto chain_id = eosio::sha256("sp8de_chain_v1", 14U);
    const auto pay_hash = eosio::sha256("spin_payload", 12U);
    const auto act_dig_50k = compute_signed_session_action_digest_v1(
        chain_id, self, alice, 1ULL, 1ULL, SESS_PERM_SPIN_OR_BET, 50000LL, pay_hash
    );
    authorize_signed_session_action(
        sess, alice, 1ULL, SESS_PERM_SPIN_OR_BET, 50000LL, eosio::time_point_sec(1800003600U),
        act_dig_50k, sign_r1("alice_enclave_7852", act_dig_50k, true)
    );
    eosio::check(sess.get(1ULL).cumulative_wagered_spx == 50000LL, "cumulative_wagered_spx must track 50000");

    // Second signed 40,000 wager under `@spade.play` exceeds `80,000` cumulative cap -> MUST revert!
    const auto act_dig_40k = compute_signed_session_action_digest_v1(
        chain_id, self, alice, 1ULL, 1ULL, SESS_PERM_SPIN_OR_BET, 40000LL, pay_hash
    );
    eosio::check(expect_throws([&]() {
        authorize_signed_session_action(
            sess, alice, 1ULL, SESS_PERM_SPIN_OR_BET, 40000LL, eosio::time_point_sec(1800003600U),
            act_dig_40k, sign_r1("alice_enclave_7852", act_dig_40k, true)
        );
    }), "exceeding max_cumulative_wager_spx under signed @spade.play must revert");

    const auto act_dig  = compute_signed_session_action_digest_v1(
        chain_id, self, alice, 1ULL, 1ULL, SESS_PERM_SPIN_OR_BET, 20000LL, pay_hash
    );
    const auto act_sig  = sign_r1("alice_enclave_7852", act_dig, true);
    const auto bad_sig  = sign_r1("wrong_enclave_key", act_dig, true);
    eosio::check(expect_throws([&]() {
        authorize_signed_session_action(sess, alice, 1ULL, SESS_PERM_SPIN_OR_BET, 20000LL, eosio::time_point_sec(1800003600U), act_dig, bad_sig);
    }), "wrong session_pubkey signature must fail authorize_signed_session_action");
    authorize_signed_session_action(sess, alice, 1ULL, SESS_PERM_SPIN_OR_BET, 20000LL, eosio::time_point_sec(1800003600U), act_dig, act_sig);
    eosio::check(sess.get(1ULL).cumulative_wagered_spx == 70000LL, "signed session wager must advance cumulative_wagered_spx to 70000");

    // Expired `@spade.play` session MUST revert for both signed wager and zero-wager `@spade.play`...
    eosio::check(expect_throws([&]() {
        authorize_signed_session_action(sess, alice, 1ULL, SESS_PERM_SPIN_OR_BET, 5000LL, eosio::time_point_sec(1800007200U), act_dig, act_sig);
    }), "expired signed @spade.play session must revert");
    eosio::check(expect_throws([&]() {
        authorize_gameplay_action(sess, alice, 1ULL, SESS_PERM_SPIN_OR_BET, 0LL, eosio::time_point_sec(1800007200U));
    }), "expired zero-wager @spade.play session must revert");

    // ...AND MUST NOT BRICK direct `alice@active` calls (`GAME-05` regression)!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice);
    authorize_gameplay_action(sess, alice, 1ULL, SESS_PERM_SPIN_OR_BET, 500000LL, eosio::time_point_sec(1800007200U));
    eosio::check(sess.find(1ULL) == sess.end(), "expired session row must be erased upon @active fallback");

    // Mint & revoke erases row cleanly (`0` RAM leak)
    mint_spade_play_session(sess, 2ULL, alice, 1ULL, r1_pk, 3600U, 50000LL, SESS_PERM_SPIN_OR_BET, t0);
    eosio::check(sess.find(2ULL) != sess.end(), "session 2 must exist");
    revoke_spade_play_session(sess, alice, 1ULL, t0);
    eosio::check(sess.begin() == sess.end(), "revoked session row must be erased cleanly");
}

void test_all_four_entropy_pool_modes_and_anti_grinding() {
    const eosio::name qrandom_acct = "qrandom.para"_n;
    const eosio::name game_self    = "spade.roul"_n;
    const eosio::name gen_good     = "gen.highrep"_n;
    const eosio::name gen_lowstake = "gen.lowstk"_n;
    const eosio::name gen_lowqual  = "gen.lowqual"_n;
    const eosio::name gen_quar     = "gen.quarant"_n;
    const auto chain_a             = eosio::sha256("chain_alpha", 11U);
    const auto chain_b             = eosio::sha256("chain_beta", 10U);

    seed_mock_qrandom_generator_and_pool(qrandom_acct, gen_good,     10ULL, 1000000000LL, 9920U, false, false, 1800000000U);
    seed_mock_qrandom_generator_and_pool(qrandom_acct, gen_good,     11ULL, 1000000000LL, 9920U, false, false, 1800000010U);
    seed_mock_qrandom_generator_and_pool(qrandom_acct, gen_lowstake, 12ULL,  999999999LL, 9900U, false, false, 1800000011U);
    seed_mock_qrandom_generator_and_pool(qrandom_acct, gen_lowqual,  13ULL, 1500000000LL, 9499U, false, false, 1800000012U);
    seed_mock_qrandom_generator_and_pool(qrandom_acct, gen_quar,     14ULL, 2000000000LL, 9900U, true,  false, 1800000013U);
    seed_mock_qrandom_generator_and_pool(qrandom_acct, gen_good,     15ULL, 1000000000LL, 9920U, false, false, 1800000020U);

    table_entropy_policy pol0{};
    pol0.entropy_mode = ENTROPY_MODE_PUBLIC_REP;
    validate_initial_entropy_policy(pol0);

    // Post-bet timestamp & sequential `public_pool_id` check (`QRNG-01`, `QRNG-02`, `GAME-06`):
    // Bet committed at `1800000005` with `min_pool_id = 11`:
    //   - `pool_id = 10` (`submitted_at = 1800000000 <= 1800000005`) MUST revert!
    //   - Skipping `pool_id = 11` to cherry-pick `pool_id = 15` MUST revert!
    //   - Sequential `pool_id = 11` (`submitted_at = 1800000010 > 1800000005`) MUST succeed!
    entropy_draw_bundle b_stale{};
    b_stale.public_pool_id = 10ULL;
    eosio::check(expect_throws([&]() {
        resolve_table_entropy_draw(qrandom_acct, game_self, 1ULL, 1ULL, pol0, b_stale, 11ULL, eosio::time_point_sec(1800000005U));
    }), "pre-bet randpool entry must revert");

    entropy_draw_bundle b_skip{};
    b_skip.public_pool_id = 15ULL;
    eosio::check(expect_throws([&]() {
        resolve_table_entropy_draw(qrandom_acct, game_self, 1ULL, 1ULL, pol0, b_skip, 11ULL, eosio::time_point_sec(1800000005U));
    }), "cherry-picking pool_id=15 while pool_id=11 is unconsumed must revert");

    entropy_draw_bundle b_seq{};
    b_seq.public_pool_id = 11ULL;
    const auto n_pub = resolve_table_entropy_draw(qrandom_acct, game_self, 1ULL, 1ULL, pol0, b_seq, 11ULL, eosio::time_point_sec(1800000005U));
    eosio::check(!is_zero_bytes_sdk(n_pub.data(), 32U), "Mode 0 sequential post-bet draw failed");

    for (uint64_t bad_pid : {12ULL, 13ULL, 14ULL}) {
        entropy_draw_bundle bad_b{};
        bad_b.public_pool_id = bad_pid;
        eosio::check(expect_throws([&]() {
            resolve_table_entropy_draw(qrandom_acct, game_self, 1ULL, 2ULL, pol0, bad_b);
        }), "sub-threshold or quarantined public generator must fail Mode 0");
    }

    // `QRNG-11`: Salted device slot WITHOUT `salt_is_committed && non-zero table_salt_or_commit` MUST revert!
    const auto salt_t    = eosio::sha256("secret_table_salt_v21", 21U);
    const auto salt_comm = eosio::sha256(reinterpret_cast<const char*>(salt_t.data()), 32U);
    const auto pk_f1     = make_r1_pk("friend_1_enclave");
    const auto pk_f2     = make_r1_pk("friend_2_enclave");
    const auto pk_f3     = make_r1_pk("family_3_enclave");
    const auto c_f1      = compute_pool_dev_commitment_v1(salt_t, pk_f1);
    const auto c_f2      = compute_pool_dev_commitment_v1(salt_t, pk_f2);

    table_entropy_policy pol_uncommitted_salt{};
    pol_uncommitted_salt.entropy_mode      = ENTROPY_MODE_FRIENDS_QUORUM;
    pol_uncommitted_salt.salt_is_committed = false;
    eosio::check(expect_throws([&]() {
        approve_pool_device(pol_uncommitted_salt, "bad-salted", true, {}, c_f1, 1U);
    }), "salted slot without salt_is_committed must fail (QRNG-11)");

    table_entropy_policy pol2{};
    pol2.entropy_mode         = ENTROPY_MODE_FRIENDS_QUORUM;
    pol2.min_quorum_k         = 1U;
    pol2.salt_is_committed    = true;
    pol2.table_salt_or_commit = salt_comm;
    approve_pool_device(pol2, "friend-1-salted", true,  {},    c_f1, 1U);
    approve_pool_device(pol2, "friend-2-salted", true,  {},    c_f2, 2U);
    approve_pool_device(pol2, "family-3-plain",  false, pk_f3, {},   2U);

    const auto sh0 = make_signed_share(0U, "friend_1_enclave", game_self, 303ULL, 1ULL, "f1_e", chain_a);
    const auto sh2 = make_signed_share(2U, "family_3_enclave", game_self, 303ULL, 1ULL, "f3_e", chain_a);

    // `r!` permutation grinding `[slot 2, slot 0]` MUST revert!
    entropy_draw_bundle draw_permuted{};
    draw_permuted.table_salt_32b = salt_t;
    draw_permuted.device_shares  = {sh2, sh0};
    eosio::check(expect_throws([&]() {
        resolve_table_entropy_draw(qrandom_acct, game_self, 303ULL, 1ULL, pol2, draw_permuted, 0ULL, eosio::time_point_sec(0U), chain_a);
    }), "descending slot_id permutation must revert");

    // Cross-chain replay (`chain_b` vs `chain_a`) MUST revert!
    entropy_draw_bundle draw_asc{};
    draw_asc.table_salt_32b = salt_t;
    draw_asc.device_shares  = {sh0, sh2};
    eosio::check(expect_throws([&]() {
        resolve_table_entropy_draw(qrandom_acct, game_self, 303ULL, 1ULL, pol2, draw_asc, 0ULL, eosio::time_point_sec(0U), chain_b);
    }), "cross-chain signature replay must revert");

    // Pre-committed `expected_shares_commit` mismatch (subset or last-signer entropy grinding) MUST revert!
    const auto good_commit = compute_round_shares_commit_v1({sh0, sh2});
    const auto sh1         = make_signed_share(1U, "friend_2_enclave", game_self, 303ULL, 1ULL, "f2_e", chain_a);
    entropy_draw_bundle draw_ground_subset{};
    draw_ground_subset.table_salt_32b = salt_t;
    draw_ground_subset.device_shares  = {sh0, sh1};
    eosio::check(expect_throws([&]() {
        resolve_table_entropy_draw(qrandom_acct, game_self, 303ULL, 1ULL, pol2, draw_ground_subset, 0ULL, eosio::time_point_sec(0U), chain_a, good_commit);
    }), "subset-ground device_shares mismatching expected_shares_commit must revert");

    const auto n_friends = resolve_table_entropy_draw(
        qrandom_acct, game_self, 303ULL, 1ULL, pol2, draw_asc, 0ULL, eosio::time_point_sec(0U), chain_a, good_commit
    );
    eosio::check(!is_zero_bytes_sdk(n_friends.data(), 32U), "Mode 2 committed draw failed");

    // Mode 3 Hybrid post-bet sequential + committed device circle
    table_entropy_policy pol3 = pol2;
    pol3.entropy_mode         = ENTROPY_MODE_HYBRID_PUB_FRIENDS;
    pol3.min_staked_spx       = MIN_PUBLIC_REP_STAKED_SPX;
    pol3.min_quality_eff_bps  = MIN_PUBLIC_REP_QUALITY_BPS;
    pol3.last_public_pool_id  = 14ULL;

    const auto h_sh0 = make_signed_share(0U, "friend_1_enclave", game_self, 404ULL, 1ULL, "h1_e", chain_a);
    const auto h_sh1 = make_signed_share(1U, "friend_2_enclave", game_self, 404ULL, 1ULL, "h2_e", chain_a);
    const auto h_com = compute_round_shares_commit_v1({h_sh0, h_sh1});

    entropy_draw_bundle draw_hyb{};
    draw_hyb.public_pool_id = 15ULL;
    draw_hyb.table_salt_32b = salt_t;
    draw_hyb.device_shares  = {h_sh0, h_sh1};
    const auto n_hybrid = resolve_table_entropy_draw(
        qrandom_acct, game_self, 404ULL, 1ULL, pol3, draw_hyb,
        15ULL, eosio::time_point_sec(1800000015U), chain_a, h_com
    );
    eosio::check(!is_zero_bytes_sdk(n_hybrid.data(), 32U), "Mode 3 hybrid draw failed");

    // Mode 0 encrypted-shelf commit-before-bet beacon settlement (`PUBLIC_BEACON_ID_FLAG | beacon_id`)
    // when `randpool` has 0 post-bet rows (`CRIT-02` invariant preserved)!
    {
        external::qrandom_beacons_table btbl(qrandom_acct, qrandom_acct.value);
        external::qrandom_beaconmeta_table bmtbl(qrandom_acct, qrandom_acct.value);
        external::qrandom_tickets_table ttbl(qrandom_acct, qrandom_acct.value);
        auto seed_beacon = [&](uint64_t bid, uint32_t ticket_commit_sec, uint32_t assigned_sec, uint32_t drawn_sec, size_t n_ops) {
            external::qrandom_beacon_view bv{};
            bv.beacon_id = bid;
            bv.context_id = 5000ULL + bid;
            bv.caller = "qntcrank1111"_n;
            for (size_t i = 0; i < n_ops; ++i) {
                const uint64_t tid = bid * 10ULL + i;
                bv.ticket_ids.push_back(tid);
                bv.generator_accounts.push_back(eosio::name("genqcicada11"_n.value + i));
                ttbl.emplace(qrandom_acct, [&](auto& tr) {
                    tr.ticket_id = tid;
                    tr.generator_account = eosio::name("genqcicada11"_n.value + i);
                    tr.chip_id = 100ULL + i;
                    tr.committed_at = eosio::time_point_sec(ticket_commit_sec);
                    tr.status = 2U;
                });
            }
            const std::string tag = "lafortuna_bcn_" + std::to_string(bid);
            bv.beacon_digest = eosio::sha256(tag.data(), static_cast<uint32_t>(tag.size()));
            bv.drawn_at = eosio::time_point_sec(drawn_sec);
            btbl.emplace(qrandom_acct, [&](auto& r) { r = bv; });
            bmtbl.emplace(qrandom_acct, [&](auto& mr) {
                mr.beacon_id = bid;
                mr.assigned_at = eosio::time_point_sec(assigned_sec);
                mr.distinct_group_count = static_cast<uint8_t>(n_ops);
            });
        };
        seed_beacon(500ULL, 1800000040U, 1800000045U, 1800000050U, 3U); // pre-bet
        seed_beacon(501ULL, 1800000040U, 1800000058U, 1800000070U, 3U); // [C1] pre-bet assigned (58 <= 60), post-bet drawn (70 > 60) -> MUST REVERT!
        seed_beacon(502ULL, 1800000055U, 1800000065U, 1800000075U, 3U); // FIRST post-bet assigned (65 > 60) >=3-op commit-before-bet beacon
        seed_beacon(503ULL, 1800000055U, 1800000068U, 1800000080U, 3U); // second post-bet beacon (cherry-pick attempt)

        table_entropy_policy pol_bcn{};
        pol_bcn.entropy_mode = ENTROPY_MODE_PUBLIC_REP;
        validate_initial_entropy_policy(pol_bcn);

        entropy_draw_bundle b_pre{};
        b_pre.public_pool_id = PUBLIC_BEACON_ID_FLAG | 500ULL;
        eosio::check(expect_throws([&]() {
            resolve_table_entropy_draw(qrandom_acct, game_self, 909ULL, 1ULL, pol_bcn, b_pre, 999ULL, eosio::time_point_sec(1800000060U));
        }), "pre-bet beacon must revert");

        entropy_draw_bundle b_preassign{};
        b_preassign.public_pool_id = PUBLIC_BEACON_ID_FLAG | 501ULL;
        eosio::check(expect_throws([&]() {
            resolve_table_entropy_draw(qrandom_acct, game_self, 909ULL, 1ULL, pol_bcn, b_preassign, 999ULL, eosio::time_point_sec(1800000060U));
        }), "[C1] pre-bet assigned beacon drawn after bet placement must revert");

        entropy_draw_bundle b_cherry{};
        b_cherry.public_pool_id = PUBLIC_BEACON_ID_FLAG | 503ULL;
        eosio::check(expect_throws([&]() {
            resolve_table_entropy_draw(qrandom_acct, game_self, 909ULL, 1ULL, pol_bcn, b_cherry, 999ULL, eosio::time_point_sec(1800000060U));
        }), "cherry-picking beacon 503 over first post-bet beacon 502 must revert");

        entropy_draw_bundle b_first{};
        b_first.public_pool_id = PUBLIC_BEACON_ID_FLAG | 502ULL;
        const auto n_bcn = resolve_table_entropy_draw(
            qrandom_acct, game_self, 909ULL, 1ULL, pol_bcn, b_first, 999ULL, eosio::time_point_sec(1800000060U)
        );
        eosio::check(!is_zero_bytes_sdk(n_bcn.data(), 32U), "Mode 0 PUBLIC_BEACON_ID_FLAG commit-before-bet settlement must succeed");

        // Replaying beacon 502 on round 2 MUST revert via tablebcn watermark!
        eosio::check(expect_throws([&]() {
            resolve_table_entropy_draw(qrandom_acct, game_self, 909ULL, 2ULL, pol_bcn, b_first, 999ULL, eosio::time_point_sec(1800000060U));
        }), "replaying already-settled beacon_id on same table must revert");
    }
}

void test_canonical_session_payload_hashes_v1() {
    const auto sc = eosio::sha256("shares_commit_v1", 16U);

    // 1. Roulette: 18 + 4 + 10*2 + 32 = 74 bytes
    const std::vector<roulette_bet_hash_leg_v1> legs = {
        {0U, 17U, 25000LL},
        {6U, 1U,  10000LL},
    };
    uint8_t raw_roul[74U] = {0U};
    std::memcpy(raw_roul + 0U, "SP8DE_ROUL_BETS_V1", 18U);
    write_le32_sdk(raw_roul + 18U, 2U);
    raw_roul[22U] = 0U; raw_roul[23U] = 17U; write_le64_sdk(raw_roul + 24U, 25000ULL);
    raw_roul[32U] = 6U; raw_roul[33U] = 1U;  write_le64_sdk(raw_roul + 34U, 10000ULL);
    std::memcpy(raw_roul + 42U, sc.data(), 32U);
    eosio::check(
        compute_roulette_bets_payload_hash_v1(legs, sc) ==
            eosio::sha256(reinterpret_cast<const char*>(raw_roul), sizeof(raw_roul)),
        "SP8DE_ROUL_BETS_V1 exact 74B preimage mismatch"
    );

    // 2. Plinko: 61 bytes
    uint8_t raw_plinko[61U] = {0U};
    std::memcpy(raw_plinko + 0U, "SP8DE_PLINKO_BET_V1", 19U);
    raw_plinko[19U] = 16U;
    raw_plinko[20U] = 2U;
    write_le64_sdk(raw_plinko + 21U, 50000ULL);
    std::memcpy(raw_plinko + 29U, sc.data(), 32U);
    eosio::check(
        compute_plinko_bet_payload_hash_v1(16U, 2U, 50000LL, sc) ==
            eosio::sha256(reinterpret_cast<const char*>(raw_plinko), sizeof(raw_plinko)),
        "SP8DE_PLINKO_BET_V1 exact 61B preimage mismatch"
    );

    // 3. Crash: 38 bytes
    uint8_t raw_crash[38U] = {0U};
    std::memcpy(raw_crash + 0U, "SP8DE_CRASH_BET_V1", 18U);
    write_le64_sdk(raw_crash + 18U, 9ULL);
    write_le64_sdk(raw_crash + 26U, 75000ULL);
    write_le32_sdk(raw_crash + 34U, 25000U);
    eosio::check(
        compute_crash_bet_payload_hash_v1(9ULL, 75000LL, 25000U) ==
            eosio::sha256(reinterpret_cast<const char*>(raw_crash), sizeof(raw_crash)),
        "SP8DE_CRASH_BET_V1 exact 38B preimage mismatch"
    );

    // 4. Blackjack deal: 32 bytes
    uint8_t raw_bj[32U] = {0U};
    std::memcpy(raw_bj + 0U, "SP8DE_BJ_DEAL_V1", 16U);
    write_le64_sdk(raw_bj + 16U, 3ULL);
    write_le64_sdk(raw_bj + 24U, 40000ULL);
    eosio::check(
        compute_bj_deal_payload_hash_v1(3ULL, 40000LL) ==
            eosio::sha256(reinterpret_cast<const char*>(raw_bj), sizeof(raw_bj)),
        "SP8DE_BJ_DEAL_V1 exact 32B preimage mismatch"
    );
}


static eosio::checksum256 hex64_to_cs256_gv(const char* hex) {
    auto hv = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));
        return static_cast<uint8_t>(10 + (c - 'A'));
    };
    std::array<uint8_t, 32> out{};
    for (size_t i = 0; i < 32; ++i) {
        out[i] = static_cast<uint8_t>((hv(hex[2 * i]) << 4U) | hv(hex[2 * i + 1]));
    }
    return eosio::checksum256(out);
}

void test_cross_language_golden_vectors_v243() {
    using namespace sp8de_game_sdk;
    const auto cid = hex64_to_cs256_gv("5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9");
    const auto sc  = hex64_to_cs256_gv("abababababababababababababababababababababababababababababababab");

    std::vector<roulette_bet_hash_leg_v1> rlegs = {
        {0U, 17U, 25000LL},
        {6U, 1U,  50000LL}
    };
    const auto roul_ph   = compute_roulette_bets_payload_hash_v1(rlegs, sc);
    const auto plinko_ph = compute_plinko_bet_payload_hash_v1(16U, 2U, 50000LL, sc);
    const auto crash_ph  = compute_crash_bet_payload_hash_v1(44ULL, 100000LL, 25000U);
    const auto bj_ph     = compute_bj_deal_payload_hash_v1(7ULL, 100000LL);

    eosio::check(roul_ph == hex64_to_cs256_gv("4dfe784371867162f3128c0e4d59ea98e9616874382a5a4c8fb2e51a2a3477dd"), "golden roul_ph mismatch");
    eosio::check(plinko_ph == hex64_to_cs256_gv("cf46d6d39cd221adc312a045e3350585d7824e25bde09e04e5e8257fef2d4d03"), "golden plinko_ph mismatch");
    eosio::check(crash_ph == hex64_to_cs256_gv("4c14c5acb43528e22542cd689504420a6632ee1c2586ae89d815b0247b9884c9"), "golden crash_ph mismatch");
    eosio::check(bj_ph == hex64_to_cs256_gv("14c54f3a21425d2368153f13e43d719a25f99ec4cd2fecc021f62543844af82b"), "golden bj_ph mismatch");

    eosio::check(
        compute_signed_session_action_digest_v1(cid, "spade.roul"_n, "hero.spade"_n, 1ULL, 9ULL, SESS_PERM_SPIN_OR_BET, 75000LL, roul_ph) ==
            hex64_to_cs256_gv("8fa53be664469e4ba25e0fd642eaef4a1bce7484b4a359aaaeaf26b6b6903d01"),
        "golden placespins digest mismatch"
    );
    eosio::check(
        compute_signed_session_action_digest_v1(cid, "spade.arcade"_n, "hero.spade"_n, 1ULL, 9ULL, SESS_PERM_SPIN_OR_BET, 50000LL, plinko_ph) ==
            hex64_to_cs256_gv("39462846494bc9dbbfdb21027bf60bb158a889be12c738ad8f1a143d5965cf36"),
        "golden placeplinkos digest mismatch"
    );
    eosio::check(
        compute_signed_session_action_digest_v1(cid, "spade.arcade"_n, "hero.spade"_n, 1ULL, 9ULL, SESS_PERM_SPIN_OR_BET, 100000LL, crash_ph) ==
            hex64_to_cs256_gv("62091948a4de8a6065801b2efb2d812bbecc73b8ec0d323c5de3149738bd4f08"),
        "golden placecrashs digest mismatch"
    );
    eosio::check(
        compute_signed_session_action_digest_v1(cid, "spade.bj21"_n, "hero.spade"_n, 1ULL, 9ULL, SESS_PERM_SPIN_OR_BET, 100000LL, bj_ph) ==
            hex64_to_cs256_gv("11d7ab8f1fceda0a9406a308482a6ed7452997a449d6f71557fa8b3b171ede70"),
        "golden dealbjs digest mismatch"
    );
}

void test_sp8de_play_act_v2_and_sessreplay_antireplay() {
    using namespace sp8de_game_sdk;
    const eosio::name game_self = "spade.roul2"_n;
    const eosio::name alice     = "alicev2play1"_n;
    const auto chain_id         = eosio::sha256("sp8de_play_v2_chain", 19U);
    const auto ph               = eosio::sha256("roulette_payload_v2", 19U);
    const char* key_lbl         = "alice_enclave_v2_key";
    const auto r1_pk            = eosio::test_crypto::derive_pubkey_from_label(1U, key_lbl, std::strlen(key_lbl));
    const eosio::time_point_sec t0(1800100000U);

    // 1. Exact 133-byte preimage check for `compute_signed_session_action_digest_v2`
    uint8_t raw133[133U] = {0U};
    std::memcpy(raw133 + 0U, "SP8DE_PLAY_ACT_V2", 17U);
    const auto cid_b = chain_id.extract_as_byte_array();
    std::memcpy(raw133 + 17U, cid_b.data(), 32U);
    write_le64_sdk(raw133 + 49U, game_self.value);
    write_le64_sdk(raw133 + 57U, alice.value);
    write_le64_sdk(raw133 + 65U, 7ULL);
    write_le64_sdk(raw133 + 73U, 42ULL);
    write_le32_sdk(raw133 + 81U, SESS_PERM_SPIN_OR_BET);
    write_le64_sdk(raw133 + 85U, 25000ULL);
    write_le64_sdk(raw133 + 93U, 50000ULL);
    const auto ph_b = ph.extract_as_byte_array();
    std::memcpy(raw133 + 101U, ph_b.data(), 32U);
    eosio::check(
        compute_signed_session_action_digest_v2(
            chain_id, game_self, alice, 7ULL, 42ULL, SESS_PERM_SPIN_OR_BET, 25000LL, 50000LL, ph
        ) == eosio::sha256(reinterpret_cast<const char*>(raw133), sizeof(raw133)),
        "[SC-MED-03] SP8DE_PLAY_ACT_V2 exact 133B preimage mismatch"
    );

    // 2. Mint session #42 (max_bet = 50,000, cumulative cap = 3,200,000)
    using sdk_sess_tbl = eosio::multi_index<"sessions"_n, arcade_session_row,
        eosio::indexed_by<"byplayertbl"_n, eosio::const_mem_fun<arcade_session_row, __uint128_t, &arcade_session_row::by_player_table>>,
        eosio::indexed_by<"bypubkey"_n,    eosio::const_mem_fun<arcade_session_row, eosio::checksum256, &arcade_session_row::by_pubkey>>
    >;
    sdk_sess_tbl sess(game_self, game_self.value);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice);
    mint_spade_play_session(sess, 42ULL, alice, 7ULL, r1_pk, 3600U, 50000LL, SESS_PERM_SPIN_OR_BET, t0);

    // Switch caller auth to `alice@spade.play`
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(alice, "spade.play"_n, true);

    // Action #1 signed with V2 (`cumulative_wagered_before_spx == 0`) succeeds
    const auto dig_v2_0 = compute_signed_session_action_digest_v2(
        chain_id, game_self, alice, 7ULL, 42ULL, SESS_PERM_SPIN_OR_BET, 25000LL, 0LL, ph
    );
    const auto sig_v2_0 = eosio::test_crypto::sign_digest_from_label(1U, key_lbl, std::strlen(key_lbl), dig_v2_0, true);
    authorize_signed_gameplay_action(
        sess, chain_id, game_self, alice, 7ULL, SESS_PERM_SPIN_OR_BET, 25000LL, t0, ph, sig_v2_0
    );
    eosio::check(sess.get(42ULL).cumulative_wagered_spx == 25000LL, "[SC-MED-03] V2 wager #1 must increment cumulative_wagered_spx");

    // Replaying V2 signature MUST revert!
    eosio::check(expect_throws([&]() {
        authorize_signed_gameplay_action(
            sess, chain_id, game_self, alice, 7ULL, SESS_PERM_SPIN_OR_BET, 25000LL, t0, ph, sig_v2_0
        );
    }), "[SC-MED-03] replaying V2 @spade.play signature must revert");

    // Action #2 signed with transitional V1 signature succeeds ONCE, and 2nd replay MUST revert via `sessreplay`!
    const auto dig_v1 = compute_signed_session_action_digest_v1(
        chain_id, game_self, alice, 7ULL, 42ULL, SESS_PERM_SPIN_OR_BET, 25000LL, ph
    );
    const auto sig_v1 = eosio::test_crypto::sign_digest_from_label(1U, key_lbl, std::strlen(key_lbl), dig_v1, true);
    authorize_signed_gameplay_action(
        sess, chain_id, game_self, alice, 7ULL, SESS_PERM_SPIN_OR_BET, 25000LL, t0, ph, sig_v1
    );
    eosio::check(sess.get(42ULL).cumulative_wagered_spx == 50000LL, "[SC-MED-03] transitional V1 wager #2 must succeed once");
    eosio::check(expect_throws([&]() {
        authorize_signed_gameplay_action(
            sess, chain_id, game_self, alice, 7ULL, SESS_PERM_SPIN_OR_BET, 25000LL, t0, ph, sig_v1
        );
    }), "[SC-MED-03] replaying legacy V1 @spade.play signature must revert via sessreplay");

    // Action #3 signed with V2 (`cumulative_wagered_before_spx == 50000`) succeeds!
    const auto dig_v2_50k = compute_signed_session_action_digest_v2(
        chain_id, game_self, alice, 7ULL, 42ULL, SESS_PERM_SPIN_OR_BET, 25000LL, 50000LL, ph
    );
    const auto sig_v2_50k = eosio::test_crypto::sign_digest_from_label(1U, key_lbl, std::strlen(key_lbl), dig_v2_50k, true);
    authorize_signed_gameplay_action(
        sess, chain_id, game_self, alice, 7ULL, SESS_PERM_SPIN_OR_BET, 25000LL, t0, ph, sig_v2_50k
    );
    eosio::check(sess.get(42ULL).cumulative_wagered_spx == 75000LL, "[SC-MED-03] V2 wager #3 must advance cumulative_wagered_spx to 75000");

    // Revoking session erases companion `sessreplay` row cleanly (`0` RAM leak)!
    session_sig_replays_table replays(game_self, game_self.value);
    eosio::check(replays.find(42ULL) != replays.end() && replays.get(42ULL).used_sig_digests.size() == 3U,
                 "[SC-MED-03] sessreplay must track 3 used signatures");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice);
    revoke_spade_play_session(sess, alice, 7ULL, t0);
    eosio::check(replays.find(42ULL) == replays.end(), "[SC-MED-03] revoke_spade_play_session must erase sessreplay row");
}

} // namespace

int main() {
    eosio::test_env::set_allow_synthetic_sig_recovery(false);
    test_rejection_sampler_and_solvency_math_dedup();
    test_p256_curve_validation_and_spade_play_sessions();
    test_canonical_session_payload_hashes_v1();
    test_cross_language_golden_vectors_v243();
    test_sp8de_play_act_v2_and_sessreplay_antireplay();
    test_all_four_entropy_pool_modes_and_anti_grinding();
    std::cout << "[PASS] sp8de_game_sdk_host_tests (P-256 curve validation, @spade.play caps/@active fallback, sequential post-bet entropy, solvency_math dedup)\n";
    return 0;
}
