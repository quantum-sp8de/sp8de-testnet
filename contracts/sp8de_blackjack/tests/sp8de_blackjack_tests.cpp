// SPDX-License-Identifier: Apache-2.0
// Comprehensive Native C++17 Unit & Security Regression Tests for `sp8de_blackjack` (`spade.bj21`).

#include <array>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include <qrandom_paradice/qrandom_paradice.hpp>
#include <sp8de_blackjack/sp8de_blackjack.hpp>

namespace {

using namespace sp8de_blackjack;

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

eosio::signature sign_bj_deal_sess(
    eosio::name                  contract_self,
    const eosio::checksum256&    chain_id,
    eosio::name                  player,
    uint64_t                     table_id,
    uint64_t                     shoe_id,
    int64_t                      wager_spx,
    const char*                  key_label,
    bool                         use_legacy_v1 = false
) {
    sessions_table sess_tbl(contract_self, contract_self.value);
    const uint64_t sid = sp8de_game_sdk::lookup_active_session_id(sess_tbl, player, table_id);
    const int64_t cum_before = sess_tbl.get(sid).cumulative_wagered_spx;
    const auto payload_hash = sp8de_game_sdk::compute_bj_deal_payload_hash_v1(shoe_id, wager_spx);
    const auto dig = use_legacy_v1
        ? sp8de_game_sdk::compute_signed_session_action_digest_v1(
              chain_id, contract_self, player, table_id, sid,
              sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx, payload_hash
          )
        : sp8de_game_sdk::compute_signed_session_action_digest_v2(
              chain_id, contract_self, player, table_id, sid,
              sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx, cum_before, payload_hash
          );
    return eosio::test_crypto::sign_digest_from_label(
        1U, key_label, static_cast<uint32_t>(std::strlen(key_label)), dig, true
    );
}

constexpr uint8_t card_rs(uint8_t rank_0_to_12, uint8_t suit_0_to_3 = 0U) noexcept {
    return static_cast<uint8_t>((rank_0_to_12 << 2U) | (suit_0_to_3 & 3U));
}

void ensure_bj_generator(eosio::name qrandom_acct, eosio::name gen) {
    external::qrandom_generators_table gtbl(qrandom_acct, qrandom_acct.value);
    if (gtbl.find(gen.value) == gtbl.end()) {
        gtbl.emplace(qrandom_acct, [&](auto& r) {
            r.owner             = gen;
            r.chip_id           = 3ULL;
            r.device_pubkey     = eosio::test_crypto::derive_pubkey_from_label(1U, "bj_gen", 6U);
            r.device_serial     = 903U;
            r.staked_spx_units  = 1200000000LL;
            r.quality_raw_bps   = 9960U;
            r.quality_eff_bps   = 9960U;
            r.quarantined       = false;
            r.unclaimed_rewards = eosio::asset(0LL, eosio::symbol("QRNG", 4));
        });
    }
}

void push_bj_pool_entry(eosio::name qrandom_acct, eosio::name gen, uint64_t pid, uint32_t submitted_sec) {
    ensure_bj_generator(qrandom_acct, gen);
    external::qrandom_randpool_table ptbl(qrandom_acct, qrandom_acct.value);
    const std::string tag = "bj_pool_" + std::to_string(pid);
    ptbl.emplace(qrandom_acct, [&](auto& r) {
        r.pool_id       = pid;
        r.generator     = gen;
        r.generator_seq = pid;
        r.qvalue        = static_cast<uint16_t>((pid * 2713ULL) & 0xFFFFULL);
        r.digest        = eosio::sha256(tag.data(), static_cast<uint32_t>(tag.size()));
        r.submitted_at  = eosio::time_point_sec(submitted_sec);
        r.consumed      = false;
    });
}

// Helper bundling `(cards, card_salts, merkle_proofs_9x)` from `shoe_312b` at cursor `start_pos`
struct merkle_deal_slice {
    std::vector<uint8_t>            cards;
    std::vector<eosio::checksum256> salts;
    std::vector<eosio::checksum256> proofs;
};

merkle_deal_slice make_merkle_slice(
    uint64_t                                                                 shoe_id,
    const std::vector<uint8_t>&                                              shoe_312b,
    const eosio::checksum256&                                                master_salt_32b,
    const std::array<std::vector<eosio::checksum256>, BJ_MERKLE_DEPTH + 1U>& layers,
    size_t                                                                   start_pos,
    size_t                                                                   count
) {
    merkle_deal_slice out{};
    for (size_t i = 0U; i < count; ++i) {
        const uint16_t pos = static_cast<uint16_t>(start_pos + i);
        out.cards.push_back(shoe_312b[pos]);
        out.salts.push_back(derive_bj_card_salt_v1(master_salt_32b, shoe_id, pos));
        append_bj_card_merkle_proof_9(layers, pos, out.proofs);
    }
    return out;
}

std::vector<uint8_t> make_custom_valid_6deck_shoe_with_prefix(const std::vector<uint8_t>& prefix) {
    uint8_t rem[BJ_DECK_CARDS];
    for (size_t c = 0U; c < BJ_DECK_CARDS; ++c) {
        rem[c] = static_cast<uint8_t>(BJ_SHOE_DECKS);
    }
    std::vector<uint8_t> shoe;
    shoe.reserve(BJ_SHOE_CARDS);
    for (uint8_t c : prefix) {
        eosio::check(c < BJ_DECK_CARDS && rem[c] > 0U, "invalid prefix card for 6-deck shoe");
        shoe.push_back(c);
        rem[c] -= 1U;
    }
    for (uint8_t c = 0U; c < BJ_DECK_CARDS; ++c) {
        while (rem[c] > 0U) {
            shoe.push_back(c);
            rem[c] -= 1U;
        }
    }
    eosio::check(is_valid_6deck_permutation_312(shoe), "custom 6-deck shoe invalid");
    return shoe;
}

void test_merkle_shoe_2step_commit_activate_and_rugpull_defense() {
    const uint8_t ACE  = card_rs(12U, 0U);
    const uint8_t TEN  = card_rs(8U,  1U);
    const uint8_t SIX  = card_rs(4U,  2U);
    const uint8_t NINE = card_rs(7U,  3U);

    eosio::check(evaluate_bj_cards({ACE, TEN}, false).is_natural_21, "Ace+Ten must be Natural 21");
    eosio::check(!evaluate_bj_cards({ACE, TEN}, true).is_natural_21, "21 after split must NOT be Natural 21");
    eosio::check(evaluate_bj_cards({ACE, SIX}, false).is_soft, "Ace+6 must be soft 17");
    eosio::check(evaluate_bj_cards({ACE, SIX, NINE}, false).total == 16U, "Ace+6+9 must be hard 16");

    const eosio::name bj_acct     = "spade.bj21"_n;
    const eosio::name admin_acct  = "spade.admin"_n;
    const eosio::name token_acct  = "eosio.token"_n;
    const eosio::name qrand_acct  = "qrandom.para"_n;
    const eosio::name treas_acct  = "spade.treas"_n;
    const eosio::name dealer_acct = "bj.dealer"_n;
    const eosio::name player_acct = "bj.player"_n;

    push_bj_pool_entry(qrand_acct, "gen.bj1"_n, 1ULL, 1800000000U);

    sp8de_blackjack_contract bj(bj_acct, token_acct);
    eosio::test_env::mock_now_sec() = 1800000000U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    bj.init(admin_acct, token_acct, qrand_acct, treas_acct);
    const auto bj21_chain_id = eosio::sha256("sp8de_bj21_chain", 16U);
    bj.setchainid(admin_acct, bj21_chain_id);

    bj.on_transfer(dealer_acct, bj_acct, eosio::asset(100000000LL, SPX_SYMBOL), "deposit");
    bj.on_transfer(player_acct, bj_acct, eosio::asset(10000000LL,  SPX_SYMBOL), "deposit");

    sp8de_game_sdk::table_entropy_policy pol{};
    pol.entropy_mode = sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP;

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(dealer_acct);
    bj.createtable(dealer_acct, 100LL, 2000000LL, 1000U, 10U, 100000000LL, pol);

    const auto sess_pk = eosio::test_crypto::derive_pubkey_from_label(1U, "bj_player_sess", 14U);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct);
    bj.authsession(player_acct, 1ULL, sess_pk, 7200U, 500000LL);

    // 1. Legacy 1-tx `openshoe` MUST revert unconditionally!
    const uint64_t shoe1_id    = 1ULL;
    const auto     dealer_sec1 = eosio::sha256("dealer_shoe1_secret", 19U);
    const auto     salt1       = eosio::sha256("dealer_shoe1_salt32", 19U);
    const auto     seed_comm1  = compute_bj_dealer_seed_commit(shoe1_id, dealer_sec1);
    sp8de_game_sdk::entropy_draw_bundle d_old{}; d_old.public_pool_id = 1ULL;

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(dealer_acct);
    eosio::check(expect_throws([&]() {
        bj.openshoe(dealer_acct, 1ULL, seed_comm1, seed_comm1, 208U, d_old);
    }), "legacy 1-tx openshoe must be disabled");

    // 2. 2-step `commitshoe` -> post-commit entropy -> `activateshoe`
    bj.commitshoe(dealer_acct, 1ULL, seed_comm1, 208U);

    // `withdrawlp` while shoe is `COMMITTED` (unrevealed) MUST revert (`GAME-02` rug-pull ban)!
    eosio::check(expect_throws([&]() {
        bj.withdrawlp(dealer_acct, 1ULL, eosio::asset(10000LL, SPX_SYMBOL));
    }), "withdrawlp with committed unrevealed shoe must revert");

    // Committing a second shoe before revealing the first MUST revert!
    eosio::check(expect_throws([&]() {
        bj.commitshoe(dealer_acct, 1ULL, seed_comm1, 208U);
    }), "committing second shoe before revealing prior shoe must revert");

    eosio::test_env::mock_now_sec() += 1U;
    push_bj_pool_entry(qrand_acct, "gen.bj1"_n, 2ULL, eosio::test_env::mock_now_sec());

    sp8de_game_sdk::table_entropy_policy sim_pol = pol;
    sp8de_game_sdk::entropy_draw_bundle draw1{}; draw1.public_pool_id = 2ULL;
    const auto n_pool1 = sp8de_game_sdk::resolve_table_entropy_draw(
        qrand_acct, bj_acct, 1ULL, shoe1_id, sim_pol, draw1, 2ULL, eosio::time_point_sec(1800000000U)
    );
    const auto shoe1_312b = sp8de_game_sdk::fisher_yates_shoe_312(compute_bj_shoe_seed(shoe1_id, dealer_sec1, n_pool1));
    const auto layers1    = build_bj_shoe_merkle_layers_9(shoe1_id, shoe1_312b, salt1);
    const auto h_shoe1    = layers1[BJ_MERKLE_DEPTH][0U];

    // Pre-commit `pool_id = 1` MUST fail `activateshoe`
    eosio::check(expect_throws([&]() {
        bj.activateshoe(dealer_acct, shoe1_id, h_shoe1, d_old);
    }), "pre-commit randpool entry must fail activateshoe");

    bj.activateshoe(dealer_acct, shoe1_id, h_shoe1, draw1);

    // `withdrawlp` while shoe is `OPEN` (even with 0 active hands!) MUST revert until `revealshoe` (`GAME-02`)!
    eosio::check(expect_throws([&]() {
        bj.withdrawlp(dealer_acct, 1ULL, eosio::asset(10000LL, SPX_SYMBOL));
    }), "withdrawlp before revealshoe must revert");

    // 3. Play 5 sequential hands off `shoe1_312b`, proving synchronous Merkle rejection of ANY dishonest card + 0 `hands` RAM leak!
    bj_hands_table hands(bj_acct, bj_acct.value);
    size_t cur = 0U;
    // Unsigned dealbj under @spade.play MUST revert; forged dealbjs sig MUST revert!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);
    eosio::check(expect_throws([&]() {
        bj.dealbj(player_acct, shoe1_id, 20000LL);
    }), "unsigned dealbj under @spade.play must revert");
    eosio::check(expect_throws([&]() {
        const auto bad_sig = sign_bj_deal_sess(bj_acct, bj21_chain_id, player_acct, 1ULL, shoe1_id, 20000LL, "wrong_bj_sess");
        bj.dealbjs(player_acct, shoe1_id, 20000LL, bad_sig);
    }), "forged session_sig_r1 on dealbjs must revert");

    for (int h = 0; h < 5; ++h) {
        eosio::test_env::clear_auth();
        if (h == 0) {
            // Hand 0 exercises @active unsigned dealbj compatibility
            eosio::test_env::set_auth(player_acct);
            bj.dealbj(player_acct, shoe1_id, 20000LL);
        } else {
            // Hands 1..4 exercise signed @spade.play dealbjs
            eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);
            const auto ssig = sign_bj_deal_sess(bj_acct, bj21_chain_id, player_acct, 1ULL, shoe1_id, 20000LL, "bj_player_sess");
            bj.dealbjs(player_acct, shoe1_id, 20000LL, ssig);
        }

        const uint64_t hid = static_cast<uint64_t>(h + 1);
        auto deal_sl = make_merkle_slice(shoe1_id, shoe1_312b, salt1, layers1, cur, 3U);

        // Dishonest card swap on `supplycards` MUST revert synchronously on-chain (`GAME-02`)!
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        auto forged_cards = deal_sl.cards;
        forged_cards[0] = static_cast<uint8_t>((forged_cards[0] + 1U) % 52U);
        eosio::check(expect_throws([&]() {
            bj.supplycards(dealer_acct, hid, forged_cards, deal_sl.salts, deal_sl.proofs);
        }), "dishonest card swap must fail synchronous 9-level Merkle check in supplycards");

        bj.supplycards(dealer_acct, hid, deal_sl.cards, deal_sl.salts, deal_sl.proofs);
        cur += 3U;

        // Mid-hand `withdrawlp` while `locked_liability_spx > 0` MUST revert!
        if (hands.find(hid) != hands.end()) {
            eosio::check(expect_throws([&]() {
                bj.withdrawlp(dealer_acct, 1ULL, eosio::asset(10000LL, SPX_SYMBOL));
            }), "mid-hand withdrawlp must revert");
        }

        while (hands.find(hid) != hands.end() && hands.get(hid).phase == HAND_PLAYER_TURN) {
            const auto hrow = hands.get(hid);
            const auto& box = (hrow.active_box == 0U) ? hrow.box0_cards : hrow.box1_cards;
            const auto sc   = evaluate_bj_cards(box, hrow.is_split);

            eosio::test_env::clear_auth();
            eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);
            if (box.size() == 2U && (sc.total == 10U || sc.total == 11U)) {
                // F-04: Mid-hand `doublebj` SUCCEEDS directly under `@spade.play` with active unexpired session!
                bj.doublebj(player_acct, hid);
                auto sl1 = make_merkle_slice(shoe1_id, shoe1_312b, salt1, layers1, cur++, 1U);
                eosio::test_env::clear_auth();
                eosio::test_env::set_auth(dealer_acct);
                bj.supplycards(dealer_acct, hid, sl1.cards, sl1.salts, sl1.proofs);
            } else if (sc.total < 17U) {
                bj.hitbj(player_acct, hid);
                auto sl1 = make_merkle_slice(shoe1_id, shoe1_312b, salt1, layers1, cur++, 1U);
                eosio::test_env::clear_auth();
                eosio::test_env::set_auth(dealer_acct);
                bj.supplycards(dealer_acct, hid, sl1.cards, sl1.salts, sl1.proofs);
            } else {
                bj.standbj(player_acct, hid);
            }
        }

        if (hands.find(hid) != hands.end() && hands.get(hid).phase == HAND_DEALER_DRAW) {
            const auto hrow   = hands.get(hid);
            const auto p0_sc  = evaluate_bj_cards(hrow.box0_cards, hrow.is_split);
            const bool b0_bst = p0_sc.is_bust;
            const bool b1_bst = !hrow.is_split || evaluate_bj_cards(hrow.box1_cards, true).is_bust;
            size_t draw_cnt = 0U;
            if (p0_sc.is_natural_21 || (b0_bst && b1_bst && hrow.insurance_wager_spx > 0LL)) {
                draw_cnt = 1U;
            } else {
                auto d_cards = hrow.dealer_cards;
                while (d_cards.size() < 2U || evaluate_bj_cards(d_cards, false).total < 17U) {
                    d_cards.push_back(shoe1_312b[cur + draw_cnt]);
                    ++draw_cnt;
                }
            }
            auto d_sl = make_merkle_slice(shoe1_id, shoe1_312b, salt1, layers1, cur, draw_cnt);
            cur += draw_cnt;
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(dealer_acct);
            bj.supplycards(dealer_acct, hid, d_sl.cards, d_sl.salts, d_sl.proofs);
        }
        // Settled `hands` row MUST be erased (`0` RAM leak, `GAME-07`)!
        eosio::check(hands.find(hid) == hands.end(), "settled Blackjack hand row must be erased");
    }

    // Genuine `revealshoe` verifies 9-level Merkle root, 6x52 permutation, Fisher-Yates seed, and dealt prefix!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(dealer_acct);
    eosio::check(expect_throws([&]() {
        bj.revealshoe(dealer_acct, shoe1_id, shoe1_312b, eosio::sha256("bad_salt", 8U), dealer_sec1);
    }), "wrong salt_32b must fail revealshoe");
    bj.revealshoe(dealer_acct, shoe1_id, shoe1_312b, salt1, dealer_sec1);

    // NOW that `shoe1` is `SHOE_STATUS_REVEALED` and `locked_liability_spx == 0`, `withdrawlp` SUCCEEDS!
    bj.withdrawlp(dealer_acct, 1ULL, eosio::asset(10000LL, SPX_SYMBOL));
    bj.on_transfer(dealer_acct, bj_acct, eosio::asset(10000LL, SPX_SYMBOL), "lp_deposit:1");

    bj_tables_table tbls(bj_acct, bj_acct.value);
    bj_balances_table bals(bj_acct, bj_acct.value);
    blackjack_config_singleton cfg_tbl(bj_acct, bj_acct.value);
    const auto trow = tbls.get(1ULL);
    const auto cfg  = cfg_tbl.get();
    const int64_t vault_delta = trow.vault_balance_spx - 100000000LL;
    eosio::check(
        trow.cumulative_wager_spx == trow.cumulative_paid_spx + trow.cumulative_rake_spx + vault_delta,
        "Blackjack cumulative conservation mismatch"
    );
    eosio::check(
        (100000000LL + 10000000LL) == (trow.vault_balance_spx + bals.get(player_acct.value).balance_spx + cfg.accrued_rake_spx),
        "Global SPX conservation failed on Shoe #1"
    );
}

void test_bj_insurance_bust_bugfix_split_aces_and_dealer_timeout_penalty() {
    const eosio::name bj_acct     = "spade.bj22"_n;
    const eosio::name admin_acct  = "spade.admin"_n;
    const eosio::name token_acct  = "eosio.token"_n;
    const eosio::name qrand_acct  = "qrandom.para"_n;
    const eosio::name treas_acct  = "spade.treas"_n;
    const eosio::name dealer_acct = "bj.dealer2"_n;
    const eosio::name player_acct = "bj.player2"_n;
    const eosio::name crank_acct  = "bj.crank"_n;

    push_bj_pool_entry(qrand_acct, "gen.bj2"_n, 101ULL, 1800100000U);

    sp8de_blackjack_contract bj(bj_acct, token_acct);
    eosio::test_env::mock_now_sec() = 1800100000U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    bj.init(admin_acct, token_acct, qrand_acct, treas_acct);
    const auto bj22_chain_id = eosio::sha256("sp8de_bj22_chain", 16U);
    bj.setchainid(admin_acct, bj22_chain_id);

    bj.on_transfer(dealer_acct, bj_acct, eosio::asset(100000000LL, SPX_SYMBOL), "deposit");
    bj.on_transfer(player_acct, bj_acct, eosio::asset(10000000LL,  SPX_SYMBOL), "deposit");

    sp8de_game_sdk::table_entropy_policy pol{};
    pol.entropy_mode = sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP;

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(dealer_acct);
    bj.createtable(dealer_acct, 100LL, 2000000LL, 1000U, 10U, 100000000LL, pol);

    const auto sess_pk = eosio::test_crypto::derive_pubkey_from_label(1U, "bj_player2_sess", 15U);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct);
    bj.authsession(player_acct, 1ULL, sess_pk, 7200U, 500000LL);

    // Construct a Merkle-committed 312-card shoe with deterministic prefix for targeted scenario tests:
    //   Hand 1 (GAME-04 HIT bust + winning 2:1 insurance):  [10, 6, Ace] -> hit [10 (bust=26)] -> dealer hole [King (Natural 21!)]
    //   Hand 2 (GAME-04 DOUBLE bust + winning 2:1 insurance): [9, 7, Ace] -> double [10 (bust=26)] -> dealer hole [Queen (Natural 21!)]
    //   Hand 3 (Split Aces 1-card auto-stand):              [Ace, Ace, 7] -> split [King, 9] -> dealer [10]
    //   Hand 4 (Player-turn expirehand auto-stand):         [8, 8, 6] -> split [2, 3] -> timeout -> dealer [10, 8 (bust=24)]
    //   Hand 5 (Dealer-timeout penalty payout `GAME-02`):   [5, 5, Ace] -> insure + split [6, 6] -> double box0 -> dealer stalls!
    const std::vector<uint8_t> prefix = {
        // Hand 1 (5 cards):
        card_rs(8U, 0U), card_rs(4U, 1U), card_rs(12U, 2U), card_rs(8U, 1U), card_rs(11U, 3U),
        // Hand 2 (5 cards):
        card_rs(7U, 0U), card_rs(5U, 1U), card_rs(12U, 0U), card_rs(8U, 2U), card_rs(10U, 3U),
        // Hand 3 (6 cards):
        card_rs(12U, 1U), card_rs(12U, 3U), card_rs(5U, 2U), card_rs(11U, 0U), card_rs(7U, 1U), card_rs(8U, 3U),
        // Hand 4 (7 cards):
        card_rs(6U, 0U), card_rs(6U, 1U), card_rs(4U, 0U), card_rs(0U, 0U), card_rs(1U, 1U), card_rs(8U, 0U), card_rs(6U, 2U),
        // Hand 5 (5 cards dealt before dealer stalls):
        card_rs(3U, 0U), card_rs(3U, 1U), card_rs(12U, 1U), card_rs(4U, 2U), card_rs(4U, 3U),
    };
    const auto custom_shoe = make_custom_valid_6deck_shoe_with_prefix(prefix);
    const auto master_salt = eosio::sha256("custom_merkle_shoe_salt", 23U);
    const auto dealer_sec  = eosio::sha256("custom_merkle_shoe_sec", 22U);
    const auto layers      = build_bj_shoe_merkle_layers_9(1ULL, custom_shoe, master_salt);
    const auto h_shoe      = layers[BJ_MERKLE_DEPTH][0U];

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(dealer_acct);
    bj.commitshoe(dealer_acct, 1ULL, compute_bj_dealer_seed_commit(1ULL, dealer_sec), 208U);

    eosio::test_env::mock_now_sec() += 1U;
    push_bj_pool_entry(qrand_acct, "gen.bj2"_n, 102ULL, eosio::test_env::mock_now_sec());
    sp8de_game_sdk::entropy_draw_bundle draw{}; draw.public_pool_id = 102ULL;
    bj.activateshoe(dealer_acct, 1ULL, h_shoe, draw);

    bj_balances_table bals(bj_acct, bj_acct.value);
    bj_hands_table    hands(bj_acct, bj_acct.value);
    bj_tables_table   tbls(bj_acct, bj_acct.value);
    size_t cur = 0U;

    // --- Hand 1 (`GAME-04` Regression): Player has 16 vs Dealer Ace, buys insurance (10,000), hits 10 & BUSTS (26)!
    //     Hand MUST advance to HAND_DEALER_DRAW (NOT forfeit insurance!), reveal Dealer King (Natural-21), and pay 30,000!
    const int64_t bal_pre_h1 = bals.get(player_acct.value).balance_spx;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);
    const auto h1_v1_sig = sign_bj_deal_sess(bj_acct, bj22_chain_id, player_acct, 1ULL, 1ULL, 20000LL, "bj_player2_sess", true);
    bj.dealbjs(player_acct, 1ULL, 20000LL, h1_v1_sig);

    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 3U); cur += 3U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 1ULL, sl.cards, sl.salts, sl.proofs);
    }

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);
    {
        sessions_table sess_tbl(bj_acct, bj_acct.value);
        const int64_t cum_pre_ins = sess_tbl.get(1ULL).cumulative_wagered_spx;
        bj.insurebj(player_acct, 1ULL); // +10,000 under @spade.play -> total 30,000 wagered!
        eosio::check(sess_tbl.get(1ULL).cumulative_wagered_spx == cum_pre_ins + 10000LL,
                     "[F-04] @spade.play insurebj must increment cumulative_wagered_spx");
    }
    bj.hitbj(player_acct, 1ULL);

    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 1U); cur += 1U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 1ULL, sl.cards, sl.salts, sl.proofs); // 16 + 10 = 26 BUST!
    }
    eosio::check(hands.find(1ULL) != hands.end() && hands.get(1ULL).phase == HAND_DEALER_DRAW,
                 "GAME-04: busted player carrying active insurance MUST advance to HAND_DEALER_DRAW");

    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 1U); cur += 1U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 1ULL, sl.cards, sl.salts, sl.proofs); // Dealer reveals King -> Natural 21!
    }
    eosio::check(hands.find(1ULL) == hands.end(), "settled Hand 1 must be erased");
    eosio::check(bals.get(player_acct.value).balance_spx == bal_pre_h1,
                 "GAME-04: winning 2:1 insurance (30,000) must be paid even after player hit-bust");

    // --- Hand 2 (`GAME-04` Double-Down Bust + Insurance): 16 vs Dealer Ace, insure (10,000), double (+20,000 -> 50,000 total), busts -> pays 30,000 insurance!
    const int64_t bal_pre_h2 = bals.get(player_acct.value).balance_spx;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);
    // SC-MED-03: Replaying Hand 1's identical V1 signature on the same shoe/wager MUST be blocked by `sessreplay`!
    eosio::check(expect_throws([&]() {
        bj.dealbjs(player_acct, 1ULL, 20000LL, h1_v1_sig);
    }), "[SC-MED-03] replaying Hand 1 V1 dealbjs signature on Hand 2 must revert");
    bj.dealbjs(player_acct, 1ULL, 20000LL, sign_bj_deal_sess(bj_acct, bj22_chain_id, player_acct, 1ULL, 1ULL, 20000LL, "bj_player2_sess"));
    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 3U); cur += 3U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 2ULL, sl.cards, sl.salts, sl.proofs);
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct);
    bj.insurebj(player_acct, 2ULL);
    bj.doublebj(player_acct, 2ULL);
    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 1U); cur += 1U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 2ULL, sl.cards, sl.salts, sl.proofs); // 16 + 10 = 26 double-bust!
    }
    eosio::check(hands.find(2ULL) != hands.end() && hands.get(2ULL).phase == HAND_DEALER_DRAW,
                 "GAME-04: double-busted player carrying active insurance MUST advance to HAND_DEALER_DRAW");
    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 1U); cur += 1U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 2ULL, sl.cards, sl.salts, sl.proofs); // Dealer reveals Queen -> Natural 21!
    }
    eosio::check(bals.get(player_acct.value).balance_spx == bal_pre_h2 - 50000LL + 30000LL,
                 "GAME-04: double-busted hand must still receive 30,000 winning insurance payout");

    // --- Hand 3: Split-Aces 1-card auto-stand rule (`1:1` on 21, not `3:2`)
    const int64_t bal_pre_h3 = bals.get(player_acct.value).balance_spx;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);
    bj.dealbjs(player_acct, 1ULL, 20000LL, sign_bj_deal_sess(bj_acct, bj22_chain_id, player_acct, 1ULL, 1ULL, 20000LL, "bj_player2_sess"));
    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 3U); cur += 3U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 3ULL, sl.cards, sl.salts, sl.proofs);
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);
    {
        sessions_table sess_tbl(bj_acct, bj_acct.value);
        const int64_t cum_pre_spl = sess_tbl.get(1ULL).cumulative_wagered_spx;
        bj.splitbj(player_acct, 3ULL); // +20,000 under @spade.play!
        eosio::check(sess_tbl.get(1ULL).cumulative_wagered_spx == cum_pre_spl + 20000LL,
                     "[F-04] @spade.play splitbj must increment cumulative_wagered_spx");

        // Verify cumulative cap enforcement on mid-hand @spade.play wagers (while @active remains unaffected)
        sess_tbl.modify(sess_tbl.find(1ULL), eosio::same_payer, [&](auto& row) {
            row.max_cumulative_wager_spx = row.cumulative_wagered_spx + 1000LL;
        });
        eosio::check(expect_throws([&]() {
            bj.doublebj(player_acct, 3ULL);
        }), "[F-04] mid-hand @spade.play wager exceeding max_cumulative_wager_spx must revert");
        sess_tbl.modify(sess_tbl.find(1ULL), eosio::same_payer, [&](auto& row) {
            row.max_cumulative_wager_spx = 0LL; // restore default 100x cap for subsequent hands
        });
    }
    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 2U); cur += 2U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 3ULL, sl.cards, sl.salts, sl.proofs);
    }
    eosio::check(hands.get(3ULL).phase == HAND_DEALER_DRAW, "Split Aces must auto-stand");
    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 1U); cur += 1U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 3ULL, sl.cards, sl.salts, sl.proofs);
    }
    eosio::check(bals.get(player_acct.value).balance_spx - bal_pre_h3 == 40000LL, "Split Aces 80,000 gross - 40,000 wager = +40,000");

    // --- Hand 4: Player-turn timeout (`+120s`) auto-stands -> dealer busts -> player wins
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);
    bj.dealbjs(player_acct, 1ULL, 20000LL, sign_bj_deal_sess(bj_acct, bj22_chain_id, player_acct, 1ULL, 1ULL, 20000LL, "bj_player2_sess"));
    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 3U); cur += 3U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 4ULL, sl.cards, sl.salts, sl.proofs);
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct);
    bj.splitbj(player_acct, 4ULL);
    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 2U); cur += 2U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 4ULL, sl.cards, sl.salts, sl.proofs);
    }
    eosio::test_env::mock_now_sec() += 120U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(crank_acct);
    bj.expirehand(crank_acct, 4ULL);
    eosio::check(hands.get(4ULL).phase == HAND_DEALER_DRAW, "player timeout must advance to HAND_DEALER_DRAW");
    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 2U); cur += 2U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 4ULL, sl.cards, sl.salts, sl.proofs);
    }

    // --- Hand 5 (`GAME-02` Dealer Timeout Penalty): Player commits base (20,000) + insurance (10,000) + split (20,000) + double (20,000) = 70,000,
    //     dealer stalls on `HAND_AWAITING_DOUBLE_CARD` -> `expirehand` pays WORST-CASE WINNING PAYOUT (`120,000` = `2x` on `40,000 + 20,000` boxes)!
    const int64_t bal_pre_stall   = bals.get(player_acct.value).balance_spx;
    const int64_t vault_pre_stall = tbls.get(1ULL).vault_balance_spx;

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(player_acct, "spade.play"_n, true);
    bj.dealbjs(player_acct, 1ULL, 20000LL, sign_bj_deal_sess(bj_acct, bj22_chain_id, player_acct, 1ULL, 1ULL, 20000LL, "bj_player2_sess"));
    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 3U); cur += 3U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 5ULL, sl.cards, sl.salts, sl.proofs);
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct);
    bj.insurebj(player_acct, 5ULL);
    bj.splitbj(player_acct, 5ULL);
    {
        auto sl = make_merkle_slice(1ULL, custom_shoe, master_salt, layers, cur, 2U); cur += 2U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(dealer_acct);
        bj.supplycards(dealer_acct, 5ULL, sl.cards, sl.salts, sl.proofs);
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player_acct);
    bj.doublebj(player_acct, 5ULL); // box0_stake=40,000, box1_stake=20,000, ins=10,000 -> total=70,000

    eosio::test_env::mock_now_sec() += 59U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(crank_acct);
    eosio::check(expect_throws([&]() {
        bj.expirehand(crank_acct, 5ULL);
    }), "expirehand before 60s dealer deadline must revert");

    eosio::test_env::mock_now_sec() += 1U;
    bj.expirehand(crank_acct, 5ULL);

    eosio::check(hands.begin() == hands.end(), "expired hand row must be erased (0 RAM leak)");
    // Player wagered 70,000 and receives 120,000 worst-case winning gross payout (+50,000 net profit from dealer's locked vault!)
    eosio::check(bals.get(player_acct.value).balance_spx == bal_pre_stall - 70000LL + 120000LL,
                 "GAME-02: dealer timeout must pay worst-case winning payout (120,000 gross) to stalled player");
    eosio::check(tbls.get(1ULL).vault_balance_spx < vault_pre_stall, "dealer vault must pay stalled-hand winning liability");
    eosio::check(tbls.get(1ULL).locked_liability_spx == 0LL, "0 stuck LP liability after dealer timeout");

    // Global conservation check across entire `spade.bj22` instance!
    blackjack_config_singleton cfg_tbl(bj_acct, bj_acct.value);
    const auto trow = tbls.get(1ULL);
    const auto cfg  = cfg_tbl.get();
    const int64_t p_end = bals.get(player_acct.value).balance_spx;
    const int64_t vault_delta = trow.vault_balance_spx - 100000000LL;
    eosio::check(
        trow.cumulative_wager_spx == trow.cumulative_paid_spx + trow.cumulative_rake_spx + vault_delta,
        "Blackjack cumulative conservation mismatch after dealer-timeout penalty"
    );
    eosio::check(
        (100000000LL + 10000000LL) == (trow.vault_balance_spx + p_end + cfg.accrued_rake_spx),
        "Global SPX conservation failed after dealer-timeout penalty"
    );
}

} // namespace

int main() {
    eosio::test_env::set_allow_synthetic_sig_recovery(false);
    test_merkle_shoe_2step_commit_activate_and_rugpull_defense();
    test_bj_insurance_bust_bugfix_split_aces_and_dealer_timeout_penalty();
    std::cout << "[PASS] sp8de_blackjack_host_tests (9-level Merkle h_shoe, 2-step commit/activate, synchronous card proofs, GAME-04 insurance bust fix, dealer-timeout penalty, 0 RAM leak)\n";
    return 0;
}
