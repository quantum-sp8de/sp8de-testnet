// SPDX-License-Identifier: Apache-2.0
// SP8DE Quantum Blackjack 21 Smart Contract (`spade.bj21`).
// Committed 6-deck (`312`-card) La Fortuna Fisher-Yates shoe with 9-level binary Merkle root `h_shoe`:
//   - 2-step `commitshoe` -> post-commit sequential quantum entropy -> `activateshoe` (`QRNG-01`, `QRNG-02`, `GAME-02`);
//   - `h_shoe` is the 9-level (`512`-leaf) binary Merkle root of `312` card leaves
//     `SHA256("SP8DE_BJ_CARD_V1" || LE64(shoe_id) || LE16(pos) || uint8(card) || card_salt_32b)` (`59B`),
//     verified synchronously per card on every `supplycards` call (`GAME-02`);
//   - Full `shoe_312b` + `salt_32b` + `dealer_secret_32b` verified on `revealshoe`, with `withdrawlp` blocked
//     whenever `locked_liability_spx > 0` or any shoe on `table_id` is unrevealed (`GAME-02`);
//   - Worst-case dealer-timeout payout in `expirehand`, `2:1` insurance hole-card peek even on player bust (`GAME-04`),
//     and immediate `hands.erase(...)` on settlement (`0` `get_self()` RAM leak, `GAME-07`).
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

namespace sp8de_blackjack {

static constexpr eosio::symbol SPX_SYMBOL                 = eosio::symbol("SPX", 4);
static constexpr eosio::symbol SPAX_SYMBOL                = eosio::symbol("SPAX", 4);
static constexpr eosio::symbol QRC_SYMBOL                 = eosio::symbol("QRC", 4);
static constexpr size_t        BJ_DECK_CARDS              = 52U;
static constexpr size_t        BJ_SHOE_DECKS              = 6U;
static constexpr size_t        BJ_SHOE_CARDS              = 312U; // 6 * 52
static constexpr size_t        BJ_MERKLE_DEPTH            = 9U;   // 2^9 = 512 >= 312
static constexpr size_t        BJ_MERKLE_LEAVES           = (1U << BJ_MERKLE_DEPTH);
static constexpr uint16_t      BJ_MIN_CUT_CARD            = 104U; // >= 2 decks dealt before cut
static constexpr uint16_t      BJ_MAX_CUT_CARD            = 260U; // >= 52-card tail buffer after cut

static constexpr uint8_t       SHOE_STATUS_OPEN           = 0U;
static constexpr uint8_t       SHOE_STATUS_REVEALED       = 1U;
static constexpr uint8_t       SHOE_STATUS_COMMITTED      = 2U;

static constexpr uint8_t       HAND_AWAITING_DEAL         = 0U;
static constexpr uint8_t       HAND_PLAYER_TURN           = 1U;
static constexpr uint8_t       HAND_AWAITING_HIT_CARD     = 2U;
static constexpr uint8_t       HAND_AWAITING_DOUBLE_CARD  = 3U;
static constexpr uint8_t       HAND_AWAITING_SPLIT_CARDS  = 4U;
static constexpr uint8_t       HAND_DEALER_DRAW           = 5U;
static constexpr uint8_t       HAND_SETTLED               = 6U;
static constexpr uint8_t       HAND_EXPIRED_REFUNDED      = 7U;

static constexpr uint32_t      DEFAULT_BJ_TURN_TTL_SEC    = 120U;
static constexpr uint32_t      DEFAULT_BJ_DEALER_TTL_SEC  = 60U;

inline constexpr bool is_terminal_bj_phase(uint8_t phase) noexcept {
    return phase == HAND_SETTLED || phase == HAND_EXPIRED_REFUNDED;
}

static constexpr char BJ_SEED_COMMIT_TAG[] = "SP8DE_BJ_SEED_V1";   // 16 bytes
static constexpr char BJ_SHOE_SEED_TAG[]   = "SP8DE_BJ_SHOE_V1";   // 16 bytes
static constexpr char BJ_CARD_LEAF_TAG[]   = "SP8DE_BJ_CARD_V1";   // 16 bytes
static constexpr char BJ_CARD_SALT_TAG[]   = "SP8DE_BJ_CSALT_V1";  // 17 bytes

inline constexpr bool is_valid_bj_card(uint8_t c) noexcept {
    return c < BJ_DECK_CARDS;
}

inline constexpr uint8_t bj_card_rank(uint8_t c) noexcept {
    return static_cast<uint8_t>(c >> 2U);
}

inline constexpr uint8_t bj_card_pip_value(uint8_t c) noexcept {
    const uint8_t r = bj_card_rank(c);
    if (r <= 7U) return static_cast<uint8_t>(r + 2U);
    if (r <= 11U) return 10U;
    return 11U;
}

struct bj_hand_score {
    uint8_t total         = 0U;
    bool    is_soft       = false;
    bool    is_bust       = false;
    bool    is_natural_21 = false;
};

inline bj_hand_score evaluate_bj_cards(const std::vector<uint8_t>& cards, bool is_split_box = false) {
    uint32_t sum  = 0U;
    uint32_t aces = 0U;
    for (uint8_t c : cards) {
        eosio::check(is_valid_bj_card(c), "invalid card id in Blackjack hand (expected 0..51)");
        const uint8_t v = bj_card_pip_value(c);
        sum += v;
        if (v == 11U) {
            ++aces;
        }
    }
    while (sum > 21U && aces > 0U) {
        sum -= 10U;
        --aces;
    }
    bj_hand_score sc{};
    sc.total         = static_cast<uint8_t>(sum);
    sc.is_soft       = (aces > 0U && sum <= 21U);
    sc.is_bust       = (sum > 21U);
    sc.is_natural_21 = (!is_split_box && cards.size() == 2U && sum == 21U);
    return sc;
}

// Retained pure-math flat 344B commitment helper for standalone Monte Carlo benchmark compatibility
inline eosio::checksum256 compute_shoe_commitment_344b(
    const std::vector<uint8_t>& shoe_312b,
    const eosio::checksum256&   salt_32b
) {
    eosio::check(shoe_312b.size() == BJ_SHOE_CARDS, "shoe_312b must contain exact 312 cards");
    uint8_t buf[312U + 32U] = {0U};
    static_assert(sizeof(buf) == 344U, "Blackjack 344B preimage must be exact 344 bytes");
    std::memcpy(buf + 0U, shoe_312b.data(), 312U);
    const auto sb = salt_32b.extract_as_byte_array();
    std::memcpy(buf + 312U, sb.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// ============================================================================
// 9-Level (`512`-Leaf) Per-Card Binary Merkle Tree (`h_shoe`, `GAME-02`)
// ============================================================================
// Derives unlinkable per-position card salt from `master_salt_32b` (`59B` preimage):
//   SHA256("SP8DE_BJ_CSALT_V1" (17B) || master_salt_32b (32B) || LE64(shoe_id) (8B) || LE16(pos) (2B))
inline eosio::checksum256 derive_bj_card_salt_v1(
    const eosio::checksum256& master_salt_32b,
    uint64_t                  shoe_id,
    uint16_t                  pos
) {
    uint8_t buf[17U + 32U + 8U + 2U] = {0U};
    static_assert(sizeof(buf) == 59U, "SP8DE_BJ_CSALT_V1 preimage must be exact 59 bytes");
    std::memcpy(buf + 0U, BJ_CARD_SALT_TAG, 17U);
    const auto ms = master_salt_32b.extract_as_byte_array();
    std::memcpy(buf + 17U, ms.data(), 32U);
    sp8de_game_sdk::write_le64_sdk(buf + 49U, shoe_id);
    sp8de_game_sdk::write_le16_sdk(buf + 57U, pos);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Leaf `pos` (`0..311`) exact `59B` preimage:
//   SHA256("SP8DE_BJ_CARD_V1" (16B) || LE64(shoe_id) (8B) || LE16(pos) (2B) || uint8(card) (1B) || card_salt_32b (32B))
inline eosio::checksum256 compute_bj_card_leaf_v1(
    uint64_t                  shoe_id,
    uint16_t                  pos,
    uint8_t                   card,
    const eosio::checksum256& card_salt_32b
) {
    uint8_t buf[16U + 8U + 2U + 1U + 32U] = {0U};
    static_assert(sizeof(buf) == 59U, "SP8DE_BJ_CARD_V1 leaf preimage must be exact 59 bytes");
    std::memcpy(buf + 0U, BJ_CARD_LEAF_TAG, 16U);
    sp8de_game_sdk::write_le64_sdk(buf + 16U, shoe_id);
    sp8de_game_sdk::write_le16_sdk(buf + 24U, pos);
    buf[26U] = card;
    const auto cs = card_salt_32b.extract_as_byte_array();
    std::memcpy(buf + 27U, cs.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline eosio::checksum256 hash_bj_merkle_pair(
    const eosio::checksum256& left,
    const eosio::checksum256& right
) {
    uint8_t buf[64U] = {0U};
    const auto lb = left.extract_as_byte_array();
    const auto rb = right.extract_as_byte_array();
    std::memcpy(buf + 0U, lb.data(), 32U);
    std::memcpy(buf + 32U, rb.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline std::array<std::vector<eosio::checksum256>, BJ_MERKLE_DEPTH + 1U> build_bj_shoe_merkle_layers_9(
    uint64_t                    shoe_id,
    const std::vector<uint8_t>& shoe_312b,
    const eosio::checksum256&   master_salt_32b
) {
    eosio::check(shoe_312b.size() == BJ_SHOE_CARDS, "shoe_312b must contain exact 312 cards");
    std::array<std::vector<eosio::checksum256>, BJ_MERKLE_DEPTH + 1U> layers;
    layers[0U].assign(BJ_MERKLE_LEAVES, eosio::checksum256{});
    for (uint16_t pos = 0U; pos < BJ_SHOE_CARDS; ++pos) {
        const auto card_salt = derive_bj_card_salt_v1(master_salt_32b, shoe_id, pos);
        layers[0U][pos] = compute_bj_card_leaf_v1(shoe_id, pos, shoe_312b[pos], card_salt);
    }
    for (size_t lvl = 0U; lvl < BJ_MERKLE_DEPTH; ++lvl) {
        const size_t parent_cnt = layers[lvl].size() >> 1U;
        layers[lvl + 1U].resize(parent_cnt);
        for (size_t k = 0U; k < parent_cnt; ++k) {
            layers[lvl + 1U][k] = hash_bj_merkle_pair(layers[lvl][2U * k], layers[lvl][2U * k + 1U]);
        }
    }
    return layers;
}

inline eosio::checksum256 compute_bj_shoe_merkle_root_9(
    uint64_t                    shoe_id,
    const std::vector<uint8_t>& shoe_312b,
    const eosio::checksum256&   master_salt_32b
) {
    const auto layers = build_bj_shoe_merkle_layers_9(shoe_id, shoe_312b, master_salt_32b);
    return layers[BJ_MERKLE_DEPTH][0U];
}

inline void append_bj_card_merkle_proof_9(
    const std::array<std::vector<eosio::checksum256>, BJ_MERKLE_DEPTH + 1U>& layers,
    uint16_t                                                                 pos,
    std::vector<eosio::checksum256>&                                         out_flat_proofs
) {
    eosio::check(pos < BJ_SHOE_CARDS, "shoe position out of range 0..311");
    size_t idx = static_cast<size_t>(pos);
    for (size_t lvl = 0U; lvl < BJ_MERKLE_DEPTH; ++lvl) {
        out_flat_proofs.push_back(layers[lvl][idx ^ 1U]);
        idx >>= 1U;
    }
}

inline bool verify_bj_card_merkle_proof_9(
    const eosio::checksum256& expected_h_shoe,
    uint64_t                  shoe_id,
    uint16_t                  pos,
    uint8_t                   card,
    const eosio::checksum256& card_salt_32b,
    const eosio::checksum256* siblings_9
) {
    if (pos >= BJ_SHOE_CARDS || !is_valid_bj_card(card) || siblings_9 == nullptr) {
        return false;
    }
    if (sp8de_game_sdk::is_zero_bytes_sdk(card_salt_32b.data(), 32U)) {
        return false;
    }
    eosio::checksum256 cur = compute_bj_card_leaf_v1(shoe_id, pos, card, card_salt_32b);
    uint16_t idx = pos;
    for (size_t lvl = 0U; lvl < BJ_MERKLE_DEPTH; ++lvl) {
        if ((idx & 1U) == 0U) {
            cur = hash_bj_merkle_pair(cur, siblings_9[lvl]);
        } else {
            cur = hash_bj_merkle_pair(siblings_9[lvl], cur);
        }
        idx = static_cast<uint16_t>(idx >> 1U);
    }
    return cur == expected_h_shoe;
}

inline eosio::checksum256 compute_bj_dealer_seed_commit(
    uint64_t                  shoe_id,
    const eosio::checksum256& dealer_secret_32b
) {
    uint8_t buf[16U + 8U + 32U] = {0U};
    static_assert(sizeof(buf) == 56U, "SP8DE_BJ_SEED_V1 preimage must be 56 bytes");
    std::memcpy(buf + 0U, BJ_SEED_COMMIT_TAG, 16U);
    sp8de_game_sdk::write_le64_sdk(buf + 16U, shoe_id);
    const auto ds = dealer_secret_32b.extract_as_byte_array();
    std::memcpy(buf + 24U, ds.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline eosio::checksum256 compute_bj_shoe_seed(
    uint64_t                  shoe_id,
    const eosio::checksum256& dealer_secret_32b,
    const eosio::checksum256& n_pool_32b
) {
    uint8_t buf[16U + 8U + 32U + 32U] = {0U};
    static_assert(sizeof(buf) == 88U, "SP8DE_BJ_SHOE_V1 preimage must be 88 bytes");
    std::memcpy(buf + 0U, BJ_SHOE_SEED_TAG, 16U);
    sp8de_game_sdk::write_le64_sdk(buf + 16U, shoe_id);
    const auto ds = dealer_secret_32b.extract_as_byte_array();
    const auto np = n_pool_32b.extract_as_byte_array();
    std::memcpy(buf + 24U, ds.data(), 32U);
    std::memcpy(buf + 56U, np.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline bool is_valid_6deck_permutation_312(const std::vector<uint8_t>& shoe_312b) noexcept {
    if (shoe_312b.size() != BJ_SHOE_CARDS) {
        return false;
    }
    uint8_t counts[BJ_DECK_CARDS] = {0U};
    for (uint8_t c : shoe_312b) {
        if (c >= BJ_DECK_CARDS) {
            return false;
        }
        counts[c] += 1U;
    }
    for (size_t c = 0U; c < BJ_DECK_CARDS; ++c) {
        if (counts[c] != BJ_SHOE_DECKS) {
            return false;
        }
    }
    return true;
}

// ============================================================================
// Contract State Tables & Events
// ============================================================================
struct [[eosio::table("config")]] blackjack_config {
    eosio::name        admin_account      = "spade.admin"_n;
    eosio::name        spx_token_contract = "eosio.token"_n;
    eosio::name        qrandom_contract   = "qrandom.para"_n;
    eosio::name        treasury_account   = "spade.treas"_n;
    uint64_t           next_table_id      = 1ULL;
    uint64_t           next_shoe_id       = 1ULL;
    uint64_t           next_hand_id       = 1ULL;
    uint64_t           next_session_id    = 1ULL;
    int64_t            accrued_rake_spx   = 0LL;
    bool               paused             = false;
    eosio::checksum256 chain_id           = {};

    EOSLIB_SERIALIZE(blackjack_config,
        (admin_account)(spx_token_contract)(qrandom_contract)(treasury_account)
        (next_table_id)(next_shoe_id)(next_hand_id)(next_session_id)(accrued_rake_spx)(paused)(chain_id))
};
using blackjack_config_singleton = eosio::singleton<"config"_n, blackjack_config>;

struct [[eosio::table("balances")]] bj_balance_row {
    eosio::name player      = {};
    int64_t     balance_spx = 0LL;

    uint64_t primary_key() const { return player.value; }

    EOSLIB_SERIALIZE(bj_balance_row, (player)(balance_spx))
};
using bj_balances_table = eosio::multi_index<"balances"_n, bj_balance_row>;

using sessions_table = eosio::multi_index<"sessions"_n, sp8de_game_sdk::arcade_session_row,
    eosio::indexed_by<"byplayertbl"_n, eosio::const_mem_fun<sp8de_game_sdk::arcade_session_row, __uint128_t, &sp8de_game_sdk::arcade_session_row::by_player_table>>,
    eosio::indexed_by<"bypubkey"_n,    eosio::const_mem_fun<sp8de_game_sdk::arcade_session_row, eosio::checksum256, &sp8de_game_sdk::arcade_session_row::by_pubkey>>
>;

struct [[eosio::table("tables")]] bj_table_row {
    uint64_t                             table_id             = 0ULL;
    eosio::name                          owner                = {};
    int64_t                              min_bet_spx          = sp8de_game_sdk::MIN_ARCADE_STAKE_UNITS;
    int64_t                              max_bet_spx          = 100000000LL;
    uint16_t                             max_exposure_bps     = sp8de_game_sdk::DEFAULT_MAX_EXPOSURE_BPS;
    uint16_t                             rake_bps             = 0U;
    int64_t                              vault_balance_spx    = 0LL;
    int64_t                              locked_liability_spx = 0LL;
    uint64_t                             hands_completed      = 0ULL;
    uint64_t                             shoes_verified       = 0ULL;
    int64_t                              cumulative_wager_spx = 0LL;
    int64_t                              cumulative_paid_spx  = 0LL;
    int64_t                              cumulative_rake_spx  = 0LL;
    sp8de_game_sdk::table_entropy_policy entropy_policy       = {};
    bool                                 active               = true;

    uint64_t primary_key() const { return table_id; }
    uint64_t by_owner() const { return owner.value; }

    EOSLIB_SERIALIZE(bj_table_row,
        (table_id)(owner)(min_bet_spx)(max_bet_spx)(max_exposure_bps)(rake_bps)
        (vault_balance_spx)(locked_liability_spx)(hands_completed)(shoes_verified)
        (cumulative_wager_spx)(cumulative_paid_spx)(cumulative_rake_spx)
        (entropy_policy)(active))
};
using bj_tables_table = eosio::multi_index<"tables"_n, bj_table_row,
    eosio::indexed_by<"byowner"_n, eosio::const_mem_fun<bj_table_row, uint64_t, &bj_table_row::by_owner>>
>;

struct [[eosio::table("shoes")]] bj_shoe_row {
    uint64_t              shoe_id          = 0ULL;
    uint64_t              table_id         = 0ULL;
    eosio::name           dealer           = {};
    eosio::checksum256    h_shoe           = {};
    eosio::checksum256    shoe_seed_commit = {};
    eosio::checksum256    n_pool           = {};
    eosio::time_point_sec committed_at     = {};
    uint64_t              min_pool_id      = 0ULL;
    eosio::checksum256    shares_commit    = {};
    uint16_t              cut_card_index   = 234U;
    uint16_t              cursor           = 0U;
    uint64_t              active_hand_id   = 0ULL;
    std::vector<uint8_t>  dealt_cards      = {};
    uint8_t               status           = SHOE_STATUS_COMMITTED;

    uint64_t primary_key() const { return shoe_id; }
    uint64_t by_table() const { return table_id; }

    EOSLIB_SERIALIZE(bj_shoe_row,
        (shoe_id)(table_id)(dealer)(h_shoe)(shoe_seed_commit)(n_pool)
        (committed_at)(min_pool_id)(shares_commit)
        (cut_card_index)(cursor)(active_hand_id)(dealt_cards)(status))
};
using bj_shoes_table = eosio::multi_index<"shoes"_n, bj_shoe_row,
    eosio::indexed_by<"bytable"_n, eosio::const_mem_fun<bj_shoe_row, uint64_t, &bj_shoe_row::by_table>>
>;

struct [[eosio::table("hands")]] bj_hand_row {
    uint64_t              hand_id              = 0ULL;
    uint64_t              table_id             = 0ULL;
    uint64_t              shoe_id              = 0ULL;
    eosio::name           player               = {};
    int64_t               base_wager_spx       = 0LL;
    int64_t               total_wager_spx      = 0LL;
    int64_t               locked_liability_spx = 0LL;
    bool                  is_split             = false;
    uint8_t               active_box           = 0U;
    std::vector<uint8_t>  box0_cards           = {};
    std::vector<uint8_t>  box1_cards           = {};
    int64_t               box0_stake_spx       = 0LL;
    int64_t               box1_stake_spx       = 0LL;
    std::vector<uint8_t>  dealer_cards         = {};
    int64_t               gross_payout_spx     = 0LL;
    int64_t               rake_spx             = 0LL;
    int64_t               vault_delta_spx      = 0LL;
    uint8_t               phase                = HAND_AWAITING_DEAL;
    int64_t               insurance_wager_spx  = 0LL;
    eosio::time_point_sec action_deadline      = {};

    uint64_t primary_key() const { return hand_id; }
    uint64_t by_shoe() const { return shoe_id; }

    EOSLIB_SERIALIZE(bj_hand_row,
        (hand_id)(table_id)(shoe_id)(player)(base_wager_spx)(total_wager_spx)(locked_liability_spx)
        (is_split)(active_box)(box0_cards)(box1_cards)(box0_stake_spx)(box1_stake_spx)
        (dealer_cards)(gross_payout_spx)(rake_spx)(vault_delta_spx)(phase)
        (insurance_wager_spx)(action_deadline))
};
using bj_hands_table = eosio::multi_index<"hands"_n, bj_hand_row,
    eosio::indexed_by<"byshoe"_n, eosio::const_mem_fun<bj_hand_row, uint64_t, &bj_hand_row::by_shoe>>
>;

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

struct bj_hand_settle_event {
    uint64_t             hand_id          = 0ULL;
    uint64_t             table_id         = 0ULL;
    uint64_t             shoe_id          = 0ULL;
    eosio::name          player           = {};
    bool                 is_split         = false;
    std::vector<uint8_t> box0_cards       = {};
    std::vector<uint8_t> box1_cards       = {};
    std::vector<uint8_t> dealer_cards     = {};
    int64_t              total_wager_spx  = 0LL;
    int64_t              gross_payout_spx = 0LL;
    int64_t              rake_spx         = 0LL;
    int64_t              vault_delta_spx  = 0LL;

    EOSLIB_SERIALIZE(bj_hand_settle_event,
        (hand_id)(table_id)(shoe_id)(player)(is_split)(box0_cards)(box1_cards)(dealer_cards)
        (total_wager_spx)(gross_payout_spx)(rake_spx)(vault_delta_spx))
};

struct bj_shoe_verify_event {
    uint64_t           shoe_id      = 0ULL;
    uint64_t           table_id     = 0ULL;
    eosio::name        dealer       = {};
    uint16_t           cards_dealt  = 0U;
    eosio::checksum256 h_shoe       = {};
    eosio::checksum256 derived_seed = {};

    EOSLIB_SERIALIZE(bj_shoe_verify_event,
        (shoe_id)(table_id)(dealer)(cards_dealt)(h_shoe)(derived_seed))
};

class [[eosio::contract("sp8de_blackjack")]] sp8de_blackjack_contract : public eosio::contract {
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
    void commitshoe(
        eosio::name        dealer,
        uint64_t           table_id,
        eosio::checksum256 shoe_seed_commit,
        uint16_t           cut_card_index,
        eosio::checksum256 shares_commit = eosio::checksum256{}
    );

    [[eosio::action]]
    void activateshoe(
        eosio::name                         dealer,
        uint64_t                            shoe_id,
        eosio::checksum256                  h_shoe,
        sp8de_game_sdk::entropy_draw_bundle entropy_draw
    );

    [[eosio::action]]
    void openshoe(
        eosio::name                         dealer,
        uint64_t                            table_id,
        eosio::checksum256                  h_shoe,
        eosio::checksum256                  shoe_seed_commit,
        uint16_t                            cut_card_index,
        sp8de_game_sdk::entropy_draw_bundle entropy_draw
    );

    [[eosio::action]]
    void dealbj(
        eosio::name player,
        uint64_t    shoe_id,
        int64_t     wager_spx
    );

    [[eosio::action]]
    void dealbjs(
        eosio::name      player,
        uint64_t         shoe_id,
        int64_t          wager_spx,
        eosio::signature session_sig_r1
    );

    [[eosio::action]]
    void hitbj(eosio::name player, uint64_t hand_id);

    [[eosio::action]]
    void standbj(eosio::name player, uint64_t hand_id);

    [[eosio::action]]
    void doublebj(eosio::name player, uint64_t hand_id);

    [[eosio::action]]
    void splitbj(eosio::name player, uint64_t hand_id);

    [[eosio::action]]
    void insurebj(eosio::name player, uint64_t hand_id);

    [[eosio::action]]
    void expirehand(eosio::name caller, uint64_t hand_id);

    [[eosio::action]]
    void supplycards(
        eosio::name                     dealer,
        uint64_t                        hand_id,
        std::vector<uint8_t>            cards,
        std::vector<eosio::checksum256> card_salts,
        std::vector<eosio::checksum256> merkle_proofs
    );

    [[eosio::action]]
    void revealshoe(
        eosio::name          caller,
        uint64_t             shoe_id,
        std::vector<uint8_t> shoe_312b,
        eosio::checksum256   salt_32b,
        eosio::checksum256   dealer_secret_32b
    );

    [[eosio::action]]
    void withdraw(eosio::name player, eosio::asset quantity);

    [[eosio::action]]
    void withdrawlp(eosio::name owner, uint64_t table_id, eosio::asset quantity);

    [[eosio::action]]
    void claimrake(eosio::name admin);

    [[eosio::action]]
    void evbjhand(bj_hand_settle_event payload);

    [[eosio::action]]
    void evshoesettle(bj_shoe_verify_event payload);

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
    void require_bj_gameplay_auth(
        eosio::name player,
        uint64_t    table_id,
        uint32_t    perm_bit,
        int64_t     wager_spx
    );

    void deal_bj_internal(
        eosio::name             player,
        uint64_t                shoe_id,
        int64_t                 wager_spx,
        bool                    use_signed_session,
        const eosio::signature& session_sig_r1
    );

    void finalize_bj_hand_internal(
        blackjack_config&           cfg,
        blackjack_config_singleton& cfg_tbl,
        bj_hand_row&                hrow
    );
};

} // namespace sp8de_blackjack
