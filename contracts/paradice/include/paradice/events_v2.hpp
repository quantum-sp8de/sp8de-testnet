// SPDX-License-Identifier: Apache-2.0
// SP8DE Paradice v2 — Canonical Event Structs (`v2.0.0-PARADICE`, `schema_version = 2U`).
// Extends `sp8depoker/events.hpp` (`#1-#11`) with the 9 Paradice v2 events (`#12-#20`,
// including `#20 evtvreveal` for V4 +900s Cards-Up Arena TV) for 20 total `ev*` inline actions.
// Matches `01_BACKEND_BLOCKCHAIN_ARCHITECTURE.md` §3.6 bit-for-bit.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/time.hpp>

#include <sp8depoker/events.hpp>

namespace paradice {

static constexpr uint32_t PARADICE_SCHEMA_VERSION = 2U;
static constexpr uint64_t PARADICE_EVENT_RING_CAP = 256ULL;

#define PARADICE_EVENT_HEADER_SERIALIZE \
    (event_name)(schema_version)(global_event_seq)(table_id)(table_event_seq) \
    (hand_id)(hand_event_seq)(block_timestamp)

struct winner_payout_entry {
    eosio::name account    = {};
    int64_t     payout_spx = 0LL;

    EOSLIB_SERIALIZE(winner_payout_entry, (account)(payout_spx))
};

struct tv_revealed_seat {
    uint8_t              seat_index = 0U;
    eosio::name          player     = {};    // Populated exclusively from decks[hand_id].tv_commitments
    std::vector<uint8_t> hole_cards = {};    // Decrypted 2..5 card IDs (0..51) for ALL dealt seats
    uint16_t             hand_score = 0U;    // Verified 1..7462 (0 if folded pre-showdown or fold-win)
    bool                 was_folded = false; // Populated exclusively from decks[hand_id].tv_commitments

    EOSLIB_SERIALIZE(tv_revealed_seat, (seat_index)(player)(hole_cards)(hand_score)(was_folded))
};

// 12. deck_shuffled -> "evdeckshuffl"_n
struct deck_shuffled_event {
    SP8DE_EVENT_HEADER_FIELDS
    uint8_t            seat_index        = 0U;
    eosio::name        actor             = {};
    uint32_t           state_seq         = 0U;
    eosio::checksum256 deck_commitment   = {};
    eosio::checksum256 zk_proof_hash     = {};
    bool               all_shuffles_done = false;

    EOSLIB_SERIALIZE(deck_shuffled_event, PARADICE_EVENT_HEADER_SERIALIZE
        (seat_index)(actor)(state_seq)(deck_commitment)(zk_proof_hash)(all_shuffles_done))
};

// 13. decrypt_share_submitted -> "evdecryptshr"_n
struct decrypt_share_event {
    SP8DE_EVENT_HEADER_FIELDS
    uint8_t              seat_index      = 0U;
    eosio::name          actor           = {};
    uint8_t              target_type     = 0U;  // 0=HOLE, 1=BOARD, 2=SHOWDOWN
    std::vector<uint8_t> card_slots      = {};
    eosio::checksum256   dleq_proof_hash = {};
    bool                 for_arena_tv    = false;

    EOSLIB_SERIALIZE(decrypt_share_event, PARADICE_EVENT_HEADER_SERIALIZE
        (seat_index)(actor)(target_type)(card_slots)(dleq_proof_hash)(for_arena_tv))
};

// 14. dice_round_settled -> "evdiceround"_n
struct dice_round_event {
    SP8DE_EVENT_HEADER_FIELDS
    uint64_t              round_id             = 0ULL;
    uint8_t               game_type            = 10U; // game_type_enum (10..16)
    eosio::name           player_account       = {};
    int64_t               bet_spx              = 0LL;
    int64_t               net_pool_stake_spx   = 0LL;
    uint32_t              outcome_value        = 0U;
    int64_t               payout_spx           = 0LL;
    int64_t               pool_yield_delta_spx = 0LL;
    std::vector<uint64_t> ticket_ids           = {};
    eosio::checksum256    result_hash          = {};

    EOSLIB_SERIALIZE(dice_round_event, PARADICE_EVENT_HEADER_SERIALIZE
        (round_id)(game_type)(player_account)(bet_spx)(net_pool_stake_spx)
        (outcome_value)(payout_spx)(pool_yield_delta_spx)(ticket_ids)(result_hash))
};

// 15. ticket_drawn -> "evticketdraw"_n
struct ticket_drawn_event {
    SP8DE_EVENT_HEADER_FIELDS
    uint64_t              ticket_id         = 0ULL;
    uint64_t              chip_id           = 0ULL;
    eosio::name           generator_account = {};
    uint64_t              assigned_round_id = 0ULL;
    std::vector<uint16_t> revealed_qvalues  = {};
    int64_t               microfee_spx      = 0LL;
    int64_t               jackpot_won_spx   = 0LL;

    EOSLIB_SERIALIZE(ticket_drawn_event, PARADICE_EVENT_HEADER_SERIALIZE
        (ticket_id)(chip_id)(generator_account)(assigned_round_id)
        (revealed_qvalues)(microfee_spx)(jackpot_won_spx))
};

// 16. lp_reserved -> "evlpreserved"_n
struct lp_reserved_event {
    SP8DE_EVENT_HEADER_FIELDS
    eosio::name pool_id            = {};
    uint64_t    ref_id             = 0ULL;
    int64_t     delta_reserved_spx = 0LL;
    int64_t     reserved_after_spx = 0LL;
    int64_t     total_pool_spx     = 0LL;

    EOSLIB_SERIALIZE(lp_reserved_event, PARADICE_EVENT_HEADER_SERIALIZE
        (pool_id)(ref_id)(delta_reserved_spx)(reserved_after_spx)(total_pool_spx))
};

// 17. bet_matched -> "evbetmatched"_n
struct bet_matched_event {
    SP8DE_EVENT_HEADER_FIELDS
    uint64_t    market_id              = 0ULL;
    uint64_t    order_id               = 0ULL;
    eosio::name bettor                 = {};
    uint8_t     side                   = 0U;   // 0=FOR, 1=AGAINST
    int64_t     matched_spx            = 0LL;
    uint32_t    odds_bps               = 0U;
    bool        is_amm_backed          = false;
    int64_t     fade_cap_remaining_spx = 0LL;

    EOSLIB_SERIALIZE(bet_matched_event, PARADICE_EVENT_HEADER_SERIALIZE
        (market_id)(order_id)(bettor)(side)(matched_spx)(odds_bps)
        (is_amm_backed)(fade_cap_remaining_spx))
};

// 18. bet_settled -> "evbetsettled"_n
struct bet_settled_event {
    SP8DE_EVENT_HEADER_FIELDS
    uint64_t market_id           = 0ULL;
    uint8_t  winning_side        = 0U;
    uint16_t drawdown_scale_bps  = 0U;   // [0..10000] fractional DRAWDOWN_SCALED split ratio
    int64_t  total_settled_spx   = 0LL;
    int64_t  amm_yield_delta_spx = 0LL;

    EOSLIB_SERIALIZE(bet_settled_event, PARADICE_EVENT_HEADER_SERIALIZE
        (market_id)(winning_side)(drawdown_scale_bps)(total_settled_spx)(amm_yield_delta_spx))
};

// 19. stake_slashed -> "evslash"_n
struct stake_slashed_event {
    SP8DE_EVENT_HEADER_FIELDS
    uint64_t                         dispute_id         = 0ULL;
    uint8_t                          dispute_type       = 0U;
    eosio::name                      offender_account   = {};
    uint64_t                         offender_device_id = 0ULL;
    std::vector<winner_payout_entry> victim_payouts     = {};
    eosio::name                      challenger         = {};
    int64_t                          victim_paid_spx    = 0LL;
    int64_t                          jackpot_paid_spx   = 0LL;
    int64_t                          burned_spx         = 0LL;
    int64_t                          bounty_paid_spx    = 0LL;

    EOSLIB_SERIALIZE(stake_slashed_event, PARADICE_EVENT_HEADER_SERIALIZE
        (dispute_id)(dispute_type)(offender_account)(offender_device_id)
        (victim_payouts)(challenger)(victim_paid_spx)(jackpot_paid_spx)
        (burned_spx)(bounty_paid_spx))
};

// 20. tv_hand_revealed -> "evtvreveal"_n (V4 +900s Cards-Up Arena TV)
struct tv_hand_revealed_event {
    SP8DE_EVENT_HEADER_FIELDS
    std::vector<uint8_t>          board_cards = {};
    std::vector<tv_revealed_seat> seats       = {};

    EOSLIB_SERIALIZE(tv_hand_revealed_event, PARADICE_EVENT_HEADER_SERIALIZE
        (board_cards)(seats))
};

} // namespace paradice
