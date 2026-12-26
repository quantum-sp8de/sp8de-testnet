// SPDX-License-Identifier: Apache-2.0
// SP8DE Paradice v2 (`paradice.sp8de` -> physical account `paradice.app`)
// Master Antelope Savanna 1.0+ Smart Contract Header (`include/paradice/paradice.hpp`).
// Implements `01_BACKEND_BLOCKCHAIN_ARCHITECTURE.md` §§3.1-3.6, §§4.1-4.6, §§5.4-5.8, §6.2:
//   - 13 Core + 10 Supporting Tables (23 total) & 38 `EOSLIB_SERIALIZE` Structs
//   - 6-Actor Atomic Pre-Lock Solvency, `__uint128_t` Quarter-Kelly `10^8` Caps, `15 bps` Dice Levy
//   - `spin.lp` `1000x` Pre-Draw Lock, `>= 15%` First-Loss (`80/20` HWM), `epoutcomes` + `DRAWDOWN_SCALED`
//   - Strict `<` 3-Term Anti-Throw `-EV` Fade Cap & Admin-Gated CPMM `odds.amm` (`>= 95%` Blowout Freeze)
//   - Ristretto255 Per-Slot ElGamal Mental Poker + `+900s` V4 Cards-Up Arena TV (`SP8DE_EVAL_V2`)
//   - `(a)->(b)->(c)->(d)` Non-Encumbering Victim-First `50/30/20` Slashing & FIFO Debt Auto-Collection
//   - Zero floating-point operations (`float`/`double` strictly banned); zero `lpclaimyield`.

#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <tuple>
#include <vector>

#include <eosio/asset.hpp>
#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/singleton.hpp>
#include <eosio/system.hpp>
#include <eosio/time.hpp>
#include <eosio/transaction.hpp>

#include <sp8depoker/card.hpp>
#include <sp8depoker/events.hpp>
#include <sp8depoker/hand_eval.hpp>
#include <sp8depoker/la_fortuna.hpp>

#include <paradice/eval_snark_verifier.hpp>
#include <paradice/events_v2.hpp>
#include <paradice/pots.hpp>
#include <paradice/ristretto255_dleq.hpp>

namespace paradice {

static constexpr eosio::symbol SPX_SYMBOL               = eosio::symbol("SPX", 4);
static constexpr eosio::symbol SPAX_SYMBOL              = eosio::symbol("SPAX", 4);
static constexpr eosio::symbol QRNG_SYMBOL              = eosio::symbol("QRNG", 4);
static constexpr eosio::symbol QRC_SYMBOL               = eosio::symbol("QRC", 4);
static constexpr uint8_t       SEAT_NONE                = 255U;
static constexpr uint8_t       CARD_NONE                = 255U;
static constexpr uint16_t      BPS_DENOM                = 10000U;
static constexpr int64_t       MIN_GENESIS_LP_SPX       = 10000000LL; // 1,000.0000 SPX min genesis LP deposit
static constexpr uint32_t      CORR_WINDOW_BLOCKS       = 2U;         // 1s Savanna correlated Dice window
static constexpr uint32_t      TICKET_PENDING_TTL_SEC   = 10U;        // PENDING_VERIFY ack timeout
static constexpr uint32_t      TICKET_AVAILABLE_TTL_SEC = 3600U;      // Unassigned AVAILABLE ticket expiry (1h)
static constexpr uint16_t      MAX_OPEN_CHIP_TICKETS    = 64U;        // Max PENDING_VERIFY + AVAILABLE per chip_id
static constexpr int64_t       PER_TICKET_CHIP_BOND_SPX = 10000000LL; // 1,000.0000 SPX locked per uncommitted ticket
static constexpr uint32_t      AMM_DEPTH_MULT           = 4U;         // Kelly-proportional virtual CPMM depth cap
static constexpr uint16_t      SPIN_DEFAULT_FEE_BPS     = 500U;       // 5.00% Spin-&-Go underwriting spread
static constexpr uint32_t      DICE_CHIP_REVEAL_TTL_SEC = 2U;         // +2s per-ticket reveal TTL for recovticket
static constexpr uint32_t      DICE_ABORT_GRACE_SEC     = 60U;        // +60s round abort grace TTL for abortdice
static constexpr int64_t       MIN_SPX_ACTION_STAKE          = 10000LL;       // >= 1.0000 SPX floor on LP/vault/dice/AMM/table actions
static constexpr uint32_t      MIN_ADMIN_TIMELOCK_SEC        = 172800U;       // 48h mandatory governance timelock
static constexpr uint64_t      REJECT_LIMIT                  = 4294000000ULL; // C-05 zero-bias 32-bit rejection bound: floor(2^32 / 1e6) * 1e6
static constexpr uint8_t       SEAT_SHUFFLE_PK_SLOT          = 0xFFU;         // C-01 per-seat shuffle pubkey slot index in slotpks
static constexpr uint32_t      MAX_GAMEPLAY_SESSION_TTL_SEC  = 7200U;         // R2 authsession max 2h (7,200s) gameplay TTL
static constexpr uint32_t      SESS_ACT_STARTHAND            = (1U << 0U);
static constexpr uint32_t      SESS_ACT_SHUFFLE              = (1U << 1U);
static constexpr uint32_t      SESS_ACT_REKEY                = (1U << 2U);
static constexpr uint32_t      SESS_ACT_HOLECOM              = (1U << 3U);
static constexpr uint32_t      SESS_ACT_BET                  = (1U << 4U);
static constexpr uint32_t      SESS_ACT_REVEAL               = (1U << 5U);
static constexpr uint32_t      GAMEPLAY_SESSION_ALLOWED_MASK = 0x3FU;         // Gameplay-only mask; zero transfer/withdraw/admin bits
static constexpr uint64_t      MINIMUM_LIQUIDITY             = 1000ULL;       // PARA-15: Genesis LP dead shares locked to eosio.null
static constexpr uint32_t      MIN_BOT_EPOCH_HANDS           = 1U;            // PARA-03: Min hands required to settle BOT_EPOCH market
static constexpr int64_t       MIN_BOT_EPOCH_VOLUME_SPX      = MIN_SPX_ACTION_STAKE; // PARA-03: Min volume required for BOT_EPOCH
static constexpr uint32_t      SPIN_IDLE_TIMEOUT_SEC         = 120U;          // PARA-10: Inter-hand IDLE timeout for V2_SPIN_GO tables

// ============================================================================
// HARMONIZED NUMERIC ENUMS (`0 = NONE / UNSPECIFIED` — 1:1 with Protobuf v3)
// ============================================================================
enum class game_type_enum : uint8_t {
    GAME_UNSPECIFIED          = 0,
    GAME_POKER_NLHE_ZOOM      = 1,
    GAME_POKER_PLO4           = 2,
    GAME_POKER_PLO5           = 3,
    GAME_POKER_SHORT_DECK     = 4,
    GAME_POKER_SPIN_AND_GO    = 5,
    GAME_POKER_CHAMPIONSHIP   = 6,
    GAME_POKER_MAN_VS_MACHINE = 7,
    GAME_DICE_PARADICE_1S     = 10,
    GAME_DICE_OVER_UNDER      = 11,
    GAME_DICE_SIC_BO          = 12,
    GAME_DICE_CRAPS           = 13,
    GAME_DICE_CRASH           = 14,
    GAME_DICE_COINFLIP        = 15,
    GAME_DICE_ROULETTE        = 16
};

enum class poker_street_enum : uint8_t {
    STREET_NONE     = 0,
    STREET_PREFLOP  = 1,
    STREET_FLOP     = 2,
    STREET_TURN     = 3,
    STREET_RIVER    = 4,
    STREET_SHOWDOWN = 5
};

enum class action_type_enum : uint8_t {
    ACT_NONE          = 0,
    ACT_FOLD          = 1,
    ACT_CHECK         = 2,
    ACT_CALL          = 3,
    ACT_BET           = 4,
    ACT_RAISE         = 5,
    ACT_ALL_IN        = 6,
    ACT_TIMEOUT_FOLD  = 7,
    ACT_DICE_ROLL     = 10,
    ACT_CRASH_CASHOUT = 11
};

enum class dispute_type_enum : uint8_t {
    DISPUTE_NONE                = 0,
    DISPUTE_EQUIVOCATION_2SIG   = 1,
    DISPUTE_BAD_ZK_PROOF        = 2,
    DISPUTE_STALL_TIMEOUT       = 3,
    DISPUTE_RNG_FAULT_NONREVEAL = 4,
    DISPUTE_RNG_BIAS_DRIFT      = 5,
    DISPUTE_COLLUSION_AUDIT     = 6,
    DISPUTE_INVALID_STATE_SIG   = 7  // Strictly telemetry/audit-log ONLY — never slashes
};

enum class device_status  : uint8_t { ACTIVE = 0, UNBONDING = 1, SUSPENDED = 2, SLASHED = 3 };
enum class pool_id_enum   : uint8_t { DICE_LP = 0, SPIN_LP = 1, RAKE_LP = 2, ODDS_AMM = 3 };
enum class arena_variant  : uint8_t { V1_BLIND_ZOOM = 0, V2_SPIN_GO = 1, V4_CHAMPIONSHIP = 2, V4_MAN_VS_MACHINE = 3 };
enum class round_status   : uint8_t { OPEN_COMMIT = 0, LOCKED_AWAITING_REVEAL = 1, RESOLVED = 2, ABORTED_REFUNDED = 3 };
enum class ticket_status  : uint8_t { AVAILABLE = 0, COMMITTED = 1, REVEALED = 2, SLASHED_NONREVEAL = 3, EXPIRED = 4, PENDING_VERIFY = 5 };
enum class market_target  : uint8_t { CHAMP_MATCH = 0, BOT_EPOCH = 1, SPIN_JACKPOT = 2, DICE_STREAK = 3 };
enum class market_status  : uint8_t { OPEN_MATCHING = 0, LOCKED_LIVE = 1, SETTLING = 2, SETTLED = 3, CANCELLED_REFUNDED = 4 };
enum class dispute_status : uint8_t { SUBMITTED = 0, VERIFIED_SLASHED = 1, REJECTED_PENALIZED = 2, ARCHIVED = 3 };
enum class poker_phase    : uint8_t {
    IDLE = 0, SPIN_MULTIPLIER_DRAW = 1, SHUFFLE_CHAIN = 2, SLOT_REKEY = 3,
    HOLE_DEAL = 4, BETTING_PREFLOP = 5, REVEAL_FLOP = 6, BETTING_FLOP = 7,
    REVEAL_TURN = 8, BETTING_TURN = 9, REVEAL_RIVER = 10, BETTING_RIVER = 11,
    SHOWDOWN = 12, SETTLED = 13, SHUF_KEY_COMMIT = 14
};

inline eosio::checksum256 pubkey_to_index_key(const eosio::public_key& pk) {
    const auto packed = eosio::pack(pk);
    return eosio::sha256(packed.data(), static_cast<uint32_t>(packed.size()));
}

// ============================================================================
// CROSS-CONTRACT READ VIEWS (`quant.random` / `qrandom_paradice` & `eosio.token`)
// ============================================================================
namespace external {

struct qrandom_pool_view {
    uint64_t              pool_id;
    eosio::name           generator;
    uint64_t              generator_seq;
    uint16_t              qvalue;
    eosio::checksum256    digest;
    eosio::time_point_sec submitted_at;
    bool                  consumed;

    uint64_t primary_key() const { return pool_id; }

    EOSLIB_SERIALIZE(
        qrandom_pool_view,
        (pool_id)(generator)(generator_seq)(qvalue)(digest)(submitted_at)(consumed)
    )
};

struct qrandom_credit_view {
    eosio::name           owner;
    uint64_t              balance_credits;
    uint64_t              lifetime_issued;
    uint64_t              lifetime_redeemed;
    uint64_t              lifetime_expired;
    eosio::time_point_sec expires_at;
    bool                  frozen;

    uint64_t primary_key() const { return owner.value; }

    EOSLIB_SERIALIZE(
        qrandom_credit_view,
        (owner)(balance_credits)(lifetime_issued)(lifetime_redeemed)
        (lifetime_expired)(expires_at)(frozen)
    )
};

struct qrandom_promo_credit_view {
    eosio::name           owner;
    uint64_t              promo_balance_credits;
    uint64_t              lifetime_promo_issued;
    uint64_t              lifetime_promo_redeemed;
    uint64_t              lifetime_promo_expired;
    eosio::time_point_sec expires_at;

    uint64_t primary_key() const { return owner.value; }

    EOSLIB_SERIALIZE(
        qrandom_promo_credit_view,
        (owner)(promo_balance_credits)(lifetime_promo_issued)(lifetime_promo_redeemed)
        (lifetime_promo_expired)(expires_at)
    )
};

struct token_account_view {
    eosio::asset balance;

    uint64_t primary_key() const { return balance.symbol.code().raw(); }

    EOSLIB_SERIALIZE(token_account_view, (balance))
};

using qrandom_pool_table       = eosio::multi_index<"randpool"_n, qrandom_pool_view>;
using qrandom_credit_table     = eosio::multi_index<"credits"_n, qrandom_credit_view>;
using qrandom_promocreds_table = eosio::multi_index<"promocreds"_n, qrandom_promo_credit_view>;
using token_accounts_table     = eosio::multi_index<"accounts"_n, token_account_view>;

} // namespace external

// ============================================================================
// SUPPORTING SINGLETON: config (`scope = _self`)
// ============================================================================
struct [[eosio::table("config")]] paradice_config {
    eosio::name          admin_account            = "spade.admin"_n;
    eosio::name          spx_token_contract       = "eosio.token"_n;
    eosio::name          qrandom_contract         = "quant.random"_n;
    eosio::name          migrate_contract         = "spade.migr"_n;
    eosio::name          treasury_account         = "spade.treas"_n;
    eosio::name          l1guardian_account       = "spade.l1g"_n;
    eosio::checksum256   chain_id                 = {};
    eosio::public_key    protocol_ca_pubkey       = {};
    eosio::public_key    webauthn_ca_pubkey       = {};
    std::vector<uint8_t> tv_committee_pk          = {};
    uint8_t              tv_threshold_t           = 3U;
    uint8_t              ticket_ack_quorum        = 5U;
    uint16_t             default_poker_rake_bps   = 75U;
    uint16_t             rake_lp_share_bps        = 7000U;
    uint16_t             rake_chip_share_bps      = 1500U;
    uint16_t             rake_jackpot_share_bps   = 1000U;
    uint16_t             chip_microfee_bps        = 10U;
    uint16_t             jackpot_levy_bps         = 5U;
    uint16_t             min_first_loss_bps       = 1500U;
    uint16_t             default_backer_bps       = 8000U;
    uint16_t             default_kelly_frac_bps   = 2500U;
    uint16_t             default_corr_cap_bps     = 500U;
    uint32_t             arena_tv_delay_sec       = 900U;
    uint32_t             tv_eval_challenge_sec    = 15U;
    uint32_t             tv_reveal_grace_sec      = 60U;
    uint32_t             lp_withdraw_cooldown_sec = 60U;
    uint32_t             unbond_cooldown_sec      = 86400U;
    int64_t              min_chip_bond_spx        = 1000000000LL;
    int64_t              min_validator_spx        = 500000000LL;
    int64_t              min_tv_guardian_bond_spx = 500000000LL;
    int64_t              per_hand_guardian_bond   = 100000LL;
    int64_t              per_ticket_guardian_bond = 10000LL;
    uint64_t             next_device_id           = 1ULL;
    uint64_t             next_guardian_id         = 1ULL;
    uint64_t             next_chip_id             = 1ULL;
    uint64_t             next_vault_id            = 1ULL;
    uint64_t             next_market_id           = 1ULL;
    uint64_t             next_table_id            = 1ULL;
    uint64_t             next_hand_id             = 1ULL;
    uint64_t             next_round_id            = 1ULL;
    uint64_t             next_ticket_id           = 1ULL;
    uint64_t             next_dispute_id          = 1ULL;
    uint64_t             next_withdraw_req_id     = 1ULL;
    uint64_t             global_event_seq         = 0ULL;
    bool                 paused                   = false;

    template<typename DataStream>
   friend DataStream& operator<<(DataStream& ds, const paradice_config& t) {
      return ds << t.admin_account << t.spx_token_contract << t.qrandom_contract << t.migrate_contract << t.treasury_account << t.l1guardian_account << t.chain_id << t.protocol_ca_pubkey << t.webauthn_ca_pubkey << t.tv_committee_pk << t.tv_threshold_t << t.ticket_ack_quorum << t.default_poker_rake_bps << t.rake_lp_share_bps << t.rake_chip_share_bps << t.rake_jackpot_share_bps << t.chip_microfee_bps << t.jackpot_levy_bps << t.min_first_loss_bps << t.default_backer_bps << t.default_kelly_frac_bps << t.default_corr_cap_bps << t.arena_tv_delay_sec << t.tv_eval_challenge_sec << t.tv_reveal_grace_sec << t.lp_withdraw_cooldown_sec << t.unbond_cooldown_sec << t.min_chip_bond_spx << t.min_validator_spx << t.min_tv_guardian_bond_spx << t.per_hand_guardian_bond << t.per_ticket_guardian_bond << t.next_device_id << t.next_guardian_id << t.next_chip_id << t.next_vault_id << t.next_market_id << t.next_table_id << t.next_hand_id << t.next_round_id << t.next_ticket_id << t.next_dispute_id << t.next_withdraw_req_id << t.global_event_seq << t.paused;
   }
   template<typename DataStream>
   friend DataStream& operator>>(DataStream& ds, paradice_config& t) {
      return ds >> t.admin_account >> t.spx_token_contract >> t.qrandom_contract >> t.migrate_contract >> t.treasury_account >> t.l1guardian_account >> t.chain_id >> t.protocol_ca_pubkey >> t.webauthn_ca_pubkey >> t.tv_committee_pk >> t.tv_threshold_t >> t.ticket_ack_quorum >> t.default_poker_rake_bps >> t.rake_lp_share_bps >> t.rake_chip_share_bps >> t.rake_jackpot_share_bps >> t.chip_microfee_bps >> t.jackpot_levy_bps >> t.min_first_loss_bps >> t.default_backer_bps >> t.default_kelly_frac_bps >> t.default_corr_cap_bps >> t.arena_tv_delay_sec >> t.tv_eval_challenge_sec >> t.tv_reveal_grace_sec >> t.lp_withdraw_cooldown_sec >> t.unbond_cooldown_sec >> t.min_chip_bond_spx >> t.min_validator_spx >> t.min_tv_guardian_bond_spx >> t.per_hand_guardian_bond >> t.per_ticket_guardian_bond >> t.next_device_id >> t.next_guardian_id >> t.next_chip_id >> t.next_vault_id >> t.next_market_id >> t.next_table_id >> t.next_hand_id >> t.next_round_id >> t.next_ticket_id >> t.next_dispute_id >> t.next_withdraw_req_id >> t.global_event_seq >> t.paused;
   }
};
using config_singleton = eosio::singleton<"config"_n, paradice_config>;
using event_ring_table = eosio::multi_index<"eventbuf"_n, sp8depoker::event_ring_row>;

struct [[eosio::table("pendinggov")]] paradice_pending_gov {
    uint64_t              pending_id             = 0ULL;
    uint8_t               proposal_type          = 0U; // 1=capubkey, 2=tvcomm, 3=l1guard, 4=protcfg, 5=poolcfg
    eosio::time_point_sec queued_at              = {};
    eosio::time_point_sec unlock_at              = {};
    eosio::public_key     protocol_ca_pubkey     = {};
    eosio::public_key     webauthn_ca_pubkey     = {};
    std::vector<uint8_t>  tv_committee_pk        = {};
    uint8_t               tv_threshold_t         = 0U;
    uint8_t               ticket_ack_quorum      = 0U;
    eosio::name           l1guardian_account     = {};
    uint16_t              poker_rake_bps         = 0U;
    uint16_t              rake_lp_share_bps      = 0U;
    uint16_t              rake_chip_share_bps    = 0U;
    uint16_t              rake_jackpot_share_bps = 0U;
    uint16_t              chip_microfee_bps      = 0U;
    uint16_t              jackpot_levy_bps       = 0U;
    uint16_t              min_first_loss_bps     = 0U;
    uint32_t              arena_tv_delay_sec     = 0U;
    uint32_t              tv_eval_challenge_sec  = 0U;
    uint32_t              tv_reveal_grace_sec    = 0U;
    eosio::name           pool_id                = {};
    int64_t               max_pool_cap_spx       = 0LL;
    int64_t               target_reserve_spx     = 0LL;
    uint32_t              cooldown_sec           = 0U;
    uint16_t              kelly_frac_bps         = 0U;
    uint16_t              corr_cap_bps           = 0U;
    bool                  pool_paused            = false;

    EOSLIB_SERIALIZE(paradice_pending_gov,
        (pending_id)(proposal_type)(queued_at)(unlock_at)(protocol_ca_pubkey)(webauthn_ca_pubkey)
        (tv_committee_pk)(tv_threshold_t)(ticket_ack_quorum)(l1guardian_account)
        (poker_rake_bps)(rake_lp_share_bps)(rake_chip_share_bps)(rake_jackpot_share_bps)
        (chip_microfee_bps)(jackpot_levy_bps)(min_first_loss_bps)
        (arena_tv_delay_sec)(tv_eval_challenge_sec)(tv_reveal_grace_sec)
        (pool_id)(max_pool_cap_spx)(target_reserve_spx)(cooldown_sec)(kelly_frac_bps)(corr_cap_bps)(pool_paused))
};
using pendinggov_singleton = eosio::singleton<"pendinggov"_n, paradice_pending_gov>;

// ============================================================================
// TABLE 1: devices (`devices`)
// ============================================================================
struct [[eosio::table("devices")]] device_row {
    uint64_t              device_id              = 0ULL;
    eosio::name           owner_account          = {};
    eosio::public_key     device_pubkey          = {};
    uint32_t              device_serial          = 0U;
    std::vector<uint8_t>  hw_cert_72b            = {};
    eosio::signature      hw_cert_sig            = {};
    int64_t               staked_spx             = 0LL;
    int64_t               locked_liability_spx   = 0LL;
    int64_t               unbonding_spx          = 0LL;
    eosio::time_point_sec unbond_available_at    = {};
    int64_t               pending_slash_debt_spx = 0LL;
    uint32_t              active_seats_count     = 0U;
    bool                  is_human_session       = false;
    eosio::time_point_sec session_expires_at     = {};
    uint8_t               status                 = 0U;

    uint64_t primary_key() const { return device_id; }
    uint64_t by_owner() const { return owner_account.value; }
    eosio::checksum256 by_pubkey() const { return pubkey_to_index_key(device_pubkey); }
    uint64_t by_serial() const { return static_cast<uint64_t>(device_serial); }

    EOSLIB_SERIALIZE(device_row,
        (device_id)(owner_account)(device_pubkey)(device_serial)(hw_cert_72b)(hw_cert_sig)
        (staked_spx)(locked_liability_spx)(unbonding_spx)(unbond_available_at)(pending_slash_debt_spx)
        (active_seats_count)(is_human_session)(session_expires_at)(status))
};
using devices_table = eosio::multi_index<"devices"_n, device_row,
    eosio::indexed_by<"byowner"_n,  eosio::const_mem_fun<device_row, uint64_t, &device_row::by_owner>>,
    eosio::indexed_by<"bypubkey"_n, eosio::const_mem_fun<device_row, eosio::checksum256, &device_row::by_pubkey>>,
    eosio::indexed_by<"byserial"_n, eosio::const_mem_fun<device_row, uint64_t, &device_row::by_serial>>
>;

// Multi-Vendor Hardware Root Registry (`vendorcas` + `hwbatches` — eliminates single-distributor trust; no IDQ)
// Class 1: QRNG.COM QCicada Photonic | Class 2: Open-Source DIY Photonic Reference | Class 3: FIDO2/YubiHSM2 Enclave
struct [[eosio::table("vendorcas")]] vendor_ca_row {
    uint64_t          vendor_id    = 0ULL;
    uint8_t           vendor_class = 1U;
    eosio::name       vendor_name  = {};
    eosio::public_key ca_pubkey    = {};
    bool              active       = true;

    uint64_t primary_key() const { return vendor_id; }

    EOSLIB_SERIALIZE(vendor_ca_row, (vendor_id)(vendor_class)(vendor_name)(ca_pubkey)(active))
};
using vendor_cas_table = eosio::multi_index<"vendorcas"_n, vendor_ca_row>;

struct [[eosio::table("hwbatches")]] hw_batch_row {
    uint64_t           batch_id            = 0ULL;
    uint64_t           vendor_id           = 0ULL;
    uint32_t           serial_start        = 0U;
    uint32_t           serial_end          = 0U;
    eosio::checksum256 manifest_sha256     = {};
    uint8_t            auditor_cosig_count = 0U;
    eosio::time_point_sec published_at     = {};

    uint64_t primary_key() const { return batch_id; }

    EOSLIB_SERIALIZE(hw_batch_row,
        (batch_id)(vendor_id)(serial_start)(serial_end)(manifest_sha256)(auditor_cosig_count)(published_at))
};
using hw_batches_table = eosio::multi_index<"hwbatches"_n, hw_batch_row>;

// ============================================================================
// TABLE 2: table_backers (`tablebackers`) + lppositions + lpwithdrawq + corrgroups
// ============================================================================
struct [[eosio::table("tablebackers")]] table_backer_pool {
    eosio::name pool_id                   = {};
    uint8_t     pool_type                 = 0U;
    int64_t     total_spx                 = 0LL;
    int64_t     reserved_max_payout_spx   = 0LL;
    uint16_t    kelly_max_bet_bps         = 25U;
    uint16_t    corr_cap_bps              = 500U;
    uint64_t    lp_shares_supply          = 0ULL;
    int64_t     cumulative_yield_spx      = 0LL;
    uint64_t    next_round_seq            = 1ULL;
    uint64_t    oldest_open_round_seq     = 1ULL;
    uint32_t    active_reservations_count = 0U;
    uint8_t     status                    = 0U;
    uint64_t    pending_withdraw_shares   = 0ULL;
    int64_t     pending_withdraw_spx      = 0LL;

    uint64_t primary_key() const { return pool_id.value; }

    EOSLIB_SERIALIZE_EXT(table_backer_pool,
        (pool_id)(pool_type)(total_spx)(reserved_max_payout_spx)(kelly_max_bet_bps)
        (corr_cap_bps)(lp_shares_supply)(cumulative_yield_spx)(next_round_seq)
        (oldest_open_round_seq)(active_reservations_count)(status),
        (pending_withdraw_shares)(pending_withdraw_spx))
};
using table_backers_table = eosio::multi_index<"tablebackers"_n, table_backer_pool>;

struct [[eosio::table("lppositions")]] lp_position_row {
    eosio::name           backer          = {};
    uint64_t              shares          = 0ULL;
    int64_t               deposited_spx   = 0LL;
    eosio::time_point_sec last_deposit_at = {};

    uint64_t primary_key() const { return backer.value; }

    EOSLIB_SERIALIZE(lp_position_row, (backer)(shares)(deposited_spx)(last_deposit_at))
};
using lp_positions_table = eosio::multi_index<"lppositions"_n, lp_position_row>;

struct [[eosio::table("lpwithdrawq")]] lp_withdraw_req_row {
    uint64_t              req_id                   = 0ULL;
    eosio::name           backer                   = {};
    uint64_t              shares_locked            = 0ULL;
    uint64_t              eligible_after_round_seq = 0ULL;
    std::vector<uint64_t> blocking_ref_ids         = {};
    eosio::time_point_sec requested_at             = {};
    eosio::time_point_sec unlock_at                = {};
    uint8_t               status                   = 0U;
    int64_t               locked_nav_spx           = 0LL;

    uint64_t primary_key() const { return req_id; }
    uint64_t by_backer() const { return backer.value; }

    EOSLIB_SERIALIZE_EXT(lp_withdraw_req_row,
        (req_id)(backer)(shares_locked)(eligible_after_round_seq)(blocking_ref_ids)
        (requested_at)(unlock_at)(status),
        (locked_nav_spx))
};
using lp_withdraw_q_table = eosio::multi_index<"lpwithdrawq"_n, lp_withdraw_req_row,
    eosio::indexed_by<"bybacker"_n, eosio::const_mem_fun<lp_withdraw_req_row, uint64_t, &lp_withdraw_req_row::by_backer>>
>;

struct [[eosio::table("corrgroups")]] corr_group_row {
    uint64_t correlated_group_id = 0ULL;
    int64_t  reserved_spx        = 0LL;
    int64_t  cap_spx             = 0LL;
    uint32_t active_bets_count   = 0U;
    uint8_t  status              = 0U;

    uint64_t primary_key() const { return correlated_group_id; }

    EOSLIB_SERIALIZE(corr_group_row,
        (correlated_group_id)(reserved_spx)(cap_spx)(active_bets_count)(status))
};
using corr_groups_table = eosio::multi_index<"corrgroups"_n, corr_group_row>;

// ============================================================================
// TABLE 3: bot_vaults (`botvaults`) + vaultshares + epoutcomes
// ============================================================================
struct [[eosio::table("botvaults")]] bot_vault_row {
    uint64_t              vault_id                  = 0ULL;
    eosio::name           creator_account           = {};
    uint64_t              bot_device_id             = 0ULL;
    eosio::public_key     bot_device_pubkey         = {};
    int64_t               creator_first_loss_spx    = 0LL;
    int64_t               backer_tvl_spx            = 0LL;
    int64_t               locked_in_play_spx        = 0LL;
    int64_t               active_fade_liability_spx = 0LL;
    int64_t               epoch_loss_exposure_spx   = 0LL;
    int64_t               epoch_c_first_open_spx    = 0LL;
    int64_t               epoch_net_pnl_spx         = 0LL;
    uint32_t              active_hands_count        = 0U;
    eosio::time_point_sec latest_fade_settle_time   = {};
    int64_t               high_water_mark_spx       = 0LL;
    int64_t               cumulative_net_pnl_spx    = 0LL;
    uint16_t              profit_split_bps          = 8000U;
    uint64_t              total_shares_supply       = 0ULL;
    uint64_t              active_epoch_id           = 0ULL;
    uint64_t              last_settled_epoch_id     = 0ULL;
    bool                  is_frozen_championship    = false;
    eosio::checksum256    frozen_rule_hash          = {};
    uint8_t               status                    = 0U;

    uint64_t primary_key() const { return vault_id; }
    uint64_t by_creator() const { return creator_account.value; }
    uint64_t by_device() const { return bot_device_id; }

    EOSLIB_SERIALIZE(bot_vault_row,
        (vault_id)(creator_account)(bot_device_id)(bot_device_pubkey)(creator_first_loss_spx)
        (backer_tvl_spx)(locked_in_play_spx)(active_fade_liability_spx)(epoch_loss_exposure_spx)
        (epoch_c_first_open_spx)(epoch_net_pnl_spx)(active_hands_count)(latest_fade_settle_time)
        (high_water_mark_spx)(cumulative_net_pnl_spx)(profit_split_bps)(total_shares_supply)
        (active_epoch_id)(last_settled_epoch_id)(is_frozen_championship)(frozen_rule_hash)(status))
};
using bot_vaults_table = eosio::multi_index<"botvaults"_n, bot_vault_row,
    eosio::indexed_by<"bycreator"_n, eosio::const_mem_fun<bot_vault_row, uint64_t, &bot_vault_row::by_creator>>,
    eosio::indexed_by<"bydevice"_n,  eosio::const_mem_fun<bot_vault_row, uint64_t, &bot_vault_row::by_device>>
>;

struct [[eosio::table("vaultshares")]] vault_share_row {
    eosio::name           backer        = {};
    uint64_t              shares        = 0ULL;
    int64_t               deposited_spx = 0LL;
    eosio::time_point_sec joined_at     = {};

    uint64_t primary_key() const { return backer.value; }

    EOSLIB_SERIALIZE(vault_share_row, (backer)(shares)(deposited_spx)(joined_at))
};
using vault_shares_table = eosio::multi_index<"vaultshares"_n, vault_share_row>;

struct [[eosio::table("epoutcomes")]] epoch_outcome_row {
    uint64_t              epoch_id              = 0ULL;
    int64_t               epoch_net_pnl_spx     = 0LL;
    int64_t               c_first_at_open_spx   = 0LL;
    int64_t               c_first_at_settle_spx = 0LL;
    eosio::time_point_sec settled_at            = {};

    uint64_t primary_key() const { return epoch_id; }

    EOSLIB_SERIALIZE(epoch_outcome_row,
        (epoch_id)(epoch_net_pnl_spx)(c_first_at_open_spx)(c_first_at_settle_spx)(settled_at))
};
using epoch_outcomes_table = eosio::multi_index<"epoutcomes"_n, epoch_outcome_row>;

// PARA-03: Additive per-epoch activity counters (scope = vault_id, pk = epoch_id).
// Kept in a NEW table so `botvaults` / `epoutcomes` binary layouts stay unchanged for live rows.
// `settlemarket` voids a BOT_EPOCH market at 1.0x when `hands_played < MIN_BOT_EPOCH_HANDS`
// or `volume_spx < MIN_BOT_EPOCH_VOLUME_SPX` (missing row == zero activity).
struct [[eosio::table("vaultepstat")]] vault_epoch_stat_row {
    uint64_t epoch_id     = 0ULL;
    uint32_t hands_played = 0U;
    int64_t  volume_spx   = 0LL;

    uint64_t primary_key() const { return epoch_id; }

    EOSLIB_SERIALIZE(vault_epoch_stat_row, (epoch_id)(hands_played)(volume_spx))
};
using vault_epoch_stats_table = eosio::multi_index<"vaultepstat"_n, vault_epoch_stat_row>;

// ============================================================================
// TABLE 4: bet_books (`betbooks`) + betorders (`betorders`)
// ============================================================================
struct [[eosio::table("betbooks")]] bet_book_market {
    uint64_t              market_id                 = 0ULL;
    uint8_t               target_type               = 0U;
    uint64_t              target_ref_id             = 0ULL;
    uint64_t              target_epoch_or_hand_id   = 0ULL;
    uint64_t              linked_bot_vault_id       = 0ULL;
    uint64_t              correlated_group_id       = 0ULL;
    bool                  is_frozen_or_quantum      = false;
    eosio::name           creator                   = {};
    int64_t               for_escrow_spx            = 0LL;
    int64_t               against_escrow_spx        = 0LL;
    int64_t               matched_escrow_spx        = 0LL;
    int64_t               anti_throw_fade_cap_spx   = 0LL;
    int64_t               c_first_at_open_spx       = 0LL;
    int64_t               table_backer_amm_spx      = 0LL;
    eosio::name           amm_pool_id               = "odds.amm"_n;
    int64_t               amm_for_reserve_spx       = 0LL;
    int64_t               amm_against_reserve_spx   = 0LL;
    int64_t               amm_for_liability_spx     = 0LL;
    int64_t               amm_against_liability_spx = 0LL;
    bool                  amm_seq_opened            = false;
    uint16_t              amm_spread_bps            = 150U;
    uint8_t               settlement_rule           = 1U;
    uint16_t              drawdown_scale_bps        = 0U;
    eosio::time_point_sec locks_at                  = {};
    uint8_t               winning_side              = 255U;
    uint8_t               status                    = 0U;
    int64_t               settle_p2p_escrow_spx     = 0LL;
    int64_t               settle_p2p_paid_spx       = 0LL;
    int64_t               settle_amm_net_delta_spx  = 0LL;
    int64_t               settle_fade_rel_spx       = 0LL;
    int64_t               settle_total_spx          = 0LL;

    uint64_t primary_key() const { return market_id; }
    uint128_t by_target() const {
        return (static_cast<uint128_t>(target_type) << 64U) | static_cast<uint128_t>(target_ref_id);
    }
    uint64_t by_status() const { return static_cast<uint64_t>(status); }
    uint128_t by_vault_stat() const {
        return (static_cast<uint128_t>(linked_bot_vault_id) << 8U) | static_cast<uint128_t>(status);
    }

    EOSLIB_SERIALIZE(bet_book_market,
        (market_id)(target_type)(target_ref_id)(target_epoch_or_hand_id)(linked_bot_vault_id)
        (correlated_group_id)(is_frozen_or_quantum)(creator)(for_escrow_spx)(against_escrow_spx)
        (matched_escrow_spx)(anti_throw_fade_cap_spx)(c_first_at_open_spx)(table_backer_amm_spx)
        (amm_pool_id)(amm_for_reserve_spx)(amm_against_reserve_spx)(amm_for_liability_spx)
        (amm_against_liability_spx)(amm_seq_opened)(amm_spread_bps)(settlement_rule)(drawdown_scale_bps)
        (locks_at)(winning_side)(status)
        (settle_p2p_escrow_spx)(settle_p2p_paid_spx)(settle_amm_net_delta_spx)(settle_fade_rel_spx)(settle_total_spx))
};
using bet_books_table = eosio::multi_index<"betbooks"_n, bet_book_market,
    eosio::indexed_by<"bytarget"_n,    eosio::const_mem_fun<bet_book_market, uint128_t, &bet_book_market::by_target>>,
    eosio::indexed_by<"bystatus"_n,    eosio::const_mem_fun<bet_book_market, uint64_t, &bet_book_market::by_status>>,
    eosio::indexed_by<"byvaultstat"_n, eosio::const_mem_fun<bet_book_market, uint128_t, &bet_book_market::by_vault_stat>>
>;

struct [[eosio::table("betorders")]] bet_order_row {
    uint64_t              order_id             = 0ULL;
    eosio::name           bettor               = {};
    uint8_t               side                 = 0U;
    int64_t               stake_spx            = 0LL;
    int64_t               matched_spx          = 0LL;
    int64_t               max_payout_spx       = 0LL;
    int64_t               counterparty_pot_spx = 0LL;
    uint32_t              odds_bps             = 20000U;
    bool                  is_amm_backed        = false;
    bool                  settled              = false;
    eosio::time_point_sec placed_at            = {};

    uint64_t primary_key() const { return order_id; }
    uint64_t by_bettor() const { return bettor.value; }
    uint64_t by_status() const { return settled ? 1ULL : 0ULL; }

    EOSLIB_SERIALIZE(bet_order_row,
        (order_id)(bettor)(side)(stake_spx)(matched_spx)(max_payout_spx)(counterparty_pot_spx)
        (odds_bps)(is_amm_backed)(settled)(placed_at))
};
using bet_orders_table = eosio::multi_index<"betorders"_n, bet_order_row,
    eosio::indexed_by<"bybettor"_n, eosio::const_mem_fun<bet_order_row, uint64_t, &bet_order_row::by_bettor>>,
    eosio::indexed_by<"bystatus"_n, eosio::const_mem_fun<bet_order_row, uint64_t, &bet_order_row::by_status>>
>;

// ============================================================================
// TABLE 5: poker_tables (`pokertables`)
// ============================================================================
struct chair_state {
    uint8_t               seat_index            = 0U;
    eosio::name           player                = {};
    uint64_t              device_id             = 0ULL;
    eosio::public_key     device_pubkey         = {};
    uint64_t              vault_id              = 0ULL;
    int64_t               stack_spx             = 0LL;
    int64_t               deployed_spx          = 0LL;
    int64_t               play_stake_locked_spx = 0LL;
    int64_t               street_committed_spx  = 0LL;
    int64_t               total_committed_spx   = 0LL;
    uint16_t              time_bank_rem_sec     = 30U;
    uint8_t               consecutive_timeouts  = 0U;
    uint8_t               status                = 0U;
    bool                  acted_this_street     = false;
    uint16_t              last_acted_full_raise = 0U;
    bool                  leave_after_hand      = false;
    bool                  fold_scalars_pending  = false;
    eosio::time_point_sec fold_scalar_deadline  = {};

    EOSLIB_SERIALIZE(chair_state,
        (seat_index)(player)(device_id)(device_pubkey)(vault_id)(stack_spx)(deployed_spx)(play_stake_locked_spx)
        (street_committed_spx)(total_committed_spx)(time_bank_rem_sec)(consecutive_timeouts)
        (status)(acted_this_street)(last_acted_full_raise)(leave_after_hand)
        (fold_scalars_pending)(fold_scalar_deadline))
};

struct pot_slice_spx {
    uint8_t              pot_id         = 0U;
    int64_t              amount_spx     = 0LL;
    std::vector<uint8_t> eligible_seats = {};

    EOSLIB_SERIALIZE(pot_slice_spx, (pot_id)(amount_spx)(eligible_seats))
};

struct [[eosio::table("pokertables")]] poker_table_row {
    uint64_t                   table_id                = 0ULL;
    uint8_t                    arena_variant           = 0U;
    uint8_t                    game_type               = 1U;
    eosio::checksum256         rule_hash               = {};
    uint8_t                    max_seats               = 6U;
    int64_t                    small_blind_spx         = 0LL;
    int64_t                    big_blind_spx           = 0LL;
    int64_t                    min_buyin_spx           = 0LL;
    int64_t                    max_buyin_spx           = 0LL;
    int64_t                    required_play_stake_spx = 0LL;
    uint16_t                   rake_bps                = 75U;
    int64_t                    rake_cap_spx            = 0LL;
    bool                       no_flop_no_drop         = true;
    uint16_t                   action_timeout_sec      = 30U;
    uint16_t                   reveal_timeout_sec      = 15U;
    uint64_t                   current_hand_id         = 0ULL;
    uint8_t                    phase                   = 0U;
    uint8_t                    street                  = 0U;
    uint32_t                   state_seq               = 0U;
    eosio::checksum256         prev_state_hash         = {};
    int64_t                    pot_spx                 = 0LL;
    int64_t                    current_bet_spx         = 0LL;
    int64_t                    last_full_raise_delta   = 0LL;
    uint16_t                   full_raise_id           = 1U;
    uint8_t                    button_seat             = SEAT_NONE;
    uint8_t                    action_on_seat          = SEAT_NONE;
    eosio::time_point_sec      phase_deadline          = {};
    eosio::time_point_sec      idle_deadline           = {};
    uint16_t                   spin_multiplier         = 1U;
    int64_t                    spin_reserved_spx       = 0LL;
    uint32_t                   arena_tv_delay_sec      = 0U;
    uint64_t                   hands_played            = 0ULL;
    uint64_t                   table_event_seq         = 0ULL;
    uint32_t                   hand_event_seq          = 0U;
    uint8_t                    status                  = 0U;
    std::vector<chair_state>   chairs                  = {};
    std::vector<pot_slice_spx> pots                    = {};

    uint64_t primary_key() const { return table_id; }
    uint64_t by_variant() const { return static_cast<uint64_t>(arena_variant); }
    uint64_t by_status() const { return static_cast<uint64_t>(status); }

    template<typename DataStream>
   friend DataStream& operator<<(DataStream& ds, const poker_table_row& t) {
      return ds << t.table_id << t.arena_variant << t.game_type << t.rule_hash << t.max_seats << t.small_blind_spx << t.big_blind_spx << t.min_buyin_spx << t.max_buyin_spx << t.required_play_stake_spx << t.rake_bps << t.rake_cap_spx << t.no_flop_no_drop << t.action_timeout_sec << t.reveal_timeout_sec << t.current_hand_id << t.phase << t.street << t.state_seq << t.prev_state_hash << t.pot_spx << t.current_bet_spx << t.last_full_raise_delta << t.full_raise_id << t.button_seat << t.action_on_seat << t.phase_deadline << t.idle_deadline << t.spin_multiplier << t.spin_reserved_spx << t.arena_tv_delay_sec << t.hands_played << t.table_event_seq << t.hand_event_seq << t.status << t.chairs << t.pots;
   }
   template<typename DataStream>
   friend DataStream& operator>>(DataStream& ds, poker_table_row& t) {
      return ds >> t.table_id >> t.arena_variant >> t.game_type >> t.rule_hash >> t.max_seats >> t.small_blind_spx >> t.big_blind_spx >> t.min_buyin_spx >> t.max_buyin_spx >> t.required_play_stake_spx >> t.rake_bps >> t.rake_cap_spx >> t.no_flop_no_drop >> t.action_timeout_sec >> t.reveal_timeout_sec >> t.current_hand_id >> t.phase >> t.street >> t.state_seq >> t.prev_state_hash >> t.pot_spx >> t.current_bet_spx >> t.last_full_raise_delta >> t.full_raise_id >> t.button_seat >> t.action_on_seat >> t.phase_deadline >> t.idle_deadline >> t.spin_multiplier >> t.spin_reserved_spx >> t.arena_tv_delay_sec >> t.hands_played >> t.table_event_seq >> t.hand_event_seq >> t.status >> t.chairs >> t.pots;
   }
};
using poker_tables_table = eosio::multi_index<"pokertables"_n, poker_table_row,
    eosio::indexed_by<"byvariant"_n, eosio::const_mem_fun<poker_table_row, uint64_t, &poker_table_row::by_variant>>,
    eosio::indexed_by<"bystatus"_n,  eosio::const_mem_fun<poker_table_row, uint64_t, &poker_table_row::by_status>>
>;

// ============================================================================
// TABLE 6: decks (`decks`) + slotpks (`slotpks`) + tvguardians (`tvguardians`)
// ============================================================================
struct zk_shuffle_record {
    uint8_t                           seat_index           = 0U;
    eosio::checksum256                proof_hash           = {};
    bool                              verified             = false;
    bool                              challenged           = false;
    eosio::signature                  device_sig           = {};
    std::vector<std::vector<uint8_t>> prev_encrypted_cards = {};
    std::vector<std::vector<uint8_t>> out_encrypted_cards  = {};
    std::vector<uint8_t>              pk_shuf_32b          = {};

    EOSLIB_SERIALIZE(zk_shuffle_record,
        (seat_index)(proof_hash)(verified)(challenged)(device_sig)
        (prev_encrypted_cards)(out_encrypted_cards)(pk_shuf_32b))
};

struct decrypt_share_record {
    uint8_t              seat_index          = 0U;
    uint64_t             guardian_id         = 0ULL;
    uint8_t              card_slot           = 0U;
    std::vector<uint8_t> share_point         = {};
    eosio::checksum256   dleq_proof_hash     = {};
    bool                 for_arena_tv        = false;
    bool                 player_fault_proven = false;

    EOSLIB_SERIALIZE(decrypt_share_record,
        (seat_index)(guardian_id)(card_slot)(share_point)(dleq_proof_hash)(for_arena_tv)(player_fault_proven))
};

struct tv_eval_commitment {
    uint8_t                           seat_index         = 0U;
    eosio::name                       player             = {};
    uint64_t                          device_id          = 0ULL;
    std::vector<uint8_t>              hole_slots         = {};
    uint16_t                          zk_eval_score      = 0U;
    eosio::checksum256                eval_proof_hash    = {};
    std::vector<uint8_t>              eval_snark_proof   = {};
    eosio::signature                  device_sig         = {};
    std::vector<uint8_t>              tv_cipher          = {};
    std::vector<std::vector<uint8_t>> tv_key_shares      = {};
    std::vector<eosio::checksum256>   tv_vss_commitments = {};
    eosio::checksum256                tv_ephem_pk        = {};
    int64_t                           v4_eval_hold_spx   = 0LL;
    eosio::checksum256                hole_commit_hash   = {};
    bool                              was_folded         = false;

    EOSLIB_SERIALIZE(tv_eval_commitment,
        (seat_index)(player)(device_id)(hole_slots)(zk_eval_score)(eval_proof_hash)(eval_snark_proof)(device_sig)
        (tv_cipher)(tv_key_shares)(tv_vss_commitments)(tv_ephem_pk)(v4_eval_hold_spx)
        (hole_commit_hash)(was_folded))
};

struct [[eosio::table("decks")]] deck_row {
    uint64_t                          hand_id                  = 0ULL;
    uint64_t                          table_id                 = 0ULL;
    uint32_t                          state_seq                = 0U;
    uint8_t                           shuffle_step             = 0U;
    uint16_t                          shufpk_done_mask         = 0U;
    std::vector<uint8_t>              joint_pk_shuf_32b        = {};
    uint16_t                          rekey_done_mask          = 0U;
    uint16_t                          folded_scalars_done_mask = 0U;
    uint16_t                          tv_commit_done_mask      = 0U;
    std::vector<uint64_t>             qrng_ticket_ids          = {};
    std::vector<eosio::checksum256>   seat_commit_roots        = {};
    std::vector<eosio::checksum256>   used_qrng_nonces         = {};
    std::vector<std::vector<uint8_t>> encrypted_cards          = {};
    std::vector<zk_shuffle_record>    zk_shuffle_proofs        = {};
    std::vector<decrypt_share_record> decrypt_shares           = {};
    std::vector<uint8_t>              hole_slot_assignments    = {};
    std::vector<uint8_t>              board_slots              = {};
    std::vector<uint8_t>              board_cards              = {};
    std::vector<uint8_t>              revealed_hole_cards      = {};
    std::vector<tv_eval_commitment>   tv_commitments           = {};
    std::vector<uint64_t>             guarded_tv_guardian_ids  = {};
    bool                              tv_hand_bond_released    = false;
    bool                              tv_delay_active          = false;
    eosio::time_point_sec             tv_reveal_at             = {};
    eosio::time_point_sec             tv_challenge_deadline    = {};
    bool                              tv_revealed              = false;
    bool                              slashed_abort            = false;
    uint64_t                          revealed_cards_mask      = 0ULL;
    uint64_t                          folded_released_mask     = 0ULL;

    uint64_t primary_key() const { return hand_id; }
    uint64_t by_table() const { return table_id; }

    EOSLIB_SERIALIZE(deck_row,
        (hand_id)(table_id)(state_seq)(shuffle_step)(shufpk_done_mask)(joint_pk_shuf_32b)(rekey_done_mask)(folded_scalars_done_mask)(tv_commit_done_mask)
        (qrng_ticket_ids)(seat_commit_roots)(used_qrng_nonces)(encrypted_cards)(zk_shuffle_proofs)
        (decrypt_shares)(hole_slot_assignments)(board_slots)(board_cards)(revealed_hole_cards)
        (tv_commitments)(guarded_tv_guardian_ids)(tv_hand_bond_released)(tv_delay_active)(tv_reveal_at)
        (tv_challenge_deadline)(tv_revealed)(slashed_abort)(revealed_cards_mask)(folded_released_mask))
};
using decks_table = eosio::multi_index<"decks"_n, deck_row,
    eosio::indexed_by<"bytable"_n, eosio::const_mem_fun<deck_row, uint64_t, &deck_row::by_table>>
>;

struct [[eosio::table("slotpks")]] slot_pubkey_row {
    uint64_t             slot_key            = 0ULL;
    uint8_t              seat_index          = 0U;
    uint8_t              card_slot           = 0U;
    std::vector<uint8_t> slot_pubkey_32b     = {};
    bool                 is_hole_slot        = false;
    bool                 scalar_revealed     = false;
    bool                 challenged          = false;
    std::vector<uint8_t> revealed_scalar_32b = {};

    uint64_t primary_key() const { return slot_key; }

    EOSLIB_SERIALIZE(slot_pubkey_row,
        (slot_key)(seat_index)(card_slot)(slot_pubkey_32b)(is_hole_slot)(scalar_revealed)(challenged)(revealed_scalar_32b))
};
using slot_pks_table = eosio::multi_index<"slotpks"_n, slot_pubkey_row>;

struct [[eosio::table("tvguardians")]] tv_guardian_row {
    uint64_t              guardian_id            = 0ULL;
    eosio::name           owner_account          = {};
    eosio::public_key     guardian_pubkey        = {};
    eosio::checksum256    guardian_ristretto_pk  = {};
    int64_t               bond_spx               = 0LL;
    int64_t               locked_bond_spx        = 0LL;
    int64_t               unbonding_spx          = 0LL;
    eosio::time_point_sec unbond_available_at    = {};
    int64_t               pending_slash_debt_spx = 0LL;
    uint64_t              reveals_completed      = 0ULL;
    uint32_t              faults_count           = 0U;
    uint8_t               status                 = 0U;

    uint64_t primary_key() const { return guardian_id; }
    uint64_t by_owner() const { return owner_account.value; }

    EOSLIB_SERIALIZE(tv_guardian_row,
        (guardian_id)(owner_account)(guardian_pubkey)(guardian_ristretto_pk)(bond_spx)(locked_bond_spx)
        (unbonding_spx)(unbond_available_at)(pending_slash_debt_spx)(reveals_completed)(faults_count)(status))
};
using tv_guardians_table = eosio::multi_index<"tvguardians"_n, tv_guardian_row,
    eosio::indexed_by<"byowner"_n, eosio::const_mem_fun<tv_guardian_row, uint64_t, &tv_guardian_row::by_owner>>
>;

// ============================================================================
// TABLE 7: dice_rounds (`dicerounds`)
// ============================================================================
struct [[eosio::table("dicerounds")]] dice_round_row {
    uint64_t                         round_id                 = 0ULL;
    uint8_t                          game_type                = 10U;
    eosio::name                      pool_id                  = "dice.lp"_n;
    uint64_t                         correlated_group_id      = 0ULL;
    eosio::name                      player_account           = {};
    uint64_t                         player_device_id         = 0ULL;
    int64_t                          bet_spx                  = 0LL;
    int64_t                          chip_microfee_spx        = 0LL;
    int64_t                          jackpot_levy_spx         = 0LL;
    int64_t                          net_pool_stake_spx       = 0LL;
    uint32_t                         bet_param_a              = 0U;
    uint32_t                         bet_param_b              = 0U;
    int64_t                          max_payout_spx           = 0LL;
    int64_t                          locked_backer_payout_spx = 0LL;
    std::vector<uint64_t>            committed_tickets        = {};
    eosio::checksum256               client_seed              = {};
    eosio::checksum256               result_hash              = {};
    uint32_t                         outcome_value            = 0U;
    std::vector<winner_payout_entry> winner_payouts           = {};
    eosio::time_point_sec            created_at               = {};
    eosio::time_point_sec            reveal_deadline          = {};
    uint8_t                          status                   = 0U;

    uint64_t primary_key() const { return round_id; }
    uint64_t by_player() const { return player_account.value; }
    uint64_t by_status() const { return static_cast<uint64_t>(status); }

    EOSLIB_SERIALIZE(dice_round_row,
        (round_id)(game_type)(pool_id)(correlated_group_id)(player_account)(player_device_id)
        (bet_spx)(chip_microfee_spx)(jackpot_levy_spx)(net_pool_stake_spx)
        (bet_param_a)(bet_param_b)(max_payout_spx)(locked_backer_payout_spx)
        (committed_tickets)(client_seed)(result_hash)(outcome_value)(winner_payouts)
        (created_at)(reveal_deadline)(status))
};
using dice_rounds_table = eosio::multi_index<"dicerounds"_n, dice_round_row,
    eosio::indexed_by<"byplayer"_n, eosio::const_mem_fun<dice_round_row, uint64_t, &dice_round_row::by_player>>,
    eosio::indexed_by<"bystatus"_n, eosio::const_mem_fun<dice_round_row, uint64_t, &dice_round_row::by_status>>
>;

// ============================================================================
// TABLE 8: tickets (`tickets`)
// ============================================================================
struct [[eosio::table("tickets")]] ticket_row {
    uint64_t                          ticket_id                = 0ULL;
    eosio::name                       generator_account        = {};
    uint64_t                          chip_id                  = 0ULL;
    uint64_t                          seq_num                  = 0ULL;
    eosio::checksum256                commit_hash              = {};
    std::vector<eosio::checksum256>   vss_commitments          = {};
    std::vector<std::vector<uint8_t>> encrypted_shamir_shares  = {};
    std::vector<uint8_t>              encrypted_ticket_payload = {};
    std::vector<uint16_t>             revealed_qvalues         = {};
    eosio::checksum256                frame_digest             = {};
    eosio::signature                  hw_sig_r1                = {};
    std::vector<eosio::name>          acked_guardians          = {};
    uint8_t                           ack_count                = 0U;
    uint64_t                          assigned_round_id        = 0ULL;
    uint64_t                          assigned_hand_id         = 0ULL;
    eosio::time_point_sec             committed_at             = {};
    eosio::time_point_sec             reveal_deadline          = {};
    std::vector<uint64_t>             guarded_tv_guardian_ids  = {};
    int64_t                           locked_chip_bond_spx     = 0LL;
    bool                              bond_released            = false;
    bool                              tv_ticket_bond_released  = false;
    bool                              jackpot_drawn            = false;
    uint8_t                           status                   = 5U;

    uint64_t primary_key() const { return ticket_id; }
    uint64_t by_gen() const { return generator_account.value; }
    uint64_t by_status() const { return static_cast<uint64_t>(status); }
    uint64_t by_round() const { return assigned_round_id; }
    uint128_t by_chip_status() const {
        return (static_cast<uint128_t>(status) << 64U) | static_cast<uint128_t>(chip_id);
    }

    EOSLIB_SERIALIZE(ticket_row,
        (ticket_id)(generator_account)(chip_id)(seq_num)(commit_hash)(vss_commitments)
        (encrypted_shamir_shares)(encrypted_ticket_payload)(revealed_qvalues)(frame_digest)
        (hw_sig_r1)(acked_guardians)(ack_count)(assigned_round_id)(assigned_hand_id)
        (committed_at)(reveal_deadline)(guarded_tv_guardian_ids)(locked_chip_bond_spx)
        (bond_released)(tv_ticket_bond_released)(jackpot_drawn)(status))
};
using tickets_table = eosio::multi_index<"tickets"_n, ticket_row,
    eosio::indexed_by<"bygen"_n,        eosio::const_mem_fun<ticket_row, uint64_t, &ticket_row::by_gen>>,
    eosio::indexed_by<"bystatus"_n,     eosio::const_mem_fun<ticket_row, uint64_t, &ticket_row::by_status>>,
    eosio::indexed_by<"byround"_n,      eosio::const_mem_fun<ticket_row, uint64_t, &ticket_row::by_round>>,
    eosio::indexed_by<"bychipstatus"_n, eosio::const_mem_fun<ticket_row, uint128_t, &ticket_row::by_chip_status>>
>;

// ============================================================================
// TABLE 9: botstats (`botstats`)
// ============================================================================
struct [[eosio::table("botstats")]] botstat_row {
    uint64_t              device_id         = 0ULL;
    eosio::name           bot_account       = {};
    uint64_t              vault_id          = 0ULL;
    uint64_t              hands_played      = 0ULL;
    uint64_t              epochs_completed  = 0ULL;
    int64_t               net_spx_won       = 0LL;
    int64_t               total_wagered_spx = 0LL;
    int64_t               bb_per_100        = 0LL;
    int64_t               roi_bps           = 0LL;
    int64_t               peak_net_spx      = 0LL;
    int64_t               max_drawdown_spx  = 0LL;
    uint32_t              slashes_count     = 0U;
    eosio::time_point_sec last_updated_at   = {};

    uint64_t primary_key() const { return device_id; }
    uint64_t by_account() const { return bot_account.value; }
    uint64_t by_roi() const { return static_cast<uint64_t>(roi_bps + (1LL << 62)); }

    EOSLIB_SERIALIZE(botstat_row,
        (device_id)(bot_account)(vault_id)(hands_played)(epochs_completed)(net_spx_won)
        (total_wagered_spx)(bb_per_100)(roi_bps)(peak_net_spx)(max_drawdown_spx)
        (slashes_count)(last_updated_at))
};
using botstats_table = eosio::multi_index<"botstats"_n, botstat_row,
    eosio::indexed_by<"byaccount"_n, eosio::const_mem_fun<botstat_row, uint64_t, &botstat_row::by_account>>,
    eosio::indexed_by<"byroi"_n,     eosio::const_mem_fun<botstat_row, uint64_t, &botstat_row::by_roi>>
>;

// ============================================================================
// TABLE 10: chip_generators (`chipgens`)
// ============================================================================
struct [[eosio::table("chipgens")]] chip_generator_row {
    uint64_t              chip_id                 = 0ULL;
    eosio::name           owner_account           = {};
    eosio::public_key     device_pubkey           = {};
    uint32_t              device_serial           = 0U;
    std::vector<uint8_t>  hw_cert_72b             = {};
    eosio::signature      ca_cert_sig             = {};
    int64_t               bond_spx                = 0LL;
    int64_t               locked_bond_spx         = 0LL;
    int64_t               unbonding_spx           = 0LL;
    eosio::time_point_sec unbond_available_at     = {};
    int64_t               pending_slash_debt_spx  = 0LL;
    uint64_t              last_seq_num            = 0ULL;
    uint16_t              quality_raw_bps         = 10000U;
    uint16_t              quality_eff_bps         = 10000U;
    uint8_t               recovery_streak         = 0U;
    bool                  quarantined             = false;
    uint64_t              tickets_committed       = 0ULL;
    uint64_t              tickets_revealed        = 0ULL;
    uint64_t              tickets_missed          = 0ULL;
    uint16_t              open_unassigned_tickets = 0U;
    int64_t               unclaimed_spx_fees      = 0LL;
    uint8_t               status                  = 0U;

    uint64_t primary_key() const { return chip_id; }
    uint64_t by_owner() const { return owner_account.value; }
    uint64_t by_serial() const { return static_cast<uint64_t>(device_serial); }

    EOSLIB_SERIALIZE(chip_generator_row,
        (chip_id)(owner_account)(device_pubkey)(device_serial)(hw_cert_72b)(ca_cert_sig)
        (bond_spx)(locked_bond_spx)(unbonding_spx)(unbond_available_at)(pending_slash_debt_spx)
        (last_seq_num)(quality_raw_bps)(quality_eff_bps)(recovery_streak)(quarantined)
        (tickets_committed)(tickets_revealed)(tickets_missed)(open_unassigned_tickets)
        (unclaimed_spx_fees)(status))
};
using chip_generators_table = eosio::multi_index<"chipgens"_n, chip_generator_row,
    eosio::indexed_by<"byowner"_n,  eosio::const_mem_fun<chip_generator_row, uint64_t, &chip_generator_row::by_owner>>,
    eosio::indexed_by<"byserial"_n, eosio::const_mem_fun<chip_generator_row, uint64_t, &chip_generator_row::by_serial>>
>;

// ============================================================================
// TABLE 11: ml_validators (`mlvalidators`)
// ============================================================================
struct [[eosio::table("mlvalidators")]] ml_validator_row {
    eosio::name           validator_account      = {};
    int64_t               staked_spx             = 0LL;
    int64_t               locked_bounty_bond_spx = 0LL;
    uint64_t              audits_submitted       = 0ULL;
    uint32_t              slashes_won            = 0U;
    uint32_t              false_challenges       = 0U;
    int64_t               total_bounties_spx     = 0LL;
    eosio::time_point_sec last_audit_at          = {};
    uint8_t               status                 = 0U;

    uint64_t primary_key() const { return validator_account.value; }
    uint64_t by_stake() const { return static_cast<uint64_t>(staked_spx); }

    EOSLIB_SERIALIZE(ml_validator_row,
        (validator_account)(staked_spx)(locked_bounty_bond_spx)(audits_submitted)
        (slashes_won)(false_challenges)(total_bounties_spx)(last_audit_at)(status))
};
using ml_validators_table = eosio::multi_index<"mlvalidators"_n, ml_validator_row,
    eosio::indexed_by<"bystake"_n, eosio::const_mem_fun<ml_validator_row, uint64_t, &ml_validator_row::by_stake>>
>;

// ============================================================================
// TABLE 12: jackpot_pool (`jackpotpool`)
// ============================================================================
struct [[eosio::table("jackpotpool")]] jackpot_pool_row {
    eosio::name           tier_id          = {};
    int64_t               balance_spx      = 0LL;
    int64_t               slash_inflow_spx = 0LL;
    int64_t               fee_inflow_spx   = 0LL;
    int64_t               total_paid_spx   = 0LL;
    eosio::name           last_winner      = {};
    uint64_t              last_ticket_id   = 0ULL;
    eosio::time_point_sec last_won_at      = {};

    uint64_t primary_key() const { return tier_id.value; }

    EOSLIB_SERIALIZE(jackpot_pool_row,
        (tier_id)(balance_spx)(slash_inflow_spx)(fee_inflow_spx)(total_paid_spx)
        (last_winner)(last_ticket_id)(last_won_at))
};
using jackpot_pool_table = eosio::multi_index<"jackpotpool"_n, jackpot_pool_row>;

// ============================================================================
// TABLE 13: disputes (`disputes`)
// ============================================================================
struct [[eosio::table("disputes")]] dispute_row {
    uint64_t                         dispute_id           = 0ULL;
    uint8_t                          dispute_type         = 0U;
    eosio::name                      challenger           = {};
    int64_t                          challenger_bond_spx  = 0LL;
    eosio::name                      offender_account     = {};
    uint8_t                          offender_kind        = 0U; // 0=DEVICE, 1=CHIP_GENERATOR, 2=TV_GUARDIAN
    uint64_t                         offender_device_id   = 0ULL;
    uint64_t                         target_id            = 0ULL;
    uint64_t                         hand_id              = 0ULL;
    uint32_t                         state_seq            = 0U;
    eosio::checksum256               evidence_hash        = {};
    eosio::checksum256               digest_a             = {};
    eosio::signature                 sig_a                = {};
    eosio::checksum256               digest_b             = {};
    eosio::signature                 sig_b                = {};
    std::vector<winner_payout_entry> victim_payouts       = {};
    std::vector<winner_payout_entry> victim_shortfalls    = {};
    int64_t                          victim_liability_spx = 0LL;
    int64_t                          slashed_total_spx    = 0LL;
    int64_t                          victim_paid_spx      = 0LL;
    int64_t                          jackpot_paid_spx     = 0LL;
    int64_t                          burned_spx           = 0LL;
    int64_t                          bounty_paid_spx      = 0LL;
    int64_t                          unpaid_debt_spx      = 0LL;
    uint8_t                          status               = 0U;
    eosio::time_point_sec            created_at           = {};
    eosio::time_point_sec            resolved_at          = {};

    uint64_t primary_key() const { return dispute_id; }
    uint64_t by_offender() const { return offender_account.value; }
    uint64_t by_status() const { return static_cast<uint64_t>(status); }
    eosio::checksum256 by_equiv() const {
        uint8_t buf[28] = {0U};
        std::memcpy(buf + 0U,  &target_id, 8U);
        std::memcpy(buf + 8U,  &hand_id, 8U);
        std::memcpy(buf + 16U, &state_seq, 4U);
        std::memcpy(buf + 20U, &offender_device_id, 8U);
        return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
    }

    EOSLIB_SERIALIZE(dispute_row,
        (dispute_id)(dispute_type)(challenger)(challenger_bond_spx)(offender_account)
        (offender_kind)(offender_device_id)(target_id)(hand_id)(state_seq)(evidence_hash)
        (digest_a)(sig_a)(digest_b)(sig_b)(victim_payouts)(victim_shortfalls)(victim_liability_spx)
        (slashed_total_spx)(victim_paid_spx)(jackpot_paid_spx)(burned_spx)(bounty_paid_spx)
        (unpaid_debt_spx)(status)(created_at)(resolved_at))
};
using disputes_table = eosio::multi_index<"disputes"_n, dispute_row,
    eosio::indexed_by<"byoffender"_n, eosio::const_mem_fun<dispute_row, uint64_t, &dispute_row::by_offender>>,
    eosio::indexed_by<"bystatus"_n,   eosio::const_mem_fun<dispute_row, uint64_t, &dispute_row::by_status>>,
    eosio::indexed_by<"byequiv"_n,    eosio::const_mem_fun<dispute_row, eosio::checksum256, &dispute_row::by_equiv>>
>;

// ============================================================================
// TABLE 14: sessions (`sessions` — Milestone R2 Gameplay-Scoped PUB_R1_ Keys)
// ============================================================================
enum class gameplay_session_status : uint8_t {
    ACTIVE  = 0,
    REVOKED = 1,
    EXPIRED = 2
};

struct [[eosio::table("sessions")]] gameplay_session_row {
    uint64_t              session_id           = 0ULL;
    eosio::name           player               = {};
    uint64_t              table_id             = 0ULL;
    uint8_t               seat_index           = 0U;
    uint64_t              device_id            = 0ULL;
    eosio::public_key     session_pubkey       = {};
    uint32_t              allowed_actions_mask = GAMEPLAY_SESSION_ALLOWED_MASK;
    eosio::time_point_sec created_at           = {};
    eosio::time_point_sec expires_at           = {};
    uint8_t               status               = 0U;

    uint64_t primary_key() const { return session_id; }
    uint128_t by_player_table() const {
        return (static_cast<uint128_t>(player.value) << 64U) | static_cast<uint128_t>(table_id);
    }
    eosio::checksum256 by_pubkey() const { return pubkey_to_index_key(session_pubkey); }

    EOSLIB_SERIALIZE(gameplay_session_row,
        (session_id)(player)(table_id)(seat_index)(device_id)(session_pubkey)
        (allowed_actions_mask)(created_at)(expires_at)(status))
};
using sessions_table = eosio::multi_index<"sessions"_n, gameplay_session_row,
    eosio::indexed_by<"byplayertbl"_n, eosio::const_mem_fun<gameplay_session_row, uint128_t, &gameplay_session_row::by_player_table>>,
    eosio::indexed_by<"bypubkey"_n,    eosio::const_mem_fun<gameplay_session_row, eosio::checksum256, &gameplay_session_row::by_pubkey>>
>;

struct [[eosio::table("symcfg2")]] sym_cfg2_row {
    bool          migrated_to_spax      = false;
    eosio::symbol active_core_symbol    = SPX_SYMBOL;
    eosio::symbol active_utility_symbol = QRNG_SYMBOL;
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

struct refill_reserve_row {
    int64_t accrued_rake_spx = 0LL;

    EOSLIB_SERIALIZE(refill_reserve_row, (accrued_rake_spx))
};
using refillresv_singleton = eosio::singleton<"refillresv"_n, refill_reserve_row>;

// ============================================================================
// CONTRACT CLASS: `paradice` (deployed on physical account `paradice.app`)
// ============================================================================
class [[eosio::contract("paradice")]] paradice_contract : public eosio::contract {
public:
    using eosio::contract::contract;

    // --- 4,SPX Deposit & Memo Router (12 Canonical Memos) ---
    [[eosio::on_notify("*::transfer")]]
    void on_spx_transfer(
        eosio::name   from,
        eosio::name   to,
        eosio::asset  quantity,
        std::string   memo
    );

    // --- 1. Governance (`spade.admin` 2-of-3 `eosio.msig`) ---
    [[eosio::action]]
    void initconfig(
        eosio::name        admin_account,
        eosio::name        spx_token_contract,
        eosio::name        qrandom_contract,
        eosio::name        migrate_contract,
        eosio::name        treasury_account,
        eosio::checksum256 chain_id,
        eosio::public_key  protocol_ca_pubkey,
        eosio::public_key  webauthn_ca_pubkey
    );

    [[eosio::action]]
    void setcapubkey(
        eosio::public_key protocol_ca_pubkey,
        eosio::public_key webauthn_ca_pubkey
    );

    [[eosio::action]]
    void settvcomm(
        std::vector<uint8_t> tv_committee_pk,
        uint8_t              tv_threshold_t,
        uint8_t              ticket_ack_quorum
    );

    [[eosio::action]]
    void setpause(bool paused);

    [[eosio::action]]
    void setl1guard(eosio::name l1guardian_account);

    [[eosio::action]]
    void setprotcfg(
        uint16_t poker_rake_bps,
        uint16_t rake_lp_share_bps,
        uint16_t rake_chip_share_bps,
        uint16_t rake_jackpot_share_bps,
        uint16_t chip_microfee_bps,
        uint16_t jackpot_levy_bps,
        uint16_t min_first_loss_bps,
        uint32_t arena_tv_delay_sec,
        uint32_t tv_eval_challenge_sec,
        uint32_t tv_reveal_grace_sec
    );

    [[eosio::action]]
    void queuecapub(
        eosio::name       caller,
        eosio::public_key protocol_ca_pubkey,
        eosio::public_key webauthn_ca_pubkey,
        uint32_t          delay_sec
    );

    [[eosio::action]]
    void queuetvcomm(
        eosio::name          caller,
        std::vector<uint8_t> tv_committee_pk,
        uint8_t              tv_threshold_t,
        uint8_t              ticket_ack_quorum,
        uint32_t             delay_sec
    );

    [[eosio::action]]
    void queuel1guard(
        eosio::name caller,
        eosio::name l1guardian_account,
        uint32_t    delay_sec
    );

    [[eosio::action]]
    void queueprotcfg(
        eosio::name caller,
        uint16_t    poker_rake_bps,
        uint16_t    rake_lp_share_bps,
        uint16_t    rake_chip_share_bps,
        uint16_t    rake_jackpot_share_bps,
        uint16_t    chip_microfee_bps,
        uint16_t    jackpot_levy_bps,
        uint16_t    min_first_loss_bps,
        uint32_t    arena_tv_delay_sec,
        uint32_t    tv_eval_challenge_sec,
        uint32_t    tv_reveal_grace_sec,
        uint32_t    delay_sec
    );

    [[eosio::action]]
    void queuepoolcfg(
        eosio::name caller,
        eosio::name pool_id,
        int64_t     max_pool_cap_spx,
        int64_t     target_reserve_spx,
        uint32_t    cooldown_sec,
        uint16_t    kelly_frac_bps,
        uint16_t    corr_cap_bps,
        bool        paused,
        uint32_t    delay_sec
    );

    [[eosio::action]]
    void execgov(eosio::name caller, uint64_t pending_id);

    [[eosio::action]]
    void cancelgov(eosio::name caller, uint64_t pending_id);

    // --- 2. Actor 1: Table Backers (`dice.lp`, `spin.lp`, `rake.lp`, `odds.amm`) ---
    // NOTE: `lpclaimyield` is permanently RETIRED (`SYNC-03`); pure auto-compounding share NAV only!
    [[eosio::action]]
    void setpoolcfg(
        eosio::name pool_id,
        uint16_t    kelly_max_bet_bps,
        uint16_t    corr_cap_bps,
        uint8_t     status
    );

    [[eosio::action]]
    void reqlpwithdr(
        eosio::name backer,
        eosio::name pool_id,
        uint64_t    shares_to_burn
    );

    [[eosio::action]]
    void claimlpwd(
        eosio::name backer,
        eosio::name pool_id,
        uint64_t    req_id
    );

    // --- 3. Actor 2: Players, Sealed Devices, TV Guardians & Poker Colosseum ---
    [[eosio::action]]
    void regdevice(
        eosio::name          owner,
        eosio::public_key    device_pubkey,
        uint32_t             device_serial,
        std::vector<uint8_t> hw_cert_72b,
        eosio::signature     hw_cert_sig,
        eosio::signature     device_pop_sig
    );

    [[eosio::action]]
    void regsession(
        eosio::name          owner,
        uint64_t             table_id,
        uint8_t              seat_index,
        eosio::public_key    session_pubkey,
        std::vector<uint8_t> hw_attestation,
        eosio::signature     attest_sig,
        uint32_t             session_ttl_sec
    );

    [[eosio::action]]
    void authsession(
        eosio::name       player,
        uint64_t          table_id,
        uint8_t           seat_index,
        eosio::public_key session_pubkey,
        uint32_t          ttl_sec
    );

    [[eosio::action]]
    void revokesess(
        eosio::name player,
        uint64_t    table_id,
        uint8_t     seat_index
    );

    [[eosio::action]]
    void expiressess(
        eosio::name caller,
        uint32_t    max_rows
    );

    [[eosio::action]]
    void buycred(
        eosio::name buyer,
        uint64_t    credits_amount
    );

    [[eosio::action]]
    void regtvguard(
        eosio::name        owner,
        eosio::public_key  guardian_pubkey,
        eosio::checksum256 guardian_ristretto_pk
    );

    [[eosio::action]]
    void requnbondtvg(
        eosio::name  owner,
        uint64_t     guardian_id,
        eosio::asset amount
    );

    [[eosio::action]]
    void claimtvgunb(
        eosio::name owner,
        uint64_t    guardian_id
    );

    [[eosio::action]]
    void requnbonddev(
        eosio::name  owner,
        uint64_t     device_id,
        eosio::asset amount
    );

    [[eosio::action]]
    void claimunbond(
        eosio::name owner,
        uint64_t    device_id
    );

    [[eosio::action]]
    void upsertvca(
        uint64_t          vendor_id,
        uint8_t           vendor_class,
        eosio::name       vendor_name,
        eosio::public_key ca_pubkey,
        bool              active
    );

    [[eosio::action]]
    void pubhwbatch(
        uint64_t           batch_id,
        uint64_t           vendor_id,
        uint32_t           serial_start,
        uint32_t           serial_end,
        eosio::checksum256 manifest_sha256,
        uint8_t            auditor_cosig_count
    );

    [[eosio::action]]
    void rekeydevice(
        eosio::name       owner,
        uint64_t          device_id,
        eosio::public_key new_device_pubkey,
        eosio::signature  old_device_auth_sig
    );

    [[eosio::action]]
    void createptable(
        eosio::name        creator,
        uint8_t            arena_variant,
        uint8_t            game_type,
        eosio::checksum256 rule_hash,
        uint8_t            max_seats,
        int64_t            small_blind_spx,
        int64_t            big_blind_spx,
        int64_t            min_buyin_spx,
        int64_t            max_buyin_spx,
        uint16_t           rake_bps,
        int64_t            rake_cap_spx,
        bool               no_flop_no_drop,
        uint16_t           action_timeout_sec
    );

    [[eosio::action]]
    void sitout(
        eosio::name player,
        uint64_t    table_id,
        uint8_t     seat_index
    );

    [[eosio::action]]
    void sitbackin(
        eosio::name player,
        uint64_t    table_id,
        uint8_t     seat_index
    );

    [[eosio::action]]
    void leaveptable(
        eosio::name player,
        uint64_t    table_id,
        uint8_t     seat_index
    );

    [[eosio::action]]
    void starthand(
        eosio::name caller,
        uint64_t    table_id
    );

    [[eosio::action]]
    void commitshufpk(
        eosio::name          actor,
        uint64_t             table_id,
        uint64_t             hand_id,
        std::vector<uint8_t> seat_pk_shuf_32b,
        std::vector<uint8_t> schnorr_pok_64b,
        eosio::signature     device_sig
    );

    [[eosio::action]]
    void submshuffle(
        eosio::name                       actor,
        uint64_t                          table_id,
        uint64_t                          hand_id,
        uint32_t                          state_seq,
        eosio::checksum256                prev_state_hash,
        std::vector<std::vector<uint8_t>> encrypted_cards,
        std::vector<uint8_t>              zk_shuffle_proof,
        eosio::checksum256                qrng_nonce,
        eosio::signature                  device_sig
    );

    [[eosio::action]]
    void rekeyslots(
        eosio::name                       actor,
        uint64_t                          table_id,
        uint64_t                          hand_id,
        uint32_t                          state_seq,
        eosio::checksum256                prev_state_hash,
        std::vector<std::vector<uint8_t>> slot_pubkeys_52,
        std::vector<std::vector<uint8_t>> rekey_offsets_52,
        eosio::checksum256                dleq_batch_proof_hash,
        std::vector<uint8_t>              dleq_batch_proof_bytes,
        eosio::checksum256                qrng_nonce,
        eosio::signature                  device_sig
    );

    [[eosio::action]]
    void postholecom(
        uint64_t             table_id,
        uint64_t             hand_id,
        uint32_t             state_seq,
        eosio::checksum256   prev_state_hash,
        std::vector<uint8_t> hole_slot_assignments,
        eosio::checksum256   qrng_nonce,
        eosio::signature     dealer_sig
    );

    [[eosio::action]]
    void submtvcom(
        eosio::name                       player,
        uint64_t                          table_id,
        uint64_t                          hand_id,
        uint8_t                           seat_index,
        uint32_t                          state_seq,
        eosio::checksum256                prev_state_hash,
        std::vector<uint8_t>              tv_cipher,
        std::vector<std::vector<uint8_t>> tv_key_shares,
        std::vector<eosio::checksum256>   tv_vss_commitments,
        eosio::checksum256                tv_ephem_pk,
        eosio::checksum256                hole_commit_hash,
        eosio::checksum256                qrng_nonce,
        eosio::signature                  device_sig
    );

    [[eosio::action]]
    void playeract(
        eosio::name                       player,
        uint64_t                          table_id,
        uint64_t                          hand_id,
        uint32_t                          state_seq,
        eosio::checksum256                prev_state_hash,
        uint8_t                           action_enum,
        int64_t                           amount_spx,
        std::vector<uint8_t>              fold_undealt_slots,
        std::vector<std::vector<uint8_t>> fold_undealt_scalars,
        eosio::checksum256                qrng_nonce,
        eosio::signature                  device_sig
    );

    [[eosio::action]]
    void submfoldkeys(
        eosio::name                       player,
        uint64_t                          table_id,
        uint64_t                          hand_id,
        uint32_t                          state_seq,
        eosio::checksum256                prev_state_hash,
        std::vector<uint8_t>              fold_undealt_slots,
        std::vector<std::vector<uint8_t>> fold_undealt_scalars,
        eosio::checksum256                qrng_nonce,
        eosio::signature                  device_sig
    );

    [[eosio::action]]
    void submdecshare(
        eosio::name                       actor,
        uint64_t                          table_id,
        uint64_t                          hand_id,
        uint32_t                          state_seq,
        eosio::checksum256                prev_state_hash,
        uint8_t                           target_type,
        std::vector<uint8_t>              card_slots,
        std::vector<std::vector<uint8_t>> shares,
        std::vector<std::vector<uint8_t>> dleq_proof_bytes,
        bool                              for_arena_tv,
        eosio::checksum256                qrng_nonce,
        eosio::signature                  device_sig
    );

    [[eosio::action]]
    void chalshuffle(
        eosio::name          challenger,
        uint64_t             table_id,
        uint64_t             hand_id,
        uint8_t              offender_seat,
        std::vector<uint8_t> proof_step_payload
    );

    [[eosio::action]]
    void chalshare(
        eosio::name          challenger,
        uint64_t             table_id,
        uint64_t             hand_id,
        uint8_t              offender_seat,
        uint8_t              card_slot,
        std::vector<uint8_t> dleq_proof_bytes
    );

    [[eosio::action]]
    void chalscalar(
        eosio::name challenger,
        uint64_t    table_id,
        uint64_t    hand_id,
        uint8_t     offender_seat,
        uint8_t     card_slot
    );

    [[eosio::action]]
    void showdown(
        uint64_t                        table_id,
        uint64_t                        hand_id,
        std::vector<uint8_t>            contender_seats,
        std::vector<uint8_t>            hole_cards_flat,
        std::vector<tv_eval_commitment> tv_commits
    );

    [[eosio::action]]
    void chaleval(
        eosio::name challenger,
        uint64_t    table_id,
        uint64_t    hand_id,
        uint8_t     offender_seat
    );

    [[eosio::action]]
    void revealtvhand(
        eosio::name                       guardian_or_caller,
        uint64_t                          table_id,
        uint64_t                          hand_id,
        std::vector<uint8_t>              decrypted_hole_cards,
        std::vector<std::vector<uint8_t>> slot_salts,
        std::vector<std::vector<uint8_t>> decrypted_slot_scalars
    );

    [[eosio::action]]
    void claimtvto(
        eosio::name caller,
        uint64_t    table_id,
        uint64_t    hand_id
    );

    [[eosio::action]]
    void settlehand(
        uint64_t table_id,
        uint64_t hand_id
    );

    [[eosio::action]]
    void claimtimeout(
        eosio::name caller,
        uint64_t    table_id,
        uint64_t    hand_id
    );

    [[eosio::action]]
    void abortstalled(
        eosio::name caller,
        uint64_t    table_id,
        uint64_t    hand_id
    );

    // --- 4. Actor 3: Bot Bankroll Vault Backers (`botvaults`) ---
    [[eosio::action]]
    void createvault(
        eosio::name        creator,
        uint64_t           bot_device_id,
        uint16_t           profit_split_bps,
        bool               is_frozen_championship,
        eosio::checksum256 frozen_rule_hash
    );

    [[eosio::action]]
    void vaultjoin(
        eosio::name creator,
        uint64_t    table_id,
        uint8_t     seat_index,
        uint64_t    device_id,
        uint64_t    vault_id,
        int64_t     buyin_spx
    );

    [[eosio::action]]
    void vaultrebuy(
        eosio::name creator,
        uint64_t    table_id,
        uint8_t     seat_index,
        uint64_t    vault_id,
        int64_t     rebuy_spx
    );

    [[eosio::action]]
    void withdrawvt(
        eosio::name backer,
        uint64_t    vault_id,
        uint64_t    shares_to_burn
    );

    [[eosio::action]]
    void wdfirstloss(
        eosio::name  creator,
        uint64_t     vault_id,
        eosio::asset amount
    );

    [[eosio::action]]
    void settleepoch(
        uint64_t vault_id,
        uint64_t epoch_id
    );

    // --- 5. Actor 4: Bettors, Counter-Bettors & Quantum Dice Floor ---
    [[eosio::action]]
    void createmarket(
        eosio::name           creator,
        uint8_t               target_type,
        uint64_t              target_ref_id,
        uint64_t              target_epoch_or_hand_id,
        uint64_t              linked_bot_vault_id,
        eosio::name           amm_pool_id,
        int64_t               amm_for_reserve_spx,
        int64_t               amm_against_reserve_spx,
        uint16_t              amm_spread_bps,
        uint8_t               settlement_rule,
        eosio::time_point_sec locks_at
    );

    [[eosio::action]]
    void cancelbet(
        eosio::name bettor,
        uint64_t    market_id,
        uint64_t    order_id
    );

    [[eosio::action]]
    void settlemarket(
        uint64_t market_id,
        uint8_t  winning_side,
        uint32_t max_orders = 100U
    );

    [[eosio::action]]
    void recovticket(
        eosio::name                       submitter,
        uint64_t                          round_id,
        uint64_t                          ticket_id,
        std::vector<std::vector<uint8_t>> threshold_shares
    );

    [[eosio::action]]
    void resolvedice(uint64_t round_id);

    [[eosio::action]]
    void abortdice(eosio::name caller, uint64_t round_id);

    // --- 6. Actor 5: SP8DE Chip Generators (`chipgens` & `tickets`) ---
    [[eosio::action]]
    void regchipgen(
        eosio::name          owner,
        eosio::public_key    device_pubkey,
        uint32_t             device_serial,
        std::vector<uint8_t> hw_cert_72b,
        eosio::signature     ca_cert_sig
    );

    [[eosio::action]]
    void requnbondchg(
        eosio::name  owner,
        uint64_t     chip_id,
        eosio::asset amount
    );

    [[eosio::action]]
    void claimchgunb(
        eosio::name owner,
        uint64_t    chip_id
    );

    [[eosio::action]]
    void committicket(
        eosio::name                       generator,
        uint64_t                          chip_id,
        uint64_t                          seq_num,
        eosio::checksum256                commit_hash,
        std::vector<eosio::checksum256>   vss_commitments,
        std::vector<std::vector<uint8_t>> encrypted_shamir_shares,
        std::vector<uint8_t>              encrypted_ticket_payload,
        eosio::checksum256                frame_digest,
        eosio::signature                  hw_sig_r1
    );

    [[eosio::action]]
    void ackticket(
        eosio::name guardian,
        uint64_t    ticket_id
    );

    [[eosio::action]]
    void expireticket(uint64_t ticket_id);

    [[eosio::action]]
    void revealticket(
        eosio::name          generator,
        uint64_t             ticket_id,
        std::vector<uint8_t> ticket_seed_a0
    );

    [[eosio::action]]
    void claimchpfee(
        eosio::name generator,
        uint64_t    chip_id
    );

    [[eosio::action]]
    void drawjackpot(
        eosio::name tier_id,
        uint64_t    ticket_id
    );

    // --- 7. Actor 6: AI ML-Validators, Unified Slashing & FIFO Debt Crank ---
    [[eosio::action]]
    void regvalidator(eosio::name validator);

    [[eosio::action]]
    void unbondval(
        eosio::name  validator,
        eosio::asset amount
    );

    [[eosio::action]]
    void auditqrng(
        eosio::name        validator,
        uint64_t           chip_id,
        uint64_t           epoch_id,
        uint16_t           quality_raw_bps,
        bool               hard_fault,
        eosio::checksum256 report_hash
    );

    [[eosio::action]]
    void slashequiv(
        eosio::name          challenger,
        uint64_t             table_id,
        uint64_t             hand_id,
        uint32_t             state_seq,
        uint64_t             offender_device_id,
        eosio::public_key    offender_pubkey,
        eosio::checksum256   prev_state_hash,
        std::vector<uint8_t> canonical_body_a,
        eosio::signature     sig_a,
        std::vector<uint8_t> canonical_body_b,
        eosio::signature     sig_b
    );

    [[eosio::action]]
    void slashfault(
        eosio::name          challenger,
        uint8_t              dispute_type,
        uint64_t             offender_device_id,
        uint64_t             target_id,
        uint64_t             hand_id,
        eosio::checksum256   evidence_hash,
        std::vector<uint8_t> proof_payload
    );

    [[eosio::action]]
    void resolvedisp(
        eosio::name        adjudicator,
        uint64_t           dispute_id,
        bool               uphold_slash,
        eosio::checksum256 resolution_hash
    );

    [[eosio::action]]
    void collectdebt(
        eosio::name caller,
        uint8_t     offender_kind,
        uint64_t    offender_id
    );

    [[eosio::action]]
    void prunedice(eosio::name caller, uint32_t max_rows);

    [[eosio::action]]
    void prunetickets(eosio::name caller, uint32_t max_rows);

    [[eosio::action]]
    void prunedecks(eosio::name caller, uint64_t table_id, uint32_t max_rows);

    [[eosio::action]]
    void prunelpwq(eosio::name caller, uint32_t max_rows);

    [[eosio::action]]
    void prunebooks(eosio::name caller, uint32_t max_rows);

    [[eosio::action]]
    void prunedispute(eosio::name caller, uint32_t max_rows);

    // --- 8. All 20 `v2.0.0-PARADICE` Self-Authorized Inline Event Actions (`require_auth(get_self())`) ---
    [[eosio::action]] void evtablecreat(sp8depoker::table_created_event payload);
    [[eosio::action]] void evplayerjoin(sp8depoker::player_joined_event payload);
    [[eosio::action]] void evhandstart(sp8depoker::hand_started_event payload);
    [[eosio::action]] void evholecommit(sp8depoker::hole_cards_committed_event payload);
    [[eosio::action]] void evaction(sp8depoker::action_taken_event payload);
    [[eosio::action]] void evstreetrev(sp8depoker::street_revealed_event payload);
    [[eosio::action]] void evshowdown(sp8depoker::showdown_event payload);
    [[eosio::action]] void evpotaward(sp8depoker::pot_awarded_event payload);
    [[eosio::action]] void evhandfinish(sp8depoker::hand_finished_event payload);
    [[eosio::action]] void evplayerleft(sp8depoker::player_left_event payload);
    [[eosio::action]] void evrebuy(sp8depoker::player_rebought_event payload);
    [[eosio::action]] void evdeckshuffl(deck_shuffled_event payload);
    [[eosio::action]] void evdecryptshr(decrypt_share_event payload);
    [[eosio::action]] void evdiceround(dice_round_event payload);
    [[eosio::action]] void evticketdraw(ticket_drawn_event payload);
    [[eosio::action]] void evlpreserved(lp_reserved_event payload);
    [[eosio::action]] void evbetmatched(bet_matched_event payload);
    [[eosio::action]] void evbetsettled(bet_settled_event payload);
    [[eosio::action]] void evslash(stake_slashed_event payload);
    [[eosio::action]] void evtvreveal(tv_hand_revealed_event payload);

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
    // --- Internal Event, Transfer, Debt, Kelly, CPMM & Slashing Helpers ---
    template <typename EventT>
    void emit_paradice_event(
        paradice_config&   cfg,
        uint64_t           table_id,
        uint64_t           table_event_seq,
        uint64_t           hand_id,
        uint32_t           hand_event_seq,
        eosio::name        act_name,
        const std::string& canonical_event_name,
        EventT             payload
    );

    void send_spx_transfer(
        const paradice_config& cfg,
        eosio::name            to,
        int64_t                amount_spx,
        const std::string&     memo
    );

    void send_spx_retire(
        const paradice_config& cfg,
        int64_t                amount_spx,
        const std::string&     memo
    );

    void credit_jackpot_tier(
        eosio::name tier_id,
        int64_t     slash_spx,
        int64_t     fee_spx
    );

    void distribute_excess_50_30_20(
        const paradice_config& cfg,
        int64_t                excess_spx,
        eosio::name            challenger,
        int64_t&               out_jackpot_spx,
        int64_t&               out_burn_spx,
        int64_t&               out_bounty_spx
    );

    int64_t auto_collect_fifo_slash_debt(
        const paradice_config& cfg,
        uint8_t                offender_kind,
        eosio::name            offender_account,
        uint64_t               offender_id,
        int64_t                available_spx
    );

    void slash_device_non_encumbering(
        paradice_config&                        cfg,
        uint64_t                                device_id,
        uint8_t                                 dispute_type,
        eosio::name                             challenger,
        uint64_t                                target_id,
        uint64_t                                hand_id,
        uint32_t                                state_seq,
        int64_t                                 required_slash_spx,
        int64_t&                                inout_v4_eval_hold_spx,
        int64_t                                 forfeited_pot_spx,
        const std::vector<winner_payout_entry>& victim_claims,
        uint64_t                                existing_dispute_id = 0ULL
    );

    void release_hand_tv_guardian_bonds(
        const paradice_config& cfg,
        deck_row&              deck
    );

    void release_ticket_bonds(
        const paradice_config& cfg,
        ticket_row&            ticket,
        bool                   release_chip_bond,
        bool                   release_guardian_bond
    );

    void reconcile_vault_chair_exit(
        chair_state& chair
    );

    void settle_uncontested_hand_pot(
        paradice_config&          cfg,
        const poker_table_row&    table,
        const deck_row&           deck,
        std::vector<chair_state>& next_chairs,
        uint64_t&                 inout_tseq,
        uint32_t&                 inout_hseq
    );

    void conclude_spin_on_fault(
        paradice_config&             cfg,
        poker_tables_table&          ptbls,
        poker_tables_table::const_iterator t_it,
        std::vector<chair_state>&    next_chairs,
        const std::vector<uint8_t>&  healthy_seats,
        uint64_t                     hand_id_for_ev,
        bool                         inc_hand_seq
    );

    void abort_challenged_hand_and_refund(
        paradice_config&             cfg,
        poker_tables_table&          ptbls,
        poker_tables_table::const_iterator t_it,
        decks_table&                 decks,
        decks_table::const_iterator        dk_it,
        uint8_t                      offender_seat,
        eosio::name                  challenger,
        uint8_t                      dispute_type
    );

    bool try_complete_hole_deal(
        poker_tables_table&                ptbls,
        poker_tables_table::const_iterator t_it,
        decks_table::const_iterator        dk_fresh
    );

    bool try_complete_board_reveal(
        paradice_config&             cfg,
        poker_tables_table&          ptbls,
        poker_tables_table::const_iterator t_it,
        decks_table&                 decks,
        decks_table::const_iterator        dk_fresh,
        const std::vector<uint8_t>&  candidate_board_slots,
        eosio::checksum256           qrng_nonce,
        eosio::checksum256           street_seed,
        uint64_t&                    out_tseq,
        uint32_t&                    out_hseq
    );

    void verify_gameplay_seat_auth_and_sig(
        eosio::name               player,
        uint64_t                  table_id,
        uint8_t                   seat_index,
        uint64_t                  chair_device_id,
        const eosio::public_key&  chair_pubkey,
        uint32_t                  action_bit,
        const eosio::checksum256& sig_digest,
        const eosio::signature&   device_sig,
        bool                      require_actor_auth
    );

    void consume_qrandom_utility_credits(
        const paradice_config& cfg,
        eosio::name            preferred_consumer,
        uint64_t               credits_amount,
        uint64_t               context_id
    );
};

struct paradice_hand_eval_result {
    uint16_t             score           = 0U;
    uint8_t              category        = 0U;
    const char*          category_name   = "HIGH_CARD";
    std::vector<uint8_t> best_five_cards = {};
};

uint16_t eval_short_deck_5cards(const std::array<uint8_t, 5>& cards5);

sp8depoker::eval::full_eval_7_result eval_short_deck_7cards_full(const std::array<uint8_t, 7>& cards7);

paradice_hand_eval_result eval_paradice_hand_for_game(
    uint8_t                     game_type,
    const std::vector<uint8_t>& hcards,
    const std::vector<uint8_t>& board5
);

} // namespace paradice
