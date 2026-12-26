// SPDX-License-Identifier: Apache-2.0
// SP8DE Dual-Track On-Chain Stake-Weighted Governance Contract (`spade.gov` / `spadegov.wasm`).
// Enforces:
//   1. Time-locked `4,SPX` governance staking (`govstakes`) + cross-contract recognition of
//      non-quarantined `qrandom.para::generators` locked hardware `SPX` bonds.
//   2. Anti-spam proposal stake floor (`50,000.0000 SPX` default) across 4 governance tracks
//      (`STANDARD_PARAM`, `TREASURY_GRANT`, `VENDOR_CA`, `CONSTITUTIONAL`).
//   3. Zero-vote-hopping unstake & proxy-delegation locks (`locked_until_sec >= voting_ends_at`
//      and `>= 72h` unbonding cooldown).
//   4. Exact `__uint128_t` integer quorum & supermajority evaluation (`5% / 60%` standard,
//      `10% / 66.67%` constitutional) + mandatory `>= 48h` execution timelock for `eosio.msig`.
//   5. Zero floating-point operations (`SEC-08` WASM determinism).

#pragma once

#include <algorithm>
#include <array>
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

namespace spadegov {

static constexpr eosio::symbol SPX_SYMBOL                   = eosio::symbol("SPX", 4);
static constexpr eosio::symbol SPAX_SYMBOL                  = eosio::symbol("SPAX", 4);
static constexpr eosio::symbol QRC_SYMBOL                   = eosio::symbol("QRC", 4);
static constexpr int64_t       MIN_GOV_STAKE_DEPOSIT_UNITS  = 10000LL;      // >= 1.0000 SPX
static constexpr int64_t       DEFAULT_MIN_PROPOSER_UNITS   = 500000000LL;  // 50,000.0000 SPX
static constexpr uint32_t      DEFAULT_VOTING_PERIOD_SEC    = 604800U;      // 7 days
static constexpr uint32_t      MIN_VOTING_PERIOD_SEC        = 86400U;       // 24 hours
static constexpr uint32_t      MAX_VOTING_PERIOD_SEC        = 2592000U;     // 30 days
static constexpr uint32_t      DEFAULT_UNSTAKE_COOLDOWN_SEC = 259200U;      // 72 hours
static constexpr uint32_t      MIN_ADMIN_TIMELOCK_SEC       = 172800U;      // 48 hours
static constexpr uint32_t      PROPOSAL_RETENTION_SEC       = 2592000U;     // 30 days post-close before prune
static constexpr uint16_t      BPS_DENOM                    = 10000U;

static constexpr uint16_t      STANDARD_QUORUM_BPS          = 500U;         // 5% quorum
static constexpr uint16_t      STANDARD_PASS_BPS            = 6000U;        // 60% YES/(YES+NO)
static constexpr uint16_t      CONSTITUTIONAL_QUORUM_BPS    = 1000U;        // 10% quorum
static constexpr uint16_t      CONSTITUTIONAL_PASS_BPS      = 6667U;        // 66.67% (2/3) YES/(YES+NO)

enum class proposal_category : uint8_t {
    STANDARD_PARAM = 0U,
    TREASURY_GRANT = 1U,
    VENDOR_CA      = 2U,
    CONSTITUTIONAL = 3U
};

enum class proposal_status : uint8_t {
    ACTIVE          = 0U,
    QUEUED_TIMELOCK = 1U,
    EXECUTED        = 2U,
    DEFEATED        = 3U,
    CANCELLED       = 4U
};

enum class vote_choice : uint8_t {
    NONE    = 0U,
    YES     = 1U,
    NO      = 2U,
    ABSTAIN = 3U
};

// Cross-contract read-only view onto `qrandom.para::generators`
namespace external {

struct qrandom_generator_view {
    eosio::name        owner              = {};
    uint64_t           chip_id            = 0ULL;
    eosio::public_key  device_pubkey      = {};
    uint32_t           device_serial      = 0U;
    int64_t            staked_spx_units   = 0LL;
    uint64_t           last_seq_num       = 0ULL;
    uint64_t           accepted_in_epoch  = 0ULL;
    uint64_t           lifetime_accepted  = 0ULL;
    uint16_t           quality_raw_bps    = 10000U;
    uint16_t           quality_eff_bps    = 10000U;
    uint8_t            recovery_streak    = 0U;
    bool               quarantined        = false;
    uint64_t           last_quality_epoch = 0ULL;
    eosio::checksum256 last_report_hash   = {};
    eosio::asset       unclaimed_rewards  = {};

    uint64_t primary_key() const { return owner.value; }

    EOSLIB_SERIALIZE(
        qrandom_generator_view,
        (owner)(chip_id)(device_pubkey)(device_serial)(staked_spx_units)(last_seq_num)
        (accepted_in_epoch)(lifetime_accepted)(quality_raw_bps)(quality_eff_bps)
        (recovery_streak)(quarantined)(last_quality_epoch)(last_report_hash)(unclaimed_rewards)
    )
};

using qrandom_generators_table = eosio::multi_index<"generators"_n, qrandom_generator_view>;

struct qrandom_genmeta_view {
    eosio::name           owner                   = {};
    eosio::name           operator_group_id       = {};
    uint8_t               tier                    = 0U;
    uint8_t               recent_miss_count       = 0U;
    eosio::time_point_sec last_miss_at            = {};
    eosio::time_point_sec probation_since         = {};
    uint32_t              probation_clean_frames  = 0U;
    uint8_t               probation_ticket_cycles = 0U;
    uint32_t              total_faults            = 0U;
    uint32_t              total_recoveries        = 0U;
    uint64_t              last_ticket_seq         = 0ULL;
    eosio::asset          earned_qrc_tickets      = {};

    uint64_t primary_key() const { return owner.value; }

    EOSLIB_SERIALIZE(
        qrandom_genmeta_view,
        (owner)(operator_group_id)(tier)(recent_miss_count)(last_miss_at)
        (probation_since)(probation_clean_frames)(probation_ticket_cycles)
        (total_faults)(total_recoveries)(last_ticket_seq)(earned_qrc_tickets)
    )
};
using qrandom_genmeta_table = eosio::multi_index<"genmeta"_n, qrandom_genmeta_view>;

} // namespace external

struct [[eosio::table("config")]] gov_config {
    eosio::name        admin_account            = "spade.admin"_n;
    eosio::name        spx_token_contract       = "eosio.token"_n;
    eosio::name        qrandom_contract         = "qrandom.para"_n;
    eosio::checksum256 chain_id                 = {};
    int64_t            min_proposer_stake_units = DEFAULT_MIN_PROPOSER_UNITS;
    uint32_t           default_voting_sec       = DEFAULT_VOTING_PERIOD_SEC;
    uint32_t           unstake_cooldown_sec     = DEFAULT_UNSTAKE_COOLDOWN_SEC;
    uint32_t           exec_timelock_sec        = MIN_ADMIN_TIMELOCK_SEC;
    int64_t            total_gov_staked_units   = 0LL;
    int64_t            generator_bond_pool_hint = 0LL;
    uint64_t           next_proposal_id         = 1ULL;
    uint64_t           next_ballot_id           = 1ULL;
    bool               paused                   = false;

    EOSLIB_SERIALIZE(
        gov_config,
        (admin_account)(spx_token_contract)(qrandom_contract)(chain_id)
        (min_proposer_stake_units)(default_voting_sec)(unstake_cooldown_sec)(exec_timelock_sec)
        (total_gov_staked_units)(generator_bond_pool_hint)(next_proposal_id)(next_ballot_id)(paused)
    )
};
using gov_config_singleton = eosio::singleton<"config"_n, gov_config>;

struct [[eosio::table("pendingcfg")]] gov_pending_cfg {
    bool                  active                   = false;
    eosio::name           admin_account            = {};
    int64_t               min_proposer_stake_units = DEFAULT_MIN_PROPOSER_UNITS;
    uint32_t              default_voting_sec       = DEFAULT_VOTING_PERIOD_SEC;
    uint32_t              unstake_cooldown_sec     = DEFAULT_UNSTAKE_COOLDOWN_SEC;
    uint32_t              exec_timelock_sec        = MIN_ADMIN_TIMELOCK_SEC;
    int64_t               generator_bond_pool_hint = 0LL;
    eosio::time_point_sec unlock_at                = {};

    EOSLIB_SERIALIZE(
        gov_pending_cfg,
        (active)(admin_account)(min_proposer_stake_units)(default_voting_sec)
        (unstake_cooldown_sec)(exec_timelock_sec)(generator_bond_pool_hint)(unlock_at)
    )
};
using gov_pending_cfg_singleton = eosio::singleton<"pendingcfg"_n, gov_pending_cfg>;

struct [[eosio::table("govstakes")]] gov_stake_row {
    eosio::name           voter               = {};
    int64_t               staked_spx_units    = 0LL;
    int64_t               unbonding_spx_units = 0LL;
    eosio::time_point_sec unbond_available_at = {};
    uint32_t              locked_until_sec    = 0U;
    eosio::name           delegate_proxy      = {};
    eosio::time_point_sec last_staked_at      = {};

    uint64_t primary_key() const { return voter.value; }
    uint64_t by_proxy() const { return delegate_proxy.value; }

    EOSLIB_SERIALIZE(
        gov_stake_row,
        (voter)(staked_spx_units)(unbonding_spx_units)(unbond_available_at)(locked_until_sec)(delegate_proxy)(last_staked_at)
    )
};
using gov_stakes_table = eosio::multi_index<
    "govstakes"_n,
    gov_stake_row,
    eosio::indexed_by<"byproxy"_n, eosio::const_mem_fun<gov_stake_row, uint64_t, &gov_stake_row::by_proxy>>
>;

struct [[eosio::table("govproxies")]] gov_proxy_row {
    eosio::name proxy               = {};
    bool        active              = false;
    int64_t     delegated_spx_units = 0LL;
    uint32_t    locked_until_sec    = 0U;

    uint64_t primary_key() const { return proxy.value; }

    EOSLIB_SERIALIZE(gov_proxy_row, (proxy)(active)(delegated_spx_units)(locked_until_sec))
};
using gov_proxies_table = eosio::multi_index<"govproxies"_n, gov_proxy_row>;

struct [[eosio::table("proposals")]] proposal_row {
    uint64_t              proposal_id              = 0ULL;
    eosio::name           proposer                 = {};
    uint8_t               category                 = 0U;
    std::string           title                    = "";
    eosio::checksum256    content_hash             = {};
    eosio::checksum256    target_action_hash       = {};
    int64_t               yes_weight_units         = 0LL;
    int64_t               no_weight_units          = 0LL;
    int64_t               abstain_weight_units     = 0LL;
    int64_t               snapshot_eligible_units  = 0LL;
    uint16_t              quorum_bps               = STANDARD_QUORUM_BPS;
    uint16_t              pass_bps                 = STANDARD_PASS_BPS;
    eosio::time_point_sec created_at               = {};
    eosio::time_point_sec voting_ends_at           = {};
    eosio::time_point_sec timelock_unlock_at       = {};
    eosio::checksum256    executed_msig_tx         = {};
    uint8_t               status                   = 0U;

    uint64_t primary_key() const { return proposal_id; }
    uint64_t by_status() const { return static_cast<uint64_t>(status); }
    uint64_t by_proposer() const { return proposer.value; }

    EOSLIB_SERIALIZE(
        proposal_row,
        (proposal_id)(proposer)(category)(title)(content_hash)(target_action_hash)
        (yes_weight_units)(no_weight_units)(abstain_weight_units)(snapshot_eligible_units)
        (quorum_bps)(pass_bps)(created_at)(voting_ends_at)(timelock_unlock_at)
        (executed_msig_tx)(status)
    )
};
using proposals_table = eosio::multi_index<
    "proposals"_n,
    proposal_row,
    eosio::indexed_by<"bystatus"_n,   eosio::const_mem_fun<proposal_row, uint64_t, &proposal_row::by_status>>,
    eosio::indexed_by<"byproposer"_n, eosio::const_mem_fun<proposal_row, uint64_t, &proposal_row::by_proposer>>
>;

struct [[eosio::table("ballots")]] ballot_row {
    uint64_t              ballot_id    = 0ULL;
    uint64_t              proposal_id  = 0ULL;
    eosio::name           voter        = {};
    uint8_t               choice       = 0U;
    int64_t               weight_units = 0LL;
    eosio::time_point_sec cast_at      = {};

    uint64_t primary_key() const { return ballot_id; }
    uint128_t by_prop_voter() const {
        return (static_cast<uint128_t>(proposal_id) << 64U) | static_cast<uint128_t>(voter.value);
    }

    EOSLIB_SERIALIZE(ballot_row, (ballot_id)(proposal_id)(voter)(choice)(weight_units)(cast_at))
};
using ballots_table = eosio::multi_index<
    "ballots"_n,
    ballot_row,
    eosio::indexed_by<"bypropvoter"_n, eosio::const_mem_fun<ballot_row, uint128_t, &ballot_row::by_prop_voter>>
>;

struct [[eosio::table("symcfg2")]] sym_cfg2_row {
    bool          migrated_to_spax   = false;
    bool          two_house_enabled  = false;
    eosio::symbol active_core_symbol = SPX_SYMBOL;

    EOSLIB_SERIALIZE(sym_cfg2_row, (migrated_to_spax)(two_house_enabled)(active_core_symbol))
};
using symcfg2_singleton = eosio::singleton<"symcfg2"_n, sym_cfg2_row>;

// House 2: Hardware Operator Group Voice (`ophousev` scoped by `proposal_id`, `ophtally` keyed by `proposal_id`)
struct [[eosio::table("ophousev")]] op_house_vote_row {
    eosio::name operator_group_id = {};
    eosio::name signer_account    = {};
    uint8_t     choice            = 0U;

    uint64_t primary_key() const { return operator_group_id.value; }

    EOSLIB_SERIALIZE(op_house_vote_row, (operator_group_id)(signer_account)(choice))
};
using op_house_votes_table = eosio::multi_index<"ophousev"_n, op_house_vote_row>;

struct [[eosio::table("ophtally")]] op_house_tally_row {
    uint64_t proposal_id    = 0ULL;
    uint32_t yes_groups     = 0U;
    uint32_t no_groups      = 0U;
    uint32_t abstain_groups = 0U;

    uint64_t primary_key() const { return proposal_id; }

    EOSLIB_SERIALIZE(op_house_tally_row, (proposal_id)(yes_groups)(no_groups)(abstain_groups))
};
using op_house_tally_table = eosio::multi_index<"ophtally"_n, op_house_tally_row>;

struct gov_proposal_event {
    uint64_t           proposal_id        = 0ULL;
    eosio::name        proposer           = {};
    uint8_t            category           = 0U;
    uint16_t           quorum_bps         = 0U;
    uint16_t           pass_bps           = 0U;
    eosio::checksum256 target_action_hash = {};

    EOSLIB_SERIALIZE(
        gov_proposal_event,
        (proposal_id)(proposer)(category)(quorum_bps)(pass_bps)(target_action_hash)
    )
};

struct gov_vote_event {
    uint64_t    proposal_id  = 0ULL;
    eosio::name voter        = {};
    uint8_t     choice       = 0U;
    int64_t     weight_units = 0LL;

    EOSLIB_SERIALIZE(gov_vote_event, (proposal_id)(voter)(choice)(weight_units))
};

struct gov_finalize_event {
    uint64_t proposal_id          = 0ULL;
    uint8_t  status               = 0U;
    int64_t  yes_weight_units     = 0LL;
    int64_t  no_weight_units      = 0LL;
    int64_t  abstain_weight_units = 0LL;

    EOSLIB_SERIALIZE(
        gov_finalize_event,
        (proposal_id)(status)(yes_weight_units)(no_weight_units)(abstain_weight_units)
    )
};

class [[eosio::contract("spadegov")]] spadegov_contract : public eosio::contract {
public:
    using eosio::contract::contract;

    [[eosio::on_notify("*::transfer")]]
    void on_spx_transfer(
        eosio::name  from,
        eosio::name  to,
        eosio::asset quantity,
        std::string  memo
    );

    [[eosio::action]]
    void init(
        eosio::name        admin_account,
        eosio::name        spx_token_contract,
        eosio::name        qrandom_contract,
        eosio::checksum256 chain_id
    );

    [[eosio::action]]
    void setpause(eosio::name admin, bool paused);

    [[eosio::action]]
    void queuecfg(
        eosio::name admin,
        eosio::name new_admin_account,
        int64_t     min_proposer_stake_units,
        uint32_t    default_voting_sec,
        uint32_t    unstake_cooldown_sec,
        uint32_t    exec_timelock_sec,
        int64_t     generator_bond_pool_hint,
        uint32_t    timelock_sec
    );

    [[eosio::action]]
    void execcfg(eosio::name admin);

    [[eosio::action]]
    void cancelcfg(eosio::name admin);

    [[eosio::action]]
    void regproxy(eosio::name proxy, bool active);

    [[eosio::action]]
    void setproxy(eosio::name voter, eosio::name proxy);

    [[eosio::action]]
    void requnstake(eosio::name voter, eosio::asset amount);

    [[eosio::action]]
    void claimunstake(eosio::name voter);

    [[eosio::action]]
    void propose(
        eosio::name        proposer,
        uint8_t            category,
        std::string        title,
        eosio::checksum256 content_hash,
        eosio::checksum256 target_action_hash,
        uint32_t           voting_period_sec
    );

    [[eosio::action]]
    void castvote(
        eosio::name voter,
        uint64_t    proposal_id,
        uint8_t     choice
    );

    [[eosio::action]]
    void cancelprop(eosio::name actor, uint64_t proposal_id);

    [[eosio::action]]
    void finalizeprop(eosio::name caller, uint64_t proposal_id);

    [[eosio::action]]
    void markexecuted(
        eosio::name        executor,
        uint64_t           proposal_id,
        eosio::checksum256 msig_tx_hash
    );

    [[eosio::action]]
    void pruneprops(eosio::name caller, uint32_t max_rows);

    [[eosio::action]]
    void evgovprop(gov_proposal_event payload);

    [[eosio::action]]
    void evgovvote(gov_vote_event payload);

    [[eosio::action]]
    void evgovfinal(gov_finalize_event payload);

    [[eosio::action]]
    void migratesym(eosio::name caller);

    [[eosio::action]]
    void settwohouse(eosio::name caller, bool enabled);

    [[eosio::action]]
    void castopvote(eosio::name operator_account, uint64_t proposal_id, uint8_t choice);

private:
    int64_t read_locked_generator_bond_units(
        const gov_config& cfg,
        eosio::name       account
    ) const;

    int64_t compute_live_generator_bond_pool_units(
        const gov_config& cfg
    ) const;

    int64_t compute_total_eligible_units(
        const gov_config& cfg
    ) const;

    int64_t compute_effective_voter_weight_units(
        const gov_config& cfg,
        eosio::name       voter,
        uint32_t          proposal_created_sec,
        uint32_t          proposal_end_sec,
        bool              lock_proxy_if_used
    );
};

} // namespace spadegov
