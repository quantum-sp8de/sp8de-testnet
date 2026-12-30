// SPDX-License-Identifier: Apache-2.0
// Quantelope L1 System Contract (`eosio` / `quantelope_system.wasm`)
// Implements post-quantum Savanna consensus governance (`regproducer` 2-of-2 Hybrid,
// `approveprod`, `rmvproducer`, `regfinkey`, `regpqfinkey` with on-chain WASM32 FIPS-204
// `assert_mldsa65` PoP, `voteproducer`, `switchtosvnn`, `buyrambytes`, `delegatebw`,
// `activate`, `setwasmcfg`, `setpriv`).
// Pure integer arithmetic; zero floating-point operations.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include <eosio/asset.hpp>
#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/singleton.hpp>
#include <eosio/system.hpp>

namespace external {

struct qrandom_staker_div_view {
    eosio::name staker         = {};
    int64_t     staked_spax    = 0LL;
    uint64_t    div_debt_e12   = 0ULL;
    int64_t     unclaimed_qrc  = 0LL;
    uint64_t    spax_debt_e12  = 0ULL;
    int64_t     unclaimed_spax = 0LL;

    uint64_t primary_key() const noexcept { return staker.value; }

    EOSLIB_SERIALIZE(
        qrandom_staker_div_view,
        (staker)(staked_spax)(div_debt_e12)(unclaimed_qrc)(spax_debt_e12)(unclaimed_spax)
    )
};
using qrandom_stakerdivs_view_table = eosio::multi_index<"stakerdivs"_n, qrandom_staker_div_view>;

struct qrandom_bp_staker_pool_view {
    eosio::name bp_account            = {};
    int64_t     total_staked_spax     = 0LL;
    uint16_t    commission_bps        = 3000U;
    int64_t     unclaimed_bp_qrc      = 0LL;
    int64_t     unclaimed_bp_spax     = 0LL;
    uint64_t    acc_div_per_spax_e12  = 0ULL;
    uint64_t    acc_spax_div_e12      = 0ULL;
    uint32_t    blocks_in_epoch       = 0U;

    uint64_t primary_key() const noexcept { return bp_account.value; }

    EOSLIB_SERIALIZE(
        qrandom_bp_staker_pool_view,
        (bp_account)(total_staked_spax)(commission_bps)(unclaimed_bp_qrc)
        (unclaimed_bp_spax)(acc_div_per_spax_e12)(acc_spax_div_e12)(blocks_in_epoch)
    )
};
using qrandom_bpstakers_view_table = eosio::multi_index<"bpstakers"_n, qrandom_bp_staker_pool_view>;

struct rex_loan_view_row {
    uint64_t              loan_id         = 0ULL;
    eosio::name           payer           = {};
    eosio::name           receiver        = {};
    int64_t               cpu_weight_spax = 0LL;
    int64_t               net_weight_spax = 0LL;
    int64_t               fee_paid_spax   = 0LL;
    eosio::time_point_sec created_at      = {};
    eosio::time_point_sec expires_at      = {};

    uint64_t primary_key() const noexcept { return loan_id; }

    EOSLIB_SERIALIZE(
        rex_loan_view_row,
        (loan_id)(payer)(receiver)(cpu_weight_spax)(net_weight_spax)(fee_paid_spax)(created_at)(expires_at)
    )
};
using rex_loans_view_table = eosio::multi_index<"rexloans"_n, rex_loan_view_row>;

} // namespace external

namespace quantelope_system {

static constexpr eosio::symbol SPAX_SYMBOL             = eosio::symbol("SPAX", 4);
static constexpr eosio::symbol SPX_SYMBOL              = eosio::symbol("SPX", 4);
static constexpr int64_t       SPAX_MAX_SUPPLY_UNITS   = 88888888880000LL; // 8,888,888,888.0000 SPAX hard cap
static constexpr size_t        BLS_G1_AFFINE_BYTES     = 96U;
static constexpr size_t        BLS_G2_AFFINE_BYTES     = 192U;
static constexpr size_t        MLDSA65_PK_BYTES        = 1952U;
static constexpr size_t        MLDSA65_SIG_BYTES       = 3309U;
static constexpr size_t        MAX_FINALIZERS          = 7U;
static constexpr uint32_t      MAX_BUYRAMBYTES_PER_TX  = 1048576U;
static constexpr uint32_t      REFUND_DELAY_SEC        = 259200U; // 72 hours
static constexpr int64_t       RAM_PRICE_UNITS_PER_KIB = 100LL; // 0.0100 SPAX / KiB
static constexpr uint16_t      RAM_FEE_BP_POOL_BPS     = 8000U; // 80% -> qrandom.para ramfee_bp_pool; 20% -> eosio.rex ramfee_rex_pool

struct [[eosio::table("global")]] global_state {
    uint64_t    total_activated_stake = 0ULL;
    eosio::name core_symbol_contract  = "eosio.token"_n;
    eosio::symbol core_symbol         = SPAX_SYMBOL;
    uint32_t    max_ram_size_mb       = 65536U;
    bool        savanna_active        = false;
    uint64_t    policy_generation     = 0ULL;

    EOSLIB_SERIALIZE(global_state,
        (total_activated_stake)(core_symbol_contract)(core_symbol)(max_ram_size_mb)(savanna_active)(policy_generation))
};
using global_state_singleton = eosio::singleton<"global"_n, global_state>;

struct [[eosio::table("producers")]] producer_info {
    eosio::name          owner             = {};
    eosio::public_key    classical_key     = {};
    eosio::public_key    pq_block_key      = {};
    std::string          url               = {};
    uint16_t             location          = 0U;
    bool                 is_active         = false;
    bool                 has_finkey        = false;
    bool                 has_pq_finkey     = false;
    std::vector<uint8_t> finalizer_bls_96b = {};
    std::vector<uint8_t> pq_raw_pk_1952b   = {};
    uint64_t             total_votes       = 0ULL;
    bool                 approved          = false;

    uint64_t primary_key() const noexcept { return owner.value; }
    uint64_t by_votes() const noexcept { return ~total_votes; }

    EOSLIB_SERIALIZE_EXT(producer_info,
        (owner)(classical_key)(pq_block_key)(url)(location)(is_active)
        (has_finkey)(has_pq_finkey)(finalizer_bls_96b)(pq_raw_pk_1952b)(total_votes),
        (approved))
};
using producers_table = eosio::multi_index<"producers"_n, producer_info,
    eosio::indexed_by<"byvotes"_n, eosio::const_mem_fun<producer_info, uint64_t, &producer_info::by_votes>>
>;

struct [[eosio::table("voters")]] voter_info {
    eosio::name              owner     = {};
    eosio::name              proxy     = {};
    std::vector<eosio::name> producers = {};
    int64_t                  staked    = 0LL;

    uint64_t primary_key() const noexcept { return owner.value; }

    EOSLIB_SERIALIZE(voter_info, (owner)(proxy)(producers)(staked))
};
using voters_table = eosio::multi_index<"voters"_n, voter_info>;

struct [[eosio::table("delband")]] delegated_bandwidth {
    eosio::name  from       = {};
    eosio::name  to         = {};
    eosio::asset net_weight = eosio::asset(0LL, SPAX_SYMBOL);
    eosio::asset cpu_weight = eosio::asset(0LL, SPAX_SYMBOL);

    uint64_t primary_key() const noexcept { return to.value; }

    EOSLIB_SERIALIZE(delegated_bandwidth, (from)(to)(net_weight)(cpu_weight))
};
using del_bandwidth_table = eosio::multi_index<"delband"_n, delegated_bandwidth>;

struct [[eosio::table("valgate")]] validator_gate_config {
    bool    enforce_validator_bond     = false;
    int64_t min_validator_spax_units   = 1000000000LL; // 100,000.0000 SPAX
    bool    enforce_operator_group_cap = false;
    uint8_t max_validators_per_group   = 1U;

    EOSLIB_SERIALIZE(
        validator_gate_config,
        (enforce_validator_bond)(min_validator_spax_units)
        (enforce_operator_group_cap)(max_validators_per_group)
    )
};
using valgate_singleton = eosio::singleton<"valgate"_n, validator_gate_config>;

struct [[eosio::table("prodmeta")]] producer_meta_row {
    eosio::name owner             = {};
    eosio::name operator_group_id = {};
    bool        slashed           = false;
    uint32_t    slash_count       = 0U;

    uint64_t primary_key() const noexcept { return owner.value; }

    EOSLIB_SERIALIZE(producer_meta_row, (owner)(operator_group_id)(slashed)(slash_count))
};
using prodmeta_table = eosio::multi_index<"prodmeta"_n, producer_meta_row>;

struct [[eosio::table("refunds")]] refund_request {
    eosio::name           owner        = {};
    eosio::time_point_sec request_time = {};
    eosio::asset          net_amount   = eosio::asset(0LL, SPAX_SYMBOL);
    eosio::asset          cpu_amount   = eosio::asset(0LL, SPAX_SYMBOL);

    uint64_t primary_key() const noexcept { return owner.value; }

    EOSLIB_SERIALIZE(refund_request, (owner)(request_time)(net_amount)(cpu_amount))
};
using refunds_table = eosio::multi_index<"refunds"_n, refund_request>;

struct [[eosio::table("finpolhash")]] finpol_hash_row {
    uint64_t             id           = 0ULL;
    std::vector<uint8_t> digest_bytes = {};

    uint64_t primary_key() const noexcept { return id; }

    EOSLIB_SERIALIZE(finpol_hash_row, (id)(digest_bytes))
};
using finpol_hash_table = eosio::multi_index<"finpolhash"_n, finpol_hash_row>;

struct [[eosio::table("prodschhash")]] prodsch_hash_row {
    uint64_t             id           = 0ULL;
    std::vector<uint8_t> digest_bytes = {};

    uint64_t primary_key() const noexcept { return id; }

    EOSLIB_SERIALIZE(prodsch_hash_row, (id)(digest_bytes))
};
using prodsch_hash_table = eosio::multi_index<"prodschhash"_n, prodsch_hash_row>;

struct [[eosio::table("inbnddel")]] inbound_delegation_row {
    eosio::name receiver   = {};
    int64_t     net_weight = 0LL;
    int64_t     cpu_weight = 0LL;

    uint64_t primary_key() const noexcept { return receiver.value; }

    EOSLIB_SERIALIZE(inbound_delegation_row, (receiver)(net_weight)(cpu_weight))
};
using inbound_del_table = eosio::multi_index<"inbnddel"_n, inbound_delegation_row>;

// Scoped by `receiver.value`, keyed by `delegator.value`: tracks exact per-(delegator, receiver)
// non-transfer inbound delegation already accounted in `inbnddel[receiver]` so `syncinbnd` is
// strictly additive + idempotent even when new post-Wave-2 delegations precede legacy backfill.
struct [[eosio::table("inbndsrc")]] inbound_source_row {
    eosio::name delegator  = {};
    int64_t     net_weight = 0LL;
    int64_t     cpu_weight = 0LL;

    uint64_t primary_key() const noexcept { return delegator.value; }

    EOSLIB_SERIALIZE(inbound_source_row, (delegator)(net_weight)(cpu_weight))
};
using inbound_src_table = eosio::multi_index<"inbndsrc"_n, inbound_source_row>;

struct [[eosio::table("unlimsnap")]] unlimited_snapshot_row {
    eosio::name account              = {};
    int64_t     untracked_net_weight = 0LL;
    int64_t     untracked_cpu_weight = 0LL;

    uint64_t primary_key() const noexcept { return account.value; }

    EOSLIB_SERIALIZE(unlimited_snapshot_row, (account)(untracked_net_weight)(untracked_cpu_weight))
};
using unlim_snap_table = eosio::multi_index<"unlimsnap"_n, unlimited_snapshot_row>;

class [[eosio::contract("quantelope_system")]] quantelope_system_contract : public eosio::contract {
public:
    using contract::contract;

    [[eosio::action]]
    void activate(eosio::checksum256 feature_digest);

    [[eosio::action]]
    void setwasmcfg(uint32_t max_linear_memory_init);

    [[eosio::action]]
    void setpriv(eosio::name account, uint8_t is_priv);

    [[eosio::action]]
    void init(uint32_t version, eosio::symbol core);

    [[eosio::action]]
    void buyrambytes(eosio::name payer, eosio::name receiver, uint32_t bytes);

    [[eosio::action]]
    void buyram(eosio::name payer, eosio::name receiver, eosio::asset quant);

    [[eosio::action]]
    void migratesym(std::vector<eosio::name> delband_scopes);

    [[eosio::action]]
    void delegatebw(
        eosio::name  from,
        eosio::name  receiver,
        eosio::asset stake_net_quantity,
        eosio::asset stake_cpu_quantity,
        bool         transfer
    );

    [[eosio::action]]
    void undelegatebw(
        eosio::name  from,
        eosio::name  receiver,
        eosio::asset unstake_net_quantity,
        eosio::asset unstake_cpu_quantity
    );

    [[eosio::action]]
    void refund(eosio::name owner);

    [[eosio::action]]
    void regproducer(
        eosio::name       producer,
        eosio::public_key classical_key,
        eosio::public_key pq_block_key,
        std::string       url,
        uint16_t          location
    );

    [[eosio::action]]
    void approveprod(eosio::name producer, bool approved);

    [[eosio::action]]
    void rmvproducer(eosio::name producer);

    [[eosio::action]]
    void regfinkey(
        eosio::name          producer,
        std::vector<uint8_t> finalizer_bls_96b,
        std::vector<uint8_t> bls_pop_sig
    );

    [[eosio::action]]
    void regpqfinkey(
        eosio::name          producer,
        std::vector<uint8_t> finalizer_bls_96b,
        std::vector<uint8_t> pq_raw_pk_1952b,
        std::vector<uint8_t> pq_pop_sig_3309b
    );

    [[eosio::action]]
    void regpqfinkey2(
        eosio::name          producer,
        std::vector<uint8_t> finalizer_bls_96b,
        std::vector<uint8_t> bls_pop_192b,
        std::vector<uint8_t> pq_raw_pk_1952b,
        std::vector<uint8_t> pq_pop_sig_3309b
    );

    [[eosio::action]]
    void voteproducer(
        eosio::name              voter,
        eosio::name              proxy,
        std::vector<eosio::name> producers
    );

    [[eosio::action]]
    void switchtosvnn();

    [[eosio::action]]
    void setvalgate(
        bool    enforce_validator_bond,
        int64_t min_validator_spax_units,
        bool    enforce_operator_group_cap,
        uint8_t max_validators_per_group
    );

    [[eosio::action]]
    void setprodgroup(
        eosio::name caller,
        eosio::name producer,
        eosio::name operator_group_id
    );

    [[eosio::action]]
    void slashprod(
        eosio::name producer,
        bool        slashed
    );

    [[eosio::action]]
    void rexrentres(
        eosio::name receiver,
        int64_t     net_weight_delta,
        int64_t     cpu_weight_delta
    );

    [[eosio::action]]
    void setunlimited(
        eosio::name account,
        bool        unlimited
    );

    [[eosio::action]]
    void setacctwgt(
        eosio::name account,
        int64_t     net_weight,
        int64_t     cpu_weight
    );

    [[eosio::action]]
    void syncinbnd(
        eosio::name              receiver,
        std::vector<eosio::name> delegators
    );

    [[eosio::action]]
    void syncbpvotes(eosio::name caller);

    [[eosio::action]]
    void noop(eosio::name actor);

private:
    void regpqfinkey_apply(
        eosio::name          producer,
        std::vector<uint8_t> finalizer_bls_96b,
        std::vector<uint8_t> pq_raw_pk_1952b,
        std::vector<uint8_t> pq_pop_sig_3309b
    );
    std::vector<producer_info> collect_scheduled_candidates(bool require_pq_finalizers) const;
    void push_schedules_internal(eosio::name ram_payer, bool require_pq_finalizers);
};

} // namespace quantelope_system
