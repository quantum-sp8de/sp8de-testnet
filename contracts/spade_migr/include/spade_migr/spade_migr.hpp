#pragma once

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

namespace spade_migr {

static constexpr eosio::symbol SPAX_SYMBOL = eosio::symbol("SPAX", 4);
static constexpr eosio::symbol SPX_SYMBOL  = eosio::symbol("SPX", 4);
static constexpr int64_t MAX_SPX_ATOMIC_UNITS  = 88888888880000LL; // 8,888,888,888.0000 SPAX
static constexpr int64_t MAX_SPAX_ATOMIC_UNITS = MAX_SPX_ATOMIC_UNITS;
static constexpr size_t  MAX_MERKLE_PROOF_DEPTH = 32;

namespace eosio_token {
struct [[eosio::table]] account {
    eosio::asset balance;
    uint64_t primary_key() const { return balance.symbol.code().raw(); }
};

struct [[eosio::table]] currency_stats {
    eosio::asset supply;
    eosio::asset max_supply;
    eosio::name  issuer;
    uint64_t primary_key() const { return supply.symbol.code().raw(); }
};

using accounts = eosio::multi_index<"accounts"_n, account>;
using stats    = eosio::multi_index<"stat"_n, currency_stats>;
} // namespace eosio_token

class [[eosio::contract("spade_migr")]] spade_migr_contract : public eosio::contract {
public:
    using eosio::contract::contract;

    struct [[eosio::table("config")]] migration_config {
        eosio::name        admin_account       = "spade.admin"_n;
        eosio::name        token_contract      = "eosio.token"_n;
        eosio::checksum256 chain_id            = {};
        uint64_t           eth_snapshot_block  = 0;
        eosio::checksum160 spx_erc20_contract  = {};
        eosio::checksum256 merkle_root         = {};
        eosio::asset       merkle_total_supply = eosio::asset(0, SPAX_SYMBOL);
        eosio::asset       claimed_supply      = eosio::asset(0, SPAX_SYMBOL);
        uint64_t           total_leaf_count    = 0;
        uint64_t           claimed_count       = 0;
        bool               root_locked         = false;
        bool               require_burn_signal = false;
        bool               paused              = false;

        EOSLIB_SERIALIZE(
            migration_config,
            (admin_account)(token_contract)(chain_id)(eth_snapshot_block)(spx_erc20_contract)
            (merkle_root)(merkle_total_supply)(claimed_supply)(total_leaf_count)(claimed_count)
            (root_locked)(require_burn_signal)(paused)
        )
    };

    struct [[eosio::table("claims")]] claim_record {
        uint64_t              id               = 0;
        eosio::checksum160    eth_holder       = {};
        eosio::name           eos_account      = {};
        eosio::asset          amount           = {};
        eosio::time_point_sec claimed_at       = {};
        eosio::checksum256    trx_context_hash = {};

        uint64_t primary_key() const { return id; }

        eosio::checksum256 by_eth_holder() const {
            std::array<uint8_t, 32> key_bytes = {0};
            auto raw = eth_holder.extract_as_byte_array();
            std::memcpy(key_bytes.data(), raw.data(), 20);
            return eosio::checksum256(key_bytes);
        }

        EOSLIB_SERIALIZE(
            claim_record,
            (id)(eth_holder)(eos_account)(amount)(claimed_at)(trx_context_hash)
        )
    };

    struct [[eosio::table("spxdeposits")]] spx_deposit_row {
        eosio::name owner             = {};
        int64_t     pending_spx_units = 0LL;

        uint64_t primary_key() const { return owner.value; }

        EOSLIB_SERIALIZE(spx_deposit_row, (owner)(pending_spx_units))
    };

    struct [[eosio::table("migrdepmeta")]] migr_deposit_meta_row {
        int64_t total_pending_spx = 0LL;

        EOSLIB_SERIALIZE(migr_deposit_meta_row, (total_pending_spx))
    };

    struct [[eosio::table("burnoracles")]] burn_oracle_config {
        uint8_t                  threshold = 3U;
        std::vector<eosio::name> oracles   = {};

        EOSLIB_SERIALIZE(burn_oracle_config, (threshold)(oracles))
    };

    struct [[eosio::table("burnvotes")]] burn_attest_row {
        uint64_t                 id               = 0ULL;
        eosio::checksum256       receipt_hash     = {};
        eosio::checksum256       eth_tx_hash      = {};
        uint32_t                 log_index        = 0U;
        uint64_t                 eth_block_num    = 0ULL;
        eosio::checksum160       eth_holder       = {};
        int64_t                  burned_spx_units = 0LL;
        std::vector<eosio::name> attestors        = {};
        bool                     finalized        = false;

        uint64_t primary_key() const { return id; }
        eosio::checksum256 by_receipt() const { return receipt_hash; }

        EOSLIB_SERIALIZE(
            burn_attest_row,
            (id)(receipt_hash)(eth_tx_hash)(log_index)(eth_block_num)
            (eth_holder)(burned_spx_units)(attestors)(finalized)
        )
    };

    struct [[eosio::table("holderburns")]] holder_burn_row {
        uint64_t           id                       = 0ULL;
        eosio::checksum160 eth_holder               = {};
        int64_t            attested_burned_units    = 0LL;
        int64_t            cumulative_claimed_units = 0LL;
        uint64_t           next_nonce               = 0ULL;

        uint64_t primary_key() const { return id; }
        eosio::checksum256 by_eth_holder() const {
            std::array<uint8_t, 32> key_bytes = {0};
            auto raw = eth_holder.extract_as_byte_array();
            std::memcpy(key_bytes.data(), raw.data(), 20);
            return eosio::checksum256(key_bytes);
        }

        EOSLIB_SERIALIZE(
            holder_burn_row,
            (id)(eth_holder)(attested_burned_units)(cumulative_claimed_units)(next_nonce)
        )
    };

    using config_singleton = eosio::singleton<"config"_n, migration_config>;
    using claims_table = eosio::multi_index<
        "claims"_n,
        claim_record,
        eosio::indexed_by<
            "byholder"_n,
            eosio::const_mem_fun<claim_record, eosio::checksum256, &claim_record::by_eth_holder>
        >
    >;
    using spxdeposits_table     = eosio::multi_index<"spxdeposits"_n, spx_deposit_row>;
    using migrdepmeta_singleton = eosio::singleton<"migrdepmeta"_n, migr_deposit_meta_row>;
    using burnoracles_singleton = eosio::singleton<"burnoracles"_n, burn_oracle_config>;
    using burnvotes_table       = eosio::multi_index<
        "burnvotes"_n,
        burn_attest_row,
        eosio::indexed_by<
            "byreceipt"_n,
            eosio::const_mem_fun<burn_attest_row, eosio::checksum256, &burn_attest_row::by_receipt>
        >
    >;
    using holderburns_table     = eosio::multi_index<
        "holderburns"_n,
        holder_burn_row,
        eosio::indexed_by<
            "byholder"_n,
            eosio::const_mem_fun<holder_burn_row, eosio::checksum256, &holder_burn_row::by_eth_holder>
        >
    >;

    [[eosio::on_notify("*::transfer")]]
    void on_transfer(
        eosio::name  from,
        eosio::name  to,
        eosio::asset quantity,
        std::string  memo
    );

    [[eosio::action]]
    void init(
        uint64_t           eth_snapshot_block,
        eosio::checksum160 spx_erc20_contract,
        eosio::checksum256 merkle_root,
        eosio::asset       merkle_total_supply,
        uint64_t           total_leaf_count,
        eosio::checksum256 chain_id,
        bool               lock_root
    );

    [[eosio::action]]
    void initroot(
        uint64_t           eth_snapshot_block,
        eosio::checksum160 spx_erc20_contract,
        eosio::checksum256 merkle_root,
        eosio::asset       merkle_total_supply,
        uint64_t           total_leaf_count,
        eosio::checksum256 chain_id
    );

    [[eosio::action]]
    void lockroot();

    [[eosio::action]]
    void pause(bool paused);

    [[eosio::action]]
    void setpause(bool paused);

    [[eosio::action]]
    void claim(
        eosio::name                     account,
        eosio::checksum160              eth_holder,
        eosio::asset                    balance,
        std::vector<eosio::checksum256> merkle_proof,
        eosio::signature                eth_sig
    );

    [[eosio::action]]
    void setburncfg(
        bool                     require_burn_signal,
        uint8_t                  threshold,
        std::vector<eosio::name> oracles
    );

    [[eosio::action]]
    void attestburn(
        eosio::name        oracle,
        eosio::checksum256 eth_tx_hash,
        uint32_t           log_index,
        uint64_t           eth_block_num,
        eosio::checksum160 eth_holder,
        eosio::asset       burned_amount
    );

    [[eosio::action]]
    void claimtranche(
        eosio::name                     account,
        eosio::checksum160              eth_holder,
        eosio::asset                    merkle_allocation,
        eosio::asset                    tranche_amount,
        uint64_t                        expected_nonce,
        std::vector<eosio::checksum256> merkle_proof,
        eosio::signature                eth_sig
    );

    [[eosio::action]]
    void convertspx(
        eosio::name  account,
        eosio::asset quantity
    );

    [[eosio::action]]
    void withdrawspx(
        eosio::name owner
    );

    [[eosio::action]]
    void evclaimed(
        eosio::name        account,
        eosio::checksum160 eth_holder,
        eosio::asset       balance,
        eosio::asset       cumulative_claimed,
        uint64_t           claim_id
    );

    [[eosio::action]]
    void evconvertspx(
        eosio::name  account,
        eosio::asset amount
    );

    using evclaimed_action    = eosio::action_wrapper<"evclaimed"_n, &spade_migr_contract::evclaimed>;
    using evconvertspx_action = eosio::action_wrapper<"evconvertspx"_n, &spade_migr_contract::evconvertspx>;
};

} // namespace spade_migr
