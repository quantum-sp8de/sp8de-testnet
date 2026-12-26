// SPDX-License-Identifier: Apache-2.0
// SP8DE Universal AI Agent Policy & Wallet Constitution (`agentguard.wasm`).
// Enforces zero-key-visibility dual-lock authorization across SP8DE, Ethereum/EVM (`EIP-7951` + `EIP-2537`),
// and Bitcoin/Litecoin Taproot (`2-of-2 BIP-327 MuSig2` + `OP_CSV`), with deterministic on-chain BIP-341
// `TapSighash` verification (`authutxoint`), 1.0s global `pauseagent` kill-switch, `calldata_hash`-bound
// `SP8DE_INTENT_V1` digests, and 7-day cold `@owner` recovery.
// Zero floating-point operations.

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

#include <paradice/ristretto255_dleq.hpp>

namespace sp8de_agentguard {

// Canonical 0-indexed chain tags matching `allowed_chains_mask` bit `(1U << chain_tag)` 1:1
// across both C++ `agentguard` and Python `infra/agent_proxy/mcp_policy_server.py`.
static constexpr uint8_t CHAIN_TAG_SP8DE = 0U;
static constexpr uint8_t CHAIN_TAG_EVM   = 1U;
static constexpr uint8_t CHAIN_TAG_BTC   = 2U;
static constexpr uint8_t CHAIN_TAG_LTC   = 3U;

static constexpr uint8_t CHAIN_MASK_SP8DE = static_cast<uint8_t>(1U << CHAIN_TAG_SP8DE); // 0x01
static constexpr uint8_t CHAIN_MASK_EVM   = static_cast<uint8_t>(1U << CHAIN_TAG_EVM);   // 0x02
static constexpr uint8_t CHAIN_MASK_BTC   = static_cast<uint8_t>(1U << CHAIN_TAG_BTC);   // 0x04
static constexpr uint8_t CHAIN_MASK_LTC   = static_cast<uint8_t>(1U << CHAIN_TAG_LTC);   // 0x08
static constexpr uint8_t CHAIN_MASK_ALL   = 0x0FU;

// Unconditionally banned EVM selectors for autonomous AI agents
static constexpr uint32_t BANNED_SELECTOR_SET_APPROVAL_FOR_ALL = 0xA22CB465U; // setApprovalForAll(address,bool)
static constexpr uint32_t BANNED_SELECTOR_PERMIT2_APPROVE      = 0x87517C45U; // Permit2 approve(address,address,uint160,uint48)
static constexpr uint32_t MIN_ADMIN_TIMELOCK_SEC               = 172800U;     // 48 hours = 48 * 3600
static constexpr uint32_t INTENT_RETENTION_SEC                 = 604800U;     // 7d retention before pruning intentlog
static constexpr uint32_t MAX_EPOCH_DURATION_SEC               = 31536000U;   // 365d upper bound (CUST-04)

enum class agent_status : uint8_t {
    ACTIVE  = 0U,
    PAUSED  = 1U,
    REVOKED = 2U
};

struct utxo_prevout {
    eosio::checksum256   txid_le_32b   = {};
    uint32_t             vout          = 0U;
    uint64_t             amount_sats   = 0ULL;
    std::vector<uint8_t> script_pubkey = {};
    uint32_t             sequence      = 0xFFFFFFFFU;

    EOSLIB_SERIALIZE(utxo_prevout, (txid_le_32b)(vout)(amount_sats)(script_pubkey)(sequence))
};

struct utxo_txout {
    uint64_t             amount_sats   = 0ULL;
    std::vector<uint8_t> script_pubkey = {};

    EOSLIB_SERIALIZE(utxo_txout, (amount_sats)(script_pubkey))
};

struct [[eosio::table("config")]] guard_config {
    eosio::name        admin_account      = "spade.admin"_n;
    eosio::checksum256 chain_id           = {};
    uint32_t           recovery_delay_sec = 604800U; // 7-day cold @owner recovery timelock
    uint64_t           next_agent_id      = 1ULL;
    uint64_t           next_intent_id     = 1ULL;
    bool               paused             = false;

    EOSLIB_SERIALIZE(guard_config,
        (admin_account)(chain_id)(recovery_delay_sec)(next_agent_id)(next_intent_id)(paused))
};
using guard_config_singleton = eosio::singleton<"config"_n, guard_config>;

struct [[eosio::table("pendingcfg")]] guard_pending_cfg {
    bool                  active             = false;
    eosio::name           admin_account      = {};
    uint32_t              recovery_delay_sec = 604800U;
    eosio::time_point_sec unlock_at          = {};

    EOSLIB_SERIALIZE(guard_pending_cfg, (active)(admin_account)(recovery_delay_sec)(unlock_at))
};
using guard_pending_cfg_singleton = eosio::singleton<"pendingcfg"_n, guard_pending_cfg>;

struct [[eosio::table("agentwallets")]] agent_wallet_row {
    uint64_t              agent_id                = 0ULL;
    eosio::name           owner_account           = {};
    eosio::public_key     enclave_p256_pubkey     = {};
    std::vector<uint8_t>  eth_smart_account_20b   = {};
    eosio::checksum256    btc_taproot_xonly_32b   = {};
    uint64_t              last_intent_nonce       = 0ULL;
    uint8_t               status                  = 0U;
    eosio::public_key     pending_recovery_pubkey = {};
    eosio::time_point_sec recovery_unlock_at      = {};

    uint64_t primary_key() const { return agent_id; }
    uint64_t by_owner() const { return owner_account.value; }

    EOSLIB_SERIALIZE(agent_wallet_row,
        (agent_id)(owner_account)(enclave_p256_pubkey)(eth_smart_account_20b)(btc_taproot_xonly_32b)
        (last_intent_nonce)(status)(pending_recovery_pubkey)(recovery_unlock_at))
};
using agent_wallets_table = eosio::multi_index<"agentwallets"_n, agent_wallet_row,
    eosio::indexed_by<"byowner"_n, eosio::const_mem_fun<agent_wallet_row, uint64_t, &agent_wallet_row::by_owner>>
>;

struct [[eosio::table("policies")]] agent_policy_row {
    uint64_t           agent_id             = 0ULL;
    uint64_t           max_tx_units         = 0ULL;
    uint64_t           max_epoch_units      = 0ULL;
    uint32_t           epoch_duration_sec   = 86400U;
    uint32_t           epoch_start_sec      = 0U;
    uint64_t           epoch_spent_units    = 0ULL;
    uint16_t           velocity_max_per_min = 10U;
    uint32_t           window_min_sec       = 0U;
    uint16_t           window_tx_count      = 0U;
    uint8_t            allowed_chains_mask  = CHAIN_MASK_ALL;
    eosio::checksum256 allowed_targets_root = {};

    uint64_t primary_key() const { return agent_id; }

    EOSLIB_SERIALIZE(agent_policy_row,
        (agent_id)(max_tx_units)(max_epoch_units)(epoch_duration_sec)(epoch_start_sec)
        (epoch_spent_units)(velocity_max_per_min)(window_min_sec)(window_tx_count)
        (allowed_chains_mask)(allowed_targets_root))
};
using agent_policies_table = eosio::multi_index<"policies"_n, agent_policy_row>;

struct [[eosio::table("intentlog")]] intent_log_row {
    uint64_t              intent_id     = 0ULL;
    uint64_t              agent_id      = 0ULL;
    uint64_t              intent_nonce  = 0ULL;
    uint8_t               chain_tag     = 0U;
    uint64_t              amount_units  = 0ULL;
    eosio::checksum256    target_digest = {};
    eosio::checksum256    calldata_hash = {};
    eosio::checksum256    intent_hash   = {};
    eosio::time_point_sec approved_at   = {};

    uint64_t primary_key() const { return intent_id; }
    uint64_t by_agent() const { return agent_id; }

    EOSLIB_SERIALIZE(intent_log_row,
        (intent_id)(agent_id)(intent_nonce)(chain_tag)(amount_units)(target_digest)(calldata_hash)(intent_hash)(approved_at))
};
using intent_log_table = eosio::multi_index<"intentlog"_n, intent_log_row,
    eosio::indexed_by<"byagent"_n, eosio::const_mem_fun<intent_log_row, uint64_t, &intent_log_row::by_agent>>
>;

struct intent_approved_event {
    uint64_t           intent_id     = 0ULL;
    uint64_t           agent_id      = 0ULL;
    uint64_t           intent_nonce  = 0ULL;
    uint8_t            chain_tag     = 0U;
    uint64_t           amount_units  = 0ULL;
    eosio::checksum256 calldata_hash = {};
    eosio::checksum256 intent_hash   = {};

    EOSLIB_SERIALIZE(intent_approved_event,
        (intent_id)(agent_id)(intent_nonce)(chain_tag)(amount_units)(calldata_hash)(intent_hash))
};

class [[eosio::contract("agentguard")]] agentguard_contract : public eosio::contract {
public:
    using contract::contract;

    [[eosio::action]]
    void init(
        eosio::name        admin_account,
        eosio::checksum256 chain_id,
        uint32_t           recovery_delay_sec
    );

    [[eosio::action]]
    void setpause(
        eosio::name admin,
        bool        paused
    );

    [[eosio::action]]
    void queuecfg(
        eosio::name admin,
        eosio::name new_admin_account,
        uint32_t    recovery_delay_sec,
        uint32_t    timelock_sec
    );

    [[eosio::action]]
    void execcfg(eosio::name admin);

    [[eosio::action]]
    void cancelcfg(eosio::name admin);

    [[eosio::action]]
    void pruneintents(
        eosio::name caller,
        uint32_t    max_rows
    );

    [[eosio::action]]
    void regagent(
        eosio::name          owner,
        eosio::public_key    enclave_p256_pubkey,
        std::vector<uint8_t> eth_smart_account_20b,
        eosio::checksum256   btc_taproot_xonly_32b
    );

    [[eosio::action]]
    void setpolicy(
        eosio::name        owner,
        uint64_t           agent_id,
        uint64_t           max_tx_units,
        uint64_t           max_epoch_units,
        uint32_t           epoch_duration_sec,
        uint16_t           velocity_max_per_min,
        uint8_t            allowed_chains_mask,
        eosio::checksum256 allowed_targets_root
    );

    [[eosio::action]]
    void authintent(
        eosio::name                     caller,
        uint64_t                        agent_id,
        uint64_t                        intent_nonce,
        uint8_t                         chain_tag,
        uint64_t                        amount_units,
        std::vector<uint8_t>            target_bytes,
        uint32_t                        selector_4b,
        eosio::checksum256              calldata_hash,
        std::vector<eosio::checksum256> merkle_proof,
        eosio::signature                enclave_sig
    );

    [[eosio::action]]
    void authutxoint(
        eosio::name                     caller,
        uint64_t                        agent_id,
        uint64_t                        intent_nonce,
        uint8_t                         chain_tag,
        uint32_t                        tx_version,
        uint32_t                        tx_locktime,
        uint32_t                        spend_input_index,
        std::vector<utxo_prevout>       prevouts,
        std::vector<utxo_txout>         outputs,
        std::vector<eosio::checksum256> merkle_proof,
        eosio::signature                enclave_sig
    );

    [[eosio::action]]
    void pauseagent(
        eosio::name actor,
        uint64_t    agent_id,
        bool        paused
    );

    [[eosio::action]]
    void initrecover(
        eosio::name       owner,
        uint64_t          agent_id,
        eosio::public_key new_enclave_pubkey
    );

    [[eosio::action]]
    void execrecover(
        eosio::name owner,
        uint64_t    agent_id
    );

    [[eosio::action]]
    void evintentok(intent_approved_event payload);
};

eosio::checksum256 compute_target_leaf_sha256(
    uint8_t                     chain_tag,
    uint32_t                    selector_4b,
    const std::vector<uint8_t>& target_bytes
);

eosio::checksum256 compute_intent_signing_digest(
    const eosio::checksum256& chain_id,
    uint64_t                  agent_id,
    uint64_t                  intent_nonce,
    uint8_t                   chain_tag,
    uint64_t                  amount_units,
    const eosio::checksum256& target_leaf_hash,
    const eosio::checksum256& calldata_hash
);

eosio::checksum256 compute_bip341_tapsighash_default(
    uint32_t                         tx_version,
    uint32_t                         tx_locktime,
    const std::vector<utxo_prevout>& prevouts,
    const std::vector<utxo_txout>&   outputs,
    uint32_t                         spend_input_index
);

static constexpr uint8_t RFC6962_LEAF_DOMAIN_PREFIX = 0x00U;
static constexpr uint8_t RFC6962_NODE_DOMAIN_PREFIX = 0x01U;

eosio::checksum256 compute_rfc6962_leaf_sha256(const eosio::checksum256& leaf_32b);

eosio::checksum256 compute_rfc6962_raw_leaf_sha256(const std::vector<uint8_t>& raw_leaf_preimage);

eosio::checksum256 compute_rfc6962_target_leaf_sha256(
    uint8_t                     chain_tag,
    uint32_t                    selector_4b,
    const std::vector<uint8_t>& target_bytes
);

eosio::checksum256 compute_rfc6962_sorted_node_sha256(
    const eosio::checksum256& a,
    const eosio::checksum256& b
);

bool verify_rfc6962_sorted_sha256_merkle_proof(
    const eosio::checksum256&              leaf,
    const std::vector<eosio::checksum256>& proof,
    const eosio::checksum256&              expected_root,
    bool                                   leaf_already_prefixed = false
);

bool verify_sorted_sha256_merkle_proof(
    const eosio::checksum256&              leaf,
    const std::vector<eosio::checksum256>& proof,
    const eosio::checksum256&              expected_root
);

bool verify_target_allowlist_merkle_proof(
    uint8_t                                chain_tag,
    uint32_t                               selector_4b,
    const std::vector<uint8_t>&            target_bytes,
    const eosio::checksum256&              target_leaf_v1,
    const std::vector<eosio::checksum256>& proof,
    const eosio::checksum256&              expected_root
);

} // namespace sp8de_agentguard
