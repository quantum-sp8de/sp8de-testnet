// SPDX-License-Identifier: Apache-2.0
// SP8DE FROST-secp256k1 Cross-Chain Taproot & Atomic Swap Guardian Contract (`l1guardian.wasm`).
// Coordinates bonded (>= 50,000.0000 SPX) threshold signers co-authorizing Bitcoin/Litecoin 2-of-2
// BIP-327 Taproot MuSig2 spends ONLY when an `agentguard` intent is finalized under a Savanna 1.0s QC,
// with pure-C++17 on-chain BIP-340 Schnorr verification, simulator-proof FROST partial-share slashing,
// epoch-bound vault Schnorr slashing, durable O(1) `authsighash` retention, and a 35-day unbonding cooldown
// (> 30-day BTC <= 4320 / LTC <= 17280 OP_CSV).
// Zero floating-point operations.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include <eosio/asset.hpp>
#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/singleton.hpp>
#include <eosio/system.hpp>
#include <eosio/time.hpp>

#include <l1guardian/secp256k1_frost.hpp>

namespace sp8de_l1guardian {

static constexpr eosio::symbol SPX_SYMBOL                 = eosio::symbol("SPX", 4);
static constexpr eosio::symbol SPAX_SYMBOL                = eosio::symbol("SPAX", 4);
static constexpr eosio::symbol QRC_SYMBOL                 = eosio::symbol("QRC", 4);
static constexpr int64_t       MIN_GUARDIAN_BOND_SPX      = 500000000LL; // 50,000.0000 SPX
static constexpr int64_t       MIN_SPX_ACTION_UNITS       = 10000LL;     // 1.0000 SPX minimum action stake/unbond
static constexpr uint32_t      UNBOND_COOLDOWN_SEC        = 3024000U;    // 35 days = 35 * 86400 (> 30d BTC/LTC OP_CSV)
static constexpr uint32_t      AUTH_SIGHASH_RETENTION_SEC = 3628800U;    // 42 days = UNBOND_COOLDOWN_SEC + 7d
static constexpr uint32_t      MIN_ADMIN_TIMELOCK_SEC     = 172800U;     // 48 hours = 48 * 3600
static constexpr uint32_t      SESSION_RETENTION_SEC      = 86400U;      // 24h retention before terminal session pruning
static constexpr uint32_t      BTC_MAX_CSV_BLOCKS         = 4320U;       // <= 30d on BTC (< 35d UNBOND_COOLDOWN_SEC)
static constexpr uint32_t      LTC_MAX_CSV_BLOCKS         = 17280U;      // <= 30d on LTC (< 35d UNBOND_COOLDOWN_SEC)

static constexpr uint8_t GUARDIAN_STATUS_ACTIVE       = 0U;
static constexpr uint8_t GUARDIAN_STATUS_SLASHED      = 1U;
static constexpr uint8_t GUARDIAN_STATUS_PENDING_BOND = 2U;
static constexpr uint8_t GUARDIAN_STATUS_UNBONDING    = 3U;

// Pure-C++17 secp256k1 BIP-340 Schnorr verification (zero floats, zero external libs).
bool is_valid_secp256k1_xonly(const eosio::checksum256& xonly_32b) noexcept;

bool verify_bip340_schnorr_cpp(
    const eosio::checksum256& xonly_pubkey_32b,
    const eosio::checksum256& msg_32b,
    const eosio::checksum256& sig_r_32b,
    const eosio::checksum256& sig_s_32b
);

eosio::checksum256 compute_frost_nonce_auth_digest(
    const eosio::checksum256&   sighash_32b,
    const std::vector<uint8_t>& nonce_commitment_33b,
    const eosio::checksum256&   agg_r_xonly_32b
);

struct [[eosio::table("config")]] l1_config {
    eosio::name        admin_account      = "spade.admin"_n;
    eosio::name        spx_token_contract = "eosio.token"_n;
    eosio::name        agentguard_account = "spade.guard"_n;
    eosio::name        treasury_account   = "spade.treas"_n;
    eosio::name        jackpot_account    = "paradice.app"_n;
    eosio::checksum256 frost_group_xonly  = {};
    uint8_t            threshold_t        = 3U;
    uint64_t           next_guardian_id   = 1ULL;
    uint64_t           next_session_id    = 1ULL;
    uint64_t           next_vault_id      = 1ULL;
    bool               paused             = false;
    uint64_t           dkg_epoch          = 1ULL;

    EOSLIB_SERIALIZE_EXT(l1_config,
        (admin_account)(spx_token_contract)(agentguard_account)(treasury_account)(jackpot_account)
        (frost_group_xonly)(threshold_t)(next_guardian_id)(next_session_id)(next_vault_id)(paused),
        (dkg_epoch))
};
using l1_config_singleton = eosio::singleton<"config"_n, l1_config>;

struct [[eosio::table("pendingcfg")]] l1_pending_cfg {
    bool                  active             = false;
    eosio::name           admin_account      = {};
    eosio::name           spx_token_contract = {};
    eosio::name           agentguard_account = {};
    eosio::name           treasury_account   = {};
    eosio::name           jackpot_account    = {};
    eosio::checksum256    frost_group_xonly  = {};
    uint8_t               threshold_t        = 3U;
    eosio::time_point_sec unlock_at          = {};

    EOSLIB_SERIALIZE(l1_pending_cfg,
        (active)(admin_account)(spx_token_contract)(agentguard_account)(treasury_account)
        (jackpot_account)(frost_group_xonly)(threshold_t)(unlock_at))
};
using l1_pending_cfg_singleton = eosio::singleton<"pendingcfg"_n, l1_pending_cfg>;

struct [[eosio::table("guardians")]] l1_guardian_row {
    uint64_t           guardian_id       = 0ULL;
    eosio::name        operator_account  = {};
    eosio::checksum256 frost_pubkey_32b  = {};
    int64_t            bond_spx          = 0LL;
    uint8_t            status            = GUARDIAN_STATUS_PENDING_BOND; // 0=ACTIVE, 1=SLASHED, 2=PENDING_BOND, 3=UNBONDING
    uint64_t           dkg_epoch         = 1ULL;
    eosio::checksum256 bound_group_xonly = {};
    bool               ever_activated    = false;

    uint64_t primary_key() const { return guardian_id; }
    uint64_t by_operator() const { return operator_account.value; }
    eosio::checksum256 by_pubkey() const { return frost_pubkey_32b; }
    uint64_t by_status() const { return static_cast<uint64_t>(status); }

    EOSLIB_SERIALIZE_EXT(l1_guardian_row,
        (guardian_id)(operator_account)(frost_pubkey_32b)(bond_spx)(status),
        (dkg_epoch)(bound_group_xonly)(ever_activated))
};
using l1_guardians_table = eosio::multi_index<"guardians"_n, l1_guardian_row,
    eosio::indexed_by<"byoperator"_n, eosio::const_mem_fun<l1_guardian_row, uint64_t, &l1_guardian_row::by_operator>>,
    eosio::indexed_by<"bypubkey"_n,   eosio::const_mem_fun<l1_guardian_row, eosio::checksum256, &l1_guardian_row::by_pubkey>>,
    eosio::indexed_by<"bystatus"_n,   eosio::const_mem_fun<l1_guardian_row, uint64_t, &l1_guardian_row::by_status>>
>;

struct [[eosio::table("unbondreqs")]] unbond_request_row {
    uint64_t              guardian_id      = 0ULL;
    eosio::name           operator_account = {};
    int64_t               unbonding_spx    = 0LL;
    eosio::time_point_sec requested_at     = {};
    eosio::time_point_sec unlock_at        = {};

    uint64_t primary_key() const { return guardian_id; }

    EOSLIB_SERIALIZE(unbond_request_row,
        (guardian_id)(operator_account)(unbonding_spx)(requested_at)(unlock_at))
};
using unbond_requests_table = eosio::multi_index<"unbondreqs"_n, unbond_request_row>;

struct [[eosio::table("vaults")]] l1_vault_row {
    uint64_t             vault_id               = 0ULL;
    uint64_t             agent_id               = 0ULL;
    uint8_t              chain_tag              = 2U; // 2 = BTC, 3 = LTC
    eosio::checksum256   owner_xonly_32b        = {};
    uint32_t             csv_blocks             = 0U;
    eosio::checksum256   vault_output_xonly_32b = {};
    eosio::checksum256   internal_key_xonly_32b = {};
    eosio::checksum256   frost_group_xonly      = {};
    std::vector<uint8_t> enclave_pubkey_33b     = {};
    uint64_t             dkg_epoch              = 1ULL;
    uint8_t              threshold_t            = 3U;
    bool                 active                 = true;

    uint64_t primary_key() const { return vault_id; }
    uint64_t by_agent() const { return agent_id; }
    eosio::checksum256 by_vaultkey() const { return vault_output_xonly_32b; }
    uint64_t by_active() const { return active ? 1ULL : 0ULL; }

    EOSLIB_SERIALIZE(l1_vault_row,
        (vault_id)(agent_id)(chain_tag)(owner_xonly_32b)(csv_blocks)(vault_output_xonly_32b)
        (internal_key_xonly_32b)(frost_group_xonly)(enclave_pubkey_33b)(dkg_epoch)(threshold_t)(active))
};
using l1_vaults_table = eosio::multi_index<"vaults"_n, l1_vault_row,
    eosio::indexed_by<"byagent"_n,    eosio::const_mem_fun<l1_vault_row, uint64_t, &l1_vault_row::by_agent>>,
    eosio::indexed_by<"byvaultkey"_n, eosio::const_mem_fun<l1_vault_row, eosio::checksum256, &l1_vault_row::by_vaultkey>>,
    eosio::indexed_by<"byactive"_n,   eosio::const_mem_fun<l1_vault_row, uint64_t, &l1_vault_row::by_active>>
>;

struct [[eosio::table("cosigsess")]] cosig_session_row {
    uint64_t              session_id          = 0ULL;
    uint64_t              intent_id           = 0ULL;
    uint64_t              agent_id            = 0ULL;
    uint8_t               chain_tag           = 2U; // 2 = BTC, 3 = LTC
    eosio::checksum256    sighash_32b         = {};
    std::vector<uint64_t> signer_guardian_ids = {};
    eosio::checksum256    agg_sig_r_32b       = {};
    eosio::checksum256    agg_sig_s_32b       = {};
    uint8_t               status              = 0U; // 0 = OPEN, 1 = FINALIZED, 2 = ABORTED
    eosio::time_point_sec created_at          = {};

    uint64_t primary_key() const { return session_id; }
    uint64_t by_intent() const { return intent_id; }
    eosio::checksum256 by_sighash() const { return sighash_32b; }
    uint64_t by_status() const { return static_cast<uint64_t>(status); }

    EOSLIB_SERIALIZE(cosig_session_row,
        (session_id)(intent_id)(agent_id)(chain_tag)(sighash_32b)(signer_guardian_ids)
        (agg_sig_r_32b)(agg_sig_s_32b)(status)(created_at))
};
using cosig_sessions_table = eosio::multi_index<"cosigsess"_n, cosig_session_row,
    eosio::indexed_by<"byintent"_n,  eosio::const_mem_fun<cosig_session_row, uint64_t, &cosig_session_row::by_intent>>,
    eosio::indexed_by<"bysighash"_n, eosio::const_mem_fun<cosig_session_row, eosio::checksum256, &cosig_session_row::by_sighash>>,
    eosio::indexed_by<"bystatus"_n,  eosio::const_mem_fun<cosig_session_row, uint64_t, &cosig_session_row::by_status>>
>;

struct [[eosio::table("authsighash")]] authorized_sighash_row {
    uint64_t              auth_id       = 0ULL;
    eosio::checksum256    sighash_32b   = {};
    uint64_t              session_id    = 0ULL;
    uint64_t              intent_id     = 0ULL;
    uint64_t              agent_id      = 0ULL;
    eosio::time_point_sec authorized_at = {};
    eosio::time_point_sec expires_at    = {};

    uint64_t primary_key() const { return auth_id; }
    eosio::checksum256 by_sighash() const { return sighash_32b; }

    EOSLIB_SERIALIZE(authorized_sighash_row,
        (auth_id)(sighash_32b)(session_id)(intent_id)(agent_id)(authorized_at)(expires_at))
};
using authorized_sighashes_table = eosio::multi_index<"authsighash"_n, authorized_sighash_row,
    eosio::indexed_by<"bysighash"_n, eosio::const_mem_fun<authorized_sighash_row, eosio::checksum256, &authorized_sighash_row::by_sighash>>
>;

struct [[eosio::table("symcfg2")]] sym_cfg2_row {
    bool          migrated_to_spax      = false;
    eosio::symbol active_core_symbol    = SPX_SYMBOL;
    eosio::name   qrc_token_contract    = {};
    int64_t       qrc_reward_pool_units = 0LL;

    EOSLIB_SERIALIZE(
        sym_cfg2_row,
        (migrated_to_spax)(active_core_symbol)(qrc_token_contract)(qrc_reward_pool_units)
    )
};
using symcfg2_singleton = eosio::singleton<"symcfg2"_n, sym_cfg2_row>;

struct [[eosio::table("guardqacc")]] guard_qacc_row {
    uint64_t acc_qrc_per_guard_e6  = 0ULL;
    int64_t  unallocated_qrc_units = 0LL;

    EOSLIB_SERIALIZE(guard_qacc_row, (acc_qrc_per_guard_e6)(unallocated_qrc_units))
};
using guardqacc_singleton = eosio::singleton<"guardqacc"_n, guard_qacc_row>;

struct [[eosio::table("guardqclaims")]] guard_qclaim_row {
    eosio::name operator_account = {};
    uint64_t    div_debt_e6      = 0ULL;
    int64_t     unclaimed_qrc    = 0LL;

    uint64_t primary_key() const { return operator_account.value; }

    EOSLIB_SERIALIZE(guard_qclaim_row, (operator_account)(div_debt_e6)(unclaimed_qrc))
};
using guardqclaims_table = eosio::multi_index<"guardqclaims"_n, guard_qclaim_row>;

class [[eosio::contract("l1guardian")]] l1guardian_contract : public eosio::contract {
public:
    using contract::contract;

    [[eosio::on_notify("*::transfer")]]
    void on_transfer(eosio::name from, eosio::name to, eosio::asset quantity, std::string memo);

    [[eosio::action]]
    void init(
        eosio::name        admin_account,
        eosio::name        spx_token_contract,
        eosio::name        agentguard_account,
        eosio::name        treasury_account,
        eosio::name        jackpot_account,
        eosio::checksum256 frost_group_xonly,
        uint8_t            threshold_t
    );

    [[eosio::action]]
    void setpause(
        eosio::name admin,
        bool        paused
    );

    [[eosio::action]]
    void queuecfg(
        eosio::name        admin,
        eosio::name        new_admin_account,
        eosio::name        spx_token_contract,
        eosio::name        agentguard_account,
        eosio::name        treasury_account,
        eosio::name        jackpot_account,
        eosio::checksum256 frost_group_xonly,
        uint8_t            threshold_t,
        uint32_t           timelock_sec
    );

    [[eosio::action]]
    void execcfg(eosio::name admin);

    [[eosio::action]]
    void cancelcfg(eosio::name admin);

    [[eosio::action]]
    void prunesess(
        eosio::name caller,
        uint32_t    max_rows
    );

    [[eosio::action]]
    void regguardian(
        eosio::name        operator_account,
        eosio::checksum256 frost_pubkey_32b
    );

    [[eosio::action]]
    void requnbond(
        eosio::name  operator_account,
        uint64_t     guardian_id,
        eosio::asset amount
    );

    [[eosio::action]]
    void claimunbond(
        eosio::name operator_account,
        uint64_t    guardian_id
    );

    [[eosio::action]]
    void regvault(
        eosio::name          owner,
        uint64_t             agent_id,
        uint8_t              chain_tag,
        eosio::checksum256   owner_xonly_32b,
        uint32_t             csv_blocks,
        eosio::checksum256   vault_output_xonly_32b,
        std::vector<uint8_t> enclave_pubkey_33b,
        std::vector<uint8_t> frost_group_pubkey_33b
    );

    [[eosio::action]]
    void opensession(
        eosio::name        relayer,
        uint64_t           intent_id,
        uint64_t           agent_id,
        uint8_t            chain_tag,
        eosio::checksum256 sighash_32b
    );

    [[eosio::action]]
    void submitcosig(
        eosio::name           coordinator,
        uint64_t              session_id,
        std::vector<uint64_t> signer_guardian_ids,
        eosio::checksum256    agg_sig_r_32b,
        eosio::checksum256    agg_sig_s_32b
    );

    [[eosio::action]]
    void slashguard(
        eosio::name        challenger,
        uint64_t           guardian_id,
        eosio::checksum256 unauthorized_sighash_32b,
        eosio::checksum256 rogue_sig_r_32b,
        eosio::checksum256 rogue_sig_s_32b
    );

    [[eosio::action]]
    void slashshare(
        eosio::name          challenger,
        uint64_t             guardian_id,
        eosio::checksum256   unauthorized_sighash_32b,
        eosio::checksum256   target_xonly_32b,
        eosio::checksum256   agg_r_xonly_32b,
        std::vector<uint8_t> nonce_commitment_33b,
        eosio::checksum256   lagrange_coeff_32b,
        eosio::checksum256   partial_z_32b,
        std::vector<uint8_t> nonce_auth_sig_64b
    );

    [[eosio::action]]
    void slashvault(
        eosio::name        challenger,
        uint64_t           vault_id,
        eosio::checksum256 unauthorized_sighash_32b,
        eosio::checksum256 rogue_sig_r_32b,
        eosio::checksum256 rogue_sig_s_32b
    );

    [[eosio::action]]
    void migratesym(eosio::name caller);

    [[eosio::action]]
    void claimguardq(eosio::name operator_account);
};

} // namespace sp8de_l1guardian
