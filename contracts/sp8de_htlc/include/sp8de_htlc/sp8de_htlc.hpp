// SPDX-License-Identifier: Apache-2.0
// SP8DE Non-Custodial 0%-Protocol-Fee Cross-Chain Atomic Swap & Schnorr Adaptor Contract (`sp8de_htlc.wasm`).
// Supports SHA-256 HTLC swaps (EVM `Sp8deAtomicSwap.sol`) and secp256k1 Schnorr Adaptor Point (`T = t * G`)
// swaps (BTC/LTC Taproot `P2TR`) with strict XOR lock exclusivity and directional >= 3600s timelock safety.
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

namespace sp8de_htlc {

static constexpr eosio::symbol SPX_SYMBOL                = eosio::symbol("SPX", 4);
static constexpr eosio::symbol SPAX_SYMBOL               = eosio::symbol("SPAX", 4);
static constexpr int64_t       MIN_SPX_SWAP_UNITS        = 10000LL; // 1.0000 SPX minimum swap / deposit
static constexpr uint16_t      PROTOCOL_FEE_BPS          = 0U;      // Hard invariant: 0% SP8DE protocol fee
static constexpr uint32_t      MIN_TIMELOCK_SEC          = 1800U;   // 30 minutes
static constexpr uint32_t      MAX_TIMELOCK_SEC          = 604800U; // 7 days
static constexpr int64_t       MIN_CROSS_CHAIN_DELTA_SEC = 3600LL;  // >= 1 hour directional asymmetric safety delta
static constexpr uint32_t      MIN_ADMIN_TIMELOCK_SEC    = 172800U; // 48 hours = 48 * 3600

static constexpr uint8_t EXT_CHAIN_EVM = 1U;
static constexpr uint8_t EXT_CHAIN_BTC = 2U;
static constexpr uint8_t EXT_CHAIN_LTC = 3U;

static constexpr uint8_t SWAP_STATUS_OPEN     = 0U;
static constexpr uint8_t SWAP_STATUS_CLAIMED  = 1U;
static constexpr uint8_t SWAP_STATUS_REFUNDED = 2U;

struct [[eosio::table("config")]] htlc_config {
    eosio::name admin_account        = "spade.admin"_n;
    eosio::name spx_token_contract   = "eosio.token"_n;
    bool        paused               = false;
    uint64_t    total_swaps_opened   = 0ULL;
    uint64_t    total_swaps_claimed  = 0ULL;
    uint64_t    total_swaps_refunded = 0ULL;
    uint16_t    protocol_fee_bps     = 0U;

    EOSLIB_SERIALIZE(htlc_config,
        (admin_account)(spx_token_contract)(paused)
        (total_swaps_opened)(total_swaps_claimed)(total_swaps_refunded)(protocol_fee_bps))
};
using htlc_config_singleton = eosio::singleton<"config"_n, htlc_config>;

struct [[eosio::table("pendingcfg")]] htlc_pending_cfg {
    bool                  active             = false;
    eosio::name           admin_account      = {};
    eosio::name           spx_token_contract = {};
    eosio::time_point_sec unlock_at          = {};

    EOSLIB_SERIALIZE(htlc_pending_cfg, (active)(admin_account)(spx_token_contract)(unlock_at))
};
using htlc_pending_cfg_singleton = eosio::singleton<"pendingcfg"_n, htlc_pending_cfg>;

struct [[eosio::table("deposits")]] deposit_row {
    eosio::name owner       = {};
    int64_t     balance_spx = 0LL;

    uint64_t primary_key() const { return owner.value; }

    EOSLIB_SERIALIZE(deposit_row, (owner)(balance_spx))
};
using deposits_table = eosio::multi_index<"deposits"_n, deposit_row>;

struct [[eosio::table("symcfg2")]] sym_cfg2_row {
    bool          migrated_to_spax   = false;
    eosio::symbol active_core_symbol = SPX_SYMBOL;

    EOSLIB_SERIALIZE(sym_cfg2_row, (migrated_to_spax)(active_core_symbol))
};
using symcfg2_singleton = eosio::singleton<"symcfg2"_n, sym_cfg2_row>;

struct [[eosio::table("swaps")]] swap_row {
    uint64_t              swap_id                = 0ULL;
    eosio::checksum256    swap_id_32b            = {};
    eosio::name           maker                  = {};
    eosio::name           recipient              = {};
    int64_t               amount_spx             = 0LL;
    eosio::checksum256    hashlock_sha256        = {};
    std::vector<uint8_t>  adaptor_point_33b      = {};
    uint8_t               external_chain_tag     = EXT_CHAIN_EVM;
    std::string           external_address_or_tx = {};
    eosio::time_point_sec expires_at             = {};
    eosio::time_point_sec external_expires_at    = {};
    bool                  is_initiator           = false;
    eosio::checksum256    revealed_secret_32b    = {};
    uint8_t               status                 = SWAP_STATUS_OPEN;

    uint64_t primary_key() const { return swap_id; }
    eosio::checksum256 by_swap_id_256() const { return swap_id_32b; }
    eosio::checksum256 by_hashlock() const { return hashlock_sha256; }
    uint64_t by_maker() const { return maker.value; }
    uint64_t by_receiver() const { return recipient.value; }
    uint64_t by_status() const { return static_cast<uint64_t>(status); }

    EOSLIB_SERIALIZE(swap_row,
        (swap_id)(swap_id_32b)(maker)(recipient)(amount_spx)(hashlock_sha256)
        (adaptor_point_33b)(external_chain_tag)(external_address_or_tx)
        (expires_at)(external_expires_at)(is_initiator)(revealed_secret_32b)(status))
};
using swaps_table = eosio::multi_index<"swaps"_n, swap_row,
    eosio::indexed_by<"byswapid256"_n, eosio::const_mem_fun<swap_row, eosio::checksum256, &swap_row::by_swap_id_256>>,
    eosio::indexed_by<"byhashlock"_n,  eosio::const_mem_fun<swap_row, eosio::checksum256, &swap_row::by_hashlock>>,
    eosio::indexed_by<"bymaker"_n,     eosio::const_mem_fun<swap_row, uint64_t, &swap_row::by_maker>>,
    eosio::indexed_by<"byreceiver"_n,  eosio::const_mem_fun<swap_row, uint64_t, &swap_row::by_receiver>>,
    eosio::indexed_by<"bystatus"_n,    eosio::const_mem_fun<swap_row, uint64_t, &swap_row::by_status>>
>;

struct htlc_open_event {
    uint64_t              swap_id             = 0ULL;
    eosio::checksum256    swap_id_32b         = {};
    eosio::name           maker               = {};
    eosio::name           recipient           = {};
    int64_t               amount_spx          = 0LL;
    eosio::checksum256    hashlock_sha256     = {};
    std::vector<uint8_t>  adaptor_point_33b   = {};
    uint8_t               external_chain_tag  = EXT_CHAIN_EVM;
    eosio::time_point_sec expires_at          = {};
    eosio::time_point_sec external_expires_at = {};
    bool                  is_initiator        = false;

    EOSLIB_SERIALIZE(htlc_open_event,
        (swap_id)(swap_id_32b)(maker)(recipient)(amount_spx)(hashlock_sha256)
        (adaptor_point_33b)(external_chain_tag)(expires_at)(external_expires_at)(is_initiator))
};

struct htlc_claim_event {
    uint64_t           swap_id             = 0ULL;
    eosio::checksum256 swap_id_32b         = {};
    eosio::name        claimer             = {};
    eosio::name        recipient           = {};
    int64_t            amount_spx          = 0LL;
    eosio::checksum256 revealed_secret_32b = {};
    bool               is_adaptor          = false;

    EOSLIB_SERIALIZE(htlc_claim_event,
        (swap_id)(swap_id_32b)(claimer)(recipient)(amount_spx)(revealed_secret_32b)(is_adaptor))
};

struct htlc_refund_event {
    uint64_t           swap_id     = 0ULL;
    eosio::checksum256 swap_id_32b = {};
    eosio::name        caller      = {};
    eosio::name        maker       = {};
    int64_t            amount_spx  = 0LL;

    EOSLIB_SERIALIZE(htlc_refund_event,
        (swap_id)(swap_id_32b)(caller)(maker)(amount_spx))
};

class [[eosio::contract("sp8de_htlc")]] sp8de_htlc_contract : public eosio::contract {
public:
    using contract::contract;

    [[eosio::on_notify("*::transfer")]]
    void on_transfer(eosio::name from, eosio::name to, eosio::asset quantity, std::string memo);

    [[eosio::action]]
    void init(
        eosio::name admin_account,
        eosio::name spx_token_contract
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
        eosio::name spx_token_contract,
        uint32_t    timelock_sec
    );

    [[eosio::action]]
    void execcfg(eosio::name admin);

    [[eosio::action]]
    void cancelcfg(eosio::name admin);

    [[eosio::action]]
    void pruneswaps(
        eosio::name caller,
        uint32_t    max_rows
    );

    [[eosio::action]]
    void openswap(
        eosio::name          maker,
        eosio::checksum256   swap_id_32b,
        eosio::name          recipient,
        eosio::asset         quantity,
        eosio::checksum256   hashlock_sha256,
        std::vector<uint8_t> adaptor_point_33b,
        uint8_t              external_chain_tag,
        std::string          external_address_or_tx,
        uint32_t             timelock_sec,
        uint32_t             external_expires_at,
        bool                 is_initiator
    );

    [[eosio::action]]
    void withdrawdep(
        eosio::name  owner,
        eosio::asset quantity
    );

    [[eosio::action]]
    void claimhtlc(
        eosio::name        claimer,
        eosio::checksum256 swap_id_32b,
        eosio::checksum256 preimage_32b
    );

    [[eosio::action]]
    void claimadaptor(
        eosio::name        claimer,
        eosio::checksum256 swap_id_32b,
        eosio::checksum256 adaptor_scalar_32b
    );

    [[eosio::action]]
    void refundhtlc(
        eosio::name        caller,
        eosio::checksum256 swap_id_32b
    );

    [[eosio::action]]
    void evhtlcopen(htlc_open_event payload);

    [[eosio::action]]
    void evhtlcclaim(htlc_claim_event payload);

    [[eosio::action]]
    void evhtlcrefund(htlc_refund_event payload);

    [[eosio::action]]
    void migratesym(eosio::name caller);

private:
    void create_swap_internal(
        htlc_config&                cfg,
        htlc_config_singleton&      cfg_tbl,
        eosio::name                 payer,
        eosio::name                 maker,
        const eosio::checksum256&   swap_id_32b,
        eosio::name                 recipient,
        int64_t                     amount_spx,
        const eosio::checksum256&   hashlock_sha256,
        const std::vector<uint8_t>& adaptor_point_33b,
        uint8_t                     external_chain_tag,
        const std::string&          external_address_or_tx,
        uint32_t                    timelock_sec,
        uint32_t                    external_expires_at,
        bool                        is_initiator
    );
};

} // namespace sp8de_htlc
