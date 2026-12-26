// SPDX-License-Identifier: Apache-2.0
// SP8DE Spin #4 Enterprise PKI, Certificate Transparency & Rotating Multi-Family PQ Key Ring Contract
// (`spade.cert` / `spade_cert.wasm` -- 13th Antelope WASM32 Contract).
//
// Enforces:
//   1. `2..5` Rolling Multi-Family PQ Key Rings (`keyrings`): requires >= threshold_k proofs across
//      >= 2 DISTINCT mathematical families (QCicada P-256 silicon, FIPS 204 ML-DSA-65/87 lattice,
//      pure-SHA-256 WOTS+ epoch leaf subtrees) committed behind a single 32B sorted-pair Merkle root.
//   2. Continuous QRNG-seeded epoch rotation (`rotatering`) bound to fresh `qrandom.para` beacon Q_t,
//      epoch-scoped WOTS+ subtree anti-reuse guard (`max_epoch_uses + 1` leaves reserving leaf
//      `max_epoch_uses` for rotation), domain-separated `verifyring` / `rotatering` digests,
//      automatic epoch expiry, and 1.0s `emergfreeze`.
//   3. White Paper v2.3 Sec. 7.4 Corporate PKI (`caescrow`, `corpcas`, `certbatches`, `workloads`, `notarylog`)
//      with token-escrowed CA bonds (`PQC-01`), mutual workload consent (`PQC-04`), cascading quarantine
//      & batch revocation, cross-contract `qrandom.para::beacons` verification (`PQC-05`), and `slashca`
//      enforcing 100% Victim-First Restitution before splitting excess bond 50% Treasury / 30% Burn /
//      20% Reporter in exact `__uint128_t` integer math.
// Zero floating-point operations; zero WASI imports; zero private-key custody.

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

#include <paradice/ristretto255_dleq.hpp>
#include <spade_cert/pqc_wasm_verify.hpp>

namespace spade_cert {

static constexpr eosio::symbol SPAX_SYMBOL                = eosio::symbol("SPAX", 4);
static constexpr eosio::symbol SPX_SYMBOL                 = eosio::symbol("SPX", 4);

inline constexpr bool is_supported_bond_symbol(eosio::symbol sym) noexcept {
    return sym == SPX_SYMBOL || sym == SPAX_SYMBOL;
}
static constexpr uint8_t       MIN_RING_SLOTS             = 2U;
static constexpr uint8_t       MAX_RING_SLOTS             = 5U;
static constexpr uint32_t      MIN_EPOCH_AGE_SEC          = 60U;
static constexpr uint32_t      MAX_EPOCH_AGE_SEC          = 86400U;
static constexpr uint32_t      DEFAULT_EPOCH_AGE_SEC      = 300U;
static constexpr uint32_t      MAX_EPOCH_USES_CAP         = 256U;
// Global WOTS+ leaf-index ceiling (`PQC-02`): kept far below `UINT32_MAX` so that
// `epoch_wots_min_index + max_epoch_uses + 1` and `wots_leaf_index + 1` can never wrap.
static constexpr uint32_t      MAX_WOTS_LEAF_INDEX        = 0x3FFFFFFFU;
static constexpr uint32_t      MAX_WOTS_SUBTREE_DEPTH     = 9U; // ceil(log2(MAX_EPOCH_USES_CAP + 1))
static constexpr uint32_t      QRANDOM_BEACON_MAX_AGE_SEC = 86400U;
static constexpr uint32_t      MAX_WORKLOADS_PER_CA       = 64U;  // bounds quarantine/slash cascades (`PQC-04`)
static constexpr uint32_t      CASCADE_BATCH_LIMIT        = 32U;  // batches revoked inline by `slashca`
static constexpr uint32_t      MAX_CASCADE_ROWS           = 128U; // per-call cap for `cascaderev`
static constexpr int64_t       DEFAULT_MIN_CA_BOND_UNITS  = 1000000000LL; // 100,000.0000 SPAX
static constexpr uint16_t      BPS_DENOM                  = 10000U;
static constexpr uint16_t      SLASH_TREASURY_BPS         = 5000U; // 50% of excess after 100% victim restitution
static constexpr uint16_t      SLASH_BURN_BPS             = 3000U; // 30% of excess permanently burned
static constexpr uint16_t      SLASH_REPORTER_BPS         = 2000U; // 20% of excess to whistle-blower

enum class ring_status : uint8_t {
    ACTIVE      = 0U,
    QUARANTINED = 1U,
    FROZEN      = 2U
};

enum class security_tier_code : uint8_t {
    LEVEL3_MLDSA65 = 0U,
    CNSA2_MLDSA87  = 1U
};

// Read-only cross-contract view into `qrandom.para::beacons` (`PQC-05`)
struct qrandom_beacon_view {
    uint64_t                 beacon_id          = 0ULL;
    uint64_t                 context_id         = 0ULL;
    eosio::name              caller             = {};
    std::vector<uint64_t>    ticket_ids         = {};
    std::vector<eosio::name> generator_accounts = {};
    eosio::checksum256       context_32b        = {};
    eosio::checksum256       beacon_digest      = {};
    eosio::time_point_sec    drawn_at           = {};

    uint64_t primary_key() const noexcept { return beacon_id; }

    EOSLIB_SERIALIZE(
        qrandom_beacon_view,
        (beacon_id)(context_id)(caller)(ticket_ids)(generator_accounts)
        (context_32b)(beacon_digest)(drawn_at)
    )
};
static constexpr eosio::name::raw QRANDOM_BEACONS_TBL_RAW = "beacons"_n;
using qrandom_beacons_view_table = eosio::multi_index<QRANDOM_BEACONS_TBL_RAW, qrandom_beacon_view>;

struct slot_proof_item {
    uint8_t                         slot_index            = 0U;
    uint8_t                         family_id             = 0U; // 1=P256, 2=MLDSA, 4=WOTS_HASH
    uint8_t                         security_tier         = 0U; // 0=ML-DSA-65, 1=ML-DSA-87
    uint32_t                        wots_leaf_index       = 0U; // Global WOTS+ leaf index
    uint32_t                        wots_subtree_pos      = 0U; // 0..max_epoch_uses-1 for verifyring; max_epoch_uses for rotatering
    std::vector<uint8_t>            pubkey_bytes          = {}; // 32B WOTS leaf pk, 33B/64B P-256 pk, or 1952/2592B ML-DSA pk
    std::vector<uint8_t>            signature_bytes       = {}; // 2144B WOTS or 3309/4627B ML-DSA signature
    eosio::signature                p256_sig              = {}; // Native low-S R1 signature when family_id == FAMILY_P256
    std::vector<eosio::checksum256> wots_subtree_siblings = {}; // Merkle path from WOTS+ leaf to slot WOTS+ subtree root
    std::vector<eosio::checksum256> merkle_siblings       = {}; // Merkle path from slot leaf to ring_merkle_root

    EOSLIB_SERIALIZE(
        slot_proof_item,
        (slot_index)(family_id)(security_tier)(wots_leaf_index)(wots_subtree_pos)
        (pubkey_bytes)(signature_bytes)(p256_sig)(wots_subtree_siblings)(merkle_siblings)
    )
};

struct [[eosio::table("config")]] cert_config {
    eosio::name        admin_account      = "spade.admin"_n;
    eosio::name        qrandom_contract   = "qrandom.para"_n;
    eosio::name        token_contract     = "eosio.token"_n;
    eosio::name        treasury_account   = "spade.treas"_n;
    eosio::checksum256 chain_id           = {};
    int64_t            min_ca_bond_units  = DEFAULT_MIN_CA_BOND_UNITS;
    uint64_t           next_notary_id     = 1ULL;
    bool               paused             = false;
    eosio::symbol      bond_symbol        = SPAX_SYMBOL;

    EOSLIB_SERIALIZE(
        cert_config,
        (admin_account)(qrandom_contract)(token_contract)(treasury_account)
        (chain_id)(min_ca_bond_units)(next_notary_id)(paused)(bond_symbol)
    )
};
using config_singleton = eosio::singleton<"config"_n, cert_config>;

struct [[eosio::table("keyrings")]] pqc_keyring_row {
    eosio::name           account                = {};
    uint8_t               slot_count             = 3U; // 2..5 rolling pairs
    uint8_t               threshold_k            = 2U; // 2..slot_count
    uint8_t               required_families      = static_cast<uint8_t>(pqc::FAMILY_MLDSA | pqc::FAMILY_WOTS_HASH);
    uint8_t               security_tier          = 0U;
    uint64_t              epoch                  = 1ULL;
    uint32_t              wots_next_index        = 0U;
    uint32_t              epoch_wots_min_index   = 0U;
    uint32_t              max_epoch_age_sec      = DEFAULT_EPOCH_AGE_SEC;
    uint32_t              max_epoch_uses         = 5U;
    uint32_t              epoch_uses             = 0U;
    std::vector<uint32_t> epoch_used_wots_leaves = {};
    eosio::checksum256    ring_merkle_root       = {};
    eosio::checksum256    last_qrng_challenge    = {};
    eosio::checksum256    last_verified_digest   = {};
    eosio::time_point_sec rotated_at             = {};
    eosio::time_point_sec expires_at             = {};
    uint8_t               status                 = static_cast<uint8_t>(ring_status::ACTIVE);
    bool                  quarantined_by_admin   = false;

    uint64_t primary_key() const { return account.value; }

    EOSLIB_SERIALIZE(
        pqc_keyring_row,
        (account)(slot_count)(threshold_k)(required_families)(security_tier)(epoch)
        (wots_next_index)(epoch_wots_min_index)(max_epoch_age_sec)(max_epoch_uses)(epoch_uses)
        (epoch_used_wots_leaves)(ring_merkle_root)(last_qrng_challenge)(last_verified_digest)
        (rotated_at)(expires_at)(status)(quarantined_by_admin)
    )
};
using keyrings_table = eosio::multi_index<"keyrings"_n, pqc_keyring_row>;

struct [[eosio::table("caescrow")]] ca_escrow_row {
    eosio::name   account       = {};
    int64_t       balance_units = 0LL;
    eosio::symbol bond_symbol   = SPAX_SYMBOL;

    uint64_t primary_key() const { return account.value; }

    EOSLIB_SERIALIZE(ca_escrow_row, (account)(balance_units)(bond_symbol))
};
using caescrow_table = eosio::multi_index<"caescrow"_n, ca_escrow_row>;

struct [[eosio::table("corpcas")]] corp_ca_row {
    eosio::name           corp_account         = {};
    std::string           org_namespace        = {};
    eosio::checksum256    root_ca_pubkey_hash  = {};
    uint8_t               security_tier        = 0U;
    int64_t               bonded_spax_units    = 0LL;
    int64_t               total_slashed_units  = 0LL;
    uint64_t              batches_published    = 0ULL;
    uint8_t               status               = static_cast<uint8_t>(ring_status::ACTIVE);
    eosio::time_point_sec registered_at        = {};
    eosio::symbol         bond_symbol          = SPAX_SYMBOL;
    bool                  quarantined_by_admin = false;
    uint32_t              workload_count       = 0U;   // distinct workloads ever bound (<= MAX_WORKLOADS_PER_CA)
    uint64_t              revoke_cursor        = 0ULL; // next batch_id to revoke after a slash (resumable cascade)

    uint64_t primary_key() const { return corp_account.value; }

    EOSLIB_SERIALIZE(
        corp_ca_row,
        (corp_account)(org_namespace)(root_ca_pubkey_hash)(security_tier)
        (bonded_spax_units)(total_slashed_units)(batches_published)(status)
        (registered_at)(bond_symbol)(quarantined_by_admin)(workload_count)(revoke_cursor)
    )
};
using corpcas_table = eosio::multi_index<"corpcas"_n, corp_ca_row>;

struct [[eosio::table("certbatches")]] cert_batch_row {
    uint64_t              batch_id          = 0ULL;
    eosio::name           corp_account      = {};
    eosio::checksum256    batch_merkle_root = {};
    uint32_t              leaf_count        = 0U;
    eosio::time_point_sec published_at      = {};
    eosio::time_point_sec valid_until       = {};
    bool                  revoked           = false;

    uint64_t primary_key() const { return batch_id; }

    EOSLIB_SERIALIZE(
        cert_batch_row,
        (batch_id)(corp_account)(batch_merkle_root)(leaf_count)(published_at)(valid_until)(revoked)
    )
};
using certbatches_table = eosio::multi_index<"certbatches"_n, cert_batch_row>;

struct [[eosio::table("workloads")]] workload_row {
    eosio::name           workload_account     = {};
    eosio::name           corp_account         = {};
    eosio::checksum256    enclave_pubkey_hash  = {};
    eosio::checksum256    guard_policy_hash    = {};
    eosio::time_point_sec valid_until          = {};
    uint8_t               status               = static_cast<uint8_t>(ring_status::ACTIVE);
    bool                  quarantined_by_admin = false;

    uint64_t primary_key() const { return workload_account.value; }
    uint64_t by_corp() const { return corp_account.value; }

    EOSLIB_SERIALIZE(
        workload_row,
        (workload_account)(corp_account)(enclave_pubkey_hash)(guard_policy_hash)
        (valid_until)(status)(quarantined_by_admin)
    )
};
using workloads_table = eosio::multi_index<
    "workloads"_n, workload_row,
    eosio::indexed_by<"bycorp"_n, eosio::const_mem_fun<workload_row, uint64_t, &workload_row::by_corp>>
>;

struct [[eosio::table("notarylog")]] notary_row {
    uint64_t              notary_id        = 0ULL;
    eosio::name           signer           = {};
    eosio::checksum256    artifact_hash    = {};
    eosio::checksum256    qrng_beacon_q    = {};
    uint32_t              beacon_block_num = 0U;
    eosio::checksum256    memo_hash        = {};
    eosio::time_point_sec notarized_at     = {};

    uint64_t primary_key() const { return notary_id; }

    EOSLIB_SERIALIZE(
        notary_row,
        (notary_id)(signer)(artifact_hash)(qrng_beacon_q)(beacon_block_num)(memo_hash)(notarized_at)
    )
};
using notarylog_table = eosio::multi_index<"notarylog"_n, notary_row>;

class [[eosio::contract("spade_cert")]] spade_cert_contract : public eosio::contract {
public:
    using contract::contract;

    [[eosio::on_notify("*::transfer")]]
    void on_transfer(eosio::name from, eosio::name to, eosio::asset quantity, std::string memo);

    [[eosio::action]]
    void init(
        eosio::name        admin_account,
        eosio::checksum256 chain_id,
        eosio::name        qrandom_contract,
        eosio::name        token_contract,
        eosio::name        treasury_account,
        int64_t            min_ca_bond_units
    );

    [[eosio::action]]
    void setsymbol(eosio::name admin, eosio::symbol bond_symbol);

    [[eosio::action]]
    void setpaused(eosio::name admin, bool paused);

    [[eosio::action]]
    void initring(
        eosio::name        account,
        uint8_t            slot_count,
        uint8_t            threshold_k,
        uint8_t            required_families,
        uint8_t            security_tier,
        uint32_t           max_epoch_age_sec,
        uint32_t           max_epoch_uses,
        eosio::checksum256 initial_ring_root,
        eosio::checksum256 initial_qrng_challenge
    );

    [[eosio::action]]
    void rotatering(
        eosio::name                  account,
        eosio::checksum256           new_ring_root,
        eosio::checksum256           next_qrng_challenge,
        std::vector<slot_proof_item> proofs,
        uint64_t                     beacon_id
    );

    [[eosio::action]]
    void verifyring(
        eosio::name                  account,
        eosio::checksum256           action_digest,
        std::vector<slot_proof_item> proofs
    );

    [[eosio::action]]
    void emergfreeze(eosio::name actor, eosio::name account, eosio::checksum256 reason_hash);

    [[eosio::action]]
    void regcorpca(
        eosio::name        corp_account,
        std::string        org_namespace,
        eosio::checksum256 root_ca_pubkey_hash,
        uint8_t            security_tier,
        int64_t            bond_units
    );

    [[eosio::action]]
    void pubcertbatch(
        eosio::name        corp_account,
        uint64_t           batch_id,
        eosio::checksum256 batch_merkle_root,
        uint32_t           leaf_count,
        uint32_t           valid_until_sec
    );

    [[eosio::action]]
    void revokebatch(eosio::name actor, eosio::name corp_account, uint64_t batch_id);

    // Resumable, bounded batch-revocation crank for a slashed (FROZEN) CA (`PQC-04`).
    [[eosio::action]]
    void cascaderev(eosio::name actor, eosio::name corp_account, uint32_t max_rows);

    // Read-only assertion: batch exists, is unrevoked, unexpired, and its CA is ACTIVE (`PQC-04`).
    [[eosio::action]]
    void checkbatch(eosio::name caller, eosio::name corp_account, uint64_t batch_id);

    // Withdraw unconsumed `caescrow` funds back to the depositor-beneficiary (`PQC-01`).
    [[eosio::action]]
    void withdrawesc(eosio::name account, eosio::asset quantity);

    [[eosio::action]]
    void bindworkload(
        eosio::name        corp_account,
        eosio::name        workload_account,
        eosio::checksum256 enclave_pubkey_hash,
        eosio::checksum256 guard_policy_hash,
        uint32_t           valid_until_sec
    );

    [[eosio::action]]
    void notarize(
        eosio::name        signer,
        eosio::checksum256 artifact_hash,
        eosio::checksum256 qrng_beacon_q,
        uint32_t           beacon_block_num,
        eosio::checksum256 memo_hash
    );

    [[eosio::action]]
    void notarize2(
        eosio::name        signer,
        eosio::checksum256 artifact_hash,
        eosio::checksum256 qrng_beacon_q,
        uint64_t           beacon_id,
        eosio::checksum256 memo_hash
    );

    [[eosio::action]]
    void quarantine(eosio::name actor, eosio::name target_account, uint8_t reason_code);

    [[eosio::action]]
    void unquarantine(eosio::name admin, eosio::name target_account);

    [[eosio::action]]
    void slashca(
        eosio::name        admin,
        eosio::name        corp_account,
        eosio::name        victim_account,
        int64_t            victim_loss_units,
        eosio::name        reporter_account,
        eosio::checksum256 evidence_hash
    );

private:
    void verify_multi_family_proofs(
        const cert_config&                  cfg,
        pqc_keyring_row&                    row,
        const eosio::checksum256&           digest,
        const std::vector<slot_proof_item>& proofs,
        bool                                allow_expired_for_rotation
    );

    // Revoke up to `max_rows` unrevoked batches of `corp_account` starting at `revoke_cursor`.
    uint32_t revoke_batches_chunk(corpcas_table& cas, corpcas_table::const_iterator ca_itr, uint32_t max_rows);

    // Cascade a CA status (QUARANTINED or FROZEN) onto its bound workloads (bounded by MAX_WORKLOADS_PER_CA).
    void cascade_workloads(eosio::name corp_account, uint8_t new_status, bool by_admin);
};

} // namespace spade_cert
