// SPDX-License-Identifier: Apache-2.0
// SP8DE Paradice v2 Quantum Entropy Pool, Non-Transferable Prepaid Utility Credits,
// Internal Schedule Utility Pricing, Mechanism C Treasury Burn, Two-Tier `QCicada`
// Hardware Registry (`hwbatches`), Persistent Stick Binding (`gensticks`), and
// Multi-Generator Entropy Beacon (`drawbeacon`) (`quant.random` / `qrandom_paradice`).
// Remediates SC-05, SC-06, SC-07, QRNG-03..10, HW-01, HW-03 while keeping frozen M8
// `qrandom` untouched and preserving 100% cross-contract struct ABI compatibility.
// Strictly integer arithmetic (__uint128_t); zero floating-point operations;
// strictly NO credit transfer action (prepaid non-transferable utility credits).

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
#include <paradice/ristretto255_dleq.hpp>

namespace external {

struct [[eosio::table("stat")]] currency_stats_view {
    eosio::asset supply;
    eosio::asset max_supply;
    eosio::name  issuer;

    uint64_t primary_key() const { return supply.symbol.code().raw(); }

    EOSLIB_SERIALIZE(currency_stats_view, (supply)(max_supply)(issuer))
};

using currency_stats_table = eosio::multi_index<"stat"_n, currency_stats_view>;

struct token_account_view {
    eosio::asset balance;

    uint64_t primary_key() const noexcept { return balance.symbol.code().raw(); }

    EOSLIB_SERIALIZE(token_account_view, (balance))
};

using token_accounts_view_table = eosio::multi_index<"accounts"_n, token_account_view>;

struct eosio_producer_view {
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

    EOSLIB_SERIALIZE_EXT(eosio_producer_view,
        (owner)(classical_key)(pq_block_key)(url)(location)(is_active)
        (has_finkey)(has_pq_finkey)(finalizer_bls_96b)(pq_raw_pk_1952b)(total_votes),
        (approved))
};

using eosio_producers_table = eosio::multi_index<"producers"_n, eosio_producer_view>;

struct eosio_voter_view {
    eosio::name              owner     = {};
    eosio::name              proxy     = {};
    std::vector<eosio::name> producers = {};
    int64_t                  staked    = 0LL;

    uint64_t primary_key() const noexcept { return owner.value; }

    EOSLIB_SERIALIZE(eosio_voter_view, (owner)(proxy)(producers)(staked))
};

using eosio_voters_table = eosio::multi_index<"voters"_n, eosio_voter_view>;

struct l1_guardian_view {
    uint64_t           guardian_id       = 0ULL;
    eosio::name        operator_account  = {};
    eosio::checksum256 frost_pubkey_32b  = {};
    int64_t            bond_spx          = 0LL;
    uint8_t            status            = 2U;
    uint64_t           dkg_epoch         = 1ULL;
    eosio::checksum256 bound_group_xonly = {};
    bool               ever_activated    = false;

    uint64_t primary_key() const noexcept { return guardian_id; }

    EOSLIB_SERIALIZE_EXT(l1_guardian_view,
        (guardian_id)(operator_account)(frost_pubkey_32b)(bond_spx)(status),
        (dkg_epoch)(bound_group_xonly)(ever_activated))
};

using l1_guardians_view_table = eosio::multi_index<"guardians"_n, l1_guardian_view>;

struct rex_amm_state_view {
    bool                  initialized          = false;
    int64_t               qrc_reserve          = 0LL;
    int64_t               spax_reserve         = 0LL;
    int64_t               total_lp_shares      = 0LL;
    uint16_t              fee_bps              = 30U;
    uint64_t              cum_qrc_price_q32    = 0ULL;
    uint64_t              cum_spax_price_q32   = 0ULL;
    eosio::time_point_sec last_twap_ts         = {};
    uint64_t              twap_qrc_per_spax_e8 = 0ULL;

    EOSLIB_SERIALIZE(
        rex_amm_state_view,
        (initialized)(qrc_reserve)(spax_reserve)(total_lp_shares)(fee_bps)
        (cum_qrc_price_q32)(cum_spax_price_q32)(last_twap_ts)(twap_qrc_per_spax_e8)
    )
};

using rex_amm_state_singleton = eosio::singleton<"ammstate"_n, rex_amm_state_view>;

struct eosio_global_view {
    uint64_t      total_activated_stake = 0ULL;
    eosio::name   core_symbol_contract  = "eosio.token"_n;
    eosio::symbol core_symbol           = eosio::symbol("SPAX", 4);
    uint32_t      max_ram_size_mb       = 65536U;
    bool          savanna_active        = false;
    uint64_t      policy_generation     = 0ULL;

    EOSLIB_SERIALIZE(
        eosio_global_view,
        (total_activated_stake)(core_symbol_contract)(core_symbol)(max_ram_size_mb)(savanna_active)(policy_generation)
    )
};

using eosio_global_singleton = eosio::singleton<"global"_n, eosio_global_view>;

struct eosio_valgate_view {
    bool    enforce_validator_bond     = false;
    int64_t min_validator_spax_units   = 1000000000LL;
    bool    enforce_operator_group_cap = false;
    uint8_t max_validators_per_group   = 1U;

    EOSLIB_SERIALIZE(
        eosio_valgate_view,
        (enforce_validator_bond)(min_validator_spax_units)
        (enforce_operator_group_cap)(max_validators_per_group)
    )
};

using eosio_valgate_singleton = eosio::singleton<"valgate"_n, eosio_valgate_view>;

struct eosio_prodmeta_view {
    eosio::name owner             = {};
    eosio::name operator_group_id = {};
    bool        slashed           = false;
    uint32_t    slash_count       = 0U;

    uint64_t primary_key() const noexcept { return owner.value; }

    EOSLIB_SERIALIZE(eosio_prodmeta_view, (owner)(operator_group_id)(slashed)(slash_count))
};

using eosio_prodmeta_table = eosio::multi_index<"prodmeta"_n, eosio_prodmeta_view>;

} // namespace external

namespace qrandom_paradice {

static constexpr eosio::symbol QRNG_SYMBOL                  = eosio::symbol("QRNG", 4);
static constexpr eosio::symbol SPX_SYMBOL                   = eosio::symbol("SPX", 4);
static constexpr eosio::symbol SPAX_SYMBOL                  = eosio::symbol("SPAX", 4);
static constexpr eosio::symbol QRC_SYMBOL                   = eosio::symbol("QRC", 4);

static constexpr int64_t  DEFAULT_QRC_BOOTSTRAP_RESERVE_CAP = 500000000000LL;  // 50,000,000.0000 QRC finite cap
static constexpr int64_t  QRC_SUPPLY_CEILING_UNITS          = 10000000000000LL;// 1,000,000,000.0000 QRC ceiling
static constexpr int64_t  SPAX_SUPPLY_CEILING_UNITS         = 88888888880000LL;// 8,888,888,888.0000 SPAX hard cap
static constexpr int64_t  MIN_DEAD_LP_SHARES                = 1000LL;          // Permanently locked dead LP shares
static constexpr uint32_t MIN_PRICE_STEP_INTERVAL_SEC       = 60U;             // Min 60s between random_price step updates
static constexpr uint32_t DEFAULT_REX_TWAP_MAX_STALE_SEC    = 3600U;           // 1h REX TWAP freshness window
static constexpr uint16_t QRC_BP_SHARE_BPS                  = 4500U;           // 45% active BPs + SPAX voter-stakers
static constexpr uint16_t QRC_GUARDIAN_SHARE_BPS            = 1000U;           // 10% threshold guardians
static constexpr uint16_t QRC_GEN_SHARE_BPS                 = 1500U;           // 15% QRNG generators (direct ticket sales)
static constexpr uint16_t QRC_JACKPOT_SHARE_BPS             = 1500U;           // 15% Hourly/Daily/Weekly jackpots
static constexpr uint16_t QRC_PERMANENT_BURN_BPS            = 1200U;           // 12% permanent QRC burn
static constexpr uint16_t QRC_BOOTSTRAP_RESERVE_BPS         = 300U;            // 3% finite protocol bootstrap reserve
static constexpr uint32_t V4_TICKET_PENDING_TTL_SEC         = 30U;             // R-30 v2.1 V4 ack window
static constexpr uint32_t V4_TICKET_REVEAL_WINDOW_SEC       = 30U;             // R-30 v2.1 V4 reveal window
static constexpr uint32_t PROBATION_MIN_DURATION_SEC        = 900U;            // 15 min probation gate
static constexpr uint32_t PROBATION_MIN_CLEAN_FRAMES        = 200U;            // >= 200 clean batch frames
static constexpr uint8_t  PROBATION_MIN_TICKET_CYCLES       = 3U;              // >= 3 clean ticket reveals
static constexpr uint16_t TICKET_POOL_MAX_PER_GEN_BPS       = 2500U;           // 25% per-generator cap
static constexpr uint16_t TICKET_POOL_MAX_PER_GROUP_BPS     = 4000U;           // 40% per-operator_group_id cap
static constexpr uint16_t DEFAULT_BP_COMMISSION_BPS         = 5000U;           // 50% default (= ceiling until BP lowers rate)
static constexpr uint16_t MAX_BP_COMMISSION_BPS             = 5000U;           // 50% max BP commission
static constexpr uint16_t MAX_BP_COMMISSION_STEP_BPS        = 1000U;           // max +10% BP commission increase per step
static constexpr uint32_t BP_COMMISSION_TIMELOCK_SEC        = 345600U;         // 96h (> 72h unbond hold + 24h exit window)
static constexpr uint16_t DEFAULT_VAULT_OP_CUT_BPS          = 8000U;           // 80% stick operator / 20% SPAX bond backers
static constexpr uint16_t MAX_VAULT_OP_CUT_BPS              = 9500U;           // Max 95% stick operator cut (>= 5% backer floor)
static constexpr uint16_t DEFAULT_AMM_FEE_BPS               = 30U;             // 0.30% QRC <-> SPAX AMM fee

static constexpr int64_t  DEFAULT_UTILITY_PRICE_UNITS       = 50000LL;        // "5.0000 QRNG" / default SPX price
static constexpr int64_t  MIN_RANDOM_PRICE_UNITS            = 100LL;          // "0.0100 QRNG"
static constexpr int64_t  MAX_RANDOM_PRICE_UNITS            = 10000000LL;     // "1000.0000 QRNG"
static constexpr int64_t  MIN_SPX_CREDIT_PRICE_UNITS        = 100LL;          // "0.0100 SPX"
static constexpr int64_t  MAX_SPX_CREDIT_PRICE_UNITS        = 1000000000LL;   // "100000.0000 SPX"
static constexpr int64_t  MIN_GENERATOR_STAKE_UNITS         = 1000000000LL;   // 100,000.0000 SPX
static constexpr int64_t  DEFAULT_DAILY_CAP_UNITS           = 10080000000LL;  // 1,008,000.0000 QRNG/day (R5)
static constexpr int64_t  DEFAULT_VAL_BASE_UNITS            = 60000000LL;     // 6,000.0000 QRNG/epoch (R4)
static constexpr uint64_t DEFAULT_DAILY_FAUCET_CREDIT_CAP   = 10000ULL;       // Max daily faucet promo credits
static constexpr uint32_t DEFAULT_POOL_UNCONSUMED_TTL_SEC   = 3600U;          // 1h TTL for ring-buffer pool eviction
static constexpr uint32_t MAX_PROMO_TTL_SEC                 = 2592000U;       // 30d max promotional TTL
static constexpr uint32_t MAX_FAUCET_PROMO_TTL_SEC          = 604800U;        // 7d max faucet promotional TTL
static constexpr uint32_t DEFAULT_ORACLE_STALE_SEC          = 900U;           // 15 minutes
static constexpr uint16_t DEFAULT_MAX_STEP_BPS              = 1500U;          // +/- 15%
static constexpr uint16_t MAX_BURN_SHARE_BPS                = 1000U;          // Hard <= 10% direct burn cap
static constexpr uint16_t DEFAULT_MECH_C_BURN_BPS           = 5000U;          // Mechanism C: 50% of 20% treasury = +10% burn
static constexpr uint16_t QUARANTINE_THRESHOLD_BPS          = 8000U;          // < 8000 -> auto-quarantine
static constexpr uint16_t RECOVERY_THRESHOLD_BPS            = 9000U;          // >= 9000 x 3 epochs -> recover
static constexpr uint8_t  RECOVERY_REQUIRED_EPOCHS          = 3U;

// SC-06 bounded RAM & batch submission constants
static constexpr uint32_t MAX_RANDPOOL_ROWS                 = 4096U;
static constexpr uint32_t MAX_RANDRESULTS_ROWS              = 2048U;
static constexpr uint32_t MAX_SUBMIT_BATCH_VALUES           = 256U;
static constexpr uint32_t TICKET_PENDING_TTL_SEC            = 10U;
static constexpr uint32_t TICKET_AVAILABLE_TTL_SEC          = 3600U;
static constexpr size_t   MAX_HWBATCH_MERKLE_DEPTH          = 32U;
static constexpr size_t   MIN_BEACON_DISTINCT_TICKETS       = 3U;
static constexpr size_t   MAX_BEACON_TICKETS                = 32U;
static constexpr uint32_t MIN_ADMIN_TIMELOCK_SEC            = 172800U;        // 48h mandatory governance timelock
static constexpr int64_t  MIN_SPX_ESCROW_UNITS              = 10000LL;        // >= 1.0000 SPX anti-dust escrow floor
static constexpr uint32_t BEACON_RETENTION_SEC              = 86400U;         // 24h retention before beacon/ticket prune
static constexpr uint32_t USED_QC51_TTL_SEC                 = 2592000U;       // 30d retention before pruneqc51 eviction (HW-LOW-01)

static constexpr uint8_t  STICK_ATTEST_DIRECT               = 1U;             // device_pubkey == stick_pubkey_r1
static constexpr uint8_t  STICK_ATTEST_ENCLAVE_BOUND        = 2U;             // host enclave key bound to stick_pubkey_r1

enum class oracle_mode_enum : uint8_t {
    INTERNAL_SCHEDULE = 0, // Paradice v2 default: deterministic on-chain utilization schedule, 0 external USD feeds
    LEGACY_PINNED     = 1  // Static governance-pinned utility price
};

enum class ticket_status_enum : uint8_t {
    AVAILABLE           = 0,
    COMMITTED           = 1,
    REVEALED            = 2,
    SLASHED_NONREVEAL   = 3,
    EXPIRED             = 4,
    PENDING_VERIFY      = 5,
    PROBATION_COMMITTED = 6,
    PROBATION_VERIFIED  = 7,
    RECOVERED_VERIFIED  = 8,
    FAULT_UNVERIFIED    = 9
};

enum class hw_batch_tier_enum : uint8_t {
    TIER1_BATCH_A_MERKLE = 1U, // Already-flashed locked OTP sticks: sorted-pair SHA-256 Merkle allowlist + live 0x51 sig
    TIER2_BATCH_B_CA_V2  = 2U  // New CA_V2 provisioned sticks: 72B <HBBI CA_V2 P-256 cert + live 0x51 sig
};

// NIST P-256 (secp256r1) group order N and floor(N / 2) in big-endian bytes for low-S check
static constexpr std::array<uint8_t, 32> P256_ORDER_BE = {
    0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x00U, 0x00U, 0x00U, 0x00U,
    0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
    0xBCU, 0xE6U, 0xFAU, 0xADU, 0xA7U, 0x17U, 0x9EU, 0x84U,
    0xF3U, 0xB9U, 0xCAU, 0xC2U, 0xFCU, 0x63U, 0x25U, 0x51U
};

static constexpr std::array<uint8_t, 32> P256_HALF_ORDER_BE = {
    0x7FU, 0xFFU, 0xFFU, 0xFFU, 0x80U, 0x00U, 0x00U, 0x00U,
    0x7FU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
    0xDEU, 0x73U, 0x7DU, 0x56U, 0xD3U, 0x8BU, 0xCFU, 0x42U,
    0x79U, 0xDCU, 0xE5U, 0x61U, 0x7EU, 0x31U, 0x92U, 0xA8U
};

// Ristretto255 prime group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian)
static constexpr std::array<uint8_t, 32> L_RISTRETTO_LE = {
    0xEDU, 0xD3U, 0xF5U, 0x5CU, 0x1AU, 0x63U, 0x12U, 0x58U,
    0xD6U, 0x9CU, 0xF7U, 0xA2U, 0xDEU, 0xF9U, 0xDEU, 0x14U,
    0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
    0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x10U
};

inline bool is_canonical_ristretto_scalar_le(const std::vector<uint8_t>& scalar_le) noexcept {
    if (scalar_le.size() != 32U) {
        return false;
    }
    for (int i = 31; i >= 0; --i) {
        const uint8_t a = scalar_le[static_cast<size_t>(i)];
        const uint8_t b = L_RISTRETTO_LE[static_cast<size_t>(i)];
        if (a < b) {
            return true;
        }
        if (a > b) {
            return false;
        }
    }
    return false;
}

inline int cmp_be32(const uint8_t* a, const uint8_t* b) noexcept {
    for (size_t i = 0U; i < 32U; ++i) {
        if (a[i] < b[i]) {
            return -1;
        }
        if (a[i] > b[i]) {
            return 1;
        }
    }
    return 0;
}

inline bool is_zero_be32(const uint8_t* a) noexcept {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < 32U; ++i) {
        acc |= a[i];
    }
    return acc == 0U;
}

// Shared NIST P-256 curve point check (`Y^2 == X^3 - 3X + B mod P`) from `ristretto255_dleq.hpp`
namespace p256_check = paradice::ristretto::p256_check;

// Pure-integer compressed NIST P-256 curve membership verification (`X < P` + Euler criterion)
inline bool is_valid_compressed_pub_r1(const eosio::public_key& pubkey) noexcept {
    const std::vector<char> packed = eosio::pack(pubkey);
    if (packed.size() != 34U || static_cast<uint8_t>(packed[0U]) != 1U) {
        return false;
    }
    const uint8_t prefix = static_cast<uint8_t>(packed[1U]);
    if (prefix != 0x02U && prefix != 0x03U) {
        return false;
    }
    const uint8_t* x_be = reinterpret_cast<const uint8_t*>(packed.data() + 2U);
    if (is_zero_be32(x_be)) {
        return false;
    }
    const auto x = p256_check::from_be32(x_be);
    if (p256_check::cmp256(x, p256_check::P256_P) >= 0) {
        return false;
    }
    // Compute rhs = X^3 + A*X + B mod P and verify Legendre symbol == 1 via Y = rhs^((P + 1) / 4) mod P
    const auto x2  = p256_check::mul_mod_p(x, x);
    const auto x3  = p256_check::mul_mod_p(x2, x);
    const auto ax  = p256_check::mul_mod_p(p256_check::P256_A, x);
    const auto rhs = p256_check::add_mod_p(p256_check::add_mod_p(x3, ax), p256_check::P256_B);
    const p256_check::u256_le zero_u256{};
    if (p256_check::cmp256(rhs, zero_u256) == 0) {
        return false;
    }
    // (P_256 + 1) / 4 = 0x3fffffffc0000000400000000000000000000000400000000000000000000000
    static constexpr p256_check::u256_le EXP_SQRT = {{
        0x0000000000000000ULL,
        0x0000000040000000ULL,
        0x4000000000000000ULL,
        0x3FFFFFFFC0000000ULL
    }};
    p256_check::u256_le res = {{1ULL, 0ULL, 0ULL, 0ULL}};
    p256_check::u256_le base = rhs;
    for (size_t limb = 0U; limb < 4U; ++limb) {
        uint64_t w = EXP_SQRT.w[limb];
        for (size_t bit = 0U; bit < 64U; ++bit) {
            if ((w & 1ULL) != 0ULL) {
                res = p256_check::mul_mod_p(res, base);
            }
            base = p256_check::mul_mod_p(base, base);
            w >>= 1U;
        }
    }
    const auto y2 = p256_check::mul_mod_p(res, res);
    return p256_check::cmp256(y2, rhs) == 0;
}

// On-chain NIST P-256 hardware signature verifier (`SIG_R1_` low-S + `assert_recover_key`)
inline void verify_p256_hw_signature(
    const eosio::checksum256& digest,
    const eosio::signature&   sig,
    const eosio::public_key&  expected_pubkey
) {
    const std::vector<char> packed_sig = eosio::pack(sig);
    const std::vector<char> packed_pk  = eosio::pack(expected_pubkey);
    eosio::check(packed_sig.size() == 66U, "hardware signature must be compact 65-byte R1 signature");
    eosio::check(packed_pk.size() == 34U, "hardware public_key must be compressed 33-byte key");
    eosio::check(static_cast<uint8_t>(packed_sig[0]) == 1U, "hardware signature must use NIST P-256 (R1)");
    eosio::check(static_cast<uint8_t>(packed_pk[0]) == 1U, "hardware public_key must use NIST P-256 (PUB_R1)");

    const uint8_t hdr = static_cast<uint8_t>(packed_sig[1]);
    eosio::check(hdr >= 31U && hdr <= 34U, "invalid compact R1 recovery header byte");

    const uint8_t* r_be = reinterpret_cast<const uint8_t*>(packed_sig.data() + 2);
    const uint8_t* s_be = reinterpret_cast<const uint8_t*>(packed_sig.data() + 34);
    eosio::check(!is_zero_be32(r_be) && cmp_be32(r_be, P256_ORDER_BE.data()) < 0, "P-256 r out of range");
    eosio::check(!is_zero_be32(s_be) && cmp_be32(s_be, P256_HALF_ORDER_BE.data()) <= 0, "non-canonical high-S P-256 signature rejected");

    eosio::assert_recover_key(digest, sig, expected_pubkey);
}

// ============================================================================
// Two-Tier `QCicada` Hardware Registry & Multi-Generator Beacon Helpers
// ============================================================================
inline void write_u32_le_hdr(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

inline void write_u64_le_hdr(uint8_t* dst, uint64_t v) noexcept {
    for (size_t i = 0U; i < 8U; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (8U * i)) & 0xFFULL);
    }
}

inline uint64_t read_u64_le_hdr(const uint8_t* src) noexcept {
    uint64_t v = 0ULL;
    for (size_t i = 0U; i < 8U; ++i) {
        v |= static_cast<uint64_t>(src[i]) << (8U * i);
    }
    return v;
}

inline eosio::checksum256 hash_pubkey_r1(const eosio::public_key& pk) {
    const auto packed = eosio::pack(pk);
    return eosio::sha256(packed.data(), static_cast<uint32_t>(packed.size()));
}

// Tier-1 Batch-A leaf:
// SHA256("SP8DE_HWBATCH_LEAF_V1:" || batch_id_u64_le || serial_u32_le || hw_major_u8 || hw_minor_u8 || raw_pubkey_64b)
inline eosio::checksum256 compute_hwbatch_leaf_v1(
    uint64_t                    batch_id,
    uint32_t                    device_serial,
    uint8_t                     hw_major,
    uint8_t                     hw_minor,
    const std::vector<uint8_t>& raw_pubkey_64b
) {
    eosio::check(raw_pubkey_64b.size() == 64U, "raw_pubkey_64b must be exact 64 bytes (X_be32 || Y_be32)");
    static constexpr char TAG[] = "SP8DE_HWBATCH_LEAF_V1:"; // 22 bytes
    uint8_t buf[22U + 8U + 4U + 1U + 1U + 64U] = {0U};
    static_assert(sizeof(buf) == 100U, "SP8DE_HWBATCH_LEAF_V1 preimage must be 100 bytes");
    std::memcpy(buf + 0U, TAG, 22U);
    write_u64_le_hdr(buf + 22U, batch_id);
    write_u32_le_hdr(buf + 30U, device_serial);
    buf[34U] = hw_major;
    buf[35U] = hw_minor;
    std::memcpy(buf + 36U, raw_pubkey_64b.data(), 64U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline bool verify_sorted_merkle_sha256(
    const eosio::checksum256&              leaf,
    const std::vector<eosio::checksum256>& proof,
    const eosio::checksum256&              expected_root
) {
    if (proof.size() > MAX_HWBATCH_MERKLE_DEPTH) {
        return false;
    }
    auto cur = leaf.extract_as_byte_array();
    for (const auto& sib_cs : proof) {
        const auto sib = sib_cs.extract_as_byte_array();
        uint8_t pair_buf[64U] = {0U};
        if (cur <= sib) {
            std::memcpy(pair_buf + 0U,  cur.data(), 32U);
            std::memcpy(pair_buf + 32U, sib.data(), 32U);
        } else {
            std::memcpy(pair_buf + 0U,  sib.data(), 32U);
            std::memcpy(pair_buf + 32U, cur.data(), 32U);
        }
        cur = eosio::sha256(reinterpret_cast<const char*>(pair_buf), 64U).extract_as_byte_array();
    }
    return eosio::checksum256(cur) == expected_root;
}

// Canonical 72B `<HBBI` certificate payload: (0_u16_le, hw_major_u8, hw_minor_u8, serial_u32_le) + raw_pubkey_64b
inline std::vector<uint8_t> pack_hbbi_cert_72b(
    uint8_t                     hw_major,
    uint8_t                     hw_minor,
    uint32_t                    device_serial,
    const std::vector<uint8_t>& raw_pubkey_64b
) {
    eosio::check(hw_major > 0U, "hw_major must be >= 1 (legacy <HHI hw_major == 0 rejected)");
    eosio::check(device_serial > 0U, "device_serial must be positive");
    eosio::check(raw_pubkey_64b.size() == 64U, "raw_pubkey_64b must be 64 bytes");
    std::vector<uint8_t> cert(72U, 0U);
    cert[0U] = 0U;
    cert[1U] = 0U;
    cert[2U] = hw_major;
    cert[3U] = hw_minor;
    write_u32_le_hdr(cert.data() + 4U, device_serial);
    std::memcpy(cert.data() + 8U, raw_pubkey_64b.data(), 64U);
    return cert;
}

inline eosio::checksum256 make_gen_bind_nonce_32b(
    uint64_t                  monotonic_seq,
    const eosio::checksum256& salt_24b = {}
) {
    std::array<uint8_t, 32> out = salt_24b.extract_as_byte_array();
    write_u64_le_hdr(out.data(), monotonic_seq);
    return eosio::checksum256(out);
}

inline uint64_t extract_gen_bind_nonce_seq(const eosio::checksum256& nonce_32b) noexcept {
    const auto arr = nonce_32b.extract_as_byte_array();
    return read_u64_le_hdr(arr.data());
}

inline eosio::checksum256 compute_gen_bind_digest_v1(
    eosio::name               contract_self,
    eosio::name               owner,
    uint32_t                  device_serial,
    const eosio::checksum256& nonce_32b
) {
    static constexpr char TAG[] = "SP8DE_GEN_BIND_V1:"; // 18 bytes
    uint8_t buf[18U + 8U + 8U + 4U + 32U] = {0U};
    static_assert(sizeof(buf) == 70U, "SP8DE_GEN_BIND_V1 preimage must be 70 bytes");
    std::memcpy(buf + 0U, TAG, 18U);
    write_u64_le_hdr(buf + 18U, contract_self.value);
    write_u64_le_hdr(buf + 26U, owner.value);
    write_u32_le_hdr(buf + 34U, device_serial);
    const auto n_arr = nonce_32b.extract_as_byte_array();
    std::memcpy(buf + 38U, n_arr.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Chain-bound live 0x51 hardware possession digest (`[SC-HIGH-02]`):
// SHA256("SP8DE_QRNG_BIND_V3" (18B) || chain_id_32b || self_u64_le || owner_u64_le || serial_u32_le || nonce_32b)
inline eosio::checksum256 compute_qrng_bind_digest_v3(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               owner,
    uint32_t                  device_serial,
    const eosio::checksum256& nonce_32b
) {
    static constexpr char TAG[] = "SP8DE_QRNG_BIND_V3"; // 18 bytes
    uint8_t buf[18U + 32U + 8U + 8U + 4U + 32U] = {0U};
    static_assert(sizeof(buf) == 102U, "SP8DE_QRNG_BIND_V3 preimage must be 102 bytes");
    std::memcpy(buf + 0U, TAG, 18U);
    const auto cid_arr = chain_id.extract_as_byte_array();
    std::memcpy(buf + 18U, cid_arr.data(), 32U);
    write_u64_le_hdr(buf + 50U, contract_self.value);
    write_u64_le_hdr(buf + 58U, owner.value);
    write_u32_le_hdr(buf + 66U, device_serial);
    const auto n_arr = nonce_32b.extract_as_byte_array();
    std::memcpy(buf + 70U, n_arr.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline eosio::public_key make_compressed_r1_pubkey_from_raw64(
    const std::vector<uint8_t>& raw_pubkey_64b
) {
    eosio::check(raw_pubkey_64b.size() == 64U, "raw_pubkey_64b must be exact 64 bytes (X_be32 || Y_be32)");
    eosio::check(
        p256_check::is_valid_raw64_point(raw_pubkey_64b.data()),
        "raw_pubkey_64b coordinates do not lie on NIST P-256 curve"
    );
    eosio::public_key pk{};
    pk.curve   = 1U;
    pk.data[0] = ((raw_pubkey_64b[63U] & 1U) != 0U) ? 0x03U : 0x02U;
    std::memcpy(pk.data.data() + 1U, raw_pubkey_64b.data(), 32U);
    return pk;
}

inline uint32_t count_distinct_bytes_32b(const uint8_t* bytes32) noexcept {
    uint8_t seen[256U] = {0U};
    uint32_t count = 0U;
    for (size_t i = 0U; i < 32U; ++i) {
        const uint8_t b = bytes32[i];
        if (seen[b] == 0U) {
            seen[b] = 1U;
            ++count;
        }
    }
    return count;
}

// DevReg Protocol CA Enclave Voucher (`reggenhw2` & `rekeygen` co-attestation):
// SHA256("SP8DE_ENCLAVE_VOUCHER_V1" (24B) || chain_id_32b || self_u64_le || owner_u64_le ||
//        serial_u32_le || stick_comp33 || enclave_comp33) -> 142B preimage
inline eosio::checksum256 compute_enclave_voucher_digest_v1(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               owner,
    uint32_t                  device_serial,
    const eosio::public_key&  stick_pubkey_r1,
    const eosio::public_key&  enclave_pubkey_r1
) {
    const std::vector<char> pk_stick = eosio::pack(stick_pubkey_r1);
    const std::vector<char> pk_encl  = eosio::pack(enclave_pubkey_r1);
    eosio::check(
        pk_stick.size() == 34U && static_cast<uint8_t>(pk_stick[0U]) == 1U,
        "stick_pubkey_r1 must be compressed PUB_R1"
    );
    eosio::check(
        pk_encl.size() == 34U &&
        static_cast<uint8_t>(pk_encl[0U]) == 1U &&
        (static_cast<uint8_t>(pk_encl[1U]) == 0x02U || static_cast<uint8_t>(pk_encl[1U]) == 0x03U) &&
        !is_zero_be32(reinterpret_cast<const uint8_t*>(pk_encl.data() + 2U)),
        "enclave_pubkey must be compressed PUB_R1"
    );
    static constexpr char TAG[] = "SP8DE_ENCLAVE_VOUCHER_V1"; // 24 bytes
    uint8_t buf[24U + 32U + 8U + 8U + 4U + 33U + 33U] = {0U};
    static_assert(sizeof(buf) == 142U, "SP8DE_ENCLAVE_VOUCHER_V1 preimage must be 142 bytes");
    std::memcpy(buf + 0U, TAG, 24U);
    const auto cid_arr = chain_id.extract_as_byte_array();
    std::memcpy(buf + 24U, cid_arr.data(), 32U);
    write_u64_le_hdr(buf + 56U, contract_self.value);
    write_u64_le_hdr(buf + 64U, owner.value);
    write_u32_le_hdr(buf + 72U, device_serial);
    std::memcpy(buf + 76U,  pk_stick.data() + 1U, 33U);
    std::memcpy(buf + 109U, pk_encl.data()  + 1U, 33U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), static_cast<uint32_t>(sizeof(buf)));
}

// Host Enclave Binding Proof over live 0x51 frame digest (`reggenhw2` Phase 6A):
// SHA256("SP8DE_QRNG_ENCLAVE_BIND_V1" (26B) || chain_id_32b || self_u64_le || owner_u64_le ||
//        chip_id_u64_le || serial_u32_le || stick_comp33 || nonce_32b || qc51_digest_32b) -> 183B preimage
inline eosio::checksum256 compute_qrng_enclave_bind_digest_v1(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               owner,
    uint64_t                  chip_id,
    uint32_t                  device_serial,
    const eosio::public_key&  stick_pubkey_r1,
    const eosio::checksum256& nonce_32b,
    const eosio::checksum256& qc51_digest
) {
    const std::vector<char> pk_stick = eosio::pack(stick_pubkey_r1);
    eosio::check(
        pk_stick.size() == 34U && static_cast<uint8_t>(pk_stick[0U]) == 1U,
        "stick_pubkey_r1 must be compressed PUB_R1"
    );
    static constexpr char TAG[] = "SP8DE_QRNG_ENCLAVE_BIND_V1"; // 26 bytes
    uint8_t buf[26U + 32U + 8U + 8U + 8U + 4U + 33U + 32U + 32U] = {0U};
    static_assert(sizeof(buf) == 183U, "SP8DE_QRNG_ENCLAVE_BIND_V1 preimage must be 183 bytes");
    std::memcpy(buf + 0U, TAG, 26U);
    const auto cid_arr  = chain_id.extract_as_byte_array();
    const auto n_arr    = nonce_32b.extract_as_byte_array();
    const auto qc51_arr = qc51_digest.extract_as_byte_array();
    std::memcpy(buf + 26U, cid_arr.data(), 32U);
    write_u64_le_hdr(buf + 58U, contract_self.value);
    write_u64_le_hdr(buf + 66U, owner.value);
    write_u64_le_hdr(buf + 74U, chip_id);
    write_u32_le_hdr(buf + 82U, device_serial);
    std::memcpy(buf + 86U,  pk_stick.data() + 1U, 33U);
    std::memcpy(buf + 119U, n_arr.data(), 32U);
    std::memcpy(buf + 151U, qc51_arr.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), static_cast<uint32_t>(sizeof(buf)));
}

// QRNG-04 Hardened Enclave Rotation PoP digest (`rekeygen`):
// SHA256("SP8DE_REKEYGEN_V2" (17B) || chain_id_32b || self_u64_le || owner_u64_le ||
//        serial_u32_le || stick_comp33 || nonce_32b || qc51_digest_32b) -> 166B preimage
inline eosio::checksum256 compute_rekeygen_pop_digest_v2(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               owner,
    uint32_t                  device_serial,
    const eosio::public_key&  stick_pubkey_r1,
    const eosio::checksum256& nonce_32b,
    const eosio::checksum256& qc51_digest
) {
    const std::vector<char> pk_stick = eosio::pack(stick_pubkey_r1);
    eosio::check(
        pk_stick.size() == 34U && static_cast<uint8_t>(pk_stick[0U]) == 1U,
        "stick_pubkey_r1 must be compressed PUB_R1"
    );
    static constexpr char TAG[] = "SP8DE_REKEYGEN_V2"; // 17 bytes
    uint8_t buf[17U + 32U + 8U + 8U + 4U + 33U + 32U + 32U] = {0U};
    static_assert(sizeof(buf) == 166U, "SP8DE_REKEYGEN_V2 preimage must be 166 bytes");
    std::memcpy(buf + 0U, TAG, 17U);
    const auto cid_arr  = chain_id.extract_as_byte_array();
    const auto n_arr    = nonce_32b.extract_as_byte_array();
    const auto qc51_arr = qc51_digest.extract_as_byte_array();
    std::memcpy(buf + 17U, cid_arr.data(), 32U);
    write_u64_le_hdr(buf + 49U, contract_self.value);
    write_u64_le_hdr(buf + 57U, owner.value);
    write_u32_le_hdr(buf + 65U, device_serial);
    std::memcpy(buf + 69U,  pk_stick.data() + 1U, 33U);
    std::memcpy(buf + 102U, n_arr.data(), 32U);
    std::memcpy(buf + 134U, qc51_arr.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), static_cast<uint32_t>(sizeof(buf)));
}

// HW-03 Chain/Contract/Generator/Chip-Bound Batch Submission Digest (`SP8DE_QCICADA_SUBMISSION_V2`):
// SHA256("SP8DE_QCICADA_SUBMISSION_V2" (27B) || chain_id_32b || self_u64_le || generator_u64_le ||
//        chip_id_u64_le || seq_num_u64_le || count_u32_le || values_le16 || frame_digest_32b)
inline eosio::checksum256 compute_batch_hw_digest_v2(
    const eosio::checksum256&    chain_id,
    eosio::name                  contract_self,
    eosio::name                  generator,
    uint64_t                     chip_id,
    uint64_t                     seq_num,
    const std::vector<uint16_t>& values,
    const eosio::checksum256&    frame_digest
) {
    static constexpr char TAG[] = "SP8DE_QCICADA_SUBMISSION_V2"; // 27 bytes
    std::vector<uint8_t> buf(27U + 32U + 8U + 8U + 8U + 8U + 4U + (2U * values.size()) + 32U, 0U);
    std::memcpy(buf.data(), TAG, 27U);
    const auto cid_arr = chain_id.extract_as_byte_array();
    std::memcpy(buf.data() + 27U, cid_arr.data(), 32U);
    write_u64_le_hdr(buf.data() + 59U, contract_self.value);
    write_u64_le_hdr(buf.data() + 67U, generator.value);
    write_u64_le_hdr(buf.data() + 75U, chip_id);
    write_u64_le_hdr(buf.data() + 83U, seq_num);
    write_u32_le_hdr(buf.data() + 91U, static_cast<uint32_t>(values.size()));
    size_t off = 95U;
    for (uint16_t v : values) {
        buf[off]      = static_cast<uint8_t>(v & 0xFFU);
        buf[off + 1U] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
        off += 2U;
    }
    const auto fd = frame_digest.extract_as_byte_array();
    std::memcpy(buf.data() + off, fd.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

// Multi-generator unpredictability beacon:
// SHA256("SP8DE_QRNG_BEACON_V2" || t_1 || ... || t_k || context_32b)
inline eosio::checksum256 compute_qrng_beacon_v2(
    const std::vector<eosio::checksum256>& tickets_32b,
    const eosio::checksum256&              context_32b
) {
    eosio::check(
        tickets_32b.size() >= MIN_BEACON_DISTINCT_TICKETS && tickets_32b.size() <= MAX_BEACON_TICKETS,
        "beacon requires 3..32 distinct generator tickets"
    );
    static constexpr char TAG[] = "SP8DE_QRNG_BEACON_V2"; // 20 bytes
    std::vector<uint8_t> buf(20U + 32U * tickets_32b.size() + 32U, 0U);
    std::memcpy(buf.data(), TAG, 20U);
    size_t off = 20U;
    for (const auto& t : tickets_32b) {
        const auto tb = t.extract_as_byte_array();
        std::memcpy(buf.data() + off, tb.data(), 32U);
        off += 32U;
    }
    const auto cb = context_32b.extract_as_byte_array();
    std::memcpy(buf.data() + off, cb.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

// Per-ticket guardian committee commitment digest (`committkt5` anti-mismatch guard):
// SHA256("SP8DE_TKT_COMM_HASH_V1" (22B) || LE64(g_0.value) || ... || LE64(g_{m-1}.value))
inline eosio::checksum256 compute_committee_hash(const std::vector<eosio::name>& sorted_comm) {
    std::vector<eosio::name> canon = sorted_comm;
    std::sort(canon.begin(), canon.end());
    static constexpr char TAG[] = "SP8DE_TKT_COMM_HASH_V1"; // 22 bytes
    std::vector<uint8_t> buf(22U + 8U * canon.size(), 0U);
    std::memcpy(buf.data(), TAG, 22U);
    size_t off = 22U;
    for (const auto& g : canon) {
        write_u64_le_hdr(buf.data() + off, g.value);
        off += 8U;
    }
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

struct gen_quality_input {
    eosio::name owner           = {};
    uint16_t    quality_raw_bps = 0;
    bool        hard_fault      = false;

    EOSLIB_SERIALIZE(gen_quality_input, (owner)(quality_raw_bps)(hard_fault))
};

class [[eosio::contract("qrandom_paradice")]] qrandom_paradice_contract : public eosio::contract {
public:
    using eosio::contract::contract;

    // Cross-contract binary ABI layout FROZEN (read by spadegov, paradice, spade_cert)
    struct [[eosio::table("config")]] qrandom_config {
        eosio::name        admin_account           = "spade.admin"_n;
        eosio::name        verifier_account        = "spade.verif"_n;
        eosio::name        treasury_account        = "spade.treas"_n;
        eosio::name        faucet_account          = "spade.faucet"_n;
        eosio::name        token_contract          = "quant.token"_n;
        eosio::name        spx_token_contract      = "eosio.token"_n;
        eosio::name        paradice_contract       = "paradice.app"_n;
        eosio::checksum256 chain_id                = {};
        eosio::asset       random_price            = eosio::asset(DEFAULT_UTILITY_PRICE_UNITS, QRNG_SYMBOL);
        uint16_t           gen_share_bps           = 4000; // 40% generator pool
        uint16_t           val_share_bps           = 3000; // 30% validator pool
        uint16_t           treasury_share_bps      = 2000; // 20% gross treasury (50% retired via Mechanism C -> 10% net)
        uint16_t           burn_share_bps          = 1000; // 10% direct burn (hard-capped <= 1000 bps)
        uint16_t           mech_c_burn_bps         = DEFAULT_MECH_C_BURN_BPS; // 50% of treasury inflow retired
        uint8_t            threshold_t             = 3U;
        uint8_t            ticket_ack_quorum       = 5U;
        int64_t            daily_mint_cap_units    = DEFAULT_DAILY_CAP_UNITS;
        int64_t            val_base_epoch_units    = DEFAULT_VAL_BASE_UNITS;
        int64_t            minted_utc_today        = 0;
        uint32_t           current_utc_day         = 0;
        uint64_t           current_epoch_id        = 1;
        int64_t            epoch_fee_pool_units    = 0;
        int64_t            cumulative_burned_units = 0;
        int64_t            mech_c_burned_units     = 0;
        uint64_t           next_pool_id            = 1;
        uint64_t           consume_cursor          = 1;
        uint64_t           unconsumed_count        = 0;
        uint32_t           active_pool_rows        = 0;
        uint32_t           active_result_rows      = 0;
        uint64_t           next_ticket_id          = 1;
        uint64_t           next_beacon_id          = 1;
        uint8_t            oracle_mode             = static_cast<uint8_t>(oracle_mode_enum::INTERNAL_SCHEDULE);
        bool               paused                  = false;

        EOSLIB_SERIALIZE(
            qrandom_config,
            (admin_account)(verifier_account)(treasury_account)(faucet_account)(token_contract)
            (spx_token_contract)(paradice_contract)(chain_id)(random_price)
            (gen_share_bps)(val_share_bps)(treasury_share_bps)(burn_share_bps)
            (mech_c_burn_bps)(threshold_t)(ticket_ack_quorum)
            (daily_mint_cap_units)(val_base_epoch_units)(minted_utc_today)(current_utc_day)
            (current_epoch_id)(epoch_fee_pool_units)(cumulative_burned_units)(mech_c_burned_units)
            (next_pool_id)(consume_cursor)(unconsumed_count)(active_pool_rows)(active_result_rows)
            (next_ticket_id)(next_beacon_id)(oracle_mode)(paused)
        )
    };

    struct [[eosio::table("pricecfg")]] price_config {
        uint8_t                  oracle_mode         = static_cast<uint8_t>(oracle_mode_enum::INTERNAL_SCHEDULE);
        eosio::asset             base_schedule_price = eosio::asset(DEFAULT_UTILITY_PRICE_UNITS, QRNG_SYMBOL);
        uint32_t                 target_pool_depth   = 2048U;
        uint32_t                 max_staleness_sec   = DEFAULT_ORACLE_STALE_SEC;
        uint16_t                 max_step_bps        = DEFAULT_MAX_STEP_BPS;
        int64_t                  min_price_units     = MIN_RANDOM_PRICE_UNITS;
        int64_t                  max_price_units     = MAX_RANDOM_PRICE_UNITS;
        eosio::time_point_sec    last_price_update   = {};
        std::vector<eosio::name> authorized_oracles  = {};

        EOSLIB_SERIALIZE(
            price_config,
            (oracle_mode)(base_schedule_price)(target_pool_depth)(max_staleness_sec)(max_step_bps)
            (min_price_units)(max_price_units)(last_price_update)(authorized_oracles)
        )
    };

    // QRNG-03 & QRNG-09: Companion singleton decoupling SPX utility credit pricing from QRNG schedule
    // units, capping daily faucet promotional issuance, and governing randpool ring-buffer TTL eviction.
    struct [[eosio::table("spxpricecfg")]] spx_price_config {
        eosio::asset spx_credit_price        = eosio::asset(DEFAULT_UTILITY_PRICE_UNITS, SPX_SYMBOL);
        uint64_t     daily_faucet_credit_cap = DEFAULT_DAILY_FAUCET_CREDIT_CAP;
        uint64_t     faucet_issued_utc_today = 0ULL;
        uint32_t     faucet_utc_day          = 0U;
        uint32_t     pool_unconsumed_ttl_sec = DEFAULT_POOL_UNCONSUMED_TTL_SEC;

        EOSLIB_SERIALIZE(
            spx_price_config,
            (spx_credit_price)(daily_faucet_credit_cap)(faucet_issued_utc_today)
            (faucet_utc_day)(pool_unconsumed_ttl_sec)
        )
    };

    struct [[eosio::table("oracles")]] oracle_feed {
        eosio::name           oracle                = {};
        uint64_t              qrng_per_1000_credits = 0;
        eosio::time_point_sec updated_at            = {};

        uint64_t primary_key() const { return oracle.value; }

        EOSLIB_SERIALIZE(oracle_feed, (oracle)(qrng_per_1000_credits)(updated_at))
    };

    struct [[eosio::table("hwbatches")]] hw_batch_info {
        uint64_t              batch_id         = 0ULL;
        uint8_t               tier             = static_cast<uint8_t>(hw_batch_tier_enum::TIER1_BATCH_A_MERKLE);
        eosio::checksum256    merkle_root      = {};
        eosio::public_key     ca_v2_pubkey     = {};
        uint32_t              device_count     = 0U;
        uint32_t              registered_count = 0U;
        uint64_t              last_bind_nonce  = 0ULL;
        bool                  active           = true;
        eosio::time_point_sec published_at     = {};
        std::string           batch_label      = "";

        uint64_t primary_key() const { return batch_id; }

        EOSLIB_SERIALIZE(
            hw_batch_info,
            (batch_id)(tier)(merkle_root)(ca_v2_pubkey)(device_count)
            (registered_count)(last_bind_nonce)(active)(published_at)(batch_label)
        )
    };

    // Cross-contract binary ABI layout FROZEN
    struct [[eosio::table("generators")]] generator_info {
        eosio::name        owner              = {};
        uint64_t           chip_id            = 0;
        eosio::public_key  device_pubkey      = {};
        uint32_t           device_serial      = 0;
        int64_t            staked_spx_units   = 0;
        uint64_t           last_seq_num       = 0;
        uint64_t           accepted_in_epoch  = 0;
        uint64_t           lifetime_accepted  = 0;
        uint16_t           quality_raw_bps    = 10000;
        uint16_t           quality_eff_bps    = 10000;
        uint8_t            recovery_streak    = 0;
        bool               quarantined        = false;
        uint64_t           last_quality_epoch = 0;
        eosio::checksum256 last_report_hash   = {};
        eosio::asset       unclaimed_rewards  = eosio::asset(0, QRNG_SYMBOL);

        uint64_t primary_key() const { return owner.value; }
        eosio::checksum256 by_pubkey() const {
            return hash_pubkey_r1(device_pubkey);
        }
        uint64_t by_chip() const { return chip_id; }
        uint64_t by_serial() const { return static_cast<uint64_t>(device_serial); }

        EOSLIB_SERIALIZE(
            generator_info,
            (owner)(chip_id)(device_pubkey)(device_serial)(staked_spx_units)(last_seq_num)
            (accepted_in_epoch)(lifetime_accepted)(quality_raw_bps)(quality_eff_bps)
            (recovery_streak)(quarantined)(last_quality_epoch)(last_report_hash)(unclaimed_rewards)
        )
    };

    // QRNG-04 & HW-01: Immutable physical QCicada stick key binding per generator (`gensticks`)
    struct [[eosio::table("gensticks")]] gen_stick_row {
        eosio::name       owner             = {};
        eosio::public_key stick_pubkey_r1   = {};
        uint64_t          batch_id          = 0ULL;
        uint8_t           stick_attest_mode = STICK_ATTEST_DIRECT;
        uint32_t          device_serial     = 0U;

        uint64_t primary_key() const { return owner.value; }
        eosio::checksum256 by_stick_pubkey() const {
            return hash_pubkey_r1(stick_pubkey_r1);
        }

        EOSLIB_SERIALIZE(
            gen_stick_row,
            (owner)(stick_pubkey_r1)(batch_id)(stick_attest_mode)(device_serial)
        )
    };

    struct [[eosio::table("validators")]] validator_info {
        eosio::name  producer          = {};
        uint32_t     blocks_in_epoch   = 0;
        eosio::asset unclaimed_rewards = eosio::asset(0, QRNG_SYMBOL);

        uint64_t primary_key() const { return producer.value; }

        EOSLIB_SERIALIZE(validator_info, (producer)(blocks_in_epoch)(unclaimed_rewards))
    };

    // Validator-published ML-KEM-768 share-encryption keys (V3 ticket format).
    // Separate table rather than extending validator_info: zero serialization-migration
    // risk for existing rows, and encryption-key rotation is independent of epoch registration.
    struct [[eosio::table("valkeys")]] validator_key_row {
        eosio::name           producer   = {};
        std::vector<uint8_t>  mlkem_ek   = {};
        eosio::time_point_sec updated_at = {};

        uint64_t primary_key() const { return producer.value; }

        EOSLIB_SERIALIZE(validator_key_row, (producer)(mlkem_ek)(updated_at))
    };

    // Cross-contract binary ABI layout FROZEN
    struct [[eosio::table("randpool")]] randpool_entry {
        uint64_t              pool_id       = 0;
        eosio::name           generator     = {};
        uint64_t              generator_seq = 0;
        uint16_t              qvalue        = 0;
        eosio::checksum256    digest        = {};
        eosio::time_point_sec submitted_at  = {};
        bool                  consumed      = false;

        uint64_t primary_key() const { return pool_id; }
        uint64_t by_consumed() const { return consumed ? 1ULL : 0ULL; }

        EOSLIB_SERIALIZE(
            randpool_entry,
            (pool_id)(generator)(generator_seq)(qvalue)(digest)(submitted_at)(consumed)
        )
    };

    // Cross-contract binary ABI layout FROZEN (paid non-expiring utility credits)
    struct [[eosio::table("credits")]] credit_account {
        eosio::name           owner             = {};
        uint64_t              balance_credits   = 0;
        uint64_t              lifetime_issued   = 0;
        uint64_t              lifetime_redeemed = 0;
        uint64_t              lifetime_expired  = 0;
        eosio::time_point_sec expires_at        = {};
        bool                  frozen            = false;

        uint64_t primary_key() const { return owner.value; }

        EOSLIB_SERIALIZE(
            credit_account,
            (owner)(balance_credits)(lifetime_issued)(lifetime_redeemed)
            (lifetime_expired)(expires_at)(frozen)
        )
    };

    // QRNG-05: Isolated promotional/faucet utility credits table (`promocreds`),
    // ensuring `issuecred` and `expirecred` NEVER contaminate paid `credits` or strand `credledger` backing!
    struct [[eosio::table("promocreds")]] promo_credit_row {
        eosio::name           owner                   = {};
        uint64_t              promo_balance_credits   = 0ULL;
        uint64_t              lifetime_promo_issued   = 0ULL;
        uint64_t              lifetime_promo_redeemed = 0ULL;
        uint64_t              lifetime_promo_expired  = 0ULL;
        eosio::time_point_sec expires_at              = {};

        uint64_t primary_key() const { return owner.value; }

        EOSLIB_SERIALIZE(
            promo_credit_row,
            (owner)(promo_balance_credits)(lifetime_promo_issued)
            (lifetime_promo_redeemed)(lifetime_promo_expired)(expires_at)
        )
    };

    struct [[eosio::table("randresults")]] rand_delivery {
        uint64_t              request_id   = 0;
        eosio::name           consumer     = {};
        uint64_t              context_id   = 0;
        std::vector<uint16_t> values       = {};
        eosio::time_point_sec delivered_at = {};
        std::string           memo         = "";

        uint64_t primary_key() const { return request_id; }
        uint64_t by_consumer() const { return consumer.value; }

        EOSLIB_SERIALIZE(
            rand_delivery,
            (request_id)(consumer)(context_id)(values)(delivered_at)(memo)
        )
    };

    // Cross-contract binary ABI layout FROZEN
    struct [[eosio::table("tickets")]] entropytickets {
        uint64_t                          ticket_id                = 0ULL;
        eosio::name                       generator_account        = {};
        uint64_t                          chip_id                  = 0ULL;
        uint64_t                          seq_num                  = 0ULL;
        eosio::checksum256                commit_hash              = {};
        std::vector<eosio::checksum256>   vss_commitments          = {};
        std::vector<std::vector<uint8_t>> encrypted_shamir_shares  = {};
        std::vector<uint8_t>              encrypted_ticket_payload = {};
        std::vector<uint16_t>             revealed_qvalues         = {};
        eosio::checksum256                revealed_ticket_32b      = {};
        eosio::checksum256                frame_digest             = {};
        eosio::signature                  hw_sig_r1                = {};
        std::vector<eosio::name>          acked_guardians          = {};
        uint8_t                           ack_count                = 0U;
        uint64_t                          context_id               = 0ULL;
        eosio::time_point_sec             committed_at             = {};
        eosio::time_point_sec             reveal_deadline          = {};
        uint8_t                           status                   = static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY);
        bool                              beacon_consumed          = false;

        uint64_t primary_key() const { return ticket_id; }
        uint64_t by_gen() const { return generator_account.value; }
        uint64_t by_status() const { return static_cast<uint64_t>(status); }
        uint128_t by_chip_status() const {
            return (static_cast<uint128_t>(status) << 64U) | static_cast<uint128_t>(chip_id);
        }

        EOSLIB_SERIALIZE(
            entropytickets,
            (ticket_id)(generator_account)(chip_id)(seq_num)(commit_hash)(vss_commitments)
            (encrypted_shamir_shares)(encrypted_ticket_payload)(revealed_qvalues)(revealed_ticket_32b)
            (frame_digest)(hw_sig_r1)(acked_guardians)(ack_count)(context_id)
            (committed_at)(reveal_deadline)(status)(beacon_consumed)
        )
    };

    // Cross-contract binary ABI layout FROZEN
    struct [[eosio::table("beacons")]] beacon_entry {
        uint64_t                 beacon_id          = 0ULL;
        uint64_t                 context_id         = 0ULL;
        eosio::name              caller             = {};
        std::vector<uint64_t>    ticket_ids         = {};
        std::vector<eosio::name> generator_accounts = {};
        eosio::checksum256       context_32b        = {};
        eosio::checksum256       beacon_digest      = {};
        eosio::time_point_sec    drawn_at           = {};

        uint64_t primary_key() const { return beacon_id; }
        uint64_t by_context() const { return context_id; }

        EOSLIB_SERIALIZE(
            beacon_entry,
            (beacon_id)(context_id)(caller)(ticket_ids)(generator_accounts)
            (context_32b)(beacon_digest)(drawn_at)
        )
    };

    // Pending timelocked governance update (`pendinggov` singleton)
    struct [[eosio::table("pendinggov")]] qrandom_pending_gov {
        uint64_t              pending_id              = 0ULL;
        uint8_t               proposal_type           = 0U; // 1=faucet, 2=feesplit, 3=pricecfg, 4=admin/chain, 5=spxprice, 6=bftquorum
        eosio::time_point_sec queued_at               = {};
        eosio::time_point_sec unlock_at               = {};
        eosio::name           faucet_account          = {};
        eosio::name           admin_account           = {};
        eosio::name           verifier_account        = {};
        eosio::name           treasury_account        = {};
        eosio::name           paradice_contract       = {};
        eosio::checksum256    chain_id                = {};
        uint16_t              gen_share_bps           = 0U;
        uint16_t              val_share_bps           = 0U;
        uint16_t              treasury_share_bps      = 0U;
        uint16_t              burn_share_bps          = 0U;
        uint16_t              mech_c_burn_bps         = 0U;
        uint8_t               oracle_mode             = 0U;
        eosio::asset          base_schedule_price     = eosio::asset(0LL, QRNG_SYMBOL);
        uint32_t              target_pool_depth       = 0U;
        eosio::asset          spx_credit_price        = eosio::asset(DEFAULT_UTILITY_PRICE_UNITS, SPX_SYMBOL);
        uint64_t              daily_faucet_credit_cap = DEFAULT_DAILY_FAUCET_CREDIT_CAP;
        uint32_t              pool_unconsumed_ttl_sec = DEFAULT_POOL_UNCONSUMED_TTL_SEC;
        uint8_t               threshold_t             = 3U;
        uint8_t               ticket_ack_quorum       = 5U;

        EOSLIB_SERIALIZE(
            qrandom_pending_gov,
            (pending_id)(proposal_type)(queued_at)(unlock_at)(faucet_account)(admin_account)
            (verifier_account)(treasury_account)(paradice_contract)(chain_id)
            (gen_share_bps)(val_share_bps)(treasury_share_bps)(burn_share_bps)(mech_c_burn_bps)
            (oracle_mode)(base_schedule_price)(target_pool_depth)
            (spx_credit_price)(daily_faucet_credit_cap)(pool_unconsumed_ttl_sec)
            (threshold_t)(ticket_ack_quorum)
        )
    };

    struct [[eosio::table("genescrow")]] generator_escrow {
        eosio::name owner               = {};
        int64_t     available_spx_units = 0LL;
        int64_t     locked_spx_units    = 0LL;

        uint64_t primary_key() const { return owner.value; }

        EOSLIB_SERIALIZE(generator_escrow, (owner)(available_spx_units)(locked_spx_units))
    };

    struct [[eosio::table("devbind")]] dev_bind_info {
        uint32_t device_serial   = 0U;
        uint64_t last_bind_nonce = 0ULL;

        uint64_t primary_key() const { return static_cast<uint64_t>(device_serial); }

        EOSLIB_SERIALIZE(dev_bind_info, (device_serial)(last_bind_nonce))
    };

    // Consumed 0x51 hardware frames (`usedqc51`: permanent `bydigest` anti-replay across reggenhw2, rekeygen, submitbatch2, committkt2)
    struct [[eosio::table("usedqc51")]] used_qc51_row {
        uint64_t              frame_id      = 0ULL;
        uint32_t              device_serial = 0U;
        eosio::checksum256    frame_digest  = {};
        eosio::name           owner         = {};
        eosio::time_point_sec used_at       = {};

        uint64_t primary_key() const { return frame_id; }
        eosio::checksum256 by_digest() const { return frame_digest; }

        EOSLIB_SERIALIZE(used_qc51_row, (frame_id)(device_serial)(frame_digest)(owner)(used_at))
    };

    // Pre-reveal beacon ticket assignment table (`pendbeacons`, scoped per `caller.value`)
    struct [[eosio::table("pendbeacons")]] pending_beacon_row {
        uint64_t              context_id  = 0ULL;
        eosio::name           caller      = {};
        std::vector<uint64_t> ticket_ids  = {};
        eosio::checksum256    context_32b = {};
        eosio::time_point_sec assigned_at = {};
        bool                  drawn       = false;

        uint64_t primary_key() const { return context_id; }

        EOSLIB_SERIALIZE(
            pending_beacon_row,
            (context_id)(caller)(ticket_ids)(context_32b)(assigned_at)(drawn)
        )
    };

    static constexpr uint32_t MIN_REKEYGEN_COOLDOWN_SEC = 86400U; // 24h anti-churn rotation cooldown

    struct [[eosio::table("genkeyrots")]] gen_key_rotation_row {
        eosio::name           owner          = {};
        eosio::time_point_sec last_rekey_at  = {};
        uint32_t              rotation_count = 0U;

        uint64_t primary_key() const { return owner.value; }

        EOSLIB_SERIALIZE(gen_key_rotation_row, (owner)(last_rekey_at)(rotation_count))
    };

    struct [[eosio::table("credledger")]] credit_ledger_row {
        eosio::name owner                       = {};
        int64_t     available_qrng_escrow_units = 0LL;
        int64_t     available_spx_escrow_units  = 0LL;
        int64_t     backed_qrng_units           = 0LL;
        int64_t     backed_spx_units            = 0LL;
        int64_t     burned_qrng_on_use_units    = 0LL;
        int64_t     burned_spx_on_use_units     = 0LL;
        uint64_t    purchased_credits           = 0ULL;
        uint64_t    consumed_paid_credits       = 0ULL;

        uint64_t primary_key() const { return owner.value; }

        EOSLIB_SERIALIZE(
            credit_ledger_row,
            (owner)(available_qrng_escrow_units)(available_spx_escrow_units)
            (backed_qrng_units)(backed_spx_units)
            (burned_qrng_on_use_units)(burned_spx_on_use_units)
            (purchased_credits)(consumed_paid_credits)
        )
    };

    // ========================================================================
    // Companion Tables (preserving all 15 pre-existing ABI-frozen tables)
    // ========================================================================

    struct [[eosio::table("qrandcfg2")]] qrand_cfg2_row {
        bool                  migrated_to_spax        = false;
        bool                  migrated_to_qrc         = false;
        eosio::symbol         active_core_symbol      = SPX_SYMBOL;
        eosio::symbol         active_utility_symbol   = QRNG_SYMBOL;
        int64_t               bootstrap_reserve_units = 0LL;
        int64_t               bootstrap_reserve_cap   = DEFAULT_QRC_BOOTSTRAP_RESERVE_CAP;
        int64_t               bootstrap_minted_units  = 0LL;
        int64_t               total_qrc_burned_units  = 0LL;
        eosio::checksum256    latest_beacon_digest    = {};
        eosio::time_point_sec last_qc51_pruned_at     = {};
        int64_t               ramfee_bp_pool_units    = 0LL;
        eosio::symbol         ramfee_bp_symbol        = SPAX_SYMBOL;

        EOSLIB_SERIALIZE(
            qrand_cfg2_row,
            (migrated_to_spax)(migrated_to_qrc)(active_core_symbol)(active_utility_symbol)
            (bootstrap_reserve_units)(bootstrap_reserve_cap)(bootstrap_minted_units)
            (total_qrc_burned_units)(latest_beacon_digest)(last_qc51_pruned_at)
            (ramfee_bp_pool_units)(ramfee_bp_symbol)
        )
    };

    struct [[eosio::table("genmeta")]] gen_meta_row {
        eosio::name           owner                   = {};
        eosio::name           operator_group_id       = {};
        uint8_t               tier                    = 0U; // 0 = TIER_A, 1 = TIER_B_PROBATION
        uint8_t               recent_miss_count       = 0U;
        eosio::time_point_sec last_miss_at            = {};
        eosio::time_point_sec probation_since         = {};
        uint32_t              probation_clean_frames  = 0U;
        uint8_t               probation_ticket_cycles = 0U;
        uint32_t              total_faults            = 0U;
        uint32_t              total_recoveries        = 0U;
        uint64_t              last_ticket_seq         = 0ULL;
        eosio::asset          earned_qrc_tickets      = eosio::asset(0LL, QRC_SYMBOL);

        uint64_t primary_key() const { return owner.value; }

        EOSLIB_SERIALIZE(
            gen_meta_row,
            (owner)(operator_group_id)(tier)(recent_miss_count)(last_miss_at)
            (probation_since)(probation_clean_frames)(probation_ticket_cycles)
            (total_faults)(total_recoveries)(last_ticket_seq)(earned_qrc_tickets)
        )
    };

    struct [[eosio::table("ticketmeta")]] ticket_meta_row {
        uint64_t           ticket_id         = 0ULL;
        uint8_t            ticket_format_ver = 3U; // 2, 3, or 4
        eosio::name        operator_group_id = {};
        eosio::checksum256 qc51_frame_digest = {};
        eosio::name        recovered_by      = {};
        int64_t            guardian_fee_paid = 0LL;
        uint8_t            tier_at_commit    = 0U;

        uint64_t primary_key() const { return ticket_id; }

        EOSLIB_SERIALIZE(
            ticket_meta_row,
            (ticket_id)(ticket_format_ver)(operator_group_id)(qc51_frame_digest)
            (recovered_by)(guardian_fee_paid)(tier_at_commit)
        )
    };

    struct [[eosio::table("poolmeta")]] pool_meta_row {
        uint32_t active_available_tickets = 0U;
        uint32_t active_group_count       = 0U;
        int64_t  last_epoch_qrc_pool      = 0LL;
        int64_t  last_gen_pool_units      = 0LL;
        int64_t  last_bp_pool_units       = 0LL;
        int64_t  last_jackpot_pool_units  = 0LL;
        int64_t  last_guard_pool_units    = 0LL;
        int64_t  last_reserve_units       = 0LL;
        int64_t  last_burned_units        = 0LL;

        EOSLIB_SERIALIZE(
            pool_meta_row,
            (active_available_tickets)(active_group_count)(last_epoch_qrc_pool)
            (last_gen_pool_units)(last_bp_pool_units)(last_jackpot_pool_units)
            (last_guard_pool_units)(last_reserve_units)(last_burned_units)
        )
    };

    struct [[eosio::table("bpstakers")]] bp_staker_pool_row {
        eosio::name bp_account            = {};
        int64_t     total_staked_spax     = 0LL;
        uint16_t    commission_bps        = DEFAULT_BP_COMMISSION_BPS;
        int64_t     unclaimed_bp_qrc      = 0LL;
        int64_t     unclaimed_bp_spax     = 0LL;
        uint64_t    acc_div_per_spax_e12  = 0ULL;
        uint64_t    acc_spax_div_e12      = 0ULL;
        uint32_t    blocks_in_epoch       = 0U;

        uint64_t primary_key() const { return bp_account.value; }

        EOSLIB_SERIALIZE(
            bp_staker_pool_row,
            (bp_account)(total_staked_spax)(commission_bps)(unclaimed_bp_qrc)
            (unclaimed_bp_spax)(acc_div_per_spax_e12)(acc_spax_div_e12)(blocks_in_epoch)
        )
    };

    struct [[eosio::table("stakerdivs")]] staker_div_row {
        eosio::name staker         = {};
        int64_t     staked_spax    = 0LL;
        uint64_t    div_debt_e12   = 0ULL;
        int64_t     unclaimed_qrc  = 0LL;
        uint64_t    spax_debt_e12  = 0ULL;
        int64_t     unclaimed_spax = 0LL;

        uint64_t primary_key() const { return staker.value; }

        EOSLIB_SERIALIZE(
            staker_div_row,
            (staker)(staked_spax)(div_debt_e12)(unclaimed_qrc)(spax_debt_e12)(unclaimed_spax)
        )
    };

    struct [[eosio::table("bondvaults")]] bond_vault_row {
        eosio::name stick_owner             = {};
        uint32_t    device_serial           = 0U;
        uint16_t    operator_cut_bps        = DEFAULT_VAULT_OP_CUT_BPS; // 20% op / 80% backers
        int64_t     total_backed_spax       = 0LL;
        int64_t     operator_unclaimed_qrc  = 0LL;
        uint64_t    acc_div_per_spax_e12    = 0ULL;
        bool        open                    = true;

        uint64_t primary_key() const { return stick_owner.value; }

        EOSLIB_SERIALIZE(
            bond_vault_row,
            (stick_owner)(device_serial)(operator_cut_bps)(total_backed_spax)
            (operator_unclaimed_qrc)(acc_div_per_spax_e12)(open)
        )
    };

    struct [[eosio::table("bondbackers")]] bond_backer_row {
        eosio::name           backer                = {};
        int64_t               backed_spax           = 0LL;
        int64_t               unbond_requested_spax = 0LL;
        eosio::time_point_sec unbond_unlock_at      = {};
        uint64_t              div_debt_e12          = 0ULL;
        int64_t               unclaimed_qrc         = 0LL;

        uint64_t primary_key() const { return backer.value; }

        EOSLIB_SERIALIZE(
            bond_backer_row,
            (backer)(backed_spax)(unbond_requested_spax)(unbond_unlock_at)
            (div_debt_e12)(unclaimed_qrc)
        )
    };

    struct [[eosio::table("ammstate")]] amm_state_row {
        bool                  initialized        = false;
        int64_t               qrc_reserve        = 0LL;
        int64_t               spax_reserve       = 0LL;
        int64_t               total_lp_shares    = 0LL;
        uint16_t              fee_bps            = DEFAULT_AMM_FEE_BPS;
        uint64_t              cum_qrc_price_q32  = 0ULL;
        uint64_t              cum_spax_price_q32 = 0ULL;
        eosio::time_point_sec last_twap_ts       = {};
        uint64_t              twap_qrc_per_spax_e8 = 0ULL;

        EOSLIB_SERIALIZE(
            amm_state_row,
            (initialized)(qrc_reserve)(spax_reserve)(total_lp_shares)(fee_bps)
            (cum_qrc_price_q32)(cum_spax_price_q32)(last_twap_ts)(twap_qrc_per_spax_e8)
        )
    };

    struct [[eosio::table("ammlps")]] amm_lp_row {
        eosio::name provider  = {};
        int64_t     lp_shares = 0LL;

        uint64_t primary_key() const { return provider.value; }

        EOSLIB_SERIALIZE(amm_lp_row, (provider)(lp_shares))
    };

    struct [[eosio::table("jackpots")]] jackpot_tier_row {
        uint8_t               tier_id         = 0U; // 0=Hourly, 1=Daily, 2=Weekly
        uint32_t              cadence_sec     = 3600U;
        uint16_t              share_bps       = 3000U; // 30% / 45% / 25%
        int64_t               pool_qrc_units  = 0LL;
        eosio::time_point_sec last_drawn_at   = {};
        eosio::name           last_winner     = {};
        eosio::asset          last_win_amount = eosio::asset(0LL, QRC_SYMBOL);
        uint64_t              draw_count      = 0ULL;

        uint64_t primary_key() const { return static_cast<uint64_t>(tier_id); }

        EOSLIB_SERIALIZE(
            jackpot_tier_row,
            (tier_id)(cadence_sec)(share_bps)(pool_qrc_units)
            (last_drawn_at)(last_winner)(last_win_amount)(draw_count)
        )
    };

    struct [[eosio::table("revokedstick")]] revoked_stick_row {
        uint64_t              device_serial = 0ULL;
        eosio::public_key     stick_pubkey  = {};
        eosio::name           revoked_by    = {};
        std::string           reason        = {};
        eosio::time_point_sec revoked_at    = {};

        uint64_t primary_key() const { return device_serial; }

        EOSLIB_SERIALIZE(
            revoked_stick_row,
            (device_serial)(stick_pubkey)(revoked_by)(reason)(revoked_at)
        )
    };

    struct [[eosio::table("guardrewards")]] guardian_reward_row {
        eosio::name guardian                = {};
        int64_t     unclaimed_qrc_units     = 0LL;
        int64_t     recovery_bounties_units = 0LL;
        int64_t     epoch_pool_units        = 0LL;

        uint64_t primary_key() const { return guardian.value; }

        EOSLIB_SERIALIZE(
            guardian_reward_row,
            (guardian)(unclaimed_qrc_units)(recovery_bounties_units)(epoch_pool_units)
        )
    };

    struct [[eosio::table("ammrec")]] amm_reconcile_row {
        bool                  reconciled    = false;
        eosio::time_point_sec reconciled_at = {};

        EOSLIB_SERIALIZE(amm_reconcile_row, (reconciled)(reconciled_at))
    };

    static constexpr uint32_t MIN_VAULT_UNBOND_SEC = 259200U; // 72h unbonding cooldown

    struct [[eosio::table("promotkts")]] promo_ticket_row {
        uint64_t ticket_id      = 0ULL;
        uint16_t paid_ratio_bps = 10000U;

        uint64_t primary_key() const { return ticket_id; }

        EOSLIB_SERIALIZE(promo_ticket_row, (ticket_id)(paid_ratio_bps))
    };

    struct [[eosio::table("bpstakemeta")]] bp_stake_hold_row {
        eosio::name           staker     = {};
        eosio::time_point_sec updated_at = {};

        uint64_t primary_key() const { return staker.value; }

        EOSLIB_SERIALIZE(bp_stake_hold_row, (staker)(updated_at))
    };

    struct [[eosio::table("lafortunasel")]] lafortuna_sel_state_row {
        uint64_t next_assign_seq = 1ULL;

        EOSLIB_SERIALIZE(lafortuna_sel_state_row, (next_assign_seq))
    };

    struct [[eosio::table("beaconreqs")]] beacon_request_row {
        uint64_t              context_id          = 0ULL;
        eosio::name           caller              = {};
        uint8_t               k_count             = 3U;
        eosio::checksum256    context_32b         = {};
        uint64_t              min_after_beacon_id = 0ULL;
        uint16_t              paid_ratio_bps      = 10000U;
        eosio::time_point_sec requested_at        = {};

        uint64_t primary_key() const { return context_id; }

        EOSLIB_SERIALIZE(
            beacon_request_row,
            (context_id)(caller)(k_count)(context_32b)
            (min_after_beacon_id)(paid_ratio_bps)(requested_at)
        )
    };

    struct [[eosio::table("genactivity")]] gen_activity_row {
        eosio::name           owner             = {};
        eosio::time_point_sec last_available_at = {};
        eosio::time_point_sec last_revealed_at  = {};
        uint64_t              available_tickets = 0ULL;
        uint64_t              revealed_tickets  = 0ULL;

        uint64_t primary_key() const { return owner.value; }

        EOSLIB_SERIALIZE(
            gen_activity_row,
            (owner)(last_available_at)(last_revealed_at)(available_tickets)(revealed_tickets)
        )
    };

    struct [[eosio::table("jpanchors")]] jackpot_anchor_row {
        uint8_t               tier_id       = 0U;
        uint64_t              draw_count    = 0ULL;
        uint64_t              beacon_id     = 0ULL;
        eosio::checksum256    anchor_digest = {};
        eosio::time_point_sec latched_at    = {};

        uint64_t primary_key() const { return static_cast<uint64_t>(tier_id); }

        EOSLIB_SERIALIZE(
            jackpot_anchor_row,
            (tier_id)(draw_count)(beacon_id)(anchor_digest)(latched_at)
        )
    };

    struct [[eosio::table("beaconmeta")]] beacon_meta_row {
        uint64_t              beacon_id            = 0ULL;
        eosio::time_point_sec assigned_at          = {};
        uint8_t               distinct_group_count = 0U;

        uint64_t primary_key() const { return beacon_id; }

        EOSLIB_SERIALIZE(beacon_meta_row, (beacon_id)(assigned_at)(distinct_group_count))
    };

    struct [[eosio::table("jpcands")]] jackpot_candidates_row {
        uint8_t                  tier_id    = 0U;
        uint64_t                 draw_count = 0ULL;
        std::vector<eosio::name> candidates = {};

        uint64_t primary_key() const { return static_cast<uint64_t>(tier_id); }

        EOSLIB_SERIALIZE(jackpot_candidates_row, (tier_id)(draw_count)(candidates))
    };

    struct [[eosio::table("spaxgate")]] spax_stake_gate_row {
        bool    enforce_guardian_spax_bond  = false;
        int64_t min_guardian_spax_units     = 500000000LL; // 50,000.0000 SPAX
        bool    enforce_consumer_spax_stake = false;
        int64_t min_consumer_spax_units     = 10000LL;     // 1.0000 SPAX
        bool    enforce_two_step_reqbeacon  = false;

        EOSLIB_SERIALIZE(
            spax_stake_gate_row,
            (enforce_guardian_spax_bond)(min_guardian_spax_units)
            (enforce_consumer_spax_stake)(min_consumer_spax_units)
            (enforce_two_step_reqbeacon)
        )
    };

    struct [[eosio::table("bpgate")]] bp_bond_gate_row {
        bool     enforce_bp_own_bond      = false;
        int64_t  min_bp_own_spax_units    = 1000000000LL; // 100,000.0000 SPAX
        uint16_t qc_weight_bps            = 5000U;        // 50% blocks + 50% Catalysis Dual-QC finality
        uint16_t min_qc_participation_bps = 5000U;        // >= 50% expected QCs required

        EOSLIB_SERIALIZE(
            bp_bond_gate_row,
            (enforce_bp_own_bond)(min_bp_own_spax_units)(qc_weight_bps)(min_qc_participation_bps)
        )
    };

    struct [[eosio::table("bpqcstats")]] bp_qc_stats_row {
        eosio::name           bp_account            = {};
        uint32_t              qcs_signed_in_epoch   = 0U;
        uint32_t              expected_qcs_in_epoch = 0U;
        bool                  slashed               = false;
        eosio::time_point_sec updated_at            = {};

        uint64_t primary_key() const { return bp_account.value; }

        EOSLIB_SERIALIZE(
            bp_qc_stats_row,
            (bp_account)(qcs_signed_in_epoch)(expected_qcs_in_epoch)(slashed)(updated_at)
        )
    };

    struct [[eosio::table("guardcfg")]] guardian_committee_cfg_row {
        bool     enable_rotating_committees = false;
        uint8_t  committee_size_n           = 5U;
        uint8_t  ack_quorum                 = 5U;
        uint8_t  max_per_operator_group     = 2U;
        uint8_t  miss_exclude_threshold     = 3U;
        uint32_t exclusion_cooldown_sec     = 300U;

        EOSLIB_SERIALIZE(
            guardian_committee_cfg_row,
            (enable_rotating_committees)(committee_size_n)(ack_quorum)
            (max_per_operator_group)(miss_exclude_threshold)(exclusion_cooldown_sec)
        )
    };

    struct [[eosio::table("guardcfg2")]] guardian_committee_cfg2_row {
        bool     require_committee_hash     = false;
        bool     exclude_own_group          = true;
        uint32_t max_exclusion_cooldown_sec = 7200U;

        EOSLIB_SERIALIZE(
            guardian_committee_cfg2_row,
            (require_committee_hash)(exclude_own_group)(max_exclusion_cooldown_sec)
        )
    };

    struct [[eosio::table("guardmeta")]] guardian_meta_row {
        eosio::name           guardian                = {};
        eosio::name           operator_group_id       = {};
        bool                  active                  = true;
        bool                  auto_excluded           = false;
        uint8_t               consecutive_missed_acks = 0U;
        uint32_t              epoch_acks              = 0U;
        uint64_t              total_acks              = 0ULL;
        eosio::time_point_sec last_ack_at             = {};
        eosio::time_point_sec excluded_until          = {};

        uint64_t primary_key() const { return guardian.value; }

        EOSLIB_SERIALIZE(
            guardian_meta_row,
            (guardian)(operator_group_id)(active)(auto_excluded)
            (consecutive_missed_acks)(epoch_acks)(total_acks)
            (last_ack_at)(excluded_until)
        )
    };

    struct [[eosio::table("tktcommittee")]] ticket_committee_row {
        uint64_t                 ticket_id      = 0ULL;
        std::vector<eosio::name> committee      = {};
        uint8_t                  ack_quorum     = 5U;
        bool                     misses_tallied = false;

        uint64_t primary_key() const { return ticket_id; }

        EOSLIB_SERIALIZE(
            ticket_committee_row,
            (ticket_id)(committee)(ack_quorum)(misses_tallied)
        )
    };

    struct [[eosio::table("bppoolcfg")]] bp_pool_cfg_row {
        eosio::name           bp_account              = {};
        bool                  accept_external_stake   = false;
        int64_t               max_external_spax_units = 0LL; // 0 = uncapped when open
        bool                  has_pending_commission  = false;
        uint16_t              pending_commission_bps  = 0U;
        eosio::time_point_sec commission_effective_at = {};

        uint64_t primary_key() const { return bp_account.value; }

        EOSLIB_SERIALIZE(
            bp_pool_cfg_row,
            (bp_account)(accept_external_stake)(max_external_spax_units)
            (has_pending_commission)(pending_commission_bps)(commission_effective_at)
        )
    };

    struct [[eosio::table("bpunbonds")]] bp_unbond_row {
        eosio::name           staker         = {};
        int64_t               unbonding_spax = 0LL;
        eosio::time_point_sec unlock_at      = {};

        uint64_t primary_key() const { return staker.value; }

        EOSLIB_SERIALIZE(bp_unbond_row, (staker)(unbonding_spax)(unlock_at))
    };

    struct [[eosio::table("ammmig")]] amm_migration_row {
        bool                  amm_migrated = false;
        eosio::name           rex_account  = {};
        eosio::time_point_sec migrated_at  = {};

        EOSLIB_SERIALIZE(amm_migration_row, (amm_migrated)(rex_account)(migrated_at))
    };

    using config_singleton      = eosio::singleton<"config"_n, qrandom_config>;
    using pricecfg_singleton    = eosio::singleton<"pricecfg"_n, price_config>;
    using spxpricecfg_singleton = eosio::singleton<"spxpricecfg"_n, spx_price_config>;
    using pendinggov_singleton  = eosio::singleton<"pendinggov"_n, qrandom_pending_gov>;
    using oracles_table         = eosio::multi_index<"oracles"_n, oracle_feed>;
    using hwbatches_table       = eosio::multi_index<"hwbatches"_n, hw_batch_info>;
    using generators_table      = eosio::multi_index<"generators"_n, generator_info,
        eosio::indexed_by<"bypubkey"_n, eosio::const_mem_fun<generator_info, eosio::checksum256, &generator_info::by_pubkey>>,
        eosio::indexed_by<"bychip"_n,   eosio::const_mem_fun<generator_info, uint64_t, &generator_info::by_chip>>,
        eosio::indexed_by<"byserial"_n, eosio::const_mem_fun<generator_info, uint64_t, &generator_info::by_serial>>
    >;
    using gensticks_table       = eosio::multi_index<"gensticks"_n, gen_stick_row,
        eosio::indexed_by<"bystickpk"_n, eosio::const_mem_fun<gen_stick_row, eosio::checksum256, &gen_stick_row::by_stick_pubkey>>
    >;
    using validators_table      = eosio::multi_index<"validators"_n, validator_info>;
    using valkeys_table         = eosio::multi_index<"valkeys"_n, validator_key_row>;
    using randpool_table        = eosio::multi_index<"randpool"_n, randpool_entry,
        eosio::indexed_by<"byconsumed"_n, eosio::const_mem_fun<randpool_entry, uint64_t, &randpool_entry::by_consumed>>
    >;
    using credits_table         = eosio::multi_index<"credits"_n, credit_account>;
    using promocreds_table      = eosio::multi_index<"promocreds"_n, promo_credit_row>;
    using randresults_table     = eosio::multi_index<"randresults"_n, rand_delivery,
        eosio::indexed_by<"byconsumer"_n, eosio::const_mem_fun<rand_delivery, uint64_t, &rand_delivery::by_consumer>>
    >;
    using entropytickets_table  = eosio::multi_index<"tickets"_n, entropytickets,
        eosio::indexed_by<"bygen"_n,        eosio::const_mem_fun<entropytickets, uint64_t, &entropytickets::by_gen>>,
        eosio::indexed_by<"bystatus"_n,     eosio::const_mem_fun<entropytickets, uint64_t, &entropytickets::by_status>>,
        eosio::indexed_by<"bychipstatus"_n, eosio::const_mem_fun<entropytickets, uint128_t, &entropytickets::by_chip_status>>
    >;
    using beacons_table         = eosio::multi_index<"beacons"_n, beacon_entry,
        eosio::indexed_by<"bycontext"_n, eosio::const_mem_fun<beacon_entry, uint64_t, &beacon_entry::by_context>>
    >;
    using genescrow_table       = eosio::multi_index<"genescrow"_n, generator_escrow>;
    using devbind_table         = eosio::multi_index<"devbind"_n, dev_bind_info>;
    using usedqc51_table        = eosio::multi_index<"usedqc51"_n, used_qc51_row,
        eosio::indexed_by<"bydigest"_n, eosio::const_mem_fun<used_qc51_row, eosio::checksum256, &used_qc51_row::by_digest>>
    >;
    using pendbeacons_table     = eosio::multi_index<"pendbeacons"_n, pending_beacon_row>;
    using genkeyrots_table      = eosio::multi_index<"genkeyrots"_n, gen_key_rotation_row>;
    using credledger_table      = eosio::multi_index<"credledger"_n, credit_ledger_row>;
    using qrandcfg2_singleton   = eosio::singleton<"qrandcfg2"_n, qrand_cfg2_row>;
    using genmeta_table         = eosio::multi_index<"genmeta"_n, gen_meta_row>;
    using ticketmeta_table      = eosio::multi_index<"ticketmeta"_n, ticket_meta_row>;
    using poolmeta_singleton    = eosio::singleton<"poolmeta"_n, pool_meta_row>;
    using bpstakers_table       = eosio::multi_index<"bpstakers"_n, bp_staker_pool_row>;
    using stakerdivs_table      = eosio::multi_index<"stakerdivs"_n, staker_div_row>;
    using bondvaults_table      = eosio::multi_index<"bondvaults"_n, bond_vault_row>;
    using bondbackers_table     = eosio::multi_index<"bondbackers"_n, bond_backer_row>;
    using ammstate_singleton    = eosio::singleton<"ammstate"_n, amm_state_row>;
    using ammlps_table          = eosio::multi_index<"ammlps"_n, amm_lp_row>;
    using jackpots_table        = eosio::multi_index<"jackpots"_n, jackpot_tier_row>;
    using promotkts_table       = eosio::multi_index<"promotkts"_n, promo_ticket_row>;
    using bpstakemeta_table     = eosio::multi_index<"bpstakemeta"_n, bp_stake_hold_row>;
    using revokedstick_table    = eosio::multi_index<"revokedstick"_n, revoked_stick_row>;
    using guardrewards_table    = eosio::multi_index<"guardrewards"_n, guardian_reward_row>;
    using ammrec_singleton      = eosio::singleton<"ammrec"_n, amm_reconcile_row>;
    using lafortunasel_singleton = eosio::singleton<"lafortunasel"_n, lafortuna_sel_state_row>;
    using beaconreqs_table      = eosio::multi_index<"beaconreqs"_n, beacon_request_row>;
    using genactivity_table     = eosio::multi_index<"genactivity"_n, gen_activity_row>;
    using jpanchors_table       = eosio::multi_index<"jpanchors"_n, jackpot_anchor_row>;
    using beaconmeta_table      = eosio::multi_index<"beaconmeta"_n, beacon_meta_row>;
    using jpcands_table         = eosio::multi_index<"jpcands"_n, jackpot_candidates_row>;
    using spaxgate_singleton    = eosio::singleton<"spaxgate"_n, spax_stake_gate_row>;
    using bpgate_singleton      = eosio::singleton<"bpgate"_n, bp_bond_gate_row>;
    using bpqcstats_table       = eosio::multi_index<"bpqcstats"_n, bp_qc_stats_row>;
    using guardcfg_singleton    = eosio::singleton<"guardcfg"_n, guardian_committee_cfg_row>;
    using guardcfg2_singleton   = eosio::singleton<"guardcfg2"_n, guardian_committee_cfg2_row>;
    using guardmeta_table       = eosio::multi_index<"guardmeta"_n, guardian_meta_row>;
    using tktcommittee_table    = eosio::multi_index<"tktcommittee"_n, ticket_committee_row>;
    using bppoolcfg_table       = eosio::multi_index<"bppoolcfg"_n, bp_pool_cfg_row>;
    using bpunbonds_table       = eosio::multi_index<"bpunbonds"_n, bp_unbond_row>;
    using ammmig_singleton      = eosio::singleton<"ammmig"_n, amm_migration_row>;

    [[eosio::on_notify("*::transfer")]]
    void on_spx_transfer(
        eosio::name  from,
        eosio::name  to,
        eosio::asset quantity,
        std::string  memo
    );

    [[eosio::action]]
    void initconfig(
        eosio::name admin_account,
        eosio::name verifier_account,
        eosio::name treasury_account,
        eosio::name token_contract,
        eosio::name paradice_contract,
        uint8_t     oracle_mode
    );

    [[eosio::action]]
    void setchainid(eosio::checksum256 chain_id);

    [[eosio::action]]
    void setfaucet(eosio::name faucet_account);

    [[eosio::action]]
    void setpause(bool paused);

    [[eosio::action]]
    void setfeesplit(
        uint16_t gen_share_bps,
        uint16_t val_share_bps,
        uint16_t treasury_share_bps,
        uint16_t burn_share_bps,
        uint16_t mech_c_burn_bps
    );

    [[eosio::action]]
    void setpricecfg(
        uint8_t      oracle_mode,
        eosio::asset base_schedule_price,
        uint32_t     target_pool_depth
    );

    [[eosio::action]]
    void queuefaucet(eosio::name caller, eosio::name faucet_account, uint32_t delay_sec);

    [[eosio::action]]
    void queuefeespl(
        eosio::name caller,
        uint16_t    gen_share_bps,
        uint16_t    val_share_bps,
        uint16_t    treasury_share_bps,
        uint16_t    burn_share_bps,
        uint16_t    mech_c_burn_bps,
        uint32_t    delay_sec
    );

    [[eosio::action]]
    void queuepricecfg(
        eosio::name  caller,
        uint8_t      oracle_mode,
        eosio::asset base_schedule_price,
        uint32_t     target_pool_depth,
        uint32_t     delay_sec
    );

    [[eosio::action]]
    void queueadmin(
        eosio::name        caller,
        eosio::name        new_admin,
        eosio::name        new_verifier,
        eosio::name        new_treasury,
        eosio::name        new_paradice_contract,
        eosio::checksum256 new_chain_id,
        uint32_t           delay_sec
    );

    [[eosio::action]]
    void queuespxprc(
        eosio::name  caller,
        eosio::asset spx_credit_price,
        uint64_t     daily_faucet_credit_cap,
        uint32_t     pool_unconsumed_ttl_sec,
        uint32_t     delay_sec
    );

    [[eosio::action]]
    void queuebftqrm(
        eosio::name caller,
        uint8_t     threshold_t,
        uint8_t     ticket_ack_quorum,
        uint32_t    delay_sec
    );

    [[eosio::action]]
    void execgov(eosio::name caller, uint64_t pending_id);

    [[eosio::action]]
    void cancelgov(eosio::name caller, uint64_t pending_id);

    [[eosio::action]]
    void setprice(eosio::name oracle, uint64_t qrng_per_1000_credits);

    [[eosio::action]]
    void syncschedprc(eosio::name caller);

    [[eosio::action]]
    void pubhwbatch(
        uint64_t           batch_id,
        uint8_t            tier,
        eosio::checksum256 merkle_root,
        eosio::public_key  ca_v2_pubkey,
        uint32_t           device_count,
        bool               active,
        std::string        batch_label
    );

    [[eosio::action]]
    void reggenhw(
        eosio::name                     owner,
        uint64_t                        batch_id,
        uint64_t                        chip_id,
        eosio::public_key               device_pubkey,
        std::vector<uint8_t>            raw_pubkey_64b,
        uint32_t                        device_serial,
        uint8_t                         hw_major,
        uint8_t                         hw_minor,
        int64_t                         staked_spx_units,
        eosio::checksum256              nonce_32b,
        std::vector<eosio::checksum256> merkle_proof,
        eosio::signature                ca_cert_sig_r1,
        eosio::signature                live_bind_sig_r1
    );

    [[eosio::action]]
    void reggenhw2(
        eosio::name                     owner,
        uint64_t                        batch_id,
        uint64_t                        chip_id,
        eosio::public_key               enclave_pubkey,
        std::vector<uint8_t>            stick_raw_pubkey_64b,
        uint32_t                        device_serial,
        uint8_t                         hw_major,
        uint8_t                         hw_minor,
        int64_t                         staked_spx_units,
        eosio::checksum256              nonce_32b,
        std::vector<eosio::checksum256> merkle_proof,
        eosio::signature                ca_cert_sig_r1,
        std::vector<uint8_t>            qc51_frame_32b,
        eosio::signature                qc51_stick_sig_r1,
        eosio::signature                devreg_voucher_sig_r1,
        eosio::signature                enclave_bind_sig_r1
    );

    [[eosio::action]]
    void reggenerator(
        eosio::name       owner,
        uint64_t          chip_id,
        eosio::public_key device_pubkey,
        uint32_t          device_serial,
        int64_t           staked_spx_units
    );

    [[eosio::action]]
    void rekeygen(
        eosio::name          owner,
        eosio::public_key    new_enclave_pubkey,
        eosio::checksum256   nonce_32b,
        std::vector<uint8_t> qc51_frame_32b,
        eosio::signature     qc51_stick_sig_r1,
        eosio::signature     devreg_voucher_sig_r1,
        eosio::signature     new_enclave_pop_sig_r1
    );

    [[eosio::action]]
    void regvalidator(eosio::name producer, uint32_t blocks_in_epoch);

    [[eosio::action]]
    void setvalkey(eosio::name producer, std::vector<uint8_t> mlkem_ek);

    [[eosio::action]]
    void setrandom(
        eosio::name           generator,
        uint64_t              seq_num,
        std::vector<uint16_t> values,
        eosio::checksum256    frame_digest,
        eosio::signature      hw_sig_r1
    );

    [[eosio::action]]
    void submitbatch(
        eosio::name           generator,
        uint64_t              seq_num,
        std::vector<uint16_t> values,
        eosio::checksum256    frame_digest,
        eosio::signature      hw_sig_r1
    );

    [[eosio::action]]
    void submitbatch2(
        eosio::name           generator,
        uint64_t              seq_num,
        std::vector<uint16_t> values,
        std::vector<uint8_t>  qc51_frame_32b,
        eosio::signature      qc51_stick_sig_r1,
        eosio::signature      hw_sig_r1
    );

    [[eosio::action]]
    void submitbatch3(
        eosio::name          generator,
        uint64_t             seq_num,
        std::vector<uint8_t> qc51_frame_96b,
        eosio::signature     enclave_sig_r1
    );

    [[eosio::action]]
    void revokestick(
        eosio::name caller,
        uint32_t    device_serial,
        std::string reason
    );

    [[eosio::action]]
    void setopgroup(
        eosio::name caller,
        eosio::name generator,
        eosio::name operator_group_id
    );

    [[eosio::action]]
    void migratesym(eosio::name caller);

    [[eosio::action]]
    void prunepool(eosio::name caller, uint32_t max_rows);

    [[eosio::action]]
    void pruneresults(eosio::name caller, uint32_t max_rows);

    [[eosio::action]]
    void prunetickets(eosio::name caller, uint32_t max_rows);

    [[eosio::action]]
    void prunebeacons(eosio::name caller, uint32_t max_rows);

    [[eosio::action]]
    void pruneqc51(uint32_t max_rows);

    [[eosio::action]]
    void issuecred(
        eosio::name to,
        uint64_t    credits_amount,
        uint32_t    ttl_sec,
        std::string memo
    );

    [[eosio::action]]
    void buycred(
        eosio::name caller,
        eosio::name beneficiary,
        uint64_t    credits_amount
    );

    [[eosio::action]]
    void consumecred(
        eosio::name caller,
        eosio::name consumer,
        uint64_t    credits_amount,
        uint64_t    context_id
    );

    [[eosio::action]]
    void redeemcred(eosio::name consumer, uint64_t credits_amount);

    [[eosio::action]]
    void expirecred(eosio::name account);

    [[eosio::action("wdgenescrow")]]
    void withdrawgenescrow(eosio::name owner, eosio::asset quantity);

    [[eosio::action("wdcredescrow")]]
    void withdrawcredescrow(eosio::name owner, eosio::asset quantity);

    [[eosio::action]]
    void draw5(eosio::name consumer, uint64_t context_id);

    [[eosio::action]]
    void buyrandom(eosio::name buyer, uint32_t count, std::string memo);

    [[eosio::action]]
    void reportqual(
        eosio::name        generator,
        uint64_t           epoch_id,
        uint16_t           quality_bps,
        eosio::checksum256 report_hash
    );

    [[eosio::action]]
    void reportbatch(
        uint64_t                       epoch_id,
        std::vector<gen_quality_input> scores,
        eosio::checksum256             report_hash
    );

    [[eosio::action]]
    void auditqrng(
        eosio::name        validator,
        eosio::name        generator,
        uint64_t           epoch_id,
        uint16_t           quality_raw_bps,
        bool               hard_fault,
        eosio::checksum256 report_hash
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

    [[eosio::action("committkt2")]]
    void committicket2(
        eosio::name                       generator,
        uint64_t                          chip_id,
        uint64_t                          seq_num,
        eosio::checksum256                commit_hash,
        std::vector<eosio::checksum256>   vss_commitments,
        std::vector<std::vector<uint8_t>> encrypted_shamir_shares,
        std::vector<uint8_t>              encrypted_ticket_payload,
        std::vector<uint8_t>              qc51_frame_32b,
        eosio::signature                  qc51_stick_sig_r1,
        eosio::signature                  hw_sig_r1
    );

    // V3 post-quantum ticket format (ML-KEM-768 share encryption + per-share hash
    // commitments). The digit names the FORMAT version: committicket3 = plain V3,
    // committkt3 = enclave-bound stick V3. V2 actions are retired in-contract.
    [[eosio::action]]
    void committicket3(
        eosio::name                       generator,
        uint64_t                          chip_id,
        uint64_t                          seq_num,
        eosio::checksum256                commit_hash,
        std::vector<eosio::checksum256>   share_commitments,
        std::vector<std::vector<uint8_t>> encrypted_shamir_shares,
        std::vector<uint8_t>              encrypted_ticket_payload,
        eosio::checksum256                frame_digest,
        eosio::signature                  hw_sig_r1
    );

    [[eosio::action("committkt3")]]
    void committicket4(
        eosio::name                       generator,
        uint64_t                          chip_id,
        uint64_t                          seq_num,
        eosio::checksum256                commit_hash,
        std::vector<eosio::checksum256>   share_commitments,
        std::vector<std::vector<uint8_t>> encrypted_shamir_shares,
        std::vector<uint8_t>              encrypted_ticket_payload,
        std::vector<uint8_t>              qc51_frame_32b,
        eosio::signature                  qc51_stick_sig_r1,
        eosio::signature                  hw_sig_r1
    );

    // V4 ticket format (R-30 v2.1: dual 0x51 digest + 96B seed_qc51 inside ML-KEM-768 shares)
    [[eosio::action("committkt4")]]
    void committicket5(
        eosio::name                       generator,
        uint64_t                          chip_id,
        uint64_t                          seq_num,
        eosio::checksum256                commit_hash,
        std::vector<eosio::checksum256>   share_commitments,
        std::vector<std::vector<uint8_t>> encrypted_shamir_shares,
        std::vector<uint8_t>              encrypted_ticket_payload,
        std::vector<uint8_t>              qc51_frame_32b,
        eosio::signature                  qc51_stick_sig_r1,
        eosio::signature                  hw_sig_r1
    );

    [[eosio::action("committkt5")]]
    void committicket6(
        eosio::name                       generator,
        uint64_t                          chip_id,
        uint64_t                          seq_num,
        eosio::checksum256                commit_hash,
        std::vector<eosio::checksum256>   share_commitments,
        std::vector<std::vector<uint8_t>> encrypted_shamir_shares,
        std::vector<uint8_t>              encrypted_ticket_payload,
        std::vector<uint8_t>              qc51_frame_32b,
        eosio::signature                  qc51_stick_sig_r1,
        eosio::signature                  hw_sig_r1,
        eosio::checksum256                committee_hash
    );

    [[eosio::action]]
    void ackticket(eosio::name guardian, uint64_t ticket_id);

    [[eosio::action]]
    void revealticket(eosio::name generator, uint64_t ticket_id, std::vector<uint8_t> ticket_seed_a0);

    [[eosio::action("revealtkt2")]]
    void revealticket2(eosio::name generator, uint64_t ticket_id, std::vector<uint8_t> seed_qc51_96b);

    [[eosio::action]]
    void recovticket(
        eosio::name                       submitter,
        uint64_t                          context_id,
        uint64_t                          ticket_id,
        std::vector<std::vector<uint8_t>> threshold_shares
    );

    [[eosio::action]]
    void assignbeacon(
        eosio::name           caller,
        uint64_t              context_id,
        std::vector<uint64_t> ticket_ids,
        eosio::checksum256    context_32b
    );

    [[eosio::action]]
    void drawbeacon(
        eosio::name           caller,
        uint64_t              context_id,
        std::vector<uint64_t> ticket_ids,
        eosio::checksum256    context_32b
    );

    [[eosio::action]]
    void distribute(uint64_t epoch_id);

    [[eosio::action]]
    void claimreward(eosio::name actor);

    // Delegated Stick Bond Vaults (80% operator / 20% SPAX bond backers)
    [[eosio::action]]
    void openvault(eosio::name stick_owner, uint16_t operator_cut_bps);

    [[eosio::action]]
    void closevault(eosio::name stick_owner);

    [[eosio::action]]
    void unbondvault(eosio::name backer, eosio::name stick_owner, int64_t spax_units);

    [[eosio::action]]
    void claimvault(eosio::name actor, eosio::name stick_owner);

    // Internal QRC <-> SPAX Constant-Product AMM (__uint128_t, TWAP)
    [[eosio::action("amminit")]]
    void amm_init(eosio::name caller, eosio::asset init_qrc, eosio::asset init_spax, uint16_t fee_bps);

    [[eosio::action]]
    void swapqrc(eosio::name trader, eosio::asset quantity_in, eosio::asset min_out);

    [[eosio::action]]
    void addammliq(eosio::name provider, eosio::asset max_qrc, eosio::asset max_spax);

    [[eosio::action]]
    void remammliq(eosio::name provider, int64_t lp_shares);

    [[eosio::action]]
    void reconcileamm(eosio::name caller, eosio::name target_account);

    [[eosio::action]]
    void migrateamm(eosio::name caller, eosio::name rex_account);

    // BP Stakers + RAM Fee Pool + Jackpots
    [[eosio::action]]
    void setbpcomm(eosio::name bp_account, uint16_t commission_bps);

    [[eosio::action]]
    void setbppoolcfg(
        eosio::name bp_account,
        bool        accept_external_stake,
        int64_t     max_external_spax_units
    );

    [[eosio::action]]
    void applybpcomm(eosio::name caller, eosio::name bp_account);

    [[eosio::action]]
    void syncbpstats(eosio::name caller, eosio::name bp_account, uint32_t blocks_in_epoch);

    [[eosio::action]]
    void unstakebp(eosio::name staker, eosio::name bp_account, int64_t spax_units);

    [[eosio::action]]
    void claimbpunbnd(eosio::name staker, eosio::name bp_account);

    [[eosio::action("claimbprew")]]
    void claimbpreward(eosio::name actor, eosio::name bp_account);

    [[eosio::action]]
    void drawjackpot(eosio::name caller, uint8_t tier_id);

    [[eosio::action]]
    void reqbeacon(
        eosio::name        caller,
        uint64_t           context_id,
        uint8_t            k_count,
        eosio::checksum256 context_32b
    );

    [[eosio::action]]
    void fulfillreq(
        eosio::name caller,
        eosio::name request_owner,
        uint64_t    context_id
    );

    [[eosio::action]]
    void cancelreq(
        eosio::name caller,
        uint64_t    context_id
    );

    [[eosio::action]]
    void setspaxgate(
        bool    enforce_guardian_spax_bond,
        int64_t min_guardian_spax_units,
        bool    enforce_consumer_spax_stake,
        int64_t min_consumer_spax_units,
        bool    enforce_two_step_reqbeacon
    );

    [[eosio::action]]
    void prunebpstkr(eosio::name bp_account);

    [[eosio::action]]
    void setbpgate(
        bool     enforce_bp_own_bond,
        int64_t  min_bp_own_spax_units,
        uint16_t qc_weight_bps,
        uint16_t min_qc_participation_bps
    );

    [[eosio::action]]
    void syncbpstats2(
        eosio::name caller,
        eosio::name bp_account,
        uint32_t    blocks_in_epoch,
        uint32_t    qcs_signed_in_epoch,
        uint32_t    expected_qcs_in_epoch
    );

    [[eosio::action]]
    void setguardcfg(
        bool     enable_rotating_committees,
        uint8_t  committee_size_n,
        uint8_t  ack_quorum,
        uint8_t  max_per_operator_group,
        uint8_t  miss_exclude_threshold,
        uint32_t exclusion_cooldown_sec
    );

    [[eosio::action]]
    void setguardcfg2(
        bool     require_committee_hash,
        bool     exclude_own_group,
        uint32_t max_exclusion_cooldown_sec
    );

    [[eosio::action]]
    void setguardgrp(
        eosio::name caller,
        eosio::name guardian,
        eosio::name operator_group_id,
        bool        active
    );

    [[eosio::action]]
    void guardhb(eosio::name guardian);

    [[eosio::action]]
    void sweepguardlv(eosio::name caller, uint32_t max_tickets);

    [[eosio::action]]
    void auditbpstake(eosio::name caller, eosio::name bp_account);

    [[eosio::action]]
    void auditsolv(eosio::name caller);

    [[eosio::action]]
    void backfillcred(
        eosio::name caller,
        eosio::name owner,
        int64_t     backed_qrc_units,
        int64_t     backed_spax_units
    );

    [[eosio::action]]
    void latchammmig(eosio::name caller);

    [[eosio::action]]
    void evdraw5(
        eosio::name           consumer,
        uint64_t              context_id,
        std::vector<uint16_t> values,
        eosio::asset          fee_charged
    );

    [[eosio::action]]
    void evbeacon(
        uint64_t                 beacon_id,
        uint64_t                 context_id,
        eosio::name              caller,
        std::vector<uint64_t>    ticket_ids,
        std::vector<eosio::name> generator_accounts,
        eosio::checksum256       beacon_digest
    );

    using evdraw5_action  = eosio::action_wrapper<"evdraw5"_n, &qrandom_paradice_contract::evdraw5>;
    using evbeacon_action = eosio::action_wrapper<"evbeacon"_n, &qrandom_paradice_contract::evbeacon>;

private:
    void auto_prune_consumed_pool(qrandom_config& cfg, uint32_t needed_slots);
    void auto_prune_old_results(qrandom_config& cfg, uint32_t max_erase);
    int64_t compute_internal_schedule_price_units(const qrandom_config& cfg, const price_config& pcfg) const;
    int64_t resolve_price_units(qrandom_config& cfg) const;

    eosio::checksum256 verify_qc51_frame_only(
        const eosio::public_key&    stick_pubkey_r1,
        const std::vector<uint8_t>& qc51_frame_32b,
        const eosio::signature&     qc51_stick_sig_r1
    ) const;

    void record_qc51_frame(
        eosio::name               payer,
        eosio::name               owner,
        uint32_t                  device_serial,
        const eosio::checksum256& qc51_digest
    );

    void check_pubkey_globally_unique(const eosio::public_key& pk, bool require_on_curve = true) const;
    void check_stick_pubkey_unique_across_generators(eosio::name owner, const eosio::public_key& stick_pub_r1, uint32_t device_serial) const;

    void append_validated_batch_to_pool(
        qrandom_config&              cfg,
        generators_table&            gens,
        generators_table::const_iterator g_it,
        eosio::name                  generator,
        uint64_t                     seq_num,
        const std::vector<uint16_t>& values,
        const eosio::checksum256&    frame_digest
    );

    void commit_ticket_internal(
        qrandom_config&                         cfg,
        generators_table&                       gens,
        generators_table::const_iterator        g_it,
        eosio::name                             generator,
        uint64_t                                chip_id,
        uint64_t                                seq_num,
        const eosio::checksum256&               commit_hash,
        const std::vector<eosio::checksum256>&  vss_commitments,
        const std::vector<std::vector<uint8_t>>& encrypted_shamir_shares,
        const std::vector<uint8_t>&             encrypted_ticket_payload,
        const eosio::checksum256&               frame_digest,
        const eosio::signature&                 hw_sig_r1
    );

    void commit_ticket_v3_internal(
        qrandom_config&                         cfg,
        generators_table&                       gens,
        generators_table::const_iterator        g_it,
        eosio::name                             generator,
        uint64_t                                chip_id,
        uint64_t                                seq_num,
        const eosio::checksum256&               commit_hash,
        const std::vector<eosio::checksum256>&  share_commitments,
        const std::vector<std::vector<uint8_t>>& encrypted_shamir_shares,
        const std::vector<uint8_t>&             encrypted_ticket_payload,
        const eosio::checksum256&               frame_digest,
        const eosio::signature&                 hw_sig_r1
    );

    std::vector<uint16_t> pop_quantum_values(
        qrandom_config&    cfg,
        eosio::name        consumer,
        uint32_t           count,
        uint64_t           context_id,
        const std::string& memo
    );

    struct credit_debit_split {
        uint64_t paid_used  = 0ULL;
        uint64_t promo_used = 0ULL;
    };

    credit_debit_split debit_credits_and_accrue_fee(
        qrandom_config& cfg,
        eosio::name     consumer,
        uint64_t        credits_amount
    );

    uint16_t consume_ticket_paid_ratio_bps(uint64_t ticket_id);

    void mint_paid_utility_credits(
        eosio::name beneficiary,
        uint64_t    credits_amount,
        int64_t     qrng_units,
        int64_t     spx_units
    );

    static void apply_quality_transition(
        generator_info&           gen,
        uint64_t                  epoch_id,
        uint16_t                  quality_bps,
        bool                      hard_fault,
        const eosio::checksum256& report_hash
    );

    void check_stick_not_revoked(uint32_t device_serial) const;
    // Returns false when the generator row still carries a non-zero legacy (non-QRC) reward
    // balance: the credit is skipped instead of reverting, so one unmigrated row can never
    // abort epoch `distribute` for every other participant (the caller carries the share forward).
    bool credit_generator_or_vault_qrc(eosio::name generator, int64_t qrc_units);
    void note_generator_ticket_activity(
        eosio::name           owner,
        eosio::time_point_sec now,
        bool                  became_available,
        bool                  revealed
    );
    bool is_bonded_guardian(const qrandom_config& cfg, eosio::name guardian) const;
    void require_bonded_guardian(const qrandom_config& cfg, eosio::name guardian) const;
    void require_consumer_spax_stake(const qrandom_config& cfg, eosio::name acct) const;
    int64_t get_bp_own_bond_units(eosio::name bp_account) const;
    void sync_matured_bp_commission(
        bpstakers_table&                bpst,
        bpstakers_table::const_iterator bp_it,
        eosio::time_point_sec           now
    );
    void notify_eosio_bp_votes_changed() const;
    bool is_local_amm_migrated() const;
    void require_audit_authority(const qrandom_config& cfg, eosio::name caller) const;
    void reconcile_bp_stake_pool_internal(eosio::name bp_account) const;
    void compute_qrandom_liabilities_internal(
        const qrandom_config& cfg,
        const qrand_cfg2_row& cfg2,
        bool                  include_local_amm,
        __uint128_t&          out_liab_spax,
        __uint128_t&          out_liab_qrc,
        bool                  require_all_credits_backed = true
    ) const;
    int64_t get_contract_token_balance_units(eosio::name token_contract, eosio::symbol sym) const;
    uint32_t tally_expired_pending_committees_internal(
        const qrandom_config& cfg,
        eosio::time_point_sec now,
        uint32_t              max_tickets
    );
    std::vector<eosio::name> select_ticket_committee(
        const qrandom_config& cfg,
        eosio::name           generator,
        uint64_t              chip_id,
        uint64_t              seq_num,
        eosio::time_point_sec now,
        bool                  use_v2 = false
    ) const;
    void record_ticket_committee_internal(
        const qrandom_config& cfg,
        eosio::name           payer,
        uint64_t              ticket_id,
        eosio::name           generator,
        uint64_t              chip_id,
        uint64_t              seq_num,
        size_t                share_count,
        eosio::time_point_sec now
    );
    std::vector<uint64_t> select_lafortuna_tickets(
        const qrandom_config&     cfg,
        const eosio::checksum256& anchor_32b,
        uint64_t                  assign_seq,
        size_t                    k_count,
        eosio::time_point_sec     now,
        std::vector<uint64_t>&    out_expired_zombies,
        eosio::time_point_sec     max_committed_at = eosio::time_point_sec(0U)
    ) const;

    static std::vector<uint16_t> derive_ticket_qvalues(
        uint64_t                    chip_id,
        uint64_t                    seq_num,
        const std::vector<uint8_t>& ticket_seed_a0,
        uint32_t                    count
    );
};

} // namespace qrandom_paradice
