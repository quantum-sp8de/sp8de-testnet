// SPDX-License-Identifier: Apache-2.0
// SP8DE Reusable Game Backend SDK â€” 4-Mode Sovereign Per-Table Entropy Pool Policy (`entropy_pool_policy.hpp`).
// Supports all 4 on-chain table entropy modes across Roulette, Plinko, Crash, Blackjack, and custom games:
//   0 = PUBLIC_REPUTATION_POOL   : Bonded `qrandom.para` generators (`staked_spx >= 100,000.0000 SPX`,
//                                  `quality_eff_bps >= 9500`, `!quarantined`). Note: `qrandom.para` / `quant.random`
//                                  quotas operate strictly as prepaid non-transferable utility credits with
//                                  stable utility pricing (`HR-04`).
//   1 = OWN_DEVICES_ONLY         : Table owner binds `1..16` of their own compressed `PUB_R1_` (`33B`) `:7852`
//                                  enclave/device keys, reusable across multiple tables without re-bonding 100k SPX.
//   2 = FRIENDS_AND_FAMILY_QUORUM: `k`-of-`m` approved circle (`1 <= min_quorum_k <= m <= 16`) with XOR +
//                                  La Fortuna mixing across `>= k` distinct approved devices in strictly ascending
//                                  `slot_id` order, supporting BOTH plaintext `PUB_R1_` allowlists AND salted
//                                  commitments (`SHA256("SP8DE_POOL_DEV_V1" || table_salt_32b || pub_r1_33b)`).
//   3 = HYBRID_PUBLIC_XOR_FRIENDS: Derives `SHA256("SP8DE_HYBRID_POOL_V1" || N_public_rep_32b || N_friends_32b)`
//                                  (`84B` preimage) â€” unpredictable if EITHER the public high-rep pool OR >=1
//                                  participating Friends-&-Family enclave/device is uncompromised.
// Zero floating-point operations.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <eosio/asset.hpp>
#include <eosio/check.hpp>
#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/time.hpp>

#include <sp8de_game_sdk/rejection_sampler.hpp>
#include <sp8de_game_sdk/session_auth.hpp>

namespace external {

// Exact binary read-only views into `qrandom.para` (`qrandom_paradice`) tables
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

struct qrandom_pool_view {
    uint64_t              pool_id       = 0ULL;
    eosio::name           generator     = {};
    uint64_t              generator_seq = 0ULL;
    uint16_t              qvalue        = 0U;
    eosio::checksum256    digest        = {};
    eosio::time_point_sec submitted_at  = {};
    bool                  consumed      = false;

    uint64_t primary_key() const { return pool_id; }

    EOSLIB_SERIALIZE(
        qrandom_pool_view,
        (pool_id)(generator)(generator_seq)(qvalue)(digest)(submitted_at)(consumed)
    )
};

using qrandom_generators_table = eosio::multi_index<"generators"_n, qrandom_generator_view>;
using qrandom_randpool_table   = eosio::multi_index<"randpool"_n, qrandom_pool_view>;

struct qrandom_beacon_view {
    uint64_t                 beacon_id          = 0ULL;
    uint64_t                 context_id         = 0ULL;
    eosio::name              caller             = {};
    std::vector<uint64_t>    ticket_ids         = {};
    std::vector<eosio::name> generator_accounts = {};
    eosio::checksum256       context_32b        = {};
    eosio::checksum256       beacon_digest      = {};
    eosio::time_point_sec    drawn_at           = {};

    uint64_t primary_key() const { return beacon_id; }

    EOSLIB_SERIALIZE(
        qrandom_beacon_view,
        (beacon_id)(context_id)(caller)(ticket_ids)(generator_accounts)(context_32b)(beacon_digest)(drawn_at)
    )
};
using qrandom_beacons_table = eosio::multi_index<"beacons"_n, qrandom_beacon_view>;

struct qrandom_beaconmeta_view {
    uint64_t              beacon_id            = 0ULL;
    eosio::time_point_sec assigned_at          = {};
    uint8_t               distinct_group_count = 0U;

    uint64_t primary_key() const { return beacon_id; }

    EOSLIB_SERIALIZE(qrandom_beaconmeta_view, (beacon_id)(assigned_at)(distinct_group_count))
};
using qrandom_beaconmeta_table = eosio::multi_index<"beaconmeta"_n, qrandom_beaconmeta_view>;

struct qrandom_ticket_view {
    uint64_t                         ticket_id                = 0ULL;
    eosio::name                      generator_account        = {};
    uint64_t                         chip_id                  = 0ULL;
    uint64_t                         seq_num                  = 0ULL;
    eosio::checksum256               commit_hash              = {};
    std::vector<eosio::checksum256>  vss_commitments          = {};
    std::vector<std::vector<uint8_t>> encrypted_shamir_shares = {};
    std::vector<uint8_t>             encrypted_ticket_payload = {};
    std::vector<uint16_t>            revealed_qvalues         = {};
    eosio::checksum256               revealed_ticket_32b      = {};
    eosio::checksum256               frame_digest             = {};
    eosio::signature                 hw_sig_r1                = {};
    std::vector<eosio::name>         acked_guardians          = {};
    uint8_t                          ack_count                = 0U;
    uint64_t                         context_id               = 0ULL;
    eosio::time_point_sec            committed_at             = {};
    eosio::time_point_sec            reveal_deadline          = {};
    uint8_t                          status                   = 0U;
    bool                             beacon_consumed          = false;

    uint64_t primary_key() const { return ticket_id; }

    EOSLIB_SERIALIZE(
        qrandom_ticket_view,
        (ticket_id)(generator_account)(chip_id)(seq_num)(commit_hash)
        (vss_commitments)(encrypted_shamir_shares)(encrypted_ticket_payload)
        (revealed_qvalues)(revealed_ticket_32b)
        (frame_digest)(hw_sig_r1)(acked_guardians)(ack_count)(context_id)
        (committed_at)(reveal_deadline)(status)(beacon_consumed)
    )
};
using qrandom_tickets_table = eosio::multi_index<"tickets"_n, qrandom_ticket_view>;

struct qrandom_credit_view {
    eosio::name           owner             = {};
    uint64_t              balance_credits   = 0ULL;
    uint64_t              lifetime_issued   = 0ULL;
    uint64_t              lifetime_redeemed = 0ULL;
    uint64_t              lifetime_expired  = 0ULL;
    eosio::time_point_sec expires_at        = {};
    bool                  frozen            = false;

    uint64_t primary_key() const { return owner.value; }

    EOSLIB_SERIALIZE(
        qrandom_credit_view,
        (owner)(balance_credits)(lifetime_issued)(lifetime_redeemed)(lifetime_expired)(expires_at)(frozen)
    )
};
using qrandom_credits_table = eosio::multi_index<"credits"_n, qrandom_credit_view>;

struct qrandom_promo_credit_view {
    eosio::name           owner                 = {};
    uint64_t              promo_balance_credits = 0ULL;
    uint64_t              lifetime_promo_issued = 0ULL;
    uint64_t              lifetime_promo_redeemed = 0ULL;
    uint64_t              lifetime_promo_expired  = 0ULL;
    eosio::time_point_sec expires_at            = {};

    uint64_t primary_key() const { return owner.value; }

    EOSLIB_SERIALIZE(
        qrandom_promo_credit_view,
        (owner)(promo_balance_credits)(lifetime_promo_issued)(lifetime_promo_redeemed)(lifetime_promo_expired)(expires_at)
    )
};
using qrandom_promocreds_table = eosio::multi_index<"promocreds"_n, qrandom_promo_credit_view>;

} // namespace external

namespace sp8de_game_sdk {

static constexpr uint64_t PUBLIC_BEACON_ID_FLAG = (1ULL << 63U);

struct table_beacon_watermark_row {
    uint64_t table_id       = 0ULL;
    uint64_t last_beacon_id = 0ULL;

    uint64_t primary_key() const { return table_id; }

    EOSLIB_SERIALIZE(table_beacon_watermark_row, (table_id)(last_beacon_id))
};
using table_beacon_watermarks_table = eosio::multi_index<"tablebcn"_n, table_beacon_watermark_row>;

enum class EntropyPoolMode : uint8_t {
    PUBLIC_REPUTATION_POOL    = 0U,
    OWN_DEVICES_ONLY          = 1U,
    FRIENDS_AND_FAMILY_QUORUM = 2U,
    HYBRID_PUBLIC_XOR_FRIENDS = 3U
};

static constexpr uint8_t  ENTROPY_MODE_PUBLIC_REP         = 0U;
static constexpr uint8_t  ENTROPY_MODE_OWN_DEVICES        = 1U;
static constexpr uint8_t  ENTROPY_MODE_FRIENDS_QUORUM     = 2U;
static constexpr uint8_t  ENTROPY_MODE_HYBRID_PUB_FRIENDS = 3U;

static constexpr int64_t  MIN_PUBLIC_REP_STAKED_SPX       = 1000000000LL; // 100,000.0000 SPX floor
static constexpr uint16_t MIN_PUBLIC_REP_QUALITY_BPS      = 9500U;        // >= 95.00% NIST SP 800-22 floor
static constexpr size_t   MAX_APPROVED_POOL_DEVICES       = 16U;          // 1..16 devices per table circle

struct approved_pool_device {
    uint8_t            slot_id        = 0U;
    std::string        label          = "";
    bool               is_salted      = false;
    eosio::public_key  pubkey_r1      = {};
    eosio::checksum256 commitment_32b = {};
    bool               active         = true;

    EOSLIB_SERIALIZE(approved_pool_device, (slot_id)(label)(is_salted)(pubkey_r1)(commitment_32b)(active))
};

struct table_entropy_policy {
    uint8_t                           entropy_mode          = ENTROPY_MODE_PUBLIC_REP;
    int64_t                           min_staked_spx        = MIN_PUBLIC_REP_STAKED_SPX;
    uint16_t                          min_quality_eff_bps   = MIN_PUBLIC_REP_QUALITY_BPS;
    uint8_t                           min_quorum_k          = 1U;
    bool                              salt_is_committed     = false;
    eosio::checksum256                table_salt_or_commit  = {};
    uint64_t                          last_public_pool_id   = 0ULL;
    std::vector<approved_pool_device> approved_devices      = {};

    EOSLIB_SERIALIZE(table_entropy_policy,
        (entropy_mode)(min_staked_spx)(min_quality_eff_bps)(min_quorum_k)
        (salt_is_committed)(table_salt_or_commit)(last_public_pool_id)(approved_devices))
};

struct device_entropy_share {
    uint8_t            slot_id         = 0U;
    eosio::public_key  device_pubkey   = {};
    eosio::checksum256 raw_entropy_32b = {};
    eosio::signature   sig_r1          = {};

    EOSLIB_SERIALIZE(device_entropy_share, (slot_id)(device_pubkey)(raw_entropy_32b)(sig_r1))
};

struct entropy_draw_bundle {
    uint64_t                          public_pool_id = 0ULL;
    eosio::checksum256                table_salt_32b = {};
    std::vector<device_entropy_share> device_shares  = {};

    EOSLIB_SERIALIZE(entropy_draw_bundle, (public_pool_id)(table_salt_32b)(device_shares))
};

// Snapshots the strictly-post-commitment minimum `pool_id` (`head + 1`) at bet/commit time (`QRNG-01`/`QRNG-02`).
inline uint64_t next_head_pool_id(eosio::name qrandom_contract, uint64_t last_public_pool_id = 0ULL) {
    external::qrandom_randpool_table pool_tbl(qrandom_contract, qrandom_contract.value);
    uint64_t tbl_next = 1ULL;
    if (pool_tbl.begin() != pool_tbl.end()) {
        auto last_it = pool_tbl.end();
        --last_it;
        tbl_next = last_it->pool_id + 1ULL;
    }
    const uint64_t policy_next = last_public_pool_id + 1ULL;
    return (tbl_next > policy_next) ? tbl_next : policy_next;
}

// Vendor-unlinkable Friends-&-Family commitment (`G-UNLINK` exact 82-byte preimage):
//   SHA256("SP8DE_POOL_DEV_V1" (17B) || table_salt_32b (32B) || pub_r1_33b (33B))
inline eosio::checksum256 compute_pool_dev_commitment_v1(
    const eosio::checksum256& table_salt_32b,
    const eosio::public_key&  pub_r1
) {
    validate_compressed_pub_r1(pub_r1, "compute_pool_dev_commitment_v1 requires compressed 33-byte PUB_R1");
    static constexpr char TAG[] = "SP8DE_POOL_DEV_V1"; // 17 bytes
    uint8_t buf[17U + 32U + 33U] = {0U};
    static_assert(sizeof(buf) == 82U, "SP8DE_POOL_DEV_V1 preimage must be exact 82 bytes (17 + 32 + 33)");
    std::memcpy(buf + 0U, TAG, 17U);
    const auto salt_arr = table_salt_32b.extract_as_byte_array();
    std::memcpy(buf + 17U, salt_arr.data(), 32U);
    std::memcpy(buf + 49U, pub_r1.data.data(), 33U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Legacy V1 helper retained for reference only (`compute_device_draw_digest_v2` is enforced on-chain):
inline eosio::checksum256 compute_device_draw_digest_v1(
    eosio::name               contract_self,
    uint64_t                  table_id,
    uint64_t                  round_id,
    const eosio::checksum256& raw_entropy_32b
) {
    static constexpr char TAG[] = "SP8DE_DEV_DRAW_V1"; // 17 bytes
    uint8_t buf[17U + 8U + 8U + 8U + 32U] = {0U};
    static_assert(sizeof(buf) == 73U, "SP8DE_DEV_DRAW_V1 preimage must be exact 73 bytes");
    std::memcpy(buf + 0U, TAG, 17U);
    write_le64_sdk(buf + 17U, contract_self.value);
    write_le64_sdk(buf + 25U, table_id);
    write_le64_sdk(buf + 33U, round_id);
    const auto eb = raw_entropy_32b.extract_as_byte_array();
    std::memcpy(buf + 41U, eb.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Chain-bound replay-protected enclave/device draw signature digest (`105B` preimage, `QRNG-01` / `GAME-06`):
//   SHA256("SP8DE_DEV_DRAW_V2" (17B) || chain_id (32B) || contract_self_le64 (8B) ||
//          table_id_le64 (8B) || round_id_le64 (8B) || raw_entropy_32b (32B))
inline eosio::checksum256 compute_device_draw_digest_v2(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    uint64_t                  table_id,
    uint64_t                  round_id,
    const eosio::checksum256& raw_entropy_32b
) {
    static constexpr char TAG[] = "SP8DE_DEV_DRAW_V2"; // 17 bytes
    uint8_t buf[17U + 32U + 8U + 8U + 8U + 32U] = {0U};
    static_assert(sizeof(buf) == 105U, "SP8DE_DEV_DRAW_V2 preimage must be exact 105 bytes");
    std::memcpy(buf + 0U, TAG, 17U);
    const auto cid = chain_id.extract_as_byte_array();
    std::memcpy(buf + 17U, cid.data(), 32U);
    write_le64_sdk(buf + 49U, contract_self.value);
    write_le64_sdk(buf + 57U, table_id);
    write_le64_sdk(buf + 65U, round_id);
    const auto eb = raw_entropy_32b.extract_as_byte_array();
    std::memcpy(buf + 73U, eb.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Pre-committed round device subset & entropy commitment locked at bet time (`QRNG-01`, `GAME-06`):
//   SHA256("SP8DE_ROUND_SHARES_COMMIT_V1" (28B) || slot_mask_le16 (2B) || H(e_0) || ... || H(e_{r-1}))
// Eliminates both subset C(m, r) grinding and last-signer raw_entropy_32b grinding after player bets lock.
inline eosio::checksum256 compute_round_shares_commit_from_hashes(
    uint16_t                               slot_mask_u16,
    const std::vector<eosio::checksum256>& entropy_hashes_asc
) {
    eosio::check(
        !entropy_hashes_asc.empty() && entropy_hashes_asc.size() <= MAX_APPROVED_POOL_DEVICES,
        "entropy_hashes_asc must contain 1..16 share hashes"
    );
    uint8_t popcnt = 0U;
    for (uint16_t m = slot_mask_u16; m != 0U; m = static_cast<uint16_t>(m & (m - 1U))) {
        ++popcnt;
    }
    eosio::check(popcnt == entropy_hashes_asc.size(), "slot_mask_u16 popcount mismatches entropy_hashes_asc count");

    static constexpr char TAG[] = "SP8DE_ROUND_SHARES_COMMIT_V1"; // 28 bytes
    std::vector<uint8_t> buf(28U + 2U + 32U * entropy_hashes_asc.size(), 0U);
    std::memcpy(buf.data() + 0U, TAG, 28U);
    write_le16_sdk(buf.data() + 28U, slot_mask_u16);
    size_t off = 30U;
    for (const auto& h : entropy_hashes_asc) {
        const auto hb = h.extract_as_byte_array();
        std::memcpy(buf.data() + off, hb.data(), 32U);
        off += 32U;
    }
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

inline eosio::checksum256 compute_round_shares_commit_v1(
    const std::vector<device_entropy_share>& shares_asc
) {
    eosio::check(
        !shares_asc.empty() && shares_asc.size() <= MAX_APPROVED_POOL_DEVICES,
        "shares_asc must contain 1..16 device shares"
    );
    uint16_t mask = 0U;
    std::vector<eosio::checksum256> hashes;
    hashes.reserve(shares_asc.size());
    for (size_t i = 0U; i < shares_asc.size(); ++i) {
        eosio::check(shares_asc[i].slot_id < MAX_APPROVED_POOL_DEVICES, "share slot_id out of bounds");
        eosio::check(
            i == 0U || shares_asc[i].slot_id > shares_asc[i - 1U].slot_id,
            "device_shares must be in strictly ascending slot_id order"
        );
        mask = static_cast<uint16_t>(mask | static_cast<uint16_t>(1U << shares_asc[i].slot_id));
        const auto eb = shares_asc[i].raw_entropy_32b.extract_as_byte_array();
        hashes.push_back(eosio::sha256(reinterpret_cast<const char*>(eb.data()), 32U));
    }
    return compute_round_shares_commit_from_hashes(mask, hashes);
}

// Hybrid mode 3 domain-separated PRF/RO combiner (`84B` preimage):
//   SHA256("SP8DE_HYBRID_POOL_V1" (20B) || N_public_rep_32b (32B) || N_friends_32b (32B))
inline eosio::checksum256 compute_hybrid_pool_digest_v1(
    const eosio::checksum256& n_public_rep_32b,
    const eosio::checksum256& n_friends_32b
) {
    static constexpr char TAG[] = "SP8DE_HYBRID_POOL_V1"; // 20 bytes
    uint8_t buf[20U + 32U + 32U] = {0U};
    static_assert(sizeof(buf) == 84U, "SP8DE_HYBRID_POOL_V1 preimage must be exact 84 bytes (20 + 32 + 32)");
    std::memcpy(buf + 0U, TAG, 20U);
    const auto p_arr = n_public_rep_32b.extract_as_byte_array();
    const auto f_arr = n_friends_32b.extract_as_byte_array();
    std::memcpy(buf + 20U, p_arr.data(), 32U);
    std::memcpy(buf + 52U, f_arr.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline uint8_t count_active_pool_devices(const table_entropy_policy& policy) noexcept {
    uint8_t cnt = 0U;
    for (const auto& dev : policy.approved_devices) {
        if (dev.active) {
            ++cnt;
        }
    }
    return cnt;
}

inline void validate_initial_entropy_policy(table_entropy_policy& policy) {
    eosio::check(
        policy.entropy_mode <= ENTROPY_MODE_HYBRID_PUB_FRIENDS,
        "invalid EntropyPoolMode (must be 0..3)"
    );

    if (policy.entropy_mode == ENTROPY_MODE_PUBLIC_REP ||
        policy.entropy_mode == ENTROPY_MODE_HYBRID_PUB_FRIENDS) {
        if (policy.min_staked_spx == 0LL) {
            policy.min_staked_spx = MIN_PUBLIC_REP_STAKED_SPX;
        }
        if (policy.min_quality_eff_bps == 0U) {
            policy.min_quality_eff_bps = MIN_PUBLIC_REP_QUALITY_BPS;
        }
        eosio::check(
            policy.min_staked_spx >= MIN_PUBLIC_REP_STAKED_SPX,
            "PUBLIC_REPUTATION_POOL requires min_staked_spx >= 100,000.0000 SPX (1000000000 units)"
        );
        eosio::check(
            policy.min_quality_eff_bps >= MIN_PUBLIC_REP_QUALITY_BPS && policy.min_quality_eff_bps <= 10000U,
            "PUBLIC_REPUTATION_POOL requires min_quality_eff_bps in 9500..10000"
        );
    }

    eosio::check(
        policy.approved_devices.size() <= MAX_APPROVED_POOL_DEVICES,
        "approved_devices cannot exceed 16 slots"
    );

    for (size_t i = 0U; i < policy.approved_devices.size(); ++i) {
        auto& d = policy.approved_devices[i];
        d.slot_id = static_cast<uint8_t>(i);
        eosio::check(d.label.size() <= 48U, "device label exceeds 48 bytes");
        if (d.is_salted) {
            eosio::check(
                policy.entropy_mode == ENTROPY_MODE_FRIENDS_QUORUM ||
                policy.entropy_mode == ENTROPY_MODE_HYBRID_PUB_FRIENDS,
                "salted SP8DE_POOL_DEV_V1 commitments are strictly for Friends-&-Family / Hybrid modes (2 or 3)"
            );
            eosio::check(
                policy.salt_is_committed && !is_zero_bytes_sdk(policy.table_salt_or_commit.data(), 32U),
                "salted device slots require salt_is_committed && non-zero table_salt_or_commit (QRNG-11)"
            );
            eosio::check(
                !is_zero_bytes_sdk(d.commitment_32b.data(), 32U),
                "salted pool device commitment_32b cannot be all zeros"
            );
            d.pubkey_r1 = eosio::public_key{};
        } else {
            validate_compressed_pub_r1(d.pubkey_r1, "approved plaintext pool device must be compressed PUB_R1");
            for (size_t prev = 0U; prev < i; ++prev) {
                if (policy.approved_devices[prev].active && !policy.approved_devices[prev].is_salted) {
                    eosio::check(
                        policy.approved_devices[prev].pubkey_r1 != d.pubkey_r1,
                        "duplicate PUB_R1 key within the same table's approved_devices list"
                    );
                }
            }
        }
    }

    if (policy.entropy_mode != ENTROPY_MODE_PUBLIC_REP) {
        eosio::check(
            policy.min_quorum_k >= 1U && policy.min_quorum_k <= MAX_APPROVED_POOL_DEVICES,
            "min_quorum_k must be in 1..16"
        );
        const uint8_t active_m = count_active_pool_devices(policy);
        if (active_m > 0U) {
            eosio::check(
                policy.min_quorum_k <= active_m,
                "min_quorum_k cannot exceed active approved device count m"
            );
        }
    }
}

inline uint8_t approve_pool_device(
    table_entropy_policy&     policy,
    const std::string&        label,
    bool                      is_salted,
    const eosio::public_key&  pubkey_r1,
    const eosio::checksum256& commitment_32b,
    uint8_t                   new_min_quorum_k
) {
    eosio::check(
        policy.entropy_mode != ENTROPY_MODE_PUBLIC_REP,
        "cannot approve private devices on a pure Mode 0 PUBLIC_REPUTATION_POOL table"
    );
    eosio::check(label.size() <= 48U, "device label exceeds 48 bytes");

    if (is_salted) {
        eosio::check(
            policy.entropy_mode == ENTROPY_MODE_FRIENDS_QUORUM ||
            policy.entropy_mode == ENTROPY_MODE_HYBRID_PUB_FRIENDS,
            "salted commitments require Mode 2 (FRIENDS_AND_FAMILY_QUORUM) or Mode 3 (HYBRID)"
        );
        eosio::check(
            policy.salt_is_committed && !is_zero_bytes_sdk(policy.table_salt_or_commit.data(), 32U),
            "salted commitments require salt_is_committed && non-zero table_salt_or_commit (QRNG-11)"
        );
        eosio::check(!is_zero_bytes_sdk(commitment_32b.data(), 32U), "commitment_32b cannot be zero");
        for (const auto& existing : policy.approved_devices) {
            if (existing.active && existing.is_salted) {
                eosio::check(existing.commitment_32b != commitment_32b, "duplicate salted commitment on table");
            }
        }
    } else {
        validate_compressed_pub_r1(pubkey_r1, "approved device must use compressed 33-byte PUB_R1 key");
        for (const auto& existing : policy.approved_devices) {
            if (existing.active && !existing.is_salted) {
                eosio::check(existing.pubkey_r1 != pubkey_r1, "PUB_R1 already active on this table");
            }
        }
    }

    uint8_t assigned_slot = 0xFFU;
    for (auto& d : policy.approved_devices) {
        if (!d.active) {
            d.label          = label;
            d.is_salted      = is_salted;
            d.pubkey_r1      = is_salted ? eosio::public_key{} : pubkey_r1;
            d.commitment_32b = is_salted ? commitment_32b : eosio::checksum256{};
            d.active         = true;
            assigned_slot    = d.slot_id;
            break;
        }
    }
    if (assigned_slot == 0xFFU) {
        eosio::check(
            policy.approved_devices.size() < MAX_APPROVED_POOL_DEVICES,
            "table already has maximum 16 approved pool devices"
        );
        assigned_slot = static_cast<uint8_t>(policy.approved_devices.size());
        approved_pool_device dev{};
        dev.slot_id        = assigned_slot;
        dev.label          = label;
        dev.is_salted      = is_salted;
        dev.pubkey_r1      = is_salted ? eosio::public_key{} : pubkey_r1;
        dev.commitment_32b = is_salted ? commitment_32b : eosio::checksum256{};
        dev.active         = true;
        policy.approved_devices.push_back(dev);
    }

    const uint8_t active_m = count_active_pool_devices(policy);
    if (new_min_quorum_k > 0U) {
        eosio::check(
            new_min_quorum_k <= active_m && new_min_quorum_k <= MAX_APPROVED_POOL_DEVICES,
            "new_min_quorum_k must be in 1..active_approved_devices"
        );
        policy.min_quorum_k = new_min_quorum_k;
    } else if (policy.min_quorum_k > active_m) {
        policy.min_quorum_k = active_m;
    }
    return assigned_slot;
}

inline void revoke_pool_device(
    table_entropy_policy& policy,
    uint8_t               slot_id,
    uint8_t               new_min_quorum_k
) {
    eosio::check(slot_id < policy.approved_devices.size(), "slot_id out of bounds");
    eosio::check(policy.approved_devices[slot_id].active, "device slot is already revoked");

    policy.approved_devices[slot_id].active = false;
    const uint8_t remaining_m = count_active_pool_devices(policy);
    if (new_min_quorum_k > 0U) {
        eosio::check(
            new_min_quorum_k <= remaining_m,
            "new_min_quorum_k exceeds remaining active approved devices"
        );
        policy.min_quorum_k = new_min_quorum_k;
    } else if (remaining_m > 0U) {
        eosio::check(
            policy.min_quorum_k <= remaining_m,
            "cannot revoke device below min_quorum_k without lowering new_min_quorum_k"
        );
    }
}

namespace detail_pool {

inline eosio::checksum256 verify_and_draw_commit_before_bet_beacon(
    eosio::name           qrandom_contract,
    eosio::name           contract_self,
    uint64_t              table_id,
    uint64_t              round_id,
    table_entropy_policy& policy,
    uint64_t              beacon_id,
    eosio::time_point_sec min_committed_at = eosio::time_point_sec(0U)
) {
    (void)policy;
    const uint64_t raw_beacon_id = (beacon_id & ~PUBLIC_BEACON_ID_FLAG);
    eosio::check(raw_beacon_id > 0ULL, "beacon_id must be positive");

    table_beacon_watermarks_table bcn_wm_tbl(contract_self, contract_self.value);
    auto wm_it = bcn_wm_tbl.find(table_id);
    const uint64_t prev_beacon_watermark = (wm_it != bcn_wm_tbl.end()) ? wm_it->last_beacon_id : 0ULL;
    eosio::check(raw_beacon_id > prev_beacon_watermark, "beacon_id must strictly advance to prevent replay");

    external::qrandom_beacons_table beacons_tbl(qrandom_contract, qrandom_contract.value);
    auto b_it = beacons_tbl.find(raw_beacon_id);
    eosio::check(b_it != beacons_tbl.end(), "beacon_id not found in qrandom.para beacons");
    eosio::check(
        b_it->generator_accounts.size() >= 3U && b_it->ticket_ids.size() >= 3U,
        "commit-before-bet beacon requires >= 3 distinct operators"
    );
    if (min_committed_at.sec_since_epoch() > 0U) {
        eosio::check(
            b_it->drawn_at > min_committed_at,
            "beacon must be drawn strictly after bet commitment"
        );
        external::qrandom_beaconmeta_table bm_tbl(qrandom_contract, qrandom_contract.value);
        auto bm_it = bm_tbl.find(raw_beacon_id);
        eosio::check(
            bm_it != bm_tbl.end() && bm_it->assigned_at > min_committed_at,
            "pre-bet assigned beacon rejected: beacon tickets must be assigned strictly after bet commitment"
        );
        external::qrandom_tickets_table tks_tbl(qrandom_contract, qrandom_contract.value);
        for (uint64_t tid : b_it->ticket_ids) {
            auto t_it = tks_tbl.find(tid);
            eosio::check(t_it != tks_tbl.end(), "beacon ticket pruned before settlement");
            eosio::check(
                t_it->committed_at <= min_committed_at,
                "commit-before-bet violation: beacon ticket was committed after bet placement"
            );
        }
        auto scan_it = b_it;
        while (scan_it != beacons_tbl.begin()) {
            --scan_it;
            if (scan_it->beacon_id <= prev_beacon_watermark ||
                scan_it->drawn_at.sec_since_epoch() <= min_committed_at.sec_since_epoch()) {
                break;
            }
            if (scan_it->generator_accounts.size() < 3U || scan_it->ticket_ids.size() < 3U) {
                continue;
            }
            auto prev_bm = bm_tbl.find(scan_it->beacon_id);
            if (prev_bm == bm_tbl.end() ||
                prev_bm->assigned_at.sec_since_epoch() <= min_committed_at.sec_since_epoch()) {
                continue;
            }
            bool prev_tickets_eligible = true;
            for (uint64_t ptid : scan_it->ticket_ids) {
                auto pt_it = tks_tbl.find(ptid);
                if (pt_it == tks_tbl.end() ||
                    pt_it->committed_at.sec_since_epoch() > min_committed_at.sec_since_epoch()) {
                    prev_tickets_eligible = false;
                    break;
                }
            }
            eosio::check(!prev_tickets_eligible, "must settle against first post-bet beacon");
        }
    }

    if (wm_it == bcn_wm_tbl.end()) {
        bcn_wm_tbl.emplace(contract_self, [&](auto& row) {
            row.table_id       = table_id;
            row.last_beacon_id = raw_beacon_id;
        });
    } else {
        bcn_wm_tbl.modify(wm_it, eosio::same_payer, [&](auto& row) {
            row.last_beacon_id = raw_beacon_id;
        });
    }

    static constexpr char TAG[] = "SP8DE_BEACON_DRAW_V1"; // 20 bytes
    uint8_t buf[20U + 8U + 8U + 8U + 8U + 32U] = {0U};
    std::memcpy(buf + 0U, TAG, 20U);
    write_le64_sdk(buf + 20U, contract_self.value);
    write_le64_sdk(buf + 28U, table_id);
    write_le64_sdk(buf + 36U, round_id);
    write_le64_sdk(buf + 44U, raw_beacon_id);
    const auto d_arr = b_it->beacon_digest.extract_as_byte_array();
    std::memcpy(buf + 52U, d_arr.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline eosio::checksum256 verify_and_draw_public_reputation(
    eosio::name           qrandom_contract,
    eosio::name           contract_self,
    uint64_t              table_id,
    uint64_t              round_id,
    table_entropy_policy& policy,
    uint64_t              public_pool_id,
    uint64_t              required_min_pool_id = 0ULL,
    eosio::time_point_sec min_submitted_after  = eosio::time_point_sec(0U)
) {
    // Explicit high-bit beacon tag (`PUBLIC_BEACON_ID_FLAG | beacon_id`) bypasses `randpool` cleanly
    if ((public_pool_id & PUBLIC_BEACON_ID_FLAG) != 0ULL) {
        return verify_and_draw_commit_before_bet_beacon(
            qrandom_contract, contract_self, table_id, round_id, policy,
            (public_pool_id & ~PUBLIC_BEACON_ID_FLAG), min_submitted_after
        );
    }

    // Commit-before-bet multi-operator unflagged beacon fallback when `randpool` has no matching ID
    external::qrandom_randpool_table pool_tbl(qrandom_contract, qrandom_contract.value);
    if (pool_tbl.find(public_pool_id) == pool_tbl.end()) {
        external::qrandom_beacons_table beacons_tbl(qrandom_contract, qrandom_contract.value);
        if (beacons_tbl.find(public_pool_id) != beacons_tbl.end()) {
            return verify_and_draw_commit_before_bet_beacon(
                qrandom_contract, contract_self, table_id, round_id, policy,
                public_pool_id, min_submitted_after
            );
        }
    }

    eosio::check(public_pool_id > policy.last_public_pool_id, "public_pool_id must strictly advance to prevent replay");
    eosio::check(public_pool_id >= required_min_pool_id, "public_pool_id below committed required_min_pool_id");

    auto p_it = pool_tbl.find(public_pool_id);
    eosio::check(p_it != pool_tbl.end(), "public_pool_id not found in qrandom.para randpool");
    eosio::check(!p_it->consumed, "qrandom.para randpool entry already marked consumed");

    if (min_submitted_after.sec_since_epoch() > 0U) {
        eosio::check(
            p_it->submitted_at > min_submitted_after,
            "randpool entry predates bet/round commitment (submitted_at must be strictly > committed_at)"
        );
    }

    // Sequential deterministic selection (`QRNG-01`, `QRNG-02`, `GAME-06`):
    // `public_pool_id` MUST equal the FIRST unconsumed row in `randpool` with
    // `pool_id >= max(required_min_pool_id, last_public_pool_id + 1)` and `submitted_at > min_submitted_after`.
    if (required_min_pool_id > 0ULL || min_submitted_after.sec_since_epoch() > 0U) {
        const uint64_t scan_from = (required_min_pool_id > policy.last_public_pool_id + 1ULL)
            ? required_min_pool_id
            : (policy.last_public_pool_id + 1ULL);
        auto seq_it = pool_tbl.lower_bound(scan_from);
        uint64_t first_unconsumed_pid = 0ULL;
        for (; seq_it != pool_tbl.end(); ++seq_it) {
            if (seq_it->consumed) {
                continue;
            }
            if (min_submitted_after.sec_since_epoch() > 0U && !(seq_it->submitted_at > min_submitted_after)) {
                continue;
            }
            first_unconsumed_pid = seq_it->pool_id;
            break;
        }
        eosio::check(first_unconsumed_pid != 0ULL, "no eligible post-commitment unconsumed randpool entry");
        eosio::check(
            public_pool_id == first_unconsumed_pid,
            "public_pool_id cherry-picking rejected: must equal first sequential unconsumed post-bet randpool entry"
        );
    }

    external::qrandom_generators_table gen_tbl(qrandom_contract, qrandom_contract.value);
    auto g_it = gen_tbl.find(p_it->generator.value);
    eosio::check(g_it != gen_tbl.end(), "randpool generator not registered in qrandom.para");
    eosio::check(!g_it->quarantined, "public generator is quarantined (< 8000 bps health)");
    eosio::check(
        g_it->staked_spx_units >= policy.min_staked_spx &&
        g_it->staked_spx_units >= MIN_PUBLIC_REP_STAKED_SPX,
        "public generator staked SPX below 100,000.0000 SPX reputation threshold"
    );
    eosio::check(
        g_it->quality_eff_bps >= policy.min_quality_eff_bps &&
        g_it->quality_eff_bps >= MIN_PUBLIC_REP_QUALITY_BPS,
        "public generator quality_eff_bps below 9500 bps reputation threshold"
    );

    policy.last_public_pool_id = public_pool_id;

    // Domain-separated La Fortuna public high-rep draw (`83B` preimage)
    static constexpr char TAG[] = "SP8DE_PUB_POOL_V1"; // 17 bytes
    uint8_t buf[17U + 8U + 8U + 8U + 8U + 2U + 32U] = {0U};
    static_assert(sizeof(buf) == 83U, "SP8DE_PUB_POOL_V1 preimage must be 83 bytes");
    std::memcpy(buf + 0U, TAG, 17U);
    write_le64_sdk(buf + 17U, contract_self.value);
    write_le64_sdk(buf + 25U, table_id);
    write_le64_sdk(buf + 33U, round_id);
    write_le64_sdk(buf + 41U, public_pool_id);
    write_le16_sdk(buf + 49U, p_it->qvalue);
    const auto d_arr = p_it->digest.extract_as_byte_array();
    std::memcpy(buf + 51U, d_arr.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline eosio::checksum256 verify_and_draw_public_pool(
    eosio::name           qrandom_contract,
    eosio::name           contract_self,
    uint64_t              table_id,
    uint64_t              round_id,
    table_entropy_policy& policy,
    uint64_t              public_pool_id,
    uint64_t              required_min_pool_id = 0ULL,
    eosio::time_point_sec min_submitted_after  = eosio::time_point_sec(0U)
) {
    return verify_and_draw_public_reputation(
        qrandom_contract, contract_self, table_id, round_id, policy,
        public_pool_id, required_min_pool_id, min_submitted_after
    );
}

inline void consume_or_refill_utility_credits(
    eosio::name           qrandom_contract,
    eosio::name           token_contract,
    eosio::name           contract_self,
    eosio::name           preferred_consumer,
    uint64_t              credits_amount,
    uint64_t              context_id,
    bool                  auto_refill_enabled,
    uint64_t              min_credit_watermark,
    int64_t               refill_spax_units,
    bool                  migrated_to_spax,
    int64_t&              inout_accrued_rake_spx
) {
    if (credits_amount == 0ULL || qrandom_contract == eosio::name{}) {
        return;
    }
    external::qrandom_credits_table qcreds(qrandom_contract, qrandom_contract.value);
    external::qrandom_promocreds_table qpcreds(qrandom_contract, qrandom_contract.value);
    if (qcreds.begin() == qcreds.end() && qpcreds.begin() == qpcreds.end()) {
        return;
    }
    const eosio::time_point_sec now(eosio::current_time_point());
    auto acct_available_credits = [&](eosio::name acct, bool& out_frozen) -> uint64_t {
        out_frozen = false;
        uint64_t total = 0ULL;
        auto cit = qcreds.find(acct.value);
        if (cit != qcreds.end()) {
            if (cit->frozen) {
                out_frozen = true;
                return 0ULL;
            }
            if (cit->expires_at.sec_since_epoch() == 0U ||
                now.sec_since_epoch() < cit->expires_at.sec_since_epoch()) {
                total = cit->balance_credits;
            }
        }
        auto pit = qpcreds.find(acct.value);
        if (pit != qpcreds.end()) {
            if (pit->expires_at.sec_since_epoch() == 0U ||
                now.sec_since_epoch() < pit->expires_at.sec_since_epoch()) {
                total = (total > UINT64_MAX - pit->promo_balance_credits)
                    ? UINT64_MAX
                    : (total + pit->promo_balance_credits);
            }
        }
        return total;
    };
    auto credit_eligible = [&](eosio::name acct) -> bool {
        bool frz = false;
        return acct_available_credits(acct, frz) >= credits_amount;
    };

    eosio::name target_consumer{};
    if (preferred_consumer != eosio::name{} && credit_eligible(preferred_consumer)) {
        target_consumer = preferred_consumer;
    } else {
        bool self_frozen = false;
        const uint64_t self_avail = acct_available_credits(contract_self, self_frozen);
        const uint64_t threshold  = (credits_amount > min_credit_watermark) ? credits_amount : min_credit_watermark;
        bool did_refill = false;
        if (!self_frozen &&
            auto_refill_enabled &&
            refill_spax_units > 0LL &&
            token_contract != eosio::name{} &&
            self_avail < threshold &&
            inout_accrued_rake_spx >= refill_spax_units) {
            inout_accrued_rake_spx -= refill_spax_units;
            const eosio::symbol core_sym = migrated_to_spax ? eosio::symbol("SPAX", 4) : eosio::symbol("SPX", 4);
            eosio::action(
                eosio::permission_level{contract_self, "active"_n},
                token_contract,
                "transfer"_n,
                std::make_tuple(
                    contract_self,
                    qrandom_contract,
                    eosio::asset(refill_spax_units, core_sym),
                    std::string("refillqrc:" + contract_self.to_string())
                )
            ).send();
            did_refill = true;
        }
        if ((!self_frozen && self_avail >= credits_amount) || did_refill) {
            target_consumer = contract_self;
        } else {
            eosio::check(
                false,
                "insufficient or frozen prepaid non-transferable utility credits on qrandom_contract"
            );
        }
    }

    eosio::action(
        eosio::permission_level{contract_self, "active"_n},
        qrandom_contract,
        "consumecred"_n,
        std::make_tuple(contract_self, target_consumer, credits_amount, context_id)
    ).send();
}

inline eosio::checksum256 verify_and_mix_device_circle(
    eosio::name                              contract_self,
    uint64_t                                 table_id,
    uint64_t                                 round_id,
    const table_entropy_policy&              policy,
    const eosio::checksum256&                supplied_table_salt_32b,
    const std::vector<device_entropy_share>& shares,
    const eosio::checksum256&                chain_id               = eosio::checksum256{},
    const eosio::checksum256&                expected_shares_commit = eosio::checksum256{}
) {
    const uint8_t active_m = count_active_pool_devices(policy);
    eosio::check(
        active_m >= 1U && policy.min_quorum_k >= 1U && policy.min_quorum_k <= active_m,
        "table device circle has insufficient active approved devices for quorum"
    );
    eosio::check(
        shares.size() >= policy.min_quorum_k && shares.size() <= active_m,
        "submitted device_shares count below table min_quorum_k"
    );

    bool any_salted_slot = false;
    for (const auto& sh : shares) {
        eosio::check(sh.slot_id < policy.approved_devices.size(), "device share slot_id out of bounds");
        if (policy.approved_devices[sh.slot_id].is_salted) {
            any_salted_slot = true;
        }
    }
    if (any_salted_slot) {
        eosio::check(
            policy.salt_is_committed && !is_zero_bytes_sdk(policy.table_salt_or_commit.data(), 32U),
            "salted device slots require policy.salt_is_committed && non-zero table_salt_or_commit (QRNG-11)"
        );
        eosio::check(
            !is_zero_bytes_sdk(supplied_table_salt_32b.data(), 32U),
            "supplied_table_salt_32b cannot be all zeros for salted device slots (QRNG-11)"
        );
    }

    // Resolve table_salt_32b for salted commitments if needed
    eosio::checksum256 resolved_salt = policy.table_salt_or_commit;
    if (policy.salt_is_committed) {
        eosio::check(
            !is_zero_bytes_sdk(policy.table_salt_or_commit.data(), 32U),
            "committed table_salt_or_commit cannot be all zeros"
        );
        const auto salt_bytes = supplied_table_salt_32b.extract_as_byte_array();
        const auto salt_hash  = eosio::sha256(reinterpret_cast<const char*>(salt_bytes.data()), 32U);
        eosio::check(
            salt_hash == policy.table_salt_or_commit,
            "supplied table_salt_32b does not match committed table_salt_or_commit"
        );
        resolved_salt = supplied_table_salt_32b;
    } else if (!is_zero_bytes_sdk(supplied_table_salt_32b.data(), 32U) &&
               !is_zero_bytes_sdk(policy.table_salt_or_commit.data(), 32U)) {
        eosio::check(
            supplied_table_salt_32b == policy.table_salt_or_commit,
            "supplied table_salt_32b mismatches table policy salt"
        );
    }

    uint16_t seen_slots_mask = 0U;
    std::vector<eosio::public_key> seen_pubkeys;
    seen_pubkeys.reserve(shares.size());
    std::array<uint8_t, 32> xor_acc = {0U};

    for (size_t i = 0U; i < shares.size(); ++i) {
        const auto& sh = shares[i];
        eosio::check(sh.slot_id < policy.approved_devices.size(), "device share slot_id out of bounds");
        // Strictly ascending `slot_id` prevents `r!` share-order permutation grinding!
        eosio::check(
            i == 0U || sh.slot_id > shares[i - 1U].slot_id,
            "device_shares must be ordered in strictly ascending slot_id order"
        );
        const uint16_t bit = static_cast<uint16_t>(1U << sh.slot_id);
        eosio::check((seen_slots_mask & bit) == 0U, "duplicate device slot_id in quorum shares");
        seen_slots_mask = static_cast<uint16_t>(seen_slots_mask | bit);

        const auto& slot = policy.approved_devices[sh.slot_id];
        eosio::check(slot.active, "device share references a revoked device slot");
        eosio::check(!is_zero_bytes_sdk(sh.raw_entropy_32b.data(), 32U), "raw_entropy_32b cannot be all zeros");

        validate_compressed_pub_r1(sh.device_pubkey, "share device_pubkey must be compressed PUB_R1");
        for (const auto& prev_pk : seen_pubkeys) {
            eosio::check(prev_pk != sh.device_pubkey, "duplicate PUB_R1 key across distinct quorum slots");
        }
        seen_pubkeys.push_back(sh.device_pubkey);

        if (slot.is_salted) {
            const auto expected_commit = compute_pool_dev_commitment_v1(resolved_salt, sh.device_pubkey);
            eosio::check(
                expected_commit == slot.commitment_32b,
                "SP8DE_POOL_DEV_V1 salted commitment mismatch for revealed PUB_R1"
            );
        } else {
            eosio::check(sh.device_pubkey == slot.pubkey_r1, "device_pubkey mismatches approved slot PUB_R1");
        }

        const auto draw_digest = compute_device_draw_digest_v2(
            chain_id, contract_self, table_id, round_id, sh.raw_entropy_32b
        );
        verify_low_s_r1_signature(draw_digest, sh.sig_r1, sh.device_pubkey);

        const auto eb = sh.raw_entropy_32b.extract_as_byte_array();
        for (size_t b = 0U; b < 32U; ++b) {
            xor_acc[b] ^= eb[b];
        }
    }

    if (!is_zero_bytes_sdk(expected_shares_commit.data(), 32U)) {
        const auto actual_shares_commit = compute_round_shares_commit_v1(shares);
        eosio::check(
            actual_shares_commit == expected_shares_commit,
            "device_shares mismatch pre-committed round expected_shares_commit"
        );
    }

    // Domain-separated XOR + La Fortuna transcript mix across all `r >= k` participating devices:
    //   SHA256("SP8DE_FRIENDS_POOL_V1" (21B) || self_le64 || table_le64 || round_le64 || xor_acc_32b || e_0 || ... || e_{r-1})
    static constexpr char TAG[] = "SP8DE_FRIENDS_POOL_V1"; // 21 bytes
    std::vector<uint8_t> mix_buf(21U + 8U + 8U + 8U + 32U + 32U * shares.size(), 0U);
    std::memcpy(mix_buf.data() + 0U, TAG, 21U);
    write_le64_sdk(mix_buf.data() + 21U, contract_self.value);
    write_le64_sdk(mix_buf.data() + 29U, table_id);
    write_le64_sdk(mix_buf.data() + 37U, round_id);
    std::memcpy(mix_buf.data() + 45U, xor_acc.data(), 32U);
    size_t off = 77U;
    for (const auto& sh : shares) {
        const auto eb = sh.raw_entropy_32b.extract_as_byte_array();
        std::memcpy(mix_buf.data() + off, eb.data(), 32U);
        off += 32U;
    }
    return eosio::sha256(reinterpret_cast<const char*>(mix_buf.data()), static_cast<uint32_t>(mix_buf.size()));
}

} // namespace detail_pool

using detail_pool::verify_and_draw_commit_before_bet_beacon;
using detail_pool::verify_and_draw_public_reputation;
using detail_pool::verify_and_draw_public_pool;
using detail_pool::consume_or_refill_utility_credits;

inline eosio::checksum256 resolve_table_entropy_draw(
    eosio::name                qrandom_contract,
    eosio::name                contract_self,
    uint64_t                   table_id,
    uint64_t                   round_id,
    table_entropy_policy&      policy,
    const entropy_draw_bundle& draw,
    uint64_t                   required_min_pool_id   = 0ULL,
    eosio::time_point_sec      min_submitted_after    = eosio::time_point_sec(0U),
    const eosio::checksum256&  chain_id               = eosio::checksum256{},
    const eosio::checksum256&  expected_shares_commit = eosio::checksum256{}
) {
    switch (static_cast<EntropyPoolMode>(policy.entropy_mode)) {
        case EntropyPoolMode::PUBLIC_REPUTATION_POOL:
            return detail_pool::verify_and_draw_public_reputation(
                qrandom_contract, contract_self, table_id, round_id, policy,
                draw.public_pool_id, required_min_pool_id, min_submitted_after
            );

        case EntropyPoolMode::OWN_DEVICES_ONLY:
        case EntropyPoolMode::FRIENDS_AND_FAMILY_QUORUM:
            return detail_pool::verify_and_mix_device_circle(
                contract_self, table_id, round_id, policy,
                draw.table_salt_32b, draw.device_shares, chain_id, expected_shares_commit
            );

        case EntropyPoolMode::HYBRID_PUBLIC_XOR_FRIENDS: {
            const auto n_pub = detail_pool::verify_and_draw_public_reputation(
                qrandom_contract, contract_self, table_id, round_id, policy,
                draw.public_pool_id, required_min_pool_id, min_submitted_after
            );
            const auto n_friends = detail_pool::verify_and_mix_device_circle(
                contract_self, table_id, round_id, policy,
                draw.table_salt_32b, draw.device_shares, chain_id, expected_shares_commit
            );
            return compute_hybrid_pool_digest_v1(n_pub, n_friends);
        }

        default:
            eosio::check(false, "unsupported EntropyPoolMode");
            return eosio::checksum256{};
    }
}

} // namespace sp8de_game_sdk
