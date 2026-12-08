// SPDX-License-Identifier: Apache-2.0
// SP8DE Reusable Game Backend SDK — Zero-Bias Rejection Sampler (`rejection_sampler.hpp`).
// Strictly integer arithmetic (`uint32_t`, `uint64_t`, `__uint128_t`); zero floating-point operations.
//
// Mathematical Exactness Note on 32-bit Rejection Bounds (`2^32 = 4,294,967,296`):
//   For any target modulus `M` (`1 <= M <= 2^31`), reducing a uniform `u32` directly via `u32 % M`
//   introduces modulo bias whenever `2^32 % M != 0`. The largest multiple of `M` not exceeding `2^32` is:
//       L_M = floor(2^32 / M) * M = (0x100000000ULL / M) * M
//   Accepting strictly `u32 < L_M` maps exactly `floor(2^32 / M)` distinct 32-bit integers onto each
//   residue `0 .. M - 1` (`0` modulo bias):
//     * `M = 37` (European / French single-zero wheel `0..36`):
//         `floor(4,294,967,296 / 37) = 116,080,197`
//         `REJECT_LIMIT_37 = 116,080,197 * 37 = 4,294,967,289` (`7` tail values `..289..295` rejected).
//         Note why `4,294,967,289` (NOT `4,294,967,292`) is the exact 37-pocket zero-bias bound:
//         `4,294,967,292 = 119,304,647 * 36` (`M = 36`), whereas `4,294,967,292 % 37 == 3`, which would
//         over-weight pockets `0, 1, 2` by `+1` part in `2^32`.
//     * `M = 38` (Double-zero reference `0, 00, 1..36`):
//         `floor(4,294,967,296 / 38) = 113,025,455`
//         `REJECT_LIMIT_38 = 113,025,455 * 38 = 4,294,967,290` (`6` tail values rejected).
//     * `M = 36` (36 nonzero numbers reference):
//         `REJECT_LIMIT_36 = 119,304,647 * 36 = 4,294,967,292` (`4` tail values rejected).

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

#include <eosio/check.hpp>
#include <eosio/crypto.hpp>

namespace sp8de_game_sdk {

constexpr uint64_t exact_u32_reject_limit(uint32_t modulus) noexcept {
    return modulus == 0U ? 0ULL : (0x100000000ULL / modulus) * modulus;
}

static constexpr uint64_t REJECT_LIMIT_36  = exact_u32_reject_limit(36U);
static constexpr uint64_t REJECT_LIMIT_37  = exact_u32_reject_limit(37U);
static constexpr uint64_t REJECT_LIMIT_38  = exact_u32_reject_limit(38U);
static constexpr uint64_t REJECT_LIMIT_52  = exact_u32_reject_limit(52U);
static constexpr uint64_t REJECT_LIMIT_312 = exact_u32_reject_limit(312U);

static_assert(REJECT_LIMIT_36 == 4294967292ULL && (REJECT_LIMIT_36 % 36ULL) == 0ULL,
    "REJECT_LIMIT_36 must be exact multiple of 36");
static_assert(REJECT_LIMIT_37 == 4294967289ULL && (REJECT_LIMIT_37 % 37ULL) == 0ULL,
    "REJECT_LIMIT_37 must be exact 37-pocket zero-bias bound (116,080,197 * 37)");
static_assert(REJECT_LIMIT_38 == 4294967290ULL && (REJECT_LIMIT_38 % 38ULL) == 0ULL,
    "REJECT_LIMIT_38 must be exact multiple of 38 (113,025,455 * 38)");
static_assert(REJECT_LIMIT_52 == 4294967248ULL && (REJECT_LIMIT_52 % 52ULL) == 0ULL,
    "REJECT_LIMIT_52 must be exact multiple of 52");
static_assert(REJECT_LIMIT_312 == 4294967040ULL && (REJECT_LIMIT_312 % 312ULL) == 0ULL,
    "REJECT_LIMIT_312 must be exact multiple of 312");

static constexpr uint32_t MAX_REJECTION_REHASH_ATTEMPTS = 256U;

inline void write_le16_sdk(uint8_t* dst, uint16_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
}

inline void write_le32_sdk(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

inline void write_le64_sdk(uint8_t* dst, uint64_t v) noexcept {
    for (size_t i = 0U; i < 8U; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (8U * i)) & 0xFFULL);
    }
}

inline uint16_t read_le16_sdk(const uint8_t* src) noexcept {
    return static_cast<uint16_t>(src[0]) |
           static_cast<uint16_t>(static_cast<uint16_t>(src[1]) << 8U);
}

inline uint32_t read_le32_sdk(const uint8_t* src) noexcept {
    return static_cast<uint32_t>(src[0]) |
           (static_cast<uint32_t>(src[1]) << 8U) |
           (static_cast<uint32_t>(src[2]) << 16U) |
           (static_cast<uint32_t>(src[3]) << 24U);
}

inline uint64_t read_le64_sdk(const uint8_t* src) noexcept {
    uint64_t v = 0ULL;
    for (size_t i = 0U; i < 8U; ++i) {
        v |= static_cast<uint64_t>(src[i]) << (8U * i);
    }
    return v;
}

struct rejection_sample_result {
    uint32_t           outcome      = 0U;
    uint32_t           raw_u32      = 0U;
    uint32_t           attempt      = 0U;
    eosio::checksum256 proof_digest = {};
};

// Domain-separated round digest:
//   attempt == 0: SHA256(domain || round_id_le64 || seed_32b)
//   attempt >= 1: SHA256(domain || round_id_le64 || seed_32b || attempt_le32)
inline eosio::checksum256 compute_rejection_round_digest(
    const char*               domain_tag,
    size_t                    domain_len,
    uint64_t                  round_id,
    const eosio::checksum256& seed_32b,
    uint32_t                  attempt
) {
    eosio::check(domain_tag != nullptr && domain_len > 0U && domain_len <= 64U, "invalid domain_tag length");
    uint8_t buf[64U + 8U + 32U + 4U] = {0U};
    std::memcpy(buf, domain_tag, domain_len);
    write_le64_sdk(buf + domain_len, round_id);
    const auto sb = seed_32b.extract_as_byte_array();
    std::memcpy(buf + domain_len + 8U, sb.data(), 32U);
    if (attempt == 0U) {
        const uint32_t total_len = static_cast<uint32_t>(domain_len + 8U + 32U);
        return eosio::sha256(reinterpret_cast<const char*>(buf), total_len);
    }
    write_le32_sdk(buf + domain_len + 40U, attempt);
    const uint32_t total_len = static_cast<uint32_t>(domain_len + 8U + 32U + 4U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), total_len);
}

inline rejection_sample_result sample_unbiased_u32(
    const char*               domain_tag,
    size_t                    domain_len,
    uint64_t                  round_id,
    const eosio::checksum256& seed_32b,
    uint32_t                  modulus
) {
    eosio::check(modulus > 0U, "modulus must be positive");
    if (modulus == 1U) {
        const auto d0 = compute_rejection_round_digest(domain_tag, domain_len, round_id, seed_32b, 0U);
        const auto b0 = d0.extract_as_byte_array();
        return rejection_sample_result{0U, read_le32_sdk(b0.data()), 0U, d0};
    }

    const uint64_t limit = exact_u32_reject_limit(modulus);
    for (uint32_t attempt = 0U; attempt < MAX_REJECTION_REHASH_ATTEMPTS; ++attempt) {
        const auto digest = compute_rejection_round_digest(domain_tag, domain_len, round_id, seed_32b, attempt);
        const auto bytes  = digest.extract_as_byte_array();
        const uint32_t cand = read_le32_sdk(bytes.data());
        if (static_cast<uint64_t>(cand) < limit) {
            return rejection_sample_result{cand % modulus, cand, attempt, digest};
        }
    }
    eosio::check(false, "rejection sampler exceeded MAX_REJECTION_REHASH_ATTEMPTS");
    return rejection_sample_result{};
}

// Boundary verification helper: evaluates an explicit initial `u32` candidate against `exact_u32_reject_limit(modulus)`
// and triggers the identical `attempt >= 1` counter-rehash `SHA256(domain || round_id || seed || attempt_u32)` when
// `initial_u32 >= exact_u32_reject_limit(modulus)`.
inline rejection_sample_result sample_unbiased_from_candidate_or_rehash(
    uint32_t                  initial_u32,
    const eosio::checksum256& initial_digest,
    const char*               domain_tag,
    size_t                    domain_len,
    uint64_t                  round_id,
    const eosio::checksum256& seed_32b,
    uint32_t                  modulus
) {
    eosio::check(modulus > 0U, "modulus must be positive");
    const uint64_t limit = exact_u32_reject_limit(modulus);
    if (static_cast<uint64_t>(initial_u32) < limit) {
        return rejection_sample_result{initial_u32 % modulus, initial_u32, 0U, initial_digest};
    }
    for (uint32_t attempt = 1U; attempt < MAX_REJECTION_REHASH_ATTEMPTS; ++attempt) {
        const auto digest = compute_rejection_round_digest(domain_tag, domain_len, round_id, seed_32b, attempt);
        const auto bytes  = digest.extract_as_byte_array();
        const uint32_t cand = read_le32_sdk(bytes.data());
        if (static_cast<uint64_t>(cand) < limit) {
            return rejection_sample_result{cand % modulus, cand, attempt, digest};
        }
    }
    eosio::check(false, "rejection rehash fallback exceeded MAX_REJECTION_REHASH_ATTEMPTS");
    return rejection_sample_result{};
}

// High-throughput SHA256-CTR stream (`SHA256(seed_32b || ctr_le32)`) using `exact_u32_reject_limit(span)`
// for multi-deck Fisher-Yates shuffles (`52`-card single deck and `312`-card 6-deck Blackjack shoe).
class sha256_ctr_rejection_rng {
public:
    explicit sha256_ctr_rejection_rng(const eosio::checksum256& seed_32b) noexcept
        : seed_bytes_(seed_32b.extract_as_byte_array()), ctr_(0U), word_idx_(8U) {}

    uint32_t next_u32() {
        if (word_idx_ >= 8U) {
            uint8_t blk_in[36U] = {0U};
            std::memcpy(blk_in, seed_bytes_.data(), 32U);
            write_le32_sdk(blk_in + 32U, ctr_++);
            const auto blk = eosio::sha256(reinterpret_cast<const char*>(blk_in), sizeof(blk_in)).extract_as_byte_array();
            for (size_t w = 0U; w < 8U; ++w) {
                words_[w] = read_le32_sdk(blk.data() + (4U * w));
            }
            word_idx_ = 0U;
        }
        return words_[word_idx_++];
    }

    uint32_t uniform(uint32_t span) {
        eosio::check(span > 0U, "uniform span must be positive");
        if (span == 1U) {
            return 0U;
        }
        const uint64_t limit = exact_u32_reject_limit(span);
        for (uint32_t guard = 0U; guard < MAX_REJECTION_REHASH_ATTEMPTS; ++guard) {
            const uint32_t r = next_u32();
            if (static_cast<uint64_t>(r) < limit) {
                return r % span;
            }
        }
        eosio::check(false, "sha256_ctr_rejection_rng uniform exceeded retry ceiling");
        return 0U;
    }

private:
    std::array<uint8_t, 32> seed_bytes_;
    uint32_t                ctr_;
    std::array<uint32_t, 8> words_ = {0U};
    size_t                  word_idx_;
};

// Canonical 6-deck (`312`-card, cards `0..51` appearing 6x each) La Fortuna / SHA256-CTR Fisher-Yates shuffle.
inline std::vector<uint8_t> fisher_yates_shoe_312(const eosio::checksum256& shoe_seed_32b) {
    std::vector<uint8_t> shoe(312U, 0U);
    for (size_t i = 0U; i < 312U; ++i) {
        shoe[i] = static_cast<uint8_t>(i % 52U);
    }
    sha256_ctr_rejection_rng rng(shoe_seed_32b);
    for (uint32_t i = 311U; i >= 1U; --i) {
        const uint32_t j = rng.uniform(i + 1U);
        std::swap(shoe[i], shoe[j]);
    }
    return shoe;
}

} // namespace sp8de_game_sdk
