// SPDX-License-Identifier: Apache-2.0
// SP8DE Paradice v2 `quant.random` (`qrandom_paradice`) Smart Contract Implementation
// Remediates SC-05, SC-06, SC-07, QRNG-03..10, HW-01, HW-03:
//   - Decoupled SPX credit pricing (`spxpricecfg`) & daily faucet promotional cap
//   - Isolated `promocreds` table preventing paid credit contamination or unbacked inflation
//   - Persistent `gensticks` physical QCicada stick registry + hardened `rekeygen`, `submitbatch2`, `committkt2`
//   - Chain/contract/generator/chip-bound `SP8DE_QCICADA_SUBMISSION_V2` hardware batch signatures
//   - Deterministic non-cherry-picked `assignbeacon` with utility credit debit & scoped `pendbeacons` erasure
//   - Deadlock-free `prunetickets`, ring-buffer TTL `randpool` eviction, BFT `ackticket`, and escrow withdrawals.

#include <qrandom_paradice/qrandom_paradice.hpp>

#include <algorithm>
#include <cstddef>
#include <eosio/transaction.hpp>
#include <paradice/ristretto255_dleq.hpp>

namespace qrandom_paradice {

namespace {

eosio::time_point_sec now_sec() {
    return eosio::time_point_sec(eosio::current_time_point());
}

uint32_t current_utc_day_index() {
    return eosio::current_time_point().sec_since_epoch() / 86400U;
}

bool is_single_token_spx_mode(const qrandom_paradice_contract::qrandom_config& cfg) {
    if (cfg.token_contract != cfg.spx_token_contract) {
        return false;
    }
    ::external::currency_stats_table qrng_stats(cfg.token_contract, QRNG_SYMBOL.code().raw());
    if (qrng_stats.find(QRNG_SYMBOL.code().raw()) != qrng_stats.end()) {
        return false;
    }
    ::external::currency_stats_table qrc_stats(cfg.token_contract, QRC_SYMBOL.code().raw());
    return qrc_stats.find(QRC_SYMBOL.code().raw()) == qrc_stats.end();
}

eosio::symbol resolve_utility_symbol(
    const qrandom_paradice_contract::qrandom_config& cfg,
    const qrandom_paradice_contract::qrand_cfg2_row& cfg2
) {
    if (cfg2.migrated_to_qrc) {
        return QRC_SYMBOL;
    }
    ::external::currency_stats_table qrc_stats(cfg.token_contract, QRC_SYMBOL.code().raw());
    if (qrc_stats.find(QRC_SYMBOL.code().raw()) != qrc_stats.end()) {
        ::external::currency_stats_table qrng_stats(cfg.token_contract, QRNG_SYMBOL.code().raw());
        if (qrng_stats.find(QRNG_SYMBOL.code().raw()) == qrng_stats.end()) {
            return QRC_SYMBOL;
        }
    }
    return QRNG_SYMBOL;
}

eosio::symbol resolve_core_symbol(const qrandom_paradice_contract::qrand_cfg2_row& cfg2) noexcept {
    return cfg2.migrated_to_spax ? SPAX_SYMBOL : SPX_SYMBOL;
}

bool is_core_spax_or_spx(const eosio::symbol& sym) noexcept {
    return sym == SPAX_SYMBOL || sym == SPX_SYMBOL;
}

bool is_utility_qrc_or_qrng(const eosio::symbol& sym) noexcept {
    return sym == QRC_SYMBOL || sym == QRNG_SYMBOL;
}

void write_le32_local(uint8_t* dst, uint32_t val) noexcept {
    dst[0] = static_cast<uint8_t>(val & 0xFFU);
    dst[1] = static_cast<uint8_t>((val >> 8U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((val >> 16U) & 0xFFU);
    dst[3] = static_cast<uint8_t>((val >> 24U) & 0xFFU);
}

void write_le64_local(uint8_t* dst, uint64_t val) noexcept {
    for (size_t i = 0U; i < 8U; ++i) {
        dst[i] = static_cast<uint8_t>((val >> (8U * i)) & 0xFFULL);
    }
}

eosio::checksum256 compute_ticket_commit_digest(
    uint64_t                  chip_id,
    uint64_t                  seq_num,
    const eosio::checksum256& vss_c0
) {
    static constexpr char TAG[] = "SP8DE_TICKET_V2"; // 15 bytes
    uint8_t buf[15U + 8U + 8U + 32U] = {0U};
    std::memcpy(buf, TAG, 15U);
    write_le64_local(buf + 15U, chip_id);
    write_le64_local(buf + 23U, seq_num);
    const auto c0_bytes = vss_c0.extract_as_byte_array();
    std::memcpy(buf + 31U, c0_bytes.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// ============================================================================
// V3 post-quantum share layer (design: artifacts/security/pq-share-layer-design-20261215.md)
//
// The V2 ticket format binds seeds and shares through Ristretto255 curve objects:
// `vss_commitments[0] = g^seed` is a discrete-log exposure of the unrevealed seed
// to any future CRQC reading public chain state, and the ECDH share encryption is
// harvest-now-decrypt-later vulnerable. V3 removes every curve object from the
// ticket layer:
//   - seed binding:  sha256("SP8DE_SEED_COMMIT_V3"  || seed32), chained into the
//     commit digest — nothing needs storing because reveal/recovery recompute it
//   - share binding: sha256("SP8DE_SHARE_COMMIT_V3" || ordinal_u32le || share32)
//     per share, replacing the homomorphic Feldman check (recovery still verifies
//     every share on-chain, so fault attribution survives)
//   - share encryption: ML-KEM-768 (FIPS 203) encapsulation per guardian — opaque
//     client-side bytes to the contract, exact-size enforced so rows are
//     self-describing: 68-byte shares are V2, 1148-byte shares are V3, nothing
//     else may exist
// ============================================================================

constexpr size_t   V3_ENCRYPTED_SHARE_BYTES = 1148U;  // mlkem768_ct(1088) || nonce(12) || aead_ct(share32+tag16)
constexpr size_t   V2_ENCRYPTED_SHARE_BYTES = 68U;
constexpr size_t   MLKEM768_EK_BYTES        = 1184U;
constexpr uint16_t MLKEM768_Q               = 3329U;

eosio::checksum256 compute_seed_commitment_v3(const std::vector<uint8_t>& seed32) {
    static constexpr char TAG[] = "SP8DE_SEED_COMMIT_V3"; // 20 bytes
    uint8_t buf[20U + 32U] = {0U};
    std::memcpy(buf, TAG, 20U);
    std::memcpy(buf + 20U, seed32.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

eosio::checksum256 compute_ticket_commit_digest_v3(
    uint64_t                  chip_id,
    uint64_t                  seq_num,
    const eosio::checksum256& seed_commitment
) {
    static constexpr char TAG[] = "SP8DE_TICKET_V3"; // 15 bytes
    uint8_t buf[15U + 8U + 8U + 32U] = {0U};
    std::memcpy(buf, TAG, 15U);
    write_le64_local(buf + 15U, chip_id);
    write_le64_local(buf + 23U, seq_num);
    const auto sc_bytes = seed_commitment.extract_as_byte_array();
    std::memcpy(buf + 31U, sc_bytes.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

eosio::checksum256 compute_share_commitment_v3(uint32_t ordinal, const uint8_t* share32) {
    static constexpr char TAG[] = "SP8DE_SHARE_COMMIT_V3"; // 21 bytes
    uint8_t buf[21U + 4U + 32U] = {0U};
    std::memcpy(buf, TAG, 21U);
    write_le32_local(buf + 21U, ordinal);
    std::memcpy(buf + 25U, share32, 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Lagrange interpolation over the Ristretto scalar field (pure modular arithmetic —
// no curve objects, so the math is identical and equally valid for V3) with per-share
// hash verification replacing the homomorphic Feldman check.
std::vector<uint8_t> reconstruct_shamir_seed_v3(
    const std::vector<std::vector<uint8_t>>& threshold_shares,
    const std::vector<eosio::checksum256>&   share_commitments,
    uint8_t                                  threshold_t
) {
    using namespace paradice::ristretto;
    eosio::check(threshold_t >= 2U, "threshold_t must be >= 2");
    eosio::check(threshold_shares.size() >= threshold_t, "not enough shares for threshold reconstruction");

    std::vector<uint64_t> xs;
    std::vector<bytes32>  ys;
    xs.reserve(threshold_t);
    ys.reserve(threshold_t);

    for (size_t i = 0U; i < threshold_shares.size() && xs.size() < threshold_t; ++i) {
        const auto& raw = threshold_shares[i];
        eosio::check(raw.size() == 36U, "V3 recovery shares must be 36 bytes (ordinal_u32le || scalar32)");
        const uint64_t x_g = static_cast<uint64_t>(raw[0U]) |
                             (static_cast<uint64_t>(raw[1U]) << 8U) |
                             (static_cast<uint64_t>(raw[2U]) << 16U) |
                             (static_cast<uint64_t>(raw[3U]) << 24U);
        eosio::check(x_g >= 1ULL && x_g <= share_commitments.size(), "guardian share ordinal out of committed range");
        for (uint64_t prev_x : xs) {
            eosio::check(prev_x != x_g, "duplicate guardian index in threshold_shares");
        }
        // Per-share framing resistance: the submitted scalar must hash to the exact
        // commitment the generator published for this ordinal at commit time.
        const eosio::checksum256 expected = compute_share_commitment_v3(
            static_cast<uint32_t>(x_g), raw.data() + 4U
        );
        eosio::check(
            expected == share_commitments[static_cast<size_t>(x_g - 1ULL)],
            "V3 share does not match its on-chain hash commitment"
        );

        bytes32 y_arr{};
        std::memcpy(y_arr.data(), raw.data() + 4U, 32U);
        xs.push_back(x_g);
        ys.push_back(y_arr);
    }
    eosio::check(xs.size() >= threshold_t, "not enough distinct valid shares for threshold reconstruction");

    bytes32 secret_a0 = {0U};
    const bytes32 zero_s = {0U};
    for (size_t i = 0U; i < threshold_t; ++i) {
        bytes32 num = u64_to_scalar_le(1ULL);
        bytes32 den = u64_to_scalar_le(1ULL);
        const bytes32 xi_s = u64_to_scalar_le(xs[i]);
        for (size_t j = 0U; j < threshold_t; ++j) {
            if (i == j) continue;
            const bytes32 xj_s = u64_to_scalar_le(xs[j]);
            const bytes32 neg_xj = sc_sub_mod_l(zero_s, xj_s);
            const bytes32 diff   = sc_sub_mod_l(xi_s, xj_s);
            num = sc_mul_mod_l(num, neg_xj);
            den = sc_mul_mod_l(den, diff);
        }
        const bytes32 lagrange_i = sc_mul_mod_l(num, sc_inv_mod_l(den));
        secret_a0 = sc_add_mod_l(secret_a0, sc_mul_mod_l(ys[i], lagrange_i));
    }
    return std::vector<uint8_t>(secret_a0.begin(), secret_a0.end());
}

// ML-KEM-768 encapsulation-key structural validation (FIPS 203 input validation):
// the first 1152 bytes are BytePairEncode_12 of 768 coefficients, each required < q.
// Malformed keys make encapsulation undefined — rejecting them on-chain protects
// generators from encrypting shares into a void.
bool is_valid_mlkem768_ek(const std::vector<uint8_t>& ek) noexcept {
    if (ek.size() != MLKEM768_EK_BYTES) {
        return false;
    }
    for (size_t g = 0U; g < 384U; ++g) {
        const uint32_t b0 = ek[g * 3U];
        const uint32_t b1 = ek[g * 3U + 1U];
        const uint32_t b2 = ek[g * 3U + 2U];
        const uint32_t c0 = b0 | ((b1 & 0x0FU) << 8U);
        const uint32_t c1 = (b1 >> 4U) | (b2 << 4U);
        if (c0 >= MLKEM768_Q || c1 >= MLKEM768_Q) {
            return false;
        }
    }
    return true;
}

void check_compressed_r1_pubkey_matches_raw64(
    const eosio::public_key&    device_pubkey,
    const std::vector<uint8_t>& raw_pubkey_64b
) {
    eosio::check(raw_pubkey_64b.size() == 64U, "raw_pubkey_64b must be exact 64 bytes (X_be32 || Y_be32)");
    eosio::check(
        p256_check::is_valid_raw64_point(raw_pubkey_64b.data()),
        "raw_pubkey_64b coordinates do not lie on NIST P-256 curve"
    );
    const std::vector<char> packed_pk = eosio::pack(device_pubkey);
    eosio::check(packed_pk.size() == 34U, "device_pubkey must be compressed 33-byte key");
    eosio::check(static_cast<uint8_t>(packed_pk[0]) == 1U, "device_pubkey must use NIST P-256 (PUB_R1)");
    const uint8_t expected_prefix = ((raw_pubkey_64b[63U] & 1U) != 0U) ? 0x03U : 0x02U;
    eosio::check(
        static_cast<uint8_t>(packed_pk[1]) == expected_prefix,
        "device_pubkey compressed Y-parity does not match raw_pubkey_64b"
    );
    eosio::check(
        std::memcmp(packed_pk.data() + 2U, raw_pubkey_64b.data(), 32U) == 0,
        "device_pubkey X-coordinate does not match raw_pubkey_64b"
    );
}

// ============================================================================
// V4 PQ-Hybrid Ticket Provenance (96B QCicada 0x51 frame || P-256 low-S sig)
// + GF(256) byte-wise Shamir (t=3) + Non-Throwing Forward P-256 ECDSA Verifier
// ============================================================================

constexpr size_t V4_SEED_QC51_BYTES      = 96U;    // 32B frame || 64B low-S R1 sig (r_be32 || s_be32)
constexpr size_t V4_ENCRYPTED_SHARE_BYTES = 1212U; // 1088 mlkem768_ct || 12 nonce || 96 seed_qc51 || 16 tag
constexpr size_t V4_RECOV_SHARE_BYTES     = 100U;  // 4B ordinal_u32le || 96B share_96b

eosio::checksum256 compute_seed_commitment_v4(const std::vector<uint8_t>& seed_qc51_96b) {
    static constexpr char TAG[] = "SP8DE_SEED_COMMIT_V4"; // 20 bytes
    std::vector<uint8_t> buf(20U + seed_qc51_96b.size(), 0U);
    std::memcpy(buf.data(), TAG, 20U);
    std::memcpy(buf.data() + 20U, seed_qc51_96b.data(), seed_qc51_96b.size());
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

eosio::checksum256 compute_ticket_commit_digest_v4(
    uint64_t                  chip_id,
    uint64_t                  seq_num,
    const eosio::checksum256& seed_commitment_v4
) {
    static constexpr char TAG[] = "SP8DE_TICKET_V4"; // 15 bytes
    uint8_t buf[15U + 8U + 8U + 32U] = {0U};
    std::memcpy(buf, TAG, 15U);
    write_le64_local(buf + 15U, chip_id);
    write_le64_local(buf + 23U, seq_num);
    const auto sc_bytes = seed_commitment_v4.extract_as_byte_array();
    std::memcpy(buf + 31U, sc_bytes.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

eosio::checksum256 compute_share_commitment_v4(uint32_t ordinal, const uint8_t* share96) {
    static constexpr char TAG[] = "SP8DE_SHARE_COMMIT_V4"; // 21 bytes
    uint8_t buf[21U + 4U + 96U] = {0U};
    std::memcpy(buf, TAG, 21U);
    write_le32_local(buf + 21U, ordinal);
    std::memcpy(buf + 25U, share96, 96U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

std::vector<uint8_t> derive_v4_seed_32b(const std::vector<uint8_t>& seed_qc51_96b) {
    static constexpr char TAG[] = "SP8DE_V4_SEED32"; // 15 bytes
    uint8_t buf[15U + 96U] = {0U};
    std::memcpy(buf, TAG, 15U);
    std::memcpy(buf + 15U, seed_qc51_96b.data(), V4_SEED_QC51_BYTES);
    const auto h = eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf)).extract_as_byte_array();
    return std::vector<uint8_t>(h.begin(), h.end());
}

inline uint8_t gf256_mul(uint8_t a, uint8_t b) noexcept {
    uint8_t p = 0U;
    for (int i = 0; i < 8; ++i) {
        if ((b & 1U) != 0U) p ^= a;
        const uint8_t hi = static_cast<uint8_t>(a & 0x80U);
        a = static_cast<uint8_t>(a << 1U);
        if (hi != 0U) a ^= 0x1BU; // AES irreducible polynomial x^8 + x^4 + x^3 + x + 1
        b >>= 1U;
    }
    return p;
}

inline uint8_t gf256_inv(uint8_t a) noexcept {
    if (a == 0U) return 0U;
    // a^254 in GF(256)
    uint8_t acc = 1U;
    uint8_t base = a;
    for (int bit = 0; bit < 8; ++bit) {
        if (((254 >> bit) & 1) != 0) acc = gf256_mul(acc, base);
        base = gf256_mul(base, base);
    }
    return acc;
}

bool reconstruct_shamir_96b_v4(
    const std::vector<std::vector<uint8_t>>& threshold_shares,
    const std::vector<eosio::checksum256>&   share_commitments,
    uint8_t                                  threshold_t,
    std::vector<uint8_t>&                    out_seed_96b
) {
    if (threshold_t < 2U || threshold_shares.size() < threshold_t) {
        return false;
    }
    std::vector<uint8_t> xs;
    std::vector<const uint8_t*> ys;
    xs.reserve(threshold_t);
    ys.reserve(threshold_t);

    for (size_t i = 0U; i < threshold_shares.size() && xs.size() < threshold_t; ++i) {
        const auto& raw = threshold_shares[i];
        if (raw.size() != V4_RECOV_SHARE_BYTES) {
            return false;
        }
        const uint32_t x_u32 = static_cast<uint32_t>(raw[0U]) |
                               (static_cast<uint32_t>(raw[1U]) << 8U) |
                               (static_cast<uint32_t>(raw[2U]) << 16U) |
                               (static_cast<uint32_t>(raw[3U]) << 24U);
        if (x_u32 < 1U || x_u32 > 255U || x_u32 > share_commitments.size()) {
            return false;
        }
        const uint8_t xg = static_cast<uint8_t>(x_u32);
        for (uint8_t px : xs) {
            if (px == xg) return false;
        }
        const eosio::checksum256 exp = compute_share_commitment_v4(x_u32, raw.data() + 4U);
        if (exp != share_commitments[static_cast<size_t>(x_u32 - 1U)]) {
            return false;
        }
        xs.push_back(xg);
        ys.push_back(raw.data() + 4U);
    }
    if (xs.size() < threshold_t) {
        return false;
    }

    out_seed_96b.assign(V4_SEED_QC51_BYTES, 0U);
    for (size_t i = 0U; i < threshold_t; ++i) {
        uint8_t num = 1U;
        uint8_t den = 1U;
        for (size_t j = 0U; j < threshold_t; ++j) {
            if (i == j) continue;
            num = gf256_mul(num, xs[j]);                   // 0 - x_j = x_j in GF(2^8)
            den = gf256_mul(den, static_cast<uint8_t>(xs[i] ^ xs[j]));
        }
        const uint8_t lam = gf256_mul(num, gf256_inv(den));
        for (size_t b = 0U; b < V4_SEED_QC51_BYTES; ++b) {
            out_seed_96b[b] ^= gf256_mul(ys[i][b], lam);
        }
    }
    return true;
}

namespace p256_ecdsa {
using paradice::ristretto::p256_check::u256_le;
using paradice::ristretto::p256_check::P256_P;
using paradice::ristretto::p256_check::P256_A;
using paradice::ristretto::p256_check::P256_B;
using paradice::ristretto::p256_check::cmp256;
using paradice::ristretto::p256_check::from_be32;
using paradice::ristretto::p256_check::sub_raw;
using paradice::ristretto::p256_check::add_mod_p;
using paradice::ristretto::p256_check::mul_mod_p;

static constexpr u256_le P256_N = {{
    0xF3B9CAC2FC632551ULL, 0xBCE6FAADA7179E84ULL,
    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFF00000000ULL
}};
static constexpr u256_le P256_HALF_N = {{
    0x79DCE5617E3192A8ULL, 0xDE737D56D38BCF42ULL,
    0x7FFFFFFFFFFFFFFFULL, 0x7FFFFFFF80000000ULL
}};
static constexpr u256_le P256_P_PLUS_1_DIV_4 = {{
    0x0000000000000000ULL, 0x0000000040000000ULL,
    0x4000000000000000ULL, 0x3FFFFFFFC0000000ULL
}};
static constexpr u256_le P256_GX = {{
    0xF4A13945D898C296ULL, 0x77037D812DEB33A0ULL,
    0xF8BCE6E563A440F2ULL, 0x6B17D1F2E12C4247ULL
}};
static constexpr u256_le P256_GY = {{
    0xCBB6406837BF51F5ULL, 0x2BCE33576B315ECEULL,
    0x8EE7EB4A7C0F9E16ULL, 0x4FE342E2FE1A7F9BULL
}};

inline bool is_zero(const u256_le& a) noexcept {
    return (a.w[0] | a.w[1] | a.w[2] | a.w[3]) == 0ULL;
}

inline u256_le sub_mod_p(const u256_le& a, const u256_le& b) noexcept {
    if (cmp256(a, b) >= 0) {
        u256_le r{};
        (void)sub_raw(a, b, r);
        return r;
    }
    u256_le diff{};
    (void)sub_raw(b, a, diff);
    u256_le r{};
    (void)sub_raw(P256_P, diff, r);
    return r;
}

inline u256_le mul_mod_m(const u256_le& a, const u256_le& b, const u256_le& m) noexcept {
    uint64_t prod[8] = {0ULL};
    for (size_t i = 0U; i < 4U; ++i) {
        __uint128_t carry = 0U;
        for (size_t j = 0U; j < 4U; ++j) {
            const __uint128_t cur =
                static_cast<__uint128_t>(a.w[i]) * static_cast<__uint128_t>(b.w[j]) +
                static_cast<__uint128_t>(prod[i + j]) + carry;
            prod[i + j] = static_cast<uint64_t>(cur);
            carry = cur >> 64U;
        }
        prod[i + 4U] = static_cast<uint64_t>(carry);
    }
    u256_le rem{};
    for (int bit = 511; bit >= 0; --bit) {
        const uint64_t top = rem.w[3] >> 63U;
        rem.w[3] = (rem.w[3] << 1U) | (rem.w[2] >> 63U);
        rem.w[2] = (rem.w[2] << 1U) | (rem.w[1] >> 63U);
        rem.w[1] = (rem.w[1] << 1U) | (rem.w[0] >> 63U);
        rem.w[0] = (rem.w[0] << 1U) | ((prod[static_cast<size_t>(bit >> 6)] >> (bit & 63)) & 1ULL);
        if (top != 0ULL || cmp256(rem, m) >= 0) {
            uint64_t left = top;
            do {
                u256_le t{};
                const uint64_t bor = sub_raw(rem, m, t);
                rem = t;
                if (bor != 0ULL && left > 0ULL) --left;
            } while (left > 0ULL || cmp256(rem, m) >= 0);
        }
    }
    return rem;
}

inline u256_le pow_mod_m(u256_le base, const u256_le& exp, const u256_le& m) noexcept {
    u256_le res = {{1ULL, 0ULL, 0ULL, 0ULL}};
    for (size_t limb = 0U; limb < 4U; ++limb) {
        for (int b = 0; b < 64; ++b) {
            if (((exp.w[limb] >> b) & 1ULL) != 0ULL) {
                res = mul_mod_m(res, base, m);
            }
            base = mul_mod_m(base, base, m);
        }
    }
    return res;
}

inline u256_le inv_mod_p(const u256_le& a) noexcept {
    u256_le p_minus_2 = P256_P;
    p_minus_2.w[0] -= 2ULL;
    return pow_mod_m(a, p_minus_2, P256_P);
}

inline u256_le inv_mod_n(const u256_le& a) noexcept {
    u256_le n_minus_2 = P256_N;
    n_minus_2.w[0] -= 2ULL;
    return pow_mod_m(a, n_minus_2, P256_N);
}

struct jac_pt {
    u256_le x{};
    u256_le y{};
    u256_le z{};
    bool    inf = true;
};

inline jac_pt point_double(const jac_pt& p) noexcept {
    if (p.inf || is_zero(p.y) || is_zero(p.z)) return jac_pt{};
    const u256_le x2  = mul_mod_p(p.x, p.x);
    const u256_le y2  = mul_mod_p(p.y, p.y);
    const u256_le y4  = mul_mod_p(y2, y2);
    const u256_le z2  = mul_mod_p(p.z, p.z);
    const u256_le z4  = mul_mod_p(z2, z2);

    // a = -3 mod p => 3*x^2 - 3*z^4
    const u256_le x2_m_z4 = sub_mod_p(x2, z4);
    const u256_le m = add_mod_p(add_mod_p(x2_m_z4, x2_m_z4), x2_m_z4);

    // s = 4 * x * y^2
    const u256_le xy2 = mul_mod_p(p.x, y2);
    const u256_le s2  = add_mod_p(xy2, xy2);
    const u256_le s   = add_mod_p(s2, s2);

    // x' = m^2 - 2*s
    const u256_le m2  = mul_mod_p(m, m);
    const u256_le x3  = sub_mod_p(sub_mod_p(m2, s), s);

    // y' = m*(s - x') - 8*y^4
    const u256_le y4_2 = add_mod_p(y4, y4);
    const u256_le y4_4 = add_mod_p(y4_2, y4_2);
    const u256_le y4_8 = add_mod_p(y4_4, y4_4);
    const u256_le y3   = sub_mod_p(mul_mod_p(m, sub_mod_p(s, x3)), y4_8);

    // z' = 2 * y * z
    const u256_le yz = mul_mod_p(p.y, p.z);
    const u256_le z3 = add_mod_p(yz, yz);

    jac_pt out{};
    out.x = x3; out.y = y3; out.z = z3; out.inf = is_zero(z3);
    return out;
}

inline jac_pt point_add(const jac_pt& p, const jac_pt& q) noexcept {
    if (p.inf) return q;
    if (q.inf) return p;
    const u256_le z1_2 = mul_mod_p(p.z, p.z);
    const u256_le z2_2 = mul_mod_p(q.z, q.z);
    const u256_le u1   = mul_mod_p(p.x, z2_2);
    const u256_le u2   = mul_mod_p(q.x, z1_2);
    const u256_le z1_3 = mul_mod_p(z1_2, p.z);
    const u256_le z2_3 = mul_mod_p(z2_2, q.z);
    const u256_le s1   = mul_mod_p(p.y, z2_3);
    const u256_le s2   = mul_mod_p(q.y, z1_3);

    if (cmp256(u1, u2) == 0) {
        if (cmp256(s1, s2) == 0) return point_double(p);
        return jac_pt{};
    }
    const u256_le h  = sub_mod_p(u2, u1);
    const u256_le r  = sub_mod_p(s2, s1);
    const u256_le h2 = mul_mod_p(h, h);
    const u256_le h3 = mul_mod_p(h2, h);
    const u256_le v  = mul_mod_p(u1, h2);

    const u256_le r2 = mul_mod_p(r, r);
    const u256_le x3 = sub_mod_p(sub_mod_p(r2, h3), add_mod_p(v, v));
    const u256_le y3 = sub_mod_p(mul_mod_p(r, sub_mod_p(v, x3)), mul_mod_p(s1, h3));
    const u256_le z3 = mul_mod_p(mul_mod_p(h, p.z), q.z);

    jac_pt out{};
    out.x = x3; out.y = y3; out.z = z3; out.inf = is_zero(z3);
    return out;
}

inline jac_pt scalar_mul(const jac_pt& base, const u256_le& k) noexcept {
    jac_pt acc{};
    for (int limb = 3; limb >= 0; --limb) {
        for (int b = 63; b >= 0; --b) {
            acc = point_double(acc);
            if (((k.w[static_cast<size_t>(limb)] >> b) & 1ULL) != 0ULL) {
                acc = point_add(acc, base);
            }
        }
    }
    return acc;
}

inline bool decompress_r1(const eosio::public_key& pk, jac_pt& out) noexcept {
    const std::vector<char> packed = eosio::pack(pk);
    if (packed.size() != 34U || static_cast<uint8_t>(packed[0U]) != 1U) {
        return false;
    }
    const uint8_t prefix = static_cast<uint8_t>(packed[1U]);
    if (prefix != 0x02U && prefix != 0x03U) {
        return false;
    }
    const u256_le x = from_be32(reinterpret_cast<const uint8_t*>(packed.data() + 2U));
    if (cmp256(x, P256_P) >= 0) {
        return false;
    }
    const u256_le rhs = add_mod_p(add_mod_p(mul_mod_p(mul_mod_p(x, x), x), mul_mod_p(P256_A, x)), P256_B);
    u256_le y = pow_mod_m(rhs, P256_P_PLUS_1_DIV_4, P256_P);
    if (cmp256(mul_mod_p(y, y), rhs) != 0) {
        return false;
    }
    const uint8_t parity = static_cast<uint8_t>(y.w[0] & 1ULL);
    const uint8_t want_parity = (prefix == 0x03U) ? 1U : 0U;
    if (parity != want_parity) {
        u256_le neg_y{};
        (void)sub_raw(P256_P, y, neg_y);
        y = neg_y;
    }
    out.x = x;
    out.y = y;
    out.z = {{1ULL, 0ULL, 0ULL, 0ULL}};
    out.inf = false;
    return true;
}

inline bool verify_ecdsa_raw64_low_s(
    const eosio::public_key&  pk,
    const eosio::checksum256& digest,
    const uint8_t*            sig_64b
) noexcept {
    if (sig_64b == nullptr) return false;
    const u256_le r = from_be32(sig_64b);
    const u256_le s = from_be32(sig_64b + 32U);
    if (is_zero(r) || cmp256(r, P256_N) >= 0) return false;
    if (is_zero(s) || cmp256(s, P256_HALF_N) > 0) return false;

    jac_pt q{};
    if (!decompress_r1(pk, q)) return false;

    const auto dig_arr = digest.extract_as_byte_array();
    u256_le e = from_be32(dig_arr.data());
    if (cmp256(e, P256_N) >= 0) {
        u256_le t{};
        (void)sub_raw(e, P256_N, t);
        e = t;
    }

    const u256_le w  = inv_mod_n(s);
    const u256_le u1 = mul_mod_m(e, w, P256_N);
    const u256_le u2 = mul_mod_m(r, w, P256_N);

    jac_pt g{};
    g.x = P256_GX;
    g.y = P256_GY;
    g.z = {{1ULL, 0ULL, 0ULL, 0ULL}};
    g.inf = false;

    const jac_pt pt = point_add(scalar_mul(g, u1), scalar_mul(q, u2));
    if (pt.inf || is_zero(pt.z)) return false;

    const u256_le zinv  = inv_mod_p(pt.z);
    const u256_le zinv2 = mul_mod_p(zinv, zinv);
    u256_le rx = mul_mod_p(pt.x, zinv2);
    if (cmp256(rx, P256_N) >= 0) {
        u256_le t{};
        (void)sub_raw(rx, P256_N, t);
        rx = t;
    }
    return cmp256(rx, r) == 0;
}

} // namespace p256_ecdsa

uint64_t isqrt_u128(__uint128_t x) noexcept {
    if (x == 0U) return 0ULL;
    __uint128_t r = x;
    __uint128_t prev = 0U;
    // Bit-length initial guess
    int bits = 0;
    __uint128_t t = x;
    while (t > 0U) { t >>= 1U; ++bits; }
    r = static_cast<__uint128_t>(1U) << ((bits + 1) / 2);
    while (true) {
        const __uint128_t next = (r + x / r) >> 1U;
        if (next >= r || next == prev) break;
        prev = r;
        r = next;
    }
    while ((r + 1U) * (r + 1U) <= x) ++r;
    while (r * r > x) --r;
    return static_cast<uint64_t>(r);
}

void update_amm_twap(qrandom_paradice_contract::amm_state_row& amm, eosio::time_point_sec now) noexcept {
    if (amm.qrc_reserve <= 0LL || amm.spax_reserve <= 0LL) {
        amm.last_twap_ts = now;
        return;
    }
    static constexpr uint64_t MIN_SPOT_E8 = 1ULL;
    static constexpr uint64_t MAX_SPOT_E8 = 10000000000000000ULL; // 1e8 QRC/SPAX
    const __uint128_t raw_spot_e8 =
        (static_cast<__uint128_t>(amm.qrc_reserve) * 100000000ULL) /
        static_cast<__uint128_t>(amm.spax_reserve);
    const uint64_t spot_e8 = (raw_spot_e8 < static_cast<__uint128_t>(MIN_SPOT_E8))
        ? MIN_SPOT_E8
        : ((raw_spot_e8 > static_cast<__uint128_t>(MAX_SPOT_E8))
            ? MAX_SPOT_E8
            : static_cast<uint64_t>(raw_spot_e8));
    if (amm.last_twap_ts.sec_since_epoch() == 0U || amm.twap_qrc_per_spax_e8 == 0ULL) {
        amm.twap_qrc_per_spax_e8 = spot_e8;
        amm.last_twap_ts         = now;
        return;
    }
    if (now.sec_since_epoch() > amm.last_twap_ts.sec_since_epoch()) {
        const uint64_t dt_raw = static_cast<uint64_t>(now.sec_since_epoch() - amm.last_twap_ts.sec_since_epoch());
        const uint64_t dt_acc = (dt_raw > 31536000ULL) ? 31536000ULL : dt_raw;
        static constexpr __uint128_t MAX_Q32_RATE = (static_cast<__uint128_t>(1ULL) << 60U);
        __uint128_t spot_qrc_per_spax_q32 =
            (static_cast<__uint128_t>(amm.qrc_reserve) << 32U) /
            static_cast<__uint128_t>(amm.spax_reserve);
        if (spot_qrc_per_spax_q32 > MAX_Q32_RATE) {
            spot_qrc_per_spax_q32 = MAX_Q32_RATE;
        }
        __uint128_t spot_spax_per_qrc_q32 =
            (static_cast<__uint128_t>(amm.spax_reserve) << 32U) /
            static_cast<__uint128_t>(amm.qrc_reserve);
        if (spot_spax_per_qrc_q32 > MAX_Q32_RATE) {
            spot_spax_per_qrc_q32 = MAX_Q32_RATE;
        }
        const __uint128_t prod_qrc  = spot_qrc_per_spax_q32 * static_cast<__uint128_t>(dt_acc);
        const __uint128_t prod_spax = spot_spax_per_qrc_q32 * static_cast<__uint128_t>(dt_acc);
        const uint64_t delta_qrc = (prod_qrc > static_cast<__uint128_t>(UINT64_MAX))
            ? UINT64_MAX
            : static_cast<uint64_t>(prod_qrc);
        const uint64_t delta_spax = (prod_spax > static_cast<__uint128_t>(UINT64_MAX))
            ? UINT64_MAX
            : static_cast<uint64_t>(prod_spax);
        amm.cum_qrc_price_q32 = (delta_qrc > UINT64_MAX - amm.cum_qrc_price_q32)
            ? UINT64_MAX
            : (amm.cum_qrc_price_q32 + delta_qrc);
        amm.cum_spax_price_q32 = (delta_spax > UINT64_MAX - amm.cum_spax_price_q32)
            ? UINT64_MAX
            : (amm.cum_spax_price_q32 + delta_spax);
        static constexpr uint64_t TWAP_EMA_WINDOW_SEC = 3600ULL;
        const uint64_t w = (dt_raw >= TWAP_EMA_WINDOW_SEC) ? TWAP_EMA_WINDOW_SEC : dt_raw;
        const __uint128_t blended =
            (static_cast<__uint128_t>(amm.twap_qrc_per_spax_e8) * (TWAP_EMA_WINDOW_SEC - w) +
             static_cast<__uint128_t>(spot_e8) * w) /
            TWAP_EMA_WINDOW_SEC;
        amm.twap_qrc_per_spax_e8 = (blended < static_cast<__uint128_t>(MIN_SPOT_E8))
            ? MIN_SPOT_E8
            : ((blended > static_cast<__uint128_t>(MAX_SPOT_E8))
                ? MAX_SPOT_E8
                : static_cast<uint64_t>(blended));
        amm.last_twap_ts         = now;
    }
}

eosio::asset execute_amm_swap_internal(
    qrandom_paradice_contract::amm_state_row& amm,
    const eosio::asset&                       qty_in,
    int64_t                                   min_out_units,
    eosio::time_point_sec                     now
) {
    eosio::check(amm.initialized, "QRC/SPAX AMM not initialized");
    eosio::check(qty_in.is_valid() && qty_in.amount > 0LL, "AMM swap input must be positive");
    update_amm_twap(amm, now);

    const bool in_is_qrc = (qty_in.symbol == QRC_SYMBOL);
    eosio::check(in_is_qrc || qty_in.symbol == SPAX_SYMBOL, "AMM supports QRC <-> SPAX only");

    const __uint128_t res_in  = static_cast<__uint128_t>(in_is_qrc ? amm.qrc_reserve : amm.spax_reserve);
    const __uint128_t res_out = static_cast<__uint128_t>(in_is_qrc ? amm.spax_reserve : amm.qrc_reserve);
    eosio::check(res_in > 0U && res_out > 0U, "AMM reserves depleted");

    const __uint128_t amt_in_fee = static_cast<__uint128_t>(qty_in.amount) *
                                   static_cast<__uint128_t>(10000U - amm.fee_bps);
    const __uint128_t numer = res_out * amt_in_fee;
    const __uint128_t denom = res_in * 10000U + amt_in_fee;
    const int64_t out_units = static_cast<int64_t>(numer / denom);
    eosio::check(out_units > 0LL && static_cast<__uint128_t>(out_units) < res_out, "AMM insufficient output liquidity");
    eosio::check(out_units >= min_out_units, "AMM slippage: output below min_out");

    if (in_is_qrc) {
        amm.qrc_reserve  += qty_in.amount;
        amm.spax_reserve -= out_units;
    } else {
        amm.spax_reserve += qty_in.amount;
        amm.qrc_reserve  -= out_units;
    }
    return eosio::asset(out_units, in_is_qrc ? SPAX_SYMBOL : QRC_SYMBOL);
}

void settle_vault_backer_dividends(
    const qrandom_paradice_contract::bond_vault_row& vault,
    qrandom_paradice_contract::bond_backer_row&      backer
) {
    if (backer.backed_spax > 0LL && vault.acc_div_per_spax_e12 > backer.div_debt_e12) {
        const __uint128_t delta = static_cast<__uint128_t>(vault.acc_div_per_spax_e12 - backer.div_debt_e12);
        const int64_t owed = static_cast<int64_t>((static_cast<__uint128_t>(backer.backed_spax) * delta) / 1000000000000ULL);
        backer.unclaimed_qrc += owed;
    }
    backer.div_debt_e12 = vault.acc_div_per_spax_e12;
}

void settle_bp_staker_dividends(
    const qrandom_paradice_contract::bp_staker_pool_row& pool,
    qrandom_paradice_contract::staker_div_row&           staker
) {
    if (staker.staked_spax > 0LL) {
        if (pool.acc_div_per_spax_e12 > staker.div_debt_e12) {
            const __uint128_t dq = static_cast<__uint128_t>(pool.acc_div_per_spax_e12 - staker.div_debt_e12);
            staker.unclaimed_qrc += static_cast<int64_t>(
                (static_cast<__uint128_t>(staker.staked_spax) * dq) / 1000000000000ULL
            );
        }
        if (pool.acc_spax_div_e12 > staker.spax_debt_e12) {
            const __uint128_t ds = static_cast<__uint128_t>(pool.acc_spax_div_e12 - staker.spax_debt_e12);
            staker.unclaimed_spax += static_cast<int64_t>(
                (static_cast<__uint128_t>(staker.staked_spax) * ds) / 1000000000000ULL
            );
        }
    }
    staker.div_debt_e12  = pool.acc_div_per_spax_e12;
    staker.spax_debt_e12 = pool.acc_spax_div_e12;
}

} // namespace

void qrandom_paradice_contract::check_stick_not_revoked(uint32_t device_serial) const {
    if (device_serial == 0U) return;
    revokedstick_table rev(get_self(), get_self().value);
    eosio::check(rev.find(static_cast<uint64_t>(device_serial)) == rev.end(), "QCicada stick serial is revoked");
}

void qrandom_paradice_contract::check_pubkey_globally_unique(const eosio::public_key& pk, bool require_on_curve) const {
    if (require_on_curve) {
        eosio::check(is_valid_compressed_pub_r1(pk), "public_key must be a valid on-curve compressed NIST P-256 PUB_R1 key");
    } else {
        const std::vector<char> packed = eosio::pack(pk);
        eosio::check(
            packed.size() == 34U &&
            static_cast<uint8_t>(packed[0U]) == 1U &&
            (static_cast<uint8_t>(packed[1U]) == 0x02U || static_cast<uint8_t>(packed[1U]) == 0x03U) &&
            !is_zero_be32(reinterpret_cast<const uint8_t*>(packed.data() + 2U)),
            "public_key must be compressed NIST P-256 PUB_R1 key"
        );
    }
    const eosio::checksum256 pk_hash = hash_pubkey_r1(pk);

    generators_table gens(get_self(), get_self().value);
    auto by_pk = gens.get_index<"bypubkey"_n>();
    eosio::check(by_pk.find(pk_hash) == by_pk.end(), "duplicate generator device_pubkey");

    gensticks_table sticks(get_self(), get_self().value);
    auto by_spk = sticks.get_index<"bystickpk"_n>();
    eosio::check(by_spk.find(pk_hash) == by_spk.end(), "duplicate physical QCicada stick_pubkey_r1");
}

void qrandom_paradice_contract::check_stick_pubkey_unique_across_generators(
    eosio::name              owner,
    const eosio::public_key& stick_pub_r1,
    uint32_t                 device_serial
) const {
    const eosio::checksum256 spk_hash = hash_pubkey_r1(stick_pub_r1);

    gensticks_table sticks(get_self(), get_self().value);
    auto by_spk = sticks.get_index<"bystickpk"_n>();
    eosio::check(
        by_spk.find(spk_hash) == by_spk.end(),
        "physical QCicada stick_pub_r1 already enrolled to another generator (HW-LOW-01)"
    );
    for (auto it = sticks.begin(); it != sticks.end(); ++it) {
        eosio::check(
            it->owner != owner,
            "generator stick binding already exists"
        );
        eosio::check(
            it->stick_pubkey_r1 != stick_pub_r1,
            "physical QCicada stick_pub_r1 already enrolled to another generator (HW-LOW-01)"
        );
        eosio::check(
            it->device_serial != device_serial,
            "duplicate QCicada device_serial in gensticks (HW-LOW-01)"
        );
    }

    generators_table gens(get_self(), get_self().value);
    auto by_pk = gens.get_index<"bypubkey"_n>();
    eosio::check(
        by_pk.find(spk_hash) == by_pk.end(),
        "stick_pub_r1 collides with existing generator device_pubkey (HW-LOW-01)"
    );
}

eosio::checksum256 qrandom_paradice_contract::verify_qc51_frame_only(
    const eosio::public_key&    stick_pubkey_r1,
    const std::vector<uint8_t>& qc51_frame_32b,
    const eosio::signature&     qc51_stick_sig_r1
) const {
    eosio::check(qc51_frame_32b.size() == 32U, "qc51_frame_32b must be exact 32 bytes");
    eosio::check(
        count_distinct_bytes_32b(qc51_frame_32b.data()) >= 8U,
        "degenerate qc51_frame_32b rejected (require >= 8 distinct bytes)"
    );
    const eosio::checksum256 qc51_digest = eosio::sha256(
        reinterpret_cast<const char*>(qc51_frame_32b.data()), 32U
    );

    usedqc51_table used_qc51(get_self(), get_self().value);
    {
        auto by_dig = used_qc51.get_index<"bydigest"_n>();
        eosio::check(by_dig.find(qc51_digest) == by_dig.end(), "replayed qc51_frame_32b rejected");
    }

    verify_p256_hw_signature(qc51_digest, qc51_stick_sig_r1, stick_pubkey_r1);
    return qc51_digest;
}

void qrandom_paradice_contract::record_qc51_frame(
    eosio::name               payer,
    eosio::name               owner,
    uint32_t                  device_serial,
    const eosio::checksum256& qc51_digest
) {
    usedqc51_table used_qc51(get_self(), get_self().value);
    const uint64_t fid = used_qc51.available_primary_key() == 0ULL
        ? 1ULL
        : used_qc51.available_primary_key();
    used_qc51.emplace(payer, [&](auto& row) {
        row.frame_id      = fid;
        row.device_serial = device_serial;
        row.frame_digest  = qc51_digest;
        row.owner         = owner;
        row.used_at       = now_sec();
    });
}

void qrandom_paradice_contract::initconfig(
    eosio::name admin_account,
    eosio::name verifier_account,
    eosio::name treasury_account,
    eosio::name token_contract,
    eosio::name paradice_contract,
    uint8_t     oracle_mode
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "qrandom_paradice already initialized");
    auto cfg = cfg_tbl.get_or_default(qrandom_config{});

    eosio::check(
        has_auth(get_self()) || has_auth(admin_account),
        "missing authority of contract or admin_account"
    );

    eosio::check(eosio::is_account(admin_account), "admin_account does not exist");
    eosio::check(eosio::is_account(verifier_account), "verifier_account does not exist");
    eosio::check(eosio::is_account(treasury_account), "treasury_account does not exist");
    eosio::check(eosio::is_account(token_contract), "token_contract does not exist");
    eosio::check(eosio::is_account(paradice_contract), "paradice_contract does not exist");
    eosio::check(
        oracle_mode <= static_cast<uint8_t>(oracle_mode_enum::LEGACY_PINNED),
        "invalid oracle_mode"
    );

    cfg.admin_account     = admin_account;
    cfg.verifier_account  = verifier_account;
    cfg.treasury_account  = treasury_account;
    cfg.token_contract    = token_contract;
    cfg.paradice_contract = paradice_contract;
    cfg.oracle_mode       = oracle_mode;
    if (cfg.current_utc_day == 0U) {
        cfg.current_utc_day = current_utc_day_index();
    }
    cfg_tbl.set(cfg, get_self());

    pricecfg_singleton pcfg_tbl(get_self(), get_self().value);
    auto pcfg = pcfg_tbl.get_or_default(price_config{});
    pcfg.oracle_mode        = oracle_mode;
    pcfg.authorized_oracles = {};
    pcfg_tbl.set(pcfg, get_self());

    spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
    auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
    spxcfg.faucet_utc_day = current_utc_day_index();
    spxcfg_tbl.set(spxcfg, get_self());
}

void qrandom_paradice_contract::on_spx_transfer(
    eosio::name  from,
    eosio::name  to,
    eosio::asset quantity,
    std::string  memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice config not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(memo.size() <= 128U, "memo exceeds 128 bytes");

    auto parse_beneficiary = [&](size_t prefix_len) -> eosio::name {
        eosio::check(memo.size() > prefix_len, "missing beneficiary account after colon in memo");
        const std::string sub = memo.substr(prefix_len);
        eosio::check(!sub.empty() && sub.size() <= 12U, "invalid beneficiary account in memo");
        const eosio::name ben(sub);
        eosio::check(ben != eosio::name{} && eosio::is_account(ben), "beneficiary account does not exist");
        return ben;
    };

    const eosio::name rx = get_first_receiver();
    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
    auto parse_i64_after = [&](size_t prefix_len) -> int64_t {
        eosio::check(memo.size() > prefix_len, "missing numeric suffix in memo");
        uint64_t acc = 0ULL;
        for (size_t i = prefix_len; i < memo.size(); ++i) {
            const char ch = memo[i];
            eosio::check(ch >= '0' && ch <= '9', "invalid numeric suffix in memo");
            const uint64_t d = static_cast<uint64_t>(ch - '0');
            eosio::check(
                acc <= (static_cast<uint64_t>(INT64_MAX) - d) / 10ULL,
                "numeric memo value overflow"
            );
            acc = acc * 10ULL + d;
        }
        return static_cast<int64_t>(acc);
    };

    if (is_utility_qrc_or_qrng(quantity.symbol)) {
        eosio::check(rx == cfg.token_contract, "unexpected token contract for QRC/QRNG deposit");
        eosio::check(
            quantity.is_valid() && quantity.amount > 0LL,
            "invalid 4,QRC / 4,QRNG transfer quantity"
        );
        if (memo == "solvency_topup") {
            eosio::check(quantity.symbol == QRC_SYMBOL, "solvency_topup utility deposit requires 4,QRC");
            return;
        }
        if (memo == "amm_seed") {
            eosio::check(!is_local_amm_migrated(), "local qrandom.para AMM permanently retired after migration to eosio.rex; use eosio.rex");
            eosio::check(quantity.symbol == QRC_SYMBOL, "amm_seed QRC deposit requires 4,QRC");
            return;
        }
        if (memo == "amm_in" || memo.rfind("amm_in:", 0U) == 0U || memo == "cred_escrow" || memo.rfind("cred_escrow:", 0U) == 0U) {
            const bool is_amm = (memo == "amm_in" || memo.rfind("amm_in:", 0U) == 0U);
            if (is_amm) {
                eosio::check(!is_local_amm_migrated(), "local qrandom.para AMM permanently retired after migration to eosio.rex; use eosio.rex");
            }
            const size_t pfx_len = is_amm ? 7U : 12U;
            const eosio::name beneficiary = (memo == "amm_in" || memo == "cred_escrow") ? from : parse_beneficiary(pfx_len);
            credledger_table cled(get_self(), get_self().value);
            auto cl_it = cled.find(beneficiary.value);
            if (cl_it == cled.end()) {
                cled.emplace(get_self(), [&](auto& row) {
                    row.owner                       = beneficiary;
                    row.available_qrng_escrow_units = quantity.amount;
                });
            } else {
                eosio::check(
                    cl_it->available_qrng_escrow_units <= eosio::asset::max_amount - quantity.amount,
                    "QRC/QRNG credit escrow overflow"
                );
                cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
                    row.available_qrng_escrow_units += quantity.amount;
                });
            }
            return;
        }
        if (memo == "swapqrc" || memo.rfind("swapqrc:", 0U) == 0U) {
            eosio::check(!is_local_amm_migrated(), "local qrandom.para AMM permanently retired after migration to eosio.rex; use eosio.rex");
            eosio::check(quantity.symbol == QRC_SYMBOL, "swapqrc utility input must be 4,QRC");
            const int64_t min_out_u = (memo == "swapqrc") ? 1LL : parse_i64_after(8U);
            ammstate_singleton amm_tbl(get_self(), get_self().value);
            auto amm = amm_tbl.get_or_default(amm_state_row{});
            const eosio::asset out_spax = execute_amm_swap_internal(amm, quantity, min_out_u, now_sec());
            amm_tbl.set(amm, get_self());
            eosio::action(
                eosio::permission_level{get_self(), "active"_n},
                cfg.spx_token_contract,
                "transfer"_n,
                std::make_tuple(get_self(), from, out_spax, std::string("SP8DE QRC->SPAX AMM swap"))
            ).send();
            return;
        }
        if (memo == "buycred_auto" || memo.rfind("buycred_auto:", 0U) == 0U) {
            eosio::check(quantity.symbol == QRC_SYMBOL, "buycred_auto requires 4,QRC");
            eosio::name beneficiary        = from;
            uint64_t    min_credits        = 1ULL;
            bool        unprotected_legacy = false;
            if (memo == "buycred_auto") {
                unprotected_legacy = true;
            } else {
                const size_t colon2 = memo.find(':', 13U);
                if (colon2 == std::string::npos) {
                    beneficiary        = parse_beneficiary(13U);
                    unprotected_legacy = true;
                } else {
                    eosio::check(
                        colon2 > 13U && (colon2 - 13U) <= 12U &&
                        memo.find(':', colon2 + 1U) == std::string::npos,
                        "expected buycred_auto:<beneficiary>[:<min_credits>]"
                    );
                    const std::string sub = memo.substr(13U, colon2 - 13U);
                    beneficiary = eosio::name(sub);
                    eosio::check(
                        beneficiary != eosio::name{} && eosio::is_account(beneficiary),
                        "beneficiary account does not exist"
                    );
                    const int64_t min_cr_i64 = parse_i64_after(colon2 + 1U);
                    eosio::check(min_cr_i64 > 0LL, "buycred_auto min_credits must be positive");
                    min_credits = static_cast<uint64_t>(min_cr_i64);
                }
            }
            const int64_t price_units = resolve_price_units(cfg);
            cfg_tbl.set(cfg, get_self());
            eosio::check(
                price_units > 0LL && quantity.amount >= price_units,
                "buycred_auto QRC transfer insufficient for 1 prepaid non-transferable utility credit"
            );
            const uint64_t credits_bought = static_cast<uint64_t>(quantity.amount / price_units);
            eosio::check(
                credits_bought >= min_credits,
                "buycred_auto minted credits below caller min_credits floor"
            );
            const int64_t  qrc_used       = static_cast<int64_t>(credits_bought) * price_units;
            const int64_t  qrc_change     = quantity.amount - qrc_used;
            require_consumer_spax_stake(cfg, beneficiary);
            mint_paid_utility_credits(beneficiary, credits_bought, qrc_used, 0LL);
            if (qrc_change > 0LL) {
                eosio::action(
                    eosio::permission_level{get_self(), "active"_n},
                    cfg.token_contract,
                    "transfer"_n,
                    std::make_tuple(
                        get_self(),
                        beneficiary,
                        eosio::asset(qrc_change, QRC_SYMBOL),
                        std::string(
                            unprotected_legacy
                                ? "SP8DE buycred_auto exact QRC change refund [UNPROTECTED_LEGACY]"
                                : "SP8DE buycred_auto exact QRC change refund"
                        )
                    )
                ).send();
            }
            return;
        }
        if (memo == "buycred" || memo.rfind("buycred:", 0U) == 0U) {
            const eosio::name beneficiary = (memo == "buycred") ? from : parse_beneficiary(8U);
            const int64_t price_units = resolve_price_units(cfg);
            cfg_tbl.set(cfg, get_self());
            eosio::check(
                price_units > 0LL &&
                    quantity.amount >= price_units &&
                    (quantity.amount % price_units) == 0LL,
                "QRC/QRNG buycred transfer must be an exact positive multiple of stable utility price"
            );
            const uint64_t credits_bought = static_cast<uint64_t>(quantity.amount / price_units);
            require_consumer_spax_stake(cfg, beneficiary);
            mint_paid_utility_credits(beneficiary, credits_bought, quantity.amount, 0LL);
            return;
        }
        eosio::check(false, "expected QRC/QRNG transfer memo buycred, buycred_auto, cred_escrow, amm_in, or swapqrc");
    }

    eosio::check(rx == cfg.spx_token_contract, "unexpected token contract for SPAX/SPX deposit");
    if (cfg2.migrated_to_spax) {
        eosio::check(
            quantity.symbol == SPAX_SYMBOL,
            "legacy 4,SPX deposits disabled after SPAX migration"
        );
    }
    eosio::check(
        quantity.is_valid() && is_core_spax_or_spx(quantity.symbol) && quantity.amount > 0LL,
        "invalid 4,SPAX / 4,SPX transfer quantity"
    );

    if (memo == "amm_seed") {
        eosio::check(!is_local_amm_migrated(), "local qrandom.para AMM permanently retired after migration to eosio.rex; use eosio.rex");
        eosio::check(quantity.symbol == SPAX_SYMBOL, "amm_seed SPAX deposit requires 4,SPAX");
        return;
    }

    if (memo == "ramfee_bp_pool") {
        eosio::check(quantity.symbol == SPAX_SYMBOL, "ramfee_bp_pool requires 4,SPAX");
        eosio::check(
            cfg2.ramfee_bp_pool_units <= eosio::asset::max_amount - quantity.amount,
            "ramfee_bp_pool overflow"
        );
        cfg2.ramfee_bp_pool_units += quantity.amount;
        cfg2.ramfee_bp_symbol      = quantity.symbol;
        cfg2_tbl.set(cfg2, get_self());
        return;
    }

    if (memo.rfind("bp_stake:", 0U) == 0U) {
        eosio::check(quantity.symbol == SPAX_SYMBOL, "bp_stake requires 4,SPAX");
        eosio::check(quantity.amount >= 10000LL, "bp_stake minimum deposit is 1.0000 SPAX");
        const eosio::name bp = parse_beneficiary(9U);
        {
            external::eosio_producers_table prods_tbl("eosio"_n, "eosio"_n.value);
            if (prods_tbl.begin() != prods_tbl.end()) {
                eosio::check(
                    prods_tbl.find(bp.value) != prods_tbl.end(),
                    "bp_account is not a registered producer in eosio::producers"
                );
            }
        }
        bpstakers_table bpst(get_self(), get_self().value);
        auto bp_it = bpst.find(bp.value);
        stakerdivs_table sdivs(get_self(), bp.value);
        auto sd_it = sdivs.find(from.value);

        if (from != bp) {
            bppoolcfg_table pcfg(get_self(), get_self().value);
            auto pc_it = pcfg.find(bp.value);
            eosio::check(
                pc_it != pcfg.end() && pc_it->accept_external_stake,
                "BP external staking pool is closed by producer"
            );
            if (pc_it->max_external_spax_units > 0LL) {
                const int64_t cur_total = (bp_it != bpst.end()) ? bp_it->total_staked_spax : 0LL;
                auto sd_bp = sdivs.find(bp.value);
                const int64_t cur_own = (sd_bp != sdivs.end() && sd_bp->staked_spax > 0LL)
                    ? sd_bp->staked_spax
                    : 0LL;
                const int64_t cur_ext = (cur_total > cur_own) ? (cur_total - cur_own) : 0LL;
                eosio::check(
                    cur_ext <= pc_it->max_external_spax_units &&
                    quantity.amount <= pc_it->max_external_spax_units - cur_ext,
                    "bp_stake deposit exceeds producer max_external_spax_units cap"
                );
            }
        }
        if (bp_it != bpst.end()) {
            eosio::check(
                bp_it->total_staked_spax >= 0LL &&
                bp_it->total_staked_spax <= SPAX_SUPPLY_CEILING_UNITS - quantity.amount,
                "BP total_staked_spax overflow or invalid negative state"
            );
        } else {
            eosio::check(quantity.amount <= SPAX_SUPPLY_CEILING_UNITS, "bp_stake exceeds SPAX ceiling");
        }
        if (sd_it != sdivs.end()) {
            eosio::check(
                sd_it->staked_spax >= 0LL &&
                sd_it->staked_spax <= SPAX_SUPPLY_CEILING_UNITS - quantity.amount,
                "staker staked_spax overflow or invalid negative state"
            );
        }

        if (bp_it == bpst.end()) {
            bp_it = bpst.emplace(get_self(), [&](auto& row) {
                row.bp_account     = bp;
                row.commission_bps = DEFAULT_BP_COMMISSION_BPS;
            });
        }
        int64_t next_sd_staked = 0LL;
        if (sd_it == sdivs.end()) {
            // Hard-cap distinct stakerdivs rows per BP pool at 256 (reserving 1 slot for BP own-stake)
            // so external dust accounts can never push stakerdivs past quantelope_system's 256-row consensus bound.
            static constexpr uint32_t MAX_STAKERS_PER_BP_POOL = 256U;
            const uint32_t cap_for_caller = (from == bp || sdivs.find(bp.value) != sdivs.end())
                ? MAX_STAKERS_PER_BP_POOL
                : (MAX_STAKERS_PER_BP_POOL - 1U);
            uint32_t cur_staker_rows = 0U;
            for (auto sit = sdivs.begin(); sit != sdivs.end() && cur_staker_rows < cap_for_caller; ++sit) {
                ++cur_staker_rows;
            }
            eosio::check(
                cur_staker_rows < cap_for_caller,
                "BP staker pool reached maximum 256 distinct stakers consensus bound"
            );
            next_sd_staked = quantity.amount;
            sdivs.emplace(get_self(), [&](auto& row) {
                row.staker        = from;
                row.staked_spax   = quantity.amount;
                row.div_debt_e12  = bp_it->acc_div_per_spax_e12;
                row.spax_debt_e12 = bp_it->acc_spax_div_e12;
            });
        } else {
            sdivs.modify(sd_it, eosio::same_payer, [&](auto& row) {
                settle_bp_staker_dividends(*bp_it, row);
                row.staked_spax += quantity.amount;
                next_sd_staked   = row.staked_spax;
            });
        }
        int64_t next_bp_total = 0LL;
        bpst.modify(bp_it, eosio::same_payer, [&](auto& row) {
            row.total_staked_spax += quantity.amount;
            next_bp_total          = row.total_staked_spax;
        });
        eosio::check(
            next_sd_staked > 0LL &&
            next_bp_total >= next_sd_staked &&
            next_bp_total <= SPAX_SUPPLY_CEILING_UNITS,
            "BP stake O(1) incremental aggregate invariant violated"
        );
        notify_eosio_bp_votes_changed();
        return;
    }

    if (memo.rfind("vault_back:", 0U) == 0U) {
        eosio::check(quantity.symbol == SPAX_SYMBOL, "vault_back requires 4,SPAX");
        eosio::check(quantity.amount >= 10000LL, "vault_back minimum deposit is 1.0000 SPAX");
        const eosio::name stick_owner = parse_beneficiary(11U);
        bondvaults_table vaults(get_self(), get_self().value);
        auto v_it = vaults.find(stick_owner.value);
        eosio::check(v_it != vaults.end() && v_it->open, "stick bond vault not found or closed");
        bondbackers_table backers(get_self(), stick_owner.value);
        auto b_it = backers.find(from.value);
        if (b_it == backers.end()) {
            backers.emplace(get_self(), [&](auto& row) {
                row.backer       = from;
                row.backed_spax  = quantity.amount;
                row.div_debt_e12 = v_it->acc_div_per_spax_e12;
            });
        } else {
            backers.modify(b_it, eosio::same_payer, [&](auto& row) {
                settle_vault_backer_dividends(*v_it, row);
                row.backed_spax += quantity.amount;
            });
        }
        vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
            row.total_backed_spax += quantity.amount;
        });
        return;
    }

    if (memo == "swapqrc" || memo.rfind("swapqrc:", 0U) == 0U) {
        eosio::check(!is_local_amm_migrated(), "local qrandom.para AMM permanently retired after migration to eosio.rex; use eosio.rex");
        eosio::check(quantity.symbol == SPAX_SYMBOL, "swapqrc core input must be 4,SPAX");
        require_consumer_spax_stake(cfg, from);
        const int64_t min_out_u = (memo == "swapqrc") ? 1LL : parse_i64_after(8U);
        ammstate_singleton amm_tbl(get_self(), get_self().value);
        auto amm = amm_tbl.get_or_default(amm_state_row{});
        const eosio::asset out_qrc = execute_amm_swap_internal(
            amm, eosio::asset(quantity.amount, SPAX_SYMBOL), min_out_u, now_sec()
        );
        amm_tbl.set(amm, get_self());
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "transfer"_n,
            std::make_tuple(get_self(), from, out_qrc, std::string("SP8DE SPAX->QRC AMM swap"))
        ).send();
        return;
    }

    if (memo == "refillqrc" || memo.rfind("refillqrc:", 0U) == 0U) {
        eosio::check(quantity.symbol == SPAX_SYMBOL, "refillqrc requires 4,SPAX");
        eosio::name beneficiary = from;
        int64_t     min_out_u   = 1LL;
        uint64_t    min_credits = 1ULL;
        std::string fwd_memo;
        auto parse_pos_seg = [](const std::string& s, const char* err_msg) -> int64_t {
            eosio::check(!s.empty() && s.size() <= 19U, err_msg);
            uint64_t acc = 0ULL;
            for (char ch : s) {
                eosio::check(ch >= '0' && ch <= '9', err_msg);
                const uint64_t d = static_cast<uint64_t>(ch - '0');
                eosio::check(acc <= (static_cast<uint64_t>(eosio::asset::max_amount) - d) / 10ULL, err_msg);
                acc = acc * 10ULL + d;
            }
            eosio::check(acc > 0ULL, err_msg);
            return static_cast<int64_t>(acc);
        };
        if (memo == "refillqrc") {
            fwd_memo = std::string("refillqrc:") + beneficiary.to_string();
        } else {
            const size_t colon2 = memo.find(':', 10U);
            if (colon2 == std::string::npos) {
                beneficiary = parse_beneficiary(10U);
                fwd_memo = std::string("refillqrc:") + beneficiary.to_string();
            } else {
                eosio::check(colon2 > 10U && (colon2 - 10U) <= 12U, "invalid beneficiary account in memo");
                const std::string sub = memo.substr(10U, colon2 - 10U);
                beneficiary = eosio::name(sub);
                eosio::check(beneficiary != eosio::name{} && eosio::is_account(beneficiary), "beneficiary account does not exist");
                const size_t colon3 = memo.find(':', colon2 + 1U);
                if (colon3 == std::string::npos) {
                    min_out_u = parse_pos_seg(memo.substr(colon2 + 1U), "refillqrc min_qrc_out_units must be positive");
                } else {
                    eosio::check(
                        memo.find(':', colon3 + 1U) == std::string::npos,
                        "expected refillqrc:<beneficiary>:<min_qrc_out_units>:<min_credits>"
                    );
                    min_out_u = parse_pos_seg(
                        memo.substr(colon2 + 1U, colon3 - colon2 - 1U),
                        "refillqrc min_qrc_out_units must be positive"
                    );
                    min_credits = static_cast<uint64_t>(
                        parse_pos_seg(memo.substr(colon3 + 1U), "refillqrc min_credits must be positive")
                    );
                }
                fwd_memo = memo;
            }
        }
        require_consumer_spax_stake(cfg, beneficiary);
        ammstate_singleton amm_tbl(get_self(), get_self().value);
        auto amm = amm_tbl.get_or_default(amm_state_row{});
        if (!amm.initialized && eosio::is_account("eosio.rex"_n)) {
            external::rex_amm_state_singleton rex_amm_tbl("eosio.rex"_n, "eosio.rex"_n.value);
            if (rex_amm_tbl.exists() && rex_amm_tbl.get().initialized) {
                eosio::action(
                    eosio::permission_level{get_self(), "active"_n},
                    cfg.spx_token_contract,
                    "transfer"_n,
                    std::make_tuple(
                        get_self(),
                        "eosio.rex"_n,
                        quantity,
                        fwd_memo
                    )
                ).send();
                return;
            }
        }
        eosio::check(!is_local_amm_migrated(), "local qrandom.para AMM retired and eosio.rex AMM unavailable");
        const eosio::asset out_qrc = execute_amm_swap_internal(
            amm, eosio::asset(quantity.amount, SPAX_SYMBOL), min_out_u, now_sec()
        );
        amm_tbl.set(amm, get_self());
        const int64_t price_units = resolve_price_units(cfg);
        cfg_tbl.set(cfg, get_self());
        eosio::check(price_units > 0LL, "utility credit price must be positive");
        const uint64_t credits_bought = static_cast<uint64_t>(out_qrc.amount / price_units);
        eosio::check(credits_bought > 0ULL, "AMM swap QRC output insufficient for 1 utility credit");
        eosio::check(credits_bought >= min_credits, "refillqrc minted credits below caller min_credits floor");
        const int64_t qrc_used_for_credits = static_cast<int64_t>(credits_bought) * price_units;
        const int64_t qrc_excess = out_qrc.amount - qrc_used_for_credits;
        mint_paid_utility_credits(beneficiary, credits_bought, qrc_used_for_credits, 0LL);
        if (qrc_excess > 0LL) {
            credledger_table cled(get_self(), get_self().value);
            auto cl_it = cled.find(beneficiary.value);
            if (cl_it != cled.end()) {
                cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
                    row.available_qrng_escrow_units += qrc_excess;
                });
            }
        }
        return;
    }

    if (memo == "buycred" || memo.rfind("buycred:", 0U) == 0U) {
        eosio::check(
            !cfg2.migrated_to_qrc,
            "direct SPAX buycred disabled after QRC migration (prevents SPAX burn & 0-QRC waterfall bypass); use refillqrc via eosio.rex or QRC buycred"
        );
        const eosio::name beneficiary = (memo == "buycred") ? from : parse_beneficiary(8U);
        require_consumer_spax_stake(cfg, beneficiary);
        spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
        const auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
        const int64_t spx_unit_price = spxcfg.spx_credit_price.amount;
        eosio::check(
            spx_unit_price > 0LL &&
                quantity.amount >= spx_unit_price &&
                (quantity.amount % spx_unit_price) == 0LL,
            "SPAX/SPX buycred transfer must be an exact positive multiple of configured stable utility price"
        );
        const uint64_t credits_bought = static_cast<uint64_t>(quantity.amount / spx_unit_price);
        mint_paid_utility_credits(beneficiary, credits_bought, 0LL, quantity.amount);
        return;
    }

    if (memo == "solvency_topup") {
        eosio::check(
            !cfg2.migrated_to_spax || quantity.symbol == SPAX_SYMBOL,
            "solvency_topup core deposit requires 4,SPAX"
        );
        return;
    }

    if (memo == "cred_escrow" || memo.rfind("cred_escrow:", 0U) == 0U || memo == "amm_in" || memo.rfind("amm_in:", 0U) == 0U) {
        const bool is_amm = (memo == "amm_in" || memo.rfind("amm_in:", 0U) == 0U);
        if (is_amm) {
            eosio::check(!is_local_amm_migrated(), "local qrandom.para AMM permanently retired after migration to eosio.rex; use eosio.rex");
        }
        const size_t pfx_len = is_amm ? 7U : 12U;
        const eosio::name beneficiary = (memo == "amm_in" || memo == "cred_escrow") ? from : parse_beneficiary(pfx_len);
        credledger_table cled(get_self(), get_self().value);
        auto cl_it = cled.find(beneficiary.value);
        if (cl_it == cled.end()) {
            cled.emplace(get_self(), [&](auto& row) {
                row.owner                      = beneficiary;
                row.available_spx_escrow_units = quantity.amount;
            });
        } else {
            eosio::check(
                cl_it->available_spx_escrow_units <= eosio::asset::max_amount - quantity.amount,
                "SPAX/SPX credit escrow overflow"
            );
            cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
                row.available_spx_escrow_units += quantity.amount;
            });
        }
        return;
    }

    eosio::check(quantity.amount >= MIN_SPX_ESCROW_UNITS, "SPX escrow deposit must be >= 1.0000 SPX");
    eosio::check(
        memo == "gen_stake" || memo.rfind("gen_stake:", 0U) == 0U || memo == "escrow" || memo == "stake",
        "expected memo gen_stake, buycred, or cred_escrow"
    );

    const eosio::name stake_owner =
        (memo.rfind("gen_stake:", 0U) == 0U) ? parse_beneficiary(10U) : from;

    genescrow_table escrows(get_self(), get_self().value);
    auto e_it = escrows.find(stake_owner.value);
    if (e_it == escrows.end()) {
        escrows.emplace(get_self(), [&](auto& row) {
            row.owner               = stake_owner;
            row.available_spx_units = quantity.amount;
            row.locked_spx_units    = 0LL;
        });
    } else {
        eosio::check(
            e_it->available_spx_units <= eosio::asset::max_amount - quantity.amount,
            "generator SPX escrow overflow"
        );
        escrows.modify(e_it, eosio::same_payer, [&](auto& row) {
            row.available_spx_units += quantity.amount;
        });
    }
}

void qrandom_paradice_contract::setchainid(eosio::checksum256 chain_id) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    eosio::check(chain_id != eosio::checksum256{}, "chain_id must be non-zero");
    eosio::check(
        cfg.chain_id == eosio::checksum256{},
        "chain_id already initialized; use queueadmin with >= 48h timelock"
    );
    cfg.chain_id = chain_id;
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::setfaucet(eosio::name faucet_account) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    (void)faucet_account;
    eosio::check(false, "direct setfaucet disabled; use queuefaucet + >= 48h timelock + execgov");
}

void qrandom_paradice_contract::setpause(bool paused) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::setfeesplit(
    uint16_t gen_share_bps,
    uint16_t val_share_bps,
    uint16_t treasury_share_bps,
    uint16_t burn_share_bps,
    uint16_t mech_c_burn_bps
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    (void)gen_share_bps;
    (void)val_share_bps;
    (void)treasury_share_bps;
    (void)burn_share_bps;
    (void)mech_c_burn_bps;
    eosio::check(false, "direct setfeesplit disabled; use queuefeespl + >= 48h timelock + execgov");
}

int64_t qrandom_paradice_contract::compute_internal_schedule_price_units(
    const qrandom_config& cfg,
    const price_config&   pcfg
) const {
    const int64_t base_units = pcfg.base_schedule_price.amount;
    if (pcfg.oracle_mode == static_cast<uint8_t>(oracle_mode_enum::LEGACY_PINNED) ||
        pcfg.target_pool_depth == 0U) {
        return std::max(pcfg.min_price_units, std::min(base_units, pcfg.max_price_units));
    }

    // Post-QRC migration (V4 encrypted tickets, randpool retired):
    // Price utility credits from canonical `eosio.rex::ammstate` 1h EMA-TWAP (`twap_qrc_per_spax_e8`)
    // so QRC appreciation from the 12% permanent burn automatically scales down QRC-per-credit
    // (preserving stable utility pricing without empty-randpool +15% pin distortion).
    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    const auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
    if (cfg2.migrated_to_qrc) {
        const int64_t floor_u = std::max(MIN_RANDOM_PRICE_UNITS, pcfg.min_price_units);
        const int64_t ceil_u  = std::max(floor_u, pcfg.max_price_units);
        // Safe fallback when REX TWAP is absent or stale (> max(3600s, 4 * max_staleness_sec)):
        // retain last validated QRC random_price within [floor_u, ceil_u] (or base_units on first boot).
        const int64_t fallback_u = (cfg.random_price.symbol == QRC_SYMBOL && cfg.random_price.amount > 0LL)
            ? std::max(floor_u, std::min(cfg.random_price.amount, ceil_u))
            : std::max(floor_u, std::min(base_units, ceil_u));
        int64_t target_u = fallback_u;
        const uint32_t max_twap_stale = (pcfg.max_staleness_sec > 0U)
            ? std::max<uint32_t>(DEFAULT_REX_TWAP_MAX_STALE_SEC, pcfg.max_staleness_sec * 4U)
            : DEFAULT_REX_TWAP_MAX_STALE_SEC;
        const uint32_t cur_ts = now_sec().sec_since_epoch();

        if (eosio::is_account("eosio.rex"_n)) {
            external::rex_amm_state_singleton rex_amm_tbl("eosio.rex"_n, "eosio.rex"_n.value);
            if (rex_amm_tbl.exists()) {
                const auto rex_amm = rex_amm_tbl.get();
                const uint32_t twap_ts = rex_amm.last_twap_ts.sec_since_epoch();
                const bool twap_fresh =
                    (twap_ts > 0U) &&
                    (cur_ts <= twap_ts || (cur_ts - twap_ts) <= max_twap_stale);
                if (rex_amm.initialized && rex_amm.twap_qrc_per_spax_e8 > 0ULL && twap_fresh) {
                    const __uint128_t scaled =
                        (static_cast<__uint128_t>(base_units) *
                         static_cast<__uint128_t>(rex_amm.twap_qrc_per_spax_e8)) /
                        100000000ULL;
                    target_u = (scaled > static_cast<__uint128_t>(ceil_u))
                        ? ceil_u
                        : static_cast<int64_t>(scaled);
                }
            }
        }
        return std::max(floor_u, std::min(target_u, ceil_u));
    }

    // Legacy pre-QRC QRN-Pool utilization schedule (zero external USD feeds):
    // Below target depth the utility price steps up linearly toward +max_step_bps at empty;
    // above target depth it steps down linearly toward -max_step_bps at the hard pool capacity.
    // The surplus leg must stay inside the REACHABLE depth range: gating it behind
    // depth > 2 * target (which equals the capacity) made it dead code and left the
    // pool's entire approach to overflow without any price signal.
    int64_t target_units = base_units;
    if (cfg.unconsumed_count < pcfg.target_pool_depth) {
        const uint64_t deficit = static_cast<uint64_t>(pcfg.target_pool_depth) - cfg.unconsumed_count;
        const __uint128_t bump_bps =
            (static_cast<__uint128_t>(deficit) * static_cast<__uint128_t>(pcfg.max_step_bps)) /
            static_cast<__uint128_t>(pcfg.target_pool_depth);
        target_units = static_cast<int64_t>(
            (static_cast<__uint128_t>(base_units) * (10000ULL + bump_bps)) / 10000ULL
        );
    } else if (cfg.unconsumed_count > static_cast<uint64_t>(pcfg.target_pool_depth)) {
        const uint64_t excess = cfg.unconsumed_count - static_cast<uint64_t>(pcfg.target_pool_depth);
        const uint64_t span =
            (static_cast<uint64_t>(MAX_RANDPOOL_ROWS) > static_cast<uint64_t>(pcfg.target_pool_depth))
                ? static_cast<uint64_t>(MAX_RANDPOOL_ROWS) - static_cast<uint64_t>(pcfg.target_pool_depth)
                : 1ULL;
        uint64_t cut_bps = (excess * static_cast<uint64_t>(pcfg.max_step_bps)) / span;
        if (cut_bps > static_cast<uint64_t>(pcfg.max_step_bps)) {
            cut_bps = static_cast<uint64_t>(pcfg.max_step_bps);
        }
        target_units = static_cast<int64_t>(
            (static_cast<__uint128_t>(base_units) * (10000ULL - cut_bps)) / 10000ULL
        );
    }

    // The schedule band itself must always be expressible; a governance clamp tighter
    // than the band would silently neutralize the controller.
    const int64_t band_hi = (base_units * (10000LL + static_cast<int64_t>(pcfg.max_step_bps))) / 10000LL;
    const int64_t band_lo = (base_units * (10000LL - static_cast<int64_t>(pcfg.max_step_bps))) / 10000LL;
    const int64_t eff_min = std::min(pcfg.min_price_units, band_lo);
    const int64_t eff_max = std::max(pcfg.max_price_units, band_hi);
    return std::max(eff_min, std::min(target_units, eff_max));
}

int64_t qrandom_paradice_contract::resolve_price_units(qrandom_config& cfg) const {
    // random_price is a cache of a pure function of chain state; refresh it lazily on
    // every price-consuming action so a dead keeper cannot silently mis-price purchases
    // past max_staleness_sec (the parameter was previously declared but never enforced).
    pricecfg_singleton pcfg_tbl(get_self(), get_self().value);
    auto pcfg = pcfg_tbl.get_or_default(price_config{});
    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    const auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
    const eosio::symbol util_sym = resolve_utility_symbol(cfg, cfg2);
    int64_t computed = compute_internal_schedule_price_units(cfg, pcfg);
    const eosio::time_point_sec now = now_sec();
    const uint32_t stale_sec = pcfg.max_staleness_sec;
    const bool never_set = pcfg.last_price_update.sec_since_epoch() == 0U;

    // Post-QRC migration anti-manipulation step cap & 60s cadence guard:
    //   - Within MIN_PRICE_STEP_INTERVAL_SEC (60s) of the last update, keep current random_price
    //     so batching multiple syncschedprc calls in one block/minute cannot bypass the step cap.
    //   - On each >= 60s update, clamp movement to +/- max_step_bps (default 15%) relative to prior random_price.
    if (cfg2.migrated_to_qrc && !never_set &&
        cfg.random_price.symbol == util_sym && cfg.random_price.amount > 0LL) {
        const uint32_t now_u  = now.sec_since_epoch();
        const uint32_t prev_u = pcfg.last_price_update.sec_since_epoch();
        if (now_u < prev_u + MIN_PRICE_STEP_INTERVAL_SEC) {
            return cfg.random_price.amount;
        }
        const uint16_t step_bps = (pcfg.max_step_bps > 0U && pcfg.max_step_bps <= 5000U)
            ? pcfg.max_step_bps
            : DEFAULT_MAX_STEP_BPS;
        const int64_t floor_u = std::max(MIN_RANDOM_PRICE_UNITS, pcfg.min_price_units);
        const int64_t ceil_u  = std::max(floor_u, pcfg.max_price_units);
        const int64_t prev_p  = cfg.random_price.amount;
        const int64_t lo_cap  = std::max<int64_t>(
            floor_u,
            static_cast<int64_t>((static_cast<__uint128_t>(prev_p) * (10000ULL - step_bps)) / 10000ULL)
        );
        const int64_t hi_cap  = std::min<int64_t>(
            ceil_u,
            static_cast<int64_t>((static_cast<__uint128_t>(prev_p) * (10000ULL + step_bps) + 9999ULL) / 10000ULL)
        );
        computed = std::max(lo_cap, std::min(computed, hi_cap));
    }

    const bool stale =
        stale_sec > 0U &&
        (never_set ||
         (now.sec_since_epoch() - pcfg.last_price_update.sec_since_epoch()) > stale_sec);
    if (stale || cfg.random_price.amount != computed || cfg.random_price.symbol != util_sym) {
        cfg.random_price = eosio::asset(computed, util_sym);
        pcfg.last_price_update = now;
        pcfg_tbl.set(pcfg, get_self());
    }
    return computed;
}

void qrandom_paradice_contract::setpricecfg(
    uint8_t      oracle_mode,
    eosio::asset base_schedule_price,
    uint32_t     target_pool_depth
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    (void)oracle_mode;
    (void)base_schedule_price;
    (void)target_pool_depth;
    eosio::check(false, "direct setpricecfg disabled; use queuepricecfg + >= 48h timelock + execgov");
}

void qrandom_paradice_contract::queuefaucet(eosio::name caller, eosio::name faucet_account, uint32_t delay_sec) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(faucet_account == eosio::name{} || eosio::is_account(faucet_account), "faucet_account does not exist");

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(!p_tbl.exists(), "pending governance proposal already active");
    const eosio::time_point_sec now = now_sec();
    qrandom_pending_gov p{};
    p.pending_id     = static_cast<uint64_t>(now.sec_since_epoch()) + 1ULL;
    p.proposal_type  = 1U;
    p.queued_at      = now;
    p.unlock_at      = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    p.faucet_account = faucet_account;
    p_tbl.set(p, caller);
}

void qrandom_paradice_contract::queuefeespl(
    eosio::name caller,
    uint16_t    gen_share_bps,
    uint16_t    val_share_bps,
    uint16_t    treasury_share_bps,
    uint16_t    burn_share_bps,
    uint16_t    mech_c_burn_bps,
    uint32_t    delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(burn_share_bps <= MAX_BURN_SHARE_BPS, "burn_share_bps exceeds 1000 bps cap");
    eosio::check(mech_c_burn_bps <= 10000U, "mech_c_burn_bps cannot exceed 10000 bps");
    const uint32_t sum_bps =
        static_cast<uint32_t>(gen_share_bps) +
        static_cast<uint32_t>(val_share_bps) +
        static_cast<uint32_t>(treasury_share_bps) +
        static_cast<uint32_t>(burn_share_bps);
    eosio::check(sum_bps == 10000U, "fee split basis points must sum to 10000");

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(!p_tbl.exists(), "pending governance proposal already active");
    const eosio::time_point_sec now = now_sec();
    qrandom_pending_gov p{};
    p.pending_id         = static_cast<uint64_t>(now.sec_since_epoch()) + 2ULL;
    p.proposal_type      = 2U;
    p.queued_at          = now;
    p.unlock_at          = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    p.gen_share_bps      = gen_share_bps;
    p.val_share_bps      = val_share_bps;
    p.treasury_share_bps = treasury_share_bps;
    p.burn_share_bps     = burn_share_bps;
    p.mech_c_burn_bps    = mech_c_burn_bps;
    p_tbl.set(p, caller);
}

void qrandom_paradice_contract::queuepricecfg(
    eosio::name  caller,
    uint8_t      oracle_mode,
    eosio::asset base_schedule_price,
    uint32_t     target_pool_depth,
    uint32_t     delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(oracle_mode <= static_cast<uint8_t>(oracle_mode_enum::LEGACY_PINNED), "invalid oracle_mode");
    eosio::check(
        base_schedule_price.is_valid() &&
        is_utility_qrc_or_qrng(base_schedule_price.symbol) &&
        base_schedule_price.amount >= MIN_RANDOM_PRICE_UNITS &&
        base_schedule_price.amount <= MAX_RANDOM_PRICE_UNITS,
        "invalid base_schedule_price"
    );
    eosio::check(target_pool_depth > 0U && target_pool_depth <= MAX_RANDPOOL_ROWS, "invalid target_pool_depth");

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(!p_tbl.exists(), "pending governance proposal already active");
    const eosio::time_point_sec now = now_sec();
    qrandom_pending_gov p{};
    p.pending_id          = static_cast<uint64_t>(now.sec_since_epoch()) + 3ULL;
    p.proposal_type       = 3U;
    p.queued_at           = now;
    p.unlock_at           = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    p.oracle_mode         = oracle_mode;
    p.base_schedule_price = base_schedule_price;
    p.target_pool_depth   = target_pool_depth;
    p_tbl.set(p, caller);
}

void qrandom_paradice_contract::queueadmin(
    eosio::name        caller,
    eosio::name        new_admin,
    eosio::name        new_verifier,
    eosio::name        new_treasury,
    eosio::name        new_paradice_contract,
    eosio::checksum256 new_chain_id,
    uint32_t           delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(new_admin == eosio::name{} || eosio::is_account(new_admin), "new_admin does not exist");
    eosio::check(new_verifier == eosio::name{} || eosio::is_account(new_verifier), "new_verifier does not exist");
    eosio::check(new_treasury == eosio::name{} || eosio::is_account(new_treasury), "new_treasury does not exist");
    eosio::check(
        new_paradice_contract == eosio::name{} || eosio::is_account(new_paradice_contract),
        "new_paradice_contract does not exist"
    );

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(!p_tbl.exists(), "pending governance proposal already active");
    const eosio::time_point_sec now = now_sec();
    qrandom_pending_gov p{};
    p.pending_id        = static_cast<uint64_t>(now.sec_since_epoch()) + 4ULL;
    p.proposal_type     = 4U;
    p.queued_at         = now;
    p.unlock_at         = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    p.admin_account     = new_admin;
    p.verifier_account  = new_verifier;
    p.treasury_account  = new_treasury;
    p.paradice_contract = new_paradice_contract;
    p.chain_id          = new_chain_id;
    p_tbl.set(p, caller);
}

void qrandom_paradice_contract::queuespxprc(
    eosio::name  caller,
    eosio::asset spx_credit_price,
    uint64_t     daily_faucet_credit_cap,
    uint32_t     pool_unconsumed_ttl_sec,
    uint32_t     delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    const auto sc = cfg2_tbl.get_or_default(qrand_cfg2_row{});
    const eosio::symbol expected_core_sym = sc.migrated_to_spax ? SPAX_SYMBOL : SPX_SYMBOL;
    eosio::check(
        spx_credit_price.is_valid() &&
        spx_credit_price.symbol == expected_core_sym &&
        spx_credit_price.amount >= MIN_SPX_CREDIT_PRICE_UNITS &&
        spx_credit_price.amount <= MAX_SPX_CREDIT_PRICE_UNITS,
        "invalid spx_credit_price"
    );
    eosio::check(daily_faucet_credit_cap <= 1000000ULL, "daily_faucet_credit_cap exceeds upper bound");
    eosio::check(pool_unconsumed_ttl_sec >= 60U && pool_unconsumed_ttl_sec <= 604800U, "pool_unconsumed_ttl_sec must be in 60..604800");

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(!p_tbl.exists(), "pending governance proposal already active");
    const eosio::time_point_sec now = now_sec();
    qrandom_pending_gov p{};
    p.pending_id              = static_cast<uint64_t>(now.sec_since_epoch()) + 5ULL;
    p.proposal_type           = 5U;
    p.queued_at               = now;
    p.unlock_at               = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    p.spx_credit_price        = spx_credit_price;
    p.daily_faucet_credit_cap = daily_faucet_credit_cap;
    p.pool_unconsumed_ttl_sec = pool_unconsumed_ttl_sec;
    p_tbl.set(p, caller);
}

void qrandom_paradice_contract::queuebftqrm(
    eosio::name caller,
    uint8_t     threshold_t,
    uint8_t     ticket_ack_quorum,
    uint32_t    delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(threshold_t >= 2U && threshold_t <= 32U, "threshold_t must be in 2..32");
    const uint8_t min_bft_quorum = static_cast<uint8_t>(2U * static_cast<uint16_t>(threshold_t) - 1U);
    eosio::check(
        ticket_ack_quorum >= min_bft_quorum && ticket_ack_quorum <= 64U,
        "ticket_ack_quorum must satisfy BFT bound Q >= 2*threshold_t - 1"
    );

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(!p_tbl.exists(), "pending governance proposal already active");
    const eosio::time_point_sec now = now_sec();
    qrandom_pending_gov p{};
    p.pending_id        = static_cast<uint64_t>(now.sec_since_epoch()) + 6ULL;
    p.proposal_type     = 6U;
    p.queued_at         = now;
    p.unlock_at         = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    p.threshold_t       = threshold_t;
    p.ticket_ack_quorum = ticket_ack_quorum;
    p_tbl.set(p, caller);
}

void qrandom_paradice_contract::execgov(eosio::name caller, uint64_t pending_id) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(p_tbl.exists(), "no pending governance proposal");
    const auto p = p_tbl.get();
    eosio::check(p.pending_id == pending_id, "pending_id mismatch");
    eosio::check(now_sec().sec_since_epoch() >= p.unlock_at.sec_since_epoch(), "governance timelock not elapsed");

    if (p.proposal_type == 1U) {
        cfg.faucet_account = p.faucet_account;
        cfg_tbl.set(cfg, get_self());
    } else if (p.proposal_type == 2U) {
        cfg.gen_share_bps      = p.gen_share_bps;
        cfg.val_share_bps      = p.val_share_bps;
        cfg.treasury_share_bps = p.treasury_share_bps;
        cfg.burn_share_bps     = p.burn_share_bps;
        cfg.mech_c_burn_bps    = p.mech_c_burn_bps;
        cfg_tbl.set(cfg, get_self());
    } else if (p.proposal_type == 3U) {
        pricecfg_singleton pcfg_tbl(get_self(), get_self().value);
        auto pcfg = pcfg_tbl.get_or_default(price_config{});
        pcfg.oracle_mode         = p.oracle_mode;
        pcfg.base_schedule_price = p.base_schedule_price;
        pcfg.target_pool_depth   = p.target_pool_depth;
        pcfg.authorized_oracles  = {};
        pcfg.last_price_update   = now_sec();
        pcfg_tbl.set(pcfg, get_self());

        qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
        const auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
        const eosio::symbol util_sym = resolve_utility_symbol(cfg, cfg2);
        cfg.oracle_mode  = p.oracle_mode;
        cfg.random_price = eosio::asset(compute_internal_schedule_price_units(cfg, pcfg), util_sym);
        cfg_tbl.set(cfg, get_self());
    } else if (p.proposal_type == 4U) {
        if (p.admin_account != eosio::name{})     cfg.admin_account     = p.admin_account;
        if (p.verifier_account != eosio::name{})  cfg.verifier_account  = p.verifier_account;
        if (p.treasury_account != eosio::name{})  cfg.treasury_account  = p.treasury_account;
        if (p.paradice_contract != eosio::name{}) cfg.paradice_contract = p.paradice_contract;
        if (p.chain_id != eosio::checksum256{})   cfg.chain_id          = p.chain_id;
        cfg_tbl.set(cfg, get_self());
    } else if (p.proposal_type == 5U) {
        spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
        auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
        spxcfg.spx_credit_price        = p.spx_credit_price;
        spxcfg.daily_faucet_credit_cap = p.daily_faucet_credit_cap;
        spxcfg.pool_unconsumed_ttl_sec = p.pool_unconsumed_ttl_sec;
        spxcfg_tbl.set(spxcfg, get_self());
    } else if (p.proposal_type == 6U) {
        cfg.threshold_t       = p.threshold_t;
        cfg.ticket_ack_quorum = p.ticket_ack_quorum;
        cfg_tbl.set(cfg, get_self());
    } else {
        eosio::check(false, "unknown governance proposal_type");
    }

    p_tbl.remove();
}

void qrandom_paradice_contract::cancelgov(eosio::name caller, uint64_t pending_id) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(p_tbl.exists(), "no pending governance proposal");
    const auto p = p_tbl.get();
    eosio::check(p.pending_id == pending_id, "pending_id mismatch");
    p_tbl.remove();
}

void qrandom_paradice_contract::setprice(eosio::name oracle, uint64_t qrng_per_1000_credits) {
    require_auth(oracle);
    (void)qrng_per_1000_credits;
    eosio::check(false, "external oracle setprice is deactivated under INTERNAL_SCHEDULE");
}

void qrandom_paradice_contract::syncschedprc(eosio::name caller) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    (void)resolve_price_units(cfg);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::pubhwbatch(
    uint64_t           batch_id,
    uint8_t            tier,
    eosio::checksum256 merkle_root,
    eosio::public_key  ca_v2_pubkey,
    uint32_t           device_count,
    bool               active,
    std::string        batch_label
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);

    eosio::check(batch_id > 0ULL, "batch_id must be positive");
    eosio::check(
        tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER1_BATCH_A_MERKLE) ||
        tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER2_BATCH_B_CA_V2),
        "tier must be 1 (Batch-A Merkle allowlist) or 2 (Batch-B CA_V2)"
    );
    eosio::check(batch_label.size() <= 64U, "batch_label exceeds 64 bytes");

    if (tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER1_BATCH_A_MERKLE)) {
        eosio::check(merkle_root != eosio::checksum256{}, "Tier-1 Batch-A requires non-zero merkle_root");
        eosio::check(device_count > 0U, "Tier-1 Batch-A requires positive device_count");
        if (ca_v2_pubkey != eosio::public_key{}) {
            eosio::check(
                is_valid_compressed_pub_r1(ca_v2_pubkey),
                "Tier-1 Batch-A optional ca_v2_pubkey must be valid on-curve PUB_R1"
            );
        }
    } else {
        eosio::check(
            is_valid_compressed_pub_r1(ca_v2_pubkey),
            "Tier-2 Batch-B requires valid on-curve compressed PUB_R1 ca_v2_pubkey"
        );
    }

    hwbatches_table batches(get_self(), get_self().value);
    auto b_it = batches.find(batch_id);
    const eosio::time_point_sec now = now_sec();
    if (b_it == batches.end()) {
        batches.emplace(get_self(), [&](auto& row) {
            row.batch_id         = batch_id;
            row.tier             = tier;
            row.merkle_root      = merkle_root;
            row.ca_v2_pubkey     = ca_v2_pubkey;
            row.device_count     = device_count;
            row.registered_count = 0U;
            row.last_bind_nonce  = 0ULL;
            row.active           = active;
            row.published_at     = now;
            row.batch_label      = batch_label;
        });
    } else {
        if (b_it->registered_count > 0U) {
            eosio::check(
                b_it->tier == tier &&
                b_it->merkle_root == merkle_root &&
                b_it->ca_v2_pubkey == ca_v2_pubkey &&
                device_count >= b_it->registered_count,
                "cannot mutate cryptographic root/CA of hwbatch with existing registrations"
            );
        }
        batches.modify(b_it, eosio::same_payer, [&](auto& row) {
            row.tier         = tier;
            row.merkle_root  = merkle_root;
            row.ca_v2_pubkey = ca_v2_pubkey;
            row.device_count = device_count;
            row.active       = active;
            row.published_at = now;
            row.batch_label  = batch_label;
        });
    }
}

void qrandom_paradice_contract::reggenhw(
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
) {
    require_auth(owner);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before hardware registration");
    eosio::check(eosio::is_account(owner), "generator owner account does not exist");
    eosio::check(chip_id > 0ULL, "chip_id must be positive");
    eosio::check(device_serial > 0U, "device_serial must be positive");
    eosio::check(hw_major > 0U, "hw_major must be >= 1 (SEC-07 <HBBI invariant)");
    eosio::check(nonce_32b != eosio::checksum256{}, "nonce_32b must be non-zero");
    eosio::check(
        staked_spx_units >= MIN_GENERATOR_STAKE_UNITS,
        "generator requires at least 100000.0000 SPX stake"
    );

    // 1. Validate raw 64B NIST P-256 point lies on curve and matches compressed PUB_R1 key
    check_compressed_r1_pubkey_matches_raw64(device_pubkey, raw_pubkey_64b);

    // 2. Verify & lock on-chain `on_notify` SPX escrow deposit (`genescrow`)
    genescrow_table escrows(get_self(), get_self().value);
    auto e_it = escrows.find(owner.value);
    eosio::check(
        e_it != escrows.end() && e_it->available_spx_units >= staked_spx_units,
        "insufficient on-chain on_notify SPX escrow deposit for generator registration"
    );

    // 3. Lookup active `hwbatches` entry & enforce per-device_serial monotonic anti-replay bind nonce
    hwbatches_table batches(get_self(), get_self().value);
    auto b_it = batches.find(batch_id);
    eosio::check(b_it != batches.end() && b_it->active, "hwbatch not found or inactive");
    if (b_it->device_count > 0U) {
        eosio::check(b_it->registered_count < b_it->device_count, "hwbatch device_count capacity reached");
    }

    const uint64_t bind_nonce_seq = extract_gen_bind_nonce_seq(nonce_32b);
    devbind_table devbinds(get_self(), get_self().value);
    auto db_it = devbinds.find(static_cast<uint64_t>(device_serial));
    if (db_it != devbinds.end()) {
        eosio::check(
            bind_nonce_seq > db_it->last_bind_nonce,
            "non-monotonic per-serial hardware bind nonce_32b"
        );
    } else {
        eosio::check(bind_nonce_seq > 0ULL, "hardware bind nonce_32b sequence must be positive");
    }

    // 4. Tier-specific hardware provenance attestation
    if (b_it->tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER1_BATCH_A_MERKLE)) {
        const eosio::checksum256 leaf = compute_hwbatch_leaf_v1(
            batch_id, device_serial, hw_major, hw_minor, raw_pubkey_64b
        );
        eosio::check(
            verify_sorted_merkle_sha256(leaf, merkle_proof, b_it->merkle_root),
            "Tier-1 Batch-A Merkle allowlist proof verification failed"
        );
    } else if (b_it->tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER2_BATCH_B_CA_V2)) {
        const std::vector<uint8_t> cert_72b = pack_hbbi_cert_72b(
            hw_major, hw_minor, device_serial, raw_pubkey_64b
        );
        const eosio::checksum256 cert_digest = paradice::ristretto::compute_hbbi_hw_cert_digest_v2(
            cfg.chain_id, get_self(), owner, cert_72b
        );
        verify_p256_hw_signature(cert_digest, ca_cert_sig_r1, b_it->ca_v2_pubkey);
    } else {
        eosio::check(false, "unsupported hwbatch tier");
    }

    // 5. Live NIST P-256 hardware key-possession signature binding (chain_id, self, owner, serial, nonce_32b)
    const eosio::checksum256 bind_digest = compute_qrng_bind_digest_v3(
        cfg.chain_id, get_self(), owner, device_serial, nonce_32b
    );
    verify_p256_hw_signature(bind_digest, live_bind_sig_r1, device_pubkey);

    // 6. Enforce global Sybil uniqueness across generators AND gensticks
    generators_table gens(get_self(), get_self().value);
    gensticks_table sticks(get_self(), get_self().value);
    eosio::check(gens.find(owner.value) == gens.end(), "generator already registered");
    eosio::check(sticks.find(owner.value) == sticks.end(), "generator stick binding already exists");
    {
        auto by_chip = gens.get_index<"bychip"_n>();
        eosio::check(by_chip.find(chip_id) == by_chip.end(), "duplicate chip_id");
        auto by_serial = gens.get_index<"byserial"_n>();
        eosio::check(by_serial.find(static_cast<uint64_t>(device_serial)) == by_serial.end(), "duplicate QCicada device_serial");
    }
    check_stick_not_revoked(device_serial);
    check_stick_pubkey_unique_across_generators(owner, device_pubkey, device_serial);
    check_pubkey_globally_unique(device_pubkey);

    escrows.modify(e_it, eosio::same_payer, [&](auto& row) {
        row.available_spx_units -= staked_spx_units;
        row.locked_spx_units    += staked_spx_units;
    });

    if (db_it == devbinds.end()) {
        devbinds.emplace(owner, [&](auto& row) {
            row.device_serial   = device_serial;
            row.last_bind_nonce = bind_nonce_seq;
        });
    } else {
        devbinds.modify(db_it, eosio::same_payer, [&](auto& row) {
            row.last_bind_nonce = bind_nonce_seq;
        });
    }

    batches.modify(b_it, eosio::same_payer, [&](auto& row) {
        row.registered_count += 1U;
    });

    gens.emplace(owner, [&](auto& row) {
        row.owner             = owner;
        row.chip_id           = chip_id;
        row.device_pubkey     = device_pubkey;
        row.device_serial     = device_serial;
        row.staked_spx_units  = staked_spx_units;
        row.quality_raw_bps   = 10000;
        row.quality_eff_bps   = 10000;
        row.quarantined       = false;
        row.unclaimed_rewards = eosio::asset(0, QRNG_SYMBOL);
    });

    sticks.emplace(owner, [&](auto& row) {
        row.owner             = owner;
        row.stick_pubkey_r1   = device_pubkey;
        row.batch_id          = batch_id;
        row.stick_attest_mode = STICK_ATTEST_DIRECT;
        row.device_serial     = device_serial;
    });

    genmeta_table gmeta(get_self(), get_self().value);
    if (gmeta.find(owner.value) == gmeta.end()) {
        gmeta.emplace(owner, [&](auto& row) {
            row.owner             = owner;
            row.operator_group_id = owner;
        });
    }
}

void qrandom_paradice_contract::reggenhw2(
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
) {
    require_auth(owner);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before hardware registration");
    eosio::check(eosio::is_account(owner), "generator owner account does not exist");
    eosio::check(chip_id > 0ULL, "chip_id must be positive");
    eosio::check(device_serial > 0U, "device_serial must be positive");
    eosio::check(hw_major > 0U, "hw_major must be >= 1 (SEC-07 <HBBI invariant)");
    eosio::check(nonce_32b != eosio::checksum256{}, "nonce_32b must be non-zero");
    eosio::check(
        staked_spx_units >= MIN_GENERATOR_STAKE_UNITS,
        "generator requires at least 100000.0000 SPX stake"
    );

    // 1. Derive compressed PUB_R1 stick key from validated on-curve 64B OTP public key & validate enclave key
    const eosio::public_key stick_pub_r1 = make_compressed_r1_pubkey_from_raw64(stick_raw_pubkey_64b);
    check_compressed_r1_pubkey_matches_raw64(stick_pub_r1, stick_raw_pubkey_64b);
    eosio::check(is_valid_compressed_pub_r1(enclave_pubkey), "enclave_pubkey must be valid on-curve PUB_R1");

    // 2. Verify & lock on-chain `on_notify` SPX escrow deposit (`genescrow`)
    genescrow_table escrows(get_self(), get_self().value);
    auto e_it = escrows.find(owner.value);
    eosio::check(
        e_it != escrows.end() && e_it->available_spx_units >= staked_spx_units,
        "insufficient on-chain on_notify SPX escrow deposit for generator registration"
    );

    // 3. Lookup active `hwbatches` entry & require anchored Protocol CA `ca_v2_pubkey`
    hwbatches_table batches(get_self(), get_self().value);
    auto b_it = batches.find(batch_id);
    eosio::check(b_it != batches.end() && b_it->active, "hwbatch not found or inactive");
    if (b_it->device_count > 0U) {
        eosio::check(b_it->registered_count < b_it->device_count, "hwbatch device_count capacity reached");
    }
    eosio::check(
        is_valid_compressed_pub_r1(b_it->ca_v2_pubkey),
        "reggenhw2 requires valid on-curve compressed PUB_R1 ca_v2_pubkey on hwbatch"
    );

    // 4. Enforce monotonic per-device_serial bind nonce
    const uint64_t bind_nonce_seq = extract_gen_bind_nonce_seq(nonce_32b);
    devbind_table devbinds(get_self(), get_self().value);
    auto db_it = devbinds.find(static_cast<uint64_t>(device_serial));
    if (db_it != devbinds.end()) {
        eosio::check(
            bind_nonce_seq > db_it->last_bind_nonce,
            "non-monotonic per-serial hardware bind nonce_32b"
        );
    } else {
        eosio::check(bind_nonce_seq > 0ULL, "hardware bind nonce_32b sequence must be positive");
    }

    // 5. Tier-specific hardware provenance attestation over physical stick_raw_pubkey_64b
    if (b_it->tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER1_BATCH_A_MERKLE)) {
        const eosio::checksum256 leaf = compute_hwbatch_leaf_v1(
            batch_id, device_serial, hw_major, hw_minor, stick_raw_pubkey_64b
        );
        eosio::check(
            verify_sorted_merkle_sha256(leaf, merkle_proof, b_it->merkle_root),
            "Tier-1 Batch-A Merkle allowlist proof verification failed"
        );
    } else if (b_it->tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER2_BATCH_B_CA_V2)) {
        const std::vector<uint8_t> cert_72b = pack_hbbi_cert_72b(
            hw_major, hw_minor, device_serial, stick_raw_pubkey_64b
        );
        const eosio::checksum256 cert_digest = paradice::ristretto::compute_hbbi_hw_cert_digest_v2(
            cfg.chain_id, get_self(), owner, cert_72b
        );
        verify_p256_hw_signature(cert_digest, ca_cert_sig_r1, b_it->ca_v2_pubkey);
    } else {
        eosio::check(false, "unsupported hwbatch tier");
    }

    // 6. Enforce global Sybil uniqueness across owner, chip_id, device_serial, enclave_pubkey, and stick_pub_r1
    generators_table gens(get_self(), get_self().value);
    gensticks_table sticks(get_self(), get_self().value);
    eosio::check(gens.find(owner.value) == gens.end(), "generator already registered");
    eosio::check(sticks.find(owner.value) == sticks.end(), "generator stick binding already exists");
    {
        auto by_chip = gens.get_index<"bychip"_n>();
        eosio::check(by_chip.find(chip_id) == by_chip.end(), "duplicate chip_id");
        auto by_serial = gens.get_index<"byserial"_n>();
        eosio::check(by_serial.find(static_cast<uint64_t>(device_serial)) == by_serial.end(), "duplicate QCicada device_serial");
    }
    check_stick_not_revoked(device_serial);
    check_stick_pubkey_unique_across_generators(owner, stick_pub_r1, device_serial);
    check_pubkey_globally_unique(enclave_pubkey);
    check_pubkey_globally_unique(stick_pub_r1);

    // 7. Verify non-degenerate, non-replayed live 0x51 quantum frame signed by physical QCicada stick
    const eosio::checksum256 qc51_digest = verify_qc51_frame_only(
        stick_pub_r1, qc51_frame_32b, qc51_stick_sig_r1
    );

    // 8. Verify Protocol CA `SP8DE_ENCLAVE_VOUCHER_V1` co-attestation binding stick_pub_r1 -> enclave_pubkey
    const eosio::checksum256 voucher_digest = compute_enclave_voucher_digest_v1(
        cfg.chain_id, get_self(), owner, device_serial, stick_pub_r1, enclave_pubkey
    );
    verify_p256_hw_signature(voucher_digest, devreg_voucher_sig_r1, b_it->ca_v2_pubkey);

    // 9. Verify live host enclave P-256 signature over `SP8DE_QRNG_ENCLAVE_BIND_V1`
    const eosio::checksum256 enclave_bind_digest = compute_qrng_enclave_bind_digest_v1(
        cfg.chain_id, get_self(), owner, chip_id, device_serial, stick_pub_r1, nonce_32b, qc51_digest
    );
    verify_p256_hw_signature(enclave_bind_digest, enclave_bind_sig_r1, enclave_pubkey);

    record_qc51_frame(owner, owner, device_serial, qc51_digest);

    escrows.modify(e_it, eosio::same_payer, [&](auto& row) {
        row.available_spx_units -= staked_spx_units;
        row.locked_spx_units    += staked_spx_units;
    });

    if (db_it == devbinds.end()) {
        devbinds.emplace(owner, [&](auto& row) {
            row.device_serial   = device_serial;
            row.last_bind_nonce = bind_nonce_seq;
        });
    } else {
        devbinds.modify(db_it, eosio::same_payer, [&](auto& row) {
            row.last_bind_nonce = bind_nonce_seq;
        });
    }

    batches.modify(b_it, eosio::same_payer, [&](auto& row) {
        row.registered_count += 1U;
    });

    gens.emplace(owner, [&](auto& row) {
        row.owner             = owner;
        row.chip_id           = chip_id;
        row.device_pubkey     = enclave_pubkey;
        row.device_serial     = device_serial;
        row.staked_spx_units  = staked_spx_units;
        row.quality_raw_bps   = 10000;
        row.quality_eff_bps   = 10000;
        row.quarantined       = false;
        row.unclaimed_rewards = eosio::asset(0, QRNG_SYMBOL);
    });

    sticks.emplace(owner, [&](auto& row) {
        row.owner             = owner;
        row.stick_pubkey_r1   = stick_pub_r1;
        row.batch_id          = batch_id;
        row.stick_attest_mode = (enclave_pubkey == stick_pub_r1)
            ? STICK_ATTEST_DIRECT
            : STICK_ATTEST_ENCLAVE_BOUND;
        row.device_serial     = device_serial;
    });

    genmeta_table gmeta(get_self(), get_self().value);
    if (gmeta.find(owner.value) == gmeta.end()) {
        gmeta.emplace(owner, [&](auto& row) {
            row.owner             = owner;
            row.operator_group_id = owner;
        });
    }
}

void qrandom_paradice_contract::reggenerator(
    eosio::name       owner,
    uint64_t          chip_id,
    eosio::public_key device_pubkey,
    uint32_t          device_serial,
    int64_t           staked_spx_units
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        has_auth(cfg.admin_account) || has_auth(cfg.paradice_contract),
        "reggenerator requires admin_account or paradice_contract authority"
    );

    eosio::check(eosio::is_account(owner), "generator owner account does not exist");
    eosio::check(chip_id > 0ULL, "chip_id must be positive");
    eosio::check(device_serial > 0U, "device_serial must be positive");
    eosio::check(
        staked_spx_units >= MIN_GENERATOR_STAKE_UNITS,
        "generator requires at least 100000.0000 SPX stake"
    );

    generators_table gens(get_self(), get_self().value);
    gensticks_table sticks(get_self(), get_self().value);
    eosio::check(gens.find(owner.value) == gens.end(), "generator already registered");
    eosio::check(sticks.find(owner.value) == sticks.end(), "generator stick binding already exists");
    {
        auto by_chip = gens.get_index<"bychip"_n>();
        eosio::check(by_chip.find(chip_id) == by_chip.end(), "duplicate chip_id");
        auto by_serial = gens.get_index<"byserial"_n>();
        eosio::check(by_serial.find(static_cast<uint64_t>(device_serial)) == by_serial.end(), "duplicate QCicada device_serial");
    }
    check_stick_pubkey_unique_across_generators(owner, device_pubkey, device_serial);
    check_pubkey_globally_unique(device_pubkey, false);

    gens.emplace(get_self(), [&](auto& row) {
        row.owner             = owner;
        row.chip_id           = chip_id;
        row.device_pubkey     = device_pubkey;
        row.device_serial     = device_serial;
        row.staked_spx_units  = staked_spx_units;
        row.quality_raw_bps   = 10000;
        row.quality_eff_bps   = 10000;
        row.quarantined       = false;
        row.unclaimed_rewards = eosio::asset(0, QRNG_SYMBOL);
    });

    sticks.emplace(get_self(), [&](auto& row) {
        row.owner             = owner;
        row.stick_pubkey_r1   = device_pubkey;
        row.batch_id          = 0ULL;
        row.stick_attest_mode = STICK_ATTEST_DIRECT;
        row.device_serial     = device_serial;
    });
}

void qrandom_paradice_contract::rekeygen(
    eosio::name          owner,
    eosio::public_key    new_enclave_pubkey,
    eosio::checksum256   nonce_32b,
    std::vector<uint8_t> qc51_frame_32b,
    eosio::signature     qc51_stick_sig_r1,
    eosio::signature     devreg_voucher_sig_r1,
    eosio::signature     new_enclave_pop_sig_r1
) {
    require_auth(owner);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before rekeygen");
    eosio::check(nonce_32b != eosio::checksum256{}, "nonce_32b must be non-zero");

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(owner.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    eosio::check(!g_it->quarantined, "quarantined generator cannot rotate enclave key");
    check_stick_not_revoked(g_it->device_serial);
    eosio::check(g_it->device_pubkey != new_enclave_pubkey, "new_enclave_pubkey matches current device_pubkey");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(owner.value);
    eosio::check(
        gs_it != sticks.end() && gs_it->batch_id > 0ULL,
        "rekeygen requires hardware-enrolled generator in gensticks with active hwbatch"
    );

    hwbatches_table batches(get_self(), get_self().value);
    auto b_it = batches.find(gs_it->batch_id);
    eosio::check(b_it != batches.end() && b_it->active, "generator hwbatch not found or inactive");
    eosio::check(
        is_valid_compressed_pub_r1(b_it->ca_v2_pubkey),
        "rekeygen requires valid compressed PUB_R1 ca_v2_pubkey on generator hwbatch"
    );

    if (new_enclave_pubkey != gs_it->stick_pubkey_r1) {
        check_pubkey_globally_unique(new_enclave_pubkey);
    } else {
        const eosio::checksum256 pk_hash = hash_pubkey_r1(new_enclave_pubkey);
        auto by_pk = gens.get_index<"bypubkey"_n>();
        eosio::check(by_pk.find(pk_hash) == by_pk.end(), "duplicate generator device_pubkey");
    }

    const eosio::time_point_sec now = now_sec();
    genkeyrots_table rots(get_self(), get_self().value);
    auto r_it = rots.find(owner.value);
    if (r_it != rots.end()) {
        eosio::check(
            now.sec_since_epoch() >= r_it->last_rekey_at.sec_since_epoch() + MIN_REKEYGEN_COOLDOWN_SEC,
            "rekeygen 24h cooldown active"
        );
    }

    // 1. Fresh non-replayed physical QCicada 0x51 frame signed by immutable `stick_pubkey_r1`
    const eosio::checksum256 qc51_digest = verify_qc51_frame_only(
        gs_it->stick_pubkey_r1, qc51_frame_32b, qc51_stick_sig_r1
    );

    // 2. DevReg Protocol CA `SP8DE_ENCLAVE_VOUCHER_V1` co-attestation binding stick_pubkey_r1 -> new_enclave_pubkey
    const eosio::checksum256 voucher_digest = compute_enclave_voucher_digest_v1(
        cfg.chain_id, get_self(), owner, g_it->device_serial, gs_it->stick_pubkey_r1, new_enclave_pubkey
    );
    verify_p256_hw_signature(voucher_digest, devreg_voucher_sig_r1, b_it->ca_v2_pubkey);

    // 3. New enclave Proof-of-Possession over `SP8DE_REKEYGEN_V2` binding qc51_digest + nonce_32b
    const eosio::checksum256 pop_digest = compute_rekeygen_pop_digest_v2(
        cfg.chain_id, get_self(), owner, g_it->device_serial, gs_it->stick_pubkey_r1, nonce_32b, qc51_digest
    );
    verify_p256_hw_signature(pop_digest, new_enclave_pop_sig_r1, new_enclave_pubkey);

    record_qc51_frame(owner, owner, g_it->device_serial, qc51_digest);

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.device_pubkey = new_enclave_pubkey;
    });

    sticks.modify(gs_it, eosio::same_payer, [&](auto& row) {
        row.stick_attest_mode = (new_enclave_pubkey == gs_it->stick_pubkey_r1)
            ? STICK_ATTEST_DIRECT
            : STICK_ATTEST_ENCLAVE_BOUND;
    });

    if (r_it == rots.end()) {
        rots.emplace(get_self(), [&](auto& r) {
            r.owner          = owner;
            r.last_rekey_at  = now;
            r.rotation_count = 1U;
        });
    } else {
        rots.modify(r_it, eosio::same_payer, [&](auto& r) {
            r.last_rekey_at   = now;
            r.rotation_count += 1U;
        });
    }
}

void qrandom_paradice_contract::regvalidator(eosio::name producer, uint32_t blocks_in_epoch) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    eosio::check(eosio::is_account(producer), "validator account does not exist");

    validators_table vals(get_self(), get_self().value);
    auto it = vals.find(producer.value);
    if (it == vals.end()) {
        vals.emplace(get_self(), [&](auto& row) {
            row.producer          = producer;
            row.blocks_in_epoch   = blocks_in_epoch;
            row.unclaimed_rewards = eosio::asset(0, QRNG_SYMBOL);
        });
    } else {
        vals.modify(it, eosio::same_payer, [&](auto& row) {
            row.blocks_in_epoch = blocks_in_epoch;
        });
    }
}

void qrandom_paradice_contract::setvalkey(eosio::name producer, std::vector<uint8_t> mlkem_ek) {
    // Validator self-service ML-KEM-768 share-encryption key publication. Publishing
    // encryption keys on-chain (rather than the legacy off-chain file channel) makes
    // the QRNG committee self-describing: a permissionlessly-joining generator can
    // discover who to encrypt shares to from chain state alone. Self-service auth —
    // the validator owns the keypair; the admin cannot substitute keys, which would
    // be a share-interception vector.
    require_auth(producer);

    config_singleton cfg_tbl(get_self(), get_self().value);
    if (cfg_tbl.exists()) {
        require_bonded_guardian(cfg_tbl.get(), producer);
    }

    validators_table vals(get_self(), get_self().value);
    eosio::check(vals.find(producer.value) != vals.end(), "producer is not a registered validator");
    eosio::check(is_valid_mlkem768_ek(mlkem_ek), "mlkem_ek is not a structurally valid ML-KEM-768 encapsulation key");

    valkeys_table keys(get_self(), get_self().value);
    auto it = keys.find(producer.value);
    if (it == keys.end()) {
        keys.emplace(producer, [&](auto& row) {
            row.producer   = producer;
            row.mlkem_ek   = mlkem_ek;
            row.updated_at = now_sec();
        });
    } else {
        keys.modify(it, eosio::same_payer, [&](auto& row) {
            row.mlkem_ek   = mlkem_ek;
            row.updated_at = now_sec();
        });
    }
}

void qrandom_paradice_contract::auto_prune_consumed_pool(qrandom_config& cfg, uint32_t needed_slots) {
    if (cfg.active_pool_rows + needed_slots <= MAX_RANDPOOL_ROWS) {
        return;
    }
    const uint32_t to_free = (cfg.active_pool_rows + needed_slots) - MAX_RANDPOOL_ROWS;
    randpool_table pool(get_self(), get_self().value);
    auto by_consumed = pool.get_index<"byconsumed"_n>();
    std::vector<uint64_t> to_erase;
    to_erase.reserve(std::min<uint32_t>(to_free, 256U));

    for (auto it = by_consumed.lower_bound(1ULL);
         it != by_consumed.end() && it->consumed && to_erase.size() < to_free;
         ++it) {
        to_erase.push_back(it->pool_id);
    }

    for (uint64_t pid : to_erase) {
        auto p_it = pool.find(pid);
        if (p_it != pool.end()) {
            pool.erase(p_it);
            if (cfg.active_pool_rows > 0U) {
                cfg.active_pool_rows -= 1U;
            }
        }
    }

    // QRNG-09 Ring-Buffer TTL Eviction: when consumed rows are insufficient at 4,096 capacity,
    // evict oldest unconsumed rows past `pool_unconsumed_ttl_sec` so fresh entropy can never deadlock!
    if (cfg.active_pool_rows + needed_slots > MAX_RANDPOOL_ROWS) {
        spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
        const auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
        const uint32_t now_s = now_sec().sec_since_epoch();

        auto it = pool.begin();
        while (it != pool.end() && cfg.active_pool_rows + needed_slots > MAX_RANDPOOL_ROWS) {
            const uint64_t age_limit =
                static_cast<uint64_t>(it->submitted_at.sec_since_epoch()) +
                static_cast<uint64_t>(spxcfg.pool_unconsumed_ttl_sec);
            if (!it->consumed && static_cast<uint64_t>(now_s) < age_limit) {
                break; // Primary key `pool_id` is strictly chronological; newer rows are also within TTL
            }
            const uint64_t pid = it->pool_id;
            const bool was_unconsumed = !it->consumed;
            it = pool.erase(it);
            if (cfg.active_pool_rows > 0U) {
                cfg.active_pool_rows -= 1U;
            }
            if (was_unconsumed && cfg.unconsumed_count > 0ULL) {
                cfg.unconsumed_count -= 1ULL;
            }
            if (cfg.consume_cursor <= pid) {
                cfg.consume_cursor = pid + 1ULL;
            }
        }
    }
}

void qrandom_paradice_contract::auto_prune_old_results(qrandom_config& cfg, uint32_t max_erase) {
    if (cfg.active_result_rows <= MAX_RANDRESULTS_ROWS) {
        return;
    }
    randresults_table results(get_self(), get_self().value);
    uint32_t erased = 0U;
    auto it = results.begin();
    while (it != results.end() && cfg.active_result_rows > MAX_RANDRESULTS_ROWS && erased < max_erase) {
        it = results.erase(it);
        cfg.active_result_rows -= 1U;
        ++erased;
    }
}

void qrandom_paradice_contract::append_validated_batch_to_pool(
    qrandom_config&                  cfg,
    generators_table&                gens,
    generators_table::const_iterator g_it,
    eosio::name                      generator,
    uint64_t                         seq_num,
    const std::vector<uint16_t>&     values,
    const eosio::checksum256&        frame_digest
) {
    auto_prune_consumed_pool(cfg, static_cast<uint32_t>(values.size()));
    eosio::check(
        cfg.active_pool_rows + static_cast<uint32_t>(values.size()) <= MAX_RANDPOOL_ROWS,
        "randpool bounded RAM capacity (4096 rows) reached; consume or prunepool first"
    );

    randpool_table pool(get_self(), get_self().value);
    const eosio::time_point_sec now = now_sec();
    for (uint16_t qval : values) {
        const uint64_t pid = cfg.next_pool_id++;
        pool.emplace(get_self(), [&](auto& row) {
            row.pool_id       = pid;
            row.generator     = generator;
            row.generator_seq = seq_num;
            row.qvalue        = qval;
            row.digest        = frame_digest;
            row.submitted_at  = now;
            row.consumed      = false;
        });
        cfg.unconsumed_count += 1ULL;
        cfg.active_pool_rows += 1U;
    }

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.last_seq_num       = seq_num;
        row.accepted_in_epoch += static_cast<uint64_t>(values.size());
        row.lifetime_accepted += static_cast<uint64_t>(values.size());
    });
}

void qrandom_paradice_contract::setrandom(
    eosio::name           generator,
    uint64_t              seq_num,
    std::vector<uint16_t> values,
    eosio::checksum256    frame_digest,
    eosio::signature      hw_sig_r1
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before submitting quantum values");
    eosio::check(
        !values.empty() && values.size() <= MAX_SUBMIT_BATCH_VALUES,
        "values batch must be in 1..256"
    );

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    eosio::check(!g_it->quarantined, "quarantined generator cannot submit quantum values");
    eosio::check(seq_num > g_it->last_seq_num, "generator seq_num must be strictly monotonic");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(
        gs_it == sticks.end() || gs_it->stick_attest_mode == STICK_ATTEST_DIRECT,
        "enclave-bound generator must use submitbatch2 with live 0x51 QCicada stick co-signature"
    );

    const eosio::checksum256 msg_digest = compute_batch_hw_digest_v2(
        cfg.chain_id, get_self(), generator, g_it->chip_id, seq_num, values, frame_digest
    );
    verify_p256_hw_signature(msg_digest, hw_sig_r1, g_it->device_pubkey);

    append_validated_batch_to_pool(cfg, gens, g_it, generator, seq_num, values, frame_digest);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::submitbatch(
    eosio::name           generator,
    uint64_t              seq_num,
    std::vector<uint16_t> values,
    eosio::checksum256    frame_digest,
    eosio::signature      hw_sig_r1
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before submitting quantum values");
    eosio::check(
        !values.empty() && values.size() <= MAX_SUBMIT_BATCH_VALUES,
        "values batch must be in 1..256"
    );

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    eosio::check(!g_it->quarantined, "quarantined generator cannot submit quantum values");
    eosio::check(seq_num > g_it->last_seq_num, "generator seq_num must be strictly monotonic");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(
        gs_it == sticks.end() || gs_it->stick_attest_mode == STICK_ATTEST_DIRECT,
        "enclave-bound generator must use submitbatch2 with live 0x51 QCicada stick co-signature"
    );

    const eosio::checksum256 msg_digest = compute_batch_hw_digest_v2(
        cfg.chain_id, get_self(), generator, g_it->chip_id, seq_num, values, frame_digest
    );
    verify_p256_hw_signature(msg_digest, hw_sig_r1, g_it->device_pubkey);

    append_validated_batch_to_pool(cfg, gens, g_it, generator, seq_num, values, frame_digest);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::submitbatch2(
    eosio::name           generator,
    uint64_t              seq_num,
    std::vector<uint16_t> values,
    std::vector<uint8_t>  qc51_frame_32b,
    eosio::signature      qc51_stick_sig_r1,
    eosio::signature      hw_sig_r1
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before submitting quantum values");
    eosio::check(
        !values.empty() && values.size() <= MAX_SUBMIT_BATCH_VALUES,
        "values batch must be in 1..256"
    );

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    eosio::check(!g_it->quarantined, "quarantined generator cannot submit quantum values");
    check_stick_not_revoked(g_it->device_serial);
    eosio::check(seq_num > g_it->last_seq_num, "generator seq_num must be strictly monotonic");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(gs_it != sticks.end(), "generator missing physical stick binding in gensticks");

    // 1. Verify fresh non-replayed live 0x51 frame signed by physical QCicada stick (`HW-01`)
    const eosio::checksum256 frame_digest = verify_qc51_frame_only(
        gs_it->stick_pubkey_r1, qc51_frame_32b, qc51_stick_sig_r1
    );

    // 2. Verify enclave/device batch signature bound to chain_id, contract_self, generator, chip_id, and frame_digest (`HW-03`)
    const eosio::checksum256 msg_digest = compute_batch_hw_digest_v2(
        cfg.chain_id, get_self(), generator, g_it->chip_id, seq_num, values, frame_digest
    );
    verify_p256_hw_signature(msg_digest, hw_sig_r1, g_it->device_pubkey);

    append_validated_batch_to_pool(cfg, gens, g_it, generator, seq_num, values, frame_digest);
    record_qc51_frame(generator, generator, g_it->device_serial, frame_digest);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::submitbatch3(
    eosio::name          generator,
    uint64_t             seq_num,
    std::vector<uint8_t> qc51_frame_96b,
    eosio::signature     enclave_sig_r1
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before submitbatch3");
    eosio::check(qc51_frame_96b.size() == V4_SEED_QC51_BYTES, "qc51_frame_96b must be exact 96 bytes (32B frame || 64B R1 sig)");

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    eosio::check(!g_it->quarantined, "quarantined generator cannot submit quantum values");
    check_stick_not_revoked(g_it->device_serial);
    eosio::check(seq_num > g_it->last_seq_num, "generator seq_num must be strictly monotonic");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(gs_it != sticks.end(), "generator missing physical stick binding in gensticks");

    const std::vector<uint8_t> frame_32b(qc51_frame_96b.begin(), qc51_frame_96b.begin() + 32U);
    eosio::check(
        count_distinct_bytes_32b(frame_32b.data()) >= 8U,
        "degenerate qc51 frame rejected"
    );
    const eosio::checksum256 frame_digest = eosio::sha256(
        reinterpret_cast<const char*>(frame_32b.data()), 32U
    );
    {
        usedqc51_table used_qc51(get_self(), get_self().value);
        auto by_dig = used_qc51.get_index<"bydigest"_n>();
        eosio::check(by_dig.find(frame_digest) == by_dig.end(), "replayed qc51 frame rejected in submitbatch3");
    }
    eosio::check(
        p256_ecdsa::verify_ecdsa_raw64_low_s(gs_it->stick_pubkey_r1, frame_digest, qc51_frame_96b.data() + 32U),
        "invalid QCicada 0x51 P-256 signature in submitbatch3"
    );

    // Enclave/device signature bound to ("SP8DE_BATCH_V3:" || chain_id || owner_le64 || seq_num_le64 || frame_digest_32b)
    uint8_t enc_pre[15U + 32U + 8U + 8U + 32U] = {0U};
    static constexpr char ENC_TAG[] = "SP8DE_BATCH_V3:";
    std::memcpy(enc_pre, ENC_TAG, 15U);
    const auto cid_arr = cfg.chain_id.extract_as_byte_array();
    std::memcpy(enc_pre + 15U, cid_arr.data(), 32U);
    write_le64_local(enc_pre + 47U, generator.value);
    write_le64_local(enc_pre + 55U, seq_num);
    const auto fd_arr = frame_digest.extract_as_byte_array();
    std::memcpy(enc_pre + 63U, fd_arr.data(), 32U);
    const eosio::checksum256 enc_digest = eosio::sha256(reinterpret_cast<const char*>(enc_pre), sizeof(enc_pre));
    verify_p256_hw_signature(enc_digest, enclave_sig_r1, g_it->device_pubkey);

    record_qc51_frame(generator, generator, g_it->device_serial, frame_digest);

    // Tier-B Probation handling: burn frame, increment clean frames, check auto-release, skip randpool insertion
    genmeta_table gmeta(get_self(), get_self().value);
    auto gm_it = gmeta.find(generator.value);
    const eosio::name op_group = (gm_it != gmeta.end() && gm_it->operator_group_id != eosio::name{})
        ? gm_it->operator_group_id
        : generator;

    if (gm_it != gmeta.end() && gm_it->tier == 1U) {
        const eosio::time_point_sec now = now_sec();
        gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
            row.probation_clean_frames += 16U;
            if (now.sec_since_epoch() >= row.probation_since.sec_since_epoch() + PROBATION_MIN_DURATION_SEC &&
                row.probation_clean_frames >= PROBATION_MIN_CLEAN_FRAMES &&
                row.probation_ticket_cycles >= PROBATION_MIN_TICKET_CYCLES) {
                row.tier = 0U;
                row.recent_miss_count = 0U;
                row.probation_clean_frames = 0U;
                row.probation_ticket_cycles = 0U;
            }
        });
        gens.modify(g_it, eosio::same_payer, [&](auto& row) {
            row.last_seq_num = seq_num;
        });
        cfg_tbl.set(cfg, get_self());
        return;
    }

    // Enforce 25% per-generator / 40% per-operator_group_id pool occupancy caps when diversified fleet active
    if (cfg.unconsumed_count >= 64ULL) {
        uint32_t active_gens = 0U;
        std::vector<eosio::name> active_groups;
        for (const auto& g : gens) {
            if (!g.quarantined) {
                ++active_gens;
                auto m_it = gmeta.find(g.owner.value);
                const eosio::name grp = (m_it != gmeta.end() && m_it->operator_group_id != eosio::name{}) ? m_it->operator_group_id : g.owner;
                bool seen = false;
                for (const auto& ag : active_groups) {
                    if (ag == grp) { seen = true; break; }
                }
                if (!seen) active_groups.push_back(grp);
            }
        }
        randpool_table pool(get_self(), get_self().value);
        auto by_cons = pool.get_index<"byconsumed"_n>();
        uint32_t gen_unconsumed = 0U;
        uint32_t grp_unconsumed = 0U;
        for (auto it = by_cons.lower_bound(0ULL); it != by_cons.end() && !it->consumed; ++it) {
            if (it->generator == generator) ++gen_unconsumed;
            auto m_it = gmeta.find(it->generator.value);
            const eosio::name rgrp = (m_it != gmeta.end() && m_it->operator_group_id != eosio::name{}) ? m_it->operator_group_id : it->generator;
            if (rgrp == op_group) ++grp_unconsumed;
        }
        if (active_gens >= 4U) {
            eosio::check(
                static_cast<uint64_t>(gen_unconsumed + 16U) * 10000ULL <= (cfg.unconsumed_count + 16ULL) * TICKET_POOL_MAX_PER_GEN_BPS,
                "POOL_OPERATOR_CAP_REACHED: generator exceeds 25% unconsumed randpool cap"
            );
        }
        if (active_groups.size() >= 3U) {
            eosio::check(
                static_cast<uint64_t>(grp_unconsumed + 16U) * 10000ULL <= (cfg.unconsumed_count + 16ULL) * TICKET_POOL_MAX_PER_GROUP_BPS,
                "POOL_OPERATOR_CAP_REACHED: operator_group_id exceeds 40% unconsumed randpool cap"
            );
        }
    }

    // Derive 16 uint16_t randpool words deterministically on-chain via domain-separated SHA-256
    uint8_t rp_pre[17U + 32U + 8U + 8U + 32U] = {0U};
    static constexpr char RP_TAG[] = "SP8DE_RANDPOOL_V3:"; // 18 bytes? wait 18 chars
    static_assert(sizeof(RP_TAG) == 19U, "RP_TAG len");
    std::vector<uint8_t> rp_buf(18U + 32U + 8U + 8U + 32U, 0U);
    std::memcpy(rp_buf.data(), RP_TAG, 18U);
    std::memcpy(rp_buf.data() + 18U, cid_arr.data(), 32U);
    write_le64_local(rp_buf.data() + 50U, generator.value);
    write_le64_local(rp_buf.data() + 58U, seq_num);
    std::memcpy(rp_buf.data() + 66U, frame_32b.data(), 32U);
    const auto d_arr = eosio::sha256(reinterpret_cast<const char*>(rp_buf.data()), static_cast<uint32_t>(rp_buf.size())).extract_as_byte_array();
    std::vector<uint16_t> derived_vals(16U, 0U);
    for (size_t w = 0U; w < 16U; ++w) {
        derived_vals[w] = static_cast<uint16_t>(d_arr[2U * w]) |
                          static_cast<uint16_t>(static_cast<uint16_t>(d_arr[2U * w + 1U]) << 8U);
    }

    append_validated_batch_to_pool(cfg, gens, g_it, generator, seq_num, derived_vals, frame_digest);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::revokestick(
    eosio::name caller,
    uint32_t    device_serial,
    std::string reason
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        caller == cfg.admin_account || caller == cfg.verifier_account || caller == get_self(),
        "revokestick requires admin or verifier authority"
    );
    eosio::check(device_serial > 0U, "device_serial must be positive");
    eosio::check(!reason.empty() && reason.size() <= 128U, "reason must be 1..128 bytes");

    revokedstick_table rev(get_self(), get_self().value);
    eosio::check(rev.find(static_cast<uint64_t>(device_serial)) == rev.end(), "device_serial already revoked");

    eosio::public_key stick_pk{};
    generators_table gens(get_self(), get_self().value);
    auto by_ser = gens.get_index<"byserial"_n>();
    auto gs_it  = by_ser.find(static_cast<uint64_t>(device_serial));
    if (gs_it != by_ser.end()) {
        auto g_it = gens.find(gs_it->owner.value);
        if (g_it != gens.end()) {
            gensticks_table sticks(get_self(), get_self().value);
            auto st_it = sticks.find(g_it->owner.value);
            if (st_it != sticks.end()) stick_pk = st_it->stick_pubkey_r1;
            gens.modify(g_it, eosio::same_payer, [&](auto& row) {
                row.quarantined       = true;
                row.quality_eff_bps   = 0U;
                row.accepted_in_epoch = 0ULL;
            });
        }
    }

    rev.emplace(get_self(), [&](auto& row) {
        row.device_serial = static_cast<uint64_t>(device_serial);
        row.stick_pubkey  = stick_pk;
        row.revoked_by    = caller;
        row.reason        = reason;
        row.revoked_at    = now_sec();
    });
}

void qrandom_paradice_contract::setopgroup(
    eosio::name caller,
    eosio::name generator,
    eosio::name operator_group_id
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        caller == cfg.admin_account || caller == cfg.verifier_account || caller == get_self(),
        "setopgroup requires admin or verifier authority"
    );
    eosio::check(operator_group_id != eosio::name{}, "operator_group_id must be non-empty");
    generators_table gens(get_self(), get_self().value);
    eosio::check(gens.find(generator.value) != gens.end(), "generator not found");

    genmeta_table gmeta(get_self(), get_self().value);
    auto gm_it = gmeta.find(generator.value);
    if (gm_it == gmeta.end()) {
        gmeta.emplace(get_self(), [&](auto& row) {
            row.owner             = generator;
            row.operator_group_id = operator_group_id;
        });
    } else {
        gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
            row.operator_group_id = operator_group_id;
        });
    }
}

void qrandom_paradice_contract::migratesym(eosio::name caller) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(
        caller == cfg.admin_account || caller == get_self(),
        "migratesym requires admin_account or contract authority"
    );

    if (cfg.random_price.symbol == QRNG_SYMBOL) {
        cfg.random_price = eosio::asset(cfg.random_price.amount, QRC_SYMBOL);
    }
    cfg_tbl.set(cfg, get_self());

    pricecfg_singleton pcfg_tbl(get_self(), get_self().value);
    if (pcfg_tbl.exists()) {
        auto pcfg = pcfg_tbl.get();
        if (pcfg.base_schedule_price.symbol == QRNG_SYMBOL) {
            pcfg.base_schedule_price = eosio::asset(pcfg.base_schedule_price.amount, QRC_SYMBOL);
            pcfg_tbl.set(pcfg, get_self());
        }
    }

    spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
    if (spxcfg_tbl.exists()) {
        auto spxcfg = spxcfg_tbl.get();
        if (spxcfg.spx_credit_price.symbol == SPX_SYMBOL) {
            spxcfg.spx_credit_price = eosio::asset(spxcfg.spx_credit_price.amount, SPAX_SYMBOL);
            spxcfg_tbl.set(spxcfg, get_self());
        }
    }

    generators_table gens(get_self(), get_self().value);
    genmeta_table gmeta(get_self(), get_self().value);
    for (auto g_it = gens.begin(); g_it != gens.end(); ++g_it) {
        if (g_it->unclaimed_rewards.symbol == QRNG_SYMBOL) {
            gens.modify(g_it, eosio::same_payer, [&](auto& row) {
                row.unclaimed_rewards = eosio::asset(row.unclaimed_rewards.amount, QRC_SYMBOL);
            });
        } else if (g_it->unclaimed_rewards.symbol == SPX_SYMBOL) {
            gens.modify(g_it, eosio::same_payer, [&](auto& row) {
                row.unclaimed_rewards = eosio::asset(row.unclaimed_rewards.amount, SPAX_SYMBOL);
            });
        }
        // Backfill live gensticks/generators into 3 operator_group_ids: epacegen1111, epacegen2222, spade.fleet
        const eosio::name grp = (g_it->owner == "epacegen1111"_n || g_it->owner == "epacegen2222"_n)
            ? g_it->owner
            : "spade.fleet"_n;
        auto gm_it = gmeta.find(g_it->owner.value);
        if (gm_it == gmeta.end()) {
            gmeta.emplace(get_self(), [&](auto& row) {
                row.owner             = g_it->owner;
                row.operator_group_id = grp;
            });
        } else if (gm_it->operator_group_id == eosio::name{} || gm_it->operator_group_id == g_it->owner) {
            gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
                row.operator_group_id = grp;
            });
        }
    }

    // Ensure any standalone gensticks without generators rows also get backfilled into genmeta
    gensticks_table sticks(get_self(), get_self().value);
    for (const auto& s : sticks) {
        const eosio::name grp = (s.owner == "epacegen1111"_n || s.owner == "epacegen2222"_n)
            ? s.owner
            : "spade.fleet"_n;
        if (gmeta.find(s.owner.value) == gmeta.end()) {
            gmeta.emplace(get_self(), [&](auto& row) {
                row.owner             = s.owner;
                row.operator_group_id = grp;
            });
        }
    }

    validators_table vals(get_self(), get_self().value);
    bpstakers_table bpst(get_self(), get_self().value);
    for (auto v_it = vals.begin(); v_it != vals.end(); ++v_it) {
        if (v_it->unclaimed_rewards.symbol == QRNG_SYMBOL) {
            vals.modify(v_it, eosio::same_payer, [&](auto& row) {
                row.unclaimed_rewards = eosio::asset(row.unclaimed_rewards.amount, QRC_SYMBOL);
            });
        } else if (v_it->unclaimed_rewards.symbol == SPX_SYMBOL) {
            vals.modify(v_it, eosio::same_payer, [&](auto& row) {
                row.unclaimed_rewards = eosio::asset(row.unclaimed_rewards.amount, SPAX_SYMBOL);
            });
        }
        if (bpst.find(v_it->producer.value) == bpst.end()) {
            bpst.emplace(get_self(), [&](auto& row) {
                row.bp_account     = v_it->producer;
                row.commission_bps = DEFAULT_BP_COMMISSION_BPS;
                row.blocks_in_epoch = v_it->blocks_in_epoch;
            });
        }
    }

    // Initialize 3 La Fortuna Jackpot tiers (Hourly 30% / Daily 45% / Weekly 25%)
    jackpots_table jps(get_self(), get_self().value);
    const eosio::time_point_sec now = now_sec();
    const struct { uint8_t id; uint32_t cad; uint16_t bps; } tiers[3] = {
        {0U, 3600U,   3000U},
        {1U, 86400U,  4500U},
        {2U, 604800U, 2500U}
    };
    for (const auto& t : tiers) {
        if (jps.find(static_cast<uint64_t>(t.id)) == jps.end()) {
            jps.emplace(get_self(), [&](auto& row) {
                row.tier_id       = t.id;
                row.cadence_sec   = t.cad;
                row.share_bps     = t.bps;
                row.last_drawn_at = now;
            });
        }
    }

    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
    cfg2.migrated_to_spax      = true;
    cfg2.migrated_to_qrc       = true;
    cfg2.active_core_symbol    = SPAX_SYMBOL;
    cfg2.active_utility_symbol = QRC_SYMBOL;
    if (cfg2.bootstrap_reserve_cap <= 0LL) {
        cfg2.bootstrap_reserve_cap = DEFAULT_QRC_BOOTSTRAP_RESERVE_CAP;
    }
    cfg2.ramfee_bp_symbol = SPAX_SYMBOL;
    cfg2_tbl.set(cfg2, get_self());

    // Reconcile any pre-migration AMM seed recorded in credledger[admin_account] via legacy amm_in
    ammstate_singleton amm_tbl(get_self(), get_self().value);
    const auto amm = amm_tbl.get_or_default(amm_state_row{});
    ammrec_singleton rec_tbl(get_self(), get_self().value);
    auto rec = rec_tbl.get_or_default(amm_reconcile_row{});
    if (amm.initialized && !rec.reconciled && cfg.admin_account != eosio::name{}) {
        credledger_table cled(get_self(), get_self().value);
        auto cl_it = cled.find(cfg.admin_account.value);
        if (cl_it != cled.end() &&
            cl_it->available_qrng_escrow_units > 0LL &&
            cl_it->available_spx_escrow_units > 0LL) {
            const int64_t q_sub = std::min(cl_it->available_qrng_escrow_units, amm.qrc_reserve);
            const int64_t s_sub = std::min(cl_it->available_spx_escrow_units, amm.spax_reserve);
            cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
                row.available_qrng_escrow_units -= q_sub;
                row.available_spx_escrow_units  -= s_sub;
            });
            rec.reconciled    = true;
            rec.reconciled_at = now;
            rec_tbl.set(rec, get_self());
        }
    }
}

void qrandom_paradice_contract::prunepool(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();

    randpool_table pool(get_self(), get_self().value);
    auto by_consumed = pool.get_index<"byconsumed"_n>();
    std::vector<uint64_t> to_erase;
    to_erase.reserve(std::min<uint32_t>(max_rows, 64U));
    for (auto it = by_consumed.lower_bound(1ULL);
         it != by_consumed.end() && it->consumed && to_erase.size() < max_rows;
         ++it) {
        to_erase.push_back(it->pool_id);
    }

    uint32_t pruned = 0U;
    for (uint64_t pid : to_erase) {
        auto p_it = pool.find(pid);
        if (p_it != pool.end()) {
            pool.erase(p_it);
            if (cfg.active_pool_rows > 0U) {
                cfg.active_pool_rows -= 1U;
            }
            ++pruned;
        }
    }

    // Also allow evicting oldest unconsumed rows strictly past `pool_unconsumed_ttl_sec`
    if (pruned < max_rows) {
        spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
        const auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
        const uint32_t now_s = now_sec().sec_since_epoch();
        auto it = pool.begin();
        while (it != pool.end() && pruned < max_rows) {
            const uint64_t age_limit =
                static_cast<uint64_t>(it->submitted_at.sec_since_epoch()) +
                static_cast<uint64_t>(spxcfg.pool_unconsumed_ttl_sec);
            if (!it->consumed && static_cast<uint64_t>(now_s) < age_limit) {
                break;
            }
            const uint64_t pid = it->pool_id;
            const bool was_unconsumed = !it->consumed;
            it = pool.erase(it);
            if (cfg.active_pool_rows > 0U) {
                cfg.active_pool_rows -= 1U;
            }
            if (was_unconsumed && cfg.unconsumed_count > 0ULL) {
                cfg.unconsumed_count -= 1ULL;
            }
            if (cfg.consume_cursor <= pid) {
                cfg.consume_cursor = pid + 1ULL;
            }
            ++pruned;
        }
    }

    eosio::check(pruned > 0U, "no consumed or TTL-expired randpool rows eligible for pruning");
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::pruneresults(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();

    randresults_table results(get_self(), get_self().value);
    uint32_t pruned = 0U;
    auto it = results.begin();
    while (it != results.end() && pruned < max_rows) {
        it = results.erase(it);
        if (cfg.active_result_rows > 0U) {
            cfg.active_result_rows -= 1U;
        }
        ++pruned;
    }
    eosio::check(pruned > 0U, "no randresults rows to prune");
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::prunetickets(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    const uint64_t now_s = static_cast<uint64_t>(now_sec().sec_since_epoch());
    entropytickets_table tickets(get_self(), get_self().value);
    auto by_st = tickets.get_index<"bystatus"_n>();
    std::vector<uint64_t> to_erase;
    to_erase.reserve(std::min<uint32_t>(max_rows, 64U));

    const std::array<uint8_t, 8> target_statuses = {
        static_cast<uint8_t>(ticket_status_enum::EXPIRED),
        static_cast<uint8_t>(ticket_status_enum::SLASHED_NONREVEAL),
        static_cast<uint8_t>(ticket_status_enum::REVEALED),
        static_cast<uint8_t>(ticket_status_enum::PROBATION_VERIFIED),
        static_cast<uint8_t>(ticket_status_enum::RECOVERED_VERIFIED),
        static_cast<uint8_t>(ticket_status_enum::FAULT_UNVERIFIED),
        static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY),
        static_cast<uint8_t>(ticket_status_enum::AVAILABLE)
    };
    ticketmeta_table tmeta(get_self(), get_self().value);
    for (uint8_t target_st : target_statuses) {
        if (to_erase.size() >= max_rows) break;
        for (auto it = by_st.lower_bound(static_cast<uint64_t>(target_st));
             it != by_st.end() && it->status == target_st && to_erase.size() < max_rows;
             ++it) {
            const uint64_t comm_s = static_cast<uint64_t>(it->committed_at.sec_since_epoch());
            const uint64_t dead_s = static_cast<uint64_t>(it->reveal_deadline.sec_since_epoch());
            bool eligible = false;

            if (target_st == static_cast<uint8_t>(ticket_status_enum::EXPIRED) ||
                target_st == static_cast<uint8_t>(ticket_status_enum::PROBATION_VERIFIED) ||
                target_st == static_cast<uint8_t>(ticket_status_enum::FAULT_UNVERIFIED)) {
                eligible = (it->context_id == 0ULL) ||
                           (now_s >= dead_s + static_cast<uint64_t>(BEACON_RETENTION_SEC));
            } else if (target_st == static_cast<uint8_t>(ticket_status_enum::SLASHED_NONREVEAL) ||
                       target_st == static_cast<uint8_t>(ticket_status_enum::REVEALED) ||
                       target_st == static_cast<uint8_t>(ticket_status_enum::RECOVERED_VERIFIED)) {
                if (it->beacon_consumed) {
                    eligible = (now_s >= comm_s + static_cast<uint64_t>(TICKET_AVAILABLE_TTL_SEC));
                } else {
                    eligible = (now_s >= dead_s + static_cast<uint64_t>(BEACON_RETENTION_SEC));
                }
            } else if (target_st == static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY)) {
                auto tm_it = tmeta.find(it->ticket_id);
                const uint32_t pending_ttl = (tm_it != tmeta.end() && tm_it->ticket_format_ver == 4U)
                    ? V4_TICKET_PENDING_TTL_SEC
                    : TICKET_PENDING_TTL_SEC;
                eligible = (now_s > comm_s + static_cast<uint64_t>(pending_ttl));
            } else if (target_st == static_cast<uint8_t>(ticket_status_enum::AVAILABLE)) {
                eligible = (it->context_id == 0ULL) && (now_s > dead_s);
            }

            if (eligible) {
                to_erase.push_back(it->ticket_id);
            }
        }
    }
    eosio::check(!to_erase.empty(), "no terminal or expired tickets eligible for pruning");
    promotkts_table ptks(get_self(), get_self().value);
    tktcommittee_table tcomm(get_self(), get_self().value);
    for (uint64_t tid : to_erase) {
        auto t_it = tickets.find(tid);
        if (t_it != tickets.end()) {
            tickets.erase(t_it);
        }
        auto tm_it = tmeta.find(tid);
        if (tm_it != tmeta.end()) {
            tmeta.erase(tm_it);
        }
        auto pt_it = ptks.find(tid);
        if (pt_it != ptks.end()) {
            ptks.erase(pt_it);
        }
        auto tc_it = tcomm.find(tid);
        if (tc_it != tcomm.end()) {
            tcomm.erase(tc_it);
        }
    }
}

void qrandom_paradice_contract::prunebeacons(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    const uint32_t now_s = now_sec().sec_since_epoch();
    beacons_table beacons(get_self(), get_self().value);
    beaconmeta_table bmeta(get_self(), get_self().value);
    uint32_t pruned = 0U;
    auto it = beacons.begin();
    while (it != beacons.end() && pruned < max_rows) {
        if (now_s >= it->drawn_at.sec_since_epoch() + BEACON_RETENTION_SEC) {
            auto bm_it = bmeta.find(it->beacon_id);
            if (bm_it != bmeta.end()) {
                bmeta.erase(bm_it);
            }
            it = beacons.erase(it);
            ++pruned;
        } else {
            break;
        }
    }

    // Also prune stale caller-scoped pending beacons past retention window
    pendbeacons_table pendbeacons(get_self(), caller.value);
    auto pb_it = pendbeacons.begin();
    while (pb_it != pendbeacons.end() && pruned < max_rows) {
        if (pb_it->drawn || now_s >= pb_it->assigned_at.sec_since_epoch() + TICKET_AVAILABLE_TTL_SEC + BEACON_RETENTION_SEC) {
            pb_it = pendbeacons.erase(pb_it);
            ++pruned;
        } else {
            ++pb_it;
        }
    }

    eosio::check(pruned > 0U, "no expired beacons eligible for pruning");
}


void qrandom_paradice_contract::pruneqc51(uint32_t max_rows) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    const bool is_priv =
        has_auth(get_self()) || has_auth(cfg.admin_account) || has_auth(cfg.verifier_account);
    const uint32_t max_allowed = is_priv ? 256U : 64U;
    eosio::check(max_rows >= 1U && max_rows <= max_allowed, "max_rows out of bounds for pruneqc51");

    const uint64_t now_s = static_cast<uint64_t>(now_sec().sec_since_epoch());
    usedqc51_table used_qc51(get_self(), get_self().value);
    uint32_t pruned  = 0U;
    uint32_t scanned = 0U;
    for (auto it = used_qc51.begin();
         it != used_qc51.end() && pruned < max_rows && scanned < 512U;
         ++scanned) {
        const uint64_t recorded_s = static_cast<uint64_t>(it->used_at.sec_since_epoch());
        if (recorded_s > 0ULL && now_s >= recorded_s + static_cast<uint64_t>(USED_QC51_TTL_SEC)) {
            it = used_qc51.erase(it);
            ++pruned;
        } else if (recorded_s == 0ULL) {
            ++it;
        } else {
            break;
        }
    }
    eosio::check(pruned > 0U, "no expired usedqc51 rows older than 30d TTL eligible for pruning");
    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
    cfg2.last_qc51_pruned_at = now_sec();
    cfg2_tbl.set(cfg2, get_self());
}
void qrandom_paradice_contract::issuecred(
    eosio::name to,
    uint64_t    credits_amount,
    uint32_t    ttl_sec,
    std::string memo
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    const bool is_admin  = has_auth(cfg.admin_account);
    const bool is_faucet = (cfg.faucet_account != eosio::name{} && has_auth(cfg.faucet_account));
    eosio::check(is_admin || is_faucet, "issuecred requires admin_account or faucet_account authority");

    eosio::check(eosio::is_account(to), "recipient account does not exist");
    eosio::check(credits_amount > 0ULL && credits_amount <= 1000000000ULL, "invalid credits_amount");
    eosio::check(memo.size() <= 256U, "memo exceeds 256 bytes");

    credits_table creds(get_self(), get_self().value);
    auto c_it = creds.find(to.value);
    eosio::check(c_it == creds.end() || !c_it->frozen, "credit account is frozen");

    spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
    auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
    const uint32_t today = current_utc_day_index();
    if (today > spxcfg.faucet_utc_day) {
        spxcfg.faucet_utc_day          = today;
        spxcfg.faucet_issued_utc_today = 0ULL;
    }

    if (!is_admin) {
        eosio::check(
            ttl_sec > 0U && ttl_sec <= MAX_FAUCET_PROMO_TTL_SEC,
            "faucet promotional credits require finite ttl_sec in 1..604800"
        );
        eosio::check(
            credits_amount <= spxcfg.daily_faucet_credit_cap &&
                spxcfg.faucet_issued_utc_today <= spxcfg.daily_faucet_credit_cap - credits_amount,
            "daily faucet promotional credit cap exceeded"
        );
        spxcfg.faucet_issued_utc_today += credits_amount;
    } else {
        eosio::check(
            ttl_sec > 0U && ttl_sec <= MAX_PROMO_TTL_SEC,
            "promotional credits require finite ttl_sec in 1..2592000"
        );
    }
    spxcfg_tbl.set(spxcfg, get_self());

    const eosio::time_point_sec now = now_sec();
    const eosio::time_point_sec exp(now.sec_since_epoch() + ttl_sec);

    // QRNG-05: Record strictly in `promocreds` â€” NEVER touch paid `credits`!
    promocreds_table pcreds(get_self(), get_self().value);
    auto p_it = pcreds.find(to.value);
    if (p_it == pcreds.end()) {
        pcreds.emplace(get_self(), [&](auto& row) {
            row.owner                   = to;
            row.promo_balance_credits   = credits_amount;
            row.lifetime_promo_issued   = credits_amount;
            row.lifetime_promo_redeemed = 0ULL;
            row.lifetime_promo_expired  = 0ULL;
            row.expires_at              = exp;
        });
    } else {
        const bool was_expired =
            (p_it->expires_at.sec_since_epoch() > 0U) &&
            (now.sec_since_epoch() >= p_it->expires_at.sec_since_epoch());
        const uint64_t base_bal = was_expired ? 0ULL : p_it->promo_balance_credits;
        const uint64_t newly_exp = was_expired ? p_it->promo_balance_credits : 0ULL;
        eosio::check(base_bal <= UINT64_MAX - credits_amount, "promocreds balance overflow");
        pcreds.modify(p_it, eosio::same_payer, [&](auto& row) {
            row.lifetime_promo_expired += newly_exp;
            row.promo_balance_credits   = base_bal + credits_amount;
            row.lifetime_promo_issued  += credits_amount;
            row.expires_at              = exp;
        });
    }
}

void qrandom_paradice_contract::mint_paid_utility_credits(
    eosio::name beneficiary,
    uint64_t    credits_amount,
    int64_t     qrng_units,
    int64_t     spx_units
) {
    eosio::check(eosio::is_account(beneficiary), "beneficiary account does not exist");
    eosio::check(credits_amount > 0ULL && credits_amount <= 1000000000ULL, "invalid credits_amount");
    eosio::check(qrng_units >= 0LL && spx_units >= 0LL && (qrng_units > 0LL || spx_units > 0LL), "paid backing required");

    credits_table creds(get_self(), get_self().value);
    auto it = creds.find(beneficiary.value);
    if (it == creds.end()) {
        creds.emplace(get_self(), [&](auto& row) {
            row.owner             = beneficiary;
            row.balance_credits   = credits_amount;
            row.lifetime_issued   = credits_amount;
            row.lifetime_redeemed = 0ULL;
            row.lifetime_expired  = 0ULL;
            row.expires_at        = eosio::time_point_sec(0U);
            row.frozen            = false;
        });
    } else {
        eosio::check(!it->frozen, "credit account is frozen");
        eosio::check(
            it->balance_credits <= UINT64_MAX - credits_amount,
            "credits balance overflow"
        );
        creds.modify(it, eosio::same_payer, [&](auto& row) {
            row.balance_credits += credits_amount;
            row.lifetime_issued += credits_amount;
            row.expires_at       = eosio::time_point_sec(0U);
        });
    }

    credledger_table cled(get_self(), get_self().value);
    auto cl_it = cled.find(beneficiary.value);
    if (cl_it == cled.end()) {
        cled.emplace(get_self(), [&](auto& row) {
            row.owner             = beneficiary;
            row.backed_qrng_units = qrng_units;
            row.backed_spx_units  = spx_units;
            row.purchased_credits = credits_amount;
        });
    } else {
        eosio::check(
            cl_it->backed_qrng_units <= eosio::asset::max_amount - qrng_units &&
                cl_it->backed_spx_units <= eosio::asset::max_amount - spx_units &&
                cl_it->purchased_credits <= UINT64_MAX - credits_amount,
            "credledger backing overflow"
        );
        cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
            row.backed_qrng_units += qrng_units;
            row.backed_spx_units  += spx_units;
            row.purchased_credits += credits_amount;
        });
    }
}

void qrandom_paradice_contract::buycred(
    eosio::name caller,
    eosio::name beneficiary,
    uint64_t    credits_amount
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(
        caller == beneficiary || caller == cfg.paradice_contract || caller == cfg.admin_account,
        "buycred requires beneficiary, paradice_contract, or admin_account authority"
    );
    eosio::check(eosio::is_account(beneficiary), "beneficiary account does not exist");
    require_consumer_spax_stake(cfg, beneficiary);
    eosio::check(credits_amount > 0ULL && credits_amount <= 1000000000ULL, "invalid credits_amount");
    const int64_t price_units = resolve_price_units(cfg);
    cfg_tbl.set(cfg, get_self());
    eosio::check(price_units > 0LL, "random_price must be positive");

    spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
    const auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
    eosio::check(spxcfg.spx_credit_price.amount > 0LL, "spx_credit_price must be positive");

    const __uint128_t qrng_cost_128 =
        static_cast<__uint128_t>(credits_amount) *
        static_cast<__uint128_t>(price_units);
    const __uint128_t spx_cost_128 =
        static_cast<__uint128_t>(credits_amount) *
        static_cast<__uint128_t>(spxcfg.spx_credit_price.amount);
    eosio::check(
        qrng_cost_128 <= static_cast<__uint128_t>(eosio::asset::max_amount) &&
            spx_cost_128 <= static_cast<__uint128_t>(eosio::asset::max_amount),
        "buycred cost overflow"
    );
    const int64_t qrng_cost_units = static_cast<int64_t>(qrng_cost_128);
    const int64_t spx_cost_units  = static_cast<int64_t>(spx_cost_128);

    credledger_table cled(get_self(), get_self().value);
    auto cl_it = cled.find(beneficiary.value);
    eosio::check(cl_it != cled.end(), "no pre-deposited cred_escrow balance for beneficiary");

    qrandcfg2_singleton cfg2_buy_tbl(get_self(), get_self().value);
    const auto cfg2_buy = cfg2_buy_tbl.get_or_default(qrand_cfg2_row{});

    int64_t qrng_debit = 0LL;
    int64_t spx_debit  = 0LL;
    if (cl_it->available_qrng_escrow_units >= qrng_cost_units) {
        qrng_debit = qrng_cost_units;
    } else if (!cfg2_buy.migrated_to_qrc && cl_it->available_spx_escrow_units >= spx_cost_units) {
        spx_debit = spx_cost_units;
    } else {
        eosio::check(
            false,
            cfg2_buy.migrated_to_qrc
                ? "insufficient QRC cred_escrow balance (direct SPAX burn-on-use buycred disabled post-QRC migration; use refillqrc via eosio.rex)"
                : "insufficient cred_escrow balance for requested prepaid non-transferable utility credits"
        );
    }

    cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
        row.available_qrng_escrow_units -= qrng_debit;
        row.available_spx_escrow_units  -= spx_debit;
    });

    mint_paid_utility_credits(beneficiary, credits_amount, qrng_debit, spx_debit);
}

void qrandom_paradice_contract::consumecred(
    eosio::name caller,
    eosio::name consumer,
    uint64_t    credits_amount,
    uint64_t    context_id
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    const bool authorized_caller =
        (caller == consumer) ||
        (caller == cfg.paradice_contract) ||
        (caller == "spade.roul"_n) ||
        (caller == "spade.arcade"_n) ||
        (caller == "spade.bj21"_n) ||
        (caller == "spade.chess"_n) ||
        (caller == "spade.poker"_n);
    eosio::check(
        authorized_caller,
        "consumecred requires consumer, paradice_contract, or ecosystem game contract authority"
    );
    (void)context_id;

    debit_credits_and_accrue_fee(cfg, consumer, credits_amount);
    cfg_tbl.set(cfg, get_self());
}

qrandom_paradice_contract::credit_debit_split qrandom_paradice_contract::debit_credits_and_accrue_fee(
    qrandom_config& cfg,
    eosio::name     consumer,
    uint64_t        credits_amount
) {
    eosio::check(credits_amount > 0ULL, "credits_amount must be positive");
    const eosio::time_point_sec now = now_sec();

    credits_table creds(get_self(), get_self().value);
    auto c_it = creds.find(consumer.value);
    if (c_it != creds.end()) {
        eosio::check(!c_it->frozen, "consumer credits are frozen");
    }

    promocreds_table pcreds(get_self(), get_self().value);
    auto p_it = pcreds.find(consumer.value);
    uint64_t avail_promo = 0ULL;
    if (p_it != pcreds.end() && p_it->promo_balance_credits > 0ULL) {
        const bool promo_expired =
            (p_it->expires_at.sec_since_epoch() > 0U) &&
            (now.sec_since_epoch() >= p_it->expires_at.sec_since_epoch());
        if (promo_expired) {
            pcreds.modify(p_it, eosio::same_payer, [&](auto& row) {
                row.lifetime_promo_expired += row.promo_balance_credits;
                row.promo_balance_credits   = 0ULL;
            });
        } else {
            avail_promo = p_it->promo_balance_credits;
        }
    }

    uint64_t avail_paid = 0ULL;
    if (c_it != creds.end()) {
        const bool legacy_expired =
            (c_it->expires_at.sec_since_epoch() > 0U) &&
            (now.sec_since_epoch() >= c_it->expires_at.sec_since_epoch());
        if (!legacy_expired) {
            avail_paid = c_it->balance_credits;
        }
    }

    eosio::check(
        avail_promo <= UINT64_MAX - avail_paid && (avail_promo + avail_paid) >= credits_amount,
        "insufficient prepaid non-transferable utility credits"
    );

    const uint64_t promo_used = std::min(credits_amount, avail_promo);
    const uint64_t paid_used  = credits_amount - promo_used;

    // QRNG-03: Promotional starter credits (`promo_used`) accrue ZERO unbacked QRNG into `epoch_fee_pool_units`!
    if (promo_used > 0ULL) {
        pcreds.modify(p_it, eosio::same_payer, [&](auto& row) {
            row.promo_balance_credits   -= promo_used;
            row.lifetime_promo_redeemed += promo_used;
        });
    }

    if (paid_used == 0ULL) {
        return credit_debit_split{paid_used, promo_used};
    }

    eosio::check(c_it != creds.end() && c_it->balance_credits >= paid_used, "insufficient paid utility credits");
    creds.modify(c_it, eosio::same_payer, [&](auto& row) {
        row.balance_credits   -= paid_used;
        row.lifetime_redeemed += paid_used;
    });

    // C-02 & C-05 + QRNG-03 Burn-on-Use Accounting:
    // - Legacy dual-token path (`qrng_burn > 0` or distinct `token_contract != spx_token_contract`):
    //   retire paid QRNG backing and accrue ONLY retired QRNG into `epoch_fee_pool_units`.
    // - Single-token native `4,SPX` path (`cfg.token_contract == cfg.spx_token_contract`, no `4,QRNG`
    //   stat row, `qrng_burn == 0`, `spx_slice > 0`):
    //   enforce the exact 40/30/20/10 waterfall directly in `4,SPX`:
    //     * direct burn (10%) + Mechanism C burn (50% of 20% = 10%) = 20% retired immediately
    //     * generator + validator pool (40% + 30% = 70%) stays escrowed in `epoch_fee_pool_units`
    //     * net treasury (10% + integer rounding dust) transferred immediately to `treasury_account`.
    credledger_table cled(get_self(), get_self().value);
    auto cl_it = cled.find(consumer.value);
    if (cl_it == cled.end()) {
        // Legacy `credits` minted before the `credledger` backing migration have
        // no recorded QRNG/SPX backing to retire. The debit above is final; skip
        // burn accounting so legacy balances can still drain the randpool.
        return credit_debit_split{paid_used, promo_used};
    }
    eosio::check(
        cl_it->purchased_credits >= cl_it->consumed_paid_credits + paid_used,
        "credledger paid credit invariant mismatch"
    );

    const uint64_t rem_paid = cl_it->purchased_credits - cl_it->consumed_paid_credits;
    const int64_t qrng_burn = (paid_used == rem_paid)
        ? cl_it->backed_qrng_units
        : static_cast<int64_t>(
              (static_cast<__uint128_t>(cl_it->backed_qrng_units) * static_cast<__uint128_t>(paid_used)) /
              static_cast<__uint128_t>(rem_paid)
          );
    const int64_t spx_slice = (paid_used == rem_paid)
        ? cl_it->backed_spx_units
        : static_cast<int64_t>(
              (static_cast<__uint128_t>(cl_it->backed_spx_units) * static_cast<__uint128_t>(paid_used)) /
              static_cast<__uint128_t>(rem_paid)
          );

    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
    const eosio::symbol util_sym = resolve_utility_symbol(cfg, cfg2);
    const eosio::symbol core_sym = resolve_core_symbol(cfg2);
    const bool qrc_waterfall_mode = (util_sym == QRC_SYMBOL) && (qrng_burn > 0LL);

    const bool single_token_spx_path = is_single_token_spx_mode(cfg) && qrng_burn == 0LL && spx_slice > 0LL;
    const uint32_t direct_burn_bps = static_cast<uint32_t>(cfg.burn_share_bps);
    const uint32_t mech_c_bps = static_cast<uint32_t>(
        (static_cast<uint64_t>(cfg.treasury_share_bps) * static_cast<uint64_t>(cfg.mech_c_burn_bps)) / 10000ULL
    );
    const uint32_t eff_burn_bps = std::min<uint32_t>(10000U, direct_burn_bps + mech_c_bps);
    const int64_t spx_burn = static_cast<int64_t>(
        (static_cast<__uint128_t>(spx_slice) * static_cast<__uint128_t>(eff_burn_bps)) / 10000ULL
    );

    int64_t spx_pool        = 0LL;
    int64_t spx_mech_c_burn = 0LL;
    int64_t spx_treas       = spx_slice - spx_burn;
    if (single_token_spx_path) {
        const uint32_t pool_bps = std::min<uint32_t>(
            10000U - eff_burn_bps,
            static_cast<uint32_t>(cfg.gen_share_bps) + static_cast<uint32_t>(cfg.val_share_bps)
        );
        spx_pool = static_cast<int64_t>(
            (static_cast<__uint128_t>(spx_slice) * static_cast<__uint128_t>(pool_bps)) / 10000ULL
        );
        spx_mech_c_burn = static_cast<int64_t>(
            (static_cast<__uint128_t>(spx_slice) * static_cast<__uint128_t>(mech_c_bps)) / 10000ULL
        );
        spx_treas = spx_slice - spx_burn - spx_pool;
        eosio::check(
            spx_burn + spx_pool + spx_treas == spx_slice,
            "single-token SPX burn-on-use waterfall conservation violated"
        );
    }

    cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
        row.backed_qrng_units        -= qrng_burn;
        row.backed_spx_units         -= spx_slice;
        row.burned_qrng_on_use_units += qrng_burn;
        row.burned_spx_on_use_units  += spx_burn;
        row.consumed_paid_credits    += paid_used;
    });

    if (qrc_waterfall_mode) {
        // Canonical 45/10/15/15/15 QRC Waterfall (__uint128_t, 0 floats, 12% permanent QRC burn + 3% reserve)
        //   45% -> Active BPs + SPAX Voter-Stakers (`last_bp_pool_units`)
        //   10% -> Threshold Guardians (`last_guard_pool_units`)
        //   15% -> QRNG Generators (`last_gen_pool_units`, direct ticket sales only)
        //   15% -> Hourly / Daily / Weekly Jackpots (`last_jackpot_pool_units`)
        //   15% -> 12% permanent QRC burn + 3% finite Bootstrap Reserve cap
        const __uint128_t f128 = static_cast<__uint128_t>(qrng_burn);
        const int64_t bp_45    = static_cast<int64_t>((f128 * QRC_BP_SHARE_BPS) / 10000ULL);
        const int64_t guard_10 = static_cast<int64_t>((f128 * QRC_GUARDIAN_SHARE_BPS) / 10000ULL);
        const int64_t gen_15   = static_cast<int64_t>((f128 * QRC_GEN_SHARE_BPS) / 10000ULL);
        const int64_t jp_15    = static_cast<int64_t>((f128 * QRC_JACKPOT_SHARE_BPS) / 10000ULL);
        const int64_t res_raw  = static_cast<int64_t>((f128 * QRC_BOOTSTRAP_RESERVE_BPS) / 10000ULL);

        const int64_t cap      = (cfg2.bootstrap_reserve_cap > 0LL)
            ? cfg2.bootstrap_reserve_cap
            : DEFAULT_QRC_BOOTSTRAP_RESERVE_CAP;
        const int64_t rem_cap  = (cfg2.bootstrap_reserve_units < cap)
            ? (cap - cfg2.bootstrap_reserve_units)
            : 0LL;
        const int64_t res_alloc = std::min(res_raw, rem_cap);
        const int64_t qrc_burn_12 = qrng_burn - bp_45 - guard_10 - gen_15 - jp_15 - res_alloc;

        eosio::check(
            bp_45 + guard_10 + gen_15 + jp_15 + res_alloc + qrc_burn_12 == qrng_burn,
            "45/10/15/15/15 QRC waterfall conservation violated"
        );

        if (qrc_burn_12 > 0LL) {
            eosio::action(
                eosio::permission_level{get_self(), "active"_n},
                cfg.token_contract,
                "retire"_n,
                std::make_tuple(
                    eosio::asset(qrc_burn_12, QRC_SYMBOL),
                    std::string("SP8DE 12% permanent QRC burn")
                )
            ).send();
            cfg.cumulative_burned_units += qrc_burn_12;
            cfg2.total_qrc_burned_units += qrc_burn_12;
        }
        cfg2.bootstrap_reserve_units += res_alloc;
        cfg2_tbl.set(cfg2, get_self());

        // Distribute 15% jackpots immediately across 30% Hourly / 45% Daily / 25% Weekly tiers
        if (jp_15 > 0LL) {
            const int64_t jp_d = static_cast<int64_t>((static_cast<__uint128_t>(jp_15) * 4500ULL) / 10000ULL);
            const int64_t jp_w = static_cast<int64_t>((static_cast<__uint128_t>(jp_15) * 2500ULL) / 10000ULL);
            const int64_t jp_h = jp_15 - jp_d - jp_w;
            jackpots_table jps(get_self(), get_self().value);
            const struct { uint8_t id; uint32_t cad; uint16_t bps; int64_t amt; } js[3] = {
                {0U, 3600U,   3000U, jp_h},
                {1U, 86400U,  4500U, jp_d},
                {2U, 604800U, 2500U, jp_w}
            };
            for (const auto& j : js) {
                auto jit = jps.find(static_cast<uint64_t>(j.id));
                if (jit == jps.end()) {
                    jps.emplace(get_self(), [&](auto& row) {
                        row.tier_id        = j.id;
                        row.cadence_sec    = j.cad;
                        row.share_bps      = j.bps;
                        row.pool_qrc_units = j.amt;
                        row.last_drawn_at  = now;
                    });
                } else {
                    jps.modify(jit, eosio::same_payer, [&](auto& row) {
                        row.pool_qrc_units += j.amt;
                    });
                }
            }
        }

        poolmeta_singleton pm_tbl(get_self(), get_self().value);
        auto pm = pm_tbl.get_or_default(pool_meta_row{});
        pm.last_epoch_qrc_pool     += qrng_burn;
        pm.last_gen_pool_units     += gen_15;
        pm.last_guard_pool_units   += guard_10;
        pm.last_bp_pool_units      += bp_45;
        pm.last_jackpot_pool_units += jp_15;
        pm.last_reserve_units      += res_alloc;
        pm.last_burned_units       += qrc_burn_12;
        pm_tbl.set(pm, get_self());

        const int64_t epoch_escrow_add = gen_15 + guard_10 + bp_45;
        eosio::check(
            epoch_escrow_add <= eosio::asset::max_amount - cfg.epoch_fee_pool_units,
            "epoch fee pool overflow"
        );
        cfg.epoch_fee_pool_units += epoch_escrow_add;
    } else if (qrng_burn > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "retire"_n,
            std::make_tuple(
                eosio::asset(qrng_burn, util_sym),
                std::string("SP8DE C-02/C-05 burn-on-use prepaid utility credit redemption")
            )
        ).send();
    }
    if (spx_burn > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.spx_token_contract,
            "retire"_n,
            std::make_tuple(
                eosio::asset(spx_burn, core_sym),
                std::string("SP8DE C-02/C-05 burn-on-use SPAX/SPX utility credit burn")
            )
        ).send();
    }
    if (spx_treas > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.spx_token_contract,
            "transfer"_n,
            std::make_tuple(
                get_self(),
                cfg.treasury_account,
                eosio::asset(spx_treas, core_sym),
                std::string("SP8DE C-02/C-05 SPAX/SPX utility credit reserve settlement")
            )
        ).send();
    }

    if (single_token_spx_path) {
        eosio::check(
            spx_burn <= eosio::asset::max_amount - cfg.cumulative_burned_units &&
                spx_mech_c_burn <= eosio::asset::max_amount - cfg.mech_c_burned_units,
            "cumulative SPX burn counter overflow"
        );
        eosio::check(
            spx_pool <= eosio::asset::max_amount - cfg.epoch_fee_pool_units,
            "epoch fee pool overflow"
        );
        cfg.cumulative_burned_units += spx_burn;
        cfg.mech_c_burned_units     += spx_mech_c_burn;
        cfg.epoch_fee_pool_units    += spx_pool;
    } else if (!qrc_waterfall_mode) {
        eosio::check(
            qrng_burn <= eosio::asset::max_amount - cfg.epoch_fee_pool_units,
            "epoch fee pool overflow"
        );
        cfg.epoch_fee_pool_units += qrng_burn;
    }
    return credit_debit_split{paid_used, promo_used};
}

uint16_t qrandom_paradice_contract::consume_ticket_paid_ratio_bps(uint64_t ticket_id) {
    promotkts_table ptks(get_self(), get_self().value);
    auto pt_it = ptks.find(ticket_id);
    if (pt_it == ptks.end()) {
        return 10000U;
    }
    const uint16_t bps = pt_it->paid_ratio_bps;
    ptks.erase(pt_it);
    return bps;
}

std::vector<uint16_t> qrandom_paradice_contract::pop_quantum_values(
    qrandom_config&    cfg,
    eosio::name        consumer,
    uint32_t           count,
    uint64_t           context_id,
    const std::string& memo
) {
    eosio::check(count >= 1U && count <= MAX_SUBMIT_BATCH_VALUES, "draw count must be in 1..256");
    eosio::check(cfg.unconsumed_count >= count, "insufficient unconsumed QRN-Pool values");

    randpool_table pool(get_self(), get_self().value);
    std::vector<uint16_t> out;
    out.reserve(count);

    uint64_t cursor = cfg.consume_cursor;
    while (out.size() < count && cursor < cfg.next_pool_id) {
        auto p_it = pool.find(cursor);
        ++cursor;
        if (p_it == pool.end() || p_it->consumed) {
            continue;
        }
        out.push_back(p_it->qvalue);
        pool.modify(p_it, eosio::same_payer, [&](auto& row) {
            row.consumed = true;
        });
        cfg.unconsumed_count -= 1ULL;
    }

    eosio::check(out.size() == count, "QRN-Pool cursor invariant mismatch");
    cfg.consume_cursor = cursor;

    auto_prune_old_results(cfg, 8U);
    randresults_table results(get_self(), get_self().value);
    const uint64_t req_id = results.available_primary_key() == 0ULL
        ? 1ULL
        : results.available_primary_key();
    results.emplace(get_self(), [&](auto& row) {
        row.request_id   = req_id;
        row.consumer     = consumer;
        row.context_id   = context_id;
        row.values       = out;
        row.delivered_at = now_sec();
        row.memo         = memo;
    });
    cfg.active_result_rows += 1U;

    return out;
}

void qrandom_paradice_contract::redeemcred(eosio::name consumer, uint64_t credits_amount) {
    require_auth(consumer);
    eosio::check(credits_amount >= 1ULL && credits_amount <= 256ULL, "credits_amount must be in 1..256");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    require_consumer_spax_stake(cfg, consumer);

    debit_credits_and_accrue_fee(cfg, consumer, credits_amount);
    (void)pop_quantum_values(cfg, consumer, static_cast<uint32_t>(credits_amount), 0ULL, "redeemcred");
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::expirecred(eosio::name account) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();

    // QRNG-05: Expire strictly promotional credits in `promocreds` â€” NEVER expire paid `credits` or strand `credledger`!
    promocreds_table pcreds(get_self(), get_self().value);
    auto p_it = pcreds.find(account.value);
    eosio::check(p_it != pcreds.end(), "promotional credit account not found");

    const eosio::time_point_sec now = now_sec();
    const bool is_expired =
        (p_it->expires_at.sec_since_epoch() > 0U) &&
        (now.sec_since_epoch() >= p_it->expires_at.sec_since_epoch());

    if (!is_expired) {
        require_auth(cfg.admin_account);
    }
    eosio::check(p_it->promo_balance_credits > 0ULL, "no remaining promotional credits to expire");

    pcreds.modify(p_it, eosio::same_payer, [&](auto& row) {
        row.lifetime_promo_expired += row.promo_balance_credits;
        row.promo_balance_credits   = 0ULL;
    });
}

void qrandom_paradice_contract::withdrawgenescrow(eosio::name owner, eosio::asset quantity) {
    require_auth(owner);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(
        quantity.is_valid() && is_core_spax_or_spx(quantity.symbol) && quantity.amount > 0LL,
        "invalid SPAX/SPX withdrawal quantity"
    );

    genescrow_table escrows(get_self(), get_self().value);
    auto e_it = escrows.find(owner.value);
    eosio::check(
        e_it != escrows.end() && e_it->available_spx_units >= quantity.amount,
        "insufficient unlocked generator SPX escrow"
    );

    const int64_t rem_avail  = e_it->available_spx_units - quantity.amount;
    const int64_t rem_locked = e_it->locked_spx_units;
    if (rem_avail == 0LL && rem_locked == 0LL) {
        escrows.erase(e_it);
    } else {
        escrows.modify(e_it, eosio::same_payer, [&](auto& row) {
            row.available_spx_units = rem_avail;
        });
    }

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(
            get_self(),
            owner,
            quantity,
            std::string("SP8DE unlocked generator SPX escrow withdrawal")
        )
    ).send();
}

void qrandom_paradice_contract::withdrawcredescrow(eosio::name owner, eosio::asset quantity) {
    require_auth(owner);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(quantity.is_valid() && quantity.amount > 0LL, "invalid escrow withdrawal quantity");

    credits_table creds(get_self(), get_self().value);
    auto c_it = creds.find(owner.value);
    eosio::check(c_it == creds.end() || !c_it->frozen, "credit account is frozen");

    credledger_table cled(get_self(), get_self().value);
    auto cl_it = cled.find(owner.value);
    eosio::check(cl_it != cled.end(), "credit escrow ledger not found");

    eosio::name token_acct{};
    if (is_utility_qrc_or_qrng(quantity.symbol)) {
        eosio::check(
            cl_it->available_qrng_escrow_units >= quantity.amount,
            "insufficient un-converted QRC/QRNG cred_escrow balance"
        );
        cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
            row.available_qrng_escrow_units -= quantity.amount;
        });
        token_acct = cfg.token_contract;
    } else if (is_core_spax_or_spx(quantity.symbol)) {
        eosio::check(
            cl_it->available_spx_escrow_units >= quantity.amount,
            "insufficient un-converted SPAX/SPX cred_escrow balance"
        );
        cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
            row.available_spx_escrow_units -= quantity.amount;
        });
        token_acct = cfg.spx_token_contract;
    } else {
        eosio::check(false, "withdrawcredescrow supports 4,QRC, 4,QRNG, 4,SPAX, or 4,SPX only");
    }

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        token_acct,
        "transfer"_n,
        std::make_tuple(
            get_self(),
            owner,
            quantity,
            std::string("SP8DE un-converted cred_escrow withdrawal")
        )
    ).send();
}

void qrandom_paradice_contract::draw5(eosio::name consumer, uint64_t context_id) {
    require_auth(consumer);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    require_consumer_spax_stake(cfg, consumer);

    debit_credits_and_accrue_fee(cfg, consumer, 5ULL);
    const auto vals = pop_quantum_values(cfg, consumer, 5U, context_id, "la_fortuna_draw5");
    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    const auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
    const eosio::symbol util_sym = resolve_utility_symbol(cfg, cfg2);
    const eosio::asset fee_charged(
        static_cast<int64_t>(static_cast<__uint128_t>(5U) * static_cast<__uint128_t>(cfg.random_price.amount)),
        util_sym
    );
    cfg_tbl.set(cfg, get_self());

    evdraw5_action ev(get_self(), {get_self(), "active"_n});
    ev.send(consumer, context_id, vals, fee_charged);
}

void qrandom_paradice_contract::buyrandom(eosio::name buyer, uint32_t count, std::string memo) {
    require_auth(buyer);
    eosio::check(memo.size() <= 256U, "memo exceeds 256 bytes");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    require_consumer_spax_stake(cfg, buyer);

    debit_credits_and_accrue_fee(cfg, buyer, static_cast<uint64_t>(count));
    (void)pop_quantum_values(cfg, buyer, count, 0ULL, memo);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::apply_quality_transition(
    generator_info&           gen,
    uint64_t                  epoch_id,
    uint16_t                  quality_bps,
    bool                      hard_fault,
    const eosio::checksum256& report_hash
) {
    eosio::check(quality_bps <= 10000U, "quality_bps cannot exceed 10000");
    eosio::check(epoch_id > gen.last_quality_epoch, "epoch_id must be strictly greater than last_quality_epoch");

    const uint16_t raw_bps = hard_fault ? 0U : quality_bps;
    gen.quality_raw_bps    = raw_bps;
    gen.last_quality_epoch = epoch_id;
    gen.last_report_hash   = report_hash;

    if (hard_fault || raw_bps < QUARANTINE_THRESHOLD_BPS) {
        gen.quarantined       = true;
        gen.quality_eff_bps   = 0U;
        gen.recovery_streak   = 0U;
        gen.accepted_in_epoch = 0ULL;
        return;
    }

    if (gen.quarantined) {
        if (raw_bps >= RECOVERY_THRESHOLD_BPS) {
            gen.recovery_streak = static_cast<uint8_t>(gen.recovery_streak + 1U);
            if (gen.recovery_streak >= RECOVERY_REQUIRED_EPOCHS) {
                gen.quarantined     = false;
                gen.recovery_streak = 0U;
                gen.quality_eff_bps = raw_bps;
            } else {
                gen.quality_eff_bps   = 0U;
                gen.accepted_in_epoch = 0ULL;
            }
        } else {
            gen.recovery_streak   = 0U;
            gen.quality_eff_bps   = 0U;
            gen.accepted_in_epoch = 0ULL;
        }
        return;
    }

    gen.quality_eff_bps = raw_bps;
    gen.recovery_streak = 0U;
}

void qrandom_paradice_contract::reportqual(
    eosio::name        generator,
    uint64_t           epoch_id,
    uint16_t           quality_bps,
    eosio::checksum256 report_hash
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.verifier_account);

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "generator not registered");

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        apply_quality_transition(row, epoch_id, quality_bps, false, report_hash);
    });
}

void qrandom_paradice_contract::reportbatch(
    uint64_t                       epoch_id,
    std::vector<gen_quality_input> scores,
    eosio::checksum256             report_hash
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.verifier_account);
    eosio::check(!scores.empty() && scores.size() <= 128U, "scores must be in 1..128 entries");

    generators_table gens(get_self(), get_self().value);
    for (const auto& item : scores) {
        auto g_it = gens.find(item.owner.value);
        eosio::check(g_it != gens.end(), "generator not registered");
        gens.modify(g_it, eosio::same_payer, [&](auto& row) {
            apply_quality_transition(row, epoch_id, item.quality_raw_bps, item.hard_fault, report_hash);
        });
    }
}

void qrandom_paradice_contract::auditqrng(
    eosio::name        validator,
    eosio::name        generator,
    uint64_t           epoch_id,
    uint16_t           quality_raw_bps,
    bool               hard_fault,
    eosio::checksum256 report_hash
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        has_auth(cfg.verifier_account) || (validator == cfg.verifier_account && has_auth(validator)) || has_auth(cfg.admin_account),
        "auditqrng requires verifier_account or admin_account authority"
    );

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "generator not registered");

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        apply_quality_transition(row, epoch_id, quality_raw_bps, hard_fault, report_hash);
    });
}

std::vector<uint16_t> qrandom_paradice_contract::derive_ticket_qvalues(
    uint64_t                    chip_id,
    uint64_t                    seq_num,
    const std::vector<uint8_t>& ticket_seed_a0,
    uint32_t                    count
) {
    static constexpr char TAG[] = "SP8DE_QVAL_V2"; // 13 bytes
    eosio::check(ticket_seed_a0.size() == 32U, "ticket_seed_a0 must be 32 bytes");
    std::vector<uint16_t> out;
    out.reserve(count);
    uint32_t ctr = 0U;
    while (out.size() < count) {
        uint8_t pre[13U + 8U + 8U + 32U + 4U] = {0U};
        std::memcpy(pre, TAG, 13U);
        write_le64_local(pre + 13U, chip_id);
        write_le64_local(pre + 21U, seq_num);
        std::memcpy(pre + 29U, ticket_seed_a0.data(), 32U);
        write_le32_local(pre + 61U, ctr++);
        const auto blk = eosio::sha256(reinterpret_cast<const char*>(pre), sizeof(pre)).extract_as_byte_array();
        for (size_t i = 0U; i + 1U < 32U && out.size() < count; i += 2U) {
            const uint16_t w = static_cast<uint16_t>(blk[i]) |
                               static_cast<uint16_t>(static_cast<uint16_t>(blk[i + 1U]) << 8U);
            out.push_back(w);
        }
    }
    return out;
}

void qrandom_paradice_contract::commit_ticket_internal(
    qrandom_config&                          cfg,
    generators_table&                        gens,
    generators_table::const_iterator         g_it,
    eosio::name                              generator,
    uint64_t                                 chip_id,
    uint64_t                                 seq_num,
    const eosio::checksum256&                commit_hash,
    const std::vector<eosio::checksum256>&   vss_commitments,
    const std::vector<std::vector<uint8_t>>& encrypted_shamir_shares,
    const std::vector<uint8_t>&              encrypted_ticket_payload,
    const eosio::checksum256&                frame_digest,
    const eosio::signature&                  hw_sig_r1
) {
    eosio::check(!g_it->quarantined, "quarantined generator cannot commit tickets");
    eosio::check(g_it->chip_id == chip_id, "chip_id mismatch for generator");
    eosio::check(seq_num > g_it->last_seq_num, "ticket seq_num must be strictly monotonic");

    eosio::check(cfg.threshold_t >= 2U && cfg.threshold_t <= 32U, "threshold_t out of bounds");
    eosio::check(
        vss_commitments.size() == cfg.threshold_t && vss_commitments.size() >= 2U && vss_commitments.size() <= 32U &&
        encrypted_shamir_shares.size() >= static_cast<size_t>(2U * cfg.threshold_t - 1U) &&
        encrypted_shamir_shares.size() <= 64U &&
        encrypted_ticket_payload.size() <= 1024U,
        "invalid Feldman VSS commitment, Shamir share count, or ticket payload size"
    );
    for (const auto& s : encrypted_shamir_shares) {
        eosio::check(!s.empty() && s.size() <= 128U, "encrypted Shamir share size out of bounds");
    }
    eosio::check(
        paradice::ristretto::ristretto255_is_canonical_non_identity(vss_commitments[0U]),
        "vss_commitments[0] must be a canonical non-identity Ristretto255 point"
    );
    // QRNG-10: Require non-identity leading coefficient `vss_commitments[threshold_t - 1]` (exact degree `t - 1`)
    eosio::check(
        paradice::ristretto::ristretto255_is_canonical_non_identity(vss_commitments[cfg.threshold_t - 1U]),
        "leading Feldman VSS commitment vss_commitments[threshold_t - 1] must be non-identity"
    );
    for (size_t k = 1U; k < vss_commitments.size(); ++k) {
        eosio::check(
            paradice::ristretto::ristretto255_is_canonical(vss_commitments[k]),
            "vss_commitments[k] must be a canonical Ristretto255 point"
        );
    }

    const eosio::checksum256 expected_commit = compute_ticket_commit_digest(chip_id, seq_num, vss_commitments[0U]);
    eosio::check(commit_hash == expected_commit, "commit_hash does not match SP8DE_TICKET_V2 preimage");

    const eosio::checksum256 hw_digest = paradice::ristretto::compute_ticket_hw_sig_digest_v3(
        cfg.chain_id, get_self(), generator, chip_id, seq_num, frame_digest, commit_hash
    );
    verify_p256_hw_signature(hw_digest, hw_sig_r1, g_it->device_pubkey);

    const eosio::time_point_sec now = now_sec();
    const uint64_t tid = cfg.next_ticket_id++;

    entropytickets_table tickets(get_self(), get_self().value);
    tickets.emplace(generator, [&](auto& row) {
        row.ticket_id                = tid;
        row.generator_account        = generator;
        row.chip_id                  = chip_id;
        row.seq_num                  = seq_num;
        row.commit_hash              = commit_hash;
        row.vss_commitments          = vss_commitments;
        row.encrypted_shamir_shares  = encrypted_shamir_shares;
        row.encrypted_ticket_payload = encrypted_ticket_payload;
        row.frame_digest             = frame_digest;
        row.hw_sig_r1                = hw_sig_r1;
        row.ack_count                = 0U;
        row.committed_at             = now;
        row.reveal_deadline          = eosio::time_point_sec(now.sec_since_epoch() + TICKET_PENDING_TTL_SEC);
        row.status                   = static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY);
        row.beacon_consumed          = false;
    });

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.last_seq_num = seq_num;
    });
}

void qrandom_paradice_contract::committicket(
    eosio::name                       generator,
    uint64_t                          chip_id,
    uint64_t                          seq_num,
    eosio::checksum256                commit_hash,
    std::vector<eosio::checksum256>   vss_commitments,
    std::vector<std::vector<uint8_t>> encrypted_shamir_shares,
    std::vector<uint8_t>              encrypted_ticket_payload,
    eosio::checksum256                frame_digest,
    eosio::signature                  hw_sig_r1
) {
    require_auth(generator);
    // V2 ticket format retired: Feldman curve commitments expose unrevealed seeds to
    // future discrete-log capability directly from public chain state. Use committicket3.
    eosio::check(false, "committicket (V2) retired: use committicket3");
}

void qrandom_paradice_contract::committicket2(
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
) {
    require_auth(generator);
    // V2 ticket format retired: use committkt3 (ML-KEM-768 share encryption + hash commitments).
    eosio::check(false, "committkt2 (V2) retired: use committkt3");
}

void qrandom_paradice_contract::commit_ticket_v3_internal(
    qrandom_config&                          cfg,
    generators_table&                        gens,
    generators_table::const_iterator         g_it,
    eosio::name                              generator,
    uint64_t                                 chip_id,
    uint64_t                                 seq_num,
    const eosio::checksum256&                commit_hash,
    const std::vector<eosio::checksum256>&   share_commitments,
    const std::vector<std::vector<uint8_t>>& encrypted_shamir_shares,
    const std::vector<uint8_t>&              encrypted_ticket_payload,
    const eosio::checksum256&                frame_digest,
    const eosio::signature&                  hw_sig_r1
) {
    eosio::check(!g_it->quarantined, "quarantined generator cannot commit tickets");
    eosio::check(g_it->chip_id == chip_id, "chip_id mismatch for generator");
    eosio::check(seq_num > g_it->last_seq_num, "ticket seq_num must be strictly monotonic");

    eosio::check(cfg.threshold_t >= 2U && cfg.threshold_t <= 32U, "threshold_t out of bounds");
    // V3 shape: exactly one hash commitment per share; shares are self-describing at
    // exactly 1148 bytes (mlkem768_ct || nonce || aead(share32)). The exact-size rule is
    // what makes the V2/V3 row-format dispatch in reveal/recover sound — no other size
    // may ever exist in this column.
    eosio::check(
        encrypted_shamir_shares.size() >= static_cast<size_t>(2U * cfg.threshold_t - 1U) &&
        encrypted_shamir_shares.size() <= 64U &&
        share_commitments.size() == encrypted_shamir_shares.size() &&
        encrypted_ticket_payload.size() <= 1024U,
        "invalid V3 share/commitment count or ticket payload size"
    );
    for (const auto& s : encrypted_shamir_shares) {
        eosio::check(s.size() == V3_ENCRYPTED_SHARE_BYTES, "V3 encrypted share must be exactly 1148 bytes");
    }
    eosio::check(commit_hash != eosio::checksum256{}, "commit_hash must be non-zero");

    const eosio::checksum256 hw_digest = paradice::ristretto::compute_ticket_hw_sig_digest_v3(
        cfg.chain_id, get_self(), generator, chip_id, seq_num, frame_digest, commit_hash
    );
    verify_p256_hw_signature(hw_digest, hw_sig_r1, g_it->device_pubkey);

    const eosio::time_point_sec now = now_sec();
    const uint64_t tid = cfg.next_ticket_id++;

    entropytickets_table tickets(get_self(), get_self().value);
    tickets.emplace(generator, [&](auto& row) {
        row.ticket_id                = tid;
        row.generator_account        = generator;
        row.chip_id                  = chip_id;
        row.seq_num                  = seq_num;
        row.commit_hash              = commit_hash;
        row.vss_commitments          = share_commitments;
        row.encrypted_shamir_shares  = encrypted_shamir_shares;
        row.encrypted_ticket_payload = encrypted_ticket_payload;
        row.frame_digest             = frame_digest;
        row.hw_sig_r1                = hw_sig_r1;
        row.ack_count                = 0U;
        row.committed_at             = now;
        row.reveal_deadline          = eosio::time_point_sec(now.sec_since_epoch() + TICKET_PENDING_TTL_SEC);
        row.status                   = static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY);
        row.beacon_consumed          = false;
    });

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.last_seq_num = seq_num;
    });
}

void qrandom_paradice_contract::committicket3(
    eosio::name                       generator,
    uint64_t                          chip_id,
    uint64_t                          seq_num,
    eosio::checksum256                commit_hash,
    std::vector<eosio::checksum256>   share_commitments,
    std::vector<std::vector<uint8_t>> encrypted_shamir_shares,
    std::vector<uint8_t>              encrypted_ticket_payload,
    eosio::checksum256                frame_digest,
    eosio::signature                  hw_sig_r1
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    check_stick_not_revoked(g_it->device_serial);

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(
        gs_it == sticks.end() || gs_it->stick_attest_mode == STICK_ATTEST_DIRECT,
        "enclave-bound generator must use committkt3 with live 0x51 QCicada stick co-signature"
    );

    const eosio::time_point_sec now_v3a = now_sec();
    (void)tally_expired_pending_committees_internal(cfg, now_v3a, 8U);
    const uint64_t tid_v3 = cfg.next_ticket_id;
    const size_t n_shares_v3a = encrypted_shamir_shares.size();
    commit_ticket_v3_internal(
        cfg, gens, g_it, generator, chip_id, seq_num, commit_hash,
        share_commitments, encrypted_shamir_shares, encrypted_ticket_payload,
        frame_digest, hw_sig_r1
    );
    record_ticket_committee_internal(cfg, generator, tid_v3, generator, chip_id, seq_num, n_shares_v3a, now_v3a);
    {
        genmeta_table gmeta(get_self(), get_self().value);
        auto gm_it = gmeta.find(generator.value);
        const eosio::name grp = (gm_it != gmeta.end() && gm_it->operator_group_id != eosio::name{})
            ? gm_it->operator_group_id : generator;
        ticketmeta_table tmeta(get_self(), get_self().value);
        tmeta.emplace(generator, [&](auto& row) {
            row.ticket_id         = tid_v3;
            row.ticket_format_ver = 3U;
            row.operator_group_id = grp;
            row.qc51_frame_digest = frame_digest;
            row.tier_at_commit    = (gm_it != gmeta.end()) ? gm_it->tier : 0U;
        });
    }
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::committicket4(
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
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before committkt3");

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    check_stick_not_revoked(g_it->device_serial);

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(gs_it != sticks.end(), "generator missing physical stick binding in gensticks");

    const eosio::checksum256 frame_digest = verify_qc51_frame_only(
        gs_it->stick_pubkey_r1, qc51_frame_32b, qc51_stick_sig_r1
    );

    const eosio::time_point_sec now_v3b = now_sec();
    (void)tally_expired_pending_committees_internal(cfg, now_v3b, 8U);
    const uint64_t tid_v3 = cfg.next_ticket_id;
    const size_t n_shares_v3b = encrypted_shamir_shares.size();
    commit_ticket_v3_internal(
        cfg, gens, g_it, generator, chip_id, seq_num, commit_hash,
        share_commitments, encrypted_shamir_shares, encrypted_ticket_payload,
        frame_digest, hw_sig_r1
    );
    record_ticket_committee_internal(cfg, generator, tid_v3, generator, chip_id, seq_num, n_shares_v3b, now_v3b);
    {
        genmeta_table gmeta(get_self(), get_self().value);
        auto gm_it = gmeta.find(generator.value);
        const eosio::name grp = (gm_it != gmeta.end() && gm_it->operator_group_id != eosio::name{})
            ? gm_it->operator_group_id : generator;
        ticketmeta_table tmeta(get_self(), get_self().value);
        tmeta.emplace(generator, [&](auto& row) {
            row.ticket_id         = tid_v3;
            row.ticket_format_ver = 3U;
            row.operator_group_id = grp;
            row.qc51_frame_digest = frame_digest;
            row.tier_at_commit    = (gm_it != gmeta.end()) ? gm_it->tier : 0U;
        });
    }
    record_qc51_frame(generator, generator, g_it->device_serial, frame_digest);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::committicket5(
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
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before committkt4");

    {
        guardcfg2_singleton gcfg2_tbl(get_self(), get_self().value);
        const auto gcfg2 = gcfg2_tbl.get_or_default(guardian_committee_cfg2_row{});
        eosio::check(
            !gcfg2.require_committee_hash,
            "committkt4 retired; upgrade to committkt5 with committee_hash"
        );
    }

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    eosio::check(!g_it->quarantined, "quarantined generator cannot commit V4 tickets");
    check_stick_not_revoked(g_it->device_serial);
    eosio::check(g_it->chip_id == chip_id, "chip_id mismatch for generator");
    eosio::check(seq_num > g_it->last_seq_num, "ticket seq_num must be strictly monotonic");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(gs_it != sticks.end(), "generator missing physical stick binding in gensticks");

    eosio::check(cfg.threshold_t >= 2U && cfg.threshold_t <= 32U, "threshold_t out of bounds");
    eosio::check(
        encrypted_shamir_shares.size() >= static_cast<size_t>(2U * cfg.threshold_t - 1U) &&
        encrypted_shamir_shares.size() <= 64U &&
        share_commitments.size() == encrypted_shamir_shares.size() &&
        encrypted_ticket_payload.size() <= 1024U,
        "invalid V4 share/commitment count or ticket payload size"
    );
    for (const auto& s : encrypted_shamir_shares) {
        eosio::check(s.size() == V4_ENCRYPTED_SHARE_BYTES, "V4 encrypted share must be exactly 1212 bytes");
    }
    eosio::check(commit_hash != eosio::checksum256{}, "commit_hash must be non-zero");

    const eosio::checksum256 frame_digest = verify_qc51_frame_only(
        gs_it->stick_pubkey_r1, qc51_frame_32b, qc51_stick_sig_r1
    );
    const eosio::checksum256 hw_digest = paradice::ristretto::compute_ticket_hw_sig_digest_v3(
        cfg.chain_id, get_self(), generator, chip_id, seq_num, frame_digest, commit_hash
    );
    verify_p256_hw_signature(hw_digest, hw_sig_r1, g_it->device_pubkey);

    const eosio::time_point_sec now = now_sec();
    (void)tally_expired_pending_committees_internal(cfg, now, 8U);
    const uint64_t tid = cfg.next_ticket_id++;
    const size_t n_shares_v4 = encrypted_shamir_shares.size();

    entropytickets_table tickets(get_self(), get_self().value);
    tickets.emplace(generator, [&](auto& row) {
        row.ticket_id                = tid;
        row.generator_account        = generator;
        row.chip_id                  = chip_id;
        row.seq_num                  = seq_num;
        row.commit_hash              = commit_hash;
        row.vss_commitments          = share_commitments;
        row.encrypted_shamir_shares  = encrypted_shamir_shares;
        row.encrypted_ticket_payload = encrypted_ticket_payload;
        row.frame_digest             = frame_digest;
        row.hw_sig_r1                = hw_sig_r1;
        row.ack_count                = 0U;
        row.committed_at             = now;
        row.reveal_deadline          = eosio::time_point_sec(now.sec_since_epoch() + V4_TICKET_PENDING_TTL_SEC);
        row.status                   = static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY);
        row.beacon_consumed          = false;
    });
    record_ticket_committee_internal(cfg, generator, tid, generator, chip_id, seq_num, n_shares_v4, now);

    genmeta_table gmeta(get_self(), get_self().value);
    auto gm_it = gmeta.find(generator.value);
    eosio::name grp = generator;
    uint8_t tier_now = 0U;
    if (gm_it == gmeta.end()) {
        gmeta.emplace(generator, [&](auto& row) {
            row.owner             = generator;
            row.operator_group_id = grp;
            row.last_ticket_seq   = 1ULL;
        });
    } else {
        grp      = (gm_it->operator_group_id != eosio::name{}) ? gm_it->operator_group_id : generator;
        tier_now = gm_it->tier;
        gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
            row.last_ticket_seq += 1ULL;
        });
    }

    ticketmeta_table tmeta(get_self(), get_self().value);
    tmeta.emplace(generator, [&](auto& row) {
        row.ticket_id         = tid;
        row.ticket_format_ver = 4U;
        row.operator_group_id = grp;
        row.qc51_frame_digest = frame_digest;
        row.tier_at_commit    = tier_now;
    });

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.last_seq_num = seq_num;
    });
    record_qc51_frame(generator, generator, g_it->device_serial, frame_digest);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::committicket6(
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
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before committkt5");

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    eosio::check(!g_it->quarantined, "quarantined generator cannot commit V4 tickets");
    check_stick_not_revoked(g_it->device_serial);
    eosio::check(g_it->chip_id == chip_id, "chip_id mismatch for generator");
    eosio::check(seq_num > g_it->last_seq_num, "ticket seq_num must be strictly monotonic");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(gs_it != sticks.end(), "generator missing physical stick binding in gensticks");

    eosio::check(cfg.threshold_t >= 2U && cfg.threshold_t <= 32U, "threshold_t out of bounds");
    eosio::check(
        encrypted_shamir_shares.size() >= static_cast<size_t>(2U * cfg.threshold_t - 1U) &&
        encrypted_shamir_shares.size() <= 64U &&
        share_commitments.size() == encrypted_shamir_shares.size() &&
        encrypted_ticket_payload.size() <= 1024U,
        "invalid V4 share/commitment count or ticket payload size"
    );
    for (const auto& s : encrypted_shamir_shares) {
        eosio::check(s.size() == V4_ENCRYPTED_SHARE_BYTES, "V4 encrypted share must be exactly 1212 bytes");
    }
    eosio::check(commit_hash != eosio::checksum256{}, "commit_hash must be non-zero");

    const eosio::checksum256 frame_digest = verify_qc51_frame_only(
        gs_it->stick_pubkey_r1, qc51_frame_32b, qc51_stick_sig_r1
    );
    const eosio::checksum256 hw_digest = paradice::ristretto::compute_ticket_hw_sig_digest_v3(
        cfg.chain_id, get_self(), generator, chip_id, seq_num, frame_digest, commit_hash
    );
    verify_p256_hw_signature(hw_digest, hw_sig_r1, g_it->device_pubkey);

    const eosio::time_point_sec now = now_sec();
    (void)tally_expired_pending_committees_internal(cfg, now, 8U);

    guardcfg_singleton gcfg_tbl(get_self(), get_self().value);
    const auto gcfg = gcfg_tbl.get_or_default(guardian_committee_cfg_row{});
    std::vector<eosio::name> expected_comm;
    if (gcfg_tbl.exists() && !gcfg.enable_rotating_committees) {
        validators_table vals(get_self(), get_self().value);
        for (auto v_it = vals.begin(); v_it != vals.end(); ++v_it) {
            expected_comm.push_back(v_it->producer);
        }
        std::sort(expected_comm.begin(), expected_comm.end());
    } else {
        expected_comm = select_ticket_committee(cfg, generator, chip_id, seq_num, now, true);
    }

    eosio::check(
        !expected_comm.empty() && compute_committee_hash(expected_comm) == committee_hash,
        "committkt5 committee_hash mismatch — refresh guardmeta and retry"
    );
    eosio::check(
        encrypted_shamir_shares.size() == expected_comm.size(),
        "committkt5 encrypted_shamir_shares count must match expected committee size"
    );

    const uint64_t tid = cfg.next_ticket_id++;

    entropytickets_table tickets(get_self(), get_self().value);
    tickets.emplace(generator, [&](auto& row) {
        row.ticket_id                = tid;
        row.generator_account        = generator;
        row.chip_id                  = chip_id;
        row.seq_num                  = seq_num;
        row.commit_hash              = commit_hash;
        row.vss_commitments          = share_commitments;
        row.encrypted_shamir_shares  = encrypted_shamir_shares;
        row.encrypted_ticket_payload = encrypted_ticket_payload;
        row.frame_digest             = frame_digest;
        row.hw_sig_r1                = hw_sig_r1;
        row.ack_count                = 0U;
        row.committed_at             = now;
        row.reveal_deadline          = eosio::time_point_sec(now.sec_since_epoch() + V4_TICKET_PENDING_TTL_SEC);
        row.status                   = static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY);
        row.beacon_consumed          = false;
    });

    {
        const uint8_t bft_min = static_cast<uint8_t>(2U * static_cast<uint16_t>(cfg.threshold_t) - 1U);
        uint8_t eff_quorum = std::max<uint8_t>(bft_min, gcfg.ack_quorum);
        if (eff_quorum > static_cast<uint8_t>(expected_comm.size())) {
            eff_quorum = static_cast<uint8_t>(expected_comm.size());
        }
        tktcommittee_table tcomm(get_self(), get_self().value);
        auto tc_it = tcomm.find(tid);
        if (tc_it == tcomm.end()) {
            tcomm.emplace(generator, [&](auto& row) {
                row.ticket_id      = tid;
                row.committee      = std::move(expected_comm);
                row.ack_quorum     = eff_quorum;
                row.misses_tallied = false;
            });
        } else {
            tcomm.modify(tc_it, eosio::same_payer, [&](auto& row) {
                row.committee      = std::move(expected_comm);
                row.ack_quorum     = eff_quorum;
                row.misses_tallied = false;
            });
        }
    }

    genmeta_table gmeta(get_self(), get_self().value);
    auto gm_it = gmeta.find(generator.value);
    eosio::name grp = generator;
    uint8_t tier_now = 0U;
    if (gm_it == gmeta.end()) {
        gmeta.emplace(generator, [&](auto& row) {
            row.owner             = generator;
            row.operator_group_id = grp;
            row.last_ticket_seq   = 1ULL;
        });
    } else {
        grp      = (gm_it->operator_group_id != eosio::name{}) ? gm_it->operator_group_id : generator;
        tier_now = gm_it->tier;
        gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
            row.last_ticket_seq += 1ULL;
        });
    }

    ticketmeta_table tmeta(get_self(), get_self().value);
    tmeta.emplace(generator, [&](auto& row) {
        row.ticket_id         = tid;
        row.ticket_format_ver = 4U;
        row.operator_group_id = grp;
        row.qc51_frame_digest = frame_digest;
        row.tier_at_commit    = tier_now;
    });

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.last_seq_num = seq_num;
    });
    record_qc51_frame(generator, generator, g_it->device_serial, frame_digest);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::ackticket(eosio::name guardian, uint64_t ticket_id) {
    require_auth(guardian);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    require_bonded_guardian(cfg, guardian);

    entropytickets_table tickets(get_self(), get_self().value);
    auto t_it = tickets.find(ticket_id);
    eosio::check(t_it != tickets.end(), "ticket not found");
    eosio::check(
        t_it->status == static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY),
        "ticket is not in PENDING_VERIFY state"
    );

    guardmeta_table gmeta_g(get_self(), get_self().value);
    auto gmg_it = gmeta_g.find(guardian.value);
    eosio::check(gmg_it == gmeta_g.end() || gmg_it->active, "guardian is marked inactive");

    const uint8_t bft_min_quorum = static_cast<uint8_t>(2U * static_cast<uint16_t>(cfg.threshold_t) - 1U);
    tktcommittee_table tcomm(get_self(), get_self().value);
    auto tc_it = tcomm.find(ticket_id);

    size_t  guardian_idx    = 0U;
    uint8_t required_quorum = std::max(cfg.ticket_ack_quorum, bft_min_quorum);
    if (tc_it != tcomm.end() && !tc_it->committee.empty()) {
        for (size_t i = 0U; i < tc_it->committee.size(); ++i) {
            if (tc_it->committee[i] == guardian) {
                guardian_idx = i + 1U;
                break;
            }
        }
        required_quorum = std::max<uint8_t>(cfg.threshold_t, tc_it->ack_quorum);
        if (required_quorum > static_cast<uint8_t>(tc_it->committee.size())) {
            required_quorum = static_cast<uint8_t>(tc_it->committee.size());
        }
    } else {
        // Pre-cutover fallback: bind guardian to full `validators` primary-key share index
        validators_table vals(get_self(), get_self().value);
        size_t cur_idx = 1U;
        for (auto v_it = vals.begin(); v_it != vals.end(); ++v_it, ++cur_idx) {
            if (v_it->producer == guardian) {
                guardian_idx = cur_idx;
                break;
            }
        }
    }
    eosio::check(
        guardian_idx >= 1U && guardian_idx <= t_it->encrypted_shamir_shares.size(),
        "guardian is not an indexed Shamir share-holding validator for this ticket"
    );
    eosio::check(
        t_it->encrypted_shamir_shares.size() >= required_quorum,
        "ticket Shamir share count below BFT ack quorum"
    );

    ticketmeta_table tmeta(get_self(), get_self().value);
    auto tm_it = tmeta.find(ticket_id);
    const bool is_v4 = (tm_it != tmeta.end() && tm_it->ticket_format_ver == 4U) ||
                       (!t_it->encrypted_shamir_shares.empty() &&
                        t_it->encrypted_shamir_shares[0U].size() == V4_ENCRYPTED_SHARE_BYTES);
    const uint32_t pending_ttl = is_v4 ? V4_TICKET_PENDING_TTL_SEC : TICKET_PENDING_TTL_SEC;

    const eosio::time_point_sec now = now_sec();
    eosio::check(
        now.sec_since_epoch() <= t_it->committed_at.sec_since_epoch() + pending_ttl,
        "PENDING_VERIFY window expired"
    );

    for (const auto& existing_g : t_it->acked_guardians) {
        eosio::check(existing_g != guardian, "duplicate guardian ack");
    }

    if (gmg_it == gmeta_g.end()) {
        gmeta_g.emplace(get_self(), [&](auto& row) {
            row.guardian          = guardian;
            row.operator_group_id = guardian;
            row.active            = true;
            row.auto_excluded     = false;
            row.epoch_acks        = 1U;
            row.total_acks        = 1ULL;
            row.last_ack_at       = now;
        });
    } else {
        gmeta_g.modify(gmg_it, eosio::same_payer, [&](auto& row) {
            row.auto_excluded           = false;
            row.consecutive_missed_acks = 0U;
            row.excluded_until          = eosio::time_point_sec(0U);
            if (row.epoch_acks < UINT32_MAX) {
                row.epoch_acks += 1U;
            }
            row.total_acks += 1ULL;
            row.last_ack_at = now;
        });
    }

    genmeta_table gmeta(get_self(), get_self().value);
    auto gm_it = gmeta.find(t_it->generator_account.value);
    const bool in_probation = (gm_it != gmeta.end() && gm_it->tier == 1U);

    bool became_available = false;
    tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.acked_guardians.push_back(guardian);
        row.ack_count = static_cast<uint8_t>(row.ack_count + 1U);
        if (row.ack_count >= required_quorum) {
            if (is_v4 && in_probation) {
                row.status          = static_cast<uint8_t>(ticket_status_enum::PROBATION_COMMITTED);
                row.reveal_deadline = eosio::time_point_sec(now.sec_since_epoch() + V4_TICKET_REVEAL_WINDOW_SEC);
            } else {
                row.status          = static_cast<uint8_t>(ticket_status_enum::AVAILABLE);
                row.reveal_deadline = eosio::time_point_sec(now.sec_since_epoch() + TICKET_AVAILABLE_TTL_SEC);
                became_available    = true;
            }
        }
    });
    if (became_available) {
        note_generator_ticket_activity(t_it->generator_account, now, true, false);
    }
}

void qrandom_paradice_contract::revealticket(
    eosio::name          generator,
    uint64_t             ticket_id,
    std::vector<uint8_t> ticket_seed_a0
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    eosio::check(
        paradice::ristretto::is_nonzero_canonical_scalar_32b(ticket_seed_a0),
        "ticket_seed_a0 must be a non-zero canonical 32-byte scalar < L_ristretto"
    );

    entropytickets_table tickets(get_self(), get_self().value);
    auto t_it = tickets.find(ticket_id);
    eosio::check(t_it != tickets.end(), "ticket not found");
    eosio::check(t_it->generator_account == generator, "generator mismatch");
    eosio::check(
        t_it->status == static_cast<uint8_t>(ticket_status_enum::COMMITTED),
        "ticket must be COMMITTED to reveal"
    );
    eosio::check(
        now_sec().sec_since_epoch() < t_it->reveal_deadline.sec_since_epoch(),
        "ticket reveal_deadline has elapsed; use threshold recovticket"
    );
    eosio::check(!t_it->vss_commitments.empty(), "missing ticket commitments");
    eosio::check(!t_it->encrypted_shamir_shares.empty(), "missing encrypted shares");

    ticketmeta_table tmeta(get_self(), get_self().value);
    auto tm_it = tmeta.find(ticket_id);
    const bool is_v4 = (tm_it != tmeta.end() && tm_it->ticket_format_ver == 4U) ||
                       (t_it->encrypted_shamir_shares[0U].size() == V4_ENCRYPTED_SHARE_BYTES);
    eosio::check(!is_v4, "V4 tickets must use revealtkt2 with 96-byte seed_qc51_96b");

    const bool is_v3 = t_it->encrypted_shamir_shares[0U].size() == V3_ENCRYPTED_SHARE_BYTES;
    if (is_v3) {
        const eosio::checksum256 seed_commit = compute_seed_commitment_v3(ticket_seed_a0);
        const eosio::checksum256 commit_chk = compute_ticket_commit_digest_v3(t_it->chip_id, t_it->seq_num, seed_commit);
        eosio::check(commit_chk == t_it->commit_hash, "V3 commit_hash verification failed");
    } else {
        const eosio::checksum256 c0_derived(paradice::ristretto::scalarmult_base_bytes(ticket_seed_a0.data()));
        eosio::check(c0_derived == t_it->vss_commitments[0U], "ticket_seed_a0 does not match vss_commitments[0]");
        const eosio::checksum256 commit_chk = compute_ticket_commit_digest(t_it->chip_id, t_it->seq_num, c0_derived);
        eosio::check(commit_chk == t_it->commit_hash, "commit_hash verification failed");
    }

    std::array<uint8_t, 32> ticket_arr{};
    std::memcpy(ticket_arr.data(), ticket_seed_a0.data(), 32U);
    const auto qvals = derive_ticket_qvalues(t_it->chip_id, t_it->seq_num, ticket_seed_a0, 5U);
    tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.revealed_qvalues    = qvals;
        row.revealed_ticket_32b = eosio::checksum256(ticket_arr);
        row.status              = static_cast<uint8_t>(ticket_status_enum::REVEALED);
    });
    note_generator_ticket_activity(generator, now_sec(), false, true);

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    if (g_it != gens.end()) {
        gens.modify(g_it, eosio::same_payer, [&](auto& row) {
            row.accepted_in_epoch += static_cast<uint64_t>(qvals.size());
            row.lifetime_accepted += static_cast<uint64_t>(qvals.size());
        });
    }
    genmeta_table gmeta(get_self(), get_self().value);
    auto gm_it = gmeta.find(generator.value);
    const uint16_t paid_bps = consume_ticket_paid_ratio_bps(ticket_id);
    const int64_t earned_weight = static_cast<int64_t>(
        (static_cast<__uint128_t>(qvals.size()) * static_cast<__uint128_t>(paid_bps)) / 10000ULL
    );
    if (gm_it == gmeta.end()) {
        gmeta.emplace(get_self(), [&](auto& row) {
            row.owner              = generator;
            row.operator_group_id  = generator;
            row.earned_qrc_tickets = eosio::asset(earned_weight, QRC_SYMBOL);
        });
    } else {
        gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
            if (row.earned_qrc_tickets.symbol != QRC_SYMBOL) {
                row.earned_qrc_tickets = eosio::asset(earned_weight, QRC_SYMBOL);
            } else {
                row.earned_qrc_tickets.amount += earned_weight;
            }
        });
    }
}

void qrandom_paradice_contract::revealticket2(
    eosio::name          generator,
    uint64_t             ticket_id,
    std::vector<uint8_t> seed_qc51_96b
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(seed_qc51_96b.size() == V4_SEED_QC51_BYTES, "seed_qc51_96b must be exact 96 bytes");

    entropytickets_table tickets(get_self(), get_self().value);
    auto t_it = tickets.find(ticket_id);
    eosio::check(t_it != tickets.end(), "ticket not found");
    eosio::check(t_it->generator_account == generator, "generator mismatch");

    ticketmeta_table tmeta(get_self(), get_self().value);
    auto tm_it = tmeta.find(ticket_id);
    const bool is_v4 = (tm_it != tmeta.end() && tm_it->ticket_format_ver == 4U) ||
                       (!t_it->encrypted_shamir_shares.empty() &&
                        t_it->encrypted_shamir_shares[0U].size() == V4_ENCRYPTED_SHARE_BYTES);
    eosio::check(is_v4, "revealtkt2 strictly requires V4 ticket");

    const bool is_probation_ticket =
        (t_it->status == static_cast<uint8_t>(ticket_status_enum::PROBATION_COMMITTED));
    eosio::check(
        t_it->status == static_cast<uint8_t>(ticket_status_enum::COMMITTED) || is_probation_ticket,
        "V4 ticket must be COMMITTED or PROBATION_COMMITTED for revealtkt2"
    );

    const eosio::time_point_sec now = now_sec();
    eosio::check(
        now.sec_since_epoch() < t_it->reveal_deadline.sec_since_epoch(),
        "V4 ticket 30s reveal_deadline has elapsed; use recovticket"
    );

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(gs_it != sticks.end(), "generator missing physical stick in gensticks");
    check_stick_not_revoked(gs_it->device_serial);

    const eosio::checksum256 seed_commit = compute_seed_commitment_v4(seed_qc51_96b);
    const eosio::checksum256 commit_chk  = compute_ticket_commit_digest_v4(t_it->chip_id, t_it->seq_num, seed_commit);
    eosio::check(commit_chk == t_it->commit_hash, "V4 commit_hash verification failed");

    const eosio::checksum256 seed_frame_dig = eosio::sha256(
        reinterpret_cast<const char*>(seed_qc51_96b.data()), 32U
    );
    eosio::check(
        count_distinct_bytes_32b(seed_qc51_96b.data()) >= 8U,
        "degenerate V4 seed frame rejected"
    );
    eosio::check(
        p256_ecdsa::verify_ecdsa_raw64_low_s(gs_it->stick_pubkey_r1, seed_frame_dig, seed_qc51_96b.data() + 32U),
        "V4 seed_qc51_96b invalid QCicada P-256 signature"
    );

    {
        usedqc51_table used_qc51(get_self(), get_self().value);
        auto by_dig = used_qc51.get_index<"bydigest"_n>();
        if (by_dig.find(seed_frame_dig) == by_dig.end()) {
            record_qc51_frame(generator, generator, gs_it->device_serial, seed_frame_dig);
        }
    }

    const std::vector<uint8_t> seed_32b = derive_v4_seed_32b(seed_qc51_96b);
    std::array<uint8_t, 32> ticket_arr{};
    std::memcpy(ticket_arr.data(), seed_32b.data(), 32U);
    const auto qvals = derive_ticket_qvalues(t_it->chip_id, t_it->seq_num, seed_32b, 5U);

    genmeta_table gmeta(get_self(), get_self().value);
    auto gm_it = gmeta.find(generator.value);
    const bool gen_in_probation = is_probation_ticket || (gm_it != gmeta.end() && gm_it->tier == 1U);
    const bool was_probation    = gen_in_probation || (t_it->context_id == 0ULL);
    const uint16_t paid_bps     = consume_ticket_paid_ratio_bps(ticket_id);
    const int64_t earned_weight = was_probation
        ? 0LL
        : static_cast<int64_t>(
              (static_cast<__uint128_t>(qvals.size()) * static_cast<__uint128_t>(paid_bps)) / 10000ULL
          );

    tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.revealed_qvalues    = qvals;
        row.revealed_ticket_32b = eosio::checksum256(ticket_arr);
        row.status = static_cast<uint8_t>(
            gen_in_probation ? ticket_status_enum::PROBATION_VERIFIED : ticket_status_enum::REVEALED
        );
    });
    if (!was_probation) {
        note_generator_ticket_activity(generator, now, false, true);
    }

    if (gm_it != gmeta.end()) {
        gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
            if (gen_in_probation) {
                if (row.probation_ticket_cycles < 255U) {
                    row.probation_ticket_cycles = static_cast<uint8_t>(row.probation_ticket_cycles + 1U);
                }
                if (now.sec_since_epoch() >= row.probation_since.sec_since_epoch() + PROBATION_MIN_DURATION_SEC &&
                    row.probation_clean_frames >= PROBATION_MIN_CLEAN_FRAMES &&
                    row.probation_ticket_cycles >= PROBATION_MIN_TICKET_CYCLES) {
                    row.tier = 0U;
                    row.recent_miss_count = 0U;
                    row.probation_clean_frames = 0U;
                    row.probation_ticket_cycles = 0U;
                }
            } else {
                row.recent_miss_count = 0U;
            }
            if (!was_probation) {
                if (row.earned_qrc_tickets.symbol != QRC_SYMBOL) {
                    row.earned_qrc_tickets = eosio::asset(earned_weight, QRC_SYMBOL);
                } else {
                    row.earned_qrc_tickets.amount += earned_weight;
                }
            } else if (row.earned_qrc_tickets.symbol != QRC_SYMBOL) {
                row.earned_qrc_tickets = eosio::asset(0LL, QRC_SYMBOL);
            }
        });
    } else {
        gmeta.emplace(get_self(), [&](auto& row) {
            row.owner              = generator;
            row.operator_group_id  = generator;
            row.earned_qrc_tickets = eosio::asset(earned_weight, QRC_SYMBOL);
        });
    }

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    if (g_it != gens.end()) {
        gens.modify(g_it, eosio::same_payer, [&](auto& row) {
            row.accepted_in_epoch += static_cast<uint64_t>(qvals.size());
            row.lifetime_accepted += static_cast<uint64_t>(qvals.size());
        });
    }
}

void qrandom_paradice_contract::recovticket(
    eosio::name                       submitter,
    uint64_t                          context_id,
    uint64_t                          ticket_id,
    std::vector<std::vector<uint8_t>> threshold_shares
) {
    require_auth(submitter);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    validators_table validators(get_self(), get_self().value);
    eosio::check(
        validators.find(submitter.value) != validators.end() ||
        submitter == cfg.verifier_account ||
        submitter == cfg.admin_account,
        "recovticket submitter must be a registered validator, verifier, or admin"
    );
    require_bonded_guardian(cfg, submitter);
    eosio::check(
        threshold_shares.size() >= cfg.threshold_t && threshold_shares.size() <= 64U,
        "invalid threshold_shares cardinality"
    );
    for (const auto& s : threshold_shares) {
        eosio::check(!s.empty() && s.size() <= 128U, "threshold share size out of bounds");
    }

    entropytickets_table tickets(get_self(), get_self().value);
    auto t_it = tickets.find(ticket_id);
    eosio::check(t_it != tickets.end(), "ticket not found");
    eosio::check(
        t_it->status == static_cast<uint8_t>(ticket_status_enum::COMMITTED) ||
        t_it->status == static_cast<uint8_t>(ticket_status_enum::PROBATION_COMMITTED),
        "ticket must be COMMITTED for threshold recovery"
    );
    eosio::check(context_id > 0ULL, "beacon context_id must be positive");
    eosio::check(
        t_it->context_id == 0ULL || t_it->context_id == context_id,
        "ticket context_id mismatch"
    );
    const eosio::time_point_sec now = now_sec();
    eosio::check(
        now.sec_since_epoch() >= t_it->reveal_deadline.sec_since_epoch(),
        "ticket reveal_deadline has not yet elapsed"
    );
    eosio::check(!t_it->encrypted_shamir_shares.empty(), "missing encrypted shares");

    ticketmeta_table tmeta(get_self(), get_self().value);
    auto tm_it = tmeta.find(ticket_id);
    const bool is_v4 = (tm_it != tmeta.end() && tm_it->ticket_format_ver == 4U) ||
                       (t_it->encrypted_shamir_shares[0U].size() == V4_ENCRYPTED_SHARE_BYTES);

    if (is_v4) {
        // First ensure submitter presented valid committed shares (anti-framing against submitter);
        // once share_commitments check passes, ANY commit_hash or P-256 failure is provably the
        // committing generator's fault => FAULT_UNVERIFIED + 100% bond confiscation WITHOUT reverting!
        eosio::check(threshold_shares.size() >= cfg.threshold_t, "insufficient V4 threshold shares");
        std::vector<uint32_t> seen_v4_ordinals;
        seen_v4_ordinals.reserve(threshold_shares.size());
        for (size_t i = 0U; i < threshold_shares.size(); ++i) {
            const auto& raw = threshold_shares[i];
            eosio::check(raw.size() == V4_RECOV_SHARE_BYTES, "V4 recovery share must be 100 bytes (ordinal_u32le || share_96b)");
            const uint32_t x_u32 = static_cast<uint32_t>(raw[0U]) |
                                   (static_cast<uint32_t>(raw[1U]) << 8U) |
                                   (static_cast<uint32_t>(raw[2U]) << 16U) |
                                   (static_cast<uint32_t>(raw[3U]) << 24U);
            eosio::check(
                x_u32 >= 1U && x_u32 <= 255U && x_u32 <= t_it->vss_commitments.size(),
                "V4 share ordinal out of range"
            );
            for (uint32_t prev_ord : seen_v4_ordinals) {
                eosio::check(prev_ord != x_u32, "duplicate V4 share ordinal in recovticket");
            }
            seen_v4_ordinals.push_back(x_u32);
            eosio::check(
                compute_share_commitment_v4(x_u32, raw.data() + 4U) == t_it->vss_commitments[static_cast<size_t>(x_u32 - 1U)],
                "V4 recovery share does not match its on-chain hash commitment"
            );
        }

        std::vector<uint8_t> recon_96b;
        bool valid_v4 = reconstruct_shamir_96b_v4(threshold_shares, t_it->vss_commitments, cfg.threshold_t, recon_96b);
        if (valid_v4) {
            const eosio::checksum256 seed_commit = compute_seed_commitment_v4(recon_96b);
            const eosio::checksum256 commit_chk  = compute_ticket_commit_digest_v4(t_it->chip_id, t_it->seq_num, seed_commit);
            valid_v4 = (commit_chk == t_it->commit_hash);
        }
        if (valid_v4) {
            valid_v4 = (count_distinct_bytes_32b(recon_96b.data()) >= 8U);
        }
        gensticks_table sticks(get_self(), get_self().value);
        auto gs_it = sticks.find(t_it->generator_account.value);
        if (valid_v4) {
            if (gs_it == sticks.end()) {
                valid_v4 = false;
            } else {
                const eosio::checksum256 seed_frame_dig = eosio::sha256(
                    reinterpret_cast<const char*>(recon_96b.data()), 32U
                );
                valid_v4 = p256_ecdsa::verify_ecdsa_raw64_low_s(
                    gs_it->stick_pubkey_r1, seed_frame_dig, recon_96b.data() + 32U
                );
            }
        }

        if (valid_v4) {
            const uint16_t paid_bps = consume_ticket_paid_ratio_bps(ticket_id);
            // RECOVERED_VERIFIED: genuine liveness miss — pay 100% guardian recovery bounty (strictly on
            // purchased context_id != 0 tickets; unbought probation & 100% promo tickets pay 0 QRC!), 0 bond slash,
            // 1-miss grace within 10 min window, Tier-B probation on 2nd miss!
            const bool was_unbought_probation =
                (t_it->context_id == 0ULL) ||
                (t_it->status == static_cast<uint8_t>(ticket_status_enum::PROBATION_COMMITTED));
            const std::vector<uint8_t> seed_32b = derive_v4_seed_32b(recon_96b);
            std::array<uint8_t, 32> ticket_arr{};
            std::memcpy(ticket_arr.data(), seed_32b.data(), 32U);
            const auto qvals = derive_ticket_qvalues(t_it->chip_id, t_it->seq_num, seed_32b, 5U);
            tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
                if (row.context_id == 0ULL) row.context_id = context_id;
                row.revealed_qvalues    = qvals;
                row.revealed_ticket_32b = eosio::checksum256(ticket_arr);
                row.status              = static_cast<uint8_t>(ticket_status_enum::RECOVERED_VERIFIED);
            });

            // Pool-backed guardian fee rescue (SPEC §3.2 #2): debit forfeited 15% (1/k) direct-sale
            // QRC fee strictly from last_gen_pool_units & epoch_fee_pool_units (0 unbacked QRC).
            int64_t guard_fee = 0LL;
            if (!was_unbought_probation && paid_bps > 0U) {
                const int64_t unit_price = (cfg.random_price.amount > 0LL) ? cfg.random_price.amount : DEFAULT_UTILITY_PRICE_UNITS;
                const int64_t ticket_gen_15 = static_cast<int64_t>(
                    (static_cast<__uint128_t>(unit_price) *
                     static_cast<__uint128_t>(QRC_GEN_SHARE_BPS) *
                     static_cast<__uint128_t>(paid_bps)) /
                    (10000ULL * 10000ULL)
                );
                poolmeta_singleton pm_tbl(get_self(), get_self().value);
                auto pm = pm_tbl.get_or_default(pool_meta_row{});
                const int64_t avail_pool = std::max<int64_t>(
                    0LL, std::min(pm.last_gen_pool_units, cfg.epoch_fee_pool_units)
                );
                guard_fee = std::min(ticket_gen_15, avail_pool);
                if (guard_fee > 0LL) {
                    pm.last_gen_pool_units   -= guard_fee;
                    pm_tbl.set(pm, get_self());
                    cfg.epoch_fee_pool_units -= guard_fee;
                    cfg_tbl.set(cfg, get_self());
                }
            }
            if (tm_it != tmeta.end()) {
                tmeta.modify(tm_it, eosio::same_payer, [&](auto& row) {
                    row.recovered_by      = submitter;
                    row.guardian_fee_paid = guard_fee;
                });
            }
            if (guard_fee > 0LL) {
                guardrewards_table grews(get_self(), get_self().value);
                auto gr_it = grews.find(submitter.value);
                if (gr_it == grews.end()) {
                    grews.emplace(get_self(), [&](auto& row) {
                        row.guardian                = submitter;
                        row.unclaimed_qrc_units     = guard_fee;
                        row.recovery_bounties_units = guard_fee;
                    });
                } else {
                    grews.modify(gr_it, eosio::same_payer, [&](auto& row) {
                        row.unclaimed_qrc_units     += guard_fee;
                        row.recovery_bounties_units += guard_fee;
                    });
                }
            }

            genmeta_table gmeta(get_self(), get_self().value);
            auto gm_it = gmeta.find(t_it->generator_account.value);
            if (gm_it == gmeta.end()) {
                gmeta.emplace(get_self(), [&](auto& row) {
                    row.owner             = t_it->generator_account;
                    row.operator_group_id = t_it->generator_account;
                    row.recent_miss_count = 1U;
                    row.last_miss_at      = now;
                    row.total_recoveries  = 1U;
                });
            } else {
                gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
                    const bool within_10min =
                        (row.last_miss_at.sec_since_epoch() > 0U) &&
                        (now.sec_since_epoch() <= row.last_miss_at.sec_since_epoch() + 600U);
                    if (!within_10min) {
                        row.recent_miss_count = 1U; // 1-miss grace resets rolling window
                    } else {
                        row.recent_miss_count = static_cast<uint8_t>(row.recent_miss_count + 1U);
                        if (row.recent_miss_count >= 2U && row.tier == 0U) {
                            row.tier                   = 1U; // Tier-B Probation (0 bond slash)
                            row.probation_since        = now;
                            row.probation_clean_frames = 0U;
                            row.probation_ticket_cycles = 0U;
                        }
                    }
                    row.last_miss_at      = now;
                    row.total_recoveries += 1U;
                });
            }
            return;
        }

        // FAULT_UNVERIFIED (NON-REVERTING): 100% SPAX/SPX bond confiscation + Tier-A quarantine!
        (void)consume_ticket_paid_ratio_bps(ticket_id);
        tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
            if (row.context_id == 0ULL) row.context_id = context_id;
            row.status = static_cast<uint8_t>(ticket_status_enum::FAULT_UNVERIFIED);
        });
        if (tm_it != tmeta.end()) {
            tmeta.modify(tm_it, eosio::same_payer, [&](auto& row) {
                row.recovered_by = submitter;
            });
        }
        genmeta_table gmeta(get_self(), get_self().value);
        auto gm_it = gmeta.find(t_it->generator_account.value);
        if (gm_it != gmeta.end()) {
            gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
                row.total_faults += 1U;
            });
        }

        generators_table gens(get_self(), get_self().value);
        auto g_it = gens.find(t_it->generator_account.value);
        genescrow_table escrows(get_self(), get_self().value);
        auto e_it = escrows.find(t_it->generator_account.value);

        const int64_t escrowed_bond = (e_it != escrows.end() && e_it->locked_spx_units > 0LL)
            ? e_it->locked_spx_units
            : 0LL;
        const int64_t staked_bond = (g_it != gens.end())
            ? std::max<int64_t>(0LL, g_it->staked_spx_units)
            : 0LL;
        const int64_t confiscated_bond = std::min(staked_bond, escrowed_bond);

        if (g_it != gens.end()) {
            gens.modify(g_it, eosio::same_payer, [&](auto& row) {
                row.quarantined       = true;
                row.quality_eff_bps   = 0U;
                row.recovery_streak   = 0U;
                row.accepted_in_epoch = 0ULL;
                row.staked_spx_units  = 0LL;
            });
        }
        if (e_it != escrows.end() && confiscated_bond > 0LL) {
            escrows.modify(e_it, eosio::same_payer, [&](auto& row) {
                row.locked_spx_units -= confiscated_bond;
            });
        }
        if (confiscated_bond > 0LL) {
            qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
            const auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
            const eosio::symbol core_sym = resolve_core_symbol(cfg2);
            const int64_t burn_part   = static_cast<int64_t>((static_cast<__uint128_t>(confiscated_bond) * 3000ULL) / 10000ULL);
            const int64_t bounty_part = static_cast<int64_t>((static_cast<__uint128_t>(confiscated_bond) * 2000ULL) / 10000ULL);
            const int64_t treas_part  = confiscated_bond - burn_part - bounty_part;
            if (burn_part > 0LL) {
                eosio::action(
                    eosio::permission_level{get_self(), "active"_n},
                    cfg.spx_token_contract,
                    "retire"_n,
                    std::make_tuple(eosio::asset(burn_part, core_sym), std::string("V4 FAULT_UNVERIFIED 30% bond burn"))
                ).send();
            }
            if (bounty_part > 0LL) {
                eosio::action(
                    eosio::permission_level{get_self(), "active"_n},
                    cfg.spx_token_contract,
                    "transfer"_n,
                    std::make_tuple(get_self(), submitter, eosio::asset(bounty_part, core_sym), std::string("V4 FAULT_UNVERIFIED 20% submitter bounty"))
                ).send();
            }
            if (treas_part > 0LL) {
                eosio::action(
                    eosio::permission_level{get_self(), "active"_n},
                    cfg.spx_token_contract,
                    "transfer"_n,
                    std::make_tuple(get_self(), cfg.treasury_account, eosio::asset(treas_part, core_sym), std::string("V4 FAULT_UNVERIFIED 50% treasury slash"))
                ).send();
            }
        }
        return;
    }

    const bool is_v3 = t_it->encrypted_shamir_shares[0U].size() == V3_ENCRYPTED_SHARE_BYTES;
    std::vector<uint8_t> recon_a0;
    if (is_v3) {
        recon_a0 = reconstruct_shamir_seed_v3(threshold_shares, t_it->vss_commitments, cfg.threshold_t);
        const eosio::checksum256 seed_commit = compute_seed_commitment_v3(recon_a0);
        const eosio::checksum256 commit_chk = compute_ticket_commit_digest_v3(t_it->chip_id, t_it->seq_num, seed_commit);
        eosio::check(commit_chk == t_it->commit_hash, "V3 reconstructed commit_hash mismatch");
    } else {
        recon_a0 = paradice::ristretto::reconstruct_shamir_vss_seed_32b(
            threshold_shares, t_it->vss_commitments, cfg.threshold_t
        );
        const eosio::checksum256 c0_derived(paradice::ristretto::scalarmult_base_bytes(recon_a0.data()));
        eosio::check(c0_derived == t_it->vss_commitments[0U], "reconstructed a_0 does not match C_0");
        const eosio::checksum256 commit_chk = compute_ticket_commit_digest(t_it->chip_id, t_it->seq_num, c0_derived);
        eosio::check(commit_chk == t_it->commit_hash, "reconstructed commit_hash mismatch");
    }

    std::array<uint8_t, 32> ticket_arr{};
    std::memcpy(ticket_arr.data(), recon_a0.data(), 32U);
    (void)consume_ticket_paid_ratio_bps(ticket_id);
    const auto qvals = derive_ticket_qvalues(t_it->chip_id, t_it->seq_num, recon_a0, 5U);
    tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
        if (row.context_id == 0ULL) {
            row.context_id = context_id;
        }
        row.revealed_qvalues    = qvals;
        row.revealed_ticket_32b = eosio::checksum256(ticket_arr);
        row.status              = static_cast<uint8_t>(ticket_status_enum::SLASHED_NONREVEAL);
    });

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(t_it->generator_account.value);
    if (g_it != gens.end()) {
        gens.modify(g_it, eosio::same_payer, [&](auto& row) {
            row.quarantined       = true;
            row.quality_eff_bps   = 0U;
            row.recovery_streak   = 0U;
            row.accepted_in_epoch = 0ULL;
        });
    }
}

bool qrandom_paradice_contract::credit_generator_or_vault_qrc(eosio::name generator, int64_t qrc_units) {
    if (qrc_units <= 0LL) return true;

    bondvaults_table vaults(get_self(), get_self().value);
    auto v_it = vaults.find(generator.value);
    if (v_it != vaults.end() && v_it->total_backed_spax > 0LL) {
        const int64_t op_cut = static_cast<int64_t>(
            (static_cast<__uint128_t>(qrc_units) * static_cast<__uint128_t>(v_it->operator_cut_bps)) / 10000ULL
        );
        const int64_t backer_pool = qrc_units - op_cut;
        const uint64_t delta_e12 = static_cast<uint64_t>(
            (static_cast<__uint128_t>(backer_pool) * 1000000000000ULL) /
            static_cast<__uint128_t>(v_it->total_backed_spax)
        );
        // Reserve ceil(total_backed_spax * delta_e12 / 1e12) <= backer_pool so fractional e12
        // index precision (e.g. 75,000,000 SPAX where 1e12 % S != 0) is never double-credited
        // simultaneously into acc_div_per_spax_e12 and operator_unclaimed_qrc dust!
        const __uint128_t prod_e12 =
            static_cast<__uint128_t>(v_it->total_backed_spax) * static_cast<__uint128_t>(delta_e12);
        const int64_t distributed_est = (prod_e12 == 0U)
            ? 0LL
            : static_cast<int64_t>((prod_e12 + 999999999999ULL) / 1000000000000ULL);
        const int64_t dust = (backer_pool > distributed_est) ? (backer_pool - distributed_est) : 0LL;
        vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
            row.acc_div_per_spax_e12   += delta_e12;
            row.operator_unclaimed_qrc += (op_cut + dust);
        });
        return true;
    }

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "generator missing during QRC credit");
    if (g_it->unclaimed_rewards.symbol != QRC_SYMBOL && g_it->unclaimed_rewards.amount != 0LL) {
        // Trapped legacy balance (pre-migration non-QRC reward never claimed): skip this credit
        // instead of reverting — one unmigrated row must never abort epoch distribute for every
        // generator/guardian/BP. The caller carries the skipped share forward in the pool, and the
        // operator clears the trap at any time with a single claimreward.
        return false;
    }
    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        if (row.unclaimed_rewards.symbol != QRC_SYMBOL) {
            row.unclaimed_rewards = eosio::asset(qrc_units, QRC_SYMBOL);
        } else {
            row.unclaimed_rewards.amount += qrc_units;
        }
    });
    return true;
}

void qrandom_paradice_contract::note_generator_ticket_activity(
    eosio::name           owner,
    eosio::time_point_sec now,
    bool                  became_available,
    bool                  revealed
) {
    genactivity_table gact(get_self(), get_self().value);
    auto ga_it = gact.find(owner.value);
    if (ga_it == gact.end()) {
        gact.emplace(get_self(), [&](auto& row) {
            row.owner = owner;
            if (became_available) {
                row.last_available_at = now;
                row.available_tickets = 1ULL;
            }
            if (revealed) {
                row.last_revealed_at = now;
                row.revealed_tickets = 1ULL;
            }
        });
    } else {
        gact.modify(ga_it, get_self(), [&](auto& row) {
            if (became_available) {
                row.last_available_at  = now;
                row.available_tickets += 1ULL;
            }
            if (revealed) {
                row.last_revealed_at  = now;
                row.revealed_tickets += 1ULL;
            }
        });
    }
}

namespace {

size_t sample_unbiased_index_u64_local(
    const std::array<uint8_t, 32>& seed_32b,
    uint32_t                       step,
    size_t                         modulus_m
) {
    eosio::check(modulus_m > 0U, "sample_unbiased_index_u64_local requires positive modulus");
    if (modulus_m == 1U) {
        return 0U;
    }
    const uint64_t m = static_cast<uint64_t>(modulus_m);
    const uint64_t rem_2p64 = (UINT64_MAX - m + 1ULL) % m;
    const uint64_t max_accept_inclusive = UINT64_MAX - rem_2p64;
    for (uint32_t attempt = 0U; attempt < 256U; ++attempt) {
        uint8_t buf[40U] = {0U};
        std::memcpy(buf, seed_32b.data(), 32U);
        buf[32U] = static_cast<uint8_t>(step & 0xFFU);
        buf[33U] = static_cast<uint8_t>((step >> 8U) & 0xFFU);
        buf[34U] = static_cast<uint8_t>((step >> 16U) & 0xFFU);
        buf[35U] = static_cast<uint8_t>((step >> 24U) & 0xFFU);
        buf[36U] = static_cast<uint8_t>(attempt & 0xFFU);
        buf[37U] = static_cast<uint8_t>((attempt >> 8U) & 0xFFU);
        buf[38U] = static_cast<uint8_t>((attempt >> 16U) & 0xFFU);
        buf[39U] = static_cast<uint8_t>((attempt >> 24U) & 0xFFU);
        const auto h = eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf)).extract_as_byte_array();
        uint64_t r64 = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            r64 |= (static_cast<uint64_t>(h[b]) << (8U * b));
        }
        if (rem_2p64 == 0ULL || r64 <= max_accept_inclusive) {
            return static_cast<size_t>(r64 % m);
        }
    }
    eosio::check(false, "zero-bias La Fortuna rejection sampling exhausted 256 attempts");
    return 0U;
}

} // namespace

bool qrandom_paradice_contract::is_bonded_guardian(
    const qrandom_config& cfg,
    eosio::name           guardian
) const {
    spaxgate_singleton sgate_tbl(get_self(), get_self().value);
    if (!sgate_tbl.exists()) {
        return true;
    }
    const auto sgate = sgate_tbl.get();
    if (!sgate.enforce_guardian_spax_bond || sgate.min_guardian_spax_units <= 0LL) {
        return true;
    }
    if (guardian == cfg.admin_account || guardian == cfg.verifier_account || guardian == get_self()) {
        return true;
    }

    int64_t total_bond_units = 0LL;
    {
        external::l1_guardians_view_table l1_guards("spade.l1g"_n, "spade.l1g"_n.value);
        for (const auto& g : l1_guards) {
            if (g.operator_account == guardian && g.status == 0U && g.bond_spx > 0LL) {
                total_bond_units += g.bond_spx;
            }
        }
    }
    {
        external::eosio_voters_table voters("eosio"_n, "eosio"_n.value);
        auto v_it = voters.find(guardian.value);
        if (v_it != voters.end() && v_it->staked > 0LL) {
            total_bond_units += v_it->staked;
        }
    }
    return total_bond_units >= sgate.min_guardian_spax_units;
}

void qrandom_paradice_contract::require_bonded_guardian(
    const qrandom_config& cfg,
    eosio::name           guardian
) const {
    eosio::check(
        is_bonded_guardian(cfg, guardian),
        "guardian requires active SPAX bond (>= 50,000.0000 SPAX) in spade.l1g or eosio::voters"
    );
}

int64_t qrandom_paradice_contract::get_bp_own_bond_units(eosio::name bp_account) const {
    int64_t total = 0LL;
    {
        external::eosio_voters_table voters("eosio"_n, "eosio"_n.value);
        auto v_it = voters.find(bp_account.value);
        if (v_it != voters.end() && v_it->staked > 0LL) {
            total = v_it->staked;
        }
    }
    {
        stakerdivs_table sdivs(get_self(), bp_account.value);
        auto sd_it = sdivs.find(bp_account.value);
        if (sd_it != sdivs.end() && sd_it->staked_spax > 0LL) {
            if (sd_it->staked_spax > eosio::asset::max_amount - total) {
                total = eosio::asset::max_amount;
            } else {
                total += sd_it->staked_spax;
            }
        }
    }
    return total;
}

void qrandom_paradice_contract::sync_matured_bp_commission(
    bpstakers_table&                bpst,
    bpstakers_table::const_iterator bp_it,
    eosio::time_point_sec           now
) {
    if (bp_it == bpst.end()) {
        return;
    }
    bppoolcfg_table pcfg(get_self(), get_self().value);
    auto pc_it = pcfg.find(bp_it->bp_account.value);
    if (pc_it != pcfg.end() &&
        pc_it->has_pending_commission &&
        now.sec_since_epoch() >= pc_it->commission_effective_at.sec_since_epoch()) {
        const uint16_t next_comm = std::min<uint16_t>(MAX_BP_COMMISSION_BPS, pc_it->pending_commission_bps);
        bpst.modify(bp_it, eosio::same_payer, [&](auto& row) {
            row.commission_bps = next_comm;
        });
        pcfg.modify(pc_it, eosio::same_payer, [](auto& row) {
            row.has_pending_commission  = false;
            row.pending_commission_bps  = 0U;
            row.commission_effective_at = eosio::time_point_sec{};
        });
    }
}

void qrandom_paradice_contract::notify_eosio_bp_votes_changed() const {
    if (eosio::is_account("eosio"_n)) {
        external::eosio_global_singleton gs("eosio"_n, "eosio"_n.value);
        if (gs.exists() && gs.get().savanna_active) {
            eosio::action(
                eosio::permission_level{get_self(), "active"_n},
                "eosio"_n,
                "syncbpvotes"_n,
                std::make_tuple(get_self())
            ).send();
        }
    }
}

bool qrandom_paradice_contract::is_local_amm_migrated() const {
    ammmig_singleton mig_tbl(get_self(), get_self().value);
    if (mig_tbl.exists() && mig_tbl.get().amm_migrated) {
        return true;
    }
    if (get_self() == "qrandom.para"_n) {
        ammstate_singleton amm_tbl(get_self(), get_self().value);
        const auto amm = amm_tbl.get_or_default(amm_state_row{});
        if (!amm.initialized && eosio::is_account("eosio.rex"_n)) {
            external::rex_amm_state_singleton rex_amm("eosio.rex"_n, "eosio.rex"_n.value);
            if (rex_amm.exists() && rex_amm.get().initialized) {
                return true;
            }
        }
    }
    return false;
}

int64_t qrandom_paradice_contract::get_contract_token_balance_units(
    eosio::name   token_contract,
    eosio::symbol sym
) const {
    external::token_accounts_view_table accts(token_contract, get_self().value);
    auto it = accts.find(sym.code().raw());
    if (it == accts.end() || it->balance.symbol != sym || it->balance.amount <= 0LL) {
        return 0LL;
    }
    return it->balance.amount;
}

void qrandom_paradice_contract::reconcile_bp_stake_pool_internal(eosio::name bp_account) const {
    // NOTE (Pre-Mainnet Consensus Decoupling Roadmap): Before Mainnet Genesis, effective BP stake
    // accounting transitions into an `eosio`-owned ledger updated via bounded authenticated push actions
    // so consensus producer selection never deserializes an upgradeable application contract table.
    bpstakers_table bpst(get_self(), get_self().value);
    auto bp_it = bpst.find(bp_account.value);
    stakerdivs_table sdivs(get_self(), bp_account.value);

    int64_t sum_stakers = 0LL;
    for (auto it = sdivs.begin(); it != sdivs.end(); ++it) {
        eosio::check(
            it->staked_spax >= 0LL && it->staked_spax <= SPAX_SUPPLY_CEILING_UNITS - sum_stakers,
            "BP stakerdivs row negative or exceeds SPAX_SUPPLY_CEILING_UNITS"
        );
        sum_stakers += it->staked_spax;
    }
    if (bp_it == bpst.end()) {
        eosio::check(sum_stakers == 0LL, "BP stakerdivs non-zero while bpstakers pool row missing");
        return;
    }
    eosio::check(
        bp_it->total_staked_spax >= 0LL && bp_it->total_staked_spax <= SPAX_SUPPLY_CEILING_UNITS,
        "BP bpstakers.total_staked_spax negative or exceeds SPAX_SUPPLY_CEILING_UNITS"
    );
    eosio::check(
        bp_it->total_staked_spax == sum_stakers,
        "BP stake pool invariant violated: bpstakers.total_staked_spax != sum(stakerdivs.staked_spax)"
    );
}

void qrandom_paradice_contract::require_audit_authority(
    const qrandom_config& cfg,
    eosio::name           caller
) const {
    require_auth(caller);
    eosio::check(
        caller == get_self() ||
        caller == cfg.admin_account ||
        caller == cfg.verifier_account ||
        caller == "eosio"_n,
        "audit action requires admin, verifier, or system authority"
    );
}

void qrandom_paradice_contract::auditbpstake(eosio::name caller, eosio::name bp_account) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_audit_authority(cfg, caller);

    if (bp_account != eosio::name{}) {
        reconcile_bp_stake_pool_internal(bp_account);
        return;
    }
    bpstakers_table bpst(get_self(), get_self().value);
    for (auto it = bpst.begin(); it != bpst.end(); ++it) {
        reconcile_bp_stake_pool_internal(it->bp_account);
    }
}

void qrandom_paradice_contract::compute_qrandom_liabilities_internal(
    const qrandom_config& cfg,
    const qrand_cfg2_row& cfg2,
    bool                  include_local_amm,
    __uint128_t&          out_liab_spax,
    __uint128_t&          out_liab_qrc,
    bool                  require_all_credits_backed
) const {
    ammstate_singleton amm_tbl(get_self(), get_self().value);
    const auto amm = amm_tbl.get_or_default(amm_state_row{});
    if (is_local_amm_migrated()) {
        eosio::check(
            !amm.initialized && amm.qrc_reserve == 0LL && amm.spax_reserve == 0LL && amm.total_lp_shares == 0LL,
            "auditsolv failed: migrated local AMM holds non-zero state"
        );
    }

    __uint128_t liab_spax = (include_local_amm && amm.initialized && amm.spax_reserve > 0LL)
        ? static_cast<__uint128_t>(amm.spax_reserve)
        : 0U;
    __uint128_t liab_qrc  = (include_local_amm && amm.initialized && amm.qrc_reserve > 0LL)
        ? static_cast<__uint128_t>(amm.qrc_reserve)
        : 0U;

    if (cfg2.ramfee_bp_symbol == SPAX_SYMBOL && cfg2.ramfee_bp_pool_units > 0LL) {
        liab_spax += static_cast<__uint128_t>(cfg2.ramfee_bp_pool_units);
    }
    if (cfg2.migrated_to_qrc && cfg.epoch_fee_pool_units > 0LL) {
        liab_qrc += static_cast<__uint128_t>(cfg.epoch_fee_pool_units);
    }
    if (cfg2.bootstrap_reserve_units > 0LL) {
        liab_qrc += static_cast<__uint128_t>(cfg2.bootstrap_reserve_units);
    }

    // 1. BP staker pools, stakerdivs (settled + pending dividends), and 72h bpunbonds
    bpstakers_table bpst(get_self(), get_self().value);
    for (auto bit = bpst.begin(); bit != bpst.end(); ++bit) {
        reconcile_bp_stake_pool_internal(bit->bp_account);
        eosio::check(bit->unclaimed_bp_spax >= 0LL && bit->unclaimed_bp_qrc >= 0LL, "auditsolv: negative BP unclaimed");
        liab_spax += static_cast<__uint128_t>(bit->total_staked_spax) + static_cast<__uint128_t>(bit->unclaimed_bp_spax);
        liab_qrc  += static_cast<__uint128_t>(bit->unclaimed_bp_qrc);

        stakerdivs_table sdivs(get_self(), bit->bp_account.value);
        for (auto sit = sdivs.begin(); sit != sdivs.end(); ++sit) {
            eosio::check(sit->unclaimed_spax >= 0LL && sit->unclaimed_qrc >= 0LL, "auditsolv: negative stakerdivs unclaimed");
            liab_spax += static_cast<__uint128_t>(sit->unclaimed_spax);
            liab_qrc  += static_cast<__uint128_t>(sit->unclaimed_qrc);
            if (sit->staked_spax > 0LL) {
                if (bit->acc_div_per_spax_e12 > sit->div_debt_e12) {
                    const __uint128_t dq = static_cast<__uint128_t>(bit->acc_div_per_spax_e12 - sit->div_debt_e12);
                    liab_qrc += (static_cast<__uint128_t>(sit->staked_spax) * dq) / 1000000000000ULL;
                }
                if (bit->acc_spax_div_e12 > sit->spax_debt_e12) {
                    const __uint128_t ds = static_cast<__uint128_t>(bit->acc_spax_div_e12 - sit->spax_debt_e12);
                    liab_spax += (static_cast<__uint128_t>(sit->staked_spax) * ds) / 1000000000000ULL;
                }
            }
        }

        bpunbonds_table ubs(get_self(), bit->bp_account.value);
        for (auto uit = ubs.begin(); uit != ubs.end(); ++uit) {
            eosio::check(uit->unbonding_spax >= 0LL, "auditsolv: negative bpunbonds row");
            liab_spax += static_cast<__uint128_t>(uit->unbonding_spax);
        }
    }

    // 2. 80/20 Stick Bond Vaults & Backers (backed_spax reconciliation + unbonding + operator/backer QRC)
    bondvaults_table vaults(get_self(), get_self().value);
    for (auto vit = vaults.begin(); vit != vaults.end(); ++vit) {
        eosio::check(vit->total_backed_spax >= 0LL && vit->operator_unclaimed_qrc >= 0LL, "auditsolv: negative bondvault");
        liab_spax += static_cast<__uint128_t>(vit->total_backed_spax);
        liab_qrc  += static_cast<__uint128_t>(vit->operator_unclaimed_qrc);

        int64_t sum_backed = 0LL;
        bondbackers_table bkrs(get_self(), vit->stick_owner.value);
        for (auto kit = bkrs.begin(); kit != bkrs.end(); ++kit) {
            eosio::check(
                kit->backed_spax >= 0LL && kit->backed_spax <= SPAX_SUPPLY_CEILING_UNITS - sum_backed &&
                kit->unbond_requested_spax >= 0LL && kit->unclaimed_qrc >= 0LL,
                "auditsolv: invalid bondbackers row"
            );
            sum_backed += kit->backed_spax;
            liab_spax  += static_cast<__uint128_t>(kit->unbond_requested_spax);
            liab_qrc   += static_cast<__uint128_t>(kit->unclaimed_qrc);
            if (kit->backed_spax > 0LL && vit->acc_div_per_spax_e12 > kit->div_debt_e12) {
                const __uint128_t dv = static_cast<__uint128_t>(vit->acc_div_per_spax_e12 - kit->div_debt_e12);
                liab_qrc += (static_cast<__uint128_t>(kit->backed_spax) * dv) / 1000000000000ULL;
            }
        }
        eosio::check(sum_backed == vit->total_backed_spax, "auditsolv: bondvaults.total_backed_spax != sum(bondbackers.backed_spax)");
    }

    // 3. Generator SPAX escrows (`genescrow`) & QRC unclaimed generator/validator/guardian/jackpot pools
    genescrow_table genesc(get_self(), get_self().value);
    for (auto eit = genesc.begin(); eit != genesc.end(); ++eit) {
        eosio::check(eit->available_spx_units >= 0LL && eit->locked_spx_units >= 0LL, "auditsolv: negative genescrow");
        if (cfg2.migrated_to_spax) {
            liab_spax += static_cast<__uint128_t>(eit->available_spx_units) + static_cast<__uint128_t>(eit->locked_spx_units);
        }
    }

    generators_table gens(get_self(), get_self().value);
    for (auto git = gens.begin(); git != gens.end(); ++git) {
        if (git->unclaimed_rewards.symbol == QRC_SYMBOL && git->unclaimed_rewards.amount > 0LL) {
            liab_qrc += static_cast<__uint128_t>(git->unclaimed_rewards.amount);
        } else if (git->unclaimed_rewards.symbol == SPAX_SYMBOL && git->unclaimed_rewards.amount > 0LL) {
            liab_spax += static_cast<__uint128_t>(git->unclaimed_rewards.amount);
        }
    }

    validators_table vals(get_self(), get_self().value);
    for (auto vit = vals.begin(); vit != vals.end(); ++vit) {
        if (vit->unclaimed_rewards.symbol == QRC_SYMBOL && vit->unclaimed_rewards.amount > 0LL) {
            liab_qrc += static_cast<__uint128_t>(vit->unclaimed_rewards.amount);
        } else if (vit->unclaimed_rewards.symbol == SPAX_SYMBOL && vit->unclaimed_rewards.amount > 0LL) {
            liab_spax += static_cast<__uint128_t>(vit->unclaimed_rewards.amount);
        }
    }

    jackpots_table jps(get_self(), get_self().value);
    for (auto jit = jps.begin(); jit != jps.end(); ++jit) {
        eosio::check(jit->pool_qrc_units >= 0LL, "auditsolv: negative jackpot pool");
        liab_qrc += static_cast<__uint128_t>(jit->pool_qrc_units);
    }

    guardrewards_table grews(get_self(), get_self().value);
    for (auto rit = grews.begin(); rit != grews.end(); ++rit) {
        eosio::check(rit->unclaimed_qrc_units >= 0LL, "auditsolv: negative guardrewards");
        liab_qrc += static_cast<__uint128_t>(rit->unclaimed_qrc_units);
    }

    // 4. Credit backing & escrows (`credledger` + bidirectional `credits` reconciliation):
    //    `consumecred` / `debit_credits_and_accrue_fee` already decrements `backed_*` by the consumed
    //    slice and separately increments cumulative `burned_*` — count remaining `backed_*` DIRECTLY
    //    (NEVER subtract `burned_*`), validate all fields >= 0, and verify zero unbacked `credits` rows.
    const eosio::time_point_sec now = now_sec();
    credits_table    creds(get_self(), get_self().value);
    credledger_table cled(get_self(), get_self().value);
    for (auto cit = cled.begin(); cit != cled.end(); ++cit) {
        eosio::check(
            cit->available_spx_escrow_units >= 0LL &&
            cit->available_qrng_escrow_units >= 0LL &&
            cit->backed_spx_units >= 0LL &&
            cit->backed_qrng_units >= 0LL &&
            cit->burned_spx_on_use_units >= 0LL &&
            cit->burned_qrng_on_use_units >= 0LL,
            "auditsolv: negative credledger field"
        );
        eosio::check(
            cit->purchased_credits >= cit->consumed_paid_credits,
            "auditsolv: credledger consumed_paid_credits > purchased_credits"
        );
        const uint64_t rem_paid = cit->purchased_credits - cit->consumed_paid_credits;
        if (rem_paid == 0ULL) {
            eosio::check(
                cit->backed_spx_units == 0LL && cit->backed_qrng_units == 0LL,
                "auditsolv: credledger zero remaining credits holds stranded backing"
            );
        } else {
            auto cr_it = creds.find(cit->owner.value);
            eosio::check(cr_it != creds.end(), "auditsolv: credledger active paid credits missing credits row");
            const bool legacy_expired =
                (cr_it->expires_at.sec_since_epoch() > 0U) &&
                (now.sec_since_epoch() >= cr_it->expires_at.sec_since_epoch());
            if (!legacy_expired) {
                eosio::check(
                    cr_it->balance_credits == rem_paid,
                    "auditsolv: credits.balance_credits != credledger remaining paid credits"
                );
            }
            eosio::check(
                cit->backed_spx_units > 0LL || cit->backed_qrng_units > 0LL,
                "auditsolv: credledger positive paid credits has zero backing"
            );
        }

        if (cfg2.migrated_to_spax) {
            liab_spax += static_cast<__uint128_t>(cit->available_spx_escrow_units) +
                         static_cast<__uint128_t>(cit->backed_spx_units);
        }
        if (cfg2.migrated_to_qrc) {
            liab_qrc += static_cast<__uint128_t>(cit->available_qrng_escrow_units) +
                        static_cast<__uint128_t>(cit->backed_qrng_units);
        }
    }

    // On post-cutover migrated deployments (`migrated_to_spax || migrated_to_qrc`), 100% of active
    // paid `credits` rows MUST carry a matching `credledger` backing row (any pre-credledger legacy
    // paid credit row must be migrated via `backfillcred` with real token custody before `auditsolv`).
    // Unmigrated legacy pre-cutover instances (`!migrated_to_spax && !migrated_to_qrc`) allow pre-credledger
    // rows consistent with `debit_credits_and_accrue_fee`.
    const bool enforce_credledger_backing = require_all_credits_backed && (cfg2.migrated_to_spax || cfg2.migrated_to_qrc);
    for (auto cr_it = creds.begin(); cr_it != creds.end(); ++cr_it) {
        eosio::check(
            cr_it->lifetime_issued >= cr_it->lifetime_redeemed,
            "auditsolv: credits.lifetime_redeemed > lifetime_issued"
        );
        const bool legacy_expired =
            (cr_it->expires_at.sec_since_epoch() > 0U) &&
            (now.sec_since_epoch() >= cr_it->expires_at.sec_since_epoch());
        if (!legacy_expired && cr_it->balance_credits > 0ULL && enforce_credledger_backing) {
            auto cl_it = cled.find(cr_it->owner.value);
            eosio::check(
                cl_it != cled.end() &&
                cl_it->purchased_credits >= cl_it->consumed_paid_credits &&
                (cl_it->purchased_credits - cl_it->consumed_paid_credits) == cr_it->balance_credits,
                "auditsolv: unbacked or mismatched paid credits row missing matching credledger backing (use backfillcred)"
            );
        }
    }

    out_liab_spax = liab_spax;
    out_liab_qrc  = liab_qrc;
}

void qrandom_paradice_contract::auditsolv(eosio::name caller) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_audit_authority(cfg, caller);

    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    const auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});

    __uint128_t liab_spax = 0U;
    __uint128_t liab_qrc  = 0U;
    compute_qrandom_liabilities_internal(cfg, cfg2, true, liab_spax, liab_qrc);

    const __uint128_t bal_spax = static_cast<__uint128_t>(
        get_contract_token_balance_units(cfg.spx_token_contract, SPAX_SYMBOL)
    );
    const __uint128_t bal_qrc = static_cast<__uint128_t>(
        get_contract_token_balance_units(cfg.token_contract, QRC_SYMBOL)
    );
    eosio::check(
        bal_spax >= liab_spax,
        "auditsolv shortfall: qrandom.para SPAX token balance < aggregate BP stake + vaults + genescrow + credledger liabilities"
    );
    eosio::check(
        bal_qrc >= liab_qrc,
        "auditsolv shortfall: qrandom.para QRC token balance < aggregate rewards + jackpots + reserve + credledger liabilities"
    );
}

void qrandom_paradice_contract::backfillcred(
    eosio::name caller,
    eosio::name owner,
    int64_t     backed_qrc_units,
    int64_t     backed_spax_units
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        caller == get_self() || caller == cfg.admin_account,
        "backfillcred requires admin_account or contract authority"
    );

    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    const auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});

    eosio::check(
        backed_qrc_units >= 0LL && backed_qrc_units <= eosio::asset::max_amount &&
        backed_spax_units >= 0LL && backed_spax_units <= eosio::asset::max_amount &&
        (backed_qrc_units > 0LL || backed_spax_units > 0LL),
        "backfillcred requires positive backed_qrc_units or backed_spax_units"
    );
    if (backed_qrc_units > 0LL) {
        eosio::check(cfg2.migrated_to_qrc, "backfillcred QRC backing requires migrated_to_qrc");
    }
    if (backed_spax_units > 0LL) {
        eosio::check(cfg2.migrated_to_spax, "backfillcred SPAX backing requires migrated_to_spax");
    }

    const eosio::time_point_sec now = now_sec();
    credits_table creds(get_self(), get_self().value);
    auto cr_it = creds.find(owner.value);
    eosio::check(cr_it != creds.end(), "backfillcred: credits row not found for owner");
    const bool legacy_expired =
        (cr_it->expires_at.sec_since_epoch() > 0U) &&
        (now.sec_since_epoch() >= cr_it->expires_at.sec_since_epoch());
    eosio::check(
        !legacy_expired && cr_it->balance_credits > 0ULL,
        "backfillcred: credits row has zero active balance"
    );

    credledger_table cled(get_self(), get_self().value);
    eosio::check(
        cled.find(owner.value) == cled.end(),
        "backfillcred: owner already has a credledger row"
    );

    // Strict Check-Effects solvency verification BEFORE emplacing into credledger:
    // pass `require_all_credits_backed = false` so multiple legacy unbacked `credits` rows can be
    // migrated sequentially one-by-one while still verifying total contract token custody covers
    // every existing backed liability + this owner's new backing (`auditsolv` continues enforcing
    // `require_all_credits_backed = true` until 100% of legacy rows are backfilled).
    __uint128_t liab_spax = 0U;
    __uint128_t liab_qrc  = 0U;
    compute_qrandom_liabilities_internal(cfg, cfg2, true, liab_spax, liab_qrc, false);
    if (cfg2.migrated_to_spax) {
        liab_spax += static_cast<__uint128_t>(backed_spax_units);
    }
    if (cfg2.migrated_to_qrc) {
        liab_qrc += static_cast<__uint128_t>(backed_qrc_units);
    }
    const __uint128_t bal_spax = static_cast<__uint128_t>(
        get_contract_token_balance_units(cfg.spx_token_contract, SPAX_SYMBOL)
    );
    const __uint128_t bal_qrc = static_cast<__uint128_t>(
        get_contract_token_balance_units(cfg.token_contract, QRC_SYMBOL)
    );
    eosio::check(
        bal_spax >= liab_spax && bal_qrc >= liab_qrc,
        "backfillcred shortfall: contract token custody insufficient to cover backfilled credit liabilities"
    );

    cled.emplace(get_self(), [&](auto& row) {
        row.owner                       = owner;
        row.available_qrng_escrow_units = 0LL;
        row.available_spx_escrow_units  = 0LL;
        row.backed_qrng_units           = backed_qrc_units;
        row.backed_spx_units            = backed_spax_units;
        row.burned_qrng_on_use_units    = 0LL;
        row.burned_spx_on_use_units     = 0LL;
        row.purchased_credits           = cr_it->balance_credits;
        row.consumed_paid_credits       = 0ULL;
    });
}

uint32_t qrandom_paradice_contract::tally_expired_pending_committees_internal(
    const qrandom_config& cfg,
    eosio::time_point_sec now,
    uint32_t              max_tickets
) {
    (void)cfg;
    if (max_tickets == 0U) {
        return 0U;
    }
    guardcfg_singleton gcfg_tbl(get_self(), get_self().value);
    const auto gcfg = gcfg_tbl.get_or_default(guardian_committee_cfg_row{});
    guardcfg2_singleton gcfg2_tbl(get_self(), get_self().value);
    const auto gcfg2 = gcfg2_tbl.get_or_default(guardian_committee_cfg2_row{});
    const uint8_t miss_cap = std::max<uint8_t>(1U, gcfg.miss_exclude_threshold);
    const uint32_t excl_sec = (gcfg.exclusion_cooldown_sec > 0U) ? gcfg.exclusion_cooldown_sec : 300U;
    const uint32_t max_excl_sec = (gcfg2.max_exclusion_cooldown_sec > 0U) ? gcfg2.max_exclusion_cooldown_sec : 7200U;

    auto compute_scaled_cooldown_sec = [&](uint8_t consecutive_misses) noexcept -> uint32_t {
        const uint8_t excess = (consecutive_misses >= miss_cap)
            ? static_cast<uint8_t>(consecutive_misses - miss_cap)
            : 0U;
        uint64_t scaled = static_cast<uint64_t>(excl_sec);
        if (excess >= 9U) {
            scaled = std::min<uint64_t>(
                static_cast<uint64_t>(max_excl_sec),
                24ULL * static_cast<uint64_t>(excl_sec)
            );
        } else if (excess >= 3U) {
            scaled = std::min<uint64_t>(
                static_cast<uint64_t>(max_excl_sec),
                6ULL * static_cast<uint64_t>(excl_sec)
            );
        }
        if (scaled > 604800ULL) {
            scaled = 604800ULL;
        }
        return static_cast<uint32_t>(scaled);
    };

    entropytickets_table tickets(get_self(), get_self().value);
    ticketmeta_table     tmeta(get_self(), get_self().value);
    tktcommittee_table   tcomm(get_self(), get_self().value);
    guardmeta_table      gmeta(get_self(), get_self().value);

    const uint8_t pend_st = static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY);
    auto by_st = tickets.get_index<"bystatus"_n>();

    std::vector<uint64_t> expired_tids;
    expired_tids.reserve(std::min<uint32_t>(max_tickets, 16U));
    uint32_t scanned = 0U;
    for (auto it = by_st.lower_bound(static_cast<uint64_t>(pend_st));
         it != by_st.end() && it->status == pend_st && expired_tids.size() < max_tickets && scanned < 64U;
         ++it, ++scanned) {
        auto tm_it = tmeta.find(it->ticket_id);
        const bool is_v4 = (tm_it != tmeta.end() && tm_it->ticket_format_ver == 4U) ||
                           (!it->encrypted_shamir_shares.empty() &&
                            it->encrypted_shamir_shares[0U].size() == V4_ENCRYPTED_SHARE_BYTES);
        const uint32_t ttl = is_v4 ? V4_TICKET_PENDING_TTL_SEC : TICKET_PENDING_TTL_SEC;
        if (now.sec_since_epoch() > it->committed_at.sec_since_epoch() + ttl) {
            expired_tids.push_back(it->ticket_id);
        }
    }

    for (uint64_t tid : expired_tids) {
        auto t_it = tickets.find(tid);
        if (t_it == tickets.end() || t_it->status != pend_st) {
            continue;
        }
        auto tc_it = tcomm.find(tid);
        if (tc_it != tcomm.end() && !tc_it->misses_tallied) {
            for (const auto& g : tc_it->committee) {
                bool did_ack = false;
                for (const auto& acked : t_it->acked_guardians) {
                    if (acked == g) {
                        did_ack = true;
                        break;
                    }
                }
                if (did_ack) {
                    continue;
                }
                auto gm_it = gmeta.find(g.value);
                if (gm_it == gmeta.end()) {
                    const bool excl_now = (1U >= miss_cap);
                    const uint32_t cd_sec = excl_now ? compute_scaled_cooldown_sec(1U) : 0U;
                    gmeta.emplace(get_self(), [&](auto& row) {
                        row.guardian                = g;
                        row.operator_group_id       = g;
                        row.active                  = true;
                        row.consecutive_missed_acks = 1U;
                        row.auto_excluded           = excl_now;
                        if (excl_now) {
                            row.excluded_until = eosio::time_point_sec(now.sec_since_epoch() + cd_sec);
                        }
                    });
                } else {
                    gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
                        if (row.consecutive_missed_acks < 255U) {
                            row.consecutive_missed_acks = static_cast<uint8_t>(row.consecutive_missed_acks + 1U);
                        }
                        if (row.consecutive_missed_acks >= miss_cap) {
                            const uint32_t cd_sec = compute_scaled_cooldown_sec(row.consecutive_missed_acks);
                            const uint32_t next_until = now.sec_since_epoch() + cd_sec;
                            row.auto_excluded  = true;
                            row.excluded_until = eosio::time_point_sec(
                                std::max<uint32_t>(row.excluded_until.sec_since_epoch(), next_until)
                            );
                        }
                    });
                }
            }
            tcomm.modify(tc_it, eosio::same_payer, [](auto& row) {
                row.misses_tallied = true;
            });
        }
        tickets.modify(t_it, eosio::same_payer, [](auto& row) {
            row.status = static_cast<uint8_t>(ticket_status_enum::EXPIRED);
        });
    }
    return static_cast<uint32_t>(expired_tids.size());
}

std::vector<eosio::name> qrandom_paradice_contract::select_ticket_committee(
    const qrandom_config& cfg,
    eosio::name           generator,
    uint64_t              chip_id,
    uint64_t              seq_num,
    eosio::time_point_sec now,
    bool                  use_v2
) const {
    guardcfg_singleton gcfg_tbl(get_self(), get_self().value);
    const auto gcfg = gcfg_tbl.get_or_default(guardian_committee_cfg_row{});
    guardcfg2_singleton gcfg2_tbl(get_self(), get_self().value);
    const auto gcfg2 = gcfg2_tbl.get_or_default(guardian_committee_cfg2_row{});
    const uint8_t bft_min = static_cast<uint8_t>(2U * static_cast<uint16_t>(cfg.threshold_t) - 1U);
    const size_t target_n = std::max<size_t>(bft_min, static_cast<size_t>(gcfg.committee_size_n));

    validators_table vals(get_self(), get_self().value);
    valkeys_table    vkeys(get_self(), get_self().value);
    guardmeta_table  gmeta(get_self(), get_self().value);
    size_t vkeys_cnt = 0U;
    for (auto vk_it = vkeys.begin(); vk_it != vkeys.end(); ++vk_it) {
        ++vkeys_cnt;
    }
    const bool require_vkey = (vkeys_cnt >= target_n);

    struct g_cand {
        eosio::name guardian;
        eosio::name grp;
        bool        excluded;
    };
    std::vector<g_cand> live_pool;
    std::vector<g_cand> excl_fallback;

    for (auto v_it = vals.begin(); v_it != vals.end(); ++v_it) {
        const eosio::name g = v_it->producer;
        if (require_vkey && vkeys.find(g.value) == vkeys.end()) {
            continue;
        }
        if (!is_bonded_guardian(cfg, g)) {
            continue;
        }
        auto gm_it = gmeta.find(g.value);
        if (gm_it != gmeta.end() && !gm_it->active) {
            continue;
        }
        const eosio::name grp = (gm_it != gmeta.end() && gm_it->operator_group_id != eosio::name{})
            ? gm_it->operator_group_id
            : g;
        const bool is_excl = (gm_it != gmeta.end() && gm_it->auto_excluded &&
                              now.sec_since_epoch() < gm_it->excluded_until.sec_since_epoch());
        if (!is_excl) {
            live_pool.push_back({g, grp, false});
        } else {
            excl_fallback.push_back({g, grp, true});
        }
    }

    if (live_pool.size() < target_n && !excl_fallback.empty()) {
        for (const auto& fb : excl_fallback) {
            live_pool.push_back(fb);
            if (live_pool.size() >= target_n) {
                break;
            }
        }
    }

    if (live_pool.size() <= target_n) {
        std::vector<eosio::name> out;
        out.reserve(live_pool.size());
        for (const auto& c : live_pool) {
            out.push_back(c.guardian);
        }
        std::sort(out.begin(), out.end());
        return out;
    }

    genmeta_table gmeta_gen(get_self(), get_self().value);
    auto gm_gen_it = gmeta_gen.find(generator.value);
    const uint64_t next_ticket_seq = ((gm_gen_it != gmeta_gen.end()) ? gm_gen_it->last_ticket_seq : 0ULL) + 1ULL;
    const eosio::name gen_grp = (gm_gen_it != gmeta_gen.end() && gm_gen_it->operator_group_id != eosio::name{})
        ? gm_gen_it->operator_group_id
        : generator;

    static constexpr char GC_TAG_V1[] = "SP8DE_GUARD_COMM_V1"; // 19 bytes
    static constexpr char GC_TAG_V2[] = "SP8DE_GUARD_COMM_V2"; // 19 bytes
    uint8_t seed_buf[19U + 32U + 8U + 8U + 8U + 8U] = {0U};
    std::memcpy(seed_buf, use_v2 ? GC_TAG_V2 : GC_TAG_V1, 19U);
    const auto cid_arr = cfg.chain_id.extract_as_byte_array();
    std::memcpy(seed_buf + 19U, cid_arr.data(), 32U);
    write_le64_local(seed_buf + 51U, cfg.current_epoch_id);
    write_le64_local(seed_buf + 59U, generator.value);
    write_le64_local(seed_buf + 67U, chip_id);
    write_le64_local(seed_buf + 75U, use_v2 ? next_ticket_seq : seq_num);
    const auto sel_seed = eosio::sha256(reinterpret_cast<const char*>(seed_buf), sizeof(seed_buf)).extract_as_byte_array();

    const uint8_t grp_cap = std::max<uint8_t>(1U, gcfg.max_per_operator_group);
    struct grp_tally { eosio::name grp; uint8_t cnt; };
    std::vector<grp_tally> tallies;
    auto get_grp_cnt = [&](eosio::name grp) -> uint8_t {
        for (const auto& t : tallies) {
            if (t.grp == grp) return t.cnt;
        }
        return 0U;
    };
    auto inc_grp_cnt = [&](eosio::name grp) {
        for (auto& t : tallies) {
            if (t.grp == grp) {
                t.cnt = static_cast<uint8_t>(t.cnt + 1U);
                return;
            }
        }
        tallies.push_back({grp, 1U});
    };

    std::vector<eosio::name> selected;
    selected.reserve(target_n);
    std::vector<g_cand> deferred_by_cap;
    uint32_t step = 0U;

    if (use_v2 && gcfg2.exclude_own_group) {
        std::vector<g_cand> other_grp_pool;
        std::vector<g_cand> own_grp_pool;
        other_grp_pool.reserve(live_pool.size());
        for (const auto& cand : live_pool) {
            if (cand.grp != gen_grp) {
                other_grp_pool.push_back(cand);
            } else {
                own_grp_pool.push_back(cand);
            }
        }

        while (selected.size() < target_n && !other_grp_pool.empty()) {
            const size_t idx = sample_unbiased_index_u64_local(sel_seed, step++, other_grp_pool.size());
            const g_cand picked = other_grp_pool[idx];
            other_grp_pool.erase(other_grp_pool.begin() + static_cast<std::ptrdiff_t>(idx));
            if (get_grp_cnt(picked.grp) < grp_cap) {
                inc_grp_cnt(picked.grp);
                selected.push_back(picked.guardian);
            } else {
                deferred_by_cap.push_back(picked);
            }
        }
        while (selected.size() < target_n && !deferred_by_cap.empty()) {
            const size_t idx = sample_unbiased_index_u64_local(sel_seed, step++, deferred_by_cap.size());
            selected.push_back(deferred_by_cap[idx].guardian);
            deferred_by_cap.erase(deferred_by_cap.begin() + static_cast<std::ptrdiff_t>(idx));
        }
        while (selected.size() < target_n && !own_grp_pool.empty()) {
            const size_t idx = sample_unbiased_index_u64_local(sel_seed, step++, own_grp_pool.size());
            selected.push_back(own_grp_pool[idx].guardian);
            own_grp_pool.erase(own_grp_pool.begin() + static_cast<std::ptrdiff_t>(idx));
        }
    } else {
        while (selected.size() < target_n && !live_pool.empty()) {
            const size_t idx = sample_unbiased_index_u64_local(sel_seed, step++, live_pool.size());
            const g_cand picked = live_pool[idx];
            live_pool.erase(live_pool.begin() + static_cast<std::ptrdiff_t>(idx));
            if (get_grp_cnt(picked.grp) < grp_cap) {
                inc_grp_cnt(picked.grp);
                selected.push_back(picked.guardian);
            } else {
                deferred_by_cap.push_back(picked);
            }
        }

        while (selected.size() < target_n && !deferred_by_cap.empty()) {
            const size_t idx = sample_unbiased_index_u64_local(sel_seed, step++, deferred_by_cap.size());
            selected.push_back(deferred_by_cap[idx].guardian);
            deferred_by_cap.erase(deferred_by_cap.begin() + static_cast<std::ptrdiff_t>(idx));
        }
    }

    std::sort(selected.begin(), selected.end());
    return selected;
}

void qrandom_paradice_contract::record_ticket_committee_internal(
    const qrandom_config& cfg,
    eosio::name           payer,
    uint64_t              ticket_id,
    eosio::name           generator,
    uint64_t              chip_id,
    uint64_t              seq_num,
    size_t                share_count,
    eosio::time_point_sec now
) {
    guardcfg_singleton gcfg_tbl(get_self(), get_self().value);
    if (!gcfg_tbl.exists()) {
        return;
    }
    const auto gcfg = gcfg_tbl.get();
    if (!gcfg.enable_rotating_committees) {
        return;
    }
    const uint8_t bft_min = static_cast<uint8_t>(2U * static_cast<uint16_t>(cfg.threshold_t) - 1U);

    validators_table vals(get_self(), get_self().value);
    std::vector<eosio::name> all_vals;
    for (auto v_it = vals.begin(); v_it != vals.end(); ++v_it) {
        all_vals.push_back(v_it->producer);
    }
    if (all_vals.empty()) {
        return;
    }

    const auto expected = select_ticket_committee(cfg, generator, chip_id, seq_num, now);
    std::vector<eosio::name> comm;
    if (share_count == expected.size()) {
        comm = expected;
    } else if (share_count == all_vals.size()) {
        comm = all_vals;
    } else {
        eosio::check(
            false,
            "encrypted_shamir_shares count must match rotating ticket committee size (n=5) or validators count"
        );
    }

    uint8_t eff_quorum = std::max<uint8_t>(bft_min, gcfg.ack_quorum);
    if (eff_quorum > static_cast<uint8_t>(comm.size())) {
        eff_quorum = static_cast<uint8_t>(comm.size());
    }

    tktcommittee_table tcomm(get_self(), get_self().value);
    auto tc_it = tcomm.find(ticket_id);
    if (tc_it == tcomm.end()) {
        tcomm.emplace(payer, [&](auto& row) {
            row.ticket_id      = ticket_id;
            row.committee      = std::move(comm);
            row.ack_quorum     = eff_quorum;
            row.misses_tallied = false;
        });
    } else {
        tcomm.modify(tc_it, eosio::same_payer, [&](auto& row) {
            row.committee      = std::move(comm);
            row.ack_quorum     = eff_quorum;
            row.misses_tallied = false;
        });
    }
}

void qrandom_paradice_contract::require_consumer_spax_stake(
    const qrandom_config& cfg,
    eosio::name           acct
) const {
    spaxgate_singleton sgate_tbl(get_self(), get_self().value);
    if (!sgate_tbl.exists()) {
        return;
    }
    const auto sgate = sgate_tbl.get();
    if (!sgate.enforce_consumer_spax_stake || sgate.min_consumer_spax_units <= 0LL) {
        return;
    }
    if (acct == get_self() ||
        acct == cfg.admin_account ||
        acct == cfg.verifier_account ||
        acct == cfg.faucet_account ||
        acct == cfg.paradice_contract ||
        acct == "eosio"_n ||
        acct == "spade.roul"_n ||
        acct == "spade.arcade"_n ||
        acct == "spade.bj21"_n ||
        acct == "spade.chess"_n ||
        acct == "spade.poker"_n ||
        acct == "spade.cert"_n ||
        acct == "spade.gov"_n ||
        acct == "spade.guard"_n ||
        acct == "spade.l1g"_n ||
        acct == "spade.htlc"_n ||
        acct == "spade.migr"_n) {
        return;
    }

    int64_t total_staked = 0LL;
    {
        external::eosio_voters_table voters("eosio"_n, "eosio"_n.value);
        auto v_it = voters.find(acct.value);
        if (v_it != voters.end() && v_it->staked > 0LL) {
            total_staked += v_it->staked;
        }
    }
    if (total_staked >= sgate.min_consumer_spax_units) return;

    {
        generators_table gens(get_self(), get_self().value);
        auto g_it = gens.find(acct.value);
        if (g_it != gens.end() && !g_it->quarantined && g_it->staked_spx_units > 0LL) {
            total_staked += g_it->staked_spx_units;
        }
        genescrow_table escrows(get_self(), get_self().value);
        auto e_it = escrows.find(acct.value);
        if (e_it != escrows.end() && e_it->locked_spx_units > 0LL) {
            total_staked = std::max(total_staked, e_it->locked_spx_units);
        }
    }
    if (total_staked >= sgate.min_consumer_spax_units) return;

    {
        bpstakers_table bpst(get_self(), get_self().value);
        for (const auto& bp : bpst) {
            stakerdivs_table sdivs(get_self(), bp.bp_account.value);
            auto sd_it = sdivs.find(acct.value);
            if (sd_it != sdivs.end() && sd_it->staked_spax > 0LL) {
                total_staked += sd_it->staked_spax;
                if (total_staked >= sgate.min_consumer_spax_units) return;
            }
        }
    }
    {
        bondvaults_table vaults(get_self(), get_self().value);
        for (const auto& v : vaults) {
            bondbackers_table backers(get_self(), v.stick_owner.value);
            auto b_it = backers.find(acct.value);
            if (b_it != backers.end() && b_it->backed_spax > 0LL) {
                total_staked += b_it->backed_spax;
                if (total_staked >= sgate.min_consumer_spax_units) return;
            }
        }
    }
    {
        external::l1_guardians_view_table l1_guards("spade.l1g"_n, "spade.l1g"_n.value);
        for (const auto& g : l1_guards) {
            if (g.operator_account == acct && g.status == 0U && g.bond_spx > 0LL) {
                total_staked += g.bond_spx;
                if (total_staked >= sgate.min_consumer_spax_units) return;
            }
        }
    }
    eosio::check(
        total_staked >= sgate.min_consumer_spax_units,
        "account must stake SPAX (CPU/NET, BP, Guardian, or Stick Bond Vault) before purchasing or requesting randomness"
    );
}

std::vector<uint64_t> qrandom_paradice_contract::select_lafortuna_tickets(
    const qrandom_config&     cfg,
    const eosio::checksum256& anchor_32b,
    uint64_t                  assign_seq,
    size_t                    k_count,
    eosio::time_point_sec     now,
    std::vector<uint64_t>&    out_expired_zombies,
    eosio::time_point_sec     max_committed_at
) const {
    struct cand_bucket {
        uint64_t key_hi    = 0ULL;
        uint64_t key_lo    = 0ULL;
        uint64_t ticket_id = 0ULL;
    };

    entropytickets_table tickets(get_self(), get_self().value);
    generators_table gens(get_self(), get_self().value);
    genmeta_table gmeta(get_self(), get_self().value);

    auto by_cs = tickets.get_index<"bychipstatus"_n>();
    const uint8_t avail_st = static_cast<uint8_t>(ticket_status_enum::AVAILABLE);

    std::vector<cand_bucket> group_buckets;
    std::vector<cand_bucket> chip_buckets;
    out_expired_zombies.clear();

    for (auto g_it = gens.begin(); g_it != gens.end(); ++g_it) {
        auto gm_it = gmeta.find(g_it->owner.value);
        const bool eligible_gen = !g_it->quarantined && !(gm_it != gmeta.end() && gm_it->tier != 0U);
        const uint128_t cs_key =
            (static_cast<uint128_t>(avail_st) << 64U) | static_cast<uint128_t>(g_it->chip_id);

        for (auto it = by_cs.lower_bound(cs_key);
             it != by_cs.end() && it->status == avail_st && it->chip_id == g_it->chip_id;
             ++it) {
            if (it->generator_account != g_it->owner) {
                continue;
            }
            if (it->beacon_consumed || it->context_id != 0ULL) {
                continue;
            }
            if (now.sec_since_epoch() > it->reveal_deadline.sec_since_epoch()) {
                if (out_expired_zombies.size() < 64U) {
                    out_expired_zombies.push_back(it->ticket_id);
                }
                continue;
            }
            if (max_committed_at.sec_since_epoch() > 0U &&
                it->committed_at.sec_since_epoch() > max_committed_at.sec_since_epoch()) {
                continue;
            }
            if (!eligible_gen) {
                break;
            }

            const eosio::name grp = (gm_it != gmeta.end() && gm_it->operator_group_id != eosio::name{})
                ? gm_it->operator_group_id
                : g_it->owner;

            bool seen_grp = false;
            for (auto& b : group_buckets) {
                if (b.key_hi == grp.value) {
                    if (it->ticket_id < b.ticket_id) {
                        b.ticket_id = it->ticket_id;
                    }
                    seen_grp = true;
                    break;
                }
            }
            if (!seen_grp) {
                group_buckets.push_back({grp.value, 0ULL, it->ticket_id});
            }

            bool seen_chip = false;
            for (auto& b : chip_buckets) {
                if (b.key_hi == g_it->owner.value || b.key_lo == g_it->chip_id) {
                    if (it->ticket_id < b.ticket_id) {
                        b.key_hi    = g_it->owner.value;
                        b.key_lo    = g_it->chip_id;
                        b.ticket_id = it->ticket_id;
                    }
                    seen_chip = true;
                    break;
                }
            }
            if (!seen_chip) {
                chip_buckets.push_back({g_it->owner.value, g_it->chip_id, it->ticket_id});
            }
            break;
        }
    }

    const size_t min_t = std::max<size_t>(MIN_BEACON_DISTINCT_TICKETS, static_cast<size_t>(cfg.threshold_t));
    if (group_buckets.size() >= min_t) {
        eosio::check(
            k_count <= group_buckets.size(),
            "k_count exceeds distinct active operator groups; cannot force chip-bucket fallback"
        );
    }

    // Prefer distinct operator_group_id buckets; fall back to distinct (generator_account, chip_id) ONLY when < min_t groups exist
    std::vector<cand_bucket> buckets = (group_buckets.size() >= k_count)
        ? std::move(group_buckets)
        : std::move(chip_buckets);

    eosio::check(
        buckets.size() >= k_count,
        "insufficient distinct non-quarantined generator/group AVAILABLE tickets for La Fortuna selection"
    );

    std::sort(buckets.begin(), buckets.end(), [](const cand_bucket& a, const cand_bucket& b) {
        if (a.key_hi != b.key_hi) return a.key_hi < b.key_hi;
        if (a.key_lo != b.key_lo) return a.key_lo < b.key_lo;
        return a.ticket_id < b.ticket_id;
    });

    // Anti-steering La Fortuna selection seed (`62B` preimage, zero caller-chosen inputs):
    //   SHA256("SP8DE_LAFORTUNA_SEL_V2" (22B) || anchor_32b (32B) || le64(assign_seq) (8B))
    static constexpr char SEL_TAG[] = "SP8DE_LAFORTUNA_SEL_V2"; // 22 bytes
    uint8_t seed_buf[22U + 32U + 8U] = {0U};
    std::memcpy(seed_buf, SEL_TAG, 22U);
    const eosio::checksum256 anchor = (anchor_32b != eosio::checksum256{})
        ? anchor_32b
        : cfg.chain_id;
    const auto anc_arr = anchor.extract_as_byte_array();
    std::memcpy(seed_buf + 22U, anc_arr.data(), 32U);
    write_le64_local(seed_buf + 54U, assign_seq);
    const auto sel_seed = eosio::sha256(reinterpret_cast<const char*>(seed_buf), sizeof(seed_buf)).extract_as_byte_array();

    std::vector<uint64_t> selected;
    selected.reserve(k_count);
    for (uint32_t step = 0U; step < static_cast<uint32_t>(k_count); ++step) {
        const size_t idx = sample_unbiased_index_u64_local(sel_seed, step, buckets.size());
        selected.push_back(buckets[idx].ticket_id);
        buckets.erase(buckets.begin() + static_cast<std::ptrdiff_t>(idx));
    }
    std::sort(selected.begin(), selected.end());
    return selected;
}

void qrandom_paradice_contract::assignbeacon(
    eosio::name           caller,
    uint64_t              context_id,
    std::vector<uint64_t> ticket_ids,
    eosio::checksum256    context_32b
) {
    require_auth(caller);
    eosio::check(context_id > 0ULL, "beacon context_id must be positive");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    require_consumer_spax_stake(cfg, caller);

    {
        spaxgate_singleton sgate_tbl(get_self(), get_self().value);
        if (sgate_tbl.exists() && sgate_tbl.get().enforce_two_step_reqbeacon) {
            const bool allowed_internal_anchor =
                (caller == cfg.admin_account) ||
                (caller == cfg.verifier_account) ||
                (caller == "qntcrank1111"_n) ||
                (caller == get_self());
            eosio::check(
                allowed_internal_anchor,
                "direct 1-step assignbeacon is retired for external callers; use 2-step reqbeacon -> fulfillreq"
            );
        }
    }

    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    const auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});

    const size_t min_t = std::max<size_t>(MIN_BEACON_DISTINCT_TICKETS, static_cast<size_t>(cfg.threshold_t));
    const eosio::time_point_sec now = now_sec();

    // QRNG-06: Scope `pendbeacons` by `caller.value` so third parties cannot squat `context_id`
    pendbeacons_table pendbeacons(get_self(), caller.value);
    auto existing_pb = pendbeacons.find(context_id);
    if (existing_pb != pendbeacons.end()) {
        const bool stale_pb =
            existing_pb->drawn ||
            (now.sec_since_epoch() >=
             existing_pb->assigned_at.sec_since_epoch() + TICKET_AVAILABLE_TTL_SEC + BEACON_RETENTION_SEC);
        eosio::check(stale_pb, "beacon context_id already assigned for caller");
        pendbeacons.erase(existing_pb);
    }

    const size_t k_target = ticket_ids.empty() ? min_t : ticket_ids.size();
    eosio::check(
        k_target >= min_t && k_target <= MAX_BEACON_TICKETS,
        "assignbeacon requires at least 3 distinct generator tickets"
    );

    lafortunasel_singleton sel_tbl(get_self(), get_self().value);
    auto sel_state = sel_tbl.get_or_default(lafortuna_sel_state_row{});
    const uint64_t assign_seq = sel_state.next_assign_seq++;
    sel_tbl.set(sel_state, get_self());

    const eosio::checksum256 sel_anchor = (cfg2.latest_beacon_digest != eosio::checksum256{})
        ? cfg2.latest_beacon_digest
        : cfg.chain_id;

    std::vector<uint64_t> expired_zombie_ids;
    const std::vector<uint64_t> lafortuna_tids = select_lafortuna_tickets(
        cfg, sel_anchor, assign_seq, k_target, now, expired_zombie_ids
    );

    entropytickets_table tickets(get_self(), get_self().value);
    generators_table gens(get_self(), get_self().value);

    if (ticket_ids.empty()) {
        ticket_ids = lafortuna_tids;
    } else {
        std::vector<eosio::name> gen_owners;
        std::vector<uint64_t>    chip_ids;
        gen_owners.reserve(ticket_ids.size());
        chip_ids.reserve(ticket_ids.size());
        for (size_t i = 0U; i < ticket_ids.size(); ++i) {
            const uint64_t tid = ticket_ids[i];
            for (size_t j = 0U; j < i; ++j) {
                eosio::check(ticket_ids[j] != tid, "duplicate ticket_id in assignbeacon");
            }
            auto t_it = tickets.find(tid);
            eosio::check(t_it != tickets.end(), "beacon ticket not found");
            eosio::check(!t_it->beacon_consumed && t_it->context_id == 0ULL, "ticket already bound or consumed");
            eosio::check(
                t_it->status == static_cast<uint8_t>(ticket_status_enum::AVAILABLE),
                "assignbeacon requires AVAILABLE tickets"
            );
            eosio::check(
                now.sec_since_epoch() <= t_it->reveal_deadline.sec_since_epoch(),
                "AVAILABLE ticket expired before beacon assignment"
            );
            auto g_it = gens.find(t_it->generator_account.value);
            eosio::check(g_it != gens.end() && !g_it->quarantined, "quarantined or unknown generator ticket rejected");
            for (size_t j = 0U; j < gen_owners.size(); ++j) {
                eosio::check(
                    gen_owners[j] != t_it->generator_account,
                    "duplicate generator_account in assignbeacon: tickets must come from distinct generator owners"
                );
                eosio::check(
                    chip_ids[j] != t_it->chip_id,
                    "duplicate chip_id in assignbeacon: tickets must come from distinct QCicada chips"
                );
            }
            gen_owners.push_back(t_it->generator_account);
            chip_ids.push_back(t_it->chip_id);
        }
        eosio::check(
            lafortuna_tids == ticket_ids,
            "assignbeacon ticket_ids must match La Fortuna deterministic photonic selection"
        );
    }

    for (uint64_t zid : expired_zombie_ids) {
        auto z_it = tickets.find(zid);
        if (z_it != tickets.end() &&
            z_it->status == static_cast<uint8_t>(ticket_status_enum::AVAILABLE) &&
            z_it->context_id == 0ULL &&
            now.sec_since_epoch() > z_it->reveal_deadline.sec_since_epoch()) {
            tickets.modify(z_it, eosio::same_payer, [&](auto& row) {
                row.status = static_cast<uint8_t>(ticket_status_enum::EXPIRED);
            });
        }
    }

    // QRNG-06 Economic Gate: Debit `ticket_ids.size()` prepaid non-transferable utility credits from `caller`!
    const uint64_t needed_tickets = static_cast<uint64_t>(ticket_ids.size());
    const auto credit_split = debit_credits_and_accrue_fee(cfg, caller, needed_tickets);
    cfg_tbl.set(cfg, get_self());

    promotkts_table ptks(get_self(), get_self().value);
    if (credit_split.paid_used < needed_tickets) {
        const uint16_t paid_ratio_bps = static_cast<uint16_t>(
            (static_cast<__uint128_t>(credit_split.paid_used) * 10000ULL) /
            static_cast<__uint128_t>(needed_tickets)
        );
        for (uint64_t tid : ticket_ids) {
            auto pt_it = ptks.find(tid);
            if (pt_it == ptks.end()) {
                ptks.emplace(get_self(), [&](auto& row) {
                    row.ticket_id      = tid;
                    row.paid_ratio_bps = paid_ratio_bps;
                });
            } else {
                ptks.modify(pt_it, eosio::same_payer, [&](auto& row) {
                    row.paid_ratio_bps = paid_ratio_bps;
                });
            }
        }
    } else {
        for (uint64_t tid : ticket_ids) {
            auto pt_it = ptks.find(tid);
            if (pt_it != ptks.end()) {
                ptks.erase(pt_it);
            }
        }
    }

    ticketmeta_table tmeta(get_self(), get_self().value);
    for (uint64_t tid : ticket_ids) {
        auto t_it = tickets.find(tid);
        auto tm_it = tmeta.find(tid);
        const bool is_v4 = (tm_it != tmeta.end() && tm_it->ticket_format_ver == 4U) ||
                           (!t_it->encrypted_shamir_shares.empty() &&
                            t_it->encrypted_shamir_shares[0U].size() == V4_ENCRYPTED_SHARE_BYTES);
        const uint32_t rev_win = is_v4 ? V4_TICKET_REVEAL_WINDOW_SEC : TICKET_AVAILABLE_TTL_SEC;
        const eosio::time_point_sec new_deadline(now.sec_since_epoch() + rev_win);
        tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.status          = static_cast<uint8_t>(ticket_status_enum::COMMITTED);
            row.context_id      = context_id;
            row.reveal_deadline = new_deadline;
        });
    }

    pendbeacons.emplace(caller, [&](auto& row) {
        row.context_id  = context_id;
        row.caller      = caller;
        row.ticket_ids  = ticket_ids;
        row.context_32b = context_32b;
        row.assigned_at = now;
        row.drawn       = false;
    });
}

void qrandom_paradice_contract::drawbeacon(
    eosio::name           caller,
    uint64_t              context_id,
    std::vector<uint64_t> ticket_ids,
    eosio::checksum256    context_32b
) {
    require_auth(caller);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    pendbeacons_table pendbeacons(get_self(), caller.value);
    auto pb_it = pendbeacons.find(context_id);
    eosio::check(
        pb_it != pendbeacons.end() && !pb_it->drawn,
        "beacon context_id must be pre-assigned via assignbeacon before drawbeacon"
    );
    eosio::check(pb_it->caller == caller, "drawbeacon caller mismatch with assignbeacon");
    eosio::check(pb_it->context_32b == context_32b, "drawbeacon context_32b mismatch with assignbeacon");
    if (ticket_ids.empty()) {
        ticket_ids = pb_it->ticket_ids;
    } else {
        eosio::check(pb_it->ticket_ids == ticket_ids, "drawbeacon ticket_ids must match assignbeacon binding");
    }

    const size_t min_t = std::max<size_t>(MIN_BEACON_DISTINCT_TICKETS, static_cast<size_t>(cfg.threshold_t));
    eosio::check(
        ticket_ids.size() >= min_t && ticket_ids.size() <= MAX_BEACON_TICKETS,
        "drawbeacon requires at least 3 distinct generator tickets"
    );

    entropytickets_table tickets(get_self(), get_self().value);
    std::vector<uint64_t>           valid_tids;
    std::vector<eosio::name>        gen_owners;
    std::vector<uint64_t>           chip_ids;
    std::vector<eosio::checksum256> ticket_seeds_32b;
    valid_tids.reserve(ticket_ids.size());
    gen_owners.reserve(ticket_ids.size());
    chip_ids.reserve(ticket_ids.size());
    ticket_seeds_32b.reserve(ticket_ids.size());

    for (size_t i = 0U; i < ticket_ids.size(); ++i) {
        const uint64_t tid = ticket_ids[i];
        for (size_t j = 0U; j < i; ++j) {
            eosio::check(ticket_ids[j] != tid, "duplicate ticket_id in drawbeacon");
        }
        auto t_it = tickets.find(tid);
        eosio::check(t_it != tickets.end(), "beacon ticket not found");
        eosio::check(!t_it->beacon_consumed, "ticket already consumed by a prior beacon");
        eosio::check(t_it->context_id == context_id, "ticket context_id mismatch with beacon");
        if (t_it->status == static_cast<uint8_t>(ticket_status_enum::FAULT_UNVERIFIED)) {
            continue; // exclude FAULT_UNVERIFIED ticket without bricking the beacon
        }
        eosio::check(
            t_it->status == static_cast<uint8_t>(ticket_status_enum::REVEALED) ||
            t_it->status == static_cast<uint8_t>(ticket_status_enum::SLASHED_NONREVEAL) ||
            t_it->status == static_cast<uint8_t>(ticket_status_enum::RECOVERED_VERIFIED),
            "beacon ticket must be REVEALED, RECOVERED_VERIFIED, or recovered via recovticket"
        );
        eosio::check(
            t_it->revealed_ticket_32b != eosio::checksum256{},
            "beacon ticket missing 32-byte revealed/recovered entropy"
        );
        for (size_t j = 0U; j < gen_owners.size(); ++j) {
            eosio::check(
                gen_owners[j] != t_it->generator_account,
                "duplicate generator_account in drawbeacon: tickets must come from distinct generator owners"
            );
            eosio::check(
                chip_ids[j] != t_it->chip_id,
                "duplicate chip_id in drawbeacon: tickets must come from distinct QCicada chips"
            );
        }
        valid_tids.push_back(tid);
        gen_owners.push_back(t_it->generator_account);
        chip_ids.push_back(t_it->chip_id);
        ticket_seeds_32b.push_back(t_it->revealed_ticket_32b);
    }

    if (valid_tids.size() < min_t) {
        // Abort beacon after FAULT_UNVERIFIED exclusions dropped below quorum & refund credits
        for (uint64_t tid : ticket_ids) {
            auto t_it = tickets.find(tid);
            if (t_it != tickets.end()) {
                tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
                    row.beacon_consumed = true;
                });
            }
        }
        pendbeacons.erase(pb_it);
        const uint64_t refund_cnt = static_cast<uint64_t>(ticket_ids.size());
        if (refund_cnt > 0ULL) {
            const eosio::time_point_sec now_ref = now_sec();
            promocreds_table pcreds(get_self(), get_self().value);
            auto p_it = pcreds.find(caller.value);
            if (p_it == pcreds.end()) {
                pcreds.emplace(get_self(), [&](auto& row) {
                    row.owner                 = caller;
                    row.promo_balance_credits = refund_cnt;
                    row.lifetime_promo_issued = refund_cnt;
                    row.expires_at            = eosio::time_point_sec(0U);
                });
            } else {
                pcreds.modify(p_it, get_self(), [&](auto& row) {
                    const bool was_exp = (row.expires_at.sec_since_epoch() > 0U) &&
                                         (now_ref.sec_since_epoch() >= row.expires_at.sec_since_epoch());
                    if (was_exp) {
                        row.lifetime_promo_expired += row.promo_balance_credits;
                        row.promo_balance_credits   = 0ULL;
                        row.expires_at              = eosio::time_point_sec(0U);
                    }
                    row.promo_balance_credits += refund_cnt;
                    row.lifetime_promo_issued += refund_cnt;
                });
            }
        }
        return;
    }

    for (uint64_t tid : ticket_ids) {
        auto t_it = tickets.find(tid);
        tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.beacon_consumed = true;
            if (row.context_id == 0ULL) row.context_id = context_id;
        });
    }

    const eosio::time_point_sec pb_assigned_at = pb_it->assigned_at;
    pendbeacons.erase(pb_it);

    const eosio::checksum256 beacon_digest = compute_qrng_beacon_v2(ticket_seeds_32b, context_32b);
    const uint64_t bid = cfg.next_beacon_id++;
    cfg_tbl.set(cfg, get_self());

    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
    cfg2.latest_beacon_digest = beacon_digest;
    cfg2_tbl.set(cfg2, get_self());

    const eosio::time_point_sec drawn_now = now_sec();
    beacons_table beacons(get_self(), get_self().value);
    beacons.emplace(caller, [&](auto& row) {
        row.beacon_id          = bid;
        row.context_id         = context_id;
        row.caller             = caller;
        row.ticket_ids         = valid_tids;
        row.generator_accounts = gen_owners;
        row.context_32b        = context_32b;
        row.beacon_digest      = beacon_digest;
        row.drawn_at           = drawn_now;
    });

    {
        genmeta_table gmeta_bm(get_self(), get_self().value);
        std::vector<eosio::name> seen_groups;
        seen_groups.reserve(gen_owners.size());
        for (const auto& go : gen_owners) {
            auto gm_it = gmeta_bm.find(go.value);
            const eosio::name grp = (gm_it != gmeta_bm.end() && gm_it->operator_group_id != eosio::name{})
                ? gm_it->operator_group_id
                : go;
            bool dup = false;
            for (const auto& sg : seen_groups) {
                if (sg == grp) { dup = true; break; }
            }
            if (!dup) seen_groups.push_back(grp);
        }
        beaconmeta_table bmeta(get_self(), get_self().value);
        bmeta.emplace(get_self(), [&](auto& row) {
            row.beacon_id            = bid;
            row.assigned_at          = pb_assigned_at;
            row.distinct_group_count = static_cast<uint8_t>(std::min<size_t>(255U, seen_groups.size()));
        });
    }

    // Latch scheduled jackpot anchors & frozen eligible candidate snapshot ONLY on the very first
    // beacon whose ticket assignment occurred at or after `due_ts` (`pb_assigned_at >= due_ts`),
    // closing both pre-due_ts late-reveal steering and post-anchor generator registration grinding.
    {
        jackpots_table jps(get_self(), get_self().value);
        jpanchors_table jpa(get_self(), get_self().value);
        jpcands_table jpc(get_self(), get_self().value);
        for (auto j_it = jps.begin(); j_it != jps.end(); ++j_it) {
            if (j_it->pool_qrc_units <= 0LL || j_it->cadence_sec == 0U) {
                continue;
            }
            const uint32_t due_ts = j_it->last_drawn_at.sec_since_epoch() + j_it->cadence_sec;
            if (pb_assigned_at.sec_since_epoch() < due_ts || drawn_now.sec_since_epoch() < due_ts) {
                continue;
            }
            auto a_it = jpa.find(static_cast<uint64_t>(j_it->tier_id));
            const bool need_latch = (a_it == jpa.end()) || (a_it->draw_count != j_it->draw_count);
            if (!need_latch) {
                continue;
            }
            if (a_it == jpa.end()) {
                jpa.emplace(get_self(), [&](auto& row) {
                    row.tier_id       = j_it->tier_id;
                    row.draw_count    = j_it->draw_count;
                    row.beacon_id     = bid;
                    row.anchor_digest = beacon_digest;
                    row.latched_at    = drawn_now;
                });
            } else {
                jpa.modify(a_it, get_self(), [&](auto& row) {
                    row.draw_count    = j_it->draw_count;
                    row.beacon_id     = bid;
                    row.anchor_digest = beacon_digest;
                    row.latched_at    = drawn_now;
                });
            }

            const uint32_t window_start = (due_ts > j_it->cadence_sec) ? (due_ts - j_it->cadence_sec) : 0U;
            generators_table gens_l(get_self(), get_self().value);
            genmeta_table gmeta_l(get_self(), get_self().value);
            genactivity_table gact_l(get_self(), get_self().value);
            const bool has_act_l = (gact_l.begin() != gact_l.end());
            std::vector<eosio::name> snap_cands;
            std::vector<eosio::name> snap_boot;
            for (const auto& g : gens_l) {
                if (g.quarantined || g.quality_eff_bps < QUARANTINE_THRESHOLD_BPS) continue;
                auto gm_it = gmeta_l.find(g.owner.value);
                if (gm_it != gmeta_l.end() && gm_it->tier != 0U) continue;
                snap_boot.push_back(g.owner);
                auto ga_it = gact_l.find(g.owner.value);
                if (ga_it != gact_l.end() &&
                    (ga_it->last_available_at.sec_since_epoch() >= window_start ||
                     ga_it->last_revealed_at.sec_since_epoch() >= window_start)) {
                    snap_cands.push_back(g.owner);
                }
            }
            if (snap_cands.empty() && !has_act_l) {
                snap_cands = std::move(snap_boot);
            }
            if (!snap_cands.empty()) {
                auto jc_it = jpc.find(static_cast<uint64_t>(j_it->tier_id));
                if (jc_it == jpc.end()) {
                    jpc.emplace(get_self(), [&](auto& row) {
                        row.tier_id    = j_it->tier_id;
                        row.draw_count = j_it->draw_count;
                        row.candidates = snap_cands;
                    });
                } else {
                    jpc.modify(jc_it, get_self(), [&](auto& row) {
                        row.draw_count = j_it->draw_count;
                        row.candidates = snap_cands;
                    });
                }
            }
        }
    }

    evbeacon_action ev(get_self(), {get_self(), "active"_n});
    ev.send(bid, context_id, caller, valid_tids, gen_owners, beacon_digest);
}

void qrandom_paradice_contract::distribute(uint64_t epoch_id) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(
        has_auth(cfg.verifier_account) || has_auth(cfg.admin_account),
        "distribute requires verifier_account or admin_account authority"
    );
    eosio::check(epoch_id == cfg.current_epoch_id, "unexpected epoch_id");
    eosio::check(cfg.burn_share_bps <= MAX_BURN_SHARE_BPS, "burn_share_bps exceeds 1000 bps cap");

    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
    const eosio::symbol util_sym = resolve_utility_symbol(cfg, cfg2);
    const eosio::symbol core_sym = resolve_core_symbol(cfg2);

    if (util_sym == QRC_SYMBOL) {
        poolmeta_singleton pm_tbl(get_self(), get_self().value);
        auto pm = pm_tbl.get_or_default(pool_meta_row{});
        const int64_t gen_pool   = pm.last_gen_pool_units;
        const int64_t guard_pool = pm.last_guard_pool_units;
        const int64_t bp_pool    = pm.last_bp_pool_units;
        const int64_t ram_spax   = cfg2.ramfee_bp_pool_units;

        pm.last_gen_pool_units   = 0LL;
        pm.last_guard_pool_units = 0LL;
        pm.last_bp_pool_units    = 0LL;
        pm_tbl.set(pm, get_self());

        cfg2.ramfee_bp_pool_units = 0LL;
        cfg2_tbl.set(cfg2, get_self());

        cfg.epoch_fee_pool_units = 0LL;
        cfg.current_epoch_id    += 1ULL;
        cfg_tbl.set(cfg, get_self());

        // 1. Generators (15% QRC direct ticket sales): weighted strictly by revealed La Fortuna
        //    ticket sales (`genmeta.earned_qrc_tickets`) * quality_eff_bps. Unbought randpool spam earns 0 QRC!
        generators_table gens(get_self(), get_self().value);
        genmeta_table gmeta(get_self(), get_self().value);
        __uint128_t w_sum = 0U;
        for (const auto& g : gens) {
            if (!g.quarantined && g.quality_eff_bps >= QUARANTINE_THRESHOLD_BPS) {
                auto gm_it = gmeta.find(g.owner.value);
                const int64_t rev_w = (gm_it != gmeta.end()) ? gm_it->earned_qrc_tickets.amount : 0LL;
                if (rev_w > 0LL) {
                    w_sum += static_cast<__uint128_t>(rev_w) *
                             static_cast<__uint128_t>(g.quality_eff_bps);
                }
            }
        }
        int64_t gen_dist = 0LL;
        int64_t gen_carryover = 0LL;
        if (w_sum > 0U && gen_pool > 0LL) {
            for (auto g_it = gens.begin(); g_it != gens.end(); ++g_it) {
                if (!g_it->quarantined && g_it->quality_eff_bps >= QUARANTINE_THRESHOLD_BPS) {
                    auto gm_it = gmeta.find(g_it->owner.value);
                    const int64_t rev_w = (gm_it != gmeta.end()) ? gm_it->earned_qrc_tickets.amount : 0LL;
                    if (rev_w > 0LL) {
                        const __uint128_t wi =
                            static_cast<__uint128_t>(rev_w) *
                            static_cast<__uint128_t>(g_it->quality_eff_bps);
                        const int64_t pay_i = static_cast<int64_t>(
                            (static_cast<__uint128_t>(gen_pool) * wi) / w_sum
                        );
                        if (pay_i > 0LL) {
                            if (credit_generator_or_vault_qrc(g_it->owner, pay_i)) {
                                gen_dist += pay_i;
                            } else {
                                // Trapped legacy reward balance: carry this generator's share
                                // forward in the pool instead of aborting the epoch distribution.
                                gen_carryover += pay_i;
                            }
                        }
                    }
                }
            }
        } else if (gen_pool > 0LL) {
            // No revealed tickets in epoch: 0 QRC for randpool spam; preserve pool for future ticket reveals
            gen_carryover = gen_pool;
        }
        if (gen_carryover > 0LL) {
            pm.last_gen_pool_units   += gen_carryover;
            pm_tbl.set(pm, get_self());
            cfg.epoch_fee_pool_units += gen_carryover;
            cfg_tbl.set(cfg, get_self());
        }
        for (auto g_it = gens.begin(); g_it != gens.end(); ++g_it) {
            if (g_it->accepted_in_epoch > 0ULL) {
                gens.modify(g_it, eosio::same_payer, [&](auto& row) {
                    row.accepted_in_epoch = 0ULL;
                });
            }
        }
        for (auto gm_it = gmeta.begin(); gm_it != gmeta.end(); ++gm_it) {
            if (gm_it->earned_qrc_tickets.amount != 0LL) {
                gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
                    row.earned_qrc_tickets = eosio::asset(0LL, QRC_SYMBOL);
                });
            }
        }

        // 2. Guardians (10% QRC): pro-rata by `guardmeta.epoch_acks` (fallback equal split across active bonded guardians)
        validators_table vals(get_self(), get_self().value);
        guardmeta_table  gmeta_g(get_self(), get_self().value);
        uint64_t total_guard_acks = 0ULL;
        std::vector<eosio::name> active_guards;
        for (const auto& v : vals) {
            if (!is_bonded_guardian(cfg, v.producer)) {
                continue;
            }
            auto gm_it = gmeta_g.find(v.producer.value);
            if (gm_it != gmeta_g.end() && !gm_it->active) {
                continue;
            }
            active_guards.push_back(v.producer);
            if (gm_it != gmeta_g.end()) {
                total_guard_acks += gm_it->epoch_acks;
            }
        }
        int64_t guard_dist = 0LL;
        if (guard_pool > 0LL && !active_guards.empty()) {
            guardrewards_table grews(get_self(), get_self().value);
            for (const auto& g_name : active_guards) {
                int64_t pay_g = 0LL;
                if (total_guard_acks > 0ULL) {
                    auto gm_it = gmeta_g.find(g_name.value);
                    const uint32_t g_acks = (gm_it != gmeta_g.end()) ? gm_it->epoch_acks : 0U;
                    if (g_acks > 0U) {
                        pay_g = static_cast<int64_t>(
                            (static_cast<__uint128_t>(guard_pool) * static_cast<__uint128_t>(g_acks)) /
                            static_cast<__uint128_t>(total_guard_acks)
                        );
                    }
                } else {
                    pay_g = guard_pool / static_cast<int64_t>(active_guards.size());
                }
                if (pay_g > 0LL) {
                    auto gr_it = grews.find(g_name.value);
                    if (gr_it == grews.end()) {
                        grews.emplace(get_self(), [&](auto& row) {
                            row.guardian            = g_name;
                            row.unclaimed_qrc_units = pay_g;
                            row.epoch_pool_units    = pay_g;
                        });
                    } else {
                        grews.modify(gr_it, eosio::same_payer, [&](auto& row) {
                            row.unclaimed_qrc_units += pay_g;
                            row.epoch_pool_units    += pay_g;
                        });
                    }
                    guard_dist += pay_g;
                }
            }
        }
        for (auto gm_it = gmeta_g.begin(); gm_it != gmeta_g.end(); ++gm_it) {
            if (gm_it->epoch_acks > 0U) {
                gmeta_g.modify(gm_it, eosio::same_payer, [](auto& row) {
                    row.epoch_acks = 0U;
                });
            }
        }

        // 3. BP + SPAX Stakers (45% QRC + ramfee_bp_pool SPAX), gated by `bpgate` own-bond & Dual-QC finality score
        bpstakers_table bpst(get_self(), get_self().value);
        const eosio::time_point_sec dist_now = now_sec();
        for (auto bp_it = bpst.begin(); bp_it != bpst.end(); ++bp_it) {
            sync_matured_bp_commission(bpst, bp_it, dist_now);
        }
        bpgate_singleton bpg_tbl(get_self(), get_self().value);
        const auto bpg = bpg_tbl.get_or_default(bp_bond_gate_row{});
        bpqcstats_table bpqc(get_self(), get_self().value);

        uint64_t total_bp_blocks = 0ULL;
        for (const auto& bp : bpst) {
            total_bp_blocks += bp.blocks_in_epoch;
        }
        auto compute_bp_epoch_score = [&](const bp_staker_pool_row& bp_row) -> uint64_t {
            auto qc_it = bpqc.find(bp_row.bp_account.value);
            if (qc_it != bpqc.end() && qc_it->slashed) {
                return 0ULL;
            }
            if (bpg.enforce_bp_own_bond && bpg.min_bp_own_spax_units > 0LL) {
                if (get_bp_own_bond_units(bp_row.bp_account) < bpg.min_bp_own_spax_units) {
                    return 0ULL;
                }
            }
            uint32_t blk = bp_row.blocks_in_epoch;
            if (total_bp_blocks == 0ULL) {
                auto v_it = vals.find(bp_row.bp_account.value);
                if (v_it != vals.end()) blk = v_it->blocks_in_epoch;
            }
            if (qc_it != bpqc.end() && qc_it->expected_qcs_in_epoch > 0U) {
                if (static_cast<uint64_t>(qc_it->qcs_signed_in_epoch) * 10000ULL <
                    static_cast<uint64_t>(qc_it->expected_qcs_in_epoch) * static_cast<uint64_t>(bpg.min_qc_participation_bps)) {
                    return 0ULL;
                }
                const uint16_t qc_w = std::min<uint16_t>(10000U, bpg.qc_weight_bps);
                const uint16_t blk_w = static_cast<uint16_t>(10000U - qc_w);
                return static_cast<uint64_t>(blk_w) * static_cast<uint64_t>(blk) +
                       static_cast<uint64_t>(qc_w) * static_cast<uint64_t>(qc_it->qcs_signed_in_epoch);
            }
            return static_cast<uint64_t>(blk);
        };

        uint64_t eff_score_sum = 0ULL;
        for (const auto& bp : bpst) {
            eff_score_sum += compute_bp_epoch_score(bp);
        }

        int64_t bp_qrc_dist       = 0LL;
        int64_t bp_spax_dist      = 0LL;
        int64_t bp_qrc_carryover  = 0LL;
        int64_t bp_spax_carryover = 0LL;

        if (eff_score_sum > 0ULL && (bp_pool > 0LL || ram_spax > 0LL)) {
            external::eosio_voters_table evoters("eosio"_n, "eosio"_n.value);
            for (auto bp_it = bpst.begin(); bp_it != bpst.end(); ++bp_it) {
                const uint64_t score = compute_bp_epoch_score(*bp_it);
                if (score == 0ULL) {
                    if (bp_it->blocks_in_epoch != 0U) {
                        bpst.modify(bp_it, eosio::same_payer, [](auto& row) {
                            row.blocks_in_epoch = 0U;
                        });
                    }
                    continue;
                }
                const int64_t qrc_share = (bp_pool > 0LL)
                    ? static_cast<int64_t>((static_cast<__uint128_t>(bp_pool) * score) / eff_score_sum)
                    : 0LL;
                const int64_t spax_share = (ram_spax > 0LL)
                    ? static_cast<int64_t>((static_cast<__uint128_t>(ram_spax) * score) / eff_score_sum)
                    : 0LL;

                int64_t bp_qrc_cut  = qrc_share;
                int64_t bp_spax_cut = spax_share;
                uint64_t qrc_div_add  = 0ULL;
                uint64_t spax_div_add = 0ULL;

                if (bp_it->total_staked_spax > 0LL) {
                    auto ev_it = evoters.find(bp_it->bp_account.value);
                    const int64_t voters_own_spax = (ev_it != evoters.end() && ev_it->staked > 0LL)
                        ? ev_it->staked
                        : 0LL;
                    const __uint128_t combined_spax =
                        static_cast<__uint128_t>(voters_own_spax) +
                        static_cast<__uint128_t>(bp_it->total_staked_spax);

                    const int64_t own_direct_qrc = (voters_own_spax > 0LL && qrc_share > 0LL)
                        ? static_cast<int64_t>(
                              (static_cast<__uint128_t>(qrc_share) * static_cast<__uint128_t>(voters_own_spax)) /
                              combined_spax
                          )
                        : 0LL;
                    const int64_t pool_qrc = qrc_share - own_direct_qrc;
                    const int64_t comm_qrc = static_cast<int64_t>(
                        (static_cast<__uint128_t>(pool_qrc) * static_cast<__uint128_t>(bp_it->commission_bps)) /
                        10000ULL
                    );
                    const int64_t stk_qrc = pool_qrc - comm_qrc;
                    qrc_div_add = static_cast<uint64_t>(
                        (static_cast<__uint128_t>(stk_qrc) * 1000000000000ULL) /
                        static_cast<__uint128_t>(bp_it->total_staked_spax)
                    );
                    const __uint128_t qrc_prod_e12 =
                        static_cast<__uint128_t>(bp_it->total_staked_spax) * static_cast<__uint128_t>(qrc_div_add);
                    const int64_t est_q = (qrc_prod_e12 == 0U)
                        ? 0LL
                        : static_cast<int64_t>((qrc_prod_e12 + 999999999999ULL) / 1000000000000ULL);
                    bp_qrc_cut = own_direct_qrc + comm_qrc + ((stk_qrc > est_q) ? (stk_qrc - est_q) : 0LL);

                    const int64_t own_direct_spax = (voters_own_spax > 0LL && spax_share > 0LL)
                        ? static_cast<int64_t>(
                              (static_cast<__uint128_t>(spax_share) * static_cast<__uint128_t>(voters_own_spax)) /
                              combined_spax
                          )
                        : 0LL;
                    const int64_t pool_spax = spax_share - own_direct_spax;
                    const int64_t comm_spax = static_cast<int64_t>(
                        (static_cast<__uint128_t>(pool_spax) * static_cast<__uint128_t>(bp_it->commission_bps)) /
                        10000ULL
                    );
                    const int64_t stk_spax = pool_spax - comm_spax;
                    spax_div_add = static_cast<uint64_t>(
                        (static_cast<__uint128_t>(stk_spax) * 1000000000000ULL) /
                        static_cast<__uint128_t>(bp_it->total_staked_spax)
                    );
                    const __uint128_t spax_prod_e12 =
                        static_cast<__uint128_t>(bp_it->total_staked_spax) * static_cast<__uint128_t>(spax_div_add);
                    const int64_t est_s = (spax_prod_e12 == 0U)
                        ? 0LL
                        : static_cast<int64_t>((spax_prod_e12 + 999999999999ULL) / 1000000000000ULL);
                    bp_spax_cut = own_direct_spax + comm_spax + ((stk_spax > est_s) ? (stk_spax - est_s) : 0LL);
                }
                bpst.modify(bp_it, eosio::same_payer, [&](auto& row) {
                    row.unclaimed_bp_qrc     += bp_qrc_cut;
                    row.unclaimed_bp_spax    += bp_spax_cut;
                    row.acc_div_per_spax_e12 += qrc_div_add;
                    row.acc_spax_div_e12     += spax_div_add;
                    row.blocks_in_epoch       = 0U;
                });
                bp_qrc_dist  += qrc_share;
                bp_spax_dist += spax_share;
            }
        } else if (eff_score_sum == 0ULL) {
            for (auto bp_it = bpst.begin(); bp_it != bpst.end(); ++bp_it) {
                if (bp_it->blocks_in_epoch != 0U) {
                    bpst.modify(bp_it, eosio::same_payer, [](auto& row) {
                        row.blocks_in_epoch = 0U;
                    });
                }
            }
            if (bp_pool > 0LL) {
                bp_qrc_carryover          = bp_pool;
                pm.last_bp_pool_units    += bp_qrc_carryover;
                pm_tbl.set(pm, get_self());
                cfg.epoch_fee_pool_units += bp_qrc_carryover;
                cfg_tbl.set(cfg, get_self());
            }
            if (ram_spax > 0LL) {
                bp_spax_carryover          = ram_spax;
                cfg2.ramfee_bp_pool_units += bp_spax_carryover;
                cfg2_tbl.set(cfg2, get_self());
            }
        }
        for (auto qc_it = bpqc.begin(); qc_it != bpqc.end(); ++qc_it) {
            if (qc_it->qcs_signed_in_epoch != 0U || qc_it->expected_qcs_in_epoch != 0U) {
                bpqc.modify(qc_it, eosio::same_payer, [](auto& row) {
                    row.qcs_signed_in_epoch   = 0U;
                    row.expected_qcs_in_epoch = 0U;
                });
            }
        }
        for (auto v_it = vals.begin(); v_it != vals.end(); ++v_it) {
            vals.modify(v_it, eosio::same_payer, [&](auto& row) {
                row.blocks_in_epoch = 0U;
            });
        }

        const int64_t qrc_dust  = (gen_pool - gen_dist - gen_carryover) +
                                  (guard_pool - guard_dist) +
                                  (bp_pool - bp_qrc_dist - bp_qrc_carryover);
        const int64_t spax_dust = ram_spax - bp_spax_dist - bp_spax_carryover;
        if (qrc_dust > 0LL) {
            eosio::action(
                eosio::permission_level{get_self(), "active"_n},
                cfg.token_contract,
                "transfer"_n,
                std::make_tuple(get_self(), cfg.treasury_account, eosio::asset(qrc_dust, QRC_SYMBOL), std::string("QRC epoch dust settlement"))
            ).send();
        }
        if (spax_dust > 0LL) {
            eosio::action(
                eosio::permission_level{get_self(), "active"_n},
                cfg.spx_token_contract,
                "transfer"_n,
                std::make_tuple(get_self(), cfg.treasury_account, eosio::asset(spax_dust, core_sym), std::string("RAM fee SPAX dust settlement"))
            ).send();
        }
        return;
    }

    // Single-token native `4,SPAX` / `4,SPX` mode
    if (is_single_token_spx_mode(cfg)) {
        const int64_t pool_units = cfg.epoch_fee_pool_units;
        cfg.epoch_fee_pool_units = 0LL;
        cfg.current_epoch_id    += 1ULL;

        const uint32_t pool_share_bps = static_cast<uint32_t>(cfg.gen_share_bps) +
                                        static_cast<uint32_t>(cfg.val_share_bps);
        const int64_t gen_pool = (pool_share_bps > 0U && pool_units > 0LL)
            ? static_cast<int64_t>(
                  (static_cast<__uint128_t>(pool_units) * static_cast<__uint128_t>(cfg.gen_share_bps)) /
                  static_cast<__uint128_t>(pool_share_bps)
              )
            : 0LL;
        const int64_t val_fee_pool = pool_units - gen_pool;

        gensticks_table sticks(get_self(), get_self().value);
        bool has_mode2_stick = false;
        for (const auto& s : sticks) {
            if (s.stick_attest_mode == STICK_ATTEST_ENCLAVE_BOUND) {
                has_mode2_stick = true;
                break;
            }
        }

        auto is_reward_eligible_gen = [&](const generator_info& g) -> bool {
            if (g.quarantined || g.quality_eff_bps < QUARANTINE_THRESHOLD_BPS || g.accepted_in_epoch == 0ULL) {
                return false;
            }
            if (has_mode2_stick) {
                auto s_it = sticks.find(g.owner.value);
                if (s_it == sticks.end() || s_it->stick_attest_mode != STICK_ATTEST_ENCLAVE_BOUND) {
                    return false;
                }
            }
            return true;
        };

        generators_table gens(get_self(), get_self().value);
        __uint128_t w_sum = 0U;
        for (const auto& g : gens) {
            if (is_reward_eligible_gen(g)) {
                w_sum += static_cast<__uint128_t>(g.accepted_in_epoch) *
                         static_cast<__uint128_t>(g.quality_eff_bps);
            }
        }

        int64_t gen_distributed = 0LL;
        for (auto g_it = gens.begin(); g_it != gens.end(); ++g_it) {
            int64_t pay_i = 0LL;
            if (w_sum > 0U && gen_pool > 0LL && is_reward_eligible_gen(*g_it)) {
                const __uint128_t wi =
                    static_cast<__uint128_t>(g_it->accepted_in_epoch) *
                    static_cast<__uint128_t>(g_it->quality_eff_bps);
                pay_i = static_cast<int64_t>((static_cast<__uint128_t>(gen_pool) * wi) / w_sum);
            }
            gens.modify(g_it, eosio::same_payer, [&](auto& row) {
                if (pay_i > 0LL) {
                    if (row.unclaimed_rewards.symbol != core_sym) {
                        eosio::check(
                            row.unclaimed_rewards.amount == 0LL,
                            "cannot migrate non-zero non-core unclaimed_rewards"
                        );
                        row.unclaimed_rewards = eosio::asset(pay_i, core_sym);
                    } else {
                        eosio::check(
                            pay_i <= eosio::asset::max_amount - row.unclaimed_rewards.amount,
                            "generator unclaimed_rewards overflow"
                        );
                        row.unclaimed_rewards.amount += pay_i;
                    }
                }
                row.accepted_in_epoch = 0ULL;
            });
            gen_distributed += pay_i;
        }

        validators_table vals(get_self(), get_self().value);
        uint64_t total_blocks = 0ULL;
        for (const auto& v : vals) {
            total_blocks += v.blocks_in_epoch;
        }

        int64_t val_distributed = 0LL;
        for (auto v_it = vals.begin(); v_it != vals.end(); ++v_it) {
            int64_t pay_v = 0LL;
            if (total_blocks > 0ULL && val_fee_pool > 0LL && v_it->blocks_in_epoch > 0U) {
                pay_v = static_cast<int64_t>(
                    (static_cast<__uint128_t>(val_fee_pool) * static_cast<__uint128_t>(v_it->blocks_in_epoch)) /
                    static_cast<__uint128_t>(total_blocks)
                );
            }
            vals.modify(v_it, eosio::same_payer, [&](auto& row) {
                if (pay_v > 0LL) {
                    if (row.unclaimed_rewards.symbol != core_sym) {
                        eosio::check(
                            row.unclaimed_rewards.amount == 0LL,
                            "cannot migrate non-zero non-core unclaimed_rewards"
                        );
                        row.unclaimed_rewards = eosio::asset(pay_v, core_sym);
                    } else {
                        eosio::check(
                            pay_v <= eosio::asset::max_amount - row.unclaimed_rewards.amount,
                            "validator unclaimed_rewards overflow"
                        );
                        row.unclaimed_rewards.amount += pay_v;
                    }
                }
                row.blocks_in_epoch = 0U;
            });
            val_distributed += pay_v;
        }

        const int64_t gen_dust      = gen_pool - gen_distributed;
        const int64_t val_dust      = (total_blocks > 0ULL) ? (val_fee_pool - val_distributed) : val_fee_pool;
        const int64_t dust_to_treas = gen_dust + val_dust;

        eosio::check(
            gen_distributed + val_distributed + dust_to_treas == pool_units,
            "single-token SPX/SPAX epoch reward conservation invariant violated"
        );

        cfg_tbl.set(cfg, get_self());

        if (dust_to_treas > 0LL) {
            eosio::action(
                eosio::permission_level{get_self(), "active"_n},
                cfg.spx_token_contract,
                "transfer"_n,
                std::make_tuple(
                    get_self(),
                    cfg.treasury_account,
                    eosio::asset(dust_to_treas, core_sym),
                    std::string("SP8DE single-token SPAX/SPX epoch dust/unclaimed allocation to treasury")
                )
            ).send();
        }
        return;
    }

    // Legacy 4,QRNG inflationary minting (`eosio.token::issue`) is permanently retired.
    // All live epoch settlements run strictly in non-inflationary 4,QRC (45/10/15/15/15) or
    // single-token SPAX mode; zero `issue` actions exist anywhere in qrandom_paradice.wasm.
    eosio::check(
        false,
        "legacy 4,QRNG minting permanently retired; migrated_to_qrc or single_token_spx_mode required"
    );
}

void qrandom_paradice_contract::claimreward(eosio::name actor) {
    require_auth(actor);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();

    int64_t       payout_units = 0LL;
    eosio::symbol reward_sym   = {};
    bool          has_reward   = false;

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(actor.value);
    if (g_it != gens.end() && g_it->unclaimed_rewards.amount > 0LL) {
        eosio::check(g_it->unclaimed_rewards.is_valid(), "invalid generator unclaimed_rewards asset");
        reward_sym   = g_it->unclaimed_rewards.symbol;
        payout_units = g_it->unclaimed_rewards.amount;
        has_reward   = true;
        gens.modify(g_it, eosio::same_payer, [&](auto& row) {
            row.unclaimed_rewards.amount = 0LL;
        });
    }

    validators_table vals(get_self(), get_self().value);
    auto v_it = vals.find(actor.value);
    if (v_it != vals.end() && v_it->unclaimed_rewards.amount > 0LL) {
        eosio::check(v_it->unclaimed_rewards.is_valid(), "invalid validator unclaimed_rewards asset");
        if (has_reward) {
            eosio::check(
                v_it->unclaimed_rewards.symbol == reward_sym,
                "mixed non-zero reward symbols across generator and validator rows"
            );
        } else {
            reward_sym = v_it->unclaimed_rewards.symbol;
            has_reward = true;
        }
        eosio::check(
            v_it->unclaimed_rewards.amount <= eosio::asset::max_amount - payout_units,
            "claimreward payout overflow"
        );
        payout_units += v_it->unclaimed_rewards.amount;
        vals.modify(v_it, eosio::same_payer, [&](auto& row) {
            row.unclaimed_rewards.amount = 0LL;
        });
    }

    guardrewards_table grews(get_self(), get_self().value);
    auto gr_it = grews.find(actor.value);
    if (gr_it != grews.end() && gr_it->unclaimed_qrc_units > 0LL) {
        if (!has_reward) {
            reward_sym = QRC_SYMBOL;
            has_reward = true;
        }
        if (reward_sym == QRC_SYMBOL) {
            payout_units += gr_it->unclaimed_qrc_units;
            grews.modify(gr_it, eosio::same_payer, [&](auto& row) {
                row.unclaimed_qrc_units = 0LL;
            });
        }
    }

    eosio::check(has_reward && payout_units > 0LL, "no unclaimed rewards");

    const bool is_core = is_core_spax_or_spx(reward_sym);
    eosio::check(
        is_core || is_utility_qrc_or_qrng(reward_sym),
        "unsupported unclaimed reward symbol"
    );
    const eosio::name target_token_contract = is_core ? cfg.spx_token_contract : cfg.token_contract;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        target_token_contract,
        "transfer"_n,
        std::make_tuple(
            get_self(),
            actor,
            eosio::asset(payout_units, reward_sym),
            std::string(is_core
                ? "SP8DE Paradice SPAX/SPX reward claim"
                : "SP8DE Paradice QRC/QRNG reward claim")
        )
    ).send();
}

void qrandom_paradice_contract::openvault(eosio::name stick_owner, uint16_t operator_cut_bps) {
    require_auth(stick_owner);
    eosio::check(operator_cut_bps <= MAX_VAULT_OP_CUT_BPS, "operator_cut_bps must be <= 9500 bps");
    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(stick_owner.value);
    eosio::check(g_it != gens.end(), "unregistered generator cannot open stick bond vault");

    bondvaults_table vaults(get_self(), get_self().value);
    auto v_it = vaults.find(stick_owner.value);
    if (v_it == vaults.end()) {
        vaults.emplace(stick_owner, [&](auto& row) {
            row.stick_owner      = stick_owner;
            row.device_serial    = g_it->device_serial;
            row.operator_cut_bps = operator_cut_bps;
            row.open             = true;
        });
    } else {
        if (v_it->total_backed_spax > 0LL) {
            eosio::check(
                operator_cut_bps <= v_it->operator_cut_bps,
                "cannot increase operator_cut_bps while stick bond vault holds backed SPAX"
            );
        }
        vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
            row.operator_cut_bps = operator_cut_bps;
            row.open             = true;
        });
    }
}

void qrandom_paradice_contract::closevault(eosio::name stick_owner) {
    require_auth(stick_owner);
    bondvaults_table vaults(get_self(), get_self().value);
    auto v_it = vaults.find(stick_owner.value);
    eosio::check(v_it != vaults.end(), "stick bond vault not found");
    vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
        row.open = false;
    });
}

void qrandom_paradice_contract::unbondvault(eosio::name backer, eosio::name stick_owner, int64_t spax_units) {
    require_auth(backer);
    eosio::check(spax_units >= 0LL, "unbond spax_units cannot be negative");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();

    bondvaults_table vaults(get_self(), get_self().value);
    auto v_it = vaults.find(stick_owner.value);
    eosio::check(v_it != vaults.end(), "stick bond vault not found");

    bondbackers_table backers(get_self(), stick_owner.value);
    auto b_it = backers.find(backer.value);
    eosio::check(b_it != backers.end(), "backer not found in stick bond vault");

    const eosio::time_point_sec now = now_sec();
    const bool has_pending_unbond = (b_it->unbond_requested_spax > 0LL);
    const bool cooldown_elapsed =
        has_pending_unbond && (now.sec_since_epoch() >= b_it->unbond_unlock_at.sec_since_epoch());

    // Step 2: Claim matured unbond request once 72h (`MIN_VAULT_UNBOND_SEC`) cooldown has elapsed
    if (spax_units == 0LL || (cooldown_elapsed && spax_units <= b_it->unbond_requested_spax)) {
        eosio::check(has_pending_unbond, "no pending unbond request in stick bond vault");
        eosio::check(cooldown_elapsed, "72h stick bond vault unbonding cooldown has not elapsed");
        const int64_t release_units = (spax_units == 0LL) ? b_it->unbond_requested_spax : spax_units;
        eosio::check(release_units > 0LL && b_it->unbond_requested_spax >= release_units, "insufficient matured unbond SPAX");

        backers.modify(b_it, eosio::same_payer, [&](auto& row) {
            row.unbond_requested_spax -= release_units;
            if (row.unbond_requested_spax == 0LL) {
                row.unbond_unlock_at = eosio::time_point_sec{};
            }
        });

        qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
        const auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.spx_token_contract,
            "transfer"_n,
            std::make_tuple(
                get_self(),
                backer,
                eosio::asset(release_units, resolve_core_symbol(cfg2)),
                std::string("SP8DE Stick Bond Vault SPAX unbond")
            )
        ).send();
        return;
    }

    if (b_it->backed_spax < spax_units && has_pending_unbond && !cooldown_elapsed) {
        eosio::check(false, "72h stick bond vault unbonding cooldown has not elapsed");
    }

    // Step 1: Request 72h unbonding cooldown (immediately stops dividend accrual, locks SPAX for 72h)
    eosio::check(spax_units > 0LL && b_it->backed_spax >= spax_units, "insufficient backed SPAX in vault");
    eosio::check(
        b_it->unbond_requested_spax <= eosio::asset::max_amount - spax_units,
        "unbond_requested_spax overflow"
    );
    const eosio::time_point_sec unlock_tp(now.sec_since_epoch() + MIN_VAULT_UNBOND_SEC);

    backers.modify(b_it, eosio::same_payer, [&](auto& row) {
        settle_vault_backer_dividends(*v_it, row);
        row.backed_spax           -= spax_units;
        row.unbond_requested_spax += spax_units;
        row.unbond_unlock_at       = unlock_tp;
    });
    vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
        row.total_backed_spax -= spax_units;
    });
}

void qrandom_paradice_contract::claimvault(eosio::name actor, eosio::name stick_owner) {
    require_auth(actor);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();

    bondvaults_table vaults(get_self(), get_self().value);
    auto v_it = vaults.find(stick_owner.value);
    eosio::check(v_it != vaults.end(), "stick bond vault not found");

    int64_t payout_qrc = 0LL;
    if (actor == stick_owner) {
        payout_qrc = v_it->operator_unclaimed_qrc;
        eosio::check(payout_qrc > 0LL, "no unclaimed operator QRC in bond vault");
        vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
            row.operator_unclaimed_qrc = 0LL;
        });
    } else {
        bondbackers_table backers(get_self(), stick_owner.value);
        auto b_it = backers.find(actor.value);
        eosio::check(b_it != backers.end(), "backer not found in bond vault");
        backers.modify(b_it, eosio::same_payer, [&](auto& row) {
            settle_vault_backer_dividends(*v_it, row);
            payout_qrc = row.unclaimed_qrc;
            row.unclaimed_qrc = 0LL;
        });
        eosio::check(payout_qrc > 0LL, "no unclaimed backer QRC dividends in bond vault");
    }

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(
            get_self(),
            actor,
            eosio::asset(payout_qrc, QRC_SYMBOL),
            std::string("SP8DE Stick Bond Vault 80/20 QRC claim")
        )
    ).send();
}

void qrandom_paradice_contract::amm_init(
    eosio::name  caller,
    eosio::asset init_qrc,
    eosio::asset init_spax,
    uint16_t     fee_bps
) {
    require_auth(caller);
    eosio::check(!is_local_amm_migrated(), "local qrandom.para AMM permanently retired after migration to eosio.rex; use eosio.rex");
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "amminit requires admin authority");
    eosio::check(caller != "eosio.null"_n, "invalid amminit caller");
    eosio::check(init_qrc.symbol == QRC_SYMBOL && init_qrc.amount > 0LL, "init_qrc must be positive 4,QRC");
    eosio::check(init_spax.symbol == SPAX_SYMBOL && init_spax.amount > 0LL, "init_spax must be positive 4,SPAX");
    eosio::check(fee_bps <= 1000U, "fee_bps must be <= 1000 bps");

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    auto amm = amm_tbl.get_or_default(amm_state_row{});
    eosio::check(!amm.initialized, "AMM already initialized");

    // Debit caller's credledger escrow INDEPENDENTLY per token so QRC-only, SPAX-only, or mixed
    // escrow+amm_seed funding can never leave withdrawable escrow overlapping AMM reserves.
    credledger_table cled(get_self(), get_self().value);
    auto cl_it = cled.find(caller.value);
    if (cl_it != cled.end()) {
        const int64_t deb_qrc  = std::min(cl_it->available_qrng_escrow_units, init_qrc.amount);
        const int64_t deb_spax = std::min(cl_it->available_spx_escrow_units, init_spax.amount);
        if (deb_qrc > 0LL || deb_spax > 0LL) {
            cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
                row.available_qrng_escrow_units -= deb_qrc;
                row.available_spx_escrow_units  -= deb_spax;
            });
        }
    }

    // Require actual contract token balances to cover init_qrc / init_spax plus ALL other qrandom liabilities
    // (residual credledger escrows, credit backing, BP staking, bond vaults, genescrow, jackpots, unclaimed rewards).
    qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
    const auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
    __uint128_t other_liab_spax = 0U;
    __uint128_t other_liab_qrc  = 0U;
    compute_qrandom_liabilities_internal(cfg, cfg2, false, other_liab_spax, other_liab_qrc);

    // On pre-migratesym fresh instances, still include any positive credledger escrows not yet gated by cfg2.migrated_to_*
    if (!cfg2.migrated_to_qrc || !cfg2.migrated_to_spax) {
        for (auto it = cled.begin(); it != cled.end(); ++it) {
            if (!cfg2.migrated_to_qrc && it->available_qrng_escrow_units > 0LL) {
                other_liab_qrc += static_cast<__uint128_t>(it->available_qrng_escrow_units);
            }
            if (!cfg2.migrated_to_spax && it->available_spx_escrow_units > 0LL) {
                other_liab_spax += static_cast<__uint128_t>(it->available_spx_escrow_units);
            }
        }
    }

    const __uint128_t req_qrc_u128  = static_cast<__uint128_t>(init_qrc.amount) + other_liab_qrc;
    const __uint128_t req_spax_u128 = static_cast<__uint128_t>(init_spax.amount) + other_liab_spax;
    eosio::check(
        req_qrc_u128 <= static_cast<__uint128_t>(eosio::asset::max_amount) &&
        req_spax_u128 <= static_cast<__uint128_t>(eosio::asset::max_amount),
        "required AMM backing overflow"
    );
    const __uint128_t actual_qrc  = static_cast<__uint128_t>(get_contract_token_balance_units(cfg.token_contract, QRC_SYMBOL));
    const __uint128_t actual_spax = static_cast<__uint128_t>(get_contract_token_balance_units(cfg.spx_token_contract, SPAX_SYMBOL));
    eosio::check(
        actual_qrc >= req_qrc_u128,
        "amminit rejected: contract QRC balance insufficient to cover init_qrc plus existing qrandom liabilities"
    );
    eosio::check(
        actual_spax >= req_spax_u128,
        "amminit rejected: contract SPAX balance insufficient to cover init_spax plus existing qrandom liabilities"
    );

    const uint64_t shares = isqrt_u128(
        static_cast<__uint128_t>(init_qrc.amount) * static_cast<__uint128_t>(init_spax.amount)
    );
    eosio::check(
        shares > static_cast<uint64_t>(MIN_DEAD_LP_SHARES) &&
        shares <= static_cast<uint64_t>(eosio::asset::max_amount),
        "initial LP shares must exceed 1,000 dead LP shares"
    );
    const int64_t total_shares  = static_cast<int64_t>(shares);
    const int64_t caller_shares = total_shares - MIN_DEAD_LP_SHARES;

    amm.initialized     = true;
    amm.qrc_reserve     = init_qrc.amount;
    amm.spax_reserve    = init_spax.amount;
    amm.total_lp_shares = total_shares;
    amm.fee_bps         = fee_bps;
    update_amm_twap(amm, now_sec());
    amm_tbl.set(amm, get_self());

    ammlps_table lps(get_self(), get_self().value);
    auto null_it = lps.find("eosio.null"_n.value);
    if (null_it == lps.end()) {
        lps.emplace(get_self(), [&](auto& row) {
            row.provider  = "eosio.null"_n;
            row.lp_shares = MIN_DEAD_LP_SHARES;
        });
    } else {
        lps.modify(null_it, eosio::same_payer, [&](auto& row) {
            row.lp_shares += MIN_DEAD_LP_SHARES;
        });
    }
    auto lp_it = lps.find(caller.value);
    if (lp_it == lps.end()) {
        lps.emplace(caller, [&](auto& row) {
            row.provider  = caller;
            row.lp_shares = caller_shares;
        });
    } else {
        lps.modify(lp_it, eosio::same_payer, [&](auto& row) {
            row.lp_shares += caller_shares;
        });
    }
}

void qrandom_paradice_contract::swapqrc(
    eosio::name  trader,
    eosio::asset quantity_in,
    eosio::asset min_out
) {
    require_auth(trader);
    eosio::check(!is_local_amm_migrated(), "local qrandom.para AMM permanently retired after migration to eosio.rex; use eosio.rex");
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    require_consumer_spax_stake(cfg, trader);

    eosio::check(min_out.is_valid() && min_out.amount > 0LL, "min_out must be positive");
    credledger_table cled(get_self(), get_self().value);
    auto cl_it = cled.find(trader.value);
    eosio::check(cl_it != cled.end(), "deposit via amm_in/cred_escrow before calling swapqrc");

    if (quantity_in.symbol == QRC_SYMBOL) {
        eosio::check(min_out.symbol == SPAX_SYMBOL, "min_out must be 4,SPAX");
        eosio::check(cl_it->available_qrng_escrow_units >= quantity_in.amount, "insufficient escrowed 4,QRC");
        cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
            row.available_qrng_escrow_units -= quantity_in.amount;
        });
    } else if (quantity_in.symbol == SPAX_SYMBOL) {
        eosio::check(min_out.symbol == QRC_SYMBOL, "min_out must be 4,QRC");
        eosio::check(cl_it->available_spx_escrow_units >= quantity_in.amount, "insufficient escrowed 4,SPAX");
        cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
            row.available_spx_escrow_units -= quantity_in.amount;
        });
    } else {
        eosio::check(false, "swapqrc supports 4,QRC <-> 4,SPAX only");
    }

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    auto amm = amm_tbl.get_or_default(amm_state_row{});
    const eosio::asset out_asset = execute_amm_swap_internal(amm, quantity_in, min_out.amount, now_sec());
    amm_tbl.set(amm, get_self());

    const eosio::name tok_acct = (out_asset.symbol == SPAX_SYMBOL) ? cfg.spx_token_contract : cfg.token_contract;
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        tok_acct,
        "transfer"_n,
        std::make_tuple(get_self(), trader, out_asset, std::string("SP8DE AMM swapqrc settlement"))
    ).send();
}

void qrandom_paradice_contract::addammliq(
    eosio::name  provider,
    eosio::asset max_qrc,
    eosio::asset max_spax
) {
    require_auth(provider);
    eosio::check(!is_local_amm_migrated(), "local qrandom.para AMM permanently retired after migration to eosio.rex; use eosio.rex");
    eosio::check(provider != "eosio.null"_n, "cannot add liquidity as eosio.null");
    eosio::check(max_qrc.symbol == QRC_SYMBOL && max_qrc.amount > 0LL, "max_qrc must be positive 4,QRC");
    eosio::check(max_spax.symbol == SPAX_SYMBOL && max_spax.amount > 0LL, "max_spax must be positive 4,SPAX");

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    auto amm = amm_tbl.get_or_default(amm_state_row{});
    eosio::check(amm.initialized && amm.total_lp_shares > 0LL, "AMM not initialized");
    update_amm_twap(amm, now_sec());

    const __uint128_t s_qrc  = (static_cast<__uint128_t>(max_qrc.amount) * amm.total_lp_shares) / amm.qrc_reserve;
    const __uint128_t s_spax = (static_cast<__uint128_t>(max_spax.amount) * amm.total_lp_shares) / amm.spax_reserve;
    const int64_t minted_shares = static_cast<int64_t>(std::min(s_qrc, s_spax));
    eosio::check(minted_shares > 0LL, "insufficient liquidity amounts for LP shares");

    const int64_t used_qrc = static_cast<int64_t>(
        (static_cast<__uint128_t>(minted_shares) * amm.qrc_reserve + (amm.total_lp_shares - 1)) / amm.total_lp_shares
    );
    const int64_t used_spax = static_cast<int64_t>(
        (static_cast<__uint128_t>(minted_shares) * amm.spax_reserve + (amm.total_lp_shares - 1)) / amm.total_lp_shares
    );
    eosio::check(used_qrc <= max_qrc.amount && used_spax <= max_spax.amount, "LP deposit rounding overflow");

    credledger_table cled(get_self(), get_self().value);
    auto cl_it = cled.find(provider.value);
    eosio::check(
        cl_it != cled.end() &&
        cl_it->available_qrng_escrow_units >= used_qrc &&
        cl_it->available_spx_escrow_units >= used_spax,
        "insufficient amm_in escrow for addammliq"
    );
    cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
        row.available_qrng_escrow_units -= used_qrc;
        row.available_spx_escrow_units  -= used_spax;
    });

    amm.qrc_reserve     += used_qrc;
    amm.spax_reserve    += used_spax;
    amm.total_lp_shares += minted_shares;
    amm_tbl.set(amm, get_self());

    ammlps_table lps(get_self(), get_self().value);
    auto lp_it = lps.find(provider.value);
    if (lp_it == lps.end()) {
        lps.emplace(provider, [&](auto& row) {
            row.provider  = provider;
            row.lp_shares = minted_shares;
        });
    } else {
        lps.modify(lp_it, eosio::same_payer, [&](auto& row) {
            row.lp_shares += minted_shares;
        });
    }
}

void qrandom_paradice_contract::remammliq(eosio::name provider, int64_t lp_shares) {
    require_auth(provider);
    eosio::check(!is_local_amm_migrated(), "local qrandom.para AMM permanently retired after migration to eosio.rex; use eosio.rex");
    eosio::check(provider != "eosio.null"_n, "cannot remove permanently locked eosio.null LP shares");
    eosio::check(lp_shares > 0LL, "lp_shares must be positive");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    auto amm = amm_tbl.get_or_default(amm_state_row{});
    eosio::check(amm.initialized && amm.total_lp_shares > lp_shares, "AMM LP shares exceed withdrawable supply");
    update_amm_twap(amm, now_sec());

    ammlps_table lps(get_self(), get_self().value);
    auto lp_it = lps.find(provider.value);
    eosio::check(lp_it != lps.end() && lp_it->lp_shares >= lp_shares, "insufficient LP shares");

    const int64_t rem_shares = amm.total_lp_shares - lp_shares;
    eosio::check(
        rem_shares >= MIN_DEAD_LP_SHARES,
        "remaining AMM LP shares must stay >= 1000 minimum dead liquidity"
    );

    const int64_t out_qrc = (rem_shares == 0LL)
        ? amm.qrc_reserve
        : static_cast<int64_t>((static_cast<__uint128_t>(lp_shares) * amm.qrc_reserve) / amm.total_lp_shares);
    const int64_t out_spax = (rem_shares == 0LL)
        ? amm.spax_reserve
        : static_cast<int64_t>((static_cast<__uint128_t>(lp_shares) * amm.spax_reserve) / amm.total_lp_shares);
    eosio::check(out_qrc > 0LL && out_spax > 0LL, "removed liquidity too small");

    amm.qrc_reserve     -= out_qrc;
    amm.spax_reserve    -= out_spax;
    amm.total_lp_shares  = rem_shares;
    if (rem_shares == 0LL) {
        amm.initialized = false;
    }
    amm_tbl.set(amm, get_self());

    lps.modify(lp_it, eosio::same_payer, [&](auto& row) {
        row.lp_shares -= lp_shares;
    });

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), provider, eosio::asset(out_qrc, QRC_SYMBOL), std::string("SP8DE AMM remammliq QRC"))
    ).send();
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), provider, eosio::asset(out_spax, SPAX_SYMBOL), std::string("SP8DE AMM remammliq SPAX"))
    ).send();
}

void qrandom_paradice_contract::reconcileamm(eosio::name caller, eosio::name target_account) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        caller == cfg.admin_account || caller == get_self(),
        "reconcileamm requires admin_account or contract authority"
    );
    ammrec_singleton rec_tbl(get_self(), get_self().value);
    const auto rec = rec_tbl.get_or_default(amm_reconcile_row{});
    eosio::check(!rec.reconciled, "AMM escrow already reconciled");
    eosio::check(target_account == cfg.admin_account, "reconcileamm target_account must equal admin_account");

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    const auto amm = amm_tbl.get_or_default(amm_state_row{});
    eosio::check(amm.initialized, "AMM not initialized");

    credledger_table cled(get_self(), get_self().value);
    auto cl_it = cled.find(target_account.value);
    eosio::check(cl_it != cled.end(), "target_account missing credledger entry");
    const int64_t q_sub = std::min(cl_it->available_qrng_escrow_units, amm.qrc_reserve);
    const int64_t s_sub = std::min(cl_it->available_spx_escrow_units, amm.spax_reserve);
    eosio::check(q_sub > 0LL || s_sub > 0LL, "no AMM escrow overlap to reconcile");

    cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
        row.available_qrng_escrow_units -= q_sub;
        row.available_spx_escrow_units  -= s_sub;
    });
    rec_tbl.set(amm_reconcile_row{true, now_sec()}, get_self());
}

void qrandom_paradice_contract::migrateamm(eosio::name caller, eosio::name rex_account) {
    require_auth(caller);
    eosio::check(!is_local_amm_migrated(), "local qrandom.para AMM has already been migrated to eosio.rex");
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        caller == cfg.admin_account || caller == get_self(),
        "migrateamm requires admin_account or contract authority"
    );
    eosio::check(
        rex_account == "eosio.rex"_n && rex_account != get_self() && eosio::is_account(rex_account),
        "migrateamm rex_account must be canonical eosio.rex"
    );

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    auto amm = amm_tbl.get_or_default(amm_state_row{});
    eosio::check(amm.initialized && amm.qrc_reserve > 0LL && amm.spax_reserve > 0LL, "local AMM has no live reserves to migrate");

    ammlps_table lps(get_self(), get_self().value);
    for (auto it = lps.begin(); it != lps.end(); ++it) {
        eosio::check(
            it->provider == caller || it->provider == "eosio.null"_n,
            "migrateamm blocked: non-caller/non-null ammlps provider row exists"
        );
    }

    const int64_t move_qrc  = amm.qrc_reserve;
    const int64_t move_spax = amm.spax_reserve;

    // CEI: permanently latch ammmig.amm_migrated = true and zero local AMM reserves & LP rows BEFORE transferring reserves to eosio.rex
    ammmig_singleton mig_tbl(get_self(), get_self().value);
    mig_tbl.set(amm_migration_row{true, rex_account, now_sec()}, get_self());
    amm.initialized     = false;
    amm.qrc_reserve     = 0LL;
    amm.spax_reserve    = 0LL;
    amm.total_lp_shares = 0LL;
    amm_tbl.set(amm, get_self());

    for (auto it = lps.begin(); it != lps.end(); ) {
        it = lps.erase(it);
    }

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), rex_account, eosio::asset(move_qrc, QRC_SYMBOL), std::string("amm_seed"))
    ).send();
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), rex_account, eosio::asset(move_spax, SPAX_SYMBOL), std::string("amm_seed"))
    ).send();
}

void qrandom_paradice_contract::latchammmig(eosio::name caller) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        caller == cfg.admin_account || caller == get_self(),
        "latchammmig requires admin_account or contract authority"
    );

    ammstate_singleton amm_tbl(get_self(), get_self().value);
    const auto amm = amm_tbl.get_or_default(amm_state_row{});
    eosio::check(
        !amm.initialized && amm.qrc_reserve == 0LL && amm.spax_reserve == 0LL && amm.total_lp_shares == 0LL,
        "cannot latchammmig while local AMM holds unmigrated reserves; run migrateamm first"
    );

    ammmig_singleton mig_tbl(get_self(), get_self().value);
    if (mig_tbl.exists() && mig_tbl.get().amm_migrated) {
        return; // Idempotent when already permanently latched
    }
    bool rex_live = false;
    if (eosio::is_account("eosio.rex"_n)) {
        external::rex_amm_state_singleton rex_amm("eosio.rex"_n, "eosio.rex"_n.value);
        rex_live = rex_amm.exists() && rex_amm.get().initialized;
    }
    eosio::check(rex_live, "latchammmig requires canonical eosio.rex::ammstate to be initialized");
    mig_tbl.set(amm_migration_row{true, "eosio.rex"_n, now_sec()}, get_self());
}

void qrandom_paradice_contract::setbpcomm(eosio::name bp_account, uint16_t commission_bps) {
    require_auth(bp_account);
    eosio::check(commission_bps <= MAX_BP_COMMISSION_BPS, "BP commission_bps must be <= 5000 bps");
    {
        external::eosio_producers_table prods_tbl("eosio"_n, "eosio"_n.value);
        if (prods_tbl.begin() != prods_tbl.end()) {
            eosio::check(
                prods_tbl.find(bp_account.value) != prods_tbl.end(),
                "bp_account is not a registered producer in eosio::producers"
            );
        }
    }

    const eosio::time_point_sec now = now_sec();
    bpstakers_table bpst(get_self(), get_self().value);
    auto bp_it = bpst.find(bp_account.value);
    if (bp_it != bpst.end()) {
        sync_matured_bp_commission(bpst, bp_it, now);
        bp_it = bpst.find(bp_account.value);
    }

    const uint16_t cur_comm = (bp_it != bpst.end()) ? bp_it->commission_bps : DEFAULT_BP_COMMISSION_BPS;
    if (commission_bps > cur_comm) {
        eosio::check(
            commission_bps - cur_comm <= MAX_BP_COMMISSION_STEP_BPS,
            "BP commission increase exceeds max step of 1000 bps (10%)"
        );
    }

    bppoolcfg_table pcfg(get_self(), get_self().value);
    auto pc_it = pcfg.find(bp_account.value);

    if (bp_it == bpst.end()) {
        const uint16_t init_comm = (commission_bps <= DEFAULT_BP_COMMISSION_BPS)
            ? commission_bps
            : DEFAULT_BP_COMMISSION_BPS;
        bp_it = bpst.emplace(bp_account, [&](auto& row) {
            row.bp_account     = bp_account;
            row.commission_bps = init_comm;
        });
    }

    if (commission_bps <= cur_comm) {
        bpst.modify(bp_it, eosio::same_payer, [&](auto& row) {
            row.commission_bps = commission_bps;
        });
        if (pc_it != pcfg.end() && pc_it->has_pending_commission) {
            pcfg.modify(pc_it, eosio::same_payer, [](auto& row) {
                row.has_pending_commission  = false;
                row.pending_commission_bps  = 0U;
                row.commission_effective_at = eosio::time_point_sec{};
            });
        }
    } else {
        const eosio::time_point_sec eff_at(now.sec_since_epoch() + BP_COMMISSION_TIMELOCK_SEC);
        if (pc_it == pcfg.end()) {
            pcfg.emplace(bp_account, [&](auto& row) {
                row.bp_account              = bp_account;
                row.accept_external_stake   = false;
                row.max_external_spax_units = 0LL;
                row.has_pending_commission  = true;
                row.pending_commission_bps  = commission_bps;
                row.commission_effective_at = eff_at;
            });
        } else {
            pcfg.modify(pc_it, eosio::same_payer, [&](auto& row) {
                row.has_pending_commission  = true;
                row.pending_commission_bps  = commission_bps;
                row.commission_effective_at = eff_at;
            });
        }
    }
}

void qrandom_paradice_contract::setbppoolcfg(
    eosio::name bp_account,
    bool        accept_external_stake,
    int64_t     max_external_spax_units
) {
    require_auth(bp_account);
    eosio::check(
        max_external_spax_units >= 0LL && max_external_spax_units <= eosio::asset::max_amount,
        "max_external_spax_units out of range"
    );
    {
        external::eosio_producers_table prods_tbl("eosio"_n, "eosio"_n.value);
        if (prods_tbl.begin() != prods_tbl.end()) {
            eosio::check(
                prods_tbl.find(bp_account.value) != prods_tbl.end(),
                "bp_account is not a registered producer in eosio::producers"
            );
        }
    }

    bpstakers_table bpst(get_self(), get_self().value);
    if (bpst.find(bp_account.value) == bpst.end()) {
        bpst.emplace(bp_account, [&](auto& row) {
            row.bp_account     = bp_account;
            row.commission_bps = DEFAULT_BP_COMMISSION_BPS;
        });
    }

    bppoolcfg_table pcfg(get_self(), get_self().value);
    auto pc_it = pcfg.find(bp_account.value);
    if (pc_it == pcfg.end()) {
        pcfg.emplace(bp_account, [&](auto& row) {
            row.bp_account              = bp_account;
            row.accept_external_stake   = accept_external_stake;
            row.max_external_spax_units = max_external_spax_units;
        });
    } else {
        pcfg.modify(pc_it, eosio::same_payer, [&](auto& row) {
            row.accept_external_stake   = accept_external_stake;
            row.max_external_spax_units = max_external_spax_units;
        });
    }
    auto bp_chk = bpst.find(bp_account.value);
    eosio::check(
        bp_chk != bpst.end() &&
        bp_chk->total_staked_spax >= 0LL &&
        bp_chk->total_staked_spax <= SPAX_SUPPLY_CEILING_UNITS,
        "BP total_staked_spax out of bounds"
    );
}

void qrandom_paradice_contract::applybpcomm(eosio::name caller, eosio::name bp_account) {
    require_auth(caller);
    bpstakers_table bpst(get_self(), get_self().value);
    auto bp_it = bpst.find(bp_account.value);
    eosio::check(bp_it != bpst.end(), "BP staker pool not found");

    bppoolcfg_table pcfg(get_self(), get_self().value);
    auto pc_it = pcfg.find(bp_account.value);
    eosio::check(
        pc_it != pcfg.end() && pc_it->has_pending_commission,
        "no pending BP commission update"
    );
    const eosio::time_point_sec now = now_sec();
    eosio::check(
        now.sec_since_epoch() >= pc_it->commission_effective_at.sec_since_epoch(),
        "96h BP commission timelock has not elapsed"
    );
    sync_matured_bp_commission(bpst, bp_it, now);
}

void qrandom_paradice_contract::syncbpstats(eosio::name caller, eosio::name bp_account, uint32_t blocks_in_epoch) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        caller == cfg.admin_account || caller == cfg.verifier_account || caller == get_self(),
        "syncbpstats requires admin or verifier authority"
    );
    bpstakers_table bpst(get_self(), get_self().value);
    auto bp_it = bpst.find(bp_account.value);
    if (bp_it == bpst.end()) {
        bpst.emplace(get_self(), [&](auto& row) {
            row.bp_account      = bp_account;
            row.blocks_in_epoch = blocks_in_epoch;
        });
    } else {
        bpst.modify(bp_it, eosio::same_payer, [&](auto& row) {
            row.blocks_in_epoch = blocks_in_epoch;
        });
    }
}

void qrandom_paradice_contract::unstakebp(eosio::name staker, eosio::name bp_account, int64_t spax_units) {
    require_auth(staker);
    eosio::check(spax_units >= 0LL, "unstake spax_units cannot be negative");
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();

    bpstakers_table bpst(get_self(), get_self().value);
    auto bp_it = bpst.find(bp_account.value);
    eosio::check(bp_it != bpst.end(), "BP staker pool not found");

    stakerdivs_table sdivs(get_self(), bp_account.value);
    auto sd_it = sdivs.find(staker.value);

    bpunbonds_table unbonds(get_self(), bp_account.value);
    auto ub_it = unbonds.find(staker.value);

    const eosio::time_point_sec now = now_sec();
    const bool has_pending_unbond = (ub_it != unbonds.end() && ub_it->unbonding_spax > 0LL);
    const bool cooldown_elapsed =
        has_pending_unbond && (now.sec_since_epoch() >= ub_it->unlock_at.sec_since_epoch());

    bool self_bp_approved = false;
    bool self_bp_slashed  = false;
    if (staker == bp_account && eosio::is_account("eosio"_n)) {
        external::eosio_producers_table prods("eosio"_n, "eosio"_n.value);
        auto pit = prods.find(bp_account.value);
        if (pit != prods.end() && pit->approved) {
            self_bp_approved = true;
        }
        external::eosio_prodmeta_table pmeta("eosio"_n, "eosio"_n.value);
        auto mit = pmeta.find(bp_account.value);
        if (mit != pmeta.end() && mit->slashed) {
            self_bp_slashed = true;
        }
    }

    // Step 2: Claim matured 72h exit-unbond request (`claimbpunbnd` or `unstakebp(..., 0)`)
    if (spax_units == 0LL) {
        eosio::check(has_pending_unbond, "no pending BP unbond request");
        eosio::check(cooldown_elapsed, "72h BP stake hold cooldown has not elapsed");
        eosio::check(!self_bp_slashed, "slashed validator BP unbond is frozen pending slash resolution");

        const int64_t release_units = ub_it->unbonding_spax;
        eosio::check(release_units > 0LL, "insufficient matured BP unbond SPAX");

        unbonds.erase(ub_it);

        qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
        const auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.spx_token_contract,
            "transfer"_n,
            std::make_tuple(get_self(), staker, eosio::asset(release_units, resolve_core_symbol(cfg2)), std::string("SP8DE BP unstake SPAX"))
        ).send();
        return;
    }

    // Step 1: `spax_units > 0` ALWAYS initiates a new exit-based 72h unbonding from active `staked_spax`
    eosio::check(
        spax_units > 0LL && sd_it != sdivs.end() && sd_it->staked_spax >= spax_units,
        "insufficient BP staked SPAX"
    );
    eosio::check(
        bp_it->total_staked_spax >= 0LL &&
        bp_it->total_staked_spax >= sd_it->staked_spax &&
        bp_it->total_staked_spax >= spax_units,
        "BP total_staked_spax underflow"
    );
    if (self_bp_approved || self_bp_slashed) {
        external::eosio_valgate_singleton vg_sgt("eosio"_n, "eosio"_n.value);
        const auto vg = vg_sgt.get_or_default(external::eosio_valgate_view{});
        if (vg.enforce_validator_bond && vg.min_validator_spax_units > 0LL) {
            const int64_t cur_own = get_bp_own_bond_units(bp_account);
            eosio::check(
                cur_own >= spax_units && (cur_own - spax_units) >= vg.min_validator_spax_units,
                "approved or slashed validator cannot unbond below min_validator_spax_units"
            );
        }
    }
    const int64_t cur_unbonding = (ub_it != unbonds.end()) ? ub_it->unbonding_spax : 0LL;
    eosio::check(
        cur_unbonding <= eosio::asset::max_amount - spax_units,
        "BP unbonding_spax overflow"
    );

    bool    zero_active_stake = false;
    bool    erase_sdiv        = false;
    int64_t rem_sd_staked     = 0LL;
    sdivs.modify(sd_it, eosio::same_payer, [&](auto& row) {
        settle_bp_staker_dividends(*bp_it, row);
        row.staked_spax  -= spax_units;
        rem_sd_staked     = row.staked_spax;
        zero_active_stake = (row.staked_spax == 0LL);
        erase_sdiv        = (row.staked_spax == 0LL && row.unclaimed_qrc == 0LL && row.unclaimed_spax == 0LL);
    });
    bpstakemeta_table hmeta(get_self(), bp_account.value);
    auto hm_it = hmeta.find(staker.value);
    if (hm_it != hmeta.end() && zero_active_stake) {
        hmeta.erase(hm_it);
    }
    if (erase_sdiv) {
        sdivs.erase(sd_it);
    }
    int64_t rem_bp_total = 0LL;
    bpst.modify(bp_it, eosio::same_payer, [&](auto& row) {
        row.total_staked_spax -= spax_units;
        rem_bp_total           = row.total_staked_spax;
    });
    eosio::check(
        rem_sd_staked >= 0LL && rem_bp_total >= rem_sd_staked && rem_bp_total <= SPAX_SUPPLY_CEILING_UNITS,
        "BP unstake O(1) incremental aggregate invariant violated"
    );

    const eosio::time_point_sec unlock_tp(now.sec_since_epoch() + MIN_VAULT_UNBOND_SEC);
    if (ub_it == unbonds.end()) {
        unbonds.emplace(get_self(), [&](auto& row) {
            row.staker         = staker;
            row.unbonding_spax = spax_units;
            row.unlock_at      = unlock_tp;
        });
    } else {
        unbonds.modify(ub_it, eosio::same_payer, [&](auto& row) {
            row.unbonding_spax += spax_units;
            row.unlock_at       = unlock_tp;
        });
    }
    notify_eosio_bp_votes_changed();
}

void qrandom_paradice_contract::claimbpunbnd(eosio::name staker, eosio::name bp_account) {
    require_auth(staker);
    unstakebp(staker, bp_account, 0LL);
}

void qrandom_paradice_contract::claimbpreward(eosio::name actor, eosio::name bp_account) {
    require_auth(actor);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();

    bpstakers_table bpst(get_self(), get_self().value);
    auto bp_it = bpst.find(bp_account.value);
    eosio::check(bp_it != bpst.end(), "BP staker pool not found");

    int64_t out_qrc  = 0LL;
    int64_t out_spax = 0LL;
    stakerdivs_table sdivs(get_self(), bp_account.value);
    auto sd_it = sdivs.find(actor.value);

    if (actor == bp_account) {
        bool erase_self_sdiv = false;
        if (sd_it != sdivs.end()) {
            sdivs.modify(sd_it, eosio::same_payer, [&](auto& row) {
                settle_bp_staker_dividends(*bp_it, row);
                out_qrc  += row.unclaimed_qrc;
                out_spax += row.unclaimed_spax;
                row.unclaimed_qrc  = 0LL;
                row.unclaimed_spax = 0LL;
                erase_self_sdiv    = (row.staked_spax == 0LL);
            });
        }
        out_qrc  += bp_it->unclaimed_bp_qrc;
        out_spax += bp_it->unclaimed_bp_spax;
        eosio::check(out_qrc > 0LL || out_spax > 0LL, "no unclaimed BP rewards");
        if (erase_self_sdiv) {
            sdivs.erase(sd_it);
        }
        if (bp_it->unclaimed_bp_qrc > 0LL || bp_it->unclaimed_bp_spax > 0LL) {
            bpst.modify(bp_it, eosio::same_payer, [&](auto& row) {
                row.unclaimed_bp_qrc  = 0LL;
                row.unclaimed_bp_spax = 0LL;
            });
        }
    } else {
        eosio::check(sd_it != sdivs.end(), "staker row not found");
        bool erase_sdiv = false;
        sdivs.modify(sd_it, eosio::same_payer, [&](auto& row) {
            settle_bp_staker_dividends(*bp_it, row);
            out_qrc    = row.unclaimed_qrc;
            out_spax   = row.unclaimed_spax;
            row.unclaimed_qrc  = 0LL;
            row.unclaimed_spax = 0LL;
            erase_sdiv = (row.staked_spax == 0LL);
        });
        eosio::check(out_qrc > 0LL || out_spax > 0LL, "no unclaimed staker dividends");
        if (erase_sdiv) {
            sdivs.erase(sd_it);
        }
    }

    if (out_qrc > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "transfer"_n,
            std::make_tuple(get_self(), actor, eosio::asset(out_qrc, QRC_SYMBOL), std::string("SP8DE BP staker QRC claim"))
        ).send();
    }
    if (out_spax > 0LL) {
        qrandcfg2_singleton cfg2_tbl(get_self(), get_self().value);
        const auto cfg2 = cfg2_tbl.get_or_default(qrand_cfg2_row{});
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.spx_token_contract,
            "transfer"_n,
            std::make_tuple(get_self(), actor, eosio::asset(out_spax, resolve_core_symbol(cfg2)), std::string("SP8DE BP RAM fee SPAX claim"))
        ).send();
    }
}

void qrandom_paradice_contract::reqbeacon(
    eosio::name        caller,
    uint64_t           context_id,
    uint8_t            k_count,
    eosio::checksum256 context_32b
) {
    require_auth(caller);
    eosio::check(context_id > 0ULL, "beacon context_id must be positive");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    require_consumer_spax_stake(cfg, caller);

    const size_t min_t = std::max<size_t>(MIN_BEACON_DISTINCT_TICKETS, static_cast<size_t>(cfg.threshold_t));
    eosio::check(
        static_cast<size_t>(k_count) >= min_t && static_cast<size_t>(k_count) <= MAX_BEACON_TICKETS,
        "reqbeacon k_count must be in [3..MAX_BEACON_TICKETS]"
    );

    const eosio::time_point_sec now = now_sec();
    pendbeacons_table pendbeacons(get_self(), caller.value);
    auto existing_pb = pendbeacons.find(context_id);
    if (existing_pb != pendbeacons.end()) {
        const bool stale_pb =
            existing_pb->drawn ||
            (now.sec_since_epoch() >=
             existing_pb->assigned_at.sec_since_epoch() + TICKET_AVAILABLE_TTL_SEC + BEACON_RETENTION_SEC);
        eosio::check(stale_pb, "beacon context_id already assigned for caller");
        pendbeacons.erase(existing_pb);
    }

    beaconreqs_table reqs(get_self(), caller.value);
    auto existing_req = reqs.find(context_id);
    eosio::check(existing_req == reqs.end(), "reqbeacon context_id already queued for caller");

    const uint64_t needed = static_cast<uint64_t>(k_count);
    const auto credit_split = debit_credits_and_accrue_fee(cfg, caller, needed);
    const uint64_t future_beacon_id = cfg.next_beacon_id;
    cfg_tbl.set(cfg, get_self());

    const uint16_t paid_ratio_bps = static_cast<uint16_t>(
        (static_cast<__uint128_t>(credit_split.paid_used) * 10000ULL) / static_cast<__uint128_t>(needed)
    );
    reqs.emplace(caller, [&](auto& row) {
        row.context_id          = context_id;
        row.caller              = caller;
        row.k_count             = k_count;
        row.context_32b         = context_32b;
        row.min_after_beacon_id = future_beacon_id;
        row.paid_ratio_bps      = paid_ratio_bps;
        row.requested_at        = now;
    });
}

void qrandom_paradice_contract::fulfillreq(
    eosio::name caller,
    eosio::name request_owner,
    uint64_t    context_id
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    beaconreqs_table reqs(get_self(), request_owner.value);
    auto r_it = reqs.find(context_id);
    eosio::check(r_it != reqs.end(), "pending reqbeacon not found");

    beacons_table beacons(get_self(), get_self().value);
    auto b_start = beacons.lower_bound(r_it->min_after_beacon_id);
    eosio::check(
        b_start != beacons.end() && b_start->beacon_digest != eosio::checksum256{},
        "fulfillreq requires post-request anchor beacon to be finalized first"
    );

    lafortunasel_singleton sel_tbl(get_self(), get_self().value);
    auto sel_state = sel_tbl.get_or_default(lafortuna_sel_state_row{});
    const uint64_t assign_seq = sel_state.next_assign_seq++;
    sel_tbl.set(sel_state, get_self());

    const eosio::time_point_sec now = now_sec();
    std::vector<uint64_t> expired_zombie_ids;
    std::vector<uint64_t> ticket_ids;
    bool found_pre_anchor_shelf = false;
    for (auto b_it = b_start; b_it != beacons.end(); ++b_it) {
        if (b_it->beacon_digest == eosio::checksum256{}) {
            continue;
        }
        // Check whether at least `k_count` distinct buckets existed on or before `b_it->drawn_at`
        entropytickets_table tks_chk(get_self(), get_self().value);
        generators_table gens_chk(get_self(), get_self().value);
        genmeta_table gm_chk(get_self(), get_self().value);
        auto by_cs = tks_chk.get_index<"bychipstatus"_n>();
        const uint8_t avail_st = static_cast<uint8_t>(ticket_status_enum::AVAILABLE);
        size_t pre_anchor_chips = 0U;
        for (auto g_it = gens_chk.begin(); g_it != gens_chk.end(); ++g_it) {
            auto gm_it = gm_chk.find(g_it->owner.value);
            if (g_it->quarantined || (gm_it != gm_chk.end() && gm_it->tier != 0U)) continue;
            const uint128_t cs_key =
                (static_cast<uint128_t>(avail_st) << 64U) | static_cast<uint128_t>(g_it->chip_id);
            for (auto it = by_cs.lower_bound(cs_key);
                 it != by_cs.end() && it->status == avail_st && it->chip_id == g_it->chip_id;
                 ++it) {
                if (it->generator_account == g_it->owner &&
                    !it->beacon_consumed &&
                    it->context_id == 0ULL &&
                    now.sec_since_epoch() <= it->reveal_deadline.sec_since_epoch() &&
                    it->committed_at.sec_since_epoch() <= b_it->drawn_at.sec_since_epoch()) {
                    ++pre_anchor_chips;
                    break;
                }
            }
        }
        if (pre_anchor_chips >= static_cast<size_t>(r_it->k_count)) {
            ticket_ids = select_lafortuna_tickets(
                cfg,
                b_it->beacon_digest,
                assign_seq,
                static_cast<size_t>(r_it->k_count),
                now,
                expired_zombie_ids,
                b_it->drawn_at
            );
            found_pre_anchor_shelf = true;
            break;
        }
    }
    eosio::check(
        found_pre_anchor_shelf,
        "fulfillreq requires >= k_count AVAILABLE tickets committed at or before a finalized post-request anchor beacon"
    );

    entropytickets_table tickets(get_self(), get_self().value);
    for (uint64_t zid : expired_zombie_ids) {
        auto z_it = tickets.find(zid);
        if (z_it != tickets.end() &&
            z_it->status == static_cast<uint8_t>(ticket_status_enum::AVAILABLE) &&
            z_it->context_id == 0ULL &&
            now.sec_since_epoch() > z_it->reveal_deadline.sec_since_epoch()) {
            tickets.modify(z_it, eosio::same_payer, [&](auto& row) {
                row.status = static_cast<uint8_t>(ticket_status_enum::EXPIRED);
            });
        }
    }

    promotkts_table ptks(get_self(), get_self().value);
    if (r_it->paid_ratio_bps < 10000U) {
        for (uint64_t tid : ticket_ids) {
            auto pt_it = ptks.find(tid);
            if (pt_it == ptks.end()) {
                ptks.emplace(get_self(), [&](auto& row) {
                    row.ticket_id      = tid;
                    row.paid_ratio_bps = r_it->paid_ratio_bps;
                });
            } else {
                ptks.modify(pt_it, eosio::same_payer, [&](auto& row) {
                    row.paid_ratio_bps = r_it->paid_ratio_bps;
                });
            }
        }
    } else {
        for (uint64_t tid : ticket_ids) {
            auto pt_it = ptks.find(tid);
            if (pt_it != ptks.end()) {
                ptks.erase(pt_it);
            }
        }
    }

    ticketmeta_table tmeta(get_self(), get_self().value);
    for (uint64_t tid : ticket_ids) {
        auto t_it = tickets.find(tid);
        auto tm_it = tmeta.find(tid);
        const bool is_v4 = (tm_it != tmeta.end() && tm_it->ticket_format_ver == 4U) ||
                           (!t_it->encrypted_shamir_shares.empty() &&
                            t_it->encrypted_shamir_shares[0U].size() == V4_ENCRYPTED_SHARE_BYTES);
        const uint32_t rev_win = is_v4 ? V4_TICKET_REVEAL_WINDOW_SEC : TICKET_AVAILABLE_TTL_SEC;
        tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.status          = static_cast<uint8_t>(ticket_status_enum::COMMITTED);
            row.context_id      = context_id;
            row.reveal_deadline = eosio::time_point_sec(now.sec_since_epoch() + rev_win);
        });
    }

    const eosio::checksum256 saved_ctx = r_it->context_32b;
    reqs.erase(r_it);

    pendbeacons_table pendbeacons(get_self(), request_owner.value);
    pendbeacons.emplace(caller, [&](auto& row) {
        row.context_id  = context_id;
        row.caller      = request_owner;
        row.ticket_ids  = ticket_ids;
        row.context_32b = saved_ctx;
        row.assigned_at = now;
        row.drawn       = false;
    });
}

void qrandom_paradice_contract::cancelreq(
    eosio::name caller,
    uint64_t    context_id
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");

    beaconreqs_table reqs(get_self(), caller.value);
    auto r_it = reqs.find(context_id);
    eosio::check(r_it != reqs.end(), "pending reqbeacon not found");

    const eosio::time_point_sec now = now_sec();
    eosio::check(
        now.sec_since_epoch() >= r_it->requested_at.sec_since_epoch() + TICKET_AVAILABLE_TTL_SEC,
        "reqbeacon cancellation timeout (3600s) has not yet elapsed"
    );

    const uint64_t total_credits = static_cast<uint64_t>(r_it->k_count);
    const uint64_t paid_refund = static_cast<uint64_t>(
        (static_cast<__uint128_t>(total_credits) * static_cast<__uint128_t>(r_it->paid_ratio_bps) + 5000ULL) / 10000ULL
    );
    const uint64_t promo_refund = (total_credits > paid_refund) ? (total_credits - paid_refund) : 0ULL;
    reqs.erase(r_it);

    if (paid_refund > 0ULL) {
        credits_table creds(get_self(), get_self().value);
        auto c_it = creds.find(caller.value);
        if (c_it == creds.end()) {
            creds.emplace(caller, [&](auto& row) {
                row.owner           = caller;
                row.balance_credits = paid_refund;
                row.lifetime_issued = paid_refund;
                row.expires_at      = eosio::time_point_sec(0U);
            });
        } else {
            creds.modify(c_it, eosio::same_payer, [&](auto& row) {
                row.balance_credits += paid_refund;
            });
        }
    }
    if (promo_refund > 0ULL) {
        promocreds_table pcreds(get_self(), get_self().value);
        auto p_it = pcreds.find(caller.value);
        if (p_it == pcreds.end()) {
            pcreds.emplace(caller, [&](auto& row) {
                row.owner                 = caller;
                row.promo_balance_credits = promo_refund;
                row.lifetime_promo_issued = promo_refund;
                row.expires_at            = eosio::time_point_sec(0U);
            });
        } else {
            pcreds.modify(p_it, eosio::same_payer, [&](auto& row) {
                row.promo_balance_credits += promo_refund;
            });
        }
    }
}

void qrandom_paradice_contract::setspaxgate(
    bool    enforce_guardian_spax_bond,
    int64_t min_guardian_spax_units,
    bool    enforce_consumer_spax_stake,
    int64_t min_consumer_spax_units,
    bool    enforce_two_step_reqbeacon
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        has_auth(cfg.admin_account) || has_auth(get_self()),
        "setspaxgate requires admin_account or contract authority"
    );
    eosio::check(
        min_guardian_spax_units >= 0LL && min_consumer_spax_units >= 0LL,
        "spaxgate minimum thresholds cannot be negative"
    );

    spaxgate_singleton sgate_tbl(get_self(), get_self().value);
    spax_stake_gate_row row{};
    row.enforce_guardian_spax_bond  = enforce_guardian_spax_bond;
    row.min_guardian_spax_units     = min_guardian_spax_units;
    row.enforce_consumer_spax_stake = enforce_consumer_spax_stake;
    row.min_consumer_spax_units     = min_consumer_spax_units;
    row.enforce_two_step_reqbeacon  = enforce_two_step_reqbeacon;
    sgate_tbl.set(row, get_self());
}

void qrandom_paradice_contract::prunebpstkr(eosio::name bp_account) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        has_auth(cfg.admin_account) || has_auth(get_self()),
        "prunebpstkr requires admin_account or contract authority"
    );

    {
        external::eosio_producers_table prods_tbl("eosio"_n, "eosio"_n.value);
        if (prods_tbl.begin() != prods_tbl.end()) {
            eosio::check(
                prods_tbl.find(bp_account.value) == prods_tbl.end(),
                "cannot prune an active registered producer from bpstakers"
            );
        }
    }

    bpstakers_table bpst(get_self(), get_self().value);
    auto bp_it = bpst.find(bp_account.value);
    eosio::check(bp_it != bpst.end(), "bp_account not found in bpstakers");
    eosio::check(
        bp_it->total_staked_spax == 0LL &&
        bp_it->unclaimed_bp_qrc == 0LL &&
        bp_it->unclaimed_bp_spax == 0LL,
        "cannot prune bpstakers row with non-zero stake or unclaimed rewards"
    );

    stakerdivs_table sdivs(get_self(), bp_account.value);
    eosio::check(sdivs.begin() == sdivs.end(), "cannot prune bpstakers row with existing stakerdivs rows");
    bpunbonds_table unbonds(get_self(), bp_account.value);
    eosio::check(unbonds.begin() == unbonds.end(), "cannot prune bpstakers row with pending bpunbonds rows");
    bppoolcfg_table pcfg(get_self(), get_self().value);
    auto pc_it = pcfg.find(bp_account.value);
    if (pc_it != pcfg.end()) {
        pcfg.erase(pc_it);
    }
    bpst.erase(bp_it);
}

void qrandom_paradice_contract::setbpgate(
    bool     enforce_bp_own_bond,
    int64_t  min_bp_own_spax_units,
    uint16_t qc_weight_bps,
    uint16_t min_qc_participation_bps
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        has_auth(cfg.admin_account) || has_auth(get_self()),
        "setbpgate requires admin_account or contract authority"
    );
    eosio::check(
        min_bp_own_spax_units >= 0LL && min_bp_own_spax_units <= eosio::asset::max_amount,
        "min_bp_own_spax_units out of range"
    );
    eosio::check(qc_weight_bps <= 10000U && min_qc_participation_bps <= 10000U, "QC bps must be <= 10000");

    bpgate_singleton bpg_tbl(get_self(), get_self().value);
    bp_bond_gate_row row{};
    row.enforce_bp_own_bond      = enforce_bp_own_bond;
    row.min_bp_own_spax_units    = min_bp_own_spax_units;
    row.qc_weight_bps            = qc_weight_bps;
    row.min_qc_participation_bps = min_qc_participation_bps;
    bpg_tbl.set(row, get_self());
}

void qrandom_paradice_contract::syncbpstats2(
    eosio::name caller,
    eosio::name bp_account,
    uint32_t    blocks_in_epoch,
    uint32_t    qcs_signed_in_epoch,
    uint32_t    expected_qcs_in_epoch
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        caller == cfg.admin_account || caller == cfg.verifier_account || caller == get_self(),
        "syncbpstats2 requires admin or verifier authority"
    );
    eosio::check(
        qcs_signed_in_epoch <= expected_qcs_in_epoch,
        "qcs_signed_in_epoch cannot exceed expected_qcs_in_epoch"
    );

    bpstakers_table bpst(get_self(), get_self().value);
    auto bp_it = bpst.find(bp_account.value);
    if (bp_it == bpst.end()) {
        bpst.emplace(get_self(), [&](auto& row) {
            row.bp_account      = bp_account;
            row.blocks_in_epoch = blocks_in_epoch;
        });
    } else {
        bpst.modify(bp_it, eosio::same_payer, [&](auto& row) {
            row.blocks_in_epoch = blocks_in_epoch;
        });
    }

    bpqcstats_table bpqc(get_self(), get_self().value);
    auto qc_it = bpqc.find(bp_account.value);
    const eosio::time_point_sec now = now_sec();
    if (qc_it == bpqc.end()) {
        bpqc.emplace(get_self(), [&](auto& row) {
            row.bp_account            = bp_account;
            row.qcs_signed_in_epoch   = qcs_signed_in_epoch;
            row.expected_qcs_in_epoch = expected_qcs_in_epoch;
            row.updated_at            = now;
        });
    } else {
        bpqc.modify(qc_it, eosio::same_payer, [&](auto& row) {
            row.qcs_signed_in_epoch   = qcs_signed_in_epoch;
            row.expected_qcs_in_epoch = expected_qcs_in_epoch;
            row.updated_at            = now;
        });
    }
}

void qrandom_paradice_contract::setguardcfg(
    bool     enable_rotating_committees,
    uint8_t  committee_size_n,
    uint8_t  ack_quorum,
    uint8_t  max_per_operator_group,
    uint8_t  miss_exclude_threshold,
    uint32_t exclusion_cooldown_sec
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        has_auth(cfg.admin_account) || has_auth(get_self()),
        "setguardcfg requires admin_account or contract authority"
    );
    const uint8_t bft_min = static_cast<uint8_t>(2U * static_cast<uint16_t>(cfg.threshold_t) - 1U);
    eosio::check(
        committee_size_n >= bft_min && committee_size_n <= 21U,
        "committee_size_n must be in [2*threshold_t - 1 .. 21]"
    );
    eosio::check(
        ack_quorum >= bft_min && ack_quorum <= committee_size_n,
        "ack_quorum must be in [2*threshold_t - 1 .. committee_size_n]"
    );
    eosio::check(
        max_per_operator_group >= 1U && max_per_operator_group < cfg.threshold_t,
        "max_per_operator_group must be in [1 .. threshold_t - 1] to preserve pre-draw secrecy"
    );
    eosio::check(miss_exclude_threshold >= 1U && exclusion_cooldown_sec >= 30U, "invalid guardian liveness parameters");

    guardcfg_singleton gcfg_tbl(get_self(), get_self().value);
    guardian_committee_cfg_row row{};
    row.enable_rotating_committees = enable_rotating_committees;
    row.committee_size_n           = committee_size_n;
    row.ack_quorum                 = ack_quorum;
    row.max_per_operator_group     = max_per_operator_group;
    row.miss_exclude_threshold     = miss_exclude_threshold;
    row.exclusion_cooldown_sec     = exclusion_cooldown_sec;
    gcfg_tbl.set(row, get_self());
}

void qrandom_paradice_contract::setguardcfg2(
    bool     require_committee_hash,
    bool     exclude_own_group,
    uint32_t max_exclusion_cooldown_sec
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        has_auth(cfg.admin_account) || has_auth(get_self()),
        "setguardcfg2 requires admin_account or contract authority"
    );
    eosio::check(
        max_exclusion_cooldown_sec >= 30U && max_exclusion_cooldown_sec <= 604800U,
        "max_exclusion_cooldown_sec must be in [30 .. 604800]"
    );

    guardcfg2_singleton gcfg2_tbl(get_self(), get_self().value);
    guardian_committee_cfg2_row row{};
    row.require_committee_hash     = require_committee_hash;
    row.exclude_own_group          = exclude_own_group;
    row.max_exclusion_cooldown_sec = max_exclusion_cooldown_sec;
    gcfg2_tbl.set(row, get_self());
}

void qrandom_paradice_contract::setguardgrp(
    eosio::name caller,
    eosio::name guardian,
    eosio::name operator_group_id,
    bool        active
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        caller == cfg.admin_account || caller == get_self(),
        "setguardgrp requires admin_account or contract authority"
    );
    eosio::check(operator_group_id != eosio::name{}, "operator_group_id cannot be empty");
    validators_table vals(get_self(), get_self().value);
    eosio::check(vals.find(guardian.value) != vals.end(), "guardian not registered in validators");

    guardmeta_table gmeta(get_self(), get_self().value);
    auto gm_it = gmeta.find(guardian.value);
    if (gm_it == gmeta.end()) {
        gmeta.emplace(get_self(), [&](auto& row) {
            row.guardian          = guardian;
            row.operator_group_id = operator_group_id;
            row.active            = active;
        });
    } else {
        gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
            row.operator_group_id = operator_group_id;
            row.active            = active;
            if (active) {
                row.auto_excluded           = false;
                row.consecutive_missed_acks = 0U;
                row.excluded_until          = eosio::time_point_sec(0U);
            }
        });
    }
}

void qrandom_paradice_contract::guardhb(eosio::name guardian) {
    require_auth(guardian);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    validators_table vals(get_self(), get_self().value);
    eosio::check(vals.find(guardian.value) != vals.end(), "guardian not registered in validators");
    require_bonded_guardian(cfg, guardian);

    guardmeta_table gmeta(get_self(), get_self().value);
    auto gm_it = gmeta.find(guardian.value);
    const eosio::time_point_sec now = now_sec();
    if (gm_it == gmeta.end()) {
        gmeta.emplace(guardian, [&](auto& row) {
            row.guardian          = guardian;
            row.operator_group_id = guardian;
            row.active            = true;
            row.auto_excluded     = false;
            row.last_ack_at       = now;
        });
    } else {
        eosio::check(gm_it->active, "guardian disabled by governance");
        gmeta.modify(gm_it, eosio::same_payer, [&](auto& row) {
            row.auto_excluded  = false;
            row.excluded_until = eosio::time_point_sec(0U);
            row.last_ack_at    = now;
        });
    }
}

void qrandom_paradice_contract::sweepguardlv(eosio::name caller, uint32_t max_tickets) {
    require_auth(caller);
    eosio::check(max_tickets >= 1U && max_tickets <= 64U, "max_tickets must be in 1..64");
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    (void)tally_expired_pending_committees_internal(cfg, now_sec(), max_tickets);
}

void qrandom_paradice_contract::drawjackpot(eosio::name caller, uint8_t tier_id) {
    require_auth(caller);
    eosio::check(tier_id <= 2U, "tier_id must be 0 (Hourly), 1 (Daily), or 2 (Weekly)");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    jackpots_table jps(get_self(), get_self().value);
    auto j_it = jps.find(static_cast<uint64_t>(tier_id));
    eosio::check(j_it != jps.end(), "jackpot tier not initialized");
    eosio::check(j_it->pool_qrc_units > 0LL, "jackpot pool empty");

    const eosio::time_point_sec now = now_sec();
    const uint32_t due_ts = j_it->last_drawn_at.sec_since_epoch() + j_it->cadence_sec;
    eosio::check(
        now.sec_since_epoch() >= due_ts,
        "jackpot cadence window has not yet elapsed"
    );

    const uint32_t window_start = (due_ts > j_it->cadence_sec) ? (due_ts - j_it->cadence_sec) : 0U;
    generators_table gens(get_self(), get_self().value);
    genmeta_table gmeta(get_self(), get_self().value);
    genactivity_table gact(get_self(), get_self().value);
    const bool has_activity_table = (gact.begin() != gact.end());

    std::vector<eosio::name> cands;
    std::vector<eosio::name> bootstrap_cands;
    for (const auto& g : gens) {
        if (g.quarantined || g.quality_eff_bps < QUARANTINE_THRESHOLD_BPS) {
            continue;
        }
        auto gm_it = gmeta.find(g.owner.value);
        if (gm_it != gmeta.end() && gm_it->tier != 0U) {
            continue;
        }
        bootstrap_cands.push_back(g.owner);
        auto ga_it = gact.find(g.owner.value);
        if (ga_it != gact.end() &&
            (ga_it->last_available_at.sec_since_epoch() >= window_start ||
             ga_it->last_revealed_at.sec_since_epoch() >= window_start)) {
            cands.push_back(g.owner);
        }
    }
    if (cands.empty() && !has_activity_table) {
        cands = std::move(bootstrap_cands);
    }
    eosio::check(
        !cands.empty(),
        "no eligible non-quarantined generators with active ticket readiness in jackpot window"
    );

    jpcands_table jpc(get_self(), get_self().value);
    auto jc_it = jpc.find(static_cast<uint64_t>(tier_id));
    if (jc_it != jpc.end() && jc_it->draw_count == j_it->draw_count && !jc_it->candidates.empty()) {
        generators_table gens_chk(get_self(), get_self().value);
        std::vector<eosio::name> live_latched;
        live_latched.reserve(jc_it->candidates.size());
        for (const auto& cand : jc_it->candidates) {
            auto g_it = gens_chk.find(cand.value);
            if (g_it != gens_chk.end() && !g_it->quarantined && g_it->quality_eff_bps >= QUARANTINE_THRESHOLD_BPS) {
                live_latched.push_back(cand);
            }
        }
        if (!live_latched.empty()) {
            cands = std::move(live_latched);
        }
        jpc.erase(jc_it);
    }

    eosio::checksum256 anchor{};
    bool has_post_due_anchor = false;

    jpanchors_table jpa(get_self(), get_self().value);
    auto jpa_it = jpa.find(static_cast<uint64_t>(tier_id));
    if (jpa_it != jpa.end() &&
        jpa_it->draw_count == j_it->draw_count &&
        jpa_it->anchor_digest != eosio::checksum256{}) {
        anchor = jpa_it->anchor_digest;
        has_post_due_anchor = true;
        jpa.erase(jpa_it);
    } else {
        beacons_table beacons(get_self(), get_self().value);
        beaconmeta_table bmeta(get_self(), get_self().value);
        for (auto b_it = beacons.begin(); b_it != beacons.end(); ++b_it) {
            if (b_it->beacon_digest == eosio::checksum256{} ||
                b_it->drawn_at.sec_since_epoch() < due_ts) {
                continue;
            }
            auto bm_it = bmeta.find(b_it->beacon_id);
            if (bm_it != bmeta.end() && bm_it->assigned_at.sec_since_epoch() < due_ts) {
                continue;
            }
            anchor = b_it->beacon_digest;
            has_post_due_anchor = true;
            break;
        }
    }
    eosio::check(
        has_post_due_anchor,
        "drawjackpot requires a beacon assigned and finalized at or after jackpot due_ts"
    );

    const auto anc_arr = anchor.extract_as_byte_array();
    uint8_t jp_buf[20U + 32U + 1U + 8U] = {0U};
    static constexpr char JP_TAG[] = "SP8DE_JACKPOT_V2_SEL"; // 20 bytes
    std::memcpy(jp_buf, JP_TAG, 20U);
    std::memcpy(jp_buf + 20U, anc_arr.data(), 32U);
    jp_buf[52U] = tier_id;
    write_le64_local(jp_buf + 53U, j_it->draw_count);
    const auto jp_seed = eosio::sha256(reinterpret_cast<const char*>(jp_buf), sizeof(jp_buf)).extract_as_byte_array();
    const eosio::name winner = cands[sample_unbiased_index_u64_local(jp_seed, 0U, cands.size())];
    const int64_t pot = j_it->pool_qrc_units;
    const uint32_t elapsed_periods =
        (now.sec_since_epoch() - j_it->last_drawn_at.sec_since_epoch()) / j_it->cadence_sec;
    const eosio::time_point_sec aligned_drawn_at(
        j_it->last_drawn_at.sec_since_epoch() + elapsed_periods * j_it->cadence_sec
    );

    jps.modify(j_it, eosio::same_payer, [&](auto& row) {
        row.pool_qrc_units  = 0LL;
        row.last_drawn_at   = aligned_drawn_at;
        row.last_winner     = winner;
        row.last_win_amount = eosio::asset(pot, QRC_SYMBOL);
        row.draw_count     += 1ULL;
    });

    if (!credit_generator_or_vault_qrc(winner, pot)) {
        guardrewards_table grews(get_self(), get_self().value);
        auto gr_it = grews.find(winner.value);
        if (gr_it == grews.end()) {
            grews.emplace(get_self(), [&](auto& row) {
                row.guardian            = winner;
                row.unclaimed_qrc_units = pot;
            });
        } else {
            grews.modify(gr_it, get_self(), [&](auto& row) {
                row.unclaimed_qrc_units += pot;
            });
        }
    }
}

void qrandom_paradice_contract::evdraw5(
    eosio::name           consumer,
    uint64_t              context_id,
    std::vector<uint16_t> values,
    eosio::asset          fee_charged
) {
    require_auth(get_self());
    (void)consumer;
    (void)context_id;
    (void)values;
    (void)fee_charged;
}

void qrandom_paradice_contract::evbeacon(
    uint64_t                 beacon_id,
    uint64_t                 context_id,
    eosio::name              caller,
    std::vector<uint64_t>    ticket_ids,
    std::vector<eosio::name> generator_accounts,
    eosio::checksum256       beacon_digest
) {
    require_auth(get_self());
    (void)beacon_id;
    (void)context_id;
    (void)caller;
    (void)ticket_ids;
    (void)generator_accounts;
    (void)beacon_digest;
}

} // namespace qrandom_paradice
