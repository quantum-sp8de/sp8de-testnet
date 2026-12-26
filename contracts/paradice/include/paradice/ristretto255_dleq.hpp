// SPDX-License-Identifier: Apache-2.0
// SP8DE Paradice v2 — Full RFC 9496 Ristretto255 Group Arithmetic, FIPS 180-4 SHA-512,
// Canonical `< L_ristretto` Scalar Math, RFC 9496 §4.3.4 Elligator-2 Hash-to-Group,
// `96B` Chaum-Pedersen DLEQ (`SP8DE_DLEQ_V2`), Full-Deck `SPZK_SHUF_V2` Grand-Product +
// ElGamal Linear-Map Shuffle NIZK Verifier, Feldman `(t, n_comm)` Shamir VSS, and
// `<HBBI` / Low-S NIST P-256 Hardware Attestation Helpers.
// Wire-format bit-for-bit parity with `crypto/paradice_zk/{ristretto255,mental_poker}.py`.
// Pure 64-bit / 128-bit integer math (`uint64_t` / `__uint128_t`); ZERO floating-point ops.

#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>

namespace paradice::ristretto {

using bytes32 = std::array<uint8_t, 32>;
using bytes64 = std::array<uint8_t, 64>;

// Ristretto255 prime group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian)
static constexpr bytes32 L_RISTRETTO_LE = {
    0xEDU, 0xD3U, 0xF5U, 0x5CU, 0x1AU, 0x63U, 0x12U, 0x58U,
    0xD6U, 0x9CU, 0xF7U, 0xA2U, 0xDEU, 0xF9U, 0xDEU, 0x14U,
    0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
    0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x10U
};

// RFC 9496 §4.1 canonical Ristretto255 generator encoding `G_ristretto`
static constexpr bytes32 G_RISTRETTO_BYTES = {
    0xE2U, 0xF2U, 0xAEU, 0x0AU, 0x6AU, 0xBCU, 0x4EU, 0x71U,
    0xA8U, 0x84U, 0xA9U, 0x61U, 0xC5U, 0x00U, 0x51U, 0x5FU,
    0x58U, 0xE3U, 0x0BU, 0x6AU, 0xA5U, 0x82U, 0xDDU, 0x8DU,
    0xB6U, 0xA6U, 0x59U, 0x45U, 0xE0U, 0x8DU, 0x2DU, 0x76U
};

// Field prime p = 2^255 - 19 in little-endian bytes
static constexpr bytes32 FIELD_P_LE = {
    0xEDU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
    0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
    0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
    0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x7FU
};

// NIST P-256 (secp256r1) order N and N/2 in big-endian bytes for low-S ECDSA validation
static constexpr bytes32 P256_ORDER_BE = {
    0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x00U, 0x00U, 0x00U, 0x00U,
    0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
    0xBCU, 0xE6U, 0xFAU, 0xADU, 0xA7U, 0x17U, 0x9EU, 0x84U,
    0xF3U, 0xB9U, 0xCAU, 0xC2U, 0xFCU, 0x63U, 0x25U, 0x51U
};

static constexpr bytes32 P256_HALF_ORDER_BE = {
    0x7FU, 0xFFU, 0xFFU, 0xFFU, 0x80U, 0x00U, 0x00U, 0x00U,
    0x7FU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
    0xDEU, 0x73U, 0x7DU, 0x56U, 0xD3U, 0x8BU, 0xCFU, 0x42U,
    0x79U, 0xDCU, 0xE5U, 0x61U, 0x7EU, 0x31U, 0x92U, 0xA8U
};

// ============================================================================
// Pure C++17 FIPS 180-4 SHA-512 (`sha512_64b`, zero external deps, zero floats)
// ============================================================================
inline uint64_t rotr64(uint64_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (64U - n));
}

inline bytes64 sha512_64b(const uint8_t* data, size_t len) noexcept {
    static constexpr uint64_t K512[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
    };

    uint64_t h[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };

    auto compress_block = [&](const uint8_t* blk) noexcept {
        uint64_t w[80] = {0ULL};
        for (size_t i = 0U; i < 16U; ++i) {
            const size_t j = i * 8U;
            w[i] = (static_cast<uint64_t>(blk[j + 0U]) << 56U) |
                   (static_cast<uint64_t>(blk[j + 1U]) << 48U) |
                   (static_cast<uint64_t>(blk[j + 2U]) << 40U) |
                   (static_cast<uint64_t>(blk[j + 3U]) << 32U) |
                   (static_cast<uint64_t>(blk[j + 4U]) << 24U) |
                   (static_cast<uint64_t>(blk[j + 5U]) << 16U) |
                   (static_cast<uint64_t>(blk[j + 6U]) << 8U) |
                   static_cast<uint64_t>(blk[j + 7U]);
        }
        for (size_t i = 16U; i < 80U; ++i) {
            const uint64_t s0 = rotr64(w[i - 15U], 1U) ^ rotr64(w[i - 15U], 8U) ^ (w[i - 15U] >> 7U);
            const uint64_t s1 = rotr64(w[i - 2U], 19U) ^ rotr64(w[i - 2U], 61U) ^ (w[i - 2U] >> 6U);
            w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
        }
        uint64_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint64_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (size_t i = 0U; i < 80U; ++i) {
            const uint64_t S1 = rotr64(e, 14U) ^ rotr64(e, 18U) ^ rotr64(e, 41U);
            const uint64_t ch = (e & f) ^ ((~e) & g);
            const uint64_t t1 = hh + S1 + ch + K512[i] + w[i];
            const uint64_t S0 = rotr64(a, 28U) ^ rotr64(a, 34U) ^ rotr64(a, 39U);
            const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint64_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    };

    size_t offset = 0U;
    while (offset + 128U <= len) {
        compress_block(data + offset);
        offset += 128U;
    }

    uint8_t tail[256U] = {0U};
    const size_t rem = len - offset;
    if (rem > 0U && data != nullptr) {
        std::memcpy(tail, data + offset, rem);
    }
    tail[rem] = 0x80U;
    const size_t total_tail = (rem + 1U + 16U <= 128U) ? 128U : 256U;

    const uint64_t bit_len_hi = static_cast<uint64_t>(len) >> 61U;
    const uint64_t bit_len_lo = static_cast<uint64_t>(len) << 3U;
    for (size_t i = 0U; i < 8U; ++i) {
        tail[total_tail - 16U + i] = static_cast<uint8_t>((bit_len_hi >> (56U - 8U * i)) & 0xFFULL);
        tail[total_tail - 8U  + i] = static_cast<uint8_t>((bit_len_lo >> (56U - 8U * i)) & 0xFFULL);
    }
    compress_block(tail);
    if (total_tail == 256U) {
        compress_block(tail + 128U);
    }

    bytes64 out{};
    for (size_t i = 0U; i < 8U; ++i) {
        for (size_t j = 0U; j < 8U; ++j) {
            out[i * 8U + j] = static_cast<uint8_t>((h[i] >> (56U - 8U * j)) & 0xFFULL);
        }
    }
    return out;
}

inline bytes64 sha512_64b(const std::vector<uint8_t>& v) noexcept {
    return sha512_64b(v.empty() ? nullptr : v.data(), v.size());
}

// ============================================================================
// 5 x 51-bit GF(2^255 - 19) Field Element Arithmetic
// ============================================================================
struct fe51 {
    uint64_t v[5] = {0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
};

static constexpr uint64_t MASK51 = (1ULL << 51U) - 1ULL;

static constexpr fe51 FE_ZERO = {{0ULL, 0ULL, 0ULL, 0ULL, 0ULL}};
static constexpr fe51 FE_ONE  = {{1ULL, 0ULL, 0ULL, 0ULL, 0ULL}};
static constexpr fe51 FE_D    = {{
    0x34dca135978a3ULL, 0x1a8283b156ebdULL, 0x5e7a26001c029ULL,
    0x739c663a03cbbULL, 0x52036cee2b6ffULL
}};
static constexpr fe51 FE_2D   = {{
    0x69b9426b2f159ULL, 0x35050762add7aULL, 0x3cf44c0038052ULL,
    0x6738cc7407977ULL, 0x2406d9dc56dffULL
}};
static constexpr fe51 FE_SQRT_M1 = {{
    0x61b274a0ea0b0ULL, 0x0d5a5fc8f189dULL, 0x7ef5e9cbd0c60ULL,
    0x78595a6804c9eULL, 0x2b8324804fc1dULL
}};
static constexpr fe51 FE_INVSQRT_A_MINUS_D = {{
    0x0fdaa805d40eaULL, 0x2eb482e57d339ULL, 0x007610274bc58ULL,
    0x6510b613dc8ffULL, 0x786c8905cfaffULL
}};
// RFC 9496 §4.1 / §4.3.4 Elligator-2 constants (bit-exact with ristretto255.py)
static constexpr fe51 FE_SQRT_AD_MINUS_ONE = {{
    0x0095fb684d1d2ULL, 0x67c90f568502dULL, 0x028b8094189c7ULL,
    0x3a9f861819b67ULL, 0x4896ce40d47cbULL
}};
static constexpr fe51 FE_ONE_MINUS_D_SQ = {{
    0x409c1945fc176ULL, 0x719abc6a1fc4fULL, 0x1c37f90b20684ULL,
    0x06bccca55eedfULL, 0x029072a8b2b3eULL
}};
static constexpr fe51 FE_D_MINUS_ONE_SQ = {{
    0x55aaa44ed4d20ULL, 0x59603c3332635ULL, 0x26d3baf4a7928ULL,
    0x120a66e6997a9ULL, 0x5968b37af66c2ULL
}};

inline uint64_t load_le64_unaligned(const uint8_t* p) noexcept {
    uint64_t r = 0ULL;
    for (size_t i = 0U; i < 8U; ++i) {
        r |= static_cast<uint64_t>(p[i]) << (8U * i);
    }
    return r;
}

inline fe51 fe_reduce(fe51 a) noexcept {
    for (int pass = 0; pass < 2; ++pass) {
        uint64_t c0 = a.v[0] >> 51U; a.v[0] &= MASK51; a.v[1] += c0;
        uint64_t c1 = a.v[1] >> 51U; a.v[1] &= MASK51; a.v[2] += c1;
        uint64_t c2 = a.v[2] >> 51U; a.v[2] &= MASK51; a.v[3] += c2;
        uint64_t c3 = a.v[3] >> 51U; a.v[3] &= MASK51; a.v[4] += c3;
        uint64_t c4 = a.v[4] >> 51U; a.v[4] &= MASK51; a.v[0] += c4 * 19ULL;
    }
    // Canonical subtraction of p = 2^255 - 19 if a >= p
    uint64_t q = (a.v[0] + 19ULL) >> 51U;
    q = (a.v[1] + q) >> 51U;
    q = (a.v[2] + q) >> 51U;
    q = (a.v[3] + q) >> 51U;
    q = (a.v[4] + q) >> 51U;

    a.v[0] += 19ULL * q;
    uint64_t c0 = a.v[0] >> 51U; a.v[0] &= MASK51;
    a.v[1] += c0; uint64_t c1 = a.v[1] >> 51U; a.v[1] &= MASK51;
    a.v[2] += c1; uint64_t c2 = a.v[2] >> 51U; a.v[2] &= MASK51;
    a.v[3] += c2; uint64_t c3 = a.v[3] >> 51U; a.v[3] &= MASK51;
    a.v[4] = (a.v[4] + c3) & MASK51;
    return a;
}

inline fe51 fe_from_bytes_le(const bytes32& b) noexcept {
    fe51 out{};
    out.v[0] = load_le64_unaligned(b.data() + 0U) & MASK51;
    out.v[1] = (load_le64_unaligned(b.data() + 6U) >> 3U) & MASK51;
    out.v[2] = (load_le64_unaligned(b.data() + 12U) >> 6U) & MASK51;
    out.v[3] = (load_le64_unaligned(b.data() + 19U) >> 1U) & MASK51;
    out.v[4] = (load_le64_unaligned(b.data() + 24U) >> 12U) & MASK51;
    return fe_reduce(out);
}

inline bytes32 fe_to_bytes_le(fe51 a) noexcept {
    a = fe_reduce(a);
    bytes32 out = {0U};
    const __uint128_t w0 = static_cast<__uint128_t>(a.v[0]) | (static_cast<__uint128_t>(a.v[1]) << 51U);
    for (unsigned int i = 0U; i < 12U; ++i) {
        out[i] = static_cast<uint8_t>((w0 >> (8U * i)) & 0xFFU);
    }
    const __uint128_t w1 = (static_cast<__uint128_t>(a.v[1]) >> 45U) |
                           (static_cast<__uint128_t>(a.v[2]) << 6U) |
                           (static_cast<__uint128_t>(a.v[3]) << 57U);
    for (unsigned int i = 0U; i < 13U; ++i) {
        out[12U + i] = static_cast<uint8_t>((w1 >> (8U * i)) & 0xFFU);
    }
    const uint64_t w2 = (a.v[3] >> 47U) | (a.v[4] << 4U);
    for (size_t i = 0U; i < 7U; ++i) {
        out[25U + i] = static_cast<uint8_t>((w2 >> (8U * i)) & 0xFFULL);
    }
    return out;
}

inline void ct_cmov_fe51(fe51& dst, const fe51& src, uint64_t mask) noexcept {
#if defined(__GNUC__) || defined(__clang__)
    asm volatile("" : "+r"(mask));
#endif
    for (size_t i = 0U; i < 5U; ++i) {
        dst.v[i] ^= mask & (dst.v[i] ^ src.v[i]);
    }
}

inline uint8_t ct_select_u8(uint8_t if_zero, uint8_t if_one, uint8_t cond_bit) noexcept {
    uint8_t mask = static_cast<uint8_t>(0U - static_cast<uint8_t>(cond_bit & 1U));
#if defined(__GNUC__) || defined(__clang__)
    asm volatile("" : "+r"(mask));
#endif
    return static_cast<uint8_t>(if_zero ^ (mask & static_cast<uint8_t>(if_zero ^ if_one)));
}

inline bytes32 ct_select_bytes32(const bytes32& if_zero, const bytes32& if_one, uint8_t cond_bit) noexcept {
    bytes32 out{};
    for (size_t i = 0U; i < 32U; ++i) {
        out[i] = ct_select_u8(if_zero[i], if_one[i], cond_bit);
    }
    return out;
}

inline fe51 ct_select_fe51(const fe51& if_zero, const fe51& if_one, uint8_t cond_bit) noexcept {
    fe51 out = if_zero;
    ct_cmov_fe51(out, if_one, 0ULL - static_cast<uint64_t>(cond_bit & 1U));
    return out;
}

inline uint64_t fe_equal_ct(const fe51& a, const fe51& b) noexcept {
    const bytes32 ba = fe_to_bytes_le(a);
    const bytes32 bb = fe_to_bytes_le(b);
    uint64_t diff = 0ULL;
    for (size_t i = 0U; i < 32U; ++i) {
        diff |= static_cast<uint64_t>(ba[i] ^ bb[i]);
    }
    return (~(diff | (0ULL - diff))) >> 63U;
}

inline bool fe_equal(const fe51& a, const fe51& b) noexcept {
    return fe_equal_ct(a, b) != 0ULL;
}

inline bool fe_is_zero(const fe51& a) noexcept {
    return fe_equal(a, FE_ZERO);
}

inline uint64_t fe_is_negative_ct(const fe51& a) noexcept {
    const auto b = fe_to_bytes_le(a);
    return static_cast<uint64_t>(b[0U] & 1U);
}

inline bool fe_is_negative(const fe51& a) noexcept {
    return fe_is_negative_ct(a) != 0ULL;
}

// Fast single-pass carry preserving 0 <= v[i] < 2^51 + 2^16 across intermediate field ops.
// Full canonical [0, p-1] reduction (`fe_reduce`) always runs inside `fe_to_bytes_le`.
inline fe51 fe_carry_light(fe51 a) noexcept {
    const uint64_t c0 = a.v[0] >> 51U; a.v[0] &= MASK51; a.v[1] += c0;
    const uint64_t c1 = a.v[1] >> 51U; a.v[1] &= MASK51; a.v[2] += c1;
    const uint64_t c2 = a.v[2] >> 51U; a.v[2] &= MASK51; a.v[3] += c2;
    const uint64_t c3 = a.v[3] >> 51U; a.v[3] &= MASK51; a.v[4] += c3;
    const uint64_t c4 = a.v[4] >> 51U; a.v[4] &= MASK51; a.v[0] += c4 * 19ULL;
    return a;
}

inline fe51 fe_add(const fe51& a, const fe51& b) noexcept {
    fe51 r{};
    r.v[0] = a.v[0] + b.v[0];
    r.v[1] = a.v[1] + b.v[1];
    r.v[2] = a.v[2] + b.v[2];
    r.v[3] = a.v[3] + b.v[3];
    r.v[4] = a.v[4] + b.v[4];
    return fe_carry_light(r);
}

inline fe51 fe_sub(const fe51& a, const fe51& b) noexcept {
    // Add 4*p before subtracting so limbs never underflow even with unreduced (< 2^51 + 2^16) inputs
    fe51 r{};
    r.v[0] = (a.v[0] + 0x1FFFFFFFFFFFB4ULL) - b.v[0];
    r.v[1] = (a.v[1] + 0x1FFFFFFFFFFFFCULL) - b.v[1];
    r.v[2] = (a.v[2] + 0x1FFFFFFFFFFFFCULL) - b.v[2];
    r.v[3] = (a.v[3] + 0x1FFFFFFFFFFFFCULL) - b.v[3];
    r.v[4] = (a.v[4] + 0x1FFFFFFFFFFFFCULL) - b.v[4];
    return fe_carry_light(r);
}

inline fe51 fe_neg(const fe51& a) noexcept {
    return fe_sub(FE_ZERO, a);
}

#define SP8DE_FE_MAC(L, M, H, xl, xh, yl, yh) \
    do {                                      \
        (L) += (xl) * (yl);                   \
        (M) += (xl) * (yh) + (xh) * (yl);     \
        (H) += (xh) * (yh);                   \
    } while (0)

#define SP8DE_FE_SQ_TERM(L, M, H, xl, xh, scale) \
    do {                                         \
        (L) += ((xl) * (xl)) * (scale);          \
        (M) += (((xl) * (xh)) << 1U) * (scale);  \
        (H) += ((xh) * (xh)) * (scale);          \
    } while (0)

// Pure native WASM `i64` (`uint64_t`) 26-bit-split `GF(2^255 - 19)` multiplication (zero `__multi3` calls)
inline fe51 fe_mul(const fe51& a, const fe51& b) noexcept {
    static constexpr uint64_t MASK26 = (1ULL << 26U) - 1ULL;
    static constexpr uint64_t MASK25 = (1ULL << 25U) - 1ULL;

    const uint64_t a0l = a.v[0] & MASK26, a0h = a.v[0] >> 26U;
    const uint64_t a1l = a.v[1] & MASK26, a1h = a.v[1] >> 26U;
    const uint64_t a2l = a.v[2] & MASK26, a2h = a.v[2] >> 26U;
    const uint64_t a3l = a.v[3] & MASK26, a3h = a.v[3] >> 26U;
    const uint64_t a4l = a.v[4] & MASK26, a4h = a.v[4] >> 26U;

    const uint64_t b0l = b.v[0] & MASK26, b0h = b.v[0] >> 26U;
    const uint64_t b1l = b.v[1] & MASK26, b1h = b.v[1] >> 26U;
    const uint64_t b2l = b.v[2] & MASK26, b2h = b.v[2] >> 26U;
    const uint64_t b3l = b.v[3] & MASK26, b3h = b.v[3] >> 26U;
    const uint64_t b4l = b.v[4] & MASK26, b4h = b.v[4] >> 26U;

    const uint64_t b1l_19 = b1l * 19ULL, b1h_19 = b1h * 19ULL;
    const uint64_t b2l_19 = b2l * 19ULL, b2h_19 = b2h * 19ULL;
    const uint64_t b3l_19 = b3l * 19ULL, b3h_19 = b3h * 19ULL;
    const uint64_t b4l_19 = b4l * 19ULL, b4h_19 = b4h * 19ULL;

    fe51 r{};

    uint64_t L0 = 0ULL, M0 = 0ULL, H0 = 0ULL;
    SP8DE_FE_MAC(L0, M0, H0, a0l, a0h, b0l,    b0h);
    SP8DE_FE_MAC(L0, M0, H0, a1l, a1h, b4l_19, b4h_19);
    SP8DE_FE_MAC(L0, M0, H0, a2l, a2h, b3l_19, b3h_19);
    SP8DE_FE_MAC(L0, M0, H0, a3l, a3h, b2l_19, b2h_19);
    SP8DE_FE_MAC(L0, M0, H0, a4l, a4h, b1l_19, b1h_19);
    const uint64_t m0 = M0 + (L0 >> 26U);
    r.v[0] = (L0 & MASK26) | ((m0 & MASK25) << 26U);
    uint64_t c = (m0 >> 25U) + (H0 << 1U);

    uint64_t L1 = c, M1 = 0ULL, H1 = 0ULL;
    SP8DE_FE_MAC(L1, M1, H1, a0l, a0h, b1l,    b1h);
    SP8DE_FE_MAC(L1, M1, H1, a1l, a1h, b0l,    b0h);
    SP8DE_FE_MAC(L1, M1, H1, a2l, a2h, b4l_19, b4h_19);
    SP8DE_FE_MAC(L1, M1, H1, a3l, a3h, b3l_19, b3h_19);
    SP8DE_FE_MAC(L1, M1, H1, a4l, a4h, b2l_19, b2h_19);
    const uint64_t m1 = M1 + (L1 >> 26U);
    r.v[1] = (L1 & MASK26) | ((m1 & MASK25) << 26U);
    c = (m1 >> 25U) + (H1 << 1U);

    uint64_t L2 = c, M2 = 0ULL, H2 = 0ULL;
    SP8DE_FE_MAC(L2, M2, H2, a0l, a0h, b2l,    b2h);
    SP8DE_FE_MAC(L2, M2, H2, a1l, a1h, b1l,    b1h);
    SP8DE_FE_MAC(L2, M2, H2, a2l, a2h, b0l,    b0h);
    SP8DE_FE_MAC(L2, M2, H2, a3l, a3h, b4l_19, b4h_19);
    SP8DE_FE_MAC(L2, M2, H2, a4l, a4h, b3l_19, b3h_19);
    const uint64_t m2 = M2 + (L2 >> 26U);
    r.v[2] = (L2 & MASK26) | ((m2 & MASK25) << 26U);
    c = (m2 >> 25U) + (H2 << 1U);

    uint64_t L3 = c, M3 = 0ULL, H3 = 0ULL;
    SP8DE_FE_MAC(L3, M3, H3, a0l, a0h, b3l,    b3h);
    SP8DE_FE_MAC(L3, M3, H3, a1l, a1h, b2l,    b2h);
    SP8DE_FE_MAC(L3, M3, H3, a2l, a2h, b1l,    b1h);
    SP8DE_FE_MAC(L3, M3, H3, a3l, a3h, b0l,    b0h);
    SP8DE_FE_MAC(L3, M3, H3, a4l, a4h, b4l_19, b4h_19);
    const uint64_t m3 = M3 + (L3 >> 26U);
    r.v[3] = (L3 & MASK26) | ((m3 & MASK25) << 26U);
    c = (m3 >> 25U) + (H3 << 1U);

    uint64_t L4 = c, M4 = 0ULL, H4 = 0ULL;
    SP8DE_FE_MAC(L4, M4, H4, a0l, a0h, b4l, b4h);
    SP8DE_FE_MAC(L4, M4, H4, a1l, a1h, b3l, b3h);
    SP8DE_FE_MAC(L4, M4, H4, a2l, a2h, b2l, b2h);
    SP8DE_FE_MAC(L4, M4, H4, a3l, a3h, b1l, b1h);
    SP8DE_FE_MAC(L4, M4, H4, a4l, a4h, b0l, b0h);
    const uint64_t m4 = M4 + (L4 >> 26U);
    r.v[4] = (L4 & MASK26) | ((m4 & MASK25) << 26U);
    c = (m4 >> 25U) + (H4 << 1U);

    r.v[0] += c * 19ULL;
    const uint64_t c0 = r.v[0] >> 51U;
    r.v[0] &= MASK51;
    r.v[1] += c0;
    return r;
}

// Pure native WASM `i64` (`uint64_t`) 26-bit-split symmetric `GF(2^255 - 19)` squaring
inline fe51 fe_sq(const fe51& a) noexcept {
    static constexpr uint64_t MASK26 = (1ULL << 26U) - 1ULL;
    static constexpr uint64_t MASK25 = (1ULL << 25U) - 1ULL;

    const uint64_t a0l = a.v[0] & MASK26, a0h = a.v[0] >> 26U;
    const uint64_t a1l = a.v[1] & MASK26, a1h = a.v[1] >> 26U;
    const uint64_t a2l = a.v[2] & MASK26, a2h = a.v[2] >> 26U;
    const uint64_t a3l = a.v[3] & MASK26, a3h = a.v[3] >> 26U;
    const uint64_t a4l = a.v[4] & MASK26, a4h = a.v[4] >> 26U;

    const uint64_t a0l_2  = a0l << 1U,  a0h_2  = a0h << 1U;
    const uint64_t a1l_2  = a1l << 1U,  a1h_2  = a1h << 1U;
    const uint64_t a1l_38 = a1l * 38ULL, a1h_38 = a1h * 38ULL;
    const uint64_t a2l_38 = a2l * 38ULL, a2h_38 = a2h * 38ULL;
    const uint64_t a3l_38 = a3l * 38ULL, a3h_38 = a3h * 38ULL;

    fe51 r{};

    uint64_t L0 = 0ULL, M0 = 0ULL, H0 = 0ULL;
    SP8DE_FE_SQ_TERM(L0, M0, H0, a0l, a0h, 1ULL);
    SP8DE_FE_MAC(L0, M0, H0, a1l_38, a1h_38, a4l, a4h);
    SP8DE_FE_MAC(L0, M0, H0, a2l_38, a2h_38, a3l, a3h);
    const uint64_t m0 = M0 + (L0 >> 26U);
    r.v[0] = (L0 & MASK26) | ((m0 & MASK25) << 26U);
    uint64_t c = (m0 >> 25U) + (H0 << 1U);

    uint64_t L1 = c, M1 = 0ULL, H1 = 0ULL;
    SP8DE_FE_MAC(L1, M1, H1, a0l_2,  a0h_2,  a1l, a1h);
    SP8DE_FE_MAC(L1, M1, H1, a2l_38, a2h_38, a4l, a4h);
    SP8DE_FE_SQ_TERM(L1, M1, H1, a3l, a3h, 19ULL);
    const uint64_t m1 = M1 + (L1 >> 26U);
    r.v[1] = (L1 & MASK26) | ((m1 & MASK25) << 26U);
    c = (m1 >> 25U) + (H1 << 1U);

    uint64_t L2 = c, M2 = 0ULL, H2 = 0ULL;
    SP8DE_FE_MAC(L2, M2, H2, a0l_2,  a0h_2,  a2l, a2h);
    SP8DE_FE_SQ_TERM(L2, M2, H2, a1l, a1h, 1ULL);
    SP8DE_FE_MAC(L2, M2, H2, a3l_38, a3h_38, a4l, a4h);
    const uint64_t m2 = M2 + (L2 >> 26U);
    r.v[2] = (L2 & MASK26) | ((m2 & MASK25) << 26U);
    c = (m2 >> 25U) + (H2 << 1U);

    uint64_t L3 = c, M3 = 0ULL, H3 = 0ULL;
    SP8DE_FE_MAC(L3, M3, H3, a0l_2, a0h_2, a3l, a3h);
    SP8DE_FE_MAC(L3, M3, H3, a1l_2, a1h_2, a2l, a2h);
    SP8DE_FE_SQ_TERM(L3, M3, H3, a4l, a4h, 19ULL);
    const uint64_t m3 = M3 + (L3 >> 26U);
    r.v[3] = (L3 & MASK26) | ((m3 & MASK25) << 26U);
    c = (m3 >> 25U) + (H3 << 1U);

    uint64_t L4 = c, M4 = 0ULL, H4 = 0ULL;
    SP8DE_FE_MAC(L4, M4, H4, a0l_2, a0h_2, a4l, a4h);
    SP8DE_FE_MAC(L4, M4, H4, a1l_2, a1h_2, a3l, a3h);
    SP8DE_FE_SQ_TERM(L4, M4, H4, a2l, a2h, 1ULL);
    const uint64_t m4 = M4 + (L4 >> 26U);
    r.v[4] = (L4 & MASK26) | ((m4 & MASK25) << 26U);
    c = (m4 >> 25U) + (H4 << 1U);

    r.v[0] += c * 19ULL;
    const uint64_t c0 = r.v[0] >> 51U;
    r.v[0] &= MASK51;
    r.v[1] += c0;
    return r;
}

// Register-resident multi-squaring `a^(2^count) mod (2^255 - 19)` (zero sret linear-memory spills)
inline fe51 fe_sq_iter(fe51 a, uint32_t count) noexcept {
    static constexpr uint64_t MASK26 = (1ULL << 26U) - 1ULL;
    static constexpr uint64_t MASK25 = (1ULL << 25U) - 1ULL;

    uint64_t v0 = a.v[0], v1 = a.v[1], v2 = a.v[2], v3 = a.v[3], v4 = a.v[4];
    while (count-- > 0U) {
        const uint64_t a0l = v0 & MASK26, a0h = v0 >> 26U;
        const uint64_t a1l = v1 & MASK26, a1h = v1 >> 26U;
        const uint64_t a2l = v2 & MASK26, a2h = v2 >> 26U;
        const uint64_t a3l = v3 & MASK26, a3h = v3 >> 26U;
        const uint64_t a4l = v4 & MASK26, a4h = v4 >> 26U;

        const uint64_t a0l_2  = a0l << 1U,   a0h_2  = a0h << 1U;
        const uint64_t a1l_2  = a1l << 1U,   a1h_2  = a1h << 1U;
        const uint64_t a1l_38 = a1l * 38ULL, a1h_38 = a1h * 38ULL;
        const uint64_t a2l_38 = a2l * 38ULL, a2h_38 = a2h * 38ULL;
        const uint64_t a3l_38 = a3l * 38ULL, a3h_38 = a3h * 38ULL;

        uint64_t L0 = 0ULL, M0 = 0ULL, H0 = 0ULL;
        SP8DE_FE_SQ_TERM(L0, M0, H0, a0l, a0h, 1ULL);
        SP8DE_FE_MAC(L0, M0, H0, a1l_38, a1h_38, a4l, a4h);
        SP8DE_FE_MAC(L0, M0, H0, a2l_38, a2h_38, a3l, a3h);
        const uint64_t m0 = M0 + (L0 >> 26U);
        v0 = (L0 & MASK26) | ((m0 & MASK25) << 26U);
        uint64_t c = (m0 >> 25U) + (H0 << 1U);

        uint64_t L1 = c, M1 = 0ULL, H1 = 0ULL;
        SP8DE_FE_MAC(L1, M1, H1, a0l_2,  a0h_2,  a1l, a1h);
        SP8DE_FE_MAC(L1, M1, H1, a2l_38, a2h_38, a4l, a4h);
        SP8DE_FE_SQ_TERM(L1, M1, H1, a3l, a3h, 19ULL);
        const uint64_t m1 = M1 + (L1 >> 26U);
        v1 = (L1 & MASK26) | ((m1 & MASK25) << 26U);
        c = (m1 >> 25U) + (H1 << 1U);

        uint64_t L2 = c, M2 = 0ULL, H2 = 0ULL;
        SP8DE_FE_MAC(L2, M2, H2, a0l_2,  a0h_2,  a2l, a2h);
        SP8DE_FE_SQ_TERM(L2, M2, H2, a1l, a1h, 1ULL);
        SP8DE_FE_MAC(L2, M2, H2, a3l_38, a3h_38, a4l, a4h);
        const uint64_t m2 = M2 + (L2 >> 26U);
        v2 = (L2 & MASK26) | ((m2 & MASK25) << 26U);
        c = (m2 >> 25U) + (H2 << 1U);

        uint64_t L3 = c, M3 = 0ULL, H3 = 0ULL;
        SP8DE_FE_MAC(L3, M3, H3, a0l_2, a0h_2, a3l, a3h);
        SP8DE_FE_MAC(L3, M3, H3, a1l_2, a1h_2, a2l, a2h);
        SP8DE_FE_SQ_TERM(L3, M3, H3, a4l, a4h, 19ULL);
        const uint64_t m3 = M3 + (L3 >> 26U);
        v3 = (L3 & MASK26) | ((m3 & MASK25) << 26U);
        c = (m3 >> 25U) + (H3 << 1U);

        uint64_t L4 = c, M4 = 0ULL, H4 = 0ULL;
        SP8DE_FE_MAC(L4, M4, H4, a0l_2, a0h_2, a4l, a4h);
        SP8DE_FE_MAC(L4, M4, H4, a1l_2, a1h_2, a3l, a3h);
        SP8DE_FE_SQ_TERM(L4, M4, H4, a2l, a2h, 1ULL);
        const uint64_t m4 = M4 + (L4 >> 26U);
        v4 = (L4 & MASK26) | ((m4 & MASK25) << 26U);
        c = (m4 >> 25U) + (H4 << 1U);

        v0 += c * 19ULL;
        const uint64_t c0 = v0 >> 51U;
        v0 &= MASK51;
        v1 += c0;
    }
    return fe51{{v0, v1, v2, v3, v4}};
}

#undef SP8DE_FE_SQ_TERM
#undef SP8DE_FE_MAC

// Compute z^((p - 5) / 8) = z^(2^252 - 3)
#if defined(__GNUC__) || defined(__clang__)
__attribute__((flatten, noinline))
#endif
inline fe51 fe_pow22523(const fe51& z) noexcept {
    fe51 t0 = fe_sq_iter(z, 1U);
    fe51 t1 = fe_sq_iter(t0, 2U);
    t1 = fe_mul(z, t1);
    t0 = fe_mul(t0, t1);
    t0 = fe_sq_iter(t0, 1U);
    t0 = fe_mul(t1, t0);
    t1 = fe_sq_iter(t0, 5U);
    t0 = fe_mul(t1, t0);
    t1 = fe_sq_iter(t0, 10U);
    t1 = fe_mul(t1, t0);
    fe51 t2 = fe_sq_iter(t1, 20U);
    t1 = fe_mul(t2, t1);
    t1 = fe_sq_iter(t1, 10U);
    t0 = fe_mul(t1, t0);
    t1 = fe_sq_iter(t0, 50U);
    t1 = fe_mul(t1, t0);
    t2 = fe_sq_iter(t1, 100U);
    t1 = fe_mul(t2, t1);
    t1 = fe_sq_iter(t1, 50U);
    t0 = fe_mul(t1, t0);
    t0 = fe_sq_iter(t0, 2U);
    return fe_mul(t0, z);
}

// RFC 9496 §4.2 SQRT_RATIO_M1(u, v) -> (was_square, root)
inline std::pair<bool, fe51> sqrt_ratio_m1(const fe51& u, const fe51& v) noexcept {
    const fe51 v3 = fe_mul(fe_sq(v), v);
    const fe51 v7 = fe_mul(fe_sq(v3), v);
    fe51 r = fe_mul(fe_mul(u, v3), fe_pow22523(fe_mul(u, v7)));
    const fe51 check = fe_mul(v, fe_sq(r));
    const fe51 neg_u = fe_neg(u);
    const uint64_t correct_sign_sqrt   = fe_equal_ct(check, u);
    const uint64_t flipped_sign_sqrt   = fe_equal_ct(check, neg_u);
    const uint64_t flipped_sign_sqrt_i = fe_equal_ct(check, fe_mul(neg_u, FE_SQRT_M1));

    const fe51 r_prime = fe_mul(r, FE_SQRT_M1);
    ct_cmov_fe51(r, r_prime, 0ULL - (flipped_sign_sqrt | flipped_sign_sqrt_i));

    const fe51 neg_r = fe_neg(r);
    ct_cmov_fe51(r, neg_r, 0ULL - fe_is_negative_ct(r));

    const bool ok = ((correct_sign_sqrt | flipped_sign_sqrt) != 0ULL);
    return {ok, r};
}

// ============================================================================
// Exact `Z_L` (`L_ristretto` Prime Scalar Field) Wide Reduction & Arithmetic
// Matches `crypto/paradice_zk/ristretto255.py:125-146` bit-for-bit
// ============================================================================
inline bool le32_strictly_less(const uint8_t* a, const uint8_t* b) noexcept {
    for (int i = 31; i >= 0; --i) {
        const size_t idx = static_cast<size_t>(i);
        if (a[idx] < b[idx]) return true;
        if (a[idx] > b[idx]) return false;
    }
    return false;
}

inline bool is_all_zero_32b(const uint8_t* a) noexcept {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < 32U; ++i) {
        acc |= a[i];
    }
    return acc == 0U;
}

// Canonical `< L_ristretto` scalar validation (allows 0 for fold/share scalars)
inline bool is_canonical_scalar_32b(const std::vector<uint8_t>& scalar_le) noexcept {
    if (scalar_le.size() != 32U) {
        return false;
    }
    return le32_strictly_less(scalar_le.data(), L_RISTRETTO_LE.data());
}

inline bool is_nonzero_canonical_scalar_32b(const std::vector<uint8_t>& scalar_le) noexcept {
    return is_canonical_scalar_32b(scalar_le) && !is_all_zero_32b(scalar_le.data());
}

inline bytes32 u64_to_scalar_le(uint64_t x) noexcept {
    bytes32 s = {0U};
    for (size_t i = 0U; i < 8U; ++i) {
        s[i] = static_cast<uint8_t>((x >> (8U * i)) & 0xFFULL);
    }
    return s;
}

inline int64_t ashr_floor_i64(int64_t v, unsigned bits) noexcept {
    const uint64_t mask = (1ULL << bits) - 1ULL;
    const int64_t rem = static_cast<int64_t>(static_cast<uint64_t>(v) & mask);
    return (v - rem) / static_cast<int64_t>(1ULL << bits);
}

// Fast word-folded wide reduction of 64 uniform little-endian bytes modulo `L_ristretto`
// (`2^252 = L - c_L`, `c_L < 2^125`, pure native WASM `i64` arithmetic)
inline bytes32 scalar_reduce_64(const uint8_t* uniform_64b) noexcept {
    int64_t x[64];
    for (size_t i = 0U; i < 64U; ++i) {
        x[i] = static_cast<int64_t>(uniform_64b[i]);
    }
    for (int i = 63; i >= 32; --i) {
        const int64_t xi16 = x[i] * 16LL;
        for (int j = 0; j < 16; ++j) {
            x[i - 32 + j] -= xi16 * static_cast<int64_t>(L_RISTRETTO_LE[static_cast<size_t>(j)]);
        }
    }
    for (int round = 0; round < 3; ++round) {
        int64_t carry = 0;
        for (int i = 0; i < 31; ++i) {
            x[i] += carry;
            carry = ashr_floor_i64(x[i], 8U);
            x[i] &= 0xFFLL;
        }
        x[31] += carry;
        const int64_t q = ashr_floor_i64(x[31], 4U);
        x[31] &= 0x0FLL;
        for (int j = 0; j < 16; ++j) {
            x[j] -= q * static_cast<int64_t>(L_RISTRETTO_LE[static_cast<size_t>(j)]);
        }
    }
    int64_t carry = 0;
    for (int i = 0; i < 31; ++i) {
        x[i] += carry;
        carry = ashr_floor_i64(x[i], 8U);
        x[i] &= 0xFFLL;
    }
    x[31] += carry;

    if (x[31] < 0) {
        int64_t add_c = 0;
        for (int i = 0; i < 31; ++i) {
            x[i] += static_cast<int64_t>(L_RISTRETTO_LE[static_cast<size_t>(i)]) + add_c;
            add_c = ashr_floor_i64(x[i], 8U);
            x[i] &= 0xFFLL;
        }
        x[31] += static_cast<int64_t>(L_RISTRETTO_LE[31U]) + add_c;
    }

    bool ge = true;
    for (int i = 31; i >= 0; --i) {
        const int64_t li = static_cast<int64_t>(L_RISTRETTO_LE[static_cast<size_t>(i)]);
        if (x[i] < li) { ge = false; break; }
        if (x[i] > li) { ge = true;  break; }
    }
    if (ge) {
        int64_t borrow = 0;
        for (int i = 0; i < 32; ++i) {
            const int64_t d = x[i] - static_cast<int64_t>(L_RISTRETTO_LE[static_cast<size_t>(i)]) - borrow;
            if (d < 0) { x[i] = d + 256LL; borrow = 1; }
            else       { x[i] = d;         borrow = 0; }
        }
    }
    bytes32 out{};
    for (size_t i = 0U; i < 32U; ++i) {
        out[i] = static_cast<uint8_t>(x[i]);
    }
    return out;
}

inline bytes32 scalar_reduce_64(const bytes64& uniform_64b) noexcept {
    return scalar_reduce_64(uniform_64b.data());
}

// Domain-separated SHA-512 wide hash into `Z_L` matching `ristretto255.py:132-146`
inline bytes32 hash_to_scalar(
    const char*    domain,
    size_t         domain_len,
    const uint8_t* data,
    size_t         data_len,
    bool           non_zero = false
) {
    uint32_t ctr = 0U;
    std::vector<uint8_t> buf;
    buf.reserve(2U + domain_len + data_len + 4U);
    while (true) {
        buf.clear();
        buf.push_back(static_cast<uint8_t>(domain_len & 0xFFU));
        buf.push_back(static_cast<uint8_t>((domain_len >> 8U) & 0xFFU));
        buf.insert(
            buf.end(),
            reinterpret_cast<const uint8_t*>(domain),
            reinterpret_cast<const uint8_t*>(domain) + domain_len
        );
        if (data_len > 0U && data != nullptr) {
            buf.insert(buf.end(), data, data + data_len);
        }
        if (ctr > 0U) {
            buf.push_back(static_cast<uint8_t>(ctr & 0xFFU));
            buf.push_back(static_cast<uint8_t>((ctr >> 8U) & 0xFFU));
            buf.push_back(static_cast<uint8_t>((ctr >> 16U) & 0xFFU));
            buf.push_back(static_cast<uint8_t>((ctr >> 24U) & 0xFFU));
        }
        const bytes64 digest = sha512_64b(buf.data(), buf.size());
        const bytes32 s = scalar_reduce_64(digest.data());
        if (!non_zero || !is_all_zero_32b(s.data())) {
            return s;
        }
        ++ctr;
    }
}

// Reduce 256-bit little-endian digest modulo `L_ristretto`
inline bytes32 reduce_digest_mod_l(const bytes32& digest_le) noexcept {
    bytes64 wide{};
    std::memcpy(wide.data(), digest_le.data(), 32U);
    return scalar_reduce_64(wide.data());
}

inline bytes32 sc_add_mod_l(const bytes32& a, const bytes32& b) noexcept {
    std::array<uint16_t, 33> s = {0U};
    uint16_t carry = 0U;
    for (size_t i = 0U; i < 32U; ++i) {
        const uint16_t v = static_cast<uint16_t>(a[i]) + static_cast<uint16_t>(b[i]) + carry;
        s[i]  = static_cast<uint16_t>(v & 0xFFU);
        carry = static_cast<uint16_t>(v >> 8U);
    }
    s[32U] = carry;
    bool ge = (s[32U] > 0U);
    if (!ge) {
        ge = true;
        for (int i = 31; i >= 0; --i) {
            const size_t idx = static_cast<size_t>(i);
            if (s[idx] < L_RISTRETTO_LE[idx]) { ge = false; break; }
            if (s[idx] > L_RISTRETTO_LE[idx]) { ge = true;  break; }
        }
    }
    if (ge) {
        int16_t borrow = 0;
        for (size_t i = 0U; i < 32U; ++i) {
            const int16_t d = static_cast<int16_t>(s[i]) - static_cast<int16_t>(L_RISTRETTO_LE[i]) - borrow;
            if (d < 0) { s[i] = static_cast<uint16_t>(d + 256); borrow = 1; }
            else       { s[i] = static_cast<uint16_t>(d);       borrow = 0; }
        }
    }
    bytes32 out{};
    for (size_t i = 0U; i < 32U; ++i) out[i] = static_cast<uint8_t>(s[i]);
    return out;
}

inline bytes32 sc_sub_mod_l(const bytes32& a, const bytes32& b) noexcept {
    int16_t borrow = 0;
    std::array<uint16_t, 32> d = {0U};
    for (size_t i = 0U; i < 32U; ++i) {
        const int16_t v = static_cast<int16_t>(a[i]) - static_cast<int16_t>(b[i]) - borrow;
        if (v < 0) { d[i] = static_cast<uint16_t>(v + 256); borrow = 1; }
        else       { d[i] = static_cast<uint16_t>(v);       borrow = 0; }
    }
    if (borrow != 0) {
        uint16_t carry = 0U;
        for (size_t i = 0U; i < 32U; ++i) {
            const uint16_t v = d[i] + static_cast<uint16_t>(L_RISTRETTO_LE[i]) + carry;
            d[i]  = static_cast<uint16_t>(v & 0xFFU);
            carry = static_cast<uint16_t>(v >> 8U);
        }
    }
    bytes32 out{};
    for (size_t i = 0U; i < 32U; ++i) out[i] = static_cast<uint8_t>(d[i]);
    return out;
}

inline bytes32 sc_mul_mod_l(const bytes32& a, const bytes32& b) noexcept {
    uint64_t al[4] = {0ULL, 0ULL, 0ULL, 0ULL};
    uint64_t bl[4] = {0ULL, 0ULL, 0ULL, 0ULL};
    for (size_t i = 0U; i < 4U; ++i) {
        al[i] = load_le64_unaligned(a.data() + i * 8U);
        bl[i] = load_le64_unaligned(b.data() + i * 8U);
    }
    uint64_t prod[8] = {0ULL};
    for (size_t i = 0U; i < 4U; ++i) {
        uint64_t carry = 0ULL;
        for (size_t j = 0U; j < 4U; ++j) {
            const __uint128_t p = static_cast<__uint128_t>(al[i]) * static_cast<__uint128_t>(bl[j]) +
                                  static_cast<__uint128_t>(prod[i + j]) +
                                  static_cast<__uint128_t>(carry);
            prod[i + j] = static_cast<uint64_t>(p);
            carry       = static_cast<uint64_t>(p >> 64U);
        }
        prod[i + 4U] += carry;
    }
    bytes64 wide{};
    for (size_t i = 0U; i < 8U; ++i) {
        for (size_t k = 0U; k < 8U; ++k) {
            wide[i * 8U + k] = static_cast<uint8_t>((prod[i] >> (8U * k)) & 0xFFULL);
        }
    }
    return scalar_reduce_64(wide.data());
}

inline bytes32 sc_inv_mod_l(const bytes32& a) {
    eosio::check(!is_all_zero_32b(a.data()), "division by zero in Z_L Lagrange interpolation");
    bytes32 exp = L_RISTRETTO_LE;
    exp[0U] = static_cast<uint8_t>(exp[0U] - 2U);

    bytes32 acc  = u64_to_scalar_le(1ULL);
    bytes32 base = a;
    for (size_t byte_i = 0U; byte_i < 32U; ++byte_i) {
        const uint8_t bits = exp[byte_i];
        for (uint8_t bit = 0U; bit < 8U; ++bit) {
            if (((bits >> bit) & 1U) != 0U) {
                acc = sc_mul_mod_l(acc, base);
            }
            base = sc_mul_mod_l(base, base);
        }
    }
    return acc;
}

// ============================================================================
// Extended Twisted Edwards Coordinates (X : Y : Z : T) & RFC 9496 Ristretto255
// ============================================================================
struct ristretto_point {
    fe51 X = FE_ZERO;
    fe51 Y = FE_ONE;
    fe51 Z = FE_ONE;
    fe51 T = FE_ZERO;
};

inline ristretto_point identity_point() noexcept {
    return ristretto_point{};
}

// RFC 9496 §4.3.3 equivalence check: (X1 * Y2 == Y1 * X2) || (Y1 * Y2 == X1 * X2)
inline bool point_equal(const ristretto_point& P, const ristretto_point& Q) noexcept {
    return fe_equal(fe_mul(P.X, Q.Y), fe_mul(P.Y, Q.X)) ||
           fe_equal(fe_mul(P.Y, Q.Y), fe_mul(P.X, Q.X));
}

inline bool point_is_identity(const ristretto_point& P) noexcept {
    return point_equal(P, identity_point());
}

// RFC 9496 §4.3.1 DECODE
inline bool ristretto255_decode(const uint8_t* enc32, ristretto_point& out) noexcept {
    if ((enc32[31U] & 0x80U) != 0U) {
        return false;
    }
    if (!le32_strictly_less(enc32, FIELD_P_LE.data())) {
        return false;
    }
    bytes32 b{};
    std::memcpy(b.data(), enc32, 32U);
    const fe51 s = fe_from_bytes_le(b);
    if (fe_is_negative(s)) {
        return false;
    }

    const fe51 ss = fe_sq(s);
    const fe51 u1 = fe_sub(FE_ONE, ss);
    const fe51 u2 = fe_add(FE_ONE, ss);
    const fe51 u2_sq = fe_sq(u2);
    const fe51 v = fe_sub(fe_neg(fe_mul(FE_D, fe_sq(u1))), u2_sq);

    const auto [was_sq, invsqrt] = sqrt_ratio_m1(FE_ONE, fe_mul(v, u2_sq));
    if (!was_sq) {
        return false;
    }

    const fe51 den_x = fe_mul(invsqrt, u2);
    const fe51 den_y = fe_mul(fe_mul(invsqrt, den_x), v);
    fe51 x = fe_mul(fe_add(s, s), den_x);
    if (fe_is_negative(x)) {
        x = fe_neg(x);
    }
    const fe51 y = fe_mul(u1, den_y);
    const fe51 t = fe_mul(x, y);
    if (fe_is_negative(t) || fe_is_zero(y)) {
        return false;
    }

    out.X = x;
    out.Y = y;
    out.Z = FE_ONE;
    out.T = t;
    return true;
}

inline bool ristretto255_decode_non_identity(const uint8_t* enc32, ristretto_point& out) noexcept {
    if (is_all_zero_32b(enc32)) {
        return false;
    }
    return ristretto255_decode(enc32, out);
}

// RFC 9496 §4.3.2 ENCODE
inline bytes32 ristretto255_encode(const ristretto_point& P) noexcept {
    const fe51 u1 = fe_mul(fe_add(P.Z, P.Y), fe_sub(P.Z, P.Y));
    const fe51 u2 = fe_mul(P.X, P.Y);
    const auto [ok_unused, invsqrt] = sqrt_ratio_m1(FE_ONE, fe_mul(u1, fe_sq(u2)));
    (void)ok_unused;

    const fe51 den1  = fe_mul(invsqrt, u1);
    const fe51 den2  = fe_mul(invsqrt, u2);
    const fe51 z_inv = fe_mul(fe_mul(den1, den2), P.T);

    const fe51 ix0  = fe_mul(P.X, FE_SQRT_M1);
    const fe51 iy0  = fe_mul(P.Y, FE_SQRT_M1);
    const fe51 ench = fe_mul(den1, FE_INVSQRT_A_MINUS_D);

    const uint8_t rotate_bit = static_cast<uint8_t>(fe_is_negative_ct(fe_mul(P.T, z_inv)) & 1ULL);
    const fe51 x       = ct_select_fe51(P.X, iy0, rotate_bit);
    fe51       y       = ct_select_fe51(P.Y, ix0, rotate_bit);
    const fe51 den_inv = ct_select_fe51(den2, ench, rotate_bit);

    const uint8_t flip_y_bit = static_cast<uint8_t>(fe_is_negative_ct(fe_mul(x, z_inv)) & 1ULL);
    y = ct_select_fe51(y, fe_neg(y), flip_y_bit);

    const fe51    s_raw       = fe_mul(fe_sub(P.Z, y), den_inv);
    const bytes32 s_pos_bytes = fe_to_bytes_le(s_raw);
    const bytes32 s_neg_bytes = fe_to_bytes_le(fe_neg(s_raw));
    const uint8_t neg_s_bit   = static_cast<uint8_t>(s_pos_bytes[0U] & 1U);
    return ct_select_bytes32(s_pos_bytes, s_neg_bytes, neg_s_bit);
}

inline bool ristretto255_is_canonical(const eosio::checksum256& pk_digest) noexcept {
    const auto arr = pk_digest.extract_as_byte_array();
    ristretto_point pt{};
    return ristretto255_decode(arr.data(), pt);
}

inline bool ristretto255_is_canonical_non_identity(const eosio::checksum256& pk_digest) noexcept {
    const auto arr = pk_digest.extract_as_byte_array();
    ristretto_point pt{};
    return ristretto255_decode_non_identity(arr.data(), pt);
}

inline bool ristretto255_is_canonical_vec(const std::vector<uint8_t>& pt_bytes, bool allow_identity = false) noexcept {
    if (pt_bytes.size() != 32U) {
        return false;
    }
    ristretto_point pt{};
    return allow_identity
        ? ristretto255_decode(pt_bytes.data(), pt)
        : ristretto255_decode_non_identity(pt_bytes.data(), pt);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((flatten, noinline))
#endif
inline ristretto_point point_add(const ristretto_point& P, const ristretto_point& Q) noexcept {
    const fe51 A  = fe_mul(fe_sub(P.Y, P.X), fe_sub(Q.Y, Q.X));
    const fe51 B  = fe_mul(fe_add(P.Y, P.X), fe_add(Q.Y, Q.X));
    const fe51 C  = fe_mul(FE_2D, fe_mul(P.T, Q.T));
    const fe51 zz = fe_mul(P.Z, Q.Z);
    const fe51 D  = fe_add(zz, zz);
    const fe51 E  = fe_sub(B, A);
    const fe51 F  = fe_sub(D, C);
    const fe51 G  = fe_add(D, C);
    const fe51 H  = fe_add(B, A);
    return ristretto_point{ fe_mul(E, F), fe_mul(G, H), fe_mul(F, G), fe_mul(E, H) };
}

// Mixed Extended Twisted Edwards addition when `Q.Z == 1` (7 field muls instead of 8)
#if defined(__GNUC__) || defined(__clang__)
__attribute__((flatten, noinline))
#endif
inline ristretto_point point_add_z1(const ristretto_point& P, const ristretto_point& Q) noexcept {
    const fe51 A = fe_mul(fe_sub(P.Y, P.X), fe_sub(Q.Y, Q.X));
    const fe51 B = fe_mul(fe_add(P.Y, P.X), fe_add(Q.Y, Q.X));
    const fe51 C = fe_mul(FE_2D, fe_mul(P.T, Q.T));
    const fe51 D = fe_add(P.Z, P.Z);
    const fe51 E = fe_sub(B, A);
    const fe51 F = fe_sub(D, C);
    const fe51 G = fe_add(D, C);
    const fe51 H = fe_add(B, A);
    return ristretto_point{ fe_mul(E, F), fe_mul(G, H), fe_mul(F, G), fe_mul(E, H) };
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((flatten, noinline))
#endif
inline ristretto_point point_double(const ristretto_point& P) noexcept {
    const fe51 A = fe_sq(P.X);
    const fe51 B = fe_sq(P.Y);
    const fe51 z2 = fe_sq(P.Z);
    const fe51 C = fe_add(z2, z2);
    const fe51 D = fe_neg(A);
    const fe51 sum_xy = fe_add(P.X, P.Y);
    const fe51 E = fe_sub(fe_sub(fe_sq(sum_xy), A), B);
    const fe51 G = fe_add(D, B);
    const fe51 F = fe_sub(G, C);
    const fe51 H = fe_sub(D, B);
    return ristretto_point{ fe_mul(E, F), fe_mul(G, H), fe_mul(F, G), fe_mul(E, H) };
}

inline ristretto_point point_neg(const ristretto_point& P) noexcept {
    return ristretto_point{ fe_neg(P.X), P.Y, P.Z, fe_neg(P.T) };
}

inline ristretto_point point_sub(const ristretto_point& P, const ristretto_point& Q) noexcept {
    return point_add(P, point_neg(Q));
}

// Fast 4-bit windowed scalar multiplication
inline ristretto_point point_scalarmult(const ristretto_point& base, const uint8_t* scalar_le32) noexcept {
    if (is_all_zero_32b(scalar_le32) || point_is_identity(base)) {
        return identity_point();
    }
    ristretto_point table[16];
    table[0] = identity_point();
    table[1] = base;
    table[2] = point_double(base);
    for (size_t i = 3U; i < 16U; ++i) {
        table[i] = point_add(table[i - 1U], base);
    }

    ristretto_point acc = identity_point();
    bool started = false;
    for (int byte_i = 31; byte_i >= 0; --byte_i) {
        const uint8_t b = scalar_le32[static_cast<size_t>(byte_i)];
        const uint8_t nibs[2] = {
            static_cast<uint8_t>((b >> 4U) & 0x0FU),
            static_cast<uint8_t>(b & 0x0FU)
        };
        for (size_t k = 0U; k < 2U; ++k) {
            if (started) {
                acc = point_double(acc);
                acc = point_double(acc);
                acc = point_double(acc);
                acc = point_double(acc);
            }
            if (nibs[k] != 0U) {
                acc = started ? point_add(acc, table[nibs[k]]) : table[nibs[k]];
                started = true;
            }
        }
    }
    return acc;
}

// Fast 2-bit interleaved Strauss-Shamir simultaneous double-scalar multiplication: a * P + b * Q
inline ristretto_point point_double_scalarmult(
    const ristretto_point& P,
    const uint8_t*         a_le32,
    const ristretto_point& Q,
    const uint8_t*         b_le32
) noexcept {
    const bool a_zero = is_all_zero_32b(a_le32) || point_is_identity(P);
    const bool b_zero = is_all_zero_32b(b_le32) || point_is_identity(Q);
    if (a_zero && b_zero) {
        return identity_point();
    }
    if (b_zero) {
        return point_scalarmult(P, a_le32);
    }
    if (a_zero) {
        return point_scalarmult(Q, b_le32);
    }

    ristretto_point p_pow[4];
    p_pow[0] = identity_point();
    p_pow[1] = P;
    p_pow[2] = point_double(P);
    p_pow[3] = point_add(p_pow[2], P);

    ristretto_point q_pow[4];
    q_pow[0] = identity_point();
    q_pow[1] = Q;
    q_pow[2] = point_double(Q);
    q_pow[3] = point_add(q_pow[2], Q);

    ristretto_point comb[16];
    for (size_t u = 0U; u < 4U; ++u) {
        for (size_t v = 0U; v < 4U; ++v) {
            const size_t idx = (u << 2U) | v;
            if (u == 0U) {
                comb[idx] = q_pow[v];
            } else if (v == 0U) {
                comb[idx] = p_pow[u];
            } else {
                comb[idx] = point_add(p_pow[u], q_pow[v]);
            }
        }
    }

    ristretto_point acc = identity_point();
    bool started = false;
    for (int byte_i = 31; byte_i >= 0; --byte_i) {
        const uint8_t ba = a_le32[static_cast<size_t>(byte_i)];
        const uint8_t bb = b_le32[static_cast<size_t>(byte_i)];
        for (int shift = 6; shift >= 0; shift -= 2) {
            if (started) {
                acc = point_double(point_double(acc));
            }
            const uint8_t u = static_cast<uint8_t>((ba >> static_cast<unsigned>(shift)) & 3U);
            const uint8_t v = static_cast<uint8_t>((bb >> static_cast<unsigned>(shift)) & 3U);
            const uint8_t idx = static_cast<uint8_t>((u << 2U) | v);
            if (idx != 0U) {
                acc = started ? point_add(acc, comb[idx]) : comb[idx];
                started = true;
            }
        }
    }
    return acc;
}

inline const ristretto_point& basepoint() noexcept {
    static ristretto_point G{};
    static bool initialized = false;
    if (!initialized) {
        (void)ristretto255_decode(G_RISTRETTO_BYTES.data(), G);
        initialized = true;
    }
    return G;
}

// Constant-time masked conditional move & fixed-window scalar multiplication for secret prover scalars
inline void ct_cmov_point(ristretto_point& dst, const ristretto_point& src, uint64_t mask) noexcept {
    ct_cmov_fe51(dst.X, src.X, mask);
    ct_cmov_fe51(dst.Y, src.Y, mask);
    ct_cmov_fe51(dst.Z, src.Z, mask);
    ct_cmov_fe51(dst.T, src.T, mask);
}

inline ristretto_point ct_table_lookup16(const ristretto_point table[16], uint8_t idx) noexcept {
    ristretto_point out = identity_point();
    for (uint8_t i = 0U; i < 16U; ++i) {
        const uint64_t diff = static_cast<uint64_t>(idx ^ i);
        const uint64_t is_zero = (~(diff | (0ULL - diff))) >> 63U;
        uint64_t mask = 0ULL - is_zero;
#if defined(__GNUC__) || defined(__clang__)
        asm volatile("" : "+r"(mask));
#endif
        ct_cmov_point(out, table[i], mask);
    }
    return out;
}

inline ristretto_point point_scalarmult_ct(const ristretto_point& base, const uint8_t* scalar_le32) noexcept {
    ristretto_point table[16];
    table[0] = identity_point();
    table[1] = base;
    table[2] = point_double(base);
    for (size_t i = 3U; i < 16U; ++i) {
        table[i] = point_add(table[i - 1U], base);
    }

    ristretto_point acc = identity_point();
    for (int byte_i = 31; byte_i >= 0; --byte_i) {
        const uint8_t b = scalar_le32[static_cast<size_t>(byte_i)];
        const uint8_t nib_hi = static_cast<uint8_t>((b >> 4U) & 0x0FU);
        const uint8_t nib_lo = static_cast<uint8_t>(b & 0x0FU);

        acc = point_double(acc);
        acc = point_double(acc);
        acc = point_double(acc);
        acc = point_double(acc);
        acc = point_add(acc, ct_table_lookup16(table, nib_hi));

        acc = point_double(acc);
        acc = point_double(acc);
        acc = point_double(acc);
        acc = point_double(acc);
        acc = point_add(acc, ct_table_lookup16(table, nib_lo));
    }
    return acc;
}

inline bytes32 scalarmult_base_bytes(const uint8_t* scalar_le32) noexcept {
    return ristretto255_encode(point_scalarmult_ct(basepoint(), scalar_le32));
}

// ============================================================================
// RFC 9496 §4.3.4 Elligator-2 `MAP(r0)` & `HashToRistretto255`
// Matches `crypto/paradice_zk/ristretto255.py:263-284, 382-387, 435-547` bit-for-bit!
// ============================================================================
inline ristretto_point elligator_ristretto_flavor(const fe51& r0) noexcept {
    const fe51 r  = fe_mul(FE_SQRT_M1, fe_sq(r0));
    const fe51 ns = fe_mul(fe_add(r, FE_ONE), FE_ONE_MINUS_D_SQ);
    fe51 c        = fe_neg(FE_ONE);
    const fe51 v  = fe_mul(fe_sub(c, fe_mul(r, FE_D)), fe_add(r, FE_D));

    const auto [was_sq, s_raw] = sqrt_ratio_m1(ns, v);
    fe51 s       = s_raw;
    fe51 s_prime = fe_mul(s, r0);
    const fe51 neg_s_prime = fe_neg(s_prime);
    ct_cmov_fe51(s_prime, neg_s_prime, 0ULL - (1ULL ^ fe_is_negative_ct(s_prime)));
    const uint64_t not_sq_mask = 0ULL - static_cast<uint64_t>(!was_sq);
    ct_cmov_fe51(s, s_prime, not_sq_mask);
    ct_cmov_fe51(c, r, not_sq_mask);

    const fe51 nt   = fe_sub(fe_mul(fe_mul(c, fe_sub(r, FE_ONE)), FE_D_MINUS_ONE_SQ), v);
    const fe51 s_sq = fe_sq(s);
    const fe51 w0   = fe_mul(fe_add(s, s), v);
    const fe51 w1   = fe_mul(nt, FE_SQRT_AD_MINUS_ONE);
    const fe51 w2   = fe_sub(FE_ONE, s_sq);
    const fe51 w3   = fe_add(FE_ONE, s_sq);
    return ristretto_point{
        fe_mul(w0, w3),
        fe_mul(w2, w1),
        fe_mul(w1, w3),
        fe_mul(w0, w2)
    };
}

inline ristretto_point ristretto255_from_uniform_bytes(const uint8_t* raw64) noexcept {
    bytes32 lo{}, hi{};
    std::memcpy(lo.data(), raw64 + 0U,  32U);
    std::memcpy(hi.data(), raw64 + 32U, 32U);
    const ristretto_point p0 = elligator_ristretto_flavor(fe_from_bytes_le(lo));
    const ristretto_point p1 = elligator_ristretto_flavor(fe_from_bytes_le(hi));
    return point_add(p0, p1);
}

inline ristretto_point hash_to_ristretto255(
    const char*    domain,
    size_t         domain_len,
    const uint8_t* data,
    size_t         data_len
) {
    std::vector<uint8_t> buf;
    buf.reserve(2U + domain_len + data_len);
    buf.push_back(static_cast<uint8_t>(domain_len & 0xFFU));
    buf.push_back(static_cast<uint8_t>((domain_len >> 8U) & 0xFFU));
    buf.insert(
        buf.end(),
        reinterpret_cast<const uint8_t*>(domain),
        reinterpret_cast<const uint8_t*>(domain) + domain_len
    );
    if (data_len > 0U && data != nullptr) {
        buf.insert(buf.end(), data, data + data_len);
    }
    const bytes64 digest = sha512_64b(buf.data(), buf.size());
    return ristretto255_from_uniform_bytes(digest.data());
}

// Nothing-up-my-sleeve Pedersen generator H = from_uniform_bytes(sha512("SP8DE_PARADICE_PEDERSEN_H_V2"))
inline ristretto_point pedersen_h_point() noexcept {
    static constexpr char H_TAG[] = "SP8DE_PARADICE_PEDERSEN_H_V2"; // 28 bytes
    const bytes64 h_uni = sha512_64b(reinterpret_cast<const uint8_t*>(H_TAG), 28U);
    return ristretto255_from_uniform_bytes(h_uni.data());
}

inline bytes32 pedersen_h_bytes() noexcept {
    return ristretto255_encode(pedersen_h_point());
}

inline ristretto_point pedersen_commit(
    const uint8_t*         value_le32,
    const uint8_t*         blind_le32,
    const ristretto_point& G,
    const ristretto_point& H
) noexcept {
    return point_add(point_scalarmult(G, value_le32), point_scalarmult(H, blind_le32));
}

// Canonical card embedding: M_c = HashToRistretto255("SP8DE_CARD_V2", uint8(card_id))
inline ristretto_point hash_card_to_ristretto255_point(uint8_t card_id) {
    static constexpr char TAG[] = "SP8DE_CARD_V2"; // 13 bytes
    return hash_to_ristretto255(TAG, 13U, &card_id, 1U);
}

inline bytes32 hash_card_to_ristretto255(uint8_t card_id) {
    return ristretto255_encode(hash_card_to_ristretto255_point(card_id));
}

// ============================================================================
// 96-Byte Chaum-Pedersen DLEQ Verifier (`SP8DE_DLEQ_V2`)
// Bit-for-bit parity with `crypto/paradice_zk/mental_poker.py:69-190`:
//   c = hash_to_scalar("SP8DE_DLEQ_V2", g1||y1||g2||y2||r1||r2||LE32(len(ctx))||ctx, non_zero=true)
//   Checks: z * G1 == R1 + c * Y1  AND  z * G2 == R2 + c * Y2 (all 6 points non-identity, z < L)
// ============================================================================
inline bool verify_chaum_pedersen_dleq_96b_pts(
    const ristretto_point&      G1,
    const uint8_t*              g1_32b,
    const ristretto_point&      Y1,
    const uint8_t*              y1_32b,
    const ristretto_point&      G2,
    const uint8_t*              g2_32b,
    const ristretto_point&      Y2,
    const uint8_t*              y2_32b,
    const std::vector<uint8_t>& proof_96b,
    const uint8_t*              context,
    size_t                      context_len
) {
    if (proof_96b.size() != 96U || context_len > 4096U || (context_len > 0U && context == nullptr) ||
        g1_32b == nullptr || y1_32b == nullptr || g2_32b == nullptr || y2_32b == nullptr) {
        return false;
    }
    const uint8_t* r1_bytes = proof_96b.data() + 0U;
    const uint8_t* r2_bytes = proof_96b.data() + 32U;
    const uint8_t* z_bytes  = proof_96b.data() + 64U;

    if (!le32_strictly_less(z_bytes, L_RISTRETTO_LE.data())) {
        return false;
    }

    ristretto_point R1{}, R2{};
    if (!ristretto255_decode_non_identity(r1_bytes, R1) ||
        !ristretto255_decode_non_identity(r2_bytes, R2)) {
        return false;
    }

    std::vector<uint8_t> tr;
    tr.reserve(6U * 32U + 4U + context_len);
    auto put32 = [&tr](const uint8_t *p) { tr.insert(tr.end(), p, p + 32U); };
    put32(g1_32b);  put32(y1_32b);  put32(g2_32b);
    put32(y2_32b);  put32(r1_bytes); put32(r2_bytes);
    const uint32_t ctx_len_u32 = static_cast<uint32_t>(context_len);
    tr.push_back(static_cast<uint8_t>(ctx_len_u32 & 0xFFU));
    tr.push_back(static_cast<uint8_t>((ctx_len_u32 >> 8U) & 0xFFU));
    tr.push_back(static_cast<uint8_t>((ctx_len_u32 >> 16U) & 0xFFU));
    tr.push_back(static_cast<uint8_t>((ctx_len_u32 >> 24U) & 0xFFU));
    if (context_len > 0U && context != nullptr) {
        tr.insert(tr.end(), context, context + context_len);
    }

    static constexpr char TAG[] = "SP8DE_DLEQ_V2"; // 13 bytes
    const bytes32 c_scalar = hash_to_scalar(TAG, 13U, tr.data(), tr.size(), true);

    // z * G_i == R_i + c * Y_i  <=>  z * G_i + c * (-Y_i) == R_i (prime-order Ristretto255 group)
    const ristretto_point diff1 = point_double_scalarmult(G1, z_bytes, point_neg(Y1), c_scalar.data());
    if (!point_equal(diff1, R1)) {
        return false;
    }
    const ristretto_point diff2 = point_double_scalarmult(G2, z_bytes, point_neg(Y2), c_scalar.data());
    return point_equal(diff2, R2);
}

inline bool verify_chaum_pedersen_dleq_96b(
    const uint8_t*              g1_32b,
    const uint8_t*              y1_32b,
    const uint8_t*              g2_32b,
    const uint8_t*              y2_32b,
    const std::vector<uint8_t>& proof_96b,
    const uint8_t*              context,
    size_t                      context_len
) {
    if (proof_96b.size() != 96U || context_len > 4096U || (context_len > 0U && context == nullptr) ||
        g1_32b == nullptr || y1_32b == nullptr || g2_32b == nullptr || y2_32b == nullptr) {
        return false;
    }
    ristretto_point G1{}, Y1{}, G2{}, Y2{};
    if (std::memcmp(g1_32b, G_RISTRETTO_BYTES.data(), 32U) == 0) {
        G1 = basepoint();
    } else if (!ristretto255_decode_non_identity(g1_32b, G1)) {
        return false;
    }
    if (!ristretto255_decode_non_identity(y1_32b, Y1) ||
        !ristretto255_decode_non_identity(g2_32b, G2) ||
        !ristretto255_decode_non_identity(y2_32b, Y2)) {
        return false;
    }
    return verify_chaum_pedersen_dleq_96b_pts(
        G1, g1_32b, Y1, y1_32b, G2, g2_32b, Y2, y2_32b, proof_96b, context, context_len
    );
}

// ============================================================================
// ZK-01: Pre-Shuffle 64B Ristretto255 Schnorr Proof-of-Knowledge (`SP8DE_SHUFPK_POK_V2`)
// Defeats Rogue-Key cancellation `PK_{m,0} = z_m*G - sum_{i!=m} PK_{i,0}` & unilateral PK lock-in!
// Transcript:
//   ctx_68b = "SP8DE_SHUFPK_POK_V2" (19B) || chain_id_32b || LE64(table_id) || LE64(hand_id) || u8(seat_index)
//   c       = hash_to_scalar("SP8DE_SCHNORR_V2", G_32b || pk_32b || R_32b || ctx_68b, require_nonzero=true)
//   check   : z * G == R + c * PK
// ============================================================================
inline bool verify_shufpk_pok_64b(
    const uint8_t*              chain_id_32b,
    uint64_t                    table_id,
    uint64_t                    hand_id,
    uint8_t                     seat_index,
    const uint8_t*              seat_pk_shuf_32b,
    const std::vector<uint8_t>& schnorr_pok_64b
) {
    if (chain_id_32b == nullptr || seat_pk_shuf_32b == nullptr || schnorr_pok_64b.size() != 64U) {
        return false;
    }
    const uint8_t* r_bytes = schnorr_pok_64b.data();
    const uint8_t* z_bytes = schnorr_pok_64b.data() + 32U;
    if (is_all_zero_32b(z_bytes) || !le32_strictly_less(z_bytes, L_RISTRETTO_LE.data())) {
        return false;
    }
    ristretto_point PK{}, R{};
    if (!ristretto255_decode_non_identity(seat_pk_shuf_32b, PK) ||
        !ristretto255_decode_non_identity(r_bytes, R)) {
        return false;
    }

    static constexpr char POK_CTX_TAG[19] = {
        'S','P','8','D','E','_','S','H','U','F','P','K','_','P','O','K','_','V','2'
    };
    uint8_t tr[96U + 68U] = {0U};
    std::memcpy(tr + 0U,   G_RISTRETTO_BYTES.data(), 32U);
    std::memcpy(tr + 32U,  seat_pk_shuf_32b,         32U);
    std::memcpy(tr + 64U,  r_bytes,                  32U);
    std::memcpy(tr + 96U,  POK_CTX_TAG,              19U);
    std::memcpy(tr + 115U, chain_id_32b,             32U);
    for (size_t b = 0U; b < 8U; ++b) {
        tr[147U + b] = static_cast<uint8_t>((table_id >> (8U * b)) & 0xFFULL);
        tr[155U + b] = static_cast<uint8_t>((hand_id  >> (8U * b)) & 0xFFULL);
    }
    tr[163U] = seat_index;

    const bytes32 c_scalar = hash_to_scalar("SP8DE_SCHNORR_V2", 16U, tr, sizeof(tr), true);
    const ristretto_point lhs = point_scalarmult(basepoint(), z_bytes);
    const ristretto_point rhs = point_add(R, point_scalarmult(PK, c_scalar.data()));
    return point_equal(lhs, rhs);
}

inline bool verify_shufpk_pok_64b(
    const eosio::checksum256&   chain_id,
    uint64_t                    table_id,
    uint64_t                    hand_id,
    uint8_t                     seat_index,
    const uint8_t*              seat_pk_shuf_32b,
    const std::vector<uint8_t>& schnorr_pok_64b
) {
    const auto cid = chain_id.extract_as_byte_array();
    return verify_shufpk_pok_64b(cid.data(), table_id, hand_id, seat_index, seat_pk_shuf_32b, schnorr_pok_64b);
}

inline std::vector<uint8_t> prove_shufpk_pok_64b(
    const eosio::checksum256& chain_id,
    uint64_t                  table_id,
    uint64_t                  hand_id,
    uint8_t                   seat_index,
    const uint8_t*            seat_sk_shuf_32b,
    const uint8_t*            seat_pk_shuf_32b,
    const uint8_t*            nonce_seed_32b
) {
    uint8_t k_in[64U] = {0U};
    std::memcpy(k_in, seat_sk_shuf_32b, 32U);
    if (nonce_seed_32b != nullptr) {
        std::memcpy(k_in + 32U, nonce_seed_32b, 32U);
    }
    const bytes32 k_sc = hash_to_scalar("SP8DE_SHUFPK_NONCE", 18U, k_in, sizeof(k_in), true);
    const bytes32 r_bytes = scalarmult_base_bytes(k_sc.data());

    static constexpr char POK_CTX_TAG[19] = {
        'S','P','8','D','E','_','S','H','U','F','P','K','_','P','O','K','_','V','2'
    };
    const auto cid = chain_id.extract_as_byte_array();
    uint8_t tr[96U + 68U] = {0U};
    std::memcpy(tr + 0U,   G_RISTRETTO_BYTES.data(), 32U);
    std::memcpy(tr + 32U,  seat_pk_shuf_32b,         32U);
    std::memcpy(tr + 64U,  r_bytes.data(),           32U);
    std::memcpy(tr + 96U,  POK_CTX_TAG,              19U);
    std::memcpy(tr + 115U, cid.data(),               32U);
    for (size_t b = 0U; b < 8U; ++b) {
        tr[147U + b] = static_cast<uint8_t>((table_id >> (8U * b)) & 0xFFULL);
        tr[155U + b] = static_cast<uint8_t>((hand_id  >> (8U * b)) & 0xFFULL);
    }
    tr[163U] = seat_index;

    const bytes32 c_sc = hash_to_scalar("SP8DE_SCHNORR_V2", 16U, tr, sizeof(tr), true);
    bytes32 sk_arr{};
    std::memcpy(sk_arr.data(), seat_sk_shuf_32b, 32U);
    const bytes32 z_sc = sc_add_mod_l(k_sc, sc_mul_mod_l(c_sc, sk_arr));

    std::vector<uint8_t> out(64U, 0U);
    std::memcpy(out.data(),       r_bytes.data(), 32U);
    std::memcpy(out.data() + 32U, z_sc.data(),    32U);
    return out;
}

// ============================================================================
// ZK-04: Chain-, Contract-, and Table-Bound Per-Slot Re-Key & DecShare DLEQ Verifiers
//   - `SP8DE_REKEY_V2`: 14B tag || chain_id (32B) || LE64(self) || LE64(table_id) || LE64(hand_id) || u8(seat) || u8(slot) = 72B
//   - `SP8DE_DECSHARE_V2`: 17B tag || chain_id (32B) || LE64(self) || LE64(table_id) || LE64(hand_id) || u8(seat) || u8(slot) = 75B
// ============================================================================
// Bellare-Garay-Rabin 128-bit Fiat-Shamir + 4-bit Pippenger MSM Batched Verifier for `rekeyslots`:
//   1. Decodes & validates every slot's (pk_s, delta_pk = pk_s - pk_0, C1, C2, W, R1, R2) as canonical
//      non-identity Ristretto255 points (`C2` allows identity) and `z_i < L_ristretto`.
//   2. Computes every slot's exact `SP8DE_REKEY_V2` / `SP8DE_DLEQ_V2` Fiat-Shamir challenge `c_i`
//      and updates `inout_cards[i][32..64] = encode(C2_i + W_i)`.
//   3. Derives unpredictable 128-bit weights `(alpha_i, beta_i)` bound to ALL input commitments and verifies
//      all `2 * dsize` prime-order DLEQ equations via a single 4-bit Pippenger multi-scalar multiplication
//      (`2^-127` soundness over prime-order Ristretto255, `256` total point doublings across 52 cards).
inline bool verify_and_apply_rekey_batch_dleq_96b(
    const uint8_t*                     chain_id_32b,
    uint64_t                           contract_self_raw,
    uint64_t                           table_id,
    uint64_t                           hand_id,
    uint8_t                            seat_index,
    uint8_t                            dsize,
    const ristretto_point&             pk_0_pt,
    const uint8_t*                     pk_root_32b,
    const uint8_t*                     batch_hash_32b,
    const std::vector<std::vector<uint8_t>>& slot_pubkeys,
    const std::vector<std::vector<uint8_t>>& rekey_offsets,
    const std::vector<uint8_t>&        dleq_batch_proof_bytes,
    std::vector<std::vector<uint8_t>>& inout_cards
) {
    if (chain_id_32b == nullptr || pk_root_32b == nullptr || batch_hash_32b == nullptr || dsize == 0U ||
        slot_pubkeys.size() != dsize || rekey_offsets.size() != dsize || inout_cards.size() != dsize ||
        dleq_batch_proof_bytes.size() != 32U + static_cast<size_t>(dsize) * 96U) {
        return false;
    }

    std::vector<ristretto_point> neg_delta_pks(dsize);
    std::vector<ristretto_point> c1_pts(dsize);
    std::vector<ristretto_point> neg_w_pts(dsize);
    std::vector<ristretto_point> neg_r1_pts(dsize);
    std::vector<ristretto_point> neg_r2_pts(dsize);
    std::vector<bytes32>         z_scalars(dsize);
    std::vector<bytes32>         c_scalars(dsize);
    std::vector<uint8_t>         c1_and_w_transcript;
    c1_and_w_transcript.reserve(static_cast<size_t>(dsize) * 64U);

    static constexpr char REKEY_CTX_TAG[14] = {
        'S', 'P', '8', 'D', 'E', '_', 'R', 'E', 'K', 'E', 'Y', '_', 'V', '2'
    };
    uint8_t tr[6U * 32U + 4U + 72U] = {0U};
    std::memcpy(tr + 0U, G_RISTRETTO_BYTES.data(), 32U);
    tr[192U] = 72U;
    tr[193U] = 0U;
    tr[194U] = 0U;
    tr[195U] = 0U;
    std::memcpy(tr + 196U, REKEY_CTX_TAG, 14U);
    std::memcpy(tr + 210U, chain_id_32b,  32U);
    for (size_t b = 0U; b < 8U; ++b) {
        tr[242U + b] = static_cast<uint8_t>((contract_self_raw >> (8U * b)) & 0xFFULL);
        tr[250U + b] = static_cast<uint8_t>((table_id          >> (8U * b)) & 0xFFULL);
        tr[258U + b] = static_cast<uint8_t>((hand_id           >> (8U * b)) & 0xFFULL);
    }
    tr[266U] = seat_index;

    for (uint8_t i = 0U; i < dsize; ++i) {
        if (slot_pubkeys[i].size() != 32U || rekey_offsets[i].size() != 32U || inout_cards[i].size() != 64U) {
            return false;
        }
        const uint8_t* prf_ptr  = dleq_batch_proof_bytes.data() + 32U + static_cast<size_t>(i) * 96U;
        const uint8_t* r1_bytes = prf_ptr + 0U;
        const uint8_t* r2_bytes = prf_ptr + 32U;
        const uint8_t* z_bytes  = prf_ptr + 64U;
        if (!le32_strictly_less(z_bytes, L_RISTRETTO_LE.data())) {
            return false;
        }
        std::memcpy(z_scalars[i].data(), z_bytes, 32U);

        ristretto_point pk_s{}, w_pt{}, c1_pt{}, c2_pt{}, r1_pt{}, r2_pt{};
        if (!ristretto255_decode_non_identity(slot_pubkeys[i].data(), pk_s) ||
            !ristretto255_decode_non_identity(rekey_offsets[i].data(), w_pt) ||
            !ristretto255_decode_non_identity(inout_cards[i].data(), c1_pt) ||
            !ristretto255_decode(inout_cards[i].data() + 32U, c2_pt) ||
            !ristretto255_decode_non_identity(r1_bytes, r1_pt) ||
            !ristretto255_decode_non_identity(r2_bytes, r2_pt)) {
            return false;
        }
        const ristretto_point delta_pk_pt = point_sub(pk_s, pk_0_pt);
        if (point_is_identity(delta_pk_pt)) {
            return false;
        }
        const bytes32 delta_pk_32b = ristretto255_encode(delta_pk_pt);

        std::memcpy(tr + 32U,  delta_pk_32b.data(),      32U);
        std::memcpy(tr + 64U,  inout_cards[i].data(),    32U);
        std::memcpy(tr + 96U,  rekey_offsets[i].data(),  32U);
        std::memcpy(tr + 128U, r1_bytes,                 32U);
        std::memcpy(tr + 160U, r2_bytes,                 32U);
        tr[267U] = i;

        c_scalars[i]     = hash_to_scalar("SP8DE_DLEQ_V2", 13U, tr, sizeof(tr), true);
        neg_delta_pks[i] = point_neg(delta_pk_pt);
        c1_pts[i]        = c1_pt;
        neg_w_pts[i]     = point_neg(w_pt);
        neg_r1_pts[i]    = point_neg(r1_pt);
        neg_r2_pts[i]    = point_neg(r2_pt);

        c1_and_w_transcript.insert(c1_and_w_transcript.end(), inout_cards[i].data(), inout_cards[i].data() + 32U);
        c1_and_w_transcript.insert(c1_and_w_transcript.end(), rekey_offsets[i].data(), rekey_offsets[i].data() + 32U);

        const bytes32 new_c2 = ristretto255_encode(point_add(c2_pt, w_pt));
        std::memcpy(inout_cards[i].data() + 32U, new_c2.data(), 32U);
    }

    const auto c1w_h = eosio::sha256(
        reinterpret_cast<const char*>(c1_and_w_transcript.data()),
        static_cast<uint32_t>(c1_and_w_transcript.size())
    ).extract_as_byte_array();

    static constexpr char BATCH_TAG[20] = {
        'S','P','8','D','E','_','R','E','K','E','Y','_','B','A','T','C','H','_','V','2'
    };
    uint8_t seed_pre[20U + 32U + 25U + 32U + 32U + 32U] = {0U};
    std::memcpy(seed_pre + 0U,  BATCH_TAG,    20U);
    std::memcpy(seed_pre + 20U, chain_id_32b, 32U);
    for (size_t b = 0U; b < 8U; ++b) {
        seed_pre[52U + b] = static_cast<uint8_t>((contract_self_raw >> (8U * b)) & 0xFFULL);
        seed_pre[60U + b] = static_cast<uint8_t>((table_id          >> (8U * b)) & 0xFFULL);
        seed_pre[68U + b] = static_cast<uint8_t>((hand_id           >> (8U * b)) & 0xFFULL);
    }
    seed_pre[76U] = seat_index;
    std::memcpy(seed_pre + 77U,  pk_root_32b,    32U);
    std::memcpy(seed_pre + 109U, batch_hash_32b, 32U);
    std::memcpy(seed_pre + 141U, c1w_h.data(),   32U);
    const auto b_seed = eosio::sha256(reinterpret_cast<const char*>(seed_pre), sizeof(seed_pre)).extract_as_byte_array();

    const size_t full_cnt  = 1U + 3U * static_cast<size_t>(dsize);
    const size_t short_cnt = 2U * static_cast<size_t>(dsize);
    std::vector<ristretto_point> full_pts;
    std::vector<bytes32>         full_sc;
    std::vector<ristretto_point> short_pts;
    std::vector<bytes32>         short_sc;
    full_pts.reserve(full_cnt);
    full_sc.reserve(full_cnt);
    short_pts.reserve(short_cnt);
    short_sc.reserve(short_cnt);

    bytes32 z_tot = {0U};
    full_pts.push_back(basepoint());
    full_sc.push_back(z_tot); // placeholder index 0

    uint8_t w_in[33U] = {0U};
    std::memcpy(w_in, b_seed.data(), 32U);
    for (uint8_t i = 0U; i < dsize; ++i) {
        w_in[32U] = i;
        const auto wh = eosio::sha256(reinterpret_cast<const char*>(w_in), sizeof(w_in)).extract_as_byte_array();
        bytes32 alpha = {0U};
        bytes32 beta  = {0U};
        std::memcpy(alpha.data(), wh.data() + 0U,  16U);
        std::memcpy(beta.data(),  wh.data() + 16U, 16U);
        alpha[0U] |= 1U;
        beta[0U]  |= 1U;

        z_tot = sc_add_mod_l(z_tot, sc_mul_mod_l(alpha, z_scalars[i]));

        full_pts.push_back(neg_delta_pks[i]);
        full_sc.push_back(sc_mul_mod_l(alpha, c_scalars[i]));

        full_pts.push_back(c1_pts[i]);
        full_sc.push_back(sc_mul_mod_l(beta, z_scalars[i]));

        full_pts.push_back(neg_w_pts[i]);
        full_sc.push_back(sc_mul_mod_l(beta, c_scalars[i]));

        short_pts.push_back(neg_r1_pts[i]);
        short_sc.push_back(alpha);

        short_pts.push_back(neg_r2_pts[i]);
        short_sc.push_back(beta);
    }
    full_sc[0U] = z_tot;

    // Signed 6-bit Booth recoding (`[-31, +32]`, 32 buckets across 43 windows) + mixed Z=1 addition
    auto recode6 = [](const bytes32& s, std::array<int8_t, 43>& digits) noexcept {
        int32_t carry = 0;
        for (int w = 0; w < 43; ++w) {
            const int bit_pos  = w * 6;
            const int byte_idx = bit_pos >> 3;
            const int bit_off  = bit_pos & 7;
            uint32_t chunk = 0U;
            if (byte_idx < 32) {
                chunk = static_cast<uint32_t>(s[static_cast<size_t>(byte_idx)]) >> bit_off;
                if (bit_off > 2 && (byte_idx + 1) < 32) {
                    chunk |= static_cast<uint32_t>(s[static_cast<size_t>(byte_idx + 1)]) << (8 - bit_off);
                }
            }
            int32_t val = static_cast<int32_t>(chunk & 0x3FU) + carry;
            if (val > 32) {
                val -= 64;
                carry = 1;
            } else {
                carry = 0;
            }
            digits[static_cast<size_t>(w)] = static_cast<int8_t>(val);
        }
    };

    std::vector<std::array<int8_t, 43>> full_digits(full_cnt);
    std::vector<std::array<int8_t, 43>> short_digits(short_cnt);
    for (size_t k = 0U; k < full_cnt; ++k) {
        recode6(full_sc[k], full_digits[k]);
    }
    for (size_t k = 0U; k < short_cnt; ++k) {
        recode6(short_sc[k], short_digits[k]);
    }

    ristretto_point acc = identity_point();
    bool acc_has = false;
    for (int w = 42; w >= 0; --w) {
        const size_t wi = static_cast<size_t>(w);
        ristretto_point buckets[33];
        bool bucket_has[33] = {false};

        for (size_t k = 0U; k < full_cnt; ++k) {
            const int8_t d = full_digits[k][wi];
            if (d != 0) {
                const size_t bi = static_cast<size_t>(d > 0 ? d : -d);
                const ristretto_point pt = (d > 0) ? full_pts[k] : point_neg(full_pts[k]);
                const bool is_z1 = (k == 0U) || ((k % 3U) != 1U);
                buckets[bi] = bucket_has[bi] ? (is_z1 ? point_add_z1(buckets[bi], pt) : point_add(buckets[bi], pt)) : pt;
                bucket_has[bi] = true;
            }
        }
        if (w < 22) {
            for (size_t k = 0U; k < short_cnt; ++k) {
                const int8_t d = short_digits[k][wi];
                if (d != 0) {
                    const size_t bi = static_cast<size_t>(d > 0 ? d : -d);
                    const ristretto_point pt = (d > 0) ? short_pts[k] : point_neg(short_pts[k]);
                    buckets[bi] = bucket_has[bi] ? point_add_z1(buckets[bi], pt) : pt;
                    bucket_has[bi] = true;
                }
            }
        }

        ristretto_point running = identity_point();
        ristretto_point win_sum = identity_point();
        bool running_has = false;
        bool win_has     = false;
        for (int bi = 32; bi >= 1; --bi) {
            if (bucket_has[bi]) {
                running     = running_has ? point_add(running, buckets[bi]) : buckets[bi];
                running_has = true;
            }
            if (running_has) {
                win_sum = win_has ? point_add(win_sum, running) : running;
                win_has = true;
            }
        }

        if (acc_has) {
            for (int db = 0; db < 6; ++db) {
                acc = point_double(acc);
            }
        }
        if (win_has) {
            acc     = acc_has ? point_add(acc, win_sum) : win_sum;
            acc_has = true;
        }
    }

    return !acc_has || point_is_identity(acc);
}

inline bool verify_rekey_slot_offset_dleq_96b_predecoded(
    const uint8_t*              chain_id_32b,
    uint64_t                    contract_self_raw,
    uint64_t                    table_id,
    uint64_t                    hand_id,
    uint8_t                     seat_index,
    uint8_t                     card_slot,
    const ristretto_point&      pk_0,
    const ristretto_point&      pk_s,
    const ristretto_point&      c1_pt,
    const uint8_t*              c1_32b,
    const ristretto_point&      w_pt,
    const uint8_t*              rekey_offset_32b,
    const std::vector<uint8_t>& proof_96b
) {
    if (chain_id_32b == nullptr || c1_32b == nullptr || rekey_offset_32b == nullptr || proof_96b.size() != 96U) {
        return false;
    }
    const ristretto_point delta_pk_pt = point_sub(pk_s, pk_0);
    if (point_is_identity(delta_pk_pt)) {
        return false;
    }
    const bytes32 delta_pk_32b = ristretto255_encode(delta_pk_pt);

    static constexpr char REKEY_CTX_TAG[14] = {
        'S', 'P', '8', 'D', 'E', '_', 'R', 'E', 'K', 'E', 'Y', '_', 'V', '2'
    };
    uint8_t ctx[72U] = {0U};
    std::memcpy(ctx + 0U,  REKEY_CTX_TAG, 14U);
    std::memcpy(ctx + 14U, chain_id_32b,  32U);
    for (size_t b = 0U; b < 8U; ++b) {
        ctx[46U + b] = static_cast<uint8_t>((contract_self_raw >> (8U * b)) & 0xFFULL);
        ctx[54U + b] = static_cast<uint8_t>((table_id          >> (8U * b)) & 0xFFULL);
        ctx[62U + b] = static_cast<uint8_t>((hand_id           >> (8U * b)) & 0xFFULL);
    }
    ctx[70U] = seat_index;
    ctx[71U] = card_slot;

    return verify_chaum_pedersen_dleq_96b_pts(
        basepoint(),
        G_RISTRETTO_BYTES.data(),
        delta_pk_pt,
        delta_pk_32b.data(),
        c1_pt,
        c1_32b,
        w_pt,
        rekey_offset_32b,
        proof_96b,
        ctx,
        sizeof(ctx)
    );
}

inline bool verify_rekey_slot_offset_dleq_96b(
    const uint8_t*              chain_id_32b,
    uint64_t                    contract_self_raw,
    uint64_t                    table_id,
    uint64_t                    hand_id,
    uint8_t                     seat_index,
    uint8_t                     card_slot,
    const uint8_t*              seat_shuffle_pk_32b,
    const uint8_t*              slot_pk_32b,
    const uint8_t*              c1_32b,
    const uint8_t*              rekey_offset_32b,
    const std::vector<uint8_t>& proof_96b
) {
    if (chain_id_32b == nullptr || seat_shuffle_pk_32b == nullptr || slot_pk_32b == nullptr ||
        c1_32b == nullptr || rekey_offset_32b == nullptr || proof_96b.size() != 96U) {
        return false;
    }
    ristretto_point pk_0{}, pk_s{};
    if (!ristretto255_decode_non_identity(seat_shuffle_pk_32b, pk_0) ||
        !ristretto255_decode_non_identity(slot_pk_32b, pk_s)) {
        return false;
    }
    const ristretto_point delta_pk_pt = point_sub(pk_s, pk_0);
    if (point_is_identity(delta_pk_pt)) {
        return false;
    }
    const bytes32 delta_pk_32b = ristretto255_encode(delta_pk_pt);

    static constexpr char REKEY_CTX_TAG[14] = {
        'S', 'P', '8', 'D', 'E', '_', 'R', 'E', 'K', 'E', 'Y', '_', 'V', '2'
    };
    uint8_t ctx[72U] = {0U};
    std::memcpy(ctx + 0U,  REKEY_CTX_TAG, 14U);
    std::memcpy(ctx + 14U, chain_id_32b,  32U);
    for (size_t b = 0U; b < 8U; ++b) {
        ctx[46U + b] = static_cast<uint8_t>((contract_self_raw >> (8U * b)) & 0xFFULL);
        ctx[54U + b] = static_cast<uint8_t>((table_id          >> (8U * b)) & 0xFFULL);
        ctx[62U + b] = static_cast<uint8_t>((hand_id           >> (8U * b)) & 0xFFULL);
    }
    ctx[70U] = seat_index;
    ctx[71U] = card_slot;

    return verify_chaum_pedersen_dleq_96b(
        G_RISTRETTO_BYTES.data(),
        delta_pk_32b.data(),
        c1_32b,
        rekey_offset_32b,
        proof_96b,
        ctx,
        sizeof(ctx)
    );
}

inline bool verify_rekey_slot_offset_dleq_96b(
    const eosio::checksum256&   chain_id,
    eosio::name                 contract_self,
    uint64_t                    table_id,
    uint64_t                    hand_id,
    uint8_t                     seat_index,
    uint8_t                     card_slot,
    const uint8_t*              seat_shuffle_pk_32b,
    const uint8_t*              slot_pk_32b,
    const uint8_t*              c1_32b,
    const uint8_t*              rekey_offset_32b,
    const std::vector<uint8_t>& proof_96b
) {
    const auto cid = chain_id.extract_as_byte_array();
    return verify_rekey_slot_offset_dleq_96b(
        cid.data(), contract_self.value, table_id, hand_id, seat_index, card_slot,
        seat_shuffle_pk_32b, slot_pk_32b, c1_32b, rekey_offset_32b, proof_96b
    );
}

// External FFI compatibility overload for `cpp/libsp8de_zk` C-ABI
inline bool verify_rekey_slot_offset_dleq_96b(
    uint64_t                    hand_id,
    uint8_t                     seat_index,
    uint8_t                     card_slot,
    const uint8_t*              seat_shuffle_pk_32b,
    const uint8_t*              slot_pk_32b,
    const uint8_t*              c1_32b,
    const uint8_t*              rekey_offset_32b,
    const std::vector<uint8_t>& proof_96b
) {
    if (seat_shuffle_pk_32b == nullptr || slot_pk_32b == nullptr ||
        c1_32b == nullptr || rekey_offset_32b == nullptr || proof_96b.size() != 96U) {
        return false;
    }
    ristretto_point pk_0{}, pk_s{};
    if (!ristretto255_decode_non_identity(seat_shuffle_pk_32b, pk_0) ||
        !ristretto255_decode_non_identity(slot_pk_32b, pk_s)) {
        return false;
    }
    const ristretto_point delta_pk_pt = point_sub(pk_s, pk_0);
    if (point_is_identity(delta_pk_pt)) {
        return false;
    }
    const bytes32 delta_pk_32b = ristretto255_encode(delta_pk_pt);

    static constexpr char REKEY_CTX_TAG[14] = {
        'S', 'P', '8', 'D', 'E', '_', 'R', 'E', 'K', 'E', 'Y', '_', 'V', '2'
    };
    uint8_t ctx[24U] = {0U};
    std::memcpy(ctx, REKEY_CTX_TAG, 14U);
    for (size_t b = 0U; b < 8U; ++b) {
        ctx[14U + b] = static_cast<uint8_t>((hand_id >> (8U * b)) & 0xFFULL);
    }
    ctx[22U] = seat_index;
    ctx[23U] = card_slot;

    return verify_chaum_pedersen_dleq_96b(
        G_RISTRETTO_BYTES.data(),
        delta_pk_32b.data(),
        c1_32b,
        rekey_offset_32b,
        proof_96b,
        ctx,
        sizeof(ctx)
    );
}

inline bool verify_decshare_dleq_96b(
    const uint8_t*              chain_id_32b,
    uint64_t                    contract_self_raw,
    uint64_t                    table_id,
    uint64_t                    hand_id,
    uint8_t                     seat_index,
    uint8_t                     card_slot,
    const uint8_t*              slot_pk_32b,
    const uint8_t*              c1_32b,
    const uint8_t*              share_point_32b,
    const std::vector<uint8_t>& proof_96b
) {
    if (chain_id_32b == nullptr || slot_pk_32b == nullptr || c1_32b == nullptr ||
        share_point_32b == nullptr || proof_96b.size() != 96U) {
        return false;
    }
    static constexpr char DEC_CTX_TAG[17] = {
        'S', 'P', '8', 'D', 'E', '_', 'D', 'E', 'C', 'S', 'H', 'A', 'R', 'E', '_', 'V', '2'
    };
    uint8_t ctx[75U] = {0U};
    std::memcpy(ctx + 0U,  DEC_CTX_TAG,  17U);
    std::memcpy(ctx + 17U, chain_id_32b, 32U);
    for (size_t b = 0U; b < 8U; ++b) {
        ctx[49U + b] = static_cast<uint8_t>((contract_self_raw >> (8U * b)) & 0xFFULL);
        ctx[57U + b] = static_cast<uint8_t>((table_id          >> (8U * b)) & 0xFFULL);
        ctx[65U + b] = static_cast<uint8_t>((hand_id           >> (8U * b)) & 0xFFULL);
    }
    ctx[73U] = seat_index;
    ctx[74U] = card_slot;

    return verify_chaum_pedersen_dleq_96b(
        G_RISTRETTO_BYTES.data(),
        slot_pk_32b,
        c1_32b,
        share_point_32b,
        proof_96b,
        ctx,
        sizeof(ctx)
    );
}

inline bool verify_decshare_dleq_96b(
    const eosio::checksum256&   chain_id,
    eosio::name                 contract_self,
    uint64_t                    table_id,
    uint64_t                    hand_id,
    uint8_t                     seat_index,
    uint8_t                     card_slot,
    const uint8_t*              slot_pk_32b,
    const uint8_t*              c1_32b,
    const uint8_t*              share_point_32b,
    const std::vector<uint8_t>& proof_96b
) {
    const auto cid = chain_id.extract_as_byte_array();
    return verify_decshare_dleq_96b(
        cid.data(), contract_self.value, table_id, hand_id, seat_index, card_slot,
        slot_pk_32b, c1_32b, share_point_32b, proof_96b
    );
}

// External FFI compatibility overload for `cpp/libsp8de_zk` C-ABI
inline bool verify_decshare_dleq_96b(
    uint64_t                    hand_id,
    uint8_t                     seat_index,
    uint8_t                     card_slot,
    const uint8_t*              slot_pk_32b,
    const uint8_t*              c1_32b,
    const uint8_t*              share_point_32b,
    const std::vector<uint8_t>& proof_96b
) {
    if (slot_pk_32b == nullptr || c1_32b == nullptr ||
        share_point_32b == nullptr || proof_96b.size() != 96U) {
        return false;
    }
    static constexpr char DEC_CTX_TAG[17] = {
        'S', 'P', '8', 'D', 'E', '_', 'D', 'E', 'C', 'S', 'H', 'A', 'R', 'E', '_', 'V', '2'
    };
    uint8_t ctx[27U] = {0U};
    std::memcpy(ctx, DEC_CTX_TAG, 17U);
    for (size_t b = 0U; b < 8U; ++b) {
        ctx[17U + b] = static_cast<uint8_t>((hand_id >> (8U * b)) & 0xFFULL);
    }
    ctx[25U] = seat_index;
    ctx[26U] = card_slot;

    return verify_chaum_pedersen_dleq_96b(
        G_RISTRETTO_BYTES.data(),
        slot_pk_32b,
        c1_32b,
        share_point_32b,
        proof_96b,
        ctx,
        sizeof(ctx)
    );
}

inline bool decrypt_card_from_shares_32b(
    uint8_t        deck_size,
    const uint8_t* c1_32b,
    const uint8_t* c2_32b,
    const uint8_t* shares_flat,
    size_t         num_shares,
    int32_t&       out_card_id
) {
    out_card_id = -1;
    if ((deck_size != 36U && deck_size != 52U) ||
        c1_32b == nullptr || c2_32b == nullptr ||
        shares_flat == nullptr || num_shares == 0U || num_shares > 16U) {
        return false;
    }
    ristretto_point c1_pt{}, c2_pt{};
    if (!ristretto255_decode_non_identity(c1_32b, c1_pt) ||
        !ristretto255_decode_non_identity(c2_32b, c2_pt)) {
        return false;
    }
    (void)c1_pt;
    ristretto_point sum_shares = identity_point();
    for (size_t i = 0U; i < num_shares; ++i) {
        ristretto_point sh_pt{};
        if (!ristretto255_decode_non_identity(shares_flat + i * 32U, sh_pt)) {
            return false;
        }
        sum_shares = point_add(sum_shares, sh_pt);
    }
    const bytes32 m_bytes = ristretto255_encode(point_sub(c2_pt, sum_shares));
    for (uint8_t idx = 0U; idx < deck_size; ++idx) {
        const uint8_t cid = (deck_size == 36U) ? static_cast<uint8_t>(idx + 16U) : idx;
        if (hash_card_to_ristretto255(cid) == m_bytes) {
            out_card_id = static_cast<int32_t>(cid);
            return true;
        }
    }
    return false;
}

inline eosio::checksum256 compute_slot_pubkeys_merkle_root_v2(
    const std::vector<uint8_t>&              seat_shuffle_pk_32b,
    const std::vector<std::vector<uint8_t>>& slot_pubkeys
) {
    eosio::check(
        seat_shuffle_pk_32b.size() == 32U && !slot_pubkeys.empty() && slot_pubkeys.size() <= 64U,
        "invalid seat_shuffle_pk_32b or slot_pubkeys count outside 1..64 for Merkle root"
    );
    static constexpr char LEAF_TAG[20] = {
        'S', 'P', '8', 'D', 'E', '_', 'S', 'L', 'O', 'T',
        'P', 'K', '_', 'L', 'E', 'A', 'F', '_', 'V', '2'
    };
    static constexpr char NODE_TAG[20] = {
        'S', 'P', '8', 'D', 'E', '_', 'S', 'L', 'O', 'T',
        'P', 'K', '_', 'N', 'O', 'D', 'E', '_', 'V', '2'
    };

    std::vector<eosio::checksum256> layer;
    layer.reserve(1U + slot_pubkeys.size());
    {
        uint8_t leaf0[53U] = {0U};
        std::memcpy(leaf0, LEAF_TAG, 20U);
        leaf0[20U] = 0xFFU;
        std::memcpy(leaf0 + 21U, seat_shuffle_pk_32b.data(), 32U);
        layer.push_back(eosio::sha256(reinterpret_cast<const char*>(leaf0), sizeof(leaf0)));
    }
    for (size_t s = 0U; s < slot_pubkeys.size(); ++s) {
        eosio::check(slot_pubkeys[s].size() == 32U, "slot_pubkey must be 32 bytes");
        uint8_t leaf_s[53U] = {0U};
        std::memcpy(leaf_s, LEAF_TAG, 20U);
        leaf_s[20U] = static_cast<uint8_t>(s);
        std::memcpy(leaf_s + 21U, slot_pubkeys[s].data(), 32U);
        layer.push_back(eosio::sha256(reinterpret_cast<const char*>(leaf_s), sizeof(leaf_s)));
    }
    while (layer.size() > 1U) {
        std::vector<eosio::checksum256> next;
        next.reserve((layer.size() + 1U) / 2U);
        for (size_t idx = 0U; idx < layer.size(); idx += 2U) {
            const auto left  = layer[idx].extract_as_byte_array();
            const auto right = (idx + 1U < layer.size()) ? layer[idx + 1U].extract_as_byte_array() : left;
            uint8_t node_buf[84U] = {0U};
            std::memcpy(node_buf, NODE_TAG, 20U);
            std::memcpy(node_buf + 20U, left.data(), 32U);
            std::memcpy(node_buf + 52U, right.data(), 32U);
            next.push_back(eosio::sha256(reinterpret_cast<const char*>(node_buf), sizeof(node_buf)));
        }
        layer = std::move(next);
    }
    return layer[0U];
}

// ============================================================================
// Full-Deck Shuffle NIZK Verifier (`SPZK_SHUF_V2` Grand-Product + ElGamal Linear-Map)
// Bit-for-bit parity with `crypto/paradice_zk/mental_poker.py:525-671`!
// Proves `cards_out[s] = ReEnc(cards_in[pi(s)], r_s)` under `pk_shuf_32b` for a true bijection `pi`.
// ============================================================================
static constexpr char SHUFFLE_PROOF_MAGIC_V2[12] = {
    'S', 'P', 'Z', 'K', '_', 'S', 'H', 'U', 'F', '_', 'V', '2'
};

inline bool verify_shuffle_nizk_v2(
    const std::vector<std::vector<uint8_t>>& cards_in,
    const std::vector<std::vector<uint8_t>>& cards_out,
    const uint8_t*                           pk_shuf_32b,
    const std::vector<uint8_t>&              zk_shuffle_proof,
    const uint8_t*                           context = nullptr,
    size_t                                   context_len = 0U
) {
    const size_t n = cards_in.size();
    if (n < 2U || n > 64U || cards_out.size() != n || pk_shuf_32b == nullptr ||
        context_len > 4096U || (context_len > 0U && context == nullptr)) {
        return false;
    }

    // Header: 12B magic + 2B n = 14B
    // Points: n(A) + n(B) + (n-2)(P_mid) + n(T_A) + n(T_B) + (n-1)(T_P) + 2(T_E1, T_E2) = (6n - 1) * 32
    // Scalars: n(z_u) + n(z_alpha) + n(z_w) + n(z_beta) + (n-1)(z_xi) + 1(z_rho) = 5n * 32
    const size_t expected_len = 14U + (11U * n - 1U) * 32U;
    if (zk_shuffle_proof.size() != expected_len) {
        return false;
    }
    if (std::memcmp(zk_shuffle_proof.data(), SHUFFLE_PROOF_MAGIC_V2, 12U) != 0) {
        return false;
    }
    const uint16_t n_hdr = static_cast<uint16_t>(zk_shuffle_proof[12U]) |
                           static_cast<uint16_t>(static_cast<uint16_t>(zk_shuffle_proof[13U]) << 8U);
    if (static_cast<size_t>(n_hdr) != n) {
        return false;
    }

    ristretto_point pk_shuf{};
    if (!ristretto255_decode_non_identity(pk_shuf_32b, pk_shuf)) {
        return false;
    }

    std::vector<std::pair<ristretto_point, ristretto_point>> in_pts(n);
    std::vector<std::pair<ristretto_point, ristretto_point>> out_pts(n);
    for (size_t i = 0U; i < n; ++i) {
        if (cards_in[i].size() != 64U || cards_out[i].size() != 64U) {
            return false;
        }
        if (!ristretto255_decode(cards_in[i].data(), in_pts[i].first) ||
            !ristretto255_decode_non_identity(cards_in[i].data() + 32U, in_pts[i].second)) {
            return false;
        }
        if (!ristretto255_decode(cards_out[i].data(), out_pts[i].first) ||
            !ristretto255_decode_non_identity(cards_out[i].data() + 32U, out_pts[i].second)) {
            return false;
        }
    }

    const uint8_t* raw = zk_shuffle_proof.data();
    size_t off = 14U;

    auto take_pts = [&](size_t cnt, std::vector<ristretto_point>& dst, const uint8_t*& start_ptr) -> bool {
        start_ptr = raw + off;
        dst.resize(cnt);
        for (size_t i = 0U; i < cnt; ++i) {
            if (!ristretto255_decode(raw + off, dst[i])) {
                return false;
            }
            off += 32U;
        }
        return true;
    };

    auto take_scalars = [&](size_t cnt, std::vector<bytes32>& dst) -> bool {
        dst.resize(cnt);
        for (size_t i = 0U; i < cnt; ++i) {
            if (!le32_strictly_less(raw + off, L_RISTRETTO_LE.data())) {
                return false;
            }
            std::memcpy(dst[i].data(), raw + off, 32U);
            off += 32U;
        }
        return true;
    };

    const uint8_t* a_raw     = nullptr;
    const uint8_t* b_raw     = nullptr;
    const uint8_t* mid_p_raw = nullptr;
    const uint8_t* t_a_raw   = nullptr;
    const uint8_t* t_b_raw   = nullptr;
    const uint8_t* t_p_raw   = nullptr;
    const uint8_t* te_raw    = nullptr;

    std::vector<ristretto_point> a_pts, b_pts, mid_p_pts, t_a_pts, t_b_pts, t_p_pts, te_pts;
    std::vector<bytes32> z_u, z_alpha, z_w, z_beta, z_xi, z_rho_vec;

    if (!take_pts(n, a_pts, a_raw) ||
        !take_pts(n, b_pts, b_raw) ||
        !take_pts(n - 2U, mid_p_pts, mid_p_raw) ||
        !take_pts(n, t_a_pts, t_a_raw) ||
        !take_pts(n, t_b_pts, t_b_raw) ||
        !take_pts(n - 1U, t_p_pts, t_p_raw) ||
        !take_pts(2U, te_pts, te_raw) ||
        !take_scalars(n, z_u) ||
        !take_scalars(n, z_alpha) ||
        !take_scalars(n, z_w) ||
        !take_scalars(n, z_beta) ||
        !take_scalars(n - 1U, z_xi) ||
        !take_scalars(1U, z_rho_vec)) {
        return false;
    }
    const bytes32 z_rho = z_rho_vec[0U];
    const ristretto_point t_e1 = te_pts[0U];
    const ristretto_point t_e2 = te_pts[1U];

    // Incremental Fiat-Shamir transcript buffer (`base_transcript` -> `fs1` -> `fs2` -> `fs3`)
    const size_t base_len = 12U + 2U + 32U + (n * 64U) + (n * 64U) + 4U + context_len;
    const size_t fs3_total = base_len + (6U * n - 1U) * 32U;
    std::vector<uint8_t> fs_buf;
    fs_buf.reserve(fs3_total);

    fs_buf.insert(
        fs_buf.end(),
        reinterpret_cast<const uint8_t*>(SHUFFLE_PROOF_MAGIC_V2),
        reinterpret_cast<const uint8_t*>(SHUFFLE_PROOF_MAGIC_V2) + 12U
    );
    fs_buf.push_back(static_cast<uint8_t>(n & 0xFFU));
    fs_buf.push_back(static_cast<uint8_t>((n >> 8U) & 0xFFU));
    fs_buf.insert(fs_buf.end(), pk_shuf_32b, pk_shuf_32b + 32U);
    for (size_t i = 0U; i < n; ++i) {
        fs_buf.insert(fs_buf.end(), cards_in[i].begin(), cards_in[i].end());
    }
    for (size_t i = 0U; i < n; ++i) {
        fs_buf.insert(fs_buf.end(), cards_out[i].begin(), cards_out[i].end());
    }
    const uint32_t ctx_len_u32 = static_cast<uint32_t>(context_len);
    fs_buf.push_back(static_cast<uint8_t>(ctx_len_u32 & 0xFFU));
    fs_buf.push_back(static_cast<uint8_t>((ctx_len_u32 >> 8U) & 0xFFU));
    fs_buf.push_back(static_cast<uint8_t>((ctx_len_u32 >> 16U) & 0xFFU));
    fs_buf.push_back(static_cast<uint8_t>((ctx_len_u32 >> 24U) & 0xFFU));
    if (context_len > 0U && context != nullptr) {
        fs_buf.insert(fs_buf.end(), context, context + context_len);
    }

    // FS1: y_chal -> w_in[0..n-1]
    fs_buf.insert(fs_buf.end(), a_raw, a_raw + n * 32U);
    const bytes32 y_chal = hash_to_scalar("SP8DE_SHUF_FS1_V2", 17U, fs_buf.data(), fs_buf.size(), true);

    std::vector<bytes32> w_in(n);
    uint8_t w_pre[34U] = {0U};
    std::memcpy(w_pre, y_chal.data(), 32U);
    for (size_t i = 0U; i < n; ++i) {
        w_pre[32U] = static_cast<uint8_t>(i & 0xFFU);
        w_pre[33U] = static_cast<uint8_t>((i >> 8U) & 0xFFU);
        w_in[i] = hash_to_scalar("SP8DE_SHUF_WEIGHT_V2", 20U, w_pre, 34U, true);
    }

    // FS2: t_chal, z_chal
    fs_buf.insert(fs_buf.end(), b_raw, b_raw + n * 32U);
    const bytes32 t_chal = hash_to_scalar("SP8DE_SHUF_FS2_T_V2", 19U, fs_buf.data(), fs_buf.size(), true);
    const bytes32 z_chal = hash_to_scalar("SP8DE_SHUF_FS2_Z_V2", 19U, fs_buf.data(), fs_buf.size(), true);

    // FS3: e_chal (note mid_p .. te are contiguous in `raw` right after `b_raw`)
    const size_t tail_pts_bytes = ((n - 2U) + n + n + (n - 1U) + 2U) * 32U;
    fs_buf.insert(fs_buf.end(), mid_p_raw, mid_p_raw + tail_pts_bytes);
    const bytes32 e_chal = hash_to_scalar("SP8DE_SHUF_FS3_E_V2", 19U, fs_buf.data(), fs_buf.size(), true);

    const ristretto_point G = basepoint();
    const ristretto_point H = pedersen_h_point();

    // 1. Verify Pedersen openings of A_s and B_s
    for (size_t s = 0U; s < n; ++s) {
        const ristretto_point lhs_a = pedersen_commit(z_u[s].data(), z_alpha[s].data(), G, H);
        const ristretto_point rhs_a = point_add(t_a_pts[s], point_scalarmult(a_pts[s], e_chal.data()));
        if (!point_equal(lhs_a, rhs_a)) {
            return false;
        }
        const ristretto_point lhs_b = pedersen_commit(z_w[s].data(), z_beta[s].data(), G, H);
        const ristretto_point rhs_b = point_add(t_b_pts[s], point_scalarmult(b_pts[s], e_chal.data()));
        if (!point_equal(lhs_b, rhs_b)) {
            return false;
        }
    }

    // 2. Verify Grand Product chain P_0 .. P_{n-1}
    bytes32 p_pub = u64_to_scalar_le(1ULL);
    for (size_t i = 0U; i < n; ++i) {
        const bytes32 idx_plus_1 = u64_to_scalar_le(static_cast<uint64_t>(i + 1U));
        const bytes32 t_mul_u    = sc_mul_mod_l(t_chal, idx_plus_1);
        const bytes32 term       = sc_sub_mod_l(sc_add_mod_l(t_mul_u, w_in[i]), z_chal);
        if (is_all_zero_32b(term.data())) {
            return false;
        }
        p_pub = sc_mul_mod_l(p_pub, term);
    }

    const ristretto_point p_0 = point_sub(
        point_add(point_scalarmult(a_pts[0U], t_chal.data()), b_pts[0U]),
        point_scalarmult(G, z_chal.data())
    );
    const ristretto_point p_end = point_scalarmult(G, p_pub.data());

    std::vector<ristretto_point> p_chain;
    p_chain.reserve(n);
    p_chain.push_back(p_0);
    for (size_t i = 0U; i + 2U < n; ++i) {
        p_chain.push_back(mid_p_pts[i]);
    }
    p_chain.push_back(p_end);

    const bytes32 e_mul_z = sc_mul_mod_l(e_chal, z_chal);
    for (size_t s = 1U; s < n; ++s) {
        const bytes32 z_d_s = sc_sub_mod_l(
            sc_add_mod_l(sc_mul_mod_l(t_chal, z_u[s]), z_w[s]),
            e_mul_z
        );
        const ristretto_point lhs_p = point_add(
            point_scalarmult(p_chain[s - 1U], z_d_s.data()),
            point_scalarmult(H, z_xi[s - 1U].data())
        );
        const ristretto_point rhs_p = point_add(
            t_p_pts[s - 1U],
            point_scalarmult(p_chain[s], e_chal.data())
        );
        if (!point_equal(lhs_p, rhs_p)) {
            return false;
        }
    }

    // 3. Verify ElGamal linear-combination re-encryption link on both C1 and C2
    ristretto_point s1_in = identity_point();
    ristretto_point s2_in = identity_point();
    for (size_t i = 0U; i < n; ++i) {
        s1_in = point_add(s1_in, point_scalarmult(in_pts[i].first, w_in[i].data()));
        s2_in = point_add(s2_in, point_scalarmult(in_pts[i].second, w_in[i].data()));
    }

    ristretto_point lhs_e1 = point_scalarmult(G, z_rho.data());
    ristretto_point lhs_e2 = point_scalarmult(pk_shuf, z_rho.data());
    for (size_t s = 0U; s < n; ++s) {
        lhs_e1 = point_add(lhs_e1, point_scalarmult(out_pts[s].first, z_w[s].data()));
        lhs_e2 = point_add(lhs_e2, point_scalarmult(out_pts[s].second, z_w[s].data()));
    }

    if (!point_equal(lhs_e1, point_add(t_e1, point_scalarmult(s1_in, e_chal.data())))) {
        return false;
    }
    if (!point_equal(lhs_e2, point_add(t_e2, point_scalarmult(s2_in, e_chal.data())))) {
        return false;
    }
    return true;
}

// ============================================================================
// Hardened Single-Card ElGamal Re-Masking Step Verifier (`SP8DSHF2` = 266B)
// Requires caller-committed `expected_pk_agg`, `expected_c1_in`, `expected_c2_in`,
// `expected_c1_out`, `expected_c2_out` (NEVER trusts self-asserted payload points!).
// Note: `chalshuffle` in `paradice.cpp` uses full-deck `verify_shuffle_nizk_v2`.
// ============================================================================
inline bool verify_shuffle_remask_step_dleq_266b(
    uint8_t                     deck_size,
    const std::vector<uint8_t>& step_payload,
    const uint8_t*              expected_pk_agg_32b,
    const uint8_t*              expected_c1_in_32b,
    const uint8_t*              expected_c2_in_32b,
    const uint8_t*              expected_c1_out_32b,
    const uint8_t*              expected_c2_out_32b
) {
    static constexpr char SHF_MAGIC[8] = {'S', 'P', '8', 'D', 'S', 'H', 'F', '2'};
    if (step_payload.size() != 266U ||
        expected_pk_agg_32b == nullptr ||
        expected_c1_in_32b == nullptr || expected_c2_in_32b == nullptr ||
        expected_c1_out_32b == nullptr || expected_c2_out_32b == nullptr) {
        return false;
    }
    if (std::memcmp(step_payload.data(), SHF_MAGIC, 8U) != 0) {
        return false;
    }
    const uint8_t in_slot  = step_payload[8U];
    const uint8_t out_slot = step_payload[9U];
    if (deck_size == 0U || in_slot >= deck_size || out_slot >= deck_size) {
        return false;
    }

    const uint8_t* pk_agg_b = step_payload.data() + 10U;
    const uint8_t* c1_in_b  = step_payload.data() + 42U;
    const uint8_t* c2_in_b  = step_payload.data() + 74U;
    const uint8_t* c1_out_b = step_payload.data() + 106U;
    const uint8_t* c2_out_b = step_payload.data() + 138U;

    // Bind every single ciphertext & key point to caller-verified on-chain state
    if (std::memcmp(pk_agg_b, expected_pk_agg_32b, 32U) != 0 ||
        std::memcmp(c1_in_b,  expected_c1_in_32b,  32U) != 0 ||
        std::memcmp(c2_in_b,  expected_c2_in_32b,  32U) != 0 ||
        std::memcmp(c1_out_b, expected_c1_out_32b, 32U) != 0 ||
        std::memcmp(c2_out_b, expected_c2_out_32b, 32U) != 0) {
        return false;
    }

    if (is_all_zero_32b(pk_agg_b)) {
        return false;
    }

    ristretto_point C1_in{}, C2_in{}, C1_out{}, C2_out{};
    if (!ristretto255_decode(c1_in_b, C1_in) || !ristretto255_decode_non_identity(c2_in_b, C2_in) ||
        !ristretto255_decode(c1_out_b, C1_out) || !ristretto255_decode_non_identity(c2_out_b, C2_out)) {
        return false;
    }

    // Re-masking must use a non-zero blinding scalar `r` (so Delta_C1 != Identity)
    const bytes32 delta_c1 = ristretto255_encode(point_sub(C1_out, C1_in));
    const bytes32 delta_c2 = ristretto255_encode(point_sub(C2_out, C2_in));
    if (is_all_zero_32b(delta_c1.data()) || is_all_zero_32b(delta_c2.data())) {
        return false;
    }

    static constexpr char SHF2_CTX_TAG[12] = {
        'S', 'P', '8', 'D', 'S', 'H', 'F', '2', '_', 'C', 'T', 'X'
    };
    uint8_t shf2_ctx[78U] = {0U};
    std::memcpy(shf2_ctx + 0U,  SHF2_CTX_TAG, 12U);
    shf2_ctx[12U] = in_slot;
    shf2_ctx[13U] = out_slot;
    std::memcpy(shf2_ctx + 14U, c1_in_b, 32U);
    std::memcpy(shf2_ctx + 46U, c2_in_b, 32U);

    std::vector<uint8_t> dleq_vec(step_payload.begin() + 170, step_payload.end());
    return verify_chaum_pedersen_dleq_96b(
        G_RISTRETTO_BYTES.data(),
        delta_c1.data(),
        pk_agg_b,
        delta_c2.data(),
        dleq_vec,
        shf2_ctx,
        sizeof(shf2_ctx)
    );
}

// ============================================================================
// Feldman `(t, n_comm)` Shamir VSS Share Verifier & Lagrange Reconstruction
// Checks `0 <= y_g < L_ristretto` and `y_g * G_ristretto == sum_{k=0}^{t-1} (x_g^k) * C_k`
// ============================================================================
inline bool verify_feldman_vss_share(
    uint64_t                               guardian_id,
    const std::vector<uint8_t>&            share_scalar_le,
    const std::vector<eosio::checksum256>& vss_commitments
) {
    if (guardian_id == 0ULL || vss_commitments.empty() || !is_canonical_scalar_32b(share_scalar_le)) {
        return false;
    }

    ristretto_point rhs = identity_point();
    ristretto_point term{};
    // Horner's rule in the Ristretto255 group:
    // sum_{k=0}^{t-1} x^k * C_k = C_0 + x * (C_1 + x * (C_2 + ...))
    const bytes32 x_scalar = u64_to_scalar_le(guardian_id);
    for (size_t rev = vss_commitments.size(); rev > 0U; --rev) {
        const auto ck_bytes = vss_commitments[rev - 1U].extract_as_byte_array();
        const bool ok = (rev == 1U)
            ? ristretto255_decode_non_identity(ck_bytes.data(), term)
            : ristretto255_decode(ck_bytes.data(), term);
        if (!ok) {
            return false;
        }
        if (rev < vss_commitments.size()) {
            rhs = point_scalarmult(rhs, x_scalar.data());
        }
        rhs = point_add(rhs, term);
    }

    const ristretto_point lhs = point_scalarmult(basepoint(), share_scalar_le.data());
    return point_equal(lhs, rhs);
}

// Reconstructs 32-byte `a_0` from `>= threshold_t` Feldman VSS shares (`68B`, `40B`, or `36B` wire layout),
// verifying every share against `vss_commitments` and confirming `a_0 * G == C_0`.
inline std::vector<uint8_t> reconstruct_shamir_vss_seed_32b(
    const std::vector<std::vector<uint8_t>>& threshold_shares,
    const std::vector<eosio::checksum256>&   vss_commitments,
    uint8_t                                  threshold_t
) {
    eosio::check(threshold_t >= 2U, "threshold_t must be >= 2");
    eosio::check(threshold_shares.size() >= threshold_t, "not enough shares for threshold reconstruction");
    eosio::check(vss_commitments.size() >= threshold_t, "missing Feldman VSS polynomial commitments");

    std::vector<uint64_t> xs;
    std::vector<bytes32>  ys;
    xs.reserve(threshold_t);
    ys.reserve(threshold_t);

    for (size_t i = 0U; i < threshold_shares.size() && xs.size() < threshold_t; ++i) {
        const auto& raw = threshold_shares[i];
        uint64_t x_g = 0ULL;
        const uint8_t* y_ptr = nullptr;
        if (raw.size() == 68U || raw.size() == 36U) {
            x_g = static_cast<uint64_t>(raw[0U]) |
                  (static_cast<uint64_t>(raw[1U]) << 8U) |
                  (static_cast<uint64_t>(raw[2U]) << 16U) |
                  (static_cast<uint64_t>(raw[3U]) << 24U);
            y_ptr = raw.data() + 4U;
        } else if (raw.size() == 40U) {
            x_g = load_le64_unaligned(raw.data());
            y_ptr = raw.data() + 8U;
        } else {
            eosio::check(false, "invalid Shamir share length (expected 68B, 40B, or 36B)");
        }
        eosio::check(x_g > 0ULL, "guardian share index x_g must be >= 1");
        for (uint64_t prev_x : xs) {
            eosio::check(prev_x != x_g, "duplicate guardian index in threshold_shares");
        }
        std::vector<uint8_t> y_vec(y_ptr, y_ptr + 32U);
        eosio::check(verify_feldman_vss_share(x_g, y_vec, vss_commitments), "Feldman VSS share verification failed");

        bytes32 y_arr{};
        std::memcpy(y_arr.data(), y_ptr, 32U);
        xs.push_back(x_g);
        ys.push_back(y_arr);
    }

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

    const bytes32 expected_c0 = vss_commitments[0U].extract_as_byte_array();
    eosio::check(
        scalarmult_base_bytes(secret_a0.data()) == expected_c0,
        "reconstructed Shamir secret does not match Feldman C_0 commitment"
    );
    return std::vector<uint8_t>(secret_a0.begin(), secret_a0.end());
}

// ============================================================================
// Pure-C++17 NIST P-256 Curve Validation + `<HBBI` Hardware Cert & Low-S R1
// ============================================================================
namespace p256_check {

struct u256_le {
    uint64_t w[4] = {0ULL, 0ULL, 0ULL, 0ULL};
};

static constexpr u256_le P256_P = {{
    0xFFFFFFFFFFFFFFFFULL, 0x00000000FFFFFFFFULL,
    0x0000000000000000ULL, 0xFFFFFFFF00000001ULL
}};

static constexpr u256_le P256_A = {{
    0xFFFFFFFFFFFFFFFCULL, 0x00000000FFFFFFFFULL,
    0x0000000000000000ULL, 0xFFFFFFFF00000001ULL
}};

static constexpr u256_le P256_B = {{
    0x3BCE3C3E27D2604BULL, 0x651D06B0CC53B0F6ULL,
    0xB3EBBD55769886BCULL, 0x5AC635D8AA3A93E7ULL
}};

inline int cmp256(const u256_le& a, const u256_le& b) noexcept {
    for (int i = 3; i >= 0; --i) {
        const size_t k = static_cast<size_t>(i);
        if (a.w[k] != b.w[k]) return (a.w[k] < b.w[k]) ? -1 : 1;
    }
    return 0;
}

inline u256_le from_be32(const uint8_t* be) noexcept {
    u256_le out{};
    for (size_t limb = 0U; limb < 4U; ++limb) {
        const uint8_t* p = be + (3U - limb) * 8U;
        uint64_t v = 0ULL;
        for (size_t j = 0U; j < 8U; ++j) {
            v = (v << 8U) | static_cast<uint64_t>(p[j]);
        }
        out.w[limb] = v;
    }
    return out;
}

inline uint64_t sub_raw(const u256_le& a, const u256_le& b, u256_le& out) noexcept {
    uint64_t bor = 0ULL;
    for (size_t i = 0U; i < 4U; ++i) {
        const uint64_t t1 = a.w[i] - b.w[i];
        const uint64_t b1 = (a.w[i] < b.w[i]) ? 1ULL : 0ULL;
        const uint64_t t2 = t1 - bor;
        const uint64_t b2 = (t1 < bor) ? 1ULL : 0ULL;
        out.w[i] = t2;
        bor = b1 | b2;
    }
    return bor;
}

inline u256_le add_mod_p(const u256_le& a, const u256_le& b) noexcept {
    u256_le s{};
    __uint128_t c = 0U;
    for (size_t i = 0U; i < 4U; ++i) {
        const __uint128_t acc = static_cast<__uint128_t>(a.w[i]) + static_cast<__uint128_t>(b.w[i]) + c;
        s.w[i] = static_cast<uint64_t>(acc);
        c = acc >> 64U;
    }
    if (c != 0U || cmp256(s, P256_P) >= 0) {
        u256_le r{};
        (void)sub_raw(s, P256_P, r);
        return r;
    }
    return s;
}

inline u256_le mul_mod_p(const u256_le& a, const u256_le& b) noexcept {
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
        if (top != 0ULL || cmp256(rem, P256_P) >= 0) {
            uint64_t left = top;
            do {
                u256_le t{};
                const uint64_t bor = sub_raw(rem, P256_P, t);
                rem = t;
                if (bor != 0ULL && left > 0ULL) --left;
            } while (left > 0ULL || cmp256(rem, P256_P) >= 0);
        }
    }
    return rem;
}

inline bool is_valid_raw64_point(const uint8_t raw64[64]) noexcept {
    if (is_all_zero_32b(raw64) || is_all_zero_32b(raw64 + 32U)) {
        return false;
    }
    const u256_le x = from_be32(raw64);
    const u256_le y = from_be32(raw64 + 32U);
    if (cmp256(x, P256_P) >= 0 || cmp256(y, P256_P) >= 0) {
        return false;
    }
    const u256_le lhs = mul_mod_p(y, y);
    const u256_le x3  = mul_mod_p(mul_mod_p(x, x), x);
    const u256_le ax  = mul_mod_p(P256_A, x);
    const u256_le rhs = add_mod_p(add_mod_p(x3, ax), P256_B);
    return cmp256(lhs, rhs) == 0;
}

} // namespace p256_check

inline void write_u64_le_dleq(uint8_t* dst, uint64_t v) noexcept {
    for (size_t i = 0U; i < 8U; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (8U * i)) & 0xFFULL);
    }
}

inline int cmp_be32(const uint8_t* a, const uint8_t* b) noexcept {
    for (size_t i = 0U; i < 32U; ++i) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

// Canonical 105B domain-separated `regdevice` Proof-of-Possession digest (`HW-03`):
// SHA256("SP8DE_DEV_POP_V1" (16B) || chain_id_32b || LE64(contract_self.value) || LE64(owner.value) ||
//        LE64(device_serial) || compressed_r1_pubkey_33b)
inline eosio::checksum256 compute_regdevice_pop_digest_v1(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               owner,
    uint64_t                  device_serial,
    const eosio::public_key&  device_pubkey
) {
    const std::vector<char> packed_pk = eosio::pack(device_pubkey);
    eosio::check(packed_pk.size() == 34U, "device_pubkey must be 33-byte compressed key");
    eosio::check(static_cast<uint8_t>(packed_pk[0U]) == 1U, "device_pubkey must be R1 (P-256)");
    static constexpr char TAG[16] = {
        'S','P','8','D','E','_','D','E','V','_','P','O','P','_','V','1'
    };
    uint8_t buf[16U + 32U + 8U + 8U + 8U + 33U] = {0U};
    static_assert(sizeof(buf) == 105U, "SP8DE_DEV_POP_V1 preimage must be 105 bytes");
    std::memcpy(buf + 0U, TAG, 16U);
    const auto cid_arr = chain_id.extract_as_byte_array();
    std::memcpy(buf + 16U, cid_arr.data(), 32U);
    write_u64_le_dleq(buf + 48U, contract_self.value);
    write_u64_le_dleq(buf + 56U, owner.value);
    write_u64_le_dleq(buf + 64U, device_serial);
    std::memcpy(buf + 72U, packed_pk.data() + 1U, 33U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), static_cast<uint32_t>(sizeof(buf)));
}

// Canonical 174B domain-separated `commitshufpk` signature digest (`ZK-01`):
// SHA256("SP8DE_COMMITSHUFPK_V2" (21B) || chain_id_32b || LE64(contract_self.value) ||
//        LE64(table_id) || LE64(hand_id) || uint8(seat_index) ||
//        seat_pk_shuf_32b (32B) || schnorr_pok_64b (64B))
inline eosio::checksum256 compute_commitshufpk_sig_digest_v2(
    const eosio::checksum256&   chain_id,
    eosio::name                 contract_self,
    uint64_t                    table_id,
    uint64_t                    hand_id,
    uint8_t                     seat_index,
    const std::vector<uint8_t>& seat_pk_shuf_32b,
    const std::vector<uint8_t>& schnorr_pok_64b
) {
    eosio::check(seat_pk_shuf_32b.size() == 32U, "seat_pk_shuf_32b must be 32 bytes");
    eosio::check(schnorr_pok_64b.size() == 64U, "schnorr_pok_64b must be 64 bytes");
    static constexpr char TAG[21] = {
        'S','P','8','D','E','_','C','O','M','M','I','T','S','H','U','F','P','K','_','V','2'
    };
    uint8_t buf[21U + 32U + 8U + 8U + 8U + 1U + 32U + 64U] = {0U};
    static_assert(sizeof(buf) == 174U, "SP8DE_COMMITSHUFPK_V2 preimage must be 174 bytes");
    std::memcpy(buf + 0U, TAG, 21U);
    const auto cid_arr = chain_id.extract_as_byte_array();
    std::memcpy(buf + 21U, cid_arr.data(), 32U);
    write_u64_le_dleq(buf + 53U, contract_self.value);
    write_u64_le_dleq(buf + 61U, table_id);
    write_u64_le_dleq(buf + 69U, hand_id);
    buf[77U] = seat_index;
    std::memcpy(buf + 78U, seat_pk_shuf_32b.data(), 32U);
    std::memcpy(buf + 110U, schnorr_pok_64b.data(), 64U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), static_cast<uint32_t>(sizeof(buf)));
}

// Canonical 138B domain-separated `<HBBI` hardware cert digest (`[SC-MED-03]`):
// SHA256("SP8DE_HBBI_CERT_V2" (18B) || chain_id_32b || LE64(contract_self.value) || LE64(owner.value) || hw_cert_72b)
inline eosio::checksum256 compute_hbbi_hw_cert_digest_v2(
    const eosio::checksum256&   chain_id,
    eosio::name                 contract_self,
    eosio::name                 owner,
    const std::vector<uint8_t>& hw_cert_72b
) {
    eosio::check(hw_cert_72b.size() == 72U, "hw_cert_72b must be exact 72-byte <HBBI certificate");
    static constexpr char TAG[] = "SP8DE_HBBI_CERT_V2"; // 18 ASCII bytes, no NUL
    uint8_t buf[18U + 32U + 8U + 8U + 72U] = {0U};
    static_assert(sizeof(buf) == 138U, "SP8DE_HBBI_CERT_V2 preimage must be 138 bytes");
    std::memcpy(buf + 0U, TAG, 18U);
    const auto cid_arr = chain_id.extract_as_byte_array();
    std::memcpy(buf + 18U, cid_arr.data(), 32U);
    write_u64_le_dleq(buf + 50U, contract_self.value);
    write_u64_le_dleq(buf + 58U, owner.value);
    std::memcpy(buf + 66U, hw_cert_72b.data(), 72U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), static_cast<uint32_t>(sizeof(buf)));
}

// Canonical 146B domain-separated ticket hardware signature digest (`[SC-MED-03]`):
// SHA256("SP8DE_TICKET_HW_V3" (18B) || chain_id_32b || LE64(contract_self.value) || LE64(generator.value) ||
//        LE64(chip_id) || LE64(seq_num) || frame_digest_32b || commit_hash_32b)
inline eosio::checksum256 compute_ticket_hw_sig_digest_v3(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               generator,
    uint64_t                  chip_id,
    uint64_t                  seq_num,
    const eosio::checksum256& frame_digest,
    const eosio::checksum256& commit_hash
) {
    static constexpr char TAG[] = "SP8DE_TICKET_HW_V3"; // 18 ASCII bytes, no NUL
    uint8_t buf[18U + 32U + 8U + 8U + 8U + 8U + 32U + 32U] = {0U};
    static_assert(sizeof(buf) == 146U, "SP8DE_TICKET_HW_V3 preimage must be 146 bytes");
    std::memcpy(buf + 0U, TAG, 18U);
    const auto cid_arr = chain_id.extract_as_byte_array();
    std::memcpy(buf + 18U, cid_arr.data(), 32U);
    write_u64_le_dleq(buf + 50U, contract_self.value);
    write_u64_le_dleq(buf + 58U, generator.value);
    write_u64_le_dleq(buf + 66U, chip_id);
    write_u64_le_dleq(buf + 74U, seq_num);
    const auto fd_arr = frame_digest.extract_as_byte_array();
    const auto ch_arr = commit_hash.extract_as_byte_array();
    std::memcpy(buf + 82U, fd_arr.data(), 32U);
    std::memcpy(buf + 114U, ch_arr.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), static_cast<uint32_t>(sizeof(buf)));
}

inline void validate_low_s_r1_envelope(
    const eosio::signature&  sig,
    const eosio::public_key& expected_pubkey
) {
    const std::vector<char> packed_sig = eosio::pack(sig);
    const std::vector<char> packed_pk  = eosio::pack(expected_pubkey);
    eosio::check(packed_sig.size() == 66U, "signature must be 65-byte compact ECDSA signature");
    eosio::check(packed_pk.size() == 34U, "expected_pubkey must be compressed 33-byte key");
    eosio::check(static_cast<uint8_t>(packed_sig[0U]) == 1U, "signature must use NIST P-256 (SIG_R1)");
    eosio::check(static_cast<uint8_t>(packed_pk[0U]) == 1U, "expected_pubkey must use NIST P-256 (PUB_R1)");
    const uint8_t hdr = static_cast<uint8_t>(packed_sig[1U]);
    eosio::check(hdr >= 31U && hdr <= 34U, "invalid compact R1 recovery header");
    const uint8_t* r_be = reinterpret_cast<const uint8_t*>(packed_sig.data() + 2U);
    const uint8_t* s_be = reinterpret_cast<const uint8_t*>(packed_sig.data() + 34U);
    eosio::check(!is_all_zero_32b(r_be) && cmp_be32(r_be, P256_ORDER_BE.data()) < 0, "P-256 r out of range");
    eosio::check(!is_all_zero_32b(s_be) && cmp_be32(s_be, P256_HALF_ORDER_BE.data()) <= 0, "malleable high-S P-256 signature rejected");
}

inline void verify_low_s_r1_signature(
    const eosio::checksum256& digest,
    const eosio::signature&   sig,
    const eosio::public_key&  expected_pubkey
) {
    const std::vector<char> packed_sig = eosio::pack(sig);
    const std::vector<char> packed_pk  = eosio::pack(expected_pubkey);
    eosio::check(packed_sig.size() == 66U, "signature must be 65-byte compact ECDSA signature");
    eosio::check(packed_pk.size() == 34U, "expected_pubkey must be compressed 33-byte key");
    eosio::check(static_cast<uint8_t>(packed_sig[0U]) == 1U, "signature must use NIST P-256 (SIG_R1)");
    eosio::check(static_cast<uint8_t>(packed_pk[0U]) == 1U, "expected_pubkey must use NIST P-256 (PUB_R1)");
    const uint8_t hdr = static_cast<uint8_t>(packed_sig[1U]);
    eosio::check(hdr >= 31U && hdr <= 34U, "invalid compact R1 recovery header");
    const uint8_t* r_be = reinterpret_cast<const uint8_t*>(packed_sig.data() + 2U);
    const uint8_t* s_be = reinterpret_cast<const uint8_t*>(packed_sig.data() + 34U);
    eosio::check(!is_all_zero_32b(r_be) && cmp_be32(r_be, P256_ORDER_BE.data()) < 0, "P-256 r out of range");
    eosio::check(!is_all_zero_32b(s_be) && cmp_be32(s_be, P256_HALF_ORDER_BE.data()) <= 0, "malleable high-S P-256 signature rejected");
    eosio::assert_recover_key(digest, sig, expected_pubkey);
}

// Validates `<HBBI` 72B SP8DE hardware certificate (`struct.pack("<HBBI", 0, maj, min, serial) + pubkey_64b`)
// Explicitly rejects legacy `<HHI` `hwrev_maj == 0` (`SEC-07`), non-R1 keys, off-curve points, Y-parity mismatch,
// and verifies domain-separated `SP8DE_HBBI_CERT_V2` signature (`[SC-MED-03]`).
inline void verify_hbbi_hw_cert_72b(
    const eosio::checksum256&   chain_id,
    eosio::name                 contract_self,
    eosio::name                 owner,
    const std::vector<uint8_t>& hw_cert_72b,
    uint32_t                    expected_serial,
    const eosio::public_key&    device_pubkey,
    const eosio::signature&     ca_sig,
    const eosio::public_key&    ca_pubkey
) {
    eosio::check(hw_cert_72b.size() == 72U, "hw_cert_72b must be exact 72-byte <HBBI certificate");
    const uint16_t reserved_zero = static_cast<uint16_t>(hw_cert_72b[0U]) |
                                   static_cast<uint16_t>(static_cast<uint16_t>(hw_cert_72b[1U]) << 8U);
    const uint8_t hwrev_maj = hw_cert_72b[2U];
    eosio::check(reserved_zero == 0U && hwrev_maj > 0U, "invalid <HBBI header or legacy <HHI hwrev_maj == 0");

    const uint32_t cert_serial =
        static_cast<uint32_t>(hw_cert_72b[4U]) |
        (static_cast<uint32_t>(hw_cert_72b[5U]) << 8U) |
        (static_cast<uint32_t>(hw_cert_72b[6U]) << 16U) |
        (static_cast<uint32_t>(hw_cert_72b[7U]) << 24U);
    eosio::check(cert_serial > 0U && cert_serial == expected_serial, "hw_cert_72b serial mismatch");

    // Verify `device_pubkey` is PUB_R1, raw 64B point lies on NIST P-256, and compressed Y-parity + X match `hw_cert_72b`
    const std::vector<char> packed_dev_pk = eosio::pack(device_pubkey);
    eosio::check(packed_dev_pk.size() == 34U, "device_pubkey must be 33-byte compressed key");
    eosio::check(static_cast<uint8_t>(packed_dev_pk[0U]) == 1U, "device_pubkey must use NIST P-256 (PUB_R1)");
    eosio::check(
        p256_check::is_valid_raw64_point(hw_cert_72b.data() + 8U),
        "hw_cert_72b raw 64B point is not on NIST P-256 curve"
    );
    const uint8_t expected_prefix = ((hw_cert_72b[71U] & 1U) != 0U) ? 0x03U : 0x02U;
    eosio::check(
        static_cast<uint8_t>(packed_dev_pk[1U]) == expected_prefix,
        "device_pubkey compressed Y-parity does not match hw_cert_72b"
    );
    eosio::check(
        std::memcmp(packed_dev_pk.data() + 2U, hw_cert_72b.data() + 8U, 32U) == 0,
        "hw_cert_72b X-coordinate does not match device_pubkey"
    );

    const eosio::checksum256 cert_digest = compute_hbbi_hw_cert_digest_v2(
        chain_id, contract_self, owner, hw_cert_72b
    );
    verify_low_s_r1_signature(cert_digest, ca_sig, ca_pubkey);
}

} // namespace paradice::ristretto
