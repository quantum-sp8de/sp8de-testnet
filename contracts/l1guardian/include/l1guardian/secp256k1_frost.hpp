// SPDX-License-Identifier: Apache-2.0
// SP8DE Pure-C++17 Exact 256-Bit Modular Arithmetic, Jacobian Curve Operations,
// BIP-340 Schnorr, Schnorr Adaptor Point Verification & FROST Partial-Share Math on secp256k1.
// Zero floating-point operations; zero external dependencies; WASM32 & host-test safe.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <eosio/crypto.hpp>

namespace sp8de_l1guardian::secp256k1 {

struct u256 {
    uint64_t d[4] = {0ULL, 0ULL, 0ULL, 0ULL}; // little-endian limbs: d[0]=bits[0..63], d[3]=bits[192..255]
};

static constexpr u256 U256_ZERO = {{0ULL, 0ULL, 0ULL, 0ULL}};
static constexpr u256 U256_ONE  = {{1ULL, 0ULL, 0ULL, 0ULL}};

// Field prime p = 2^256 - 2^32 - 977
static constexpr uint64_t SECP256K1_K = 0x1000003D1ULL;
static constexpr u256 SECP256K1_P = {{
    0xFFFFFFFEFFFFFC2FULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL
}};

// Group order n
static constexpr u256 SECP256K1_N = {{
    0xBFD25E8CD0364141ULL,
    0xBAAEDCE6AF48A03BULL,
    0xFFFFFFFFFFFFFFFEULL,
    0xFFFFFFFFFFFFFFFFULL
}};

// Generator point G = (GX, GY)
static constexpr u256 SECP256K1_GX = {{
    0x59F2815B16F81798ULL,
    0x029BFCDB2DCE28D9ULL,
    0x55A06295CE870B07ULL,
    0x79BE667EF9DCBBACULL
}};
static constexpr u256 SECP256K1_GY = {{
    0x9C47D08FFB10D4B8ULL,
    0xFD17B448A6855419ULL,
    0x5DA4FBFC0E1108A8ULL,
    0x483ADA7726A3C465ULL
}};

// (p + 1) / 4 for square root mod p (since p == 3 mod 4)
static constexpr u256 SECP256K1_SQRT_EXP = {{
    0xFFFFFFFFBFFFFF0CULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL,
    0x3FFFFFFFFFFFFFFFULL
}};

// p - 2 for Fermat modular inverse mod p
static constexpr u256 SECP256K1_INV_EXP = {{
    0xFFFFFFFEFFFFFC2DULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL
}};

inline bool u256_is_zero(const u256& a) noexcept {
    return (a.d[0] | a.d[1] | a.d[2] | a.d[3]) == 0ULL;
}

inline int u256_cmp(const u256& a, const u256& b) noexcept {
    for (int i = 3; i >= 0; --i) {
        const size_t idx = static_cast<size_t>(i);
        if (a.d[idx] < b.d[idx]) return -1;
        if (a.d[idx] > b.d[idx]) return 1;
    }
    return 0;
}

inline bool u256_get_bit(const u256& a, uint32_t bit) noexcept {
    return ((a.d[bit >> 6U] >> (bit & 63U)) & 1ULL) != 0ULL;
}

inline u256 u256_from_be(const uint8_t* b) noexcept {
    u256 out{};
    for (size_t limb = 0U; limb < 4U; ++limb) {
        const size_t off = (3U - limb) * 8U;
        uint64_t v = 0ULL;
        for (size_t j = 0U; j < 8U; ++j) {
            v = (v << 8U) | static_cast<uint64_t>(b[off + j]);
        }
        out.d[limb] = v;
    }
    return out;
}

inline void u256_to_be(const u256& a, uint8_t* out32) noexcept {
    for (size_t limb = 0U; limb < 4U; ++limb) {
        const size_t off = (3U - limb) * 8U;
        const uint64_t v = a.d[limb];
        for (size_t j = 0U; j < 8U; ++j) {
            out32[off + j] = static_cast<uint8_t>((v >> (56U - 8U * j)) & 0xFFULL);
        }
    }
}

inline uint64_t u256_add_raw(const u256& a, const u256& b, u256& out) noexcept {
    __uint128_t carry = 0U;
    for (size_t i = 0U; i < 4U; ++i) {
        const __uint128_t sum = static_cast<__uint128_t>(a.d[i]) +
                                static_cast<__uint128_t>(b.d[i]) + carry;
        out.d[i] = static_cast<uint64_t>(sum);
        carry    = sum >> 64U;
    }
    return static_cast<uint64_t>(carry);
}

inline uint64_t u256_sub_raw(const u256& a, const u256& b, u256& out) noexcept {
    uint64_t borrow = 0ULL;
    for (size_t i = 0U; i < 4U; ++i) {
        const uint64_t ai = a.d[i];
        const uint64_t bi = b.d[i];
        const uint64_t t1 = ai - bi;
        const uint64_t b1 = (ai < bi) ? 1ULL : 0ULL;
        const uint64_t t2 = t1 - borrow;
        const uint64_t b2 = (t1 < borrow) ? 1ULL : 0ULL;
        out.d[i] = t2;
        borrow   = b1 | b2;
    }
    return borrow;
}

inline u256 fe_add(const u256& a, const u256& b) noexcept {
    u256 r{};
    const uint64_t c = u256_add_raw(a, b, r);
    if (c != 0ULL || u256_cmp(r, SECP256K1_P) >= 0) {
        (void)u256_sub_raw(r, SECP256K1_P, r);
    }
    return r;
}

inline u256 fe_sub(const u256& a, const u256& b) noexcept {
    u256 r{};
    const uint64_t borrow = u256_sub_raw(a, b, r);
    if (borrow != 0ULL) {
        (void)u256_add_raw(r, SECP256K1_P, r);
    }
    return r;
}

inline u256 fe_neg(const u256& a) noexcept {
    if (u256_is_zero(a)) {
        return U256_ZERO;
    }
    u256 r{};
    (void)u256_sub_raw(SECP256K1_P, a, r);
    return r;
}

inline u256 fe_mul(const u256& a, const u256& b) noexcept {
    uint64_t t[8] = {0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
    for (size_t i = 0U; i < 4U; ++i) {
        __uint128_t carry = 0U;
        for (size_t j = 0U; j < 4U; ++j) {
            const __uint128_t prod =
                static_cast<__uint128_t>(a.d[i]) * static_cast<__uint128_t>(b.d[j]) +
                static_cast<__uint128_t>(t[i + j]) + carry;
            t[i + j] = static_cast<uint64_t>(prod);
            carry    = prod >> 64U;
        }
        t[i + 4U] = static_cast<uint64_t>(carry);
    }

    u256 r{};
    __uint128_t carry = 0U;
    for (size_t i = 0U; i < 4U; ++i) {
        const __uint128_t acc =
            static_cast<__uint128_t>(t[i]) +
            static_cast<__uint128_t>(t[i + 4U]) * static_cast<__uint128_t>(SECP256K1_K) +
            carry;
        r.d[i] = static_cast<uint64_t>(acc);
        carry  = acc >> 64U;
    }

    const __uint128_t extra = carry * static_cast<__uint128_t>(SECP256K1_K);
    __uint128_t c2 = static_cast<__uint128_t>(r.d[0]) +
                     static_cast<__uint128_t>(static_cast<uint64_t>(extra));
    r.d[0] = static_cast<uint64_t>(c2);
    c2 = c2 >> 64U;
    c2 += static_cast<__uint128_t>(r.d[1]) +
          static_cast<__uint128_t>(static_cast<uint64_t>(extra >> 64U));
    r.d[1] = static_cast<uint64_t>(c2);
    c2 = c2 >> 64U;
    c2 += static_cast<__uint128_t>(r.d[2]);
    r.d[2] = static_cast<uint64_t>(c2);
    c2 = c2 >> 64U;
    c2 += static_cast<__uint128_t>(r.d[3]);
    r.d[3] = static_cast<uint64_t>(c2);
    c2 = c2 >> 64U;

    if (c2 != 0U) {
        const u256 k_val = {{SECP256K1_K, 0ULL, 0ULL, 0ULL}};
        (void)u256_add_raw(r, k_val, r);
    }
    while (u256_cmp(r, SECP256K1_P) >= 0) {
        (void)u256_sub_raw(r, SECP256K1_P, r);
    }
    return r;
}

inline u256 fe_sq(const u256& a) noexcept {
    return fe_mul(a, a);
}

inline u256 fe_pow(const u256& base, const u256& exp) noexcept {
    u256 acc = U256_ONE;
    u256 cur = base;
    for (uint32_t bit = 0U; bit < 256U; ++bit) {
        if (u256_get_bit(exp, bit)) {
            acc = fe_mul(acc, cur);
        }
        cur = fe_sq(cur);
    }
    return acc;
}

inline u256 fe_inv(const u256& a) noexcept {
    return fe_pow(a, SECP256K1_INV_EXP);
}

inline bool fe_lift_x(const u256& px, bool want_odd_y, u256& py_out) noexcept {
    if (u256_is_zero(px) || u256_cmp(px, SECP256K1_P) >= 0) {
        return false;
    }
    const u256 seven = {{7ULL, 0ULL, 0ULL, 0ULL}};
    const u256 x3    = fe_mul(fe_sq(px), px);
    const u256 y_sq  = fe_add(x3, seven);
    u256 py          = fe_pow(y_sq, SECP256K1_SQRT_EXP);
    if (u256_cmp(fe_sq(py), y_sq) != 0) {
        return false;
    }
    const bool is_odd = (py.d[0] & 1ULL) != 0ULL;
    if (is_odd != want_odd_y) {
        py = fe_neg(py);
    }
    py_out = py;
    return true;
}

inline bool fe_lift_x_even_y(const u256& px, u256& py_out) noexcept {
    return fe_lift_x(px, false, py_out);
}

// ============================================================================
// Scalar Arithmetic modulo Group Order `SECP256K1_N`
// ============================================================================

inline bool sc_is_valid_nonzero(const u256& s) noexcept {
    return !u256_is_zero(s) && u256_cmp(s, SECP256K1_N) < 0;
}

inline u256 sc_reduce(u256 s) noexcept {
    while (u256_cmp(s, SECP256K1_N) >= 0) {
        (void)u256_sub_raw(s, SECP256K1_N, s);
    }
    return s;
}

inline u256 sc_neg(const u256& a) noexcept {
    if (u256_is_zero(a)) {
        return U256_ZERO;
    }
    u256 r{};
    (void)u256_sub_raw(SECP256K1_N, a, r);
    return r;
}

inline u256 sc_mul(const u256& a, const u256& b) noexcept {
    uint64_t prod[8] = {0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
    for (size_t i = 0U; i < 4U; ++i) {
        __uint128_t carry = 0U;
        for (size_t j = 0U; j < 4U; ++j) {
            const __uint128_t p =
                static_cast<__uint128_t>(a.d[i]) * static_cast<__uint128_t>(b.d[j]) +
                static_cast<__uint128_t>(prod[i + j]) + carry;
            prod[i + j] = static_cast<uint64_t>(p);
            carry       = p >> 64U;
        }
        prod[i + 4U] = static_cast<uint64_t>(carry);
    }

    u256 rem = U256_ZERO;
    for (int bit = 511; bit >= 0; --bit) {
        const uint64_t top_carry = rem.d[3] >> 63U;
        rem.d[3] = (rem.d[3] << 1U) | (rem.d[2] >> 63U);
        rem.d[2] = (rem.d[2] << 1U) | (rem.d[1] >> 63U);
        rem.d[1] = (rem.d[1] << 1U) | (rem.d[0] >> 63U);
        rem.d[0] = (rem.d[0] << 1U) | ((prod[static_cast<size_t>(bit >> 6)] >> (bit & 63)) & 1ULL);
        if (top_carry != 0ULL || u256_cmp(rem, SECP256K1_N) >= 0) {
            uint64_t c_left = top_carry;
            do {
                u256 t{};
                const uint64_t bor = u256_sub_raw(rem, SECP256K1_N, t);
                rem = t;
                if (bor != 0ULL && c_left > 0ULL) {
                    --c_left;
                }
            } while (c_left > 0ULL || u256_cmp(rem, SECP256K1_N) >= 0);
        }
    }
    return rem;
}

// ============================================================================
// Jacobian Point Operations on secp256k1 (`y^2 = x^3 + 7`)
// ============================================================================

struct jac_point {
    u256 X   = U256_ZERO;
    u256 Y   = U256_ONE;
    u256 Z   = U256_ZERO;
    bool inf = true;
};

inline jac_point jac_inf() noexcept {
    return jac_point{U256_ZERO, U256_ONE, U256_ZERO, true};
}

inline jac_point jac_from_affine(const u256& x, const u256& y) noexcept {
    return jac_point{x, y, U256_ONE, false};
}

inline jac_point jac_double(const jac_point& P) noexcept {
    if (P.inf || u256_is_zero(P.Y)) {
        return jac_inf();
    }
    const u256 A  = fe_sq(P.X);
    const u256 B  = fe_sq(P.Y);
    const u256 C  = fe_sq(B);
    const u256 XB = fe_mul(P.X, B);
    const u256 D2 = fe_add(XB, XB);
    const u256 D  = fe_add(D2, D2);
    const u256 E  = fe_add(fe_add(A, A), A);
    const u256 F  = fe_sq(E);

    const u256 X3 = fe_sub(F, fe_add(D, D));
    const u256 C2 = fe_add(C, C);
    const u256 C4 = fe_add(C2, C2);
    const u256 C8 = fe_add(C4, C4);
    const u256 Y3 = fe_sub(fe_mul(E, fe_sub(D, X3)), C8);
    const u256 YZ = fe_mul(P.Y, P.Z);
    const u256 Z3 = fe_add(YZ, YZ);
    return jac_point{X3, Y3, Z3, false};
}

inline jac_point jac_add(const jac_point& P, const jac_point& Q) noexcept {
    if (P.inf) return Q;
    if (Q.inf) return P;

    const u256 Z1Z1 = fe_sq(P.Z);
    const u256 Z2Z2 = fe_sq(Q.Z);
    const u256 U1   = fe_mul(P.X, Z2Z2);
    const u256 U2   = fe_mul(Q.X, Z1Z1);
    const u256 S1   = fe_mul(P.Y, fe_mul(Q.Z, Z2Z2));
    const u256 S2   = fe_mul(Q.Y, fe_mul(P.Z, Z1Z1));

    if (u256_cmp(U1, U2) == 0) {
        if (u256_cmp(S1, S2) == 0) {
            return jac_double(P);
        }
        return jac_inf();
    }

    const u256 H   = fe_sub(U2, U1);
    const u256 R   = fe_sub(S2, S1);
    const u256 HH  = fe_sq(H);
    const u256 HHH = fe_mul(H, HH);
    const u256 V   = fe_mul(U1, HH);

    const u256 X3  = fe_sub(fe_sub(fe_sq(R), HHH), fe_add(V, V));
    const u256 Y3  = fe_sub(fe_mul(R, fe_sub(V, X3)), fe_mul(S1, HHH));
    const u256 Z3  = fe_mul(fe_mul(P.Z, Q.Z), H);
    return jac_point{X3, Y3, Z3, false};
}

inline jac_point jac_mul(const u256& k, const jac_point& P) noexcept {
    if (P.inf || u256_is_zero(k)) {
        return jac_inf();
    }
    jac_point acc = jac_inf();
    for (int bit = 255; bit >= 0; --bit) {
        if (!acc.inf) {
            acc = jac_double(acc);
        }
        if (u256_get_bit(k, static_cast<uint32_t>(bit))) {
            acc = jac_add(acc, P);
        }
    }
    return acc;
}

inline jac_point jac_shamir_mul(
    const u256&      k1,
    const jac_point& P1,
    const u256&      k2,
    const jac_point& P2
) noexcept {
    const jac_point P12 = jac_add(P1, P2);
    jac_point acc = jac_inf();
    for (int bit = 255; bit >= 0; --bit) {
        if (!acc.inf) {
            acc = jac_double(acc);
        }
        const uint32_t b_idx = static_cast<uint32_t>(bit);
        const bool b1 = u256_get_bit(k1, b_idx);
        const bool b2 = u256_get_bit(k2, b_idx);
        if (b1 && b2) {
            acc = jac_add(acc, P12);
        } else if (b1) {
            acc = jac_add(acc, P1);
        } else if (b2) {
            acc = jac_add(acc, P2);
        }
    }
    return acc;
}

inline bool jac_to_affine(const jac_point& P, u256& ax, u256& ay) noexcept {
    if (P.inf || u256_is_zero(P.Z)) {
        return false;
    }
    const u256 z_inv  = fe_inv(P.Z);
    const u256 z_inv2 = fe_sq(z_inv);
    const u256 z_inv3 = fe_mul(z_inv2, z_inv);
    ax = fe_mul(P.X, z_inv2);
    ay = fe_mul(P.Y, z_inv3);
    return true;
}

inline bool decompress_sec1_point_33b(
    const std::vector<uint8_t>& comp33,
    u256&                       px_out,
    u256&                       py_out
) noexcept {
    if (comp33.size() != 33U) {
        return false;
    }
    const uint8_t prefix = comp33[0U];
    if (prefix != 0x02U && prefix != 0x03U) {
        return false;
    }
    const u256 px = u256_from_be(comp33.data() + 1U);
    u256 py{};
    if (!fe_lift_x(px, prefix == 0x03U, py)) {
        return false;
    }
    px_out = px;
    py_out = py;
    return true;
}

inline bool is_valid_compressed_pubkey_33b(const std::vector<uint8_t>& comp33) noexcept {
    u256 px{}, py{};
    return decompress_sec1_point_33b(comp33, px, py);
}

// Verifies `scalar_32b * G == point_33b` on secp256k1 for Schnorr Adaptor Atomic Swaps (`T = t * G`).
inline bool verify_scalar_mul_generator_compressed33(
    const eosio::checksum256&   scalar_32b,
    const std::vector<uint8_t>& point_33b
) noexcept {
    u256 tx{}, ty{};
    if (!decompress_sec1_point_33b(point_33b, tx, ty)) {
        return false;
    }
    const auto sc_arr = scalar_32b.extract_as_byte_array();
    const u256 t = u256_from_be(sc_arr.data());
    if (!sc_is_valid_nonzero(t)) {
        return false;
    }
    const jac_point G_pt = jac_from_affine(SECP256K1_GX, SECP256K1_GY);
    const jac_point Q_jac = jac_mul(t, G_pt);
    u256 qx{}, qy{};
    if (!jac_to_affine(Q_jac, qx, qy)) {
        return false;
    }
    return u256_cmp(qx, tx) == 0 && u256_cmp(qy, ty) == 0;
}

inline eosio::checksum256 bip340_challenge_hash(
    const eosio::checksum256& sig_r_32b,
    const eosio::checksum256& pk_xonly_32b,
    const eosio::checksum256& msg_32b
) {
    static constexpr char TAG[] = "BIP0340/challenge"; // 17 bytes
    const auto tag_h = eosio::sha256(TAG, 17U).extract_as_byte_array();
    const auto r_arr = sig_r_32b.extract_as_byte_array();
    const auto p_arr = pk_xonly_32b.extract_as_byte_array();
    const auto m_arr = msg_32b.extract_as_byte_array();

    uint8_t buf[32U + 32U + 32U + 32U + 32U] = {0U};
    std::memcpy(buf + 0U,   tag_h.data(), 32U);
    std::memcpy(buf + 32U,  tag_h.data(), 32U);
    std::memcpy(buf + 64U,  r_arr.data(), 32U);
    std::memcpy(buf + 96U,  p_arr.data(), 32U);
    std::memcpy(buf + 128U, m_arr.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline bool is_valid_xonly_pubkey(const eosio::checksum256& xonly_32b) noexcept {
    const auto arr = xonly_32b.extract_as_byte_array();
    const u256 px  = u256_from_be(arr.data());
    u256 py{};
    return fe_lift_x_even_y(px, py);
}

inline eosio::checksum256 tagged_hash(
    const char*    tag,
    size_t         tag_len,
    const uint8_t* payload,
    size_t         payload_len
) {
    const auto tag_h = eosio::sha256(tag, static_cast<uint32_t>(tag_len)).extract_as_byte_array();
    std::vector<uint8_t> buf(64U + payload_len, 0U);
    std::memcpy(buf.data() + 0U,  tag_h.data(), 32U);
    std::memcpy(buf.data() + 32U, tag_h.data(), 32U);
    if (payload_len > 0U && payload != nullptr) {
        std::memcpy(buf.data() + 64U, payload, payload_len);
    }
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

inline std::vector<uint8_t> encode_bitcoin_scriptint_minimal(uint32_t val) {
    std::vector<uint8_t> out;
    if (val == 0U) {
        return out;
    }
    if (val <= 16U) {
        out.push_back(static_cast<uint8_t>(0x50U + val)); // OP_1 .. OP_16
        return out;
    }
    std::vector<uint8_t> mag;
    uint32_t v = val;
    while (v > 0U) {
        mag.push_back(static_cast<uint8_t>(v & 0xFFU));
        v >>= 8U;
    }
    if ((mag.back() & 0x80U) != 0U) {
        mag.push_back(0x00U);
    }
    out.reserve(1U + mag.size());
    out.push_back(static_cast<uint8_t>(mag.size()));
    out.insert(out.end(), mag.begin(), mag.end());
    return out;
}

inline std::vector<uint8_t> cbytes_from_affine(const u256& px, const u256& py) {
    std::vector<uint8_t> out(33U, 0U);
    out[0U] = ((py.d[0] & 1ULL) != 0ULL) ? 0x03U : 0x02U;
    u256_to_be(px, out.data() + 1U);
    return out;
}

inline bool xonly_to_even_compressed33(
    const eosio::checksum256& xonly_32b,
    std::vector<uint8_t>&     out_comp33
) {
    const auto arr = xonly_32b.extract_as_byte_array();
    const u256 px  = u256_from_be(arr.data());
    u256 py{};
    if (!fe_lift_x_even_y(px, py)) {
        return false;
    }
    out_comp33.assign(33U, 0U);
    out_comp33[0U] = 0x02U;
    std::memcpy(out_comp33.data() + 1U, arr.data(), 32U);
    return true;
}

// Exact 2-of-2 BIP-327 MuSig2 KeyAgg(enclave_pubkey_33b, frost_group_pubkey_33b) matching btc_taproot_frost.py:
//   L  = tagged_hash("KeyAgg list", pk1_33b || pk2_33b)
//   pk2_unique = pk2_33b if pk1_33b != pk2_33b else None
//   a_i = 1 if pk_i == pk2_unique else tagged_hash("KeyAgg coefficient", L || pk_i) mod n
//   Q_int = a_1 * P_1 + a_2 * P_2
inline bool musig2_keyagg_2of2(
    const std::vector<uint8_t>& enclave_pubkey_33b,
    const std::vector<uint8_t>& frost_group_pubkey_33b,
    u256&                       out_qx,
    u256&                       out_qy,
    eosio::checksum256&         out_internal_xonly_32b
) {
    u256 p1x{}, p1y{}, p2x{}, p2y{};
    if (!decompress_sec1_point_33b(enclave_pubkey_33b, p1x, p1y) ||
        !decompress_sec1_point_33b(frost_group_pubkey_33b, p2x, p2y)) {
        return false;
    }

    uint8_t list_pre[66U] = {0U};
    std::memcpy(list_pre + 0U,  enclave_pubkey_33b.data(),     33U);
    std::memcpy(list_pre + 33U, frost_group_pubkey_33b.data(), 33U);
    const auto keyagg_list = tagged_hash("KeyAgg list", 11U, list_pre, sizeof(list_pre)).extract_as_byte_array();

    const bool distinct_keys = (enclave_pubkey_33b != frost_group_pubkey_33b);

    uint8_t coeff1_pre[65U] = {0U};
    std::memcpy(coeff1_pre + 0U,  keyagg_list.data(),        32U);
    std::memcpy(coeff1_pre + 32U, enclave_pubkey_33b.data(), 33U);
    const auto c1_arr = tagged_hash("KeyAgg coefficient", 18U, coeff1_pre, sizeof(coeff1_pre)).extract_as_byte_array();
    const u256 a1 = sc_reduce(u256_from_be(c1_arr.data()));

    u256 a2 = U256_ONE;
    if (!distinct_keys) {
        a2 = a1;
    }

    const jac_point P1    = jac_from_affine(p1x, p1y);
    const jac_point P2    = jac_from_affine(p2x, p2y);
    const jac_point Q_jac = jac_add(jac_mul(a1, P1), jac_mul(a2, P2));
    if (!jac_to_affine(Q_jac, out_qx, out_qy)) {
        return false;
    }

    std::array<uint8_t, 32> x_arr{};
    u256_to_be(out_qx, x_arr.data());
    out_internal_xonly_32b = eosio::checksum256(x_arr);
    return true;
}

// Derives 2-of-2 BIP-327 MuSig2 KeyAgg + BIP-341 TapLeaf/TapTweak output x-only key matching btc_taproot_frost.py:
//   (Q_int.x, Q_int.y) = musig2_keyagg_2of2(enclave_pubkey_33b, frost_group_pubkey_33b)
//   P_int_even         = (Q_int.x, Q_int.y if even else -Q_int.y)
//   tapleaf_hash       = tagged_hash("TapLeaf", 0xC0 || compact_len || tapscript)
//   tweak              = tagged_hash("TapTweak", Q_int.x || tapleaf_hash)
//   Q_out              = P_int_even + tweak * G
inline bool derive_taproot_musig2_csv_vault_xonly(
    const std::vector<uint8_t>& enclave_pubkey_33b,
    const std::vector<uint8_t>& frost_group_pubkey_33b,
    const eosio::checksum256&   owner_xonly_32b,
    uint32_t                    csv_blocks,
    eosio::checksum256&         out_internal_xonly_32b,
    eosio::checksum256&         out_vault_xonly_32b
) {
    if (csv_blocks < 1U || csv_blocks > 65535U) {
        return false;
    }
    if (!is_valid_xonly_pubkey(owner_xonly_32b)) {
        return false;
    }

    u256 int_qx{}, int_qy{};
    eosio::checksum256 int_xonly{};
    if (!musig2_keyagg_2of2(enclave_pubkey_33b, frost_group_pubkey_33b, int_qx, int_qy, int_xonly)) {
        return false;
    }
    if ((int_qy.d[0] & 1ULL) != 0ULL) {
        int_qy = fe_neg(int_qy);
    }

    const auto int_arr = int_xonly.extract_as_byte_array();
    const auto own_arr = owner_xonly_32b.extract_as_byte_array();

    const std::vector<uint8_t> script_num = encode_bitcoin_scriptint_minimal(csv_blocks);
    if (script_num.empty()) {
        return false;
    }
    std::vector<uint8_t> tapscript;
    tapscript.reserve(script_num.size() + 36U);
    tapscript.insert(tapscript.end(), script_num.begin(), script_num.end());
    tapscript.push_back(0xB2U); // OP_CHECKSEQUENCEVERIFY
    tapscript.push_back(0x75U); // OP_DROP
    tapscript.push_back(0x20U); // OP_PUSHBYTES_32
    tapscript.insert(tapscript.end(), own_arr.begin(), own_arr.end());
    tapscript.push_back(0xACU); // OP_CHECKSIG

    const size_t ts_len = tapscript.size();
    if (ts_len >= 0xFDU) {
        return false;
    }
    std::vector<uint8_t> leaf_pre;
    leaf_pre.reserve(2U + ts_len);
    leaf_pre.push_back(0xC0U); // Tapscript leaf version
    leaf_pre.push_back(static_cast<uint8_t>(ts_len));
    leaf_pre.insert(leaf_pre.end(), tapscript.begin(), tapscript.end());

    const auto leaf_hash = tagged_hash("TapLeaf", 7U, leaf_pre.data(), leaf_pre.size()).extract_as_byte_array();

    uint8_t tweak_pre[64U] = {0U};
    std::memcpy(tweak_pre + 0U,  int_arr.data(),   32U);
    std::memcpy(tweak_pre + 32U, leaf_hash.data(), 32U);
    const auto tweak_arr = tagged_hash("TapTweak", 8U, tweak_pre, sizeof(tweak_pre)).extract_as_byte_array();

    const u256 tweak = u256_from_be(tweak_arr.data());
    if (u256_cmp(tweak, SECP256K1_N) >= 0) {
        return false;
    }

    const jac_point P_jac = jac_from_affine(int_qx, int_qy);
    const jac_point G_jac = jac_from_affine(SECP256K1_GX, SECP256K1_GY);
    const jac_point Q_jac = u256_is_zero(tweak) ? P_jac : jac_add(P_jac, jac_mul(tweak, G_jac));
    u256 qx{}, qy{};
    if (!jac_to_affine(Q_jac, qx, qy)) {
        return false;
    }
    std::array<uint8_t, 32> out_arr{};
    u256_to_be(qx, out_arr.data());
    out_internal_xonly_32b = int_xonly;
    out_vault_xonly_32b    = eosio::checksum256(out_arr);
    return true;
}

// Derives BIP-341 Taproot output x-only key `Q.x` for `<csv_blocks> OP_CSV OP_DROP <owner_xonly> OP_CHECKSIG`:
//   tapleaf_hash = tagged_hash("TapLeaf", 0xC0 || compact_len || tapscript)
//   tweak        = tagged_hash("TapTweak", frost_group_xonly || tapleaf_hash)
//   Q            = lift_x_even_y(frost_group_xonly) + tweak * G
inline bool derive_taproot_csv_vault_xonly(
    const eosio::checksum256& frost_group_xonly,
    const eosio::checksum256& owner_xonly_32b,
    uint32_t                  csv_blocks,
    eosio::checksum256&       out_vault_xonly_32b
) {
    if (csv_blocks < 1U || csv_blocks > 65535U) {
        return false;
    }
    const auto grp_arr = frost_group_xonly.extract_as_byte_array();
    const auto own_arr = owner_xonly_32b.extract_as_byte_array();

    const u256 px = u256_from_be(grp_arr.data());
    u256 py{};
    if (!fe_lift_x_even_y(px, py)) {
        return false;
    }
    if (!is_valid_xonly_pubkey(owner_xonly_32b)) {
        return false;
    }

    const std::vector<uint8_t> script_num = encode_bitcoin_scriptint_minimal(csv_blocks);
    if (script_num.empty()) {
        return false;
    }
    std::vector<uint8_t> tapscript;
    tapscript.reserve(script_num.size() + 36U);
    tapscript.insert(tapscript.end(), script_num.begin(), script_num.end());
    tapscript.push_back(0xB2U); // OP_CHECKSEQUENCEVERIFY
    tapscript.push_back(0x75U); // OP_DROP
    tapscript.push_back(0x20U); // OP_PUSHBYTES_32
    tapscript.insert(tapscript.end(), own_arr.begin(), own_arr.end());
    tapscript.push_back(0xACU); // OP_CHECKSIG

    std::vector<uint8_t> leaf_pre;
    const size_t ts_len = tapscript.size();
    if (ts_len >= 0xFDU) {
        return false;
    }
    leaf_pre.reserve(2U + ts_len);
    leaf_pre.push_back(0xC0U); // Tapscript leaf version
    leaf_pre.push_back(static_cast<uint8_t>(ts_len));
    leaf_pre.insert(leaf_pre.end(), tapscript.begin(), tapscript.end());

    const auto leaf_hash = tagged_hash("TapLeaf", 7U, leaf_pre.data(), leaf_pre.size()).extract_as_byte_array();

    uint8_t tweak_pre[64U] = {0U};
    std::memcpy(tweak_pre + 0U,  grp_arr.data(),  32U);
    std::memcpy(tweak_pre + 32U, leaf_hash.data(), 32U);
    const auto tweak_arr = tagged_hash("TapTweak", 8U, tweak_pre, sizeof(tweak_pre)).extract_as_byte_array();

    const u256 tweak = u256_from_be(tweak_arr.data());
    if (!sc_is_valid_nonzero(tweak)) {
        return false;
    }

    const jac_point P_jac = jac_from_affine(px, py);
    const jac_point G_jac = jac_from_affine(SECP256K1_GX, SECP256K1_GY);
    const jac_point Q_jac = jac_add(P_jac, jac_mul(tweak, G_jac));
    u256 qx{}, qy{};
    if (!jac_to_affine(Q_jac, qx, qy)) {
        return false;
    }
    std::array<uint8_t, 32> out_arr{};
    u256_to_be(qx, out_arr.data());
    out_vault_xonly_32b = eosio::checksum256(out_arr);
    return true;
}

inline bool verify_bip340_schnorr(
    const eosio::checksum256& xonly_pubkey_32b,
    const eosio::checksum256& msg_32b,
    const eosio::checksum256& sig_r_32b,
    const eosio::checksum256& sig_s_32b
) {
    const auto pk_arr = xonly_pubkey_32b.extract_as_byte_array();
    const auto r_arr  = sig_r_32b.extract_as_byte_array();
    const auto s_arr  = sig_s_32b.extract_as_byte_array();

    const u256 px = u256_from_be(pk_arr.data());
    u256 py{};
    if (!fe_lift_x_even_y(px, py)) {
        return false;
    }

    const u256 r = u256_from_be(r_arr.data());
    const u256 s = u256_from_be(s_arr.data());
    if (u256_cmp(r, SECP256K1_P) >= 0 || u256_cmp(s, SECP256K1_N) >= 0) {
        return false;
    }

    const auto chal_arr = bip340_challenge_hash(sig_r_32b, xonly_pubkey_32b, msg_32b).extract_as_byte_array();
    const u256 e        = sc_reduce(u256_from_be(chal_arr.data()));
    const u256 neg_e    = sc_neg(e);

    const jac_point G_pt  = jac_from_affine(SECP256K1_GX, SECP256K1_GY);
    const jac_point P_pt  = jac_from_affine(px, py);
    const jac_point R_jac = jac_shamir_mul(s, G_pt, neg_e, P_pt);
    u256 rx{}, ry{};
    if (!jac_to_affine(R_jac, rx, ry)) {
        return false;
    }
    if ((ry.d[0] & 1ULL) != 0ULL) {
        return false;
    }
    return u256_cmp(rx, r) == 0;
}

// Verifies a FROST partial signature equation `z_i * G == R_i + (lambda_i * c mod n) * Y_i`
// where `c = BIP0340_challenge(agg_r_xonly_32b, target_xonly_32b, msg_32b)`.
inline bool verify_frost_partial_share_eq(
    const eosio::checksum256&   guardian_xonly_32b,
    const eosio::checksum256&   target_xonly_32b,
    const eosio::checksum256&   agg_r_xonly_32b,
    const eosio::checksum256&   msg_32b,
    const std::vector<uint8_t>& nonce_commitment_33b,
    const eosio::checksum256&   lagrange_coeff_32b,
    const eosio::checksum256&   partial_z_32b
) {
    if (!is_valid_xonly_pubkey(target_xonly_32b) || !is_valid_xonly_pubkey(agg_r_xonly_32b)) {
        return false;
    }

    const auto g_arr = guardian_xonly_32b.extract_as_byte_array();
    const u256 yx    = u256_from_be(g_arr.data());
    u256 yy{};
    if (!fe_lift_x_even_y(yx, yy)) {
        return false;
    }

    u256 rx{}, ry{};
    if (!decompress_sec1_point_33b(nonce_commitment_33b, rx, ry)) {
        return false;
    }

    const auto lam_arr = lagrange_coeff_32b.extract_as_byte_array();
    const auto z_arr   = partial_z_32b.extract_as_byte_array();
    const u256 lam     = u256_from_be(lam_arr.data());
    const u256 z_i     = u256_from_be(z_arr.data());
    if (!sc_is_valid_nonzero(lam) || !sc_is_valid_nonzero(z_i)) {
        return false;
    }

    const auto chal_arr = bip340_challenge_hash(agg_r_xonly_32b, target_xonly_32b, msg_32b).extract_as_byte_array();
    const u256 c        = sc_reduce(u256_from_be(chal_arr.data()));
    if (!sc_is_valid_nonzero(c)) {
        return false;
    }

    const u256 eff_chal = sc_mul(lam, c);
    if (!sc_is_valid_nonzero(eff_chal)) {
        return false;
    }

    const jac_point G_pt   = jac_from_affine(SECP256K1_GX, SECP256K1_GY);
    const jac_point R_pt   = jac_from_affine(rx, ry);
    const jac_point Y_pt   = jac_from_affine(yx, yy);
    const jac_point lhs_pt = jac_mul(z_i, G_pt);
    const jac_point rhs_pt = jac_add(R_pt, jac_mul(eff_chal, Y_pt));

    u256 lx{}, ly{}, rrx{}, rry{};
    if (!jac_to_affine(lhs_pt, lx, ly) || !jac_to_affine(rhs_pt, rrx, rry)) {
        return false;
    }
    return u256_cmp(lx, rrx) == 0 && u256_cmp(ly, rry) == 0;
}

} // namespace sp8de_l1guardian::secp256k1
