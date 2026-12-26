#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <eosio/check.hpp>

namespace spade_migr::crypto {

struct u256 {
    uint64_t w[4] = {0, 0, 0, 0};

    static u256 from_be_bytes(const uint8_t be[32]) {
        u256 r;
        for (int limb = 0; limb < 4; ++limb) {
            const uint8_t* p = be + (3 - limb) * 8;
            r.w[limb] = (static_cast<uint64_t>(p[0]) << 56) |
                        (static_cast<uint64_t>(p[1]) << 48) |
                        (static_cast<uint64_t>(p[2]) << 40) |
                        (static_cast<uint64_t>(p[3]) << 32) |
                        (static_cast<uint64_t>(p[4]) << 24) |
                        (static_cast<uint64_t>(p[5]) << 16) |
                        (static_cast<uint64_t>(p[6]) << 8)  |
                        (static_cast<uint64_t>(p[7]));
        }
        return r;
    }

    void to_be_bytes(uint8_t out[32]) const {
        for (int limb = 0; limb < 4; ++limb) {
            uint8_t* p = out + (3 - limb) * 8;
            const uint64_t v = w[limb];
            p[0] = static_cast<uint8_t>(v >> 56);
            p[1] = static_cast<uint8_t>(v >> 48);
            p[2] = static_cast<uint8_t>(v >> 40);
            p[3] = static_cast<uint8_t>(v >> 32);
            p[4] = static_cast<uint8_t>(v >> 24);
            p[5] = static_cast<uint8_t>(v >> 16);
            p[6] = static_cast<uint8_t>(v >> 8);
            p[7] = static_cast<uint8_t>(v);
        }
    }

    bool is_zero() const {
        return (w[0] | w[1] | w[2] | w[3]) == 0ULL;
    }
};

inline int cmp_u256(const u256& a, const u256& b) {
    for (int i = 3; i >= 0; --i) {
        if (a.w[i] < b.w[i]) return -1;
        if (a.w[i] > b.w[i]) return 1;
    }
    return 0;
}

static constexpr u256 SECP256K1_P = {{
    0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL
}};

static constexpr u256 SECP256K1_SQRT_EXP = {{
    0xFFFFFFFFBFFFFF0CULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0x3FFFFFFFFFFFFFFFULL
}};

static constexpr u256 SECP256K1_N = {{
    0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL
}};

static constexpr u256 SECP256K1_HALF_N = {{
    0xDFE92F46681B20A0ULL, 0x5D576E7357A4501DULL, 0xFFFFFFFFFFFFFFFFULL, 0x7FFFFFFFFFFFFFFFULL
}};

inline u256 sub_u256(const u256& a, const u256& b) {
    u256 r;
    __uint128_t borrow = 0;
    for (int i = 0; i < 4; ++i) {
        __uint128_t diff = static_cast<__uint128_t>(a.w[i]) - b.w[i] - borrow;
        r.w[i] = static_cast<uint64_t>(diff);
        borrow = (diff >> 127) & 1U;
    }
    return r;
}

inline u256 add_mod_p(const u256& a, const u256& b) {
    u256 r;
    __uint128_t carry = 0;
    for (int i = 0; i < 4; ++i) {
        __uint128_t s = static_cast<__uint128_t>(a.w[i]) + b.w[i] + carry;
        r.w[i] = static_cast<uint64_t>(s);
        carry = s >> 64;
    }
    if (carry || cmp_u256(r, SECP256K1_P) >= 0) {
        r = sub_u256(r, SECP256K1_P);
    }
    return r;
}

inline u256 mul_mod_p(const u256& a, const u256& b) {
    static constexpr uint64_t K = 0x1000003D1ULL;
    uint64_t prod[8] = {0};

    for (int i = 0; i < 4; ++i) {
        __uint128_t carry = 0;
        for (int j = 0; j < 4; ++j) {
            __uint128_t cur = static_cast<__uint128_t>(a.w[i]) * b.w[j] + prod[i + j] + carry;
            prod[i + j] = static_cast<uint64_t>(cur);
            carry = cur >> 64;
        }
        prod[i + 4] = static_cast<uint64_t>(carry);
    }

    uint64_t mid[5] = {0};
    __uint128_t c1 = 0;
    for (int i = 0; i < 4; ++i) {
        __uint128_t cur = static_cast<__uint128_t>(prod[i + 4]) * K + prod[i] + c1;
        mid[i] = static_cast<uint64_t>(cur);
        c1 = cur >> 64;
    }
    mid[4] = static_cast<uint64_t>(c1);

    u256 r;
    __uint128_t c2 = static_cast<__uint128_t>(mid[4]) * K + mid[0];
    r.w[0] = static_cast<uint64_t>(c2);
    c2 >>= 64;
    for (int i = 1; i < 4; ++i) {
        c2 += mid[i];
        r.w[i] = static_cast<uint64_t>(c2);
        c2 >>= 64;
    }

    if (c2 || cmp_u256(r, SECP256K1_P) >= 0) {
        r = sub_u256(r, SECP256K1_P);
    }
    return r;
}

inline u256 pow_mod_p(u256 base, const u256& exp) {
    u256 result = {{1ULL, 0ULL, 0ULL, 0ULL}};
    for (int limb = 0; limb < 4; ++limb) {
        uint64_t word = exp.w[limb];
        for (int bit = 0; bit < 64; ++bit) {
            if (word & 1ULL) {
                result = mul_mod_p(result, base);
            }
            base = mul_mod_p(base, base);
            word >>= 1;
        }
    }
    return result;
}

inline void check_canonical_eip2_k1_sig(const uint8_t compact65[65]) {
    const uint8_t hdr = compact65[0];
    eosio::check(hdr >= 31U && hdr <= 34U, "invalid K1 signature header");
    const u256 r = u256::from_be_bytes(compact65 + 1);
    const u256 s = u256::from_be_bytes(compact65 + 33);
    eosio::check(!r.is_zero() && cmp_u256(r, SECP256K1_N) < 0, "invalid signature r");
    eosio::check(!s.is_zero() && cmp_u256(s, SECP256K1_HALF_N) <= 0, "non-canonical signature s");
}

inline std::array<uint8_t, 64> decompress_secp256k1_pubkey(const uint8_t comp33[33]) {
    const uint8_t prefix = comp33[0];
    eosio::check(prefix == 0x02U || prefix == 0x03U, "invalid compressed K1 pubkey prefix");

    const u256 x = u256::from_be_bytes(comp33 + 1);
    eosio::check(!x.is_zero() && cmp_u256(x, SECP256K1_P) < 0, "pubkey X out of field range");

    const u256 x2 = mul_mod_p(x, x);
    const u256 x3 = mul_mod_p(x2, x);
    const u256 seven = {{7ULL, 0ULL, 0ULL, 0ULL}};
    const u256 rhs = add_mod_p(x3, seven);

    u256 y = pow_mod_p(rhs, SECP256K1_SQRT_EXP);
    const u256 y2 = mul_mod_p(y, y);
    eosio::check(cmp_u256(y2, rhs) == 0, "recovered point not on secp256k1 curve");

    const bool y_is_odd = (y.w[0] & 1ULL) != 0ULL;
    const bool want_odd = (prefix == 0x03U);
    if (y_is_odd != want_odd) {
        y = sub_u256(SECP256K1_P, y);
    }

    std::array<uint8_t, 64> out{};
    std::memcpy(out.data(), comp33 + 1, 32);
    y.to_be_bytes(out.data() + 32);
    return out;
}

} // namespace spade_migr::crypto
