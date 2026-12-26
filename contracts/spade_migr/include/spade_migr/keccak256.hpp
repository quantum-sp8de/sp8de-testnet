#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <eosio/crypto.hpp>

namespace spade_migr::crypto {

namespace detail {

static constexpr size_t  KECCAK_RATE_BYTES = 136;
static constexpr uint8_t KECCAK_DOMAIN_PAD = 0x01;

static constexpr uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL,
    0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static constexpr unsigned ROTC[25] = {
    0,  1,  62, 28, 27,
    36, 44, 6,  55, 20,
    3,  10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2,  61, 56, 14
};

static constexpr unsigned PILN[25] = {
    0,  10, 20, 5,  15,
    16, 1,  11, 21, 6,
    7,  17, 2,  12, 22,
    23, 8,  18, 3,  13,
    14, 24, 9,  19, 4
};

inline uint64_t rotl64(uint64_t x, unsigned s) {
    return (s == 0U) ? x : ((x << s) | (x >> (64U - s)));
}

inline uint64_t load_le64(const uint8_t* p) {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(uint64_t));
    return v;
}

inline void store_le64(uint8_t* p, uint64_t v) {
    std::memcpy(p, &v, sizeof(uint64_t));
}

inline void keccak_f1600(uint64_t st[25]) {
    uint64_t b[25];
    uint64_t c[5];
    uint64_t d[5];

    for (size_t round = 0; round < 24; ++round) {
        for (size_t x = 0; x < 5; ++x) {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        d[0] = c[4] ^ rotl64(c[1], 1);
        d[1] = c[0] ^ rotl64(c[2], 1);
        d[2] = c[1] ^ rotl64(c[3], 1);
        d[3] = c[2] ^ rotl64(c[4], 1);
        d[4] = c[3] ^ rotl64(c[0], 1);

        for (size_t x = 0; x < 5; ++x) {
            const uint64_t dx = d[x];
            st[x] ^= dx;
            st[x + 5] ^= dx;
            st[x + 10] ^= dx;
            st[x + 15] ^= dx;
            st[x + 20] ^= dx;
        }

        for (size_t i = 0; i < 25; ++i) {
            b[PILN[i]] = rotl64(st[i], ROTC[i]);
        }

        for (size_t y = 0; y < 25; y += 5) {
            st[y + 0] = b[y + 0] ^ ((~b[y + 1]) & b[y + 2]);
            st[y + 1] = b[y + 1] ^ ((~b[y + 2]) & b[y + 3]);
            st[y + 2] = b[y + 2] ^ ((~b[y + 3]) & b[y + 4]);
            st[y + 3] = b[y + 3] ^ ((~b[y + 4]) & b[y + 0]);
            st[y + 4] = b[y + 4] ^ ((~b[y + 0]) & b[y + 1]);
        }

        st[0] ^= RC[round];
    }
}

} // namespace detail

inline std::array<uint8_t, 32> keccak256_bytes(const uint8_t* data, size_t len) {
    uint64_t st[25] = {0};

    while (len >= detail::KECCAK_RATE_BYTES) {
        for (size_t i = 0; i < 17; ++i) {
            st[i] ^= detail::load_le64(data + i * 8);
        }
        detail::keccak_f1600(st);
        data += detail::KECCAK_RATE_BYTES;
        len -= detail::KECCAK_RATE_BYTES;
    }

    uint8_t padded[detail::KECCAK_RATE_BYTES] = {0};
    if (len > 0) {
        std::memcpy(padded, data, len);
    }
    padded[len] ^= detail::KECCAK_DOMAIN_PAD;
    padded[detail::KECCAK_RATE_BYTES - 1] ^= 0x80U;

    for (size_t i = 0; i < 17; ++i) {
        st[i] ^= detail::load_le64(padded + i * 8);
    }
    detail::keccak_f1600(st);

    std::array<uint8_t, 32> out{};
    for (size_t i = 0; i < 4; ++i) {
        detail::store_le64(out.data() + i * 8, st[i]);
    }
    return out;
}

inline eosio::checksum256 keccak256(const uint8_t* data, size_t len) {
    return eosio::checksum256(keccak256_bytes(data, len));
}

} // namespace spade_migr::crypto
