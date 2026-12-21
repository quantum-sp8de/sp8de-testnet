// SPDX-License-Identifier: Apache-2.0
// SP8DE Antelope WASM32 Cryptographic Types & Host Intrinsics (`wasm_cdt_shim/include/eosio/crypto.hpp`)

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <utility>

#include <eosio/check.hpp>
#include <eosio/intrinsics.hpp>

namespace eosio {

struct checksum256 {
    std::array<uint8_t, 32> bytes = {0U};

    constexpr checksum256() noexcept = default;
    explicit constexpr checksum256(const std::array<uint8_t, 32>& b) noexcept : bytes(b) {}

    std::array<uint8_t, 32> extract_as_byte_array() const noexcept { return bytes; }
    const uint8_t* data() const noexcept { return bytes.data(); }

    friend bool operator==(const checksum256& a, const checksum256& b) noexcept { return a.bytes == b.bytes; }
    friend bool operator!=(const checksum256& a, const checksum256& b) noexcept { return a.bytes != b.bytes; }
    friend bool operator<(const checksum256& a, const checksum256& b) noexcept { return a.bytes < b.bytes; }
};

struct checksum160 {
    std::array<uint8_t, 20> bytes = {0U};

    constexpr checksum160() noexcept = default;
    explicit constexpr checksum160(const std::array<uint8_t, 20>& b) noexcept : bytes(b) {}

    std::array<uint8_t, 20> extract_as_byte_array() const noexcept { return bytes; }
    const uint8_t* data() const noexcept { return bytes.data(); }

    friend bool operator==(const checksum160& a, const checksum160& b) noexcept { return a.bytes == b.bytes; }
    friend bool operator!=(const checksum160& a, const checksum160& b) noexcept { return a.bytes != b.bytes; }
    friend bool operator<(const checksum160& a, const checksum160& b) noexcept { return a.bytes < b.bytes; }
};

using ecc_public_key = std::array<char, 33>;

struct public_key {
    uint8_t                 curve = 0U; // 0 = K1, 1 = R1
    std::array<uint8_t, 33> data  = {0U};

    constexpr public_key() noexcept = default;

    public_key(std::in_place_index_t<0>, const ecc_public_key& k) noexcept : curve(0U) {
        std::memcpy(data.data(), k.data(), 33U);
    }

    public_key(std::in_place_index_t<1>, const ecc_public_key& k) noexcept : curve(1U) {
        std::memcpy(data.data(), k.data(), 33U);
    }

    friend bool operator==(const public_key& a, const public_key& b) noexcept {
        return a.curve == b.curve && a.data == b.data;
    }
    friend bool operator!=(const public_key& a, const public_key& b) noexcept { return !(a == b); }
    friend bool operator<(const public_key& a, const public_key& b) noexcept {
        if (a.curve != b.curve) return a.curve < b.curve;
        return a.data < b.data;
    }
};

struct signature {
    uint8_t                 curve = 0U; // 0 = K1, 1 = R1
    std::array<uint8_t, 65> data  = {0U};

    friend bool operator==(const signature& a, const signature& b) noexcept {
        return a.curve == b.curve && a.data == b.data;
    }
    friend bool operator!=(const signature& a, const signature& b) noexcept { return !(a == b); }
};

inline checksum256 sha256(const char* data, uint32_t length) {
    intrinsics::capi_checksum256 raw{};
    intrinsics::env_sha256(data, length, &raw);
    std::array<uint8_t, 32> out{};
    std::memcpy(out.data(), raw.hash, 32U);
    return checksum256(out);
}

inline void assert_sha256(const char* data, uint32_t length, const checksum256& hash) {
    intrinsics::capi_checksum256 raw{};
    std::memcpy(raw.hash, hash.bytes.data(), 32U);
    intrinsics::env_assert_sha256(data, length, &raw);
}

inline checksum160 ripemd160(const char* data, uint32_t length) {
    intrinsics::capi_checksum160 raw{};
    intrinsics::env_ripemd160(data, length, &raw);
    std::array<uint8_t, 20> out{};
    std::memcpy(out.data(), raw.hash, 20U);
    return checksum160(out);
}

inline public_key recover_key(const checksum256& digest, const signature& sig) {
    intrinsics::capi_checksum256 raw_dig{};
    std::memcpy(raw_dig.hash, digest.bytes.data(), 32U);
    char sig_buf[66];
    sig_buf[0] = static_cast<char>(sig.curve);
    std::memcpy(sig_buf + 1, sig.data.data(), 65U);

    char pub_buf[34] = {0};
    const int32_t written = intrinsics::env_recover_key(&raw_dig, sig_buf, sizeof(sig_buf), pub_buf, sizeof(pub_buf));
    check(written == 34, "recover_key returned unexpected public_key length");

    public_key pk{};
    pk.curve = static_cast<uint8_t>(pub_buf[0]);
    std::memcpy(pk.data.data(), pub_buf + 1, 33U);
    return pk;
}

inline void assert_recover_key(const checksum256& digest, const signature& sig, const public_key& pubkey) {
    intrinsics::capi_checksum256 raw_dig{};
    std::memcpy(raw_dig.hash, digest.bytes.data(), 32U);
    char sig_buf[66];
    sig_buf[0] = static_cast<char>(sig.curve);
    std::memcpy(sig_buf + 1, sig.data.data(), 65U);
    char pub_buf[34];
    pub_buf[0] = static_cast<char>(pubkey.curve);
    std::memcpy(pub_buf + 1, pubkey.data.data(), 33U);
    intrinsics::env_assert_recover_key(&raw_dig, sig_buf, sizeof(sig_buf), pub_buf, sizeof(pub_buf));
}

inline void assert_mldsa65(
    const uint8_t* pk,
    uint32_t       pk_len,
    const uint8_t* msg,
    uint32_t       msg_len,
    const char*    ctx,
    uint32_t       ctx_len,
    const uint8_t* sig,
    uint32_t       sig_len
) {
    intrinsics::env_assert_mldsa65(
        reinterpret_cast<const char*>(pk),
        pk_len,
        reinterpret_cast<const char*>(msg),
        msg_len,
        ctx,
        ctx_len,
        reinterpret_cast<const char*>(sig),
        sig_len
    );
}

} // namespace eosio
