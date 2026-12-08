// SPDX-License-Identifier: Apache-2.0
// SP8DE Modular Game Backend SDK — Deduplicated Solvency & Bounded CTR PRNG Facade (`solvency_math.hpp`).
// Pure alias/forwarding header over `kelly_vault_guard.hpp` and `rejection_sampler.hpp` with zero duplicate
// constant, struct, or arithmetic definitions (`GAME-08`, `SDK-LOW-01`).
// Strictly integer arithmetic (`int64_t`, `uint64_t`, `__uint128_t`); zero floating-point operations.

#pragma once

#include <cstddef>
#include <cstdint>

#include <sp8de_game_sdk/kelly_vault_guard.hpp>
#include <sp8de_game_sdk/rejection_sampler.hpp>

namespace sp8de_game_sdk {

inline void write_u16_le(uint8_t* dst, uint16_t v) noexcept { write_le16_sdk(dst, v); }
inline void write_u32_le(uint8_t* dst, uint32_t v) noexcept { write_le32_sdk(dst, v); }
inline void write_u64_le(uint8_t* dst, uint64_t v) noexcept { write_le64_sdk(dst, v); }

inline uint16_t read_u16_le(const uint8_t* src) noexcept { return read_le16_sdk(src); }
inline uint32_t read_u32_le(const uint8_t* src) noexcept { return read_le32_sdk(src); }
inline uint64_t read_u64_le(const uint8_t* src) noexcept { return read_le64_sdk(src); }

inline int64_t compute_quarter_kelly_cap(int64_t vault_available_spx, uint16_t max_exposure_bps) {
    return compute_max_kelly_liability_spx(vault_available_spx, max_exposure_bps);
}

inline constexpr uint64_t compute_u32_reject_limit(uint32_t modulus_m) noexcept {
    return exact_u32_reject_limit(modulus_m);
}

// Bounded SHA256-CTR PRNG alias (`uniform()` strictly bounded by `MAX_REJECTION_REHASH_ATTEMPTS = 256U`).
using sha256_ctr_prng = sha256_ctr_rejection_rng;

} // namespace sp8de_game_sdk
