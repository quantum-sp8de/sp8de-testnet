// SPDX-License-Identifier: Apache-2.0
// SP8DE Antelope WASM32 Assertion Layer (`wasm_cdt_shim/include/eosio/check.hpp`)

#pragma once

#include <cstdint>
#include <cstring>
#include <string>

#include <eosio/intrinsics.hpp>

namespace eosio {

inline void check(bool pred, const char* msg) {
    if (!pred) {
        const char* m = (msg != nullptr) ? msg : "eosio::check failed";
        intrinsics::env_eosio_assert_message(0U, m, static_cast<uint32_t>(std::strlen(m)));
        __builtin_unreachable();
    }
}

inline void check(bool pred, const std::string& msg) {
    if (!pred) {
        intrinsics::env_eosio_assert_message(0U, msg.data(), static_cast<uint32_t>(msg.size()));
        __builtin_unreachable();
    }
}

} // namespace eosio
