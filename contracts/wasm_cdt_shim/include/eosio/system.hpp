// SPDX-License-Identifier: Apache-2.0
// SP8DE Antelope WASM32 System Intrinsics (`wasm_cdt_shim/include/eosio/system.hpp`)

#pragma once

#include <eosio/eosio.hpp>
#include <eosio/intrinsics.hpp>
#include <eosio/time.hpp>

namespace eosio {

inline time_point current_time_point() {
    return time_point(microseconds(static_cast<int64_t>(intrinsics::env_current_time())));
}

} // namespace eosio
