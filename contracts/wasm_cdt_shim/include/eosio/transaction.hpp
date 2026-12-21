// SPDX-License-Identifier: Apache-2.0
// SP8DE Antelope WASM32 Transaction Context (`wasm_cdt_shim/include/eosio/transaction.hpp`)

#pragma once

#include <cstdint>

#include <eosio/intrinsics.hpp>

namespace eosio {

inline int tapos_block_num() { return static_cast<int>(intrinsics::env_tapos_block_num()); }
inline int tapos_block_prefix() { return static_cast<int>(intrinsics::env_tapos_block_prefix()); }

} // namespace eosio
