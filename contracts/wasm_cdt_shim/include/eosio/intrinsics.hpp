// SPDX-License-Identifier: Apache-2.0
// SP8DE Antelope WASM32 Host Intrinsics Layer (`wasm_cdt_shim/include/eosio/intrinsics.hpp`)
// Declares genuine Antelope `env` WebAssembly host imports matching `eos-vm` / Spring / Leap.

#pragma once

#include <cstddef>
#include <cstdint>

using uint128_t = __uint128_t;
using int128_t  = __int128_t;

namespace eosio::intrinsics {

struct alignas(16) capi_checksum256 {
    uint8_t hash[32];
};

struct alignas(16) capi_checksum160 {
    uint8_t  hash[20];
    uint32_t pad[3];
};

#define SP8DE_WASM_ENV_IMPORT(NAME) __attribute__((import_module("env"), import_name(NAME)))

extern "C" {

// System & Assertions
SP8DE_WASM_ENV_IMPORT("eosio_assert")
void env_eosio_assert(uint32_t test, const char* msg);

SP8DE_WASM_ENV_IMPORT("eosio_assert_message")
void env_eosio_assert_message(uint32_t test, const char* msg, uint32_t msg_len);

SP8DE_WASM_ENV_IMPORT("current_time")
uint64_t env_current_time(void);

// Action & Authorization
SP8DE_WASM_ENV_IMPORT("action_data_size")
uint32_t env_action_data_size(void);

SP8DE_WASM_ENV_IMPORT("read_action_data")
uint32_t env_read_action_data(void* msg, uint32_t len);

SP8DE_WASM_ENV_IMPORT("require_recipient")
void env_require_recipient(uint64_t name);

SP8DE_WASM_ENV_IMPORT("require_auth")
void env_require_auth(uint64_t name);

SP8DE_WASM_ENV_IMPORT("require_auth2")
void env_require_auth2(uint64_t name, uint64_t permission);

SP8DE_WASM_ENV_IMPORT("has_auth")
bool env_has_auth(uint64_t name);

SP8DE_WASM_ENV_IMPORT("is_account")
bool env_is_account(uint64_t name);

SP8DE_WASM_ENV_IMPORT("send_inline")
void env_send_inline(char* serialized_action, size_t size);

// Transaction Context
SP8DE_WASM_ENV_IMPORT("tapos_block_num")
int32_t env_tapos_block_num(void);

SP8DE_WASM_ENV_IMPORT("tapos_block_prefix")
int32_t env_tapos_block_prefix(void);

// Cryptographic Host Intrinsics
SP8DE_WASM_ENV_IMPORT("sha256")
void env_sha256(const char* data, uint32_t length, capi_checksum256* hash);

SP8DE_WASM_ENV_IMPORT("assert_sha256")
void env_assert_sha256(const char* data, uint32_t length, const capi_checksum256* hash);

SP8DE_WASM_ENV_IMPORT("ripemd160")
void env_ripemd160(const char* data, uint32_t length, capi_checksum160* hash);

SP8DE_WASM_ENV_IMPORT("recover_key")
int32_t env_recover_key(const capi_checksum256* digest, const char* sig, size_t siglen, char* pub, size_t publen);

SP8DE_WASM_ENV_IMPORT("assert_recover_key")
void env_assert_recover_key(const capi_checksum256* digest, const char* sig, size_t siglen, const char* pub, size_t publen);

// Primary 64-bit Table DB Intrinsics
SP8DE_WASM_ENV_IMPORT("db_store_i64")
int32_t env_db_store_i64(uint64_t scope, uint64_t table, uint64_t payer, uint64_t id, const void* data, uint32_t len);

SP8DE_WASM_ENV_IMPORT("db_update_i64")
void env_db_update_i64(int32_t iterator, uint64_t payer, const void* data, uint32_t len);

SP8DE_WASM_ENV_IMPORT("db_remove_i64")
void env_db_remove_i64(int32_t iterator);

SP8DE_WASM_ENV_IMPORT("db_get_i64")
int32_t env_db_get_i64(int32_t iterator, void* data, uint32_t len);

SP8DE_WASM_ENV_IMPORT("db_next_i64")
int32_t env_db_next_i64(int32_t iterator, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_previous_i64")
int32_t env_db_previous_i64(int32_t iterator, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_find_i64")
int32_t env_db_find_i64(uint64_t code, uint64_t scope, uint64_t table, uint64_t id);

SP8DE_WASM_ENV_IMPORT("db_lowerbound_i64")
int32_t env_db_lowerbound_i64(uint64_t code, uint64_t scope, uint64_t table, uint64_t id);

SP8DE_WASM_ENV_IMPORT("db_upperbound_i64")
int32_t env_db_upperbound_i64(uint64_t code, uint64_t scope, uint64_t table, uint64_t id);

SP8DE_WASM_ENV_IMPORT("db_end_i64")
int32_t env_db_end_i64(uint64_t code, uint64_t scope, uint64_t table);

// Secondary idx64 Intrinsics
SP8DE_WASM_ENV_IMPORT("db_idx64_store")
int32_t env_db_idx64_store(uint64_t scope, uint64_t table, uint64_t payer, uint64_t id, const uint64_t* secondary);

SP8DE_WASM_ENV_IMPORT("db_idx64_update")
void env_db_idx64_update(int32_t iterator, uint64_t payer, const uint64_t* secondary);

SP8DE_WASM_ENV_IMPORT("db_idx64_remove")
void env_db_idx64_remove(int32_t iterator);

SP8DE_WASM_ENV_IMPORT("db_idx64_next")
int32_t env_db_idx64_next(int32_t iterator, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx64_previous")
int32_t env_db_idx64_previous(int32_t iterator, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx64_find_primary")
int32_t env_db_idx64_find_primary(uint64_t code, uint64_t scope, uint64_t table, uint64_t* secondary, uint64_t primary);

SP8DE_WASM_ENV_IMPORT("db_idx64_find_secondary")
int32_t env_db_idx64_find_secondary(uint64_t code, uint64_t scope, uint64_t table, const uint64_t* secondary, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx64_lowerbound")
int32_t env_db_idx64_lowerbound(uint64_t code, uint64_t scope, uint64_t table, uint64_t* secondary, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx64_upperbound")
int32_t env_db_idx64_upperbound(uint64_t code, uint64_t scope, uint64_t table, uint64_t* secondary, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx64_end")
int32_t env_db_idx64_end(uint64_t code, uint64_t scope, uint64_t table);

// Secondary idx128 Intrinsics
SP8DE_WASM_ENV_IMPORT("db_idx128_store")
int32_t env_db_idx128_store(uint64_t scope, uint64_t table, uint64_t payer, uint64_t id, const uint128_t* secondary);

SP8DE_WASM_ENV_IMPORT("db_idx128_update")
void env_db_idx128_update(int32_t iterator, uint64_t payer, const uint128_t* secondary);

SP8DE_WASM_ENV_IMPORT("db_idx128_remove")
void env_db_idx128_remove(int32_t iterator);

SP8DE_WASM_ENV_IMPORT("db_idx128_next")
int32_t env_db_idx128_next(int32_t iterator, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx128_previous")
int32_t env_db_idx128_previous(int32_t iterator, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx128_find_primary")
int32_t env_db_idx128_find_primary(uint64_t code, uint64_t scope, uint64_t table, uint128_t* secondary, uint64_t primary);

SP8DE_WASM_ENV_IMPORT("db_idx128_find_secondary")
int32_t env_db_idx128_find_secondary(uint64_t code, uint64_t scope, uint64_t table, const uint128_t* secondary, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx128_lowerbound")
int32_t env_db_idx128_lowerbound(uint64_t code, uint64_t scope, uint64_t table, uint128_t* secondary, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx128_upperbound")
int32_t env_db_idx128_upperbound(uint64_t code, uint64_t scope, uint64_t table, uint128_t* secondary, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx128_end")
int32_t env_db_idx128_end(uint64_t code, uint64_t scope, uint64_t table);

// Secondary idx256 Intrinsics
SP8DE_WASM_ENV_IMPORT("db_idx256_store")
int32_t env_db_idx256_store(uint64_t scope, uint64_t table, uint64_t payer, uint64_t id, const uint128_t* data, uint32_t data_len);

SP8DE_WASM_ENV_IMPORT("db_idx256_update")
void env_db_idx256_update(int32_t iterator, uint64_t payer, const uint128_t* data, uint32_t data_len);

SP8DE_WASM_ENV_IMPORT("db_idx256_remove")
void env_db_idx256_remove(int32_t iterator);

SP8DE_WASM_ENV_IMPORT("db_idx256_next")
int32_t env_db_idx256_next(int32_t iterator, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx256_previous")
int32_t env_db_idx256_previous(int32_t iterator, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx256_find_primary")
int32_t env_db_idx256_find_primary(uint64_t code, uint64_t scope, uint64_t table, uint128_t* data, uint32_t data_len, uint64_t primary);

SP8DE_WASM_ENV_IMPORT("db_idx256_find_secondary")
int32_t env_db_idx256_find_secondary(uint64_t code, uint64_t scope, uint64_t table, const uint128_t* data, uint32_t data_len, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx256_lowerbound")
int32_t env_db_idx256_lowerbound(uint64_t code, uint64_t scope, uint64_t table, uint128_t* data, uint32_t data_len, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx256_upperbound")
int32_t env_db_idx256_upperbound(uint64_t code, uint64_t scope, uint64_t table, uint128_t* data, uint32_t data_len, uint64_t* primary);

SP8DE_WASM_ENV_IMPORT("db_idx256_end")
int32_t env_db_idx256_end(uint64_t code, uint64_t scope, uint64_t table);

// Quantelope Post-Quantum Cryptography Host Intrinsics (feature 500001)
SP8DE_WASM_ENV_IMPORT("assert_mldsa65")
void env_assert_mldsa65(const char* pk, uint32_t pk_len, const char* msg, uint32_t msg_len, const char* ctx, uint32_t ctx_len, const char* sig, uint32_t sig_len);

SP8DE_WASM_ENV_IMPORT("assert_mldsa87")
void env_assert_mldsa87(const char* pk, uint32_t pk_len, const char* msg, uint32_t msg_len, const char* ctx, uint32_t ctx_len, const char* sig, uint32_t sig_len);

SP8DE_WASM_ENV_IMPORT("assert_wots_sha256")
void env_assert_wots_sha256(const char* pub_seed, uint32_t pub_seed_len, uint32_t leaf_index, const char* msg_digest, uint32_t msg_digest_len, const char* sig, uint32_t sig_len, const char* expected_pk, uint32_t expected_pk_len);

// BLS12-381 Host Intrinsics (BLS_PRIMITIVES2)
SP8DE_WASM_ENV_IMPORT("bls_g2_add")
int32_t env_bls_g2_add(const char* op1, uint32_t op1_len, const char* op2, uint32_t op2_len, char* result, uint32_t result_len);

SP8DE_WASM_ENV_IMPORT("bls_g1_weighted_sum")
int32_t env_bls_g1_weighted_sum(const char* points, uint32_t points_len, const char* scalars, uint32_t scalars_len, uint32_t n, char* result, uint32_t result_len);

SP8DE_WASM_ENV_IMPORT("bls_g2_weighted_sum")
int32_t env_bls_g2_weighted_sum(const char* points, uint32_t points_len, const char* scalars, uint32_t scalars_len, uint32_t n, char* result, uint32_t result_len);

SP8DE_WASM_ENV_IMPORT("bls_pairing")
int32_t env_bls_pairing(const char* g1_points, uint32_t g1_len, const char* g2_points, uint32_t g2_len, uint32_t n, char* result, uint32_t result_len);

SP8DE_WASM_ENV_IMPORT("bls_g2_map")
int32_t env_bls_g2_map(const char* e, uint32_t e_len, char* result, uint32_t result_len);

SP8DE_WASM_ENV_IMPORT("bls_fp_mod")
int32_t env_bls_fp_mod(const char* s, uint32_t s_len, char* result, uint32_t result_len);

// Privileged System Contract Host Intrinsics
SP8DE_WASM_ENV_IMPORT("preactivate_feature")
void env_preactivate_feature(const void* feature_digest);

SP8DE_WASM_ENV_IMPORT("set_wasm_parameters_packed")
void env_set_wasm_parameters_packed(const void* packed_parameters, uint32_t len);

SP8DE_WASM_ENV_IMPORT("set_resource_limits")
void env_set_resource_limits(uint64_t account, int64_t ram_bytes, int64_t net_weight, int64_t cpu_weight);

SP8DE_WASM_ENV_IMPORT("get_resource_limits")
void env_get_resource_limits(uint64_t account, int64_t* ram_bytes, int64_t* net_weight, int64_t* cpu_weight);

SP8DE_WASM_ENV_IMPORT("set_proposed_producers_ex")
int64_t env_set_proposed_producers_ex(uint64_t packed_producer_format, const char* packed_producer_schedule, uint32_t len);

SP8DE_WASM_ENV_IMPORT("set_finalizers")
void env_set_finalizers(uint64_t packed_finalizer_format, const char* packed_finalizer_policy, uint32_t len);

SP8DE_WASM_ENV_IMPORT("is_privileged")
bool env_is_privileged(uint64_t account);

SP8DE_WASM_ENV_IMPORT("set_privileged")
void env_set_privileged(uint64_t account, bool is_priv);

} // extern "C"

} // namespace eosio::intrinsics
