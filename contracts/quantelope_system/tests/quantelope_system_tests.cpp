// SPDX-License-Identifier: Apache-2.0
// Dedicated C++17 Host Unit Test Suite for `quantelope_system` (`D-1(c)` Admission Gate).
// Verifies:
//   1. Permissionless `regproducer` lands with `approved == false`, never enters schedule/finalizer policy,
//      and pre-upgrade serialized `producer_info` bytes (without trailing `approved`) deserialize cleanly
//      with `approved == false` via `EOSLIB_SERIALIZE_EXT`.
//   2. Non-`eosio` caller to `approveprod` / `rmvproducer` fails `require_auth(get_self())`.
//   3. Bootstrap 1 -> 2 -> 3 non-deadlock on `approveprod`, immediate admission once >= 3 exist,
//      immediate eviction on `rmvproducer`, and >= 3 active approved finalizers floor enforcement.
//   4. `MAX_FINALIZERS = 7` cap when > 7 approved active PQ finalizer producers exist.
//   5. `buyrambytes` rejects `bytes > MAX_BUYRAMBYTES_PER_TX` (`1048576`) and charges `0.0100 SPX / KiB`
//      via `eosio.token::transfer` to `eosio.ram` when `payer != get_self()`.

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

#include <eosio/asset.hpp>
#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/singleton.hpp>
#include <eosio/system.hpp>

// Test-local stubs for Antelope host intrinsics and FIPS-204 ML-DSA-65 PoP intrinsic
// (absent from `test_sdk/include`, provided by `nodeos` at WASM32 runtime).
namespace eosio {

namespace test_intrinsics_state {

struct resource_limits_t {
    int64_t ram_bytes  = 65536LL;
    int64_t net_weight = 0LL;
    int64_t cpu_weight = 0LL;
};

inline std::map<uint64_t, resource_limits_t>& resource_limits() {
    static std::map<uint64_t, resource_limits_t> m;
    return m;
}

inline std::vector<std::vector<char>>& pushed_finalizer_policies() {
    static std::vector<std::vector<char>> v;
    return v;
}

inline std::vector<std::vector<char>>& pushed_producer_schedules() {
    static std::vector<std::vector<char>> v;
    return v;
}

inline bool& mldsa65_should_fail() {
    static bool f = false;
    return f;
}

inline uint32_t& mldsa65_calls() {
    static uint32_t c = 0U;
    return c;
}

inline bool& bls_g1_subgroup_should_fail() {
    static bool f = false;
    return f;
}

inline bool& bls_g2_subgroup_should_fail() {
    static bool f = false;
    return f;
}

inline bool& bls_pairing_should_fail() {
    static bool f = false;
    return f;
}

inline uint32_t& bls_pairing_calls() {
    static uint32_t c = 0U;
    return c;
}

inline void reset() {
    resource_limits().clear();
    pushed_finalizer_policies().clear();
    pushed_producer_schedules().clear();
    mldsa65_should_fail() = false;
    mldsa65_calls() = 0U;
    bls_g1_subgroup_should_fail() = false;
    bls_g2_subgroup_should_fail() = false;
    bls_pairing_should_fail() = false;
    bls_pairing_calls() = 0U;
}

} // namespace test_intrinsics_state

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
    ++test_intrinsics_state::mldsa65_calls();
    check(pk != nullptr && pk_len == 1952U, "invalid ML-DSA-65 pk");
    check(msg != nullptr && msg_len == 32U, "invalid ML-DSA-65 msg");
    check(ctx != nullptr && ctx_len == 15U, "invalid ML-DSA-65 ctx");
    check(sig != nullptr && sig_len == 3309U, "invalid ML-DSA-65 sig");
    check(!test_intrinsics_state::mldsa65_should_fail(), "injected ML-DSA-65 PoP verification failure");
}

namespace intrinsics {

inline void env_preactivate_feature(const void*) {}
inline void env_set_wasm_parameters_packed(const void*, uint32_t) {}
inline void env_set_privileged(uint64_t, bool) {}

inline void env_get_resource_limits(uint64_t account, int64_t* ram_bytes, int64_t* net_weight, int64_t* cpu_weight) {
    const auto it = test_intrinsics_state::resource_limits().find(account);
    if (it == test_intrinsics_state::resource_limits().end()) {
        if (ram_bytes)  *ram_bytes  = 65536LL;
        if (net_weight) *net_weight = 0LL;
        if (cpu_weight) *cpu_weight = 0LL;
    } else {
        if (ram_bytes)  *ram_bytes  = it->second.ram_bytes;
        if (net_weight) *net_weight = it->second.net_weight;
        if (cpu_weight) *cpu_weight = it->second.cpu_weight;
    }
}

inline void env_set_resource_limits(uint64_t account, int64_t ram_bytes, int64_t net_weight, int64_t cpu_weight) {
    auto& entry = test_intrinsics_state::resource_limits()[account];
    entry.ram_bytes  = ram_bytes;
    entry.net_weight = net_weight;
    entry.cpu_weight = cpu_weight;
}

inline void env_set_finalizers(uint64_t, const char* packed_finalizer_policy, uint32_t len) {
    test_intrinsics_state::pushed_finalizer_policies().emplace_back(
        packed_finalizer_policy, packed_finalizer_policy + len
    );
}

inline int64_t env_set_proposed_producers_ex(uint64_t, const char* packed_producer_schedule, uint32_t len) {
    test_intrinsics_state::pushed_producer_schedules().emplace_back(
        packed_producer_schedule, packed_producer_schedule + len
    );
    return 1LL;
}

inline int32_t env_bls_g1_weighted_sum(
    const char* points,
    uint32_t    points_len,
    const char* scalars,
    uint32_t    scalars_len,
    uint32_t    n,
    char*       result,
    uint32_t    result_len
) {
    if (n == 0U || points == nullptr || scalars == nullptr || result == nullptr ||
        points_len != n * 96U || scalars_len != n * 32U || result_len != 96U) {
        return -1;
    }
    std::memset(result, 0, 96U);
    if (test_intrinsics_state::bls_g1_subgroup_should_fail()) {
        result[0] = 0x01; // non-identity => outside prime-order subgroup
    }
    return 0;
}

inline int32_t env_bls_g2_weighted_sum(
    const char* points,
    uint32_t    points_len,
    const char* scalars,
    uint32_t    scalars_len,
    uint32_t    n,
    char*       result,
    uint32_t    result_len
) {
    if (n == 0U || points == nullptr || scalars == nullptr || result == nullptr ||
        points_len != n * 192U || scalars_len != n * 32U || result_len != 192U) {
        return -1;
    }
    std::memset(result, 0, 192U);
    if (test_intrinsics_state::bls_g2_subgroup_should_fail()) {
        result[0] = 0x01; // non-identity => outside prime-order subgroup
    }
    return 0;
}

inline int32_t env_bls_fp_mod(const char* s, uint32_t s_len, char* result, uint32_t result_len) {
    if (s == nullptr || result == nullptr || s_len != 64U || result_len != 48U) {
        return -1;
    }
    std::memcpy(result, s, 48U);
    return 0;
}

inline int32_t env_bls_g2_map(const char* e, uint32_t e_len, char* result, uint32_t result_len) {
    if (e == nullptr || result == nullptr || e_len != 96U || result_len != 192U) {
        return -1;
    }
    std::memcpy(result, e, 96U);
    std::memcpy(result + 96U, e, 96U);
    return 0;
}

inline int32_t env_bls_g2_add(
    const char* op1,
    uint32_t    op1_len,
    const char* op2,
    uint32_t    op2_len,
    char*       result,
    uint32_t    result_len
) {
    if (op1 == nullptr || op2 == nullptr || result == nullptr ||
        op1_len != 192U || op2_len != 192U || result_len != 192U) {
        return -1;
    }
    for (uint32_t i = 0U; i < 192U; ++i) {
        result[i] = static_cast<char>(static_cast<uint8_t>(op1[i]) ^ static_cast<uint8_t>(op2[i]));
    }
    return 0;
}

inline int32_t env_bls_pairing(
    const char* g1_points,
    uint32_t    g1_len,
    const char* g2_points,
    uint32_t    g2_len,
    uint32_t    n,
    char*       result,
    uint32_t    result_len
) {
    ++test_intrinsics_state::bls_pairing_calls();
    if (n == 0U || g1_points == nullptr || g2_points == nullptr || result == nullptr ||
        g1_len != n * 96U || g2_len != n * 192U || result_len != 576U) {
        return -1;
    }
    std::memset(result, 0, 576U);
    // Deterministic host PoP stub: accept iff !bls_pairing_should_fail() AND sig_192b[0..95] == pk_96b[0..95] ^ hashed_g2[0..95]
    if (test_intrinsics_state::bls_pairing_should_fail()) {
        result[0] = 0x02;
        return 0;
    }
    bool match = true;
    for (uint32_t i = 0U; i < 96U; ++i) {
        const uint8_t expected = static_cast<uint8_t>(
            static_cast<uint8_t>(g1_points[96U + i]) ^ static_cast<uint8_t>(g2_points[192U + i])
        );
        if (static_cast<uint8_t>(g2_points[i]) != expected) {
            match = false;
            break;
        }
    }
    result[0] = match ? 0x01 : 0x02;
    return 0;
}

} // namespace intrinsics
} // namespace eosio

#include <quantelope_system/quantelope_system.hpp>
#include "../src/quantelope_system.cpp"

namespace {

using namespace quantelope_system;

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

template <typename Fn>
bool expect_throws_containing(Fn&& fn, const char* substr) {
    try {
        fn();
        return false;
    } catch (const std::exception& ex) {
        return std::string(ex.what()).find(substr) != std::string::npos;
    }
}

// Legacy pre-upgrade `producer_info` layout (11 fields, without `approved`)
struct legacy_producer_info {
    eosio::name          owner             = {};
    eosio::public_key    classical_key     = {};
    eosio::public_key    pq_block_key      = {};
    std::string          url               = {};
    uint16_t             location          = 0U;
    bool                 is_active         = false;
    bool                 has_finkey        = false;
    bool                 has_pq_finkey     = false;
    std::vector<uint8_t> finalizer_bls_96b = {};
    std::vector<uint8_t> pq_raw_pk_1952b   = {};
    uint64_t             total_votes       = 0ULL;

    EOSLIB_SERIALIZE(legacy_producer_info,
        (owner)(classical_key)(pq_block_key)(url)(location)(is_active)
        (has_finkey)(has_pq_finkey)(finalizer_bls_96b)(pq_raw_pk_1952b)(total_votes))
};

struct unpacked_transfer {
    eosio::name  from;
    eosio::name  to;
    eosio::asset quantity;
    std::string  memo;
    EOSLIB_SERIALIZE(unpacked_transfer, (from)(to)(quantity)(memo))
};

eosio::public_key make_classical_key(uint8_t seed) {
    eosio::public_key pk{};
    pk.curve   = 0U;
    pk.data[0] = 0x02U;
    pk.data[1] = seed;
    return pk;
}

eosio::public_key make_pq_block_key(uint8_t seed) {
    eosio::public_key pk{};
    pk.curve   = 3U;
    pk.data[0] = 0x4DU; // 'M' (PUB_MLDSA65_)
    pk.data[1] = seed;
    return pk;
}

std::vector<uint8_t> make_bls_pk(uint8_t seed) {
    std::vector<uint8_t> out(BLS_G1_AFFINE_BYTES, seed);
    out[0] = static_cast<uint8_t>(seed ^ 0xA0U);
    return out;
}

std::vector<uint8_t> make_mldsa_pk(uint8_t seed) {
    std::vector<uint8_t> out(MLDSA65_PK_BYTES, seed);
    out[0] = static_cast<uint8_t>(seed ^ 0x5AU);
    return out;
}

std::vector<uint8_t> make_mldsa_sig(uint8_t seed) {
    std::vector<uint8_t> out(MLDSA65_SIG_BYTES, seed);
    out[0] = static_cast<uint8_t>(seed ^ 0x3CU);
    return out;
}

void reset_chain_state() {
    const eosio::name sys = "eosio"_n;
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_intrinsics_state::reset();

    global_state_singleton g_sgt(sys, sys.value);
    if (g_sgt.exists()) {
        g_sgt.remove();
    }

    producers_table prods(sys, sys.value);
    while (prods.begin() != prods.end()) {
        prods.erase(prods.begin());
    }

    voters_table voters(sys, sys.value);
    while (voters.begin() != voters.end()) {
        voters.erase(voters.begin());
    }

    del_bandwidth_table delband(sys, sys.value);
    while (delband.begin() != delband.end()) {
        delband.erase(delband.begin());
    }

    finpol_hash_table fht(sys, sys.value);
    while (fht.begin() != fht.end()) {
        fht.erase(fht.begin());
    }

    valgate_singleton vg_sgt(sys, sys.value);
    if (vg_sgt.exists()) {
        vg_sgt.remove();
    }

    prodmeta_table pmeta(sys, sys.value);
    while (pmeta.begin() != pmeta.end()) {
        pmeta.erase(pmeta.begin());
    }
}

void register_full_pq_producer(quantelope_system_contract& sys_c, eosio::name prod, uint8_t seed) {
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(prod);
    sys_c.regproducer(
        prod,
        make_classical_key(seed),
        make_pq_block_key(seed),
        "https://bp.sp8de.test/" + prod.to_string(),
        111U
    );
    sys_c.regpqfinkey(
        prod,
        make_bls_pk(seed),
        make_mldsa_pk(seed),
        make_mldsa_sig(seed)
    );
}

// ----------------------------------------------------------------------------
// Test 1: EOSLIB_SERIALIZE_EXT backward-compat & permissionless regproducer gate
// ----------------------------------------------------------------------------
void test_legacy_deser_and_permissionless_regproducer() {
    reset_chain_state();

    // 1a. Pack pre-upgrade `producer_info` (11 fields, NO `approved` byte) and unpack as new `producer_info`
    legacy_producer_info legacy{};
    legacy.owner             = "spadebp11111"_n;
    legacy.classical_key     = make_classical_key(1U);
    legacy.pq_block_key      = make_pq_block_key(1U);
    legacy.url               = "https://bp1.sp8de.com";
    legacy.location          = 111U;
    legacy.is_active         = true;
    legacy.has_finkey        = true;
    legacy.has_pq_finkey     = true;
    legacy.finalizer_bls_96b = make_bls_pk(1U);
    legacy.pq_raw_pk_1952b   = make_mldsa_pk(1U);
    legacy.total_votes       = 42000ULL;

    const std::vector<char> legacy_bytes = eosio::pack(legacy);
    const producer_info upgraded_from_legacy = eosio::unpack<producer_info>(legacy_bytes);
    eosio::check(upgraded_from_legacy.owner == legacy.owner, "legacy owner mismatch");
    eosio::check(upgraded_from_legacy.is_active, "legacy is_active mismatch");
    eosio::check(upgraded_from_legacy.has_pq_finkey, "legacy has_pq_finkey mismatch");
    eosio::check(upgraded_from_legacy.total_votes == 42000ULL, "legacy total_votes mismatch");
    eosio::check(!upgraded_from_legacy.approved, "pre-upgrade row MUST deserialize with approved == false");

    // 1b. Post-upgrade `producer_info` with `approved == true` round-trips cleanly
    producer_info post_upgrade = upgraded_from_legacy;
    post_upgrade.approved      = true;
    const std::vector<char> post_bytes = eosio::pack(post_upgrade);
    eosio::check(post_bytes.size() == legacy_bytes.size() + 1U, "expected +1 byte for trailing bool approved");
    const producer_info post_roundtrip = eosio::unpack<producer_info>(post_bytes);
    eosio::check(post_roundtrip.approved, "post-upgrade approved == true must round-trip");

    // 1c. Bootstrap 3 approved producers, activate Savanna, then test permissionless `regproducer`
    const eosio::name sys_acct = "eosio"_n;
    quantelope_system_contract sys_c(sys_acct, sys_acct);
    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPX_SYMBOL);

    const eosio::name bp1 = "spadebp11111"_n;
    const eosio::name bp2 = "spadebp22222"_n;
    const eosio::name bp3 = "spadebp33333"_n;
    register_full_pq_producer(sys_c, bp1, 1U);
    register_full_pq_producer(sys_c, bp2, 2U);
    register_full_pq_producer(sys_c, bp3, 3U);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.approveprod(bp1, true);
    sys_c.approveprod(bp2, true);
    sys_c.approveprod(bp3, true);
    sys_c.switchtosvnn();
    eosio::check(eosio::test_intrinsics_state::pushed_producer_schedules().size() == 1U,
                 "switchtosvnn must push initial schedule");

    // Permissionless sybil registers while savanna_active == true
    const eosio::name sybil = "sybilattack1"_n;
    register_full_pq_producer(sys_c, sybil, 99U);

    producers_table prods(sys_acct, sys_acct.value);
    auto sit = prods.find(sybil.value);
    eosio::check(sit != prods.end(), "sybil row should exist");
    eosio::check(sit->is_active, "sybil is_active");
    eosio::check(!sit->approved, "permissionless regproducer MUST land with approved == false");
    eosio::check(eosio::test_intrinsics_state::pushed_producer_schedules().size() == 1U,
                 "unapproved regproducer/regpqfinkey MUST NOT trigger schedule push");

    // Verify unstaked voter is rejected (HIGH-01), proxy check uses updated message, and voting for unapproved producer fails
    const eosio::name voter = "t1voter11111"_n;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(voter);
    eosio::check(expect_throws_containing([&]() {
        sys_c.voteproducer(voter, "someproxy111"_n, {bp1});
    }, "voting proxies disabled"), "proxy voting must fail with 'voting proxies disabled'");
    eosio::check(expect_throws_containing([&]() {
        sys_c.voteproducer(voter, eosio::name(0ULL), {bp1});
    }, "delegatebw"), "[HIGH-01] unstaked voter must be rejected by voteproducer");
    sys_c.delegatebw(voter, voter, eosio::asset(10000LL, SPX_SYMBOL), eosio::asset(10000LL, SPX_SYMBOL), false);
    eosio::check(expect_throws([&]() {
        sys_c.voteproducer(voter, eosio::name(0ULL), {sybil});
    }), "voting for unapproved producer must fail");

    // Verify re-calling regproducer on an approved producer preserves `approved == true`
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bp1);
    sys_c.regproducer(bp1, make_classical_key(11U), make_pq_block_key(11U), "https://bp1-rot.sp8de.com", 222U);
    auto b1_it = prods.find(bp1.value);
    eosio::check(b1_it != prods.end() && b1_it->approved, "regproducer key rotation must preserve approved == true");
    eosio::check(eosio::test_intrinsics_state::pushed_producer_schedules().size() == 2U,
                 "approved active PQ producer key update should push updated schedule");

    // Confirm sybil is absent from latest pushed schedule & finalizer policy
    const auto latest_sched = eosio::unpack<std::vector<wire_producer_authority>>(
        eosio::test_intrinsics_state::pushed_producer_schedules().back()
    );
    const auto latest_fin = eosio::unpack<wire_finalizer_policy>(
        eosio::test_intrinsics_state::pushed_finalizer_policies().back()
    );
    eosio::check(latest_sched.size() == 3U && latest_fin.finalizers.size() == 3U,
                 "schedule and finalizers must contain only the 3 approved BPs");
    for (const auto& pa : latest_sched) {
        eosio::check(pa.producer_name != sybil, "sybil must never enter producer schedule");
    }
}

// ----------------------------------------------------------------------------
// Test 2: Authority checks on `approveprod` and `rmvproducer`
// ----------------------------------------------------------------------------
void test_auth_checks() {
    reset_chain_state();

    const eosio::name sys_acct = "eosio"_n;
    const eosio::name prod1    = "spadebp11111"_n;
    const eosio::name attacker = "attacker1111"_n;

    quantelope_system_contract sys_c(sys_acct, sys_acct);
    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPX_SYMBOL);

    register_full_pq_producer(sys_c, prod1, 1U);

    // Producer self-approval fails
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(prod1);
    eosio::check(expect_throws([&]() {
        sys_c.approveprod(prod1, true);
    }), "producer self-approveprod must throw");
    eosio::check(expect_throws([&]() {
        sys_c.rmvproducer(prod1);
    }), "producer self-rmvproducer must throw");

    // Third-party attacker fails
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(attacker);
    eosio::check(expect_throws([&]() {
        sys_c.approveprod(prod1, true);
    }), "attacker approveprod must throw");
    eosio::check(expect_throws([&]() {
        sys_c.rmvproducer(prod1);
    }), "attacker rmvproducer must throw");

    // Unregistered producer fails even with eosio auth
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    eosio::check(expect_throws([&]() {
        sys_c.approveprod("missingprod1"_n, true);
    }), "approveprod on unregistered producer must throw");
    eosio::check(expect_throws([&]() {
        sys_c.rmvproducer("missingprod1"_n);
    }), "rmvproducer on unregistered producer must throw");
}

// ----------------------------------------------------------------------------
// Test 3: Bootstrap 1 -> 2 -> 3 non-deadlock & rmvproducer immediate eviction
// ----------------------------------------------------------------------------
void test_bootstrap_non_deadlock_and_rmvproducer() {
    reset_chain_state();

    const eosio::name sys_acct = "eosio"_n;
    quantelope_system_contract sys_c(sys_acct, sys_acct);
    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPX_SYMBOL);

    // Simulate post-setcode live Savanna state where pre-upgrade rows all have approved == false
    {
        global_state_singleton g_sgt(sys_acct, sys_acct.value);
        global_state st = g_sgt.get();
        st.savanna_active    = true;
        st.policy_generation = 1ULL;
        g_sgt.set(st, sys_acct);
    }

    const eosio::name bp1 = "spadebp11111"_n;
    const eosio::name bp2 = "spadebp22222"_n;
    const eosio::name bp3 = "spadebp33333"_n;
    const eosio::name bp4 = "spadebp44444"_n;
    register_full_pq_producer(sys_c, bp1, 1U);
    register_full_pq_producer(sys_c, bp2, 2U);
    register_full_pq_producer(sys_c, bp3, 3U);
    register_full_pq_producer(sys_c, bp4, 4U);

    eosio::check(eosio::test_intrinsics_state::pushed_producer_schedules().empty(),
                 "no schedules pushed while 0 approved");

    // 1st and 2nd approvals MUST succeed without deadlocking on `candidates.size() >= 3`
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.approveprod(bp1, true);
    eosio::check(eosio::test_intrinsics_state::pushed_producer_schedules().empty(),
                 "1st approval must not push schedule prematurely");

    sys_c.approveprod(bp2, true);
    eosio::check(eosio::test_intrinsics_state::pushed_producer_schedules().empty(),
                 "2nd approval must not push schedule prematurely");

    // 3rd approval admits all 3 into schedule & finalizer policy immediately
    sys_c.approveprod(bp3, true);
    eosio::check(eosio::test_intrinsics_state::pushed_producer_schedules().size() == 1U,
                 "3rd approval must push schedule");
    eosio::check(eosio::test_intrinsics_state::pushed_finalizer_policies().size() == 1U,
                 "3rd approval must push finalizer policy");

    // Cannot rmvproducer when it would drop below 3 active approved PQ finalizers
    eosio::check(expect_throws([&]() {
        sys_c.rmvproducer(bp3);
    }), "rmvproducer must reject dropping below 3 active approved PQ finalizers");

    producers_table prods(sys_acct, sys_acct.value);
    eosio::check(prods.find(bp3.value)->is_active && prods.find(bp3.value)->approved,
                 "bp3 must remain active and approved after rejected removal");

    // Approve 4th producer -> schedule expands to 4
    sys_c.approveprod(bp4, true);
    eosio::check(eosio::test_intrinsics_state::pushed_producer_schedules().size() == 2U,
                 "4th approval must push updated schedule");
    {
        const auto sched4 = eosio::unpack<std::vector<wire_producer_authority>>(
            eosio::test_intrinsics_state::pushed_producer_schedules().back()
        );
        eosio::check(sched4.size() == 4U, "expected 4 producers in schedule");
    }

    // Now rmvproducer(bp4) succeeds and evicts bp4 immediately
    sys_c.rmvproducer(bp4);
    auto b4_it = prods.find(bp4.value);
    eosio::check(!b4_it->is_active && !b4_it->approved, "rmvproducer must set is_active=false and approved=false");
    eosio::check(eosio::test_intrinsics_state::pushed_producer_schedules().size() == 3U,
                 "rmvproducer must immediately push evicted schedule");
    {
        const auto sched3 = eosio::unpack<std::vector<wire_producer_authority>>(
            eosio::test_intrinsics_state::pushed_producer_schedules().back()
        );
        const auto fin3 = eosio::unpack<wire_finalizer_policy>(
            eosio::test_intrinsics_state::pushed_finalizer_policies().back()
        );
        eosio::check(sched3.size() == 3U && fin3.finalizers.size() == 3U,
                     "evicted producer must be absent from schedule & finalizer policy");
        for (const auto& pa : sched3) {
            eosio::check(pa.producer_name != bp4, "bp4 must be evicted from schedule");
        }
    }
}

// ----------------------------------------------------------------------------
// Test 4: > 7 approved producers cap schedule & finalizers at MAX_FINALIZERS=7
// ----------------------------------------------------------------------------
void test_max_finalizers_cap_7() {
    reset_chain_state();

    const eosio::name sys_acct = "eosio"_n;
    quantelope_system_contract sys_c(sys_acct, sys_acct);
    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPX_SYMBOL);

    const std::array<eosio::name, 9> names = {
        "prod11111111"_n, "prod22222222"_n, "prod33333333"_n,
        "prod44444444"_n, "prod55555555"_n, "prodaaaaaaa1"_n,
        "prodbbbbbbb2"_n, "prodccccccc3"_n, "prodddddddd4"_n
    };

    for (size_t i = 0U; i < names.size(); ++i) {
        register_full_pq_producer(sys_c, names[i], static_cast<uint8_t>(10U + i));
    }

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    for (const auto& n : names) {
        sys_c.approveprod(n, true);
    }

    // Give higher votes to names[2..8] (7 producers) so names[0] and names[1] have 0 votes
    for (size_t i = 2U; i < names.size(); ++i) {
        const eosio::name voter = eosio::name(eosio::name("voteraaaaaa1"_n).value + i);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(voter);
        sys_c.delegatebw(voter, voter, eosio::asset(static_cast<int64_t>((i + 1U) * 10000LL), SPX_SYMBOL),
                         eosio::asset(0LL, SPX_SYMBOL), false);
        sys_c.voteproducer(voter, eosio::name(0ULL), {names[i]});
    }

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.switchtosvnn();

    const auto sched = eosio::unpack<std::vector<wire_producer_authority>>(
        eosio::test_intrinsics_state::pushed_producer_schedules().back()
    );
    const auto fin = eosio::unpack<wire_finalizer_policy>(
        eosio::test_intrinsics_state::pushed_finalizer_policies().back()
    );

    eosio::check(sched.size() == MAX_FINALIZERS && MAX_FINALIZERS == 7U,
                 "producer schedule must be capped at MAX_FINALIZERS = 7");
    eosio::check(fin.finalizers.size() == MAX_FINALIZERS,
                 "finalizer policy must be capped at MAX_FINALIZERS = 7");
    eosio::check(fin.threshold == 5ULL, "7 equal-weight finalizers must have 2/3+1 = 5 threshold");

    for (const auto& pa : sched) {
        eosio::check(pa.producer_name != names[0] && pa.producer_name != names[1],
                     "lowest-voted producers must be excluded by MAX_FINALIZERS = 7 cap");
    }
}

// ----------------------------------------------------------------------------
// Test 5: buyrambytes cap (1 MiB) and 4,SPX fee transfer
// ----------------------------------------------------------------------------
void test_buyrambytes_cap_and_fee() {
    reset_chain_state();

    const eosio::name sys_acct = "eosio"_n;
    const eosio::name alice    = "alice1111111"_n;
    const eosio::name bob      = "bob111111111"_n;
    quantelope_system_contract sys_c(sys_acct, sys_acct);

    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPX_SYMBOL);

    // Reject 0 bytes and > MAX_BUYRAMBYTES_PER_TX (1048576)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice);
    eosio::check(expect_throws([&]() {
        sys_c.buyrambytes(alice, bob, 0U);
    }), "buyrambytes(0) must throw");
    eosio::check(expect_throws([&]() {
        sys_c.buyrambytes(alice, bob, MAX_BUYRAMBYTES_PER_TX + 1U);
    }), "buyrambytes(> 1048576) must throw");

    // Non-`eosio` payer buying 1 byte -> rounds up to 1 KiB -> charges 100 units (0.0100 SPAX/SPX)
    // Split 80% (80 units) to qrandom.para ("ramfee_bp_pool") + 20% (20 units) to eosio.rex ("ramfee_rex_pool")
    eosio::test_env::clear_dispatched_actions();
    sys_c.buyrambytes(alice, bob, 1U);
    eosio::check(eosio::test_intrinsics_state::resource_limits()[bob.value].ram_bytes == 65537LL,
                 "bob RAM must increase by 1 byte");
    eosio::check(eosio::test_env::dispatched_actions().size() == 2U,
                 "non-eosio buyrambytes must dispatch 2 inline transfers (80% qrandom.para + 20% eosio.rex)");
    {
        const auto& act0 = eosio::test_env::dispatched_actions()[0];
        const auto& act1 = eosio::test_env::dispatched_actions()[1];
        eosio::check(act0.account == "eosio.token"_n && act0.act_name == "transfer"_n, "expected eosio.token::transfer");
        eosio::check(act1.account == "eosio.token"_n && act1.act_name == "transfer"_n, "expected eosio.token::transfer");
        const auto tr0 = eosio::unpack<unpacked_transfer>(act0.packed_args);
        const auto tr1 = eosio::unpack<unpacked_transfer>(act1.packed_args);
        eosio::check(tr0.from == alice && tr0.to == "qrandom.para"_n && tr0.memo == "ramfee_bp_pool", "expected 80% -> qrandom.para");
        eosio::check(tr0.quantity == eosio::asset(80LL, SPX_SYMBOL), "expected 80% = 0.0080 for 1 KiB");
        eosio::check(tr1.from == alice && tr1.to == "eosio.rex"_n && tr1.memo == "ramfee_rex_pool", "expected 20% -> eosio.rex");
        eosio::check(tr1.quantity == eosio::asset(20LL, SPX_SYMBOL), "expected 20% = 0.0020 for 1 KiB");
    }

    // Non-`eosio` payer buying exact cap (1048576 bytes = 1024 KiB) -> charges 102400 units (80/20 split)
    eosio::test_env::clear_dispatched_actions();
    sys_c.buyrambytes(alice, bob, MAX_BUYRAMBYTES_PER_TX);
    eosio::check(eosio::test_intrinsics_state::resource_limits()[bob.value].ram_bytes == 65537LL + 1048576LL,
                 "bob RAM must increase by 1 MiB");
    eosio::check(eosio::test_env::dispatched_actions().size() == 2U,
                 "expected 2 inline transfers at 1 MiB cap");
    {
        const auto tr0 = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[0].packed_args);
        const auto tr1 = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[1].packed_args);
        eosio::check(tr0.quantity == eosio::asset(81920LL, SPX_SYMBOL), "expected 80% = 8.1920 for 1024 KiB");
        eosio::check(tr1.quantity == eosio::asset(20480LL, SPX_SYMBOL), "expected 20% = 2.0480 for 1024 KiB");
    }

    // `eosio` (get_self()) buying RAM emits zero SPX transfer
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    eosio::test_env::clear_dispatched_actions();
    sys_c.buyrambytes(sys_acct, bob, 4096U);
    eosio::check(eosio::test_env::dispatched_actions().empty(),
                 "eosio self-buyrambytes must not emit eosio.token::transfer");
}

// ----------------------------------------------------------------------------
// Test 6 (Regression): approveprod(p, false) must not silently desync < 3 BPs
// ----------------------------------------------------------------------------
void test_approveprod_revoke_cannot_desync_below_3() {
    reset_chain_state();

    const eosio::name sys_acct = "eosio"_n;
    quantelope_system_contract sys_c(sys_acct, sys_acct);
    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPX_SYMBOL);

    const eosio::name bp1 = "spadebp11111"_n;
    const eosio::name bp2 = "spadebp22222"_n;
    const eosio::name bp3 = "spadebp33333"_n;
    register_full_pq_producer(sys_c, bp1, 1U);
    register_full_pq_producer(sys_c, bp2, 2U);
    register_full_pq_producer(sys_c, bp3, 3U);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.approveprod(bp1, true);
    sys_c.approveprod(bp2, true);
    sys_c.approveprod(bp3, true);
    sys_c.switchtosvnn();

    // Revoking bp1 when only 3 eligible producers exist must fail closed (like rmvproducer)
    // rather than setting bp1.approved=false while leaving bp1 in the active Savanna schedule.
    eosio::check(expect_throws([&]() {
        sys_c.approveprod(bp1, false);
    }), "approveprod(bp1, false) must throw rather than leaving < 3 approved BPs with stale active schedule");
}

// ----------------------------------------------------------------------------
// Test 7: migratesym (global.core_symbol + delband scopes -> 4,SPAX) & buyram
// ----------------------------------------------------------------------------
void test_migratesym_delband_and_spax_delegatebw() {
    reset_chain_state();

    const eosio::name sys_acct = "eosio"_n;
    const eosio::name voter1   = "voter1111111"_n;
    const eosio::name voter2   = "voter2222222"_n;
    quantelope_system_contract sys_c(sys_acct, sys_acct);

    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPX_SYMBOL);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(voter1);
    sys_c.delegatebw(voter1, voter1, eosio::asset(100000LL, SPX_SYMBOL), eosio::asset(400000LL, SPX_SYMBOL), false);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(voter2);
    sys_c.delegatebw(voter2, voter2, eosio::asset(100000LL, SPX_SYMBOL), eosio::asset(400000LL, SPX_SYMBOL), false);

    // Non-self caller cannot invoke migratesym
    eosio::check(expect_throws([&]() {
        sys_c.migratesym({voter1, voter2});
    }), "migratesym must require get_self()");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.migratesym({voter1, voter2});

    global_state_singleton g_sgt(sys_acct, sys_acct.value);
    eosio::check(g_sgt.get().core_symbol == SPAX_SYMBOL, "global.core_symbol must migrate to 4,SPAX");

    del_bandwidth_table d1(sys_acct, voter1.value);
    auto r1 = d1.find(voter1.value);
    eosio::check(r1 != d1.end() && r1->net_weight == eosio::asset(100000LL, SPAX_SYMBOL) &&
                 r1->cpu_weight == eosio::asset(400000LL, SPAX_SYMBOL), "voter1 delband must migrate to 4,SPAX");

    // Additional delegatebw in 4,SPAX now succeeds cleanly
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(voter1);
    sys_c.delegatebw(voter1, voter1, eosio::asset(50000LL, SPAX_SYMBOL), eosio::asset(50000LL, SPAX_SYMBOL), false);
    r1 = d1.find(voter1.value);
    eosio::check(r1->net_weight == eosio::asset(150000LL, SPAX_SYMBOL) &&
                 r1->cpu_weight == eosio::asset(450000LL, SPAX_SYMBOL), "post-migration SPAX delegatebw failed");

    // buyram in 4,SPAX splits 80/20
    eosio::test_env::clear_dispatched_actions();
    sys_c.buyram(voter1, voter2, eosio::asset(10000LL, SPAX_SYMBOL)); // 1.0000 SPAX -> 100 KiB
    eosio::check(eosio::test_env::dispatched_actions().size() == 2U, "buyram must emit 80/20 inline transfers");
    const auto tr0 = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[0].packed_args);
    const auto tr1 = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[1].packed_args);
    eosio::check(tr0.quantity == eosio::asset(8000LL, SPAX_SYMBOL) && tr0.to == "qrandom.para"_n, "buyram 80% mismatch");
    eosio::check(tr1.quantity == eosio::asset(2000LL, SPAX_SYMBOL) && tr1.to == "eosio.rex"_n && tr1.memo == "ramfee_rex_pool", "buyram 20% mismatch");
}

// ----------------------------------------------------------------------------
// Test 8: HIGH-01 (`delegatebw` -> `voteproducer` vote-wipe bug + overflow) & MED-06 (`regfinkey` PQ gate)
// ----------------------------------------------------------------------------
void test_high01_delegatebw_vote_sync_and_med06_regfinkey_pq_gate() {
    reset_chain_state();

    const eosio::name sys_acct = "eosio"_n;
    const eosio::name bp1      = "spadebp11111"_n;
    const eosio::name bp2      = "spadebp22222"_n;
    const eosio::name bp3      = "spadebp33333"_n;
    const eosio::name honest_v = "honestvoter1"_n;
    const eosio::name whale_v  = "whalevoter11"_n;

    quantelope_system_contract sys_c(sys_acct, sys_acct);
    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPAX_SYMBOL);

    register_full_pq_producer(sys_c, bp1, 1U);
    register_full_pq_producer(sys_c, bp2, 2U);
    register_full_pq_producer(sys_c, bp3, 3U);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.approveprod(bp1, true);
    sys_c.approveprod(bp2, true);
    sys_c.approveprod(bp3, true);
    sys_c.switchtosvnn();

    // MED-06: Once savanna_active / has_pq_finkey is set, legacy `regfinkey` MUST reject!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bp1);
    eosio::check(expect_throws_containing([&]() {
        sys_c.regfinkey(bp1, std::vector<uint8_t>(BLS_G1_AFFINE_BYTES, 0x42U), {0x01U, 0x02U});
    }, "use regpqfinkey"), "[MED-06] regfinkey must reject once PQ finalizer keys / Savanna are active");

    // HIGH-01: Overflow guard on stake_net + stake_cpu
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(honest_v);
    eosio::check(expect_throws([&]() {
        sys_c.delegatebw(
            honest_v, honest_v,
            eosio::asset(eosio::asset::max_amount, SPAX_SYMBOL),
            eosio::asset(1LL, SPAX_SYMBOL),
            false
        );
    }), "[HIGH-01] delegatebw net + cpu > asset::max_amount must revert");

    // HIGH-01 Vote-Wipe Regression:
    //   1. honest_v stakes 100.0000 SPAX (1,000,000) and votes for bp1 -> bp1.total_votes == 1,000,000
    //   2. whale_v stakes 10.0000 SPAX (100,000) and votes for bp1 -> bp1.total_votes == 1,100,000
    //   3. whale_v delegates ANOTHER 500.0000 SPAX (5,000,000) -> bp1.total_votes MUST immediately rise to 6,100,000!
    //   4. whale_v switches vote from bp1 to bp2 -> bp1.total_votes MUST equal honest_v's 1,000,000 (NOT wiped to 0!)
    sys_c.delegatebw(honest_v, honest_v, eosio::asset(500000LL, SPAX_SYMBOL), eosio::asset(500000LL, SPAX_SYMBOL), false);
    sys_c.voteproducer(honest_v, eosio::name(0ULL), {bp1});

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(whale_v);
    sys_c.delegatebw(whale_v, whale_v, eosio::asset(50000LL, SPAX_SYMBOL), eosio::asset(50000LL, SPAX_SYMBOL), false);
    sys_c.voteproducer(whale_v, eosio::name(0ULL), {bp1});

    producers_table prods(sys_acct, sys_acct.value);
    eosio::check(prods.get(bp1.value).total_votes == 1100000ULL, "[HIGH-01] initial combined votes must be 1,100,000");

    sys_c.delegatebw(whale_v, whale_v, eosio::asset(2500000LL, SPAX_SYMBOL), eosio::asset(2500000LL, SPAX_SYMBOL), false);
    eosio::check(prods.get(bp1.value).total_votes == 6100000ULL,
                 "[HIGH-01] delegatebw on active voter must increment voted producer total_votes");

    sys_c.voteproducer(whale_v, eosio::name(0ULL), {bp2});
    eosio::check(prods.get(bp1.value).total_votes == 1000000ULL,
                 "[HIGH-01] whale switching vote must preserve honest_v's 1,000,000 votes on bp1 (zero vote-wipe)");
    eosio::check(prods.get(bp2.value).total_votes == 5100000ULL,
                 "[HIGH-01] whale switching vote must credit full 5,100,000 votes to bp2");
}

// ----------------------------------------------------------------------------
// Test 9: Wave 1 Validator SPAX Own-Bond Gate, Operator-Group Diversity Cap & Slashing (#15, #16)
// ----------------------------------------------------------------------------
void test_wave1_validator_bond_group_cap_and_slashing() {
    reset_chain_state();

    const eosio::name sys_acct = "eosio"_n;
    const eosio::name bp1      = "spadebp11111"_n;
    const eosio::name bp2      = "spadebp22222"_n;
    const eosio::name bp3      = "spadebp33333"_n;
    const eosio::name ext1     = "epaceval1111"_n;
    const eosio::name ext2     = "epaceval2222"_n;
    const eosio::name ext3     = "epaceval3333"_n;

    quantelope_system_contract sys_c(sys_acct, sys_acct);
    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPAX_SYMBOL);

    register_full_pq_producer(sys_c, bp1, 1U);
    register_full_pq_producer(sys_c, bp2, 2U);
    register_full_pq_producer(sys_c, bp3, 3U);
    register_full_pq_producer(sys_c, ext1, 4U);
    register_full_pq_producer(sys_c, ext2, 5U);
    register_full_pq_producer(sys_c, ext3, 6U);

    // Unapproved external producers tag themselves into shared host group `epace.group`
    for (const auto& ep : {ext1, ext2, ext3}) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(ep);
        sys_c.setprodgroup(ep, ep, "epace.group"_n);
    }

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.approveprod(bp1, true);
    sys_c.approveprod(bp2, true);
    sys_c.approveprod(bp3, true);
    sys_c.switchtosvnn();

    // Enabling 100,000 SPAX bond gate while 0 BPs hold bond MUST revert (anti-brick safety!)
    eosio::check(expect_throws_containing([&]() {
        sys_c.setvalgate(true, 1000000000LL, true, 1U);
    }, "below 3"), "[WAVE1] setvalgate must refuse to drop active finalizers below 3");

    // Approved producer cannot self-reassign operator_group_id without eosio authority
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bp1);
    eosio::check(expect_throws([&]() {
        sys_c.setprodgroup(bp1, bp1, "sneakygroup1"_n);
    }), "[WAVE1] approved producer self-setprodgroup must revert");

    // Bond bp1, bp2, bp3, ext1, ext2 with 100,000.0000 SPAX each; leave ext3 under-bonded (50 SPAX)
    for (const auto& bonded : {bp1, bp2, bp3, ext1, ext2}) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(bonded);
        sys_c.delegatebw(bonded, bonded, eosio::asset(500000000LL, SPAX_SYMBOL), eosio::asset(500000000LL, SPAX_SYMBOL), false);
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(ext3);
    sys_c.delegatebw(ext3, ext3, eosio::asset(250000LL, SPAX_SYMBOL), eosio::asset(250000LL, SPAX_SYMBOL), false);

    // Enable 100,000 SPAX own-bond gate + max 1 active finalizer per operator_group_id, and approve ext1..3
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.setvalgate(true, 1000000000LL, true, 1U);
    sys_c.approveprod(ext1, true);
    sys_c.approveprod(ext2, true);
    sys_c.approveprod(ext3, true);

    // Active schedule MUST contain exactly 4 finalizers (bp1, bp2, bp3 + 1 from epace.group = ext1;
    // ext2 is capped by epace.group max=1, and ext3 is excluded by <100k SPAX bond!)
    {
        const auto sched = eosio::unpack<std::vector<wire_producer_authority>>(
            eosio::test_intrinsics_state::pushed_producer_schedules().back()
        );
        const auto fin = eosio::unpack<wire_finalizer_policy>(
            eosio::test_intrinsics_state::pushed_finalizer_policies().back()
        );
        eosio::check(sched.size() == 4U && fin.finalizers.size() == 4U && fin.threshold == 3ULL,
                     "[WAVE1] single-host 3-VM group cap must bound active schedule to N=4 (threshold=3)");
        size_t epace_cnt = 0U;
        for (const auto& pa : sched) {
            if (pa.producer_name == ext1 || pa.producer_name == ext2 || pa.producer_name == ext3) {
                ++epace_cnt;
                eosio::check(pa.producer_name == ext1, "[WAVE1] highest-priority bonded group member ext1 expected");
            }
        }
        eosio::check(epace_cnt == 1U, "[WAVE1] exactly 1 validator from epace.group may be active at cap=1");
    }

    // Slashing ext1 automatically promotes bonded standby ext2 from epace.group while keeping under-bonded ext3 out!
    sys_c.slashprod(ext1, true);
    {
        const auto sched = eosio::unpack<std::vector<wire_producer_authority>>(
            eosio::test_intrinsics_state::pushed_producer_schedules().back()
        );
        bool saw_ext1 = false;
        bool saw_ext2 = false;
        bool saw_ext3 = false;
        for (const auto& pa : sched) {
            if (pa.producer_name == ext1) saw_ext1 = true;
            if (pa.producer_name == ext2) saw_ext2 = true;
            if (pa.producer_name == ext3) saw_ext3 = true;
        }
        eosio::check(!saw_ext1 && saw_ext2 && !saw_ext3 && sched.size() == 4U,
                     "[WAVE1] slashing ext1 must evict ext1, promote bonded standby ext2, and keep under-bonded ext3 excluded");
        eosio::check(expect_throws([&]() {
            sys_c.approveprod(ext1, true);
        }), "[WAVE1] re-approving slashed producer without unslashing must revert");
    }
}

std::vector<uint8_t> make_mock_valid_bls_pop_192b(const std::vector<uint8_t>& pk_96b) {
    // Compute the exact `hashed_g2` produced by XMD:SHA-256 + host mock `env_bls_fp_mod/g2_map/g2_add`
    static constexpr char   BLS_POP_DST[44] = "BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    static constexpr size_t BLS_POP_DST_LEN = 43U;
    uint8_t b0_in[64U + BLS_G1_AFFINE_BYTES + 3U + BLS_POP_DST_LEN + 1U] = {0U};
    std::memcpy(b0_in + 64U, pk_96b.data(), BLS_G1_AFFINE_BYTES);
    b0_in[64U + BLS_G1_AFFINE_BYTES + 0U] = 0x01U;
    std::memcpy(b0_in + 64U + BLS_G1_AFFINE_BYTES + 3U, BLS_POP_DST, BLS_POP_DST_LEN);
    b0_in[64U + BLS_G1_AFFINE_BYTES + 3U + BLS_POP_DST_LEN] = static_cast<uint8_t>(BLS_POP_DST_LEN);
    const eosio::checksum256 b0 = eosio::sha256(reinterpret_cast<const char*>(b0_in), static_cast<uint32_t>(sizeof(b0_in)));

    uint8_t uniform_bytes[256] = {0U};
    uint8_t prev_bi[32] = {0U};
    for (unsigned i = 1U; i <= 8U; ++i) {
        uint8_t bi_in[32U + 1U + BLS_POP_DST_LEN + 1U];
        for (size_t j = 0U; j < 32U; ++j) {
            bi_in[j] = static_cast<uint8_t>(b0.bytes[j] ^ prev_bi[j]);
        }
        bi_in[32U] = static_cast<uint8_t>(i);
        std::memcpy(bi_in + 33U, BLS_POP_DST, BLS_POP_DST_LEN);
        bi_in[33U + BLS_POP_DST_LEN] = static_cast<uint8_t>(BLS_POP_DST_LEN);
        const eosio::checksum256 bi = eosio::sha256(reinterpret_cast<const char*>(bi_in), static_cast<uint32_t>(sizeof(bi_in)));
        std::memcpy(prev_bi, bi.bytes.data(), 32U);
        std::memcpy(uniform_bytes + (i - 1U) * 32U, bi.bytes.data(), 32U);
    }

    uint8_t fp_elems[4][48] = {};
    for (size_t k = 0U; k < 4U; ++k) {
        uint8_t le_64[64];
        for (size_t j = 0U; j < 64U; ++j) {
            le_64[j] = uniform_bytes[k * 64U + (63U - j)];
        }
        (void)eosio::intrinsics::env_bls_fp_mod(reinterpret_cast<const char*>(le_64), 64U, reinterpret_cast<char*>(fp_elems[k]), 48U);
    }
    uint8_t fp2_u0[96];
    uint8_t fp2_u1[96];
    std::memcpy(fp2_u0, fp_elems[0], 48U);
    std::memcpy(fp2_u0 + 48U, fp_elems[1], 48U);
    std::memcpy(fp2_u1, fp_elems[2], 48U);
    std::memcpy(fp2_u1 + 48U, fp_elems[3], 48U);

    uint8_t g2_p[BLS_G2_AFFINE_BYTES];
    uint8_t g2_q[BLS_G2_AFFINE_BYTES];
    uint8_t hashed_g2[BLS_G2_AFFINE_BYTES];
    (void)eosio::intrinsics::env_bls_g2_map(reinterpret_cast<const char*>(fp2_u0), 96U, reinterpret_cast<char*>(g2_p), 192U);
    (void)eosio::intrinsics::env_bls_g2_map(reinterpret_cast<const char*>(fp2_u1), 96U, reinterpret_cast<char*>(g2_q), 192U);
    (void)eosio::intrinsics::env_bls_g2_add(reinterpret_cast<const char*>(g2_p), 192U, reinterpret_cast<const char*>(g2_q), 192U, reinterpret_cast<char*>(hashed_g2), 192U);

    std::vector<uint8_t> sig(BLS_G2_AFFINE_BYTES, 0x55U);
    for (size_t i = 0U; i < 96U; ++i) {
        sig[i] = static_cast<uint8_t>(pk_96b[i] ^ hashed_g2[i]);
    }
    return sig;
}

// ----------------------------------------------------------------------------
// Test 10: 72-hour `undelegatebw` + `refund`, vote weight decrement & `valgate` own-bond floor (#15 §4, #16)
// ----------------------------------------------------------------------------
void test_undelegatebw_72h_refund_and_valgate_floor() {
    reset_chain_state();
    eosio::test_env::mock_now_sec() = 1798000000U;

    const eosio::name sys_acct = "eosio"_n;
    const eosio::name bp1      = "spadebp11111"_n;
    const eosio::name bp2      = "spadebp22222"_n;
    const eosio::name bp3      = "spadebp33333"_n;
    const eosio::name ext1     = "epaceval1111"_n;
    const eosio::name ext2     = "epaceval2222"_n;
    const eosio::name user1    = "unstaker1111"_n;

    quantelope_system_contract sys_c(sys_acct, sys_acct);
    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPAX_SYMBOL);

    register_full_pq_producer(sys_c, bp1, 1U);
    register_full_pq_producer(sys_c, bp2, 2U);
    register_full_pq_producer(sys_c, bp3, 3U);
    register_full_pq_producer(sys_c, ext1, 4U);
    register_full_pq_producer(sys_c, ext2, 5U);

    for (const auto& ep : {ext1, ext2}) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(ep);
        sys_c.setprodgroup(ep, ep, "epace.group"_n);
    }

    // Bond bp1..3 + ext1 with exact 100,000.0000 SPAX, and ext2 with 200,050.0000 SPAX (live epaceval2222 case!)
    for (const auto& p : {bp1, bp2, bp3, ext1}) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(p);
        sys_c.delegatebw(p, p, eosio::asset(500000000LL, SPAX_SYMBOL), eosio::asset(500000000LL, SPAX_SYMBOL), false);
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(ext2);
    sys_c.delegatebw(ext2, ext2, eosio::asset(1000100000LL, SPAX_SYMBOL), eosio::asset(1000400000LL, SPAX_SYMBOL), false);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.setvalgate(true, 1000000000LL, true, 1U);
    sys_c.approveprod(bp1, true);
    sys_c.approveprod(bp2, true);
    sys_c.approveprod(bp3, true);
    sys_c.approveprod(ext1, true);
    sys_c.approveprod(ext2, true);
    sys_c.switchtosvnn();

    // Active scheduled validator ext1 CANNOT unstake below 100,000.0000 SPAX own-bond!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(ext1);
    eosio::check(expect_throws_containing([&]() {
        sys_c.undelegatebw(ext1, ext1, eosio::asset(1LL, SPAX_SYMBOL), eosio::asset(0LL, SPAX_SYMBOL));
    }, "own-bond"), "active scheduled validator must not unstake below 100,000 SPAX own-bond");

    // Standby approved validator ext2 (200,050 SPAX) CAN unstake excess 100,000 SPAX -> 100,050 SPAX,
    // but CANNOT drop below 100,000.0000 SPAX while approved!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(ext2);
    sys_c.undelegatebw(ext2, ext2, eosio::asset(500000000LL, SPAX_SYMBOL), eosio::asset(500000000LL, SPAX_SYMBOL));
    voters_table voters(sys_acct, sys_acct.value);
    eosio::check(voters.get(ext2.value).staked == 1000500000LL, "ext2 remaining stake must be 100,050.0000 SPAX");
    eosio::check(expect_throws_containing([&]() {
        sys_c.undelegatebw(ext2, ext2, eosio::asset(500001LL, SPAX_SYMBOL), eosio::asset(0LL, SPAX_SYMBOL));
    }, "approved or slashed"), "approved standby validator must not unstake below 100,000 SPAX own-bond");

    // Slashing ext1 flips ext1.approved = false and prodmeta[ext1].slashed = true (promoting ext2),
    // and ext1 MUST STILL BE BLOCKED from unstaking its 100,000 SPAX bond while slashed!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.slashprod(ext1, true);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(ext1);
    eosio::check(expect_throws_containing([&]() {
        sys_c.undelegatebw(ext1, ext1, eosio::asset(1LL, SPAX_SYMBOL), eosio::asset(0LL, SPAX_SYMBOL));
    }, "approved or slashed"), "slashed validator must not unstake below 100,000 SPAX own-bond");

    // If ext2 is slashed while holding a matured pending refund, `refund(ext2)` is frozen until unslashed,
    // and once unslashed + rmvproducer'd, full unbond succeeds cleanly!
    eosio::test_env::mock_now_sec() += REFUND_DELAY_SEC + 10U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.slashprod(ext2, true);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(ext2);
    eosio::check(expect_throws_containing([&]() {
        sys_c.refund(ext2);
    }, "frozen while slashed"), "slashed validator pending refund must be frozen");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.slashprod(ext2, false);
    sys_c.rmvproducer(ext2);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(ext2);
    sys_c.refund(ext2);
    sys_c.undelegatebw(ext2, ext2, eosio::asset(500100000LL, SPAX_SYMBOL), eosio::asset(500400000LL, SPAX_SYMBOL));
    eosio::check(voters.get(ext2.value).staked == 0LL, "deactivated unslashed validator must unbond to 0 after rmvproducer");

    // Reset mock clock baseline for User1 72h timer accumulation checks
    eosio::test_env::mock_now_sec() = 1798000000U;

    // User1 stakes 1,000 SPAX, votes for bp1, partial-unstakes 400 SPAX, then unstakes remaining 600 SPAX (+100s later)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(user1);
    sys_c.delegatebw(user1, user1, eosio::asset(4000000LL, SPAX_SYMBOL), eosio::asset(6000000LL, SPAX_SYMBOL), false);
    sys_c.voteproducer(user1, eosio::name(0ULL), {bp1});
    producers_table prods(sys_acct, sys_acct.value);
    eosio::check(prods.get(bp1.value).total_votes == 10000000ULL, "bp1 must have 1,000.0000 SPAX votes");

    sys_c.undelegatebw(user1, user1, eosio::asset(1500000LL, SPAX_SYMBOL), eosio::asset(2500000LL, SPAX_SYMBOL));
    eosio::check(prods.get(bp1.value).total_votes == 6000000ULL, "undelegatebw must immediately decrement bp1 votes to 600 SPAX");

    // Early refund before 72h must throw
    eosio::test_env::mock_now_sec() += 100U;
    eosio::check(expect_throws_containing([&]() {
        sys_c.refund(user1);
    }, "72h"), "early refund before 72h must revert");

    // Second undelegatebw accumulates and resets 72h timer to new now_sec (1798000100) and erases empty delband row
    sys_c.undelegatebw(user1, user1, eosio::asset(2500000LL, SPAX_SYMBOL), eosio::asset(3500000LL, SPAX_SYMBOL));
    del_bandwidth_table del_u1(sys_acct, user1.value);
    eosio::check(del_u1.find(user1.value) == del_u1.end(), "zeroed delband row must be erased");
    eosio::check(prods.get(bp1.value).total_votes == 0ULL && voters.get(user1.value).staked == 0LL, "votes and staked must reach 0");

    // At 1798000000 + 259200 (100s short of reset timer), refund must STILL revert!
    eosio::test_env::mock_now_sec() = 1798000000U + REFUND_DELAY_SEC;
    eosio::check(expect_throws_containing([&]() {
        sys_c.refund(user1);
    }, "72h"), "accumulated undelegatebw must reset the 72h unbonding timer");

    // At exact maturity (1798000100 + 259200), refund erases row and transfers exact 1,000.0000 SPAX from eosio.stake -> user1
    eosio::test_env::mock_now_sec() = 1798000100U + REFUND_DELAY_SEC;
    eosio::test_env::clear_dispatched_actions();
    sys_c.refund(user1);

    refunds_table ref_u1(sys_acct, user1.value);
    eosio::check(ref_u1.find(user1.value) == ref_u1.end(), "refunds row must be erased before inline transfer");
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U, "refund must emit 1 inline transfer");
    const auto& act = eosio::test_env::dispatched_actions()[0];
    eosio::check(
        act.account == "eosio.token"_n && act.act_name == "transfer"_n &&
        act.perms.size() == 1U && act.perms[0].actor == "eosio.stake"_n && act.perms[0].permission == "active"_n,
        "refund must transfer with eosio.stake@active authority"
    );
    const auto tr = eosio::unpack<unpacked_transfer>(act.packed_args);
    eosio::check(
        tr.from == "eosio.stake"_n && tr.to == user1 &&
        tr.quantity == eosio::asset(10000000LL, SPAX_SYMBOL) && tr.memo == "unstake",
        "refund transfer payload mismatch"
    );

    // Replay of refund must fail (`refund request not found`)
    eosio::check(expect_throws_containing([&]() {
        sys_c.refund(user1);
    }, "not found"), "double refund must revert");
}

// ----------------------------------------------------------------------------
// Test 11: On-Chain BLS12-381 G2 Proof-of-Possession (`regpqfinkey2`) & Subgroup / Identity Guards (#15 §2.8)
// ----------------------------------------------------------------------------
void test_regpqfinkey2_bls_pop_and_subgroup_guards() {
    reset_chain_state();

    const eosio::name sys_acct = "eosio"_n;
    const eosio::name bp1      = "spadebp11111"_n;
    const eosio::name bp2      = "spadebp22222"_n;
    const eosio::name bp3      = "spadebp33333"_n;
    const eosio::name cand     = "newvalcand11"_n;

    quantelope_system_contract sys_c(sys_acct, sys_acct);
    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPAX_SYMBOL);

    register_full_pq_producer(sys_c, bp1, 1U);
    register_full_pq_producer(sys_c, bp2, 2U);
    register_full_pq_producer(sys_c, bp3, 3U);
    for (const auto& p : {bp1, bp2, bp3}) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(p);
        sys_c.delegatebw(p, p, eosio::asset(500000000LL, SPAX_SYMBOL), eosio::asset(500000000LL, SPAX_SYMBOL), false);
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.approveprod(bp1, true);
    sys_c.approveprod(bp2, true);
    sys_c.approveprod(bp3, true);
    sys_c.switchtosvnn();
    sys_c.setvalgate(true, 1000000000LL, true, 1U);

    // Candidate registers block keys
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(cand);
    sys_c.regproducer(cand, make_classical_key(77U), make_pq_block_key(77U), "https://cand.sp8de.test", 0U);

    const auto bls_pk  = make_bls_pk(77U);
    const auto bls_pop = make_mock_valid_bls_pop_192b(bls_pk);
    const auto pq_pk   = make_mldsa_pk(77U);
    const auto pq_pop  = make_mldsa_sig(77U);

    // 1. Legacy 4-arg `regpqfinkey` without BLS PoP MUST be rejected once `valgate.enforce_validator_bond` is active!
    eosio::check(expect_throws_containing([&]() {
        sys_c.regpqfinkey(cand, bls_pk, pq_pk, pq_pop);
    }, "regpqfinkey2"), "4-arg regpqfinkey without BLS PoP must be blocked when enforce_validator_bond is active");

    // 2. All-zero identity G1 pk or G2 sig MUST be rejected before pairing
    eosio::check(expect_throws_containing([&]() {
        sys_c.regpqfinkey2(cand, std::vector<uint8_t>(BLS_G1_AFFINE_BYTES, 0U), bls_pop, pq_pk, pq_pop);
    }, "identity"), "all-zero G1 identity key must be rejected");
    eosio::check(expect_throws_containing([&]() {
        sys_c.regpqfinkey2(cand, bls_pk, std::vector<uint8_t>(BLS_G2_AFFINE_BYTES, 0U), pq_pk, pq_pop);
    }, "identity"), "all-zero G2 identity PoP must be rejected");

    // 3. Non-subgroup torsion G1 or G2 points ([r]P != O) MUST be rejected
    eosio::test_intrinsics_state::bls_g1_subgroup_should_fail() = true;
    eosio::check(expect_throws_containing([&]() {
        sys_c.regpqfinkey2(cand, bls_pk, bls_pop, pq_pk, pq_pop);
    }, "subgroup"), "non-subgroup G1 point must be rejected");
    eosio::test_intrinsics_state::bls_g1_subgroup_should_fail() = false;

    eosio::test_intrinsics_state::bls_g2_subgroup_should_fail() = true;
    eosio::check(expect_throws_containing([&]() {
        sys_c.regpqfinkey2(cand, bls_pk, bls_pop, pq_pk, pq_pop);
    }, "subgroup"), "non-subgroup G2 point must be rejected");
    eosio::test_intrinsics_state::bls_g2_subgroup_should_fail() = false;

    // 4. Forged / 1-bit flipped BLS PoP MUST fail pairing check
    auto forged_pop = bls_pop;
    forged_pop[0] ^= 0x01U;
    eosio::check(expect_throws_containing([&]() {
        sys_c.regpqfinkey2(cand, bls_pk, forged_pop, pq_pk, pq_pop);
    }, "pairing"), "forged BLS PoP must fail pairing verification");

    // 5. Valid 192B BLS PoP + 3309B ML-DSA-65 PoP succeeds!
    const uint32_t pair_before = eosio::test_intrinsics_state::bls_pairing_calls();
    sys_c.regpqfinkey2(cand, bls_pk, bls_pop, pq_pk, pq_pop);
    eosio::check(eosio::test_intrinsics_state::bls_pairing_calls() == pair_before + 1U, "bls_pairing must execute");
    producers_table prods(sys_acct, sys_acct.value);
    const auto& row = prods.get(cand.value);
    eosio::check(row.has_pq_finkey && row.finalizer_bls_96b == bls_pk && row.pq_raw_pk_1952b == pq_pk,
                 "regpqfinkey2 must persist verified BLS + ML-DSA-65 finalizer keys");
}

void test_rexrentres_auth_vote_isolation_and_20pct_ramfee_routing() {
    reset_chain_state();
    const eosio::name sys_acct = "eosio"_n;
    const eosio::name alice    = "alice1111111"_n;
    const eosio::name rex_acct = "eosio.rex"_n;

    quantelope_system_contract sys_c(sys_acct, sys_acct);
    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPAX_SYMBOL);

    // 1. buyrambytes splits RAM fee 80% -> qrandom.para (`ramfee_bp_pool`) and 20% -> eosio.rex (`ramfee_rex_pool`)!
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice);
    sys_c.buyrambytes(alice, alice, 10240U); // 10 KiB = 1,000 units (0.1000 SPAX) -> 800 BP + 200 REX
    const auto& acts = eosio::test_env::dispatched_actions();
    eosio::check(acts.size() == 2U, "buyrambytes must emit 80% BP + 20% REX transfers");
    auto tr0 = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0].packed_args);
    auto tr1 = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[1].packed_args);
    eosio::check(std::get<1>(tr0) == "qrandom.para"_n && std::get<2>(tr0).amount == 800LL && std::get<3>(tr0) == "ramfee_bp_pool",
                 "80% RAM fee must route to qrandom.para ramfee_bp_pool");
    eosio::check(std::get<1>(tr1) == rex_acct && std::get<2>(tr1).amount == 200LL && std::get<3>(tr1) == "ramfee_rex_pool",
                 "20% RAM fee must route to eosio.rex ramfee_rex_pool");

    // 2. Non-eosio.rex caller to rexrentres MUST revert
    eosio::check(expect_throws([&]() {
        sys_c.rexrentres(alice, 500000LL, 1000000LL);
    }), "non-eosio.rex caller to rexrentres must revert");

    // 3. eosio.rex adjusts resource limits cleanly WITHOUT touching voters.staked or delband!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(rex_acct);
    sys_c.rexrentres(alice, 500000LL, 1000000LL);
    {
        int64_t ram = 0, net = 0, cpu = 0;
        eosio::intrinsics::env_get_resource_limits(alice.value, &ram, &net, &cpu);
        eosio::check(net == 500000LL && cpu == 1000000LL, "rexrentres must grant rented NET/CPU weight");
        voters_table voters(sys_acct, sys_acct.value);
        eosio::check(voters.find(alice.value) == voters.end(), "rexrentres must NOT touch voters.staked");
    }

    // 4. Negative delta release clamps cleanly at 0 (never underflows)
    sys_c.rexrentres(alice, -900000LL, -1000000LL);
    {
        int64_t ram = 0, net = 0, cpu = 0;
        eosio::intrinsics::env_get_resource_limits(alice.value, &ram, &net, &cpu);
        eosio::check(net == 0LL && cpu == 0LL, "rexrentres negative release must clamp at 0");
    }
}

void test_bp_stake_election_vote_weight_and_syncbpvotes() {
    reset_chain_state();
    const eosio::name sys_acct = "eosio"_n;
    const eosio::name qrp_acct = "qrandom.para"_n;
    const eosio::name bp1      = "spadebp11111"_n;
    const eosio::name bp2      = "spadebp11112"_n;
    const eosio::name bp3      = "spadebp11113"_n;
    const eosio::name ext1     = "epaceval1111"_n;
    const eosio::name ext2     = "epaceval2222"_n;
    const eosio::name ext3     = "epaceval3333"_n;

    quantelope_system_contract sys_c(sys_acct, sys_acct);
    eosio::test_env::set_auth(sys_acct);
    sys_c.init(0U, SPAX_SYMBOL);

    register_full_pq_producer(sys_c, bp1, 1U);
    register_full_pq_producer(sys_c, bp2, 2U);
    register_full_pq_producer(sys_c, bp3, 3U);
    register_full_pq_producer(sys_c, ext1, 4U);
    register_full_pq_producer(sys_c, ext2, 5U);
    register_full_pq_producer(sys_c, ext3, 6U);

    for (const auto& ep : {ext1, ext2, ext3}) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(ep);
        sys_c.setprodgroup(ep, ep, "epace.group"_n);
    }

    // Bond bp1..3, ext1, ext2 with 100,000 SPAX own bond; leave ext3 under-bonded (50 SPAX)
    for (const auto& bonded : {bp1, bp2, bp3, ext1, ext2}) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(bonded);
        sys_c.delegatebw(bonded, bonded, eosio::asset(500000000LL, SPAX_SYMBOL), eosio::asset(500000000LL, SPAX_SYMBOL), false);
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(ext3);
    sys_c.delegatebw(ext3, ext3, eosio::asset(250000LL, SPAX_SYMBOL), eosio::asset(250000LL, SPAX_SYMBOL), false);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(sys_acct);
    sys_c.approveprod(bp1, true);
    sys_c.approveprod(bp2, true);
    sys_c.approveprod(bp3, true);
    sys_c.switchtosvnn();
    sys_c.setvalgate(true, 1000000000LL, true, 1U);
    sys_c.approveprod(ext1, true);
    sys_c.approveprod(ext2, true);
    sys_c.approveprod(ext3, true);

    // Initially ext1 wins epace.group tie-break (0 == 0, ext1 < ext2)
    external::qrandom_bpstakers_view_table bpst(qrp_acct, qrp_acct.value);
    bpst.emplace(qrp_acct, [&](auto& r) {
        r.bp_account        = ext2;
        r.total_staked_spax = 250000000LL; // 25,000.0000 SPAX external bp_stake
    });
    // Giving huge external bp_stake to under-bonded ext3 MUST NOT bypass valgate 100k own-bond floor!
    bpst.emplace(qrp_acct, [&](auto& r) {
        r.bp_account        = ext3;
        r.total_staked_spax = 9000000000LL; // 900,000.0000 SPAX external bp_stake, but only 50 SPAX own bond
    });

    // Missing caller auth on syncbpvotes MUST revert
    eosio::test_env::clear_auth();
    eosio::check(expect_throws([&]() {
        sys_c.syncbpvotes(qrp_acct);
    }), "[#16] syncbpvotes without caller auth must revert");

    // Authorized syncbpvotes rotates ext2 ahead of ext1 inside epace.group while keeping under-bonded ext3 out!
    eosio::test_env::set_auth(qrp_acct);
    sys_c.syncbpvotes(qrp_acct);
    {
        const auto sched = eosio::unpack<std::vector<wire_producer_authority>>(
            eosio::test_intrinsics_state::pushed_producer_schedules().back()
        );
        bool saw_ext1 = false;
        bool saw_ext2 = false;
        bool saw_ext3 = false;
        for (const auto& pa : sched) {
            if (pa.producer_name == ext1) saw_ext1 = true;
            if (pa.producer_name == ext2) saw_ext2 = true;
            if (pa.producer_name == ext3) saw_ext3 = true;
        }
        eosio::check(!saw_ext1 && saw_ext2 && !saw_ext3 && sched.size() == 4U,
                     "[#16] bp_stake must count 1:1 toward producer election without bypassing valgate own-bond floor");
    }
}

} // namespace

int main() {
    test_legacy_deser_and_permissionless_regproducer();
    std::cout << "[PASS] test_legacy_deser_and_permissionless_regproducer\n";
    test_auth_checks();
    std::cout << "[PASS] test_auth_checks\n";
    test_bootstrap_non_deadlock_and_rmvproducer();
    std::cout << "[PASS] test_bootstrap_non_deadlock_and_rmvproducer\n";
    test_max_finalizers_cap_7();
    std::cout << "[PASS] test_max_finalizers_cap_7\n";
    test_buyrambytes_cap_and_fee();
    std::cout << "[PASS] test_buyrambytes_cap_and_fee\n";
    test_approveprod_revoke_cannot_desync_below_3();
    std::cout << "[PASS] test_approveprod_revoke_cannot_desync_below_3\n";
    test_migratesym_delband_and_spax_delegatebw();
    std::cout << "[PASS] test_migratesym_delband_and_spax_delegatebw\n";
    test_high01_delegatebw_vote_sync_and_med06_regfinkey_pq_gate();
    std::cout << "[PASS] test_high01_delegatebw_vote_sync_and_med06_regfinkey_pq_gate\n";
    test_wave1_validator_bond_group_cap_and_slashing();
    std::cout << "[PASS] test_wave1_validator_bond_group_cap_and_slashing\n";
    test_undelegatebw_72h_refund_and_valgate_floor();
    std::cout << "[PASS] test_undelegatebw_72h_refund_and_valgate_floor\n";
    test_regpqfinkey2_bls_pop_and_subgroup_guards();
    std::cout << "[PASS] test_regpqfinkey2_bls_pop_and_subgroup_guards\n";
    test_rexrentres_auth_vote_isolation_and_20pct_ramfee_routing();
    std::cout << "[PASS] test_rexrentres_auth_vote_isolation_and_20pct_ramfee_routing\n";
    test_bp_stake_election_vote_weight_and_syncbpvotes();
    std::cout << "[PASS] test_bp_stake_election_vote_weight_and_syncbpvotes\n";
    std::cout << "ALL 13 quantelope_system HOST TESTS PASSED.\n";
    return 0;
}
