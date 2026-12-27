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

inline void reset() {
    resource_limits().clear();
    pushed_finalizer_policies().clear();
    pushed_producer_schedules().clear();
    mldsa65_should_fail() = false;
    mldsa65_calls() = 0U;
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
    // Split 80% (80 units) to qrandom.para ("ramfee_bp_pool") + 20% (20 units) to eosio.ram ("buy ram")
    eosio::test_env::clear_dispatched_actions();
    sys_c.buyrambytes(alice, bob, 1U);
    eosio::check(eosio::test_intrinsics_state::resource_limits()[bob.value].ram_bytes == 65537LL,
                 "bob RAM must increase by 1 byte");
    eosio::check(eosio::test_env::dispatched_actions().size() == 2U,
                 "non-eosio buyrambytes must dispatch 2 inline transfers (80% qrandom.para + 20% eosio.ram)");
    {
        const auto& act0 = eosio::test_env::dispatched_actions()[0];
        const auto& act1 = eosio::test_env::dispatched_actions()[1];
        eosio::check(act0.account == "eosio.token"_n && act0.act_name == "transfer"_n, "expected eosio.token::transfer");
        eosio::check(act1.account == "eosio.token"_n && act1.act_name == "transfer"_n, "expected eosio.token::transfer");
        const auto tr0 = eosio::unpack<unpacked_transfer>(act0.packed_args);
        const auto tr1 = eosio::unpack<unpacked_transfer>(act1.packed_args);
        eosio::check(tr0.from == alice && tr0.to == "qrandom.para"_n && tr0.memo == "ramfee_bp_pool", "expected 80% -> qrandom.para");
        eosio::check(tr0.quantity == eosio::asset(80LL, SPX_SYMBOL), "expected 80% = 0.0080 for 1 KiB");
        eosio::check(tr1.from == alice && tr1.to == "eosio.ram"_n, "expected 20% -> eosio.ram");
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
    eosio::check(tr1.quantity == eosio::asset(2000LL, SPAX_SYMBOL) && tr1.to == "eosio.ram"_n, "buyram 20% mismatch");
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
    std::cout << "ALL 9 quantelope_system HOST TESTS PASSED.\n";
    return 0;
}
