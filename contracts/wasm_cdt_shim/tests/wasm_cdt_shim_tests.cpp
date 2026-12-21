// SPDX-License-Identifier: Apache-2.0
// Dedicated C++17 Host Test Suite for `wasm_cdt_shim` (`[SC-MED-06]`):
//   - `eosio::asset` `operator+=`/`operator-=`/`operator+`/`operator-` signed int64 overflow
//     and 2^62 - 1 (`asset::max_amount`) range enforcement.
//   - `sp8de_wasm_rt::detail` checked `malloc`/`calloc`/`realloc` 32-bit wraparound guards,
//     16-byte allocation size headers, shrink-in-place, and zero-OOB `realloc` growth.

#define SP8DE_WASM_RT_HOST_TEST 1

#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <vector>

#include <eosio/asset.hpp>
#include <eosio/eosio.hpp>
#include <eosio/wasm_rt.hpp>

namespace {

constexpr eosio::symbol SPX_SYM("SPX", 4);
constexpr eosio::symbol QRNG_SYM("QRNG", 4);

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

struct TrapException final : public std::runtime_error {
    TrapException() : std::runtime_error("wasm_rt_trap") {}
};

void test_asset_overflow_and_range_guards() {
    // 1. Positive boundary: max_amount + 1 MUST throw (`operator+=` and `operator+`)
    eosio::asset max_a(eosio::asset::max_amount, SPX_SYM);
    eosio::asset one_a(1LL, SPX_SYM);
    eosio::check(max_a.is_valid(), "max_amount asset should be valid");

    eosio::check(expect_throws([&]() {
        eosio::asset tmp = max_a;
        tmp += one_a;
    }), "operator+= exceeding max_amount must throw");

    eosio::check(expect_throws([&]() {
        volatile auto sum = (max_a + one_a).amount;
        (void)sum;
    }), "operator+ exceeding max_amount must throw");

    // 2. Negative boundary: -max_amount - 1 MUST throw (`operator-=` and `operator-`)
    eosio::asset min_a(-eosio::asset::max_amount, SPX_SYM);
    eosio::check(min_a.is_valid(), "-max_amount asset should be valid");

    eosio::check(expect_throws([&]() {
        eosio::asset tmp = min_a;
        tmp -= one_a;
    }), "operator-= below -max_amount must throw");

    eosio::check(expect_throws([&]() {
        volatile auto diff = (min_a - one_a).amount;
        (void)diff;
    }), "operator- below -max_amount must throw");

    // 3. Pre-existing out-of-range operands (INT64_MAX / INT64_MIN) MUST throw BEFORE signed UB
    eosio::asset huge_pos(std::numeric_limits<int64_t>::max(), SPX_SYM);
    eosio::asset huge_neg(std::numeric_limits<int64_t>::min(), SPX_SYM);

    eosio::check(expect_throws([&]() {
        eosio::asset tmp = huge_pos;
        tmp += one_a;
    }), "INT64_MAX += 1 must throw without UB");

    eosio::check(expect_throws([&]() {
        eosio::asset tmp(0LL, SPX_SYM);
        tmp += huge_pos;
    }), "0 += INT64_MAX must throw");

    eosio::check(expect_throws([&]() {
        eosio::asset tmp = huge_neg;
        tmp -= one_a;
    }), "INT64_MIN -= 1 must throw without UB");

    eosio::check(expect_throws([&]() {
        eosio::asset tmp(0LL, SPX_SYM);
        tmp -= huge_neg;
    }), "0 -= INT64_MIN must throw");

    // 4. Valid boundary ops succeed without false positives
    eosio::asset zero_res = max_a - max_a;
    eosio::check(zero_res.amount == 0LL && zero_res.symbol == SPX_SYM, "max - max == 0");

    eosio::asset neg_res = min_a + max_a;
    eosio::check(neg_res.amount == 0LL, "-max + max == 0");

    eosio::asset exact_max = eosio::asset(eosio::asset::max_amount - 1LL, SPX_SYM) + one_a;
    eosio::check(exact_max.amount == eosio::asset::max_amount, "exact max_amount addition");

    eosio::asset exact_min = eosio::asset(-eosio::asset::max_amount + 1LL, SPX_SYM) - one_a;
    eosio::check(exact_min.amount == -eosio::asset::max_amount, "exact -max_amount subtraction");

    // 5. Symbol mismatch still throws
    eosio::check(expect_throws([&]() {
        eosio::asset tmp(100LL, SPX_SYM);
        tmp += eosio::asset(100LL, QRNG_SYM);
    }), "symbol mismatch += must throw");

    eosio::check(expect_throws([&]() {
        eosio::asset tmp(100LL, SPX_SYM);
        tmp -= eosio::asset(100LL, QRNG_SYM);
    }), "symbol mismatch -= must throw");
}

void test_wasm_rt_allocator_bounds_and_realloc() {
    using namespace sp8de_wasm_rt::detail;

    // Backing buffer with 4 pages (256 KiB) aligned to 16 bytes
    alignas(16) std::vector<uint8_t> arena(256U * 1024U, 0xAAU);
    const uintptr_t base_addr = (reinterpret_cast<uintptr_t>(arena.data()) + 15U) & ~uintptr_t(15U);

    auto make_state = [&](uint64_t initial_mem_bytes, uint64_t limit_bytes) {
        heap_state st{};
        st.base           = base_addr;
        st.cur            = base_addr;
        st.mem_bytes      = static_cast<uint64_t>(base_addr) + initial_mem_bytes;
        st.max_addr_limit = static_cast<uint64_t>(base_addr) + limit_bytes;
        st.max_alloc_size = static_cast<size_t>(0xFFFFFFFFU - sizeof(alloc_header) - 15U);
        return st;
    };

    auto trap_fn = []() { throw TrapException(); };

    // 1. 32-bit size wraparound traps (`size + 15` overflow and `max_alloc_size` exceeded)
    {
        auto st = make_state(65536ULL, 256U * 1024ULL);
        auto grow_ok = [&](size_t pages) -> bool {
            const uint64_t grown = st.mem_bytes + static_cast<uint64_t>(pages) * 65536ULL;
            if (grown > st.max_addr_limit) return false;
            st.mem_bytes = grown;
            return true;
        };

        eosio::check(expect_throws([&]() {
            (void)checked_malloc(st, static_cast<size_t>(0xFFFFFFF8U), grow_ok, trap_fn);
        }), "malloc(0xFFFFFFF8) must trap on WASM32 size cap");

        eosio::check(expect_throws([&]() {
            (void)checked_malloc(st, std::numeric_limits<size_t>::max() - 8U, grow_ok, trap_fn);
        }), "malloc(SIZE_MAX - 8) must trap");

        // `calloc` multiplication overflow trap
        eosio::check(expect_throws([&]() {
            (void)checked_calloc(st, (std::numeric_limits<size_t>::max() / 2U) + 1U, 2U, grow_ok, trap_fn);
        }), "calloc multiplication overflow must trap");

        eosio::check(expect_throws([&]() {
            (void)checked_calloc(st, 0x10000U, 0x10001U, grow_ok, trap_fn);
        }), "calloc exceeding 32-bit max_alloc_size must trap");
    }

    // 2. Near-limit `max_addr_limit` & failed memory_grow trap without mutating `st.cur`
    {
        auto st = make_state(65536ULL, 65536ULL);
        auto grow_fail = [](size_t) -> bool { return false; };

        void* ok_p = checked_malloc(st, 1024U, grow_fail, trap_fn);
        eosio::check(ok_p != nullptr && (reinterpret_cast<uintptr_t>(ok_p) & 15U) == 0U, "16B alignment");
        const uintptr_t cur_before_oom = st.cur;

        eosio::check(expect_throws([&]() {
            (void)checked_malloc(st, 65536U, grow_fail, trap_fn);
        }), "OOM exceeding limit must trap");
        eosio::check(st.cur == cur_before_oom, "failed malloc must not advance cur");
    }

    // 3. `realloc` growth copies STRICTLY `old_size` bytes (never reading canary bytes past old block!)
    {
        std::fill(arena.begin(), arena.end(), 0xAAU);
        auto st = make_state(65536ULL, 256U * 1024ULL);
        auto grow_ok = [&](size_t pages) -> bool {
            const uint64_t grown = st.mem_bytes + static_cast<uint64_t>(pages) * 65536ULL;
            if (grown > static_cast<uint64_t>(base_addr) + arena.size()) return false;
            st.mem_bytes = grown;
            return true;
        };

        uint8_t* p1 = static_cast<uint8_t*>(checked_malloc(st, 13U, grow_ok, trap_fn));
        eosio::check((reinterpret_cast<uintptr_t>(p1) & 15U) == 0U, "p1 must be 16B aligned");
        for (size_t i = 0U; i < 13U; ++i) {
            p1[i] = static_cast<uint8_t>(0x10U + i);
        }
        // Place sentinel canary bytes in alignment padding [13..15] AND in a contiguous
        // subsequent spacer block so `p2` lands strictly past all canary bytes.
        p1[13] = 0xDEU; p1[14] = 0xADU; p1[15] = 0xBEU;
        uint8_t* spacer = static_cast<uint8_t*>(checked_malloc(st, 64U, grow_ok, trap_fn));
        for (size_t i = 0U; i < 64U; ++i) {
            spacer[i] = 0xEFU;
        }

        uint8_t* p2 = static_cast<uint8_t*>(checked_realloc(st, p1, 256U, grow_ok, trap_fn));
        eosio::check(p2 != p1 && (reinterpret_cast<uintptr_t>(p2) & 15U) == 0U, "p2 grown and 16B aligned");
        for (size_t i = 0U; i < 13U; ++i) {
            eosio::check(p2[i] == static_cast<uint8_t>(0x10U + i), "p2 preserved exact 13 bytes");
        }
        for (size_t i = 13U; i < 256U; ++i) {
            eosio::check(p2[i] == 0xAAU,
                         "realloc MUST NOT read OOB padding/canary bytes beyond old_size=13");
        }

        // 4. `realloc` shrink in-place (`256 -> 5`) then grow (`5 -> 64`) copies strictly 5 bytes!
        for (size_t i = 0U; i < 256U; ++i) {
            p2[i] = static_cast<uint8_t>(0x30U + (i & 0x3FU));
        }
        void* p2_shrunk = checked_realloc(st, p2, 5U, grow_ok, trap_fn);
        eosio::check(p2_shrunk == p2, "realloc shrink should reuse block in-place");
        p2[5] = 0xCCU; // Poison byte right after new shrunk size 5
        p2[6] = 0xDDU;
        uint8_t* p3 = static_cast<uint8_t*>(checked_realloc(st, p2_shrunk, 64U, grow_ok, trap_fn));
        eosio::check(p3 != p2_shrunk, "regrowing after shrink allocates fresh block");
        for (size_t i = 0U; i < 5U; ++i) {
            eosio::check(p3[i] == static_cast<uint8_t>(0x30U + i), "preserved shrunk 5 bytes");
        }
        eosio::check(p3[5] != 0xCCU && p3[6] != 0xDDU, "did not copy stale pre-shrink bytes past 5");

        // 5. `realloc(nullptr, N)` allocates, `realloc(p, 0)` returns nullptr
        void* p4 = checked_realloc(st, nullptr, 32U, grow_ok, trap_fn);
        eosio::check(p4 != nullptr, "realloc(nullptr, 32) allocates");
        eosio::check(checked_realloc(st, p4, 0U, grow_ok, trap_fn) == nullptr, "realloc(p, 0) returns nullptr");

        // 6. Bogus / unaligned / corrupted-magic pointers trap on `realloc`
        eosio::check(expect_throws([&]() {
            (void)checked_realloc(st, reinterpret_cast<void*>(base_addr + 1U), 32U, grow_ok, trap_fn);
        }), "unaligned ptr to realloc must trap");

        eosio::check(expect_throws([&]() {
            (void)checked_realloc(st, reinterpret_cast<void*>(base_addr), 32U, grow_ok, trap_fn);
        }), "ptr before first header must trap");

        auto* hdr = reinterpret_cast<alloc_header*>(reinterpret_cast<uintptr_t>(p3) - sizeof(alloc_header));
        hdr->magic ^= 0x1234U;
        eosio::check(expect_throws([&]() {
            (void)checked_realloc(st, p3, 128U, grow_ok, trap_fn);
        }), "corrupted header magic on realloc must trap");
    }

    // 7. `calloc` zero-initialization works cleanly
    {
        std::fill(arena.begin(), arena.end(), 0xAAU);
        auto st = make_state(65536ULL, 256U * 1024ULL);
        auto grow_ok = [&](size_t pages) -> bool {
            st.mem_bytes += static_cast<uint64_t>(pages) * 65536ULL;
            return true;
        };
        uint8_t* z = static_cast<uint8_t*>(checked_calloc(st, 8U, 16U, grow_ok, trap_fn));
        for (size_t i = 0U; i < 128U; ++i) {
            eosio::check(z[i] == 0U, "calloc must zero-initialize all bytes");
        }
    }
}

struct singleton_sample_config {
    bool     paused        = false;
    uint32_t rake_bps      = 250U;
    int64_t  min_stake_spx = 100000LL;
    EOSLIB_SERIALIZE(singleton_sample_config, (paused)(rake_bps)(min_stake_spx))
};

struct singleton_row_envelope_sample {
    uint64_t                pk = 0xDEADBEEFCAFEBABEULL;
    singleton_sample_config value{};
    uint64_t primary_key() const noexcept { return pk; }
    EOSLIB_SERIALIZE(singleton_row_envelope_sample, (value))
};

void test_singleton_row_envelope_zero_prefix_serialization() {
    singleton_sample_config cfg{};
    cfg.paused        = true;
    cfg.rake_bps      = 500U;
    cfg.min_stake_spx = 4200000LL;

    singleton_row_envelope_sample env{};
    env.value = cfg;
    eosio::check(env.primary_key() == 0xDEADBEEFCAFEBABEULL, "primary_key keeps table_id()");

    const auto packed_cfg = eosio::pack(cfg);
    const auto packed_env = eosio::pack(env);
    eosio::check(packed_env.size() == packed_cfg.size(),
                 "singleton row_envelope must not prepend 8-byte pk to ABI stream");
    eosio::check(packed_env == packed_cfg,
                 "singleton row_envelope packed bytes must match T byte-for-byte");

    const auto unpacked_cfg = eosio::unpack<singleton_sample_config>(packed_env);
    eosio::check(unpacked_cfg.paused == cfg.paused &&
                 unpacked_cfg.rake_bps == cfg.rake_bps &&
                 unpacked_cfg.min_stake_spx == cfg.min_stake_spx,
                 "unpacked sample_config must match without +8B offset shift");
}

} // namespace

int main() {
    test_asset_overflow_and_range_guards();
    test_wasm_rt_allocator_bounds_and_realloc();
    test_singleton_row_envelope_zero_prefix_serialization();
    std::cout << "ALL_WASM_CDT_SHIM_HOST_TESTS_PASSED\n";
    return 0;
}
