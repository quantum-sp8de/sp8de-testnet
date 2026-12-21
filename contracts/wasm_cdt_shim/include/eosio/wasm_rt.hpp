// SPDX-License-Identifier: Apache-2.0
// SP8DE Antelope Freestanding WASM32 Linear-Memory Runtime (`wasm_cdt_shim/include/eosio/wasm_rt.hpp`)
// Provides zero-WASI bump allocator (`malloc`/`calloc`/`realloc`/`free`), `operator new`/`delete`,
// freestanding `libc` memory/string primitives, and `__libcpp_verbose_abort` so compiled `.wasm`
// modules import ONLY genuine Antelope `env` intrinsics.

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>

namespace sp8de_wasm_rt {
namespace detail {

struct alignas(16) alloc_header {
    size_t user_size;
    size_t magic;
};
static_assert(sizeof(alloc_header) == 16U && alignof(alloc_header) == 16U, "16B header alignment");

inline constexpr size_t kAllocMagic = static_cast<size_t>(0x53503844U);

struct heap_state {
    uintptr_t base           = 0U;
    uintptr_t cur            = 0U;
    uint64_t  mem_bytes      = 0ULL;
    uint64_t  max_addr_limit = 0xFFFFFFFFULL;
    size_t    max_alloc_size = static_cast<size_t>(0xFFFFFFFFU - sizeof(alloc_header) - 15U);
};

template <typename EnsureMemFn, typename TrapFn>
inline void* checked_malloc(
    heap_state& state,
    size_t      size,
    EnsureMemFn ensure_mem,
    TrapFn      trap
) {
    const size_t type_limit = std::numeric_limits<size_t>::max() - sizeof(alloc_header) - 15U;
    const size_t size_cap   = (state.max_alloc_size < type_limit) ? state.max_alloc_size : type_limit;
    if (size > size_cap) {
        trap();
        return nullptr;
    }

    size_t aligned = (size + 15U) & ~size_t(15U);
    if (aligned == 0U) {
        aligned = 16U;
    }
    const size_t block_bytes = sizeof(alloc_header) + aligned;

    const uint64_t cur64 = static_cast<uint64_t>(state.cur);
    const uint64_t blk64 = static_cast<uint64_t>(block_bytes);
    if (cur64 > state.max_addr_limit || blk64 > state.max_addr_limit - cur64) {
        trap();
        return nullptr;
    }
    const uint64_t next64 = cur64 + blk64;
    if (next64 > static_cast<uint64_t>(std::numeric_limits<uintptr_t>::max())) {
        trap();
        return nullptr;
    }

    if (next64 > state.mem_bytes) {
        const uint64_t diff         = next64 - state.mem_bytes;
        const uint64_t need_pages64 = (diff / 65536ULL) + ((diff % 65536ULL) != 0ULL ? 1ULL : 0ULL);
        if (need_pages64 > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
            trap();
            return nullptr;
        }
        if (!ensure_mem(static_cast<size_t>(need_pages64)) || next64 > state.mem_bytes) {
            trap();
            return nullptr;
        }
    }

    auto* hdr      = reinterpret_cast<alloc_header*>(state.cur);
    hdr->user_size = size;
    hdr->magic     = kAllocMagic;
    const uintptr_t user_ptr = state.cur + sizeof(alloc_header);
    state.cur = static_cast<uintptr_t>(next64);
    return reinterpret_cast<void*>(user_ptr);
}

template <typename EnsureMemFn, typename TrapFn>
inline void* checked_calloc(
    heap_state& state,
    size_t      nmemb,
    size_t      size,
    EnsureMemFn ensure_mem,
    TrapFn      trap
) {
    if (nmemb != 0U && size > (std::numeric_limits<size_t>::max() / nmemb)) {
        trap();
        return nullptr;
    }
    const size_t total = nmemb * size;
    void* p = checked_malloc(state, total, ensure_mem, trap);
    if (p == nullptr) {
        return nullptr;
    }
    auto* b = static_cast<uint8_t*>(p);
    for (size_t i = 0U; i < total; ++i) {
        b[i] = 0U;
    }
    return p;
}

template <typename EnsureMemFn, typename TrapFn>
inline void* checked_realloc(
    heap_state& state,
    void*       ptr,
    size_t      new_size,
    EnsureMemFn ensure_mem,
    TrapFn      trap
) {
    if (new_size == 0U) {
        return nullptr;
    }
    if (ptr == nullptr) {
        return checked_malloc(state, new_size, ensure_mem, trap);
    }

    const uintptr_t p_addr = reinterpret_cast<uintptr_t>(ptr);
    if (p_addr < state.base + sizeof(alloc_header) ||
        p_addr >= state.cur ||
        (p_addr & uintptr_t(15U)) != 0U) {
        trap();
        return nullptr;
    }
    auto* hdr = reinterpret_cast<alloc_header*>(p_addr - sizeof(alloc_header));
    if (hdr->magic != kAllocMagic || hdr->user_size > static_cast<size_t>(state.cur - p_addr)) {
        trap();
        return nullptr;
    }

    if (new_size <= hdr->user_size) {
        hdr->user_size = new_size;
        return ptr;
    }

    const size_t copy_bytes = hdr->user_size;
    void* next = checked_malloc(state, new_size, ensure_mem, trap);
    if (next == nullptr) {
        return nullptr;
    }
    auto* dst       = static_cast<uint8_t*>(next);
    const auto* src = static_cast<const uint8_t*>(ptr);
    for (size_t i = 0U; i < copy_bytes; ++i) {
        dst[i] = src[i];
    }
    return next;
}

} // namespace detail
} // namespace sp8de_wasm_rt

#ifndef SP8DE_WASM_RT_HOST_TEST

extern "C" {
extern unsigned char __heap_base;
}

namespace sp8de_wasm_rt {
inline detail::heap_state& runtime_heap_state() noexcept {
    static detail::heap_state st{};
    if (st.base == 0U) {
        const uintptr_t aligned_base = (reinterpret_cast<uintptr_t>(&__heap_base) + 15U) & ~uintptr_t(15U);
        st.base           = aligned_base;
        st.cur            = aligned_base;
        st.mem_bytes      = static_cast<uint64_t>(__builtin_wasm_memory_size(0)) * 65536ULL;
        st.max_addr_limit = static_cast<uint64_t>(std::numeric_limits<uintptr_t>::max());
        st.max_alloc_size = static_cast<size_t>(std::numeric_limits<uint32_t>::max() - sizeof(detail::alloc_header) - 15U);
    }
    return st;
}
} // namespace sp8de_wasm_rt

extern "C" {

void* malloc(size_t size) {
    auto& st = sp8de_wasm_rt::runtime_heap_state();
    return sp8de_wasm_rt::detail::checked_malloc(
        st,
        size,
        [&st](size_t need_pages) -> bool {
            if (__builtin_wasm_memory_grow(0, need_pages) == static_cast<size_t>(-1)) {
                return false;
            }
            st.mem_bytes = static_cast<uint64_t>(__builtin_wasm_memory_size(0)) * 65536ULL;
            return true;
        },
        []() { __builtin_trap(); }
    );
}

void free(void* /*ptr*/) {}

void* calloc(size_t nmemb, size_t size) {
    auto& st = sp8de_wasm_rt::runtime_heap_state();
    return sp8de_wasm_rt::detail::checked_calloc(
        st,
        nmemb,
        size,
        [&st](size_t need_pages) -> bool {
            if (__builtin_wasm_memory_grow(0, need_pages) == static_cast<size_t>(-1)) {
                return false;
            }
            st.mem_bytes = static_cast<uint64_t>(__builtin_wasm_memory_size(0)) * 65536ULL;
            return true;
        },
        []() { __builtin_trap(); }
    );
}

void* realloc(void* ptr, size_t new_size) {
    auto& st = sp8de_wasm_rt::runtime_heap_state();
    return sp8de_wasm_rt::detail::checked_realloc(
        st,
        ptr,
        new_size,
        [&st](size_t need_pages) -> bool {
            if (__builtin_wasm_memory_grow(0, need_pages) == static_cast<size_t>(-1)) {
                return false;
            }
            st.mem_bytes = static_cast<uint64_t>(__builtin_wasm_memory_size(0)) * 65536ULL;
            return true;
        },
        []() { __builtin_trap(); }
    );
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0U; i < n; ++i) {
        d[i] = s[i];
    }
    return dst;
}

void* memmove(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    if (d < s) {
        for (size_t i = 0U; i < n; ++i) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0U; --i) d[i - 1U] = s[i - 1U];
    }
    return dst;
}

void* memset(void* dst, int c, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const uint8_t v = static_cast<uint8_t>(c);
    for (size_t i = 0U; i < n; ++i) {
        d[i] = v;
    }
    return dst;
}

int memcmp(const void* a, const void* b, size_t n) {
    const auto* pa = static_cast<const uint8_t*>(a);
    const auto* pb = static_cast<const uint8_t*>(b);
    for (size_t i = 0U; i < n; ++i) {
        if (pa[i] != pb[i]) {
            return (pa[i] < pb[i]) ? -1 : 1;
        }
    }
    return 0;
}

size_t strlen(const char* s) noexcept {
    size_t n = 0U;
    while (s[n] != '\0') {
        ++n;
    }
    return n;
}

void* memchr(const void* s, int c, size_t n) noexcept {
    const auto* p = static_cast<const uint8_t*>(s);
    const uint8_t ch = static_cast<uint8_t>(c);
    for (size_t i = 0U; i < n; ++i) {
        if (p[i] == ch) {
            return const_cast<uint8_t*>(p + i);
        }
    }
    return nullptr;
}

char* strchr(const char* s, int c) {
    const char ch = static_cast<char>(c);
    for (; *s != '\0'; ++s) {
        if (*s == ch) {
            return const_cast<char*>(s);
        }
    }
    return (ch == '\0') ? const_cast<char*>(s) : nullptr;
}

__attribute__((__noreturn__)) void abort() { __builtin_trap(); }
void __cxa_pure_virtual() noexcept { __builtin_trap(); }
int __cxa_atexit(void (*)(void*), void*, void*) noexcept { return 0; }

} // extern "C"

void* operator new(size_t size) { return malloc(size); }
void* operator new[](size_t size) { return malloc(size); }
void operator delete(void*) noexcept {}
void operator delete[](void*) noexcept {}
void operator delete(void*, size_t) noexcept {}
void operator delete[](void*, size_t) noexcept {}

namespace std {
inline namespace __1 {
[[noreturn]] void __libcpp_verbose_abort(const char*, ...) {
    __builtin_trap();
}
} // namespace __1
} // namespace std

#if defined(_LIBCPP_STRING_V1_EXTERN_TEMPLATE_LIST)
_LIBCPP_BEGIN_NAMESPACE_STD
#define SP8DE_LIBCPP_INSTANTIATE(...) template __VA_ARGS__;
#ifdef _LIBCPP_ABI_STRING_OPTIMIZED_EXTERNAL_INSTANTIATION
_LIBCPP_STRING_UNSTABLE_EXTERN_TEMPLATE_LIST(SP8DE_LIBCPP_INSTANTIATE, char)
#else
_LIBCPP_STRING_V1_EXTERN_TEMPLATE_LIST(SP8DE_LIBCPP_INSTANTIATE, char)
#endif
#undef SP8DE_LIBCPP_INSTANTIATE
template string operator+ <char, char_traits<char>, allocator<char>>(char const*, string const&);

namespace sp8de_to_str {
inline string fmt_u64(unsigned long long v, bool neg) {
    char buf[24];
    size_t idx = sizeof(buf);
    do {
        buf[--idx] = static_cast<char>('0' + (v % 10ULL));
        v /= 10ULL;
    } while (v > 0ULL);
    if (neg) {
        buf[--idx] = '-';
    }
    return string(buf + idx, sizeof(buf) - idx);
}
template <typename SignedInt>
inline string fmt_signed(SignedInt v) {
    if (v < 0) {
        const unsigned long long mag = static_cast<unsigned long long>(-(v + 1)) + 1ULL;
        return fmt_u64(mag, true);
    }
    return fmt_u64(static_cast<unsigned long long>(v), false);
}
} // namespace sp8de_to_str

string to_string(int val) { return sp8de_to_str::fmt_signed(val); }
string to_string(long val) { return sp8de_to_str::fmt_signed(val); }
string to_string(long long val) { return sp8de_to_str::fmt_signed(val); }
string to_string(unsigned val) { return sp8de_to_str::fmt_u64(val, false); }
string to_string(unsigned long val) { return sp8de_to_str::fmt_u64(val, false); }
string to_string(unsigned long long val) { return sp8de_to_str::fmt_u64(val, false); }
template <class Comp, class RandomAccessIterator>
void __sort(RandomAccessIterator first, RandomAccessIterator last, Comp /*comp*/) {
    const auto n = last - first;
    if (n < 2) return;
    auto sift_down = [&](auto start, auto count) {
        auto root = start;
        while (root * 2 + 1 < count) {
            auto child = root * 2 + 1;
            if (child + 1 < count && (first[child] < first[child + 1])) {
                ++child;
            }
            if (first[root] < first[child]) {
                auto tmp = first[root];
                first[root] = first[child];
                first[child] = tmp;
                root = child;
            } else {
                return;
            }
        }
    };
    for (auto start = (n - 2) / 2; start >= 0; --start) {
        sift_down(start, n);
        if (start == 0) break;
    }
    for (auto end = n - 1; end > 0; --end) {
        auto tmp = first[end];
        first[end] = first[0];
        first[0] = tmp;
        sift_down(decltype(n)(0), end);
    }
}
template void __sort<__less<char>&, char*>(char*, char*, __less<char>&);
template void __sort<__less<signed char>&, signed char*>(signed char*, signed char*, __less<signed char>&);
template void __sort<__less<unsigned char>&, unsigned char*>(unsigned char*, unsigned char*, __less<unsigned char>&);
template void __sort<__less<short>&, short*>(short*, short*, __less<short>&);
template void __sort<__less<unsigned short>&, unsigned short*>(unsigned short*, unsigned short*, __less<unsigned short>&);
template void __sort<__less<int>&, int*>(int*, int*, __less<int>&);
template void __sort<__less<unsigned>&, unsigned*>(unsigned*, unsigned*, __less<unsigned>&);
template void __sort<__less<long>&, long*>(long*, long*, __less<long>&);
template void __sort<__less<unsigned long>&, unsigned long*>(unsigned long*, unsigned long*, __less<unsigned long>&);
template void __sort<__less<long long>&, long long*>(long long*, long long*, __less<long long>&);
template void __sort<__less<unsigned long long>&, unsigned long long*>(unsigned long long*, unsigned long long*, __less<unsigned long long>&);
_LIBCPP_END_NAMESPACE_STD
#endif

#endif // SP8DE_WASM_RT_HOST_TEST
