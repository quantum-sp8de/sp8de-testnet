// SPDX-License-Identifier: Apache-2.0
// SP8DE Antelope WASM32 Time Types (`wasm_cdt_shim/include/eosio/time.hpp`)

#pragma once

#include <cstdint>

#include <eosio/datastream.hpp>

namespace eosio {

struct microseconds {
    int64_t _count = 0LL;
    constexpr explicit microseconds(int64_t c = 0LL) noexcept : _count(c) {}
    constexpr int64_t count() const noexcept { return _count; }
    constexpr int64_t to_seconds() const noexcept { return _count / 1000000LL; }
};

struct time_point {
    microseconds elapsed{};

    constexpr time_point() noexcept = default;
    constexpr explicit time_point(microseconds e) noexcept : elapsed(e) {}
    constexpr explicit time_point(int64_t us) noexcept : elapsed(us) {}

    constexpr microseconds time_since_epoch() const noexcept { return elapsed; }
    constexpr uint32_t sec_since_epoch() const noexcept { return static_cast<uint32_t>(elapsed.count() / 1000000LL); }

    friend constexpr bool operator==(time_point a, time_point b) noexcept { return a.elapsed.count() == b.elapsed.count(); }
    friend constexpr bool operator!=(time_point a, time_point b) noexcept { return a.elapsed.count() != b.elapsed.count(); }
    friend constexpr bool operator<(time_point a, time_point b) noexcept { return a.elapsed.count() < b.elapsed.count(); }
    friend constexpr bool operator<=(time_point a, time_point b) noexcept { return a.elapsed.count() <= b.elapsed.count(); }
    friend constexpr bool operator>(time_point a, time_point b) noexcept { return a.elapsed.count() > b.elapsed.count(); }
    friend constexpr bool operator>=(time_point a, time_point b) noexcept { return a.elapsed.count() >= b.elapsed.count(); }
};

struct time_point_sec {
    uint32_t utc_seconds = 0U;
    constexpr time_point_sec() noexcept = default;
    explicit constexpr time_point_sec(uint32_t s) noexcept : utc_seconds(s) {}
    explicit constexpr time_point_sec(const time_point& tp) noexcept : utc_seconds(tp.sec_since_epoch()) {}
    constexpr uint32_t sec_since_epoch() const noexcept { return utc_seconds; }

    friend constexpr bool operator==(time_point_sec a, time_point_sec b) noexcept { return a.utc_seconds == b.utc_seconds; }
    friend constexpr bool operator!=(time_point_sec a, time_point_sec b) noexcept { return a.utc_seconds != b.utc_seconds; }
    friend constexpr bool operator<(time_point_sec a, time_point_sec b) noexcept { return a.utc_seconds < b.utc_seconds; }
    friend constexpr bool operator<=(time_point_sec a, time_point_sec b) noexcept { return a.utc_seconds <= b.utc_seconds; }
    friend constexpr bool operator>(time_point_sec a, time_point_sec b) noexcept { return a.utc_seconds > b.utc_seconds; }
    friend constexpr bool operator>=(time_point_sec a, time_point_sec b) noexcept { return a.utc_seconds >= b.utc_seconds; }
};

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, microseconds m) { return ds << m._count; }
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, microseconds& m) { return ds >> m._count; }

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, time_point tp) { return ds << tp.elapsed; }
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, time_point& tp) { return ds >> tp.elapsed; }

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, time_point_sec tps) { return ds << tps.utc_seconds; }
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, time_point_sec& tps) { return ds >> tps.utc_seconds; }

} // namespace eosio
