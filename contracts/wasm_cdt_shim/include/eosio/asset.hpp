// SPDX-License-Identifier: Apache-2.0
// SP8DE Antelope WASM32 Asset & Symbol Layer (`wasm_cdt_shim/include/eosio/asset.hpp`)

#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include <eosio/eosio.hpp>

namespace eosio {

class symbol_code {
    uint64_t _raw = 0ULL;
public:
    constexpr symbol_code() noexcept = default;
    explicit constexpr symbol_code(uint64_t raw) noexcept : _raw(raw) {}
    explicit constexpr symbol_code(std::string_view str) noexcept {
        uint64_t v = 0ULL;
        for (size_t i = 0U; i < str.size() && i < 7U; ++i) {
            v |= static_cast<uint64_t>(static_cast<uint8_t>(str[i])) << (8U * i);
        }
        _raw = v;
    }
    constexpr uint64_t raw() const noexcept { return _raw; }
    constexpr bool is_valid() const noexcept { return _raw != 0ULL; }
    std::string to_string() const {
        std::string out;
        uint64_t v = _raw;
        for (size_t i = 0U; i < 7U && (v & 0xFFULL) != 0ULL; ++i) {
            out.push_back(static_cast<char>(v & 0xFFULL));
            v >>= 8U;
        }
        return out;
    }
    friend constexpr bool operator==(symbol_code a, symbol_code b) noexcept { return a._raw == b._raw; }
    friend constexpr bool operator!=(symbol_code a, symbol_code b) noexcept { return a._raw != b._raw; }
};

class symbol {
    uint64_t _val = 0ULL;
public:
    constexpr symbol() noexcept = default;
    explicit constexpr symbol(uint64_t raw) noexcept : _val(raw) {}
    constexpr symbol(std::string_view sc, uint8_t precision) noexcept
        : _val((symbol_code(sc).raw() << 8U) | static_cast<uint64_t>(precision)) {}
    constexpr symbol(symbol_code sc, uint8_t precision) noexcept
        : _val((sc.raw() << 8U) | static_cast<uint64_t>(precision)) {}

    constexpr symbol_code code() const noexcept { return symbol_code(_val >> 8U); }
    constexpr uint8_t precision() const noexcept { return static_cast<uint8_t>(_val & 0xFFULL); }
    constexpr uint64_t raw() const noexcept { return _val; }
    constexpr bool is_valid() const noexcept { return (_val >> 8U) != 0ULL; }

    friend constexpr bool operator==(symbol a, symbol b) noexcept { return a._val == b._val; }
    friend constexpr bool operator!=(symbol a, symbol b) noexcept { return a._val != b._val; }
};

struct asset {
    static constexpr int64_t max_amount = (1LL << 62U) - 1LL;
    int64_t amount = 0LL;
    symbol  symbol;

    constexpr asset() noexcept = default;
    constexpr asset(int64_t a, class symbol s) noexcept : amount(a), symbol(s) {}

    constexpr bool is_amount_within_range() const noexcept {
        return -max_amount <= amount && amount <= max_amount;
    }
    constexpr bool is_valid() const noexcept {
        return is_amount_within_range() && symbol.is_valid();
    }

    std::string to_string() const {
        const bool neg = (amount < 0LL);
        const uint64_t abs_amt = neg
            ? static_cast<uint64_t>(-(amount + 1LL)) + 1ULL
            : static_cast<uint64_t>(amount);
        const uint8_t prec = symbol.precision();
        uint64_t p10 = 1ULL;
        for (uint8_t i = 0U; i < prec; ++i) p10 *= 10ULL;
        const uint64_t whole = abs_amt / p10;
        const uint64_t frac  = abs_amt % p10;
        std::string res = (neg ? "-" : "") + std::to_string(whole);
        if (prec > 0U) {
            std::string fstr = std::to_string(frac);
            if (fstr.size() < prec) {
                fstr.insert(0U, static_cast<size_t>(prec) - fstr.size(), '0');
            }
            res += "." + fstr;
        }
        res += " " + symbol.code().to_string();
        return res;
    }

    asset& operator+=(const asset& o) {
        check(symbol == o.symbol, "asset symbol mismatch");
        check(is_amount_within_range() && o.is_amount_within_range(), "asset amount out of range");
        const int64_t sum = amount + o.amount; // overflow-free: 2 * max_amount < INT64_MAX
        check(-max_amount <= sum && sum <= max_amount, "magnitude of asset amount must be less than 2^62");
        amount = sum;
        return *this;
    }
    asset& operator-=(const asset& o) {
        check(symbol == o.symbol, "asset symbol mismatch");
        check(is_amount_within_range() && o.is_amount_within_range(), "asset amount out of range");
        const int64_t diff = amount - o.amount; // overflow-free: 2 * max_amount < INT64_MAX
        check(-max_amount <= diff && diff <= max_amount, "magnitude of asset amount must be less than 2^62");
        amount = diff;
        return *this;
    }
    friend asset operator+(asset a, const asset& b) { a += b; return a; }
    friend asset operator-(asset a, const asset& b) { a -= b; return a; }
    friend constexpr bool operator==(const asset& a, const asset& b) noexcept {
        return a.amount == b.amount && a.symbol == b.symbol;
    }
    friend constexpr bool operator!=(const asset& a, const asset& b) noexcept { return !(a == b); }
    friend bool operator<(const asset& a, const asset& b) {
        check(a.symbol == b.symbol, "asset symbol mismatch");
        return a.amount < b.amount;
    }
    friend bool operator<=(const asset& a, const asset& b) {
        check(a.symbol == b.symbol, "asset symbol mismatch");
        return a.amount <= b.amount;
    }
    friend bool operator>(const asset& a, const asset& b) {
        check(a.symbol == b.symbol, "asset symbol mismatch");
        return a.amount > b.amount;
    }
    friend bool operator>=(const asset& a, const asset& b) {
        check(a.symbol == b.symbol, "asset symbol mismatch");
        return a.amount >= b.amount;
    }
};

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, symbol_code sc) { return ds << sc.raw(); }
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, symbol_code& sc) {
    uint64_t r = 0ULL;
    ds >> r;
    sc = symbol_code(r);
    return ds;
}

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, symbol s) { return ds << s.raw(); }
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, symbol& s) {
    uint64_t r = 0ULL;
    ds >> r;
    s = symbol(r);
    return ds;
}

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, const asset& a) {
    return ds << a.amount << a.symbol;
}
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, asset& a) {
    return ds >> a.amount >> a.symbol;
}

} // namespace eosio
