// SPDX-License-Identifier: Apache-2.0
// SP8DE Antelope WASM32 Binary Serialization (`wasm_cdt_shim/include/eosio/datastream.hpp`)

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#include <eosio/check.hpp>
#include <eosio/crypto.hpp>

namespace eosio {

struct unsigned_int {
    uint32_t value = 0U;
    constexpr unsigned_int(uint32_t v = 0U) noexcept : value(v) {}
    constexpr operator uint32_t() const noexcept { return value; }
};

template <typename T>
class datastream {
    static_assert(std::is_same_v<T, char*> || std::is_same_v<T, const char*>, "expected char* or const char*");
    T _start;
    T _pos;
    T _end;

public:
    datastream(T start, size_t s) noexcept : _start(start), _pos(start), _end(start + s) {}

    void skip(size_t s) {
        check(static_cast<size_t>(_end - _pos) >= s, "datastream skip out of bounds");
        _pos += s;
    }

    bool read(void* d, size_t s) {
        check(static_cast<size_t>(_end - _pos) >= s, "datastream read out of bounds");
        if (s > 0U && d != nullptr) {
            std::memcpy(d, _pos, s);
            _pos += s;
        }
        return true;
    }

    bool write(const void* d, size_t s) {
        check(static_cast<size_t>(_end - _pos) >= s, "datastream write out of bounds");
        if (s > 0U && d != nullptr) {
            std::memcpy(const_cast<char*>(_pos), d, s);
            _pos += s;
        }
        return true;
    }

    bool put(char c) {
        check(_pos < _end, "datastream put out of bounds");
        *const_cast<char*>(_pos) = c;
        ++_pos;
        return true;
    }

    bool get(char& c) {
        check(_pos < _end, "datastream get out of bounds");
        c = *_pos;
        ++_pos;
        return true;
    }

    T pos() const noexcept { return _pos; }
    size_t tellp() const noexcept { return static_cast<size_t>(_pos - _start); }
    size_t remaining() const noexcept { return static_cast<size_t>(_end - _pos); }
};

template <>
class datastream<size_t> {
    size_t _size = 0U;

public:
    explicit constexpr datastream(size_t init = 0U) noexcept : _size(init) {}
    bool skip(size_t s) noexcept { _size += s; return true; }
    bool write(const void*, size_t s) noexcept { _size += s; return true; }
    bool put(char) noexcept { ++_size; return true; }
    size_t tellp() const noexcept { return _size; }
    size_t remaining() const noexcept { return 0U; }
};

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, unsigned_int v) {
    uint64_t val = v.value;
    do {
        uint8_t b = static_cast<uint8_t>(val) & 0x7FU;
        val >>= 7U;
        if (val > 0ULL) b |= 0x80U;
        ds.put(static_cast<char>(b));
    } while (val > 0ULL);
    return ds;
}

template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, unsigned_int& v) {
    uint64_t val = 0ULL;
    uint32_t by  = 0U;
    char b       = 0;
    do {
        ds.get(b);
        val |= static_cast<uint64_t>(static_cast<uint8_t>(b) & 0x7FU) << by;
        by  += 7U;
        check(by <= 35U, "varuint32 overflow");
    } while ((static_cast<uint8_t>(b) & 0x80U) != 0U);
    v.value = static_cast<uint32_t>(val);
    return ds;
}

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, bool v) {
    const uint8_t b = v ? 1U : 0U;
    ds.write(&b, 1U);
    return ds;
}

template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, bool& v) {
    uint8_t b = 0U;
    ds.read(&b, 1U);
    v = (b != 0U);
    return ds;
}

template <typename ST, typename T, std::enable_if_t<(std::is_integral_v<T> || std::is_same_v<T, uint128_t> || std::is_same_v<T, int128_t>) && !std::is_same_v<T, bool>, int> = 0>
inline datastream<ST>& operator<<(datastream<ST>& ds, T v) {
    ds.write(&v, sizeof(T));
    return ds;
}

template <typename ST, typename T, std::enable_if_t<(std::is_integral_v<T> || std::is_same_v<T, uint128_t> || std::is_same_v<T, int128_t>) && !std::is_same_v<T, bool>, int> = 0>
inline datastream<ST>& operator>>(datastream<ST>& ds, T& v) {
    ds.read(&v, sizeof(T));
    return ds;
}

template <typename ST, typename E, std::enable_if_t<std::is_enum_v<E>, int> = 0>
inline datastream<ST>& operator<<(datastream<ST>& ds, E e) {
    const auto u = static_cast<std::underlying_type_t<E>>(e);
    return ds << u;
}

template <typename ST, typename E, std::enable_if_t<std::is_enum_v<E>, int> = 0>
inline datastream<ST>& operator>>(datastream<ST>& ds, E& e) {
    std::underlying_type_t<E> u{};
    ds >> u;
    e = static_cast<E>(u);
    return ds;
}

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, const checksum256& c) {
    ds.write(c.bytes.data(), 32U);
    return ds;
}
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, checksum256& c) {
    ds.read(c.bytes.data(), 32U);
    return ds;
}

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, const checksum160& c) {
    ds.write(c.bytes.data(), 20U);
    return ds;
}
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, checksum160& c) {
    ds.read(c.bytes.data(), 20U);
    return ds;
}

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, const public_key& pk) {
    ds.write(&pk.curve, 1U);
    ds.write(pk.data.data(), 33U);
    return ds;
}
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, public_key& pk) {
    ds.read(&pk.curve, 1U);
    ds.read(pk.data.data(), 33U);
    return ds;
}

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, const signature& sig) {
    ds.write(&sig.curve, 1U);
    ds.write(sig.data.data(), 65U);
    return ds;
}
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, signature& sig) {
    ds.read(&sig.curve, 1U);
    ds.read(sig.data.data(), 65U);
    return ds;
}

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, const std::string& s) {
    ds << unsigned_int(static_cast<uint32_t>(s.size()));
    if (!s.empty()) ds.write(s.data(), s.size());
    return ds;
}
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, std::string& s) {
    unsigned_int sz{};
    ds >> sz;
    check(sz.value <= ds.remaining(), "string size exceeds action buffer");
    s.resize(sz.value);
    if (sz.value > 0U) ds.read(&s[0], sz.value);
    return ds;
}

template <typename ST, typename T, size_t N>
inline datastream<ST>& operator<<(datastream<ST>& ds, const std::array<T, N>& arr);
template <typename ST, typename T, size_t N>
inline datastream<ST>& operator>>(datastream<ST>& ds, std::array<T, N>& arr);
template <typename ST, typename T>
inline datastream<ST>& operator<<(datastream<ST>& ds, const std::vector<T>& v);
template <typename ST, typename T>
inline datastream<ST>& operator>>(datastream<ST>& ds, std::vector<T>& v);
template <typename ST, typename... Args>
inline datastream<ST>& operator<<(datastream<ST>& ds, const std::tuple<Args...>& tup);
template <typename ST, typename... Args>
inline datastream<ST>& operator>>(datastream<ST>& ds, std::tuple<Args...>& tup);

namespace detail_pack {

struct any_field {
    template <typename T>
    constexpr operator T() const noexcept;
};

template <typename T, typename Indices, typename = void>
struct can_brace_init : std::false_type {};

template <typename T, size_t... I>
struct can_brace_init<
    T,
    std::index_sequence<I...>,
    std::void_t<decltype(T{(static_cast<void>(I), any_field{})...})>
> : std::true_type {};

template <typename T, size_t MaxN = 10U>
constexpr size_t aggregate_arity() noexcept {
    if constexpr (MaxN == 0U) {
        return 0U;
    } else if constexpr (can_brace_init<T, std::make_index_sequence<MaxN>>::value) {
        return MaxN;
    } else {
        return aggregate_arity<T, MaxN - 1U>();
    }
}

template <typename T, typename = void>
struct has_eoslib_serialize_tag : std::false_type {};

template <typename T>
struct has_eoslib_serialize_tag<T, std::void_t<typename T::_sp8de_eoslib_serialized_tag>> : std::true_type {};

template <typename DS, typename T, typename = void>
struct has_stream_write : std::false_type {};

template <typename DS, typename T>
struct has_stream_write<DS, T, std::void_t<decltype(std::declval<DS&>() << std::declval<const T&>())>> : std::true_type {};

template <typename DS, typename T, typename = void>
struct has_stream_read : std::false_type {};

template <typename DS, typename T>
struct has_stream_read<DS, T, std::void_t<decltype(std::declval<DS&>() >> std::declval<T&>())>> : std::true_type {};

template <typename DS, typename T>
inline void write_field(DS& ds, const T& val);
template <typename DS, typename T>
inline void read_field(DS& ds, T& val);

template <typename DS, typename T>
inline void write_aggregate(DS& ds, const T& obj) {
    constexpr size_t N = aggregate_arity<T>();
    if constexpr (N == 1U) { const auto& [a0] = obj; write_field(ds, a0); }
    else if constexpr (N == 2U) { const auto& [a0, a1] = obj; write_field(ds, a0); write_field(ds, a1); }
    else if constexpr (N == 3U) { const auto& [a0, a1, a2] = obj; write_field(ds, a0); write_field(ds, a1); write_field(ds, a2); }
    else if constexpr (N == 4U) { const auto& [a0, a1, a2, a3] = obj; write_field(ds, a0); write_field(ds, a1); write_field(ds, a2); write_field(ds, a3); }
    else if constexpr (N == 5U) { const auto& [a0, a1, a2, a3, a4] = obj; write_field(ds, a0); write_field(ds, a1); write_field(ds, a2); write_field(ds, a3); write_field(ds, a4); }
    else if constexpr (N == 6U) { const auto& [a0, a1, a2, a3, a4, a5] = obj; write_field(ds, a0); write_field(ds, a1); write_field(ds, a2); write_field(ds, a3); write_field(ds, a4); write_field(ds, a5); }
    else if constexpr (N == 7U) { const auto& [a0, a1, a2, a3, a4, a5, a6] = obj; write_field(ds, a0); write_field(ds, a1); write_field(ds, a2); write_field(ds, a3); write_field(ds, a4); write_field(ds, a5); write_field(ds, a6); }
    else if constexpr (N == 8U) { const auto& [a0, a1, a2, a3, a4, a5, a6, a7] = obj; write_field(ds, a0); write_field(ds, a1); write_field(ds, a2); write_field(ds, a3); write_field(ds, a4); write_field(ds, a5); write_field(ds, a6); write_field(ds, a7); }
    else { (void)ds; (void)obj; }
}

template <typename DS, typename T>
inline void read_aggregate(DS& ds, T& obj) {
    constexpr size_t N = aggregate_arity<T>();
    if constexpr (N == 1U) { auto& [a0] = obj; read_field(ds, a0); }
    else if constexpr (N == 2U) { auto& [a0, a1] = obj; read_field(ds, a0); read_field(ds, a1); }
    else if constexpr (N == 3U) { auto& [a0, a1, a2] = obj; read_field(ds, a0); read_field(ds, a1); read_field(ds, a2); }
    else if constexpr (N == 4U) { auto& [a0, a1, a2, a3] = obj; read_field(ds, a0); read_field(ds, a1); read_field(ds, a2); read_field(ds, a3); }
    else if constexpr (N == 5U) { auto& [a0, a1, a2, a3, a4] = obj; read_field(ds, a0); read_field(ds, a1); read_field(ds, a2); read_field(ds, a3); read_field(ds, a4); }
    else if constexpr (N == 6U) { auto& [a0, a1, a2, a3, a4, a5] = obj; read_field(ds, a0); read_field(ds, a1); read_field(ds, a2); read_field(ds, a3); read_field(ds, a4); read_field(ds, a5); }
    else if constexpr (N == 7U) { auto& [a0, a1, a2, a3, a4, a5, a6] = obj; read_field(ds, a0); read_field(ds, a1); read_field(ds, a2); read_field(ds, a3); read_field(ds, a4); read_field(ds, a5); read_field(ds, a6); }
    else if constexpr (N == 8U) { auto& [a0, a1, a2, a3, a4, a5, a6, a7] = obj; read_field(ds, a0); read_field(ds, a1); read_field(ds, a2); read_field(ds, a3); read_field(ds, a4); read_field(ds, a5); read_field(ds, a6); read_field(ds, a7); }
    else { (void)ds; (void)obj; }
}

template <typename DS, typename T>
inline void write_field(DS& ds, const T& val) {
    if constexpr (has_eoslib_serialize_tag<T>::value) {
        val._sp8de_eoslib_write(ds);
    } else if constexpr (has_stream_write<DS, T>::value) {
        ds << val;
    } else if constexpr (std::is_aggregate_v<T>) {
        write_aggregate(ds, val);
    }
}

template <typename DS, typename T>
inline void read_field(DS& ds, T& val) {
    if constexpr (has_eoslib_serialize_tag<T>::value) {
        val._sp8de_eoslib_read(ds);
    } else if constexpr (has_stream_read<DS, T>::value) {
        ds >> val;
    } else if constexpr (std::is_aggregate_v<T>) {
        read_aggregate(ds, val);
    }
}

} // namespace detail_pack

template <typename ST, typename T, size_t N>
inline datastream<ST>& operator<<(datastream<ST>& ds, const std::array<T, N>& arr) {
    for (size_t i = 0U; i < N; ++i) detail_pack::write_field(ds, arr[i]);
    return ds;
}
template <typename ST, typename T, size_t N>
inline datastream<ST>& operator>>(datastream<ST>& ds, std::array<T, N>& arr) {
    for (size_t i = 0U; i < N; ++i) detail_pack::read_field(ds, arr[i]);
    return ds;
}

template <typename ST, typename T>
inline datastream<ST>& operator<<(datastream<ST>& ds, const std::vector<T>& v) {
    ds << unsigned_int(static_cast<uint32_t>(v.size()));
    for (const auto& elem : v) detail_pack::write_field(ds, elem);
    return ds;
}
template <typename ST, typename T>
inline datastream<ST>& operator>>(datastream<ST>& ds, std::vector<T>& v) {
    unsigned_int sz{};
    ds >> sz;
    check(sz.value <= ds.remaining(), "vector size exceeds action buffer");
    v.resize(sz.value);
    for (uint32_t i = 0U; i < sz.value; ++i) detail_pack::read_field(ds, v[i]);
    return ds;
}

template <typename ST, typename... Args>
inline datastream<ST>& operator<<(datastream<ST>& ds, const std::tuple<Args...>& tup) {
    std::apply([&](const auto&... elems) { (detail_pack::write_field(ds, elems), ...); }, tup);
    return ds;
}
template <typename ST, typename... Args>
inline datastream<ST>& operator>>(datastream<ST>& ds, std::tuple<Args...>& tup) {
    std::apply([&](auto&... elems) { (detail_pack::read_field(ds, elems), ...); }, tup);
    return ds;
}

template <typename T>
inline size_t pack_size(const T& obj) {
    datastream<size_t> ss;
    detail_pack::write_field(ss, obj);
    return ss.tellp();
}

template <typename T>
inline std::vector<char> pack(const T& obj) {
    const size_t sz = pack_size(obj);
    std::vector<char> out(sz);
    if (sz > 0U) {
        datastream<char*> ds(out.data(), sz);
        detail_pack::write_field(ds, obj);
    }
    return out;
}

template <typename T>
inline T unpack(const char* data, size_t len) {
    datastream<const char*> ds(data, len);
    T out{};
    detail_pack::read_field(ds, out);
    return out;
}

template <typename T>
inline T unpack(const std::vector<char>& bytes) {
    return unpack<T>(bytes.empty() ? nullptr : bytes.data(), bytes.size());
}

} // namespace eosio

#define SP8DE_EOSLIB_CAT_I(a, b) a##b
#define SP8DE_EOSLIB_CAT(a, b) SP8DE_EOSLIB_CAT_I(a, b)

#define SP8DE_EOSLIB_WR_A(x) ::eosio::detail_pack::write_field(ds, this->x); SP8DE_EOSLIB_WR_B
#define SP8DE_EOSLIB_WR_B(x) ::eosio::detail_pack::write_field(ds, this->x); SP8DE_EOSLIB_WR_A
#define SP8DE_EOSLIB_WR_A_END
#define SP8DE_EOSLIB_WR_B_END

#define SP8DE_EOSLIB_RD_A(x) ::eosio::detail_pack::read_field(ds, this->x); SP8DE_EOSLIB_RD_B
#define SP8DE_EOSLIB_RD_B(x) ::eosio::detail_pack::read_field(ds, this->x); SP8DE_EOSLIB_RD_A
#define SP8DE_EOSLIB_RD_A_END
#define SP8DE_EOSLIB_RD_B_END
#define SP8DE_EOSLIB_RD_EXT_A(x) if (ds.remaining() > 0U) { ::eosio::detail_pack::read_field(ds, this->x); } SP8DE_EOSLIB_RD_EXT_B
#define SP8DE_EOSLIB_RD_EXT_B(x) if (ds.remaining() > 0U) { ::eosio::detail_pack::read_field(ds, this->x); } SP8DE_EOSLIB_RD_EXT_A
#define SP8DE_EOSLIB_RD_EXT_A_END
#define SP8DE_EOSLIB_RD_EXT_B_END

#define EOSLIB_SERIALIZE_EXT(TYPE, BASE_MEMBERS, EXT_MEMBERS) \
    using _sp8de_eoslib_serialized_tag = void; \
    template <typename DataStream> \
    void _sp8de_eoslib_write(DataStream& ds) const { \
        SP8DE_EOSLIB_CAT(SP8DE_EOSLIB_WR_A BASE_MEMBERS, _END) \
        SP8DE_EOSLIB_CAT(SP8DE_EOSLIB_WR_A EXT_MEMBERS, _END) \
        (void)ds; \
    } \
    template <typename DataStream> \
    void _sp8de_eoslib_read(DataStream& ds) { \
        SP8DE_EOSLIB_CAT(SP8DE_EOSLIB_RD_A BASE_MEMBERS, _END) \
        SP8DE_EOSLIB_CAT(SP8DE_EOSLIB_RD_EXT_A EXT_MEMBERS, _END) \
        (void)ds; \
    }

#define EOSLIB_SERIALIZE(TYPE, MEMBERS) \
    using _sp8de_eoslib_serialized_tag = void; \
    template <typename DataStream> \
    void _sp8de_eoslib_write(DataStream& ds) const { \
        SP8DE_EOSLIB_CAT(SP8DE_EOSLIB_WR_A MEMBERS, _END) \
        (void)ds; \
    } \
    template <typename DataStream> \
    void _sp8de_eoslib_read(DataStream& ds) { \
        SP8DE_EOSLIB_CAT(SP8DE_EOSLIB_RD_A MEMBERS, _END) \
        (void)ds; \
    }
