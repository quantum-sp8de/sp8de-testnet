// SPDX-License-Identifier: Apache-2.0
// SP8DE Antelope WASM32 Core Contract, `multi_index`, Inline Action & `EOSIO_DISPATCH` Layer
// (`wasm_cdt_shim/include/eosio/eosio.hpp`)

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#include <eosio/check.hpp>
#include <eosio/crypto.hpp>
#include <eosio/datastream.hpp>
#include <eosio/intrinsics.hpp>

namespace eosio {

struct name {
    enum raw : uint64_t {};
    uint64_t value = 0ULL;

    static constexpr uint8_t char_to_symbol(char c) noexcept {
        if (c >= 'a' && c <= 'z') return static_cast<uint8_t>((c - 'a') + 6);
        if (c >= '1' && c <= '5') return static_cast<uint8_t>((c - '1') + 1);
        return 0U;
    }

    static constexpr uint64_t from_str(std::string_view str) noexcept {
        uint64_t n = 0ULL;
        size_t i = 0U;
        for (; i < str.size() && i < 12U; ++i) {
            n |= static_cast<uint64_t>(char_to_symbol(str[i]) & 0x1FU) << (64U - 5U * (i + 1U));
        }
        if (i == 12U && str.size() > 12U) {
            n |= static_cast<uint64_t>(char_to_symbol(str[12]) & 0x0FU);
        }
        return n;
    }

    constexpr name() noexcept = default;
    constexpr name(uint64_t v) noexcept : value(v) {}
    constexpr name(raw r) noexcept : value(static_cast<uint64_t>(r)) {}
    explicit constexpr name(std::string_view s) noexcept : value(from_str(s)) {}

    constexpr operator raw() const noexcept { return static_cast<raw>(value); }

    std::string to_string() const {
        static const char* charmap = ".12345abcdefghijklmnopqrstuvwxyz";
        char str[13];
        uint64_t tmp = value;
        for (uint32_t i = 0U; i <= 12U; ++i) {
            char c = charmap[tmp & (i == 0U ? 0x0FU : 0x1FU)];
            str[12U - i] = c;
            tmp >>= (i == 0U ? 4U : 5U);
        }
        std::string res(str, 13U);
        while (!res.empty() && res.back() == '.') res.pop_back();
        return res;
    }

    friend constexpr bool operator==(name a, name b) noexcept { return a.value == b.value; }
    friend constexpr bool operator!=(name a, name b) noexcept { return a.value != b.value; }
    friend constexpr bool operator<(name a, name b) noexcept { return a.value < b.value; }
};

inline constexpr name same_payer = name(0ULL);

namespace literals {
inline constexpr name operator""_n(const char* s, size_t len) noexcept {
    return name(std::string_view(s, len));
}
} // namespace literals

using namespace literals;

struct permission_level {
    name actor;
    name permission;

    friend constexpr bool operator==(const permission_level& a, const permission_level& b) noexcept {
        return a.actor == b.actor && a.permission == b.permission;
    }
    friend constexpr bool operator!=(const permission_level& a, const permission_level& b) noexcept {
        return !(a == b);
    }
};

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, name n) { return ds << n.value; }
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, name& n) { return ds >> n.value; }

template <typename ST>
inline datastream<ST>& operator<<(datastream<ST>& ds, const permission_level& p) {
    return ds << p.actor << p.permission;
}
template <typename ST>
inline datastream<ST>& operator>>(datastream<ST>& ds, permission_level& p) {
    return ds >> p.actor >> p.permission;
}

// Host Authorization & Action Data Wrappers
inline uint32_t action_data_size() { return intrinsics::env_action_data_size(); }
inline uint32_t read_action_data(void* msg, uint32_t len) { return intrinsics::env_read_action_data(msg, len); }
inline bool has_auth(name n) { return intrinsics::env_has_auth(n.value); }
inline void require_auth(name n) { intrinsics::env_require_auth(n.value); }
inline void require_auth(const permission_level& p) { intrinsics::env_require_auth2(p.actor.value, p.permission.value); }
inline void require_recipient(name n) { intrinsics::env_require_recipient(n.value); }
inline bool is_account(name n) { return intrinsics::env_is_account(n.value); }

// Inline Action Serialization (`[account][name][vector<permission_level>][vector<char>]`) -> `env.send_inline`
struct action {
    name                          account;
    name                          act_name;
    std::vector<permission_level> authorization;
    std::vector<char>             data;

    template <typename T, std::enable_if_t<!std::is_same_v<std::decay_t<T>, std::vector<char>>, int> = 0>
    action(permission_level p, name acct, name nm, const T& value)
        : account(acct), act_name(nm), authorization{p}, data(pack(value)) {}

    action(permission_level p, name acct, name nm, std::vector<char> raw)
        : account(acct), act_name(nm), authorization{p}, data(std::move(raw)) {}

    template <typename T, std::enable_if_t<!std::is_same_v<std::decay_t<T>, std::vector<char>>, int> = 0>
    action(std::vector<permission_level> perms, name acct, name nm, const T& value)
        : account(acct), act_name(nm), authorization(std::move(perms)), data(pack(value)) {}

    action(std::vector<permission_level> perms, name acct, name nm, std::vector<char> raw)
        : account(acct), act_name(nm), authorization(std::move(perms)), data(std::move(raw)) {}

    void send() const {
        datastream<size_t> ss;
        ss << account << act_name << authorization << data;
        std::vector<char> wire(ss.tellp());
        datastream<char*> ds(wire.data(), wire.size());
        ds << account << act_name << authorization << data;
        intrinsics::env_send_inline(wire.data(), wire.size());
    }
};

template <name::raw ActionName, auto ActionPtr>
struct action_wrapper {
    name                          account;
    std::vector<permission_level> perms;

    action_wrapper(name code, permission_level p) : account(code), perms{p} {}
    action_wrapper(name code, std::vector<permission_level> ps) : account(code), perms(std::move(ps)) {}

    template <typename... Args>
    void send(Args&&... args) const {
        auto tup = std::tuple<std::decay_t<Args>...>(std::forward<Args>(args)...);
        action(perms, account, name(ActionName), pack(tup)).send();
    }
};

class contract {
public:
    contract(name receiver, name first_receiver, datastream<const char*> ds = datastream<const char*>(nullptr, 0U))
        : _self(receiver), _code(first_receiver), _first_receiver(first_receiver), _ds(ds) {}

    name get_self() const noexcept { return _self; }
    name get_code() const noexcept { return _code; }
    name get_first_receiver() const noexcept { return _first_receiver; }
    const datastream<const char*>& get_datastream() const noexcept { return _ds; }
    datastream<const char*>& get_datastream() noexcept { return _ds; }

protected:
    name                    _self;
    name                    _code;
    name                    _first_receiver;
    datastream<const char*> _ds;
};

// ============================================================================
// Secondary Index Traits & Antelope `db_idx*` Adapters
// ============================================================================
template <name::raw IndexName, typename Extractor>
struct indexed_by {
    static constexpr name::raw index_name = IndexName;
    using extractor_type = Extractor;
};

template <typename T, typename R, R (T::*Ptr)() const>
struct const_mem_fun {
    using result_type = R;
    static R extract(const T& row) { return (row.*Ptr)(); }
};

namespace detail_db {

template <typename Key>
struct sec_idx_ops;

template <>
struct sec_idx_ops<uint64_t> {
    static int32_t store(uint64_t scope, uint64_t tbl, uint64_t payer, uint64_t pk, const uint64_t& k) {
        return intrinsics::env_db_idx64_store(scope, tbl, payer, pk, &k);
    }
    static void update(int32_t itr, uint64_t payer, const uint64_t& k) {
        intrinsics::env_db_idx64_update(itr, payer, &k);
    }
    static void remove(int32_t itr) { intrinsics::env_db_idx64_remove(itr); }
    static int32_t next(int32_t itr, uint64_t* pk) { return intrinsics::env_db_idx64_next(itr, pk); }
    static int32_t previous(int32_t itr, uint64_t* pk) { return intrinsics::env_db_idx64_previous(itr, pk); }
    static int32_t find_primary(uint64_t code, uint64_t scope, uint64_t tbl, uint64_t& k, uint64_t pk) {
        return intrinsics::env_db_idx64_find_primary(code, scope, tbl, &k, pk);
    }
    static int32_t find_secondary(uint64_t code, uint64_t scope, uint64_t tbl, const uint64_t& k, uint64_t* pk) {
        return intrinsics::env_db_idx64_find_secondary(code, scope, tbl, &k, pk);
    }
    static int32_t lowerbound(uint64_t code, uint64_t scope, uint64_t tbl, uint64_t& k, uint64_t* pk) {
        return intrinsics::env_db_idx64_lowerbound(code, scope, tbl, &k, pk);
    }
    static int32_t upperbound(uint64_t code, uint64_t scope, uint64_t tbl, uint64_t& k, uint64_t* pk) {
        return intrinsics::env_db_idx64_upperbound(code, scope, tbl, &k, pk);
    }
    static int32_t end(uint64_t code, uint64_t scope, uint64_t tbl) {
        return intrinsics::env_db_idx64_end(code, scope, tbl);
    }
};

template <>
struct sec_idx_ops<uint128_t> {
    static int32_t store(uint64_t scope, uint64_t tbl, uint64_t payer, uint64_t pk, const uint128_t& k) {
        return intrinsics::env_db_idx128_store(scope, tbl, payer, pk, &k);
    }
    static void update(int32_t itr, uint64_t payer, const uint128_t& k) {
        intrinsics::env_db_idx128_update(itr, payer, &k);
    }
    static void remove(int32_t itr) { intrinsics::env_db_idx128_remove(itr); }
    static int32_t next(int32_t itr, uint64_t* pk) { return intrinsics::env_db_idx128_next(itr, pk); }
    static int32_t previous(int32_t itr, uint64_t* pk) { return intrinsics::env_db_idx128_previous(itr, pk); }
    static int32_t find_primary(uint64_t code, uint64_t scope, uint64_t tbl, uint128_t& k, uint64_t pk) {
        return intrinsics::env_db_idx128_find_primary(code, scope, tbl, &k, pk);
    }
    static int32_t find_secondary(uint64_t code, uint64_t scope, uint64_t tbl, const uint128_t& k, uint64_t* pk) {
        return intrinsics::env_db_idx128_find_secondary(code, scope, tbl, &k, pk);
    }
    static int32_t lowerbound(uint64_t code, uint64_t scope, uint64_t tbl, uint128_t& k, uint64_t* pk) {
        return intrinsics::env_db_idx128_lowerbound(code, scope, tbl, &k, pk);
    }
    static int32_t upperbound(uint64_t code, uint64_t scope, uint64_t tbl, uint128_t& k, uint64_t* pk) {
        return intrinsics::env_db_idx128_upperbound(code, scope, tbl, &k, pk);
    }
    static int32_t end(uint64_t code, uint64_t scope, uint64_t tbl) {
        return intrinsics::env_db_idx128_end(code, scope, tbl);
    }
};

template <>
struct sec_idx_ops<checksum256> {
    static void to_words(const checksum256& c, uint128_t w[2]) noexcept {
        // Antelope checksum256 secondary index word layout (big-endian 128-bit halves reversed per word)
        uint128_t hi = 0U, lo = 0U;
        for (size_t i = 0U; i < 16U; ++i) {
            hi = (hi << 8U) | static_cast<uint128_t>(c.bytes[i]);
            lo = (lo << 8U) | static_cast<uint128_t>(c.bytes[16U + i]);
        }
        w[0] = hi;
        w[1] = lo;
    }
    static checksum256 from_words(const uint128_t w[2]) noexcept {
        std::array<uint8_t, 32> b{};
        for (size_t i = 0U; i < 16U; ++i) {
            b[15U - i] = static_cast<uint8_t>((w[0] >> (8U * i)) & 0xFFU);
            b[31U - i] = static_cast<uint8_t>((w[1] >> (8U * i)) & 0xFFU);
        }
        return checksum256(b);
    }
    static int32_t store(uint64_t scope, uint64_t tbl, uint64_t payer, uint64_t pk, const checksum256& k) {
        uint128_t w[2];
        to_words(k, w);
        return intrinsics::env_db_idx256_store(scope, tbl, payer, pk, w, 2U);
    }
    static void update(int32_t itr, uint64_t payer, const checksum256& k) {
        uint128_t w[2];
        to_words(k, w);
        intrinsics::env_db_idx256_update(itr, payer, w, 2U);
    }
    static void remove(int32_t itr) { intrinsics::env_db_idx256_remove(itr); }
    static int32_t next(int32_t itr, uint64_t* pk) { return intrinsics::env_db_idx256_next(itr, pk); }
    static int32_t previous(int32_t itr, uint64_t* pk) { return intrinsics::env_db_idx256_previous(itr, pk); }
    static int32_t find_primary(uint64_t code, uint64_t scope, uint64_t tbl, checksum256& k, uint64_t pk) {
        uint128_t w[2] = {0U, 0U};
        const int32_t r = intrinsics::env_db_idx256_find_primary(code, scope, tbl, w, 2U, pk);
        if (r >= 0) k = from_words(w);
        return r;
    }
    static int32_t find_secondary(uint64_t code, uint64_t scope, uint64_t tbl, const checksum256& k, uint64_t* pk) {
        uint128_t w[2];
        to_words(k, w);
        return intrinsics::env_db_idx256_find_secondary(code, scope, tbl, w, 2U, pk);
    }
    static int32_t lowerbound(uint64_t code, uint64_t scope, uint64_t tbl, checksum256& k, uint64_t* pk) {
        uint128_t w[2];
        to_words(k, w);
        const int32_t r = intrinsics::env_db_idx256_lowerbound(code, scope, tbl, w, 2U, pk);
        if (r >= 0) k = from_words(w);
        return r;
    }
    static int32_t upperbound(uint64_t code, uint64_t scope, uint64_t tbl, checksum256& k, uint64_t* pk) {
        uint128_t w[2];
        to_words(k, w);
        const int32_t r = intrinsics::env_db_idx256_upperbound(code, scope, tbl, w, 2U, pk);
        if (r >= 0) k = from_words(w);
        return r;
    }
    static int32_t end(uint64_t code, uint64_t scope, uint64_t tbl) {
        return intrinsics::env_db_idx256_end(code, scope, tbl);
    }
};

template <name::raw Target, size_t Pos, typename... Indices>
struct resolve_sec_index;

template <name::raw Target, size_t Pos, typename First, typename... Rest>
struct resolve_sec_index<Target, Pos, First, Rest...> {
    static constexpr size_t index_pos = (First::index_name == Target)
        ? Pos
        : resolve_sec_index<Target, Pos + 1U, Rest...>::index_pos;
    using extractor_type = std::conditional_t<
        First::index_name == Target,
        typename First::extractor_type,
        typename resolve_sec_index<Target, Pos + 1U, Rest...>::extractor_type
    >;
};

template <name::raw Target, size_t Pos>
struct resolve_sec_index<Target, Pos> {
    static constexpr size_t index_pos = 16U;
    using extractor_type = void;
};

} // namespace detail_db

// ============================================================================
// Antelope `multi_index` Backed by `env.db_*_i64` & `env.db_idx*`
// ============================================================================
template <name::raw TableName, typename Row, typename... Indices>
class multi_index {
    static_assert(sizeof...(Indices) <= 16U, "Antelope multi_index supports at most 16 secondary indices");

    static constexpr uint64_t primary_table_id() noexcept { return static_cast<uint64_t>(TableName); }
    static constexpr uint64_t secondary_table_id(size_t idx_pos) noexcept {
        return (static_cast<uint64_t>(TableName) & 0xFFFFFFFFFFFFFFF0ULL) | (idx_pos & 0x0FULL);
    }

    static Row load_row_by_itr(int32_t itr) {
        check(itr >= 0, "cannot dereference end() multi_index iterator");
        const int32_t sz = intrinsics::env_db_get_i64(itr, nullptr, 0U);
        check(sz >= 0, "db_get_i64 size error");
        std::vector<char> buf(static_cast<size_t>(sz));
        if (sz > 0) {
            intrinsics::env_db_get_i64(itr, buf.data(), static_cast<uint32_t>(sz));
        }
        return unpack<Row>(buf);
    }

    template <size_t... Is>
    void store_all_secondary(uint64_t payer, uint64_t pk, const Row& row, std::index_sequence<Is...>) const {
        ((detail_db::sec_idx_ops<typename Indices::extractor_type::result_type>::store(
              _scope, secondary_table_id(Is), payer, pk, Indices::extractor_type::extract(row)
          )), ...);
        (void)payer; (void)pk; (void)row;
    }

    template <typename Idx = void>
    struct sec_updater {
        template <size_t Pos, typename IdxSpec>
        static void update_one(uint64_t code, uint64_t scope, uint64_t payer, uint64_t pk, const Row& row) {
            using key_t = typename IdxSpec::extractor_type::result_type;
            const uint64_t stbl = secondary_table_id(Pos);
            key_t existing{};
            const int32_t sitr = detail_db::sec_idx_ops<key_t>::find_primary(code, scope, stbl, existing, pk);
            const key_t next_k = IdxSpec::extractor_type::extract(row);
            if (sitr >= 0) {
                if (!(existing == next_k)) {
                    detail_db::sec_idx_ops<key_t>::update(sitr, payer, next_k);
                }
            } else {
                detail_db::sec_idx_ops<key_t>::store(scope, stbl, code, pk, next_k);
            }
        }
        template <size_t Pos, typename IdxSpec>
        static void remove_one(uint64_t code, uint64_t scope, uint64_t pk) {
            using key_t = typename IdxSpec::extractor_type::result_type;
            const uint64_t stbl = secondary_table_id(Pos);
            key_t existing{};
            const int32_t sitr = detail_db::sec_idx_ops<key_t>::find_primary(code, scope, stbl, existing, pk);
            if (sitr >= 0) {
                detail_db::sec_idx_ops<key_t>::remove(sitr);
            }
        }
    };

    template <size_t... Is>
    void update_all_secondary(uint64_t payer, uint64_t pk, const Row& row, std::index_sequence<Is...>) const {
        (sec_updater<>::template update_one<Is, Indices>(_code.value, _scope, payer, pk, row), ...);
        (void)payer; (void)pk; (void)row;
    }

    template <size_t... Is>
    void remove_all_secondary(uint64_t pk, std::index_sequence<Is...>) const {
        (sec_updater<>::template remove_one<Is, Indices>(_code.value, _scope, pk), ...);
        (void)pk;
    }

public:
    class iterator {
        friend class multi_index;
        const multi_index*          _tbl = nullptr;
        int32_t                     _itr = -1;
        mutable std::optional<Row>  _cache;

        const Row& deref() const {
            if (!_cache.has_value()) {
                _cache.emplace(load_row_by_itr(_itr));
            }
            return *_cache;
        }

    public:
        iterator() noexcept = default;
        iterator(const multi_index* t, int32_t i, std::optional<Row> c = std::nullopt)
            : _tbl(t), _itr(i), _cache(std::move(c)) {}

        const Row& operator*() const { return deref(); }
        const Row* operator->() const { return &deref(); }

        iterator& operator++() {
            check(_itr >= 0, "cannot increment end() iterator");
            uint64_t next_pk = 0ULL;
            _itr = intrinsics::env_db_next_i64(_itr, &next_pk);
            _cache.reset();
            return *this;
        }

        iterator& operator--() {
            uint64_t prev_pk = 0ULL;
            _itr = intrinsics::env_db_previous_i64(_itr, &prev_pk);
            check(_itr >= 0, "cannot decrement begin() iterator");
            _cache.reset();
            return *this;
        }

        bool operator==(const iterator& o) const noexcept {
            if (_itr < 0 && o._itr < 0) return true;
            return _itr == o._itr;
        }
        bool operator!=(const iterator& o) const noexcept { return !(*this == o); }
    };

    // CDT 4.x exposes multi_index::const_iterator (the mutable iterator was removed).
    // This shim's iterator is already read-only (operator* returns const Row&), so alias it.
    using const_iterator = iterator;

    template <size_t Pos, typename Extractor>
    class secondary_index_view {
        using key_t = typename Extractor::result_type;
        const multi_index* _parent;

        uint64_t stbl() const noexcept { return secondary_table_id(Pos); }

    public:
        struct sec_iterator {
            const multi_index*           parent = nullptr;
            int32_t                      sitr   = -1;
            uint64_t                     pk     = 0ULL;
            mutable std::optional<Row>   cache;

            const Row& deref() const {
                check(sitr >= 0, "cannot dereference secondary end() iterator");
                if (!cache.has_value()) {
                    const int32_t pitr = intrinsics::env_db_find_i64(
                        parent->_code.value, parent->_scope, primary_table_id(), pk
                    );
                    cache.emplace(load_row_by_itr(pitr));
                }
                return *cache;
            }

            const Row& operator*() const { return deref(); }
            const Row* operator->() const { return &deref(); }

            sec_iterator& operator++() {
                check(sitr >= 0, "cannot increment secondary end() iterator");
                uint64_t next_pk = 0ULL;
                sitr = detail_db::sec_idx_ops<key_t>::next(sitr, &next_pk);
                pk   = next_pk;
                cache.reset();
                return *this;
            }

            bool operator==(const sec_iterator& o) const noexcept {
                if (sitr < 0 && o.sitr < 0) return true;
                return sitr == o.sitr;
            }
            bool operator!=(const sec_iterator& o) const noexcept { return !(*this == o); }
        };

        explicit secondary_index_view(const multi_index* p) noexcept : _parent(p) {}

        sec_iterator end() const {
            const int32_t e = detail_db::sec_idx_ops<key_t>::end(_parent->_code.value, _parent->_scope, stbl());
            return sec_iterator{_parent, e, 0ULL, std::nullopt};
        }

        sec_iterator begin() const {
            key_t min_k{};
            uint64_t pk = 0ULL;
            const int32_t i = detail_db::sec_idx_ops<key_t>::lowerbound(
                _parent->_code.value, _parent->_scope, stbl(), min_k, &pk
            );
            return sec_iterator{_parent, i, pk, std::nullopt};
        }

        sec_iterator find(const key_t& k) const {
            uint64_t pk = 0ULL;
            const int32_t i = detail_db::sec_idx_ops<key_t>::find_secondary(
                _parent->_code.value, _parent->_scope, stbl(), k, &pk
            );
            if (i < 0) return end();
            return sec_iterator{_parent, i, pk, std::nullopt};
        }

        sec_iterator lower_bound(const key_t& k) const {
            key_t tmp = k;
            uint64_t pk = 0ULL;
            const int32_t i = detail_db::sec_idx_ops<key_t>::lowerbound(
                _parent->_code.value, _parent->_scope, stbl(), tmp, &pk
            );
            return sec_iterator{_parent, i, pk, std::nullopt};
        }

        sec_iterator upper_bound(const key_t& k) const {
            key_t tmp = k;
            uint64_t pk = 0ULL;
            const int32_t i = detail_db::sec_idx_ops<key_t>::upperbound(
                _parent->_code.value, _parent->_scope, stbl(), tmp, &pk
            );
            return sec_iterator{_parent, i, pk, std::nullopt};
        }

        template <typename Lambda>
        void modify(sec_iterator pos, name payer, Lambda&& updater) {
            check(pos.sitr >= 0, "cannot modify secondary end() iterator");
            auto pit = _parent->find(pos.pk);
            const_cast<multi_index*>(_parent)->modify(pit, payer, std::forward<Lambda>(updater));
        }

        sec_iterator erase(sec_iterator pos) {
            check(pos.sitr >= 0, "cannot erase secondary end() iterator");
            uint64_t next_pk = 0ULL;
            const int32_t next_sitr = detail_db::sec_idx_ops<key_t>::next(pos.sitr, &next_pk);
            auto pit = _parent->find(pos.pk);
            const_cast<multi_index*>(_parent)->erase(pit);
            if (next_sitr < 0) return end();
            return sec_iterator{_parent, next_sitr, next_pk, std::nullopt};
        }
    };

    multi_index(name code, uint64_t scope) noexcept : _code(code), _scope(scope) {}

    name get_code() const noexcept { return _code; }
    uint64_t get_scope() const noexcept { return _scope; }

    iterator end() const {
        return iterator(this, intrinsics::env_db_end_i64(_code.value, _scope, primary_table_id()));
    }

    iterator begin() const {
        return lower_bound(0ULL);
    }

    iterator find(uint64_t pk) const {
        const int32_t i = intrinsics::env_db_find_i64(_code.value, _scope, primary_table_id(), pk);
        if (i < 0) return end();
        return iterator(this, i);
    }

    iterator lower_bound(uint64_t pk) const {
        const int32_t i = intrinsics::env_db_lowerbound_i64(_code.value, _scope, primary_table_id(), pk);
        return iterator(this, i);
    }

    iterator upper_bound(uint64_t pk) const {
        const int32_t i = intrinsics::env_db_upperbound_i64(_code.value, _scope, primary_table_id(), pk);
        return iterator(this, i);
    }

    Row get(uint64_t pk, const char* error_msg = "unable to find key") const {
        const int32_t i = intrinsics::env_db_find_i64(_code.value, _scope, primary_table_id(), pk);
        check(i >= 0, error_msg);
        return load_row_by_itr(i);
    }

    template <name::raw IndexName>
    auto get_index() const {
        using resolved = detail_db::resolve_sec_index<IndexName, 0U, Indices...>;
        static_assert(resolved::index_pos < 16U, "secondary index name not found in multi_index");
        return secondary_index_view<resolved::index_pos, typename resolved::extractor_type>(this);
    }

    template <typename Lambda>
    iterator emplace(name payer, Lambda&& constructor) {
        check(_code == name(_code.value), "invalid multi_index code");
        Row row{};
        constructor(row);
        const uint64_t pk     = row.primary_key();
        const auto     packed = pack(row);
        const int32_t  itr    = intrinsics::env_db_store_i64(
            _scope, primary_table_id(), payer.value, pk,
            packed.empty() ? nullptr : packed.data(),
            static_cast<uint32_t>(packed.size())
        );
        store_all_secondary(payer.value, pk, row, std::index_sequence_for<Indices...>{});
        return iterator(this, itr, std::move(row));
    }

    template <typename Lambda>
    void modify(iterator pos, name payer, Lambda&& updater) {
        check(pos._itr >= 0, "cannot modify end() iterator");
        Row updated = *pos;
        const uint64_t orig_pk = updated.primary_key();
        updater(updated);
        check(updated.primary_key() == orig_pk, "cannot mutate primary_key during multi_index::modify");
        const auto packed = pack(updated);
#ifdef SP8DE_ACTIVE_WASM32_RAM_SELF_PAYER
        const uint64_t eff_payer = (payer.value != 0ULL) ? payer.value : _code.value;
#else
        const uint64_t eff_payer = payer.value;
#endif
        intrinsics::env_db_update_i64(
            pos._itr, eff_payer,
            packed.empty() ? nullptr : packed.data(),
            static_cast<uint32_t>(packed.size())
        );
        update_all_secondary(eff_payer, orig_pk, updated, std::index_sequence_for<Indices...>{});
        pos._cache = std::move(updated);
    }

    template <typename Lambda>
    void modify(const Row& obj, name payer, Lambda&& updater) {
        auto it = find(obj.primary_key());
        check(it != end(), "object passed to modify is not in multi_index");
        modify(it, payer, std::forward<Lambda>(updater));
    }

    iterator erase(iterator pos) {
        check(pos._itr >= 0, "cannot erase end() iterator");
        const uint64_t pk = (*pos).primary_key();
        uint64_t next_pk = 0ULL;
        const int32_t next_itr = intrinsics::env_db_next_i64(pos._itr, &next_pk);
        remove_all_secondary(pk, std::index_sequence_for<Indices...>{});
        intrinsics::env_db_remove_i64(pos._itr);
        if (next_itr < 0) return end();
        return iterator(this, next_itr);
    }

    uint64_t available_primary_key() const {
        const int32_t e = intrinsics::env_db_end_i64(_code.value, _scope, primary_table_id());
        if (e == -1) {
            return 0ULL; // Empty table
        }
        uint64_t max_pk = 0ULL;
        const int32_t prev = intrinsics::env_db_previous_i64(e, &max_pk);
        if (prev < 0) {
            return 0ULL;
        }
        check(max_pk < ~uint64_t(0ULL) - 1ULL, "no available_primary_key remaining");
        return max_pk + 1ULL;
    }

private:
    name     _code;
    uint64_t _scope;
};

// ============================================================================
// Binary Action Dispatcher (`execute_action` + `EOSIO_DISPATCH`)
// ============================================================================
template <typename T, typename... Args>
inline bool execute_action(name self, name code, void (T::*func)(Args...)) {
    const size_t size = action_data_size();
    std::vector<char> buf(size);
    if (size > 0U) {
        read_action_data(buf.data(), static_cast<uint32_t>(size));
    }
    datastream<const char*> ds(buf.empty() ? nullptr : buf.data(), size);
    std::tuple<std::decay_t<Args>...> args{};
    ds >> args;
    T inst(self, code, ds);
    std::apply([&](auto&&... unpacked) {
        (inst.*func)(std::forward<decltype(unpacked)>(unpacked)...);
    }, std::move(args));
    return true;
}

} // namespace eosio

using eosio::literals::operator""_n;

#define SP8DE_DISP_CASE_A(ACT) \
    case ::eosio::name(#ACT).value: \
        ::eosio::execute_action(::eosio::name(receiver), ::eosio::name(code), &OP_CONTRACT_CLASS::ACT); \
        break; \
    SP8DE_DISP_CASE_B
#define SP8DE_DISP_CASE_B(ACT) \
    case ::eosio::name(#ACT).value: \
        ::eosio::execute_action(::eosio::name(receiver), ::eosio::name(code), &OP_CONTRACT_CLASS::ACT); \
        break; \
    SP8DE_DISP_CASE_A
#define SP8DE_DISP_CASE_A_END
#define SP8DE_DISP_CASE_B_END

#define EOSIO_DISPATCH(TYPE, MEMBERS) \
extern "C" { \
    [[clang::export_name("apply")]] \
    void apply(uint64_t receiver, uint64_t code, uint64_t action) { \
        if (code == receiver) { \
            using OP_CONTRACT_CLASS = TYPE; \
            switch (action) { \
                SP8DE_EOSLIB_CAT(SP8DE_DISP_CASE_A MEMBERS, _END) \
                default: break; \
            } \
        } \
    } \
}
