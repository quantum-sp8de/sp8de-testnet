// SPDX-License-Identifier: Apache-2.0
// SP8DE Antelope WASM32 Singleton Table (`wasm_cdt_shim/include/eosio/singleton.hpp`)
// Uses exact Antelope CDT wire layout (`uint64_t pk = SingletonName` || `T value`) in `db_*_i64`.

#pragma once

#include <cstdint>
#include <vector>

#include <eosio/eosio.hpp>

namespace eosio {

template <name::raw SingletonName, typename T>
class singleton {
    static constexpr uint64_t table_id() noexcept { return static_cast<uint64_t>(SingletonName); }

    struct row_envelope {
        uint64_t pk = table_id();
        T        value{};
        uint64_t primary_key() const noexcept { return pk; }
        EOSLIB_SERIALIZE(row_envelope, (value))
    };

    using table_t = multi_index<static_cast<name::raw>(table_id()), row_envelope>;

public:
    singleton(name code, uint64_t scope) noexcept : _t(code, scope) {}

    bool exists() const {
        return _t.find(table_id()) != _t.end();
    }

    T get() const {
        auto it = _t.find(table_id());
        check(it != _t.end(), "singleton does not exist");
        return it->value;
    }

    T get_or_default(const T& def = T{}) const {
        auto it = _t.find(table_id());
        return (it != _t.end()) ? it->value : def;
    }

    void set(const T& val, name payer) {
        auto it = _t.find(table_id());
        if (it == _t.end()) {
            _t.emplace(payer, [&](auto& r) {
                r.pk    = table_id();
                r.value = val;
            });
        } else {
            _t.modify(it, payer, [&](auto& r) {
                r.value = val;
            });
        }
    }

    void remove() {
        auto it = _t.find(table_id());
        if (it != _t.end()) {
            _t.erase(it);
        }
    }

private:
    mutable table_t _t;
};

} // namespace eosio
