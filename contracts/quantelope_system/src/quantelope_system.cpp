// SPDX-License-Identifier: Apache-2.0
// Quantelope L1 System Contract Implementation (`quantelope_system.cpp`)

#include <algorithm>
#include <array>
#include <cstring>
#include <tuple>

#include <quantelope_system/quantelope_system.hpp>

namespace quantelope_system {

namespace {

std::string to_lower_hex(const std::vector<uint8_t>& raw) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.resize(raw.size() * 2U);
    for (size_t i = 0U; i < raw.size(); ++i) {
        out[2U * i]       = HEX[(raw[i] >> 4U) & 0x0FU];
        out[2U * i + 1U]  = HEX[raw[i] & 0x0FU];
    }
    return out;
}

bool is_valid_hybrid_keys(const eosio::public_key& classical_key, const eosio::public_key& pq_block_key) {
    if (classical_key.curve != 0U && classical_key.curve != 1U) {
        return false;
    }
    if (pq_block_key.curve != 3U || pq_block_key.data[0] != 0x4DU) {
        return false;
    }
    return true;
}

bool is_eligible_candidate(const producer_info& p, bool require_pq_finalizers) {
    if (!p.is_active || !p.approved) {
        return false;
    }
    if (!is_valid_hybrid_keys(p.classical_key, p.pq_block_key)) {
        return false;
    }
    if (require_pq_finalizers) {
        if (!p.has_pq_finkey ||
            p.finalizer_bls_96b.size() != BLS_G1_AFFINE_BYTES ||
            p.pq_raw_pk_1952b.size() != MLDSA65_PK_BYTES) {
            return false;
        }
    }
    return true;
}

size_t count_eligible_candidates(const producers_table& prods, bool require_pq_finalizers) {
    size_t count = 0U;
    for (auto it = prods.begin(); it != prods.end(); ++it) {
        if (is_eligible_candidate(*it, require_pq_finalizers)) {
            ++count;
        }
    }
    return count;
}

struct wire_key_weight {
    eosio::public_key key;
    uint16_t          weight = 1U;
    EOSLIB_SERIALIZE(wire_key_weight, (key)(weight))
};

struct wire_block_signing_auth_v0 {
    uint32_t                     threshold = 2U;
    std::vector<wire_key_weight> keys;
    EOSLIB_SERIALIZE(wire_block_signing_auth_v0, (threshold)(keys))
};

struct wire_producer_authority {
    eosio::name                producer_name;
    eosio::unsigned_int        authority_variant = eosio::unsigned_int(0U);
    wire_block_signing_auth_v0 authority;
    EOSLIB_SERIALIZE(wire_producer_authority, (producer_name)(authority_variant)(authority))
};

struct wire_finalizer_authority {
    std::string          description;
    uint64_t             weight = 1ULL;
    std::vector<uint8_t> public_key;
    EOSLIB_SERIALIZE(wire_finalizer_authority, (description)(weight)(public_key))
};

struct wire_finalizer_policy {
    uint64_t                              threshold = 0ULL;
    std::vector<wire_finalizer_authority> finalizers;
    EOSLIB_SERIALIZE(wire_finalizer_policy, (threshold)(finalizers))
};

struct finpol_hash_row {
    uint64_t             id           = 0ULL;
    std::vector<uint8_t> digest_bytes = {};
    uint64_t primary_key() const noexcept { return id; }
    EOSLIB_SERIALIZE(finpol_hash_row, (id)(digest_bytes))
};
using finpol_hash_table = eosio::multi_index<"finpolhash"_n, finpol_hash_row>;

struct qrandom_staker_div_view {
    eosio::name staker         = {};
    int64_t     staked_spax    = 0LL;
    uint64_t    div_debt_e12   = 0ULL;
    int64_t     unclaimed_qrc  = 0LL;
    uint64_t    spax_debt_e12  = 0ULL;
    int64_t     unclaimed_spax = 0LL;
    uint64_t primary_key() const noexcept { return staker.value; }
    EOSLIB_SERIALIZE(
        qrandom_staker_div_view,
        (staker)(staked_spax)(div_debt_e12)(unclaimed_qrc)(spax_debt_e12)(unclaimed_spax)
    )
};
using qrandom_stakerdivs_view_table = eosio::multi_index<"stakerdivs"_n, qrandom_staker_div_view>;

int64_t get_producer_own_bond_units(eosio::name self_acct, eosio::name prod) {
    int64_t total = 0LL;
    voters_table voters(self_acct, self_acct.value);
    auto v_it = voters.find(prod.value);
    if (v_it != voters.end() && v_it->staked > 0LL) {
        total = v_it->staked;
    }
    if (eosio::is_account("qrandom.para"_n)) {
        qrandom_stakerdivs_view_table sdivs("qrandom.para"_n, prod.value);
        auto sd_it = sdivs.find(prod.value);
        if (sd_it != sdivs.end() && sd_it->staked_spax > 0LL) {
            if (sd_it->staked_spax > eosio::asset::max_amount - total) {
                total = eosio::asset::max_amount;
            } else {
                total += sd_it->staked_spax;
            }
        }
    }
    return total;
}

} // namespace

void quantelope_system_contract::activate(eosio::checksum256 feature_digest) {
    eosio::require_auth(get_self());
    eosio::intrinsics::env_preactivate_feature(feature_digest.bytes.data());
}

void quantelope_system_contract::setwasmcfg(uint32_t max_linear_memory_init) {
    eosio::require_auth(get_self());
    const uint32_t effective_init = max_linear_memory_init < 65536U ? 524288U : max_linear_memory_init;
    const uint32_t vals[12] = {
        0U,             // version = 0
        4096U,          // max_mutable_global_bytes
        2048U,          // max_table_elements
        16384U,         // max_section_elements
        effective_init, // max_linear_memory_init
        16384U,         // max_func_local_bytes
        1024U,          // max_nested_structures
        8192U,          // max_symbol_bytes
        20971520U,      // max_module_bytes
        20971520U,      // max_code_bytes
        528U,           // max_pages
        251U            // max_call_depth
    };
    eosio::intrinsics::env_set_wasm_parameters_packed(vals, sizeof(vals));
}

void quantelope_system_contract::setpriv(eosio::name account, uint8_t is_priv) {
    eosio::require_auth(get_self());
    eosio::check(eosio::is_account(account), "account does not exist");
    eosio::intrinsics::env_set_privileged(account.value, is_priv != 0U);
}

void quantelope_system_contract::init(uint32_t version, eosio::symbol core) {
    eosio::require_auth(get_self());
    eosio::check(version == 0U, "unsupported system init version");
    eosio::check(core == SPAX_SYMBOL || core == SPX_SYMBOL, "core symbol must be 4,SPAX or 4,SPX");

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (!g_sgt.exists()) {
        global_state st;
        st.core_symbol = core;
        g_sgt.set(st, get_self());
    }
}

void quantelope_system_contract::buyrambytes(eosio::name payer, eosio::name receiver, uint32_t bytes) {
    eosio::require_auth(payer);
    eosio::check(eosio::is_account(receiver), "receiver account does not exist");
    eosio::check(bytes > 0U, "must purchase positive RAM bytes");
    eosio::check(bytes <= MAX_BUYRAMBYTES_PER_TX, "buyrambytes exceeds MAX_BUYRAMBYTES_PER_TX (1 MiB)");

    const uint64_t kib       = (static_cast<uint64_t>(bytes) + 1023ULL) / 1024ULL;
    const uint64_t fee_u64   = kib * static_cast<uint64_t>(RAM_PRICE_UNITS_PER_KIB);
    eosio::check(fee_u64 > 0ULL && fee_u64 <= static_cast<uint64_t>(eosio::asset::max_amount), "RAM fee overflow");
    const int64_t  fee_units = static_cast<int64_t>(fee_u64);

    int64_t ram_bytes = -1LL;
    int64_t net_w     = -1LL;
    int64_t cpu_w     = -1LL;
    eosio::intrinsics::env_get_resource_limits(receiver.value, &ram_bytes, &net_w, &cpu_w);
    if (ram_bytes >= 0LL) {
        const uint64_t updated = static_cast<uint64_t>(ram_bytes) + static_cast<uint64_t>(bytes);
        eosio::check(updated <= static_cast<uint64_t>(INT64_MAX), "RAM limit overflow");
        eosio::intrinsics::env_set_resource_limits(receiver.value, static_cast<int64_t>(updated), net_w, cpu_w);
    }

    global_state_singleton g_sgt(get_self(), get_self().value);
    const eosio::symbol active_sym = g_sgt.exists() ? g_sgt.get().core_symbol : SPAX_SYMBOL;

    if (payer != get_self() && eosio::is_account("eosio.token"_n)) {
        if (eosio::is_account("qrandom.para"_n)) {
            const int64_t bp_fee = static_cast<int64_t>(
                (static_cast<__uint128_t>(fee_units) * static_cast<__uint128_t>(RAM_FEE_BP_POOL_BPS)) / 10000ULL
            );
            const int64_t ram_fee = fee_units - bp_fee;
            if (bp_fee > 0LL) {
                eosio::action(
                    eosio::permission_level{payer, "active"_n},
                    "eosio.token"_n,
                    "transfer"_n,
                    std::make_tuple(payer, "qrandom.para"_n, eosio::asset(bp_fee, active_sym), std::string("ramfee_bp_pool"))
                ).send();
            }
            if (ram_fee > 0LL && eosio::is_account("eosio.ram"_n)) {
                eosio::action(
                    eosio::permission_level{payer, "active"_n},
                    "eosio.token"_n,
                    "transfer"_n,
                    std::make_tuple(payer, "eosio.ram"_n, eosio::asset(ram_fee, active_sym), std::string("buy ram"))
                ).send();
            }
        } else if (eosio::is_account("eosio.ram"_n)) {
            eosio::action(
                eosio::permission_level{payer, "active"_n},
                "eosio.token"_n,
                "transfer"_n,
                std::make_tuple(payer, "eosio.ram"_n, eosio::asset(fee_units, active_sym), std::string("buy ram"))
            ).send();
        }
    }
}

void quantelope_system_contract::buyram(eosio::name payer, eosio::name receiver, eosio::asset quant) {
    eosio::require_auth(payer);
    eosio::check(eosio::is_account(receiver), "receiver account does not exist");

    global_state_singleton g_sgt(get_self(), get_self().value);
    const eosio::symbol active_sym = g_sgt.exists() ? g_sgt.get().core_symbol : SPAX_SYMBOL;
    eosio::check(
        quant.is_valid() && quant.symbol == active_sym && quant.amount >= RAM_PRICE_UNITS_PER_KIB,
        "quant must be >= 0.0100 SPAX"
    );

    const uint64_t kib = static_cast<uint64_t>(quant.amount) / static_cast<uint64_t>(RAM_PRICE_UNITS_PER_KIB);
    const uint64_t bytes_u64 = kib * 1024ULL;
    eosio::check(bytes_u64 > 0ULL && bytes_u64 <= MAX_BUYRAMBYTES_PER_TX, "buyram exceeds MAX_BUYRAMBYTES_PER_TX (1 MiB)");
    const int64_t fee_units = static_cast<int64_t>(kib * static_cast<uint64_t>(RAM_PRICE_UNITS_PER_KIB));

    int64_t ram_bytes = -1LL;
    int64_t net_w     = -1LL;
    int64_t cpu_w     = -1LL;
    eosio::intrinsics::env_get_resource_limits(receiver.value, &ram_bytes, &net_w, &cpu_w);
    if (ram_bytes >= 0LL) {
        const uint64_t updated = static_cast<uint64_t>(ram_bytes) + bytes_u64;
        eosio::check(updated <= static_cast<uint64_t>(INT64_MAX), "RAM limit overflow");
        eosio::intrinsics::env_set_resource_limits(receiver.value, static_cast<int64_t>(updated), net_w, cpu_w);
    }

    if (payer != get_self() && eosio::is_account("eosio.token"_n)) {
        if (eosio::is_account("qrandom.para"_n)) {
            const int64_t bp_fee = static_cast<int64_t>(
                (static_cast<__uint128_t>(fee_units) * static_cast<__uint128_t>(RAM_FEE_BP_POOL_BPS)) / 10000ULL
            );
            const int64_t ram_fee = fee_units - bp_fee;
            if (bp_fee > 0LL) {
                eosio::action(
                    eosio::permission_level{payer, "active"_n},
                    "eosio.token"_n,
                    "transfer"_n,
                    std::make_tuple(payer, "qrandom.para"_n, eosio::asset(bp_fee, active_sym), std::string("ramfee_bp_pool"))
                ).send();
            }
            if (ram_fee > 0LL && eosio::is_account("eosio.ram"_n)) {
                eosio::action(
                    eosio::permission_level{payer, "active"_n},
                    "eosio.token"_n,
                    "transfer"_n,
                    std::make_tuple(payer, "eosio.ram"_n, eosio::asset(ram_fee, active_sym), std::string("buy ram"))
                ).send();
            }
        } else if (eosio::is_account("eosio.ram"_n)) {
            eosio::action(
                eosio::permission_level{payer, "active"_n},
                "eosio.token"_n,
                "transfer"_n,
                std::make_tuple(payer, "eosio.ram"_n, eosio::asset(fee_units, active_sym), std::string("buy ram"))
            ).send();
        }
    }
}

void quantelope_system_contract::migratesym(std::vector<eosio::name> delband_scopes) {
    eosio::require_auth(get_self());

    global_state_singleton g_sgt(get_self(), get_self().value);
    global_state st = g_sgt.get_or_default(global_state{});
    st.core_symbol = SPAX_SYMBOL;
    g_sgt.set(st, get_self());

    for (const auto& scope_acct : delband_scopes) {
        del_bandwidth_table del_tbl(get_self(), scope_acct.value);
        for (auto it = del_tbl.begin(); it != del_tbl.end(); ++it) {
            if (it->net_weight.symbol == SPX_SYMBOL || it->cpu_weight.symbol == SPX_SYMBOL) {
                del_tbl.modify(it, eosio::same_payer, [&](auto& r) {
                    if (r.net_weight.symbol == SPX_SYMBOL) {
                        r.net_weight = eosio::asset(r.net_weight.amount, SPAX_SYMBOL);
                    }
                    if (r.cpu_weight.symbol == SPX_SYMBOL) {
                        r.cpu_weight = eosio::asset(r.cpu_weight.amount, SPAX_SYMBOL);
                    }
                });
            }
        }
    }
}

void quantelope_system_contract::delegatebw(
    eosio::name  from,
    eosio::name  receiver,
    eosio::asset stake_net_quantity,
    eosio::asset stake_cpu_quantity,
    bool         transfer
) {
    eosio::require_auth(from);
    eosio::check(eosio::is_account(receiver), "receiver account does not exist");
    global_state_singleton g_sgt(get_self(), get_self().value);
    const eosio::symbol active_sym = g_sgt.exists() ? g_sgt.get().core_symbol : SPAX_SYMBOL;
    eosio::check(stake_net_quantity.symbol == active_sym && stake_cpu_quantity.symbol == active_sym,
                 "stake quantity symbol mismatch with core_symbol");
    eosio::check(stake_net_quantity.amount >= 0LL && stake_cpu_quantity.amount >= 0LL,
                 "cannot stake negative amount");
    eosio::check(
        stake_net_quantity.amount <= eosio::asset::max_amount - stake_cpu_quantity.amount,
        "stake amount overflow"
    );
    const int64_t total_amt = stake_net_quantity.amount + stake_cpu_quantity.amount;
    eosio::check(total_amt > 0LL, "must stake a positive amount");

    const eosio::name owner = transfer ? receiver : from;
    if (transfer) {
        eosio::check(from != receiver, "cannot transfer to self while delegating");
    }

    del_bandwidth_table del_tbl(get_self(), owner.value);
    auto dit = del_tbl.find(receiver.value);
    if (dit == del_tbl.end()) {
        del_tbl.emplace(from, [&](auto& r) {
            r.from       = owner;
            r.to         = receiver;
            r.net_weight = stake_net_quantity;
            r.cpu_weight = stake_cpu_quantity;
        });
    } else {
        eosio::check(
            dit->net_weight.amount <= eosio::asset::max_amount - stake_net_quantity.amount &&
            dit->cpu_weight.amount <= eosio::asset::max_amount - stake_cpu_quantity.amount,
            "delegated bandwidth overflow"
        );
        del_tbl.modify(dit, eosio::same_payer, [&](auto& r) {
            r.net_weight += stake_net_quantity;
            r.cpu_weight += stake_cpu_quantity;
        });
    }

    voters_table voters(get_self(), get_self().value);
    auto vit = voters.find(owner.value);
    std::vector<eosio::name> active_voted_prods;
    if (vit == voters.end()) {
        voters.emplace(from, [&](auto& v) {
            v.owner  = owner;
            v.staked = total_amt;
        });
    } else {
        eosio::check(vit->staked <= eosio::asset::max_amount - total_amt, "voter total staked overflow");
        active_voted_prods = vit->producers;
        voters.modify(vit, eosio::same_payer, [&](auto& v) {
            v.staked += total_amt;
        });
    }

    if (!active_voted_prods.empty()) {
        producers_table prods(get_self(), get_self().value);
        const uint64_t delta_votes = static_cast<uint64_t>(total_amt);
        for (const auto& prod : active_voted_prods) {
            auto pit = prods.find(prod.value);
            if (pit != prods.end()) {
                prods.modify(pit, eosio::same_payer, [&](auto& p) {
                    p.total_votes += delta_votes;
                });
            }
        }
        if (g_sgt.exists() && g_sgt.get().savanna_active &&
            collect_scheduled_candidates(true).size() >= 3U) {
            push_schedules_internal(from, true);
        }
    }

    int64_t ram_bytes = -1LL;
    int64_t net_w     = -1LL;
    int64_t cpu_w     = -1LL;
    eosio::intrinsics::env_get_resource_limits(receiver.value, &ram_bytes, &net_w, &cpu_w);
    const int64_t next_net = (net_w < 0LL) ? stake_net_quantity.amount : (net_w + stake_net_quantity.amount);
    const int64_t next_cpu = (cpu_w < 0LL) ? stake_cpu_quantity.amount : (cpu_w + stake_cpu_quantity.amount);
    eosio::intrinsics::env_set_resource_limits(receiver.value, ram_bytes, next_net, next_cpu);

    if (from != get_self() && eosio::is_account("eosio.stake"_n) && eosio::is_account("eosio.token"_n)) {
        eosio::action(
            eosio::permission_level{from, "active"_n},
            "eosio.token"_n,
            "transfer"_n,
            std::make_tuple(from, "eosio.stake"_n, eosio::asset(total_amt, active_sym), std::string("stake bandwidth"))
        ).send();
    }
}

void quantelope_system_contract::regproducer(
    eosio::name       producer,
    eosio::public_key classical_key,
    eosio::public_key pq_block_key,
    std::string       url,
    uint16_t          location
) {
    eosio::require_auth(producer);
    eosio::check(url.size() <= 512U, "url too long");
    eosio::check(is_valid_hybrid_keys(classical_key, pq_block_key),
                 "regproducer requires 1x classical K1/R1 key and 1x PUB_MLDSA65_ key");

    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    bool row_approved = false;
    bool row_has_pq   = false;
    if (pit == prods.end()) {
        prods.emplace(producer, [&](auto& p) {
            p.owner         = producer;
            p.classical_key = classical_key;
            p.pq_block_key  = pq_block_key;
            p.url           = std::move(url);
            p.location      = location;
            p.is_active     = true;
            p.approved      = false;
        });
    } else {
        row_approved = pit->approved;
        row_has_pq   = pit->has_pq_finkey;
        prods.modify(pit, eosio::same_payer, [&](auto& p) {
            p.classical_key = classical_key;
            p.pq_block_key  = pq_block_key;
            p.url           = std::move(url);
            p.location      = location;
            p.is_active     = true;
        });
    }

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active &&
        row_approved && row_has_pq &&
        collect_scheduled_candidates(true).size() >= 3U) {
        push_schedules_internal(producer, true);
    }
}

void quantelope_system_contract::approveprod(eosio::name producer, bool approved) {
    eosio::require_auth(get_self());
    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    eosio::check(pit != prods.end(), "producer not registered");

    if (approved) {
        prodmeta_table pmeta(get_self(), get_self().value);
        auto m_it = pmeta.find(producer.value);
        eosio::check(m_it == pmeta.end() || !m_it->slashed, "cannot approve slashed producer; clear slash first");
    }

    global_state_singleton g_sgt(get_self(), get_self().value);
    const bool savanna_on = g_sgt.exists() && g_sgt.get().savanna_active;
    if (savanna_on && !approved) {
        const auto cur_cands = collect_scheduled_candidates(true);
        size_t remaining = 0U;
        for (const auto& c : cur_cands) {
            if (c.owner != producer) {
                ++remaining;
            }
        }
        // Also count any eligible standby producer that would step in if `producer` leaves a capped group
        if (remaining < 3U) {
            prods.modify(pit, get_self(), [&](auto& p) { p.approved = false; });
            const size_t after_cnt = collect_scheduled_candidates(true).size();
            if (after_cnt < 3U) {
                prods.modify(pit, get_self(), [&](auto& p) { p.approved = true; });
                eosio::check(false, "cannot unapprove below 3 active approved finalizers");
            }
            push_schedules_internal(get_self(), true);
            return;
        }
    }

    prods.modify(pit, get_self(), [&](auto& p) {
        p.approved = approved;
    });

    if (savanna_on) {
        const auto next_cands = collect_scheduled_candidates(true);
        if (!approved) {
            eosio::check(next_cands.size() >= 3U, "cannot unapprove below 3 active approved finalizers");
            push_schedules_internal(get_self(), true);
        } else if (next_cands.size() >= 3U) {
            push_schedules_internal(get_self(), true);
        }
    }
}

void quantelope_system_contract::rmvproducer(eosio::name producer) {
    eosio::require_auth(get_self());
    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    eosio::check(pit != prods.end(), "producer not registered");

    global_state_singleton g_sgt(get_self(), get_self().value);
    const bool savanna_on = g_sgt.exists() && g_sgt.get().savanna_active;
    if (savanna_on) {
        const bool prev_active   = pit->is_active;
        const bool prev_approved = pit->approved;
        prods.modify(pit, get_self(), [&](auto& p) {
            p.is_active = false;
            p.approved  = false;
        });
        const size_t after_cnt = collect_scheduled_candidates(true).size();
        if (after_cnt < 3U) {
            prods.modify(pit, get_self(), [&](auto& p) {
                p.is_active = prev_active;
                p.approved  = prev_approved;
            });
            eosio::check(false, "need >= 3 active approved hybrid-keyed PQ finalizer producers");
        }
        push_schedules_internal(get_self(), true);
        return;
    }

    prods.modify(pit, get_self(), [&](auto& p) {
        p.is_active = false;
        p.approved  = false;
    });
}

void quantelope_system_contract::regfinkey(
    eosio::name          producer,
    std::vector<uint8_t> finalizer_bls_96b,
    std::vector<uint8_t> bls_pop_sig
) {
    eosio::require_auth(producer);
    eosio::check(finalizer_bls_96b.size() == BLS_G1_AFFINE_BYTES, "BLS finalizer key must be 96 bytes");
    eosio::check(!bls_pop_sig.empty(), "BLS proof-of-possession signature required");

    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    eosio::check(pit != prods.end(), "producer not registered; call regproducer first");

    global_state_singleton g_sgt(get_self(), get_self().value);
    const auto g = g_sgt.get_or_default(global_state{});
    eosio::check(
        !g.savanna_active && !pit->has_pq_finkey,
        "use regpqfinkey once PQ finalizer keys are active"
    );

    for (auto it = prods.begin(); it != prods.end(); ++it) {
        if (it->owner != producer && it->finalizer_bls_96b == finalizer_bls_96b) {
            eosio::check(false, "duplicate BLS finalizer key across producers");
        }
    }

    const bool is_approved_active = pit->approved && pit->is_active;
    prods.modify(pit, eosio::same_payer, [&](auto& p) {
        p.finalizer_bls_96b = std::move(finalizer_bls_96b);
        p.has_finkey        = true;
    });

    if (is_approved_active && count_eligible_candidates(prods, false) >= 3U) {
        push_schedules_internal(producer, false);
    }
}

void quantelope_system_contract::regpqfinkey(
    eosio::name          producer,
    std::vector<uint8_t> finalizer_bls_96b,
    std::vector<uint8_t> pq_raw_pk_1952b,
    std::vector<uint8_t> pq_pop_sig_3309b
) {
    eosio::require_auth(producer);
    eosio::check(finalizer_bls_96b.size() == BLS_G1_AFFINE_BYTES, "finalizer BLS key must be 96 bytes");
    eosio::check(pq_raw_pk_1952b.size() == MLDSA65_PK_BYTES, "ML-DSA-65 finalizer key must be 1952 bytes");
    eosio::check(pq_pop_sig_3309b.size() == MLDSA65_SIG_BYTES, "ML-DSA-65 PoP signature must be 3309 bytes");

    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    eosio::check(pit != prods.end(), "producer not registered; call regproducer first");

    for (auto it = prods.begin(); it != prods.end(); ++it) {
        if (it->owner != producer) {
            eosio::check(it->finalizer_bls_96b != finalizer_bls_96b, "duplicate BLS finalizer key");
            eosio::check(it->pq_raw_pk_1952b != pq_raw_pk_1952b, "duplicate ML-DSA-65 finalizer key");
        }
    }

    // Reconstruct exact C++ pqc_core::compute_pq_finalizer_pop_digest preimage:
    //   "QUANTELOPE_PQFIN_POP_V1" (23B) || LE64(producer.value) (8B) || pq_raw_pk_1952b (1952B)
    static constexpr char POP_PREFIX[24] = "QUANTELOPE_PQFIN_POP_V1";
    static constexpr char POP_CTX[16]    = "sp8de.qc.pop:v1";

    std::vector<uint8_t> preimage;
    preimage.reserve(23U + 8U + MLDSA65_PK_BYTES);
    preimage.insert(preimage.end(), POP_PREFIX, POP_PREFIX + 23U);
    for (unsigned i = 0U; i < 8U; ++i) {
        preimage.push_back(static_cast<uint8_t>((producer.value >> (8U * i)) & 0xFFU));
    }
    preimage.insert(preimage.end(), pq_raw_pk_1952b.begin(), pq_raw_pk_1952b.end());

    const eosio::checksum256 pop_dig = eosio::sha256(reinterpret_cast<const char*>(preimage.data()), static_cast<uint32_t>(preimage.size()));
    eosio::assert_mldsa65(
        pq_raw_pk_1952b.data(),
        static_cast<uint32_t>(pq_raw_pk_1952b.size()),
        pop_dig.data(),
        32U,
        POP_CTX,
        15U,
        pq_pop_sig_3309b.data(),
        static_cast<uint32_t>(pq_pop_sig_3309b.size())
    );

    const bool is_approved_active = pit->approved && pit->is_active;
    prods.modify(pit, eosio::same_payer, [&](auto& p) {
        p.finalizer_bls_96b = std::move(finalizer_bls_96b);
        p.pq_raw_pk_1952b   = std::move(pq_raw_pk_1952b);
        p.has_finkey        = true;
        p.has_pq_finkey     = true;
    });

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active &&
        is_approved_active &&
        collect_scheduled_candidates(true).size() >= 3U) {
        push_schedules_internal(producer, true);
    }
}

void quantelope_system_contract::voteproducer(
    eosio::name              voter,
    eosio::name              proxy,
    std::vector<eosio::name> producers
) {
    eosio::require_auth(voter);
    eosio::check(proxy == eosio::name(0ULL), "voting proxies disabled");
    eosio::check(producers.size() <= 30U, "too many producers voted");
    for (size_t i = 1U; i < producers.size(); ++i) {
        eosio::check(producers[i - 1U] < producers[i], "producer votes must be strictly sorted and unique");
    }

    voters_table voters(get_self(), get_self().value);
    auto vit = voters.find(voter.value);
    eosio::check(
        vit != voters.end() && vit->staked > 0LL,
        "voter must stake bandwidth via delegatebw before voting"
    );
    const uint64_t weight = static_cast<uint64_t>(vit->staked);

    producers_table prods(get_self(), get_self().value);
    for (const auto& prev_p : vit->producers) {
        auto pit = prods.find(prev_p.value);
        if (pit != prods.end()) {
            prods.modify(pit, eosio::same_payer, [&](auto& p) {
                p.total_votes = (p.total_votes >= weight) ? (p.total_votes - weight) : 0ULL;
            });
        }
    }

    for (const auto& target : producers) {
        auto pit = prods.find(target.value);
        eosio::check(pit != prods.end() && pit->is_active && pit->approved, "voted producer is not active and approved");
        prods.modify(pit, eosio::same_payer, [&](auto& p) {
            p.total_votes += weight;
        });
    }

    voters.modify(vit, eosio::same_payer, [&](auto& v) {
        v.producers = std::move(producers);
    });

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active &&
        collect_scheduled_candidates(true).size() >= 3U) {
        push_schedules_internal(voter, true);
    }
}

void quantelope_system_contract::switchtosvnn() {
    eosio::require_auth(get_self());
    push_schedules_internal(get_self(), true);

    global_state_singleton g_sgt(get_self(), get_self().value);
    global_state st = g_sgt.get_or_default();
    st.savanna_active    = true;
    st.policy_generation += 1ULL;
    g_sgt.set(st, get_self());
}

void quantelope_system_contract::setvalgate(
    bool    enforce_validator_bond,
    int64_t min_validator_spax_units,
    bool    enforce_operator_group_cap,
    uint8_t max_validators_per_group
) {
    eosio::require_auth(get_self());
    eosio::check(
        min_validator_spax_units >= 0LL && min_validator_spax_units <= eosio::asset::max_amount,
        "min_validator_spax_units out of range"
    );
    eosio::check(
        max_validators_per_group >= 1U && max_validators_per_group <= static_cast<uint8_t>(MAX_FINALIZERS),
        "max_validators_per_group must be in [1..7]"
    );

    valgate_singleton vg_sgt(get_self(), get_self().value);
    const bool had_prev = vg_sgt.exists();
    const validator_gate_config prev_cfg = vg_sgt.get_or_default(validator_gate_config{});
    validator_gate_config cfg{};
    cfg.enforce_validator_bond     = enforce_validator_bond;
    cfg.min_validator_spax_units   = min_validator_spax_units;
    cfg.enforce_operator_group_cap = enforce_operator_group_cap;
    cfg.max_validators_per_group   = max_validators_per_group;
    vg_sgt.set(cfg, get_self());

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active) {
        if (collect_scheduled_candidates(true).size() < 3U) {
            if (had_prev) {
                vg_sgt.set(prev_cfg, get_self());
            } else {
                vg_sgt.remove();
            }
            eosio::check(false, "setvalgate would drop eligible active finalizers below 3");
        }
        push_schedules_internal(get_self(), true);
    }
}

void quantelope_system_contract::setprodgroup(
    eosio::name caller,
    eosio::name producer,
    eosio::name operator_group_id
) {
    eosio::require_auth(caller);
    eosio::check(producer != eosio::name(0ULL), "producer required");
    eosio::check(operator_group_id != eosio::name(0ULL), "operator_group_id required");
    eosio::check(
        caller == get_self() || caller == producer,
        "setprodgroup requires eosio or unapproved producer authority"
    );

    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    if (caller != get_self()) {
        eosio::check(
            pit == prods.end() || !pit->approved,
            "approved producer cannot self-reassign operator_group_id without eosio approval"
        );
    }

    prodmeta_table pmeta(get_self(), get_self().value);
    auto mit = pmeta.find(producer.value);
    if (mit == pmeta.end()) {
        pmeta.emplace(caller, [&](auto& row) {
            row.owner             = producer;
            row.operator_group_id = operator_group_id;
        });
    } else {
        pmeta.modify(mit, eosio::same_payer, [&](auto& row) {
            row.operator_group_id = operator_group_id;
        });
    }

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active &&
        pit != prods.end() && pit->approved) {
        eosio::check(
            collect_scheduled_candidates(true).size() >= 3U,
            "setprodgroup would drop eligible active finalizers below 3"
        );
        push_schedules_internal(caller, true);
    }
}

void quantelope_system_contract::slashprod(
    eosio::name producer,
    bool        slashed
) {
    eosio::require_auth(get_self());
    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    eosio::check(pit != prods.end(), "producer not registered");

    prodmeta_table pmeta(get_self(), get_self().value);
    auto mit = pmeta.find(producer.value);
    if (mit == pmeta.end()) {
        pmeta.emplace(get_self(), [&](auto& row) {
            row.owner             = producer;
            row.operator_group_id = producer;
            row.slashed           = slashed;
            row.slash_count       = slashed ? 1U : 0U;
        });
    } else {
        pmeta.modify(mit, eosio::same_payer, [&](auto& row) {
            row.slashed = slashed;
            if (slashed && row.slash_count < UINT32_MAX) {
                row.slash_count += 1U;
            }
        });
    }

    if (slashed && pit->approved) {
        prods.modify(pit, get_self(), [&](auto& p) {
            p.approved = false;
        });
    }

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active) {
        eosio::check(
            collect_scheduled_candidates(true).size() >= 3U,
            "slashprod would drop eligible active finalizers below 3"
        );
        push_schedules_internal(get_self(), true);
    }
}

std::vector<producer_info> quantelope_system_contract::collect_scheduled_candidates(bool require_pq_finalizers) const {
    producers_table prods(get_self(), get_self().value);
    prodmeta_table  pmeta(get_self(), get_self().value);
    valgate_singleton vg_sgt(get_self(), get_self().value);
    const auto vg = vg_sgt.get_or_default(validator_gate_config{});

    std::vector<producer_info> eligible;
    for (auto it = prods.begin(); it != prods.end(); ++it) {
        if (!is_eligible_candidate(*it, require_pq_finalizers)) {
            continue;
        }
        auto mit = pmeta.find(it->owner.value);
        if (mit != pmeta.end() && mit->slashed) {
            continue;
        }
        if (vg.enforce_validator_bond && vg.min_validator_spax_units > 0LL) {
            if (get_producer_own_bond_units(get_self(), it->owner) < vg.min_validator_spax_units) {
                continue;
            }
        }
        eligible.push_back(*it);
    }

    std::sort(eligible.begin(), eligible.end(), [](const producer_info& a, const producer_info& b) {
        if (a.total_votes != b.total_votes) return a.total_votes > b.total_votes;
        return a.owner < b.owner;
    });

    std::vector<producer_info> selected;
    selected.reserve(std::min(eligible.size(), MAX_FINALIZERS));
    if (vg.enforce_operator_group_cap) {
        const uint8_t cap_per_group = std::max<uint8_t>(1U, vg.max_validators_per_group);
        struct grp_cnt { eosio::name grp; uint8_t cnt; };
        std::vector<grp_cnt> counts;
        for (const auto& c : eligible) {
            if (selected.size() >= MAX_FINALIZERS) {
                break;
            }
            auto mit = pmeta.find(c.owner.value);
            const eosio::name grp = (mit != pmeta.end() && mit->operator_group_id != eosio::name(0ULL))
                ? mit->operator_group_id
                : c.owner;
            uint8_t cur = 0U;
            size_t found_i = counts.size();
            for (size_t i = 0U; i < counts.size(); ++i) {
                if (counts[i].grp == grp) {
                    cur = counts[i].cnt;
                    found_i = i;
                    break;
                }
            }
            if (cur >= cap_per_group) {
                continue;
            }
            if (found_i == counts.size()) {
                counts.push_back({grp, 1U});
            } else {
                counts[found_i].cnt = static_cast<uint8_t>(cur + 1U);
            }
            selected.push_back(c);
        }
    } else {
        for (size_t i = 0U; i < eligible.size() && i < MAX_FINALIZERS; ++i) {
            selected.push_back(eligible[i]);
        }
    }

    std::sort(selected.begin(), selected.end(), [](const producer_info& a, const producer_info& b) {
        return a.owner < b.owner;
    });
    return selected;
}

void quantelope_system_contract::push_schedules_internal(eosio::name ram_payer, bool require_pq_finalizers) {
    std::vector<producer_info> candidates = collect_scheduled_candidates(require_pq_finalizers);
    eosio::check(candidates.size() >= 3U, "need >= 3 active approved hybrid-keyed PQ finalizer producers");

    wire_finalizer_policy fin_pol{};
    std::vector<wire_producer_authority> prod_sched;
    prod_sched.reserve(candidates.size());
    fin_pol.finalizers.reserve(candidates.size());

    uint64_t sum_w = 0ULL;
    for (const auto& c : candidates) {
        wire_producer_authority pa;
        pa.producer_name = c.owner;
        pa.authority.threshold = 2U;
        wire_key_weight k_cls{c.classical_key, 1U};
        wire_key_weight k_pq{c.pq_block_key, 1U};
        if (k_pq.key < k_cls.key) {
            pa.authority.keys = {k_pq, k_cls};
        } else {
            pa.authority.keys = {k_cls, k_pq};
        }
        prod_sched.push_back(std::move(pa));

        wire_finalizer_authority fa;
        fa.description = c.owner.to_string() + "|pqpk:" + to_lower_hex(c.pq_raw_pk_1952b);
        fa.weight      = 1ULL;
        fa.public_key  = c.finalizer_bls_96b;
        sum_w += fa.weight;
        fin_pol.finalizers.push_back(std::move(fa));
    }

    fin_pol.threshold = (fin_pol.finalizers.size() >= 4U)
        ? ((2ULL * sum_w) / 3ULL + 1ULL)
        : ((2ULL * sum_w + 2ULL) / 3ULL);

    const std::vector<char> packed_fin  = eosio::pack(fin_pol);
    const std::vector<char> packed_prod = eosio::pack(prod_sched);

    const eosio::checksum256 fin_dig = eosio::sha256(packed_fin.data(), static_cast<uint32_t>(packed_fin.size()));
    std::vector<uint8_t> dig_vec(fin_dig.data(), fin_dig.data() + 32U);
    finpol_hash_table fh_tbl(get_self(), get_self().value);
    auto fh_it = fh_tbl.find(0ULL);
    if (fh_it == fh_tbl.end() || fh_it->digest_bytes != dig_vec) {
        eosio::intrinsics::env_set_finalizers(0ULL, packed_fin.data(), static_cast<uint32_t>(packed_fin.size()));
        if (fh_it == fh_tbl.end()) {
            fh_tbl.emplace(ram_payer, [&](auto& r) {
                r.id           = 0ULL;
                r.digest_bytes = std::move(dig_vec);
            });
        } else {
            fh_tbl.modify(fh_it, eosio::same_payer, [&](auto& r) {
                r.digest_bytes = std::move(dig_vec);
            });
        }
    }
    (void)eosio::intrinsics::env_set_proposed_producers_ex(1ULL, packed_prod.data(), static_cast<uint32_t>(packed_prod.size()));
}

void quantelope_system_contract::noop(eosio::name actor) {
    eosio::require_auth(actor);
}

} // namespace quantelope_system
