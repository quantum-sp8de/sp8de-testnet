// SPDX-License-Identifier: Apache-2.0
// SP8DE Dual-Track On-Chain Stake-Weighted Governance Implementation (`spadegov.cpp`).

#include <algorithm>
#include <spadegov/spadegov.hpp>

namespace spadegov {

namespace {

inline uint32_t now_utc_sec() {
    return eosio::time_point_sec(eosio::current_time_point()).sec_since_epoch();
}

inline eosio::time_point_sec now_tp_sec() {
    return eosio::time_point_sec(eosio::current_time_point());
}

inline uint128_t make_prop_voter_key(uint64_t proposal_id, eosio::name voter) noexcept {
    return (static_cast<uint128_t>(proposal_id) << 64U) | static_cast<uint128_t>(voter.value);
}

inline void category_thresholds(uint8_t category, uint16_t& out_quorum_bps, uint16_t& out_pass_bps) {
    if (category == static_cast<uint8_t>(proposal_category::CONSTITUTIONAL)) {
        out_quorum_bps = CONSTITUTIONAL_QUORUM_BPS;
        out_pass_bps   = CONSTITUTIONAL_PASS_BPS;
    } else if (
        category == static_cast<uint8_t>(proposal_category::STANDARD_PARAM) ||
        category == static_cast<uint8_t>(proposal_category::TREASURY_GRANT) ||
        category == static_cast<uint8_t>(proposal_category::VENDOR_CA)
    ) {
        out_quorum_bps = STANDARD_QUORUM_BPS;
        out_pass_bps   = STANDARD_PASS_BPS;
    } else {
        eosio::check(false, "unsupported governance proposal category");
    }
}

} // namespace

int64_t spadegov_contract::read_locked_generator_bond_units(
    const gov_config& cfg,
    eosio::name       account
) const {
    if (cfg.qrandom_contract == eosio::name{}) {
        return 0LL;
    }
    external::qrandom_generators_table gens(cfg.qrandom_contract, cfg.qrandom_contract.value);
    auto g_it = gens.find(account.value);
    if (g_it == gens.end() || g_it->quarantined || g_it->staked_spx_units <= 0LL) {
        return 0LL;
    }
    return g_it->staked_spx_units;
}

int64_t spadegov_contract::compute_live_generator_bond_pool_units(
    const gov_config& cfg
) const {
    if (cfg.qrandom_contract == eosio::name{}) {
        return std::max<int64_t>(0LL, cfg.generator_bond_pool_hint);
    }
    external::qrandom_generators_table gens(cfg.qrandom_contract, cfg.qrandom_contract.value);
    int64_t live_sum = 0LL;
    uint32_t scanned = 0U;
    for (auto g_it = gens.begin(); g_it != gens.end() && scanned < 4096U; ++g_it, ++scanned) {
        if (g_it->quarantined || g_it->staked_spx_units <= 0LL) {
            continue;
        }
        eosio::check(
            live_sum <= eosio::asset::max_amount - g_it->staked_spx_units,
            "live generator bond pool overflow"
        );
        live_sum += g_it->staked_spx_units;
    }
    return std::max<int64_t>(live_sum, cfg.generator_bond_pool_hint);
}

int64_t spadegov_contract::compute_total_eligible_units(
    const gov_config& cfg
) const {
    const int64_t live_gen_pool = compute_live_generator_bond_pool_units(cfg);
    eosio::check(
        cfg.total_gov_staked_units <= eosio::asset::max_amount - live_gen_pool,
        "eligible supply overflow"
    );
    return cfg.total_gov_staked_units + live_gen_pool;
}

int64_t spadegov_contract::compute_effective_voter_weight_units(
    const gov_config& cfg,
    eosio::name       voter,
    uint32_t          proposal_created_sec,
    uint32_t          proposal_end_sec,
    bool              lock_proxy_if_used
) {
    gov_stakes_table stakes(get_self(), get_self().value);
    auto s_it = stakes.find(voter.value);

    int64_t own_staked = 0LL;
    if (s_it != stakes.end()) {
        eosio::check(
            s_it->delegate_proxy == eosio::name{},
            "voter delegated stake to a proxy; clear proxy via setproxy before direct voting"
        );
        if (s_it->staked_spx_units > 0LL) {
            eosio::check(
                s_it->last_staked_at.sec_since_epoch() <= proposal_created_sec,
                "cannot vote with SPX staked after proposal creation (flash-stake defense)"
            );
            own_staked = s_it->staked_spx_units;
            if (lock_proxy_if_used && proposal_end_sec > s_it->locked_until_sec) {
                stakes.modify(s_it, eosio::same_payer, [&](auto& row) {
                    row.locked_until_sec = proposal_end_sec;
                });
            }
        }
    }

    const int64_t gen_bond = read_locked_generator_bond_units(cfg, voter);
    eosio::check(
        own_staked <= eosio::asset::max_amount - gen_bond,
        "voter direct + generator stake overflow"
    );
    int64_t total_weight = own_staked + gen_bond;

    gov_proxies_table proxies(get_self(), get_self().value);
    auto p_it = proxies.find(voter.value);
    if (p_it != proxies.end() && p_it->active && p_it->delegated_spx_units > 0LL) {
        // [CONS-05] Only count delegated stakes deposited at or before proposal_created_sec!
        auto by_px = stakes.get_index<"byproxy"_n>();
        int64_t eligible_delegated = 0LL;
        uint32_t scanned = 0U;
        for (auto d_it = by_px.lower_bound(voter.value);
             d_it != by_px.end() && d_it->delegate_proxy == voter && scanned < 1024U;
             ++d_it, ++scanned) {
            if (d_it->staked_spx_units > 0LL &&
                d_it->last_staked_at.sec_since_epoch() <= proposal_created_sec) {
                eosio::check(
                    eligible_delegated <= eosio::asset::max_amount - d_it->staked_spx_units,
                    "eligible proxy delegated weight overflow"
                );
                eligible_delegated += d_it->staked_spx_units;
            }
        }
        eligible_delegated = std::min<int64_t>(eligible_delegated, p_it->delegated_spx_units);
        if (eligible_delegated > 0LL) {
            eosio::check(
                total_weight <= eosio::asset::max_amount - eligible_delegated,
                "proxy delegated weight overflow"
            );
            total_weight += eligible_delegated;
            if (lock_proxy_if_used && proposal_end_sec > p_it->locked_until_sec) {
                proxies.modify(p_it, eosio::same_payer, [&](auto& row) {
                    row.locked_until_sec = proposal_end_sec;
                });
            }
        }
    }

    return total_weight;
}

void spadegov_contract::on_spx_transfer(
    eosio::name  from,
    eosio::name  to,
    eosio::asset quantity,
    std::string  memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }

    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov config not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "spadegov is paused");
    eosio::check(get_first_receiver() == cfg.spx_token_contract, "unexpected token contract for SPX governance stake");
    eosio::check(memo.size() <= 128U, "memo exceeds 128 bytes");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    if (sc.migrated_to_spax) {
        eosio::check(quantity.symbol == SPAX_SYMBOL, "legacy 4,SPX governance stake disabled after SPAX migration");
    }
    eosio::check(
        quantity.is_valid() && (quantity.symbol == SPX_SYMBOL || quantity.symbol == SPAX_SYMBOL) &&
            quantity.amount >= MIN_GOV_STAKE_DEPOSIT_UNITS,
        "governance stake deposit must be >= 1.0000 SPAX/SPX"
    );
    eosio::check(
        memo == "gov_stake" || memo.rfind("gov_stake:", 0U) == 0U,
        "expected memo gov_stake"
    );
    eosio::check(
        cfg.total_gov_staked_units <= eosio::asset::max_amount - quantity.amount,
        "total_gov_staked_units overflow"
    );

    const eosio::time_point_sec now_tp = now_tp_sec();
    gov_stakes_table stakes(get_self(), get_self().value);
    auto s_it = stakes.find(from.value);
    eosio::name active_proxy = {};
    if (s_it == stakes.end()) {
        stakes.emplace(get_self(), [&](auto& row) {
            row.voter               = from;
            row.staked_spx_units    = quantity.amount;
            row.unbonding_spx_units = 0LL;
            row.locked_until_sec    = 0U;
            row.delegate_proxy      = {};
            row.last_staked_at      = now_tp;
        });
    } else {
        eosio::check(
            s_it->staked_spx_units <= eosio::asset::max_amount - quantity.amount,
            "voter staked_spx_units overflow"
        );
        active_proxy = s_it->delegate_proxy;
        stakes.modify(s_it, eosio::same_payer, [&](auto& row) {
            row.staked_spx_units += quantity.amount;
            row.last_staked_at    = now_tp;
        });
    }

    // [CONS-06] Always update delegated_spx_units when delegate_proxy != {}, even if proxy is temporarily inactive,
    // preserving exact 1:1 accounting symmetry with setproxy / requnstake undelegation!
    if (active_proxy != eosio::name{}) {
        gov_proxies_table proxies(get_self(), get_self().value);
        auto p_it = proxies.find(active_proxy.value);
        if (p_it != proxies.end()) {
            eosio::check(
                p_it->delegated_spx_units <= eosio::asset::max_amount - quantity.amount,
                "proxy delegated_spx_units overflow"
            );
            proxies.modify(p_it, eosio::same_payer, [&](auto& row) {
                row.delegated_spx_units += quantity.amount;
            });
        }
    }

    cfg.total_gov_staked_units += quantity.amount;
    cfg_tbl.set(cfg, get_self());
}

void spadegov_contract::init(
    eosio::name        admin_account,
    eosio::name        spx_token_contract,
    eosio::name        qrandom_contract,
    eosio::checksum256 chain_id
) {
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "spadegov already initialized");
    eosio::check(has_auth(get_self()) || has_auth(admin_account), "missing init authority");
    if (!has_auth(get_self())) {
        require_auth(admin_account);
    } else {
        require_auth(get_self());
    }
    eosio::check(eosio::is_account(admin_account), "admin_account does not exist");
    eosio::check(eosio::is_account(spx_token_contract), "spx_token_contract does not exist");
    eosio::check(
        qrandom_contract == eosio::name{} || eosio::is_account(qrandom_contract),
        "qrandom_contract does not exist"
    );

    gov_config cfg{};
    cfg.admin_account            = admin_account;
    cfg.spx_token_contract       = spx_token_contract;
    cfg.qrandom_contract         = qrandom_contract;
    cfg.chain_id                 = chain_id;
    cfg.min_proposer_stake_units = DEFAULT_MIN_PROPOSER_UNITS;
    cfg.default_voting_sec       = DEFAULT_VOTING_PERIOD_SEC;
    cfg.unstake_cooldown_sec     = DEFAULT_UNSTAKE_COOLDOWN_SEC;
    cfg.exec_timelock_sec        = MIN_ADMIN_TIMELOCK_SEC;
    cfg.total_gov_staked_units   = 0LL;
    cfg.generator_bond_pool_hint = 0LL;
    cfg.next_proposal_id         = 1ULL;
    cfg.next_ballot_id           = 1ULL;
    cfg.paused                   = false;
    cfg_tbl.set(cfg, get_self());
}

void spadegov_contract::setpause(eosio::name admin, bool paused) {
    require_auth(admin);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can toggle pause");
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void spadegov_contract::queuecfg(
    eosio::name admin,
    eosio::name new_admin_account,
    int64_t     min_proposer_stake_units,
    uint32_t    default_voting_sec,
    uint32_t    unstake_cooldown_sec,
    uint32_t    exec_timelock_sec,
    int64_t     generator_bond_pool_hint,
    uint32_t    timelock_sec
) {
    require_auth(admin);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can queue config");
    eosio::check(timelock_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock_sec must be >= 48 hours");
    eosio::check(eosio::is_account(new_admin_account), "new_admin_account does not exist");
    eosio::check(min_proposer_stake_units >= MIN_GOV_STAKE_DEPOSIT_UNITS, "min_proposer_stake_units too low");
    eosio::check(
        default_voting_sec >= MIN_VOTING_PERIOD_SEC && default_voting_sec <= MAX_VOTING_PERIOD_SEC,
        "default_voting_sec out of bounds"
    );
    eosio::check(unstake_cooldown_sec >= MIN_VOTING_PERIOD_SEC, "unstake_cooldown_sec must be >= 24h");
    eosio::check(exec_timelock_sec >= MIN_ADMIN_TIMELOCK_SEC, "exec_timelock_sec must be >= 48h");
    eosio::check(generator_bond_pool_hint >= 0LL, "generator_bond_pool_hint cannot be negative");

    const uint64_t unlock_u64 = static_cast<uint64_t>(now_utc_sec()) + static_cast<uint64_t>(timelock_sec);
    eosio::check(unlock_u64 <= static_cast<uint64_t>(UINT32_MAX), "unlock_at timestamp overflow");

    gov_pending_cfg_singleton p_tbl(get_self(), get_self().value);
    gov_pending_cfg p{};
    p.active                   = true;
    p.admin_account            = new_admin_account;
    p.min_proposer_stake_units = min_proposer_stake_units;
    p.default_voting_sec       = default_voting_sec;
    p.unstake_cooldown_sec     = unstake_cooldown_sec;
    p.exec_timelock_sec        = exec_timelock_sec;
    p.generator_bond_pool_hint = generator_bond_pool_hint;
    p.unlock_at                = eosio::time_point_sec(static_cast<uint32_t>(unlock_u64));
    p_tbl.set(p, admin);
}

void spadegov_contract::execcfg(eosio::name admin) {
    require_auth(admin);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can execute config");

    gov_pending_cfg_singleton p_tbl(get_self(), get_self().value);
    eosio::check(p_tbl.exists(), "no pending config");
    auto p = p_tbl.get();
    eosio::check(p.active, "no active pending config");
    eosio::check(now_utc_sec() >= p.unlock_at.sec_since_epoch(), "governance timelock still active");

    cfg.admin_account            = p.admin_account;
    cfg.min_proposer_stake_units = p.min_proposer_stake_units;
    cfg.default_voting_sec       = p.default_voting_sec;
    cfg.unstake_cooldown_sec     = p.unstake_cooldown_sec;
    cfg.exec_timelock_sec        = p.exec_timelock_sec;
    cfg.generator_bond_pool_hint = p.generator_bond_pool_hint;
    cfg_tbl.set(cfg, get_self());

    p.active = false;
    p_tbl.set(p, admin);
}

void spadegov_contract::cancelcfg(eosio::name admin) {
    require_auth(admin);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can cancel config");

    gov_pending_cfg_singleton p_tbl(get_self(), get_self().value);
    eosio::check(p_tbl.exists(), "no pending config");
    auto p = p_tbl.get();
    eosio::check(p.active, "no active pending config");
    p.active = false;
    p_tbl.set(p, admin);
}

void spadegov_contract::regproxy(eosio::name proxy, bool active) {
    require_auth(proxy);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "spadegov is paused");

    gov_stakes_table stakes(get_self(), get_self().value);
    auto s_it = stakes.find(proxy.value);
    if (active && s_it != stakes.end()) {
        eosio::check(s_it->delegate_proxy == eosio::name{}, "proxy cannot itself delegate to another proxy");
    }

    gov_proxies_table proxies(get_self(), get_self().value);
    auto p_it = proxies.find(proxy.value);
    if (p_it == proxies.end()) {
        proxies.emplace(proxy, [&](auto& row) {
            row.proxy               = proxy;
            row.active              = active;
            row.delegated_spx_units = 0LL;
            row.locked_until_sec    = 0U;
        });
    } else {
        if (!active) {
            eosio::check(
                now_utc_sec() >= p_it->locked_until_sec,
                "cannot deactivate proxy while active proposal vote lock is in effect"
            );
        }
        proxies.modify(p_it, eosio::same_payer, [&](auto& row) {
            row.active = active;
        });
    }
}

void spadegov_contract::setproxy(eosio::name voter, eosio::name proxy) {
    require_auth(voter);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "spadegov is paused");
    eosio::check(proxy != voter, "cannot set self as proxy");

    const uint32_t now_s = now_utc_sec();
    gov_stakes_table stakes(get_self(), get_self().value);
    auto s_it = stakes.find(voter.value);
    eosio::check(s_it != stakes.end() && s_it->staked_spx_units > 0LL, "voter has no governance stake");
    eosio::check(now_s >= s_it->locked_until_sec, "cannot change proxy while direct vote lock is active");

    gov_proxies_table proxies(get_self(), get_self().value);
    auto self_proxy_it = proxies.find(voter.value);
    if (self_proxy_it != proxies.end()) {
        eosio::check(!self_proxy_it->active, "registered active proxy cannot delegate to another proxy");
    }

    const eosio::name old_proxy = s_it->delegate_proxy;
    if (old_proxy == proxy) {
        return;
    }

    if (old_proxy != eosio::name{}) {
        auto old_it = proxies.find(old_proxy.value);
        if (old_it != proxies.end()) {
            eosio::check(
                now_s >= old_it->locked_until_sec,
                "cannot undelegate while current proxy vote lock is active"
            );
            proxies.modify(old_it, eosio::same_payer, [&](auto& row) {
                row.delegated_spx_units = std::max<int64_t>(0LL, row.delegated_spx_units - s_it->staked_spx_units);
            });
        }
    }

    uint32_t inherited_lock = s_it->locked_until_sec;
    if (proxy != eosio::name{}) {
        auto new_it = proxies.find(proxy.value);
        eosio::check(new_it != proxies.end() && new_it->active, "target proxy is not registered and active");
        eosio::check(
            new_it->delegated_spx_units <= eosio::asset::max_amount - s_it->staked_spx_units,
            "proxy delegated_spx_units overflow"
        );
        inherited_lock = std::max(inherited_lock, new_it->locked_until_sec);
        proxies.modify(new_it, eosio::same_payer, [&](auto& row) {
            row.delegated_spx_units += s_it->staked_spx_units;
        });
    }

    stakes.modify(s_it, eosio::same_payer, [&](auto& row) {
        row.delegate_proxy   = proxy;
        row.locked_until_sec = inherited_lock;
    });
}

void spadegov_contract::requnstake(eosio::name voter, eosio::asset amount) {
    require_auth(voter);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    auto cfg = cfg_tbl.get();
    // [CONS-08] Non-custodial exit guarantee: admin pause NEVER freezes user principal unstake!
    eosio::check(
        amount.is_valid() && (amount.symbol == SPX_SYMBOL || amount.symbol == SPAX_SYMBOL) && amount.amount > 0LL,
        "invalid SPAX/SPX unstake amount"
    );

    const uint32_t now_s = now_utc_sec();
    gov_stakes_table stakes(get_self(), get_self().value);
    auto s_it = stakes.find(voter.value);
    eosio::check(s_it != stakes.end() && s_it->staked_spx_units >= amount.amount, "insufficient staked SPX");
    eosio::check(s_it->unbonding_spx_units == 0LL, "claim existing unbonding SPX before requesting another unstake");
    eosio::check(
        now_s >= s_it->locked_until_sec,
        "staked SPX is locked in an active governance vote window"
    );

    gov_proxies_table proxies(get_self(), get_self().value);
    if (s_it->delegate_proxy != eosio::name{}) {
        auto p_it = proxies.find(s_it->delegate_proxy.value);
        if (p_it != proxies.end()) {
            eosio::check(
                now_s >= p_it->locked_until_sec,
                "delegated proxy has an active governance vote lock"
            );
            proxies.modify(p_it, eosio::same_payer, [&](auto& row) {
                row.delegated_spx_units = std::max<int64_t>(0LL, row.delegated_spx_units - amount.amount);
            });
        }
    }

    const uint64_t avail_u64 = static_cast<uint64_t>(now_s) + static_cast<uint64_t>(cfg.unstake_cooldown_sec);
    eosio::check(avail_u64 <= static_cast<uint64_t>(UINT32_MAX), "unbond timestamp overflow");

    stakes.modify(s_it, eosio::same_payer, [&](auto& row) {
        row.staked_spx_units    -= amount.amount;
        row.unbonding_spx_units  = amount.amount;
        row.unbond_available_at  = eosio::time_point_sec(static_cast<uint32_t>(avail_u64));
    });

    cfg.total_gov_staked_units = std::max<int64_t>(0LL, cfg.total_gov_staked_units - amount.amount);
    cfg_tbl.set(cfg, get_self());
}

void spadegov_contract::claimunstake(eosio::name voter) {
    require_auth(voter);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    const auto cfg = cfg_tbl.get();
    // [CONS-08] Non-custodial exit guarantee: admin pause NEVER freezes user principal withdrawal!

    const uint32_t now_s = now_utc_sec();
    gov_stakes_table stakes(get_self(), get_self().value);
    auto s_it = stakes.find(voter.value);
    eosio::check(s_it != stakes.end() && s_it->unbonding_spx_units > 0LL, "no unbonding SPX to claim");
    eosio::check(now_s >= s_it->unbond_available_at.sec_since_epoch(), "72h unbonding cooldown not elapsed");
    eosio::check(now_s >= s_it->locked_until_sec, "governance vote lock not elapsed");

    const int64_t payout_units = s_it->unbonding_spx_units;
    stakes.modify(s_it, eosio::same_payer, [&](auto& row) {
        row.unbonding_spx_units = 0LL;
        row.unbond_available_at = eosio::time_point_sec(0U);
    });

    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::symbol core_sym = sc.migrated_to_spax ? SPAX_SYMBOL : SPX_SYMBOL;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), voter, eosio::asset(payout_units, core_sym), std::string("gov_unstake"))
    ).send();
}

void spadegov_contract::propose(
    eosio::name        proposer,
    uint8_t            category,
    std::string        title,
    eosio::checksum256 content_hash,
    eosio::checksum256 target_action_hash,
    uint32_t           voting_period_sec
) {
    require_auth(proposer);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "spadegov is paused");
    eosio::check(!title.empty() && title.size() <= 140U, "proposal title must be 1..140 bytes");
    eosio::check(content_hash != eosio::checksum256{}, "content_hash must be non-zero");

    uint16_t quorum_bps = STANDARD_QUORUM_BPS;
    uint16_t pass_bps   = STANDARD_PASS_BPS;
    category_thresholds(category, quorum_bps, pass_bps);

    const uint32_t period_s = (voting_period_sec == 0U) ? cfg.default_voting_sec : voting_period_sec;
    eosio::check(
        period_s >= MIN_VOTING_PERIOD_SEC && period_s <= MAX_VOTING_PERIOD_SEC,
        "voting_period_sec must be between 24h and 30d"
    );

    const uint32_t now_s = now_utc_sec();
    const uint64_t end_u64 = static_cast<uint64_t>(now_s) + static_cast<uint64_t>(period_s);
    eosio::check(end_u64 <= static_cast<uint64_t>(UINT32_MAX), "voting_ends_at overflow");
    const uint32_t end_s = static_cast<uint32_t>(end_u64);

    gov_stakes_table stakes(get_self(), get_self().value);
    auto s_it = stakes.find(proposer.value);
    const int64_t own_stake = (s_it != stakes.end()) ? s_it->staked_spx_units : 0LL;
    const int64_t gen_bond  = read_locked_generator_bond_units(cfg, proposer);
    eosio::check(
        own_stake <= eosio::asset::max_amount - gen_bond,
        "proposer stake sum overflow"
    );
    const int64_t proposer_backing = own_stake + gen_bond;
    eosio::check(
        proposer_backing >= cfg.min_proposer_stake_units,
        "proposer does not meet minimum staked SPX threshold (50000.0000 SPX)"
    );

    if (s_it != stakes.end() && end_s > s_it->locked_until_sec) {
        stakes.modify(s_it, eosio::same_payer, [&](auto& row) {
            row.locked_until_sec = end_s;
        });
    }

    // [CONS-05] Sum live on-chain non-quarantined qrandom.para::generators bonds directly into E_snap!
    const int64_t total_eligible = compute_total_eligible_units(cfg);
    const int64_t raw_eligible   = std::max(proposer_backing, total_eligible);
    const int64_t snapshot_eligible = std::max(raw_eligible, cfg.min_proposer_stake_units);

    const uint64_t pid = cfg.next_proposal_id++;
    proposals_table props(get_self(), get_self().value);
    props.emplace(proposer, [&](auto& row) {
        row.proposal_id             = pid;
        row.proposer                = proposer;
        row.category                = category;
        row.title                   = title;
        row.content_hash            = content_hash;
        row.target_action_hash      = target_action_hash;
        row.yes_weight_units        = 0LL;
        row.no_weight_units         = 0LL;
        row.abstain_weight_units    = 0LL;
        row.snapshot_eligible_units = snapshot_eligible;
        row.quorum_bps              = quorum_bps;
        row.pass_bps                = pass_bps;
        row.created_at              = eosio::time_point_sec(now_s);
        row.voting_ends_at          = eosio::time_point_sec(end_s);
        row.timelock_unlock_at      = eosio::time_point_sec(0U);
        row.executed_msig_tx        = eosio::checksum256{};
        row.status                  = static_cast<uint8_t>(proposal_status::ACTIVE);
    });
    cfg_tbl.set(cfg, get_self());

    gov_proposal_event ev{pid, proposer, category, quorum_bps, pass_bps, target_action_hash};
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evgovprop"_n,
        ev
    ).send();
}

void spadegov_contract::castvote(
    eosio::name voter,
    uint64_t    proposal_id,
    uint8_t     choice
) {
    require_auth(voter);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "spadegov is paused");
    eosio::check(
        choice == static_cast<uint8_t>(vote_choice::YES) ||
        choice == static_cast<uint8_t>(vote_choice::NO) ||
        choice == static_cast<uint8_t>(vote_choice::ABSTAIN),
        "choice must be 1 (YES), 2 (NO), or 3 (ABSTAIN)"
    );

    const uint32_t now_s = now_utc_sec();
    proposals_table props(get_self(), get_self().value);
    auto p_it = props.find(proposal_id);
    eosio::check(p_it != props.end(), "proposal not found");
    eosio::check(p_it->status == static_cast<uint8_t>(proposal_status::ACTIVE), "proposal is not active");
    eosio::check(now_s < p_it->voting_ends_at.sec_since_epoch(), "voting window has closed");

    const int64_t weight = compute_effective_voter_weight_units(
        cfg,
        voter,
        p_it->created_at.sec_since_epoch(),
        p_it->voting_ends_at.sec_since_epoch(),
        true
    );
    eosio::check(weight > 0LL, "voter holds zero pre-proposal governance stake or active generator bond");

    ballots_table ballots(get_self(), get_self().value);
    auto by_pv = ballots.get_index<"bypropvoter"_n>();
    const uint128_t pv_key = make_prop_voter_key(proposal_id, voter);
    auto b_it = by_pv.find(pv_key);

    int64_t next_yes     = p_it->yes_weight_units;
    int64_t next_no      = p_it->no_weight_units;
    int64_t next_abstain = p_it->abstain_weight_units;

    if (b_it != by_pv.end()) {
        if (b_it->choice == static_cast<uint8_t>(vote_choice::YES)) {
            next_yes = std::max<int64_t>(0LL, next_yes - b_it->weight_units);
        } else if (b_it->choice == static_cast<uint8_t>(vote_choice::NO)) {
            next_no = std::max<int64_t>(0LL, next_no - b_it->weight_units);
        } else if (b_it->choice == static_cast<uint8_t>(vote_choice::ABSTAIN)) {
            next_abstain = std::max<int64_t>(0LL, next_abstain - b_it->weight_units);
        }

        by_pv.modify(b_it, eosio::same_payer, [&](auto& row) {
            row.choice       = choice;
            row.weight_units = weight;
            row.cast_at      = eosio::time_point_sec(now_s);
        });
    } else {
        const uint64_t bid = cfg.next_ballot_id++;
        ballots.emplace(voter, [&](auto& row) {
            row.ballot_id    = bid;
            row.proposal_id  = proposal_id;
            row.voter        = voter;
            row.choice       = choice;
            row.weight_units = weight;
            row.cast_at      = eosio::time_point_sec(now_s);
        });
        cfg_tbl.set(cfg, get_self());
    }

    if (choice == static_cast<uint8_t>(vote_choice::YES)) {
        eosio::check(next_yes <= eosio::asset::max_amount - weight, "yes_weight overflow");
        next_yes += weight;
    } else if (choice == static_cast<uint8_t>(vote_choice::NO)) {
        eosio::check(next_no <= eosio::asset::max_amount - weight, "no_weight overflow");
        next_no += weight;
    } else {
        eosio::check(next_abstain <= eosio::asset::max_amount - weight, "abstain_weight overflow");
        next_abstain += weight;
    }

    props.modify(p_it, eosio::same_payer, [&](auto& row) {
        row.yes_weight_units     = next_yes;
        row.no_weight_units      = next_no;
        row.abstain_weight_units = next_abstain;
    });

    gov_vote_event ev{proposal_id, voter, choice, weight};
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evgovvote"_n,
        ev
    ).send();
}

void spadegov_contract::cancelprop(eosio::name actor, uint64_t proposal_id) {
    require_auth(actor);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "spadegov is paused");

    proposals_table props(get_self(), get_self().value);
    auto p_it = props.find(proposal_id);
    eosio::check(p_it != props.end(), "proposal not found");
    eosio::check(
        p_it->status == static_cast<uint8_t>(proposal_status::ACTIVE),
        "only active proposals can be cancelled"
    );
    eosio::check(actor == p_it->proposer, "only original proposer can cancel active proposal");
    eosio::check(
        p_it->yes_weight_units == 0LL && p_it->no_weight_units == 0LL && p_it->abstain_weight_units == 0LL,
        "cannot cancel proposal after ballots have been cast"
    );
    op_house_tally_table oht(get_self(), get_self().value);
    eosio::check(
        oht.find(proposal_id) == oht.end(),
        "cannot cancel proposal after House 2 operator votes have been cast"
    );

    props.modify(p_it, eosio::same_payer, [&](auto& row) {
        row.status = static_cast<uint8_t>(proposal_status::CANCELLED);
    });
}

void spadegov_contract::finalizeprop(eosio::name caller, uint64_t proposal_id) {
    require_auth(caller);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "spadegov is paused");

    const uint32_t now_s = now_utc_sec();
    proposals_table props(get_self(), get_self().value);
    auto p_it = props.find(proposal_id);
    eosio::check(p_it != props.end(), "proposal not found");
    eosio::check(
        p_it->status == static_cast<uint8_t>(proposal_status::ACTIVE),
        "proposal is not awaiting finalization"
    );
    eosio::check(
        now_s >= p_it->voting_ends_at.sec_since_epoch(),
        "voting window has not ended yet"
    );

    // [CONS-05] Evaluate quorum against max(snapshot_eligible_units, live_total_eligible_units)!
    const int64_t live_total_eligible = compute_total_eligible_units(cfg);
    const int64_t eff_eligible        = std::max<int64_t>(
        1LL,
        std::max(p_it->snapshot_eligible_units, live_total_eligible)
    );

    const __uint128_t yes_128      = static_cast<__uint128_t>(p_it->yes_weight_units);
    const __uint128_t no_128       = static_cast<__uint128_t>(p_it->no_weight_units);
    const __uint128_t abstain_128  = static_cast<__uint128_t>(p_it->abstain_weight_units);
    const __uint128_t part_128     = yes_128 + no_128 + abstain_128;
    const __uint128_t elig_128     = static_cast<__uint128_t>(eff_eligible);
    const __uint128_t decisive_128 = yes_128 + no_128;

    const bool quorum_met =
        (part_128 * static_cast<__uint128_t>(BPS_DENOM)) >=
        (elig_128 * static_cast<__uint128_t>(p_it->quorum_bps));

    const bool pass_met =
        decisive_128 > 0U &&
        (yes_128 * static_cast<__uint128_t>(BPS_DENOM)) >=
        (decisive_128 * static_cast<__uint128_t>(p_it->pass_bps));

    bool house2_met = true;
    {
        symcfg2_singleton sc_tbl(get_self(), get_self().value);
        const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
        if (sc.two_house_enabled && cfg.qrandom_contract != eosio::name{}) {
            external::qrandom_generators_table gens(cfg.qrandom_contract, cfg.qrandom_contract.value);
            external::qrandom_genmeta_table gmeta(cfg.qrandom_contract, cfg.qrandom_contract.value);
            std::vector<eosio::name> active_groups;
            for (const auto& g : gens) {
                if (g.quarantined || g.staked_spx_units <= 0LL) continue;
                auto gm_it = gmeta.find(g.owner.value);
                if (gm_it != gmeta.end() && gm_it->tier != 0U) continue;
                const eosio::name grp = (gm_it != gmeta.end() && gm_it->operator_group_id != eosio::name{})
                    ? gm_it->operator_group_id
                    : g.owner;
                bool seen = false;
                for (const auto& ag : active_groups) {
                    if (ag == grp) { seen = true; break; }
                }
                if (!seen) active_groups.push_back(grp);
            }
            if (!active_groups.empty()) {
                op_house_tally_table oht(get_self(), get_self().value);
                auto oh_it = oht.find(proposal_id);
                if (oh_it == oht.end()) {
                    house2_met = false;
                } else {
                    const uint64_t total_op = static_cast<uint64_t>(oh_it->yes_groups) +
                                            static_cast<uint64_t>(oh_it->no_groups) +
                                            static_cast<uint64_t>(oh_it->abstain_groups);
                    const bool op_quorum = (total_op * 10000ULL) >= (static_cast<uint64_t>(active_groups.size()) * 5000ULL);
                    const bool op_pass   = (oh_it->yes_groups > oh_it->no_groups);
                    house2_met = op_quorum && op_pass;
                }
            }
        }
    }

    uint8_t next_status = static_cast<uint8_t>(proposal_status::DEFEATED);
    uint32_t unlock_s   = 0U;
    if (quorum_met && pass_met && house2_met) {
        next_status = static_cast<uint8_t>(proposal_status::QUEUED_TIMELOCK);
        const uint64_t unlock_u64 = static_cast<uint64_t>(now_s) + static_cast<uint64_t>(cfg.exec_timelock_sec);
        eosio::check(unlock_u64 <= static_cast<uint64_t>(UINT32_MAX), "timelock_unlock_at overflow");
        unlock_s = static_cast<uint32_t>(unlock_u64);
    }

    props.modify(p_it, eosio::same_payer, [&](auto& row) {
        row.status             = next_status;
        row.timelock_unlock_at = eosio::time_point_sec(unlock_s);
    });

    gov_finalize_event ev{
        proposal_id,
        next_status,
        p_it->yes_weight_units,
        p_it->no_weight_units,
        p_it->abstain_weight_units
    };
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evgovfinal"_n,
        ev
    ).send();
}

void spadegov_contract::markexecuted(
    eosio::name        executor,
    uint64_t           proposal_id,
    eosio::checksum256 msig_tx_hash
) {
    require_auth(executor);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(executor == cfg.admin_account, "only admin_account (eosio.prods) can mark msig executed");
    eosio::check(msig_tx_hash != eosio::checksum256{}, "msig_tx_hash must be non-zero");

    const uint32_t now_s = now_utc_sec();
    proposals_table props(get_self(), get_self().value);
    auto p_it = props.find(proposal_id);
    eosio::check(p_it != props.end(), "proposal not found");
    eosio::check(
        p_it->status == static_cast<uint8_t>(proposal_status::QUEUED_TIMELOCK),
        "proposal is not in QUEUED_TIMELOCK state"
    );
    eosio::check(
        now_s >= p_it->timelock_unlock_at.sec_since_epoch(),
        "48-hour execution timelock has not elapsed"
    );

    props.modify(p_it, eosio::same_payer, [&](auto& row) {
        row.status           = static_cast<uint8_t>(proposal_status::EXECUTED);
        row.executed_msig_tx = msig_tx_hash;
    });
}

void spadegov_contract::pruneprops(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 64U, "max_rows must be in 1..64");

    const uint32_t now_s = now_utc_sec();
    proposals_table props(get_self(), get_self().value);
    ballots_table ballots(get_self(), get_self().value);
    auto by_pv = ballots.get_index<"bypropvoter"_n>();

    uint32_t pruned         = 0U;
    uint32_t ballots_erased = 0U;
    uint32_t scanned        = 0U;
    auto it = props.begin();
    while (it != props.end() && pruned < max_rows && ballots_erased < 256U && scanned < 256U) {
        ++scanned;
        const bool is_terminal =
            it->status == static_cast<uint8_t>(proposal_status::EXECUTED) ||
            it->status == static_cast<uint8_t>(proposal_status::DEFEATED) ||
            it->status == static_cast<uint8_t>(proposal_status::CANCELLED);
        const uint64_t eligible_after =
            static_cast<uint64_t>(it->voting_ends_at.sec_since_epoch()) +
            static_cast<uint64_t>(PROPOSAL_RETENTION_SEC);
        if (is_terminal && static_cast<uint64_t>(now_s) >= eligible_after) {
            const uint64_t pid = it->proposal_id;
            const uint128_t lo = static_cast<uint128_t>(pid) << 64U;
            const uint128_t hi = (static_cast<uint128_t>(pid) << 64U) | static_cast<uint128_t>(UINT64_MAX);
            auto b_it = by_pv.lower_bound(lo);
            uint32_t ballot_budget = 64U;
            while (b_it != by_pv.end() && b_it->by_prop_voter() <= hi && ballot_budget > 0U && ballots_erased < 256U) {
                b_it = by_pv.erase(b_it);
                --ballot_budget;
                ++ballots_erased;
            }
            if (b_it == by_pv.end() || b_it->by_prop_voter() > hi) {
                op_house_votes_table ohv(get_self(), pid);
                auto ov_it = ohv.begin();
                while (ov_it != ohv.end() && ballot_budget > 0U && ballots_erased < 256U) {
                    ov_it = ohv.erase(ov_it);
                    --ballot_budget;
                    ++ballots_erased;
                }
                if (ov_it == ohv.end()) {
                    op_house_tally_table oht(get_self(), get_self().value);
                    auto ot_it = oht.find(pid);
                    if (ot_it != oht.end()) {
                        oht.erase(ot_it);
                    }
                    it = props.erase(it);
                    ++pruned;
                    continue;
                }
            }
        }
        ++it;
    }
    // [CONS-07] Succeed whenever either a proposal OR >= 1 ballot batch was erased (>= 65-ballot proposals)!
    eosio::check(pruned > 0U || ballots_erased > 0U, "no expired terminal proposals or ballots eligible for pruning");
}

void spadegov_contract::evgovprop(gov_proposal_event /*payload*/) {
    require_auth(get_self());
}

void spadegov_contract::evgovvote(gov_vote_event /*payload*/) {
    require_auth(get_self());
}

void spadegov_contract::evgovfinal(gov_finalize_event /*payload*/) {
    require_auth(get_self());
}

void spadegov_contract::migratesym(eosio::name caller) {
    require_auth(caller);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "migratesym requires admin authority");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    sc.migrated_to_spax   = true;
    sc.two_house_enabled  = true;
    sc.active_core_symbol = SPAX_SYMBOL;
    sc_tbl.set(sc, get_self());
}

void spadegov_contract::settwohouse(eosio::name caller, bool enabled) {
    require_auth(caller);
    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "settwohouse requires admin authority");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    sc.two_house_enabled = enabled;
    sc_tbl.set(sc, get_self());
}

void spadegov_contract::castopvote(eosio::name operator_account, uint64_t proposal_id, uint8_t choice) {
    require_auth(operator_account);
    eosio::check(
        choice == static_cast<uint8_t>(vote_choice::YES) ||
        choice == static_cast<uint8_t>(vote_choice::NO) ||
        choice == static_cast<uint8_t>(vote_choice::ABSTAIN),
        "invalid operator group vote choice"
    );

    gov_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spadegov not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "spadegov is paused");
    eosio::check(cfg.qrandom_contract != eosio::name{}, "qrandom_contract not configured for House 2 operator voting");

    proposals_table props(get_self(), get_self().value);
    auto p_it = props.find(proposal_id);
    eosio::check(p_it != props.end() && p_it->status == static_cast<uint8_t>(proposal_status::ACTIVE), "proposal not active");
    eosio::check(now_utc_sec() < p_it->voting_ends_at.sec_since_epoch(), "voting period ended");

    external::qrandom_generators_table gens(cfg.qrandom_contract, cfg.qrandom_contract.value);
    auto g_it = gens.find(operator_account.value);
    eosio::check(
        g_it != gens.end() && !g_it->quarantined && g_it->staked_spx_units > 0LL,
        "operator_account must be an active non-quarantined bonded generator"
    );

    external::qrandom_genmeta_table gmeta(cfg.qrandom_contract, cfg.qrandom_contract.value);
    auto gm_it = gmeta.find(operator_account.value);
    eosio::check(gm_it == gmeta.end() || gm_it->tier == 0U, "probation generator cannot vote in House 2");
    const eosio::name op_grp = (gm_it != gmeta.end() && gm_it->operator_group_id != eosio::name{})
        ? gm_it->operator_group_id
        : operator_account;

    op_house_votes_table ohv(get_self(), proposal_id);
    eosio::check(ohv.find(op_grp.value) == ohv.end(), "operator_group_id already voted on this proposal");
    ohv.emplace(operator_account, [&](auto& row) {
        row.operator_group_id = op_grp;
        row.signer_account    = operator_account;
        row.choice            = choice;
    });

    op_house_tally_table oht(get_self(), get_self().value);
    auto ot_it = oht.find(proposal_id);
    if (ot_it == oht.end()) {
        oht.emplace(operator_account, [&](auto& row) {
            row.proposal_id    = proposal_id;
            row.yes_groups     = (choice == static_cast<uint8_t>(vote_choice::YES)) ? 1U : 0U;
            row.no_groups      = (choice == static_cast<uint8_t>(vote_choice::NO)) ? 1U : 0U;
            row.abstain_groups = (choice == static_cast<uint8_t>(vote_choice::ABSTAIN)) ? 1U : 0U;
        });
    } else {
        oht.modify(ot_it, eosio::same_payer, [&](auto& row) {
            if (choice == static_cast<uint8_t>(vote_choice::YES)) row.yes_groups += 1U;
            else if (choice == static_cast<uint8_t>(vote_choice::NO)) row.no_groups += 1U;
            else row.abstain_groups += 1U;
        });
    }
}

} // namespace spadegov
