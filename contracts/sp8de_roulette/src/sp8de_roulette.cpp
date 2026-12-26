// SPDX-License-Identifier: Apache-2.0
// SP8DE Quantum European / French Roulette Smart Contract Implementation (`sp8de_roulette.cpp`).
// Strictly integer arithmetic (`int64_t`, `uint64_t`, `__uint128_t`); zero floating-point operations.

#include <sp8de_roulette/sp8de_roulette.hpp>

#include <cstring>

namespace sp8de_roulette {

namespace {

inline eosio::time_point_sec now_sec_roul() {
    return eosio::time_point_sec(eosio::current_time_point().sec_since_epoch());
}

inline uint64_t parse_memo_u64_roul(const std::string& s, size_t start_pos) {
    eosio::check(start_pos < s.size(), "missing numeric table_id in transfer memo");
    uint64_t v = 0ULL;
    for (size_t i = start_pos; i < s.size(); ++i) {
        const char c = s[i];
        eosio::check(c >= '0' && c <= '9', "non-digit character in transfer memo table_id");
        const uint64_t d = static_cast<uint64_t>(c - '0');
        eosio::check(v <= (0xFFFFFFFFFFFFFFFFULL - d) / 10ULL, "u64 overflow in memo");
        v = v * 10ULL + d;
    }
    return v;
}

inline void credit_player_balance_roul(eosio::name self, eosio::name player, int64_t delta_spx, eosio::name ram_payer) {
    if (delta_spx <= 0LL) return;
    balances_table bals(self, self.value);
    auto it = bals.find(player.value);
    if (it == bals.end()) {
        bals.emplace(ram_payer, [&](auto& row) {
            row.player      = player;
            row.balance_spx = delta_spx;
        });
    } else {
        bals.modify(it, eosio::same_payer, [&](auto& row) {
            row.balance_spx = sp8de_game_sdk::checked_add_i64(row.balance_spx, delta_spx, "player balance overflow");
        });
    }
}

inline void debit_player_balance_roul(eosio::name self, eosio::name player, int64_t amount_spx) {
    eosio::check(amount_spx > 0LL, "debit amount must be positive");
    balances_table bals(self, self.value);
    auto it = bals.find(player.value);
    eosio::check(it != bals.end() && it->balance_spx >= amount_spx, "insufficient player SPX balance");
    bals.modify(it, eosio::same_payer, [&](auto& row) {
        row.balance_spx -= amount_spx;
    });
}

} // namespace

void sp8de_roulette_contract::require_roulette_gameplay_auth(
    eosio::name player,
    uint64_t    table_id,
    int64_t     wager_spx
) {
    eosio::require_auth(player);
    sessions_table sess(get_self(), get_self().value);
    sp8de_game_sdk::authorize_gameplay_action(
        sess, player, table_id, sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx, now_sec_roul()
    );
}

void sp8de_roulette_contract::on_transfer(
    eosio::name  from,
    eosio::name  to,
    eosio::asset quantity,
    std::string  memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }
    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_roulette not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_roulette is paused");
    eosio::check(get_first_receiver() == cfg.spx_token_contract, "unexpected token contract");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    eosio::check(
        sc.migrated_to_spax
            ? (quantity.symbol == SPAX_SYMBOL)
            : (quantity.symbol == SPX_SYMBOL || quantity.symbol == SPAX_SYMBOL),
        "deposit symbol must match active core symbol (4,SPAX)"
    );
    eosio::check(quantity.is_valid() && quantity.amount >= sp8de_game_sdk::MIN_ARCADE_STAKE_UNITS, "deposit too small");
    eosio::check(memo.size() <= 128U, "transfer memo exceeds 128 bytes");

    if (memo.rfind("lp_deposit:", 0U) == 0U) {
        const uint64_t table_id = parse_memo_u64_roul(memo, 11U);
        roulette_tables_table tbls(get_self(), get_self().value);
        auto t_it = tbls.find(table_id);
        eosio::check(t_it != tbls.end(), "roulette table not found for lp_deposit");
        eosio::check(t_it->owner == from, "only table owner can fund table LP bankroll");
        tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.vault_balance_spx = sp8de_game_sdk::checked_add_i64(row.vault_balance_spx, quantity.amount, "vault balance overflow");
        });
        return;
    }

    credit_player_balance_roul(get_self(), from, quantity.amount, get_self());
}

void sp8de_roulette_contract::init(
    eosio::name admin_account,
    eosio::name spx_token_contract,
    eosio::name qrandom_contract,
    eosio::name treasury_account
) {
    if (!eosio::has_auth(get_self())) {
        eosio::require_auth(admin_account);
    }
    eosio::check(eosio::is_account(admin_account), "admin_account does not exist");
    eosio::check(eosio::is_account(spx_token_contract), "spx_token_contract does not exist");
    eosio::check(eosio::is_account(qrandom_contract), "qrandom_contract does not exist");
    eosio::check(eosio::is_account(treasury_account), "treasury_account does not exist");

    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "sp8de_roulette already initialized");

    roulette_config cfg{};
    cfg.admin_account      = admin_account;
    cfg.spx_token_contract = spx_token_contract;
    cfg.qrandom_contract   = qrandom_contract;
    cfg.treasury_account   = treasury_account;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_roulette_contract::setchainid(eosio::name admin, eosio::checksum256 chain_id) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_roulette not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "unauthorized admin");
    eosio::check(!sp8de_game_sdk::is_zero_bytes_sdk(chain_id.data(), 32U), "chain_id cannot be zero");
    cfg.chain_id = chain_id;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_roulette_contract::setpause(eosio::name admin, bool paused) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_roulette not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "unauthorized admin");
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_roulette_contract::createtable(
    eosio::name                          owner,
    bool                                 la_partage,
    int64_t                              min_bet_spx,
    int64_t                              max_bet_spx,
    uint16_t                             max_exposure_bps,
    uint16_t                             rake_bps,
    int64_t                              initial_vault_spx,
    sp8de_game_sdk::table_entropy_policy entropy_policy
) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_roulette not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_roulette is paused");
    eosio::check(min_bet_spx >= sp8de_game_sdk::MIN_ARCADE_STAKE_UNITS, "min_bet_spx below floor");
    eosio::check(max_bet_spx >= min_bet_spx, "max_bet_spx below min_bet_spx");
    eosio::check(
        max_exposure_bps >= 1U && max_exposure_bps <= sp8de_game_sdk::MAX_QUARTER_KELLY_BPS,
        "max_exposure_bps must be in 1..2500"
    );
    eosio::check(rake_bps <= sp8de_game_sdk::MAX_PROTOCOL_RAKE_BPS, "rake_bps exceeds 500 bps cap");
    eosio::check(
        initial_vault_spx >= sp8de_game_sdk::MIN_VAULT_SEED_SPX_UNITS,
        "initial_vault_spx must be >= 10.0000 SPX"
    );

    sp8de_game_sdk::validate_initial_entropy_policy(entropy_policy);
    debit_player_balance_roul(get_self(), owner, initial_vault_spx);

    const uint64_t table_id = cfg.next_table_id++;
    roulette_tables_table tbls(get_self(), get_self().value);
    tbls.emplace(owner, [&](auto& row) {
        row.table_id          = table_id;
        row.owner             = owner;
        row.la_partage        = la_partage;
        row.min_bet_spx       = min_bet_spx;
        row.max_bet_spx       = max_bet_spx;
        row.max_exposure_bps  = max_exposure_bps;
        row.rake_bps          = rake_bps;
        row.vault_balance_spx = initial_vault_spx;
        row.entropy_policy    = entropy_policy;
        row.active            = true;
    });
    cfg_tbl.set(cfg, get_self());
}

void sp8de_roulette_contract::pausetable(eosio::name owner, uint64_t table_id, bool active) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    roulette_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "roulette table not found");
    eosio::check(t_it->owner == owner, "only table owner can toggle table active state");
    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.active = active;
    });
}

void sp8de_roulette_contract::approvedev(
    eosio::name        owner,
    uint64_t           table_id,
    std::string        label,
    bool               is_salted,
    eosio::public_key  pubkey_r1,
    eosio::checksum256 commitment_32b,
    uint8_t            new_min_quorum_k
) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    roulette_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "roulette table not found");
    eosio::check(t_it->owner == owner, "only table owner can approve pool devices");
    eosio::check(t_it->locked_liability_spx == 0LL, "cannot mutate device pool while liability is locked");

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        sp8de_game_sdk::approve_pool_device(
            row.entropy_policy, label, is_salted, pubkey_r1, commitment_32b, new_min_quorum_k
        );
    });
}

void sp8de_roulette_contract::revokedev(
    eosio::name owner,
    uint64_t    table_id,
    uint8_t     slot_id,
    uint8_t     new_min_quorum_k
) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    roulette_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "roulette table not found");
    eosio::check(t_it->owner == owner, "only table owner can revoke pool devices");
    eosio::check(t_it->locked_liability_spx == 0LL, "cannot mutate device pool while liability is locked");

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        sp8de_game_sdk::revoke_pool_device(row.entropy_policy, slot_id, new_min_quorum_k);
    });
}

void sp8de_roulette_contract::authsession(
    eosio::name       player,
    uint64_t          table_id,
    eosio::public_key session_pubkey,
    uint32_t          ttl_sec,
    int64_t           max_bet_spx
) {
    eosio::require_auth(eosio::permission_level{player, "active"_n});
    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_roulette not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_roulette is paused");
    eosio::check(table_id > 0ULL, "session table_id must be > 0 (wildcard table_id == 0 banned)");
    roulette_tables_table tbls(get_self(), get_self().value);
    eosio::check(tbls.find(table_id) != tbls.end(), "roulette table not found");

    sessions_table sess(get_self(), get_self().value);
    const uint64_t sid = cfg.next_session_id++;
    sp8de_game_sdk::mint_spade_play_session(
        sess,
        sid,
        player,
        table_id,
        session_pubkey,
        ttl_sec,
        max_bet_spx,
        sp8de_game_sdk::SESS_PERM_SPIN_OR_BET,
        now_sec_roul()
    );
    cfg_tbl.set(cfg, get_self());
}

void sp8de_roulette_contract::revokesess(eosio::name player, uint64_t table_id) {
    eosio::require_auth(eosio::permission_level{player, "active"_n});
    sessions_table sess(get_self(), get_self().value);
    sp8de_game_sdk::revoke_spade_play_session(sess, player, table_id, now_sec_roul());
}

void sp8de_roulette_contract::commit_roulette_spin_internal(
    eosio::name                   player,
    uint64_t                      table_id,
    std::vector<roulette_bet_leg> bets,
    eosio::checksum256            shares_commit,
    bool                          use_signed_session,
    const eosio::signature&       session_sig_r1
) {
    eosio::require_auth(player);
    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_roulette not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_roulette is paused");
    eosio::check(!bets.empty() && bets.size() <= MAX_BETS_PER_SPIN, "bets vector must contain 1..32 legs");

    roulette_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end() && t_it->active, "roulette table not active");

    __int128 wager_acc = 0;
    for (const auto& leg : bets) {
        eosio::check(leg.stake_units >= sp8de_game_sdk::MIN_ARCADE_STAKE_UNITS, "bet leg stake below floor");
        eosio::check(is_valid_roulette_bet_mask(leg.bet_type, leg.mask_u64), "invalid roulette (bet_type, mask_u64) geometry");
        if (t_it->la_partage && leg.bet_type == BET_EVEN_MONEY) {
            eosio::check((leg.stake_units & 1LL) == 0LL, "even-money La Partage stake must be divisible by 2 units");
        }
        wager_acc += static_cast<__int128>(leg.stake_units);
        eosio::check(
            wager_acc >= 0 && wager_acc <= static_cast<__int128>(sp8de_game_sdk::SDK_MAX_I64),
            "total wager overflow"
        );
    }
    const int64_t total_wager_spx = static_cast<int64_t>(wager_acc);
    eosio::check(
        total_wager_spx >= t_it->min_bet_spx && total_wager_spx <= t_it->max_bet_spx,
        "total spin wager outside table min/max limits"
    );

    if (use_signed_session) {
        eosio::check(
            !sp8de_game_sdk::is_zero_bytes_sdk(cfg.chain_id.data(), 32U),
            "chain_id must be configured via setchainid before placespins"
        );
        sessions_table sess(get_self(), get_self().value);
        const auto payload_hash_primary = sp8de_game_sdk::compute_roulette_bets_payload_hash_v1(bets, shares_commit);
        const auto payload_hash_mask64  = sp8de_game_sdk::compute_roulette_bets_mask64_payload_hash_v1(bets, shares_commit);
        sp8de_game_sdk::authorize_signed_gameplay_action_either_payload(
            sess, cfg.chain_id, get_self(), player, table_id,
            sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, total_wager_spx, now_sec_roul(),
            payload_hash_primary, payload_hash_mask64, session_sig_r1
        );
    } else {
        require_roulette_gameplay_auth(player, table_id, total_wager_spx);
    }

    if (t_it->entropy_policy.entropy_mode != sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP) {
        eosio::check(
            !sp8de_game_sdk::is_zero_bytes_sdk(shares_commit.data(), 32U),
            "device-circle entropy modes require pre-committed non-zero shares_commit at placespin"
        );
    }

    const int64_t rake_spx = sp8de_game_sdk::compute_protocol_rake_spx(total_wager_spx, t_it->rake_bps);
    const int64_t worst_case_liability = compute_roulette_worst_case_liability(
        bets, t_it->la_partage, total_wager_spx, rake_spx
    );
    const int64_t vault_available = sp8de_game_sdk::compute_vault_available_spx(
        t_it->vault_balance_spx, t_it->locked_liability_spx
    );
    sp8de_game_sdk::check_quarter_kelly_solvency(
        worst_case_liability, vault_available, t_it->max_exposure_bps
    );

    debit_player_balance_roul(get_self(), player, total_wager_spx);

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.locked_liability_spx = sp8de_game_sdk::checked_add_i64(
            row.locked_liability_spx, worst_case_liability, "roulette locked_liability_spx overflow"
        );
    });

    const uint64_t round_id    = cfg.next_round_id++;
    const uint64_t min_pool_id = sp8de_game_sdk::next_head_pool_id(
        cfg.qrandom_contract, t_it->entropy_policy.last_public_pool_id
    );
    const auto committed_at = now_sec_roul();
    cfg_tbl.set(cfg, get_self());

    pending_spins_table pspins(get_self(), get_self().value);
    pspins.emplace(get_self(), [&](auto& row) {
        row.round_id             = round_id;
        row.player               = player;
        row.table_id             = table_id;
        row.bets                 = std::move(bets);
        row.total_wager_spx      = total_wager_spx;
        row.rake_spx             = rake_spx;
        row.worst_case_liability = worst_case_liability;
        row.committed_at         = committed_at;
        row.min_pool_id          = min_pool_id;
        row.shares_commit        = shares_commit;
    });
}

void sp8de_roulette_contract::placespin(
    eosio::name                   player,
    uint64_t                      table_id,
    std::vector<roulette_bet_leg> bets,
    eosio::checksum256            shares_commit
) {
    eosio::require_auth(player);
    commit_roulette_spin_internal(
        player, table_id, std::move(bets), shares_commit, false, eosio::signature{}
    );
}

void sp8de_roulette_contract::placespins(
    eosio::name                   player,
    uint64_t                      table_id,
    std::vector<roulette_bet_leg> bets,
    eosio::checksum256            shares_commit,
    eosio::signature              session_sig_r1
) {
    eosio::require_auth(player);
    commit_roulette_spin_internal(
        player, table_id, std::move(bets), shares_commit, true, session_sig_r1
    );
}

void sp8de_roulette_contract::settlespin(
    eosio::name                         caller,
    uint64_t                            round_id,
    sp8de_game_sdk::entropy_draw_bundle entropy_draw
) {
    eosio::require_auth(caller);
    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_roulette not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_roulette is paused");

    pending_spins_table pspins(get_self(), get_self().value);
    auto p_it = pspins.find(round_id);
    eosio::check(p_it != pspins.end(), "pending roulette spin not found");

    const auto now = now_sec_roul();
    eosio::check(now > p_it->committed_at, "settlespin requires strictly future block timestamp (now > committed_at)");
    eosio::check(
        now.sec_since_epoch() < p_it->committed_at.sec_since_epoch() + ROULETTE_SETTLE_TTL_SEC,
        "pending roulette spin settlement window expired; call expirespin"
    );

    roulette_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(p_it->table_id);
    eosio::check(t_it != tbls.end(), "roulette table not found");

    auto updated_policy = t_it->entropy_policy;
    if (updated_policy.entropy_mode == sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP ||
        updated_policy.entropy_mode == sp8de_game_sdk::ENTROPY_MODE_HYBRID_PUB_FRIENDS) {
        symcfg2_singleton sc_tbl(get_self(), get_self().value);
        const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
        sp8de_game_sdk::consume_or_refill_utility_credits(
            cfg.qrandom_contract, cfg.spx_token_contract, get_self(), p_it->player, 1ULL,
            round_id, sc.auto_refill_enabled, sc.min_credit_watermark, sc.refill_spax_units,
            sc.migrated_to_spax, cfg.accrued_rake_spx
        );
    }
    const eosio::checksum256 n_win = sp8de_game_sdk::resolve_table_entropy_draw(
        cfg.qrandom_contract,
        get_self(),
        p_it->table_id,
        round_id,
        updated_policy,
        entropy_draw,
        p_it->min_pool_id,
        p_it->committed_at,
        cfg.chain_id,
        p_it->shares_commit
    );

    const auto sample = sp8de_game_sdk::sample_unbiased_u32(
        ROULETTE_DOMAIN_TAG, sizeof(ROULETTE_DOMAIN_TAG) - 1U, round_id, n_win, ROULETTE_WHEEL_POCKETS
    );
    const uint8_t winning_pocket = static_cast<uint8_t>(sample.outcome);

    const int64_t gross_payout_spx = evaluate_roulette_bets_for_pocket(p_it->bets, winning_pocket, t_it->la_partage);
    const int64_t remaining_locked = sp8de_game_sdk::checked_sub_i64(
        t_it->locked_liability_spx, p_it->worst_case_liability, "roulette locked_liability_spx underflow"
    );
    int64_t next_vault_balance = t_it->vault_balance_spx;
    const auto settled = sp8de_game_sdk::settle_round_conservation(
        p_it->total_wager_spx, gross_payout_spx, p_it->rake_spx, next_vault_balance, remaining_locked
    );

    const eosio::name spin_player = p_it->player;
    const uint64_t    spin_tbl_id = p_it->table_id;
    const int64_t     spin_wager  = p_it->total_wager_spx;
    const int64_t     spin_rake   = p_it->rake_spx;

    // Erase pending spin immediately (`0` RAM leak)
    pspins.erase(p_it);

    if (gross_payout_spx > 0LL) {
        credit_player_balance_roul(get_self(), spin_player, gross_payout_spx, get_self());
    }
    cfg.accrued_rake_spx = sp8de_game_sdk::checked_add_i64(cfg.accrued_rake_spx, spin_rake, "accrued_rake_spx overflow");

    spin_log_table slog(get_self(), get_self().value);
    if (cfg.next_spin_log_id > MAX_SPIN_LOG_ROWS && slog.begin() != slog.end()) {
        slog.erase(slog.begin());
    }
    ++cfg.next_spin_log_id;
    cfg_tbl.set(cfg, get_self());

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.vault_balance_spx    = next_vault_balance;
        row.locked_liability_spx = remaining_locked;
        row.spins_completed     += 1ULL;
        row.cumulative_wager_spx = sp8de_game_sdk::checked_add_i64(row.cumulative_wager_spx, spin_wager);
        row.cumulative_paid_spx  = sp8de_game_sdk::checked_add_i64(row.cumulative_paid_spx, gross_payout_spx);
        row.cumulative_rake_spx  = sp8de_game_sdk::checked_add_i64(row.cumulative_rake_spx, spin_rake);
        row.entropy_policy       = updated_policy;
    });

    slog.emplace(get_self(), [&](auto& row) {
        row.round_id         = round_id;
        row.table_id         = spin_tbl_id;
        row.player           = spin_player;
        row.entropy_mode     = updated_policy.entropy_mode;
        row.winning_pocket   = winning_pocket;
        row.u32_sample       = sample.raw_u32;
        row.reject_attempts  = sample.attempt;
        row.total_wager_spx  = spin_wager;
        row.gross_payout_spx = gross_payout_spx;
        row.rake_spx         = spin_rake;
        row.vault_delta_spx  = settled.vault_delta_spx;
        row.n_win            = n_win;
        row.proof_digest     = sample.proof_digest;
        row.resolved_at      = now;
    });

    roulette_spin_event ev{};
    ev.round_id         = round_id;
    ev.table_id         = spin_tbl_id;
    ev.player           = spin_player;
    ev.entropy_mode     = updated_policy.entropy_mode;
    ev.la_partage       = t_it->la_partage;
    ev.winning_pocket   = winning_pocket;
    ev.u32_sample       = sample.raw_u32;
    ev.reject_attempts  = sample.attempt;
    ev.total_wager_spx  = spin_wager;
    ev.gross_payout_spx = gross_payout_spx;
    ev.rake_spx         = spin_rake;
    ev.vault_delta_spx  = settled.vault_delta_spx;
    ev.proof_digest     = sample.proof_digest;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evroulspin"_n,
        ev
    ).send();
}

void sp8de_roulette_contract::expirespin(eosio::name caller, uint64_t round_id) {
    eosio::require_auth(caller);
    pending_spins_table pspins(get_self(), get_self().value);
    auto p_it = pspins.find(round_id);
    eosio::check(p_it != pspins.end(), "pending roulette spin not found");

    const auto now = now_sec_roul();
    eosio::check(
        now.sec_since_epoch() >= p_it->committed_at.sec_since_epoch() + ROULETTE_SETTLE_TTL_SEC,
        "cannot expire pending roulette spin before 120s settlement window"
    );

    roulette_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(p_it->table_id);
    eosio::check(t_it != tbls.end(), "roulette table not found");

    const eosio::name refund_player = p_it->player;
    const int64_t     refund_wager  = p_it->total_wager_spx;
    const int64_t     unlock_liab   = p_it->worst_case_liability;

    pspins.erase(p_it);

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.locked_liability_spx = sp8de_game_sdk::checked_sub_i64(
            row.locked_liability_spx, unlock_liab, "roulette locked_liability_spx underflow on expire"
        );
    });

    credit_player_balance_roul(get_self(), refund_player, refund_wager, get_self());
}

void sp8de_roulette_contract::spin(
    eosio::name                         player,
    uint64_t                            table_id,
    std::vector<roulette_bet_leg>       bets,
    sp8de_game_sdk::entropy_draw_bundle entropy_draw
) {
    eosio::require_auth(player);
    (void)table_id;
    (void)bets;
    (void)entropy_draw;
    eosio::check(false, "1-tx spin disabled: use 2-step placespin + settlespin for post-bet quantum entropy");
}

void sp8de_roulette_contract::withdraw(eosio::name player, eosio::asset quantity) {
    eosio::require_auth(eosio::permission_level{player, "active"_n});
    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_roulette not initialized");
    const auto cfg = cfg_tbl.get();
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    eosio::check(
        (sc.migrated_to_spax
            ? (quantity.symbol == SPAX_SYMBOL)
            : (quantity.symbol == SPX_SYMBOL || quantity.symbol == SPAX_SYMBOL)) &&
            quantity.is_valid() && quantity.amount > 0LL,
        "invalid active core symbol withdraw asset"
    );

    debit_player_balance_roul(get_self(), player, quantity.amount);

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), player, quantity, std::string("sp8de_roulette withdraw"))
    ).send();
}

void sp8de_roulette_contract::withdrawlp(eosio::name owner, uint64_t table_id, eosio::asset quantity) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_roulette not initialized");
    const auto cfg = cfg_tbl.get();
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    eosio::check(
        (sc.migrated_to_spax
            ? (quantity.symbol == SPAX_SYMBOL)
            : (quantity.symbol == SPX_SYMBOL || quantity.symbol == SPAX_SYMBOL)) &&
            quantity.is_valid() && quantity.amount > 0LL,
        "invalid active core symbol LP withdraw asset"
    );

    roulette_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "roulette table not found");
    eosio::check(t_it->owner == owner, "only table owner can withdraw LP bankroll");
    const int64_t avail = sp8de_game_sdk::compute_vault_available_spx(t_it->vault_balance_spx, t_it->locked_liability_spx);
    eosio::check(quantity.amount <= avail, "withdrawlp exceeds unlocked vault balance");

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.vault_balance_spx -= quantity.amount;
    });

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), owner, quantity, std::string("sp8de_roulette LP withdraw"))
    ).send();
}

void sp8de_roulette_contract::claimrake(eosio::name admin) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_roulette not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin can sweep accrued treasury rake");
    eosio::check(cfg.accrued_rake_spx > 0LL, "zero accrued rake");

    const int64_t sweep = cfg.accrued_rake_spx;
    cfg.accrued_rake_spx = 0LL;
    cfg_tbl.set(cfg, get_self());

    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::symbol core_sym = sc.migrated_to_spax ? SPAX_SYMBOL : SPX_SYMBOL;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), cfg.treasury_account, eosio::asset(sweep, core_sym), std::string("roulette protocol rake"))
    ).send();
}

void sp8de_roulette_contract::evroulspin(roulette_spin_event /*payload*/) {
    eosio::require_auth(get_self());
}

void sp8de_roulette_contract::migratesym(eosio::name caller) {
    eosio::require_auth(eosio::permission_level{caller, "active"_n});
    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_roulette not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "migratesym requires admin authority");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    sc.migrated_to_spax      = true;
    sc.active_core_symbol    = SPAX_SYMBOL;
    sc.active_utility_symbol = QRC_SYMBOL;
    sc_tbl.set(sc, get_self());
}

void sp8de_roulette_contract::setautorefil(
    eosio::name caller,
    bool        enabled,
    uint64_t    min_watermark,
    int64_t     refill_spax_units
) {
    eosio::require_auth(eosio::permission_level{caller, "active"_n});
    roulette_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_roulette not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "setautorefil requires admin authority");
    eosio::check(refill_spax_units > 0LL, "refill_spax_units must be positive");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    sc.auto_refill_enabled  = enabled;
    sc.min_credit_watermark = min_watermark;
    sc.refill_spax_units    = refill_spax_units;
    sc_tbl.set(sc, get_self());
}

} // namespace sp8de_roulette
