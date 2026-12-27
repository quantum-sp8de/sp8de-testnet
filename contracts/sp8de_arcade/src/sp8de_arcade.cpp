// SPDX-License-Identifier: Apache-2.0
// SP8DE Quantum Plinko & Quantum Crash Smart Contract Implementation (`sp8de_arcade.cpp`).
// Strictly integer arithmetic (`int64_t`, `uint64_t`, `__uint128_t`); zero floating-point operations.

#include <sp8de_arcade/sp8de_arcade.hpp>

#include <cstring>

#ifdef SP8DE_ACTIVE_WASM32_RAM_SELF_PAYER
#define SP8DE_USER_OR_SELF_PAYER(user_acct) (get_self())
#else
#define SP8DE_USER_OR_SELF_PAYER(user_acct) (user_acct)
#endif

namespace sp8de_arcade {

namespace {

inline int64_t compute_arcade_non_rake_obligations(eosio::name self) {
    int64_t total = 0LL;
    arcade_balances_table bals(self, self.value);
    for (auto it = bals.begin(); it != bals.end(); ++it) {
        if (it->balance_spx > 0LL) {
            total = sp8de_game_sdk::checked_add_i64(total, it->balance_spx, "arcade balances sum overflow");
        }
    }
    arcade_tables_table tbls(self, self.value);
    for (auto it = tbls.begin(); it != tbls.end(); ++it) {
        if (it->vault_balance_spx > 0LL) {
            total = sp8de_game_sdk::checked_add_i64(total, it->vault_balance_spx, "arcade vaults sum overflow");
        }
    }
    pending_plinkos_table ppl(self, self.value);
    for (auto it = ppl.begin(); it != ppl.end(); ++it) {
        if (it->wager_spx > 0LL) {
            total = sp8de_game_sdk::checked_add_i64(total, it->wager_spx, "arcade pendplinkos sum overflow");
        }
    }
    crash_bets_table cbets(self, self.value);
    for (auto it = cbets.begin(); it != cbets.end(); ++it) {
        if (it->wager_spx > 0LL) {
            total = sp8de_game_sdk::checked_add_i64(total, it->wager_spx, "arcade crashbets sum overflow");
        }
    }
    return total;
}

inline eosio::time_point_sec now_sec_arc() {
    return eosio::time_point_sec(eosio::current_time_point().sec_since_epoch());
}

inline uint64_t parse_memo_u64_arc(const std::string& s, size_t start_pos) {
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

inline void credit_balance_arc(eosio::name self, eosio::name player, int64_t delta_spx, eosio::name ram_payer) {
    if (delta_spx <= 0LL) return;
    arcade_balances_table bals(self, self.value);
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

inline void debit_balance_arc(eosio::name self, eosio::name player, int64_t amount_spx) {
    eosio::check(amount_spx > 0LL, "debit amount must be positive");
    arcade_balances_table bals(self, self.value);
    auto it = bals.find(player.value);
    eosio::check(it != bals.end() && it->balance_spx >= amount_spx, "insufficient player SPX balance");
    bals.modify(it, eosio::same_payer, [&](auto& row) {
        row.balance_spx -= amount_spx;
    });
}

} // namespace

void sp8de_arcade_contract::require_arcade_gameplay_auth(
    eosio::name player,
    uint64_t    table_id,
    uint32_t    perm_bit,
    int64_t     wager_spx
) {
    eosio::require_auth(player);
    sessions_table sess(get_self(), get_self().value);
    sp8de_game_sdk::authorize_gameplay_action(
        sess, player, table_id, perm_bit, wager_spx, now_sec_arc()
    );
}

void sp8de_arcade_contract::on_transfer(
    eosio::name  from,
    eosio::name  to,
    eosio::asset quantity,
    std::string  memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_arcade is paused");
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
        const uint64_t table_id = parse_memo_u64_arc(memo, 11U);
        arcade_tables_table tbls(get_self(), get_self().value);
        auto t_it = tbls.find(table_id);
        eosio::check(t_it != tbls.end(), "arcade table not found for lp_deposit");
        eosio::check(t_it->owner == from, "only table owner can fund table LP bankroll");
        tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.vault_balance_spx = sp8de_game_sdk::checked_add_i64(row.vault_balance_spx, quantity.amount, "vault balance overflow");
        });
        return;
    }

    credit_balance_arc(get_self(), from, quantity.amount, get_self());
}

void sp8de_arcade_contract::init(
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

    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "sp8de_arcade already initialized");

    arcade_config cfg{};
    cfg.admin_account      = admin_account;
    cfg.spx_token_contract = spx_token_contract;
    cfg.qrandom_contract   = qrandom_contract;
    cfg.treasury_account   = treasury_account;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_arcade_contract::setchainid(eosio::name admin, eosio::checksum256 chain_id) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "unauthorized admin");
    eosio::check(!sp8de_game_sdk::is_zero_bytes_sdk(chain_id.data(), 32U), "chain_id cannot be zero");
    cfg.chain_id = chain_id;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_arcade_contract::setpause(eosio::name admin, bool paused) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "unauthorized admin");
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_arcade_contract::createtable(
    eosio::name                          owner,
    int64_t                              min_bet_spx,
    int64_t                              max_bet_spx,
    uint32_t                             max_crash_mult_bps,
    uint16_t                             max_exposure_bps,
    uint16_t                             rake_bps,
    int64_t                              initial_vault_spx,
    sp8de_game_sdk::table_entropy_policy entropy_policy
) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_arcade is paused");
    eosio::check(min_bet_spx >= sp8de_game_sdk::MIN_ARCADE_STAKE_UNITS, "min_bet_spx below floor");
    eosio::check(max_bet_spx >= min_bet_spx, "max_bet_spx below min_bet_spx");
    eosio::check(
        max_crash_mult_bps >= CRASH_MIN_CASHOUT_BPS && max_crash_mult_bps <= CRASH_MAX_MULT_CEILING_BPS,
        "max_crash_mult_bps must be in 10100..100000000 (1.01x..10000x)"
    );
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
    debit_balance_arc(get_self(), owner, initial_vault_spx);

    const uint64_t table_id = cfg.next_table_id++;
    arcade_tables_table tbls(get_self(), get_self().value);
    tbls.emplace(owner, [&](auto& row) {
        row.table_id           = table_id;
        row.owner              = owner;
        row.min_bet_spx        = min_bet_spx;
        row.max_bet_spx        = max_bet_spx;
        row.max_crash_mult_bps = max_crash_mult_bps;
        row.max_exposure_bps   = max_exposure_bps;
        row.rake_bps           = rake_bps;
        row.vault_balance_spx  = initial_vault_spx;
        row.entropy_policy     = entropy_policy;
        row.active             = true;
    });
    cfg_tbl.set(cfg, get_self());
}

void sp8de_arcade_contract::pausetable(eosio::name owner, uint64_t table_id, bool active) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    arcade_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "arcade table not found");
    eosio::check(t_it->owner == owner, "only table owner can toggle table active state");
    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.active = active;
    });
}

void sp8de_arcade_contract::approvedev(
    eosio::name        owner,
    uint64_t           table_id,
    std::string        label,
    bool               is_salted,
    eosio::public_key  pubkey_r1,
    eosio::checksum256 commitment_32b,
    uint8_t            new_min_quorum_k
) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    arcade_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "arcade table not found");
    eosio::check(t_it->owner == owner, "only table owner can approve pool devices");
    eosio::check(t_it->locked_liability_spx == 0LL, "cannot mutate device pool while liability is locked");

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        sp8de_game_sdk::approve_pool_device(
            row.entropy_policy, label, is_salted, pubkey_r1, commitment_32b, new_min_quorum_k
        );
    });
}

void sp8de_arcade_contract::revokedev(
    eosio::name owner,
    uint64_t    table_id,
    uint8_t     slot_id,
    uint8_t     new_min_quorum_k
) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    arcade_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "arcade table not found");
    eosio::check(t_it->owner == owner, "only table owner can revoke pool devices");
    eosio::check(t_it->locked_liability_spx == 0LL, "cannot mutate device pool while liability is locked");

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        sp8de_game_sdk::revoke_pool_device(row.entropy_policy, slot_id, new_min_quorum_k);
    });
}

void sp8de_arcade_contract::authsession(
    eosio::name       player,
    uint64_t          table_id,
    eosio::public_key session_pubkey,
    uint32_t          ttl_sec,
    int64_t           max_bet_spx
) {
    eosio::require_auth(eosio::permission_level{player, "active"_n});
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_arcade is paused");
    eosio::check(table_id > 0ULL, "session table_id must be > 0 (wildcard table_id == 0 banned)");
    arcade_tables_table tbls(get_self(), get_self().value);
    eosio::check(tbls.find(table_id) != tbls.end(), "arcade table not found");

    sessions_table sess(get_self(), get_self().value);
    const uint64_t sid = cfg.next_session_id++;
    const uint32_t mask = sp8de_game_sdk::SESS_PERM_SPIN_OR_BET | sp8de_game_sdk::SESS_PERM_CASHOUT;
    sp8de_game_sdk::mint_spade_play_session(
        sess, sid, player, table_id, session_pubkey, ttl_sec, max_bet_spx, mask, now_sec_arc()
    );
    cfg_tbl.set(cfg, get_self());
}

void sp8de_arcade_contract::revokesess(eosio::name player, uint64_t table_id) {
    eosio::require_auth(eosio::permission_level{player, "active"_n});
    sessions_table sess(get_self(), get_self().value);
    sp8de_game_sdk::revoke_spade_play_session(sess, player, table_id, now_sec_arc());
}

void sp8de_arcade_contract::commit_plinko_internal(
    eosio::name             player,
    uint64_t                table_id,
    uint8_t                 rows,
    uint8_t                 risk_level,
    int64_t                 wager_spx,
    eosio::checksum256      shares_commit,
    bool                    use_signed_session,
    const eosio::signature& session_sig_r1
) {
    eosio::require_auth(player);
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_arcade is paused");
    eosio::check(rows == 8U || rows == 12U || rows == 16U, "Plinko rows must be 8, 12, or 16");
    eosio::check(risk_level <= RISK_HIGH, "Plinko risk_level must be 0..2");

    arcade_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end() && t_it->active, "arcade table not active");
    eosio::check(
        wager_spx >= t_it->min_bet_spx && wager_spx <= t_it->max_bet_spx,
        "wager_spx outside table min/max limits"
    );

    if (use_signed_session) {
        eosio::check(
            !sp8de_game_sdk::is_zero_bytes_sdk(cfg.chain_id.data(), 32U),
            "chain_id must be configured via setchainid before placeplinkos"
        );
        sessions_table sess(get_self(), get_self().value);
        const auto payload_hash = sp8de_game_sdk::compute_plinko_bet_payload_hash_v1(
            rows, risk_level, wager_spx, shares_commit
        );
        sp8de_game_sdk::authorize_signed_gameplay_action(
            sess, cfg.chain_id, get_self(), player, table_id,
            sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx, now_sec_arc(),
            payload_hash, session_sig_r1
        );
    } else {
        require_arcade_gameplay_auth(player, table_id, sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx);
    }

    if (t_it->entropy_policy.entropy_mode != sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP) {
        eosio::check(
            !sp8de_game_sdk::is_zero_bytes_sdk(shares_commit.data(), 32U),
            "device-circle entropy modes require pre-committed non-zero shares_commit at placeplinko"
        );
    }

    const uint32_t max_mult_bps = lookup_plinko_multiplier_bps(rows, risk_level, 0U);
    const __uint128_t max_gross128 =
        (static_cast<__uint128_t>(wager_spx) * static_cast<__uint128_t>(max_mult_bps)) /
        static_cast<__uint128_t>(sp8de_game_sdk::BPS_DENOM);
    eosio::check(max_gross128 <= static_cast<__uint128_t>(0x7FFFFFFFFFFFFFFFULL), "max Plinko payout overflow");

    const int64_t rake_spx = sp8de_game_sdk::compute_protocol_rake_spx(wager_spx, t_it->rake_bps);
    const int64_t worst_case_liability = sp8de_game_sdk::compute_worst_case_net_liability(
        wager_spx, static_cast<int64_t>(max_gross128), rake_spx
    );
    const int64_t vault_available = sp8de_game_sdk::compute_vault_available_spx(
        t_it->vault_balance_spx, t_it->locked_liability_spx
    );
    sp8de_game_sdk::check_quarter_kelly_solvency(worst_case_liability, vault_available, t_it->max_exposure_bps);

    debit_balance_arc(get_self(), player, wager_spx);

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.locked_liability_spx = sp8de_game_sdk::checked_add_i64(
            row.locked_liability_spx, worst_case_liability, "plinko locked_liability_spx overflow"
        );
    });

    const uint64_t round_id    = cfg.next_round_id++;
    const uint64_t min_pool_id = sp8de_game_sdk::next_head_pool_id(
        cfg.qrandom_contract, t_it->entropy_policy.last_public_pool_id
    );
    const auto committed_at = now_sec_arc();
    cfg_tbl.set(cfg, get_self());

    pending_plinkos_table pplinkos(get_self(), get_self().value);
    pplinkos.emplace(get_self(), [&](auto& row) {
        row.round_id             = round_id;
        row.player               = player;
        row.table_id             = table_id;
        row.rows                 = rows;
        row.risk_level           = risk_level;
        row.wager_spx            = wager_spx;
        row.rake_spx             = rake_spx;
        row.worst_case_liability = worst_case_liability;
        row.committed_at         = committed_at;
        row.min_pool_id          = min_pool_id;
        row.shares_commit        = shares_commit;
    });
}

void sp8de_arcade_contract::placeplinko(
    eosio::name        player,
    uint64_t           table_id,
    uint8_t            rows,
    uint8_t            risk_level,
    int64_t            wager_spx,
    eosio::checksum256 shares_commit
) {
    eosio::require_auth(player);
    commit_plinko_internal(player, table_id, rows, risk_level, wager_spx, shares_commit, false, eosio::signature{});
}

void sp8de_arcade_contract::placeplinkos(
    eosio::name        player,
    uint64_t           table_id,
    uint8_t            rows,
    uint8_t            risk_level,
    int64_t            wager_spx,
    eosio::checksum256 shares_commit,
    eosio::signature   session_sig_r1
) {
    eosio::require_auth(player);
    commit_plinko_internal(player, table_id, rows, risk_level, wager_spx, shares_commit, true, session_sig_r1);
}

void sp8de_arcade_contract::settleplinko(
    eosio::name                         caller,
    uint64_t                            round_id,
    sp8de_game_sdk::entropy_draw_bundle entropy_draw
) {
    eosio::require_auth(caller);
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_arcade is paused");

    pending_plinkos_table pplinkos(get_self(), get_self().value);
    auto p_it = pplinkos.find(round_id);
    eosio::check(p_it != pplinkos.end(), "pending Plinko drop not found");

    const auto now = now_sec_arc();
    eosio::check(now > p_it->committed_at, "settleplinko requires strictly post-commit block timestamp (now > committed_at)");
    eosio::check(
        now.sec_since_epoch() < p_it->committed_at.sec_since_epoch() + PLINKO_SETTLE_TTL_SEC,
        "pending Plinko drop settlement window expired; call expireplinko"
    );

    arcade_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(p_it->table_id);
    eosio::check(t_it != tbls.end(), "arcade table not found");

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

    const auto proof_digest = sp8de_game_sdk::compute_rejection_round_digest(
        PLINKO_DOMAIN_TAG, sizeof(PLINKO_DOMAIN_TAG) - 1U, round_id, n_win, 0U
    );
    const auto p_bytes = proof_digest.extract_as_byte_array();
    const uint16_t raw_bits16 = sp8de_game_sdk::read_le16_sdk(p_bytes.data());
    const uint8_t  rows       = p_it->rows;
    const uint8_t  risk_level = p_it->risk_level;
    const uint16_t active_bits16 = (rows == 16U)
        ? raw_bits16
        : static_cast<uint16_t>(raw_bits16 & static_cast<uint16_t>((1U << rows) - 1U));
    const uint8_t  bucket   = compute_plinko_bucket_from_bits16(active_bits16, rows);
    const uint32_t mult_bps = lookup_plinko_multiplier_bps(rows, risk_level, bucket);

    const __uint128_t gross128 =
        (static_cast<__uint128_t>(p_it->wager_spx) * static_cast<__uint128_t>(mult_bps)) /
        static_cast<__uint128_t>(sp8de_game_sdk::BPS_DENOM);
    const int64_t gross_payout_spx = static_cast<int64_t>(gross128);

    const int64_t remaining_locked = sp8de_game_sdk::checked_sub_i64(
        t_it->locked_liability_spx, p_it->worst_case_liability, "plinko locked_liability_spx underflow"
    );
    int64_t next_vault = t_it->vault_balance_spx;
    const auto settled = sp8de_game_sdk::settle_round_conservation(
        p_it->wager_spx, gross_payout_spx, p_it->rake_spx, next_vault, remaining_locked
    );

    const eosio::name pl_player = p_it->player;
    const uint64_t    pl_tbl_id = p_it->table_id;
    const int64_t     pl_wager  = p_it->wager_spx;
    const int64_t     pl_rake   = p_it->rake_spx;

    pplinkos.erase(p_it);

    if (gross_payout_spx > 0LL) {
        credit_balance_arc(get_self(), pl_player, gross_payout_spx, get_self());
    }
    cfg.accrued_rake_spx = sp8de_game_sdk::checked_add_i64(cfg.accrued_rake_spx, pl_rake, "accrued_rake_spx overflow");

    // Dedicated `next_plinko_log_id` counter (`GAME-07` â€” never shares gaps with Crash `next_round_id`!)
    const uint64_t log_id = cfg.next_plinko_log_id++;
    cfg_tbl.set(cfg, get_self());

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.vault_balance_spx    = next_vault;
        row.locked_liability_spx = remaining_locked;
        row.rounds_completed    += 1ULL;
        row.cumulative_wager_spx = sp8de_game_sdk::checked_add_i64(row.cumulative_wager_spx, pl_wager);
        row.cumulative_paid_spx  = sp8de_game_sdk::checked_add_i64(row.cumulative_paid_spx, gross_payout_spx);
        row.cumulative_rake_spx  = sp8de_game_sdk::checked_add_i64(row.cumulative_rake_spx, pl_rake);
        row.entropy_policy       = updated_policy;
    });

    plinko_log_table plog(get_self(), get_self().value);
    if (log_id > MAX_ARCADE_LOG_ROWS) {
        auto old_it = plog.find(log_id - MAX_ARCADE_LOG_ROWS);
        if (old_it != plog.end()) {
            plog.erase(old_it);
        }
    }
    plog.emplace(get_self(), [&](auto& row) {
        row.log_id           = log_id;
        row.round_id         = round_id;
        row.table_id         = pl_tbl_id;
        row.player           = pl_player;
        row.rows             = rows;
        row.risk_level       = risk_level;
        row.photonic_bits16  = active_bits16;
        row.bucket           = bucket;
        row.multiplier_bps   = mult_bps;
        row.wager_spx        = pl_wager;
        row.gross_payout_spx = gross_payout_spx;
        row.rake_spx         = pl_rake;
        row.vault_delta_spx  = settled.vault_delta_spx;
        row.proof_digest     = proof_digest;
        row.resolved_at      = now;
    });

    plinko_drop_event ev{};
    ev.round_id         = round_id;
    ev.table_id         = pl_tbl_id;
    ev.player           = pl_player;
    ev.rows             = rows;
    ev.risk_level       = risk_level;
    ev.photonic_bits16  = active_bits16;
    ev.bucket           = bucket;
    ev.multiplier_bps   = mult_bps;
    ev.wager_spx        = pl_wager;
    ev.gross_payout_spx = gross_payout_spx;
    ev.rake_spx         = pl_rake;
    ev.vault_delta_spx  = settled.vault_delta_spx;
    ev.proof_digest     = proof_digest;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evplinko"_n,
        ev
    ).send();
}

void sp8de_arcade_contract::expireplinko(eosio::name caller, uint64_t round_id) {
    eosio::require_auth(caller);
    pending_plinkos_table pplinkos(get_self(), get_self().value);
    auto p_it = pplinkos.find(round_id);
    eosio::check(p_it != pplinkos.end(), "pending Plinko drop not found");

    const auto now = now_sec_arc();
    eosio::check(
        now.sec_since_epoch() >= p_it->committed_at.sec_since_epoch() + PLINKO_SETTLE_TTL_SEC,
        "cannot expire pending Plinko drop before 120s settlement window"
    );

    arcade_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(p_it->table_id);
    eosio::check(t_it != tbls.end(), "arcade table not found");

    const eosio::name refund_player = p_it->player;
    const int64_t     refund_wager  = p_it->wager_spx;
    const int64_t     unlock_liab   = p_it->worst_case_liability;

    pplinkos.erase(p_it);

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.locked_liability_spx = sp8de_game_sdk::checked_sub_i64(
            row.locked_liability_spx, unlock_liab, "plinko locked_liability_spx underflow on expire"
        );
    });

    credit_balance_arc(get_self(), refund_player, refund_wager, get_self());
}

void sp8de_arcade_contract::dropplinko(
    eosio::name                         player,
    uint64_t                            table_id,
    uint8_t                             rows,
    uint8_t                             risk_level,
    int64_t                             wager_spx,
    sp8de_game_sdk::entropy_draw_bundle entropy_draw
) {
    eosio::require_auth(player);
    (void)table_id;
    (void)rows;
    (void)risk_level;
    (void)wager_spx;
    (void)entropy_draw;
    eosio::check(false, "1-tx synchronous draw disabled: use placeplinko+settleplinko or openround+placecrash+revealcrash");
}

void sp8de_arcade_contract::openround(
    eosio::name                     host,
    uint64_t                        table_id,
    eosio::checksum256              seed_commit,
    std::vector<eosio::checksum256> vss_commitments,
    uint8_t                         threshold_t,
    uint32_t                        betting_window_sec,
    uint32_t                        flight_window_sec,
    uint32_t                        reveal_window_sec,
    eosio::checksum256              shares_commit
) {
    eosio::require_auth(eosio::permission_level{host, "active"_n});
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_arcade is paused");
    eosio::check(threshold_t >= 2U && threshold_t <= 16U, "threshold_t must be in 2..16 for Ristretto255 Feldman VSS");
    eosio::check(vss_commitments.size() == threshold_t, "vss_commitments length must equal threshold_t");
    eosio::check(betting_window_sec >= 2U && betting_window_sec <= 600U, "betting_window_sec must be in 2..600");
    eosio::check(flight_window_sec >= 2U && flight_window_sec <= 600U, "flight_window_sec must be in 2..600");
    eosio::check(reveal_window_sec >= 5U && reveal_window_sec <= 3600U, "reveal_window_sec must be in 5..3600");

    // Verify canonical non-identity `C_0 = s * G` AND non-identity `C_{t-1}` (exact polynomial degree `t - 1`)
    eosio::check(
        paradice::ristretto::ristretto255_is_canonical_non_identity(vss_commitments[0U]),
        "vss_commitments[0] (C_0) must be a canonical non-identity Ristretto255 point"
    );
    eosio::check(
        paradice::ristretto::ristretto255_is_canonical_non_identity(vss_commitments[threshold_t - 1U]),
        "vss_commitments[threshold_t - 1] must be non-identity (exact Shamir degree t - 1)"
    );
    for (size_t k = 1U; k + 1U < threshold_t; ++k) {
        eosio::check(
            paradice::ristretto::ristretto255_is_canonical(vss_commitments[k]),
            "intermediate vss_commitments point is non-canonical Ristretto255"
        );
    }

    // Bind `seed_commit == SHA256("SP8DE_CRASH_VSS_V2" || C_0)` (`GAME-01`)
    eosio::check(
        seed_commit == compute_crash_seed_commit_v2(vss_commitments[0U]),
        "seed_commit must equal SHA256(\"SP8DE_CRASH_VSS_V2\" || vss_commitments[0])"
    );

    arcade_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end() && t_it->active, "arcade table not active");
    eosio::check(t_it->owner == host, "only table owner can open committed Crash rounds");

    if (t_it->entropy_policy.entropy_mode != sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP) {
        eosio::check(
            !sp8de_game_sdk::is_zero_bytes_sdk(shares_commit.data(), 32U),
            "device-circle Crash table requires pre-committed non-zero shares_commit at openround"
        );
    }

    // Lock a slashable host bond from the table LP vault so non-reveal stalling incurs financial penalty (`GAME-03`)
    const int64_t avail_vault = sp8de_game_sdk::compute_vault_available_spx(
        t_it->vault_balance_spx, t_it->locked_liability_spx
    );
    const int64_t min_ten_bets = (t_it->min_bet_spx <= 0x7FFFFFFFFFFFFFFFLL / 10LL)
        ? (t_it->min_bet_spx * 10LL)
        : sp8de_game_sdk::MIN_VAULT_SEED_SPX_UNITS;
    const int64_t host_bond_spx = (min_ten_bets > sp8de_game_sdk::MIN_VAULT_SEED_SPX_UNITS)
        ? min_ten_bets
        : sp8de_game_sdk::MIN_VAULT_SEED_SPX_UNITS;
    eosio::check(avail_vault >= host_bond_spx, "insufficient unlocked table vault balance for Crash host_bond_spx");

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.locked_liability_spx = sp8de_game_sdk::checked_add_i64(
            row.locked_liability_spx, host_bond_spx, "host_bond_spx lock overflow"
        );
    });

    const uint64_t round_id    = cfg.next_round_id++;
    const auto     now         = now_sec_arc();
    const uint32_t bet_end_s   = now.sec_since_epoch() + betting_window_sec;
    const uint32_t flt_end_s   = bet_end_s + flight_window_sec;
    const uint32_t rev_end_s   = flt_end_s + reveal_window_sec;
    const uint64_t min_pool_id = sp8de_game_sdk::next_head_pool_id(
        cfg.qrandom_contract, t_it->entropy_policy.last_public_pool_id
    );

    crash_rounds_table crounds(get_self(), get_self().value);
    crounds.emplace(host, [&](auto& row) {
        row.round_id             = round_id;
        row.table_id             = table_id;
        row.host                 = host;
        row.seed_commit          = seed_commit;
        row.vss_commitments      = std::move(vss_commitments);
        row.threshold_t          = threshold_t;
        row.host_bond_spx        = host_bond_spx;
        row.locked_liability_spx = 0LL;
        row.min_pool_id          = min_pool_id;
        row.shares_commit        = shares_commit;
        row.betting_close_at     = eosio::time_point_sec(bet_end_s);
        row.flight_end_at        = eosio::time_point_sec(flt_end_s);
        row.reveal_deadline      = eosio::time_point_sec(rev_end_s);
        row.status               = CRASH_STATUS_OPEN;
    });
    cfg_tbl.set(cfg, get_self());
}

void sp8de_arcade_contract::place_crash_bet_internal(
    eosio::name             player,
    uint64_t                round_id,
    int64_t                 wager_spx,
    uint32_t                target_cashout_bps,
    bool                    use_signed_session,
    const eosio::signature& session_sig_r1
) {
    eosio::require_auth(player);
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_arcade is paused");

    crash_rounds_table crounds(get_self(), get_self().value);
    auto r_it = crounds.find(round_id);
    eosio::check(r_it != crounds.end() && r_it->status == CRASH_STATUS_OPEN, "Crash round not open");
    eosio::check(now_sec_arc() < r_it->betting_close_at, "Crash betting window has closed (now >= betting_close_at)");

    arcade_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(r_it->table_id);
    eosio::check(t_it != tbls.end() && t_it->active, "arcade table not active");
    eosio::check(wager_spx >= t_it->min_bet_spx && wager_spx <= t_it->max_bet_spx, "wager outside table limits");
    eosio::check(
        target_cashout_bps >= CRASH_MIN_CASHOUT_BPS && target_cashout_bps <= t_it->max_crash_mult_bps,
        "target_cashout_bps must be in 10100..max_crash_mult_bps"
    );

    if (use_signed_session) {
        eosio::check(
            !sp8de_game_sdk::is_zero_bytes_sdk(cfg.chain_id.data(), 32U),
            "chain_id must be configured via setchainid before placecrashs"
        );
        sessions_table sess(get_self(), get_self().value);
        const auto payload_hash = sp8de_game_sdk::compute_crash_bet_payload_hash_v1(
            round_id, wager_spx, target_cashout_bps
        );
        sp8de_game_sdk::authorize_signed_gameplay_action(
            sess, cfg.chain_id, get_self(), player, r_it->table_id,
            sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx, now_sec_arc(),
            payload_hash, session_sig_r1
        );
    } else {
        require_arcade_gameplay_auth(player, r_it->table_id, sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx);
    }

    const __uint128_t max_gross128 =
        (static_cast<__uint128_t>(wager_spx) * static_cast<__uint128_t>(target_cashout_bps)) /
        static_cast<__uint128_t>(sp8de_game_sdk::BPS_DENOM);
    eosio::check(max_gross128 <= static_cast<__uint128_t>(0x7FFFFFFFFFFFFFFFULL), "max Crash payout overflow");
    const int64_t rake_spx = sp8de_game_sdk::compute_protocol_rake_spx(wager_spx, t_it->rake_bps);
    const int64_t bet_liability = sp8de_game_sdk::compute_worst_case_net_liability(
        wager_spx, static_cast<int64_t>(max_gross128), rake_spx
    );

    const int64_t other_locked = sp8de_game_sdk::checked_sub_i64(
        t_it->locked_liability_spx, r_it->locked_liability_spx, "round locked liability exceeds table locked"
    );
    const int64_t avail_before_round = sp8de_game_sdk::compute_vault_available_spx(
        t_it->vault_balance_spx, other_locked
    );
    const int64_t next_round_liability = sp8de_game_sdk::checked_add_i64(
        r_it->locked_liability_spx, bet_liability, "round locked_liability_spx overflow"
    );
    sp8de_game_sdk::check_quarter_kelly_solvency(
        next_round_liability, avail_before_round, t_it->max_exposure_bps
    );

    crash_bets_table cbets_cap(get_self(), get_self().value);
    auto by_rnd_cap = cbets_cap.get_index<"byround"_n>();
    uint32_t round_bets_cnt = 0U;
    for (auto it = by_rnd_cap.lower_bound(round_id);
         it != by_rnd_cap.end() && it->round_id == round_id;
         ++it) {
        ++round_bets_cnt;
        eosio::check(
            round_bets_cnt < MAX_BETS_PER_CRASH_ROUND,
            "Crash round reached MAX_BETS_PER_CRASH_ROUND (128) cap"
        );
    }

    debit_balance_arc(get_self(), player, wager_spx);

    const uint64_t bet_id = cfg.next_bet_id++;
    const uint64_t head_pid = sp8de_game_sdk::next_head_pool_id(
        cfg.qrandom_contract, t_it->entropy_policy.last_public_pool_id
    );
    cfg_tbl.set(cfg, get_self());

    crash_bets_table cbets(get_self(), get_self().value);
    cbets.emplace(SP8DE_USER_OR_SELF_PAYER(player), [&](auto& row) {
        row.bet_id               = bet_id;
        row.round_id             = round_id;
        row.table_id             = r_it->table_id;
        row.player               = player;
        row.wager_spx            = wager_spx;
        row.rake_spx             = rake_spx;
        row.target_cashout_bps   = target_cashout_bps;
        row.locked_liability_spx = bet_liability;
        row.settled              = false;
    });

    crounds.modify(r_it, eosio::same_payer, [&](auto& row) {
        row.locked_liability_spx = next_round_liability;
        if (head_pid > row.min_pool_id) {
            row.min_pool_id = head_pid;
        }
    });
    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.locked_liability_spx = sp8de_game_sdk::checked_add_i64(
            row.locked_liability_spx, bet_liability, "table locked_liability_spx overflow"
        );
    });
}

void sp8de_arcade_contract::placecrash(
    eosio::name player,
    uint64_t    round_id,
    int64_t     wager_spx,
    uint32_t    target_cashout_bps
) {
    eosio::require_auth(player);
    place_crash_bet_internal(player, round_id, wager_spx, target_cashout_bps, false, eosio::signature{});
}

void sp8de_arcade_contract::placecrashs(
    eosio::name      player,
    uint64_t         round_id,
    int64_t          wager_spx,
    uint32_t         target_cashout_bps,
    eosio::signature session_sig_r1
) {
    eosio::require_auth(player);
    place_crash_bet_internal(player, round_id, wager_spx, target_cashout_bps, true, session_sig_r1);
}

void sp8de_arcade_contract::cashout(
    eosio::name player,
    uint64_t    bet_id,
    uint32_t    cashout_mult_bps
) {
    crash_bets_table cbets(get_self(), get_self().value);
    auto b_it = cbets.find(bet_id);
    eosio::check(b_it != cbets.end() && !b_it->settled, "Crash bet not found or already settled");
    eosio::check(b_it->player == player, "only bet owner can execute instant cashout");

    crash_rounds_table crounds(get_self(), get_self().value);
    auto r_it = crounds.find(b_it->round_id);
    eosio::check(r_it != crounds.end() && r_it->status == CRASH_STATUS_OPEN, "Crash round no longer open for cashout");

    const auto now = now_sec_arc();
    eosio::check(
        now >= r_it->betting_close_at && now < r_it->flight_end_at,
        "cashout strictly restricted to live flight phase (betting_close_at <= now < flight_end_at)"
    );

    require_arcade_gameplay_auth(player, b_it->table_id, sp8de_game_sdk::SESS_PERM_CASHOUT, 0LL);

    const uint32_t elapsed_sec = now.sec_since_epoch() - r_it->betting_close_at.sec_since_epoch();
    const uint32_t curve_cap_bps = deterministic_elapsed_curve_bps(elapsed_sec);
    eosio::check(
        cashout_mult_bps >= CRASH_MIN_CASHOUT_BPS &&
        cashout_mult_bps < b_it->target_cashout_bps &&
        cashout_mult_bps <= curve_cap_bps,
        "cashout_mult_bps exceeds deterministic elapsed flight curve or target_cashout_bps"
    );

    const __uint128_t new_max_gross128 =
        (static_cast<__uint128_t>(b_it->wager_spx) * static_cast<__uint128_t>(cashout_mult_bps)) /
        static_cast<__uint128_t>(sp8de_game_sdk::BPS_DENOM);
    const int64_t new_liability = sp8de_game_sdk::compute_worst_case_net_liability(
        b_it->wager_spx, static_cast<int64_t>(new_max_gross128), b_it->rake_spx
    );
    const int64_t released_liability = sp8de_game_sdk::checked_sub_i64(
        b_it->locked_liability_spx, new_liability, "cashout cannot increase locked liability"
    );

    cbets.modify(b_it, eosio::same_payer, [&](auto& row) {
        row.target_cashout_bps   = cashout_mult_bps;
        row.locked_liability_spx = new_liability;
        row.cashed_out_early     = true;
    });
    crounds.modify(r_it, eosio::same_payer, [&](auto& row) {
        row.locked_liability_spx = sp8de_game_sdk::checked_sub_i64(row.locked_liability_spx, released_liability);
    });

    arcade_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(b_it->table_id);
    if (t_it != tbls.end()) {
        tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.locked_liability_spx = sp8de_game_sdk::checked_sub_i64(row.locked_liability_spx, released_liability);
        });
    }
}

void sp8de_arcade_contract::settle_crash_round_internal(
    arcade_config&                             cfg,
    arcade_config_singleton&                   cfg_tbl,
    uint64_t                                   round_id,
    const eosio::checksum256&                  vss_secret_32b,
    const sp8de_game_sdk::entropy_draw_bundle& entropy_draw,
    bool                                       recovered_via_vss
) {
    eosio::check(!cfg.paused, "sp8de_arcade is paused");
    crash_rounds_table crounds(get_self(), get_self().value);
    auto r_it = crounds.find(round_id);
    eosio::check(r_it != crounds.end() && r_it->status == CRASH_STATUS_OPEN, "Crash round not open");
    eosio::check(now_sec_arc() >= r_it->flight_end_at, "cannot reveal/recover Crash round before flight_end_at");

    // Verify `vss_secret_32b` is canonical `< L_ristretto`, `s * G == C_0`, and `SHA256("SP8DE_CRASH_VSS_V2" || C_0) == seed_commit`!
    const eosio::checksum256 actual_c0 = feldman_vss::compute_coeff_commitment(vss_secret_32b);
    eosio::check(
        !r_it->vss_commitments.empty() && actual_c0 == r_it->vss_commitments[0U],
        "vss_secret_32b * G_ristretto mismatches committed Feldman C_0"
    );
    eosio::check(
        compute_crash_seed_commit_v2(actual_c0) == r_it->seed_commit,
        "vss_secret_32b C_0 mismatches committed Crash seed_commit"
    );

    arcade_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(r_it->table_id);
    eosio::check(t_it != tbls.end(), "arcade table missing");

    // Post-betting-cutoff sequential entropy (`submitted_at > betting_close_at`, first unconsumed `pool_id >= min_pool_id`)!
    const uint64_t req_min_pid = (r_it->min_pool_id > 0ULL) ? r_it->min_pool_id : 1ULL;
    auto updated_policy = t_it->entropy_policy;
    if (updated_policy.entropy_mode == sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP ||
        updated_policy.entropy_mode == sp8de_game_sdk::ENTROPY_MODE_HYBRID_PUB_FRIENDS) {
        symcfg2_singleton sc_tbl(get_self(), get_self().value);
        const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
        sp8de_game_sdk::consume_or_refill_utility_credits(
            cfg.qrandom_contract, cfg.spx_token_contract, get_self(), r_it->host, 1ULL,
            round_id, sc.auto_refill_enabled, sc.min_credit_watermark, sc.refill_spax_units,
            sc.migrated_to_spax, cfg.accrued_rake_spx
        );
    }
    const eosio::checksum256 n_pool = sp8de_game_sdk::resolve_table_entropy_draw(
        cfg.qrandom_contract,
        get_self(),
        r_it->table_id,
        round_id,
        updated_policy,
        entropy_draw,
        req_min_pid,
        r_it->betting_close_at,
        cfg.chain_id,
        r_it->shares_commit
    );
    const eosio::checksum256 final_seed = compute_crash_final_seed(round_id, vss_secret_32b, n_pool);
    const uint32_t crash_mult_bps = derive_crash_multiplier_bps(final_seed, t_it->max_crash_mult_bps);

    const int64_t round_total_locked = sp8de_game_sdk::checked_add_i64(
        r_it->locked_liability_spx, r_it->host_bond_spx, "round total locked overflow"
    );
    const int64_t remaining_table_locked = sp8de_game_sdk::checked_sub_i64(
        t_it->locked_liability_spx, round_total_locked, "table locked liability underflow"
    );
    int64_t next_vault = t_it->vault_balance_spx;

    crash_bets_table cbets(get_self(), get_self().value);
    auto by_rnd = cbets.get_index<"byround"_n>();
    std::vector<uint64_t> bet_ids;
    for (auto it = by_rnd.lower_bound(round_id); it != by_rnd.end() && it->round_id == round_id; ++it) {
        bet_ids.push_back(it->bet_id);
    }

    int64_t total_wager = 0LL;
    int64_t total_paid  = 0LL;
    int64_t total_rake  = 0LL;
    int64_t total_delta = 0LL;

    for (uint64_t bid : bet_ids) {
        auto bit = cbets.find(bid);
        if (bit == cbets.end()) continue;
        int64_t gross_payout = 0LL;
        if (crash_mult_bps >= bit->target_cashout_bps) {
            const __uint128_t gp128 =
                (static_cast<__uint128_t>(bit->wager_spx) * static_cast<__uint128_t>(bit->target_cashout_bps)) /
                static_cast<__uint128_t>(sp8de_game_sdk::BPS_DENOM);
            gross_payout = static_cast<int64_t>(gp128);
        }

        const auto settled = sp8de_game_sdk::settle_round_conservation(
            bit->wager_spx, gross_payout, bit->rake_spx, next_vault, remaining_table_locked
        );

        if (gross_payout > 0LL) {
            credit_balance_arc(get_self(), bit->player, gross_payout, get_self());
        }

        total_wager = sp8de_game_sdk::checked_add_i64(total_wager, bit->wager_spx);
        total_paid  = sp8de_game_sdk::checked_add_i64(total_paid, gross_payout);
        total_rake  = sp8de_game_sdk::checked_add_i64(total_rake, bit->rake_spx);
        total_delta += settled.vault_delta_spx;

        // Erase settled `crashbets` row (`0` `get_self()` RAM leak, `GAME-07`!)
        cbets.erase(bit);
    }

    eosio::check(total_wager == total_paid + total_rake + total_delta, "Crash aggregate conservation mismatch");

    cfg.accrued_rake_spx = sp8de_game_sdk::checked_add_i64(cfg.accrued_rake_spx, total_rake, "accrued_rake_spx overflow");
    cfg_tbl.set(cfg, get_self());

    crounds.modify(r_it, eosio::same_payer, [&](auto& row) {
        row.host_bond_spx        = 0LL;
        row.locked_liability_spx = 0LL;
        row.crash_mult_bps       = crash_mult_bps;
        row.final_seed           = final_seed;
        row.recovered_via_vss    = recovered_via_vss;
        row.status               = CRASH_STATUS_RESOLVED;
    });

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.vault_balance_spx     = next_vault;
        row.locked_liability_spx  = remaining_table_locked;
        row.rounds_completed     += 1ULL;
        row.cumulative_wager_spx  = sp8de_game_sdk::checked_add_i64(row.cumulative_wager_spx, total_wager);
        row.cumulative_paid_spx   = sp8de_game_sdk::checked_add_i64(row.cumulative_paid_spx, total_paid);
        row.cumulative_rake_spx   = sp8de_game_sdk::checked_add_i64(row.cumulative_rake_spx, total_rake);
        row.entropy_policy        = updated_policy;
    });

    crash_resolve_event ev{};
    ev.round_id          = round_id;
    ev.table_id          = r_it->table_id;
    ev.crash_mult_bps    = crash_mult_bps;
    ev.total_wager_spx   = total_wager;
    ev.total_paid_spx    = total_paid;
    ev.total_rake_spx    = total_rake;
    ev.vault_delta_spx   = total_delta;
    ev.recovered_via_vss = recovered_via_vss;
    ev.final_seed        = final_seed;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evcrash"_n,
        ev
    ).send();
}

void sp8de_arcade_contract::revealcrash(
    eosio::name                         caller,
    uint64_t                            round_id,
    eosio::checksum256                  vss_secret_32b,
    sp8de_game_sdk::entropy_draw_bundle entropy_draw
) {
    eosio::require_auth(caller);
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();

    crash_rounds_table crounds(get_self(), get_self().value);
    auto r_it = crounds.find(round_id);
    eosio::check(r_it != crounds.end() && r_it->status == CRASH_STATUS_OPEN, "Crash round not open");
    if (now_sec_arc() < r_it->reveal_deadline) {
        eosio::check(caller == r_it->host, "only round host can call revealcrash before reveal_deadline");
        eosio::require_auth(r_it->host);
    }

    settle_crash_round_internal(cfg, cfg_tbl, round_id, vss_secret_32b, entropy_draw, false);
}

void sp8de_arcade_contract::recovcrash(
    eosio::name                         caller,
    uint64_t                            round_id,
    std::vector<feldman_share_input>    shares,
    sp8de_game_sdk::entropy_draw_bundle entropy_draw
) {
    eosio::require_auth(caller);
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();

    crash_rounds_table crounds(get_self(), get_self().value);
    auto r_it = crounds.find(round_id);
    eosio::check(r_it != crounds.end() && r_it->status == CRASH_STATUS_OPEN, "Crash round not open");
    eosio::check(now_sec_arc() >= r_it->reveal_deadline, "host reveal_deadline has not yet expired");

    const eosio::checksum256 recovered_secret = feldman_vss::reconstruct_secret_ristretto(
        r_it->threshold_t, r_it->vss_commitments, shares
    );
    settle_crash_round_internal(cfg, cfg_tbl, round_id, recovered_secret, entropy_draw, true);
}

void sp8de_arcade_contract::expireround(
    eosio::name caller,
    uint64_t    round_id
) {
    eosio::check(eosio::is_account(caller), "caller account does not exist");
    eosio::require_auth(caller);

    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();

    crash_rounds_table crounds(get_self(), get_self().value);
    auto r_it = crounds.find(round_id);
    eosio::check(r_it != crounds.end() && r_it->status == CRASH_STATUS_OPEN, "Crash round not open");

    const uint64_t now_s = static_cast<uint64_t>(now_sec_arc().sec_since_epoch());
    const uint64_t emergency_dl =
        static_cast<uint64_t>(r_it->reveal_deadline.sec_since_epoch()) +
        static_cast<uint64_t>(CRASH_EMERGENCY_REFUND_GRACE_SEC);
    eosio::check(
        now_s >= emergency_dl,
        "emergency Crash refund/slash requires reveal_deadline + 300s grace period"
    );

    arcade_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(r_it->table_id);
    eosio::check(t_it != tbls.end(), "arcade table missing");

    const int64_t slash_bond = r_it->host_bond_spx;
    const int64_t round_total_locked = sp8de_game_sdk::checked_add_i64(
        r_it->locked_liability_spx, slash_bond, "round total locked overflow"
    );
    const int64_t remaining_table_locked = sp8de_game_sdk::checked_sub_i64(
        t_it->locked_liability_spx, round_total_locked, "table locked liability underflow"
    );
    const int64_t next_vault = sp8de_game_sdk::checked_sub_i64(
        t_it->vault_balance_spx, slash_bond, "table vault insufficient for host_bond_spx slash"
    );
    eosio::check(next_vault >= remaining_table_locked, "vault below remaining_table_locked after host_bond_spx slash");

    crash_bets_table cbets(get_self(), get_self().value);
    auto by_rnd = cbets.get_index<"byround"_n>();
    std::vector<uint64_t> bet_ids;
    int64_t total_wager_spx   = 0LL;
    int64_t released_bet_liab = 0LL;
    for (auto it = by_rnd.lower_bound(round_id); it != by_rnd.end() && it->round_id == round_id; ++it) {
        bet_ids.push_back(it->bet_id);
        total_wager_spx   = sp8de_game_sdk::checked_add_i64(total_wager_spx, it->wager_spx);
        released_bet_liab = sp8de_game_sdk::checked_add_i64(released_bet_liab, it->locked_liability_spx);
    }
    eosio::check(
        released_bet_liab == r_it->locked_liability_spx,
        "Crash round locked liability mismatch on expireround"
    );

    // Distribute slashed `host_bond_spx` pro-rata to stalled players on top of 100% principal refund;
    // any integer division dust (or full bond if 0 bets) goes to `cfg.accrued_rake_spx` (`0` conservation leak!).
    int64_t total_bonus_paid = 0LL;
    for (uint64_t bid : bet_ids) {
        auto bit = cbets.find(bid);
        if (bit == cbets.end()) continue;
        int64_t bonus = 0LL;
        if (slash_bond > 0LL && total_wager_spx > 0LL) {
            const __uint128_t b128 =
                (static_cast<__uint128_t>(slash_bond) * static_cast<__uint128_t>(bit->wager_spx)) /
                static_cast<__uint128_t>(total_wager_spx);
            bonus = static_cast<int64_t>(b128);
        }
        const int64_t payout = sp8de_game_sdk::checked_add_i64(bit->wager_spx, bonus);
        if (payout > 0LL) {
            credit_balance_arc(get_self(), bit->player, payout, get_self());
        }
        total_bonus_paid = sp8de_game_sdk::checked_add_i64(total_bonus_paid, bonus);
        cbets.erase(bit);
    }

    const int64_t treasury_penalty_dust = sp8de_game_sdk::checked_sub_i64(
        slash_bond, total_bonus_paid, "host_bond_spx bonus distribution overflow"
    );
    const int64_t total_paid_spx = sp8de_game_sdk::checked_add_i64(total_wager_spx, total_bonus_paid);
    cfg.accrued_rake_spx = sp8de_game_sdk::checked_add_i64(cfg.accrued_rake_spx, treasury_penalty_dust);
    cfg_tbl.set(cfg, get_self());

    const uint64_t table_id = r_it->table_id;
    crounds.modify(r_it, eosio::same_payer, [&](auto& row) {
        row.host_bond_spx        = 0LL;
        row.locked_liability_spx = 0LL;
        row.crash_mult_bps       = 0U;
        row.status               = CRASH_STATUS_EXPIRED;
    });

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.vault_balance_spx    = next_vault;
        row.locked_liability_spx = remaining_table_locked;
        row.cumulative_wager_spx = sp8de_game_sdk::checked_add_i64(row.cumulative_wager_spx, total_wager_spx);
        row.cumulative_paid_spx  = sp8de_game_sdk::checked_add_i64(row.cumulative_paid_spx, total_paid_spx);
        row.cumulative_rake_spx  = sp8de_game_sdk::checked_add_i64(row.cumulative_rake_spx, treasury_penalty_dust);
    });

    crash_resolve_event ev{};
    ev.round_id          = round_id;
    ev.table_id          = table_id;
    ev.crash_mult_bps    = 0U;
    ev.total_wager_spx   = total_wager_spx;
    ev.total_paid_spx    = total_paid_spx;
    ev.total_rake_spx    = treasury_penalty_dust;
    ev.vault_delta_spx   = -slash_bond;
    ev.recovered_via_vss = false;
    ev.final_seed        = eosio::checksum256{};

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evcrash"_n,
        ev
    ).send();
}

void sp8de_arcade_contract::quickcrash(
    eosio::name                         player,
    uint64_t                            table_id,
    int64_t                             wager_spx,
    uint32_t                            target_cashout_bps,
    sp8de_game_sdk::entropy_draw_bundle entropy_draw
) {
    eosio::require_auth(player);
    (void)table_id;
    (void)wager_spx;
    (void)target_cashout_bps;
    (void)entropy_draw;
    eosio::check(false, "1-tx synchronous draw disabled: use placeplinko+settleplinko or openround+placecrash+revealcrash");
}

void sp8de_arcade_contract::withdraw(eosio::name player, eosio::asset quantity) {
    eosio::require_auth(eosio::permission_level{player, "active"_n});
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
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

    debit_balance_arc(get_self(), player, quantity.amount);

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), player, quantity, std::string("sp8de_arcade withdraw"))
    ).send();
}

void sp8de_arcade_contract::withdrawlp(eosio::name owner, uint64_t table_id, eosio::asset quantity) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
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

    arcade_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "arcade table not found");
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
        std::make_tuple(get_self(), owner, quantity, std::string("sp8de_arcade LP withdraw"))
    ).send();
}

void sp8de_arcade_contract::claimrake(eosio::name admin) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin can sweep accrued treasury rake");
    eosio::check(cfg.accrued_rake_spx > 0LL, "zero accrued rake");

    const int64_t sweep = cfg.accrued_rake_spx;
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::symbol core_sym = sc.migrated_to_spax ? SPAX_SYMBOL : SPX_SYMBOL;

    external::arcade_token_accounts_table tok_accts(cfg.spx_token_contract, get_self().value);
    auto tk_it = tok_accts.find(core_sym.code().raw());
    if (tk_it != tok_accts.end()) {
        const int64_t obligations = compute_arcade_non_rake_obligations(get_self());
        eosio::check(
            tk_it->balance.amount >= sp8de_game_sdk::checked_add_i64(obligations, sweep, "claimrake solvency overflow"),
            "claimrake exceeds token surplus above player and LP vault obligations; run syncrake first"
        );
    }

    cfg.accrued_rake_spx = 0LL;
    cfg_tbl.set(cfg, get_self());

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), cfg.treasury_account, eosio::asset(sweep, core_sym), std::string("arcade protocol rake"))
    ).send();
}

void sp8de_arcade_contract::syncrake(eosio::name admin) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin can reconcile accrued treasury rake");

    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::symbol core_sym = sc.migrated_to_spax ? SPAX_SYMBOL : SPX_SYMBOL;

    external::arcade_token_accounts_table tok_accts(cfg.spx_token_contract, get_self().value);
    auto tk_it = tok_accts.find(core_sym.code().raw());
    const int64_t onchain_bal = (tk_it != tok_accts.end()) ? tk_it->balance.amount : 0LL;
    const int64_t obligations = compute_arcade_non_rake_obligations(get_self());
    eosio::check(onchain_bal >= obligations, "arcade token balance below player and LP vault obligations");

    const int64_t backing_surplus = onchain_bal - obligations;
    if (cfg.accrued_rake_spx != backing_surplus) {
        cfg.accrued_rake_spx = backing_surplus;
        cfg_tbl.set(cfg, get_self());
    }
}

void sp8de_arcade_contract::evplinko(plinko_drop_event /*payload*/) {
    eosio::require_auth(get_self());
}

void sp8de_arcade_contract::evcrash(crash_resolve_event /*payload*/) {
    eosio::require_auth(get_self());
}

void sp8de_arcade_contract::migratesym(eosio::name caller) {
    eosio::require_auth(eosio::permission_level{caller, "active"_n});
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "migratesym requires admin authority");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    sc.migrated_to_spax      = true;
    sc.active_core_symbol    = SPAX_SYMBOL;
    sc.active_utility_symbol = QRC_SYMBOL;
    sc_tbl.set(sc, get_self());
}

void sp8de_arcade_contract::setautorefil(
    eosio::name caller,
    bool        enabled,
    uint64_t    min_watermark,
    int64_t     refill_spax_units
) {
    eosio::require_auth(eosio::permission_level{caller, "active"_n});
    arcade_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_arcade not initialized");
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

} // namespace sp8de_arcade
