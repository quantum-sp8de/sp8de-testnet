// SPDX-License-Identifier: Apache-2.0
// SP8DE Quantum Blackjack 21 Smart Contract Implementation (`sp8de_blackjack.cpp`).
// Strictly integer arithmetic (`int64_t`, `uint64_t`, `__uint128_t`); zero floating-point operations.

#include <sp8de_blackjack/sp8de_blackjack.hpp>

#include <cstring>

namespace sp8de_blackjack {

namespace {

inline eosio::time_point_sec now_sec_bj() {
    return eosio::time_point_sec(eosio::current_time_point().sec_since_epoch());
}

inline uint64_t parse_memo_u64_bj(const std::string& s, size_t start_pos) {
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

inline void credit_balance_bj(eosio::name self, eosio::name player, int64_t delta_spx, eosio::name ram_payer) {
    if (delta_spx <= 0LL) return;
    bj_balances_table bals(self, self.value);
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

inline void debit_balance_bj(eosio::name self, eosio::name player, int64_t amount_spx) {
    eosio::check(amount_spx > 0LL, "debit amount must be positive");
    bj_balances_table bals(self, self.value);
    auto it = bals.find(player.value);
    eosio::check(it != bals.end() && it->balance_spx >= amount_spx, "insufficient player SPX balance");
    bals.modify(it, eosio::same_payer, [&](auto& row) {
        row.balance_spx -= amount_spx;
    });
}

inline int64_t settle_single_box_gross(
    const std::vector<uint8_t>& box_cards,
    int64_t                     box_stake_spx,
    bool                        is_split,
    const bj_hand_score&        dealer_sc
) {
    const auto p_sc = evaluate_bj_cards(box_cards, is_split);
    if (p_sc.is_bust) {
        return 0LL;
    }
    if (p_sc.is_natural_21) {
        if (dealer_sc.is_natural_21) {
            return box_stake_spx;
        }
        return static_cast<int64_t>((static_cast<__uint128_t>(box_stake_spx) * 5U) / 2U);
    }
    if (dealer_sc.is_natural_21) {
        return 0LL;
    }
    if (dealer_sc.is_bust || p_sc.total > dealer_sc.total) {
        return sp8de_game_sdk::checked_add_i64(box_stake_spx, box_stake_spx);
    }
    if (p_sc.total == dealer_sc.total) {
        return box_stake_spx;
    }
    return 0LL;
}

// Worst-case winning gross payout payable on dealer `supplycards` timeout (`GAME-02` anti-stall penalty):
// bounded strictly within the hand's already-locked `locked_liability_spx` (`2x..2.5x` or `3x` insurance + push).
inline int64_t compute_dealer_timeout_max_gross(const bj_hand_row& h) {
    int64_t main_win_gross = 0LL;
    if (!h.is_split && h.box0_stake_spx == h.base_wager_spx && h.box0_cards.size() <= 2U) {
        if (h.box0_cards.empty() || evaluate_bj_cards(h.box0_cards, false).is_natural_21) {
            main_win_gross = static_cast<int64_t>((static_cast<__uint128_t>(h.base_wager_spx) * 5U) / 2U);
        } else {
            main_win_gross = sp8de_game_sdk::checked_add_i64(h.base_wager_spx, h.base_wager_spx);
        }
    } else {
        const int64_t stakes = sp8de_game_sdk::checked_add_i64(h.box0_stake_spx, h.box1_stake_spx);
        main_win_gross = sp8de_game_sdk::checked_add_i64(stakes, stakes);
    }

    int64_t ins_win_gross = 0LL;
    if (h.insurance_wager_spx > 0LL) {
        ins_win_gross = static_cast<int64_t>(static_cast<__uint128_t>(h.insurance_wager_spx) * 3U);
        if (!h.is_split && h.box0_cards.size() == 2U && evaluate_bj_cards(h.box0_cards, false).is_natural_21) {
            ins_win_gross = sp8de_game_sdk::checked_add_i64(ins_win_gross, h.box0_stake_spx);
        }
    }
    const int64_t desired_gross = (main_win_gross > ins_win_gross) ? main_win_gross : ins_win_gross;

    // Clamp cleanly to `total_wager_spx + locked_liability_spx - rake_spx` so vault solvency is 100% preserved
    const int64_t max_covered_gross = sp8de_game_sdk::checked_sub_i64(
        sp8de_game_sdk::checked_add_i64(h.total_wager_spx, h.locked_liability_spx),
        h.rake_spx,
        "dealer timeout covered gross underflow"
    );
    return (desired_gross <= max_covered_gross) ? desired_gross : max_covered_gross;
}

inline bool table_has_unrevealed_shoe(eosio::name self, uint64_t table_id) {
    bj_shoes_table shoes(self, self.value);
    auto by_tbl = shoes.get_index<"bytable"_n>();
    for (auto it = by_tbl.lower_bound(table_id); it != by_tbl.end() && it->table_id == table_id; ++it) {
        if (it->status != SHOE_STATUS_REVEALED) {
            return true;
        }
    }
    return false;
}

template <typename Perm>
inline bool check_explicit_perm_has_auth_bj(const Perm& perm) {
    if constexpr (sp8de_game_sdk::detail_session_perm::has_perm_level_has_auth<Perm>::value) {
        return eosio::has_auth(perm);
    }
    (void)perm;
    return false;
}

} // namespace

void sp8de_blackjack_contract::require_bj_gameplay_auth(
    eosio::name player,
    uint64_t    table_id,
    uint32_t    perm_bit,
    int64_t     wager_spx
) {
    eosio::require_auth(player);
    sessions_table sess(get_self(), get_self().value);
    const auto now = now_sec_bj();

    const bool active_explicit = check_explicit_perm_has_auth_bj(eosio::permission_level{player, "active"_n});

    if (wager_spx > 0LL && perm_bit == sp8de_game_sdk::SESS_PERM_CARD_PLAY && !active_explicit && table_id > 0ULL) {
        auto by_pt = sess.get_index<"byplayertbl"_n>();
        const __uint128_t exact_key =
            (static_cast<__uint128_t>(player.value) << 64U) | static_cast<__uint128_t>(table_id);

        uint64_t matched_id = 0ULL;
        bool     found      = false;
        sp8de_game_sdk::arcade_session_row cached{};
        for (auto it = by_pt.lower_bound(exact_key); it != by_pt.end() && it->by_player_table() == exact_key; ++it) {
            if (it->status == sp8de_game_sdk::SESSION_STATUS_ACTIVE) {
                cached     = *it;
                matched_id = it->session_id;
                found      = true;
                break;
            }
        }
        if (found) {
            const bool invariants_ok =
                (cached.transfer_rights == 0U) &&
                (cached.ttl_sec >= 1U && cached.ttl_sec <= sp8de_game_sdk::MAX_SPADE_PLAY_TTL_SEC) &&
                ((cached.allowed_actions_mask & sp8de_game_sdk::SESS_FORBIDDEN_RIGHTS_MASK) == 0U);
            const bool not_expired    = (now < cached.expires_at);
            const bool action_allowed = ((cached.allowed_actions_mask & perm_bit) != 0U);
            const int64_t eff_cum_cap = (cached.max_cumulative_wager_spx > 0LL)
                ? cached.max_cumulative_wager_spx
                : cached.max_bet_spx;
            const bool budget_ok =
                (wager_spx <= cached.max_bet_spx) &&
                (eff_cum_cap >= wager_spx && cached.cumulative_wagered_spx <= eff_cum_cap - wager_spx);

            if (invariants_ok && not_expired && action_allowed && budget_ok) {
                auto sit = sess.find(matched_id);
                eosio::check(sit != sess.end(), "session row disappeared");
                sess.modify(sit, eosio::same_payer, [&](auto& row) {
                    row.cumulative_wagered_spx += wager_spx;
                });
                return;
            }
        }
    }

    sp8de_game_sdk::authorize_gameplay_action(
        sess, player, table_id, perm_bit, wager_spx, now
    );
}

void sp8de_blackjack_contract::on_transfer(
    eosio::name  from,
    eosio::name  to,
    eosio::asset quantity,
    std::string  memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_blackjack is paused");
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
        const uint64_t table_id = parse_memo_u64_bj(memo, 11U);
        bj_tables_table tbls(get_self(), get_self().value);
        auto t_it = tbls.find(table_id);
        eosio::check(t_it != tbls.end(), "blackjack table not found for lp_deposit");
        eosio::check(t_it->owner == from, "only table owner can fund table LP bankroll");
        tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.vault_balance_spx = sp8de_game_sdk::checked_add_i64(row.vault_balance_spx, quantity.amount, "vault balance overflow");
        });
        return;
    }

    credit_balance_bj(get_self(), from, quantity.amount, get_self());
}

void sp8de_blackjack_contract::init(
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

    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "sp8de_blackjack already initialized");

    blackjack_config cfg{};
    cfg.admin_account      = admin_account;
    cfg.spx_token_contract = spx_token_contract;
    cfg.qrandom_contract   = qrandom_contract;
    cfg.treasury_account   = treasury_account;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_blackjack_contract::setchainid(eosio::name admin, eosio::checksum256 chain_id) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "unauthorized admin");
    eosio::check(!sp8de_game_sdk::is_zero_bytes_sdk(chain_id.data(), 32U), "chain_id cannot be zero");
    cfg.chain_id = chain_id;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_blackjack_contract::setpause(eosio::name admin, bool paused) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "unauthorized admin");
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_blackjack_contract::createtable(
    eosio::name                          owner,
    int64_t                              min_bet_spx,
    int64_t                              max_bet_spx,
    uint16_t                             max_exposure_bps,
    uint16_t                             rake_bps,
    int64_t                              initial_vault_spx,
    sp8de_game_sdk::table_entropy_policy entropy_policy
) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_blackjack is paused");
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
    debit_balance_bj(get_self(), owner, initial_vault_spx);

    const uint64_t table_id = cfg.next_table_id++;
    bj_tables_table tbls(get_self(), get_self().value);
    tbls.emplace(owner, [&](auto& row) {
        row.table_id          = table_id;
        row.owner             = owner;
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

void sp8de_blackjack_contract::pausetable(eosio::name owner, uint64_t table_id, bool active) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "blackjack table not found");
    eosio::check(t_it->owner == owner, "only table owner can toggle table active state");
    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.active = active;
    });
}

void sp8de_blackjack_contract::approvedev(
    eosio::name        owner,
    uint64_t           table_id,
    std::string        label,
    bool               is_salted,
    eosio::public_key  pubkey_r1,
    eosio::checksum256 commitment_32b,
    uint8_t            new_min_quorum_k
) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "blackjack table not found");
    eosio::check(t_it->owner == owner, "only table owner can approve pool devices");
    eosio::check(t_it->locked_liability_spx == 0LL && !table_has_unrevealed_shoe(get_self(), table_id),
                 "cannot mutate device pool while hand liability is locked or shoe is unrevealed");

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        sp8de_game_sdk::approve_pool_device(
            row.entropy_policy, label, is_salted, pubkey_r1, commitment_32b, new_min_quorum_k
        );
    });
}

void sp8de_blackjack_contract::revokedev(
    eosio::name owner,
    uint64_t    table_id,
    uint8_t     slot_id,
    uint8_t     new_min_quorum_k
) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "blackjack table not found");
    eosio::check(t_it->owner == owner, "only table owner can revoke pool devices");
    eosio::check(t_it->locked_liability_spx == 0LL && !table_has_unrevealed_shoe(get_self(), table_id),
                 "cannot mutate device pool while hand liability is locked or shoe is unrevealed");

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        sp8de_game_sdk::revoke_pool_device(row.entropy_policy, slot_id, new_min_quorum_k);
    });
}

void sp8de_blackjack_contract::authsession(
    eosio::name       player,
    uint64_t          table_id,
    eosio::public_key session_pubkey,
    uint32_t          ttl_sec,
    int64_t           max_bet_spx
) {
    eosio::require_auth(eosio::permission_level{player, "active"_n});
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_blackjack is paused");
    eosio::check(table_id > 0ULL, "session table_id must be > 0 (wildcard table_id == 0 banned)");
    bj_tables_table tbls(get_self(), get_self().value);
    eosio::check(tbls.find(table_id) != tbls.end(), "blackjack table not found");

    sessions_table sess(get_self(), get_self().value);
    const uint64_t sid = cfg.next_session_id++;
    const uint32_t mask = sp8de_game_sdk::SESS_PERM_SPIN_OR_BET | sp8de_game_sdk::SESS_PERM_CARD_PLAY;
    sp8de_game_sdk::mint_spade_play_session(
        sess, sid, player, table_id, session_pubkey, ttl_sec, max_bet_spx, mask, now_sec_bj()
    );
    cfg_tbl.set(cfg, get_self());
}

void sp8de_blackjack_contract::revokesess(eosio::name player, uint64_t table_id) {
    eosio::require_auth(eosio::permission_level{player, "active"_n});
    sessions_table sess(get_self(), get_self().value);
    sp8de_game_sdk::revoke_spade_play_session(sess, player, table_id, now_sec_bj());
}

void sp8de_blackjack_contract::commitshoe(
    eosio::name        dealer,
    uint64_t           table_id,
    eosio::checksum256 shoe_seed_commit,
    uint16_t           cut_card_index,
    eosio::checksum256 shares_commit
) {
    eosio::require_auth(eosio::permission_level{dealer, "active"_n});
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_blackjack is paused");
    eosio::check(
        cut_card_index >= BJ_MIN_CUT_CARD && cut_card_index <= BJ_MAX_CUT_CARD,
        "cut_card_index must be in 104..260 (leaving >= 52-card buffer in 312-card shoe)"
    );
    eosio::check(!sp8de_game_sdk::is_zero_bytes_sdk(shoe_seed_commit.data(), 32U), "shoe_seed_commit cannot be zero");

    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end() && t_it->active, "blackjack table not active");
    eosio::check(t_it->owner == dealer, "only table owner can commit a 6-deck shoe");

    // Require EVERY prior shoe on `table_id` to be revealed before opening another (`GAME-02` anti-abandonment!)
    eosio::check(
        !table_has_unrevealed_shoe(get_self(), table_id),
        "prior shoe on table must complete revealshoe before committing a new shoe"
    );

    if (t_it->entropy_policy.entropy_mode != sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP) {
        eosio::check(
            !sp8de_game_sdk::is_zero_bytes_sdk(shares_commit.data(), 32U),
            "device-circle Blackjack table requires pre-committed non-zero shares_commit at commitshoe"
        );
    }

    const uint64_t shoe_id      = cfg.next_shoe_id++;
    const auto     committed_at = now_sec_bj();
    const uint64_t min_pool_id  = sp8de_game_sdk::next_head_pool_id(
        cfg.qrandom_contract, t_it->entropy_policy.last_public_pool_id
    );

    bj_shoes_table shoes(get_self(), get_self().value);
    shoes.emplace(dealer, [&](auto& row) {
        row.shoe_id          = shoe_id;
        row.table_id         = table_id;
        row.dealer           = dealer;
        row.shoe_seed_commit = shoe_seed_commit;
        row.committed_at     = committed_at;
        row.min_pool_id      = min_pool_id;
        row.shares_commit    = shares_commit;
        row.cut_card_index   = cut_card_index;
        row.cursor           = 0U;
        row.active_hand_id   = 0ULL;
        row.status           = SHOE_STATUS_COMMITTED;
    });
    cfg_tbl.set(cfg, get_self());
}

void sp8de_blackjack_contract::activateshoe(
    eosio::name                         dealer,
    uint64_t                            shoe_id,
    eosio::checksum256                  h_shoe,
    sp8de_game_sdk::entropy_draw_bundle entropy_draw
) {
    eosio::require_auth(eosio::permission_level{dealer, "active"_n});
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_blackjack is paused");
    eosio::check(!sp8de_game_sdk::is_zero_bytes_sdk(h_shoe.data(), 32U), "h_shoe Merkle root cannot be zero");

    bj_shoes_table shoes(get_self(), get_self().value);
    auto s_it = shoes.find(shoe_id);
    eosio::check(s_it != shoes.end() && s_it->status == SHOE_STATUS_COMMITTED, "shoe not in COMMITTED state");
    eosio::check(s_it->dealer == dealer, "only shoe dealer can activate committed shoe");
    eosio::check(now_sec_bj() > s_it->committed_at, "activateshoe requires strictly post-commit block timestamp");

    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(s_it->table_id);
    eosio::check(t_it != tbls.end() && t_it->active, "blackjack table not active");

    auto updated_policy = t_it->entropy_policy;
    if (updated_policy.entropy_mode == sp8de_game_sdk::ENTROPY_MODE_PUBLIC_REP ||
        updated_policy.entropy_mode == sp8de_game_sdk::ENTROPY_MODE_HYBRID_PUB_FRIENDS) {
        symcfg2_singleton sc_tbl(get_self(), get_self().value);
        const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
        const int64_t rake_before = cfg.accrued_rake_spx;
        sp8de_game_sdk::consume_or_refill_utility_credits(
            cfg.qrandom_contract, cfg.spx_token_contract, get_self(), dealer, 1ULL,
            shoe_id, sc.auto_refill_enabled, sc.min_credit_watermark, sc.refill_spax_units,
            sc.migrated_to_spax, cfg.accrued_rake_spx
        );
        if (cfg.accrued_rake_spx != rake_before) {
            cfg_tbl.set(cfg, get_self());
        }
    }
    const eosio::checksum256 n_pool = sp8de_game_sdk::resolve_table_entropy_draw(
        cfg.qrandom_contract,
        get_self(),
        s_it->table_id,
        shoe_id,
        updated_policy,
        entropy_draw,
        s_it->min_pool_id,
        s_it->committed_at,
        cfg.chain_id,
        s_it->shares_commit
    );

    shoes.modify(s_it, eosio::same_payer, [&](auto& row) {
        row.h_shoe = h_shoe;
        row.n_pool = n_pool;
        row.status = SHOE_STATUS_OPEN;
    });
    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.entropy_policy = updated_policy;
    });
}

void sp8de_blackjack_contract::openshoe(
    eosio::name                         dealer,
    uint64_t                            table_id,
    eosio::checksum256                  h_shoe,
    eosio::checksum256                  shoe_seed_commit,
    uint16_t                            cut_card_index,
    sp8de_game_sdk::entropy_draw_bundle entropy_draw
) {
    eosio::require_auth(eosio::permission_level{dealer, "active"_n});
    (void)table_id;
    (void)h_shoe;
    (void)shoe_seed_commit;
    (void)cut_card_index;
    (void)entropy_draw;
    eosio::check(false, "1-tx openshoe disabled: use 2-step commitshoe + activateshoe for post-commit quantum shoe entropy");
}

void sp8de_blackjack_contract::deal_bj_internal(
    eosio::name             player,
    uint64_t                shoe_id,
    int64_t                 wager_spx,
    bool                    use_signed_session,
    const eosio::signature& session_sig_r1
) {
    eosio::require_auth(player);
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_blackjack is paused");
    eosio::check((wager_spx & 1LL) == 0LL, "Blackjack base wager must be divisible by 2 units for exact 3:2 settlement");

    bj_shoes_table shoes(get_self(), get_self().value);
    auto s_it = shoes.find(shoe_id);
    eosio::check(s_it != shoes.end() && s_it->status == SHOE_STATUS_OPEN, "shoe not open");
    eosio::check(s_it->active_hand_id == 0ULL, "another hand is already in progress on this shoe");
    eosio::check(s_it->cursor < s_it->cut_card_index, "cut-card reached; revealshoe required before opening new shoe");

    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(s_it->table_id);
    eosio::check(t_it != tbls.end() && t_it->active, "blackjack table not active");
    eosio::check(wager_spx >= t_it->min_bet_spx && wager_spx <= t_it->max_bet_spx, "wager outside table limits");

    if (use_signed_session) {
        eosio::check(
            !sp8de_game_sdk::is_zero_bytes_sdk(cfg.chain_id.data(), 32U),
            "chain_id must be configured via setchainid before dealbjs"
        );
        sessions_table sess(get_self(), get_self().value);
        const auto payload_hash = sp8de_game_sdk::compute_bj_deal_payload_hash_v1(shoe_id, wager_spx);
        sp8de_game_sdk::authorize_signed_gameplay_action(
            sess, cfg.chain_id, get_self(), player, s_it->table_id,
            sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx, now_sec_bj(),
            payload_hash, session_sig_r1
        );
    } else {
        require_bj_gameplay_auth(player, s_it->table_id, sp8de_game_sdk::SESS_PERM_SPIN_OR_BET, wager_spx);
    }

    const int64_t max_gross = static_cast<int64_t>((static_cast<__uint128_t>(wager_spx) * 5U) / 2U);
    const int64_t rake_spx  = sp8de_game_sdk::compute_protocol_rake_spx(wager_spx, t_it->rake_bps);
    const int64_t liability = sp8de_game_sdk::compute_worst_case_net_liability(wager_spx, max_gross, rake_spx);
    const int64_t avail     = sp8de_game_sdk::compute_vault_available_spx(
        t_it->vault_balance_spx, t_it->locked_liability_spx
    );
    sp8de_game_sdk::check_quarter_kelly_solvency(liability, avail, t_it->max_exposure_bps);

    debit_balance_bj(get_self(), player, wager_spx);

    const uint64_t hand_id = cfg.next_hand_id++;
    cfg_tbl.set(cfg, get_self());
    const auto now = now_sec_bj();

    bj_hands_table hands(get_self(), get_self().value);
    hands.emplace(get_self(), [&](auto& row) {
        row.hand_id              = hand_id;
        row.table_id             = s_it->table_id;
        row.shoe_id              = shoe_id;
        row.player               = player;
        row.base_wager_spx       = wager_spx;
        row.total_wager_spx      = wager_spx;
        row.locked_liability_spx = liability;
        row.is_split             = false;
        row.active_box           = 0U;
        row.box0_stake_spx       = wager_spx;
        row.box1_stake_spx       = 0LL;
        row.rake_spx             = rake_spx;
        row.phase                = HAND_AWAITING_DEAL;
        row.insurance_wager_spx  = 0LL;
        row.action_deadline      = eosio::time_point_sec(now.sec_since_epoch() + DEFAULT_BJ_DEALER_TTL_SEC);
    });

    shoes.modify(s_it, eosio::same_payer, [&](auto& row) {
        row.active_hand_id = hand_id;
    });
    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.locked_liability_spx = sp8de_game_sdk::checked_add_i64(row.locked_liability_spx, liability);
    });
}

void sp8de_blackjack_contract::dealbj(
    eosio::name player,
    uint64_t    shoe_id,
    int64_t     wager_spx
) {
    eosio::require_auth(player);
    deal_bj_internal(player, shoe_id, wager_spx, false, eosio::signature{});
}

void sp8de_blackjack_contract::dealbjs(
    eosio::name      player,
    uint64_t         shoe_id,
    int64_t          wager_spx,
    eosio::signature session_sig_r1
) {
    eosio::require_auth(player);
    deal_bj_internal(player, shoe_id, wager_spx, true, session_sig_r1);
}

void sp8de_blackjack_contract::hitbj(eosio::name player, uint64_t hand_id) {
    bj_hands_table hands(get_self(), get_self().value);
    auto h_it = hands.find(hand_id);
    eosio::check(h_it != hands.end() && h_it->phase == HAND_PLAYER_TURN, "hand not in PLAYER_TURN");
    eosio::check(h_it->player == player, "unauthorized player");

    require_bj_gameplay_auth(player, h_it->table_id, sp8de_game_sdk::SESS_PERM_CARD_PLAY, 0LL);
    const auto now = now_sec_bj();

    hands.modify(h_it, eosio::same_payer, [&](auto& row) {
        row.phase           = HAND_AWAITING_HIT_CARD;
        row.action_deadline = eosio::time_point_sec(now.sec_since_epoch() + DEFAULT_BJ_DEALER_TTL_SEC);
    });
}

void sp8de_blackjack_contract::standbj(eosio::name player, uint64_t hand_id) {
    bj_hands_table hands(get_self(), get_self().value);
    auto h_it = hands.find(hand_id);
    eosio::check(h_it != hands.end() && h_it->phase == HAND_PLAYER_TURN, "hand not in PLAYER_TURN");
    eosio::check(h_it->player == player, "unauthorized player");

    require_bj_gameplay_auth(player, h_it->table_id, sp8de_game_sdk::SESS_PERM_CARD_PLAY, 0LL);
    const auto now = now_sec_bj();

    hands.modify(h_it, eosio::same_payer, [&](auto& row) {
        if (row.is_split && row.active_box == 0U) {
            row.active_box = 1U;
            const auto b1_sc = evaluate_bj_cards(row.box1_cards, true);
            if (b1_sc.total == 21U) {
                row.phase           = HAND_DEALER_DRAW;
                row.action_deadline = eosio::time_point_sec(now.sec_since_epoch() + DEFAULT_BJ_DEALER_TTL_SEC);
            } else {
                row.action_deadline = eosio::time_point_sec(now.sec_since_epoch() + DEFAULT_BJ_TURN_TTL_SEC);
            }
        } else {
            row.phase           = HAND_DEALER_DRAW;
            row.action_deadline = eosio::time_point_sec(now.sec_since_epoch() + DEFAULT_BJ_DEALER_TTL_SEC);
        }
    });
}

void sp8de_blackjack_contract::doublebj(eosio::name player, uint64_t hand_id) {
    bj_hands_table hands(get_self(), get_self().value);
    auto h_it = hands.find(hand_id);
    eosio::check(h_it != hands.end() && h_it->phase == HAND_PLAYER_TURN, "hand not in PLAYER_TURN");
    eosio::check(h_it->player == player, "unauthorized player");

    const auto& cur_box = (h_it->active_box == 0U) ? h_it->box0_cards : h_it->box1_cards;
    eosio::check(cur_box.size() == 2U, "doublebj allowed strictly on initial 2 cards of active box");

    const int64_t add_wager = h_it->base_wager_spx;
    // Pass incremental `add_wager` so `@spade.play` cumulative tracking records exact delta!
    require_bj_gameplay_auth(player, h_it->table_id, sp8de_game_sdk::SESS_PERM_CARD_PLAY, add_wager);

    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(h_it->table_id);
    eosio::check(t_it != tbls.end(), "blackjack table missing");

    const int64_t new_total_wager = sp8de_game_sdk::checked_add_i64(h_it->total_wager_spx, add_wager);
    const int64_t new_rake        = sp8de_game_sdk::compute_protocol_rake_spx(new_total_wager, t_it->rake_bps);
    const int64_t main_stakes     = sp8de_game_sdk::checked_add_i64(
        sp8de_game_sdk::checked_add_i64(h_it->box0_stake_spx, h_it->box1_stake_spx), add_wager
    );
    const int64_t main_gross      = sp8de_game_sdk::checked_add_i64(main_stakes, main_stakes);
    const int64_t ins_gross       = static_cast<int64_t>(static_cast<__uint128_t>(h_it->insurance_wager_spx) * 3U);
    const int64_t new_max_gross   = (main_gross > ins_gross) ? main_gross : ins_gross;
    const int64_t desired_liab    = sp8de_game_sdk::compute_worst_case_net_liability(new_total_wager, new_max_gross, new_rake);
    const int64_t target_liab     = (desired_liab > h_it->locked_liability_spx) ? desired_liab : h_it->locked_liability_spx;
    const int64_t delta_liab      = target_liab - h_it->locked_liability_spx;

    if (delta_liab > 0LL) {
        const int64_t avail_before_hand = sp8de_game_sdk::compute_vault_available_spx(
            t_it->vault_balance_spx, t_it->locked_liability_spx - h_it->locked_liability_spx
        );
        sp8de_game_sdk::check_quarter_kelly_solvency(target_liab, avail_before_hand, t_it->max_exposure_bps);
        tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.locked_liability_spx = sp8de_game_sdk::checked_add_i64(row.locked_liability_spx, delta_liab);
        });
    }

    debit_balance_bj(get_self(), player, add_wager);
    const auto now = now_sec_bj();

    hands.modify(h_it, eosio::same_payer, [&](auto& row) {
        row.total_wager_spx      = new_total_wager;
        row.rake_spx             = new_rake;
        row.locked_liability_spx = target_liab;
        if (row.active_box == 0U) {
            row.box0_stake_spx = sp8de_game_sdk::checked_add_i64(row.box0_stake_spx, add_wager);
        } else {
            row.box1_stake_spx = sp8de_game_sdk::checked_add_i64(row.box1_stake_spx, add_wager);
        }
        row.phase           = HAND_AWAITING_DOUBLE_CARD;
        row.action_deadline = eosio::time_point_sec(now.sec_since_epoch() + DEFAULT_BJ_DEALER_TTL_SEC);
    });
}

void sp8de_blackjack_contract::splitbj(eosio::name player, uint64_t hand_id) {
    bj_hands_table hands(get_self(), get_self().value);
    auto h_it = hands.find(hand_id);
    eosio::check(h_it != hands.end() && h_it->phase == HAND_PLAYER_TURN, "hand not in PLAYER_TURN");
    eosio::check(h_it->player == player, "unauthorized player");
    eosio::check(!h_it->is_split && h_it->box0_cards.size() == 2U, "splitbj allowed once on initial 2-card pair");
    eosio::check(
        bj_card_pip_value(h_it->box0_cards[0]) == bj_card_pip_value(h_it->box0_cards[1]),
        "splitbj requires two equal-value cards"
    );

    const int64_t add_wager = h_it->base_wager_spx;
    require_bj_gameplay_auth(player, h_it->table_id, sp8de_game_sdk::SESS_PERM_CARD_PLAY, add_wager);

    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(h_it->table_id);
    eosio::check(t_it != tbls.end(), "blackjack table missing");

    const int64_t new_total_wager = sp8de_game_sdk::checked_add_i64(h_it->total_wager_spx, add_wager);
    const int64_t new_rake        = sp8de_game_sdk::compute_protocol_rake_spx(new_total_wager, t_it->rake_bps);
    const int64_t main_stakes     = sp8de_game_sdk::checked_add_i64(h_it->base_wager_spx, add_wager);
    const int64_t main_gross      = sp8de_game_sdk::checked_add_i64(main_stakes, main_stakes);
    const int64_t ins_gross       = static_cast<int64_t>(static_cast<__uint128_t>(h_it->insurance_wager_spx) * 3U);
    const int64_t new_max_gross   = (main_gross > ins_gross) ? main_gross : ins_gross;
    const int64_t desired_liab    = sp8de_game_sdk::compute_worst_case_net_liability(new_total_wager, new_max_gross, new_rake);
    const int64_t target_liab     = (desired_liab > h_it->locked_liability_spx) ? desired_liab : h_it->locked_liability_spx;
    const int64_t delta_liab      = target_liab - h_it->locked_liability_spx;

    if (delta_liab > 0LL) {
        const int64_t avail_before_hand = sp8de_game_sdk::compute_vault_available_spx(
            t_it->vault_balance_spx, t_it->locked_liability_spx - h_it->locked_liability_spx
        );
        sp8de_game_sdk::check_quarter_kelly_solvency(target_liab, avail_before_hand, t_it->max_exposure_bps);
        tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.locked_liability_spx = sp8de_game_sdk::checked_add_i64(row.locked_liability_spx, delta_liab);
        });
    }

    debit_balance_bj(get_self(), player, add_wager);
    const auto now = now_sec_bj();

    hands.modify(h_it, eosio::same_payer, [&](auto& row) {
        const uint8_t c0 = row.box0_cards[0];
        const uint8_t c1 = row.box0_cards[1];
        row.is_split             = true;
        row.active_box           = 0U;
        row.box0_cards           = {c0};
        row.box1_cards           = {c1};
        row.box0_stake_spx       = row.base_wager_spx;
        row.box1_stake_spx       = add_wager;
        row.total_wager_spx      = new_total_wager;
        row.rake_spx             = new_rake;
        row.locked_liability_spx = target_liab;
        row.phase                = HAND_AWAITING_SPLIT_CARDS;
        row.action_deadline      = eosio::time_point_sec(now.sec_since_epoch() + DEFAULT_BJ_DEALER_TTL_SEC);
    });
}

void sp8de_blackjack_contract::insurebj(eosio::name player, uint64_t hand_id) {
    bj_hands_table hands(get_self(), get_self().value);
    auto h_it = hands.find(hand_id);
    eosio::check(h_it != hands.end(), "hand not found");
    eosio::check(h_it->player == player, "unauthorized player");

    const bool can_insure_phase =
        (h_it->phase == HAND_PLAYER_TURN) ||
        (h_it->phase == HAND_DEALER_DRAW &&
         h_it->dealer_cards.size() == 1U &&
         evaluate_bj_cards(h_it->box0_cards, false).is_natural_21);
    eosio::check(can_insure_phase, "insurebj only allowed immediately after initial deal");
    eosio::check(
        !h_it->is_split && h_it->box0_cards.size() == 2U && h_it->box0_stake_spx == h_it->base_wager_spx,
        "insurebj must precede hit, double, or split"
    );
    eosio::check(h_it->insurance_wager_spx == 0LL, "insurance already placed on hand");
    eosio::check(
        h_it->dealer_cards.size() == 1U && bj_card_rank(h_it->dealer_cards[0]) == 12U,
        "insurebj allowed strictly when dealer upcard is Ace"
    );

    const int64_t ins_wager = h_it->base_wager_spx / 2LL;
    eosio::check(ins_wager > 0LL && ins_wager * 2LL == h_it->base_wager_spx, "invalid half-wager insurance amount");

    require_bj_gameplay_auth(player, h_it->table_id, sp8de_game_sdk::SESS_PERM_CARD_PLAY, ins_wager);

    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(h_it->table_id);
    eosio::check(t_it != tbls.end(), "blackjack table missing");

    const int64_t new_total_wager = sp8de_game_sdk::checked_add_i64(h_it->total_wager_spx, ins_wager);
    const int64_t new_rake        = sp8de_game_sdk::compute_protocol_rake_spx(new_total_wager, t_it->rake_bps);
    const int64_t max_gross       = static_cast<int64_t>((static_cast<__uint128_t>(h_it->base_wager_spx) * 5U) / 2U);
    const int64_t desired_liab    = sp8de_game_sdk::compute_worst_case_net_liability(new_total_wager, max_gross, new_rake);
    const int64_t target_liab     = (desired_liab > h_it->locked_liability_spx) ? desired_liab : h_it->locked_liability_spx;
    const int64_t delta_liab      = target_liab - h_it->locked_liability_spx;

    if (delta_liab > 0LL) {
        const int64_t avail_before_hand = sp8de_game_sdk::compute_vault_available_spx(
            t_it->vault_balance_spx, t_it->locked_liability_spx - h_it->locked_liability_spx
        );
        sp8de_game_sdk::check_quarter_kelly_solvency(target_liab, avail_before_hand, t_it->max_exposure_bps);
        tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.locked_liability_spx = sp8de_game_sdk::checked_add_i64(row.locked_liability_spx, delta_liab);
        });
    }

    debit_balance_bj(get_self(), player, ins_wager);
    const auto now = now_sec_bj();
    const uint32_t next_ttl = (h_it->phase == HAND_PLAYER_TURN)
        ? DEFAULT_BJ_TURN_TTL_SEC
        : DEFAULT_BJ_DEALER_TTL_SEC;

    hands.modify(h_it, eosio::same_payer, [&](auto& row) {
        row.insurance_wager_spx  = ins_wager;
        row.total_wager_spx      = new_total_wager;
        row.rake_spx             = new_rake;
        row.locked_liability_spx = target_liab;
        row.action_deadline      = eosio::time_point_sec(now.sec_since_epoch() + next_ttl);
    });
}

void sp8de_blackjack_contract::expirehand(eosio::name caller, uint64_t hand_id) {
    eosio::check(eosio::is_account(caller), "caller account does not exist");
    eosio::require_auth(caller);

    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
    auto cfg = cfg_tbl.get();

    bj_hands_table hands(get_self(), get_self().value);
    auto h_it = hands.find(hand_id);
    eosio::check(h_it != hands.end() && !is_terminal_bj_phase(h_it->phase), "hand not found or already terminal");

    const auto now = now_sec_bj();
    eosio::check(now >= h_it->action_deadline, "hand action_deadline has not yet expired");

    if (h_it->phase == HAND_PLAYER_TURN) {
        bj_hand_row updated = *h_it;
        if (updated.is_split) {
            updated.active_box = 1U;
        }
        const bool b0_bust = evaluate_bj_cards(updated.box0_cards, updated.is_split).is_bust;
        const bool b1_bust = !updated.is_split || evaluate_bj_cards(updated.box1_cards, true).is_bust;
        const bool dealer_ready =
            (updated.dealer_cards.size() >= 2U && evaluate_bj_cards(updated.dealer_cards, false).total >= 17U);

        if ((b0_bust && b1_bust && updated.insurance_wager_spx == 0LL) || dealer_ready) {
            finalize_bj_hand_internal(cfg, cfg_tbl, updated);
            hands.erase(h_it);
        } else {
            updated.phase           = HAND_DEALER_DRAW;
            updated.action_deadline = eosio::time_point_sec(now.sec_since_epoch() + DEFAULT_BJ_DEALER_TTL_SEC);
            hands.modify(h_it, eosio::same_payer, [&](auto& row) {
                row = updated;
            });
        }
        return;
    }

    // Dealer `supplycards` timeout (`GAME-02`): pay worst-case winning payout (`2x..2.5x`) from dealer's
    // locked vault liability so dealer can NEVER censor or stall a losing hand for a free 1x refund!
    eosio::check(
        h_it->total_wager_spx == h_it->box0_stake_spx + h_it->box1_stake_spx + h_it->insurance_wager_spx,
        "blackjack hand wager sum invariant violated"
    );

    const int64_t penalty_gross_payout = compute_dealer_timeout_max_gross(*h_it);

    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(h_it->table_id);
    eosio::check(t_it != tbls.end(), "blackjack table missing");
    const int64_t remaining_locked = sp8de_game_sdk::checked_sub_i64(
        t_it->locked_liability_spx, h_it->locked_liability_spx, "blackjack locked liability underflow"
    );
    int64_t next_vault = t_it->vault_balance_spx;
    const auto settled = sp8de_game_sdk::settle_round_conservation(
        h_it->total_wager_spx, penalty_gross_payout, h_it->rake_spx, next_vault, remaining_locked
    );

    if (penalty_gross_payout > 0LL) {
        credit_balance_bj(get_self(), h_it->player, penalty_gross_payout, get_self());
    }

    cfg.accrued_rake_spx = sp8de_game_sdk::checked_add_i64(cfg.accrued_rake_spx, h_it->rake_spx);
    cfg_tbl.set(cfg, get_self());

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.vault_balance_spx    = next_vault;
        row.locked_liability_spx = remaining_locked;
        row.hands_completed     += 1ULL;
        row.cumulative_wager_spx = sp8de_game_sdk::checked_add_i64(row.cumulative_wager_spx, h_it->total_wager_spx);
        row.cumulative_paid_spx  = sp8de_game_sdk::checked_add_i64(row.cumulative_paid_spx, penalty_gross_payout);
        row.cumulative_rake_spx  = sp8de_game_sdk::checked_add_i64(row.cumulative_rake_spx, h_it->rake_spx);
    });

    bj_shoes_table shoes(get_self(), get_self().value);
    auto s_it = shoes.find(h_it->shoe_id);
    if (s_it != shoes.end() && s_it->active_hand_id == hand_id) {
        shoes.modify(s_it, eosio::same_payer, [&](auto& row) {
            row.active_hand_id = 0ULL;
        });
    }

    bj_hand_settle_event ev{};
    ev.hand_id          = h_it->hand_id;
    ev.table_id         = h_it->table_id;
    ev.shoe_id          = h_it->shoe_id;
    ev.player           = h_it->player;
    ev.is_split         = h_it->is_split;
    ev.box0_cards       = h_it->box0_cards;
    ev.box1_cards       = h_it->box1_cards;
    ev.dealer_cards     = h_it->dealer_cards;
    ev.total_wager_spx  = h_it->total_wager_spx;
    ev.gross_payout_spx = penalty_gross_payout;
    ev.rake_spx         = h_it->rake_spx;
    ev.vault_delta_spx  = settled.vault_delta_spx;

    // Erase expired hand row (`0` `get_self()` RAM leak, `GAME-07`!)
    hands.erase(h_it);

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evbjhand"_n,
        ev
    ).send();
}

void sp8de_blackjack_contract::finalize_bj_hand_internal(
    blackjack_config&           cfg,
    blackjack_config_singleton& cfg_tbl,
    bj_hand_row&                hrow
) {
    const auto d_sc = hrow.dealer_cards.empty()
        ? bj_hand_score{0U, false, false, false}
        : evaluate_bj_cards(hrow.dealer_cards, false);

    int64_t gross_payout = settle_single_box_gross(hrow.box0_cards, hrow.box0_stake_spx, hrow.is_split, d_sc);
    if (hrow.is_split) {
        gross_payout = sp8de_game_sdk::checked_add_i64(
            gross_payout, settle_single_box_gross(hrow.box1_cards, hrow.box1_stake_spx, true, d_sc)
        );
    }
    if (hrow.insurance_wager_spx > 0LL && d_sc.is_natural_21) {
        gross_payout = sp8de_game_sdk::checked_add_i64(
            gross_payout, static_cast<int64_t>(static_cast<__uint128_t>(hrow.insurance_wager_spx) * 3U)
        );
    }

    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(hrow.table_id);
    eosio::check(t_it != tbls.end(), "blackjack table missing");

    const int64_t remaining_locked = sp8de_game_sdk::checked_sub_i64(
        t_it->locked_liability_spx, hrow.locked_liability_spx, "blackjack locked liability underflow"
    );
    int64_t next_vault = t_it->vault_balance_spx;

    const auto settled = sp8de_game_sdk::settle_round_conservation(
        hrow.total_wager_spx, gross_payout, hrow.rake_spx, next_vault, remaining_locked
    );

    if (gross_payout > 0LL) {
        credit_balance_bj(get_self(), hrow.player, gross_payout, get_self());
    }

    cfg.accrued_rake_spx = sp8de_game_sdk::checked_add_i64(cfg.accrued_rake_spx, hrow.rake_spx);
    cfg_tbl.set(cfg, get_self());

    hrow.gross_payout_spx     = gross_payout;
    hrow.vault_delta_spx      = settled.vault_delta_spx;
    hrow.locked_liability_spx = 0LL;
    hrow.action_deadline      = eosio::time_point_sec(0U);
    hrow.phase                = HAND_SETTLED;

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.vault_balance_spx     = next_vault;
        row.locked_liability_spx  = remaining_locked;
        row.hands_completed      += 1ULL;
        row.cumulative_wager_spx  = sp8de_game_sdk::checked_add_i64(row.cumulative_wager_spx, hrow.total_wager_spx);
        row.cumulative_paid_spx   = sp8de_game_sdk::checked_add_i64(row.cumulative_paid_spx, gross_payout);
        row.cumulative_rake_spx   = sp8de_game_sdk::checked_add_i64(row.cumulative_rake_spx, hrow.rake_spx);
    });

    bj_shoes_table shoes(get_self(), get_self().value);
    auto s_it = shoes.find(hrow.shoe_id);
    if (s_it != shoes.end()) {
        shoes.modify(s_it, eosio::same_payer, [&](auto& row) {
            row.active_hand_id = 0ULL;
        });
    }

    bj_hand_settle_event ev{};
    ev.hand_id          = hrow.hand_id;
    ev.table_id         = hrow.table_id;
    ev.shoe_id          = hrow.shoe_id;
    ev.player           = hrow.player;
    ev.is_split         = hrow.is_split;
    ev.box0_cards       = hrow.box0_cards;
    ev.box1_cards       = hrow.box1_cards;
    ev.dealer_cards     = hrow.dealer_cards;
    ev.total_wager_spx  = hrow.total_wager_spx;
    ev.gross_payout_spx = gross_payout;
    ev.rake_spx         = hrow.rake_spx;
    ev.vault_delta_spx  = settled.vault_delta_spx;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evbjhand"_n,
        ev
    ).send();
}

void sp8de_blackjack_contract::supplycards(
    eosio::name                     dealer,
    uint64_t                        hand_id,
    std::vector<uint8_t>            cards,
    std::vector<eosio::checksum256> card_salts,
    std::vector<eosio::checksum256> merkle_proofs
) {
    eosio::require_auth(eosio::permission_level{dealer, "active"_n});
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "sp8de_blackjack is paused");

    bj_hands_table hands(get_self(), get_self().value);
    auto h_it = hands.find(hand_id);
    eosio::check(h_it != hands.end() && !is_terminal_bj_phase(h_it->phase), "hand not found or already settled");

    bj_shoes_table shoes(get_self(), get_self().value);
    auto s_it = shoes.find(h_it->shoe_id);
    eosio::check(s_it != shoes.end() && s_it->status == SHOE_STATUS_OPEN, "shoe not open");
    eosio::check(s_it->dealer == dealer, "only shoe dealer can supply sequential committed shoe cards");
    eosio::check(!cards.empty(), "cards vector cannot be empty");
    eosio::check(card_salts.size() == cards.size(), "card_salts length must equal cards length");
    eosio::check(
        merkle_proofs.size() == cards.size() * BJ_MERKLE_DEPTH,
        "merkle_proofs must contain exact 9 sibling hashes per supplied card"
    );
    eosio::check(
        static_cast<size_t>(s_it->cursor) + cards.size() <= BJ_SHOE_CARDS,
        "cards exceed 312-card shoe boundary"
    );

    // Synchronous per-card 9-level Merkle inclusion proof check against `s_it->h_shoe` (`GAME-02`)!
    for (size_t i = 0U; i < cards.size(); ++i) {
        eosio::check(is_valid_bj_card(cards[i]), "supplied card id out of range 0..51");
        const uint16_t pos = static_cast<uint16_t>(s_it->cursor + i);
        eosio::check(
            verify_bj_card_merkle_proof_9(
                s_it->h_shoe,
                s_it->shoe_id,
                pos,
                cards[i],
                card_salts[i],
                &merkle_proofs[i * BJ_MERKLE_DEPTH]
            ),
            "dishonest card rejected: per-card 9-level Merkle proof mismatch against committed h_shoe"
        );
    }

    bj_hand_row updated = *h_it;

    if (updated.phase == HAND_AWAITING_DEAL) {
        eosio::check(cards.size() == 3U, "initial deal requires 3 sequential cards [p0, p1, d_upcard]");
        updated.box0_cards   = {cards[0], cards[1]};
        updated.dealer_cards = {cards[2]};

        const auto p_sc = evaluate_bj_cards(updated.box0_cards, false);
        if (p_sc.is_natural_21) {
            const uint8_t up_val = bj_card_pip_value(cards[2]);
            if (up_val >= 10U) {
                updated.phase = HAND_DEALER_DRAW;
            } else {
                finalize_bj_hand_internal(cfg, cfg_tbl, updated);
            }
        } else {
            updated.phase = HAND_PLAYER_TURN;
        }
    } else if (updated.phase == HAND_AWAITING_HIT_CARD) {
        eosio::check(cards.size() == 1U, "hit requires 1 card");
        auto& box = (updated.active_box == 0U) ? updated.box0_cards : updated.box1_cards;
        box.push_back(cards[0]);
        const auto sc = evaluate_bj_cards(box, updated.is_split);
        if (sc.is_bust || sc.total == 21U) {
            if (updated.is_split && updated.active_box == 0U) {
                updated.active_box = 1U;
                const auto b1_sc = evaluate_bj_cards(updated.box1_cards, true);
                updated.phase = (b1_sc.total == 21U) ? HAND_DEALER_DRAW : HAND_PLAYER_TURN;
            } else {
                const bool b0_bust = evaluate_bj_cards(updated.box0_cards, updated.is_split).is_bust;
                const bool b1_bust = !updated.is_split || evaluate_bj_cards(updated.box1_cards, true).is_bust;
                // `GAME-04`: only skip dealer hole-card reveal when `insurance_wager_spx == 0LL`!
                if (b0_bust && b1_bust && updated.insurance_wager_spx == 0LL) {
                    finalize_bj_hand_internal(cfg, cfg_tbl, updated);
                } else {
                    updated.phase = HAND_DEALER_DRAW;
                }
            }
        } else {
            updated.phase = HAND_PLAYER_TURN;
        }
    } else if (updated.phase == HAND_AWAITING_DOUBLE_CARD) {
        eosio::check(cards.size() == 1U, "double down requires 1 card");
        auto& box = (updated.active_box == 0U) ? updated.box0_cards : updated.box1_cards;
        box.push_back(cards[0]);
        if (updated.is_split && updated.active_box == 0U) {
            updated.active_box = 1U;
            const auto b1_sc = evaluate_bj_cards(updated.box1_cards, true);
            updated.phase = (b1_sc.total == 21U) ? HAND_DEALER_DRAW : HAND_PLAYER_TURN;
        } else {
            const bool b0_bust = evaluate_bj_cards(updated.box0_cards, updated.is_split).is_bust;
            const bool b1_bust = !updated.is_split || evaluate_bj_cards(updated.box1_cards, true).is_bust;
            // `GAME-04`: only skip dealer hole-card reveal when `insurance_wager_spx == 0LL`!
            if (b0_bust && b1_bust && updated.insurance_wager_spx == 0LL) {
                finalize_bj_hand_internal(cfg, cfg_tbl, updated);
            } else {
                updated.phase = HAND_DEALER_DRAW;
            }
        }
    } else if (updated.phase == HAND_AWAITING_SPLIT_CARDS) {
        eosio::check(cards.size() == 2U, "split requires 2 cards [box0_second, box1_second]");
        const bool split_aces = (bj_card_pip_value(updated.box0_cards[0]) == 11U);
        updated.box0_cards.push_back(cards[0]);
        updated.box1_cards.push_back(cards[1]);
        if (split_aces) {
            updated.phase = HAND_DEALER_DRAW;
        } else {
            const auto b0_sc = evaluate_bj_cards(updated.box0_cards, true);
            if (b0_sc.total == 21U) {
                updated.active_box = 1U;
                const auto b1_sc = evaluate_bj_cards(updated.box1_cards, true);
                updated.phase = (b1_sc.total == 21U) ? HAND_DEALER_DRAW : HAND_PLAYER_TURN;
            } else {
                updated.active_box = 0U;
                updated.phase      = HAND_PLAYER_TURN;
            }
        }
    } else if (updated.phase == HAND_DEALER_DRAW) {
        const auto p0_sc   = evaluate_bj_cards(updated.box0_cards, updated.is_split);
        const bool b0_bust = p0_sc.is_bust;
        const bool b1_bust = !updated.is_split || evaluate_bj_cards(updated.box1_cards, true).is_bust;
        if (p0_sc.is_natural_21 || (b0_bust && b1_bust && updated.insurance_wager_spx > 0LL)) {
            // Natural-21 peek OR busted hand carrying an active `2:1` insurance bet (`GAME-04`): reveal 1 hole card!
            eosio::check(cards.size() == 1U, "natural 21 or bust-with-insurance peek requires exact 1 dealer hole card");
            updated.dealer_cards.push_back(cards[0]);
        } else {
            for (size_t i = 0U; i < cards.size(); ++i) {
                if (updated.dealer_cards.size() >= 2U) {
                    const auto cur_d = evaluate_bj_cards(updated.dealer_cards, false);
                    eosio::check(cur_d.total < 17U, "S17 violation: dealer cannot draw additional cards at >= 17");
                }
                updated.dealer_cards.push_back(cards[i]);
            }
            eosio::check(updated.dealer_cards.size() >= 2U, "dealer must have at least 2 cards");
            const auto final_d = evaluate_bj_cards(updated.dealer_cards, false);
            eosio::check(final_d.total >= 17U, "S17 violation: dealer must draw until total >= 17");
        }
        finalize_bj_hand_internal(cfg, cfg_tbl, updated);
    } else {
        eosio::check(false, "hand is awaiting player decision, not dealer cards");
    }

    auto s_it_after = shoes.find(updated.shoe_id);
    eosio::check(s_it_after != shoes.end(), "shoe missing");
    shoes.modify(s_it_after, eosio::same_payer, [&](auto& row) {
        for (uint8_t c : cards) {
            row.dealt_cards.push_back(c);
            row.cursor += 1U;
        }
    });

    if (is_terminal_bj_phase(updated.phase)) {
        // Erase settled hand row (`0` `get_self()` RAM leak, `GAME-07`!)
        hands.erase(h_it);
    } else {
        const auto now = now_sec_bj();
        const uint32_t next_ttl = (updated.phase == HAND_PLAYER_TURN)
            ? DEFAULT_BJ_TURN_TTL_SEC
            : DEFAULT_BJ_DEALER_TTL_SEC;
        updated.action_deadline = eosio::time_point_sec(now.sec_since_epoch() + next_ttl);
        hands.modify(h_it, eosio::same_payer, [&](auto& row) {
            row = updated;
        });
    }
}

void sp8de_blackjack_contract::revealshoe(
    eosio::name          caller,
    uint64_t             shoe_id,
    std::vector<uint8_t> shoe_312b,
    eosio::checksum256   salt_32b,
    eosio::checksum256   dealer_secret_32b
) {
    eosio::require_auth(caller);
    bj_shoes_table shoes(get_self(), get_self().value);
    auto s_it = shoes.find(shoe_id);
    eosio::check(s_it != shoes.end() && s_it->status == SHOE_STATUS_OPEN, "shoe not open for reveal");
    eosio::check(s_it->active_hand_id == 0ULL, "cannot reveal shoe while a hand is still in progress");
    if (caller != s_it->dealer) {
        eosio::check(s_it->cursor >= s_it->cut_card_index, "third-party reveal requires cursor >= cut_card_index");
    }

    // 1. On-chain 9-level binary Merkle root verification (`h_shoe`)
    const auto computed_h_shoe = compute_bj_shoe_merkle_root_9(shoe_id, shoe_312b, salt_32b);
    eosio::check(computed_h_shoe == s_it->h_shoe, "h_shoe 9-level Merkle root mismatch against revealed (shoe_312b, salt_32b)");

    // 2. Exact 6-deck (`312`-card, `6x` each of `0..51`) permutation verification
    eosio::check(is_valid_6deck_permutation_312(shoe_312b), "shoe_312b is not a valid 6-deck (6 x 52) card permutation");

    // 3. Deterministic La Fortuna Fisher-Yates seed derivation verification
    const auto computed_seed_commit = compute_bj_dealer_seed_commit(shoe_id, dealer_secret_32b);
    eosio::check(computed_seed_commit == s_it->shoe_seed_commit, "dealer_secret_32b mismatches shoe_seed_commit");
    const auto derived_seed = compute_bj_shoe_seed(shoe_id, dealer_secret_32b, s_it->n_pool);
    const auto expected_shoe = sp8de_game_sdk::fisher_yates_shoe_312(derived_seed);
    eosio::check(expected_shoe == shoe_312b, "shoe_312b mismatches deterministic La Fortuna Fisher-Yates shuffle");

    // 4. Card-by-card non-equivocation check across every card dealt
    eosio::check(s_it->dealt_cards.size() <= shoe_312b.size(), "dealt_cards exceeds 312");
    for (size_t pos = 0U; pos < s_it->dealt_cards.size(); ++pos) {
        eosio::check(
            shoe_312b[pos] == s_it->dealt_cards[pos],
            "card equivocation detected: dealt card does not match committed shoe_312b position"
        );
    }

    shoes.modify(s_it, eosio::same_payer, [&](auto& row) {
        row.status = SHOE_STATUS_REVEALED;
    });

    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(s_it->table_id);
    if (t_it != tbls.end()) {
        tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.shoes_verified += 1ULL;
        });
    }

    bj_shoe_verify_event ev{};
    ev.shoe_id      = shoe_id;
    ev.table_id     = s_it->table_id;
    ev.dealer       = s_it->dealer;
    ev.cards_dealt  = s_it->cursor;
    ev.h_shoe       = s_it->h_shoe;
    ev.derived_seed = derived_seed;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evshoesettle"_n,
        ev
    ).send();
}

void sp8de_blackjack_contract::withdraw(eosio::name player, eosio::asset quantity) {
    eosio::require_auth(eosio::permission_level{player, "active"_n});
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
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

    debit_balance_bj(get_self(), player, quantity.amount);

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), player, quantity, std::string("sp8de_blackjack withdraw"))
    ).send();
}

void sp8de_blackjack_contract::withdrawlp(eosio::name owner, uint64_t table_id, eosio::asset quantity) {
    eosio::require_auth(eosio::permission_level{owner, "active"_n});
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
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

    bj_tables_table tbls(get_self(), get_self().value);
    auto t_it = tbls.find(table_id);
    eosio::check(t_it != tbls.end(), "blackjack table not found");
    eosio::check(t_it->owner == owner, "only table owner can withdraw LP bankroll");

    // `GAME-02`: block `withdrawlp` whenever `locked_liability_spx > 0` OR any shoe on `table_id` is unrevealed!
    eosio::check(
        t_it->locked_liability_spx == 0LL,
        "cannot withdrawlp while active Blackjack hand liability is locked (blocks mid-hand double/split griefing)"
    );
    eosio::check(
        !table_has_unrevealed_shoe(get_self(), table_id),
        "cannot withdrawlp while table has an unrevealed or committed shoe (revealshoe required first)"
    );

    const int64_t avail = sp8de_game_sdk::compute_vault_available_spx(t_it->vault_balance_spx, t_it->locked_liability_spx);
    eosio::check(quantity.amount <= avail, "withdrawlp exceeds unlocked vault balance");

    tbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.vault_balance_spx -= quantity.amount;
    });

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), owner, quantity, std::string("sp8de_blackjack LP withdraw"))
    ).send();
}

void sp8de_blackjack_contract::claimrake(eosio::name admin) {
    eosio::require_auth(eosio::permission_level{admin, "active"_n});
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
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
        std::make_tuple(get_self(), cfg.treasury_account, eosio::asset(sweep, core_sym), std::string("blackjack protocol rake"))
    ).send();
}

void sp8de_blackjack_contract::evbjhand(bj_hand_settle_event /*payload*/) {
    eosio::require_auth(get_self());
}

void sp8de_blackjack_contract::evshoesettle(bj_shoe_verify_event /*payload*/) {
    eosio::require_auth(get_self());
}

void sp8de_blackjack_contract::migratesym(eosio::name caller) {
    eosio::require_auth(eosio::permission_level{caller, "active"_n});
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "migratesym requires admin authority");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    sc.migrated_to_spax      = true;
    sc.active_core_symbol    = SPAX_SYMBOL;
    sc.active_utility_symbol = QRC_SYMBOL;
    sc_tbl.set(sc, get_self());
}

void sp8de_blackjack_contract::setautorefil(
    eosio::name caller,
    bool        enabled,
    uint64_t    min_watermark,
    int64_t     refill_spax_units
) {
    eosio::require_auth(eosio::permission_level{caller, "active"_n});
    blackjack_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de_blackjack not initialized");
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

} // namespace sp8de_blackjack
