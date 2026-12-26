// SPDX-License-Identifier: Apache-2.0
// SP8DE FROST-secp256k1 Cross-Chain Taproot & Atomic Swap Guardian Implementation (`l1guardian.cpp`).
// Pure-C++17 integer BIP-340 Schnorr + 2-of-2 BIP-327 MuSig2 KeyAgg verifier on secp256k1
// + durable O(1) `authsighash` intent authorization + 35-day unbonding (> 30d BTC/LTC OP_CSV)
// + simulator-proof FROST partial-share slashing (`slashshare`) + epoch-bound `slashvault`.

#include <algorithm>
#include <array>
#include <cstring>

#include <agentguard/agentguard.hpp>
#include <l1guardian/l1guardian.hpp>

namespace sp8de_l1guardian {

namespace {

struct token_transfer_args {
    eosio::name  from;
    eosio::name  to;
    eosio::asset quantity;
    std::string  memo;
};

inline uint32_t now_utc_sec() {
    return eosio::time_point_sec(eosio::current_time_point()).sec_since_epoch();
}

inline void record_authorized_sighash(
    eosio::name               self_acct,
    eosio::name               ram_payer,
    const eosio::checksum256& sighash_32b,
    uint64_t                  session_id,
    uint64_t                  intent_id,
    uint64_t                  agent_id
) {
    const uint32_t now_s = now_utc_sec();
    const uint64_t exp_u64 = static_cast<uint64_t>(now_s) + static_cast<uint64_t>(AUTH_SIGHASH_RETENTION_SEC);
    eosio::check(exp_u64 <= static_cast<uint64_t>(UINT32_MAX), "authsighash expiry timestamp overflow");
    const uint32_t exp_s = static_cast<uint32_t>(exp_u64);

    authorized_sighashes_table auth_tbl(self_acct, self_acct.value);
    auto by_sh = auth_tbl.get_index<"bysighash"_n>();
    auto sec_it = by_sh.find(sighash_32b);
    if (sec_it == by_sh.end()) {
        auth_tbl.emplace(ram_payer, [&](auto& row) {
            row.auth_id       = session_id;
            row.sighash_32b   = sighash_32b;
            row.session_id    = session_id;
            row.intent_id     = intent_id;
            row.agent_id      = agent_id;
            row.authorized_at = eosio::time_point_sec(now_s);
            row.expires_at    = eosio::time_point_sec(exp_s);
        });
    } else {
        auto pri_it = auth_tbl.find(sec_it->auth_id);
        if (pri_it != auth_tbl.end() && exp_s > pri_it->expires_at.sec_since_epoch()) {
            auth_tbl.modify(pri_it, eosio::same_payer, [&](auto& row) {
                row.expires_at = eosio::time_point_sec(exp_s);
            });
        }
    }
}

inline bool is_authorized_cosig_sighash(
    const l1_config&          cfg,
    eosio::name               self_acct,
    const eosio::checksum256& sighash_32b
) {
    // O(1) durable authorization lookup: immune to same-block pauseagent, 24h prunesess,
    // 7d pruneintents, and 64-row cosigsess bysighash shadowing!
    authorized_sighashes_table auth_tbl(self_acct, self_acct.value);
    auto auth_by_sh = auth_tbl.get_index<"bysighash"_n>();
    auto a_it = auth_by_sh.find(sighash_32b);
    if (a_it != auth_by_sh.end() && now_utc_sec() <= a_it->expires_at.sec_since_epoch()) {
        return true;
    }

    cosig_sessions_table sess(self_acct, self_acct.value);
    sp8de_agentguard::intent_log_table ilog(cfg.agentguard_account, cfg.agentguard_account.value);
    sp8de_agentguard::agent_wallets_table wallets(cfg.agentguard_account, cfg.agentguard_account.value);

    auto by_sh = sess.get_index<"bysighash"_n>();
    uint32_t scanned = 0U;
    for (auto it = by_sh.lower_bound(sighash_32b);
         it != by_sh.end() && it->sighash_32b == sighash_32b && scanned < 64U;
         ++it, ++scanned) {
        if (it->status == 2U) {
            continue;
        }
        if (it->status == 1U) {
            return true;
        }
        auto i_it = ilog.find(it->intent_id);
        if (i_it == ilog.end() || i_it->calldata_hash != sighash_32b) {
            continue;
        }
        auto w_it = wallets.find(it->agent_id);
        if (w_it != wallets.end() &&
            w_it->status == static_cast<uint8_t>(sp8de_agentguard::agent_status::ACTIVE)) {
            return true;
        }
    }
    return false;
}

inline void flush_unallocated_guard_qrc(eosio::name self_acct, const l1_guardians_table& guards) {
    uint64_t active_cnt = 0ULL;
    for (const auto& g : guards) {
        if (g.status == GUARDIAN_STATUS_ACTIVE && g.bond_spx >= MIN_GUARDIAN_BOND_SPX) {
            ++active_cnt;
        }
    }
    if (active_cnt == 0ULL) {
        return;
    }
    symcfg2_singleton sc_tbl(self_acct, self_acct.value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    guardqacc_singleton qacc_tbl(self_acct, self_acct.value);
    auto qacc = qacc_tbl.get_or_default(guard_qacc_row{});
    if (qacc.unallocated_qrc_units > 0LL) {
        const uint64_t delta_e6 = static_cast<uint64_t>(
            (static_cast<__uint128_t>(qacc.unallocated_qrc_units) * 1000000ULL) /
            static_cast<__uint128_t>(active_cnt)
        );
        const int64_t dist_est = static_cast<int64_t>(
            (static_cast<__uint128_t>(delta_e6) * static_cast<__uint128_t>(active_cnt)) / 1000000ULL
        );
        if (delta_e6 > 0ULL) {
            qacc.acc_qrc_per_guard_e6 += delta_e6;
            qacc.unallocated_qrc_units -= dist_est;
            qacc_tbl.set(qacc, self_acct);
        }
    } else if (qacc.acc_qrc_per_guard_e6 == 0ULL && qacc.unallocated_qrc_units == 0LL && sc.qrc_reward_pool_units > 0LL) {
        const uint64_t delta_e6 = static_cast<uint64_t>(
            (static_cast<__uint128_t>(sc.qrc_reward_pool_units) * 1000000ULL) /
            static_cast<__uint128_t>(active_cnt)
        );
        const int64_t dist_est = static_cast<int64_t>(
            (static_cast<__uint128_t>(delta_e6) * static_cast<__uint128_t>(active_cnt)) / 1000000ULL
        );
        qacc.acc_qrc_per_guard_e6  = delta_e6;
        qacc.unallocated_qrc_units = sc.qrc_reward_pool_units - dist_est;
        qacc_tbl.set(qacc, self_acct);
    }
}

inline uint64_t count_operator_active_slots(const l1_guardians_table& guards, eosio::name operator_account) {
    uint64_t cnt = 0ULL;
    for (const auto& g : guards) {
        if (g.operator_account == operator_account &&
            g.status == GUARDIAN_STATUS_ACTIVE &&
            g.bond_spx >= MIN_GUARDIAN_BOND_SPX) {
            ++cnt;
        }
    }
    return cnt;
}

inline void checkpoint_operator_qrc_claim(
    eosio::name               self_acct,
    const l1_guardians_table& guards,
    eosio::name               operator_account,
    uint64_t                  prev_active_slots,
    bool                      zero_on_slash
) {
    flush_unallocated_guard_qrc(self_acct, guards);
    guardqacc_singleton qacc_tbl(self_acct, self_acct.value);
    const auto qacc = qacc_tbl.get_or_default(guard_qacc_row{});
    guardqclaims_table qclaims(self_acct, self_acct.value);
    auto qc_it = qclaims.find(operator_account.value);

    if (zero_on_slash) {
        if (qc_it == qclaims.end()) {
            qclaims.emplace(self_acct, [&](auto& row) {
                row.operator_account = operator_account;
                row.div_debt_e6      = qacc.acc_qrc_per_guard_e6;
                row.unclaimed_qrc    = 0LL;
            });
        } else {
            qclaims.modify(qc_it, eosio::same_payer, [&](auto& row) {
                row.div_debt_e6   = qacc.acc_qrc_per_guard_e6;
                row.unclaimed_qrc = 0LL;
            });
        }
        return;
    }

    const uint64_t debt_e6 = (qc_it != qclaims.end()) ? qc_it->div_debt_e6 : 0ULL;
    const int64_t per_slot_delta = (qacc.acc_qrc_per_guard_e6 > debt_e6)
        ? static_cast<int64_t>((qacc.acc_qrc_per_guard_e6 - debt_e6) / 1000000ULL)
        : 0LL;
    const int64_t add_qrc = static_cast<int64_t>(
        static_cast<__uint128_t>(prev_active_slots) * static_cast<__uint128_t>(per_slot_delta)
    );
    if (qc_it == qclaims.end()) {
        qclaims.emplace(self_acct, [&](auto& row) {
            row.operator_account = operator_account;
            row.div_debt_e6      = qacc.acc_qrc_per_guard_e6;
            row.unclaimed_qrc    = add_qrc;
        });
    } else {
        qclaims.modify(qc_it, eosio::same_payer, [&](auto& row) {
            row.unclaimed_qrc += add_qrc;
            row.div_debt_e6    = qacc.acc_qrc_per_guard_e6;
        });
    }
}

inline int64_t seize_guardian_total_stake(
    eosio::name            self_acct,
    l1_guardians_table&    guards,
    unbond_requests_table& unbonds,
    uint64_t               guardian_id
) {
    auto g_it = guards.find(guardian_id);
    eosio::check(g_it != guards.end() && g_it->status != GUARDIAN_STATUS_SLASHED, "guardian missing or already slashed");

    checkpoint_operator_qrc_claim(self_acct, guards, g_it->operator_account, 0ULL, true);

    int64_t unbonding_amt = 0LL;
    auto u_it = unbonds.find(guardian_id);
    if (u_it != unbonds.end()) {
        unbonding_amt = u_it->unbonding_spx;
        unbonds.erase(u_it);
    }

    const int64_t total_seized = g_it->bond_spx + unbonding_amt;
    eosio::check(total_seized > 0LL, "guardian has zero slashable active or unbonding stake");

    guards.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.bond_spx = 0LL;
        row.status   = GUARDIAN_STATUS_SLASHED;
    });
    return total_seized;
}

inline void distribute_slashed_stake(
    eosio::name      self_acct,
    const l1_config& cfg,
    eosio::name      challenger,
    int64_t          seized,
    int64_t          max_bounty_cap = INT64_MAX
) {
    const int64_t jp_amt     = (seized * 5000LL) / 10000LL; // 50% Jackpot
    const int64_t raw_burn   = (seized * 3000LL) / 10000LL; // 30% Base Permanent SPX Burn
    const int64_t raw_bounty = seized - jp_amt - raw_burn;  // 20% Base Challenger Bounty
    const int64_t bounty_amt = (raw_bounty > max_bounty_cap) ? max_bounty_cap : raw_bounty;
    const int64_t burn_amt   = seized - jp_amt - bounty_amt; // 30% + any capped bounty excess -> eosio.null

    symcfg2_singleton sc_tbl(self_acct, self_acct.value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::symbol core_sym = sc.migrated_to_spax ? SPAX_SYMBOL : SPX_SYMBOL;

    if (jp_amt > 0LL) {
        eosio::action(
            eosio::permission_level{self_acct, "active"_n},
            cfg.spx_token_contract,
            "transfer"_n,
            token_transfer_args{self_acct, cfg.jackpot_account, eosio::asset(jp_amt, core_sym), "l1guardian 50% slash jackpot"}
        ).send();
    }
    if (burn_amt > 0LL) {
        eosio::action(
            eosio::permission_level{self_acct, "active"_n},
            cfg.spx_token_contract,
            "transfer"_n,
            token_transfer_args{self_acct, "eosio.null"_n, eosio::asset(burn_amt, core_sym), "l1guardian 30% permanent slash burn"}
        ).send();
    }
    if (bounty_amt > 0LL) {
        eosio::action(
            eosio::permission_level{self_acct, "active"_n},
            cfg.spx_token_contract,
            "transfer"_n,
            token_transfer_args{self_acct, challenger, eosio::asset(bounty_amt, core_sym), "l1guardian 20% watcher bounty"}
        ).send();
    }
}

} // namespace

bool is_valid_secp256k1_xonly(const eosio::checksum256& xonly_32b) noexcept {
    return secp256k1::is_valid_xonly_pubkey(xonly_32b);
}

bool verify_bip340_schnorr_cpp(
    const eosio::checksum256& xonly_pubkey_32b,
    const eosio::checksum256& msg_32b,
    const eosio::checksum256& sig_r_32b,
    const eosio::checksum256& sig_s_32b
) {
    return secp256k1::verify_bip340_schnorr(xonly_pubkey_32b, msg_32b, sig_r_32b, sig_s_32b);
}

eosio::checksum256 compute_frost_nonce_auth_digest(
    const eosio::checksum256&   sighash_32b,
    const std::vector<uint8_t>& nonce_commitment_33b,
    const eosio::checksum256&   agg_r_xonly_32b
) {
    eosio::check(nonce_commitment_33b.size() == 33U, "nonce_commitment_33b must be 33 bytes");
    static constexpr char TAG[] = "SP8DE_FROST_NONCE_V1"; // 20 bytes
    uint8_t buf[20U + 32U + 33U + 32U] = {0U};
    static_assert(sizeof(buf) == 117U, "SP8DE_FROST_NONCE_V1 preimage must be exact 117 bytes");
    std::memcpy(buf + 0U, TAG, 20U);
    const auto sh = sighash_32b.extract_as_byte_array();
    std::memcpy(buf + 20U, sh.data(), 32U);
    std::memcpy(buf + 52U, nonce_commitment_33b.data(), 33U);
    const auto ar = agg_r_xonly_32b.extract_as_byte_array();
    std::memcpy(buf + 85U, ar.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

void l1guardian_contract::init(
    eosio::name        admin_account,
    eosio::name        spx_token_contract,
    eosio::name        agentguard_account,
    eosio::name        treasury_account,
    eosio::name        jackpot_account,
    eosio::checksum256 frost_group_xonly,
    uint8_t            threshold_t
) {
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "l1guardian already initialized");
    eosio::check(has_auth(get_self()) || has_auth(admin_account), "missing init authority");
    eosio::check(eosio::is_account(admin_account), "admin_account does not exist");
    eosio::check(eosio::is_account(spx_token_contract), "spx_token_contract does not exist");
    eosio::check(eosio::is_account(agentguard_account), "agentguard_account does not exist");
    eosio::check(eosio::is_account(treasury_account), "treasury_account does not exist");
    eosio::check(eosio::is_account(jackpot_account), "jackpot_account does not exist");
    eosio::check(threshold_t >= 2U && threshold_t <= 32U, "FROST threshold_t must be in 2..32");
    eosio::check(
        is_valid_secp256k1_xonly(frost_group_xonly),
        "frost_group_xonly must be a valid secp256k1 x-only curve point"
    );
    l1_config cfg{};
    cfg.admin_account      = admin_account;
    cfg.spx_token_contract = spx_token_contract;
    cfg.agentguard_account = agentguard_account;
    cfg.treasury_account   = treasury_account;
    cfg.jackpot_account    = jackpot_account;
    cfg.frost_group_xonly  = frost_group_xonly;
    cfg.threshold_t        = threshold_t;
    cfg.dkg_epoch          = 1ULL;
    cfg.next_guardian_id   = 1ULL;
    cfg.next_session_id    = 1ULL;
    cfg.next_vault_id      = 1ULL;
    cfg.paused             = false;
    cfg_tbl.set(cfg, get_self());
}

void l1guardian_contract::setpause(
    eosio::name admin,
    bool        paused
) {
    require_auth(admin);
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can toggle pause");
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void l1guardian_contract::queuecfg(
    eosio::name        admin,
    eosio::name        new_admin_account,
    eosio::name        spx_token_contract,
    eosio::name        agentguard_account,
    eosio::name        treasury_account,
    eosio::name        jackpot_account,
    eosio::checksum256 frost_group_xonly,
    uint8_t            threshold_t,
    uint32_t           timelock_sec
) {
    require_auth(admin);
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    const auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can queue governance update");
    eosio::check(timelock_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock_sec must be >= 172800 (48h)");
    eosio::check(eosio::is_account(new_admin_account), "new_admin_account does not exist");
    eosio::check(eosio::is_account(spx_token_contract), "spx_token_contract does not exist");
    eosio::check(eosio::is_account(agentguard_account), "agentguard_account does not exist");
    eosio::check(eosio::is_account(treasury_account), "treasury_account does not exist");
    eosio::check(eosio::is_account(jackpot_account), "jackpot_account does not exist");
    eosio::check(threshold_t >= 2U && threshold_t <= 32U, "FROST threshold_t must be in 2..32");
    eosio::check(
        is_valid_secp256k1_xonly(frost_group_xonly),
        "frost_group_xonly must be a valid secp256k1 x-only curve point"
    );

    const uint64_t unlock_u64 = static_cast<uint64_t>(now_utc_sec()) + static_cast<uint64_t>(timelock_sec);
    eosio::check(unlock_u64 <= static_cast<uint64_t>(UINT32_MAX), "unlock_at timestamp overflow");

    l1_pending_cfg_singleton pcfg_tbl(get_self(), get_self().value);
    l1_pending_cfg p{};
    p.active             = true;
    p.admin_account      = new_admin_account;
    p.spx_token_contract = spx_token_contract;
    p.agentguard_account = agentguard_account;
    p.treasury_account   = treasury_account;
    p.jackpot_account    = jackpot_account;
    p.frost_group_xonly  = frost_group_xonly;
    p.threshold_t        = threshold_t;
    p.unlock_at          = eosio::time_point_sec(static_cast<uint32_t>(unlock_u64));
    pcfg_tbl.set(p, admin);
}

void l1guardian_contract::execcfg(eosio::name admin) {
    require_auth(admin);
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can execute queued config");

    l1_pending_cfg_singleton pcfg_tbl(get_self(), get_self().value);
    eosio::check(pcfg_tbl.exists(), "no pending governance config");
    auto p = pcfg_tbl.get();
    eosio::check(p.active, "no active pending governance config");
    eosio::check(now_utc_sec() >= p.unlock_at.sec_since_epoch(), "governance timelock still active");

    if (p.frost_group_xonly != cfg.frost_group_xonly) {
        eosio::check(cfg.dkg_epoch < UINT64_MAX, "dkg_epoch overflow");
        cfg.dkg_epoch += 1ULL;
    }

    cfg.admin_account      = p.admin_account;
    cfg.spx_token_contract = p.spx_token_contract;
    cfg.agentguard_account = p.agentguard_account;
    cfg.treasury_account   = p.treasury_account;
    cfg.jackpot_account    = p.jackpot_account;
    cfg.frost_group_xonly  = p.frost_group_xonly;
    cfg.threshold_t        = p.threshold_t;
    cfg_tbl.set(cfg, get_self());

    p.active = false;
    pcfg_tbl.set(p, admin);
}

void l1guardian_contract::cancelcfg(eosio::name admin) {
    require_auth(admin);
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    const auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can cancel queued config");

    l1_pending_cfg_singleton pcfg_tbl(get_self(), get_self().value);
    eosio::check(pcfg_tbl.exists(), "no pending governance config");
    auto p = pcfg_tbl.get();
    eosio::check(p.active, "no active pending governance config");
    p.active = false;
    pcfg_tbl.set(p, admin);
}

void l1guardian_contract::prunesess(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 64U, "max_rows must be in 1..64");

    const uint32_t now_s = now_utc_sec();
    cosig_sessions_table sess(get_self(), get_self().value);
    auto by_st = sess.get_index<"bystatus"_n>();

    std::vector<uint64_t> to_erase;
    to_erase.reserve(max_rows);
    for (uint8_t target_st : {uint8_t{0U}, uint8_t{2U}}) {
        uint32_t scanned = 0U;
        for (auto it = by_st.lower_bound(static_cast<uint64_t>(target_st));
             it != by_st.end() && it->status == target_st && to_erase.size() < max_rows && scanned < 256U;
             ++it, ++scanned) {
            if (now_s >= it->created_at.sec_since_epoch() + SESSION_RETENTION_SEC) {
                to_erase.push_back(it->session_id);
            }
        }
    }

    uint32_t pruned = 0U;
    for (uint64_t sid : to_erase) {
        auto s_it = sess.find(sid);
        if (s_it != sess.end() && s_it->status != 1U) {
            sess.erase(s_it);
            ++pruned;
        }
    }

    if (pruned < max_rows) {
        authorized_sighashes_table auth_tbl(get_self(), get_self().value);
        uint32_t auth_scanned = 0U;
        auto a_it = auth_tbl.begin();
        while (a_it != auth_tbl.end() && pruned < max_rows && auth_scanned < 256U) {
            ++auth_scanned;
            if (now_s > a_it->expires_at.sec_since_epoch()) {
                a_it = auth_tbl.erase(a_it);
                ++pruned;
            } else {
                ++a_it;
            }
        }
    }

    eosio::check(pruned > 0U, "no terminal cosigsess or expired authsighash rows eligible for pruning");
}

void l1guardian_contract::regguardian(
    eosio::name        operator_account,
    eosio::checksum256 frost_pubkey_32b
) {
    require_auth(operator_account);
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "l1guardian is paused");
    eosio::check(
        is_valid_secp256k1_xonly(frost_pubkey_32b),
        "frost_pubkey_32b must be a valid secp256k1 x-only public key"
    );

    l1_guardians_table guards(get_self(), get_self().value);
    auto by_op = guards.get_index<"byoperator"_n>();
    uint32_t scanned = 0U;
    for (auto op_it = by_op.lower_bound(operator_account.value);
         op_it != by_op.end() && op_it->operator_account == operator_account && scanned < 64U;
         ++op_it, ++scanned) {
        eosio::check(op_it->dkg_epoch != cfg.dkg_epoch, "operator already registered in current dkg_epoch");
    }
    auto by_pk = guards.get_index<"bypubkey"_n>();
    eosio::check(by_pk.find(frost_pubkey_32b) == by_pk.end(), "duplicate frost_pubkey_32b already registered");

    const uint64_t gid = cfg.next_guardian_id++;
    guards.emplace(operator_account, [&](auto& row) {
        row.guardian_id       = gid;
        row.operator_account  = operator_account;
        row.frost_pubkey_32b  = frost_pubkey_32b;
        row.bond_spx          = 0LL;
        row.status            = GUARDIAN_STATUS_PENDING_BOND;
        row.dkg_epoch         = cfg.dkg_epoch;
        row.bound_group_xonly = cfg.frost_group_xonly;
        row.ever_activated    = false;
    });
    cfg_tbl.set(cfg, get_self());
}

void l1guardian_contract::on_transfer(
    eosio::name  from,
    eosio::name  to,
    eosio::asset quantity,
    std::string  memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "l1guardian not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "l1guardian is paused");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::name rx = get_first_receiver();
    if (quantity.symbol == QRC_SYMBOL) {
        const eosio::name qrc_tok = (sc.qrc_token_contract != eosio::name{})
            ? sc.qrc_token_contract
            : cfg.spx_token_contract;
        eosio::check(rx == qrc_tok, "unexpected QRC token contract");
        eosio::check(quantity.is_valid() && quantity.amount > 0LL, "QRC deposit must be positive");
        eosio::check(memo == "guard_qrc_pool", "expected memo guard_qrc_pool");
        eosio::check(
            sc.qrc_reward_pool_units <= INT64_MAX - quantity.amount,
            "guardian QRC reward pool overflow"
        );
        sc.qrc_reward_pool_units += quantity.amount;
        sc_tbl.set(sc, get_self());

        l1_guardians_table guards(get_self(), get_self().value);
        uint64_t active_cnt = 0ULL;
        for (const auto& g : guards) {
            if (g.status == GUARDIAN_STATUS_ACTIVE && g.bond_spx >= MIN_GUARDIAN_BOND_SPX) {
                ++active_cnt;
            }
        }
        guardqacc_singleton qacc_tbl(get_self(), get_self().value);
        auto qacc = qacc_tbl.get_or_default(guard_qacc_row{});
        const int64_t pool_to_acc = qacc.unallocated_qrc_units + quantity.amount;
        if (active_cnt > 0ULL && pool_to_acc > 0LL) {
            const uint64_t delta_e6 = static_cast<uint64_t>(
                (static_cast<__uint128_t>(pool_to_acc) * 1000000ULL) / static_cast<__uint128_t>(active_cnt)
            );
            const int64_t dist_est = static_cast<int64_t>(
                (static_cast<__uint128_t>(delta_e6) * static_cast<__uint128_t>(active_cnt)) / 1000000ULL
            );
            qacc.acc_qrc_per_guard_e6 += delta_e6;
            qacc.unallocated_qrc_units = pool_to_acc - dist_est;
        } else {
            qacc.unallocated_qrc_units = pool_to_acc;
        }
        qacc_tbl.set(qacc, get_self());
        return;
    }
    eosio::check(rx == cfg.spx_token_contract, "unexpected token contract");
    eosio::check(memo.size() <= 64U, "memo exceeds 64 bytes");
    if (sc.migrated_to_spax) {
        eosio::check(quantity.symbol == SPAX_SYMBOL, "legacy 4,SPX bond deposits disabled after SPAX migration");
    }
    eosio::check(
        quantity.is_valid() && (quantity.symbol == SPX_SYMBOL || quantity.symbol == SPAX_SYMBOL) &&
            quantity.amount >= MIN_SPX_ACTION_UNITS,
        "SPAX/SPX bond deposit must be >= 1.0000 SPAX/SPX"
    );
    eosio::check(memo.rfind("l1guard_bond:", 0U) == 0U, "expected memo l1guard_bond:<guardian_id>");

    uint64_t gid = 0ULL;
    eosio::check(memo.size() > 13U, "missing guardian_id in memo");
    for (size_t i = 13U; i < memo.size(); ++i) {
        const char c = memo[i];
        eosio::check(c >= '0' && c <= '9', "invalid guardian_id digits in memo");
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        eosio::check(gid <= (UINT64_MAX - digit) / 10ULL, "guardian_id overflow in memo");
        gid = gid * 10ULL + digit;
    }

    l1_guardians_table guards(get_self(), get_self().value);
    auto g_it = guards.find(gid);
    eosio::check(g_it != guards.end() && g_it->operator_account == from, "guardian operator mismatch");
    eosio::check(g_it->status != GUARDIAN_STATUS_SLASHED, "slashed guardian cannot rebond");
    const bool is_legacy_epoch1_unmigrated =
        (g_it->dkg_epoch == 1ULL && cfg.dkg_epoch == 1ULL && g_it->bound_group_xonly == eosio::checksum256{});
    eosio::check(
        (g_it->dkg_epoch == cfg.dkg_epoch && g_it->bound_group_xonly == cfg.frost_group_xonly) ||
            is_legacy_epoch1_unmigrated,
        "cannot bond guardian from superseded DKG epoch"
    );
    eosio::check(g_it->bond_spx <= INT64_MAX - quantity.amount, "guardian bond_spx overflow");

    const bool was_active     = (g_it->status == GUARDIAN_STATUS_ACTIVE && g_it->bond_spx >= MIN_GUARDIAN_BOND_SPX);
    const bool will_be_active = ((g_it->bond_spx + quantity.amount) >= MIN_GUARDIAN_BOND_SPX);
    if (!was_active && will_be_active) {
        const uint64_t prev_active_slots = count_operator_active_slots(guards, from);
        checkpoint_operator_qrc_claim(get_self(), guards, from, prev_active_slots, false);
    }
    guards.modify(g_it, get_self(), [&](auto& row) {
        if (row.bound_group_xonly == eosio::checksum256{} && row.dkg_epoch == cfg.dkg_epoch) {
            row.bound_group_xonly = cfg.frost_group_xonly;
        }
        row.bond_spx += quantity.amount;
        if (row.bond_spx >= MIN_GUARDIAN_BOND_SPX) {
            row.status         = GUARDIAN_STATUS_ACTIVE;
            row.ever_activated = true;
        }
    });
}

void l1guardian_contract::requnbond(
    eosio::name  operator_account,
    uint64_t     guardian_id,
    eosio::asset amount
) {
    require_auth(operator_account);
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "l1guardian not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "l1guardian is paused");
    eosio::check(
        amount.is_valid() && (amount.symbol == SPX_SYMBOL || amount.symbol == SPAX_SYMBOL) && amount.amount > 0LL,
        "invalid unbond amount"
    );

    l1_guardians_table guards(get_self(), get_self().value);
    auto g_it = guards.find(guardian_id);
    eosio::check(g_it != guards.end() && g_it->operator_account == operator_account, "guardian operator mismatch");
    eosio::check(g_it->status != GUARDIAN_STATUS_SLASHED, "slashed guardian cannot request unbond");
    eosio::check(g_it->bond_spx >= amount.amount, "unbond amount exceeds active bond_spx");
    eosio::check(
        amount.amount >= MIN_SPX_ACTION_UNITS || amount.amount == g_it->bond_spx,
        "unbond amount must be >= 1.0000 SPX or full bond_spx"
    );
    const int64_t rem = g_it->bond_spx - amount.amount;
    eosio::check(
        rem == 0LL || rem >= MIN_SPX_ACTION_UNITS,
        "remaining bond_spx must be 0 or >= 1.0000 SPX"
    );

    const uint32_t now_s = now_utc_sec();
    const uint64_t unlock_u64 = static_cast<uint64_t>(now_s) + static_cast<uint64_t>(UNBOND_COOLDOWN_SEC);
    eosio::check(unlock_u64 <= static_cast<uint64_t>(UINT32_MAX), "unlock_at timestamp overflow");
    const uint32_t unlock_at = static_cast<uint32_t>(unlock_u64);

    const bool was_active     = (g_it->status == GUARDIAN_STATUS_ACTIVE && g_it->bond_spx >= MIN_GUARDIAN_BOND_SPX);
    const bool will_be_active = (rem >= MIN_GUARDIAN_BOND_SPX);
    if (was_active && !will_be_active) {
        const uint64_t prev_active_slots = count_operator_active_slots(guards, operator_account);
        checkpoint_operator_qrc_claim(get_self(), guards, operator_account, prev_active_slots, false);
    }

    guards.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.bond_spx -= amount.amount;
        if (row.bond_spx < MIN_GUARDIAN_BOND_SPX) {
            row.status = GUARDIAN_STATUS_UNBONDING; // 3U: distinct from zero-bond PENDING_BOND (2U)!
        }
    });

    unbond_requests_table unbonds(get_self(), get_self().value);
    auto u_it = unbonds.find(guardian_id);
    if (u_it == unbonds.end()) {
        unbonds.emplace(operator_account, [&](auto& row) {
            row.guardian_id      = guardian_id;
            row.operator_account = operator_account;
            row.unbonding_spx    = amount.amount;
            row.requested_at     = eosio::time_point_sec(now_s);
            row.unlock_at        = eosio::time_point_sec(unlock_at);
        });
    } else {
        eosio::check(u_it->unbonding_spx <= INT64_MAX - amount.amount, "guardian unbonding_spx overflow");
        unbonds.modify(u_it, eosio::same_payer, [&](auto& row) {
            row.unbonding_spx += amount.amount;
            row.requested_at   = eosio::time_point_sec(now_s);
            row.unlock_at      = eosio::time_point_sec(unlock_at);
        });
    }
}

void l1guardian_contract::claimunbond(
    eosio::name operator_account,
    uint64_t    guardian_id
) {
    require_auth(operator_account);
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    const auto cfg = cfg_tbl.get();

    l1_guardians_table guards(get_self(), get_self().value);
    auto g_it = guards.find(guardian_id);
    eosio::check(g_it != guards.end() && g_it->operator_account == operator_account, "guardian operator mismatch");
    eosio::check(g_it->status != GUARDIAN_STATUS_SLASHED, "slashed guardian cannot claim unbonded SPX");

    unbond_requests_table unbonds(get_self(), get_self().value);
    auto u_it = unbonds.find(guardian_id);
    eosio::check(u_it != unbonds.end() && u_it->unbonding_spx > 0LL, "no pending unbond request");
    eosio::check(
        now_utc_sec() >= u_it->unlock_at.sec_since_epoch(),
        "35-day unbonding cooldown (> 30d BTC/LTC OP_CSV) is still active"
    );

    const int64_t payout_spx = u_it->unbonding_spx;
    unbonds.erase(u_it);

    if (g_it->status == GUARDIAN_STATUS_UNBONDING && g_it->bond_spx < MIN_GUARDIAN_BOND_SPX) {
        guards.modify(g_it, eosio::same_payer, [&](auto& row) {
            row.status = GUARDIAN_STATUS_PENDING_BOND;
        });
    }

    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::symbol core_sym = sc.migrated_to_spax ? SPAX_SYMBOL : SPX_SYMBOL;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        token_transfer_args{get_self(), operator_account, eosio::asset(payout_spx, core_sym), "l1guardian 35d unbond release"}
    ).send();
}

void l1guardian_contract::regvault(
    eosio::name          owner,
    uint64_t             agent_id,
    uint8_t              chain_tag,
    eosio::checksum256   owner_xonly_32b,
    uint32_t             csv_blocks,
    eosio::checksum256   vault_output_xonly_32b,
    std::vector<uint8_t> enclave_pubkey_33b,
    std::vector<uint8_t> frost_group_pubkey_33b
) {
    require_auth(owner);
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "l1guardian is paused");
    eosio::check(
        chain_tag == sp8de_agentguard::CHAIN_TAG_BTC || chain_tag == sp8de_agentguard::CHAIN_TAG_LTC,
        "vault chain_tag must be BTC (2) or LTC (3)"
    );
    const uint32_t max_csv_blocks =
        (chain_tag == sp8de_agentguard::CHAIN_TAG_LTC) ? LTC_MAX_CSV_BLOCKS : BTC_MAX_CSV_BLOCKS;
    eosio::check(
        csv_blocks >= 1U && csv_blocks <= max_csv_blocks,
        "csv_blocks must be within 1..4320 (BTC) or 1..17280 (LTC) (<= 30d < 35d unbond cooldown)"
    );
    eosio::check(
        is_valid_secp256k1_xonly(cfg.frost_group_xonly),
        "cfg.frost_group_xonly must be a valid secp256k1 x-only key"
    );
    eosio::check(
        is_valid_secp256k1_xonly(owner_xonly_32b),
        "owner_xonly_32b must be a valid secp256k1 x-only curve point"
    );
    eosio::check(
        is_valid_secp256k1_xonly(vault_output_xonly_32b),
        "vault_output_xonly_32b must be a valid secp256k1 x-only curve point"
    );

    eosio::checksum256 internal_key_xonly{};
    eosio::checksum256 derived_vault_xonly{};
    if (!enclave_pubkey_33b.empty()) {
        eosio::check(
            secp256k1::is_valid_compressed_pubkey_33b(enclave_pubkey_33b),
            "enclave_pubkey_33b must be a valid 33-byte SEC1 compressed secp256k1 point"
        );
        std::vector<uint8_t> eff_frost_pub33{};
        if (frost_group_pubkey_33b.empty()) {
            eosio::check(
                secp256k1::xonly_to_even_compressed33(cfg.frost_group_xonly, eff_frost_pub33),
                "failed to lift cfg.frost_group_xonly to 33-byte SEC1 point"
            );
        } else {
            eosio::check(
                secp256k1::is_valid_compressed_pubkey_33b(frost_group_pubkey_33b),
                "frost_group_pubkey_33b must be a valid 33-byte SEC1 compressed secp256k1 point"
            );
            std::array<uint8_t, 32> fg_x_arr{};
            std::memcpy(fg_x_arr.data(), frost_group_pubkey_33b.data() + 1U, 32U);
            eosio::check(
                eosio::checksum256(fg_x_arr) == cfg.frost_group_xonly,
                "frost_group_pubkey_33b X coordinate must match cfg.frost_group_xonly"
            );
            eff_frost_pub33 = frost_group_pubkey_33b;
        }
        eosio::check(
            enclave_pubkey_33b != eff_frost_pub33,
            "enclave_pubkey_33b must be distinct from frost_group_pubkey_33b"
        );
        eosio::check(
            secp256k1::derive_taproot_musig2_csv_vault_xonly(
                enclave_pubkey_33b,
                eff_frost_pub33,
                owner_xonly_32b,
                csv_blocks,
                internal_key_xonly,
                derived_vault_xonly
            ),
            "2-of-2 BIP-327 MuSig2 KeyAgg + BIP-341 TapTweak vault derivation failed"
        );
    } else {
        eosio::check(
            frost_group_pubkey_33b.empty(),
            "frost_group_pubkey_33b requires enclave_pubkey_33b for 2-of-2 MuSig2 KeyAgg"
        );
        internal_key_xonly = cfg.frost_group_xonly;
        eosio::check(
            secp256k1::derive_taproot_csv_vault_xonly(
                cfg.frost_group_xonly, owner_xonly_32b, csv_blocks, derived_vault_xonly
            ),
            "BIP-341 TapLeaf/TapTweak vault key derivation failed"
        );
    }

    eosio::check(
        derived_vault_xonly == vault_output_xonly_32b,
        "vault_output_xonly_32b does not match BIP-341 TapTweak(internal_key, TapLeaf(owner_xonly, csv_blocks))"
    );

    sp8de_agentguard::agent_wallets_table wallets(cfg.agentguard_account, cfg.agentguard_account.value);
    auto w_it = wallets.find(agent_id);
    eosio::check(w_it != wallets.end(), "agent_id not registered in agentguard");
    eosio::check(
        w_it->owner_account == owner || owner == cfg.admin_account,
        "only agent owner_account or admin_account can register vault"
    );
    eosio::check(
        w_it->status != static_cast<uint8_t>(sp8de_agentguard::agent_status::REVOKED),
        "cannot register vault for revoked agent"
    );

    l1_vaults_table vaults(get_self(), get_self().value);
    auto by_vk = vaults.get_index<"byvaultkey"_n>();
    eosio::check(by_vk.find(derived_vault_xonly) == by_vk.end(), "duplicate vault_output_xonly_32b already registered");

    const uint64_t vid = cfg.next_vault_id++;
    vaults.emplace(owner, [&](auto& row) {
        row.vault_id               = vid;
        row.agent_id               = agent_id;
        row.chain_tag              = chain_tag;
        row.owner_xonly_32b        = owner_xonly_32b;
        row.csv_blocks             = csv_blocks;
        row.vault_output_xonly_32b = derived_vault_xonly;
        row.internal_key_xonly_32b = internal_key_xonly;
        row.frost_group_xonly      = cfg.frost_group_xonly;
        row.enclave_pubkey_33b     = enclave_pubkey_33b;
        row.dkg_epoch              = cfg.dkg_epoch;
        row.threshold_t            = cfg.threshold_t;
        row.active                 = true;
    });
    cfg_tbl.set(cfg, get_self());
}

void l1guardian_contract::opensession(
    eosio::name        relayer,
    uint64_t           intent_id,
    uint64_t           agent_id,
    uint8_t            chain_tag,
    eosio::checksum256 sighash_32b
) {
    require_auth(relayer);
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "l1guardian is paused");
    eosio::check(
        chain_tag == sp8de_agentguard::CHAIN_TAG_BTC || chain_tag == sp8de_agentguard::CHAIN_TAG_LTC,
        "chain_tag must be BTC (2) or LTC (3)"
    );
    eosio::check(sighash_32b != eosio::checksum256{}, "sighash_32b cannot be zero");

    sp8de_agentguard::intent_log_table ilog(cfg.agentguard_account, cfg.agentguard_account.value);
    auto i_it = ilog.find(intent_id);
    eosio::check(i_it != ilog.end(), "intent_id missing in agentguard::intentlog");
    eosio::check(i_it->agent_id == agent_id && i_it->chain_tag == chain_tag, "intent metadata mismatch");
    eosio::check(
        i_it->calldata_hash != eosio::checksum256{} && i_it->calldata_hash == sighash_32b,
        "sighash_32b does not match enclave-signed agentguard intent commitment"
    );

    sp8de_agentguard::agent_wallets_table wallets(cfg.agentguard_account, cfg.agentguard_account.value);
    auto w_it = wallets.find(agent_id);
    eosio::check(
        w_it != wallets.end() && w_it->status == static_cast<uint8_t>(sp8de_agentguard::agent_status::ACTIVE),
        "agent wallet paused or revoked before L1 co-signing"
    );

    cosig_sessions_table sess(get_self(), get_self().value);
    auto by_intent = sess.get_index<"byintent"_n>();
    eosio::check(by_intent.find(intent_id) == by_intent.end(), "co-signing session already exists for intent_id");

    const uint64_t sid = cfg.next_session_id++;
    sess.emplace(relayer, [&](auto& row) {
        row.session_id  = sid;
        row.intent_id   = intent_id;
        row.agent_id    = agent_id;
        row.chain_tag   = chain_tag;
        row.sighash_32b = sighash_32b;
        row.status      = 0U;
        row.created_at  = eosio::time_point_sec(eosio::current_time_point());
    });

    // Persist durable O(1) authorization record immediately so honest guardians can never
    // be framed by same-block pauseagent, 24h prunesess, 7d pruneintents, or 64-row shadowing.
    record_authorized_sighash(get_self(), relayer, sighash_32b, sid, intent_id, agent_id);

    cfg_tbl.set(cfg, get_self());
}

void l1guardian_contract::submitcosig(
    eosio::name           coordinator,
    uint64_t              session_id,
    std::vector<uint64_t> signer_guardian_ids,
    eosio::checksum256    agg_sig_r_32b,
    eosio::checksum256    agg_sig_s_32b
) {
    require_auth(coordinator);
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "l1guardian not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "l1guardian is paused");
    eosio::check(
        signer_guardian_ids.size() >= cfg.threshold_t && signer_guardian_ids.size() <= 64U,
        "signer_guardian_ids cardinality out of bounds [threshold_t..64]"
    );

    cosig_sessions_table sess(get_self(), get_self().value);
    auto s_it = sess.find(session_id);
    eosio::check(s_it != sess.end() && s_it->status == 0U, "session not open");

    sp8de_agentguard::agent_wallets_table wallets(cfg.agentguard_account, cfg.agentguard_account.value);
    auto w_it = wallets.find(s_it->agent_id);
    eosio::check(
        w_it != wallets.end() && w_it->status == static_cast<uint8_t>(sp8de_agentguard::agent_status::ACTIVE),
        "1.0s pauseagent kill-switch active: aborting BTC/LTC co-signature"
    );

    sp8de_agentguard::intent_log_table ilog(cfg.agentguard_account, cfg.agentguard_account.value);
    auto i_it = ilog.find(s_it->intent_id);
    eosio::check(
        i_it != ilog.end() && i_it->calldata_hash == s_it->sighash_32b,
        "session sighash no longer matches agentguard::intentlog commitment"
    );

    l1_guardians_table guards(get_self(), get_self().value);
    for (size_t i = 0U; i < signer_guardian_ids.size(); ++i) {
        const uint64_t gid = signer_guardian_ids[i];
        for (size_t j = 0U; j < i; ++j) {
            eosio::check(signer_guardian_ids[j] != gid, "duplicate guardian_id in quorum");
        }
        auto g_it = guards.find(gid);
        eosio::check(
            g_it != guards.end() &&
            g_it->status == GUARDIAN_STATUS_ACTIVE &&
            g_it->bond_spx >= MIN_GUARDIAN_BOND_SPX &&
            g_it->dkg_epoch == cfg.dkg_epoch &&
            g_it->bound_group_xonly == cfg.frost_group_xonly,
            "inactive or epoch-mismatched guardian in quorum"
        );
    }

    eosio::check(
        verify_bip340_schnorr_cpp(
            cfg.frost_group_xonly,
            s_it->sighash_32b,
            agg_sig_r_32b,
            agg_sig_s_32b
        ),
        "invalid BIP-340 Schnorr aggregate co-signature for frost_group_xonly"
    );

    sess.modify(s_it, eosio::same_payer, [&](auto& row) {
        row.signer_guardian_ids = signer_guardian_ids;
        row.agg_sig_r_32b       = agg_sig_r_32b;
        row.agg_sig_s_32b       = agg_sig_s_32b;
        row.status              = 1U; // FINALIZED
    });

    record_authorized_sighash(get_self(), coordinator, s_it->sighash_32b, s_it->session_id, s_it->intent_id, s_it->agent_id);
}

void l1guardian_contract::slashguard(
    eosio::name        challenger,
    uint64_t           guardian_id,
    eosio::checksum256 unauthorized_sighash_32b,
    eosio::checksum256 rogue_sig_r_32b,
    eosio::checksum256 rogue_sig_s_32b
) {
    require_auth(challenger);
    eosio::check(eosio::is_account(challenger), "invalid challenger account");
    eosio::check(unauthorized_sighash_32b != eosio::checksum256{}, "unauthorized_sighash_32b cannot be zero");

    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    const auto cfg = cfg_tbl.get();

    l1_guardians_table guards(get_self(), get_self().value);
    unbond_requests_table unbonds(get_self(), get_self().value);
    auto g_it = guards.find(guardian_id);
    eosio::check(g_it != guards.end() && g_it->status != GUARDIAN_STATUS_SLASHED, "guardian not slashable");

    eosio::check(
        verify_bip340_schnorr_cpp(
            g_it->frost_pubkey_32b,
            unauthorized_sighash_32b,
            rogue_sig_r_32b,
            rogue_sig_s_32b
        ),
        "invalid BIP-340 fraud-proof signature for guardian frost_pubkey_32b"
    );

    eosio::check(
        !is_authorized_cosig_sighash(cfg, get_self(), unauthorized_sighash_32b),
        "cannot slash guardian: sighash corresponds to a legitimately authorized session"
    );

    const int64_t seized = seize_guardian_total_stake(get_self(), guards, unbonds, guardian_id);
    distribute_slashed_stake(get_self(), cfg, challenger, seized);
}

void l1guardian_contract::slashshare(
    eosio::name          challenger,
    uint64_t             guardian_id,
    eosio::checksum256   unauthorized_sighash_32b,
    eosio::checksum256   target_xonly_32b,
    eosio::checksum256   agg_r_xonly_32b,
    std::vector<uint8_t> nonce_commitment_33b,
    eosio::checksum256   lagrange_coeff_32b,
    eosio::checksum256   partial_z_32b,
    std::vector<uint8_t> nonce_auth_sig_64b
) {
    require_auth(challenger);
    eosio::check(eosio::is_account(challenger), "invalid challenger account");
    eosio::check(unauthorized_sighash_32b != eosio::checksum256{}, "unauthorized_sighash_32b cannot be zero");
    eosio::check(nonce_commitment_33b.size() == 33U, "nonce_commitment_33b must be 33-byte SEC1 point");
    eosio::check(nonce_auth_sig_64b.size() == 64U, "nonce_auth_sig_64b must be 64-byte BIP-340 signature");

    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    const auto cfg = cfg_tbl.get();

    l1_guardians_table guards(get_self(), get_self().value);
    unbond_requests_table unbonds(get_self(), get_self().value);
    auto g_it = guards.find(guardian_id);
    eosio::check(g_it != guards.end() && g_it->status != GUARDIAN_STATUS_SLASHED, "guardian not slashable");

    bool valid_target_key = (target_xonly_32b == cfg.frost_group_xonly && g_it->bound_group_xonly == cfg.frost_group_xonly);
    if (target_xonly_32b == g_it->bound_group_xonly && target_xonly_32b != eosio::checksum256{}) {
        valid_target_key = true;
    }
    if (!valid_target_key) {
        l1_vaults_table vaults(get_self(), get_self().value);
        auto by_vk = vaults.get_index<"byvaultkey"_n>();
        uint32_t scanned = 0U;
        for (auto v_it = by_vk.lower_bound(target_xonly_32b);
             v_it != by_vk.end() && v_it->vault_output_xonly_32b == target_xonly_32b && scanned < 16U;
             ++v_it, ++scanned) {
            if (v_it->active && v_it->dkg_epoch == g_it->dkg_epoch && v_it->frost_group_xonly == g_it->bound_group_xonly) {
                valid_target_key = true;
                break;
            }
        }
    }
    eosio::check(valid_target_key, "target_xonly_32b is neither bound frost_group_xonly nor an active epoch-matching vault");

    std::array<uint8_t, 32> auth_r_arr{};
    std::array<uint8_t, 32> auth_s_arr{};
    std::memcpy(auth_r_arr.data(), nonce_auth_sig_64b.data() + 0U,  32U);
    std::memcpy(auth_s_arr.data(), nonce_auth_sig_64b.data() + 32U, 32U);
    const eosio::checksum256 nonce_auth_digest = compute_frost_nonce_auth_digest(
        unauthorized_sighash_32b,
        nonce_commitment_33b,
        agg_r_xonly_32b
    );
    eosio::check(
        verify_bip340_schnorr_cpp(
            g_it->frost_pubkey_32b,
            nonce_auth_digest,
            eosio::checksum256(auth_r_arr),
            eosio::checksum256(auth_s_arr)
        ),
        "invalid guardian Round-1 nonce_auth_sig_64b (simulated R_i forgery rejected)"
    );

    eosio::check(
        secp256k1::verify_frost_partial_share_eq(
            g_it->frost_pubkey_32b,
            target_xonly_32b,
            agg_r_xonly_32b,
            unauthorized_sighash_32b,
            nonce_commitment_33b,
            lagrange_coeff_32b,
            partial_z_32b
        ),
        "invalid FROST partial signature share equation on secp256k1"
    );

    eosio::check(
        !is_authorized_cosig_sighash(cfg, get_self(), unauthorized_sighash_32b),
        "cannot slash guardian: sighash corresponds to a legitimately authorized session"
    );

    const int64_t seized = seize_guardian_total_stake(get_self(), guards, unbonds, guardian_id);
    distribute_slashed_stake(get_self(), cfg, challenger, seized);
}

void l1guardian_contract::slashvault(
    eosio::name        challenger,
    uint64_t           vault_id,
    eosio::checksum256 unauthorized_sighash_32b,
    eosio::checksum256 rogue_sig_r_32b,
    eosio::checksum256 rogue_sig_s_32b
) {
    require_auth(challenger);
    eosio::check(eosio::is_account(challenger), "invalid challenger account");
    eosio::check(unauthorized_sighash_32b != eosio::checksum256{}, "unauthorized_sighash_32b cannot be zero");

    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    eosio::checksum256 target_xonly = cfg.frost_group_xonly;
    eosio::checksum256 target_group = cfg.frost_group_xonly;
    uint64_t           target_epoch = cfg.dkg_epoch;
    uint8_t            eff_thresh   = cfg.threshold_t;

    l1_vaults_table vaults(get_self(), get_self().value);
    auto v_it = vaults.end();
    if (vault_id != 0ULL) {
        v_it = vaults.find(vault_id);
        eosio::check(v_it != vaults.end() && v_it->active, "vault_id not found or already inactive");
        target_xonly = v_it->vault_output_xonly_32b;
        target_group = v_it->frost_group_xonly;
        target_epoch = v_it->dkg_epoch;
        eff_thresh   = std::min(cfg.threshold_t, v_it->threshold_t);
    }

    // 1. Verify full 64B BIP-340 Schnorr signature under `vault_output_xonly_32b` (or `frost_group_xonly`)
    eosio::check(
        verify_bip340_schnorr_cpp(
            target_xonly,
            unauthorized_sighash_32b,
            rogue_sig_r_32b,
            rogue_sig_s_32b
        ),
        "invalid rogue BIP-340 Schnorr signature for target vault/group key"
    );

    // 2. Verify `unauthorized_sighash_32b` is NOT an approved session sighash
    eosio::check(
        !is_authorized_cosig_sighash(cfg, get_self(), unauthorized_sighash_32b),
        "cannot slash vault quorum: sighash corresponds to a legitimately authorized session"
    );

    // 3. Slash ONLY guardians that activated in `(target_epoch, target_group)` and are ACTIVE (0U) or UNBONDING (3U)
    //    (NEVER zero-bond / sub-bond PENDING_BOND = 2U, and NEVER guardians from a different dkg_epoch!)
    l1_guardians_table guards(get_self(), get_self().value);
    unbond_requests_table unbonds(get_self(), get_self().value);

    std::vector<uint64_t> bound_gids;
    auto by_st = guards.get_index<"bystatus"_n>();
    for (uint8_t target_st : {GUARDIAN_STATUS_ACTIVE, GUARDIAN_STATUS_UNBONDING}) {
        uint32_t scanned = 0U;
        for (auto g_it = by_st.lower_bound(static_cast<uint64_t>(target_st));
             g_it != by_st.end() && g_it->status == target_st && scanned < 256U;
             ++g_it, ++scanned) {
            if (!g_it->ever_activated ||
                g_it->dkg_epoch != target_epoch ||
                g_it->bound_group_xonly != target_group) {
                continue;
            }
            auto u_it = unbonds.find(g_it->guardian_id);
            const int64_t slashable = g_it->bond_spx + ((u_it != unbonds.end()) ? u_it->unbonding_spx : 0LL);
            if (slashable > 0LL) {
                bound_gids.push_back(g_it->guardian_id);
            }
        }
    }

    int64_t total_seized = 0LL;
    for (const uint64_t gid : bound_gids) {
        total_seized += seize_guardian_total_stake(get_self(), guards, unbonds, gid);
    }
    eosio::check(total_seized > 0LL, "no slashable epoch-bound guardians under compromised frost_group_xonly");

    if (vault_id != 0ULL && v_it != vaults.end()) {
        vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
            row.active = false;
        });
    }
    if (target_epoch == cfg.dkg_epoch && target_group == cfg.frost_group_xonly) {
        cfg.paused = true;
        cfg_tbl.set(cfg, get_self());
    }

    // Cap challenger bounty strictly < threshold_t * MIN_GUARDIAN_BOND_SPX so collective-guilt
    // / large-committee self-slashing arbitrage is strictly unprofitable (excess burned to eosio.null).
    const int64_t max_vault_bounty = static_cast<int64_t>(eff_thresh) * MIN_GUARDIAN_BOND_SPX - 1LL;
    distribute_slashed_stake(get_self(), cfg, challenger, total_seized, max_vault_bounty);
}

void l1guardian_contract::migratesym(eosio::name caller) {
    require_auth(caller);
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "l1guardian not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "migratesym requires admin authority");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    sc.migrated_to_spax   = true;
    sc.active_core_symbol = SPAX_SYMBOL;
    if (sc.qrc_token_contract == eosio::name{}) {
        sc.qrc_token_contract = cfg.spx_token_contract;
    }
    sc_tbl.set(sc, get_self());
}

void l1guardian_contract::claimguardq(eosio::name operator_account) {
    require_auth(operator_account);
    l1_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "l1guardian not initialized");
    const auto cfg = cfg_tbl.get();

    l1_guardians_table guards(get_self(), get_self().value);
    flush_unallocated_guard_qrc(get_self(), guards);
    const uint64_t caller_active_slots = count_operator_active_slots(guards, operator_account);

    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    guardqacc_singleton qacc_tbl(get_self(), get_self().value);
    const auto qacc = qacc_tbl.get_or_default(guard_qacc_row{});

    guardqclaims_table qclaims(get_self(), get_self().value);
    auto qc_it = qclaims.find(operator_account.value);
    const uint64_t debt_e6 = (qc_it != qclaims.end()) ? qc_it->div_debt_e6 : 0ULL;
    const int64_t prev_unclaimed = (qc_it != qclaims.end()) ? qc_it->unclaimed_qrc : 0LL;
    eosio::check(
        caller_active_slots > 0ULL || prev_unclaimed > 0LL,
        "caller is not an active bonded FROST guardian"
    );

    const int64_t per_slot_accrued = (qacc.acc_qrc_per_guard_e6 > debt_e6)
        ? static_cast<int64_t>((qacc.acc_qrc_per_guard_e6 - debt_e6) / 1000000ULL)
        : 0LL;
    const int64_t accrued_qrc = static_cast<int64_t>(
        static_cast<__uint128_t>(caller_active_slots) * static_cast<__uint128_t>(per_slot_accrued)
    );
    const int64_t total_entitled = prev_unclaimed + accrued_qrc;
    const int64_t owed_qrc = std::min(total_entitled, sc.qrc_reward_pool_units);
    eosio::check(owed_qrc > 0LL, "no unclaimed guardian QRC rewards");
    const int64_t rem_unclaimed = total_entitled - owed_qrc;

    if (qc_it == qclaims.end()) {
        qclaims.emplace(get_self(), [&](auto& row) {
            row.operator_account = operator_account;
            row.div_debt_e6      = qacc.acc_qrc_per_guard_e6;
            row.unclaimed_qrc    = rem_unclaimed;
        });
    } else {
        qclaims.modify(qc_it, eosio::same_payer, [&](auto& row) {
            row.div_debt_e6   = qacc.acc_qrc_per_guard_e6;
            row.unclaimed_qrc = rem_unclaimed;
        });
    }

    sc.qrc_reward_pool_units -= owed_qrc;
    sc_tbl.set(sc, get_self());

    const eosio::name qrc_tok = (sc.qrc_token_contract != eosio::name{})
        ? sc.qrc_token_contract
        : cfg.spx_token_contract;
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        qrc_tok,
        "transfer"_n,
        token_transfer_args{get_self(), operator_account, eosio::asset(owed_qrc, QRC_SYMBOL), "l1guardian 10% QRC guardian reward"}
    ).send();
}

} // namespace sp8de_l1guardian
