// SPDX-License-Identifier: Apache-2.0
// SP8DE Non-Custodial 0%-Protocol-Fee HTLC & Schnorr Adaptor Atomic Swap Implementation (`sp8de_htlc.cpp`).

#include <array>
#include <cstring>

#include <sp8de_htlc/sp8de_htlc.hpp>

namespace sp8de_htlc {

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

inline uint8_t parse_hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return static_cast<uint8_t>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<uint8_t>(c - 'a' + 10);
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<uint8_t>(c - 'A' + 10);
    }
    eosio::check(false, "invalid hex character in HTLC memo");
    return 0U;
}

inline eosio::checksum256 parse_hex64(const std::string& s, const char* err_msg) {
    eosio::check(s.size() == 64U, err_msg);
    std::array<uint8_t, 32> out{};
    for (size_t i = 0U; i < 32U; ++i) {
        out[i] = static_cast<uint8_t>(
            (parse_hex_nibble(s[2U * i]) << 4U) | parse_hex_nibble(s[2U * i + 1U])
        );
    }
    return eosio::checksum256(out);
}

inline std::vector<uint8_t> parse_hex_bytes(const std::string& s, size_t expected_bytes, const char* err_msg) {
    eosio::check(s.size() == expected_bytes * 2U, err_msg);
    std::vector<uint8_t> out(expected_bytes, 0U);
    for (size_t i = 0U; i < expected_bytes; ++i) {
        out[i] = static_cast<uint8_t>(
            (parse_hex_nibble(s[2U * i]) << 4U) | parse_hex_nibble(s[2U * i + 1U])
        );
    }
    return out;
}

inline uint64_t parse_u64_decimal(const std::string& s, const char* err_msg) {
    eosio::check(!s.empty() && s.size() <= 20U, err_msg);
    uint64_t acc = 0ULL;
    for (char c : s) {
        eosio::check(c >= '0' && c <= '9', err_msg);
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        eosio::check(acc <= (UINT64_MAX - digit) / 10ULL, err_msg);
        acc = acc * 10ULL + digit;
    }
    return acc;
}

inline bool parse_initiator_flag(const std::string& s, bool& out_flag) {
    if (s == "0" || s == "follower") {
        out_flag = false;
        return true;
    }
    if (s == "1" || s == "initiator") {
        out_flag = true;
        return true;
    }
    return false;
}

inline eosio::name parse_eosio_account_name(const std::string& s) {
    eosio::check(!s.empty() && s.size() <= 12U, "invalid recipient account length");
    eosio::check(s.front() != '.' && s.back() != '.', "invalid dot placement in recipient account");
    bool prev_dot = false;
    for (char c : s) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '1' && c <= '5') || (c == '.');
        eosio::check(ok, "invalid character in recipient account");
        eosio::check(!(c == '.' && prev_dot), "consecutive dots in recipient account");
        prev_dot = (c == '.');
    }
    return eosio::name(s);
}

inline std::vector<std::string> split_colon(const std::string& s) {
    std::vector<std::string> parts;
    size_t start = 0U;
    while (start <= s.size()) {
        const size_t pos = s.find(':', start);
        if (pos == std::string::npos) {
            parts.push_back(s.substr(start));
            break;
        }
        parts.push_back(s.substr(start, pos - start));
        start = pos + 1U;
    }
    return parts;
}

} // namespace

void sp8de_htlc_contract::init(
    eosio::name admin_account,
    eosio::name spx_token_contract
) {
    htlc_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "sp8de_htlc already initialized");
    eosio::check(has_auth(get_self()) || has_auth(admin_account), "missing init authority");
    eosio::check(eosio::is_account(admin_account), "admin_account does not exist");
    eosio::check(eosio::is_account(spx_token_contract), "spx_token_contract does not exist");

    htlc_config cfg{};
    cfg.admin_account      = admin_account;
    cfg.spx_token_contract = spx_token_contract;
    cfg.paused             = false;
    cfg.protocol_fee_bps   = PROTOCOL_FEE_BPS;
    eosio::check(cfg.protocol_fee_bps == 0U, "protocol_fee_bps must be 0");
    cfg_tbl.set(cfg, get_self());
}

void sp8de_htlc_contract::setpause(
    eosio::name admin,
    bool        paused
) {
    require_auth(admin);
    htlc_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de.htlc not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can toggle pause");
    eosio::check(cfg.protocol_fee_bps == 0U, "protocol_fee_bps must be 0");
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void sp8de_htlc_contract::queuecfg(
    eosio::name admin,
    eosio::name new_admin_account,
    eosio::name spx_token_contract,
    uint32_t    timelock_sec
) {
    require_auth(admin);
    htlc_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de.htlc not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can queue governance update");
    eosio::check(timelock_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock_sec must be >= 172800 (48h)");
    eosio::check(eosio::is_account(new_admin_account), "new_admin_account does not exist");
    eosio::check(eosio::is_account(spx_token_contract), "spx_token_contract does not exist");

    const uint64_t unlock_u64 = static_cast<uint64_t>(now_utc_sec()) + static_cast<uint64_t>(timelock_sec);
    eosio::check(unlock_u64 <= static_cast<uint64_t>(UINT32_MAX), "unlock_at timestamp overflow");

    htlc_pending_cfg_singleton pcfg_tbl(get_self(), get_self().value);
    htlc_pending_cfg p{};
    p.active             = true;
    p.admin_account      = new_admin_account;
    p.spx_token_contract = spx_token_contract;
    p.unlock_at          = eosio::time_point_sec(static_cast<uint32_t>(unlock_u64));
    pcfg_tbl.set(p, admin);
}

void sp8de_htlc_contract::execcfg(eosio::name admin) {
    require_auth(admin);
    htlc_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de.htlc not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can execute queued config");

    htlc_pending_cfg_singleton pcfg_tbl(get_self(), get_self().value);
    eosio::check(pcfg_tbl.exists(), "no pending governance config");
    auto p = pcfg_tbl.get();
    eosio::check(p.active, "no active pending governance config");
    eosio::check(now_utc_sec() >= p.unlock_at.sec_since_epoch(), "governance timelock still active");

    cfg.admin_account      = p.admin_account;
    cfg.spx_token_contract = p.spx_token_contract;
    cfg_tbl.set(cfg, get_self());

    p.active = false;
    pcfg_tbl.set(p, admin);
}

void sp8de_htlc_contract::cancelcfg(eosio::name admin) {
    require_auth(admin);
    htlc_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de.htlc not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can cancel queued config");

    htlc_pending_cfg_singleton pcfg_tbl(get_self(), get_self().value);
    eosio::check(pcfg_tbl.exists(), "no pending governance config");
    auto p = pcfg_tbl.get();
    eosio::check(p.active, "no active pending governance config");
    p.active = false;
    pcfg_tbl.set(p, admin);
}

void sp8de_htlc_contract::pruneswaps(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 64U, "max_rows must be in 1..64");

    const uint32_t now_s = now_utc_sec();
    swaps_table swaps(get_self(), get_self().value);
    auto by_st = swaps.get_index<"bystatus"_n>();

    std::vector<uint64_t> to_erase;
    to_erase.reserve(max_rows);
    for (uint8_t target_st : {SWAP_STATUS_CLAIMED, SWAP_STATUS_REFUNDED}) {
        uint32_t scanned = 0U;
        for (auto it = by_st.lower_bound(static_cast<uint64_t>(target_st));
             it != by_st.end() && it->status == target_st && to_erase.size() < max_rows && scanned < 256U;
             ++it, ++scanned) {
            if (now_s >= it->expires_at.sec_since_epoch()) {
                to_erase.push_back(it->swap_id);
            }
        }
    }
    eosio::check(!to_erase.empty(), "no terminal expired swaps rows eligible for pruning");
    for (uint64_t sid : to_erase) {
        auto s_it = swaps.find(sid);
        if (s_it != swaps.end()) {
            swaps.erase(s_it);
        }
    }
}

void sp8de_htlc_contract::create_swap_internal(
    htlc_config&                cfg,
    htlc_config_singleton&      cfg_tbl,
    eosio::name                 payer,
    eosio::name                 maker,
    const eosio::checksum256&   swap_id_32b,
    eosio::name                 recipient,
    int64_t                     amount_spx,
    const eosio::checksum256&   hashlock_sha256,
    const std::vector<uint8_t>& adaptor_point_33b,
    uint8_t                     external_chain_tag,
    const std::string&          external_address_or_tx,
    uint32_t                    timelock_sec,
    uint32_t                    external_expires_at,
    bool                        is_initiator
) {
    eosio::check(!cfg.paused, "sp8de.htlc is paused for new swap creation");
    eosio::check(cfg.protocol_fee_bps == 0U, "protocol_fee_bps must be 0");
    eosio::check(swap_id_32b != eosio::checksum256{}, "swap_id_32b cannot be zero");
    eosio::check(eosio::is_account(maker) && maker != get_self(), "invalid maker account");
    eosio::check(eosio::is_account(recipient) && recipient != get_self(), "invalid recipient account");
    eosio::check(amount_spx >= MIN_SPX_SWAP_UNITS, "amount_spx must be >= 1.0000 SPX");
    eosio::check(
        external_chain_tag >= EXT_CHAIN_EVM && external_chain_tag <= EXT_CHAIN_LTC,
        "external_chain_tag must be 1 (EVM), 2 (BTC), or 3 (LTC)"
    );
    eosio::check(external_address_or_tx.size() <= 160U, "external_address_or_tx exceeds max length");
    eosio::check(
        timelock_sec >= MIN_TIMELOCK_SEC && timelock_sec <= MAX_TIMELOCK_SEC,
        "timelock_sec must be within [1800..604800] (30m..7d)"
    );

    // [XCHAIN-06] Strict XOR lock exclusivity: either SHA-256 HTLC OR Schnorr adaptor point, NEVER both!
    if (adaptor_point_33b.empty()) {
        eosio::check(hashlock_sha256 != eosio::checksum256{}, "SHA-256 HTLC requires non-zero hashlock_sha256");
    } else {
        eosio::check(
            hashlock_sha256 == eosio::checksum256{},
            "Schnorr adaptor swap requires all-zero hashlock_sha256 (XOR lock exclusivity)"
        );
        eosio::check(adaptor_point_33b.size() == 33U, "adaptor_point_33b must be 33 bytes");
        eosio::check(
            sp8de_l1guardian::secp256k1::is_valid_compressed_pubkey_33b(adaptor_point_33b),
            "adaptor_point_33b must be a valid 33-byte SEC1 compressed secp256k1 point"
        );
    }

    const uint32_t now_s          = now_utc_sec();
    const uint64_t expires_u64    = static_cast<uint64_t>(now_s) + static_cast<uint64_t>(timelock_sec);
    eosio::check(expires_u64 <= static_cast<uint64_t>(UINT32_MAX), "expires_at timestamp overflow");
    const uint32_t expires_at_sec = static_cast<uint32_t>(expires_u64);

    // [XCHAIN-06] Mandatory non-zero external_expires_at & directional MIN_CROSS_CHAIN_DELTA_SEC (>= 3600s)
    eosio::check(external_expires_at > 0U, "external_expires_at must be non-zero");
    eosio::check(external_expires_at > now_s, "external_expires_at must be in the future");
    const int64_t exp_i64 = static_cast<int64_t>(expires_at_sec);
    const int64_t ext_i64 = static_cast<int64_t>(external_expires_at);
    if (is_initiator) {
        eosio::check(
            exp_i64 - ext_i64 >= MIN_CROSS_CHAIN_DELTA_SEC,
            "initiator leg requires expires_at >= external_expires_at + 3600"
        );
    } else {
        eosio::check(
            ext_i64 - exp_i64 >= MIN_CROSS_CHAIN_DELTA_SEC,
            "follower leg requires external_expires_at >= expires_at + 3600"
        );
    }

    swaps_table swaps(get_self(), get_self().value);
    auto by_id256 = swaps.get_index<"byswapid256"_n>();
    eosio::check(by_id256.find(swap_id_32b) == by_id256.end(), "duplicate swap_id_32b already exists");

    const uint64_t sid = ++cfg.total_swaps_opened;
    swaps.emplace(payer, [&](auto& row) {
        row.swap_id                = sid;
        row.swap_id_32b            = swap_id_32b;
        row.maker                  = maker;
        row.recipient              = recipient;
        row.amount_spx             = amount_spx;
        row.hashlock_sha256        = hashlock_sha256;
        row.adaptor_point_33b      = adaptor_point_33b;
        row.external_chain_tag     = external_chain_tag;
        row.external_address_or_tx = external_address_or_tx;
        row.expires_at             = eosio::time_point_sec(expires_at_sec);
        row.external_expires_at    = eosio::time_point_sec(external_expires_at);
        row.is_initiator           = is_initiator;
        row.revealed_secret_32b    = eosio::checksum256{};
        row.status                 = SWAP_STATUS_OPEN;
    });
    cfg_tbl.set(cfg, get_self());

    htlc_open_event ev{
        sid,
        swap_id_32b,
        maker,
        recipient,
        amount_spx,
        hashlock_sha256,
        adaptor_point_33b,
        external_chain_tag,
        eosio::time_point_sec(expires_at_sec),
        eosio::time_point_sec(external_expires_at),
        is_initiator
    };
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evhtlcopen"_n,
        ev
    ).send();
}

void sp8de_htlc_contract::on_transfer(
    eosio::name  from,
    eosio::name  to,
    eosio::asset quantity,
    std::string  memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }
    htlc_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de.htlc not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(get_first_receiver() == cfg.spx_token_contract, "unexpected token contract");
    eosio::check(!cfg.paused, "sp8de.htlc is paused");
    eosio::check(cfg.protocol_fee_bps == 0U, "protocol_fee_bps must be 0");
    eosio::check(memo.size() <= 512U, "memo exceeds 512 bytes");
    {
        symcfg2_singleton sc_tbl(get_self(), get_self().value);
        const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
        if (sc.migrated_to_spax) {
            eosio::check(quantity.symbol == SPAX_SYMBOL, "legacy 4,SPX deposits disabled after SPAX migration");
        }
    }
    eosio::check(
        quantity.is_valid() && (quantity.symbol == SPX_SYMBOL || quantity.symbol == SPAX_SYMBOL) &&
            quantity.amount >= MIN_SPX_SWAP_UNITS,
        "SPAX/SPX quantity must be >= 1.0000 SPAX/SPX"
    );

    const eosio::name ram_payer = get_self();
    if (memo == "htlc_deposit") {
        deposits_table deps(get_self(), get_self().value);
        auto d_it = deps.find(from.value);
        if (d_it == deps.end()) {
            deps.emplace(ram_payer, [&](auto& row) {
                row.owner       = from;
                row.balance_spx = quantity.amount;
            });
        } else {
            eosio::check(
                d_it->balance_spx <= INT64_MAX - quantity.amount,
                "htlc deposit balance_spx overflow"
            );
            deps.modify(d_it, eosio::same_payer, [&](auto& row) {
                row.balance_spx += quantity.amount;
            });
        }
        return;
    }

    // Direct atomic swap creation via transfer memo (mandatory non-zero ext_expires_at):
    // htlc_open:<swap_id_hex64>:<recipient>:<hashlock_hex64>:<timelock_sec>:<chain_tag>:<adaptor_pub33_hex66|none>:<ext_expires_at>[:<ext_addr_or_is_initiator>[:<is_initiator>]]
    eosio::check(memo.rfind("htlc_open:", 0U) == 0U, "expected memo htlc_deposit or htlc_open:...");
    const auto parts = split_colon(memo);
    eosio::check(
        parts.size() == 8U || parts.size() == 9U || parts.size() == 10U,
        "invalid htlc_open memo format (ext_expires_at required)"
    );

    const eosio::checksum256 swap_id_32b     = parse_hex64(parts[1U], "swap_id_hex64 must be 64 hex chars");
    const eosio::name        recipient       = parse_eosio_account_name(parts[2U]);
    const eosio::checksum256 hashlock_sha256 = parse_hex64(parts[3U], "hashlock_hex64 must be 64 hex chars");
    const uint64_t           timelock_u64    = parse_u64_decimal(parts[4U], "invalid timelock_sec");
    const uint64_t           chain_tag_u64   = parse_u64_decimal(parts[5U], "invalid chain_tag");
    eosio::check(timelock_u64 <= UINT32_MAX && chain_tag_u64 <= 255ULL, "htlc_open numeric parameter overflow");

    std::vector<uint8_t> adaptor_point_33b{};
    if (!parts[6U].empty() && parts[6U] != "none") {
        adaptor_point_33b = parse_hex_bytes(parts[6U], 33U, "adaptor_pub33_hex66 must be 66 hex chars");
    }

    const uint64_t ext_u64 = parse_u64_decimal(parts[7U], "invalid non-empty ext_expires_at");
    eosio::check(ext_u64 > 0ULL && ext_u64 <= UINT32_MAX, "ext_expires_at out of bounds");
    const uint32_t ext_expires_at = static_cast<uint32_t>(ext_u64);

    std::string ext_addr_or_tx{};
    bool        is_initiator = false;
    if (parts.size() == 9U) {
        if (!parse_initiator_flag(parts[8U], is_initiator)) {
            ext_addr_or_tx = parts[8U];
        }
    } else if (parts.size() == 10U) {
        ext_addr_or_tx = parts[8U];
        eosio::check(parse_initiator_flag(parts[9U], is_initiator), "invalid is_initiator flag in htlc_open memo");
    }

    create_swap_internal(
        cfg,
        cfg_tbl,
        ram_payer,
        from,
        swap_id_32b,
        recipient,
        quantity.amount,
        hashlock_sha256,
        adaptor_point_33b,
        static_cast<uint8_t>(chain_tag_u64),
        ext_addr_or_tx,
        static_cast<uint32_t>(timelock_u64),
        ext_expires_at,
        is_initiator
    );
}

void sp8de_htlc_contract::openswap(
    eosio::name          maker,
    eosio::checksum256   swap_id_32b,
    eosio::name          recipient,
    eosio::asset         quantity,
    eosio::checksum256   hashlock_sha256,
    std::vector<uint8_t> adaptor_point_33b,
    uint8_t              external_chain_tag,
    std::string          external_address_or_tx,
    uint32_t             timelock_sec,
    uint32_t             external_expires_at,
    bool                 is_initiator
) {
    require_auth(maker);
    htlc_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    {
        symcfg2_singleton sc_tbl(get_self(), get_self().value);
        const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
        if (sc.migrated_to_spax) {
            eosio::check(quantity.symbol == SPAX_SYMBOL, "legacy 4,SPX swaps disabled after SPAX migration");
        }
    }
    eosio::check(
        quantity.is_valid() && (quantity.symbol == SPX_SYMBOL || quantity.symbol == SPAX_SYMBOL) &&
            quantity.amount >= MIN_SPX_SWAP_UNITS,
        "SPAX/SPX quantity must be >= 1.0000 SPAX/SPX"
    );

    deposits_table deps(get_self(), get_self().value);
    auto d_it = deps.find(maker.value);
    eosio::check(d_it != deps.end() && d_it->balance_spx >= quantity.amount, "insufficient pre-deposited SPX balance");
    if (d_it->balance_spx == quantity.amount) {
        deps.erase(d_it);
    } else {
        deps.modify(d_it, eosio::same_payer, [&](auto& row) {
            row.balance_spx -= quantity.amount;
        });
    }

    create_swap_internal(
        cfg,
        cfg_tbl,
        maker,
        maker,
        swap_id_32b,
        recipient,
        quantity.amount,
        hashlock_sha256,
        adaptor_point_33b,
        external_chain_tag,
        external_address_or_tx,
        timelock_sec,
        external_expires_at,
        is_initiator
    );
}

void sp8de_htlc_contract::withdrawdep(
    eosio::name  owner,
    eosio::asset quantity
) {
    require_auth(owner);
    htlc_config_singleton cfg_tbl(get_self(), get_self().value);
    const auto cfg = cfg_tbl.get();
    eosio::check(cfg.protocol_fee_bps == 0U, "protocol_fee_bps must be 0");
    eosio::check(
        quantity.is_valid() && (quantity.symbol == SPX_SYMBOL || quantity.symbol == SPAX_SYMBOL) &&
            quantity.amount > 0LL,
        "invalid SPAX/SPX quantity"
    );

    deposits_table deps(get_self(), get_self().value);
    auto d_it = deps.find(owner.value);
    eosio::check(d_it != deps.end() && d_it->balance_spx >= quantity.amount, "insufficient deposit balance");
    if (d_it->balance_spx == quantity.amount) {
        deps.erase(d_it);
    } else {
        deps.modify(d_it, eosio::same_payer, [&](auto& row) {
            row.balance_spx -= quantity.amount;
        });
    }

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        token_transfer_args{get_self(), owner, quantity, "sp8de.htlc deposit withdrawal (0% fee)"}
    ).send();
}

void sp8de_htlc_contract::claimhtlc(
    eosio::name        claimer,
    eosio::checksum256 swap_id_32b,
    eosio::checksum256 preimage_32b
) {
    require_auth(claimer);
    htlc_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(cfg.protocol_fee_bps == 0U, "protocol_fee_bps must be 0");

    swaps_table swaps(get_self(), get_self().value);
    auto by_id256 = swaps.get_index<"byswapid256"_n>();
    auto sec_it   = by_id256.find(swap_id_32b);
    eosio::check(sec_it != by_id256.end(), "swap_id_32b not found");

    auto s_it = swaps.find(sec_it->swap_id);
    eosio::check(s_it != swaps.end() && s_it->status == SWAP_STATUS_OPEN, "swap is not open");
    eosio::check(now_utc_sec() < s_it->expires_at.sec_since_epoch(), "swap has already expired");
    eosio::check(s_it->adaptor_point_33b.empty(), "Schnorr adaptor swap cannot be claimed via claimhtlc");
    eosio::check(s_it->hashlock_sha256 != eosio::checksum256{}, "swap has no SHA-256 hashlock configured");

    const auto pre_bytes = preimage_32b.extract_as_byte_array();
    const eosio::checksum256 computed_hash = eosio::sha256(reinterpret_cast<const char*>(pre_bytes.data()), 32U);
    eosio::check(computed_hash == s_it->hashlock_sha256, "SHA-256 preimage mismatch");

    const uint64_t    sid        = s_it->swap_id;
    const eosio::name recipient  = s_it->recipient;
    const int64_t     payout_spx = s_it->amount_spx;

    swaps.modify(s_it, eosio::same_payer, [&](auto& row) {
        row.status              = SWAP_STATUS_CLAIMED;
        row.revealed_secret_32b = preimage_32b;
    });
    cfg.total_swaps_claimed += 1ULL;
    cfg_tbl.set(cfg, get_self());

    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::symbol core_sym = (sc.migrated_to_spax) ? SPAX_SYMBOL : SPX_SYMBOL;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        token_transfer_args{get_self(), recipient, eosio::asset(payout_spx, core_sym), "sp8de.htlc atomic swap claim (0% fee)"}
    ).send();

    htlc_claim_event ev{sid, swap_id_32b, claimer, recipient, payout_spx, preimage_32b, false};
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evhtlcclaim"_n,
        ev
    ).send();
}

void sp8de_htlc_contract::claimadaptor(
    eosio::name        claimer,
    eosio::checksum256 swap_id_32b,
    eosio::checksum256 adaptor_scalar_32b
) {
    require_auth(claimer);
    htlc_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(cfg.protocol_fee_bps == 0U, "protocol_fee_bps must be 0");

    swaps_table swaps(get_self(), get_self().value);
    auto by_id256 = swaps.get_index<"byswapid256"_n>();
    auto sec_it   = by_id256.find(swap_id_32b);
    eosio::check(sec_it != by_id256.end(), "swap_id_32b not found");

    auto s_it = swaps.find(sec_it->swap_id);
    eosio::check(s_it != swaps.end() && s_it->status == SWAP_STATUS_OPEN, "swap is not open");
    eosio::check(now_utc_sec() < s_it->expires_at.sec_since_epoch(), "swap has already expired");
    eosio::check(!s_it->adaptor_point_33b.empty(), "swap has no Schnorr adaptor point configured");
    eosio::check(s_it->hashlock_sha256 == eosio::checksum256{}, "XOR lock violation: non-zero hashlock on adaptor swap");

    eosio::check(
        sp8de_l1guardian::secp256k1::verify_scalar_mul_generator_compressed33(
            adaptor_scalar_32b, s_it->adaptor_point_33b
        ),
        "adaptor_scalar_32b * G != adaptor_point_33b on secp256k1"
    );

    const uint64_t    sid        = s_it->swap_id;
    const eosio::name recipient  = s_it->recipient;
    const int64_t     payout_spx = s_it->amount_spx;

    swaps.modify(s_it, eosio::same_payer, [&](auto& row) {
        row.status              = SWAP_STATUS_CLAIMED;
        row.revealed_secret_32b = adaptor_scalar_32b;
    });
    cfg.total_swaps_claimed += 1ULL;
    cfg_tbl.set(cfg, get_self());

    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::symbol core_sym = (sc.migrated_to_spax) ? SPAX_SYMBOL : SPX_SYMBOL;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        token_transfer_args{get_self(), recipient, eosio::asset(payout_spx, core_sym), "sp8de.htlc Schnorr adaptor swap claim (0% fee)"}
    ).send();

    htlc_claim_event ev{sid, swap_id_32b, claimer, recipient, payout_spx, adaptor_scalar_32b, true};
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evhtlcclaim"_n,
        ev
    ).send();
}

void sp8de_htlc_contract::refundhtlc(
    eosio::name        caller,
    eosio::checksum256 swap_id_32b
) {
    require_auth(caller);
    htlc_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(cfg.protocol_fee_bps == 0U, "protocol_fee_bps must be 0");

    swaps_table swaps(get_self(), get_self().value);
    auto by_id256 = swaps.get_index<"byswapid256"_n>();
    auto sec_it   = by_id256.find(swap_id_32b);
    eosio::check(sec_it != by_id256.end(), "swap_id_32b not found");

    auto s_it = swaps.find(sec_it->swap_id);
    eosio::check(s_it != swaps.end() && s_it->status == SWAP_STATUS_OPEN, "swap is not open");
    eosio::check(now_utc_sec() >= s_it->expires_at.sec_since_epoch(), "swap timelock has not expired yet");

    const uint64_t    sid        = s_it->swap_id;
    const eosio::name maker      = s_it->maker;
    const int64_t     refund_spx = s_it->amount_spx;

    swaps.modify(s_it, eosio::same_payer, [&](auto& row) {
        row.status = SWAP_STATUS_REFUNDED;
    });
    cfg.total_swaps_refunded += 1ULL;
    cfg_tbl.set(cfg, get_self());

    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::symbol core_sym = (sc.migrated_to_spax) ? SPAX_SYMBOL : SPX_SYMBOL;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        token_transfer_args{get_self(), maker, eosio::asset(refund_spx, core_sym), "sp8de.htlc expired swap refund (0% fee)"}
    ).send();

    htlc_refund_event ev{sid, swap_id_32b, caller, maker, refund_spx};
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evhtlcrefund"_n,
        ev
    ).send();
}

void sp8de_htlc_contract::evhtlcopen(htlc_open_event payload) {
    require_auth(get_self());
    require_recipient(payload.maker);
    require_recipient(payload.recipient);
}

void sp8de_htlc_contract::evhtlcclaim(htlc_claim_event payload) {
    require_auth(get_self());
    require_recipient(payload.claimer);
    require_recipient(payload.recipient);
}

void sp8de_htlc_contract::evhtlcrefund(htlc_refund_event payload) {
    require_auth(get_self());
    require_recipient(payload.maker);
}

void sp8de_htlc_contract::migratesym(eosio::name caller) {
    require_auth(caller);
    htlc_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "sp8de.htlc not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account || caller == get_self(), "migratesym requires admin authority");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    sc.migrated_to_spax   = true;
    sc.active_core_symbol = SPAX_SYMBOL;
    sc_tbl.set(sc, get_self());
}

} // namespace sp8de_htlc
