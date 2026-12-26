// SPDX-License-Identifier: Apache-2.0
// SP8DE Universal AI Agent Policy & Wallet Constitution Implementation (`agentguard.cpp`).

#include <type_traits>
#include <utility>

#include <agentguard/agentguard.hpp>

namespace sp8de_agentguard {

namespace {

inline void write_le16(uint8_t* dst, uint16_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
}

inline void write_le32(uint8_t* dst, uint32_t v) noexcept {
    for (size_t i = 0U; i < 4U; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (8U * i)) & 0xFFU);
    }
}

inline void write_le64(uint8_t* dst, uint64_t v) noexcept {
    for (size_t i = 0U; i < 8U; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (8U * i)) & 0xFFULL);
    }
}

inline void write_be32(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    dst[3] = static_cast<uint8_t>(v & 0xFFU);
}

inline void append_compact_size(std::vector<uint8_t>& buf, uint64_t n) {
    if (n < 0xFDULL) {
        buf.push_back(static_cast<uint8_t>(n));
    } else if (n <= 0xFFFFULL) {
        buf.push_back(0xFDU);
        uint8_t tmp[2] = {0U};
        write_le16(tmp, static_cast<uint16_t>(n));
        buf.insert(buf.end(), tmp, tmp + 2U);
    } else if (n <= 0xFFFFFFFFULL) {
        buf.push_back(0xFEU);
        uint8_t tmp[4] = {0U};
        write_le32(tmp, static_cast<uint32_t>(n));
        buf.insert(buf.end(), tmp, tmp + 4U);
    } else {
        buf.push_back(0xFFU);
        uint8_t tmp[8] = {0U};
        write_le64(tmp, n);
        buf.insert(buf.end(), tmp, tmp + 8U);
    }
}

inline uint32_t now_utc_sec() {
    return eosio::time_point_sec(eosio::current_time_point()).sec_since_epoch();
}

template <typename Perm, typename = void>
struct has_require_auth_perm_level : std::false_type {};

template <typename Perm>
struct has_require_auth_perm_level<
    Perm,
    std::void_t<decltype(eosio::require_auth(std::declval<const Perm&>()))>
> : std::true_type {};

template <typename Perm>
inline void require_permission_level_auth(const Perm& perm) {
    if constexpr (has_require_auth_perm_level<Perm>::value) {
        eosio::require_auth(perm);
    } else {
        eosio::require_auth(perm.actor);
        eosio::check(eosio::has_auth(perm.permission), "missing required permission level authority");
    }
}

} // namespace

eosio::checksum256 compute_target_leaf_sha256(
    uint8_t                     chain_tag,
    uint32_t                    selector_4b,
    const std::vector<uint8_t>& target_bytes
) {
    static constexpr char TAG[] = "SP8DE_TARGET_V1"; // 15 bytes
    std::vector<uint8_t> buf(15U + 1U + 4U + target_bytes.size(), 0U);
    std::memcpy(buf.data(), TAG, 15U);
    buf[15U] = chain_tag;
    write_be32(buf.data() + 16U, selector_4b);
    if (!target_bytes.empty()) {
        std::memcpy(buf.data() + 20U, target_bytes.data(), target_bytes.size());
    }
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

eosio::checksum256 compute_intent_signing_digest(
    const eosio::checksum256& chain_id,
    uint64_t                  agent_id,
    uint64_t                  intent_nonce,
    uint8_t                   chain_tag,
    uint64_t                  amount_units,
    const eosio::checksum256& target_leaf_hash,
    const eosio::checksum256& calldata_hash
) {
    static constexpr char TAG[] = "SP8DE_INTENT_V1"; // 15 bytes
    uint8_t buf[15U + 32U + 8U + 8U + 1U + 8U + 32U + 32U] = {0U};
    static_assert(sizeof(buf) == 136U, "SP8DE_INTENT_V1 preimage must be exact 136 bytes");
    std::memcpy(buf + 0U, TAG, 15U);
    const auto cid = chain_id.extract_as_byte_array();
    std::memcpy(buf + 15U, cid.data(), 32U);
    write_le64(buf + 47U, agent_id);
    write_le64(buf + 55U, intent_nonce);
    buf[63U] = chain_tag;
    write_le64(buf + 64U, amount_units);
    const auto tl = target_leaf_hash.extract_as_byte_array();
    std::memcpy(buf + 72U, tl.data(), 32U);
    const auto cd = calldata_hash.extract_as_byte_array();
    std::memcpy(buf + 104U, cd.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

eosio::checksum256 compute_bip341_tapsighash_default(
    uint32_t                         tx_version,
    uint32_t                         tx_locktime,
    const std::vector<utxo_prevout>& prevouts,
    const std::vector<utxo_txout>&   outputs,
    uint32_t                         spend_input_index
) {
    eosio::check(!prevouts.empty() && spend_input_index < prevouts.size(), "invalid BIP-341 prevouts or spend_input_index");
    eosio::check(!outputs.empty(), "invalid BIP-341 outputs");

    const size_t n_in = prevouts.size();
    std::vector<uint8_t> prevouts_buf(n_in * 36U, 0U);
    std::vector<uint8_t> amounts_buf(n_in * 8U, 0U);
    std::vector<uint8_t> scriptpubkeys_buf;
    scriptpubkeys_buf.reserve(n_in * 35U);
    std::vector<uint8_t> sequences_buf(n_in * 4U, 0U);

    for (size_t i = 0U; i < n_in; ++i) {
        const auto& p    = prevouts[i];
        const auto  txid = p.txid_le_32b.extract_as_byte_array();
        std::memcpy(prevouts_buf.data() + i * 36U, txid.data(), 32U);
        write_le32(prevouts_buf.data() + i * 36U + 32U, p.vout);

        write_le64(amounts_buf.data() + i * 8U, p.amount_sats);

        append_compact_size(scriptpubkeys_buf, static_cast<uint64_t>(p.script_pubkey.size()));
        if (!p.script_pubkey.empty()) {
            scriptpubkeys_buf.insert(scriptpubkeys_buf.end(), p.script_pubkey.begin(), p.script_pubkey.end());
        }

        write_le32(sequences_buf.data() + i * 4U, p.sequence);
    }

    std::vector<uint8_t> outputs_buf;
    outputs_buf.reserve(outputs.size() * 43U);
    for (const auto& o : outputs) {
        uint8_t amt_le[8] = {0U};
        write_le64(amt_le, o.amount_sats);
        outputs_buf.insert(outputs_buf.end(), amt_le, amt_le + 8U);
        append_compact_size(outputs_buf, static_cast<uint64_t>(o.script_pubkey.size()));
        if (!o.script_pubkey.empty()) {
            outputs_buf.insert(outputs_buf.end(), o.script_pubkey.begin(), o.script_pubkey.end());
        }
    }

    const auto sha_prevouts = eosio::sha256(
        reinterpret_cast<const char*>(prevouts_buf.data()),
        static_cast<uint32_t>(prevouts_buf.size())
    ).extract_as_byte_array();
    const auto sha_amounts = eosio::sha256(
        reinterpret_cast<const char*>(amounts_buf.data()),
        static_cast<uint32_t>(amounts_buf.size())
    ).extract_as_byte_array();
    const auto sha_scriptpubkeys = eosio::sha256(
        reinterpret_cast<const char*>(scriptpubkeys_buf.data()),
        static_cast<uint32_t>(scriptpubkeys_buf.size())
    ).extract_as_byte_array();
    const auto sha_sequences = eosio::sha256(
        reinterpret_cast<const char*>(sequences_buf.data()),
        static_cast<uint32_t>(sequences_buf.size())
    ).extract_as_byte_array();
    const auto sha_outputs = eosio::sha256(
        reinterpret_cast<const char*>(outputs_buf.data()),
        static_cast<uint32_t>(outputs_buf.size())
    ).extract_as_byte_array();

    static constexpr char TAP_TAG[] = "TapSighash"; // 10 bytes
    const auto tag_hash = eosio::sha256(TAP_TAG, 10U).extract_as_byte_array();

    // 64B tagged prefix + 175B BIP-341 SIGHASH_DEFAULT key-path SigMsg = 239 bytes
    uint8_t preimage[64U + 175U] = {0U};
    static_assert(sizeof(preimage) == 239U, "BIP-341 tagged TapSighash preimage must be exact 239 bytes");
    std::memcpy(preimage + 0U,  tag_hash.data(), 32U);
    std::memcpy(preimage + 32U, tag_hash.data(), 32U);

    uint8_t* sigmsg = preimage + 64U;
    sigmsg[0U] = 0x00U; // epoch = 0x00
    sigmsg[1U] = 0x00U; // hash_type = 0x00 (SIGHASH_DEFAULT)
    write_le32(sigmsg + 2U, tx_version);
    write_le32(sigmsg + 6U, tx_locktime);
    std::memcpy(sigmsg + 10U,  sha_prevouts.data(),      32U);
    std::memcpy(sigmsg + 42U,  sha_amounts.data(),       32U);
    std::memcpy(sigmsg + 74U,  sha_scriptpubkeys.data(), 32U);
    std::memcpy(sigmsg + 106U, sha_sequences.data(),     32U);
    std::memcpy(sigmsg + 138U, sha_outputs.data(),       32U);
    sigmsg[170U] = 0x00U; // spend_type = 0x00 (key-path, no annex)
    write_le32(sigmsg + 171U, spend_input_index);

    return eosio::sha256(reinterpret_cast<const char*>(preimage), sizeof(preimage));
}

eosio::checksum256 compute_rfc6962_leaf_sha256(const eosio::checksum256& leaf_32b) {
    uint8_t buf[33U] = {0U};
    buf[0U] = RFC6962_LEAF_DOMAIN_PREFIX;
    const auto lb = leaf_32b.extract_as_byte_array();
    std::memcpy(buf + 1U, lb.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

eosio::checksum256 compute_rfc6962_raw_leaf_sha256(const std::vector<uint8_t>& raw_leaf_preimage) {
    // CUST-LOW-01: Reject raw 64-byte leaf preimages that could collide with unprefixed 64B internal nodes!
    eosio::check(
        !raw_leaf_preimage.empty() && raw_leaf_preimage.size() != 64U,
        "raw 64-byte Merkle leaf preimages are rejected (CUST-LOW-01)"
    );
    std::vector<uint8_t> buf(1U + raw_leaf_preimage.size(), 0U);
    buf[0U] = RFC6962_LEAF_DOMAIN_PREFIX;
    std::memcpy(buf.data() + 1U, raw_leaf_preimage.data(), raw_leaf_preimage.size());
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

eosio::checksum256 compute_rfc6962_target_leaf_sha256(
    uint8_t                     chain_tag,
    uint32_t                    selector_4b,
    const std::vector<uint8_t>& target_bytes
) {
    static constexpr char TAG[] = "SP8DE_TARGET_V1"; // 15 bytes
    std::vector<uint8_t> buf(1U + 15U + 1U + 4U + target_bytes.size(), 0U);
    buf[0U] = RFC6962_LEAF_DOMAIN_PREFIX;
    std::memcpy(buf.data() + 1U, TAG, 15U);
    buf[16U] = chain_tag;
    write_be32(buf.data() + 17U, selector_4b);
    if (!target_bytes.empty()) {
        std::memcpy(buf.data() + 21U, target_bytes.data(), target_bytes.size());
    }
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

eosio::checksum256 compute_rfc6962_sorted_node_sha256(
    const eosio::checksum256& a,
    const eosio::checksum256& b
) {
    const auto ab = a.extract_as_byte_array();
    const auto bb = b.extract_as_byte_array();
    uint8_t node_buf[65U] = {0U};
    node_buf[0U] = RFC6962_NODE_DOMAIN_PREFIX;
    if (ab <= bb) {
        std::memcpy(node_buf + 1U,  ab.data(), 32U);
        std::memcpy(node_buf + 33U, bb.data(), 32U);
    } else {
        std::memcpy(node_buf + 1U,  bb.data(), 32U);
        std::memcpy(node_buf + 33U, ab.data(), 32U);
    }
    return eosio::sha256(reinterpret_cast<const char*>(node_buf), sizeof(node_buf));
}

bool verify_rfc6962_sorted_sha256_merkle_proof(
    const eosio::checksum256&              leaf,
    const std::vector<eosio::checksum256>& proof,
    const eosio::checksum256&              expected_root,
    bool                                   leaf_already_prefixed
) {
    if (proof.size() > 32U || expected_root == eosio::checksum256{}) {
        return false;
    }
    eosio::checksum256 cur = leaf_already_prefixed ? leaf : compute_rfc6962_leaf_sha256(leaf);
    for (const auto& sib_cs : proof) {
        if (sib_cs == eosio::checksum256{}) {
            return false;
        }
        cur = compute_rfc6962_sorted_node_sha256(cur, sib_cs);
    }
    return cur == expected_root;
}

namespace {

bool verify_legacy_unprefixed_sorted_merkle_proof(
    const eosio::checksum256&              leaf,
    const std::vector<eosio::checksum256>& proof,
    const eosio::checksum256&              expected_root
) {
    if (proof.size() > 32U || expected_root == eosio::checksum256{}) {
        return false;
    }
    auto cur = leaf.extract_as_byte_array();
    for (const auto& sib_cs : proof) {
        if (sib_cs == eosio::checksum256{}) {
            return false;
        }
        const auto sib = sib_cs.extract_as_byte_array();
        uint8_t pair_buf[64U] = {0U};
        if (cur <= sib) {
            std::memcpy(pair_buf + 0U,  cur.data(), 32U);
            std::memcpy(pair_buf + 32U, sib.data(), 32U);
        } else {
            std::memcpy(pair_buf + 0U,  sib.data(), 32U);
            std::memcpy(pair_buf + 32U, cur.data(), 32U);
        }
        cur = eosio::sha256(reinterpret_cast<const char*>(pair_buf), 64U).extract_as_byte_array();
    }
    return eosio::checksum256(cur) == expected_root;
}

} // namespace

bool verify_sorted_sha256_merkle_proof(
    const eosio::checksum256&              leaf,
    const std::vector<eosio::checksum256>& proof,
    const eosio::checksum256&              expected_root
) {
    if (verify_rfc6962_sorted_sha256_merkle_proof(leaf, proof, expected_root, false)) {
        return true;
    }
    if (!proof.empty() && verify_rfc6962_sorted_sha256_merkle_proof(leaf, proof, expected_root, true)) {
        return true;
    }
    return verify_legacy_unprefixed_sorted_merkle_proof(leaf, proof, expected_root);
}

bool verify_target_allowlist_merkle_proof(
    uint8_t                                chain_tag,
    uint32_t                               selector_4b,
    const std::vector<uint8_t>&            target_bytes,
    const eosio::checksum256&              target_leaf_v1,
    const std::vector<eosio::checksum256>& proof,
    const eosio::checksum256&              expected_root
) {
    // 1. Preferred RFC 6962 `0x00` leaf / `0x01` internal node trees (wrapped 32B target_leaf or 0x00-prefixed target leaf)
    if (verify_rfc6962_sorted_sha256_merkle_proof(target_leaf_v1, proof, expected_root, false)) {
        return true;
    }
    const eosio::checksum256 rfc_target_leaf =
        compute_rfc6962_target_leaf_sha256(chain_tag, selector_4b, target_bytes);
    if (verify_rfc6962_sorted_sha256_merkle_proof(rfc_target_leaf, proof, expected_root, true)) {
        return true;
    }
    // 2. CUST-LOW-01: Reject raw 64-byte leaf preimages (`15 + 1 + 4 + 44 == 64B`) in unprefixed legacy mode!
    if ((20U + target_bytes.size()) == 64U) {
        return false;
    }
    return verify_legacy_unprefixed_sorted_merkle_proof(target_leaf_v1, proof, expected_root);
}

void agentguard_contract::init(
    eosio::name        admin_account,
    eosio::checksum256 chain_id,
    uint32_t           recovery_delay_sec
) {
    guard_config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "agentguard already initialized");
    eosio::check(has_auth(get_self()) || has_auth(admin_account), "missing init authority");
    eosio::check(eosio::is_account(admin_account), "admin_account does not exist");
    eosio::check(recovery_delay_sec >= 86400U && recovery_delay_sec <= 2592000U, "recovery_delay_sec must be 1d..30d");

    guard_config cfg{};
    cfg.admin_account      = admin_account;
    cfg.chain_id           = chain_id;
    cfg.recovery_delay_sec = recovery_delay_sec;
    cfg.next_agent_id      = 1ULL;
    cfg.next_intent_id     = 1ULL;
    cfg.paused             = false;
    cfg_tbl.set(cfg, get_self());
}

void agentguard_contract::setpause(
    eosio::name admin,
    bool        paused
) {
    require_auth(admin);
    guard_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can toggle pause");
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void agentguard_contract::queuecfg(
    eosio::name admin,
    eosio::name new_admin_account,
    uint32_t    recovery_delay_sec,
    uint32_t    timelock_sec
) {
    require_auth(admin);
    guard_config_singleton cfg_tbl(get_self(), get_self().value);
    const auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can queue governance update");
    eosio::check(timelock_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock_sec must be >= 172800 (48h)");
    eosio::check(eosio::is_account(new_admin_account), "new_admin_account does not exist");
    eosio::check(recovery_delay_sec >= 86400U && recovery_delay_sec <= 2592000U, "recovery_delay_sec must be 1d..30d");

    const uint64_t unlock_u64 = static_cast<uint64_t>(now_utc_sec()) + static_cast<uint64_t>(timelock_sec);
    eosio::check(unlock_u64 <= static_cast<uint64_t>(UINT32_MAX), "unlock_at timestamp overflow");

    guard_pending_cfg_singleton pcfg_tbl(get_self(), get_self().value);
    guard_pending_cfg p{};
    p.active             = true;
    p.admin_account      = new_admin_account;
    p.recovery_delay_sec = recovery_delay_sec;
    p.unlock_at          = eosio::time_point_sec(static_cast<uint32_t>(unlock_u64));
    pcfg_tbl.set(p, admin);
}

void agentguard_contract::execcfg(eosio::name admin) {
    require_auth(admin);
    guard_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can execute queued config");

    guard_pending_cfg_singleton pcfg_tbl(get_self(), get_self().value);
    eosio::check(pcfg_tbl.exists(), "no pending governance config");
    auto p = pcfg_tbl.get();
    eosio::check(p.active, "no active pending governance config");
    eosio::check(now_utc_sec() >= p.unlock_at.sec_since_epoch(), "governance timelock still active");

    cfg.admin_account      = p.admin_account;
    cfg.recovery_delay_sec = p.recovery_delay_sec;
    cfg_tbl.set(cfg, get_self());

    p.active = false;
    pcfg_tbl.set(p, admin);
}

void agentguard_contract::cancelcfg(eosio::name admin) {
    require_auth(admin);
    guard_config_singleton cfg_tbl(get_self(), get_self().value);
    const auto cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account, "only admin_account can cancel queued config");

    guard_pending_cfg_singleton pcfg_tbl(get_self(), get_self().value);
    eosio::check(pcfg_tbl.exists(), "no pending governance config");
    auto p = pcfg_tbl.get();
    eosio::check(p.active, "no active pending governance config");
    p.active = false;
    pcfg_tbl.set(p, admin);
}

void agentguard_contract::pruneintents(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 64U, "max_rows must be in 1..64");

    const uint32_t now_s = now_utc_sec();
    intent_log_table ilog(get_self(), get_self().value);
    uint32_t pruned = 0U;
    auto it = ilog.begin();
    while (it != ilog.end() && pruned < max_rows) {
        if (static_cast<uint64_t>(now_s) >=
            static_cast<uint64_t>(it->approved_at.sec_since_epoch()) + static_cast<uint64_t>(INTENT_RETENTION_SEC)) {
            it = ilog.erase(it);
            ++pruned;
        } else {
            break;
        }
    }
    eosio::check(pruned > 0U, "no expired intentlog rows eligible for pruning");
}

void agentguard_contract::regagent(
    eosio::name          owner,
    eosio::public_key    enclave_p256_pubkey,
    std::vector<uint8_t> eth_smart_account_20b,
    eosio::checksum256   btc_taproot_xonly_32b
) {
    require_permission_level_auth(eosio::permission_level{owner, "active"_n});
    guard_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "agentguard is paused");
    eosio::check(
        eth_smart_account_20b.empty() || eth_smart_account_20b.size() == 20U,
        "eth_smart_account_20b must be empty or exact 20-byte EVM address"
    );

    const uint64_t aid = cfg.next_agent_id++;
    agent_wallets_table wallets(get_self(), get_self().value);
    wallets.emplace(owner, [&](auto& row) {
        row.agent_id              = aid;
        row.owner_account         = owner;
        row.enclave_p256_pubkey   = enclave_p256_pubkey;
        row.eth_smart_account_20b = eth_smart_account_20b;
        row.btc_taproot_xonly_32b = btc_taproot_xonly_32b;
        row.last_intent_nonce     = 0ULL;
        row.status                = static_cast<uint8_t>(agent_status::ACTIVE);
    });
    cfg_tbl.set(cfg, get_self());
}

void agentguard_contract::setpolicy(
    eosio::name        owner,
    uint64_t           agent_id,
    uint64_t           max_tx_units,
    uint64_t           max_epoch_units,
    uint32_t           epoch_duration_sec,
    uint16_t           velocity_max_per_min,
    uint8_t            allowed_chains_mask,
    eosio::checksum256 allowed_targets_root
) {
    // CUST-03: Require at least `@active` (`@spade.play` can NEVER modify agent policies)
    require_permission_level_auth(eosio::permission_level{owner, "active"_n});
    agent_wallets_table wallets(get_self(), get_self().value);
    auto w_it = wallets.find(agent_id);
    eosio::check(w_it != wallets.end() && w_it->owner_account == owner, "agent owner mismatch");
    eosio::check(w_it->status != static_cast<uint8_t>(agent_status::REVOKED), "agent is permanently revoked");
    eosio::check(max_tx_units > 0ULL && max_epoch_units >= max_tx_units, "invalid spend cap bounds");
    // CUST-04: Bound `epoch_duration_sec` to `[60, 31536000]` (1 min .. 365 days)
    eosio::check(
        epoch_duration_sec >= 60U && epoch_duration_sec <= MAX_EPOCH_DURATION_SEC && velocity_max_per_min >= 1U,
        "invalid epoch or velocity cap"
    );
    eosio::check(
        (allowed_chains_mask & CHAIN_MASK_ALL) != 0U &&
        (allowed_chains_mask & static_cast<uint8_t>(~CHAIN_MASK_ALL)) == 0U,
        "allowed_chains_mask must select valid chain bits (0x01..0x0F)"
    );

    agent_policies_table policies(get_self(), get_self().value);
    auto p_it = policies.find(agent_id);
    const uint32_t now_s = now_utc_sec();
    if (p_it == policies.end()) {
        eosio::check(
            w_it->recovery_unlock_at.sec_since_epoch() == 0U,
            "cannot initialize policy while cold @owner recovery is pending"
        );
        policies.emplace(owner, [&](auto& row) {
            row.agent_id             = agent_id;
            row.max_tx_units         = max_tx_units;
            row.max_epoch_units      = max_epoch_units;
            row.epoch_duration_sec   = epoch_duration_sec;
            row.epoch_start_sec      = now_s;
            row.epoch_spent_units    = 0ULL;
            row.velocity_max_per_min = velocity_max_per_min;
            row.window_min_sec       = now_s;
            row.window_tx_count      = 0U;
            row.allowed_chains_mask  = allowed_chains_mask;
            row.allowed_targets_root = allowed_targets_root;
        });
    } else {
        // CUST-03: Instant tightening allowed with `@active`; ANY loosening of caps/velocity/chains/roots
        // (or any policy edit during pending cold recovery) strictly requires cold `@owner`!
        const bool is_loosening =
            (max_tx_units > p_it->max_tx_units) ||
            (max_epoch_units > p_it->max_epoch_units) ||
            (epoch_duration_sec < p_it->epoch_duration_sec) ||
            (velocity_max_per_min > p_it->velocity_max_per_min) ||
            ((allowed_chains_mask & static_cast<uint8_t>(~p_it->allowed_chains_mask)) != 0U) ||
            (allowed_targets_root != p_it->allowed_targets_root) ||
            (w_it->recovery_unlock_at.sec_since_epoch() != 0U);
        if (is_loosening) {
            require_permission_level_auth(eosio::permission_level{owner, "owner"_n});
        }
        policies.modify(p_it, eosio::same_payer, [&](auto& row) {
            row.max_tx_units         = max_tx_units;
            row.max_epoch_units      = max_epoch_units;
            row.epoch_duration_sec   = epoch_duration_sec;
            row.velocity_max_per_min = velocity_max_per_min;
            row.allowed_chains_mask  = allowed_chains_mask;
            row.allowed_targets_root = allowed_targets_root;
        });
    }
}

void agentguard_contract::authintent(
    eosio::name                     caller,
    uint64_t                        agent_id,
    uint64_t                        intent_nonce,
    uint8_t                         chain_tag,
    uint64_t                        amount_units,
    std::vector<uint8_t>            target_bytes,
    uint32_t                        selector_4b,
    eosio::checksum256              calldata_hash,
    std::vector<eosio::checksum256> merkle_proof,
    eosio::signature                enclave_sig
) {
    require_auth(caller);
    guard_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "agentguard is globally paused");

    agent_wallets_table wallets(get_self(), get_self().value);
    auto w_it = wallets.find(agent_id);
    eosio::check(w_it != wallets.end(), "agent_id not registered");
    eosio::check(w_it->status == static_cast<uint8_t>(agent_status::ACTIVE), "agent wallet is paused or revoked");
    eosio::check(intent_nonce == w_it->last_intent_nonce + 1ULL, "non-monotonic intent_nonce");
    eosio::check(chain_tag <= CHAIN_TAG_LTC, "unsupported chain_tag");
    eosio::check(amount_units > 0ULL, "amount_units must be > 0");
    eosio::check(!target_bytes.empty() && target_bytes.size() <= 64U, "invalid target_bytes length");
    if (chain_tag == CHAIN_TAG_BTC || chain_tag == CHAIN_TAG_LTC) {
        eosio::check(
            w_it->btc_taproot_xonly_32b == eosio::checksum256{},
            "Taproot-configured agent wallet must use authutxoint for deterministic BIP-341 TapSighash verification"
        );
        eosio::check(calldata_hash != eosio::checksum256{}, "BTC/LTC intent must bind non-zero Taproot sighash in calldata_hash");
    }

    eosio::check(
        selector_4b != BANNED_SELECTOR_SET_APPROVAL_FOR_ALL,
        "setApprovalForAll is forbidden for autonomous AI agents"
    );
    eosio::check(
        selector_4b != BANNED_SELECTOR_PERMIT2_APPROVE,
        "Permit2 unbounded approve (0x87517c45) is forbidden for autonomous AI agents"
    );

    agent_policies_table policies(get_self(), get_self().value);
    auto p_it = policies.find(agent_id);
    eosio::check(p_it != policies.end(), "agent policy not configured");
    const uint8_t chain_bit = static_cast<uint8_t>(1U << chain_tag);
    eosio::check((p_it->allowed_chains_mask & chain_bit) != 0U, "chain_tag disallowed by agent policy");
    eosio::check(amount_units <= p_it->max_tx_units, "intent exceeds max_tx_units policy cap");

    const uint32_t now_s = now_utc_sec();
    uint32_t ep_start    = p_it->epoch_start_sec;
    uint64_t ep_spent    = p_it->epoch_spent_units;
    if (static_cast<uint64_t>(now_s) >=
        static_cast<uint64_t>(ep_start) + static_cast<uint64_t>(p_it->epoch_duration_sec)) {
        ep_start = now_s;
        ep_spent = 0ULL;
    }
    eosio::check(
        ep_spent <= p_it->max_epoch_units && amount_units <= (p_it->max_epoch_units - ep_spent),
        "intent exceeds rolling epoch spend cap"
    );

    uint32_t win_start = p_it->window_min_sec;
    uint16_t win_cnt   = p_it->window_tx_count;
    if (static_cast<uint64_t>(now_s) >= static_cast<uint64_t>(win_start) + 60ULL) {
        win_start = now_s;
        win_cnt   = 0U;
    }
    eosio::check(win_cnt < p_it->velocity_max_per_min, "velocity circuit breaker triggered: too many intents/min");

    const eosio::checksum256 target_leaf = compute_target_leaf_sha256(chain_tag, selector_4b, target_bytes);
    eosio::check(
        verify_target_allowlist_merkle_proof(
            chain_tag, selector_4b, target_bytes, target_leaf, merkle_proof, p_it->allowed_targets_root
        ),
        "target address or contract selector not in allowed_targets_root"
    );

    const eosio::checksum256 intent_digest = compute_intent_signing_digest(
        cfg.chain_id, agent_id, intent_nonce, chain_tag, amount_units, target_leaf, calldata_hash
    );
    paradice::ristretto::verify_low_s_r1_signature(intent_digest, enclave_sig, w_it->enclave_p256_pubkey);

    wallets.modify(w_it, eosio::same_payer, [&](auto& row) {
        row.last_intent_nonce = intent_nonce;
    });
    policies.modify(p_it, eosio::same_payer, [&](auto& row) {
        row.epoch_start_sec   = ep_start;
        row.epoch_spent_units = ep_spent + amount_units;
        row.window_min_sec    = win_start;
        row.window_tx_count   = static_cast<uint16_t>(win_cnt + 1U);
    });

    const uint64_t iid = cfg.next_intent_id++;
    intent_log_table ilog(get_self(), get_self().value);
    ilog.emplace(caller, [&](auto& row) {
        row.intent_id     = iid;
        row.agent_id      = agent_id;
        row.intent_nonce  = intent_nonce;
        row.chain_tag     = chain_tag;
        row.amount_units  = amount_units;
        row.target_digest = target_leaf;
        row.calldata_hash = calldata_hash;
        row.intent_hash   = intent_digest;
        row.approved_at   = eosio::time_point_sec(now_s);
    });
    cfg_tbl.set(cfg, get_self());

    intent_approved_event ev{iid, agent_id, intent_nonce, chain_tag, amount_units, calldata_hash, intent_digest};
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evintentok"_n,
        ev
    ).send();
}

void agentguard_contract::authutxoint(
    eosio::name                     caller,
    uint64_t                        agent_id,
    uint64_t                        intent_nonce,
    uint8_t                         chain_tag,
    uint32_t                        tx_version,
    uint32_t                        tx_locktime,
    uint32_t                        spend_input_index,
    std::vector<utxo_prevout>       prevouts,
    std::vector<utxo_txout>         outputs,
    std::vector<eosio::checksum256> merkle_proof,
    eosio::signature                enclave_sig
) {
    require_auth(caller);
    guard_config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "agentguard is globally paused");

    agent_wallets_table wallets(get_self(), get_self().value);
    auto w_it = wallets.find(agent_id);
    eosio::check(w_it != wallets.end(), "agent_id not registered");
    eosio::check(w_it->status == static_cast<uint8_t>(agent_status::ACTIVE), "agent wallet is paused or revoked");
    eosio::check(intent_nonce == w_it->last_intent_nonce + 1ULL, "non-monotonic intent_nonce");
    eosio::check(
        chain_tag == CHAIN_TAG_BTC || chain_tag == CHAIN_TAG_LTC,
        "authutxoint requires chain_tag == BTC (2) or LTC (3)"
    );
    eosio::check(
        w_it->btc_taproot_xonly_32b != eosio::checksum256{},
        "agent wallet has no configured btc_taproot_xonly_32b"
    );
    eosio::check(!prevouts.empty() && prevouts.size() <= 64U, "invalid prevouts count");
    eosio::check(spend_input_index < prevouts.size(), "spend_input_index out of bounds");
    eosio::check(!outputs.empty() && outputs.size() <= 64U, "invalid outputs count");

    agent_policies_table policies(get_self(), get_self().value);
    auto p_it = policies.find(agent_id);
    eosio::check(p_it != policies.end(), "agent policy not configured");
    const uint8_t chain_bit = static_cast<uint8_t>(1U << chain_tag);
    eosio::check((p_it->allowed_chains_mask & chain_bit) != 0U, "chain_tag disallowed by agent policy");

    // Canonical self-vault Taproot P2TR scriptPubKey: OP_1 (0x51) || PUSH32 (0x20) || btc_taproot_xonly_32b
    std::vector<uint8_t> self_p2tr_34b(34U, 0U);
    self_p2tr_34b[0U] = 0x51U;
    self_p2tr_34b[1U] = 0x20U;
    const auto xonly_arr = w_it->btc_taproot_xonly_32b.extract_as_byte_array();
    std::memcpy(self_p2tr_34b.data() + 2U, xonly_arr.data(), 32U);

    __uint128_t sum_in = 0U;
    for (const auto& p : prevouts) {
        eosio::check(p.amount_sats > 0ULL, "prevout amount_sats must be > 0");
        eosio::check(!p.script_pubkey.empty() && p.script_pubkey.size() <= 128U, "invalid prevout script_pubkey");
        sum_in += static_cast<__uint128_t>(p.amount_sats);
    }

    __uint128_t          sum_out               = 0U;
    __uint128_t          non_change_sats       = 0U;
    bool                 has_recipient_output  = false;
    std::vector<uint8_t> recipient_script_pubkey{};

    for (const auto& o : outputs) {
        eosio::check(o.amount_sats > 0ULL, "output amount_sats must be > 0");
        eosio::check(!o.script_pubkey.empty() && o.script_pubkey.size() <= 128U, "invalid output script_pubkey");
        sum_out += static_cast<__uint128_t>(o.amount_sats);
        if (o.script_pubkey != self_p2tr_34b) {
            if (!has_recipient_output) {
                has_recipient_output    = true;
                recipient_script_pubkey = o.script_pubkey;
            } else {
                eosio::check(
                    o.script_pubkey == recipient_script_pubkey,
                    "all non-change UTXO outputs must target the single allowlisted recipient_script_pubkey"
                );
            }
            non_change_sats += static_cast<__uint128_t>(o.amount_sats);
        }
    }

    eosio::check(sum_in > 0U && sum_in >= sum_out, "UTXO sum_in must be >= sum_out");
    eosio::check(has_recipient_output && !recipient_script_pubkey.empty(), "UTXO transaction requires a non-change recipient output");

    const __uint128_t miner_fee_128     = sum_in - sum_out;
    const __uint128_t total_outflow_128 = non_change_sats + miner_fee_128;
    eosio::check(
        total_outflow_128 > 0U && total_outflow_128 <= static_cast<__uint128_t>(UINT64_MAX),
        "UTXO total_outflow_sats overflow"
    );
    const uint64_t total_outflow_sats = static_cast<uint64_t>(total_outflow_128);
    eosio::check(total_outflow_sats <= p_it->max_tx_units, "UTXO total_outflow_sats (recipient + miner fee) exceeds max_tx_units");

    const uint32_t now_s = now_utc_sec();
    uint32_t ep_start    = p_it->epoch_start_sec;
    uint64_t ep_spent    = p_it->epoch_spent_units;
    if (static_cast<uint64_t>(now_s) >=
        static_cast<uint64_t>(ep_start) + static_cast<uint64_t>(p_it->epoch_duration_sec)) {
        ep_start = now_s;
        ep_spent = 0ULL;
    }
    eosio::check(
        ep_spent <= p_it->max_epoch_units && total_outflow_sats <= (p_it->max_epoch_units - ep_spent),
        "UTXO total_outflow_sats exceeds rolling epoch spend cap"
    );

    uint32_t win_start = p_it->window_min_sec;
    uint16_t win_cnt   = p_it->window_tx_count;
    if (static_cast<uint64_t>(now_s) >= static_cast<uint64_t>(win_start) + 60ULL) {
        win_start = now_s;
        win_cnt   = 0U;
    }
    eosio::check(win_cnt < p_it->velocity_max_per_min, "velocity circuit breaker triggered: too many intents/min");

    // Verify recipient_script_pubkey against `allowed_targets_root`
    const eosio::checksum256 target_leaf = compute_target_leaf_sha256(chain_tag, 0U, recipient_script_pubkey);
    eosio::check(
        verify_target_allowlist_merkle_proof(
            chain_tag, 0U, recipient_script_pubkey, target_leaf, merkle_proof, p_it->allowed_targets_root
        ),
        "UTXO recipient_script_pubkey not in allowed_targets_root"
    );

    // Deterministically recompute BIP-341 TapSighash (`SIGHASH_DEFAULT`) on-chain
    const eosio::checksum256 computed_sighash = compute_bip341_tapsighash_default(
        tx_version, tx_locktime, prevouts, outputs, spend_input_index
    );

    // Verify local hardware enclave low-S P-256 signature bound to `total_outflow_sats` & `computed_sighash`
    const eosio::checksum256 intent_digest = compute_intent_signing_digest(
        cfg.chain_id, agent_id, intent_nonce, chain_tag, total_outflow_sats, target_leaf, computed_sighash
    );
    paradice::ristretto::verify_low_s_r1_signature(intent_digest, enclave_sig, w_it->enclave_p256_pubkey);

    wallets.modify(w_it, eosio::same_payer, [&](auto& row) {
        row.last_intent_nonce = intent_nonce;
    });
    policies.modify(p_it, eosio::same_payer, [&](auto& row) {
        row.epoch_start_sec   = ep_start;
        row.epoch_spent_units = ep_spent + total_outflow_sats;
        row.window_min_sec    = win_start;
        row.window_tx_count   = static_cast<uint16_t>(win_cnt + 1U);
    });

    const uint64_t iid = cfg.next_intent_id++;
    intent_log_table ilog(get_self(), get_self().value);
    ilog.emplace(caller, [&](auto& row) {
        row.intent_id     = iid;
        row.agent_id      = agent_id;
        row.intent_nonce  = intent_nonce;
        row.chain_tag     = chain_tag;
        row.amount_units  = total_outflow_sats;
        row.target_digest = target_leaf;
        row.calldata_hash = computed_sighash;
        row.intent_hash   = intent_digest;
        row.approved_at   = eosio::time_point_sec(now_s);
    });
    cfg_tbl.set(cfg, get_self());

    intent_approved_event ev{iid, agent_id, intent_nonce, chain_tag, total_outflow_sats, computed_sighash, intent_digest};
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        "evintentok"_n,
        ev
    ).send();
}

void agentguard_contract::pauseagent(
    eosio::name actor,
    uint64_t    agent_id,
    bool        paused
) {
    require_auth(actor);
    guard_config_singleton cfg_tbl(get_self(), get_self().value);
    const auto cfg = cfg_tbl.get();

    agent_wallets_table wallets(get_self(), get_self().value);
    auto w_it = wallets.find(agent_id);
    eosio::check(w_it != wallets.end(), "agent_id not found");
    eosio::check(
        actor == w_it->owner_account || actor == cfg.admin_account,
        "only owner_account or admin_account can pause/unpause agent"
    );
    eosio::check(w_it->status != static_cast<uint8_t>(agent_status::REVOKED), "agent is permanently revoked");
    if (!paused) {
        // CUST-03: Unpausing strictly requires cold `owner@owner` AND zero pending recovery!
        eosio::check(actor == w_it->owner_account, "only owner_account can unpause agent wallet");
        eosio::check(
            w_it->recovery_unlock_at.sec_since_epoch() == 0U,
            "cannot unpause agent wallet while cold @owner recovery is pending"
        );
        require_permission_level_auth(eosio::permission_level{w_it->owner_account, "owner"_n});
    }

    wallets.modify(w_it, eosio::same_payer, [&](auto& row) {
        row.status = paused
            ? static_cast<uint8_t>(agent_status::PAUSED)
            : static_cast<uint8_t>(agent_status::ACTIVE);
    });
}

void agentguard_contract::initrecover(
    eosio::name       owner,
    uint64_t          agent_id,
    eosio::public_key new_enclave_pubkey
) {
    require_permission_level_auth(eosio::permission_level{owner, "owner"_n});
    guard_config_singleton cfg_tbl(get_self(), get_self().value);
    const auto cfg = cfg_tbl.get();

    agent_wallets_table wallets(get_self(), get_self().value);
    auto w_it = wallets.find(agent_id);
    eosio::check(w_it != wallets.end() && w_it->owner_account == owner, "agent owner mismatch");
    eosio::check(w_it->status != static_cast<uint8_t>(agent_status::REVOKED), "agent is permanently revoked");
    eosio::check(new_enclave_pubkey != w_it->enclave_p256_pubkey, "new_enclave_pubkey must differ");

    // CUST-04: Widen timestamp addition to uint64_t
    const uint64_t unlock_at_64 = static_cast<uint64_t>(now_utc_sec()) + static_cast<uint64_t>(cfg.recovery_delay_sec);
    eosio::check(unlock_at_64 <= static_cast<uint64_t>(UINT32_MAX), "recovery_unlock_at timestamp overflow");
    const uint32_t unlock_at = static_cast<uint32_t>(unlock_at_64);
    wallets.modify(w_it, eosio::same_payer, [&](auto& row) {
        row.status                  = static_cast<uint8_t>(agent_status::PAUSED);
        row.pending_recovery_pubkey = new_enclave_pubkey;
        row.recovery_unlock_at      = eosio::time_point_sec(unlock_at);
    });
}

void agentguard_contract::execrecover(
    eosio::name owner,
    uint64_t    agent_id
) {
    // CUST-03: Require cold `owner@owner` on `execrecover`
    require_permission_level_auth(eosio::permission_level{owner, "owner"_n});
    agent_wallets_table wallets(get_self(), get_self().value);
    auto w_it = wallets.find(agent_id);
    eosio::check(w_it != wallets.end() && w_it->owner_account == owner, "agent owner mismatch");
    eosio::check(w_it->recovery_unlock_at.sec_since_epoch() > 0U, "no pending recovery");
    eosio::check(now_utc_sec() >= w_it->recovery_unlock_at.sec_since_epoch(), "recovery timelock still active");

    wallets.modify(w_it, eosio::same_payer, [&](auto& row) {
        row.enclave_p256_pubkey     = row.pending_recovery_pubkey;
        row.pending_recovery_pubkey = eosio::public_key{};
        row.recovery_unlock_at      = eosio::time_point_sec(0U);
        row.status                  = static_cast<uint8_t>(agent_status::ACTIVE);
    });
}

void agentguard_contract::evintentok(intent_approved_event /*payload*/) {
    require_auth(get_self());
}

} // namespace sp8de_agentguard
