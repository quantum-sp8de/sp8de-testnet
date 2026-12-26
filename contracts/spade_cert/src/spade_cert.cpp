// SPDX-License-Identifier: Apache-2.0
// SP8DE Spin #4 `spade.cert` Smart Contract Implementation (`spade_cert.cpp`).
// Remediates PQC-01..09:
//   - PQC-01: Token-backed `caescrow` table; strict `setsymbol`-only bond symbol updates;
//             atomic escrow debit on `regcorpca`; rejection of unattributed transfers.
//   - PQC-02/03: Epoch-scoped WOTS+ leaf subtrees (`max_epoch_uses + 1` leaves reserving leaf
//             `max_epoch_uses` for `rotatering`), domain-separated `SP8DE_QRING_VERIFY_V1` &
//             `SP8DE_QRING_ROTATE_V1` (bound to `contract_self`), `account.value` mixed into
//             WOTS+ `pub_seed`, and per-call + per-epoch WOTS+ leaf anti-duplication.
//   - PQC-04..09: One-shot `init`, mutual workload consent + `quarantined_by_admin` protection,
//             cascading CA `quarantine` / `slashca`, `unquarantine`, CA-scoped `certbatches` +
//             `revokebatch`, cross-contract `qrandom.para::beacons` verification, and full
//             NIST P-256 compressed/raw64 on-curve validation.
// Pure integer arithmetic; zero floating-point instructions; zero WASI imports.

#include <spade_cert/spade_cert.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <tuple>

namespace spade_cert {

namespace {

inline bool is_zero_checksum(const eosio::checksum256& c) noexcept {
    const auto b = c.extract_as_byte_array();
    uint8_t acc = 0U;
    for (uint8_t v : b) acc = static_cast<uint8_t>(acc | v);
    return acc == 0U;
}

inline uint8_t popcount_u8(uint8_t x) noexcept {
    uint8_t c = 0U;
    while (x != 0U) {
        c = static_cast<uint8_t>(c + (x & 1U));
        x = static_cast<uint8_t>(x >> 1U);
    }
    return c;
}

inline bool contains_u32(const std::vector<uint32_t>& v, uint32_t x) noexcept {
    for (size_t i = 0U; i < v.size(); ++i) {
        if (v[i] == x) return true;
    }
    return false;
}

inline void write_le32_cert(uint8_t* dst, uint32_t v) noexcept {
    for (size_t i = 0U; i < 4U; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (8U * i)) & 0xFFU);
    }
}

inline void write_le64_cert(uint8_t* dst, uint64_t v) noexcept {
    for (size_t i = 0U; i < 8U; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (8U * i)) & 0xFFULL);
    }
}

// Domain-separated rotation digest (`PQC-03`):
// "SP8DE_QRING_ROTATE_V1" (21B) || chain_id (32B) || LE64(self) (8B) || LE64(account) (8B) ||
// LE64(epoch) (8B) || new_ring_root (32B) || next_qrng_challenge (32B) = 141B
inline eosio::checksum256 build_rotation_digest(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               account,
    uint64_t                  epoch,
    const eosio::checksum256& new_ring_root,
    const eosio::checksum256& next_qrng_challenge
) {
    uint8_t buf[141];
    static constexpr char TAG[21] = {
        'S','P','8','D','E','_','Q','R','I','N','G','_','R','O','T','A','T','E','_','V','1'
    };
    const auto cid = chain_id.extract_as_byte_array();
    const auto nr  = new_ring_root.extract_as_byte_array();
    const auto qc  = next_qrng_challenge.extract_as_byte_array();
    std::memcpy(buf, TAG, 21U);
    std::memcpy(buf + 21U, cid.data(), 32U);
    write_le64_cert(buf + 53U, contract_self.value);
    write_le64_cert(buf + 61U, account.value);
    write_le64_cert(buf + 69U, epoch);
    std::memcpy(buf + 77U, nr.data(), 32U);
    std::memcpy(buf + 109U, qc.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), static_cast<uint32_t>(sizeof(buf)));
}

// Domain-separated verifyring digest (`PQC-03`):
// "SP8DE_QRING_VERIFY_V1" (21B) || chain_id (32B) || LE64(self) (8B) || LE64(account) (8B) ||
// LE64(epoch) (8B) || LE32(epoch_uses) (4B) || action_digest (32B) = 113B
inline eosio::checksum256 build_verifyring_digest(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               account,
    uint64_t                  epoch,
    uint32_t                  epoch_uses,
    const eosio::checksum256& action_digest
) {
    uint8_t buf[113];
    static constexpr char TAG[21] = {
        'S','P','8','D','E','_','Q','R','I','N','G','_','V','E','R','I','F','Y','_','V','1'
    };
    const auto cid = chain_id.extract_as_byte_array();
    const auto act = action_digest.extract_as_byte_array();
    std::memcpy(buf, TAG, 21U);
    std::memcpy(buf + 21U, cid.data(), 32U);
    write_le64_cert(buf + 53U, contract_self.value);
    write_le64_cert(buf + 61U, account.value);
    write_le64_cert(buf + 69U, epoch);
    write_le32_cert(buf + 77U, epoch_uses);
    std::memcpy(buf + 81U, act.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), static_cast<uint32_t>(sizeof(buf)));
}

inline bool is_valid_compressed_p256_point(const uint8_t comp33[33]) noexcept {
    namespace pc = paradice::ristretto::p256_check;
    if (comp33[0] != 0x02U && comp33[0] != 0x03U) return false;
    if (paradice::ristretto::is_all_zero_32b(comp33 + 1U)) return false;
    const pc::u256_le x = pc::from_be32(comp33 + 1U);
    if (pc::cmp256(x, pc::P256_P) >= 0) return false;

    const pc::u256_le x3  = pc::mul_mod_p(pc::mul_mod_p(x, x), x);
    const pc::u256_le ax  = pc::mul_mod_p(pc::P256_A, x);
    const pc::u256_le rhs = pc::add_mod_p(pc::add_mod_p(x3, ax), pc::P256_B);

    // P256_P â‰¡ 3 (mod 4), so sqrt(rhs) = rhs^((P + 1)/4) mod P
    static constexpr pc::u256_le EXP_SQRT = {{
        0x0000000000000000ULL, 0x0000000040000000ULL,
        0x4000000000000000ULL, 0x3FFFFFFFC0000000ULL
    }};
    pc::u256_le res = {{1ULL, 0ULL, 0ULL, 0ULL}};
    pc::u256_le base = rhs;
    for (int bit = 0; bit < 256; ++bit) {
        const uint64_t limb = EXP_SQRT.w[static_cast<size_t>(bit >> 6)];
        if (((limb >> (bit & 63)) & 1ULL) != 0ULL) {
            res = pc::mul_mod_p(res, base);
        }
        base = pc::mul_mod_p(base, base);
    }
    if (pc::cmp256(pc::mul_mod_p(res, res), rhs) != 0) return false;
    const bool res_zero = ((res.w[0] | res.w[1] | res.w[2] | res.w[3]) == 0ULL);
    if (res_zero && comp33[0] == 0x03U) return false;
    return true;
}

inline eosio::public_key decode_p256_pubkey_bytes(const std::vector<uint8_t>& pubkey_bytes) {
    eosio::ecc_public_key comp{};
    if (pubkey_bytes.size() == 33U) {
        eosio::check(
            is_valid_compressed_p256_point(pubkey_bytes.data()),
            "spade.cert: P-256 compressed pubkey is not a valid on-curve secp256r1 point"
        );
        std::memcpy(comp.data(), pubkey_bytes.data(), 33U);
    } else if (pubkey_bytes.size() == 64U) {
        eosio::check(
            paradice::ristretto::p256_check::is_valid_raw64_point(pubkey_bytes.data()),
            "spade.cert: P-256 64B raw XY pubkey is not on secp256r1 curve"
        );
        comp[0] = static_cast<char>((pubkey_bytes[63] & 1U) ? 0x03U : 0x02U);
        std::memcpy(comp.data() + 1U, pubkey_bytes.data(), 32U);
    } else {
        eosio::check(false, "spade.cert: P-256 pubkey must be 33B compressed SEC1 or 64B raw XY");
    }
    return eosio::public_key(std::in_place_index<1>, comp);
}

inline cert_config require_config(eosio::name self) {
    config_singleton cfg_tbl(self, self.value);
    eosio::check(cfg_tbl.exists(), "spade.cert: contract not initialized");
    return cfg_tbl.get();
}

inline eosio::name parse_acct_suffix(const std::string& s, const char* err_msg) {
    eosio::check(!s.empty() && s.size() <= 12U, err_msg);
    for (char ch : s) {
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= '1' && ch <= '5') || (ch == '.');
        eosio::check(ok, err_msg);
    }
    const eosio::name acct(s);
    eosio::check(acct != eosio::name{} && eosio::is_account(acct), err_msg);
    return acct;
}

inline void verify_qrandom_beacon_if_configured(
    const cert_config&        cfg,
    uint64_t                  beacon_id,
    const eosio::checksum256& expected_beacon_digest,
    uint32_t                  now_sec
) {
    // Only skip cross-contract verification when `qrandom_contract == name{}` in isolated unit tests
    if (cfg.qrandom_contract == eosio::name{}) {
        return;
    }
    eosio::check(beacon_id > 0ULL, "spade.cert: positive qrandom beacon_id required");
    qrandom_beacons_view_table beacons(cfg.qrandom_contract, cfg.qrandom_contract.value);
    auto b_itr = beacons.find(beacon_id);
    eosio::check(b_itr != beacons.end(), "spade.cert: qrandom.para beacon_id not found");
    eosio::check(
        b_itr->beacon_digest == expected_beacon_digest,
        "spade.cert: QRNG digest does not match verified qrandom.para::beacons entry"
    );
    eosio::check(
        b_itr->generator_accounts.size() >= 2U,
        "spade.cert: qrandom beacon must aggregate >= 2 independent generators"
    );
    // Freshness window (`PQC-05`): beacon must carry a real draw time, must not be from the
    // future, and must be at most `QRANDOM_BEACON_MAX_AGE_SEC` old.
    const uint32_t drawn_sec = b_itr->drawn_at.sec_since_epoch();
    eosio::check(drawn_sec > 0U, "spade.cert: qrandom beacon has no drawn_at timestamp");
    eosio::check(drawn_sec <= now_sec, "spade.cert: qrandom beacon drawn_at is in the future");
    eosio::check(
        now_sec - drawn_sec <= QRANDOM_BEACON_MAX_AGE_SEC,
        "spade.cert: qrandom beacon is stale (> 24h)"
    );
}

// Expected sibling count for a sorted-pair tree with `n_leaves` leaves where odd nodes are
// paired with themselves: ceil(log2(n_leaves)).
inline uint32_t expected_subtree_depth(uint32_t n_leaves) noexcept {
    uint32_t depth = 0U;
    uint32_t width = n_leaves;
    while (width > 1U) {
        width = (width + 1U) / 2U;
        depth = depth + 1U;
    }
    return depth;
}

} // namespace

void spade_cert_contract::on_transfer(
    eosio::name  from,
    eosio::name  to,
    eosio::asset quantity,
    std::string  memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }
    const cert_config cfg = require_config(get_self());
    eosio::check(!cfg.paused, "spade.cert: contract paused");
    eosio::check(get_first_receiver() == cfg.token_contract, "spade.cert: unexpected token contract");
    eosio::check(is_supported_bond_symbol(quantity.symbol), "spade.cert: bond symbol must be 4,SPX or 4,SPAX");
    eosio::check(quantity.is_valid() && quantity.amount > 0LL, "spade.cert: bond transfer must be positive");
    eosio::check(memo.size() <= 256U, "spade.cert: transfer memo exceeds 256 bytes");

    const eosio::symbol active_sym = is_supported_bond_symbol(cfg.bond_symbol)
        ? cfg.bond_symbol
        : SPAX_SYMBOL;

    if (memo == "ca_bond" || memo.rfind("ca_bond:", 0U) == 0U) {
        // Strictly enforce configured `cfg.bond_symbol` (never auto-mutated by dust transfers! `PQC-01`)
        eosio::check(
            quantity.symbol == active_sym,
            "spade.cert: ca_bond transfer symbol mismatches configured bond_symbol"
        );
        const eosio::name beneficiary = (memo == "ca_bond")
            ? from
            : parse_acct_suffix(memo.substr(8U), "spade.cert: invalid ca_bond:<corp> target account");
        eosio::check(
            beneficiary != eosio::name{} && beneficiary != get_self() && eosio::is_account(beneficiary),
            "spade.cert: invalid ca_bond beneficiary account"
        );

        caescrow_table escrows(get_self(), get_self().value);
        auto e_itr = escrows.find(beneficiary.value);
        if (e_itr == escrows.end()) {
            escrows.emplace(get_self(), [&](ca_escrow_row& row) {
                row.account       = beneficiary;
                row.balance_units = quantity.amount;
                row.bond_symbol   = active_sym;
            });
        } else {
            if (e_itr->balance_units > 0LL) {
                eosio::check(
                    e_itr->bond_symbol == active_sym,
                    "spade.cert: existing ca_bond escrow holds a different symbol"
                );
            }
            escrows.modify(e_itr, eosio::same_payer, [&](ca_escrow_row& row) {
                eosio::check(
                    row.balance_units <= 0x7FFFFFFFFFFFFFFFLL - quantity.amount,
                    "spade.cert: ca_bond escrow overflow"
                );
                row.balance_units += quantity.amount;
                row.bond_symbol = active_sym;
            });
        }
    } else if (memo == "topup" || memo.rfind("topup:", 0U) == 0U) {
        const eosio::name target_corp = (memo == "topup")
            ? from
            : parse_acct_suffix(memo.substr(6U), "spade.cert: invalid topup:<corp> target account");
        corpcas_table cas(get_self(), get_self().value);
        auto ca_itr = cas.find(target_corp.value);
        eosio::check(ca_itr != cas.end(), "spade.cert: topup requires registered corporate CA");
        eosio::check(
            ca_itr->status == static_cast<uint8_t>(ring_status::ACTIVE),
            "spade.cert: cannot topup quarantined or frozen CA"
        );
        const eosio::symbol ca_sym = is_supported_bond_symbol(ca_itr->bond_symbol)
            ? ca_itr->bond_symbol
            : active_sym;
        eosio::check(quantity.symbol == ca_sym, "spade.cert: topup symbol mismatches CA bond_symbol");
        cas.modify(ca_itr, eosio::same_payer, [&](corp_ca_row& row) {
            eosio::check(
                row.bonded_spax_units <= 0x7FFFFFFFFFFFFFFFLL - quantity.amount,
                "spade.cert: bond overflow"
            );
            row.bonded_spax_units += quantity.amount;
        });
    } else {
        eosio::check(
            false,
            "spade.cert: unattributed transfer rejected; memo must be ca_bond, ca_bond:<corp>, topup, or topup:<corp>"
        );
    }
}

void spade_cert_contract::init(
    eosio::name        admin_account,
    eosio::checksum256 chain_id,
    eosio::name        qrandom_contract,
    eosio::name        token_contract,
    eosio::name        treasury_account,
    int64_t            min_ca_bond_units
) {
    eosio::require_auth(get_self());
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "spade.cert: contract already initialized");

    eosio::check(admin_account != eosio::name{} && eosio::is_account(admin_account),
                 "spade.cert: valid admin_account required");
    if (qrandom_contract != eosio::name{}) {
        eosio::check(eosio::is_account(qrandom_contract), "spade.cert: invalid qrandom_contract account");
    }
    eosio::check(token_contract != eosio::name{} && eosio::is_account(token_contract),
                 "spade.cert: valid token_contract required");
    eosio::check(
        treasury_account != eosio::name{} && treasury_account != get_self() && eosio::is_account(treasury_account),
        "spade.cert: valid external treasury_account required"
    );
    eosio::check(!is_zero_checksum(chain_id), "spade.cert: non-zero chain_id required");
    eosio::check(min_ca_bond_units > 0LL, "spade.cert: min_ca_bond_units must be positive");

    cert_config cfg{};
    cfg.admin_account     = admin_account;
    cfg.chain_id          = chain_id;
    cfg.qrandom_contract  = qrandom_contract;
    cfg.token_contract    = token_contract;
    cfg.treasury_account  = treasury_account;
    cfg.min_ca_bond_units = min_ca_bond_units;
    cfg.next_notary_id    = 1ULL;
    cfg.paused            = false;
    cfg.bond_symbol       = SPAX_SYMBOL;
    cfg_tbl.set(cfg, get_self());
}

void spade_cert_contract::setsymbol(eosio::name admin, eosio::symbol bond_symbol) {
    eosio::require_auth(admin);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spade.cert: contract not initialized");
    cert_config cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account || admin == get_self(), "spade.cert: unauthorized setsymbol actor");
    eosio::check(is_supported_bond_symbol(bond_symbol), "spade.cert: bond_symbol must be 4,SPX or 4,SPAX");
    cfg.bond_symbol = bond_symbol;
    cfg_tbl.set(cfg, get_self());
}

void spade_cert_contract::setpaused(eosio::name admin, bool paused) {
    eosio::require_auth(admin);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spade.cert: contract not initialized");
    cert_config cfg = cfg_tbl.get();
    eosio::check(admin == cfg.admin_account || admin == get_self(), "spade.cert: unauthorized pause actor");
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void spade_cert_contract::initring(
    eosio::name        account,
    uint8_t            slot_count,
    uint8_t            threshold_k,
    uint8_t            required_families,
    uint8_t            security_tier,
    uint32_t           max_epoch_age_sec,
    uint32_t           max_epoch_uses,
    eosio::checksum256 initial_ring_root,
    eosio::checksum256 initial_qrng_challenge
) {
    eosio::require_auth(account);
    const cert_config cfg = require_config(get_self());
    eosio::check(!cfg.paused, "spade.cert: contract paused");

    eosio::check(slot_count >= MIN_RING_SLOTS && slot_count <= MAX_RING_SLOTS,
                 "spade.cert: slot_count must be in [2, 5]");
    eosio::check(threshold_k >= 2U && threshold_k <= slot_count,
                 "spade.cert: threshold_k must be in [2, slot_count]");
    const uint8_t valid_mask = static_cast<uint8_t>(
        pqc::FAMILY_P256 | pqc::FAMILY_MLDSA | pqc::FAMILY_WOTS_HASH
    );
    eosio::check((required_families & static_cast<uint8_t>(~valid_mask)) == 0U,
                 "spade.cert: unsupported signing family bit in required_families");
    eosio::check(popcount_u8(required_families) >= 2U,
                 "spade.cert: required_families must span >= 2 distinct math families");
    eosio::check(security_tier <= static_cast<uint8_t>(security_tier_code::CNSA2_MLDSA87),
                 "spade.cert: security_tier must be 0 (ML-DSA-65) or 1 (ML-DSA-87)");
    eosio::check(max_epoch_age_sec >= MIN_EPOCH_AGE_SEC && max_epoch_age_sec <= MAX_EPOCH_AGE_SEC,
                 "spade.cert: max_epoch_age_sec out of [60, 86400] bounds");
    eosio::check(max_epoch_uses >= 1U && max_epoch_uses <= MAX_EPOCH_USES_CAP,
                 "spade.cert: max_epoch_uses out of [1, 256] bounds");
    eosio::check(!is_zero_checksum(initial_ring_root), "spade.cert: zero ring_merkle_root");
    eosio::check(!is_zero_checksum(initial_qrng_challenge), "spade.cert: zero initial_qrng_challenge");

    const uint32_t now_sec = eosio::current_time_point().sec_since_epoch();
    keyrings_table rings(get_self(), get_self().value);
    auto itr = rings.find(account.value);
    eosio::check(itr == rings.end(), "spade.cert: keyring already initialized; use rotatering");

    rings.emplace(account, [&](pqc_keyring_row& row) {
        row.account                = account;
        row.slot_count             = slot_count;
        row.threshold_k            = threshold_k;
        row.required_families      = required_families;
        row.security_tier          = security_tier;
        row.epoch                  = 1ULL;
        row.wots_next_index        = 0U;
        row.epoch_wots_min_index   = 0U;
        row.max_epoch_age_sec      = max_epoch_age_sec;
        row.max_epoch_uses         = max_epoch_uses;
        row.epoch_uses             = 0U;
        row.epoch_used_wots_leaves = {};
        row.ring_merkle_root       = initial_ring_root;
        row.last_qrng_challenge    = initial_qrng_challenge;
        row.last_verified_digest   = eosio::checksum256{};
        row.rotated_at             = eosio::time_point_sec(now_sec);
        row.expires_at             = eosio::time_point_sec(now_sec + max_epoch_age_sec);
        row.status                 = static_cast<uint8_t>(ring_status::ACTIVE);
        row.quarantined_by_admin   = false;
    });
}

void spade_cert_contract::verify_multi_family_proofs(
    const cert_config&                  cfg,
    pqc_keyring_row&                    row,
    const eosio::checksum256&           digest,
    const std::vector<slot_proof_item>& proofs,
    bool                                allow_expired_for_rotation
) {
    eosio::check(
        row.status == static_cast<uint8_t>(ring_status::ACTIVE),
        "spade.cert: keyring is quarantined or frozen"
    );

    const uint32_t now_sec = eosio::current_time_point().sec_since_epoch();
    if (!allow_expired_for_rotation) {
        eosio::check(now_sec <= row.expires_at.sec_since_epoch(),
                     "spade.cert: keyring epoch expired; call rotatering");
        eosio::check(row.epoch_uses < row.max_epoch_uses,
                     "spade.cert: keyring epoch action cap reached; call rotatering");
    }

    eosio::check(proofs.size() >= static_cast<size_t>(row.threshold_k),
                 "spade.cert: insufficient slot proofs for threshold_k");
    eosio::check(proofs.size() <= static_cast<size_t>(row.slot_count),
                 "spade.cert: proof count exceeds slot_count");

    static constexpr uint8_t MLDSA_CTX[13] = {
        's','p','a','d','e','.','c','e','r','t',':','v','1'
    };

    const pqc::bytes32 digest_b      = pqc::to_bytes32(digest);
    const pqc::bytes32 cid_b         = pqc::to_bytes32(cfg.chain_id);
    const pqc::bytes32 wots_pub_seed = pqc::derive_wots_pub_seed(cid_b, row.account.value);

    uint8_t               seen_slots_mask        = 0U;
    uint8_t               verified_families      = 0U;
    uint8_t               verified_count         = 0U;
    uint32_t              max_wots_used_plus_one = row.wots_next_index;
    std::vector<uint32_t> seen_wots_leaf_index;
    seen_wots_leaf_index.reserve(proofs.size());

    for (const auto& item : proofs) {
        eosio::check(item.slot_index < row.slot_count, "spade.cert: slot_index out of range");
        const uint8_t slot_bit = static_cast<uint8_t>(1U << item.slot_index);
        eosio::check((seen_slots_mask & slot_bit) == 0U, "spade.cert: duplicate slot_index in proofs");
        seen_slots_mask = static_cast<uint8_t>(seen_slots_mask | slot_bit);

        eosio::check(!item.pubkey_bytes.empty(), "spade.cert: empty slot pubkey_bytes");

        if (item.family_id == pqc::FAMILY_WOTS_HASH) {
            eosio::check(item.pubkey_bytes.size() == 32U, "spade.cert: WOTS+ leaf pubkey must be 32 bytes");
            eosio::check(
                item.wots_leaf_index >= row.epoch_wots_min_index,
                "spade.cert: WOTS+ leaf_index belongs to a prior epoch"
            );
            eosio::check(
                item.wots_leaf_index < MAX_WOTS_LEAF_INDEX,
                "spade.cert: WOTS+ leaf_index exceeds MAX_WOTS_LEAF_INDEX"
            );
            // Subtree shape is pinned to exactly `max_epoch_uses + 1` leaves (`PQC-02`)
            eosio::check(
                item.wots_subtree_siblings.size() == static_cast<size_t>(expected_subtree_depth(row.max_epoch_uses + 1U)),
                "spade.cert: WOTS+ subtree path length mismatches max_epoch_uses + 1 leaves"
            );
            // Reserve leaf `max_epoch_uses` strictly for `rotatering` (`PQC-02`)
            if (allow_expired_for_rotation) {
                eosio::check(
                    item.wots_subtree_pos == row.max_epoch_uses,
                    "spade.cert: rotatering must use reserved WOTS+ subtree leaf max_epoch_uses"
                );
            } else {
                eosio::check(
                    item.wots_subtree_pos < row.max_epoch_uses,
                    "spade.cert: verifyring cannot consume reserved rotation WOTS+ leaf"
                );
            }
            // Reject duplicate WOTS+ leaf index within the same call (`PQC-03`) or within the current epoch
            // (manual scans: libc++ lowers `std::find` on 4-byte ints to `wmemchr`, unavailable in WASM32)
            eosio::check(
                !contains_u32(seen_wots_leaf_index, item.wots_leaf_index),
                "spade.cert: duplicate wots_leaf_index within proofs"
            );
            eosio::check(
                !contains_u32(row.epoch_used_wots_leaves, item.wots_leaf_index),
                "spade.cert: WOTS+ leaf already burned in current epoch"
            );
            seen_wots_leaf_index.push_back(item.wots_leaf_index);

            pqc::bytes32 expected_wots_pk{};
            std::memcpy(expected_wots_pk.data(), item.pubkey_bytes.data(), 32U);
            eosio::check(
                pqc::verify_wots_leaf_wasm(
                    wots_pub_seed,
                    item.wots_leaf_index,
                    digest_b,
                    item.signature_bytes,
                    expected_wots_pk
                ),
                "spade.cert: WOTS+ hash-chain signature verification failed"
            );

            // Fold WOTS+ epoch subtree leaf -> slot WOTS+ subtree root -> ring Merkle root (`PQC-02`)
            const pqc::bytes32 sub_leaf = pqc::compute_wots_subtree_leaf(
                item.slot_index,
                item.wots_subtree_pos,
                item.wots_leaf_index,
                expected_wots_pk
            );
            pqc::bytes32 subtree_root{};
            eosio::check(
                pqc::fold_wots_subtree_proof(sub_leaf, item.wots_subtree_siblings, subtree_root),
                "spade.cert: invalid WOTS+ epoch subtree Merkle path"
            );
            const std::vector<uint8_t> subtree_root_vec(subtree_root.begin(), subtree_root.end());
            const pqc::bytes32 slot_leaf = pqc::compute_qring_slot_leaf(
                item.slot_index,
                item.family_id,
                item.security_tier,
                row.epoch,
                subtree_root_vec
            );
            eosio::check(
                pqc::verify_qring_merkle_proof(slot_leaf, item.merkle_siblings, row.ring_merkle_root),
                "spade.cert: WOTS+ slot Merkle inclusion proof failed against ring_merkle_root"
            );

            const uint32_t next_idx = item.wots_leaf_index + 1U;
            if (next_idx > max_wots_used_plus_one) {
                max_wots_used_plus_one = next_idx;
            }
        } else {
            eosio::check(
                item.wots_subtree_siblings.empty() && item.wots_subtree_pos == 0U,
                "spade.cert: non-WOTS+ slot must have empty wots_subtree_siblings"
            );
            const pqc::bytes32 leaf = pqc::compute_qring_slot_leaf(
                item.slot_index,
                item.family_id,
                item.security_tier,
                row.epoch,
                item.pubkey_bytes
            );
            eosio::check(
                pqc::verify_qring_merkle_proof(leaf, item.merkle_siblings, row.ring_merkle_root),
                "spade.cert: slot Merkle inclusion proof failed against ring_merkle_root"
            );

            if (item.family_id == pqc::FAMILY_MLDSA) {
                eosio::check(item.security_tier >= row.security_tier,
                             "spade.cert: ML-DSA slot security_tier below ring floor");
                bool ok = false;
                if (item.security_tier == static_cast<uint8_t>(security_tier_code::LEVEL3_MLDSA65)) {
                    ok = pqc::verify_mldsa65_wasm(
                        item.pubkey_bytes,
                        digest_b.data(),
                        32U,
                        MLDSA_CTX,
                        sizeof(MLDSA_CTX),
                        item.signature_bytes
                    );
                } else if (item.security_tier == static_cast<uint8_t>(security_tier_code::CNSA2_MLDSA87)) {
                    ok = pqc::verify_mldsa87_wasm(
                        item.pubkey_bytes,
                        digest_b.data(),
                        32U,
                        MLDSA_CTX,
                        sizeof(MLDSA_CTX),
                        item.signature_bytes
                    );
                } else {
                    eosio::check(false, "spade.cert: unsupported ML-DSA security_tier");
                }
                eosio::check(ok, "spade.cert: FIPS 204 ML-DSA lattice signature verification failed");
            } else if (item.family_id == pqc::FAMILY_P256) {
                const eosio::public_key expected_r1 = decode_p256_pubkey_bytes(item.pubkey_bytes);
                paradice::ristretto::verify_low_s_r1_signature(digest, item.p256_sig, expected_r1);
            } else {
                eosio::check(false, "spade.cert: unknown cryptographic family_id");
            }
        }

        verified_families = static_cast<uint8_t>(verified_families | item.family_id);
        verified_count    = static_cast<uint8_t>(verified_count + 1U);
    }

    eosio::check(verified_count >= row.threshold_k, "spade.cert: verified proofs below threshold_k");
    eosio::check(popcount_u8(verified_families) >= 2U,
                 "spade.cert: proofs must span >= 2 independent cryptographic families");
    eosio::check((verified_families & row.required_families) == row.required_families,
                 "spade.cert: missing mandatory cryptographic family from required_families");

    for (uint32_t used_idx : seen_wots_leaf_index) {
        row.epoch_used_wots_leaves.push_back(used_idx);
    }
    row.wots_next_index = max_wots_used_plus_one;
}

void spade_cert_contract::rotatering(
    eosio::name                  account,
    eosio::checksum256           new_ring_root,
    eosio::checksum256           next_qrng_challenge,
    std::vector<slot_proof_item> proofs,
    uint64_t                     beacon_id
) {
    eosio::require_auth(account);
    const cert_config cfg = require_config(get_self());
    eosio::check(!cfg.paused, "spade.cert: contract paused");
    eosio::check(!is_zero_checksum(new_ring_root), "spade.cert: zero new_ring_root");
    eosio::check(!is_zero_checksum(next_qrng_challenge), "spade.cert: zero next_qrng_challenge");

    const uint32_t now_sec = eosio::current_time_point().sec_since_epoch();
    verify_qrandom_beacon_if_configured(cfg, beacon_id, next_qrng_challenge, now_sec);

    keyrings_table rings(get_self(), get_self().value);
    auto itr = rings.find(account.value);
    eosio::check(itr != rings.end(), "spade.cert: keyring not found");
    eosio::check(new_ring_root != itr->ring_merkle_root,
                 "spade.cert: new_ring_root must differ from current epoch root");
    eosio::check(next_qrng_challenge != itr->last_qrng_challenge,
                 "spade.cert: next_qrng_challenge must be fresh QRNG beacon entropy");

    const eosio::checksum256 rot_digest = build_rotation_digest(
        cfg.chain_id,
        get_self(),
        account,
        itr->epoch,
        new_ring_root,
        next_qrng_challenge
    );

    rings.modify(itr, account, [&](pqc_keyring_row& row) {
        verify_multi_family_proofs(cfg, row, rot_digest, proofs, true);
        if ((row.required_families & pqc::FAMILY_WOTS_HASH) != 0U) {
            const uint64_t min_advance = static_cast<uint64_t>(row.epoch_wots_min_index) +
                                         static_cast<uint64_t>(row.max_epoch_uses) + 1ULL;
            eosio::check(
                min_advance < static_cast<uint64_t>(MAX_WOTS_LEAF_INDEX),
                "spade.cert: WOTS+ leaf space exhausted; re-key required"
            );
            if (row.wots_next_index < static_cast<uint32_t>(min_advance)) {
                row.wots_next_index = static_cast<uint32_t>(min_advance);
            }
        }
        row.epoch                  = row.epoch + 1ULL;
        row.epoch_uses             = 0U;
        row.epoch_wots_min_index   = row.wots_next_index;
        row.epoch_used_wots_leaves.clear();
        row.ring_merkle_root       = new_ring_root;
        row.last_qrng_challenge    = next_qrng_challenge;
        row.last_verified_digest   = rot_digest;
        row.rotated_at             = eosio::time_point_sec(now_sec);
        row.expires_at             = eosio::time_point_sec(now_sec + row.max_epoch_age_sec);
    });
}

void spade_cert_contract::verifyring(
    eosio::name                  account,
    eosio::checksum256           action_digest,
    std::vector<slot_proof_item> proofs
) {
    eosio::require_auth(account);
    const cert_config cfg = require_config(get_self());
    eosio::check(!cfg.paused, "spade.cert: contract paused");
    eosio::check(!is_zero_checksum(action_digest), "spade.cert: zero action_digest");

    keyrings_table rings(get_self(), get_self().value);
    auto itr = rings.find(account.value);
    eosio::check(itr != rings.end(), "spade.cert: keyring not found");

    const eosio::checksum256 verify_digest = build_verifyring_digest(
        cfg.chain_id,
        get_self(),
        account,
        itr->epoch,
        itr->epoch_uses,
        action_digest
    );

    rings.modify(itr, account, [&](pqc_keyring_row& row) {
        verify_multi_family_proofs(cfg, row, verify_digest, proofs, false);
        row.epoch_uses           = row.epoch_uses + 1U;
        row.last_verified_digest = verify_digest;
    });
}

void spade_cert_contract::emergfreeze(eosio::name actor, eosio::name account, eosio::checksum256 reason_hash) {
    eosio::require_auth(actor);
    const cert_config cfg = require_config(get_self());
    eosio::check(
        actor == account || actor == cfg.admin_account || actor == get_self(),
        "spade.cert: unauthorized emergency freeze actor"
    );
    eosio::check(!is_zero_checksum(reason_hash), "spade.cert: non-zero reason_hash required");

    keyrings_table rings(get_self(), get_self().value);
    auto itr = rings.find(account.value);
    eosio::check(itr != rings.end(), "spade.cert: keyring not found");

    rings.modify(itr, eosio::same_payer, [&](pqc_keyring_row& row) {
        row.status               = static_cast<uint8_t>(ring_status::FROZEN);
        row.last_verified_digest = reason_hash;
    });
}

void spade_cert_contract::regcorpca(
    eosio::name        corp_account,
    std::string        org_namespace,
    eosio::checksum256 root_ca_pubkey_hash,
    uint8_t            security_tier,
    int64_t            bond_units
) {
    eosio::require_auth(corp_account);
    const cert_config cfg = require_config(get_self());
    eosio::check(!cfg.paused, "spade.cert: contract paused");
    eosio::check(corp_account != get_self() && eosio::is_account(corp_account),
                 "spade.cert: invalid corp_account");
    eosio::check(!org_namespace.empty() && org_namespace.size() <= 128U,
                 "spade.cert: org_namespace length must be 1..128 bytes");
    eosio::check(!is_zero_checksum(root_ca_pubkey_hash), "spade.cert: zero root_ca_pubkey_hash");
    eosio::check(security_tier <= static_cast<uint8_t>(security_tier_code::CNSA2_MLDSA87),
                 "spade.cert: invalid security_tier");
    eosio::check(bond_units >= cfg.min_ca_bond_units,
                 "spade.cert: corporate CA bond below min_ca_bond_units");

    const uint32_t now_sec = eosio::current_time_point().sec_since_epoch();
    corpcas_table cas(get_self(), get_self().value);
    auto itr = cas.find(corp_account.value);
    eosio::check(itr == cas.end(), "spade.cert: corporate CA already registered");

    const eosio::symbol active_sym = is_supported_bond_symbol(cfg.bond_symbol)
        ? cfg.bond_symbol
        : SPAX_SYMBOL;

    // Atomically debit pre-deposited token bond from `caescrow[corp_account]` (`PQC-01`)
    caescrow_table escrows(get_self(), get_self().value);
    auto esc_itr = escrows.find(corp_account.value);
    eosio::check(esc_itr != escrows.end(), "spade.cert: missing pre-funded ca_bond escrow deposit");
    eosio::check(esc_itr->bond_symbol == active_sym, "spade.cert: ca_bond escrow symbol mismatches active bond_symbol");
    eosio::check(esc_itr->balance_units >= bond_units, "spade.cert: insufficient ca_bond escrow balance for bond_units");
    if (esc_itr->balance_units == bond_units) {
        escrows.erase(esc_itr);
    } else {
        escrows.modify(esc_itr, eosio::same_payer, [&](ca_escrow_row& e) {
            e.balance_units -= bond_units;
        });
    }

    cas.emplace(corp_account, [&](corp_ca_row& row) {
        row.corp_account         = corp_account;
        row.org_namespace        = org_namespace;
        row.root_ca_pubkey_hash  = root_ca_pubkey_hash;
        row.security_tier        = security_tier;
        row.bonded_spax_units    = bond_units;
        row.total_slashed_units  = 0LL;
        row.batches_published    = 0ULL;
        row.status               = static_cast<uint8_t>(ring_status::ACTIVE);
        row.registered_at        = eosio::time_point_sec(now_sec);
        row.bond_symbol          = active_sym;
        row.quarantined_by_admin = false;
        row.workload_count       = 0U;
        row.revoke_cursor        = 0ULL;
    });
}

void spade_cert_contract::pubcertbatch(
    eosio::name        corp_account,
    uint64_t           batch_id,
    eosio::checksum256 batch_merkle_root,
    uint32_t           leaf_count,
    uint32_t           valid_until_sec
) {
    eosio::require_auth(corp_account);
    const cert_config cfg = require_config(get_self());
    eosio::check(!cfg.paused, "spade.cert: contract paused");
    eosio::check(!is_zero_checksum(batch_merkle_root), "spade.cert: zero batch_merkle_root");
    eosio::check(leaf_count > 0U, "spade.cert: leaf_count must be positive");

    const uint32_t now_sec = eosio::current_time_point().sec_since_epoch();
    eosio::check(valid_until_sec > now_sec, "spade.cert: valid_until_sec must be in the future");

    corpcas_table cas(get_self(), get_self().value);
    auto ca_itr = cas.find(corp_account.value);
    eosio::check(ca_itr != cas.end(), "spade.cert: corporate CA not registered");
    eosio::check(ca_itr->status == static_cast<uint8_t>(ring_status::ACTIVE),
                 "spade.cert: corporate CA is quarantined or frozen");

    // Scope `certbatches` by `corp_account.value` (and auto-assign if `batch_id == 0ULL`) so no CA
    // can ever squat another CA's batch_id (`PQC-04`).
    const uint64_t effective_batch_id = (batch_id == 0ULL) ? (ca_itr->batches_published + 1ULL) : batch_id;
    eosio::check(effective_batch_id < 0xFFFFFFFFFFFFFFFFULL, "spade.cert: batch_id out of range");
    certbatches_table batches(get_self(), corp_account.value);
    eosio::check(batches.find(effective_batch_id) == batches.end(), "spade.cert: duplicate batch_id for CA");

    batches.emplace(corp_account, [&](cert_batch_row& row) {
        row.batch_id          = effective_batch_id;
        row.corp_account      = corp_account;
        row.batch_merkle_root = batch_merkle_root;
        row.leaf_count        = leaf_count;
        row.published_at      = eosio::time_point_sec(now_sec);
        row.valid_until       = eosio::time_point_sec(valid_until_sec);
        row.revoked           = false;
    });

    cas.modify(ca_itr, eosio::same_payer, [&](corp_ca_row& ca) {
        ca.batches_published = ca.batches_published + 1ULL;
    });
}

void spade_cert_contract::revokebatch(eosio::name actor, eosio::name corp_account, uint64_t batch_id) {
    eosio::require_auth(actor);
    const cert_config cfg = require_config(get_self());
    eosio::check(
        actor == corp_account || actor == cfg.admin_account || actor == get_self(),
        "spade.cert: unauthorized revokebatch actor"
    );
    eosio::check(batch_id > 0ULL, "spade.cert: batch_id must be positive");

    certbatches_table batches(get_self(), corp_account.value);
    auto b_itr = batches.find(batch_id);
    eosio::check(b_itr != batches.end(), "spade.cert: certificate batch not found for CA");
    eosio::check(!b_itr->revoked, "spade.cert: certificate batch already revoked");

    batches.modify(b_itr, eosio::same_payer, [&](cert_batch_row& row) {
        row.revoked = true;
    });
}

uint32_t spade_cert_contract::revoke_batches_chunk(
    corpcas_table&                 cas,
    corpcas_table::const_iterator  ca_itr,
    uint32_t                       max_rows
) {
    const eosio::name corp_account = ca_itr->corp_account;
    certbatches_table batches(get_self(), corp_account.value);
    uint64_t cursor    = ca_itr->revoke_cursor;
    uint32_t processed = 0U;
    auto it = batches.lower_bound(cursor);
    while (it != batches.end() && processed < max_rows) {
        const uint64_t bid = it->batch_id;
        if (!it->revoked) {
            batches.modify(it, eosio::same_payer, [&](cert_batch_row& b) {
                b.revoked = true;
            });
        }
        cursor    = bid + 1ULL; // batch_id < UINT64_MAX enforced by pubcertbatch
        processed = processed + 1U;
        ++it;
    }
    if (it == batches.end()) {
        cursor = 0xFFFFFFFFFFFFFFFFULL; // cascade complete
    }
    cas.modify(ca_itr, eosio::same_payer, [&](corp_ca_row& row) {
        row.revoke_cursor = cursor;
    });
    return processed;
}

void spade_cert_contract::cascade_workloads(eosio::name corp_account, uint8_t new_status, bool by_admin) {
    workloads_table wl(get_self(), get_self().value);
    auto by_corp = wl.get_index<"bycorp"_n>();
    std::vector<uint64_t> targets;
    targets.reserve(MAX_WORKLOADS_PER_CA);
    for (auto it = by_corp.lower_bound(corp_account.value);
         it != by_corp.end() && it->corp_account == corp_account && targets.size() <= MAX_WORKLOADS_PER_CA;
         ++it) {
        targets.push_back(it->workload_account.value);
    }
    for (uint64_t pk : targets) {
        auto w_itr = wl.find(pk);
        if (w_itr == wl.end() || w_itr->status == static_cast<uint8_t>(ring_status::FROZEN)) {
            continue;
        }
        wl.modify(w_itr, eosio::same_payer, [&](workload_row& w) {
            w.status               = new_status;
            w.quarantined_by_admin = w.quarantined_by_admin || by_admin;
        });
    }
}

void spade_cert_contract::cascaderev(eosio::name actor, eosio::name corp_account, uint32_t max_rows) {
    // Permissionless-by-design crank (any authorized account may finish a slash cascade).
    eosio::require_auth(actor);
    require_config(get_self());
    eosio::check(max_rows > 0U && max_rows <= MAX_CASCADE_ROWS, "spade.cert: max_rows must be in [1, 128]");
    corpcas_table cas(get_self(), get_self().value);
    auto ca_itr = cas.find(corp_account.value);
    eosio::check(ca_itr != cas.end(), "spade.cert: corporate CA not found");
    eosio::check(
        ca_itr->status == static_cast<uint8_t>(ring_status::FROZEN),
        "spade.cert: cascaderev only applies to slashed (FROZEN) corporate CAs"
    );
    eosio::check(ca_itr->revoke_cursor != 0xFFFFFFFFFFFFFFFFULL, "spade.cert: batch revocation cascade already complete");
    revoke_batches_chunk(cas, ca_itr, max_rows);
}

void spade_cert_contract::checkbatch(eosio::name caller, eosio::name corp_account, uint64_t batch_id) {
    eosio::require_auth(caller);
    require_config(get_self());
    corpcas_table cas(get_self(), get_self().value);
    auto ca_itr = cas.find(corp_account.value);
    eosio::check(ca_itr != cas.end(), "spade.cert: corporate CA not found");
    // Cascade semantics (`PQC-04`): any non-ACTIVE (quarantined, slashed/frozen) CA makes
    // every one of its batches unusable, independent of per-row `revoked` materialization.
    eosio::check(
        ca_itr->status == static_cast<uint8_t>(ring_status::ACTIVE),
        "spade.cert: batch unusable; issuing corporate CA is quarantined or frozen"
    );
    certbatches_table batches(get_self(), corp_account.value);
    auto b_itr = batches.find(batch_id);
    eosio::check(b_itr != batches.end(), "spade.cert: certificate batch not found for CA");
    eosio::check(!b_itr->revoked, "spade.cert: certificate batch revoked");
    const uint32_t now_sec = eosio::current_time_point().sec_since_epoch();
    eosio::check(now_sec < b_itr->valid_until.sec_since_epoch(), "spade.cert: certificate batch expired");
}

void spade_cert_contract::withdrawesc(eosio::name account, eosio::asset quantity) {
    eosio::require_auth(account);
    const cert_config cfg = require_config(get_self());
    eosio::check(quantity.is_valid() && quantity.amount > 0LL, "spade.cert: withdrawal must be positive");
    caescrow_table escrows(get_self(), get_self().value);
    auto e_itr = escrows.find(account.value);
    eosio::check(e_itr != escrows.end(), "spade.cert: no ca_bond escrow for account");
    eosio::check(quantity.symbol == e_itr->bond_symbol, "spade.cert: withdrawal symbol mismatches escrow");
    eosio::check(e_itr->balance_units >= quantity.amount, "spade.cert: insufficient ca_bond escrow balance");
    if (e_itr->balance_units == quantity.amount) {
        escrows.erase(e_itr);
    } else {
        escrows.modify(e_itr, eosio::same_payer, [&](ca_escrow_row& e) {
            e.balance_units -= quantity.amount;
        });
    }
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), account, quantity, std::string("spade_cert_escrow_refund"))
    ).send();
}

void spade_cert_contract::bindworkload(
    eosio::name        corp_account,
    eosio::name        workload_account,
    eosio::checksum256 enclave_pubkey_hash,
    eosio::checksum256 guard_policy_hash,
    uint32_t           valid_until_sec
) {
    eosio::require_auth(corp_account);
    const cert_config cfg = require_config(get_self());
    eosio::check(!cfg.paused, "spade.cert: contract paused");
    eosio::check(
        workload_account != eosio::name{} && workload_account != get_self() && eosio::is_account(workload_account),
        "spade.cert: valid workload_account required"
    );
    eosio::check(!is_zero_checksum(enclave_pubkey_hash), "spade.cert: zero enclave_pubkey_hash");
    eosio::check(!is_zero_checksum(guard_policy_hash), "spade.cert: zero guard_policy_hash");

    const uint32_t now_sec = eosio::current_time_point().sec_since_epoch();
    eosio::check(valid_until_sec > now_sec, "spade.cert: valid_until_sec must be in the future");

    corpcas_table cas(get_self(), get_self().value);
    auto ca_itr = cas.find(corp_account.value);
    eosio::check(ca_itr != cas.end(), "spade.cert: corporate CA not registered");
    eosio::check(ca_itr->status == static_cast<uint8_t>(ring_status::ACTIVE),
                 "spade.cert: corporate CA is quarantined or frozen");

    workloads_table wl(get_self(), get_self().value);
    auto w_itr = wl.find(workload_account.value);
    if (w_itr == wl.end()) {
        // Mutual consent required on initial workload registration (`PQC-04`)
        eosio::require_auth(workload_account);
        eosio::check(
            ca_itr->workload_count < MAX_WORKLOADS_PER_CA,
            "spade.cert: corporate CA reached MAX_WORKLOADS_PER_CA"
        );
        cas.modify(ca_itr, eosio::same_payer, [&](corp_ca_row& ca) {
            ca.workload_count = ca.workload_count + 1U;
        });
        wl.emplace(corp_account, [&](workload_row& row) {
            row.workload_account     = workload_account;
            row.corp_account         = corp_account;
            row.enclave_pubkey_hash  = enclave_pubkey_hash;
            row.guard_policy_hash    = guard_policy_hash;
            row.valid_until          = eosio::time_point_sec(valid_until_sec);
            row.status               = static_cast<uint8_t>(ring_status::ACTIVE);
            row.quarantined_by_admin = false;
        });
    } else {
        eosio::check(w_itr->corp_account == corp_account,
                     "spade.cert: workload owned by another corporate CA");
        eosio::check(w_itr->status != static_cast<uint8_t>(ring_status::FROZEN),
                     "spade.cert: frozen workload cannot be rebound");
        eosio::check(!w_itr->quarantined_by_admin,
                     "spade.cert: workload quarantined by admin; requires admin unquarantine");
        wl.modify(w_itr, corp_account, [&](workload_row& row) {
            row.enclave_pubkey_hash = enclave_pubkey_hash;
            row.guard_policy_hash   = guard_policy_hash;
            row.valid_until         = eosio::time_point_sec(valid_until_sec);
            row.status              = static_cast<uint8_t>(ring_status::ACTIVE);
        });
    }
}

void spade_cert_contract::notarize(
    eosio::name        signer,
    eosio::checksum256 artifact_hash,
    eosio::checksum256 qrng_beacon_q,
    uint32_t           beacon_block_num,
    eosio::checksum256 memo_hash
) {
    eosio::require_auth(signer);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spade.cert: contract not initialized");
    cert_config cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "spade.cert: contract paused");
    eosio::check(!is_zero_checksum(artifact_hash), "spade.cert: zero artifact_hash");
    eosio::check(!is_zero_checksum(qrng_beacon_q), "spade.cert: zero qrng_beacon_q");
    eosio::check(beacon_block_num > 0U, "spade.cert: beacon_block_num must be positive");

    // Reject notarizations from quarantined/frozen CAs, workloads, or keyrings (`PQC-04`)
    corpcas_table cas(get_self(), get_self().value);
    auto ca_itr = cas.find(signer.value);
    if (ca_itr != cas.end()) {
        eosio::check(ca_itr->status == static_cast<uint8_t>(ring_status::ACTIVE),
                     "spade.cert: quarantined or frozen CA cannot notarize");
    }
    workloads_table wl(get_self(), get_self().value);
    auto w_itr = wl.find(signer.value);
    if (w_itr != wl.end()) {
        eosio::check(w_itr->status == static_cast<uint8_t>(ring_status::ACTIVE),
                     "spade.cert: quarantined or frozen workload cannot notarize");
        eosio::check(eosio::current_time_point().sec_since_epoch() < w_itr->valid_until.sec_since_epoch(),
                     "spade.cert: workload binding expired");
        auto parent_ca = cas.find(w_itr->corp_account.value);
        eosio::check(
            parent_ca != cas.end() && parent_ca->status == static_cast<uint8_t>(ring_status::ACTIVE),
            "spade.cert: parent corporate CA is not active"
        );
    }
    keyrings_table rings(get_self(), get_self().value);
    auto r_itr = rings.find(signer.value);
    if (r_itr != rings.end()) {
        eosio::check(r_itr->status == static_cast<uint8_t>(ring_status::ACTIVE),
                     "spade.cert: quarantined or frozen keyring cannot notarize");
    }

    const uint32_t now_sec = eosio::current_time_point().sec_since_epoch();
    verify_qrandom_beacon_if_configured(cfg, static_cast<uint64_t>(beacon_block_num), qrng_beacon_q, now_sec);

    const uint64_t nid = cfg.next_notary_id;
    cfg.next_notary_id = nid + 1ULL;
    cfg_tbl.set(cfg, get_self());

    notarylog_table log(get_self(), get_self().value);
    log.emplace(signer, [&](notary_row& row) {
        row.notary_id        = nid;
        row.signer           = signer;
        row.artifact_hash    = artifact_hash;
        row.qrng_beacon_q    = qrng_beacon_q;
        row.beacon_block_num = beacon_block_num;
        row.memo_hash        = memo_hash;
        row.notarized_at     = eosio::time_point_sec(now_sec);
    });
}

void spade_cert_contract::notarize2(
    eosio::name        signer,
    eosio::checksum256 artifact_hash,
    eosio::checksum256 qrng_beacon_q,
    uint64_t           beacon_id,
    eosio::checksum256 memo_hash
) {
    eosio::require_auth(signer);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "spade.cert: contract not initialized");
    cert_config cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "spade.cert: contract paused");
    eosio::check(!is_zero_checksum(artifact_hash), "spade.cert: zero artifact_hash");
    eosio::check(!is_zero_checksum(qrng_beacon_q), "spade.cert: zero qrng_beacon_q");
    eosio::check(beacon_id > 0ULL, "spade.cert: beacon_id must be positive");

    corpcas_table cas(get_self(), get_self().value);
    auto ca_itr = cas.find(signer.value);
    if (ca_itr != cas.end()) {
        eosio::check(ca_itr->status == static_cast<uint8_t>(ring_status::ACTIVE),
                     "spade.cert: quarantined or frozen CA cannot notarize");
    }
    workloads_table wl(get_self(), get_self().value);
    auto w_itr = wl.find(signer.value);
    if (w_itr != wl.end()) {
        eosio::check(w_itr->status == static_cast<uint8_t>(ring_status::ACTIVE),
                     "spade.cert: quarantined or frozen workload cannot notarize");
        eosio::check(eosio::current_time_point().sec_since_epoch() < w_itr->valid_until.sec_since_epoch(),
                     "spade.cert: workload binding expired");
        auto parent_ca = cas.find(w_itr->corp_account.value);
        eosio::check(
            parent_ca != cas.end() && parent_ca->status == static_cast<uint8_t>(ring_status::ACTIVE),
            "spade.cert: parent corporate CA is not active"
        );
    }
    keyrings_table rings(get_self(), get_self().value);
    auto r_itr = rings.find(signer.value);
    if (r_itr != rings.end()) {
        eosio::check(r_itr->status == static_cast<uint8_t>(ring_status::ACTIVE),
                     "spade.cert: quarantined or frozen keyring cannot notarize");
    }

    const uint32_t now_sec = eosio::current_time_point().sec_since_epoch();
    verify_qrandom_beacon_if_configured(cfg, beacon_id, qrng_beacon_q, now_sec);

    const uint64_t nid = cfg.next_notary_id;
    cfg.next_notary_id = nid + 1ULL;
    cfg_tbl.set(cfg, get_self());

    const uint32_t truncated_or_sat_bnum = (beacon_id > static_cast<uint64_t>(UINT32_MAX))
        ? UINT32_MAX
        : static_cast<uint32_t>(beacon_id);

    notarylog_table log(get_self(), get_self().value);
    log.emplace(signer, [&](notary_row& row) {
        row.notary_id        = nid;
        row.signer           = signer;
        row.artifact_hash    = artifact_hash;
        row.qrng_beacon_q    = qrng_beacon_q;
        row.beacon_block_num = truncated_or_sat_bnum;
        row.memo_hash        = memo_hash;
        row.notarized_at     = eosio::time_point_sec(now_sec);
    });
}

void spade_cert_contract::quarantine(eosio::name actor, eosio::name target_account, uint8_t reason_code) {
    eosio::require_auth(actor);
    const cert_config cfg = require_config(get_self());
    eosio::check(reason_code > 0U, "spade.cert: non-zero reason_code required");

    const bool is_admin = (actor == cfg.admin_account || actor == get_self());
    bool updated = false;

    corpcas_table cas(get_self(), get_self().value);
    workloads_table wl(get_self(), get_self().value);

    auto ca_itr = cas.find(target_account.value);
    if (ca_itr != cas.end()) {
        eosio::check(
            actor == target_account || is_admin,
            "spade.cert: unauthorized CA quarantine actor"
        );
        eosio::check(
            ca_itr->status != static_cast<uint8_t>(ring_status::FROZEN),
            "spade.cert: corporate CA is already permanently frozen"
        );
        cas.modify(ca_itr, eosio::same_payer, [&](corp_ca_row& row) {
            row.status               = static_cast<uint8_t>(ring_status::QUARANTINED);
            row.quarantined_by_admin = row.quarantined_by_admin || is_admin;
        });
        // Cascade CA quarantine to all bound non-frozen workloads (`PQC-04`, bounded by MAX_WORKLOADS_PER_CA)
        cascade_workloads(target_account, static_cast<uint8_t>(ring_status::QUARANTINED), is_admin);
        updated = true;
    }

    auto w_itr = wl.find(target_account.value);
    if (w_itr != wl.end()) {
        eosio::check(
            actor == w_itr->corp_account || actor == target_account || is_admin,
            "spade.cert: unauthorized workload quarantine actor"
        );
        eosio::check(
            w_itr->status != static_cast<uint8_t>(ring_status::FROZEN),
            "spade.cert: workload is already permanently frozen"
        );
        wl.modify(w_itr, eosio::same_payer, [&](workload_row& row) {
            row.status               = static_cast<uint8_t>(ring_status::QUARANTINED);
            row.quarantined_by_admin = row.quarantined_by_admin || is_admin;
        });
        updated = true;
    }

    keyrings_table rings(get_self(), get_self().value);
    auto r_itr = rings.find(target_account.value);
    if (r_itr != rings.end()) {
        eosio::check(
            actor == target_account || is_admin,
            "spade.cert: unauthorized keyring quarantine actor"
        );
        eosio::check(
            r_itr->status != static_cast<uint8_t>(ring_status::FROZEN),
            "spade.cert: keyring is already permanently frozen"
        );
        rings.modify(r_itr, eosio::same_payer, [&](pqc_keyring_row& row) {
            row.status               = static_cast<uint8_t>(ring_status::QUARANTINED);
            row.quarantined_by_admin = row.quarantined_by_admin || is_admin;
        });
        updated = true;
    }

    eosio::check(updated, "spade.cert: target_account not found in corpcas, workloads, or keyrings");
}

void spade_cert_contract::unquarantine(eosio::name admin, eosio::name target_account) {
    eosio::require_auth(admin);
    const cert_config cfg = require_config(get_self());
    eosio::check(
        admin == cfg.admin_account || admin == get_self(),
        "spade.cert: only admin_account may unquarantine"
    );

    bool updated = false;
    corpcas_table cas(get_self(), get_self().value);
    auto ca_itr = cas.find(target_account.value);
    if (ca_itr != cas.end()) {
        eosio::check(ca_itr->status != static_cast<uint8_t>(ring_status::FROZEN),
                     "spade.cert: frozen corporate CA cannot be unquarantined");
        if (ca_itr->status == static_cast<uint8_t>(ring_status::QUARANTINED)) {
            cas.modify(ca_itr, eosio::same_payer, [&](corp_ca_row& row) {
                row.status               = static_cast<uint8_t>(ring_status::ACTIVE);
                row.quarantined_by_admin = false;
            });
            updated = true;
        }
    }

    workloads_table wl(get_self(), get_self().value);
    auto w_itr = wl.find(target_account.value);
    if (w_itr != wl.end()) {
        eosio::check(w_itr->status != static_cast<uint8_t>(ring_status::FROZEN),
                     "spade.cert: frozen workload cannot be unquarantined");
        auto parent_ca = cas.find(w_itr->corp_account.value);
        eosio::check(
            parent_ca != cas.end() && parent_ca->status == static_cast<uint8_t>(ring_status::ACTIVE),
            "spade.cert: parent corporate CA must be ACTIVE before unquarantining workload"
        );
        if (w_itr->status == static_cast<uint8_t>(ring_status::QUARANTINED)) {
            wl.modify(w_itr, eosio::same_payer, [&](workload_row& row) {
                row.status               = static_cast<uint8_t>(ring_status::ACTIVE);
                row.quarantined_by_admin = false;
            });
            updated = true;
        }
    }

    keyrings_table rings(get_self(), get_self().value);
    auto r_itr = rings.find(target_account.value);
    if (r_itr != rings.end()) {
        eosio::check(r_itr->status != static_cast<uint8_t>(ring_status::FROZEN),
                     "spade.cert: frozen keyring cannot be unquarantined");
        if (r_itr->status == static_cast<uint8_t>(ring_status::QUARANTINED)) {
            rings.modify(r_itr, eosio::same_payer, [&](pqc_keyring_row& row) {
                row.status               = static_cast<uint8_t>(ring_status::ACTIVE);
                row.quarantined_by_admin = false;
            });
            updated = true;
        }
    }

    eosio::check(updated, "spade.cert: target_account not currently quarantined");
}

void spade_cert_contract::slashca(
    eosio::name        admin,
    eosio::name        corp_account,
    eosio::name        victim_account,
    int64_t            victim_loss_units,
    eosio::name        reporter_account,
    eosio::checksum256 evidence_hash
) {
    eosio::require_auth(admin);
    const cert_config cfg = require_config(get_self());
    eosio::check(admin == cfg.admin_account || admin == get_self(),
                 "spade.cert: only admin_account may execute slashca");
    eosio::check(
        victim_account != eosio::name{} && victim_account != get_self() && eosio::is_account(victim_account),
        "spade.cert: valid external victim_account required"
    );
    eosio::check(
        reporter_account != eosio::name{} && reporter_account != get_self() && eosio::is_account(reporter_account),
        "spade.cert: valid external reporter_account required"
    );
    eosio::check(
        cfg.treasury_account != eosio::name{} && cfg.treasury_account != get_self() && eosio::is_account(cfg.treasury_account),
        "spade.cert: valid external treasury_account required"
    );
    eosio::check(victim_loss_units >= 0LL, "spade.cert: victim_loss_units cannot be negative");
    eosio::check(!is_zero_checksum(evidence_hash), "spade.cert: non-zero evidence_hash required");

    corpcas_table cas(get_self(), get_self().value);
    auto ca_itr = cas.find(corp_account.value);
    eosio::check(ca_itr != cas.end(), "spade.cert: corporate CA not found");
    const int64_t bond = ca_itr->bonded_spax_units;
    eosio::check(bond > 0LL, "spade.cert: corporate CA bond already depleted");

    const int64_t restitution = (victim_loss_units < bond) ? victim_loss_units : bond;
    const int64_t excess      = bond - restitution;

    const __uint128_t excess_u128    = static_cast<__uint128_t>(excess);
    const int64_t     burn_units     = static_cast<int64_t>((excess_u128 * SLASH_BURN_BPS) / BPS_DENOM);
    const int64_t     reporter_units = static_cast<int64_t>((excess_u128 * SLASH_REPORTER_BPS) / BPS_DENOM);
    const int64_t     treasury_units = excess - burn_units - reporter_units;

    eosio::check(
        restitution + burn_units + reporter_units + treasury_units == bond,
        "spade.cert: slash conservation invariant violation"
    );

    const eosio::symbol slash_sym = is_supported_bond_symbol(ca_itr->bond_symbol)
        ? ca_itr->bond_symbol
        : (is_supported_bond_symbol(cfg.bond_symbol) ? cfg.bond_symbol : SPAX_SYMBOL);

    cas.modify(ca_itr, eosio::same_payer, [&](corp_ca_row& row) {
        row.bonded_spax_units    = 0LL;
        row.total_slashed_units  = row.total_slashed_units + bond;
        row.status               = static_cast<uint8_t>(ring_status::FROZEN);
        row.quarantined_by_admin = true;
    });

    // Cascade permanent freeze to all bound workloads (bounded by MAX_WORKLOADS_PER_CA) and revoke
    // published batches in a bounded, resumable chunk; `cascaderev` finishes any remainder and
    // `checkbatch` already treats every batch of a FROZEN CA as unusable (`PQC-04`).
    cascade_workloads(corp_account, static_cast<uint8_t>(ring_status::FROZEN), true);
    revoke_batches_chunk(cas, ca_itr, CASCADE_BATCH_LIMIT);

    if (restitution > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "transfer"_n,
            std::make_tuple(
                get_self(),
                victim_account,
                eosio::asset(restitution, slash_sym),
                std::string("spade_cert_victim_restitution")
            )
        ).send();
    }
    if (treasury_units > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "transfer"_n,
            std::make_tuple(
                get_self(),
                cfg.treasury_account,
                eosio::asset(treasury_units, slash_sym),
                std::string("spade_cert_slash_treasury")
            )
        ).send();
    }
    if (reporter_units > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "transfer"_n,
            std::make_tuple(
                get_self(),
                reporter_account,
                eosio::asset(reporter_units, slash_sym),
                std::string("spade_cert_slash_reporter")
            )
        ).send();
    }
    if (burn_units > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "transfer"_n,
            std::make_tuple(
                get_self(),
                "eosio.null"_n,
                eosio::asset(burn_units, slash_sym),
                std::string("spade_cert_slash_burn")
            )
        ).send();
    }
}

} // namespace spade_cert
