// SPDX-License-Identifier: Apache-2.0
// SP8DE Reusable Game Backend SDK â€” Zero-Popup `@spade.play` Gameplay Session Verifier (`session_auth.hpp`).
// Enforces `TTL <= 7200s` (2 hours), full NIST P-256 (`PUB_R1_`) curve-equation validation (`X < P_256` and
// Euler criterion `(X^3 - 3X + B)^((P_256 - 1)/2) == 1 mod P_256`), `table_id > 0` table isolation,
// per-round `max_bet_spx` + session-wide `max_cumulative_wager_spx` caps, `@active` fallback when sessions
// expire/exhaust (`GAME-05`, `CUST-08`), and strictly `0` transfer / withdrawal / admin rights.
// Zero floating-point operations.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>
#include <utility>
#include <vector>

#include <eosio/check.hpp>
#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/time.hpp>

#include <sp8de_game_sdk/rejection_sampler.hpp>

namespace sp8de_game_sdk {

static constexpr uint32_t MAX_SPADE_PLAY_TTL_SEC          = 7200U; // Hard <= 2h gameplay session TTL
static constexpr int64_t  DEFAULT_SESSION_CUMULATIVE_MULT = 64LL;  // Default cumulative wager cap = 64 * max_bet_spx
static constexpr uint8_t  SESSION_STATUS_ACTIVE           = 0U;
static constexpr uint8_t  SESSION_STATUS_REVOKED          = 1U;
static constexpr uint8_t  SESSION_STATUS_EXPIRED          = 2U;

static constexpr uint32_t SESS_PERM_SPIN_OR_BET           = (1U << 0U);
static constexpr uint32_t SESS_PERM_CASHOUT               = (1U << 1U);
static constexpr uint32_t SESS_PERM_CARD_PLAY             = (1U << 2U);
static constexpr uint32_t SESS_PERM_REVEAL                = (1U << 3U);
static constexpr uint32_t SESS_GAMEPLAY_ALLOWED_MASK      = 0x0FU;

// Forbidden bits: any transfer, withdrawal, LP withdrawal, or admin bit MUST remain 0
static constexpr uint32_t SESS_FORBIDDEN_TRANSFER_RIGHT   = (1U << 16U);
static constexpr uint32_t SESS_FORBIDDEN_WITHDRAW_RIGHT   = (1U << 17U);
static constexpr uint32_t SESS_FORBIDDEN_ADMIN_RIGHT      = (1U << 18U);
static constexpr uint32_t SESS_FORBIDDEN_RIGHTS_MASK      = 0xFFFF0000U;

// NIST P-256 group order N and floor(N / 2) in big-endian bytes for canonical low-S check
static constexpr std::array<uint8_t, 32> SDK_P256_ORDER_BE = {
    0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x00U, 0x00U, 0x00U, 0x00U,
    0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
    0xBCU, 0xE6U, 0xFAU, 0xADU, 0xA7U, 0x17U, 0x9EU, 0x84U,
    0xF3U, 0xB9U, 0xCAU, 0xC2U, 0xFCU, 0x63U, 0x25U, 0x51U
};

static constexpr std::array<uint8_t, 32> SDK_P256_HALF_ORDER_BE = {
    0x7FU, 0xFFU, 0xFFU, 0xFFU, 0x80U, 0x00U, 0x00U, 0x00U,
    0x7FU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
    0xDEU, 0x73U, 0x7DU, 0x56U, 0xD3U, 0x8BU, 0xCFU, 0x42U,
    0x79U, 0xDCU, 0xE5U, 0x61U, 0x7EU, 0x31U, 0x92U, 0xA8U
};

inline int cmp_be32_sdk(const uint8_t* a, const uint8_t* b) noexcept {
    for (size_t i = 0U; i < 32U; ++i) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

inline bool is_zero_bytes_sdk(const uint8_t* a, size_t n) noexcept {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < n; ++i) {
        acc |= a[i];
    }
    return acc == 0U;
}

namespace detail_p256_curve {

struct fe256 {
    uint64_t w[4] = {0ULL, 0ULL, 0ULL, 0ULL}; // little-endian 64-bit limbs
};

// P_256 = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
static constexpr fe256 P256_PRIME = {{
    0xFFFFFFFFFFFFFFFFULL,
    0x00000000FFFFFFFFULL,
    0x0000000000000000ULL,
    0xFFFFFFFF00000001ULL
}};

// B_256 = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
static constexpr fe256 P256_B = {{
    0x3BCE3C3E27D2604BULL,
    0x651D06B0CC53B0F6ULL,
    0xB3EBBD55769886BCULL,
    0x5AC635D8AA3A93E7ULL
}};

// (P_256 - 1) / 2 = 0x7FFFFFFF800000008000000000000000000000007FFFFFFFFFFFFFFFFFFFFFFF
static constexpr fe256 P256_EULER_EXP = {{
    0xFFFFFFFFFFFFFFFFULL,
    0x000000007FFFFFFFULL,
    0x8000000000000000ULL,
    0x7FFFFFFF80000000ULL
}};

inline fe256 fe_from_be32(const uint8_t* be) noexcept {
    fe256 r{};
    for (size_t limb = 0U; limb < 4U; ++limb) {
        const size_t off = (3U - limb) * 8U;
        uint64_t v = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            v = (v << 8U) | static_cast<uint64_t>(be[off + b]);
        }
        r.w[limb] = v;
    }
    return r;
}

inline int fe_cmp(const fe256& a, const fe256& b) noexcept {
    for (int i = 3; i >= 0; --i) {
        if (a.w[i] < b.w[i]) return -1;
        if (a.w[i] > b.w[i]) return 1;
    }
    return 0;
}

inline fe256 fe_sub_raw(const fe256& a, const fe256& b, uint64_t& borrow_out) noexcept {
    fe256 r{};
    uint64_t borrow = 0ULL;
    for (size_t i = 0U; i < 4U; ++i) {
        const __uint128_t sub = static_cast<__uint128_t>(b.w[i]) + static_cast<__uint128_t>(borrow);
        if (static_cast<__uint128_t>(a.w[i]) >= sub) {
            r.w[i] = static_cast<uint64_t>(static_cast<__uint128_t>(a.w[i]) - sub);
            borrow = 0ULL;
        } else {
            r.w[i] = static_cast<uint64_t>((static_cast<__uint128_t>(1U) << 64U) + static_cast<__uint128_t>(a.w[i]) - sub);
            borrow = 1ULL;
        }
    }
    borrow_out = borrow;
    return r;
}

inline fe256 fe_add_mod_p(const fe256& a, const fe256& b) noexcept {
    fe256 r{};
    uint64_t carry = 0ULL;
    for (size_t i = 0U; i < 4U; ++i) {
        const __uint128_t s = static_cast<__uint128_t>(a.w[i]) + static_cast<__uint128_t>(b.w[i]) + carry;
        r.w[i] = static_cast<uint64_t>(s);
        carry  = static_cast<uint64_t>(s >> 64U);
    }
    if (carry != 0ULL || fe_cmp(r, P256_PRIME) >= 0) {
        uint64_t brw = 0ULL;
        r = fe_sub_raw(r, P256_PRIME, brw);
    }
    return r;
}

inline fe256 fe_sub_mod_p(const fe256& a, const fe256& b) noexcept {
    if (fe_cmp(a, b) >= 0) {
        uint64_t brw = 0ULL;
        return fe_sub_raw(a, b, brw);
    }
    uint64_t brw = 0ULL;
    const fe256 diff = fe_sub_raw(P256_PRIME, b, brw);
    return fe_add_mod_p(a, diff);
}

// Montgomery multiplication `a * b * 2^{-256} mod P_256`.
// Because `P_256.w[0] == 0xFFFFFFFFFFFFFFFF == -1 (mod 2^64)`, `-P_256^{-1} mod 2^64 == +1`!
inline fe256 fe_mont_mul_p(const fe256& a, const fe256& b) noexcept {
    uint64_t t[5] = {0ULL, 0ULL, 0ULL, 0ULL, 0ULL};
    for (size_t i = 0U; i < 4U; ++i) {
        __uint128_t carry = 0U;
        for (size_t j = 0U; j < 4U; ++j) {
            const __uint128_t cur = static_cast<__uint128_t>(t[j]) +
                                    static_cast<__uint128_t>(a.w[i]) * static_cast<__uint128_t>(b.w[j]) +
                                    carry;
            t[j]  = static_cast<uint64_t>(cur);
            carry = cur >> 64U;
        }
        const __uint128_t top1 = static_cast<__uint128_t>(t[4]) + carry;
        t[4] = static_cast<uint64_t>(top1);
        const uint64_t t5 = static_cast<uint64_t>(top1 >> 64U);

        const uint64_t m = t[0]; // mu = -P_256^{-1} mod 2^64 = 1
        __uint128_t rcarry = (static_cast<__uint128_t>(t[0]) +
                              static_cast<__uint128_t>(m) * static_cast<__uint128_t>(P256_PRIME.w[0])) >> 64U;
        for (size_t j = 1U; j < 4U; ++j) {
            const __uint128_t cur = static_cast<__uint128_t>(t[j]) +
                                    static_cast<__uint128_t>(m) * static_cast<__uint128_t>(P256_PRIME.w[j]) +
                                    rcarry;
            t[j - 1U] = static_cast<uint64_t>(cur);
            rcarry    = cur >> 64U;
        }
        const __uint128_t top2 = static_cast<__uint128_t>(t[4]) + rcarry;
        t[3] = static_cast<uint64_t>(top2);
        t[4] = t5 + static_cast<uint64_t>(top2 >> 64U);
    }
    fe256 out{{t[0], t[1], t[2], t[3]}};
    if (t[4] != 0ULL || fe_cmp(out, P256_PRIME) >= 0) {
        uint64_t brw = 0ULL;
        out = fe_sub_raw(out, P256_PRIME, brw);
    }
    return out;
}

inline fe256 fe_to_mont_p(fe256 x) noexcept {
    for (size_t i = 0U; i < 256U; ++i) {
        x = fe_add_mod_p(x, x);
    }
    return x;
}

inline fe256 fe_from_mont_p(const fe256& xm) noexcept {
    static constexpr fe256 ONE_RAW = {{1ULL, 0ULL, 0ULL, 0ULL}};
    return fe_mont_mul_p(xm, ONE_RAW);
}

inline bool is_valid_compressed_p256_point(const uint8_t* data33) noexcept {
    if (data33[0] != 0x02U && data33[0] != 0x03U) {
        return false;
    }
    if (is_zero_bytes_sdk(data33 + 1U, 32U)) {
        return false;
    }
    const fe256 x = fe_from_be32(data33 + 1U);
    if (fe_cmp(x, P256_PRIME) >= 0) {
        return false;
    }

    // Evaluate `rhs = (x^3 - 3x + B) mod P_256`
    const fe256 xm  = fe_to_mont_p(x);
    const fe256 x2m = fe_mont_mul_p(xm, xm);
    const fe256 x3  = fe_from_mont_p(fe_mont_mul_p(x2m, xm));
    const fe256 x_3 = fe_add_mod_p(fe_add_mod_p(x, x), x);
    const fe256 rhs = fe_add_mod_p(fe_sub_mod_p(x3, x_3), P256_B);

    // Euler criterion: `rhs^((P_256 - 1)/2) == 1 mod P_256`
    fe256 base_m = fe_to_mont_p(rhs);
    fe256 acc_m  = fe_to_mont_p(fe256{{1ULL, 0ULL, 0ULL, 0ULL}});
    for (size_t limb = 0U; limb < 4U; ++limb) {
        uint64_t word = P256_EULER_EXP.w[limb];
        for (size_t bit = 0U; bit < 64U; ++bit) {
            if ((word & 1ULL) != 0ULL) {
                acc_m = fe_mont_mul_p(acc_m, base_m);
            }
            base_m = fe_mont_mul_p(base_m, base_m);
            word >>= 1U;
        }
    }
    const fe256 euler = fe_from_mont_p(acc_m);
    return euler.w[0] == 1ULL && euler.w[1] == 0ULL && euler.w[2] == 0ULL && euler.w[3] == 0ULL;
}

} // namespace detail_p256_curve

inline void validate_compressed_pub_r1(
    const eosio::public_key& pk,
    const char*              err_msg = "expected valid compressed 33-byte NIST P-256 PUB_R1 curve point"
) {
    eosio::check(pk.curve == 1U, err_msg);
    eosio::check(detail_p256_curve::is_valid_compressed_p256_point(pk.data.data()), err_msg);
}

inline void verify_low_s_r1_signature(
    const eosio::checksum256& digest,
    const eosio::signature&   sig,
    const eosio::public_key&  expected_pubkey
) {
    validate_compressed_pub_r1(expected_pubkey);
    eosio::check(sig.curve == 1U, "signature must use NIST P-256 (SIG_R1)");
    const uint8_t hdr = sig.data[0];
    eosio::check(hdr >= 31U && hdr <= 34U, "invalid compact R1 signature recovery header");

    const uint8_t* r_be = sig.data.data() + 1U;
    const uint8_t* s_be = sig.data.data() + 33U;
    eosio::check(!is_zero_bytes_sdk(r_be, 32U) && cmp_be32_sdk(r_be, SDK_P256_ORDER_BE.data()) < 0, "P-256 r out of range");
    eosio::check(!is_zero_bytes_sdk(s_be, 32U) && cmp_be32_sdk(s_be, SDK_P256_HALF_ORDER_BE.data()) <= 0, "non-canonical high-S P-256 signature rejected");

    eosio::assert_recover_key(digest, sig, expected_pubkey);
}

inline eosio::checksum256 pubkey_sha256_index(const eosio::public_key& pk) {
    uint8_t raw[34U] = {0U};
    raw[0] = pk.curve;
    std::memcpy(raw + 1U, pk.data.data(), 33U);
    return eosio::sha256(reinterpret_cast<const char*>(raw), sizeof(raw));
}

struct arcade_session_row {
    uint64_t              session_id               = 0ULL;
    eosio::name           player                   = {};
    uint64_t              table_id                 = 0ULL;
    eosio::public_key     session_pubkey           = {};
    uint32_t              allowed_actions_mask     = SESS_GAMEPLAY_ALLOWED_MASK;
    uint8_t               transfer_rights          = 0U; // Hard invariant: strictly 0
    uint32_t              ttl_sec                  = 0U; // Hard invariant: 1..7200
    int64_t               max_bet_spx              = 0LL;
    int64_t               max_cumulative_wager_spx = 0LL;
    int64_t               cumulative_wagered_spx   = 0LL;
    eosio::time_point_sec created_at               = {};
    eosio::time_point_sec expires_at               = {};
    uint8_t               status                   = SESSION_STATUS_ACTIVE;

    uint64_t primary_key() const { return session_id; }
    __uint128_t by_player_table() const {
        return (static_cast<__uint128_t>(player.value) << 64U) | static_cast<__uint128_t>(table_id);
    }
    eosio::checksum256 by_pubkey() const { return pubkey_sha256_index(session_pubkey); }

    EOSLIB_SERIALIZE(arcade_session_row,
        (session_id)(player)(table_id)(session_pubkey)(allowed_actions_mask)
        (transfer_rights)(ttl_sec)(max_bet_spx)(max_cumulative_wager_spx)(cumulative_wagered_spx)
        (created_at)(expires_at)(status))
};

static constexpr size_t MAX_SESSION_SIG_REPLAY_ENTRIES = 512U;

struct session_sig_replay_row {
    uint64_t                        session_id       = 0ULL;
    std::vector<eosio::checksum256> used_sig_digests = {};

    uint64_t primary_key() const { return session_id; }

    EOSLIB_SERIALIZE(session_sig_replay_row, (session_id)(used_sig_digests))
};

using session_sig_replays_table = eosio::multi_index<"sessreplay"_n, session_sig_replay_row>;

inline void erase_session_replay_row(eosio::name contract_self, uint64_t session_id) {
    if (contract_self == eosio::name{} || session_id == 0ULL) {
        return;
    }
    session_sig_replays_table replays(contract_self, contract_self.value);
    auto rit = replays.find(session_id);
    if (rit != replays.end()) {
        replays.erase(rit);
    }
}

inline void record_and_check_session_sig_antireplay(
    eosio::name             contract_self,
    eosio::name             player,
    uint64_t                session_id,
    const eosio::signature& session_sig_r1
) {
    eosio::check(contract_self != eosio::name{} && session_id > 0ULL, "invalid session replay tracking target");
    const auto packed_sig = eosio::pack(session_sig_r1);
    const eosio::checksum256 sig_digest = eosio::sha256(
        packed_sig.data(), static_cast<uint32_t>(packed_sig.size())
    );
#ifdef SP8DE_ACTIVE_WASM32_RAM_SELF_PAYER
    const eosio::name eff_payer = contract_self;
    (void)player;
#else
    const eosio::name eff_payer = (player != eosio::name{}) ? player : contract_self;
#endif
    session_sig_replays_table replays(contract_self, contract_self.value);
    auto rit = replays.find(session_id);
    if (rit == replays.end()) {
        replays.emplace(eff_payer, [&](auto& row) {
            row.session_id = session_id;
            row.used_sig_digests.push_back(sig_digest);
        });
    } else {
        for (const auto& seen : rit->used_sig_digests) {
            eosio::check(seen != sig_digest, "replayed @spade.play session signature rejected");
        }
        eosio::check(
            rit->used_sig_digests.size() < MAX_SESSION_SIG_REPLAY_ENTRIES,
            "@spade.play session reached max signed actions; rotate session"
        );
        replays.modify(rit, eff_payer, [&](auto& row) {
            row.used_sig_digests.push_back(sig_digest);
        });
    }
}

// High-privilege custody/admin check: strictly requires `actor@active` (rejects `actor@spade.play`!).
inline void require_active_only_auth(eosio::name actor) {
    eosio::require_auth(eosio::permission_level{actor, "active"_n});
}

namespace detail_session_perm {

template <typename Perm, typename = void>
struct has_perm_level_has_auth : std::false_type {};

template <typename Perm>
struct has_perm_level_has_auth<
    Perm,
    std::void_t<decltype(eosio::has_auth(std::declval<const Perm&>()))>
> : std::true_type {};

template <typename Perm>
inline void require_active_for_unsigned_wager(const Perm& perm) {
    if constexpr (has_perm_level_has_auth<Perm>::value) {
        eosio::check(
            eosio::has_auth(perm),
            "@spade.play wagers must use signed session action (placespins/placeplinkos/placecrashs/dealbjs)"
        );
    }
    eosio::require_auth(perm);
}

} // namespace detail_session_perm

template <typename SessionsTable>
inline uint64_t mint_spade_play_session(
    SessionsTable&            sessions_tbl,
    uint64_t                  next_session_id,
    eosio::name               player,
    uint64_t                  table_id,
    const eosio::public_key&  session_pubkey,
    uint32_t                  ttl_sec,
    int64_t                   max_bet_spx,
    uint32_t                  allowed_actions_mask,
    eosio::time_point_sec     now,
    int64_t                   max_cumulative_wager_spx = 0LL
) {
    require_active_only_auth(player);
    eosio::check(table_id > 0ULL, "session table_id must be > 0 (wildcard table_id == 0 banned)");
    validate_compressed_pub_r1(session_pubkey, "session_pubkey must be a valid compressed 33-byte NIST P-256 curve point");
    eosio::check(
        ttl_sec >= 1U && ttl_sec <= MAX_SPADE_PLAY_TTL_SEC,
        "session ttl_sec must be in 1..7200 (max 2h @spade.play TTL)"
    );
    eosio::check(max_bet_spx > 0LL, "session max_bet_spx must be positive");

    int64_t eff_cum_cap = max_cumulative_wager_spx;
    if (eff_cum_cap == 0LL) {
        const __uint128_t def_cap = static_cast<__uint128_t>(static_cast<uint64_t>(max_bet_spx)) *
                                    static_cast<__uint128_t>(DEFAULT_SESSION_CUMULATIVE_MULT);
        eff_cum_cap = (def_cap > static_cast<__uint128_t>(0x7FFFFFFFFFFFFFFFULL))
            ? 0x7FFFFFFFFFFFFFFFLL
            : static_cast<int64_t>(def_cap);
    }
    eosio::check(eff_cum_cap >= max_bet_spx, "max_cumulative_wager_spx must be >= max_bet_spx");

    eosio::check(
        allowed_actions_mask != 0U &&
        (allowed_actions_mask & ~SESS_GAMEPLAY_ALLOWED_MASK) == 0U &&
        (allowed_actions_mask & SESS_FORBIDDEN_RIGHTS_MASK) == 0U,
        "session allowed_actions_mask cannot grant transfer, withdrawal, or admin rights"
    );

    // Erase any prior (active, expired, or revoked) rows for `(player, table_id)` (`0` RAM accumulation!)
    auto by_pt = sessions_tbl.template get_index<"byplayertbl"_n>();
    const __uint128_t pt_key = (static_cast<__uint128_t>(player.value) << 64U) | static_cast<__uint128_t>(table_id);
    std::vector<uint64_t> to_erase;
    for (auto it = by_pt.lower_bound(pt_key); it != by_pt.end() && it->by_player_table() == pt_key; ++it) {
        to_erase.push_back(it->session_id);
    }
    for (uint64_t old_id : to_erase) {
        auto sit = sessions_tbl.find(old_id);
        if (sit != sessions_tbl.end()) {
            sessions_tbl.erase(sit);
        }
        erase_session_replay_row(sessions_tbl.get_code(), old_id);
    }
    erase_session_replay_row(sessions_tbl.get_code(), next_session_id);

    const eosio::time_point_sec exp_at(now.sec_since_epoch() + ttl_sec);
    sessions_tbl.emplace(player, [&](auto& row) {
        row.session_id               = next_session_id;
        row.player                   = player;
        row.table_id                 = table_id;
        row.session_pubkey           = session_pubkey;
        row.allowed_actions_mask     = allowed_actions_mask;
        row.transfer_rights          = 0U;
        row.ttl_sec                  = ttl_sec;
        row.max_bet_spx              = max_bet_spx;
        row.max_cumulative_wager_spx = eff_cum_cap;
        row.cumulative_wagered_spx   = 0LL;
        row.created_at               = now;
        row.expires_at               = exp_at;
        row.status                   = SESSION_STATUS_ACTIVE;
    });
    return next_session_id;
}

template <typename SessionsTable>
inline void revoke_spade_play_session(
    SessionsTable&        sessions_tbl,
    eosio::name           player,
    uint64_t              table_id,
    eosio::time_point_sec now
) {
    (void)now;
    require_active_only_auth(player);
    eosio::check(table_id > 0ULL, "session table_id must be > 0");
    auto by_pt = sessions_tbl.template get_index<"byplayertbl"_n>();
    const __uint128_t pt_key = (static_cast<__uint128_t>(player.value) << 64U) | static_cast<__uint128_t>(table_id);
    std::vector<uint64_t> to_erase;
    for (auto it = by_pt.lower_bound(pt_key); it != by_pt.end() && it->by_player_table() == pt_key; ++it) {
        to_erase.push_back(it->session_id);
    }
    eosio::check(!to_erase.empty(), "no active @spade.play session found for (player, table_id)");
    for (uint64_t sid : to_erase) {
        auto sit = sessions_tbl.find(sid);
        if (sit != sessions_tbl.end()) {
            sessions_tbl.erase(sit);
        }
        erase_session_replay_row(sessions_tbl.get_code(), sid);
    }
}

// Looks up the active `session_id` for `(player, table_id)` on `sessions_tbl` (`table_id > 0`).
template <typename SessionsTable>
inline uint64_t lookup_active_session_id(
    const SessionsTable& sessions_tbl,
    eosio::name          player,
    uint64_t             table_id
) {
    eosio::check(table_id > 0ULL, "signed @spade.play session requires table_id > 0");
    auto by_pt = sessions_tbl.template get_index<"byplayertbl"_n>();
    const __uint128_t exact_key =
        (static_cast<__uint128_t>(player.value) << 64U) | static_cast<__uint128_t>(table_id);
    for (auto it = by_pt.lower_bound(exact_key); it != by_pt.end() && it->by_player_table() == exact_key; ++it) {
        if (it->status == SESSION_STATUS_ACTIVE) {
            return it->session_id;
        }
    }
    eosio::check(false, "no active @spade.play session registered for (player, table_id)");
    return 0ULL;
}

// Verifies unsigned gameplay actions (`GAME-05` / `CUST-08`):
//   - Unsigned positive-wager entrypoints (`wager_spx > 0LL`) STRICTLY require `player@active`
//     (rejecting unsigned `@spade.play` wagers with an explicit error directing callers to
//     `placespins`/`placeplinkos`/`placecrashs`/`dealbjs`, while NEVER blocking `player@active`
//     even when an active or expired `@spade.play` session row exists, and cleaning up expired rows).
//   - Zero-wager follow-up actions (`wager_spx == 0LL`: `hitbj`, `standbj`, `cashout`) allow
//     `player@spade.play` when backed by a valid non-expired `arcade_session_row` on `table_id > 0`,
//     or fall through cleanly to `player@active`.
template <typename SessionsTable>
inline void authorize_gameplay_action(
    SessionsTable&        sessions_tbl,
    eosio::name           player,
    uint64_t              table_id,
    uint32_t              required_action_bit,
    int64_t               wager_spx,
    eosio::time_point_sec now
) {
    eosio::require_auth(player);
    eosio::check(wager_spx >= 0LL, "wager_spx cannot be negative");

    if (wager_spx > 0LL) {
        detail_session_perm::require_active_for_unsigned_wager(
            eosio::permission_level{player, "active"_n}
        );
        if (table_id > 0ULL) {
            auto by_pt = sessions_tbl.template get_index<"byplayertbl"_n>();
            const __uint128_t exact_key =
                (static_cast<__uint128_t>(player.value) << 64U) | static_cast<__uint128_t>(table_id);
            std::vector<uint64_t> expired_ids;
            for (auto it = by_pt.lower_bound(exact_key); it != by_pt.end() && it->by_player_table() == exact_key; ++it) {
                if (!(now < it->expires_at)) {
                    expired_ids.push_back(it->session_id);
                }
            }
            for (uint64_t eid : expired_ids) {
                auto sit = sessions_tbl.find(eid);
                if (sit != sessions_tbl.end()) {
                    sessions_tbl.erase(sit);
                }
                erase_session_replay_row(sessions_tbl.get_code(), eid);
            }
        }
        return;
    }

    if (table_id > 0ULL) {
        auto by_pt = sessions_tbl.template get_index<"byplayertbl"_n>();
        const __uint128_t exact_key =
            (static_cast<__uint128_t>(player.value) << 64U) | static_cast<__uint128_t>(table_id);

        uint64_t matched_id = 0ULL;
        bool     found      = false;
        arcade_session_row cached{};
        for (auto it = by_pt.lower_bound(exact_key); it != by_pt.end() && it->by_player_table() == exact_key; ++it) {
            if (it->status == SESSION_STATUS_ACTIVE) {
                cached     = *it;
                matched_id = it->session_id;
                found      = true;
                break;
            }
        }

        if (found) {
            const bool invariants_ok =
                (cached.transfer_rights == 0U) &&
                (cached.ttl_sec >= 1U && cached.ttl_sec <= MAX_SPADE_PLAY_TTL_SEC) &&
                ((cached.allowed_actions_mask & SESS_FORBIDDEN_RIGHTS_MASK) == 0U);
            const bool not_expired    = (now < cached.expires_at);
            const bool action_allowed = ((cached.allowed_actions_mask & required_action_bit) != 0U);

            if (invariants_ok && not_expired && action_allowed) {
                return;
            }

            // Expired or disallowed session row: fall through to `player@active` so `@active` is never bricked!
            eosio::require_auth(eosio::permission_level{player, "active"_n});
            if (!not_expired) {
                auto sit = sessions_tbl.find(matched_id);
                if (sit != sessions_tbl.end()) {
                    sessions_tbl.erase(sit);
                }
                erase_session_replay_row(sessions_tbl.get_code(), matched_id);
            }
            return;
        }
    }

    // No valid active `@spade.play` session for `(player, table_id)`: strictly require `player@active`!
    eosio::require_auth(eosio::permission_level{player, "active"_n});
}

// Domain-separated digest (`125B` preimage) for signed `@spade.play` enclave/session payloads (`CUST-08`):
inline eosio::checksum256 compute_signed_session_action_digest_v1(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               player,
    uint64_t                  table_id,
    uint64_t                  session_id,
    uint32_t                  required_action_bit,
    int64_t                   wager_spx,
    const eosio::checksum256& payload_hash_32b
) {
    static constexpr char TAG[] = "SP8DE_PLAY_ACT_V1"; // 17 bytes
    uint8_t buf[17U + 32U + 8U + 8U + 8U + 8U + 4U + 8U + 32U] = {0U};
    static_assert(sizeof(buf) == 125U, "SP8DE_PLAY_ACT_V1 preimage must be exact 125 bytes");
    std::memcpy(buf + 0U, TAG, 17U);
    const auto cid = chain_id.extract_as_byte_array();
    std::memcpy(buf + 17U, cid.data(), 32U);
    write_le64_sdk(buf + 49U, contract_self.value);
    write_le64_sdk(buf + 57U, player.value);
    write_le64_sdk(buf + 65U, table_id);
    write_le64_sdk(buf + 73U, session_id);
    write_le32_sdk(buf + 81U, required_action_bit);
    write_le64_sdk(buf + 85U, static_cast<uint64_t>(wager_spx));
    const auto ph = payload_hash_32b.extract_as_byte_array();
    std::memcpy(buf + 93U, ph.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Domain-separated V2 digest (`133B` preimage) binding `cumulative_wagered_spx` (pre-debit) for
// strict monotonic per-session action ordering (`SC-MED-03`):
inline eosio::checksum256 compute_signed_session_action_digest_v2(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               player,
    uint64_t                  table_id,
    uint64_t                  session_id,
    uint32_t                  required_action_bit,
    int64_t                   wager_spx,
    int64_t                   cumulative_wagered_before_spx,
    const eosio::checksum256& payload_hash_32b
) {
    static constexpr char TAG[] = "SP8DE_PLAY_ACT_V2"; // 17 bytes
    uint8_t buf[17U + 32U + 8U + 8U + 8U + 8U + 4U + 8U + 8U + 32U] = {0U};
    static_assert(sizeof(buf) == 133U, "SP8DE_PLAY_ACT_V2 preimage must be exact 133 bytes");
    std::memcpy(buf + 0U, TAG, 17U);
    const auto cid = chain_id.extract_as_byte_array();
    std::memcpy(buf + 17U, cid.data(), 32U);
    write_le64_sdk(buf + 49U, contract_self.value);
    write_le64_sdk(buf + 57U, player.value);
    write_le64_sdk(buf + 65U, table_id);
    write_le64_sdk(buf + 73U, session_id);
    write_le32_sdk(buf + 81U, required_action_bit);
    write_le64_sdk(buf + 85U, static_cast<uint64_t>(wager_spx));
    write_le64_sdk(buf + 93U, static_cast<uint64_t>(cumulative_wagered_before_spx));
    const auto ph = payload_hash_32b.extract_as_byte_array();
    std::memcpy(buf + 101U, ph.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Cryptographically binds gameplay action to `arcade_session_row.session_pubkey` via canonical low-S P-256 ECDSA.
template <typename SessionsTable>
inline void authorize_signed_session_action(
    SessionsTable&            sessions_tbl,
    eosio::name               player,
    uint64_t                  table_id,
    uint32_t                  required_action_bit,
    int64_t                   wager_spx,
    eosio::time_point_sec     now,
    const eosio::checksum256& action_digest,
    const eosio::signature&   session_sig_r1
) {
    eosio::require_auth(player);
    eosio::check(table_id > 0ULL, "signed @spade.play session requires table_id > 0");
    eosio::check(wager_spx >= 0LL, "wager_spx cannot be negative");

    auto by_pt = sessions_tbl.template get_index<"byplayertbl"_n>();
    const __uint128_t exact_key =
        (static_cast<__uint128_t>(player.value) << 64U) | static_cast<__uint128_t>(table_id);

    uint64_t matched_id = 0ULL;
    bool     found      = false;
    arcade_session_row cached{};
    for (auto it = by_pt.lower_bound(exact_key); it != by_pt.end() && it->by_player_table() == exact_key; ++it) {
        if (it->status == SESSION_STATUS_ACTIVE) {
            cached     = *it;
            matched_id = it->session_id;
            found      = true;
            break;
        }
    }
    eosio::check(found, "no active @spade.play session registered for (player, table_id)");
    eosio::check(cached.transfer_rights == 0U, "@spade.play session invariant violated: transfer_rights must be 0");
    eosio::check(cached.ttl_sec >= 1U && cached.ttl_sec <= MAX_SPADE_PLAY_TTL_SEC, "session ttl_sec exceeds 7200s");
    eosio::check(now < cached.expires_at, "@spade.play gameplay session expired");
    eosio::check(
        (cached.allowed_actions_mask & SESS_FORBIDDEN_RIGHTS_MASK) == 0U &&
        (cached.allowed_actions_mask & required_action_bit) != 0U,
        "@spade.play session not permitted for this gameplay action"
    );

    const int64_t eff_cum_cap = (cached.max_cumulative_wager_spx > 0LL)
        ? cached.max_cumulative_wager_spx
        : cached.max_bet_spx;
    if (wager_spx > 0LL) {
        eosio::check(wager_spx <= cached.max_bet_spx, "round wager exceeds @spade.play session max_bet_spx cap");
        eosio::check(
            eff_cum_cap >= wager_spx && cached.cumulative_wagered_spx <= eff_cum_cap - wager_spx,
            "round wager exceeds @spade.play session max_cumulative_wager_spx cap"
        );
    }

    verify_low_s_r1_signature(action_digest, session_sig_r1, cached.session_pubkey);
    record_and_check_session_sig_antireplay(sessions_tbl.get_code(), player, matched_id, session_sig_r1);

    if (wager_spx > 0LL) {
        auto sit = sessions_tbl.find(matched_id);
        if (sit != sessions_tbl.end()) {
            sessions_tbl.modify(sit, eosio::same_payer, [&](auto& row) {
                row.cumulative_wagered_spx += wager_spx;
            });
        }
    }
}


// ============================================================================
// Canonical Deterministic Payload-Hash Helpers for Signed `@spade.play` Wagers
// Exact little-endian fixed-byte preimages shared bit-for-bit across C++17, TS, and Kotlin (`GAME-05` / `CUST-08`).
// ============================================================================
struct roulette_bet_hash_leg_v1 {
    uint8_t bet_type    = 0U;
    uint8_t primary_num = 0U;
    int64_t amount_spx  = 0LL;
};

inline constexpr uint8_t lowest_set_pocket_from_mask_sdk(uint64_t mask_u64) noexcept {
    if (mask_u64 == 0ULL) {
        return 0U;
    }
    for (uint8_t p = 0U; p < 64U; ++p) {
        if ((mask_u64 & (1ULL << p)) != 0ULL) {
            return p;
        }
    }
    return 0U;
}

// 1. Roulette signed bets payload hash (`18 + 4 + 10*N + 32` bytes):
//    SHA256("SP8DE_ROUL_BETS_V1"(18B) || LE32(bets.size()) ||
//           [uint8(bet_type) || uint8(primary_num) || LE64(uint64_t(amount_spx))]*N || shares_commit_32b)
inline eosio::checksum256 compute_roulette_bets_payload_hash_v1(
    const std::vector<roulette_bet_hash_leg_v1>& legs,
    const eosio::checksum256&                    shares_commit = eosio::checksum256{}
) {
    static constexpr char TAG[] = "SP8DE_ROUL_BETS_V1"; // 18 bytes
    static_assert(sizeof(TAG) - 1U == 18U, "SP8DE_ROUL_BETS_V1 tag must be 18 bytes");
    const size_t n = legs.size();
    std::vector<uint8_t> buf(18U + 4U + 10U * n + 32U, 0U);
    std::memcpy(buf.data() + 0U, TAG, 18U);
    write_le32_sdk(buf.data() + 18U, static_cast<uint32_t>(n));
    size_t off = 22U;
    for (const auto& leg : legs) {
        buf[off + 0U] = leg.bet_type;
        buf[off + 1U] = leg.primary_num;
        write_le64_sdk(buf.data() + off + 2U, static_cast<uint64_t>(leg.amount_spx));
        off += 10U;
    }
    const auto sc = shares_commit.extract_as_byte_array();
    std::memcpy(buf.data() + off, sc.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

inline eosio::checksum256 compute_roulette_bets_payload_hash_v1(
    const std::vector<uint8_t>& packed_legs_10n,
    const eosio::checksum256&   shares_commit = eosio::checksum256{}
) {
    eosio::check((packed_legs_10n.size() % 10U) == 0U, "packed roulette bet legs must be a multiple of 10 bytes");
    static constexpr char TAG[] = "SP8DE_ROUL_BETS_V1"; // 18 bytes
    const uint32_t n = static_cast<uint32_t>(packed_legs_10n.size() / 10U);
    std::vector<uint8_t> buf(18U + 4U + packed_legs_10n.size() + 32U, 0U);
    std::memcpy(buf.data() + 0U, TAG, 18U);
    write_le32_sdk(buf.data() + 18U, n);
    if (!packed_legs_10n.empty()) {
        std::memcpy(buf.data() + 22U, packed_legs_10n.data(), packed_legs_10n.size());
    }
    const auto sc = shares_commit.extract_as_byte_array();
    std::memcpy(buf.data() + 22U + packed_legs_10n.size(), sc.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

template <
    typename MaskBetLeg,
    typename = std::void_t<
        decltype(std::declval<const MaskBetLeg&>().bet_type),
        decltype(std::declval<const MaskBetLeg&>().mask_u64),
        decltype(std::declval<const MaskBetLeg&>().stake_units)
    >
>
inline eosio::checksum256 compute_roulette_bets_payload_hash_v1(
    const std::vector<MaskBetLeg>& bets,
    const eosio::checksum256&      shares_commit = eosio::checksum256{}
) {
    std::vector<roulette_bet_hash_leg_v1> canonical_legs;
    canonical_legs.reserve(bets.size());
    for (const auto& b : bets) {
        canonical_legs.push_back(roulette_bet_hash_leg_v1{
            b.bet_type,
            lowest_set_pocket_from_mask_sdk(b.mask_u64),
            b.stake_units
        });
    }
    return compute_roulette_bets_payload_hash_v1(canonical_legs, shares_commit);
}

// Companion 64-bit mask encoding (`18 + 4 + 17*N + 32` bytes) accepted alongside canonical 10B/leg in `placespins`
template <typename MaskBetLeg>
inline eosio::checksum256 compute_roulette_bets_mask64_payload_hash_v1(
    const std::vector<MaskBetLeg>& bets,
    const eosio::checksum256&      shares_commit = eosio::checksum256{}
) {
    static constexpr char TAG[] = "SP8DE_ROUL_BETS_V1"; // 18 bytes
    const size_t n = bets.size();
    std::vector<uint8_t> buf(18U + 4U + 17U * n + 32U, 0U);
    std::memcpy(buf.data() + 0U, TAG, 18U);
    write_le32_sdk(buf.data() + 18U, static_cast<uint32_t>(n));
    size_t off = 22U;
    for (const auto& b : bets) {
        buf[off + 0U] = b.bet_type;
        write_le64_sdk(buf.data() + off + 1U, b.mask_u64);
        write_le64_sdk(buf.data() + off + 9U, static_cast<uint64_t>(b.stake_units));
        off += 17U;
    }
    const auto sc = shares_commit.extract_as_byte_array();
    std::memcpy(buf.data() + off, sc.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

// 2. Plinko signed bet payload hash (`61` bytes):
//    SHA256("SP8DE_PLINKO_BET_V1"(19B) || uint8(rows) || uint8(risk_level) || LE64(uint64_t(wager_spx)) || shares_commit_32b)
inline eosio::checksum256 compute_plinko_bet_payload_hash_v1(
    uint8_t                   rows,
    uint8_t                   risk_level,
    int64_t                   wager_spx,
    const eosio::checksum256& shares_commit = eosio::checksum256{}
) {
    static constexpr char TAG[] = "SP8DE_PLINKO_BET_V1"; // 19 bytes
    uint8_t buf[19U + 1U + 1U + 8U + 32U] = {0U};
    static_assert(sizeof(buf) == 61U, "SP8DE_PLINKO_BET_V1 preimage must be exact 61 bytes");
    std::memcpy(buf + 0U, TAG, 19U);
    buf[19U] = rows;
    buf[20U] = risk_level;
    write_le64_sdk(buf + 21U, static_cast<uint64_t>(wager_spx));
    const auto sc = shares_commit.extract_as_byte_array();
    std::memcpy(buf + 29U, sc.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// 3. Crash signed bet payload hash (`38` bytes):
//    SHA256("SP8DE_CRASH_BET_V1"(18B) || LE64(round_id) || LE64(uint64_t(wager_spx)) || LE32(target_cashout_bps))
inline eosio::checksum256 compute_crash_bet_payload_hash_v1(
    uint64_t round_id,
    int64_t  wager_spx,
    uint32_t target_cashout_bps
) {
    static constexpr char TAG[] = "SP8DE_CRASH_BET_V1"; // 18 bytes
    uint8_t buf[18U + 8U + 8U + 4U] = {0U};
    static_assert(sizeof(buf) == 38U, "SP8DE_CRASH_BET_V1 preimage must be exact 38 bytes");
    std::memcpy(buf + 0U, TAG, 18U);
    write_le64_sdk(buf + 18U, round_id);
    write_le64_sdk(buf + 26U, static_cast<uint64_t>(wager_spx));
    write_le32_sdk(buf + 34U, target_cashout_bps);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// 4. Blackjack signed deal payload hash (`32` bytes):
//    SHA256("SP8DE_BJ_DEAL_V1"(16B) || LE64(shoe_id) || LE64(uint64_t(wager_spx)))
inline eosio::checksum256 compute_bj_deal_payload_hash_v1(
    uint64_t shoe_id,
    int64_t  wager_spx
) {
    static constexpr char TAG[] = "SP8DE_BJ_DEAL_V1"; // 16 bytes
    uint8_t buf[16U + 8U + 8U] = {0U};
    static_assert(sizeof(buf) == 32U, "SP8DE_BJ_DEAL_V1 preimage must be exact 32 bytes");
    std::memcpy(buf + 0U, TAG, 16U);
    write_le64_sdk(buf + 16U, shoe_id);
    write_le64_sdk(buf + 24U, static_cast<uint64_t>(wager_spx));
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

inline void verify_low_s_r1_signature_either_digest(
    const eosio::checksum256& primary_digest,
    const eosio::checksum256& fallback_digest,
    const eosio::signature&   sig,
    const eosio::public_key&  expected_pubkey
) {
    validate_compressed_pub_r1(expected_pubkey);
    eosio::check(sig.curve == 1U, "signature must use NIST P-256 (SIG_R1)");
    const uint8_t hdr = sig.data[0];
    eosio::check(hdr >= 31U && hdr <= 34U, "invalid compact R1 signature recovery header");
    const uint8_t* r_be = sig.data.data() + 1U;
    const uint8_t* s_be = sig.data.data() + 33U;
    eosio::check(!is_zero_bytes_sdk(r_be, 32U) && cmp_be32_sdk(r_be, SDK_P256_ORDER_BE.data()) < 0, "P-256 r out of range");
    eosio::check(!is_zero_bytes_sdk(s_be, 32U) && cmp_be32_sdk(s_be, SDK_P256_HALF_ORDER_BE.data()) <= 0, "non-canonical high-S P-256 signature rejected");

    if (eosio::recover_key(primary_digest, sig) == expected_pubkey) {
        return;
    }
    eosio::assert_recover_key(fallback_digest, sig, expected_pubkey);
}

template <typename SessionsTable>
inline void authorize_signed_session_action_either_digest(
    SessionsTable&            sessions_tbl,
    eosio::name               player,
    uint64_t                  table_id,
    uint32_t                  required_action_bit,
    int64_t                   wager_spx,
    eosio::time_point_sec     now,
    const eosio::checksum256& primary_action_digest,
    const eosio::checksum256& fallback_action_digest,
    const eosio::signature&   session_sig_r1
) {
    eosio::require_auth(player);
    eosio::check(table_id > 0ULL, "signed @spade.play session requires table_id > 0");
    eosio::check(wager_spx >= 0LL, "wager_spx cannot be negative");

    auto by_pt = sessions_tbl.template get_index<"byplayertbl"_n>();
    const __uint128_t exact_key =
        (static_cast<__uint128_t>(player.value) << 64U) | static_cast<__uint128_t>(table_id);

    uint64_t matched_id = 0ULL;
    bool     found      = false;
    arcade_session_row cached{};
    for (auto it = by_pt.lower_bound(exact_key); it != by_pt.end() && it->by_player_table() == exact_key; ++it) {
        if (it->status == SESSION_STATUS_ACTIVE) {
            cached     = *it;
            matched_id = it->session_id;
            found      = true;
            break;
        }
    }
    eosio::check(found, "no active @spade.play session registered for (player, table_id)");
    eosio::check(cached.transfer_rights == 0U, "@spade.play session invariant violated: transfer_rights must be 0");
    eosio::check(cached.ttl_sec >= 1U && cached.ttl_sec <= MAX_SPADE_PLAY_TTL_SEC, "session ttl_sec exceeds 7200s");
    eosio::check(now < cached.expires_at, "@spade.play gameplay session expired");
    eosio::check(
        (cached.allowed_actions_mask & SESS_FORBIDDEN_RIGHTS_MASK) == 0U &&
        (cached.allowed_actions_mask & required_action_bit) != 0U,
        "@spade.play session not permitted for this gameplay action"
    );

    const int64_t eff_cum_cap = (cached.max_cumulative_wager_spx > 0LL)
        ? cached.max_cumulative_wager_spx
        : cached.max_bet_spx;
    if (wager_spx > 0LL) {
        eosio::check(wager_spx <= cached.max_bet_spx, "round wager exceeds @spade.play session max_bet_spx cap");
        eosio::check(
            eff_cum_cap >= wager_spx && cached.cumulative_wagered_spx <= eff_cum_cap - wager_spx,
            "round wager exceeds @spade.play session max_cumulative_wager_spx cap"
        );
    }

    verify_low_s_r1_signature_either_digest(primary_action_digest, fallback_action_digest, session_sig_r1, cached.session_pubkey);
    record_and_check_session_sig_antireplay(sessions_tbl.get_code(), player, matched_id, session_sig_r1);

    if (wager_spx > 0LL) {
        auto sit = sessions_tbl.find(matched_id);
        if (sit != sessions_tbl.end()) {
            sessions_tbl.modify(sit, eosio::same_payer, [&](auto& row) {
                row.cumulative_wagered_spx += wager_spx;
            });
        }
    }
}

template <typename SessionsTable>
inline void authorize_signed_gameplay_action(
    SessionsTable&            sessions_tbl,
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               player,
    uint64_t                  table_id,
    uint32_t                  required_action_bit,
    int64_t                   wager_spx,
    eosio::time_point_sec     now,
    const eosio::checksum256& payload_hash_32b,
    const eosio::signature&   session_sig_r1
) {
    eosio::require_auth(player);
    eosio::check(table_id > 0ULL, "signed @spade.play session requires table_id > 0");
    eosio::check(wager_spx >= 0LL, "wager_spx cannot be negative");

    auto by_pt = sessions_tbl.template get_index<"byplayertbl"_n>();
    const __uint128_t exact_key =
        (static_cast<__uint128_t>(player.value) << 64U) | static_cast<__uint128_t>(table_id);

    uint64_t matched_id = 0ULL;
    bool     found      = false;
    arcade_session_row cached{};
    for (auto it = by_pt.lower_bound(exact_key); it != by_pt.end() && it->by_player_table() == exact_key; ++it) {
        if (it->status == SESSION_STATUS_ACTIVE) {
            cached     = *it;
            matched_id = it->session_id;
            found      = true;
            break;
        }
    }
    eosio::check(found, "no active @spade.play session registered for (player, table_id)");
    eosio::check(cached.transfer_rights == 0U, "@spade.play session invariant violated: transfer_rights must be 0");
    eosio::check(cached.ttl_sec >= 1U && cached.ttl_sec <= MAX_SPADE_PLAY_TTL_SEC, "session ttl_sec exceeds 7200s");
    eosio::check(now < cached.expires_at, "@spade.play gameplay session expired");
    eosio::check(
        (cached.allowed_actions_mask & SESS_FORBIDDEN_RIGHTS_MASK) == 0U &&
        (cached.allowed_actions_mask & required_action_bit) != 0U,
        "@spade.play session not permitted for this gameplay action"
    );

    const int64_t eff_cum_cap = (cached.max_cumulative_wager_spx > 0LL)
        ? cached.max_cumulative_wager_spx
        : cached.max_bet_spx;
    if (wager_spx > 0LL) {
        eosio::check(wager_spx <= cached.max_bet_spx, "round wager exceeds @spade.play session max_bet_spx cap");
        eosio::check(
            eff_cum_cap >= wager_spx && cached.cumulative_wagered_spx <= eff_cum_cap - wager_spx,
            "round wager exceeds @spade.play session max_cumulative_wager_spx cap"
        );
    }

    const auto digest_v2 = compute_signed_session_action_digest_v2(
        chain_id, contract_self, player, table_id, matched_id,
        required_action_bit, wager_spx, cached.cumulative_wagered_spx, payload_hash_32b
    );
    const auto digest_v1 = compute_signed_session_action_digest_v1(
        chain_id, contract_self, player, table_id, matched_id,
        required_action_bit, wager_spx, payload_hash_32b
    );
    verify_low_s_r1_signature_either_digest(digest_v2, digest_v1, session_sig_r1, cached.session_pubkey);
    record_and_check_session_sig_antireplay(contract_self, player, matched_id, session_sig_r1);

    if (wager_spx > 0LL) {
        auto sit = sessions_tbl.find(matched_id);
        if (sit != sessions_tbl.end()) {
            sessions_tbl.modify(sit, eosio::same_payer, [&](auto& row) {
                row.cumulative_wagered_spx += wager_spx;
            });
        }
    }
}

template <typename SessionsTable>
inline void authorize_signed_gameplay_action_either_payload(
    SessionsTable&            sessions_tbl,
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               player,
    uint64_t                  table_id,
    uint32_t                  required_action_bit,
    int64_t                   wager_spx,
    eosio::time_point_sec     now,
    const eosio::checksum256& primary_payload_hash_32b,
    const eosio::checksum256& fallback_payload_hash_32b,
    const eosio::signature&   session_sig_r1
) {
    eosio::require_auth(player);
    eosio::check(table_id > 0ULL, "signed @spade.play session requires table_id > 0");
    eosio::check(wager_spx >= 0LL, "wager_spx cannot be negative");

    auto by_pt = sessions_tbl.template get_index<"byplayertbl"_n>();
    const __uint128_t exact_key =
        (static_cast<__uint128_t>(player.value) << 64U) | static_cast<__uint128_t>(table_id);

    uint64_t matched_id = 0ULL;
    bool     found      = false;
    arcade_session_row cached{};
    for (auto it = by_pt.lower_bound(exact_key); it != by_pt.end() && it->by_player_table() == exact_key; ++it) {
        if (it->status == SESSION_STATUS_ACTIVE) {
            cached     = *it;
            matched_id = it->session_id;
            found      = true;
            break;
        }
    }
    eosio::check(found, "no active @spade.play session registered for (player, table_id)");
    eosio::check(cached.transfer_rights == 0U, "@spade.play session invariant violated: transfer_rights must be 0");
    eosio::check(cached.ttl_sec >= 1U && cached.ttl_sec <= MAX_SPADE_PLAY_TTL_SEC, "session ttl_sec exceeds 7200s");
    eosio::check(now < cached.expires_at, "@spade.play gameplay session expired");
    eosio::check(
        (cached.allowed_actions_mask & SESS_FORBIDDEN_RIGHTS_MASK) == 0U &&
        (cached.allowed_actions_mask & required_action_bit) != 0U,
        "@spade.play session not permitted for this gameplay action"
    );

    const int64_t eff_cum_cap = (cached.max_cumulative_wager_spx > 0LL)
        ? cached.max_cumulative_wager_spx
        : cached.max_bet_spx;
    if (wager_spx > 0LL) {
        eosio::check(wager_spx <= cached.max_bet_spx, "round wager exceeds @spade.play session max_bet_spx cap");
        eosio::check(
            eff_cum_cap >= wager_spx && cached.cumulative_wagered_spx <= eff_cum_cap - wager_spx,
            "round wager exceeds @spade.play session max_cumulative_wager_spx cap"
        );
    }

    validate_compressed_pub_r1(cached.session_pubkey);
    eosio::check(session_sig_r1.curve == 1U, "signature must use NIST P-256 (SIG_R1)");
    const uint8_t hdr = session_sig_r1.data[0];
    eosio::check(hdr >= 31U && hdr <= 34U, "invalid compact R1 signature recovery header");
    const uint8_t* r_be = session_sig_r1.data.data() + 1U;
    const uint8_t* s_be = session_sig_r1.data.data() + 33U;
    eosio::check(!is_zero_bytes_sdk(r_be, 32U) && cmp_be32_sdk(r_be, SDK_P256_ORDER_BE.data()) < 0, "P-256 r out of range");
    eosio::check(!is_zero_bytes_sdk(s_be, 32U) && cmp_be32_sdk(s_be, SDK_P256_HALF_ORDER_BE.data()) <= 0, "non-canonical high-S P-256 signature rejected");

    const auto d_v2_p = compute_signed_session_action_digest_v2(
        chain_id, contract_self, player, table_id, matched_id,
        required_action_bit, wager_spx, cached.cumulative_wagered_spx, primary_payload_hash_32b
    );
    const auto d_v2_f = compute_signed_session_action_digest_v2(
        chain_id, contract_self, player, table_id, matched_id,
        required_action_bit, wager_spx, cached.cumulative_wagered_spx, fallback_payload_hash_32b
    );
    const auto d_v1_p = compute_signed_session_action_digest_v1(
        chain_id, contract_self, player, table_id, matched_id,
        required_action_bit, wager_spx, primary_payload_hash_32b
    );
    const auto d_v1_f = compute_signed_session_action_digest_v1(
        chain_id, contract_self, player, table_id, matched_id,
        required_action_bit, wager_spx, fallback_payload_hash_32b
    );
    const bool sig_ok =
        (eosio::recover_key(d_v2_p, session_sig_r1) == cached.session_pubkey) ||
        (eosio::recover_key(d_v2_f, session_sig_r1) == cached.session_pubkey) ||
        (eosio::recover_key(d_v1_p, session_sig_r1) == cached.session_pubkey);
    if (!sig_ok) {
        eosio::assert_recover_key(d_v1_f, session_sig_r1, cached.session_pubkey);
    }

    record_and_check_session_sig_antireplay(contract_self, player, matched_id, session_sig_r1);

    if (wager_spx > 0LL) {
        auto sit = sessions_tbl.find(matched_id);
        if (sit != sessions_tbl.end()) {
            sessions_tbl.modify(sit, eosio::same_payer, [&](auto& row) {
                row.cumulative_wagered_spx += wager_spx;
            });
        }
    }
}

} // namespace sp8de_game_sdk
