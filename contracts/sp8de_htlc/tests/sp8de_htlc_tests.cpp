// SPDX-License-Identifier: Apache-2.0
// Native C++17 End-to-End Test Suite for `sp8de.htlc` (`sp8de_htlc_tests.cpp`).
// Verifies 0%-protocol-fee SHA-256 HTLC swaps (cross-checked with EVM `Sp8deAtomicSwap.sol`),
// BTC/LTC Taproot Schnorr Adaptor Point (`T = t * G`) swaps, asymmetric cross-chain timelock
// safety delta (>= 3600s), pre-deposit + `openswap`/`withdrawdep`, and 100% expired refund.

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include <sp8de_htlc/sp8de_htlc.hpp>

namespace {

using namespace sp8de_htlc;

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

uint8_t hex_nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
    throw std::runtime_error("invalid hex char");
}

eosio::checksum256 cs256_from_hex(const char* hex64) {
    std::array<uint8_t, 32> out{};
    for (size_t i = 0U; i < 32U; ++i) {
        out[i] = static_cast<uint8_t>((hex_nibble(hex64[2U * i]) << 4U) | hex_nibble(hex64[2U * i + 1U]));
    }
    return eosio::checksum256(out);
}

std::vector<uint8_t> bytes_from_hex(const char* hex, size_t n_bytes) {
    std::vector<uint8_t> out(n_bytes, 0U);
    for (size_t i = 0U; i < n_bytes; ++i) {
        out[i] = static_cast<uint8_t>((hex_nibble(hex[2U * i]) << 4U) | hex_nibble(hex[2U * i + 1U]));
    }
    return out;
}

// Cross-chain test vectors shared 1:1 with `contracts_eth/test/Sp8deAtomicSwap.t.sol`
static constexpr const char* VEC_HTLC_PREIMAGE_HEX =
    "f8a6f6cff5114572d5b7b0e1019b151c6e2fc07893df86008452dfdf7ca40711";
static constexpr const char* VEC_HTLC_HASHLOCK_HEX =
    "8eb901c8e2d8a3a565a3a28719b1ce72e54b79fe80b5de71c0ba21c27cdfd2c5";
static constexpr const char* VEC_ADAPTOR_SCALAR_HEX =
    "06367980f7587331d9d4eb6bf7aabc6d71498712396d422639dc695ec9446502";
static constexpr const char* VEC_ADAPTOR_POINT33_HEX =
    "03906598b045538f52d7a9a604dad999a3fa5d6f19fc5c314b2b2c3411aacf5954";

static constexpr const char* VEC_SWAP1_ID_HEX =
    "1111111111111111111111111111111111111111111111111111111111111111";
static constexpr const char* VEC_SWAP2_ID_HEX =
    "2222222222222222222222222222222222222222222222222222222222222222";
static constexpr const char* VEC_SWAP3_ID_HEX =
    "3333333333333333333333333333333333333333333333333333333333333333";

struct unpacked_transfer {
    eosio::name  from;
    eosio::name  to;
    eosio::asset quantity;
    std::string  memo;
};

void test_sp8de_htlc_zero_fee_swaps_adaptor_and_refund() {
    const eosio::name htlc_acct  = "sp8de.htlc"_n;
    const eosio::name admin_acct = "spade.admin"_n;
    const eosio::name token_acct = "eosio.token"_n;
    const eosio::name alice_acct = "alice1111111"_n;
    const eosio::name bob_acct   = "bob111111111"_n;
    const eosio::name crank_acct = "relayer11111"_n;

    sp8de_htlc_contract htlc(htlc_acct, token_acct);
    sp8de_htlc_contract htlc_fake_tok(htlc_acct, "faketoken111"_n);

    eosio::test_env::mock_now_sec() = 1800000000U;
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();

    eosio::test_env::set_auth(admin_acct);
    htlc.init(admin_acct, token_acct);

    {
        htlc_config_singleton cfg_tbl(htlc_acct, htlc_acct.value);
        const auto cfg = cfg_tbl.get();
        eosio::check(cfg.protocol_fee_bps == 0U, "protocol_fee_bps must be 0");
        eosio::check(!cfg.paused, "htlc must not start paused");
    }

    // 1. Fake token contract rejected on wildcard `on_notify("*::transfer")`
    const std::string swap1_memo_ok =
        std::string("htlc_open:") + VEC_SWAP1_ID_HEX + ":bob111111111:" +
        VEC_HTLC_HASHLOCK_HEX + ":3600:1::" + std::to_string(1800000000U + 7200U);
    eosio::check(expect_throws([&]() {
        htlc_fake_tok.on_transfer(alice_acct, htlc_acct, eosio::asset(2500000LL, SPX_SYMBOL), swap1_memo_ok);
    }), "fake token contract must throw");

    // 2. Out-of-bounds timelocks (< 1800s or > 604800s) and unsafe asymmetric delta (< 3600s) REJECTED!
    const std::string short_tl_memo =
        std::string("htlc_open:") + VEC_SWAP1_ID_HEX + ":bob111111111:" +
        VEC_HTLC_HASHLOCK_HEX + ":1799:1";
    eosio::check(expect_throws([&]() {
        htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(2500000LL, SPX_SYMBOL), short_tl_memo);
    }), "short timelock must throw");

    const std::string bad_delta_memo =
        std::string("htlc_open:") + VEC_SWAP1_ID_HEX + ":bob111111111:" +
        VEC_HTLC_HASHLOCK_HEX + ":3600:1::" + std::to_string(1800000000U + 3600U + 1800U); // delta = 1800 < 3600!
    eosio::check(expect_throws([&]() {
        htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(2500000LL, SPX_SYMBOL), bad_delta_memo);
    }), "unsafe delta must throw");

    // 3. Open Swap #1 (EVM SHA-256 HTLC, 250.0000 SPX, 1h local lock vs 2h external lock -> 3600s delta)
    eosio::test_env::clear_dispatched_actions();
    htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(2500000LL, SPX_SYMBOL), swap1_memo_ok);
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U, "must dispatch 1 action on open");
    eosio::check(eosio::test_env::dispatched_actions()[0].act_name == "evhtlcopen"_n, "must dispatch evhtlcopen");

    // Duplicate swap_id_32b rejected
    eosio::check(expect_throws([&]() {
        htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(2500000LL, SPX_SYMBOL), swap1_memo_ok);
    }), "duplicate swap_id_32b must throw");

    const auto swap1_id = cs256_from_hex(VEC_SWAP1_ID_HEX);
    const auto preimage = cs256_from_hex(VEC_HTLC_PREIMAGE_HEX);

    // Early refund before expiry MUST fail
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct);
    eosio::check(expect_throws([&]() {
        htlc.refundhtlc(alice_acct, swap1_id);
    }), "early refund must throw");

    // Wrong preimage MUST fail
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(crank_acct);
    eosio::check(expect_throws([&]() {
        htlc.claimhtlc(crank_acct, swap1_id, eosio::sha256("wrong_preimage", 14U));
    }), "wrong preimage must throw");

    // Valid preimage claims 100% of 250.0000 SPX (`2500000` atomic units, 0% protocol fee!) to `bob111111111`
    eosio::test_env::clear_dispatched_actions();
    htlc.claimhtlc(crank_acct, swap1_id, preimage);
    eosio::check(eosio::test_env::dispatched_actions().size() == 2U, "claimhtlc must dispatch 2 actions");
    eosio::check(eosio::test_env::dispatched_actions()[0].account == token_acct, "transfer token account mismatch");
    eosio::check(eosio::test_env::dispatched_actions()[0].act_name == "transfer"_n, "inline 0 must be transfer");
    const auto xfer1 = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[0].packed_args);
    eosio::check(xfer1.from == htlc_acct, "xfer1.from mismatch");
    eosio::check(xfer1.to == bob_acct, "xfer1.to mismatch");
    eosio::check(xfer1.quantity.amount == 2500000LL, "xfer1 amount mismatch"); // Exact 100%, 0% rake/fee!
    eosio::check(eosio::test_env::dispatched_actions()[1].act_name == "evhtlcclaim"_n, "inline 1 must be evhtlcclaim");

    // Double claim rejected
    eosio::check(expect_throws([&]() {
        htlc.claimhtlc(crank_acct, swap1_id, preimage);
    }), "double claim must throw");

    // 4. Open Swap #2 (BTC Taproot Schnorr Adaptor Point `T = t * G`, 500.0000 SPX)
    // First verify invalid 33-byte point (`0x04` uncompressed prefix) is rejected
    std::string bad_adaptor_hex(66U, '1');
    bad_adaptor_hex[0] = '0';
    bad_adaptor_hex[1] = '4';
    const std::string bad_adaptor_memo =
        std::string("htlc_open:") + VEC_SWAP2_ID_HEX + ":bob111111111:" +
        "0000000000000000000000000000000000000000000000000000000000000000:7200:2:" +
        bad_adaptor_hex + ":" + std::to_string(1800000000U + 14400U);
    eosio::check(expect_throws([&]() {
        htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(5000000LL, SPX_SYMBOL), bad_adaptor_memo);
    }), "bad adaptor point must throw");

    const std::string swap2_memo_ok =
        std::string("htlc_open:") + VEC_SWAP2_ID_HEX + ":bob111111111:" +
        "0000000000000000000000000000000000000000000000000000000000000000:7200:2:" +
        VEC_ADAPTOR_POINT33_HEX + ":" + std::to_string(1800000000U + 14400U) + ":bc1p_taproot_htlc_vault";
    htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(5000000LL, SPX_SYMBOL), swap2_memo_ok);

    const auto swap2_id       = cs256_from_hex(VEC_SWAP2_ID_HEX);
    const auto adaptor_scalar = cs256_from_hex(VEC_ADAPTOR_SCALAR_HEX);

    // Pure adaptor swap with zero hashlock MUST reject `claimhtlc`
    eosio::check(expect_throws([&]() {
        htlc.claimhtlc(crank_acct, swap2_id, adaptor_scalar);
    }), "claimhtlc on pure adaptor swap must throw");

    // Wrong adaptor scalar MUST fail `t * G == T` check on secp256k1
    eosio::check(expect_throws([&]() {
        htlc.claimadaptor(crank_acct, swap2_id, preimage);
    }), "wrong adaptor scalar must throw");

    // Admin pauses new swaps -> in-flight Swap #2 MUST STILL be claimable (non-custodial safety!)
    eosio::test_env::set_auth(admin_acct);
    htlc.setpause(admin_acct, true);
    eosio::check(expect_throws([&]() {
        htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(10000LL, SPX_SYMBOL), "htlc_deposit");
    }), "paused htlc must reject new deposit");

    eosio::test_env::clear_dispatched_actions();
    htlc.claimadaptor(crank_acct, swap2_id, adaptor_scalar);
    eosio::check(eosio::test_env::dispatched_actions().size() == 2U, "claimadaptor must dispatch 2 actions");
    const auto xfer2 = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[0].packed_args);
    eosio::check(xfer2.to == bob_acct, "xfer2.to mismatch");
    eosio::check(xfer2.quantity.amount == 5000000LL, "xfer2 amount mismatch"); // Exact 100% payout!

    {
        swaps_table swaps(htlc_acct, htlc_acct.value);
        auto s2 = swaps.find(2ULL);
        eosio::check(s2 != swaps.end(), "swap 2 missing");
        eosio::check(s2->status == SWAP_STATUS_CLAIMED, "swap 2 status must be CLAIMED");
        eosio::check(s2->revealed_secret_32b == adaptor_scalar, "swap 2 revealed secret mismatch");
        eosio::check(s2->adaptor_point_33b == bytes_from_hex(VEC_ADAPTOR_POINT33_HEX, 33U), "swap 2 adaptor point mismatch");
    }

    // 5. Unpause -> Pre-deposit (`htlc_deposit`) + `openswap` + `withdrawdep` + Expired `refundhtlc`
    htlc.setpause(admin_acct, false);
    htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(4000000LL, SPX_SYMBOL), "htlc_deposit");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct);
    htlc.withdrawdep(alice_acct, eosio::asset(1000000LL, SPX_SYMBOL));

    const auto swap3_id = cs256_from_hex(VEC_SWAP3_ID_HEX);
    htlc.openswap(
        alice_acct,
        swap3_id,
        bob_acct,
        eosio::asset(3000000LL, SPX_SYMBOL),
        cs256_from_hex(VEC_HTLC_HASHLOCK_HEX),
        {},
        EXT_CHAIN_LTC,
        "ltc1p_atomic_swap_v1",
        1800U,
        1800000000U + 7200U,
        false
    );

    // Advance clock past 1800s expiry: `claimhtlc` MUST fail and `refundhtlc` refunds 100% to `alice1111111`!
    eosio::test_env::mock_now_sec() += 1801U;
    eosio::test_env::set_auth(crank_acct);
    eosio::check(expect_throws([&]() {
        htlc.claimhtlc(crank_acct, swap3_id, preimage);
    }), "expired claimhtlc must throw");

    eosio::test_env::clear_dispatched_actions();
    htlc.refundhtlc(crank_acct, swap3_id);
    eosio::check(eosio::test_env::dispatched_actions().size() == 2U, "refundhtlc must dispatch 2 actions");
    const auto xfer3 = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[0].packed_args);
    eosio::check(xfer3.to == alice_acct, "xfer3.to mismatch");
    eosio::check(xfer3.quantity.amount == 3000000LL, "xfer3 amount mismatch"); // 100% refunded to maker, 0% fee!
    eosio::check(eosio::test_env::dispatched_actions()[1].act_name == "evhtlcrefund"_n, "inline 1 must be evhtlcrefund");

    {
        htlc_config_singleton cfg_tbl(htlc_acct, htlc_acct.value);
        const auto cfg = cfg_tbl.get();
        eosio::check(cfg.protocol_fee_bps == 0U, "cfg protocol_fee_bps must be 0");
        eosio::check(cfg.total_swaps_opened == 3ULL, "total_swaps_opened mismatch");
        eosio::check(cfg.total_swaps_claimed == 2ULL, "total_swaps_claimed mismatch");
        eosio::check(cfg.total_swaps_refunded == 1ULL, "total_swaps_refunded mismatch");
    }
}

void test_sp8de_htlc_sc_med_01_02_04_hardening() {
    const eosio::name htlc_acct   = "sp8de.htlc2"_n;
    const eosio::name admin_acct  = "spade.admin"_n;
    const eosio::name admin2_acct = "spade.admin2"_n;
    const eosio::name token_acct  = "eosio.token"_n;
    const eosio::name alice_acct  = "alice1111111"_n;
    const eosio::name bob_acct    = "bob111111111"_n;

    sp8de_htlc_contract htlc(htlc_acct, token_acct);
    eosio::test_env::mock_now_sec() = 1900000000U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    htlc.init(admin_acct, token_acct);

    // [SC-MED-04] Double init MUST revert
    eosio::check(expect_throws([&]() {
        htlc.init(admin_acct, token_acct);
    }), "[SC-MED-04] sp8de_htlc double init must revert");

    // [SC-MED-04] Timelocked queuecfg / execcfg / cancelcfg
    eosio::check(expect_throws([&]() {
        htlc.queuecfg(admin_acct, admin2_acct, token_acct, 172799U);
    }), "[SC-MED-04] queuecfg with delay < 48h must revert");
    htlc.queuecfg(admin_acct, admin2_acct, token_acct, 172800U);
    eosio::check(expect_throws([&]() {
        htlc.execcfg(admin_acct);
    }), "[SC-MED-04] execcfg before 48h timelock must revert");
    htlc.cancelcfg(admin_acct);
    eosio::check(expect_throws([&]() {
        htlc.execcfg(admin_acct);
    }), "[SC-MED-04] cancelled pendingcfg must not execute");
    htlc.queuecfg(admin_acct, admin2_acct, token_acct, 172800U);
    eosio::test_env::mock_now_sec() += 172800U;
    htlc.execcfg(admin_acct);
    eosio::check(
        htlc_config_singleton(htlc_acct, htlc_acct.value).get().admin_account == admin2_acct,
        "[SC-MED-04] execcfg must update admin_account"
    );

    // [SC-MED-02] Enforce >= 1.0000 SPX floor & memo <= 512B & deposit row erase on 0 balance
    eosio::test_env::set_auth(alice_acct);
    eosio::check(expect_throws([&]() {
        htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(9999LL, SPX_SYMBOL), "htlc_deposit");
    }), "[SC-MED-02] deposit < 1.0000 SPX must revert");
    eosio::check(expect_throws([&]() {
        htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(10000LL, SPX_SYMBOL), std::string(513U, 'x'));
    }), "[SC-MED-02] memo > 512B must revert");

    htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(20000LL, SPX_SYMBOL), "htlc_deposit");
    htlc.withdrawdep(alice_acct, eosio::asset(20000LL, SPX_SYMBOL));
    {
        deposits_table deps(htlc_acct, htlc_acct.value);
        eosio::check(deps.find(alice_acct.value) == deps.end(), "[SC-MED-02] empty deposit row must be erased");
    }

    // [SC-MED-01 & 02] Secondary indices (bymaker, byreceiver, byhashlock, bystatus) & bounded pruneswaps
    const auto s_id = cs256_from_hex(VEC_SWAP1_ID_HEX);
    const auto h_lock = cs256_from_hex(VEC_HTLC_HASHLOCK_HEX);
    const std::string ok_memo =
        std::string("htlc_open:") + VEC_SWAP1_ID_HEX + ":bob111111111:" + VEC_HTLC_HASHLOCK_HEX + ":1800:1:none:" + std::to_string(eosio::test_env::mock_now_sec() + 5400U) + ":0";
    htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(10000LL, SPX_SYMBOL), ok_memo);
    {
        swaps_table swaps(htlc_acct, htlc_acct.value);
        auto by_mk = swaps.get_index<"bymaker"_n>();
        auto by_rc = swaps.get_index<"byreceiver"_n>();
        auto by_hl = swaps.get_index<"byhashlock"_n>();
        eosio::check(by_mk.find(alice_acct.value) != by_mk.end(), "bymaker index lookup failed");
        eosio::check(by_rc.find(bob_acct.value) != by_rc.end(), "byreceiver index lookup failed");
        eosio::check(by_hl.find(h_lock) != by_hl.end(), "byhashlock index lookup failed");
    }
    eosio::test_env::mock_now_sec() += 1801U;
    htlc.refundhtlc(alice_acct, s_id);
    htlc.pruneswaps(alice_acct, 10U);
    {
        swaps_table swaps(htlc_acct, htlc_acct.value);
        eosio::check(swaps.find(1ULL) == swaps.end(), "[SC-MED-02] pruneswaps must erase terminal expired swap");
    }
}


void test_sp8de_htlc_r3_xor_exclusivity_and_directional_timelocks() {
    const eosio::name htlc_acct  = "sp8de.htlc3"_n;
    const eosio::name admin_acct = "spade.admin"_n;
    const eosio::name token_acct = "eosio.token"_n;
    const eosio::name alice_acct = "alice1111111"_n;
    const eosio::name bob_acct   = "bob111111111"_n;

    sp8de_htlc_contract htlc(htlc_acct, token_acct);
    const uint32_t base_now = 1950000000U;
    eosio::test_env::mock_now_sec() = base_now;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    htlc.init(admin_acct, token_acct);

    eosio::test_env::set_auth(alice_acct);
    htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(10000000LL, SPX_SYMBOL), "htlc_deposit");

    const auto swap_a = cs256_from_hex(VEC_SWAP1_ID_HEX);
    const auto swap_b = cs256_from_hex(VEC_SWAP2_ID_HEX);
    const auto h_lock = cs256_from_hex(VEC_HTLC_HASHLOCK_HEX);
    const auto ad_pt  = bytes_from_hex(VEC_ADAPTOR_POINT33_HEX, 33U);

    // 1. [XCHAIN-06] Dual-lock (both non-zero hashlock AND non-empty adaptor_point_33b) MUST revert!
    eosio::check(expect_throws([&]() {
        htlc.openswap(alice_acct, swap_a, bob_acct, eosio::asset(1000000LL, SPX_SYMBOL),
                      h_lock, ad_pt, EXT_CHAIN_BTC, "bc1p_xor_test", 7200U, base_now + 14400U, false);
    }), "[XCHAIN-06] dual hashlock + adaptor_point_33b must revert (XOR exclusivity)");

    // 2. [XCHAIN-06] external_expires_at == 0 MUST revert!
    eosio::check(expect_throws([&]() {
        htlc.openswap(alice_acct, swap_a, bob_acct, eosio::asset(1000000LL, SPX_SYMBOL),
                      h_lock, {}, EXT_CHAIN_EVM, "0x1111", 7200U, 0U, false);
    }), "[XCHAIN-06] zero external_expires_at must revert");

    // 3. [XCHAIN-06] Inverted directional timelocks MUST revert!
    // Follower leg (is_initiator=false) with external_expires_at < expires_at (even with abs delta == 3600):
    eosio::check(expect_throws([&]() {
        htlc.openswap(alice_acct, swap_a, bob_acct, eosio::asset(1000000LL, SPX_SYMBOL),
                      h_lock, {}, EXT_CHAIN_EVM, "0x1111", 7200U, base_now + 3600U, false);
    }), "[XCHAIN-06] follower leg with shorter external lock must revert");

    // Initiator leg (is_initiator=true) with expires_at < external_expires_at:
    eosio::check(expect_throws([&]() {
        htlc.openswap(alice_acct, swap_a, bob_acct, eosio::asset(1000000LL, SPX_SYMBOL),
                      h_lock, {}, EXT_CHAIN_EVM, "0x1111", 3600U, base_now + 7200U, true);
    }), "[XCHAIN-06] initiator leg with shorter SP8DE lock must revert");

    // 4. Positive initiator leg (expires_at = base_now + 14400 >= external_expires_at + 3600 = base_now + 10800) succeeds!
    htlc.openswap(alice_acct, swap_a, bob_acct, eosio::asset(1000000LL, SPX_SYMBOL),
                  eosio::checksum256{}, ad_pt, EXT_CHAIN_BTC, "bc1p_init_leg", 14400U, base_now + 7200U, true);

    // 5. Positive initiator leg via transfer memo (`:1` suffix) succeeds!
    const std::string init_memo =
        std::string("htlc_open:") + VEC_SWAP2_ID_HEX + ":bob111111111:" + VEC_HTLC_HASHLOCK_HEX +
        ":14400:1:none:" + std::to_string(base_now + 7200U) + ":0xabc:1";
    htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(1000000LL, SPX_SYMBOL), init_memo);
}

void test_sp8de_htlc_r1_uninitialized_and_deposit_overflow() {
    const eosio::name htlc_acct  = "htlcr1uninit"_n;
    const eosio::name admin_acct = "spade.admin"_n;
    const eosio::name token_acct = "eosio.token"_n;
    const eosio::name alice_acct = "alice1111111"_n;

    sp8de_htlc_contract htlc(htlc_acct, token_acct);
    eosio::test_env::mock_now_sec() = 1805000000U;
    eosio::test_env::clear_auth();

    // Uninitialized on_transfer and setpause must revert cleanly with explicit check
    eosio::check(expect_throws([&]() {
        htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(100000LL, SPX_SYMBOL), "htlc_deposit");
    }), "uninitialized htlc on_transfer must revert");
    eosio::test_env::set_auth(admin_acct);
    eosio::check(expect_throws([&]() {
        htlc.setpause(admin_acct, true);
    }), "uninitialized htlc setpause must revert");

    htlc.init(admin_acct, token_acct);

    const int64_t near_max = eosio::asset::max_amount; // 4,611,686,018,427,387,903
    htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(near_max, SPX_SYMBOL), "htlc_deposit");
    htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(near_max, SPX_SYMBOL), "htlc_deposit");
    // Now balance_spx == 2 * asset::max_amount == 9,223,372,036,854,775,806 == INT64_MAX - 1;
    // a subsequent deposit >= 1.0000 SPX (10000) would overflow INT64_MAX and must revert!
    eosio::check(expect_throws([&]() {
        htlc.on_transfer(alice_acct, htlc_acct, eosio::asset(MIN_SPX_SWAP_UNITS, SPX_SYMBOL), "htlc_deposit");
    }), "htlc_deposit overflowing INT64_MAX must revert");
    deposits_table deps(htlc_acct, htlc_acct.value);
    eosio::check(deps.get(alice_acct.value).balance_spx == near_max * 2LL, "balance_spx must remain intact after rejected overflow");
}

void test_m1_htlc_swap_id_1_spax_settlement() {
    const eosio::name htlc_acct  = "spade.htlcm1"_n;
    const eosio::name admin_acct = "spade.admin"_n;
    const eosio::name tok_acct   = "eosio.token"_n;
    const eosio::name maker      = "maker.m1htlc"_n;
    const eosio::name taker      = "taker.m1htlc"_n;

    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1970000000U;

    sp8de_htlc_contract htlc(htlc_acct, htlc_acct);
    sp8de_htlc_contract notify_tok(htlc_acct, tok_acct);
    eosio::test_env::set_auth(admin_acct, true);
    htlc.init(admin_acct, tok_acct);

    const std::string preimage_str(32U, 'A');
    const eosio::checksum256 preimage_32b = eosio::sha256(preimage_str.data(), 32U);
    const auto pre_b = preimage_32b.extract_as_byte_array();
    const eosio::checksum256 hashlock = eosio::sha256(reinterpret_cast<const char*>(pre_b.data()), 32U);
    const eosio::checksum256 sid256   = eosio::sha256("swap_id_1_m1", 12U);

    // Swap #1 opened before migratesym, then migrated -> settles in exact 4,SPAX with 0 bps fee!
    notify_tok.on_transfer(maker, htlc_acct, eosio::asset(50000000LL, SPX_SYMBOL), "htlc_deposit");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(maker, true);
    htlc.openswap(maker, sid256, taker, eosio::asset(50000000LL, SPX_SYMBOL), hashlock, {}, 1U, "0xdeadbeef", 7200U, 1970003600U, true);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct, true);
    htlc.migratesym(admin_acct);

    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(taker, true);
    htlc.claimhtlc(taker, sid256, preimage_32b);
    const auto& acts = eosio::test_env::dispatched_actions();
    eosio::check(acts.size() == 2U && acts[0U].act_name == "transfer"_n, "[M1] htlc swap #1 transfer");
    const auto targs = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0U].packed_args);
    eosio::check(std::get<1>(targs) == taker && std::get<2>(targs) == eosio::asset(50000000LL, SPAX_SYMBOL),
                 "[M1] htlc swap_id=1 must settle in 4,SPAX with 0% fee");

    // SC-MED-05: Post-migration legacy 4,SPX deposits MUST be rejected!
    eosio::check(expect_throws([&]() {
        notify_tok.on_transfer(maker, htlc_acct, eosio::asset(50000000LL, SPX_SYMBOL), "htlc_deposit");
    }), "[SC-MED-05] post-migration sp8de_htlc must reject legacy 4,SPX deposits");
}

} // namespace

int main() {
    test_sp8de_htlc_zero_fee_swaps_adaptor_and_refund();
    test_sp8de_htlc_sc_med_01_02_04_hardening();
    test_sp8de_htlc_r3_xor_exclusivity_and_directional_timelocks();
    test_sp8de_htlc_r1_uninitialized_and_deposit_overflow();
    test_m1_htlc_swap_id_1_spax_settlement();
    std::cout << "ALL_SP8DE_HTLC_CPP17_TESTS_PASSED\n";
    return 0;
}
