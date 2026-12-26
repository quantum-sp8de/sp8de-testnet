// SPDX-License-Identifier: Apache-2.0
// Native C++17 End-to-End Test Suite for `agentguard` & `l1guardian` Universal AI Bot Crypto Rails.
// Verifies:
//   - [CRIT-02] Deterministic on-chain BIP-341 `TapSighash` (`SIGHASH_DEFAULT`) via `authutxoint`,
//     self-vault P2TR change separation, `miner_fee_sats + non_change_sats` outflow accounting,
//     and complete rejection of opaque `authintent` sighashes on Taproot-configured wallets.
//   - Phase 1 C5 & C8 (`SP8DE_INTENT_V1` parity, Permit2/`setApprovalForAll` bans, 1.0s `pauseagent`
//     kill-switch, cold `@owner` 7d `initrecover`, FROST `opensession` + `submitcosig` + `slashguard`).

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include <agentguard/agentguard.hpp>
#include <l1guardian/l1guardian.hpp>

namespace {

using namespace sp8de_agentguard;
using namespace sp8de_l1guardian;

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

eosio::signature make_mock_low_s_sig(const eosio::public_key& pk) {
    eosio::signature s{};
    s.curve    = pk.curve;
    s.data[0]  = (pk.data[0] == 0x03U) ? 31U : 32U;
    std::memcpy(s.data.data() + 1U, pk.data.data() + 1U, 32U);
    s.data[33] = 0x01U;
    return s;
}

// Public RFC 9591 & Round 5 BIP-340 / BIP-341 verification vectors (public keys, sighashes, sigs ONLY)
static constexpr const char* VEC_RFC_FROST_GROUP_XONLY =
    "03a7a9d25426f4392fc3c5c5d002bbdfae4042f05889af495510d47d21972dcb";
static constexpr const char* VEC_RFC_BTC_SIGHASH =
    "5e0762efee6b7cdadf3fa91c9126d9fcb4b73ebe185ac88ea982a1dcc5ad65ba";
static constexpr const char* VEC_RFC_AGG_SIG_R =
    "ec2022fbbde9453c11a612054647adfbb4bf98950414f2ad49842b03def36f28";
static constexpr const char* VEC_RFC_AGG_SIG_S =
    "e4f8a5c87811112f189a25059ea525efd2dda88d197dd81b92aca825700a0409";

static constexpr const char* VEC_FROST_GROUP_XONLY =
    "b9ab15a1c2fde489b902187c5ea963c3996434b943f7865eb42bed8f2ec853b6";
static constexpr const char* VEC_G1_XONLY =
    "bb131087ca5e93003444f0409315e6b6f7ec3d6304746608754cd9a89ecbbdeb";
static constexpr const char* VEC_G2_XONLY =
    "944cfd41cd46f6839761fa0b45a641fbbfe0603b8ea7d40c8e6d21f6968501c9";
static constexpr const char* VEC_PREVOUT_TXID_LE =
    "be46e03e96966cc2ffd7fa0b894785c88db3a6225074ef0431111de93f1aef91";
static constexpr const char* VEC_EXPECTED_TAP_SIGHASH =
    "990c579a52f10445b52a6b620e1289d4ed1e2bee5ea585322338c9129b8941ce";
static constexpr const char* VEC_AGG_SIG_R =
    "cad8c3b576f0eb1dd6f7f38167d29619cede12245d7ad16aeca7d6247af35e64";
static constexpr const char* VEC_AGG_SIG_S =
    "6a217f8c03516a0ad22bff761ee58c84b3cfe100e5ba98168dfe2fb6ec5b9141";
static constexpr const char* VEC_ROGUE_SIGHASH =
    "1a4c0d7503d3fef20684f22869e1faa96030b691e4f3c73af9504fab87f9fc19";
static constexpr const char* VEC_ROGUE_SIG_G2_R =
    "f6358353cc187762721d073816233316885748ffe8bd6555d92bc140b5328c90";
static constexpr const char* VEC_ROGUE_SIG_G2_S =
    "73b582807279fea09b84a202a34e2163b393c2ca0b4bec81351d5772b5801a0c";
static constexpr const char* VEC_LEGIT_SIG_G2_R =
    "c0f2996adcd24daf54a644c7a0cdf3c569bad5a07f5cead9b17404cbb7bef604";
static constexpr const char* VEC_LEGIT_SIG_G2_S =
    "d93ee4eb2552e9d13db3ae27f5cf2531ae9f61be3fe6489bf9ccb9e57691656d";
static constexpr const char* VEC_PARITY_INTENT_DIGEST =
    "f0f281dfdd65d29de5aea46f5a8ce364c3babf40dce50690fdf10fc6446a694c";

void test_bip340_and_bip341_vectors() {
    const auto rfc_group = cs256_from_hex(VEC_RFC_FROST_GROUP_XONLY);
    const auto rfc_msg   = cs256_from_hex(VEC_RFC_BTC_SIGHASH);
    const auto rfc_r     = cs256_from_hex(VEC_RFC_AGG_SIG_R);
    const auto rfc_s     = cs256_from_hex(VEC_RFC_AGG_SIG_S);

    eosio::check(is_valid_secp256k1_xonly(rfc_group), "rfc_group must be valid x-only key");
    eosio::check(!is_valid_secp256k1_xonly(eosio::checksum256{}), "zero x-only key must be rejected");
    eosio::check(verify_bip340_schnorr_cpp(rfc_group, rfc_msg, rfc_r, rfc_s), "RFC 9591 BIP-340 verify failed");

    const auto group_pk = cs256_from_hex(VEC_FROST_GROUP_XONLY);
    const auto g2_pk    = cs256_from_hex(VEC_G2_XONLY);
    const auto tap_sh   = cs256_from_hex(VEC_EXPECTED_TAP_SIGHASH);
    const auto sig_r    = cs256_from_hex(VEC_AGG_SIG_R);
    const auto sig_s    = cs256_from_hex(VEC_AGG_SIG_S);

    std::vector<uint8_t> self_p2tr(34U, 0U);
    self_p2tr[0U] = 0x51U;
    self_p2tr[1U] = 0x20U;
    const auto grp_bytes = group_pk.extract_as_byte_array();
    std::memcpy(self_p2tr.data() + 2U, grp_bytes.data(), 32U);

    std::vector<uint8_t> recip_spk(34U, 0x51U);
    utxo_prevout prev{cs256_from_hex(VEC_PREVOUT_TXID_LE), 0U, 150ULL, self_p2tr, 0xFFFFFFFDU};
    utxo_txout   out0{80ULL, recip_spk};
    utxo_txout   out1{60ULL, self_p2tr};

    const auto computed_sh = compute_bip341_tapsighash_default(2U, 0U, {prev}, {out0, out1}, 0U);
    eosio::check(computed_sh == tap_sh, "TapSighash mismatch");
    eosio::check(verify_bip340_schnorr_cpp(group_pk, computed_sh, sig_r, sig_s), "group BIP-340 verify failed");
    eosio::check(!verify_bip340_schnorr_cpp(g2_pk, computed_sh, sig_r, sig_s), "g2 BIP-340 verify must fail");
}

void test_agentguard_tapsighash_policy_killswitch_recovery_and_l1guardian() {
    const eosio::name guard_acct   = "spade.guard"_n;
    const eosio::name l1_acct      = "spade.l1grd"_n;
    const eosio::name admin_acct   = "spade.admin"_n;
    const eosio::name alice_acct   = "alicequantum"_n;
    const eosio::name relayer_acct = "spade.relay"_n;
    const eosio::name watcher_acct = "watcher11111"_n;

    agentguard_contract guard(guard_acct, guard_acct);
    l1guardian_contract l1(l1_acct, "eosio.token"_n);

    const eosio::checksum256 chain_id      = eosio::sha256("sp8de-savanna-testnet-1", 23U);
    const eosio::checksum256 frost_group   = cs256_from_hex(VEC_FROST_GROUP_XONLY);
    const eosio::checksum256 g1_pk         = cs256_from_hex(VEC_G1_XONLY);
    const eosio::checksum256 g2_pk         = cs256_from_hex(VEC_G2_XONLY);
    const eosio::checksum256 tap_sighash   = cs256_from_hex(VEC_EXPECTED_TAP_SIGHASH);
    const eosio::checksum256 agg_sig_r     = cs256_from_hex(VEC_AGG_SIG_R);
    const eosio::checksum256 agg_sig_s     = cs256_from_hex(VEC_AGG_SIG_S);
    const eosio::checksum256 rogue_sighash = cs256_from_hex(VEC_ROGUE_SIGHASH);
    const eosio::checksum256 rogue_sig_r   = cs256_from_hex(VEC_ROGUE_SIG_G2_R);
    const eosio::checksum256 rogue_sig_s   = cs256_from_hex(VEC_ROGUE_SIG_G2_S);
    const eosio::checksum256 legit_sig_r   = cs256_from_hex(VEC_LEGIT_SIG_G2_R);
    const eosio::checksum256 legit_sig_s   = cs256_from_hex(VEC_LEGIT_SIG_G2_S);

    eosio::test_env::mock_now_sec() = 1800000000U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    guard.init(admin_acct, chain_id, 604800U);

    eosio::check(expect_throws([&]() {
        l1.init(admin_acct, "eosio.token"_n, guard_acct, "spade.treas"_n, "paradice.app"_n, eosio::checksum256{}, 2U);
    }), "l1.init with zero frost_group_xonly must throw");
    l1.init(admin_acct, "eosio.token"_n, guard_acct, "spade.treas"_n, "paradice.app"_n, frost_group, 2U);

    eosio::public_key enclave_pk{};
    enclave_pk.curve   = 1U;
    enclave_pk.data[0] = 0x02U;
    enclave_pk.data[1] = 0xABU;

    std::vector<uint8_t> eth_acct(20U, 0x11U);
    eosio::test_env::set_auth(alice_acct);
    guard.regagent(alice_acct, enclave_pk, eth_acct, frost_group);

    // Build 2-leaf Merkle allowlist: Leaf A = approved EVM recipient, Leaf B = approved BTC scriptPubKey
    std::vector<uint8_t> ok_eth_target(20U, 0x22U);
    std::vector<uint8_t> ok_btc_target(34U, 0x51U);
    const eosio::checksum256 leaf_eth = compute_target_leaf_sha256(CHAIN_TAG_EVM, 0xA9059CBBU, ok_eth_target);
    const eosio::checksum256 leaf_btc = compute_target_leaf_sha256(CHAIN_TAG_BTC, 0U, ok_btc_target);

    const eosio::checksum256 evm_cd_hash = eosio::sha256("sample_evm_calldata_payload", 27U);
    const eosio::checksum256 parity_dig  = compute_intent_signing_digest(
        chain_id, 1ULL, 1ULL, CHAIN_TAG_EVM, 80ULL, leaf_eth, evm_cd_hash
    );
    eosio::check(parity_dig == cs256_from_hex(VEC_PARITY_INTENT_DIGEST), "SP8DE_INTENT_V1 parity digest mismatch");

    const auto a_arr = leaf_eth.extract_as_byte_array();
    const auto b_arr = leaf_btc.extract_as_byte_array();
    uint8_t root_pair[64U] = {0U};
    if (a_arr <= b_arr) {
        std::memcpy(root_pair + 0U,  a_arr.data(), 32U);
        std::memcpy(root_pair + 32U, b_arr.data(), 32U);
    } else {
        std::memcpy(root_pair + 0U,  b_arr.data(), 32U);
        std::memcpy(root_pair + 32U, a_arr.data(), 32U);
    }
    const eosio::checksum256 allow_root = eosio::sha256(reinterpret_cast<const char*>(root_pair), 64U);

    // [CUST-03 & CUST-04] `@spade.play` cannot call `setpolicy`; `epoch_duration_sec > 31536000U` must revert!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(alice_acct, "spade.play"_n);
    eosio::check(expect_throws([&]() {
        guard.setpolicy(alice_acct, 1ULL, 100ULL, 250ULL, 86400U, 2U, 0x07U, allow_root);
    }), "[CUST-03] setpolicy under @spade.play must throw");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct); // alice@active
    eosio::check(expect_throws([&]() {
        guard.setpolicy(alice_acct, 1ULL, 100ULL, 250ULL, 31536001U, 2U, 0x07U, allow_root);
    }), "[CUST-04] epoch_duration_sec > 31536000U must throw");

    guard.setpolicy(alice_acct, 1ULL, 120ULL, 300ULL, 86400U, 3U, 0x07U, allow_root);
    // Instant tightening with `@active` succeeds!
    guard.setpolicy(alice_acct, 1ULL, 100ULL, 250ULL, 86400U, 2U, 0x07U, allow_root);
    // Loosening caps/roots with `@active` MUST revert (requires cold `@owner`)!
    eosio::check(expect_throws([&]() {
        guard.setpolicy(alice_acct, 1ULL, 101ULL, 250ULL, 86400U, 2U, 0x07U, allow_root);
    }), "[CUST-03] loosening max_tx_units with @active must throw");
    eosio::check(expect_throws([&]() {
        guard.setpolicy(alice_acct, 1ULL, 100ULL, 250ULL, 86400U, 2U, 0x0FU, allow_root);
    }), "[CUST-03] loosening allowed_chains_mask with @active must throw");
    eosio::check(expect_throws([&]() {
        guard.setpolicy(alice_acct, 1ULL, 100ULL, 250ULL, 86400U, 2U, 0x07U, leaf_eth);
    }), "[CUST-03] changing allowed_targets_root with @active must throw");

    const eosio::signature sig = make_mock_low_s_sig(enclave_pk);
    eosio::test_env::set_auth(relayer_acct);

    // 1. EVM guardrails: unapproved address, setApprovalForAll, Permit2, over-cap rejected; valid EVM approved
    std::vector<uint8_t> attacker_addr(20U, 0x99U);
    eosio::check(expect_throws([&]() {
        guard.authintent(relayer_acct, 1ULL, 1ULL, CHAIN_TAG_EVM, 50ULL, attacker_addr, 0xA9059CBBU, evm_cd_hash, {leaf_btc}, sig);
    }), "unapproved EVM target must throw");
    eosio::check(expect_throws([&]() {
        guard.authintent(relayer_acct, 1ULL, 1ULL, CHAIN_TAG_EVM, 1ULL, ok_eth_target, 0xA22CB465U, evm_cd_hash, {leaf_btc}, sig);
    }), "setApprovalForAll must throw");
    eosio::check(expect_throws([&]() {
        guard.authintent(relayer_acct, 1ULL, 1ULL, CHAIN_TAG_EVM, 1ULL, ok_eth_target, 0x87517C45U, evm_cd_hash, {leaf_btc}, sig);
    }), "Permit2 approve must throw");
    guard.authintent(relayer_acct, 1ULL, 1ULL, CHAIN_TAG_EVM, 80ULL, ok_eth_target, 0xA9059CBBU, evm_cd_hash, {leaf_btc}, sig);

    // 2. [CRIT-02] Opaque raw `authintent` on Taproot-configured wallet MUST BE REJECTED!
    eosio::check(expect_throws([&]() {
        guard.authintent(relayer_acct, 1ULL, 2ULL, CHAIN_TAG_BTC, 90ULL, ok_btc_target, 0U, tap_sighash, {leaf_eth}, sig);
    }), "raw authintent on Taproot wallet must throw");

    // 3. [CRIT-02] Construct self-vault P2TR & test `authutxoint` outflow/change/fee checks:
    std::vector<uint8_t> self_p2tr(34U, 0U);
    self_p2tr[0U] = 0x51U;
    self_p2tr[1U] = 0x20U;
    const auto grp_arr = frost_group.extract_as_byte_array();
    std::memcpy(self_p2tr.data() + 2U, grp_arr.data(), 32U);

    // (a) Miner-fee drain attack: input=10,000 sats, recipient=50 sats, no change -> fee=9,950 -> outflow=10,000 > 100 -> REJECTED!
    utxo_prevout drain_prev{cs256_from_hex(VEC_PREVOUT_TXID_LE), 0U, 10000ULL, self_p2tr, 0xFFFFFFFDU};
    utxo_txout   drain_out{50ULL, ok_btc_target};
    eosio::check(expect_throws([&]() {
        guard.authutxoint(relayer_acct, 1ULL, 2ULL, CHAIN_TAG_BTC, 2U, 0U, 0U, {drain_prev}, {drain_out}, {leaf_eth}, sig);
    }), "miner-fee drain attack must throw");

    // (b) Fake change output attack (second output points to attacker scriptPubKey != self_p2tr) -> REJECTED!
    std::vector<uint8_t> attacker_spk(34U, 0x77U);
    utxo_prevout ok_prev{cs256_from_hex(VEC_PREVOUT_TXID_LE), 0U, 150ULL, self_p2tr, 0xFFFFFFFDU};
    utxo_txout   ok_recip_out{80ULL, ok_btc_target};
    utxo_txout   fake_chg_out{60ULL, attacker_spk};
    eosio::check(expect_throws([&]() {
        guard.authutxoint(relayer_acct, 1ULL, 2ULL, CHAIN_TAG_BTC, 2U, 0U, 0U, {ok_prev}, {ok_recip_out, fake_chg_out}, {leaf_eth}, sig);
    }), "fake change output attack must throw");

    // (c) Valid `authutxoint`: input=150, recipient=80, self_p2tr change=60, miner fee=10 -> total_outflow=90 <= 100!
    utxo_txout ok_chg_out{60ULL, self_p2tr};
    guard.authutxoint(relayer_acct, 1ULL, 2ULL, CHAIN_TAG_BTC, 2U, 0U, 0U, {ok_prev}, {ok_recip_out, ok_chg_out}, {leaf_eth}, sig);
    {
        intent_log_table ilog(guard_acct, guard_acct.value);
        auto it2 = ilog.find(2ULL);
        eosio::check(it2 != ilog.end(), "intent 2 missing");
        eosio::check(it2->amount_units == 90ULL, "intent 2 amount_units mismatch");
        eosio::check(it2->calldata_hash == tap_sighash, "intent 2 calldata_hash mismatch");
    }

    // 4. Velocity circuit breaker (`3rd tx in 60s > 2`) & rolling epoch cap (`80 + 90 + 90 = 260 > 250`)
    eosio::check(expect_throws([&]() {
        guard.authintent(relayer_acct, 1ULL, 3ULL, CHAIN_TAG_EVM, 10ULL, ok_eth_target, 0xA9059CBBU, evm_cd_hash, {leaf_btc}, sig);
    }), "velocity circuit breaker must throw");
    eosio::test_env::mock_now_sec() += 61U;
    eosio::check(expect_throws([&]() {
        guard.authintent(relayer_acct, 1ULL, 3ULL, CHAIN_TAG_EVM, 90ULL, ok_eth_target, 0xA9059CBBU, evm_cd_hash, {leaf_btc}, sig);
    }), "rolling epoch cap must throw");

    // 5. Register & bond 2 FROST L1 guardians + verify `opensession` & `submitcosig` bound to `tap_sighash`!
    const eosio::name g1 = "frostguard11"_n;
    const eosio::name g2 = "frostguard12"_n;
    eosio::test_env::set_auth(g1);
    l1.regguardian(g1, g1_pk);
    l1.on_transfer(g1, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, sp8de_l1guardian::SPX_SYMBOL), "l1guard_bond:1");

    eosio::test_env::set_auth(g2);
    l1.regguardian(g2, g2_pk);
    l1.on_transfer(g2, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, sp8de_l1guardian::SPX_SYMBOL), "l1guard_bond:2");

    eosio::check(expect_throws([&]() {
        l1.opensession(relayer_acct, 2ULL, 1ULL, CHAIN_TAG_BTC, rogue_sighash);
    }), "rogue sighash opensession must throw");
    l1.opensession(relayer_acct, 2ULL, 1ULL, CHAIN_TAG_BTC, tap_sighash);

    // 1.0s kill-switch works immediately from hot `@spade.play` and aborts mid-flight co-signing
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(alice_acct, "spade.play"_n);
    guard.pauseagent(alice_acct, 1ULL, true);
    eosio::test_env::set_auth(relayer_acct);
    eosio::check(expect_throws([&]() {
        l1.submitcosig(relayer_acct, 1ULL, {1ULL, 2ULL}, agg_sig_r, agg_sig_s);
    }), "submitcosig while agent paused must throw");

    // [CUST-03] Hot `@spade.play` and `@active` MUST NOT be able to unpause (`paused == false`)!
    eosio::check(expect_throws([&]() {
        guard.pauseagent(alice_acct, 1ULL, false);
    }), "[CUST-03] hot @spade.play unpause must throw");
    eosio::test_env::set_auth(alice_acct); // alice@active
    eosio::check(expect_throws([&]() {
        guard.pauseagent(alice_acct, 1ULL, false);
    }), "[CUST-03] @active unpause without @owner must throw");

    // Cold `alice@owner` unpauses cleanly when no recovery is pending
    eosio::test_env::set_auth_perm(alice_acct, "owner"_n);
    guard.pauseagent(alice_acct, 1ULL, false);
    eosio::test_env::set_auth(relayer_acct);
    l1.submitcosig(relayer_acct, 1ULL, {1ULL, 2ULL}, agg_sig_r, agg_sig_s);

    // 6. Cold `@owner` 7-day hardware recovery + unpause-during-recovery lock (`[CUST-03]`)
    eosio::public_key new_pk = enclave_pk;
    new_pk.data[1] = 0xCDU;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct);
    eosio::check(expect_throws([&]() {
        guard.initrecover(alice_acct, 1ULL, new_pk);
    }), "initrecover without @owner permission must throw");
    eosio::test_env::set_auth_perm(alice_acct, "owner"_n);
    guard.initrecover(alice_acct, 1ULL, new_pk);
    // Even with `@owner`, `pauseagent(..., false)` MUST revert while `recovery_unlock_at != 0`!
    eosio::check(expect_throws([&]() {
        guard.pauseagent(alice_acct, 1ULL, false);
    }), "[CUST-03] pauseagent(false) must throw while cold recovery is pending");
    eosio::check(expect_throws([&]() { guard.execrecover(alice_acct, 1ULL); }), "early execrecover must throw");
    eosio::test_env::mock_now_sec() += 604800U;
    // `execrecover` without `@owner` MUST revert!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct);
    eosio::check(expect_throws([&]() {
        guard.execrecover(alice_acct, 1ULL);
    }), "[CUST-03] execrecover without @owner must throw");
    eosio::test_env::set_auth_perm(alice_acct, "owner"_n);
    guard.execrecover(alice_acct, 1ULL);

    // 7. Permissionless `slashguard` on unauthorized sighash (while legitimate `tap_sighash` is protected)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(watcher_acct);
    eosio::check(expect_throws([&]() {
        l1.slashguard(watcher_acct, 2ULL, tap_sighash, legit_sig_r, legit_sig_s);
    }), "slashguard on authorized sighash must throw");
    l1.slashguard(watcher_acct, 2ULL, rogue_sighash, rogue_sig_r, rogue_sig_s);

    // 8. [SC-MED-01, 02, 04] One-shot init, timelocked queuecfg/execcfg/cancelcfg, byagent index, pruneintents
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    eosio::check(expect_throws([&]() {
        guard.init(admin_acct, chain_id, 604800U);
    }), "[SC-MED-04] agentguard double init must revert");

    guard.setpause(admin_acct, true);
    eosio::check(guard_config_singleton(guard_acct, guard_acct.value).get().paused, "setpause(true) must apply immediately");
    guard.setpause(admin_acct, false);

    eosio::check(expect_throws([&]() {
        guard.queuecfg(admin_acct, "spade.admin2"_n, 172800U, 172799U);
    }), "[SC-MED-04] queuecfg delay < 48h must revert");
    guard.queuecfg(admin_acct, "spade.admin2"_n, 172800U, 172800U);
    eosio::check(expect_throws([&]() {
        guard.execcfg(admin_acct);
    }), "[SC-MED-04] execcfg before 48h must revert");
    guard.cancelcfg(admin_acct);
    eosio::check(expect_throws([&]() {
        guard.execcfg(admin_acct);
    }), "[SC-MED-04] cancelled pendingcfg must not execute");
    guard.queuecfg(admin_acct, "spade.admin2"_n, 172800U, 172800U);
    eosio::test_env::mock_now_sec() += 172800U;
    guard.execcfg(admin_acct);
    eosio::check(
        guard_config_singleton(guard_acct, guard_acct.value).get().admin_account == "spade.admin2"_n &&
        guard_config_singleton(guard_acct, guard_acct.value).get().recovery_delay_sec == 172800U,
        "[SC-MED-04] execcfg must apply admin_account and recovery_delay_sec"
    );

    {
        intent_log_table ilog(guard_acct, guard_acct.value);
        auto by_ag = ilog.get_index<"byagent"_n>();
        eosio::check(by_ag.find(1ULL) != by_ag.end(), "[SC-MED-01] byagent index lookup failed");
    }
    eosio::test_env::mock_now_sec() += INTENT_RETENTION_SEC;
    eosio::test_env::set_auth(watcher_acct);
    guard.pruneintents(watcher_acct, 10U);
    {
        intent_log_table ilog(guard_acct, guard_acct.value);
        eosio::check(ilog.begin() == ilog.end(), "[SC-MED-02] pruneintents must erase expired intentlog rows");
    }
}

void test_cust_low_01_rfc6962_merkle_and_64b_leaf_rejection() {
    const eosio::name guard_acct   = "guard.s1rf"_n;
    const eosio::name admin_acct   = "spade.admin"_n;
    const eosio::name alice_acct   = "alice.s1rf"_n;
    const eosio::name relayer_acct = "relay.s1rf"_n;
    const eosio::checksum256 chain_id = eosio::sha256("sp8de_s1_cust_low_01_chain", 26U);

    agentguard_contract guard(guard_acct, guard_acct);
    eosio::test_env::mock_now_sec() = 1810000000U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    guard.init(admin_acct, chain_id, 604800U);

    eosio::public_key enclave_pk{};
    enclave_pk.curve   = 1U;
    enclave_pk.data[0] = 0x02U;
    enclave_pk.data[1] = 0xCDU;

    const std::vector<uint8_t> eth_acct(20U, 0x31U);
    const eosio::checksum256 frost_group = eosio::sha256("s1_frost_group_xonly", 20U);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct);
    guard.regagent(alice_acct, enclave_pk, eth_acct, frost_group);

    // 1. Build RFC 6962 `0x00` leaf / `0x01` internal node Merkle allowlist
    const std::vector<uint8_t> ok_eth_target(20U, 0x44U);
    const std::vector<uint8_t> ok_btc_target(34U, 0x52U);
    const auto raw_leaf_eth = compute_target_leaf_sha256(CHAIN_TAG_EVM, 0xA9059CBBU, ok_eth_target);
    const auto raw_leaf_btc = compute_target_leaf_sha256(CHAIN_TAG_BTC, 0U, ok_btc_target);

    const auto rfc_leaf_eth = compute_rfc6962_leaf_sha256(raw_leaf_eth);
    const auto rfc_leaf_btc = compute_rfc6962_leaf_sha256(raw_leaf_btc);
    const auto rfc_root     = compute_rfc6962_sorted_node_sha256(rfc_leaf_eth, rfc_leaf_btc);

    eosio::check(verify_rfc6962_sorted_sha256_merkle_proof(raw_leaf_eth, {rfc_leaf_btc}, rfc_root, false),
                 "[CUST-LOW-01] RFC 6962 0x00/0x01 Merkle proof must verify");
    eosio::check(!verify_rfc6962_sorted_sha256_merkle_proof(raw_leaf_eth, {raw_leaf_btc}, rfc_root, false),
                 "[CUST-LOW-01] unprefixed sibling must fail against RFC 6962 Merkle root");

    // Configure agent policy with RFC 6962 root and execute end-to-end `authintent`
    guard.setpolicy(alice_acct, 1ULL, 100ULL, 250ULL, 86400U, 2U, 0x07U, rfc_root);

    const eosio::checksum256 evm_cd_hash = eosio::sha256("s1_rfc6962_evm_calldata", 23U);
    // Note: make_mock_low_s_sig is used in synthetic recovery mode; confirm synthetic flag for mock enclave_pk
    eosio::test_env::set_allow_synthetic_sig_recovery(true);
    const eosio::signature sig = make_mock_low_s_sig(enclave_pk);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(relayer_acct);
    guard.authintent(relayer_acct, 1ULL, 1ULL, CHAIN_TAG_EVM, 50ULL, ok_eth_target, 0xA9059CBBU, evm_cd_hash, {rfc_leaf_btc}, sig);

    // 2. [CUST-LOW-01] Raw 64-byte leaf preimages MUST be rejected to block internal-node collisions!
    eosio::check(expect_throws([&]() {
        (void)compute_rfc6962_raw_leaf_sha256(std::vector<uint8_t>(64U, 0xAAU));
    }), "[CUST-LOW-01] compute_rfc6962_raw_leaf_sha256 must reject 64-byte raw preimage");

    // In `SP8DE_TARGET_LEAF_V1`, header is 20 bytes (`15B` tag + `1B` chain + `4B` selector), so `44B` target => `64B` leaf preimage!
    const std::vector<uint8_t> target_44b(44U, 0x77U);
    const auto leaf_64b_preimage = compute_target_leaf_sha256(CHAIN_TAG_SP8DE, 0U, target_44b);

    // Legacy unprefixed tree over `leaf_64b_preimage` MUST be rejected by `verify_target_allowlist_merkle_proof`!
    const auto a_arr = leaf_64b_preimage.extract_as_byte_array();
    const auto b_arr = raw_leaf_eth.extract_as_byte_array();
    uint8_t legacy_pair[64U] = {0U};
    if (a_arr <= b_arr) {
        std::memcpy(legacy_pair, a_arr.data(), 32U);
        std::memcpy(legacy_pair + 32U, b_arr.data(), 32U);
    } else {
        std::memcpy(legacy_pair, b_arr.data(), 32U);
        std::memcpy(legacy_pair + 32U, a_arr.data(), 32U);
    }
    const auto legacy_64b_root = eosio::sha256(reinterpret_cast<const char*>(legacy_pair), 64U);
    eosio::check(
        !verify_target_allowlist_merkle_proof(CHAIN_TAG_SP8DE, 0U, target_44b, leaf_64b_preimage, {raw_leaf_eth}, legacy_64b_root),
        "[CUST-LOW-01] 64-byte raw target leaf preimage must be rejected on unprefixed Merkle root"
    );

    // Same 44-byte target on RFC 6962 `0x00`/`0x01` tree (`65B` leaf preimage) MUST succeed!
    const auto rfc_target_44b = compute_rfc6962_target_leaf_sha256(CHAIN_TAG_SP8DE, 0U, target_44b);
    const auto rfc_44b_root   = compute_rfc6962_sorted_node_sha256(rfc_target_44b, rfc_leaf_eth);
    eosio::check(
        verify_target_allowlist_merkle_proof(CHAIN_TAG_SP8DE, 0U, target_44b, leaf_64b_preimage, {rfc_leaf_eth}, rfc_44b_root),
        "[CUST-LOW-01] 44-byte target must succeed on RFC 6962 0x00/0x01 domain-separated Merkle root"
    );
}

} // namespace

int main() {
    test_bip340_and_bip341_vectors();
    test_agentguard_tapsighash_policy_killswitch_recovery_and_l1guardian();
    test_cust_low_01_rfc6962_merkle_and_64b_leaf_rejection();
    std::cout << "ALL_AGENTGUARD_AND_L1GUARDIAN_CPP17_TESTS_PASSED\n";
    return 0;
}
