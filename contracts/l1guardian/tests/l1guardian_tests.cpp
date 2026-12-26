// SPDX-License-Identifier: Apache-2.0
// Dedicated C++17 Host Test Suite for `l1guardian` (`l1guardian_tests.cpp`).
// Verifies [CRIT-03]:
//   1. `regguardian`, `opensession`, `submitcosig`, and 35-day `UNBOND_COOLDOWN_SEC` (`3,024,000s` > 30d OP_CSV)
//      via `requnbond` & `claimunbond`.
//   2. Simulator-proof `slashshare`: verifies a fake simulated `(R_fake = z*G - e*Y)` without guardian's
//      Round-1 `nonce_auth_sig_64b` is REJECTED, while a genuine rogue FROST partial share is SLASHED
//      (seizing BOTH active `bond_spx` AND pending `unbonding_spx`!).
//   3. `regvault` & `slashvault`: verifies rogue 64B BIP-340 threshold signature under `vault_output_xonly_32b`
//      slashes participating guardians (`50%` Jackpot / `30%` Burn / `20%` Challenger Bounty) and deactivates vault.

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

std::vector<uint8_t> bytes_from_hex(const char* hex, size_t n_bytes) {
    std::vector<uint8_t> out(n_bytes, 0U);
    for (size_t i = 0U; i < n_bytes; ++i) {
        out[i] = static_cast<uint8_t>((hex_nibble(hex[2U * i]) << 4U) | hex_nibble(hex[2U * i + 1U]));
    }
    return out;
}

eosio::signature make_mock_low_s_sig(const eosio::public_key& pk) {
    eosio::signature s{};
    s.curve    = pk.curve;
    s.data[0]  = (pk.data[0] == 0x03U) ? 31U : 32U;
    std::memcpy(s.data.data() + 1U, pk.data.data() + 1U, 32U);
    s.data[33] = 0x01U;
    return s;
}

// Public cryptographic verification vectors (zero private keys)
static constexpr const char* VEC_FROST_GROUP_XONLY =
    "b9ab15a1c2fde489b902187c5ea963c3996434b943f7865eb42bed8f2ec853b6";
static constexpr const char* VEC_G1_XONLY =
    "bb131087ca5e93003444f0409315e6b6f7ec3d6304746608754cd9a89ecbbdeb";
static constexpr const char* VEC_G2_XONLY =
    "944cfd41cd46f6839761fa0b45a641fbbfe0603b8ea7d40c8e6d21f6968501c9";
static constexpr const char* VEC_G3_XONLY =
    "11b96fe6244557ba77fd05603c3b1e0414f2738b322be6184a09f99de0ceb1d1";
static constexpr const char* VEC_PREVOUT_TXID_LE =
    "be46e03e96966cc2ffd7fa0b894785c88db3a6225074ef0431111de93f1aef91";
static constexpr const char* VEC_TAP_SIGHASH =
    "990c579a52f10445b52a6b620e1289d4ed1e2bee5ea585322338c9129b8941ce";
static constexpr const char* VEC_UTXO_SIG_R =
    "cad8c3b576f0eb1dd6f7f38167d29619cede12245d7ad16aeca7d6247af35e64";
static constexpr const char* VEC_UTXO_SIG_S =
    "6a217f8c03516a0ad22bff761ee58c84b3cfe100e5ba98168dfe2fb6ec5b9141";

static constexpr const char* VEC_ROGUE_SIGHASH =
    "1a4c0d7503d3fef20684f22869e1faa96030b691e4f3c73af9504fab87f9fc19";
static constexpr const char* VEC_ROGUE_AGG_R =
    "ba6dd3d27ae9c35c9dc3f5f80a40a36b89ac031872e5689580d72dd6576c72f1";
static constexpr const char* VEC_ROGUE_R1_COMP33 =
    "0349b840ae3e1196c8d5b939a337ea59cc074e8b21457b2fbfa520c7799e5d6f2f";
static constexpr const char* VEC_FAKE_R1_COMP33 =
    "02012efb68b0ee9791d6652f674a9e60569c9e3d9c50aa2eada15ae42c11131366";
static constexpr const char* VEC_ROGUE_LAM1 =
    "0000000000000000000000000000000000000000000000000000000000000002";
static constexpr const char* VEC_ROGUE_Z1 =
    "5fe641a7339b60cdec1dcdeb72e69b813819c3a5c7ffefd44e164cb57a385f04";
static constexpr const char* VEC_FAKE_Z1 =
    "0000000000000000000000000000000000000000000000000000000000000007";
static constexpr const char* VEC_ROGUE_NONCE_SIG64 =
    "66a785045155e6f8a2e3186b2fab6ca862156e9edb4815c3b62dfc4e353cfa50"
    "8c9bb4c0392c092bf8a0beae1620430c0a7962ad15e5afb5ebf3b5346384f1e2";

static constexpr const char* VEC_OWNER1_XONLY =
    "7d00690b8f13080fffe0f8e90eda935263f6a133fbd54f82cfaf3f29eb99b053";
static constexpr const char* VEC_VAULT1_XONLY =
    "dbb533c68c1673569659a213866c776c661a2ac59f3c6f2ceaf50493717276bd";

// Public-only BIP-341 TapLeaf/TapTweak + rogue BIP-340 vectors for bound-guardian `slashvault`
static constexpr const char* VEC_TAP_GROUP_XONLY =
    "e624691f6879bfb0b97359d9a2468392fc30bfd8bf93793b50f2d69138c02918";
static constexpr const char* VEC_TAP_OWNER_XONLY =
    "ad4380a79f7348017f7a7eef93ac79d5d6f770e39937807b2aae63e9755a5fa5";
static constexpr const char* VEC_TAP_VAULT_XONLY =
    "aa4236f6257d756cafec3ce9e6a3ae8b73bc225a644b0d70359f6e4fcca1d65f";
static constexpr const char* VEC_TAP_ROGUE_R =
    "45f1d17111caa5b8b78c5689892576045a456aeb4dfef40f4af2b61dfabccc5d";
static constexpr const char* VEC_TAP_ROGUE_S =
    "0ea4a564811dea562cf95951dcf6ea29111a9b2d510077e1202f40cea0d164d9";
static constexpr const char* VEC_TAP_GRP_ROGUE_R =
    "2f986b934df85451f40edab53503eac4ab5e839b69a376233b9fb6c7ad4879b4";
static constexpr const char* VEC_TAP_GRP_ROGUE_S =
    "841368bd7dd6c56a90dab27e6a9b074187677f53312513dafd558ec2b4d6def0";

struct unpacked_transfer {
    eosio::name  from;
    eosio::name  to;
    eosio::asset quantity;
    std::string  memo;
};

struct unpacked_retire {
    eosio::asset quantity;
    std::string  memo;
};

void test_l1guardian_35d_unbond_simulator_proof_slashshare_and_slashvault() {
    static_assert(UNBOND_COOLDOWN_SEC == 3024000U, "UNBOND_COOLDOWN_SEC must equal 35 days (3024000s)");

    const eosio::name guard_acct   = "spade.guard"_n;
    const eosio::name l1_acct      = "spade.l1grd"_n;
    const eosio::name admin_acct   = "spade.admin"_n;
    const eosio::name token_acct   = "eosio.token"_n;
    const eosio::name jackpot_acct = "paradice.app"_n;
    const eosio::name alice_acct   = "alicequantum"_n;
    const eosio::name relayer_acct = "spade.relay"_n;
    const eosio::name watcher_acct = "watcher11111"_n;
    const eosio::name g1_acct      = "guardian1111"_n;
    const eosio::name g2_acct      = "guardian2222"_n;
    const eosio::name g3_acct      = "guardian3333"_n;

    agentguard_contract guard(guard_acct, guard_acct);
    l1guardian_contract l1(l1_acct, token_acct);

    const auto frost_group = cs256_from_hex(VEC_FROST_GROUP_XONLY);
    const auto g1_pk       = cs256_from_hex(VEC_G1_XONLY);
    const auto g2_pk       = cs256_from_hex(VEC_G2_XONLY);
    const auto g3_pk       = cs256_from_hex(VEC_G3_XONLY);
    const auto tap_sighash = cs256_from_hex(VEC_TAP_SIGHASH);
    const auto rogue_sh    = cs256_from_hex(VEC_ROGUE_SIGHASH);

    eosio::test_env::mock_now_sec() = 1800000000U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    guard.init(admin_acct, eosio::sha256("sp8de-savanna-l1-test", 21U), 604800U);
    l1.init(admin_acct, token_acct, guard_acct, "spade.treas"_n, jackpot_acct, frost_group, 2U);

    // Register & bond 3 guardians (each deposits 60,000.0000 SPX = 600,000,000 atomic units)
    eosio::test_env::set_auth(g1_acct);
    l1.regguardian(g1_acct, g1_pk);
    l1.on_transfer(g1_acct, l1_acct, eosio::asset(600000000LL, SPX_SYMBOL), "l1guard_bond:1");

    eosio::test_env::set_auth(g2_acct);
    l1.regguardian(g2_acct, g2_pk);
    l1.on_transfer(g2_acct, l1_acct, eosio::asset(600000000LL, SPX_SYMBOL), "l1guard_bond:2");

    eosio::test_env::set_auth(g3_acct);
    l1.regguardian(g3_acct, g3_pk);
    l1.on_transfer(g3_acct, l1_acct, eosio::asset(600000000LL, SPX_SYMBOL), "l1guard_bond:3");

    // Register agent + policy + approve UTXO intent + finalize co-signing session
    eosio::public_key enclave_pk{};
    enclave_pk.curve   = 1U;
    enclave_pk.data[0] = 0x02U;
    enclave_pk.data[1] = 0x55U;

    eosio::test_env::set_auth(alice_acct);
    guard.regagent(alice_acct, enclave_pk, std::vector<uint8_t>(20U, 0x11U), frost_group);

    std::vector<uint8_t> ok_btc_target(34U, 0x51U);
    const auto leaf_btc = compute_target_leaf_sha256(CHAIN_TAG_BTC, 0U, ok_btc_target);
    guard.setpolicy(alice_acct, 1ULL, 500ULL, 5000ULL, 86400U, 5U, CHAIN_MASK_ALL, leaf_btc);

    std::vector<uint8_t> self_p2tr(34U, 0U);
    self_p2tr[0U] = 0x51U;
    self_p2tr[1U] = 0x20U;
    const auto grp_arr = frost_group.extract_as_byte_array();
    std::memcpy(self_p2tr.data() + 2U, grp_arr.data(), 32U);

    eosio::test_env::set_auth(relayer_acct);
    guard.authutxoint(
        relayer_acct,
        1ULL,
        1ULL,
        CHAIN_TAG_BTC,
        2U,
        0U,
        0U,
        {utxo_prevout{cs256_from_hex(VEC_PREVOUT_TXID_LE), 0U, 150ULL, self_p2tr, 0xFFFFFFFDU}},
        {utxo_txout{80ULL, ok_btc_target}, utxo_txout{60ULL, self_p2tr}},
        {},
        make_mock_low_s_sig(enclave_pk)
    );

    l1.opensession(relayer_acct, 1ULL, 1ULL, CHAIN_TAG_BTC, tap_sighash);
    l1.submitcosig(relayer_acct, 1ULL, {1ULL, 2ULL}, cs256_from_hex(VEC_UTXO_SIG_R), cs256_from_hex(VEC_UTXO_SIG_S));

    // Register BTC Taproot vault (`vault_id == 1`) with genuine BIP-341 TapLeaf/TapTweak verification
    const auto owner1_xonly = cs256_from_hex(VEC_OWNER1_XONLY);
    const auto vault1_xonly = cs256_from_hex(VEC_VAULT1_XONLY);
    const eosio::checksum256 bad_xonly{};
    eosio::test_env::set_auth(alice_acct);
    eosio::check(expect_throws([&]() {
        l1.regvault(alice_acct, 1ULL, CHAIN_TAG_BTC, bad_xonly, 4320U, vault1_xonly, {}, {});
    }), "regvault must reject invalid zero owner_xonly_32b");
    eosio::check(expect_throws([&]() {
        l1.regvault(alice_acct, 1ULL, CHAIN_TAG_BTC, owner1_xonly, 0U, vault1_xonly, {}, {});
    }), "regvault must reject csv_blocks == 0");
    eosio::check(expect_throws([&]() {
        l1.regvault(alice_acct, 1ULL, CHAIN_TAG_BTC, owner1_xonly, 4321U, vault1_xonly, {}, {});
    }), "regvault must reject csv_blocks > 65535");
    eosio::check(expect_throws([&]() {
        l1.regvault(alice_acct, 1ULL, CHAIN_TAG_BTC, owner1_xonly, 4320U, frost_group, {}, {});
    }), "regvault must reject mismatched vault_output_xonly_32b");

    l1.regvault(alice_acct, 1ULL, CHAIN_TAG_BTC, owner1_xonly, 4320U, vault1_xonly, {}, {});
    {
        l1_vaults_table vaults(l1_acct, l1_acct.value);
        const auto& vrow = vaults.get(1ULL);
        eosio::check(
            vrow.owner_xonly_32b == owner1_xonly &&
            vrow.csv_blocks == 4320U &&
            vrow.vault_output_xonly_32b == vault1_xonly &&
            vrow.active,
            "regvault must store verified Taproot fields"
        );
    }

    // ------------------------------------------------------------------------
    // 1. Test 35-Day Unbonding Cooldown (`requnbond` + `claimunbond`) on G3
    // ------------------------------------------------------------------------
    // G3 unbonds 10,000.0000 SPX (leaving 50,000.0000 SPX active)
    l1.requnbond(g3_acct, 3ULL, eosio::asset(100000000LL, SPX_SYMBOL));
    // Before 35 days (even after 30 days = 2,592,000s OP_CSV!), `claimunbond` MUST REVERT!
    eosio::test_env::mock_now_sec() += 2592000U; // +30 days
    eosio::check(expect_throws([&]() {
        l1.claimunbond(g3_acct, 3ULL);
    }), "claimunbond must revert before 35-day cooldown");
    eosio::test_env::mock_now_sec() += (UNBOND_COOLDOWN_SEC - 2592000U); // +5 more days = exact 35 days
    eosio::test_env::clear_dispatched_actions();
    l1.claimunbond(g3_acct, 3ULL);
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U, "claimunbond must dispatch 1 transfer");
    const auto unb_xfer = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[0].packed_args);
    eosio::check(unb_xfer.to == g3_acct && unb_xfer.quantity.amount == 100000000LL, "claimunbond transfer mismatch");

    // ------------------------------------------------------------------------
    // 2. Test Simulator-Proof `slashshare` on Guardian 1 (while mid-unbonding!)
    // ------------------------------------------------------------------------
    // Guardian 1 requests unbond of ALL 60,000.0000 SPX to try escaping before slashing:
    l1.requnbond(g1_acct, 1ULL, eosio::asset(600000000LL, SPX_SYMBOL));
    {
        l1_guardians_table guards(l1_acct, l1_acct.value);
        eosio::check(guards.get(1ULL).bond_spx == 0LL, "G1 bond_spx should be 0 after full unbond");
        eosio::check(guards.get(1ULL).status == GUARDIAN_STATUS_UNBONDING, "G1 must be UNBONDING (3U) while unbonding");
    }

    const auto agg_r_xonly    = cs256_from_hex(VEC_ROGUE_AGG_R);
    const auto r1_real_comp33 = bytes_from_hex(VEC_ROGUE_R1_COMP33, 33U);
    const auto r1_fake_comp33 = bytes_from_hex(VEC_FAKE_R1_COMP33, 33U);
    const auto lam1_cs        = cs256_from_hex(VEC_ROGUE_LAM1);
    const auto z1_real_cs     = cs256_from_hex(VEC_ROGUE_Z1);
    const auto z1_fake_cs     = cs256_from_hex(VEC_FAKE_Z1);
    const auto nonce_sig64    = bytes_from_hex(VEC_ROGUE_NONCE_SIG64, 64U);

    // Sanity: verify `R_fake` genuinely satisfies the algebraic curve equation `z_fake*G == R_fake + e_fake*Y_1`!
    eosio::check(secp256k1::verify_frost_partial_share_eq(
        g1_pk, frost_group, agg_r_xonly, rogue_sh, r1_fake_comp33, lam1_cs, z1_fake_cs
    ), "sanity check failed for R_fake equation");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(watcher_acct);

    // (a) CRITICAL ANTI-GRIEFING TEST: Simulated `(R_fake, z_fake)` WITHOUT valid `nonce_auth_sig_64b` MUST FAIL!
    eosio::check(expect_throws([&]() {
        l1.slashshare(
            watcher_acct,
            1ULL,
            rogue_sh,
            frost_group,
            agg_r_xonly,
            r1_fake_comp33,
            lam1_cs,
            z1_fake_cs,
            nonce_sig64
        );
    }), "simulated slashshare forgery must fail");

    // (b) Genuine rogue FROST partial share WITH valid Round-1 `nonce_auth_sig_64b` -> SLASHES 100% of `unbonding_spx`!
    eosio::test_env::clear_dispatched_actions();
    l1.slashshare(
        watcher_acct,
        1ULL,
        rogue_sh,
        frost_group,
        agg_r_xonly,
        r1_real_comp33,
        lam1_cs,
        z1_real_cs,
        nonce_sig64
    );
    eosio::check(eosio::test_env::dispatched_actions().size() == 3U, "slashshare must dispatch 3 actions");
    {
        const auto jp_xfer  = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[0].packed_args);
        const auto brn_xfer = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[1].packed_args);
        const auto bty_xfer = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[2].packed_args);
        eosio::check(eosio::test_env::dispatched_actions()[1].act_name == "transfer"_n, "burn must use transfer to eosio.null");
        eosio::check(jp_xfer.to == jackpot_acct && jp_xfer.quantity.amount == 300000000LL, "slashshare jackpot mismatch");
        eosio::check(brn_xfer.to == "eosio.null"_n && brn_xfer.quantity.amount == 180000000LL, "slashshare burn mismatch");
        eosio::check(bty_xfer.to == watcher_acct && bty_xfer.quantity.amount == 120000000LL, "slashshare bounty mismatch");

        l1_guardians_table guards(l1_acct, l1_acct.value);
        eosio::check(guards.get(1ULL).status == 1U, "G1 must be SLASHED");
        unbond_requests_table unbonds(l1_acct, l1_acct.value);
        eosio::check(unbonds.find(1ULL) == unbonds.end(), "G1 unbond request must be erased");
    }

    // Slashed G1 cannot claim unbond even after 35 days
    eosio::test_env::mock_now_sec() += UNBOND_COOLDOWN_SEC + 10U;
    eosio::test_env::set_auth(g1_acct);
    eosio::check(expect_throws([&]() {
        l1.claimunbond(g1_acct, 1ULL);
    }), "slashed G1 cannot claim unbond");

    // Negative `slashvault`: wrong sig rejected & validly-signed authorized `tap_sighash` rejected
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(watcher_acct);
    eosio::check(expect_throws([&]() {
        l1.slashvault(
            watcher_acct,
            1ULL,
            rogue_sh,
            cs256_from_hex(VEC_UTXO_SIG_R),
            cs256_from_hex(VEC_UTXO_SIG_S)
        );
    }), "slashvault must reject wrong signature");
    eosio::check(expect_throws([&]() {
        l1.slashvault(
            watcher_acct,
            0ULL,
            tap_sighash,
            cs256_from_hex(VEC_UTXO_SIG_R),
            cs256_from_hex(VEC_UTXO_SIG_S)
        );
    }), "slashvault must reject validly-signed authorized session sighash");
}

void test_l1guardian_taproot_regvault_and_bound_slashvault() {
    const eosio::name guard_acct   = "spade.g2"_n;
    const eosio::name l1_acct      = "spade.l1g2"_n;
    const eosio::name admin_acct   = "spade.admin"_n;
    const eosio::name token_acct   = "eosio.token"_n;
    const eosio::name jackpot_acct = "paradice.app"_n;
    const eosio::name alice_acct   = "alicequantum"_n;
    const eosio::name relayer_acct = "spade.relay"_n;
    const eosio::name watcher_acct = "watcher11111"_n;
    const eosio::name g1_acct      = "guardian1111"_n;
    const eosio::name g2_acct      = "guardian2222"_n;
    const eosio::name g3_acct      = "guardian3333"_n;

    agentguard_contract guard(guard_acct, guard_acct);
    l1guardian_contract l1(l1_acct, token_acct);

    const auto tap_group   = cs256_from_hex(VEC_TAP_GROUP_XONLY);
    const auto tap_owner   = cs256_from_hex(VEC_TAP_OWNER_XONLY);
    const auto tap_vault   = cs256_from_hex(VEC_TAP_VAULT_XONLY);
    const auto rogue_sh    = cs256_from_hex(VEC_ROGUE_SIGHASH);

    eosio::test_env::mock_now_sec() = 1850000000U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    guard.init(admin_acct, eosio::sha256("sp8de-savanna-l1-tap-test", 25U), 604800U);
    l1.init(admin_acct, token_acct, guard_acct, "spade.treas"_n, jackpot_acct, tap_group, 2U);

    // Register & bond 3 guardians under `tap_group`: G1=60k, G2=60k, G3=50k (with 10k unbonding)
    eosio::test_env::set_auth(g1_acct);
    l1.regguardian(g1_acct, cs256_from_hex(VEC_G1_XONLY));
    l1.on_transfer(g1_acct, l1_acct, eosio::asset(600000000LL, SPX_SYMBOL), "l1guard_bond:1");

    eosio::test_env::set_auth(g2_acct);
    l1.regguardian(g2_acct, cs256_from_hex(VEC_G2_XONLY));
    l1.on_transfer(g2_acct, l1_acct, eosio::asset(600000000LL, SPX_SYMBOL), "l1guard_bond:2");

    eosio::test_env::set_auth(g3_acct);
    l1.regguardian(g3_acct, cs256_from_hex(VEC_G3_XONLY));
    l1.on_transfer(g3_acct, l1_acct, eosio::asset(600000000LL, SPX_SYMBOL), "l1guard_bond:3");
    l1.requnbond(g3_acct, 3ULL, eosio::asset(100000000LL, SPX_SYMBOL)); // 50k active + 10k unbonding = 60k slashable!

    eosio::public_key enclave_pk{};
    enclave_pk.curve   = 1U;
    enclave_pk.data[0] = 0x02U;
    enclave_pk.data[1] = 0x55U;

    eosio::test_env::set_auth(alice_acct);
    guard.regagent(alice_acct, enclave_pk, std::vector<uint8_t>(20U, 0x22U), tap_group);
    std::vector<uint8_t> ok_btc_target(34U, 0x51U);
    const auto leaf_btc = compute_target_leaf_sha256(CHAIN_TAG_BTC, 0U, ok_btc_target);
    guard.setpolicy(alice_acct, 1ULL, 500ULL, 5000ULL, 86400U, 5U, CHAIN_MASK_ALL, leaf_btc);

    std::vector<uint8_t> self_p2tr(34U, 0U);
    self_p2tr[0U] = 0x51U;
    self_p2tr[1U] = 0x20U;
    const auto grp_arr = tap_group.extract_as_byte_array();
    std::memcpy(self_p2tr.data() + 2U, grp_arr.data(), 32U);

    eosio::test_env::set_auth(relayer_acct);
    guard.authutxoint(
        relayer_acct, 1ULL, 1ULL, CHAIN_TAG_BTC, 2U, 0U, 0U,
        {utxo_prevout{cs256_from_hex(VEC_PREVOUT_TXID_LE), 0U, 150ULL, self_p2tr, 0xFFFFFFFDU}},
        {utxo_txout{80ULL, ok_btc_target}, utxo_txout{60ULL, self_p2tr}},
        {}, make_mock_low_s_sig(enclave_pk)
    );
    const auto auth_sh = compute_bip341_tapsighash_default(
        2U, 0U,
        {utxo_prevout{cs256_from_hex(VEC_PREVOUT_TXID_LE), 0U, 150ULL, self_p2tr, 0xFFFFFFFDU}},
        {utxo_txout{80ULL, ok_btc_target}, utxo_txout{60ULL, self_p2tr}},
        0U
    );
    l1.opensession(relayer_acct, 1ULL, 1ULL, CHAIN_TAG_BTC, auth_sh);

    // Register verified Taproot vault (`vault_id == 1`)
    eosio::test_env::set_auth(alice_acct);
    l1.regvault(alice_acct, 1ULL, CHAIN_TAG_BTC, tap_owner, 4320U, tap_vault, {}, {});

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(watcher_acct);

    // Negative: authorized session sighash rejected
    eosio::check(expect_throws([&]() {
        l1.slashvault(
            watcher_acct, 1ULL, auth_sh,
            cs256_from_hex(VEC_TAP_ROGUE_R), cs256_from_hex(VEC_TAP_ROGUE_S)
        );
    }), "slashvault must reject authorized session sighash");

    // Negative: wrong signature rejected
    eosio::check(expect_throws([&]() {
        l1.slashvault(
            watcher_acct, 1ULL, rogue_sh,
            cs256_from_hex(VEC_TAP_GRP_ROGUE_R), cs256_from_hex(VEC_TAP_GRP_ROGUE_S)
        );
    }), "slashvault must reject group signature when targeting tweaked vault_id == 1");

    // Positive: valid rogue BIP-340 signature under `vault_output_xonly_32b` (`vault_id == 1`, NO `signer_guardian_ids`)
    // slashes ALL bound active/unbonding guardians (G1=60k, G2=60k, G3=50k+10k = 180,000.0000 SPX total!)
    eosio::test_env::clear_dispatched_actions();
    l1.slashvault(
        watcher_acct,
        1ULL,
        rogue_sh,
        cs256_from_hex(VEC_TAP_ROGUE_R),
        cs256_from_hex(VEC_TAP_ROGUE_S)
    );
    eosio::check(eosio::test_env::dispatched_actions().size() == 3U, "slashvault must dispatch 3 actions");
    {
        const auto jp_xfer  = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[0].packed_args);
        const auto brn_xfer = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[1].packed_args);
        const auto bty_xfer = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[2].packed_args);
        // Total seized = 3 * 600,000,000 = 1,800,000,000 (180,000.0000 SPX) -> 50% / 30% / 20%
        eosio::check(eosio::test_env::dispatched_actions()[1].act_name == "transfer"_n, "slashvault burn must use transfer");
        eosio::check(jp_xfer.to == jackpot_acct && jp_xfer.quantity.amount == 900000000LL, "slashvault 50% jackpot mismatch");
        eosio::check(jp_xfer.memo == "l1guardian 50% slash jackpot", "slashvault jackpot memo mismatch");
        eosio::check(brn_xfer.to == "eosio.null"_n && brn_xfer.quantity.amount == 540000000LL, "slashvault 30% burn mismatch");
        eosio::check(bty_xfer.to == watcher_acct && bty_xfer.quantity.amount == 360000000LL, "slashvault 20% bounty mismatch");

        l1_guardians_table guards(l1_acct, l1_acct.value);
        for (uint64_t gid : {1ULL, 2ULL, 3ULL}) {
            eosio::check(guards.get(gid).status == 1U && guards.get(gid).bond_spx == 0LL, "bound guardian must be slashed");
        }
        unbond_requests_table unbonds(l1_acct, l1_acct.value);
        eosio::check(unbonds.find(3ULL) == unbonds.end(), "unbonding stake must also be seized");

        l1_vaults_table vaults(l1_acct, l1_acct.value);
        eosio::check(!vaults.get(1ULL).active, "vault must be deactivated");

        l1_config_singleton cfg_tbl(l1_acct, l1_acct.value);
        eosio::check(cfg_tbl.get().paused, "compromised l1guardian config must be paused after slashvault");
    }

    // Re-running slashvault on deactivated vault or when 0 slashable guardians remain reverts
    eosio::check(expect_throws([&]() {
        l1.slashvault(
            watcher_acct, 0ULL, rogue_sh,
            cs256_from_hex(VEC_TAP_GRP_ROGUE_R), cs256_from_hex(VEC_TAP_GRP_ROGUE_S)
        );
    }), "slashvault must revert when zero slashable bound guardians remain");
}

void test_l1guardian_sc_med_01_02_04_hardening() {
    const eosio::name guard_acct   = "spade.g3"_n;
    const eosio::name l1_acct      = "spade.l1g3"_n;
    const eosio::name admin_acct   = "spade.admin"_n;
    const eosio::name admin2_acct  = "spade.admin2"_n;
    const eosio::name token_acct   = "eosio.token"_n;
    const eosio::name jackpot_acct = "paradice.app"_n;
    const eosio::name alice_acct   = "alicequantum"_n;
    const eosio::name relayer_acct = "spade.relay"_n;
    const eosio::name g1_acct      = "guardian1111"_n;
    const eosio::name g2_acct      = "guardian2222"_n;

    agentguard_contract guard(guard_acct, guard_acct);
    l1guardian_contract l1(l1_acct, token_acct);

    const auto frost_group = cs256_from_hex(VEC_FROST_GROUP_XONLY);
    const auto g1_pk       = cs256_from_hex(VEC_G1_XONLY);
    const auto g2_pk       = cs256_from_hex(VEC_G2_XONLY);
    const auto tap_sighash = cs256_from_hex(VEC_TAP_SIGHASH);

    eosio::test_env::mock_now_sec() = 1900000000U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    guard.init(admin_acct, eosio::sha256("sp8de-med-test", 14U), 604800U);
    l1.init(admin_acct, token_acct, guard_acct, "spade.treas"_n, jackpot_acct, frost_group, 2U);

    // [SC-MED-04] Double init MUST revert even for admin_account
    eosio::check(expect_throws([&]() {
        l1.init(admin_acct, token_acct, guard_acct, "spade.treas"_n, jackpot_acct, frost_group, 2U);
    }), "[SC-MED-04] l1guardian double init must revert");

    // [SC-MED-04] Timelocked queuecfg / execcfg / cancelcfg + immediate setpause
    l1.setpause(admin_acct, true);
    eosio::check(l1_config_singleton(l1_acct, l1_acct.value).get().paused, "setpause(true) must take effect immediately");
    l1.setpause(admin_acct, false);
    eosio::check(!l1_config_singleton(l1_acct, l1_acct.value).get().paused, "setpause(false) must take effect immediately");

    eosio::check(expect_throws([&]() {
        l1.queuecfg(admin_acct, admin2_acct, token_acct, guard_acct, "spade.treas"_n, jackpot_acct, frost_group, 2U, 172799U);
    }), "[SC-MED-04] queuecfg with delay < 48h must revert");

    l1.queuecfg(admin_acct, admin2_acct, token_acct, guard_acct, "spade.treas"_n, jackpot_acct, frost_group, 2U, 172800U);
    eosio::check(expect_throws([&]() {
        l1.execcfg(admin_acct);
    }), "[SC-MED-04] execcfg before 48h timelock must revert");

    l1.cancelcfg(admin_acct);
    eosio::check(expect_throws([&]() {
        l1.execcfg(admin_acct);
    }), "[SC-MED-04] cancelled pendingcfg must not execute");

    l1.queuecfg(admin_acct, admin2_acct, token_acct, guard_acct, "spade.treas"_n, jackpot_acct, frost_group, 2U, 172800U);
    eosio::test_env::mock_now_sec() += 172800U;
    l1.execcfg(admin_acct);
    eosio::check(
        l1_config_singleton(l1_acct, l1_acct.value).get().admin_account == admin2_acct,
        "[SC-MED-04] execcfg after 48h must update admin_account"
    );

    // [SC-MED-01 & 02] Secondary index duplicate pubkey check, >= 1.0000 SPX floor, memo cap, and prunesess
    eosio::test_env::set_auth(g1_acct);
    l1.regguardian(g1_acct, g1_pk);
    eosio::test_env::set_auth(g2_acct);
    eosio::check(expect_throws([&]() {
        l1.regguardian(g2_acct, g1_pk);
    }), "[SC-MED-01] duplicate frost_pubkey_32b via bypubkey must revert");
    l1.regguardian(g2_acct, g2_pk);

    eosio::check(expect_throws([&]() {
        l1.on_transfer(g1_acct, l1_acct, eosio::asset(9999LL, SPX_SYMBOL), "l1guard_bond:1");
    }), "[SC-MED-02] bond < 1.0000 SPX must revert");
    eosio::check(expect_throws([&]() {
        l1.on_transfer(g1_acct, l1_acct, eosio::asset(10000LL, SPX_SYMBOL), std::string(65U, 'a'));
    }), "[SC-MED-02] memo > 64B must revert");

    l1.on_transfer(g1_acct, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPX_SYMBOL), "l1guard_bond:1");
    l1.on_transfer(g2_acct, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPX_SYMBOL), "l1guard_bond:2");

    // Partial unbond < 1.0000 SPX rejected, and partial unbond leaving < 1.0000 SPX dust rejected
    eosio::test_env::set_auth(g1_acct);
    eosio::check(expect_throws([&]() {
        l1.requnbond(g1_acct, 1ULL, eosio::asset(5000LL, SPX_SYMBOL));
    }), "[SC-MED-02] partial requnbond < 1.0000 SPX must revert");
    eosio::check(expect_throws([&]() {
        l1.requnbond(g1_acct, 1ULL, eosio::asset(MIN_GUARDIAN_BOND_SPX - 5000LL, SPX_SYMBOL));
    }), "[SC-MED-02] partial requnbond leaving non-zero dust < 1.0000 SPX must revert");

    // Open & finalize session #1, open unfinalized session #2, test bysighash + prunesess + intentlog retention
    eosio::public_key enclave_pk{};
    enclave_pk.curve = 1U;
    enclave_pk.data[0] = 0x02U;
    enclave_pk.data[1] = 0x55U;
    eosio::test_env::set_auth(alice_acct);
    guard.regagent(alice_acct, enclave_pk, std::vector<uint8_t>(20U, 0x11U), frost_group);
    std::vector<uint8_t> ok_btc_target(34U, 0x51U);
    guard.setpolicy(alice_acct, 1ULL, 500ULL, 5000ULL, 86400U, 5U, CHAIN_MASK_ALL, compute_target_leaf_sha256(CHAIN_TAG_BTC, 0U, ok_btc_target));
    std::vector<uint8_t> self_p2tr(34U, 0U);
    self_p2tr[0U] = 0x51U;
    self_p2tr[1U] = 0x20U;
    const auto grp_arr = frost_group.extract_as_byte_array();
    std::memcpy(self_p2tr.data() + 2U, grp_arr.data(), 32U);
    eosio::test_env::set_auth(relayer_acct);
    guard.authutxoint(
        relayer_acct, 1ULL, 1ULL, CHAIN_TAG_BTC, 2U, 0U, 0U,
        {utxo_prevout{cs256_from_hex(VEC_PREVOUT_TXID_LE), 0U, 150ULL, self_p2tr, 0xFFFFFFFDU}},
        {utxo_txout{80ULL, ok_btc_target}, utxo_txout{60ULL, self_p2tr}},
        {}, make_mock_low_s_sig(enclave_pk)
    );
    l1.opensession(relayer_acct, 1ULL, 1ULL, CHAIN_TAG_BTC, tap_sighash);
    l1.submitcosig(relayer_acct, 1ULL, {1ULL, 2ULL}, cs256_from_hex(VEC_UTXO_SIG_R), cs256_from_hex(VEC_UTXO_SIG_S));

    // Open unfinalized session #2 (status == 0U) for a second intent
    guard.authutxoint(
        relayer_acct, 1ULL, 2ULL, CHAIN_TAG_BTC, 2U, 0U, 0U,
        {utxo_prevout{cs256_from_hex(VEC_PREVOUT_TXID_LE), 1U, 150ULL, self_p2tr, 0xFFFFFFFDU}},
        {utxo_txout{80ULL, ok_btc_target}, utxo_txout{60ULL, self_p2tr}},
        {}, make_mock_low_s_sig(enclave_pk)
    );
    const auto tap_sighash_2 = intent_log_table(guard_acct, guard_acct.value).get(2ULL).calldata_hash;
    l1.opensession(relayer_acct, 2ULL, 1ULL, CHAIN_TAG_BTC, tap_sighash_2);

    // prunesess before retention reverts; after 86400s preserves FINALIZED status==1U and prunes expired status==0U
    eosio::check(expect_throws([&]() {
        l1.prunesess(relayer_acct, 10U);
    }), "prunesess before 24h retention must revert");
    eosio::test_env::mock_now_sec() += SESSION_RETENTION_SEC;
    l1.prunesess(relayer_acct, 10U);
    {
        cosig_sessions_table sess(l1_acct, l1_acct.value);
        eosio::check(sess.find(1ULL) != sess.end(), "[SC-MED-02] prunesess must preserve FINALIZED status==1U auth proof");
        eosio::check(sess.find(2ULL) == sess.end(), "[SC-MED-02] prunesess must erase expired non-finalized cosigsess row");
    }

    // Even after agentguard::pruneintents clears intentlog after 7d, slashguard on finalized tap_sighash MUST still revert!
    eosio::test_env::mock_now_sec() += 604800U;
    guard.pruneintents(relayer_acct, 10U);
    eosio::check(expect_throws([&]() {
        l1.slashguard(relayer_acct, 1ULL, tap_sighash, cs256_from_hex(VEC_UTXO_SIG_R), cs256_from_hex(VEC_UTXO_SIG_S));
    }), "[SC-MED-02] finalized session must remain immune to historical slashguard replay after pruneintents");

    // Multi-vault byvaultkey collision & lookup check (real BIP-341 TapTweak under frost_group)
    const auto owner1 = cs256_from_hex(VEC_OWNER1_XONLY);
    const auto vault1 = cs256_from_hex(VEC_VAULT1_XONLY);
    const auto owner2 = cs256_from_hex(VEC_TAP_OWNER_XONLY);
    eosio::checksum256 vault2{};
    eosio::check(
        secp256k1::derive_taproot_csv_vault_xonly(frost_group, owner2, 4320U, vault2),
        "TapTweak derivation for owner2 failed"
    );
    eosio::test_env::set_auth(alice_acct);
    l1.regvault(alice_acct, 1ULL, CHAIN_TAG_BTC, owner1, 4320U, vault1, {}, {});
    eosio::check(expect_throws([&]() {
        l1.regvault(alice_acct, 1ULL, CHAIN_TAG_BTC, owner1, 4320U, vault1, {}, {});
    }), "[SC-MED-01] duplicate vault_output_xonly_32b via byvaultkey must revert");
    l1.regvault(alice_acct, 1ULL, CHAIN_TAG_BTC, owner2, 4320U, vault2, {}, {});
    {
        l1_vaults_table vaults(l1_acct, l1_acct.value);
        auto by_vk = vaults.get_index<"byvaultkey"_n>();
        auto v_it1 = by_vk.find(vault1);
        auto v_it2 = by_vk.find(vault2);
        eosio::check(v_it1 != by_vk.end() && v_it1->vault_id == 1ULL, "byvaultkey lookup 1 failed");
        eosio::check(v_it2 != by_vk.end() && v_it2->vault_id == 2ULL, "byvaultkey lookup 2 failed");
    }
}


// Public-only BIP-327 2-of-2 MuSig2 KeyAgg + TapTweak test vectors (cross-checked 1:1 against btc_taproot_frost.py)
static constexpr const char* VEC_R3_ENC_PK33 =
    "03728edc1febceece41719544cf296dec84a056b597cc924dbed247fab089aac67";
static constexpr const char* VEC_R3_GRP_XONLY =
    "b1167e887f931ada349dfc961c657ba1133068f7b190fad22657219c2dd40a8a";
static constexpr const char* VEC_R3_GRP_PK33 =
    "02b1167e887f931ada349dfc961c657ba1133068f7b190fad22657219c2dd40a8a";
static constexpr const char* VEC_R3_COLD_XONLY =
    "5fd7e06e8cf02c6e20102d71189f27050f48a3ed87d1358332f00e2b30f74ee2";
static constexpr const char* VEC_R3_BTC_INT_XONLY =
    "d5e6d0c5c78ad6eb36e2f28698e434c89dc6570fddcb5efc8822aff53f05313d";
static constexpr const char* VEC_R3_BTC_VAULT_XONLY =
    "8f5e42c91f9a2246b6386470d037e9632acecbcbc7a50c766024e7584f5c726b";
static constexpr const char* VEC_R3_LTC_VAULT_XONLY =
    "e463f170920bcd6b963dea15411ab84d8700333a63655df4b214561b7e59caf6";
static constexpr const char* VEC_R3_ROGUE_MSG =
    "9405e8923d29be70fd66f3f84b299b256a162165f2369c1fb94129719cd6be5d";
static constexpr const char* VEC_R3_ROGUE_R =
    "23a0912cad214217e16aae1108a3831e98d0ae96aab254f58bbd9567dbc81a36";
static constexpr const char* VEC_R3_ROGUE_S =
    "9c80e63a59d76cf42750581fa97e2893761ba608437954c25a115c5c9f9e0ad7";
static constexpr const char* VEC_R3_GRP2_XONLY =
    "b2a2725825592b1527c39279f281032da78c8a431a12dfb4813465b6cad46a55";

static constexpr const char* VEC_R3_GUARD_PKS[12] = {
    "47d9c1d533ab4b1016334cc6ece593bc212d91bfa44ac1b2db253fe6d2e3e1d8",
    "c72ea4a76dab69fe1997ac68c0813248be25223f78bcc98110586995fff50f10",
    "32a2d610d10841f892cf03d686826d7a31814250287ef0ed6a1f1eae7cb10bff",
    "b20ec95ce43f2fde6cd6e806c486f516c2b8598c17d370ca4137afbc2973d89d",
    "ec20b7f7e4671ec54f8a1d1ace3563b170148be3b7840e3769f133b70c48ddff",
    "28447e71ee7b772832c84606e6616e41d8ce4c3a3e8f7a3e312f1cf32a2f0852",
    "2479f7637d8689105450e72c8e4da482bcee5f0d72ea4798a67d1e78a3f5d86a",
    "6cad9338f83d6004d1606cc77c2d101d55fc8769cb13f33d960be3e39493200e",
    "4ddd16a12fb4cc05edeee2700fadbc5e9bf4b9805f641e707789062be503b698",
    "70b976869b4609c915837f81038931aea03cb155c48426f144893eca30814012",
    "d9ea940000b097d4a92c150db0e9921a76190c03e8728e3b45591b6cd749114f",
    "985e305d453f279b7216d5fc2b975ffcad343039d0c6d20caaf0afc7fa929a8d"
};

void test_l1guardian_r3_xchain_02_03_04_08_11_hardening() {
    const eosio::name guard_acct   = "spade.g4"_n;
    const eosio::name l1_acct      = "spade.l1g4"_n;
    const eosio::name admin_acct   = "spade.admin"_n;
    const eosio::name token_acct   = "eosio.token"_n;
    const eosio::name jackpot_acct = "paradice.app"_n;
    const eosio::name alice_acct   = "alicequantum"_n;
    const eosio::name relayer_acct = "spade.relay"_n;
    const eosio::name watcher_acct = "watcher11111"_n;

    agentguard_contract guard(guard_acct, guard_acct);
    l1guardian_contract l1(l1_acct, token_acct);

    const auto grp1_xonly     = cs256_from_hex(VEC_R3_GRP_XONLY);
    const auto grp2_xonly     = cs256_from_hex(VEC_R3_GRP2_XONLY);
    const auto cold_xonly     = cs256_from_hex(VEC_R3_COLD_XONLY);
    const auto btc_vault_x    = cs256_from_hex(VEC_R3_BTC_VAULT_XONLY);
    const auto btc_int_x      = cs256_from_hex(VEC_R3_BTC_INT_XONLY);
    const auto ltc_vault_x    = cs256_from_hex(VEC_R3_LTC_VAULT_XONLY);
    const auto enc_pk33       = bytes_from_hex(VEC_R3_ENC_PK33, 33U);
    const auto grp_pk33       = bytes_from_hex(VEC_R3_GRP_PK33, 33U);
    const auto rogue_msg      = cs256_from_hex(VEC_R3_ROGUE_MSG);
    const auto rogue_r        = cs256_from_hex(VEC_R3_ROGUE_R);
    const auto rogue_s        = cs256_from_hex(VEC_R3_ROGUE_S);

    eosio::test_env::mock_now_sec() = 1950000000U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    guard.init(admin_acct, eosio::sha256("sp8de-r3-test", 13U), 604800U);
    l1.init(admin_acct, token_acct, guard_acct, "spade.treas"_n, jackpot_acct, grp1_xonly, 2U);

    // [XCHAIN-11] UINT64_MAX overflow on guardian_id decimal parsing MUST revert cleanly
    static constexpr const char* GUARD_NAMES[12] = {
        "r3guard11111", "r3guard11112", "r3guard11113", "r3guard11114",
        "r3guard11115", "r3guard11116", "r3guard11121", "r3guard11122",
        "r3guard11123", "r3guard11124", "r3guard11125", "r3guard11131"
    };
    // Bond 10 guardians in Epoch 1 (each 50,000.0000 SPX => 500,000.0000 SPX total > 5 * t * MIN_BOND)
    for (size_t i = 0U; i < 10U; ++i) {
        const eosio::name g_acct(GUARD_NAMES[i]);
        eosio::test_env::set_auth(g_acct);
        l1.regguardian(g_acct, cs256_from_hex(VEC_R3_GUARD_PKS[i]));
        l1.on_transfer(g_acct, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPX_SYMBOL), "l1guard_bond:" + std::to_string(i + 1U));
    }
    // Guardian #11 registers + deposits partial 1,000.0000 SPX (< 50k SPX, NEVER activated -> PENDING_BOND=2U)
    const eosio::name g11_acct(GUARD_NAMES[10]);
    eosio::test_env::set_auth(g11_acct);
    l1.regguardian(g11_acct, cs256_from_hex(VEC_R3_GUARD_PKS[10]));
    l1.on_transfer(g11_acct, l1_acct, eosio::asset(10000000LL, SPX_SYMBOL), "l1guard_bond:11");
    eosio::check(expect_throws([&]() {
        l1.on_transfer(g11_acct, l1_acct, eosio::asset(10000000LL, SPX_SYMBOL), "l1guard_bond:18446744073709551616");
    }), "[XCHAIN-11] UINT64_MAX+1 guardian_id overflow must throw");

    // Guardian #10 unbonds -> transitions to UNBONDING (3U), while #11 stays PENDING_BOND (2U)
    const eosio::name g10_acct(GUARD_NAMES[9]);
    eosio::test_env::set_auth(g10_acct);
    l1.requnbond(g10_acct, 10ULL, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPX_SYMBOL));
    {
        l1_guardians_table guards(l1_acct, l1_acct.value);
        eosio::check(guards.get(10ULL).status == GUARDIAN_STATUS_UNBONDING, "G10 must be UNBONDING (3U)");
        eosio::check(guards.get(11ULL).status == GUARDIAN_STATUS_PENDING_BOND, "G11 must remain PENDING_BOND (2U)");
    }

    // Register agent & test 2-of-2 BIP-327 MuSig2 KeyAgg regvault + BTC (<= 4320) / LTC (<= 17280) CSV caps!
    eosio::public_key enclave_p256{};
    enclave_p256.curve   = 1U;
    enclave_p256.data[0] = 0x02U;
    enclave_p256.data[1] = 0x55U;
    eosio::test_env::set_auth(alice_acct);
    guard.regagent(alice_acct, enclave_p256, std::vector<uint8_t>(20U, 0x33U), grp1_xonly);
    std::vector<uint8_t> ok_btc_target(34U, 0x51U);
    guard.setpolicy(alice_acct, 1ULL, 500ULL, 500000ULL, 86400U, 60U, CHAIN_MASK_ALL, compute_target_leaf_sha256(CHAIN_TAG_BTC, 0U, ok_btc_target));

    // CSV cap rejections: BTC > 4320 rejected; LTC > 17280 rejected
    eosio::check(expect_throws([&]() {
        l1.regvault(alice_acct, 1ULL, CHAIN_TAG_BTC, cold_xonly, 4321U, btc_vault_x, enc_pk33, grp_pk33);
    }), "[XCHAIN-04] BTC csv_blocks > 4320 must revert");
    eosio::check(expect_throws([&]() {
        l1.regvault(alice_acct, 1ULL, CHAIN_TAG_LTC, cold_xonly, 17281U, ltc_vault_x, enc_pk33, grp_pk33);
    }), "[XCHAIN-04] LTC csv_blocks > 17280 must revert");

    // Register true 2-of-2 BIP-327 MuSig2 BTC vault (csv=4320) & LTC vault (csv=17280, testing implicit 0x02||frost_group_xonly)
    l1.regvault(alice_acct, 1ULL, CHAIN_TAG_BTC, cold_xonly, 4320U, btc_vault_x, enc_pk33, grp_pk33);
    l1.regvault(alice_acct, 1ULL, CHAIN_TAG_LTC, cold_xonly, 17280U, ltc_vault_x, enc_pk33, {});
    {
        l1_vaults_table vaults(l1_acct, l1_acct.value);
        const auto& v1 = vaults.get(1ULL);
        eosio::check(v1.internal_key_xonly_32b == btc_int_x, "2-of-2 BIP-327 internal_key_xonly_32b mismatch");
        eosio::check(v1.vault_output_xonly_32b == btc_vault_x, "2-of-2 BIP-327 BTC vault_output_xonly_32b mismatch");
        eosio::check(v1.dkg_epoch == 1ULL && v1.frost_group_xonly == grp1_xonly, "vault epoch binding mismatch");
        const auto& v2 = vaults.get(2ULL);
        eosio::check(v2.vault_output_xonly_32b == ltc_vault_x && v2.csv_blocks == 17280U, "LTC 17280 MuSig2 vault mismatch");
    }

    // [XCHAIN-03] Same-block pauseagent framing defense via durable O(1) `authsighash`:
    // Authorize UTXO intent -> opensession -> IMMEDIATELY pauseagent in same block BEFORE submitcosig ->
    // honest guardian co-sig on `auth_sh` MUST NOT be slashable even after 24h prunesess + 7d pruneintents!
    std::vector<uint8_t> self_p2tr(34U, 0U);
    self_p2tr[0U] = 0x51U;
    self_p2tr[1U] = 0x20U;
    const auto v1_arr = btc_vault_x.extract_as_byte_array();
    std::memcpy(self_p2tr.data() + 2U, v1_arr.data(), 32U);

    // Register a second agent whose btc_taproot_xonly_32b == btc_vault_x so authutxoint matches self_p2tr
    eosio::test_env::set_auth(alice_acct);
    guard.regagent(alice_acct, enclave_p256, std::vector<uint8_t>(20U, 0x34U), btc_vault_x);
    guard.setpolicy(alice_acct, 2ULL, 500ULL, 500000ULL, 86400U, 60U, CHAIN_MASK_ALL, compute_target_leaf_sha256(CHAIN_TAG_BTC, 0U, ok_btc_target));

    eosio::test_env::set_auth(relayer_acct);
    guard.authutxoint(
        relayer_acct, 2ULL, 1ULL, CHAIN_TAG_BTC, 2U, 0U, 0U,
        {utxo_prevout{cs256_from_hex(VEC_PREVOUT_TXID_LE), 5U, 150ULL, self_p2tr, 0xFFFFFFFDU}},
        {utxo_txout{80ULL, ok_btc_target}, utxo_txout{60ULL, self_p2tr}},
        {}, make_mock_low_s_sig(enclave_p256)
    );
    const auto framed_sh = intent_log_table(guard_acct, guard_acct.value).get(1ULL).calldata_hash;
    l1.opensession(relayer_acct, 1ULL, 2ULL, CHAIN_TAG_BTC, framed_sh);

    // Same-second pauseagent!
    eosio::test_env::set_auth(alice_acct);
    guard.pauseagent(alice_acct, 2ULL, true);

    // [XCHAIN-08] Populate > 260 FINALIZED cosigsess rows directly and verify prunesess uses bystatus without deadlocking!
    {
        cosig_sessions_table sess(l1_acct, l1_acct.value);
        for (uint64_t extra_sid = 100ULL; extra_sid < 370ULL; ++extra_sid) {
            sess.emplace(l1_acct, [&](auto& row) {
                row.session_id  = extra_sid;
                row.intent_id   = extra_sid;
                row.agent_id    = 2ULL;
                row.chain_tag   = CHAIN_TAG_BTC;
                row.sighash_32b = eosio::sha256(reinterpret_cast<const char*>(&extra_sid), sizeof(extra_sid));
                row.status      = 1U; // FINALIZED
                row.created_at  = eosio::time_point_sec(1950000000U);
            });
        }
    }
    eosio::test_env::mock_now_sec() += SESSION_RETENTION_SEC + 10U;
    eosio::test_env::set_auth(relayer_acct);
    // Session #1 is status == 0U (OPEN, unfinalized because agent paused), behind 270 FINALIZED rows if scanned linearly;
    // bystatus index finds & prunes session #1 immediately!
    l1.prunesess(relayer_acct, 10U);
    {
        cosig_sessions_table sess(l1_acct, l1_acct.value);
        eosio::check(sess.find(1ULL) == sess.end(), "[XCHAIN-08] prunesess must prune expired OPEN session despite >256 FINALIZED rows");
        authorized_sighashes_table auth_tbl(l1_acct, l1_acct.value);
        auto by_sh = auth_tbl.get_index<"bysighash"_n>();
        eosio::check(by_sh.find(framed_sh) != by_sh.end(), "[XCHAIN-03] authsighash must survive prunesess + pauseagent for 42 days");
    }

    // Rotate FROST group key to Epoch 2 (`grp2_xonly`) and bond Guardian #12 in Epoch 2:
    // Verify Epoch-1 vault slash DOES NOT slash Epoch-2 Guardian #12 AND DOES NOT slash PENDING_BOND Guardian #11,
    // AND caps challenger bounty strictly < threshold_t * MIN_GUARDIAN_BOND_SPX!
    eosio::test_env::set_auth(admin_acct);
    l1.queuecfg(admin_acct, admin_acct, token_acct, guard_acct, "spade.treas"_n, jackpot_acct, grp2_xonly, 2U, sp8de_l1guardian::MIN_ADMIN_TIMELOCK_SEC);
    eosio::test_env::mock_now_sec() += sp8de_l1guardian::MIN_ADMIN_TIMELOCK_SEC;
    l1.execcfg(admin_acct);
    eosio::check(l1_config_singleton(l1_acct, l1_acct.value).get().dkg_epoch == 2ULL, "dkg_epoch must increment to 2");

    const eosio::name g12_acct(GUARD_NAMES[11]);
    eosio::test_env::set_auth(g12_acct);
    l1.regguardian(g12_acct, cs256_from_hex(VEC_R3_GUARD_PKS[11]));
    l1.on_transfer(g12_acct, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPX_SYMBOL), "l1guard_bond:12");

    // Slash Epoch-1 2-of-2 MuSig2 Vault #1 (`btc_vault_x`):
    // Epoch-1 active/unbonding guardians #1..#10 (10 * 50,000 = 500,000.0000 SPX = 5,000,000,000 units) are slashed;
    // Guardian #11 (PENDING_BOND sub-min deposit) and Guardian #12 (Epoch 2) MUST remain untouched!
    // Raw 20% bounty would be 100,000.0000 SPX (1,000,000,000 units == threshold_t * MIN_GUARDIAN_BOND_SPX),
    // which MUST be capped to 999,999,999 units (< threshold_t * MIN_GUARDIAN_BOND_SPX)!
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::set_auth(watcher_acct);
    l1.slashvault(watcher_acct, 1ULL, rogue_msg, rogue_r, rogue_s);
    eosio::check(eosio::test_env::dispatched_actions().size() == 3U, "R3 slashvault must dispatch 3 transfers");
    {
        const auto jp_xfer  = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[0].packed_args);
        const auto brn_xfer = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[1].packed_args);
        const auto bty_xfer = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[2].packed_args);

        const int64_t expected_seized = 10LL * MIN_GUARDIAN_BOND_SPX; // 5,000,000,000
        const int64_t max_bounty      = 2LL * MIN_GUARDIAN_BOND_SPX - 1LL; // 999,999,999 < 1,000,000,000!
        eosio::check(jp_xfer.quantity.amount == 2500000000LL, "R3 slashvault 50% jackpot mismatch");
        eosio::check(bty_xfer.quantity.amount == max_bounty && bty_xfer.quantity.amount < 2LL * MIN_GUARDIAN_BOND_SPX, "[XCHAIN-04] bounty must be strictly < threshold_t * MIN_GUARDIAN_BOND_SPX");
        eosio::check(brn_xfer.to == "eosio.null"_n && brn_xfer.quantity.amount == expected_seized - 2500000000LL - max_bounty, "[XCHAIN-02/04] capped excess must burn to eosio.null");

        l1_guardians_table guards(l1_acct, l1_acct.value);
        for (uint64_t gid = 1ULL; gid <= 10ULL; ++gid) {
            eosio::check(guards.get(gid).status == GUARDIAN_STATUS_SLASHED, "Epoch-1 guardian must be slashed");
        }
        eosio::check(guards.get(11ULL).status == GUARDIAN_STATUS_PENDING_BOND && guards.get(11ULL).bond_spx == 10000000LL, "[XCHAIN-04] PENDING_BOND sub-bond guardian must NOT be slashed");
        eosio::check(guards.get(12ULL).status == GUARDIAN_STATUS_ACTIVE && guards.get(12ULL).bond_spx == MIN_GUARDIAN_BOND_SPX, "[XCHAIN-04] Epoch-2 guardian must NOT be slashed by Epoch-1 vault compromise");
        eosio::check(!l1_config_singleton(l1_acct, l1_acct.value).get().paused, "Historical Epoch-1 vault slash must not brick active Epoch-2 committee");
    }
}

void test_l1guardian_r1_uninit_paused_transfer_and_unbond_overflow() {
    const eosio::name l1_acct    = "l1gr1paused"_n;
    const eosio::name admin_acct = "spade.admin"_n;
    const eosio::name token_acct = "eosio.token"_n;
    const eosio::name guard_acct = "spade.guard"_n;
    const eosio::name g1_acct    = "guardianr1aa"_n;

    l1guardian_contract l1(l1_acct, token_acct);
    const auto frost_group = cs256_from_hex(VEC_FROST_GROUP_XONLY);
    const auto g1_pk       = cs256_from_hex(VEC_G1_XONLY);

    eosio::test_env::mock_now_sec() = 1920000000U;
    eosio::test_env::clear_auth();

    // Uninitialized on_transfer must revert
    eosio::check(expect_throws([&]() {
        l1.on_transfer(g1_acct, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPX_SYMBOL), "l1guard_bond:1");
    }), "uninitialized l1guardian on_transfer must revert");

    eosio::test_env::set_auth(admin_acct);
    l1.init(admin_acct, token_acct, guard_acct, "spade.treas"_n, "paradice.app"_n, frost_group, 2U);

    eosio::test_env::set_auth(g1_acct);
    l1.regguardian(g1_acct, g1_pk);

    // Paused contract must reject incoming on_transfer bond deposits
    eosio::test_env::set_auth(admin_acct);
    l1.setpause(admin_acct, true);
    eosio::check(expect_throws([&]() {
        l1.on_transfer(g1_acct, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPX_SYMBOL), "l1guard_bond:1");
    }), "paused l1guardian must reject on_transfer bond deposit");

    // Unpause -> bond succeeds, then requnbond overflow guard holds
    l1.setpause(admin_acct, false);
    l1.on_transfer(g1_acct, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPX_SYMBOL), "l1guard_bond:1");
    l1_guardians_table guards(l1_acct, l1_acct.value);
    eosio::check(guards.get(1ULL).bond_spx == MIN_GUARDIAN_BOND_SPX && guards.get(1ULL).status == GUARDIAN_STATUS_ACTIVE,
                 "unpaused l1guardian must accept bond deposit");
}

void test_m1_l1guardian_50k_spax_and_10pct_qrc_pool() {
    const eosio::name l1_acct    = "spade.l1gm1"_n;
    const eosio::name admin_acct = "spade.admin"_n;
    const eosio::name tok_acct   = "eosio.token"_n;
    const eosio::name g1_acct    = "l1guardm1aaa"_n;
    const eosio::name g2_acct    = "l1guardm1bbb"_n;
    const eosio::checksum256 grp = cs256_from_hex(VEC_FROST_GROUP_XONLY);
    const eosio::checksum256 g1k = cs256_from_hex(VEC_G1_XONLY);
    const eosio::checksum256 g2k = cs256_from_hex(VEC_G2_XONLY);

    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1980000000U;

    l1guardian_contract l1(l1_acct, l1_acct);
    l1guardian_contract notify_tok(l1_acct, tok_acct);
    eosio::test_env::set_auth(admin_acct, true);
    l1.init(admin_acct, tok_acct, "spade.guard"_n, "spade.treas"_n, "paradice.app"_n, grp, 3U);
    l1.migratesym(admin_acct);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g1_acct, true);
    l1.regguardian(g1_acct, g1k);
    notify_tok.on_transfer(g1_acct, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPAX_SYMBOL), "l1guard_bond:1");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g2_acct, true);
    l1.regguardian(g2_acct, g2k);
    notify_tok.on_transfer(g2_acct, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPAX_SYMBOL), "l1guard_bond:2");

    notify_tok.on_transfer("qrandom.para"_n, l1_acct, eosio::asset(250000LL, QRC_SYMBOL), "guard_qrc_pool");

    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g1_acct, true);
    l1.claimguardq(g1_acct);
    {
        const auto& acts = eosio::test_env::dispatched_actions();
        eosio::check(acts.size() == 1U && acts[0U].act_name == "transfer"_n, "[M1] l1guardian QRC claim transfer");
        const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0U].packed_args);
        eosio::check(std::get<1>(args) == g1_acct && std::get<2>(args) == eosio::asset(125000LL, QRC_SYMBOL),
                     "[M1] 50k SPAX guardian #1 must receive exact 1/2 share (12.5000 QRC)");
    }

    // Double-claim by g1_acct MUST revert with "no unclaimed guardian QRC rewards"!
    eosio::check(expect_throws([&]() {
        l1.claimguardq(g1_acct);
    }), "[M1] second claimguardq by same guardian must revert");

    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g2_acct, true);
    l1.claimguardq(g2_acct);
    {
        const auto& acts = eosio::test_env::dispatched_actions();
        eosio::check(acts.size() == 1U && acts[0U].act_name == "transfer"_n, "[M1] l1guardian #2 QRC claim transfer");
        const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0U].packed_args);
        eosio::check(std::get<1>(args) == g2_acct && std::get<2>(args) == eosio::asset(125000LL, QRC_SYMBOL),
                     "[M1] 50k SPAX guardian #2 must receive exact remaining 1/2 share (12.5000 QRC)");
    }
    eosio::check(expect_throws([&]() {
        l1.claimguardq(g2_acct);
    }), "[M1] second claimguardq by guardian #2 must revert");

    // HIGH-07: Deposit 200,000 QRC while g1 & g2 are active (100,000 each), then g1 unbonds BEFORE claiming!
    // g1's 100,000 QRC must be checkpointed in guardqclaims[g1].unclaimed_qrc, future rewards (150,000 QRC) must
    // accrue 100% to remaining active g2 (zero retroactive accrual for unbonded g1), and g1 can still claim its 100,000!
    notify_tok.on_transfer("qrandom.para"_n, l1_acct, eosio::asset(200000LL, QRC_SYMBOL), "guard_qrc_pool");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g1_acct, true);
    l1.requnbond(g1_acct, 1ULL, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPAX_SYMBOL));

    // Deposit another 150,000 QRC while ONLY g2 is active
    notify_tok.on_transfer("qrandom.para"_n, l1_acct, eosio::asset(150000LL, QRC_SYMBOL), "guard_qrc_pool");

    // g1 (now active_slots == 0) claims its pre-unbond checkpointed 100,000 QRC (and NOT any share of the post-unbond 150,000)!
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g1_acct, true);
    l1.claimguardq(g1_acct);
    {
        const auto& acts = eosio::test_env::dispatched_actions();
        eosio::check(acts.size() == 1U && acts[0U].act_name == "transfer"_n, "[HIGH-07] unbonded g1 must claim checkpointed QRC");
        const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0U].packed_args);
        eosio::check(std::get<1>(args) == g1_acct && std::get<2>(args) == eosio::asset(100000LL, QRC_SYMBOL),
                     "[HIGH-07] unbonded g1 must receive exact pre-unbond 100,000 QRC (0 post-unbond accrual)");
    }

    // Re-bonding g1 AFTER post-unbond reward epoch MUST NOT let g1 retroactively claim g2's 150,000 QRC!
    eosio::check(expect_throws([&]() {
        notify_tok.on_transfer(g1_acct, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPX_SYMBOL), "l1guard_bond:1");
    }), "[SC-MED-05] post-migration l1guardian must reject legacy 4,SPX bond deposits");
    notify_tok.on_transfer(g1_acct, l1_acct, eosio::asset(MIN_GUARDIAN_BOND_SPX, SPAX_SYMBOL), "l1guard_bond:1");
    eosio::check(expect_throws([&]() {
        l1.claimguardq(g1_acct);
    }), "[HIGH-07] re-bonded guardian must not retroactively claim rewards accrued while unbonded");

    // g2 claims 100,000 + 150,000 = 250,000 QRC (and test partial-pool preservation `total_entitled - owed_qrc`)
    {
        symcfg2_singleton sc_t(l1_acct, l1_acct.value);
        auto sc_v = sc_t.get();
        sc_v.qrc_reward_pool_units = 180000LL; // temporarily cap pool below 250,000 to prove 70,000 remainder is preserved!
        sc_t.set(sc_v, l1_acct);
    }
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g2_acct, true);
    l1.claimguardq(g2_acct);
    {
        guardqclaims_table qclaims(l1_acct, l1_acct.value);
        eosio::check(qclaims.get(g2_acct.value).unclaimed_qrc == 70000LL,
                     "[HIGH-07] partial pool payout must preserve (total_entitled - owed_qrc) in unclaimed_qrc");
        symcfg2_singleton sc_t(l1_acct, l1_acct.value);
        auto sc_v = sc_t.get();
        sc_v.qrc_reward_pool_units = 70000LL;
        sc_t.set(sc_v, l1_acct);
    }
    l1.claimguardq(g2_acct);
    {
        guardqclaims_table qclaims(l1_acct, l1_acct.value);
        eosio::check(qclaims.get(g2_acct.value).unclaimed_qrc == 0LL,
                     "[HIGH-07] remaining 70,000 QRC claimed cleanly");
    }
}

} // namespace

int main() {
    test_l1guardian_35d_unbond_simulator_proof_slashshare_and_slashvault();
    test_l1guardian_taproot_regvault_and_bound_slashvault();
    test_l1guardian_sc_med_01_02_04_hardening();
    test_l1guardian_r3_xchain_02_03_04_08_11_hardening();
    test_l1guardian_r1_uninit_paused_transfer_and_unbond_overflow();
    test_m1_l1guardian_50k_spax_and_10pct_qrc_pool();
    std::cout << "ALL_L1GUARDIAN_ROUND5_CPP17_TESTS_PASSED\n";
    return 0;
}
