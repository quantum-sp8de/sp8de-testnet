// SPDX-License-Identifier: Apache-2.0
// SP8DE `spade_migr` Host Unit Tests (4,SPAX Merkle claims + 1:1 4,SPX -> 4,SPAX conversion).

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include <spade_migr/keccak256.hpp>
#include <spade_migr/secp256k1.hpp>
#include <spade_migr/spade_migr.hpp>

namespace {

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

std::string bytes_to_lower_hex_t(const uint8_t* data, size_t len) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out(len * 2U, '0');
    for (size_t i = 0U; i < len; ++i) {
        out[i * 2U]      = HEX[(data[i] >> 4U) & 0x0FU];
        out[i * 2U + 1U] = HEX[data[i] & 0x0FU];
    }
    return out;
}

eosio::checksum256 leaf_hash(const eosio::checksum160& holder, uint64_t amt) {
    uint8_t buf[52] = {0};
    auto hb = holder.extract_as_byte_array();
    std::memcpy(buf, hb.data(), 20);
    for (int i = 0; i < 8; ++i) {
        buf[44 + i] = static_cast<uint8_t>((amt >> ((7 - i) * 8)) & 0xFFULL);
    }
    return spade_migr::crypto::keccak256(buf, sizeof(buf));
}

void test_spax_claim_and_spx_conversion() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::set_allow_synthetic_sig_recovery(false);
    eosio::test_env::mock_now_sec() = 1700000000U;

    const eosio::name migr_acct("spade.migr");
    const eosio::name admin_acct("spade.admin");
    const eosio::name tok_acct("eosio.token");
    const eosio::name alice("aliceplayer1");
    const eosio::name bob("bobplayer111");

    {
        spade_migr::eosio_token::stats st(tok_acct, spade_migr::SPAX_SYMBOL.code().raw());
        st.emplace(tok_acct, [&](auto& row) {
            row.supply     = eosio::asset(15000000LL, spade_migr::SPAX_SYMBOL);
            row.max_supply = eosio::asset(spade_migr::MAX_SPAX_ATOMIC_UNITS, spade_migr::SPAX_SYMBOL);
            row.issuer     = "eosio"_n;
        });
        spade_migr::eosio_token::accounts ac(tok_acct, migr_acct.value);
        ac.emplace(tok_acct, [&](auto& row) {
            row.balance = eosio::asset(15000000LL, spade_migr::SPAX_SYMBOL); // 1,500.0000 SPAX
        });
    }

    const std::string lbl = "spade_migr_eth_holder_1";
    const eosio::public_key k1_pub = eosio::test_crypto::derive_pubkey_from_label(0U, lbl.data(), lbl.size());
    const std::vector<char> packed_pub = eosio::pack(k1_pub);
    const auto xy = spade_migr::crypto::decompress_secp256k1_pubkey(
        reinterpret_cast<const uint8_t*>(packed_pub.data() + 1)
    );
    const auto pk_hash = spade_migr::crypto::keccak256_bytes(xy.data(), xy.size());
    std::array<uint8_t, 20> holder_raw{};
    std::memcpy(holder_raw.data(), pk_hash.data() + 12, 20);
    const eosio::checksum160 eth_holder(holder_raw);

    std::array<uint8_t, 20> erc20_raw{};
    erc20_raw.fill(0x22U);
    const eosio::checksum160 erc20_addr(erc20_raw);

    std::array<uint8_t, 32> cid_raw{};
    cid_raw.fill(0x55U);
    const eosio::checksum256 chain_id(cid_raw);

    const eosio::asset claim_amt(10000000LL, spade_migr::SPAX_SYMBOL); // 1,000.0000 SPAX
    const eosio::checksum256 root = leaf_hash(eth_holder, static_cast<uint64_t>(claim_amt.amount));

    spade_migr::spade_migr_contract contract(migr_acct, migr_acct, eosio::datastream_stub{});
    spade_migr::spade_migr_contract notify_c(migr_acct, tok_acct, eosio::datastream_stub{});

    eosio::test_env::set_auth(admin_acct);
    contract.init(19000000ULL, erc20_addr, root, claim_amt, 1ULL, chain_id, true);

    const std::string msg =
        "SP8DE SPAX Migration Claim\n"
        "Chain ID: " + bytes_to_lower_hex_t(cid_raw.data(), 32) + "\n"
        "Contract: " + migr_acct.to_string() + "\n"
        "Snapshot Block: 19000000\n"
        "ETH Holder: 0x" + bytes_to_lower_hex_t(holder_raw.data(), 20) + "\n"
        "SP8DE Account: " + alice.to_string() + "\n"
        "Amount: " + claim_amt.to_string();
    const std::string eip191 = std::string("\x19" "Ethereum Signed Message:\n") + std::to_string(msg.size()) + msg;
    const eosio::checksum256 dig = spade_migr::crypto::keccak256(
        reinterpret_cast<const uint8_t*>(eip191.data()), eip191.size()
    );
    const eosio::signature sig = eosio::test_crypto::sign_digest_from_label(0U, lbl.data(), lbl.size(), dig, true);

    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice);
    contract.claim(alice, eth_holder, claim_amt, {}, sig);

    eosio::check(expect_throws([&]() {
        contract.claim(alice, eth_holder, claim_amt, {}, sig);
    }), "duplicate eth_holder claim must be rejected");

    // Simulate balance deduction after claim
    {
        spade_migr::eosio_token::accounts ac(tok_acct, migr_acct.value);
        auto it = ac.find(spade_migr::SPAX_SYMBOL.code().raw());
        ac.modify(it, eosio::same_payer, [&](auto& row) {
            row.balance -= claim_amt;
        });
    }

    // Verify 1:1 4,SPX -> 4,SPAX conversion via on_transfer("convertspx") & deposit + convertspx()
    eosio::test_env::clear_dispatched_actions();
    notify_c.on_transfer(bob, migr_acct, eosio::asset(2000000LL, spade_migr::SPX_SYMBOL), "convertspx");
    {
        const auto& acts = eosio::test_env::dispatched_actions();
        eosio::check(acts.size() >= 2U, "expected retire + SPAX transfer actions");
        eosio::check(acts[0].act_name == "retire"_n && acts[1].act_name == "transfer"_n, "expected retire then transfer");
        spade_migr::eosio_token::accounts ac(tok_acct, migr_acct.value);
        auto it = ac.find(spade_migr::SPAX_SYMBOL.code().raw());
        ac.modify(it, eosio::same_payer, [&](auto& row) {
            row.balance -= eosio::asset(2000000LL, spade_migr::SPAX_SYMBOL);
        });
    }

    notify_c.on_transfer(bob, migr_acct, eosio::asset(1000000LL, spade_migr::SPX_SYMBOL), "deposit_spx");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bob);
    eosio::test_env::clear_dispatched_actions();
    contract.convertspx(bob, eosio::asset(1000000LL, spade_migr::SPX_SYMBOL));
    {
        const auto& acts = eosio::test_env::dispatched_actions();
        eosio::check(acts.size() >= 2U && acts[0].act_name == "retire"_n && acts[1].act_name == "transfer"_n, "convertspx actions");
        spade_migr::eosio_token::accounts ac(tok_acct, migr_acct.value);
        auto it = ac.find(spade_migr::SPAX_SYMBOL.code().raw());
        ac.modify(it, eosio::same_payer, [&](auto& row) {
            row.balance -= eosio::asset(1000000LL, spade_migr::SPAX_SYMBOL);
        });
    }

    // Over-converting beyond remaining SPAX reserve (200 SPAX left) must fail
    eosio::check(expect_throws([&]() {
        notify_c.on_transfer(bob, migr_acct, eosio::asset(3000000LL, spade_migr::SPX_SYMBOL), "convertspx");
    }), "cannot exceed conversion reserve");

    // SC-MED-08: `deposit_spx` tracks `migrdepmeta.total_pending_spx` against unreserved SPAX (200.0000 SPAX left)
    // and `withdrawspx` allows depositors to withdraw unconverted 4,SPX cleanly!
    notify_c.on_transfer(bob, migr_acct, eosio::asset(1500000LL, spade_migr::SPX_SYMBOL), "deposit_spx");
    {
        spade_migr::spade_migr_contract::migrdepmeta_singleton md_t(migr_acct, migr_acct.value);
        eosio::check(md_t.get().total_pending_spx == 1500000LL, "[SC-MED-08] total_pending_spx must equal 150.0000 SPX");
    }
    // Second deposit_spx of 60.0000 SPX (150 + 60 = 210 > 200 unreserved SPAX) MUST revert!
    eosio::check(expect_throws([&]() {
        notify_c.on_transfer(alice, migr_acct, eosio::asset(600000LL, spade_migr::SPX_SYMBOL), "deposit_spx");
    }), "[SC-MED-08] deposit_spx exceeding unreserved SPAX backing must revert");
    // Instant convertspx of 60.0000 SPX MUST also revert (cannot cannibalize Bob's 150.0000 SPX backing)!
    eosio::check(expect_throws([&]() {
        notify_c.on_transfer(alice, migr_acct, eosio::asset(600000LL, spade_migr::SPX_SYMBOL), "convertspx");
    }), "[SC-MED-08] instant convertspx cannot steal SPAX reserved for pending spxdeposits");

    // Bob withdraws unconverted 150.0000 SPX via withdrawspx
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bob);
    eosio::test_env::clear_dispatched_actions();
    contract.withdrawspx(bob);
    {
        const auto& acts = eosio::test_env::dispatched_actions();
        eosio::check(acts.size() == 1U && acts[0].act_name == "transfer"_n, "[SC-MED-08] withdrawspx transfer");
        const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0].packed_args);
        eosio::check(std::get<1>(args) == bob && std::get<2>(args) == eosio::asset(1500000LL, spade_migr::SPX_SYMBOL),
                     "[SC-MED-08] withdrawspx must refund exact 150.0000 SPX");
        spade_migr::spade_migr_contract::migrdepmeta_singleton md_t(migr_acct, migr_acct.value);
        eosio::check(md_t.get().total_pending_spx == 0LL, "[SC-MED-08] withdrawspx must decrement total_pending_spx to 0");
    }
    eosio::check(expect_throws([&]() {
        contract.withdrawspx(bob);
    }), "[SC-MED-08] second withdrawspx with 0 balance must revert");

    std::cout << "[PASS] spade_migr_host_tests: 4,SPAX Merkle claim + 1:1 SPX->SPAX conversion + SC-MED-08 withdrawspx\n";
}

void test_wave1_option_b_burn_attested_tranche_claims() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::set_allow_synthetic_sig_recovery(false);
    eosio::test_env::mock_now_sec() = 1700500000U;

    const eosio::name migr_acct("spade.migr2");
    const eosio::name admin_acct("spade.admin");
    const eosio::name tok_acct("eosio.tok2");
    const eosio::name alice("aliceplayer1");
    const eosio::name g1("qntvalguard1");
    const eosio::name g2("qntvalguard2");
    const eosio::name g3("qntvalguard3");
    const eosio::name g4("qntvalguard4");
    const eosio::name g5("qntvalguard5");

    {
        spade_migr::eosio_token::stats st(tok_acct, spade_migr::SPAX_SYMBOL.code().raw());
        st.emplace(tok_acct, [&](auto& row) {
            row.supply     = eosio::asset(50000000LL, spade_migr::SPAX_SYMBOL);
            row.max_supply = eosio::asset(spade_migr::MAX_SPAX_ATOMIC_UNITS, spade_migr::SPAX_SYMBOL);
            row.issuer     = "eosio"_n;
        });
        spade_migr::eosio_token::accounts ac(tok_acct, migr_acct.value);
        ac.emplace(tok_acct, [&](auto& row) {
            row.balance = eosio::asset(50000000LL, spade_migr::SPAX_SYMBOL); // 5,000.0000 SPAX
        });
    }

    const std::string lbl = "spade_migr_option_b_holder_1";
    const eosio::public_key k1_pub = eosio::test_crypto::derive_pubkey_from_label(0U, lbl.data(), lbl.size());
    const std::vector<char> packed_pub = eosio::pack(k1_pub);
    const auto xy = spade_migr::crypto::decompress_secp256k1_pubkey(
        reinterpret_cast<const uint8_t*>(packed_pub.data() + 1)
    );
    const auto pk_hash = spade_migr::crypto::keccak256_bytes(xy.data(), xy.size());
    std::array<uint8_t, 20> holder_raw{};
    std::memcpy(holder_raw.data(), pk_hash.data() + 12, 20);
    const eosio::checksum160 eth_holder(holder_raw);

    std::array<uint8_t, 20> erc20_raw{};
    erc20_raw.fill(0x33U);
    const eosio::checksum160 erc20_addr(erc20_raw);

    std::array<uint8_t, 32> cid_raw{};
    cid_raw.fill(0x77U);
    const eosio::checksum256 chain_id(cid_raw);

    const eosio::asset total_alloc(10000000LL, spade_migr::SPAX_SYMBOL); // 1,000.0000 SPAX leaf
    const eosio::checksum256 root = leaf_hash(eth_holder, static_cast<uint64_t>(total_alloc.amount));

    spade_migr::spade_migr_contract contract(migr_acct, migr_acct, eosio::datastream_stub{});

    // Enable Option B 3-of-5 burn attestation + custom token_contract `eosio.tok2` before locking root
    {
        spade_migr::spade_migr_contract::config_singleton cfg_pre(migr_acct, migr_acct.value);
        auto pre = cfg_pre.get_or_default(spade_migr::spade_migr_contract::migration_config{});
        pre.token_contract = tok_acct;
        cfg_pre.set(pre, migr_acct);
    }
    eosio::test_env::set_auth(admin_acct);
    contract.setburncfg(true, 3U, {g1, g2, g3, g4, g5});
    contract.init(26387083ULL, erc20_addr, root, total_alloc, 1ULL, chain_id, true);

    // Monotonic lock: cannot disable require_burn_signal once root_locked == true
    eosio::check(expect_throws([&]() {
        contract.setburncfg(false, 3U, {g1, g2, g3, g4, g5});
    }), "[#14] disabling require_burn_signal after lockroot must revert");

    auto sign_tranche = [&](const eosio::asset& tranche, uint64_t nonce) -> eosio::signature {
        const std::string msg =
            "SP8DE SPAX Migration Tranche Claim\n"
            "Chain ID: " + bytes_to_lower_hex_t(cid_raw.data(), 32) + "\n"
            "Contract: " + migr_acct.to_string() + "\n"
            "Snapshot Block: 26387083\n"
            "ETH Holder: 0x" + bytes_to_lower_hex_t(holder_raw.data(), 20) + "\n"
            "SP8DE Account: " + alice.to_string() + "\n"
            "Tranche Amount: " + tranche.to_string() + "\n"
            "Claim Nonce: " + std::to_string(nonce);
        const std::string eip191 = std::string("\x19" "Ethereum Signed Message:\n") + std::to_string(msg.size()) + msg;
        const eosio::checksum256 dig = spade_migr::crypto::keccak256(
            reinterpret_cast<const uint8_t*>(eip191.data()), eip191.size()
        );
        return eosio::test_crypto::sign_digest_from_label(0U, lbl.data(), lbl.size(), dig, true);
    };

    const eosio::asset tranche1(4000000LL, spade_migr::SPAX_SYMBOL); // 400.0000 SPAX
    const eosio::asset tranche2(6000000LL, spade_migr::SPAX_SYMBOL); // 600.0000 SPAX
    const eosio::signature sig_t1_n0 = sign_tranche(tranche1, 0ULL);

    // 1. Legacy one-shot `claim()` MUST revert when require_burn_signal == true
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice);
    eosio::check(expect_throws([&]() {
        contract.claim(alice, eth_holder, total_alloc, {}, sig_t1_n0);
    }), "[#14] legacy claim must revert when require_burn_signal is active");

    // 2. `claimtranche` before 3-of-5 burn attestation MUST revert
    eosio::check(expect_throws([&]() {
        contract.claimtranche(alice, eth_holder, total_alloc, tranche1, 0ULL, {}, sig_t1_n0);
    }), "[#14] claimtranche without finalized attested burn must revert");

    // 3. Submit 2-of-5 oracle votes on Ethereum burn tx #1 (400 SPX) -> still unfinalized (< 3)
    std::array<uint8_t, 32> tx1_raw{};
    tx1_raw.fill(0xA1U);
    const eosio::checksum256 eth_tx1(tx1_raw);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g1);
    contract.attestburn(g1, eth_tx1, 0U, 26390001ULL, eth_holder, tranche1);
    eosio::check(expect_throws([&]() {
        contract.attestburn(g1, eth_tx1, 0U, 26390001ULL, eth_holder, tranche1);
    }), "[#14] duplicate oracle vote on same receipt must revert");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g2);
    contract.attestburn(g2, eth_tx1, 0U, 26390001ULL, eth_holder, tranche1);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice);
    eosio::check(expect_throws([&]() {
        contract.claimtranche(alice, eth_holder, total_alloc, tranche1, 0ULL, {}, sig_t1_n0);
    }), "[#14] 2-of-5 burn votes must not finalize 3-of-5 quorum");

    // 3rd oracle vote finalizes burn #1 (400 SPX); 4th vote MUST NOT double-credit attested_burned_units!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g3);
    contract.attestburn(g3, eth_tx1, 0U, 26390001ULL, eth_holder, tranche1);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g4);
    contract.attestburn(g4, eth_tx1, 0U, 26390001ULL, eth_holder, tranche1);

    // 4. Claiming > 400 SPAX reverts; claiming exact 400 SPAX at nonce 0 succeeds; replaying sig_t1_n0 reverts!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice);
    const eosio::signature sig_t2_n0 = sign_tranche(tranche2, 0ULL);
    eosio::check(expect_throws([&]() {
        contract.claimtranche(alice, eth_holder, total_alloc, tranche2, 0ULL, {}, sig_t2_n0);
    }), "[#14] tranche exceeding attested burn balance must revert");

    contract.claimtranche(alice, eth_holder, total_alloc, tranche1, 0ULL, {}, sig_t1_n0);
    eosio::check(expect_throws([&]() {
        contract.claimtranche(alice, eth_holder, total_alloc, tranche1, 0ULL, {}, sig_t1_n0);
    }), "[#14] replaying nonce 0 tranche signature must revert");

    // 5. Finalize burn #2 (600 SPX) and claim second tranche at nonce 1 -> cumulative 1,000.0000 SPAX!
    std::array<uint8_t, 32> tx2_raw{};
    tx2_raw.fill(0xB2U);
    const eosio::checksum256 eth_tx2(tx2_raw);
    for (const auto& g : {g1, g3, g5}) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g);
        contract.attestburn(g, eth_tx2, 2U, 26390500ULL, eth_holder, tranche2);
    }

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice);
    const eosio::signature sig_t2_n1 = sign_tranche(tranche2, 1ULL);
    contract.claimtranche(alice, eth_holder, total_alloc, tranche2, 1ULL, {}, sig_t2_n1);

    {
        spade_migr::spade_migr_contract::config_singleton cfg_t(migr_acct, migr_acct.value);
        const auto cfg = cfg_t.get();
        eosio::check(cfg.claimed_supply == total_alloc && cfg.claimed_count == 1ULL,
                     "[#14] 2 tranches on 1 Merkle leaf must record claimed_count==1 and full claimed_supply");
    }

    std::cout << "[PASS] spade_migr_host_tests: #14 Option B 3-of-5 burn attestation + nonce-guarded tranche claims\n";
}

} // namespace

int main() {
    test_spax_claim_and_spx_conversion();
    test_wave1_option_b_burn_attested_tranche_claims();
    return 0;
}
