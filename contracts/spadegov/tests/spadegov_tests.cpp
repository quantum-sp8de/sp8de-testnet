// SPDX-License-Identifier: Apache-2.0
// Native C++17 Host Unit Test Suite for `spade.gov` (`spadegov_tests.cpp`).
// Verifies:
//   1. `on_spx_transfer` (`gov_stake`) + cross-contract `qrandom.para::generators` locked `100,000 SPX` bond weight.
//   2. `50,000.0000 SPX` anti-spam proposal creation threshold.
//   3. Anti-vote-hopping unstake lock (`locked_until_sec >= voting_ends_at` + `72h` unstake cooldown).
//   4. Proxy delegation weight propagation and anti-double-vote proxy undelegation lock.
//   5. Vote-update idempotency (`YES -> NO` updates tallies cleanly without double-counting).
//   6. Standard (`5%` quorum / `60%` pass) vs. Constitutional (`10%` quorum / `66.67%` pass) + `48h` timelock.

#include <array>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>

#include <qrandom_paradice/qrandom_paradice.hpp>
#include <spadegov/spadegov.hpp>

namespace {

using namespace spadegov;

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

eosio::checksum256 make_tag_hash(uint8_t fill_byte) {
    std::array<uint8_t, 32> raw{};
    raw.fill(fill_byte);
    return eosio::checksum256(raw);
}

struct unpacked_transfer {
    eosio::name  from;
    eosio::name  to;
    eosio::asset quantity;
    std::string  memo;
};

void test_spadegov_end_to_end() {
    const eosio::name gov_acct   = "spade.gov"_n;
    const eosio::name admin_acct = "eosio.prods"_n;
    const eosio::name token_acct = "eosio.token"_n;
    const eosio::name qrng_acct  = "qrandom.para"_n;
    const eosio::name alice_acct = "alice1111111"_n;
    const eosio::name bob_acct   = "bob111111111"_n;
    const eosio::name gen_acct   = "genqcicada11"_n;
    const eosio::name proxy_acct = "govproxy1111"_n;
    const eosio::name low_acct   = "smallstaker1"_n;

    spadegov_contract gov(gov_acct, token_acct);
    spadegov_contract gov_fake_tok(gov_acct, "faketoken111"_n);
    qrandom_paradice::qrandom_paradice_contract qrng(qrng_acct, qrng_acct);

    eosio::test_env::mock_now_sec() = 1800000000U;
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();

    // Initialize `qrandom.para` and register `genqcicada11` with a locked `100,000.0000 SPX` bond
    eosio::test_env::set_auth(qrng_acct);
    qrng.initconfig(admin_acct, "spade.verif"_n, "spade.treas"_n, "quant.token"_n, "paradice.app"_n, 0U);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    eosio::public_key dummy_pk{};
    dummy_pk.curve = 1U;
    dummy_pk.data[0] = 0x02U;
    dummy_pk.data[1] = 0x11U;
    qrng.reggenerator(gen_acct, 101ULL, dummy_pk, 111U, 1000000000LL); // 100,000.0000 SPX
    {
        // Verify WASM binary layout parity between `qrandom_paradice::generator_info` and
        // `spadegov::external::qrandom_generator_view`, and mirror into `test_sdk` external view store.
        qrandom_paradice::qrandom_paradice_contract::generators_table real_gens(qrng_acct, qrng_acct.value);
        const auto& real_row = real_gens.get(gen_acct.value);
        const auto packed_real = eosio::pack(real_row);
        const auto unpacked_view = eosio::unpack<spadegov::external::qrandom_generator_view>(packed_real);
        eosio::check(eosio::pack(unpacked_view) == packed_real, "qrandom_generator_view ABI layout mismatch");
        eosio::check(unpacked_view.staked_spx_units == 1000000000LL && !unpacked_view.quarantined, "unexpected bond view");

        spadegov::external::qrandom_generators_table view_gens(qrng_acct, qrng_acct.value);
        view_gens.emplace(qrng_acct, [&](auto& r) { r = unpacked_view; });
    }

    // Initialize `spade.gov`
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    gov.init(admin_acct, token_acct, qrng_acct, make_tag_hash(0x50U));

    // Reject fake token contract on `on_spx_transfer`
    eosio::check(expect_throws([&]() {
        gov_fake_tok.on_spx_transfer(alice_acct, gov_acct, eosio::asset(600000000LL, SPX_SYMBOL), "gov_stake");
    }), "fake token contract must throw");

    // Stake `60,000.0000 SPX` for Alice, `80,000.0000 SPX` for Bob, and `10,000.0000 SPX` for `smallstaker1`
    gov.on_spx_transfer(alice_acct, gov_acct, eosio::asset(600000000LL, SPX_SYMBOL), "gov_stake");
    gov.on_spx_transfer(bob_acct,   gov_acct, eosio::asset(800000000LL, SPX_SYMBOL), "gov_stake");
    gov.on_spx_transfer(low_acct,   gov_acct, eosio::asset(100000000LL, SPX_SYMBOL), "gov_stake");

    // 1. Anti-spam proposal floor: `smallstaker1` (`10,000 SPX < 50,000 SPX`) rejected!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(low_acct);
    eosio::check(expect_throws([&]() {
        gov.propose(
            low_acct,
            static_cast<uint8_t>(proposal_category::STANDARD_PARAM),
            "Spam proposal below 50k SPX floor",
            make_tag_hash(0xA1U),
            make_tag_hash(0xB1U),
            0U
        );
    }), "sub-threshold proposer must throw");

    // 2. `genqcicada11` has `0` direct `govstakes` but `100,000.0000 SPX` locked generator bond -> CAN propose!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(gen_acct);
    gov.propose(
        gen_acct,
        static_cast<uint8_t>(proposal_category::VENDOR_CA),
        "Approve Batch-B Photonic Vendor CA #2",
        make_tag_hash(0xA2U),
        make_tag_hash(0xB2U),
        604800U
    );

    // 3. Proxy registration & delegation (`bob_acct` delegates `80,000 SPX` to `govproxy1111`)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(proxy_acct);
    gov.regproxy(proxy_acct, true);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bob_acct);
    gov.setproxy(bob_acct, proxy_acct);

    // Bob cannot vote directly while delegated to `govproxy1111`
    eosio::check(expect_throws([&]() {
        gov.castvote(bob_acct, 1ULL, static_cast<uint8_t>(vote_choice::YES));
    }), "delegated voter must not double-vote directly");

    // `govproxy1111` casts YES with Bob's `80,000 SPX` delegated weight
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(proxy_acct);
    gov.castvote(proxy_acct, 1ULL, static_cast<uint8_t>(vote_choice::YES));

    // Anti-vote-hopping: Bob CANNOT undelegate or unstake while `govproxy1111`'s vote lock is active!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bob_acct);
    eosio::check(expect_throws([&]() {
        gov.setproxy(bob_acct, eosio::name{});
    }), "must block undelegation during active proxy vote lock");
    eosio::check(expect_throws([&]() {
        gov.requnstake(bob_acct, eosio::asset(100000000LL, SPX_SYMBOL));
    }), "must block requnstake during active proxy vote lock");

    // 4. Vote update idempotency: Alice votes NO (`60,000 SPX`), then switches to YES (`60,000 SPX`)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct);
    gov.castvote(alice_acct, 1ULL, static_cast<uint8_t>(vote_choice::NO));
    {
        proposals_table props(gov_acct, gov_acct.value);
        const auto& p1 = props.get(1ULL);
        eosio::check(p1.yes_weight_units == 800000000LL, "expected 80k YES");
        eosio::check(p1.no_weight_units == 600000000LL, "expected 60k NO");
    }
    gov.castvote(alice_acct, 1ULL, static_cast<uint8_t>(vote_choice::YES));
    {
        proposals_table props(gov_acct, gov_acct.value);
        const auto& p1 = props.get(1ULL);
        eosio::check(p1.yes_weight_units == 1400000000LL, "expected 140k YES after switch");
        eosio::check(p1.no_weight_units == 0LL, "expected 0 NO after switch");
    }

    // Anti-vote-hopping: Alice CANNOT unstake before `voting_ends_at`!
    eosio::check(expect_throws([&]() {
        gov.requnstake(alice_acct, eosio::asset(100000000LL, SPX_SYMBOL));
    }), "must block direct voter requnstake before voting_ends_at");

    // 5. Finalize Proposal #1 after 7-day window -> passes into `QUEUED_TIMELOCK` (`48h` delay)
    eosio::test_env::mock_now_sec() += 604801U;
    gov.finalizeprop(alice_acct, 1ULL);
    {
        proposals_table props(gov_acct, gov_acct.value);
        const auto& p1 = props.get(1ULL);
        eosio::check(
            p1.status == static_cast<uint8_t>(proposal_status::QUEUED_TIMELOCK),
            "Proposal #1 must enter QUEUED_TIMELOCK"
        );
    }

    // Execution before 48h timelock MUST fail
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    eosio::check(expect_throws([&]() {
        gov.markexecuted(admin_acct, 1ULL, make_tag_hash(0xE1U));
    }), "markexecuted before 48h timelock must throw");

    // Advance 48h -> `markexecuted` succeeds!
    eosio::test_env::mock_now_sec() += 172800U;
    gov.markexecuted(admin_acct, 1ULL, make_tag_hash(0xE1U));
    {
        proposals_table props(gov_acct, gov_acct.value);
        const auto& p1 = props.get(1ULL);
        eosio::check(
            p1.status == static_cast<uint8_t>(proposal_status::EXECUTED),
            "Proposal #1 must be EXECUTED"
        );
    }

    // 6. Constitutional proposal (`10%` quorum / `66.67%` pass): 60k YES vs 80k NO -> DEFEATED!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct);
    gov.propose(
        alice_acct,
        static_cast<uint8_t>(proposal_category::CONSTITUTIONAL),
        "Constitutional parameter update test",
        make_tag_hash(0xA3U),
        make_tag_hash(0xB3U),
        86400U
    );
    gov.castvote(alice_acct, 2ULL, static_cast<uint8_t>(vote_choice::YES)); // 60k YES
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(proxy_acct);
    gov.castvote(proxy_acct, 2ULL, static_cast<uint8_t>(vote_choice::NO));  // 80k NO

    eosio::test_env::mock_now_sec() += 86401U;
    gov.finalizeprop(proxy_acct, 2ULL);
    {
        proposals_table props(gov_acct, gov_acct.value);
        const auto& p2 = props.get(2ULL);
        eosio::check(
            p2.status == static_cast<uint8_t>(proposal_status::DEFEATED),
            "Proposal #2 must be DEFEATED"
        );
    }

    // 7. After vote locks expire, Alice requests unstake (`20,000 SPX`), waits `72h`, and claims cleanly
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct);
    eosio::test_env::clear_dispatched_actions();
    gov.requnstake(alice_acct, eosio::asset(200000000LL, SPX_SYMBOL));
    eosio::check(expect_throws([&]() {
        gov.claimunstake(alice_acct);
    }), "claimunstake before 72h cooldown must throw");

    eosio::test_env::mock_now_sec() += 259200U;
    gov.claimunstake(alice_acct);
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U, "claimunstake must dispatch transfer");
    const auto xfer = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[0].packed_args);
    eosio::check(xfer.to == alice_acct && xfer.quantity.amount == 200000000LL, "unstake payout mismatch");
}


void test_spadegov_r3_cons_05_06_07_08_hardening() {
    const eosio::name gov_acct   = "spade.gov2"_n;
    const eosio::name admin_acct = "eosio.prods"_n;
    const eosio::name token_acct = "eosio.token"_n;
    const eosio::name qrng_acct  = "qrandom.par2"_n;
    const eosio::name alice_acct = "alice1111111"_n;
    const eosio::name bob_acct   = "bob111111111"_n;
    const eosio::name charlie    = "charlie11111"_n;
    const eosio::name flash_acct = "flashwhale11"_n;
    const eosio::name proxy_acct = "govproxy2222"_n;
    const eosio::name gen1_acct  = "genbond11111"_n;
    const eosio::name gen2_acct  = "genbond22222"_n;

    spadegov_contract gov(gov_acct, token_acct);
    eosio::test_env::mock_now_sec() = 1950000000U;
    eosio::test_env::clear_auth();

    // Populate 2 live qrandom.para::generators rows directly in external view table:
    //   gen1 = 900,000.0000 SPX (active, non-quarantined)
    //   gen2 = 500,000.0000 SPX (quarantined -> MUST be excluded from live generator pool!)
    {
        spadegov::external::qrandom_generators_table view_gens(qrng_acct, qrng_acct.value);
        view_gens.emplace(qrng_acct, [&](auto& r) {
            r.owner            = gen1_acct;
            r.chip_id          = 1ULL;
            r.staked_spx_units = 9000000000LL; // 900,000.0000 SPX
            r.quarantined      = false;
        });
        view_gens.emplace(qrng_acct, [&](auto& r) {
            r.owner            = gen2_acct;
            r.chip_id          = 2ULL;
            r.staked_spx_units = 5000000000LL; // quarantined -> ignored
            r.quarantined      = true;
        });
    }

    eosio::test_env::set_auth(admin_acct);
    gov.init(admin_acct, token_acct, qrng_acct, make_tag_hash(0x52U));

    // Alice stakes 100,000.0000 SPX at t = 1950000000 (total pre-proposal eligible = 100k + 900k = 1,000,000.0000 SPX!)
    gov.on_spx_transfer(alice_acct, gov_acct, eosio::asset(1000000000LL, SPX_SYMBOL), "gov_stake");

    // [CONS-05] Alice proposes CONSTITUTIONAL proposal (10% quorum = 100,000 SPX):
    // Verify E_snap includes live on-chain non-quarantined gen1 (900k) -> 1,000,000.0000 SPX (even with generator_bond_pool_hint == 0!)
    eosio::test_env::set_auth(alice_acct);
    gov.propose(
        alice_acct,
        static_cast<uint8_t>(proposal_category::CONSTITUTIONAL),
        "R3 E_snap live generator bond + flash-stake test",
        make_tag_hash(0xC1U),
        make_tag_hash(0xD1U),
        86400U
    );
    {
        proposals_table props(gov_acct, gov_acct.value);
        eosio::check(
            props.get(1ULL).snapshot_eligible_units == 10000000000LL,
            "[CONS-05] E_snap must sum live non-quarantined generator bonds (100k + 900k = 1M SPX)"
        );
    }

    // Advance +10s AFTER proposal creation -> flash_acct deposits 500,000 SPX:
    //   (a) Direct castvote by flash_acct MUST revert (`last_staked_at > created_at`)!
    //   (b) Delegating flash_acct to proxy_acct MUST NOT grant proxy_acct post-proposal flash-stake weight!
    eosio::test_env::mock_now_sec() += 10U;
    gov.on_spx_transfer(flash_acct, gov_acct, eosio::asset(5000000000LL, SPX_SYMBOL), "gov_stake");

    eosio::test_env::set_auth(flash_acct);
    eosio::check(expect_throws([&]() {
        gov.castvote(flash_acct, 1ULL, static_cast<uint8_t>(vote_choice::YES));
    }), "[CONS-05] post-proposal flash-stake direct vote must revert");

    eosio::test_env::set_auth(proxy_acct);
    gov.regproxy(proxy_acct, true);
    eosio::test_env::set_auth(flash_acct);
    gov.setproxy(flash_acct, proxy_acct);
    eosio::test_env::set_auth(proxy_acct);
    eosio::check(expect_throws([&]() {
        gov.castvote(proxy_acct, 1ULL, static_cast<uint8_t>(vote_choice::YES));
    }), "[CONS-05] post-proposal flash-stake delegated proxy vote must also revert with 0 eligible weight");

    // Alice votes YES with 100,000 SPX (which was 10% of 1.0M E_snap, BUT live_total_eligible is now 1.5M SPX -> 10% quorum = 150k SPX!)
    // Verify finalizeprop uses max(snapshot_eligible_units, live_total_eligible_units) = 1.5M -> 100k < 150k -> DEFEATED!
    eosio::test_env::set_auth(alice_acct);
    gov.castvote(alice_acct, 1ULL, static_cast<uint8_t>(vote_choice::YES));
    eosio::test_env::mock_now_sec() += 86401U;
    gov.finalizeprop(alice_acct, 1ULL);
    {
        proposals_table props(gov_acct, gov_acct.value);
        eosio::check(
            props.get(1ULL).status == static_cast<uint8_t>(proposal_status::DEFEATED),
            "[CONS-05] finalizeprop must enforce max(E_snap, live_total_eligible)"
        );
    }

    // [CONS-06] Deactivated-proxy deposit/undelegate accounting symmetry:
    // Bob (50k) & Charlie (40k) delegate to proxy_acct (total = 590k with flash_acct's 500k).
    // Proxy deactivates -> Bob deposits +30k while proxy is inactive -> Bob undelegates ->
    // proxy's delegated_spx_units MUST still equal 540k (500k + 40k), NOT 510k!
    gov.on_spx_transfer(bob_acct, gov_acct, eosio::asset(500000000LL, SPX_SYMBOL), "gov_stake");
    gov.on_spx_transfer(charlie,  gov_acct, eosio::asset(400000000LL, SPX_SYMBOL), "gov_stake");
    eosio::test_env::set_auth(bob_acct);
    gov.setproxy(bob_acct, proxy_acct);
    eosio::test_env::set_auth(charlie);
    gov.setproxy(charlie, proxy_acct);

    eosio::test_env::set_auth(proxy_acct);
    gov.regproxy(proxy_acct, false); // deactivate proxy

    // Bob deposits +30,000 SPX while proxy is inactive
    gov.on_spx_transfer(bob_acct, gov_acct, eosio::asset(300000000LL, SPX_SYMBOL), "gov_stake");
    eosio::test_env::set_auth(bob_acct);
    gov.setproxy(bob_acct, eosio::name{}); // undelegate all 80k of Bob's stake
    {
        gov_proxies_table proxies(gov_acct, gov_acct.value);
        eosio::check(
            proxies.get(proxy_acct.value).delegated_spx_units == 5400000000LL,
            "[CONS-06] deactivated-proxy deposit + undelegate must preserve exact delegated_spx_units (540k SPX)"
        );
    }

    // [CONS-08] Non-custodial exit during emergency pause:
    // Admin pauses spadegov -> Bob CAN STILL call requnstake AND claimunstake after 72h!
    eosio::test_env::set_auth(admin_acct);
    gov.setpause(admin_acct, true);

    eosio::test_env::set_auth(bob_acct);
    eosio::test_env::clear_dispatched_actions();
    gov.requnstake(bob_acct, eosio::asset(800000000LL, SPX_SYMBOL));
    eosio::test_env::mock_now_sec() += DEFAULT_UNSTAKE_COOLDOWN_SEC;
    gov.claimunstake(bob_acct);
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U, "[CONS-08] claimunstake while paused must transfer SPX");
    {
        const auto xfer = eosio::unpack<unpacked_transfer>(eosio::test_env::dispatched_actions()[0].packed_args);
        eosio::check(xfer.to == bob_acct && xfer.quantity.amount == 800000000LL, "[CONS-08] paused claimunstake amount mismatch");
    }

    eosio::test_env::set_auth(admin_acct);
    gov.setpause(admin_acct, false);

    // [CONS-07] Multi-batch pruneprops for a terminal proposal with >= 65 ballots (e.g. 70 ballots):
    // Populate 70 synthetic ballots on DEFEATED Proposal #1, advance past 30d retention:
    //   Call #1 erases 64 ballots (`pruned == 0, ballots_erased == 64`) WITHOUT reverting!
    //   Call #2 erases remaining ballots + Proposal #1 (`pruned == 1`)!
    {
        ballots_table ballots(gov_acct, gov_acct.value);
        for (uint64_t i = 1ULL; i <= 70ULL; ++i) {
            ballots.emplace(gov_acct, [&](auto& row) {
                row.ballot_id    = 1000ULL + i;
                row.proposal_id  = 1ULL;
                row.voter        = eosio::name(100000ULL + i);
                row.choice       = static_cast<uint8_t>(vote_choice::YES);
                row.weight_units = 10000LL;
                row.cast_at      = eosio::time_point_sec(1950000000U);
            });
        }
    }
    eosio::test_env::mock_now_sec() += PROPOSAL_RETENTION_SEC + 10U;
    eosio::test_env::set_auth(alice_acct);
    gov.pruneprops(alice_acct, 1U); // Erases 64 of 71 total ballots (Alice's + 63 synthetic) without reverting!
    {
        proposals_table props(gov_acct, gov_acct.value);
        eosio::check(props.find(1ULL) != props.end(), "[CONS-07] proposal 1 still present after partial ballot batch 1");
    }
    gov.pruneprops(alice_acct, 1U); // Erases remaining 7 ballots + Proposal #1!
    {
        proposals_table props(gov_acct, gov_acct.value);
        eosio::check(props.find(1ULL) == props.end(), "[CONS-07] proposal 1 must be erased on second pruneprops call");
    }
}

void test_m1_spax_and_two_house_governance() {
    const eosio::name gov_acct   = "spade.govm1"_n;
    const eosio::name admin_acct = "spade.admin"_n;
    const eosio::name tok_acct   = "eosio.token"_n;
    const eosio::name qrand_acct = "qrandom.m1g"_n;
    const eosio::name alice_acct = "alice.m1gov"_n;
    const eosio::name op1_acct   = "opgen1111111"_n;
    const eosio::name op2_acct   = "opgen2222222"_n;
    const eosio::checksum256 cid = eosio::sha256("sp8de-gov-m1", 12U);

    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1960000000U;

    spadegov_contract gov(gov_acct, gov_acct);
    spadegov_contract notify_tok(gov_acct, tok_acct);

    // Seed 2 distinct operator groups in qrandom
    {
        spadegov::external::qrandom_generators_table gens(qrand_acct, qrand_acct.value);
        spadegov::external::qrandom_genmeta_table gmeta(qrand_acct, qrand_acct.value);
        gens.emplace(qrand_acct, [&](auto& r) { r.owner = op1_acct; r.staked_spx_units = 1000000000LL; });
        gens.emplace(qrand_acct, [&](auto& r) { r.owner = op2_acct; r.staked_spx_units = 1000000000LL; });
        gmeta.emplace(qrand_acct, [&](auto& r) { r.owner = op1_acct; r.operator_group_id = "grp.one11111"_n; });
        gmeta.emplace(qrand_acct, [&](auto& r) { r.owner = op2_acct; r.operator_group_id = "grp.two11111"_n; });
    }

    eosio::test_env::set_auth(admin_acct, true);
    gov.init(admin_acct, tok_acct, qrand_acct, cid);
    gov.migratesym(admin_acct);

    eosio::check(expect_throws([&]() {
        notify_tok.on_spx_transfer(alice_acct, gov_acct, eosio::asset(1000000000LL, SPX_SYMBOL), "gov_stake");
    }), "[SC-MED-05] post-migration spadegov must reject legacy 4,SPX governance stake");
    notify_tok.on_spx_transfer(alice_acct, gov_acct, eosio::asset(1000000000LL, SPAX_SYMBOL), "gov_stake");
    eosio::test_env::mock_now_sec() += 10U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct, true);
    gov.propose(alice_acct, 0U, "Two-House Proposal", eosio::sha256("c", 1U), eosio::sha256("t", 1U), 86400U);
    gov.castvote(alice_acct, 1ULL, 1U); // House 1 YES!

    // Without House 2 operator votes, Two-House Governance must mark proposal DEFEATED!
    // Wait: test with a proposal first where House 2 votes NO -> DEFEATED, then prop #2 where both pass!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(op1_acct, true);
    gov.castopvote(op1_acct, 1ULL, 2U); // House 2 NO!
    eosio::test_env::mock_now_sec() += 86405U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct, true);
    gov.finalizeprop(alice_acct, 1ULL);
    {
        proposals_table props(gov_acct, gov_acct.value);
        eosio::check(props.get(1ULL).status == static_cast<uint8_t>(proposal_status::DEFEATED),
                     "[M1] House 2 operator NO must defeat proposal even when House 1 passes");
    }

    // Proposal #2: Both House 1 & House 2 pass!
    gov.propose(alice_acct, 0U, "Two-House Pass", eosio::sha256("c2", 2U), eosio::sha256("t2", 2U), 86400U);
    gov.castvote(alice_acct, 2ULL, 1U);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(op1_acct, true);
    gov.castopvote(op1_acct, 2ULL, 1U);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(op2_acct, true);
    gov.castopvote(op2_acct, 2ULL, 1U);
    eosio::test_env::mock_now_sec() += 86405U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct, true);
    gov.finalizeprop(alice_acct, 2ULL);
    {
        proposals_table props(gov_acct, gov_acct.value);
        eosio::check(props.get(2ULL).status == static_cast<uint8_t>(proposal_status::QUEUED_TIMELOCK),
                     "[M1] Dual-house YES must advance proposal to QUEUED_TIMELOCK");
    }

    // MED-02:
    //   1. Probation generators (`tier != 0`) MUST be excluded from House-2 `active_groups` denominator in `finalizeprop`!
    //   2. `cancelprop` MUST revert if House-2 operator votes (`oht.find(proposal_id) != oht.end()`) were cast even with 0 House-1 ballots!
    //   3. `pruneprops` MUST clean up `op_house_votes_table` (`ophousevotes`) and `op_house_tally_table` (`ophousetally`)!
    {
        const eosio::name prob_op1 = "probop111111"_n;
        const eosio::name prob_op2 = "probop222222"_n;
        const eosio::name prob_op3 = "probop333333"_n;
        spadegov::external::qrandom_generators_table gens(qrand_acct, qrand_acct.value);
        spadegov::external::qrandom_genmeta_table gmeta(qrand_acct, qrand_acct.value);
        gens.emplace(qrand_acct, [&](auto& r) { r.owner = prob_op1; r.staked_spx_units = 1000000000LL; });
        gens.emplace(qrand_acct, [&](auto& r) { r.owner = prob_op2; r.staked_spx_units = 1000000000LL; });
        gens.emplace(qrand_acct, [&](auto& r) { r.owner = prob_op3; r.staked_spx_units = 1000000000LL; });
        gmeta.emplace(qrand_acct, [&](auto& r) { r.owner = prob_op1; r.operator_group_id = "grp.prob1111"_n; r.tier = 1U; });
        gmeta.emplace(qrand_acct, [&](auto& r) { r.owner = prob_op2; r.operator_group_id = "grp.prob2222"_n; r.tier = 1U; });
        gmeta.emplace(qrand_acct, [&](auto& r) { r.owner = prob_op3; r.operator_group_id = "grp.prob3333"_n; r.tier = 1U; });

        // Proposal #3: Cast ONLY a House-2 operator vote (0 House-1 ballots) -> `cancelprop` MUST revert!
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(alice_acct, true);
        gov.propose(alice_acct, 0U, "MED-02 House-2 Check", eosio::sha256("c3", 2U), eosio::sha256("t3", 2U), 86400U);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(op1_acct, true);
        gov.castopvote(op1_acct, 3ULL, 1U); // 1 of 2 Tier-A active groups (50% quorum!) — would fail if 3 probation groups inflated denominator to 5!

        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(alice_acct, true);
        eosio::check(expect_throws([&]() {
            gov.cancelprop(alice_acct, 3ULL);
        }), "[MED-02] cancelprop must revert after House-2 operator vote has been cast");

        gov.castvote(alice_acct, 3ULL, 1U);
        eosio::test_env::mock_now_sec() += 86405U;
        gov.finalizeprop(alice_acct, 3ULL);
        proposals_table props(gov_acct, gov_acct.value);
        eosio::check(props.get(3ULL).status == static_cast<uint8_t>(proposal_status::QUEUED_TIMELOCK),
                     "[MED-02] probation generators (tier != 0) must not inflate House-2 quorum denominator");

        // Advance past PROPOSAL_RETENTION_SEC and prune defeated Proposal #1 -> verify House-2 vote & tally rows are erased!
        eosio::test_env::mock_now_sec() += PROPOSAL_RETENTION_SEC + 10U;
        gov.pruneprops(alice_acct, 10U);
        op_house_votes_table ohv1(gov_acct, 1ULL);
        op_house_tally_table oht(gov_acct, gov_acct.value);
        eosio::check(props.find(1ULL) == props.end() && ohv1.begin() == ohv1.end() && oht.find(1ULL) == oht.end(),
                     "[MED-02] pruneprops must erase House-2 ophousevotes and ophousetally rows");
    }
}

} // namespace

int main() {
    test_spadegov_end_to_end();
    test_spadegov_r3_cons_05_06_07_08_hardening();
    test_m1_spax_and_two_house_governance();
    std::cout << "[PASS] spadegov_host_tests: stake locks, generator bonds, proxies, quorum & 48h timelock verified\n";
    return 0;
}
