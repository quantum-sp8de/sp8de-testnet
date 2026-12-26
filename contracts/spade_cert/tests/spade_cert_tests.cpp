// SPDX-License-Identifier: Apache-2.0
// Native C++17 Host Unit, Cross-Verification & Red-Team Regression Suite for `spade.cert` (`PQC-01..09`).

#include <spade_cert/spade_cert.hpp>
#include <sp8de_pqc.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

namespace {

using namespace spade_cert;

uint32_t g_checks = 0U;

void require_true(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "SPADE_CERT_TEST_FAIL: " << msg << "\n";
        std::exit(1);
    }
    ++g_checks;
}

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

eosio::checksum256 make_hash(uint8_t fill) {
    std::array<uint8_t, 32> b{};
    for (size_t i = 0U; i < 32U; ++i) b[i] = static_cast<uint8_t>(fill ^ static_cast<uint8_t>(i * 17U + 3U));
    return eosio::checksum256(b);
}

std::string to_hex32(const pqc::bytes32& b) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string s;
    s.reserve(64U);
    for (uint8_t v : b) {
        s.push_back(HEX[(v >> 4U) & 0x0FU]);
        s.push_back(HEX[v & 0x0FU]);
    }
    return s;
}

std::string to_hex32(const eosio::checksum256& c) { return to_hex32(pqc::to_bytes32(c)); }

std::pair<eosio::checksum256, std::vector<eosio::checksum256>>
build_merkle_tree_and_proof(const std::vector<pqc::bytes32>& leaves, size_t target_idx) {
    require_true(leaves.size() >= 2U && target_idx < leaves.size(), "valid leaf count & target");
    std::vector<pqc::bytes32> level = leaves;
    std::vector<eosio::checksum256> proof;
    size_t idx = target_idx;
    while (level.size() > 1U) {
        size_t sib_idx = (idx % 2U == 0U) ? (idx + 1U < level.size() ? idx + 1U : idx) : (idx - 1U);
        proof.push_back(pqc::from_bytes32(level[sib_idx]));
        std::vector<pqc::bytes32> next_level;
        for (size_t i = 0U; i < level.size(); i += 2U) {
            const auto& left  = level[i];
            const auto& right = (i + 1U < level.size()) ? level[i + 1U] : level[i];
            next_level.push_back(pqc::hash_qring_merkle_pair(left, right));
        }
        level = std::move(next_level);
        idx /= 2U;
    }
    return {pqc::from_bytes32(level[0]), proof};
}

struct wots_subtree_fixture {
    pqc::bytes32                                  subtree_root{};
    std::vector<std::vector<uint8_t>>             leaf_pks;
    std::vector<std::vector<eosio::checksum256>>  leaf_proofs;
    uint32_t                                      base_leaf_index = 0U;
};

wots_subtree_fixture build_wots_epoch_subtree(
    const uint8_t*      wots_sk_seed,
    const pqc::bytes32& wots_pub_seed,
    uint8_t             slot_index,
    uint32_t            base_leaf_index,
    uint32_t            max_epoch_uses
) {
    wots_subtree_fixture out{};
    out.base_leaf_index = base_leaf_index;
    const uint32_t total = max_epoch_uses + 1U;
    std::vector<pqc::bytes32> sub_leaves(total);
    out.leaf_pks.resize(total);
    out.leaf_proofs.resize(total);
    for (uint32_t pos = 0U; pos < total; ++pos) {
        out.leaf_pks[pos].resize(32U);
        require_true(
            sp8de_wots_pk_from_seed(wots_sk_seed, wots_pub_seed.data(), base_leaf_index + pos, out.leaf_pks[pos].data()) == 1,
            "sp8de_wots_pk_from_seed subtree leaf"
        );
        pqc::bytes32 pk_b{};
        std::memcpy(pk_b.data(), out.leaf_pks[pos].data(), 32U);
        sub_leaves[pos] = pqc::compute_wots_subtree_leaf(slot_index, pos, base_leaf_index + pos, pk_b);
    }
    for (uint32_t pos = 0U; pos < total; ++pos) {
        auto [r, prf] = build_merkle_tree_and_proof(sub_leaves, pos);
        out.subtree_root = pqc::to_bytes32(r);
        out.leaf_proofs[pos] = std::move(prf);
    }
    return out;
}

eosio::checksum256 compute_rotation_digest_test(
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
    for (size_t i = 0U; i < 8U; ++i) {
        buf[53U + i] = static_cast<uint8_t>((contract_self.value >> (8U * i)) & 0xFFULL);
        buf[61U + i] = static_cast<uint8_t>((account.value >> (8U * i)) & 0xFFULL);
        buf[69U + i] = static_cast<uint8_t>((epoch >> (8U * i)) & 0xFFULL);
    }
    std::memcpy(buf + 77U, nr.data(), 32U);
    std::memcpy(buf + 109U, qc.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), static_cast<uint32_t>(sizeof(buf)));
}

eosio::checksum256 compute_verifyring_digest_test(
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
    for (size_t i = 0U; i < 8U; ++i) {
        buf[53U + i] = static_cast<uint8_t>((contract_self.value >> (8U * i)) & 0xFFULL);
        buf[61U + i] = static_cast<uint8_t>((account.value >> (8U * i)) & 0xFFULL);
        buf[69U + i] = static_cast<uint8_t>((epoch >> (8U * i)) & 0xFFULL);
    }
    for (size_t i = 0U; i < 4U; ++i) {
        buf[77U + i] = static_cast<uint8_t>((epoch_uses >> (8U * i)) & 0xFFU);
    }
    std::memcpy(buf + 81U, act.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), static_cast<uint32_t>(sizeof(buf)));
}

void seed_qrandom_beacon(
    eosio::name               qrandom_acct,
    uint64_t                  beacon_id,
    const eosio::checksum256& digest,
    uint32_t                  drawn_sec
) {
    qrandom_beacons_view_table beacons(qrandom_acct, qrandom_acct.value);
    auto it = beacons.find(beacon_id);
    if (it == beacons.end()) {
        beacons.emplace(qrandom_acct, [&](qrandom_beacon_view& b) {
            b.beacon_id          = beacon_id;
            b.context_id         = beacon_id;
            b.caller             = "spade.cert"_n;
            b.ticket_ids         = {1ULL, 2ULL, 3ULL};
            b.generator_accounts = {"gen111111111"_n, "gen222222222"_n, "gen333333333"_n};
            b.context_32b        = make_hash(0x31U);
            b.beacon_digest      = digest;
            b.drawn_at           = eosio::time_point_sec(drawn_sec);
        });
    }
}

// C++ <-> Python bit-exact parity vectors. The SAME hex constants are asserted by
// `infra/cyber_sdk/tests/test_cyber_sdk_security.py::test_cpp_python_parity_vectors`.
void test_cpp_python_parity_vectors() {
    const eosio::checksum256 cid = make_hash(0xA5U);
    const eosio::checksum256 act = make_hash(0x5AU);
    const eosio::checksum256 nr  = make_hash(0xE2U);
    const eosio::checksum256 qc  = make_hash(0x22U);
    const eosio::name self_acct  = "spade.cert"_n;
    const eosio::name alice_acct = "alice1111111"_n;

    require_true(self_acct.value == 0xc54c95010abe4000ULL, "parity: spade.cert name encoding");
    require_true(
        to_hex32(cid) == "a6b18093e2fdccdf2e39081b6a4554a7b68190e3f2cddc2f3e09186b7a55a4b7",
        "parity: chain_id fixture"
    );
    require_true(
        to_hex32(pqc::derive_wots_pub_seed(pqc::to_bytes32(cid), alice_acct.value)) ==
            "181ebad3c2636cf7a859dd68f8d4d4907b7ee2eb49fa9442606c93d63b789519",
        "parity: SP8DE_WOTS_SEED_V1 pub_seed"
    );
    require_true(
        to_hex32(compute_verifyring_digest_test(cid, self_acct, alice_acct, 7ULL, 3U, act)) ==
            "91c17d1c7156ee62c0633985cb3e3e28ab83751ebc99de375a908cd72a372e3e",
        "parity: SP8DE_QRING_VERIFY_V1 digest"
    );
    require_true(
        to_hex32(compute_rotation_digest_test(cid, self_acct, alice_acct, 7ULL, nr, qc)) ==
            "091e5ff85bcd131f3b9b77b1c52cd7c9a278643aaa021899315a4ea7c326f44b",
        "parity: SP8DE_QRING_ROTATE_V1 digest"
    );
    require_true(
        to_hex32(pqc::compute_wots_subtree_leaf(1U, 2U, 0x01020304U, pqc::to_bytes32(act))) ==
            "aaab81a61114b0df95f8a71920f3560b55462a031724ab33b1746c97985682d5",
        "parity: SP8DE_WOTS_SUBLEAF_V1 leaf"
    );
    const auto nr_arr = nr.extract_as_byte_array();
    require_true(
        to_hex32(pqc::compute_qring_slot_leaf(2U, pqc::FAMILY_WOTS_HASH, 0U, 7ULL, std::vector<uint8_t>(nr_arr.begin(), nr_arr.end()))) ==
            "1c2f5df2fbd5d828232f5ffe70b8e88847441cad0409c9cadbc4996eec6d4c7a",
        "parity: SP8DE_QRING_SLOT_V1 leaf"
    );
    require_true(
        to_hex32(pqc::hash_qring_merkle_pair(pqc::to_bytes32(nr), pqc::to_bytes32(qc))) ==
            "82b82c8c6719b8e64da166f787d62147f4cf55d157987370e49a1e7ced11ac91",
        "parity: SP8DE_QRING_NODE_V1 pair"
    );
}

void test_quantum_ratchet_ring_wots_subtrees_domain_separation_and_p256() {
    const eosio::name self_acct     = "spade.cert"_n;
    const eosio::name admin_acct    = "eosio.prods"_n;
    const eosio::name alice_acct    = "alice1111111"_n;
    const eosio::name bob_acct      = "bob111111111"_n;
    const eosio::name p256_acct     = "p256ring1111"_n;
    const eosio::name qrandom_acct  = "qrandom.para"_n;
    const eosio::name treasury_acct = "spade.treas"_n;
    const eosio::name token_acct    = "eosio.token"_n;
    const eosio::checksum256 cid    = make_hash(0xA5U);
    const pqc::bytes32 cid_b        = pqc::to_bytes32(cid);

    spade_cert_contract contract(self_acct, self_acct);
    eosio::test_env::mock_now_sec() = 1800001000U;
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();

    eosio::test_env::set_auth(self_acct);
    contract.init(admin_acct, cid, qrandom_acct, token_acct, treasury_acct, DEFAULT_MIN_CA_BOND_UNITS);

    // PQC-08: Re-initializing `spade.cert` MUST be rejected!
    require_true(expect_throws([&]() {
        contract.init(admin_acct, make_hash(0x99U), qrandom_acct, token_acct, treasury_acct, 1LL);
    }), "re-init overwrite must be rejected");

    uint8_t mldsa65_seed[32], mldsa87_seed[32], wots_sk_seed[32], mldsa_rnd[32];
    for (size_t i = 0U; i < 32U; ++i) {
        mldsa65_seed[i] = static_cast<uint8_t>(0x10U + i);
        mldsa87_seed[i] = static_cast<uint8_t>(0x40U + i);
        wots_sk_seed[i] = static_cast<uint8_t>(0x70U + i);
        mldsa_rnd[i]    = static_cast<uint8_t>(0x90U + i);
    }

    std::vector<uint8_t> pk65(SP8DE_MLDSA65_PK_BYTES), sk65(SP8DE_MLDSA65_SK_BYTES);
    require_true(sp8de_mldsa65_keygen(mldsa65_seed, pk65.data(), sk65.data()) == 1, "mldsa65 keygen");

    std::vector<uint8_t> pk87(SP8DE_MLDSA87_PK_BYTES), sk87(SP8DE_MLDSA87_SK_BYTES);
    require_true(sp8de_mldsa87_keygen(mldsa87_seed, pk87.data(), sk87.data()) == 1, "mldsa87 keygen");

    // PQC-02 + PQC-09: Build epoch-scoped WOTS+ subtree for Alice (`max_epoch_uses = 3` -> 4 leaves: 0,1,2 action + 3 rotation)
    const pqc::bytes32 alice_wots_pub_seed = pqc::derive_wots_pub_seed(cid_b, alice_acct.value);
    const auto alice_wots = build_wots_epoch_subtree(wots_sk_seed, alice_wots_pub_seed, 1U, 0U, 3U);
    const std::vector<uint8_t> alice_sub_root_vec(alice_wots.subtree_root.begin(), alice_wots.subtree_root.end());

    std::vector<pqc::bytes32> leaves(3U);
    leaves[0] = pqc::compute_qring_slot_leaf(0U, pqc::FAMILY_MLDSA, 0U, 1ULL, pk65);
    leaves[1] = pqc::compute_qring_slot_leaf(1U, pqc::FAMILY_WOTS_HASH, 0U, 1ULL, alice_sub_root_vec);
    leaves[2] = pqc::compute_qring_slot_leaf(2U, pqc::FAMILY_MLDSA, 1U, 1ULL, pk87);

    auto [root_e1, proof_slot0] = build_merkle_tree_and_proof(leaves, 0U);
    auto [root_e1_b, proof_slot1] = build_merkle_tree_and_proof(leaves, 1U);
    auto [root_e1_c, proof_slot2] = build_merkle_tree_and_proof(leaves, 2U);
    require_true(root_e1 == root_e1_b && root_e1 == root_e1_c, "all slot roots match");

    const eosio::checksum256 qrng_e1 = make_hash(0x11U);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice_acct);

    contract.initring(
        alice_acct,
        3U,
        2U,
        static_cast<uint8_t>(pqc::FAMILY_MLDSA | pqc::FAMILY_WOTS_HASH),
        0U,
        300U,
        3U,
        root_e1,
        qrng_e1
    );

    static constexpr uint8_t CTX[13] = {'s','p','a','d','e','.','c','e','r','t',':','v','1'};

    // Helper: sign a 32B digest with ML-DSA-65 slot 0 + WOTS+ slot 1 at subtree position `pos`.
    auto make_alice_proofs = [&](const eosio::checksum256& dig, uint32_t pos) {
        const auto arr = dig.extract_as_byte_array();
        std::vector<uint8_t> s65(SP8DE_MLDSA65_SIG_BYTES), ws(SP8DE_WOTS_SIG_BYTES);
        require_true(sp8de_mldsa65_sign(sk65.data(), arr.data(), 32U, CTX, sizeof(CTX), mldsa_rnd, s65.data()) == 1, "alice mldsa65 sign");
        require_true(sp8de_wots_sign(wots_sk_seed, alice_wots_pub_seed.data(), pos, arr.data(), ws.data()) == 1, "alice wots sign");
        slot_proof_item p0{0U, pqc::FAMILY_MLDSA, 0U, 0U, 0U, pk65, s65, {}, {}, proof_slot0};
        slot_proof_item p1{1U, pqc::FAMILY_WOTS_HASH, 0U, pos, pos, alice_wots.leaf_pks[pos], ws, {}, alice_wots.leaf_proofs[pos], proof_slot1};
        return std::vector<slot_proof_item>{p0, p1};
    };

    const eosio::checksum256 act1 = make_hash(0x5AU);

    // PQC-03: Signing raw `act1` instead of `SP8DE_QRING_VERIFY_V1` domain-separated digest MUST fail!
    require_true(expect_throws([&]() {
        contract.verifyring(alice_acct, act1, make_alice_proofs(act1, 0U));
    }), "raw un-prefixed verifyring digest must be rejected");

    const eosio::checksum256 vdig0 = compute_verifyring_digest_test(cid, self_acct, alice_acct, 1ULL, 0U, act1);

    // PQC-02: Trying to burn reserved rotation leaf (`wots_subtree_pos == 3 == max_epoch_uses`) in `verifyring` MUST fail!
    require_true(expect_throws([&]() {
        contract.verifyring(alice_acct, act1, make_alice_proofs(vdig0, 3U));
    }), "verifyring must reject reserved rotation WOTS+ leaf max_epoch_uses");

    // PQC-02: Subtree path whose length does not match `max_epoch_uses + 1` leaves MUST fail!
    {
        auto bad = make_alice_proofs(vdig0, 0U);
        bad[1].wots_subtree_siblings.pop_back();
        require_true(expect_throws([&]() {
            contract.verifyring(alice_acct, act1, bad);
        }), "truncated WOTS+ subtree path must be rejected");
    }

    // Verifyring #1 (epoch_uses = 0, WOTS+ subtree pos = 0) succeeds!
    const auto proofs_u0 = make_alice_proofs(vdig0, 0U);
    contract.verifyring(alice_acct, act1, proofs_u0);

    // Replaying verifyring #1 bundle MUST fail (digest is bound to epoch_uses and leaf 0 is burned)
    require_true(expect_throws([&]() {
        contract.verifyring(alice_acct, act1, proofs_u0);
    }), "verifyring replay must be rejected");

    // Verifyring #2 and #3 in the SAME EPOCH succeed without deadlock (`PQC-02`)!
    const eosio::checksum256 act2 = make_hash(0x6BU);
    const eosio::checksum256 vdig1 = compute_verifyring_digest_test(cid, self_acct, alice_acct, 1ULL, 1U, act2);
    contract.verifyring(alice_acct, act2, make_alice_proofs(vdig1, 1U));

    const eosio::checksum256 act3 = make_hash(0x7CU);
    const eosio::checksum256 vdig2 = compute_verifyring_digest_test(cid, self_acct, alice_acct, 1ULL, 2U, act3);
    contract.verifyring(alice_acct, act3, make_alice_proofs(vdig2, 2U));

    // A 4th verifyring in the epoch MUST fail (epoch action cap), even with the reserved leaf.
    {
        const eosio::checksum256 act4 = make_hash(0x8DU);
        const eosio::checksum256 vdig3 = compute_verifyring_digest_test(cid, self_acct, alice_acct, 1ULL, 3U, act4);
        require_true(expect_throws([&]() {
            contract.verifyring(alice_acct, act4, make_alice_proofs(vdig3, 3U));
        }), "4th verifyring beyond max_epoch_uses must be rejected");
    }

    // After all `max_epoch_uses = 3` verifyring actions are consumed, `rotatering` STILL succeeds using reserved leaf pos=3 (`PQC-02` + `PQC-05`)!
    const eosio::checksum256 alice_root_e2 = make_hash(0xE2U);
    const eosio::checksum256 qrng_e2       = make_hash(0x22U);
    seed_qrandom_beacon(qrandom_acct, 77ULL, qrng_e2, eosio::test_env::mock_now_sec());
    const eosio::checksum256 rot_dig = compute_rotation_digest_test(cid, self_acct, alice_acct, 1ULL, alice_root_e2, qrng_e2);

    // Verify <-> rotate collision (`PQC-02`/`PQC-03`): a non-reserved (already burned) action leaf MUST NOT rotate.
    require_true(expect_throws([&]() {
        contract.rotatering(alice_acct, alice_root_e2, qrng_e2, make_alice_proofs(rot_dig, 2U), 77ULL);
    }), "rotatering must reject non-reserved WOTS+ action leaf");

    // Verify <-> rotate collision: proofs signed over a VERIFY-domain digest with the reserved leaf MUST NOT rotate.
    {
        const eosio::checksum256 vdig_as_rot = compute_verifyring_digest_test(cid, self_acct, alice_acct, 1ULL, 3U, act1);
        require_true(expect_throws([&]() {
            contract.rotatering(alice_acct, alice_root_e2, qrng_e2, make_alice_proofs(vdig_as_rot, 3U), 77ULL);
        }), "verify-domain signature must not be accepted by rotatering");
    }

    const auto rot_proofs = make_alice_proofs(rot_dig, 3U);

    // PQC-05: Unregistered or mismatched qrandom beacon_id MUST be rejected!
    require_true(expect_throws([&]() {
        contract.rotatering(alice_acct, alice_root_e2, qrng_e2, rot_proofs, 999ULL);
    }), "rotatering must reject unknown qrandom beacon_id");

    // PQC-05: Stale (> 24h) and future-dated beacons MUST be rejected!
    seed_qrandom_beacon(qrandom_acct, 78ULL, qrng_e2, eosio::test_env::mock_now_sec() - 90000U);
    require_true(expect_throws([&]() {
        contract.rotatering(alice_acct, alice_root_e2, qrng_e2, rot_proofs, 78ULL);
    }), "rotatering must reject stale qrandom beacon");
    seed_qrandom_beacon(qrandom_acct, 79ULL, qrng_e2, eosio::test_env::mock_now_sec() + 600U);
    require_true(expect_throws([&]() {
        contract.rotatering(alice_acct, alice_root_e2, qrng_e2, rot_proofs, 79ULL);
    }), "rotatering must reject future-dated qrandom beacon");
    seed_qrandom_beacon(qrandom_acct, 80ULL, qrng_e2, 0U);
    require_true(expect_throws([&]() {
        contract.rotatering(alice_acct, alice_root_e2, qrng_e2, rot_proofs, 80ULL);
    }), "rotatering must reject beacon without drawn_at");

    contract.rotatering(alice_acct, alice_root_e2, qrng_e2, rot_proofs, 77ULL);

    keyrings_table rings(self_acct, self_acct.value);
    auto r_itr = rings.find(alice_acct.value);
    require_true(
        r_itr != rings.end() && r_itr->epoch == 2ULL && r_itr->epoch_uses == 0U && r_itr->wots_next_index == 4U && r_itr->epoch_wots_min_index == 4U,
        "3x verifyring + rotatering in one epoch advanced Alice to epoch 2 cleanly"
    );
    require_true(r_itr->epoch_used_wots_leaves.empty(), "burned-leaf list reset on rotation");

    // Epoch-1 leaves (index < epoch_wots_min_index) MUST be rejected in epoch 2 even if re-rooted.
    require_true(expect_throws([&]() {
        const eosio::checksum256 vd = compute_verifyring_digest_test(cid, self_acct, alice_acct, 2ULL, 0U, act1);
        contract.verifyring(alice_acct, act1, make_alice_proofs(vd, 0U));
    }), "prior-epoch WOTS+ leaf must be rejected after rotation");

    // PQC-03: Duplicate wots_leaf_index across 2 WOTS+ slots in one call MUST be rejected!
    {
        const pqc::bytes32 bob_pub_seed = pqc::derive_wots_pub_seed(cid_b, bob_acct.value);
        const auto w_slot1 = build_wots_epoch_subtree(wots_sk_seed, bob_pub_seed, 1U, 0U, 2U);
        const auto w_slot2 = build_wots_epoch_subtree(wots_sk_seed, bob_pub_seed, 2U, 0U, 2U); // maliciously reuses leaf_idx 0!
        std::vector<pqc::bytes32> b_leaves(3U);
        b_leaves[0] = pqc::compute_qring_slot_leaf(0U, pqc::FAMILY_MLDSA, 0U, 1ULL, pk65);
        b_leaves[1] = pqc::compute_qring_slot_leaf(1U, pqc::FAMILY_WOTS_HASH, 0U, 1ULL, std::vector<uint8_t>(w_slot1.subtree_root.begin(), w_slot1.subtree_root.end()));
        b_leaves[2] = pqc::compute_qring_slot_leaf(2U, pqc::FAMILY_WOTS_HASH, 0U, 1ULL, std::vector<uint8_t>(w_slot2.subtree_root.begin(), w_slot2.subtree_root.end()));
        auto [b_root, bp0] = build_merkle_tree_and_proof(b_leaves, 0U);
        auto [_, bp1]      = build_merkle_tree_and_proof(b_leaves, 1U);
        auto [__, bp2]     = build_merkle_tree_and_proof(b_leaves, 2U);

        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(bob_acct);
        contract.initring(bob_acct, 3U, 3U, static_cast<uint8_t>(pqc::FAMILY_MLDSA | pqc::FAMILY_WOTS_HASH), 0U, 300U, 2U, b_root, qrng_e1);

        const eosio::checksum256 b_vdig = compute_verifyring_digest_test(cid, self_acct, bob_acct, 1ULL, 0U, act1);
        const auto bv_arr = b_vdig.extract_as_byte_array();
        std::vector<uint8_t> b_sig65(SP8DE_MLDSA65_SIG_BYTES), b_wsig(SP8DE_WOTS_SIG_BYTES);
        sp8de_mldsa65_sign(sk65.data(), bv_arr.data(), 32U, CTX, sizeof(CTX), mldsa_rnd, b_sig65.data());
        sp8de_wots_sign(wots_sk_seed, bob_pub_seed.data(), 0U, bv_arr.data(), b_wsig.data());

        slot_proof_item sp0{0U, pqc::FAMILY_MLDSA, 0U, 0U, 0U, pk65, b_sig65, {}, {}, bp0};
        slot_proof_item sp1{1U, pqc::FAMILY_WOTS_HASH, 0U, 0U, 0U, w_slot1.leaf_pks[0], b_wsig, {}, w_slot1.leaf_proofs[0], bp1};
        slot_proof_item sp2{2U, pqc::FAMILY_WOTS_HASH, 0U, 0U, 0U, w_slot2.leaf_pks[0], b_wsig, {}, w_slot2.leaf_proofs[0], bp2};
        require_true(expect_throws([&]() {
            contract.verifyring(bob_acct, act1, {sp0, sp1, sp2});
        }), "duplicate wots_leaf_index within proofs must be rejected");
    }

    // PQC-07: Real NIST P-256 + ML-DSA-65 ring verifies on-curve key & rejects off-curve P-256 pubkeys!
    {
        std::array<uint8_t, 64> raw_xy{};
        const eosio::public_key r1_pk = eosio::test_crypto::derive_pubkey_from_label(1U, "p256-slot0", 10U, &raw_xy);
        std::vector<uint8_t> raw64_vec(raw_xy.begin(), raw_xy.end());
        std::vector<pqc::bytes32> p_leaves(2U);
        p_leaves[0] = pqc::compute_qring_slot_leaf(0U, pqc::FAMILY_P256, 0U, 1ULL, raw64_vec);
        p_leaves[1] = pqc::compute_qring_slot_leaf(1U, pqc::FAMILY_MLDSA, 0U, 1ULL, pk65);
        auto [p_root, pp0] = build_merkle_tree_and_proof(p_leaves, 0U);
        auto [_, pp1]      = build_merkle_tree_and_proof(p_leaves, 1U);

        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(p256_acct);
        contract.initring(p256_acct, 2U, 2U, static_cast<uint8_t>(pqc::FAMILY_P256 | pqc::FAMILY_MLDSA), 0U, 300U, 3U, p_root, qrng_e1);

        const eosio::checksum256 pv_dig = compute_verifyring_digest_test(cid, self_acct, p256_acct, 1ULL, 0U, act1);
        const auto pv_arr = pv_dig.extract_as_byte_array();
        const eosio::signature r1_sig = eosio::test_crypto::sign_digest_from_label(1U, "p256-slot0", 10U, pv_dig, true);
        std::vector<uint8_t> psig65(SP8DE_MLDSA65_SIG_BYTES);
        sp8de_mldsa65_sign(sk65.data(), pv_arr.data(), 32U, CTX, sizeof(CTX), mldsa_rnd, psig65.data());
        (void)r1_pk;

        slot_proof_item s0_ok{0U, pqc::FAMILY_P256, 0U, 0U, 0U, raw64_vec, {}, r1_sig, {}, pp0};
        slot_proof_item s1_ok{1U, pqc::FAMILY_MLDSA, 0U, 0U, 0U, pk65, psig65, {}, {}, pp1};
        contract.verifyring(p256_acct, act1, {s0_ok, s1_ok});

        // Off-curve 64B point MUST fail decode_p256_pubkey_bytes!
        std::vector<uint8_t> bad_raw64 = raw64_vec;
        bad_raw64[63] ^= 0x01U;
        std::vector<pqc::bytes32> bad_leaves = p_leaves;
        bad_leaves[0] = pqc::compute_qring_slot_leaf(0U, pqc::FAMILY_P256, 0U, 1ULL, bad_raw64);
        const eosio::name badp256_acct = "badp256ring1"_n;
        auto [bad_root, bpp0] = build_merkle_tree_and_proof(bad_leaves, 0U);
        auto [___, bpp1]      = build_merkle_tree_and_proof(bad_leaves, 1U);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(badp256_acct);
        contract.initring(badp256_acct, 2U, 2U, static_cast<uint8_t>(pqc::FAMILY_P256 | pqc::FAMILY_MLDSA), 0U, 300U, 3U, bad_root, qrng_e1);
        const eosio::checksum256 bv_dig2 = compute_verifyring_digest_test(cid, self_acct, badp256_acct, 1ULL, 0U, act1);
        const auto bv2_arr = bv_dig2.extract_as_byte_array();
        std::vector<uint8_t> bsig65(SP8DE_MLDSA65_SIG_BYTES);
        sp8de_mldsa65_sign(sk65.data(), bv2_arr.data(), 32U, CTX, sizeof(CTX), mldsa_rnd, bsig65.data());
        slot_proof_item bs0{0U, pqc::FAMILY_P256, 0U, 0U, 0U, bad_raw64, {}, r1_sig, {}, bpp0};
        slot_proof_item bs1{1U, pqc::FAMILY_MLDSA, 0U, 0U, 0U, pk65, bsig65, {}, {}, bpp1};
        require_true(expect_throws([&]() {
            contract.verifyring(badp256_acct, act1, {bs0, bs1});
        }), "off-curve 64B P-256 pubkey must be rejected");
    }
}

void test_caescrow_pki_quarantine_cascade_and_victim_first_slashing() {
    const eosio::name self_acct      = "spade.cert"_n;
    const eosio::name token_acct     = "eosio.token"_n;
    const eosio::name admin_acct     = "eosio.prods"_n;
    const eosio::name qrandom_acct   = "qrandom.para"_n;
    const eosio::name corp_acct      = "acmecorp1111"_n;
    const eosio::name corp2_acct     = "betacorp1111"_n;
    const eosio::name workload_acct  = "acmeagent111"_n;
    const eosio::name victim_acct    = "victim111111"_n;
    const eosio::name reporter_acct  = "reporter1111"_n;
    const eosio::name treasury_acct  = "spade.treas"_n;

    spade_cert_contract contract(self_acct, self_acct);
    spade_cert_contract token_notify(self_acct, token_acct);
    eosio::test_env::clear_dispatched_actions();

    // PQC-01: Calling `regcorpca` WITHOUT pre-funding `caescrow` MUST fail!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(corp_acct);
    require_true(expect_throws([&]() {
        contract.regcorpca(corp_acct, "acme.enterprise.sp8de", make_hash(0xCAU), 1U, 1000000000LL);
    }), "regcorpca without pre-funded caescrow must fail");

    // PQC-01: Unattributed memo or dust wrong-symbol hijack attempt MUST fail!
    require_true(expect_throws([&]() {
        token_notify.on_transfer(corp_acct, self_acct, eosio::asset(1LL, SPX_SYMBOL), "ca_bond");
    }), "dust wrong-symbol transfer must NOT hijack cfg.bond_symbol");
    require_true(expect_throws([&]() {
        token_notify.on_transfer(corp_acct, self_acct, eosio::asset(10000LL, SPAX_SYMBOL), "");
    }), "empty unattributed transfer memo must be rejected");
    require_true(expect_throws([&]() {
        token_notify.on_transfer(corp_acct, self_acct, eosio::asset(10000LL, SPAX_SYMBOL), "donation");
    }), "arbitrary unattributed transfer memo must be rejected");
    {
        config_singleton cfg_tbl(self_acct, self_acct.value);
        require_true(cfg_tbl.get().bond_symbol == SPAX_SYMBOL, "cfg.bond_symbol untouched by dust transfer");
    }
    // Wrong token contract (fake SPAX issuer) MUST be rejected
    {
        spade_cert_contract fake_notify(self_acct, "fake.token"_n);
        require_true(expect_throws([&]() {
            fake_notify.on_transfer(corp_acct, self_acct, eosio::asset(1000000000LL, SPAX_SYMBOL), "ca_bond");
        }), "ca_bond from a non-configured token contract must be rejected");
    }

    // Fund `caescrow` for `corp_acct` (exact) and `corp2_acct` (via `ca_bond:betacorp1111` with surplus)
    token_notify.on_transfer(corp_acct, self_acct, eosio::asset(1000000000LL, SPAX_SYMBOL), "ca_bond");
    token_notify.on_transfer(corp_acct, self_acct, eosio::asset(1250000000LL, SPAX_SYMBOL), "ca_bond:betacorp1111");

    contract.regcorpca(corp_acct, "acme.enterprise.sp8de", make_hash(0xCAU), 1U, 1000000000LL);
    caescrow_table escrows(self_acct, self_acct.value);
    require_true(escrows.find(corp_acct.value) == escrows.end(), "exact caescrow erased upon regcorpca");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(corp2_acct);
    contract.regcorpca(corp2_acct, "beta.enterprise.sp8de", make_hash(0xCBU), 0U, 1000000000LL);
    require_true(escrows.find(corp2_acct.value)->balance_units == 250000000LL, "partial caescrow debit leaves exact remainder");

    // PQC-01: `withdrawesc` refunds unconsumed escrow only to its owner, in its symbol, up to its balance.
    eosio::test_env::clear_dispatched_actions();
    require_true(expect_throws([&]() {
        contract.withdrawesc(corp2_acct, eosio::asset(300000000LL, SPAX_SYMBOL));
    }), "withdrawesc above escrow balance must fail");
    require_true(expect_throws([&]() {
        contract.withdrawesc(corp2_acct, eosio::asset(1000LL, SPX_SYMBOL));
    }), "withdrawesc with mismatched symbol must fail");
    contract.withdrawesc(corp2_acct, eosio::asset(50000000LL, SPAX_SYMBOL));
    require_true(escrows.find(corp2_acct.value)->balance_units == 200000000LL, "withdrawesc debits escrow");
    require_true(eosio::test_env::dispatched_actions().size() == 1U, "withdrawesc dispatches one refund transfer");
    {
        auto [wf, wt, wq, wm] = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(
            eosio::test_env::dispatched_actions()[0].packed_args
        );
        require_true(wf == self_acct && wt == corp2_acct && wq == eosio::asset(50000000LL, SPAX_SYMBOL), "refund goes to escrow owner");
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(corp_acct);
    require_true(expect_throws([&]() {
        contract.withdrawesc(corp2_acct, eosio::asset(1LL, SPAX_SYMBOL));
    }), "withdrawesc by non-owner must fail");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(corp2_acct);

    // PQC-04: Both CAs can publish `batch_id = 1001` independently under CA-scoped `certbatches` (anti-squatting)!
    const uint32_t valid_until = eosio::test_env::mock_now_sec() + 86400U;
    contract.pubcertbatch(corp2_acct, 1001ULL, make_hash(0xB2U), 500U, valid_until);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(corp_acct);
    contract.pubcertbatch(corp_acct, 1001ULL, make_hash(0xB1U), 2500U, valid_until);
    contract.pubcertbatch(corp_acct, 0ULL, make_hash(0xB3U), 100U, valid_until); // auto-assigned batch_id == 2

    // PQC-04: `revokebatch` works for CA owner
    contract.revokebatch(corp_acct, corp_acct, 2ULL);
    certbatches_table acme_batches(self_acct, corp_acct.value);
    require_true(acme_batches.find(2ULL)->revoked, "batch 2 revoked by CA");

    // PQC-04: Initial `bindworkload` WITHOUT `workload_account` authorization MUST fail!
    require_true(expect_throws([&]() {
        contract.bindworkload(corp_acct, workload_acct, make_hash(0xE1U), make_hash(0x91U), valid_until);
    }), "initial bindworkload without workload_account auth must fail");

    eosio::test_env::set_auth(workload_acct);
    contract.bindworkload(corp_acct, workload_acct, make_hash(0xE1U), make_hash(0x91U), valid_until);

    // PQC-04: Another CA cannot squat/hijack an already-bound workload, even with the workload's signature.
    eosio::test_env::set_auth(corp2_acct);
    require_true(expect_throws([&]() {
        contract.bindworkload(corp2_acct, workload_acct, make_hash(0xE9U), make_hash(0x99U), valid_until);
    }), "workload squat by another CA must be rejected");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(corp_acct);

    // PQC-04: `checkbatch` accepts a live batch and rejects revoked ones
    contract.checkbatch(corp_acct, corp_acct, 1001ULL);
    require_true(expect_throws([&]() {
        contract.checkbatch(corp_acct, corp_acct, 2ULL);
    }), "checkbatch must reject revoked batch");

    // PQC-05: `notarize` verifies `qrandom.para::beacons` cross-contract!
    const eosio::checksum256 beacon_q = make_hash(0x55U);
    require_true(expect_throws([&]() {
        contract.notarize(corp_acct, make_hash(0xD1U), beacon_q, 123456U, make_hash(0x77U));
    }), "notarize must reject unverified qrandom beacon");
    seed_qrandom_beacon(qrandom_acct, 123456ULL, beacon_q, eosio::test_env::mock_now_sec());
    contract.notarize(corp_acct, make_hash(0xD1U), beacon_q, 123456U, make_hash(0x77U));

    // PQC-04: Admin quarantine on workload sets `quarantined_by_admin = true`; CA CANNOT override via `bindworkload`!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    contract.quarantine(admin_acct, workload_acct, 7U);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(corp_acct);
    require_true(expect_throws([&]() {
        contract.bindworkload(corp_acct, workload_acct, make_hash(0xE2U), make_hash(0x92U), valid_until);
    }), "CA must not override admin workload quarantine via bindworkload");

    // Admin `unquarantine` restores workload to ACTIVE!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    contract.unquarantine(admin_acct, workload_acct);
    workloads_table wl(self_acct, self_acct.value);
    require_true(wl.find(workload_acct.value)->status == static_cast<uint8_t>(ring_status::ACTIVE), "workload unquarantined by admin");

    // Quarantining CA cascades to bound workloads AND makes all its batches unusable!
    contract.quarantine(admin_acct, corp_acct, 9U);
    require_true(wl.find(workload_acct.value)->status == static_cast<uint8_t>(ring_status::QUARANTINED), "CA quarantine cascaded to workload");
    require_true(expect_throws([&]() {
        contract.checkbatch(admin_acct, corp_acct, 1001ULL);
    }), "batches of a quarantined CA must be unusable");
    eosio::test_env::set_auth(workload_acct);
    require_true(expect_throws([&]() {
        contract.notarize(workload_acct, make_hash(0xD2U), beacon_q, 123456U, make_hash(0x78U));
    }), "workload of quarantined CA cannot notarize");    // The CA itself cannot clear an admin quarantine (not via unquarantine, not via bindworkload)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(corp_acct);
    require_true(expect_throws([&]() {
        contract.unquarantine(corp_acct, corp_acct);
    }), "CA cannot unquarantine itself");
    require_true(expect_throws([&]() {
        contract.bindworkload(corp_acct, workload_acct, make_hash(0xE3U), make_hash(0x93U), valid_until);
    }), "quarantined CA cannot rebind workloads");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    contract.unquarantine(admin_acct, corp_acct);
    contract.unquarantine(admin_acct, workload_acct);
    contract.checkbatch(admin_acct, corp_acct, 1001ULL);
    eosio::test_env::set_auth(workload_acct);
    contract.notarize(workload_acct, make_hash(0xD3U), beacon_q, 123456U, make_hash(0x79U));
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);

    // PQC-08: `slashca` rejects `victim_account == get_self()` or `reporter_account == get_self()`
    require_true(expect_throws([&]() {
        contract.slashca(admin_acct, corp_acct, self_acct, 100LL, reporter_acct, make_hash(0xEEU));
    }), "slashca must reject victim_account == get_self()");

    // Slash CA with 30,000.0000 SPAX verified victim loss (300,000,000 units)
    eosio::test_env::clear_dispatched_actions();
    contract.slashca(admin_acct, corp_acct, victim_acct, 300000000LL, reporter_acct, make_hash(0xEEU));

    require_true(wl.find(workload_acct.value)->status == static_cast<uint8_t>(ring_status::FROZEN), "slashca cascaded FROZEN to workload");
    require_true(acme_batches.find(1001ULL)->revoked, "slashca revoked all published CA batches");
    require_true(expect_throws([&]() {
        contract.unquarantine(admin_acct, corp_acct);
    }), "frozen CA cannot be unquarantined");

    const auto& dispatched = eosio::test_env::dispatched_actions();
    require_true(dispatched.size() == 4U, "expected 4 inline slash actions (victim, treasury, reporter, burn)");

    auto [f0, t0, q0, m0] = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(dispatched[0].packed_args);
    auto [f1, t1, q1, m1] = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(dispatched[1].packed_args);
    auto [f2, t2, q2, m2] = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(dispatched[2].packed_args);
    auto [f3, t3, q3, m3] = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(dispatched[3].packed_args);

    require_true(t0 == victim_acct   && q0 == eosio::asset(300000000LL, SPAX_SYMBOL), "victim gets 100% restitution first (30,000 SPAX)");
    require_true(t1 == treasury_acct && q1 == eosio::asset(350000000LL, SPAX_SYMBOL), "treasury gets 50% of excess (35,000 SPAX)");
    require_true(t2 == reporter_acct && q2 == eosio::asset(140000000LL, SPAX_SYMBOL), "reporter gets 20% of excess (14,000 SPAX)");
    require_true(dispatched[3].act_name == "transfer"_n && t3 == "eosio.null"_n && q3 == eosio::asset(210000000LL, SPAX_SYMBOL), "30% of excess retired/burned");
    require_true(q0.amount + q1.amount + q2.amount + q3.amount == 1000000000LL, "exact zero-dust conservation");
    require_true(expect_throws([&]() {
        contract.checkbatch(admin_acct, corp_acct, 1001ULL);
    }), "batches of a slashed CA must be unusable");
    require_true(expect_throws([&]() {
        contract.cascaderev(reporter_acct, corp_acct, 10U);
    }), "cascaderev after a complete cascade must be rejected");

    // PQC-04: Large batch sets are revoked in a bounded first chunk, then finished by the `cascaderev` crank.
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(corp2_acct);
    for (uint64_t bid = 1ULL; bid <= 40ULL; ++bid) {
        contract.pubcertbatch(corp2_acct, bid, make_hash(static_cast<uint8_t>(0x40U + bid)), 10U, valid_until);
    }
    require_true(expect_throws([&]() {
        contract.cascaderev(corp2_acct, corp2_acct, 10U);
    }), "cascaderev on an ACTIVE CA must be rejected");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    eosio::test_env::clear_dispatched_actions();
    contract.slashca(admin_acct, corp2_acct, victim_acct, 0LL, reporter_acct, make_hash(0xEFU));
    certbatches_table beta_batches(self_acct, corp2_acct.value);
    uint32_t revoked_now = 0U;
    for (auto it = beta_batches.begin(); it != beta_batches.end(); ++it) {
        if (it->revoked) revoked_now = revoked_now + 1U;
    }
    require_true(revoked_now == CASCADE_BATCH_LIMIT, "slashca revokes exactly CASCADE_BATCH_LIMIT batches inline");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(reporter_acct);
    require_true(expect_throws([&]() {
        contract.cascaderev(reporter_acct, corp2_acct, 0U);
    }), "cascaderev max_rows = 0 must be rejected");
    contract.cascaderev(reporter_acct, corp2_acct, 5U);
    contract.cascaderev(reporter_acct, corp2_acct, 128U);
    for (auto it = beta_batches.begin(); it != beta_batches.end(); ++it) {
        require_true(it->revoked, "cascaderev finished revoking every batch of the slashed CA");
    }
    require_true(expect_throws([&]() {
        contract.cascaderev(reporter_acct, corp2_acct, 128U);
    }), "cascaderev after completion must be rejected");
}

void test_spx_symbol_parameterization_and_victim_first_slashing() {
    const eosio::name self_acct     = "spade.cert2"_n;
    const eosio::name admin_acct    = "eosio.prods"_n;
    const eosio::name token_acct    = "eosio.token"_n;
    const eosio::name treasury_acct = "spade.treas"_n;
    const eosio::name corp_spx1     = "spxcorp11111"_n;
    const eosio::name corp_spx2     = "spxcorp22222"_n;
    const eosio::name corp_spax3    = "spaxcorp3333"_n;
    const eosio::name victim_acct   = "victim222222"_n;
    const eosio::name reporter_acct = "reporter2222"_n;
    const eosio::checksum256 cid    = make_hash(0xB7U);

    spade_cert_contract contract(self_acct, token_acct);
    eosio::test_env::mock_now_sec() = 1800050000U;
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();

    // Isolated unit-test mode with `qrandom_contract = name{}` also supported (`PQC-05`)
    eosio::test_env::set_auth(self_acct);
    contract.init(admin_acct, cid, eosio::name{}, token_acct, treasury_acct, DEFAULT_MIN_CA_BOND_UNITS);

    // PQC-01: Only `setsymbol` may switch `bond_symbol` to `4,SPX`!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    require_true(expect_throws([&]() {
        contract.setsymbol(admin_acct, eosio::symbol("EOS", 4));
    }), "must reject non-SPX/SPAX symbol");
    contract.setsymbol(admin_acct, SPX_SYMBOL);

    contract.on_transfer(corp_spx1, self_acct, eosio::asset(1000000003LL, SPX_SYMBOL), "ca_bond");
    contract.on_transfer(corp_spx2, self_acct, eosio::asset(1000000000LL, SPX_SYMBOL), "ca_bond");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(corp_spx1);
    contract.regcorpca(corp_spx1, "spx1.testnet.sp8de", make_hash(0xC1U), 0U, 1000000003LL);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(corp_spx2);
    contract.regcorpca(corp_spx2, "spx2.testnet.sp8de", make_hash(0xC2U), 1U, 1000000000LL);

    contract.on_transfer(corp_spx2, self_acct, eosio::asset(200000000LL, SPX_SYMBOL), "topup");
    require_true(expect_throws([&]() {
        contract.on_transfer(corp_spx2, self_acct, eosio::asset(10000LL, SPAX_SYMBOL), "topup");
    }), "must reject mismatched symbol topup for 4,SPX CA");

    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    contract.slashca(admin_acct, corp_spx1, victim_acct, 250000001LL, reporter_acct, make_hash(0xE1U));

    const auto& d_spx1 = eosio::test_env::dispatched_actions();
    require_true(d_spx1.size() == 4U, "expected 4 inline slash actions for 4,SPX CA");
    auto [sf0, st0, sq0, sm0] = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(d_spx1[0].packed_args);
    auto [sf1, st1, sq1, sm1] = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(d_spx1[1].packed_args);
    auto [sf2, st2, sq2, sm2] = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(d_spx1[2].packed_args);
    auto [sf3, st3, sq3, sm3] = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(d_spx1[3].packed_args);
    require_true(sq0.amount + sq1.amount + sq2.amount + sq3.amount == 1000000003LL, "4,SPX 0-unit-leak conservation");

    contract.setsymbol(admin_acct, SPAX_SYMBOL);
    contract.on_transfer(corp_spax3, self_acct, eosio::asset(1000000000LL, SPAX_SYMBOL), "ca_bond");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(corp_spax3);
    contract.regcorpca(corp_spax3, "spax3.mainnet.sp8de", make_hash(0xC3U), 1U, 1000000000LL);

    // PQC-04: per-CA workload cap bounds every cascade loop (`MAX_WORKLOADS_PER_CA`)
    const uint32_t wl_valid_until = eosio::test_env::mock_now_sec() + 3600U;
    std::vector<eosio::name> spax3_workloads;
    for (uint32_t i = 0U; i <= MAX_WORKLOADS_PER_CA; ++i) {
        std::string nm = "wk";
        nm.push_back(static_cast<char>('a' + (i / 26U)));
        nm.push_back(static_cast<char>('a' + (i % 26U)));
        const eosio::name wacct(nm);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(corp_spax3);
        eosio::test_env::set_auth(wacct);
        if (i < MAX_WORKLOADS_PER_CA) {
            contract.bindworkload(corp_spax3, wacct, make_hash(0x11U), make_hash(0x22U), wl_valid_until);
            spax3_workloads.push_back(wacct);
        } else {
            require_true(expect_throws([&]() {
                contract.bindworkload(corp_spax3, wacct, make_hash(0x11U), make_hash(0x22U), wl_valid_until);
            }), "bindworkload beyond MAX_WORKLOADS_PER_CA must be rejected");
        }
    }

    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin_acct);
    contract.slashca(admin_acct, corp_spx2, victim_acct, 1500000000LL, reporter_acct, make_hash(0xE2U));
    require_true(eosio::test_env::dispatched_actions().size() == 1U, "victim loss >= bond sends 100% bond to victim");
    auto [vf, vt, vq, vm] = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(
        eosio::test_env::dispatched_actions()[0].packed_args
    );
    require_true(vt == victim_acct && vq == eosio::asset(1200000000LL, SPX_SYMBOL), "per-CA bond_symbol preserved as 4,SPX");

    eosio::test_env::clear_dispatched_actions();
    contract.slashca(admin_acct, corp_spax3, victim_acct, 0LL, reporter_acct, make_hash(0xE3U));
    require_true(eosio::test_env::dispatched_actions().size() == 3U, "zero victim loss emits 3 excess actions");
    workloads_table wl3(self_acct, self_acct.value);
    for (const auto& wacct : spax3_workloads) {
        require_true(
            wl3.find(wacct.value)->status == static_cast<uint8_t>(ring_status::FROZEN),
            "slashca froze every one of the CA's (capped) workloads"
        );
    }

    // SC-LOW-01: `notarize2` verifies full 64-bit `beacon_id > UINT32_MAX` without 32-bit truncation
    {
        const eosio::name qrandom_acct = "qrandom.para"_n;
        const eosio::name cert64_self  = "spade.cert64"_n;
        const eosio::name signer64     = "notary64acct"_n;
        spade_cert_contract c64(cert64_self, cert64_self);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(cert64_self);
        c64.init(admin_acct, cid, qrandom_acct, token_acct, treasury_acct, DEFAULT_MIN_CA_BOND_UNITS);

        const uint64_t big_beacon_id = (1ULL << 34U) + 77ULL;
        const eosio::checksum256 bdig64 = make_hash(0x64U);
        seed_qrandom_beacon(qrandom_acct, big_beacon_id, bdig64, eosio::test_env::mock_now_sec());

        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(signer64);
        // Truncated 32-bit `notarize` (77) fails because beacon #77 doesn't match `bdig64`, whereas 64-bit `notarize2` succeeds!
        require_true(expect_throws([&]() {
            c64.notarize(signer64, make_hash(0xA1U), bdig64, static_cast<uint32_t>(big_beacon_id), make_hash(0xB1U));
        }), "[SC-LOW-01] 32-bit truncated beacon_id must not match 64-bit beacon row");

        c64.notarize2(signer64, make_hash(0xA1U), bdig64, big_beacon_id, make_hash(0xB1U));
        notarylog_table nlog(cert64_self, cert64_self.value);
        auto nit = nlog.find(1ULL);
        require_true(nit != nlog.end() && nit->beacon_block_num == UINT32_MAX && nit->qrng_beacon_q == bdig64,
                     "[SC-LOW-01] notarize2 must verify full 64-bit beacon_id and saturate legacy u32 field");
    }
}

} // namespace

int main() {
    test_cpp_python_parity_vectors();
    test_quantum_ratchet_ring_wots_subtrees_domain_separation_and_p256();
    test_caescrow_pki_quarantine_cascade_and_victim_first_slashing();
    test_spx_symbol_parameterization_and_victim_first_slashing();
    std::cout << "ALL_SPADE_CERT_HOST_TESTS_PASSED (" << g_checks << " checks)\n";
    return 0;
}
