// SPDX-License-Identifier: Apache-2.0
// SP8DE Paradice v2 `quant.random` (`qrandom_paradice`) â€” Native C++17 Cryptographic &
// Contract Integration Host Test Suite (`qrandom_paradice_host_tests`).
//
// Security Rule HR-01: Zero hardcoded private keys; all test keypairs are derived ephemerally in RAM.

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

#include <paradice/ristretto255_dleq.hpp>
#include <qrandom_paradice/qrandom_paradice.hpp>

namespace {

namespace r255 = paradice::ristretto;
using qrandom_paradice::qrandom_paradice_contract;

template <typename Fn>
bool expect_throws(Fn&& fn) {
    try {
        fn();
        return false;
    } catch (const std::exception&) {
        return true;
    }
}

template <typename Fn>
bool expect_throws_containing(Fn&& fn, const char* substr) {
    try {
        fn();
        return false;
    } catch (const std::exception& ex) {
        return std::string(ex.what()).find(substr) != std::string::npos;
    }
}

struct EphemeralStickKey {
    std::string          label;
    eosio::public_key    pub_r1;
    std::vector<uint8_t> raw_xy_64b;

    static EphemeralStickKey generate(const std::string& lbl) {
        std::array<uint8_t, 64> raw64{};
        const eosio::public_key pk = eosio::test_crypto::derive_pubkey_from_label(
            1U, lbl.data(), lbl.size(), &raw64
        );
        return EphemeralStickKey{lbl, pk, std::vector<uint8_t>(raw64.begin(), raw64.end())};
    }

    eosio::signature sign_digest(const eosio::checksum256& dig, bool low_s = true) const {
        return eosio::test_crypto::sign_digest_from_label(
            1U, label.data(), lbl_len(), dig, low_s
        );
    }

    size_t lbl_len() const noexcept { return label.size(); }
};

std::vector<uint8_t> make_qc51_frame(uint8_t seed_tag) {
    std::vector<uint8_t> frame(32U, 0U);
    for (size_t i = 0U; i < 32U; ++i) {
        frame[i] = static_cast<uint8_t>((seed_tag * 17U + i * 13U + 0x21U) & 0xFFU);
    }
    return frame;
}

eosio::checksum256 hash_sorted_pair(const eosio::checksum256& a, const eosio::checksum256& b) {
    const auto aa = a.extract_as_byte_array();
    const auto bb = b.extract_as_byte_array();
    uint8_t buf[64U] = {0U};
    if (aa <= bb) {
        std::memcpy(buf + 0U,  aa.data(), 32U);
        std::memcpy(buf + 32U, bb.data(), 32U);
    } else {
        std::memcpy(buf + 0U,  bb.data(), 32U);
        std::memcpy(buf + 32U, aa.data(), 32U);
    }
    return eosio::sha256(reinterpret_cast<const char*>(buf), 64U);
}

eosio::checksum256 make_ticket_commit_v2(uint64_t chip_id, uint64_t seq_num, const eosio::checksum256& c0) {
    static constexpr char TAG[] = "SP8DE_TICKET_V2";
    uint8_t buf[15U + 8U + 8U + 32U] = {0U};
    std::memcpy(buf, TAG, 15U);
    qrandom_paradice::write_u64_le_hdr(buf + 15U, chip_id);
    qrandom_paradice::write_u64_le_hdr(buf + 23U, seq_num);
    const auto c0_b = c0.extract_as_byte_array();
    std::memcpy(buf + 31U, c0_b.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

eosio::checksum256 make_ticket_hw_v3(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    eosio::name               generator,
    uint64_t                  chip_id,
    uint64_t                  seq_num,
    const eosio::checksum256& frame_digest,
    const eosio::checksum256& commit_hash
) {
    return paradice::ristretto::compute_ticket_hw_sig_digest_v3(
        chain_id, contract_self, generator, chip_id, seq_num, frame_digest, commit_hash
    );
}

std::vector<uint8_t> encode_shamir_share_68b(uint32_t guardian_x, const r255::bytes32& y_scalar) {
    std::vector<uint8_t> sh(68U, 0U);
    qrandom_paradice::write_u32_le_hdr(sh.data(), guardian_x);
    std::memcpy(sh.data() + 4U, y_scalar.data(), 32U);
    return sh;
}

eosio::checksum256 make_seed_commit_v3_test(const r255::bytes32& a0) {
    static constexpr char TAG[] = "SP8DE_SEED_COMMIT_V3";
    uint8_t buf[20U + 32U] = {0U};
    std::memcpy(buf, TAG, 20U);
    std::memcpy(buf + 20U, a0.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

eosio::checksum256 make_ticket_commit_v3_test(uint64_t chip_id, uint64_t seq_num, const eosio::checksum256& seed_commit) {
    static constexpr char TAG[] = "SP8DE_TICKET_V3";
    uint8_t buf[15U + 8U + 8U + 32U] = {0U};
    std::memcpy(buf, TAG, 15U);
    qrandom_paradice::write_u64_le_hdr(buf + 15U, chip_id);
    qrandom_paradice::write_u64_le_hdr(buf + 23U, seq_num);
    const auto sc_b = seed_commit.extract_as_byte_array();
    std::memcpy(buf + 31U, sc_b.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

eosio::checksum256 make_share_commit_v3_test(uint32_t ordinal, const r255::bytes32& y_scalar) {
    static constexpr char TAG[] = "SP8DE_SHARE_COMMIT_V3";
    uint8_t buf[21U + 4U + 32U] = {0U};
    std::memcpy(buf, TAG, 21U);
    qrandom_paradice::write_u32_le_hdr(buf + 21U, ordinal);
    std::memcpy(buf + 25U, y_scalar.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

std::vector<uint8_t> encode_recov_share_36b_test(uint32_t guardian_x, const r255::bytes32& y_scalar) {
    std::vector<uint8_t> sh(36U, 0U);
    qrandom_paradice::write_u32_le_hdr(sh.data(), guardian_x);
    std::memcpy(sh.data() + 4U, y_scalar.data(), 32U);
    return sh;
}

std::vector<uint8_t> encode_enc_share_1148b_test(uint32_t x, const r255::bytes32& y_scalar) {
    std::vector<uint8_t> sh(1148U, static_cast<uint8_t>(x));
    std::memcpy(sh.data() + 1100U, y_scalar.data(), 32U);
    return sh;
}

uint8_t gf256_mul_test(uint8_t a, uint8_t b) noexcept {
    uint8_t p = 0U;
    for (int i = 0; i < 8; ++i) {
        if ((b & 1U) != 0U) p ^= a;
        const uint8_t hi = static_cast<uint8_t>(a & 0x80U);
        a = static_cast<uint8_t>(a << 1U);
        if (hi != 0U) a ^= 0x1BU;
        b >>= 1U;
    }
    return p;
}

std::vector<uint8_t> make_seed_qc51_96b_test(const std::vector<uint8_t>& frame_32b, const EphemeralStickKey& stick) {
    const eosio::checksum256 dig = eosio::sha256(reinterpret_cast<const char*>(frame_32b.data()), 32U);
    const eosio::signature sig   = stick.sign_digest(dig, true);
    std::vector<uint8_t> out(96U, 0U);
    std::memcpy(out.data(), frame_32b.data(), 32U);
    std::memcpy(out.data() + 32U, sig.data.data() + 1U, 64U);
    return out;
}

eosio::checksum256 make_seed_commit_v4_test(const std::vector<uint8_t>& seed_qc51_96b) {
    static constexpr char TAG[] = "SP8DE_SEED_COMMIT_V4";
    std::vector<uint8_t> buf(20U + seed_qc51_96b.size(), 0U);
    std::memcpy(buf.data(), TAG, 20U);
    std::memcpy(buf.data() + 20U, seed_qc51_96b.data(), seed_qc51_96b.size());
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

eosio::checksum256 make_ticket_commit_v4_test(uint64_t chip_id, uint64_t seq_num, const eosio::checksum256& seed_commit_v4) {
    static constexpr char TAG[] = "SP8DE_TICKET_V4";
    uint8_t buf[15U + 8U + 8U + 32U] = {0U};
    std::memcpy(buf, TAG, 15U);
    qrandom_paradice::write_u64_le_hdr(buf + 15U, chip_id);
    qrandom_paradice::write_u64_le_hdr(buf + 23U, seq_num);
    const auto sc_b = seed_commit_v4.extract_as_byte_array();
    std::memcpy(buf + 31U, sc_b.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

eosio::checksum256 make_share_commit_v4_test(uint32_t ordinal, const uint8_t* share_96b) {
    static constexpr char TAG[] = "SP8DE_SHARE_COMMIT_V4";
    uint8_t buf[21U + 4U + 96U] = {0U};
    std::memcpy(buf, TAG, 21U);
    qrandom_paradice::write_u32_le_hdr(buf + 21U, ordinal);
    std::memcpy(buf + 25U, share_96b, 96U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

void build_v4_shares_test(
    const std::vector<uint8_t>&        seed_qc51_96b,
    uint8_t                            seed_salt,
    std::vector<eosio::checksum256>&   out_share_commits,
    std::vector<std::vector<uint8_t>>& out_enc_shares_1212b,
    std::vector<std::vector<uint8_t>>& out_recov_shares_100b
) {
    out_share_commits.clear();
    out_enc_shares_1212b.clear();
    out_recov_shares_100b.clear();
    for (uint32_t x = 1U; x <= 5U; ++x) {
        std::vector<uint8_t> rsh(100U, 0U);
        qrandom_paradice::write_u32_le_hdr(rsh.data(), x);
        const uint8_t x_b = static_cast<uint8_t>(x);
        const uint8_t x2_b = gf256_mul_test(x_b, x_b);
        for (size_t b = 0U; b < 96U; ++b) {
            const uint8_t c1 = static_cast<uint8_t>((b * 37U + seed_salt * 13U + 0x11U) & 0xFFU);
            const uint8_t c2 = static_cast<uint8_t>((b * 53U + seed_salt * 29U + 0x47U) & 0xFFU);
            rsh[4U + b] = static_cast<uint8_t>(seed_qc51_96b[b] ^ gf256_mul_test(c1, x_b) ^ gf256_mul_test(c2, x2_b));
        }
        out_share_commits.push_back(make_share_commit_v4_test(x, rsh.data() + 4U));
        out_recov_shares_100b.push_back(rsh);
        std::vector<uint8_t> esh(1212U, static_cast<uint8_t>(x));
        std::memcpy(esh.data() + 1100U, rsh.data() + 4U, 96U);
        out_enc_shares_1212b.push_back(esh);
    }
}

void make_batch_v3_enclave_sig_test(
    const eosio::checksum256&   chain_id,
    eosio::name                 contract_self,
    eosio::name                 generator,
    uint64_t                    seq_num,
    const std::vector<uint8_t>& frame_32b,
    const EphemeralStickKey&    enclave_key,
    eosio::signature&           out_sig
) {
    const eosio::checksum256 fd = eosio::sha256(reinterpret_cast<const char*>(frame_32b.data()), 32U);
    uint8_t pre[15U + 32U + 8U + 8U + 32U] = {0U};
    static constexpr char TAG[] = "SP8DE_BATCH_V3:";
    std::memcpy(pre, TAG, 15U);
    const auto cid_a = chain_id.extract_as_byte_array();
    const auto fd_a  = fd.extract_as_byte_array();
    std::memcpy(pre + 15U, cid_a.data(), 32U);
    qrandom_paradice::write_u64_le_hdr(pre + 47U, generator.value);
    qrandom_paradice::write_u64_le_hdr(pre + 55U, seq_num);
    std::memcpy(pre + 63U, fd_a.data(), 32U);
    out_sig = enclave_key.sign_digest(eosio::sha256(reinterpret_cast<const char*>(pre), sizeof(pre)));
}

// ============================================================================
// 1. Real K1 + R1 ECDSA Public-Key Recovery & 1-Bit Tamper Rejection
// ============================================================================
void test_real_ecdsa_recovery_and_tamper_rejection() {
    eosio::check(!eosio::test_env::allow_synthetic_sig_recovery(), "allow_synthetic_sig_recovery must be false");

    for (uint8_t curve : {uint8_t(0U), uint8_t(1U)}) {
        const std::string lbl = (curve == 0U) ? "ephemeral_k1_signer_v1" : "ephemeral_r1_qcicada_v1";
        std::array<uint8_t, 64> raw_xy{};
        const eosio::public_key pk = eosio::test_crypto::derive_pubkey_from_label(
            curve, lbl.data(), lbl.size(), &raw_xy
        );
        if (curve == 1U) {
            eosio::check(qrandom_paradice::p256_check::is_valid_raw64_point(raw_xy.data()), "raw_xy must be on P-256");
            eosio::check(qrandom_paradice::is_valid_compressed_pub_r1(pk), "compressed pk must pass Euler check");
        }

        const eosio::checksum256 digest = eosio::sha256("SP8DE_CRIT04_REAL_ECDSA_VECTOR", 30U);
        const eosio::signature sig = eosio::test_crypto::sign_digest_from_label(
            curve, lbl.data(), lbl.size(), digest, true
        );

        const eosio::public_key recovered = eosio::recover_key(digest, sig);
        eosio::check(recovered == pk, "recovered pubkey mismatch");
        eosio::assert_recover_key(digest, sig, pk);
        if (curve == 1U) {
            qrandom_paradice::verify_p256_hw_signature(digest, sig, pk);
        }

        for (size_t idx : {size_t(0U), size_t(15U), size_t(31U)}) {
            auto bad_d = digest.extract_as_byte_array();
            bad_d[idx] ^= 0x01U;
            eosio::check(expect_throws([&]() {
                eosio::assert_recover_key(eosio::checksum256(bad_d), sig, pk);
            }), "1-bit digest flip must fail assert_recover_key");
        }

        for (size_t idx : {size_t(1U), size_t(16U), size_t(32U)}) {
            eosio::signature bad_r = sig;
            bad_r.data[idx] ^= 0x01U;
            eosio::check(expect_throws([&]() {
                eosio::assert_recover_key(digest, bad_r, pk);
            }), "1-bit r flip must fail assert_recover_key");
        }

        for (size_t idx : {size_t(33U), size_t(48U), size_t(64U)}) {
            eosio::signature bad_s = sig;
            bad_s.data[idx] ^= 0x01U;
            eosio::check(expect_throws([&]() {
                eosio::assert_recover_key(digest, bad_s, pk);
            }), "1-bit s flip must fail assert_recover_key");
        }

        {
            eosio::signature bad_hdr_parity = sig;
            bad_hdr_parity.data[0] = (sig.data[0] == 31U) ? 32U : 31U;
            eosio::check(expect_throws([&]() {
                eosio::assert_recover_key(digest, bad_hdr_parity, pk);
            }), "flipped header parity must fail");

            eosio::signature bad_hdr_range = sig;
            bad_hdr_range.data[0] = 30U;
            eosio::check(expect_throws([&]() {
                eosio::assert_recover_key(digest, bad_hdr_range, pk);
            }), "out-of-range header must fail");
        }

        {
            eosio::signature synth{};
            synth.curve    = curve;
            synth.data[0]  = (pk.data[0] == 0x03U) ? 31U : 32U;
            std::memcpy(synth.data.data() + 1U, pk.data.data() + 1U, 32U);
            synth.data[33] = 0x01U;
            synth.data[64] = 0xA5U;
            eosio::check(expect_throws([&]() {
                eosio::assert_recover_key(digest, synth, pk);
            }), "synthetic signature must fail when allow_synthetic == false");
        }
    }

    std::vector<uint8_t> zero_sc(32U, 0U);
    eosio::check(qrandom_paradice::is_canonical_ristretto_scalar_le(zero_sc), "zero scalar must be canonical");
    std::vector<uint8_t> exact_l(qrandom_paradice::L_RISTRETTO_LE.begin(), qrandom_paradice::L_RISTRETTO_LE.end());
    eosio::check(!qrandom_paradice::is_canonical_ristretto_scalar_le(exact_l), "L scalar must not be canonical");
}

// ============================================================================
// 2, 3 & 4. Two-Tier `hwbatches` Registry + `drawbeacon` + `recovticket` VSS
// ============================================================================
void test_two_tier_hwbatches_and_multi_generator_beacon() {
    eosio::check(!eosio::test_env::allow_synthetic_sig_recovery(), "allow_synthetic_sig_recovery must be false");

    const eosio::name self    = "quant.random"_n;
    const eosio::name admin   = "spade.admin"_n;
    const eosio::name verif   = "spade.verif"_n;
    const eosio::name treas   = "spade.treas"_n;
    const eosio::name tok     = "quant.token"_n;
    const eosio::name spx_tok = "eosio.token"_n;
    const eosio::name papp    = "paradice.app"_n;
    const eosio::name gen1    = "gen.alpha111"_n;
    const eosio::name gen2    = "gen.beta1111"_n;
    const eosio::name gen3    = "gen.gamma111"_n;
    const eosio::name rogue   = "gen.rogue111"_n;
    const std::array<eosio::name, 5> vals = {
        "val.guard111"_n, "val.guard112"_n, "val.guard113"_n, "val.guard114"_n, "val.guard115"_n
    };
    const eosio::checksum256 test_chain_id = eosio::sha256("sp8de-savanna-qrand-5a3", 23U);

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_spx(self, spx_tok);
    qrandom_paradice_contract notify_qrng(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 1U);
    con.setchainid(test_chain_id);
    for (const auto& v : vals) {
        con.regvalidator(v, 100U);
    }

    const auto stick_a1  = EphemeralStickKey::generate("qcicada_otp_batch_a_stick_1");
    const auto stick_a2  = EphemeralStickKey::generate("qcicada_otp_batch_a_stick_2");
    const auto stick_b3  = EphemeralStickKey::generate("qcicada_cav2_batch_b_stick_3");
    const auto forged_sw = EphemeralStickKey::generate("attacker_forged_software_p256");
    const auto ca_v2     = EphemeralStickKey::generate("sp8de_hsm_protocol_ca_v2");
    const auto leaked_ca = EphemeralStickKey::generate("dedkov_leaked_new_pass_legacy_ca");

    const uint64_t batch_a_id = 101ULL;
    const uint32_t ser_a1 = 10001U, ser_a2 = 10002U;
    const auto leaf_a1 = qrandom_paradice::compute_hwbatch_leaf_v1(batch_a_id, ser_a1, 1U, 0U, stick_a1.raw_xy_64b);
    const auto leaf_a2 = qrandom_paradice::compute_hwbatch_leaf_v1(batch_a_id, ser_a2, 1U, 0U, stick_a2.raw_xy_64b);
    const auto batch_a_root = hash_sorted_pair(leaf_a1, leaf_a2);

    con.pubhwbatch(batch_a_id, 1U, batch_a_root, eosio::public_key{}, 2U, true, "Batch-A Locked OTP QCicada");

    {
        qrandom_paradice_contract bad_notify(self, "fake.token"_n);
        eosio::check(expect_throws([&]() {
            bad_notify.on_spx_transfer(
                gen1, self, eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake"
            );
        }), "fake token contract transfer must be rejected");
    }
    const auto n_no_escrow = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("no_escrow", 9U));
    const auto d_no_escrow = qrandom_paradice::compute_qrng_bind_digest_v3(test_chain_id, self, gen1, ser_a1, n_no_escrow);
    eosio::test_env::set_auth(gen1, true);
    eosio::check(expect_throws([&]() {
        con.reggenhw(
            gen1, batch_a_id, 1ULL, stick_a1.pub_r1, stick_a1.raw_xy_64b,
            ser_a1, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
            n_no_escrow, {leaf_a2}, eosio::signature{}, stick_a1.sign_digest(d_no_escrow)
        );
    }), "reggenhw without on_notify SPX escrow must revert");

    for (const auto& acct : {rogue, gen1, gen2, gen3}) {
        notify_spx.on_spx_transfer(
            acct, self, eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake"
        );
    }

    eosio::test_env::set_auth(rogue, true);
    const auto rogue_nonce = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("rogue_n1", 8U));
    const auto rogue_bind  = qrandom_paradice::compute_qrng_bind_digest_v3(test_chain_id, self, rogue, 99999U, rogue_nonce);
    eosio::check(expect_throws([&]() {
        con.reggenhw(
            rogue, batch_a_id, 99ULL, forged_sw.pub_r1, forged_sw.raw_xy_64b,
            99999U, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
            rogue_nonce, {leaf_a2}, eosio::signature{}, forged_sw.sign_digest(rogue_bind)
        );
    }), "forged software key must be rejected");

    const auto spoof_bind = qrandom_paradice::compute_qrng_bind_digest_v3(test_chain_id, self, rogue, ser_a1, rogue_nonce);
    eosio::check(expect_throws([&]() {
        con.reggenhw(
            rogue, batch_a_id, 99ULL, stick_a1.pub_r1, stick_a1.raw_xy_64b,
            ser_a1, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
            rogue_nonce, {leaf_a2}, eosio::signature{}, forged_sw.sign_digest(spoof_bind)
        );
    }), "spoofed stick key possession must be rejected");

    eosio::test_env::set_auth(gen1, true);
    const auto n_a1 = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("bind_a1", 7U));
    const auto d_a1_wrong_chain = qrandom_paradice::compute_qrng_bind_digest_v3(eosio::checksum256{}, self, gen1, ser_a1, n_a1);
    eosio::check(expect_throws([&]() {
        con.reggenhw(
            gen1, batch_a_id, 1ULL, stick_a1.pub_r1, stick_a1.raw_xy_64b,
            ser_a1, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
            n_a1, {leaf_a2}, eosio::signature{}, stick_a1.sign_digest(d_a1_wrong_chain)
        );
    }), "wrong chain_id in V3 bind signature must be rejected");

    const auto d_a1 = qrandom_paradice::compute_qrng_bind_digest_v3(test_chain_id, self, gen1, ser_a1, n_a1);
    con.reggenhw(
        gen1, batch_a_id, 1ULL, stick_a1.pub_r1, stick_a1.raw_xy_64b,
        ser_a1, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
        n_a1, {leaf_a2}, eosio::signature{}, stick_a1.sign_digest(d_a1)
    );

    {
        notify_spx.on_spx_transfer(
            rogue, self, eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake"
        );
        eosio::test_env::set_auth(rogue, true);
        const auto replay_n1 = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("replay_a1", 9U));
        const auto replay_d1 = qrandom_paradice::compute_qrng_bind_digest_v3(test_chain_id, self, rogue, ser_a1, replay_n1);
        eosio::check(expect_throws([&]() {
            con.reggenhw(
                rogue, batch_a_id, 99ULL, stick_a1.pub_r1, stick_a1.raw_xy_64b,
                ser_a1, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
                replay_n1, {leaf_a2}, eosio::signature{}, stick_a1.sign_digest(replay_d1)
            );
        }), "per-serial bind nonce replay on ser_a1 must fail");
    }

    eosio::test_env::set_auth(gen2, true);
    const auto n_a2 = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("bind_a2", 7U));
    const auto d_a2 = qrandom_paradice::compute_qrng_bind_digest_v3(test_chain_id, self, gen2, ser_a2, n_a2);
    con.reggenhw(
        gen2, batch_a_id, 2ULL, stick_a2.pub_r1, stick_a2.raw_xy_64b,
        ser_a2, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
        n_a2, {leaf_a1}, eosio::signature{}, stick_a2.sign_digest(d_a2)
    );

    const uint64_t batch_b_id = 202ULL;
    const uint32_t ser_b3     = 20003U;
    eosio::test_env::set_auth(admin, true);
    con.pubhwbatch(batch_b_id, 2U, eosio::checksum256{}, ca_v2.pub_r1, 10U, true, "Batch-B HSM CA_V2 Sticks");

    const auto cert_b3 = qrandom_paradice::pack_hbbi_cert_72b(1U, 2U, ser_b3, stick_b3.raw_xy_64b);
    const auto cert_b3_dig = r255::compute_hbbi_hw_cert_digest_v2(test_chain_id, self, gen3, cert_b3);

    eosio::test_env::set_auth(gen3, true);
    const auto n_b3 = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("bind_b3", 7U));
    const auto d_b3 = qrandom_paradice::compute_qrng_bind_digest_v3(test_chain_id, self, gen3, ser_b3, n_b3);

    // Batch-B mempool front-running check: rogue trying to replay gen3's cert or bind sig -> REJECTED!
    eosio::test_env::set_auth(rogue, true);
    eosio::check(expect_throws([&]() {
        con.reggenhw(
            rogue, batch_b_id, 3ULL, stick_b3.pub_r1, stick_b3.raw_xy_64b,
            ser_b3, 1U, 2U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
            n_b3, {}, ca_v2.sign_digest(cert_b3_dig), stick_b3.sign_digest(d_b3)
        );
    }), "mempool front-running Batch-B <HBBI enrollment without owner PoP must fail");

    eosio::test_env::set_auth(gen3, true);
    eosio::check(expect_throws([&]() {
        con.reggenhw(
            gen3, batch_b_id, 3ULL, stick_b3.pub_r1, stick_b3.raw_xy_64b,
            ser_b3, 1U, 2U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
            n_b3, {}, leaked_ca.sign_digest(cert_b3_dig), stick_b3.sign_digest(d_b3)
        );
    }), "leaked CA cert must be rejected");

    eosio::check(expect_throws([&]() {
        con.reggenhw(
            gen3, batch_b_id, 3ULL, stick_b3.pub_r1, stick_b3.raw_xy_64b,
            ser_b3, 0U, 1U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
            n_b3, {}, ca_v2.sign_digest(cert_b3_dig), stick_b3.sign_digest(d_b3)
        );
    }), "hw_major == 0 must be rejected");

    con.reggenhw(
        gen3, batch_b_id, 3ULL, stick_b3.pub_r1, stick_b3.raw_xy_64b,
        ser_b3, 1U, 2U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
        n_b3, {}, ca_v2.sign_digest(cert_b3_dig), stick_b3.sign_digest(d_b3)
    );

    auto commit_and_ack = [&](eosio::name gen_acct, uint64_t chip_id, uint64_t seq,
                              const EphemeralStickKey& stick,
                              uint64_t s0_u64, uint64_t s1_u64, uint64_t s2_u64,
                              r255::bytes32& a0_out,
                              std::vector<std::vector<uint8_t>>& shares_out) -> uint64_t {
        a0_out = r255::u64_to_scalar_le(s0_u64);
        const r255::bytes32 a1 = r255::u64_to_scalar_le(s1_u64);
        const r255::bytes32 a2 = r255::u64_to_scalar_le(s2_u64);

        const eosio::checksum256 seed_cm = make_seed_commit_v3_test(a0_out);
        std::vector<eosio::checksum256> sh_commits;
        std::vector<std::vector<uint8_t>> enc_shares;
        shares_out.clear();
        for (uint32_t x = 1U; x <= 5U; ++x) {
            const r255::bytes32 xs = r255::u64_to_scalar_le(x);
            const r255::bytes32 term2 = r255::sc_mul_mod_l(a2, r255::sc_mul_mod_l(xs, xs));
            const r255::bytes32 term1 = r255::sc_mul_mod_l(a1, xs);
            const r255::bytes32 fx    = r255::sc_add_mod_l(a0_out, r255::sc_add_mod_l(term1, term2));
            sh_commits.push_back(make_share_commit_v3_test(x, fx));
            enc_shares.push_back(encode_enc_share_1148b_test(x, fx));
            shares_out.push_back(encode_recov_share_36b_test(x, fx));
        }

        const eosio::checksum256 ch = make_ticket_commit_v3_test(chip_id, seq, seed_cm);
        const std::string fstr = "frame_" + std::to_string(chip_id) + "_" + std::to_string(seq);
        const eosio::checksum256 fd = eosio::sha256(fstr.data(), static_cast<uint32_t>(fstr.size()));
        const eosio::checksum256 hd = make_ticket_hw_v3(test_chain_id, self, gen_acct, chip_id, seq, fd, ch);

        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        const uint64_t tid = cfg_tbl.get().next_ticket_id;

        eosio::test_env::set_auth(gen_acct, true);
        const eosio::checksum256 wrong_contract_hd = make_ticket_hw_v3(
            test_chain_id, "paradice.app"_n, gen_acct, chip_id, seq, fd, ch
        );
        eosio::check(expect_throws([&]() {
            con.committicket3(gen_acct, chip_id, seq, ch, sh_commits, enc_shares, {}, fd, stick.sign_digest(wrong_contract_hd));
        }), "wrong contract in ticket hw sig must fail");

        con.committicket3(gen_acct, chip_id, seq, ch, sh_commits, enc_shares, {}, fd, stick.sign_digest(hd));
        for (const auto& v : vals) {
            eosio::test_env::set_auth(v, true);
            con.ackticket(v, tid);
        }
        return tid;
    };

    r255::bytes32 a0_1{}, a0_1b{}, a0_2{}, a0_3{};
    std::vector<std::vector<uint8_t>> sh_1, sh_1b, sh_2, sh_3;
    const uint64_t tid1  = commit_and_ack(gen1, 1ULL, 1ULL, stick_a1, 100001ULL, 2001ULL, 3001ULL, a0_1,  sh_1);
    const uint64_t tid1b = commit_and_ack(gen1, 1ULL, 2ULL, stick_a1, 100002ULL, 2002ULL, 3002ULL, a0_1b, sh_1b);
    const uint64_t tid2  = commit_and_ack(gen2, 2ULL, 1ULL, stick_a2, 200001ULL, 4001ULL, 5001ULL, a0_2,  sh_2);
    const uint64_t tid3  = commit_and_ack(gen3, 3ULL, 1ULL, stick_b3, 300001ULL, 6001ULL, 7001ULL, a0_3,  sh_3);

    const eosio::checksum256 ctx_32b = eosio::sha256("paradice_hand_777_context", 25U);

    eosio::test_env::set_auth(gen1, true);
    eosio::check(expect_throws([&]() {
        con.revealticket(gen1, tid1, std::vector<uint8_t>(a0_1.begin(), a0_1.end()));
    }), "[SC-HIGH-04] revealticket on AVAILABLE ticket must revert");

    // [QRNG-06] assignbeacon WITHOUT prepaid utility credits MUST revert!
    eosio::test_env::set_auth(papp, true);
    eosio::check(expect_throws([&]() {
        con.assignbeacon(papp, 777ULL, {tid1, tid2, tid3}, ctx_32b);
    }), "[QRNG-06] assignbeacon without prepaid utility credits must revert");

    // Fund papp with 3 paid QRNG utility credits
    notify_qrng.on_spx_transfer(papp, self, eosio::asset(150000LL, qrandom_paradice::QRNG_SYMBOL), "buycred");

    eosio::check(expect_throws([&]() {
        con.assignbeacon(papp, 777ULL, {tid1, tid2}, ctx_32b);
    }), "assignbeacon < 3 tickets must fail");

    eosio::check(expect_throws([&]() {
        con.assignbeacon(papp, 777ULL, {tid1, tid1b, tid2}, ctx_32b);
    }), "assignbeacon duplicate owner must fail");

    // [QRNG-06] Cherry-picking gen1's newer ticket `tid1b` instead of oldest `tid1` OR permuting order MUST revert!
    eosio::check(expect_throws([&]() {
        con.assignbeacon(papp, 777ULL, {tid1b, tid2, tid3}, ctx_32b);
    }), "[QRNG-06] cherry-picking newer ticket tid1b over oldest tid1 must fail");
    eosio::check(expect_throws([&]() {
        con.assignbeacon(papp, 777ULL, {tid2, tid1, tid3}, ctx_32b);
    }), "[QRNG-06] permuting ticket_ids order must fail");

    con.assignbeacon(papp, 777ULL, {tid1, tid2, tid3}, ctx_32b);

    eosio::test_env::set_auth(gen1, true);
    con.revealticket(gen1, tid1, std::vector<uint8_t>(a0_1.begin(), a0_1.end()));
    eosio::test_env::set_auth(gen2, true);
    con.revealticket(gen2, tid2, std::vector<uint8_t>(a0_2.begin(), a0_2.end()));

    eosio::test_env::set_auth(papp, true);
    eosio::check(expect_throws([&]() {
        con.drawbeacon(papp, 777ULL, {tid1, tid2, tid3}, ctx_32b);
    }), "drawbeacon with unrevealed tid3 must fail");

    eosio::test_env::mock_now_sec() += qrandom_paradice::TICKET_AVAILABLE_TTL_SEC + 5U;

    // [QRNG-08] Late `revealticket` after `reveal_deadline` MUST revert so withholding generator cannot dodge quarantine!
    eosio::test_env::set_auth(gen3, true);
    eosio::check(expect_throws([&]() {
        con.revealticket(gen3, tid3, std::vector<uint8_t>(a0_3.begin(), a0_3.end()));
    }), "[QRNG-08] revealticket past reveal_deadline must revert");

    eosio::test_env::set_auth(vals[0], true);
    auto bad_sh0 = sh_3[0];
    bad_sh0[5] ^= 0x01U;
    eosio::check(expect_throws([&]() {
        con.recovticket(vals[0], 777ULL, tid3, {bad_sh0, sh_3[2], sh_3[4]});
    }), "tampered guardian share must fail Feldman VSS");

    eosio::check(expect_throws([&]() {
        con.recovticket(vals[0], 888ULL, tid3, {sh_3[0], sh_3[2], sh_3[4]});
    }), "[SC-HIGH-04] recovticket with mismatched context_id must revert");

    con.recovticket(vals[0], 777ULL, tid3, {sh_3[0], sh_3[2], sh_3[4]});

    {
        qrandom_paradice_contract::generators_table gens(self, self.value);
        eosio::check(gens.get(gen3.value).quarantined, "withholding generator must be auto-quarantined");
    }

    eosio::test_env::set_auth(papp, true);
    eosio::check(expect_throws([&]() {
        con.drawbeacon(papp, 777ULL, {tid1, tid2, tid3}, eosio::sha256("tampered", 8U));
    }), "drawbeacon mismatched context_32b must fail");

    eosio::test_env::clear_dispatched_actions();
    con.drawbeacon(papp, 777ULL, {tid1, tid2, tid3}, ctx_32b);

    // [QRNG-06] Verify `pendbeacons` row was erased (0 RAM leak)
    {
        qrandom_paradice_contract::pendbeacons_table pbs(self, papp.value);
        eosio::check(pbs.find(777ULL) == pbs.end(), "pendbeacons row must be erased after drawbeacon");
    }

    const eosio::checksum256 expected_beacon = qrandom_paradice::compute_qrng_beacon_v2(
        {eosio::checksum256(a0_1), eosio::checksum256(a0_2), eosio::checksum256(a0_3)},
        ctx_32b
    );

    qrandom_paradice_contract::beacons_table beacons(self, self.value);
    const auto& b_row = beacons.get(1ULL);
    eosio::check(b_row.beacon_digest == expected_beacon, "beacon_digest mismatch");
    eosio::check(b_row.generator_accounts.size() == 3U, "beacon generator_accounts size mismatch");

    eosio::check(eosio::test_env::dispatched_actions().size() == 1U, "evbeacon must be dispatched");
    eosio::check(eosio::test_env::dispatched_actions()[0U].account == self, "evbeacon account mismatch");
    eosio::check(eosio::test_env::dispatched_actions()[0U].act_name == "evbeacon"_n, "evbeacon act_name mismatch");

    eosio::check(expect_throws([&]() {
        con.drawbeacon(papp, 777ULL, {tid1, tid2, tid3}, ctx_32b);
    }), "re-drawing same beacon context must fail");
    eosio::check(expect_throws([&]() {
        con.drawbeacon(papp, 778ULL, {tid1, tid2, tid3}, ctx_32b);
    }), "reusing consumed beacon tickets must fail");
}

// ============================================================================
// 5. Exact 40/30/20/10 Conservation & Zero Unbacked Promotional Inflation
// ============================================================================
void test_40_30_20_10_conservation_and_inline_dispatch() {
    eosio::check(!eosio::test_env::allow_synthetic_sig_recovery(), "allow_synthetic_sig_recovery must be false");

    const eosio::name self   = "qrand.econ"_n;
    const eosio::name admin  = "spade.admin"_n;
    const eosio::name verif  = "spade.verif"_n;
    const eosio::name treas  = "spade.treas"_n;
    const eosio::name tok    = "quant.token"_n;
    const eosio::name papp   = "paradice.app"_n;
    const eosio::name g1     = "gen.econ111"_n;
    const eosio::name g2     = "gen.econ112"_n;
    const eosio::name v1     = "val.econ111"_n;
    const eosio::name v2     = "val.econ112"_n;
    const eosio::name promo_user = "promo.play"_n;
    const eosio::name player     = "alice.play"_n;
    const eosio::checksum256 cid = eosio::sha256("sp8de-econ-chain-id", 19U);

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_qrng(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();

    size_t callback_invocations = 0U;
    eosio::test_env::set_inline_dispatcher([&](const eosio::test_env::dispatched_action&) {
        ++callback_invocations;
    });

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 1U);
    con.setchainid(cid);

    eosio::test_env::set_auth("oracle111111"_n, true);
    eosio::check(expect_throws([&]() { con.setprice("oracle111111"_n, 50000000ULL); }), "setprice must throw");
    eosio::test_env::set_auth(admin, true);
    eosio::check(expect_throws([&]() { con.setfeesplit(4000U, 3000U, 1500U, 1500U, 5000U); }), "burn > 1000 bps must throw");
    eosio::check(expect_throws([&]() { con.setfeesplit(4000U, 3000U, 2000U, 1000U, 5000U); }), "direct setfeesplit must throw");
    eosio::check(expect_throws([&]() { con.queuefeespl(admin, 4000U, 3000U, 1500U, 1500U, 5000U, qrandom_paradice::MIN_ADMIN_TIMELOCK_SEC); }), "queued burn > 1000 bps must throw");
    con.queuefeespl(admin, 4000U, 3000U, 2000U, 1000U, 5000U, qrandom_paradice::MIN_ADMIN_TIMELOCK_SEC);
    {
        qrandom_paradice_contract::pendinggov_singleton pg_tbl(self, self.value);
        const uint64_t pid = pg_tbl.get().pending_id;
        eosio::check(expect_throws([&]() { con.execgov(admin, pid); }), "execgov before 48h timelock must throw");
        eosio::test_env::mock_now_sec() += qrandom_paradice::MIN_ADMIN_TIMELOCK_SEC;
        con.execgov(admin, pid);
    }

    {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.val_base_epoch_units = 0LL;
        cfg_tbl.set(cfg, self);
    }

    const auto st1 = EphemeralStickKey::generate("econ_stick_1");
    const auto st2 = EphemeralStickKey::generate("econ_stick_2");
    con.reggenerator(g1, 10ULL, st1.pub_r1, 5001U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS);
    con.reggenerator(g2, 20ULL, st2.pub_r1, 5002U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS);
    con.regvalidator(v1, 300U);
    con.regvalidator(v2, 100U);

    const std::vector<uint16_t> vals30(30U, 1234U);
    const std::vector<uint16_t> vals15(15U, 5678U);
    const eosio::checksum256 fd1 = eosio::sha256("econ_fd1", 8U);
    const eosio::checksum256 fd2 = eosio::sha256("econ_fd2", 8U);

    eosio::test_env::set_auth(g1, true);
    eosio::check(expect_throws([&]() {
        con.setrandom(g1, 1ULL, vals30, fd1, st2.sign_digest(
            qrandom_paradice::compute_batch_hw_digest_v2(cid, self, g1, 10ULL, 1ULL, vals30, fd1)
        ));
    }), "[SC-HIGH-01] setrandom with wrong P-256 sig must revert");

    // [HW-03] Wrong chain_id or wrong generator in batch signature MUST revert!
    eosio::check(expect_throws([&]() {
        con.setrandom(g1, 1ULL, vals30, fd1, st1.sign_digest(
            qrandom_paradice::compute_batch_hw_digest_v2(eosio::sha256("bad", 3U), self, g1, 10ULL, 1ULL, vals30, fd1)
        ));
    }), "[HW-03] wrong chain_id in batch sig must revert");

    con.setrandom(g1, 1ULL, vals30, fd1, st1.sign_digest(
        qrandom_paradice::compute_batch_hw_digest_v2(cid, self, g1, 10ULL, 1ULL, vals30, fd1)
    ));
    eosio::test_env::set_auth(g2, true);
    // Submit 10 values for 75%/25% g1/g2 split (30 vs 10 = 40 total values in pool)
    const std::vector<uint16_t> vals10(10U, 5678U);
    con.submitbatch(g2, 1ULL, vals10, fd2, st2.sign_digest(
        qrandom_paradice::compute_batch_hw_digest_v2(cid, self, g2, 20ULL, 1ULL, vals10, fd2)
    ));

    eosio::test_env::set_auth(verif, true);
    con.reportqual(g1, 1ULL, 10000U, fd1);
    eosio::check(expect_throws([&]() { con.reportqual(g1, 1ULL, 9500U, fd1); }), "stale epoch reportqual must throw");

    // [QRNG-03] `issuecred` unauthorized caller rejected; faucet starter credits work for draws WITHOUT inflating `epoch_fee_pool_units`!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth("attacker1111"_n, true);
    eosio::check(expect_throws([&]() {
        con.issuecred(promo_user, 5ULL, 3600U, "unauthorized faucet");
    }), "issuecred from unauthorized account must revert");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth("spade.faucet"_n, true);
    con.issuecred(promo_user, 5ULL, 3600U, "spade.faucet starter credits");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(promo_user, true);
    con.redeemcred(promo_user, 5ULL);
    {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        eosio::check(cfg_tbl.get().epoch_fee_pool_units == 0LL, "[QRNG-03] unbacked promo credits must accrue 0 epoch_fee_pool_units");
    }

    // Paid QRNG `buycred` (20 credits = 100.0000 QRNG = 1,000,000 units) -> retires 100% on use & accrues exact 1,000,000 units!
    notify_qrng.on_spx_transfer(player, self, eosio::asset(1000000LL, qrandom_paradice::QRNG_SYMBOL), "buycred");

    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(player, true);
    con.draw5(player, 42ULL);       // consumes 5 paid credits (retires 25.0000 QRNG + emits evdraw5)
    con.redeemcred(player, 15ULL);  // consumes 15 paid credits (retires 75.0000 QRNG) -> total_fee = 1,000,000 units!

    // Legacy 4,QRNG inflationary minting (`eosio.token::issue`) is permanently retired:
    // calling distribute() prior to migrated_to_qrc / single_token_spx_mode MUST revert fail-closed!
    eosio::test_env::clear_dispatched_actions();
    callback_invocations = 0U;
    eosio::test_env::set_auth(verif, true);
    eosio::check(expect_throws([&]() {
        con.distribute(1ULL);
    }), "legacy 4,QRNG inflationary distribute must revert fail-closed");
    eosio::check(callback_invocations == 0U && eosio::test_env::dispatched_actions().empty(),
                 "retired 4,QRNG distribute must emit zero issue actions");

    eosio::test_env::clear_inline_dispatcher();
}

void test_sc_med_01_02_04_qrandom_hardening() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700500000U;

    const eosio::name self   = "qrng.med5a4"_n;
    const eosio::name admin  = "spade.admin"_n;
    const eosio::name verif  = "spade.verif"_n;
    const eosio::name treas  = "spade.treas"_n;
    const eosio::name tok    = "quant.token"_n;
    const eosio::name spx    = "eosio.token"_n;
    const eosio::name papp   = "paradice.app"_n;
    const eosio::name faucet = "spade.faucet"_n;
    const eosio::name g1     = "gen.med111"_n;
    const eosio::name g2     = "gen.med112"_n;

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify(self, spx);

    // [QRNG-10] `syncschedprc` BEFORE `initconfig` MUST revert!
    eosio::test_env::set_auth(admin, true);
    eosio::check(expect_throws([&]() {
        con.syncschedprc(admin);
    }), "[QRNG-10] syncschedprc before initconfig must revert");

    con.initconfig(admin, verif, treas, tok, papp, 0U);

    eosio::check(expect_throws([&]() {
        con.initconfig(admin, verif, treas, tok, papp, 0U);
    }), "double initconfig must revert");

    con.setpause(true);
    {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        eosio::check(cfg_tbl.get().paused, "setpause(true) must apply immediately");
    }
    con.setpause(false);

    const eosio::checksum256 cid = eosio::sha256("med_chain_id", 12U);
    con.setchainid(cid);
    eosio::check(expect_throws([&]() { con.setchainid(eosio::sha256("other", 5U)); }), "second setchainid must revert");

    eosio::check(expect_throws([&]() { con.setfaucet(faucet); }), "direct setfaucet must revert");
    eosio::check(expect_throws([&]() {
        con.setpricecfg(0U, eosio::asset(20000LL, qrandom_paradice::QRNG_SYMBOL), 1024U);
    }), "direct setpricecfg must revert");
    eosio::check(expect_throws([&]() {
        con.queuefaucet(admin, faucet, qrandom_paradice::MIN_ADMIN_TIMELOCK_SEC - 1U);
    }), "timelock < 48h must revert");

    con.queuefaucet(admin, faucet, qrandom_paradice::MIN_ADMIN_TIMELOCK_SEC);
    {
        qrandom_paradice_contract::pendinggov_singleton pg_tbl(self, self.value);
        const uint64_t pid = pg_tbl.get().pending_id;
        eosio::check(expect_throws([&]() { con.execgov(admin, pid); }), "pre-unlock execgov must revert");
        con.cancelgov(admin, pid);
        eosio::check(!pg_tbl.exists(), "cancelgov must remove pending proposal");
    }
    con.queuefaucet(admin, faucet, qrandom_paradice::MIN_ADMIN_TIMELOCK_SEC);
    {
        qrandom_paradice_contract::pendinggov_singleton pg_tbl(self, self.value);
        const uint64_t pid = pg_tbl.get().pending_id;
        eosio::test_env::mock_now_sec() += qrandom_paradice::MIN_ADMIN_TIMELOCK_SEC;
        con.execgov(admin, pid);
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        eosio::check(cfg_tbl.get().faucet_account == faucet, "execgov must apply faucet_account");
    }

    eosio::test_env::set_auth(g1, true);
    eosio::check(expect_throws([&]() {
        notify.on_spx_transfer(g1, self, eosio::asset(9999LL, qrandom_paradice::SPX_SYMBOL), "gen_stake");
    }), "dust escrow < 1.0000 SPX must revert");
    notify.on_spx_transfer(g1, self, eosio::asset(10000LL, qrandom_paradice::SPX_SYMBOL), "gen_stake");

    eosio::test_env::set_auth(admin, true);
    const auto k1 = EphemeralStickKey::generate("med_k1");
    const auto k2 = EphemeralStickKey::generate("med_k2");
    con.reggenerator(g1, 901ULL, k1.pub_r1, 8001U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS);
    eosio::check(expect_throws([&]() {
        con.reggenerator(g2, 901ULL, k2.pub_r1, 8002U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS);
    }), "duplicate chip_id via secondary index must revert");
    eosio::check(expect_throws([&]() {
        con.reggenerator(g2, 902ULL, k1.pub_r1, 8002U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS);
    }), "duplicate pubkey via secondary index must revert");
}

void test_5a4_iter2_prunetickets_prunepool_and_byserial() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700700000U;

    const eosio::name self  = "qrng.i2test"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name verif = "spade.verif"_n;
    const eosio::name treas = "spade.treas"_n;
    const eosio::name tok   = "quant.token"_n;
    const eosio::name papp  = "paradice.app"_n;
    const eosio::name g1    = "gen.i2a11111"_n;
    const eosio::name g2    = "gen.i2a11112"_n;
    const eosio::name g3    = "gen.i2a11113"_n;
    const eosio::name g4    = "gen.i2a11114"_n;
    const std::array<eosio::name, 5> vals = {
        "val.i2a11111"_n, "val.i2a11112"_n, "val.i2a11113"_n, "val.i2a11114"_n, "val.i2a11115"_n
    };

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_qrng(self, tok);
    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 1U);
    const eosio::checksum256 cid = eosio::sha256("qrng-i2-chain", 13U);
    con.setchainid(cid);

    const auto k1 = EphemeralStickKey::generate("qrng_i2_k1");
    const auto k2 = EphemeralStickKey::generate("qrng_i2_k2");
    const auto k3 = EphemeralStickKey::generate("qrng_i2_k3");
    const auto k4 = EphemeralStickKey::generate("qrng_i2_k4");

    con.reggenerator(g1, 911ULL, k1.pub_r1, 9101U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS);
    con.reggenerator(g2, 912ULL, k2.pub_r1, 9102U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS);
    con.reggenerator(g3, 913ULL, k3.pub_r1, 9103U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS);

    eosio::check(expect_throws([&]() {
        con.reggenerator(g4, 914ULL, k4.pub_r1, 9101U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS);
    }), "[SC-MED-01] duplicate device_serial via byserial must revert");

    for (const auto& v : vals) {
        con.regvalidator(v, 10U);
    }

    {
        eosio::test_env::set_auth(g1, true);
        const std::vector<uint16_t> batch_vals = {11U, 22U, 33U, 44U};
        const eosio::checksum256 fd = eosio::sha256("i2_pool_fd", 10U);
        con.submitbatch(g1, 1ULL, batch_vals, fd, k1.sign_digest(
            qrandom_paradice::compute_batch_hw_digest_v2(cid, self, g1, 911ULL, 1ULL, batch_vals, fd)
        ));

        qrandom_paradice_contract::randpool_table pool(self, self.value);
        for (uint64_t pid = 2ULL; pid <= 4ULL; ++pid) {
            pool.modify(pool.find(pid), self, [&](auto& row) { row.consumed = true; });
        }
        eosio::test_env::set_auth(papp, true);
        con.prunepool(papp, 10U);
        eosio::check(pool.find(1ULL) != pool.end() && !pool.get(1ULL).consumed, "unconsumed pool_id 1 must survive prunepool");
        eosio::check(pool.find(2ULL) == pool.end() && pool.find(4ULL) == pool.end(), "consumed rows behind unconsumed head must prune via byconsumed");
    }

    auto commit_vss_ticket = [&](eosio::name gen, uint64_t chip_id, uint64_t seq, const EphemeralStickKey& sk,
                                 uint64_t s0, r255::bytes32& a0_out, std::vector<std::vector<uint8_t>>& sh_out) -> uint64_t {
        a0_out = r255::u64_to_scalar_le(s0);
        const r255::bytes32 a1 = r255::u64_to_scalar_le(s0 + 111ULL);
        const r255::bytes32 a2 = r255::u64_to_scalar_le(s0 + 222ULL);
        const eosio::checksum256 seed_cm = make_seed_commit_v3_test(a0_out);
        std::vector<eosio::checksum256> sh_commits;
        std::vector<std::vector<uint8_t>> enc_shares;
        sh_out.clear();
        for (uint32_t x = 1U; x <= 5U; ++x) {
            const r255::bytes32 xs = r255::u64_to_scalar_le(x);
            const r255::bytes32 fx = r255::sc_add_mod_l(
                a0_out, r255::sc_add_mod_l(r255::sc_mul_mod_l(a1, xs), r255::sc_mul_mod_l(a2, r255::sc_mul_mod_l(xs, xs)))
            );
            sh_commits.push_back(make_share_commit_v3_test(x, fx));
            enc_shares.push_back(encode_enc_share_1148b_test(x, fx));
            sh_out.push_back(encode_recov_share_36b_test(x, fx));
        }
        const eosio::checksum256 ch = make_ticket_commit_v3_test(chip_id, seq, seed_cm);
        const eosio::checksum256 fd = eosio::sha256("i2_tk_fd", 8U);
        const eosio::checksum256 hd = make_ticket_hw_v3(cid, self, gen, chip_id, seq, fd, ch);
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        const uint64_t tid = cfg_tbl.get().next_ticket_id;
        eosio::test_env::set_auth(gen, true);
        con.committicket3(gen, chip_id, seq, ch, sh_commits, enc_shares, {}, fd, sk.sign_digest(hd));
        for (const auto& v : vals) {
            eosio::test_env::set_auth(v, true);
            con.ackticket(v, tid);
        }
        return tid;
    };

    r255::bytes32 a0_1{}, a0_2{}, a0_3{};
    std::vector<std::vector<uint8_t>> sh_1, sh_2, sh_3;
    const uint64_t tid1 = commit_vss_ticket(g1, 911ULL, 10ULL, k1, 50001ULL, a0_1, sh_1);
    const uint64_t tid2 = commit_vss_ticket(g2, 912ULL, 10ULL, k2, 50002ULL, a0_2, sh_2);
    const uint64_t tid3 = commit_vss_ticket(g3, 913ULL, 10ULL, k3, 50003ULL, a0_3, sh_3);

    // Also seed 300 newer AVAILABLE rows after tid1..tid3 AND 300 recent unconsumed REVEALED rows to prove 0 256-row scan deadlock!
    {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        qrandom_paradice_contract::entropytickets_table tks(self, self.value);
        for (uint64_t k = 100ULL; k < 400ULL; ++k) {
            tks.emplace(self, [&](auto& row) {
                row.ticket_id         = k;
                row.generator_account = g1;
                row.chip_id           = 911ULL;
                row.seq_num           = k;
                row.status            = static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::AVAILABLE);
                row.committed_at      = eosio::time_point_sec(eosio::test_env::mock_now_sec());
                row.reveal_deadline   = eosio::time_point_sec(eosio::test_env::mock_now_sec() + 2U * qrandom_paradice::TICKET_AVAILABLE_TTL_SEC);
            });
        }
        cfg.next_ticket_id = 400ULL;
        cfg_tbl.set(cfg, self);
    }

    notify_qrng.on_spx_transfer(papp, self, eosio::asset(150000LL, qrandom_paradice::QRNG_SYMBOL), "buycred");
    const eosio::checksum256 ctx_32b = eosio::sha256("i2_qrng_ctx", 11U);
    eosio::test_env::set_auth(papp, true);
    con.assignbeacon(papp, 888ULL, {tid1, tid2, tid3}, ctx_32b);

    eosio::test_env::set_auth(g1, true);
    con.revealticket(g1, tid1, std::vector<uint8_t>(a0_1.begin(), a0_1.end()));
    eosio::test_env::set_auth(g2, true);
    con.revealticket(g2, tid2, std::vector<uint8_t>(a0_2.begin(), a0_2.end()));

    eosio::test_env::mock_now_sec() += qrandom_paradice::TICKET_AVAILABLE_TTL_SEC + 5U;
    eosio::test_env::set_auth(vals[0], true);
    con.recovticket(vals[0], 888ULL, tid3, {sh_3[0], sh_3[2], sh_3[4]});

    eosio::test_env::set_auth(papp, true);
    eosio::check(expect_throws([&]() {
        con.prunetickets(papp, 10U);
    }), "[SC-MED-02] prunetickets must NOT prune unconsumed REVEALED or SLASHED_NONREVEAL tickets before drawbeacon");

    con.drawbeacon(papp, 888ULL, {tid1, tid2, tid3}, ctx_32b);
    con.prunetickets(papp, 10U);
    {
        qrandom_paradice_contract::entropytickets_table tks(self, self.value);
        eosio::check(tks.find(tid1) == tks.end() && tks.find(tid2) == tks.end() && tks.find(tid3) == tks.end(),
                     "[SC-MED-01/02] prunetickets via bystatus must erase consumed REVEALED and SLASHED_NONREVEAL tickets");
        eosio::check(tks.find(100ULL) != tks.end(), "AVAILABLE tickets within retention must remain unpruned");
    }
}

void test_phase6a_reggenhw2_self_service_enclave_bind() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700900000U;

    const eosio::name self   = "qrandom.para"_n;
    const eosio::name admin  = "spade.admin"_n;
    const eosio::name verif  = "spade.verif"_n;
    const eosio::name treas  = "spade.treas"_n;
    const eosio::name tok    = "quant.token"_n;
    const eosio::name spx    = "eosio.token"_n;
    const eosio::name papp   = "paradice.app"_n;
    const eosio::name gen54  = "genqcicada54"_n;
    const eosio::name genb2  = "genqcicadab2"_n;
    const eosio::name rogue  = "genrogue6a11"_n;
    const eosio::checksum256 cid = eosio::sha256("sp8de-phase6a-testnet-chain", 27U);

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_spx(self, spx);
    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 0U);
    con.setchainid(cid);

    const auto stick_554  = EphemeralStickKey::generate("qcicada_otp_0x51_only_554");
    const auto encl_554   = EphemeralStickKey::generate("host_enclave_p256_gen54");
    const auto stick_b2   = EphemeralStickKey::generate("qcicada_batch_b_0x51_777");
    const auto encl_b2    = EphemeralStickKey::generate("host_enclave_p256_genb2");
    const auto rogue_encl = EphemeralStickKey::generate("attacker_rogue_enclave_key");
    const auto devreg_ca  = EphemeralStickKey::generate("sp8de_devreg_protocol_ca_v2");

    const uint64_t batch_no_ca = 601ULL;
    const uint64_t batch_a_6a  = 602ULL;
    const uint64_t batch_b_6a  = 603ULL;
    const uint32_t ser_554     = 554U;
    const uint32_t ser_777     = 777U;

    const auto leaf_554_noca = qrandom_paradice::compute_hwbatch_leaf_v1(
        batch_no_ca, ser_554, 1U, 0U, stick_554.raw_xy_64b
    );
    const auto leaf_554 = qrandom_paradice::compute_hwbatch_leaf_v1(
        batch_a_6a, ser_554, 1U, 0U, stick_554.raw_xy_64b
    );
    const auto leaf_dummy = eosio::sha256("batch_a_sibling_leaf", 20U);
    const auto root_a_6a  = hash_sorted_pair(leaf_554, leaf_dummy);

    con.pubhwbatch(batch_no_ca, 1U, leaf_554_noca, eosio::public_key{}, 2U, true, "Tier1 No CA");
    con.pubhwbatch(batch_a_6a,  1U, root_a_6a, devreg_ca.pub_r1, 4U, true, "Tier1 Batch-A + DevReg CA");
    con.pubhwbatch(batch_b_6a,  2U, eosio::checksum256{}, devreg_ca.pub_r1, 4U, true, "Tier2 Batch-B + DevReg CA");

    for (const auto& acct : {gen54, genb2, rogue}) {
        notify_spx.on_spx_transfer(
            acct, self, eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake"
        );
    }

    const auto qc51_frame = make_qc51_frame(1U);
    const eosio::checksum256 qc51_dig = eosio::sha256(reinterpret_cast<const char*>(qc51_frame.data()), 32U);
    const eosio::signature qc51_sig   = stick_554.sign_digest(qc51_dig);

    const auto nonce_554 = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("n_554_6a", 8U));
    const auto voucher_554 = qrandom_paradice::compute_enclave_voucher_digest_v1(
        cid, self, gen54, ser_554, stick_554.pub_r1, encl_554.pub_r1
    );
    const auto encl_bind_554 = qrandom_paradice::compute_qrng_enclave_bind_digest_v1(
        cid, self, gen54, 554ULL, ser_554, stick_554.pub_r1, nonce_554, qc51_dig
    );

    eosio::test_env::set_auth(gen54, true);

    eosio::check(expect_throws([&]() {
        con.reggenhw2(
            gen54, batch_no_ca, 554ULL, encl_554.pub_r1, stick_554.raw_xy_64b,
            ser_554, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
            nonce_554, {}, eosio::signature{}, qc51_frame, qc51_sig,
            devreg_ca.sign_digest(voucher_554), encl_554.sign_digest(encl_bind_554)
        );
    }), "reggenhw2 must reject hwbatch lacking ca_v2_pubkey");

    eosio::test_env::set_auth(rogue, true);
    const auto rogue_encl_bind = qrandom_paradice::compute_qrng_enclave_bind_digest_v1(
        cid, self, rogue, 554ULL, ser_554, stick_554.pub_r1, nonce_554, qc51_dig
    );
    eosio::check(expect_throws([&]() {
        con.reggenhw2(
            rogue, batch_a_6a, 554ULL, rogue_encl.pub_r1, stick_554.raw_xy_64b,
            ser_554, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
            nonce_554, {leaf_dummy}, eosio::signature{}, qc51_frame, qc51_sig,
            rogue_encl.sign_digest(voucher_554), rogue_encl.sign_digest(rogue_encl_bind)
        );
    }), "forged DevReg enclave voucher must be rejected");

    eosio::test_env::set_auth(gen54, true);
    {
        std::vector<uint8_t> low_ent(32U, 0x42U);
        const auto low_dig = eosio::sha256(reinterpret_cast<const char*>(low_ent.data()), 32U);
        const auto low_bind = qrandom_paradice::compute_qrng_enclave_bind_digest_v1(
            cid, self, gen54, 554ULL, ser_554, stick_554.pub_r1, nonce_554, low_dig
        );
        eosio::check(expect_throws([&]() {
            con.reggenhw2(
                gen54, batch_a_6a, 554ULL, encl_554.pub_r1, stick_554.raw_xy_64b,
                ser_554, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
                nonce_554, {leaf_dummy}, eosio::signature{}, low_ent, stick_554.sign_digest(low_dig),
                devreg_ca.sign_digest(voucher_554), encl_554.sign_digest(low_bind)
            );
        }), "degenerate 0x51 frame must be rejected");
    }

    // Positive 1: Self-service Tier-1 Batch-A registration via `reggenhw2`
    con.reggenhw2(
        gen54, batch_a_6a, 554ULL, encl_554.pub_r1, stick_554.raw_xy_64b,
        ser_554, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
        nonce_554, {leaf_dummy}, eosio::signature{}, qc51_frame, qc51_sig,
        devreg_ca.sign_digest(voucher_554), encl_554.sign_digest(encl_bind_554)
    );
    {
        qrandom_paradice_contract::generators_table gens(self, self.value);
        qrandom_paradice_contract::gensticks_table sticks(self, self.value);
        const auto& g = gens.get(gen54.value);
        const auto& s = sticks.get(gen54.value);
        eosio::check(g.device_pubkey == encl_554.pub_r1, "generators.device_pubkey must equal enclave_pubkey");
        eosio::check(s.stick_pubkey_r1 == stick_554.pub_r1, "gensticks.stick_pubkey_r1 must bind physical stick");
        eosio::check(s.stick_attest_mode == qrandom_paradice::STICK_ATTEST_ENCLAVE_BOUND, "must be STICK_ATTEST_ENCLAVE_BOUND");
    }

    // [HW-01] Unplugged-stick attack: enclave-bound generator calling `submitbatch` WITHOUT live 0x51 stick co-sig MUST REVERT!
    const std::vector<uint16_t> qvals = {101U, 202U, 303U, 404U};
    const eosio::checksum256 batch_fd = eosio::sha256("live_stream_554_1", 17U);
    eosio::check(expect_throws([&]() {
        con.submitbatch(gen54, 1ULL, qvals, batch_fd, encl_554.sign_digest(
            qrandom_paradice::compute_batch_hw_digest_v2(cid, self, gen54, 554ULL, 1ULL, qvals, batch_fd)
        ));
    }), "[HW-01] enclave-bound generator calling submitbatch without stick co-signature must revert");

    // [HW-01] `submitbatch2` with fresh live 0x51 stick co-signature + enclave batch signature SUCCEEDS!
    const auto sub_qc51 = make_qc51_frame(2U);
    const auto sub_fd   = eosio::sha256(reinterpret_cast<const char*>(sub_qc51.data()), 32U);
    con.submitbatch2(
        gen54, 1ULL, qvals, sub_qc51,
        stick_554.sign_digest(sub_fd),
        encl_554.sign_digest(qrandom_paradice::compute_batch_hw_digest_v2(cid, self, gen54, 554ULL, 1ULL, qvals, sub_fd))
    );

    // Replaying `sub_qc51` in a second `submitbatch2` -> REJECTED!
    eosio::check(expect_throws([&]() {
        con.submitbatch2(
            gen54, 2ULL, qvals, sub_qc51,
            stick_554.sign_digest(sub_fd),
            encl_554.sign_digest(qrandom_paradice::compute_batch_hw_digest_v2(cid, self, gen54, 554ULL, 2ULL, qvals, sub_fd))
        );
    }), "replayed 0x51 frame in submitbatch2 must revert");

    // Replaying `qc51_frame` on a second stick/account -> REJECTED by `usedqc51` `bydigest`!
    eosio::test_env::set_auth(genb2, true);
    const auto cert_777 = qrandom_paradice::pack_hbbi_cert_72b(1U, 1U, ser_777, stick_b2.raw_xy_64b);
    const auto cert_777_dig = r255::compute_hbbi_hw_cert_digest_v2(cid, self, genb2, cert_777);
    const auto nonce_777 = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("n_777_6a", 8U));
    const auto voucher_777 = qrandom_paradice::compute_enclave_voucher_digest_v1(
        cid, self, genb2, ser_777, stick_b2.pub_r1, encl_b2.pub_r1
    );
    const auto replay_bind_777 = qrandom_paradice::compute_qrng_enclave_bind_digest_v1(
        cid, self, genb2, 777ULL, ser_777, stick_b2.pub_r1, nonce_777, qc51_dig
    );
    eosio::check(expect_throws([&]() {
        con.reggenhw2(
            genb2, batch_b_6a, 777ULL, encl_b2.pub_r1, stick_b2.raw_xy_64b,
            ser_777, 1U, 1U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
            nonce_777, {}, devreg_ca.sign_digest(cert_777_dig),
            qc51_frame, stick_b2.sign_digest(qc51_dig),
            devreg_ca.sign_digest(voucher_777), encl_b2.sign_digest(replay_bind_777)
        );
    }), "replayed qc51_frame_32b across devices must be rejected");

    // Fresh 0x51 frame on Tier-2 Batch-B stick (`ser_777`) -> ACCEPTED + `submitbatch2`!
    const auto qc51_b2 = make_qc51_frame(3U);
    const auto qc51_b2_dig = eosio::sha256(reinterpret_cast<const char*>(qc51_b2.data()), 32U);
    const auto bind_b2 = qrandom_paradice::compute_qrng_enclave_bind_digest_v1(
        cid, self, genb2, 777ULL, ser_777, stick_b2.pub_r1, nonce_777, qc51_b2_dig
    );
    con.reggenhw2(
        genb2, batch_b_6a, 777ULL, encl_b2.pub_r1, stick_b2.raw_xy_64b,
        ser_777, 1U, 1U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
        nonce_777, {}, devreg_ca.sign_digest(cert_777_dig),
        qc51_b2, stick_b2.sign_digest(qc51_b2_dig),
        devreg_ca.sign_digest(voucher_777), encl_b2.sign_digest(bind_b2)
    );
    const auto sub_b2 = make_qc51_frame(4U);
    const auto sub_b2_fd = eosio::sha256(reinterpret_cast<const char*>(sub_b2.data()), 32U);
    con.submitbatch2(
        genb2, 1ULL, qvals, sub_b2,
        stick_b2.sign_digest(sub_b2_fd),
        encl_b2.sign_digest(qrandom_paradice::compute_batch_hw_digest_v2(cid, self, genb2, 777ULL, 1ULL, qvals, sub_b2_fd))
    );
}

// ============================================================================
// 7. C-02, C-05 & QRNG-04 Closure: Hardened `rekeygen` + Live `buycred` Burn-on-Use
// ============================================================================
void test_c02_c05_rekeygen_24h_cooldown_and_buycred_burn_on_use() {
    eosio::check(!eosio::test_env::allow_synthetic_sig_recovery(), "allow_synthetic_sig_recovery must be false");

    const eosio::name self   = "qrand.c02"_n;
    const eosio::name admin  = "spade.admin"_n;
    const eosio::name verif  = "spade.verif"_n;
    const eosio::name treas  = "spade.treas"_n;
    const eosio::name tok    = "quant.token"_n;
    const eosio::name spxtok = "eosio.token"_n;
    const eosio::name papp   = "paradice.app"_n;
    const eosio::name gen1   = "gen.c02a"_n;
    const eosio::name val1   = "val.c02a"_n;
    const eosio::name buyer1 = "alice.cred"_n;
    const eosio::name buyer2 = "bob.cred"_n;

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_qrng(self, tok);
    qrandom_paradice_contract notify_spx(self, spxtok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::clear_dispatched_actions();

    const eosio::checksum256 cid = eosio::sha256("SP8DE_C02_C05_CHAIN_ID", 22U);
    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 1U);
    con.setchainid(cid);

    {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.val_base_epoch_units = 0LL;
        cfg_tbl.set(cfg, self);
    }

    const auto stick_hw  = EphemeralStickKey::generate("c02_physical_stick_otp");
    const auto encl_v1   = EphemeralStickKey::generate("c02_encl_v1");
    const auto encl_v2   = EphemeralStickKey::generate("c02_encl_v2");
    const auto encl_v3   = EphemeralStickKey::generate("c02_encl_v3");
    const auto rogue_sw  = EphemeralStickKey::generate("c02_rogue_software_key");
    const auto devreg_ca = EphemeralStickKey::generate("c02_devreg_ca_v2");
    const uint64_t batch_id = 900ULL;
    const uint32_t ser      = 9001U;

    const auto leaf_hw = qrandom_paradice::compute_hwbatch_leaf_v1(batch_id, ser, 1U, 0U, stick_hw.raw_xy_64b);
    const auto leaf_sib = eosio::sha256("c02_sib", 7U);
    con.pubhwbatch(batch_id, 1U, hash_sorted_pair(leaf_hw, leaf_sib), devreg_ca.pub_r1, 4U, true, "C02 Batch-A + DevReg CA");
    con.regvalidator(val1, 100U);

    notify_spx.on_spx_transfer(
        gen1, self, eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake"
    );

    // Enroll gen1 with physical stick `stick_hw` + host enclave `encl_v1`
    eosio::test_env::set_auth(gen1, true);
    {
        const auto f0   = make_qc51_frame(10U);
        const auto fd0  = eosio::sha256(reinterpret_cast<const char*>(f0.data()), 32U);
        const auto n0   = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("c02_n0", 6U));
        const auto vch0 = qrandom_paradice::compute_enclave_voucher_digest_v1(cid, self, gen1, ser, stick_hw.pub_r1, encl_v1.pub_r1);
        const auto bnd0 = qrandom_paradice::compute_qrng_enclave_bind_digest_v1(cid, self, gen1, 901ULL, ser, stick_hw.pub_r1, n0, fd0);
        con.reggenhw2(
            gen1, batch_id, 901ULL, encl_v1.pub_r1, stick_hw.raw_xy_64b,
            ser, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
            n0, {leaf_sib}, eosio::signature{}, f0, stick_hw.sign_digest(fd0),
            devreg_ca.sign_digest(vch0), encl_v1.sign_digest(bnd0)
        );
    }

    // --- Part A: [QRNG-04] `rekeygen` requires BOTH physical stick 0x51 sig AND DevReg CA voucher + 24h cooldown ---
    const eosio::checksum256 rk_n1 = eosio::sha256("rk_nonce_1", 10U);
    const eosio::checksum256 rk_n2 = eosio::sha256("rk_nonce_2", 10U);
    const auto rk_f1  = make_qc51_frame(11U);
    const auto rk_fd1 = eosio::sha256(reinterpret_cast<const char*>(rk_f1.data()), 32U);
    const auto vch_v2 = qrandom_paradice::compute_enclave_voucher_digest_v1(cid, self, gen1, ser, stick_hw.pub_r1, encl_v2.pub_r1);
    const auto pop_v2 = qrandom_paradice::compute_rekeygen_pop_digest_v2(cid, self, gen1, ser, stick_hw.pub_r1, rk_n1, rk_fd1);

    // 1. Compromised host `@active` tries to rotate to `rogue_sw` WITHOUT physical stick 0x51 sig -> REJECTED!
    eosio::check(expect_throws([&]() {
        const auto vch_rogue = qrandom_paradice::compute_enclave_voucher_digest_v1(cid, self, gen1, ser, stick_hw.pub_r1, rogue_sw.pub_r1);
        const auto pop_rogue = qrandom_paradice::compute_rekeygen_pop_digest_v2(cid, self, gen1, ser, stick_hw.pub_r1, rk_n1, rk_fd1);
        con.rekeygen(
            gen1, rogue_sw.pub_r1, rk_n1, rk_f1,
            encl_v1.sign_digest(rk_fd1), // signed by old enclave instead of physical stick!
            devreg_ca.sign_digest(vch_rogue),
            rogue_sw.sign_digest(pop_rogue)
        );
    }), "[QRNG-04] rekeygen without physical QCicada stick 0x51 signature must revert");

    // 2. Forged DevReg voucher on `rekeygen` -> REJECTED!
    eosio::check(expect_throws([&]() {
        con.rekeygen(
            gen1, encl_v2.pub_r1, rk_n1, rk_f1,
            stick_hw.sign_digest(rk_fd1),
            rogue_sw.sign_digest(vch_v2), // forged CA voucher!
            encl_v2.sign_digest(pop_v2)
        );
    }), "[QRNG-04] rekeygen without genuine DevReg CA voucher must revert");

    // 3. Valid rotation `encl_v1 -> encl_v2` succeeds!
    const uint32_t t0 = eosio::test_env::mock_now_sec();
    con.rekeygen(
        gen1, encl_v2.pub_r1, rk_n1, rk_f1,
        stick_hw.sign_digest(rk_fd1),
        devreg_ca.sign_digest(vch_v2),
        encl_v2.sign_digest(pop_v2)
    );
    {
        qrandom_paradice_contract::generators_table gens(self, self.value);
        qrandom_paradice_contract::gensticks_table sticks(self, self.value);
        eosio::check(gens.get(gen1.value).device_pubkey == encl_v2.pub_r1, "device_pubkey not updated to encl_v2");
        eosio::check(sticks.get(gen1.value).stick_pubkey_r1 == stick_hw.pub_r1, "stick_pubkey_r1 must remain immutable");
    }

    // 4. Immediate / +86,399s rotation -> REJECTED by 24h cooldown!
    const auto rk_f2  = make_qc51_frame(12U);
    const auto rk_fd2 = eosio::sha256(reinterpret_cast<const char*>(rk_f2.data()), 32U);
    const auto vch_v3 = qrandom_paradice::compute_enclave_voucher_digest_v1(cid, self, gen1, ser, stick_hw.pub_r1, encl_v3.pub_r1);
    const auto pop_v3 = qrandom_paradice::compute_rekeygen_pop_digest_v2(cid, self, gen1, ser, stick_hw.pub_r1, rk_n2, rk_fd2);

    eosio::test_env::mock_now_sec() = t0 + qrandom_paradice_contract::MIN_REKEYGEN_COOLDOWN_SEC - 1U;
    eosio::check(expect_throws([&]() {
        con.rekeygen(
            gen1, encl_v3.pub_r1, rk_n2, rk_f2,
            stick_hw.sign_digest(rk_fd2), devreg_ca.sign_digest(vch_v3), encl_v3.sign_digest(pop_v3)
        );
    }), "rekeygen at +86399s must revert");

    // 5. Replaying `rk_f1` after 24h cooldown -> REJECTED!
    eosio::test_env::mock_now_sec() = t0 + qrandom_paradice_contract::MIN_REKEYGEN_COOLDOWN_SEC;
    eosio::check(expect_throws([&]() {
        const auto pop_replay = qrandom_paradice::compute_rekeygen_pop_digest_v2(cid, self, gen1, ser, stick_hw.pub_r1, rk_n2, rk_fd1);
        con.rekeygen(
            gen1, encl_v3.pub_r1, rk_n2, rk_f1,
            stick_hw.sign_digest(rk_fd1), devreg_ca.sign_digest(vch_v3), encl_v3.sign_digest(pop_replay)
        );
    }), "[QRNG-04] replayed 0x51 frame in rekeygen must revert");

    // 6. Rotation at exact +86,400s with fresh `rk_f2` -> SUCCEEDS!
    con.rekeygen(
        gen1, encl_v3.pub_r1, rk_n2, rk_f2,
        stick_hw.sign_digest(rk_fd2), devreg_ca.sign_digest(vch_v3), encl_v3.sign_digest(pop_v3)
    );

    const std::vector<uint16_t> qv30(30U, 4242U);
    const auto sub_f  = make_qc51_frame(13U);
    const auto sub_fd = eosio::sha256(reinterpret_cast<const char*>(sub_f.data()), 32U);
    con.submitbatch2(
        gen1, 1ULL, qv30, sub_f,
        stick_hw.sign_digest(sub_fd),
        encl_v3.sign_digest(qrandom_paradice::compute_batch_hw_digest_v2(cid, self, gen1, 901ULL, 1ULL, qv30, sub_fd))
    );

    // --- Part B: C-02 & C-05 Live `buycred` Burn-on-Use Accounting (QRNG & SPX) ---
    eosio::check(expect_throws([&]() {
        notify_qrng.on_spx_transfer(buyer1, self, eosio::asset(75000LL, qrandom_paradice::QRNG_SYMBOL), "buycred");
    }), "non-multiple buycred transfer must revert");

    notify_qrng.on_spx_transfer(buyer1, self, eosio::asset(1000000LL, qrandom_paradice::QRNG_SYMBOL), "buycred");
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(buyer1, true);
    con.draw5(buyer1, 501ULL);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(papp, true);
    con.consumecred(papp, buyer1, 15ULL, 502ULL);

    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(verif, true);
    eosio::check(expect_throws([&]() {
        con.distribute(1ULL);
    }), "retired legacy 4,QRNG distribute must revert without issuing tokens");
    eosio::check(eosio::test_env::dispatched_actions().empty(), "zero issue actions permitted in retired 4,QRNG path");

    const int64_t pool_before_spx = qrandom_paradice_contract::config_singleton(self, self.value).get().epoch_fee_pool_units;
    notify_spx.on_spx_transfer(buyer2, self, eosio::asset(500000LL, qrandom_paradice::SPX_SYMBOL), "cred_escrow");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(papp, true);
    con.buycred(papp, buyer2, 10ULL);
    eosio::test_env::clear_dispatched_actions();
    con.consumecred(papp, buyer2, 10ULL, 601ULL);
    {
        qrandom_paradice_contract::credledger_table cled(self, self.value);
        eosio::check(cled.get(buyer2.value).burned_spx_on_use_units == 100000LL, "20% (10.0000 SPX) burned on use");
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        eosio::check(cfg_tbl.get().epoch_fee_pool_units == pool_before_spx, "[QRNG-03] SPX credits must not mint unbacked QRNG");
    }
}

// ============================================================================
// 8. Wave R1 Comprehensive Exploit Regression Suite (`QRNG-03..10`, `HW-01`, `HW-03`)
// ============================================================================
void test_redteam_wave_r1_qrng_03_to_10_and_hw_01_03() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1710000000U;

    const eosio::name self    = "qrand.r1wav"_n;
    const eosio::name admin   = "spade.admin"_n;
    const eosio::name verif   = "spade.verif"_n;
    const eosio::name treas   = "spade.treas"_n;
    const eosio::name faucet  = "spade.faucet"_n;
    const eosio::name tok     = "quant.token"_n;
    const eosio::name spxtok  = "eosio.token"_n;
    const eosio::name papp    = "paradice.app"_n;
    const eosio::name alice   = "alice.r1wav"_n;
    const eosio::name sponsor = "spons.r1wav"_n;
    const eosio::name squatr  = "squat.r1wav"_n;
    const eosio::name g1      = "gen1.r1wave"_n;
    const eosio::name g2      = "gen2.r1wave"_n;
    const eosio::name g3      = "gen3.r1wave"_n;
    const eosio::name g4      = "gen4.r1wave"_n;
    const std::array<eosio::name, 6> vals = {
        "vala.r1wave"_n, "valb.r1wave"_n, "valc.r1wave"_n,
        "vald.r1wave"_n, "vale.r1wave"_n, "valf.r1wave"_n
    };
    const eosio::checksum256 cid = eosio::sha256("sp8de-wave-r1-chain", 19U);

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_qrng(self, tok);
    qrandom_paradice_contract notify_spx(self, spxtok);

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 1U);
    con.setchainid(cid);
    for (const auto& v : vals) {
        con.regvalidator(v, 50U);
    }

    // --- 8A. [QRNG-03 & QRNG-05] Decoupled `spxpricecfg`, Faucet Daily Cap & Paid-vs-Promo Isolation ---
    con.queuespxprc(admin, eosio::asset(250000LL, qrandom_paradice::SPX_SYMBOL), 20ULL, 1800U, qrandom_paradice::MIN_ADMIN_TIMELOCK_SEC);
    {
        qrandom_paradice_contract::pendinggov_singleton pg_tbl(self, self.value);
        const uint64_t pid = pg_tbl.get().pending_id;
        eosio::test_env::mock_now_sec() += qrandom_paradice::MIN_ADMIN_TIMELOCK_SEC;
        con.execgov(admin, pid);
    }

    // Paid credits bought BEFORE and AFTER promo `issuecred` NEVER inherit promo expiry or get wiped by `expirecred`!
    notify_qrng.on_spx_transfer(alice, self, eosio::asset(50000LL, qrandom_paradice::QRNG_SYMBOL), "buycred"); // +1 paid credit @ 5 QRNG
    // Decoupled SPX price = 25.0000 SPX (250,000 units): 5.0000 SPX must now REVERT, 50.0000 SPX buys 2 credits!
    eosio::check(expect_throws([&]() {
        notify_spx.on_spx_transfer(alice, self, eosio::asset(50000LL, qrandom_paradice::SPX_SYMBOL), "buycred");
    }), "[QRNG-03] SPX buycred below decoupled 25.0000 SPX price must revert");
    notify_spx.on_spx_transfer(alice, self, eosio::asset(500000LL, qrandom_paradice::SPX_SYMBOL), "buycred"); // +2 paid credits @ 25 SPX

    // Faucet daily cap = 20 credits: issuing 15 succeeds, issuing +6 (21 > 20) REVERTS!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(faucet, true);
    eosio::check(expect_throws([&]() {
        con.issuecred(alice, 5ULL, 0U, "infinite ttl forbidden");
    }), "[QRNG-03] faucet promo credits with ttl_sec == 0 must revert");
    con.issuecred(alice, 15ULL, 120U, "starter promo");
    eosio::check(expect_throws([&]() {
        con.issuecred(alice, 6ULL, 120U, "exceeds daily faucet cap");
    }), "[QRNG-03] faucet exceeding daily_faucet_credit_cap must revert");

    // Verify paid `credits` has expires_at == 0 and balance == 3, while `promocreds` has balance == 15!
    {
        qrandom_paradice_contract::credits_table creds(self, self.value);
        qrandom_paradice_contract::promocreds_table pcreds(self, self.value);
        eosio::check(creds.get(alice.value).balance_credits == 3ULL, "paid credits must be 3");
        eosio::check(creds.get(alice.value).expires_at.sec_since_epoch() == 0U, "[QRNG-05] paid credits must never have expires_at set");
        eosio::check(pcreds.get(alice.value).promo_balance_credits == 15ULL, "promo credits must be 15");
    }

    // Advance past promo TTL (+125s), call `expirecred(alice)`: promo zeroes out, paid 3 credits + credledger stay 100% intact!
    eosio::test_env::mock_now_sec() += 125U;
    eosio::test_env::clear_auth();
    con.expirecred(alice);
    {
        qrandom_paradice_contract::credits_table creds(self, self.value);
        qrandom_paradice_contract::promocreds_table pcreds(self, self.value);
        qrandom_paradice_contract::credledger_table cled(self, self.value);
        eosio::check(pcreds.get(alice.value).promo_balance_credits == 0ULL, "promo credits must expire to 0");
        eosio::check(creds.get(alice.value).balance_credits == 3ULL, "[QRNG-05] expirecred must NOT wipe paid credits");
        eosio::check(cled.get(alice.value).backed_qrng_units == 50000LL && cled.get(alice.value).backed_spx_units == 500000LL,
                     "[QRNG-05] expirecred must NOT strand credledger backing");
    }

    // --- 8B. [QRNG-09 & QRNG-10] `gen_stake:<beneficiary>` + `wdgenescrow` & `wdcredescrow` ---
    notify_spx.on_spx_transfer(
        sponsor, self,
        eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS + 500000LL, qrandom_paradice::SPX_SYMBOL),
        "gen_stake:gen1.r1wave"
    );
    {
        qrandom_paradice_contract::genescrow_table esc(self, self.value);
        eosio::check(esc.find(sponsor.value) == esc.end(), "sponsor should not own delegated gen_stake:<beneficiary>");
        eosio::check(esc.get(g1.value).available_spx_units == qrandom_paradice::MIN_GENERATOR_STAKE_UNITS + 500000LL,
                     "[QRNG-10] gen_stake:<beneficiary> must credit beneficiary escrow");
    }

    const auto sk1 = EphemeralStickKey::generate("r1_sk1");
    const auto sk2 = EphemeralStickKey::generate("r1_sk2");
    const auto sk3 = EphemeralStickKey::generate("r1_sk3");
    const auto sk4 = EphemeralStickKey::generate("r1_sk4");
    const auto encl4 = EphemeralStickKey::generate("r1_encl4");
    const auto ca_r1 = EphemeralStickKey::generate("r1_ca_v2");

    eosio::test_env::set_auth(admin, true);
    con.pubhwbatch(701ULL, 2U, eosio::checksum256{}, ca_r1.pub_r1, 10U, true, "R1 Batch-B");

    auto enroll_batch_b_direct = [&](eosio::name own, uint64_t chip, uint32_t ser, const EphemeralStickKey& sk) {
        const auto cert = qrandom_paradice::pack_hbbi_cert_72b(1U, 1U, ser, sk.raw_xy_64b);
        const auto cdig = r255::compute_hbbi_hw_cert_digest_v2(cid, self, own, cert);
        const auto n32  = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("nb", 2U));
        const auto bdig = qrandom_paradice::compute_qrng_bind_digest_v3(cid, self, own, ser, n32);
        eosio::test_env::set_auth(own, true);
        con.reggenhw(own, 701ULL, chip, sk.pub_r1, sk.raw_xy_64b, ser, 1U, 1U,
                     qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, n32, {},
                     ca_r1.sign_digest(cdig), sk.sign_digest(bdig));
    };

    for (const auto& acct : {g2, g3, g4}) {
        notify_spx.on_spx_transfer(
            acct, self, eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake"
        );
    }
    enroll_batch_b_direct(g1, 1ULL, 7001U, sk1);
    enroll_batch_b_direct(g2, 2ULL, 7002U, sk2);
    enroll_batch_b_direct(g3, 3ULL, 7003U, sk3);

    // Enclave-bound g4 via reggenhw2
    {
        const auto cert4 = qrandom_paradice::pack_hbbi_cert_72b(1U, 1U, 7004U, sk4.raw_xy_64b);
        const auto cdig4 = r255::compute_hbbi_hw_cert_digest_v2(cid, self, g4, cert4);
        const auto n4    = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("n4", 2U));
        const auto f4    = make_qc51_frame(40U);
        const auto fd4   = eosio::sha256(reinterpret_cast<const char*>(f4.data()), 32U);
        const auto vch4  = qrandom_paradice::compute_enclave_voucher_digest_v1(cid, self, g4, 7004U, sk4.pub_r1, encl4.pub_r1);
        const auto bnd4  = qrandom_paradice::compute_qrng_enclave_bind_digest_v1(cid, self, g4, 4ULL, 7004U, sk4.pub_r1, n4, fd4);
        eosio::test_env::set_auth(g4, true);
        con.reggenhw2(g4, 701ULL, 4ULL, encl4.pub_r1, sk4.raw_xy_64b, 7004U, 1U, 1U,
                      qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, n4, {},
                      ca_r1.sign_digest(cdig4), f4, sk4.sign_digest(fd4),
                      ca_r1.sign_digest(vch4), encl4.sign_digest(bnd4));
    }

    // `g1` can withdraw the 50.0000 SPX excess unlocked escrow via `wdgenescrow`, but CANNOT withdraw locked 100k SPX stake!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g1, true);
    eosio::check(expect_throws([&]() {
        con.withdrawgenescrow(g1, eosio::asset(600000LL, qrandom_paradice::SPX_SYMBOL));
    }), "withdrawing locked generator SPX stake must revert");
    con.withdrawgenescrow(g1, eosio::asset(500000LL, qrandom_paradice::SPX_SYMBOL));

    // `wdcredescrow` withdraws un-converted `cred_escrow` deposits cleanly
    notify_qrng.on_spx_transfer(alice, self, eosio::asset(100000LL, qrandom_paradice::QRNG_SYMBOL), "cred_escrow");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice, true);
    con.withdrawcredescrow(alice, eosio::asset(40000LL, qrandom_paradice::QRNG_SYMBOL));
    {
        qrandom_paradice_contract::credledger_table cled(self, self.value);
        eosio::check(cled.get(alice.value).available_qrng_escrow_units == 60000LL, "wdcredescrow balance mismatch");
    }

    // --- 8C. [QRNG-08, QRNG-10 & HW-01] Degree-Downgrade VSS, Guardian Index Binding, `committkt2` & Caller-Scoped `pendbeacons` ---
    const r255::bytes32 s0 = r255::u64_to_scalar_le(77701ULL);
    const r255::bytes32 s1 = r255::u64_to_scalar_le(77702ULL);
    const r255::bytes32 s2 = r255::u64_to_scalar_le(77703ULL);
    const eosio::checksum256 c0(r255::scalarmult_base_bytes(s0.data()));
    const eosio::checksum256 c1(r255::scalarmult_base_bytes(s1.data()));
    const eosio::checksum256 c2(r255::scalarmult_base_bytes(s2.data()));
    const eosio::checksum256 c_identity{}; // all-zero canonical Ristretto255 identity point!

    std::vector<eosio::checksum256>   sc5;
    std::vector<std::vector<uint8_t>> sh5_v3;
    for (uint32_t x = 1U; x <= 5U; ++x) {
        const r255::bytes32 xs = r255::u64_to_scalar_le(x);
        const r255::bytes32 fx = r255::sc_add_mod_l(
            s0, r255::sc_add_mod_l(r255::sc_mul_mod_l(s1, xs), r255::sc_mul_mod_l(s2, r255::sc_mul_mod_l(xs, xs)))
        );
        sc5.push_back(make_share_commit_v3_test(x, fx));
        sh5_v3.push_back(encode_enc_share_1148b_test(x, fx));
    }
    const eosio::checksum256 s0_cm = make_seed_commit_v3_test(s0);

    // [QRNG-10] Legacy V2 committicket must revert
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g1, true);
    {
        const auto ch = make_ticket_commit_v2(1ULL, 1ULL, c0);
        const auto fd = eosio::sha256("deg_down", 8U);
        const auto hd = make_ticket_hw_v3(cid, self, g1, 1ULL, 1ULL, fd, ch);
        eosio::check(expect_throws([&]() {
            con.committicket(g1, 1ULL, 1ULL, ch, {c0, c1, c_identity}, {}, {}, fd, sk1.sign_digest(hd));
        }), "[QRNG-10] retired V2 committicket must revert");
    }

    // [HW-01] Enclave-bound `g4` calling `committicket3` without live 0x51 stick sig -> REJECTED; `committkt3` SUCCEEDS!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g4, true);
    {
        const auto ch4 = make_ticket_commit_v3_test(4ULL, 1ULL, s0_cm);
        const auto f4t = make_qc51_frame(41U);
        const auto fd4t = eosio::sha256(reinterpret_cast<const char*>(f4t.data()), 32U);
        const auto hd4 = make_ticket_hw_v3(cid, self, g4, 4ULL, 1ULL, fd4t, ch4);
        eosio::check(expect_throws([&]() {
            con.committicket3(g4, 4ULL, 1ULL, ch4, sc5, sh5_v3, {}, fd4t, encl4.sign_digest(hd4));
        }), "[HW-01] enclave-bound generator calling committicket3 must revert");
        con.committicket4(g4, 4ULL, 1ULL, ch4, sc5, sh5_v3, {}, f4t, sk4.sign_digest(fd4t), encl4.sign_digest(hd4));
    }

    // [QRNG-08] `ackticket` by `verif` OR `vals[5]` (validator #6 > 5 shares) -> REJECTED!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(verif, true);
    eosio::check(expect_throws([&]() {
        con.ackticket(verif, 1ULL);
    }), "[QRNG-08] verifier without Shamir share index must not ackticket");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(vals[5], true);
    eosio::check(expect_throws([&]() {
        con.ackticket(vals[5], 1ULL);
    }), "[QRNG-08] validator index 6 > 5 shares must not ackticket");

    // [QRNG-08] `queuebftqrm` with `ticket_ack_quorum < 2*threshold_t - 1` -> REJECTED!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    eosio::check(expect_throws([&]() {
        con.queuebftqrm(admin, 3U, 4U, qrandom_paradice::MIN_ADMIN_TIMELOCK_SEC);
    }), "[QRNG-08] ticket_ack_quorum < 2*threshold_t - 1 must revert");

    for (size_t i = 0U; i < 5U; ++i) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(vals[i], true);
        con.ackticket(vals[i], 1ULL);
    }
    auto quick_commit_ack = [&](eosio::name gn, uint64_t chp, const EphemeralStickKey& sk) -> uint64_t {
        const auto ch = make_ticket_commit_v3_test(chp, 1ULL, s0_cm);
        const auto fd = eosio::sha256("qca", 3U);
        const auto hd = make_ticket_hw_v3(cid, self, gn, chp, 1ULL, fd, ch);
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        const uint64_t tid = cfg_tbl.get().next_ticket_id;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(gn, true);
        con.committicket3(gn, chp, 1ULL, ch, sc5, sh5_v3, {}, fd, sk.sign_digest(hd));
        for (size_t i = 0U; i < 5U; ++i) {
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(vals[i], true);
            con.ackticket(vals[i], tid);
        }
        return tid;
    };
    const uint64_t t_g1 = quick_commit_ack(g1, 1ULL, sk1);
    const uint64_t t_g2 = quick_commit_ack(g2, 2ULL, sk2);
    const uint64_t t_g3 = quick_commit_ack(g3, 3ULL, sk3);
    const uint64_t t_g1_extra = [&]() {
        const auto ch = make_ticket_commit_v3_test(1ULL, 2ULL, s0_cm);
        const auto fd = eosio::sha256("qca2", 4U);
        const auto hd = make_ticket_hw_v3(cid, self, g1, 1ULL, 2ULL, fd, ch);
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        const uint64_t tid = cfg_tbl.get().next_ticket_id;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g1, true);
        con.committicket3(g1, 1ULL, 2ULL, ch, sc5, sh5_v3, {}, fd, sk1.sign_digest(hd));
        return tid;
    }();
    (void)t_g1;
    (void)t_g2;
    (void)t_g3;

    // [QRNG-06] Squatter assigns context_id = 999 under `squatr` scope via La Fortuna auto-pick -> does NOT block `papp` assigning context_id = 999!
    notify_qrng.on_spx_transfer(squatr, self, eosio::asset(150000LL, qrandom_paradice::QRNG_SYMBOL), "buycred");
    notify_qrng.on_spx_transfer(papp,   self, eosio::asset(150000LL, qrandom_paradice::QRNG_SYMBOL), "buycred");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(squatr, true);
    con.assignbeacon(squatr, 999ULL, {}, cid);

    const uint64_t t_g1_b = [&]() {
        const auto ch = make_ticket_commit_v3_test(1ULL, 3ULL, s0_cm);
        const auto fd = eosio::sha256("qca3", 4U);
        const auto hd = make_ticket_hw_v3(cid, self, g1, 1ULL, 3ULL, fd, ch);
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        const uint64_t tid = cfg_tbl.get().next_ticket_id;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g1, true);
        con.committicket3(g1, 1ULL, 3ULL, ch, sc5, sh5_v3, {}, fd, sk1.sign_digest(hd));
        for (size_t i = 0U; i < 5U; ++i) {
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(vals[i], true);
            con.ackticket(vals[i], tid);
        }
        return tid;
    }();
    const uint64_t t_g2_b = [&]() {
        const auto ch = make_ticket_commit_v3_test(2ULL, 2ULL, s0_cm);
        const auto fd = eosio::sha256("qca4", 4U);
        const auto hd = make_ticket_hw_v3(cid, self, g2, 2ULL, 2ULL, fd, ch);
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        const uint64_t tid = cfg_tbl.get().next_ticket_id;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g2, true);
        con.committicket3(g2, 2ULL, 2ULL, ch, sc5, sh5_v3, {}, fd, sk2.sign_digest(hd));
        for (size_t i = 0U; i < 5U; ++i) {
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(vals[i], true);
            con.ackticket(vals[i], tid);
        }
        return tid;
    }();
    (void)t_g1_b;
    (void)t_g2_b;

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(papp, true);
    con.assignbeacon(papp, 999ULL, {}, cid);

    // [QRNG-07] Advance +15s (> TICKET_PENDING_TTL_SEC = 10s) and verify `prunetickets` erases expired `PENDING_VERIFY` `t_g1_extra`!
    eosio::test_env::mock_now_sec() += 15U;
    con.prunetickets(papp, 10U);
    {
        qrandom_paradice_contract::entropytickets_table tks(self, self.value);
        eosio::check(tks.find(t_g1_extra) == tks.end(), "[QRNG-07] expired PENDING_VERIFY ticket must be pruned");
    }

    // --- 8D. [QRNG-09] 4,096-Row Unconsumed `randpool` Ring-Buffer TTL Eviction ---
    {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g1, true);
        const std::vector<uint16_t> chunk256(256U, 777U);
        for (uint64_t seq = 10ULL; seq < 26ULL; ++seq) { // 16 * 256 = 4,096 unconsumed rows!
            const auto fd = eosio::sha256("fill4096", 8U);
            con.submitbatch(g1, seq, chunk256, fd, sk1.sign_digest(
                qrandom_paradice::compute_batch_hw_digest_v2(cid, self, g1, 1ULL, seq, chunk256, fd)
            ));
        }
        // Before `pool_unconsumed_ttl_sec` (1800s), 4,097th value MUST revert!
        const std::vector<uint16_t> extra4 = {1U, 2U, 3U, 4U};
        const auto fd_ex = eosio::sha256("extra4", 6U);
        eosio::check(expect_throws([&]() {
            con.submitbatch(g1, 26ULL, extra4, fd_ex, sk1.sign_digest(
                qrandom_paradice::compute_batch_hw_digest_v2(cid, self, g1, 1ULL, 26ULL, extra4, fd_ex)
            ));
        }), "unexpired 4096-row unconsumed randpool must reject overflow before TTL");

        // Advance >= 1800s (`pool_unconsumed_ttl_sec`): ring-buffer TTL eviction frees 4 oldest rows and accepts `seq=26`!
        eosio::test_env::mock_now_sec() += 1801U;
        con.submitbatch(g1, 26ULL, extra4, fd_ex, sk1.sign_digest(
            qrandom_paradice::compute_batch_hw_digest_v2(cid, self, g1, 1ULL, 26ULL, extra4, fd_ex)
        ));
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        eosio::check(cfg_tbl.get().active_pool_rows == 4096U && cfg_tbl.get().unconsumed_count == 4096ULL,
                     "[QRNG-09] ring-buffer TTL eviction must preserve exact 4096 active/unconsumed count");
    }

    // --- 8E. [QRNG-03] Legacy 4,QRNG Inflationary Minting Permanently Retired (Zero `issue` Actions) ---
    {
        eosio::test_env::clear_dispatched_actions();
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(verif, true);
        eosio::check(expect_throws([&]() {
            con.distribute(1ULL);
        }), "[QRNG-03] legacy 4,QRNG inflationary distribute must revert permanently");
        eosio::check(eosio::test_env::dispatched_actions().empty(), "[QRNG-03] zero issue actions permitted");
    }
}

void test_hw_low_01_stick_uniqueness_and_pruneqc51() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    const uint32_t t0 = 1715000000U;
    eosio::test_env::mock_now_sec() = t0;

    const eosio::name self   = "qrand.s1hw"_n;
    const eosio::name admin  = "spade.admin"_n;
    const eosio::name verif  = "spade.verif"_n;
    const eosio::name treas  = "spade.treas"_n;
    const eosio::name tok    = "quant.token"_n;
    const eosio::name spx    = "eosio.token"_n;
    const eosio::name papp   = "paradice.app"_n;
    const eosio::name gen_a  = "gens1sticka"_n;
    const eosio::name gen_b  = "gens1stickb"_n;
    const eosio::checksum256 cid = eosio::sha256("sp8de-s1-hw-low-01-chain", 24U);

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_spx(self, spx);
    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 0U);
    con.setchainid(cid);

    const auto shared_stick = EphemeralStickKey::generate("qcicada_shared_sybil_stick_s1");
    const auto encl_a       = EphemeralStickKey::generate("host_enclave_p256_s1_a");
    const auto encl_b       = EphemeralStickKey::generate("host_enclave_p256_s1_b");
    const auto devreg_ca    = EphemeralStickKey::generate("sp8de_devreg_ca_s1_hw");

    const uint64_t batch_id = 701ULL;
    const uint32_t ser_a    = 901U;
    const uint32_t ser_b    = 902U;
    const auto leaf_a = qrandom_paradice::compute_hwbatch_leaf_v1(batch_id, ser_a, 1U, 0U, shared_stick.raw_xy_64b);
    const auto leaf_b = qrandom_paradice::compute_hwbatch_leaf_v1(batch_id, ser_b, 1U, 0U, shared_stick.raw_xy_64b);
    const auto root_ab = hash_sorted_pair(leaf_a, leaf_b);

    con.pubhwbatch(batch_id, 1U, root_ab, devreg_ca.pub_r1, 4U, true, "S1 HW-LOW-01 Batch");

    for (const auto& acct : {gen_a, gen_b}) {
        notify_spx.on_spx_transfer(
            acct, self, eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake"
        );
    }

    // Enroll gen_a with shared_stick
    const auto qc51_1   = make_qc51_frame(11U);
    const auto qc51_d1  = eosio::sha256(reinterpret_cast<const char*>(qc51_1.data()), 32U);
    const auto nonce_a  = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("s1_nonce_a", 10U));
    const auto vouch_a  = qrandom_paradice::compute_enclave_voucher_digest_v1(
        cid, self, gen_a, ser_a, shared_stick.pub_r1, encl_a.pub_r1
    );
    const auto bind_a   = qrandom_paradice::compute_qrng_enclave_bind_digest_v1(
        cid, self, gen_a, 901ULL, ser_a, shared_stick.pub_r1, nonce_a, qc51_d1
    );
    eosio::test_env::set_auth(gen_a, true);
    con.reggenhw2(
        gen_a, batch_id, 901ULL, encl_a.pub_r1, shared_stick.raw_xy_64b,
        ser_a, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
        nonce_a, {leaf_b}, eosio::signature{}, qc51_1, shared_stick.sign_digest(qc51_d1),
        devreg_ca.sign_digest(vouch_a), encl_a.sign_digest(bind_a)
    );

    // [HW-LOW-01] Attempting to enroll gen_b with the SAME physical `stick_pub_r1` (even under distinct chip_id/serial/enclave) MUST revert!
    const auto qc51_syb  = make_qc51_frame(12U);
    const auto qc51_dsyb = eosio::sha256(reinterpret_cast<const char*>(qc51_syb.data()), 32U);
    const auto nonce_b   = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("s1_nonce_b", 10U));
    const auto vouch_b   = qrandom_paradice::compute_enclave_voucher_digest_v1(
        cid, self, gen_b, ser_b, shared_stick.pub_r1, encl_b.pub_r1
    );
    const auto bind_b    = qrandom_paradice::compute_qrng_enclave_bind_digest_v1(
        cid, self, gen_b, 902ULL, ser_b, shared_stick.pub_r1, nonce_b, qc51_dsyb
    );
    eosio::test_env::set_auth(gen_b, true);
    eosio::check(expect_throws([&]() {
        con.reggenhw2(
            gen_b, batch_id, 902ULL, encl_b.pub_r1, shared_stick.raw_xy_64b,
            ser_b, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
            nonce_b, {leaf_a}, eosio::signature{}, qc51_syb, shared_stick.sign_digest(qc51_dsyb),
            devreg_ca.sign_digest(vouch_b), encl_b.sign_digest(bind_b)
        );
    }), "[HW-LOW-01] duplicate physical stick_pubkey_r1 across two generator accounts must revert");

    // Record a second `usedqc51` row at `t0 + 1000` via `submitbatch2`, plus a `used_at == 0` legacy row
    eosio::test_env::mock_now_sec() = t0 + 1000U;
    eosio::test_env::set_auth(gen_a, true);
    const std::vector<uint16_t> qvals = {111U, 222U, 333U, 444U};
    const auto qc51_2  = make_qc51_frame(13U);
    const auto qc51_d2 = eosio::sha256(reinterpret_cast<const char*>(qc51_2.data()), 32U);
    con.submitbatch2(
        gen_a, 1ULL, qvals, qc51_2,
        shared_stick.sign_digest(qc51_d2),
        encl_a.sign_digest(qrandom_paradice::compute_batch_hw_digest_v2(cid, self, gen_a, 901ULL, 1ULL, qvals, qc51_d2))
    );

    qrandom_paradice_contract::usedqc51_table u_tbl(self, self.value);
    u_tbl.emplace(self, [&](auto& r) {
        r.frame_id      = 999ULL;
        r.device_serial = ser_a;
        r.frame_digest  = eosio::sha256("legacy_unattested_ts_row", 24U);
        r.owner         = gen_a;
        r.used_at       = eosio::time_point_sec(0U);
    });

    // Before 30-day TTL (`USED_QC51_TTL_SEC`), `pruneqc51` MUST reject
    eosio::check(expect_throws([&]() { con.pruneqc51(0U); }), "[HW-LOW-01] pruneqc51(0) must revert");
    eosio::check(expect_throws([&]() { con.pruneqc51(10U); }), "[HW-LOW-01] pruneqc51 before 30d TTL must revert");

    // Advance past `t0 + USED_QC51_TTL_SEC + 10` (so frame 1 at `t0` is >= 30d old, while frame 2 at `t0 + 1000` is < 30d old!)
    eosio::test_env::mock_now_sec() = t0 + qrandom_paradice::USED_QC51_TTL_SEC + 10U;
    con.pruneqc51(10U);

    eosio::check(u_tbl.find(1ULL) == u_tbl.end(),
                 "[HW-LOW-01] pruneqc51 must evict expired usedqc51 rows (>= 30d old)");
    eosio::check(u_tbl.find(2ULL) != u_tbl.end(),
                 "[HW-LOW-01] pruneqc51 must keep recent usedqc51 rows (< 30d old) immutable");
    eosio::check(u_tbl.find(999ULL) != u_tbl.end(),
                 "[HW-LOW-01] pruneqc51 must skip used_at == 0 rows");
}

void test_legacy_credits_redeem_without_credledger() {
    const eosio::name self   = "qrand.legacy"_n;
    const eosio::name admin  = "spade.admin"_n;
    const eosio::name verif  = "spade.verif"_n;
    const eosio::name treas  = "spade.treas"_n;
    const eosio::name tok    = "quant.token"_n;
    const eosio::name papp   = "paradice.app"_n;
    const eosio::name legacy = "legacy.user"_n;

    qrandom_paradice_contract con(self, self);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::clear_dispatched_actions();

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 0U);
    con.setchainid(eosio::sha256("SP8DE_LEGACY_CRED_TEST", 24U));

    // Legacy paid balance minted before `credledger` backing existed: no ledger row.
    qrandom_paradice_contract::credits_table creds(self, self.value);
    creds.emplace(self, [&](auto& row) {
        row.owner             = legacy;
        row.balance_credits   = 5ULL;
        row.lifetime_issued   = 5ULL;
        row.lifetime_redeemed = 0ULL;
        row.lifetime_expired  = 0ULL;
        row.expires_at        = eosio::time_point_sec(0U);
        row.frozen            = false;
    });

    qrandom_paradice_contract::randpool_table pool(self, self.value);
    for (uint64_t pid = 1ULL; pid <= 5ULL; ++pid) {
        pool.emplace(self, [&](auto& row) {
            row.pool_id       = pid;
            row.generator     = "legacy.gen"_n;
            row.generator_seq = 1ULL;
            row.qvalue        = static_cast<uint16_t>(pid * 1000ULL);
            row.digest        = eosio::sha256("legacy_pool_digest", 18U);
            row.submitted_at  = eosio::time_point_sec(0U);
            row.consumed      = false;
        });
    }
    {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.unconsumed_count   = 5ULL;
        cfg.active_pool_rows   = 5ULL;
        cfg.active_result_rows = 0ULL;
        cfg.consume_cursor     = 1ULL;
        cfg.next_pool_id       = 6ULL;
        cfg_tbl.set(cfg, self);
    }

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(legacy, true);
    con.redeemcred(legacy, 5ULL);

    eosio::check(creds.get(legacy.value).balance_credits == 0ULL,
                 "[LEGACY-CRED] redeemcred must debit legacy paid credits");
    {
        qrandom_paradice_contract::credledger_table cled(self, self.value);
        eosio::check(cled.find(legacy.value) == cled.end(),
                     "[LEGACY-CRED] fallback must not fabricate a credledger row");
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        eosio::check(cfg_tbl.get().epoch_fee_pool_units == 0LL,
                     "[LEGACY-CRED] unbacked legacy credits must accrue 0 epoch_fee_pool_units");
        eosio::check(cfg_tbl.get().unconsumed_count == 0ULL,
                     "[LEGACY-CRED] redeemcred must drain the randpool");
    }

    // A present-but-underfunded ledger row must still be rejected.
    qrandom_paradice_contract::credledger_table cled(self, self.value);
    cled.emplace(self, [&](auto& row) {
        row.owner                 = legacy;
        row.purchased_credits     = 0ULL;
        row.consumed_paid_credits = 0ULL;
    });
    creds.modify(creds.find(legacy.value), eosio::same_payer, [&](auto& row) {
        row.balance_credits = 5ULL;
    });
    for (uint64_t pid = 6ULL; pid <= 10ULL; ++pid) {
        pool.emplace(self, [&](auto& row) {
            row.pool_id       = pid;
            row.generator     = "legacy.gen"_n;
            row.generator_seq = 1ULL;
            row.qvalue        = static_cast<uint16_t>(pid * 1000ULL);
            row.digest        = eosio::sha256("legacy_pool_digest", 18U);
            row.submitted_at  = eosio::time_point_sec(0U);
            row.consumed      = false;
        });
    }
    {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.unconsumed_count = 5ULL;
        cfg.active_pool_rows = 5ULL;
        cfg.consume_cursor   = 6ULL;
        cfg.next_pool_id     = 11ULL;
        cfg_tbl.set(cfg, self);
    }
    eosio::check(expect_throws([&]() { con.redeemcred(legacy, 5ULL); }),
                 "[LEGACY-CRED] underfunded credledger row must still revert");
}


// ============================================================================
// [QRNG-08] Zombie AVAILABLE rows: expired-never-bound tickets must transition
// to EXPIRED inside assignbeacon's canonical scan and become immediately
// prunable — the scan bucket must stay self-cleaning.
// ============================================================================
void test_qrng08_zombie_expiry_selfhealing() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1730000000U;

    const eosio::name self    = "qrand.zombi1"_n;
    const eosio::name admin   = "spade.admin"_n;
    const eosio::name verif   = "spade.verif"_n;
    const eosio::name treas   = "spade.treas"_n;
    const eosio::name tok     = "quant.token"_n;
    const eosio::name spx_tok = "eosio.token"_n;
    const eosio::name papp    = "paradice.app"_n;
    const eosio::name gen1    = "gen.alpha111"_n;
    const eosio::name gen2    = "gen.beta1111"_n;
    const eosio::name gen3    = "gen.gamma111"_n;
    const std::array<eosio::name, 5> vals = {
        "val.guard111"_n, "val.guard112"_n, "val.guard113"_n, "val.guard114"_n, "val.guard115"_n
    };
    const eosio::checksum256 test_chain_id = eosio::sha256("sp8de-savanna-qrand-z08", 23U);

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_spx(self, spx_tok);
    qrandom_paradice_contract notify_qrng(self, tok);

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 1U);
    con.setchainid(test_chain_id);
    for (const auto& v : vals) {
        con.regvalidator(v, 100U);
    }

    // generator registration: batch A (gen1/gen2 OTP leaves), batch B (gen3 CA_V2) — proven ceremony idioms
    const auto stick_a1 = EphemeralStickKey::generate("z08_stick_a1");
    const auto stick_a2 = EphemeralStickKey::generate("z08_stick_a2");
    const auto stick_b3 = EphemeralStickKey::generate("z08_stick_b3");
    const auto ca_v2    = EphemeralStickKey::generate("z08_hsm_ca_v2");

    const uint64_t batch_a_id = 101ULL;
    const uint32_t ser_a1 = 10001U, ser_a2 = 10002U;
    const auto leaf_a1 = qrandom_paradice::compute_hwbatch_leaf_v1(batch_a_id, ser_a1, 1U, 0U, stick_a1.raw_xy_64b);
    const auto leaf_a2 = qrandom_paradice::compute_hwbatch_leaf_v1(batch_a_id, ser_a2, 1U, 0U, stick_a2.raw_xy_64b);
    const auto batch_a_root = hash_sorted_pair(leaf_a1, leaf_a2);
    con.pubhwbatch(batch_a_id, 1U, batch_a_root, eosio::public_key{}, 2U, true, "Z08 Batch-A");

    for (const auto& acct : {gen1, gen2, gen3}) {
        notify_spx.on_spx_transfer(
            acct, self, eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake"
        );
    }

    eosio::test_env::set_auth(gen1, true);
    const auto n_a1 = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("z08bind_a1", 9U));
    const auto d_a1 = qrandom_paradice::compute_qrng_bind_digest_v3(test_chain_id, self, gen1, ser_a1, n_a1);
    con.reggenhw(gen1, batch_a_id, 1ULL, stick_a1.pub_r1, stick_a1.raw_xy_64b,
                 ser_a1, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
                 n_a1, {leaf_a2}, eosio::signature{}, stick_a1.sign_digest(d_a1));

    eosio::test_env::set_auth(gen2, true);
    const auto n_a2 = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("z08bind_a2", 9U));
    const auto d_a2 = qrandom_paradice::compute_qrng_bind_digest_v3(test_chain_id, self, gen2, ser_a2, n_a2);
    con.reggenhw(gen2, batch_a_id, 2ULL, stick_a2.pub_r1, stick_a2.raw_xy_64b,
                 ser_a2, 1U, 0U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
                 n_a2, {leaf_a1}, eosio::signature{}, stick_a2.sign_digest(d_a2));

    const uint64_t batch_b_id = 202ULL;
    const uint32_t ser_b3     = 20003U;
    eosio::test_env::set_auth(admin, true);
    con.pubhwbatch(batch_b_id, 2U, eosio::checksum256{}, ca_v2.pub_r1, 10U, true, "Z08 Batch-B");
    const auto cert_b3     = qrandom_paradice::pack_hbbi_cert_72b(1U, 2U, ser_b3, stick_b3.raw_xy_64b);
    const auto cert_b3_dig = r255::compute_hbbi_hw_cert_digest_v2(test_chain_id, self, gen3, cert_b3);
    eosio::test_env::set_auth(gen3, true);
    const auto n_b3 = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("z08bind_b3", 9U));
    const auto d_b3 = qrandom_paradice::compute_qrng_bind_digest_v3(test_chain_id, self, gen3, ser_b3, n_b3);
    con.reggenhw(gen3, batch_b_id, 3ULL, stick_b3.pub_r1, stick_b3.raw_xy_64b,
                 ser_b3, 1U, 2U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
                 n_b3, {}, ca_v2.sign_digest(cert_b3_dig), stick_b3.sign_digest(d_b3));

    // commit+ack helper — V3-shaped rows. The scan/expiry mechanics exercise no share
    // cryptography (the contract never decrypts — shares are only ever verified client-side
    // or at reveal/recovery against the seed), so structurally-valid shapes suffice here:
    // exactly-1148-byte shares, one 32-byte hash commitment per share, nonzero commit_hash.
    auto commit_and_ack = [&](eosio::name gen_acct, uint64_t chip_id, uint64_t seq,
                              const EphemeralStickKey& stick, uint64_t s0) -> uint64_t {
        std::vector<std::vector<uint8_t>> shares;
        std::vector<eosio::checksum256> commits;
        for (uint32_t x = 1U; x <= 5U; ++x) {
            std::vector<uint8_t> sh(1148U, static_cast<uint8_t>(x + seq));
            shares.push_back(sh);
            commits.push_back(eosio::sha256(reinterpret_cast<const char*>(sh.data()), 32U));
        }
        const std::string cstr = "z08_commit_" + std::to_string(chip_id) + "_" + std::to_string(seq);
        const eosio::checksum256 ch = eosio::sha256(cstr.data(), static_cast<uint32_t>(cstr.size()));
        const std::string fstr = "frame_" + std::to_string(chip_id) + "_" + std::to_string(seq);
        const eosio::checksum256 fd = eosio::sha256(fstr.data(), static_cast<uint32_t>(fstr.size()));
        const eosio::checksum256 hd = make_ticket_hw_v3(test_chain_id, self, gen_acct, chip_id, seq, fd, ch);
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        const uint64_t tid = cfg_tbl.get().next_ticket_id;
        eosio::test_env::set_auth(gen_acct, true);
        con.committicket3(gen_acct, chip_id, seq, ch, commits, shares, {}, fd, stick.sign_digest(hd));
        for (const auto& v : vals) {
            eosio::test_env::set_auth(v, true);
            con.ackticket(v, tid);
        }
        return tid;
    };

    // phase 1: three tickets LEFT TO EXPIRE unbound (the zombies)
    const uint64_t z1 = commit_and_ack(gen1, 1ULL, 1ULL, stick_a1, 700001ULL);
    const uint64_t z2 = commit_and_ack(gen2, 2ULL, 1ULL, stick_a2, 700101ULL);
    const uint64_t z3 = commit_and_ack(gen3, 3ULL, 1ULL, stick_b3, 700201ULL);

    auto status_of = [&](uint64_t tid) -> uint8_t {
        qrandom_paradice_contract::entropytickets_table tickets(self, self.value);
        return tickets.get(tid).status;
    };
    const uint8_t AVAIL = static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::AVAILABLE);
    const uint8_t EXPIR = static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::EXPIRED);
    const uint8_t COMM  = static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::COMMITTED);
    eosio::check(status_of(z1) == AVAIL && status_of(z2) == AVAIL && status_of(z3) == AVAIL,
                 "zombie tickets must start AVAILABLE");

    // phase 2: time passes beyond the availability TTL — zombies are expired; before the fix
    // they would stay AVAILABLE (and inside the scan bucket) forever
    eosio::test_env::mock_now_sec() += qrandom_paradice::TICKET_AVAILABLE_TTL_SEC + 5U;

    // phase 3: fresh tickets committed after the expiry — canonical selection must skip zombies
    const uint64_t f1 = commit_and_ack(gen1, 1ULL, 2ULL, stick_a1, 800001ULL);
    const uint64_t f2 = commit_and_ack(gen2, 2ULL, 2ULL, stick_a2, 800101ULL);
    const uint64_t f3 = commit_and_ack(gen3, 3ULL, 2ULL, stick_b3, 800201ULL);

    // phase 4: assign the canonical fresh set — the scan passes the zombies first (oldest rows
    // sort first in the bucket) and must transition them inline
    notify_qrng.on_spx_transfer(papp, self, eosio::asset(150000LL, qrandom_paradice::QRNG_SYMBOL), "buycred");
    eosio::test_env::set_auth(papp, true);
    con.assignbeacon(papp, 4242ULL, {f1, f2, f3}, eosio::sha256("z08_ctx", 7U));

    eosio::check(status_of(z1) == EXPIR, "zombie z1 must transition to EXPIRED inside assignbeacon scan");
    eosio::check(status_of(z2) == EXPIR, "zombie z2 must transition to EXPIRED inside assignbeacon scan");
    eosio::check(status_of(z3) == EXPIR, "zombie z3 must transition to EXPIRED inside assignbeacon scan");
    eosio::check(status_of(f1) == COMM && status_of(f2) == COMM && status_of(f3) == COMM,
                 "fresh tickets must be bound COMMITTED after assignbeacon");

    // phase 5: unbound EXPIRED rows are immediately prunable — the erase path closing the loop
    eosio::test_env::set_auth(papp, true);
    con.prunetickets(papp, 64U);
    {
        qrandom_paradice_contract::entropytickets_table tickets(self, self.value);
        eosio::check(tickets.find(z1) == tickets.end(), "zombie z1 must be erased by prunetickets");
        eosio::check(tickets.find(z2) == tickets.end(), "zombie z2 must be erased by prunetickets");
        eosio::check(tickets.find(z3) == tickets.end(), "zombie z3 must be erased by prunetickets");
        eosio::check(tickets.find(f1) != tickets.end(), "bound fresh ticket f1 must survive pruning");
    }

    // phase 6: prune relaxation — an AVAILABLE row expired unbound is directly prunable even
    // without the inline transition (independent mitigation path)
    const uint64_t z4 = commit_and_ack(gen1, 1ULL, 3ULL, stick_a1, 900001ULL);
    eosio::test_env::mock_now_sec() += qrandom_paradice::TICKET_AVAILABLE_TTL_SEC + 5U;
    eosio::test_env::set_auth(papp, true);
    con.prunetickets(papp, 64U);
    {
        qrandom_paradice_contract::entropytickets_table tickets(self, self.value);
        eosio::check(tickets.find(z4) == tickets.end(),
                     "expired unbound AVAILABLE row must be directly prunable (no retention wait)");
    }
}

void test_internal_schedule_surplus_band_and_lazy_resolve() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1720000000U;

    const eosio::name self  = "qrand.sched"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name verif = "spade.verif"_n;
    const eosio::name treas = "spade.treas"_n;
    const eosio::name tok   = "quant.token"_n;
    const eosio::name papp  = "paradice.app"_n;
    const eosio::name buyer = "sched.buyer"_n;

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_qrng(self, tok);

    eosio::test_env::set_auth(admin, true);
    // oracle_mode = 0 (INTERNAL_SCHEDULE): base = 5.0000 QRNG (50,000), target_pool_depth = 2048, max_step_bps = 1500
    con.initconfig(admin, verif, treas, tok, papp, 0U);
    con.setchainid(eosio::sha256("SP8DE_SCHED_PRICE_TEST", 22U));

    auto set_unconsumed_depth = [&](uint64_t depth) {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.unconsumed_count = depth;
        cfg_tbl.set(cfg, self);
    };

    // 1. Empty pool (depth = 0 < 2048): lazy refresh on QRNG transfer buycred steps up +15% to 57,500 units (5.7500 QRNG)
    set_unconsumed_depth(0ULL);
    eosio::check(expect_throws([&]() {
        notify_qrng.on_spx_transfer(buyer, self, eosio::asset(50000LL, qrandom_paradice::QRNG_SYMBOL), "buycred");
    }), "[SCHED-PRICE] stale 5.0000 QRNG transfer must fail when empty-pool schedule price is 5.7500 QRNG");

    notify_qrng.on_spx_transfer(buyer, self, eosio::asset(57500LL, qrandom_paradice::QRNG_SYMBOL), "buycred");
    {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        qrandom_paradice_contract::pricecfg_singleton pcfg_tbl(self, self.value);
        qrandom_paradice_contract::credits_table creds(self, self.value);
        eosio::check(cfg_tbl.get().random_price.amount == 57500LL, "[SCHED-PRICE] lazy refresh at depth 0 must set 57500");
        eosio::check(pcfg_tbl.get().last_price_update.sec_since_epoch() == 1720000000U, "[SCHED-PRICE] last_price_update must refresh");
        eosio::check(creds.get(buyer.value).balance_credits == 1ULL, "[SCHED-PRICE] 5.7500 QRNG at depth 0 must mint 1 credit");
    }

    // 2. Target depth (depth = 2048): exact base price 50,000 units (5.0000 QRNG)
    set_unconsumed_depth(2048ULL);
    notify_qrng.on_spx_transfer(buyer, self, eosio::asset(50000LL, qrandom_paradice::QRNG_SYMBOL), "buycred");
    {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        eosio::check(cfg_tbl.get().random_price.amount == 50000LL, "[SCHED-PRICE] depth 2048 must resolve to 50000");
    }

    // 3. Proportional surplus leg (depth = 3072, midpoint of [2048, 4096]): -7.5% = 46,250 units (4.6250 QRNG)
    set_unconsumed_depth(3072ULL);
    notify_qrng.on_spx_transfer(buyer, self, eosio::asset(200000LL, qrandom_paradice::QRNG_SYMBOL), "cred_escrow");
    eosio::test_env::set_auth(buyer, true);
    con.buycred(buyer, buyer, 2ULL); // 2 * 46,250 = 92,500 units debited from cred_escrow
    {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        qrandom_paradice_contract::credledger_table cled(self, self.value);
        eosio::check(cfg_tbl.get().random_price.amount == 46250LL, "[SCHED-PRICE] depth 3072 must resolve to 46250");
        eosio::check(cled.get(buyer.value).available_qrng_escrow_units == 200000LL - 92500LL,
                     "[SCHED-PRICE] buycred action must debit exact surplus-band price from cred_escrow");
    }

    // 4. Hard pool capacity (depth = 4096) + overly tight governance clamp: full -15% band (42,500) must remain expressible!
    {
        qrandom_paradice_contract::pricecfg_singleton pcfg_tbl(self, self.value);
        auto pcfg = pcfg_tbl.get();
        pcfg.min_price_units = 49000LL;
        pcfg.max_price_units = 51000LL;
        pcfg_tbl.set(pcfg, self);
    }
    set_unconsumed_depth(4096ULL);
    con.buycred(buyer, buyer, 2ULL); // 2 * 42,500 = 85,000 units debited (remaining escrow: 107,500 - 85,000 = 22,500)
    {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        qrandom_paradice_contract::credledger_table cled(self, self.value);
        eosio::check(cfg_tbl.get().random_price.amount == 42500LL,
                     "[SCHED-PRICE] full capacity 4096 must resolve to 42500 even under tighter min/max clamp");
        eosio::check(cled.get(buyer.value).available_qrng_escrow_units == 22500LL,
                     "[SCHED-PRICE] remaining cred_escrow must equal 22500");
    }
}

} // namespace

// ============================================================================
// SHADOW-CONFIG regression — production rebirth misconfiguration (2026-12-19)
// initconfig was executed with token_contract = eosio.token, aliasing
// spx_token_contract. Contract-only dispatch then routed every eosio.token
// transfer into the QRNG branch, which rejects SPX symbols — gen_stake escrow
// AND consumer credit purchases were both unreachable on production. Symbol-first
// dispatch must route correctly under BOTH config shapes.
// ============================================================================
void test_shadow_config_spx_deposit_dispatch() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::clear_dispatched_actions();

    const eosio::name self  = "qrand.shad"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name verif = "spade.verif"_n;
    const eosio::name treas = "spade.treas"_n;
    const eosio::name tok   = "eosio.token"_n;  // PRODUCTION SHADOW: token_contract aliases spx_token_contract
    const eosio::name papp  = "paradice.app"_n;
    const eosio::name gen   = "gen.shadow11"_n;
    const eosio::name buyer = "shadow.buyer"_n;

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_spx(self, "eosio.token"_n);
    qrandom_paradice_contract notify_fake(self, "fake.token"_n);

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 1U);
    con.setchainid(eosio::sha256("SP8DE_SHADOW_CFG_TEST", 20U));
    {
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        const auto cfg = cfg_tbl.get();
        eosio::check(cfg.token_contract == cfg.spx_token_contract, "test must replicate the production shadow config");
    }

    // 1. THE regression: SPX gen_stake deposit must land in genescrow (pre-fix: rejected with
    //    "invalid 4,QRNG transfer quantity" — the exact production failure BJ hit).
    notify_spx.on_spx_transfer(
        gen, self, eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake"
    );
    {
        qrandom_paradice_contract::genescrow_table esc(self, self.value);
        auto it = esc.find(gen.value);
        eosio::check(it != esc.end(), "[SHADOW] gen_stake escrow row must exist");
        eosio::check(it->available_spx_units == qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, "[SHADOW] escrow units mismatch");
        eosio::check(it->locked_spx_units == 0LL, "[SHADOW] nothing locked pre-registration");
    }

    // 2. gen_stake:<beneficiary> form routes to the beneficiary, not the sender.
    notify_spx.on_spx_transfer(
        buyer, self, eosio::asset(qrandom_paradice::MIN_SPX_ESCROW_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake:gen.shadow11"
    );
    {
        qrandom_paradice_contract::genescrow_table esc(self, self.value);
        auto it = esc.find(gen.value);
        eosio::check(it != esc.end() && it->available_spx_units == qrandom_paradice::MIN_GENERATOR_STAKE_UNITS + qrandom_paradice::MIN_SPX_ESCROW_UNITS,
                     "[SHADOW] beneficiary escrow must accumulate");
    }

    // 3. Consumer economy restored: SPX cred_escrow deposit lands in credledger.
    notify_spx.on_spx_transfer(buyer, self, eosio::asset(123456LL, qrandom_paradice::SPX_SYMBOL), "cred_escrow");
    {
        qrandom_paradice_contract::credledger_table cled(self, self.value);
        auto it = cled.find(buyer.value);
        eosio::check(it != cled.end() && it->available_spx_escrow_units == 123456LL, "[SHADOW] SPX credit escrow mismatch");
    }

    // 4. SPX buycred exact multiple mints paid utility credits; non-multiple still rejected.
    eosio::check(expect_throws([&]() {
        notify_spx.on_spx_transfer(buyer, self, eosio::asset(50001LL, qrandom_paradice::SPX_SYMBOL), "buycred");
    }), "[SHADOW] non-multiple SPX buycred must throw");
    notify_spx.on_spx_transfer(buyer, self, eosio::asset(100000LL, qrandom_paradice::SPX_SYMBOL), "buycred");
    {
        qrandom_paradice_contract::credits_table creds(self, self.value);
        eosio::check(creds.get(buyer.value).balance_credits == 2ULL, "[SHADOW] 10.0000 SPX at 5.0000/credit must mint 2 credits");
    }

    // 5. Rejection classes preserved under shadow config:
    eosio::check(expect_throws([&]() {
        notify_fake.on_spx_transfer(gen, self, eosio::asset(100000LL, qrandom_paradice::SPX_SYMBOL), "gen_stake");
    }), "[SHADOW] SPX from a fake token contract must throw");
    eosio::check(expect_throws([&]() {
        notify_fake.on_spx_transfer(buyer, self, eosio::asset(100000LL, qrandom_paradice::QRNG_SYMBOL), "buycred");
    }), "[SHADOW] QRNG symbol from a non-token-contract must throw");
    eosio::check(expect_throws([&]() {
        notify_spx.on_spx_transfer(gen, self, eosio::asset(100000LL, qrandom_paradice::SPX_SYMBOL), "garbage_memo");
    }), "[SHADOW] unrecognized memo must throw");
    eosio::check(expect_throws([&]() {
        notify_spx.on_spx_transfer(gen, self, eosio::asset(100000LL, qrandom_paradice::QRNG_SYMBOL), "garbage_memo");
    }), "[SHADOW] QRNG symbol with unrecognized memo must throw");
}

// ============================================================================
// 14. Single-Token Native `4,SPX` 40/30/20/10 Waterfall + Mode-2 Provenance Gate
// ============================================================================
void test_single_token_spx_waterfall_upgrade_and_mode2_gate() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1805000000U;

    const eosio::name self    = "qrand.spx1"_n;
    const eosio::name admin   = "spade.admin"_n;
    const eosio::name verif   = "spade.verif"_n;
    const eosio::name treas   = "spade.treas"_n;
    const eosio::name tok     = "eosio.token"_n;  // Single-token: NO 4,QRNG stat row exists
    const eosio::name papp    = "paradice.app"_n;
    const eosio::name buyer   = "alice.spx111"_n;
    const eosio::name gen_m2a = "epacegen1111"_n;
    const eosio::name gen_m2b = "epacegen2222"_n;
    const eosio::name gen_m1  = "genqcicada11"_n;
    const eosio::name gen_q   = "qnttestgen11"_n;
    const std::array<eosio::name, 3> vals = {
        "qntvalguard1"_n, "qntvalguard2"_n, "qntvalguard3"_n
    };

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_spx(self, tok);

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 1U);
    const eosio::checksum256 cid = eosio::sha256("SP8DE_SINGLE_TOKEN_SPX_TEST", 27U);
    con.setchainid(cid);

    // Register Mode-1, Mode-2 (x2), and quarantined generator rows shaped identically to live state
    // (all start with unclaimed_rewards = "0.0000 QRNG").
    const auto stick_m1  = EphemeralStickKey::generate("spx_wf_stick_m1");
    const auto stick_m2a = EphemeralStickKey::generate("spx_wf_stick_m2a");
    const auto encl_m2a  = EphemeralStickKey::generate("spx_wf_encl_m2a");
    const auto stick_m2b = EphemeralStickKey::generate("spx_wf_stick_m2b");
    const auto encl_m2b  = EphemeralStickKey::generate("spx_wf_encl_m2b");
    const auto stick_q   = EphemeralStickKey::generate("spx_wf_stick_q");
    const auto encl_q    = EphemeralStickKey::generate("spx_wf_encl_q");
    const auto devreg_ca = EphemeralStickKey::generate("spx_wf_devreg_ca");

    const uint64_t batch_id = 77ULL;
    const auto leaf_m2a = qrandom_paradice::compute_hwbatch_leaf_v1(batch_id, 2001U, 1U, 0U, stick_m2a.raw_xy_64b);
    const auto leaf_m2b = qrandom_paradice::compute_hwbatch_leaf_v1(batch_id, 2002U, 1U, 0U, stick_m2b.raw_xy_64b);
    const auto leaf_q   = qrandom_paradice::compute_hwbatch_leaf_v1(batch_id, 2003U, 1U, 0U, stick_q.raw_xy_64b);
    const auto leaf_pad = eosio::sha256("spx_wf_pad", 10U);
    const auto node_ab  = hash_sorted_pair(leaf_m2a, leaf_m2b);
    const auto node_qp  = hash_sorted_pair(leaf_q, leaf_pad);
    const auto root     = hash_sorted_pair(node_ab, node_qp);

    con.pubhwbatch(batch_id, 1U, root, devreg_ca.pub_r1, 8U, true, "SPX WF Batch-A");
    // Mode-1 generator registered via admin helper (starts with STICK_ATTEST_DIRECT = 1 and "0.0000 QRNG")
    con.reggenerator(gen_m1, 1001ULL, stick_m1.pub_r1, 1001U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS);

    // Validators with non-uniform blocks (1, 1, 1) to force integer rounding dust!
    for (const auto& v : vals) {
        con.regvalidator(v, 1U);
    }

    // Escrow & enroll Mode-2 generators via reggenhw2
    auto enroll_m2 = [&](eosio::name owner, uint64_t chip, uint32_t ser, uint8_t tag,
                         const EphemeralStickKey& stick, const EphemeralStickKey& encl,
                         const std::vector<eosio::checksum256>& proof) {
        notify_spx.on_spx_transfer(
            owner, self, eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake"
        );
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(owner, true);
        const auto f   = make_qc51_frame(tag);
        const auto fd  = eosio::sha256(reinterpret_cast<const char*>(f.data()), 32U);
        const auto n   = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256(owner.to_string().c_str(), owner.to_string().size()));
        const auto vch = qrandom_paradice::compute_enclave_voucher_digest_v1(cid, self, owner, ser, stick.pub_r1, encl.pub_r1);
        const auto bnd = qrandom_paradice::compute_qrng_enclave_bind_digest_v1(cid, self, owner, chip, ser, stick.pub_r1, n, fd);
        con.reggenhw2(
            owner, batch_id, chip, encl.pub_r1, stick.raw_xy_64b, ser, 1U, 0U,
            qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, n, proof, eosio::signature{},
            f, stick.sign_digest(fd), devreg_ca.sign_digest(vch), encl.sign_digest(bnd)
        );
    };
    enroll_m2(gen_m2a, 2001ULL, 2001U, 41U, stick_m2a, encl_m2a, {leaf_m2b, node_qp});
    enroll_m2(gen_m2b, 2002ULL, 2002U, 42U, stick_m2b, encl_m2b, {leaf_m2a, node_qp});
    enroll_m2(gen_q,   2003ULL, 2003U, 43U, stick_q,   encl_q,   {leaf_pad, node_ab});

    // Seed live-shaped activity: Mode-1 has MORE accepted samples than Mode-2, but Mode-2 gate MUST exclude Mode-1!
    // Quarantined Mode-2 must also be excluded. All rows retain initial "0.0000 QRNG" symbol.
    {
        qrandom_paradice_contract::generators_table gens(self, self.value);
        gens.modify(gens.find(gen_m1.value), eosio::same_payer, [](auto& r) {
            r.accepted_in_epoch = 500ULL;
            r.unclaimed_rewards = eosio::asset(0LL, qrandom_paradice::QRNG_SYMBOL);
        });
        gens.modify(gens.find(gen_m2a.value), eosio::same_payer, [](auto& r) {
            r.accepted_in_epoch = 1ULL;
            r.unclaimed_rewards = eosio::asset(0LL, qrandom_paradice::QRNG_SYMBOL);
        });
        gens.modify(gens.find(gen_m2b.value), eosio::same_payer, [](auto& r) {
            r.accepted_in_epoch = 2ULL;
            r.unclaimed_rewards = eosio::asset(0LL, qrandom_paradice::QRNG_SYMBOL);
        });
        gens.modify(gens.find(gen_q.value), eosio::same_payer, [](auto& r) {
            r.accepted_in_epoch = 300ULL;
            r.quarantined       = true;
            r.unclaimed_rewards = eosio::asset(0LL, qrandom_paradice::QRNG_SYMBOL);
        });
    }

    // Fund buyer with SPX cred_escrow, buy 10 credits (= 50.0000 SPX = 500,000 units)
    const int64_t gross_spx = 500000LL;
    notify_spx.on_spx_transfer(buyer, self, eosio::asset(gross_spx, qrandom_paradice::SPX_SYMBOL), "cred_escrow");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(papp, true);
    con.buycred(papp, buyer, 10ULL);

    // Helper asserting zero QRNG_SYMBOL token actions in dispatched list
    auto assert_no_qrng_token_actions = [&](const char* stage) {
        for (const auto& act : eosio::test_env::dispatched_actions()) {
            if (act.act_name == "retire"_n) {
                const auto a = eosio::unpack<std::tuple<eosio::asset, std::string>>(act.packed_args);
                eosio::check(std::get<0>(a).symbol == qrandom_paradice::SPX_SYMBOL, stage);
            } else if (act.act_name == "issue"_n) {
                eosio::check(false, stage);
            } else if (act.act_name == "transfer"_n) {
                const auto a = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
                eosio::check(std::get<2>(a).symbol == qrandom_paradice::SPX_SYMBOL, stage);
            }
        }
    };

    // Consume all 10 credits -> 20% burn (100,000), 70% pool (350,000), 10% treas (50,000)
    eosio::test_env::clear_dispatched_actions();
    con.consumecred(papp, buyer, 10ULL, 9001ULL);
    int64_t burned_on_use = 0LL;
    int64_t treas_on_use  = 0LL;
    {
        assert_no_qrng_token_actions("[SPX-WF] zero QRNG actions during consumecred");
        for (const auto& act : eosio::test_env::dispatched_actions()) {
            if (act.act_name == "retire"_n) {
                const auto a = eosio::unpack<std::tuple<eosio::asset, std::string>>(act.packed_args);
                burned_on_use += std::get<0>(a).amount;
            } else if (act.act_name == "transfer"_n) {
                const auto a = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
                eosio::check(std::get<1>(a) == treas, "[SPX-WF] treasury transfer recipient mismatch");
                treas_on_use += std::get<2>(a).amount;
            }
        }
        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        const auto cfg = cfg_tbl.get();
        eosio::check(burned_on_use == 100000LL, "[SPX-WF] 20% burn (10% direct + 10% Mech C) mismatch");
        eosio::check(treas_on_use == 50000LL, "[SPX-WF] 10% net treasury mismatch");
        eosio::check(cfg.epoch_fee_pool_units == 350000LL, "[SPX-WF] 70% escrowed pool mismatch");
        eosio::check(cfg.cumulative_burned_units == 100000LL, "[SPX-WF] cumulative_burned_units mismatch");
        eosio::check(cfg.mech_c_burned_units == 50000LL, "[SPX-WF] mech_c_burned_units mismatch");
        eosio::check(burned_on_use + treas_on_use + cfg.epoch_fee_pool_units == gross_spx, "[SPX-WF] consumecred conservation");
    }

    // Distribute epoch 1 -> gen_pool = 200,000 (40%), val_pool = 150,000 (30%), dust -> treasury
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(verif, true);
    con.distribute(1ULL);
    int64_t dust_to_treas = 0LL;
    {
        assert_no_qrng_token_actions("[SPX-WF] zero QRNG actions during distribute");
        for (const auto& act : eosio::test_env::dispatched_actions()) {
            eosio::check(act.act_name == "transfer"_n, "[SPX-WF] distribute may only emit SPX dust transfer");
            const auto a = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
            eosio::check(std::get<1>(a) == treas, "[SPX-WF] dust transfer must target treasury");
            dust_to_treas += std::get<2>(a).amount;
        }
        qrandom_paradice_contract::generators_table gens(self, self.value);
        qrandom_paradice_contract::validators_table vals_tbl(self, self.value);
        // Mode-1 & quarantined MUST get 0 and have accepted_in_epoch reset to 0!
        eosio::check(gens.get(gen_m1.value).unclaimed_rewards.amount == 0LL, "[SPX-WF] Mode-1 must be excluded from rewards");
        eosio::check(gens.get(gen_m1.value).accepted_in_epoch == 0ULL, "[SPX-WF] Mode-1 accepted_in_epoch must reset");
        eosio::check(gens.get(gen_q.value).unclaimed_rewards.amount == 0LL, "[SPX-WF] quarantined must be excluded");
        eosio::check(gens.get(gen_q.value).accepted_in_epoch == 0ULL, "[SPX-WF] quarantined accepted_in_epoch must reset");

        // Mode-2 rows upgraded cleanly from "0.0000 QRNG" -> "SPX" with exact 1:2 split (66,666 + 133,333 = 199,999, dust = 1)
        const auto& r_a = gens.get(gen_m2a.value);
        const auto& r_b = gens.get(gen_m2b.value);
        eosio::check(r_a.unclaimed_rewards == eosio::asset(66666LL, qrandom_paradice::SPX_SYMBOL), "[SPX-WF] gen_m2a SPX payout mismatch");
        eosio::check(r_b.unclaimed_rewards == eosio::asset(133333LL, qrandom_paradice::SPX_SYMBOL), "[SPX-WF] gen_m2b SPX payout mismatch");
        eosio::check(r_a.accepted_in_epoch == 0ULL && r_b.accepted_in_epoch == 0ULL, "[SPX-WF] Mode-2 accepted_in_epoch must reset");
        eosio::check(dust_to_treas == 1LL, "[SPX-WF] expected exact 1 unit rounding dust to treasury");

        int64_t val_sum = 0LL;
        for (const auto& v : vals) {
            const auto& vr = vals_tbl.get(v.value);
            eosio::check(vr.unclaimed_rewards == eosio::asset(50000LL, qrandom_paradice::SPX_SYMBOL), "[SPX-WF] validator SPX payout mismatch");
            eosio::check(vr.blocks_in_epoch == 0U, "[SPX-WF] validator blocks_in_epoch must reset");
            val_sum += vr.unclaimed_rewards.amount;
        }
        const int64_t total_accounted = burned_on_use + treas_on_use + dust_to_treas +
                                        r_a.unclaimed_rewards.amount + r_b.unclaimed_rewards.amount + val_sum;
        eosio::check(total_accounted == gross_spx, "[SPX-WF] exact 0-dust-lost conservation violated");

        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        eosio::check(cfg_tbl.get().epoch_fee_pool_units == 0LL, "[SPX-WF] pool must drain to 0");
        eosio::check(cfg_tbl.get().current_epoch_id == 2ULL, "[SPX-WF] current_epoch_id must increment");
    }

    // Claim rewards in SPX for Mode-2 generator and validator; verify zero QRNG actions
    int64_t total_claimed = 0LL;
    auto claim_and_check = [&](eosio::name actor, int64_t expected) {
        eosio::test_env::clear_dispatched_actions();
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(actor, true);
        con.claimreward(actor);
        assert_no_qrng_token_actions("[SPX-WF] zero QRNG actions during claimreward");
        const auto& acts = eosio::test_env::dispatched_actions();
        eosio::check(acts.size() == 1U && acts[0U].account == tok && acts[0U].act_name == "transfer"_n, "[SPX-WF] claimreward SPX transfer");
        const auto a = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0U].packed_args);
        eosio::check(std::get<1>(a) == actor && std::get<2>(a) == eosio::asset(expected, qrandom_paradice::SPX_SYMBOL), "[SPX-WF] claimreward amount/symbol");
        total_claimed += expected;
    };
    claim_and_check(gen_m2a, 66666LL);
    claim_and_check(gen_m2b, 133333LL);
    for (const auto& v : vals) {
        claim_and_check(v, 50000LL);
    }
    eosio::check(burned_on_use + treas_on_use + dust_to_treas + total_claimed == gross_spx, "[SPX-WF] post-claim conservation violated");

    // Mode-1 has nothing to claim
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(gen_m1, true);
    eosio::check(expect_throws([&]() { con.claimreward(gen_m1); }), "[SPX-WF] Mode-1 must have nothing to claim");

    // Mixed non-zero reward symbols across generator + validator rows must cleanly revert
    {
        qrandom_paradice_contract::generators_table gens(self, self.value);
        qrandom_paradice_contract::validators_table vals_tbl(self, self.value);
        gens.modify(gens.find(gen_m2a.value), eosio::same_payer, [](auto& r) {
            r.unclaimed_rewards = eosio::asset(10LL, qrandom_paradice::SPX_SYMBOL);
        });
        vals_tbl.emplace(self, [&](auto& r) {
            r.producer          = gen_m2a;
            r.blocks_in_epoch   = 0U;
            r.unclaimed_rewards = eosio::asset(10LL, qrandom_paradice::QRNG_SYMBOL);
        });
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(gen_m2a, true);
        eosio::check(expect_throws([&]() { con.claimreward(gen_m2a); }), "[SPX-WF] mixed non-zero symbols must revert");
    }
}

void test_m1_spax_qrc_v4_lafortuna_vaults_amm_staking() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1702000000U;

    const eosio::name self  = "qrand.m1test"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name verif = "spade.verif"_n;
    const eosio::name treas = "spade.treas"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name papp  = "paradice.app"_n;

    // 8 live gensticks backfilled across 3 distinct operator groups: epacegen1111, epacegen2222, spade.fleet
    const eosio::name g_ep1 = "epacegen1111"_n;
    const eosio::name g_ep2 = "epacegen2222"_n;
    const eosio::name g_fl1 = "fleetstick11"_n;
    const eosio::name g_fl2 = "fleetstick12"_n;
    const eosio::name g_fl3 = "fleetstick13"_n;
    const eosio::name g_fl4 = "fleetstick14"_n;
    const eosio::name g_fl5 = "fleetstick15"_n;
    const eosio::name g_fl6 = "fleetstick16"_n;
    const std::array<eosio::name, 8> all_gens = {g_ep1, g_ep2, g_fl1, g_fl2, g_fl3, g_fl4, g_fl5, g_fl6};
    const std::array<eosio::name, 5> vals = {
        "val.guard111"_n, "val.guard112"_n, "val.guard113"_n, "val.guard114"_n, "val.guard115"_n
    };
    const eosio::checksum256 cid = eosio::sha256("sp8de-m1-savanna-chain", 22U);

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_tok(self, tok);

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 1U);
    con.setchainid(cid);
    for (const auto& v : vals) {
        con.regvalidator(v, 100U);
    }

    const auto ca_v2 = EphemeralStickKey::generate("m1_ca_v2");
    std::vector<EphemeralStickKey> sticks;
    std::vector<EphemeralStickKey> enclaves;
    for (size_t i = 0U; i < all_gens.size(); ++i) {
        sticks.push_back(EphemeralStickKey::generate("m1_stick_" + std::to_string(i)));
        enclaves.push_back(EphemeralStickKey::generate("m1_encl_" + std::to_string(i)));
    }
    con.pubhwbatch(10ULL, 2U, eosio::checksum256{}, ca_v2.pub_r1, 32U, true, "m1-live-batch");

    // Seed pre-migration state: SPX / QRNG, plus epacegen1111 = 42.0000 QRNG unclaimed
    for (size_t i = 0U; i < all_gens.size(); ++i) {
        const eosio::name g = all_gens[i];
        const uint32_t ser  = 5000U + static_cast<uint32_t>(i);
        const uint64_t chip = 500ULL + static_cast<uint64_t>(i);
        notify_tok.on_spx_transfer(g, self, eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake");

        const auto cert = qrandom_paradice::pack_hbbi_cert_72b(1U, 8U, ser, sticks[i].raw_xy_64b);
        const auto ca_sig = ca_v2.sign_digest(paradice::ristretto::compute_hbbi_hw_cert_digest_v2(cid, self, g, cert));

        const eosio::checksum256 nonce_32b = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("nonce", 5U));
        const auto f_reg = make_qc51_frame(static_cast<uint8_t>(10U + i));
        const auto fd_reg = eosio::sha256(reinterpret_cast<const char*>(f_reg.data()), 32U);
        const auto voucher = ca_v2.sign_digest(qrandom_paradice::compute_enclave_voucher_digest_v1(cid, self, g, ser, sticks[i].pub_r1, enclaves[i].pub_r1));
        const auto ebind   = enclaves[i].sign_digest(qrandom_paradice::compute_qrng_enclave_bind_digest_v1(cid, self, g, chip, ser, sticks[i].pub_r1, nonce_32b, fd_reg));

        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g, true);
        con.reggenhw2(g, 10ULL, chip, enclaves[i].pub_r1, sticks[i].raw_xy_64b, ser, 1U, 8U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
                      nonce_32b, {}, ca_sig, f_reg, sticks[i].sign_digest(fd_reg), voucher, ebind);
    }

    // Inject epacegen1111 legacy unclaimed 42.0000 QRNG before migratesym
    {
        qrandom_paradice_contract::generators_table gens_t(self, self.value);
        gens_t.modify(gens_t.find(g_ep1.value), eosio::same_payer, [](auto& r) {
            r.unclaimed_rewards = eosio::asset(420000LL, qrandom_paradice::QRNG_SYMBOL);
        });
    }

    // Execute migratesym: preserves 42.0000 as QRC, backfills 8 sticks into 3 groups, initializes jackpots & qrandcfg2
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    con.migratesym(admin);
    {
        qrandom_paradice_contract::generators_table gens_t(self, self.value);
        eosio::check(gens_t.get(g_ep1.value).unclaimed_rewards == eosio::asset(420000LL, qrandom_paradice::QRC_SYMBOL),
                     "[M1] epacegen1111 42.0000 unclaimed_rewards must preserve amount in QRC");
        qrandom_paradice_contract::genmeta_table gmeta(self, self.value);
        eosio::check(gmeta.get(g_ep1.value).operator_group_id == "epacegen1111"_n, "[M1] epacegen1111 group");
        eosio::check(gmeta.get(g_ep2.value).operator_group_id == "epacegen2222"_n, "[M1] epacegen2222 group");
        eosio::check(gmeta.get(g_fl1.value).operator_group_id == "spade.fleet"_n &&
                     gmeta.get(g_fl6.value).operator_group_id == "spade.fleet"_n, "[M1] 6 fleet sticks -> spade.fleet");
        qrandom_paradice_contract::qrandcfg2_singleton c2(self, self.value);
        eosio::check(c2.get().migrated_to_spax && c2.get().migrated_to_qrc, "[M1] qrandcfg2 migrated");
    }

    // Mode-2 submitbatch2 still works cleanly post-cutover, AND submitbatch3 derives 16 words cleanly!
    {
        const auto f_b2 = make_qc51_frame(99U);
        const auto fd_b2 = eosio::sha256(reinterpret_cast<const char*>(f_b2.data()), 32U);
        const std::vector<uint16_t> vals_b2 = {11U, 22U, 33U};
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g_ep1, true);
        con.submitbatch2(g_ep1, 1ULL, vals_b2, f_b2, sticks[0].sign_digest(fd_b2),
                         enclaves[0].sign_digest(qrandom_paradice::compute_batch_hw_digest_v2(cid, self, g_ep1, 500ULL, 1ULL, vals_b2, fd_b2)));

        const auto f_b3 = make_qc51_frame(100U);
        const auto frame96_b3 = make_seed_qc51_96b_test(f_b3, sticks[0]);
        eosio::signature esig_b3{};
        make_batch_v3_enclave_sig_test(cid, self, g_ep1, 2ULL, f_b3, enclaves[0], esig_b3);
        con.submitbatch3(g_ep1, 2ULL, frame96_b3, esig_b3);
    }

    // V4 committkt4 + revealtkt2 + strict V3 vs V4 gating + La Fortuna distinct-group assignbeacon
    auto commit_v4_ticket = [&](size_t gidx, uint64_t seq, uint8_t seed_tag, uint8_t att_tag,
                                std::vector<uint8_t>& out_seed96, std::vector<std::vector<uint8_t>>& out_recov,
                                bool corrupt_seed_sig = false) -> uint64_t {
        const eosio::name g = all_gens[gidx];
        const uint64_t chip = 500ULL + gidx;
        const auto att_f = make_qc51_frame(att_tag);
        const auto att_fd = eosio::sha256(reinterpret_cast<const char*>(att_f.data()), 32U);
        const auto seed_f = make_qc51_frame(seed_tag);
        out_seed96 = make_seed_qc51_96b_test(seed_f, sticks[gidx]);
        if (corrupt_seed_sig) {
            out_seed96[35U] ^= 0xFFU; // invalid P-256 signature inside honest share_commitments!
        }
        const auto seed_cm = make_seed_commit_v4_test(out_seed96);
        const auto ch = make_ticket_commit_v4_test(chip, seq, seed_cm);
        std::vector<eosio::checksum256> sh_cm;
        std::vector<std::vector<uint8_t>> enc_sh;
        build_v4_shares_test(out_seed96, seed_tag, sh_cm, enc_sh, out_recov);

        qrandom_paradice_contract::config_singleton cfg_tbl(self, self.value);
        const uint64_t tid = cfg_tbl.get().next_ticket_id;
        const auto hd = make_ticket_hw_v3(cid, self, g, chip, seq, att_fd, ch);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g, true);
        con.committicket5(g, chip, seq, ch, sh_cm, enc_sh, {}, att_f, sticks[gidx].sign_digest(att_fd), enclaves[gidx].sign_digest(hd));
        for (const auto& v : vals) {
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(v, true);
            con.ackticket(v, tid);
        }
        return tid;
    };

    std::vector<uint8_t> s96_ep1, s96_ep2, s96_fl1;
    std::vector<std::vector<uint8_t>> rec_ep1, rec_ep2, rec_fl1;
    const uint64_t vt1 = commit_v4_ticket(0U, 10ULL, 111U, 211U, s96_ep1, rec_ep1);
    const uint64_t vt2 = commit_v4_ticket(1U, 10ULL, 112U, 212U, s96_ep2, rec_ep2);
    const uint64_t vt3 = commit_v4_ticket(2U, 10ULL, 113U, 213U, s96_fl1, rec_fl1);

    // Fund papp with 100.0000 QRC = 20 credits (price = 5.0000 QRC -> 45/10/15/15/15 waterfall!)
    notify_tok.on_spx_transfer(papp, self, eosio::asset(1000000LL, qrandom_paradice::QRC_SYMBOL), "buycred");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(papp, true);
    const eosio::checksum256 bctx = eosio::sha256("m1_lafortuna_ctx", 16U);
    con.assignbeacon(papp, 9001ULL, {}, bctx); // auto-pick!

    // V3 revealticket MUST reject V4 ticket!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g_ep1, true);
    eosio::check(expect_throws([&]() {
        con.revealticket(g_ep1, vt1, std::vector<uint8_t>(32U, 1U));
    }), "[M1] V3 revealticket must reject V4 ticket");
    con.revealticket2(g_ep1, vt1, s96_ep1);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g_ep2, true);
    con.revealticket2(g_ep2, vt2, s96_ep2);

    // Miss 30s V4 window for g_fl1 -> RECOVERED_VERIFIED (1-miss grace, guardian bounty, ZERO bond slash!)
    eosio::test_env::mock_now_sec() += qrandom_paradice::V4_TICKET_REVEAL_WINDOW_SEC + 2U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(vals[0], true);
    con.recovticket(vals[0], 9001ULL, vt3, {rec_fl1[0], rec_fl1[2], rec_fl1[4]});
    {
        qrandom_paradice_contract::entropytickets_table tks(self, self.value);
        eosio::check(tks.get(vt3).status == static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::RECOVERED_VERIFIED),
                     "[M1] V4 valid recovticket -> RECOVERED_VERIFIED");
        qrandom_paradice_contract::generators_table gens_t(self, self.value);
        eosio::check(!gens_t.get(g_fl1.value).quarantined, "[M1] 1st miss grace must NOT quarantine generator");
        qrandom_paradice_contract::guardrewards_table grews(self, self.value);
        eosio::check(grews.get(vals[0].value).unclaimed_qrc_units == 7500LL,
                     "[M1] guardian receives pool-backed 15% (1/3) QRC bounty (7500 units)");
    }

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(papp, true);
    con.drawbeacon(papp, 9001ULL, {}, bctx);

    // 45/10/15/15/15 QRC waterfall conservation verification
    {
        qrandom_paradice_contract::qrandcfg2_singleton c2(self, self.value);
        qrandom_paradice_contract::poolmeta_singleton pm(self, self.value);
        const auto c2v = c2.get();
        const auto pmv = pm.get();
        // 3 credits * 5.0000 QRC = 15.0000 QRC (150,000 units); 7,500 forfeited from gen_15 to guardian recovticket
        eosio::check(pmv.last_epoch_qrc_pool == 150000LL, "[M1] QRC pool 15.0000");
        eosio::check(pmv.last_bp_pool_units == 67500LL, "[M1] 45% BP+staker pool");
        eosio::check(pmv.last_guard_pool_units == 15000LL, "[M1] 10% guard pool");
        eosio::check(pmv.last_gen_pool_units == 15000LL, "[M1] 15% gen pool (22500 - 7500 recovticket bounty)");
        eosio::check(pmv.last_jackpot_pool_units == 22500LL, "[M1] 15% jackpot pool");
        eosio::check(c2v.bootstrap_reserve_units == 4500LL, "[M1] 3% bootstrap reserve");
        eosio::check(c2v.total_qrc_burned_units == 18000LL, "[M1] 12% permanent QRC burn");
    }

    // Delegated Stick Bond Vault (80/20 split: 80% operator / 20% backers), BP Stakers + RAM fee pool, AMM, Jackpots
    eosio::check(qrandom_paradice::DEFAULT_VAULT_OP_CUT_BPS == 8000U, "[M1] default vault operator cut 80%");
    const eosio::name backer1 = "backer111111"_n;
    const eosio::name staker1 = "staker111111"_n;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g_ep2, true);
    con.openvault(g_ep2, qrandom_paradice::DEFAULT_VAULT_OP_CUT_BPS);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(vals[0], true);
    con.setbppoolcfg(vals[0], true, 0LL);
    notify_tok.on_spx_transfer(backer1, self, eosio::asset(1000000LL, qrandom_paradice::SPAX_SYMBOL), "vault_back:epacegen2222");
    notify_tok.on_spx_transfer(staker1, self, eosio::asset(2000000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:val.guard111");
    notify_tok.on_spx_transfer("eosio.ramfee"_n, self, eosio::asset(100000LL, qrandom_paradice::SPAX_SYMBOL), "ramfee_bp_pool");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    con.syncbpstats(admin, vals[0], 100U);
    con.distribute(1ULL);

    // g_ep1 and g_ep2 each revealed 1 ticket -> 15000 / 2 = 7500 QRC each (submitbatch2/3 randpool adds 0 extra!)
    // g_ep2 80/20 vault: 20% (1500) to backer1, 80% (6000) to g_ep2 operator!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(backer1, true);
    eosio::test_env::clear_dispatched_actions();
    con.claimvault(backer1, g_ep2);
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U, "[M1] backer1 vault QRC claim");
    {
        const auto tr = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(
            eosio::test_env::dispatched_actions()[0].packed_args);
        eosio::check(std::get<2>(tr) == eosio::asset(1500LL, qrandom_paradice::QRC_SYMBOL),
                     "[M1] 80/20 vault backer1 receives 20% (1500 QRC units)");
    }

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(g_ep2, true);
    eosio::test_env::clear_dispatched_actions();
    con.claimvault(g_ep2, g_ep2);
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U, "[M1] g_ep2 operator vault QRC claim");
    {
        const auto tr = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(
            eosio::test_env::dispatched_actions()[0].packed_args);
        eosio::check(std::get<2>(tr) == eosio::asset(6000LL, qrandom_paradice::QRC_SYMBOL),
                     "[M1] 80/20 vault operator receives 80% (6000 QRC units)");
    }

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(staker1, true);
    eosio::test_env::clear_dispatched_actions();
    con.claimbpreward(staker1, vals[0]);
    eosio::check(eosio::test_env::dispatched_actions().size() == 2U, "[M1] BP staker claims QRC + SPAX RAM fee");

    // AMM init with amm_in MUST debit credledger (zero double-withdraw), amm_seed skips credledger, SPAX strictly required
    {
        external::token_accounts_view_table t_accts(tok, self.value);
        auto sq = t_accts.find(qrandom_paradice::QRC_SYMBOL.code().raw());
        if (sq == t_accts.end()) {
            t_accts.emplace(tok, [&](auto& r) { r.balance = eosio::asset(50000000000LL, qrandom_paradice::QRC_SYMBOL); });
        } else {
            t_accts.modify(sq, eosio::same_payer, [&](auto& r) { r.balance = eosio::asset(50000000000LL, qrandom_paradice::QRC_SYMBOL); });
        }
        auto ss = t_accts.find(qrandom_paradice::SPAX_SYMBOL.code().raw());
        if (ss == t_accts.end()) {
            t_accts.emplace(tok, [&](auto& r) { r.balance = eosio::asset(50000000000LL, qrandom_paradice::SPAX_SYMBOL); });
        } else {
            t_accts.modify(ss, eosio::same_payer, [&](auto& r) { r.balance = eosio::asset(50000000000LL, qrandom_paradice::SPAX_SYMBOL); });
        }
    }
    notify_tok.on_spx_transfer(admin, self, eosio::asset(10000000LL, qrandom_paradice::QRC_SYMBOL), "amm_in");
    notify_tok.on_spx_transfer(admin, self, eosio::asset(50000000LL, qrandom_paradice::SPAX_SYMBOL), "amm_in");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    con.amm_init(admin, eosio::asset(10000000LL, qrandom_paradice::QRC_SYMBOL), eosio::asset(50000000LL, qrandom_paradice::SPAX_SYMBOL), 30U);
    eosio::check(expect_throws([&]() {
        con.withdrawcredescrow(admin, eosio::asset(10000LL, qrandom_paradice::QRC_SYMBOL));
    }), "[M1] amm_init must debit credledger[admin] so AMM reserve cannot be double-withdrawn");

    notify_tok.on_spx_transfer(admin, self, eosio::asset(10000LL, qrandom_paradice::QRC_SYMBOL), "amm_seed");
    eosio::check(expect_throws([&]() {
        con.withdrawcredescrow(admin, eosio::asset(10000LL, qrandom_paradice::QRC_SYMBOL));
    }), "[M1] amm_seed must NOT credit credledger");

    notify_tok.on_spx_transfer(admin, self, eosio::asset(10000LL, qrandom_paradice::QRC_SYMBOL), "amm_in");
    con.reconcileamm(admin, admin);
    eosio::check(expect_throws([&]() {
        con.withdrawcredescrow(admin, eosio::asset(10000LL, qrandom_paradice::QRC_SYMBOL));
    }), "[M1] reconcileamm must clear legacy credledger overlap");

    eosio::check(expect_throws([&]() {
        notify_tok.on_spx_transfer(papp, self, eosio::asset(1000000LL, qrandom_paradice::SPX_SYMBOL), "swapqrc");
    }), "[M1] swapqrc must reject legacy SPX symbol");
    eosio::check(expect_throws([&]() {
        notify_tok.on_spx_transfer(papp, self, eosio::asset(1000000LL, qrandom_paradice::SPX_SYMBOL), "refillqrc:paradice.app");
    }), "[M1] refillqrc must reject legacy SPX symbol");

    eosio::test_env::clear_dispatched_actions();
    notify_tok.on_spx_transfer(papp, self, eosio::asset(1000000LL, qrandom_paradice::SPAX_SYMBOL), "refillqrc:paradice.app");
    {
        qrandom_paradice_contract::ammstate_singleton amm_tbl(self, self.value);
        eosio::check(amm_tbl.get().spax_reserve == 51000000LL && amm_tbl.get().qrc_reserve < 10000000LL, "[M1] refillqrc swapped SPAX -> QRC");
    }

    // syncschedprc & draw5 MUST keep QRC_SYMBOL (never revert to QRNG_SYMBOL)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    con.syncschedprc(admin);
    {
        qrandom_paradice_contract::config_singleton cfg_t(self, self.value);
        eosio::check(cfg_t.get().random_price.symbol == qrandom_paradice::QRC_SYMBOL,
                     "[M1] syncschedprc must preserve QRC_SYMBOL post-migration");
    }

    // Epoch 2: randpool spam (submitbatch3) WITHOUT revealed tickets must earn 0 QRC on distribute(2)
    {
        qrandom_paradice_contract::generators_table gens_t(self, self.value);
        const int64_t g_ep1_before_ep2 = gens_t.get(g_ep1.value).unclaimed_rewards.amount;

        const auto f_b3_ep2 = make_qc51_frame(144U);
        const auto frame96_b3_ep2 = make_seed_qc51_96b_test(f_b3_ep2, sticks[0]);
        eosio::signature esig_b3_ep2{};
        make_batch_v3_enclave_sig_test(cid, self, g_ep1, 11ULL, f_b3_ep2, enclaves[0], esig_b3_ep2);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g_ep1, true);
        con.submitbatch3(g_ep1, 11ULL, frame96_b3_ep2, esig_b3_ep2);

        int64_t pm_pre_draw5 = 0LL;
        {
            qrandom_paradice_contract::poolmeta_singleton pm(self, self.value);
            pm_pre_draw5 = pm.get().last_gen_pool_units;
        }
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(papp, true);
        con.draw5(papp, 9002ULL);
        int64_t gross_ep2_fee = 0LL;
        {
            qrandom_paradice_contract::config_singleton cfg_t(self, self.value);
            const auto cfg_ep2 = cfg_t.get();
            eosio::check(cfg_ep2.random_price.symbol == qrandom_paradice::QRC_SYMBOL,
                         "[M1] draw5 must preserve QRC_SYMBOL post-migration");
            gross_ep2_fee = 5LL * cfg_ep2.random_price.amount;
        }
        const int64_t expected_ep2_gen_pool = static_cast<int64_t>(
            (static_cast<__uint128_t>(gross_ep2_fee) * qrandom_paradice::QRC_GEN_SHARE_BPS) / 10000U);
        eosio::check(expected_ep2_gen_pool > 0LL, "[M1] Epoch 2 fee pool must be positive after draw5");
        {
            qrandom_paradice_contract::poolmeta_singleton pm(self, self.value);
            const int64_t pm_post_draw5 = pm.get().last_gen_pool_units;
            eosio::check(pm_post_draw5 == pm_pre_draw5 + expected_ep2_gen_pool,
                         "[M1] Epoch 2 gen_15 must match 15% of gross draw5 QRC fee");
        }

        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(admin, true);
        con.distribute(2ULL);

        eosio::check(gens_t.get(g_ep1.value).unclaimed_rewards.amount == g_ep1_before_ep2,
                     "[M1] unbought randpool spam (0 revealed tickets) must earn 0 QRC");
        qrandom_paradice_contract::config_singleton cfg_after_ep2(self, self.value);
        eosio::check(cfg_after_ep2.get().epoch_fee_pool_units >= expected_ep2_gen_pool,
                     "[M1] unspent Epoch 2 gen_15 pool must carry forward when 0 tickets revealed");
    }

    // Epoch 3 regression (exchange #3): a trapped legacy non-QRC reward balance must never abort
    // distribute — the trapped generator's share is skipped and carried forward in the pool,
    // while healthy generators are paid in full. Pre-fix this reverted the entire epoch.
    {
        qrandom_paradice_contract::generators_table gens_t(self, self.value);
        qrandom_paradice_contract::genmeta_table gmeta_t(self, self.value);
        qrandom_paradice_contract::poolmeta_singleton pm(self, self.value);

        // Exact live-incident shape: non-zero SPAX leftover that no post-migration path can overwrite.
        gens_t.modify(gens_t.find(g_ep1.value), eosio::same_payer, [](auto& r) {
            r.unclaimed_rewards = eosio::asset(420000LL, qrandom_paradice::SPAX_SYMBOL);
        });
        // Host-test shortcut: inject per-epoch revealed-ticket earnings into the table distribute reads.
        for (const auto& gg : {g_ep1, g_fl1}) {
            gmeta_t.modify(gmeta_t.find(gg.value), eosio::same_payer, [](auto& r) {
                r.earned_qrc_tickets = eosio::asset(5LL, qrandom_paradice::QRC_SYMBOL);
            });
        }

        const int64_t pool_before = pm.get().last_gen_pool_units;
        eosio::check(pool_before > 0LL, "[M1] epoch 3 gen pool must be positive (carried forward)");
        const auto row_ep1 = gens_t.get(g_ep1.value);
        const auto row_fl1 = gens_t.get(g_fl1.value);
        eosio::check(!row_ep1.quarantined && !row_fl1.quarantined &&
                     row_ep1.quality_eff_bps >= 8000U && row_fl1.quality_eff_bps >= 8000U,
                     "[M1] epoch 3 both generators must be distribution-eligible");
        const int64_t w1   = 5LL * static_cast<int64_t>(row_ep1.quality_eff_bps);
        const int64_t w2   = 5LL * static_cast<int64_t>(row_fl1.quality_eff_bps);
        const int64_t wsum = w1 + w2;
        const int64_t pay_ep1 = static_cast<int64_t>(
            (static_cast<__uint128_t>(pool_before) * static_cast<__uint128_t>(w1)) / static_cast<__uint128_t>(wsum));
        const int64_t pay_fl1 = static_cast<int64_t>(
            (static_cast<__uint128_t>(pool_before) * static_cast<__uint128_t>(w2)) / static_cast<__uint128_t>(wsum));
        eosio::check(pay_ep1 > 0LL && pay_fl1 > 0LL, "[M1] epoch 3 shares must both be positive");
        const int64_t fl1_before = row_fl1.unclaimed_rewards.amount;

        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(admin, true);
        con.distribute(3ULL); // must NOT revert despite the trapped legacy row!

        eosio::check(gens_t.get(g_ep1.value).unclaimed_rewards == eosio::asset(420000LL, qrandom_paradice::SPAX_SYMBOL),
                     "[M1] trapped legacy SPAX row must remain untouched (no overwrite, no abort)");
        eosio::check(gens_t.get(g_fl1.value).unclaimed_rewards.amount == fl1_before + pay_fl1,
                     "[M1] healthy generator must still be paid in full despite trapped peer");
        eosio::check(pm.get().last_gen_pool_units == pay_ep1,
                     "[M1] trapped generator share must carry forward in the gen pool");
        qrandom_paradice_contract::config_singleton cfg_ep3(self, self.value);
        eosio::check(cfg_ep3.get().epoch_fee_pool_units >= pay_ep1,
                     "[M1] trapped carry must also remain backed in epoch_fee_pool_units");
        eosio::check(gmeta_t.get(g_ep1.value).earned_qrc_tickets.amount == 0LL &&
                     gmeta_t.get(g_fl1.value).earned_qrc_tickets.amount == 0LL,
                     "[M1] earned_qrc_tickets must reset for trapped and healthy rows alike");
    }

    // Draw Hourly Jackpot (30% of 22,500 = 6,750 QRC) after +3605s
    // SC-CRIT-05b: Before a post-due_ts beacon exists in `beacons`, drawjackpot MUST revert;
    // once a post-due_ts beacon (#200) exists, drawing subsequent beacons (#201 mutating latest_beacon_digest)
    // MUST NOT change the jackpot winner away from the FIRST post-due_ts beacon (#200)!
    eosio::test_env::mock_now_sec() += 3605U;
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(papp, true);
    eosio::check(expect_throws([&]() {
        con.drawjackpot(papp, 0U);
    }), "[SC-CRIT-05b] drawjackpot must reject pre-due_ts beacons before a post-due_ts beacon is drawn");
    {
        const uint32_t post_due_s = eosio::test_env::mock_now_sec();
        const eosio::checksum256 b200_dig = eosio::sha256("post_due_first_beacon_200", 25U);
        const eosio::checksum256 b201_dig = eosio::sha256("post_due_ground_beacon_201", 26U);
        qrandom_paradice_contract::beacons_table bcs(self, self.value);
        bcs.emplace(self, [&](auto& r) {
            r.beacon_id          = 200ULL;
            r.context_id         = 9200ULL;
            r.caller             = papp;
            r.ticket_ids         = {1ULL, 2ULL, 3ULL};
            r.generator_accounts = {g_ep1, g_ep2, g_fl1};
            r.beacon_digest      = b200_dig;
            r.drawn_at           = eosio::time_point_sec(post_due_s);
        });
        bcs.emplace(self, [&](auto& r) {
            r.beacon_id          = 201ULL;
            r.context_id         = 9201ULL;
            r.caller             = papp;
            r.ticket_ids         = {1ULL, 2ULL, 3ULL};
            r.generator_accounts = {g_ep1, g_ep2, g_fl1};
            r.beacon_digest      = b201_dig;
            r.drawn_at           = eosio::time_point_sec(post_due_s + 1U);
        });
        qrandom_paradice_contract::qrandcfg2_singleton c2_jp(self, self.value);
        auto c2v = c2_jp.get();
        c2v.latest_beacon_digest = b201_dig; // attacker tries overwriting latest_beacon_digest with #201!
        c2_jp.set(c2v, self);

        // Compute expected winner strictly from FIRST post-due_ts beacon (#200) over ACTIVE generators only
        // (`g_fl2..g_fl6` committed 0 tickets in the window and MUST be excluded by `genactivity`!)
        const std::vector<eosio::name> jp_cands = [&]() {
            std::vector<eosio::name> v = {g_ep1, g_ep2, g_fl1};
            std::sort(v.begin(), v.end(), [](eosio::name a, eosio::name b) { return a.value < b.value; });
            return v;
        }();
        uint8_t jp_buf[20U + 32U + 1U + 8U] = {0U};
        std::memcpy(jp_buf, "SP8DE_JACKPOT_V2_SEL", 20U);
        const auto a200 = b200_dig.extract_as_byte_array();
        std::memcpy(jp_buf + 20U, a200.data(), 32U);
        jp_buf[52U] = 0U; // tier_id = 0, draw_count = 0
        const auto jp_seed = eosio::sha256(reinterpret_cast<const char*>(jp_buf), sizeof(jp_buf)).extract_as_byte_array();
        const uint64_t m_jp = static_cast<uint64_t>(jp_cands.size());
        const uint64_t rem_jp = (UINT64_MAX - m_jp + 1ULL) % m_jp;
        const uint64_t max_acc_jp = UINT64_MAX - rem_jp;
        eosio::name expected_first_bcn_winner{};
        for (uint32_t att = 0U; att < 256U; ++att) {
            uint8_t sbuf[40U] = {0U};
            std::memcpy(sbuf, jp_seed.data(), 32U);
            sbuf[36U] = static_cast<uint8_t>(att & 0xFFU);
            const auto hh = eosio::sha256(reinterpret_cast<const char*>(sbuf), sizeof(sbuf)).extract_as_byte_array();
            uint64_t r64 = 0ULL;
            for (size_t b = 0U; b < 8U; ++b) r64 |= (static_cast<uint64_t>(hh[b]) << (8U * b));
            if (rem_jp == 0ULL || r64 <= max_acc_jp) {
                expected_first_bcn_winner = jp_cands[static_cast<size_t>(r64 % m_jp)];
                break;
            }
        }

        const uint32_t before_draw_ts = qrandom_paradice_contract::jackpots_table(self, self.value).get(0ULL).last_drawn_at.sec_since_epoch();
        con.drawjackpot(papp, 0U);
        qrandom_paradice_contract::jackpots_table jps_chk(self, self.value);
        eosio::check(jps_chk.get(0ULL).last_winner == expected_first_bcn_winner,
                     "[SC-CRIT-05b] drawjackpot must bind strictly to lowest post-due_ts beacon_id (#200) and active-ticket sticks");
        eosio::check(jps_chk.get(0ULL).last_drawn_at.sec_since_epoch() == before_draw_ts + 3600U,
                     "[BJ-2] drawjackpot last_drawn_at must advance by exact cadence_sec (zero schedule drift)");
    }

    // Faulty V4 ticket -> FAULT_UNVERIFIED without reverting + 100% bond confiscation!
    std::vector<uint8_t> bad96;
    std::vector<std::vector<uint8_t>> bad_recov;
    const uint64_t vt_bad = commit_v4_ticket(3U, 10ULL, 115U, 215U, bad96, bad_recov, true);
    {
        qrandom_paradice_contract::entropytickets_table tks(self, self.value);
        tks.modify(tks.find(vt_bad), eosio::same_payer, [&](auto& r) {
            r.status          = static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::COMMITTED);
            r.context_id      = 9999ULL;
            r.reveal_deadline = eosio::time_point_sec(eosio::test_env::mock_now_sec() - 1U);
        });
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(vals[0], true);
    con.recovticket(vals[0], 9999ULL, vt_bad, {bad_recov[0], bad_recov[2], bad_recov[4]});
    {
        qrandom_paradice_contract::entropytickets_table tks(self, self.value);
        eosio::check(tks.get(vt_bad).status == static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::FAULT_UNVERIFIED),
                     "[M1] forged V4 P-256 sig in recovticket -> FAULT_UNVERIFIED without reverting");
        qrandom_paradice_contract::generators_table gens_t(self, self.value);
        const auto& gr = gens_t.get(g_fl2.value);
        eosio::check(gr.quarantined && gr.staked_spx_units == 0LL, "[M1] FAULT_UNVERIFIED confiscates 100% bond & quarantines");
    }

    // Revokestick permanently blocks serial
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    con.revokestick(admin, 5004U, "M1 compromised stick test");
    {
        qrandom_paradice_contract::generators_table gens_t(self, self.value);
        eosio::check(gens_t.get(g_fl3.value).quarantined, "[M1] revokestick quarantines owner");
    }

    // Ecosystem game contracts (spade.roul / arcade / bj21 / chess / poker) authorized on consumecred; rogue rejected
    const eosio::name bot_consumer = "pkrbot111111"_n;
    notify_tok.on_spx_transfer(bot_consumer, self, eosio::asset(100000LL, qrandom_paradice::QRC_SYMBOL), "buycred");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth("spade.roul"_n, true);
    con.consumecred("spade.roul"_n, bot_consumer, 1ULL, 777ULL);
    {
        qrandom_paradice_contract::credits_table creds(self, self.value);
        eosio::check(creds.get(bot_consumer.value).balance_credits == 1ULL,
                     "[M1] spade.roul consumecred for third-party consumer must decrement credits");
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth("rogue.caller"_n, true);
    eosio::check(expect_throws([&]() {
        con.consumecred("rogue.caller"_n, bot_consumer, 1ULL, 778ULL);
    }), "[M1] unauthorized caller on consumecred must revert");

    // --- Post-M1 Hardening Regressions (CRIT-04, CRIT-05, HIGH-04, HIGH-05, HIGH-06, MED-04, MED-05) ---
    {
        // CRIT-05: Minimum 1.0000 SPAX (10000 units) on vault_back & bp_stake + operator_cut_bps hike ban while backed
        eosio::check(expect_throws([&]() {
            notify_tok.on_spx_transfer(backer1, self, eosio::asset(9999LL, qrandom_paradice::SPAX_SYMBOL), "vault_back:epacegen2222");
        }), "[CRIT-05] vault_back < 1.0000 SPAX must revert");
        eosio::check(expect_throws([&]() {
            notify_tok.on_spx_transfer(staker1, self, eosio::asset(9999LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:val.guard111");
        }), "[CRIT-05] bp_stake < 1.0000 SPAX must revert");
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g_ep2, true);
        eosio::check(expect_throws([&]() {
            con.openvault(g_ep2, 8500U); // > 8000U while total_backed_spax == 1,000,000 > 0
        }), "[CRIT-05] openvault must forbid increasing operator_cut_bps while vault holds backed SPAX");
        con.openvault(g_ep2, 7500U); // lowering cut in favor of backers remains allowed!

        // CRIT-05: drawjackpot when all eligible generators have trapped legacy non-QRC balances MUST fallback to guardrewards (0 pot destruction)
        qrandom_paradice_contract::generators_table gens_t(self, self.value);
        qrandom_paradice_contract::bondvaults_table vaults_t(self, self.value);
        // Temporarily unbond vault (Step 1 of 72h 2-step unbond!) so g_ep2 hits generators_table path, and trap g_ep2 + g_fl1 with legacy SPAX balance
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(backer1, true);
        eosio::test_env::clear_dispatched_actions();
        con.unbondvault(backer1, g_ep2, 1000000LL);
        eosio::check(vaults_t.get(g_ep2.value).total_backed_spax == 0LL, "g_ep2 vault backed balance must drop to 0 immediately on Step-1 unbond");
        eosio::check(eosio::test_env::dispatched_actions().empty(),
                     "[SC-CRIT-05c] Step-1 unbondvault must enter 72h cooldown with 0 immediate SPAX transfer");
        eosio::check(expect_throws([&]() {
            con.unbondvault(backer1, g_ep2, 1000000LL);
        }), "[SC-CRIT-05c] Step-2 unbondvault claim before 72h cooldown must revert");
        const auto saved_ep1_rew = gens_t.get(g_ep1.value).unclaimed_rewards;
        const auto saved_ep2_rew = gens_t.get(g_ep2.value).unclaimed_rewards;
        const auto saved_fl1_rew = gens_t.get(g_fl1.value).unclaimed_rewards;
        gens_t.modify(gens_t.find(g_ep1.value), eosio::same_payer, [](auto& r) {
            r.unclaimed_rewards = eosio::asset(33333LL, qrandom_paradice::SPAX_SYMBOL);
        });
        gens_t.modify(gens_t.find(g_ep2.value), eosio::same_payer, [](auto& r) {
            r.unclaimed_rewards = eosio::asset(11111LL, qrandom_paradice::SPAX_SYMBOL);
        });
        gens_t.modify(gens_t.find(g_fl1.value), eosio::same_payer, [](auto& r) {
            r.unclaimed_rewards = eosio::asset(22222LL, qrandom_paradice::SPAX_SYMBOL);
        });
        qrandom_paradice_contract::jackpots_table jps(self, self.value);
        const int64_t daily_pot = jps.get(1ULL).pool_qrc_units;
        eosio::check(daily_pot > 0LL, "[CRIT-05] daily jackpot pot must be positive");
        eosio::test_env::mock_now_sec() += 86405U;
        {
            qrandom_paradice_contract::beacons_table bcs(self, self.value);
            bcs.emplace(self, [&](auto& r) {
                r.beacon_id          = 202ULL;
                r.context_id         = 9202ULL;
                r.caller             = papp;
                r.ticket_ids         = {1ULL, 2ULL, 3ULL};
                r.generator_accounts = {g_ep1, g_ep2, g_fl1};
                r.beacon_digest      = eosio::sha256("post_due_daily_beacon_202", 25U);
                r.drawn_at           = eosio::time_point_sec(eosio::test_env::mock_now_sec());
            });
        }
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(papp, true);
        con.drawjackpot(papp, 1U); // Daily jackpot -> winner has trapped SPAX row -> MUST credit guardrewards[winner]!
        const eosio::name jp_winner = jps.get(1ULL).last_winner;
        qrandom_paradice_contract::guardrewards_table grews(self, self.value);
        eosio::check(grews.find(jp_winner.value) != grews.end() && grews.get(jp_winner.value).unclaimed_qrc_units >= daily_pot,
                     "[CRIT-05] trapped-winner jackpot pot must be preserved in guardrewards instead of destroyed");
        // Restore rewards & complete Step-2 vault unbond after remaining 72h cooldown elapses
        gens_t.modify(gens_t.find(g_ep1.value), eosio::same_payer, [&](auto& r) { r.unclaimed_rewards = saved_ep1_rew; });
        gens_t.modify(gens_t.find(g_ep2.value), eosio::same_payer, [&](auto& r) { r.unclaimed_rewards = saved_ep2_rew; });
        gens_t.modify(gens_t.find(g_fl1.value), eosio::same_payer, [&](auto& r) { r.unclaimed_rewards = saved_fl1_rew; });
        eosio::test_env::mock_now_sec() += (qrandom_paradice_contract::MIN_VAULT_UNBOND_SEC - 86400U);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(backer1, true);
        eosio::test_env::clear_dispatched_actions();
        con.unbondvault(backer1, g_ep2, 1000000LL);
        eosio::check(eosio::test_env::dispatched_actions().size() == 1U,
                     "[SC-CRIT-05c] Step-2 unbondvault after 72h must release SPAX transfer");

        // CRIT-04: Unregistered submitter rejected in recovticket; unbought probation ticket awards 0 guard_fee and 0 earned_qrc_tickets + saturates probation_ticket_cycles at 255
        std::vector<uint8_t> prob96_a, prob96_b;
        std::vector<std::vector<uint8_t>> prob_rec_a, prob_rec_b;
        const uint64_t vt_prob_a = commit_v4_ticket(0U, 20ULL, 160U, 220U, prob96_a, prob_rec_a);
        const uint64_t vt_prob_b = commit_v4_ticket(0U, 21ULL, 161U, 221U, prob96_b, prob_rec_b);
        qrandom_paradice_contract::entropytickets_table tks(self, self.value);
        qrandom_paradice_contract::genmeta_table gmeta_t(self, self.value);
        gmeta_t.modify(gmeta_t.find(g_ep1.value), eosio::same_payer, [&](auto& r) {
            r.tier                    = 1U;
            r.probation_since         = eosio::time_point_sec(eosio::test_env::mock_now_sec());
            r.probation_ticket_cycles = 255U;
            r.probation_clean_frames  = 0U; // keep in probation so cycles saturate at 255 without graduating
            r.earned_qrc_tickets      = eosio::asset(0LL, qrandom_paradice::QRC_SYMBOL);
        });
        tks.modify(tks.find(vt_prob_a), eosio::same_payer, [&](auto& r) {
            r.status     = static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::PROBATION_COMMITTED);
            r.context_id = 0ULL;
        });
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g_ep1, true);
        con.revealticket2(g_ep1, vt_prob_a, prob96_a);
        eosio::check(gmeta_t.get(g_ep1.value).probation_ticket_cycles == 255U,
                     "[CRIT-04] probation_ticket_cycles must saturate at 255 instead of wrapping to 0");
        eosio::check(gmeta_t.get(g_ep1.value).earned_qrc_tickets.amount == 0LL,
                     "[CRIT-04] probation revealtkt2 must earn 0 QRC tickets");

        tks.modify(tks.find(vt_prob_b), eosio::same_payer, [&](auto& r) {
            r.status          = static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::PROBATION_COMMITTED);
            r.context_id      = 0ULL;
            r.reveal_deadline = eosio::time_point_sec(eosio::test_env::mock_now_sec() - 1U);
        });
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth("unreg.sub111"_n, true);
        eosio::check(expect_throws([&]() {
            con.recovticket("unreg.sub111"_n, 12345ULL, vt_prob_b, {prob_rec_b[0], prob_rec_b[2], prob_rec_b[4]});
        }), "[CRIT-04] unregistered submitter must be rejected by recovticket");

        const int64_t val0_rew_before = grews.get(vals[0].value).unclaimed_qrc_units;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(vals[0], true);
        con.recovticket(vals[0], 12345ULL, vt_prob_b, {prob_rec_b[0], prob_rec_b[2], prob_rec_b[4]});
        eosio::check(grews.get(vals[0].value).unclaimed_qrc_units == val0_rew_before,
                     "[CRIT-04] unbought probation ticket recovticket must award 0 guard_fee");

        // HIGH-04: FAULT_UNVERIFIED confiscates min(staked_spx_units, escrowed_bond) — never exceeds genescrow.locked_spx_units!
        gmeta_t.modify(gmeta_t.find(g_ep1.value), eosio::same_payer, [](auto& r) { r.tier = 0U; });
        std::vector<uint8_t> unb96;
        std::vector<std::vector<uint8_t>> unb_rec;
        const uint64_t vt_unbacked = commit_v4_ticket(0U, 22ULL, 162U, 222U, unb96, unb_rec, true);
        qrandom_paradice_contract::genescrow_table esc_t(self, self.value);
        const int64_t saved_ep1_esc = esc_t.get(g_ep1.value).locked_spx_units;
        esc_t.modify(esc_t.find(g_ep1.value), eosio::same_payer, [](auto& r) { r.locked_spx_units = 0LL; });
        tks.modify(tks.find(vt_unbacked), eosio::same_payer, [&](auto& r) {
            r.status          = static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::COMMITTED);
            r.context_id      = 54321ULL;
            r.reveal_deadline = eosio::time_point_sec(eosio::test_env::mock_now_sec() - 1U);
        });
        eosio::test_env::clear_dispatched_actions();
        eosio::test_env::set_auth(vals[0], true);
        con.recovticket(vals[0], 54321ULL, vt_unbacked, {unb_rec[0], unb_rec[2], unb_rec[4]});
        eosio::check(eosio::test_env::dispatched_actions().empty(),
                     "[HIGH-04] FAULT_UNVERIFIED with 0 locked_spx_units in genescrow must slash 0 SPAX");
        // Restore g_ep1 non-quarantined state & escrow
        gens_t.modify(gens_t.find(g_ep1.value), eosio::same_payer, [&](auto& r) {
            r.quarantined      = false;
            r.quality_eff_bps  = 10000U;
            r.staked_spx_units = saved_ep1_esc;
        });
        esc_t.modify(esc_t.find(g_ep1.value), eosio::same_payer, [&](auto& r) { r.locked_spx_units = saved_ep1_esc; });

        // HIGH-05: drawbeacon abort (< min_t valid tickets) refunds into promocreds (preserving credledger & supporting promo-only callers!)
        const eosio::name promo_caller = "promoonly111"_n;
        qrandom_paradice_contract::promocreds_table pcreds_t(self, self.value);
        pcreds_t.emplace(self, [&](auto& r) {
            r.owner                 = promo_caller;
            r.promo_balance_credits = 3ULL;
            r.lifetime_promo_issued = 3ULL;
            r.expires_at            = eosio::time_point_sec(eosio::test_env::mock_now_sec() + 3600U);
        });
        qrandom_paradice_contract::pendbeacons_table pbc_t(self, promo_caller.value);
        const eosio::checksum256 abort_ctx = eosio::sha256("high05_abort_ctx", 16U);
        // Reuse vt_unbacked (already FAULT_UNVERIFIED with context_id = 77700) + 2 revealed tickets -> only 2 < 3 valid!
        tks.modify(tks.find(vt_unbacked), eosio::same_payer, [](auto& r) {
            r.context_id      = 77700ULL;
            r.beacon_consumed = false;
        });
        std::vector<uint8_t> ab1_96, ab2_96;
        std::vector<std::vector<uint8_t>> ab1_rec, ab2_rec;
        const uint64_t vt_ab1 = commit_v4_ticket(1U, 20ULL, 163U, 223U, ab1_96, ab1_rec);
        const uint64_t vt_ab2 = commit_v4_ticket(2U, 20ULL, 164U, 224U, ab2_96, ab2_rec);
        for (uint64_t tid_ab : {vt_ab1, vt_ab2}) {
            tks.modify(tks.find(tid_ab), eosio::same_payer, [](auto& r) {
                r.status     = static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::COMMITTED);
                r.context_id = 77700ULL;
            });
        }
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g_ep2, true);
        con.revealticket2(g_ep2, vt_ab1, ab1_96);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g_fl1, true);
        con.revealticket2(g_fl1, vt_ab2, ab2_96);

        pcreds_t.modify(pcreds_t.find(promo_caller.value), eosio::same_payer, [](auto& r) {
            r.promo_balance_credits = 0ULL; // simulate 3 promo credits spent on assignbeacon
        });
        pbc_t.emplace(self, [&](auto& r) {
            r.context_id  = 77700ULL;
            r.caller      = promo_caller;
            r.ticket_ids  = {vt_unbacked, vt_ab1, vt_ab2};
            r.context_32b = abort_ctx;
            r.assigned_at = eosio::time_point_sec(eosio::test_env::mock_now_sec());
            r.drawn       = false;
        });
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(promo_caller, true);
        con.drawbeacon(promo_caller, 77700ULL, {}, abort_ctx);
        eosio::check(pcreds_t.get(promo_caller.value).promo_balance_credits == 3ULL,
                     "[HIGH-05] drawbeacon abort must refund credits into promocreds for promo-only callers");

        // HIGH-06: distribute with 0 BP/validator blocks carries bp_pool & ramfee_bp_pool forward instead of sweeping to treasury
        notify_tok.on_spx_transfer("eosio.ramfee"_n, self, eosio::asset(77700LL, qrandom_paradice::SPAX_SYMBOL), "ramfee_bp_pool");
        qrandom_paradice_contract::poolmeta_singleton pm_t(self, self.value);
        auto pm_ep4 = pm_t.get();
        pm_ep4.last_bp_pool_units += 55500LL;
        pm_t.set(pm_ep4, self);
        qrandom_paradice_contract::config_singleton cfg_t(self, self.value);
        const uint64_t ep4_id = cfg_t.get().current_epoch_id;
        const int64_t expected_bp_carry = pm_t.get().last_bp_pool_units;
        qrandom_paradice_contract::qrandcfg2_singleton cfg2_t(self, self.value);
        const int64_t expected_ram_carry = cfg2_t.get().ramfee_bp_pool_units;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(admin, true);
        con.distribute(ep4_id);
        eosio::check(pm_t.get().last_bp_pool_units == expected_bp_carry &&
                     cfg2_t.get().ramfee_bp_pool_units == expected_ram_carry,
                     "[HIGH-06] 0-block epoch must carry bp_pool and ramfee_bp_pool forward");

        // MED-04 & MED-05: parse_i64_after overflow rejection, reconcileamm one-shot + admin target, remammliq >= 1000 or full reset, queuespxprc SPAX post-migration
        eosio::check(expect_throws([&]() {
            notify_tok.on_spx_transfer(papp, self, eosio::asset(10000LL, qrandom_paradice::SPAX_SYMBOL), "swapqrc:999999999999999999999");
        }), "[MED-04] parse_i64_after must reject > INT64_MAX numeric memo overflow");
        eosio::check(expect_throws([&]() {
            con.reconcileamm(admin, admin);
        }), "[MED-05] second reconcileamm call must revert (!rec.reconciled)");
        eosio::check(expect_throws([&]() {
            con.reconcileamm(admin, staker1);
        }), "[MED-05] reconcileamm targeting non-admin must revert");

        qrandom_paradice_contract::ammstate_singleton amm_t(self, self.value);
        qrandom_paradice_contract::ammlps_table lps_t(self, self.value);
        const int64_t total_lp_now = amm_t.get().total_lp_shares;
        eosio::check(lps_t.get("eosio.null"_n.value).lp_shares == 1000LL,
                     "[WAVE2-P1] amminit must lock 1,000 dead LP shares to eosio.null");
        eosio::check(expect_throws([&]() {
            con.remammliq(admin, total_lp_now);
        }), "[WAVE2-P1] remammliq must reject withdrawing eosio.null's 1,000 dead LP shares");
        eosio::check(expect_throws([&]() {
            con.remammliq("eosio.null"_n, 1000LL);
        }), "[WAVE2-P1] remammliq must reject eosio.null caller");
        con.remammliq(admin, total_lp_now - 1000LL);
        eosio::check(amm_t.get().initialized && amm_t.get().total_lp_shares == 1000LL,
                     "[WAVE2-P1] full admin LP withdrawal must retain 1,000 dead LP shares locked to eosio.null");

        eosio::check(expect_throws([&]() {
            con.queuespxprc(admin, eosio::asset(250000LL, qrandom_paradice::SPX_SYMBOL), 20ULL, 1800U, qrandom_paradice::MIN_ADMIN_TIMELOCK_SEC);
        }), "[MED-05] post-migration queuespxprc must reject legacy SPX_SYMBOL");
        con.queuespxprc(admin, eosio::asset(250000LL, qrandom_paradice::SPAX_SYMBOL), 20ULL, 1800U, qrandom_paradice::MIN_ADMIN_TIMELOCK_SEC);

        // SC-MED-05: Post-migration legacy 4,SPX deposits MUST be rejected on on_spx_transfer!
        eosio::check(expect_throws([&]() {
            notify_tok.on_spx_transfer(papp, self, eosio::asset(50000LL, qrandom_paradice::SPX_SYMBOL), "buycred");
        }), "[SC-MED-05] post-migration on_spx_transfer must reject legacy 4,SPX deposits");

        // SC-CRIT-05c: Exit-initiated 72h unbonding on unstakebp + claimbpunbnd prevents 0-second flash-stake sniping!
        const eosio::name flash_staker = "flashstkr111"_n;
        notify_tok.on_spx_transfer(flash_staker, self, eosio::asset(500000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:val.guard111");
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(flash_staker, true);
        eosio::test_env::clear_dispatched_actions();
        con.unstakebp(flash_staker, vals[0], 500000LL);
        eosio::check(eosio::test_env::dispatched_actions().size() == 0U,
                     "[SC-CRIT-05c] Step-1 unstakebp must queue 72h exit unbond without immediate transfer");
        eosio::check(expect_throws([&]() {
            con.claimbpunbnd(flash_staker, vals[0]);
        }), "[SC-CRIT-05c] claimbpunbnd before 72h hold must revert");
        eosio::test_env::mock_now_sec() += qrandom_paradice_contract::MIN_VAULT_UNBOND_SEC;
        eosio::test_env::clear_dispatched_actions();
        con.claimbpunbnd(flash_staker, vals[0]);
        eosio::check(eosio::test_env::dispatched_actions().size() == 1U,
                     "[SC-CRIT-05c] claimbpunbnd after 72h hold must transfer SPAX");

        // SC-CRIT-04c: Promo-credit-funded assignbeacon MUST record paid_ratio_bps == 0 in promotkts,
        // earn 0 earned_qrc_tickets on revealtkt2, drain 0 guard_fee on recovticket, and erase promotkts!
        for (const auto& gg : {g_ep1, g_ep2, g_fl1}) {
            gmeta_t.modify(gmeta_t.find(gg.value), eosio::same_payer, [](auto& r) {
                r.tier               = 0U;
                r.earned_qrc_tickets = eosio::asset(0LL, qrandom_paradice::QRC_SYMBOL);
            });
        }
        // Expire any older unconsumed AVAILABLE tickets so vt_pr1..vt_pr3 are the exact oldest AVAILABLE tickets
        for (auto it = tks.begin(); it != tks.end(); ++it) {
            if (it->status == static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::AVAILABLE)) {
                tks.modify(it, eosio::same_payer, [](auto& r) {
                    r.status = static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::EXPIRED);
                });
            }
        }
        std::vector<uint8_t> pr1_96, pr2_96, pr3_96;
        std::vector<std::vector<uint8_t>> pr1_rec, pr2_rec, pr3_rec;
        const uint64_t vt_pr1 = commit_v4_ticket(0U, 30ULL, 170U, 230U, pr1_96, pr1_rec);
        const uint64_t vt_pr2 = commit_v4_ticket(1U, 30ULL, 171U, 231U, pr2_96, pr2_rec);
        const uint64_t vt_pr3 = commit_v4_ticket(2U, 30ULL, 172U, 232U, pr3_96, pr3_rec);
        const int64_t gen_pool_before_promo = pm_t.get().last_gen_pool_units;
        const int64_t val0_rew_before_promo = grews.get(vals[0].value).unclaimed_qrc_units;

        pcreds_t.modify(pcreds_t.find(promo_caller.value), eosio::same_payer, [](auto& r) {
            r.promo_balance_credits = 3ULL;
            r.expires_at            = eosio::time_point_sec(eosio::test_env::mock_now_sec() + 3600U);
        });
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(promo_caller, true); // promo_caller has 3 unexpired promo credits and 0 paid credits!
        const eosio::checksum256 pr_ctx = eosio::sha256("sc_crit_04c_promo_ctx", 21U);
        con.assignbeacon(promo_caller, 88801ULL, {}, pr_ctx);

        qrandom_paradice_contract::promotkts_table ptks_t(self, self.value);
        eosio::check(ptks_t.find(vt_pr1) != ptks_t.end() && ptks_t.get(vt_pr1).paid_ratio_bps == 0U,
                     "[SC-CRIT-04c] 100% promo assignbeacon must record paid_ratio_bps == 0 in promotkts");

        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g_ep1, true);
        con.revealticket2(g_ep1, vt_pr1, pr1_96);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g_ep2, true);
        con.revealticket2(g_ep2, vt_pr2, pr2_96);

        eosio::test_env::mock_now_sec() += qrandom_paradice::V4_TICKET_REVEAL_WINDOW_SEC + 2U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(vals[0], true);
        con.recovticket(vals[0], 88801ULL, vt_pr3, {pr3_rec[0], pr3_rec[2], pr3_rec[4]});

        eosio::check(gmeta_t.get(g_ep1.value).earned_qrc_tickets.amount == 0LL &&
                     gmeta_t.get(g_ep2.value).earned_qrc_tickets.amount == 0LL &&
                     gmeta_t.get(g_fl1.value).earned_qrc_tickets.amount == 0LL,
                     "[SC-CRIT-04c] 100% promo-funded tickets must earn 0 QRC generator weight");
        eosio::check(pm_t.get().last_gen_pool_units == gen_pool_before_promo &&
                     grews.get(vals[0].value).unclaimed_qrc_units == val0_rew_before_promo,
                     "[SC-CRIT-04c] 100% promo-funded recovticket must not drain paid last_gen_pool_units");
        eosio::check(ptks_t.find(vt_pr1) == ptks_t.end() &&
                     ptks_t.find(vt_pr2) == ptks_t.end() &&
                     ptks_t.find(vt_pr3) == ptks_t.end(),
                     "[SC-CRIT-04c] promotkts rows must be erased on reveal/recovery (0 RAM leak)");

        // [BJ-2] 2-Step `reqbeacon` -> `fulfillreq` future-beacon-anchored assignment + `jpanchors` latch test!
        // Put g_ep1 + g_ep2 in `epace.group` so < 3 groups exist -> 5 active healthy sticks (`g_ep1, g_ep2, g_fl1, g_fl4, g_fl5`)
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(admin, true);
        con.setopgroup(admin, g_ep1, "epace.group"_n);
        con.setopgroup(admin, g_ep2, "epace.group"_n);

        std::vector<uint8_t> r1_96, r2_96, r3_96, r4_96, r5_96, r6_96, r7_96, r8_96;
        std::vector<std::vector<uint8_t>> r1_rc, r2_rc, r3_rc, r4_rc, r5_rc, r6_rc, r7_rc, r8_rc;
        const uint64_t rq_t1 = commit_v4_ticket(0U, 40ULL, 180U, 240U, r1_96, r1_rc);
        const uint64_t rq_t2 = commit_v4_ticket(1U, 40ULL, 181U, 241U, r2_96, r2_rc);
        const uint64_t rq_t3 = commit_v4_ticket(2U, 40ULL, 182U, 242U, r3_96, r3_rc);
        (void)commit_v4_ticket(5U, 40ULL, 183U, 243U, r4_96, r4_rc);
        (void)commit_v4_ticket(6U, 40ULL, 184U, 244U, r5_96, r5_rc);
        (void)rq_t1; (void)rq_t2; (void)rq_t3;

        notify_tok.on_spx_transfer(papp, self, eosio::asset(1000000LL, qrandom_paradice::QRC_SYMBOL), "buycred");
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(papp, true);
        const eosio::checksum256 req_ctx = eosio::sha256("bj2_two_step_req_ctx", 20U);
        con.reqbeacon(papp, 99001ULL, 3U, req_ctx);

        // Before a post-request beacon (`min_after_beacon_id`) is finalized, `fulfillreq` MUST revert!
        eosio::check(expect_throws([&]() {
            con.fulfillreq(papp, papp, 99001ULL);
        }), "[BJ-2] fulfillreq must revert before post-request anchor beacon is finalized");

        // Finalize an intervening beacon (#99000) AND cross Weekly jackpot due_ts (+604800s) to verify `jpanchors` latch!
        eosio::test_env::mock_now_sec() += 604800U;
        const uint64_t bg_t1 = commit_v4_ticket(0U, 41ULL, 185U, 245U, r6_96, r6_rc);
        const uint64_t bg_t2 = commit_v4_ticket(1U, 41ULL, 186U, 246U, r7_96, r7_rc);
        const uint64_t bg_t3 = commit_v4_ticket(2U, 41ULL, 187U, 247U, r8_96, r8_rc);
        (void)bg_t1; (void)bg_t2; (void)bg_t3;
        // Re-commit fresh tickets for g_fl4, g_fl5 too so 5 unexpired sticks are ready after +604800s
        std::vector<uint8_t> r9_96, r10_96;
        std::vector<std::vector<uint8_t>> r9_rc, r10_rc;
        (void)commit_v4_ticket(5U, 41ULL, 188U, 248U, r9_96, r9_rc);
        (void)commit_v4_ticket(6U, 41ULL, 189U, 249U, r10_96, r10_rc);

        // Verify `SP8DE_LAFORTUNA_SEL_V2` ignores caller `context_32b`: passing mismatched explicit `ticket_ids` fails
        // identically across different `context_32b` values, and auto-pick binds strictly by internal `next_assign_seq`!
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(papp, true);
        const eosio::checksum256 bg_ctx = eosio::sha256("bj2_anchor_beacon_ctx", 21U);
        con.assignbeacon(papp, 99000ULL, {}, bg_ctx);
        qrandom_paradice_contract::pendbeacons_table pbc_papp(self, papp.value);
        const auto assigned_bg_tids = pbc_papp.get(99000ULL).ticket_ids;
        // Reveal the 3 assigned tickets (using map of tid -> 96B seed)
        const std::pair<uint64_t, std::pair<eosio::name, std::vector<uint8_t>>> seed_map[] = {
            {bg_t1, {g_ep1, r6_96}},
            {bg_t2, {g_ep2, r7_96}},
            {bg_t3, {g_fl1, r8_96}},
            {bg_t3 + 1ULL, {g_fl4, r9_96}},
            {bg_t3 + 2ULL, {g_fl5, r10_96}},
        };
        for (uint64_t atid : assigned_bg_tids) {
            for (const auto& kv : seed_map) {
                if (kv.first == atid) {
                    eosio::test_env::clear_auth();
                    eosio::test_env::set_auth(kv.second.first, true);
                    con.revealticket2(kv.second.first, atid, kv.second.second);
                }
            }
        }
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(papp, true);
        con.drawbeacon(papp, 99000ULL, {}, bg_ctx);

        // Verify `drawbeacon` automatically latched `jpanchors` for Weekly jackpot (`tier_id == 2`)!
        qrandom_paradice_contract::jpanchors_table jpa_t(self, self.value);
        eosio::check(jpa_t.find(2ULL) != jpa_t.end(), "[BJ-2] drawbeacon must auto-latch jpanchors[2] once due_ts passes");

        // Top up 3 more fresh tickets so 5 distinct sticks are available, then `fulfillreq` for 99001ULL MUST succeed!
        std::vector<uint8_t> f1_96, f2_96, f3_96;
        std::vector<std::vector<uint8_t>> f1_rc, f2_rc, f3_rc;
        (void)commit_v4_ticket(0U, 42ULL, 190U, 250U, f1_96, f1_rc);
        (void)commit_v4_ticket(1U, 42ULL, 191U, 251U, f2_96, f2_rc);
        (void)commit_v4_ticket(2U, 42ULL, 192U, 252U, f3_96, f3_rc);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(papp, true);
        con.fulfillreq(papp, papp, 99001ULL);
        eosio::check(pbc_papp.find(99001ULL) != pbc_papp.end() && pbc_papp.get(99001ULL).ticket_ids.size() == 3U,
                     "[BJ-2] fulfillreq must bind 3 tickets using post-request finalized beacon anchor");

        // Even if `beacons` table is pruned clean, `drawjackpot(2)` still succeeds from latched `jpanchors[2]`,
        // AND idle stick `g_fl6` (0 tickets ever committed!) can NEVER win!
        {
            qrandom_paradice_contract::beacons_table bcs_prune(self, self.value);
            for (auto bit = bcs_prune.begin(); bit != bcs_prune.end();) {
                bit = bcs_prune.erase(bit);
            }
        }
        con.drawjackpot(papp, 2U);
        eosio::check(jps.get(2ULL).last_winner != g_fl6,
                     "[BJ-2] zero-activity generator g_fl6 must never win drawjackpot");
        eosio::check(jpa_t.find(2ULL) == jpa_t.end(),
                     "[BJ-2] jpanchors[2] must be consumed cleanly after drawjackpot");

        // [C2] Duplicate share ordinal in `recovticket` MUST revert (never trigger FAULT_UNVERIFIED bond slash!)
        {
            const auto dup_tids = pbc_papp.get(99001ULL).ticket_ids;
            const uint64_t target_tid = dup_tids[0U];
            eosio::test_env::mock_now_sec() += 45U; // past 30s V4 reveal window
            const std::vector<std::vector<uint8_t>>* chosen_rc = &f1_rc;
            if (target_tid == bg_t3 + 1ULL) chosen_rc = &r9_rc;
            else if (target_tid == bg_t3 + 2ULL) chosen_rc = &r10_rc;
            else if (target_tid == bg_t3 + 4ULL) chosen_rc = &f2_rc;
            else if (target_tid == bg_t3 + 5ULL) chosen_rc = &f3_rc;
            const std::vector<std::vector<uint8_t>> dup_shares = {
                (*chosen_rc)[0U],
                (*chosen_rc)[0U],
                (*chosen_rc)[0U],
            };
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(admin, true);
            eosio::check(expect_throws([&]() {
                con.recovticket(admin, 99001ULL, target_tid, dup_shares);
            }), "[C2] duplicate share ordinals in recovticket must revert instead of framing generator");
        }

        // [M1] `cancelreq` timeout refund + `lower_bound` prune-resilience + `setspaxgate` Guardian/Consumer SPAX stake gate!
        {
            const eosio::name unbonded_user = "nostakespax1"_n;
            notify_tok.on_spx_transfer(unbonded_user, self, eosio::asset(500000LL, qrandom_paradice::QRC_SYMBOL), "cred_escrow");
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(admin, true);
            con.setspaxgate(true, 500000000LL, true, 10000LL, true);

            // Unstaked user MUST be rejected by `buycred` and `reqbeacon`!
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(unbonded_user, true);
            eosio::check(expect_throws([&]() {
                con.buycred(unbonded_user, unbonded_user, 5ULL);
            }), "[SPAX-GATE] unstaked user buycred must revert when enforce_consumer_spax_stake is active");

            // External caller 1-step `assignbeacon` MUST be rejected when `enforce_two_step_reqbeacon` is active!
            eosio::check(expect_throws([&]() {
                con.assignbeacon(unbonded_user, 99500ULL, {}, req_ctx);
            }), "[H2a] public 1-step assignbeacon must revert when enforce_two_step_reqbeacon is active");

            // Seed `eosio::voters` stake (10.0000 SPAX >= 1.0000 SPAX) for `unbonded_user` -> `buycred` + `reqbeacon` + `cancelreq` succeed!
            external::eosio_voters_table evoters("eosio"_n, "eosio"_n.value);
            evoters.emplace("eosio"_n, [&](auto& vr) {
                vr.owner  = unbonded_user;
                vr.staked = 100000LL; // 10.0000 SPAX
            });

            con.buycred(unbonded_user, unbonded_user, 5ULL);
            con.reqbeacon(unbonded_user, 99501ULL, 3U, req_ctx);
            eosio::check(expect_throws([&]() {
                con.cancelreq(unbonded_user, 99501ULL);
            }), "[M1] cancelreq before 3600s timeout must revert");
            eosio::test_env::mock_now_sec() += 3601U;
            con.cancelreq(unbonded_user, 99501ULL);
            qrandom_paradice_contract::credits_table cr_t(self, self.value);
            eosio::check(cr_t.get(unbonded_user.value).balance_credits == 5ULL,
                         "[M1] cancelreq must refund paid credits cleanly after timeout");

            // Guardian without 50,000.0000 SPAX bond MUST be rejected on `setvalkey`!
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(vals[0U], true);
            std::vector<uint8_t> dummy_ek(1184U, 0x01U);
            eosio::check(expect_throws([&]() {
                con.setvalkey(vals[0U], dummy_ek);
            }), "[SPAX-GATE] unbonded guardian setvalkey must revert when enforce_guardian_spax_bond is active");

            evoters.emplace("eosio"_n, [&](auto& vr) {
                vr.owner  = vals[0U];
                vr.staked = 500000000LL; // 50,000.0000 SPAX
            });
            con.setvalkey(vals[0U], dummy_ek);
        }

        // [WAVE1] #16 `claimbprew` self-stake claim + `bpgate` Dual-QC finality weighting +
        // #12 Per-Ticket (n=5, t=3) La Fortuna Guardian Committees & 30s Auto-Liveness Exclusion!
        {
            // 1. Bond remaining guardians `vals[1..4]` + enroll 2 external guardians `extg1`, `extg2` (`N = 7` total!)
            const eosio::name extg1 = "epacegrd1111"_n;
            const eosio::name extg2 = "epacegrd2222"_n;
            external::eosio_voters_table evoters("eosio"_n, "eosio"_n.value);
            for (size_t gi = 1U; gi < vals.size(); ++gi) {
                if (evoters.find(vals[gi].value) == evoters.end()) {
                    evoters.emplace("eosio"_n, [&](auto& vr) {
                        vr.owner  = vals[gi];
                        vr.staked = 500000000LL; // 50,000.0000 SPAX
                    });
                }
            }
            for (const auto& eg : {extg1, extg2}) {
                evoters.emplace("eosio"_n, [&](auto& vr) {
                    vr.owner  = eg;
                    vr.staked = 500000000LL; // 50,000.0000 SPAX
                });
                eosio::test_env::clear_auth();
                eosio::test_env::set_auth(admin, true);
                con.regvalidator(eg, 0U);
                eosio::test_env::clear_auth();
                eosio::test_env::set_auth(eg, true);
                con.setvalkey(eg, std::vector<uint8_t>(1184U, 0x22U));
            }
            // Ensure all 5 original guardians also have `valkeys` so `has_any_vkeys` sees all 7 guardians!
            for (size_t gi = 1U; gi < vals.size(); ++gi) {
                eosio::test_env::clear_auth();
                eosio::test_env::set_auth(vals[gi], true);
                con.setvalkey(vals[gi], std::vector<uint8_t>(1184U, static_cast<uint8_t>(0x10U + gi)));
            }

            // Tag `vals[0..4]` into `spade.fleet` and `extg1..2` into `epace.group`; configure rotating (n=5, ack=5, cap=2, miss=2, cooldown=300s)
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(admin, true);
            for (const auto& vg : vals) {
                con.setguardgrp(admin, vg, "spade.fleet"_n, true);
            }
            con.setguardgrp(admin, extg1, "epace.group"_n, true);
            con.setguardgrp(admin, extg2, "epace.group"_n, true);
            con.setguardcfg(true, 5U, 5U, 2U, 2U, 300U);

            // Commit V4 tickets (`committkt4`) with EXACTLY n = 5 encrypted shares while 7 guardians are registered!
            qrandom_paradice_contract::generators_table gens_w1(self, self.value);
            uint64_t next_seq_ep1 = gens_w1.get(g_ep1.value).last_seq_num + 1ULL;
            auto commit_5share_v4 = [&](uint64_t seq_v) -> uint64_t {
                qrandom_paradice_contract::config_singleton cfg_r(self, self.value);
                const uint64_t tid_new = cfg_r.get().next_ticket_id;
                const uint8_t tag_v = static_cast<uint8_t>(180U + (seq_v & 63ULL));
                auto att_f = make_qc51_frame(static_cast<uint8_t>(tag_v ^ 0x3CU));
                att_f[28U] = 0x57U;
                att_f[29U] = 0x31U;
                att_f[30U] = static_cast<uint8_t>(seq_v & 0xFFULL);
                att_f[31U] = static_cast<uint8_t>((seq_v >> 8U) & 0xFFULL);
                const auto att_fd = eosio::sha256(reinterpret_cast<const char*>(att_f.data()), 32U);
                auto seed_f = make_qc51_frame(tag_v);
                seed_f[28U] = 0x57U;
                seed_f[29U] = 0x32U;
                seed_f[30U] = static_cast<uint8_t>(seq_v & 0xFFULL);
                seed_f[31U] = static_cast<uint8_t>((seq_v >> 8U) & 0xFFULL);
                const auto seed96 = make_seed_qc51_96b_test(seed_f, sticks[0]);
                const auto seed_cm = make_seed_commit_v4_test(seed96);
                const auto ch = make_ticket_commit_v4_test(500ULL, seq_v, seed_cm);
                std::vector<eosio::checksum256> sh_commits;
                std::vector<std::vector<uint8_t>> enc_shares;
                std::vector<std::vector<uint8_t>> recov_out;
                build_v4_shares_test(seed96, tag_v, sh_commits, enc_shares, recov_out);
                const auto hd = make_ticket_hw_v3(cid, self, g_ep1, 500ULL, seq_v, att_fd, ch);
                eosio::test_env::clear_auth();
                eosio::test_env::set_auth(g_ep1, true);
                con.committicket5(g_ep1, 500ULL, seq_v, ch, sh_commits, enc_shares, {}, att_f, sticks[0].sign_digest(att_fd), enclaves[0].sign_digest(hd));
                return tid_new;
            };

            const uint64_t tid_c1 = commit_5share_v4(next_seq_ep1++);
            qrandom_paradice_contract::tktcommittee_table tcomm(self, self.value);
            const auto comm1 = tcomm.get(tid_c1).committee;
            eosio::check(comm1.size() == 5U, "[#12] rotating committee must select exact n=5 out of N=7 guardians");

            // Pick 1 member `offline_g` from `comm1` to simulate going offline for 2 tickets (`miss_exclude_threshold == 2`)!
            const eosio::name offline_g = comm1[0U];
            for (size_t ci = 1U; ci < comm1.size(); ++ci) {
                eosio::test_env::clear_auth();
                eosio::test_env::set_auth(comm1[ci], true);
                con.ackticket(comm1[ci], tid_c1);
            }
            // Advance past V3 pending TTL so `tid_c1` expires with `offline_g` missing ack #1
            eosio::test_env::mock_now_sec() += 35U;
            // Force a second miss for `offline_g` by sweeping and committing until `offline_g` is picked once more
            uint64_t tid_c2 = 0ULL;
            for (int tries = 0; tries < 16; ++tries) {
                const uint64_t cand_tid = commit_5share_v4(next_seq_ep1++);
                const auto cand_comm = tcomm.get(cand_tid).committee;
                bool has_off = false;
                for (const auto& g : cand_comm) {
                    if (g == offline_g) { has_off = true; break; }
                }
                if (has_off) {
                    tid_c2 = cand_tid;
                    for (const auto& g : cand_comm) {
                        if (g != offline_g) {
                            eosio::test_env::clear_auth();
                            eosio::test_env::set_auth(g, true);
                            con.ackticket(g, cand_tid);
                        }
                    }
                    break;
                } else {
                    for (const auto& g : cand_comm) {
                        eosio::test_env::clear_auth();
                        eosio::test_env::set_auth(g, true);
                        con.ackticket(g, cand_tid);
                    }
                }
            }
            eosio::check(tid_c2 > 0ULL, "[#12] offline_g must be sampled before reaching exclusion threshold");
            eosio::test_env::mock_now_sec() += 35U;

            // Next ticket commit auto-tallies the 2nd miss -> `offline_g` becomes `auto_excluded == true`
            // and MUST NOT appear in `tid_c3`'s 5-member committee, allowing all 5 live members to ack to AVAILABLE!
            const uint64_t tid_c3 = commit_5share_v4(next_seq_ep1++);
            qrandom_paradice_contract::guardmeta_table gmeta_g(self, self.value);
            eosio::check(gmeta_g.get(offline_g.value).auto_excluded,
                         "[#12] guardian missing 2 expired PENDING_VERIFY windows must be auto-excluded");
            const auto comm3 = tcomm.get(tid_c3).committee;
            for (const auto& g : comm3) {
                eosio::check(g != offline_g, "[#12] auto-excluded guardian must be routed around in new n=5 committees");
                eosio::test_env::clear_auth();
                eosio::test_env::set_auth(g, true);
                con.ackticket(g, tid_c3);
            }
            qrandom_paradice_contract::entropytickets_table tks_w1(self, self.value);
            eosio::check(tks_w1.get(tid_c3).status == 0U,
                         "[#12] 5 live committee members must activate ticket to AVAILABLE despite 1 dead guardian in N=7 pool");

            // `guardhb(offline_g)` immediately clears `auto_excluded` when guardian recovers!
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(offline_g, true);
            con.guardhb(offline_g);
            eosio::check(!gmeta_g.get(offline_g.value).auto_excluded,
                         "[#12] guardhb must clear auto_excluded once guardian recovers");

            // 2. #16 `bp_stake:<self>` + `claimbprew` Self-Stake Fix & `bpgate` Own-Bond + Dual-QC Finality Weighting!
            const eosio::name bp_self  = "spadebp11111"_n;
            const eosio::name bp_lazy  = "spadebp11112"_n;
            if (evoters.find(bp_self.value) == evoters.end()) {
                evoters.emplace("eosio"_n, [&](auto& vr) {
                    vr.owner  = bp_self;
                    vr.staked = 500000LL; // 50 SPAX voter stake + 100,000 SPAX self-delegated via bp_stake below
                });
            }
            // Self-stake 100,000.0000 SPAX from `bp_self` onto `bp_self` (`bp_stake:spadebp11111`)!
            notify_tok.on_spx_transfer(bp_self, self, eosio::asset(1000000000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:spadebp11111");
            // Third-party stakes 100,000.0000 SPAX on `bp_lazy` (once `bp_lazy` opens external staking), while `bp_lazy` itself holds 0 own-bond!
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(bp_lazy, true);
            con.setbppoolcfg(bp_lazy, true, 0LL);
            notify_tok.on_spx_transfer(papp, self, eosio::asset(1000000000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:spadebp11112");

            // Enable `bpgate`: 100,000.0000 SPAX own-bond + 50% QC weight + >= 50% QC participation
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(admin, true);
            con.setbpgate(true, 1000000000LL, 5000U, 5000U);
            con.syncbpstats2(admin, bp_self, 50U, 95U, 100U); // bonded + 95% QC participation -> 100% eligible!
            con.syncbpstats2(admin, bp_lazy, 50U, 95U, 100U); // 0 own-bond -> excluded by bpgate!

            // Accrue fresh paid QRC fee into current epoch and run `distribute(current_epoch_id)`
            notify_tok.on_spx_transfer(papp, self, eosio::asset(1000000LL, qrandom_paradice::QRC_SYMBOL), "cred_escrow");
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(papp, true);
            con.buycred(papp, papp, 10ULL);
            con.reqbeacon(papp, 99601ULL, 3U, req_ctx);

            qrandom_paradice_contract::bpstakers_table bpst_w1(self, self.value);
            const int64_t lazy_comm_before = bpst_w1.get(bp_lazy.value).unclaimed_bp_qrc;
            const uint64_t lazy_div_before = bpst_w1.get(bp_lazy.value).acc_div_per_spax_e12;

            qrandom_paradice_contract::config_singleton cfg_w1(self, self.value);
            const uint64_t ep_now = cfg_w1.get().current_epoch_id;
            qrandom_paradice_contract::poolmeta_singleton pm_w1(self, self.value);
            const int64_t bp_pool_now = pm_w1.get().last_bp_pool_units;
            eosio::check(bp_pool_now > 0LL, "[#16] bp_pool_now must be positive before distribute");

            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(admin, true);
            con.distribute(ep_now);

            eosio::check(bpst_w1.get(bp_lazy.value).unclaimed_bp_qrc == lazy_comm_before &&
                         bpst_w1.get(bp_lazy.value).acc_div_per_spax_e12 == lazy_div_before,
                         "[#16] unbonded BP must receive 0 QRC when bpgate enforce_bp_own_bond is active");

            // Now `bp_self` calls `claimbpreward(bp_self, bp_self)` -> MUST receive BOTH 20% commission AND its self-staked dividend!
            const int64_t comm_only = bpst_w1.get(bp_self.value).unclaimed_bp_qrc;
            eosio::check(comm_only > 0LL, "[#16] bp_self commission must be positive");
            eosio::test_env::clear_dispatched_actions();
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(bp_self, true);
            con.claimbpreward(bp_self, bp_self);

            const auto& acts_bp = eosio::test_env::dispatched_actions();
            int64_t paid_qrc_to_bp_self = 0LL;
            for (const auto& a : acts_bp) {
                if (a.act_name == "transfer"_n) {
                    const auto tup = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(a.packed_args);
                    if (std::get<1>(tup) == bp_self && std::get<2>(tup).symbol == qrandom_paradice::QRC_SYMBOL) {
                        paid_qrc_to_bp_self += std::get<2>(tup).amount;
                    }
                }
            }
            eosio::check(paid_qrc_to_bp_self > comm_only,
                         "[#16] claimbprew(bp_self, bp_self) MUST pay both 20% commission AND self-staked stakerdivs QRC");
        }
    }
}

eosio::checksum256 hex64_to_checksum256_test(const char* hex64) {
    auto hex_nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(10 + (c - 'A'));
        eosio::check(false, "invalid hex character");
        return 0U;
    };
    std::array<uint8_t, 32> arr{};
    for (size_t i = 0U; i < 32U; ++i) {
        arr[i] = static_cast<uint8_t>((hex_nibble(hex64[2U * i]) << 4U) | hex_nibble(hex64[2U * i + 1U]));
    }
    return eosio::checksum256(arr);
}

void test_wave2_committkt5_v2_seed_owngroup_cooldown_and_bp_own_bond() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1710000000U;

    const eosio::name self  = "qrand.w2test"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name verif = "spade.verif"_n;
    const eosio::name treas = "spade.treas"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name papp  = "paradice.app"_n;
    const eosio::checksum256 cid = eosio::sha256("sp8de-w2-catalysis-chain", 24U);

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_tok(self, tok);

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 1U);
    con.setchainid(cid);

    // Enroll 9 bonded ML-KEM-768 guardians across 3 operator groups (3 alpha, 3 beta, 3 gamma)
    const std::array<eosio::name, 9> g_all = {
        "w2grda111111"_n, "w2grda111112"_n, "w2grda111113"_n,
        "w2grdb111111"_n, "w2grdb111112"_n, "w2grdb111113"_n,
        "w2grdc111111"_n, "w2grdc111112"_n, "w2grdc111113"_n
    };
    const std::array<eosio::name, 9> g_grps = {
        "w2grp.alpha"_n, "w2grp.alpha"_n, "w2grp.alpha"_n,
        "w2grp.beta"_n,  "w2grp.beta"_n,  "w2grp.beta"_n,
        "w2grp.gamma"_n, "w2grp.gamma"_n, "w2grp.gamma"_n
    };
    external::eosio_voters_table evoters("eosio"_n, "eosio"_n.value);
    for (size_t i = 0U; i < g_all.size(); ++i) {
        if (evoters.find(g_all[i].value) == evoters.end()) {
            evoters.emplace("eosio"_n, [&](auto& vr) {
                vr.owner  = g_all[i];
                vr.staked = 500000000LL; // 50,000.0000 SPAX
            });
        }
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(admin, true);
        con.regvalidator(g_all[i], 0U);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g_all[i], true);
        con.setvalkey(g_all[i], std::vector<uint8_t>(1184U, static_cast<uint8_t>(0x31U + i)));
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(admin, true);
        con.setguardgrp(admin, g_all[i], g_grps[i], true);
    }

    // Enroll 2 Mode-2 hardware generators (`w2gen1111111` chip 700, `w2gen2222222` chip 701) & migrate to SPAX/QRC
    const eosio::name gen1 = "w2gen1111111"_n;
    const eosio::name gen2 = "w2gen2222222"_n;
    const auto ca_v2 = EphemeralStickKey::generate("w2_ca_v2");
    const auto stick1 = EphemeralStickKey::generate("w2_stick_1");
    const auto encl1  = EphemeralStickKey::generate("w2_encl_1");
    const auto stick2 = EphemeralStickKey::generate("w2_stick_2");
    const auto encl2  = EphemeralStickKey::generate("w2_encl_2");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    con.pubhwbatch(20ULL, 2U, eosio::checksum256{}, ca_v2.pub_r1, 16U, true, "w2-batch");

    auto enroll_w2_gen = [&](eosio::name g, uint64_t chip, uint32_t ser,
                             const EphemeralStickKey& sk, const EphemeralStickKey& ek, uint8_t ftag) {
        notify_tok.on_spx_transfer(g, self, eosio::asset(qrandom_paradice::MIN_GENERATOR_STAKE_UNITS, qrandom_paradice::SPX_SYMBOL), "gen_stake");
        const auto cert = qrandom_paradice::pack_hbbi_cert_72b(1U, 8U, ser, sk.raw_xy_64b);
        const auto ca_sig = ca_v2.sign_digest(paradice::ristretto::compute_hbbi_hw_cert_digest_v2(cid, self, g, cert));
        const eosio::checksum256 nonce_32b = qrandom_paradice::make_gen_bind_nonce_32b(1ULL, eosio::sha256("w2nonce", 7U));
        const auto f_reg = make_qc51_frame(ftag);
        const auto fd_reg = eosio::sha256(reinterpret_cast<const char*>(f_reg.data()), 32U);
        const auto voucher = ca_v2.sign_digest(qrandom_paradice::compute_enclave_voucher_digest_v1(cid, self, g, ser, sk.pub_r1, ek.pub_r1));
        const auto ebind   = ek.sign_digest(qrandom_paradice::compute_qrng_enclave_bind_digest_v1(cid, self, g, chip, ser, sk.pub_r1, nonce_32b, fd_reg));
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g, true);
        con.reggenhw2(g, 20ULL, chip, ek.pub_r1, sk.raw_xy_64b, ser, 1U, 8U, qrandom_paradice::MIN_GENERATOR_STAKE_UNITS,
                      nonce_32b, {}, ca_sig, f_reg, sk.sign_digest(fd_reg), voucher, ebind);
    };
    enroll_w2_gen(gen1, 700ULL, 7000U, stick1, encl1, 11U);
    enroll_w2_gen(gen2, 701ULL, 7001U, stick2, encl2, 12U);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    con.migratesym(admin);
    con.setopgroup(admin, gen1, "w2grp.alpha"_n);
    con.setopgroup(admin, gen2, "w2grp.beta"_n);
    con.setguardcfg(true, 5U, 5U, 2U, 2U, 300U);
    con.setguardcfg2(false, true, 5000U);

    // -------------------------------------------------------------------------
    // 1..3: `committkt5` + `committee_hash` + `SP8DE_GUARD_COMM_V2` non-skippable
    //       `next_ticket_seq` + `exclude_own_group` + cold-start own-group top-up
    // -------------------------------------------------------------------------
    const std::vector<eosio::name> golden_v2_comm = {
        "w2grdb111111"_n, "w2grdb111112"_n, "w2grdb111113"_n, "w2grdc111111"_n, "w2grdc111112"_n
    };
    const eosio::checksum256 golden_v2_hash =
        hex64_to_checksum256_test("fc683526715a49dc007d1e30a648cd21381b2e9c19c09d475bd3966ce808eeba");
    eosio::check(
        qrandom_paradice::compute_committee_hash(golden_v2_comm) == golden_v2_hash,
        "[W2-1] compute_committee_hash must match Python golden SP8DE_TKT_COMM_HASH_V1 vector byte-for-byte"
    );

    auto build_and_commit5 = [&](eosio::name g, uint64_t chip, const EphemeralStickKey& sk, const EphemeralStickKey& ek,
                                 uint64_t seq_v, uint8_t uniq_salt, const eosio::checksum256& comm_h) -> uint64_t {
        qrandom_paradice_contract::config_singleton cfg_r(self, self.value);
        const uint64_t tid_new = cfg_r.get().next_ticket_id;
        auto att_f = make_qc51_frame(static_cast<uint8_t>(uniq_salt ^ 0x5AU));
        att_f[28U] = 0x57U;
        att_f[29U] = 0x35U;
        att_f[30U] = uniq_salt;
        att_f[31U] = static_cast<uint8_t>(seq_v & 0xFFULL);
        const auto att_fd = eosio::sha256(reinterpret_cast<const char*>(att_f.data()), 32U);
        auto seed_f = make_qc51_frame(uniq_salt);
        seed_f[28U] = 0x57U;
        seed_f[29U] = 0x36U;
        seed_f[30U] = uniq_salt;
        seed_f[31U] = static_cast<uint8_t>(seq_v & 0xFFULL);
        const auto seed96 = make_seed_qc51_96b_test(seed_f, sk);
        const auto seed_cm = make_seed_commit_v4_test(seed96);
        const auto ch = make_ticket_commit_v4_test(chip, seq_v, seed_cm);
        std::vector<eosio::checksum256> sh_commits;
        std::vector<std::vector<uint8_t>> enc_shares;
        std::vector<std::vector<uint8_t>> recov_out;
        build_v4_shares_test(seed96, uniq_salt, sh_commits, enc_shares, recov_out);
        const auto hd = make_ticket_hw_v3(cid, self, g, chip, seq_v, att_fd, ch);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g, true);
        con.committicket6(g, chip, seq_v, ch, sh_commits, enc_shares, {}, att_f, sk.sign_digest(att_fd), ek.sign_digest(hd), comm_h);
        return tid_new;
    };

    // Wrong committee_hash MUST revert before mutating next_ticket_id or genmeta.last_ticket_seq!
    qrandom_paradice_contract::config_singleton cfg_w2(self, self.value);
    qrandom_paradice_contract::genmeta_table gmeta_w2(self, self.value);
    const uint64_t tid_before_bad = cfg_w2.get().next_ticket_id;
    eosio::check(gmeta_w2.get(gen1.value).last_ticket_seq == 0ULL, "[W2-1] initial last_ticket_seq == 0");
    const eosio::checksum256 bad_comm_hash = eosio::sha256("wrong-committee-hash", 20U);
    eosio::check(expect_throws([&]() {
        (void)build_and_commit5(gen1, 700ULL, stick1, encl1, 999ULL, 41U, bad_comm_hash);
    }), "[W2-1] committkt5 with mismatched committee_hash must revert");
    eosio::check(cfg_w2.get().next_ticket_id == tid_before_bad &&
                 gmeta_w2.get(gen1.value).last_ticket_seq == 0ULL,
                 "[W2-1] rejected committkt5 must not advance next_ticket_id or last_ticket_seq");

    // Passing `seq_num = 999` still selects the exact `next_ticket_seq = 1` golden V2 committee (`0` own-group `w2grp.alpha` members)!
    const uint64_t tid_v2_1 = build_and_commit5(gen1, 700ULL, stick1, encl1, 999ULL, 42U, golden_v2_hash);
    qrandom_paradice_contract::tktcommittee_table tcomm_w2(self, self.value);
    eosio::check(tcomm_w2.get(tid_v2_1).committee == golden_v2_comm,
                 "[W2-2/3] committkt5 must use SP8DE_GUARD_COMM_V2(next_ticket_seq=1) and exclude own-group w2grp.alpha");
    eosio::check(gmeta_w2.get(gen1.value).last_ticket_seq == 1ULL,
                 "[W2-2] committkt5 must increment genmeta.last_ticket_seq to 1");
    for (const auto& cg : golden_v2_comm) {
        eosio::check(cg != "w2grda111111"_n && cg != "w2grda111112"_n && cg != "w2grda111113"_n,
                     "[W2-3] zero own-group guardians permitted when other_grp_pool >= target_n");
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(cg, true);
        con.ackticket(cg, tid_v2_1);
    }
    qrandom_paradice_contract::entropytickets_table tks_w2(self, self.value);
    eosio::check(tks_w2.get(tid_v2_1).status == 0U, "[W2-1] 5 committee acks promote committkt5 ticket to AVAILABLE");

    // Cold-start own-group fallback: disable `w2grdb111113` and `w2grdc111113` so non-own pool has only 4 < 5 guardians!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    con.setguardgrp(admin, "w2grdb111113"_n, "w2grp.beta"_n, false);
    con.setguardgrp(admin, "w2grdc111113"_n, "w2grp.gamma"_n, false);

    const std::vector<eosio::name> golden_cold_comm = {
        "w2grda111111"_n, "w2grdb111111"_n, "w2grdb111112"_n, "w2grdc111111"_n, "w2grdc111112"_n
    };
    const eosio::checksum256 golden_cold_hash =
        hex64_to_checksum256_test("6b76e9848b4563bc1e774f9a330012de586d8b28a1d0d6f142685f77ad6323a0");
    const uint64_t tid_v2_cold = build_and_commit5(gen1, 700ULL, stick1, encl1, 1050ULL, 43U, golden_cold_hash);
    eosio::check(tcomm_w2.get(tid_v2_cold).committee == golden_cold_comm,
                 "[W2-3] cold-start < target_n non-own guardians must take all 4 other-group + 1 own-group top-up");
    for (const auto& cg : golden_cold_comm) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(cg, true);
        con.ackticket(cg, tid_v2_cold);
    }

    // Re-enable `w2grdb111113` & `w2grdc111113`; verify `committkt4` works while `!require_committee_hash` and reverts once `require_committee_hash = true`!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    con.setguardgrp(admin, "w2grdb111113"_n, "w2grp.beta"_n, true);
    con.setguardgrp(admin, "w2grdc111113"_n, "w2grp.gamma"_n, true);

    auto build_and_commit4 = [&](eosio::name g, uint64_t chip, const EphemeralStickKey& sk, const EphemeralStickKey& ek,
                                 uint64_t seq_v, uint8_t uniq_salt) -> uint64_t {
        const uint64_t tid_new = cfg_w2.get().next_ticket_id;
        auto att_f = make_qc51_frame(static_cast<uint8_t>(uniq_salt ^ 0x33U));
        att_f[28U] = 0x57U; att_f[29U] = 0x34U; att_f[30U] = uniq_salt; att_f[31U] = 0x01U;
        const auto att_fd = eosio::sha256(reinterpret_cast<const char*>(att_f.data()), 32U);
        auto seed_f = make_qc51_frame(uniq_salt);
        seed_f[28U] = 0x57U; seed_f[29U] = 0x34U; seed_f[30U] = uniq_salt; seed_f[31U] = 0x02U;
        const auto seed96 = make_seed_qc51_96b_test(seed_f, sk);
        const auto seed_cm = make_seed_commit_v4_test(seed96);
        const auto ch = make_ticket_commit_v4_test(chip, seq_v, seed_cm);
        std::vector<eosio::checksum256> sh_commits;
        std::vector<std::vector<uint8_t>> enc_shares;
        std::vector<std::vector<uint8_t>> recov_out;
        build_v4_shares_test(seed96, uniq_salt, sh_commits, enc_shares, recov_out);
        const auto hd = make_ticket_hw_v3(cid, self, g, chip, seq_v, att_fd, ch);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(g, true);
        con.committicket5(g, chip, seq_v, ch, sh_commits, enc_shares, {}, att_f, sk.sign_digest(att_fd), ek.sign_digest(hd));
        return tid_new;
    };

    const uint64_t tid_legacy4 = build_and_commit4(gen2, 701ULL, stick2, encl2, 10ULL, 51U);
    for (const auto& cg : tcomm_w2.get(tid_legacy4).committee) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(cg, true);
        con.ackticket(cg, tid_legacy4);
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    con.setguardcfg2(true, true, 5000U); // flip require_committee_hash = true!
    eosio::check(expect_throws([&]() {
        (void)build_and_commit4(gen2, 701ULL, stick2, encl2, 11ULL, 52U);
    }), "[W2-1] committkt4 must revert once guardcfg2.require_committee_hash is true");

    // -------------------------------------------------------------------------
    // 4. `guardhb` preserves `consecutive_missed_acks` + Escalating Cooldown
    //    (`1x` for excess < 3, `6x` for 3 <= excess < 9, `min(max_excl_sec, 24x)` for excess >= 9)
    // -------------------------------------------------------------------------
    const eosio::name flaky_g = "w2grdb111111"_n;
    qrandom_paradice_contract::guardmeta_table gmeta_g(self, self.value);

    // Helper: create a pending V4 ticket whose committee contains `flaky_g`, ack by everyone EXCEPT `flaky_g`,
    // advance +35s past V4_TICKET_PENDING_TTL_SEC, and call `sweepguardlv`!
    uint64_t seq_g1 = 1100ULL;
    uint8_t  salt_g = 60U;
    auto trigger_one_flaky_miss = [&]() {
        // Temporarily narrow non-alpha live guardians to exact 5 (`w2grdb111111..3`, `w2grdc111111..2`)
        // by marking `w2grdc111113` inactive so `flaky_g` (`w2grdb111111`) is deterministically in every committee!
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(admin, true);
        con.setguardgrp(admin, "w2grdc111113"_n, "w2grp.gamma"_n, false);

        const std::vector<eosio::name> det_comm = {
            "w2grdb111111"_n, "w2grdb111112"_n, "w2grdb111113"_n, "w2grdc111111"_n, "w2grdc111112"_n
        };
        const eosio::checksum256 det_hash = qrandom_paradice::compute_committee_hash(det_comm);
        const uint64_t tid_m = build_and_commit5(gen1, 700ULL, stick1, encl1, ++seq_g1, ++salt_g, det_hash);
        for (const auto& cg : det_comm) {
            if (cg != flaky_g) {
                eosio::test_env::clear_auth();
                eosio::test_env::set_auth(cg, true);
                con.ackticket(cg, tid_m);
            }
        }
        eosio::test_env::mock_now_sec() += 35U;
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(admin, true);
        con.sweepguardlv(admin, 8U);
    };

    // Miss #1 -> consecutive_missed_acks == 1 (< miss_cap=2, not yet excluded)
    trigger_one_flaky_miss();
    eosio::check(gmeta_g.get(flaky_g.value).consecutive_missed_acks == 1U &&
                 !gmeta_g.get(flaky_g.value).auto_excluded,
                 "[W2-4] 1st miss below threshold must record consecutive_missed_acks=1 without excluding");

    // Miss #2 -> consecutive_missed_acks == 2 == miss_cap (excess = 0 < 3 -> 1x = 300s cooldown)
    trigger_one_flaky_miss();
    {
        const auto& gm = gmeta_g.get(flaky_g.value);
        eosio::check(gm.auto_excluded && gm.consecutive_missed_acks == 2U &&
                     gm.excluded_until.sec_since_epoch() == eosio::test_env::mock_now_sec() + 300U,
                     "[W2-4] excess=0 must apply 1x (300s) exclusion cooldown");
    }

    // `guardhb` clears `auto_excluded` and `excluded_until` WITHOUT resetting `consecutive_missed_acks`!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(flaky_g, true);
    con.guardhb(flaky_g);
    {
        const auto& gm = gmeta_g.get(flaky_g.value);
        eosio::check(!gm.auto_excluded &&
                     gm.excluded_until.sec_since_epoch() == 0U &&
                     gm.consecutive_missed_acks == 2U,
                     "[W2-4] guardhb must preserve consecutive_missed_acks (only real ackticket resets to 0)");
    }

    // Just 1 miss after `guardhb` -> consecutive_missed_acks == 3 >= miss_cap -> immediate re-exclusion!
    trigger_one_flaky_miss();
    {
        const auto& gm = gmeta_g.get(flaky_g.value);
        eosio::check(gm.auto_excluded && gm.consecutive_missed_acks == 3U &&
                     gm.excluded_until.sec_since_epoch() == eosio::test_env::mock_now_sec() + 300U,
                     "[W2-4] 1st miss after guardhb must immediately re-exclude broken guardian");
    }

    // Miss #4 and Miss #5 (after guardhb each time) -> consecutive_missed_acks == 5 (excess = 5 - 2 = 3 -> 6x = 1800s!)
    for (int k = 0; k < 2; ++k) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(flaky_g, true);
        con.guardhb(flaky_g);
        trigger_one_flaky_miss();
    }
    {
        const auto& gm = gmeta_g.get(flaky_g.value);
        eosio::check(gm.auto_excluded && gm.consecutive_missed_acks == 5U &&
                     gm.excluded_until.sec_since_epoch() == eosio::test_env::mock_now_sec() + 1800U,
                     "[W2-4] excess=3 must escalate exclusion cooldown to 6x (1800s)");
    }

    // 6 more misses -> consecutive_missed_acks == 11 (excess = 11 - 2 = 9 -> min(max_excl_sec=5000, 24*300=7200) = 5000s!)
    for (int k = 0; k < 6; ++k) {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(flaky_g, true);
        con.guardhb(flaky_g);
        trigger_one_flaky_miss();
    }
    {
        const auto& gm = gmeta_g.get(flaky_g.value);
        eosio::check(gm.auto_excluded && gm.consecutive_missed_acks == 11U &&
                     gm.excluded_until.sec_since_epoch() == eosio::test_env::mock_now_sec() + 5000U,
                     "[W2-4] excess=9 must cap exclusion cooldown at min(max_exclusion_cooldown_sec=5000, 24*300=7200)");
    }

    // Real decrypted `ackticket` resets `consecutive_missed_acks` back to 0!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(flaky_g, true);
    con.guardhb(flaky_g);
    {
        const std::vector<eosio::name> det_comm = {
            "w2grdb111111"_n, "w2grdb111112"_n, "w2grdb111113"_n, "w2grdc111111"_n, "w2grdc111112"_n
        };
        const uint64_t tid_ok = build_and_commit5(
            gen1, 700ULL, stick1, encl1, ++seq_g1, ++salt_g, qrandom_paradice::compute_committee_hash(det_comm)
        );
        for (const auto& cg : det_comm) {
            eosio::test_env::clear_auth();
            eosio::test_env::set_auth(cg, true);
            con.ackticket(cg, tid_ok);
        }
        eosio::check(gmeta_g.get(flaky_g.value).consecutive_missed_acks == 0U,
                     "[W2-4] real ackticket must reset consecutive_missed_acks to 0");
    }

    // -------------------------------------------------------------------------
    // 5. Validator Own-Bond (`eosio::voters.staked`) Weight in `distribute` +
    //    `DEFAULT_BP_COMMISSION_BPS == 5000` (50% max -> initial rate instant) & Default-Closed Pool!
    // -------------------------------------------------------------------------
    eosio::check(qrandom_paradice::DEFAULT_BP_COMMISSION_BPS == 5000U,
                 "[W2-5] DEFAULT_BP_COMMISSION_BPS must be 5000 (50% max so initial BP rate choice is instant)");

    const eosio::name bp_val = "w2bp11111111"_n;
    const eosio::name ext_st = "w2extstkr111"_n;
    // Validator holds 100,050.0000 SPAX (`1,000,500,000` units) in `eosio::voters` (matching `epaceval1111`)
    evoters.emplace("eosio"_n, [&](auto& vr) {
        vr.owner  = bp_val;
        vr.staked = 1000500000LL;
    });
    // Unconfigured BP pool defaults to CLOSED (`accept_external_stake = false`) so unconsented external deposits fail!
    eosio::check(expect_throws([&]() {
        notify_tok.on_spx_transfer(ext_st, self, eosio::asset(1000000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:w2bp11111111");
    }), "[W2-5] unconfigured BP pool must default to closed against external bp_stake");

    // BP opens external pool (defaults to 5000 bps) and chooses 30% (3000 bps) immediately (decrease from 5000 -> instant!)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bp_val, true);
    con.setbppoolcfg(bp_val, true, 0LL);
    qrandom_paradice_contract::bpstakers_table bpst_w2(self, self.value);
    eosio::check(bpst_w2.get(bp_val.value).commission_bps == 5000U,
                 "[W2-5] newly-created bpstakers row must default to 5000 bps (50%) commission");
    con.setbpcomm(bp_val, 3000U);
    eosio::check(bpst_w2.get(bp_val.value).commission_bps == 3000U,
                 "[W2-5] initial commission choice <= 5000 bps must apply immediately");

    // External staker delegates 100.0000 SPAX (`1,000,000` units) via `bp_stake:w2bp11111111`
    notify_tok.on_spx_transfer(ext_st, self, eosio::asset(1000000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:w2bp11111111");

    // Verify `setbpcomm` enforces <= +1000 bps step + 96h pending timelock on increases and instant cancellation
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bp_val, true);
    eosio::check(expect_throws([&]() {
        con.setbpcomm(bp_val, 4500U); // +1500 bps > 1000 bps step cap
    }), "[W2-5] setbpcomm > +1000 bps step must revert");
    con.setbpcomm(bp_val, 4000U);
    qrandom_paradice_contract::bppoolcfg_table pcfg_w2(self, self.value);
    eosio::check(bpst_w2.get(bp_val.value).commission_bps == 3000U &&
                 pcfg_w2.get(bp_val.value).has_pending_commission &&
                 pcfg_w2.get(bp_val.value).pending_commission_bps == 4000U,
                 "[W2-5] setbpcomm increase must queue in bppoolcfg without mutating live commission_bps");
    con.setbpcomm(bp_val, 3000U);
    eosio::check(!pcfg_w2.get(bp_val.value).has_pending_commission,
                 "[W2-5] setbpcomm <= cur_comm must cancel pending commission hike");

    // Seed exact 100.0000 QRC (`1,000,000` units) BP pool + 50.0000 SPAX (`500,000` units) RAM fee pool
    qrandom_paradice_contract::poolmeta_singleton pm_w2(self, self.value);
    auto pm_row = pm_w2.get_or_default(qrandom_paradice_contract::pool_meta_row{});
    pm_row.last_bp_pool_units    = 1000000LL;
    pm_row.last_gen_pool_units   = 0LL;
    pm_row.last_guard_pool_units = 0LL;
    pm_w2.set(pm_row, self);

    qrandom_paradice_contract::qrandcfg2_singleton cfg2_w2(self, self.value);
    auto cfg2_row = cfg2_w2.get();
    cfg2_row.ramfee_bp_pool_units = 500000LL;
    cfg2_w2.set(cfg2_row, self);

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    con.syncbpstats(admin, bp_val, 100U);
    const uint64_t ep_w2 = cfg_w2.get().current_epoch_id;
    con.distribute(ep_w2);

    // Exact expected math for 1,000,000 QRC units across 100,050 SPAX own voter bond + 100 SPAX external bp_stake (30% comm):
    //   own_direct_qrc = floor(1,000,000 * 1,000,500,000 / 1,001,500,000) = 999,001
    //   pool_qrc       = 1,000,000 - 999,001 = 999
    //   comm_qrc       = floor(999 * 3000 / 10000) = 299
    //   stk_qrc        = 999 - 299 = 700
    //   bp_qrc_cut     = 999,001 + 299 + 0 = 999,300; external staker = 700; sum = 1,000,000!
    // Exact expected math for 500,000 SPAX units:
    //   own_direct_spax = floor(500,000 * 1,000,500,000 / 1,001,500,000) = 499,500
    //   pool_spax       = 500,000 - 499,500 = 500
    //   comm_spax       = floor(500 * 3000 / 10000) = 150
    //   stk_spax        = 500 - 150 = 350
    //   bp_spax_cut     = 499,500 + 150 + 0 = 499,650; external staker = 350; sum = 500,000!
    eosio::check(bpst_w2.get(bp_val.value).unclaimed_bp_qrc == 999300LL &&
                 bpst_w2.get(bp_val.value).unclaimed_bp_spax == 499650LL,
                 "[W2-5] validator own voter bond must earn pro-rata direct share + 30% commission on external bp_stake");

    auto claim_and_sum = [&](eosio::name actor, int64_t& out_q, int64_t& out_s) {
        out_q = 0LL;
        out_s = 0LL;
        eosio::test_env::clear_dispatched_actions();
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(actor, true);
        con.claimbpreward(actor, bp_val);
        for (const auto& a : eosio::test_env::dispatched_actions()) {
            if (a.act_name == "transfer"_n) {
                const auto tup = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(a.packed_args);
                if (std::get<1>(tup) == actor) {
                    if (std::get<2>(tup).symbol == qrandom_paradice::QRC_SYMBOL) out_q += std::get<2>(tup).amount;
                    if (std::get<2>(tup).symbol == qrandom_paradice::SPAX_SYMBOL) out_s += std::get<2>(tup).amount;
                }
            }
        }
    };

    int64_t bp_q = 0LL, bp_s = 0LL, st_q = 0LL, st_s = 0LL;
    claim_and_sum(bp_val, bp_q, bp_s);
    claim_and_sum(ext_st, st_q, st_s);
    eosio::check(bp_q == 999300LL && st_q == 700LL && (bp_q + st_q) == 1000000LL,
                 "[W2-5] exact QRC conservation: own_direct + comm + staker_div + dust == qrc_share (1,000,000)");
    eosio::check(bp_s == 499650LL && st_s == 350LL && (bp_s + st_s) == 500000LL,
                 "[W2-5] exact SPAX RAM-fee conservation: own_direct + comm + staker_div + dust == spax_share (500,000)");
}

void test_rex_twap_pricing_spax_buycred_lock_and_migrateamm() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1790000000U;

    const eosio::name self  = "qrand.rextwp"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name verif = "spade.verif"_n;
    const eosio::name treas = "spade.treas"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name papp  = "paradice.app"_n;
    const eosio::name buyer = "rexuser11111"_n;
    const eosio::name rex   = "eosio.rex"_n;

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_tok(self, tok);

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, verif, treas, tok, papp, 0U); // INTERNAL_SCHEDULE
    con.migratesym(admin);

    // 1. Direct SPAX burn-on-use `buycred` MUST revert post-migrated_to_qrc (both transfer & escrow buycred)!
    eosio::check(expect_throws([&]() {
        notify_tok.on_spx_transfer(buyer, self, eosio::asset(50000LL, qrandom_paradice::SPAX_SYMBOL), "buycred");
    }), "[REX-FIX] direct SPAX buycred transfer must revert post-QRC migration");

    notify_tok.on_spx_transfer(buyer, self, eosio::asset(200000LL, qrandom_paradice::SPAX_SYMBOL), "cred_escrow");
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(buyer, true);
    eosio::check(expect_throws([&]() {
        con.buycred(buyer, buyer, 1ULL);
    }), "[REX-FIX] escrow SPAX buycred fallback must revert post-QRC migration");

    // 2. Without eosio.rex::ammstate initialized, INTERNAL_SCHEDULE post-QRC uses clean base_schedule_price (5.0000 QRC, NOT +15% 5.7500!)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(admin, true);
    con.syncschedprc(admin);
    {
        qrandom_paradice_contract::config_singleton cfg_t(self, self.value);
        eosio::check(cfg_t.get().random_price == eosio::asset(50000LL, qrandom_paradice::QRC_SYMBOL),
                     "[REX-FIX] empty randpool post-QRC must NOT pin random_price at +15% (5.7500 QRC)");
    }

    // 3. Seed eosio.rex::ammstate EMA-TWAP = 0.86327363 QRC/SPAX (live testnet ratio!) -> random_price scales to 4.3163 QRC!
    eosio::test_env::mock_now_sec() += 60U;
    {
        external::rex_amm_state_singleton rex_amm(rex, rex.value);
        external::rex_amm_state_view v{};
        v.initialized          = true;
        v.qrc_reserve          = 929227739LL;
        v.spax_reserve         = 1076400000LL;
        v.total_lp_shares      = 1000109551LL;
        v.last_twap_ts         = eosio::time_point_sec(eosio::test_env::mock_now_sec());
        v.twap_qrc_per_spax_e8 = 86327363ULL;
        rex_amm.set(v, rex);
    }
    con.syncschedprc(admin);
    {
        qrandom_paradice_contract::config_singleton cfg_t(self, self.value);
        eosio::check(cfg_t.get().random_price == eosio::asset(43163LL, qrandom_paradice::QRC_SYMBOL),
                     "[REX-FIX] eosio.rex AMM-TWAP must price 1 credit at 4.3163 QRC");
    }

    // 4. `buycred_auto:<buyer>` with 10.0000 QRC -> buys 2 credits (8.6326 QRC) and refunds exact 1.3674 QRC change!
    eosio::test_env::clear_dispatched_actions();
    notify_tok.on_spx_transfer(rex, self, eosio::asset(100000LL, qrandom_paradice::QRC_SYMBOL), "buycred_auto:rexuser11111");
    {
        qrandom_paradice_contract::credits_table creds(self, self.value);
        eosio::check(creds.get(buyer.value).balance_credits == 2ULL, "[REX-FIX] buycred_auto must mint 2 credits");
        const auto& acts = eosio::test_env::dispatched_actions();
        eosio::check(acts.size() == 1U && acts[0].act_name == "transfer"_n, "[REX-FIX] buycred_auto must refund exact change");
        const auto tup = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0].packed_args);
        eosio::check(std::get<1>(tup) == buyer && std::get<2>(tup) == eosio::asset(13674LL, qrandom_paradice::QRC_SYMBOL),
                     "[REX-FIX] buycred_auto change refund must equal exact 1.3674 QRC");
    }
    // 4b. `buycred_auto:<buyer>:<min_credits>` enforces minimum credit floor!
    eosio::check(expect_throws_containing([&]() {
        notify_tok.on_spx_transfer(rex, self, eosio::asset(100000LL, qrandom_paradice::QRC_SYMBOL), "buycred_auto:rexuser11111:3");
    }, "min_credits"), "[W2-P1] buycred_auto must revert when minted credits < min_credits");
    notify_tok.on_spx_transfer(rex, self, eosio::asset(100000LL, qrandom_paradice::QRC_SYMBOL), "buycred_auto:rexuser11111:2");

    // 5. Simulate 2x QRC appreciation from 12% burn (twap drops to 0.43163 QRC/SPAX):
    //    - First 60s update is capped by the 15% per-update anti-manipulation step cap (43163 -> 36688)!
    //    - Same-second spam call cannot step again!
    //    - Across 5 spaced >=60s epochs, price converges smoothly to exact 2.1581 QRC!
    eosio::test_env::mock_now_sec() += 60U;
    {
        external::rex_amm_state_singleton rex_amm(rex, rex.value);
        auto v = rex_amm.get();
        v.twap_qrc_per_spax_e8 = 43163681ULL;
        v.last_twap_ts         = eosio::time_point_sec(eosio::test_env::mock_now_sec());
        rex_amm.set(v, rex);
    }
    con.syncschedprc(admin);
    {
        qrandom_paradice_contract::config_singleton cfg_t(self, self.value);
        eosio::check(cfg_t.get().random_price == eosio::asset(36688LL, qrandom_paradice::QRC_SYMBOL),
                     "[W2-TWAP] first update must respect 15% per-update price-change cap (43163 -> 36688)");
    }
    con.syncschedprc(admin); // same-second spam call -> must NOT step!
    {
        qrandom_paradice_contract::config_singleton cfg_t(self, self.value);
        eosio::check(cfg_t.get().random_price == eosio::asset(36688LL, qrandom_paradice::QRC_SYMBOL),
                     "[W2-TWAP] same-second syncschedprc spam must not bypass per-update price cap");
    }
    for (int step = 0; step < 5; ++step) {
        eosio::test_env::mock_now_sec() += 60U;
        external::rex_amm_state_singleton rex_amm(rex, rex.value);
        auto v = rex_amm.get();
        v.last_twap_ts = eosio::time_point_sec(eosio::test_env::mock_now_sec());
        rex_amm.set(v, rex);
        con.syncschedprc(admin);
    }
    {
        qrandom_paradice_contract::config_singleton cfg_t(self, self.value);
        eosio::check(cfg_t.get().random_price == eosio::asset(21581LL, qrandom_paradice::QRC_SYMBOL),
                     "[REX-FIX] 2x QRC appreciation must converge smoothly to 2.1581 QRC across epochs");
    }

    // 5b. Stale REX TWAP (> 1h old) MUST fall back safely to last validated QRC random_price instead of trusting stale/poisoned value!
    {
        external::rex_amm_state_singleton rex_amm(rex, rex.value);
        auto v = rex_amm.get();
        v.twap_qrc_per_spax_e8 = 1000000ULL; // poisoned/extreme value on stale timestamp!
        v.last_twap_ts         = eosio::time_point_sec(eosio::test_env::mock_now_sec() - 7200U); // 2h stale
        rex_amm.set(v, rex);
    }
    eosio::test_env::mock_now_sec() += 60U;
    con.syncschedprc(admin);
    {
        qrandom_paradice_contract::config_singleton cfg_t(self, self.value);
        eosio::check(cfg_t.get().random_price == eosio::asset(21581LL, qrandom_paradice::QRC_SYMBOL),
                     "[W2-TWAP] stale REX TWAP must retain last validated QRC price");
    }

    // Clean up external singleton so subsequent tests remain isolated
    external::rex_amm_state_singleton(rex, rex.value).remove();

    // 6. `migrateamm(admin, "eosio.rex"_n)` rejects non-eosio.rex target, rejects non-caller/non-null `ammlps`, sets one-way `ammmig`, and blocks re-init!
    {
        external::token_accounts_view_table t_accts(tok, self.value);
        t_accts.emplace(tok, [&](auto& r) { r.balance = eosio::asset(2000000000LL, qrandom_paradice::QRC_SYMBOL); });
        t_accts.emplace(tok, [&](auto& r) { r.balance = eosio::asset(2000000000LL, qrandom_paradice::SPAX_SYMBOL); });
    }
    notify_tok.on_spx_transfer(admin, self, eosio::asset(929227739LL, qrandom_paradice::QRC_SYMBOL), "amm_seed");
    notify_tok.on_spx_transfer(admin, self, eosio::asset(1076400000LL, qrandom_paradice::SPAX_SYMBOL), "amm_seed");
    con.amm_init(admin, eosio::asset(929227739LL, qrandom_paradice::QRC_SYMBOL), eosio::asset(1076400000LL, qrandom_paradice::SPAX_SYMBOL), 30U);
    eosio::check(expect_throws_containing([&]() {
        con.migrateamm(admin, buyer);
    }, "canonical eosio.rex"), "[W2-AMM] migrateamm to arbitrary non-eosio.rex account must revert");

    // LATENT-HIGH: Inject third-party LP row (neither caller=admin nor eosio.null) -> migrateamm MUST revert leaving AMM intact!
    {
        qrandom_paradice_contract::ammlps_table lps_t(self, self.value);
        auto tp_it = lps_t.emplace(admin, [&](auto& r) {
            r.provider  = buyer;
            r.lp_shares = 5000LL;
        });
        eosio::check(expect_throws_containing([&]() {
            con.migrateamm(admin, rex);
        }, "non-caller/non-null"), "[LATENT-HIGH] migrateamm must revert when third-party ammlps row exists");
        qrandom_paradice_contract::ammstate_singleton amm_chk(self, self.value);
        eosio::check(amm_chk.get().initialized && amm_chk.get().qrc_reserve == 929227739LL,
                     "[LATENT-HIGH] rejected migrateamm must preserve local AMM state");
        lps_t.erase(tp_it);
    }

    eosio::test_env::clear_dispatched_actions();
    con.migrateamm(admin, rex);
    {
        qrandom_paradice_contract::ammstate_singleton amm_t(self, self.value);
        const auto a = amm_t.get();
        eosio::check(!a.initialized && a.qrc_reserve == 0LL && a.spax_reserve == 0LL && a.total_lp_shares == 0LL,
                     "[REX-FIX] migrateamm must zero local AMM state");
        const auto& acts = eosio::test_env::dispatched_actions();
        eosio::check(acts.size() == 2U, "[REX-FIX] migrateamm must send QRC + SPAX amm_seed transfers to eosio.rex");
        const auto qtr = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0].packed_args);
        const auto str = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[1].packed_args);
        eosio::check(std::get<1>(qtr) == rex && std::get<2>(qtr) == eosio::asset(929227739LL, qrandom_paradice::QRC_SYMBOL) && std::get<3>(qtr) == "amm_seed",
                     "[REX-FIX] migrateamm QRC transfer mismatch");
        eosio::check(std::get<1>(str) == rex && std::get<2>(str) == eosio::asset(1076400000LL, qrandom_paradice::SPAX_SYMBOL) && std::get<3>(str) == "amm_seed",
                     "[REX-FIX] migrateamm SPAX transfer mismatch");

        // LATENT-HIGH + Wave-2 one-way ammmig lockout: migrateamm, amm_init, swapqrc, amm_in, and amm_seed MUST ALL revert permanently!
        eosio::check(expect_throws([&]() {
            con.migrateamm(admin, rex);
        }), "[LATENT-HIGH] migrateamm must revert after migration");
        eosio::check(expect_throws_containing([&]() {
            con.amm_init(admin, eosio::asset(1000000LL, qrandom_paradice::QRC_SYMBOL), eosio::asset(1000000LL, qrandom_paradice::SPAX_SYMBOL), 30U);
        }, "permanently retired"), "[W2-AMM] post-migration amm_init reinit attempt must revert");
        eosio::check(expect_throws_containing([&]() {
            notify_tok.on_spx_transfer(buyer, self, eosio::asset(10000LL, qrandom_paradice::SPAX_SYMBOL), "swapqrc");
        }, "permanently retired"), "[W2-AMM] post-migration local swapqrc must revert");
        eosio::check(expect_throws_containing([&]() {
            notify_tok.on_spx_transfer(buyer, self, eosio::asset(10000LL, qrandom_paradice::SPAX_SYMBOL), "amm_in");
        }, "permanently retired"), "[W2-AMM] post-migration local amm_in must revert");
    }

    // 7. Legacy game/keeper `refillqrc[:ben[:min_qrc_out[:min_credits]]]` sent to `qrandom.para` after `migrateamm` transparently routes to `eosio.rex`!
    {
        external::rex_amm_state_singleton rex_amm(rex, rex.value);
        external::rex_amm_state_view v{};
        v.initialized          = true;
        v.qrc_reserve          = 929227739LL;
        v.spax_reserve         = 1076400000LL;
        v.total_lp_shares      = 1000109551LL;
        v.twap_qrc_per_spax_e8 = 86327363ULL;
        rex_amm.set(v, rex);
    }
    eosio::test_env::clear_dispatched_actions();
    notify_tok.on_spx_transfer(buyer, self, eosio::asset(200000LL, qrandom_paradice::SPAX_SYMBOL), "refillqrc:rexuser11111");
    {
        const auto& acts = eosio::test_env::dispatched_actions();
        eosio::check(acts.size() == 1U && acts[0].act_name == "transfer"_n,
                     "[REX-FIX] post-migrateamm refillqrc on qrandom.para must forward inline to eosio.rex");
        const auto ftr = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0].packed_args);
        eosio::check(std::get<1>(ftr) == rex &&
                     std::get<2>(ftr) == eosio::asset(200000LL, qrandom_paradice::SPAX_SYMBOL) &&
                     std::get<3>(ftr) == "refillqrc:rexuser11111",
                     "[REX-FIX] forwarded refillqrc payload mismatch");
    }
    eosio::test_env::clear_dispatched_actions();
    notify_tok.on_spx_transfer(buyer, self, eosio::asset(200000LL, qrandom_paradice::SPAX_SYMBOL), "refillqrc:rexuser11111:100");
    {
        const auto& acts = eosio::test_env::dispatched_actions();
        eosio::check(acts.size() == 1U && acts[0].act_name == "transfer"_n,
                     "[MEDIUM-4] refillqrc with min_qrc_out on qrandom.para must forward inline to eosio.rex");
        const auto ftr = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0].packed_args);
        eosio::check(std::get<1>(ftr) == rex &&
                     std::get<2>(ftr) == eosio::asset(200000LL, qrandom_paradice::SPAX_SYMBOL) &&
                     std::get<3>(ftr) == "refillqrc:rexuser11111:100",
                     "[MEDIUM-4] forwarded refillqrc:<ben>:<min_out> payload mismatch");
    }
    eosio::check(expect_throws([&]() {
        notify_tok.on_spx_transfer(buyer, self, eosio::asset(200000LL, qrandom_paradice::SPAX_SYMBOL), "refillqrc:rexuser11111:");
    }), "[MEDIUM-4] qrandom.para forwarder must reject trailing colon without min_out");
    eosio::check(expect_throws([&]() {
        notify_tok.on_spx_transfer(buyer, self, eosio::asset(200000LL, qrandom_paradice::SPAX_SYMBOL), "refillqrc:rexuser11111:0");
    }), "[MEDIUM-4] qrandom.para forwarder must reject zero min_out");
    eosio::test_env::clear_dispatched_actions();
    notify_tok.on_spx_transfer(buyer, self, eosio::asset(200000LL, qrandom_paradice::SPAX_SYMBOL), "refillqrc:rexuser11111:100:4");
    {
        const auto& acts = eosio::test_env::dispatched_actions();
        const auto ftr = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0].packed_args);
        eosio::check(std::get<3>(ftr) == "refillqrc:rexuser11111:100:4",
                     "[W2-P1] qrandom.para forwarder must preserve 4-part min_credits memo");
    }
    eosio::check(expect_throws([&]() {
        notify_tok.on_spx_transfer(buyer, self, eosio::asset(200000LL, qrandom_paradice::SPAX_SYMBOL), "refillqrc:rexuser11111:100:0");
    }), "[W2-P1] qrandom.para forwarder must reject zero min_credits");
    external::rex_amm_state_singleton(rex, rex.value).remove();
}

static void test_issue16_bppoolcfg_96h_commission_timelock_and_exit_unbond() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1798500000U;

    const eosio::name self  = "qrand.iss16"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name papp  = "paradice.app"_n;
    const eosio::name bp    = "iss16bp11111"_n;
    const eosio::name whale = "whalestkr111"_n;

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_tok(self, tok);

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, admin, "spade.treas"_n, tok, papp, 0U);
    con.migratesym(admin);

    external::eosio_producers_table eprods("eosio"_n, "eosio"_n.value);
    if (eprods.find(bp.value) == eprods.end()) {
        eprods.emplace("eosio"_n, [&](auto& r) {
            r.owner     = bp;
            r.is_active = true;
            r.approved  = true;
        });
    } else {
        eprods.modify(eprods.find(bp.value), eosio::same_payer, [](auto& r) {
            r.is_active = true;
            r.approved  = true;
        });
    }
    external::eosio_global_singleton eglob("eosio"_n, "eosio"_n.value);
    {
        external::eosio_global_view gv{};
        gv.savanna_active = true;
        eglob.set(gv, "eosio"_n);
    }

    // 1. Unconfigured BP pool (no `bppoolcfg` row yet!) defaults to CLOSED: external whale blocked, self-stake allowed!
    eosio::check(expect_throws([&]() {
        notify_tok.on_spx_transfer(whale, self, eosio::asset(5000000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:iss16bp11111");
    }), "[#16-B] unconfigured BP pool (no bppoolcfg row) must default to closed against external bp_stake");

    eosio::test_env::clear_dispatched_actions();
    notify_tok.on_spx_transfer(bp, self, eosio::asset(1000000000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:iss16bp11111");
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U &&
                 eosio::test_env::dispatched_actions()[0].act_name == "syncbpvotes"_n,
                 "[#16-1] bp_stake while savanna_active must dispatch inline eosio::syncbpvotes");

    qrandom_paradice_contract::bpstakers_table bpst(self, self.value);
    eosio::check(bpst.get(bp.value).commission_bps == 5000U,
                 "[#16-A] new bpstakers row must initialize at DEFAULT_BP_COMMISSION_BPS == 5000U");

    // 2. Producer opens pool with `max_external_spax_units = 500.0000 SPAX` (5,000,000 units)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bp, true);
    con.setbppoolcfg(bp, true, 5000000LL);
    eosio::check(expect_throws([&]() {
        notify_tok.on_spx_transfer(whale, self, eosio::asset(5000001LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:iss16bp11111");
    }), "[#16-B] external bp_stake above max_external_spax_units must revert");

    // Two top-ups within cap (300 SPAX at t=0, 200 SPAX at t=48h): top-up MUST NOT lock earlier principal on exit!
    notify_tok.on_spx_transfer(whale, self, eosio::asset(3000000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:iss16bp11111");
    eosio::test_env::mock_now_sec() += 172800U; // +48h
    notify_tok.on_spx_transfer(whale, self, eosio::asset(2000000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:iss16bp11111");

    // 2b. Verify `unstakebp(..., spax_units > 0)` ALWAYS initiates Step-1 exit even if a matured `bpunbonds` row exists!
    {
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth(whale, true);
        con.unstakebp(whale, bp, 1000000LL); // queue 100 SPAX exit (400 SPAX still active)
        eosio::test_env::mock_now_sec() += qrandom_paradice_contract::MIN_VAULT_UNBOND_SEC; // +72h -> 100 SPAX unbond is now matured!
        eosio::test_env::clear_dispatched_actions();
        con.unstakebp(whale, bp, 1000000LL); // spax_units > 0 MUST initiate a new exit of 100 active SPAX, NOT claim!
        eosio::check(eosio::test_env::dispatched_actions().size() == 1U &&
                     eosio::test_env::dispatched_actions()[0].act_name == "syncbpvotes"_n,
                     "[#16-followup] unstakebp(spax_units > 0) with matured bpunbonds must initiate Step-1 exit, not release");
        qrandom_paradice_contract::bpunbonds_table ub_tbl(self, bp.value);
        qrandom_paradice_contract::stakerdivs_table sd_tbl(self, bp.value);
        eosio::check(ub_tbl.get(whale.value).unbonding_spax == 2000000LL &&
                     sd_tbl.get(whale.value).staked_spax == 3000000LL,
                     "[#16-followup] second unstakebp(100 SPAX) must merge into 200 SPAX unbonding and leave 300 SPAX active");
        eosio::test_env::mock_now_sec() += qrandom_paradice_contract::MIN_VAULT_UNBOND_SEC;
        eosio::test_env::clear_dispatched_actions();
        con.claimbpunbnd(whale, bp);
        eosio::check(eosio::test_env::dispatched_actions().size() == 1U &&
                     eosio::test_env::dispatched_actions()[0].act_name == "transfer"_n &&
                     ub_tbl.find(whale.value) == ub_tbl.end(),
                     "[#16-followup] claimbpunbnd must release full 200 SPAX matured unbond cleanly");
        // Re-stake 200 SPAX back up to the 500 SPAX cap for the 96h commission timelock test below
        notify_tok.on_spx_transfer(whale, self, eosio::asset(2000000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:iss16bp11111");
    }

    // 3. Initial/lower commission choice (50% -> 20%) applies immediately; increase > +10% rejected; +10% (20% -> 30%) timelocked 96h!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bp, true);
    con.setbpcomm(bp, 2000U);
    eosio::check(bpst.get(bp.value).commission_bps == 2000U, "[#16-A] commission decrease must apply immediately");

    eosio::check(expect_throws([&]() {
        con.setbpcomm(bp, 3001U);
    }), "[#16-A] commission increase > 1000 bps step must revert");
    con.setbpcomm(bp, 3000U);
    eosio::check(bpst.get(bp.value).commission_bps == 2000U, "[#16-A] live commission must remain 2000 during 96h timelock");

    eosio::check(expect_throws([&]() {
        con.applybpcomm(bp, bp);
    }), "[#16-A] applybpcomm before 96h timelock must revert");

    // 4. Staker sees pending hike and immediately initiates 100% exit via `unstakebp` (72h < 96h -> exits BEFORE hike applies!)
    //    AND zero-balance `stakerdivs[whale]` row is erased immediately (0 RAM leak / unblocks prunebpstkr once unbond claims)!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(whale, true);
    eosio::test_env::clear_dispatched_actions();
    con.unstakebp(whale, bp, 5000000LL);
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U &&
                 eosio::test_env::dispatched_actions()[0].act_name == "syncbpvotes"_n,
                 "[#16-1] unstakebp must immediately decrement active stake and notify eosio::syncbpvotes");
    {
        qrandom_paradice_contract::stakerdivs_table sd_tbl(self, bp.value);
        eosio::check(sd_tbl.find(whale.value) == sd_tbl.end(),
                     "[#16-followup] 100% unstakebp with 0 unclaimed dividends must immediately erase stakerdivs row");
    }

    eosio::test_env::mock_now_sec() += qrandom_paradice_contract::MIN_VAULT_UNBOND_SEC; // +72h (< 96h!)
    eosio::check(bpst.get(bp.value).commission_bps == 2000U, "[#16-A] at +72h commission is still 2000 bps");
    eosio::test_env::clear_dispatched_actions();
    con.claimbpunbnd(whale, bp);
    eosio::check(eosio::test_env::dispatched_actions().size() == 1U &&
                 eosio::test_env::dispatched_actions()[0].act_name == "transfer"_n,
                 "[#16-A] staker exits 100% of principal at +72h before +96h commission hike activates");

    // At +96h, `applybpcomm` promotes pending commission to 3000 bps cleanly!
    eosio::test_env::mock_now_sec() += 86400U; // +24h (total +96h)
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(whale, true);
    con.applybpcomm(whale, bp);
    eosio::check(bpst.get(bp.value).commission_bps == 3000U, "[#16-A] applybpcomm at +96h must promote commission to 3000 bps");

    // 5. Approved validator self-staked own-bond in `stakerdivs[bp]` enforces `valgate` 100k SPAX floor!
    external::eosio_valgate_singleton evg("eosio"_n, "eosio"_n.value);
    {
        external::eosio_valgate_view vgv{};
        vgv.enforce_validator_bond   = true;
        vgv.min_validator_spax_units = 1000000000LL; // 100,000.0000 SPAX
        evg.set(vgv, "eosio"_n);
    }
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(bp, true);
    eosio::check(expect_throws([&]() {
        con.unstakebp(bp, bp, 10000LL);
    }), "[#16] approved validator self-staked in bp_stake:<self> must not unbond below valgate floor");

    evg.remove();
    eglob.remove();
}

static void test_wave2_bpstake_invariants_and_auditsolv() {
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1798600000U;

    const eosio::name self  = "qrand.w2solv"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name papp  = "paradice.app"_n;
    const eosio::name bp    = "w2bp11111111"_n;
    const eosio::name user  = "w2stkr111111"_n;

    qrandom_paradice_contract con(self, self);
    qrandom_paradice_contract notify_tok(self, tok);

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, admin, "spade.treas"_n, tok, papp, 0U);
    con.migratesym(admin);

    external::eosio_producers_table eprods("eosio"_n, "eosio"_n.value);
    if (eprods.find(bp.value) == eprods.end()) {
        eprods.emplace("eosio"_n, [&](auto& r) { r.owner = bp; r.is_active = true; r.approved = true; });
    }

    auto set_self_bal = [&](eosio::symbol sym, int64_t units) {
        external::token_accounts_view_table t(tok, self.value);
        auto it = t.find(sym.code().raw());
        if (it == t.end()) {
            t.emplace(tok, [&](auto& r) { r.balance = eosio::asset(units, sym); });
        } else {
            t.modify(it, eosio::same_payer, [&](auto& r) { r.balance = eosio::asset(units, sym); });
        }
    };

    // 1. Stake 1,000 SPAX self + 250 SPAX external; verify unauthorized callers are blocked on auditbpstake/auditsolv,
    //    and authorized admin passes when backed!
    eosio::test_env::set_auth(bp, true);
    con.setbppoolcfg(bp, true, 5000000LL);
    notify_tok.on_spx_transfer(bp, self, eosio::asset(10000000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:w2bp11111111");
    notify_tok.on_spx_transfer(user, self, eosio::asset(2500000LL, qrandom_paradice::SPAX_SYMBOL), "bp_stake:w2bp11111111");
    set_self_bal(qrandom_paradice::SPAX_SYMBOL, 12500000LL);
    set_self_bal(qrandom_paradice::QRC_SYMBOL, 0LL);

    // Permissionless/random caller MUST be rejected on auditbpstake and auditsolv (anti-DoS)!
    eosio::test_env::set_auth(user, true);
    eosio::check(expect_throws_containing([&]() {
        con.auditbpstake(user, bp);
    }, "audit action requires admin"), "[W2.1-DOS] unauthorized auditbpstake caller must revert");
    eosio::check(expect_throws_containing([&]() {
        con.auditsolv(user);
    }, "audit action requires admin"), "[W2.1-DOS] unauthorized auditsolv caller must revert");

    eosio::test_env::set_auth(admin, true);
    con.auditbpstake(admin, bp);
    con.auditsolv(admin);

    // 2. Shortfall of even 1 unit of SPAX MUST cause auditsolv to revert loudly!
    set_self_bal(qrandom_paradice::SPAX_SYMBOL, 12499999LL);
    eosio::check(expect_throws_containing([&]() {
        con.auditsolv(admin);
    }, "auditsolv shortfall"), "[W2-SOLV] 1-unit SPAX liability shortfall must be detected by auditsolv");
    set_self_bal(qrandom_paradice::SPAX_SYMBOL, 12500000LL);
    con.auditsolv(admin);

    // 2b. HIGH regression: credledger remaining `backed_*` MUST NOT have cumulative `burned_*` subtracted!
    //     Reproduce exact live `spade.arcade` (backed_qrng=179672, burned_qrng=33392598, rem_paid=4)
    //     and `pkrbot111111` (backed_spx=950000, burned_spx=210000, rem_paid=19) rows!
    {
        qrandom_paradice_contract::credits_table creds(self, self.value);
        qrandom_paradice_contract::credledger_table cled(self, self.value);
        creds.emplace(self, [&](auto& r) {
            r.owner             = "spade.arcade"_n;
            r.balance_credits   = 4ULL;
            r.lifetime_issued   = 747ULL;
            r.lifetime_redeemed = 743ULL;
        });
        cled.emplace(self, [&](auto& r) {
            r.owner                    = "spade.arcade"_n;
            r.backed_qrng_units        = 179672LL;
            r.burned_qrng_on_use_units = 33392598LL; // burned >> remaining backed!
            r.purchased_credits        = 747ULL;
            r.consumed_paid_credits    = 743ULL;
        });
        creds.emplace(self, [&](auto& r) {
            r.owner             = "pkrbot111111"_n;
            r.balance_credits   = 19ULL;
            r.lifetime_issued   = 40ULL;
            r.lifetime_redeemed = 21ULL;
        });
        cled.emplace(self, [&](auto& r) {
            r.owner                   = "pkrbot111111"_n;
            r.backed_spx_units        = 950000LL;
            r.burned_spx_on_use_units = 210000LL;
            r.purchased_credits       = 40ULL;
            r.consumed_paid_credits   = 21ULL;
        });

        // Required SPAX = 12,500,000 (bp_stake) + 950,000 (backed_spx) = 13,450,000
        // Required QRC  = 179,672 (backed_qrng)
        set_self_bal(qrandom_paradice::SPAX_SYMBOL, 13450000LL);
        set_self_bal(qrandom_paradice::QRC_SYMBOL, 179672LL);
        con.auditsolv(admin);

        // 1-unit QRC shortfall (179671) OR 1-unit SPAX shortfall (13449999) MUST fail!
        set_self_bal(qrandom_paradice::QRC_SYMBOL, 179671LL);
        eosio::check(expect_throws_containing([&]() {
            con.auditsolv(admin);
        }, "auditsolv shortfall"), "[W2.1-HIGH] auditsolv must count full remaining backed_qrng_units (never subtract burned_qrng)");
        set_self_bal(qrandom_paradice::QRC_SYMBOL, 179672LL);

        set_self_bal(qrandom_paradice::SPAX_SYMBOL, 13449999LL);
        eosio::check(expect_throws_containing([&]() {
            con.auditsolv(admin);
        }, "auditsolv shortfall"), "[W2.1-HIGH] auditsolv must count full remaining backed_spx_units (never subtract burned_spx)");
        set_self_bal(qrandom_paradice::SPAX_SYMBOL, 13450000LL);

        // Unbacked legacy credits rows (even MULTIPLE simultaneous rows!) MUST be caught by auditsolv
        // on migrated chains, and backfillcred MUST migrate them sequentially while requiring real token custody!
        creds.emplace(self, [&](auto& r) {
            r.owner           = "legacyunbk11"_n;
            r.balance_credits = 5ULL;
            r.lifetime_issued = 5ULL;
        });
        creds.emplace(self, [&](auto& r) {
            r.owner           = "legacyunbk22"_n;
            r.balance_credits = 3ULL;
            r.lifetime_issued = 3ULL;
        });
        eosio::check(expect_throws_containing([&]() {
            con.auditsolv(admin);
        }, "unbacked or mismatched paid credits"), "[W2.1-LOW] auditsolv must detect unbacked paid credits lacking credledger");
        // Attempt backfillcred WITHOUT depositing 50,000 QRC backing into custody -> MUST revert!
        eosio::check(expect_throws_containing([&]() {
            con.backfillcred(admin, "legacyunbk11"_n, 50000LL, 0LL);
        }, "backfillcred shortfall"), "[W2.2-CRED] backfillcred without real token custody must revert");
        // Deposit 50,000 QRC into custody -> backfillcred(legacyunbk11) succeeds EVEN WHILE legacyunbk22 is still unbacked!
        set_self_bal(qrandom_paradice::QRC_SYMBOL, 179672LL + 50000LL);
        con.backfillcred(admin, "legacyunbk11"_n, 50000LL, 0LL);
        // auditsolv MUST STILL FAIL until the second unbacked row (legacyunbk22) is ALSO backfilled!
        eosio::check(expect_throws_containing([&]() {
            con.auditsolv(admin);
        }, "unbacked or mismatched paid credits"), "[W2.3-CRED] auditsolv must continue rejecting until ALL unbacked credits rows are backfilled");
        // Deposit +30,000 QRC for legacyunbk22 and backfill -> now BOTH rows are backed and auditsolv passes!
        set_self_bal(qrandom_paradice::QRC_SYMBOL, 179672LL + 80000LL);
        con.backfillcred(admin, "legacyunbk22"_n, 30000LL, 0LL);
        con.auditsolv(admin);
        // Clean up backfilled test rows and restore baseline QRC balance
        cled.erase(cled.find("legacyunbk11"_n.value));
        cled.erase(cled.find("legacyunbk22"_n.value));
        creds.erase(creds.find("legacyunbk11"_n.value));
        creds.erase(creds.find("legacyunbk22"_n.value));
        set_self_bal(qrandom_paradice::QRC_SYMBOL, 179672LL);

        // Negative credledger field MUST be caught by auditsolv!
        auto arc_cl = cled.find("spade.arcade"_n.value);
        cled.modify(arc_cl, eosio::same_payer, [&](auto& r) { r.burned_qrng_on_use_units = -1LL; });
        eosio::check(expect_throws_containing([&]() {
            con.auditsolv(admin);
        }, "negative credledger field"), "[W2.1-LOW] auditsolv must reject negative credledger fields");
        cled.modify(arc_cl, eosio::same_payer, [&](auto& r) { r.burned_qrng_on_use_units = 33392598LL; });
        con.auditsolv(admin);
    }

    // 2c. MEDIUM/LOW: qrandom::amm_init on a non-migrated instance MUST include BP stake & credledger liabilities
    //     so admin cannot seed local AMM using tokens backing BP stakes or user credits!
    set_self_bal(qrandom_paradice::QRC_SYMBOL, 1000000LL + 179672LL);
    set_self_bal(qrandom_paradice::SPAX_SYMBOL, 1000000LL); // short of 13,450,000 existing SPAX liabilities!
    eosio::check(expect_throws_containing([&]() {
        con.amm_init(admin, eosio::asset(1000000LL, qrandom_paradice::QRC_SYMBOL), eosio::asset(1000000LL, qrandom_paradice::SPAX_SYMBOL), 30U);
    }, "SPAX balance insufficient"), "[W2.1-AMM] qrandom::amm_init must include all existing qrandom liabilities in balance check");
    set_self_bal(qrandom_paradice::SPAX_SYMBOL, 13450000LL);
    set_self_bal(qrandom_paradice::QRC_SYMBOL, 179672LL);

    // 2d. MEDIUM: latchammmig permanently writes ammmig=true on already-migrated live state (idempotent)
    //     so local AMM stays locked even if eosio.rex::ammstate were ever uninitialized!
    {
        external::rex_amm_state_singleton rex_amm("eosio.rex"_n, "eosio.rex"_n.value);
        external::rex_amm_state_view rv{};
        rv.initialized  = true;
        rv.qrc_reserve  = 1000000LL;
        rv.spax_reserve = 1000000LL;
        rex_amm.set(rv, "eosio.rex"_n);

        con.latchammmig(admin);
        con.latchammmig(admin); // idempotent repeat
        qrandom_paradice_contract::ammmig_singleton mig_t(self, self.value);
        eosio::check(mig_t.exists() && mig_t.get().amm_migrated && mig_t.get().rex_account == "eosio.rex"_n,
                     "[W2.1-AMM] latchammmig must persist ammmig.amm_migrated = true");

        // Even if eosio.rex::ammstate is removed, ammmig keeps local AMM permanently retired!
        rex_amm.remove();
        eosio::check(expect_throws_containing([&]() {
            con.amm_init(admin, eosio::asset(1000000LL, qrandom_paradice::QRC_SYMBOL), eosio::asset(1000000LL, qrandom_paradice::SPAX_SYMBOL), 30U);
        }, "permanently retired"), "[W2.1-AMM] latched ammmig must permanently block amm_init independent of eosio.rex state");
    }

    // 3. Corrupt bpstakers.total_staked_spax (aggregate mismatch / underflow / negative) -> unstakebp & auditbpstake MUST reject!
    qrandom_paradice_contract::bpstakers_table bpst(self, self.value);
    auto bp_it = bpst.find(bp.value);
    bpst.modify(bp_it, eosio::same_payer, [&](auto& r) { r.total_staked_spax = 1000000LL; }); // < user's 2,500,000!
    eosio::test_env::set_auth(user, true);
    eosio::check(expect_throws_containing([&]() {
        con.unstakebp(user, bp, 2500000LL);
    }, "underflow"), "[W2-BPSTAKE] unstakebp must reject bpstakers.total_staked_spax underflow");
    eosio::test_env::set_auth(admin, true);
    eosio::check(expect_throws_containing([&]() {
        con.auditbpstake(admin, bp);
    }, "invariant violated"), "[W2-BPSTAKE] auditbpstake must reject bpstakers != sum(stakerdivs)");

    bpst.modify(bp_it, eosio::same_payer, [&](auto& r) { r.total_staked_spax = -10LL; });
    eosio::check(expect_throws_containing([&]() {
        con.auditbpstake(admin, bp);
    }, "negative"), "[W2-BPSTAKE] auditbpstake must reject negative total_staked_spax");

    // Restore clean sum (12,500,000) -> auditbpstake & auditsolv pass again!
    bpst.modify(bp_it, eosio::same_payer, [&](auto& r) { r.total_staked_spax = 12500000LL; });
    con.auditbpstake(admin, eosio::name{});
    con.auditsolv(admin);

    // 4. Wave-2.2 Governance Rotation Hygiene: once admin_account and verifier_account rotate away from spade.admin,
    //    neither spade.admin nor spade.ops retains hardcoded audit authority, while rotated verifier succeeds!
    {
        qrandom_paradice_contract::config_singleton cfg_s(self, self.value);
        auto c_rot = cfg_s.get();
        c_rot.admin_account    = "dao.admin"_n;
        c_rot.verifier_account = "dao.verif"_n;
        cfg_s.set(c_rot, self);

        eosio::test_env::set_auth("dao.verif"_n, true);
        con.auditbpstake("dao.verif"_n, eosio::name{});
        con.auditsolv("dao.verif"_n);

        eosio::test_env::set_auth("spade.admin"_n, true);
        eosio::check(expect_throws_containing([&]() {
            con.auditsolv("spade.admin"_n);
        }, "audit action requires admin, verifier, or system authority"),
            "[W2.2-AUTH] rotated-out spade.admin must NOT retain hardcoded auditsolv authority");

        eosio::test_env::set_auth("spade.ops"_n, true);
        eosio::check(expect_throws_containing([&]() {
            con.auditbpstake("spade.ops"_n, eosio::name{});
        }, "audit action requires admin, verifier, or system authority"),
            "[W2.2-AUTH] spade.ops must NOT hold hardcoded auditbpstake authority");

        // 5. Wave-2.3 MasterChef e12 Ceiling-Dust Solvency & solvency_topup Test:
        //    When total_backed_spax = 75,000,000 (1e12 % 75,000,000 != 0) or total_staked_spax = 1,010,000,
        //    50 consecutive QRC distributions MUST NEVER double-count fractional e12 dust into
        //    operator_unclaimed_qrc / unclaimed_bp_qrc, and solvency_topup adds custody without adding liability!
        qrandom_paradice_contract::generators_table gens_d(self, self.value);
        qrandom_paradice_contract::genmeta_table gmeta_d(self, self.value);
        qrandom_paradice_contract::bondvaults_table bvs_d(self, self.value);
        qrandom_paradice_contract::bondbackers_table bks_d(self, "genvault75m1"_n.value);
        qrandom_paradice_contract::poolmeta_singleton pm_d(self, self.value);

        gens_d.emplace(self, [&](auto& r) {
            r.owner             = "genvault75m1"_n;
            r.device_serial     = 9951ULL;
            r.quality_eff_bps   = 10000U;
            r.quarantined       = false;
            r.unclaimed_rewards = eosio::asset(0LL, qrandom_paradice::QRC_SYMBOL);
        });
        gmeta_d.emplace(self, [&](auto& r) {
            r.owner              = "genvault75m1"_n;
            r.earned_qrc_tickets = eosio::asset(0LL, qrandom_paradice::QRC_SYMBOL);
        });
        bvs_d.emplace(self, [&](auto& r) {
            r.stick_owner            = "genvault75m1"_n;
            r.device_serial          = 9951ULL;
            r.operator_cut_bps       = 8000U;
            r.total_backed_spax      = 75000000LL;
            r.operator_unclaimed_qrc = 0LL;
            r.acc_div_per_spax_e12   = 0ULL;
            r.open                   = true;
        });
        bks_d.emplace(self, [&](auto& r) {
            r.backer                 = user;
            r.backed_spax            = 75000000LL;
            r.div_debt_e12           = 0ULL;
            r.unclaimed_qrc          = 0LL;
            r.unbond_requested_spax  = 0LL;
        });
        set_self_bal(qrandom_paradice::SPAX_SYMBOL, 13450000LL + 75000000LL);

        int64_t cur_q_bal = 179672LL;
        for (uint64_t ep = 1ULL; ep <= 50ULL; ++ep) {
            gmeta_d.modify(gmeta_d.find("genvault75m1"_n.value), eosio::same_payer, [](auto& r) {
                r.earned_qrc_tickets = eosio::asset(10LL, qrandom_paradice::QRC_SYMBOL);
            });
            auto pmv = pm_d.get_or_default(qrandom_paradice_contract::pool_meta_row{});
            pmv.last_gen_pool_units = 50LL; // 80/20 -> op_cut=40, backer_pool=10 -> delta_e12=133,333
            pm_d.set(pmv, self);
            auto cfv = cfg_s.get();
            cfv.epoch_fee_pool_units += 50LL;
            const uint64_t cur_ep = cfv.current_epoch_id;
            cfg_s.set(cfv, self);
            cur_q_bal += 50LL;
            set_self_bal(qrandom_paradice::QRC_SYMBOL, cur_q_bal);

            eosio::test_env::set_auth("dao.admin"_n, true);
            con.distribute(cur_ep);
        }
        eosio::test_env::set_auth("dao.verif"_n, true);
        con.auditsolv("dao.verif"_n); // MUST pass with 0 shortfall after 50 non-divisible 75M-SPAX distributions!

        // Direct solvency_topup transfer increases custody without adding liability
        cur_q_bal += 35LL;
        set_self_bal(qrandom_paradice::QRC_SYMBOL, cur_q_bal);
        notify_tok.on_spx_transfer(admin, self, eosio::asset(35LL, qrandom_paradice::QRC_SYMBOL), "solvency_topup");
        con.auditsolv("dao.verif"_n);
    }
}

int main() {
    test_real_ecdsa_recovery_and_tamper_rejection();
    test_two_tier_hwbatches_and_multi_generator_beacon();
    test_40_30_20_10_conservation_and_inline_dispatch();
    test_sc_med_01_02_04_qrandom_hardening();
    test_5a4_iter2_prunetickets_prunepool_and_byserial();
    test_phase6a_reggenhw2_self_service_enclave_bind();
    test_c02_c05_rekeygen_24h_cooldown_and_buycred_burn_on_use();
    test_redteam_wave_r1_qrng_03_to_10_and_hw_01_03();
    test_hw_low_01_stick_uniqueness_and_pruneqc51();
    test_legacy_credits_redeem_without_credledger();
    test_qrng08_zombie_expiry_selfhealing();
    test_internal_schedule_surplus_band_and_lazy_resolve();
    test_shadow_config_spx_deposit_dispatch();
    test_single_token_spx_waterfall_upgrade_and_mode2_gate();
    test_m1_spax_qrc_v4_lafortuna_vaults_amm_staking();
    test_wave2_committkt5_v2_seed_owngroup_cooldown_and_bp_own_bond();
    test_rex_twap_pricing_spax_buycred_lock_and_migrateamm();
    test_issue16_bppoolcfg_96h_commission_timelock_and_exit_unbond();
    test_wave2_bpstake_invariants_and_auditsolv();
    std::cout << "ALL_QRANDOM_PARADICE_HOST_TESTS_PASSED\n";
    return 0;
}
