// SPDX-License-Identifier: Apache-2.0
// SP8DE Paradice v2 `quant.random` (`qrandom_paradice`) Smart Contract Implementation
// Remediates SC-05, SC-06, SC-07, QRNG-03..10, HW-01, HW-03:
//   - Decoupled SPX credit pricing (`spxpricecfg`) & daily faucet promotional cap
//   - Isolated `promocreds` table preventing paid credit contamination or unbacked inflation
//   - Persistent `gensticks` physical QCicada stick registry + hardened `rekeygen`, `submitbatch2`, `committkt2`
//   - Chain/contract/generator/chip-bound `SP8DE_QCICADA_SUBMISSION_V2` hardware batch signatures
//   - Deterministic non-cherry-picked `assignbeacon` with utility credit debit & scoped `pendbeacons` erasure
//   - Deadlock-free `prunetickets`, ring-buffer TTL `randpool` eviction, BFT `ackticket`, and escrow withdrawals.

#include <qrandom_paradice/qrandom_paradice.hpp>

#include <eosio/transaction.hpp>
#include <paradice/ristretto255_dleq.hpp>

namespace qrandom_paradice {

namespace {

eosio::time_point_sec now_sec() {
    return eosio::time_point_sec(eosio::current_time_point());
}

uint32_t current_utc_day_index() {
    return eosio::current_time_point().sec_since_epoch() / 86400U;
}

bool is_single_token_spx_mode(const qrandom_paradice_contract::qrandom_config& cfg) {
    if (cfg.token_contract != cfg.spx_token_contract) {
        return false;
    }
    ::external::currency_stats_table stats(cfg.token_contract, QRNG_SYMBOL.code().raw());
    return stats.find(QRNG_SYMBOL.code().raw()) == stats.end();
}

void write_le32_local(uint8_t* dst, uint32_t val) noexcept {
    dst[0] = static_cast<uint8_t>(val & 0xFFU);
    dst[1] = static_cast<uint8_t>((val >> 8U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((val >> 16U) & 0xFFU);
    dst[3] = static_cast<uint8_t>((val >> 24U) & 0xFFU);
}

void write_le64_local(uint8_t* dst, uint64_t val) noexcept {
    for (size_t i = 0U; i < 8U; ++i) {
        dst[i] = static_cast<uint8_t>((val >> (8U * i)) & 0xFFULL);
    }
}

eosio::checksum256 compute_ticket_commit_digest(
    uint64_t                  chip_id,
    uint64_t                  seq_num,
    const eosio::checksum256& vss_c0
) {
    static constexpr char TAG[] = "SP8DE_TICKET_V2"; // 15 bytes
    uint8_t buf[15U + 8U + 8U + 32U] = {0U};
    std::memcpy(buf, TAG, 15U);
    write_le64_local(buf + 15U, chip_id);
    write_le64_local(buf + 23U, seq_num);
    const auto c0_bytes = vss_c0.extract_as_byte_array();
    std::memcpy(buf + 31U, c0_bytes.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// ============================================================================
// V3 post-quantum share layer (design: artifacts/security/pq-share-layer-design-20261215.md)
//
// The V2 ticket format binds seeds and shares through Ristretto255 curve objects:
// `vss_commitments[0] = g^seed` is a discrete-log exposure of the unrevealed seed
// to any future CRQC reading public chain state, and the ECDH share encryption is
// harvest-now-decrypt-later vulnerable. V3 removes every curve object from the
// ticket layer:
//   - seed binding:  sha256("SP8DE_SEED_COMMIT_V3"  || seed32), chained into the
//     commit digest — nothing needs storing because reveal/recovery recompute it
//   - share binding: sha256("SP8DE_SHARE_COMMIT_V3" || ordinal_u32le || share32)
//     per share, replacing the homomorphic Feldman check (recovery still verifies
//     every share on-chain, so fault attribution survives)
//   - share encryption: ML-KEM-768 (FIPS 203) encapsulation per guardian — opaque
//     client-side bytes to the contract, exact-size enforced so rows are
//     self-describing: 68-byte shares are V2, 1148-byte shares are V3, nothing
//     else may exist
// ============================================================================

constexpr size_t   V3_ENCRYPTED_SHARE_BYTES = 1148U;  // mlkem768_ct(1088) || nonce(12) || aead_ct(share32+tag16)
constexpr size_t   V2_ENCRYPTED_SHARE_BYTES = 68U;
constexpr size_t   MLKEM768_EK_BYTES        = 1184U;
constexpr uint16_t MLKEM768_Q               = 3329U;

eosio::checksum256 compute_seed_commitment_v3(const std::vector<uint8_t>& seed32) {
    static constexpr char TAG[] = "SP8DE_SEED_COMMIT_V3"; // 20 bytes
    uint8_t buf[20U + 32U] = {0U};
    std::memcpy(buf, TAG, 20U);
    std::memcpy(buf + 20U, seed32.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

eosio::checksum256 compute_ticket_commit_digest_v3(
    uint64_t                  chip_id,
    uint64_t                  seq_num,
    const eosio::checksum256& seed_commitment
) {
    static constexpr char TAG[] = "SP8DE_TICKET_V3"; // 15 bytes
    uint8_t buf[15U + 8U + 8U + 32U] = {0U};
    std::memcpy(buf, TAG, 15U);
    write_le64_local(buf + 15U, chip_id);
    write_le64_local(buf + 23U, seq_num);
    const auto sc_bytes = seed_commitment.extract_as_byte_array();
    std::memcpy(buf + 31U, sc_bytes.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

eosio::checksum256 compute_share_commitment_v3(uint32_t ordinal, const uint8_t* share32) {
    static constexpr char TAG[] = "SP8DE_SHARE_COMMIT_V3"; // 21 bytes
    uint8_t buf[21U + 4U + 32U] = {0U};
    std::memcpy(buf, TAG, 21U);
    write_le32_local(buf + 21U, ordinal);
    std::memcpy(buf + 25U, share32, 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Lagrange interpolation over the Ristretto scalar field (pure modular arithmetic —
// no curve objects, so the math is identical and equally valid for V3) with per-share
// hash verification replacing the homomorphic Feldman check.
std::vector<uint8_t> reconstruct_shamir_seed_v3(
    const std::vector<std::vector<uint8_t>>& threshold_shares,
    const std::vector<eosio::checksum256>&   share_commitments,
    uint8_t                                  threshold_t
) {
    using namespace paradice::ristretto;
    eosio::check(threshold_t >= 2U, "threshold_t must be >= 2");
    eosio::check(threshold_shares.size() >= threshold_t, "not enough shares for threshold reconstruction");

    std::vector<uint64_t> xs;
    std::vector<bytes32>  ys;
    xs.reserve(threshold_t);
    ys.reserve(threshold_t);

    for (size_t i = 0U; i < threshold_shares.size() && xs.size() < threshold_t; ++i) {
        const auto& raw = threshold_shares[i];
        eosio::check(raw.size() == 36U, "V3 recovery shares must be 36 bytes (ordinal_u32le || scalar32)");
        const uint64_t x_g = static_cast<uint64_t>(raw[0U]) |
                             (static_cast<uint64_t>(raw[1U]) << 8U) |
                             (static_cast<uint64_t>(raw[2U]) << 16U) |
                             (static_cast<uint64_t>(raw[3U]) << 24U);
        eosio::check(x_g >= 1ULL && x_g <= share_commitments.size(), "guardian share ordinal out of committed range");
        for (uint64_t prev_x : xs) {
            eosio::check(prev_x != x_g, "duplicate guardian index in threshold_shares");
        }
        // Per-share framing resistance: the submitted scalar must hash to the exact
        // commitment the generator published for this ordinal at commit time.
        const eosio::checksum256 expected = compute_share_commitment_v3(
            static_cast<uint32_t>(x_g), raw.data() + 4U
        );
        eosio::check(
            expected == share_commitments[static_cast<size_t>(x_g - 1ULL)],
            "V3 share does not match its on-chain hash commitment"
        );

        bytes32 y_arr{};
        std::memcpy(y_arr.data(), raw.data() + 4U, 32U);
        xs.push_back(x_g);
        ys.push_back(y_arr);
    }
    eosio::check(xs.size() >= threshold_t, "not enough distinct valid shares for threshold reconstruction");

    bytes32 secret_a0 = {0U};
    const bytes32 zero_s = {0U};
    for (size_t i = 0U; i < threshold_t; ++i) {
        bytes32 num = u64_to_scalar_le(1ULL);
        bytes32 den = u64_to_scalar_le(1ULL);
        const bytes32 xi_s = u64_to_scalar_le(xs[i]);
        for (size_t j = 0U; j < threshold_t; ++j) {
            if (i == j) continue;
            const bytes32 xj_s = u64_to_scalar_le(xs[j]);
            const bytes32 neg_xj = sc_sub_mod_l(zero_s, xj_s);
            const bytes32 diff   = sc_sub_mod_l(xi_s, xj_s);
            num = sc_mul_mod_l(num, neg_xj);
            den = sc_mul_mod_l(den, diff);
        }
        const bytes32 lagrange_i = sc_mul_mod_l(num, sc_inv_mod_l(den));
        secret_a0 = sc_add_mod_l(secret_a0, sc_mul_mod_l(ys[i], lagrange_i));
    }
    return std::vector<uint8_t>(secret_a0.begin(), secret_a0.end());
}

// ML-KEM-768 encapsulation-key structural validation (FIPS 203 input validation):
// the first 1152 bytes are BytePairEncode_12 of 768 coefficients, each required < q.
// Malformed keys make encapsulation undefined — rejecting them on-chain protects
// generators from encrypting shares into a void.
bool is_valid_mlkem768_ek(const std::vector<uint8_t>& ek) noexcept {
    if (ek.size() != MLKEM768_EK_BYTES) {
        return false;
    }
    for (size_t g = 0U; g < 384U; ++g) {
        const uint32_t b0 = ek[g * 3U];
        const uint32_t b1 = ek[g * 3U + 1U];
        const uint32_t b2 = ek[g * 3U + 2U];
        const uint32_t c0 = b0 | ((b1 & 0x0FU) << 8U);
        const uint32_t c1 = (b1 >> 4U) | (b2 << 4U);
        if (c0 >= MLKEM768_Q || c1 >= MLKEM768_Q) {
            return false;
        }
    }
    return true;
}

void check_compressed_r1_pubkey_matches_raw64(
    const eosio::public_key&    device_pubkey,
    const std::vector<uint8_t>& raw_pubkey_64b
) {
    eosio::check(raw_pubkey_64b.size() == 64U, "raw_pubkey_64b must be exact 64 bytes (X_be32 || Y_be32)");
    eosio::check(
        p256_check::is_valid_raw64_point(raw_pubkey_64b.data()),
        "raw_pubkey_64b coordinates do not lie on NIST P-256 curve"
    );
    const std::vector<char> packed_pk = eosio::pack(device_pubkey);
    eosio::check(packed_pk.size() == 34U, "device_pubkey must be compressed 33-byte key");
    eosio::check(static_cast<uint8_t>(packed_pk[0]) == 1U, "device_pubkey must use NIST P-256 (PUB_R1)");
    const uint8_t expected_prefix = ((raw_pubkey_64b[63U] & 1U) != 0U) ? 0x03U : 0x02U;
    eosio::check(
        static_cast<uint8_t>(packed_pk[1]) == expected_prefix,
        "device_pubkey compressed Y-parity does not match raw_pubkey_64b"
    );
    eosio::check(
        std::memcmp(packed_pk.data() + 2U, raw_pubkey_64b.data(), 32U) == 0,
        "device_pubkey X-coordinate does not match raw_pubkey_64b"
    );
}

} // namespace

void qrandom_paradice_contract::check_pubkey_globally_unique(const eosio::public_key& pk, bool require_on_curve) const {
    if (require_on_curve) {
        eosio::check(is_valid_compressed_pub_r1(pk), "public_key must be a valid on-curve compressed NIST P-256 PUB_R1 key");
    } else {
        const std::vector<char> packed = eosio::pack(pk);
        eosio::check(
            packed.size() == 34U &&
            static_cast<uint8_t>(packed[0U]) == 1U &&
            (static_cast<uint8_t>(packed[1U]) == 0x02U || static_cast<uint8_t>(packed[1U]) == 0x03U) &&
            !is_zero_be32(reinterpret_cast<const uint8_t*>(packed.data() + 2U)),
            "public_key must be compressed NIST P-256 PUB_R1 key"
        );
    }
    const eosio::checksum256 pk_hash = hash_pubkey_r1(pk);

    generators_table gens(get_self(), get_self().value);
    auto by_pk = gens.get_index<"bypubkey"_n>();
    eosio::check(by_pk.find(pk_hash) == by_pk.end(), "duplicate generator device_pubkey");

    gensticks_table sticks(get_self(), get_self().value);
    auto by_spk = sticks.get_index<"bystickpk"_n>();
    eosio::check(by_spk.find(pk_hash) == by_spk.end(), "duplicate physical QCicada stick_pubkey_r1");
}

void qrandom_paradice_contract::check_stick_pubkey_unique_across_generators(
    eosio::name              owner,
    const eosio::public_key& stick_pub_r1,
    uint32_t                 device_serial
) const {
    const eosio::checksum256 spk_hash = hash_pubkey_r1(stick_pub_r1);

    gensticks_table sticks(get_self(), get_self().value);
    auto by_spk = sticks.get_index<"bystickpk"_n>();
    eosio::check(
        by_spk.find(spk_hash) == by_spk.end(),
        "physical QCicada stick_pub_r1 already enrolled to another generator (HW-LOW-01)"
    );
    for (auto it = sticks.begin(); it != sticks.end(); ++it) {
        eosio::check(
            it->owner != owner,
            "generator stick binding already exists"
        );
        eosio::check(
            it->stick_pubkey_r1 != stick_pub_r1,
            "physical QCicada stick_pub_r1 already enrolled to another generator (HW-LOW-01)"
        );
        eosio::check(
            it->device_serial != device_serial,
            "duplicate QCicada device_serial in gensticks (HW-LOW-01)"
        );
    }

    generators_table gens(get_self(), get_self().value);
    auto by_pk = gens.get_index<"bypubkey"_n>();
    eosio::check(
        by_pk.find(spk_hash) == by_pk.end(),
        "stick_pub_r1 collides with existing generator device_pubkey (HW-LOW-01)"
    );
}

eosio::checksum256 qrandom_paradice_contract::verify_qc51_frame_only(
    const eosio::public_key&    stick_pubkey_r1,
    const std::vector<uint8_t>& qc51_frame_32b,
    const eosio::signature&     qc51_stick_sig_r1
) const {
    eosio::check(qc51_frame_32b.size() == 32U, "qc51_frame_32b must be exact 32 bytes");
    eosio::check(
        count_distinct_bytes_32b(qc51_frame_32b.data()) >= 8U,
        "degenerate qc51_frame_32b rejected (require >= 8 distinct bytes)"
    );
    const eosio::checksum256 qc51_digest = eosio::sha256(
        reinterpret_cast<const char*>(qc51_frame_32b.data()), 32U
    );

    usedqc51_table used_qc51(get_self(), get_self().value);
    {
        auto by_dig = used_qc51.get_index<"bydigest"_n>();
        eosio::check(by_dig.find(qc51_digest) == by_dig.end(), "replayed qc51_frame_32b rejected");
    }

    verify_p256_hw_signature(qc51_digest, qc51_stick_sig_r1, stick_pubkey_r1);
    return qc51_digest;
}

void qrandom_paradice_contract::record_qc51_frame(
    eosio::name               payer,
    eosio::name               owner,
    uint32_t                  device_serial,
    const eosio::checksum256& qc51_digest
) {
    usedqc51_table used_qc51(get_self(), get_self().value);
    const uint64_t fid = used_qc51.available_primary_key() == 0ULL
        ? 1ULL
        : used_qc51.available_primary_key();
    used_qc51.emplace(payer, [&](auto& row) {
        row.frame_id      = fid;
        row.device_serial = device_serial;
        row.frame_digest  = qc51_digest;
        row.owner         = owner;
        row.used_at       = now_sec();
    });
}

void qrandom_paradice_contract::initconfig(
    eosio::name admin_account,
    eosio::name verifier_account,
    eosio::name treasury_account,
    eosio::name token_contract,
    eosio::name paradice_contract,
    uint8_t     oracle_mode
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "qrandom_paradice already initialized");
    auto cfg = cfg_tbl.get_or_default(qrandom_config{});

    eosio::check(
        has_auth(get_self()) || has_auth(admin_account),
        "missing authority of contract or admin_account"
    );

    eosio::check(eosio::is_account(admin_account), "admin_account does not exist");
    eosio::check(eosio::is_account(verifier_account), "verifier_account does not exist");
    eosio::check(eosio::is_account(treasury_account), "treasury_account does not exist");
    eosio::check(eosio::is_account(token_contract), "token_contract does not exist");
    eosio::check(eosio::is_account(paradice_contract), "paradice_contract does not exist");
    eosio::check(
        oracle_mode <= static_cast<uint8_t>(oracle_mode_enum::LEGACY_PINNED),
        "invalid oracle_mode"
    );

    cfg.admin_account     = admin_account;
    cfg.verifier_account  = verifier_account;
    cfg.treasury_account  = treasury_account;
    cfg.token_contract    = token_contract;
    cfg.paradice_contract = paradice_contract;
    cfg.oracle_mode       = oracle_mode;
    if (cfg.current_utc_day == 0U) {
        cfg.current_utc_day = current_utc_day_index();
    }
    cfg_tbl.set(cfg, get_self());

    pricecfg_singleton pcfg_tbl(get_self(), get_self().value);
    auto pcfg = pcfg_tbl.get_or_default(price_config{});
    pcfg.oracle_mode        = oracle_mode;
    pcfg.authorized_oracles = {};
    pcfg_tbl.set(pcfg, get_self());

    spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
    auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
    spxcfg.faucet_utc_day = current_utc_day_index();
    spxcfg_tbl.set(spxcfg, get_self());
}

void qrandom_paradice_contract::on_spx_transfer(
    eosio::name  from,
    eosio::name  to,
    eosio::asset quantity,
    std::string  memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice config not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(memo.size() <= 128U, "memo exceeds 128 bytes");

    auto parse_beneficiary = [&](size_t prefix_len) -> eosio::name {
        eosio::check(memo.size() > prefix_len, "missing beneficiary account after colon in memo");
        const std::string sub = memo.substr(prefix_len);
        eosio::check(!sub.empty() && sub.size() <= 12U, "invalid beneficiary account in memo");
        const eosio::name ben(sub);
        eosio::check(ben != eosio::name{} && eosio::is_account(ben), "beneficiary account does not exist");
        return ben;
    };

    const eosio::name rx = get_first_receiver();
    // Dispatch on the (contract, symbol) pair, not the contract alone: when legacy QRNG is
    // phantom (no issuer anywhere) and cfg.token_contract aliases cfg.spx_token_contract,
    // contract-only dispatch makes the QRNG branch shadow every SPX deposit — including
    // gen_stake — rendering the entire SPX economy unreachable. The symbol is unforgeable
    // (only the token contract can issue it), so symbol-first routing is unambiguous under
    // every config shape.
    if (quantity.symbol == QRNG_SYMBOL) {
        eosio::check(rx == cfg.token_contract, "unexpected token contract for QRNG deposit");
        eosio::check(
            quantity.is_valid() && quantity.amount > 0LL,
            "invalid 4,QRNG transfer quantity"
        );
        if (memo == "buycred" || memo.rfind("buycred:", 0U) == 0U) {
            const eosio::name beneficiary = (memo == "buycred") ? from : parse_beneficiary(8U);
            const int64_t price_units = resolve_price_units(cfg);
            cfg_tbl.set(cfg, get_self());
            eosio::check(
                price_units > 0LL &&
                    quantity.amount >= price_units &&
                    (quantity.amount % price_units) == 0LL,
                "QRNG buycred transfer must be an exact positive multiple of stable utility price"
            );
            const uint64_t credits_bought = static_cast<uint64_t>(quantity.amount / price_units);
            mint_paid_utility_credits(beneficiary, credits_bought, quantity.amount, 0LL);
            return;
        }
        if (memo == "cred_escrow" || memo.rfind("cred_escrow:", 0U) == 0U) {
            const eosio::name beneficiary = (memo == "cred_escrow") ? from : parse_beneficiary(12U);
            credledger_table cled(get_self(), get_self().value);
            auto cl_it = cled.find(beneficiary.value);
            if (cl_it == cled.end()) {
                cled.emplace(get_self(), [&](auto& row) {
                    row.owner                       = beneficiary;
                    row.available_qrng_escrow_units = quantity.amount;
                });
            } else {
                eosio::check(
                    cl_it->available_qrng_escrow_units <= eosio::asset::max_amount - quantity.amount,
                    "QRNG credit escrow overflow"
                );
                cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
                    row.available_qrng_escrow_units += quantity.amount;
                });
            }
            return;
        }
        eosio::check(false, "expected QRNG transfer memo buycred or cred_escrow");
    }

    eosio::check(rx == cfg.spx_token_contract, "unexpected token contract for SPX/QRNG deposit");
    eosio::check(
        quantity.is_valid() && quantity.symbol == SPX_SYMBOL && quantity.amount > 0LL,
        "invalid 4,SPX transfer quantity"
    );

    if (memo == "buycred" || memo.rfind("buycred:", 0U) == 0U) {
        const eosio::name beneficiary = (memo == "buycred") ? from : parse_beneficiary(8U);
        spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
        const auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
        const int64_t spx_unit_price = spxcfg.spx_credit_price.amount;
        eosio::check(
            spx_unit_price > 0LL &&
                quantity.amount >= spx_unit_price &&
                (quantity.amount % spx_unit_price) == 0LL,
            "SPX buycred transfer must be an exact positive multiple of configured SPX stable utility price"
        );
        const uint64_t credits_bought = static_cast<uint64_t>(quantity.amount / spx_unit_price);
        mint_paid_utility_credits(beneficiary, credits_bought, 0LL, quantity.amount);
        return;
    }

    if (memo == "cred_escrow" || memo.rfind("cred_escrow:", 0U) == 0U) {
        const eosio::name beneficiary = (memo == "cred_escrow") ? from : parse_beneficiary(12U);
        credledger_table cled(get_self(), get_self().value);
        auto cl_it = cled.find(beneficiary.value);
        if (cl_it == cled.end()) {
            cled.emplace(get_self(), [&](auto& row) {
                row.owner                      = beneficiary;
                row.available_spx_escrow_units = quantity.amount;
            });
        } else {
            eosio::check(
                cl_it->available_spx_escrow_units <= eosio::asset::max_amount - quantity.amount,
                "SPX credit escrow overflow"
            );
            cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
                row.available_spx_escrow_units += quantity.amount;
            });
        }
        return;
    }

    eosio::check(quantity.amount >= MIN_SPX_ESCROW_UNITS, "SPX escrow deposit must be >= 1.0000 SPX");
    eosio::check(
        memo == "gen_stake" || memo.rfind("gen_stake:", 0U) == 0U || memo == "escrow" || memo == "stake",
        "expected memo gen_stake, buycred, or cred_escrow"
    );

    const eosio::name stake_owner =
        (memo.rfind("gen_stake:", 0U) == 0U) ? parse_beneficiary(10U) : from;

    genescrow_table escrows(get_self(), get_self().value);
    auto e_it = escrows.find(stake_owner.value);
    if (e_it == escrows.end()) {
        escrows.emplace(get_self(), [&](auto& row) {
            row.owner               = stake_owner;
            row.available_spx_units = quantity.amount;
            row.locked_spx_units    = 0LL;
        });
    } else {
        eosio::check(
            e_it->available_spx_units <= eosio::asset::max_amount - quantity.amount,
            "generator SPX escrow overflow"
        );
        escrows.modify(e_it, eosio::same_payer, [&](auto& row) {
            row.available_spx_units += quantity.amount;
        });
    }
}

void qrandom_paradice_contract::setchainid(eosio::checksum256 chain_id) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    eosio::check(chain_id != eosio::checksum256{}, "chain_id must be non-zero");
    eosio::check(
        cfg.chain_id == eosio::checksum256{},
        "chain_id already initialized; use queueadmin with >= 48h timelock"
    );
    cfg.chain_id = chain_id;
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::setfaucet(eosio::name faucet_account) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    (void)faucet_account;
    eosio::check(false, "direct setfaucet disabled; use queuefaucet + >= 48h timelock + execgov");
}

void qrandom_paradice_contract::setpause(bool paused) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::setfeesplit(
    uint16_t gen_share_bps,
    uint16_t val_share_bps,
    uint16_t treasury_share_bps,
    uint16_t burn_share_bps,
    uint16_t mech_c_burn_bps
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    (void)gen_share_bps;
    (void)val_share_bps;
    (void)treasury_share_bps;
    (void)burn_share_bps;
    (void)mech_c_burn_bps;
    eosio::check(false, "direct setfeesplit disabled; use queuefeespl + >= 48h timelock + execgov");
}

int64_t qrandom_paradice_contract::compute_internal_schedule_price_units(
    const qrandom_config& cfg,
    const price_config&   pcfg
) const {
    const int64_t base_units = pcfg.base_schedule_price.amount;
    if (pcfg.oracle_mode == static_cast<uint8_t>(oracle_mode_enum::LEGACY_PINNED) ||
        pcfg.target_pool_depth == 0U) {
        return std::max(pcfg.min_price_units, std::min(base_units, pcfg.max_price_units));
    }

    // Internal QRN-Pool utilization schedule (zero external USD feeds):
    // Below target depth the utility price steps up linearly toward +max_step_bps at empty;
    // above target depth it steps down linearly toward -max_step_bps at the hard pool capacity.
    // The surplus leg must stay inside the REACHABLE depth range: gating it behind
    // depth > 2 * target (which equals the capacity) made it dead code and left the
    // pool's entire approach to overflow without any price signal.
    int64_t target_units = base_units;
    if (cfg.unconsumed_count < pcfg.target_pool_depth) {
        const uint64_t deficit = static_cast<uint64_t>(pcfg.target_pool_depth) - cfg.unconsumed_count;
        const __uint128_t bump_bps =
            (static_cast<__uint128_t>(deficit) * static_cast<__uint128_t>(pcfg.max_step_bps)) /
            static_cast<__uint128_t>(pcfg.target_pool_depth);
        target_units = static_cast<int64_t>(
            (static_cast<__uint128_t>(base_units) * (10000ULL + bump_bps)) / 10000ULL
        );
    } else if (cfg.unconsumed_count > static_cast<uint64_t>(pcfg.target_pool_depth)) {
        const uint64_t excess = cfg.unconsumed_count - static_cast<uint64_t>(pcfg.target_pool_depth);
        const uint64_t span =
            (static_cast<uint64_t>(MAX_RANDPOOL_ROWS) > static_cast<uint64_t>(pcfg.target_pool_depth))
                ? static_cast<uint64_t>(MAX_RANDPOOL_ROWS) - static_cast<uint64_t>(pcfg.target_pool_depth)
                : 1ULL;
        uint64_t cut_bps = (excess * static_cast<uint64_t>(pcfg.max_step_bps)) / span;
        if (cut_bps > static_cast<uint64_t>(pcfg.max_step_bps)) {
            cut_bps = static_cast<uint64_t>(pcfg.max_step_bps);
        }
        target_units = static_cast<int64_t>(
            (static_cast<__uint128_t>(base_units) * (10000ULL - cut_bps)) / 10000ULL
        );
    }

    // The schedule band itself must always be expressible; a governance clamp tighter
    // than the band would silently neutralize the controller.
    const int64_t band_hi = (base_units * (10000LL + static_cast<int64_t>(pcfg.max_step_bps))) / 10000LL;
    const int64_t band_lo = (base_units * (10000LL - static_cast<int64_t>(pcfg.max_step_bps))) / 10000LL;
    const int64_t eff_min = std::min(pcfg.min_price_units, band_lo);
    const int64_t eff_max = std::max(pcfg.max_price_units, band_hi);
    return std::max(eff_min, std::min(target_units, eff_max));
}

int64_t qrandom_paradice_contract::resolve_price_units(qrandom_config& cfg) const {
    // random_price is a cache of a pure function of chain state; refresh it lazily on
    // every price-consuming action so a dead keeper cannot silently mis-price purchases
    // past max_staleness_sec (the parameter was previously declared but never enforced).
    pricecfg_singleton pcfg_tbl(get_self(), get_self().value);
    auto pcfg = pcfg_tbl.get_or_default(price_config{});
    const int64_t computed = compute_internal_schedule_price_units(cfg, pcfg);
    const eosio::time_point_sec now = now_sec();
    const uint32_t stale_sec = pcfg.max_staleness_sec;
    const bool never_set = pcfg.last_price_update.sec_since_epoch() == 0U;
    const bool stale =
        stale_sec > 0U &&
        (never_set ||
         (now.sec_since_epoch() - pcfg.last_price_update.sec_since_epoch()) > stale_sec);
    if (stale || cfg.random_price.amount != computed) {
        cfg.random_price = eosio::asset(computed, QRNG_SYMBOL);
        pcfg.last_price_update = now;
        pcfg_tbl.set(pcfg, get_self());
    }
    return computed;
}

void qrandom_paradice_contract::setpricecfg(
    uint8_t      oracle_mode,
    eosio::asset base_schedule_price,
    uint32_t     target_pool_depth
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    (void)oracle_mode;
    (void)base_schedule_price;
    (void)target_pool_depth;
    eosio::check(false, "direct setpricecfg disabled; use queuepricecfg + >= 48h timelock + execgov");
}

void qrandom_paradice_contract::queuefaucet(eosio::name caller, eosio::name faucet_account, uint32_t delay_sec) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(faucet_account == eosio::name{} || eosio::is_account(faucet_account), "faucet_account does not exist");

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(!p_tbl.exists(), "pending governance proposal already active");
    const eosio::time_point_sec now = now_sec();
    qrandom_pending_gov p{};
    p.pending_id     = static_cast<uint64_t>(now.sec_since_epoch()) + 1ULL;
    p.proposal_type  = 1U;
    p.queued_at      = now;
    p.unlock_at      = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    p.faucet_account = faucet_account;
    p_tbl.set(p, caller);
}

void qrandom_paradice_contract::queuefeespl(
    eosio::name caller,
    uint16_t    gen_share_bps,
    uint16_t    val_share_bps,
    uint16_t    treasury_share_bps,
    uint16_t    burn_share_bps,
    uint16_t    mech_c_burn_bps,
    uint32_t    delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(burn_share_bps <= MAX_BURN_SHARE_BPS, "burn_share_bps exceeds 1000 bps cap");
    eosio::check(mech_c_burn_bps <= 10000U, "mech_c_burn_bps cannot exceed 10000 bps");
    const uint32_t sum_bps =
        static_cast<uint32_t>(gen_share_bps) +
        static_cast<uint32_t>(val_share_bps) +
        static_cast<uint32_t>(treasury_share_bps) +
        static_cast<uint32_t>(burn_share_bps);
    eosio::check(sum_bps == 10000U, "fee split basis points must sum to 10000");

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(!p_tbl.exists(), "pending governance proposal already active");
    const eosio::time_point_sec now = now_sec();
    qrandom_pending_gov p{};
    p.pending_id         = static_cast<uint64_t>(now.sec_since_epoch()) + 2ULL;
    p.proposal_type      = 2U;
    p.queued_at          = now;
    p.unlock_at          = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    p.gen_share_bps      = gen_share_bps;
    p.val_share_bps      = val_share_bps;
    p.treasury_share_bps = treasury_share_bps;
    p.burn_share_bps     = burn_share_bps;
    p.mech_c_burn_bps    = mech_c_burn_bps;
    p_tbl.set(p, caller);
}

void qrandom_paradice_contract::queuepricecfg(
    eosio::name  caller,
    uint8_t      oracle_mode,
    eosio::asset base_schedule_price,
    uint32_t     target_pool_depth,
    uint32_t     delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(oracle_mode <= static_cast<uint8_t>(oracle_mode_enum::LEGACY_PINNED), "invalid oracle_mode");
    eosio::check(
        base_schedule_price.is_valid() &&
        base_schedule_price.symbol == QRNG_SYMBOL &&
        base_schedule_price.amount >= MIN_RANDOM_PRICE_UNITS &&
        base_schedule_price.amount <= MAX_RANDOM_PRICE_UNITS,
        "invalid base_schedule_price"
    );
    eosio::check(target_pool_depth > 0U && target_pool_depth <= MAX_RANDPOOL_ROWS, "invalid target_pool_depth");

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(!p_tbl.exists(), "pending governance proposal already active");
    const eosio::time_point_sec now = now_sec();
    qrandom_pending_gov p{};
    p.pending_id          = static_cast<uint64_t>(now.sec_since_epoch()) + 3ULL;
    p.proposal_type       = 3U;
    p.queued_at           = now;
    p.unlock_at           = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    p.oracle_mode         = oracle_mode;
    p.base_schedule_price = base_schedule_price;
    p.target_pool_depth   = target_pool_depth;
    p_tbl.set(p, caller);
}

void qrandom_paradice_contract::queueadmin(
    eosio::name        caller,
    eosio::name        new_admin,
    eosio::name        new_verifier,
    eosio::name        new_treasury,
    eosio::name        new_paradice_contract,
    eosio::checksum256 new_chain_id,
    uint32_t           delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(new_admin == eosio::name{} || eosio::is_account(new_admin), "new_admin does not exist");
    eosio::check(new_verifier == eosio::name{} || eosio::is_account(new_verifier), "new_verifier does not exist");
    eosio::check(new_treasury == eosio::name{} || eosio::is_account(new_treasury), "new_treasury does not exist");
    eosio::check(
        new_paradice_contract == eosio::name{} || eosio::is_account(new_paradice_contract),
        "new_paradice_contract does not exist"
    );

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(!p_tbl.exists(), "pending governance proposal already active");
    const eosio::time_point_sec now = now_sec();
    qrandom_pending_gov p{};
    p.pending_id        = static_cast<uint64_t>(now.sec_since_epoch()) + 4ULL;
    p.proposal_type     = 4U;
    p.queued_at         = now;
    p.unlock_at         = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    p.admin_account     = new_admin;
    p.verifier_account  = new_verifier;
    p.treasury_account  = new_treasury;
    p.paradice_contract = new_paradice_contract;
    p.chain_id          = new_chain_id;
    p_tbl.set(p, caller);
}

void qrandom_paradice_contract::queuespxprc(
    eosio::name  caller,
    eosio::asset spx_credit_price,
    uint64_t     daily_faucet_credit_cap,
    uint32_t     pool_unconsumed_ttl_sec,
    uint32_t     delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(
        spx_credit_price.is_valid() &&
        spx_credit_price.symbol == SPX_SYMBOL &&
        spx_credit_price.amount >= MIN_SPX_CREDIT_PRICE_UNITS &&
        spx_credit_price.amount <= MAX_SPX_CREDIT_PRICE_UNITS,
        "invalid spx_credit_price"
    );
    eosio::check(daily_faucet_credit_cap <= 1000000ULL, "daily_faucet_credit_cap exceeds upper bound");
    eosio::check(pool_unconsumed_ttl_sec >= 60U && pool_unconsumed_ttl_sec <= 604800U, "pool_unconsumed_ttl_sec must be in 60..604800");

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(!p_tbl.exists(), "pending governance proposal already active");
    const eosio::time_point_sec now = now_sec();
    qrandom_pending_gov p{};
    p.pending_id              = static_cast<uint64_t>(now.sec_since_epoch()) + 5ULL;
    p.proposal_type           = 5U;
    p.queued_at               = now;
    p.unlock_at               = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    p.spx_credit_price        = spx_credit_price;
    p.daily_faucet_credit_cap = daily_faucet_credit_cap;
    p.pool_unconsumed_ttl_sec = pool_unconsumed_ttl_sec;
    p_tbl.set(p, caller);
}

void qrandom_paradice_contract::queuebftqrm(
    eosio::name caller,
    uint8_t     threshold_t,
    uint8_t     ticket_ack_quorum,
    uint32_t    delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(threshold_t >= 2U && threshold_t <= 32U, "threshold_t must be in 2..32");
    const uint8_t min_bft_quorum = static_cast<uint8_t>(2U * static_cast<uint16_t>(threshold_t) - 1U);
    eosio::check(
        ticket_ack_quorum >= min_bft_quorum && ticket_ack_quorum <= 64U,
        "ticket_ack_quorum must satisfy BFT bound Q >= 2*threshold_t - 1"
    );

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(!p_tbl.exists(), "pending governance proposal already active");
    const eosio::time_point_sec now = now_sec();
    qrandom_pending_gov p{};
    p.pending_id        = static_cast<uint64_t>(now.sec_since_epoch()) + 6ULL;
    p.proposal_type     = 6U;
    p.queued_at         = now;
    p.unlock_at         = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    p.threshold_t       = threshold_t;
    p.ticket_ack_quorum = ticket_ack_quorum;
    p_tbl.set(p, caller);
}

void qrandom_paradice_contract::execgov(eosio::name caller, uint64_t pending_id) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(p_tbl.exists(), "no pending governance proposal");
    const auto p = p_tbl.get();
    eosio::check(p.pending_id == pending_id, "pending_id mismatch");
    eosio::check(now_sec().sec_since_epoch() >= p.unlock_at.sec_since_epoch(), "governance timelock not elapsed");

    if (p.proposal_type == 1U) {
        cfg.faucet_account = p.faucet_account;
        cfg_tbl.set(cfg, get_self());
    } else if (p.proposal_type == 2U) {
        cfg.gen_share_bps      = p.gen_share_bps;
        cfg.val_share_bps      = p.val_share_bps;
        cfg.treasury_share_bps = p.treasury_share_bps;
        cfg.burn_share_bps     = p.burn_share_bps;
        cfg.mech_c_burn_bps    = p.mech_c_burn_bps;
        cfg_tbl.set(cfg, get_self());
    } else if (p.proposal_type == 3U) {
        pricecfg_singleton pcfg_tbl(get_self(), get_self().value);
        auto pcfg = pcfg_tbl.get_or_default(price_config{});
        pcfg.oracle_mode         = p.oracle_mode;
        pcfg.base_schedule_price = p.base_schedule_price;
        pcfg.target_pool_depth   = p.target_pool_depth;
        pcfg.authorized_oracles  = {};
        pcfg.last_price_update   = now_sec();
        pcfg_tbl.set(pcfg, get_self());

        cfg.oracle_mode  = p.oracle_mode;
        cfg.random_price = eosio::asset(compute_internal_schedule_price_units(cfg, pcfg), QRNG_SYMBOL);
        cfg_tbl.set(cfg, get_self());
    } else if (p.proposal_type == 4U) {
        if (p.admin_account != eosio::name{})     cfg.admin_account     = p.admin_account;
        if (p.verifier_account != eosio::name{})  cfg.verifier_account  = p.verifier_account;
        if (p.treasury_account != eosio::name{})  cfg.treasury_account  = p.treasury_account;
        if (p.paradice_contract != eosio::name{}) cfg.paradice_contract = p.paradice_contract;
        if (p.chain_id != eosio::checksum256{})   cfg.chain_id          = p.chain_id;
        cfg_tbl.set(cfg, get_self());
    } else if (p.proposal_type == 5U) {
        spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
        auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
        spxcfg.spx_credit_price        = p.spx_credit_price;
        spxcfg.daily_faucet_credit_cap = p.daily_faucet_credit_cap;
        spxcfg.pool_unconsumed_ttl_sec = p.pool_unconsumed_ttl_sec;
        spxcfg_tbl.set(spxcfg, get_self());
    } else if (p.proposal_type == 6U) {
        cfg.threshold_t       = p.threshold_t;
        cfg.ticket_ack_quorum = p.ticket_ack_quorum;
        cfg_tbl.set(cfg, get_self());
    } else {
        eosio::check(false, "unknown governance proposal_type");
    }

    p_tbl.remove();
}

void qrandom_paradice_contract::cancelgov(eosio::name caller, uint64_t pending_id) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");

    pendinggov_singleton p_tbl(get_self(), get_self().value);
    eosio::check(p_tbl.exists(), "no pending governance proposal");
    const auto p = p_tbl.get();
    eosio::check(p.pending_id == pending_id, "pending_id mismatch");
    p_tbl.remove();
}

void qrandom_paradice_contract::setprice(eosio::name oracle, uint64_t qrng_per_1000_credits) {
    require_auth(oracle);
    (void)qrng_per_1000_credits;
    eosio::check(false, "external oracle setprice is deactivated under INTERNAL_SCHEDULE");
}

void qrandom_paradice_contract::syncschedprc(eosio::name caller) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    pricecfg_singleton pcfg_tbl(get_self(), get_self().value);
    auto pcfg = pcfg_tbl.get_or_default(price_config{});

    const int64_t next_units = compute_internal_schedule_price_units(cfg, pcfg);
    cfg.random_price       = eosio::asset(next_units, QRNG_SYMBOL);
    pcfg.last_price_update = now_sec();
    cfg_tbl.set(cfg, get_self());
    pcfg_tbl.set(pcfg, get_self());
}

void qrandom_paradice_contract::pubhwbatch(
    uint64_t           batch_id,
    uint8_t            tier,
    eosio::checksum256 merkle_root,
    eosio::public_key  ca_v2_pubkey,
    uint32_t           device_count,
    bool               active,
    std::string        batch_label
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);

    eosio::check(batch_id > 0ULL, "batch_id must be positive");
    eosio::check(
        tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER1_BATCH_A_MERKLE) ||
        tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER2_BATCH_B_CA_V2),
        "tier must be 1 (Batch-A Merkle allowlist) or 2 (Batch-B CA_V2)"
    );
    eosio::check(batch_label.size() <= 64U, "batch_label exceeds 64 bytes");

    if (tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER1_BATCH_A_MERKLE)) {
        eosio::check(merkle_root != eosio::checksum256{}, "Tier-1 Batch-A requires non-zero merkle_root");
        eosio::check(device_count > 0U, "Tier-1 Batch-A requires positive device_count");
        if (ca_v2_pubkey != eosio::public_key{}) {
            eosio::check(
                is_valid_compressed_pub_r1(ca_v2_pubkey),
                "Tier-1 Batch-A optional ca_v2_pubkey must be valid on-curve PUB_R1"
            );
        }
    } else {
        eosio::check(
            is_valid_compressed_pub_r1(ca_v2_pubkey),
            "Tier-2 Batch-B requires valid on-curve compressed PUB_R1 ca_v2_pubkey"
        );
    }

    hwbatches_table batches(get_self(), get_self().value);
    auto b_it = batches.find(batch_id);
    const eosio::time_point_sec now = now_sec();
    if (b_it == batches.end()) {
        batches.emplace(get_self(), [&](auto& row) {
            row.batch_id         = batch_id;
            row.tier             = tier;
            row.merkle_root      = merkle_root;
            row.ca_v2_pubkey     = ca_v2_pubkey;
            row.device_count     = device_count;
            row.registered_count = 0U;
            row.last_bind_nonce  = 0ULL;
            row.active           = active;
            row.published_at     = now;
            row.batch_label      = batch_label;
        });
    } else {
        if (b_it->registered_count > 0U) {
            eosio::check(
                b_it->tier == tier &&
                b_it->merkle_root == merkle_root &&
                b_it->ca_v2_pubkey == ca_v2_pubkey &&
                device_count >= b_it->registered_count,
                "cannot mutate cryptographic root/CA of hwbatch with existing registrations"
            );
        }
        batches.modify(b_it, eosio::same_payer, [&](auto& row) {
            row.tier         = tier;
            row.merkle_root  = merkle_root;
            row.ca_v2_pubkey = ca_v2_pubkey;
            row.device_count = device_count;
            row.active       = active;
            row.published_at = now;
            row.batch_label  = batch_label;
        });
    }
}

void qrandom_paradice_contract::reggenhw(
    eosio::name                     owner,
    uint64_t                        batch_id,
    uint64_t                        chip_id,
    eosio::public_key               device_pubkey,
    std::vector<uint8_t>            raw_pubkey_64b,
    uint32_t                        device_serial,
    uint8_t                         hw_major,
    uint8_t                         hw_minor,
    int64_t                         staked_spx_units,
    eosio::checksum256              nonce_32b,
    std::vector<eosio::checksum256> merkle_proof,
    eosio::signature                ca_cert_sig_r1,
    eosio::signature                live_bind_sig_r1
) {
    require_auth(owner);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before hardware registration");
    eosio::check(eosio::is_account(owner), "generator owner account does not exist");
    eosio::check(chip_id > 0ULL, "chip_id must be positive");
    eosio::check(device_serial > 0U, "device_serial must be positive");
    eosio::check(hw_major > 0U, "hw_major must be >= 1 (SEC-07 <HBBI invariant)");
    eosio::check(nonce_32b != eosio::checksum256{}, "nonce_32b must be non-zero");
    eosio::check(
        staked_spx_units >= MIN_GENERATOR_STAKE_UNITS,
        "generator requires at least 100000.0000 SPX stake"
    );

    // 1. Validate raw 64B NIST P-256 point lies on curve and matches compressed PUB_R1 key
    check_compressed_r1_pubkey_matches_raw64(device_pubkey, raw_pubkey_64b);

    // 2. Verify & lock on-chain `on_notify` SPX escrow deposit (`genescrow`)
    genescrow_table escrows(get_self(), get_self().value);
    auto e_it = escrows.find(owner.value);
    eosio::check(
        e_it != escrows.end() && e_it->available_spx_units >= staked_spx_units,
        "insufficient on-chain on_notify SPX escrow deposit for generator registration"
    );

    // 3. Lookup active `hwbatches` entry & enforce per-device_serial monotonic anti-replay bind nonce
    hwbatches_table batches(get_self(), get_self().value);
    auto b_it = batches.find(batch_id);
    eosio::check(b_it != batches.end() && b_it->active, "hwbatch not found or inactive");
    if (b_it->device_count > 0U) {
        eosio::check(b_it->registered_count < b_it->device_count, "hwbatch device_count capacity reached");
    }

    const uint64_t bind_nonce_seq = extract_gen_bind_nonce_seq(nonce_32b);
    devbind_table devbinds(get_self(), get_self().value);
    auto db_it = devbinds.find(static_cast<uint64_t>(device_serial));
    if (db_it != devbinds.end()) {
        eosio::check(
            bind_nonce_seq > db_it->last_bind_nonce,
            "non-monotonic per-serial hardware bind nonce_32b"
        );
    } else {
        eosio::check(bind_nonce_seq > 0ULL, "hardware bind nonce_32b sequence must be positive");
    }

    // 4. Tier-specific hardware provenance attestation
    if (b_it->tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER1_BATCH_A_MERKLE)) {
        const eosio::checksum256 leaf = compute_hwbatch_leaf_v1(
            batch_id, device_serial, hw_major, hw_minor, raw_pubkey_64b
        );
        eosio::check(
            verify_sorted_merkle_sha256(leaf, merkle_proof, b_it->merkle_root),
            "Tier-1 Batch-A Merkle allowlist proof verification failed"
        );
    } else if (b_it->tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER2_BATCH_B_CA_V2)) {
        const std::vector<uint8_t> cert_72b = pack_hbbi_cert_72b(
            hw_major, hw_minor, device_serial, raw_pubkey_64b
        );
        const eosio::checksum256 cert_digest = paradice::ristretto::compute_hbbi_hw_cert_digest_v2(
            cfg.chain_id, get_self(), owner, cert_72b
        );
        verify_p256_hw_signature(cert_digest, ca_cert_sig_r1, b_it->ca_v2_pubkey);
    } else {
        eosio::check(false, "unsupported hwbatch tier");
    }

    // 5. Live NIST P-256 hardware key-possession signature binding (chain_id, self, owner, serial, nonce_32b)
    const eosio::checksum256 bind_digest = compute_qrng_bind_digest_v3(
        cfg.chain_id, get_self(), owner, device_serial, nonce_32b
    );
    verify_p256_hw_signature(bind_digest, live_bind_sig_r1, device_pubkey);

    // 6. Enforce global Sybil uniqueness across generators AND gensticks
    generators_table gens(get_self(), get_self().value);
    gensticks_table sticks(get_self(), get_self().value);
    eosio::check(gens.find(owner.value) == gens.end(), "generator already registered");
    eosio::check(sticks.find(owner.value) == sticks.end(), "generator stick binding already exists");
    {
        auto by_chip = gens.get_index<"bychip"_n>();
        eosio::check(by_chip.find(chip_id) == by_chip.end(), "duplicate chip_id");
        auto by_serial = gens.get_index<"byserial"_n>();
        eosio::check(by_serial.find(static_cast<uint64_t>(device_serial)) == by_serial.end(), "duplicate QCicada device_serial");
    }
    check_stick_pubkey_unique_across_generators(owner, device_pubkey, device_serial);
    check_pubkey_globally_unique(device_pubkey);

    escrows.modify(e_it, eosio::same_payer, [&](auto& row) {
        row.available_spx_units -= staked_spx_units;
        row.locked_spx_units    += staked_spx_units;
    });

    if (db_it == devbinds.end()) {
        devbinds.emplace(owner, [&](auto& row) {
            row.device_serial   = device_serial;
            row.last_bind_nonce = bind_nonce_seq;
        });
    } else {
        devbinds.modify(db_it, eosio::same_payer, [&](auto& row) {
            row.last_bind_nonce = bind_nonce_seq;
        });
    }

    batches.modify(b_it, eosio::same_payer, [&](auto& row) {
        row.registered_count += 1U;
    });

    gens.emplace(owner, [&](auto& row) {
        row.owner             = owner;
        row.chip_id           = chip_id;
        row.device_pubkey     = device_pubkey;
        row.device_serial     = device_serial;
        row.staked_spx_units  = staked_spx_units;
        row.quality_raw_bps   = 10000;
        row.quality_eff_bps   = 10000;
        row.quarantined       = false;
        row.unclaimed_rewards = eosio::asset(0, QRNG_SYMBOL);
    });

    sticks.emplace(owner, [&](auto& row) {
        row.owner             = owner;
        row.stick_pubkey_r1   = device_pubkey;
        row.batch_id          = batch_id;
        row.stick_attest_mode = STICK_ATTEST_DIRECT;
        row.device_serial     = device_serial;
    });
}

void qrandom_paradice_contract::reggenhw2(
    eosio::name                     owner,
    uint64_t                        batch_id,
    uint64_t                        chip_id,
    eosio::public_key               enclave_pubkey,
    std::vector<uint8_t>            stick_raw_pubkey_64b,
    uint32_t                        device_serial,
    uint8_t                         hw_major,
    uint8_t                         hw_minor,
    int64_t                         staked_spx_units,
    eosio::checksum256              nonce_32b,
    std::vector<eosio::checksum256> merkle_proof,
    eosio::signature                ca_cert_sig_r1,
    std::vector<uint8_t>            qc51_frame_32b,
    eosio::signature                qc51_stick_sig_r1,
    eosio::signature                devreg_voucher_sig_r1,
    eosio::signature                enclave_bind_sig_r1
) {
    require_auth(owner);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before hardware registration");
    eosio::check(eosio::is_account(owner), "generator owner account does not exist");
    eosio::check(chip_id > 0ULL, "chip_id must be positive");
    eosio::check(device_serial > 0U, "device_serial must be positive");
    eosio::check(hw_major > 0U, "hw_major must be >= 1 (SEC-07 <HBBI invariant)");
    eosio::check(nonce_32b != eosio::checksum256{}, "nonce_32b must be non-zero");
    eosio::check(
        staked_spx_units >= MIN_GENERATOR_STAKE_UNITS,
        "generator requires at least 100000.0000 SPX stake"
    );

    // 1. Derive compressed PUB_R1 stick key from validated on-curve 64B OTP public key & validate enclave key
    const eosio::public_key stick_pub_r1 = make_compressed_r1_pubkey_from_raw64(stick_raw_pubkey_64b);
    check_compressed_r1_pubkey_matches_raw64(stick_pub_r1, stick_raw_pubkey_64b);
    eosio::check(is_valid_compressed_pub_r1(enclave_pubkey), "enclave_pubkey must be valid on-curve PUB_R1");

    // 2. Verify & lock on-chain `on_notify` SPX escrow deposit (`genescrow`)
    genescrow_table escrows(get_self(), get_self().value);
    auto e_it = escrows.find(owner.value);
    eosio::check(
        e_it != escrows.end() && e_it->available_spx_units >= staked_spx_units,
        "insufficient on-chain on_notify SPX escrow deposit for generator registration"
    );

    // 3. Lookup active `hwbatches` entry & require anchored Protocol CA `ca_v2_pubkey`
    hwbatches_table batches(get_self(), get_self().value);
    auto b_it = batches.find(batch_id);
    eosio::check(b_it != batches.end() && b_it->active, "hwbatch not found or inactive");
    if (b_it->device_count > 0U) {
        eosio::check(b_it->registered_count < b_it->device_count, "hwbatch device_count capacity reached");
    }
    eosio::check(
        is_valid_compressed_pub_r1(b_it->ca_v2_pubkey),
        "reggenhw2 requires valid on-curve compressed PUB_R1 ca_v2_pubkey on hwbatch"
    );

    // 4. Enforce monotonic per-device_serial bind nonce
    const uint64_t bind_nonce_seq = extract_gen_bind_nonce_seq(nonce_32b);
    devbind_table devbinds(get_self(), get_self().value);
    auto db_it = devbinds.find(static_cast<uint64_t>(device_serial));
    if (db_it != devbinds.end()) {
        eosio::check(
            bind_nonce_seq > db_it->last_bind_nonce,
            "non-monotonic per-serial hardware bind nonce_32b"
        );
    } else {
        eosio::check(bind_nonce_seq > 0ULL, "hardware bind nonce_32b sequence must be positive");
    }

    // 5. Tier-specific hardware provenance attestation over physical stick_raw_pubkey_64b
    if (b_it->tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER1_BATCH_A_MERKLE)) {
        const eosio::checksum256 leaf = compute_hwbatch_leaf_v1(
            batch_id, device_serial, hw_major, hw_minor, stick_raw_pubkey_64b
        );
        eosio::check(
            verify_sorted_merkle_sha256(leaf, merkle_proof, b_it->merkle_root),
            "Tier-1 Batch-A Merkle allowlist proof verification failed"
        );
    } else if (b_it->tier == static_cast<uint8_t>(hw_batch_tier_enum::TIER2_BATCH_B_CA_V2)) {
        const std::vector<uint8_t> cert_72b = pack_hbbi_cert_72b(
            hw_major, hw_minor, device_serial, stick_raw_pubkey_64b
        );
        const eosio::checksum256 cert_digest = paradice::ristretto::compute_hbbi_hw_cert_digest_v2(
            cfg.chain_id, get_self(), owner, cert_72b
        );
        verify_p256_hw_signature(cert_digest, ca_cert_sig_r1, b_it->ca_v2_pubkey);
    } else {
        eosio::check(false, "unsupported hwbatch tier");
    }

    // 6. Enforce global Sybil uniqueness across owner, chip_id, device_serial, enclave_pubkey, and stick_pub_r1
    generators_table gens(get_self(), get_self().value);
    gensticks_table sticks(get_self(), get_self().value);
    eosio::check(gens.find(owner.value) == gens.end(), "generator already registered");
    eosio::check(sticks.find(owner.value) == sticks.end(), "generator stick binding already exists");
    {
        auto by_chip = gens.get_index<"bychip"_n>();
        eosio::check(by_chip.find(chip_id) == by_chip.end(), "duplicate chip_id");
        auto by_serial = gens.get_index<"byserial"_n>();
        eosio::check(by_serial.find(static_cast<uint64_t>(device_serial)) == by_serial.end(), "duplicate QCicada device_serial");
    }
    check_stick_pubkey_unique_across_generators(owner, stick_pub_r1, device_serial);
    check_pubkey_globally_unique(enclave_pubkey);
    check_pubkey_globally_unique(stick_pub_r1);

    // 7. Verify non-degenerate, non-replayed live 0x51 quantum frame signed by physical QCicada stick
    const eosio::checksum256 qc51_digest = verify_qc51_frame_only(
        stick_pub_r1, qc51_frame_32b, qc51_stick_sig_r1
    );

    // 8. Verify Protocol CA `SP8DE_ENCLAVE_VOUCHER_V1` co-attestation binding stick_pub_r1 -> enclave_pubkey
    const eosio::checksum256 voucher_digest = compute_enclave_voucher_digest_v1(
        cfg.chain_id, get_self(), owner, device_serial, stick_pub_r1, enclave_pubkey
    );
    verify_p256_hw_signature(voucher_digest, devreg_voucher_sig_r1, b_it->ca_v2_pubkey);

    // 9. Verify live host enclave P-256 signature over `SP8DE_QRNG_ENCLAVE_BIND_V1`
    const eosio::checksum256 enclave_bind_digest = compute_qrng_enclave_bind_digest_v1(
        cfg.chain_id, get_self(), owner, chip_id, device_serial, stick_pub_r1, nonce_32b, qc51_digest
    );
    verify_p256_hw_signature(enclave_bind_digest, enclave_bind_sig_r1, enclave_pubkey);

    record_qc51_frame(owner, owner, device_serial, qc51_digest);

    escrows.modify(e_it, eosio::same_payer, [&](auto& row) {
        row.available_spx_units -= staked_spx_units;
        row.locked_spx_units    += staked_spx_units;
    });

    if (db_it == devbinds.end()) {
        devbinds.emplace(owner, [&](auto& row) {
            row.device_serial   = device_serial;
            row.last_bind_nonce = bind_nonce_seq;
        });
    } else {
        devbinds.modify(db_it, eosio::same_payer, [&](auto& row) {
            row.last_bind_nonce = bind_nonce_seq;
        });
    }

    batches.modify(b_it, eosio::same_payer, [&](auto& row) {
        row.registered_count += 1U;
    });

    gens.emplace(owner, [&](auto& row) {
        row.owner             = owner;
        row.chip_id           = chip_id;
        row.device_pubkey     = enclave_pubkey;
        row.device_serial     = device_serial;
        row.staked_spx_units  = staked_spx_units;
        row.quality_raw_bps   = 10000;
        row.quality_eff_bps   = 10000;
        row.quarantined       = false;
        row.unclaimed_rewards = eosio::asset(0, QRNG_SYMBOL);
    });

    sticks.emplace(owner, [&](auto& row) {
        row.owner             = owner;
        row.stick_pubkey_r1   = stick_pub_r1;
        row.batch_id          = batch_id;
        row.stick_attest_mode = (enclave_pubkey == stick_pub_r1)
            ? STICK_ATTEST_DIRECT
            : STICK_ATTEST_ENCLAVE_BOUND;
        row.device_serial     = device_serial;
    });
}

void qrandom_paradice_contract::reggenerator(
    eosio::name       owner,
    uint64_t          chip_id,
    eosio::public_key device_pubkey,
    uint32_t          device_serial,
    int64_t           staked_spx_units
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        has_auth(cfg.admin_account) || has_auth(cfg.paradice_contract),
        "reggenerator requires admin_account or paradice_contract authority"
    );

    eosio::check(eosio::is_account(owner), "generator owner account does not exist");
    eosio::check(chip_id > 0ULL, "chip_id must be positive");
    eosio::check(device_serial > 0U, "device_serial must be positive");
    eosio::check(
        staked_spx_units >= MIN_GENERATOR_STAKE_UNITS,
        "generator requires at least 100000.0000 SPX stake"
    );

    generators_table gens(get_self(), get_self().value);
    gensticks_table sticks(get_self(), get_self().value);
    eosio::check(gens.find(owner.value) == gens.end(), "generator already registered");
    eosio::check(sticks.find(owner.value) == sticks.end(), "generator stick binding already exists");
    {
        auto by_chip = gens.get_index<"bychip"_n>();
        eosio::check(by_chip.find(chip_id) == by_chip.end(), "duplicate chip_id");
        auto by_serial = gens.get_index<"byserial"_n>();
        eosio::check(by_serial.find(static_cast<uint64_t>(device_serial)) == by_serial.end(), "duplicate QCicada device_serial");
    }
    check_stick_pubkey_unique_across_generators(owner, device_pubkey, device_serial);
    check_pubkey_globally_unique(device_pubkey, false);

    gens.emplace(get_self(), [&](auto& row) {
        row.owner             = owner;
        row.chip_id           = chip_id;
        row.device_pubkey     = device_pubkey;
        row.device_serial     = device_serial;
        row.staked_spx_units  = staked_spx_units;
        row.quality_raw_bps   = 10000;
        row.quality_eff_bps   = 10000;
        row.quarantined       = false;
        row.unclaimed_rewards = eosio::asset(0, QRNG_SYMBOL);
    });

    sticks.emplace(get_self(), [&](auto& row) {
        row.owner             = owner;
        row.stick_pubkey_r1   = device_pubkey;
        row.batch_id          = 0ULL;
        row.stick_attest_mode = STICK_ATTEST_DIRECT;
        row.device_serial     = device_serial;
    });
}

void qrandom_paradice_contract::rekeygen(
    eosio::name          owner,
    eosio::public_key    new_enclave_pubkey,
    eosio::checksum256   nonce_32b,
    std::vector<uint8_t> qc51_frame_32b,
    eosio::signature     qc51_stick_sig_r1,
    eosio::signature     devreg_voucher_sig_r1,
    eosio::signature     new_enclave_pop_sig_r1
) {
    require_auth(owner);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before rekeygen");
    eosio::check(nonce_32b != eosio::checksum256{}, "nonce_32b must be non-zero");

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(owner.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    eosio::check(!g_it->quarantined, "quarantined generator cannot rotate enclave key");
    eosio::check(g_it->device_pubkey != new_enclave_pubkey, "new_enclave_pubkey matches current device_pubkey");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(owner.value);
    eosio::check(
        gs_it != sticks.end() && gs_it->batch_id > 0ULL,
        "rekeygen requires hardware-enrolled generator in gensticks with active hwbatch"
    );

    hwbatches_table batches(get_self(), get_self().value);
    auto b_it = batches.find(gs_it->batch_id);
    eosio::check(b_it != batches.end() && b_it->active, "generator hwbatch not found or inactive");
    eosio::check(
        is_valid_compressed_pub_r1(b_it->ca_v2_pubkey),
        "rekeygen requires valid compressed PUB_R1 ca_v2_pubkey on generator hwbatch"
    );

    if (new_enclave_pubkey != gs_it->stick_pubkey_r1) {
        check_pubkey_globally_unique(new_enclave_pubkey);
    } else {
        const eosio::checksum256 pk_hash = hash_pubkey_r1(new_enclave_pubkey);
        auto by_pk = gens.get_index<"bypubkey"_n>();
        eosio::check(by_pk.find(pk_hash) == by_pk.end(), "duplicate generator device_pubkey");
    }

    const eosio::time_point_sec now = now_sec();
    genkeyrots_table rots(get_self(), get_self().value);
    auto r_it = rots.find(owner.value);
    if (r_it != rots.end()) {
        eosio::check(
            now.sec_since_epoch() >= r_it->last_rekey_at.sec_since_epoch() + MIN_REKEYGEN_COOLDOWN_SEC,
            "rekeygen 24h cooldown active"
        );
    }

    // 1. Fresh non-replayed physical QCicada 0x51 frame signed by immutable `stick_pubkey_r1`
    const eosio::checksum256 qc51_digest = verify_qc51_frame_only(
        gs_it->stick_pubkey_r1, qc51_frame_32b, qc51_stick_sig_r1
    );

    // 2. DevReg Protocol CA `SP8DE_ENCLAVE_VOUCHER_V1` co-attestation binding stick_pubkey_r1 -> new_enclave_pubkey
    const eosio::checksum256 voucher_digest = compute_enclave_voucher_digest_v1(
        cfg.chain_id, get_self(), owner, g_it->device_serial, gs_it->stick_pubkey_r1, new_enclave_pubkey
    );
    verify_p256_hw_signature(voucher_digest, devreg_voucher_sig_r1, b_it->ca_v2_pubkey);

    // 3. New enclave Proof-of-Possession over `SP8DE_REKEYGEN_V2` binding qc51_digest + nonce_32b
    const eosio::checksum256 pop_digest = compute_rekeygen_pop_digest_v2(
        cfg.chain_id, get_self(), owner, g_it->device_serial, gs_it->stick_pubkey_r1, nonce_32b, qc51_digest
    );
    verify_p256_hw_signature(pop_digest, new_enclave_pop_sig_r1, new_enclave_pubkey);

    record_qc51_frame(owner, owner, g_it->device_serial, qc51_digest);

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.device_pubkey = new_enclave_pubkey;
    });

    sticks.modify(gs_it, eosio::same_payer, [&](auto& row) {
        row.stick_attest_mode = (new_enclave_pubkey == gs_it->stick_pubkey_r1)
            ? STICK_ATTEST_DIRECT
            : STICK_ATTEST_ENCLAVE_BOUND;
    });

    if (r_it == rots.end()) {
        rots.emplace(get_self(), [&](auto& r) {
            r.owner          = owner;
            r.last_rekey_at  = now;
            r.rotation_count = 1U;
        });
    } else {
        rots.modify(r_it, eosio::same_payer, [&](auto& r) {
            r.last_rekey_at   = now;
            r.rotation_count += 1U;
        });
    }
}

void qrandom_paradice_contract::regvalidator(eosio::name producer, uint32_t blocks_in_epoch) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    eosio::check(eosio::is_account(producer), "validator account does not exist");

    validators_table vals(get_self(), get_self().value);
    auto it = vals.find(producer.value);
    if (it == vals.end()) {
        vals.emplace(get_self(), [&](auto& row) {
            row.producer          = producer;
            row.blocks_in_epoch   = blocks_in_epoch;
            row.unclaimed_rewards = eosio::asset(0, QRNG_SYMBOL);
        });
    } else {
        vals.modify(it, eosio::same_payer, [&](auto& row) {
            row.blocks_in_epoch = blocks_in_epoch;
        });
    }
}

void qrandom_paradice_contract::setvalkey(eosio::name producer, std::vector<uint8_t> mlkem_ek) {
    // Validator self-service ML-KEM-768 share-encryption key publication. Publishing
    // encryption keys on-chain (rather than the legacy off-chain file channel) makes
    // the QRNG committee self-describing: a permissionlessly-joining generator can
    // discover who to encrypt shares to from chain state alone. Self-service auth —
    // the validator owns the keypair; the admin cannot substitute keys, which would
    // be a share-interception vector.
    require_auth(producer);

    validators_table vals(get_self(), get_self().value);
    eosio::check(vals.find(producer.value) != vals.end(), "producer is not a registered validator");
    eosio::check(is_valid_mlkem768_ek(mlkem_ek), "mlkem_ek is not a structurally valid ML-KEM-768 encapsulation key");

    valkeys_table keys(get_self(), get_self().value);
    auto it = keys.find(producer.value);
    if (it == keys.end()) {
        keys.emplace(producer, [&](auto& row) {
            row.producer   = producer;
            row.mlkem_ek   = mlkem_ek;
            row.updated_at = now_sec();
        });
    } else {
        keys.modify(it, eosio::same_payer, [&](auto& row) {
            row.mlkem_ek   = mlkem_ek;
            row.updated_at = now_sec();
        });
    }
}

void qrandom_paradice_contract::auto_prune_consumed_pool(qrandom_config& cfg, uint32_t needed_slots) {
    if (cfg.active_pool_rows + needed_slots <= MAX_RANDPOOL_ROWS) {
        return;
    }
    const uint32_t to_free = (cfg.active_pool_rows + needed_slots) - MAX_RANDPOOL_ROWS;
    randpool_table pool(get_self(), get_self().value);
    auto by_consumed = pool.get_index<"byconsumed"_n>();
    std::vector<uint64_t> to_erase;
    to_erase.reserve(std::min<uint32_t>(to_free, 256U));

    for (auto it = by_consumed.lower_bound(1ULL);
         it != by_consumed.end() && it->consumed && to_erase.size() < to_free;
         ++it) {
        to_erase.push_back(it->pool_id);
    }

    for (uint64_t pid : to_erase) {
        auto p_it = pool.find(pid);
        if (p_it != pool.end()) {
            pool.erase(p_it);
            if (cfg.active_pool_rows > 0U) {
                cfg.active_pool_rows -= 1U;
            }
        }
    }

    // QRNG-09 Ring-Buffer TTL Eviction: when consumed rows are insufficient at 4,096 capacity,
    // evict oldest unconsumed rows past `pool_unconsumed_ttl_sec` so fresh entropy can never deadlock!
    if (cfg.active_pool_rows + needed_slots > MAX_RANDPOOL_ROWS) {
        spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
        const auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
        const uint32_t now_s = now_sec().sec_since_epoch();

        auto it = pool.begin();
        while (it != pool.end() && cfg.active_pool_rows + needed_slots > MAX_RANDPOOL_ROWS) {
            const uint64_t age_limit =
                static_cast<uint64_t>(it->submitted_at.sec_since_epoch()) +
                static_cast<uint64_t>(spxcfg.pool_unconsumed_ttl_sec);
            if (!it->consumed && static_cast<uint64_t>(now_s) < age_limit) {
                break; // Primary key `pool_id` is strictly chronological; newer rows are also within TTL
            }
            const uint64_t pid = it->pool_id;
            const bool was_unconsumed = !it->consumed;
            it = pool.erase(it);
            if (cfg.active_pool_rows > 0U) {
                cfg.active_pool_rows -= 1U;
            }
            if (was_unconsumed && cfg.unconsumed_count > 0ULL) {
                cfg.unconsumed_count -= 1ULL;
            }
            if (cfg.consume_cursor <= pid) {
                cfg.consume_cursor = pid + 1ULL;
            }
        }
    }
}

void qrandom_paradice_contract::auto_prune_old_results(qrandom_config& cfg, uint32_t max_erase) {
    if (cfg.active_result_rows <= MAX_RANDRESULTS_ROWS) {
        return;
    }
    randresults_table results(get_self(), get_self().value);
    uint32_t erased = 0U;
    auto it = results.begin();
    while (it != results.end() && cfg.active_result_rows > MAX_RANDRESULTS_ROWS && erased < max_erase) {
        it = results.erase(it);
        cfg.active_result_rows -= 1U;
        ++erased;
    }
}

void qrandom_paradice_contract::append_validated_batch_to_pool(
    qrandom_config&                  cfg,
    generators_table&                gens,
    generators_table::const_iterator g_it,
    eosio::name                      generator,
    uint64_t                         seq_num,
    const std::vector<uint16_t>&     values,
    const eosio::checksum256&        frame_digest
) {
    auto_prune_consumed_pool(cfg, static_cast<uint32_t>(values.size()));
    eosio::check(
        cfg.active_pool_rows + static_cast<uint32_t>(values.size()) <= MAX_RANDPOOL_ROWS,
        "randpool bounded RAM capacity (4096 rows) reached; consume or prunepool first"
    );

    randpool_table pool(get_self(), get_self().value);
    const eosio::time_point_sec now = now_sec();
    for (uint16_t qval : values) {
        const uint64_t pid = cfg.next_pool_id++;
        pool.emplace(get_self(), [&](auto& row) {
            row.pool_id       = pid;
            row.generator     = generator;
            row.generator_seq = seq_num;
            row.qvalue        = qval;
            row.digest        = frame_digest;
            row.submitted_at  = now;
            row.consumed      = false;
        });
        cfg.unconsumed_count += 1ULL;
        cfg.active_pool_rows += 1U;
    }

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.last_seq_num       = seq_num;
        row.accepted_in_epoch += static_cast<uint64_t>(values.size());
        row.lifetime_accepted += static_cast<uint64_t>(values.size());
    });
}

void qrandom_paradice_contract::setrandom(
    eosio::name           generator,
    uint64_t              seq_num,
    std::vector<uint16_t> values,
    eosio::checksum256    frame_digest,
    eosio::signature      hw_sig_r1
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before submitting quantum values");
    eosio::check(
        !values.empty() && values.size() <= MAX_SUBMIT_BATCH_VALUES,
        "values batch must be in 1..256"
    );

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    eosio::check(!g_it->quarantined, "quarantined generator cannot submit quantum values");
    eosio::check(seq_num > g_it->last_seq_num, "generator seq_num must be strictly monotonic");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(
        gs_it == sticks.end() || gs_it->stick_attest_mode == STICK_ATTEST_DIRECT,
        "enclave-bound generator must use submitbatch2 with live 0x51 QCicada stick co-signature"
    );

    const eosio::checksum256 msg_digest = compute_batch_hw_digest_v2(
        cfg.chain_id, get_self(), generator, g_it->chip_id, seq_num, values, frame_digest
    );
    verify_p256_hw_signature(msg_digest, hw_sig_r1, g_it->device_pubkey);

    append_validated_batch_to_pool(cfg, gens, g_it, generator, seq_num, values, frame_digest);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::submitbatch(
    eosio::name           generator,
    uint64_t              seq_num,
    std::vector<uint16_t> values,
    eosio::checksum256    frame_digest,
    eosio::signature      hw_sig_r1
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before submitting quantum values");
    eosio::check(
        !values.empty() && values.size() <= MAX_SUBMIT_BATCH_VALUES,
        "values batch must be in 1..256"
    );

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    eosio::check(!g_it->quarantined, "quarantined generator cannot submit quantum values");
    eosio::check(seq_num > g_it->last_seq_num, "generator seq_num must be strictly monotonic");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(
        gs_it == sticks.end() || gs_it->stick_attest_mode == STICK_ATTEST_DIRECT,
        "enclave-bound generator must use submitbatch2 with live 0x51 QCicada stick co-signature"
    );

    const eosio::checksum256 msg_digest = compute_batch_hw_digest_v2(
        cfg.chain_id, get_self(), generator, g_it->chip_id, seq_num, values, frame_digest
    );
    verify_p256_hw_signature(msg_digest, hw_sig_r1, g_it->device_pubkey);

    append_validated_batch_to_pool(cfg, gens, g_it, generator, seq_num, values, frame_digest);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::submitbatch2(
    eosio::name           generator,
    uint64_t              seq_num,
    std::vector<uint16_t> values,
    std::vector<uint8_t>  qc51_frame_32b,
    eosio::signature      qc51_stick_sig_r1,
    eosio::signature      hw_sig_r1
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before submitting quantum values");
    eosio::check(
        !values.empty() && values.size() <= MAX_SUBMIT_BATCH_VALUES,
        "values batch must be in 1..256"
    );

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");
    eosio::check(!g_it->quarantined, "quarantined generator cannot submit quantum values");
    eosio::check(seq_num > g_it->last_seq_num, "generator seq_num must be strictly monotonic");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(gs_it != sticks.end(), "generator missing physical stick binding in gensticks");

    // 1. Verify fresh non-replayed live 0x51 frame signed by physical QCicada stick (`HW-01`)
    const eosio::checksum256 frame_digest = verify_qc51_frame_only(
        gs_it->stick_pubkey_r1, qc51_frame_32b, qc51_stick_sig_r1
    );

    // 2. Verify enclave/device batch signature bound to chain_id, contract_self, generator, chip_id, and frame_digest (`HW-03`)
    const eosio::checksum256 msg_digest = compute_batch_hw_digest_v2(
        cfg.chain_id, get_self(), generator, g_it->chip_id, seq_num, values, frame_digest
    );
    verify_p256_hw_signature(msg_digest, hw_sig_r1, g_it->device_pubkey);

    append_validated_batch_to_pool(cfg, gens, g_it, generator, seq_num, values, frame_digest);
    record_qc51_frame(generator, generator, g_it->device_serial, frame_digest);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::prunepool(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();

    randpool_table pool(get_self(), get_self().value);
    auto by_consumed = pool.get_index<"byconsumed"_n>();
    std::vector<uint64_t> to_erase;
    to_erase.reserve(std::min<uint32_t>(max_rows, 64U));
    for (auto it = by_consumed.lower_bound(1ULL);
         it != by_consumed.end() && it->consumed && to_erase.size() < max_rows;
         ++it) {
        to_erase.push_back(it->pool_id);
    }

    uint32_t pruned = 0U;
    for (uint64_t pid : to_erase) {
        auto p_it = pool.find(pid);
        if (p_it != pool.end()) {
            pool.erase(p_it);
            if (cfg.active_pool_rows > 0U) {
                cfg.active_pool_rows -= 1U;
            }
            ++pruned;
        }
    }

    // Also allow evicting oldest unconsumed rows strictly past `pool_unconsumed_ttl_sec`
    if (pruned < max_rows) {
        spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
        const auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
        const uint32_t now_s = now_sec().sec_since_epoch();
        auto it = pool.begin();
        while (it != pool.end() && pruned < max_rows) {
            const uint64_t age_limit =
                static_cast<uint64_t>(it->submitted_at.sec_since_epoch()) +
                static_cast<uint64_t>(spxcfg.pool_unconsumed_ttl_sec);
            if (!it->consumed && static_cast<uint64_t>(now_s) < age_limit) {
                break;
            }
            const uint64_t pid = it->pool_id;
            const bool was_unconsumed = !it->consumed;
            it = pool.erase(it);
            if (cfg.active_pool_rows > 0U) {
                cfg.active_pool_rows -= 1U;
            }
            if (was_unconsumed && cfg.unconsumed_count > 0ULL) {
                cfg.unconsumed_count -= 1ULL;
            }
            if (cfg.consume_cursor <= pid) {
                cfg.consume_cursor = pid + 1ULL;
            }
            ++pruned;
        }
    }

    eosio::check(pruned > 0U, "no consumed or TTL-expired randpool rows eligible for pruning");
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::pruneresults(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();

    randresults_table results(get_self(), get_self().value);
    uint32_t pruned = 0U;
    auto it = results.begin();
    while (it != results.end() && pruned < max_rows) {
        it = results.erase(it);
        if (cfg.active_result_rows > 0U) {
            cfg.active_result_rows -= 1U;
        }
        ++pruned;
    }
    eosio::check(pruned > 0U, "no randresults rows to prune");
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::prunetickets(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    const uint64_t now_s = static_cast<uint64_t>(now_sec().sec_since_epoch());
    entropytickets_table tickets(get_self(), get_self().value);
    auto by_st = tickets.get_index<"bystatus"_n>();
    std::vector<uint64_t> to_erase;
    to_erase.reserve(std::min<uint32_t>(max_rows, 64U));

    // QRNG-07: Scan terminal AND expired non-terminal buckets without the 256-row head-of-line deadlock
    const std::array<uint8_t, 5> target_statuses = {
        static_cast<uint8_t>(ticket_status_enum::EXPIRED),
        static_cast<uint8_t>(ticket_status_enum::SLASHED_NONREVEAL),
        static_cast<uint8_t>(ticket_status_enum::REVEALED),
        static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY),
        static_cast<uint8_t>(ticket_status_enum::AVAILABLE)
    };
    for (uint8_t target_st : target_statuses) {
        if (to_erase.size() >= max_rows) break;
        for (auto it = by_st.lower_bound(static_cast<uint64_t>(target_st));
             it != by_st.end() && it->status == target_st && to_erase.size() < max_rows;
             ++it) {
            const uint64_t comm_s = static_cast<uint64_t>(it->committed_at.sec_since_epoch());
            const uint64_t dead_s = static_cast<uint64_t>(it->reveal_deadline.sec_since_epoch());
            bool eligible = false;

            if (target_st == static_cast<uint8_t>(ticket_status_enum::EXPIRED)) {
                eligible = (it->context_id == 0ULL) ||
                           (now_s >= dead_s + static_cast<uint64_t>(BEACON_RETENTION_SEC));
            } else if (target_st == static_cast<uint8_t>(ticket_status_enum::SLASHED_NONREVEAL) ||
                       target_st == static_cast<uint8_t>(ticket_status_enum::REVEALED)) {
                if (it->beacon_consumed) {
                    eligible = (now_s >= comm_s + static_cast<uint64_t>(TICKET_AVAILABLE_TTL_SEC));
                } else {
                    // Unconsumed revealed/recovered tickets remain protected for drawbeacon until BEACON_RETENTION_SEC
                    eligible = (now_s >= dead_s + static_cast<uint64_t>(BEACON_RETENTION_SEC));
                }
            } else if (target_st == static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY)) {
                eligible = (now_s > comm_s + static_cast<uint64_t>(TICKET_PENDING_TTL_SEC));
            } else if (target_st == static_cast<uint8_t>(ticket_status_enum::AVAILABLE)) {
                // QRNG-08: an unbound AVAILABLE row past its reveal_deadline is pure garbage —
                // the canonical scan skips expired rows, so it can never be bound, and reveal/
                // recovery both require COMMITTED status. The retention wait protects nothing
                // here; erasing at expiry keeps the scan bucket small even if the inline
                // assignbeacon sweep is not running.
                eligible = (it->context_id == 0ULL) && (now_s > dead_s);
            }

            if (eligible) {
                to_erase.push_back(it->ticket_id);
            }
        }
    }
    eosio::check(!to_erase.empty(), "no terminal or expired tickets eligible for pruning");
    for (uint64_t tid : to_erase) {
        auto t_it = tickets.find(tid);
        if (t_it != tickets.end()) {
            tickets.erase(t_it);
        }
    }
}

void qrandom_paradice_contract::prunebeacons(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    const uint32_t now_s = now_sec().sec_since_epoch();
    beacons_table beacons(get_self(), get_self().value);
    uint32_t pruned = 0U;
    auto it = beacons.begin();
    while (it != beacons.end() && pruned < max_rows) {
        if (now_s >= it->drawn_at.sec_since_epoch() + BEACON_RETENTION_SEC) {
            it = beacons.erase(it);
            ++pruned;
        } else {
            break;
        }
    }

    // Also prune stale caller-scoped pending beacons past retention window
    pendbeacons_table pendbeacons(get_self(), caller.value);
    auto pb_it = pendbeacons.begin();
    while (pb_it != pendbeacons.end() && pruned < max_rows) {
        if (pb_it->drawn || now_s >= pb_it->assigned_at.sec_since_epoch() + TICKET_AVAILABLE_TTL_SEC + BEACON_RETENTION_SEC) {
            pb_it = pendbeacons.erase(pb_it);
            ++pruned;
        } else {
            ++pb_it;
        }
    }

    eosio::check(pruned > 0U, "no expired beacons eligible for pruning");
}


void qrandom_paradice_contract::pruneqc51(uint32_t max_rows) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    const bool is_priv =
        has_auth(get_self()) || has_auth(cfg.admin_account) || has_auth(cfg.verifier_account);
    const uint32_t max_allowed = is_priv ? 256U : 64U;
    eosio::check(max_rows >= 1U && max_rows <= max_allowed, "max_rows out of bounds for pruneqc51");

    const uint64_t now_s = static_cast<uint64_t>(now_sec().sec_since_epoch());
    usedqc51_table used_qc51(get_self(), get_self().value);
    uint32_t pruned  = 0U;
    uint32_t scanned = 0U;
    for (auto it = used_qc51.begin();
         it != used_qc51.end() && pruned < max_rows && scanned < 512U;
         ++scanned) {
        const uint64_t recorded_s = static_cast<uint64_t>(it->used_at.sec_since_epoch());
        if (recorded_s > 0ULL && now_s >= recorded_s + static_cast<uint64_t>(USED_QC51_TTL_SEC)) {
            it = used_qc51.erase(it);
            ++pruned;
        } else if (recorded_s == 0ULL) {
            ++it;
        } else {
            break;
        }
    }
    eosio::check(pruned > 0U, "no expired usedqc51 rows older than 30d TTL eligible for pruning");
}
void qrandom_paradice_contract::issuecred(
    eosio::name to,
    uint64_t    credits_amount,
    uint32_t    ttl_sec,
    std::string memo
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    const bool is_admin  = has_auth(cfg.admin_account);
    const bool is_faucet = (cfg.faucet_account != eosio::name{} && has_auth(cfg.faucet_account));
    eosio::check(is_admin || is_faucet, "issuecred requires admin_account or faucet_account authority");

    eosio::check(eosio::is_account(to), "recipient account does not exist");
    eosio::check(credits_amount > 0ULL && credits_amount <= 1000000000ULL, "invalid credits_amount");
    eosio::check(memo.size() <= 256U, "memo exceeds 256 bytes");

    credits_table creds(get_self(), get_self().value);
    auto c_it = creds.find(to.value);
    eosio::check(c_it == creds.end() || !c_it->frozen, "credit account is frozen");

    spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
    auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
    const uint32_t today = current_utc_day_index();
    if (today > spxcfg.faucet_utc_day) {
        spxcfg.faucet_utc_day          = today;
        spxcfg.faucet_issued_utc_today = 0ULL;
    }

    if (!is_admin) {
        eosio::check(
            ttl_sec > 0U && ttl_sec <= MAX_FAUCET_PROMO_TTL_SEC,
            "faucet promotional credits require finite ttl_sec in 1..604800"
        );
        eosio::check(
            credits_amount <= spxcfg.daily_faucet_credit_cap &&
                spxcfg.faucet_issued_utc_today <= spxcfg.daily_faucet_credit_cap - credits_amount,
            "daily faucet promotional credit cap exceeded"
        );
        spxcfg.faucet_issued_utc_today += credits_amount;
    } else {
        eosio::check(
            ttl_sec > 0U && ttl_sec <= MAX_PROMO_TTL_SEC,
            "promotional credits require finite ttl_sec in 1..2592000"
        );
    }
    spxcfg_tbl.set(spxcfg, get_self());

    const eosio::time_point_sec now = now_sec();
    const eosio::time_point_sec exp(now.sec_since_epoch() + ttl_sec);

    // QRNG-05: Record strictly in `promocreds` â€” NEVER touch paid `credits`!
    promocreds_table pcreds(get_self(), get_self().value);
    auto p_it = pcreds.find(to.value);
    if (p_it == pcreds.end()) {
        pcreds.emplace(get_self(), [&](auto& row) {
            row.owner                   = to;
            row.promo_balance_credits   = credits_amount;
            row.lifetime_promo_issued   = credits_amount;
            row.lifetime_promo_redeemed = 0ULL;
            row.lifetime_promo_expired  = 0ULL;
            row.expires_at              = exp;
        });
    } else {
        const bool was_expired =
            (p_it->expires_at.sec_since_epoch() > 0U) &&
            (now.sec_since_epoch() >= p_it->expires_at.sec_since_epoch());
        const uint64_t base_bal = was_expired ? 0ULL : p_it->promo_balance_credits;
        const uint64_t newly_exp = was_expired ? p_it->promo_balance_credits : 0ULL;
        eosio::check(base_bal <= UINT64_MAX - credits_amount, "promocreds balance overflow");
        pcreds.modify(p_it, eosio::same_payer, [&](auto& row) {
            row.lifetime_promo_expired += newly_exp;
            row.promo_balance_credits   = base_bal + credits_amount;
            row.lifetime_promo_issued  += credits_amount;
            row.expires_at              = exp;
        });
    }
}

void qrandom_paradice_contract::mint_paid_utility_credits(
    eosio::name beneficiary,
    uint64_t    credits_amount,
    int64_t     qrng_units,
    int64_t     spx_units
) {
    eosio::check(eosio::is_account(beneficiary), "beneficiary account does not exist");
    eosio::check(credits_amount > 0ULL && credits_amount <= 1000000000ULL, "invalid credits_amount");
    eosio::check(qrng_units >= 0LL && spx_units >= 0LL && (qrng_units > 0LL || spx_units > 0LL), "paid backing required");

    credits_table creds(get_self(), get_self().value);
    auto it = creds.find(beneficiary.value);
    if (it == creds.end()) {
        creds.emplace(get_self(), [&](auto& row) {
            row.owner             = beneficiary;
            row.balance_credits   = credits_amount;
            row.lifetime_issued   = credits_amount;
            row.lifetime_redeemed = 0ULL;
            row.lifetime_expired  = 0ULL;
            row.expires_at        = eosio::time_point_sec(0U);
            row.frozen            = false;
        });
    } else {
        eosio::check(!it->frozen, "credit account is frozen");
        eosio::check(
            it->balance_credits <= UINT64_MAX - credits_amount,
            "credits balance overflow"
        );
        creds.modify(it, eosio::same_payer, [&](auto& row) {
            row.balance_credits += credits_amount;
            row.lifetime_issued += credits_amount;
            row.expires_at       = eosio::time_point_sec(0U);
        });
    }

    credledger_table cled(get_self(), get_self().value);
    auto cl_it = cled.find(beneficiary.value);
    if (cl_it == cled.end()) {
        cled.emplace(get_self(), [&](auto& row) {
            row.owner             = beneficiary;
            row.backed_qrng_units = qrng_units;
            row.backed_spx_units  = spx_units;
            row.purchased_credits = credits_amount;
        });
    } else {
        eosio::check(
            cl_it->backed_qrng_units <= eosio::asset::max_amount - qrng_units &&
                cl_it->backed_spx_units <= eosio::asset::max_amount - spx_units &&
                cl_it->purchased_credits <= UINT64_MAX - credits_amount,
            "credledger backing overflow"
        );
        cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
            row.backed_qrng_units += qrng_units;
            row.backed_spx_units  += spx_units;
            row.purchased_credits += credits_amount;
        });
    }
}

void qrandom_paradice_contract::buycred(
    eosio::name caller,
    eosio::name beneficiary,
    uint64_t    credits_amount
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(
        caller == beneficiary || caller == cfg.paradice_contract || caller == cfg.admin_account,
        "buycred requires beneficiary, paradice_contract, or admin_account authority"
    );
    eosio::check(eosio::is_account(beneficiary), "beneficiary account does not exist");
    eosio::check(credits_amount > 0ULL && credits_amount <= 1000000000ULL, "invalid credits_amount");
    const int64_t price_units = resolve_price_units(cfg);
    cfg_tbl.set(cfg, get_self());
    eosio::check(price_units > 0LL, "random_price must be positive");

    spxpricecfg_singleton spxcfg_tbl(get_self(), get_self().value);
    const auto spxcfg = spxcfg_tbl.get_or_default(spx_price_config{});
    eosio::check(spxcfg.spx_credit_price.amount > 0LL, "spx_credit_price must be positive");

    const __uint128_t qrng_cost_128 =
        static_cast<__uint128_t>(credits_amount) *
        static_cast<__uint128_t>(price_units);
    const __uint128_t spx_cost_128 =
        static_cast<__uint128_t>(credits_amount) *
        static_cast<__uint128_t>(spxcfg.spx_credit_price.amount);
    eosio::check(
        qrng_cost_128 <= static_cast<__uint128_t>(eosio::asset::max_amount) &&
            spx_cost_128 <= static_cast<__uint128_t>(eosio::asset::max_amount),
        "buycred cost overflow"
    );
    const int64_t qrng_cost_units = static_cast<int64_t>(qrng_cost_128);
    const int64_t spx_cost_units  = static_cast<int64_t>(spx_cost_128);

    credledger_table cled(get_self(), get_self().value);
    auto cl_it = cled.find(beneficiary.value);
    eosio::check(cl_it != cled.end(), "no pre-deposited cred_escrow balance for beneficiary");

    int64_t qrng_debit = 0LL;
    int64_t spx_debit  = 0LL;
    if (cl_it->available_qrng_escrow_units >= qrng_cost_units) {
        qrng_debit = qrng_cost_units;
    } else if (cl_it->available_spx_escrow_units >= spx_cost_units) {
        spx_debit = spx_cost_units;
    } else {
        eosio::check(false, "insufficient cred_escrow balance for requested prepaid non-transferable utility credits");
    }

    cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
        row.available_qrng_escrow_units -= qrng_debit;
        row.available_spx_escrow_units  -= spx_debit;
    });

    mint_paid_utility_credits(beneficiary, credits_amount, qrng_debit, spx_debit);
}

void qrandom_paradice_contract::consumecred(
    eosio::name caller,
    eosio::name consumer,
    uint64_t    credits_amount,
    uint64_t    context_id
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(
        caller == consumer || caller == cfg.paradice_contract,
        "consumecred requires consumer or paradice_contract authority"
    );
    (void)context_id;

    debit_credits_and_accrue_fee(cfg, consumer, credits_amount);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::debit_credits_and_accrue_fee(
    qrandom_config& cfg,
    eosio::name     consumer,
    uint64_t        credits_amount
) {
    eosio::check(credits_amount > 0ULL, "credits_amount must be positive");
    const eosio::time_point_sec now = now_sec();

    credits_table creds(get_self(), get_self().value);
    auto c_it = creds.find(consumer.value);
    if (c_it != creds.end()) {
        eosio::check(!c_it->frozen, "consumer credits are frozen");
    }

    promocreds_table pcreds(get_self(), get_self().value);
    auto p_it = pcreds.find(consumer.value);
    uint64_t avail_promo = 0ULL;
    if (p_it != pcreds.end() && p_it->promo_balance_credits > 0ULL) {
        const bool promo_expired =
            (p_it->expires_at.sec_since_epoch() > 0U) &&
            (now.sec_since_epoch() >= p_it->expires_at.sec_since_epoch());
        if (promo_expired) {
            pcreds.modify(p_it, eosio::same_payer, [&](auto& row) {
                row.lifetime_promo_expired += row.promo_balance_credits;
                row.promo_balance_credits   = 0ULL;
            });
        } else {
            avail_promo = p_it->promo_balance_credits;
        }
    }

    uint64_t avail_paid = 0ULL;
    if (c_it != creds.end()) {
        const bool legacy_expired =
            (c_it->expires_at.sec_since_epoch() > 0U) &&
            (now.sec_since_epoch() >= c_it->expires_at.sec_since_epoch());
        if (!legacy_expired) {
            avail_paid = c_it->balance_credits;
        }
    }

    eosio::check(
        avail_promo <= UINT64_MAX - avail_paid && (avail_promo + avail_paid) >= credits_amount,
        "insufficient prepaid non-transferable utility credits"
    );

    const uint64_t promo_used = std::min(credits_amount, avail_promo);
    const uint64_t paid_used  = credits_amount - promo_used;

    // QRNG-03: Promotional starter credits (`promo_used`) accrue ZERO unbacked QRNG into `epoch_fee_pool_units`!
    if (promo_used > 0ULL) {
        pcreds.modify(p_it, eosio::same_payer, [&](auto& row) {
            row.promo_balance_credits   -= promo_used;
            row.lifetime_promo_redeemed += promo_used;
        });
    }

    if (paid_used == 0ULL) {
        return;
    }

    eosio::check(c_it != creds.end() && c_it->balance_credits >= paid_used, "insufficient paid utility credits");
    creds.modify(c_it, eosio::same_payer, [&](auto& row) {
        row.balance_credits   -= paid_used;
        row.lifetime_redeemed += paid_used;
    });

    // C-02 & C-05 + QRNG-03 Burn-on-Use Accounting:
    // - Legacy dual-token path (`qrng_burn > 0` or distinct `token_contract != spx_token_contract`):
    //   retire paid QRNG backing and accrue ONLY retired QRNG into `epoch_fee_pool_units`.
    // - Single-token native `4,SPX` path (`cfg.token_contract == cfg.spx_token_contract`, no `4,QRNG`
    //   stat row, `qrng_burn == 0`, `spx_slice > 0`):
    //   enforce the exact 40/30/20/10 waterfall directly in `4,SPX`:
    //     * direct burn (10%) + Mechanism C burn (50% of 20% = 10%) = 20% retired immediately
    //     * generator + validator pool (40% + 30% = 70%) stays escrowed in `epoch_fee_pool_units`
    //     * net treasury (10% + integer rounding dust) transferred immediately to `treasury_account`.
    credledger_table cled(get_self(), get_self().value);
    auto cl_it = cled.find(consumer.value);
    if (cl_it == cled.end()) {
        // Legacy `credits` minted before the `credledger` backing migration have
        // no recorded QRNG/SPX backing to retire. The debit above is final; skip
        // burn accounting so legacy balances can still drain the randpool.
        return;
    }
    eosio::check(
        cl_it->purchased_credits >= cl_it->consumed_paid_credits + paid_used,
        "credledger paid credit invariant mismatch"
    );

    const uint64_t rem_paid = cl_it->purchased_credits - cl_it->consumed_paid_credits;
    const int64_t qrng_burn = (paid_used == rem_paid)
        ? cl_it->backed_qrng_units
        : static_cast<int64_t>(
              (static_cast<__uint128_t>(cl_it->backed_qrng_units) * static_cast<__uint128_t>(paid_used)) /
              static_cast<__uint128_t>(rem_paid)
          );
    const int64_t spx_slice = (paid_used == rem_paid)
        ? cl_it->backed_spx_units
        : static_cast<int64_t>(
              (static_cast<__uint128_t>(cl_it->backed_spx_units) * static_cast<__uint128_t>(paid_used)) /
              static_cast<__uint128_t>(rem_paid)
          );

    const bool single_token_spx_path = is_single_token_spx_mode(cfg) && qrng_burn == 0LL && spx_slice > 0LL;
    const uint32_t direct_burn_bps = static_cast<uint32_t>(cfg.burn_share_bps);
    const uint32_t mech_c_bps = static_cast<uint32_t>(
        (static_cast<uint64_t>(cfg.treasury_share_bps) * static_cast<uint64_t>(cfg.mech_c_burn_bps)) / 10000ULL
    );
    const uint32_t eff_burn_bps = std::min<uint32_t>(10000U, direct_burn_bps + mech_c_bps);
    const int64_t spx_burn = static_cast<int64_t>(
        (static_cast<__uint128_t>(spx_slice) * static_cast<__uint128_t>(eff_burn_bps)) / 10000ULL
    );

    int64_t spx_pool        = 0LL;
    int64_t spx_mech_c_burn = 0LL;
    int64_t spx_treas       = spx_slice - spx_burn;
    if (single_token_spx_path) {
        const uint32_t pool_bps = std::min<uint32_t>(
            10000U - eff_burn_bps,
            static_cast<uint32_t>(cfg.gen_share_bps) + static_cast<uint32_t>(cfg.val_share_bps)
        );
        spx_pool = static_cast<int64_t>(
            (static_cast<__uint128_t>(spx_slice) * static_cast<__uint128_t>(pool_bps)) / 10000ULL
        );
        spx_mech_c_burn = static_cast<int64_t>(
            (static_cast<__uint128_t>(spx_slice) * static_cast<__uint128_t>(mech_c_bps)) / 10000ULL
        );
        spx_treas = spx_slice - spx_burn - spx_pool;
        eosio::check(
            spx_burn + spx_pool + spx_treas == spx_slice,
            "single-token SPX burn-on-use waterfall conservation violated"
        );
    }

    cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
        row.backed_qrng_units        -= qrng_burn;
        row.backed_spx_units         -= spx_slice;
        row.burned_qrng_on_use_units += qrng_burn;
        row.burned_spx_on_use_units  += spx_burn;
        row.consumed_paid_credits    += paid_used;
    });

    if (qrng_burn > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "retire"_n,
            std::make_tuple(
                eosio::asset(qrng_burn, QRNG_SYMBOL),
                std::string("SP8DE C-02/C-05 burn-on-use prepaid utility credit redemption")
            )
        ).send();
    }
    if (spx_burn > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.spx_token_contract,
            "retire"_n,
            std::make_tuple(
                eosio::asset(spx_burn, SPX_SYMBOL),
                std::string("SP8DE C-02/C-05 burn-on-use SPX utility credit burn")
            )
        ).send();
    }
    if (spx_treas > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.spx_token_contract,
            "transfer"_n,
            std::make_tuple(
                get_self(),
                cfg.treasury_account,
                eosio::asset(spx_treas, SPX_SYMBOL),
                std::string("SP8DE C-02/C-05 SPX utility credit reserve settlement")
            )
        ).send();
    }

    if (single_token_spx_path) {
        eosio::check(
            spx_burn <= eosio::asset::max_amount - cfg.cumulative_burned_units &&
                spx_mech_c_burn <= eosio::asset::max_amount - cfg.mech_c_burned_units,
            "cumulative SPX burn counter overflow"
        );
        eosio::check(
            spx_pool <= eosio::asset::max_amount - cfg.epoch_fee_pool_units,
            "epoch fee pool overflow"
        );
        cfg.cumulative_burned_units += spx_burn;
        cfg.mech_c_burned_units     += spx_mech_c_burn;
        cfg.epoch_fee_pool_units    += spx_pool;
    } else {
        eosio::check(
            qrng_burn <= eosio::asset::max_amount - cfg.epoch_fee_pool_units,
            "epoch fee pool overflow"
        );
        cfg.epoch_fee_pool_units += qrng_burn;
    }
}

std::vector<uint16_t> qrandom_paradice_contract::pop_quantum_values(
    qrandom_config&    cfg,
    eosio::name        consumer,
    uint32_t           count,
    uint64_t           context_id,
    const std::string& memo
) {
    eosio::check(count >= 1U && count <= MAX_SUBMIT_BATCH_VALUES, "draw count must be in 1..256");
    eosio::check(cfg.unconsumed_count >= count, "insufficient unconsumed QRN-Pool values");

    randpool_table pool(get_self(), get_self().value);
    std::vector<uint16_t> out;
    out.reserve(count);

    uint64_t cursor = cfg.consume_cursor;
    while (out.size() < count && cursor < cfg.next_pool_id) {
        auto p_it = pool.find(cursor);
        ++cursor;
        if (p_it == pool.end() || p_it->consumed) {
            continue;
        }
        out.push_back(p_it->qvalue);
        pool.modify(p_it, eosio::same_payer, [&](auto& row) {
            row.consumed = true;
        });
        cfg.unconsumed_count -= 1ULL;
    }

    eosio::check(out.size() == count, "QRN-Pool cursor invariant mismatch");
    cfg.consume_cursor = cursor;

    auto_prune_old_results(cfg, 8U);
    randresults_table results(get_self(), get_self().value);
    const uint64_t req_id = results.available_primary_key() == 0ULL
        ? 1ULL
        : results.available_primary_key();
    results.emplace(get_self(), [&](auto& row) {
        row.request_id   = req_id;
        row.consumer     = consumer;
        row.context_id   = context_id;
        row.values       = out;
        row.delivered_at = now_sec();
        row.memo         = memo;
    });
    cfg.active_result_rows += 1U;

    return out;
}

void qrandom_paradice_contract::redeemcred(eosio::name consumer, uint64_t credits_amount) {
    require_auth(consumer);
    eosio::check(credits_amount >= 1ULL && credits_amount <= 256ULL, "credits_amount must be in 1..256");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    debit_credits_and_accrue_fee(cfg, consumer, credits_amount);
    (void)pop_quantum_values(cfg, consumer, static_cast<uint32_t>(credits_amount), 0ULL, "redeemcred");
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::expirecred(eosio::name account) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();

    // QRNG-05: Expire strictly promotional credits in `promocreds` â€” NEVER expire paid `credits` or strand `credledger`!
    promocreds_table pcreds(get_self(), get_self().value);
    auto p_it = pcreds.find(account.value);
    eosio::check(p_it != pcreds.end(), "promotional credit account not found");

    const eosio::time_point_sec now = now_sec();
    const bool is_expired =
        (p_it->expires_at.sec_since_epoch() > 0U) &&
        (now.sec_since_epoch() >= p_it->expires_at.sec_since_epoch());

    if (!is_expired) {
        require_auth(cfg.admin_account);
    }
    eosio::check(p_it->promo_balance_credits > 0ULL, "no remaining promotional credits to expire");

    pcreds.modify(p_it, eosio::same_payer, [&](auto& row) {
        row.lifetime_promo_expired += row.promo_balance_credits;
        row.promo_balance_credits   = 0ULL;
    });
}

void qrandom_paradice_contract::withdrawgenescrow(eosio::name owner, eosio::asset quantity) {
    require_auth(owner);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(
        quantity.is_valid() && quantity.symbol == SPX_SYMBOL && quantity.amount > 0LL,
        "invalid SPX withdrawal quantity"
    );

    genescrow_table escrows(get_self(), get_self().value);
    auto e_it = escrows.find(owner.value);
    eosio::check(
        e_it != escrows.end() && e_it->available_spx_units >= quantity.amount,
        "insufficient unlocked generator SPX escrow"
    );

    const int64_t rem_avail  = e_it->available_spx_units - quantity.amount;
    const int64_t rem_locked = e_it->locked_spx_units;
    if (rem_avail == 0LL && rem_locked == 0LL) {
        escrows.erase(e_it);
    } else {
        escrows.modify(e_it, eosio::same_payer, [&](auto& row) {
            row.available_spx_units = rem_avail;
        });
    }

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(
            get_self(),
            owner,
            quantity,
            std::string("SP8DE unlocked generator SPX escrow withdrawal")
        )
    ).send();
}

void qrandom_paradice_contract::withdrawcredescrow(eosio::name owner, eosio::asset quantity) {
    require_auth(owner);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(quantity.is_valid() && quantity.amount > 0LL, "invalid escrow withdrawal quantity");

    credits_table creds(get_self(), get_self().value);
    auto c_it = creds.find(owner.value);
    eosio::check(c_it == creds.end() || !c_it->frozen, "credit account is frozen");

    credledger_table cled(get_self(), get_self().value);
    auto cl_it = cled.find(owner.value);
    eosio::check(cl_it != cled.end(), "credit escrow ledger not found");

    eosio::name token_acct{};
    if (quantity.symbol == QRNG_SYMBOL) {
        eosio::check(
            cl_it->available_qrng_escrow_units >= quantity.amount,
            "insufficient un-converted QRNG cred_escrow balance"
        );
        cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
            row.available_qrng_escrow_units -= quantity.amount;
        });
        token_acct = cfg.token_contract;
    } else if (quantity.symbol == SPX_SYMBOL) {
        eosio::check(
            cl_it->available_spx_escrow_units >= quantity.amount,
            "insufficient un-converted SPX cred_escrow balance"
        );
        cled.modify(cl_it, eosio::same_payer, [&](auto& row) {
            row.available_spx_escrow_units -= quantity.amount;
        });
        token_acct = cfg.spx_token_contract;
    } else {
        eosio::check(false, "withdrawcredescrow supports 4,QRNG or 4,SPX only");
    }

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        token_acct,
        "transfer"_n,
        std::make_tuple(
            get_self(),
            owner,
            quantity,
            std::string("SP8DE un-converted cred_escrow withdrawal")
        )
    ).send();
}

void qrandom_paradice_contract::draw5(eosio::name consumer, uint64_t context_id) {
    require_auth(consumer);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    debit_credits_and_accrue_fee(cfg, consumer, 5ULL);
    const auto vals = pop_quantum_values(cfg, consumer, 5U, context_id, "la_fortuna_draw5");
    const eosio::asset fee_charged(
        static_cast<int64_t>(static_cast<__uint128_t>(5U) * static_cast<__uint128_t>(cfg.random_price.amount)),
        QRNG_SYMBOL
    );
    cfg_tbl.set(cfg, get_self());

    evdraw5_action ev(get_self(), {get_self(), "active"_n});
    ev.send(consumer, context_id, vals, fee_charged);
}

void qrandom_paradice_contract::buyrandom(eosio::name buyer, uint32_t count, std::string memo) {
    require_auth(buyer);
    eosio::check(memo.size() <= 256U, "memo exceeds 256 bytes");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    debit_credits_and_accrue_fee(cfg, buyer, static_cast<uint64_t>(count));
    (void)pop_quantum_values(cfg, buyer, count, 0ULL, memo);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::apply_quality_transition(
    generator_info&           gen,
    uint64_t                  epoch_id,
    uint16_t                  quality_bps,
    bool                      hard_fault,
    const eosio::checksum256& report_hash
) {
    eosio::check(quality_bps <= 10000U, "quality_bps cannot exceed 10000");
    eosio::check(epoch_id > gen.last_quality_epoch, "epoch_id must be strictly greater than last_quality_epoch");

    const uint16_t raw_bps = hard_fault ? 0U : quality_bps;
    gen.quality_raw_bps    = raw_bps;
    gen.last_quality_epoch = epoch_id;
    gen.last_report_hash   = report_hash;

    if (hard_fault || raw_bps < QUARANTINE_THRESHOLD_BPS) {
        gen.quarantined       = true;
        gen.quality_eff_bps   = 0U;
        gen.recovery_streak   = 0U;
        gen.accepted_in_epoch = 0ULL;
        return;
    }

    if (gen.quarantined) {
        if (raw_bps >= RECOVERY_THRESHOLD_BPS) {
            gen.recovery_streak = static_cast<uint8_t>(gen.recovery_streak + 1U);
            if (gen.recovery_streak >= RECOVERY_REQUIRED_EPOCHS) {
                gen.quarantined     = false;
                gen.recovery_streak = 0U;
                gen.quality_eff_bps = raw_bps;
            } else {
                gen.quality_eff_bps   = 0U;
                gen.accepted_in_epoch = 0ULL;
            }
        } else {
            gen.recovery_streak   = 0U;
            gen.quality_eff_bps   = 0U;
            gen.accepted_in_epoch = 0ULL;
        }
        return;
    }

    gen.quality_eff_bps = raw_bps;
    gen.recovery_streak = 0U;
}

void qrandom_paradice_contract::reportqual(
    eosio::name        generator,
    uint64_t           epoch_id,
    uint16_t           quality_bps,
    eosio::checksum256 report_hash
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.verifier_account);

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "generator not registered");

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        apply_quality_transition(row, epoch_id, quality_bps, false, report_hash);
    });
}

void qrandom_paradice_contract::reportbatch(
    uint64_t                       epoch_id,
    std::vector<gen_quality_input> scores,
    eosio::checksum256             report_hash
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.verifier_account);
    eosio::check(!scores.empty() && scores.size() <= 128U, "scores must be in 1..128 entries");

    generators_table gens(get_self(), get_self().value);
    for (const auto& item : scores) {
        auto g_it = gens.find(item.owner.value);
        eosio::check(g_it != gens.end(), "generator not registered");
        gens.modify(g_it, eosio::same_payer, [&](auto& row) {
            apply_quality_transition(row, epoch_id, item.quality_raw_bps, item.hard_fault, report_hash);
        });
    }
}

void qrandom_paradice_contract::auditqrng(
    eosio::name        validator,
    eosio::name        generator,
    uint64_t           epoch_id,
    uint16_t           quality_raw_bps,
    bool               hard_fault,
    eosio::checksum256 report_hash
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        has_auth(cfg.verifier_account) || (validator == cfg.verifier_account && has_auth(validator)) || has_auth(cfg.admin_account),
        "auditqrng requires verifier_account or admin_account authority"
    );

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "generator not registered");

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        apply_quality_transition(row, epoch_id, quality_raw_bps, hard_fault, report_hash);
    });
}

std::vector<uint16_t> qrandom_paradice_contract::derive_ticket_qvalues(
    uint64_t                    chip_id,
    uint64_t                    seq_num,
    const std::vector<uint8_t>& ticket_seed_a0,
    uint32_t                    count
) {
    static constexpr char TAG[] = "SP8DE_QVAL_V2"; // 13 bytes
    eosio::check(ticket_seed_a0.size() == 32U, "ticket_seed_a0 must be 32 bytes");
    std::vector<uint16_t> out;
    out.reserve(count);
    uint32_t ctr = 0U;
    while (out.size() < count) {
        uint8_t pre[13U + 8U + 8U + 32U + 4U] = {0U};
        std::memcpy(pre, TAG, 13U);
        write_le64_local(pre + 13U, chip_id);
        write_le64_local(pre + 21U, seq_num);
        std::memcpy(pre + 29U, ticket_seed_a0.data(), 32U);
        write_le32_local(pre + 61U, ctr++);
        const auto blk = eosio::sha256(reinterpret_cast<const char*>(pre), sizeof(pre)).extract_as_byte_array();
        for (size_t i = 0U; i + 1U < 32U && out.size() < count; i += 2U) {
            const uint16_t w = static_cast<uint16_t>(blk[i]) |
                               static_cast<uint16_t>(static_cast<uint16_t>(blk[i + 1U]) << 8U);
            out.push_back(w);
        }
    }
    return out;
}

void qrandom_paradice_contract::commit_ticket_internal(
    qrandom_config&                          cfg,
    generators_table&                        gens,
    generators_table::const_iterator         g_it,
    eosio::name                              generator,
    uint64_t                                 chip_id,
    uint64_t                                 seq_num,
    const eosio::checksum256&                commit_hash,
    const std::vector<eosio::checksum256>&   vss_commitments,
    const std::vector<std::vector<uint8_t>>& encrypted_shamir_shares,
    const std::vector<uint8_t>&              encrypted_ticket_payload,
    const eosio::checksum256&                frame_digest,
    const eosio::signature&                  hw_sig_r1
) {
    eosio::check(!g_it->quarantined, "quarantined generator cannot commit tickets");
    eosio::check(g_it->chip_id == chip_id, "chip_id mismatch for generator");
    eosio::check(seq_num > g_it->last_seq_num, "ticket seq_num must be strictly monotonic");

    eosio::check(cfg.threshold_t >= 2U && cfg.threshold_t <= 32U, "threshold_t out of bounds");
    eosio::check(
        vss_commitments.size() == cfg.threshold_t && vss_commitments.size() >= 2U && vss_commitments.size() <= 32U &&
        encrypted_shamir_shares.size() >= static_cast<size_t>(2U * cfg.threshold_t - 1U) &&
        encrypted_shamir_shares.size() <= 64U &&
        encrypted_ticket_payload.size() <= 1024U,
        "invalid Feldman VSS commitment, Shamir share count, or ticket payload size"
    );
    for (const auto& s : encrypted_shamir_shares) {
        eosio::check(!s.empty() && s.size() <= 128U, "encrypted Shamir share size out of bounds");
    }
    eosio::check(
        paradice::ristretto::ristretto255_is_canonical_non_identity(vss_commitments[0U]),
        "vss_commitments[0] must be a canonical non-identity Ristretto255 point"
    );
    // QRNG-10: Require non-identity leading coefficient `vss_commitments[threshold_t - 1]` (exact degree `t - 1`)
    eosio::check(
        paradice::ristretto::ristretto255_is_canonical_non_identity(vss_commitments[cfg.threshold_t - 1U]),
        "leading Feldman VSS commitment vss_commitments[threshold_t - 1] must be non-identity"
    );
    for (size_t k = 1U; k < vss_commitments.size(); ++k) {
        eosio::check(
            paradice::ristretto::ristretto255_is_canonical(vss_commitments[k]),
            "vss_commitments[k] must be a canonical Ristretto255 point"
        );
    }

    const eosio::checksum256 expected_commit = compute_ticket_commit_digest(chip_id, seq_num, vss_commitments[0U]);
    eosio::check(commit_hash == expected_commit, "commit_hash does not match SP8DE_TICKET_V2 preimage");

    const eosio::checksum256 hw_digest = paradice::ristretto::compute_ticket_hw_sig_digest_v3(
        cfg.chain_id, get_self(), generator, chip_id, seq_num, frame_digest, commit_hash
    );
    verify_p256_hw_signature(hw_digest, hw_sig_r1, g_it->device_pubkey);

    const eosio::time_point_sec now = now_sec();
    const uint64_t tid = cfg.next_ticket_id++;

    entropytickets_table tickets(get_self(), get_self().value);
    tickets.emplace(generator, [&](auto& row) {
        row.ticket_id                = tid;
        row.generator_account        = generator;
        row.chip_id                  = chip_id;
        row.seq_num                  = seq_num;
        row.commit_hash              = commit_hash;
        row.vss_commitments          = vss_commitments;
        row.encrypted_shamir_shares  = encrypted_shamir_shares;
        row.encrypted_ticket_payload = encrypted_ticket_payload;
        row.frame_digest             = frame_digest;
        row.hw_sig_r1                = hw_sig_r1;
        row.ack_count                = 0U;
        row.committed_at             = now;
        row.reveal_deadline          = eosio::time_point_sec(now.sec_since_epoch() + TICKET_PENDING_TTL_SEC);
        row.status                   = static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY);
        row.beacon_consumed          = false;
    });

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.last_seq_num = seq_num;
    });
}

void qrandom_paradice_contract::committicket(
    eosio::name                       generator,
    uint64_t                          chip_id,
    uint64_t                          seq_num,
    eosio::checksum256                commit_hash,
    std::vector<eosio::checksum256>   vss_commitments,
    std::vector<std::vector<uint8_t>> encrypted_shamir_shares,
    std::vector<uint8_t>              encrypted_ticket_payload,
    eosio::checksum256                frame_digest,
    eosio::signature                  hw_sig_r1
) {
    require_auth(generator);
    // V2 ticket format retired: Feldman curve commitments expose unrevealed seeds to
    // future discrete-log capability directly from public chain state. Use committicket3.
    eosio::check(false, "committicket (V2) retired: use committicket3");
}

void qrandom_paradice_contract::committicket2(
    eosio::name                       generator,
    uint64_t                          chip_id,
    uint64_t                          seq_num,
    eosio::checksum256                commit_hash,
    std::vector<eosio::checksum256>   vss_commitments,
    std::vector<std::vector<uint8_t>> encrypted_shamir_shares,
    std::vector<uint8_t>              encrypted_ticket_payload,
    std::vector<uint8_t>              qc51_frame_32b,
    eosio::signature                  qc51_stick_sig_r1,
    eosio::signature                  hw_sig_r1
) {
    require_auth(generator);
    // V2 ticket format retired: use committkt3 (ML-KEM-768 share encryption + hash commitments).
    eosio::check(false, "committkt2 (V2) retired: use committkt3");
}

void qrandom_paradice_contract::commit_ticket_v3_internal(
    qrandom_config&                          cfg,
    generators_table&                        gens,
    generators_table::const_iterator         g_it,
    eosio::name                              generator,
    uint64_t                                 chip_id,
    uint64_t                                 seq_num,
    const eosio::checksum256&                commit_hash,
    const std::vector<eosio::checksum256>&   share_commitments,
    const std::vector<std::vector<uint8_t>>& encrypted_shamir_shares,
    const std::vector<uint8_t>&              encrypted_ticket_payload,
    const eosio::checksum256&                frame_digest,
    const eosio::signature&                  hw_sig_r1
) {
    eosio::check(!g_it->quarantined, "quarantined generator cannot commit tickets");
    eosio::check(g_it->chip_id == chip_id, "chip_id mismatch for generator");
    eosio::check(seq_num > g_it->last_seq_num, "ticket seq_num must be strictly monotonic");

    eosio::check(cfg.threshold_t >= 2U && cfg.threshold_t <= 32U, "threshold_t out of bounds");
    // V3 shape: exactly one hash commitment per share; shares are self-describing at
    // exactly 1148 bytes (mlkem768_ct || nonce || aead(share32)). The exact-size rule is
    // what makes the V2/V3 row-format dispatch in reveal/recover sound — no other size
    // may ever exist in this column.
    eosio::check(
        encrypted_shamir_shares.size() >= static_cast<size_t>(2U * cfg.threshold_t - 1U) &&
        encrypted_shamir_shares.size() <= 64U &&
        share_commitments.size() == encrypted_shamir_shares.size() &&
        encrypted_ticket_payload.size() <= 1024U,
        "invalid V3 share/commitment count or ticket payload size"
    );
    for (const auto& s : encrypted_shamir_shares) {
        eosio::check(s.size() == V3_ENCRYPTED_SHARE_BYTES, "V3 encrypted share must be exactly 1148 bytes");
    }
    eosio::check(commit_hash != eosio::checksum256{}, "commit_hash must be non-zero");

    const eosio::checksum256 hw_digest = paradice::ristretto::compute_ticket_hw_sig_digest_v3(
        cfg.chain_id, get_self(), generator, chip_id, seq_num, frame_digest, commit_hash
    );
    verify_p256_hw_signature(hw_digest, hw_sig_r1, g_it->device_pubkey);

    const eosio::time_point_sec now = now_sec();
    const uint64_t tid = cfg.next_ticket_id++;

    entropytickets_table tickets(get_self(), get_self().value);
    tickets.emplace(generator, [&](auto& row) {
        row.ticket_id                = tid;
        row.generator_account        = generator;
        row.chip_id                  = chip_id;
        row.seq_num                  = seq_num;
        row.commit_hash              = commit_hash;
        row.vss_commitments          = share_commitments;
        row.encrypted_shamir_shares  = encrypted_shamir_shares;
        row.encrypted_ticket_payload = encrypted_ticket_payload;
        row.frame_digest             = frame_digest;
        row.hw_sig_r1                = hw_sig_r1;
        row.ack_count                = 0U;
        row.committed_at             = now;
        row.reveal_deadline          = eosio::time_point_sec(now.sec_since_epoch() + TICKET_PENDING_TTL_SEC);
        row.status                   = static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY);
        row.beacon_consumed          = false;
    });

    gens.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.last_seq_num = seq_num;
    });
}

void qrandom_paradice_contract::committicket3(
    eosio::name                       generator,
    uint64_t                          chip_id,
    uint64_t                          seq_num,
    eosio::checksum256                commit_hash,
    std::vector<eosio::checksum256>   share_commitments,
    std::vector<std::vector<uint8_t>> encrypted_shamir_shares,
    std::vector<uint8_t>              encrypted_ticket_payload,
    eosio::checksum256                frame_digest,
    eosio::signature                  hw_sig_r1
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(
        gs_it == sticks.end() || gs_it->stick_attest_mode == STICK_ATTEST_DIRECT,
        "enclave-bound generator must use committkt3 with live 0x51 QCicada stick co-signature"
    );

    commit_ticket_v3_internal(
        cfg, gens, g_it, generator, chip_id, seq_num, commit_hash,
        share_commitments, encrypted_shamir_shares, encrypted_ticket_payload,
        frame_digest, hw_sig_r1
    );
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::committicket4(
    eosio::name                       generator,
    uint64_t                          chip_id,
    uint64_t                          seq_num,
    eosio::checksum256                commit_hash,
    std::vector<eosio::checksum256>   share_commitments,
    std::vector<std::vector<uint8_t>> encrypted_shamir_shares,
    std::vector<uint8_t>              encrypted_ticket_payload,
    std::vector<uint8_t>              qc51_frame_32b,
    eosio::signature                  qc51_stick_sig_r1,
    eosio::signature                  hw_sig_r1
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(cfg.chain_id != eosio::checksum256{}, "chain_id must be configured before committkt3");

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(generator.value);
    eosio::check(g_it != gens.end(), "unregistered generator");

    gensticks_table sticks(get_self(), get_self().value);
    auto gs_it = sticks.find(generator.value);
    eosio::check(gs_it != sticks.end(), "generator missing physical stick binding in gensticks");

    const eosio::checksum256 frame_digest = verify_qc51_frame_only(
        gs_it->stick_pubkey_r1, qc51_frame_32b, qc51_stick_sig_r1
    );

    commit_ticket_v3_internal(
        cfg, gens, g_it, generator, chip_id, seq_num, commit_hash,
        share_commitments, encrypted_shamir_shares, encrypted_ticket_payload,
        frame_digest, hw_sig_r1
    );
    record_qc51_frame(generator, generator, g_it->device_serial, frame_digest);
    cfg_tbl.set(cfg, get_self());
}

void qrandom_paradice_contract::ackticket(eosio::name guardian, uint64_t ticket_id) {
    require_auth(guardian);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    entropytickets_table tickets(get_self(), get_self().value);
    auto t_it = tickets.find(ticket_id);
    eosio::check(t_it != tickets.end(), "ticket not found");
    eosio::check(
        t_it->status == static_cast<uint8_t>(ticket_status_enum::PENDING_VERIFY),
        "ticket is not in PENDING_VERIFY state"
    );

    // QRNG-08: Bind guardian strictly to registered validator share index `1..encrypted_shamir_shares.size()`
    validators_table vals(get_self(), get_self().value);
    size_t guardian_idx = 0U;
    size_t cur_idx      = 1U;
    for (auto v_it = vals.begin(); v_it != vals.end(); ++v_it, ++cur_idx) {
        if (v_it->producer == guardian) {
            guardian_idx = cur_idx;
            break;
        }
    }
    eosio::check(
        guardian_idx >= 1U && guardian_idx <= t_it->encrypted_shamir_shares.size(),
        "guardian is not an indexed Shamir share-holding validator for this ticket"
    );

    const uint8_t bft_min_quorum  = static_cast<uint8_t>(2U * static_cast<uint16_t>(cfg.threshold_t) - 1U);
    const uint8_t required_quorum = std::max(cfg.ticket_ack_quorum, bft_min_quorum);
    eosio::check(
        t_it->encrypted_shamir_shares.size() >= required_quorum,
        "ticket Shamir share count below BFT ack quorum"
    );

    const eosio::time_point_sec now = now_sec();
    eosio::check(
        now.sec_since_epoch() <= t_it->committed_at.sec_since_epoch() + TICKET_PENDING_TTL_SEC,
        "PENDING_VERIFY window expired"
    );

    for (const auto& existing_g : t_it->acked_guardians) {
        eosio::check(existing_g != guardian, "duplicate guardian ack");
    }

    tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.acked_guardians.push_back(guardian);
        row.ack_count = static_cast<uint8_t>(row.ack_count + 1U);
        if (row.ack_count >= required_quorum) {
            row.status          = static_cast<uint8_t>(ticket_status_enum::AVAILABLE);
            row.reveal_deadline = eosio::time_point_sec(now.sec_since_epoch() + TICKET_AVAILABLE_TTL_SEC);
        }
    });
}

void qrandom_paradice_contract::revealticket(
    eosio::name          generator,
    uint64_t             ticket_id,
    std::vector<uint8_t> ticket_seed_a0
) {
    require_auth(generator);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    eosio::check(
        paradice::ristretto::is_nonzero_canonical_scalar_32b(ticket_seed_a0),
        "ticket_seed_a0 must be a non-zero canonical 32-byte scalar < L_ristretto"
    );

    entropytickets_table tickets(get_self(), get_self().value);
    auto t_it = tickets.find(ticket_id);
    eosio::check(t_it != tickets.end(), "ticket not found");
    eosio::check(t_it->generator_account == generator, "generator mismatch");
    eosio::check(
        t_it->status == static_cast<uint8_t>(ticket_status_enum::COMMITTED),
        "ticket must be COMMITTED to reveal"
    );
    eosio::check(
        now_sec().sec_since_epoch() < t_it->reveal_deadline.sec_since_epoch(),
        "ticket reveal_deadline has elapsed; use threshold recovticket"
    );
    eosio::check(!t_it->vss_commitments.empty(), "missing ticket commitments");
    eosio::check(!t_it->encrypted_shamir_shares.empty(), "missing encrypted shares");

    // Format dispatch is definitional, not heuristic: the contract enforces exact
    // share sizes at commit time on both paths (68B only ever written by legacy V2
    // commits, 1148B only ever writable by V3 commits), so the row is self-describing.
    const bool is_v3 = t_it->encrypted_shamir_shares[0U].size() == V3_ENCRYPTED_SHARE_BYTES;
    if (is_v3) {
        const eosio::checksum256 seed_commit = compute_seed_commitment_v3(ticket_seed_a0);
        const eosio::checksum256 commit_chk = compute_ticket_commit_digest_v3(t_it->chip_id, t_it->seq_num, seed_commit);
        eosio::check(commit_chk == t_it->commit_hash, "V3 commit_hash verification failed");
    } else {
        const eosio::checksum256 c0_derived(paradice::ristretto::scalarmult_base_bytes(ticket_seed_a0.data()));
        eosio::check(c0_derived == t_it->vss_commitments[0U], "ticket_seed_a0 does not match vss_commitments[0]");
        const eosio::checksum256 commit_chk = compute_ticket_commit_digest(t_it->chip_id, t_it->seq_num, c0_derived);
        eosio::check(commit_chk == t_it->commit_hash, "commit_hash verification failed");
    }

    std::array<uint8_t, 32> ticket_arr{};
    std::memcpy(ticket_arr.data(), ticket_seed_a0.data(), 32U);
    const auto qvals = derive_ticket_qvalues(t_it->chip_id, t_it->seq_num, ticket_seed_a0, 5U);
    tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.revealed_qvalues    = qvals;
        row.revealed_ticket_32b = eosio::checksum256(ticket_arr);
        row.status              = static_cast<uint8_t>(ticket_status_enum::REVEALED);
    });
}

void qrandom_paradice_contract::recovticket(
    eosio::name                       submitter,
    uint64_t                          context_id,
    uint64_t                          ticket_id,
    std::vector<std::vector<uint8_t>> threshold_shares
) {
    require_auth(submitter);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");
    eosio::check(
        threshold_shares.size() >= cfg.threshold_t && threshold_shares.size() <= 64U,
        "invalid threshold_shares cardinality"
    );
    for (const auto& s : threshold_shares) {
        eosio::check(!s.empty() && s.size() <= 128U, "threshold share size out of bounds");
    }

    entropytickets_table tickets(get_self(), get_self().value);
    auto t_it = tickets.find(ticket_id);
    eosio::check(t_it != tickets.end(), "ticket not found");
    eosio::check(
        t_it->status == static_cast<uint8_t>(ticket_status_enum::COMMITTED),
        "ticket must be COMMITTED for threshold recovery"
    );
    eosio::check(context_id > 0ULL, "beacon context_id must be positive");
    eosio::check(
        t_it->context_id == 0ULL || t_it->context_id == context_id,
        "ticket context_id mismatch"
    );
    eosio::check(
        now_sec().sec_since_epoch() >= t_it->reveal_deadline.sec_since_epoch(),
        "ticket reveal_deadline has not yet elapsed"
    );

    eosio::check(!t_it->encrypted_shamir_shares.empty(), "missing encrypted shares");
    const bool is_v3 = t_it->encrypted_shamir_shares[0U].size() == V3_ENCRYPTED_SHARE_BYTES;
    std::vector<uint8_t> recon_a0;
    if (is_v3) {
        recon_a0 = reconstruct_shamir_seed_v3(threshold_shares, t_it->vss_commitments, cfg.threshold_t);
        const eosio::checksum256 seed_commit = compute_seed_commitment_v3(recon_a0);
        const eosio::checksum256 commit_chk = compute_ticket_commit_digest_v3(t_it->chip_id, t_it->seq_num, seed_commit);
        eosio::check(commit_chk == t_it->commit_hash, "V3 reconstructed commit_hash mismatch");
    } else {
        recon_a0 = paradice::ristretto::reconstruct_shamir_vss_seed_32b(
            threshold_shares, t_it->vss_commitments, cfg.threshold_t
        );
        const eosio::checksum256 c0_derived(paradice::ristretto::scalarmult_base_bytes(recon_a0.data()));
        eosio::check(c0_derived == t_it->vss_commitments[0U], "reconstructed a_0 does not match C_0");
        const eosio::checksum256 commit_chk = compute_ticket_commit_digest(t_it->chip_id, t_it->seq_num, c0_derived);
        eosio::check(commit_chk == t_it->commit_hash, "reconstructed commit_hash mismatch");
    }

    std::array<uint8_t, 32> ticket_arr{};
    std::memcpy(ticket_arr.data(), recon_a0.data(), 32U);
    const auto qvals = derive_ticket_qvalues(t_it->chip_id, t_it->seq_num, recon_a0, 5U);
    tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
        if (row.context_id == 0ULL) {
            row.context_id = context_id;
        }
        row.revealed_qvalues    = qvals;
        row.revealed_ticket_32b = eosio::checksum256(ticket_arr);
        row.status              = static_cast<uint8_t>(ticket_status_enum::SLASHED_NONREVEAL);
    });

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(t_it->generator_account.value);
    if (g_it != gens.end()) {
        gens.modify(g_it, eosio::same_payer, [&](auto& row) {
            row.quarantined       = true;
            row.quality_eff_bps   = 0U;
            row.recovery_streak   = 0U;
            row.accepted_in_epoch = 0ULL;
        });
    }
}

void qrandom_paradice_contract::assignbeacon(
    eosio::name           caller,
    uint64_t              context_id,
    std::vector<uint64_t> ticket_ids,
    eosio::checksum256    context_32b
) {
    require_auth(caller);
    eosio::check(context_id > 0ULL, "beacon context_id must be positive");

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    const size_t min_t = std::max<size_t>(MIN_BEACON_DISTINCT_TICKETS, static_cast<size_t>(cfg.threshold_t));
    eosio::check(
        ticket_ids.size() >= min_t && ticket_ids.size() <= MAX_BEACON_TICKETS,
        "assignbeacon requires at least 3 distinct generator tickets"
    );

    const eosio::time_point_sec now = now_sec();

    // QRNG-06: Scope `pendbeacons` by `caller.value` so third parties cannot squat `context_id`
    pendbeacons_table pendbeacons(get_self(), caller.value);
    auto existing_pb = pendbeacons.find(context_id);
    if (existing_pb != pendbeacons.end()) {
        const bool stale_pb =
            existing_pb->drawn ||
            (now.sec_since_epoch() >=
             existing_pb->assigned_at.sec_since_epoch() + TICKET_AVAILABLE_TTL_SEC + BEACON_RETENTION_SEC);
        eosio::check(stale_pb, "beacon context_id already assigned for caller");
        pendbeacons.erase(existing_pb);
    }

    entropytickets_table tickets(get_self(), get_self().value);
    generators_table gens(get_self(), get_self().value);

    std::vector<eosio::name> gen_owners;
    std::vector<uint64_t>    chip_ids;
    gen_owners.reserve(ticket_ids.size());
    chip_ids.reserve(ticket_ids.size());

    for (size_t i = 0U; i < ticket_ids.size(); ++i) {
        const uint64_t tid = ticket_ids[i];
        for (size_t j = 0U; j < i; ++j) {
            eosio::check(ticket_ids[j] != tid, "duplicate ticket_id in assignbeacon");
        }
        auto t_it = tickets.find(tid);
        eosio::check(t_it != tickets.end(), "beacon ticket not found");
        eosio::check(!t_it->beacon_consumed && t_it->context_id == 0ULL, "ticket already bound or consumed");
        eosio::check(
            t_it->status == static_cast<uint8_t>(ticket_status_enum::AVAILABLE),
            "assignbeacon requires AVAILABLE tickets"
        );
        eosio::check(
            now.sec_since_epoch() <= t_it->reveal_deadline.sec_since_epoch(),
            "AVAILABLE ticket expired before beacon assignment"
        );
        auto g_it = gens.find(t_it->generator_account.value);
        eosio::check(g_it != gens.end() && !g_it->quarantined, "quarantined or unknown generator ticket rejected");

        for (size_t j = 0U; j < gen_owners.size(); ++j) {
            eosio::check(
                gen_owners[j] != t_it->generator_account,
                "duplicate generator_account in assignbeacon: tickets must come from distinct generator owners"
            );
            eosio::check(
                chip_ids[j] != t_it->chip_id,
                "duplicate chip_id in assignbeacon: tickets must come from distinct QCicada chips"
            );
        }
        gen_owners.push_back(t_it->generator_account);
        chip_ids.push_back(t_it->chip_id);
    }

    // QRNG-06 Deterministic Ticket Selection: `ticket_ids` MUST equal the K oldest unexpired AVAILABLE
    // tickets from distinct non-quarantined generators in strictly ascending `ticket_id` order!
    {
        auto by_st = tickets.get_index<"bystatus"_n>();
        const uint8_t avail_st = static_cast<uint8_t>(ticket_status_enum::AVAILABLE);
        std::vector<uint64_t>    canonical_tids;
        std::vector<eosio::name> canonical_gens;
        std::vector<uint64_t>    canonical_chips;
        canonical_tids.reserve(ticket_ids.size());
        canonical_gens.reserve(ticket_ids.size());
        canonical_chips.reserve(ticket_ids.size());

        // QRNG-08: expired-never-bound AVAILABLE rows can never be bound (this scan skips them),
        // revealed, or recovered — yet nothing else transitions them out of this index bucket, so
        // every one of them would be re-scanned by every future assignbeacon forever. Collect the
        // zombies this scan necessarily passes (oldest rows sort first in the bucket) and
        // transition them to EXPIRED after the scan; `prunetickets` erases unbound EXPIRED rows
        // immediately, so the bucket stays self-cleaning with zero operational dependence.
        std::vector<uint64_t> expired_zombie_ids;
        expired_zombie_ids.reserve(64U);

        for (auto it = by_st.lower_bound(static_cast<uint64_t>(avail_st));
             it != by_st.end() && it->status == avail_st && canonical_tids.size() < ticket_ids.size();
             ++it) {
            if (it->beacon_consumed || it->context_id != 0ULL) {
                continue;
            }
            if (now.sec_since_epoch() > it->reveal_deadline.sec_since_epoch()) {
                if (expired_zombie_ids.size() < 64U) {
                    expired_zombie_ids.push_back(it->ticket_id);
                }
                continue;
            }
            auto g_it = gens.find(it->generator_account.value);
            if (g_it == gens.end() || g_it->quarantined) {
                continue;
            }
            bool dup = false;
            for (size_t j = 0U; j < canonical_gens.size(); ++j) {
                if (canonical_gens[j] == it->generator_account || canonical_chips[j] == it->chip_id) {
                    dup = true;
                    break;
                }
            }
            if (dup) {
                continue;
            }
            canonical_tids.push_back(it->ticket_id);
            canonical_gens.push_back(it->generator_account);
            canonical_chips.push_back(it->chip_id);
        }
        eosio::check(
            canonical_tids == ticket_ids,
            "assignbeacon ticket_ids must match canonical oldest AVAILABLE tickets across distinct active generators"
        );

        // Post-scan zombie transition — mutation must never interleave with secondary-index
        // iteration, and re-validating each row keeps the invariant exact even if a row state
        // raced within this same transaction. same_payer: status byte only, no RAM delta.
        for (uint64_t zid : expired_zombie_ids) {
            auto z_it = tickets.find(zid);
            if (z_it != tickets.end() &&
                z_it->status == static_cast<uint8_t>(ticket_status_enum::AVAILABLE) &&
                z_it->context_id == 0ULL &&
                now.sec_since_epoch() > z_it->reveal_deadline.sec_since_epoch()) {
                tickets.modify(z_it, eosio::same_payer, [&](auto& row) {
                    row.status = static_cast<uint8_t>(ticket_status_enum::EXPIRED);
                });
            }
        }
    }

    // QRNG-06 Economic Gate: Debit `ticket_ids.size()` prepaid non-transferable utility credits from `caller`!
    debit_credits_and_accrue_fee(cfg, caller, static_cast<uint64_t>(ticket_ids.size()));
    cfg_tbl.set(cfg, get_self());

    const eosio::time_point_sec new_deadline(now.sec_since_epoch() + TICKET_AVAILABLE_TTL_SEC);
    for (uint64_t tid : ticket_ids) {
        auto t_it = tickets.find(tid);
        tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.status          = static_cast<uint8_t>(ticket_status_enum::COMMITTED);
            row.context_id      = context_id;
            row.reveal_deadline = new_deadline;
        });
    }

    pendbeacons.emplace(caller, [&](auto& row) {
        row.context_id  = context_id;
        row.caller      = caller;
        row.ticket_ids  = ticket_ids;
        row.context_32b = context_32b;
        row.assigned_at = now;
        row.drawn       = false;
    });
}

void qrandom_paradice_contract::drawbeacon(
    eosio::name           caller,
    uint64_t              context_id,
    std::vector<uint64_t> ticket_ids,
    eosio::checksum256    context_32b
) {
    require_auth(caller);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "qrandom_paradice is paused");

    pendbeacons_table pendbeacons(get_self(), caller.value);
    auto pb_it = pendbeacons.find(context_id);
    eosio::check(
        pb_it != pendbeacons.end() && !pb_it->drawn,
        "beacon context_id must be pre-assigned via assignbeacon before drawbeacon"
    );
    eosio::check(pb_it->caller == caller, "drawbeacon caller mismatch with assignbeacon");
    eosio::check(pb_it->context_32b == context_32b, "drawbeacon context_32b mismatch with assignbeacon");
    eosio::check(pb_it->ticket_ids == ticket_ids, "drawbeacon ticket_ids must match assignbeacon binding");

    const size_t min_t = std::max<size_t>(MIN_BEACON_DISTINCT_TICKETS, static_cast<size_t>(cfg.threshold_t));
    eosio::check(
        ticket_ids.size() >= min_t && ticket_ids.size() <= MAX_BEACON_TICKETS,
        "drawbeacon requires at least 3 distinct generator tickets"
    );

    entropytickets_table tickets(get_self(), get_self().value);
    std::vector<eosio::name>        gen_owners;
    std::vector<uint64_t>           chip_ids;
    std::vector<eosio::checksum256> ticket_seeds_32b;
    gen_owners.reserve(ticket_ids.size());
    chip_ids.reserve(ticket_ids.size());
    ticket_seeds_32b.reserve(ticket_ids.size());

    for (size_t i = 0U; i < ticket_ids.size(); ++i) {
        const uint64_t tid = ticket_ids[i];
        for (size_t j = 0U; j < i; ++j) {
            eosio::check(ticket_ids[j] != tid, "duplicate ticket_id in drawbeacon");
        }
        auto t_it = tickets.find(tid);
        eosio::check(t_it != tickets.end(), "beacon ticket not found");
        eosio::check(!t_it->beacon_consumed, "ticket already consumed by a prior beacon");
        eosio::check(t_it->context_id == context_id, "ticket context_id mismatch with beacon");
        eosio::check(
            t_it->status == static_cast<uint8_t>(ticket_status_enum::REVEALED) ||
            t_it->status == static_cast<uint8_t>(ticket_status_enum::SLASHED_NONREVEAL),
            "beacon ticket must be REVEALED or recovered via recovticket"
        );
        eosio::check(
            t_it->revealed_ticket_32b != eosio::checksum256{},
            "beacon ticket missing 32-byte revealed/recovered entropy"
        );

        for (size_t j = 0U; j < gen_owners.size(); ++j) {
            eosio::check(
                gen_owners[j] != t_it->generator_account,
                "duplicate generator_account in drawbeacon: tickets must come from distinct generator owners"
            );
            eosio::check(
                chip_ids[j] != t_it->chip_id,
                "duplicate chip_id in drawbeacon: tickets must come from distinct QCicada chips"
            );
        }

        gen_owners.push_back(t_it->generator_account);
        chip_ids.push_back(t_it->chip_id);
        ticket_seeds_32b.push_back(t_it->revealed_ticket_32b);
    }

    for (uint64_t tid : ticket_ids) {
        auto t_it = tickets.find(tid);
        tickets.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.beacon_consumed = true;
            if (row.context_id == 0ULL) {
                row.context_id = context_id;
            }
        });
    }

    // QRNG-06: Erase `pendbeacons` row upon beacon completion (0 RAM leak)
    pendbeacons.erase(pb_it);

    const eosio::checksum256 beacon_digest = compute_qrng_beacon_v2(ticket_seeds_32b, context_32b);
    const uint64_t bid = cfg.next_beacon_id++;
    cfg_tbl.set(cfg, get_self());

    beacons_table beacons(get_self(), get_self().value);
    beacons.emplace(caller, [&](auto& row) {
        row.beacon_id          = bid;
        row.context_id         = context_id;
        row.caller             = caller;
        row.ticket_ids         = ticket_ids;
        row.generator_accounts = gen_owners;
        row.context_32b        = context_32b;
        row.beacon_digest      = beacon_digest;
        row.drawn_at           = now_sec();
    });

    evbeacon_action ev(get_self(), {get_self(), "active"_n});
    ev.send(bid, context_id, caller, ticket_ids, gen_owners, beacon_digest);
}

void qrandom_paradice_contract::distribute(uint64_t epoch_id) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(
        has_auth(cfg.verifier_account) || has_auth(cfg.admin_account),
        "distribute requires verifier_account or admin_account authority"
    );
    eosio::check(epoch_id == cfg.current_epoch_id, "unexpected epoch_id");
    eosio::check(cfg.burn_share_bps <= MAX_BURN_SHARE_BPS, "burn_share_bps exceeds 1000 bps cap");

    // Single-token native `4,SPX` mode (no `4,QRNG` stat row on `cfg.token_contract == cfg.spx_token_contract`):
    // Distribute ONLY the real escrowed `4,SPX` pool (`epoch_fee_pool_units`) with zero `QRNG_SYMBOL` actions
    // and zero unbacked `SPX` minting. Enforce Mode-2 (`STICK_ATTEST_ENCLAVE_BOUND`) provenance gate whenever
    // any Mode-2 stick exists on-chain.
    if (is_single_token_spx_mode(cfg)) {
        const int64_t pool_units = cfg.epoch_fee_pool_units;
        cfg.epoch_fee_pool_units = 0LL;
        cfg.current_epoch_id    += 1ULL;

        const uint32_t pool_share_bps = static_cast<uint32_t>(cfg.gen_share_bps) +
                                        static_cast<uint32_t>(cfg.val_share_bps);
        const int64_t gen_pool = (pool_share_bps > 0U && pool_units > 0LL)
            ? static_cast<int64_t>(
                  (static_cast<__uint128_t>(pool_units) * static_cast<__uint128_t>(cfg.gen_share_bps)) /
                  static_cast<__uint128_t>(pool_share_bps)
              )
            : 0LL;
        const int64_t val_fee_pool = pool_units - gen_pool;

        gensticks_table sticks(get_self(), get_self().value);
        bool has_mode2_stick = false;
        for (const auto& s : sticks) {
            if (s.stick_attest_mode == STICK_ATTEST_ENCLAVE_BOUND) {
                has_mode2_stick = true;
                break;
            }
        }

        auto is_reward_eligible_gen = [&](const generator_info& g) -> bool {
            if (g.quarantined || g.quality_eff_bps < QUARANTINE_THRESHOLD_BPS || g.accepted_in_epoch == 0ULL) {
                return false;
            }
            if (has_mode2_stick) {
                auto s_it = sticks.find(g.owner.value);
                if (s_it == sticks.end() || s_it->stick_attest_mode != STICK_ATTEST_ENCLAVE_BOUND) {
                    return false;
                }
            }
            return true;
        };

        generators_table gens(get_self(), get_self().value);
        __uint128_t w_sum = 0U;
        for (const auto& g : gens) {
            if (is_reward_eligible_gen(g)) {
                w_sum += static_cast<__uint128_t>(g.accepted_in_epoch) *
                         static_cast<__uint128_t>(g.quality_eff_bps);
            }
        }

        int64_t gen_distributed = 0LL;
        for (auto g_it = gens.begin(); g_it != gens.end(); ++g_it) {
            int64_t pay_i = 0LL;
            if (w_sum > 0U && gen_pool > 0LL && is_reward_eligible_gen(*g_it)) {
                const __uint128_t wi =
                    static_cast<__uint128_t>(g_it->accepted_in_epoch) *
                    static_cast<__uint128_t>(g_it->quality_eff_bps);
                pay_i = static_cast<int64_t>((static_cast<__uint128_t>(gen_pool) * wi) / w_sum);
            }
            gens.modify(g_it, eosio::same_payer, [&](auto& row) {
                if (pay_i > 0LL) {
                    if (row.unclaimed_rewards.symbol != SPX_SYMBOL) {
                        eosio::check(
                            row.unclaimed_rewards.amount == 0LL,
                            "cannot migrate non-zero non-SPX unclaimed_rewards to SPX"
                        );
                        row.unclaimed_rewards = eosio::asset(pay_i, SPX_SYMBOL);
                    } else {
                        eosio::check(
                            pay_i <= eosio::asset::max_amount - row.unclaimed_rewards.amount,
                            "generator unclaimed_rewards overflow"
                        );
                        row.unclaimed_rewards.amount += pay_i;
                    }
                }
                row.accepted_in_epoch = 0ULL;
            });
            gen_distributed += pay_i;
        }

        validators_table vals(get_self(), get_self().value);
        uint64_t total_blocks = 0ULL;
        for (const auto& v : vals) {
            total_blocks += v.blocks_in_epoch;
        }

        int64_t val_distributed = 0LL;
        for (auto v_it = vals.begin(); v_it != vals.end(); ++v_it) {
            int64_t pay_v = 0LL;
            if (total_blocks > 0ULL && val_fee_pool > 0LL && v_it->blocks_in_epoch > 0U) {
                pay_v = static_cast<int64_t>(
                    (static_cast<__uint128_t>(val_fee_pool) * static_cast<__uint128_t>(v_it->blocks_in_epoch)) /
                    static_cast<__uint128_t>(total_blocks)
                );
            }
            vals.modify(v_it, eosio::same_payer, [&](auto& row) {
                if (pay_v > 0LL) {
                    if (row.unclaimed_rewards.symbol != SPX_SYMBOL) {
                        eosio::check(
                            row.unclaimed_rewards.amount == 0LL,
                            "cannot migrate non-zero non-SPX unclaimed_rewards to SPX"
                        );
                        row.unclaimed_rewards = eosio::asset(pay_v, SPX_SYMBOL);
                    } else {
                        eosio::check(
                            pay_v <= eosio::asset::max_amount - row.unclaimed_rewards.amount,
                            "validator unclaimed_rewards overflow"
                        );
                        row.unclaimed_rewards.amount += pay_v;
                    }
                }
                row.blocks_in_epoch = 0U;
            });
            val_distributed += pay_v;
        }

        const int64_t gen_dust      = gen_pool - gen_distributed;
        const int64_t val_dust      = (total_blocks > 0ULL) ? (val_fee_pool - val_distributed) : val_fee_pool;
        const int64_t dust_to_treas = gen_dust + val_dust;

        eosio::check(
            gen_distributed + val_distributed + dust_to_treas == pool_units,
            "single-token SPX epoch reward conservation invariant violated"
        );

        cfg_tbl.set(cfg, get_self());

        if (dust_to_treas > 0LL) {
            eosio::action(
                eosio::permission_level{get_self(), "active"_n},
                cfg.spx_token_contract,
                "transfer"_n,
                std::make_tuple(
                    get_self(),
                    cfg.treasury_account,
                    eosio::asset(dust_to_treas, SPX_SYMBOL),
                    std::string("SP8DE single-token SPX epoch dust/unclaimed allocation to treasury")
                )
            ).send();
        }
        return;
    }

    const uint32_t today = current_utc_day_index();
    if (today > cfg.current_utc_day) {
        cfg.current_utc_day  = today;
        cfg.minted_utc_today = 0LL;
    }

    // QRNG-03: Enforce BOTH R5 `daily_mint_cap_units` AND `quant.token` remaining `max_supply` headroom
    int64_t cap_budget = cfg.daily_mint_cap_units > cfg.minted_utc_today
        ? (cfg.daily_mint_cap_units - cfg.minted_utc_today)
        : 0LL;
    {
        ::external::currency_stats_table stats(cfg.token_contract, QRNG_SYMBOL.code().raw());
        auto st_it = stats.find(QRNG_SYMBOL.code().raw());
        if (st_it != stats.end() &&
            st_it->max_supply.symbol == QRNG_SYMBOL &&
            st_it->supply.symbol == QRNG_SYMBOL) {
            const int64_t rem_supply = st_it->max_supply.amount > st_it->supply.amount
                ? (st_it->max_supply.amount - st_it->supply.amount)
                : 0LL;
            cap_budget = std::min(cap_budget, rem_supply);
        }
    }

    const int64_t raw_fee_pool      = cfg.epoch_fee_pool_units;
    const int64_t distributable_fee = std::min(raw_fee_pool, cap_budget);
    cfg.epoch_fee_pool_units        = raw_fee_pool - distributable_fee;
    cfg.current_epoch_id           += 1ULL;

    const __uint128_t fee_u128  = static_cast<__uint128_t>(distributable_fee);
    const int64_t gen_pool      = static_cast<int64_t>((fee_u128 * cfg.gen_share_bps) / 10000U);
    const int64_t val_fee_pool  = static_cast<int64_t>((fee_u128 * cfg.val_share_bps) / 10000U);
    const int64_t burn_amt      = static_cast<int64_t>((fee_u128 * cfg.burn_share_bps) / 10000U);
    int64_t treasury_gross      = distributable_fee - gen_pool - val_fee_pool - burn_amt;

    const int64_t rem_after_fee = cap_budget - (distributable_fee - burn_amt);
    const int64_t val_base      = std::min(cfg.val_base_epoch_units, std::max<int64_t>(0LL, rem_after_fee));
    const int64_t total_val_pool = val_fee_pool + val_base;

    generators_table gens(get_self(), get_self().value);
    __uint128_t w_sum = 0U;
    for (const auto& g : gens) {
        if (!g.quarantined && g.quality_eff_bps >= QUARANTINE_THRESHOLD_BPS && g.accepted_in_epoch > 0ULL) {
            w_sum += static_cast<__uint128_t>(g.accepted_in_epoch) *
                     static_cast<__uint128_t>(g.quality_eff_bps);
        }
    }

    int64_t gen_distributed = 0LL;
    for (auto g_it = gens.begin(); g_it != gens.end(); ++g_it) {
        int64_t pay_i = 0LL;
        if (w_sum > 0U && gen_pool > 0LL &&
            !g_it->quarantined && g_it->quality_eff_bps >= QUARANTINE_THRESHOLD_BPS &&
            g_it->accepted_in_epoch > 0ULL) {
            const __uint128_t wi =
                static_cast<__uint128_t>(g_it->accepted_in_epoch) *
                static_cast<__uint128_t>(g_it->quality_eff_bps);
            pay_i = static_cast<int64_t>((static_cast<__uint128_t>(gen_pool) * wi) / w_sum);
        }
        gens.modify(g_it, eosio::same_payer, [&](auto& row) {
            row.unclaimed_rewards.amount += pay_i;
            row.accepted_in_epoch         = 0ULL;
        });
        gen_distributed += pay_i;
    }

    validators_table vals(get_self(), get_self().value);
    uint64_t total_blocks = 0ULL;
    for (const auto& v : vals) {
        total_blocks += v.blocks_in_epoch;
    }

    int64_t val_distributed = 0LL;
    for (auto v_it = vals.begin(); v_it != vals.end(); ++v_it) {
        int64_t pay_v = 0LL;
        if (total_blocks > 0ULL && total_val_pool > 0LL && v_it->blocks_in_epoch > 0U) {
            pay_v = static_cast<int64_t>(
                (static_cast<__uint128_t>(total_val_pool) * static_cast<__uint128_t>(v_it->blocks_in_epoch)) /
                static_cast<__uint128_t>(total_blocks)
            );
        }
        vals.modify(v_it, eosio::same_payer, [&](auto& row) {
            row.unclaimed_rewards.amount += pay_v;
            row.blocks_in_epoch           = 0U;
        });
        val_distributed += pay_v;
    }

    const int64_t gen_dust = gen_pool - gen_distributed;
    const int64_t val_dust = (total_blocks > 0ULL) ? (total_val_pool - val_distributed) : val_fee_pool;
    const int64_t effective_val_base_used = (total_blocks > 0ULL) ? val_base : 0LL;
    treasury_gross += gen_dust + val_dust;

    eosio::check(
        gen_distributed + val_distributed + treasury_gross + burn_amt == distributable_fee + effective_val_base_used,
        "R2+R4 epoch reward conservation invariant violated"
    );

    const int64_t mech_c_burn = static_cast<int64_t>(
        (static_cast<__uint128_t>(treasury_gross) * static_cast<__uint128_t>(cfg.mech_c_burn_bps)) / 10000ULL
    );
    const int64_t treasury_net = treasury_gross - mech_c_burn;

    const int64_t gross_issue = gen_distributed + val_distributed + treasury_gross;
    eosio::check(gross_issue <= cap_budget, "gross QRNG issue exceeds daily mint cap or max_supply headroom");

    cfg.minted_utc_today        += gross_issue;
    cfg.cumulative_burned_units += burn_amt + mech_c_burn;
    cfg.mech_c_burned_units     += mech_c_burn;
    cfg_tbl.set(cfg, get_self());

    if (gross_issue > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "issue"_n,
            std::make_tuple(
                get_self(),
                eosio::asset(gross_issue, QRNG_SYMBOL),
                std::string("SP8DE Paradice R1-R7 QRNG epoch settlement")
            )
        ).send();
    }
    if (mech_c_burn > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "retire"_n,
            std::make_tuple(
                eosio::asset(mech_c_burn, QRNG_SYMBOL),
                std::string("Mechanism C 50% treasury QRNG protocol burn")
            )
        ).send();
    }
    if (treasury_net > 0LL) {
        eosio::action(
            eosio::permission_level{get_self(), "active"_n},
            cfg.token_contract,
            "transfer"_n,
            std::make_tuple(
                get_self(),
                cfg.treasury_account,
                eosio::asset(treasury_net, QRNG_SYMBOL),
                std::string("Net 10% treasury QRNG allocation post-Mechanism C")
            )
        ).send();
    }
}

void qrandom_paradice_contract::claimreward(eosio::name actor) {
    require_auth(actor);

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "qrandom_paradice not initialized");
    const auto cfg = cfg_tbl.get();

    int64_t       payout_units = 0LL;
    eosio::symbol reward_sym   = {};
    bool          has_reward   = false;

    generators_table gens(get_self(), get_self().value);
    auto g_it = gens.find(actor.value);
    if (g_it != gens.end() && g_it->unclaimed_rewards.amount > 0LL) {
        eosio::check(g_it->unclaimed_rewards.is_valid(), "invalid generator unclaimed_rewards asset");
        reward_sym   = g_it->unclaimed_rewards.symbol;
        payout_units = g_it->unclaimed_rewards.amount;
        has_reward   = true;
        gens.modify(g_it, eosio::same_payer, [&](auto& row) {
            row.unclaimed_rewards.amount = 0LL;
        });
    }

    validators_table vals(get_self(), get_self().value);
    auto v_it = vals.find(actor.value);
    if (v_it != vals.end() && v_it->unclaimed_rewards.amount > 0LL) {
        eosio::check(v_it->unclaimed_rewards.is_valid(), "invalid validator unclaimed_rewards asset");
        if (has_reward) {
            eosio::check(
                v_it->unclaimed_rewards.symbol == reward_sym,
                "mixed non-zero reward symbols across generator and validator rows"
            );
        } else {
            reward_sym = v_it->unclaimed_rewards.symbol;
            has_reward = true;
        }
        eosio::check(
            v_it->unclaimed_rewards.amount <= eosio::asset::max_amount - payout_units,
            "claimreward payout overflow"
        );
        payout_units += v_it->unclaimed_rewards.amount;
        vals.modify(v_it, eosio::same_payer, [&](auto& row) {
            row.unclaimed_rewards.amount = 0LL;
        });
    }

    eosio::check(has_reward && payout_units > 0LL, "no unclaimed rewards");

    const bool is_spx = (reward_sym == SPX_SYMBOL);
    eosio::check(
        is_spx || reward_sym == QRNG_SYMBOL,
        "unsupported unclaimed reward symbol"
    );
    const eosio::name target_token_contract = is_spx ? cfg.spx_token_contract : cfg.token_contract;

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        target_token_contract,
        "transfer"_n,
        std::make_tuple(
            get_self(),
            actor,
            eosio::asset(payout_units, reward_sym),
            std::string(is_spx
                ? "SP8DE Paradice SPX reward claim"
                : "SP8DE Paradice QRNG reward claim")
        )
    ).send();
}

void qrandom_paradice_contract::evdraw5(
    eosio::name           consumer,
    uint64_t              context_id,
    std::vector<uint16_t> values,
    eosio::asset          fee_charged
) {
    require_auth(get_self());
    (void)consumer;
    (void)context_id;
    (void)values;
    (void)fee_charged;
}

void qrandom_paradice_contract::evbeacon(
    uint64_t                 beacon_id,
    uint64_t                 context_id,
    eosio::name              caller,
    std::vector<uint64_t>    ticket_ids,
    std::vector<eosio::name> generator_accounts,
    eosio::checksum256       beacon_digest
) {
    require_auth(get_self());
    (void)beacon_id;
    (void)context_id;
    (void)caller;
    (void)ticket_ids;
    (void)generator_accounts;
    (void)beacon_digest;
}

} // namespace qrandom_paradice
