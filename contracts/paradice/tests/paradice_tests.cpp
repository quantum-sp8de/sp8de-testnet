// SPDX-License-Identifier: Apache-2.0
// SP8DE Paradice v2 (`paradice.app` & `qrandom_paradice`) C++17 Cryptographic,
// Contract-Integration, Solvency & Cross-Language Differential CLI Test Suite.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <paradice/eval_snark_verifier.hpp>
#include <paradice/paradice.hpp>
#include <paradice/pots.hpp>
#include <paradice/ristretto255_dleq.hpp>
#include <qrandom_paradice/qrandom_paradice.hpp>

namespace {

namespace r255 = paradice::ristretto;
namespace snk  = paradice::snark;

// ============================================================================
// Hex & Encoding Utilities
// ============================================================================
std::string to_hex(const uint8_t* data, size_t len) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2U);
    for (size_t i = 0U; i < len; ++i) {
        out.push_back(HEX[(data[i] >> 4U) & 0x0FU]);
        out.push_back(HEX[data[i] & 0x0FU]);
    }
    return out;
}

std::vector<uint8_t> from_hex(const std::string& hex_in) {
    std::string s;
    s.reserve(hex_in.size());
    for (char c : hex_in) {
        if (c != ' ' && c != '\r' && c != '\n' && c != '\t') {
            s.push_back(c);
        }
    }
    if (s == "-") {
        return {};
    }
    if ((s.size() & 1U) != 0U) {
        throw std::runtime_error("odd-length hex string");
    }
    auto nib = [](char ch) -> uint8_t {
        if (ch >= '0' && ch <= '9') return static_cast<uint8_t>(ch - '0');
        if (ch >= 'a' && ch <= 'f') return static_cast<uint8_t>(10 + (ch - 'a'));
        if (ch >= 'A' && ch <= 'F') return static_cast<uint8_t>(10 + (ch - 'A'));
        throw std::runtime_error("invalid hex digit");
    };
    std::vector<uint8_t> out(s.size() / 2U);
    for (size_t i = 0U; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>((nib(s[2U * i]) << 4U) | nib(s[2U * i + 1U]));
    }
    return out;
}

eosio::public_key make_mock_r1_pubkey(uint8_t tag_byte) {
    eosio::public_key pk{};
    pk.curve   = 1U;
    pk.data[0] = 0x02U;
    pk.data[1] = tag_byte;
    return pk;
}

eosio::signature make_mock_r1_sig(uint8_t tag_byte) {
    eosio::signature sig{};
    sig.curve    = 1U;
    sig.data[0]  = 32U; // even parity -> 0x02 in test_sdk recover_key
    sig.data[1]  = tag_byte;
    sig.data[33] = 0x01U; // strictly low-S
    return sig;
}

void write_le16_test(uint8_t* dst, uint16_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
}

// HW-03: `regdevice` Proof-of-Possession signature by the device's own P-256 key over `SP8DE_DEV_POP_V1`
eosio::signature make_dev_pop_sig(
    const char*               dev_lbl,
    const eosio::checksum256& cid,
    eosio::name               self_acct,
    eosio::name               owner,
    uint32_t                  serial,
    const eosio::public_key&  dev_pk
) {
    return eosio::test_crypto::sign_digest_from_label(
        1U, dev_lbl, std::strlen(dev_lbl),
        r255::compute_regdevice_pop_digest_v1(cid, self_acct, owner, static_cast<uint64_t>(serial), dev_pk), true
    );
}

void write_le32_test(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

void write_le64_test(uint8_t* dst, uint64_t v) noexcept {
    for (size_t i = 0U; i < 8U; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (8U * i)) & 0xFFULL);
    }
}

eosio::checksum256 make_ticket_commit_v2_test(uint64_t chip_id, uint64_t seq_num, const eosio::checksum256& c0) {
    static constexpr char TAG[] = "SP8DE_TICKET_V2";
    uint8_t buf[15U + 8U + 8U + 32U] = {0U};
    std::memcpy(buf, TAG, 15U);
    write_le64_test(buf + 15U, chip_id);
    write_le64_test(buf + 23U, seq_num);
    const auto c0_b = c0.extract_as_byte_array();
    std::memcpy(buf + 31U, c0_b.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Build canonical `96B` Chaum-Pedersen DLEQ proof matching `mental_poker.py:69-139`
std::vector<uint8_t> build_chaum_pedersen_dleq_96b_v2(
    const r255::bytes32& g1_enc,
    const r255::bytes32& y1_enc,
    const r255::bytes32& g2_enc,
    const r255::bytes32& y2_enc,
    const r255::bytes32& secret_x,
    const r255::bytes32& nonce_k,
    const uint8_t*       context = nullptr,
    size_t               context_len = 0U
) {
    r255::ristretto_point G1{}, G2{};
    eosio::check(r255::ristretto255_decode_non_identity(g1_enc.data(), G1), "decode g1");
    eosio::check(r255::ristretto255_decode_non_identity(g2_enc.data(), G2), "decode g2");
    const r255::bytes32 r1 = r255::ristretto255_encode(r255::point_scalarmult(G1, nonce_k.data()));
    const r255::bytes32 r2 = r255::ristretto255_encode(r255::point_scalarmult(G2, nonce_k.data()));

    std::vector<uint8_t> tr(6U * 32U + 4U + context_len, 0U);
    std::memcpy(tr.data() + 0U,   g1_enc.data(), 32U);
    std::memcpy(tr.data() + 32U,  y1_enc.data(), 32U);
    std::memcpy(tr.data() + 64U,  g2_enc.data(), 32U);
    std::memcpy(tr.data() + 96U,  y2_enc.data(), 32U);
    std::memcpy(tr.data() + 128U, r1.data(),     32U);
    std::memcpy(tr.data() + 160U, r2.data(),     32U);
    write_le32_test(tr.data() + 192U, static_cast<uint32_t>(context_len));
    if (context_len > 0U && context != nullptr) {
        std::memcpy(tr.data() + 196U, context, context_len);
    }

    const r255::bytes32 c_scalar = r255::hash_to_scalar("SP8DE_DLEQ_V2", 13U, tr.data(), tr.size(), true);
    const r255::bytes32 z_scalar = r255::sc_add_mod_l(nonce_k, r255::sc_mul_mod_l(c_scalar, secret_x));

    std::vector<uint8_t> proof(96U);
    std::memcpy(proof.data() + 0U,  r1.data(),       32U);
    std::memcpy(proof.data() + 32U, r2.data(),       32U);
    std::memcpy(proof.data() + 64U, z_scalar.data(), 32U);
    return proof;
}

// ============================================================================
// R2b fixture helpers: ZK-01 (`commitshufpk` + joint PK_shuf), ZK-03 (canonical 49B shuffle ctx),
// ZK-04 (chain/contract/table-bound REKEY_V2 / DECSHARE_V2 contexts) and ZK-02 hole-share gating.
// ============================================================================
using test_sig_fn = std::function<eosio::signature(uint8_t seat, const eosio::checksum256& digest)>;

test_sig_fn mock_sig_by_seat(uint8_t base_tag) {
    return [base_tag](uint8_t seat, const eosio::checksum256&) {
        return make_mock_r1_sig(static_cast<uint8_t>(base_tag + seat));
    };
}

std::vector<uint8_t> make_rekey_ctx_v2_test(
    const eosio::checksum256& cid, eosio::name self_acct, uint64_t table_id, uint64_t hand_id, uint8_t seat, uint8_t slot
) {
    std::vector<uint8_t> c(72U, 0U);
    std::memcpy(c.data(), "SP8DE_REKEY_V2", 14U);
    const auto cb = cid.extract_as_byte_array();
    std::memcpy(c.data() + 14U, cb.data(), 32U);
    write_le64_test(c.data() + 46U, self_acct.value);
    write_le64_test(c.data() + 54U, table_id);
    write_le64_test(c.data() + 62U, hand_id);
    c[70U] = seat;
    c[71U] = slot;
    return c;
}

std::vector<uint8_t> make_decshare_ctx_v2_test(
    const eosio::checksum256& cid, eosio::name self_acct, uint64_t table_id, uint64_t hand_id, uint8_t seat, uint8_t slot
) {
    std::vector<uint8_t> c(75U, 0U);
    std::memcpy(c.data(), "SP8DE_DECSHARE_V2", 17U);
    const auto cb = cid.extract_as_byte_array();
    std::memcpy(c.data() + 17U, cb.data(), 32U);
    write_le64_test(c.data() + 49U, self_acct.value);
    write_le64_test(c.data() + 57U, table_id);
    write_le64_test(c.data() + 65U, hand_id);
    c[73U] = seat;
    c[74U] = slot;
    return c;
}

std::vector<uint8_t> make_shuf_ctx_49b_test(const eosio::checksum256& cid, uint64_t table_id, uint64_t hand_id, uint8_t seat) {
    std::vector<uint8_t> c(49U, 0U);
    const auto cb = cid.extract_as_byte_array();
    std::memcpy(c.data(), cb.data(), 32U);
    write_le64_test(c.data() + 32U, table_id);
    write_le64_test(c.data() + 40U, hand_id);
    c[48U] = seat;
    return c;
}

std::vector<uint8_t> wrap_shuf_env2_test(const uint8_t* pk32, const std::vector<uint8_t>& ctx, const std::vector<uint8_t>& raw) {
    std::vector<uint8_t> env;
    static constexpr char MAGIC[14] = {'S','P','Z','K','_','S','H','U','F','_','E','N','V','2'};
    env.insert(env.end(), MAGIC, MAGIC + 14);
    env.insert(env.end(), pk32, pk32 + 32);
    env.push_back(static_cast<uint8_t>(ctx.size() & 0xFFU));
    env.push_back(static_cast<uint8_t>((ctx.size() >> 8U) & 0xFFU));
    env.insert(env.end(), ctx.begin(), ctx.end());
    env.insert(env.end(), raw.begin(), raw.end());
    return env;
}

r255::bytes32 test_shuf_sk(uint64_t table_id, uint64_t hand_id, uint8_t seat) {
    uint8_t seed[17U] = {0U};
    write_le64_test(seed, table_id);
    write_le64_test(seed + 8U, hand_id);
    seed[16U] = seat;
    return r255::hash_to_scalar("R2B_SHUF_SK", 11U, seed, sizeof(seed), true);
}

// Commits `PK_{j,0} = sk_j * G` + 64B Schnorr PoK for every dealt seat; returns the on-chain joint PK_shuf.
r255::bytes32 commit_all_shufpk_test(
    paradice::paradice_contract& con, eosio::name self_acct, uint64_t tid, uint64_t hid, const test_sig_fn& sig_for
) {
    paradice::config_singleton cfg_tbl(self_acct, self_acct.value);
    const auto cid = cfg_tbl.get().chain_id;
    paradice::poker_tables_table ptbls(self_acct, self_acct.value);
    const auto chairs = ptbls.get(tid).chairs;
    for (const auto& ch : chairs) {
        if (ch.status != 1U && ch.status != 4U) continue;
        const auto sk = test_shuf_sk(tid, hid, ch.seat_index);
        const auto pk = r255::scalarmult_base_bytes(sk.data());
        const auto pok = r255::prove_shufpk_pok_64b(cid, tid, hid, ch.seat_index, sk.data(), pk.data(), nullptr);
        const std::vector<uint8_t> pk_v(pk.begin(), pk.end());
        const auto dig = r255::compute_commitshufpk_sig_digest_v2(cid, self_acct, tid, hid, ch.seat_index, pk_v, pok);
        con.commitshufpk(ch.player, tid, hid, pk_v, pok, sig_for(ch.seat_index, dig));
    }
    paradice::decks_table dks(self_acct, self_acct.value);
    const auto jv = dks.get(hid).joint_pk_shuf_32b;
    eosio::check(jv.size() == 32U, "fixture: joint_pk_shuf_32b must be locked after all commitshufpk");
    r255::bytes32 out{};
    std::memcpy(out.data(), jv.data(), 32U);
    return out;
}

// `C1 = r*G`, `C2 = M_i + r*PK_joint` (deck encrypted under the committed joint shuffle key).
std::vector<std::vector<uint8_t>> make_joint_encrypted_cards_test(uint8_t dsize, const r255::bytes32& joint_pk, uint64_t r_u64) {
    const auto r_sc = r255::u64_to_scalar_le(r_u64);
    const auto c1   = r255::scalarmult_base_bytes(r_sc.data());
    r255::ristretto_point jpk{};
    eosio::check(r255::ristretto255_decode_non_identity(joint_pk.data(), jpk), "fixture: decode joint pk");
    const auto mask = r255::point_scalarmult(jpk, r_sc.data());
    std::vector<std::vector<uint8_t>> out(dsize, std::vector<uint8_t>(64U, 0U));
    for (uint8_t i = 0U; i < dsize; ++i) {
        const auto c2 = r255::ristretto255_encode(r255::point_add(r255::hash_card_to_ristretto255_point(i), mask));
        std::memcpy(out[i].data(), c1.data(), 32U);
        std::memcpy(out[i].data() + 32U, c2.data(), 32U);
    }
    return out;
}

struct rekey_batch_test {
    std::vector<std::vector<uint8_t>> pks;
    std::vector<std::vector<uint8_t>> offs;
    std::vector<uint8_t>              batch;
    eosio::checksum256                hash{};
};

// ZK-01/04: `32B PK_{j,0} || 96B DLEQ(G, PK_{j,s}-PK_{j,0}, C1_s, W_{j,s})` per slot with `SP8DE_REKEY_V2` 72B context.
rekey_batch_test build_rekey_batch_test(
    const eosio::checksum256& cid, eosio::name self_acct, uint64_t tid, uint64_t hid, uint8_t seat,
    const std::vector<std::vector<uint8_t>>& deck, const std::function<r255::bytes32(uint8_t)>& x_for_slot
) {
    rekey_batch_test out;
    const auto x0  = test_shuf_sk(tid, hid, seat);
    const auto pk0 = r255::scalarmult_base_bytes(x0.data());
    out.batch.insert(out.batch.end(), pk0.begin(), pk0.end());
    const r255::bytes32 zero_sc{};
    for (size_t i = 0U; i < deck.size(); ++i) {
        const uint8_t sl = static_cast<uint8_t>(i);
        const auto x_s   = x_for_slot(sl);
        const auto pk_s  = r255::scalarmult_base_bytes(x_s.data());
        const auto dx    = r255::sc_sub_mod_l(x_s, x0);
        r255::ristretto_point c1_pt{}, pks_pt{}, pk0_pt{};
        eosio::check(r255::ristretto255_decode(deck[i].data(), c1_pt), "fixture: decode C1");
        eosio::check(r255::ristretto255_decode_non_identity(pk_s.data(), pks_pt), "fixture: decode pk_s");
        eosio::check(r255::ristretto255_decode_non_identity(pk0.data(), pk0_pt), "fixture: decode pk0");
        const auto w_s   = r255::ristretto255_encode(r255::point_scalarmult(c1_pt, dx.data()));
        const auto dpk   = r255::ristretto255_encode(r255::point_sub(pks_pt, pk0_pt));
        r255::bytes32 c1b{};
        std::memcpy(c1b.data(), deck[i].data(), 32U);
        uint8_t kseed[18U] = {0U};
        write_le64_test(kseed, tid);
        write_le64_test(kseed + 8U, hid);
        kseed[16U] = seat;
        kseed[17U] = sl;
        const auto k_s = r255::hash_to_scalar("R2B_RK_K", 8U, kseed, sizeof(kseed), true);
        const auto ctx = make_rekey_ctx_v2_test(cid, self_acct, tid, hid, seat, sl);
        const auto prf = build_chaum_pedersen_dleq_96b_v2(r255::G_RISTRETTO_BYTES, dpk, c1b, w_s, dx, k_s, ctx.data(), ctx.size());
        out.pks.emplace_back(pk_s.begin(), pk_s.end());
        out.offs.emplace_back(w_s.begin(), w_s.end());
        out.batch.insert(out.batch.end(), prf.begin(), prf.end());
        (void)zero_sc;
    }
    out.hash = eosio::sha256(reinterpret_cast<const char*>(out.batch.data()), static_cast<uint32_t>(out.batch.size()));
    return out;
}

// ZK-04: `D = x*C1` + `SP8DE_DECSHARE_V2` (75B ctx) 96B DLEQ(G, PK_slot, C1, D)
std::pair<std::vector<uint8_t>, std::vector<uint8_t>> build_decshare_test(
    const eosio::checksum256& cid, eosio::name self_acct, uint64_t tid, uint64_t hid, uint8_t seat, uint8_t slot,
    const r255::bytes32& x, const uint8_t* c1_32b
) {
    r255::ristretto_point c1_pt{};
    eosio::check(r255::ristretto255_decode(c1_32b, c1_pt), "fixture: decode decshare C1");
    const auto sh = r255::ristretto255_encode(r255::point_scalarmult(c1_pt, x.data()));
    const auto pk = r255::scalarmult_base_bytes(x.data());
    r255::bytes32 c1b{};
    std::memcpy(c1b.data(), c1_32b, 32U);
    uint8_t kseed[18U] = {0U};
    write_le64_test(kseed, tid);
    write_le64_test(kseed + 8U, hid);
    kseed[16U] = seat;
    kseed[17U] = slot;
    const auto k = r255::hash_to_scalar("R2B_DS_K", 8U, kseed, sizeof(kseed), true);
    const auto ctx = make_decshare_ctx_v2_test(cid, self_acct, tid, hid, seat, slot);
    const auto prf = build_chaum_pedersen_dleq_96b_v2(r255::G_RISTRETTO_BYTES, pk, c1b, sh, x, k, ctx.data(), ctx.size());
    return {std::vector<uint8_t>(sh.begin(), sh.end()), prf};
}

// ZK-02: every dealt seat posts DLEQ-verified `submdecshare(target_type = 0)` for every PEER seat's hole slots.
void submit_all_peer_hole_shares_test(
    paradice::paradice_contract& con, eosio::name self_acct, uint64_t tid, uint64_t hid,
    const std::function<r255::bytes32(uint8_t seat, uint8_t slot)>& x_for, const test_sig_fn& sig_for,
    const std::string& tag
) {
    paradice::config_singleton cfg_tbl(self_acct, self_acct.value);
    const auto cid = cfg_tbl.get().chain_id;
    paradice::poker_tables_table ptbls(self_acct, self_acct.value);
    paradice::decks_table dks(self_acct, self_acct.value);
    const auto t0 = ptbls.get(tid);
    const auto dk = dks.get(hid);
    std::vector<uint8_t> dealt;
    for (size_t s = 0U; s < t0.chairs.size(); ++s) {
        if (((dk.rekey_done_mask >> s) & 1U) != 0U) dealt.push_back(static_cast<uint8_t>(s));
    }
    const size_t hps = dealt.empty() ? 0U : dk.hole_slot_assignments.size() / dealt.size();
    for (uint8_t peer : dealt) {
        std::vector<uint8_t> slots;
        for (size_t ord = 0U; ord < dealt.size(); ++ord) {
            if (dealt[ord] == peer) continue;
            for (size_t h = 0U; h < hps; ++h) slots.push_back(dk.hole_slot_assignments[ord * hps + h]);
        }
        std::vector<std::vector<uint8_t>> shs, prfs;
        for (uint8_t sl : slots) {
            const auto sp = build_decshare_test(cid, self_acct, tid, hid, peer, sl, x_for(peer, sl), dk.encrypted_cards[sl].data());
            shs.push_back(sp.first);
            prfs.push_back(sp.second);
        }
        const auto tcur = ptbls.get(tid);
        const std::string nn = tag + "_hole_" + std::to_string(peer);
        con.submdecshare(tcur.chairs[peer].player, tid, hid, tcur.state_seq + 1U, tcur.prev_state_hash, 0U, slots, shs, prfs,
                         false, eosio::sha256(nn.c_str(), static_cast<uint32_t>(nn.size())), sig_for(peer, eosio::checksum256{}));
    }
}

eosio::checksum256 compute_fold_payload_digest_test(
    const std::vector<uint8_t>&              fold_slots,
    const std::vector<std::vector<uint8_t>>& fold_scalars
) {
    if (fold_slots.empty() && fold_scalars.empty()) {
        return eosio::checksum256{};
    }
    std::vector<uint8_t> buf;
    buf.reserve(fold_slots.size() + fold_scalars.size() * 32U);
    buf.insert(buf.end(), fold_slots.begin(), fold_slots.end());
    for (const auto& sc : fold_scalars) {
        buf.insert(buf.end(), sc.begin(), sc.end());
    }
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

std::vector<uint8_t> xor_tv_cipher_stream_test(
    const uint8_t*              shared_secret_32b,
    uint64_t                    hand_id,
    uint8_t                     seat_index,
    const std::vector<uint8_t>& input_bytes
) {
    static constexpr char TAG[24] = {
        'S','P','8','D','E','_','T','V','C','I','P','H','E','R','_','S','T','R','E','A','M','_','V','1'
    };
    std::vector<uint8_t> out(input_bytes.size(), 0U);
    uint8_t pre[24U + 32U + 8U + 1U + 4U] = {0U};
    std::memcpy(pre + 0U,  TAG,               24U);
    std::memcpy(pre + 24U, shared_secret_32b, 32U);
    write_le64_test(pre + 56U, hand_id);
    pre[64U] = seat_index;
    size_t pos = 0U;
    uint32_t block_idx = 0U;
    while (pos < input_bytes.size()) {
        write_le32_test(pre + 65U, block_idx++);
        const auto ks = eosio::sha256(reinterpret_cast<const char*>(pre), sizeof(pre)).extract_as_byte_array();
        const size_t chunk = std::min<size_t>(32U, input_bytes.size() - pos);
        for (size_t k = 0U; k < chunk; ++k) {
            out[pos + k] = static_cast<uint8_t>(input_bytes[pos + k] ^ ks[k]);
        }
        pos += chunk;
    }
    return out;
}

struct tv_committee_fixture_test {
    r255::bytes32              s0{};
    r255::bytes32              committee_pk{};
    std::vector<uint64_t>      guardian_ids{};
    std::vector<r255::bytes32> guardian_sks{};

    std::pair<eosio::checksum256, std::vector<uint8_t>> encrypt_seat_tv_cipher(
        uint64_t                                 hand_id,
        uint8_t                                  seat_index,
        uint64_t                                 r_ephem_u64,
        const std::vector<uint8_t>&              cards,
        const std::vector<uint8_t>&              salt32,
        const std::vector<std::vector<uint8_t>>& scalars
    ) const {
        eosio::check(salt32.size() == 32U && cards.size() == scalars.size(), "tv_fixture: bad plaintext sizes");
        const auto r_sc = r255::u64_to_scalar_le(r_ephem_u64);
        const auto epk_b = r255::scalarmult_base_bytes(r_sc.data());
        r255::ristretto_point cpk_pt{};
        eosio::check(r255::ristretto255_decode_non_identity(committee_pk.data(), cpk_pt), "tv_fixture: decode cpk");
        const auto shared_s = r255::ristretto255_encode(r255::point_scalarmult(cpk_pt, r_sc.data()));
        std::vector<uint8_t> pt;
        pt.insert(pt.end(), cards.begin(), cards.end());
        pt.insert(pt.end(), salt32.begin(), salt32.end());
        for (const auto& sc : scalars) {
            eosio::check(sc.size() == 32U, "tv_fixture: scalar != 32B");
            pt.insert(pt.end(), sc.begin(), sc.end());
        }
        std::array<uint8_t, 32> epk_arr{};
        std::memcpy(epk_arr.data(), epk_b.data(), 32U);
        return {eosio::checksum256(epk_arr), xor_tv_cipher_stream_test(shared_s.data(), hand_id, seat_index, pt)};
    }

    std::vector<paradice::decrypt_share_record> make_guardian_tv_shares_for_seat_ord(
        uint8_t seat_ord, const eosio::checksum256& tv_ephem_pk
    ) const {
        const auto epk_arr = tv_ephem_pk.extract_as_byte_array();
        r255::ristretto_point epk_pt{};
        eosio::check(r255::ristretto255_decode_non_identity(epk_arr.data(), epk_pt), "tv_fixture: decode epk");
        std::vector<paradice::decrypt_share_record> out;
        for (size_t i = 0U; i < guardian_ids.size(); ++i) {
            const auto sh_b = r255::ristretto255_encode(r255::point_scalarmult(epk_pt, guardian_sks[i].data()));
            paradice::decrypt_share_record ds{};
            ds.seat_index   = 255U;
            ds.guardian_id  = guardian_ids[i];
            ds.card_slot    = seat_ord;
            ds.share_point.assign(sh_b.begin(), sh_b.end());
            ds.for_arena_tv = true;
            out.push_back(ds);
        }
        return out;
    }
};

tv_committee_fixture_test seed_tv_committee_test(eosio::name self_acct, uint8_t threshold_t = 2U, uint8_t num_guardians = 3U) {
    eosio::check(threshold_t >= 2U && num_guardians >= threshold_t, "tv_fixture: invalid threshold");
    std::vector<r255::bytes32> coeffs(threshold_t);
    for (uint8_t k = 0U; k < threshold_t; ++k) {
        coeffs[k] = r255::hash_to_scalar("R2_TV_COEFF", 11U, &k, 1U, true);
    }
    tv_committee_fixture_test fx{};
    fx.s0           = coeffs[0U];
    fx.committee_pk = r255::scalarmult_base_bytes(fx.s0.data());

    paradice::config_singleton cfg_tbl(self_acct, self_acct.value);
    auto cfg = cfg_tbl.get_or_default(paradice::paradice_config{});
    cfg.tv_threshold_t = threshold_t;
    cfg.tv_committee_pk.assign(fx.committee_pk.begin(), fx.committee_pk.end());
    cfg_tbl.set(cfg, self_acct);

    paradice::tv_guardians_table guards(self_acct, self_acct.value);
    for (uint8_t g = 1U; g <= num_guardians; ++g) {
        const uint64_t gid = static_cast<uint64_t>(g);
        const auto xs = r255::u64_to_scalar_le(gid);
        r255::bytes32 y = coeffs[threshold_t - 1U];
        for (size_t rev = threshold_t - 1U; rev > 0U; --rev) {
            y = r255::sc_add_mod_l(r255::sc_mul_mod_l(y, xs), coeffs[rev - 1U]);
        }
        const auto gpk_b = r255::scalarmult_base_bytes(y.data());
        std::array<uint8_t, 32> gpk_arr{};
        std::memcpy(gpk_arr.data(), gpk_b.data(), 32U);
        auto it = guards.find(gid);
        if (it == guards.end()) {
            guards.emplace(self_acct, [&](auto& r) {
                r.guardian_id           = gid;
                r.owner_account         = eosio::name("tvguard." + std::to_string(g));
                r.guardian_pubkey       = make_mock_r1_pubkey(static_cast<uint8_t>(0x80U + g));
                r.guardian_ristretto_pk = eosio::checksum256(gpk_arr);
                r.bond_spx              = 600000000LL;
                r.status                = 0U;
            });
        } else {
            guards.modify(it, self_acct, [&](auto& r) {
                r.guardian_ristretto_pk = eosio::checksum256(gpk_arr);
                r.bond_spx              = 600000000LL;
                r.status                = 0U;
            });
        }
        fx.guardian_ids.push_back(gid);
        fx.guardian_sks.push_back(y);
    }
    return fx;
}

// ============================================================================
// Unit Tests 1..7 (Native C++17 Crypto, Solvency & Contract Integration)
// ============================================================================

void test_side_pot_conservation_and_colosseum_split() {
    std::vector<paradice::pots::commitment_entry> commits = {
        {0U, 100000LL, false},
        {1U, 300000LL, false},
        {2U, 500000LL, false},
        {3U, 50000LL,  true},
    };
    const auto refund = paradice::pots::refund_uncalled_excess(commits);
    eosio::check((refund.amount_spx == 200000LL), "refund.amount_spx == 200000LL");
    eosio::check((refund.seat_index == 2U), "refund.seat_index == 2U");

    const auto pots = paradice::pots::build_side_pots(commits);
    int64_t sliced_sum = 0LL;
    for (const auto& p : pots) {
        sliced_sum += p.amount_spx;
    }
    eosio::check((sliced_sum + refund.amount_spx == 950000LL), "sliced_sum + refund.amount_spx == 950000LL");
}

void test_quarter_kelly_and_15bps_dice_levy_bounds() {
    const uint64_t avail_spx      = 500000000ULL;
    const uint64_t kelly_frac_bps = 2500ULL;
    const uint64_t edge_bps       = 100ULL;
    const uint64_t o_max_e4       = 10000ULL;
    const uint64_t sigma_g2_e4    = 9999ULL;

    const __uint128_t num      = static_cast<__uint128_t>(avail_spx) * kelly_frac_bps * edge_bps;
    const uint64_t max_var     = static_cast<uint64_t>(num / (10000ULL * sigma_g2_e4));
    const uint64_t max_liab_st = static_cast<uint64_t>(num / (10000ULL * o_max_e4));
    const uint64_t liab_budget = static_cast<uint64_t>((static_cast<__uint128_t>(avail_spx) * 25ULL) / 10000ULL);
    eosio::check((max_var >= max_liab_st), "max_var >= max_liab_st");
    eosio::check((liab_budget == 1250000ULL), "liab_budget == 1250000ULL");

    uint64_t cand = (liab_budget * 10000ULL) / (20000ULL - 9985ULL);
    while (cand > 0ULL) {
        const uint64_t net_st = (cand * 9985ULL) / 10000ULL;
        const uint64_t pay    = (net_st * 20000ULL) / 10000ULL;
        if (pay - net_st <= liab_budget) break;
        --cand;
    }
    eosio::check((cand == 1248127ULL), "cand == 1248127ULL");
}

void test_anti_throw_and_50_30_20_conservation() {
    const int64_t c_first = 15000000LL;
    const int64_t b_tvl   = 85000000LL;
    eosio::check((static_cast<__uint128_t>(c_first) * 10000ULL >= 1500ULL * static_cast<__uint128_t>(c_first + b_tvl)), "static_cast<__uint128_t>(c_first) * 10000ULL >= 1500ULL * static_cast<__uint1...");

    const int64_t seized      = 1234567LL;
    const int64_t victim_loss = 234567LL;
    const int64_t victim_paid = (seized < victim_loss) ? seized : victim_loss;
    const int64_t excess      = seized - victim_paid;
    const int64_t jp_share    = (excess * 5000LL) / 10000LL;
    const int64_t burn_share  = (excess * 3000LL) / 10000LL;
    const int64_t bounty      = excess - jp_share - burn_share;
    eosio::check((victim_paid + jp_share + burn_share + bounty == seized), "victim_paid + jp_share + burn_share + bounty == seized");
}

void test_sha512_elligator_pedersen_and_card_parity() {
    // 1. FIPS 180-4 SHA-512("abc")
    const auto h_abc = r255::sha512_64b(reinterpret_cast<const uint8_t*>("abc"), 3U);
    eosio::check((to_hex(h_abc.data(), 64U) ==
           "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
           "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"), "to_hex(h_abc.data(), 64U) == \"ddaf35a193617abacc417349ae20413112e6fa4e89a97e...");

    // 2. Exact RFC 9496 Elligator-2 Pedersen H matching `ristretto255.py`
    const auto h_bytes = r255::pedersen_h_bytes();
    eosio::check((to_hex(h_bytes.data(), 32U) ==
           "7254891d1bf662235e4c39f4f00a5ea1db6251ca785a905784066c6eaa69da78"), "to_hex(h_bytes.data(), 32U) == \"7254891d1bf662235e4c39f4f00a5ea1db6251ca785a...");

    // 3. Exact `SP8DE_CARD_V2` card embeddings matching `ristretto255.py:544-546`
    const auto c0 = r255::hash_card_to_ristretto255(0U);
    const auto c51 = r255::hash_card_to_ristretto255(51U);
    eosio::check((to_hex(c0.data(), 32U) ==
           "00ae6481c637801fece80a701fa0486030738830795ffe48a9d805a6a8689d6a"), "to_hex(c0.data(), 32U) == \"00ae6481c637801fece80a701fa0486030738830795ffe48a...");
    eosio::check((to_hex(c51.data(), 32U) ==
           "9049469f146b1c6c6f3c912c613c26a46513a8939a580433e58df670b19fb720"), "to_hex(c51.data(), 32U) == \"9049469f146b1c6c6f3c912c613c26a46513a8939a580433...");

    std::vector<r255::bytes32> seen;
    for (uint8_t cid = 0U; cid < 52U; ++cid) {
        const auto enc = r255::hash_card_to_ristretto255(cid);
        r255::ristretto_point pt{};
        eosio::check((r255::ristretto255_decode_non_identity(enc.data(), pt)), "r255::ristretto255_decode_non_identity(enc.data(), pt)");
        eosio::check((std::find(seen.begin(), seen.end(), enc) == seen.end()), "std::find(seen.begin(), seen.end(), enc) == seen.end()");
        seen.push_back(enc);
    }
}

void test_ristretto_dleq_and_hardened_266b_step() {
    const r255::bytes32 sk_agg = r255::u64_to_scalar_le(424242ULL);
    const r255::bytes32 pk_agg = r255::scalarmult_base_bytes(sk_agg.data());

    const r255::bytes32 r_init  = r255::u64_to_scalar_le(11111ULL);
    const r255::bytes32 c1_in   = r255::scalarmult_base_bytes(r_init.data());
    r255::ristretto_point pk_pt{}, m_card{};
    eosio::check((r255::ristretto255_decode_non_identity(pk_agg.data(), pk_pt)), "r255::ristretto255_decode_non_identity(pk_agg.data(), pk_pt)");
    m_card = r255::hash_card_to_ristretto255_point(17U);
    const r255::bytes32 c2_in  = r255::ristretto255_encode(
        r255::point_add(m_card, r255::point_scalarmult(pk_pt, r_init.data()))
    );

    const r255::bytes32 r_remask = r255::u64_to_scalar_le(987654321ULL);
    const r255::bytes32 dr_c1    = r255::scalarmult_base_bytes(r_remask.data());
    const r255::bytes32 dr_c2    = r255::ristretto255_encode(r255::point_scalarmult(pk_pt, r_remask.data()));

    r255::ristretto_point c1_in_pt{}, c2_in_pt{}, dr1_pt{}, dr2_pt{};
    eosio::check((r255::ristretto255_decode(c1_in.data(), c1_in_pt)), "r255::ristretto255_decode(c1_in.data(), c1_in_pt)");
    eosio::check((r255::ristretto255_decode_non_identity(c2_in.data(), c2_in_pt)), "r255::ristretto255_decode_non_identity(c2_in.data(), c2_in_pt)");
    eosio::check((r255::ristretto255_decode_non_identity(dr_c1.data(), dr1_pt)), "r255::ristretto255_decode_non_identity(dr_c1.data(), dr1_pt)");
    eosio::check((r255::ristretto255_decode_non_identity(dr_c2.data(), dr2_pt)), "r255::ristretto255_decode_non_identity(dr_c2.data(), dr2_pt)");

    const r255::bytes32 c1_out = r255::ristretto255_encode(r255::point_add(c1_in_pt, dr1_pt));
    const r255::bytes32 c2_out = r255::ristretto255_encode(r255::point_add(c2_in_pt, dr2_pt));

    const r255::bytes32 nonce_k = r255::u64_to_scalar_le(7777777ULL);
    const auto dleq_96b = build_chaum_pedersen_dleq_96b_v2(
        r255::G_RISTRETTO_BYTES, dr_c1, pk_agg, dr_c2, r_remask, nonce_k
    );
    eosio::check((r255::verify_chaum_pedersen_dleq_96b(
        r255::G_RISTRETTO_BYTES.data(), dr_c1.data(), pk_agg.data(), dr_c2.data(), dleq_96b, nullptr, 0U
    )), "r255::verify_chaum_pedersen_dleq_96b( r255::G_RISTRETTO_BYTES.data(), dr_c1.d...");

    // Context-bound DLEQ rejects mismatched context
    const uint8_t ctx_a[4] = {'C', 'T', 'X', '1'};
    const uint8_t ctx_b[4] = {'C', 'T', 'X', '2'};
    const auto dleq_ctx = build_chaum_pedersen_dleq_96b_v2(
        r255::G_RISTRETTO_BYTES, dr_c1, pk_agg, dr_c2, r_remask, nonce_k, ctx_a, 4U
    );
    eosio::check((r255::verify_chaum_pedersen_dleq_96b(
        r255::G_RISTRETTO_BYTES.data(), dr_c1.data(), pk_agg.data(), dr_c2.data(), dleq_ctx, ctx_a, 4U
    )), "r255::verify_chaum_pedersen_dleq_96b( r255::G_RISTRETTO_BYTES.data(), dr_c1.d...");
    eosio::check((!r255::verify_chaum_pedersen_dleq_96b(
        r255::G_RISTRETTO_BYTES.data(), dr_c1.data(), pk_agg.data(), dr_c2.data(), dleq_ctx, ctx_b, 4U
    )), "!r255::verify_chaum_pedersen_dleq_96b( r255::G_RISTRETTO_BYTES.data(), dr_c1....");

    std::vector<uint8_t> step_266b(266U, 0U);
    std::memcpy(step_266b.data(), "SP8DSHF2", 8U);
    step_266b[8U] = 3U;
    step_266b[9U] = 41U;
    std::memcpy(step_266b.data() + 10U,  pk_agg.data(),   32U);
    std::memcpy(step_266b.data() + 42U,  c1_in.data(),    32U);
    std::memcpy(step_266b.data() + 74U,  c2_in.data(),    32U);
    std::memcpy(step_266b.data() + 106U, c1_out.data(),   32U);
    std::memcpy(step_266b.data() + 138U, c2_out.data(),   32U);
    // ZK-04: 266B step DLEQ is bound to `"SP8DSHF2_CTX" || in_slot || out_slot || C1_in || C2_in` (78B)
    uint8_t shf2_ctx_t[78U] = {0U};
    std::memcpy(shf2_ctx_t, "SP8DSHF2_CTX", 12U);
    shf2_ctx_t[12U] = 3U;
    shf2_ctx_t[13U] = 41U;
    std::memcpy(shf2_ctx_t + 14U, c1_in.data(), 32U);
    std::memcpy(shf2_ctx_t + 46U, c2_in.data(), 32U);
    const auto dleq_step_96b = build_chaum_pedersen_dleq_96b_v2(
        r255::G_RISTRETTO_BYTES, dr_c1, pk_agg, dr_c2, r_remask, nonce_k, shf2_ctx_t, sizeof(shf2_ctx_t)
    );
    std::memcpy(step_266b.data() + 170U, dleq_step_96b.data(), 96U);
    {
        // Replaying the context-free (unbound) DLEQ inside a 266B step MUST fail
        std::vector<uint8_t> unbound_step = step_266b;
        std::memcpy(unbound_step.data() + 170U, dleq_96b.data(), 96U);
        eosio::check(!r255::verify_shuffle_remask_step_dleq_266b(
            52U, unbound_step, pk_agg.data(), c1_in.data(), c2_in.data(), c1_out.data(), c2_out.data()
        ), "ZK-04: 266B step must reject DLEQ not bound to SP8DSHF2_CTX");
        // Slot-replay: same DLEQ under a different (in_slot, out_slot) MUST fail
        std::vector<uint8_t> replay_step = step_266b;
        replay_step[9U] = 40U;
        eosio::check(!r255::verify_shuffle_remask_step_dleq_266b(
            52U, replay_step, pk_agg.data(), c1_in.data(), c2_in.data(), c1_out.data(), c2_out.data()
        ), "ZK-04: 266B step must reject slot-replayed DLEQ");
    }

    const auto t0 = std::chrono::steady_clock::now();
    const bool valid_ok = r255::verify_shuffle_remask_step_dleq_266b(
        52U, step_266b, pk_agg.data(), c1_in.data(), c2_in.data(), c1_out.data(), c2_out.data()
    );
    const auto t1 = std::chrono::steady_clock::now();
    const auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count();

    eosio::check((valid_ok), "valid_ok");
    eosio::check((elapsed_us < 15000), "elapsed_us < 15000");

    // Forged card substitution MUST fail verification
    std::vector<uint8_t> forged_step = step_266b;
    std::memcpy(forged_step.data() + 138U, pk_agg.data(), 32U);
    eosio::check((!r255::verify_shuffle_remask_step_dleq_266b(
        52U, forged_step, pk_agg.data(), c1_in.data(), c2_in.data(), c1_out.data(), c2_out.data()
    )), "!r255::verify_shuffle_remask_step_dleq_266b( 52U, forged_step, pk_agg.data(),...");
}

void test_eval_snark_v2_aos_ring_real_and_forged_rejection() {
    // Board: 2c(0), 7d(21), Jc(36), Qs(43), Kd(45); Seat 0 holds As(51), Ah(50) -> Pair of Aces
    const std::vector<uint8_t> board = {0U, 21U, 36U, 43U, 45U};
    const uint8_t c0_true = 51U;
    const uint8_t c1_true = 50U;
    const std::array<uint8_t, 7> true7 = {c0_true, c1_true, board[0], board[1], board[2], board[3], board[4]};
    const uint16_t true_score = sp8depoker::eval::eval_7cards_full(true7).score;

    const r255::bytes32 x0_s0 = r255::u64_to_scalar_le(1001ULL);
    const r255::bytes32 x1_s0 = r255::u64_to_scalar_le(1002ULL);
    const r255::bytes32 x0_s1 = r255::u64_to_scalar_le(2001ULL);
    const r255::bytes32 x1_s1 = r255::u64_to_scalar_le(2002ULL);

    const r255::bytes32 pk0_s0 = r255::scalarmult_base_bytes(x0_s0.data());
    const r255::bytes32 pk1_s0 = r255::scalarmult_base_bytes(x1_s0.data());
    const r255::bytes32 r0     = r255::u64_to_scalar_le(3333ULL);
    const r255::bytes32 r1     = r255::u64_to_scalar_le(4444ULL);

    const r255::ristretto_point G = r255::basepoint();
    const r255::ristretto_point c1_pt0 = r255::point_scalarmult(G, r0.data());
    const r255::ristretto_point c1_pt1 = r255::point_scalarmult(G, r1.data());
    const r255::ristretto_point d_peer0 = r255::point_scalarmult(c1_pt0, x0_s1.data());
    const r255::ristretto_point d_peer1 = r255::point_scalarmult(c1_pt1, x1_s1.data());
    const r255::ristretto_point d_self0 = r255::point_scalarmult(c1_pt0, x0_s0.data());
    const r255::ristretto_point d_self1 = r255::point_scalarmult(c1_pt1, x1_s0.data());

    const r255::ristretto_point c2_pt0 = r255::point_add(
        r255::hash_card_to_ristretto255_point(c0_true),
        r255::point_add(d_self0, d_peer0)
    );
    const r255::ristretto_point c2_pt1 = r255::point_add(
        r255::hash_card_to_ristretto255_point(c1_true),
        r255::point_add(d_self1, d_peer1)
    );

    const r255::ristretto_point r2_pt0 = r255::point_sub(c2_pt0, d_peer0);
    const r255::ristretto_point r2_pt1 = r255::point_sub(c2_pt1, d_peer1);
    eosio::check((r255::point_equal(r255::point_sub(r2_pt0, d_self0), r255::hash_card_to_ristretto255_point(c0_true))), "r255::point_equal(r255::point_sub(r2_pt0, d_self0), r255::hash_card_to_ristre...");
    eosio::check((r255::point_equal(r255::point_sub(r2_pt1, d_self1), r255::hash_card_to_ristretto255_point(c1_true))), "r255::point_equal(r255::point_sub(r2_pt1, d_self1), r255::hash_card_to_ristre...");

    std::vector<std::vector<uint8_t>> deck(52U, std::vector<uint8_t>(64U, 0U));
    const auto c1_0_b = r255::ristretto255_encode(c1_pt0);
    const auto c2_0_b = r255::ristretto255_encode(c2_pt0);
    const auto c1_1_b = r255::ristretto255_encode(c1_pt1);
    const auto c2_1_b = r255::ristretto255_encode(c2_pt1);
    std::memcpy(deck[0U].data(), c1_0_b.data(), 32U);
    std::memcpy(deck[0U].data() + 32U, c2_0_b.data(), 32U);
    std::memcpy(deck[1U].data(), c1_1_b.data(), 32U);
    std::memcpy(deck[1U].data() + 32U, c2_1_b.data(), 32U);

    const auto d_peer0_b = r255::ristretto255_encode(d_peer0);
    const auto d_peer1_b = r255::ristretto255_encode(d_peer1);
    const std::vector<std::vector<uint8_t>> peer_s0 = {std::vector<uint8_t>(d_peer0_b.begin(), d_peer0_b.end())};
    const std::vector<std::vector<uint8_t>> peer_s1 = {std::vector<uint8_t>(d_peer1_b.begin(), d_peer1_b.end())};
    const std::vector<std::vector<uint8_t>> hole_pks = {
        std::vector<uint8_t>(pk0_s0.begin(), pk0_s0.end()),
        std::vector<uint8_t>(pk1_s0.begin(), pk1_s0.end()),
    };

    const uint64_t table_id = 7ULL;
    const uint64_t hand_id  = 42ULL;
    const uint8_t  seat_idx = 0U;
    const eosio::checksum256 eval_cid  = eosio::sha256("SP8DE_EVAL_TEST_CID", 19U);
    const eosio::name        eval_self = "paradice.app"_n;
    const eosio::checksum256 hole_commit = eosio::sha256("test_hole_commit_v2", 19U);

    // Build genuine AOS Ring proof for `true_score`
    const auto cands = snk::enumerate_candidate_nlhe_pairs_for_score(board, true_score);
    const size_t m = cands.size();
    eosio::check((m >= 2U), "m >= 2U");
    size_t true_idx = m;
    for (size_t i = 0U; i < m; ++i) {
        if (cands[i].first == c0_true && cands[i].second == c1_true) {
            true_idx = i;
            break;
        }
    }
    eosio::check((true_idx < m), "true_idx < m");

    const auto r2_0_b = r255::ristretto255_encode(r2_pt0);
    const auto r2_1_b = r255::ristretto255_encode(r2_pt1);
    const auto hc_b   = hole_commit.extract_as_byte_array();

    static constexpr size_t PREFIX_LEN = 304U;
    std::array<uint8_t, PREFIX_LEN + 4U + 128U> step_buf{};
    size_t off = 0U;
    const auto eval_cid_b = eval_cid.extract_as_byte_array();
    std::memcpy(step_buf.data() + off, snk::EVAL_V2_PROOF_MAGIC, 14U); off += 14U;
    std::memcpy(step_buf.data() + off, eval_cid_b.data(), 32U);        off += 32U;
    write_le64_test(step_buf.data() + off, eval_self.value);           off += 8U;
    write_le64_test(step_buf.data() + off, table_id);                  off += 8U;
    write_le64_test(step_buf.data() + off, hand_id);                   off += 8U;
    step_buf[off++] = seat_idx;
    step_buf[off++] = 0U;
    step_buf[off++] = 1U;
    write_le16_test(step_buf.data() + off, true_score);                off += 2U;
    std::memcpy(step_buf.data() + off, board.data(), 5U);              off += 5U;
    std::memcpy(step_buf.data() + off, pk0_s0.data(), 32U);            off += 32U;
    std::memcpy(step_buf.data() + off, pk1_s0.data(), 32U);            off += 32U;
    std::memcpy(step_buf.data() + off, c1_0_b.data(), 32U);            off += 32U;
    std::memcpy(step_buf.data() + off, r2_0_b.data(), 32U);            off += 32U;
    std::memcpy(step_buf.data() + off, c1_1_b.data(), 32U);            off += 32U;
    std::memcpy(step_buf.data() + off, r2_1_b.data(), 32U);            off += 32U;
    std::memcpy(step_buf.data() + off, hc_b.data(), 32U);              off += 32U;
    eosio::check((off == PREFIX_LEN), "off == PREFIX_LEN");

    r255::ristretto_point pk0_pt{}, pk1_pt{};
    eosio::check((r255::ristretto255_decode_non_identity(pk0_s0.data(), pk0_pt)), "r255::ristretto255_decode_non_identity(pk0_s0.data(), pk0_pt)");
    eosio::check((r255::ristretto255_decode_non_identity(pk1_s0.data(), pk1_pt)), "r255::ristretto255_decode_non_identity(pk1_s0.data(), pk1_pt)");

    const r255::bytes32 k0 = r255::u64_to_scalar_le(90001ULL);
    const r255::bytes32 k1 = r255::u64_to_scalar_le(90002ULL);
    std::vector<r255::bytes32> chals(m), z0s(m), z1s(m);

    auto ring_hash = [&](uint32_t idx, const r255::bytes32& a10, const r255::bytes32& a20,
                         const r255::bytes32& a11, const r255::bytes32& a21) -> r255::bytes32 {
        write_le32_test(step_buf.data() + PREFIX_LEN, idx);
        std::memcpy(step_buf.data() + PREFIX_LEN + 4U + 0U,  a10.data(), 32U);
        std::memcpy(step_buf.data() + PREFIX_LEN + 4U + 32U, a20.data(), 32U);
        std::memcpy(step_buf.data() + PREFIX_LEN + 4U + 64U, a11.data(), 32U);
        std::memcpy(step_buf.data() + PREFIX_LEN + 4U + 96U, a21.data(), 32U);
        return r255::hash_to_scalar("SP8DE_EVAL_V2_RING", 18U, step_buf.data(), step_buf.size(), true);
    };

    chals[(true_idx + 1U) % m] = ring_hash(
        static_cast<uint32_t>(true_idx),
        r255::scalarmult_base_bytes(k0.data()),
        r255::ristretto255_encode(r255::point_scalarmult(c1_pt0, k0.data())),
        r255::scalarmult_base_bytes(k1.data()),
        r255::ristretto255_encode(r255::point_scalarmult(c1_pt1, k1.data()))
    );

    for (size_t step = 1U; step < m; ++step) {
        const size_t idx = (true_idx + step) % m;
        z0s[idx] = r255::u64_to_scalar_le(50000ULL + static_cast<uint64_t>(idx) * 2ULL);
        z1s[idx] = r255::u64_to_scalar_le(50001ULL + static_cast<uint64_t>(idx) * 2ULL);
        const auto y0 = r255::point_sub(r2_pt0, r255::hash_card_to_ristretto255_point(cands[idx].first));
        const auto y1 = r255::point_sub(r2_pt1, r255::hash_card_to_ristretto255_point(cands[idx].second));
        chals[(idx + 1U) % m] = ring_hash(
            static_cast<uint32_t>(idx),
            r255::ristretto255_encode(r255::point_sub(r255::point_scalarmult(G, z0s[idx].data()), r255::point_scalarmult(pk0_pt, chals[idx].data()))),
            r255::ristretto255_encode(r255::point_sub(r255::point_scalarmult(c1_pt0, z0s[idx].data()), r255::point_scalarmult(y0, chals[idx].data()))),
            r255::ristretto255_encode(r255::point_sub(r255::point_scalarmult(G, z1s[idx].data()), r255::point_scalarmult(pk1_pt, chals[idx].data()))),
            r255::ristretto255_encode(r255::point_sub(r255::point_scalarmult(c1_pt1, z1s[idx].data()), r255::point_scalarmult(y1, chals[idx].data())))
        );
    }
    z0s[true_idx] = r255::sc_add_mod_l(k0, r255::sc_mul_mod_l(chals[true_idx], x0_s0));
    z1s[true_idx] = r255::sc_add_mod_l(k1, r255::sc_mul_mod_l(chals[true_idx], x1_s0));

    std::vector<uint8_t> eval_prf(20U + 32U + m * 64U, 0U);
    std::memcpy(eval_prf.data(), snk::EVAL_V2_PROOF_MAGIC, 14U);
    write_le16_test(eval_prf.data() + 14U, true_score);
    write_le32_test(eval_prf.data() + 16U, static_cast<uint32_t>(m));
    std::memcpy(eval_prf.data() + 20U, chals[0U].data(), 32U);
    for (size_t i = 0U; i < m; ++i) {
        std::memcpy(eval_prf.data() + 52U + i * 64U,       z0s[i].data(), 32U);
        std::memcpy(eval_prf.data() + 52U + i * 64U + 32U, z1s[i].data(), 32U);
    }

    const eosio::checksum256 prf_hash = eosio::sha256(
        reinterpret_cast<const char*>(eval_prf.data()), static_cast<uint32_t>(eval_prf.size())
    );
    const std::vector<uint8_t> hslots = {0U, 1U};

    // Positive: genuine AOS Ring proof MUST verify
    eosio::check((snk::verify_eval_snark_v2(
        eval_cid, eval_self, table_id, hand_id, seat_idx, 1U, hslots, deck, hole_pks, peer_s0, peer_s1,
        hole_commit, board, true_score, prf_hash, eval_prf
    )), "snk::verify_eval_snark_v2( table_id, hand_id, seat_idx, hslots, deck, hole_pk...");

    // ZK-04: Same proof replayed under a different chain_id or contract_self MUST FAIL
    eosio::check((!snk::verify_eval_snark_v2(
        eosio::sha256("OTHER_CHAIN", 11U), eval_self, table_id, hand_id, seat_idx, 1U, hslots, deck, hole_pks, peer_s0, peer_s1,
        hole_commit, board, true_score, prf_hash, eval_prf
    )), "ZK-04: eval proof must be chain_id bound");
    eosio::check((!snk::verify_eval_snark_v2(
        eval_cid, "paradice.fak"_n, table_id, hand_id, seat_idx, 1U, hslots, deck, hole_pks, peer_s0, peer_s1,
        hole_commit, board, true_score, prf_hash, eval_prf
    )), "ZK-04: eval proof must be contract_self bound");
    // ZK-02: incomplete peer coverage (expected 2 peers, only 1 supplied) MUST FAIL
    eosio::check((!snk::verify_eval_snark_v2(
        eval_cid, eval_self, table_id, hand_id, seat_idx, 2U, hslots, deck, hole_pks, peer_s0, peer_s1,
        hole_commit, board, true_score, prf_hash, eval_prf
    )), "ZK-02: eval proof must enforce expected_peer_count");

    // Negative 1: Forged Royal Flush (7462) or fake rank 1 MUST FAIL
    eosio::check((!snk::verify_eval_snark_v2(
        eval_cid, eval_self, table_id, hand_id, seat_idx, 1U, hslots, deck, hole_pks, peer_s0, peer_s1,
        hole_commit, board, 7462U, prf_hash, eval_prf
    )), "!snk::verify_eval_snark_v2( table_id, hand_id, seat_idx, hslots, deck, hole_p...");
    eosio::check((!snk::verify_eval_snark_v2(
        eval_cid, eval_self, table_id, hand_id, seat_idx, 1U, hslots, deck, hole_pks, peer_s0, peer_s1,
        hole_commit, board, 1U, prf_hash, eval_prf
    )), "!snk::verify_eval_snark_v2( table_id, hand_id, seat_idx, hslots, deck, hole_p...");

    // Negative 2: Flipping any proof byte MUST FAIL
    std::vector<uint8_t> tampered = eval_prf;
    tampered[55U] ^= 0x01U;
    const eosio::checksum256 tamp_hash = eosio::sha256(
        reinterpret_cast<const char*>(tampered.data()), static_cast<uint32_t>(tampered.size())
    );
    eosio::check((!snk::verify_eval_snark_v2(
        eval_cid, eval_self, table_id, hand_id, seat_idx, 1U, hslots, deck, hole_pks, peer_s0, peer_s1,
        hole_commit, board, true_score, tamp_hash, tampered
    )), "!snk::verify_eval_snark_v2( table_id, hand_id, seat_idx, hslots, deck, hole_p...");
}

void test_feldman_vss_and_hbbi_low_s_p256() {
    const r255::bytes32 a0 = r255::u64_to_scalar_le(50ULL);
    const r255::bytes32 a1 = r255::u64_to_scalar_le(13ULL);
    const r255::bytes32 y3 = r255::u64_to_scalar_le(89ULL);

    const eosio::checksum256 c0(r255::scalarmult_base_bytes(a0.data()));
    const eosio::checksum256 c1(r255::scalarmult_base_bytes(a1.data()));
    const std::vector<eosio::checksum256> comms = {c0, c1};
    const std::vector<uint8_t> share_y3(y3.begin(), y3.end());
    eosio::check((r255::verify_feldman_vss_share(3ULL, share_y3, comms)), "r255::verify_feldman_vss_share(3ULL, share_y3, comms)");

    const r255::bytes32 bad_y3 = r255::u64_to_scalar_le(90ULL);
    eosio::check((!r255::verify_feldman_vss_share(3ULL, std::vector<uint8_t>(bad_y3.begin(), bad_y3.end()), comms)), "!r255::verify_feldman_vss_share(3ULL, std::vector<uint8_t>(bad_y3.begin(), ba...");

    const r255::bytes32 y1 = r255::u64_to_scalar_le(63ULL);
    std::vector<uint8_t> sh1_68b(68U, 0U);
    sh1_68b[0U] = 1U;
    std::memcpy(sh1_68b.data() + 4U, y1.data(), 32U);
    std::vector<uint8_t> sh3_68b(68U, 0U);
    sh3_68b[0U] = 3U;
    std::memcpy(sh3_68b.data() + 4U, y3.data(), 32U);

    const std::vector<uint8_t> rec_a0 = r255::reconstruct_shamir_vss_seed_32b({sh1_68b, sh3_68b}, comms, 2U);
    eosio::check((rec_a0 == std::vector<uint8_t>(a0.begin(), a0.end())), "rec_a0 == std::vector<uint8_t>(a0.begin(), a0.end())");

    // [SC-MED-03] Real-crypto `<HBBI` certificate & Low-S R1 checks (synthetic recovery disabled!)
    struct synth_guard {
        bool prev;
        synth_guard() : prev(eosio::test_env::allow_synthetic_sig_recovery()) {
            eosio::test_env::set_allow_synthetic_sig_recovery(false);
        }
        ~synth_guard() { eosio::test_env::set_allow_synthetic_sig_recovery(prev); }
    } guard;
    eosio::check(!eosio::test_env::allow_synthetic_sig_recovery(), "synthetic sig recovery must be off");

    const char* ca_lbl  = "sc-med-03-hbbi-ca-p256";
    const char* dev_lbl = "sc-med-03-hbbi-dev-p256";
    std::array<uint8_t, 64> dev_raw_xy{};
    const eosio::public_key ca_pk  = eosio::test_crypto::derive_pubkey_from_label(1U, ca_lbl, std::strlen(ca_lbl));
    const eosio::public_key dev_pk = eosio::test_crypto::derive_pubkey_from_label(1U, dev_lbl, std::strlen(dev_lbl), &dev_raw_xy);

    std::vector<uint8_t> cert72(72U, 0U);
    cert72[2U] = 1U; // hwrev_maj = 1
    cert72[3U] = 2U; // hwrev_min = 2
    cert72[4U] = 0x39U; cert72[5U] = 0x30U; // serial = 12345 LE
    std::memcpy(cert72.data() + 8U, dev_raw_xy.data(), 64U);

    const eosio::checksum256 chain_a = eosio::sha256("sp8de-chain-a", 13U);
    const eosio::checksum256 chain_b = eosio::sha256("sp8de-chain-b", 13U);
    const eosio::name        c_self  = "paradice.app"_n;
    const eosio::name        owner_a = "alice1111111"_n;
    const eosio::checksum256 dig_v2  = r255::compute_hbbi_hw_cert_digest_v2(chain_a, c_self, owner_a, cert72);
    const eosio::signature   valid_low_s = eosio::test_crypto::sign_digest_from_label(
        1U, ca_lbl, std::strlen(ca_lbl), dig_v2, true
    );
    r255::verify_hbbi_hw_cert_72b(chain_a, c_self, owner_a, cert72, 12345U, dev_pk, valid_low_s, ca_pk);

    auto expect_cert_throws = [&](auto&& fn, const char* msg) {
        bool threw = false;
        try {
            fn();
        } catch (const std::exception&) {
            threw = true;
        }
        eosio::check(threw, msg);
    };

    // (a) High-S R1 CA signature rejected
    {
        const eosio::signature high_s = eosio::test_crypto::sign_digest_from_label(
            1U, ca_lbl, std::strlen(ca_lbl), dig_v2, false
        );
        // Ensure high-S or flip s -> N - s if RFC6979 happened to land low-S
        eosio::signature forced_high_s = high_s;
        std::memset(forced_high_s.data.data() + 33U, 0xFF, 32U);
        expect_cert_throws([&]() {
            r255::verify_hbbi_hw_cert_72b(chain_a, c_self, owner_a, cert72, 12345U, dev_pk, forced_high_s, ca_pk);
        }, "high-S R1 CA signature must be rejected");
    }

    // (b) Off-curve / all-zero Y-coordinate rejected (`is_valid_raw64_point`)
    {
        std::vector<uint8_t> bad_cert = cert72;
        std::memset(bad_cert.data() + 40U, 0, 32U);
        const eosio::checksum256 bad_dig = r255::compute_hbbi_hw_cert_digest_v2(chain_a, c_self, owner_a, bad_cert);
        const eosio::signature bad_sig = eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), bad_dig, true);
        expect_cert_throws([&]() {
            r255::verify_hbbi_hw_cert_72b(chain_a, c_self, owner_a, bad_cert, 12345U, dev_pk, bad_sig, ca_pk);
        }, "all-zero Y-coordinate off-curve cert must be rejected");

        std::vector<uint8_t> offcurve_cert = cert72;
        offcurve_cert[70U] ^= 0x02U; // Keep parity bit intact, break curve equation Y^2 = X^3 - 3X + B
        const eosio::checksum256 off_dig = r255::compute_hbbi_hw_cert_digest_v2(chain_a, c_self, owner_a, offcurve_cert);
        const eosio::signature off_sig = eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), off_dig, true);
        expect_cert_throws([&]() {
            r255::verify_hbbi_hw_cert_72b(chain_a, c_self, owner_a, offcurve_cert, 12345U, dev_pk, off_sig, ca_pk);
        }, "off-curve P-256 cert must be rejected");
    }

    // (c) Mismatched compressed Y-parity (`0x02` vs `0x03`) rejected
    {
        eosio::public_key flipped_dev_pk = dev_pk;
        flipped_dev_pk.data[0U] ^= 0x01U;
        expect_cert_throws([&]() {
            r255::verify_hbbi_hw_cert_72b(chain_a, c_self, owner_a, cert72, 12345U, flipped_dev_pk, valid_low_s, ca_pk);
        }, "compressed Y-parity mismatch must be rejected");
    }

    // (d) K1 `device_pubkey` (`curve = 0`) with matching X-coord rejected (`PUB_R1` required)
    {
        eosio::public_key k1_dev_pk = dev_pk;
        k1_dev_pk.curve = 0U;
        expect_cert_throws([&]() {
            r255::verify_hbbi_hw_cert_72b(chain_a, c_self, owner_a, cert72, 12345U, k1_dev_pk, valid_low_s, ca_pk);
        }, "K1 device_pubkey must be rejected");
    }

    // (e) K1 `ca_sig` / `ca_pubkey` rejected (`verify_low_s_r1_signature` requires R1)
    {
        const eosio::public_key k1_ca_pk = eosio::test_crypto::derive_pubkey_from_label(0U, ca_lbl, std::strlen(ca_lbl));
        const eosio::signature  k1_sig   = eosio::test_crypto::sign_digest_from_label(0U, ca_lbl, std::strlen(ca_lbl), dig_v2, true);
        expect_cert_throws([&]() {
            r255::verify_hbbi_hw_cert_72b(chain_a, c_self, owner_a, cert72, 12345U, dev_pk, k1_sig, k1_ca_pk);
        }, "K1 CA signature/pubkey must be rejected");
    }

    // (f) Cross-domain replay (`chain_b`, wrong `contract_self`, wrong `owner`) rejected
    expect_cert_throws([&]() {
        r255::verify_hbbi_hw_cert_72b(chain_b, c_self, owner_a, cert72, 12345U, dev_pk, valid_low_s, ca_pk);
    }, "cross-chain cert replay must be rejected");
    expect_cert_throws([&]() {
        r255::verify_hbbi_hw_cert_72b(chain_a, "other.app"_n, owner_a, cert72, 12345U, dev_pk, valid_low_s, ca_pk);
    }, "cross-contract cert replay must be rejected");
    expect_cert_throws([&]() {
        r255::verify_hbbi_hw_cert_72b(chain_a, c_self, "attacker1111"_n, cert72, 12345U, dev_pk, valid_low_s, ca_pk);
    }, "cross-owner cert replay must be rejected");
}

// ============================================================================
// Contract Integration Tests (C3 Pot-Theft Closure, C4 Tickets & 7 Dice Games)
// ============================================================================
void test_paradice_showdown_pot_theft_and_revealtvhand() {
    const eosio::name self = "paradice.c3"_n;
    paradice::paradice_contract contract(self, self);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth("spade.admin"_n, true);

    paradice::config_singleton cfg_tbl(self, self.value);
    paradice::paradice_config cfg{};
    cfg.admin_account = "spade.admin"_n;
    cfg_tbl.set(cfg, self);

    // Seed 2-seat V1 public showdown table: Seat 0 holds 7h(22), 2c(0); Seat 1 holds As(51), Ah(50)
    // Board: 3d(5), 8s(27), Tc(32), Kd(45), 9h(30) -> Seat 1 wins with Pair of Aces!
    const uint64_t table_id = 301ULL;
    const uint64_t hand_id  = 301ULL;
    const std::vector<uint8_t> board = {5U, 27U, 32U, 45U, 30U};
    const uint8_t s0_c0 = 22U, s0_c1 = 0U;
    const uint8_t s1_c0 = 51U, s1_c1 = 50U;

    const r255::ristretto_point G = r255::basepoint();
    std::vector<std::vector<uint8_t>> enc_cards(52U, std::vector<uint8_t>(64U, 0U));
    paradice::slot_pks_table spks(self, hand_id);
    std::vector<paradice::decrypt_share_record> shares;

    const std::array<uint8_t, 4> hole_true = {s0_c0, s0_c1, s1_c0, s1_c1};
    for (uint8_t sl = 0U; sl < 4U; ++sl) {
        const r255::bytes32 r_sl  = r255::u64_to_scalar_le(7000ULL + sl);
        const r255::bytes32 sk_0  = r255::u64_to_scalar_le(8100ULL + sl);
        const r255::bytes32 sk_1  = r255::u64_to_scalar_le(8200ULL + sl);
        const r255::bytes32 pk_0  = r255::scalarmult_base_bytes(sk_0.data());
        const r255::bytes32 pk_1  = r255::scalarmult_base_bytes(sk_1.data());

        const auto c1 = r255::point_scalarmult(G, r_sl.data());
        const auto d0 = r255::point_scalarmult(c1, sk_0.data());
        const auto d1 = r255::point_scalarmult(c1, sk_1.data());
        const auto c2 = r255::point_add(r255::hash_card_to_ristretto255_point(hole_true[sl]), r255::point_add(d0, d1));

        const auto c1_b = r255::ristretto255_encode(c1);
        const auto c2_b = r255::ristretto255_encode(c2);
        std::memcpy(enc_cards[sl].data(), c1_b.data(), 32U);
        std::memcpy(enc_cards[sl].data() + 32U, c2_b.data(), 32U);

        for (uint8_t seat = 0U; seat < 2U; ++seat) {
            const auto& pk_b = (seat == 0U) ? pk_0 : pk_1;
            const auto& d_pt = (seat == 0U) ? d0 : d1;
            const auto d_b = r255::ristretto255_encode(d_pt);
            spks.emplace(self, [&](auto& row) {
                row.slot_key        = (static_cast<uint64_t>(seat) << 8U) | sl;
                row.seat_index      = seat;
                row.card_slot       = sl;
                row.slot_pubkey_32b.assign(pk_b.begin(), pk_b.end());
                row.is_hole_slot    = true;
            });
            paradice::decrypt_share_record ds{};
            ds.seat_index   = seat;
            ds.card_slot    = sl;
            ds.share_point.assign(d_b.begin(), d_b.end());
            ds.for_arena_tv = false;
            shares.push_back(ds);
        }
    }

    paradice::decks_table decks(self, self.value);
    decks.emplace(self, [&](auto& row) {
        row.hand_id               = hand_id;
        row.table_id              = table_id;
        row.rekey_done_mask       = 0x03U; // seats 0 and 1
        row.encrypted_cards       = enc_cards;
        row.decrypt_shares        = shares;
        row.hole_slot_assignments = {0U, 1U, 2U, 3U};
        row.board_cards           = board;
    });

    paradice::poker_tables_table ptbls(self, self.value);
    ptbls.emplace(self, [&](auto& row) {
        row.table_id        = table_id;
        row.arena_variant   = static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM);
        row.game_type       = static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM);
        row.max_seats       = 2U;
        row.rake_bps        = 0U;
        row.current_hand_id = hand_id;
        row.phase           = static_cast<uint8_t>(paradice::poker_phase::SHOWDOWN);
        row.pot_spx         = 200000LL;
        row.button_seat     = 0U;
        paradice::chair_state c0{};
        c0.seat_index = 0U; c0.player = "alice"_n; c0.status = 1U;
        c0.stack_spx = 0LL; c0.total_committed_spx = 100000LL;
        paradice::chair_state c1{};
        c1.seat_index = 1U; c1.player = "bob"_n; c1.status = 1U;
        c1.stack_spx = 0LL; c1.total_committed_spx = 100000LL;
        row.chairs = {c0, c1};
    });

    // EXPLOIT 1: Attacker passes fake hole_cards_flat giving Seat 0 Pocket Kings / Quads to steal pot!
    bool fake_rejected = false;
    try {
        contract.showdown(table_id, hand_id, {0U, 1U}, {46U, 47U, s1_c0, s1_c1}, {});
    } catch (const std::exception&) {
        fake_rejected = true;
    }
    eosio::check((fake_rejected), "fake_rejected");

    // EXPLOIT 2: Attacker omits Seat 1 from contender_seats!
    bool omit_rejected = false;
    try {
        contract.showdown(table_id, hand_id, {0U, 0U}, {s0_c0, s0_c1, s0_c0, s0_c1}, {});
    } catch (const std::exception&) {
        omit_rejected = true;
    }
    eosio::check((omit_rejected), "omit_rejected");

    // HONEST CALL: Exact decrypted hole_cards_flat succeeds and awards 200,000 SPX to Seat 1 (Bob)!
    contract.showdown(table_id, hand_id, {0U, 1U}, {s0_c0, s0_c1, s1_c0, s1_c1}, {});
    const auto& settled_tbl = ptbls.get(table_id);
    eosio::check((settled_tbl.phase == static_cast<uint8_t>(paradice::poker_phase::SETTLED)), "settled_tbl.phase == static_cast<uint8_t>(paradice::poker_phase::SETTLED)");
    eosio::check((settled_tbl.chairs[0U].stack_spx == 0LL), "settled_tbl.chairs[0U].stack_spx == 0LL");
    eosio::check((settled_tbl.chairs[1U].stack_spx == 200000LL), "settled_tbl.chairs[1U].stack_spx == 200000LL");

    // EXPLOIT 3: `revealtvhand` rejects fake card IDs even when scalar & hole_commit match!
    const uint64_t tv_hand = 302ULL;
    paradice::devices_table devs(self, self.value);
    devs.emplace(self, [&](auto& row) {
        row.device_id     = 302ULL;
        row.owner_account = "alice"_n;
        row.staked_spx    = 1000000000LL;
        row.status        = 0U;
    });
    const r255::bytes32 sk_a0 = r255::u64_to_scalar_le(9101ULL);
    const r255::bytes32 sk_a1 = r255::u64_to_scalar_le(9102ULL);
    const r255::bytes32 sk_b0 = r255::u64_to_scalar_le(9201ULL);
    const r255::bytes32 sk_b1 = r255::u64_to_scalar_le(9202ULL);
    const r255::bytes32 pk_a0 = r255::scalarmult_base_bytes(sk_a0.data());
    const r255::bytes32 pk_a1 = r255::scalarmult_base_bytes(sk_a1.data());
    const auto c1_tv0 = r255::point_scalarmult(G, r255::u64_to_scalar_le(401ULL).data());
    const auto c1_tv1 = r255::point_scalarmult(G, r255::u64_to_scalar_le(402ULL).data());
    const auto pb0    = r255::point_scalarmult(c1_tv0, sk_b0.data());
    const auto pb1    = r255::point_scalarmult(c1_tv1, sk_b1.data());
    const auto c2_tv0 = r255::point_add(r255::hash_card_to_ristretto255_point(0U), r255::point_add(r255::point_scalarmult(c1_tv0, sk_a0.data()), pb0));
    const auto c2_tv1 = r255::point_add(r255::hash_card_to_ristretto255_point(1U), r255::point_add(r255::point_scalarmult(c1_tv1, sk_a1.data()), pb1));

    std::vector<std::vector<uint8_t>> tv_deck(52U, std::vector<uint8_t>(64U, 0U));
    {
        auto b10 = r255::ristretto255_encode(c1_tv0), b20 = r255::ristretto255_encode(c2_tv0);
        auto b11 = r255::ristretto255_encode(c1_tv1), b21 = r255::ristretto255_encode(c2_tv1);
        std::memcpy(tv_deck[0U].data(), b10.data(), 32U); std::memcpy(tv_deck[0U].data() + 32U, b20.data(), 32U);
        std::memcpy(tv_deck[1U].data(), b11.data(), 32U); std::memcpy(tv_deck[1U].data() + 32U, b21.data(), 32U);
    }
    paradice::slot_pks_table spks_tv(self, tv_hand);
    spks_tv.emplace(self, [&](auto& r) { r.slot_key = 0U; r.seat_index = 0U; r.card_slot = 0U; r.slot_pubkey_32b.assign(pk_a0.begin(), pk_a0.end()); });
    spks_tv.emplace(self, [&](auto& r) { r.slot_key = 1U; r.seat_index = 0U; r.card_slot = 1U; r.slot_pubkey_32b.assign(pk_a1.begin(), pk_a1.end()); });

    std::vector<paradice::decrypt_share_record> tv_peer_shares;
    {
        auto pb0_b = r255::ristretto255_encode(pb0);
        auto pb1_b = r255::ristretto255_encode(pb1);
        paradice::decrypt_share_record d0{}, d1{};
        d0.seat_index = 1U; d0.card_slot = 0U; d0.share_point.assign(pb0_b.begin(), pb0_b.end());
        d1.seat_index = 1U; d1.card_slot = 1U; d1.share_point.assign(pb1_b.begin(), pb1_b.end());
        tv_peer_shares = {d0, d1};
    }
    // Commit hash built with FAKE cards (51, 50) instead of true encrypted cards (0, 1)!
    std::vector<uint8_t> salt32(32U, 0xABU);
    std::vector<uint8_t> fake_pre;
    const char tag_h[] = "SP8DE_HOLE_V2";
    fake_pre.insert(fake_pre.end(), tag_h, tag_h + 13);
    uint8_t hdr_h[10] = {0U};
    write_le64_test(hdr_h, tv_hand);
    hdr_h[8] = 0U; hdr_h[9] = 2U;
    fake_pre.insert(fake_pre.end(), hdr_h, hdr_h + 10);
    fake_pre.push_back(0U); fake_pre.push_back(1U);
    fake_pre.push_back(51U); fake_pre.push_back(50U);
    fake_pre.insert(fake_pre.end(), salt32.begin(), salt32.end());
    fake_pre.insert(fake_pre.end(), sk_a0.begin(), sk_a0.end());
    fake_pre.insert(fake_pre.end(), sk_a1.begin(), sk_a1.end());
    const eosio::checksum256 forged_hc = eosio::sha256(reinterpret_cast<const char*>(fake_pre.data()), static_cast<uint32_t>(fake_pre.size()));

    const auto tv_fx = seed_tv_committee_test(self, 2U, 3U);
    eosio::test_env::set_auth("guardian1"_n, true);
    const std::vector<std::vector<uint8_t>> fake_sclrs = {
        std::vector<uint8_t>(sk_a0.begin(), sk_a0.end()),
        std::vector<uint8_t>(sk_a1.begin(), sk_a1.end())
    };
    const auto [epk_302, ciph_302] = tv_fx.encrypt_seat_tv_cipher(tv_hand, 0U, 9901ULL, {51U, 50U}, salt32, fake_sclrs);
    const auto g_shares_302 = tv_fx.make_guardian_tv_shares_for_seat_ord(0U, epk_302);
    for (const auto& gs : g_shares_302) tv_peer_shares.push_back(gs);

    decks.emplace(self, [&](auto& row) {
        row.hand_id                 = tv_hand;
        row.table_id                = table_id;
        row.rekey_done_mask         = 0x03U;
        row.guarded_tv_guardian_ids = tv_fx.guardian_ids;
        row.encrypted_cards         = tv_deck;
        row.decrypt_shares          = tv_peer_shares;
        row.board_cards             = board;
        row.tv_delay_active         = true;
        row.tv_reveal_at            = eosio::time_point_sec(eosio::test_env::mock_now_sec() - 10U);
        paradice::tv_eval_commitment tc{};
        tc.seat_index       = 0U;
        tc.player           = "alice"_n;
        tc.device_id        = 302ULL;
        tc.hole_slots       = {0U, 1U};
        tc.hole_commit_hash = forged_hc;
        tc.tv_ephem_pk      = epk_302;
        tc.tv_cipher        = ciph_302;
        tc.zk_eval_score    = 0U;
        row.tv_commitments  = {tc};
    });

    // Calling revealtvhand decrypts Alice's forged tv_cipher (51, 50), detects ElGamal decryption mismatch, and slashes Alice!
    contract.revealtvhand(
        "guardian1"_n, table_id, tv_hand,
        {51U, 50U},
        {salt32, {}},
        fake_sclrs
    );
    const auto& tv_dk = decks.get(tv_hand);
    eosio::check((!tv_dk.tv_revealed), "!tv_dk.tv_revealed");
    eosio::check((devs.get(302ULL).status != 0U), "devs.get(302ULL).status != 0U"); // Offender device slashed!
}

void test_ticket_commit_vs_vss_grinding_and_qrandom_real_ristretto() {
    // Part A: `paradice` contract commit/reveal/recov binding
    const eosio::name pself = "paradice.c4"_n;
    paradice::paradice_contract pcon(pself, pself);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth("chipgen1"_n, true);
    eosio::test_env::set_auth("submitter1"_n, true);

    paradice::config_singleton pcfg_tbl(pself, pself.value);
    paradice::paradice_config pcfg{};
    pcfg.tv_threshold_t = 2U;
    pcfg_tbl.set(pcfg, pself);

    paradice::chip_generators_table chips(pself, pself.value);
    chips.emplace(pself, [&](auto& row) {
        row.chip_id       = 1ULL;
        row.owner_account = "chipgen1"_n;
        row.device_pubkey = make_mock_r1_pubkey(0x55U);
        row.bond_spx      = 2000000000LL;
        row.status        = 0U;
    });

    const r255::bytes32 seed_a = r255::u64_to_scalar_le(111111ULL);
    const r255::bytes32 seed_b = r255::u64_to_scalar_le(222222ULL);
    const r255::bytes32 coeff1 = r255::u64_to_scalar_le(77777ULL);
    const eosio::checksum256 c0_b(r255::scalarmult_base_bytes(seed_b.data()));
    const eosio::checksum256 c1_b(r255::scalarmult_base_bytes(coeff1.data()));
    const eosio::checksum256 fake_commit_a = eosio::sha256(reinterpret_cast<const char*>(seed_a.data()), 32U);
    const eosio::checksum256 valid_commit_b = make_ticket_commit_v2_test(1ULL, 1ULL, c0_b);
    const eosio::checksum256 frame_dig = eosio::sha256("frame1", 6U);
    const eosio::signature hw_sig = make_mock_r1_sig(0x55U);

    // Grinding attack 1: commit_hash(seed_A) != commit_v2(C0_B) -> REJECTED!
    bool grind_commit_rejected = false;
    try {
        pcon.committicket("chipgen1"_n, 1ULL, 1ULL, fake_commit_a, {c0_b, c1_b}, {}, {}, frame_dig, hw_sig);
    } catch (const std::exception&) {
        grind_commit_rejected = true;
    }
    eosio::check((grind_commit_rejected), "grind_commit_rejected");

    // Honest committicket #1 (for revealticket) & #2 (for recovticket with same polynomial)
    pcon.committicket("chipgen1"_n, 1ULL, 1ULL, valid_commit_b, {c0_b, c1_b}, {}, {}, frame_dig, hw_sig);
    const eosio::checksum256 valid_commit_b2 = make_ticket_commit_v2_test(1ULL, 2ULL, c0_b);
    pcon.committicket("chipgen1"_n, 1ULL, 2ULL, valid_commit_b2, {c0_b, c1_b}, {}, {}, frame_dig, hw_sig);

    paradice::tickets_table tks(pself, pself.value);
    tks.modify(tks.find(1ULL), pself, [&](auto& r) {
        r.status = static_cast<uint8_t>(paradice::ticket_status::COMMITTED);
        r.assigned_round_id = 10ULL;
    });
    tks.modify(tks.find(2ULL), pself, [&](auto& r) {
        r.status = static_cast<uint8_t>(paradice::ticket_status::COMMITTED);
        r.assigned_round_id = 10ULL;
        r.reveal_deadline = eosio::time_point_sec(eosio::test_env::mock_now_sec() - 5U);
    });

    // Grinding attack 2: revealticket with seed_A != seed_B -> REJECTED!
    bool grind_reveal_rejected = false;
    try {
        pcon.revealticket("chipgen1"_n, 1ULL, std::vector<uint8_t>(seed_a.begin(), seed_a.end()));
    } catch (const std::exception&) {
        grind_reveal_rejected = true;
    }
    eosio::check((grind_reveal_rejected), "grind_reveal_rejected");

    // Honest revealticket with seed_B succeeds!
    pcon.revealticket("chipgen1"_n, 1ULL, std::vector<uint8_t>(seed_b.begin(), seed_b.end()));
    eosio::check((tks.get(1ULL).status == static_cast<uint8_t>(paradice::ticket_status::REVEALED)), "tks.get(1ULL).status == static_cast<uint8_t>(paradice::ticket_status::REVEALED)");

    // Shamir recovery on ticket #2 (with seq_num=1 copy to compare exact qvalues parity!)
    // Build shares f(1) = seed_b + coeff1, f(2) = seed_b + 2 * coeff1
    const r255::bytes32 y1 = r255::sc_add_mod_l(seed_b, coeff1);
    const r255::bytes32 y2 = r255::sc_add_mod_l(y1, coeff1);
    std::vector<uint8_t> sh1(68U, 0U), sh2(68U, 0U);
    sh1[0U] = 1U; std::memcpy(sh1.data() + 4U, y1.data(), 32U);
    sh2[0U] = 2U; std::memcpy(sh2.data() + 4U, y2.data(), 32U);

    // Also commit ticket #3 with same seq_num=3 for both reveal and recov comparison on qrandom_paradice
    pcon.recovticket("submitter1"_n, 10ULL, 2ULL, {sh1, sh2});
    eosio::check((tks.get(2ULL).status == static_cast<uint8_t>(paradice::ticket_status::REVEALED)), "tks.get(2ULL).status == static_cast<uint8_t>(paradice::ticket_status::REVEALED)");
    eosio::check((tks.get(2ULL).revealed_qvalues.size() == 5U), "tks.get(2ULL).revealed_qvalues.size() == 5U");

    // Part B: `qrandom_paradice` V3 ticket commit + reveal vs Lagrange recovery bit-for-bit parity!
    const eosio::name qself = "qrand.c4"_n;
    qrandom_paradice::qrandom_paradice_contract qcon(qself, qself);
    qrandom_paradice::qrandom_paradice_contract::config_singleton qcfg_tbl(qself, qself.value);
    qrandom_paradice::qrandom_paradice_contract::qrandom_config qcfg{};
    qcfg.threshold_t = 2U;
    qcfg.chain_id    = eosio::sha256("paradice_qrand_c4", 17U);
    qcfg_tbl.set(qcfg, qself);

    const std::string qgen_lbl = "paradice_qrand_c4_gen1";
    const eosio::public_key qgen_pk = eosio::test_crypto::derive_pubkey_from_label(
        1U, qgen_lbl.data(), qgen_lbl.size(), nullptr
    );
    qrandom_paradice::qrandom_paradice_contract::generators_table qgens(qself, qself.value);
    qgens.emplace(qself, [&](auto& row) {
        row.owner         = "chipgen1"_n;
        row.chip_id       = 1ULL;
        row.device_pubkey = qgen_pk;
        row.device_serial = 1001U;
        row.staked_spx_units = qrandom_paradice::MIN_GENERATOR_STAKE_UNITS;
    });

    auto make_seed_cm_v3 = [](const r255::bytes32& a0) {
        uint8_t buf[20U + 32U] = {0U};
        std::memcpy(buf, "SP8DE_SEED_COMMIT_V3", 20U);
        std::memcpy(buf + 20U, a0.data(), 32U);
        return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
    };
    auto make_tkt_cm_v3 = [](uint64_t chip_id, uint64_t seq, const eosio::checksum256& scm) {
        uint8_t buf[15U + 8U + 8U + 32U] = {0U};
        std::memcpy(buf, "SP8DE_TICKET_V3", 15U);
        qrandom_paradice::write_u64_le_hdr(buf + 15U, chip_id);
        qrandom_paradice::write_u64_le_hdr(buf + 23U, seq);
        const auto a = scm.extract_as_byte_array();
        std::memcpy(buf + 31U, a.data(), 32U);
        return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
    };
    auto make_sh_cm_v3 = [](uint32_t ord, const r255::bytes32& y) {
        uint8_t buf[21U + 4U + 32U] = {0U};
        std::memcpy(buf, "SP8DE_SHARE_COMMIT_V3", 21U);
        qrandom_paradice::write_u32_le_hdr(buf + 21U, ord);
        std::memcpy(buf + 25U, y.data(), 32U);
        return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
    };

    const eosio::checksum256 seed_cm_b = make_seed_cm_v3(seed_b);
    const r255::bytes32 y3 = r255::sc_add_mod_l(y2, coeff1);
    std::vector<eosio::checksum256> q_sc = {
        make_sh_cm_v3(1U, y1), make_sh_cm_v3(2U, y2), make_sh_cm_v3(3U, y3)
    };
    std::vector<std::vector<uint8_t>> q_esh(3U, std::vector<uint8_t>(1148U, 0U));
    std::vector<uint8_t> sh1_36(36U, 0U), sh2_36(36U, 0U);
    qrandom_paradice::write_u32_le_hdr(sh1_36.data(), 1U); std::memcpy(sh1_36.data() + 4U, y1.data(), 32U);
    qrandom_paradice::write_u32_le_hdr(sh2_36.data(), 2U); std::memcpy(sh2_36.data() + 4U, y2.data(), 32U);

    const eosio::checksum256 ch10 = make_tkt_cm_v3(1ULL, 10ULL, seed_cm_b);
    const eosio::checksum256 ch11 = make_tkt_cm_v3(1ULL, 11ULL, seed_cm_b);
    const auto hwd10 = r255::compute_ticket_hw_sig_digest_v3(qcfg.chain_id, qself, "chipgen1"_n, 1ULL, 10ULL, frame_dig, ch10);
    const auto hwd11 = r255::compute_ticket_hw_sig_digest_v3(qcfg.chain_id, qself, "chipgen1"_n, 1ULL, 11ULL, frame_dig, ch11);
    const auto qsig10 = eosio::test_crypto::sign_digest_from_label(1U, qgen_lbl.data(), qgen_lbl.size(), hwd10, true);
    const auto qsig11 = eosio::test_crypto::sign_digest_from_label(1U, qgen_lbl.data(), qgen_lbl.size(), hwd11, true);

    // Reject V3 committicket3 with tampered share size (!= 1148B)
    bool bad_v3_share_rejected = false;
    try {
        std::vector<std::vector<uint8_t>> bad_esh = q_esh;
        bad_esh[0].resize(68U);
        qcon.committicket3("chipgen1"_n, 1ULL, 10ULL, ch10, q_sc, bad_esh, {}, frame_dig, qsig10);
    } catch (const std::exception&) {
        bad_v3_share_rejected = true;
    }
    eosio::check((bad_v3_share_rejected), "bad_v3_share_rejected");

    // Commit two V3 tickets with identical seed_b, compare revealticket vs recovticket!
    qcon.committicket3("chipgen1"_n, 1ULL, 10ULL, ch10, q_sc, q_esh, {}, frame_dig, qsig10);
    qcon.committicket3("chipgen1"_n, 1ULL, 11ULL, ch11, q_sc, q_esh, {}, frame_dig, qsig11);

    qrandom_paradice::qrandom_paradice_contract::entropytickets_table qtks(qself, qself.value);
    qtks.modify(qtks.find(1ULL), qself, [&](auto& r) {
        r.status = static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::COMMITTED);
    });
    qtks.modify(qtks.find(2ULL), qself, [&](auto& r) {
        r.status = static_cast<uint8_t>(qrandom_paradice::ticket_status_enum::COMMITTED);
        r.seq_num = 10ULL; // set same seq_num & commit_hash to prove exact bit-for-bit qvalues parity!
        r.commit_hash = ch10;
        r.reveal_deadline = eosio::time_point_sec(eosio::test_env::mock_now_sec() - 5U);
    });

    qcon.revealticket("chipgen1"_n, 1ULL, std::vector<uint8_t>(seed_b.begin(), seed_b.end()));
    {
        qrandom_paradice::qrandom_paradice_contract::validators_table qvals(qself, qself.value);
        qvals.emplace(qself, [&](auto& r) {
            r.producer        = "submitter1"_n;
            r.blocks_in_epoch = 1U;
        });
    }
    qcon.recovticket("submitter1"_n, 99ULL, 2ULL, {sh1_36, sh2_36});
    eosio::check((qtks.get(1ULL).revealed_qvalues == qtks.get(2ULL).revealed_qvalues), "qtks.get(1ULL).revealed_qvalues == qtks.get(2ULL).revealed_qvalues");
}

void test_resolvedice_all_7_games() {
    const eosio::name dself = "paradice.dc"_n;
    paradice::paradice_contract dcon(dself, dself);

    paradice::config_singleton cfg_tbl(dself, dself.value);
    paradice::paradice_config cfg{};
    cfg_tbl.set(cfg, dself);

    paradice::table_backers_table pools(dself, dself.value);
    pools.emplace(dself, [&](auto& row) {
        row.pool_id   = "dice.lp"_n;
        row.total_spx = 100000000000LL;
        row.status    = 0U;
    });

    paradice::tickets_table tickets(dself, dself.value);
    paradice::dice_rounds_table rounds(dself, dself.value);

    uint64_t next_id = 1ULL;
    auto run_round = [&](uint8_t gtype, uint32_t pa, uint32_t pb, int64_t net_stake, int64_t max_pay, uint64_t salt) {
        const uint64_t rid = next_id++;
        const uint64_t tid = rid;
        tickets.emplace(dself, [&](auto& row) {
            row.ticket_id        = tid;
            row.status           = static_cast<uint8_t>(paradice::ticket_status::REVEALED);
            row.revealed_qvalues = {
                static_cast<uint16_t>((salt * 1315423911ULL) & 0xFFFFU),
                static_cast<uint16_t>((salt * 2654435761ULL) & 0xFFFFU),
                static_cast<uint16_t>((salt >> 3U) & 0xFFFFU),
                static_cast<uint16_t>((salt ^ 0x5A5AU) & 0xFFFFU),
                static_cast<uint16_t>((salt + 9973ULL) & 0xFFFFU)
            };
            row.bond_released           = true;
            row.tv_ticket_bond_released = true;
        });
        rounds.emplace(dself, [&](auto& row) {
            row.round_id                 = rid;
            row.game_type                = gtype;
            row.pool_id                  = "dice.lp"_n;
            row.player_account           = "player1"_n;
            row.bet_spx                  = net_stake;
            row.net_pool_stake_spx       = net_stake;
            row.bet_param_a              = pa;
            row.bet_param_b              = pb;
            row.max_payout_spx           = max_pay;
            row.locked_backer_payout_spx = max_pay - net_stake;
            row.committed_tickets        = {tid};
            row.client_seed              = eosio::sha256(reinterpret_cast<const char*>(&salt), sizeof(salt));
            row.status                   = static_cast<uint8_t>(paradice::round_status::LOCKED_AWAITING_REVEAL);
        });
        pools.modify(pools.find("dice.lp"_n.value), dself, [&](auto& row) {
            row.reserved_max_payout_spx   += (max_pay - net_stake);
            row.active_reservations_count += 1U;
        });
        dcon.resolvedice(rid);
        return rounds.get(rid);
    };

    // 1. COINFLIP: 200 trials with param_a = 1 (previously 0.01% win rate due to outcome < 1 bug!)
    uint32_t cf_wins = 0U;
    for (uint64_t i = 0ULL; i < 200ULL; ++i) {
        const auto r = run_round(static_cast<uint8_t>(paradice::game_type_enum::GAME_DICE_COINFLIP),
                                 1U, 0U, 10000LL, 19800LL, 1000ULL + i);
        eosio::check((r.outcome_value == 0U || r.outcome_value == 1U), "r.outcome_value == 0U || r.outcome_value == 1U");
        const bool won = !r.winner_payouts.empty();
        eosio::check((won == (r.outcome_value == 1U)), "won == (r.outcome_value == 1U)");
        if (won) {
            eosio::check((r.winner_payouts[0U].payout_spx == 19800LL), "r.winner_payouts[0U].payout_spx == 19800LL");
            ++cf_wins;
        }
    }
    eosio::check((cf_wins >= 70U && cf_wins <= 130U), "cf_wins >= 70U && cf_wins <= 130U"); // Fair 50% coinflip!

    // 2. ROULETTE: Straight-up & Outside even-money
    uint32_t roul_out_wins = 0U;
    for (uint64_t i = 0ULL; i < 200ULL; ++i) {
        const auto r_out = run_round(static_cast<uint8_t>(paradice::game_type_enum::GAME_DICE_ROULETTE),
                                     1U, 1U, 10000LL, 20000LL, 2000ULL + i);
        eosio::check((r_out.outcome_value <= 36U), "r_out.outcome_value <= 36U");
        const bool expect_win = (r_out.outcome_value != 0U && (r_out.outcome_value % 2U) == 1U);
        eosio::check(((!r_out.winner_payouts.empty()) == expect_win), "(!r_out.winner_payouts.empty()) == expect_win");
        if (expect_win) ++roul_out_wins;

        const auto r_str = run_round(static_cast<uint8_t>(paradice::game_type_enum::GAME_DICE_ROULETTE),
                                     17U, 0U, 10000LL, 360000LL, 3000ULL + i);
        eosio::check((r_str.outcome_value <= 36U), "r_str.outcome_value <= 36U");
        eosio::check(((!r_str.winner_payouts.empty()) == (r_str.outcome_value == 17U)), "(!r_str.winner_payouts.empty()) == (r_str.outcome_value == 17U)");
    }
    eosio::check((roul_out_wins >= 60U && roul_out_wins <= 135U), "roul_out_wins >= 60U && roul_out_wins <= 135U");

    // 3. OVER_UNDER: UNDER (param_b=0) & OVER (param_b=1)
    uint32_t ou_over_wins = 0U;
    for (uint64_t i = 0ULL; i < 100ULL; ++i) {
        const auto r_u = run_round(static_cast<uint8_t>(paradice::game_type_enum::GAME_DICE_OVER_UNDER),
                                   4950U, 0U, 10000LL, 20000LL, 4000ULL + i);
        eosio::check((r_u.outcome_value < 10000U), "r_u.outcome_value < 10000U");
        eosio::check(((!r_u.winner_payouts.empty()) == (r_u.outcome_value < 4950U)), "(!r_u.winner_payouts.empty()) == (r_u.outcome_value < 4950U)");

        const auto r_o = run_round(static_cast<uint8_t>(paradice::game_type_enum::GAME_DICE_OVER_UNDER),
                                   4950U, 1U, 10000LL, 20000LL, 5000ULL + i);
        eosio::check((r_o.outcome_value < 10000U), "r_o.outcome_value < 10000U");
        eosio::check(((!r_o.winner_payouts.empty()) == (r_o.outcome_value >= 5050U)), "(!r_o.winner_payouts.empty()) == (r_o.outcome_value >= 5050U)");
        if (!r_o.winner_payouts.empty()) ++ou_over_wins;
    }
    eosio::check((ou_over_wins >= 25U && ou_over_wins <= 75U), "ou_over_wins >= 25U && ou_over_wins <= 75U");

    // 4. SIC_BO: SMALL (0) & BIG (1)
    uint32_t sb_wins = 0U;
    for (uint64_t i = 0ULL; i < 120ULL; ++i) {
        const uint32_t side = static_cast<uint32_t>(i & 1ULL);
        const auto r_sb = run_round(static_cast<uint8_t>(paradice::game_type_enum::GAME_DICE_SIC_BO),
                                    side, 0U, 10000LL, 20000LL, 6000ULL + i);
        const uint32_t d1 = r_sb.outcome_value / 100U;
        const uint32_t d2 = (r_sb.outcome_value / 10U) % 10U;
        const uint32_t d3 = r_sb.outcome_value % 10U;
        eosio::check((d1 >= 1U && d1 <= 6U && d2 >= 1U && d2 <= 6U && d3 >= 1U && d3 <= 6U), "d1 >= 1U && d1 <= 6U && d2 >= 1U && d2 <= 6U && d3 >= 1U && d3 <= 6U");
        const uint32_t sum = d1 + d2 + d3;
        const bool triple = (d1 == d2 && d2 == d3);
        const bool exp_win = (side == 0U) ? (!triple && sum >= 4U && sum <= 10U) : (!triple && sum >= 11U && sum <= 17U);
        eosio::check(((!r_sb.winner_payouts.empty()) == exp_win), "(!r_sb.winner_payouts.empty()) == exp_win");
        if (exp_win) ++sb_wins;
    }
    eosio::check((sb_wins >= 30U && sb_wins <= 90U), "sb_wins >= 30U && sb_wins <= 90U");

    // 5. CRAPS: Pass-Line instant & point resolution
    uint32_t craps_wins = 0U;
    for (uint64_t i = 0ULL; i < 120ULL; ++i) {
        const auto r_cr = run_round(static_cast<uint8_t>(paradice::game_type_enum::GAME_DICE_CRAPS),
                                    0U, 0U, 10000LL, 20000LL, 7000ULL + i);
        if (!r_cr.winner_payouts.empty()) ++craps_wins;
    }
    eosio::check((craps_wins >= 30U && craps_wins <= 90U), "craps_wins >= 30U && craps_wins <= 90U");

    // 6. CRASH: Auto-cashout 2.00x (20000 bps)
    uint32_t crash_wins = 0U;
    for (uint64_t i = 0ULL; i < 100ULL; ++i) {
        const auto r_c = run_round(static_cast<uint8_t>(paradice::game_type_enum::GAME_DICE_CRASH),
                                   20000U, 0U, 10000LL, 20000LL, 8000ULL + i);
        eosio::check((r_c.outcome_value < 10000U), "r_c.outcome_value < 10000U");
        const uint32_t cm = static_cast<uint32_t>((9900ULL * 10000ULL) / std::max<uint32_t>(1U, 10000U - r_c.outcome_value));
        eosio::check(((!r_c.winner_payouts.empty()) == (cm >= 20000U)), "(!r_c.winner_payouts.empty()) == (cm >= 20000U)");
        if (!r_c.winner_payouts.empty()) ++crash_wins;
    }
    eosio::check((crash_wins >= 25U && crash_wins <= 75U), "crash_wins >= 25U && crash_wins <= 75U");

    // 7. PARADICE_1S: 5-card poker showdown
    uint32_t p1s_wins = 0U;
    for (uint64_t i = 0ULL; i < 100ULL; ++i) {
        const auto r_p = run_round(static_cast<uint8_t>(paradice::game_type_enum::GAME_DICE_PARADICE_1S),
                                   0U, 0U, 10000LL, 1000000LL, 9000ULL + i);
        eosio::check((r_p.outcome_value >= 1U && r_p.outcome_value <= 7462U), "r_p.outcome_value >= 1U && r_p.outcome_value <= 7462U");
        if (r_p.outcome_value >= 1278U) {
            eosio::check((!r_p.winner_payouts.empty()), "!r_p.winner_payouts.empty()");
            eosio::check((r_p.winner_payouts[0U].payout_spx <= 1000000LL), "r_p.winner_payouts[0U].payout_spx <= 1000000LL");
            ++p1s_wins;
        } else {
            eosio::check((r_p.winner_payouts.empty()), "r_p.winner_payouts.empty()");
        }
    }
    eosio::check((p1s_wins >= 25U && p1s_wins <= 75U), "p1s_wins >= 25U && p1s_wins <= 75U");
}

// ============================================================================
// Round 3 Tests: PLO4/PLO5 Pot-Limit, Short Deck 36-Card, Unified V1/V4 Eval,
// and Real NIST P-256 217B `slashequiv` (`allow_synthetic_sig_recovery == false`)
// ============================================================================

std::array<uint8_t, 122> make_body_122_test(
    uint64_t                  table_id,
    uint64_t                  hand_id,
    uint32_t                  state_seq,
    uint8_t                   game_type,
    uint8_t                   street_or_phase,
    uint8_t                   actor_seat,
    eosio::name               actor_name,
    uint8_t                   action_enum,
    int64_t                   action_amount_spx,
    int64_t                   pot_total_spx,
    const std::array<uint8_t, 10>& cards_or_dice,
    const eosio::checksum256& qrng_nonce,
    const eosio::checksum256& payload_digest = eosio::checksum256{}
) {
    std::array<uint8_t, 122> body{};
    body.fill(0U);
    write_le64_test(body.data() + 0U,  table_id);
    write_le64_test(body.data() + 8U,  hand_id);
    write_le32_test(body.data() + 16U, state_seq);
    body[20U] = game_type;
    body[21U] = street_or_phase;
    body[22U] = actor_seat;
    write_le64_test(body.data() + 23U, actor_name.value);
    body[31U] = action_enum;
    write_le64_test(body.data() + 32U, static_cast<uint64_t>(action_amount_spx));
    write_le64_test(body.data() + 40U, static_cast<uint64_t>(pot_total_spx));
    std::memcpy(body.data() + 48U, cards_or_dice.data(), 10U);
    const auto qn = qrng_nonce.extract_as_byte_array();
    const auto pd = payload_digest.extract_as_byte_array();
    std::memcpy(body.data() + 58U, qn.data(), 32U);
    std::memcpy(body.data() + 90U, pd.data(), 32U);
    return body;
}

eosio::checksum256 make_state_hash_217_test(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    const eosio::checksum256& prev_state_hash,
    const uint8_t*            body_122
) {
    static constexpr char TAG[] = "SP8DE_PARADICE_STATE_V1"; // 23 bytes
    uint8_t buf[23U + 32U + 8U + 32U + 122U] = {0U};
    std::memcpy(buf + 0U, TAG, 23U);
    const auto cid  = chain_id.extract_as_byte_array();
    const auto prev = prev_state_hash.extract_as_byte_array();
    std::memcpy(buf + 23U, cid.data(), 32U);
    write_le64_test(buf + 55U, contract_self.value);
    std::memcpy(buf + 63U, prev.data(), 32U);
    std::memcpy(buf + 95U, body_122, 122U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

void test_plo4_plo5_pot_limit_max_raise_and_allin_clamp() {
    struct synth_guard {
        bool prev;
        synth_guard() : prev(eosio::test_env::allow_synthetic_sig_recovery()) {
            eosio::test_env::set_allow_synthetic_sig_recovery(false);
        }
        ~synth_guard() { eosio::test_env::set_allow_synthetic_sig_recovery(prev); }
    } guard;
    eosio::check((!eosio::test_env::allow_synthetic_sig_recovery()), "!eosio::test_env::allow_synthetic_sig_recovery()");

    const eosio::name self = "paradice.pl"_n;
    paradice::paradice_contract con(self, self);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth("alice"_n, true);
    eosio::test_env::set_auth("bob"_n, true);

    const eosio::checksum256 chain_id = eosio::sha256("sp8de-plo-test-chain", 20U);
    paradice::config_singleton cfg_tbl(self, self.value);
    paradice::paradice_config cfg{};
    cfg.chain_id = chain_id;
    cfg_tbl.set(cfg, self);

    const char* lbl_a = "plo-alice-p256-key";
    const char* lbl_b = "plo-bob-p256-key";
    const eosio::public_key pk_a = eosio::test_crypto::derive_pubkey_from_label(1U, lbl_a, std::strlen(lbl_a));
    const eosio::public_key pk_b = eosio::test_crypto::derive_pubkey_from_label(1U, lbl_b, std::strlen(lbl_b));

    const uint64_t plo4_tid = 401ULL;
    const uint64_t plo4_hid = 401ULL;
    const eosio::checksum256 gen_h = eosio::sha256("plo4-genesis", 12U);

    paradice::poker_tables_table ptbls(self, self.value);
    ptbls.emplace(self, [&](auto& row) {
        row.table_id              = plo4_tid;
        row.arena_variant         = static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM);
        row.game_type             = static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO4);
        row.max_seats             = 2U;
        row.small_blind_spx       = 5000LL;
        row.big_blind_spx         = 10000LL;
        row.action_timeout_sec    = 30U;
        row.reveal_timeout_sec    = 15U;
        row.current_hand_id       = plo4_hid;
        row.phase                 = static_cast<uint8_t>(paradice::poker_phase::BETTING_PREFLOP);
        row.street                = static_cast<uint8_t>(paradice::poker_street_enum::STREET_PREFLOP);
        row.state_seq             = 0U;
        row.prev_state_hash       = gen_h;
        row.pot_spx               = 15000LL;
        row.current_bet_spx       = 10000LL;
        row.last_full_raise_delta = 10000LL;
        row.full_raise_id         = 1U;
        row.button_seat           = 0U;
        row.action_on_seat        = 0U;

        paradice::chair_state c0{};
        c0.seat_index           = 0U;
        c0.player               = "alice"_n;
        c0.device_pubkey        = pk_a;
        c0.stack_spx            = 995000LL;
        c0.street_committed_spx = 5000LL;
        c0.total_committed_spx  = 5000LL;
        c0.status               = 1U;

        paradice::chair_state c1{};
        c1.seat_index           = 1U;
        c1.player               = "bob"_n;
        c1.device_pubkey        = pk_b;
        c1.stack_spx            = 990000LL;
        c1.street_committed_spx = 10000LL;
        c1.total_committed_spx  = 10000LL;
        c1.status               = 1U;

        row.chairs = {c0, c1};
    });

    paradice::decks_table decks(self, self.value);
    decks.emplace(self, [&](auto& row) {
        row.hand_id   = plo4_hid;
        row.table_id  = plo4_tid;
        row.state_seq = 0U;
    });

    std::array<uint8_t, 10> cards_none{};
    cards_none.fill(paradice::CARD_NONE);

    // 1. Over-pot raise in PLO4: SB (committed=5000, cur_bet=10000, pot=15000) -> call_needed=5000,
    //    pot_after_call=20000, max_pot_street_bet = 10000 + 20000 = 30000. Raising to 30001 MUST fail!
    {
        const eosio::checksum256 n_bad = eosio::sha256("plo4-n-bad", 10U);
        const auto b_bad = make_body_122_test(
            plo4_tid, plo4_hid, 1U,
            static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO4),
            static_cast<uint8_t>(paradice::poker_street_enum::STREET_PREFLOP),
            0U, "alice"_n,
            static_cast<uint8_t>(paradice::action_type_enum::ACT_RAISE),
            30001LL, 15000LL, cards_none, n_bad
        );
        const auto h_bad = make_state_hash_217_test(chain_id, self, gen_h, b_bad.data());
        const auto sig_bad = eosio::test_crypto::sign_digest_from_label(1U, lbl_a, std::strlen(lbl_a), h_bad);
        bool over_pot_rejected = false;
        try {
            con.playeract("alice"_n, plo4_tid, plo4_hid, 1U, gen_h,
                          static_cast<uint8_t>(paradice::action_type_enum::ACT_RAISE),
                          30001LL, {}, {}, n_bad, sig_bad);
        } catch (const std::exception& e) {
            over_pot_rejected = (std::string(e.what()).find("PLO bet/raise exceeds pot-limit maximum") != std::string::npos);
        }
        eosio::check((over_pot_rejected), "over_pot_rejected");
    }

    // 2. Exact pot-limit raise to 30000 MUST succeed!
    const eosio::checksum256 n1 = eosio::sha256("plo4-n1", 7U);
    const auto b1 = make_body_122_test(
        plo4_tid, plo4_hid, 1U,
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO4),
        static_cast<uint8_t>(paradice::poker_street_enum::STREET_PREFLOP),
        0U, "alice"_n,
        static_cast<uint8_t>(paradice::action_type_enum::ACT_RAISE),
        30000LL, 15000LL, cards_none, n1
    );
    const auto h1 = make_state_hash_217_test(chain_id, self, gen_h, b1.data());
    const auto sig1 = eosio::test_crypto::sign_digest_from_label(1U, lbl_a, std::strlen(lbl_a), h1);
    con.playeract("alice"_n, plo4_tid, plo4_hid, 1U, gen_h,
                  static_cast<uint8_t>(paradice::action_type_enum::ACT_RAISE),
                  30000LL, {}, {}, n1, sig1);
    {
        const auto& t_after1 = ptbls.get(plo4_tid);
        eosio::check((t_after1.pot_spx == 40000LL), "t_after1.pot_spx == 40000LL");
        eosio::check((t_after1.current_bet_spx == 30000LL), "t_after1.current_bet_spx == 30000LL");
        eosio::check((t_after1.chairs[0U].street_committed_spx == 30000LL), "t_after1.chairs[0U].street_committed_spx == 30000LL");
        eosio::check((t_after1.chairs[0U].stack_spx == 970000LL), "t_after1.chairs[0U].stack_spx == 970000LL");
        eosio::check((t_after1.chairs[0U].status == 1U), "t_after1.chairs[0U].status == 1U");
    }

    // 3. Deep-stack `ACT_ALL_IN` by Bob (BB: street_committed=10000, stack=990000 -> 1,000,000 total):
    //    Facing cur_bet=30000, pot=40000 -> call_needed=20000, pot_after_call=60000 -> max_pot_street_bet = 90000!
    //    Must clamp target_street_bet to 90000, leaving Bob with stack=910000 and status == 1U (NOT 4U)!
    const eosio::checksum256 n2 = eosio::sha256("plo4-n2", 7U);
    const auto b2 = make_body_122_test(
        plo4_tid, plo4_hid, 2U,
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO4),
        static_cast<uint8_t>(paradice::poker_street_enum::STREET_PREFLOP),
        1U, "bob"_n,
        static_cast<uint8_t>(paradice::action_type_enum::ACT_ALL_IN),
        0LL, 40000LL, cards_none, n2
    );
    const auto h2 = make_state_hash_217_test(chain_id, self, h1, b2.data());
    const auto sig2 = eosio::test_crypto::sign_digest_from_label(1U, lbl_b, std::strlen(lbl_b), h2);
    con.playeract("bob"_n, plo4_tid, plo4_hid, 2U, h1,
                  static_cast<uint8_t>(paradice::action_type_enum::ACT_ALL_IN),
                  0LL, {}, {}, n2, sig2);
    {
        const auto& t_after2 = ptbls.get(plo4_tid);
        eosio::check((t_after2.current_bet_spx == 90000LL), "t_after2.current_bet_spx == 90000LL");
        eosio::check((t_after2.pot_spx == 120000LL), "t_after2.pot_spx == 120000LL");
        eosio::check((t_after2.chairs[1U].street_committed_spx == 90000LL), "t_after2.chairs[1U].street_committed_spx == 90000LL");
        eosio::check((t_after2.chairs[1U].stack_spx == 910000LL), "t_after2.chairs[1U].stack_spx == 910000LL");
        eosio::check((t_after2.chairs[1U].status == 1U), "t_after2.chairs[1U].status == 1U"); // Still ACTIVE since stack_spx > 0!
    }

    // 4. `PLO5` postflop over-pot `ACT_BET` rejection + short-stack `ACT_ALL_IN` transition to status=4U
    const uint64_t plo5_tid = 402ULL;
    const uint64_t plo5_hid = 402ULL;
    const eosio::checksum256 gen5_h = eosio::sha256("plo5-genesis", 12U);
    ptbls.emplace(self, [&](auto& row) {
        row.table_id              = plo5_tid;
        row.arena_variant         = static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM);
        row.game_type             = static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO5);
        row.max_seats             = 2U;
        row.small_blind_spx       = 5000LL;
        row.big_blind_spx         = 10000LL;
        row.action_timeout_sec    = 30U;
        row.reveal_timeout_sec    = 15U;
        row.current_hand_id       = plo5_hid;
        row.phase                 = static_cast<uint8_t>(paradice::poker_phase::BETTING_FLOP);
        row.street                = static_cast<uint8_t>(paradice::poker_street_enum::STREET_FLOP);
        row.state_seq             = 0U;
        row.prev_state_hash       = gen5_h;
        row.pot_spx               = 50000LL;
        row.current_bet_spx       = 0LL;
        row.last_full_raise_delta = 10000LL;
        row.full_raise_id         = 1U;
        row.button_seat           = 0U;
        row.action_on_seat        = 0U;

        paradice::chair_state c0{};
        c0.seat_index = 0U; c0.player = "alice"_n; c0.device_pubkey = pk_a;
        c0.stack_spx = 200000LL; c0.status = 1U;
        paradice::chair_state c1{};
        c1.seat_index = 1U; c1.player = "bob"_n; c1.device_pubkey = pk_b;
        c1.stack_spx = 35000LL; c1.status = 1U; // Short stack <= max pot raise!
        row.chairs = {c0, c1};
    });
    decks.emplace(self, [&](auto& row) {
        row.hand_id     = plo5_hid;
        row.table_id    = plo5_tid;
        row.board_cards = {0U, 5U, 10U};
    });

    std::array<uint8_t, 10> flop_pad{};
    flop_pad.fill(paradice::CARD_NONE);
    flop_pad[0U] = 0U; flop_pad[1U] = 5U; flop_pad[2U] = 10U;

    // PLO5 postflop bet 50001 (> pot=50000) MUST fail
    {
        const eosio::checksum256 n5_bad = eosio::sha256("plo5-nbad", 9U);
        const auto b5_bad = make_body_122_test(
            plo5_tid, plo5_hid, 1U,
            static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO5),
            static_cast<uint8_t>(paradice::poker_street_enum::STREET_FLOP),
            0U, "alice"_n,
            static_cast<uint8_t>(paradice::action_type_enum::ACT_BET),
            50001LL, 50000LL, flop_pad, n5_bad
        );
        const auto h5_bad = make_state_hash_217_test(chain_id, self, gen5_h, b5_bad.data());
        const auto s5_bad = eosio::test_crypto::sign_digest_from_label(1U, lbl_a, std::strlen(lbl_a), h5_bad);
        bool plo5_over_rejected = false;
        try {
            con.playeract("alice"_n, plo5_tid, plo5_hid, 1U, gen5_h,
                          static_cast<uint8_t>(paradice::action_type_enum::ACT_BET),
                          50001LL, {}, {}, n5_bad, s5_bad);
        } catch (const std::exception&) {
            plo5_over_rejected = true;
        }
        eosio::check((plo5_over_rejected), "plo5_over_rejected");
    }

    // PLO5 exact pot bet 50000 by Alice, then short-stack `ACT_ALL_IN` (35000) by Bob -> status == 4U!
    const eosio::checksum256 n5_1 = eosio::sha256("plo5-n1", 7U);
    const auto b5_1 = make_body_122_test(
        plo5_tid, plo5_hid, 1U,
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO5),
        static_cast<uint8_t>(paradice::poker_street_enum::STREET_FLOP),
        0U, "alice"_n,
        static_cast<uint8_t>(paradice::action_type_enum::ACT_BET),
        50000LL, 50000LL, flop_pad, n5_1
    );
    const auto h5_1 = make_state_hash_217_test(chain_id, self, gen5_h, b5_1.data());
    const auto s5_1 = eosio::test_crypto::sign_digest_from_label(1U, lbl_a, std::strlen(lbl_a), h5_1);
    con.playeract("alice"_n, plo5_tid, plo5_hid, 1U, gen5_h,
                  static_cast<uint8_t>(paradice::action_type_enum::ACT_BET),
                  50000LL, {}, {}, n5_1, s5_1);

    const eosio::checksum256 n5_2 = eosio::sha256("plo5-n2", 7U);
    const auto b5_2 = make_body_122_test(
        plo5_tid, plo5_hid, 2U,
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO5),
        static_cast<uint8_t>(paradice::poker_street_enum::STREET_FLOP),
        1U, "bob"_n,
        static_cast<uint8_t>(paradice::action_type_enum::ACT_ALL_IN),
        0LL, 100000LL, flop_pad, n5_2
    );
    const auto h5_2 = make_state_hash_217_test(chain_id, self, h5_1, b5_2.data());
    const auto s5_2 = eosio::test_crypto::sign_digest_from_label(1U, lbl_b, std::strlen(lbl_b), h5_2);
    con.playeract("bob"_n, plo5_tid, plo5_hid, 2U, h5_1,
                  static_cast<uint8_t>(paradice::action_type_enum::ACT_ALL_IN),
                  0LL, {}, {}, n5_2, s5_2);
    eosio::check((ptbls.get(plo5_tid).chairs[1U].stack_spx == 0LL), "ptbls.get(plo5_tid).chairs[1U].stack_spx == 0LL");
    eosio::check((ptbls.get(plo5_tid).chairs[1U].status == 4U), "ptbls.get(plo5_tid).chairs[1U].status == 4U");
}

void test_short_deck_36card_evaluator_invariants() {
    // 1. Exhaustively verify all C(36, 5) = 376,992 Short Deck 5-card hands map onto 1..1404 with exact counts
    std::array<uint32_t, 9> cat_counts{};
    cat_counts.fill(0U);
    std::array<bool, 1405> seen_scores{};
    seen_scores.fill(false);

    for (uint8_t c0 = 16U; c0 < 48U; ++c0) {
        for (uint8_t c1 = static_cast<uint8_t>(c0 + 1U); c1 < 49U; ++c1) {
            for (uint8_t c2 = static_cast<uint8_t>(c1 + 1U); c2 < 50U; ++c2) {
                for (uint8_t c3 = static_cast<uint8_t>(c2 + 1U); c3 < 51U; ++c3) {
                    for (uint8_t c4 = static_cast<uint8_t>(c3 + 1U); c4 < 52U; ++c4) {
                        const uint16_t sc = paradice::eval_short_deck_5cards({c0, c1, c2, c3, c4});
                        eosio::check((sc >= 1U && sc <= 1404U), "sc >= 1U && sc <= 1404U");
                        seen_scores[sc] = true;
                        if (sc <= 120U)       ++cat_counts[0U]; // HIGH_CARD
                        else if (sc <= 624U)  ++cat_counts[1U]; // ONE_PAIR
                        else if (sc <= 876U)  ++cat_counts[2U]; // TWO_PAIR
                        else if (sc <= 1128U) ++cat_counts[3U]; // THREE_OF_A_KIND
                        else if (sc <= 1134U) ++cat_counts[4U]; // STRAIGHT
                        else if (sc <= 1206U) ++cat_counts[5U]; // FULL_HOUSE
                        else if (sc <= 1326U) ++cat_counts[6U]; // FLUSH
                        else if (sc <= 1398U) ++cat_counts[7U]; // FOUR_OF_A_KIND
                        else                  ++cat_counts[8U]; // STRAIGHT_FLUSH
                    }
                }
            }
        }
    }
    for (size_t s = 1U; s <= 1404U; ++s) {
        eosio::check((seen_scores[s]), "seen_scores[s]");
    }
    eosio::check((cat_counts[0U] == 122400U), "cat_counts[0U] == 122400U"); // HIGH_CARD
    eosio::check((cat_counts[1U] == 193536U), "cat_counts[1U] == 193536U"); // ONE_PAIR
    eosio::check((cat_counts[2U] == 36288U), "cat_counts[2U] == 36288U");  // TWO_PAIR
    eosio::check((cat_counts[3U] == 16128U), "cat_counts[3U] == 16128U");  // THREE_OF_A_KIND
    eosio::check((cat_counts[4U] == 6120U), "cat_counts[4U] == 6120U");   // STRAIGHT
    eosio::check((cat_counts[5U] == 1728U), "cat_counts[5U] == 1728U");   // FULL_HOUSE
    eosio::check((cat_counts[6U] == 480U), "cat_counts[6U] == 480U");    // FLUSH
    eosio::check((cat_counts[7U] == 288U), "cat_counts[7U] == 288U");    // FOUR_OF_A_KIND
    eosio::check((cat_counts[8U] == 24U), "cat_counts[8U] == 24U");     // STRAIGHT_FLUSH

    // 2. Short Deck Rule A: `A-6-7-8-9` Straight > Aces Trips AND < `6-7-8-9-T` Straight; `A-6-7-8-9` suited SF
    using sp8depoker::make_card;
    const uint16_t trips_aces = paradice::eval_short_deck_5cards({
        make_card(12U, 0U), make_card(12U, 1U), make_card(12U, 2U), make_card(11U, 3U), make_card(10U, 0U)
    });
    const uint16_t wheel_9_st = paradice::eval_short_deck_5cards({
        make_card(12U, 3U), make_card(4U, 0U), make_card(5U, 1U), make_card(6U, 2U), make_card(7U, 0U)
    });
    const uint16_t ten_hi_st = paradice::eval_short_deck_5cards({
        make_card(4U, 0U), make_card(5U, 1U), make_card(6U, 2U), make_card(7U, 3U), make_card(8U, 0U)
    });
    eosio::check((trips_aces == 1128U), "trips_aces == 1128U");
    eosio::check((wheel_9_st == 1129U), "wheel_9_st == 1129U");
    eosio::check((ten_hi_st == 1130U), "ten_hi_st == 1130U");
    eosio::check((trips_aces < wheel_9_st && wheel_9_st < ten_hi_st), "trips_aces < wheel_9_st && wheel_9_st < ten_hi_st");

    // 7-card `A-6-7-8-9` suited Straight Flush vs Quads Aces
    const auto sf_9_ev = paradice::eval_short_deck_7cards_full({
        make_card(12U, 2U), make_card(4U, 2U), make_card(5U, 2U), make_card(6U, 2U), make_card(7U, 2U),
        make_card(11U, 0U), make_card(10U, 1U)
    });
    const uint16_t quads_aces = paradice::eval_short_deck_5cards({
        make_card(12U, 0U), make_card(12U, 1U), make_card(12U, 2U), make_card(12U, 3U), make_card(11U, 0U)
    });
    eosio::check((quads_aces == 1398U), "quads_aces == 1398U");
    eosio::check((sf_9_ev.score == 1399U && sf_9_ev.category == 8U && std::string(sf_9_ev.category_name) == "STRAIGHT_FLUSH"), "sf_9_ev.score == 1399U && sf_9_ev.category == 8U && std::string(sf_9_ev.categ...");
    eosio::check((sf_9_ev.score > quads_aces), "sf_9_ev.score > quads_aces");

    // 3. Short Deck Rule B: Flush strictly outranks Full House (`FLUSH > FULL_HOUSE`)
    const auto fh_aces_kings = paradice::eval_short_deck_7cards_full({
        make_card(12U, 0U), make_card(12U, 1U), make_card(12U, 2U),
        make_card(11U, 0U), make_card(11U, 1U), make_card(4U, 3U), make_card(5U, 3U)
    });
    const auto low_flush = paradice::eval_short_deck_7cards_full({
        make_card(4U, 1U), make_card(5U, 1U), make_card(6U, 1U),
        make_card(7U, 1U), make_card(9U, 1U), make_card(11U, 0U), make_card(10U, 2U)
    });
    eosio::check((fh_aces_kings.category == 5U && std::string(fh_aces_kings.category_name) == "FULL_HOUSE"), "fh_aces_kings.category == 5U && FULL_HOUSE");
    eosio::check((low_flush.category == 6U && std::string(low_flush.category_name) == "FLUSH"), "low_flush.category == 6U && std::string(low_flush.category_name) == \"FLUSH\"");
    eosio::check((low_flush.score > fh_aces_kings.score), "low_flush.score > fh_aces_kings.score");

    // 4. Reject ranks 2, 3, 4, 5 (`card_rank < 4`)
    for (uint8_t bad_r = 0U; bad_r < 4U; ++bad_r) {
        bool rejected = false;
        try {
            (void)paradice::eval_short_deck_5cards({
                make_card(bad_r, 0U), make_card(4U, 1U), make_card(5U, 2U), make_card(6U, 3U), make_card(12U, 0U)
            });
        } catch (const std::exception& e) {
            rejected = (std::string(e.what()).find("invalid card rank < 6 for Short Deck") != std::string::npos);
        }
        eosio::check((rejected), "rejected");
    }
}

void test_plo4_plo5_short_deck_showdown_and_revealtvhand() {
    using sp8depoker::make_card;
    const eosio::name self = "paradice.tv"_n;
    paradice::paradice_contract con(self, self);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth("guardian1"_n, true);

    paradice::config_singleton cfg_tbl(self, self.value);
    paradice::paradice_config cfg{};
    cfg_tbl.set(cfg, self);
    const auto tv_fx = seed_tv_committee_test(self, 2U, 3U);

    const r255::ristretto_point G = r255::basepoint();

    auto run_v1_and_v4_case = [&](
        uint64_t                    base_id,
        uint8_t                     game_type,
        const std::vector<uint8_t>& board5,
        const std::vector<uint8_t>& s0_cards,
        const std::vector<uint8_t>& s1_cards,
        uint8_t                     expected_winner_seat
    ) {
        const uint8_t dsize = (game_type == static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_SHORT_DECK)) ? 36U : 52U;
        const size_t hcnt   = s0_cards.size();
        eosio::check((s1_cards.size() == hcnt), "s1_cards.size() == hcnt");

        const auto ev0 = paradice::eval_paradice_hand_for_game(game_type, s0_cards, board5);
        const auto ev1 = paradice::eval_paradice_hand_for_game(game_type, s1_cards, board5);
        if (expected_winner_seat == 0U) {
            eosio::check((ev0.score > ev1.score), "ev0.score > ev1.score");
        } else {
            eosio::check((ev1.score > ev0.score), "ev1.score > ev0.score");
        }

        // Build Ristretto255 ElGamal deck + peer shares for slots 0..(2*hcnt - 1)
        std::vector<uint8_t> all_holes = s0_cards;
        all_holes.insert(all_holes.end(), s1_cards.begin(), s1_cards.end());
        std::vector<std::vector<uint8_t>> enc_cards(dsize, std::vector<uint8_t>(64U, 0U));
        std::vector<paradice::decrypt_share_record> all_shares;
        std::vector<r255::bytes32> sk_s0(all_holes.size()), sk_s1(all_holes.size());
        std::vector<r255::bytes32> pk_s0(all_holes.size()), pk_s1(all_holes.size());
        std::vector<uint8_t> hslots_0, hslots_1, all_slots;

        for (size_t sl = 0U; sl < all_holes.size(); ++sl) {
            const uint8_t slot_u8 = static_cast<uint8_t>(sl);
            all_slots.push_back(slot_u8);
            if (sl < hcnt) hslots_0.push_back(slot_u8);
            else           hslots_1.push_back(slot_u8);

            const r255::bytes32 r_sl = r255::u64_to_scalar_le(base_id * 100ULL + sl + 1ULL);
            sk_s0[sl] = r255::u64_to_scalar_le(base_id * 200ULL + sl + 1ULL);
            sk_s1[sl] = r255::u64_to_scalar_le(base_id * 300ULL + sl + 1ULL);
            pk_s0[sl] = r255::scalarmult_base_bytes(sk_s0[sl].data());
            pk_s1[sl] = r255::scalarmult_base_bytes(sk_s1[sl].data());

            const auto c1 = r255::point_scalarmult(G, r_sl.data());
            const auto d0 = r255::point_scalarmult(c1, sk_s0[sl].data());
            const auto d1 = r255::point_scalarmult(c1, sk_s1[sl].data());
            const auto c2 = r255::point_add(
                r255::hash_card_to_ristretto255_point(all_holes[sl]),
                r255::point_add(d0, d1)
            );
            const auto c1_b = r255::ristretto255_encode(c1);
            const auto c2_b = r255::ristretto255_encode(c2);
            std::memcpy(enc_cards[sl].data(), c1_b.data(), 32U);
            std::memcpy(enc_cards[sl].data() + 32U, c2_b.data(), 32U);

            const auto d0_b = r255::ristretto255_encode(d0);
            const auto d1_b = r255::ristretto255_encode(d1);
            paradice::decrypt_share_record r0{}, r1{};
            r0.seat_index = 0U; r0.card_slot = slot_u8; r0.share_point.assign(d0_b.begin(), d0_b.end());
            r1.seat_index = 1U; r1.card_slot = slot_u8; r1.share_point.assign(d1_b.begin(), d1_b.end());
            all_shares.push_back(r0);
            all_shares.push_back(r1);
        }

        // Part A: V1 Public `showdown`
        const uint64_t v1_tid = base_id;
        const uint64_t v1_hid = base_id;
        paradice::slot_pks_table spks_v1(self, v1_hid);
        for (size_t sl = 0U; sl < all_holes.size(); ++sl) {
            spks_v1.emplace(self, [&](auto& r) {
                r.slot_key = sl; r.seat_index = 0U; r.card_slot = static_cast<uint8_t>(sl);
                r.slot_pubkey_32b.assign(pk_s0[sl].begin(), pk_s0[sl].end()); r.is_hole_slot = (sl < hcnt);
            });
            spks_v1.emplace(self, [&](auto& r) {
                r.slot_key = (1ULL << 8U) | sl; r.seat_index = 1U; r.card_slot = static_cast<uint8_t>(sl);
                r.slot_pubkey_32b.assign(pk_s1[sl].begin(), pk_s1[sl].end()); r.is_hole_slot = (sl >= hcnt);
            });
        }
        paradice::decks_table decks(self, self.value);
        decks.emplace(self, [&](auto& r) {
            r.hand_id               = v1_hid;
            r.table_id              = v1_tid;
            r.rekey_done_mask       = 0x03U;
            r.encrypted_cards       = enc_cards;
            r.decrypt_shares        = all_shares;
            r.hole_slot_assignments = all_slots;
            r.board_cards           = board5;
        });
        paradice::poker_tables_table ptbls(self, self.value);
        ptbls.emplace(self, [&](auto& r) {
            r.table_id        = v1_tid;
            r.arena_variant   = static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM);
            r.game_type       = game_type;
            r.max_seats       = 2U;
            r.rake_bps        = 0U;
            r.current_hand_id = v1_hid;
            r.phase           = static_cast<uint8_t>(paradice::poker_phase::SHOWDOWN);
            r.pot_spx         = 200000LL;
            r.button_seat     = 0U;
            paradice::chair_state c0{};
            c0.seat_index = 0U; c0.player = "alice"_n; c0.status = 1U; c0.total_committed_spx = 100000LL;
            paradice::chair_state c1{};
            c1.seat_index = 1U; c1.player = "bob"_n; c1.status = 1U; c1.total_committed_spx = 100000LL;
            r.chairs = {c0, c1};
        });

        con.showdown(v1_tid, v1_hid, {0U, 1U}, all_holes, {});
        eosio::check((ptbls.get(v1_tid).chairs[expected_winner_seat].stack_spx == 200000LL), "ptbls.get(v1_tid).chairs[expected_winner_seat].stack_spx == 200000LL");
        eosio::check((ptbls.get(v1_tid).chairs[1U - expected_winner_seat].stack_spx == 0LL), "ptbls.get(v1_tid).chairs[1U - expected_winner_seat].stack_spx == 0LL");

        // Part B: V4 Arena TV `+900s` `revealtvhand` verifying exact 2/4/5-card `zk_eval_score`!
        const uint64_t v4_tid = base_id + 10ULL;
        const uint64_t v4_hid = base_id + 10ULL;
        paradice::devices_table devs(self, self.value);
        devs.emplace(self, [&](auto& r) {
            r.device_id = v4_tid * 10ULL + 0ULL; r.owner_account = "alice"_n;
            r.staked_spx = 500000000LL; r.locked_liability_spx = 100000LL; r.status = 0U;
        });
        devs.emplace(self, [&](auto& r) {
            r.device_id = v4_tid * 10ULL + 1ULL; r.owner_account = "bob"_n;
            r.staked_spx = 500000000LL; r.locked_liability_spx = 100000LL; r.status = 0U;
        });

        ptbls.emplace(self, [&](auto& r) {
            r.table_id      = v4_tid;
            r.arena_variant = static_cast<uint8_t>(paradice::arena_variant::V4_CHAMPIONSHIP);
            r.game_type     = game_type;
            r.max_seats     = 2U;
        });

        paradice::slot_pks_table spks_v4(self, v4_hid);
        for (size_t sl = 0U; sl < all_holes.size(); ++sl) {
            spks_v4.emplace(self, [&](auto& r) {
                r.slot_key = sl; r.seat_index = 0U; r.card_slot = static_cast<uint8_t>(sl);
                r.slot_pubkey_32b.assign(pk_s0[sl].begin(), pk_s0[sl].end()); r.is_hole_slot = (sl < hcnt);
            });
            spks_v4.emplace(self, [&](auto& r) {
                r.slot_key = (1ULL << 8U) | sl; r.seat_index = 1U; r.card_slot = static_cast<uint8_t>(sl);
                r.slot_pubkey_32b.assign(pk_s1[sl].begin(), pk_s1[sl].end()); r.is_hole_slot = (sl >= hcnt);
            });
        }

        auto build_hc_v2 = [&](uint8_t seat_u, const std::vector<uint8_t>& slots, const std::vector<uint8_t>& cards,
                               const std::vector<uint8_t>& salt32, const std::vector<std::vector<uint8_t>>& sclrs) {
            std::vector<uint8_t> pre;
            const char tag_h[] = "SP8DE_HOLE_V2";
            pre.insert(pre.end(), tag_h, tag_h + 13);
            uint8_t hdr[10] = {0U};
            write_le64_test(hdr, v4_hid);
            hdr[8] = seat_u;
            hdr[9] = static_cast<uint8_t>(slots.size());
            pre.insert(pre.end(), hdr, hdr + 10);
            pre.insert(pre.end(), slots.begin(), slots.end());
            pre.insert(pre.end(), cards.begin(), cards.end());
            pre.insert(pre.end(), salt32.begin(), salt32.end());
            for (const auto& sc : sclrs) {
                pre.insert(pre.end(), sc.begin(), sc.end());
            }
            return eosio::sha256(reinterpret_cast<const char*>(pre.data()), static_cast<uint32_t>(pre.size()));
        };

        std::vector<uint8_t> salt0(32U, 0x31U), salt1(32U, 0x32U);
        std::vector<std::vector<uint8_t>> sclrs0, sclrs1, all_salts, all_sclrs;
        for (size_t h = 0U; h < hcnt; ++h) {
            sclrs0.emplace_back(sk_s0[h].begin(), sk_s0[h].end());
            all_salts.push_back(h == 0U ? salt0 : std::vector<uint8_t>{});
            all_sclrs.push_back(sclrs0.back());
        }
        for (size_t h = 0U; h < hcnt; ++h) {
            sclrs1.emplace_back(sk_s1[hcnt + h].begin(), sk_s1[hcnt + h].end());
            all_salts.push_back(h == 0U ? salt1 : std::vector<uint8_t>{});
            all_sclrs.push_back(sclrs1.back());
        }

        const auto [epk0, ciph0] = tv_fx.encrypt_seat_tv_cipher(v4_hid, 0U, base_id * 10ULL + 1ULL, s0_cards, salt0, sclrs0);
        const auto [epk1, ciph1] = tv_fx.encrypt_seat_tv_cipher(v4_hid, 1U, base_id * 10ULL + 2ULL, s1_cards, salt1, sclrs1);

        paradice::tv_eval_commitment tc0{}, tc1{};
        tc0.seat_index = 0U; tc0.player = "alice"_n; tc0.device_id = v4_tid * 10ULL + 0ULL;
        tc0.hole_slots = hslots_0; tc0.zk_eval_score = ev0.score;
        tc0.v4_eval_hold_spx = 100000LL;
        tc0.hole_commit_hash = build_hc_v2(0U, hslots_0, s0_cards, salt0, sclrs0);
        tc0.tv_ephem_pk      = epk0;
        tc0.tv_cipher        = ciph0;

        tc1.seat_index = 1U; tc1.player = "bob"_n; tc1.device_id = v4_tid * 10ULL + 1ULL;
        tc1.hole_slots = hslots_1; tc1.zk_eval_score = ev1.score;
        tc1.v4_eval_hold_spx = 100000LL;
        tc1.hole_commit_hash = build_hc_v2(1U, hslots_1, s1_cards, salt1, sclrs1);
        tc1.tv_ephem_pk      = epk1;
        tc1.tv_cipher        = ciph1;

        // Peer shares only (`seat_index != tc.seat_index`) + guardian `for_arena_tv` shares
        std::vector<paradice::decrypt_share_record> peer_only_shares;
        for (const auto& ds : all_shares) {
            const bool is_s0_slot = (ds.card_slot < hcnt);
            if ((is_s0_slot && ds.seat_index == 1U) || (!is_s0_slot && ds.seat_index == 0U)) {
                peer_only_shares.push_back(ds);
            }
        }
        for (const auto& gs : tv_fx.make_guardian_tv_shares_for_seat_ord(0U, epk0)) peer_only_shares.push_back(gs);
        for (const auto& gs : tv_fx.make_guardian_tv_shares_for_seat_ord(1U, epk1)) peer_only_shares.push_back(gs);

        decks.emplace(self, [&](auto& r) {
            r.hand_id                 = v4_hid;
            r.table_id                = v4_tid;
            r.rekey_done_mask         = 0x03U;
            r.guarded_tv_guardian_ids = tv_fx.guardian_ids;
            r.encrypted_cards         = enc_cards;
            r.decrypt_shares          = peer_only_shares;
            r.board_cards             = board5;
            r.tv_delay_active         = true;
            r.tv_reveal_at            = eosio::time_point_sec(eosio::test_env::mock_now_sec() - 5U);
            r.tv_commitments          = {tc0, tc1};
        });

        con.revealtvhand("guardian1"_n, v4_tid, v4_hid, all_holes, all_salts, all_sclrs);
        const auto& rev_dk = decks.get(v4_hid);
        eosio::check((rev_dk.tv_revealed), "rev_dk.tv_revealed");
        eosio::check((rev_dk.revealed_hole_cards == all_holes), "rev_dk.revealed_hole_cards == all_holes");
        eosio::check((devs.get(v4_tid * 10ULL + 0ULL).locked_liability_spx == 0LL), "devs.get(v4_tid * 10ULL + 0ULL).locked_liability_spx == 0LL");
        eosio::check((devs.get(v4_tid * 10ULL + 1ULL).locked_liability_spx == 0LL), "devs.get(v4_tid * 10ULL + 1ULL).locked_liability_spx == 0LL");
        eosio::check((devs.get(v4_tid * 10ULL + 0ULL).status == 0U), "devs.get(v4_tid * 10ULL + 0ULL).status == 0U");
        eosio::check((devs.get(v4_tid * 10ULL + 1ULL).status == 0U), "devs.get(v4_tid * 10ULL + 1ULL).status == 0U");
    };

    // Case 1: PLO4 — Seat 0 holds 4 spades (As,Ks,Qs,Js) on board (Ts,9s,2c,2d,7h) -> ONLY Pair of 2s in 2-of-4 PLO!
    // Seat 1 holds (7c,7d,3h,4c) -> 7s full of 2s Full House! Seat 1 MUST win!
    run_v1_and_v4_case(
        500ULL,
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO4),
        {make_card(8U, 3U), make_card(7U, 3U), make_card(0U, 0U), make_card(0U, 1U), make_card(5U, 2U)},
        {make_card(12U, 3U), make_card(11U, 3U), make_card(10U, 3U), make_card(9U, 3U)},
        {make_card(5U, 0U), make_card(5U, 1U), make_card(1U, 2U), make_card(2U, 0U)},
        1U
    );

    // Case 2: PLO5 — Seat 0 holds 5 cards (Qd,Jc,Ac,Ad,4h) making Q-high straight (Q-J-T-9-8) vs Seat 1 Set of 8s
    run_v1_and_v4_case(
        600ULL,
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO5),
        {make_card(8U, 0U), make_card(7U, 1U), make_card(6U, 2U), make_card(0U, 3U), make_card(1U, 3U)},
        {make_card(10U, 1U), make_card(9U, 0U), make_card(12U, 0U), make_card(12U, 1U), make_card(2U, 2U)},
        {make_card(6U, 0U), make_card(6U, 1U), make_card(11U, 0U), make_card(11U, 1U), make_card(3U, 2U)},
        0U
    );

    // Case 3: SHORT_DECK — Seat 0 Flush (Ah,Jh on Th,8h,6h,Td,Tc) strictly beats Seat 1 Full House (6c,6d -> T-T-T-6-6)!
    run_v1_and_v4_case(
        700ULL,
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_SHORT_DECK),
        {make_card(8U, 2U), make_card(6U, 2U), make_card(4U, 2U), make_card(8U, 1U), make_card(8U, 0U)},
        {make_card(12U, 2U), make_card(9U, 2U)},
        {make_card(4U, 0U), make_card(4U, 1U)},
        0U
    );
}

void test_real_p256_ecdsa_slashequiv_217b_non_encumbering_50_30_20() {
    struct synth_guard {
        bool prev;
        synth_guard() : prev(eosio::test_env::allow_synthetic_sig_recovery()) {
            eosio::test_env::set_allow_synthetic_sig_recovery(false);
        }
        ~synth_guard() { eosio::test_env::set_allow_synthetic_sig_recovery(prev); }
    } guard;
    eosio::check((!eosio::test_env::allow_synthetic_sig_recovery()), "!eosio::test_env::allow_synthetic_sig_recovery()");

    const eosio::name self = "paradice.eq"_n;
    paradice::paradice_contract con(self, self);
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth("challenger1"_n, true);

    const eosio::checksum256 chain_id = eosio::sha256("sp8de-real-p256-equiv-chain", 27U);
    paradice::config_singleton cfg_tbl(self, self.value);
    paradice::paradice_config cfg{};
    cfg.chain_id = chain_id;
    cfg_tbl.set(cfg, self);

    const char* key_label = "round3-offender-real-nist-p256";
    const eosio::public_key offender_pk = eosio::test_crypto::derive_pubkey_from_label(
        1U, key_label, std::strlen(key_label)
    );

    const uint64_t dev_id    = 77ULL;
    const uint64_t table_id  = 88ULL;
    const uint64_t hand_id   = 99ULL;
    const uint32_t state_seq = 17U;

    paradice::devices_table devs(self, self.value);
    devs.emplace(self, [&](auto& row) {
        row.device_id            = dev_id;
        row.owner_account        = "mallory"_n;
        row.device_pubkey        = offender_pk;
        row.staked_spx           = 80000000LL; // 8,000.0000 SPX total staked
        row.locked_liability_spx = 50000000LL; // 5,000.0000 SPX active Play Stake (MUST NOT BE ENCUMBERED)
        row.unbonding_spx        = 10000000LL; // 1,000.0000 SPX unbonding
        row.status               = static_cast<uint8_t>(paradice::device_status::ACTIVE);
    });

    paradice::poker_tables_table ptbls(self, self.value);
    ptbls.emplace(self, [&](auto& row) {
        row.table_id                = table_id;
        row.required_play_stake_spx = 50000000LL; // 5,000.0000 SPX slash requirement
    });

    const eosio::checksum256 prev_hash = eosio::sha256("prev-state-seq-16", 17U);
    std::array<uint8_t, 10> cards_pad{};
    cards_pad.fill(paradice::CARD_NONE);

    // Non-zero bytes at [20..22] (`game_type=2`, `street=2`, `actor_seat=1`) verify clean `read_le32_raw(+16U)`
    const auto body_a = make_body_122_test(
        table_id, hand_id, state_seq,
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO4),
        static_cast<uint8_t>(paradice::poker_street_enum::STREET_FLOP),
        1U, "mallory"_n,
        static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL),
        20000LL, 60000LL, cards_pad,
        eosio::sha256("qrng-equiv-a", 12U)
    );
    const auto body_b = make_body_122_test(
        table_id, hand_id, state_seq,
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO4),
        static_cast<uint8_t>(paradice::poker_street_enum::STREET_FLOP),
        1U, "mallory"_n,
        static_cast<uint8_t>(paradice::action_type_enum::ACT_RAISE),
        50000LL, 90000LL, cards_pad,
        eosio::sha256("qrng-equiv-b", 12U)
    );

    const eosio::checksum256 dig_a = make_state_hash_217_test(chain_id, self, prev_hash, body_a.data());
    const eosio::checksum256 dig_b = make_state_hash_217_test(chain_id, self, prev_hash, body_b.data());
    const eosio::signature sig_a = eosio::test_crypto::sign_digest_from_label(1U, key_label, std::strlen(key_label), dig_a, true);
    const eosio::signature sig_b = eosio::test_crypto::sign_digest_from_label(1U, key_label, std::strlen(key_label), dig_b, true);

    const std::vector<uint8_t> vec_a(body_a.begin(), body_a.end());
    const std::vector<uint8_t> vec_b(body_b.begin(), body_b.end());

    // Negative 1: Synthetic mock signature MUST fail because `allow_synthetic_sig_recovery() == false`!
    {
        bool synth_rejected = false;
        try {
            con.slashequiv("challenger1"_n, table_id, hand_id, state_seq, dev_id, offender_pk,
                           prev_hash, vec_a, make_mock_r1_sig(0x11U), vec_b, sig_b);
        } catch (const std::exception&) {
            synth_rejected = true;
        }
        eosio::check((synth_rejected), "synth_rejected");
    }

    // Negative 2: Mismatched `state_seq` in `body_b` (`state_seq + 1` at bytes 16..19) MUST fail!
    {
        const auto body_wrong_seq = make_body_122_test(
            table_id, hand_id, state_seq + 1U,
            static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO4),
            static_cast<uint8_t>(paradice::poker_street_enum::STREET_FLOP),
            1U, "mallory"_n,
            static_cast<uint8_t>(paradice::action_type_enum::ACT_RAISE),
            50000LL, 90000LL, cards_pad,
            eosio::sha256("qrng-equiv-b", 12U)
        );
        const auto dig_ws = make_state_hash_217_test(chain_id, self, prev_hash, body_wrong_seq.data());
        const auto sig_ws = eosio::test_crypto::sign_digest_from_label(1U, key_label, std::strlen(key_label), dig_ws, true);
        bool seq_mismatch_rejected = false;
        try {
            con.slashequiv("challenger1"_n, table_id, hand_id, state_seq, dev_id, offender_pk,
                           prev_hash, vec_a, sig_a,
                           std::vector<uint8_t>(body_wrong_seq.begin(), body_wrong_seq.end()), sig_ws);
        } catch (const std::exception&) {
            seq_mismatch_rejected = true;
        }
        eosio::check((seq_mismatch_rejected), "seq_mismatch_rejected");
    }

    // Positive: Genuine 2-sig 217B P-256 ECDSA equivocation slashes non-encumberingly with exact 50/30/20 split!
    con.slashequiv("challenger1"_n, table_id, hand_id, state_seq, dev_id, offender_pk,
                   prev_hash, vec_a, sig_a, vec_b, sig_b);

    const auto& dev_after = devs.get(dev_id);
    // Unencumbered (30,000,000) + Unbonding (10,000,000) = 40,000,000 seized; active 50,000,000 Play Stake untouched!
    eosio::check((dev_after.locked_liability_spx == 50000000LL), "dev_after.locked_liability_spx == 50000000LL");
    eosio::check((dev_after.staked_spx == 50000000LL), "dev_after.staked_spx == 50000000LL");
    eosio::check((dev_after.unbonding_spx == 0LL), "dev_after.unbonding_spx == 0LL");
    eosio::check((dev_after.pending_slash_debt_spx == 10000000LL), "dev_after.pending_slash_debt_spx == 10000000LL");
    eosio::check((dev_after.status == static_cast<uint8_t>(paradice::device_status::SUSPENDED)), "dev_after.status == static_cast<uint8_t>(paradice::device_status::SUSPENDED)");

    paradice::disputes_table disps(self, self.value);
    const auto& disp = disps.get(1ULL);
    eosio::check((disp.slashed_total_spx == 40000000LL), "disp.slashed_total_spx == 40000000LL");
    eosio::check((disp.jackpot_paid_spx == 20000000LL), "disp.jackpot_paid_spx == 20000000LL"); // 50%
    eosio::check((disp.burned_spx == 12000000LL), "disp.burned_spx == 12000000LL");       // 30%
    eosio::check((disp.bounty_paid_spx == 8000000LL), "disp.bounty_paid_spx == 8000000LL");   // 20%
    eosio::check((disp.unpaid_debt_spx == 10000000LL), "disp.unpaid_debt_spx == 10000000LL");

    paradice::jackpot_pool_table jpots(self, self.value);
    eosio::check((jpots.get("paradice1s"_n.value).balance_spx == 20000000LL), "jpots.get(\"paradice1s\"_n.value).balance_spx == 20000000LL");

    // Duplicate replay for identical `(table_id, hand_id, state_seq, dev_id)` MUST fail!
    bool replay_rejected = false;
    try {
        con.slashequiv("challenger1"_n, table_id, hand_id, state_seq, dev_id, offender_pk,
                       prev_hash, vec_a, sig_a, vec_b, sig_b);
    } catch (const std::exception&) {
        replay_rejected = true;
    }
    eosio::check(replay_rejected, "duplicate slashequiv replay must be rejected");
}

// ============================================================================
// [SC-MED-03] Real-Crypto Contract Domain-Separation Tests (`regdevice`, `regchipgen`, `committicket`)
// ============================================================================
void test_sc_med_03_real_p256_cert_and_ticket_domain_separation() {
    struct synth_guard {
        bool prev;
        synth_guard() : prev(eosio::test_env::allow_synthetic_sig_recovery()) {
            eosio::test_env::set_allow_synthetic_sig_recovery(false);
        }
        ~synth_guard() { eosio::test_env::set_allow_synthetic_sig_recovery(prev); }
    } guard;
    eosio::check(!eosio::test_env::allow_synthetic_sig_recovery(), "synthetic sig recovery must be off");

    auto expect_throws_chk = [&](auto&& fn, const char* msg) {
        bool threw = false;
        try {
            fn();
        } catch (const std::exception&) {
            threw = true;
        }
        eosio::check(threw, msg);
    };

    const eosio::name self       = "paradice.m3"_n;
    const eosio::name other_self = "paradice.alt"_n;
    const eosio::checksum256 chain_a = eosio::sha256("sp8de-m3-chain-a", 16U);
    const eosio::checksum256 chain_b = eosio::sha256("sp8de-m3-chain-b", 16U);

    const char* ca_lbl   = "sc-med-03-contract-ca";
    const char* dev_lbl  = "sc-med-03-contract-dev";
    const char* chip_lbl = "sc-med-03-contract-chip";

    const eosio::public_key ca_pk = eosio::test_crypto::derive_pubkey_from_label(1U, ca_lbl, std::strlen(ca_lbl));
    std::array<uint8_t, 64> dev_raw64{}, chip_raw64{};
    const eosio::public_key dev_pk  = eosio::test_crypto::derive_pubkey_from_label(1U, dev_lbl, std::strlen(dev_lbl), &dev_raw64);
    const eosio::public_key chip_pk = eosio::test_crypto::derive_pubkey_from_label(1U, chip_lbl, std::strlen(chip_lbl), &chip_raw64);

    paradice::paradice_contract con(self, self);
    paradice::config_singleton cfg_tbl(self, self.value);
    paradice::paradice_config cfg{};
    cfg.chain_id           = chain_a;
    cfg.protocol_ca_pubkey = ca_pk;
    cfg.tv_threshold_t     = 2U;
    cfg_tbl.set(cfg, self);

    auto make_cert = [&](uint32_t serial, const std::array<uint8_t, 64>& raw64) {
        std::vector<uint8_t> c(72U, 0U);
        c[2U] = 1U;
        c[3U] = 1U;
        write_le32_test(c.data() + 4U, serial);
        std::memcpy(c.data() + 8U, raw64.data(), 64U);
        return c;
    };

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth("alice1111111"_n, true);
    eosio::test_env::set_auth("mallory11111"_n, true);
    eosio::test_env::set_auth("chipgen11111"_n, true);

    const auto dev_cert = make_cert(7001U, dev_raw64);
    const eosio::checksum256 dev_dig_ok = r255::compute_hbbi_hw_cert_digest_v2(chain_a, self, "alice1111111"_n, dev_cert);
    const eosio::signature   dev_sig_ok = eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), dev_dig_ok, true);

    // Cross-owner replay on `regdevice` MUST fail!
    expect_throws_chk([&]() {
        con.regdevice("mallory11111"_n, dev_pk, 7001U, dev_cert, dev_sig_ok,
                      make_dev_pop_sig(dev_lbl, chain_a, self, "mallory11111"_n, 7001U, dev_pk));
    }, "regdevice must reject cert signed for different owner");

    // Cross-chain replay on `regdevice` MUST fail!
    {
        const auto dig_wrong_chain = r255::compute_hbbi_hw_cert_digest_v2(chain_b, self, "alice1111111"_n, dev_cert);
        const auto sig_wrong_chain = eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), dig_wrong_chain, true);
        expect_throws_chk([&]() {
            con.regdevice("alice1111111"_n, dev_pk, 7001U, dev_cert, sig_wrong_chain,
                          make_dev_pop_sig(dev_lbl, chain_a, self, "alice1111111"_n, 7001U, dev_pk));
        }, "regdevice must reject cert signed for different chain_id");
    }

    // HW-03: valid HBBI cert but PoP signed for a different owner (mempool squatting) MUST fail
    expect_throws_chk([&]() {
        con.regdevice("alice1111111"_n, dev_pk, 7001U, dev_cert, dev_sig_ok,
                      make_dev_pop_sig(dev_lbl, chain_a, self, "mallory11111"_n, 7001U, dev_pk));
    }, "HW-03: regdevice must reject device PoP bound to a different owner");
    // HW-03: PoP signed by a key other than device_pubkey MUST fail
    expect_throws_chk([&]() {
        con.regdevice("alice1111111"_n, dev_pk, 7001U, dev_cert, dev_sig_ok,
                      make_dev_pop_sig(chip_lbl, chain_a, self, "alice1111111"_n, 7001U, dev_pk));
    }, "HW-03: regdevice must reject PoP not signed by device_pubkey");

    // Valid `regdevice` succeeds with real P-256 cert + sig + device PoP
    con.regdevice("alice1111111"_n, dev_pk, 7001U, dev_cert, dev_sig_ok,
                  make_dev_pop_sig(dev_lbl, chain_a, self, "alice1111111"_n, 7001U, dev_pk));

    // `regchipgen` real P-256 domain-separation check
    const auto chip_cert = make_cert(8001U, chip_raw64);
    const eosio::checksum256 chip_dig_ok = r255::compute_hbbi_hw_cert_digest_v2(chain_a, self, "chipgen11111"_n, chip_cert);
    const eosio::signature   chip_sig_ok = eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), chip_dig_ok, true);

    expect_throws_chk([&]() {
        con.regchipgen("mallory11111"_n, chip_pk, 8001U, chip_cert, chip_sig_ok);
    }, "regchipgen must reject cert signed for different owner");

    con.regchipgen("chipgen11111"_n, chip_pk, 8001U, chip_cert, chip_sig_ok);

    // Activate chip generator bond for `committicket`
    paradice::chip_generators_table chips(self, self.value);
    auto c_it = chips.find(1ULL);
    eosio::check(c_it != chips.end(), "registered chip must exist");
    chips.modify(c_it, self, [&](auto& row) {
        row.bond_spx = 2000000000LL;
        row.status   = 0U;
    });

    const r255::bytes32 a0 = r255::u64_to_scalar_le(987654ULL);
    const r255::bytes32 a1 = r255::u64_to_scalar_le(123456ULL);
    const eosio::checksum256 c0(r255::scalarmult_base_bytes(a0.data()));
    const eosio::checksum256 c1(r255::scalarmult_base_bytes(a1.data()));
    const eosio::checksum256 commit_h = make_ticket_commit_v2_test(1ULL, 1ULL, c0);
    const eosio::checksum256 frame_d  = eosio::sha256("real-frame-m3", 13U);

    // Ticket sigs bound to wrong chain_id, wrong contract, or wrong generator MUST fail!
    {
        const auto dig_bad_chain = r255::compute_ticket_hw_sig_digest_v3(chain_b, self, "chipgen11111"_n, 1ULL, 1ULL, frame_d, commit_h);
        const auto sig_bad_chain = eosio::test_crypto::sign_digest_from_label(1U, chip_lbl, std::strlen(chip_lbl), dig_bad_chain, true);
        expect_throws_chk([&]() {
            con.committicket("chipgen11111"_n, 1ULL, 1ULL, commit_h, {c0, c1}, {}, {}, frame_d, sig_bad_chain);
        }, "committicket must reject sig for wrong chain_id");

        const auto dig_bad_self = r255::compute_ticket_hw_sig_digest_v3(chain_a, other_self, "chipgen11111"_n, 1ULL, 1ULL, frame_d, commit_h);
        const auto sig_bad_self = eosio::test_crypto::sign_digest_from_label(1U, chip_lbl, std::strlen(chip_lbl), dig_bad_self, true);
        expect_throws_chk([&]() {
            con.committicket("chipgen11111"_n, 1ULL, 1ULL, commit_h, {c0, c1}, {}, {}, frame_d, sig_bad_self);
        }, "committicket must reject sig for wrong contract_self");

        const auto dig_bad_gen = r255::compute_ticket_hw_sig_digest_v3(chain_a, self, "mallory11111"_n, 1ULL, 1ULL, frame_d, commit_h);
        const auto sig_bad_gen = eosio::test_crypto::sign_digest_from_label(1U, chip_lbl, std::strlen(chip_lbl), dig_bad_gen, true);
        expect_throws_chk([&]() {
            con.committicket("chipgen11111"_n, 1ULL, 1ULL, commit_h, {c0, c1}, {}, {}, frame_d, sig_bad_gen);
        }, "committicket must reject sig for wrong generator");
    }

    // Valid `SP8DE_TICKET_HW_V3` signature succeeds!
    const auto dig_tk_ok = r255::compute_ticket_hw_sig_digest_v3(chain_a, self, "chipgen11111"_n, 1ULL, 1ULL, frame_d, commit_h);
    const auto sig_tk_ok = eosio::test_crypto::sign_digest_from_label(1U, chip_lbl, std::strlen(chip_lbl), dig_tk_ok, true);
    con.committicket("chipgen11111"_n, 1ULL, 1ULL, commit_h, {c0, c1}, {}, {}, frame_d, sig_tk_ok);

    paradice::tickets_table tks(self, self.value);
    eosio::check(tks.find(1ULL) != tks.end(), "ticket #1 must be committed with SP8DE_TICKET_HW_V3");
}

// ============================================================================
// [SC-CRIT-06] Single-Application Bot Vault PnL & Pre-Settle Solvency Guards
// ============================================================================
void test_vault_single_application_pnl_and_solvency() {
    auto expect_throws_chk = [&](auto&& fn, const char* msg) {
        bool threw = false;
        try {
            fn();
        } catch (const std::exception&) {
            threw = true;
        }
        eosio::check(threw, msg);
    };

    const eosio::name self  = "paradice.v6"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name creat = "botcreator11"_n;
    const eosio::name back1 = "botbacker111"_n;
    const eosio::name back2 = "botbacker222"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(creat, true);
    eosio::test_env::set_auth(back1, true);
    eosio::test_env::set_auth(back2, true);

    paradice::config_singleton cfg_tbl(self, self.value);
    paradice::paradice_config cfg{};
    cfg.spx_token_contract = tok;
    cfg.chain_id           = eosio::sha256("sp8de-crit06-chain", 18U);
    cfg_tbl.set(cfg, self);

    // Seed active devices #1, #2, #3 for `creat`, and table #1
    paradice::devices_table devs(self, self.value);
    for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
        devs.emplace(self, [&](auto& row) {
            row.device_id     = did;
            row.owner_account = creat;
            row.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x30U + did));
            row.staked_spx    = 500000000LL; // 50,000.0000 SPX
            row.status        = static_cast<uint8_t>(paradice::device_status::ACTIVE);
        });
    }

    paradice::poker_tables_table ptbls(self, self.value);
    ptbls.emplace(self, [&](auto& row) {
        row.table_id                = 1ULL;
        row.max_seats               = 6U;
        row.min_buyin_spx           = 1000000LL;
        row.max_buyin_spx           = 1000000000LL;
        row.required_play_stake_spx = 100000000LL;
        row.chairs.resize(6U);
        for (uint8_t i = 0U; i < 6U; ++i) row.chairs[i].seat_index = i;
    });

    // 1. Positive PnL (+500.0000 SPX on 1,500 + 8,500 SPX vault) -> single-application HWM + exact conservation!
    con.createvault(creat, 1ULL, 8000U, false, eosio::checksum256{});
    notify.on_spx_transfer(creat, self, eosio::asset(15000000LL, paradice::SPX_SYMBOL), "vault_bond:1");
    notify.on_spx_transfer(back1, self, eosio::asset(85000000LL, paradice::SPX_SYMBOL), "vault_back:1");

    // PARA-06: Externally backed vault deployment > eff_c_first (2,000 > 1,500 SPX) MUST revert!
    expect_throws_chk([&]() {
        con.vaultjoin(creat, 1ULL, 0U, 1ULL, 1ULL, 20000000LL);
    }, "PARA-06: externally backed vault deployment > eff_c_first must revert");

    con.vaultjoin(creat, 1ULL, 0U, 1ULL, 1ULL, 15000000LL); // deploys 1,500.0000 SPX (<= eff_c_first)
    // Simulate +500.0000 SPX table win (ending stack = 2,000.0000 SPX)
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& row) {
        row.chairs[0U].stack_spx = 20000000LL;
    });
    con.leaveptable(creat, 1ULL, 0U);

    paradice::bot_vaults_table vaults(self, self.value);
    {
        const auto& v_pre = vaults.get(1ULL);
        eosio::check(v_pre.locked_in_play_spx == 0LL, "locked_in_play_spx must return to 0 on exit");
        eosio::check(v_pre.epoch_net_pnl_spx == 5000000LL, "epoch_net_pnl_spx must record +500 SPX");
        eosio::check(v_pre.creator_first_loss_spx == 15000000LL, "creator_first_loss_spx must NOT be mutated pre-settleepoch");
        eosio::check(v_pre.backer_tvl_spx == 85000000LL, "backer_tvl_spx must NOT be mutated pre-settleepoch");
        eosio::check(v_pre.cumulative_net_pnl_spx == 0LL, "cumulative_net_pnl_spx must NOT be mutated pre-settleepoch");
    }

    // Pre-settleepoch solvency/NAV guards: withdrawvt, wdfirstloss, vault_back MUST revert!
    expect_throws_chk([&]() {
        con.withdrawvt(back1, 1ULL, 85000000ULL);
    }, "withdrawvt must revert before settleepoch");
    expect_throws_chk([&]() {
        con.wdfirstloss(creat, 1ULL, eosio::asset(1000000LL, paradice::SPX_SYMBOL));
    }, "wdfirstloss must revert before settleepoch");
    expect_throws_chk([&]() {
        notify.on_spx_transfer(back2, self, eosio::asset(1000000LL, paradice::SPX_SYMBOL), "vault_back:1");
    }, "vault_back must revert before settleepoch");

    // Settle epoch 1 -> single application: 80% of 500 = 400 backer, 20% = 100 creator!
    con.settleepoch(1ULL, 1ULL);
    {
        const auto& v_post = vaults.get(1ULL);
        eosio::check(v_post.epoch_net_pnl_spx == 0LL, "epoch_net_pnl_spx reset to 0");
        eosio::check(v_post.cumulative_net_pnl_spx == 5000000LL, "cumulative_net_pnl_spx == +500 SPX (NOT +1000)");
        eosio::check(v_post.high_water_mark_spx == 5000000LL, "high_water_mark_spx == +500 SPX");
        eosio::check(v_post.backer_tvl_spx == 89000000LL, "backer_tvl_spx == 8,900 SPX (NOT 9,300 or 9,400!)");
        eosio::check(v_post.creator_first_loss_spx == 16000000LL, "creator_first_loss_spx == 1,600 SPX");
        eosio::check(v_post.backer_tvl_spx + v_post.creator_first_loss_spx == 105000000LL, "exact conservation: 10,500 SPX");
    }

    eosio::test_env::clear_dispatched_actions();
    con.withdrawvt(back1, 1ULL, 85000000ULL);
    con.wdfirstloss(creat, 1ULL, eosio::asset(16000000LL, paradice::SPX_SYMBOL));
    int64_t total_out = 0LL;
    for (const auto& act : eosio::test_env::dispatched_actions()) {
        if (act.account == tok && act.act_name == "transfer"_n) {
            const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
            total_out += std::get<2>(args).amount;
        }
    }
    eosio::check(total_out == 105000000LL, "total withdrawn SPX must equal exact deposits + table PnL (10,500 SPX)");

    // 2. Negative PnL (-2,000.0000 SPX on 1,500 + 8,500 SPX vault) -> single deduction & loss redeploy guard!
    con.createvault(creat, 2ULL, 8000U, false, eosio::checksum256{});
    notify.on_spx_transfer(creat, self, eosio::asset(15000000LL, paradice::SPX_SYMBOL), "vault_bond:2");
    notify.on_spx_transfer(back1, self, eosio::asset(85000000LL, paradice::SPX_SYMBOL), "vault_back:2");

    con.vaultjoin(creat, 1ULL, 0U, 2ULL, 2ULL, 15000000LL);
    // Simulate -2,000.0000 SPX unsettled loss in state to test settleepoch first-loss + backer spill waterfall
    vaults.modify(vaults.find(2ULL), self, [&](auto& row) {
        row.locked_in_play_spx = 20000000LL;
    });
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& row) {
        row.chairs[0U].deployed_spx = 20000000LL;
        row.chairs[0U].stack_spx    = 0LL; // -2,000.0000 SPX loss
    });
    con.leaveptable(creat, 1ULL, 0U);
    eosio::check(vaults.get(2ULL).epoch_net_pnl_spx == -20000000LL, "epoch_net_pnl_spx == -2000 SPX");

    // Pre-settleepoch: vaultjoin(8500) MUST revert because effective_tvl = 10000 - 2000 = 8000 (and 15% ratio also breached)
    expect_throws_chk([&]() {
        con.vaultjoin(creat, 1ULL, 1U, 2ULL, 2ULL, 85000000LL);
    }, "vaultjoin must account for unsettled epoch loss");
    expect_throws_chk([&]() {
        con.withdrawvt(back1, 2ULL, 1000000ULL);
    }, "withdrawvt must revert with unsettled negative PnL");
    expect_throws_chk([&]() {
        con.wdfirstloss(creat, 2ULL, eosio::asset(1000000LL, paradice::SPX_SYMBOL));
    }, "wdfirstloss must revert with unsettled negative PnL");

    con.settleepoch(2ULL, 1ULL);
    {
        const auto& v2 = vaults.get(2ULL);
        eosio::check(v2.creator_first_loss_spx == 0LL, "creator first-loss absorbed 1,500 SPX");
        eosio::check(v2.backer_tvl_spx == 80000000LL, "backer_tvl_spx == 8,000 SPX (NOT double-slashed to 6,000!)");
        eosio::check(v2.cumulative_net_pnl_spx == -20000000LL, "cumulative_net_pnl_spx == -2,000 SPX");
    }

    // 3. Zero-backer positive PnL (total_shares_supply == 0 -> NO stranded backer_tvl_spx!) & net-zero multi-exit
    con.createvault(creat, 3ULL, 8000U, false, eosio::checksum256{});
    notify.on_spx_transfer(creat, self, eosio::asset(15000000LL, paradice::SPX_SYMBOL), "vault_bond:3");
    con.vaultjoin(creat, 1ULL, 0U, 3ULL, 3ULL, 5000000LL);
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& row) {
        row.chairs[0U].stack_spx = 8000000LL; // +300.0000 SPX
    });
    con.leaveptable(creat, 1ULL, 0U);
    con.settleepoch(3ULL, 1ULL);
    eosio::check(vaults.get(3ULL).backer_tvl_spx == 0LL, "zero-backer vault must NOT strand PnL in backer_tvl_spx");
    eosio::check(vaults.get(3ULL).creator_first_loss_spx == 18000000LL, "zero-backer +300 SPX accrues to creator");

    // Mixed exits (+500 then -500) in same epoch net cleanly to 0
    notify.on_spx_transfer(back1, self, eosio::asset(82000000LL, paradice::SPX_SYMBOL), "vault_back:3");
    con.vaultjoin(creat, 1ULL, 0U, 3ULL, 3ULL, 10000000LL);
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& row) {
        row.chairs[0U].stack_spx = 15000000LL; // +500 SPX
    });
    con.leaveptable(creat, 1ULL, 0U);
    con.vaultjoin(creat, 1ULL, 1U, 3ULL, 3ULL, 10000000LL);
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& row) {
        row.chairs[1U].stack_spx = 5000000LL; // -500 SPX
    });
    con.leaveptable(creat, 1ULL, 1U);
    con.settleepoch(3ULL, 2ULL);
    eosio::check(vaults.get(3ULL).creator_first_loss_spx == 18000000LL && vaults.get(3ULL).backer_tvl_spx == 82000000LL,
                 "net-zero multi-exit epoch must leave C and B unchanged");

    // 4. `pjoin(..., vault_id > 0)` (`deployed_spx == 0`) cashout on `leaveptable` returns external buy-in!
    notify.on_spx_transfer(creat, self, eosio::asset(5000000LL, paradice::SPX_SYMBOL), "pjoin:1:2:3:3");
    eosio::test_env::clear_dispatched_actions();
    con.leaveptable(creat, 1ULL, 2U);
    bool pjoin_cashed_out = false;
    for (const auto& act : eosio::test_env::dispatched_actions()) {
        if (act.account == tok && act.act_name == "transfer"_n) {
            const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
            if (std::get<1>(args) == creat && std::get<2>(args).amount == 5000000LL) {
                pjoin_cashed_out = true;
            }
        }
    }
    eosio::check(pjoin_cashed_out, "external pjoin with vault_id > 0 and deployed_spx == 0 must cash out stack_spx on exit");

    // 5. Challenger Bug 2 + Reviewer Findings (`vaultrebuy`, `prebuy`, `vault_bond`)
    devs.emplace(self, [&](auto& row) {
        row.device_id     = 4ULL;
        row.owner_account = creat;
        row.device_pubkey = make_mock_r1_pubkey(0x34U);
        row.staked_spx    = 500000000LL;
        row.status        = static_cast<uint8_t>(paradice::device_status::ACTIVE);
    });
    ptbls.emplace(self, [&](auto& row) {
        row.table_id                = 2ULL;
        row.max_seats               = 6U;
        row.min_buyin_spx           = 1000000LL;
        row.max_buyin_spx           = 1000000000LL;
        row.required_play_stake_spx = 100000000LL;
        row.chairs.resize(6U);
        for (uint8_t i = 0U; i < 6U; ++i) row.chairs[i].seat_index = i;
    });

    con.createvault(creat, 4ULL, 8000U, false, eosio::checksum256{}); // vault 4
    notify.on_spx_transfer(creat, self, eosio::asset(20000000LL, paradice::SPX_SYMBOL), "vault_bond:4");
    notify.on_spx_transfer(back1, self, eosio::asset(80000000LL, paradice::SPX_SYMBOL), "vault_back:4");

    con.vaultjoin(creat, 1ULL, 0U, 4ULL, 4ULL, 10000000LL);
    con.vaultjoin(creat, 2ULL, 0U, 4ULL, 4ULL, 10000000LL);

    // 5(b) External `prebuy` MUST revert on a `vaultjoin` seat (`deployed_spx > 0`)
    expect_throws_chk([&]() {
        notify.on_spx_transfer(creat, self, eosio::asset(1000000LL, paradice::SPX_SYMBOL), "prebuy:1:0");
    }, "prebuy must revert on vaultjoin seat with deployed_spx > 0");

    // 5(a1) `vaultrebuy` MUST revert when vault `status != 0U`
    vaults.modify(vaults.find(4ULL), self, [&](auto& row) { row.status = 1U; });
    expect_throws_chk([&]() {
        con.vaultrebuy(creat, 1ULL, 0U, 4ULL, 1000000LL);
    }, "vaultrebuy must revert when vault status != 0");
    vaults.modify(vaults.find(4ULL), self, [&](auto& row) { row.status = 0U; });

    // 5(a2) `vaultrebuy` MUST revert when unsettled loss drops `eff_c_first < 15% * effective_tvl`
    ptbls.modify(ptbls.find(2ULL), self, [&](auto& row) {
        row.chairs[0U].stack_spx = 0LL; // -1,000.0000 SPX unsettled loss -> eff_c_first = 1,000 < 15% of 9,000 (1,350)
    });
    con.leaveptable(creat, 2ULL, 0U);
    eosio::check(vaults.get(4ULL).epoch_net_pnl_spx == -10000000LL, "vault 4 unsettled loss == -1,000 SPX");
    expect_throws_chk([&]() {
        con.vaultrebuy(creat, 1ULL, 0U, 4ULL, 10000000LL);
    }, "vaultrebuy must revert when unsettled loss drops eff_c_first < 15% effective_tvl");

    // 5(a3) `vaultrebuy` MUST revert when called on an external `pjoin` (`deployed_spx == 0`) seat (even on healthy vault 3)
    notify.on_spx_transfer(creat, self, eosio::asset(5000000LL, paradice::SPX_SYMBOL), "pjoin:2:1:3:3");
    expect_throws_chk([&]() {
        con.vaultrebuy(creat, 2ULL, 1U, 3ULL, 1000000LL);
    }, "vaultrebuy must revert on external pjoin seat with deployed_spx == 0");
    con.leaveptable(creat, 2ULL, 1U);

    // 5(c) Mid-epoch `vault_bond` with unsettled loss preserves `epoch_loss_exposure_spx = max(0, c_first - unsettled_loss)`
    notify.on_spx_transfer(creat, self, eosio::asset(2000000LL, paradice::SPX_SYMBOL), "vault_bond:4");
    {
        const auto& v4 = vaults.get(4ULL);
        eosio::check(v4.creator_first_loss_spx == 22000000LL, "vault_bond increments creator_first_loss_spx");
        eosio::check(
            v4.epoch_loss_exposure_spx == 12000000LL,
            "mid-epoch vault_bond must subtract unsettled_loss from epoch_loss_exposure_spx"
        );
    }

    con.leaveptable(creat, 1ULL, 0U);
    con.settleepoch(4ULL, 1ULL);
    eosio::test_env::clear_inline_dispatcher();
}

// ============================================================================
// [SC-HIGH-06] `collectdebt` Non-Inverted FIFO Collection Across Kinds 0, 1, 2
// ============================================================================
void test_collectdebt_partial_and_full_fifo_no_inversion() {
    auto expect_throws_chk = [&](auto&& fn, const char* msg) {
        bool threw = false;
        try {
            fn();
        } catch (const std::exception&) {
            threw = true;
        }
        eosio::check(threw, msg);
    };

    const eosio::name self       = "paradice.h6"_n;
    const eosio::name tok        = "eosio.token"_n;
    const eosio::name caller     = "collector111"_n;
    const eosio::name challenger = "challenger11"_n;
    const eosio::name off_acct   = "offender1111"_n;

    paradice::paradice_contract con(self, self);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(caller, true);

    paradice::config_singleton cfg_tbl(self, self.value);
    paradice::paradice_config cfg{};
    cfg.spx_token_contract = tok;
    cfg.treasury_account   = "spade.treas"_n;
    cfg_tbl.set(cfg, self);

    paradice::disputes_table disps(self, self.value);
    auto seed_dispute = [&](uint64_t did, uint8_t kind, uint64_t oid, int64_t unpaid) {
        disps.emplace(self, [&](auto& row) {
            row.dispute_id         = did;
            row.offender_account   = off_acct;
            row.offender_kind      = kind;
            row.offender_device_id = oid;
            row.challenger         = challenger;
            row.unpaid_debt_spx    = unpaid;
            row.status             = static_cast<uint8_t>(paradice::dispute_status::VERIFIED_SLASHED);
        });
    };

    paradice::jackpot_pool_table jpots(self, self.value);
    auto get_jp_bal = [&]() -> int64_t {
        auto it = jpots.find("paradice1s"_n.value);
        return (it == jpots.end()) ? 0LL : it->balance_spx;
    };
    int64_t prev_jp = get_jp_bal();

    auto sum_dispatched_slash = [&]() -> int64_t {
        const int64_t cur_jp = get_jp_bal();
        int64_t sum = cur_jp - prev_jp;
        prev_jp = cur_jp;
        for (const auto& act : eosio::test_env::dispatched_actions()) {
            if (act.account == tok && act.act_name == "transfer"_n) {
                const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
                sum += std::get<2>(args).amount;
            } else if (act.account == tok && act.act_name == "retire"_n) {
                const auto args = eosio::unpack<std::tuple<eosio::asset, std::string>>(act.packed_args);
                sum += std::get<0>(args).amount;
            }
        }
        return sum;
    };

    // --- Kind 0: Device (`devices`) Partial FIFO + Exploit Block + Full Collection + Unbonding ---
    paradice::devices_table devs(self, self.value);
    devs.emplace(self, [&](auto& row) {
        row.device_id              = 10ULL;
        row.owner_account          = off_acct;
        row.device_pubkey          = make_mock_r1_pubkey(0x10U);
        row.staked_spx             = 800000LL;  // 80.0000 SPX
        row.locked_liability_spx   = 500000LL;  // 50.0000 SPX locked -> unenc = 30.0000 SPX
        row.pending_slash_debt_spx = 1000000LL; // 100.0000 SPX
    });
    seed_dispute(1ULL, 0U, 10ULL, 200000LL); // FIFO #1: 20 SPX
    seed_dispute(2ULL, 0U, 10ULL, 800000LL); // FIFO #2: 80 SPX

    eosio::test_env::clear_dispatched_actions();
    con.collectdebt(caller, 0U, 10ULL);
    eosio::check(devs.get(10ULL).staked_spx == 500000LL, "device staked_spx must decrease by 30 SPX (to 50)");
    eosio::check(devs.get(10ULL).pending_slash_debt_spx == 700000LL, "device pending_slash_debt_spx must decrease to 70 SPX");
    eosio::check(disps.get(1ULL).unpaid_debt_spx == 0LL, "dispute #1 must be cleared first (FIFO)");
    eosio::check(disps.get(2ULL).unpaid_debt_spx == 700000LL, "dispute #2 must be reduced by remaining 10 SPX to 70 SPX");
    eosio::check(sum_dispatched_slash() == 300000LL, "50/30/20 payouts must sum to exact 30 SPX collected");

    // Second immediate collectdebt MUST revert (prevents infinite debt-drain!)
    expect_throws_chk([&]() {
        con.collectdebt(caller, 0U, 10ULL);
    }, "second collectdebt with 0 available stake must revert");

    // Full collection (`unenc > debt`) + unbonding collection: unlock liability + add unbonding, reduce debt to 10 SPX
    devs.modify(devs.find(10ULL), self, [&](auto& row) {
        row.staked_spx             = 500000LL;
        row.locked_liability_spx   = 450000LL; // unenc = 50_000 (5 SPX)
        row.unbonding_spx          = 200000LL; // +20 SPX unbonding -> avail = 25 SPX
        row.pending_slash_debt_spx = 100000LL; // 10 SPX debt (< 25 SPX avail!)
    });
    disps.modify(disps.find(2ULL), self, [&](auto& row) {
        row.unpaid_debt_spx = 100000LL;
    });
    eosio::test_env::clear_dispatched_actions();
    con.collectdebt(caller, 0U, 10ULL);
    eosio::check(devs.get(10ULL).staked_spx == 450000LL, "unenc 5 SPX taken from staked_spx");
    eosio::check(devs.get(10ULL).unbonding_spx == 150000LL, "remaining 5 SPX taken from unbonding_spx (NOT over-deducted!)");
    eosio::check(devs.get(10ULL).pending_slash_debt_spx == 0LL, "device debt cleared to 0");
    eosio::check(disps.get(2ULL).unpaid_debt_spx == 0LL, "dispute #2 cleared to 0");
    eosio::check(sum_dispatched_slash() == 100000LL, "full collection payouts must sum to exact 10 SPX");

    // --- Kind 1: Chip Generator (`chipgens`) Partial FIFO & Full Collection ---
    paradice::chip_generators_table chips(self, self.value);
    chips.emplace(self, [&](auto& row) {
        row.chip_id                = 20ULL;
        row.owner_account          = off_acct;
        row.device_pubkey          = make_mock_r1_pubkey(0x20U);
        row.bond_spx               = 900000LL;
        row.locked_bond_spx        = 600000LL; // unenc = 30 SPX
        row.pending_slash_debt_spx = 1000000LL;
    });
    seed_dispute(3ULL, 1U, 20ULL, 150000LL);
    seed_dispute(4ULL, 1U, 20ULL, 850000LL);

    eosio::test_env::clear_dispatched_actions();
    con.collectdebt(caller, 1U, 20ULL);
    eosio::check(chips.get(20ULL).bond_spx == 600000LL, "chip bond_spx reduced by 30 SPX");
    eosio::check(chips.get(20ULL).pending_slash_debt_spx == 700000LL, "chip debt reduced to 70 SPX");
    eosio::check(disps.get(3ULL).unpaid_debt_spx == 0LL && disps.get(4ULL).unpaid_debt_spx == 700000LL, "chip FIFO order");
    eosio::check(sum_dispatched_slash() == 300000LL, "chip partial payout == 30 SPX");
    expect_throws_chk([&]() { con.collectdebt(caller, 1U, 20ULL); }, "second chip collectdebt must revert");

    chips.modify(chips.find(20ULL), self, [&](auto& row) {
        row.bond_spx               = 1000000LL;
        row.locked_bond_spx        = 0LL; // unenc = 100 SPX > 10 SPX debt
        row.pending_slash_debt_spx = 100000LL;
    });
    disps.modify(disps.find(4ULL), self, [&](auto& row) { row.unpaid_debt_spx = 100000LL; });
    eosio::test_env::clear_dispatched_actions();
    con.collectdebt(caller, 1U, 20ULL);
    eosio::check(chips.get(20ULL).bond_spx == 900000LL, "chip full collection must deduct strictly 10 SPX (leaving 90 SPX)");
    eosio::check(chips.get(20ULL).pending_slash_debt_spx == 0LL && disps.get(4ULL).unpaid_debt_spx == 0LL, "chip debt cleared");
    eosio::check(sum_dispatched_slash() == 100000LL, "chip full payout == 10 SPX");

    // --- Kind 2: TV Guardian (`tvguardians`) Partial FIFO & Full Collection ---
    paradice::tv_guardians_table guards(self, self.value);
    guards.emplace(self, [&](auto& row) {
        row.guardian_id            = 30ULL;
        row.owner_account          = off_acct;
        row.bond_spx               = 700000LL;
        row.locked_bond_spx        = 400000LL; // unenc = 30 SPX
        row.pending_slash_debt_spx = 1000000LL;
    });
    seed_dispute(5ULL, 2U, 30ULL, 100000LL);
    seed_dispute(6ULL, 2U, 30ULL, 900000LL);

    eosio::test_env::clear_dispatched_actions();
    con.collectdebt(caller, 2U, 30ULL);
    eosio::check(guards.get(30ULL).bond_spx == 400000LL, "guardian bond_spx reduced by 30 SPX");
    eosio::check(guards.get(30ULL).pending_slash_debt_spx == 700000LL, "guardian debt reduced to 70 SPX");
    eosio::check(disps.get(5ULL).unpaid_debt_spx == 0LL && disps.get(6ULL).unpaid_debt_spx == 700000LL, "guardian FIFO order");
    eosio::check(sum_dispatched_slash() == 300000LL, "guardian partial payout == 30 SPX");
    expect_throws_chk([&]() { con.collectdebt(caller, 2U, 30ULL); }, "second guardian collectdebt must revert");

    guards.modify(guards.find(30ULL), self, [&](auto& row) {
        row.bond_spx               = 1000000LL;
        row.locked_bond_spx        = 0LL; // unenc = 100 SPX > 10 SPX debt
        row.pending_slash_debt_spx = 100000LL;
    });
    disps.modify(disps.find(6ULL), self, [&](auto& row) { row.unpaid_debt_spx = 100000LL; });
    eosio::test_env::clear_dispatched_actions();
    con.collectdebt(caller, 2U, 30ULL);
    eosio::check(guards.get(30ULL).bond_spx == 900000LL, "guardian full collection must deduct strictly 10 SPX (leaving 90 SPX)");
    eosio::check(guards.get(30ULL).pending_slash_debt_spx == 0LL && disps.get(6ULL).unpaid_debt_spx == 0LL, "guardian debt cleared");
    eosio::check(sum_dispatched_slash() == 100000LL, "guardian full payout == 10 SPX");
    eosio::test_env::clear_inline_dispatcher();
}

// ============================================================================
// Cross-Language Differential CLI (`--cli <cmd>`) for Python <-> C++ Parity
// ============================================================================
int run_cli(const std::string& cmd) {
    if (cmd == "primitives") {
        const auto h_abc = r255::sha512_64b(reinterpret_cast<const uint8_t*>("abc"), 3U);
        std::cout << "SHA512_ABC=" << to_hex(h_abc.data(), 64U) << "\n";
        const auto ped_h = r255::pedersen_h_bytes();
        std::cout << "PEDERSEN_H=" << to_hex(ped_h.data(), 32U) << "\n";
        const auto h2s = r255::hash_to_scalar("SP8DE_TEST_V2", 13U, reinterpret_cast<const uint8_t*>("hello-paradice"), 14U, true);
        std::cout << "HASH_TO_SCALAR=" << to_hex(h2s.data(), 32U) << "\n";
        for (uint8_t c = 0U; c < 52U; ++c) {
            const auto mp = r255::hash_card_to_ristretto255(c);
            std::cout << "CARD_" << static_cast<int>(c) << "=" << to_hex(mp.data(), 32U) << "\n";
        }
        return 0;
    }

    if (cmd == "verify_dleq") {
        std::string g1_h, y1_h, g2_h, y2_h, prf_h, ctx_h;
        if (!(std::cin >> g1_h >> y1_h >> g2_h >> y2_h >> prf_h >> ctx_h)) return 2;
        const auto g1  = from_hex(g1_h);
        const auto y1  = from_hex(y1_h);
        const auto g2  = from_hex(g2_h);
        const auto y2  = from_hex(y2_h);
        const auto prf = from_hex(prf_h);
        const auto ctx = from_hex(ctx_h);
        if (g1.size() != 32U || y1.size() != 32U || g2.size() != 32U || y2.size() != 32U) {
            std::cout << "INVALID\n";
            return 0;
        }
        const bool ok = r255::verify_chaum_pedersen_dleq_96b(
            g1.data(), y1.data(), g2.data(), y2.data(), prf,
            ctx.empty() ? nullptr : ctx.data(), ctx.size()
        );
        std::cout << (ok ? "VALID\n" : "INVALID\n");
        return 0;
    }

    if (cmd == "verify_shuffle") {
        size_t n = 0U;
        std::string pk_h, ctx_h, prf_h;
        if (!(std::cin >> n >> pk_h >> ctx_h >> prf_h)) return 2;
        const auto pk  = from_hex(pk_h);
        const auto ctx = from_hex(ctx_h);
        const auto prf = from_hex(prf_h);
        std::vector<std::vector<uint8_t>> cards_in(n), cards_out(n);
        for (size_t i = 0U; i < n; ++i) {
            std::string line;
            if (!(std::cin >> line)) return 2;
            cards_in[i] = from_hex(line);
        }
        for (size_t i = 0U; i < n; ++i) {
            std::string line;
            if (!(std::cin >> line)) return 2;
            cards_out[i] = from_hex(line);
        }
        const bool ok = (pk.size() == 32U) && r255::verify_shuffle_nizk_v2(
            cards_in, cards_out, pk.data(), prf,
            ctx.empty() ? nullptr : ctx.data(), ctx.size()
        );
        std::cout << (ok ? "VALID\n" : "INVALID\n");
        return 0;
    }

    if (cmd == "verify_eval") {
        uint64_t table_id = 0ULL, hand_id = 0ULL;
        uint32_t seat_u = 0U, s0_u = 0U, s1_u = 0U, score_u = 0U;
        std::string board_h, hc_h, pk0_h, pk1_h;
        size_t n_deck = 0U;
        if (!(std::cin >> table_id >> hand_id >> seat_u >> s0_u >> s1_u >> score_u
                       >> board_h >> hc_h >> pk0_h >> pk1_h >> n_deck)) return 2;
        std::vector<std::vector<uint8_t>> deck(n_deck);
        for (size_t i = 0U; i < n_deck; ++i) {
            std::string ch;
            if (!(std::cin >> ch)) return 2;
            deck[i] = from_hex(ch);
        }
        auto read_peers = [&](uint8_t slot) -> std::vector<snk::peer_decrypt_share_input> {
            size_t cnt = 0U;
            std::cin >> cnt;
            std::vector<snk::peer_decrypt_share_input> out(cnt);
            for (size_t i = 0U; i < cnt; ++i) {
                uint32_t ps = 0U;
                std::string ppk_h, sh_h, dleq_h;
                std::cin >> ps >> ppk_h >> sh_h >> dleq_h;
                out[i].seat_index      = static_cast<uint8_t>(ps);
                out[i].card_slot       = slot;
                out[i].slot_pubkey_32b = from_hex(ppk_h);
                out[i].share_point_32b = from_hex(sh_h);
                out[i].dleq_proof_96b  = from_hex(dleq_h);
            }
            return out;
        };
        const auto peers0 = read_peers(static_cast<uint8_t>(s0_u));
        const auto peers1 = read_peers(static_cast<uint8_t>(s1_u));
        std::string eval_prf_h;
        if (!(std::cin >> eval_prf_h)) return 2;
        // ZK-04: optional trailing `chain_id_hex contract_self_u64` (defaults: 32 zero bytes, 0)
        eosio::checksum256 cli_cid{};
        uint64_t cli_self_raw = 0ULL;
        {
            std::string cid_h;
            if (std::cin >> cid_h) {
                const auto cid_v = from_hex(cid_h);
                if (cid_v.size() == 32U) {
                    std::array<uint8_t, 32> ca{};
                    std::memcpy(ca.data(), cid_v.data(), 32U);
                    cli_cid = eosio::checksum256(ca);
                }
                std::cin >> cli_self_raw;
            }
        }

        const auto board  = from_hex(board_h);
        const auto hc_vec = from_hex(hc_h);
        const auto pk0    = from_hex(pk0_h);
        const auto pk1    = from_hex(pk1_h);
        const auto prf    = from_hex(eval_prf_h);
        if (hc_vec.size() != 32U) { std::cout << "INVALID\n"; return 0; }
        std::array<uint8_t, 32> hc_arr{};
        std::memcpy(hc_arr.data(), hc_vec.data(), 32U);
        const eosio::checksum256 hc_dig(hc_arr);
        const eosio::checksum256 prf_hash = eosio::sha256(
            reinterpret_cast<const char*>(prf.data()), static_cast<uint32_t>(prf.size())
        );

        const bool ok = snk::verify_eval_snark_v2_with_peer_dleq(
            cli_cid, eosio::name(cli_self_raw),
            table_id, hand_id, static_cast<uint8_t>(seat_u), peers0.size(),
            {static_cast<uint8_t>(s0_u), static_cast<uint8_t>(s1_u)},
            deck, {pk0, pk1}, peers0, peers1, hc_dig, board,
            static_cast<uint16_t>(score_u), prf_hash, prf
        );
        std::cout << (ok ? "VALID\n" : "INVALID\n");
        return 0;
    }

    if (cmd == "contract_chalshuffle") {
        uint64_t hand_id = 0ULL;
        size_t n = 0U;
        std::string pk_h, ctx_h, prf_h;
        if (!(std::cin >> hand_id >> n >> pk_h >> ctx_h >> prf_h)) return 2;
        const auto pk  = from_hex(pk_h);
        const auto ctx = from_hex(ctx_h);
        const auto raw_prf = from_hex(prf_h);
        std::vector<std::vector<uint8_t>> cards_in(n), cards_out(n);
        for (size_t i = 0U; i < n; ++i) { std::string s; std::cin >> s; cards_in[i]  = from_hex(s); }
        for (size_t i = 0U; i < n; ++i) { std::string s; std::cin >> s; cards_out[i] = from_hex(s); }

        // Pack SPZK_SHUF_ENV2 envelope
        std::vector<uint8_t> env;
        const char env_magic[14] = {'S','P','Z','K','_','S','H','U','F','_','E','N','V','2'};
        env.insert(env.end(), env_magic, env_magic + 14);
        env.insert(env.end(), pk.begin(), pk.end());
        uint8_t clen[2] = {0U, 0U};
        write_le16_test(clen, static_cast<uint16_t>(ctx.size()));
        env.insert(env.end(), clen, clen + 2);
        env.insert(env.end(), ctx.begin(), ctx.end());
        env.insert(env.end(), raw_prf.begin(), raw_prf.end());

        const eosio::name self = "paradice.cs"_n;
        paradice::paradice_contract con(self, self);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth("alice"_n, true);
        eosio::test_env::set_auth("challenger1"_n, true);

        paradice::config_singleton cfg_tbl(self, self.value);
        paradice::paradice_config cfg{};
        cfg_tbl.set(cfg, self);

        paradice::devices_table devs(self, self.value);
        devs.emplace(self, [&](auto& r) {
            r.device_id = 1ULL; r.owner_account = "alice"_n;
            r.device_pubkey = make_mock_r1_pubkey(0x11U);
            r.staked_spx = 1000000000LL; r.locked_liability_spx = 50000000LL; r.status = 0U;
        });
        paradice::poker_tables_table ptbls(self, self.value);
        const eosio::checksum256 prev_h = eosio::sha256("genesis", 7U);
        ptbls.emplace(self, [&](auto& r) {
            r.table_id = 1ULL; r.current_hand_id = hand_id;
            r.game_type = static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM);
            r.phase = static_cast<uint8_t>(paradice::poker_phase::SHUFFLE_CHAIN);
            r.state_seq = 0U; r.prev_state_hash = prev_h;
            r.required_play_stake_spx = 50000000LL;
            paradice::chair_state c0{};
            c0.seat_index = 0U; c0.player = "alice"_n; c0.device_id = 1ULL;
            c0.device_pubkey = make_mock_r1_pubkey(0x11U); c0.status = 1U;
            c0.play_stake_locked_spx = 50000000LL;
            paradice::chair_state c1{};
            c1.seat_index = 1U; c1.player = "bob"_n; c1.device_id = 2ULL;
            c1.device_pubkey = make_mock_r1_pubkey(0x22U); c1.status = 1U;
            r.chairs = {c0, c1};
        });
        paradice::decks_table decks(self, self.value);
        decks.emplace(self, [&](auto& r) {
            r.hand_id = hand_id; r.table_id = 1ULL;
            r.shuffle_step = 0U; r.encrypted_cards = cards_in;
            // ZK-01: joint PK_shuf already committed on-chain via `commitshufpk` (fixture)
            r.shufpk_done_mask  = 0x3U;
            r.joint_pk_shuf_32b = pk;
        });

        con.submshuffle("alice"_n, 1ULL, hand_id, 1U, prev_h, cards_out, env,
                        eosio::sha256("nonce1", 6U), make_mock_r1_sig(0x11U));
        try {
            con.chalshuffle("challenger1"_n, 1ULL, hand_id, 0U, env);
            std::cout << "SLASHED\n";
        } catch (const std::exception& e) {
            std::cout << "REJECTED:" << e.what() << "\n";
        }
        return 0;
    }

    if (cmd == "contract_chaleval") {
        uint64_t table_id = 0ULL, hand_id = 0ULL;
        uint32_t seat_u = 0U, s0_u = 0U, s1_u = 0U, score_u = 0U;
        std::string board_h, hc_h, pk0_h, pk1_h;
        size_t n_deck = 0U;
        if (!(std::cin >> table_id >> hand_id >> seat_u >> s0_u >> s1_u >> score_u
                       >> board_h >> hc_h >> pk0_h >> pk1_h >> n_deck)) return 2;
        std::vector<std::vector<uint8_t>> deck(n_deck);
        for (size_t i = 0U; i < n_deck; ++i) { std::string s; std::cin >> s; deck[i] = from_hex(s); }

        std::vector<paradice::decrypt_share_record> dshares;
        auto load_slot_shares = [&](uint8_t slot) {
            size_t cnt = 0U;
            std::cin >> cnt;
            for (size_t i = 0U; i < cnt; ++i) {
                uint32_t ps = 0U;
                std::string sh_h;
                std::cin >> ps >> sh_h;
                paradice::decrypt_share_record ds{};
                ds.seat_index   = static_cast<uint8_t>(ps);
                ds.card_slot    = slot;
                ds.share_point  = from_hex(sh_h);
                ds.for_arena_tv = false;
                dshares.push_back(ds);
            }
        };
        load_slot_shares(static_cast<uint8_t>(s0_u));
        load_slot_shares(static_cast<uint8_t>(s1_u));
        std::string eval_prf_h;
        std::cin >> eval_prf_h;
        // ZK-04: optional trailing `contract_self_u64` (default 0); chain_id comes from `cfg.chain_id` (zero)
        uint64_t ce_self_raw = 0ULL;
        std::cin >> ce_self_raw;

        const auto board  = from_hex(board_h);
        const auto hc_vec = from_hex(hc_h);
        const auto pk0    = from_hex(pk0_h);
        const auto pk1    = from_hex(pk1_h);
        const auto prf    = from_hex(eval_prf_h);
        std::array<uint8_t, 32> hc_arr{};
        std::memcpy(hc_arr.data(), hc_vec.data(), 32U);
        const eosio::checksum256 hc_dig(hc_arr);
        const eosio::checksum256 prf_hash = eosio::sha256(
            reinterpret_cast<const char*>(prf.data()), static_cast<uint32_t>(prf.size())
        );

        const eosio::name self = eosio::name(ce_self_raw);
        paradice::paradice_contract con(self, self);
        eosio::test_env::clear_auth();
        eosio::test_env::set_auth("challenger1"_n, true);

        paradice::config_singleton cfg_tbl(self, self.value);
        paradice::paradice_config cfg{};
        cfg_tbl.set(cfg, self);

        paradice::devices_table devs(self, self.value);
        devs.emplace(self, [&](auto& r) {
            r.device_id = 10ULL; r.owner_account = "alice"_n;
            r.staked_spx = 1000000000LL; r.locked_liability_spx = 50000000LL; r.status = 0U;
        });

        paradice::slot_pks_table spks(self, hand_id);
        spks.emplace(self, [&](auto& r) {
            r.slot_key = (static_cast<uint64_t>(seat_u) << 8U) | s0_u;
            r.seat_index = static_cast<uint8_t>(seat_u); r.card_slot = static_cast<uint8_t>(s0_u);
            r.slot_pubkey_32b = pk0; r.is_hole_slot = true;
        });
        spks.emplace(self, [&](auto& r) {
            r.slot_key = (static_cast<uint64_t>(seat_u) << 8U) | s1_u;
            r.seat_index = static_cast<uint8_t>(seat_u); r.card_slot = static_cast<uint8_t>(s1_u);
            r.slot_pubkey_32b = pk1; r.is_hole_slot = true;
        });

        paradice::decks_table decks(self, self.value);
        decks.emplace(self, [&](auto& r) {
            r.hand_id               = hand_id;
            r.table_id              = table_id;
            r.encrypted_cards       = deck;
            r.decrypt_shares        = dshares;
            r.board_cards           = board;
            r.tv_delay_active       = true;
            r.tv_challenge_deadline = eosio::time_point_sec(eosio::test_env::mock_now_sec() + 60U);
            paradice::tv_eval_commitment tc{};
            tc.seat_index       = static_cast<uint8_t>(seat_u);
            tc.player           = "alice"_n;
            tc.device_id        = 10ULL;
            tc.hole_slots       = {static_cast<uint8_t>(s0_u), static_cast<uint8_t>(s1_u)};
            tc.zk_eval_score    = static_cast<uint16_t>(score_u);
            tc.eval_proof_hash  = prf_hash;
            tc.eval_snark_proof = prf;
            tc.hole_commit_hash = hc_dig;
            tc.v4_eval_hold_spx = 50000000LL;
            r.tv_commitments    = {tc};
        });

        try {
            con.chaleval("challenger1"_n, table_id, hand_id, static_cast<uint8_t>(seat_u));
            std::cout << "SLASHED\n";
        } catch (const std::exception& e) {
            std::cout << "REJECTED:" << e.what() << "\n";
        }
        return 0;
    }

    if (cmd == "eval_hand") {
        uint32_t gtype_u = 0U;
        std::string hole_h, board_h;
        if (!(std::cin >> gtype_u >> hole_h >> board_h)) return 2;
        const auto hcards = from_hex(hole_h);
        const auto bcards = from_hex(board_h);
        try {
            const auto res = paradice::eval_paradice_hand_for_game(
                static_cast<uint8_t>(gtype_u), hcards, bcards
            );
            std::cout << "OK " << res.score << " " << static_cast<int>(res.category) << " "
                      << res.category_name << " " << to_hex(res.best_five_cards.data(), res.best_five_cards.size()) << "\n";
        } catch (const std::exception& e) {
            std::cout << "ERR:" << e.what() << "\n";
        }
        return 0;
    }

    if (cmd == "verify_rekey_offset") {
        uint64_t hand_id = 0ULL;
        uint32_t seat_u = 0U, slot_u = 0U;
        std::string spk_h, pk_h, c1_h, off_h, prf_h;
        if (!(std::cin >> hand_id >> seat_u >> slot_u >> spk_h >> pk_h >> c1_h >> off_h >> prf_h)) return 2;
        const auto spk = from_hex(spk_h);
        const auto pk  = from_hex(pk_h);
        const auto c1  = from_hex(c1_h);
        const auto off = from_hex(off_h);
        const auto prf = from_hex(prf_h);
        if (spk.size() != 32U || pk.size() != 32U || c1.size() != 32U || off.size() != 32U) {
            std::cout << "INVALID\n";
            return 0;
        }
        const bool ok = r255::verify_rekey_slot_offset_dleq_96b(
            hand_id, static_cast<uint8_t>(seat_u), static_cast<uint8_t>(slot_u),
            spk.data(), pk.data(), c1.data(), off.data(), prf
        );
        std::cout << (ok ? "VALID\n" : "INVALID\n");
        return 0;
    }

    if (cmd == "verify_decshare") {
        uint64_t hand_id = 0ULL;
        uint32_t seat_u = 0U, slot_u = 0U;
        std::string pk_h, c1_h, sh_h, prf_h;
        if (!(std::cin >> hand_id >> seat_u >> slot_u >> pk_h >> c1_h >> sh_h >> prf_h)) return 2;
        const auto pk  = from_hex(pk_h);
        const auto c1  = from_hex(c1_h);
        const auto sh  = from_hex(sh_h);
        const auto prf = from_hex(prf_h);
        if (pk.size() != 32U || c1.size() != 32U || sh.size() != 32U) {
            std::cout << "INVALID\n";
            return 0;
        }
        const bool ok = r255::verify_decshare_dleq_96b(
            hand_id, static_cast<uint8_t>(seat_u), static_cast<uint8_t>(slot_u),
            pk.data(), c1.data(), sh.data(), prf
        );
        std::cout << (ok ? "VALID\n" : "INVALID\n");
        return 0;
    }

    if (cmd == "decrypt_card") {
        uint32_t dsize_u = 52U;
        size_t n_sh = 0U;
        std::string ct_h;
        if (!(std::cin >> dsize_u >> ct_h >> n_sh)) return 2;
        const auto ct = from_hex(ct_h);
        std::vector<uint8_t> sh_flat;
        sh_flat.reserve(n_sh * 32U);
        bool sh_len_ok = true;
        for (size_t i = 0U; i < n_sh; ++i) {
            std::string s;
            if (!(std::cin >> s)) return 2;
            const auto sb = from_hex(s);
            if (sb.size() != 32U) sh_len_ok = false;
            sh_flat.insert(sh_flat.end(), sb.begin(), sb.end());
        }
        int32_t cid = -1;
        const bool ok = sh_len_ok && (ct.size() == 64U) &&
            r255::decrypt_card_from_shares_32b(
                static_cast<uint8_t>(dsize_u), ct.data(), ct.data() + 32U, sh_flat.data(), n_sh, cid
            );
        if (ok && cid >= 0) std::cout << "CARD=" << cid << "\n";
        else                std::cout << "INVALID\n";
        return 0;
    }

    if (cmd == "slot_merkle_root") {
        size_t n_slots = 0U;
        std::string spk_h;
        if (!(std::cin >> spk_h >> n_slots)) return 2;
        const auto spk = from_hex(spk_h);
        std::vector<std::vector<uint8_t>> pks(n_slots);
        for (size_t i = 0U; i < n_slots; ++i) {
            std::string s;
            if (!(std::cin >> s)) return 2;
            pks[i] = from_hex(s);
        }
        const auto root = r255::compute_slot_pubkeys_merkle_root_v2(spk, pks);
        const auto arr  = root.extract_as_byte_array();
        std::cout << "ROOT=" << to_hex(arr.data(), 32U) << "\n";
        return 0;
    }

    std::cerr << "Unknown --cli command: " << cmd << "\n";
    return 2;
}

void test_5a2_sc_crit_01_p2p_matching_anti_throw_and_zero_overpay() {
    const eosio::name self  = "paradice.c1"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name creat = "vault.creat"_n;
    const eosio::name for1  = "for.bettor1"_n;
    const eosio::name for2  = "for.bettor2"_n;
    const eosio::name ag1   = "ag.bettor11"_n;
    const eosio::name ag2   = "ag.bettor22"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    eosio::test_env::set_auth(creat, true);
    eosio::test_env::set_auth(for1, true);
    eosio::test_env::set_auth(for2, true);
    eosio::test_env::set_auth(ag1, true);
    eosio::test_env::set_auth(ag2, true);

    paradice::config_singleton cfg_tbl(self, self.value);
    paradice::paradice_config cfg{};
    cfg.admin_account      = admin;
    cfg.spx_token_contract = tok;
    cfg.treasury_account   = "spade.treas"_n;
    cfg_tbl.set(cfg, self);

    paradice::devices_table devs(self, self.value);
    devs.emplace(self, [&](auto& r) {
        r.device_id = 1ULL; r.owner_account = creat;
        r.device_pubkey = make_mock_r1_pubkey(0x11U);
        r.staked_spx = 500000000LL; r.status = 0U;
    });
    con.createvault(creat, 1ULL, 8000U, false, eosio::checksum256{});
    notify.on_spx_transfer(creat, self, eosio::asset(10000000LL, paradice::SPX_SYMBOL), "vault_bond:1"); // C_first = 1000 SPX
    // Simulate open epoch loss exposure = 1000 SPX on vault
    paradice::bot_vaults_table vaults(self, self.value);
    vaults.modify(vaults.find(1ULL), self, [&](auto& r) {
        r.epoch_loss_exposure_spx = 10000000LL;
        r.epoch_c_first_open_spx  = 10000000LL;
    });

    // Market #1: non-frozen bot epoch market + Market #2: second concurrent market on same vault
    con.createmarket(admin, static_cast<uint8_t>(paradice::market_target::BOT_EPOCH), 1ULL, 1ULL, 1ULL, "odds.amm"_n, 0LL, 0LL, 100U, 1U, eosio::time_point_sec(1700003600U));
    con.createmarket(admin, static_cast<uint8_t>(paradice::market_target::BOT_EPOCH), 1ULL, 2ULL, 1ULL, "odds.amm"_n, 0LL, 0LL, 100U, 1U, eosio::time_point_sec(1700003600U));

    // 1. Non-complementary odds MUST NOT match: FOR @ 3.00x (edge=20000) vs AGAINST @ 2.00x (edge=10000) -> 2e8 > 1e8
    notify.on_spx_transfer(for1, self, eosio::asset(1000000LL, paradice::SPX_SYMBOL), "bet:1:0:30000");
    notify.on_spx_transfer(ag1,  self, eosio::asset(2000000LL, paradice::SPX_SYMBOL), "bet:1:1:20000");
    {
        paradice::bet_orders_table orders(self, 1ULL);
        eosio::check(orders.get(1ULL).matched_spx == 0LL, "SC-CRIT-01: non-complementary FOR@3.00x vs AGAINST@2.00x must NOT match");
        eosio::check(orders.get(2ULL).matched_spx == 0LL, "SC-CRIT-01: taker non-complementary must NOT match");
    }
    // Cancel zero-matched orders -> erases rows cleanly and releases fade liability
    con.cancelbet(for1, 1ULL, 1ULL);
    con.cancelbet(ag1,  1ULL, 2ULL);
    {
        paradice::bet_orders_table orders(self, 1ULL);
        eosio::check(orders.begin() == orders.end(), "SC-CRIT-01: cancelbet on 0-matched order must erase row");
        eosio::check(vaults.get(1ULL).active_fade_liability_spx == 0LL, "SC-CRIT-01: cancelbet must release fade liability");
    }

    // 2. Post-match Anti-Throw exploit guard:
    // Resting FOR @ 1.25x (12500 bps -> edge=2500 -> offers AGAINST 5.00x implied = 4:1!).
    // AGAINST bets 250 SPX @ 2.00x (limit profit 250 SPX < 1000 SPX cap),
    // BUT price-improvement match against FOR @ 1.25x yields matched counterparty profit = 1000 SPX >= 1000 SPX C_first!
    // Post-match Anti-Throw MUST revert!
    notify.on_spx_transfer(for1, self, eosio::asset(12000000LL, paradice::SPX_SYMBOL), "bet:1:0:12500"); // 1200 SPX @ 1.25x
    uint64_t ord_anti = 0ULL;
    {
        paradice::bet_orders_table orders1(self, 1ULL);
        for (const auto& o : orders1) ord_anti = o.order_id;
    }
    bool threw_anti_throw = false;
    try {
        notify.on_spx_transfer(ag1, self, eosio::asset(2500000LL, paradice::SPX_SYMBOL), "bet:1:1:20000"); // 250 SPX matches 1000 SPX
    } catch (const std::exception&) {
        threw_anti_throw = true;
    }
    eosio::check(threw_anti_throw, "SC-CRIT-01: post-match Anti-Throw must reject price-improved fade breaching C_first");
    con.cancelbet(for1, 1ULL, ord_anti);

    // 3. Partial split proportional matching & zero-overpay floor/floor settlemarket + per-market fade release:
    // Place FOR order on Market #1: 300.0000 SPX @ 1.50x (15000 bps -> maker offers 1:2 to AGAINST)
    // Match with two partial AGAINST orders: 50.0000 SPX and 50.0000 SPX @ 3.00x (30000 bps -> 5000*20000 == 1e8)
    // Also place AGAINST order on Market #2: 100.0000 SPX @ 2.00x (holds 100.0000 SPX fade liability on Market #2)
    notify.on_spx_transfer(for1, self, eosio::asset(3000000LL, paradice::SPX_SYMBOL), "bet:1:0:15000");
    notify.on_spx_transfer(ag1,  self, eosio::asset(500000LL,  paradice::SPX_SYMBOL), "bet:1:1:30000");
    notify.on_spx_transfer(ag2,  self, eosio::asset(500000LL,  paradice::SPX_SYMBOL), "bet:1:1:30000");
    notify.on_spx_transfer(ag2,  self, eosio::asset(1000000LL, paradice::SPX_SYMBOL), "bet:2:1:20000");
    {
        paradice::bet_orders_table orders1(self, 1ULL);
        std::vector<paradice::bet_order_row> rows1;
        for (const auto& o : orders1) rows1.push_back(o);
        eosio::check(rows1.size() == 3U, "SC-CRIT-01: expected 3 orders in Market #1");
        eosio::check(rows1[0U].matched_spx == 2000000LL && rows1[0U].counterparty_pot_spx == 1000000LL,
                     "SC-CRIT-01: maker matched_spx=200 SPX and counterparty_pot_spx=100 SPX");
        eosio::check(rows1[1U].matched_spx == 500000LL && rows1[1U].counterparty_pot_spx == 1000000LL,
                     "SC-CRIT-01: partial taker 1 matched_spx=50 SPX, counterparty_pot_spx=100 SPX");
        eosio::check(vaults.get(1ULL).active_fade_liability_spx == 3000000LL,
                     "SC-CRIT-01: combined fade liability = 200 SPX (mkt 1) + 100 SPX (mkt 2)");
    }

    // Seed epoch outcome & activity on Market #1 with 3333 bps drawdown (-333.3000 SPX / 1000 SPX)
    paradice::epoch_outcomes_table outcomes(self, 1ULL);
    outcomes.emplace(self, [&](auto& r) {
        r.epoch_id            = 1ULL;
        r.epoch_net_pnl_spx   = -3333000LL;
        r.c_first_at_open_spx = 10000000LL;
    });
    paradice::vault_epoch_stats_table epst(self, 1ULL);
    epst.emplace(self, [&](auto& r) {
        r.epoch_id     = 1ULL;
        r.hands_played = 5U;
        r.volume_spx   = 5000000LL;
    });
    eosio::test_env::mock_now_sec() = 1700003601U;
    eosio::test_env::clear_dispatched_actions();
    con.settlemarket(1ULL, 0U);
    {
        paradice::bet_orders_table orders1(self, 1ULL);
        eosio::check(orders1.begin() == orders1.end(), "SC-CRIT-01: settled betorders must be erased");
        eosio::check(vaults.get(1ULL).active_fade_liability_spx == 1000000LL,
                     "SC-CRIT-01: settling Market #1 must preserve Market #2 fade liability (100 SPX)");
        int64_t total_out = 0LL;
        for (const auto& act : eosio::test_env::dispatched_actions()) {
            if (act.account == tok && act.act_name == "transfer"_n) {
                const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
                total_out += std::get<2>(args).amount;
            }
        }
        // Total escrowed in Market #1 = 300 SPX (for1) + 50 SPX (ag1) + 50 SPX (ag2) = 400.0000 SPX (4000000)
        eosio::check(total_out <= 4000000LL && total_out >= 3999000LL,
                     "SC-CRIT-01: zero-overpay floor/floor settlement must never exceed escrowed SPX");
    }
    eosio::test_env::clear_inline_dispatcher();
}

void test_5a2_sc_crit_04_05_starthand_rekeyslots_dleq_challenges_and_abortstalled() {
    const eosio::name self  = "paradice.c45"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name p0    = "alice.spade"_n;
    const eosio::name p1    = "bob.spade11"_n;
    const eosio::name out1  = "outsider111"_n;
    const eosio::name chal  = "challenger1"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    eosio::test_env::set_auth(p0, true);
    eosio::test_env::set_auth(p1, true);
    eosio::test_env::set_auth(out1, true);
    eosio::test_env::set_auth(chal, true);

    con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                   eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));
    paradice::config_singleton cfg_tbl(self, self.value);
    auto cfg = cfg_tbl.get();
    cfg.tv_threshold_t = 2U;
    cfg_tbl.set(cfg, self);
    notify.on_spx_transfer(admin, self, eosio::asset(20000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");

    paradice::devices_table devs(self, self.value);
    devs.emplace(self, [&](auto& r) {
        r.device_id = 1ULL; r.owner_account = p0;
        r.device_pubkey = make_mock_r1_pubkey(0x11U);
        r.staked_spx = 500000000LL; r.status = 0U;
    });
    devs.emplace(self, [&](auto& r) {
        r.device_id = 2ULL; r.owner_account = p1;
        r.device_pubkey = make_mock_r1_pubkey(0x22U);
        r.staked_spx = 500000000LL; r.status = 0U;
    });

    // Seed 2 healthy chip generators + AVAILABLE tickets
    paradice::chip_generators_table cgens(self, self.value);
    paradice::tickets_table tks(self, self.value);
    for (uint64_t cid = 1ULL; cid <= 2ULL; ++cid) {
        cgens.emplace(self, [&](auto& r) {
            r.chip_id = cid; r.owner_account = admin; r.bond_spx = 50000000LL; r.status = 0U;
        });
        for (uint64_t k = 0ULL; k < 4ULL; ++k) {
            const uint64_t tid = (cid - 1ULL) * 10ULL + k + 1ULL;
            tks.emplace(self, [&](auto& r) {
                r.ticket_id = tid; r.generator_account = admin; r.chip_id = cid; r.seq_num = k + 1ULL;
                r.committed_at = eosio::time_point_sec(1700000000U);
                r.status = static_cast<uint8_t>(paradice::ticket_status::AVAILABLE);
            });
        }
    }

    // Create vault for p0 (`V1` cash table) + pjoin p1 so we also verify abortstalled keeps vault LP intact
    con.createvault(p0, 1ULL, 8000U, false, eosio::checksum256{});
    notify.on_spx_transfer(p0, self, eosio::asset(50000000LL, paradice::SPX_SYMBOL), "vault_bond:1");

    con.createptable(
        admin,
        static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 6U, 50000LL, 100000LL, 1000000LL, 50000000LL, 75U, 50000LL, true, 30U
    );
    con.vaultjoin(p0, 1ULL, 0U, 1ULL, 1ULL, 10000000LL);
    notify.on_spx_transfer(p1, self, eosio::asset(10000000LL, paradice::SPX_SYMBOL), "pjoin:1:1:2:0");

    // 1. [SC-CRIT-04] Non-seated outsider cannot starthand
    bool threw_outsider = false;
    try { con.starthand(out1, 1ULL); } catch (const std::exception&) { threw_outsider = true; }
    eosio::check(threw_outsider, "SC-CRIT-04: non-seated caller must NOT be allowed to starthand");

    // Valid seated caller starts hand #1 with deterministic on-chain ticket selection
    con.starthand(p0, 1ULL);
    paradice::poker_tables_table ptbls(self, self.value);
    paradice::decks_table dks(self, self.value);
    const uint64_t hid1 = ptbls.get(1ULL).current_hand_id;
    eosio::check(dks.get(hid1).seat_commit_roots.size() == 2U &&
                 dks.get(hid1).seat_commit_roots[0U] == eosio::checksum256{},
                 "SC-CRIT-04: seat_commit_roots starts empty until rekeyslots");

    // ZK-01: Commit shuffle pubkeys for all dealt seats first
    const auto sig_c45 = [](uint8_t s, const eosio::checksum256&) { return make_mock_r1_sig(s == 0U ? 0x11U : 0x22U); };
    const auto jpk_1 = commit_all_shufpk_test(con, self, 1ULL, hid1, sig_c45);
    const auto cid_c45 = cfg_tbl.get().chain_id;
    const auto env_c45_0 = wrap_shuf_env2_test(jpk_1.data(), make_shuf_ctx_49b_test(cid_c45, 1ULL, hid1, 0U), std::vector<uint8_t>(64U, 0xABU));
    const auto env_c45_1 = wrap_shuf_env2_test(jpk_1.data(), make_shuf_ctx_49b_test(cid_c45, 1ULL, hid1, 1U), std::vector<uint8_t>(64U, 0xACU));

    // 2. [SC-CRIT-05] submshuffle rejects identity C1 (32 zero bytes)
    {
        auto t1 = ptbls.get(1ULL);
        auto bad_cards = dks.get(hid1).encrypted_cards; // C1 is 32 zero bytes!
        bool threw_id_c1 = false;
        try {
            con.submshuffle(p0, 1ULL, hid1, 1U, t1.prev_state_hash, bad_cards,
                            env_c45_0, eosio::sha256("n1", 2U), make_mock_r1_sig(0x11U));
        } catch (const std::exception&) { threw_id_c1 = true; }
        eosio::check(threw_id_c1, "SC-CRIT-05: submshuffle must reject C1 == Identity");
    }

    // Valid submshuffle by seat 0 & seat 1 (non-identity C1, non-identity C2)
    auto valid_cards = make_joint_encrypted_cards_test(52U, jpk_1, 31337ULL);
    con.submshuffle(p0, 1ULL, hid1, 1U, ptbls.get(1ULL).prev_state_hash, valid_cards,
                    env_c45_0, eosio::sha256("n1", 2U), make_mock_r1_sig(0x11U));
    con.submshuffle(p1, 1ULL, hid1, 2U, ptbls.get(1ULL).prev_state_hash, valid_cards,
                    env_c45_1, eosio::sha256("n2", 2U), make_mock_r1_sig(0x22U));
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::SLOT_REKEY),
                 "table transitioned to SLOT_REKEY");

    // 3. [SC-CRIT-04 + SC-CRIT-05] rekeyslots DLEQ batch proof enforcement & deferred seat_commit_roots write
    const auto rkb0 = build_rekey_batch_test(cid_c45, self, 1ULL, hid1, 0U, dks.get(hid1).encrypted_cards, [](uint8_t i) {
        uint8_t seed_b[2U] = {0U, i};
        return r255::hash_to_scalar("SLOT_X", 6U, seed_b, 2U, true);
    });
    const auto& pks0 = rkb0.pks;
    const auto& offs0 = rkb0.offs;
    const auto& batch_dleq0 = rkb0.batch;
    // Corrupt 1 byte in slot 0 DLEQ -> MUST revert!
    auto bad_batch = batch_dleq0;
    bad_batch[70U] ^= 0x01U;
    const auto bad_hash = eosio::sha256(reinterpret_cast<const char*>(bad_batch.data()), static_cast<uint32_t>(bad_batch.size()));
    bool threw_dleq = false;
    try {
        con.rekeyslots(p0, 1ULL, hid1, 3U, ptbls.get(1ULL).prev_state_hash, pks0, offs0,
                       bad_hash, bad_batch, eosio::sha256("rk0b", 4U), make_mock_r1_sig(0x11U));
    } catch (const std::exception&) { threw_dleq = true; }
    eosio::check(threw_dleq, "SC-CRIT-05: forged rekeyslots DLEQ batch proof must revert");

    // Valid DLEQ succeeds & records seat_commit_roots[0]
    con.rekeyslots(p0, 1ULL, hid1, 3U, ptbls.get(1ULL).prev_state_hash, pks0, offs0,
                   rkb0.hash, batch_dleq0, eosio::sha256("rk0", 3U), make_mock_r1_sig(0x11U));
    eosio::check(dks.get(hid1).seat_commit_roots[0U] != eosio::checksum256{},
                 "SC-CRIT-04: valid rekeyslots records seat_commit_roots[dealt_ord]");

    // 4. [SC-CRIT-05] Seat 1 stalls in SLOT_REKEY -> abortstalled attributes Seat 1 (NOT button seat 0!),
    // sits out Seat 1, releases Seat 1 play stake lock, and refunds Seat 0 committed blind to ch.stack_spx (ZERO external wallet leak on vaultjoin!)
    eosio::test_env::mock_now_sec() = 1700000100U;
    eosio::test_env::clear_dispatched_actions();
    con.abortstalled(chal, 1ULL, hid1);
    {
        const auto t_after = ptbls.get(1ULL);
        eosio::check(t_after.phase == static_cast<uint8_t>(paradice::poker_phase::IDLE) && t_after.current_hand_id == 0ULL,
                     "SC-CRIT-05: abortstalled returns table to IDLE");
        eosio::check(t_after.chairs[0U].status == 1U && t_after.chairs[0U].stack_spx == 10000000LL,
                     "SC-CRIT-05: innocent vaultjoin seat 0 refunded exact stack_spx on-table (1000 SPX)");
        eosio::check(t_after.chairs[1U].status == 2U && t_after.chairs[1U].play_stake_locked_spx == 0LL,
                     "SC-CRIT-05: stalling seat 1 sat out with play_stake_locked_spx released");
        eosio::check(devs.get(2ULL).locked_liability_spx == 0LL && devs.get(1ULL).staked_spx == 500000000LL,
                     "SC-CRIT-05: device 2 play stake released and device 1 unharmed");
    }
    // Innocent seat 0 leaves table -> vault PnL == 0 (no fake LP loss!)
    con.leaveptable(p0, 1ULL, 0U);
    eosio::check(paradice::bot_vaults_table(self, self.value).get(1ULL).epoch_net_pnl_spx == 0LL,
                 "SC-CRIT-05: vaultjoin seat suffers ZERO fake LP loss after abortstalled");

    // 5. [SC-CRIT-05] Single-use chalscalar unwinds hand & rejects replay
    devs.modify(devs.find(2ULL), self, [&](auto& r) { r.status = 0U; r.staked_spx = 500000000LL; r.pending_slash_debt_spx = 0LL; });
    con.vaultjoin(p0, 1ULL, 0U, 1ULL, 1ULL, 10000000LL);
    // Reset seat 1 stack back to 1000 SPX active
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
        r.chairs[1U].status = 1U;
        r.chairs[1U].stack_spx = 10000000LL;
        r.chairs[1U].play_stake_locked_spx = 100000000LL;
    });
    devs.modify(devs.find(2ULL), self, [&](auto& r) { r.locked_liability_spx = 100000000LL; });
    con.starthand(p0, 1ULL);
    const uint64_t hid2 = ptbls.get(1ULL).current_hand_id;
    paradice::slot_pks_table spks2(self, hid2);
    spks2.emplace(self, [&](auto& r) {
        r.slot_key = (1ULL << 8U) | 5U; r.seat_index = 1U; r.card_slot = 5U;
        r.slot_pubkey_32b.assign(pks0[0U].begin(), pks0[0U].end());
        r.scalar_revealed = true;
        r.revealed_scalar_32b.assign(32U, 0xFFU); // non-canonical scalar > L
    });
    con.chalscalar(chal, 1ULL, hid2, 1U, 5U);
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::IDLE) &&
                 ptbls.get(1ULL).chairs[0U].stack_spx == 10000000LL &&
                 ptbls.get(1ULL).chairs[1U].status == 2U,
                 "SC-CRIT-05: chalscalar unwinds hand, refunds seat 0 stack, sits out seat 1");
    bool threw_replay = false;
    try { con.chalscalar(chal, 1ULL, hid2, 1U, 5U); } catch (const std::exception&) { threw_replay = true; }
    eosio::check(threw_replay, "SC-CRIT-05: second chalscalar replay must revert");
    eosio::test_env::clear_inline_dispatcher();
}

void test_5a2_sc_crit_07_spin_and_go_sweep_payout_rake_skip_and_abort() {
    const eosio::name self  = "paradice.c7"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name p0    = "alice.spin1"_n;
    const eosio::name p1    = "bob.spin111"_n;
    const eosio::name p2    = "carol.spin1"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    eosio::test_env::set_auth(p0, true);
    eosio::test_env::set_auth(p1, true);
    eosio::test_env::set_auth(p2, true);

    con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                   eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));
    paradice::config_singleton cfg_tbl(self, self.value);
    auto cfg = cfg_tbl.get();
    cfg.tv_threshold_t = 2U;
    cfg_tbl.set(cfg, self);

    paradice::devices_table devs(self, self.value);
    for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
        eosio::name own = (did == 1ULL) ? p0 : ((did == 2ULL) ? p1 : p2);
        devs.emplace(self, [&](auto& r) {
            r.device_id = did; r.owner_account = own;
            r.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x10U + did));
            r.staked_spx = 500000000LL; r.status = 0U;
        });
    }
    paradice::chip_generators_table cgens(self, self.value);
    paradice::tickets_table tks(self, self.value);
    for (uint64_t cid = 1ULL; cid <= 2ULL; ++cid) {
        cgens.emplace(self, [&](auto& r) { r.chip_id = cid; r.owner_account = admin; r.bond_spx = 50000000LL; r.status = 0U; });
        for (uint64_t k = 0ULL; k < 4ULL; ++k) {
            tks.emplace(self, [&](auto& r) {
                r.ticket_id = (cid - 1ULL) * 10ULL + k + 1ULL; r.generator_account = admin; r.chip_id = cid;
                r.committed_at = eosio::time_point_sec(1700000000U); r.status = 0U;
            });
        }
    }

    // Seed spin.lp with 20,000 SPX and rake.lp with 2,000 SPX
    notify.on_spx_transfer(admin, self, eosio::asset(200000000LL, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    notify.on_spx_transfer(admin, self, eosio::asset(20000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 1000LL, 2000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:0:1:0");
    notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:1:2:0");
    notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:2:3:0");

    // 1. Hand 0 sweeps b_net = 30.0000 - 1.5000 = 28.5000 SPX (285000) into spin.lp, reserves 1000*B - b_net;
    //    total_fee (15000) stays in contract escrow until tournament conclusion (cumulative_yield_spx == 0 until settle).
    con.starthand(p0, 1ULL);
    paradice::table_backers_table pools(self, self.value);
    paradice::poker_tables_table ptbls(self, self.value);
    eosio::check(pools.get("spin.lp"_n.value).total_spx == 200285000LL &&
                 pools.get("spin.lp"_n.value).cumulative_yield_spx == 0LL,
                 "SC-CRIT-07: starthand sweeps exact b_net into spin.lp and holds total_fee in escrow");

    // 2. abortstalled in SPIN_MULTIPLIER_DRAW reverses b_net & reservation on spin.lp!
    eosio::test_env::mock_now_sec() = 1700000100U;
    con.abortstalled(p0, 1ULL, 1ULL);
    eosio::check(pools.get("spin.lp"_n.value).total_spx == 200000000LL &&
                 pools.get("spin.lp"_n.value).cumulative_yield_spx == 0LL &&
                 pools.get("spin.lp"_n.value).reserved_max_payout_spx == 0LL &&
                 pools.get("spin.lp"_n.value).active_reservations_count == 0U &&
                 ptbls.get(1ULL).spin_multiplier == 1U,
                 "SC-CRIT-07: abortstalled in SPIN_MULTIPLIER_DRAW reverses b_net and reservation");

    // 3. Hand #1 busts seat 2 (2 funded seats remain): settlehand increments hands_played=1 without concluding Spin yet.
    con.starthand(p0, 1ULL);
    const uint64_t hid2 = ptbls.get(1ULL).current_hand_id;
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
        r.phase             = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
        r.spin_multiplier   = 2U;
        r.spin_reserved_spx = 285000LL; // 2x keeps max(b_net, 2*B) = b_net reserved!
        r.chairs[0U].stack_spx = 200000LL;
        r.chairs[1U].stack_spx = 100000LL;
        r.chairs[2U].stack_spx = 0LL;
    });
    // Also set reservation on spin.lp to mimic submshuffle 2x lock reduction to b_net
    pools.modify(pools.find("spin.lp"_n.value), self, [&](auto& r) { r.reserved_max_payout_spx = 285000LL; });
    con.settlehand(1ULL, hid2);
    eosio::check(ptbls.get(1ULL).hands_played == 1ULL &&
                 pools.get("spin.lp"_n.value).total_spx == 200285000LL,
                 "SC-CRIT-07: spin.lp not debited while >= 2 funded seats remain");
    // Mid-Spin leaveptable between Hand #0 and Hand #1 MUST revert!
    bool threw_mid_spin_leave = false;
    try { con.leaveptable(p0, 1ULL, 0U); } catch (const std::exception&) { threw_mid_spin_leave = true; }
    eosio::check(threw_mid_spin_leave, "SC-CRIT-07: mid-Spin leaveptable between hands must revert");

    // 4. Verify hands_played >= 1 allows 2 remaining active seats to call starthand on V2_SPIN_GO,
    //    then busting seat 1 (funded_seats == 1) causes settlehand to unconditionally pay 2*B, update cumulative_yield_spx,
    //    and distribute total_fee (15000) via split_paradice_rake!
    con.starthand(p0, 1ULL);
    const uint64_t hid3 = ptbls.get(1ULL).current_hand_id;
    eosio::check(hid3 > hid2, "SC-CRIT-07: V2_SPIN_GO allows 2 active seats on hands_played >= 1");
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
        r.phase             = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
        r.chairs[0U].stack_spx = 300000LL;
        r.chairs[1U].stack_spx = 0LL;
    });
    const int64_t rake_lp_before = pools.get("rake.lp"_n.value).total_spx;
    con.settlehand(1ULL, hid3);
    eosio::check(pools.get("spin.lp"_n.value).total_spx == 200285000LL - 200000LL &&
                 pools.get("spin.lp"_n.value).cumulative_yield_spx == 85000LL &&
                 pools.get("rake.lp"_n.value).total_spx > rake_lp_before,
                 "SC-CRIT-07: settlehand debits 2*B from spin.lp, updates yield (+85000), and distributes 5% fee");
    eosio::check(ptbls.get(1ULL).chairs[0U].stack_spx == 200000LL &&
                 ptbls.get(1ULL).spin_multiplier == 1U && ptbls.get(1ULL).spin_reserved_spx == 0LL,
                 "SC-CRIT-07: survivor stack_spx set to 2*B and spin state reset");
    // Post-conclusion winner leaveptable succeeds!
    con.leaveptable(p0, 1ULL, 0U);
    eosio::check(ptbls.get(1ULL).chairs[0U].status == 0U, "SC-CRIT-07: post-conclusion winner cashout succeeds");
    eosio::test_env::clear_inline_dispatcher();
}

void test_5a2_sc_crit_07_spin_lifecycle_and_fold_restore() {
    const eosio::name self  = "paradice.c7b"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name p0    = "alice.spin2"_n;
    const eosio::name p1    = "bob.spin222"_n;
    const eosio::name p2    = "carol.spin2"_n;
    const eosio::name chal  = "challenger2"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    eosio::test_env::set_auth(p0, true);
    eosio::test_env::set_auth(p1, true);
    eosio::test_env::set_auth(p2, true);
    eosio::test_env::set_auth(chal, true);

    con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                   eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));
    paradice::config_singleton cfg_tbl(self, self.value);
    auto cfg = cfg_tbl.get();
    cfg.tv_threshold_t = 2U;
    cfg_tbl.set(cfg, self);

    paradice::devices_table devs(self, self.value);
    for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
        eosio::name own = (did == 1ULL) ? p0 : ((did == 2ULL) ? p1 : p2);
        devs.emplace(self, [&](auto& r) {
            r.device_id = did; r.owner_account = own;
            r.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x10U + did));
            r.staked_spx = 500000000LL; r.status = 0U;
        });
    }
    paradice::chip_generators_table cgens(self, self.value);
    paradice::tickets_table tks(self, self.value);
    for (uint64_t cid = 1ULL; cid <= 2ULL; ++cid) {
        cgens.emplace(self, [&](auto& r) { r.chip_id = cid; r.owner_account = admin; r.bond_spx = 50000000LL; r.status = 0U; });
        for (uint64_t k = 0ULL; k < 10ULL; ++k) {
            tks.emplace(self, [&](auto& r) {
                r.ticket_id = (cid - 1ULL) * 20ULL + k + 1ULL; r.generator_account = admin; r.chip_id = cid;
                r.committed_at = eosio::time_point_sec(1700000000U); r.status = 0U;
            });
        }
    }

    const int64_t init_spin_lp = 200000000LL;
    const int64_t init_rake_lp = 20000000LL;
    notify.on_spx_transfer(admin, self, eosio::asset(init_spin_lp, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    notify.on_spx_transfer(admin, self, eosio::asset(init_rake_lp, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");

    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 1000LL, 2000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:0:1:0");
    notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:1:2:0");
    notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:2:3:0");

    // --- Test 1 & 2 & 3 & 4: Hand #1 ACT_FOLD -> settlehand -> Hand #2 starthand (4x spin_reserved_spx preserved + mid-Spin blocks + omnibus) ---
    con.starthand(p0, 1ULL);
    paradice::table_backers_table pools(self, self.value);
    paradice::poker_tables_table ptbls(self, self.value);
    const uint64_t hid1 = ptbls.get(1ULL).current_hand_id;

    // Mid-Spin live-hand leaveptable (leave_after_hand) MUST revert!
    bool threw_live_leave = false;
    try { con.leaveptable(p0, 1ULL, 0U); } catch (const std::exception&) { threw_live_leave = true; }
    eosio::check(threw_live_leave, "SC-CRIT-07: live-hand leaveptable on Spin must revert");

    // Prebuy & sitout & pjoin on active Spin MUST revert!
    bool threw_prebuy = false;
    try { notify.on_spx_transfer(p0, self, eosio::asset(1000LL, paradice::SPX_SYMBOL), "prebuy:1:0"); } catch (const std::exception&) { threw_prebuy = true; }
    eosio::check(threw_prebuy, "SC-CRIT-07: prebuy on V2_SPIN_GO must revert");

    // Simulate 4x draw (spin_multiplier=4U, spin_reserved_spx=400000LL) and Seat 2 ACT_FOLD via playeract
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
        r.phase             = static_cast<uint8_t>(paradice::poker_phase::BETTING_PREFLOP);
        r.spin_multiplier   = 4U;
        r.spin_reserved_spx = 400000LL; // max(b_net, 4*B) = 400000
        r.action_on_seat    = 2U;
        r.current_bet_spx   = 4000LL;
        r.chairs[2U].street_committed_spx = 0LL;
    });
    pools.modify(pools.find("spin.lp"_n.value), self, [&](auto& r) {
        r.reserved_max_payout_spx = 400000LL;
    });
    {
        paradice::slot_pks_table spks1(self, hid1);
        const auto pk_zero = r255::scalarmult_base_bytes(r255::u64_to_scalar_le(7ULL).data());
        spks1.emplace(self, [&](auto& r) {
            r.slot_key = (2ULL << 8U) | 10U; r.seat_index = 2U; r.card_slot = 10U;
            r.is_hole_slot = false;
            r.slot_pubkey_32b.assign(pk_zero.begin(), pk_zero.end());
        });
    }
    const auto sc_valid = r255::u64_to_scalar_le(7ULL);
    std::vector<uint8_t> sc_vec(sc_valid.begin(), sc_valid.end());
    con.playeract(
        p2, 1ULL, hid1, ptbls.get(1ULL).state_seq + 1U, ptbls.get(1ULL).prev_state_hash,
        static_cast<uint8_t>(paradice::action_type_enum::ACT_FOLD), 0LL, {10U}, {sc_vec},
        eosio::sha256("fold2", 5U), make_mock_r1_sig(0x13U)
    );
    eosio::check(ptbls.get(1ULL).chairs[2U].status == 3U, "SC-CRIT-07: Seat 2 status == FOLDED (3U) after ACT_FOLD");

    // Force leave_after_hand=true on Seat 0 via table state to verify settlehand ignores it mid-Spin!
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
        r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
        r.chairs[0U].stack_spx = 200000LL;
        r.chairs[0U].leave_after_hand = true;
        r.chairs[1U].stack_spx = 0LL;
        r.chairs[2U].stack_spx = 100000LL;
    });
    con.settlehand(1ULL, hid1);
    eosio::check(ptbls.get(1ULL).chairs[2U].status == 1U,
                 "SC-CRIT-07: settlehand restores FOLDED (3U) Seat 2 with stack>0 to ACTIVE (1U)");
    eosio::check(ptbls.get(1ULL).chairs[0U].status == 1U && !ptbls.get(1ULL).chairs[0U].leave_after_hand,
                 "SC-CRIT-07: settlehand ignores leave_after_hand mid-Spin for funded seats");
    eosio::check(ptbls.get(1ULL).chairs[1U].status == 0U,
                 "SC-CRIT-07: busted Seat 1 (stack_spx==0) cleaned up cleanly");

    // Mid-Spin sitout between hands MUST revert!
    bool threw_sitout = false;
    try { con.sitout(p0, 1ULL, 0U); } catch (const std::exception&) { threw_sitout = true; }
    eosio::check(threw_sitout, "SC-CRIT-07: sitout during active V2_SPIN_GO must revert");

    // Hand #2 starthand: must preserve spin_reserved_spx == 400000LL and deal restored Seat 2!
    con.starthand(p0, 1ULL);
    const uint64_t hid2 = ptbls.get(1ULL).current_hand_id;
    eosio::check(hid2 > hid1 && ptbls.get(1ULL).spin_reserved_spx == 400000LL &&
                 ptbls.get(1ULL).spin_multiplier == 4U,
                 "SC-CRIT-07: Hand #2 starthand preserves 4x spin_reserved_spx == 400000LL");

    // Settle Hand #2 with 1 survivor (p0 wins 4x = 400000LL) -> release reservation, distribute total_fee, verify omnibus == 0!
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
        r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
        r.chairs[0U].stack_spx = 300000LL;
        r.chairs[2U].stack_spx = 0LL;
    });
    eosio::test_env::clear_dispatched_actions();
    con.settlehand(1ULL, hid2);

    eosio::check(pools.get("spin.lp"_n.value).reserved_max_payout_spx == 0LL &&
                 pools.get("spin.lp"_n.value).active_reservations_count == 0U &&
                 pools.get("spin.lp"_n.value).total_spx == init_spin_lp + 285000LL - 400000LL &&
                 pools.get("spin.lp"_n.value).cumulative_yield_spx == -115000LL &&
                 ptbls.get(1ULL).chairs[0U].stack_spx == 400000LL,
                 "SC-CRIT-07: 4x 2-hand Spin conclusion releases reservation and pays 400000LL");

    con.leaveptable(p0, 1ULL, 0U);
    int64_t winner_cashout = 0LL;
    int64_t treasury_xfer  = 0LL;
    for (const auto& act : eosio::test_env::dispatched_actions()) {
        if (act.account == tok && act.act_name == "transfer"_n) {
            const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
            if (std::get<1>(args) == p0) winner_cashout += std::get<2>(args).amount;
            if (std::get<1>(args) == "spade.treas"_n) treasury_xfer += std::get<2>(args).amount;
        }
    }
    int64_t chip_fees = 0LL;
    for (const auto& cg : cgens) chip_fees += cg.unclaimed_spx_fees;
    paradice::jackpot_pool_table jpots(self, self.value);
    const int64_t jp_bal = (jpots.find("paradice1s"_n.value) != jpots.end()) ? jpots.get("paradice1s"_n.value).balance_spx : 0LL;
    const int64_t spin_delta = pools.get("spin.lp"_n.value).total_spx - init_spin_lp;
    const int64_t rake_delta = pools.get("rake.lp"_n.value).total_spx - init_rake_lp;
    eosio::check(winner_cashout == 400000LL, "SC-CRIT-07: winner cashout == 400000LL");
    eosio::check(spin_delta == pools.get("spin.lp"_n.value).cumulative_yield_spx,
                 "SC-CRIT-07: spin.lp cumulative_yield_spx matches spin.lp net PnL (-115000)");
    eosio::check(spin_delta + rake_delta + chip_fees + jp_bal + treasury_xfer + winner_cashout == 300000LL,
                 "SC-CRIT-07: exact omnibus zero-sum conservation (delta == 0)");

    // --- Test 5: Post-draw 2x Spin abort handling (`abortstalled` -> continue with >=2 healthy seats, then `chalshuffle` -> `spin_fault_concluded`) ---
    // 5a. abortstalled on 3-seat 2x Spin in SLOT_REKEY (spin_reserved_spx == 285000LL, spin_multiplier == 2U):
    //     forfeits stalling Seat 0, keeps 2x & 285000LL reserve intact for the 2 remaining healthy seats!
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 1000LL, 2000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:2:0:1:0");
    notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:2:1:2:0");
    notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:2:2:3:0");
    const int64_t spin_before_2x = pools.get("spin.lp"_n.value).total_spx;
    con.starthand(p0, 2ULL);
    const uint64_t hid3 = ptbls.get(2ULL).current_hand_id;
    ptbls.modify(ptbls.find(2ULL), self, [&](auto& r) {
        r.phase             = static_cast<uint8_t>(paradice::poker_phase::SLOT_REKEY);
        r.spin_multiplier   = 2U;
        r.spin_reserved_spx = 285000LL;
    });
    pools.modify(pools.find("spin.lp"_n.value), self, [&](auto& r) { r.reserved_max_payout_spx = 285000LL; });
    eosio::test_env::mock_now_sec() = 1700000500U;
    con.abortstalled(chal, 2ULL, hid3);
    eosio::check(pools.get("spin.lp"_n.value).active_reservations_count == 1U &&
                 pools.get("spin.lp"_n.value).total_spx == spin_before_2x + 285000LL &&
                 ptbls.get(2ULL).spin_multiplier == 2U &&
                 ptbls.get(2ULL).spin_reserved_spx == 285000LL &&
                 ptbls.get(2ULL).hands_played == 1ULL &&
                 ptbls.get(2ULL).chairs[0U].status == 0U &&
                 ptbls.get(2ULL).chairs[1U].stack_spx == 100000LL &&
                 ptbls.get(2ULL).chairs[2U].stack_spx == 100000LL,
                 "SC-CRIT-07: post-draw 3-seat 2x Spin abortstalled forfeits offender and keeps 2x reserve intact");

    // 5b. Remaining 2 seats start next hand -> Seat 1 submits forged shuffle -> chalshuffle forfeits Seat 1
    //     and concludes 2x Spin via spin_fault_concluded (pays 200000LL to p2, collects 15000LL fee, +85000LL LP)!
    con.starthand(p1, 2ULL);
    const uint64_t hid4 = ptbls.get(2ULL).current_hand_id;
    const auto jpk_h4 = commit_all_shufpk_test(con, self, 2ULL, hid4, mock_sig_by_seat(0x11U));
    paradice::decks_table dks2(self, self.value);
    const auto g_c1_pt = r255::scalarmult_base_bytes(r255::u64_to_scalar_le(5ULL).data());
    auto cards_2x = dks2.get(hid4).encrypted_cards;
    for (auto& ct : cards_2x) std::memcpy(ct.data(), g_c1_pt.data(), 32U);
    const std::vector<uint8_t> forged_shuf_prf = wrap_shuf_env2_test(
        jpk_h4.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 2ULL, hid4, 1U), std::vector<uint8_t>(64U, 0xDEU)
    );
    con.submshuffle(p1, 2ULL, hid4, 1U, ptbls.get(2ULL).prev_state_hash, cards_2x,
                    forged_shuf_prf, eosio::sha256("sh2x", 4U), make_mock_r1_sig(0x12U));
    eosio::check(ptbls.get(2ULL).spin_multiplier == 2U && ptbls.get(2ULL).spin_reserved_spx == 285000LL,
                 "SC-CRIT-07: submshuffle 2x retains spin_reserved_spx == 285000LL (b_net)");
    // LP withdrawal MUST still be blocked while 2x Spin is active!
    con.reqlpwithdr(admin, "spin.lp"_n, 1000000ULL);
    eosio::test_env::mock_now_sec() = 1700000500U + 86400U + 10U;
    bool threw_2x_lp = false;
    try { con.claimlpwd(admin, "spin.lp"_n, cfg_tbl.get().next_withdraw_req_id - 1ULL); } catch (const std::exception&) { threw_2x_lp = true; }
    eosio::check(threw_2x_lp, "SC-CRIT-07: claimlpwd must block during active 2x Spin");

    con.chalshuffle(chal, 2ULL, hid4, 1U, forged_shuf_prf);
    eosio::check(pools.get("spin.lp"_n.value).active_reservations_count == 0U &&
                 pools.get("spin.lp"_n.value).oldest_open_round_seq == pools.get("spin.lp"_n.value).next_round_seq &&
                 pools.get("spin.lp"_n.value).total_spx == spin_before_2x + 85000LL &&
                 ptbls.get(2ULL).spin_multiplier == 1U &&
                 ptbls.get(2ULL).spin_reserved_spx == 0LL &&
                 ptbls.get(2ULL).chairs[2U].stack_spx == 200000LL,
                 "SC-CRIT-07: 2x Spin chalshuffle with 1 healthy survivor concludes via spin_fault_concluded");
    con.leaveptable(p2, 2ULL, 2U);
    eosio::check(ptbls.get(2ULL).hands_played == 0ULL, "SC-CRIT-07: concluded table resets hands_played == 0ULL on empty");
    eosio::test_env::clear_inline_dispatcher();
}

void test_5a2_sc_high_03_05_07_abortdice_claimtvto_and_vaultjoin() {
    const eosio::name self  = "paradice.h357"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name p0    = "alice.spade"_n;
    const eosio::name p1    = "bob.spade11"_n;
    const eosio::name chal  = "challenger1"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    eosio::test_env::set_auth(p0, true);
    eosio::test_env::set_auth(p1, true);
    eosio::test_env::set_auth(chal, true);

    con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                   eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));
    paradice::config_singleton cfg_tbl(self, self.value);
    auto cfg = cfg_tbl.get();
    cfg.tv_threshold_t = 2U;
    cfg_tbl.set(cfg, self);

    paradice::devices_table devs(self, self.value);
    devs.emplace(self, [&](auto& r) {
        r.device_id = 1ULL; r.owner_account = p0; r.device_pubkey = make_mock_r1_pubkey(0x11U);
        r.staked_spx = 500000000LL; r.status = 0U;
    });
    devs.emplace(self, [&](auto& r) {
        r.device_id = 2ULL; r.owner_account = p1; r.device_pubkey = make_mock_r1_pubkey(0x22U);
        r.staked_spx = 500000000LL; r.status = 0U;
    });
    devs.emplace(self, [&](auto& r) {
        r.device_id = 3ULL; r.owner_account = p0; r.device_pubkey = make_mock_r1_pubkey(0x33U);
        r.staked_spx = 500000000LL; r.status = 0U; r.is_human_session = true;
    });

    // --- [SC-HIGH-03] abortdice ---
    notify.on_spx_transfer(admin, self, eosio::asset(1000000000LL, paradice::SPX_SYMBOL), "lp_deposit:dice.lp");
    notify.on_spx_transfer(admin, self, eosio::asset(20000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");
    paradice::chip_generators_table cgens(self, self.value);
    paradice::tickets_table tks(self, self.value);
    for (uint64_t cid = 1ULL; cid <= 2ULL; ++cid) {
        cgens.emplace(self, [&](auto& r) {
            r.chip_id = cid; r.owner_account = admin; r.bond_spx = 50000000LL; r.locked_bond_spx = 10000000LL; r.status = 0U;
        });
        tks.emplace(self, [&](auto& r) {
            r.ticket_id = cid; r.generator_account = admin; r.chip_id = cid; r.seq_num = 1ULL;
            r.locked_chip_bond_spx = 10000000LL;
            r.committed_at = eosio::time_point_sec(1700000000U);
            r.status = static_cast<uint8_t>(paradice::ticket_status::AVAILABLE);
        });
    }
    notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "dice:11:1:4950:0");
    {
        paradice::dice_rounds_table rnds(self, self.value);
        const auto& r1 = rnds.get(1ULL);
        eosio::check(r1.reveal_deadline.sec_since_epoch() == 1700000060U, "SC-HIGH-03: dicerounds reveal_deadline == +60s");
        eosio::check(tks.get(1ULL).reveal_deadline.sec_since_epoch() == 1700000002U, "SC-HIGH-03: ticket reveal_deadline == +2s");
    }
    // Mark ticket 1 REVEALED while ticket 2 stays COMMITTED (unrevealed)
    tks.modify(tks.find(1ULL), self, [&](auto& r) { r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); });
    eosio::test_env::mock_now_sec() = 1700000005U;
    bool threw_early = false;
    try { con.abortdice(p0, 1ULL); } catch (const std::exception&) { threw_early = true; }
    eosio::check(threw_early, "SC-HIGH-03: abortdice must revert before +60s grace");

    eosio::test_env::mock_now_sec() = 1700000061U;
    const int64_t b1_before = cgens.get(1ULL).bond_spx;
    const int64_t b2_before = cgens.get(2ULL).bond_spx;
    con.abortdice(p0, 1ULL);
    eosio::check(cgens.get(1ULL).bond_spx == b1_before && cgens.get(1ULL).locked_bond_spx == 0LL,
                 "SC-HIGH-03: revealed ticket chipgen #1 released unslashed");
    eosio::check(cgens.get(2ULL).bond_spx < b2_before && cgens.get(2ULL).quarantined,
                 "SC-HIGH-03: unrevealed ticket chipgen #2 100%-slashed and quarantined");
    {
        paradice::corr_groups_table cgrps(self, "dice.lp"_n.value);
        for (const auto& cg_r : cgrps) {
            eosio::check(cg_r.reserved_spx == 0LL && cg_r.active_bets_count == 0U,
                         "SC-HIGH-03: corrgroups reserved_spx & active_bets_count decremented on abortdice");
        }
    }

    // --- [SC-HIGH-05] claimtvto Case 1 per-seat commitment attribution (NO next_tcs[0U] hardcode) ---
    paradice::tv_guardians_table guards(self, self.value);
    for (uint64_t gid = 1ULL; gid <= 3ULL; ++gid) {
        guards.emplace(self, [&](auto& r) {
            r.guardian_id = gid; r.owner_account = admin;
            r.bond_spx = 100000000LL; r.locked_bond_spx = 1000000LL; r.status = 0U;
        });
    }
    const auto a0 = r255::hash_to_scalar("TV_A0", 5U, reinterpret_cast<const uint8_t*>("0"), 1U, true);
    const auto a1 = r255::hash_to_scalar("TV_A1", 5U, reinterpret_cast<const uint8_t*>("1"), 1U, true);
    auto vss_share_at = [&](uint64_t x) -> std::vector<uint8_t> {
        const auto xs = r255::u64_to_scalar_le(x);
        const auto y = r255::sc_add_mod_l(a0, r255::sc_mul_mod_l(a1, xs));
        return std::vector<uint8_t>(y.begin(), y.end());
    };
    const auto C0 = r255::scalarmult_base_bytes(a0.data());
    const auto C1 = r255::scalarmult_base_bytes(a1.data());
    auto to_c256 = [](const r255::bytes32& b) {
        std::array<uint8_t, 32> arr{}; std::memcpy(arr.data(), b.data(), 32U);
        return eosio::checksum256(arr);
    };
    paradice::decks_table dks(self, self.value);
    dks.emplace(self, [&](auto& r) {
        r.hand_id = 77ULL; r.table_id = 99ULL; r.state_seq = 10U;
        r.guarded_tv_guardian_ids = {1ULL, 2ULL, 3ULL};
        r.tv_delay_active = true; r.tv_revealed = false;
        r.tv_reveal_at = eosio::time_point_sec(1700000000U);
        for (uint64_t gid = 1ULL; gid <= 2ULL; ++gid) {
            paradice::decrypt_share_record ds{};
            ds.for_arena_tv = true; ds.guardian_id = gid; ds.card_slot = 0U;
            r.decrypt_shares.push_back(ds);
        }
        // Seat 0: honest valid Feldman VSS commitments + v4_eval_hold_spx = 500 SPX
        paradice::tv_eval_commitment tc0{};
        tc0.seat_index = 0U; tc0.player = p0; tc0.device_id = 1ULL;
        tc0.hole_slots = {0U, 1U}; tc0.hole_commit_hash = eosio::sha256("hc0", 3U);
        tc0.tv_ephem_pk = to_c256(C0); tc0.tv_vss_commitments = {to_c256(C0), to_c256(C1)};
        tc0.tv_key_shares = {vss_share_at(1ULL), vss_share_at(2ULL), vss_share_at(3ULL)};
        tc0.v4_eval_hold_spx = 5000000LL;
        // Seat 1: BAD Feldman VSS share + v4_eval_hold_spx = 500 SPX
        paradice::tv_eval_commitment tc1 = tc0;
        tc1.seat_index = 1U; tc1.player = p1; tc1.device_id = 2ULL;
        tc1.tv_key_shares[0U][0U] ^= 0x01U; // corrupted share!
        r.tv_commitments = {tc0, tc1};
    });
    devs.modify(devs.find(1ULL), self, [&](auto& r) { r.locked_liability_spx = 5000000LL; });
    devs.modify(devs.find(2ULL), self, [&](auto& r) { r.locked_liability_spx = 5000000LL; });
    eosio::test_env::mock_now_sec() = 1700000120U;
    con.claimtvto(chal, 99ULL, 77ULL);
    eosio::check(devs.get(1ULL).staked_spx == 500000000LL && devs.get(1ULL).locked_liability_spx == 0LL,
                 "SC-HIGH-05: honest seat 0 NOT slashed and v4_eval_hold_spx released");
    eosio::check(devs.get(2ULL).staked_spx < 500000000LL,
                 "SC-HIGH-05: offending seat 1 slashed cleanly");

    // --- [SC-HIGH-05] Duplicate x_g & unmatched guardian IDs in submtvcom + claimtvto ---
    auto mk_sh68 = [&](uint32_t x_g) -> std::vector<uint8_t> {
        std::vector<uint8_t> sh(68U, 0x22U);
        write_le32_test(sh.data(), x_g);
        auto y_vec = vss_share_at(x_g);
        std::memcpy(sh.data() + 4U, y_vec.data(), 32U);
        return sh;
    };
    // Restore device 2 for submtvcom + claimtvto adversarial checks
    devs.modify(devs.find(2ULL), self, [&](auto& r) {
        r.staked_spx = 500000000LL; r.locked_liability_spx = 5000000LL; r.pending_slash_debt_spx = 0LL; r.status = 0U;
    });
    devs.modify(devs.find(1ULL), self, [&](auto& r) {
        r.staked_spx = 500000000LL; r.locked_liability_spx = 5000000LL; r.pending_slash_debt_spx = 0LL; r.status = 0U;
    });
    // Populate deck 78 directly for claimtvto duplicate-x_g and unmatched-x_g checks
    dks.emplace(self, [&](auto& r) {
        r.hand_id = 78ULL; r.table_id = 99ULL; r.state_seq = 10U;
        r.guarded_tv_guardian_ids = {1ULL, 2ULL, 3ULL};
        r.tv_delay_active = true; r.tv_revealed = false;
        r.tv_reveal_at = eosio::time_point_sec(1700000000U);
        for (uint64_t gid = 1ULL; gid <= 2ULL; ++gid) {
            paradice::decrypt_share_record ds{};
            ds.for_arena_tv = true; ds.guardian_id = gid; ds.card_slot = 0U;
            r.decrypt_shares.push_back(ds);
        }
        paradice::tv_eval_commitment tc0{};
        tc0.seat_index = 0U; tc0.player = p0; tc0.device_id = 1ULL;
        tc0.hole_slots = {0U, 1U}; tc0.hole_commit_hash = eosio::sha256("hc78_0", 6U);
        tc0.tv_ephem_pk = to_c256(C0); tc0.tv_vss_commitments = {to_c256(C0), to_c256(C1)};
        tc0.tv_key_shares = {mk_sh68(1U), mk_sh68(2U), mk_sh68(3U)};
        tc0.v4_eval_hold_spx = 5000000LL;
        paradice::tv_eval_commitment tc1 = tc0;
        tc1.seat_index = 1U; tc1.player = p1; tc1.device_id = 2ULL;
        tc1.tv_key_shares = {mk_sh68(1U), mk_sh68(1U), mk_sh68(1U)}; // duplicate x_g = 1!
        r.tv_commitments = {tc0, tc1};
    });
    con.claimtvto(chal, 99ULL, 78ULL);
    eosio::check(devs.get(1ULL).staked_spx == 500000000LL && devs.get(1ULL).locked_liability_spx == 0LL,
                 "SC-HIGH-05: honest seat 0 released in claimtvto duplicate-x_g check");
    eosio::check(devs.get(2ULL).staked_spx < 500000000LL,
                 "SC-HIGH-05: claimtvto must slash seat 1 submitting duplicate x_g {1,1,1}");

    // Unmatched guardian IDs {99, 100, 101} in claimtvto must also slash!
    devs.modify(devs.find(2ULL), self, [&](auto& r) {
        r.staked_spx = 500000000LL; r.locked_liability_spx = 5000000LL; r.pending_slash_debt_spx = 0LL; r.status = 0U;
    });
    dks.emplace(self, [&](auto& r) {
        r.hand_id = 79ULL; r.table_id = 99ULL; r.state_seq = 10U;
        r.guarded_tv_guardian_ids = {1ULL, 2ULL, 3ULL};
        r.tv_delay_active = true; r.tv_revealed = false;
        r.tv_reveal_at = eosio::time_point_sec(1700000000U);
        for (uint64_t gid = 1ULL; gid <= 2ULL; ++gid) {
            paradice::decrypt_share_record ds{};
            ds.for_arena_tv = true; ds.guardian_id = gid; ds.card_slot = 0U;
            r.decrypt_shares.push_back(ds);
        }
        paradice::tv_eval_commitment tc1{};
        tc1.seat_index = 1U; tc1.player = p1; tc1.device_id = 2ULL;
        tc1.hole_slots = {0U, 1U}; tc1.hole_commit_hash = eosio::sha256("hc79_1", 6U);
        tc1.tv_ephem_pk = to_c256(C0); tc1.tv_vss_commitments = {to_c256(C0), to_c256(C1)};
        tc1.tv_key_shares = {mk_sh68(99U), mk_sh68(100U), mk_sh68(101U)}; // unmatched guardian IDs!
        tc1.v4_eval_hold_spx = 5000000LL;
        r.tv_commitments = {tc1};
    });
    con.claimtvto(chal, 99ULL, 79ULL);
    eosio::check(devs.get(2ULL).staked_spx < 500000000LL,
                 "SC-HIGH-05: claimtvto must slash unmatched guardian IDs {99,100,101}");

    // submtvcom duplicate x_g and unmatched guardian IDs rejection for BOTH Seat 0 and Seat 1+
    devs.modify(devs.find(1ULL), self, [&](auto& r) { r.staked_spx = 500000000LL; r.locked_liability_spx = 0LL; r.pending_slash_debt_spx = 0LL; r.status = 0U; });
    devs.modify(devs.find(2ULL), self, [&](auto& r) { r.staked_spx = 500000000LL; r.locked_liability_spx = 0LL; r.pending_slash_debt_spx = 0LL; r.status = 0U; });
    for (uint64_t gid = 1ULL; gid <= 3ULL; ++gid) {
        guards.modify(guards.find(gid), self, [&](auto& r) {
            r.bond_spx = 100000000LL; r.locked_bond_spx = 0LL; r.pending_slash_debt_spx = 0LL; r.status = 0U;
        });
    }
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V4_CHAMPIONSHIP),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::sha256("V4_RULE_80", 10U), 2U, 1000LL, 2000LL, 100000LL, 100000LL, 75U, 50000LL, true, 30U
    );
    paradice::poker_tables_table ptbls_sub(self, self.value);
    const uint64_t v4_tid = cfg_tbl.get().next_table_id - 1ULL;
    ptbls_sub.modify(ptbls_sub.find(v4_tid), self, [&](auto& r) {
        r.current_hand_id = 80ULL;
        r.phase = static_cast<uint8_t>(paradice::poker_phase::HOLE_DEAL);
        r.chairs[0U].player = p0; r.chairs[0U].device_id = 1ULL; r.chairs[0U].device_pubkey = make_mock_r1_pubkey(0x11U); r.chairs[0U].status = 1U;
        r.chairs[1U].player = p1; r.chairs[1U].device_id = 2ULL; r.chairs[1U].device_pubkey = make_mock_r1_pubkey(0x22U); r.chairs[1U].status = 1U;
    });
    dks.emplace(self, [&](auto& r) {
        r.hand_id = 80ULL; r.table_id = v4_tid; r.state_seq = 0U;
        r.hole_slot_assignments = {0U, 1U, 2U, 3U};
    });
    const std::vector<uint8_t> tv_ciph(98U, 0x77U);
    const std::vector<eosio::checksum256> vss_comm = {to_c256(C0), to_c256(C1)};
    const auto epk_s0 = to_c256(C0);
    const auto epk_s1 = to_c256(r255::scalarmult_base_bytes(r255::u64_to_scalar_le(777ULL).data()));
    bool threw_sub_dup0 = false;
    try {
        con.submtvcom(p0, v4_tid, 80ULL, 0U, 1U, ptbls_sub.get(v4_tid).prev_state_hash,
                      tv_ciph, {mk_sh68(1U), mk_sh68(1U), mk_sh68(1U)},
                      vss_comm, epk_s0, eosio::sha256("hc80_0", 6U), eosio::sha256("n80_0d", 6U), make_mock_r1_sig(0x11U));
    } catch (const std::exception&) { threw_sub_dup0 = true; }
    eosio::check(threw_sub_dup0, "SC-HIGH-05: submtvcom Seat 0 must reject duplicate x_g");

    bool threw_sub_unm0 = false;
    try {
        con.submtvcom(p0, v4_tid, 80ULL, 0U, 1U, ptbls_sub.get(v4_tid).prev_state_hash,
                      tv_ciph, {mk_sh68(99U), mk_sh68(100U), mk_sh68(101U)},
                      vss_comm, epk_s0, eosio::sha256("hc80_0", 6U), eosio::sha256("n80_0u", 6U), make_mock_r1_sig(0x11U));
    } catch (const std::exception&) { threw_sub_unm0 = true; }
    eosio::check(threw_sub_unm0, "SC-HIGH-05: submtvcom Seat 0 must reject unmatched guardian IDs {99,100,101}");

    con.submtvcom(p0, v4_tid, 80ULL, 0U, 1U, ptbls_sub.get(v4_tid).prev_state_hash,
                  tv_ciph, {mk_sh68(1U), mk_sh68(2U), mk_sh68(3U)},
                  vss_comm, epk_s0, eosio::sha256("hc80_0", 6U), eosio::sha256("n80_0ok", 7U), make_mock_r1_sig(0x11U));

    bool threw_sub_dup1 = false;
    try {
        con.submtvcom(p1, v4_tid, 80ULL, 1U, 2U, ptbls_sub.get(v4_tid).prev_state_hash,
                      tv_ciph, {mk_sh68(1U), mk_sh68(1U), mk_sh68(1U)},
                      vss_comm, epk_s1, eosio::sha256("hc80_1", 6U), eosio::sha256("n80_1d", 6U), make_mock_r1_sig(0x22U));
    } catch (const std::exception&) { threw_sub_dup1 = true; }
    eosio::check(threw_sub_dup1, "SC-HIGH-05: submtvcom Seat 1 must reject duplicate x_g");

    bool threw_sub_short1 = false;
    try {
        con.submtvcom(p1, v4_tid, 80ULL, 1U, 2U, ptbls_sub.get(v4_tid).prev_state_hash,
                      tv_ciph, {mk_sh68(1U), mk_sh68(2U)},
                      vss_comm, epk_s1, eosio::sha256("hc80_1", 6U), eosio::sha256("n80_1s", 6U), make_mock_r1_sig(0x22U));
    } catch (const std::exception&) { threw_sub_short1 = true; }
    eosio::check(threw_sub_short1, "SC-HIGH-05: submtvcom Seat 1 must reject fewer shares than guarded_ids");
    // Reset table id assumptions for subsequent vaultjoin test (note: table_id 1 is now v4_tid=1, next are 2 and 3)

    // --- [SC-HIGH-07] vaultjoin missing invariants ---
    const eosio::checksum256 rule_a = eosio::sha256("RULE_A", 6U);
    const eosio::checksum256 rule_b = eosio::sha256("RULE_B", 6U);
    con.createvault(p0, 1ULL, 8000U, true, rule_a); // vault #1: frozen V4 rule_a
    notify.on_spx_transfer(p0, self, eosio::asset(50000000LL, paradice::SPX_SYMBOL), "vault_bond:1");
    con.createvault(p0, 3ULL, 8000U, false, eosio::checksum256{}); // vault #2: human session dev 3
    notify.on_spx_transfer(p0, self, eosio::asset(50000000LL, paradice::SPX_SYMBOL), "vault_bond:2");

    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V4_CHAMPIONSHIP),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        rule_b, 6U, 50000LL, 100000LL, 1000000LL, 50000000LL, 75U, 50000LL, true, 30U
    );
    const uint64_t vj_v4_tid = cfg_tbl.get().next_table_id - 1ULL;
    bool threw_v4 = false;
    try { con.vaultjoin(p0, vj_v4_tid, 0U, 1ULL, 1ULL, 10000000LL); } catch (const std::exception&) { threw_v4 = true; }
    eosio::check(threw_v4, "SC-HIGH-07: vaultjoin must reject V4 frozen_rule_hash mismatch");

    bool threw_human = false;
    try { con.vaultjoin(p0, vj_v4_tid, 0U, 3ULL, 2ULL, 10000000LL); } catch (const std::exception&) { threw_human = true; }
    eosio::check(threw_human, "SC-HIGH-07: vaultjoin must reject is_human_session device");

    // Non-frozen table with valid non-human device/vault -> test duplicate device & seated_sum cap
    devs.emplace(self, [&](auto& r) {
        r.device_id = 4ULL; r.owner_account = p0; r.device_pubkey = make_mock_r1_pubkey(0x44U);
        r.staked_spx = 500000000LL; r.status = 0U;
    });
    con.createvault(p0, 4ULL, 8000U, false, eosio::checksum256{}); // vault #3
    notify.on_spx_transfer(p0, self, eosio::asset(50000000LL, paradice::SPX_SYMBOL), "vault_bond:3");
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 6U, 50000LL, 100000LL, 1000000LL, 50000000LL, 75U, 50000LL, true, 30U
    );
    const uint64_t vj_v1_tid = cfg_tbl.get().next_table_id - 1ULL;
    con.vaultjoin(p0, vj_v1_tid, 0U, 4ULL, 3ULL, 40000000LL);
    bool threw_dup_dev = false;
    try { con.vaultjoin(p0, vj_v1_tid, 1U, 4ULL, 3ULL, 10000000LL); } catch (const std::exception&) { threw_dup_dev = true; }
    eosio::check(threw_dup_dev, "SC-HIGH-07: vaultjoin must reject duplicate device_id on same table");

    paradice::poker_tables_table ptbls(self, self.value);
    ptbls.modify(ptbls.find(vj_v1_tid), self, [&](auto& r) { r.current_hand_id = 5ULL; });
    devs.emplace(self, [&](auto& r) {
        r.device_id = 5ULL; r.owner_account = p1; r.device_pubkey = make_mock_r1_pubkey(0x55U);
        r.staked_spx = 500000000LL; r.status = 0U;
    });
    con.createvault(p1, 5ULL, 8000U, false, eosio::checksum256{});
    notify.on_spx_transfer(p1, self, eosio::asset(50000000LL, paradice::SPX_SYMBOL), "vault_bond:4");
    bool threw_active_hand = false;
    try { con.vaultjoin(p1, vj_v1_tid, 1U, 5ULL, 4ULL, 10000000LL); } catch (const std::exception&) { threw_active_hand = true; }
    eosio::check(threw_active_hand, "SC-HIGH-07: vaultjoin must reject table with current_hand_id != 0");
    eosio::test_env::clear_inline_dispatcher();
}

void test_5a2_sc_med_05_claimtimeout_uncontested_pot_and_v4_tv() {
    const eosio::name self  = "paradice.m5"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name p0    = "alice.spade"_n;
    const eosio::name p1    = "bob.spade11"_n;

    paradice::paradice_contract con(self, self);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    eosio::test_env::set_auth(p0, true);
    eosio::test_env::set_auth(p1, true);

    paradice::config_singleton cfg_tbl(self, self.value);
    paradice::paradice_config cfg{};
    cfg.admin_account = admin; cfg.spx_token_contract = tok; cfg.treasury_account = "spade.treas"_n;
    cfg_tbl.set(cfg, self);

    // Seed V4 Championship table mid-flop where p0 bet 500 SPX (p1 only had 100 SPX committed earlier -> 400 SPX uncalled!)
    // and p1 times out -> claimtimeout must refund uncalled excess, deduct flop rake (100 bps, cap 50 SPX),
    // split rake, emit evpotaward, and activate V4 TV delay!
    paradice::table_backers_table pools(self, self.value);
    pools.emplace(self, [&](auto& r) { r.pool_id = "rake.lp"_n; r.lp_shares_supply = 1000ULL; r.total_spx = 1000000LL; });

    paradice::poker_tables_table ptbls(self, self.value);
    ptbls.emplace(self, [&](auto& r) {
        r.table_id      = 1ULL;
        r.arena_variant = static_cast<uint8_t>(paradice::arena_variant::V4_CHAMPIONSHIP);
        r.max_seats     = 2U; r.rake_bps = 100U; r.rake_cap_spx = 500000LL; r.no_flop_no_drop = true;
        r.current_hand_id = 10ULL;
        r.phase         = static_cast<uint8_t>(paradice::poker_phase::BETTING_FLOP);
        r.street        = static_cast<uint8_t>(paradice::poker_street_enum::STREET_FLOP);
        r.pot_spx       = 6000000LL;
        r.current_bet_spx = 5000000LL;
        r.action_on_seat = 1U;
        r.phase_deadline = eosio::time_point_sec(1700000010U);
        paradice::chair_state c0{};
        c0.seat_index = 0U; c0.player = p0; c0.status = 1U;
        c0.stack_spx = 5000000LL; c0.street_committed_spx = 5000000LL; c0.total_committed_spx = 5000000LL;
        paradice::chair_state c1{};
        c1.seat_index = 1U; c1.player = p1; c1.status = 1U;
        c1.stack_spx = 9000000LL; c1.street_committed_spx = 0LL; c1.total_committed_spx = 1000000LL;
        r.chairs = {c0, c1};
    });
    paradice::decks_table dks(self, self.value);
    dks.emplace(self, [&](auto& r) { r.hand_id = 10ULL; r.table_id = 1ULL; });

    eosio::test_env::mock_now_sec() = 1700000020U;
    eosio::test_env::clear_dispatched_actions();
    con.claimtimeout(p0, 1ULL, 10ULL);

    // Effective contested pot = 100 SPX + 100 SPX = 200 SPX (2,000,000); uncalled 400 SPX (4,000,000) returned unraked!
    // 1% rake on 200 SPX = 2 SPX (20,000): 70% rake.lp (14,000), 10% jackpot (2,000), 5% treasury (1,000) (+ unseeded chip 15%=3,000 -> fallback to jackpot/treasury).
    // Winner p0 ending stack = 500 SPX + 400 SPX (uncalled) + 198 SPX (contested - rake) = 1,098.0000 SPX (10,980,000)!
    const auto t_done = ptbls.get(1ULL);
    eosio::check(t_done.phase == static_cast<uint8_t>(paradice::poker_phase::SETTLED) && t_done.pot_spx == 0LL,
                 "SC-MED-05: claimtimeout settles uncontested hand cleanly");
    eosio::check(t_done.chairs[0U].stack_spx == 10980000LL,
                 "SC-MED-05: claimtimeout refunds uncalled excess unraked and deducts rake strictly on contested pot");
    eosio::check(dks.get(10ULL).tv_delay_active,
                 "SC-MED-05: claimtimeout activates V4 TV delay");
    bool saw_potaward = false;
    for (const auto& act : eosio::test_env::dispatched_actions()) {
        if (act.account == self && act.act_name == "evpotaward"_n) saw_potaward = true;
    }
    eosio::check(saw_potaward, "SC-MED-05: claimtimeout emits evpotaward");
    eosio::test_env::clear_inline_dispatcher();
}

void test_5a2_iter3_spin_prespin_reqlpwithdr_claimlpwd_blocked() {
    const eosio::name self  = "paradice.c7c"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name p0    = "alice.sp3"_n;
    const eosio::name p1    = "bob.sp333"_n;
    const eosio::name p2    = "carol.sp3"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    eosio::test_env::set_auth(p0, true);
    eosio::test_env::set_auth(p1, true);
    eosio::test_env::set_auth(p2, true);

    con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                   eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));
    paradice::config_singleton cfg_tbl(self, self.value);
    auto cfg = cfg_tbl.get();
    cfg.tv_threshold_t = 2U;
    cfg_tbl.set(cfg, self);

    paradice::devices_table devs(self, self.value);
    for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
        eosio::name own = (did == 1ULL) ? p0 : ((did == 2ULL) ? p1 : p2);
        devs.emplace(self, [&](auto& r) {
            r.device_id = did; r.owner_account = own;
            r.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x10U + did));
            r.staked_spx = 500000000LL; r.status = 0U;
        });
    }
    paradice::chip_generators_table cgens(self, self.value);
    paradice::tickets_table tks(self, self.value);
    for (uint64_t cid = 1ULL; cid <= 2ULL; ++cid) {
        cgens.emplace(self, [&](auto& r) { r.chip_id = cid; r.owner_account = admin; r.bond_spx = 50000000LL; r.status = 0U; });
        for (uint64_t k = 0ULL; k < 10ULL; ++k) {
            tks.emplace(self, [&](auto& r) {
                r.ticket_id = (cid - 1ULL) * 20ULL + k + 1ULL; r.generator_account = admin; r.chip_id = cid;
                r.committed_at = eosio::time_point_sec(1700000000U); r.status = 0U;
            });
        }
    }

    const int64_t init_spin_lp = 200000000LL;
    const int64_t init_rake_lp = 20000000LL;
    notify.on_spx_transfer(admin, self, eosio::asset(init_spin_lp, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    notify.on_spx_transfer(admin, self, eosio::asset(init_rake_lp, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");

    paradice::table_backers_table pools(self, self.value);
    paradice::poker_tables_table ptbls(self, self.value);
    paradice::decks_table dks(self, self.value);
    paradice::lp_positions_table lp_pos(self, "spin.lp"_n.value);
    paradice::jackpot_pool_table jpots(self, self.value);
    const auto g_c1_pt = r255::scalarmult_base_bytes(r255::u64_to_scalar_le(5ULL).data());
    const std::vector<uint8_t> shuf_prf(64U, 0xAB);

    // 1. Complete Spin #1 (2x) so oldest_open_round_seq == next_round_seq >= 1 (steady-state where fast_path used to trigger)
    const auto cid_i3 = cfg_tbl.get().chain_id;
    const auto sig_i3 = mock_sig_by_seat(0x11U);
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 1000LL, 2000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:0:1:0");
    notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:1:2:0");
    notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:2:3:0");
    con.starthand(p0, 1ULL);
    const uint64_t hid1 = ptbls.get(1ULL).current_hand_id;
    tks.modify(tks.find(dks.get(hid1).qrng_ticket_ids[0U]), self, [&](auto& r) {
        r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {3U};
    });
    tks.modify(tks.find(dks.get(hid1).qrng_ticket_ids[1U]), self, [&](auto& r) {
        r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
    });
    const auto jpk1 = commit_all_shufpk_test(con, self, 1ULL, hid1, sig_i3);
    auto cards1 = make_joint_encrypted_cards_test(52U, jpk1, 5ULL);
    const auto env1 = wrap_shuf_env2_test(jpk1.data(), make_shuf_ctx_49b_test(cid_i3, 1ULL, hid1, 0U), shuf_prf);
    con.submshuffle(p0, 1ULL, hid1, 1U, ptbls.get(1ULL).prev_state_hash, cards1,
                    env1, eosio::sha256("s1", 2U), make_mock_r1_sig(0x11U));
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
        r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
        r.chairs[0U].stack_spx = 300000LL; r.chairs[1U].stack_spx = 0LL; r.chairs[2U].stack_spx = 0LL;
    });
    con.settlehand(1ULL, hid1);
    con.leaveptable(p0, 1ULL, 0U);
    eosio::check(pools.get("spin.lp"_n.value).active_reservations_count == 0U &&
                 pools.get("spin.lp"_n.value).oldest_open_round_seq >= 1ULL,
                 "SC-CRIT-07 iter3: Spin #1 settled to idle steady state");

    // 2a. PARA-10: Pre-Spin reqlpwithdr (100% admin shares) segregates capital immediately so new Spin starthand CANNOT lock it!
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 1000LL, 2000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:2:0:1:0");
    notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:2:1:2:0");
    notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:2:2:3:0");
    {
        const uint64_t pre_shares = lp_pos.get(admin.value).shares;
        con.reqlpwithdr(admin, "spin.lp"_n, pre_shares);
        const uint64_t req_pre = cfg_tbl.get().next_withdraw_req_id - 1ULL;
        bool threw_segregated = false;
        try { con.starthand(p0, 2ULL); } catch (const std::exception&) { threw_segregated = true; }
        eosio::check(threw_segregated, "PARA-10: starthand must reject 1000x lock against segregated pending_withdraw_spx");
        eosio::test_env::mock_now_sec() += cfg_tbl.get().lp_withdraw_cooldown_sec + 10U;
        con.claimlpwd(admin, "spin.lp"_n, req_pre);
        eosio::check(pools.get("spin.lp"_n.value).lp_shares_supply == paradice::MINIMUM_LIQUIDITY,
                     "PARA-15: MINIMUM_LIQUIDITY dead shares remain after 100% backer withdrawal");
        notify.on_spx_transfer(admin, self, eosio::asset(init_spin_lp, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    }

    // 2b. Attack A: Spin #2 starts -> reqlpwithdr (100% admin shares) during SPIN_MULTIPLIER_DRAW -> claimlpwd MUST revert!
    const int64_t spin_pre_2x  = pools.get("spin.lp"_n.value).total_spx;
    const int64_t rake_pre_2x  = pools.get("rake.lp"_n.value).total_spx;
    const int64_t jp_pre_2x    = (jpots.find("paradice1s"_n.value) != jpots.end()) ? jpots.get("paradice1s"_n.value).balance_spx : 0LL;
    int64_t chip_pre_2x = 0LL;
    for (const auto& cg : cgens) chip_pre_2x += cg.unclaimed_spx_fees;

    con.starthand(p0, 2ULL);
    const uint64_t hid2 = ptbls.get(2ULL).current_hand_id;
    const uint64_t all_shares_2x = lp_pos.get(admin.value).shares;
    con.reqlpwithdr(admin, "spin.lp"_n, all_shares_2x);
    const uint64_t req_2x = cfg_tbl.get().next_withdraw_req_id - 1ULL;
    eosio::test_env::mock_now_sec() += cfg_tbl.get().lp_withdraw_cooldown_sec + 10U;

    bool threw_2x_draw = false;
    try { con.claimlpwd(admin, "spin.lp"_n, req_2x); } catch (const std::exception&) { threw_2x_draw = true; }
    eosio::check(threw_2x_draw, "SC-CRIT-07 iter3: claimlpwd must revert during SPIN_MULTIPLIER_DRAW");

    tks.modify(tks.find(dks.get(hid2).qrng_ticket_ids[0U]), self, [&](auto& r) {
        r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {3U};
    });
    tks.modify(tks.find(dks.get(hid2).qrng_ticket_ids[1U]), self, [&](auto& r) {
        r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
    });
    const auto jpk2 = commit_all_shufpk_test(con, self, 2ULL, hid2, sig_i3);
    auto cards2 = make_joint_encrypted_cards_test(52U, jpk2, 5ULL);
    const auto env2 = wrap_shuf_env2_test(jpk2.data(), make_shuf_ctx_49b_test(cid_i3, 2ULL, hid2, 0U), shuf_prf);
    con.submshuffle(p0, 2ULL, hid2, 1U, ptbls.get(2ULL).prev_state_hash, cards2,
                    env2, eosio::sha256("s2", 2U), make_mock_r1_sig(0x11U));
    eosio::check(ptbls.get(2ULL).spin_multiplier == 2U && ptbls.get(2ULL).spin_reserved_spx == 285000LL,
                 "SC-CRIT-07 iter3: 2x submshuffle sets spin_multiplier=2, spin_reserved_spx=285000");

    bool threw_2x_active = false;
    try { con.claimlpwd(admin, "spin.lp"_n, req_2x); } catch (const std::exception&) { threw_2x_active = true; }
    eosio::check(threw_2x_active, "SC-CRIT-07 iter3: 100% claimlpwd must revert during active 2x Spin");

    ptbls.modify(ptbls.find(2ULL), self, [&](auto& r) {
        r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
        r.chairs[0U].stack_spx = 300000LL; r.chairs[1U].stack_spx = 0LL; r.chairs[2U].stack_spx = 0LL;
    });
    eosio::test_env::clear_dispatched_actions();
    con.settlehand(2ULL, hid2);
    eosio::check(ptbls.get(2ULL).chairs[0U].stack_spx == 200000LL &&
                 pools.get("spin.lp"_n.value).active_reservations_count == 0U,
                 "SC-CRIT-07 iter3: 2x Spin settlehand pays 200000LL and clears active_reservations_count");
    con.leaveptable(p0, 2ULL, 0U);

    int64_t cash_2x = 0LL, treas_2x = 0LL;
    for (const auto& act : eosio::test_env::dispatched_actions()) {
        if (act.account == tok && act.act_name == "transfer"_n) {
            const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
            if (std::get<1>(args) == p0) cash_2x += std::get<2>(args).amount;
            if (std::get<1>(args) == "spade.treas"_n) treas_2x += std::get<2>(args).amount;
        }
    }
    int64_t chip_post_2x = 0LL;
    for (const auto& cg : cgens) chip_post_2x += cg.unclaimed_spx_fees;
    const int64_t jp_post_2x   = jpots.get("paradice1s"_n.value).balance_spx;
    const int64_t spin_d_2x    = pools.get("spin.lp"_n.value).total_spx - spin_pre_2x;
    const int64_t rake_d_2x    = pools.get("rake.lp"_n.value).total_spx - rake_pre_2x;
    eosio::check(cash_2x == 200000LL &&
                 spin_d_2x + rake_d_2x + (chip_post_2x - chip_pre_2x) + (jp_post_2x - jp_pre_2x) + treas_2x + cash_2x == 300000LL,
                 "SC-CRIT-07 iter3: 2x Spin omnibus_delta == 0");

    // Post-conclusion claimlpwd succeeds cleanly (leaving MINIMUM_LIQUIDITY dead shares)
    eosio::test_env::clear_dispatched_actions();
    const int64_t expected_lp_2x = pools.get("spin.lp"_n.value).total_spx;
    con.claimlpwd(admin, "spin.lp"_n, req_2x);
    eosio::check(pools.get("spin.lp"_n.value).lp_shares_supply == paradice::MINIMUM_LIQUIDITY &&
                 pools.get("spin.lp"_n.value).pending_withdraw_shares == 0ULL,
                 "SC-CRIT-07 iter3: post-conclusion 2x claimlpwd succeeds cleanly");

    // 3. Attack B: Re-seed spin.lp, start 4x Spin #3 -> reqlpwithdr (99.8% shares) -> claimlpwd MUST revert until conclusion!
    notify.on_spx_transfer(admin, self, eosio::asset(init_spin_lp, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    const uint64_t shares_4x_all = lp_pos.get(admin.value).shares;
    const uint64_t shares_998    = (shares_4x_all * 998ULL) / 1000ULL;

    const int64_t spin_pre_4x  = pools.get("spin.lp"_n.value).total_spx;
    const int64_t rake_pre_4x  = pools.get("rake.lp"_n.value).total_spx;
    const int64_t jp_pre_4x    = jpots.get("paradice1s"_n.value).balance_spx;
    int64_t chip_pre_4x = 0LL;
    for (const auto& cg : cgens) chip_pre_4x += cg.unclaimed_spx_fees;

    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 1000LL, 2000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:3:0:1:0");
    notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:3:1:2:0");
    notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:3:2:3:0");
    con.starthand(p0, 3ULL);
    const uint64_t hid3 = ptbls.get(3ULL).current_hand_id;

    con.reqlpwithdr(admin, "spin.lp"_n, shares_998);
    const uint64_t req_4x = cfg_tbl.get().next_withdraw_req_id - 1ULL;
    eosio::test_env::mock_now_sec() += cfg_tbl.get().lp_withdraw_cooldown_sec + 10U;

    tks.modify(tks.find(dks.get(hid3).qrng_ticket_ids[0U]), self, [&](auto& r) {
        r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {1U};
    });
    tks.modify(tks.find(dks.get(hid3).qrng_ticket_ids[1U]), self, [&](auto& r) {
        r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
    });
    const auto jpk3 = commit_all_shufpk_test(con, self, 3ULL, hid3, sig_i3);
    auto cards3 = make_joint_encrypted_cards_test(52U, jpk3, 5ULL);
    const auto env3 = wrap_shuf_env2_test(jpk3.data(), make_shuf_ctx_49b_test(cid_i3, 3ULL, hid3, 0U), shuf_prf);
    con.submshuffle(p0, 3ULL, hid3, 1U, ptbls.get(3ULL).prev_state_hash, cards3,
                    env3, eosio::sha256("s3", 2U), make_mock_r1_sig(0x11U));
    eosio::check(ptbls.get(3ULL).spin_multiplier == 4U && ptbls.get(3ULL).spin_reserved_spx == 400000LL,
                 "SC-CRIT-07 iter3: 4x submshuffle sets spin_multiplier=4, spin_reserved_spx=400000");

    bool threw_4x_active = false;
    try { con.claimlpwd(admin, "spin.lp"_n, req_4x); } catch (const std::exception&) { threw_4x_active = true; }
    eosio::check(threw_4x_active, "SC-CRIT-07 iter3: 99.8% claimlpwd must revert during active 4x Spin");

    ptbls.modify(ptbls.find(3ULL), self, [&](auto& r) {
        r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
        r.chairs[0U].stack_spx = 300000LL; r.chairs[1U].stack_spx = 0LL; r.chairs[2U].stack_spx = 0LL;
    });
    eosio::test_env::clear_dispatched_actions();
    con.settlehand(3ULL, hid3);
    eosio::check(ptbls.get(3ULL).chairs[0U].stack_spx == 400000LL &&
                 pools.get("spin.lp"_n.value).active_reservations_count == 0U,
                 "SC-CRIT-07 iter3: 4x Spin settlehand pays 400000LL and clears active_reservations_count");
    con.leaveptable(p0, 3ULL, 0U);

    int64_t cash_4x = 0LL, treas_4x = 0LL;
    for (const auto& act : eosio::test_env::dispatched_actions()) {
        if (act.account == tok && act.act_name == "transfer"_n) {
            const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
            if (std::get<1>(args) == p0) cash_4x += std::get<2>(args).amount;
            if (std::get<1>(args) == "spade.treas"_n) treas_4x += std::get<2>(args).amount;
        }
    }
    int64_t chip_post_4x = 0LL;
    for (const auto& cg : cgens) chip_post_4x += cg.unclaimed_spx_fees;
    const int64_t jp_post_4x   = jpots.get("paradice1s"_n.value).balance_spx;
    const int64_t spin_d_4x    = pools.get("spin.lp"_n.value).total_spx - spin_pre_4x;
    const int64_t rake_d_4x    = pools.get("rake.lp"_n.value).total_spx - rake_pre_4x;
    eosio::check(cash_4x == 400000LL &&
                 spin_d_4x + rake_d_4x + (chip_post_4x - chip_pre_4x) + (jp_post_4x - jp_pre_4x) + treas_4x + cash_4x == 300000LL,
                 "SC-CRIT-07 iter3: 4x Spin omnibus_delta == 0");

    // Post-conclusion 99.8% claimlpwd succeeds cleanly
    con.claimlpwd(admin, "spin.lp"_n, req_4x);
    eosio::check(pools.get("spin.lp"_n.value).lp_shares_supply == paradice::MINIMUM_LIQUIDITY + (shares_4x_all - shares_998) &&
                 expected_lp_2x == spin_pre_2x + 85000LL,
                 "SC-CRIT-07 iter3: post-conclusion 4x claimlpwd succeeds cleanly");
    eosio::test_env::clear_inline_dispatcher();
}

void test_5a2_iter4_spin_short_stack_and_fault_unwind() {
    const eosio::name self  = "paradice.i4a"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name p0    = "alice.sp4"_n;
    const eosio::name p1    = "bob.sp444"_n;
    const eosio::name p2    = "carol.sp4"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    eosio::test_env::set_auth(p0, true);
    eosio::test_env::set_auth(p1, true);
    eosio::test_env::set_auth(p2, true);

    con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                   eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));
    paradice::config_singleton cfg_tbl(self, self.value);
    auto cfg = cfg_tbl.get();
    cfg.tv_threshold_t = 2U;
    cfg_tbl.set(cfg, self);

    paradice::devices_table devs(self, self.value);
    for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
        eosio::name own = (did == 1ULL) ? p0 : ((did == 2ULL) ? p1 : p2);
        devs.emplace(self, [&](auto& r) {
            r.device_id = did; r.owner_account = own;
            r.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x10U + did));
            r.staked_spx = 500000000LL; r.status = 0U;
        });
    }
    paradice::chip_generators_table cgens(self, self.value);
    paradice::tickets_table tks(self, self.value);
    for (uint64_t cid = 1ULL; cid <= 2ULL; ++cid) {
        cgens.emplace(self, [&](auto& r) { r.chip_id = cid; r.owner_account = admin; r.bond_spx = 50000000LL; r.status = 0U; });
        for (uint64_t k = 0ULL; k < 12ULL; ++k) {
            tks.emplace(self, [&](auto& r) {
                r.ticket_id = (cid - 1ULL) * 20ULL + k + 1ULL; r.generator_account = admin; r.chip_id = cid;
                r.committed_at = eosio::time_point_sec(1700000000U); r.status = 0U;
            });
        }
    }

    notify.on_spx_transfer(admin, self, eosio::asset(200000000LL, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    notify.on_spx_transfer(admin, self, eosio::asset(20000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");

    paradice::table_backers_table pools(self, self.value);
    paradice::poker_tables_table ptbls(self, self.value);
    paradice::decks_table dks(self, self.value);
    paradice::lp_positions_table lp_pos(self, "spin.lp"_n.value);
    const auto g_c1_pt = r255::scalarmult_base_bytes(r255::u64_to_scalar_le(5ULL).data());
    const std::vector<uint8_t> shuf_prf(64U, 0xAB);

    // Part A: Short-stack (0 < 5000 < BB=10000) after Hand #1 MUST NOT deadlock Hand #2 or spin.lp
    const auto cid_i4 = cfg_tbl.get().chain_id;
    const auto sig_i4 = mock_sig_by_seat(0x11U);
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:0:1:0");
    notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:1:2:0");
    notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:2:3:0");
    con.starthand(p0, 1ULL);
    const uint64_t hid1 = ptbls.get(1ULL).current_hand_id;

    con.reqlpwithdr(admin, "spin.lp"_n, lp_pos.get(admin.value).shares / 2ULL);
    const uint64_t req_a = cfg_tbl.get().next_withdraw_req_id - 1ULL;
    eosio::test_env::mock_now_sec() += cfg_tbl.get().lp_withdraw_cooldown_sec + 10U;

    tks.modify(tks.find(dks.get(hid1).qrng_ticket_ids[0U]), self, [&](auto& r) {
        r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {3U};
    });
    tks.modify(tks.find(dks.get(hid1).qrng_ticket_ids[1U]), self, [&](auto& r) {
        r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
    });
    const auto jpk_i4_1 = commit_all_shufpk_test(con, self, 1ULL, hid1, sig_i4);
    auto cards1 = make_joint_encrypted_cards_test(52U, jpk_i4_1, 5ULL);
    const auto env_i4_1 = wrap_shuf_env2_test(jpk_i4_1.data(), make_shuf_ctx_49b_test(cid_i4, 1ULL, hid1, 0U), shuf_prf);
    con.submshuffle(p0, 1ULL, hid1, 1U, ptbls.get(1ULL).prev_state_hash, cards1,
                    env_i4_1, eosio::sha256("ss1", 3U), make_mock_r1_sig(0x11U));
    ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
        r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
        r.chairs[0U].stack_spx = 5000LL;
        r.chairs[1U].stack_spx = 295000LL;
        r.chairs[2U].stack_spx = 0LL;
    });
    con.settlehand(1ULL, hid1);
    eosio::check(ptbls.get(1ULL).chairs[0U].status == 1U && ptbls.get(1ULL).chairs[0U].stack_spx == 5000LL &&
                 ptbls.get(1ULL).spin_multiplier == 2U && pools.get("spin.lp"_n.value).active_reservations_count == 1U,
                 "Iter4 Spin short-stack: Hand #1 settled with 2 funded seats (5000 < BB=10000)");

    bool threw_before_concl = false;
    try { con.claimlpwd(admin, "spin.lp"_n, req_a); } catch (const std::exception&) { threw_before_concl = true; }
    eosio::check(threw_before_concl, "Iter4 Spin short-stack: claimlpwd blocked before Spin conclusion");

    // Hand #2 starthand MUST succeed for 5000 < BB=10000 and post Seat 0 all-in blind
    con.starthand(p0, 1ULL);
    const uint64_t hid2 = ptbls.get(1ULL).current_hand_id;
    eosio::check(hid2 > hid1 && ptbls.get(1ULL).chairs[0U].status == 4U && ptbls.get(1ULL).chairs[0U].stack_spx == 0LL,
                 "Iter4 Spin short-stack: Hand #2 starthand succeeds and sets short-stack ALL_IN");

    ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
        r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
        r.chairs[0U].stack_spx = 0LL;
        r.chairs[1U].stack_spx = 300000LL;
    });
    con.settlehand(1ULL, hid2);
    eosio::check(ptbls.get(1ULL).spin_multiplier == 1U &&
                 ptbls.get(1ULL).chairs[1U].stack_spx == 200000LL &&
                 pools.get("spin.lp"_n.value).active_reservations_count == 0U,
                 "Iter4 Spin short-stack: Hand #2 settlehand concludes Spin cleanly");
    con.leaveptable(p1, 1ULL, 1U);
    con.claimlpwd(admin, "spin.lp"_n, req_a);
    eosio::check(pools.get("spin.lp"_n.value).active_reservations_count == 0U,
                 "Iter4 Spin short-stack: claimlpwd succeeds after Spin conclusion");

    // Part B: Mid-tournament non-stack health fault (expired human session) on 2x concludes Spin:
    // awards 2*B (200000LL) to healthy survivor, forfeits expired seat (0LL), collects/distributes 15000LL fee,
    // retains +85000LL net profit in spin.lp, and allows leaveptable + clean table reuse!
    const int64_t spin_pre_b = pools.get("spin.lp"_n.value).total_spx;
    const int64_t rake_pre_b = pools.get("rake.lp"_n.value).total_spx;
    paradice::jackpot_pool_table jpots_b(self, self.value);
    const int64_t jp_pre_b   = (jpots_b.find("paradice1s"_n.value) != jpots_b.end()) ? jpots_b.get("paradice1s"_n.value).balance_spx : 0LL;

    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    devs.modify(devs.find(2ULL), self, [&](auto& r) {
        r.is_human_session   = true;
        r.session_expires_at = eosio::time_point_sec(eosio::test_env::mock_now_sec() + 300U);
    });
    notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:2:0:1:0");
    notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:2:1:2:0");
    notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:2:2:3:0");
    con.starthand(p0, 2ULL);
    const uint64_t hid3 = ptbls.get(2ULL).current_hand_id;

    con.reqlpwithdr(admin, "spin.lp"_n, lp_pos.get(admin.value).shares);
    const uint64_t req_b = cfg_tbl.get().next_withdraw_req_id - 1ULL;

    tks.modify(tks.find(dks.get(hid3).qrng_ticket_ids[0U]), self, [&](auto& r) {
        r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {3U};
    });
    tks.modify(tks.find(dks.get(hid3).qrng_ticket_ids[1U]), self, [&](auto& r) {
        r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
    });
    const auto jpk_i4_3 = commit_all_shufpk_test(con, self, 2ULL, hid3, sig_i4);
    auto cards3 = make_joint_encrypted_cards_test(52U, jpk_i4_3, 5ULL);
    const auto env_i4_3 = wrap_shuf_env2_test(jpk_i4_3.data(), make_shuf_ctx_49b_test(cid_i4, 2ULL, hid3, 0U), shuf_prf);
    con.submshuffle(p0, 2ULL, hid3, 1U, ptbls.get(2ULL).prev_state_hash, cards3,
                    env_i4_3, eosio::sha256("ss3", 3U), make_mock_r1_sig(0x11U));
    eosio::check(ptbls.get(2ULL).spin_multiplier == 2U && ptbls.get(2ULL).spin_reserved_spx == 285000LL,
                 "Iter5 Spin 2x: submshuffle preserves b_net=285000LL reserve");
    ptbls.modify(ptbls.find(2ULL), self, [&](auto& r) {
        r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
        r.chairs[0U].stack_spx = 295000LL;
        r.chairs[1U].stack_spx = 5000LL;
        r.chairs[2U].stack_spx = 0LL;
    });
    con.settlehand(2ULL, hid3);

    // Expire Seat 1 human session (and elapse LP cooldown) before Hand #2 -> MUST NOT refund 3*B or waive fee!
    eosio::test_env::mock_now_sec() += 400U;
    eosio::test_env::clear_dispatched_actions();
    con.starthand(p0, 2ULL);
    eosio::check(ptbls.get(2ULL).phase == static_cast<uint8_t>(paradice::poker_phase::IDLE) &&
                 ptbls.get(2ULL).spin_multiplier == 1U &&
                 ptbls.get(2ULL).spin_reserved_spx == 0LL &&
                 ptbls.get(2ULL).chairs[0U].stack_spx == 200000LL &&
                 ptbls.get(2ULL).chairs[1U].status == 0U &&
                 pools.get("spin.lp"_n.value).active_reservations_count == 0U &&
                 pools.get("spin.lp"_n.value).reserved_max_payout_spx == 0LL &&
                 pools.get("spin.lp"_n.value).total_spx == spin_pre_b + 85000LL,
                 "Iter5 Spin 2x fault conclusion: awards 200000LL to survivor, forfeits expired seat, retains +85000LL in spin.lp");

    con.leaveptable(p0, 2ULL, 0U);
    eosio::check(ptbls.get(2ULL).hands_played == 0ULL && devs.get(1ULL).active_seats_count == 0U &&
                 devs.get(2ULL).active_seats_count == 0U,
                 "Iter5 Spin 2x fault conclusion: leaveptable resets hands_played == 0ULL and active_seats_count == 0U");

    int64_t cash_p0 = 0LL, cash_p1 = 0LL, treas_b = 0LL;
    for (const auto& act : eosio::test_env::dispatched_actions()) {
        if (act.account == tok && act.act_name == "transfer"_n) {
            const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
            if (std::get<1>(args) == p0) cash_p0 += std::get<2>(args).amount;
            if (std::get<1>(args) == p1) cash_p1 += std::get<2>(args).amount;
            if (std::get<1>(args) == "spade.treas"_n) treas_b += std::get<2>(args).amount;
        }
    }
    const int64_t rake_d_b = pools.get("rake.lp"_n.value).total_spx - rake_pre_b;
    const int64_t jp_d_b   = jpots_b.get("paradice1s"_n.value).balance_spx - jp_pre_b;
    eosio::check(cash_p0 == 200000LL && cash_p1 == 0LL &&
                 (rake_d_b + jp_d_b + treas_b) == 15000LL,
                 "Iter5 Spin 2x fault conclusion: survivor cashes out 200000LL, expired=0, exact 15000LL fee distributed");

    con.claimlpwd(admin, "spin.lp"_n, req_b);
    eosio::check(pools.get("spin.lp"_n.value).lp_shares_supply == paradice::MINIMUM_LIQUIDITY,
                 "Iter5 Spin fault conclusion: spin.lp claimlpwd succeeds after conclusion");

    // Verify table 2 is NOT bricked and can immediately accept new pjoin + starthand
    notify.on_spx_transfer(admin, self, eosio::asset(200000000LL, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    devs.modify(devs.find(2ULL), self, [&](auto& r) {
        r.session_expires_at = eosio::time_point_sec(eosio::test_env::mock_now_sec() + 300U);
    });
    notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:2:0:1:0");
    notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:2:1:2:0");
    notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:2:2:3:0");
    con.starthand(p0, 2ULL);
    eosio::check(ptbls.get(2ULL).current_hand_id > hid3 && ptbls.get(2ULL).hands_played == 0ULL,
                 "Iter5 Spin table reuse: new Spin starts cleanly on concluded table");
    eosio::test_env::mock_now_sec() += 60U;
    con.abortstalled(p0, 2ULL, ptbls.get(2ULL).current_hand_id);
    (void)g_c1_pt;
    eosio::test_env::clear_inline_dispatcher();
}

void test_5a2_iter4_betamm_zero_crossing_no_seq_leak() {
    const eosio::name self  = "paradice.i4b"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name b0    = "bettor.for1"_n;
    const eosio::name b1    = "bettor.ag11"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    eosio::test_env::set_auth(b0, true);
    eosio::test_env::set_auth(b1, true);

    con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                   eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));

    notify.on_spx_transfer(admin, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "lp_deposit:odds.amm");
    paradice::table_backers_table pools(self, self.value);
    pools.modify(pools.find("odds.amm"_n.value), self, [&](auto& r) {
        r.kelly_max_bet_bps = 5000U;
        r.corr_cap_bps      = 10000U;
    });

    paradice::lp_positions_table lp_pos(self, "odds.amm"_n.value);
    paradice::config_singleton cfg_tbl(self, self.value);

    // Market #1: zero-crossing (FOR 100000 -> AGAINST 98000 to l_new=0 -> FOR 50000) -> settlemarket
    con.createmarket(admin, static_cast<uint8_t>(paradice::market_target::SPIN_JACKPOT), 1ULL, 1ULL, 0ULL,
                     "odds.amm"_n, 5000000LL, 5000000LL, 100U, 0U, eosio::time_point_sec(1700100000U));
    notify.on_spx_transfer(b0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "betamm:1:0:10001");
    notify.on_spx_transfer(b1, self, eosio::asset(98000LL, paradice::SPX_SYMBOL), "betamm:1:1:10001");
    paradice::bet_books_table books(self, self.value);
    eosio::check(books.get(1ULL).table_backer_amm_spx == 0LL && books.get(1ULL).amm_seq_opened,
                 "Iter4 betamm: zero-crossing brings table_backer_amm_spx == 0 while amm_seq_opened remains true");

    notify.on_spx_transfer(b0, self, eosio::asset(50000LL, paradice::SPX_SYMBOL), "betamm:1:0:10001");
    eosio::check(pools.get("odds.amm"_n.value).active_reservations_count == 1U &&
                 pools.get("odds.amm"_n.value).next_round_seq == 2ULL,
                 "Iter4 betamm: re-opening after zero-crossing must NOT double-increment active_reservations_count");

    // Request LP withdrawal of half shares while Market #1 is active (leaving unwithdrawn depth for Market #2)
    const uint64_t half_shares = lp_pos.get(admin.value).shares / 2ULL;
    con.reqlpwithdr(admin, "odds.amm"_n, half_shares);
    const uint64_t req_id = cfg_tbl.get().next_withdraw_req_id - 1ULL;

    eosio::test_env::mock_now_sec() = 1700100001U;
    con.settlemarket(1ULL, 0U);
    eosio::check(pools.get("odds.amm"_n.value).active_reservations_count == 0U &&
                 pools.get("odds.amm"_n.value).oldest_open_round_seq == pools.get("odds.amm"_n.value).next_round_seq,
                 "Iter4 betamm: settlemarket clears active_reservations_count == 0 and advances oldest_open_round_seq");

    // Market #2: settle while balanced at table_backer_amm_spx == 0 (FOR 100000 -> AGAINST 98000)
    con.createmarket(admin, static_cast<uint8_t>(paradice::market_target::SPIN_JACKPOT), 2ULL, 1ULL, 0ULL,
                     "odds.amm"_n, 5000000LL, 5000000LL, 100U, 0U, eosio::time_point_sec(1700200000U));
    notify.on_spx_transfer(b0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "betamm:2:0:10001");
    notify.on_spx_transfer(b1, self, eosio::asset(98000LL, paradice::SPX_SYMBOL), "betamm:2:1:10001");
    eosio::check(books.get(2ULL).table_backer_amm_spx == 0LL &&
                 pools.get("odds.amm"_n.value).active_reservations_count == 1U,
                 "Iter4 betamm mkt2: balanced zero-liability market holds active_reservations_count == 1");
    eosio::test_env::mock_now_sec() = 1700200001U;
    con.settlemarket(2ULL, 0U);
    eosio::check(pools.get("odds.amm"_n.value).active_reservations_count == 0U &&
                 pools.get("odds.amm"_n.value).oldest_open_round_seq == pools.get("odds.amm"_n.value).next_round_seq,
                 "Iter4 betamm mkt2: settlemarket at zero net liability clears active_reservations_count == 0");

    con.claimlpwd(admin, "odds.amm"_n, req_id);
    eosio::check(pools.get("odds.amm"_n.value).pending_withdraw_shares == 0ULL,
                 "Iter4 betamm: claimlpwd(odds.amm) succeeds cleanly after settlement");
    eosio::test_env::clear_inline_dispatcher();
}

void test_5a2_iter5_spin_adversarial_fault_and_concurrent_reserve() {
    // 1. 1000x expiring human_session cannot grief winner; 2. 0 healthy seats 2x pro-rata cap;
    // 3. Concurrent 2x + 1000x spin.lp b_net double-counting prevention.
    {
        const eosio::name self  = "paradice.i5a"_n;
        const eosio::name tok   = "eosio.token"_n;
        const eosio::name admin = "spade.admin"_n;
        const eosio::name p0    = "alice.sp5"_n;
        const eosio::name p1    = "bob.sp555"_n;
        const eosio::name p2    = "carol.sp5"_n;

        paradice::paradice_contract con(self, self);
        paradice::paradice_contract notify(self, tok);
        eosio::test_env::clear_auth();
        eosio::test_env::clear_inline_dispatcher();
        eosio::test_env::mock_now_sec() = 1700000000U;
        eosio::test_env::set_auth(self, true);
        eosio::test_env::set_auth(admin, true);
        eosio::test_env::set_auth(p0, true);
        eosio::test_env::set_auth(p1, true);
        eosio::test_env::set_auth(p2, true);

        con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                       eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.tv_threshold_t = 2U;
        cfg_tbl.set(cfg, self);

        paradice::devices_table devs(self, self.value);
        for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
            eosio::name own = (did == 1ULL) ? p0 : ((did == 2ULL) ? p1 : p2);
            devs.emplace(self, [&](auto& r) {
                r.device_id = did; r.owner_account = own;
                r.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x10U + did));
                r.staked_spx = 500000000LL; r.status = 0U;
            });
        }
        paradice::chip_generators_table cgens(self, self.value);
        paradice::tickets_table tks(self, self.value);
        for (uint64_t cid = 1ULL; cid <= 2ULL; ++cid) {
            cgens.emplace(self, [&](auto& r) { r.chip_id = cid; r.owner_account = admin; r.bond_spx = 50000000LL; r.status = 0U; });
            for (uint64_t k = 0ULL; k < 12ULL; ++k) {
                tks.emplace(self, [&](auto& r) {
                    r.ticket_id = (cid - 1ULL) * 20ULL + k + 1ULL; r.generator_account = admin; r.chip_id = cid;
                    r.committed_at = eosio::time_point_sec(1700000000U); r.status = 0U;
                });
            }
        }

        notify.on_spx_transfer(admin, self, eosio::asset(200000000LL, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
        notify.on_spx_transfer(admin, self, eosio::asset(20000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");

        paradice::table_backers_table pools(self, self.value);
        paradice::poker_tables_table ptbls(self, self.value);
        paradice::decks_table dks(self, self.value);
        const auto g_c1_pt = r255::scalarmult_base_bytes(r255::u64_to_scalar_le(5ULL).data());
        const std::vector<uint8_t> shuf_prf(64U, 0xAB);

        // Scenario 1: 1000x Spin where losing Seat 1 lets human_session expire before Hand #2 -> CANNOT grief Seat 0's 1000*B prize!
        devs.modify(devs.find(2ULL), self, [&](auto& r) {
            r.is_human_session   = true;
            r.session_expires_at = eosio::time_point_sec(eosio::test_env::mock_now_sec() + 300U);
        });
        con.createptable(
            admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
            static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
            eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
        );
        notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:0:1:0");
        notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:1:2:0");
        notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:2:3:0");
        const int64_t spin_pre_1000x = pools.get("spin.lp"_n.value).total_spx;
        con.starthand(p0, 1ULL);
        const uint64_t hid1 = ptbls.get(1ULL).current_hand_id;
        tks.modify(tks.find(dks.get(hid1).qrng_ticket_ids[0U]), self, [&](auto& r) {
            r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
        });
        tks.modify(tks.find(dks.get(hid1).qrng_ticket_ids[1U]), self, [&](auto& r) {
            r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
        });
        const auto jpk_i5a_1 = commit_all_shufpk_test(con, self, 1ULL, hid1, mock_sig_by_seat(0x11U));
        auto cards1 = make_joint_encrypted_cards_test(52U, jpk_i5a_1, 5ULL);
        const auto env_i5a_1 = wrap_shuf_env2_test(jpk_i5a_1.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 1ULL, hid1, 0U), shuf_prf);
        con.submshuffle(p0, 1ULL, hid1, 1U, ptbls.get(1ULL).prev_state_hash, cards1,
                        env_i5a_1, eosio::sha256("i5s1", 4U), make_mock_r1_sig(0x11U));
        eosio::check(ptbls.get(1ULL).spin_multiplier == 1000U && ptbls.get(1ULL).spin_reserved_spx == 100000000LL,
                     "Iter5 1000x: submshuffle drew 1000x");
        ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
            r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
            r.chairs[0U].stack_spx = 295000LL;
            r.chairs[1U].stack_spx = 5000LL;
            r.chairs[2U].stack_spx = 0LL;
        });
        con.settlehand(1ULL, hid1);

        eosio::test_env::mock_now_sec() += 400U;
        eosio::test_env::clear_dispatched_actions();
        con.starthand(p0, 1ULL);
        eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::IDLE) &&
                     ptbls.get(1ULL).spin_multiplier == 1U &&
                     ptbls.get(1ULL).chairs[0U].stack_spx == 100000000LL &&
                     ptbls.get(1ULL).chairs[1U].status == 0U &&
                     pools.get("spin.lp"_n.value).active_reservations_count == 0U &&
                     pools.get("spin.lp"_n.value).total_spx == spin_pre_1000x + 285000LL - 100000000LL,
                     "Iter5 1000x fault conclusion: healthy Seat 0 wins full 1000*B (100000000LL)");
        con.leaveptable(p0, 1ULL, 0U);
        int64_t cash_1000x = 0LL;
        for (const auto& act : eosio::test_env::dispatched_actions()) {
            if (act.account == tok && act.act_name == "transfer"_n) {
                const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
                if (std::get<1>(args) == p0) cash_1000x += std::get<2>(args).amount;
            }
        }
        eosio::check(cash_1000x == 100000000LL && ptbls.get(1ULL).hands_played == 0ULL,
                     "Iter5 1000x fault conclusion: Seat 0 cashed out 1000*B and table reset for reuse");

        // Scenario 2: Both remaining seats expire human_session simultaneously on 2x -> pro-rata capped <= 2*B (200000LL), +85000+ retained
        devs.modify(devs.find(1ULL), self, [&](auto& r) {
            r.is_human_session   = true;
            r.session_expires_at = eosio::time_point_sec(eosio::test_env::mock_now_sec() + 300U);
        });
        devs.modify(devs.find(2ULL), self, [&](auto& r) {
            r.is_human_session   = true;
            r.session_expires_at = eosio::time_point_sec(eosio::test_env::mock_now_sec() + 300U);
        });
        notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:0:1:0");
        notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:1:2:0");
        notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:2:3:0");
        const int64_t spin_pre_both = pools.get("spin.lp"_n.value).total_spx;
        con.starthand(p0, 1ULL);
        const uint64_t hid2 = ptbls.get(1ULL).current_hand_id;
        tks.modify(tks.find(dks.get(hid2).qrng_ticket_ids[0U]), self, [&](auto& r) {
            r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {3U};
        });
        tks.modify(tks.find(dks.get(hid2).qrng_ticket_ids[1U]), self, [&](auto& r) {
            r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
        });
        const auto jpk_i5a_2 = commit_all_shufpk_test(con, self, 1ULL, hid2, mock_sig_by_seat(0x11U));
        auto cards2 = make_joint_encrypted_cards_test(52U, jpk_i5a_2, 5ULL);
        const auto env_i5a_2 = wrap_shuf_env2_test(jpk_i5a_2.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 1ULL, hid2, 0U), shuf_prf);
        con.submshuffle(p0, 1ULL, hid2, 1U, ptbls.get(1ULL).prev_state_hash, cards2,
                        env_i5a_2, eosio::sha256("i5s2", 4U), make_mock_r1_sig(0x11U));
        (void)g_c1_pt;
        ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
            r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
            r.chairs[0U].stack_spx = 295000LL;
            r.chairs[1U].stack_spx = 5000LL;
            r.chairs[2U].stack_spx = 0LL;
        });
        con.settlehand(1ULL, hid2);

        eosio::test_env::mock_now_sec() += 400U;
        eosio::test_env::clear_dispatched_actions();
        con.starthand(admin, 1ULL);
        int64_t both_paid = 0LL;
        for (const auto& act : eosio::test_env::dispatched_actions()) {
            if (act.account == tok && act.act_name == "transfer"_n) {
                const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
                if (std::get<1>(args) == p0 || std::get<1>(args) == p1) both_paid += std::get<2>(args).amount;
            }
        }
        eosio::check(both_paid <= 200000LL && both_paid == 199999LL &&
                     pools.get("spin.lp"_n.value).total_spx == spin_pre_both + 85001LL &&
                     pools.get("spin.lp"_n.value).active_reservations_count == 0U &&
                     ptbls.get(1ULL).hands_played == 0ULL &&
                     ptbls.get(1ULL).chairs[0U].status == 0U && ptbls.get(1ULL).chairs[1U].status == 0U,
                     "Iter5 2x both-fault conclusion: pro-rata capped <= 2*B (199999LL), spin.lp retains +85001LL, table clean");
        eosio::test_env::clear_inline_dispatcher();
    }

    // Scenario 3: Concurrent 2x + 1000x spin.lp b_net double-counting prevention
    {
        const eosio::name self  = "paradice.i5b"_n;
        const eosio::name tok   = "eosio.token"_n;
        const eosio::name admin = "spade.admin"_n;
        const eosio::name p0    = "alice.sp5b"_n;
        const eosio::name p1    = "bob.sp5bbb"_n;
        const eosio::name p2    = "carol.sp5b"_n;
        const eosio::name p3    = "dave.sp5bb"_n;
        const eosio::name p4    = "eve.sp5bbb"_n;
        const eosio::name p5    = "frank.sp5b"_n;

        paradice::paradice_contract con(self, self);
        paradice::paradice_contract notify(self, tok);
        eosio::test_env::clear_auth();
        eosio::test_env::clear_inline_dispatcher();
        eosio::test_env::mock_now_sec() = 1700000000U;
        eosio::test_env::set_auth(self, true);
        eosio::test_env::set_auth(admin, true);
        eosio::test_env::set_auth(p0, true);
        eosio::test_env::set_auth(p1, true);
        eosio::test_env::set_auth(p2, true);
        eosio::test_env::set_auth(p3, true);
        eosio::test_env::set_auth(p4, true);
        eosio::test_env::set_auth(p5, true);

        con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                       eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.tv_threshold_t = 2U;
        cfg_tbl.set(cfg, self);

        const eosio::name accts[6] = {p0, p1, p2, p3, p4, p5};
        paradice::devices_table devs(self, self.value);
        for (uint64_t did = 1ULL; did <= 6ULL; ++did) {
            devs.emplace(self, [&](auto& r) {
                r.device_id = did; r.owner_account = accts[did - 1ULL];
                r.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x10U + did));
                r.staked_spx = 500000000LL; r.status = 0U;
            });
        }
        paradice::chip_generators_table cgens(self, self.value);
        paradice::tickets_table tks(self, self.value);
        for (uint64_t cid = 1ULL; cid <= 2ULL; ++cid) {
            cgens.emplace(self, [&](auto& r) { r.chip_id = cid; r.owner_account = admin; r.bond_spx = 50000000LL; r.status = 0U; });
            for (uint64_t k = 0ULL; k < 12ULL; ++k) {
                tks.emplace(self, [&](auto& r) {
                    r.ticket_id = (cid - 1ULL) * 20ULL + k + 1ULL; r.generator_account = admin; r.chip_id = cid;
                    r.committed_at = eosio::time_point_sec(1700000000U); r.status = 0U;
                });
            }
        }

        // Exact 99,715,000 SPX initial spin.lp capital (just enough for one B=100,000 1000x table)
        notify.on_spx_transfer(admin, self, eosio::asset(99715000LL, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
        notify.on_spx_transfer(admin, self, eosio::asset(20000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");

        paradice::table_backers_table pools(self, self.value);
        paradice::poker_tables_table ptbls(self, self.value);
        paradice::decks_table dks(self, self.value);
        const auto g_c1_pt = r255::scalarmult_base_bytes(r255::u64_to_scalar_le(5ULL).data());
        const std::vector<uint8_t> shuf_prf(64U, 0xAB);

        // Table 1: B = 100,000 draws 2x -> must keep 285,000 reserved so avail == 99,715,000
        con.createptable(admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
                         static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
                         eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U);
        notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:0:1:0");
        notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:1:2:0");
        notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:1:2:3:0");
        con.starthand(p0, 1ULL);
        eosio::check(pools.get("spin.lp"_n.value).total_spx == 100000000LL &&
                     pools.get("spin.lp"_n.value).reserved_max_payout_spx == 100000000LL,
                     "Iter5 concurrent: Table 1 Hand 0 reserves full 1000*B (100000000LL)");
        const uint64_t hid1 = ptbls.get(1ULL).current_hand_id;
        tks.modify(tks.find(dks.get(hid1).qrng_ticket_ids[0U]), self, [&](auto& r) {
            r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {3U};
        });
        tks.modify(tks.find(dks.get(hid1).qrng_ticket_ids[1U]), self, [&](auto& r) {
            r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
        });
        const auto jpk_i5b_1 = commit_all_shufpk_test(con, self, 1ULL, hid1, mock_sig_by_seat(0x11U));
        auto cards1 = make_joint_encrypted_cards_test(52U, jpk_i5b_1, 5ULL);
        const auto env_i5b_1 = wrap_shuf_env2_test(jpk_i5b_1.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 1ULL, hid1, 0U), shuf_prf);
        con.submshuffle(p0, 1ULL, hid1, 1U, ptbls.get(1ULL).prev_state_hash, cards1,
                        env_i5b_1, eosio::sha256("c1", 2U), make_mock_r1_sig(0x11U));
        eosio::check(pools.get("spin.lp"_n.value).reserved_max_payout_spx == 285000LL &&
                     ptbls.get(1ULL).spin_reserved_spx == 285000LL,
                     "Iter5 concurrent: Table 1 2x retains b_net=285000LL reserve (avail=99715000LL)");

        // Table 2: B = 100,285 (needs 99,999,188 > 99,715,000) MUST REVERT (no b_net double-counting!)
        con.createptable(admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
                         static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
                         eosio::checksum256{}, 3U, 5000LL, 10000LL, 100285LL, 100285LL, 100U, 50000LL, false, 30U);
        notify.on_spx_transfer(p3, self, eosio::asset(100285LL, paradice::SPX_SYMBOL), "pjoin:2:0:4:0");
        notify.on_spx_transfer(p4, self, eosio::asset(100285LL, paradice::SPX_SYMBOL), "pjoin:2:1:5:0");
        notify.on_spx_transfer(p5, self, eosio::asset(100285LL, paradice::SPX_SYMBOL), "pjoin:2:2:6:0");
        bool threw_overalloc = false;
        try { con.starthand(p3, 2ULL); } catch (const std::exception&) { threw_overalloc = true; }
        eosio::check(threw_overalloc, "Iter5 concurrent: Table 2 B=100285 blocked from double-counting Table 1 b_net");

        // Table 3: B = 100,000 (needs exact 99,715,000 <= 99,715,000) CAN start, draw 1000x, and settle without starving Table 1!
        con.createptable(admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
                         static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
                         eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U);
        con.leaveptable(p3, 2ULL, 0U);
        con.leaveptable(p4, 2ULL, 1U);
        con.leaveptable(p5, 2ULL, 2U);
        notify.on_spx_transfer(p3, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:3:0:4:0");
        notify.on_spx_transfer(p4, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:3:1:5:0");
        notify.on_spx_transfer(p5, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:3:2:6:0");
        con.starthand(p3, 3ULL);
        const uint64_t hid3 = ptbls.get(3ULL).current_hand_id;
        tks.modify(tks.find(dks.get(hid3).qrng_ticket_ids[0U]), self, [&](auto& r) {
            r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
        });
        tks.modify(tks.find(dks.get(hid3).qrng_ticket_ids[1U]), self, [&](auto& r) {
            r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
        });
        const auto jpk_i5b_3 = commit_all_shufpk_test(con, self, 3ULL, hid3, mock_sig_by_seat(0x14U));
        auto cards3 = make_joint_encrypted_cards_test(52U, jpk_i5b_3, 5ULL);
        const auto env_i5b_3 = wrap_shuf_env2_test(jpk_i5b_3.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 3ULL, hid3, 0U), shuf_prf);
        con.submshuffle(p3, 3ULL, hid3, 1U, ptbls.get(3ULL).prev_state_hash, cards3,
                        env_i5b_3, eosio::sha256("c3", 2U), make_mock_r1_sig(0x14U));
        (void)g_c1_pt;
        ptbls.modify(ptbls.find(3ULL), self, [&](auto& r) {
            r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
            r.chairs[0U].stack_spx = 300000LL; r.chairs[1U].stack_spx = 0LL; r.chairs[2U].stack_spx = 0LL;
        });
        con.settlehand(3ULL, hid3);
        eosio::check(pools.get("spin.lp"_n.value).total_spx == 285000LL &&
                     pools.get("spin.lp"_n.value).reserved_max_payout_spx == 285000LL &&
                     pools.get("spin.lp"_n.value).active_reservations_count == 1U,
                     "Iter5 concurrent: after Table 3 1000x settles, Table 1 still has full 285000LL backing");

        // Now Table 1 settles cleanly too!
        ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
            r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
            r.chairs[0U].stack_spx = 300000LL; r.chairs[1U].stack_spx = 0LL; r.chairs[2U].stack_spx = 0LL;
        });
        con.settlehand(1ULL, hid1);
        eosio::check(pools.get("spin.lp"_n.value).total_spx == 85000LL &&
                     pools.get("spin.lp"_n.value).reserved_max_payout_spx == 0LL &&
                     pools.get("spin.lp"_n.value).active_reservations_count == 0U,
                     "Iter5 concurrent: Table 1 settles 2x cleanly with +85000LL remaining in spin.lp");
        eosio::test_env::clear_inline_dispatcher();
    }
}

void test_5a2_iter6_spin_post_draw_abortstalled_and_chalshuffle() {
    const eosio::name self  = "paradice.i6"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name p0    = "alice.sp6"_n;
    const eosio::name p1    = "bob.sp666"_n;
    const eosio::name p2    = "carol.sp6"_n;
    const eosio::name chal  = "challenger6"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    eosio::test_env::set_auth(p0, true);
    eosio::test_env::set_auth(p1, true);
    eosio::test_env::set_auth(p2, true);
    eosio::test_env::set_auth(chal, true);

    con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                   eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));
    paradice::config_singleton cfg_tbl(self, self.value);
    auto cfg = cfg_tbl.get();
    cfg.tv_threshold_t = 2U;
    cfg_tbl.set(cfg, self);

    paradice::devices_table devs(self, self.value);
    for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
        eosio::name own = (did == 1ULL) ? p0 : ((did == 2ULL) ? p1 : p2);
        devs.emplace(self, [&](auto& r) {
            r.device_id = did; r.owner_account = own;
            r.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x10U + did));
            r.staked_spx = 500000000LL; r.status = 0U;
        });
    }
    paradice::chip_generators_table cgens(self, self.value);
    paradice::tickets_table tks(self, self.value);
    for (uint64_t cid = 1ULL; cid <= 2ULL; ++cid) {
        cgens.emplace(self, [&](auto& r) { r.chip_id = cid; r.owner_account = admin; r.bond_spx = 50000000LL; r.status = 0U; });
        for (uint64_t k = 0ULL; k < 20ULL; ++k) {
            tks.emplace(self, [&](auto& r) {
                r.ticket_id = (cid - 1ULL) * 30ULL + k + 1ULL; r.generator_account = admin; r.chip_id = cid;
                r.committed_at = eosio::time_point_sec(1700000000U); r.status = 0U;
            });
        }
    }

    notify.on_spx_transfer(admin, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    notify.on_spx_transfer(admin, self, eosio::asset(20000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");

    paradice::table_backers_table pools(self, self.value);
    paradice::poker_tables_table ptbls(self, self.value);
    paradice::decks_table dks(self, self.value);
    paradice::jackpot_pool_table jpots(self, self.value);
    const auto g_c1_pt = r255::scalarmult_base_bytes(r255::u64_to_scalar_le(5ULL).data());
    const std::vector<uint8_t> shuf_prf(64U, 0xAB);

    auto reset_devices_and_join = [&](uint64_t tid) {
        for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
            devs.modify(devs.find(did), self, [&](auto& r) {
                r.status = 0U;
                r.staked_spx = 500000000LL;
                r.locked_liability_spx = 0LL;
                r.pending_slash_debt_spx = 0LL;
                r.active_seats_count = 0U;
            });
        }
        notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:" + std::to_string(tid) + ":0:1:0");
        notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:" + std::to_string(tid) + ":1:2:0");
        notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:" + std::to_string(tid) + ":2:3:0");
    };

    auto reveal_tickets = [&](uint64_t hid, uint16_t q0) {
        tks.modify(tks.find(dks.get(hid).qrng_ticket_ids[0U]), self, [&](auto& r) {
            r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {q0};
        });
        tks.modify(tks.find(dks.get(hid).qrng_ticket_ids[1U]), self, [&](auto& r) {
            r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
        });
    };

    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );

    // Case 1: Hand #0 SHUFFLE_CHAIN (post-submshuffle 2x) -> 3-seat abortstalled continues IDLE with 2x intact,
    //         then Hand #2 abortstalled concludes via spin_fault_concluded (200000LL + 15000LL fee, +85000LL LP)
    {
        reset_devices_and_join(1ULL);
        const int64_t spin_pre = pools.get("spin.lp"_n.value).total_spx;
        const int64_t rake_pre = pools.get("rake.lp"_n.value).total_spx;
        const int64_t jp_pre   = (jpots.find("paradice1s"_n.value) != jpots.end()) ? jpots.get("paradice1s"_n.value).balance_spx : 0LL;

        con.starthand(p0, 1ULL);
        const uint64_t hid1 = ptbls.get(1ULL).current_hand_id;
        reveal_tickets(hid1, 3U); // 2x
        const auto jpk_i6_c1a = commit_all_shufpk_test(con, self, 1ULL, hid1, mock_sig_by_seat(0x11U));
        auto cards1 = make_joint_encrypted_cards_test(52U, jpk_i6_c1a, 5ULL);
        const auto env_i6_c1a = wrap_shuf_env2_test(jpk_i6_c1a.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 1ULL, hid1, 0U), shuf_prf);
        con.submshuffle(p0, 1ULL, hid1, 1U, ptbls.get(1ULL).prev_state_hash, cards1,
                        env_i6_c1a, eosio::sha256("i6c1a", 5U), make_mock_r1_sig(0x11U));
        eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::SHUFFLE_CHAIN) &&
                     ptbls.get(1ULL).spin_multiplier == 2U && ptbls.get(1ULL).action_on_seat == 1U,
                     "Iter6 Case1: Hand #0 in SHUFFLE_CHAIN awaiting Seat 1");

        eosio::test_env::mock_now_sec() += 60U;
        eosio::test_env::clear_dispatched_actions();
        con.abortstalled(p0, 1ULL, hid1);
        eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::IDLE) &&
                     ptbls.get(1ULL).spin_multiplier == 2U &&
                     ptbls.get(1ULL).spin_reserved_spx == 285000LL &&
                     ptbls.get(1ULL).hands_played == 1ULL &&
                     ptbls.get(1ULL).chairs[1U].status == 0U &&
                     ptbls.get(1ULL).chairs[0U].stack_spx == 100000LL &&
                     ptbls.get(1ULL).chairs[2U].stack_spx == 100000LL &&
                     pools.get("spin.lp"_n.value).total_spx == spin_pre + 285000LL &&
                     pools.get("spin.lp"_n.value).active_reservations_count == 1U &&
                     devs.get(2ULL).status == static_cast<uint8_t>(paradice::device_status::SLASHED),
                     "Iter6 Case1: 3-seat post-draw 2x abortstalled forfeits Seat 1 and preserves 2x tournament");

        // Next hand: 2 remaining healthy seats (p0, p2); p0 shuffles, p2 stalls -> spin_fault_concluded!
        con.starthand(p0, 1ULL);
        const uint64_t hid2 = ptbls.get(1ULL).current_hand_id;
        const auto jpk_i6_c1b = commit_all_shufpk_test(con, self, 1ULL, hid2, mock_sig_by_seat(0x11U));
        auto cards2 = make_joint_encrypted_cards_test(52U, jpk_i6_c1b, 5ULL);
        const auto env_i6_c1b = wrap_shuf_env2_test(jpk_i6_c1b.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 1ULL, hid2, 0U), shuf_prf);
        con.submshuffle(p0, 1ULL, hid2, 1U, ptbls.get(1ULL).prev_state_hash, cards2,
                        env_i6_c1b, eosio::sha256("i6c1b", 5U), make_mock_r1_sig(0x11U));
        eosio::test_env::mock_now_sec() += 60U;
        eosio::test_env::clear_dispatched_actions();
        con.abortstalled(chal, 1ULL, hid2);
        eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::IDLE) &&
                     ptbls.get(1ULL).spin_multiplier == 1U &&
                     ptbls.get(1ULL).spin_reserved_spx == 0LL &&
                     ptbls.get(1ULL).chairs[0U].stack_spx == 200000LL &&
                     pools.get("spin.lp"_n.value).total_spx == spin_pre + 85000LL &&
                     pools.get("spin.lp"_n.value).active_reservations_count == 0U,
                     "Iter6 Case1: subsequent fault concludes 2x Spin with 200000LL survivor & +85000LL spin.lp");
        con.leaveptable(p0, 1ULL, 0U);
        int64_t p0_cash = 0LL, treas = 0LL;
        for (const auto& act : eosio::test_env::dispatched_actions()) {
            if (act.account == tok && act.act_name == "transfer"_n) {
                const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
                if (std::get<1>(args) == p0) p0_cash += std::get<2>(args).amount;
                if (std::get<1>(args) == "spade.treas"_n) treas += std::get<2>(args).amount;
            }
        }
        const int64_t fee_dist = (pools.get("rake.lp"_n.value).total_spx - rake_pre) +
                                 ((jpots.find("paradice1s"_n.value) != jpots.end() ? jpots.get("paradice1s"_n.value).balance_spx : 0LL) - jp_pre) +
                                 treas;
        eosio::check(p0_cash == 200000LL && fee_dist >= 15000LL && ptbls.get(1ULL).hands_played == 0ULL,
                     "Iter6 Case1: 2x survivor cashes out exact 200000LL and table resets for reuse");
    }

    // Case 2: Hand #0 SHUFFLE_CHAIN (post-submshuffle 1000x) -> 3-seat abortstalled keeps 1000x intact,
    //         then chalshuffle on Seat 2 awards full 1000*B (100,000,000LL) to Seat 0!
    {
        reset_devices_and_join(1ULL);
        const int64_t spin_pre = pools.get("spin.lp"_n.value).total_spx;
        con.starthand(p0, 1ULL);
        const uint64_t hid1 = ptbls.get(1ULL).current_hand_id;
        reveal_tickets(hid1, 0U); // 1000x
        const auto jpk_i6_c2a = commit_all_shufpk_test(con, self, 1ULL, hid1, mock_sig_by_seat(0x11U));
        auto cards1 = make_joint_encrypted_cards_test(52U, jpk_i6_c2a, 5ULL);
        const auto env_i6_c2a = wrap_shuf_env2_test(jpk_i6_c2a.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 1ULL, hid1, 0U), shuf_prf);
        con.submshuffle(p0, 1ULL, hid1, 1U, ptbls.get(1ULL).prev_state_hash, cards1,
                        env_i6_c2a, eosio::sha256("i6c2a", 5U), make_mock_r1_sig(0x11U));
        eosio::check(ptbls.get(1ULL).spin_multiplier == 1000U && ptbls.get(1ULL).spin_reserved_spx == 100000000LL,
                     "Iter6 Case2: 1000x drawn");

        eosio::test_env::mock_now_sec() += 60U;
        con.abortstalled(p0, 1ULL, hid1);
        eosio::check(ptbls.get(1ULL).spin_multiplier == 1000U &&
                     ptbls.get(1ULL).spin_reserved_spx == 100000000LL &&
                     ptbls.get(1ULL).hands_played == 1ULL &&
                     pools.get("spin.lp"_n.value).active_reservations_count == 1U,
                     "Iter6 Case2: 3-seat 1000x abortstalled keeps 1000x prize alive");

        con.starthand(p0, 1ULL);
        const uint64_t hid2 = ptbls.get(1ULL).current_hand_id;
        const auto jpk_i6_c2b = commit_all_shufpk_test(con, self, 1ULL, hid2, mock_sig_by_seat(0x11U));
        auto cards2 = make_joint_encrypted_cards_test(52U, jpk_i6_c2b, 5ULL);
        const auto env_i6_c2b = wrap_shuf_env2_test(jpk_i6_c2b.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 1ULL, hid2, 0U), shuf_prf);
        con.submshuffle(p0, 1ULL, hid2, 1U, ptbls.get(1ULL).prev_state_hash, cards2,
                        env_i6_c2b, eosio::sha256("i6c2b", 5U), make_mock_r1_sig(0x11U));
        const std::vector<uint8_t> bad_p2_prf = wrap_shuf_env2_test(
            jpk_i6_c2b.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 1ULL, hid2, 2U), std::vector<uint8_t>(64U, 0xCDU)
        );
        con.submshuffle(p2, 1ULL, hid2, 2U, ptbls.get(1ULL).prev_state_hash, cards2,
                        bad_p2_prf, eosio::sha256("i6c2c", 5U), make_mock_r1_sig(0x13U));
        con.chalshuffle(chal, 1ULL, hid2, 2U, bad_p2_prf);
        eosio::check(ptbls.get(1ULL).spin_multiplier == 1U &&
                     ptbls.get(1ULL).chairs[0U].stack_spx == 100000000LL &&
                     pools.get("spin.lp"_n.value).total_spx == spin_pre + 285000LL - 100000000LL &&
                     pools.get("spin.lp"_n.value).active_reservations_count == 0U,
                     "Iter6 Case2: 1000x chalshuffle awards full 100,000,000LL to Seat 0");
        con.leaveptable(p0, 1ULL, 0U);
        eosio::check(ptbls.get(1ULL).hands_played == 0ULL, "Iter6 Case2: table clean after cashout");
    }

    // Case 3 & 4: Hand #2+ (hands_played >= 1, Seat 0=295k, Seat 1=5k, Seat 2 busted)
    //             abortstalled & chalshuffle on BOTH 2x and 1000x
    for (int is_1000x = 0; is_1000x <= 1; ++is_1000x) {
        for (int use_chal = 0; use_chal <= 1; ++use_chal) {
            reset_devices_and_join(1ULL);
            const int64_t spin_pre = pools.get("spin.lp"_n.value).total_spx;
            const int64_t exp_prize = is_1000x ? 100000000LL : 200000LL;
            con.starthand(p0, 1ULL);
            const uint64_t hid1 = ptbls.get(1ULL).current_hand_id;
            reveal_tickets(hid1, is_1000x ? 0U : 3U);
            const auto jpk_i6_h1 = commit_all_shufpk_test(con, self, 1ULL, hid1, mock_sig_by_seat(0x11U));
            auto cards1 = make_joint_encrypted_cards_test(52U, jpk_i6_h1, 5ULL);
            const auto env_i6_h1 = wrap_shuf_env2_test(jpk_i6_h1.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 1ULL, hid1, 0U), shuf_prf);
            con.submshuffle(p0, 1ULL, hid1, 1U, ptbls.get(1ULL).prev_state_hash, cards1,
                            env_i6_h1, eosio::sha256("i6h1", 4U), make_mock_r1_sig(0x11U));
            ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
                r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
                r.chairs[0U].stack_spx = 295000LL;
                r.chairs[1U].stack_spx = 5000LL;
                r.chairs[2U].stack_spx = 0LL;
            });
            con.settlehand(1ULL, hid1);

            con.starthand(p0, 1ULL);
            const uint64_t hid2 = ptbls.get(1ULL).current_hand_id;
            const auto jpk_i6_h2 = commit_all_shufpk_test(con, self, 1ULL, hid2, mock_sig_by_seat(0x11U));
            auto cards2 = make_joint_encrypted_cards_test(52U, jpk_i6_h2, 5ULL);
            const auto env_i6_h2 = wrap_shuf_env2_test(jpk_i6_h2.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 1ULL, hid2, 0U), shuf_prf);
            con.submshuffle(p0, 1ULL, hid2, 1U, ptbls.get(1ULL).prev_state_hash, cards2,
                            env_i6_h2, eosio::sha256("i6h2a", 5U), make_mock_r1_sig(0x11U));

            eosio::test_env::clear_dispatched_actions();
            if (use_chal) {
                const std::vector<uint8_t> bad_prf = wrap_shuf_env2_test(
                    jpk_i6_h2.data(), make_shuf_ctx_49b_test(cfg_tbl.get().chain_id, 1ULL, hid2, 1U), std::vector<uint8_t>(64U, 0xEEU)
                );
                con.submshuffle(p1, 1ULL, hid2, 2U, ptbls.get(1ULL).prev_state_hash, cards2,
                                bad_prf, eosio::sha256("i6h2b", 5U), make_mock_r1_sig(0x12U));
                con.chalshuffle(p0, 1ULL, hid2, 1U, bad_prf);
            } else {
                eosio::test_env::mock_now_sec() += 60U;
                con.abortstalled(p1, 1ULL, hid2); // Even if losing Seat 1 self-calls abortstalled!
            }
            (void)g_c1_pt;

            eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::IDLE) &&
                         ptbls.get(1ULL).spin_multiplier == 1U &&
                         ptbls.get(1ULL).spin_reserved_spx == 0LL &&
                         ptbls.get(1ULL).chairs[0U].stack_spx == exp_prize &&
                         ptbls.get(1ULL).chairs[1U].status == 0U &&
                         pools.get("spin.lp"_n.value).total_spx == spin_pre + 285000LL - exp_prize &&
                         pools.get("spin.lp"_n.value).active_reservations_count == 0U &&
                         devs.get(2ULL).status == static_cast<uint8_t>(paradice::device_status::SLASHED),
                         "Iter6 Hand#2+ post-draw fault concludes Spin at exact prize without 2x overpay or 1000x griefing");
            con.leaveptable(p0, 1ULL, 0U);
            eosio::check(ptbls.get(1ULL).hands_played == 0ULL, "Iter6 Hand#2+: table clean after cashout");
        }
    }
    eosio::test_env::clear_inline_dispatcher();
}

void test_5a2_iter7_showdown_abortstalled_after_zero_commit_folds() {
    const eosio::name self  = "paradice.i5c"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name p0    = "alice.sp12a"_n;
    const eosio::name p1    = "bob.sp12b"_n;
    const eosio::name p2    = "carol.sp12c"_n;
    const eosio::name p3    = "dave.sp12d"_n;
    const eosio::name p4    = "eve.sp12e"_n;
    const eosio::name p5    = "frank.sp12f"_n;
    const eosio::name chal  = "challengera"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    for (const auto& acc : {p0, p1, p2, p3, p4, p5, chal}) {
        eosio::test_env::set_auth(acc, true);
    }

    con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                   eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));
    paradice::config_singleton cfg_tbl(self, self.value);
    auto cfg = cfg_tbl.get();
    cfg.tv_threshold_t = 2U;
    cfg_tbl.set(cfg, self);

    paradice::devices_table devs(self, self.value);
    const std::array<eosio::name, 6U> seat_owners = {p0, p1, p2, p3, p4, p5};
    for (uint64_t did = 1ULL; did <= 6ULL; ++did) {
        devs.emplace(self, [&](auto& r) {
            r.device_id = did; r.owner_account = seat_owners[did - 1ULL];
            r.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x10U + did));
            r.staked_spx = 500000000LL; r.status = 0U;
        });
    }
    paradice::chip_generators_table cgens(self, self.value);
    paradice::tickets_table tks(self, self.value);
    for (uint64_t cid = 1ULL; cid <= 2ULL; ++cid) {
        cgens.emplace(self, [&](auto& r) { r.chip_id = cid; r.owner_account = admin; r.bond_spx = 50000000LL; r.status = 0U; });
        for (uint64_t k = 0ULL; k < 20ULL; ++k) {
            tks.emplace(self, [&](auto& r) {
                r.ticket_id = (cid - 1ULL) * 30ULL + k + 1ULL; r.generator_account = admin; r.chip_id = cid;
                r.committed_at = eosio::time_point_sec(1700000000U); r.status = 0U;
            });
        }
    }

    notify.on_spx_transfer(admin, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    notify.on_spx_transfer(admin, self, eosio::asset(20000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");

    paradice::poker_tables_table ptbls(self, self.value);
    paradice::decks_table dks(self, self.value);
    const auto g_c1_pt = r255::scalarmult_base_bytes(r255::u64_to_scalar_le(5ULL).data());
    r255::ristretto_point c1_pt{};
    eosio::check(r255::ristretto255_decode_non_identity(g_c1_pt.data(), c1_pt), "Iter7: decode c1_pt");
    const std::vector<uint8_t> shuf_prf(64U, 0xABU);

    auto run_3seat_spin_to_showdown = [&](uint64_t tid, const std::string& tag, bool withhold_own) {
        for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
            devs.modify(devs.find(did), self, [&](auto& r) {
                r.status = 0U; r.staked_spx = 500000000LL;
                r.locked_liability_spx = 0LL; r.pending_slash_debt_spx = 0LL; r.active_seats_count = 0U;
            });
        }
        notify.on_spx_transfer(p0, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:" + std::to_string(tid) + ":0:1:0");
        notify.on_spx_transfer(p1, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:" + std::to_string(tid) + ":1:2:0");
        notify.on_spx_transfer(p2, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "pjoin:" + std::to_string(tid) + ":2:3:0");

        con.starthand(p0, tid);
        const uint64_t hid = ptbls.get(tid).current_hand_id;
        tks.modify(tks.find(dks.get(hid).qrng_ticket_ids[0U]), self, [&](auto& r) {
            r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
        });
        tks.modify(tks.find(dks.get(hid).qrng_ticket_ids[1U]), self, [&](auto& r) {
            r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
        });

        const auto cid_i7 = cfg_tbl.get().chain_id;
        const auto sig_i7 = mock_sig_by_seat(0x11U);
        const auto jpk_i7 = commit_all_shufpk_test(con, self, tid, hid, sig_i7);
        auto cards = make_joint_encrypted_cards_test(52U, jpk_i7, 5ULL);
        for (uint8_t s = 0U; s < 3U; ++s) {
            const std::string ns = tag + "_sh_" + std::to_string(s);
            const auto env_s = wrap_shuf_env2_test(jpk_i7.data(), make_shuf_ctx_49b_test(cid_i7, tid, hid, s), shuf_prf);
            con.submshuffle(seat_owners[s], tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                            cards, env_s, eosio::sha256(ns.c_str(), static_cast<uint32_t>(ns.size())),
                            make_mock_r1_sig(static_cast<uint8_t>(0x11U + s)));
        }
        eosio::check(ptbls.get(tid).spin_multiplier == 1000U && ptbls.get(tid).spin_reserved_spx == 100000000LL,
                     "Iter7: 1000x Spin multiplier drawn");

        std::array<std::array<r255::bytes32, 52U>, 3U> seat_x{};
        std::array<std::array<r255::bytes32, 52U>, 3U> seat_pk{};
        for (uint8_t s = 0U; s < 3U; ++s) {
            for (uint8_t i = 0U; i < 52U; ++i) {
                uint8_t seed_b[3U] = {static_cast<uint8_t>(tid), s, i};
                seat_x[s][i]  = r255::hash_to_scalar("I7_X", 4U, seed_b, 3U, true);
                seat_pk[s][i] = r255::scalarmult_base_bytes(seat_x[s][i].data());
            }
            const auto rkb = build_rekey_batch_test(cid_i7, self, tid, hid, s, dks.get(hid).encrypted_cards,
                                                    [&](uint8_t sl) { return seat_x[s][sl]; });
            const std::string nr = tag + "_rk_" + std::to_string(s);
            con.rekeyslots(seat_owners[s], tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                           rkb.pks, rkb.offs, rkb.hash, rkb.batch,
                           eosio::sha256(nr.c_str(), static_cast<uint32_t>(nr.size())),
                           make_mock_r1_sig(static_cast<uint8_t>(0x11U + s)));
        }
        eosio::check(dks.get(hid).rekey_done_mask == 0x07U &&
                     ptbls.get(tid).phase == static_cast<uint8_t>(paradice::poker_phase::HOLE_DEAL),
                     "Iter7: rekeyslots completed with rekey_done_mask == 0x07U");

        const std::string np = tag + "_phc";
        con.postholecom(tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                        {0U, 1U, 2U, 3U, 4U, 5U},
                        eosio::sha256(np.c_str(), static_cast<uint32_t>(np.size())), make_mock_r1_sig(0x11U));
        submit_all_peer_hole_shares_test(con, self, tid, hid, [&](uint8_t s, uint8_t sl) { return seat_x[s][sl]; }, sig_i7, tag);
        eosio::check(ptbls.get(tid).phase == static_cast<uint8_t>(paradice::poker_phase::BETTING_PREFLOP) &&
                     ptbls.get(tid).action_on_seat == 0U &&
                     ptbls.get(tid).chairs[0U].total_committed_spx == 0LL,
                     "Iter7: Button Seat 0 first to act preflop with 0 committed");

        std::vector<uint8_t> fold_slots;
        std::vector<std::vector<uint8_t>> fold_scalars;
        for (uint8_t i = 6U; i < 52U; ++i) {
            fold_slots.push_back(i);
            fold_scalars.emplace_back(seat_x[0U][i].begin(), seat_x[0U][i].end());
        }
        const std::string nf = tag + "_fold0";
        con.playeract(p0, tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_FOLD), 0LL, fold_slots, fold_scalars,
                      eosio::sha256(nf.c_str(), static_cast<uint32_t>(nf.size())), make_mock_r1_sig(0x11U));
        eosio::check(ptbls.get(tid).chairs[0U].status == 3U && ptbls.get(tid).chairs[0U].total_committed_spx == 0LL,
                     "Iter7: Seat 0 folded preflop with 0 committed");

        const std::string na1 = tag + "_allin1";
        con.playeract(p1, tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_ALL_IN), 0LL, {}, {},
                      eosio::sha256(na1.c_str(), static_cast<uint32_t>(na1.size())), make_mock_r1_sig(0x12U));
        const std::string nc2 = tag + "_call2";
        con.playeract(p2, tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL, {}, {},
                      eosio::sha256(nc2.c_str(), static_cast<uint32_t>(nc2.size())), make_mock_r1_sig(0x13U));
        eosio::check(ptbls.get(tid).phase == static_cast<uint8_t>(paradice::poker_phase::REVEAL_FLOP),
                     "Iter7: transitioned to REVEAL_FLOP");

        auto submit_shares = [&](uint8_t s, uint8_t target_type, const std::vector<uint8_t>& slots, const std::string& ntag) {
            std::vector<std::vector<uint8_t>> shs, prfs;
            const auto& cur_dk = dks.get(hid);
            for (uint8_t sl : slots) {
                const auto sp = build_decshare_test(cid_i7, self, tid, hid, s, sl, seat_x[s][sl], cur_dk.encrypted_cards[sl].data());
                shs.push_back(sp.first);
                prfs.push_back(sp.second);
            }
            con.submdecshare(seat_owners[s], tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                             target_type, slots, shs, prfs, false,
                             eosio::sha256(ntag.c_str(), static_cast<uint32_t>(ntag.size())),
                             make_mock_r1_sig(static_cast<uint8_t>(0x11U + s)));
        };

        submit_shares(1U, 1U, {6U, 7U, 8U}, tag + "_f1");
        submit_shares(2U, 1U, {6U, 7U, 8U}, tag + "_f2");
        submit_shares(1U, 1U, {9U}, tag + "_t1");
        submit_shares(2U, 1U, {9U}, tag + "_t2");
        submit_shares(1U, 1U, {10U}, tag + "_r1");
        submit_shares(2U, 1U, {10U}, tag + "_r2");
        eosio::check(ptbls.get(tid).phase == static_cast<uint8_t>(paradice::poker_phase::SHOWDOWN),
                     "Iter7: reached SHOWDOWN via real Ristretto255 board runout");

        submit_shares(2U, 0U, {4U, 5U}, tag + "_sd2");
        if (withhold_own) {
            // Peer shares [4,5] already recorded in HOLE_DEAL; Seat 1 withholds own [2,3] at SHOWDOWN!
        } else {
            submit_shares(1U, 0U, {2U, 3U}, tag + "_sd1_peer");
            // Simulate missing peer [4,5] shares from Seat 1 to test defense-in-depth SHOWDOWN peer-share attribution
            dks.modify(dks.find(hid), self, [&](auto& r) {
                r.decrypt_shares.erase(
                    std::remove_if(r.decrypt_shares.begin(), r.decrypt_shares.end(),
                                   [](const paradice::decrypt_share_record& ds) {
                                       return !ds.for_arena_tv && ds.seat_index == 1U && (ds.card_slot == 4U || ds.card_slot == 5U);
                                   }),
                    r.decrypt_shares.end()
                );
            });
        }
        (void)c1_pt;
        (void)seat_pk;

        eosio::test_env::mock_now_sec() += 60U;
        con.abortstalled(p1, tid, hid);
    };

    // Case A: V2_SPIN_GO 1000x 3-seat Button Seat 0 preflop fold (total_committed_spx == 0LL),
    //         Seat 1 stalls withholding Seat 2's [4,5] -> Seat 1 slashed & evicted, Seat 0 & Seat 2 ACTIVE, 1000x intact.
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    run_3seat_spin_to_showdown(1ULL, "caseA", false);
    eosio::check(devs.get(2ULL).status == static_cast<uint8_t>(paradice::device_status::SLASHED) &&
                 devs.get(3ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                 devs.get(1ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                 ptbls.get(1ULL).chairs[1U].status == 0U &&
                 ptbls.get(1ULL).chairs[0U].status == 1U && ptbls.get(1ULL).chairs[0U].stack_spx == 100000LL &&
                 ptbls.get(1ULL).chairs[2U].status == 1U && ptbls.get(1ULL).chairs[2U].stack_spx == 100000LL &&
                 ptbls.get(1ULL).spin_multiplier == 1000U &&
                 ptbls.get(1ULL).spin_reserved_spx == 100000000LL &&
                 ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::IDLE),
                 "Iter7 Case A: SHOWDOWN abortstalled slashes stalling Seat 1, keeps Seat 0 & Seat 2 ACTIVE and 1000x intact");

    // Case C: Own-slot withholding at SHOWDOWN (Seat 1 submits peer [4,5] and withholds own [2,3]) -> Seat 1 slashed!
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    run_3seat_spin_to_showdown(2ULL, "caseC", true);
    eosio::check(devs.get(2ULL).status == static_cast<uint8_t>(paradice::device_status::SLASHED) &&
                 devs.get(3ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                 devs.get(1ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                 ptbls.get(2ULL).chairs[1U].status == 0U &&
                 ptbls.get(2ULL).chairs[0U].status == 1U && ptbls.get(2ULL).chairs[0U].stack_spx == 100000LL &&
                 ptbls.get(2ULL).chairs[2U].status == 1U && ptbls.get(2ULL).chairs[2U].stack_spx == 100000LL &&
                 ptbls.get(2ULL).spin_multiplier == 1000U &&
                 ptbls.get(2ULL).spin_reserved_spx == 100000000LL &&
                 ptbls.get(2ULL).phase == static_cast<uint8_t>(paradice::poker_phase::IDLE),
                 "Iter7 Case C: SHOWDOWN own-slot withholding slashes Seat 1, keeps folded Button Seat 0 & Seat 2 ACTIVE");

    // Case B: V1_BLIND_ZOOM GAME_POKER_PLO4 6-seat (h_per_seat = 4), Seats 0 & 3 folded with 0 committed,
    //         Seat 1 folded with 50000LL SB committed, Seats 2 & 4 at SHOWDOWN, Seat 2 stalls withholding Seat 4's [16..19].
    for (uint64_t did = 1ULL; did <= 6ULL; ++did) {
        devs.modify(devs.find(did), self, [&](auto& r) {
            r.status = 0U; r.staked_spx = 500000000LL;
            r.locked_liability_spx = 0LL; r.pending_slash_debt_spx = 0LL; r.active_seats_count = 0U;
        });
    }
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_PLO4),
        eosio::checksum256{}, 6U, 50000LL, 100000LL, 1000000LL, 50000000LL, 75U, 50000LL, true, 30U
    );
    const uint64_t tid_b = 3ULL;
    for (uint8_t s = 0U; s < 6U; ++s) {
        notify.on_spx_transfer(seat_owners[s], self, eosio::asset(10000000LL, paradice::SPX_SYMBOL),
                               "pjoin:" + std::to_string(tid_b) + ":" + std::to_string(s) + ":" + std::to_string(s + 1U) + ":0");
    }
    con.starthand(p0, tid_b);
    const uint64_t hid_b = ptbls.get(tid_b).current_hand_id;
    ptbls.modify(ptbls.find(tid_b), self, [&](auto& r) {
        r.phase          = static_cast<uint8_t>(paradice::poker_phase::SHOWDOWN);
        r.action_on_seat = paradice::SEAT_NONE;
        r.pot_spx        = 250000LL;
        r.phase_deadline = eosio::time_point_sec(eosio::test_env::mock_now_sec() + 15U);
        r.chairs[0U].status = 3U; r.chairs[0U].total_committed_spx = 0LL;     r.chairs[0U].stack_spx = 10000000LL;
        r.chairs[1U].status = 3U; r.chairs[1U].total_committed_spx = 50000LL; r.chairs[1U].stack_spx = 9950000LL;
        r.chairs[2U].status = 1U; r.chairs[2U].total_committed_spx = 100000LL; r.chairs[2U].stack_spx = 9900000LL;
        r.chairs[3U].status = 3U; r.chairs[3U].total_committed_spx = 0LL;     r.chairs[3U].stack_spx = 10000000LL;
        r.chairs[4U].status = 1U; r.chairs[4U].total_committed_spx = 100000LL; r.chairs[4U].stack_spx = 9900000LL;
        r.chairs[5U].status = 3U; r.chairs[5U].total_committed_spx = 0LL;     r.chairs[5U].stack_spx = 10000000LL;
    });
    dks.modify(dks.find(hid_b), self, [&](auto& r) {
        r.rekey_done_mask = 0x3FU;
        r.hole_slot_assignments.clear();
        for (uint8_t sl = 0U; sl < 24U; ++sl) r.hole_slot_assignments.push_back(sl);
        r.decrypt_shares.clear();
        // Seat 4 submits shares for Seat 2 [8..11] and own [16..19]
        for (uint8_t sl : {8U, 9U, 10U, 11U, 16U, 17U, 18U, 19U}) {
            paradice::decrypt_share_record ds{};
            ds.seat_index = 4U; ds.card_slot = sl; ds.for_arena_tv = false;
            ds.share_point.assign(g_c1_pt.begin(), g_c1_pt.end());
            r.decrypt_shares.push_back(ds);
        }
        // Seat 2 submits shares for own [8..11] ONLY, withholding Seat 4's [16..19]
        for (uint8_t sl : {8U, 9U, 10U, 11U}) {
            paradice::decrypt_share_record ds{};
            ds.seat_index = 2U; ds.card_slot = sl; ds.for_arena_tv = false;
            ds.share_point.assign(g_c1_pt.begin(), g_c1_pt.end());
            r.decrypt_shares.push_back(ds);
        }
    });
    eosio::test_env::mock_now_sec() += 60U;
    con.abortstalled(chal, tid_b, hid_b);
    eosio::check(devs.get(3ULL).status == static_cast<uint8_t>(paradice::device_status::SLASHED) &&
                 ptbls.get(tid_b).chairs[2U].status == 2U &&
                 devs.get(5ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                 devs.get(1ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                 devs.get(2ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                 devs.get(4ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                 ptbls.get(tid_b).chairs[0U].status == 1U && ptbls.get(tid_b).chairs[0U].stack_spx == 10000000LL &&
                 ptbls.get(tid_b).chairs[1U].status == 1U && ptbls.get(tid_b).chairs[1U].stack_spx == 10000000LL &&
                 ptbls.get(tid_b).chairs[3U].status == 1U && ptbls.get(tid_b).chairs[3U].stack_spx == 10000000LL &&
                 ptbls.get(tid_b).chairs[4U].status == 1U && ptbls.get(tid_b).chairs[4U].stack_spx == 10000000LL,
                 "Iter7 Case B: V1 PLO4 6-seat SHOWDOWN abortstalled slashes Seat 2, restores folded & honest seats");
    eosio::test_env::clear_inline_dispatcher();
}

void test_5a2_iter8_showdown_complete_and_claimtimeout_fold_scalars() {
    const eosio::name self  = "paradice.i8a"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name p0    = "alice.sp18a"_n;
    const eosio::name p1    = "bob.sp18b"_n;
    const eosio::name p2    = "carol.sp18c"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    eosio::test_env::set_auth(p0, true);
    eosio::test_env::set_auth(p1, true);
    eosio::test_env::set_auth(p2, true);

    con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                   eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));
    paradice::config_singleton cfg_tbl(self, self.value);
    auto cfg = cfg_tbl.get();
    cfg.tv_threshold_t = 2U;
    cfg_tbl.set(cfg, self);

    paradice::devices_table devs(self, self.value);
    const std::array<eosio::name, 3U> seat_owners = {p0, p1, p2};
    for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
        devs.emplace(self, [&](auto& r) {
            r.device_id = did; r.owner_account = seat_owners[did - 1ULL];
            r.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x10U + did));
            r.staked_spx = 500000000LL; r.status = 0U;
        });
    }
    paradice::chip_generators_table cgens(self, self.value);
    paradice::tickets_table tks(self, self.value);
    for (uint64_t cid = 1ULL; cid <= 2ULL; ++cid) {
        cgens.emplace(self, [&](auto& r) { r.chip_id = cid; r.owner_account = admin; r.bond_spx = 50000000LL; r.status = 0U; });
        for (uint64_t k = 0ULL; k < 25ULL; ++k) {
            tks.emplace(self, [&](auto& r) {
                r.ticket_id = (cid - 1ULL) * 30ULL + k + 1ULL; r.generator_account = admin; r.chip_id = cid;
                r.committed_at = eosio::time_point_sec(1700000000U); r.status = 0U;
            });
        }
    }

    notify.on_spx_transfer(admin, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    notify.on_spx_transfer(admin, self, eosio::asset(20000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");

    paradice::poker_tables_table ptbls(self, self.value);
    paradice::decks_table dks(self, self.value);
    const auto g_c1_pt = r255::scalarmult_base_bytes(r255::u64_to_scalar_le(5ULL).data());
    r255::ristretto_point c1_pt{};
    eosio::check(r255::ristretto255_decode_non_identity(g_c1_pt.data(), c1_pt), "Iter8: decode c1_pt");
    const std::vector<uint8_t> shuf_prf(64U, 0xABU);

    auto reset_devices = [&]() {
        for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
            devs.modify(devs.find(did), self, [&](auto& r) {
                r.status = 0U; r.staked_spx = 500000000LL;
                r.locked_liability_spx = 0LL; r.pending_slash_debt_spx = 0LL; r.active_seats_count = 0U;
            });
        }
    };

    // Permutation placing AA at slots {0,1}, 22 at {2,3}, 33 at {4,5}, board at {6..10}
    auto card_for_slot = [](uint8_t sl) -> uint8_t {
        static constexpr std::array<uint8_t, 11U> custom = {48U, 49U, 0U, 1U, 4U, 5U, 10U, 15U, 20U, 25U, 30U};
        if (sl < custom.size()) return custom[sl];
        uint8_t c = sl;
        for (uint8_t x : custom) {
            if (c == x) { c = static_cast<uint8_t>(51U - sl); break; }
        }
        return c;
    };

    struct setup_out {
        uint64_t hid = 0ULL;
        std::array<std::array<r255::bytes32, 52U>, 3U> seat_x{};
        std::array<std::array<r255::bytes32, 52U>, 3U> seat_pk{};
    };

    auto deal_3seat_hand = [&](uint64_t tid, const std::string& tag, int64_t buyin, bool is_spin) -> setup_out {
        reset_devices();
        for (uint8_t s = 0U; s < 3U; ++s) {
            notify.on_spx_transfer(seat_owners[s], self, eosio::asset(buyin, paradice::SPX_SYMBOL),
                                   "pjoin:" + std::to_string(tid) + ":" + std::to_string(s) + ":" + std::to_string(s + 1U) + ":0");
        }
        con.starthand(p0, tid);
        const uint64_t hid = ptbls.get(tid).current_hand_id;
        if (is_spin) {
            tks.modify(tks.find(dks.get(hid).qrng_ticket_ids[0U]), self, [&](auto& r) {
                r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
            });
            tks.modify(tks.find(dks.get(hid).qrng_ticket_ids[1U]), self, [&](auto& r) {
                r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
            });
        }
        const auto cid_i8 = cfg_tbl.get().chain_id;
        const auto sig_i8 = mock_sig_by_seat(0x11U);
        const auto jpk_i8 = commit_all_shufpk_test(con, self, tid, hid, sig_i8);
        r255::ristretto_point jpk_pt{};
        eosio::check(r255::ristretto255_decode_non_identity(jpk_i8.data(), jpk_pt), "Iter8: decode jpk");
        const auto r5_sc = r255::u64_to_scalar_le(5ULL);
        const auto jmask = r255::point_scalarmult(jpk_pt, r5_sc.data());
        auto cards = dks.get(hid).encrypted_cards;
        for (uint8_t i = 0U; i < 52U; ++i) {
            std::memcpy(cards[i].data(), g_c1_pt.data(), 32U);
            const auto c2 = r255::ristretto255_encode(r255::point_add(r255::hash_card_to_ristretto255_point(card_for_slot(i)), jmask));
            std::memcpy(cards[i].data() + 32U, c2.data(), 32U);
        }
        for (uint8_t s = 0U; s < 3U; ++s) {
            const std::string ns = tag + "_sh_" + std::to_string(s);
            const auto env_s = wrap_shuf_env2_test(jpk_i8.data(), make_shuf_ctx_49b_test(cid_i8, tid, hid, s), shuf_prf);
            con.submshuffle(seat_owners[s], tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                            cards, env_s, eosio::sha256(ns.c_str(), static_cast<uint32_t>(ns.size())),
                            make_mock_r1_sig(static_cast<uint8_t>(0x11U + s)));
        }

        setup_out out{};
        out.hid = hid;
        for (uint8_t s = 0U; s < 3U; ++s) {
            for (uint8_t i = 0U; i < 52U; ++i) {
                uint8_t seed_b[3U] = {static_cast<uint8_t>(tid), s, i};
                out.seat_x[s][i]  = r255::hash_to_scalar("I8_X", 4U, seed_b, 3U, true);
                out.seat_pk[s][i] = r255::scalarmult_base_bytes(out.seat_x[s][i].data());
            }
            const auto rkb = build_rekey_batch_test(cid_i8, self, tid, hid, s, dks.get(hid).encrypted_cards,
                                                    [&](uint8_t sl) { return out.seat_x[s][sl]; });
            const std::string nr = tag + "_rk_" + std::to_string(s);
            con.rekeyslots(seat_owners[s], tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                           rkb.pks, rkb.offs, rkb.hash, rkb.batch,
                           eosio::sha256(nr.c_str(), static_cast<uint32_t>(nr.size())),
                           make_mock_r1_sig(static_cast<uint8_t>(0x11U + s)));
        }
        const std::string np = tag + "_phc";
        con.postholecom(tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                        {0U, 1U, 2U, 3U, 4U, 5U},
                        eosio::sha256(np.c_str(), static_cast<uint32_t>(np.size())), make_mock_r1_sig(0x11U));
        submit_all_peer_hole_shares_test(con, self, tid, hid, [&](uint8_t s, uint8_t sl) { return out.seat_x[s][sl]; }, sig_i8, tag);
        return out;
    };

    auto submit_shares = [&](uint64_t tid, const setup_out& st, uint8_t s, uint8_t target_type,
                             const std::vector<uint8_t>& slots, const std::string& ntag) {
        const auto cid_i8 = cfg_tbl.get().chain_id;
        const auto& cur_dk = dks.get(st.hid);
        std::vector<std::vector<uint8_t>> shs, prfs;
        for (uint8_t sl : slots) {
            const auto sp = build_decshare_test(cid_i8, self, tid, st.hid, s, sl, st.seat_x[s][sl], cur_dk.encrypted_cards[sl].data());
            shs.push_back(sp.first);
            prfs.push_back(sp.second);
        }
        con.submdecshare(seat_owners[s], tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                         target_type, slots, shs, prfs, false,
                         eosio::sha256(ntag.c_str(), static_cast<uint32_t>(ntag.size())),
                         make_mock_r1_sig(static_cast<uint8_t>(0x11U + s)));
    };
    (void)c1_pt;

    auto make_fold_payload = [&](const setup_out& st, uint8_t s) {
        std::vector<uint8_t> slots;
        std::vector<std::vector<uint8_t>> scalars;
        for (uint8_t i = 6U; i < 52U; ++i) {
            slots.push_back(i);
            scalars.emplace_back(st.seat_x[s][i].begin(), st.seat_x[s][i].end());
        }
        return std::make_pair(slots, scalars);
    };

    // --- Bug 1 Case 1A: V2_SPIN_GO 1000x SHOWDOWN with preflop-folded Button Seat 0 and all live shares submitted ---
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    {
        const uint64_t tid = 1ULL;
        const auto st = deal_3seat_hand(tid, "i8_1a", 100000LL, true);
        eosio::check(ptbls.get(tid).spin_multiplier == 1000U, "Iter8 1A: 1000x Spin drawn");
        auto [fs0, fx0] = make_fold_payload(st, 0U);
        con.playeract(p0, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_FOLD), 0LL, fs0, fx0,
                      eosio::sha256("i8_1a_f0", 8U), make_mock_r1_sig(0x11U));
        con.playeract(p1, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_ALL_IN), 0LL, {}, {},
                      eosio::sha256("i8_1a_a1", 8U), make_mock_r1_sig(0x12U));
        con.playeract(p2, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL, {}, {},
                      eosio::sha256("i8_1a_c2", 8U), make_mock_r1_sig(0x13U));
        submit_shares(tid, st, 1U, 1U, {6U, 7U, 8U}, "i8_1a_f1");
        submit_shares(tid, st, 2U, 1U, {6U, 7U, 8U}, "i8_1a_f2");
        submit_shares(tid, st, 1U, 1U, {9U}, "i8_1a_t1");
        submit_shares(tid, st, 2U, 1U, {9U}, "i8_1a_t2");
        submit_shares(tid, st, 1U, 1U, {10U}, "i8_1a_r1");
        submit_shares(tid, st, 2U, 1U, {10U}, "i8_1a_r2");
        eosio::check(ptbls.get(tid).phase == static_cast<uint8_t>(paradice::poker_phase::SHOWDOWN), "Iter8 1A: SHOWDOWN");

        submit_shares(tid, st, 1U, 0U, {2U, 3U, 4U, 5U}, "i8_1a_sd1");
        submit_shares(tid, st, 2U, 0U, {2U, 3U, 4U, 5U}, "i8_1a_sd2");

        eosio::test_env::mock_now_sec() += 60U;
        std::string abort_err;
        try { con.abortstalled(p1, tid, st.hid); } catch (const std::exception& e) { abort_err = e.what(); }
        eosio::check(abort_err.find("all showdown shares already submitted; call showdown") != std::string::npos,
                     "Iter8 1A: complete SHOWDOWN abortstalled MUST revert instead of slashing folded Button Seat 0");
        eosio::check(devs.get(1ULL).status == 0U && devs.get(2ULL).status == 0U && devs.get(3ULL).status == 0U,
                     "Iter8 1A: all devices remain ACTIVE");

        con.showdown(tid, st.hid, {1U, 2U}, {0U, 1U, 4U, 5U}, {});
        con.settlehand(tid, st.hid);
        eosio::check(ptbls.get(tid).phase == static_cast<uint8_t>(paradice::poker_phase::IDLE) &&
                     ptbls.get(tid).chairs[2U].stack_spx == 200000LL &&
                     ptbls.get(tid).chairs[0U].stack_spx == 100000LL &&
                     ptbls.get(tid).chairs[1U].status == 0U,
                     "Iter8 1A: showdown + settlehand succeeded cleanly");
    }

    // --- Bug 1 Case 1B: V2_SPIN_GO 1000x SHOWDOWN with live winning Button Seat 0 and all shares submitted ---
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    {
        const uint64_t tid = 2ULL;
        const auto st = deal_3seat_hand(tid, "i8_1b", 100000LL, true);
        eosio::check(ptbls.get(tid).spin_multiplier == 1000U, "Iter8 1B: 1000x Spin drawn");
        con.playeract(p0, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_ALL_IN), 0LL, {}, {},
                      eosio::sha256("i8_1b_a0", 8U), make_mock_r1_sig(0x11U));
        con.playeract(p1, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL, {}, {},
                      eosio::sha256("i8_1b_c1", 8U), make_mock_r1_sig(0x12U));
        auto [fs2, fx2] = make_fold_payload(st, 2U);
        con.playeract(p2, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_FOLD), 0LL, fs2, fx2,
                      eosio::sha256("i8_1b_f2", 8U), make_mock_r1_sig(0x13U));
        submit_shares(tid, st, 0U, 1U, {6U, 7U, 8U}, "i8_1b_f0");
        submit_shares(tid, st, 1U, 1U, {6U, 7U, 8U}, "i8_1b_f1");
        submit_shares(tid, st, 0U, 1U, {9U}, "i8_1b_t0");
        submit_shares(tid, st, 1U, 1U, {9U}, "i8_1b_t1");
        submit_shares(tid, st, 0U, 1U, {10U}, "i8_1b_r0");
        submit_shares(tid, st, 1U, 1U, {10U}, "i8_1b_r1");
        eosio::check(ptbls.get(tid).phase == static_cast<uint8_t>(paradice::poker_phase::SHOWDOWN), "Iter8 1B: SHOWDOWN");

        submit_shares(tid, st, 0U, 0U, {0U, 1U, 2U, 3U}, "i8_1b_sd0");
        submit_shares(tid, st, 1U, 0U, {0U, 1U, 2U, 3U}, "i8_1b_sd1");

        eosio::test_env::mock_now_sec() += 60U;
        std::string abort_err;
        try { con.abortstalled(p1, tid, st.hid); } catch (const std::exception& e) { abort_err = e.what(); }
        eosio::check(abort_err.find("all showdown shares already submitted; call showdown") != std::string::npos,
                     "Iter8 1B: losing Seat 1 MUST NOT slash winning Button Seat 0 when all SHOWDOWN shares exist");
        eosio::check(devs.get(1ULL).status == 0U && devs.get(2ULL).status == 0U && devs.get(3ULL).status == 0U,
                     "Iter8 1B: winning Button Seat 0 device remains ACTIVE");

        con.showdown(tid, st.hid, {0U, 1U}, {48U, 49U, 0U, 1U}, {});
        con.settlehand(tid, st.hid);
        eosio::check(ptbls.get(tid).chairs[0U].stack_spx == 210000LL &&
                     ptbls.get(tid).chairs[2U].stack_spx == 90000LL &&
                     ptbls.get(tid).chairs[1U].status == 0U,
                     "Iter8 1B: winning Button Seat 0 collects pot cleanly via showdown + settlehand");
    }

    // --- Bug 1 Case 1C: V1_BLIND_ZOOM SHOWDOWN with preflop-folded Button Seat 0 and all live shares submitted ---
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 10000000LL, 75U, 50000LL, true, 30U
    );
    {
        const uint64_t tid = 3ULL;
        const auto st = deal_3seat_hand(tid, "i8_1c", 100000LL, false);
        auto [fs0, fx0] = make_fold_payload(st, 0U);
        con.playeract(p0, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_FOLD), 0LL, fs0, fx0,
                      eosio::sha256("i8_1c_f0", 8U), make_mock_r1_sig(0x11U));
        con.playeract(p1, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_ALL_IN), 0LL, {}, {},
                      eosio::sha256("i8_1c_a1", 8U), make_mock_r1_sig(0x12U));
        con.playeract(p2, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL, {}, {},
                      eosio::sha256("i8_1c_c2", 8U), make_mock_r1_sig(0x13U));
        submit_shares(tid, st, 1U, 1U, {6U, 7U, 8U}, "i8_1c_f1");
        submit_shares(tid, st, 2U, 1U, {6U, 7U, 8U}, "i8_1c_f2");
        submit_shares(tid, st, 1U, 1U, {9U}, "i8_1c_t1");
        submit_shares(tid, st, 2U, 1U, {9U}, "i8_1c_t2");
        submit_shares(tid, st, 1U, 1U, {10U}, "i8_1c_r1");
        submit_shares(tid, st, 2U, 1U, {10U}, "i8_1c_r2");
        submit_shares(tid, st, 1U, 0U, {2U, 3U, 4U, 5U}, "i8_1c_sd1");
        submit_shares(tid, st, 2U, 0U, {2U, 3U, 4U, 5U}, "i8_1c_sd2");

        eosio::test_env::mock_now_sec() += 60U;
        std::string abort_err;
        try { con.abortstalled(p1, tid, st.hid); } catch (const std::exception& e) { abort_err = e.what(); }
        eosio::check(abort_err.find("all showdown shares already submitted; call showdown") != std::string::npos,
                     "Iter8 1C: V1_BLIND_ZOOM complete SHOWDOWN abortstalled MUST revert");
        con.showdown(tid, st.hid, {1U, 2U}, {0U, 1U, 4U, 5U}, {});
        con.settlehand(tid, st.hid);
        eosio::check(ptbls.get(tid).phase == static_cast<uint8_t>(paradice::poker_phase::IDLE) &&
                     devs.get(1ULL).status == 0U && devs.get(2ULL).status == 0U && devs.get(3ULL).status == 0U,
                     "Iter8 1C: V1_BLIND_ZOOM showdown + settlehand succeeded cleanly");
    }

    // --- Bug 2 Case 2A: Fast table (action_timeout_sec=5 < reveal_timeout_sec=15), claimtimeout folds Seat 2 ---
    //     Live Seat 0 & Seat 1 submdecshare BOTH succeed; abortstalled at +6s reverts; abortstalled at +16s slashes Seat 2 ---
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 10000000LL, 75U, 50000LL, true, 5U
    );
    {
        const uint64_t tid = 4ULL;
        const auto st = deal_3seat_hand(tid, "i8_2a", 1000000LL, false);
        con.playeract(p0, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_RAISE), 20000LL, {}, {},
                      eosio::sha256("i8_2a_r0", 8U), make_mock_r1_sig(0x11U));
        con.playeract(p1, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL, {}, {},
                      eosio::sha256("i8_2a_c1", 8U), make_mock_r1_sig(0x12U));
        eosio::check(ptbls.get(tid).action_on_seat == 2U, "Iter8 2A: BB Seat 2 facing raise to act");

        eosio::test_env::mock_now_sec() += 5U;
        const uint32_t t_claim = eosio::test_env::mock_now_sec();
        con.claimtimeout(p0, tid, st.hid);
        const auto tbl_after_ct = ptbls.get(tid);
        eosio::check(tbl_after_ct.phase == static_cast<uint8_t>(paradice::poker_phase::REVEAL_FLOP) &&
                     tbl_after_ct.chairs[2U].status == 3U &&
                     tbl_after_ct.chairs[2U].fold_scalars_pending &&
                     tbl_after_ct.chairs[2U].fold_scalar_deadline.sec_since_epoch() == t_claim + 15U &&
                     tbl_after_ct.phase_deadline.sec_since_epoch() == t_claim + 15U,
                     "Iter8 2A: claimtimeout sets REVEAL_FLOP phase_deadline = now + reveal_timeout_sec (15s)");

        submit_shares(tid, st, 0U, 1U, {6U, 7U, 8U}, "i8_2a_f0");
        submit_shares(tid, st, 1U, 1U, {6U, 7U, 8U}, "i8_2a_f1");
        eosio::check(ptbls.get(tid).phase == static_cast<uint8_t>(paradice::poker_phase::REVEAL_FLOP) &&
                     dks.get(st.hid).decrypt_shares.size() == 18U,
                     "Iter8 2A: both live seats' submdecshare succeed cleanly while fold_scalars_pending=true");

        eosio::test_env::mock_now_sec() = t_claim + 6U;
        std::string early_err;
        try { con.abortstalled(p0, tid, st.hid); } catch (const std::exception& e) { early_err = e.what(); }
        eosio::check(early_err.find("cryptographic phase deadline has not expired") != std::string::npos,
                     "Iter8 2A: abortstalled at now+6s MUST revert before reveal_timeout_sec (15s)");

        eosio::test_env::mock_now_sec() = t_claim + 16U;
        con.abortstalled(p0, tid, st.hid);
        eosio::check(devs.get(3ULL).status == static_cast<uint8_t>(paradice::device_status::SLASHED) &&
                     devs.get(1ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                     devs.get(2ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                     ptbls.get(tid).chairs[0U].stack_spx == 1000000LL &&
                     ptbls.get(tid).chairs[1U].stack_spx == 1000000LL &&
                     ptbls.get(tid).chairs[2U].status == 2U,
                     "Iter8 2A: abortstalled at now+16s slashes timeout-folded Seat 2 (NOT Seat 0 or Seat 1)");
    }

    // --- Bug 2 Case 2B: Fast table where Seat 2 submits submfoldkeys AFTER Seat 0 & Seat 1 called submdecshare ---
    //     Board decrypts and advances cleanly to BETTING_FLOP! ---
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 10000000LL, 75U, 50000LL, true, 5U
    );
    {
        const uint64_t tid = 5ULL;
        const auto st = deal_3seat_hand(tid, "i8_2b", 1000000LL, false);
        con.playeract(p0, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_RAISE), 20000LL, {}, {},
                      eosio::sha256("i8_2b_r0", 8U), make_mock_r1_sig(0x11U));
        con.playeract(p1, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL, {}, {},
                      eosio::sha256("i8_2b_c1", 8U), make_mock_r1_sig(0x12U));
        eosio::test_env::mock_now_sec() += 5U;
        con.claimtimeout(p0, tid, st.hid);

        submit_shares(tid, st, 0U, 1U, {6U, 7U, 8U}, "i8_2b_f0");
        submit_shares(tid, st, 1U, 1U, {6U, 7U, 8U}, "i8_2b_f1");
        eosio::check(ptbls.get(tid).phase == static_cast<uint8_t>(paradice::poker_phase::REVEAL_FLOP),
                     "Iter8 2B: still in REVEAL_FLOP pending Seat 2 fold scalars");

        auto [fs2, fx2] = make_fold_payload(st, 2U);
        con.submfoldkeys(p2, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                         fs2, fx2, eosio::sha256("i8_2b_sfk2", 10U), make_mock_r1_sig(0x13U));
        const auto tbl_flop = ptbls.get(tid);
        const auto dk_flop  = dks.get(st.hid);
        eosio::check(tbl_flop.phase == static_cast<uint8_t>(paradice::poker_phase::BETTING_FLOP) &&
                     !tbl_flop.chairs[2U].fold_scalars_pending &&
                     ((dk_flop.folded_scalars_done_mask >> 2U) & 1U) == 1U &&
                     dk_flop.board_cards == std::vector<uint8_t>({10U, 15U, 20U}) &&
                     dk_flop.board_slots == std::vector<uint8_t>({6U, 7U, 8U}),
                     "Iter8 2B: submfoldkeys after submdecshare decrypts flop {10,15,20} and advances to BETTING_FLOP");
    }

    eosio::test_env::clear_inline_dispatcher();
}

void test_5a2_iter9_partial_fold_slots_rejected() {
    const eosio::name self  = "paradice.ixa"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name p0    = "alice.spxa"_n;
    const eosio::name p1    = "bob.spxb"_n;
    const eosio::name p2    = "carol.spxc"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin, true);
    eosio::test_env::set_auth(p0, true);
    eosio::test_env::set_auth(p1, true);
    eosio::test_env::set_auth(p2, true);

    con.initconfig(admin, tok, "qrandom.para"_n, "spxmigrate"_n, "spade.treas"_n,
                   eosio::checksum256{}, make_mock_r1_pubkey(0x01U), make_mock_r1_pubkey(0x02U));
    paradice::config_singleton cfg_tbl(self, self.value);
    auto cfg = cfg_tbl.get();
    cfg.tv_threshold_t = 2U;
    cfg_tbl.set(cfg, self);

    paradice::devices_table devs(self, self.value);
    const std::array<eosio::name, 3U> seat_owners = {p0, p1, p2};
    for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
        devs.emplace(self, [&](auto& r) {
            r.device_id = did; r.owner_account = seat_owners[did - 1ULL];
            r.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x10U + did));
            r.staked_spx = 500000000LL; r.status = 0U;
        });
    }
    paradice::chip_generators_table cgens(self, self.value);
    paradice::tickets_table tks(self, self.value);
    for (uint64_t cid = 1ULL; cid <= 2ULL; ++cid) {
        cgens.emplace(self, [&](auto& r) { r.chip_id = cid; r.owner_account = admin; r.bond_spx = 50000000LL; r.status = 0U; });
        for (uint64_t k = 0ULL; k < 25ULL; ++k) {
            tks.emplace(self, [&](auto& r) {
                r.ticket_id = (cid - 1ULL) * 30ULL + k + 1ULL; r.generator_account = admin; r.chip_id = cid;
                r.committed_at = eosio::time_point_sec(1700000000U); r.status = 0U;
            });
        }
    }

    notify.on_spx_transfer(admin, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    notify.on_spx_transfer(admin, self, eosio::asset(20000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");

    paradice::poker_tables_table ptbls(self, self.value);
    paradice::decks_table dks(self, self.value);
    const auto g_c1_pt = r255::scalarmult_base_bytes(r255::u64_to_scalar_le(5ULL).data());
    r255::ristretto_point c1_pt{};
    eosio::check(r255::ristretto255_decode_non_identity(g_c1_pt.data(), c1_pt), "Iter9: decode c1_pt");
    const std::vector<uint8_t> shuf_prf(64U, 0xABU);

    auto reset_devices = [&]() {
        for (uint64_t did = 1ULL; did <= 3ULL; ++did) {
            devs.modify(devs.find(did), self, [&](auto& r) {
                r.status = 0U; r.staked_spx = 500000000LL;
                r.locked_liability_spx = 0LL; r.pending_slash_debt_spx = 0LL; r.active_seats_count = 0U;
            });
        }
    };

    auto card_for_slot = [](uint8_t sl) -> uint8_t {
        static constexpr std::array<uint8_t, 11U> custom = {48U, 49U, 0U, 1U, 4U, 5U, 10U, 15U, 20U, 25U, 30U};
        if (sl < custom.size()) return custom[sl];
        uint8_t c = sl;
        for (uint8_t x : custom) {
            if (c == x) { c = static_cast<uint8_t>(51U - sl); break; }
        }
        return c;
    };

    struct setup_out {
        uint64_t hid = 0ULL;
        std::array<std::array<r255::bytes32, 52U>, 3U> seat_x{};
        std::array<std::array<r255::bytes32, 52U>, 3U> seat_pk{};
    };

    auto deal_3seat_hand = [&](uint64_t tid, const std::string& tag, int64_t buyin, bool is_spin) -> setup_out {
        reset_devices();
        for (uint8_t s = 0U; s < 3U; ++s) {
            notify.on_spx_transfer(seat_owners[s], self, eosio::asset(buyin, paradice::SPX_SYMBOL),
                                   "pjoin:" + std::to_string(tid) + ":" + std::to_string(s) + ":" + std::to_string(s + 1U) + ":0");
        }
        con.starthand(p0, tid);
        const uint64_t hid = ptbls.get(tid).current_hand_id;
        if (is_spin) {
            tks.modify(tks.find(dks.get(hid).qrng_ticket_ids[0U]), self, [&](auto& r) {
                r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
            });
            tks.modify(tks.find(dks.get(hid).qrng_ticket_ids[1U]), self, [&](auto& r) {
                r.status = static_cast<uint8_t>(paradice::ticket_status::REVEALED); r.revealed_qvalues = {0U};
            });
        }
        const auto cid_i9 = cfg_tbl.get().chain_id;
        const auto sig_i9 = mock_sig_by_seat(0x11U);
        const auto jpk_i9 = commit_all_shufpk_test(con, self, tid, hid, sig_i9);
        r255::ristretto_point jpk_pt{};
        eosio::check(r255::ristretto255_decode_non_identity(jpk_i9.data(), jpk_pt), "Iter9: decode jpk");
        const auto r5_sc = r255::u64_to_scalar_le(5ULL);
        const auto jmask = r255::point_scalarmult(jpk_pt, r5_sc.data());
        auto cards = dks.get(hid).encrypted_cards;
        for (uint8_t i = 0U; i < 52U; ++i) {
            std::memcpy(cards[i].data(), g_c1_pt.data(), 32U);
            const auto c2 = r255::ristretto255_encode(r255::point_add(r255::hash_card_to_ristretto255_point(card_for_slot(i)), jmask));
            std::memcpy(cards[i].data() + 32U, c2.data(), 32U);
        }
        for (uint8_t s = 0U; s < 3U; ++s) {
            const std::string ns = tag + "_sh_" + std::to_string(s);
            const auto env_s = wrap_shuf_env2_test(jpk_i9.data(), make_shuf_ctx_49b_test(cid_i9, tid, hid, s), shuf_prf);
            con.submshuffle(seat_owners[s], tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                            cards, env_s, eosio::sha256(ns.c_str(), static_cast<uint32_t>(ns.size())),
                            make_mock_r1_sig(static_cast<uint8_t>(0x11U + s)));
        }

        setup_out out{};
        out.hid = hid;
        for (uint8_t s = 0U; s < 3U; ++s) {
            for (uint8_t i = 0U; i < 52U; ++i) {
                uint8_t seed_b[3U] = {static_cast<uint8_t>(tid), s, i};
                out.seat_x[s][i]  = r255::hash_to_scalar("I9_X", 4U, seed_b, 3U, true);
                out.seat_pk[s][i] = r255::scalarmult_base_bytes(out.seat_x[s][i].data());
            }
            const auto rkb = build_rekey_batch_test(cid_i9, self, tid, hid, s, dks.get(hid).encrypted_cards,
                                                    [&](uint8_t sl) { return out.seat_x[s][sl]; });
            const std::string nr = tag + "_rk_" + std::to_string(s);
            con.rekeyslots(seat_owners[s], tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                           rkb.pks, rkb.offs, rkb.hash, rkb.batch,
                           eosio::sha256(nr.c_str(), static_cast<uint32_t>(nr.size())),
                           make_mock_r1_sig(static_cast<uint8_t>(0x11U + s)));
        }
        const std::string np = tag + "_phc";
        con.postholecom(tid, hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                        {0U, 1U, 2U, 3U, 4U, 5U},
                        eosio::sha256(np.c_str(), static_cast<uint32_t>(np.size())), make_mock_r1_sig(0x11U));
        submit_all_peer_hole_shares_test(con, self, tid, hid, [&](uint8_t s, uint8_t sl) { return out.seat_x[s][sl]; }, sig_i9, tag);
        return out;
    };

    auto submit_shares = [&](uint64_t tid, const setup_out& st, uint8_t s, uint8_t target_type,
                             const std::vector<uint8_t>& slots, const std::string& ntag) {
        const auto cid_i9 = cfg_tbl.get().chain_id;
        const auto& cur_dk = dks.get(st.hid);
        std::vector<std::vector<uint8_t>> shs, prfs;
        for (uint8_t sl : slots) {
            const auto sp = build_decshare_test(cid_i9, self, tid, st.hid, s, sl, st.seat_x[s][sl], cur_dk.encrypted_cards[sl].data());
            shs.push_back(sp.first);
            prfs.push_back(sp.second);
        }
        con.submdecshare(seat_owners[s], tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                         target_type, slots, shs, prfs, false,
                         eosio::sha256(ntag.c_str(), static_cast<uint32_t>(ntag.size())),
                         make_mock_r1_sig(static_cast<uint8_t>(0x11U + s)));
    };
    (void)c1_pt;

    auto make_fold_payload = [&](const setup_out& st, uint8_t s) {
        std::vector<uint8_t> slots;
        std::vector<std::vector<uint8_t>> scalars;
        for (uint8_t i = 6U; i < 52U; ++i) {
            slots.push_back(i);
            scalars.emplace_back(st.seat_x[s][i].begin(), st.seat_x[s][i].end());
        }
        return std::make_pair(slots, scalars);
    };

    // Case 1A: Partial submfoldkeys ({11U} only) reverts -> fold_scalars_pending stays true -> abortstalled slashes Seat 2 ONLY
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 10000000LL, 75U, 50000LL, true, 5U
    );
    {
        const uint64_t tid = 1ULL;
        const auto st = deal_3seat_hand(tid, "i9_1a", 1000000LL, false);
        con.playeract(p0, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_RAISE), 20000LL, {}, {},
                      eosio::sha256("i9_1a_r0", 8U), make_mock_r1_sig(0x11U));
        con.playeract(p1, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL, {}, {},
                      eosio::sha256("i9_1a_c1", 8U), make_mock_r1_sig(0x12U));
        eosio::test_env::mock_now_sec() += 5U;
        const uint32_t t_claim = eosio::test_env::mock_now_sec();
        con.claimtimeout(p0, tid, st.hid);

        std::vector<uint8_t> sc_11(st.seat_x[2U][11U].begin(), st.seat_x[2U][11U].end());
        std::string partial_err;
        try {
            con.submfoldkeys(p2, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                             {11U}, {sc_11}, eosio::sha256("i9_1a_p", 7U), make_mock_r1_sig(0x13U));
        } catch (const std::exception& e) {
            partial_err = e.what();
        }
        eosio::check(partial_err.find("must reveal all undealt fold scalars") != std::string::npos,
                     "Iter9 1A: partial submfoldkeys ({11U} only) MUST revert");
        eosio::check(ptbls.get(tid).chairs[2U].fold_scalars_pending &&
                     ((dks.get(st.hid).folded_scalars_done_mask >> 2U) & 1U) == 0U,
                     "Iter9 1A: fold_scalars_pending remains true after rejected partial submfoldkeys");

        // Bogus scalar in submfoldkeys MUST also revert upfront
        auto [fs_bad, fx_bad] = make_fold_payload(st, 2U);
        fx_bad[0U].assign(st.seat_x[0U][6U].begin(), st.seat_x[0U][6U].end());
        std::string bad_sk_err;
        try {
            con.submfoldkeys(p2, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                             fs_bad, fx_bad, eosio::sha256("i9_1a_bad", 9U), make_mock_r1_sig(0x13U));
        } catch (const std::exception& e) {
            bad_sk_err = e.what();
        }
        eosio::check(bad_sk_err.find("fold scalar does not match committed slot_pubkey_32b") != std::string::npos,
                     "Iter9 1A: bogus scalar in submfoldkeys MUST revert");

        submit_shares(tid, st, 0U, 1U, {6U, 7U, 8U}, "i9_1a_f0");
        submit_shares(tid, st, 1U, 1U, {6U, 7U, 8U}, "i9_1a_f1");
        eosio::test_env::mock_now_sec() = t_claim + 16U;
        con.abortstalled(p0, tid, st.hid);
        eosio::check(devs.get(3ULL).status == static_cast<uint8_t>(paradice::device_status::SLASHED) &&
                     devs.get(1ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                     devs.get(2ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE),
                     "Iter9 1A: abortstalled slashes Seat 2 (dev 3) cleanly while Seat 0 & Seat 1 stay ACTIVE");
    }

    // Case 1B: Partial submfoldkeys rejected, then full {6..51} submfoldkeys succeeds & decrypts flop cleanly
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 10000000LL, 75U, 50000LL, true, 5U
    );
    {
        const uint64_t tid = 2ULL;
        const auto st = deal_3seat_hand(tid, "i9_1b", 1000000LL, false);
        con.playeract(p0, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_RAISE), 20000LL, {}, {},
                      eosio::sha256("i9_1b_r0", 8U), make_mock_r1_sig(0x11U));
        con.playeract(p1, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL, {}, {},
                      eosio::sha256("i9_1b_c1", 8U), make_mock_r1_sig(0x12U));
        eosio::test_env::mock_now_sec() += 5U;
        con.claimtimeout(p0, tid, st.hid);

        submit_shares(tid, st, 0U, 1U, {6U, 7U, 8U}, "i9_1b_f0");
        submit_shares(tid, st, 1U, 1U, {6U, 7U, 8U}, "i9_1b_f1");

        std::vector<uint8_t> sc_11(st.seat_x[2U][11U].begin(), st.seat_x[2U][11U].end());
        std::string partial_err;
        try {
            con.submfoldkeys(p2, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                             {11U}, {sc_11}, eosio::sha256("i9_1b_p", 7U), make_mock_r1_sig(0x13U));
        } catch (const std::exception& e) {
            partial_err = e.what();
        }
        eosio::check(partial_err.find("must reveal all undealt fold scalars") != std::string::npos,
                     "Iter9 1B: partial submfoldkeys reverts before full submit");

        auto [fs2, fx2] = make_fold_payload(st, 2U);
        con.submfoldkeys(p2, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                         fs2, fx2, eosio::sha256("i9_1b_full", 10U), make_mock_r1_sig(0x13U));
        eosio::check(ptbls.get(tid).phase == static_cast<uint8_t>(paradice::poker_phase::BETTING_FLOP) &&
                     !ptbls.get(tid).chairs[2U].fold_scalars_pending &&
                     dks.get(st.hid).board_cards == std::vector<uint8_t>({10U, 15U, 20U}),
                     "Iter9 1B: full {6..51} submfoldkeys succeeds and decrypts flop {10,15,20}");
    }

    // Case 2: Partial ACT_FOLD ({11U} only) reverts -> full {6..51} ACT_FOLD succeeds cleanly
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    {
        const uint64_t tid = 3ULL;
        const auto st = deal_3seat_hand(tid, "i9_2", 100000LL, true);
        std::vector<uint8_t> sc_11(st.seat_x[0U][11U].begin(), st.seat_x[0U][11U].end());
        std::string partial_fold_err;
        try {
            con.playeract(p0, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                          static_cast<uint8_t>(paradice::action_type_enum::ACT_FOLD), 0LL, {11U}, {sc_11},
                          eosio::sha256("i9_2_p", 6U), make_mock_r1_sig(0x11U));
        } catch (const std::exception& e) {
            partial_fold_err = e.what();
        }
        eosio::check(partial_fold_err.find("must reveal all undealt fold scalars") != std::string::npos,
                     "Iter9 2: partial ACT_FOLD ({11U} only) MUST revert");
        eosio::check(ptbls.get(tid).chairs[0U].status == 1U && ptbls.get(tid).action_on_seat == 0U,
                     "Iter9 2: Seat 0 remains ACTIVE to act after rejected partial ACT_FOLD");

        auto [fs0, fx0] = make_fold_payload(st, 0U);
        con.playeract(p0, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_FOLD), 0LL, fs0, fx0,
                      eosio::sha256("i9_2_full", 9U), make_mock_r1_sig(0x11U));
        con.playeract(p1, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_ALL_IN), 0LL, {}, {},
                      eosio::sha256("i9_2_a1", 7U), make_mock_r1_sig(0x12U));
        con.playeract(p2, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL, {}, {},
                      eosio::sha256("i9_2_c2", 7U), make_mock_r1_sig(0x13U));
        submit_shares(tid, st, 1U, 1U, {6U, 7U, 8U}, "i9_2_f1");
        submit_shares(tid, st, 2U, 1U, {6U, 7U, 8U}, "i9_2_f2");
        eosio::check(ptbls.get(tid).phase == static_cast<uint8_t>(paradice::poker_phase::REVEAL_TURN) &&
                     dks.get(st.hid).board_cards == std::vector<uint8_t>({10U, 15U, 20U}),
                     "Iter9 2: full {6..51} ACT_FOLD + live submdecshare decrypts flop cleanly");
    }

    // Case 3 (Defense-in-Depth): Bogus canonical scalar via ACT_FOLD is caught by abortstalled & slashes dishonest Seat 0 (NOT Seat 1/2)
    con.createptable(
        admin, static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO),
        static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
        eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 100000LL, 100U, 50000LL, false, 30U
    );
    {
        const uint64_t tid = 4ULL;
        const auto st = deal_3seat_hand(tid, "i9_3", 100000LL, true);
        auto [fs0, fx0] = make_fold_payload(st, 0U);
        auto fx0_bad = fx0;
        fx0_bad[0U].assign(st.seat_x[1U][6U].begin(), st.seat_x[1U][6U].end()); // mismatch slot 6 pubkey
        // PARA-13: playeract(ACT_FOLD) synchronously rejects mismatched scalar upfront!
        std::string sync_fold_err;
        try {
            con.playeract(p0, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                          static_cast<uint8_t>(paradice::action_type_enum::ACT_FOLD), 0LL, fs0, fx0_bad,
                          eosio::sha256("i9_3_badf", 9U), make_mock_r1_sig(0x11U));
        } catch (const std::exception& e) {
            sync_fold_err = e.what();
        }
        eosio::check(sync_fold_err.find("ACT_FOLD scalar does not match committed slot_pubkey_32b") != std::string::npos,
                     "PARA-13: ACT_FOLD must synchronously reject scalar mismatching slot_pubkey_32b");

        // Fold validly, then corrupt slotpks[0, 6] in state to also test defense-in-depth abortstalled attribution
        con.playeract(p0, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_FOLD), 0LL, fs0, fx0,
                      eosio::sha256("i9_3_okf", 8U), make_mock_r1_sig(0x11U));
        {
            paradice::slot_pks_table spks_corrupt(self, st.hid);
            spks_corrupt.modify(spks_corrupt.find(6ULL), self, [&](auto& r) {
                r.revealed_scalar_32b.assign(st.seat_x[1U][6U].begin(), st.seat_x[1U][6U].end());
            });
        }
        con.playeract(p1, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_ALL_IN), 0LL, {}, {},
                      eosio::sha256("i9_3_a1", 7U), make_mock_r1_sig(0x12U));
        con.playeract(p2, tid, st.hid, ptbls.get(tid).state_seq + 1U, ptbls.get(tid).prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL, {}, {},
                      eosio::sha256("i9_3_c2", 7U), make_mock_r1_sig(0x13U));
        submit_shares(tid, st, 1U, 1U, {6U, 7U, 8U}, "i9_3_f1");
        std::string dec_err;
        try {
            submit_shares(tid, st, 2U, 1U, {6U, 7U, 8U}, "i9_3_f2");
        } catch (const std::exception& e) {
            dec_err = e.what();
        }
        eosio::check(dec_err.find("did not match a canonical card") != std::string::npos,
                     "Iter9 3: bogus ACT_FOLD scalar breaks card match");
        eosio::test_env::mock_now_sec() += 40U;
        con.abortstalled(p2, tid, st.hid);
        eosio::check(devs.get(1ULL).status == static_cast<uint8_t>(paradice::device_status::SLASHED) &&
                     devs.get(2ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                     devs.get(3ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE),
                     "Iter9 3: abortstalled defense-in-depth slashes dishonest Seat 0 (dev 1), NOT innocent Seat 1 or Seat 2");
    }

    eosio::test_env::clear_inline_dispatcher();
}

void test_5a3_sc_crit_03b_and_sc_high_04_paradice() {
    auto expect_throws_chk = [&](auto&& fn, const char* msg) {
        bool threw = false;
        try {
            fn();
        } catch (const std::exception&) {
            threw = true;
        }
        eosio::check(threw, msg);
    };

    const eosio::name self       = "paradice.5a3"_n;
    const eosio::name admin_acct = "spade.admin"_n;
    const eosio::name tok        = "eosio.token"_n;
    const eosio::name frost_acct = "spade.l1g"_n;
    const eosio::name spoof_acct = "alice.spade"_n;
    const eosio::name chip_acct  = "chipgen.5a3"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, tok);

    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700000000U;
    eosio::test_env::set_auth(self, true);
    eosio::test_env::set_auth(admin_acct, true);

    con.initconfig(
        admin_acct, tok, "qrandom.para"_n, "spade.migr"_n, "spade.treas"_n,
        eosio::checksum256{}, make_mock_r1_pubkey(0x10U), make_mock_r1_pubkey(0x11U)
    );

    // 1. [SC-CRIT-03b] Spoofed sender for "l1guardian 50% slash jackpot" MUST revert
    expect_throws_chk([&]() {
        notify.on_spx_transfer(spoof_acct, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "l1guardian 50% slash jackpot");
    }, "[SC-CRIT-03b] spoofed sender must be rejected for l1guardian 50% slash jackpot");

    // Legitimate spade.frost transfer credits jackpotpool["paradice1s"] cleanly
    notify.on_spx_transfer(frost_acct, self, eosio::asset(250000LL, paradice::SPX_SYMBOL), "l1guardian 50% slash jackpot");
    paradice::jackpot_pool_table jpools(self, self.value);
    const auto& jp = jpools.get("paradice1s"_n.value);
    eosio::check(jp.balance_spx == 250000LL && jp.slash_inflow_spx == 250000LL,
                 "[SC-CRIT-03b] spade.frost 50% slash jackpot must credit jackpotpool");

    // 2. [SC-HIGH-04] paradice::revealticket forbids AVAILABLE, requires COMMITTED; drawjackpot requires settled assigned ticket
    paradice::chip_generators_table cgens(self, self.value);
    cgens.emplace(self, [&](auto& row) {
        row.chip_id       = 1ULL;
        row.owner_account = chip_acct;
        row.device_pubkey = make_mock_r1_pubkey(0x21U);
        row.bond_spx      = 2000000000LL;
        row.status        = 0U;
    });

    const r255::bytes32 seed_1 = r255::u64_to_scalar_le(90001ULL);
    const r255::bytes32 seed_2 = r255::u64_to_scalar_le(90002ULL);
    const eosio::checksum256 c0_1(r255::scalarmult_base_bytes(seed_1.data()));
    const eosio::checksum256 c0_2(r255::scalarmult_base_bytes(seed_2.data()));

    paradice::tickets_table tks(self, self.value);
    tks.emplace(self, [&](auto& row) {
        row.ticket_id         = 1ULL;
        row.generator_account = chip_acct;
        row.chip_id           = 1ULL;
        row.seq_num           = 1ULL;
        row.commit_hash       = make_ticket_commit_v2_test(1ULL, 1ULL, c0_1);
        row.vss_commitments   = {c0_1, c0_1};
        row.committed_at      = eosio::time_point_sec(1700000000U);
        row.status            = static_cast<uint8_t>(paradice::ticket_status::AVAILABLE);
    });
    tks.emplace(self, [&](auto& row) {
        row.ticket_id         = 2ULL;
        row.generator_account = chip_acct;
        row.chip_id           = 1ULL;
        row.seq_num           = 2ULL;
        row.commit_hash       = make_ticket_commit_v2_test(1ULL, 2ULL, c0_2);
        row.vss_commitments   = {c0_2, c0_2};
        row.committed_at      = eosio::time_point_sec(1700000000U);
        row.assigned_round_id = 1ULL;
        row.status            = static_cast<uint8_t>(paradice::ticket_status::COMMITTED);
    });
    // Unassigned REVEALED ticket #3 (should be rejected by drawjackpot)
    tks.emplace(self, [&](auto& row) {
        row.ticket_id         = 3ULL;
        row.generator_account = chip_acct;
        row.chip_id           = 1ULL;
        row.seq_num           = 3ULL;
        row.revealed_qvalues  = {1U, 2U, 3U, 4U, 5U};
        row.committed_at      = eosio::time_point_sec(1700000000U);
        row.status            = static_cast<uint8_t>(paradice::ticket_status::REVEALED);
    });

    eosio::test_env::set_auth(chip_acct, true);
    expect_throws_chk([&]() {
        con.revealticket(chip_acct, 1ULL, std::vector<uint8_t>(seed_1.begin(), seed_1.end()));
    }, "[SC-HIGH-04] revealticket on AVAILABLE ticket must revert");

    // Seed dice round 1 in LOCKED_AWAITING_REVEAL
    paradice::dice_rounds_table rounds(self, self.value);
    rounds.emplace(self, [&](auto& row) {
        row.round_id = 1ULL;
        row.status   = static_cast<uint8_t>(paradice::round_status::LOCKED_AWAITING_REVEAL);
    });

    // Reveal COMMITTED ticket #2
    con.revealticket(chip_acct, 2ULL, std::vector<uint8_t>(seed_2.begin(), seed_2.end()));

    // drawjackpot rejects unassigned ticket #3
    expect_throws_chk([&]() {
        con.drawjackpot("paradice1s"_n, 3ULL);
    }, "[SC-HIGH-04] drawjackpot must reject unassigned ticket");

    // drawjackpot rejects ticket #2 while assigned dice round #1 is unsettled
    expect_throws_chk([&]() {
        con.drawjackpot("paradice1s"_n, 2ULL);
    }, "[SC-HIGH-04] drawjackpot must reject ticket bound to unsettled round");

    // Mark round #1 RESOLVED -> drawjackpot succeeds once, then rejects replay on same ticket
    rounds.modify(rounds.find(1ULL), self, [&](auto& row) {
        row.status = static_cast<uint8_t>(paradice::round_status::RESOLVED);
    });
    con.drawjackpot("paradice1s"_n, 2ULL);
    eosio::check(tks.get(2ULL).jackpot_drawn, "[SC-HIGH-04] jackpot_drawn flag must be set");
    expect_throws_chk([&]() {
        con.drawjackpot("paradice1s"_n, 2ULL);
    }, "[SC-HIGH-04] drawjackpot must reject double-draw on same ticket");
}

void test_5a4_sc_med_01_02_04_paradice_hardening() {
    auto expect_throws_chk = [&](auto&& fn, const char* msg) {
        bool threw = false;
        try {
            fn();
        } catch (const std::exception&) {
            threw = true;
        }
        eosio::check(threw, msg);
    };

    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700600000U;

    const eosio::name self   = "parad.med5a4"_n;
    const eosio::name admin  = "spade.admin"_n;
    const eosio::name spx    = "eosio.token"_n;
    const eosio::name qrng   = "qrng.sp8de"_n;
    const eosio::name mig    = "migrate.sp8"_n;
    const eosio::name treas  = "spade.treas"_n;
    const eosio::name l1g    = "l1guard.sp8"_n;
    const eosio::name lp     = "backer.a"_n;
    const eosio::name bet_f  = "bettor.for"_n;
    const eosio::name bet_a  = "bettor.ag"_n;
    const eosio::name bad    = "attacker.a"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, spx);

    // [SC-MED-04] One-shot initconfig
    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, spx, qrng, mig, treas, eosio::sha256("med_chain", 9U),
                   make_mock_r1_pubkey(0xA1U), make_mock_r1_pubkey(0xA2U));
    expect_throws_chk([&]() {
        con.initconfig(admin, spx, qrng, mig, treas, eosio::sha256("med_chain", 9U),
                       make_mock_r1_pubkey(0xA1U), make_mock_r1_pubkey(0xA2U));
    }, "[SC-MED-04] double initconfig must revert");

    // [SC-MED-04] Immediate setpause emergency toggle works; direct setters revert
    con.setpause(true);
    {
        paradice::config_singleton cfg_tbl(self, self.value);
        eosio::check(cfg_tbl.get().paused, "[SC-MED-04] setpause(true) must apply immediately");
    }
    con.setpause(false);

    expect_throws_chk([&]() { con.setl1guard(l1g); }, "[SC-MED-04] direct setl1guard must revert");
    expect_throws_chk([&]() {
        con.setcapubkey(make_mock_r1_pubkey(0xB1U), make_mock_r1_pubkey(0xB2U));
    }, "[SC-MED-04] direct setcapubkey must revert");
    expect_throws_chk([&]() {
        con.setprotcfg(80U, 5000U, 3000U, 2000U, 10U, 5U, 1500U, 60U, 5U, 15U);
    }, "[SC-MED-04] direct setprotcfg must revert");
    expect_throws_chk([&]() {
        con.setpoolcfg("odds.amm"_n, 100U, 1000U, 0U);
    }, "[SC-MED-04] direct setpoolcfg must revert");

    // [SC-MED-04] Queue < 48h reverts; queue 48h -> pre-unlock execgov reverts -> cancelgov -> re-queue -> advance 48h -> execgov succeeds
    expect_throws_chk([&]() {
        con.queuel1guard(admin, l1g, paradice::MIN_ADMIN_TIMELOCK_SEC - 1U);
    }, "[SC-MED-04] queuel1guard < 48h must revert");

    con.queuel1guard(admin, l1g, paradice::MIN_ADMIN_TIMELOCK_SEC);
    {
        paradice::pendinggov_singleton pg_tbl(self, self.value);
        const uint64_t pid = pg_tbl.get().pending_id;
        expect_throws_chk([&]() { con.execgov(admin, pid); }, "[SC-MED-04] pre-unlock execgov must revert");
        con.cancelgov(admin, pid);
        eosio::check(!pg_tbl.exists(), "[SC-MED-04] cancelgov must clear pending proposal");
    }
    con.queuel1guard(admin, l1g, paradice::MIN_ADMIN_TIMELOCK_SEC);
    {
        paradice::pendinggov_singleton pg_tbl(self, self.value);
        const uint64_t pid = pg_tbl.get().pending_id;
        eosio::test_env::mock_now_sec() += paradice::MIN_ADMIN_TIMELOCK_SEC;
        con.execgov(admin, pid);
        paradice::config_singleton cfg_tbl(self, self.value);
        eosio::check(cfg_tbl.get().l1guardian_account == l1g, "[SC-MED-04] execgov must update l1guardian_account");
    }

    // Seed odds.amm and rake.lp
    eosio::test_env::set_auth(lp, true);
    notify.on_spx_transfer(lp, self, eosio::asset(paradice::MIN_GENESIS_LP_SPX * 10LL, paradice::SPX_SYMBOL), "lp_deposit:odds.amm");
    notify.on_spx_transfer(lp, self, eosio::asset(paradice::MIN_GENESIS_LP_SPX, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");

    // [SC-MED-02] < 1.0000 SPX floors on LP/betamm/dice/min_buyin_spx; P2P bet: still allows 0.0001 SPX!
    expect_throws_chk([&]() {
        notify.on_spx_transfer(lp, self, eosio::asset(9999LL, paradice::SPX_SYMBOL), "lp_deposit:odds.amm");
    }, "[SC-MED-02] lp_deposit < 1.0000 SPX must revert");
    expect_throws_chk([&]() {
        con.createptable(lp, static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM), 1U, eosio::checksum256{},
                         6U, 100LL, 200LL, 9999LL, 200000LL, 50U, 1000LL, true, 15U);
    }, "[SC-MED-02] createptable min_buyin_spx < 1.0000 SPX must revert");

    // Create prediction market & test [SC-MED-01] byvaultstat + multi-batch settlemarket + [SC-MED-02] P2P < 1 SPX preservation + prunebooks
    eosio::test_env::set_auth(admin, true);
    con.createmarket(admin, static_cast<uint8_t>(paradice::market_target::SPIN_JACKPOT), 1ULL, 1ULL, 0ULL,
                     "odds.amm"_n, 1000000LL, 1000000LL, 100U, 0U, eosio::time_point_sec(1700900000U));
    expect_throws_chk([&]() {
        notify.on_spx_transfer(bet_f, self, eosio::asset(9999LL, paradice::SPX_SYMBOL), "betamm:1:0:10001");
    }, "[SC-MED-02] betamm < 1.0000 SPX must revert");

    // P2P 0.0001 SPX + matched multi-order batches (>= 3 orders so max_orders=2 takes 2 batches!)
    notify.on_spx_transfer(bet_f, self, eosio::asset(1LL, paradice::SPX_SYMBOL), "bet:1:0:20000");       // 0.0001 SPX must succeed!
    notify.on_spx_transfer(bet_a, self, eosio::asset(1LL, paradice::SPX_SYMBOL), "bet:1:1:20000");       // matches order 1
    notify.on_spx_transfer(bet_f, self, eosio::asset(10000LL, paradice::SPX_SYMBOL), "bet:1:0:20000");   // order 3
    notify.on_spx_transfer(bet_a, self, eosio::asset(10000LL, paradice::SPX_SYMBOL), "bet:1:1:20000");   // matches order 3

    // Verify byvaultstat secondary index works
    {
        paradice::bet_books_table books(self, self.value);
        auto by_vs = books.get_index<"byvaultstat"_n>();
        eosio::check(by_vs.find(0ULL) != by_vs.end(), "[SC-MED-01] byvaultstat secondary index lookup failed");
    }

    size_t settled_events = 0U;
    eosio::test_env::set_inline_dispatcher([&](const eosio::test_env::dispatched_action& a) {
        if (a.act_name == "evbetsettled"_n) ++settled_events;
    });

    // Batch 1 (max_orders=2): transitions OPEN_MATCHING -> SETTLING, 2 orders remain, 0 evbetsettled
    eosio::test_env::mock_now_sec() = 1700900001U;
    con.settlemarket(1ULL, 0U, 2U);
    {
        paradice::bet_books_table books(self, self.value);
        eosio::check(books.get(1ULL).status == static_cast<uint8_t>(paradice::market_status::SETTLING),
                     "[SC-MED-01] settlemarket batch 1 must enter SETTLING state");
        eosio::check(settled_events == 0U, "[SC-MED-01] evbetsettled must not fire before final batch");
    }
    // Batch 2 (max_orders=2): completes SETTLING -> SETTLED, emits evbetsettled once!
    con.settlemarket(1ULL, 0U, 2U);
    {
        paradice::bet_books_table books(self, self.value);
        eosio::check(books.get(1ULL).status == static_cast<uint8_t>(paradice::market_status::SETTLED),
                     "[SC-MED-01] settlemarket batch 2 must finalize to SETTLED");
        eosio::check(settled_events == 1U, "[SC-MED-01] evbetsettled must emit once upon completion");
    }
    eosio::test_env::clear_inline_dispatcher();

    // [SC-MED-02] Bounded prunebooks cleans up settled betbooks row with caller auth
    eosio::test_env::set_auth(bad, true);
    con.prunebooks(bad, 10U);
    {
        paradice::bet_books_table books(self, self.value);
        eosio::check(books.find(1ULL) == books.end(), "[SC-MED-02] prunebooks must erase settled market row");
    }
}

void test_5a4_iter2_prune_and_secondary_indices() {
    struct synth_guard {
        bool prev;
        synth_guard() : prev(eosio::test_env::allow_synthetic_sig_recovery()) {
            eosio::test_env::set_allow_synthetic_sig_recovery(false);
        }
        ~synth_guard() { eosio::test_env::set_allow_synthetic_sig_recovery(prev); }
    } guard;
    eosio::check(!eosio::test_env::allow_synthetic_sig_recovery(), "synthetic sig recovery must be off");

    auto expect_throws_chk = [&](auto&& fn, const char* msg) {
        bool threw = false;
        try {
            fn();
        } catch (const std::exception&) {
            threw = true;
        }
        eosio::check(threw, msg);
    };

    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::mock_now_sec() = 1700800000U;

    const eosio::name self  = "parad.i2test"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name spx   = "eosio.token"_n;
    const eosio::name qrng  = "qrandom.para"_n;
    const eosio::name mig   = "spade.migr"_n;
    const eosio::name treas = "spade.treas"_n;
    const eosio::name lp    = "backer.i2a"_n;
    const eosio::name p0    = "alice.i2a"_n;
    const eosio::name p1    = "bob.i2a"_n;
    const eosio::name g1    = "chipgen.i2a1"_n;
    const eosio::name g2    = "chipgen.i2a2"_n;
    const eosio::name g3    = "chipgen.i2a3"_n;
    const eosio::name bad   = "pruner.i2a"_n;
    const eosio::checksum256 chain_id = eosio::sha256("paradice-i2-chain", 17U);

    const char* ca_lbl = "i2-protocol-ca";
    const eosio::public_key ca_pk = eosio::test_crypto::derive_pubkey_from_label(1U, ca_lbl, std::strlen(ca_lbl));

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify(self, spx);

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, spx, qrng, mig, treas, chain_id, ca_pk, make_mock_r1_pubkey(0xA2U));
    {
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.tv_threshold_t    = 3U;
        cfg.ticket_ack_quorum = 1U;
        cfg_tbl.set(cfg, self);
    }

    auto make_cert = [&](uint32_t serial, const std::array<uint8_t, 64>& raw64) {
        std::vector<uint8_t> c(72U, 0U);
        c[2U] = 1U;
        c[3U] = 1U;
        write_le32_test(c.data() + 4U, serial);
        std::memcpy(c.data() + 8U, raw64.data(), 64U);
        return c;
    };

    // 1. Multi-row secondary index checks: devices (byowner, bypubkey, byserial) & chip_generators (byowner, byserial)
    std::array<uint8_t, 64> d1_raw{}, d2_raw{}, c1_raw{}, c2_raw{}, c3_raw{};
    const eosio::public_key d1_pk = eosio::test_crypto::derive_pubkey_from_label(1U, "i2-dev1", 7U, &d1_raw);
    const eosio::public_key d2_pk = eosio::test_crypto::derive_pubkey_from_label(1U, "i2-dev2", 7U, &d2_raw);
    const eosio::public_key c1_pk = eosio::test_crypto::derive_pubkey_from_label(1U, "i2-chip1", 8U, &c1_raw);
    const eosio::public_key c2_pk = eosio::test_crypto::derive_pubkey_from_label(1U, "i2-chip2", 8U, &c2_raw);
    const eosio::public_key c3_pk = eosio::test_crypto::derive_pubkey_from_label(1U, "i2-chip3", 8U, &c3_raw);

    eosio::test_env::set_auth(p0, true);
    const auto d1_cert = make_cert(11001U, d1_raw);
    con.regdevice(p0, d1_pk, 11001U, d1_cert,
                  eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl),
                      r255::compute_hbbi_hw_cert_digest_v2(chain_id, self, p0, d1_cert), true),
                  make_dev_pop_sig("i2-dev1", chain_id, self, p0, 11001U, d1_pk));
    eosio::test_env::set_auth(p1, true);
    const auto d2_cert = make_cert(11002U, d2_raw);
    // Duplicate pubkey or duplicate serial rejected
    expect_throws_chk([&]() {
        const auto d_dup_pk = make_cert(11009U, d1_raw);
        con.regdevice(p1, d1_pk, 11009U, d_dup_pk,
                      eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl),
                          r255::compute_hbbi_hw_cert_digest_v2(chain_id, self, p1, d_dup_pk), true),
                      make_dev_pop_sig("i2-dev1", chain_id, self, p1, 11009U, d1_pk));
    }, "[SC-MED-01] duplicate device_pubkey via bypubkey must revert");
    expect_throws_chk([&]() {
        const auto d_dup_ser = make_cert(11001U, d2_raw);
        con.regdevice(p1, d2_pk, 11001U, d_dup_ser,
                      eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl),
                          r255::compute_hbbi_hw_cert_digest_v2(chain_id, self, p1, d_dup_ser), true),
                      make_dev_pop_sig("i2-dev2", chain_id, self, p1, 11001U, d2_pk));
    }, "[SC-MED-01] duplicate device_serial via byserial must revert");
    con.regdevice(p1, d2_pk, 11002U, d2_cert,
                  eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl),
                      r255::compute_hbbi_hw_cert_digest_v2(chain_id, self, p1, d2_cert), true),
                  make_dev_pop_sig("i2-dev2", chain_id, self, p1, 11002U, d2_pk));

    {
        paradice::devices_table devs(self, self.value);
        auto by_own = devs.get_index<"byowner"_n>();
        auto by_pk  = devs.get_index<"bypubkey"_n>();
        auto by_ser = devs.get_index<"byserial"_n>();
        eosio::check(by_own.find(p0.value)->device_id == 1ULL && by_own.find(p1.value)->device_id == 2ULL, "devices byowner failed");
        eosio::check(by_pk.find(paradice::pubkey_to_index_key(d1_pk))->device_id == 1ULL &&
                     by_pk.find(paradice::pubkey_to_index_key(d2_pk))->device_id == 2ULL, "devices bypubkey failed");
        eosio::check(by_ser.find(11001ULL)->device_id == 1ULL && by_ser.find(11002ULL)->device_id == 2ULL, "devices byserial failed");
    }

    notify.on_spx_transfer(p0, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "dev_stake:1");
    notify.on_spx_transfer(p1, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "dev_stake:2");

    auto reg_and_activate_chip = [&](eosio::name acct, uint32_t serial, const eosio::public_key& pk,
                                     const std::array<uint8_t, 64>& raw64, uint64_t expected_cid) {
        eosio::test_env::set_auth(acct, true);
        const auto cert = make_cert(serial, raw64);
        con.regchipgen(acct, pk, serial, cert,
                       eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl),
                           r255::compute_hbbi_hw_cert_digest_v2(chain_id, self, acct, cert), true));
        paradice::chip_generators_table cgens(self, self.value);
        cgens.modify(cgens.find(expected_cid), self, [&](auto& row) {
            row.bond_spx = 2000000000LL;
            row.status   = 0U;
        });
    };
    reg_and_activate_chip(g1, 21001U, c1_pk, c1_raw, 1ULL);
    reg_and_activate_chip(g2, 21002U, c2_pk, c2_raw, 2ULL);
    expect_throws_chk([&]() {
        eosio::test_env::set_auth(g3, true);
        const auto bad_cert = make_cert(21001U, c3_raw);
        con.regchipgen(g3, c3_pk, 21001U, bad_cert,
                       eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl),
                           r255::compute_hbbi_hw_cert_digest_v2(chain_id, self, g3, bad_cert), true));
    }, "[SC-MED-01] duplicate chip serial via byserial must revert");
    reg_and_activate_chip(g3, 21003U, c3_pk, c3_raw, 3ULL);
    {
        paradice::chip_generators_table cgens(self, self.value);
        auto by_own = cgens.get_index<"byowner"_n>();
        auto by_ser = cgens.get_index<"byserial"_n>();
        eosio::check(by_own.find(g1.value)->chip_id == 1ULL && by_own.find(g3.value)->chip_id == 3ULL, "chipgens byowner failed");
        eosio::check(by_ser.find(21001ULL)->chip_id == 1ULL && by_ser.find(21003ULL)->chip_id == 3ULL, "chipgens byserial failed");
    }

    // Seed dice.lp, rake.lp, spin.lp & jackpotpool
    eosio::test_env::set_auth(lp, true);
    notify.on_spx_transfer(lp, self, eosio::asset(paradice::MIN_GENESIS_LP_SPX * 1000LL, paradice::SPX_SYMBOL), "lp_deposit:dice.lp");
    notify.on_spx_transfer(lp, self, eosio::asset(paradice::MIN_GENESIS_LP_SPX * 10LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");
    notify.on_spx_transfer(lp, self, eosio::asset(paradice::MIN_GENESIS_LP_SPX * 10LL, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    notify.on_spx_transfer("spade.l1g"_n, self, eosio::asset(250000LL, paradice::SPX_SYMBOL), "l1guardian 50% slash jackpot");

    // Seed 260 AVAILABLE head tickets on inactive chip 99 & 260 LOCKED_AWAITING_REVEAL rounds at ids 1..260
    {
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        paradice::tickets_table tks(self, self.value);
        paradice::dice_rounds_table rnds(self, self.value);
        for (uint64_t k = 1ULL; k <= 260ULL; ++k) {
            tks.emplace(self, [&](auto& r) {
                r.ticket_id    = k;
                r.chip_id      = 99ULL;
                r.committed_at = eosio::time_point_sec(eosio::test_env::mock_now_sec());
                r.status       = static_cast<uint8_t>(paradice::ticket_status::AVAILABLE);
            });
            rnds.emplace(self, [&](auto& r) {
                r.round_id = k;
                r.status   = static_cast<uint8_t>(paradice::round_status::LOCKED_AWAITING_REVEAL);
            });
        }
        cfg.next_ticket_id = 261ULL;
        cfg.next_round_id  = 261ULL;
        cfg_tbl.set(cfg, self);
    }

    // Register 1 TV guardian for ackticket & commit/ack 3 real tickets (261..263) on chips 1..3
    eosio::test_env::set_auth(admin, true);
    const r255::bytes32 tv_sk = r255::u64_to_scalar_le(424242ULL);
    const eosio::checksum256 tv_pk(r255::scalarmult_base_bytes(tv_sk.data()));
    con.regtvguard(admin, make_mock_r1_pubkey(0xB9U), tv_pk);
    notify.on_spx_transfer(admin, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "tvguard_bond:1");
    auto commit_ack_ticket = [&](eosio::name acct, const char* lbl, uint64_t cid, uint64_t seq, uint64_t s_u64,
                                 r255::bytes32& a0_out) -> uint64_t {
        a0_out = r255::u64_to_scalar_le(s_u64);
        const r255::bytes32 a1 = r255::u64_to_scalar_le(s_u64 + 10ULL);
        const r255::bytes32 a2 = r255::u64_to_scalar_le(s_u64 + 20ULL);
        const eosio::checksum256 c0(r255::scalarmult_base_bytes(a0_out.data()));
        const eosio::checksum256 c1(r255::scalarmult_base_bytes(a1.data()));
        const eosio::checksum256 c2(r255::scalarmult_base_bytes(a2.data()));
        const eosio::checksum256 ch = make_ticket_commit_v2_test(cid, seq, c0);
        const eosio::checksum256 fd = eosio::sha256("i2_dice_fd", 10U);
        const eosio::checksum256 hd = r255::compute_ticket_hw_sig_digest_v3(chain_id, self, acct, cid, seq, fd, ch);
        const eosio::signature sig  = eosio::test_crypto::sign_digest_from_label(1U, lbl, std::strlen(lbl), hd, true);
        const uint64_t tid = paradice::config_singleton(self, self.value).get().next_ticket_id;
        eosio::test_env::set_auth(acct, true);
        con.committicket(acct, cid, seq, ch, {c0, c1, c2}, {}, {}, fd, sig);
        eosio::test_env::set_auth(admin, true);
        con.ackticket(admin, tid);
        return tid;
    };

    r255::bytes32 d_a0_1{}, d_a0_2{}, d_a0_3{};
    const uint64_t dt1 = commit_ack_ticket(g1, "i2-chip1", 1ULL, 1ULL, 70001ULL, d_a0_1);
    const uint64_t dt2 = commit_ack_ticket(g2, "i2-chip2", 2ULL, 1ULL, 70002ULL, d_a0_2);
    const uint64_t dt3 = commit_ack_ticket(g3, "i2-chip3", 3ULL, 1ULL, 70003ULL, d_a0_3);

    // Check bychipstatus lookup across chips 1..3
    {
        paradice::tickets_table tks(self, self.value);
        auto by_cs = tks.get_index<"bychipstatus"_n>();
        const uint128_t key1 = (static_cast<uint128_t>(paradice::ticket_status::AVAILABLE) << 64U) | 1ULL;
        const uint128_t key3 = (static_cast<uint128_t>(paradice::ticket_status::AVAILABLE) << 64U) | 3ULL;
        eosio::check(by_cs.lower_bound(key1)->ticket_id == dt1 && by_cs.lower_bound(key3)->ticket_id == dt3,
                     "[SC-MED-01] tickets bychipstatus multi-chip lookup failed");
    }

    // 2. Start dice round 261 -> reveal tickets 261..263 -> prunetickets MUST revert before resolvedice & drawjackpot
    eosio::test_env::set_auth(p0, true);
    notify.on_spx_transfer(p0, self, eosio::asset(10000LL, paradice::SPX_SYMBOL), "dice:10:1:5000:0");
    eosio::test_env::set_auth(g1, true);
    con.revealticket(g1, dt1, std::vector<uint8_t>(d_a0_1.begin(), d_a0_1.end()));
    eosio::test_env::set_auth(g2, true);
    con.revealticket(g2, dt2, std::vector<uint8_t>(d_a0_2.begin(), d_a0_2.end()));
    eosio::test_env::set_auth(g3, true);
    con.revealticket(g3, dt3, std::vector<uint8_t>(d_a0_3.begin(), d_a0_3.end()));

    eosio::test_env::set_auth(bad, true);
    expect_throws_chk([&]() {
        con.prunetickets(bad, 10U);
    }, "[SC-MED-02] prunetickets MUST revert while assigned dicerounds row 261 is LOCKED_AWAITING_REVEAL");

    // resolvedice succeeds; now round 261 is RESOLVED, yet drawjackpot grace protects both round & tickets!
    con.resolvedice(261ULL);
    expect_throws_chk([&]() {
        con.prunedice(bad, 10U);
    }, "[SC-MED-02] prunedice MUST revert while REVEALED ticket is in drawjackpot grace window");
    expect_throws_chk([&]() {
        con.prunetickets(bad, 10U);
    }, "[SC-MED-02] prunetickets MUST revert while REVEALED ticket is in drawjackpot grace window");

    // After drawjackpot on dt1..dt3, prunedice & prunetickets succeed despite 260 head rows!
    con.drawjackpot("paradice1s"_n, dt1);
    con.drawjackpot("paradice1s"_n, dt2);
    con.drawjackpot("paradice1s"_n, dt3);
    con.prunedice(bad, 10U);
    con.prunetickets(bad, 10U);
    {
        paradice::dice_rounds_table rnds(self, self.value);
        paradice::tickets_table tks(self, self.value);
        eosio::check(rnds.find(261ULL) == rnds.end(), "[SC-MED-01/02] prunedice via bystatus must erase resolved round 261");
        eosio::check(tks.find(dt1) == tks.end() && tks.find(dt2) == tks.end() && tks.find(dt3) == tks.end(),
                     "[SC-MED-01/02] prunetickets via bystatus must erase drawn tickets past 260 AVAILABLE head rows");
    }

    // 3. prunedecks & prunetickets protection on poker hand (live, SETTLED before settlehand, tv_delay_active, drawjackpot grace)
    r255::bytes32 p_a0_1{}, p_a0_2{}, p_a0_3{};
    const uint64_t pt1 = commit_ack_ticket(g1, "i2-chip1", 1ULL, 2ULL, 80001ULL, p_a0_1);
    const uint64_t pt2 = commit_ack_ticket(g2, "i2-chip2", 2ULL, 2ULL, 80002ULL, p_a0_2);
    const uint64_t pt3 = commit_ack_ticket(g3, "i2-chip3", 3ULL, 2ULL, 80003ULL, p_a0_3);
    eosio::test_env::set_auth(admin, true);
    con.createptable(admin, static_cast<uint8_t>(paradice::arena_variant::V1_BLIND_ZOOM),
                     static_cast<uint8_t>(paradice::game_type_enum::GAME_POKER_NLHE_ZOOM),
                     eosio::checksum256{}, 6U, 5000LL, 10000LL, 100000LL, 5000000LL, 75U, 50000LL, true, 30U);
    eosio::test_env::set_auth(p0, true);
    notify.on_spx_transfer(p0, self, eosio::asset(1000000LL, paradice::SPX_SYMBOL), "pjoin:1:0:1:0");
    eosio::test_env::set_auth(p1, true);
    notify.on_spx_transfer(p1, self, eosio::asset(1000000LL, paradice::SPX_SYMBOL), "pjoin:1:1:2:0");
    eosio::test_env::set_auth(p0, true);
    con.starthand(p0, 1ULL);
    const uint64_t hid1 = paradice::poker_tables_table(self, self.value).get(1ULL).current_hand_id;

    // Reveal poker tickets & mark table SETTLED (pre-settlehand) -> prunedecks and prunetickets MUST revert!
    eosio::test_env::set_auth(g1, true);
    con.revealticket(g1, pt1, std::vector<uint8_t>(p_a0_1.begin(), p_a0_1.end()));
    eosio::test_env::set_auth(g2, true);
    con.revealticket(g2, pt2, std::vector<uint8_t>(p_a0_2.begin(), p_a0_2.end()));
    eosio::test_env::set_auth(g3, true);
    con.revealticket(g3, pt3, std::vector<uint8_t>(p_a0_3.begin(), p_a0_3.end()));

    eosio::test_env::set_auth(bad, true);
    expect_throws_chk([&]() { con.prunedecks(bad, 1ULL, 10U); }, "prunedecks must revert on live hand");
    expect_throws_chk([&]() { con.prunetickets(bad, 10U); }, "prunetickets must revert on live poker hand");

    {
        paradice::poker_tables_table ptbls(self, self.value);
        ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
            r.phase = static_cast<uint8_t>(paradice::poker_phase::SETTLED);
        });
    }
    expect_throws_chk([&]() { con.prunedecks(bad, 1ULL, 10U); }, "[SC-MED-02] prunedecks must revert on SETTLED hand before settlehand");
    expect_throws_chk([&]() { con.prunetickets(bad, 10U); }, "[SC-MED-02] prunetickets must revert on SETTLED hand before settlehand");

    // Simulate settlehand completing (phase=IDLE, current_hand_id=0), with V4 tv_delay_active still pending -> MUST revert!
    {
        paradice::poker_tables_table ptbls(self, self.value);
        ptbls.modify(ptbls.find(1ULL), self, [&](auto& r) {
            r.phase           = static_cast<uint8_t>(paradice::poker_phase::IDLE);
            r.current_hand_id = 0ULL;
        });
        paradice::decks_table dks(self, self.value);
        dks.modify(dks.find(hid1), self, [&](auto& r) {
            r.tv_delay_active = true;
            r.tv_revealed     = false;
        });
    }
    expect_throws_chk([&]() { con.prunedecks(bad, 1ULL, 10U); }, "prunedecks must revert during tv_delay_active");
    expect_throws_chk([&]() { con.prunetickets(bad, 10U); }, "prunetickets must revert during tv_delay_active");

    // Clear tv_revealed, still inside drawjackpot grace -> reverts; advance +3600s -> both prunedecks & prunetickets succeed!
    {
        paradice::decks_table dks(self, self.value);
        dks.modify(dks.find(hid1), self, [&](auto& r) { r.tv_revealed = true; });
    }
    expect_throws_chk([&]() { con.prunedecks(bad, 1ULL, 10U); }, "prunedecks must revert during drawjackpot grace");
    eosio::test_env::mock_now_sec() += paradice::TICKET_AVAILABLE_TTL_SEC + 20U;
    con.prunedecks(bad, 1ULL, 10U);
    con.prunetickets(bad, 10U);
    {
        paradice::decks_table dks(self, self.value);
        paradice::tickets_table tks(self, self.value);
        eosio::check(dks.find(hid1) == dks.end(), "prunedecks must erase settled deck after TTL");
        eosio::check(tks.find(pt1) == tks.end() && tks.find(pt3) == tks.end(), "prunetickets must erase poker tickets after TTL");
    }

    // 4. prunelpwq: reverts on unpaid status==0U, succeeds after claimlpwd while preserving remaining unpaid rows
    eosio::test_env::set_auth(lp, true);
    con.reqlpwithdr(lp, "rake.lp"_n, 1000000ULL);
    con.reqlpwithdr(lp, "rake.lp"_n, 1000000ULL);
    eosio::test_env::set_auth(bad, true);
    expect_throws_chk([&]() { con.prunelpwq(bad, 10U); }, "prunelpwq must revert when only unpaid status==0 rows exist");
    eosio::test_env::mock_now_sec() += 120U;
    eosio::test_env::set_auth(lp, true);
    con.claimlpwd(lp, "rake.lp"_n, 1ULL);
    eosio::test_env::set_auth(bad, true);
    con.prunelpwq(bad, 10U);
    {
        paradice::lp_withdraw_q_table wq(self, "rake.lp"_n.value);
        eosio::check(wq.find(1ULL) == wq.end(), "prunelpwq must erase claimed row 1");
        eosio::check(wq.find(2ULL) != wq.end() && wq.get(2ULL).status == 0U, "prunelpwq must preserve unpaid row 2");
    }

    // 5. prunedispute: skips 260 SUBMITTED rows via bystatus, preserves unpaid_debt_spx>0 & DISPUTE_EQUIVOCATION_2SIG, erases zero-debt non-equivocation
    {
        paradice::disputes_table disps(self, self.value);
        for (uint64_t k = 1ULL; k <= 260ULL; ++k) {
            disps.emplace(self, [&](auto& r) {
                r.dispute_id   = k;
                r.dispute_type = static_cast<uint8_t>(paradice::dispute_type_enum::DISPUTE_BAD_ZK_PROOF);
                r.status       = static_cast<uint8_t>(paradice::dispute_status::SUBMITTED);
            });
        }
        disps.emplace(self, [&](auto& r) {
            r.dispute_id      = 261ULL;
            r.dispute_type    = static_cast<uint8_t>(paradice::dispute_type_enum::DISPUTE_BAD_ZK_PROOF);
            r.unpaid_debt_spx = 50000LL;
            r.status          = static_cast<uint8_t>(paradice::dispute_status::VERIFIED_SLASHED);
        });
        disps.emplace(self, [&](auto& r) {
            r.dispute_id      = 262ULL;
            r.dispute_type    = static_cast<uint8_t>(paradice::dispute_type_enum::DISPUTE_EQUIVOCATION_2SIG);
            r.unpaid_debt_spx = 0LL;
            r.status          = static_cast<uint8_t>(paradice::dispute_status::VERIFIED_SLASHED);
        });
        disps.emplace(self, [&](auto& r) {
            r.dispute_id      = 263ULL;
            r.dispute_type    = static_cast<uint8_t>(paradice::dispute_type_enum::DISPUTE_BAD_ZK_PROOF);
            r.unpaid_debt_spx = 0LL;
            r.status          = static_cast<uint8_t>(paradice::dispute_status::VERIFIED_SLASHED);
        });
    }
    con.prunedispute(bad, 10U);
    {
        paradice::disputes_table disps(self, self.value);
        eosio::check(disps.find(261ULL) != disps.end(), "prunedispute must preserve unpaid_debt_spx > 0");
        eosio::check(disps.find(262ULL) != disps.end(), "prunedispute must preserve DISPUTE_EQUIVOCATION_2SIG dedup row");
        eosio::check(disps.find(263ULL) == disps.end(), "prunedispute via bystatus must erase zero-debt non-equivocation row");
    }
    expect_throws_chk([&]() { con.prunedispute(bad, 10U); }, "prunedispute must revert when no eligible rows remain");
}

// ============================================================================
// C-01, C-05 & Milestone R2 `authsession` (`spade.play`) Comprehensive Tests
// ============================================================================
std::vector<uint8_t> prove_spzk_shuf_v2_test(
    const std::vector<std::vector<uint8_t>>& cards_in,
    const std::vector<std::vector<uint8_t>>& cards_out,
    const r255::bytes32&                     pk_shuf_32b,
    const std::vector<uint32_t>&             perm,
    const std::vector<r255::bytes32>&        rerands,
    const uint8_t*                           ctx,
    size_t                                   ctx_len,
    const r255::bytes32&                     rng_seed32
) {
    const size_t n = cards_in.size();
    r255::ristretto_point pk_shuf{};
    eosio::check(r255::ristretto255_decode_non_identity(pk_shuf_32b.data(), pk_shuf), "pk_shuf decode");

    std::vector<std::pair<r255::ristretto_point, r255::ristretto_point>> out_pts(n);
    for (size_t s = 0U; s < n; ++s) {
        eosio::check(
            r255::ristretto255_decode(cards_out[s].data(), out_pts[s].first) &&
            r255::ristretto255_decode_non_identity(cards_out[s].data() + 32U, out_pts[s].second),
            "out_pts decode"
        );
    }

    const r255::ristretto_point G = r255::basepoint();
    const r255::ristretto_point H = r255::pedersen_h_point();
    auto rand_sc = [&](const char* tag, size_t tag_len, uint32_t idx) -> r255::bytes32 {
        uint8_t buf[36U] = {0U};
        std::memcpy(buf, rng_seed32.data(), 32U);
        write_le32_test(buf + 32U, idx);
        return r255::hash_to_scalar(tag, tag_len, buf, sizeof(buf), true);
    };

    std::vector<r255::bytes32> u_vals(n), alphas(n), a_bytes(n);
    for (size_t s = 0U; s < n; ++s) {
        u_vals[s] = r255::u64_to_scalar_le(static_cast<uint64_t>(perm[s]) + 1ULL);
        alphas[s] = rand_sc("SHUF_ALPHA", 10U, static_cast<uint32_t>(s));
        a_bytes[s] = r255::ristretto255_encode(r255::pedersen_commit(u_vals[s].data(), alphas[s].data(), G, H));
    }

    std::vector<uint8_t> fs_buf;
    fs_buf.insert(fs_buf.end(), r255::SHUFFLE_PROOF_MAGIC_V2, r255::SHUFFLE_PROOF_MAGIC_V2 + 12U);
    fs_buf.push_back(static_cast<uint8_t>(n & 0xFFU));
    fs_buf.push_back(static_cast<uint8_t>((n >> 8U) & 0xFFU));
    fs_buf.insert(fs_buf.end(), pk_shuf_32b.begin(), pk_shuf_32b.end());
    for (size_t i = 0U; i < n; ++i) fs_buf.insert(fs_buf.end(), cards_in[i].begin(), cards_in[i].end());
    for (size_t i = 0U; i < n; ++i) fs_buf.insert(fs_buf.end(), cards_out[i].begin(), cards_out[i].end());
    uint8_t clen4[4U] = {0U};
    write_le32_test(clen4, static_cast<uint32_t>(ctx_len));
    fs_buf.insert(fs_buf.end(), clen4, clen4 + 4U);
    if (ctx_len > 0U && ctx != nullptr) fs_buf.insert(fs_buf.end(), ctx, ctx + ctx_len);
    for (size_t s = 0U; s < n; ++s) fs_buf.insert(fs_buf.end(), a_bytes[s].begin(), a_bytes[s].end());

    const r255::bytes32 y_chal = r255::hash_to_scalar("SP8DE_SHUF_FS1_V2", 17U, fs_buf.data(), fs_buf.size(), true);
    std::vector<r255::bytes32> w_in(n);
    uint8_t w_pre[34U] = {0U};
    std::memcpy(w_pre, y_chal.data(), 32U);
    for (size_t i = 0U; i < n; ++i) {
        w_pre[32U] = static_cast<uint8_t>(i & 0xFFU);
        w_pre[33U] = static_cast<uint8_t>((i >> 8U) & 0xFFU);
        w_in[i] = r255::hash_to_scalar("SP8DE_SHUF_WEIGHT_V2", 20U, w_pre, 34U, true);
    }

    std::vector<r255::bytes32> w_tilde(n), betas(n), b_bytes(n);
    for (size_t s = 0U; s < n; ++s) {
        w_tilde[s] = w_in[perm[s]];
        betas[s]   = rand_sc("SHUF_BETA", 9U, static_cast<uint32_t>(s));
        b_bytes[s] = r255::ristretto255_encode(r255::pedersen_commit(w_tilde[s].data(), betas[s].data(), G, H));
        fs_buf.insert(fs_buf.end(), b_bytes[s].begin(), b_bytes[s].end());
    }

    const r255::bytes32 t_chal = r255::hash_to_scalar("SP8DE_SHUF_FS2_T_V2", 19U, fs_buf.data(), fs_buf.size(), true);
    const r255::bytes32 z_chal = r255::hash_to_scalar("SP8DE_SHUF_FS2_Z_V2", 19U, fs_buf.data(), fs_buf.size(), true);

    std::vector<r255::bytes32> d_vals(n), deltas(n), p_vals(n), gammas(n), xis(n);
    std::vector<r255::ristretto_point> p_pts(n);
    for (size_t s = 0U; s < n; ++s) {
        d_vals[s] = r255::sc_sub_mod_l(r255::sc_add_mod_l(r255::sc_mul_mod_l(t_chal, u_vals[s]), w_tilde[s]), z_chal);
        deltas[s] = r255::sc_add_mod_l(r255::sc_mul_mod_l(t_chal, alphas[s]), betas[s]);
    }
    p_vals[0U] = d_vals[0U];
    gammas[0U] = deltas[0U];
    p_pts[0U]  = r255::pedersen_commit(p_vals[0U].data(), gammas[0U].data(), G, H);

    std::vector<r255::bytes32> mid_p_bytes;
    for (size_t s = 1U; s + 1U < n; ++s) {
        p_vals[s] = r255::sc_mul_mod_l(p_vals[s - 1U], d_vals[s]);
        gammas[s] = rand_sc("SHUF_GAMMA", 10U, static_cast<uint32_t>(s));
        p_pts[s]  = r255::pedersen_commit(p_vals[s].data(), gammas[s].data(), G, H);
        mid_p_bytes.push_back(r255::ristretto255_encode(p_pts[s]));
    }
    p_vals[n - 1U] = r255::sc_mul_mod_l(p_vals[n - 2U], d_vals[n - 1U]);
    gammas[n - 1U] = r255::bytes32{};
    p_pts[n - 1U]  = r255::point_scalarmult(G, p_vals[n - 1U].data());
    for (size_t s = 1U; s < n; ++s) {
        xis[s] = r255::sc_sub_mod_l(gammas[s], r255::sc_mul_mod_l(d_vals[s], gammas[s - 1U]));
    }

    std::vector<r255::bytes32> k_u(n), k_alpha(n), k_w(n), k_beta(n), k_xi(n);
    std::vector<r255::bytes32> t_a_bytes(n), t_b_bytes(n), t_p_bytes(n - 1U);
    for (size_t s = 0U; s < n; ++s) {
        k_u[s]       = rand_sc("SHUF_KU", 7U, static_cast<uint32_t>(s));
        k_alpha[s]   = rand_sc("SHUF_KA", 7U, static_cast<uint32_t>(s));
        k_w[s]       = rand_sc("SHUF_KW", 7U, static_cast<uint32_t>(s));
        k_beta[s]    = rand_sc("SHUF_KB", 7U, static_cast<uint32_t>(s));
        t_a_bytes[s] = r255::ristretto255_encode(r255::pedersen_commit(k_u[s].data(), k_alpha[s].data(), G, H));
        t_b_bytes[s] = r255::ristretto255_encode(r255::pedersen_commit(k_w[s].data(), k_beta[s].data(), G, H));
    }
    for (size_t s = 1U; s < n; ++s) {
        k_xi[s] = rand_sc("SHUF_KXI", 8U, static_cast<uint32_t>(s));
        const r255::bytes32 k_d_s = r255::sc_add_mod_l(r255::sc_mul_mod_l(t_chal, k_u[s]), k_w[s]);
        const r255::ristretto_point tp = r255::point_add(
            r255::point_scalarmult(p_pts[s - 1U], k_d_s.data()),
            r255::point_scalarmult(H, k_xi[s].data())
        );
        t_p_bytes[s - 1U] = r255::ristretto255_encode(tp);
    }

    const r255::bytes32 k_rho = rand_sc("SHUF_KRHO", 9U, 0U);
    r255::ristretto_point t_e1 = r255::point_scalarmult(G, k_rho.data());
    r255::ristretto_point t_e2 = r255::point_scalarmult(pk_shuf, k_rho.data());
    for (size_t s = 0U; s < n; ++s) {
        t_e1 = r255::point_add(t_e1, r255::point_scalarmult(out_pts[s].first, k_w[s].data()));
        t_e2 = r255::point_add(t_e2, r255::point_scalarmult(out_pts[s].second, k_w[s].data()));
    }
    const r255::bytes32 t_e1_b = r255::ristretto255_encode(t_e1);
    const r255::bytes32 t_e2_b = r255::ristretto255_encode(t_e2);

    for (const auto& b32 : mid_p_bytes) fs_buf.insert(fs_buf.end(), b32.begin(), b32.end());
    for (const auto& b32 : t_a_bytes)   fs_buf.insert(fs_buf.end(), b32.begin(), b32.end());
    for (const auto& b32 : t_b_bytes)   fs_buf.insert(fs_buf.end(), b32.begin(), b32.end());
    for (const auto& b32 : t_p_bytes)   fs_buf.insert(fs_buf.end(), b32.begin(), b32.end());
    fs_buf.insert(fs_buf.end(), t_e1_b.begin(), t_e1_b.end());
    fs_buf.insert(fs_buf.end(), t_e2_b.begin(), t_e2_b.end());

    const r255::bytes32 e_chal = r255::hash_to_scalar("SP8DE_SHUF_FS3_E_V2", 19U, fs_buf.data(), fs_buf.size(), true);

    r255::bytes32 sum_wr{};
    for (size_t s = 0U; s < n; ++s) {
        sum_wr = r255::sc_add_mod_l(sum_wr, r255::sc_mul_mod_l(w_tilde[s], rerands[s]));
    }
    const r255::bytes32 rho = r255::sc_sub_mod_l(r255::bytes32{}, sum_wr);

    std::vector<uint8_t> out;
    out.reserve(14U + (11U * n - 1U) * 32U);
    out.insert(out.end(), r255::SHUFFLE_PROOF_MAGIC_V2, r255::SHUFFLE_PROOF_MAGIC_V2 + 12U);
    out.push_back(static_cast<uint8_t>(n & 0xFFU));
    out.push_back(static_cast<uint8_t>((n >> 8U) & 0xFFU));
    for (const auto& b32 : a_bytes)     out.insert(out.end(), b32.begin(), b32.end());
    for (const auto& b32 : b_bytes)     out.insert(out.end(), b32.begin(), b32.end());
    for (const auto& b32 : mid_p_bytes) out.insert(out.end(), b32.begin(), b32.end());
    for (const auto& b32 : t_a_bytes)   out.insert(out.end(), b32.begin(), b32.end());
    for (const auto& b32 : t_b_bytes)   out.insert(out.end(), b32.begin(), b32.end());
    for (const auto& b32 : t_p_bytes)   out.insert(out.end(), b32.begin(), b32.end());
    out.insert(out.end(), t_e1_b.begin(), t_e1_b.end());
    out.insert(out.end(), t_e2_b.begin(), t_e2_b.end());
    auto push_sc = [&](const r255::bytes32& sv) { out.insert(out.end(), sv.begin(), sv.end()); };
    for (size_t s = 0U; s < n; ++s) push_sc(r255::sc_add_mod_l(k_u[s],     r255::sc_mul_mod_l(e_chal, u_vals[s])));
    for (size_t s = 0U; s < n; ++s) push_sc(r255::sc_add_mod_l(k_alpha[s], r255::sc_mul_mod_l(e_chal, alphas[s])));
    for (size_t s = 0U; s < n; ++s) push_sc(r255::sc_add_mod_l(k_w[s],     r255::sc_mul_mod_l(e_chal, w_tilde[s])));
    for (size_t s = 0U; s < n; ++s) push_sc(r255::sc_add_mod_l(k_beta[s],  r255::sc_mul_mod_l(e_chal, betas[s])));
    for (size_t s = 1U; s < n; ++s) push_sc(r255::sc_add_mod_l(k_xi[s],    r255::sc_mul_mod_l(e_chal, xis[s])));
    push_sc(r255::sc_add_mod_l(k_rho, r255::sc_mul_mod_l(e_chal, rho)));
    return out;
}

std::vector<uint8_t> wrap_spzk_shuf_env2_test(
    const r255::bytes32&        pk_shuf_32b,
    const uint8_t*              ctx,
    size_t                      ctx_len,
    const std::vector<uint8_t>& raw_proof
) {
    std::vector<uint8_t> env;
    const char m[14] = {'S','P','Z','K','_','S','H','U','F','_','E','N','V','2'};
    env.insert(env.end(), m, m + 14);
    env.insert(env.end(), pk_shuf_32b.begin(), pk_shuf_32b.end());
    uint8_t clen[2U] = {0U};
    write_le16_test(clen, static_cast<uint16_t>(ctx_len));
    env.insert(env.end(), clen, clen + 2U);
    if (ctx_len > 0U && ctx != nullptr) env.insert(env.end(), ctx, ctx + ctx_len);
    env.insert(env.end(), raw_proof.begin(), raw_proof.end());
    return env;
}

template <typename Fn>
void expect_throws_chk(Fn&& fn, const char* msg) {
    bool threw = false;
    try {
        fn();
    } catch (...) {
        threw = true;
    }
    eosio::check(threw, msg);
}

void test_c01_full_spzk_shuf_v2_offset_rekey_and_showdown() {
    eosio::test_env::set_allow_synthetic_sig_recovery(false);
    const eosio::name self  = "paradice.c01"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name lp    = "lp.c01"_n;
    const eosio::name p0    = "alice.c01"_n;
    const eosio::name p1    = "bob.c01"_n;
    const eosio::name chal  = "chal.c01"_n;
    const eosio::name g1    = "cg1.c01"_n;
    const eosio::name g2    = "cg2.c01"_n;
    const eosio::name g3    = "cg3.c01"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify_spx(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1800000000U;

    const eosio::checksum256 cid = eosio::sha256("SP8DE_C01_CHAIN_ID", 18U);
    const char* ca_lbl  = "c01_ca_r1";
    const char* d0_lbl  = "c01_dev0_r1";
    const char* d1_lbl  = "c01_dev1_r1";
    const char* cg1_lbl = "c01_cg1_r1";
    const char* cg2_lbl = "c01_cg2_r1";
    const char* cg3_lbl = "c01_cg3_r1";
    std::array<uint8_t, 64> d0_xy{}, d1_xy{}, cg1_xy{}, cg2_xy{}, cg3_xy{};
    const auto ca_pk  = eosio::test_crypto::derive_pubkey_from_label(1U, ca_lbl,  std::strlen(ca_lbl));
    const auto d0_pk  = eosio::test_crypto::derive_pubkey_from_label(1U, d0_lbl,  std::strlen(d0_lbl),  &d0_xy);
    const auto d1_pk  = eosio::test_crypto::derive_pubkey_from_label(1U, d1_lbl,  std::strlen(d1_lbl),  &d1_xy);
    const auto cg1_pk = eosio::test_crypto::derive_pubkey_from_label(1U, cg1_lbl, std::strlen(cg1_lbl), &cg1_xy);
    const auto cg2_pk = eosio::test_crypto::derive_pubkey_from_label(1U, cg2_lbl, std::strlen(cg2_lbl), &cg2_xy);
    const auto cg3_pk = eosio::test_crypto::derive_pubkey_from_label(1U, cg3_lbl, std::strlen(cg3_lbl), &cg3_xy);

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, tok, "quant.random"_n, "spade.migr"_n, "spade.treas"_n, cid, ca_pk, ca_pk);
    {
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.ticket_ack_quorum = 1U;
        cfg_tbl.set(cfg, self);
    }

    auto make_cert72 = [&](uint32_t serial, const std::array<uint8_t, 64>& xy) {
        std::vector<uint8_t> c(72U, 0U);
        c[2U] = 1U; c[3U] = 0U;
        write_le32_test(c.data() + 4U, serial);
        std::memcpy(c.data() + 8U, xy.data(), 64U);
        return c;
    };

    eosio::test_env::set_auth(p0, true);
    const auto c0 = make_cert72(101U, d0_xy);
    con.regdevice(p0, d0_pk, 101U, c0, eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), r255::compute_hbbi_hw_cert_digest_v2(cid, self, p0, c0)), make_dev_pop_sig(d0_lbl, cid, self, p0, 101U, d0_pk));
    notify_spx.on_spx_transfer(p0, self, eosio::asset(100000000LL, paradice::SPX_SYMBOL), "dev_stake:1");

    eosio::test_env::set_auth(p1, true);
    const auto c1 = make_cert72(102U, d1_xy);
    con.regdevice(p1, d1_pk, 102U, c1, eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), r255::compute_hbbi_hw_cert_digest_v2(cid, self, p1, c1)), make_dev_pop_sig(d1_lbl, cid, self, p1, 102U, d1_pk));
    notify_spx.on_spx_transfer(p1, self, eosio::asset(100000000LL, paradice::SPX_SYMBOL), "dev_stake:2");

    // Seed rake.lp, 1 TV guardian, and 3 chip generators with AVAILABLE tickets
    notify_spx.on_spx_transfer(lp, self, eosio::asset(100000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");
    const eosio::name tv_own = "tvg.c01"_n;
    eosio::test_env::set_auth(tv_own, true);
    const auto tvg_rpk = eosio::checksum256(r255::scalarmult_base_bytes(r255::u64_to_scalar_le(99ULL).data()));
    con.regtvguard(tv_own, ca_pk, tvg_rpk);
    notify_spx.on_spx_transfer(tv_own, self, eosio::asset(600000000LL, paradice::SPX_SYMBOL), "tvguard_bond:1");

    auto reg_and_seed_chip = [&](eosio::name gown, uint64_t cid_num, uint32_t ser, const eosio::public_key& pk, const std::array<uint8_t, 64>& xy, const char* lbl) {
        eosio::test_env::set_auth(gown, true);
        const auto cert = make_cert72(ser, xy);
        con.regchipgen(gown, pk, ser, cert, eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), r255::compute_hbbi_hw_cert_digest_v2(cid, self, gown, cert)));
        notify_spx.on_spx_transfer(gown, self, eosio::asset(2000000000LL, paradice::SPX_SYMBOL), "chip_bond:" + std::to_string(cid_num));
        for (uint64_t seq = 1ULL; seq <= 2ULL; ++seq) {
            const auto a0 = r255::u64_to_scalar_le(cid_num * 1000ULL + seq);
            const auto a1 = r255::u64_to_scalar_le(cid_num * 2000ULL + seq);
            const eosio::checksum256 c0_v(r255::scalarmult_base_bytes(a0.data()));
            const eosio::checksum256 c1_v(r255::scalarmult_base_bytes(a1.data()));
            const eosio::checksum256 cm = make_ticket_commit_v2_test(cid_num, seq, c0_v);
            const eosio::checksum256 fd = eosio::sha256("c01_fd", 6U);
            const auto hwd = r255::compute_ticket_hw_sig_digest_v3(cid, self, gown, cid_num, seq, fd, cm);
            con.committicket(gown, cid_num, seq, cm, {c0_v, c1_v, c1_v}, {std::vector<uint8_t>(68U, 1U)}, {}, fd,
                             eosio::test_crypto::sign_digest_from_label(1U, lbl, std::strlen(lbl), hwd));
            const uint64_t tid = paradice::config_singleton(self, self.value).get().next_ticket_id - 1ULL;
            eosio::test_env::set_auth(tv_own, true);
            con.ackticket(tv_own, tid);
            eosio::test_env::set_auth(gown, true);
        }
    };
    reg_and_seed_chip(g1, 1ULL, 201U, cg1_pk, cg1_xy, cg1_lbl);
    reg_and_seed_chip(g2, 2ULL, 202U, cg2_pk, cg2_xy, cg2_lbl);
    reg_and_seed_chip(g3, 3ULL, 203U, cg3_pk, cg3_xy, cg3_lbl);

    // Create 1v1 Heads-Up NLHE table (max_seats = 2) and seat Alice (seat 0) + Bob (seat 1)
    eosio::test_env::set_auth(p0, true);
    con.createptable(p0, 0U, 1U, eosio::checksum256{}, 2U, 5000LL, 10000LL, 100000LL, 1000000LL, 75U, 50000LL, true, 30U);
    notify_spx.on_spx_transfer(p0, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "pjoin:1:0:1:0");
    notify_spx.on_spx_transfer(p1, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "pjoin:1:1:2:0");

    con.starthand(p0, 1ULL);
    paradice::poker_tables_table ptbls(self, self.value);
    paradice::decks_table dks(self, self.value);
    const uint64_t hid = ptbls.get(1ULL).current_hand_id;

    // Derive seat shuffle scalars x_{0,0}, x_{1,0}, joint PK_shuf = PK_{0,0} + PK_{1,0}, and 52 per-slot scalars x_{j,s}
    constexpr uint8_t N = 52U;
    std::array<r255::bytes32, 2> x_shuf{}, pk_shuf_seat{};
    std::array<std::array<r255::bytes32, N>, 2> x_slot{}, pk_slot{};
    r255::ristretto_point pk_joint_pt = r255::identity_point();
    for (uint8_t s = 0U; s < 2U; ++s) {
        x_shuf[s] = r255::hash_to_scalar("C01_SEAT_SHUF", 13U, &s, 1U, true);
        pk_shuf_seat[s] = r255::scalarmult_base_bytes(x_shuf[s].data());
        r255::ristretto_point spt{};
        eosio::check(r255::ristretto255_decode_non_identity(pk_shuf_seat[s].data(), spt), "decode seat shuf pk");
        pk_joint_pt = r255::point_add(pk_joint_pt, spt);
        for (uint8_t i = 0U; i < N; ++i) {
            uint8_t sb[2U] = {s, i};
            x_slot[s][i]  = r255::hash_to_scalar("C01_SEAT_SLOT", 13U, sb, 2U, true);
            pk_slot[s][i] = r255::scalarmult_base_bytes(x_slot[s][i].data());
        }
    }
    const r255::bytes32 pk_joint_32b = r255::ristretto255_encode(pk_joint_pt);

    // ZK-01: Both dealt seats commit their shuffle pubkey + 64B Schnorr PoK on-chain
    for (uint8_t s = 0U; s < 2U; ++s) {
        const eosio::name actor = (s == 0U) ? p0 : p1;
        const char* klbl        = (s == 0U) ? d0_lbl : d1_lbl;
        const auto pok = r255::prove_shufpk_pok_64b(cid, 1ULL, hid, s, x_shuf[s].data(), pk_shuf_seat[s].data(), nullptr);
        const std::vector<uint8_t> pkv(pk_shuf_seat[s].begin(), pk_shuf_seat[s].end());
        const auto dig = r255::compute_commitshufpk_sig_digest_v2(cid, self, 1ULL, hid, s, pkv, pok);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, klbl, std::strlen(klbl), dig, true);
        eosio::test_env::set_auth(actor, true);
        con.commitshufpk(actor, 1ULL, hid, pkv, pok, sig);
    }
    eosio::check(dks.get(hid).joint_pk_shuf_32b == std::vector<uint8_t>(pk_joint_32b.begin(), pk_joint_32b.end()),
                 "ZK-01: on-chain joint_pk_shuf_32b must match PK_{0,0} + PK_{1,0}");

    // Cascade 2-seat shuffle with real SPZK_SHUF_V2 proofs wrapped in SPZK_SHUF_ENV2!
    auto do_seat_shuffle = [&](uint8_t s, eosio::name actor, const char* key_lbl, uint32_t seq_no, uint32_t shift) {
        const auto in_cards = dks.get(hid).encrypted_cards;
        std::vector<uint32_t> perm(N);
        for (uint32_t i = 0U; i < N; ++i) perm[i] = static_cast<uint32_t>((i + shift) % N);
        std::vector<r255::bytes32> rerands(N);
        std::vector<std::vector<uint8_t>> out_cards(N, std::vector<uint8_t>(64U, 0U));
        const r255::ristretto_point G = r255::basepoint();
        for (uint8_t i = 0U; i < N; ++i) {
            uint8_t rb[2U] = {s, i};
            rerands[i] = r255::hash_to_scalar("C01_RERAND", 10U, rb, 2U, true);
            r255::ristretto_point c1_in{}, c2_in{};
            eosio::check(
                r255::ristretto255_decode(in_cards[perm[i]].data(), c1_in) &&
                r255::ristretto255_decode_non_identity(in_cards[perm[i]].data() + 32U, c2_in),
                "decode in_cards"
            );
            const auto c1_out = r255::ristretto255_encode(r255::point_add(c1_in, r255::point_scalarmult(G, rerands[i].data())));
            const auto c2_out = r255::ristretto255_encode(r255::point_add(c2_in, r255::point_scalarmult(pk_joint_pt, rerands[i].data())));
            std::memcpy(out_cards[i].data(),       c1_out.data(), 32U);
            std::memcpy(out_cards[i].data() + 32U, c2_out.data(), 32U);
        }
        const auto ctx = make_shuf_ctx_49b_test(cid, 1ULL, hid, s);
        const r255::bytes32 rseed = r255::hash_to_scalar("C01_SHUF_RNG", 12U, &s, 1U, true);
        const auto raw_prf = prove_spzk_shuf_v2_test(in_cards, out_cards, pk_joint_32b, perm, rerands, ctx.data(), ctx.size(), rseed);
        eosio::check(r255::verify_shuffle_nizk_v2(in_cards, out_cards, pk_joint_32b.data(), raw_prf, ctx.data(), ctx.size()),
                     "C-01 SPZK_SHUF_V2 self-verification failed");
        const auto env = wrap_spzk_shuf_env2_test(pk_joint_32b, ctx.data(), ctx.size(), raw_prf);

        // Compute 217B state hash signature
        std::vector<eosio::checksum256> leaves;
        for (const auto& ct : out_cards) leaves.push_back(eosio::sha256(reinterpret_cast<const char*>(ct.data()), 64U));
        while (leaves.size() > 1U) {
            std::vector<eosio::checksum256> nxt;
            for (size_t i = 0U; i < leaves.size(); i += 2U) {
                const auto l = leaves[i].extract_as_byte_array();
                const auto r = ((i + 1U < leaves.size()) ? leaves[i + 1U] : leaves[i]).extract_as_byte_array();
                uint8_t pb[64U];
                std::memcpy(pb, l.data(), 32U); std::memcpy(pb + 32U, r.data(), 32U);
                nxt.push_back(eosio::sha256(reinterpret_cast<const char*>(pb), 64U));
            }
            leaves = std::move(nxt);
        }
        const auto prf_h = eosio::sha256(reinterpret_cast<const char*>(env.data()), static_cast<uint32_t>(env.size()));
        uint8_t pl_pre[64U];
        std::memcpy(pl_pre,       leaves[0U].extract_as_byte_array().data(), 32U);
        std::memcpy(pl_pre + 32U, prf_h.extract_as_byte_array().data(),      32U);
        const auto pl_dig = eosio::sha256(reinterpret_cast<const char*>(pl_pre), 64U);
        std::array<uint8_t, 10> cnone{}; cnone.fill(255U);
        const std::string ns = "c01_shuf_" + std::to_string(s);
        const auto qn = eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size()));
        const auto prev_h = ptbls.get(1ULL).prev_state_hash;
        const auto b122 = make_body_122_test(1ULL, hid, seq_no, 1U, static_cast<uint8_t>(paradice::poker_phase::SHUFFLE_CHAIN),
                                             s, actor, 0U, 0LL, ptbls.get(1ULL).pot_spx, cnone, qn, pl_dig);
        const auto sh = make_state_hash_217_test(cid, self, prev_h, b122.data());
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, key_lbl, std::strlen(key_lbl), sh);
        eosio::test_env::set_auth(actor, true);
        con.submshuffle(actor, 1ULL, hid, seq_no, prev_h, out_cards, env, qn, sig);
        return env;
    };

    const auto env0 = do_seat_shuffle(0U, p0, d0_lbl, 1U, 7U);
    const auto env1 = do_seat_shuffle(1U, p1, d1_lbl, 2U, 13U);
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::SLOT_REKEY), "must enter SLOT_REKEY");

    // Honest SPZK_SHUF_V2 proof CANNOT be slashed by `chalshuffle`!
    eosio::test_env::set_auth(chal, true);
    expect_throws_chk([&]() { con.chalshuffle(chal, 1ULL, hid, 0U, env0); },
                      "chalshuffle must reject challenge against honest SPZK_SHUF_V2 shuffle");
    expect_throws_chk([&]() { con.chalshuffle(chal, 1ULL, hid, 1U, env1); },
                      "chalshuffle must reject challenge against honest SPZK_SHUF_V2 shuffle seat 1");

    // Build C-01 `5,024B` (`32B seat_pk_shuf || 52 * 96B`) offset-aligned `rekeyslots` proofs
    auto build_rekey_bundle = [&](uint8_t s, const r255::bytes32& claimed_x0, const r255::bytes32& claimed_pk0,
                                  std::vector<std::vector<uint8_t>>& pks_out,
                                  std::vector<std::vector<uint8_t>>& offs_out,
                                  std::vector<uint8_t>& batch_out) {
        const auto& cur_deck = dks.get(hid).encrypted_cards;
        pks_out.assign(N, {});
        offs_out.assign(N, {});
        batch_out.assign(claimed_pk0.begin(), claimed_pk0.end()); // 32B prefix
        for (uint8_t i = 0U; i < N; ++i) {
            r255::ristretto_point c1_pt{}, pk_s_pt{}, pk_0_pt{};
            eosio::check(
                r255::ristretto255_decode_non_identity(cur_deck[i].data(), c1_pt) &&
                r255::ristretto255_decode_non_identity(pk_slot[s][i].data(), pk_s_pt) &&
                r255::ristretto255_decode_non_identity(claimed_pk0.data(), pk_0_pt),
                "decode rekey pts"
            );
            r255::bytes32 c1_arr{};
            std::memcpy(c1_arr.data(), cur_deck[i].data(), 32U);
            const r255::bytes32 dx = r255::sc_sub_mod_l(x_slot[s][i], claimed_x0);
            const r255::bytes32 dpk = r255::ristretto255_encode(r255::point_sub(pk_s_pt, pk_0_pt));
            const r255::bytes32 w_off = r255::ristretto255_encode(r255::point_scalarmult(c1_pt, dx.data()));
            pks_out[i].assign(pk_slot[s][i].begin(), pk_slot[s][i].end());
            offs_out[i].assign(w_off.begin(), w_off.end());

            uint8_t kseed[2U] = {s, i};
            const r255::bytes32 k_nce = r255::hash_to_scalar("C01_RK_NCE", 10U, kseed, 2U, true);
            const auto ctx72 = make_rekey_ctx_v2_test(cid, self, 1ULL, hid, s, i);
            const auto prf96 = build_chaum_pedersen_dleq_96b_v2(
                r255::G_RISTRETTO_BYTES, dpk, c1_arr, w_off, dx, k_nce, ctx72.data(), ctx72.size()
            );
            batch_out.insert(batch_out.end(), prf96.begin(), prf96.end());
        }
    };

    std::vector<std::vector<uint8_t>> pks0, offs0;
    std::vector<uint8_t> batch0;
    build_rekey_bundle(0U, x_shuf[0U], pk_shuf_seat[0U], pks0, offs0, batch0);
    eosio::check(batch0.size() == 5024U, "C-01 rekeyslots batch must be 5,024 bytes");

    std::array<uint8_t, 10> cnone{}; cnone.fill(255U);

    // Adversarial C-01 #1: Legacy 4,992B (missing 32B seat_pk_shuf) on SPZK_SHUF_ENV2 hand -> REJECTED!
    {
        std::vector<uint8_t> stripped(batch0.begin() + 32, batch0.end());
        const auto sh_h = eosio::sha256(reinterpret_cast<const char*>(stripped.data()), static_cast<uint32_t>(stripped.size()));
        const auto qn = eosio::sha256("rk0_strip", 9U);
        const auto prev_h = ptbls.get(1ULL).prev_state_hash;
        const auto b122 = make_body_122_test(1ULL, hid, 3U, 1U, static_cast<uint8_t>(paradice::poker_phase::SLOT_REKEY),
                                             0U, p0, 0U, 0LL, ptbls.get(1ULL).pot_spx, cnone, qn, sh_h);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, d0_lbl, std::strlen(d0_lbl),
                                                                    make_state_hash_217_test(cid, self, prev_h, b122.data()));
        eosio::test_env::set_auth(p0, true);
        expect_throws_chk([&]() {
            con.rekeyslots(p0, 1ULL, hid, 3U, prev_h, pks0, offs0, sh_h, stripped, qn, sig);
        }, "C-01: 4992B legacy rekeyslots must be rejected on SPZK_SHUF_ENV2 hand");
    }

    // Seat 0 valid 5,024B C-01 `rekeyslots` succeeds
    {
        const auto b0_hash = eosio::sha256(reinterpret_cast<const char*>(batch0.data()), static_cast<uint32_t>(batch0.size()));
        const auto qn0 = eosio::sha256("rk0_ok", 6U);
        const auto prev_h = ptbls.get(1ULL).prev_state_hash;
        const auto b122 = make_body_122_test(1ULL, hid, 3U, 1U, static_cast<uint8_t>(paradice::poker_phase::SLOT_REKEY),
                                             0U, p0, 0U, 0LL, ptbls.get(1ULL).pot_spx, cnone, qn0, b0_hash);
        const auto sig0 = eosio::test_crypto::sign_digest_from_label(1U, d0_lbl, std::strlen(d0_lbl),
                                                                     make_state_hash_217_test(cid, self, prev_h, b122.data()));
        eosio::test_env::set_auth(p0, true);
        con.rekeyslots(p0, 1ULL, hid, 3U, prev_h, pks0, offs0, b0_hash, batch0, qn0, sig0);
    }

    // Adversarial C-01 #2: Seat 1 submits valid per-slot DLEQs against a WRONG `seat_pk_shuf` so `PK_{0,0} + PK'_{1,0} != PK_shuf` -> REJECTED!
    {
        const r255::bytes32 fake_x1 = r255::u64_to_scalar_le(123456789ULL);
        const r255::bytes32 fake_pk1 = r255::scalarmult_base_bytes(fake_x1.data());
        std::vector<std::vector<uint8_t>> fpks1, foffs1;
        std::vector<uint8_t> fbatch1;
        build_rekey_bundle(1U, fake_x1, fake_pk1, fpks1, foffs1, fbatch1);
        const auto fb_hash = eosio::sha256(reinterpret_cast<const char*>(fbatch1.data()), static_cast<uint32_t>(fbatch1.size()));
        const auto qnf = eosio::sha256("rk1_wrong_sum", 13U);
        const auto prev_h = ptbls.get(1ULL).prev_state_hash;
        const auto b122 = make_body_122_test(1ULL, hid, 4U, 1U, static_cast<uint8_t>(paradice::poker_phase::SLOT_REKEY),
                                             1U, p1, 0U, 0LL, ptbls.get(1ULL).pot_spx, cnone, qnf, fb_hash);
        const auto sigf = eosio::test_crypto::sign_digest_from_label(1U, d1_lbl, std::strlen(d1_lbl),
                                                                     make_state_hash_217_test(cid, self, prev_h, b122.data()));
        eosio::test_env::set_auth(p1, true);
        expect_throws_chk([&]() {
            con.rekeyslots(p1, 1ULL, hid, 4U, prev_h, fpks1, foffs1, fb_hash, fbatch1, qnf, sigf);
        }, "C-01: mismatched sum(seat_pk_shuf_32b) != pk_shuf_32b must revert");
    }

    // Seat 1 valid 5,024B C-01 `rekeyslots` succeeds -> transitions to HOLE_DEAL!
    {
        std::vector<std::vector<uint8_t>> pks1, offs1;
        std::vector<uint8_t> batch1;
        build_rekey_bundle(1U, x_shuf[1U], pk_shuf_seat[1U], pks1, offs1, batch1);
        const auto b1_hash = eosio::sha256(reinterpret_cast<const char*>(batch1.data()), static_cast<uint32_t>(batch1.size()));
        const auto qn1 = eosio::sha256("rk1_ok", 6U);
        const auto prev_h = ptbls.get(1ULL).prev_state_hash;
        const auto b122 = make_body_122_test(1ULL, hid, 4U, 1U, static_cast<uint8_t>(paradice::poker_phase::SLOT_REKEY),
                                             1U, p1, 0U, 0LL, ptbls.get(1ULL).pot_spx, cnone, qn1, b1_hash);
        const auto sig1 = eosio::test_crypto::sign_digest_from_label(1U, d1_lbl, std::strlen(d1_lbl),
                                                                     make_state_hash_217_test(cid, self, prev_h, b122.data()));
        eosio::test_env::set_auth(p1, true);
        con.rekeyslots(p1, 1ULL, hid, 4U, prev_h, pks1, offs1, b1_hash, batch1, qn1, sig1);
    }
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::HOLE_DEAL), "must enter HOLE_DEAL");

    // Post hole commitments (slots {0,1} -> seat 0, {2,3} -> seat 1), check/call all streets, reveal board {4,5,6,7,8}, and showdown!
    {
        std::vector<uint8_t> holes = {0U, 1U, 2U, 3U};
        const auto pl_dig = eosio::sha256(reinterpret_cast<const char*>(holes.data()), 4U);
        const auto qn = eosio::sha256("hc_ok", 5U);
        const auto prev_h = ptbls.get(1ULL).prev_state_hash;
        const uint8_t btn = ptbls.get(1ULL).button_seat;
        const char* btn_lbl = (btn == 0U) ? d0_lbl : d1_lbl;
        const eosio::name btn_p = (btn == 0U) ? p0 : p1;
        const auto b122 = make_body_122_test(1ULL, hid, 5U, 1U, static_cast<uint8_t>(paradice::poker_phase::HOLE_DEAL),
                                             btn, btn_p, 0U, 0LL, ptbls.get(1ULL).pot_spx, cnone, qn, pl_dig);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, btn_lbl, std::strlen(btn_lbl),
                                                                    make_state_hash_217_test(cid, self, prev_h, b122.data()));
        con.postholecom(1ULL, hid, 5U, prev_h, holes, qn, sig);
    }
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::HOLE_DEAL),
                 "ZK-02: must stay in HOLE_DEAL until peer hole shares submitted");

    uint32_t nonce_ctr = 1U;
    auto do_bet_act = [&](uint8_t act_enum, int64_t amt) {
        const auto tbl = ptbls.get(1ULL);
        const auto dk  = dks.get(hid);
        const uint8_t sidx = tbl.action_on_seat;
        const eosio::name pl = (sidx == 0U) ? p0 : p1;
        const char* klbl = (sidx == 0U) ? d0_lbl : d1_lbl;
        std::array<uint8_t, 10> cpad{}; cpad.fill(255U);
        for (size_t i = 0U; i < dk.board_cards.size() && i < 5U; ++i) cpad[i] = dk.board_cards[i];
        const std::string ns = "c01_act_" + std::to_string(nonce_ctr++);
        const auto qn = eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size()));
        const auto b122 = make_body_122_test(1ULL, hid, tbl.state_seq + 1U, 1U, tbl.street, sidx, pl,
                                             act_enum, amt, tbl.pot_spx, cpad, qn);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, klbl, std::strlen(klbl),
                                                                    make_state_hash_217_test(cid, self, tbl.prev_state_hash, b122.data()));
        eosio::test_env::set_auth(pl, true);
        con.playeract(pl, 1ULL, hid, tbl.state_seq + 1U, tbl.prev_state_hash, act_enum, amt, {}, {}, qn, sig);
    };

    auto submit_shares = [&](uint8_t s, uint8_t target_type, const std::vector<uint8_t>& slots) {
        const auto tbl = ptbls.get(1ULL);
        const auto& cur_deck = dks.get(hid).encrypted_cards;
        const eosio::name pl = (s == 0U) ? p0 : p1;
        const char* klbl = (s == 0U) ? d0_lbl : d1_lbl;
        std::vector<std::vector<uint8_t>> shs, prfs;
        for (uint8_t sl : slots) {
            r255::ristretto_point c1_pt{};
            eosio::check(r255::ristretto255_decode_non_identity(cur_deck[sl].data(), c1_pt), "decode c1 decshare");
            r255::bytes32 c1_arr{};
            std::memcpy(c1_arr.data(), cur_deck[sl].data(), 32U);
            const auto d_pt = r255::ristretto255_encode(r255::point_scalarmult(c1_pt, x_slot[s][sl].data()));
            uint8_t ks[3U] = {s, sl, target_type};
            const auto k_d = r255::hash_to_scalar("C01_DEC_K", 9U, ks, 3U, true);
            const auto dctx = make_decshare_ctx_v2_test(cid, self, 1ULL, hid, s, sl);
            const auto prf = build_chaum_pedersen_dleq_96b_v2(
                r255::G_RISTRETTO_BYTES, pk_slot[s][sl], c1_arr, d_pt, x_slot[s][sl], k_d, dctx.data(), dctx.size()
            );
            eosio::check(r255::verify_decshare_dleq_96b(cid, self, 1ULL, hid, s, sl, pk_slot[s][sl].data(), c1_arr.data(), d_pt.data(), prf),
                         "verify_decshare_dleq_96b self-check failed");
            shs.emplace_back(d_pt.begin(), d_pt.end());
            prfs.push_back(prf);
        }
        const auto pl_dig = eosio::sha256(reinterpret_cast<const char*>(slots.data()), static_cast<uint32_t>(slots.size()));
        const std::string ns = "c01_dec_" + std::to_string(nonce_ctr++);
        const auto qn = eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size()));
        const auto b122 = make_body_122_test(1ULL, hid, tbl.state_seq + 1U, 1U, tbl.phase, s, pl,
                                             0U, 0LL, tbl.pot_spx, cnone, qn, pl_dig);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, klbl, std::strlen(klbl),
                                                                    make_state_hash_217_test(cid, self, tbl.prev_state_hash, b122.data()));
        eosio::test_env::set_auth(pl, true);
        con.submdecshare(pl, 1ULL, hid, tbl.state_seq + 1U, tbl.prev_state_hash, target_type, slots, shs, prfs, false, qn, sig);
    };

    // ZK-02: Both seats submit peer hole-slot decryption shares to enter BETTING_PREFLOP
    submit_shares(0U, 0U, {2U, 3U});
    submit_shares(1U, 0U, {0U, 1U});
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::BETTING_PREFLOP), "must enter BETTING_PREFLOP");

    // Preflop: SB calls, BB checks -> REVEAL_FLOP
    do_bet_act(static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL);
    do_bet_act(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL);
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::REVEAL_FLOP), "must enter REVEAL_FLOP");

    // Flop reveal {4,5,6} -> check/check -> Turn reveal {7} -> check/check -> River reveal {8} -> check/check -> SHOWDOWN!
    submit_shares(0U, 1U, {4U, 5U, 6U});
    submit_shares(1U, 1U, {4U, 5U, 6U});
    eosio::check(dks.get(hid).board_cards.size() == 3U, "3 flop cards decrypted via C-01 telescopic offset cancellation");
    do_bet_act(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL);
    do_bet_act(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL);

    submit_shares(0U, 1U, {7U});
    submit_shares(1U, 1U, {7U});
    do_bet_act(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL);
    do_bet_act(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL);

    submit_shares(0U, 1U, {8U});
    submit_shares(1U, 1U, {8U});
    eosio::check(dks.get(hid).board_cards.size() == 5U, "5 board cards decrypted");
    do_bet_act(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL);
    do_bet_act(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL);
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::SHOWDOWN), "must enter SHOWDOWN");

    // Submit hole card decryption shares for {0,1,2,3} from both seats and decrypt via `decrypt_card_from_shares_32b`
    submit_shares(0U, 0U, {0U, 1U, 2U, 3U});
    submit_shares(1U, 0U, {0U, 1U, 2U, 3U});

    std::vector<uint8_t> hole_flat(4U, 255U);
    {
        const auto& cur_deck = dks.get(hid).encrypted_cards;
        for (uint8_t sl = 0U; sl < 4U; ++sl) {
            r255::ristretto_point c1_pt{};
            eosio::check(r255::ristretto255_decode_non_identity(cur_deck[sl].data(), c1_pt), "decode hole c1");
            const auto d0_b = r255::ristretto255_encode(r255::point_scalarmult(c1_pt, x_slot[0U][sl].data()));
            const auto d1_b = r255::ristretto255_encode(r255::point_scalarmult(c1_pt, x_slot[1U][sl].data()));
            uint8_t sh64[64U] = {0U};
            std::memcpy(sh64,        d0_b.data(), 32U);
            std::memcpy(sh64 + 32U,  d1_b.data(), 32U);
            int32_t cid_i32 = -1;
            eosio::check(
                r255::decrypt_card_from_shares_32b(52U, cur_deck[sl].data(), cur_deck[sl].data() + 32U, sh64, 2U, cid_i32) &&
                cid_i32 >= 0,
                "decrypt_card_from_shares_32b failed on hole card"
            );
            hole_flat[sl] = static_cast<uint8_t>(cid_i32);
        }
    }
    con.showdown(1ULL, hid, {0U, 1U}, hole_flat, {});
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::SETTLED), "showdown must transition to SETTLED");
    con.settlehand(1ULL, hid);
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::IDLE), "settlehand must return table to IDLE");
    eosio::check(paradice::slot_pks_table(self, hid).begin() == paradice::slot_pks_table(self, hid).end(),
                 "settlehand must erase all slotpks rows including 0xFF shuffle pubkey slot");
}

void test_r2_authsession_1tap_buyin_spade_play_and_adversarial_isolation() {
    eosio::test_env::set_allow_synthetic_sig_recovery(false);

    // 1. Verify exact ABI binary serialization byte lengths (`55B` authsession, `17B` revokesess, `12B` expiressess)
    {
        eosio::public_key sample_pk = eosio::test_crypto::derive_pubkey_from_label(1U, "abi_len_chk", 11U);
        const auto p_auth = eosio::pack(std::make_tuple("alice"_n, uint64_t(1ULL), uint8_t(0U), sample_pk, uint32_t(7200U)));
        const auto p_rev  = eosio::pack(std::make_tuple("alice"_n, uint64_t(1ULL), uint8_t(0U)));
        const auto p_exp  = eosio::pack(std::make_tuple("caller"_n, uint32_t(64U)));
        eosio::check(p_auth.size() == 55U, "authsession packed payload must be exact 55 bytes");
        eosio::check(p_rev.size()  == 17U, "revokesess packed payload must be exact 17 bytes");
        eosio::check(p_exp.size()  == 12U, "expiressess packed payload must be exact 12 bytes");
    }

    const eosio::name self  = "paradice.r2"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name lp    = "lp.r2"_n;
    const eosio::name alice = "alice.mob"_n;
    const eosio::name bob   = "bob.bot"_n;
    const eosio::name eve   = "eve.rogue"_n;
    const eosio::name g1    = "cg1.r2"_n;
    const eosio::name g2    = "cg2.r2"_n;
    const eosio::name g3    = "cg3.r2"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify_spx(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1810000000U;

    const eosio::checksum256 cid = eosio::sha256("SP8DE_R2_AUTHSESSION_CID", 24U);
    const char* ca_lbl    = "r2_ca_key";
    const char* sess1_lbl = "r2_android_keystore_sess_1";
    const char* sess2_lbl = "r2_android_keystore_sess_2";
    const char* bob_lbl   = "r2_bob_hw_key";
    const char* eve_lbl   = "r2_eve_rogue_key";
    std::array<uint8_t, 64> bob_xy{}, cg_xy{};
    const auto ca_pk    = eosio::test_crypto::derive_pubkey_from_label(1U, ca_lbl,    std::strlen(ca_lbl));
    const auto sess1_pk = eosio::test_crypto::derive_pubkey_from_label(1U, sess1_lbl, std::strlen(sess1_lbl));
    const auto sess2_pk = eosio::test_crypto::derive_pubkey_from_label(1U, sess2_lbl, std::strlen(sess2_lbl));
    const auto k1_pk    = eosio::test_crypto::derive_pubkey_from_label(0U, "r2_k1_bad", 9U);
    const auto bob_pk   = eosio::test_crypto::derive_pubkey_from_label(1U, bob_lbl,   std::strlen(bob_lbl), &bob_xy);

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, tok, "quant.random"_n, "spade.migr"_n, "spade.treas"_n, cid, ca_pk, ca_pk);
    {
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.ticket_ack_quorum = 1U;
        cfg_tbl.set(cfg, self);
    }

    auto make_cert72 = [&](uint32_t serial, const std::array<uint8_t, 64>& xy) {
        std::vector<uint8_t> c(72U, 0U);
        c[2U] = 1U; c[3U] = 0U;
        write_le32_test(c.data() + 4U, serial);
        std::memcpy(c.data() + 8U, xy.data(), 64U);
        return c;
    };

    // Seed rake.lp, dice.lp, Bob's sparring bot device, TV guardian, and 3 chip generators
    notify_spx.on_spx_transfer(lp, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");
    notify_spx.on_spx_transfer(lp, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "lp_deposit:dice.lp");

    eosio::test_env::set_auth(bob, true);
    const auto bcert = make_cert72(301U, bob_xy);
    con.regdevice(bob, bob_pk, 301U, bcert, eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), r255::compute_hbbi_hw_cert_digest_v2(cid, self, bob, bcert)), make_dev_pop_sig(bob_lbl, cid, self, bob, 301U, bob_pk));
    notify_spx.on_spx_transfer(bob, self, eosio::asset(100000000LL, paradice::SPX_SYMBOL), "dev_stake:1");

    const eosio::name tv_own = "tvg.r2"_n;
    eosio::test_env::set_auth(tv_own, true);
    con.regtvguard(tv_own, ca_pk, eosio::checksum256(r255::scalarmult_base_bytes(r255::u64_to_scalar_le(55ULL).data())));
    notify_spx.on_spx_transfer(tv_own, self, eosio::asset(600000000LL, paradice::SPX_SYMBOL), "tvguard_bond:1");

    const std::array<eosio::name, 3> cgs = {g1, g2, g3};
    for (size_t idx = 0U; idx < 3U; ++idx) {
        const std::string glbl = "r2_cg_" + std::to_string(idx);
        const auto gpk = eosio::test_crypto::derive_pubkey_from_label(1U, glbl.data(), glbl.size(), &cg_xy);
        eosio::test_env::set_auth(cgs[idx], true);
        const auto cert = make_cert72(static_cast<uint32_t>(401U + idx), cg_xy);
        con.regchipgen(cgs[idx], gpk, static_cast<uint32_t>(401U + idx), cert,
                       eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), r255::compute_hbbi_hw_cert_digest_v2(cid, self, cgs[idx], cert)));
        notify_spx.on_spx_transfer(cgs[idx], self, eosio::asset(2000000000LL, paradice::SPX_SYMBOL), "chip_bond:" + std::to_string(idx + 1U));
        for (uint64_t seq = 1ULL; seq <= 3ULL; ++seq) {
            const auto a0 = r255::u64_to_scalar_le((idx + 1U) * 500ULL + seq);
            const auto a1 = r255::u64_to_scalar_le((idx + 1U) * 700ULL + seq);
            const eosio::checksum256 c0_v(r255::scalarmult_base_bytes(a0.data()));
            const eosio::checksum256 c1_v(r255::scalarmult_base_bytes(a1.data()));
            const eosio::checksum256 cm = make_ticket_commit_v2_test(idx + 1U, seq, c0_v);
            const eosio::checksum256 fd = eosio::sha256("r2_fd", 5U);
            const auto hwd = r255::compute_ticket_hw_sig_digest_v3(cid, self, cgs[idx], idx + 1U, seq, fd, cm);
            con.committicket(cgs[idx], idx + 1U, seq, cm, {c0_v, c1_v, c1_v}, {std::vector<uint8_t>(68U, 1U)}, {}, fd,
                             eosio::test_crypto::sign_digest_from_label(1U, glbl.data(), glbl.size(), hwd));
            const uint64_t tid = paradice::config_singleton(self, self.value).get().next_ticket_id - 1ULL;
            eosio::test_env::set_auth(tv_own, true);
            con.ackticket(tv_own, tid);
            eosio::test_env::set_auth(cgs[idx], true);
        }
    }

    // Create Table 1 (1v1 Heads-Up) & Table 2 (for cross-table replay rejection)
    eosio::test_env::set_auth(bob, true);
    con.createptable(bob, 0U, 1U, eosio::checksum256{}, 2U, 5000LL, 10000LL, 100000LL, 1000000LL, 75U, 50000LL, true, 30U);
    con.createptable(bob, 0U, 1U, eosio::checksum256{}, 2U, 5000LL, 10000LL, 100000LL, 1000000LL, 75U, 50000LL, true, 30U);
    notify_spx.on_spx_transfer(bob, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "pjoin:1:1:1:0");

    // --- Adversarial `authsession` parameter & permission guards ---
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(alice, "spade.play"_n, true); // ONLY child gameplay permission, NO @active!
    expect_throws_chk([&]() {
        con.authsession(alice, 1ULL, 0U, sess1_pk, 7200U);
    }, "authsession must reject child permission @spade.play (requires @active)");

    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(alice, true); // @active granted
    expect_throws_chk([&]() { con.authsession(alice, 1ULL, 0U, sess1_pk, 0U); }, "ttl_sec == 0 must revert");
    expect_throws_chk([&]() { con.authsession(alice, 1ULL, 0U, sess1_pk, 7201U); }, "ttl_sec > 7200 must revert");
    expect_throws_chk([&]() { con.authsession(alice, 1ULL, 0U, k1_pk, 3600U); }, "PUB_K1 session key must revert");
    expect_throws_chk([&]() { con.authsession(alice, 1ULL, 1U, sess1_pk, 3600U); }, "seat occupied by Bob must revert");

    // --- 1-Tap Anchor `esr://` Bundle: `[authsession(alice, 1, 0, sess1_pk, 3600), transfer("buyin:1:0")]` ---
    con.authsession(alice, 1ULL, 0U, sess1_pk, 3600U);
    // Buying in to wrong table or wrong seat with no matching authsession -> REJECTED!
    expect_throws_chk([&]() {
        notify_spx.on_spx_transfer(alice, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "buyin:2:0");
    }, "buyin on table 2 without table-2 authsession must revert");
    notify_spx.on_spx_transfer(alice, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "buyin:1:0");

    paradice::poker_tables_table ptbls(self, self.value);
    paradice::sessions_table sess(self, self.value);
    eosio::check(ptbls.get(1ULL).chairs[0U].player == alice && ptbls.get(1ULL).chairs[0U].device_pubkey == sess1_pk,
                 "buyin:1:0 must bind Alice's seat to sess1_pk");
    eosio::check(sess.get(1ULL).allowed_actions_mask == paradice::GAMEPLAY_SESSION_ALLOWED_MASK,
                 "allowed_actions_mask must be strictly gameplay-only (0x3F)");

    // --- Switch Alice strictly to child permission `alice@spade.play` (ZERO @active authority!) ---
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth_perm(alice, "spade.play"_n, true);
    eosio::test_env::set_auth(bob, true);

    // Every non-gameplay / withdrawal / vault / unbond / session-management action MUST REVERT under `alice@spade.play`!
    expect_throws_chk([&]() { con.leaveptable(alice, 1ULL, 0U); }, "@spade.play must NOT leaveptable while session active");
    expect_throws_chk([&]() { con.sitout(alice, 1ULL, 0U); }, "@spade.play must NOT sitout");
    expect_throws_chk([&]() { con.reqlpwithdr(alice, "rake.lp"_n, 1ULL); }, "@spade.play must NOT reqlpwithdr");
    expect_throws_chk([&]() { con.claimlpwd(alice, "rake.lp"_n, 1ULL); }, "@spade.play must NOT claimlpwd");
    expect_throws_chk([&]() { con.createvault(alice, 2ULL, 8000U, false, {}); }, "@spade.play must NOT createvault");
    expect_throws_chk([&]() { con.withdrawvt(alice, 1ULL, 1ULL); }, "@spade.play must NOT withdrawvt");
    expect_throws_chk([&]() { con.wdfirstloss(alice, 1ULL, eosio::asset(10000LL, paradice::SPX_SYMBOL)); }, "@spade.play must NOT wdfirstloss");
    expect_throws_chk([&]() { con.requnbonddev(alice, 2ULL, eosio::asset(10000LL, paradice::SPX_SYMBOL)); }, "@spade.play must NOT requnbonddev");
    expect_throws_chk([&]() { con.claimunbond(alice, 2ULL); }, "@spade.play must NOT claimunbond");
    expect_throws_chk([&]() { con.cancelbet(alice, 1ULL, 1ULL); }, "@spade.play must NOT cancelbet");
    expect_throws_chk([&]() { con.buycred(alice, 5ULL); }, "@spade.play must NOT buycred");
    expect_throws_chk([&]() { con.revokesess(alice, 1ULL, 0U); }, "@spade.play must NOT revokesess");
    expect_throws_chk([&]() { con.authsession(alice, 1ULL, 0U, sess2_pk, 3600U); }, "@spade.play must NOT mint new authsession");

    // --- Positive Zero-Popup Gameplay Hand under `alice@spade.play` + `sess1_pk` P-256 `SIG_R1_` ---
    con.starthand(alice, 1ULL);
    const uint64_t hid = ptbls.get(1ULL).current_hand_id;
    paradice::decks_table dks(self, self.value);

    // ZK-01: Commit shuffle pubkeys for Alice (`alice@spade.play` + `sess1_lbl`) & Bob (`bob_lbl`)
    for (uint8_t s = 0U; s < 2U; ++s) {
        const r255::bytes32 x0 = r255::u64_to_scalar_le(100ULL + s);
        const r255::bytes32 pk0 = r255::scalarmult_base_bytes(x0.data());
        const auto pok = r255::prove_shufpk_pok_64b(cid, 1ULL, hid, s, x0.data(), pk0.data(), nullptr);
        const std::vector<uint8_t> pkv(pk0.begin(), pk0.end());
        const auto dig = r255::compute_commitshufpk_sig_digest_v2(cid, self, 1ULL, hid, s, pkv, pok);
        const eosio::name act_p = (s == 0U) ? alice : bob;
        const char* klbl        = (s == 0U) ? sess1_lbl : bob_lbl;
        con.commitshufpk(act_p, 1ULL, hid, pkv, pok,
                         eosio::test_crypto::sign_digest_from_label(1U, klbl, std::strlen(klbl), dig, true));
    }
    r255::bytes32 jpk_r2{};
    std::memcpy(jpk_r2.data(), dks.get(hid).joint_pk_shuf_32b.data(), 32U);

    // Shuffle by Alice (`alice@spade.play` + `sess1_lbl`) and Bob (`bob_lbl`)
    const auto g_c1 = r255::scalarmult_base_bytes(r255::u64_to_scalar_le(31337ULL).data());
    auto valid_cards = make_joint_encrypted_cards_test(52U, jpk_r2, 31337ULL);

    auto calc_shuf_hash = [&](uint8_t s, eosio::name actor, uint32_t seq_no, const std::vector<uint8_t>& prf, const eosio::checksum256& qn) {
        std::vector<eosio::checksum256> leaves;
        for (const auto& ct : valid_cards) leaves.push_back(eosio::sha256(reinterpret_cast<const char*>(ct.data()), 64U));
        while (leaves.size() > 1U) {
            std::vector<eosio::checksum256> nxt;
            for (size_t i = 0U; i < leaves.size(); i += 2U) {
                const auto l = leaves[i].extract_as_byte_array();
                const auto r = ((i + 1U < leaves.size()) ? leaves[i + 1U] : leaves[i]).extract_as_byte_array();
                uint8_t pb[64U];
                std::memcpy(pb, l.data(), 32U); std::memcpy(pb + 32U, r.data(), 32U);
                nxt.push_back(eosio::sha256(reinterpret_cast<const char*>(pb), 64U));
            }
            leaves = std::move(nxt);
        }
        const auto ph = eosio::sha256(reinterpret_cast<const char*>(prf.data()), static_cast<uint32_t>(prf.size()));
        uint8_t pl_pre[64U];
        std::memcpy(pl_pre, leaves[0U].extract_as_byte_array().data(), 32U);
        std::memcpy(pl_pre + 32U, ph.extract_as_byte_array().data(), 32U);
        const auto pld = eosio::sha256(reinterpret_cast<const char*>(pl_pre), 64U);
        std::array<uint8_t, 10> cnone{}; cnone.fill(255U);
        const auto b122 = make_body_122_test(1ULL, hid, seq_no, 1U, static_cast<uint8_t>(paradice::poker_phase::SHUFFLE_CHAIN),
                                             s, actor, 0U, 0LL, ptbls.get(1ULL).pot_spx, cnone, qn, pld);
        return make_state_hash_217_test(cid, self, ptbls.get(1ULL).prev_state_hash, b122.data());
    };

    const std::vector<uint8_t> syn_prf0 = wrap_shuf_env2_test(jpk_r2.data(), make_shuf_ctx_49b_test(cid, 1ULL, hid, 0U), std::vector<uint8_t>(64U, 0x5AU));
    const std::vector<uint8_t> syn_prf1 = wrap_shuf_env2_test(jpk_r2.data(), make_shuf_ctx_49b_test(cid, 1ULL, hid, 1U), std::vector<uint8_t>(64U, 0x5AU));
    const auto qn_s0 = eosio::sha256("r2_s0", 5U);
    const auto h_s0  = calc_shuf_hash(0U, alice, 1U, syn_prf0, qn_s0);

    // Forged signature (wrong key) and malleable high-S signature MUST REVERT!
    expect_throws_chk([&]() {
        con.submshuffle(alice, 1ULL, hid, 1U, ptbls.get(1ULL).prev_state_hash, valid_cards, syn_prf0, qn_s0,
                        eosio::test_crypto::sign_digest_from_label(1U, eve_lbl, std::strlen(eve_lbl), h_s0));
    }, "forged session signature must revert");
    expect_throws_chk([&]() {
        auto sig_high_s = eosio::test_crypto::sign_digest_from_label(1U, sess1_lbl, std::strlen(sess1_lbl), h_s0, true);
        const auto& cp_r1 = eosio::detail::ec::params_for_curve(1U);
        const auto s_u256 = eosio::detail::ec::u256_from_be(sig_high_s.data.data() + 33U);
        const auto s_neg  = eosio::detail::ec::mod_neg(s_u256, cp_r1.n);
        eosio::detail::ec::u256_to_be(s_neg, sig_high_s.data.data() + 33U);
        sig_high_s.data[0U] = static_cast<uint8_t>(31U + ((sig_high_s.data[0U] - 31U) ^ 1U));
        con.submshuffle(alice, 1ULL, hid, 1U, ptbls.get(1ULL).prev_state_hash, valid_cards, syn_prf0, qn_s0, sig_high_s);
    }, "high-S P-256 session signature must revert");

    // Canonical low-S `SIG_R1_` from Android Keystore `sess1_lbl` under `alice@spade.play` SUCCEEDS!
    con.submshuffle(alice, 1ULL, hid, 1U, ptbls.get(1ULL).prev_state_hash, valid_cards, syn_prf0, qn_s0,
                    eosio::test_crypto::sign_digest_from_label(1U, sess1_lbl, std::strlen(sess1_lbl), h_s0, true));

    const auto qn_s1 = eosio::sha256("r2_s1", 5U);
    const auto h_s1  = calc_shuf_hash(1U, bob, 2U, syn_prf1, qn_s1);
    con.submshuffle(bob, 1ULL, hid, 2U, ptbls.get(1ULL).prev_state_hash, valid_cards, syn_prf1, qn_s1,
                    eosio::test_crypto::sign_digest_from_label(1U, bob_lbl, std::strlen(bob_lbl), h_s1, true));

    // Rekeyslots for Alice (`alice@spade.play`) & Bob, postholecom, peer hole shares, then Alice raises & Bob folds -> Alice wins pot!
    r255::ristretto_point c1_pt{};
    eosio::check(r255::ristretto255_decode_non_identity(g_c1.data(), c1_pt), "decode g_c1");
    std::array<std::array<r255::bytes32, 52>, 2> sx{};
    for (uint8_t s = 0U; s < 2U; ++s) {
        std::vector<std::vector<uint8_t>> pks(52U), offs(52U);
        const r255::bytes32 x0 = r255::u64_to_scalar_le(100ULL + s);
        const r255::bytes32 pk0 = r255::scalarmult_base_bytes(x0.data());
        r255::ristretto_point pk0_pt{};
        eosio::check(r255::ristretto255_decode_non_identity(pk0.data(), pk0_pt), "decode pk0");
        std::vector<uint8_t> batch(pk0.begin(), pk0.end());
        for (uint8_t i = 0U; i < 52U; ++i) {
            uint8_t sb[2U] = {s, i};
            sx[s][i] = r255::hash_to_scalar("R2_SLOT_X", 9U, sb, 2U, true);
            const auto pki = r255::scalarmult_base_bytes(sx[s][i].data());
            r255::ristretto_point pki_pt{};
            eosio::check(r255::ristretto255_decode_non_identity(pki.data(), pki_pt), "decode pki");
            const auto dx  = r255::sc_sub_mod_l(sx[s][i], x0);
            const auto dpk = r255::ristretto255_encode(r255::point_sub(pki_pt, pk0_pt));
            const auto w   = r255::ristretto255_encode(r255::point_scalarmult(c1_pt, dx.data()));
            pks[i].assign(pki.begin(), pki.end());
            offs[i].assign(w.begin(), w.end());
            const auto kn = r255::hash_to_scalar("R2_SLOT_K", 9U, sb, 2U, true);
            const auto ctx72 = make_rekey_ctx_v2_test(cid, self, 1ULL, hid, s, i);
            const auto prf = build_chaum_pedersen_dleq_96b_v2(
                r255::G_RISTRETTO_BYTES, dpk, g_c1, w, dx, kn, ctx72.data(), ctx72.size()
            );
            batch.insert(batch.end(), prf.begin(), prf.end());
        }
        const auto bh = eosio::sha256(reinterpret_cast<const char*>(batch.data()), static_cast<uint32_t>(batch.size()));
        const std::string ns = "r2_rk_" + std::to_string(s);
        const auto qn = eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size()));
        std::array<uint8_t, 10> cnone{}; cnone.fill(255U);
        const eosio::name act_p = (s == 0U) ? alice : bob;
        const char* klbl = (s == 0U) ? sess1_lbl : bob_lbl;
        const auto prev_h = ptbls.get(1ULL).prev_state_hash;
        const auto b122 = make_body_122_test(1ULL, hid, ptbls.get(1ULL).state_seq + 1U, 1U,
                                             static_cast<uint8_t>(paradice::poker_phase::SLOT_REKEY),
                                             s, act_p, 0U, 0LL, ptbls.get(1ULL).pot_spx, cnone, qn, bh);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, klbl, std::strlen(klbl),
                                                                    make_state_hash_217_test(cid, self, prev_h, b122.data()));
        con.rekeyslots(act_p, 1ULL, hid, ptbls.get(1ULL).state_seq + 1U, prev_h, pks, offs, bh, batch, qn, sig);
    }

    // postholecom signed by button (Alice `sess1_lbl` or Bob `bob_lbl`), followed by ZK-02 peer hole shares
    {
        std::vector<uint8_t> holes = {0U, 1U, 2U, 3U};
        const auto pld = eosio::sha256(reinterpret_cast<const char*>(holes.data()), 4U);
        const auto qn  = eosio::sha256("r2_hc", 5U);
        std::array<uint8_t, 10> cnone{}; cnone.fill(255U);
        const uint8_t btn = ptbls.get(1ULL).button_seat;
        const eosio::name btn_p = (btn == 0U) ? alice : bob;
        const char* klbl = (btn == 0U) ? sess1_lbl : bob_lbl;
        const auto prev_h = ptbls.get(1ULL).prev_state_hash;
        const auto b122 = make_body_122_test(1ULL, hid, 5U, 1U, static_cast<uint8_t>(paradice::poker_phase::HOLE_DEAL),
                                             btn, btn_p, 0U, 0LL, ptbls.get(1ULL).pot_spx, cnone, qn, pld);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, klbl, std::strlen(klbl),
                                                                    make_state_hash_217_test(cid, self, prev_h, b122.data()));
        con.postholecom(1ULL, hid, 5U, prev_h, holes, qn, sig);

        const auto& cur_dk = dks.get(hid);
        for (uint8_t s = 0U; s < 2U; ++s) {
            const std::vector<uint8_t> pslots = (s == 0U) ? std::vector<uint8_t>{2U, 3U} : std::vector<uint8_t>{0U, 1U};
            std::vector<std::vector<uint8_t>> shs, prfs;
            for (uint8_t sl : pslots) {
                const auto sp = build_decshare_test(cid, self, 1ULL, hid, s, sl, sx[s][sl], cur_dk.encrypted_cards[sl].data());
                shs.push_back(sp.first);
                prfs.push_back(sp.second);
            }
            const auto tcur = ptbls.get(1ULL);
            const eosio::name act_p = (s == 0U) ? alice : bob;
            const char* sklbl       = (s == 0U) ? sess1_lbl : bob_lbl;
            const std::string nstr  = "r2_hd_ds_" + std::to_string(s);
            const auto dqn = eosio::sha256(nstr.data(), static_cast<uint32_t>(nstr.size()));
            const auto dpl = eosio::sha256(reinterpret_cast<const char*>(pslots.data()), static_cast<uint32_t>(pslots.size()));
            const auto db122 = make_body_122_test(1ULL, hid, tcur.state_seq + 1U, 1U, tcur.phase, s, act_p,
                                                  0U, 0LL, tcur.pot_spx, cnone, dqn, dpl);
            const auto dsig = eosio::test_crypto::sign_digest_from_label(1U, sklbl, std::strlen(sklbl),
                                                                         make_state_hash_217_test(cid, self, tcur.prev_state_hash, db122.data()), true);
            con.submdecshare(act_p, 1ULL, hid, tcur.state_seq + 1U, tcur.prev_state_hash, 0U, pslots, shs, prfs, false, dqn, dsig);
        }
    }

    // Alice raises to 30,000 under `alice@spade.play`; Bob folds (releasing 48 undealt scalars) -> SETTLED -> settlehand!
    {
        std::array<uint8_t, 10> cnone{}; cnone.fill(255U);
        const auto tbl1 = ptbls.get(1ULL);
        const uint8_t first_s = tbl1.action_on_seat;
        eosio::check(first_s == 0U, "Alice (button/SB in HU) acts first preflop");
        const auto qn_a = eosio::sha256("r2_bet_a", 8U);
        const uint32_t seq_a = tbl1.state_seq + 1U;
        const auto b_a = make_body_122_test(1ULL, hid, seq_a, 1U, tbl1.street, 0U, alice,
                                            static_cast<uint8_t>(paradice::action_type_enum::ACT_RAISE),
                                            30000LL, tbl1.pot_spx, cnone, qn_a);
        const auto sig_a = eosio::test_crypto::sign_digest_from_label(1U, sess1_lbl, std::strlen(sess1_lbl),
                                                                      make_state_hash_217_test(cid, self, tbl1.prev_state_hash, b_a.data()));
        con.playeract(alice, 1ULL, hid, seq_a, tbl1.prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_RAISE), 30000LL, {}, {}, qn_a, sig_a);

        std::vector<uint8_t> fslots;
        std::vector<std::vector<uint8_t>> fscalars;
        for (uint8_t sl = 4U; sl < 52U; ++sl) {
            fslots.push_back(sl);
            fscalars.emplace_back(sx[1U][sl].begin(), sx[1U][sl].end());
        }
        const auto tbl2 = ptbls.get(1ULL);
        const auto qn_b = eosio::sha256("r2_fold_b", 9U);
        const uint32_t seq_b = tbl2.state_seq + 1U;
        const auto fold_dig = compute_fold_payload_digest_test(fslots, fscalars);
        const auto b_b = make_body_122_test(1ULL, hid, seq_b, 1U, tbl2.street, 1U, bob,
                                            static_cast<uint8_t>(paradice::action_type_enum::ACT_FOLD),
                                            0LL, tbl2.pot_spx, cnone, qn_b, fold_dig);
        const auto sig_b = eosio::test_crypto::sign_digest_from_label(1U, bob_lbl, std::strlen(bob_lbl),
                                                                      make_state_hash_217_test(cid, self, tbl2.prev_state_hash, b_b.data()));
        con.playeract(bob, 1ULL, hid, seq_b, tbl2.prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_FOLD), 0LL, fslots, fscalars, qn_b, sig_b);
        con.settlehand(1ULL, hid);
        eosio::check(ptbls.get(1ULL).chairs[0U].stack_spx == 510000LL, "Alice stack must increase by Bob's 1.0000 SPX BB");
    }

    // --- `revokesess`, Session Rotation, TTL Expiry & Permissionless Eviction Cashout to `alice` ---
    eosio::test_env::set_auth(alice, true); // Anchor @active revokes sess1
    con.revokesess(alice, 1ULL, 0U);
    eosio::check(sess.get(1ULL).status == static_cast<uint8_t>(paradice::gameplay_session_status::REVOKED), "sess1 must be REVOKED");

    // Rotating to sess2 while IDLE re-enables gameplay, then advancing past TTL expires sess2!
    con.authsession(alice, 1ULL, 0U, sess2_pk, 600U);
    eosio::test_env::mock_now_sec() += 601U;

    // Permissionless eviction by `eve` (with NO `alice` auth!) returns Alice's exact 51.0000 SPX strictly to `alice`!
    eosio::test_env::clear_auth();
    eosio::test_env::set_auth(eve, true);
    eosio::test_env::clear_dispatched_actions();
    con.leaveptable(alice, 1ULL, 0U);
    {
        bool paid_alice_exact = false;
        for (const auto& act : eosio::test_env::dispatched_actions()) {
            if (act.account == tok && act.act_name == "transfer"_n) {
                const auto targs = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
                eosio::check(std::get<1>(targs) == alice, "cashout recipient MUST be strictly alice, never caller eve!");
                eosio::check(std::get<2>(targs).amount == 510000LL, "cashout amount must be 51.0000 SPX");
                paid_alice_exact = true;
            }
        }
        eosio::check(paid_alice_exact, "permissionless eviction of expired session chair must transfer stack to alice");
    }

    // `expiressess` reclaims both terminal session rows & ephemeral device rows!
    con.expiressess(eve, 16U);
    eosio::check(sess.begin() == sess.end(), "expiressess must prune terminal unseated session rows");
}

void test_c05_spin_reject_limit_and_live_qrandom_buycred_integration() {
    eosio::test_env::set_allow_synthetic_sig_recovery(false);
    eosio::check(paradice::REJECT_LIMIT == 4294000000ULL, "C-05 REJECT_LIMIT must equal exact 4,294,000,000");
    eosio::check((paradice::REJECT_LIMIT % 1000000ULL) == 0ULL, "REJECT_LIMIT must be exact multiple of 1,000,000");

    const eosio::name pself = "paradice.c05"_n;
    const eosio::name qself = "qrandom.c05"_n;
    const eosio::name spxtk = "eosio.token"_n;
    const eosio::name qtok  = "quant.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name verif = "spade.verif"_n;
    const eosio::name treas = "spade.treas"_n;
    const eosio::name lp    = "lp.c05"_n;
    const eosio::name alice = "alice.c05"_n;
    const eosio::name cg1   = "cg1.c05"_n;
    const eosio::name cg2   = "cg2.c05"_n;
    const eosio::name cg3   = "cg3.c05"_n;

    paradice::paradice_contract pcon(pself, pself);
    paradice::paradice_contract p_notify_spx(pself, spxtk);
    qrandom_paradice::qrandom_paradice_contract qcon(qself, qself);
    qrandom_paradice::qrandom_paradice_contract q_notify_qrng(qself, qtok);
    qrandom_paradice::qrandom_paradice_contract q_notify_spx(qself, spxtk);

    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1820000000U;

    // Mirror `qrandom.c05::credits` binary rows into `test_sdk` external view (`spadegov_tests.cpp` pattern)
    auto sync_qrandom_credit_view = [&]() {
        qrandom_paradice::qrandom_paradice_contract::credits_table real_creds(qself, qself.value);
        paradice::external::qrandom_credit_table view_creds(qself, qself.value);
        for (auto it = view_creds.begin(); it != view_creds.end();) {
            it = view_creds.erase(it);
        }
        for (const auto& r : real_creds) {
            const auto packed_real = eosio::pack(r);
            const auto unpacked_v  = eosio::unpack<paradice::external::qrandom_credit_view>(packed_real);
            eosio::check(eosio::pack(unpacked_v) == packed_real, "qrandom_credit_view ABI layout mismatch");
            view_creds.emplace(qself, [&](auto& vr) { vr = unpacked_v; });
        }
    };

    // Wire live inline-action dispatcher between `paradice.c05` and `qrandom.c05`!
    int64_t qrng_retired = 0LL;
    int64_t spx_retired  = 0LL;
    eosio::test_env::set_inline_dispatcher([&](const eosio::test_env::dispatched_action& act) {
        if (act.account == qself && act.act_name == "consumecred"_n) {
            const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, uint64_t, uint64_t>>(act.packed_args);
            eosio::test_env::set_auth(pself, true);
            qcon.consumecred(std::get<0>(args), std::get<1>(args), std::get<2>(args), std::get<3>(args));
            sync_qrandom_credit_view();
        } else if (act.account == qself && act.act_name == "buycred"_n) {
            const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, uint64_t>>(act.packed_args);
            eosio::test_env::set_auth(pself, true);
            qcon.buycred(std::get<0>(args), std::get<1>(args), std::get<2>(args));
            sync_qrandom_credit_view();
        } else if (act.account == spxtk && act.act_name == "transfer"_n) {
            const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
            if (std::get<0>(args) == pself && std::get<1>(args) == qself) {
                q_notify_spx.on_spx_transfer(std::get<0>(args), std::get<1>(args), std::get<2>(args), std::get<3>(args));
                sync_qrandom_credit_view();
            }
        } else if (act.account == qtok && act.act_name == "retire"_n) {
            const auto args = eosio::unpack<std::tuple<eosio::asset, std::string>>(act.packed_args);
            qrng_retired += std::get<0>(args).amount;
        } else if (act.account == spxtk && act.act_name == "retire"_n) {
            const auto args = eosio::unpack<std::tuple<eosio::asset, std::string>>(act.packed_args);
            spx_retired += std::get<0>(args).amount;
        }
    });

    const eosio::checksum256 cid = eosio::sha256("SP8DE_C05_CID", 13U);
    const char* ca_lbl = "c05_ca";
    const char* a_lbl  = "c05_alice_dev";
    std::array<uint8_t, 64> a_xy{}, cg_xy{};
    const auto ca_pk = eosio::test_crypto::derive_pubkey_from_label(1U, ca_lbl, std::strlen(ca_lbl));
    const auto a_pk  = eosio::test_crypto::derive_pubkey_from_label(1U, a_lbl,  std::strlen(a_lbl), &a_xy);

    eosio::test_env::set_auth(admin, true);
    qcon.initconfig(admin, verif, treas, qtok, pself, 1U);
    pcon.initconfig(admin, spxtk, qself, "spade.migr"_n, treas, cid, ca_pk, ca_pk);
    {
        paradice::config_singleton cfg_tbl(pself, pself.value);
        auto cfg = cfg_tbl.get();
        cfg.ticket_ack_quorum = 1U;
        cfg_tbl.set(cfg, pself);
    }

    auto make_cert72 = [&](uint32_t serial, const std::array<uint8_t, 64>& xy) {
        std::vector<uint8_t> c(72U, 0U);
        c[2U] = 1U; c[3U] = 0U;
        write_le32_test(c.data() + 4U, serial);
        std::memcpy(c.data() + 8U, xy.data(), 64U);
        return c;
    };

    p_notify_spx.on_spx_transfer(lp, pself, eosio::asset(1000000000LL, paradice::SPX_SYMBOL), "lp_deposit:dice.lp");

    eosio::test_env::set_auth(alice, true);
    const auto acert = make_cert72(501U, a_xy);
    pcon.regdevice(alice, a_pk, 501U, acert, eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), r255::compute_hbbi_hw_cert_digest_v2(cid, pself, alice, acert)), make_dev_pop_sig(a_lbl, cid, pself, alice, 501U, a_pk));

    const eosio::name tv_own = "tvg.c05"_n;
    eosio::test_env::set_auth(tv_own, true);
    pcon.regtvguard(tv_own, ca_pk, eosio::checksum256(r255::scalarmult_base_bytes(r255::u64_to_scalar_le(88ULL).data())));
    p_notify_spx.on_spx_transfer(tv_own, pself, eosio::asset(600000000LL, paradice::SPX_SYMBOL), "tvguard_bond:1");

    const std::array<eosio::name, 3> cgs = {cg1, cg2, cg3};
    for (size_t idx = 0U; idx < 3U; ++idx) {
        const std::string glbl = "c05_cg_" + std::to_string(idx);
        const auto gpk = eosio::test_crypto::derive_pubkey_from_label(1U, glbl.data(), glbl.size(), &cg_xy);
        eosio::test_env::set_auth(cgs[idx], true);
        const auto cert = make_cert72(static_cast<uint32_t>(601U + idx), cg_xy);
        pcon.regchipgen(cgs[idx], gpk, static_cast<uint32_t>(601U + idx), cert,
                        eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), r255::compute_hbbi_hw_cert_digest_v2(cid, pself, cgs[idx], cert)));
        p_notify_spx.on_spx_transfer(cgs[idx], pself, eosio::asset(2000000000LL, paradice::SPX_SYMBOL), "chip_bond:" + std::to_string(idx + 1U));
        for (uint64_t seq = 1ULL; seq <= 2ULL; ++seq) {
            const auto a0 = r255::u64_to_scalar_le((idx + 1U) * 900ULL + seq);
            const auto a1 = r255::u64_to_scalar_le((idx + 1U) * 950ULL + seq);
            const eosio::checksum256 c0_v(r255::scalarmult_base_bytes(a0.data()));
            const eosio::checksum256 c1_v(r255::scalarmult_base_bytes(a1.data()));
            const eosio::checksum256 cm = make_ticket_commit_v2_test(idx + 1U, seq, c0_v);
            const eosio::checksum256 fd = eosio::sha256("c05_fd", 6U);
            const auto hwd = r255::compute_ticket_hw_sig_digest_v3(cid, pself, cgs[idx], idx + 1U, seq, fd, cm);
            pcon.committicket(cgs[idx], idx + 1U, seq, cm, {c0_v, c1_v, c1_v}, {std::vector<uint8_t>(68U, 1U)}, {}, fd,
                              eosio::test_crypto::sign_digest_from_label(1U, glbl.data(), glbl.size(), hwd));
            const uint64_t tid = paradice::config_singleton(pself, pself.value).get().next_ticket_id - 1ULL;
            eosio::test_env::set_auth(tv_own, true);
            pcon.ackticket(tv_own, tid);
            eosio::test_env::set_auth(cgs[idx], true);
        }
    }

    // Seed `qrandom.c05` credit ledger with another account first so credit enforcement is active -> Alice (0 credits) rejected on dice!
    q_notify_qrng.on_spx_transfer(lp, qself, eosio::asset(50000LL, qrandom_paradice::QRNG_SYMBOL), "buycred");
    sync_qrandom_credit_view();
    expect_throws_chk([&]() {
        p_notify_spx.on_spx_transfer(alice, pself, eosio::asset(10000LL, paradice::SPX_SYMBOL), "dice:15:1:1:0");
    }, "C-05: dice wager without prepaid utility credits on active qrandom_contract must revert");

    // Alice buys 3 QRNG-backed credits + 3 SPX-backed credits via `paradice::on_spx_transfer("buycred")` forwarding & `paradice::buycred`!
    q_notify_qrng.on_spx_transfer(alice, qself, eosio::asset(150000LL, qrandom_paradice::QRNG_SYMBOL), "cred_escrow");
    eosio::test_env::set_auth(alice, true);
    pcon.buycred(alice, 3ULL); // mints 3 QRNG-backed credits (15.0000 QRNG)
    p_notify_spx.on_spx_transfer(alice, pself, eosio::asset(150000LL, paradice::SPX_SYMBOL), "buycred"); // forwards to qrandom.c05 -> +3 SPX-backed credits!

    {
        qrandom_paradice::qrandom_paradice_contract::credits_table qcreds(qself, qself.value);
        eosio::check(qcreds.get(alice.value).balance_credits == 6ULL, "Alice must hold 6 prepaid non-transferable utility credits");
    }

    // Dice round #1 consumes 3 of 6 pooled credits -> proportionally retires 7.5000 QRNG + 1.5000 SPX (20% of 7.5000 SPX) on use!
    p_notify_spx.on_spx_transfer(alice, pself, eosio::asset(10000LL, paradice::SPX_SYMBOL), "dice:15:1:1:0");
    eosio::check(qrng_retired == 75000LL, "C-05: dice round #1 must proportionally burn 7.5000 QRNG on credit consumption");
    eosio::check(spx_retired == 15000LL, "C-05: dice round #1 must proportionally burn 1.5000 SPX on credit consumption");

    // Dice round #2 consumes remaining 3 credits -> retires remaining 7.5000 QRNG + 1.5000 SPX (total 15.0000 QRNG + 3.0000 SPX)!
    p_notify_spx.on_spx_transfer(alice, pself, eosio::asset(10000LL, paradice::SPX_SYMBOL), "dice:15:1:1:0");
    eosio::check(qrng_retired == 150000LL, "C-05: dice round #2 must bring cumulative QRNG burn to 15.0000 QRNG");
    eosio::check(spx_retired == 30000LL, "C-05: dice round #2 must bring cumulative SPX burn to 3.0000 SPX");

    eosio::test_env::clear_inline_dispatcher();
}

// ============================================================================
// Wave R2 Dedicated Red-Team Exploit Regression Suites (ZK-01..07, HW-03, PARA-01..15)
// ============================================================================

void test_r2_zk01_02_03_04_hw03_mental_poker_and_device_pop_regressions() {
    eosio::test_env::set_allow_synthetic_sig_recovery(false);
    const eosio::name self  = "para.r2zk"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name lp    = "lp.r2zk"_n;
    const eosio::name p0    = "alice.r2zk"_n;
    const eosio::name p1    = "bob.r2zk"_n;
    const eosio::name eve   = "eve.r2zk"_n;
    const eosio::name chal  = "chal.r2zk"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify_spx(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1810000000U;

    const eosio::checksum256 cid = eosio::sha256("SP8DE_R2ZK_CHAIN_ID", 19U);
    const char* ca_lbl  = "r2zk_ca";
    const char* d0_lbl  = "r2zk_d0";
    const char* d1_lbl  = "r2zk_d1";
    const char* d2_lbl  = "r2zk_d2";
    const char* eve_lbl = "r2zk_eve";
    std::array<uint8_t, 64> d0_xy{}, d1_xy{}, d2_xy{}, eve_xy{};
    const auto ca_pk  = eosio::test_crypto::derive_pubkey_from_label(1U, ca_lbl,  std::strlen(ca_lbl));
    const auto d0_pk  = eosio::test_crypto::derive_pubkey_from_label(1U, d0_lbl,  std::strlen(d0_lbl),  &d0_xy);
    const auto d1_pk  = eosio::test_crypto::derive_pubkey_from_label(1U, d1_lbl,  std::strlen(d1_lbl),  &d1_xy);
    const auto d2_pk  = eosio::test_crypto::derive_pubkey_from_label(1U, d2_lbl,  std::strlen(d2_lbl),  &d2_xy);
    const auto eve_pk = eosio::test_crypto::derive_pubkey_from_label(1U, eve_lbl, std::strlen(eve_lbl), &eve_xy);
    (void)eve_pk;

    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, tok, "quant.random"_n, "spade.migr"_n, "spade.treas"_n, cid, ca_pk, ca_pk);
    {
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.ticket_ack_quorum = 1U;
        cfg_tbl.set(cfg, self);
    }

    auto make_cert72 = [&](uint32_t serial, const std::array<uint8_t, 64>& xy) {
        std::vector<uint8_t> c(72U, 0U);
        c[2U] = 1U; c[3U] = 0U;
        write_le32_test(c.data() + 4U, serial);
        std::memcpy(c.data() + 8U, xy.data(), 64U);
        return c;
    };

    // --- [HW-03] `regdevice` Proof-of-Possession signature blocks device squatting ---
    const auto c0 = make_cert72(701U, d0_xy);
    const auto alice_pop_sig = make_dev_pop_sig(d0_lbl, cid, self, p0, 701U, d0_pk);
    eosio::test_env::set_auth(eve, true);
    // Eve signing PoP with Eve's own key (even if CA cert were issued for Eve) -> rejected!
    const auto eve_ca_sig = eosio::test_crypto::sign_digest_from_label(
        1U, ca_lbl, std::strlen(ca_lbl), r255::compute_hbbi_hw_cert_digest_v2(cid, self, eve, c0)
    );
    expect_throws_chk([&]() {
        con.regdevice(eve, d0_pk, 701U, c0, eve_ca_sig, make_dev_pop_sig(eve_lbl, cid, self, eve, 701U, d0_pk));
    }, "HW-03: regdevice must reject PoP signed by non-device key");
    // Eve replaying Alice's valid PoP signature (bound to owner=p0) -> rejected!
    expect_throws_chk([&]() {
        con.regdevice(eve, d0_pk, 701U, c0, eve_ca_sig, alice_pop_sig);
    }, "HW-03: regdevice must reject replayed PoP bound to another owner");

    // Legitimate registrations succeed
    eosio::test_env::set_auth(p0, true);
    con.regdevice(p0, d0_pk, 701U, c0,
                  eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), r255::compute_hbbi_hw_cert_digest_v2(cid, self, p0, c0)),
                  alice_pop_sig);
    notify_spx.on_spx_transfer(p0, self, eosio::asset(100000000LL, paradice::SPX_SYMBOL), "dev_stake:1");

    eosio::test_env::set_auth(p1, true);
    const auto c1 = make_cert72(702U, d1_xy);
    con.regdevice(p1, d1_pk, 702U, c1,
                  eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), r255::compute_hbbi_hw_cert_digest_v2(cid, self, p1, c1)),
                  make_dev_pop_sig(d1_lbl, cid, self, p1, 702U, d1_pk));
    notify_spx.on_spx_transfer(p1, self, eosio::asset(100000000LL, paradice::SPX_SYMBOL), "dev_stake:2");

    // Register backup honest device #3 for p0 after ZK-03 slash test
    eosio::test_env::set_auth(p0, true);
    const auto c2 = make_cert72(703U, d2_xy);
    con.regdevice(p0, d2_pk, 703U, c2,
                  eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), r255::compute_hbbi_hw_cert_digest_v2(cid, self, p0, c2)),
                  make_dev_pop_sig(d2_lbl, cid, self, p0, 703U, d2_pk));
    notify_spx.on_spx_transfer(p0, self, eosio::asset(100000000LL, paradice::SPX_SYMBOL), "dev_stake:3");

    notify_spx.on_spx_transfer(lp, self, eosio::asset(100000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");
    const eosio::name tv_own = "tvg.r2zk"_n;
    eosio::test_env::set_auth(tv_own, true);
    con.regtvguard(tv_own, ca_pk, eosio::checksum256(r255::scalarmult_base_bytes(r255::u64_to_scalar_le(77ULL).data())));
    notify_spx.on_spx_transfer(tv_own, self, eosio::asset(600000000LL, paradice::SPX_SYMBOL), "tvguard_bond:1");

    for (uint64_t idx = 1ULL; idx <= 3ULL; ++idx) {
        const eosio::name gown("cg" + std::to_string(idx) + ".r2zk");
        const std::string glbl = "r2zk_cg_" + std::to_string(idx);
        std::array<uint8_t, 64> gxy{};
        const auto gpk = eosio::test_crypto::derive_pubkey_from_label(1U, glbl.data(), glbl.size(), &gxy);
        eosio::test_env::set_auth(gown, true);
        const auto cert = make_cert72(static_cast<uint32_t>(800U + idx), gxy);
        con.regchipgen(gown, gpk, static_cast<uint32_t>(800U + idx), cert,
                       eosio::test_crypto::sign_digest_from_label(1U, ca_lbl, std::strlen(ca_lbl), r255::compute_hbbi_hw_cert_digest_v2(cid, self, gown, cert)));
        notify_spx.on_spx_transfer(gown, self, eosio::asset(2000000000LL, paradice::SPX_SYMBOL), "chip_bond:" + std::to_string(idx));
        for (uint64_t seq = 1ULL; seq <= 3ULL; ++seq) {
            const auto a0 = r255::u64_to_scalar_le(idx * 3000ULL + seq);
            const auto a1 = r255::u64_to_scalar_le(idx * 4000ULL + seq);
            const eosio::checksum256 c0_v(r255::scalarmult_base_bytes(a0.data()));
            const eosio::checksum256 c1_v(r255::scalarmult_base_bytes(a1.data()));
            const eosio::checksum256 cm = make_ticket_commit_v2_test(idx, seq, c0_v);
            const eosio::checksum256 fd = eosio::sha256("r2zk_fd", 7U);
            const auto hwd = r255::compute_ticket_hw_sig_digest_v3(cid, self, gown, idx, seq, fd, cm);
            con.committicket(gown, idx, seq, cm, {c0_v, c1_v, c1_v}, {std::vector<uint8_t>(68U, 1U)}, {}, fd,
                             eosio::test_crypto::sign_digest_from_label(1U, glbl.data(), glbl.size(), hwd));
            const uint64_t tk_id = paradice::config_singleton(self, self.value).get().next_ticket_id - 1ULL;
            eosio::test_env::set_auth(tv_own, true);
            con.ackticket(tv_own, tk_id);
            eosio::test_env::set_auth(gown, true);
        }
    }

    // --- [ZK-01 & ZK-03] Table #1: Rogue-key PK_shuf, bare/unilateral submshuffle, and forged-ctx chalshuffle ---
    eosio::test_env::set_auth(p0, true);
    con.createptable(p0, 0U, 1U, eosio::checksum256{}, 2U, 5000LL, 10000LL, 100000LL, 1000000LL, 75U, 50000LL, true, 30U);
    notify_spx.on_spx_transfer(p0, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "pjoin:1:0:1:0");
    notify_spx.on_spx_transfer(p1, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "pjoin:1:1:2:0");
    con.starthand(p0, 1ULL);

    paradice::poker_tables_table ptbls(self, self.value);
    paradice::decks_table dks(self, self.value);
    paradice::devices_table devs(self, self.value);
    const uint64_t hid1 = ptbls.get(1ULL).current_hand_id;
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::SHUF_KEY_COMMIT),
                 "ZK-01: starthand must enter SHUF_KEY_COMMIT");

    std::array<uint8_t, 10> cnone{};
    cnone.fill(255U);

    // ZK-01a: `submshuffle` before `commitshufpk` must revert
    expect_throws_chk([&]() {
        const auto dummy_cards = dks.get(hid1).encrypted_cards;
        const std::vector<uint8_t> dummy_prf(5000U, 1U);
        const auto qn = eosio::sha256("early_shuf", 10U);
        const auto prev_h = ptbls.get(1ULL).prev_state_hash;
        const auto b122 = make_body_122_test(1ULL, hid1, 1U, 1U, ptbls.get(1ULL).phase, 0U, p0, 0U, 0LL, ptbls.get(1ULL).pot_spx, cnone, qn, qn);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, d0_lbl, std::strlen(d0_lbl), make_state_hash_217_test(cid, self, prev_h, b122.data()));
        con.submshuffle(p0, 1ULL, hid1, 1U, prev_h, dummy_cards, dummy_prf, qn, sig);
    }, "ZK-01: submshuffle before commitshufpk must revert");

    // Seat 0 commits honest PK_{0,0}
    const auto x0_h1  = r255::u64_to_scalar_le(42001ULL);
    const auto pk0_h1 = r255::scalarmult_base_bytes(x0_h1.data());
    {
        const auto pok0 = r255::prove_shufpk_pok_64b(cid, 1ULL, hid1, 0U, x0_h1.data(), pk0_h1.data(), nullptr);
        const std::vector<uint8_t> pk0_v(pk0_h1.begin(), pk0_h1.end());
        const auto dig0 = r255::compute_commitshufpk_sig_digest_v2(cid, self, 1ULL, hid1, 0U, pk0_v, pok0);
        eosio::test_env::set_auth(p0, true);
        con.commitshufpk(p0, 1ULL, hid1, pk0_v, pok0, eosio::test_crypto::sign_digest_from_label(1U, d0_lbl, std::strlen(d0_lbl), dig0, true));
    }

    // ZK-01b: Seat 1 rogue-key attack `PK_rogue = z*G - PK_{0,0}` without discrete log of `PK_rogue` MUST revert!
    {
        const auto z_sc  = r255::u64_to_scalar_le(999ULL);
        const auto zg_b  = r255::scalarmult_base_bytes(z_sc.data());
        r255::ristretto_point zg_pt{}, pk0_pt{};
        eosio::check(r255::ristretto255_decode_non_identity(zg_b.data(), zg_pt) &&
                     r255::ristretto255_decode_non_identity(pk0_h1.data(), pk0_pt), "decode rogue pts");
        const auto pk_rogue = r255::ristretto255_encode(r255::point_sub(zg_pt, pk0_pt));
        // Forged Schnorr PoK using z_sc (wrong secret for pk_rogue)
        const auto bad_pok = r255::prove_shufpk_pok_64b(cid, 1ULL, hid1, 1U, z_sc.data(), pk_rogue.data(), nullptr);
        const std::vector<uint8_t> pkr_v(pk_rogue.begin(), pk_rogue.end());
        const auto digr = r255::compute_commitshufpk_sig_digest_v2(cid, self, 1ULL, hid1, 1U, pkr_v, bad_pok);
        eosio::test_env::set_auth(p1, true);
        expect_throws_chk([&]() {
            con.commitshufpk(p1, 1ULL, hid1, pkr_v, bad_pok, eosio::test_crypto::sign_digest_from_label(1U, d1_lbl, std::strlen(d1_lbl), digr, true));
        }, "ZK-01: rogue-key PK_shuf = z*G - PK_{0,0} without discrete log must be rejected by Schnorr PoK");
    }

    // Seat 1 commits honest PK_{1,0} -> locks joint_pk_shuf_32b and advances to SHUFFLE_CHAIN
    const auto x1_h1  = r255::u64_to_scalar_le(42002ULL);
    const auto pk1_h1 = r255::scalarmult_base_bytes(x1_h1.data());
    {
        const auto pok1 = r255::prove_shufpk_pok_64b(cid, 1ULL, hid1, 1U, x1_h1.data(), pk1_h1.data(), nullptr);
        const std::vector<uint8_t> pk1_v(pk1_h1.begin(), pk1_h1.end());
        const auto dig1 = r255::compute_commitshufpk_sig_digest_v2(cid, self, 1ULL, hid1, 1U, pk1_v, pok1);
        eosio::test_env::set_auth(p1, true);
        con.commitshufpk(p1, 1ULL, hid1, pk1_v, pok1, eosio::test_crypto::sign_digest_from_label(1U, d1_lbl, std::strlen(d1_lbl), dig1, true));
    }
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::SHUFFLE_CHAIN),
                 "ZK-01: must enter SHUFFLE_CHAIN after all seats commitshufpk");

    r255::bytes32 jpk_h1{};
    std::memcpy(jpk_h1.data(), dks.get(hid1).joint_pk_shuf_32b.data(), 32U);
    r255::ristretto_point jpk_h1_pt{};
    eosio::check(r255::ristretto255_decode_non_identity(jpk_h1.data(), jpk_h1_pt), "decode jpk_h1");

    // Prepare shuffled deck for Seat 0
    constexpr uint8_t N = 52U;
    const auto in_h1 = dks.get(hid1).encrypted_cards;
    std::vector<uint32_t> perm_h1(N);
    std::vector<r255::bytes32> rer_h1(N);
    std::vector<std::vector<uint8_t>> out_h1(N, std::vector<uint8_t>(64U, 0U));
    for (uint8_t i = 0U; i < N; ++i) {
        perm_h1[i] = static_cast<uint32_t>((i + 5U) % N);
        rer_h1[i]  = r255::u64_to_scalar_le(5000ULL + i);
        r255::ristretto_point c1_i{}, c2_i{};
        eosio::check(r255::ristretto255_decode(in_h1[perm_h1[i]].data(), c1_i) &&
                     r255::ristretto255_decode_non_identity(in_h1[perm_h1[i]].data() + 32U, c2_i), "decode in_h1");
        const auto c1_o = r255::ristretto255_encode(r255::point_add(c1_i, r255::point_scalarmult(r255::basepoint(), rer_h1[i].data())));
        const auto c2_o = r255::ristretto255_encode(r255::point_add(c2_i, r255::point_scalarmult(jpk_h1_pt, rer_h1[i].data())));
        std::memcpy(out_h1[i].data(), c1_o.data(), 32U);
        std::memcpy(out_h1[i].data() + 32U, c2_o.data(), 32U);
    }

    auto sign_and_submshuffle = [&](uint64_t tid, uint64_t hid, uint8_t seat, eosio::name actor, const char* klbl,
                                    uint32_t seq_no, const std::vector<std::vector<uint8_t>>& out_cards,
                                    const std::vector<uint8_t>& prf_blob, const std::string& nstr) {
        std::vector<eosio::checksum256> leaves;
        for (const auto& ct : out_cards) leaves.push_back(eosio::sha256(reinterpret_cast<const char*>(ct.data()), 64U));
        while (leaves.size() > 1U) {
            std::vector<eosio::checksum256> nxt;
            for (size_t i = 0U; i < leaves.size(); i += 2U) {
                const auto l = leaves[i].extract_as_byte_array();
                const auto r = ((i + 1U < leaves.size()) ? leaves[i + 1U] : leaves[i]).extract_as_byte_array();
                uint8_t pb[64U];
                std::memcpy(pb, l.data(), 32U); std::memcpy(pb + 32U, r.data(), 32U);
                nxt.push_back(eosio::sha256(reinterpret_cast<const char*>(pb), 64U));
            }
            leaves = std::move(nxt);
        }
        const auto prf_h = eosio::sha256(reinterpret_cast<const char*>(prf_blob.data()), static_cast<uint32_t>(prf_blob.size()));
        uint8_t pl_pre[64U];
        std::memcpy(pl_pre, leaves[0U].extract_as_byte_array().data(), 32U);
        std::memcpy(pl_pre + 32U, prf_h.extract_as_byte_array().data(), 32U);
        const auto pl_dig = eosio::sha256(reinterpret_cast<const char*>(pl_pre), 64U);
        const auto qn = eosio::sha256(nstr.data(), static_cast<uint32_t>(nstr.size()));
        const auto prev_h = ptbls.get(tid).prev_state_hash;
        const auto b122 = make_body_122_test(tid, hid, seq_no, 1U, static_cast<uint8_t>(paradice::poker_phase::SHUFFLE_CHAIN),
                                             seat, actor, 0U, 0LL, ptbls.get(tid).pot_spx, cnone, qn, pl_dig);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, klbl, std::strlen(klbl), make_state_hash_217_test(cid, self, prev_h, b122.data()));
        eosio::test_env::set_auth(actor, true);
        con.submshuffle(actor, tid, hid, seq_no, prev_h, out_cards, prf_blob, qn, sig);
    };

    const auto forged_ctx_49b = make_shuf_ctx_49b_test(cid, 1ULL, hid1 + 999ULL, 0U); // WRONG hand_id!
    const auto raw_forged_ctx_prf = prove_spzk_shuf_v2_test(
        in_h1, out_h1, jpk_h1, perm_h1, rer_h1, forged_ctx_49b.data(), forged_ctx_49b.size(), r255::u64_to_scalar_le(777ULL)
    );

    // ZK-01c: Bare `SPZK_SHUF_V2` without `SPZK_SHUF_ENV2` MUST revert!
    expect_throws_chk([&]() {
        sign_and_submshuffle(1ULL, hid1, 0U, p0, d0_lbl, 1U, out_h1, raw_forged_ctx_prf, "bare_shuf");
    }, "ZK-01: bare shuffle proof without SPZK_SHUF_ENV2 must revert");

    // ZK-01d: `SPZK_SHUF_ENV2` carrying unilateral `PK_bad != joint_pk_shuf_32b` MUST revert!
    expect_throws_chk([&]() {
        const auto env_bad_pk = wrap_spzk_shuf_env2_test(pk0_h1, forged_ctx_49b.data(), forged_ctx_49b.size(), raw_forged_ctx_prf);
        sign_and_submshuffle(1ULL, hid1, 0U, p0, d0_lbl, 1U, out_h1, env_bad_pk, "bad_pk_shuf");
    }, "ZK-01: SPZK_SHUF_ENV2 with unilateral PK_bad != joint_pk_shuf_32b must revert");

    // ZK-03: Seat 0 submits optimistically accepted `SPZK_SHUF_ENV2` (matching `joint_pk_shuf_32b`) whose inner proof
    // was generated under forged 49B context (`hid1 + 999`) -> `chalshuffle` reconstructs canonical 49B ctx on-chain & SLASHES!
    const auto env_forged_ctx = wrap_spzk_shuf_env2_test(jpk_h1, forged_ctx_49b.data(), forged_ctx_49b.size(), raw_forged_ctx_prf);
    sign_and_submshuffle(1ULL, hid1, 0U, p0, d0_lbl, 1U, out_h1, env_forged_ctx, "forged_ctx_shuf");
    eosio::test_env::set_auth(chal, true);
    con.chalshuffle(chal, 1ULL, hid1, 0U, env_forged_ctx);
    eosio::check(devs.get(1ULL).status == static_cast<uint8_t>(paradice::device_status::SLASHED),
                 "ZK-03: chalshuffle must reconstruct canonical 49B context on-chain and slash forged-context shuffle");
    eosio::check(devs.get(2ULL).status == static_cast<uint8_t>(paradice::device_status::ACTIVE) &&
                 ptbls.get(1ULL).chairs[1U].stack_spx >= 500000LL,
                 "ZK-03: innocent Seat 1 must remain ACTIVE and receive full pot refund");

    // --- [ZK-02, ZK-04, PARA-05, PARA-07] Table #2: HOLE_DEAL gate, wrong REKEY_V2 ctx, wrong board slots & multi-street state_seq ---
    eosio::test_env::set_auth(p0, true);
    con.createptable(p0, 0U, 1U, eosio::checksum256{}, 2U, 5000LL, 10000LL, 100000LL, 1000000LL, 75U, 50000LL, true, 30U);
    notify_spx.on_spx_transfer(p0, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "pjoin:2:0:3:0");
    notify_spx.on_spx_transfer(p1, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "pjoin:2:1:2:0");
    con.starthand(p0, 2ULL);
    const uint64_t hid2 = ptbls.get(2ULL).current_hand_id;

    std::array<r255::bytes32, 2> x_shuf{}, pk_shuf_s{};
    std::array<std::array<r255::bytes32, N>, 2> x_slot{}, pk_slot{};
    r255::ristretto_point jpk2_pt = r255::identity_point();
    for (uint8_t s = 0U; s < 2U; ++s) {
        x_shuf[s]    = r255::u64_to_scalar_le(81000ULL + s);
        pk_shuf_s[s] = r255::scalarmult_base_bytes(x_shuf[s].data());
        r255::ristretto_point spt{};
        eosio::check(r255::ristretto255_decode_non_identity(pk_shuf_s[s].data(), spt), "decode shuf pk2");
        jpk2_pt = r255::point_add(jpk2_pt, spt);
        for (uint8_t i = 0U; i < N; ++i) {
            x_slot[s][i]  = r255::u64_to_scalar_le(82000ULL + s * 100ULL + i);
            pk_slot[s][i] = r255::scalarmult_base_bytes(x_slot[s][i].data());
        }
        const eosio::name actor = (s == 0U) ? p0 : p1;
        const char* klbl        = (s == 0U) ? d2_lbl : d1_lbl;
        const auto pok = r255::prove_shufpk_pok_64b(cid, 2ULL, hid2, s, x_shuf[s].data(), pk_shuf_s[s].data(), nullptr);
        const std::vector<uint8_t> pkv(pk_shuf_s[s].begin(), pk_shuf_s[s].end());
        const auto dig = r255::compute_commitshufpk_sig_digest_v2(cid, self, 2ULL, hid2, s, pkv, pok);
        eosio::test_env::set_auth(actor, true);
        con.commitshufpk(actor, 2ULL, hid2, pkv, pok, eosio::test_crypto::sign_digest_from_label(1U, klbl, std::strlen(klbl), dig, true));
    }
    const r255::bytes32 jpk2_32b = r255::ristretto255_encode(jpk2_pt);

    for (uint8_t s = 0U; s < 2U; ++s) {
        const auto in_c = dks.get(hid2).encrypted_cards;
        std::vector<uint32_t> pm(N);
        std::vector<r255::bytes32> rr(N);
        std::vector<std::vector<uint8_t>> out_c(N, std::vector<uint8_t>(64U, 0U));
        for (uint8_t i = 0U; i < N; ++i) {
            pm[i] = static_cast<uint32_t>((i + 3U + s * 7U) % N);
            rr[i] = r255::u64_to_scalar_le(83000ULL + s * 100ULL + i);
            r255::ristretto_point c1_i{}, c2_i{};
            eosio::check(r255::ristretto255_decode(in_c[pm[i]].data(), c1_i) &&
                         r255::ristretto255_decode_non_identity(in_c[pm[i]].data() + 32U, c2_i), "decode in_c2");
            const auto c1_o = r255::ristretto255_encode(r255::point_add(c1_i, r255::point_scalarmult(r255::basepoint(), rr[i].data())));
            const auto c2_o = r255::ristretto255_encode(r255::point_add(c2_i, r255::point_scalarmult(jpk2_pt, rr[i].data())));
            std::memcpy(out_c[i].data(), c1_o.data(), 32U);
            std::memcpy(out_c[i].data() + 32U, c2_o.data(), 32U);
        }
        const auto ctx = make_shuf_ctx_49b_test(cid, 2ULL, hid2, s);
        const auto raw = prove_spzk_shuf_v2_test(in_c, out_c, jpk2_32b, pm, rr, ctx.data(), ctx.size(), r255::u64_to_scalar_le(900ULL + s));
        const auto env = wrap_spzk_shuf_env2_test(jpk2_32b, ctx.data(), ctx.size(), raw);
        sign_and_submshuffle(2ULL, hid2, s, (s == 0U) ? p0 : p1, (s == 0U) ? d2_lbl : d1_lbl, s + 1U, out_c, env, "h2_shuf_" + std::to_string(s));
    }

    auto make_rekey_for_seat = [&](uint8_t s, uint64_t ctx_tid) {
        const auto& cur_dk = dks.get(hid2).encrypted_cards;
        rekey_batch_test out;
        out.batch.assign(pk_shuf_s[s].begin(), pk_shuf_s[s].end());
        for (uint8_t i = 0U; i < N; ++i) {
            r255::ristretto_point c1_pt{}, pks_pt{}, pk0_pt{};
            eosio::check(r255::ristretto255_decode_non_identity(cur_dk[i].data(), c1_pt) &&
                         r255::ristretto255_decode_non_identity(pk_slot[s][i].data(), pks_pt) &&
                         r255::ristretto255_decode_non_identity(pk_shuf_s[s].data(), pk0_pt), "decode rk2");
            r255::bytes32 c1b{};
            std::memcpy(c1b.data(), cur_dk[i].data(), 32U);
            const auto dx  = r255::sc_sub_mod_l(x_slot[s][i], x_shuf[s]);
            const auto dpk = r255::ristretto255_encode(r255::point_sub(pks_pt, pk0_pt));
            const auto w_s = r255::ristretto255_encode(r255::point_scalarmult(c1_pt, dx.data()));
            const auto k_s = r255::u64_to_scalar_le(84000ULL + s * 100ULL + i);
            const auto ctx = make_rekey_ctx_v2_test(cid, self, ctx_tid, hid2, s, i);
            const auto prf = build_chaum_pedersen_dleq_96b_v2(r255::G_RISTRETTO_BYTES, dpk, c1b, w_s, dx, k_s, ctx.data(), ctx.size());
            out.pks.emplace_back(pk_slot[s][i].begin(), pk_slot[s][i].end());
            out.offs.emplace_back(w_s.begin(), w_s.end());
            out.batch.insert(out.batch.end(), prf.begin(), prf.end());
        }
        out.hash = eosio::sha256(reinterpret_cast<const char*>(out.batch.data()), static_cast<uint32_t>(out.batch.size()));
        return out;
    };

    // ZK-04: `rekeyslots` with cross-table `SP8DE_REKEY_V2` context (`table_id = 1` instead of `2`) MUST revert!
    {
        const auto bad_rk = make_rekey_for_seat(0U, 1ULL);
        const auto qn = eosio::sha256("rk_xtable", 9U);
        const auto prev_h = ptbls.get(2ULL).prev_state_hash;
        const auto b122 = make_body_122_test(2ULL, hid2, 3U, 1U, ptbls.get(2ULL).phase, 0U, p0, 0U, 0LL, ptbls.get(2ULL).pot_spx, cnone, qn, bad_rk.hash);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, d2_lbl, std::strlen(d2_lbl), make_state_hash_217_test(cid, self, prev_h, b122.data()));
        eosio::test_env::set_auth(p0, true);
        expect_throws_chk([&]() {
            con.rekeyslots(p0, 2ULL, hid2, 3U, prev_h, bad_rk.pks, bad_rk.offs, bad_rk.hash, bad_rk.batch, qn, sig);
        }, "ZK-04: cross-table SP8DE_REKEY_V2 DLEQ proof must revert");
    }

    for (uint8_t s = 0U; s < 2U; ++s) {
        const auto rk = make_rekey_for_seat(s, 2ULL);
        const std::string ns = "rk2_ok_" + std::to_string(s);
        const auto qn = eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size()));
        const auto tbl = ptbls.get(2ULL);
        const eosio::name actor = (s == 0U) ? p0 : p1;
        const char* klbl        = (s == 0U) ? d2_lbl : d1_lbl;
        const auto b122 = make_body_122_test(2ULL, hid2, tbl.state_seq + 1U, 1U, tbl.phase, s, actor, 0U, 0LL, tbl.pot_spx, cnone, qn, rk.hash);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, klbl, std::strlen(klbl), make_state_hash_217_test(cid, self, tbl.prev_state_hash, b122.data()));
        eosio::test_env::set_auth(actor, true);
        con.rekeyslots(actor, 2ULL, hid2, tbl.state_seq + 1U, tbl.prev_state_hash, rk.pks, rk.offs, rk.hash, rk.batch, qn, sig);
    }

    // `postholecom` keeps hand in `HOLE_DEAL` until peer hole shares are posted (`ZK-02`)
    {
        const auto tbl = ptbls.get(2ULL);
        const eosio::name btn_actor = (tbl.button_seat == 0U) ? p0 : p1;
        const char* btn_lbl         = (tbl.button_seat == 0U) ? d2_lbl : d1_lbl;
        const std::vector<uint8_t> h_slots = {0U, 1U, 2U, 3U};
        const auto pl_dig = eosio::sha256(reinterpret_cast<const char*>(h_slots.data()), static_cast<uint32_t>(h_slots.size()));
        const auto qn = eosio::sha256("h2_holecom", 10U);
        const auto b122 = make_body_122_test(2ULL, hid2, tbl.state_seq + 1U, 1U, tbl.phase, tbl.button_seat, btn_actor, 0U, 0LL, tbl.pot_spx, cnone, qn, pl_dig);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, btn_lbl, std::strlen(btn_lbl), make_state_hash_217_test(cid, self, tbl.prev_state_hash, b122.data()));
        con.postholecom(2ULL, hid2, tbl.state_seq + 1U, tbl.prev_state_hash, h_slots, qn, sig);
    }
    eosio::check(ptbls.get(2ULL).phase == static_cast<uint8_t>(paradice::poker_phase::HOLE_DEAL) &&
                 ptbls.get(2ULL).action_on_seat == paradice::SEAT_NONE,
                 "ZK-02: postholecom must remain in HOLE_DEAL until peer hole shares are submitted");

    uint32_t dec_ctr = 0U;
    auto submit_shares_r2 = [&](uint8_t s, uint8_t target_type, const std::vector<uint8_t>& slots,
                                uint32_t* out_seq = nullptr, eosio::checksum256* out_prev_h = nullptr,
                                std::vector<uint8_t>* out_body = nullptr, eosio::signature* out_sig = nullptr) {
        const auto tbl = ptbls.get(2ULL);
        const auto& cur_dk = dks.get(hid2).encrypted_cards;
        const eosio::name pl = (s == 0U) ? p0 : p1;
        const char* klbl     = (s == 0U) ? d2_lbl : d1_lbl;
        std::vector<std::vector<uint8_t>> shs, prfs;
        for (uint8_t sl : slots) {
            r255::ristretto_point c1_pt{};
            eosio::check(r255::ristretto255_decode_non_identity(cur_dk[sl].data(), c1_pt), "decode c1 r2");
            r255::bytes32 c1b{};
            std::memcpy(c1b.data(), cur_dk[sl].data(), 32U);
            const auto d_pt = r255::ristretto255_encode(r255::point_scalarmult(c1_pt, x_slot[s][sl].data()));
            const auto k_d  = r255::u64_to_scalar_le(85000ULL + s * 100ULL + sl + dec_ctr);
            const auto dctx = make_decshare_ctx_v2_test(cid, self, 2ULL, hid2, s, sl);
            const auto prf  = build_chaum_pedersen_dleq_96b_v2(r255::G_RISTRETTO_BYTES, pk_slot[s][sl], c1b, d_pt, x_slot[s][sl], k_d, dctx.data(), dctx.size());
            shs.emplace_back(d_pt.begin(), d_pt.end());
            prfs.push_back(prf);
        }
        const auto pl_dig = eosio::sha256(reinterpret_cast<const char*>(slots.data()), static_cast<uint32_t>(slots.size()));
        const std::string ns = "r2_dec_" + std::to_string(dec_ctr++);
        const auto qn = eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size()));
        const uint32_t seq_call = tbl.state_seq + 1U;
        const auto b122 = make_body_122_test(2ULL, hid2, seq_call, 1U, tbl.phase, s, pl, 0U, 0LL, tbl.pot_spx, cnone, qn, pl_dig);
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, klbl, std::strlen(klbl), make_state_hash_217_test(cid, self, tbl.prev_state_hash, b122.data()));
        if (out_seq)    *out_seq    = seq_call;
        if (out_prev_h) *out_prev_h = tbl.prev_state_hash;
        if (out_body)   out_body->assign(b122.begin(), b122.end());
        if (out_sig)    *out_sig    = sig;
        eosio::test_env::set_auth(pl, true);
        con.submdecshare(pl, 2ULL, hid2, seq_call, tbl.prev_state_hash, target_type, slots, shs, prfs, false, qn, sig);
    };

    // ZK-02: Submitting own hole-slot share during HOLE_DEAL MUST revert (would expose own private hole cards publicly!)
    expect_throws_chk([&]() {
        submit_shares_r2(0U, 0U, {0U, 1U});
    }, "ZK-02: submitting own hole-slot decrypt share during HOLE_DEAL must revert");

    // Both seats submit peer hole shares -> enters BETTING_PREFLOP
    submit_shares_r2(0U, 0U, {2U, 3U});
    submit_shares_r2(1U, 0U, {0U, 1U});
    eosio::check(ptbls.get(2ULL).phase == static_cast<uint8_t>(paradice::poker_phase::BETTING_PREFLOP),
                 "ZK-02: must transition to BETTING_PREFLOP after all peer hole shares");

    uint32_t act_ctr = 0U;
    auto do_bet_r2 = [&](uint8_t act_t, int64_t amt) {
        const auto tbl = ptbls.get(2ULL);
        const auto dk  = dks.get(hid2);
        const uint8_t s = tbl.action_on_seat;
        const eosio::name pl = (s == 0U) ? p0 : p1;
        const char* klbl     = (s == 0U) ? d2_lbl : d1_lbl;
        std::array<uint8_t, 10> cpad{};
        cpad.fill(255U);
        for (size_t i = 0U; i < dk.board_cards.size() && i < 5U; ++i) cpad[i] = dk.board_cards[i];
        const std::string ns = "r2_act_" + std::to_string(act_ctr++);
        const auto qn = eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size()));
        const auto b122 = make_body_122_test(2ULL, hid2, tbl.state_seq + 1U, 1U, tbl.street, s, pl, act_t, amt, tbl.pot_spx, cpad, qn, eosio::checksum256{});
        const auto sig = eosio::test_crypto::sign_digest_from_label(1U, klbl, std::strlen(klbl), make_state_hash_217_test(cid, self, tbl.prev_state_hash, b122.data()));
        eosio::test_env::set_auth(pl, true);
        con.playeract(pl, 2ULL, hid2, tbl.state_seq + 1U, tbl.prev_state_hash, act_t, amt, {}, {}, qn, sig);
    };

    do_bet_r2(static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL);
    do_bet_r2(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL);
    eosio::check(ptbls.get(2ULL).phase == static_cast<uint8_t>(paradice::poker_phase::REVEAL_FLOP), "must reach REVEAL_FLOP");

    // PARA-05: Non-canonical board slots `{10, 11, 12}` instead of `{4, 5, 6}` MUST revert!
    expect_throws_chk([&]() {
        submit_shares_r2(0U, 1U, {10U, 11U, 12U});
    }, "PARA-05: non-canonical flop board slots {10,11,12} must revert");

    // PARA-07: Multi-street `submdecshare` strictly advances `state_seq` and `prev_state_hash` -> `slashequiv` framing fails!
    uint32_t seq_flop = 0U, seq_turn = 0U;
    eosio::checksum256 prev_flop{}, prev_turn{};
    std::vector<uint8_t> body_flop, body_turn;
    eosio::signature sig_flop{}, sig_turn{};
    submit_shares_r2(0U, 1U, {4U, 5U, 6U}, &seq_flop, &prev_flop, &body_flop, &sig_flop);
    submit_shares_r2(1U, 1U, {4U, 5U, 6U});
    do_bet_r2(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL);
    do_bet_r2(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL);
    submit_shares_r2(0U, 1U, {7U}, &seq_turn, &prev_turn, &body_turn, &sig_turn);
    submit_shares_r2(1U, 1U, {7U});

    eosio::check(seq_turn > seq_flop && prev_turn != prev_flop,
                 "PARA-07: Flop and Turn submdecshare must carry distinct state_seq and prev_state_hash");
    eosio::test_env::set_auth(chal, true);
    expect_throws_chk([&]() {
        con.slashequiv(chal, 2ULL, hid2, seq_flop, 3ULL, d2_pk, prev_flop, body_flop, sig_flop, body_turn, sig_turn);
    }, "PARA-07: slashequiv framing across honest multi-street submdecshare signatures must revert");

    eosio::test_env::set_allow_synthetic_sig_recovery(true);
}

void test_r2_para01_02_04_08_14_15_slashing_tv_v4_and_burn_regressions() {
    eosio::test_env::set_allow_synthetic_sig_recovery(true);
    const eosio::name self  = "para.r2sl"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name lp    = "lp.r2sl"_n;
    const eosio::name p0    = "alice.r2sl"_n;
    const eosio::name p1    = "bob.r2sl"_n;
    const eosio::name p2    = "carol.r2sl"_n;
    const eosio::name grief = "grief.r2sl"_n;
    const eosio::name val1  = "val1.r2sl"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify_spx(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1820000000U;

    const eosio::checksum256 cid = eosio::sha256("SP8DE_R2SL_CHAIN_ID", 19U);
    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, tok, "quant.random"_n, "spade.migr"_n, "spade.treas"_n, cid, make_mock_r1_pubkey(0x10U), make_mock_r1_pubkey(0x11U));
    {
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.ticket_ack_quorum = 1U;
        cfg_tbl.set(cfg, self);
    }

    // Seed 2-of-3 TV guardian committee for PARA-02
    const auto tv_fx = seed_tv_committee_test(self, 2U, 3U);

    // Seed 3 chip generators + tickets + rake.lp
    notify_spx.on_spx_transfer(lp, self, eosio::asset(200000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");
    paradice::chip_generators_table cgens(self, self.value);
    paradice::tickets_table tks(self, self.value);
    for (uint64_t g = 1ULL; g <= 3ULL; ++g) {
        const eosio::name gown("cg" + std::to_string(g) + ".r2sl");
        cgens.emplace(self, [&](auto& r) {
            r.chip_id = g; r.owner_account = gown; r.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x30U + g));
            r.bond_spx = 2000000000LL; r.status = 0U;
        });
    }
    uint64_t next_tk = 1ULL;
    for (uint64_t round_i = 0ULL; round_i < 4ULL; ++round_i) {
        for (uint64_t g = 1ULL; g <= 3ULL; ++g) {
            const auto sd = r255::u64_to_scalar_le(60000ULL + next_tk);
            const eosio::checksum256 c0_v(r255::scalarmult_base_bytes(sd.data()));
            tks.emplace(self, [&](auto& r) {
                r.ticket_id = next_tk++; r.generator_account = eosio::name("cg" + std::to_string(g) + ".r2sl");
                r.chip_id = g; r.seq_num = round_i + 1ULL;
                r.commit_hash = make_ticket_commit_v2_test(g, round_i + 1ULL, c0_v);
                r.vss_commitments = {c0_v, c0_v}; r.ack_count = 2U;
                r.committed_at = eosio::time_point_sec(1820000000U);
                r.status = static_cast<uint8_t>(paradice::ticket_status::AVAILABLE);
            });
        }
    }
    {
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.next_ticket_id = next_tk;
        cfg_tbl.set(cfg, self);
    }

    // Seed certified hardware devices 1 (p0), 2 (p1), 3 (p0 under-staked for PARA-14), 4 (p2)
    paradice::devices_table devs(self, self.value);
    devs.emplace(self, [&](auto& r) { r.device_id = 1ULL; r.owner_account = p0; r.device_pubkey = make_mock_r1_pubkey(0x40U); r.staked_spx = 50000000LL; r.status = 0U; });
    devs.emplace(self, [&](auto& r) { r.device_id = 2ULL; r.owner_account = p1; r.device_pubkey = make_mock_r1_pubkey(0x41U); r.staked_spx = 50000000LL; r.status = 0U; });
    devs.emplace(self, [&](auto& r) { r.device_id = 3ULL; r.owner_account = p0; r.device_pubkey = make_mock_r1_pubkey(0x42U); r.staked_spx = 500000LL;   r.status = 0U; }); // 50.0000 SPX
    devs.emplace(self, [&](auto& r) { r.device_id = 4ULL; r.owner_account = p2; r.device_pubkey = make_mock_r1_pubkey(0x43U); r.staked_spx = 50000000LL; r.status = 0U; });
    {
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.next_device_id = 5ULL;
        cfg_tbl.set(cfg, self);
    }

    // --- [PARA-08 & PARA-04] V4 rejects non-NLHE (`PLO4`/`SHORT_DECK`), `authsession`, and 0-device `buyin:` ---
    eosio::test_env::set_auth(p0, true);
    expect_throws_chk([&]() {
        con.createptable(p0, 3U, 2U, eosio::checksum256{}, 2U, 5000LL, 10000LL, 100000LL, 1000000LL, 75U, 50000LL, true, 30U);
    }, "PARA-08: V4 table creation with PLO4 must revert");
    expect_throws_chk([&]() {
        con.createptable(p0, 3U, 4U, eosio::checksum256{}, 2U, 5000LL, 10000LL, 100000LL, 1000000LL, 75U, 50000LL, true, 30U);
    }, "PARA-08: V4 table creation with SHORT_DECK must revert");

    con.createptable(p0, 3U, 1U, eosio::checksum256{}, 2U, 5000LL, 10000LL, 100000LL, 1000000LL, 75U, 50000LL, true, 30U); // Table #1: V4_MAN_VS_MACHINE NLHE
    expect_throws_chk([&]() {
        con.authsession(p0, 1ULL, 0U, make_mock_r1_pubkey(0x55U), 3600U);
    }, "PARA-04: authsession on V4 table must revert");
    expect_throws_chk([&]() {
        notify_spx.on_spx_transfer(p0, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "buyin:1:0:0");
    }, "PARA-04: 0-stake human buyin (device_id==0) on V4 table must revert");

    // --- [PARA-02] V4 `revealtvhand` on-chain `tv_cipher` threshold decryption & third-party griefing immunity ---
    notify_spx.on_spx_transfer(p0, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "pjoin:1:0:1:0");
    notify_spx.on_spx_transfer(p1, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "pjoin:1:1:2:0");
    eosio::test_env::set_auth(p1, true);
    con.starthand(p0, 1ULL);

    paradice::poker_tables_table ptbls(self, self.value);
    paradice::decks_table dks(self, self.value);
    const uint64_t hid1 = ptbls.get(1ULL).current_hand_id;
    const auto sig_v4 = mock_sig_by_seat(0x40U);
    const auto jpk_v4 = commit_all_shufpk_test(con, self, 1ULL, hid1, sig_v4);
    const auto enc_v4 = make_joint_encrypted_cards_test(52U, jpk_v4, 17ULL);

    for (uint8_t step = 0U; step < 2U; ++step) {
        const auto tbl = ptbls.get(1ULL);
        const uint8_t s = tbl.action_on_seat;
        const auto env = wrap_shuf_env2_test(jpk_v4.data(), make_shuf_ctx_49b_test(cid, 1ULL, hid1, s), std::vector<uint8_t>(266U, static_cast<uint8_t>(step + 1U)));
        const std::string ns = "v4_sh_" + std::to_string(step);
        con.submshuffle(tbl.chairs[s].player, 1ULL, hid1, tbl.state_seq + 1U, tbl.prev_state_hash, enc_v4, env,
                        eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size())), sig_v4(s, {}));
    }

    auto x_v4 = [&](uint8_t seat, uint8_t slot) {
        return r255::u64_to_scalar_le(70000ULL + seat * 100ULL + slot);
    };
    for (uint8_t s = 0U; s < 2U; ++s) {
        const auto tbl = ptbls.get(1ULL);
        const auto rk  = build_rekey_batch_test(cid, self, 1ULL, hid1, s, dks.get(hid1).encrypted_cards, [&](uint8_t sl) { return x_v4(s, sl); });
        const std::string ns = "v4_rk_" + std::to_string(s);
        con.rekeyslots(tbl.chairs[s].player, 1ULL, hid1, tbl.state_seq + 1U, tbl.prev_state_hash, rk.pks, rk.offs, rk.hash, rk.batch,
                       eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size())), sig_v4(s, {}));
    }

    // Hole cards at slots {0,1} (cards 0,1 for seat 0) and {2,3} (cards 2,3 for seat 1) due to identity card map in `make_joint_encrypted_cards_test`
    std::array<std::vector<uint8_t>, 2> salts_v4 = {std::vector<uint8_t>(32U, 0xA1U), std::vector<uint8_t>(32U, 0xB2U)};
    std::array<eosio::checksum256, 2> hroots_v4{};
    for (uint8_t s = 0U; s < 2U; ++s) {
        const uint8_t sl0 = static_cast<uint8_t>(2U * s);
        const uint8_t sl1 = static_cast<uint8_t>(2U * s + 1U);
        const auto sc0 = x_v4(s, sl0);
        const auto sc1 = x_v4(s, sl1);
        uint8_t hpre[13U + 8U + 1U + 1U + 2U + 2U + 32U + 64U] = {0U};
        std::memcpy(hpre + 0U, "SP8DE_HOLE_V2", 13U);
        write_le64_test(hpre + 13U, hid1);
        hpre[21U] = s;
        hpre[22U] = 2U;
        hpre[23U] = sl0; hpre[24U] = sl1;
        hpre[25U] = sl0; hpre[26U] = sl1;
        std::memcpy(hpre + 27U, salts_v4[s].data(), 32U);
        std::memcpy(hpre + 59U, sc0.data(), 32U);
        std::memcpy(hpre + 91U, sc1.data(), 32U);
        hroots_v4[s] = eosio::sha256(reinterpret_cast<const char*>(hpre), sizeof(hpre));
    }
    {
        const auto tbl = ptbls.get(1ULL);
        const uint8_t bs = tbl.button_seat;
        con.postholecom(1ULL, hid1, tbl.state_seq + 1U, tbl.prev_state_hash,
                        {0U, 1U, 2U, 3U}, eosio::sha256("v4_hc", 5U), sig_v4(bs, {}));
    }

    // Both V4 seats submit genuine threshold ElGamal `tv_cipher` encrypted under `tv_fx.committee_pk`
    for (uint8_t s = 0U; s < 2U; ++s) {
        const auto sc0 = x_v4(s, static_cast<uint8_t>(2U * s));
        const auto sc1 = x_v4(s, static_cast<uint8_t>(2U * s + 1U));
        const std::vector<std::vector<uint8_t>> sc_vec = {
            std::vector<uint8_t>(sc0.begin(), sc0.end()),
            std::vector<uint8_t>(sc1.begin(), sc1.end())
        };
        const auto [epk, tciph] = tv_fx.encrypt_seat_tv_cipher(
            hid1, s, 910ULL + s, {static_cast<uint8_t>(2U * s), static_cast<uint8_t>(2U * s + 1U)}, salts_v4[s], sc_vec
        );
        // Valid 2-of-3 Feldman VSS shares (`68B` each: `LE32(gid) || 32B y || 32B tail`) for all 3 active TV guardians
        const auto a0 = r255::u64_to_scalar_le(950ULL + s);
        const auto a1 = r255::u64_to_scalar_le(960ULL + s);
        std::vector<eosio::checksum256> vss_c = {
            eosio::checksum256(r255::scalarmult_base_bytes(a0.data())),
            eosio::checksum256(r255::scalarmult_base_bytes(a1.data()))
        };
        std::vector<std::vector<uint8_t>> kshares;
        for (uint64_t gid : tv_fx.guardian_ids) {
            const auto gx = r255::u64_to_scalar_le(gid);
            const auto gy = r255::sc_add_mod_l(a0, r255::sc_mul_mod_l(a1, gx));
            std::vector<uint8_t> sh68(68U, 0x22U);
            write_le32_test(sh68.data(), static_cast<uint32_t>(gid));
            std::memcpy(sh68.data() + 4U, gy.data(), 32U);
            kshares.push_back(sh68);
        }
        const auto tbl_cur = ptbls.get(1ULL);
        const std::string tns = "v4_tv_" + std::to_string(s);
        con.submtvcom(tbl_cur.chairs[s].player, 1ULL, hid1, s, tbl_cur.state_seq + 1U, tbl_cur.prev_state_hash,
                      tciph, kshares, vss_c, epk, hroots_v4[s],
                      eosio::sha256(tns.data(), static_cast<uint32_t>(tns.size())), sig_v4(s, {}));
    }
    const auto gids_assigned = dks.get(hid1).guarded_tv_guardian_ids;

    submit_all_peer_hole_shares_test(con, self, 1ULL, hid1, x_v4, sig_v4, "v4_peer");
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::BETTING_PREFLOP), "V4 must enter BETTING_PREFLOP");

    auto act_v4 = [&](uint8_t at, int64_t amt, const char* nn) {
        const auto tbl = ptbls.get(1ULL);
        const uint8_t s = tbl.action_on_seat;
        con.playeract(tbl.chairs[s].player, 1ULL, hid1, tbl.state_seq + 1U, tbl.prev_state_hash, at, amt, {}, {},
                      eosio::sha256(nn, static_cast<uint32_t>(std::strlen(nn))), sig_v4(s, {}));
    };
    auto rev_board_v4 = [&](const std::vector<uint8_t>& bslots, const std::string& pfx) {
        for (uint8_t s = 0U; s < 2U; ++s) {
            const auto tbl = ptbls.get(1ULL);
            const auto dk  = dks.get(hid1);
            std::vector<std::vector<uint8_t>> shs, prfs;
            for (uint8_t sl : bslots) {
                const auto sp = build_decshare_test(cid, self, 1ULL, hid1, s, sl, x_v4(s, sl), dk.encrypted_cards[sl].data());
                shs.push_back(sp.first); prfs.push_back(sp.second);
            }
            const std::string nn = pfx + "_" + std::to_string(s);
            con.submdecshare(tbl.chairs[s].player, 1ULL, hid1, tbl.state_seq + 1U, tbl.prev_state_hash, 1U, bslots, shs, prfs, false,
                             eosio::sha256(nn.data(), static_cast<uint32_t>(nn.size())), sig_v4(s, {}));
        }
    };

    act_v4(static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), 0LL, "v4_pf0");
    act_v4(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL, "v4_pf1");
    rev_board_v4({4U, 5U, 6U}, "v4_flp");
    act_v4(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL, "v4_f0");
    act_v4(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL, "v4_f1");
    rev_board_v4({7U}, "v4_trn");
    act_v4(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL, "v4_t0");
    act_v4(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL, "v4_t1");
    rev_board_v4({8U}, "v4_riv");
    act_v4(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL, "v4_r0");
    act_v4(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), 0LL, "v4_r1");
    eosio::check(ptbls.get(1ULL).phase == static_cast<uint8_t>(paradice::poker_phase::SHOWDOWN), "V4 must reach SHOWDOWN");

    // V4 private ZK-Showdown (`play_stake_locked_spx >= pot_spx` -> locks `v4_eval_hold_spx`)
    {
        const auto dk = dks.get(hid1);
        std::vector<paradice::tv_eval_commitment> tcs;
        for (uint8_t s = 0U; s < 2U; ++s) {
            const uint16_t sc = paradice::eval_paradice_hand_for_game(
                1U, {static_cast<uint8_t>(2U * s), static_cast<uint8_t>(2U * s + 1U)}, dk.board_cards
            ).score;
            paradice::tv_eval_commitment tc{};
            tc.seat_index       = s;
            tc.player           = (s == 0U) ? p0 : p1;
            tc.device_id        = s + 1ULL;
            tc.zk_eval_score    = sc;
            tc.eval_snark_proof = std::vector<uint8_t>(64U, static_cast<uint8_t>(0x11U + s));
            tc.eval_proof_hash  = eosio::sha256(reinterpret_cast<const char*>(tc.eval_snark_proof.data()), 64U);
            tc.device_sig       = sig_v4(s, {});
            tcs.push_back(tc);
        }
        con.showdown(1ULL, hid1, {0U, 1U}, {}, tcs);
        con.settlehand(1ULL, hid1);
    }

    // Advance past `tv_reveal_at` and submit 2 guardian `for_arena_tv` shares via `con.submdecshare(..., true, ...)`
    eosio::test_env::mock_now_sec() = dks.get(hid1).tv_reveal_at.sec_since_epoch() + 1U;
    for (size_t gi = 0U; gi < 2U; ++gi) {
        const uint64_t gid = gids_assigned[gi];
        const eosio::name g_acct("tvguard." + std::to_string(gid));
        eosio::test_env::set_auth(g_acct, true);
        const auto dk = dks.get(hid1);
        const auto g_sk = tv_fx.guardian_sks[gid - 1ULL];
        const auto g_pk = r255::scalarmult_base_bytes(g_sk.data());

        // ZK-04: Guardian share with wrong `hand_id` in 73B `SP8DE_TVSHARE_V2` context MUST revert!
        if (gi == 0U) {
            const auto epk0 = dk.tv_commitments[0U].tv_ephem_pk.extract_as_byte_array();
            r255::ristretto_point epk_pt{};
            eosio::check(r255::ristretto255_decode_non_identity(epk0.data(), epk_pt), "decode epk0");
            r255::bytes32 epk_b{};
            std::memcpy(epk_b.data(), epk0.data(), 32U);
            const auto sh_b = r255::ristretto255_encode(r255::point_scalarmult(epk_pt, g_sk.data()));
            std::array<uint8_t, 73> bad_ctx{};
            std::memcpy(bad_ctx.data(), "SP8DE_TVSHARE_V2", 16U);
            std::memcpy(bad_ctx.data() + 16U, cid.extract_as_byte_array().data(), 32U);
            write_le64_test(bad_ctx.data() + 48U, 1ULL);
            write_le64_test(bad_ctx.data() + 56U, hid1 + 77ULL); // WRONG hand_id
            write_le64_test(bad_ctx.data() + 64U, gid);
            bad_ctx[72U] = 0U;
            const auto bad_prf = build_chaum_pedersen_dleq_96b_v2(
                r255::G_RISTRETTO_BYTES, g_pk, epk_b, sh_b, g_sk, r255::u64_to_scalar_le(555ULL), bad_ctx.data(), bad_ctx.size()
            );
            expect_throws_chk([&]() {
                con.submdecshare(g_acct, 1ULL, hid1, 0U, {}, 0U, {0U}, {std::vector<uint8_t>(sh_b.begin(), sh_b.end())}, {bad_prf}, true, {}, {});
            }, "ZK-04: guardian TV share with wrong hand_id in SP8DE_TVSHARE_V2 context must revert");
        }

        std::vector<std::vector<uint8_t>> shs, prfs;
        for (uint8_t ord = 0U; ord < 2U; ++ord) {
            const auto epk_arr = dk.tv_commitments[ord].tv_ephem_pk.extract_as_byte_array();
            r255::ristretto_point epk_pt{};
            eosio::check(r255::ristretto255_decode_non_identity(epk_arr.data(), epk_pt), "decode epk");
            r255::bytes32 epk_b{};
            std::memcpy(epk_b.data(), epk_arr.data(), 32U);
            const auto sh_b = r255::ristretto255_encode(r255::point_scalarmult(epk_pt, g_sk.data()));
            std::array<uint8_t, 73> tv_ctx{};
            std::memcpy(tv_ctx.data(), "SP8DE_TVSHARE_V2", 16U);
            std::memcpy(tv_ctx.data() + 16U, cid.extract_as_byte_array().data(), 32U);
            write_le64_test(tv_ctx.data() + 48U, 1ULL);
            write_le64_test(tv_ctx.data() + 56U, hid1);
            write_le64_test(tv_ctx.data() + 64U, gid);
            tv_ctx[72U] = ord;
            const auto prf = build_chaum_pedersen_dleq_96b_v2(
                r255::G_RISTRETTO_BYTES, g_pk, epk_b, sh_b, g_sk, r255::u64_to_scalar_le(666ULL + gi * 10U + ord), tv_ctx.data(), tv_ctx.size()
            );
            shs.emplace_back(sh_b.begin(), sh_b.end());
            prfs.push_back(prf);
        }
        con.submdecshare(g_acct, 1ULL, hid1, 0U, {}, 0U, {0U, 1U}, shs, prfs, true, {}, {});
    }

    // PARA-02a: Third-party griefer passing fabricated `decrypted_hole_cards` MUST revert WITHOUT slashing honest players!
    eosio::test_env::set_auth(grief, true);
    expect_throws_chk([&]() {
        con.revealtvhand(grief, 1ULL, hid1, {51U, 50U, 49U, 48U}, {}, {});
    }, "PARA-02: third-party griefer supplying bogus decrypted_hole_cards must revert");
    eosio::check(devs.get(1ULL).status == 0U && devs.get(2ULL).status == 0U,
                 "PARA-02: honest players must NOT be slashed by third-party revealtvhand bad input");

    // PARA-02b: Calling `revealtvhand` with empty hint vectors decrypts `tv_cipher` 100% on-chain and releases `v4_eval_hold_spx`!
    con.revealtvhand(grief, 1ULL, hid1, {}, {}, {});
    eosio::check(dks.get(hid1).tv_revealed && dks.get(hid1).revealed_hole_cards == std::vector<uint8_t>({0U, 1U, 2U, 3U}),
                 "PARA-02: revealtvhand must reconstruct exact hole cards {0,1,2,3} from on-chain tv_cipher");

    // --- [PARA-01, PARA-04, PARA-14] 3-seat V1 `abortstalled` victim-first pro-rata + `victim_shortfalls` FIFO + burn -> `"eosio.null"_n` ---
    eosio::test_env::set_auth(p1, true);
    // Table #2: 3-max V1 cash (`min_buyin=5000`, `max_buyin=150000`, `required_play_stake_spx = 3 * 150000 = 450000` = 45.0000 SPX)
    con.createptable(p1, 0U, 1U, eosio::checksum256{}, 3U, 5000LL, 10000LL, 50000LL, 150000LL, 75U, 50000LL, true, 30U);
    notify_spx.on_spx_transfer(p0, self, eosio::asset(150000LL, paradice::SPX_SYMBOL), "pjoin:2:0:3:0"); // dev 3 has 50.0000 SPX stake
    notify_spx.on_spx_transfer(p1, self, eosio::asset(150000LL, paradice::SPX_SYMBOL), "pjoin:2:1:2:0");
    notify_spx.on_spx_transfer(p2, self, eosio::asset(150000LL, paradice::SPX_SYMBOL), "pjoin:2:2:4:0");
    eosio::test_env::set_auth(p0, true);
    eosio::test_env::set_auth(p2, true);
    con.starthand(p1, 2ULL);
    const uint64_t hid2 = ptbls.get(2ULL).current_hand_id;

    auto sig_3max = [&](uint8_t seat, const eosio::checksum256&) -> eosio::signature {
        if (seat == 0U) return make_mock_r1_sig(0x42U);
        if (seat == 1U) return make_mock_r1_sig(0x41U);
        return make_mock_r1_sig(0x43U);
    };
    const auto jpk_3m = commit_all_shufpk_test(con, self, 2ULL, hid2, sig_3max);
    const auto enc_3m = make_joint_encrypted_cards_test(52U, jpk_3m, 23ULL);
    for (uint8_t step = 0U; step < 3U; ++step) {
        const auto tbl = ptbls.get(2ULL);
        const uint8_t s = tbl.action_on_seat;
        const auto env = wrap_shuf_env2_test(jpk_3m.data(), make_shuf_ctx_49b_test(cid, 2ULL, hid2, s), std::vector<uint8_t>(266U, static_cast<uint8_t>(step + 1U)));
        const std::string ns = "3m_sh_" + std::to_string(step);
        con.submshuffle(tbl.chairs[s].player, 2ULL, hid2, tbl.state_seq + 1U, tbl.prev_state_hash, enc_3m, env,
                        eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size())), sig_3max(s, {}));
    }
    auto x_3m = [&](uint8_t seat, uint8_t slot) { return r255::u64_to_scalar_le(75000ULL + seat * 100ULL + slot); };
    for (uint8_t s = 0U; s < 3U; ++s) {
        const auto tbl = ptbls.get(2ULL);
        const auto rk  = build_rekey_batch_test(cid, self, 2ULL, hid2, s, dks.get(hid2).encrypted_cards, [&](uint8_t sl) { return x_3m(s, sl); });
        const std::string ns = "3m_rk_" + std::to_string(s);
        con.rekeyslots(tbl.chairs[s].player, 2ULL, hid2, tbl.state_seq + 1U, tbl.prev_state_hash, rk.pks, rk.offs, rk.hash, rk.batch,
                       eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size())), sig_3max(s, {}));
    }
    {
        const auto tbl = ptbls.get(2ULL);
        const uint8_t bs = tbl.button_seat;
        con.postholecom(2ULL, hid2, tbl.state_seq + 1U, tbl.prev_state_hash,
                        {0U, 1U, 2U, 3U, 4U, 5U}, eosio::sha256("3m_hc", 5U), sig_3max(bs, {}));
    }
    submit_all_peer_hole_shares_test(con, self, 2ULL, hid2, x_3m, sig_3max, "3m_peer");

    // All 3 players go all-in `15.0000 SPX` (`150000` units each -> `pot_spx = 450000` = `45.0000 SPX`)!
    // Actually: to create a `victim_shortfalls` gap where `victim_pool > forfeited + staked`, let's check:
    // In `abortstalled`, `victim_pool = (forfeited > 0) ? forfeited : live_committed_sum`!
    // Wait: if Seat 0 stalls BEFORE betting (`forfeited == 5000` SB = `0.5000 SPX`, or if Seat 0 committed `0` on button and p1/p2 committed `150000` each -> `forfeited == 0`, `victim_pool == live_committed_sum == 300000` = `30.0000 SPX`, and if `dev 3` staked_spx was reduced or `req_slash = 450000` > `500000`)!
    // Let's make it super crisp: Seat 0 (button) folds? No, if Seat 0 is button: p1 (SB) posts 5000, p2 (BB) posts 10000; Seat 0 (button) raises to `150000` (`15.0000 SPX`), p1 & p2 call `150000` -> `pot_spx = 450000`. Now suppose `dev 3` has `staked_spx = 450000` (`45.0000 SPX`), of which `450000` was locked for Table #2 — let's check! If `forfeited = 150000` and `staked = 500000`, `available = 650000 >= victim_pool (150000)`.
    // How does `victim_shortfalls` trigger? When `forfeited == 0` (e.g. Seat 0 committed `0` on button and stalls during preflop after p1/p2 raised to `150000` each, AND `dev 3` had most of its stake slashed earlier or `live_committed_sum > staked_spx`)!
    // Let's test BOTH in one shot: reduce `dev 3` `staked_spx` to `100000LL` (`10.0000 SPX`, e.g. after prior encumbrance) while p1 & p2 raise/call `150000LL` (`15.0000 SPX` each -> `live_committed_sum = 300000LL`), and Seat 0 (`forfeited = 0LL`) stalls on preflop action!
    // Wait: on 3-max Hand #1, `button_seat = 0`, `SB = 1 (5000)`, `BB = 2 (10000)`, `action_on_seat = 0` (`total_committed_spx = 0`)!
    // If Seat 0 calls `10000`, Seat 1 raises to `150000`, Seat 2 calls `150000`, now `action_on_seat == 0`: Seat 0 has `forfeited = 10000`, `live_committed_sum = 300000`. Wait: if `forfeited > 0`, `victim_pool = forfeited = 10000` (because `p1` and `p2` ALREADY got their own `150000` refunded to `ch.stack_spx` at line 9015, PLUS `forfeited` distributed pro-rata!). And if `forfeited == 0` (`Seat 0` stalls on UTG action before putting any chips in, while `SB=5000` and `BB=10000`), `victim_pool = live_committed_sum = 15000` (`1.5000 SPX`)!
    // If `devs.modify(3, staked_spx = 6000LL)` (`0.6000 SPX`), then `available = 6000LL < victim_pool (15000LL)`!
    // Let's trace exact numbers when `dev 3` has `staked_spx = 6000LL` and stalls at UTG (`forfeited = 0`, `p1 = 5000`, `p2 = 10000`, `live_committed_sum = 15000`):
    // - `victims = [{p1, 5000}, {p2, 10000}]` (`total = 15000`).
    // - `available = 6000LL` -> `100%` goes to victims pro-rata (`p1` gets `2000LL`, `p2` gets `4000LL`, ZERO `50/30/20` skim!).
    // - `victim_shortfalls = [{p1, 3000}, {p2, 6000}]` (`9000LL` unpaid victim shortfall!) recorded on `disputes`!
    // - Then `p0` transfers `"dev_stake:3"` with `1000000LL` (`100.0000 SPX`): `auto_collect_fifo_slash_debt` pays `{p1: 3000, p2: 6000}` FIRST (`100%` made whole!), and splits the remaining unpaid slash debt (`9000LL`? Wait: `req_slash = pot_spx = 15000LL`, `total_obligation = max(15000, 15000) = 15000`; or if we also slash `dev 3` via `resolvedisp` `50000000LL`, excess goes `50/30/20` and burns to `"eosio.null"_n`!).
    devs.modify(devs.find(3ULL), self, [&](auto& r) {
        r.staked_spx           = 6000LL;
        r.locked_liability_spx = 6000LL;
    });

    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() += 120U; // Seat 0 stalls at UTG (`forfeited == 0`, `p1 == 5000`, `p2 == 10000`)
    // Note: in BETTING_PREFLOP, `abortstalled` requires `phase_deadline + 60s` or let's check if `abortstalled` works in `BETTING_PREFLOP` or `SHUF_KEY_COMMIT`!
    // Wait: let's advance to `REVEAL_FLOP` or check `abortstalled` phase check: in `BETTING_*`, `claimtimeout` auto-folds, whereas `abortstalled` applies in non-`BETTING_*` phases OR let's have Seat 0 stall in `SHUF_KEY_COMMIT` on Hand #2!
    // Even simpler: in `SHUF_KEY_COMMIT` on a fresh hand (right after `starthand` posts blinds `SB=5000`, `BB=10000`, `Seat 0 = button = 0`), `phase == SHUF_KEY_COMMIT` (`abortstalled` ALWAYS applies in `SHUF_KEY_COMMIT`!), Seat 1 & Seat 2 call `commitshufpk` and Seat 0 stalls (`forfeited == 0`, `p1 == 5000`, `p2 == 10000`)!
    // Right now Table #2 is in `BETTING_PREFLOP` — let's just call/check to `REVEAL_FLOP` (`Seat 0` calls `10000`, `Seat 1` calls `5000`, `Seat 2` checks -> `pot = 30000`, `forfeited = 10000`, `p1 = 10000`, `p2 = 10000`), and set `forfeited` vs `staked`: wait — if `Seat 0` stalls in `SHUF_KEY_COMMIT` on Hand #2 (after folding Hand #1), `forfeited == 0`! Let's check: on Hand #1 right now, `action_on_seat == 0` (button). Let's have Seat 0 call `10000`, Seat 1 call `5000`, Seat 2 check -> `REVEAL_FLOP` (`forfeited = 10000`, `victim_pool = 10000`). Wait: if `forfeited = 10000`, `available = forfeited (10000) + staked (6000) = 16000 >= victim_pool (10000)`, so `10000` goes to `{p1: 5000, p2: 5000}` and `6000` excess goes `50/30/20` (`burn = 1800` -> `"eosio.null"_n`!) AND `unpaid_debt_spx = 30000 - 16000 = 14000`!
    // AND to ALSO test `victim_shortfalls > 0` (`PARA-14`), on a second stall (or if Seat 0 stalls in `SHUF_KEY_COMMIT` before putting `0` into pot while `SB + BB = 15000` > `staked = 6000`), `forfeited == 0` and `victim_pool == 15000 > available (6000)` -> `victim_shortfalls == 9000`!
    // Let's do THAT exact sequence: on Hand #1, Seat 0 folds (`0` committed, reveals undealt fold scalars), Seat 1 folds -> Hand #1 settles cleanly; then `starthand` starts Hand #2 in `SHUF_KEY_COMMIT` (where BB/SB posted `15000` total and Seat 0 has `0` committed and `6000` staked)! Let's check button rotation:
    // Even simpler: Table #3 (3-max V1), `p0` at Seat 0, `p1` at Seat 1 (SB=5000), `p2` at Seat 2 (BB=10000), `starthand` -> `button_seat = 0` (`total_committed_spx = 0`), `phase = SHUF_KEY_COMMIT`! Seat 1 & Seat 2 call `commitshufpk`, Seat 0 (`dev 3`, `staked = 6000`) does NOT call `commitshufpk`, `mock_now_sec() += 120`, `abortstalled`!
    // Let's verify: in `SHUF_KEY_COMMIT`, `offender_seat` = first seat with `shufpk_done_mask` bit 0 == `Seat 0`!
    // `Seat 0` has `forfeited = 0`, `p1` has `5000`, `p2` has `10000` -> `live_committed_sum = 15000` -> `victim_pool = 15000`!
    // `dev 3` has `staked = 6000` -> `available = 6000 < 15000`!
    // Result: `p1` gets `2000`, `p2` gets `4000`, `victim_shortfalls = [{p1, 3000}, {p2, 6000}]`, `unpaid_debt_spx = 9000`!
    // Then `p0` tops up `"dev_stake:3"` with `50000LL` (`5.0000 SPX`) and calls `collectdebt(p1, 0, 3)` (or `"dev_stake:3"` auto-collects FIFO debt!): `p1` gets `3000` and `p2` gets `6000` FIRST!
    // Let's also finish Table #2 (`REVEAL_FLOP` stall where `available = 16000 > victim_pool = 10000`) or use `dev 5` on Table #3 so BOTH cases (`excess -> 50/30/20 eosio.null burn` AND `victim_shortfalls -> 100% victim-first FIFO`) are tested cleanly!

    // Case A on Table #2: Call/check to `REVEAL_FLOP` (`pot = 30000`), Seat 1 & Seat 2 post flop shares, Seat 0 (`dev 3`, `staked = 6000`, `forfeited = 10000`) stalls -> `victim_pool = 10000` paid 100% (`5000` each to `p1` & `p2`), `excess = 6000` split `50/30/20` (`burn = 1800` -> `"eosio.null"_n`, ZERO `"retire"_n`), `unpaid_debt_spx = 14000`!
    {
        auto act_t2 = [&](uint8_t at, const char* nn) {
            const auto tbl = ptbls.get(2ULL);
            const uint8_t s = tbl.action_on_seat;
            con.playeract(tbl.chairs[s].player, 2ULL, hid2, tbl.state_seq + 1U, tbl.prev_state_hash, at, 0LL, {}, {},
                          eosio::sha256(nn, static_cast<uint32_t>(std::strlen(nn))), sig_3max(s, {}));
        };
        act_t2(static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), "t2_c0");
        act_t2(static_cast<uint8_t>(paradice::action_type_enum::ACT_CALL), "t2_c1");
        act_t2(static_cast<uint8_t>(paradice::action_type_enum::ACT_CHECK), "t2_k2");
        eosio::check(ptbls.get(2ULL).phase == static_cast<uint8_t>(paradice::poker_phase::REVEAL_FLOP), "Table #2 must enter REVEAL_FLOP");

        for (uint8_t s : {1U, 2U}) {
            const auto tbl = ptbls.get(2ULL);
            const auto dk  = dks.get(hid2);
            std::vector<std::vector<uint8_t>> shs, prfs;
            for (uint8_t sl : {6U, 7U, 8U}) {
                const auto sp = build_decshare_test(cid, self, 2ULL, hid2, s, sl, x_3m(s, sl), dk.encrypted_cards[sl].data());
                shs.push_back(sp.first); prfs.push_back(sp.second);
            }
            const std::string nn = "t2_flp_" + std::to_string(s);
            con.submdecshare(tbl.chairs[s].player, 2ULL, hid2, tbl.state_seq + 1U, tbl.prev_state_hash, 1U, {6U, 7U, 8U}, shs, prfs, false,
                             eosio::sha256(nn.data(), static_cast<uint32_t>(nn.size())), sig_3max(s, {}));
        }

        eosio::test_env::set_auth(grief, true);
        eosio::test_env::clear_dispatched_actions();
        eosio::test_env::mock_now_sec() += 60U;
        con.abortstalled(grief, 2ULL, hid2);

        bool saw_null_burn = false;
        bool saw_retire    = false;
        int64_t p1_victim_paid = 0LL, p2_victim_paid = 0LL;
        for (const auto& act : eosio::test_env::dispatched_actions()) {
            if (act.account == tok && act.act_name == "retire"_n) saw_retire = true;
            if (act.account == tok && act.act_name == "transfer"_n) {
                const auto tr = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
                if (std::get<1>(tr) == "eosio.null"_n && std::get<2>(tr).amount == 1800LL) saw_null_burn = true;
                if (std::get<1>(tr) == p1) p1_victim_paid += std::get<2>(tr).amount;
                if (std::get<1>(tr) == p2) p2_victim_paid += std::get<2>(tr).amount;
            }
        }
        eosio::check(!saw_retire && saw_null_burn,
                     "PARA-01: slash burn must transfer SPX to eosio.null and NEVER dispatch eosio.token::retire");
        eosio::check(p1_victim_paid == 5000LL && p2_victim_paid == 5000LL,
                     "PARA-04: live contenders p1 and p2 must receive 100% pro-rata forfeited pot before 50/30/20 split");
    }

    // Case B (`PARA-14` `victim_shortfalls` FIFO priority): Seed `dev 5` (`staked = 6000`) on Table #3, stall at `SHUF_KEY_COMMIT` (`forfeited = 0`, `p1 = 5000`, `p2 = 10000`)
    devs.emplace(self, [&](auto& r) { r.device_id = 5ULL; r.owner_account = p0; r.device_pubkey = make_mock_r1_pubkey(0x44U); r.staked_spx = 500000LL; r.status = 0U; });
    {
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.next_device_id = 6ULL;
        cfg_tbl.set(cfg, self);
    }
    con.createptable(p1, 0U, 1U, eosio::checksum256{}, 3U, 5000LL, 10000LL, 50000LL, 150000LL, 75U, 50000LL, true, 30U); // Table #3
    notify_spx.on_spx_transfer(p0, self, eosio::asset(150000LL, paradice::SPX_SYMBOL), "pjoin:3:0:5:0");
    notify_spx.on_spx_transfer(p1, self, eosio::asset(150000LL, paradice::SPX_SYMBOL), "pjoin:3:1:2:0");
    notify_spx.on_spx_transfer(p2, self, eosio::asset(150000LL, paradice::SPX_SYMBOL), "pjoin:3:2:4:0");
    con.starthand(p1, 3ULL);
    const uint64_t hid3 = ptbls.get(3ULL).current_hand_id;

    // Seat 1 & Seat 2 commit shuffle pubkeys; Seat 0 (`dev 5`, reduced to `6000` units) stalls!
    for (uint8_t s : {1U, 2U}) {
        const auto sk  = test_shuf_sk(3ULL, hid3, s);
        const auto pk  = r255::scalarmult_base_bytes(sk.data());
        const auto pok = r255::prove_shufpk_pok_64b(cid, 3ULL, hid3, s, sk.data(), pk.data(), nullptr);
        con.commitshufpk((s == 1U) ? p1 : p2, 3ULL, hid3, std::vector<uint8_t>(pk.begin(), pk.end()), pok,
                         make_mock_r1_sig((s == 1U) ? 0x41U : 0x43U));
    }
    devs.modify(devs.find(5ULL), self, [&](auto& r) { r.staked_spx = 6000LL; r.locked_liability_spx = 6000LL; });
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() += 60U;
    con.abortstalled(grief, 3ULL, hid3);

    paradice::disputes_table disps(self, self.value);
    const uint64_t disp_sf_id = paradice::config_singleton(self, self.value).get().next_dispute_id - 1ULL;
    const auto& dp_sf = disps.get(disp_sf_id);
    eosio::check(dp_sf.victim_shortfalls.size() == 2U &&
                 dp_sf.victim_shortfalls[0U].account == p1 && dp_sf.victim_shortfalls[0U].payout_spx == 3000LL &&
                 dp_sf.victim_shortfalls[1U].account == p2 && dp_sf.victim_shortfalls[1U].payout_spx == 6000LL,
                 "PARA-14: disputes must record exact per-victim unpaid shortfalls (3000 to p1, 6000 to p2)");

    // Top up `dev_stake:5` with `20000LL`: `auto_collect_fifo_slash_debt` pays `3000` to `p1` and `6000` to `p2` FIRST!
    eosio::test_env::clear_dispatched_actions();
    notify_spx.on_spx_transfer(p0, self, eosio::asset(20000LL, paradice::SPX_SYMBOL), "dev_stake:5");
    int64_t p1_reimb = 0LL, p2_reimb = 0LL;
    for (const auto& act : eosio::test_env::dispatched_actions()) {
        if (act.account == tok && act.act_name == "transfer"_n) {
            const auto tr = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
            if (std::get<1>(tr) == p1) p1_reimb += std::get<2>(tr).amount;
            if (std::get<1>(tr) == p2) p2_reimb += std::get<2>(tr).amount;
        }
    }
    eosio::check(p1_reimb == 3000LL && p2_reimb == 6000LL && disps.get(disp_sf_id).victim_shortfalls.empty(),
                 "PARA-14: FIFO slash debt collection must reimburse victim_shortfalls 100% before 50/30/20 split");

    // --- [PARA-15] `slashfault` challenger bond lock & frivolous dispute slash ---
    eosio::test_env::set_auth(val1, true);
    con.regvalidator(val1);
    notify_spx.on_spx_transfer(val1, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "val_stake"); // 50,000.0000 SPX
    con.slashfault(val1, static_cast<uint8_t>(paradice::dispute_type_enum::DISPUTE_BAD_ZK_PROOF), 2ULL, 1ULL, hid1,
                   eosio::sha256("friv_ev", 7U), std::vector<uint8_t>(32U, 0xAAU));
    paradice::ml_validators_table vals(self, self.value);
    eosio::check(vals.get(val1.value).locked_bounty_bond_spx == 50000000LL,
                 "PARA-15: slashfault must lock challenger_bond (min_validator_spx / 10 = 5,000.0000 SPX)");

    const uint64_t friv_disp_id = paradice::config_singleton(self, self.value).get().next_dispute_id - 1ULL;
    eosio::test_env::clear_dispatched_actions();
    con.resolvedisp(admin, friv_disp_id, false, eosio::sha256("reject_friv", 11U));
    eosio::check(vals.get(val1.value).locked_bounty_bond_spx == 0LL &&
                 vals.get(val1.value).staked_spx == 450000000LL &&
                 disps.get(friv_disp_id).status == static_cast<uint8_t>(paradice::dispute_status::REJECTED_PENALIZED) &&
                 disps.get(friv_disp_id).burned_spx == 15000000LL,
                 "PARA-15: resolvedisp(false) must slash challenger bond 50/30/20 and mark REJECTED_PENALIZED");
}

void test_r2_para03_06_09_10_11_12_markets_vaults_lp_and_jackpot_regressions() {
    eosio::test_env::set_allow_synthetic_sig_recovery(true);
    const eosio::name self   = "para.r2mk"_n;
    const eosio::name tok    = "eosio.token"_n;
    const eosio::name admin  = "spade.admin"_n;
    const eosio::name lp     = "lp.r2mk"_n;
    const eosio::name botc   = "botc.r2mk"_n;
    const eosio::name backer = "back.r2mk"_n;
    const eosio::name bfor   = "bfor.r2mk"_n;
    const eosio::name bagn   = "bagn.r2mk"_n;
    const eosio::name p0     = "p0.r2mk"_n;
    const eosio::name p1     = "p1.r2mk"_n;
    const eosio::name p2     = "p2.r2mk"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify_spx(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_inline_dispatcher();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1830000000U;

    const eosio::checksum256 cid = eosio::sha256("SP8DE_R2MK_CHAIN_ID", 19U);
    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, tok, "quant.random"_n, "spade.migr"_n, "spade.treas"_n, cid, make_mock_r1_pubkey(0x10U), make_mock_r1_pubkey(0x11U));

    // Seed certified devices: 1 (botc), 2 (p0), 3 (p1), 4 (p2)
    paradice::devices_table devs(self, self.value);
    devs.emplace(self, [&](auto& r) { r.device_id = 1ULL; r.owner_account = botc; r.device_pubkey = make_mock_r1_pubkey(0x61U); r.staked_spx = 100000000LL; r.status = 0U; });
    devs.emplace(self, [&](auto& r) { r.device_id = 2ULL; r.owner_account = p0;   r.device_pubkey = make_mock_r1_pubkey(0x62U); r.staked_spx = 100000000LL; r.status = 0U; });
    devs.emplace(self, [&](auto& r) { r.device_id = 3ULL; r.owner_account = p1;   r.device_pubkey = make_mock_r1_pubkey(0x63U); r.staked_spx = 100000000LL; r.status = 0U; });
    devs.emplace(self, [&](auto& r) { r.device_id = 4ULL; r.owner_account = p2;   r.device_pubkey = make_mock_r1_pubkey(0x64U); r.staked_spx = 100000000LL; r.status = 0U; });
    {
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.next_device_id = 5ULL;
        cfg_tbl.set(cfg, self);
    }

    // --- [PARA-10] Genesis `lp_deposit` locks `MINIMUM_LIQUIDITY = 1000` dead shares to `"eosio.null"_n` ---
    notify_spx.on_spx_transfer(lp, self, eosio::asset(100000000LL, paradice::SPX_SYMBOL), "lp_deposit:rake.lp");
    notify_spx.on_spx_transfer(lp, self, eosio::asset(100000000LL, paradice::SPX_SYMBOL), "lp_deposit:odds.amm"); // 10,000.0000 SPX
    paradice::lp_positions_table lp_pos(self, "odds.amm"_n.value);
    eosio::check(lp_pos.get("eosio.null"_n.value).shares == paradice::MINIMUM_LIQUIDITY &&
                 lp_pos.get(lp.value).shares == 100000000ULL - paradice::MINIMUM_LIQUIDITY,
                 "PARA-10: genesis lp_deposit must lock MINIMUM_LIQUIDITY=1000 dead shares to eosio.null");
    eosio::test_env::set_auth(lp, true);
    expect_throws_chk([&]() {
        con.reqlpwithdr(lp, "odds.amm"_n, 100000000ULL);
    }, "PARA-10: LP depositor cannot withdraw dead shares locked to eosio.null");

    // --- [PARA-06 & PARA-11] Bot vault anti-collusion guards & `"vault_back"` blocked while `locked_in_play_spx > 0` ---
    eosio::test_env::set_auth(botc, true);
    con.createvault(botc, 1ULL, 7000U, false, eosio::checksum256{});
    notify_spx.on_spx_transfer(botc, self, eosio::asset(5000000LL, paradice::SPX_SYMBOL), "vault_bond:1"); // 500.0000 SPX
    notify_spx.on_spx_transfer(backer, self, eosio::asset(5000000LL, paradice::SPX_SYMBOL), "vault_back:1"); // 500.0000 SPX

    // Table #1: 2-max non-V4 cash -> externally backed vault MUST be blocked (`PARA-06`)
    con.createptable(botc, 0U, 1U, eosio::checksum256{}, 2U, 5000LL, 10000LL, 100000LL, 1000000LL, 75U, 50000LL, true, 30U);
    expect_throws_chk([&]() {
        con.vaultjoin(botc, 1ULL, 0U, 1ULL, 1ULL, 200000LL);
    }, "PARA-06: externally backed vault must be blocked from 2-max non-V4 heads-up table");

    // Table #2: 3-max non-V4 low-rake (`rake_bps = 50 < default_poker_rake_bps = 75`) -> blocked (`PARA-06`)
    con.createptable(botc, 0U, 1U, eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 1000000LL, 50U, 50000LL, true, 30U);
    expect_throws_chk([&]() {
        con.vaultjoin(botc, 2ULL, 0U, 1ULL, 1ULL, 200000LL);
    }, "PARA-06: externally backed vault must be blocked from low-rake chip-dump table");

    // Table #3: 3-max standard 75 bps V1 table -> `vaultjoin` succeeds!
    con.createptable(botc, 0U, 1U, eosio::checksum256{}, 3U, 5000LL, 10000LL, 100000LL, 2000000LL, 75U, 50000LL, true, 30U);
    con.vaultjoin(botc, 3ULL, 0U, 1ULL, 1ULL, 1000000LL); // 100.0000 SPX deployed (`locked_in_play_spx > 0`)

    // PARA-11: External `"vault_back:1"` deposit while `locked_in_play_spx > 0` MUST revert!
    expect_throws_chk([&]() {
        notify_spx.on_spx_transfer(backer, self, eosio::asset(100000LL, paradice::SPX_SYMBOL), "vault_back:1");
    }, "PARA-11: vault_back deposit while locked_in_play_spx > 0 must revert");

    // Leave Table #3 before any hand is played (`locked_in_play_spx == 0`, `hands_played == 0`, `epoch_loss_exposure_spx == 1000000`)
    con.leaveptable(botc, 3ULL, 0U);

    // --- [PARA-03 & PARA-09] `locks_at` enforcement, 0-hand `BOT_EPOCH` voiding, and `corrgroups` release ---
    const eosio::time_point_sec lock_t1(1830000600U);
    con.createmarket(admin, static_cast<uint8_t>(paradice::market_target::BOT_EPOCH), 1ULL, 1ULL, 1ULL,
                     "odds.amm"_n, 100000LL, 100000LL, 200U, 1U, lock_t1); // Market #1 (DRAWDOWN_SCALED = 1)

    // Match P2P FOR + AGAINST (`5.0000 SPX` @ `2.00x`) and place `betamm` (`1.0000 SPX` FOR)
    notify_spx.on_spx_transfer(bfor, self, eosio::asset(50000LL, paradice::SPX_SYMBOL), "betorder:1:0:20000");
    notify_spx.on_spx_transfer(bagn, self, eosio::asset(50000LL, paradice::SPX_SYMBOL), "betorder:1:1:20000");
    notify_spx.on_spx_transfer(bfor, self, eosio::asset(10000LL, paradice::SPX_SYMBOL), "betamm:1:0:10100");

    paradice::bet_books_table books(self, self.value);
    paradice::corr_groups_table cgroups(self, "odds.amm"_n.value);
    const uint64_t cg_id = books.get(1ULL).correlated_group_id;
    eosio::check(cgroups.get(cg_id).reserved_spx > 0LL && cgroups.get(cg_id).active_bets_count > 0U,
                 "PARA-09 precondition: corrgroups must hold active reservation during open betamm market");

    // Premature `settleepoch` and `settlemarket` before `locks_at` MUST revert (`PARA-03`)
    expect_throws_chk([&]() {
        con.settleepoch(1ULL, 1ULL);
    }, "PARA-03: settleepoch before linked fade market locks_at must revert");
    expect_throws_chk([&]() {
        con.settlemarket(1ULL, 0U, 100U);
    }, "PARA-03: settlemarket before locks_at must revert");

    // Advance past `locks_at` with ZERO hands played in `vaultepstat` -> `settleepoch` + `settlemarket` MUST void to `CANCELLED_REFUNDED` (`255`)!
    eosio::test_env::mock_now_sec() = 1830000605U;
    con.settleepoch(1ULL, 1ULL);
    eosio::test_env::clear_dispatched_actions();
    con.settlemarket(1ULL, 0U, 100U);
    eosio::check(books.get(1ULL).status == static_cast<uint8_t>(paradice::market_status::CANCELLED_REFUNDED) &&
                 books.get(1ULL).winning_side == 255U,
                 "PARA-03: 0-hand BOT_EPOCH market must void to CANCELLED_REFUNDED (winning_side=255)");

    int64_t bfor_ref = 0LL, bagn_ref = 0LL;
    for (const auto& act : eosio::test_env::dispatched_actions()) {
        if (act.account == tok && act.act_name == "transfer"_n) {
            const auto tr = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(act.packed_args);
            if (std::get<1>(tr) == bfor) bfor_ref += std::get<2>(tr).amount;
            if (std::get<1>(tr) == bagn) bagn_ref += std::get<2>(tr).amount;
        }
    }
    eosio::check(bfor_ref == 60000LL && bagn_ref == 50000LL,
                 "PARA-03: voided 0-hand BOT_EPOCH market must refund 1.0x principal to both P2P and AMM bettors");
    eosio::check(cgroups.get(cg_id).reserved_spx == 0LL && cgroups.get(cg_id).active_bets_count == 0U,
                 "PARA-09: settlemarket must release corrgroups reserved_spx and active_bets_count to 0");

    // Confirm a new market in the same correlated group can trade on `odds.amm` without phantom exhaustion (`PARA-09`)
    con.vaultjoin(botc, 3ULL, 0U, 1ULL, 1ULL, 1000000LL);
    con.leaveptable(botc, 3ULL, 0U);
    con.createmarket(admin, static_cast<uint8_t>(paradice::market_target::BOT_EPOCH), 1ULL, 2ULL, 1ULL,
                     "odds.amm"_n, 100000LL, 100000LL, 200U, 1U, eosio::time_point_sec(1830001200U));
    notify_spx.on_spx_transfer(bfor, self, eosio::asset(10000LL, paradice::SPX_SYMBOL), "betamm:2:0:10100");
    eosio::check(cgroups.get(cg_id).reserved_spx > 0LL, "PARA-09: subsequent betamm in released corrgroup must succeed");

    // --- [PARA-10 & PARA-15] Mid-Spin `IDLE` `idle_deadline` unwind via `abortstalled(caller, tid, 0)` ---
    notify_spx.on_spx_transfer(lp, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "lp_deposit:spin.lp");
    // Seed 3 chipgens + tickets for Spin-&-Go Hand #1
    paradice::chip_generators_table cgens(self, self.value);
    paradice::tickets_table tks(self, self.value);
    for (uint64_t g = 1ULL; g <= 3ULL; ++g) {
        const eosio::name gown("cg" + std::to_string(g) + ".r2mk");
        cgens.emplace(self, [&](auto& r) {
            r.chip_id = g; r.owner_account = gown; r.device_pubkey = make_mock_r1_pubkey(static_cast<uint8_t>(0x70U + g));
            r.bond_spx = 2000000000LL; r.status = 0U;
        });
        const auto sd = r255::u64_to_scalar_le(90000ULL + g);
        const eosio::checksum256 c0_v(r255::scalarmult_base_bytes(sd.data()));
        tks.emplace(self, [&](auto& r) {
            r.ticket_id = g; r.generator_account = gown; r.chip_id = g; r.seq_num = 1ULL;
            r.commit_hash = make_ticket_commit_v2_test(g, 1ULL, c0_v);
            r.vss_commitments = {c0_v, c0_v}; r.ack_count = 2U;
            r.committed_at = eosio::time_point_sec(1830000605U);
            r.status = static_cast<uint8_t>(paradice::ticket_status::AVAILABLE);
        });
    }
    {
        paradice::config_singleton cfg_tbl(self, self.value);
        auto cfg = cfg_tbl.get();
        cfg.next_ticket_id = 4ULL;
        cfg_tbl.set(cfg, self);
    }

    eosio::test_env::set_auth(p0, true);
    con.createptable(p0, 1U, 1U, eosio::checksum256{}, 3U, 500LL, 1000LL, 50000LL, 50000LL, 75U, 50000LL, false, 30U); // Table #4: V2_SPIN_GO
    notify_spx.on_spx_transfer(p0, self, eosio::asset(50000LL, paradice::SPX_SYMBOL), "pjoin:4:0:2:0");
    notify_spx.on_spx_transfer(p1, self, eosio::asset(50000LL, paradice::SPX_SYMBOL), "pjoin:4:1:3:0");
    notify_spx.on_spx_transfer(p2, self, eosio::asset(50000LL, paradice::SPX_SYMBOL), "pjoin:4:2:4:0");
    eosio::test_env::set_auth(p1, true);
    eosio::test_env::set_auth(p2, true);
    con.starthand(p0, 4ULL);

    paradice::poker_tables_table ptbls(self, self.value);
    paradice::decks_table dks(self, self.value);
    const uint64_t spin_hid = ptbls.get(4ULL).current_hand_id;
    for (uint64_t g = 1ULL; g <= 3ULL; ++g) {
        const eosio::name gown("cg" + std::to_string(g) + ".r2mk");
        eosio::test_env::set_auth(gown, true);
        const auto sd = r255::u64_to_scalar_le(90000ULL + g);
        if (tks.get(g).status == static_cast<uint8_t>(paradice::ticket_status::COMMITTED)) {
            con.revealticket(gown, g, std::vector<uint8_t>(sd.begin(), sd.end()));
        }
    }

    // LP queues withdrawal on `spin.lp` during active Spin
    eosio::test_env::set_auth(lp, true);
    con.reqlpwithdr(lp, "spin.lp"_n, 10000000ULL);
    const uint64_t spin_req_id = paradice::config_singleton(self, self.value).get().next_withdraw_req_id - 1ULL;

    // Complete Hand #1 via 2 preflop folds so all 3 players still have positive stacks -> table enters mid-Spin `IDLE` with `idle_deadline`!
    auto sig_sp = [&](uint8_t seat, const eosio::checksum256&) { return make_mock_r1_sig(static_cast<uint8_t>(0x62U + seat)); };
    const auto jpk_sp = commit_all_shufpk_test(con, self, 4ULL, spin_hid, sig_sp);
    const auto enc_sp = make_joint_encrypted_cards_test(52U, jpk_sp, 31ULL);
    for (uint8_t step = 0U; step < 3U; ++step) {
        const auto tbl = ptbls.get(4ULL);
        const uint8_t s = tbl.action_on_seat;
        const auto env = wrap_shuf_env2_test(jpk_sp.data(), make_shuf_ctx_49b_test(cid, 4ULL, spin_hid, s), std::vector<uint8_t>(266U, static_cast<uint8_t>(step + 1U)));
        const std::string ns = "sp_sh_" + std::to_string(step);
        con.submshuffle(tbl.chairs[s].player, 4ULL, spin_hid, tbl.state_seq + 1U, tbl.prev_state_hash, enc_sp, env,
                        eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size())), sig_sp(s, {}));
    }
    const auto x_sp_fixed = r255::u64_to_scalar_le(7ULL);
    for (uint8_t s = 0U; s < 3U; ++s) {
        const auto tbl = ptbls.get(4ULL);
        const auto rk  = build_rekey_batch_test(cid, self, 4ULL, spin_hid, s, dks.get(spin_hid).encrypted_cards, [&](uint8_t) { return x_sp_fixed; });
        const std::string ns = "sp_rk_" + std::to_string(s);
        con.rekeyslots(tbl.chairs[s].player, 4ULL, spin_hid, tbl.state_seq + 1U, tbl.prev_state_hash, rk.pks, rk.offs, rk.hash, rk.batch,
                       eosio::sha256(ns.data(), static_cast<uint32_t>(ns.size())), sig_sp(s, {}));
    }
    {
        const auto tbl = ptbls.get(4ULL);
        const uint8_t bs = tbl.button_seat;
        con.postholecom(4ULL, spin_hid, tbl.state_seq + 1U, tbl.prev_state_hash,
                        {0U, 1U, 2U, 3U, 4U, 5U}, eosio::sha256("sp_hc", 5U), sig_sp(bs, {}));
    }
    submit_all_peer_hole_shares_test(con, self, 4ULL, spin_hid, [&](uint8_t, uint8_t) { return x_sp_fixed; }, sig_sp, "sp_peer");

    std::vector<uint8_t> undealt_slots;
    std::vector<std::vector<uint8_t>> undealt_scs;
    for (uint8_t sl = 6U; sl < 52U; ++sl) {
        undealt_slots.push_back(sl);
        undealt_scs.emplace_back(x_sp_fixed.begin(), x_sp_fixed.end());
    }
    for (int f = 0; f < 2; ++f) {
        const auto tbl = ptbls.get(4ULL);
        const uint8_t s = tbl.action_on_seat;
        const std::string nn = "sp_fld_" + std::to_string(f);
        con.playeract(tbl.chairs[s].player, 4ULL, spin_hid, tbl.state_seq + 1U, tbl.prev_state_hash,
                      static_cast<uint8_t>(paradice::action_type_enum::ACT_FOLD), 0LL, undealt_slots, undealt_scs,
                      eosio::sha256(nn.data(), static_cast<uint32_t>(nn.size())), sig_sp(s, {}));
    }
    con.settlehand(4ULL, spin_hid);
    eosio::check(ptbls.get(4ULL).phase == static_cast<uint8_t>(paradice::poker_phase::IDLE) &&
                 ptbls.get(4ULL).spin_multiplier >= 2U &&
                 ptbls.get(4ULL).idle_deadline.sec_since_epoch() > eosio::test_env::mock_now_sec(),
                 "PARA-10: inter-hand Spin must set idle_deadline");

    // Before `idle_deadline`, `abortstalled(p0, 4, 0)` MUST revert!
    eosio::test_env::mock_now_sec() += 60U;
    expect_throws_chk([&]() {
        con.abortstalled(p0, 4ULL, 0ULL);
    }, "PARA-10: abortstalled(hand_id=0) before idle_deadline must revert");

    // Past `idle_deadline` (`+125s`), `abortstalled(p0, 4, 0)` concludes stalled Spin pro-rata and unblocks `spin.lp` `claimlpwd`!
    eosio::test_env::mock_now_sec() += 70U;
    con.abortstalled(p0, 4ULL, 0ULL);
    paradice::table_backers_table pools(self, self.value);
    eosio::check(ptbls.get(4ULL).spin_multiplier == 1U && pools.get("spin.lp"_n.value).active_reservations_count == 0U,
                 "PARA-10: abortstalled past idle_deadline must conclude stalled Spin and release spin.lp reservation");
    eosio::test_env::mock_now_sec() += 120U;
    con.claimlpwd(lp, "spin.lp"_n, spin_req_id);

    // --- [PARA-12] `drawjackpot` allows out-of-order ticket IDs within TTL & rejects expired tickets ---
    eosio::test_env::set_auth("spade.l1g"_n, true);
    notify_spx.on_spx_transfer("spade.l1g"_n, self, eosio::asset(500000LL, paradice::SPX_SYMBOL), "l1guardian 50% slash jackpot");
    paradice::dice_rounds_table drounds(self, self.value);
    drounds.emplace(self, [&](auto& r) {
        r.round_id = 1ULL;
        r.status   = static_cast<uint8_t>(paradice::round_status::RESOLVED);
    });
    const uint32_t cur_ts = eosio::test_env::mock_now_sec();
    for (uint64_t tid : {9ULL, 10ULL, 11ULL}) {
        tks.emplace(self, [&](auto& r) {
            r.ticket_id         = tid;
            r.generator_account = "cg1.r2mk"_n;
            r.chip_id           = 1ULL;
            r.seq_num           = tid;
            r.assigned_round_id = 1ULL;
            r.revealed_qvalues  = {11U, 22U, 33U, 44U, 55U};
            r.committed_at      = eosio::time_point_sec((tid == 11ULL) ? (cur_ts - paradice::TICKET_AVAILABLE_TTL_SEC - 10U) : cur_ts);
            r.status            = static_cast<uint8_t>(paradice::ticket_status::REVEALED);
        });
    }
    // Draw ticket #10 FIRST, then ticket #9 SECOND (out-of-order!) -> both SUCCEED!
    con.drawjackpot("paradice1s"_n, 10ULL);
    con.drawjackpot("paradice1s"_n, 9ULL);
    eosio::check(tks.get(10ULL).jackpot_drawn && tks.get(9ULL).jackpot_drawn,
                 "PARA-12: out-of-order drawjackpot (#10 then #9) within TTL must succeed");
    // Expired ticket #11 MUST revert!
    expect_throws_chk([&]() {
        con.drawjackpot("paradice1s"_n, 11ULL);
    }, "PARA-12: expired ticket past TICKET_AVAILABLE_TTL_SEC must be rejected by drawjackpot");
}

void test_swarm_s1_zk_low_02_03_and_para_low_01() {
    // 1. [ZK-LOW-03] Branchless constant-time `ristretto255_encode` canonical encoding invariants
    //    across scalar multiples, projective coordinate re-scalings (+/- lambda), and all 52 card points.
    for (uint8_t k = 1U; k <= 16U; ++k) {
        uint8_t sc[32U] = {0U};
        sc[0U] = k;
        const auto pt  = r255::point_scalarmult_ct(r255::basepoint(), sc);
        const auto enc = r255::ristretto255_encode(pt);
        eosio::check((enc[0U] & 1U) == 0U, "ZK-LOW-03: ristretto255_encode low bit must be 0");

        r255::ristretto_point dec{};
        eosio::check(r255::ristretto255_decode_non_identity(enc.data(), dec),
                     "ZK-LOW-03: canonical encoding must decode cleanly");
        eosio::check(r255::ristretto255_encode(dec) == enc,
                     "ZK-LOW-03: decode->encode roundtrip mismatch");

        // Projective re-scaling by negative lambda = -(k + 3) flips X,Y,Z signs while preserving X:Y:Z:T equivalence
        r255::fe51 pos_lam = {static_cast<uint64_t>(k + 3U), 0ULL, 0ULL, 0ULL, 0ULL};
        const r255::fe51 neg_lam = r255::fe_neg(pos_lam);
        for (const auto& lam : {pos_lam, neg_lam}) {
            r255::ristretto_point scaled{};
            scaled.X = r255::fe_mul(pt.X, lam);
            scaled.Y = r255::fe_mul(pt.Y, lam);
            scaled.Z = r255::fe_mul(pt.Z, lam);
            scaled.T = r255::fe_mul(pt.T, lam);
            eosio::check(r255::ristretto255_encode(scaled) == enc,
                         "ZK-LOW-03: projective coordinate scaling (+/- lambda) must yield identical canonical encoding");
        }
    }
    for (uint8_t cid_card = 0U; cid_card < 52U; ++cid_card) {
        const auto c_pt  = r255::hash_card_to_ristretto255_point(cid_card);
        const auto c_enc = r255::ristretto255_encode(c_pt);
        eosio::check((c_enc[0U] & 1U) == 0U, "ZK-LOW-03: card point encoding must have canonical sign bit 0");
        r255::ristretto_point c_dec{};
        eosio::check(r255::ristretto255_decode_non_identity(c_enc.data(), c_dec) &&
                     r255::ristretto255_encode(c_dec) == c_enc,
                     "ZK-LOW-03: card point decode->encode roundtrip mismatch");
    }

    // 2. [ZK-LOW-02] Real P-256 ECDSA recovery for `SP8DE_EVAL_V3` (preferred) & `SP8DE_EVAL_V2` compatibility
    eosio::test_env::set_allow_synthetic_sig_recovery(false);
    {
        const eosio::checksum256 cid_a = eosio::sha256("SP8DE_S1_CHAIN_A", 16U);
        const eosio::checksum256 cid_b = eosio::sha256("SP8DE_S1_CHAIN_B", 16U);
        const eosio::name self_a = "paradice.app"_n;
        const eosio::name self_b = "paradice.alt"_n;
        const eosio::checksum256 proof_hash = eosio::sha256("eval_snark_v2_proof_bytes", 25U);
        const auto dev_pk = eosio::test_crypto::derive_pubkey_from_label(1U, "s1_eval_dev_r1", 14U);

        const auto dig_v3   = paradice::snark::compute_eval_device_sig_digest_v3(cid_a, self_a, 11ULL, 22ULL, 1U, 741U, proof_hash);
        const auto dig_v2   = paradice::snark::compute_eval_device_sig_digest(cid_a, self_a, 11ULL, 22ULL, 1U, 741U, proof_hash);
        const auto dig_v3_b = paradice::snark::compute_eval_device_sig_digest_v3(cid_b, self_a, 11ULL, 22ULL, 1U, 741U, proof_hash);
        const auto dig_v3_c = paradice::snark::compute_eval_device_sig_digest_v3(cid_a, self_b, 11ULL, 22ULL, 1U, 741U, proof_hash);

        eosio::check(dig_v3 != dig_v2,   "ZK-LOW-02: SP8DE_EVAL_V3 digest must be domain-separated from SP8DE_EVAL_V2");
        eosio::check(dig_v3 != dig_v3_b, "ZK-LOW-02: SP8DE_EVAL_V3 digest must bind chain_id");
        eosio::check(dig_v3 != dig_v3_c, "ZK-LOW-02: SP8DE_EVAL_V3 digest must bind contract_self");

        const auto sig_v3 = eosio::test_crypto::sign_digest_from_label(1U, "s1_eval_dev_r1", 14U, dig_v3, true);
        const auto sig_v2 = eosio::test_crypto::sign_digest_from_label(1U, "s1_eval_dev_r1", 14U, dig_v2, true);

        // Both V3 (preferred) and V2 (wire-compatible when bound to matching non-zero cfg_chain_id) must pass!
        paradice::snark::verify_eval_device_sig_v3_or_v2(cid_a, self_a, 11ULL, 22ULL, 1U, 741U, proof_hash, sig_v3, dev_pk);
        paradice::snark::verify_eval_device_sig_v3_or_v2(cid_a, self_a, 11ULL, 22ULL, 1U, 741U, proof_hash, sig_v2, dev_pk);

        // Cross-chain, cross-contract, and unconfigured zero chain_id MUST revert!
        expect_throws_chk([&]() {
            paradice::snark::verify_eval_device_sig_v3_or_v2(cid_b, self_a, 11ULL, 22ULL, 1U, 741U, proof_hash, sig_v3, dev_pk);
        }, "ZK-LOW-02: cross-chain V3 eval sig must revert");
        expect_throws_chk([&]() {
            paradice::snark::verify_eval_device_sig_v3_or_v2(cid_a, self_b, 11ULL, 22ULL, 1U, 741U, proof_hash, sig_v3, dev_pk);
        }, "ZK-LOW-02: cross-contract V3 eval sig must revert");
        expect_throws_chk([&]() {
            paradice::snark::verify_eval_device_sig_v3_or_v2(eosio::checksum256{}, self_a, 11ULL, 22ULL, 1U, 741U, proof_hash, sig_v3, dev_pk);
        }, "ZK-LOW-02: zero cfg_chain_id must revert");
    }

    // 3. [PARA-LOW-01] `slashfault` -> `resolvedisp` idempotency & non-duplicate dispute accounting
    eosio::test_env::set_allow_synthetic_sig_recovery(true);
    {
        const eosio::name self  = "para.s1id"_n;
        const eosio::name tok   = "eosio.token"_n;
        const eosio::name admin = "spade.admin"_n;
        const eosio::name owner = "dev.s1own"_n;
        const eosio::name val1  = "val1.s1id"_n;
        const eosio::name val2  = "val2.s1id"_n;

        paradice::paradice_contract con(self, self);
        paradice::paradice_contract notify_spx(self, tok);
        eosio::test_env::clear_auth();
        eosio::test_env::clear_inline_dispatcher();
        eosio::test_env::clear_dispatched_actions();
        eosio::test_env::mock_now_sec() = 1840000000U;

        const eosio::checksum256 cid = eosio::sha256("SP8DE_S1_PARA_LOW01", 19U);
        eosio::test_env::set_auth(admin, true);
        con.initconfig(admin, tok, "quant.random"_n, "spade.migr"_n, "spade.treas"_n, cid,
                       make_mock_r1_pubkey(0x21U), make_mock_r1_pubkey(0x22U));

        paradice::devices_table devs(self, self.value);
        devs.emplace(self, [&](auto& r) {
            r.device_id     = 1ULL;
            r.owner_account = owner;
            r.device_pubkey = make_mock_r1_pubkey(0x71U);
            r.staked_spx    = 200000000LL; // 20,000.0000 SPX
            r.status        = 0U;
        });
        {
            paradice::config_singleton cfg_tbl(self, self.value);
            auto cfg = cfg_tbl.get();
            cfg.next_device_id = 2ULL;
            cfg_tbl.set(cfg, self);
        }

        eosio::test_env::set_auth(val1, true);
        con.regvalidator(val1);
        notify_spx.on_spx_transfer(val1, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "val_stake");

        eosio::test_env::set_auth(val2, true);
        con.regvalidator(val2);
        notify_spx.on_spx_transfer(val2, self, eosio::asset(500000000LL, paradice::SPX_SYMBOL), "val_stake");

        const auto ev1 = eosio::sha256("s1_fault_evidence_1", 19U);
        const auto ev2 = eosio::sha256("s1_fault_evidence_2", 19U);
        const uint8_t dtype = static_cast<uint8_t>(paradice::dispute_type_enum::DISPUTE_BAD_ZK_PROOF);

        eosio::test_env::set_auth(val1, true);
        con.slashfault(val1, dtype, 1ULL, 7ULL, 9ULL, ev1, std::vector<uint8_t>(32U, 0xBBU));
        const uint64_t next_id_after_submit = paradice::config_singleton(self, self.value).get().next_dispute_id;
        const uint64_t disp_id = next_id_after_submit - 1ULL;

        // Duplicate fault tuple (same device, table, hand, dispute_type) MUST revert even with distinct evidence_hash!
        eosio::test_env::set_auth(val2, true);
        expect_throws_chk([&]() {
            con.slashfault(val2, dtype, 1ULL, 7ULL, 9ULL, ev2, std::vector<uint8_t>(32U, 0xCCU));
        }, "PARA-LOW-01: duplicate pending fault tuple must revert");

        // Duplicate evidence_hash on a different hand_id MUST also revert!
        expect_throws_chk([&]() {
            con.slashfault(val2, dtype, 1ULL, 7ULL, 10ULL, ev1, std::vector<uint8_t>(32U, 0xCCU));
        }, "PARA-LOW-01: duplicate evidence_hash must revert");

        // Uphold slash via `resolvedisp(true)`: MUST update `disputes[disp_id]` IN-PLACE (zero duplicate dispute row!)
        eosio::test_env::set_auth(admin, true);
        con.resolvedisp(admin, disp_id, true, eosio::sha256("admin_uphold_s1", 15U));

        paradice::disputes_table disps(self, self.value);
        paradice::ml_validators_table vals(self, self.value);
        eosio::check(paradice::config_singleton(self, self.value).get().next_dispute_id == next_id_after_submit,
                     "PARA-LOW-01: resolvedisp(true) must update existing dispute row in-place without allocating duplicate row");
        eosio::check(disps.get(disp_id).status == static_cast<uint8_t>(paradice::dispute_status::VERIFIED_SLASHED) &&
                     disps.get(disp_id).slashed_total_spx == 50000000LL &&
                     devs.get(1ULL).staked_spx == 150000000LL &&
                     vals.get(val1.value).locked_bounty_bond_spx == 0LL,
                     "PARA-LOW-01: resolvedisp(true) must slash accused device once (5,000 SPX) and release challenger bond");

        // Re-running `resolvedisp` or re-submitting `slashfault` on the already-slashed fault MUST revert!
        expect_throws_chk([&]() {
            con.resolvedisp(admin, disp_id, true, eosio::sha256("admin_uphold_again", 18U));
        }, "PARA-LOW-01: double resolvedisp on same dispute_id must revert");
        eosio::test_env::set_auth(val2, true);
        expect_throws_chk([&]() {
            con.slashfault(val2, dtype, 1ULL, 7ULL, 9ULL, ev2, std::vector<uint8_t>(32U, 0xDDU));
        }, "PARA-LOW-01: re-submitting slashfault on already-slashed fault must revert");
        eosio::check(devs.get(1ULL).staked_spx == 150000000LL,
                     "PARA-LOW-01: remaining device stake must never be double-penalized");
    }
}

void test_r1_on_spx_transfer_overflow_and_u128_guards() {
    const eosio::name self  = "para.r1ovf"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name lp    = "lp.r1ovf"_n;
    const eosio::name botc  = "botc.r1ovf"_n;
    const eosio::name back  = "back.r1ovf"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify_spx(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::mock_now_sec() = 1850000000U;
    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, tok, "quant.random"_n, "spade.migr"_n, "spade.treas"_n,
                   eosio::sha256("SP8DE_R1OVF_CHAIN", 17U),
                   make_mock_r1_pubkey(0x21U), make_mock_r1_pubkey(0x22U));

    // 1. `lp_deposit` total_spx overflow guard (INT64_MAX ceiling)
    const int64_t half_max = 4600000000000000000LL;
    notify_spx.on_spx_transfer(lp, self, eosio::asset(half_max, paradice::SPX_SYMBOL), "lp_deposit:dice.lp");
    notify_spx.on_spx_transfer(lp, self, eosio::asset(half_max, paradice::SPX_SYMBOL), "lp_deposit:dice.lp");
    expect_throws_chk([&]() {
        notify_spx.on_spx_transfer(lp, self, eosio::asset(100000000000000000LL, paradice::SPX_SYMBOL), "lp_deposit:dice.lp");
    }, "R1: lp_deposit exceeding INT64_MAX must revert cleanly without overflow");

    // 2. `vault_bond` overflow guard & `vault_back` exact __uint128_t widening when sum > INT64_MAX
    paradice::devices_table devs(self, self.value);
    devs.emplace(self, [&](auto& r) {
        r.device_id     = 1ULL;
        r.owner_account = botc;
        r.device_pubkey = make_mock_r1_pubkey(0x23U);
        r.staked_spx    = 100000000LL;
        r.status        = 0U;
    });
    devs.emplace(self, [&](auto& r) {
        r.device_id     = 2ULL;
        r.owner_account = botc;
        r.device_pubkey = make_mock_r1_pubkey(0x24U);
        r.staked_spx    = 100000000LL;
        r.status        = 0U;
    });
    eosio::test_env::set_auth(botc, true);
    con.createvault(botc, 1ULL, 7000U, false, eosio::checksum256{});
    notify_spx.on_spx_transfer(botc, self, eosio::asset(half_max, paradice::SPX_SYMBOL), "vault_bond:1");
    notify_spx.on_spx_transfer(botc, self, eosio::asset(half_max, paradice::SPX_SYMBOL), "vault_bond:1");
    expect_throws_chk([&]() {
        notify_spx.on_spx_transfer(botc, self, eosio::asset(100000000000000000LL, paradice::SPX_SYMBOL), "vault_bond:1");
    }, "R1: vault_bond exceeding INT64_MAX must revert cleanly");

    con.createvault(botc, 2ULL, 7000U, false, eosio::checksum256{}); // vault_id = 2
    notify_spx.on_spx_transfer(botc, self, eosio::asset(1000000000000000000LL, paradice::SPX_SYMBOL), "vault_bond:2");
    notify_spx.on_spx_transfer(back, self, eosio::asset(4600000000000000000LL, paradice::SPX_SYMBOL), "vault_back:2");
    expect_throws_chk([&]() {
        notify_spx.on_spx_transfer(back, self, eosio::asset(4600000000000000000LL, paradice::SPX_SYMBOL), "vault_back:2");
    }, "R1: vault_back must use exact __uint128_t widening so sum > INT64_MAX never wraps 15% ratio");
}

} // namespace

static int g_test_failures = 0;
static int g_test_count    = 0;
#define PARADICE_RUN_TEST(fn) do { \
    ++g_test_count; \
    try { fn(); std::cout << "[PASS] " #fn "\n"; } \
    catch (const std::exception& e_) { ++g_test_failures; std::cout << "[FAIL] " #fn ": " << e_.what() << "\n"; } \
    catch (...) { ++g_test_failures; std::cout << "[FAIL] " #fn ": unknown exception\n"; } \
    eosio::test_env::clear_inline_dispatcher(); \
} while (0)

void test_m1_paradice_spax_migratesym_and_auto_refill() {
    const eosio::name self  = "para.m1spax"_n;
    const eosio::name tok   = "eosio.token"_n;
    const eosio::name qrand = "qrandom.para"_n;
    const eosio::name admin = "spade.admin"_n;
    const eosio::name lp    = "lp.m1spax"_n;

    paradice::paradice_contract con(self, self);
    paradice::paradice_contract notify_spx(self, tok);
    eosio::test_env::clear_auth();
    eosio::test_env::clear_dispatched_actions();
    eosio::test_env::mock_now_sec() = 1860000000U;
    eosio::test_env::set_auth(admin, true);
    con.initconfig(admin, tok, qrand, "spade.migr"_n, "spade.treas"_n,
                   eosio::sha256("SP8DE_M1_PARA", 13U),
                   make_mock_r1_pubkey(0x31U), make_mock_r1_pubkey(0x32U));

    con.migratesym(admin);
    {
        paradice::symcfg2_singleton sc(self, self.value);
        const auto v = sc.get();
        eosio::check(v.migrated_to_spax && v.active_core_symbol == paradice::SPAX_SYMBOL &&
                     v.active_utility_symbol == paradice::QRC_SYMBOL, "[M1] paradice symcfg2 migrated");
    }

    notify_spx.on_spx_transfer(lp, self, eosio::asset(100000000LL, paradice::SPAX_SYMBOL), "lp_deposit:dice.lp");
    con.setautorefil(admin, true, 5ULL, 500000LL);
    eosio::test_env::set_auth(lp, true);
    con.reqlpwithdr(lp, "dice.lp"_n, 10000000ULL);
    const uint64_t req_id = paradice::config_singleton(self, self.value).get().next_withdraw_req_id - 1ULL;
    eosio::test_env::mock_now_sec() += 86405U;
    eosio::test_env::clear_dispatched_actions();
    con.claimlpwd(lp, "dice.lp"_n, req_id);
    {
        const auto& acts = eosio::test_env::dispatched_actions();
        eosio::check(acts.size() == 1U && acts[0U].account == tok && acts[0U].act_name == "transfer"_n,
                     "[M1] claimlpwd emits SPAX transfer");
        const auto args = eosio::unpack<std::tuple<eosio::name, eosio::name, eosio::asset, std::string>>(acts[0U].packed_args);
        eosio::check(std::get<2>(args).symbol == paradice::SPAX_SYMBOL, "[M1] claimlpwd uses 4,SPAX after migratesym");
    }

    // HIGH-03: Verify refill_reserve memo credits companion refillresv singleton without touching LP pools
    notify_spx.on_spx_transfer(admin, self, eosio::asset(500000LL, paradice::SPAX_SYMBOL), "refill_reserve");
    {
        paradice::refillresv_singleton r_tbl(self, self.value);
        eosio::check(r_tbl.get().accrued_rake_spx == 500000LL, "[HIGH-03] refill_reserve must credit accrued_rake_spx");
    }
}

int main(int argc, char** argv) {
    if (argc >= 3 && std::string(argv[1]) == "--cli") {
        return run_cli(std::string(argv[2]));
    }

    PARADICE_RUN_TEST(test_side_pot_conservation_and_colosseum_split);
    PARADICE_RUN_TEST(test_quarter_kelly_and_15bps_dice_levy_bounds);
    PARADICE_RUN_TEST(test_anti_throw_and_50_30_20_conservation);
    PARADICE_RUN_TEST(test_sha512_elligator_pedersen_and_card_parity);
    PARADICE_RUN_TEST(test_ristretto_dleq_and_hardened_266b_step);
    PARADICE_RUN_TEST(test_eval_snark_v2_aos_ring_real_and_forged_rejection);
    PARADICE_RUN_TEST(test_feldman_vss_and_hbbi_low_s_p256);
    PARADICE_RUN_TEST(test_paradice_showdown_pot_theft_and_revealtvhand);
    PARADICE_RUN_TEST(test_ticket_commit_vs_vss_grinding_and_qrandom_real_ristretto);
    PARADICE_RUN_TEST(test_resolvedice_all_7_games);
    PARADICE_RUN_TEST(test_plo4_plo5_pot_limit_max_raise_and_allin_clamp);
    PARADICE_RUN_TEST(test_short_deck_36card_evaluator_invariants);
    PARADICE_RUN_TEST(test_plo4_plo5_short_deck_showdown_and_revealtvhand);
    PARADICE_RUN_TEST(test_real_p256_ecdsa_slashequiv_217b_non_encumbering_50_30_20);
    PARADICE_RUN_TEST(test_sc_med_03_real_p256_cert_and_ticket_domain_separation);
    PARADICE_RUN_TEST(test_vault_single_application_pnl_and_solvency);
    PARADICE_RUN_TEST(test_collectdebt_partial_and_full_fifo_no_inversion);
    PARADICE_RUN_TEST(test_5a2_sc_crit_01_p2p_matching_anti_throw_and_zero_overpay);
    PARADICE_RUN_TEST(test_5a2_sc_crit_04_05_starthand_rekeyslots_dleq_challenges_and_abortstalled);
    PARADICE_RUN_TEST(test_5a2_sc_crit_07_spin_and_go_sweep_payout_rake_skip_and_abort);
    PARADICE_RUN_TEST(test_5a2_sc_crit_07_spin_lifecycle_and_fold_restore);
    PARADICE_RUN_TEST(test_5a2_sc_high_03_05_07_abortdice_claimtvto_and_vaultjoin);
    PARADICE_RUN_TEST(test_5a2_sc_med_05_claimtimeout_uncontested_pot_and_v4_tv);
    PARADICE_RUN_TEST(test_5a2_iter3_spin_prespin_reqlpwithdr_claimlpwd_blocked);
    PARADICE_RUN_TEST(test_5a2_iter4_spin_short_stack_and_fault_unwind);
    PARADICE_RUN_TEST(test_5a2_iter4_betamm_zero_crossing_no_seq_leak);
    PARADICE_RUN_TEST(test_5a2_iter5_spin_adversarial_fault_and_concurrent_reserve);
    PARADICE_RUN_TEST(test_5a2_iter6_spin_post_draw_abortstalled_and_chalshuffle);
    PARADICE_RUN_TEST(test_5a2_iter7_showdown_abortstalled_after_zero_commit_folds);
    PARADICE_RUN_TEST(test_5a2_iter8_showdown_complete_and_claimtimeout_fold_scalars);
    PARADICE_RUN_TEST(test_5a2_iter9_partial_fold_slots_rejected);
    PARADICE_RUN_TEST(test_5a3_sc_crit_03b_and_sc_high_04_paradice);
    PARADICE_RUN_TEST(test_5a4_sc_med_01_02_04_paradice_hardening);
    PARADICE_RUN_TEST(test_5a4_iter2_prune_and_secondary_indices);
    PARADICE_RUN_TEST(test_c01_full_spzk_shuf_v2_offset_rekey_and_showdown);
    PARADICE_RUN_TEST(test_r2_authsession_1tap_buyin_spade_play_and_adversarial_isolation);
    PARADICE_RUN_TEST(test_c05_spin_reject_limit_and_live_qrandom_buycred_integration);
    PARADICE_RUN_TEST(test_r2_zk01_02_03_04_hw03_mental_poker_and_device_pop_regressions);
    PARADICE_RUN_TEST(test_r2_para01_02_04_08_14_15_slashing_tv_v4_and_burn_regressions);
    PARADICE_RUN_TEST(test_r2_para03_06_09_10_11_12_markets_vaults_lp_and_jackpot_regressions);
    PARADICE_RUN_TEST(test_swarm_s1_zk_low_02_03_and_para_low_01);
    PARADICE_RUN_TEST(test_r1_on_spx_transfer_overflow_and_u128_guards);
    PARADICE_RUN_TEST(test_m1_paradice_spax_migratesym_and_auto_refill);
    if (g_test_failures != 0) {
        std::cout << "PARADICE_CPP17_TESTS_FAILED count=" << g_test_failures << " of " << g_test_count << "\n";
        return 1;
    }
    std::cout << "ALL_PARADICE_CPP17_CRYPTO_AND_SOLVENCY_TESTS_PASSED (" << g_test_count << " suites)\n";
    return 0;
}

