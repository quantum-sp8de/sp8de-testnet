// SPDX-License-Identifier: Apache-2.0
// SP8DE Paradice v2 — Real `SP8DE_EVAL_V2` AOS 1-of-m Ring Chaum-Pedersen DLEQ
// Zero-Knowledge Showdown Rank Verifier (`eval_snark_verifier.hpp`).
// Remediates ZK-02, ZK-04, ZK-05:
//   - Binds `(chain_id, contract_self, table_id, hand_id, seat_index, ...)` across both
//     `compute_eval_device_sig_digest` and `SP8DE_EVAL_V2` ring `transcript_prefix`.
//   - Enforces `expected_peer_count` completeness on `peer_shares_slot0` & `peer_shares_slot1`.
//   - Removes dead `compute_hole_ciphertext_aggregates` field inversions.
// Pure integer arithmetic; ZERO floating-point operations.

#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>

#include <paradice/ristretto255_dleq.hpp>
#include <sp8depoker/hand_eval.hpp>

namespace paradice::snark {

static constexpr char TAG_EVAL_V2[]           = "SP8DE_EVAL_V2";      // 13 bytes (legacy V2 hardware device_sig tag)
static constexpr char TAG_EVAL_V3[]           = "SP8DE_EVAL_V3";      // 13 bytes (preferred V3 chain+contract-bound device_sig tag)
static constexpr char TAG_EVAL_SNARK[]        = "SP8DE_EVAL_SNARK2";  // 17 bytes
static constexpr char EVAL_V2_PROOF_MAGIC[14] = {
    'S', 'P', '8', 'D', 'E', '_', 'E', 'V', 'A', 'L', '_', 'V', '2', '\0'
};
static constexpr size_t EVAL_V2_HEADER_BYTES  = 20U; // 14B magic + 2B score + 4B m

struct peer_decrypt_share_input {
    uint8_t              seat_index       = 0U;
    uint8_t              card_slot        = 0U;
    std::vector<uint8_t> share_point_32b  = {};
    std::vector<uint8_t> slot_pubkey_32b  = {};
    std::vector<uint8_t> dleq_proof_96b   = {};
};

inline void write_le16_eval(uint8_t* dst, uint16_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
}

inline void write_le32_eval(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

inline void write_le64_eval(uint8_t* dst, uint64_t v) noexcept {
    for (size_t i = 0U; i < 8U; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (8U * i)) & 0xFFULL);
    }
}

inline uint16_t read_le16_eval(const uint8_t* src) noexcept {
    return static_cast<uint16_t>(src[0]) |
           static_cast<uint16_t>(static_cast<uint16_t>(src[1]) << 8U);
}

inline uint32_t read_le32_eval(const uint8_t* src) noexcept {
    return static_cast<uint32_t>(src[0]) |
           (static_cast<uint32_t>(src[1]) << 8U) |
           (static_cast<uint32_t>(src[2]) << 16U) |
           (static_cast<uint32_t>(src[3]) << 24U);
}

// Chain- and contract-bound hardware signature digest (`ZK-04`):
// sha256("SP8DE_EVAL_V2" (13B) || chain_id (32B) || LE64(contract_self) (8B) ||
//        LE64(table_id) (8B) || LE64(hand_id) (8B) || uint8(seat_index) (1B) ||
//        LE16(zk_eval_score) (2B) || eval_proof_hash (32B)) = 104B
inline eosio::checksum256 compute_eval_device_sig_digest(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    uint64_t                  table_id,
    uint64_t                  hand_id,
    uint8_t                   seat_index,
    uint16_t                  zk_eval_score,
    const eosio::checksum256& eval_proof_hash
) {
    uint8_t buf[13U + 32U + 8U + 8U + 8U + 1U + 2U + 32U] = {0U};
    static_assert(sizeof(buf) == 104U, "SP8DE_EVAL_V2 device_sig preimage must be 104 bytes");
    const auto cid = chain_id.extract_as_byte_array();
    const auto ph  = eval_proof_hash.extract_as_byte_array();
    std::memcpy(buf + 0U,  TAG_EVAL_V2, 13U);
    std::memcpy(buf + 13U, cid.data(),  32U);
    write_le64_eval(buf + 45U, contract_self.value);
    write_le64_eval(buf + 53U, table_id);
    write_le64_eval(buf + 61U, hand_id);
    buf[69U] = seat_index;
    write_le16_eval(buf + 70U, zk_eval_score);
    std::memcpy(buf + 72U, ph.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Preferred V3 domain-separated hardware signature digest (`ZK-LOW-02`):
// Binds non-zero `chain_id` + `contract_self` under distinct `"SP8DE_EVAL_V3"` tag while preserving V2 wire compatibility:
// sha256("SP8DE_EVAL_V3" (13B) || chain_id (32B) || LE64(contract_self) (8B) ||
//        LE64(table_id) (8B) || LE64(hand_id) (8B) || uint8(seat_index) (1B) ||
//        LE16(zk_eval_score) (2B) || eval_proof_hash (32B)) = 104B
inline eosio::checksum256 compute_eval_device_sig_digest_v3(
    const eosio::checksum256& chain_id,
    eosio::name               contract_self,
    uint64_t                  table_id,
    uint64_t                  hand_id,
    uint8_t                   seat_index,
    uint16_t                  zk_eval_score,
    const eosio::checksum256& eval_proof_hash
) {
    uint8_t buf[13U + 32U + 8U + 8U + 8U + 1U + 2U + 32U] = {0U};
    static_assert(sizeof(buf) == 104U, "SP8DE_EVAL_V3 device_sig preimage must be 104 bytes");
    const auto cid = chain_id.extract_as_byte_array();
    const auto ph  = eval_proof_hash.extract_as_byte_array();
    std::memcpy(buf + 0U,  TAG_EVAL_V3, 13U);
    std::memcpy(buf + 13U, cid.data(),  32U);
    write_le64_eval(buf + 45U, contract_self.value);
    write_le64_eval(buf + 53U, table_id);
    write_le64_eval(buf + 61U, hand_id);
    buf[69U] = seat_index;
    write_le16_eval(buf + 70U, zk_eval_score);
    std::memcpy(buf + 72U, ph.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Accepts preferred `SP8DE_EVAL_V3` OR legacy `SP8DE_EVAL_V2` when bound to non-zero on-chain `cfg_chain_id` (`ZK-LOW-02`).
inline void verify_eval_device_sig_v3_or_v2(
    const eosio::checksum256& cfg_chain_id,
    eosio::name               contract_self,
    uint64_t                  table_id,
    uint64_t                  hand_id,
    uint8_t                   seat_index,
    uint16_t                  zk_eval_score,
    const eosio::checksum256& eval_proof_hash,
    const eosio::signature&   device_sig,
    const eosio::public_key&  expected_device_pubkey
) {
    eosio::check(cfg_chain_id != eosio::checksum256{}, "cfg.chain_id must be configured for eval device_sig verification");
    eosio::check(contract_self.value != 0ULL, "contract_self must be non-empty for eval device_sig verification");
    ristretto::validate_low_s_r1_envelope(device_sig, expected_device_pubkey);

    const eosio::checksum256 dig_v3 = compute_eval_device_sig_digest_v3(
        cfg_chain_id, contract_self, table_id, hand_id, seat_index, zk_eval_score, eval_proof_hash
    );
    if (eosio::recover_key(dig_v3, device_sig) == expected_device_pubkey) {
        return;
    }

    const eosio::checksum256 dig_v2 = compute_eval_device_sig_digest(
        cfg_chain_id, contract_self, table_id, hand_id, seat_index, zk_eval_score, eval_proof_hash
    );
    eosio::assert_recover_key(dig_v2, device_sig, expected_device_pubkey);
}

// Public input binding digest over `(chain_id, contract_self, table_id, hand_id, seat_index, ...)`
inline eosio::checksum256 compute_eval_public_inputs_digest(
    const eosio::checksum256&   chain_id,
    eosio::name                 contract_self,
    uint64_t                    table_id,
    uint64_t                    hand_id,
    uint8_t                     seat_index,
    const std::vector<uint8_t>& hole_slots,
    const eosio::checksum256&   deck_root,
    const eosio::checksum256&   slotpks_root,
    const eosio::checksum256&   hole_commit_hash,
    const std::vector<uint8_t>& board_cards,
    uint16_t                    best_rank
) {
    std::vector<uint8_t> buf;
    buf.resize(17U + 32U + 8U + 8U + 8U + 1U + 1U + hole_slots.size() + 32U + 32U + 32U + 1U + board_cards.size() + 2U);
    size_t off = 0U;
    const auto cid = chain_id.extract_as_byte_array();
    std::memcpy(buf.data() + off, TAG_EVAL_SNARK, 17U);    off += 17U;
    std::memcpy(buf.data() + off, cid.data(), 32U);        off += 32U;
    write_le64_eval(buf.data() + off, contract_self.value); off += 8U;
    write_le64_eval(buf.data() + off, table_id);           off += 8U;
    write_le64_eval(buf.data() + off, hand_id);            off += 8U;
    buf[off++] = seat_index;
    buf[off++] = static_cast<uint8_t>(hole_slots.size());
    if (!hole_slots.empty()) {
        std::memcpy(buf.data() + off, hole_slots.data(), hole_slots.size());
        off += hole_slots.size();
    }
    const auto dr = deck_root.extract_as_byte_array();
    const auto sr = slotpks_root.extract_as_byte_array();
    const auto hc = hole_commit_hash.extract_as_byte_array();
    std::memcpy(buf.data() + off, dr.data(), 32U); off += 32U;
    std::memcpy(buf.data() + off, sr.data(), 32U); off += 32U;
    std::memcpy(buf.data() + off, hc.data(), 32U); off += 32U;
    buf[off++] = static_cast<uint8_t>(board_cards.size());
    if (!board_cards.empty()) {
        std::memcpy(buf.data() + off, board_cards.data(), board_cards.size());
        off += board_cards.size();
    }
    write_le16_eval(buf.data() + off, best_rank);
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

inline std::vector<std::pair<uint8_t, uint8_t>> enumerate_candidate_nlhe_pairs_for_score(
    const std::vector<uint8_t>& board_cards,
    uint16_t                    target_score
) {
    std::vector<std::pair<uint8_t, uint8_t>> candidates;
    if (board_cards.size() != 5U || target_score < 1U || target_score > 7462U) {
        return candidates;
    }

    uint64_t board_mask = 0ULL;
    for (uint8_t c : board_cards) {
        if (c >= 52U) {
            return candidates;
        }
        const uint64_t bit = 1ULL << c;
        if ((board_mask & bit) != 0ULL) {
            return candidates;
        }
        board_mask |= bit;
    }

    uint8_t rem[47] = {0U};
    size_t rem_n = 0U;
    for (uint8_t c = 0U; c < 52U; ++c) {
        if ((board_mask & (1ULL << c)) == 0ULL) {
            rem[rem_n++] = c;
        }
    }
    if (rem_n != 47U) {
        return candidates;
    }

    for (size_t i = 0U; i < 47U; ++i) {
        for (size_t j = i + 1U; j < 47U; ++j) {
            const uint8_t c0 = rem[i];
            const uint8_t c1 = rem[j];
            const std::array<uint8_t, 7> cards7 = {
                c0, c1,
                board_cards[0U], board_cards[1U], board_cards[2U],
                board_cards[3U], board_cards[4U]
            };
            const uint16_t sc = sp8depoker::eval::eval_7cards(cards7).score;
            if (sc == target_score) {
                candidates.emplace_back(c0, c1);
                candidates.emplace_back(c1, c0);
            }
        }
    }

    std::sort(candidates.begin(), candidates.end());
    return candidates;
}

// Deterministic on-chain `SP8DE_EVAL_V2` AOS 1-of-m Ring Chaum-Pedersen DLEQ Verifier (`ZK-02`, `ZK-04`).
inline bool verify_eval_snark_v2(
    const eosio::checksum256&                chain_id,
    eosio::name                              contract_self,
    uint64_t                                 table_id,
    uint64_t                                 hand_id,
    uint8_t                                  seat_index,
    size_t                                   expected_peer_count,
    const std::vector<uint8_t>&              hole_slots,
    const std::vector<std::vector<uint8_t>>& encrypted_cards,
    const std::vector<std::vector<uint8_t>>& hole_slot_pubkeys,
    const std::vector<std::vector<uint8_t>>& peer_shares_slot0,
    const std::vector<std::vector<uint8_t>>& peer_shares_slot1,
    const eosio::checksum256&                hole_commit_hash,
    const std::vector<uint8_t>&              board_cards,
    uint16_t                                 zk_eval_score,
    const eosio::checksum256&                eval_proof_hash,
    const std::vector<uint8_t>&              eval_snark_proof
) {
    if (zk_eval_score < 1U || zk_eval_score > 7462U) {
        return false;
    }
    if (expected_peer_count == 0U || expected_peer_count > 8U) {
        return false;
    }
    if (peer_shares_slot0.size() != expected_peer_count || peer_shares_slot1.size() != expected_peer_count) {
        return false;
    }
    if (hole_slots.size() != 2U || hole_slot_pubkeys.size() != 2U || board_cards.size() != 5U) {
        return false;
    }
    const uint8_t s0 = hole_slots[0U];
    const uint8_t s1 = hole_slots[1U];
    if (s0 == s1 || s0 >= encrypted_cards.size() || s1 >= encrypted_cards.size()) {
        return false;
    }
    if (encrypted_cards[s0].size() != 64U || encrypted_cards[s1].size() != 64U) {
        return false;
    }
    if (hole_slot_pubkeys[0U].size() != 32U || hole_slot_pubkeys[1U].size() != 32U) {
        return false;
    }
    if (eval_snark_proof.size() < EVAL_V2_HEADER_BYTES + 32U) {
        return false;
    }

    // 1. Verify exact SHA-256 commitment and 14B `"SP8DE_EVAL_V2\x00"` header
    const eosio::checksum256 actual_proof_hash = eosio::sha256(
        reinterpret_cast<const char*>(eval_snark_proof.data()),
        static_cast<uint32_t>(eval_snark_proof.size())
    );
    if (actual_proof_hash != eval_proof_hash) {
        return false;
    }
    if (std::memcmp(eval_snark_proof.data(), EVAL_V2_PROOF_MAGIC, 14U) != 0) {
        return false;
    }

    const uint16_t score_in_prf = read_le16_eval(eval_snark_proof.data() + 14U);
    const uint32_t m_in_prf     = read_le32_eval(eval_snark_proof.data() + 16U);
    if (score_in_prf != zk_eval_score || m_in_prf == 0U || m_in_prf > 4096U) {
        return false;
    }

    // 2. Enumerate exact NLHE ordered candidate pairs `(c0, c1)` achieving `zk_eval_score`
    const auto candidates = enumerate_candidate_nlhe_pairs_for_score(board_cards, zk_eval_score);
    if (candidates.size() != static_cast<size_t>(m_in_prf)) {
        return false;
    }
    {
        const std::array<uint8_t, 7> sample7 = {
            candidates[0U].first, candidates[0U].second,
            board_cards[0U], board_cards[1U], board_cards[2U],
            board_cards[3U], board_cards[4U]
        };
        if (sp8depoker::eval::eval_7cards_full(sample7).score != zk_eval_score) {
            return false;
        }
    }

    const size_t expected_len = EVAL_V2_HEADER_BYTES + 32U + static_cast<size_t>(m_in_prf) * 64U;
    if (eval_snark_proof.size() != expected_len) {
        return false;
    }

    // 3. Decode retained hole-slot pubkeys, ElGamal ciphertexts, and subtract peer shares
    ristretto::ristretto_point pk0{}, pk1{};
    ristretto::ristretto_point c1_pt0{}, c2_pt0{}, c1_pt1{}, c2_pt1{};
    if (!ristretto::ristretto255_decode_non_identity(hole_slot_pubkeys[0U].data(), pk0) ||
        !ristretto::ristretto255_decode_non_identity(hole_slot_pubkeys[1U].data(), pk1) ||
        !ristretto::ristretto255_decode_non_identity(encrypted_cards[s0].data(), c1_pt0) ||
        !ristretto::ristretto255_decode_non_identity(encrypted_cards[s0].data() + 32U, c2_pt0) ||
        !ristretto::ristretto255_decode_non_identity(encrypted_cards[s1].data(), c1_pt1) ||
        !ristretto::ristretto255_decode_non_identity(encrypted_cards[s1].data() + 32U, c2_pt1)) {
        return false;
    }

    ristretto::ristretto_point r2_pt0 = c2_pt0;
    for (const auto& sh : peer_shares_slot0) {
        if (sh.size() != 32U) {
            return false;
        }
        ristretto::ristretto_point sh_pt{};
        if (!ristretto::ristretto255_decode_non_identity(sh.data(), sh_pt)) {
            return false;
        }
        r2_pt0 = ristretto::point_sub(r2_pt0, sh_pt);
    }

    ristretto::ristretto_point r2_pt1 = c2_pt1;
    for (const auto& sh : peer_shares_slot1) {
        if (sh.size() != 32U) {
            return false;
        }
        ristretto::ristretto_point sh_pt{};
        if (!ristretto::ristretto255_decode_non_identity(sh.data(), sh_pt)) {
            return false;
        }
        r2_pt1 = ristretto::point_sub(r2_pt1, sh_pt);
    }

    // 4. Validate `c0_chal` (non-zero `< L`) and every `(z0_i, z1_i)` (`< L`)
    const uint8_t* c0_ptr = eval_snark_proof.data() + 20U;
    if (ristretto::is_all_zero_32b(c0_ptr) ||
        !ristretto::le32_strictly_less(c0_ptr, ristretto::L_RISTRETTO_LE.data())) {
        return false;
    }
    ristretto::bytes32 c0_chal{};
    std::memcpy(c0_chal.data(), c0_ptr, 32U);

    for (uint32_t idx = 0U; idx < m_in_prf; ++idx) {
        const uint8_t* z0_ptr = eval_snark_proof.data() + 52U + static_cast<size_t>(idx) * 64U;
        const uint8_t* z1_ptr = z0_ptr + 32U;
        if (!ristretto::le32_strictly_less(z0_ptr, ristretto::L_RISTRETTO_LE.data()) ||
            !ristretto::le32_strictly_less(z1_ptr, ristretto::L_RISTRETTO_LE.data())) {
            return false;
        }
    }

    // 5. Build exact 304-byte chain- & contract-bound `transcript_prefix` (`ZK-04`)
    const ristretto::bytes32 r2_pt0_bytes = ristretto::ristretto255_encode(r2_pt0);
    const ristretto::bytes32 r2_pt1_bytes = ristretto::ristretto255_encode(r2_pt1);
    const auto cid_bytes    = chain_id.extract_as_byte_array();
    const auto commit_bytes = hole_commit_hash.extract_as_byte_array();

    static constexpr size_t PREFIX_LEN = 14U + 32U + 8U + 8U + 8U + 1U + 1U + 1U + 2U + 5U + 7U * 32U; // 304B
    std::array<uint8_t, PREFIX_LEN + 4U + 128U> step_buf{};
    size_t off = 0U;
    std::memcpy(step_buf.data() + off, EVAL_V2_PROOF_MAGIC, 14U);          off += 14U;
    std::memcpy(step_buf.data() + off, cid_bytes.data(), 32U);             off += 32U;
    write_le64_eval(step_buf.data() + off, contract_self.value);           off += 8U;
    write_le64_eval(step_buf.data() + off, table_id);                      off += 8U;
    write_le64_eval(step_buf.data() + off, hand_id);                       off += 8U;
    step_buf[off++] = seat_index;
    step_buf[off++] = s0;
    step_buf[off++] = s1;
    write_le16_eval(step_buf.data() + off, zk_eval_score);                 off += 2U;
    std::memcpy(step_buf.data() + off, board_cards.data(), 5U);            off += 5U;
    std::memcpy(step_buf.data() + off, hole_slot_pubkeys[0U].data(), 32U); off += 32U;
    std::memcpy(step_buf.data() + off, hole_slot_pubkeys[1U].data(), 32U); off += 32U;
    std::memcpy(step_buf.data() + off, encrypted_cards[s0].data(), 32U);   off += 32U;
    std::memcpy(step_buf.data() + off, r2_pt0_bytes.data(), 32U);          off += 32U;
    std::memcpy(step_buf.data() + off, encrypted_cards[s1].data(), 32U);   off += 32U;
    std::memcpy(step_buf.data() + off, r2_pt1_bytes.data(), 32U);          off += 32U;
    std::memcpy(step_buf.data() + off, commit_bytes.data(), 32U);          off += 32U;

    std::array<ristretto::ristretto_point, 52> card_pts{};
    std::array<bool, 52> card_ready{};
    card_ready.fill(false);
    auto get_card_pt = [&](uint8_t cid) -> const ristretto::ristretto_point& {
        if (!card_ready[cid]) {
            card_pts[cid]   = ristretto::hash_card_to_ristretto255_point(cid);
            card_ready[cid] = true;
        }
        return card_pts[cid];
    };

    const ristretto::ristretto_point G = ristretto::basepoint();
    ristretto::bytes32 ch = c0_chal;
    for (uint32_t idx = 0U; idx < m_in_prf; ++idx) {
        const uint8_t cand_c0 = candidates[idx].first;
        const uint8_t cand_c1 = candidates[idx].second;
        const uint8_t* z0_le  = eval_snark_proof.data() + 52U + static_cast<size_t>(idx) * 64U;
        const uint8_t* z1_le  = z0_le + 32U;

        const ristretto::ristretto_point y0_cand = ristretto::point_sub(r2_pt0, get_card_pt(cand_c0));
        const ristretto::ristretto_point y1_cand = ristretto::point_sub(r2_pt1, get_card_pt(cand_c1));

        const ristretto::bytes32 a1_0 = ristretto::ristretto255_encode(
            ristretto::point_sub(ristretto::point_scalarmult(G, z0_le), ristretto::point_scalarmult(pk0, ch.data()))
        );
        const ristretto::bytes32 a2_0 = ristretto::ristretto255_encode(
            ristretto::point_sub(ristretto::point_scalarmult(c1_pt0, z0_le), ristretto::point_scalarmult(y0_cand, ch.data()))
        );
        const ristretto::bytes32 a1_1 = ristretto::ristretto255_encode(
            ristretto::point_sub(ristretto::point_scalarmult(G, z1_le), ristretto::point_scalarmult(pk1, ch.data()))
        );
        const ristretto::bytes32 a2_1 = ristretto::ristretto255_encode(
            ristretto::point_sub(ristretto::point_scalarmult(c1_pt1, z1_le), ristretto::point_scalarmult(y1_cand, ch.data()))
        );

        write_le32_eval(step_buf.data() + PREFIX_LEN, idx);
        std::memcpy(step_buf.data() + PREFIX_LEN + 4U + 0U,  a1_0.data(), 32U);
        std::memcpy(step_buf.data() + PREFIX_LEN + 4U + 32U, a2_0.data(), 32U);
        std::memcpy(step_buf.data() + PREFIX_LEN + 4U + 64U, a1_1.data(), 32U);
        std::memcpy(step_buf.data() + PREFIX_LEN + 4U + 96U, a2_1.data(), 32U);

        ch = ristretto::hash_to_scalar("SP8DE_EVAL_V2_RING", 18U, step_buf.data(), step_buf.size(), true);
    }

    return ch == c0_chal;
}

inline bool verify_eval_snark_v2_with_peer_dleq(
    const eosio::checksum256&                    chain_id,
    eosio::name                                  contract_self,
    uint64_t                                     table_id,
    uint64_t                                     hand_id,
    uint8_t                                      seat_index,
    size_t                                       expected_peer_count,
    const std::vector<uint8_t>&                  hole_slots,
    const std::vector<std::vector<uint8_t>>&     encrypted_cards,
    const std::vector<std::vector<uint8_t>>&     hole_slot_pubkeys,
    const std::vector<peer_decrypt_share_input>& peer_shares_slot0_in,
    const std::vector<peer_decrypt_share_input>& peer_shares_slot1_in,
    const eosio::checksum256&                    hole_commit_hash,
    const std::vector<uint8_t>&                  board_cards,
    uint16_t                                     zk_eval_score,
    const eosio::checksum256&                    eval_proof_hash,
    const std::vector<uint8_t>&                  eval_snark_proof
) {
    if (hole_slots.size() != 2U || expected_peer_count == 0U || expected_peer_count > 8U) {
        return false;
    }
    if (peer_shares_slot0_in.size() != expected_peer_count ||
        peer_shares_slot1_in.size() != expected_peer_count) {
        return false;
    }
    const uint8_t s0 = hole_slots[0U];
    const uint8_t s1 = hole_slots[1U];
    if (s0 >= encrypted_cards.size() || s1 >= encrypted_cards.size() ||
        encrypted_cards[s0].size() != 64U || encrypted_cards[s1].size() != 64U) {
        return false;
    }

    auto verify_peer_list = [&](
        uint8_t                                      slot,
        const std::vector<peer_decrypt_share_input>& in_list,
        std::vector<std::vector<uint8_t>>&           out_points
    ) -> bool {
        out_points.clear();
        out_points.reserve(in_list.size());
        std::vector<uint8_t> seen;
        for (const auto& item : in_list) {
            if (item.card_slot != slot || item.seat_index == seat_index ||
                item.share_point_32b.size() != 32U || item.slot_pubkey_32b.size() != 32U) {
                return false;
            }
            if (std::find(seen.begin(), seen.end(), item.seat_index) != seen.end()) {
                return false;
            }
            if (!ristretto::verify_decshare_dleq_96b(
                    chain_id,
                    contract_self,
                    table_id,
                    hand_id,
                    item.seat_index,
                    slot,
                    item.slot_pubkey_32b.data(),
                    encrypted_cards[slot].data(),
                    item.share_point_32b.data(),
                    item.dleq_proof_96b)) {
                return false;
            }
            seen.push_back(item.seat_index);
            out_points.push_back(item.share_point_32b);
        }
        return true;
    };

    std::vector<std::vector<uint8_t>> pts0, pts1;
    if (!verify_peer_list(s0, peer_shares_slot0_in, pts0) ||
        !verify_peer_list(s1, peer_shares_slot1_in, pts1)) {
        return false;
    }

    return verify_eval_snark_v2(
        chain_id, contract_self, table_id, hand_id, seat_index, expected_peer_count,
        hole_slots, encrypted_cards, hole_slot_pubkeys, pts0, pts1,
        hole_commit_hash, board_cards, zk_eval_score,
        eval_proof_hash, eval_snark_proof
    );
}

} // namespace paradice::snark
