// SPDX-License-Identifier: Apache-2.0
// SP8DE Paradice v2 (`paradice.app`) Antelope Savanna 1.0+ Smart Contract Implementation
// Implements `01_BACKEND_BLOCKCHAIN_ARCHITECTURE.md` across all 6 ecosystem actors,
// 13 core + 10 supporting tables, 12 canonical transfer memos, and 20 `ev*` events.
// Strictly integer arithmetic (`__uint128_t` / `int64_t`); zero non-integer math.

#include <paradice/paradice.hpp>

namespace paradice {

namespace {

eosio::time_point_sec now_sec() {
    return eosio::time_point_sec(eosio::current_time_point());
}

uint32_t current_block_num_approx() {
    // Savanna 500ms block cadence -> 2 blocks/sec monotonic slot index
    return static_cast<uint32_t>(eosio::current_time_point().time_since_epoch().count() / 500000LL);
}

void write_le16_raw(uint8_t* dst, uint16_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
}

void write_le32_raw(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

void write_le64_raw(uint8_t* dst, uint64_t v) noexcept {
    for (size_t i = 0U; i < 8U; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (8U * i)) & 0xFFULL);
    }
}

uint64_t read_le64_raw(const uint8_t* src) noexcept {
    uint64_t v = 0ULL;
    for (size_t i = 0U; i < 8U; ++i) {
        v |= static_cast<uint64_t>(src[i]) << (8U * i);
    }
    return v;
}

uint32_t read_le32_raw(const uint8_t* src) noexcept {
    return static_cast<uint32_t>(src[0]) |
           (static_cast<uint32_t>(src[1]) << 8U) |
           (static_cast<uint32_t>(src[2]) << 16U) |
           (static_cast<uint32_t>(src[3]) << 24U);
}

std::vector<std::string> split_memo_colon(const std::string& memo) {
    std::vector<std::string> parts;
    size_t start = 0U;
    while (start <= memo.size()) {
        const size_t pos = memo.find(':', start);
        if (pos == std::string::npos) {
            parts.push_back(memo.substr(start));
            break;
        }
        parts.push_back(memo.substr(start, pos - start));
        start = pos + 1U;
    }
    return parts;
}

uint64_t parse_u64_strict(const std::string& s, const char* err_msg) {
    eosio::check(!s.empty() && s.size() <= 20U, err_msg);
    uint64_t acc = 0ULL;
    for (char c : s) {
        eosio::check(c >= '0' && c <= '9', err_msg);
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        eosio::check(acc <= (UINT64_MAX - digit) / 10ULL, err_msg);
        acc = acc * 10ULL + digit;
    }
    return acc;
}

uint8_t hole_cards_per_seat_for_game(uint8_t game_type) {
    if (game_type == static_cast<uint8_t>(game_type_enum::GAME_POKER_PLO4)) return 4U;
    if (game_type == static_cast<uint8_t>(game_type_enum::GAME_POKER_PLO5)) return 5U;
    return 2U;
}

uint8_t deck_size_for_game(uint8_t game_type) {
    if (game_type == static_cast<uint8_t>(game_type_enum::GAME_POKER_SHORT_DECK)) return 36U;
    return 52U;
}

int binom_small_int(int n, int k) noexcept {
    if (n < k || k < 0) return 0;
    if (k == 0) return 1;
    if (k == 1) return n;
    if (k == 2) return (n * (n - 1)) / 2;
    if (k == 3) return (n * (n - 1) * (n - 2)) / 6;
    if (k == 4) return (n * (n - 1) * (n - 2) * (n - 3)) / 24;
    if (k == 5) return (n * (n - 1) * (n - 2) * (n - 3) * (n - 4)) / 120;
    return 0;
}

constexpr const char* short_deck_category_name(uint8_t category) noexcept {
    switch (category) {
        case 0U: return "HIGH_CARD";
        case 1U: return "ONE_PAIR";
        case 2U: return "TWO_PAIR";
        case 3U: return "THREE_OF_A_KIND";
        case 4U: return "STRAIGHT";
        case 5U: return "FULL_HOUSE";
        case 6U: return "FLUSH";
        case 7U: return "FOUR_OF_A_KIND";
        case 8U: return "STRAIGHT_FLUSH";
        default: return "UNKNOWN";
    }
}

constexpr uint8_t short_deck_score_to_category(uint16_t sc) noexcept {
    if (sc <= 120U)  return 0U; // HIGH_CARD (1..120)
    if (sc <= 624U)  return 1U; // ONE_PAIR (121..624)
    if (sc <= 876U)  return 2U; // TWO_PAIR (625..876)
    if (sc <= 1128U) return 3U; // THREE_OF_A_KIND (877..1128)
    if (sc <= 1134U) return 4U; // STRAIGHT (1129..1134)
    if (sc <= 1206U) return 5U; // FULL_HOUSE (1135..1206)
    if (sc <= 1326U) return 6U; // FLUSH (1207..1326) — strictly outranks FULL_HOUSE in Short Deck
    if (sc <= 1398U) return 7U; // FOUR_OF_A_KIND (1327..1398)
    return 8U;                  // STRAIGHT_FLUSH (1399..1404)
}

bool is_v4_variant(uint8_t v) {
    return v == static_cast<uint8_t>(arena_variant::V4_CHAMPIONSHIP) ||
           v == static_cast<uint8_t>(arena_variant::V4_MAN_VS_MACHINE);
}

// Genesis state hash `prev_state_hash_0` (`01 §6.2`):
// SHA256("SP8DE_PARADICE_GENESIS_V1" || chain_id_32 || LE64(table_id) || LE64(hand_or_round_id) || rule_hash_32)
eosio::checksum256 compute_genesis_state_hash(
    const eosio::checksum256& chain_id,
    uint64_t                  table_id,
    uint64_t                  hand_or_round_id,
    const eosio::checksum256& rule_hash
) {
    static constexpr char TAG[] = "SP8DE_PARADICE_GENESIS_V1"; // 25 bytes
    uint8_t buf[25U + 32U + 8U + 8U + 32U] = {0U};
    std::memcpy(buf + 0U, TAG, 25U);
    const auto cid = chain_id.extract_as_byte_array();
    const auto rh  = rule_hash.extract_as_byte_array();
    std::memcpy(buf + 25U, cid.data(), 32U);
    write_le64_raw(buf + 57U, table_id);
    write_le64_raw(buf + 65U, hand_or_round_id);
    std::memcpy(buf + 73U, rh.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

// Canonical 122-byte body builder (`01 §6.2`)
std::array<uint8_t, 122> build_canonical_body_122(
    uint64_t                  table_id,
    uint64_t                  hand_or_round_id,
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
    const eosio::checksum256& payload_digest
) {
    std::array<uint8_t, 122> body{};
    body.fill(0U);
    write_le64_raw(body.data() + 0U,  table_id);
    write_le64_raw(body.data() + 8U,  hand_or_round_id);
    write_le32_raw(body.data() + 16U, state_seq);
    body[20U] = game_type;
    body[21U] = street_or_phase;
    body[22U] = actor_seat;
    write_le64_raw(body.data() + 23U, actor_name.value);
    body[31U] = action_enum;
    write_le64_raw(body.data() + 32U, static_cast<uint64_t>(action_amount_spx));
    write_le64_raw(body.data() + 40U, static_cast<uint64_t>(pot_total_spx));
    std::memcpy(body.data() + 48U, cards_or_dice.data(), 10U);
    const auto qn = qrng_nonce.extract_as_byte_array();
    const auto pd = payload_digest.extract_as_byte_array();
    std::memcpy(body.data() + 58U, qn.data(), 32U);
    std::memcpy(body.data() + 90U, pd.data(), 32U);
    return body;
}

// `state_hash_n` (`01 §6.2`):
// SHA256("SP8DE_PARADICE_STATE_V1" || chain_id_32 || LE64(contract_u64) || prev_state_hash || canonical_body_122)
eosio::checksum256 compute_state_hash_n(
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
    write_le64_raw(buf + 55U, contract_self.value);
    std::memcpy(buf + 63U, prev.data(), 32U);
    std::memcpy(buf + 95U, body_122, 122U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

uint64_t derive_dice_corr_group_id(uint8_t game_type, uint32_t block_window) {
    uint8_t pre[9U] = {0U};
    pre[0U] = game_type;
    write_le64_raw(pre + 1U, static_cast<uint64_t>(block_window));
    const auto h = eosio::sha256(reinterpret_cast<const char*>(pre), sizeof(pre)).extract_as_byte_array();
    return read_le64_raw(h.data());
}

uint64_t derive_market_corr_group_id(uint8_t target_type, uint64_t target_ref_id) {
    return (static_cast<uint64_t>(target_type) << 56U) | (target_ref_id & 0x00FFFFFFFFFFFFFFULL);
}

std::vector<uint8_t> derive_expected_street_slots(
    uint8_t                     dsize,
    const std::vector<uint8_t>& hole_slot_assignments,
    const std::vector<uint8_t>& board_slots,
    size_t                      count
) {
    std::vector<uint8_t> out;
    out.reserve(count);
    for (uint8_t sl = 0U; sl < dsize && out.size() < count; ++sl) {
        if (std::find(hole_slot_assignments.begin(), hole_slot_assignments.end(), sl) != hole_slot_assignments.end()) {
            continue;
        }
        if (std::find(board_slots.begin(), board_slots.end(), sl) != board_slots.end()) {
            continue;
        }
        out.push_back(sl);
    }
    return out;
}

eosio::checksum256 compute_fold_payload_digest(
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

std::vector<uint8_t> xor_tv_cipher_stream_v1(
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
    write_le64_raw(pre + 56U, hand_id);
    pre[64U] = seat_index;
    size_t pos = 0U;
    uint32_t block_idx = 0U;
    while (pos < input_bytes.size()) {
        write_le32_raw(pre + 65U, block_idx++);
        const auto ks = eosio::sha256(reinterpret_cast<const char*>(pre), sizeof(pre)).extract_as_byte_array();
        const size_t chunk = std::min<size_t>(32U, input_bytes.size() - pos);
        for (size_t k = 0U; k < chunk; ++k) {
            out[pos + k] = static_cast<uint8_t>(input_bytes[pos + k] ^ ks[k]);
        }
        pos += chunk;
    }
    return out;
}

std::array<uint8_t, 73> build_tvshare_dleq_ctx_73b(
    const eosio::checksum256& chain_id,
    uint64_t                  table_id,
    uint64_t                  hand_id,
    uint64_t                  guardian_id,
    uint8_t                   seat_ord
) {
    static constexpr char TAG[16] = {
        'S','P','8','D','E','_','T','V','S','H','A','R','E','_','V','2'
    };
    std::array<uint8_t, 73> ctx{};
    const auto cid = chain_id.extract_as_byte_array();
    std::memcpy(ctx.data() + 0U,  TAG,        16U);
    std::memcpy(ctx.data() + 16U, cid.data(), 32U);
    write_le64_raw(ctx.data() + 48U, table_id);
    write_le64_raw(ctx.data() + 56U, hand_id);
    write_le64_raw(ctx.data() + 64U, guardian_id);
    ctx[72U] = seat_ord;
    return ctx;
}

// Compute Kelly `(game_edge_bps, sigma_g2_e4, o_max_e4, max_payout_spx)` in exact `__uint128_t` integers
struct dice_kelly_params {
    uint32_t edge_bps       = 100U;
    uint64_t sigma_g2_e4    = 10000ULL;
    uint64_t o_max_e4       = 10000ULL;
    int64_t  max_payout_spx = 0LL;
};

dice_kelly_params compute_dice_game_kelly(
    uint8_t  game_type,
    int64_t  net_pool_stake_spx,
    uint32_t param_a,
    uint32_t param_b
) {
    dice_kelly_params kp{};
    eosio::check(net_pool_stake_spx > 0LL, "net_pool_stake_spx must be positive");

    if (game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_OVER_UNDER)) {
        eosio::check(param_b <= 1U, "Over/Under direction param_b must be 0 (UNDER) or 1 (OVER)");
        eosio::check(param_a >= 100U && param_a <= 9801U, "Over/Under win_chance_bps must be in 100..9801");
        kp.edge_bps = 100U; // 1.00% house edge -> 9900 / win_chance_bps multiplier
        const uint64_t mult_bps = (9900ULL * 10000ULL) / static_cast<uint64_t>(param_a);
        eosio::check(mult_bps >= 10100ULL, "Over/Under payout_mult_bps must be >= 10100");
        kp.o_max_e4 = mult_bps - 10000ULL;
        // Exact unit variance * 10^4: p*(m^2) - (1 - eps)^2 = (9900^2 / param_a) - 9801
        const uint64_t term1_e4 = (9900ULL * 9900ULL + static_cast<uint64_t>(param_a) - 1ULL) /
                                  static_cast<uint64_t>(param_a);
        kp.sigma_g2_e4 = (term1_e4 > 9801ULL) ? (term1_e4 - 9801ULL) : 1ULL;
        kp.max_payout_spx = static_cast<int64_t>(
            (static_cast<__uint128_t>(net_pool_stake_spx) * 9900ULL) / static_cast<__uint128_t>(param_a)
        );
    } else if (game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_CRASH)) {
        eosio::check(param_a >= 10100U && param_a <= 10000000U, "Crash auto_cashout_bps must be in 10100..10000000");
        kp.edge_bps       = 100U;
        kp.o_max_e4       = static_cast<uint64_t>(param_a - 10000U);
        kp.sigma_g2_e4    = std::max<uint64_t>(1ULL, kp.o_max_e4);
        kp.max_payout_spx = static_cast<int64_t>(
            (static_cast<__uint128_t>(net_pool_stake_spx) * static_cast<__uint128_t>(param_a)) / 10000ULL
        );
    } else if (game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_COINFLIP)) {
        eosio::check(param_a <= 1U, "Coinflip side param_a must be 0 or 1");
        kp.edge_bps       = 100U;
        kp.o_max_e4       = 9800ULL;  // 1.98x gross -> 0.98x net
        kp.sigma_g2_e4    = 9801ULL;
        kp.max_payout_spx = static_cast<int64_t>(
            (static_cast<__uint128_t>(net_pool_stake_spx) * 19800ULL) / 10000ULL
        );
    } else if (game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_ROULETTE)) {
        eosio::check(param_a <= 36U, "Roulette straight/outside param_a out of bounds");
        eosio::check(param_b <= 1U, "Roulette bet_type param_b must be 0 (STRAIGHT) or 1 (OUTSIDE)");
        kp.edge_bps = 270U; // 2.70% European single-zero edge
        if (param_b == 0U) {
            // Straight-up 36x gross (`O_max = 35`)
            kp.o_max_e4       = 350000ULL;
            kp.sigma_g2_e4    = 331100ULL;
            kp.max_payout_spx = net_pool_stake_spx * 36LL;
        } else {
            // Even-money 2x gross (`O_max = 1`)
            kp.o_max_e4       = 10000ULL;
            kp.sigma_g2_e4    = 10000ULL;
            kp.max_payout_spx = net_pool_stake_spx * 2LL;
        }
    } else if (game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_SIC_BO)) {
        eosio::check(param_a <= 1U, "Sic-Bo side param_a must be 0 (SMALL) or 1 (BIG)");
        kp.edge_bps       = 278U; // 2.78% exact Small/Big non-triple edge
        kp.o_max_e4       = 10000ULL;
        kp.sigma_g2_e4    = 10000ULL;
        kp.max_payout_spx = net_pool_stake_spx * 2LL;
    } else if (game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_CRAPS)) {
        eosio::check(param_a <= 1U, "Craps pass-line param_a out of bounds");
        kp.edge_bps       = 141U; // 1.414% exact Pass-Line Craps edge
        kp.o_max_e4       = 10000ULL;
        kp.sigma_g2_e4    = 10000ULL;
        kp.max_payout_spx = net_pool_stake_spx * 2LL;
    } else if (game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_PARADICE_1S)) {
        // Paradice 1s 5-card Showdown (`98.4868%` RTP -> `151 bps` edge, up to `100x` Royal/SF tier)
        kp.edge_bps       = 151U;
        kp.o_max_e4       = 990000ULL;
        kp.sigma_g2_e4    = 120000ULL;
        kp.max_payout_spx = net_pool_stake_spx * 100LL;
    } else {
        eosio::check(false, "unsupported V3 Quantum Dice game_type");
    }
    return kp;
}

eosio::checksum256 compute_merkle_root_vec32(const std::vector<std::vector<uint8_t>>& leaves) {
    eosio::check(!leaves.empty(), "cannot compute Merkle root of empty vector");
    std::vector<eosio::checksum256> layer;
    layer.reserve(leaves.size());
    for (const auto& lv : leaves) {
        layer.push_back(eosio::sha256(reinterpret_cast<const char*>(lv.data()), static_cast<uint32_t>(lv.size())));
    }
    while (layer.size() > 1U) {
        std::vector<eosio::checksum256> next;
        next.reserve((layer.size() + 1U) / 2U);
        for (size_t i = 0U; i < layer.size(); i += 2U) {
            const auto left  = layer[i].extract_as_byte_array();
            const auto right = (i + 1U < layer.size()) ? layer[i + 1U].extract_as_byte_array() : left;
            uint8_t pair_buf[64U] = {0U};
            std::memcpy(pair_buf + 0U,  left.data(),  32U);
            std::memcpy(pair_buf + 32U, right.data(), 32U);
            next.push_back(eosio::sha256(reinterpret_cast<const char*>(pair_buf), sizeof(pair_buf)));
        }
        layer = std::move(next);
    }
    return layer[0U];
}

eosio::checksum256 compute_deck_ciphertexts_root(const std::vector<std::vector<uint8_t>>& encrypted_cards) {
    if (encrypted_cards.empty()) {
        return eosio::checksum256{};
    }
    return compute_merkle_root_vec32(encrypted_cards);
}

eosio::checksum256 compute_hole_commit_v2(
    uint64_t                          hand_id,
    uint8_t                           seat_index,
    const std::vector<uint8_t>&       hole_slots,
    const std::vector<uint8_t>&       hole_cards,
    const std::vector<uint8_t>&       flat_salts,
    const std::vector<uint8_t>&       flat_scalars
) {
    // Bit-exact match with `crypto/paradice_zk/mental_poker.py::compute_hole_commit_v2`:
    // sha256("SP8DE_HOLE_V2" || LE64(hand_id) || u8(seat_index) || u8(len(hole_slots))
    //        || hole_slots || hole_cards || hole_salt || slot_scalars)
    static constexpr char TAG[] = "SP8DE_HOLE_V2"; // 13 bytes
    std::vector<uint8_t> buf;
    buf.resize(13U + 8U + 1U + 1U + hole_slots.size() + hole_cards.size() + flat_salts.size() + flat_scalars.size());
    size_t off = 0U;
    std::memcpy(buf.data() + off, TAG, 13U); off += 13U;
    write_le64_raw(buf.data() + off, hand_id); off += 8U;
    buf[off++] = seat_index;
    buf[off++] = static_cast<uint8_t>(hole_slots.size());
    if (!hole_slots.empty()) {
        std::memcpy(buf.data() + off, hole_slots.data(), hole_slots.size());
        off += hole_slots.size();
    }
    if (!hole_cards.empty()) {
        std::memcpy(buf.data() + off, hole_cards.data(), hole_cards.size());
        off += hole_cards.size();
    }
    if (!flat_salts.empty()) {
        std::memcpy(buf.data() + off, flat_salts.data(), flat_salts.size());
        off += flat_salts.size();
    }
    if (!flat_scalars.empty()) {
        std::memcpy(buf.data() + off, flat_scalars.data(), flat_scalars.size());
    }
    return eosio::sha256(reinterpret_cast<const char*>(buf.data()), static_cast<uint32_t>(buf.size()));
}

std::vector<uint16_t> derive_qvalues_v2(
    uint64_t                    chip_id,
    uint64_t                    seq_num,
    const std::vector<uint8_t>& seed_a0,
    uint32_t                    count
) {
    static constexpr char TAG[] = "SP8DE_QVAL_V2"; // 13 bytes
    eosio::check(seed_a0.size() == 32U, "ticket_seed_a0 must be 32 bytes");
    std::vector<uint16_t> out;
    out.reserve(count);
    uint32_t ctr = 0U;
    while (out.size() < count) {
        uint8_t pre[13U + 8U + 8U + 32U + 4U] = {0U};
        std::memcpy(pre, TAG, 13U);
        write_le64_raw(pre + 13U, chip_id);
        write_le64_raw(pre + 21U, seq_num);
        std::memcpy(pre + 29U, seed_a0.data(), 32U);
        write_le32_raw(pre + 61U, ctr++);
        const auto blk = eosio::sha256(reinterpret_cast<const char*>(pre), sizeof(pre)).extract_as_byte_array();
        for (size_t i = 0U; i + 1U < 32U && out.size() < count; i += 2U) {
            const uint16_t w = static_cast<uint16_t>(blk[i]) |
                               static_cast<uint16_t>(static_cast<uint16_t>(blk[i + 1U]) << 8U);
            out.push_back(w);
        }
    }
    return out;
}

eosio::checksum256 compute_ticket_commit_v2(
    uint64_t                  chip_id,
    uint64_t                  seq_num,
    const eosio::checksum256& c0
) {
    static constexpr char TAG[] = "SP8DE_TICKET_V2"; // 15 bytes
    uint8_t buf[15U + 8U + 8U + 32U] = {0U};
    std::memcpy(buf, TAG, 15U);
    write_le64_raw(buf + 15U, chip_id);
    write_le64_raw(buf + 23U, seq_num);
    const auto c0_b = c0.extract_as_byte_array();
    std::memcpy(buf + 31U, c0_b.data(), 32U);
    return eosio::sha256(reinterpret_cast<const char*>(buf), sizeof(buf));
}

std::vector<sp8depoker::pot_view> to_legacy_pot_views(const std::vector<pot_slice_spx>& slices) {
    std::vector<sp8depoker::pot_view> out;
    out.reserve(slices.size());
    for (const auto& s : slices) {
        sp8depoker::pot_view pv{};
        pv.pot_id         = s.pot_id;
        pv.amount         = s.amount_spx;
        pv.eligible_seats = s.eligible_seats;
        out.push_back(pv);
    }
    return out;
}

bool verify_unique_tv_key_shares(
    const std::vector<std::vector<uint8_t>>& tv_key_shares,
    const std::vector<eosio::checksum256>&   vss_commitments,
    const std::vector<uint64_t>&             guarded_ids,
    size_t                                   min_required
) {
    if (tv_key_shares.size() < min_required || vss_commitments.empty()) {
        return false;
    }
    std::vector<uint64_t> seen_x;
    seen_x.reserve(tv_key_shares.size());
    for (size_t j = 0U; j < tv_key_shares.size(); ++j) {
        const auto& sh = tv_key_shares[j];
        uint64_t x_g = 0ULL;
        const uint8_t* y_ptr = nullptr;
        if (sh.size() == 32U) {
            x_g = (j < guarded_ids.size()) ? guarded_ids[j] : static_cast<uint64_t>(j + 1U);
            y_ptr = sh.data();
        } else if (sh.size() == 40U) {
            x_g = ristretto::load_le64_unaligned(sh.data());
            y_ptr = sh.data() + 8U;
        } else if (sh.size() == 68U || sh.size() == 36U) {
            x_g = static_cast<uint64_t>(read_le32_raw(sh.data()));
            y_ptr = sh.data() + 4U;
        } else {
            return false;
        }
        if (x_g == 0ULL) {
            return false;
        }
        if (std::find(seen_x.begin(), seen_x.end(), x_g) != seen_x.end()) {
            return false;
        }
        std::vector<uint8_t> y_vec(y_ptr, y_ptr + 32U);
        if (!ristretto::verify_feldman_vss_share(x_g, y_vec, vss_commitments)) {
            return false;
        }
        seen_x.push_back(x_g);
    }
    if (seen_x.size() < min_required) {
        return false;
    }
    if (!guarded_ids.empty()) {
        bool all_in_gids = true;
        for (uint64_t x : seen_x) {
            if (std::find(guarded_ids.begin(), guarded_ids.end(), x) == guarded_ids.end()) {
                all_in_gids = false;
                break;
            }
        }
        bool all_in_1_to_n = true;
        for (uint64_t x : seen_x) {
            if (x < 1ULL || x > static_cast<uint64_t>(tv_key_shares.size())) {
                all_in_1_to_n = false;
                break;
            }
        }
        if (!all_in_gids && !all_in_1_to_n) {
            return false;
        }
    }
    return true;
}

} // namespace

// ============================================================================
// POKER HAND EVALUATION: 36-Card Short Deck (`6..A`) & Unified 2/4/5-Card Helper
// ============================================================================
uint16_t eval_short_deck_5cards(const std::array<uint8_t, 5>& cards5) {
    uint64_t seen_mask = 0ULL;
    uint16_t s_mask    = 0U;
    uint8_t  s_cnt[9]  = {0U};
    sp8depoker::check_valid_card(cards5[0U], "eval_short_deck_5cards card out of range 0..51");
    const uint8_t first_suit = sp8depoker::card_suit(cards5[0U]);
    bool is_flush = true;

    for (uint8_t c : cards5) {
        sp8depoker::check_and_mark_card(seen_mask, c, "eval_short_deck_5cards requires 5 distinct cards");
        const uint8_t r = sp8depoker::card_rank(c);
        eosio::check(r >= 4U, "invalid card rank < 6 for Short Deck");
        const uint8_t s = static_cast<uint8_t>(r - 4U); // 0='6' .. 8='A'
        s_mask |= static_cast<uint16_t>(1U << s);
        ++s_cnt[s];
        if (sp8depoker::card_suit(c) != first_suit) {
            is_flush = false;
        }
    }

    if (__builtin_popcount(s_mask) == 5) {
        int straight_idx = -1;
        if (s_mask == 0x10FU)      straight_idx = 0; // A-6-7-8-9 (9-high straight, lowest in Short Deck)
        else if (s_mask == 0x01FU) straight_idx = 1; // 6-7-8-9-T
        else if (s_mask == 0x03EU) straight_idx = 2; // 7-8-9-T-J
        else if (s_mask == 0x07CU) straight_idx = 3; // 8-9-T-J-Q
        else if (s_mask == 0x0F8U) straight_idx = 4; // 9-T-J-Q-K
        else if (s_mask == 0x1F0U) straight_idx = 5; // T-J-Q-K-A

        if (straight_idx >= 0) {
            return static_cast<uint16_t>((is_flush ? 1399 : 1129) + straight_idx);
        }

        int desc_s[5] = {0, 0, 0, 0, 0};
        int dn = 0;
        for (int s = 8; s >= 0; --s) {
            if ((s_mask & (1U << s)) != 0U) {
                desc_s[dn++] = s;
            }
        }
        const int comb_idx =
            binom_small_int(desc_s[0], 5) +
            binom_small_int(desc_s[1], 4) +
            binom_small_int(desc_s[2], 3) +
            binom_small_int(desc_s[3], 2) +
            binom_small_int(desc_s[4], 1);
        static constexpr int STRAIGHT_COLEX[6] = {0, 5, 20, 55, 56, 125};
        int below_straights = 0;
        for (int st_c : STRAIGHT_COLEX) {
            if (st_c < comb_idx) {
                ++below_straights;
            }
        }
        const int non_st_idx = comb_idx - below_straights; // 0..119
        return static_cast<uint16_t>((is_flush ? 1207 : 1) + non_st_idx);
    }

    int quad_s = -1;
    int trip_s = -1;
    int pairs[2] = {-1, -1};
    int pair_n = 0;
    int singles[3] = {-1, -1, -1};
    int single_n = 0;

    for (int s = 8; s >= 0; --s) {
        if (s_cnt[s] == 4U) {
            quad_s = s;
        } else if (s_cnt[s] == 3U) {
            trip_s = s;
        } else if (s_cnt[s] == 2U) {
            pairs[pair_n++] = s;
        } else if (s_cnt[s] == 1U) {
            singles[single_n++] = s;
        }
    }

    // FOUR_OF_A_KIND: 1327 .. 1398 (9 * 8 = 72)
    if (quad_s >= 0) {
        const int kicker = singles[0];
        const int k_idx  = (kicker < quad_s) ? kicker : (kicker - 1);
        return static_cast<uint16_t>(1327 + quad_s * 8 + k_idx);
    }

    // FULL_HOUSE: 1135 .. 1206 (9 * 8 = 72) — strictly below FLUSH (1207..1326)
    if (trip_s >= 0 && pair_n == 1) {
        const int pair_s = pairs[0];
        const int p_idx  = (pair_s < trip_s) ? pair_s : (pair_s - 1);
        return static_cast<uint16_t>(1135 + trip_s * 8 + p_idx);
    }

    // THREE_OF_A_KIND: 877 .. 1128 (9 * C(8, 2) = 252)
    if (trip_s >= 0) {
        const int u1 = (singles[0] < trip_s) ? singles[0] : (singles[0] - 1);
        const int u2 = (singles[1] < trip_s) ? singles[1] : (singles[1] - 1);
        const int comb_idx = (u1 * (u1 - 1)) / 2 + u2;
        return static_cast<uint16_t>(877 + trip_s * 28 + comb_idx);
    }

    // TWO_PAIR: 625 .. 876 (C(9, 2) * 7 = 252)
    if (pair_n == 2) {
        const int hi_p     = pairs[0];
        const int lo_p     = pairs[1];
        const int kicker   = singles[0];
        const int pair_idx = (hi_p * (hi_p - 1)) / 2 + lo_p;
        const int k_idx    = kicker - (kicker > lo_p ? 1 : 0) - (kicker > hi_p ? 1 : 0);
        return static_cast<uint16_t>(625 + pair_idx * 7 + k_idx);
    }

    // ONE_PAIR: 121 .. 624 (9 * C(8, 3) = 504)
    const int pair_s = pairs[0];
    const int u1 = (singles[0] < pair_s) ? singles[0] : (singles[0] - 1);
    const int u2 = (singles[1] < pair_s) ? singles[1] : (singles[1] - 1);
    const int u3 = (singles[2] < pair_s) ? singles[2] : (singles[2] - 1);
    const int comb_idx = (u1 * (u1 - 1) * (u1 - 2)) / 6 + (u2 * (u2 - 1)) / 2 + u3;
    return static_cast<uint16_t>(121 + pair_s * 56 + comb_idx);
}

sp8depoker::eval::full_eval_7_result eval_short_deck_7cards_full(const std::array<uint8_t, 7>& cards7) {
    uint64_t seen_mask = 0ULL;
    for (uint8_t c : cards7) {
        sp8depoker::check_and_mark_card(seen_mask, c, "eval_short_deck_7cards_full requires 7 distinct cards in 0..51");
        eosio::check(sp8depoker::card_rank(c) >= 4U, "invalid card rank < 6 for Short Deck");
    }

    std::array<uint8_t, 7> desc7 = cards7;
    std::sort(desc7.begin(), desc7.end(), [](uint8_t a, uint8_t b) { return a > b; });

    uint16_t best_score = 0U;
    std::array<uint8_t, 5> best_five = {0U, 0U, 0U, 0U, 0U};

    for (size_t i0 = 0U; i0 < 3U; ++i0) {
        for (size_t i1 = i0 + 1U; i1 < 4U; ++i1) {
            for (size_t i2 = i1 + 1U; i2 < 5U; ++i2) {
                for (size_t i3 = i2 + 1U; i3 < 6U; ++i3) {
                    for (size_t i4 = i3 + 1U; i4 < 7U; ++i4) {
                        const std::array<uint8_t, 5> sub5 = {
                            desc7[i0], desc7[i1], desc7[i2], desc7[i3], desc7[i4]
                        };
                        const uint16_t sc = eval_short_deck_5cards(sub5);
                        if (sc > best_score) {
                            best_score = sc;
                            best_five  = sub5;
                        }
                    }
                }
            }
        }
    }

    const uint8_t cat = short_deck_score_to_category(best_score);
    return sp8depoker::eval::full_eval_7_result{
        best_score,
        cat,
        short_deck_category_name(cat),
        best_five
    };
}

paradice_hand_eval_result eval_paradice_hand_for_game(
    uint8_t                     game_type,
    const std::vector<uint8_t>& hcards,
    const std::vector<uint8_t>& board5
) {
    eosio::check(board5.size() == 5U, "eval_paradice_hand_for_game requires 5 board cards");
    const uint8_t expected_h = hole_cards_per_seat_for_game(game_type);
    eosio::check(hcards.size() == expected_h, "hole cards count mismatch for game_type");

    uint64_t seen_mask = 0ULL;
    for (uint8_t bc : board5) {
        sp8depoker::check_and_mark_card(seen_mask, bc, "invalid or duplicate board card");
    }
    for (uint8_t hc : hcards) {
        sp8depoker::check_and_mark_card(seen_mask, hc, "invalid or duplicate hole card");
    }

    paradice_hand_eval_result out{};
    if (game_type == static_cast<uint8_t>(game_type_enum::GAME_POKER_SHORT_DECK)) {
        const std::array<uint8_t, 7> c7 = {
            hcards[0U], hcards[1U],
            board5[0U], board5[1U], board5[2U], board5[3U], board5[4U]
        };
        const auto ev7      = eval_short_deck_7cards_full(c7);
        out.score           = ev7.score;
        out.category        = ev7.category;
        out.category_name   = ev7.category_name;
        out.best_five_cards.assign(ev7.best_five_cards.begin(), ev7.best_five_cards.end());
        return out;
    }

    if (game_type == static_cast<uint8_t>(game_type_enum::GAME_POKER_PLO4) ||
        game_type == static_cast<uint8_t>(game_type_enum::GAME_POKER_PLO5)) {
        uint16_t best_score = 0U;
        std::array<uint8_t, 5> best5 = {0U, 0U, 0U, 0U, 0U};
        for (size_t a = 0U; a < hcards.size(); ++a) {
            for (size_t b = a + 1U; b < hcards.size(); ++b) {
                for (size_t x = 0U; x < 5U; ++x) {
                    for (size_t y = x + 1U; y < 5U; ++y) {
                        for (size_t z = y + 1U; z < 5U; ++z) {
                            std::array<uint8_t, 5> sub5 = {
                                hcards[a], hcards[b],
                                board5[x], board5[y], board5[z]
                            };
                            std::sort(sub5.begin(), sub5.end(), [](uint8_t u, uint8_t v) { return u > v; });
                            const uint16_t sc = sp8depoker::eval::eval_5cards(sub5);
                            if (sc > best_score || (sc == best_score && sub5 > best5)) {
                                best_score = sc;
                                best5      = sub5;
                            }
                        }
                    }
                }
            }
        }
        out.score         = best_score;
        out.category      = sp8depoker::eval::score_to_category(best_score);
        out.category_name = sp8depoker::eval::hand_category_name(out.category);
        out.best_five_cards.assign(best5.begin(), best5.end());
        return out;
    }

    const std::array<uint8_t, 7> c7 = {
        hcards[0U], hcards[1U],
        board5[0U], board5[1U], board5[2U], board5[3U], board5[4U]
    };
    const auto ev7      = sp8depoker::eval::eval_7cards_full(c7);
    out.score           = ev7.score;
    out.category        = ev7.category;
    out.category_name   = ev7.category_name;
    out.best_five_cards.assign(ev7.best_five_cards.begin(), ev7.best_five_cards.end());
    return out;
}

// ============================================================================
// INTERNAL HELPERS: Events, Transfers, 50/30/20 Slashing & FIFO Debt Collection
// ============================================================================
template <typename EventT>
void paradice_contract::emit_paradice_event(
    paradice_config&   cfg,
    uint64_t           table_id,
    uint64_t           table_event_seq,
    uint64_t           hand_id,
    uint32_t           hand_event_seq,
    eosio::name        act_name,
    const std::string& canonical_event_name,
    EventT             payload
) {
    cfg.global_event_seq    += 1ULL;
    payload.event_name       = canonical_event_name;
    payload.schema_version   = PARADICE_SCHEMA_VERSION;
    payload.global_event_seq = cfg.global_event_seq;
    payload.table_id         = table_id;
    payload.table_event_seq  = table_event_seq;
    payload.hand_id          = hand_id;
    payload.hand_event_seq   = hand_event_seq;
    payload.block_timestamp  = now_sec();

    const uint64_t ring_slot = cfg.global_event_seq % PARADICE_EVENT_RING_CAP;
    const std::vector<char> packed = eosio::pack(payload);
    event_ring_table ring(get_self(), get_self().value);
    auto r_it = ring.find(ring_slot);
    const uint32_t blk_approx = current_block_num_approx();
    if (r_it == ring.end()) {
        ring.emplace(get_self(), [&](auto& row) {
            row.slot_id          = ring_slot;
            row.global_event_seq = cfg.global_event_seq;
            row.block_num        = blk_approx;
            row.block_timestamp  = payload.block_timestamp;
            row.act_name         = act_name.to_string();
            row.event_name       = canonical_event_name;
            row.table_id         = table_id;
            row.hand_id          = hand_id;
            row.packed_data      = packed;
        });
    } else {
        ring.modify(r_it, eosio::same_payer, [&](auto& row) {
            row.global_event_seq = cfg.global_event_seq;
            row.block_num        = blk_approx;
            row.block_timestamp  = payload.block_timestamp;
            row.act_name         = act_name.to_string();
            row.event_name       = canonical_event_name;
            row.table_id         = table_id;
            row.hand_id          = hand_id;
            row.packed_data      = packed;
        });
    }

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        get_self(),
        act_name,
        std::make_tuple(payload)
    ).send();
}

void paradice_contract::send_spx_transfer(
    const paradice_config& cfg,
    eosio::name            to,
    int64_t                amount_spx,
    const std::string&     memo
) {
    if (amount_spx <= 0LL || to == get_self()) {
        return;
    }
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::symbol core_sym = sc.migrated_to_spax ? SPAX_SYMBOL : SPX_SYMBOL;
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), to, eosio::asset(amount_spx, core_sym), memo)
    ).send();
}

void paradice_contract::send_spx_retire(
    const paradice_config& cfg,
    int64_t                amount_spx,
    const std::string&     memo
) {
    if (amount_spx <= 0LL) {
        return;
    }
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    const eosio::symbol core_sym = sc.migrated_to_spax ? SPAX_SYMBOL : SPX_SYMBOL;
    // PARA-01: Burn slashed SPAX/SPX via inline transfer to `eosio.null`
    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.spx_token_contract,
        "transfer"_n,
        std::make_tuple(get_self(), "eosio.null"_n, eosio::asset(amount_spx, core_sym), memo)
    ).send();
}

void paradice_contract::credit_jackpot_tier(
    eosio::name tier_id,
    int64_t     slash_spx,
    int64_t     fee_spx
) {
    const int64_t add_total = slash_spx + fee_spx;
    if (add_total <= 0LL) {
        return;
    }
    jackpot_pool_table jpots(get_self(), get_self().value);
    auto j_it = jpots.find(tier_id.value);
    if (j_it == jpots.end()) {
        jpots.emplace(get_self(), [&](auto& row) {
            row.tier_id          = tier_id;
            row.balance_spx      = add_total;
            row.slash_inflow_spx = slash_spx;
            row.fee_inflow_spx   = fee_spx;
        });
    } else {
        jpots.modify(j_it, eosio::same_payer, [&](auto& row) {
            row.balance_spx      += add_total;
            row.slash_inflow_spx += slash_spx;
            row.fee_inflow_spx   += fee_spx;
        });
    }
}

// Exact `50%` Jackpot / `30%` Burn (`eosio.token::retire`) / `20%` Challenger Bounty (`0` dust lost)
void paradice_contract::distribute_excess_50_30_20(
    const paradice_config& cfg,
    int64_t                excess_spx,
    eosio::name            challenger,
    int64_t&               out_jackpot_spx,
    int64_t&               out_burn_spx,
    int64_t&               out_bounty_spx
) {
    out_jackpot_spx = 0LL;
    out_burn_spx    = 0LL;
    out_bounty_spx  = 0LL;
    if (excess_spx <= 0LL) {
        return;
    }

    const __uint128_t e128 = static_cast<__uint128_t>(excess_spx);
    out_bounty_spx  = static_cast<int64_t>((e128 * 2000ULL) / 10000ULL);
    out_burn_spx    = static_cast<int64_t>((e128 * 3000ULL) / 10000ULL);
    out_jackpot_spx = excess_spx - out_bounty_spx - out_burn_spx;

    eosio::check(
        out_jackpot_spx + out_burn_spx + out_bounty_spx == excess_spx,
        "50/30/20 slash excess conservation violated"
    );

    credit_jackpot_tier("paradice1s"_n, out_jackpot_spx, 0LL);
    if (out_burn_spx > 0LL) {
        send_spx_retire(cfg, out_burn_spx, "SP8DE Paradice 30% slash burn");
    }
    if (out_bounty_spx > 0LL && eosio::is_account(challenger)) {
        send_spx_transfer(cfg, challenger, out_bounty_spx, "SP8DE Paradice 20% challenger slash bounty");
        ml_validators_table vals(get_self(), get_self().value);
        auto v_it = vals.find(challenger.value);
        if (v_it != vals.end()) {
            vals.modify(v_it, eosio::same_payer, [&](auto& row) {
                row.total_bounties_spx += out_bounty_spx;
            });
        }
    }
}

// FIFO auto-collection of deferred `pending_slash_debt_spx` across `disputes.byoffender`
// strictly filtered on `(d.offender_kind == offender_kind && d.offender_device_id == offender_id && d.unpaid_debt_spx > 0)`
int64_t paradice_contract::auto_collect_fifo_slash_debt(
    const paradice_config& cfg,
    uint8_t                offender_kind,
    eosio::name            offender_account,
    uint64_t               offender_id,
    int64_t                available_spx
) {
    if (available_spx <= 0LL) {
        return 0LL;
    }

    disputes_table disps(get_self(), get_self().value);
    auto by_off = disps.get_index<"byoffender"_n>();
    std::vector<uint64_t> matching_ids;
    for (auto it = by_off.lower_bound(offender_account.value);
         it != by_off.end() && it->offender_account == offender_account;
         ++it) {
        if (it->offender_kind == offender_kind &&
            it->offender_device_id == offender_id &&
            it->unpaid_debt_spx > 0LL) {
            matching_ids.push_back(it->dispute_id);
        }
    }
    std::sort(matching_ids.begin(), matching_ids.end());

    int64_t collected_total = 0LL;
    const eosio::time_point_sec now = now_sec();
    for (uint64_t disp_id : matching_ids) {
        if (collected_total >= available_spx) {
            break;
        }
        auto d_it = disps.find(disp_id);
        if (d_it == disps.end() || d_it->unpaid_debt_spx <= 0LL) {
            continue;
        }
        const int64_t rem_avail = available_spx - collected_total;
        const int64_t slice_spx = std::min(rem_avail, d_it->unpaid_debt_spx);

        // PARA-14: Reimburse unpaid victim shortfalls 100% FIRST before 50/30/20 excess split!
        int64_t rem_victim_shortfall = 0LL;
        for (const auto& vs : d_it->victim_shortfalls) {
            if (vs.payout_spx > 0LL) {
                rem_victim_shortfall += vs.payout_spx;
            }
        }
        const int64_t victim_budget = std::min(slice_spx, rem_victim_shortfall);
        int64_t victim_paid_now = 0LL;
        std::vector<winner_payout_entry> next_shortfalls = d_it->victim_shortfalls;
        std::vector<winner_payout_entry> next_payouts    = d_it->victim_payouts;
        if (victim_budget > 0LL && rem_victim_shortfall > 0LL) {
            std::vector<int64_t> allocs(next_shortfalls.size(), 0LL);
            size_t first_nonzero = next_shortfalls.size();
            for (size_t i = 0U; i < next_shortfalls.size(); ++i) {
                if (next_shortfalls[i].payout_spx <= 0LL) continue;
                if (first_nonzero == next_shortfalls.size()) first_nonzero = i;
                const int64_t sh = static_cast<int64_t>(
                    (static_cast<__uint128_t>(victim_budget) * static_cast<__uint128_t>(next_shortfalls[i].payout_spx)) /
                    static_cast<__uint128_t>(rem_victim_shortfall)
                );
                allocs[i]        = sh;
                victim_paid_now += sh;
            }
            const int64_t v_dust = victim_budget - victim_paid_now;
            if (v_dust > 0LL && first_nonzero < next_shortfalls.size()) {
                allocs[first_nonzero] += v_dust;
                victim_paid_now       += v_dust;
            }
            for (size_t i = 0U; i < next_shortfalls.size(); ++i) {
                const int64_t pay_i = allocs[i];
                if (pay_i <= 0LL) continue;
                next_shortfalls[i].payout_spx = std::max<int64_t>(0LL, next_shortfalls[i].payout_spx - pay_i);
                send_spx_transfer(cfg, next_shortfalls[i].account, pay_i, "SP8DE Paradice 100% victim-first deferred slash reimbursement");
                bool merged = false;
                for (auto& vp : next_payouts) {
                    if (vp.account == next_shortfalls[i].account) {
                        vp.payout_spx += pay_i;
                        merged = true;
                        break;
                    }
                }
                if (!merged) {
                    next_payouts.push_back(winner_payout_entry{next_shortfalls[i].account, pay_i});
                }
            }
            next_shortfalls.erase(
                std::remove_if(next_shortfalls.begin(), next_shortfalls.end(),
                               [](const winner_payout_entry& e) { return e.payout_spx <= 0LL; }),
                next_shortfalls.end()
            );
        }

        const int64_t excess_slice = slice_spx - victim_paid_now;
        int64_t jp = 0LL, brn = 0LL, bty = 0LL;
        distribute_excess_50_30_20(cfg, excess_slice, d_it->challenger, jp, brn, bty);

        disps.modify(d_it, eosio::same_payer, [&](auto& row) {
            row.slashed_total_spx += slice_spx;
            row.victim_paid_spx   += victim_paid_now;
            row.victim_payouts     = next_payouts;
            row.victim_shortfalls  = next_shortfalls;
            row.jackpot_paid_spx  += jp;
            row.burned_spx        += brn;
            row.bounty_paid_spx   += bty;
            row.unpaid_debt_spx   -= slice_spx;
            row.resolved_at        = now;
        });
        collected_total += slice_spx;
    }
    return collected_total;
}

// Non-encumbering `(a)->(b)->(c)->(d)` device slash preserving `staked_spx >= locked_liability_spx`
void paradice_contract::slash_device_non_encumbering(
    paradice_config&                        cfg,
    uint64_t                                device_id,
    uint8_t                                 dispute_type,
    eosio::name                             challenger,
    uint64_t                                target_id,
    uint64_t                                hand_id,
    uint32_t                                state_seq,
    int64_t                                 required_slash_spx,
    int64_t&                                inout_v4_eval_hold_spx,
    int64_t                                 forfeited_pot_spx,
    const std::vector<winner_payout_entry>& victim_claims,
    uint64_t                                existing_dispute_id
) {
    devices_table devs(get_self(), get_self().value);
    auto dev_it = devs.find(device_id);
    eosio::check(dev_it != devs.end(), "offender device not found");

    int64_t staked_cur = dev_it->staked_spx;
    int64_t locked_cur = dev_it->locked_liability_spx;
    int64_t unbond_cur = dev_it->unbonding_spx;
    int64_t debt_cur   = dev_it->pending_slash_debt_spx;

    int64_t rem_needed = std::max<int64_t>(0LL, required_slash_spx);
    int64_t paid_from_stake = 0LL;

    // (a) Deduct `v4_eval_hold_spx` first (if > 0), decrementing staked_spx and locked_liability_spx equally
    if (inout_v4_eval_hold_spx > 0LL && rem_needed > 0LL) {
        const int64_t take_a = std::min({rem_needed, inout_v4_eval_hold_spx, staked_cur, locked_cur});
        staked_cur             -= take_a;
        locked_cur             -= take_a;
        inout_v4_eval_hold_spx -= take_a;
        paid_from_stake        += take_a;
        rem_needed             -= take_a;
    }
    // Zero any remaining released `v4_eval_hold_spx` on this slashed commitment
    if (inout_v4_eval_hold_spx > 0LL) {
        const int64_t rel_a = std::min(inout_v4_eval_hold_spx, locked_cur);
        locked_cur            -= rel_a;
        inout_v4_eval_hold_spx = 0LL;
    }

    // (b) Deduct unencumbered `staked_spx - locked_liability_spx`
    if (rem_needed > 0LL) {
        const int64_t unenc = std::max<int64_t>(0LL, staked_cur - locked_cur);
        const int64_t take_b = std::min(rem_needed, unenc);
        staked_cur      -= take_b;
        paid_from_stake += take_b;
        rem_needed      -= take_b;
    }

    // (c) Deduct `unbonding_spx`
    if (rem_needed > 0LL && unbond_cur > 0LL) {
        const int64_t take_c = std::min(rem_needed, unbond_cur);
        unbond_cur      -= take_c;
        paid_from_stake += take_c;
        rem_needed      -= take_c;
    }

    // (d) Defer remaining encumbered shortfall into `pending_slash_debt_spx`
    const int64_t new_debt = rem_needed;
    debt_cur += new_debt;

    // Victim-first distribution over `Z = forfeited_pot_spx + paid_from_stake`
    const int64_t z_total = forfeited_pot_spx + paid_from_stake;
    int64_t l_victim_total = 0LL;
    for (const auto& vc : victim_claims) {
        if (vc.payout_spx > 0LL) {
            l_victim_total += vc.payout_spx;
        }
    }

    const int64_t r_victim = std::min(z_total, l_victim_total);
    std::vector<winner_payout_entry> actual_victim_payouts;
    std::vector<winner_payout_entry> unpaid_victim_shortfalls;
    int64_t victim_distributed = 0LL;
    if (l_victim_total > 0LL) {
        std::vector<winner_payout_entry> pos_claims;
        for (const auto& vc : victim_claims) {
            if (vc.payout_spx > 0LL) {
                pos_claims.push_back(vc);
            }
        }
        std::vector<int64_t> paid_vec(pos_claims.size(), 0LL);
        if (r_victim > 0LL) {
            for (size_t i = 0U; i < pos_claims.size(); ++i) {
                const int64_t share = static_cast<int64_t>(
                    (static_cast<__uint128_t>(r_victim) * static_cast<__uint128_t>(pos_claims[i].payout_spx)) /
                    static_cast<__uint128_t>(l_victim_total)
                );
                paid_vec[i]         = share;
                victim_distributed += share;
            }
            const int64_t v_dust = r_victim - victim_distributed;
            if (v_dust > 0LL && !paid_vec.empty()) {
                paid_vec[0U]       += v_dust;
                victim_distributed += v_dust;
            }
        }
        actual_victim_payouts.reserve(pos_claims.size());
        for (size_t i = 0U; i < pos_claims.size(); ++i) {
            if (paid_vec[i] > 0LL) {
                actual_victim_payouts.push_back(winner_payout_entry{pos_claims[i].account, paid_vec[i]});
                send_spx_transfer(cfg, pos_claims[i].account, paid_vec[i], "SP8DE Paradice 100% victim-first slash reimbursement");
            }
            const int64_t rem_sf = pos_claims[i].payout_spx - paid_vec[i];
            if (rem_sf > 0LL) {
                unpaid_victim_shortfalls.push_back(winner_payout_entry{pos_claims[i].account, rem_sf});
            }
        }
    }

    const int64_t excess_now = z_total - victim_distributed;
    int64_t jp = 0LL, brn = 0LL, bty = 0LL;
    distribute_excess_50_30_20(cfg, excess_now, challenger, jp, brn, bty);

    const eosio::time_point_sec now = now_sec();
    disputes_table disps(get_self(), get_self().value);
    uint64_t disp_id = existing_dispute_id;
    if (existing_dispute_id > 0ULL) {
        auto ex_it = disps.find(existing_dispute_id);
        eosio::check(
            ex_it != disps.end() && ex_it->status == static_cast<uint8_t>(dispute_status::SUBMITTED),
            "existing dispute row must be in SUBMITTED state"
        );
        disps.modify(ex_it, eosio::same_payer, [&](auto& row) {
            row.offender_account     = dev_it->owner_account;
            row.offender_kind        = 0U; // DEVICE
            row.offender_device_id   = device_id;
            row.target_id            = target_id;
            row.hand_id              = hand_id;
            row.state_seq            = state_seq;
            row.victim_payouts       = actual_victim_payouts;
            row.victim_shortfalls    = unpaid_victim_shortfalls;
            row.victim_liability_spx = l_victim_total;
            row.slashed_total_spx    = z_total;
            row.victim_paid_spx      = victim_distributed;
            row.jackpot_paid_spx     = jp;
            row.burned_spx           = brn;
            row.bounty_paid_spx      = bty;
            row.unpaid_debt_spx      = new_debt;
            row.status               = static_cast<uint8_t>(dispute_status::VERIFIED_SLASHED);
            row.resolved_at          = now;
        });
    } else {
        disp_id = cfg.next_dispute_id++;
        disps.emplace(get_self(), [&](auto& row) {
            row.dispute_id           = disp_id;
            row.dispute_type         = dispute_type;
            row.challenger           = challenger;
            row.offender_account     = dev_it->owner_account;
            row.offender_kind        = 0U; // DEVICE
            row.offender_device_id   = device_id;
            row.target_id            = target_id;
            row.hand_id              = hand_id;
            row.state_seq            = state_seq;
            row.victim_payouts       = actual_victim_payouts;
            row.victim_shortfalls    = unpaid_victim_shortfalls;
            row.victim_liability_spx = l_victim_total;
            row.slashed_total_spx    = z_total;
            row.victim_paid_spx      = victim_distributed;
            row.jackpot_paid_spx     = jp;
            row.burned_spx           = brn;
            row.bounty_paid_spx      = bty;
            row.unpaid_debt_spx      = new_debt;
            row.status               = static_cast<uint8_t>(dispute_status::VERIFIED_SLASHED);
            row.created_at           = now;
            row.resolved_at          = now;
        });
    }

    // If step (a) freed prior collateral while prior debt existed, auto-collect FIFO immediately
    const int64_t post_unenc = std::max<int64_t>(0LL, staked_cur - locked_cur) + unbond_cur;
    if (debt_cur > 0LL && post_unenc > 0LL) {
        const int64_t swept = auto_collect_fifo_slash_debt(
            cfg, 0U, dev_it->owner_account, device_id, std::min(debt_cur, post_unenc)
        );
        int64_t rem_sweep = swept;
        const int64_t from_stk = std::min(rem_sweep, std::max<int64_t>(0LL, staked_cur - locked_cur));
        staked_cur -= from_stk;
        rem_sweep  -= from_stk;
        unbond_cur -= std::min(rem_sweep, unbond_cur);
        debt_cur   -= swept;
    }

    eosio::check(staked_cur >= locked_cur, "staked_spx fell below locked_liability_spx");

    // Unconditional status transition (`01 §4.1 L1480`): never leave offender ACTIVE!
    const uint8_t next_status = (locked_cur > 0LL)
        ? static_cast<uint8_t>(device_status::SUSPENDED)
        : static_cast<uint8_t>(device_status::SLASHED);

    devs.modify(dev_it, eosio::same_payer, [&](auto& row) {
        row.staked_spx             = staked_cur;
        row.locked_liability_spx   = locked_cur;
        row.unbonding_spx          = unbond_cur;
        row.pending_slash_debt_spx = debt_cur;
        row.status                 = next_status;
    });

    botstats_table stats(get_self(), get_self().value);
    auto st_it = stats.find(device_id);
    if (st_it != stats.end()) {
        stats.modify(st_it, eosio::same_payer, [&](auto& row) {
            row.slashes_count  += 1U;
            row.last_updated_at = now;
        });
    }

    stake_slashed_event ev{};
    ev.dispute_id         = disp_id;
    ev.dispute_type       = dispute_type;
    ev.offender_account   = dev_it->owner_account;
    ev.offender_device_id = device_id;
    ev.victim_payouts     = actual_victim_payouts;
    ev.challenger         = challenger;
    ev.victim_paid_spx    = victim_distributed;
    ev.jackpot_paid_spx   = jp;
    ev.burned_spx         = brn;
    ev.bounty_paid_spx    = bty;
    emit_paradice_event(cfg, target_id, 0ULL, hand_id, 0U, "evslash"_n, "stake_slashed", ev);
}

void paradice_contract::release_hand_tv_guardian_bonds(
    const paradice_config& cfg,
    deck_row&              deck
) {
    if (deck.tv_hand_bond_released || deck.guarded_tv_guardian_ids.empty()) {
        return;
    }
    deck.tv_hand_bond_released = true;
    tv_guardians_table guards(get_self(), get_self().value);
    for (uint64_t gid : deck.guarded_tv_guardian_ids) {
        auto g_it = guards.find(gid);
        if (g_it == guards.end()) continue;
        int64_t bond_cur   = g_it->bond_spx;
        int64_t locked_cur = std::max<int64_t>(0LL, g_it->locked_bond_spx - cfg.per_hand_guardian_bond);
        int64_t unbond_cur = g_it->unbonding_spx;
        int64_t debt_cur   = g_it->pending_slash_debt_spx;
        const int64_t avail = std::max<int64_t>(0LL, bond_cur - locked_cur) + unbond_cur;
        if (debt_cur > 0LL && avail > 0LL) {
            const int64_t swept = auto_collect_fifo_slash_debt(
                cfg, 2U, g_it->owner_account, gid, std::min(debt_cur, avail)
            );
            int64_t rem = swept;
            const int64_t from_b = std::min(rem, std::max<int64_t>(0LL, bond_cur - locked_cur));
            bond_cur   -= from_b;
            rem        -= from_b;
            unbond_cur -= std::min(rem, unbond_cur);
            debt_cur   -= swept;
        }
        guards.modify(g_it, eosio::same_payer, [&](auto& row) {
            row.bond_spx               = bond_cur;
            row.locked_bond_spx        = locked_cur;
            row.unbonding_spx          = unbond_cur;
            row.pending_slash_debt_spx = debt_cur;
        });
    }
}

void paradice_contract::release_ticket_bonds(
    const paradice_config& cfg,
    ticket_row&            ticket,
    bool                   release_chip_bond,
    bool                   release_guardian_bond
) {
    if (release_guardian_bond && !ticket.tv_ticket_bond_released) {
        ticket.tv_ticket_bond_released = true;
        tv_guardians_table guards(get_self(), get_self().value);
        for (uint64_t gid : ticket.guarded_tv_guardian_ids) {
            auto g_it = guards.find(gid);
            if (g_it == guards.end()) continue;
            int64_t bond_cur   = g_it->bond_spx;
            int64_t locked_cur = std::max<int64_t>(0LL, g_it->locked_bond_spx - cfg.per_ticket_guardian_bond);
            int64_t unbond_cur = g_it->unbonding_spx;
            int64_t debt_cur   = g_it->pending_slash_debt_spx;
            const int64_t avail = std::max<int64_t>(0LL, bond_cur - locked_cur) + unbond_cur;
            if (debt_cur > 0LL && avail > 0LL) {
                const int64_t swept = auto_collect_fifo_slash_debt(
                    cfg, 2U, g_it->owner_account, gid, std::min(debt_cur, avail)
                );
                int64_t rem = swept;
                const int64_t from_b = std::min(rem, std::max<int64_t>(0LL, bond_cur - locked_cur));
                bond_cur   -= from_b;
                rem        -= from_b;
                unbond_cur -= std::min(rem, unbond_cur);
                debt_cur   -= swept;
            }
            guards.modify(g_it, eosio::same_payer, [&](auto& row) {
                row.bond_spx               = bond_cur;
                row.locked_bond_spx        = locked_cur;
                row.unbonding_spx          = unbond_cur;
                row.pending_slash_debt_spx = debt_cur;
            });
        }
    }

    if (release_chip_bond && !ticket.bond_released) {
        const int64_t hold = ticket.locked_chip_bond_spx;
        ticket.locked_chip_bond_spx = 0LL;
        ticket.bond_released        = true;

        chip_generators_table cgens(get_self(), get_self().value);
        auto cg_it = cgens.find(ticket.chip_id);
        if (cg_it != cgens.end()) {
            int64_t bond_cur   = cg_it->bond_spx;
            int64_t locked_cur = std::max<int64_t>(0LL, cg_it->locked_bond_spx - hold);
            int64_t unbond_cur = cg_it->unbonding_spx;
            int64_t debt_cur   = cg_it->pending_slash_debt_spx;
            const int64_t avail = std::max<int64_t>(0LL, bond_cur - locked_cur) + unbond_cur;
            if (debt_cur > 0LL && avail > 0LL) {
                const int64_t swept = auto_collect_fifo_slash_debt(
                    cfg, 1U, cg_it->owner_account, ticket.chip_id, std::min(debt_cur, avail)
                );
                int64_t rem = swept;
                const int64_t from_b = std::min(rem, std::max<int64_t>(0LL, bond_cur - locked_cur));
                bond_cur   -= from_b;
                rem        -= from_b;
                unbond_cur -= std::min(rem, unbond_cur);
                debt_cur   -= swept;
            }
            cgens.modify(cg_it, eosio::same_payer, [&](auto& row) {
                row.bond_spx               = bond_cur;
                row.locked_bond_spx        = locked_cur;
                row.unbonding_spx          = unbond_cur;
                row.pending_slash_debt_spx = debt_cur;
            });
        }
    }
}

void paradice_contract::reconcile_vault_chair_exit(chair_state& chair) {
    if (chair.vault_id == 0ULL || chair.deployed_spx <= 0LL) {
        return;
    }
    bot_vaults_table vaults(get_self(), get_self().value);
    auto v_it = vaults.find(chair.vault_id);
    eosio::check(v_it != vaults.end(), "chair bot vault not found");

    const int64_t deployed = chair.deployed_spx;
    const int64_t ending   = chair.stack_spx;
    const int64_t pnl      = ending - deployed;

    vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
        row.locked_in_play_spx = std::max<int64_t>(0LL, row.locked_in_play_spx - deployed);
        row.epoch_net_pnl_spx += pnl;
        const int64_t eff_c_first = std::max<int64_t>(
            0LL,
            row.creator_first_loss_spx + std::min<int64_t>(0LL, row.epoch_net_pnl_spx)
        );
        row.epoch_loss_exposure_spx = std::min(row.epoch_loss_exposure_spx, eff_c_first);
    });

    chair.deployed_spx = 0LL;
    chair.stack_spx    = 0LL;
}

void paradice_contract::settle_uncontested_hand_pot(
    paradice_config&          cfg,
    const poker_table_row&    table,
    const deck_row&           deck,
    std::vector<chair_state>& next_chairs,
    uint64_t&                 inout_tseq,
    uint32_t&                 inout_hseq
) {
    std::vector<pots::commitment_entry> entries;
    for (const auto& c : next_chairs) {
        if (c.total_committed_spx > 0LL || c.status == 1U || c.status == 3U || c.status == 4U) {
            entries.push_back(pots::commitment_entry{c.seat_index, c.total_committed_spx, (c.status == 3U)});
        }
    }
    const auto uncalled = pots::refund_uncalled_excess(entries);
    if (uncalled.seat_index != SEAT_NONE && uncalled.amount_spx > 0LL) {
        next_chairs[uncalled.seat_index].stack_spx += uncalled.amount_spx;
    }
    auto slices = pots::build_side_pots(entries);
    const int64_t raked = (table.arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO))
        ? 0LL
        : pots::deduct_paradice_rake(
              slices, table.rake_bps, table.rake_cap_spx, table.no_flop_no_drop, table.street
          );
    if (raked > 0LL) {
        table_backers_table pools(get_self(), get_self().value);
        auto r_it = pools.find("rake.lp"_n.value);
        const bool seeded = (r_it != pools.end() && r_it->lp_shares_supply > 0ULL);
        const auto rdist = pots::split_paradice_rake(
            raked, cfg.rake_lp_share_bps, cfg.rake_chip_share_bps, cfg.rake_jackpot_share_bps,
            deck.qrng_ticket_ids.size(), seeded
        );
        if (rdist.rake_lp_spx > 0LL && r_it != pools.end()) {
            pools.modify(r_it, eosio::same_payer, [&](auto& row) {
                row.total_spx            += rdist.rake_lp_spx;
                row.cumulative_yield_spx += rdist.rake_lp_spx;
            });
        }
        if (rdist.chip_each_spx > 0LL) {
            tickets_table tickets(get_self(), get_self().value);
            chip_generators_table cgens(get_self(), get_self().value);
            for (uint64_t tid : deck.qrng_ticket_ids) {
                auto tk_it = tickets.find(tid);
                if (tk_it != tickets.end()) {
                    auto cg_it = cgens.find(tk_it->chip_id);
                    if (cg_it != cgens.end()) {
                        cgens.modify(cg_it, eosio::same_payer, [&](auto& row) {
                            row.unclaimed_spx_fees += rdist.chip_each_spx;
                        });
                    }
                }
            }
        }
        credit_jackpot_tier("paradice1s"_n, 0LL, rdist.jackpot_spx);
        send_spx_transfer(cfg, cfg.treasury_account, rdist.treasury_spx, "SP8DE Paradice poker rake treasury share");
    }
    for (const auto& sl : slices) {
        if (sl.eligible_seats.empty()) continue;
        const uint8_t wseat = sl.eligible_seats[0U];
        next_chairs[wseat].stack_spx += sl.amount_spx;
        ++inout_tseq;
        ++inout_hseq;
        sp8depoker::pot_winner_share pws{};
        pws.seat_index       = wseat;
        pws.player           = next_chairs[wseat].player;
        pws.amount_won       = sl.amount_spx;
        pws.stack_after      = next_chairs[wseat].stack_spx;
        pws.odd_chip_awarded = false;
        pws.winning_score    = 0U;
        sp8depoker::pot_awarded_event paev{};
        paev.pot_id         = sl.pot_id;
        paev.pot_amount     = sl.amount_spx;
        paev.rake_deducted  = sl.rake_deducted;
        paev.win_reason     = "uncontested";
        paev.eligible_seats = sl.eligible_seats;
        paev.winners.push_back(pws);
        emit_paradice_event(cfg, table.table_id, inout_tseq, table.current_hand_id, inout_hseq, "evpotaward"_n, "pot_awarded", paev);
    }
}

void paradice_contract::conclude_spin_on_fault(
    paradice_config&             cfg,
    poker_tables_table&          ptbls,
    poker_tables_table::const_iterator t_it,
    std::vector<chair_state>&    next_chairs,
    const std::vector<uint8_t>&  healthy_seats,
    uint64_t                     hand_id_for_ev,
    bool                         inc_hand_seq
) {
    eosio::check(t_it->spin_multiplier >= 2U, "V2_SPIN_GO tournament not active");
    const uint16_t mult       = t_it->spin_multiplier;
    const int64_t buyin_b     = t_it->max_buyin_spx;
    const int64_t prize_spx   = static_cast<int64_t>(mult) * buyin_b;
    const int64_t total_pot_b = 3LL * buyin_b;
    const int64_t total_fee   = static_cast<int64_t>((static_cast<__uint128_t>(total_pot_b) * SPIN_DEFAULT_FEE_BPS) / 10000ULL);
    const int64_t b_net       = total_pot_b - total_fee;

    devices_table devs(get_self(), get_self().value);
    int64_t spin_debit_spx = 0LL;
    if (healthy_seats.size() == 1U) {
        const uint8_t survivor_idx = healthy_seats[0U];
        spin_debit_spx = prize_spx;
        for (auto& ch : next_chairs) {
            if (ch.status == 0U) continue;
            if (ch.seat_index == survivor_idx) {
                ch.stack_spx        = prize_spx;
                ch.leave_after_hand = false;
                ch.status           = 1U;
            } else {
                ch.stack_spx = 0LL;
                if (ch.vault_id > 0ULL && ch.deployed_spx > 0LL) {
                    reconcile_vault_chair_exit(ch);
                }
                auto d_it = devs.find(ch.device_id);
                if (d_it != devs.end()) {
                    devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                        if (ch.play_stake_locked_spx > 0LL) {
                            row.locked_liability_spx = std::max<int64_t>(0LL, row.locked_liability_spx - ch.play_stake_locked_spx);
                        }
                        if (row.active_seats_count > 0U) row.active_seats_count -= 1U;
                    });
                }
                const uint8_t sidx = ch.seat_index;
                ch = chair_state{};
                ch.seat_index = sidx;
                ch.status     = 0U;
            }
        }
    } else {
        int64_t sum_stacks = 0LL;
        for (const auto& ch : next_chairs) {
            if (ch.status != 0U && ch.stack_spx > 0LL) {
                sum_stacks += ch.stack_spx;
            }
        }
        const int64_t capped_pool = std::min(sum_stacks, prize_spx);
        for (auto& ch : next_chairs) {
            if (ch.status == 0U) continue;
            const int64_t share_i = (ch.stack_spx > 0LL && sum_stacks > 0LL)
                ? static_cast<int64_t>((static_cast<__uint128_t>(capped_pool) * static_cast<__uint128_t>(ch.stack_spx)) / static_cast<__uint128_t>(sum_stacks))
                : 0LL;
            spin_debit_spx += share_i;
            ch.stack_spx    = share_i;
            if (ch.vault_id > 0ULL && ch.deployed_spx > 0LL) {
                reconcile_vault_chair_exit(ch);
            } else if (share_i > 0LL) {
                send_spx_transfer(cfg, ch.player, share_i, "SP8DE Paradice Spin fault pro-rata cashout");
                ch.stack_spx = 0LL;
            }
            auto d_it = devs.find(ch.device_id);
            if (d_it != devs.end()) {
                devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                    if (ch.play_stake_locked_spx > 0LL) {
                        row.locked_liability_spx = std::max<int64_t>(0LL, row.locked_liability_spx - ch.play_stake_locked_spx);
                    }
                    if (row.active_seats_count > 0U) row.active_seats_count -= 1U;
                });
            }
            const uint8_t sidx = ch.seat_index;
            ch = chair_state{};
            ch.seat_index = sidx;
            ch.status     = 0U;
        }
    }

    table_backers_table pools(get_self(), get_self().value);
    auto sp_it = pools.find("spin.lp"_n.value);
    eosio::check(sp_it != pools.end() && sp_it->total_spx >= spin_debit_spx,
                 "spin.lp insufficient liquidity for Spin fault conclusion");
    pools.modify(sp_it, eosio::same_payer, [&](auto& row) {
        if (t_it->spin_reserved_spx > 0LL) {
            row.reserved_max_payout_spx = std::max<int64_t>(0LL, row.reserved_max_payout_spx - t_it->spin_reserved_spx);
        }
        row.total_spx            -= spin_debit_spx;
        row.cumulative_yield_spx += (b_net - spin_debit_spx);
        if (row.active_reservations_count > 0U) row.active_reservations_count -= 1U;
        if (row.active_reservations_count == 0U) row.oldest_open_round_seq = row.next_round_seq;
    });

    if (total_fee > 0LL) {
        auto r_it = pools.find("rake.lp"_n.value);
        const bool seeded = (r_it != pools.end() && r_it->lp_shares_supply > 0ULL);
        const auto rdist = pots::split_paradice_rake(
            total_fee, cfg.rake_lp_share_bps, cfg.rake_chip_share_bps, cfg.rake_jackpot_share_bps,
            0U, seeded
        );
        if (rdist.rake_lp_spx > 0LL && r_it != pools.end()) {
            pools.modify(r_it, eosio::same_payer, [&](auto& row) {
                row.total_spx            += rdist.rake_lp_spx;
                row.cumulative_yield_spx += rdist.rake_lp_spx;
            });
        }
        credit_jackpot_tier("paradice1s"_n, 0LL, rdist.jackpot_spx);
        send_spx_transfer(cfg, cfg.treasury_account, rdist.treasury_spx, "SP8DE Paradice Spin fee treasury share");
    }

    bool all_chairs_empty = true;
    for (const auto& ch : next_chairs) {
        if (ch.status != 0U) {
            all_chairs_empty = false;
            break;
        }
    }

    uint64_t next_tseq = 0ULL;
    uint32_t next_hseq = 0U;
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.phase             = static_cast<uint8_t>(poker_phase::IDLE);
        row.street            = static_cast<uint8_t>(poker_street_enum::STREET_NONE);
        row.current_hand_id   = 0ULL;
        row.pot_spx           = 0LL;
        row.current_bet_spx   = 0LL;
        row.spin_reserved_spx = 0LL;
        row.spin_multiplier   = 1U;
        row.idle_deadline     = eosio::time_point_sec{};
        if (all_chairs_empty) {
            row.hands_played  = 0ULL;
        }
        row.action_on_seat    = SEAT_NONE;
        row.chairs            = next_chairs;
        row.pots.clear();
        row.table_event_seq  += 1ULL;
        if (inc_hand_seq) {
            row.hand_event_seq += 1U;
        }
        next_tseq             = row.table_event_seq;
        next_hseq             = inc_hand_seq ? row.hand_event_seq : 0U;
    });

    sp8depoker::hand_finished_event ev{};
    ev.end_reason            = "spin_fault_concluded";
    ev.total_pot_distributed = spin_debit_spx;
    ev.uncalled_bet_returned = 0LL;
    ev.rake_collected        = total_fee;
    emit_paradice_event(cfg, t_it->table_id, next_tseq, hand_id_for_ev, next_hseq, "evhandfinish"_n, "hand_finished", ev);
}

void paradice_contract::abort_challenged_hand_and_refund(
    paradice_config&             cfg,
    poker_tables_table&          ptbls,
    poker_tables_table::const_iterator t_it,
    decks_table&                 decks,
    decks_table::const_iterator        dk_it,
    uint8_t                      offender_seat,
    eosio::name                  challenger,
    uint8_t                      dispute_type
) {
    const uint64_t table_id = t_it->table_id;
    const uint64_t hand_id  = t_it->current_hand_id;

    const bool is_spin_table = (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO));
    const bool is_spin_pre_draw = is_spin_table &&
        (t_it->phase == static_cast<uint8_t>(poker_phase::SPIN_MULTIPLIER_DRAW)) &&
        (t_it->spin_multiplier < 2U) &&
        (t_it->hands_played == 0ULL);
    const bool is_spin_post_draw = is_spin_table && !is_spin_pre_draw &&
        (t_it->spin_multiplier >= 2U || t_it->spin_reserved_spx > 0LL || t_it->hands_played > 0ULL);

    if (is_spin_pre_draw && (t_it->spin_reserved_spx > 0LL || t_it->spin_multiplier >= 2U)) {
        const int64_t buyin_b     = t_it->max_buyin_spx;
        const int64_t total_pot_b = 3LL * buyin_b;
        const int64_t total_fee   = static_cast<int64_t>((static_cast<__uint128_t>(total_pot_b) * SPIN_DEFAULT_FEE_BPS) / 10000ULL);
        const int64_t b_net       = total_pot_b - total_fee;
        table_backers_table pools(get_self(), get_self().value);
        auto sp_it = pools.find("spin.lp"_n.value);
        eosio::check(sp_it != pools.end() && sp_it->total_spx >= b_net,
                     "spin.lp solvency invariant violated on challenged abort");
        pools.modify(sp_it, eosio::same_payer, [&](auto& row) {
            row.reserved_max_payout_spx = std::max<int64_t>(0LL, row.reserved_max_payout_spx - t_it->spin_reserved_spx);
            row.total_spx              -= b_net;
            if (row.active_reservations_count > 0U) row.active_reservations_count -= 1U;
            if (row.active_reservations_count == 0U) row.oldest_open_round_seq = row.next_round_seq;
        });
    }

    std::vector<chair_state> next_chairs = t_it->chairs;
    int64_t  offender_forfeited  = 0LL;
    int64_t  offender_play_lock  = 0LL;
    uint64_t offender_device_id  = 0ULL;
    std::vector<std::pair<eosio::name, int64_t>> live_victim_contribs;
    int64_t  live_committed_sum  = 0LL;
    for (auto& ch : next_chairs) {
        if (ch.status == 0U || ch.status == 2U) continue;
        if (ch.seat_index == offender_seat) {
            offender_forfeited   = ch.total_committed_spx;
            offender_play_lock   = ch.play_stake_locked_spx;
            offender_device_id   = ch.device_id;
            ch.street_committed_spx  = 0LL;
            ch.total_committed_spx   = 0LL;
            ch.acted_this_street     = false;
            ch.fold_scalars_pending  = false;
            ch.leave_after_hand      = false;
            ch.play_stake_locked_spx = 0LL;
            if (is_spin_post_draw) {
                ch.stack_spx = 0LL;
                if (ch.vault_id > 0ULL && ch.deployed_spx > 0LL) {
                    reconcile_vault_chair_exit(ch);
                }
                const uint8_t sidx = ch.seat_index;
                ch = chair_state{};
                ch.seat_index = sidx;
                ch.status     = 0U;
            } else {
                ch.status = 2U; // SITTING_OUT
            }
        } else {
            if (ch.status == 1U || ch.status == 4U) {
                live_victim_contribs.emplace_back(ch.player, ch.total_committed_spx);
                live_committed_sum += ch.total_committed_spx;
            }
            ch.stack_spx            += ch.total_committed_spx;
            ch.street_committed_spx  = 0LL;
            ch.total_committed_spx   = 0LL;
            ch.acted_this_street     = false;
            ch.fold_scalars_pending  = false;
            ch.leave_after_hand      = false;
            ch.status                = is_spin_post_draw ? ((ch.stack_spx > 0LL) ? 1U : 2U) : 1U;
        }
    }

    devices_table devs(get_self(), get_self().value);
    if (offender_device_id > 0ULL) {
        auto d_it = devs.find(offender_device_id);
        if (d_it != devs.end()) {
            if (offender_play_lock > 0LL || is_spin_post_draw) {
                devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                    if (offender_play_lock > 0LL) {
                        row.locked_liability_spx = std::max<int64_t>(0LL, row.locked_liability_spx - offender_play_lock);
                    }
                    if (is_spin_post_draw && row.active_seats_count > 0U) {
                        row.active_seats_count -= 1U;
                    }
                });
            }
            // PARA-04: Populate `victims` with non-offending live contenders pro-rata by committed pot contribution
            std::vector<winner_payout_entry> victims;
            if (!is_spin_post_draw && !live_victim_contribs.empty()) {
                const int64_t victim_pool = (offender_forfeited > 0LL) ? offender_forfeited : live_committed_sum;
                if (victim_pool > 0LL) {
                    int64_t allocated = 0LL;
                    for (const auto& [acct, contrib] : live_victim_contribs) {
                        const int64_t sh = (live_committed_sum > 0LL)
                            ? static_cast<int64_t>((static_cast<__uint128_t>(victim_pool) * static_cast<__uint128_t>(contrib)) /
                                                   static_cast<__uint128_t>(live_committed_sum))
                            : (victim_pool / static_cast<int64_t>(live_victim_contribs.size()));
                        victims.push_back(winner_payout_entry{acct, sh});
                        allocated += sh;
                    }
                    const int64_t dust = victim_pool - allocated;
                    if (dust > 0LL && !victims.empty()) {
                        victims[0U].payout_spx += dust;
                    }
                }
            }
            int64_t zero_hold = 0LL;
            const int64_t req_slash = std::max<int64_t>(t_it->required_play_stake_spx, t_it->pot_spx);
            slash_device_non_encumbering(
                cfg, offender_device_id, dispute_type, challenger, table_id, hand_id,
                t_it->state_seq, req_slash, zero_hold,
                is_spin_post_draw ? 0LL : offender_forfeited, victims
            );
        }
    }

    bot_vaults_table vaults(get_self(), get_self().value);
    for (const auto& ch : t_it->chairs) {
        if ((ch.status == 1U || ch.status == 3U || ch.status == 4U) && ch.vault_id > 0ULL) {
            auto v_it = vaults.find(ch.vault_id);
            if (v_it != vaults.end()) {
                vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
                    if (row.active_hands_count > 0U) row.active_hands_count -= 1U;
                });
            }
        }
    }

    tickets_table tickets(get_self(), get_self().value);
    for (uint64_t tid : dk_it->qrng_ticket_ids) {
        auto tk_it = tickets.find(tid);
        if (tk_it != tickets.end()) {
            tickets.modify(tk_it, eosio::same_payer, [&](auto& row) {
                release_ticket_bonds(cfg, row, true, true);
            });
        }
    }

    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        row.slashed_abort   = true;
        row.tv_delay_active = false;
        release_hand_tv_guardian_bonds(cfg, row);
    });

    slot_pks_table spks(get_self(), hand_id);
    for (auto sk_it = spks.begin(); sk_it != spks.end();) {
        sk_it = spks.erase(sk_it);
    }

    if (is_spin_post_draw) {
        const eosio::time_point_sec now = now_sec();
        std::vector<uint8_t> healthy_seats;
        for (auto& ch : next_chairs) {
            if (ch.status != 1U) continue;
            auto d_it = devs.find(ch.device_id);
            const bool healthy = (ch.stack_spx > 0LL) &&
                                 (d_it != devs.end()) &&
                                 (d_it->status == static_cast<uint8_t>(device_status::ACTIVE)) &&
                                 (d_it->pending_slash_debt_spx == 0LL) &&
                                 (!d_it->is_human_session || now < d_it->session_expires_at);
            if (healthy) {
                healthy_seats.push_back(ch.seat_index);
            } else {
                if (d_it != devs.end() && ch.play_stake_locked_spx > 0LL) {
                    devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                        row.locked_liability_spx = std::max<int64_t>(0LL, row.locked_liability_spx - ch.play_stake_locked_spx);
                    });
                }
                ch.play_stake_locked_spx = 0LL;
                ch.status                = 2U;
            }
        }
        if (healthy_seats.size() >= 2U) {
            ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
                row.phase           = static_cast<uint8_t>(poker_phase::IDLE);
                row.street          = static_cast<uint8_t>(poker_street_enum::STREET_NONE);
                row.current_hand_id = 0ULL;
                row.pot_spx         = 0LL;
                row.current_bet_spx = 0LL;
                row.hands_played    = std::max<uint64_t>(row.hands_played, 1ULL);
                row.action_on_seat  = SEAT_NONE;
                row.idle_deadline   = eosio::time_point_sec(now.sec_since_epoch() + SPIN_IDLE_TIMEOUT_SEC);
                row.chairs          = next_chairs;
                row.pots.clear();
                row.table_event_seq += 1ULL;
                row.hand_event_seq  += 1U;
            });
        } else {
            conclude_spin_on_fault(cfg, ptbls, t_it, next_chairs, healthy_seats, hand_id, true);
        }
        return;
    }

    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.phase             = static_cast<uint8_t>(poker_phase::IDLE);
        row.street            = static_cast<uint8_t>(poker_street_enum::STREET_NONE);
        row.current_hand_id   = 0ULL;
        row.pot_spx           = 0LL;
        row.current_bet_spx   = 0LL;
        row.spin_reserved_spx = 0LL;
        row.spin_multiplier   = 1U;
        row.idle_deadline     = eosio::time_point_sec{};
        row.action_on_seat    = SEAT_NONE;
        row.chairs            = next_chairs;
        row.pots.clear();
        row.table_event_seq  += 1ULL;
        row.hand_event_seq   += 1U;
    });
}

// ============================================================================
// 1. GOVERNANCE ACTIONS
// ============================================================================
void paradice_contract::initconfig(
    eosio::name        admin_account,
    eosio::name        spx_token_contract,
    eosio::name        qrandom_contract,
    eosio::name        migrate_contract,
    eosio::name        treasury_account,
    eosio::checksum256 chain_id,
    eosio::public_key  protocol_ca_pubkey,
    eosio::public_key  webauthn_ca_pubkey
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(!cfg_tbl.exists(), "paradice already initialized");
    auto cfg = cfg_tbl.get_or_default(paradice_config{});

    eosio::check(
        has_auth(get_self()) || has_auth(admin_account),
        "missing authority of paradice contract or admin_account"
    );

    eosio::check(eosio::is_account(admin_account), "admin_account does not exist");
    eosio::check(eosio::is_account(spx_token_contract), "spx_token_contract does not exist");
    eosio::check(eosio::is_account(qrandom_contract), "qrandom_contract does not exist");
    eosio::check(eosio::is_account(migrate_contract), "migrate_contract does not exist");
    eosio::check(eosio::is_account(treasury_account), "treasury_account does not exist");

    cfg.admin_account      = admin_account;
    cfg.spx_token_contract = spx_token_contract;
    cfg.qrandom_contract   = qrandom_contract;
    cfg.migrate_contract   = migrate_contract;
    cfg.treasury_account   = treasury_account;
    cfg.chain_id           = chain_id;
    cfg.protocol_ca_pubkey = protocol_ca_pubkey;
    cfg.webauthn_ca_pubkey = webauthn_ca_pubkey;
    cfg_tbl.set(cfg, get_self());

    // Ensure the 4 canonical House LP pools exist in `tablebackers`
    table_backers_table pools(get_self(), get_self().value);
    const std::array<std::pair<eosio::name, uint8_t>, 4> canonical_pools = {{
        {"dice.lp"_n,  static_cast<uint8_t>(pool_id_enum::DICE_LP)},
        {"spin.lp"_n,  static_cast<uint8_t>(pool_id_enum::SPIN_LP)},
        {"rake.lp"_n,  static_cast<uint8_t>(pool_id_enum::RAKE_LP)},
        {"odds.amm"_n, static_cast<uint8_t>(pool_id_enum::ODDS_AMM)}
    }};
    for (const auto& [pid, ptype] : canonical_pools) {
        if (pools.find(pid.value) == pools.end()) {
            const eosio::name pid_copy = pid;
            const uint8_t ptype_copy = ptype;
            pools.emplace(get_self(), [&](auto& row) {
                row.pool_id           = pid_copy;
                row.pool_type         = ptype_copy;
                row.kelly_max_bet_bps = 25U;
                row.corr_cap_bps      = cfg.default_corr_cap_bps;
                row.status            = 0U;
            });
        }
    }
}

void paradice_contract::setcapubkey(
    eosio::public_key protocol_ca_pubkey,
    eosio::public_key webauthn_ca_pubkey
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    (void)protocol_ca_pubkey;
    (void)webauthn_ca_pubkey;
    eosio::check(false, "direct setcapubkey disabled; use queuecapub + >= 48h timelock + execgov");
}

void paradice_contract::settvcomm(
    std::vector<uint8_t> tv_committee_pk,
    uint8_t              tv_threshold_t,
    uint8_t              ticket_ack_quorum
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    (void)tv_committee_pk;
    (void)tv_threshold_t;
    (void)ticket_ack_quorum;
    eosio::check(false, "direct settvcomm disabled; use queuetvcomm + >= 48h timelock + execgov");
}

void paradice_contract::setpause(bool paused) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    cfg.paused = paused;
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::setl1guard(eosio::name l1guardian_account) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    (void)l1guardian_account;
    eosio::check(false, "direct setl1guard disabled; use queuel1guard + >= 48h timelock + execgov");
}

void paradice_contract::setprotcfg(
    uint16_t poker_rake_bps,
    uint16_t rake_lp_share_bps,
    uint16_t rake_chip_share_bps,
    uint16_t rake_jackpot_share_bps,
    uint16_t chip_microfee_bps,
    uint16_t jackpot_levy_bps,
    uint16_t min_first_loss_bps,
    uint32_t arena_tv_delay_sec,
    uint32_t tv_eval_challenge_sec,
    uint32_t tv_reveal_grace_sec
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    (void)poker_rake_bps;
    (void)rake_lp_share_bps;
    (void)rake_chip_share_bps;
    (void)rake_jackpot_share_bps;
    (void)chip_microfee_bps;
    (void)jackpot_levy_bps;
    (void)min_first_loss_bps;
    (void)arena_tv_delay_sec;
    (void)tv_eval_challenge_sec;
    (void)tv_reveal_grace_sec;
    eosio::check(false, "direct setprotcfg disabled; use queueprotcfg + >= 48h timelock + execgov");
}

void paradice_contract::queuecapub(
    eosio::name       caller,
    eosio::public_key protocol_ca_pubkey,
    eosio::public_key webauthn_ca_pubkey,
    uint32_t          delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");

    pendinggov_singleton pending_tbl(get_self(), get_self().value);
    eosio::check(!pending_tbl.exists(), "pending governance proposal already exists");
    const eosio::time_point_sec now = now_sec();
    paradice_pending_gov pending_row{};
    pending_row.pending_id         = static_cast<uint64_t>(now.sec_since_epoch()) + 1ULL;
    pending_row.proposal_type      = 1U;
    pending_row.queued_at          = now;
    pending_row.unlock_at          = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    pending_row.protocol_ca_pubkey = protocol_ca_pubkey;
    pending_row.webauthn_ca_pubkey = webauthn_ca_pubkey;
    pending_tbl.set(pending_row, caller);
}

void paradice_contract::queuetvcomm(
    eosio::name          caller,
    std::vector<uint8_t> tv_committee_pk,
    uint8_t              tv_threshold_t,
    uint8_t              ticket_ack_quorum,
    uint32_t             delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(tv_committee_pk.size() <= 64U, "tv_committee_pk exceeds 64 bytes");

    tv_guardians_table guards(get_self(), get_self().value);
    uint32_t n_comm = 0U;
    for (const auto& g : guards) {
        if (g.status == 0U && g.bond_spx >= cfg.min_tv_guardian_bond_spx && g.pending_slash_debt_spx == 0LL) {
            ++n_comm;
        }
    }
    eosio::check(tv_threshold_t >= 2U, "tv_threshold_t must be >= 2");
    eosio::check(
        tv_threshold_t < ticket_ack_quorum && static_cast<uint32_t>(ticket_ack_quorum) < n_comm,
        "requires tv_threshold_t < ticket_ack_quorum < active n_comm (n_comm >= tv_threshold_t + 2)"
    );
    eosio::check(
        n_comm >= static_cast<uint32_t>(2U * tv_threshold_t - 1U),
        "active guardian committee smaller than 2*t - 1"
    );
    eosio::check(ristretto::ristretto255_is_canonical_vec(tv_committee_pk, false), "invalid Ristretto255 tv_committee_pk");

    pendinggov_singleton pending_tbl(get_self(), get_self().value);
    eosio::check(!pending_tbl.exists(), "pending governance proposal already exists");
    const eosio::time_point_sec now = now_sec();
    paradice_pending_gov pending_row{};
    pending_row.pending_id        = static_cast<uint64_t>(now.sec_since_epoch()) + 2ULL;
    pending_row.proposal_type     = 2U;
    pending_row.queued_at         = now;
    pending_row.unlock_at         = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    pending_row.tv_committee_pk   = tv_committee_pk;
    pending_row.tv_threshold_t    = tv_threshold_t;
    pending_row.ticket_ack_quorum = ticket_ack_quorum;
    pending_tbl.set(pending_row, caller);
}

void paradice_contract::queuel1guard(
    eosio::name caller,
    eosio::name l1guardian_account,
    uint32_t    delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(
        l1guardian_account != eosio::name{} && eosio::is_account(l1guardian_account),
        "l1guardian_account must be a valid existing account"
    );

    pendinggov_singleton pending_tbl(get_self(), get_self().value);
    eosio::check(!pending_tbl.exists(), "pending governance proposal already exists");
    const eosio::time_point_sec now = now_sec();
    paradice_pending_gov pending_row{};
    pending_row.pending_id         = static_cast<uint64_t>(now.sec_since_epoch()) + 3ULL;
    pending_row.proposal_type      = 3U;
    pending_row.queued_at          = now;
    pending_row.unlock_at          = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    pending_row.l1guardian_account = l1guardian_account;
    pending_tbl.set(pending_row, caller);
}

void paradice_contract::queueprotcfg(
    eosio::name caller,
    uint16_t    poker_rake_bps,
    uint16_t    rake_lp_share_bps,
    uint16_t    rake_chip_share_bps,
    uint16_t    rake_jackpot_share_bps,
    uint16_t    chip_microfee_bps,
    uint16_t    jackpot_levy_bps,
    uint16_t    min_first_loss_bps,
    uint32_t    arena_tv_delay_sec,
    uint32_t    tv_eval_challenge_sec,
    uint32_t    tv_reveal_grace_sec,
    uint32_t    delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");

    eosio::check(poker_rake_bps >= 50U && poker_rake_bps <= 100U, "poker_rake_bps must be in 50..100");
    eosio::check(
        static_cast<uint32_t>(rake_lp_share_bps) +
        static_cast<uint32_t>(rake_chip_share_bps) +
        static_cast<uint32_t>(rake_jackpot_share_bps) <= 10000U,
        "rake share bps sum exceeds 10000"
    );
    eosio::check(
        static_cast<uint32_t>(chip_microfee_bps) + static_cast<uint32_t>(jackpot_levy_bps) <= 500U,
        "dice levy bps out of bounds"
    );
    eosio::check(min_first_loss_bps >= 1500U && min_first_loss_bps <= 10000U, "min_first_loss_bps must be >= 1500");
    eosio::check(arena_tv_delay_sec >= 60U && tv_eval_challenge_sec >= 5U && tv_reveal_grace_sec >= 15U, "invalid TV timers");

    pendinggov_singleton pending_tbl(get_self(), get_self().value);
    eosio::check(!pending_tbl.exists(), "pending governance proposal already exists");
    const eosio::time_point_sec now = now_sec();
    paradice_pending_gov pending_row{};
    pending_row.pending_id             = static_cast<uint64_t>(now.sec_since_epoch()) + 4ULL;
    pending_row.proposal_type          = 4U;
    pending_row.queued_at              = now;
    pending_row.unlock_at              = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    pending_row.poker_rake_bps         = poker_rake_bps;
    pending_row.rake_lp_share_bps      = rake_lp_share_bps;
    pending_row.rake_chip_share_bps    = rake_chip_share_bps;
    pending_row.rake_jackpot_share_bps = rake_jackpot_share_bps;
    pending_row.chip_microfee_bps      = chip_microfee_bps;
    pending_row.jackpot_levy_bps       = jackpot_levy_bps;
    pending_row.min_first_loss_bps     = min_first_loss_bps;
    pending_row.arena_tv_delay_sec     = arena_tv_delay_sec;
    pending_row.tv_eval_challenge_sec  = tv_eval_challenge_sec;
    pending_row.tv_reveal_grace_sec    = tv_reveal_grace_sec;
    pending_tbl.set(pending_row, caller);
}

void paradice_contract::queuepoolcfg(
    eosio::name caller,
    eosio::name pool_id,
    int64_t     max_pool_cap_spx,
    int64_t     target_reserve_spx,
    uint32_t    cooldown_sec,
    uint16_t    kelly_frac_bps,
    uint16_t    corr_cap_bps,
    bool        paused,
    uint32_t    delay_sec
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");
    eosio::check(delay_sec >= MIN_ADMIN_TIMELOCK_SEC, "timelock delay must be >= 48 hours");
    eosio::check(
        kelly_frac_bps > 0U && kelly_frac_bps <= 10000U && corr_cap_bps <= 10000U,
        "invalid Kelly or correlation bps"
    );
    table_backers_table pools(get_self(), get_self().value);
    eosio::check(pools.find(pool_id.value) != pools.end(), "LP pool_id not found");

    pendinggov_singleton pending_tbl(get_self(), get_self().value);
    eosio::check(!pending_tbl.exists(), "pending governance proposal already exists");
    const eosio::time_point_sec now = now_sec();
    paradice_pending_gov pending_row{};
    pending_row.pending_id         = static_cast<uint64_t>(now.sec_since_epoch()) + 5ULL;
    pending_row.proposal_type      = 5U;
    pending_row.queued_at          = now;
    pending_row.unlock_at          = eosio::time_point_sec(now.sec_since_epoch() + delay_sec);
    pending_row.pool_id            = pool_id;
    pending_row.max_pool_cap_spx   = max_pool_cap_spx;
    pending_row.target_reserve_spx = target_reserve_spx;
    pending_row.cooldown_sec       = cooldown_sec;
    pending_row.kelly_frac_bps     = kelly_frac_bps;
    pending_row.corr_cap_bps       = corr_cap_bps;
    pending_row.pool_paused        = paused;
    pending_tbl.set(pending_row, caller);
}

void paradice_contract::execgov(eosio::name caller, uint64_t pending_id) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");

    pendinggov_singleton pending_tbl(get_self(), get_self().value);
    eosio::check(pending_tbl.exists(), "no pending governance proposal");
    const auto pending_row = pending_tbl.get();
    eosio::check(pending_row.pending_id == pending_id, "pending_id mismatch");
    eosio::check(
        now_sec().sec_since_epoch() >= pending_row.unlock_at.sec_since_epoch(),
        "governance timelock unlock_at has not elapsed"
    );

    if (pending_row.proposal_type == 1U) {
        cfg.protocol_ca_pubkey = pending_row.protocol_ca_pubkey;
        cfg.webauthn_ca_pubkey = pending_row.webauthn_ca_pubkey;
        cfg_tbl.set(cfg, get_self());
    } else if (pending_row.proposal_type == 2U) {
        cfg.tv_committee_pk   = pending_row.tv_committee_pk;
        cfg.tv_threshold_t    = pending_row.tv_threshold_t;
        cfg.ticket_ack_quorum = pending_row.ticket_ack_quorum;
        cfg_tbl.set(cfg, get_self());
    } else if (pending_row.proposal_type == 3U) {
        cfg.l1guardian_account = pending_row.l1guardian_account;
        cfg_tbl.set(cfg, get_self());
    } else if (pending_row.proposal_type == 4U) {
        cfg.default_poker_rake_bps = pending_row.poker_rake_bps;
        cfg.rake_lp_share_bps      = pending_row.rake_lp_share_bps;
        cfg.rake_chip_share_bps    = pending_row.rake_chip_share_bps;
        cfg.rake_jackpot_share_bps = pending_row.rake_jackpot_share_bps;
        cfg.chip_microfee_bps      = pending_row.chip_microfee_bps;
        cfg.jackpot_levy_bps       = pending_row.jackpot_levy_bps;
        cfg.min_first_loss_bps     = pending_row.min_first_loss_bps;
        cfg.arena_tv_delay_sec     = pending_row.arena_tv_delay_sec;
        cfg.tv_eval_challenge_sec  = pending_row.tv_eval_challenge_sec;
        cfg.tv_reveal_grace_sec    = pending_row.tv_reveal_grace_sec;
        cfg_tbl.set(cfg, get_self());
    } else if (pending_row.proposal_type == 5U) {
        table_backers_table pools(get_self(), get_self().value);
        auto p_it = pools.find(pending_row.pool_id.value);
        eosio::check(p_it != pools.end(), "LP pool_id not found");
        pools.modify(p_it, eosio::same_payer, [&](auto& row) {
            row.kelly_max_bet_bps = pending_row.kelly_frac_bps;
            row.corr_cap_bps      = pending_row.corr_cap_bps;
            row.status            = pending_row.pool_paused ? 1U : 0U;
        });
    } else {
        eosio::check(false, "unknown governance proposal_type");
    }

    pending_tbl.remove();
}

void paradice_contract::cancelgov(eosio::name caller, uint64_t pending_id) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(caller == cfg.admin_account, "caller must be admin_account");

    pendinggov_singleton pending_tbl(get_self(), get_self().value);
    eosio::check(pending_tbl.exists(), "no pending governance proposal");
    const auto pending_row = pending_tbl.get();
    eosio::check(pending_row.pending_id == pending_id, "pending_id mismatch");
    pending_tbl.remove();
}

// ============================================================================
// 2. ACTOR 1: TABLE BACKERS (`dice.lp`, `spin.lp`, `rake.lp`, `odds.amm`)
// ============================================================================
void paradice_contract::setpoolcfg(
    eosio::name pool_id,
    uint16_t    kelly_max_bet_bps,
    uint16_t    corr_cap_bps,
    uint8_t     status
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice not initialized");
    const auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    (void)pool_id;
    (void)kelly_max_bet_bps;
    (void)corr_cap_bps;
    (void)status;
    eosio::check(false, "direct setpoolcfg disabled; use queuepoolcfg + >= 48h timelock + execgov");
}

void paradice_contract::reqlpwithdr(
    eosio::name backer,
    eosio::name pool_id,
    uint64_t    shares_to_burn
) {
    require_auth(eosio::permission_level{backer, "active"_n});
    eosio::check(shares_to_burn > 0ULL, "shares_to_burn must be positive");

    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    table_backers_table pools(get_self(), get_self().value);
    auto p_it = pools.find(pool_id.value);
    eosio::check(p_it != pools.end() && p_it->lp_shares_supply >= shares_to_burn + MINIMUM_LIQUIDITY,
                 "LP pool not found or withdrawal breaches MINIMUM_LIQUIDITY");

    const int64_t active_nav_spx = std::max<int64_t>(0LL, p_it->total_spx - p_it->pending_withdraw_spx);
    const int64_t locked_nav_spx = static_cast<int64_t>(
        (static_cast<__uint128_t>(shares_to_burn) * static_cast<__uint128_t>(active_nav_spx)) /
        static_cast<__uint128_t>(p_it->lp_shares_supply)
    );
    eosio::check(locked_nav_spx > 0LL, "shares_to_burn yields zero SPX NAV");

    lp_positions_table pos(get_self(), pool_id.value);
    auto pos_it = pos.find(backer.value);
    eosio::check(pos_it != pos.end() && pos_it->shares >= shares_to_burn, "insufficient LP shares");

    pos.modify(pos_it, eosio::same_payer, [&](auto& row) {
        row.shares -= shares_to_burn;
    });

    // PARA-10: Immediately segregate `shares_to_burn` & `locked_nav_spx` out of active underwriting supply
    // so queued shares stop underwriting new rounds and stop accruing post-request yield!
    pools.modify(p_it, eosio::same_payer, [&](auto& row) {
        row.lp_shares_supply        -= shares_to_burn;
        row.pending_withdraw_shares += shares_to_burn;
        row.pending_withdraw_spx    += locked_nav_spx;
    });

    // Snapshot active blocking round_ids / market_ids / spin tables to prevent head-of-line blocking
    std::vector<uint64_t> blocking_ids;
    if (pool_id == "odds.amm"_n) {
        bet_books_table books(get_self(), get_self().value);
        for (const auto& m : books) {
            if ((m.amm_seq_opened || m.table_backer_amm_spx > 0LL) &&
                m.status != static_cast<uint8_t>(market_status::SETTLED) &&
                m.status != static_cast<uint8_t>(market_status::CANCELLED_REFUNDED)) {
                blocking_ids.push_back(m.market_id);
                if (blocking_ids.size() >= 128U) break;
            }
        }
    } else if (pool_id == "dice.lp"_n) {
        dice_rounds_table rounds(get_self(), get_self().value);
        auto by_st = rounds.get_index<"bystatus"_n>();
        for (auto it = by_st.lower_bound(static_cast<uint64_t>(round_status::LOCKED_AWAITING_REVEAL));
             it != by_st.end() && it->status == static_cast<uint8_t>(round_status::LOCKED_AWAITING_REVEAL);
             ++it) {
            blocking_ids.push_back(it->round_id);
            if (blocking_ids.size() >= 128U) break;
        }
    } else if (pool_id == "spin.lp"_n) {
        poker_tables_table ptbls(get_self(), get_self().value);
        for (const auto& t : ptbls) {
            if (t.arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO) &&
                (t.spin_reserved_spx > 0LL || t.spin_multiplier >= 2U)) {
                blocking_ids.push_back(t.table_id);
                if (blocking_ids.size() >= 128U) break;
            }
        }
    }

    const eosio::time_point_sec now = now_sec();
    const uint64_t req_id = cfg.next_withdraw_req_id++;
    cfg_tbl.set(cfg, get_self());

    lp_withdraw_q_table wq(get_self(), pool_id.value);
    wq.emplace(backer, [&](auto& row) {
        row.req_id                   = req_id;
        row.backer                   = backer;
        row.shares_locked            = shares_to_burn;
        row.locked_nav_spx           = locked_nav_spx;
        row.eligible_after_round_seq = (p_it->next_round_seq > 0ULL) ? (p_it->next_round_seq - 1ULL) : 0ULL;
        row.blocking_ref_ids         = blocking_ids;
        row.requested_at             = now;
        row.unlock_at                = eosio::time_point_sec(now.sec_since_epoch() + cfg.lp_withdraw_cooldown_sec);
        row.status                   = 0U; // PENDING
    });
}

void paradice_contract::claimlpwd(
    eosio::name backer,
    eosio::name pool_id,
    uint64_t    req_id
) {
    require_auth(eosio::permission_level{backer, "active"_n});

    config_singleton cfg_tbl(get_self(), get_self().value);
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    table_backers_table pools(get_self(), get_self().value);
    auto p_it = pools.find(pool_id.value);
    eosio::check(p_it != pools.end() && (p_it->lp_shares_supply + p_it->pending_withdraw_shares) > 0ULL, "LP pool empty");

    lp_withdraw_q_table wq(get_self(), pool_id.value);
    auto q_it = wq.find(req_id);
    eosio::check(q_it != wq.end() && q_it->backer == backer && q_it->status == 0U, "pending LP withdraw request not found");
    eosio::check(now_sec() >= q_it->unlock_at, "LP withdraw cooldown has not elapsed");

    // PARA-10: Per-tournament/per-round snapshotted `blocking_ref_ids` check (new post-request Spins NEVER freeze earlier withdrawals!)
    const bool list_truncated = (q_it->blocking_ref_ids.size() >= 128U);
    const bool fast_path = p_it->oldest_open_round_seq > q_it->eligible_after_round_seq ||
                           p_it->active_reservations_count == 0U;
    if (list_truncated && !fast_path) {
        eosio::check(false, "snapshotted LP reservations (>128) still draining");
    }
    if (!fast_path) {
        for (uint64_t ref_id : q_it->blocking_ref_ids) {
            if (pool_id == "odds.amm"_n) {
                bet_books_table books(get_self(), get_self().value);
                auto m_it = books.find(ref_id);
                if (m_it != books.end()) {
                    eosio::check(
                        m_it->status == static_cast<uint8_t>(market_status::SETTLED) ||
                        m_it->status == static_cast<uint8_t>(market_status::CANCELLED_REFUNDED),
                        "snapshotted odds.amm market still live"
                    );
                }
            } else if (pool_id == "dice.lp"_n) {
                dice_rounds_table rounds(get_self(), get_self().value);
                auto r_it = rounds.find(ref_id);
                if (r_it != rounds.end()) {
                    eosio::check(
                        r_it->status == static_cast<uint8_t>(round_status::RESOLVED) ||
                        r_it->status == static_cast<uint8_t>(round_status::ABORTED_REFUNDED),
                        "snapshotted dice.lp round still live"
                    );
                }
            } else if (pool_id == "spin.lp"_n) {
                poker_tables_table ptbls(get_self(), get_self().value);
                auto t_it = ptbls.find(ref_id);
                if (t_it != ptbls.end()) {
                    eosio::check(
                        t_it->spin_reserved_spx == 0LL && t_it->spin_multiplier < 2U,
                        "cannot claim spin.lp withdrawal while Spin-and-Go tournament is active"
                    );
                }
            }
        }
    }

    const uint64_t total_shares_all = p_it->lp_shares_supply + p_it->pending_withdraw_shares;
    const int64_t pro_rata_cap = static_cast<int64_t>(
        (static_cast<__uint128_t>(q_it->shares_locked) * static_cast<__uint128_t>(p_it->total_spx)) /
        static_cast<__uint128_t>(total_shares_all)
    );
    const int64_t payout_spx = (q_it->locked_nav_spx > 0LL)
        ? std::min(q_it->locked_nav_spx, pro_rata_cap)
        : pro_rata_cap;
    const int64_t avail_spx = p_it->total_spx - p_it->reserved_max_payout_spx;
    eosio::check(payout_spx > 0LL && payout_spx <= avail_spx, "payout exceeds unreserved LP liquidity");

    pools.modify(p_it, eosio::same_payer, [&](auto& row) {
        row.total_spx               -= payout_spx;
        row.pending_withdraw_shares  = (row.pending_withdraw_shares >= q_it->shares_locked)
            ? (row.pending_withdraw_shares - q_it->shares_locked)
            : 0ULL;
        row.pending_withdraw_spx     = std::max<int64_t>(0LL, row.pending_withdraw_spx - q_it->locked_nav_spx);
    });
    wq.modify(q_it, eosio::same_payer, [&](auto& row) {
        row.status = 1U; // CLAIMED
    });

    send_spx_transfer(cfg, backer, payout_spx, "SP8DE Paradice LP share NAV redemption");
}

// ============================================================================
// 3. `on_spx_transfer` — 12 CANONICAL MEMO INGRESS ROUTER
// ============================================================================
void paradice_contract::on_spx_transfer(
    eosio::name   from,
    eosio::name   to,
    eosio::asset  quantity,
    std::string   memo
) {
    if (to != get_self() || from == get_self()) {
        return;
    }

    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice config not initialized");
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");
    eosio::check(get_first_receiver() == cfg.spx_token_contract, "untrusted SPX token contract");
    eosio::check(memo.size() <= 512U, "memo exceeds 512 bytes");
    eosio::check(
        quantity.is_valid() && (quantity.symbol == SPX_SYMBOL || quantity.symbol == SPAX_SYMBOL) && quantity.amount > 0LL,
        "transfer quantity must be positive 4,SPAX or 4,SPX"
    );

    const int64_t qty = quantity.amount;
    if (memo == "l1guardian 50% slash jackpot") {
        eosio::check(
            cfg.l1guardian_account != eosio::name{} && from == cfg.l1guardian_account,
            "l1guardian slash jackpot transfer must originate from configured l1guardian_account"
        );
        credit_jackpot_tier("paradice1s"_n, qty, 0LL);
        return;
    }

    const auto parts = split_memo_colon(memo);
    eosio::check(!parts.empty() && !parts[0U].empty(), "missing transfer memo tag");
    const std::string& tag = parts[0U];
    const eosio::time_point_sec now = now_sec();

    // 1. `"lp_deposit:<pool_id>"` (or `"lpdeposit:<pool_id>"`)
    if (tag == "lp_deposit" || tag == "lpdeposit") {
        eosio::check(parts.size() == 2U, "memo format: lp_deposit:<pool_id>");
        eosio::check(qty >= MIN_SPX_ACTION_STAKE, "LP deposit must be >= 1.0000 SPX");
        const eosio::name pool_id(parts[1U]);
        table_backers_table pools(get_self(), get_self().value);
        auto p_it = pools.find(pool_id.value);
        eosio::check(p_it != pools.end() && p_it->status == 0U, "LP pool not active for deposits");

        uint64_t minted_shares = 0ULL;
        uint64_t dead_shares   = 0ULL;
        const int64_t eff_nav_spx = std::max<int64_t>(0LL, p_it->total_spx - p_it->pending_withdraw_spx);
        if (p_it->lp_shares_supply == 0ULL && p_it->pending_withdraw_shares == 0ULL) {
            // PARA-15: Permanently lock `MINIMUM_LIQUIDITY` dead shares to `eosio.null` on genesis deposit
            eosio::check(qty >= MIN_GENESIS_LP_SPX && static_cast<uint64_t>(qty) > MINIMUM_LIQUIDITY,
                         "genesis LP deposit must be >= 1000.0000 SPX");
            dead_shares   = MINIMUM_LIQUIDITY;
            minted_shares = static_cast<uint64_t>(qty) - MINIMUM_LIQUIDITY;
        } else {
            eosio::check(p_it->lp_shares_supply > 0ULL && eff_nav_spx > 0LL, "corrupted LP NAV state");
            minted_shares = static_cast<uint64_t>(
                (static_cast<__uint128_t>(qty) * static_cast<__uint128_t>(p_it->lp_shares_supply)) /
                static_cast<__uint128_t>(eff_nav_spx)
            );
            eosio::check(minted_shares > 0ULL, "deposit too small to mint >= 1 LP share");
        }

        eosio::check(
            p_it->total_spx <= INT64_MAX - qty &&
                p_it->lp_shares_supply <= UINT64_MAX - (dead_shares + minted_shares),
            "LP pool deposit overflow"
        );
        pools.modify(p_it, eosio::same_payer, [&](auto& row) {
            row.total_spx        += qty;
            row.lp_shares_supply += (dead_shares + minted_shares);
        });

        lp_positions_table pos(get_self(), pool_id.value);
        if (dead_shares > 0ULL) {
            auto null_it = pos.find("eosio.null"_n.value);
            if (null_it == pos.end()) {
                pos.emplace(get_self(), [&](auto& row) {
                    row.backer          = "eosio.null"_n;
                    row.shares          = dead_shares;
                    row.deposited_spx   = static_cast<int64_t>(dead_shares);
                    row.last_deposit_at = now;
                });
            } else {
                pos.modify(null_it, eosio::same_payer, [&](auto& row) {
                    row.shares += dead_shares;
                });
            }
        }
        auto pos_it = pos.find(from.value);
        if (pos_it == pos.end()) {
            pos.emplace(get_self(), [&](auto& row) {
                row.backer          = from;
                row.shares          = minted_shares;
                row.deposited_spx   = qty;
                row.last_deposit_at = now;
            });
        } else {
            eosio::check(
                pos_it->shares <= UINT64_MAX - minted_shares &&
                    pos_it->deposited_spx <= INT64_MAX - qty,
                "LP position deposit overflow"
            );
            pos.modify(pos_it, eosio::same_payer, [&](auto& row) {
                row.shares          += minted_shares;
                row.deposited_spx   += qty;
                row.last_deposit_at  = now;
            });
        }
        return;
    }

    // 2. `"tvguard_bond:<guardian_id>"`
    if (tag == "tvguard_bond") {
        eosio::check(parts.size() == 2U, "memo format: tvguard_bond:<guardian_id>");
        const uint64_t gid = parse_u64_strict(parts[1U], "invalid guardian_id");
        tv_guardians_table guards(get_self(), get_self().value);
        auto g_it = guards.find(gid);
        eosio::check(g_it != guards.end(), "tvguardian not found");

        int64_t bond_cur   = g_it->bond_spx;
        int64_t locked_cur = g_it->locked_bond_spx;
        int64_t unbond_cur = g_it->unbonding_spx;
        int64_t debt_cur   = g_it->pending_slash_debt_spx;
        int64_t rem_qty    = qty;

        if (debt_cur > 0LL) {
            const int64_t unenc = std::max<int64_t>(0LL, bond_cur - locked_cur);
            const int64_t cap   = std::min(debt_cur, unenc + rem_qty + unbond_cur);
            const int64_t swept = auto_collect_fifo_slash_debt(cfg, 2U, g_it->owner_account, gid, cap);
            int64_t rem = swept;
            const int64_t from_b = std::min(rem, unenc);
            bond_cur -= from_b; rem -= from_b;
            const int64_t from_q = std::min(rem, rem_qty);
            rem_qty  -= from_q; rem -= from_q;
            unbond_cur -= std::min(rem, unbond_cur);
            debt_cur -= swept;
        }
        bond_cur += rem_qty;
        guards.modify(g_it, eosio::same_payer, [&](auto& row) {
            row.bond_spx               = bond_cur;
            row.unbonding_spx          = unbond_cur;
            row.pending_slash_debt_spx = debt_cur;
            if (debt_cur == 0LL && bond_cur >= cfg.min_tv_guardian_bond_spx && row.status == 2U) {
                row.status = 0U;
            }
        });
        return;
    }

    // 3. `"dev_stake:<device_id>"` (or `"botbond:<device_id>"`)
    if (tag == "dev_stake" || tag == "botbond") {
        eosio::check(parts.size() == 2U, "memo format: dev_stake:<device_id>");
        const uint64_t dev_id = parse_u64_strict(parts[1U], "invalid device_id");
        devices_table devs(get_self(), get_self().value);
        auto d_it = devs.find(dev_id);
        eosio::check(d_it != devs.end(), "device_id not found");

        int64_t staked_cur = d_it->staked_spx;
        int64_t locked_cur = d_it->locked_liability_spx;
        int64_t unbond_cur = d_it->unbonding_spx;
        int64_t debt_cur   = d_it->pending_slash_debt_spx;
        int64_t rem_qty    = qty;

        if (debt_cur > 0LL) {
            const int64_t unenc = std::max<int64_t>(0LL, staked_cur - locked_cur);
            const int64_t cap   = std::min(debt_cur, unenc + rem_qty + unbond_cur);
            const int64_t swept = auto_collect_fifo_slash_debt(cfg, 0U, d_it->owner_account, dev_id, cap);
            int64_t rem = swept;
            const int64_t from_s = std::min(rem, unenc);
            staked_cur -= from_s; rem -= from_s;
            const int64_t from_q = std::min(rem, rem_qty);
            rem_qty    -= from_q; rem -= from_q;
            unbond_cur -= std::min(rem, unbond_cur);
            debt_cur   -= swept;
        }
        staked_cur += rem_qty;
        uint8_t next_st = d_it->status;
        if (next_st == static_cast<uint8_t>(device_status::SUSPENDED) &&
            locked_cur == 0LL && (debt_cur == 0LL || staked_cur == 0LL)) {
            next_st = static_cast<uint8_t>(device_status::SLASHED);
        }
        devs.modify(d_it, eosio::same_payer, [&](auto& row) {
            row.staked_spx             = staked_cur;
            row.unbonding_spx          = unbond_cur;
            row.pending_slash_debt_spx = debt_cur;
            row.status                 = next_st;
        });
        return;
    }

    // 4. `"pjoin:<table_id>:<seat_idx>:<device_id>:<vault_id>"`
    //    (also supports `"tablejoin"`, `"spinbuyin"`, `"arenaentry"`, and 1-Tap `"buyin:<table_id>:<seat_idx>"`
    //     or `device_id == 0` binding an active `authsession` gameplay key!)
    if (tag == "pjoin" || tag == "tablejoin" || tag == "spinbuyin" || tag == "arenaentry" || tag == "buyin") {
        uint64_t table_id  = 0ULL;
        uint64_t seat_u64  = 0ULL;
        uint64_t device_id = 0ULL;
        uint64_t vault_id  = 0ULL;
        if (tag == "buyin") {
            eosio::check(parts.size() == 3U || parts.size() == 5U, "memo format: buyin:<table_id>:<seat_idx>");
            table_id = parse_u64_strict(parts[1U], "invalid table_id");
            seat_u64 = parse_u64_strict(parts[2U], "invalid seat_idx");
            if (parts.size() == 5U) {
                device_id = parse_u64_strict(parts[3U], "invalid device_id");
                vault_id  = parse_u64_strict(parts[4U], "invalid vault_id");
            }
        } else {
            eosio::check(parts.size() == 5U, "memo format: pjoin:<table_id>:<seat_idx>:<device_id>:<vault_id>");
            table_id  = parse_u64_strict(parts[1U], "invalid table_id");
            seat_u64  = parse_u64_strict(parts[2U], "invalid seat_idx");
            device_id = parse_u64_strict(parts[3U], "invalid device_id");
            vault_id  = parse_u64_strict(parts[4U], "invalid vault_id");
        }

        poker_tables_table ptbls(get_self(), get_self().value);
        auto t_it = ptbls.find(table_id);
        eosio::check(t_it != ptbls.end() && t_it->status == 0U, "poker table not open");
        eosio::check(t_it->phase == static_cast<uint8_t>(poker_phase::IDLE), "can only pjoin while table is IDLE");
        eosio::check(
            t_it->arena_variant != static_cast<uint8_t>(arena_variant::V2_SPIN_GO) ||
                (t_it->hands_played == 0ULL && t_it->spin_multiplier == 1U && t_it->spin_reserved_spx == 0LL),
            "cannot join active V2_SPIN_GO tournament"
        );
        eosio::check(seat_u64 < t_it->max_seats && seat_u64 < t_it->chairs.size(), "seat_idx out of bounds");
        eosio::check(t_it->chairs[seat_u64].status == 0U, "chair is not EMPTY");
        eosio::check(qty >= t_it->min_buyin_spx && qty <= t_it->max_buyin_spx, "buyin outside [min_buyin_spx, max_buyin_spx]");

        bool is_authsession_buyin = false;
        eosio::public_key bound_pubkey{};
        devices_table devs(get_self(), get_self().value);
        if (device_id == 0ULL) {
            eosio::check(vault_id == 0ULL, "authsession buyin cannot attach a bot vault");
            // PARA-04: ALL V4 variants (`V4_CHAMPIONSHIP` AND `V4_MAN_VS_MACHINE`) require collateralized Play Stake (`!authsession`)
            eosio::check(
                !is_v4_variant(t_it->arena_variant),
                "V4 Arena variants reject zero-stake authsession seats"
            );
            sessions_table sess_tbl(get_self(), get_self().value);
            auto by_pt = sess_tbl.get_index<"byplayertbl"_n>();
            const uint128_t pt_key = (static_cast<uint128_t>(from.value) << 64U) | static_cast<uint128_t>(table_id);
            bool found_sess = false;
            for (auto s_it = by_pt.lower_bound(pt_key);
                 s_it != by_pt.end() && s_it->by_player_table() == pt_key;
                 ++s_it) {
                if (s_it->seat_index == static_cast<uint8_t>(seat_u64) &&
                    s_it->status == static_cast<uint8_t>(gameplay_session_status::ACTIVE)) {
                    eosio::check(now < s_it->expires_at, "gameplay session key has expired");
                    device_id   = s_it->device_id;
                    bound_pubkey = s_it->session_pubkey;
                    found_sess  = true;
                    break;
                }
            }
            eosio::check(found_sess && device_id > 0ULL, "no active authsession found for (player, table_id, seat_idx)");
            is_authsession_buyin = true;
        }

        int64_t seated_sum = 0LL;
        for (const auto& ch : t_it->chairs) {
            if (ch.status != 0U) {
                eosio::check(ch.device_id != device_id, "device already seated on this table");
                seated_sum += ch.stack_spx;
            }
        }
        eosio::check(seated_sum + qty <= t_it->required_play_stake_spx, "table-chip sum cap exceeded");

        auto d_it = devs.find(device_id);
        eosio::check(d_it != devs.end(), "device_id not found");
        eosio::check(d_it->owner_account == from, "device owner_account must match depositor");
        eosio::check(
            d_it->status == static_cast<uint8_t>(device_status::ACTIVE) && d_it->pending_slash_debt_spx == 0LL,
            "device not ACTIVE or has unpaid slash debt"
        );
        if (d_it->is_human_session) {
            eosio::check(d_it->active_seats_count == 0U && now < d_it->session_expires_at, "human session exclusivity or TTL check failed");
        }
        int64_t lock_stake_spx = 0LL;
        if (!is_authsession_buyin) {
            eosio::check(
                d_it->staked_spx - d_it->locked_liability_spx >= t_it->required_play_stake_spx,
                "insufficient unencumbered Play Stake on device"
            );
            lock_stake_spx = t_it->required_play_stake_spx;
            bound_pubkey   = d_it->device_pubkey;
        }

        // Strict V4 Vault Isolation (`01 §3.4 L1102`)
        if (vault_id > 0ULL) {
            bot_vaults_table vaults(get_self(), get_self().value);
            auto v_it = vaults.find(vault_id);
            eosio::check(v_it != vaults.end(), "vault_id not found");
            eosio::check(
                v_it->bot_device_id == device_id && v_it->creator_account == from,
                "vault bot_device_id / creator_account binding mismatch"
            );
            if (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V4_CHAMPIONSHIP)) {
                eosio::check(
                    v_it->is_frozen_championship && v_it->frozen_rule_hash == t_it->rule_hash,
                    "V4_CHAMPIONSHIP requires frozen vault with matching frozen_rule_hash"
                );
            } else {
                eosio::check(!v_it->is_frozen_championship, "frozen championship vault restricted to V4_CHAMPIONSHIP");
            }
        } else {
            eosio::check(
                t_it->arena_variant != static_cast<uint8_t>(arena_variant::V4_CHAMPIONSHIP),
                "V4_CHAMPIONSHIP rejects unvaulted seats (vault_id == 0)"
            );
        }

        devs.modify(d_it, eosio::same_payer, [&](auto& row) {
            row.locked_liability_spx += lock_stake_spx;
            row.active_seats_count   += 1U;
        });

        uint64_t next_tseq = 0ULL;
        ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            auto& ch                 = row.chairs[seat_u64];
            ch.seat_index            = static_cast<uint8_t>(seat_u64);
            ch.player                = from;
            ch.device_id             = device_id;
            ch.device_pubkey         = bound_pubkey;
            ch.vault_id              = vault_id;
            ch.stack_spx             = qty;
            ch.deployed_spx          = 0LL;
            ch.play_stake_locked_spx = lock_stake_spx;
            ch.street_committed_spx  = 0LL;
            ch.total_committed_spx   = 0LL;
            ch.time_bank_rem_sec     = 30U;
            ch.consecutive_timeouts  = 0U;
            ch.status                = 1U; // ACTIVE
            ch.leave_after_hand      = false;
            ch.fold_scalars_pending  = false;
            row.table_event_seq     += 1ULL;
            next_tseq                = row.table_event_seq;
        });

        sp8depoker::player_joined_event ev{};
        ev.seat_index       = static_cast<uint8_t>(seat_u64);
        ev.player           = from;
        ev.buyin_amount     = qty;
        ev.stack_after      = qty;
        ev.seat_status      = "active";
        ev.ephemeral_pubkey = bound_pubkey;
        emit_paradice_event(cfg, table_id, next_tseq, 0ULL, 0U, "evplayerjoin"_n, "player_joined", ev);
        cfg_tbl.set(cfg, get_self());
        return;
    }

    // 5. `"prebuy:<table_id>:<seat_idx>"`
    if (tag == "prebuy") {
        eosio::check(parts.size() == 3U, "memo format: prebuy:<table_id>:<seat_idx>");
        eosio::check(qty >= MIN_SPX_ACTION_STAKE, "prebuy deposit must be >= 1.0000 SPX");
        const uint64_t table_id = parse_u64_strict(parts[1U], "invalid table_id");
        const uint64_t seat_u64 = parse_u64_strict(parts[2U], "invalid seat_idx");

        poker_tables_table ptbls(get_self(), get_self().value);
        auto t_it = ptbls.find(table_id);
        eosio::check(t_it != ptbls.end(), "poker table not found");
        eosio::check(
            t_it->arena_variant != static_cast<uint8_t>(arena_variant::V2_SPIN_GO),
            "prebuy not allowed on V2_SPIN_GO"
        );
        eosio::check(
            t_it->phase == static_cast<uint8_t>(poker_phase::IDLE) && t_it->pot_spx == 0LL,
            "prebuy allowed only while table is IDLE with zero pot"
        );
        eosio::check(seat_u64 < t_it->chairs.size(), "seat_idx out of bounds");
        const auto& ch = t_it->chairs[seat_u64];
        eosio::check(ch.status != 0U && ch.player == from, "caller does not occupy target chair");
        eosio::check(ch.deployed_spx == 0LL, "use vaultrebuy for vault-funded seats");
        eosio::check(ch.stack_spx + qty <= t_it->max_buyin_spx, "rebuy exceeds max_buyin_spx");

        int64_t seated_sum = 0LL;
        for (const auto& c : t_it->chairs) {
            if (c.status != 0U) seated_sum += c.stack_spx;
        }
        eosio::check(
            seated_sum <= INT64_MAX - qty && seated_sum + qty <= t_it->required_play_stake_spx,
            "rebuy exceeds table-chip sum cap"
        );

        const int64_t before = ch.stack_spx;
        uint64_t next_tseq = 0ULL;
        ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.chairs[seat_u64].stack_spx += qty;
            row.table_event_seq            += 1ULL;
            next_tseq                       = row.table_event_seq;
        });

        sp8depoker::player_rebought_event ev{};
        ev.seat_index   = static_cast<uint8_t>(seat_u64);
        ev.player       = from;
        ev.added_amount = qty;
        ev.stack_before = before;
        ev.stack_after  = before + qty;
        emit_paradice_event(cfg, table_id, next_tseq, 0ULL, 0U, "evrebuy"_n, "player_rebought", ev);
        cfg_tbl.set(cfg, get_self());
        return;
    }

    // 6. `"vault_bond:<vault_id>"` (or `"vaultcreate:<vault_id>"`)
    if (tag == "vault_bond" || tag == "vaultcreate") {
        eosio::check(parts.size() >= 2U, "memo format: vault_bond:<vault_id>");
        eosio::check(qty >= MIN_SPX_ACTION_STAKE, "vault_bond must be >= 1.0000 SPX");
        const uint64_t vault_id = parse_u64_strict(parts[1U], "invalid vault_id");
        bot_vaults_table vaults(get_self(), get_self().value);
        auto v_it = vaults.find(vault_id);
        eosio::check(v_it != vaults.end() && v_it->creator_account == from && v_it->status != 2U, "only vault creator may add first-loss bond");
        eosio::check(v_it->creator_first_loss_spx <= INT64_MAX - qty, "vault creator_first_loss_spx overflow");

        vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
            row.creator_first_loss_spx  += qty;
            const int64_t unsettled_loss = std::max<int64_t>(0LL, -row.epoch_net_pnl_spx);
            row.epoch_loss_exposure_spx  = std::max<int64_t>(0LL, row.creator_first_loss_spx - unsettled_loss);
            if (row.epoch_c_first_open_spx == 0LL && row.active_epoch_id > row.last_settled_epoch_id) {
                row.epoch_c_first_open_spx = row.creator_first_loss_spx;
            }
        });
        return;
    }

    // 7. `"vault_back:<vault_id>"` (or `"vaultstake:<vault_id>"`)
    if (tag == "vault_back" || tag == "vaultstake") {
        eosio::check(parts.size() == 2U, "memo format: vault_back:<vault_id>");
        eosio::check(qty >= MIN_SPX_ACTION_STAKE, "vault_back deposit must be >= 1.0000 SPX");
        const uint64_t vault_id = parse_u64_strict(parts[1U], "invalid vault_id");
        bot_vaults_table vaults(get_self(), get_self().value);
        auto v_it = vaults.find(vault_id);
        eosio::check(v_it != vaults.end() && v_it->status == 0U, "bot vault not active for backing");
        eosio::check(v_it->epoch_net_pnl_spx == 0LL, "settle realized epoch PnL before backing vault");
        // PARA-11: Prevent mid-hand / mid-deployment share dilution or unrealized loss front-running
        eosio::check(
            v_it->active_hands_count == 0U && v_it->locked_in_play_spx == 0LL,
            "cannot back vault while capital is deployed on table or hand is active"
        );

        // Enforce mandatory >= 15% creator first-loss denominator (`01 §4.5.1`):
        // `10000 * C_first >= min_first_loss_bps * (C_first + B_tvl + qty)`
        eosio::check(v_it->backer_tvl_spx <= INT64_MAX - qty, "vault backer_tvl_spx overflow");
        const __uint128_t lhs = static_cast<__uint128_t>(10000ULL) * static_cast<__uint128_t>(v_it->creator_first_loss_spx);
        const __uint128_t rhs = static_cast<__uint128_t>(cfg.min_first_loss_bps) *
                                (static_cast<__uint128_t>(v_it->creator_first_loss_spx) +
                                 static_cast<__uint128_t>(v_it->backer_tvl_spx) +
                                 static_cast<__uint128_t>(qty));
        eosio::check(lhs >= rhs, "deposit breaches >= 15% creator first-loss equity ratio");

        uint64_t minted_shares = 0ULL;
        if (v_it->total_shares_supply == 0ULL) {
            minted_shares = static_cast<uint64_t>(qty);
        } else {
            eosio::check(v_it->backer_tvl_spx > 0LL, "corrupted backer_tvl_spx");
            minted_shares = static_cast<uint64_t>(
                (static_cast<__uint128_t>(qty) * static_cast<__uint128_t>(v_it->total_shares_supply)) /
                static_cast<__uint128_t>(v_it->backer_tvl_spx)
            );
            eosio::check(minted_shares > 0ULL, "vault deposit too small to mint shares");
        }

        vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
            row.backer_tvl_spx      += qty;
            row.total_shares_supply += minted_shares;
        });

        vault_shares_table vshares(get_self(), vault_id);
        auto vs_it = vshares.find(from.value);
        if (vs_it == vshares.end()) {
            vshares.emplace(get_self(), [&](auto& row) {
                row.backer        = from;
                row.shares        = minted_shares;
                row.deposited_spx = qty;
                row.joined_at     = now;
            });
        } else {
            eosio::check(
                vs_it->shares <= UINT64_MAX - minted_shares &&
                    vs_it->deposited_spx <= INT64_MAX - qty,
                "vault share deposit overflow"
            );
            vshares.modify(vs_it, eosio::same_payer, [&](auto& row) {
                row.shares        += minted_shares;
                row.deposited_spx += qty;
            });
        }
        return;
    }

    // 8. `"bet:<market_id>:<side>:<odds_bps>"` (or `"betorder:<market_id>:<side>:<odds_bps>"`)
    if (tag == "bet" || tag == "betorder") {
        eosio::check(parts.size() == 4U, "memo format: bet:<market_id>:<side>:<odds_bps>");
        const uint64_t market_id = parse_u64_strict(parts[1U], "invalid market_id");
        const uint64_t side_u64  = parse_u64_strict(parts[2U], "invalid side");
        const uint64_t odds_u64  = parse_u64_strict(parts[3U], "invalid odds_bps");
        eosio::check(side_u64 <= 1U && odds_u64 > 10000ULL && odds_u64 <= 10000000ULL, "invalid side or odds_bps");
        const uint8_t  side     = static_cast<uint8_t>(side_u64);
        const uint32_t odds_bps = static_cast<uint32_t>(odds_u64);

        bet_books_table books(get_self(), get_self().value);
        auto m_it = books.find(market_id);
        eosio::check(m_it != books.end() && m_it->status == static_cast<uint8_t>(market_status::OPEN_MATCHING), "market not OPEN_MATCHING");
        eosio::check(now < m_it->locks_at, "market betting window is locked");

        const int64_t initial_max_payout_spx = static_cast<int64_t>(
            (static_cast<__uint128_t>(qty) * static_cast<__uint128_t>(odds_bps)) / 10000ULL
        );
        eosio::check(initial_max_payout_spx > qty, "invalid order payout");

        bet_orders_table orders(get_self(), market_id);
        // Price-time proportional matching against resting opposite-side P2P orders at maker's limit odds.
        struct cand_order {
            uint64_t order_id = 0ULL;
            uint32_t odds_bps = 0U;
        };
        std::vector<cand_order> cands;
        const __uint128_t taker_edge = static_cast<__uint128_t>(odds_bps - 10000U);
        uint32_t scanned = 0U;
        for (auto o_it = orders.begin(); o_it != orders.end() && scanned < 256U && cands.size() < 64U; ++o_it) {
            ++scanned;
            if (!o_it->is_amm_backed && !o_it->settled && o_it->side != side &&
                o_it->matched_spx < o_it->stake_spx && o_it->odds_bps > 10000U) {
                const __uint128_t maker_edge = static_cast<__uint128_t>(o_it->odds_bps - 10000U);
                if (maker_edge * taker_edge <= 100000000ULL) {
                    cands.push_back(cand_order{o_it->order_id, o_it->odds_bps});
                }
            }
        }
        std::sort(cands.begin(), cands.end(), [](const cand_order& a, const cand_order& b) {
            if (a.odds_bps != b.odds_bps) return a.odds_bps < b.odds_bps;
            return a.order_id < b.order_id;
        });

        struct planned_fill {
            uint64_t order_id  = 0ULL;
            int64_t  fill_opp  = 0LL;
            int64_t  fill_self = 0LL;
        };
        std::vector<planned_fill> planned_fills;
        int64_t rem_to_match           = qty;
        int64_t taker_matched          = 0LL;
        int64_t taker_counterparty_pot = 0LL;
        for (const auto& c : cands) {
            if (rem_to_match <= 0LL) break;
            auto o_it = orders.find(c.order_id);
            if (o_it == orders.end() || o_it->settled || o_it->is_amm_backed || o_it->side == side) continue;
            const int64_t opp_unmatched = o_it->stake_spx - o_it->matched_spx;
            if (opp_unmatched <= 0LL) continue;

            const __uint128_t maker_edge = static_cast<__uint128_t>(o_it->odds_bps - 10000U);
            const __uint128_t max_self_for_opp_128 =
                (static_cast<__uint128_t>(opp_unmatched) * maker_edge) / 10000ULL;
            if (max_self_for_opp_128 == 0ULL) continue;

            int64_t fill_self = 0LL;
            int64_t fill_opp  = 0LL;
            if (static_cast<__uint128_t>(rem_to_match) <= max_self_for_opp_128) {
                fill_self = rem_to_match;
                fill_opp  = static_cast<int64_t>((static_cast<__uint128_t>(fill_self) * 10000ULL) / maker_edge);
                if (fill_opp > opp_unmatched) fill_opp = opp_unmatched;
            } else {
                fill_opp  = opp_unmatched;
                fill_self = static_cast<int64_t>(max_self_for_opp_128);
                if (fill_self > rem_to_match) fill_self = rem_to_match;
            }
            if (fill_self <= 0LL || fill_opp <= 0LL) continue;

            planned_fills.push_back(planned_fill{o_it->order_id, fill_opp, fill_self});
            rem_to_match           -= fill_self;
            taker_matched          += fill_self;
            taker_counterparty_pot += fill_opp;
        }

        const int64_t newly_matched  = taker_matched;
        const int64_t rem_payout_spx = static_cast<int64_t>(
            (static_cast<__uint128_t>(rem_to_match) * static_cast<__uint128_t>(odds_bps)) / 10000ULL
        );
        const int64_t max_payout_spx = taker_matched + taker_counterparty_pot + rem_payout_spx;
        const int64_t net_fade_profit = std::max<int64_t>(0LL, max_payout_spx - qty);
        int64_t fade_rem = 0LL;

        // Post-match Anti-Throw evaluation using actual matched counterparty profit + unmatched limit profit
        // (verified BEFORE committing any resting-order / vault state mutations)
        if (!m_it->is_frozen_or_quantum && side == 1U) {
            bot_vaults_table vaults(get_self(), get_self().value);
            auto v_it = vaults.find(m_it->linked_bot_vault_id);
            eosio::check(v_it != vaults.end(), "linked bot vault missing");

            int64_t min_open_c = m_it->c_first_at_open_spx;
            {
                auto by_vs = books.get_index<"byvaultstat"_n>();
                const uint128_t vs_lo = static_cast<uint128_t>(m_it->linked_bot_vault_id) << 8U;
                const uint128_t vs_hi = vs_lo | static_cast<uint128_t>(market_status::SETTLING);
                for (auto b_it = by_vs.lower_bound(vs_lo);
                     b_it != by_vs.end() && b_it->by_vault_stat() <= vs_hi;
                     ++b_it) {
                    if (b_it->c_first_at_open_spx > 0LL) {
                        min_open_c = std::min(min_open_c, b_it->c_first_at_open_spx);
                    }
                }
            }
            const int64_t three_term_cap = std::min({min_open_c, v_it->creator_first_loss_spx, v_it->epoch_loss_exposure_spx});
            // Strict `<` 3-term Anti-Throw `-EV` fade cap (`P2P + AMM + max_possible_rakeback < C_first`)
            const int64_t max_possible_rakeback = 0LL;
            eosio::check(
                v_it->active_fade_liability_spx + net_fade_profit + max_possible_rakeback < three_term_cap,
                "order exceeds strict < 3-term Anti-Throw fade cap"
            );
            fade_rem = (three_term_cap - 1LL) - (v_it->active_fade_liability_spx + net_fade_profit);
            vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
                row.active_fade_liability_spx += net_fade_profit;
                if (m_it->locks_at > row.latest_fade_settle_time) {
                    row.latest_fade_settle_time = m_it->locks_at;
                }
            });
        }

        for (const auto& pf : planned_fills) {
            auto o_it = orders.find(pf.order_id);
            if (o_it != orders.end()) {
                orders.modify(o_it, eosio::same_payer, [&](auto& row) {
                    row.matched_spx          += pf.fill_opp;
                    row.counterparty_pot_spx += pf.fill_self;
                });
            }
        }

        const uint64_t ord_id = (orders.available_primary_key() == 0ULL) ? 1ULL : orders.available_primary_key();
        orders.emplace(get_self(), [&](auto& row) {
            row.order_id             = ord_id;
            row.bettor               = from;
            row.side                 = side;
            row.stake_spx            = qty;
            row.matched_spx          = newly_matched;
            row.max_payout_spx       = max_payout_spx;
            row.counterparty_pot_spx = taker_counterparty_pot;
            row.odds_bps             = odds_bps;
            row.is_amm_backed        = false;
            row.settled              = false;
            row.placed_at            = now;
        });

        books.modify(m_it, eosio::same_payer, [&](auto& row) {
            if (side == 0U) row.for_escrow_spx     += qty;
            else            row.against_escrow_spx += qty;
            row.matched_escrow_spx += (taker_matched + taker_counterparty_pot);
        });

        bet_matched_event ev{};
        ev.market_id              = market_id;
        ev.order_id               = ord_id;
        ev.bettor                 = from;
        ev.side                   = side;
        ev.matched_spx            = newly_matched;
        ev.odds_bps               = odds_bps;
        ev.is_amm_backed          = false;
        ev.fade_cap_remaining_spx = fade_rem;
        emit_paradice_event(cfg, market_id, 0ULL, 0ULL, 0U, "evbetmatched"_n, "bet_matched", ev);
        cfg_tbl.set(cfg, get_self());
        return;
    }

    // 9. `"betamm:<market_id>:<side>:<min_odds_bps>"`
    if (tag == "betamm") {
        eosio::check(parts.size() == 4U, "memo format: betamm:<market_id>:<side>:<min_odds_bps>");
        eosio::check(qty >= MIN_SPX_ACTION_STAKE, "betamm stake must be >= 1.0000 SPX");
        const uint64_t market_id    = parse_u64_strict(parts[1U], "invalid market_id");
        const uint64_t side_u64     = parse_u64_strict(parts[2U], "invalid side");
        const uint64_t min_odds_u64 = parse_u64_strict(parts[3U], "invalid min_odds_bps");
        eosio::check(side_u64 <= 1U, "side must be 0 (FOR) or 1 (AGAINST)");
        const uint8_t side = static_cast<uint8_t>(side_u64);

        bet_books_table books(get_self(), get_self().value);
        auto m_it = books.find(market_id);
        eosio::check(m_it != books.end(), "market not found");
        eosio::check(
            m_it->status == static_cast<uint8_t>(market_status::OPEN_MATCHING) ||
            m_it->status == static_cast<uint8_t>(market_status::LOCKED_LIVE),
            "market closed to AMM trades"
        );
        eosio::check(now < m_it->locks_at, "market locks_at reached");
        eosio::check(m_it->amm_for_reserve_spx > 0LL && m_it->amm_against_reserve_spx > 0LL, "odds.amm not attached to market");

        // Championship remaining-hands blowout check (`> 9,500 / 10,000` -> `< 5%` remaining)
        if (m_it->target_type == static_cast<uint8_t>(market_target::CHAMP_MATCH)) {
            poker_tables_table ptbls(get_self(), get_self().value);
            auto t_it = ptbls.find(m_it->target_ref_id);
            if (t_it != ptbls.end()) {
                eosio::check(t_it->hands_played <= 9500ULL, "championship blowout circuit breaker (>95% match progress)");
            }
        }

        const int64_t r_side = (side == 0U) ? m_it->amm_for_reserve_spx : m_it->amm_against_reserve_spx;
        const int64_t r_opp  = (side == 0U) ? m_it->amm_against_reserve_spx : m_it->amm_for_reserve_spx;

        // Deterministic `__uint128_t` CPMM repricing (`01 §3.4 L1142`)
        const int64_t delta_q = static_cast<int64_t>(
            (static_cast<__uint128_t>(r_opp) * static_cast<__uint128_t>(qty)) /
            static_cast<__uint128_t>(r_side + qty)
        );
        eosio::check(delta_q > 0LL && delta_q < r_opp, "CPMM reserve exhaustion");
        const int64_t vigged_profit = static_cast<int64_t>(
            (static_cast<__uint128_t>(delta_q) * static_cast<__uint128_t>(10000U - m_it->amm_spread_bps)) /
            10000ULL
        );
        eosio::check(vigged_profit > 0LL, "vigged_profit must be positive");
        const int64_t max_payout_spx = qty + vigged_profit;
        const uint32_t exec_odds_bps = static_cast<uint32_t>(
            (static_cast<__uint128_t>(max_payout_spx) * 10000ULL) / static_cast<__uint128_t>(qty)
        );
        eosio::check(exec_odds_bps >= min_odds_u64 && exec_odds_bps > 10000U, "CPMM slippage: exec_odds_bps < min_odds_bps");

        const int64_t next_r_for     = (side == 0U) ? (r_side + qty) : (r_opp - delta_q);
        const int64_t next_r_against = (side == 1U) ? (r_side + qty) : (r_opp - delta_q);

        // Blowout circuit breaker (`>= 9500 bps` or `<= 500 bps` post-trade implied probability)
        const uint64_t p_for_bps = static_cast<uint64_t>(
            (static_cast<__uint128_t>(next_r_against) * 10000ULL) /
            static_cast<__uint128_t>(next_r_for + next_r_against)
        );
        eosio::check(p_for_bps > 500ULL && p_for_bps < 9500ULL, "CPMM blowout circuit breaker (>= 95% implied probability)");

        int64_t fade_rem = 0LL;
        if (!m_it->is_frozen_or_quantum && side == 1U) {
            bot_vaults_table vaults(get_self(), get_self().value);
            auto v_it = vaults.find(m_it->linked_bot_vault_id);
            eosio::check(v_it != vaults.end(), "linked bot vault missing");
            int64_t min_open_c = m_it->c_first_at_open_spx;
            {
                auto by_vs = books.get_index<"byvaultstat"_n>();
                const uint128_t vs_lo = static_cast<uint128_t>(m_it->linked_bot_vault_id) << 8U;
                const uint128_t vs_hi = vs_lo | static_cast<uint128_t>(market_status::SETTLING);
                for (auto b_it = by_vs.lower_bound(vs_lo);
                     b_it != by_vs.end() && b_it->by_vault_stat() <= vs_hi;
                     ++b_it) {
                    if (b_it->c_first_at_open_spx > 0LL) {
                        min_open_c = std::min(min_open_c, b_it->c_first_at_open_spx);
                    }
                }
            }
            const int64_t three_term_cap = std::min({min_open_c, v_it->creator_first_loss_spx, v_it->epoch_loss_exposure_spx});
            eosio::check(
                v_it->active_fade_liability_spx + vigged_profit < three_term_cap,
                "AMM fade order exceeds strict < 3-term Anti-Throw fade cap"
            );
            fade_rem = (three_term_cap - 1LL) - (v_it->active_fade_liability_spx + vigged_profit);
            vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
                row.active_fade_liability_spx += vigged_profit;
                if (m_it->locks_at > row.latest_fade_settle_time) {
                    row.latest_fade_settle_time = m_it->locks_at;
                }
            });
        }

        const int64_t next_for_liab = (side == 0U)
            ? (m_it->amm_for_liability_spx + vigged_profit)
            : (m_it->amm_for_liability_spx - qty);
        const int64_t next_against_liab = (side == 1U)
            ? (m_it->amm_against_liability_spx + vigged_profit)
            : (m_it->amm_against_liability_spx - qty);
        const int64_t l_new   = std::max<int64_t>(0LL, std::max(next_for_liab, next_against_liab));
        const int64_t delta_l = l_new - m_it->table_backer_amm_spx;

        table_backers_table pools(get_self(), get_self().value);
        auto p_it = pools.find("odds.amm"_n.value);
        eosio::check(p_it != pools.end() && p_it->status == 0U, "odds.amm pool not active");

        if (delta_l > 0LL) {
            const int64_t eff_amm_total = std::max<int64_t>(0LL, p_it->total_spx - p_it->pending_withdraw_spx);
            const int64_t avail_amm     = std::max<int64_t>(0LL, eff_amm_total - p_it->reserved_max_payout_spx);
            const int64_t max_kelly_liab = static_cast<int64_t>(
                (static_cast<__uint128_t>(avail_amm) * static_cast<__uint128_t>(p_it->kelly_max_bet_bps)) / 10000ULL
            );
            eosio::check(delta_l <= max_kelly_liab && p_it->reserved_max_payout_spx + delta_l <= eff_amm_total, "odds.amm Kelly or liquidity cap exceeded");

            corr_groups_table cgroups(get_self(), "odds.amm"_n.value);
            const int64_t corr_cap = static_cast<int64_t>(
                (static_cast<__uint128_t>(eff_amm_total) * static_cast<__uint128_t>(p_it->corr_cap_bps)) / 10000ULL
            );
            auto cg_it = cgroups.find(m_it->correlated_group_id);
            if (cg_it == cgroups.end()) {
                eosio::check(delta_l <= corr_cap, "odds.amm correlated group cap exceeded");
                cgroups.emplace(get_self(), [&](auto& row) {
                    row.correlated_group_id = m_it->correlated_group_id;
                    row.reserved_spx        = delta_l;
                    row.cap_spx             = corr_cap;
                    row.active_bets_count   = 1U;
                    row.status              = 0U;
                });
            } else {
                eosio::check(cg_it->reserved_spx + delta_l <= corr_cap, "odds.amm correlated group cap exceeded");
                cgroups.modify(cg_it, eosio::same_payer, [&](auto& row) {
                    row.reserved_spx      += delta_l;
                    row.cap_spx            = corr_cap;
                    row.active_bets_count += 1U;
                });
            }
        } else if (delta_l < 0LL) {
            corr_groups_table cgroups(get_self(), "odds.amm"_n.value);
            auto cg_it = cgroups.find(m_it->correlated_group_id);
            if (cg_it != cgroups.end()) {
                cgroups.modify(cg_it, eosio::same_payer, [&](auto& row) {
                    row.reserved_spx = std::max<int64_t>(0LL, row.reserved_spx + delta_l);
                });
            }
        }

        int64_t res_after = p_it->reserved_max_payout_spx + delta_l;
        if (res_after < 0LL) res_after = 0LL;
        const bool opening_amm_seq = (!m_it->amm_seq_opened && l_new > 0LL);
        pools.modify(p_it, eosio::same_payer, [&](auto& row) {
            if (opening_amm_seq) {
                row.active_reservations_count += 1U;
                row.next_round_seq            += 1ULL;
            }
            row.reserved_max_payout_spx = res_after;
        });

        bet_orders_table orders(get_self(), market_id);
        const uint64_t ord_id = (orders.available_primary_key() == 0ULL) ? 1ULL : orders.available_primary_key();
        orders.emplace(get_self(), [&](auto& row) {
            row.order_id             = ord_id;
            row.bettor               = from;
            row.side                 = side;
            row.stake_spx            = qty;
            row.matched_spx          = qty;
            row.max_payout_spx       = max_payout_spx;
            row.counterparty_pot_spx = vigged_profit;
            row.odds_bps             = exec_odds_bps;
            row.is_amm_backed        = true;
            row.settled              = false;
            row.placed_at            = now;
        });

        books.modify(m_it, eosio::same_payer, [&](auto& row) {
            if (side == 0U) row.for_escrow_spx     += qty;
            else            row.against_escrow_spx += qty;
            row.amm_for_reserve_spx       = next_r_for;
            row.amm_against_reserve_spx   = next_r_against;
            row.amm_for_liability_spx     = next_for_liab;
            row.amm_against_liability_spx = next_against_liab;
            row.table_backer_amm_spx      = l_new;
            if (opening_amm_seq) {
                row.amm_seq_opened = true;
            }
        });

        lp_reserved_event lpev{};
        lpev.pool_id            = "odds.amm"_n;
        lpev.ref_id             = market_id;
        lpev.delta_reserved_spx = delta_l;
        lpev.reserved_after_spx = res_after;
        lpev.total_pool_spx     = p_it->total_spx;
        emit_paradice_event(cfg, market_id, 0ULL, 0ULL, 0U, "evlpreserved"_n, "lp_reserved", lpev);

        bet_matched_event bmev{};
        bmev.market_id              = market_id;
        bmev.order_id               = ord_id;
        bmev.bettor                 = from;
        bmev.side                   = side;
        bmev.matched_spx            = qty;
        bmev.odds_bps               = exec_odds_bps;
        bmev.is_amm_backed          = true;
        bmev.fade_cap_remaining_spx = fade_rem;
        emit_paradice_event(cfg, market_id, 0ULL, 0ULL, 0U, "evbetmatched"_n, "bet_matched", bmev);
        cfg_tbl.set(cfg, get_self());
        return;
    }

    // 10. `"chip_bond:<chip_id>"`
    if (tag == "chip_bond") {
        eosio::check(parts.size() == 2U, "memo format: chip_bond:<chip_id>");
        const uint64_t chip_id = parse_u64_strict(parts[1U], "invalid chip_id");
        chip_generators_table cgens(get_self(), get_self().value);
        auto cg_it = cgens.find(chip_id);
        eosio::check(cg_it != cgens.end(), "chip_id not found");

        int64_t bond_cur   = cg_it->bond_spx;
        int64_t locked_cur = cg_it->locked_bond_spx;
        int64_t unbond_cur = cg_it->unbonding_spx;
        int64_t debt_cur   = cg_it->pending_slash_debt_spx;
        int64_t rem_qty    = qty;

        if (debt_cur > 0LL) {
            const int64_t unenc = std::max<int64_t>(0LL, bond_cur - locked_cur);
            const int64_t cap   = std::min(debt_cur, unenc + rem_qty + unbond_cur);
            const int64_t swept = auto_collect_fifo_slash_debt(cfg, 1U, cg_it->owner_account, chip_id, cap);
            int64_t rem = swept;
            const int64_t from_b = std::min(rem, unenc);
            bond_cur -= from_b; rem -= from_b;
            const int64_t from_q = std::min(rem, rem_qty);
            rem_qty  -= from_q; rem -= from_q;
            unbond_cur -= std::min(rem, unbond_cur);
            debt_cur -= swept;
        }
        bond_cur += rem_qty;
        cgens.modify(cg_it, eosio::same_payer, [&](auto& row) {
            row.bond_spx               = bond_cur;
            row.unbonding_spx          = unbond_cur;
            row.pending_slash_debt_spx = debt_cur;
            if (debt_cur == 0LL && bond_cur >= cfg.min_chip_bond_spx &&
                (row.status == 1U || row.status == 2U || row.status == 3U)) {
                row.status = 0U;
            }
        });
        return;
    }

    // 11. `"val_stake"` or `"val_stake:<validator>"` (and `"evalchalbond:..."`, `"slashbond:..."`)
    if (tag == "val_stake" || tag == "evalchalbond" || tag == "slashbond") {
        const eosio::name val_acct = (parts.size() >= 2U && !parts[1U].empty() && tag == "val_stake")
            ? eosio::name(parts[1U])
            : from;
        ml_validators_table vals(get_self(), get_self().value);
        auto v_it = vals.find(val_acct.value);
        eosio::check(v_it != vals.end(), "validator must call regvalidator before staking");
        vals.modify(v_it, eosio::same_payer, [&](auto& row) {
            row.staked_spx += qty;
            if (row.staked_spx >= cfg.min_validator_spx && (row.status == 1U || row.status == 2U)) {
                row.status = 0U;
            }
        });
        return;
    }

    // 12. 5-parameter `"dice:<game_type>:<device_id>:<param_a>:<param_b>"` (or `"dicebet:..."`)
    if (tag == "dice" || tag == "dicebet") {
        eosio::check(parts.size() == 5U, "memo format: dice:<game_type>:<device_id>:<param_a>:<param_b>");
        eosio::check(qty >= MIN_SPX_ACTION_STAKE, "dice wager must be >= 1.0000 SPX");
        const uint8_t  game_type = static_cast<uint8_t>(parse_u64_strict(parts[1U], "invalid game_type"));
        const uint64_t device_id = parse_u64_strict(parts[2U], "invalid device_id");
        const uint32_t param_a   = static_cast<uint32_t>(parse_u64_strict(parts[3U], "invalid param_a"));
        const uint32_t param_b   = static_cast<uint32_t>(parse_u64_strict(parts[4U], "invalid param_b"));

        devices_table devs(get_self(), get_self().value);
        auto d_it = devs.find(device_id);
        eosio::check(d_it != devs.end() && d_it->owner_account == from, "device_id owner mismatch");
        eosio::check(
            d_it->status == static_cast<uint8_t>(device_status::ACTIVE) && d_it->pending_slash_debt_spx == 0LL,
            "device not ACTIVE or indebted"
        );

        // 15 bps pre-lock levy deduction (`10 bps` chip microfee + `5 bps` jackpot levy)
        const int64_t chip_fee = static_cast<int64_t>(
            (static_cast<__uint128_t>(qty) * static_cast<__uint128_t>(cfg.chip_microfee_bps)) / 10000ULL
        );
        const int64_t jp_levy = static_cast<int64_t>(
            (static_cast<__uint128_t>(qty) * static_cast<__uint128_t>(cfg.jackpot_levy_bps)) / 10000ULL
        );
        const int64_t net_stake = qty - chip_fee - jp_levy;
        eosio::check(net_stake > 0LL, "bet_spx too small after 15 bps levy");

        const dice_kelly_params kp = compute_dice_game_kelly(game_type, net_stake, param_a, param_b);
        const int64_t locked_liab  = std::max<int64_t>(0LL, kp.max_payout_spx - net_stake);

        table_backers_table pools(get_self(), get_self().value);
        auto p_it = pools.find("dice.lp"_n.value);
        eosio::check(p_it != pools.end() && p_it->status == 0U, "dice.lp pool not active");
        const int64_t eff_dice_total = std::max<int64_t>(0LL, p_it->total_spx - p_it->pending_withdraw_spx);
        const uint64_t avail_spx = static_cast<uint64_t>(std::max<int64_t>(0LL, eff_dice_total - p_it->reserved_max_payout_spx));

        // Exact `__uint128_t` `10^8` Quarter-Kelly sizing (`01 §4.3 L1532-1540`)
        const __uint128_t num = static_cast<__uint128_t>(avail_spx) *
                                static_cast<__uint128_t>(cfg.default_kelly_frac_bps) *
                                static_cast<__uint128_t>(kp.edge_bps);
        const uint64_t max_stake_var  = static_cast<uint64_t>(num / (10000ULL * static_cast<__uint128_t>(kp.sigma_g2_e4)));
        const uint64_t max_stake_liab = static_cast<uint64_t>(num / (10000ULL * static_cast<__uint128_t>(kp.o_max_e4)));
        const uint64_t max_stake_spx  = std::min(max_stake_var, max_stake_liab);
        const uint64_t max_net_liab   = static_cast<uint64_t>(
            (static_cast<__uint128_t>(avail_spx) * static_cast<__uint128_t>(p_it->kelly_max_bet_bps)) / 10000ULL
        );
        eosio::check(static_cast<uint64_t>(net_stake) <= max_stake_spx, "bet exceeds game Kelly stake cap");
        eosio::check(static_cast<uint64_t>(locked_liab) <= max_net_liab, "bet exceeds pool Kelly liability cap");
        eosio::check(p_it->reserved_max_payout_spx + locked_liab <= eff_dice_total, "insufficient dice.lp unreserved liquidity");

        // C-05 Checks-Before-Effects: verify & consume prepaid non-transferable utility credits BEFORE mutating round/ticket state
        consume_qrandom_utility_credits(cfg, from, static_cast<uint64_t>(cfg.tv_threshold_t), cfg.next_round_id);

        // Deterministic on-chain `correlated_group_id` (`CORR_WINDOW_BLOCKS = 2`)
        const uint32_t blk_window = current_block_num_approx() / CORR_WINDOW_BLOCKS;
        const uint64_t corr_id    = derive_dice_corr_group_id(game_type, blk_window);
        const int64_t  corr_cap   = static_cast<int64_t>(
            (static_cast<__uint128_t>(eff_dice_total) * static_cast<__uint128_t>(p_it->corr_cap_bps)) / 10000ULL
        );
        corr_groups_table cgroups(get_self(), "dice.lp"_n.value);
        auto cg_grp_it = cgroups.find(corr_id);
        if (cg_grp_it == cgroups.end()) {
            eosio::check(locked_liab <= corr_cap, "dice.lp correlated group exposure cap exceeded");
            cgroups.emplace(get_self(), [&](auto& row) {
                row.correlated_group_id = corr_id;
                row.reserved_spx        = locked_liab;
                row.cap_spx             = corr_cap;
                row.active_bets_count   = 1U;
                row.status              = 0U;
            });
        } else {
            eosio::check(cg_grp_it->reserved_spx + locked_liab <= corr_cap, "dice.lp correlated group exposure cap exceeded");
            cgroups.modify(cg_grp_it, eosio::same_payer, [&](auto& row) {
                row.reserved_spx      += locked_liab;
                row.cap_spx            = corr_cap;
                row.active_bets_count += 1U;
            });
        }

        // O(t) diverse `bychipstatus` lookup across ACTIVE non-quarantined `chipgens` (`01 §3.4 L1145`)
        const uint64_t round_id = cfg.next_round_id++;
        chip_generators_table cgens(get_self(), get_self().value);
        tickets_table tickets(get_self(), get_self().value);
        auto by_cs = tickets.get_index<"bychipstatus"_n>();

        std::vector<uint64_t> drawn_tickets;
        drawn_tickets.reserve(cfg.tv_threshold_t);
        for (auto cg_it = cgens.begin(); cg_it != cgens.end() && drawn_tickets.size() < cfg.tv_threshold_t; ++cg_it) {
            if (cg_it->status != 0U || cg_it->quarantined || cg_it->pending_slash_debt_spx != 0LL) {
                continue;
            }
            const uint128_t key = (static_cast<uint128_t>(ticket_status::AVAILABLE) << 64U) |
                                  static_cast<uint128_t>(cg_it->chip_id);
            auto tk_it = by_cs.lower_bound(key);
            if (tk_it == by_cs.end() ||
                tk_it->status != static_cast<uint8_t>(ticket_status::AVAILABLE) ||
                tk_it->chip_id != cg_it->chip_id) {
                continue;
            }
            // Check generator bond covers replacing commit hold with `kp.max_payout_spx`
            const int64_t unlocked_after_commit = cg_it->locked_bond_spx - tk_it->locked_chip_bond_spx;
            if (cg_it->bond_spx - unlocked_after_commit < kp.max_payout_spx) {
                continue;
            }
            const uint64_t tid = tk_it->ticket_id;
            const int64_t  old_hold = tk_it->locked_chip_bond_spx;
            auto base_tk = tickets.find(tid);
            tickets.modify(base_tk, eosio::same_payer, [&](auto& row) {
                row.status               = static_cast<uint8_t>(ticket_status::COMMITTED);
                row.assigned_round_id    = round_id;
                row.reveal_deadline      = eosio::time_point_sec(now.sec_since_epoch() + DICE_CHIP_REVEAL_TTL_SEC);
                row.locked_chip_bond_spx = kp.max_payout_spx;
                row.bond_released        = false;
            });
            cgens.modify(cg_it, eosio::same_payer, [&](auto& row) {
                row.locked_bond_spx = row.locked_bond_spx - old_hold + kp.max_payout_spx;
                if (row.open_unassigned_tickets > 0U) {
                    row.open_unassigned_tickets -= 1U;
                }
            });
            drawn_tickets.push_back(tid);
        }
        eosio::check(drawn_tickets.size() == cfg.tv_threshold_t, "insufficient diverse AVAILABLE quantum tickets across active chips");

        // Distribute 10 bps microfee across drawn chips and 5 bps levy to jackpotpool
        const int64_t each_chip_fee = chip_fee / static_cast<int64_t>(drawn_tickets.size());
        const int64_t chip_rem      = chip_fee - (each_chip_fee * static_cast<int64_t>(drawn_tickets.size()));
        for (uint64_t tid : drawn_tickets) {
            auto tk_it = tickets.find(tid);
            auto cg_it = cgens.find(tk_it->chip_id);
            if (cg_it != cgens.end()) {
                cgens.modify(cg_it, eosio::same_payer, [&](auto& row) {
                    row.unclaimed_spx_fees += each_chip_fee;
                });
            }
        }
        credit_jackpot_tier("paradice1s"_n, 0LL, jp_levy + chip_rem);

        int64_t res_after = 0LL;
        pools.modify(p_it, eosio::same_payer, [&](auto& row) {
            row.reserved_max_payout_spx   += locked_liab;
            row.active_reservations_count += 1U;
            row.next_round_seq            += 1ULL;
            res_after                      = row.reserved_max_payout_spx;
        });

        uint8_t cs_pre[16U] = {0U};
        write_le64_raw(cs_pre + 0U, from.value);
        write_le64_raw(cs_pre + 8U, round_id);
        const eosio::checksum256 cseed = eosio::sha256(reinterpret_cast<const char*>(cs_pre), sizeof(cs_pre));

        dice_rounds_table rounds(get_self(), get_self().value);
        rounds.emplace(get_self(), [&](auto& row) {
            row.round_id                 = round_id;
            row.game_type                = game_type;
            row.pool_id                  = "dice.lp"_n;
            row.correlated_group_id      = corr_id;
            row.player_account           = from;
            row.player_device_id         = device_id;
            row.bet_spx                  = qty;
            row.chip_microfee_spx        = chip_fee;
            row.jackpot_levy_spx         = jp_levy;
            row.net_pool_stake_spx       = net_stake;
            row.bet_param_a              = param_a;
            row.bet_param_b              = param_b;
            row.max_payout_spx           = kp.max_payout_spx;
            row.locked_backer_payout_spx = locked_liab;
            row.committed_tickets        = drawn_tickets;
            row.client_seed              = cseed;
            row.created_at               = now;
            row.reveal_deadline          = eosio::time_point_sec(now.sec_since_epoch() + DICE_ABORT_GRACE_SEC);
            row.status                   = static_cast<uint8_t>(round_status::LOCKED_AWAITING_REVEAL);
        });

        lp_reserved_event lpev{};
        lpev.pool_id            = "dice.lp"_n;
        lpev.ref_id             = round_id;
        lpev.delta_reserved_spx = locked_liab;
        lpev.reserved_after_spx = res_after;
        lpev.total_pool_spx     = p_it->total_spx;
        emit_paradice_event(cfg, round_id, 0ULL, 0ULL, 0U, "evlpreserved"_n, "lp_reserved", lpev);
        cfg_tbl.set(cfg, get_self());
        return;
    }

    // 13. `"buycred"` or `"buycred:<beneficiary>"` — C-02/C-05 prepaid non-transferable utility credits forwarding
    if (tag == "buycred") {
        eosio::check(parts.size() <= 2U, "memo format: buycred[:<beneficiary>]");
        eosio::name beneficiary = from;
        if (parts.size() == 2U && !parts[1U].empty()) {
            beneficiary = eosio::name(parts[1U]);
            eosio::check(eosio::is_account(beneficiary), "buycred beneficiary account does not exist");
        }
        send_spx_transfer(cfg, cfg.qrandom_contract, qty, "buycred:" + beneficiary.to_string());
        return;
    }

    // 14. `"refill_reserve"` — Protocol rake/treasury reserve earmarked strictly for `refillqrc` (never LP/player escrows)
    if (tag == "refill_reserve") {
        eosio::check(parts.size() == 1U, "memo format: refill_reserve");
        refillresv_singleton resv_tbl(get_self(), get_self().value);
        auto resv = resv_tbl.get_or_default(refill_reserve_row{});
        eosio::check(resv.accrued_rake_spx <= INT64_MAX - qty, "refill_reserve overflow");
        resv.accrued_rake_spx += qty;
        resv_tbl.set(resv, get_self());
        return;
    }

    eosio::check(false, "unrecognized paradice on_spx_transfer memo");
}


// ============================================================================
// 4. ACTOR 2: PLAYERS, SEALED DEVICES, TV GUARDIANS & POKER COLOSSEUM
// ============================================================================
namespace {

std::string street_label_for_enum(uint8_t st) {
    switch (st) {
        case 1U: return "preflop";
        case 2U: return "flop";
        case 3U: return "turn";
        case 4U: return "river";
        case 5U: return "showdown";
        default: return "none";
    }
}

std::string action_label_for_enum(uint8_t act) {
    switch (act) {
        case 1U: return "fold";
        case 2U: return "check";
        case 3U: return "call";
        case 4U: return "bet";
        case 5U: return "raise";
        case 6U: return "all_in";
        case 7U: return "timeout_fold";
        default: return "none";
    }
}

uint16_t derive_spin_multiplier_from_qvalues(const std::vector<uint16_t>& qvals) {
    // C-05 Closure: Zero-bias 32-bit rejection sampling + exact 2,850,000 / 1,000,000 (2.850000x = 95.00% RTP,
    // matching SPIN_DEFAULT_FEE_BPS = 500 bps underwriting spread on 3.00x buy-ins).
    static constexpr uint64_t SPIN_BASIS       = 1000000ULL;
    static constexpr uint64_t REJECT_LIMIT_U32 = 4294000000ULL; // floor(2^32 / 1e6) * 1e6
    static_assert(REJECT_LIMIT_U32 == REJECT_LIMIT, "REJECT_LIMIT_U32 must match header REJECT_LIMIT");

    uint64_t u32 = 0ULL;
    if (qvals.size() >= 2U) {
        uint32_t acc = (static_cast<uint32_t>(qvals[0U]) << 16U) | static_cast<uint32_t>(qvals[1U]);
        for (size_t k = 2U; k < qvals.size(); ++k) {
            acc = (acc << 16U) ^ (acc >> 16U) ^ static_cast<uint32_t>(qvals[k]);
        }
        u32 = static_cast<uint64_t>(acc);
    } else if (qvals.size() == 1U) {
        u32 = static_cast<uint64_t>(qvals[0U]);
    }

    uint64_t roll = 0ULL;
    if (u32 < REJECT_LIMIT_U32) {
        roll = u32 % SPIN_BASIS;
    } else {
        // Deterministic counter-mode SHA-256 rejection sampling for the 0.0225% tail >= 4,294,000,000
        std::vector<uint8_t> seed;
        static constexpr char DOMAIN_TAG[] = "SP8DE_SPIN_REJ_V1";
        seed.insert(seed.end(), DOMAIN_TAG, DOMAIN_TAG + 17);
        for (uint16_t q : qvals) {
            seed.push_back(static_cast<uint8_t>(q & 0xFFU));
            seed.push_back(static_cast<uint8_t>((q >> 8U) & 0xFFU));
        }
        seed.push_back(0U);
        for (uint8_t ctr = 0U; ctr < 64U; ++ctr) {
            seed.back() = ctr;
            const auto digest = eosio::sha256(reinterpret_cast<const char*>(seed.data()), static_cast<uint32_t>(seed.size()));
            const auto raw = digest.extract_as_byte_array();
            const uint64_t cand = static_cast<uint64_t>(raw[0U]) |
                                  (static_cast<uint64_t>(raw[1U]) << 8U) |
                                  (static_cast<uint64_t>(raw[2U]) << 16U) |
                                  (static_cast<uint64_t>(raw[3U]) << 24U);
            if (cand < REJECT_LIMIT_U32) {
                roll = cand % SPIN_BASIS;
                break;
            }
        }
    }

    // Exact actuarially neutral schedule over 1,000,000 outcomes (sum(w_i * M_i) == 2,850,000):
    //   1000x:      50 ->    50,000   (roll < 50)
    //    100x:     500 ->    50,000   (roll < 550)
    //     25x:   8,000 ->   200,000   (roll < 8,550)
    //     10x:  28,000 ->   280,000   (roll < 36,550)
    //      6x:  25,000 ->   150,000   (roll < 61,550  <= 65,536)
    //      4x: 121,550 ->   486,200   (roll < 183,100 <= 196,608)
    //      2x: 816,900 -> 1,633,800   (roll >= 183,100)
    //   Total: 1,000,000 -> 2,850,000 (E[M] = 2.850000x, exact 95.00% RTP / 500 bps spread)
    if (roll < 50ULL)     return 1000U;
    if (roll < 550ULL)    return 100U;
    if (roll < 8550ULL)   return 25U;
    if (roll < 36550ULL)  return 10U;
    if (roll < 61550ULL)  return 6U;
    if (roll < 183100ULL) return 4U;
    return 2U;
}

uint8_t next_clockwise_seat_with_status(
    const std::vector<chair_state>& chairs,
    uint8_t                         start_after,
    uint8_t                         max_seats,
    bool                            require_can_act
) {
    for (uint8_t step = 1U; step <= max_seats; ++step) {
        const uint8_t idx = static_cast<uint8_t>((static_cast<uint16_t>(start_after) + step) % max_seats);
        if (idx >= chairs.size()) continue;
        const auto& ch = chairs[idx];
        if (require_can_act) {
            if (ch.status == 1U && ch.stack_spx > 0LL) {
                return idx;
            }
        } else {
            if (ch.status == 1U || ch.status == 4U) {
                return idx;
            }
        }
    }
    return SEAT_NONE;
}

uint64_t make_slotpk_key(uint8_t seat_index, uint8_t card_slot) noexcept {
    return (static_cast<uint64_t>(seat_index) << 8U) | static_cast<uint64_t>(card_slot);
}

bool check_nonce_unused_and_record(deck_row& deck, const eosio::checksum256& nonce) {
    for (const auto& existing : deck.used_qrng_nonces) {
        if (existing == nonce) {
            return false;
        }
    }
    deck.used_qrng_nonces.push_back(nonce);
    return true;
}

bool find_chair_session_info(
    const sessions_table& sess,
    eosio::name           player,
    uint64_t              table_id,
    uint64_t              device_id,
    gameplay_session_row& out_row
) {
    auto by_pt = sess.get_index<"byplayertbl"_n>();
    const uint128_t pt_key = (static_cast<uint128_t>(player.value) << 64U) | static_cast<uint128_t>(table_id);
    for (auto it = by_pt.lower_bound(pt_key); it != by_pt.end() && it->by_player_table() == pt_key; ++it) {
        if (it->device_id == device_id) {
            out_row = *it;
            return true;
        }
    }
    return false;
}

} // namespace

void paradice_contract::regdevice(
    eosio::name          owner,
    eosio::public_key    device_pubkey,
    uint32_t             device_serial,
    std::vector<uint8_t> hw_cert_72b,
    eosio::signature     hw_cert_sig,
    eosio::signature     device_pop_sig
) {
    require_auth(owner);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    // Multi-Vendor CA Verification: accept either primary `cfg.protocol_ca_pubkey` or any active `vendorcas` entry
    const eosio::checksum256 cert_digest = ristretto::compute_hbbi_hw_cert_digest_v2(
        cfg.chain_id, get_self(), owner, hw_cert_72b
    );
    const eosio::public_key rec_ca = eosio::recover_key(cert_digest, hw_cert_sig);
    eosio::public_key matched_ca = cfg.protocol_ca_pubkey;
    if (rec_ca != cfg.protocol_ca_pubkey) {
        vendor_cas_table vcas(get_self(), get_self().value);
        for (const auto& vc : vcas) {
            if (vc.active && vc.ca_pubkey == rec_ca) {
                matched_ca = vc.ca_pubkey;
                break;
            }
        }
    }
    ristretto::verify_hbbi_hw_cert_72b(
        cfg.chain_id, get_self(), owner, hw_cert_72b, device_serial, device_pubkey, hw_cert_sig, matched_ca
    );

    // HW-03: Mandatory Proof-of-Possession signature by `device_pubkey` binding `owner` to block mempool squatting
    const eosio::checksum256 pop_digest = ristretto::compute_regdevice_pop_digest_v1(
        cfg.chain_id, get_self(), owner, static_cast<uint64_t>(device_serial), device_pubkey
    );
    ristretto::verify_low_s_r1_signature(pop_digest, device_pop_sig, device_pubkey);

    devices_table devs(get_self(), get_self().value);
    auto by_pk  = devs.get_index<"bypubkey"_n>();
    auto by_ser = devs.get_index<"byserial"_n>();
    eosio::check(by_pk.find(pubkey_to_index_key(device_pubkey)) == by_pk.end(), "device_pubkey already registered");
    eosio::check(by_ser.find(static_cast<uint64_t>(device_serial)) == by_ser.end(), "device_serial already registered");

    const uint64_t dev_id = cfg.next_device_id++;
    devs.emplace(owner, [&](auto& row) {
        row.device_id        = dev_id;
        row.owner_account    = owner;
        row.device_pubkey    = device_pubkey;
        row.device_serial    = device_serial;
        row.hw_cert_72b      = hw_cert_72b;
        row.hw_cert_sig      = hw_cert_sig;
        row.is_human_session = false;
        row.status           = static_cast<uint8_t>(device_status::ACTIVE);
    });

    botstats_table stats(get_self(), get_self().value);
    stats.emplace(owner, [&](auto& row) {
        row.device_id       = dev_id;
        row.bot_account     = owner;
        row.last_updated_at = now_sec();
    });
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::regsession(
    eosio::name          owner,
    uint64_t             table_id,
    uint8_t              seat_index,
    eosio::public_key    session_pubkey,
    std::vector<uint8_t> hw_attestation,
    eosio::signature     attest_sig,
    uint32_t             session_ttl_sec
) {
    require_auth(owner);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");
    eosio::check(session_ttl_sec > 0U && session_ttl_sec <= 86400U, "session_ttl_sec must be in 1..86400");
    eosio::check(!hw_attestation.empty() && hw_attestation.size() <= 1024U, "invalid WebAuthn hw_attestation size");

    const std::vector<char> pk_packed = eosio::pack(session_pubkey);
    std::vector<uint8_t> att_buf;
    att_buf.resize(hw_attestation.size() + pk_packed.size() + 8U + 1U);
    std::memcpy(att_buf.data(), hw_attestation.data(), hw_attestation.size());
    std::memcpy(att_buf.data() + hw_attestation.size(), pk_packed.data(), pk_packed.size());
    write_le64_raw(att_buf.data() + hw_attestation.size() + pk_packed.size(), table_id);
    att_buf.back() = seat_index;
    const eosio::checksum256 att_digest = eosio::sha256(reinterpret_cast<const char*>(att_buf.data()), static_cast<uint32_t>(att_buf.size()));
    ristretto::verify_low_s_r1_signature(att_digest, attest_sig, cfg.webauthn_ca_pubkey);

    devices_table devs(get_self(), get_self().value);
    auto by_pk = devs.get_index<"bypubkey"_n>();
    eosio::check(by_pk.find(pubkey_to_index_key(session_pubkey)) == by_pk.end(), "session_pubkey already registered");

    const uint64_t dev_id = cfg.next_device_id++;
    const eosio::time_point_sec now = now_sec();
    devs.emplace(owner, [&](auto& row) {
        row.device_id          = dev_id;
        row.owner_account      = owner;
        row.device_pubkey      = session_pubkey;
        row.device_serial      = static_cast<uint32_t>(0x80000000U | (dev_id & 0x7FFFFFFFU));
        row.hw_cert_72b        = hw_attestation;
        row.hw_cert_sig        = attest_sig;
        row.is_human_session   = true;
        row.session_expires_at = eosio::time_point_sec(now.sec_since_epoch() + session_ttl_sec);
        row.status             = static_cast<uint8_t>(device_status::ACTIVE);
    });
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::authsession(
    eosio::name       player,
    uint64_t          table_id,
    uint8_t           seat_index,
    eosio::public_key session_pubkey,
    uint32_t          ttl_sec
) {
    require_auth(eosio::permission_level{player, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");
    eosio::check(
        ttl_sec > 0U && ttl_sec <= MAX_GAMEPLAY_SESSION_TTL_SEC,
        "ttl_sec must be in 1..7200 (max 2h gameplay session TTL)"
    );

    const std::vector<char> pk_packed = eosio::pack(session_pubkey);
    eosio::check(
        pk_packed.size() == 34U &&
            static_cast<uint8_t>(pk_packed[0U]) == 1U &&
            (static_cast<uint8_t>(pk_packed[1U]) == 0x02U || static_cast<uint8_t>(pk_packed[1U]) == 0x03U),
        "session_pubkey must be compressed 33-byte NIST P-256 key (PUB_R1)"
    );

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->status == 0U, "poker table not active");
    eosio::check(seat_index < t_it->chairs.size(), "seat_index out of bounds");
    // PARA-04: Disallow zero-stake `authsession` on ALL V4 variants (`V4_CHAMPIONSHIP` AND `V4_MAN_VS_MACHINE`)
    eosio::check(
        !is_v4_variant(t_it->arena_variant),
        "V4 Arena variants require collateralized Play Stake device, not zero-stake authsession"
    );

    const bool chair_occupied = (t_it->chairs[seat_index].status != 0U);
    if (chair_occupied) {
        eosio::check(t_it->chairs[seat_index].player == player, "target seat occupied by another player");
        eosio::check(
            t_it->phase == static_cast<uint8_t>(poker_phase::IDLE) && t_it->current_hand_id == 0ULL,
            "cannot rotate authsession during live hand"
        );
        eosio::check(
            t_it->chairs[seat_index].vault_id == 0ULL && t_it->chairs[seat_index].play_stake_locked_spx == 0LL,
            "cannot overwrite bonded hardware/vault device with authsession"
        );
    }

    devices_table devs(get_self(), get_self().value);
    auto by_dev_pk = devs.get_index<"bypubkey"_n>();
    const eosio::checksum256 pk_idx = pubkey_to_index_key(session_pubkey);
    eosio::check(by_dev_pk.find(pk_idx) == by_dev_pk.end(), "session_pubkey already registered");

    sessions_table sess(get_self(), get_self().value);
    auto by_sess_pk = sess.get_index<"bypubkey"_n>();
    eosio::check(by_sess_pk.find(pk_idx) == by_sess_pk.end(), "session_pubkey already bound in sessions");

    const eosio::time_point_sec now = now_sec();
    const eosio::time_point_sec exp_at(now.sec_since_epoch() + ttl_sec);

    // Supersede any existing ACTIVE session for (player, table_id, seat_index)
    auto by_pt = sess.get_index<"byplayertbl"_n>();
    const uint128_t pt_key = (static_cast<uint128_t>(player.value) << 64U) | static_cast<uint128_t>(table_id);
    std::vector<uint64_t> supersede_ids;
    for (auto it = by_pt.lower_bound(pt_key); it != by_pt.end() && it->by_player_table() == pt_key; ++it) {
        if (it->seat_index == seat_index &&
            it->status == static_cast<uint8_t>(gameplay_session_status::ACTIVE)) {
            supersede_ids.push_back(it->session_id);
        }
    }
    for (uint64_t sid : supersede_ids) {
        auto s_it = sess.find(sid);
        if (s_it != sess.end()) {
            const uint64_t old_dev_id = s_it->device_id;
            const uint8_t terminal_st = (now >= s_it->expires_at)
                ? static_cast<uint8_t>(gameplay_session_status::EXPIRED)
                : static_cast<uint8_t>(gameplay_session_status::REVOKED);
            sess.modify(s_it, eosio::same_payer, [&](auto& row) {
                row.status = terminal_st;
            });
            auto od_it = devs.find(old_dev_id);
            if (od_it != devs.end() && od_it->is_human_session) {
                devs.modify(od_it, eosio::same_payer, [&](auto& row) {
                    row.session_expires_at = now;
                    if (chair_occupied && t_it->chairs[seat_index].device_id == old_dev_id && row.active_seats_count > 0U) {
                        row.active_seats_count -= 1U;
                    }
                    if (row.active_seats_count == 0U && row.locked_liability_spx == 0LL) {
                        row.status = static_cast<uint8_t>(device_status::SUSPENDED);
                    }
                });
            }
        }
    }

    const uint64_t dev_id = cfg.next_device_id++;
    devs.emplace(player, [&](auto& row) {
        row.device_id          = dev_id;
        row.owner_account      = player;
        row.device_pubkey      = session_pubkey;
        row.device_serial      = static_cast<uint32_t>(0xC0000000U | (dev_id & 0x3FFFFFFFU));
        row.is_human_session   = true;
        row.session_expires_at = exp_at;
        row.active_seats_count = chair_occupied ? 1U : 0U;
        row.status             = static_cast<uint8_t>(device_status::ACTIVE);
    });

    const uint64_t sess_id = (sess.available_primary_key() == 0ULL) ? 1ULL : sess.available_primary_key();
    sess.emplace(player, [&](auto& row) {
        row.session_id           = sess_id;
        row.player               = player;
        row.table_id             = table_id;
        row.seat_index           = seat_index;
        row.device_id            = dev_id;
        row.session_pubkey       = session_pubkey;
        row.allowed_actions_mask = GAMEPLAY_SESSION_ALLOWED_MASK;
        row.created_at           = now;
        row.expires_at           = exp_at;
        row.status               = static_cast<uint8_t>(gameplay_session_status::ACTIVE);
    });

    if (chair_occupied) {
        ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.chairs[seat_index].device_id     = dev_id;
            row.chairs[seat_index].device_pubkey = session_pubkey;
        });
    }
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::revokesess(
    eosio::name player,
    uint64_t    table_id,
    uint8_t     seat_index
) {
    require_auth(eosio::permission_level{player, "active"_n});
    sessions_table sess(get_self(), get_self().value);
    devices_table devs(get_self(), get_self().value);
    const eosio::time_point_sec now = now_sec();

    auto by_pt = sess.get_index<"byplayertbl"_n>();
    const uint128_t pt_key = (static_cast<uint128_t>(player.value) << 64U) | static_cast<uint128_t>(table_id);
    std::vector<uint64_t> revoke_ids;
    for (auto it = by_pt.lower_bound(pt_key); it != by_pt.end() && it->by_player_table() == pt_key; ++it) {
        if (it->seat_index == seat_index &&
            it->status == static_cast<uint8_t>(gameplay_session_status::ACTIVE)) {
            revoke_ids.push_back(it->session_id);
        }
    }
    eosio::check(!revoke_ids.empty(), "no active gameplay session found for (player, table_id, seat_index)");

    for (uint64_t sid : revoke_ids) {
        auto s_it = sess.find(sid);
        if (s_it != sess.end()) {
            const uint64_t dev_id = s_it->device_id;
            sess.modify(s_it, eosio::same_payer, [&](auto& row) {
                row.status = static_cast<uint8_t>(gameplay_session_status::REVOKED);
            });
            auto d_it = devs.find(dev_id);
            if (d_it != devs.end() && d_it->is_human_session) {
                devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                    row.session_expires_at = now;
                    if (row.active_seats_count == 0U && row.locked_liability_spx == 0LL) {
                        row.status = static_cast<uint8_t>(device_status::SUSPENDED);
                    }
                });
            }
        }
    }
}

void paradice_contract::expiressess(
    eosio::name caller,
    uint32_t    max_rows
) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    sessions_table sess(get_self(), get_self().value);
    devices_table devs(get_self(), get_self().value);
    poker_tables_table ptbls(get_self(), get_self().value);
    const eosio::time_point_sec now = now_sec();

    std::vector<uint64_t> erase_ids;
    erase_ids.reserve(std::min<uint32_t>(max_rows, 64U));
    uint32_t scanned = 0U;
    for (auto it = sess.begin(); it != sess.end() && erase_ids.size() < max_rows && scanned < 512U; ++it, ++scanned) {
        const bool is_expired = (now >= it->expires_at);
        const bool is_terminal =
            (it->status == static_cast<uint8_t>(gameplay_session_status::REVOKED)) ||
            (it->status == static_cast<uint8_t>(gameplay_session_status::EXPIRED)) ||
            is_expired;
        if (!is_terminal) {
            continue;
        }
        bool still_seated = false;
        auto t_it = ptbls.find(it->table_id);
        if (t_it != ptbls.end() && it->seat_index < t_it->chairs.size()) {
            const auto& ch = t_it->chairs[it->seat_index];
            if (ch.status != 0U && ch.device_id == it->device_id) {
                still_seated = true;
            }
        }
        if (!still_seated) {
            erase_ids.push_back(it->session_id);
        } else if (it->status == static_cast<uint8_t>(gameplay_session_status::ACTIVE) && is_expired) {
            erase_ids.push_back(0x8000000000000000ULL | it->session_id);
        }
    }
    eosio::check(!erase_ids.empty(), "no expired or revoked gameplay sessions eligible for cleanup");

    for (uint64_t raw_id : erase_ids) {
        const bool mark_only = ((raw_id & 0x8000000000000000ULL) != 0ULL);
        const uint64_t sid = raw_id & 0x7FFFFFFFFFFFFFFFULL;
        auto s_it = sess.find(sid);
        if (s_it == sess.end()) continue;
        const uint64_t dev_id = s_it->device_id;
        if (mark_only) {
            sess.modify(s_it, eosio::same_payer, [&](auto& row) {
                row.status = static_cast<uint8_t>(gameplay_session_status::EXPIRED);
            });
        } else {
            sess.erase(s_it);
            auto d_it = devs.find(dev_id);
            if (d_it != devs.end() && d_it->is_human_session &&
                d_it->active_seats_count == 0U && d_it->locked_liability_spx == 0LL && d_it->pending_slash_debt_spx == 0LL) {
                devs.erase(d_it);
            }
        }
    }
}

void paradice_contract::buycred(
    eosio::name buyer,
    uint64_t    credits_amount
) {
    require_auth(eosio::permission_level{buyer, "active"_n});
    eosio::check(credits_amount > 0ULL, "credits_amount must be positive");
    config_singleton cfg_tbl(get_self(), get_self().value);
    const auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.qrandom_contract,
        "buycred"_n,
        std::make_tuple(get_self(), buyer, credits_amount)
    ).send();
}

void paradice_contract::regtvguard(
    eosio::name        owner,
    eosio::public_key  guardian_pubkey,
    eosio::checksum256 guardian_ristretto_pk
) {
    require_auth(owner);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");
    eosio::check(
        ristretto::ristretto255_is_canonical_non_identity(guardian_ristretto_pk),
        "guardian_ristretto_pk must be canonical non-identity Ristretto255 point"
    );

    tv_guardians_table guards(get_self(), get_self().value);
    const uint64_t gid = cfg.next_guardian_id++;
    guards.emplace(owner, [&](auto& row) {
        row.guardian_id           = gid;
        row.owner_account         = owner;
        row.guardian_pubkey       = guardian_pubkey;
        row.guardian_ristretto_pk = guardian_ristretto_pk;
        row.status                = 2U; // Pending bond funding >= min_tv_guardian_bond_spx
    });
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::requnbondtvg(
    eosio::name  owner,
    uint64_t     guardian_id,
    eosio::asset amount
) {
    require_auth(eosio::permission_level{owner, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(amount.is_valid() && (amount.symbol == SPX_SYMBOL || amount.symbol == SPAX_SYMBOL) && amount.amount > 0LL, "invalid unbond 4,SPAX/4,SPX amount");

    tv_guardians_table guards(get_self(), get_self().value);
    auto g_it = guards.find(guardian_id);
    eosio::check(g_it != guards.end() && g_it->owner_account == owner, "guardian owner mismatch");
    eosio::check(g_it->pending_slash_debt_spx == 0LL, "cannot unbond guardian with unpaid slash debt");
    eosio::check(g_it->bond_spx - g_it->locked_bond_spx >= amount.amount, "insufficient unlocked guardian bond");

    const eosio::time_point_sec now = now_sec();
    guards.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.bond_spx           -= amount.amount;
        row.unbonding_spx      += amount.amount;
        row.unbond_available_at = eosio::time_point_sec(now.sec_since_epoch() + cfg.unbond_cooldown_sec);
        if (row.bond_spx < cfg.min_tv_guardian_bond_spx) {
            row.status = 1U; // UNBONDING
        }
    });
}

void paradice_contract::claimtvgunb(
    eosio::name owner,
    uint64_t    guardian_id
) {
    require_auth(eosio::permission_level{owner, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    tv_guardians_table guards(get_self(), get_self().value);
    auto g_it = guards.find(guardian_id);
    eosio::check(g_it != guards.end() && g_it->owner_account == owner, "guardian owner mismatch");
    eosio::check(g_it->unbonding_spx > 0LL, "no unbonding guardian SPX");
    eosio::check(now_sec() >= g_it->unbond_available_at, "guardian unbond cooldown still active");
    eosio::check(
        g_it->locked_bond_spx == 0LL && g_it->pending_slash_debt_spx == 0LL,
        "guardian still has locked bond or unpaid slash debt"
    );

    const int64_t payout = g_it->unbonding_spx;
    guards.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.unbonding_spx = 0LL;
    });
    send_spx_transfer(cfg, owner, payout, "SP8DE Paradice TV guardian unbond claim");
}

void paradice_contract::requnbonddev(
    eosio::name  owner,
    uint64_t     device_id,
    eosio::asset amount
) {
    require_auth(eosio::permission_level{owner, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(amount.is_valid() && (amount.symbol == SPX_SYMBOL || amount.symbol == SPAX_SYMBOL) && amount.amount > 0LL, "invalid unbond 4,SPAX/4,SPX amount");

    devices_table devs(get_self(), get_self().value);
    auto d_it = devs.find(device_id);
    eosio::check(d_it != devs.end() && d_it->owner_account == owner, "device owner mismatch");
    eosio::check(d_it->pending_slash_debt_spx == 0LL, "cannot unbond device with unpaid slash debt");
    eosio::check(d_it->active_seats_count == 0U && d_it->locked_liability_spx == 0LL, "device still seated or locked");
    eosio::check(d_it->staked_spx >= amount.amount, "insufficient unencumbered device stake");

    const eosio::time_point_sec now = now_sec();
    devs.modify(d_it, eosio::same_payer, [&](auto& row) {
        row.staked_spx         -= amount.amount;
        row.unbonding_spx      += amount.amount;
        row.unbond_available_at = eosio::time_point_sec(now.sec_since_epoch() + cfg.unbond_cooldown_sec);
        row.status              = static_cast<uint8_t>(device_status::UNBONDING);
    });
}

void paradice_contract::claimunbond(
    eosio::name owner,
    uint64_t    device_id
) {
    require_auth(eosio::permission_level{owner, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    devices_table devs(get_self(), get_self().value);
    auto d_it = devs.find(device_id);
    eosio::check(d_it != devs.end() && d_it->owner_account == owner, "device owner mismatch");
    eosio::check(d_it->unbonding_spx > 0LL && now_sec() >= d_it->unbond_available_at, "device unbond not ready");
    eosio::check(
        d_it->locked_liability_spx == 0LL && d_it->pending_slash_debt_spx == 0LL,
        "device has locked liability or unpaid slash debt"
    );

    const int64_t payout = d_it->unbonding_spx;
    devs.modify(d_it, eosio::same_payer, [&](auto& row) {
        row.unbonding_spx = 0LL;
        if (row.staked_spx > 0LL && row.status == static_cast<uint8_t>(device_status::UNBONDING)) {
            row.status = static_cast<uint8_t>(device_status::ACTIVE);
        }
    });
    send_spx_transfer(cfg, owner, payout, "SP8DE Paradice device Play Stake unbond claim");
}

void paradice_contract::upsertvca(
    uint64_t          vendor_id,
    uint8_t           vendor_class,
    eosio::name       vendor_name,
    eosio::public_key ca_pubkey,
    bool              active
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    // Class 1: QRNG.COM QCicada | Class 2: Open DIY Photonic | Class 3: FIDO2/YubiHSM2 Enclave (no IDQ)
    eosio::check(vendor_class >= 1U && vendor_class <= 3U, "vendor_class must be in 1..3");
    eosio::check(vendor_name.value != 0ULL, "vendor_name required");

    vendor_cas_table vcas(get_self(), get_self().value);
    auto it = vcas.find(vendor_id);
    if (it == vcas.end()) {
        vcas.emplace(get_self(), [&](auto& row) {
            row.vendor_id    = vendor_id;
            row.vendor_class = vendor_class;
            row.vendor_name  = vendor_name;
            row.ca_pubkey    = ca_pubkey;
            row.active       = active;
        });
    } else {
        vcas.modify(it, eosio::same_payer, [&](auto& row) {
            row.vendor_class = vendor_class;
            row.vendor_name  = vendor_name;
            row.ca_pubkey    = ca_pubkey;
            row.active       = active;
        });
    }
}

void paradice_contract::pubhwbatch(
    uint64_t           batch_id,
    uint64_t           vendor_id,
    uint32_t           serial_start,
    uint32_t           serial_end,
    eosio::checksum256 manifest_sha256,
    uint8_t            auditor_cosig_count
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    eosio::check(serial_start > 0U && serial_end >= serial_start, "invalid batch serial range");
    eosio::check(auditor_cosig_count >= 2U, "hwbatches requires >= 2-of-3 co-signed transparency manifest");

    vendor_cas_table vcas(get_self(), get_self().value);
    eosio::check(vendor_id == 0ULL || vcas.find(vendor_id) != vcas.end(), "unknown vendor_id for hwbatch");

    hw_batches_table batches(get_self(), get_self().value);
    eosio::check(batches.find(batch_id) == batches.end(), "batch_id already published");
    batches.emplace(get_self(), [&](auto& row) {
        row.batch_id            = batch_id;
        row.vendor_id           = vendor_id;
        row.serial_start        = serial_start;
        row.serial_end          = serial_end;
        row.manifest_sha256     = manifest_sha256;
        row.auditor_cosig_count = auditor_cosig_count;
        row.published_at        = now_sec();
    });
}

void paradice_contract::rekeydevice(
    eosio::name       owner,
    uint64_t          device_id,
    eosio::public_key new_device_pubkey,
    eosio::signature  old_device_auth_sig
) {
    require_auth(eosio::permission_level{owner, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    devices_table devs(get_self(), get_self().value);
    auto d_it = devs.find(device_id);
    eosio::check(d_it != devs.end() && d_it->owner_account == owner, "device owner mismatch");
    eosio::check(d_it->active_seats_count == 0U, "cannot rekey device while seated in active table");
    eosio::check(d_it->status == static_cast<uint8_t>(device_status::ACTIVE), "device must be ACTIVE");
    eosio::check(new_device_pubkey != d_it->device_pubkey, "new_device_pubkey must differ from factory key");

    auto by_pk = devs.get_index<"bypubkey"_n>();
    eosio::check(by_pk.find(pubkey_to_index_key(new_device_pubkey)) == by_pk.end(), "new_device_pubkey already in use");

    // Post-unboxing key rotation: old factory key signs ("SP8DE_REKEY_V1" || chain_id || LE64(device_id) || packed(new_pk))
    const std::vector<char> packed_new = eosio::pack(new_device_pubkey);
    std::vector<uint8_t> rk_buf(14U + 32U + 8U + packed_new.size(), 0U);
    std::memcpy(rk_buf.data(), "SP8DE_REKEY_V1", 14U);
    const auto cid = cfg.chain_id.extract_as_byte_array();
    std::memcpy(rk_buf.data() + 14U, cid.data(), 32U);
    write_le64_raw(rk_buf.data() + 46U, device_id);
    std::memcpy(rk_buf.data() + 54U, packed_new.data(), packed_new.size());
    const eosio::checksum256 rk_digest = eosio::sha256(
        reinterpret_cast<const char*>(rk_buf.data()), static_cast<uint32_t>(rk_buf.size())
    );
    ristretto::verify_low_s_r1_signature(rk_digest, old_device_auth_sig, d_it->device_pubkey);

    devs.modify(d_it, eosio::same_payer, [&](auto& row) {
        row.device_pubkey = new_device_pubkey;
    });
}

void paradice_contract::createptable(
    eosio::name        creator,
    uint8_t            arena_variant,
    uint8_t            game_type,
    eosio::checksum256 rule_hash,
    uint8_t            max_seats,
    int64_t            small_blind_spx,
    int64_t            big_blind_spx,
    int64_t            min_buyin_spx,
    int64_t            max_buyin_spx,
    uint16_t           rake_bps,
    int64_t            rake_cap_spx,
    bool               no_flop_no_drop,
    uint16_t           action_timeout_sec
) {
    require_auth(creator);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    if (arena_variant == static_cast<uint8_t>(paradice::arena_variant::V4_CHAMPIONSHIP)) {
        require_auth(cfg.admin_account);
        eosio::check(rule_hash != eosio::checksum256{}, "V4_CHAMPIONSHIP requires non-zero rule_hash");
    }
    eosio::check(arena_variant <= static_cast<uint8_t>(paradice::arena_variant::V4_MAN_VS_MACHINE), "invalid arena_variant");
    eosio::check(game_type >= 1U && game_type <= 7U, "invalid poker game_type");
    // PARA-08: Restrict V4 ZK-Showdown variants to 52-card 2-card NLHE game types supported by SP8DE_EVAL_V2
    if (is_v4_variant(arena_variant)) {
        eosio::check(
            deck_size_for_game(game_type) == 52U && hole_cards_per_seat_for_game(game_type) == 2U,
            "V4 Arena variants only support 52-card 2-card NLHE game types"
        );
    }
    eosio::check(max_seats >= 2U && max_seats <= 9U, "max_seats must be in 2..9");
    if (arena_variant == static_cast<uint8_t>(paradice::arena_variant::V2_SPIN_GO)) {
        eosio::check(max_seats == 3U && min_buyin_spx == max_buyin_spx, "V2_SPIN_GO requires 3 seats and fixed buyin");
    }
    eosio::check(
        small_blind_spx > 0LL && big_blind_spx >= small_blind_spx &&
        min_buyin_spx >= MIN_SPX_ACTION_STAKE &&
        min_buyin_spx >= big_blind_spx && max_buyin_spx >= min_buyin_spx,
        "invalid blind / buyin hierarchy (min_buyin_spx must be >= 1.0000 SPX)"
    );
    eosio::check(rake_bps >= 50U && rake_bps <= 100U, "poker rake_bps must be in 50..100 (0.50%..1.00%)");
    eosio::check(rake_cap_spx >= 0LL, "rake_cap_spx cannot be negative");
    eosio::check(action_timeout_sec >= 5U && action_timeout_sec <= 120U, "action_timeout_sec must be in 5..120");

    // Verify `tablebackers["rake.lp"]` is seeded (`lp_shares_supply > 0 && total_spx >= MIN_GENESIS_LP_SPX`)
    table_backers_table pools(get_self(), get_self().value);
    auto r_it = pools.find("rake.lp"_n.value);
    eosio::check(
        r_it != pools.end() && r_it->lp_shares_supply > 0ULL && r_it->total_spx >= MIN_GENESIS_LP_SPX,
        "rake.lp must be seeded with >= MIN_GENESIS_LP_SPX before creating raked poker tables"
    );

    const uint64_t tbl_id = cfg.next_table_id++;
    const int64_t req_play_stake = static_cast<int64_t>(max_seats) * max_buyin_spx;

    std::vector<chair_state> empty_chairs(max_seats);
    for (uint8_t i = 0U; i < max_seats; ++i) {
        empty_chairs[i].seat_index = i;
        empty_chairs[i].status     = 0U;
    }

    poker_tables_table ptbls(get_self(), get_self().value);
    ptbls.emplace(creator, [&](auto& row) {
        row.table_id                = tbl_id;
        row.arena_variant           = arena_variant;
        row.game_type               = game_type;
        row.rule_hash               = rule_hash;
        row.max_seats               = max_seats;
        row.small_blind_spx         = small_blind_spx;
        row.big_blind_spx           = big_blind_spx;
        row.min_buyin_spx           = min_buyin_spx;
        row.max_buyin_spx           = max_buyin_spx;
        row.required_play_stake_spx = req_play_stake;
        row.rake_bps                = rake_bps;
        row.rake_cap_spx            = rake_cap_spx;
        row.no_flop_no_drop         = no_flop_no_drop;
        row.action_timeout_sec      = action_timeout_sec;
        row.reveal_timeout_sec      = 15U;
        row.phase                   = static_cast<uint8_t>(poker_phase::IDLE);
        row.arena_tv_delay_sec      = is_v4_variant(arena_variant) ? cfg.arena_tv_delay_sec : 0U;
        row.table_event_seq         = 1ULL;
        row.status                  = 0U;
        row.chairs                  = empty_chairs;
    });

    sp8depoker::table_created_event ev{};
    ev.max_seats          = max_seats;
    ev.small_blind        = small_blind_spx;
    ev.big_blind          = big_blind_spx;
    ev.min_buyin          = min_buyin_spx;
    ev.max_buyin          = max_buyin_spx;
    ev.action_timeout_sec = action_timeout_sec;
    ev.time_bank_sec      = 30U;
    ev.reveal_timeout_sec = 15U;
    ev.rake_bps           = rake_bps;
    ev.chip_symbol        = "SPX";
    emit_paradice_event(cfg, tbl_id, 1ULL, 0ULL, 0U, "evtablecreat"_n, "table_created", ev);
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::sitout(
    eosio::name player,
    uint64_t    table_id,
    uint8_t     seat_index
) {
    require_auth(eosio::permission_level{player, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end(), "poker table not found");
    eosio::check(t_it->phase == static_cast<uint8_t>(poker_phase::IDLE), "can only sitout while table is IDLE");
    eosio::check(
        t_it->arena_variant != static_cast<uint8_t>(arena_variant::V2_SPIN_GO) ||
            (t_it->hands_played == 0ULL && t_it->spin_multiplier == 1U && t_it->spin_reserved_spx == 0LL),
        "cannot sitout during active V2_SPIN_GO"
    );
    eosio::check(seat_index < t_it->chairs.size(), "seat_index out of bounds");
    const auto& ch = t_it->chairs[seat_index];
    eosio::check(ch.player == player && ch.status == 1U, "seat is not ACTIVE for caller");

    const int64_t rel_lock = ch.play_stake_locked_spx;
    if (rel_lock > 0LL) {
        devices_table devs(get_self(), get_self().value);
        auto d_it = devs.find(ch.device_id);
        if (d_it != devs.end()) {
            int64_t staked_cur = d_it->staked_spx;
            int64_t locked_cur = std::max<int64_t>(0LL, d_it->locked_liability_spx - rel_lock);
            int64_t unbond_cur = d_it->unbonding_spx;
            int64_t debt_cur   = d_it->pending_slash_debt_spx;
            const int64_t avail = std::max<int64_t>(0LL, staked_cur - locked_cur) + unbond_cur;
            if (debt_cur > 0LL && avail > 0LL) {
                const int64_t swept = auto_collect_fifo_slash_debt(cfg, 0U, d_it->owner_account, ch.device_id, std::min(debt_cur, avail));
                int64_t rem = swept;
                const int64_t from_s = std::min(rem, std::max<int64_t>(0LL, staked_cur - locked_cur));
                staked_cur -= from_s; rem -= from_s;
                unbond_cur -= std::min(rem, unbond_cur);
                debt_cur   -= swept;
            }
            uint8_t next_st = d_it->status;
            if (next_st == static_cast<uint8_t>(device_status::SUSPENDED) && locked_cur == 0LL) {
                next_st = static_cast<uint8_t>(device_status::SLASHED);
            }
            devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                row.staked_spx             = staked_cur;
                row.locked_liability_spx   = locked_cur;
                row.unbonding_spx          = unbond_cur;
                row.pending_slash_debt_spx = debt_cur;
                row.status                 = next_st;
            });
        }
    }

    // Note (`01 §3.4`): `sitout` NEVER reconciles `botvaults` — vault chips stay seated until `leaveptable`!
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.chairs[seat_index].play_stake_locked_spx = 0LL;
        row.chairs[seat_index].status                = 2U; // SITTING_OUT
    });
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::sitbackin(
    eosio::name player,
    uint64_t    table_id,
    uint8_t     seat_index
) {
    require_auth(eosio::permission_level{player, "active"_n});
    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->phase == static_cast<uint8_t>(poker_phase::IDLE), "table must be IDLE");
    eosio::check(seat_index < t_it->chairs.size(), "seat_index out of bounds");
    const auto& ch = t_it->chairs[seat_index];
    eosio::check(ch.player == player && ch.status == 2U, "seat is not SITTING_OUT for caller");
    eosio::check(ch.stack_spx >= t_it->big_blind_spx, "stack_spx below big_blind_spx");

    devices_table devs(get_self(), get_self().value);
    auto d_it = devs.find(ch.device_id);
    eosio::check(d_it != devs.end(), "device not found");
    eosio::check(
        d_it->status == static_cast<uint8_t>(device_status::ACTIVE) && d_it->pending_slash_debt_spx == 0LL,
        "device not ACTIVE or has unpaid slash debt"
    );
    sessions_table sess(get_self(), get_self().value);
    gameplay_session_row srow{};
    const bool is_auth_sess = find_chair_session_info(sess, player, table_id, ch.device_id, srow);
    int64_t lock_req = t_it->required_play_stake_spx;
    if (is_auth_sess) {
        eosio::check(
            !is_v4_variant(t_it->arena_variant),
            "V4 Arena variants reject zero-stake authsession seats"
        );
        eosio::check(
            srow.seat_index == seat_index &&
                srow.status == static_cast<uint8_t>(gameplay_session_status::ACTIVE) &&
                now_sec() < srow.expires_at,
            "gameplay session expired or revoked; call authsession before sitbackin"
        );
        if (d_it->staked_spx == 0LL) {
            lock_req = 0LL;
        }
    }
    if (is_v4_variant(t_it->arena_variant)) {
        eosio::check(lock_req >= t_it->required_play_stake_spx, "V4 Arena requires full required_play_stake_spx");
    }
    if (lock_req > 0LL) {
        eosio::check(
            d_it->staked_spx - d_it->locked_liability_spx >= lock_req,
            "insufficient unencumbered Play Stake to sit back in"
        );
        devs.modify(d_it, eosio::same_payer, [&](auto& row) {
            row.locked_liability_spx += lock_req;
        });
    }
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.chairs[seat_index].play_stake_locked_spx = lock_req;
        row.chairs[seat_index].status                = 1U; // ACTIVE
    });
}

void paradice_contract::leaveptable(
    eosio::name player,
    uint64_t    table_id,
    uint8_t     seat_index
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end(), "poker table not found");
    eosio::check(seat_index < t_it->chairs.size(), "seat_index out of bounds");
    const auto& ch_const = t_it->chairs[seat_index];
    eosio::check(ch_const.status != 0U && ch_const.player == player, "chair not occupied by player");

    const bool spin_active =
        (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO)) &&
        (t_it->phase != static_cast<uint8_t>(poker_phase::IDLE) ||
         t_it->spin_multiplier >= 2U ||
         t_it->spin_reserved_spx > 0LL);
    if (spin_active) {
        eosio::check(
            t_it->phase == static_cast<uint8_t>(poker_phase::IDLE) && ch_const.stack_spx == 0LL,
            "cannot leave active V2_SPIN_GO tournament before conclusion"
        );
    }

    if (t_it->phase != static_cast<uint8_t>(poker_phase::IDLE)) {
        require_auth(eosio::permission_level{player, "active"_n});
        ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.chairs[seat_index].leave_after_hand = true;
        });
        return;
    }

    devices_table devs(get_self(), get_self().value);
    auto d_it = devs.find(ch_const.device_id);
    eosio::check(d_it != devs.end(), "chair device missing");

    sessions_table sess(get_self(), get_self().value);
    gameplay_session_row srow{};
    const bool has_chair_sess = find_chair_session_info(sess, player, table_id, ch_const.device_id, srow);
    const eosio::time_point_sec now = now_sec();
    const bool sess_evictable = has_chair_sess &&
        (srow.status != static_cast<uint8_t>(gameplay_session_status::ACTIVE) || now >= srow.expires_at);

    const bool can_evict_permissionlessly =
        (d_it->status != static_cast<uint8_t>(device_status::ACTIVE)) ||
        (d_it->pending_slash_debt_spx > 0LL) ||
        (d_it->is_human_session && now >= d_it->session_expires_at) ||
        sess_evictable;
    if (!can_evict_permissionlessly) {
        require_auth(eosio::permission_level{player, "active"_n});
    }
    if (has_chair_sess && srow.status == static_cast<uint8_t>(gameplay_session_status::ACTIVE)) {
        auto s_mut = sess.find(srow.session_id);
        if (s_mut != sess.end()) {
            sess.modify(s_mut, eosio::same_payer, [&](auto& row) {
                row.status = (now >= row.expires_at)
                    ? static_cast<uint8_t>(gameplay_session_status::EXPIRED)
                    : static_cast<uint8_t>(gameplay_session_status::REVOKED);
            });
        }
    }

    chair_state local_chair = ch_const;
    int64_t cashout_spx = 0LL;
    if (local_chair.vault_id > 0ULL && local_chair.deployed_spx > 0LL) {
        reconcile_vault_chair_exit(local_chair);
    } else {
        cashout_spx = local_chair.stack_spx;
        if (cashout_spx > 0LL) {
            send_spx_transfer(cfg, player, cashout_spx, "SP8DE Paradice poker table cashout");
        }
        local_chair.stack_spx = 0LL;
    }

    const int64_t rel_lock = local_chair.play_stake_locked_spx;
    int64_t staked_cur = d_it->staked_spx;
    int64_t locked_cur = std::max<int64_t>(0LL, d_it->locked_liability_spx - rel_lock);
    int64_t unbond_cur = d_it->unbonding_spx;
    int64_t debt_cur   = d_it->pending_slash_debt_spx;
    const int64_t avail = std::max<int64_t>(0LL, staked_cur - locked_cur) + unbond_cur;
    if (debt_cur > 0LL && avail > 0LL) {
        const int64_t swept = auto_collect_fifo_slash_debt(cfg, 0U, d_it->owner_account, local_chair.device_id, std::min(debt_cur, avail));
        int64_t rem = swept;
        const int64_t from_s = std::min(rem, std::max<int64_t>(0LL, staked_cur - locked_cur));
        staked_cur -= from_s; rem -= from_s;
        unbond_cur -= std::min(rem, unbond_cur);
        debt_cur   -= swept;
    }
    uint8_t next_st = d_it->status;
    if (next_st == static_cast<uint8_t>(device_status::SUSPENDED) && locked_cur == 0LL) {
        next_st = static_cast<uint8_t>(device_status::SLASHED);
    }
    devs.modify(d_it, eosio::same_payer, [&](auto& row) {
        row.staked_spx             = staked_cur;
        row.locked_liability_spx   = locked_cur;
        row.unbonding_spx          = unbond_cur;
        row.pending_slash_debt_spx = debt_cur;
        row.status                 = next_st;
        if (row.active_seats_count > 0U) {
            row.active_seats_count -= 1U;
        }
    });

    uint64_t next_tseq = 0ULL;
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.chairs[seat_index]            = chair_state{};
        row.chairs[seat_index].seat_index = seat_index;
        row.chairs[seat_index].status     = 0U;
        row.table_event_seq              += 1ULL;
        next_tseq                         = row.table_event_seq;
        if (row.arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO) &&
            row.phase == static_cast<uint8_t>(poker_phase::IDLE) &&
            row.spin_multiplier < 2U &&
            row.spin_reserved_spx == 0LL) {
            bool any_occupied = false;
            for (const auto& c : row.chairs) {
                if (c.status != 0U) {
                    any_occupied = true;
                    break;
                }
            }
            if (!any_occupied) {
                row.hands_played = 0ULL;
            }
        }
    });

    sp8depoker::player_left_event ev{};
    ev.seat_index     = seat_index;
    ev.player         = player;
    ev.cashout_amount = cashout_spx;
    ev.reason         = can_evict_permissionlessly && !has_auth(player) ? "slashed_or_expired_eviction" : "voluntary_leave";
    emit_paradice_event(cfg, table_id, next_tseq, 0ULL, 0U, "evplayerleft"_n, "player_left", ev);
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::starthand(
    eosio::name caller,
    uint64_t    table_id
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->status == 0U, "poker table not active");
    eosio::check(t_it->phase == static_cast<uint8_t>(poker_phase::IDLE), "table must be IDLE to starthand");
    eosio::check(t_it->current_hand_id == 0ULL, "table still has an active hand");
    if (is_v4_variant(t_it->arena_variant)) {
        eosio::check(
            deck_size_for_game(t_it->game_type) == 52U && hole_cards_per_seat_for_game(t_it->game_type) == 2U,
            "V4 Arena variants only support 52-card 2-card NLHE game types"
        );
    }

    devices_table devs(get_self(), get_self().value);
    sessions_table sess(get_self(), get_self().value);
    bot_vaults_table vaults(get_self(), get_self().value);
    const eosio::time_point_sec now = now_sec();

    // Pre-flight seat health sweep & dynamic Play Stake top-up (`01 §3.4`)
    const bool is_spin_cont =
        (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO)) &&
        (t_it->hands_played > 0ULL);
    std::vector<chair_state> next_chairs = t_it->chairs;
    int64_t total_seated_chips = 0LL;
    for (auto& ch : next_chairs) {
        if (ch.status != 0U) {
            total_seated_chips += ch.stack_spx;
        }
        if (ch.status != 1U) {
            continue;
        }
        auto d_it = devs.find(ch.device_id);
        gameplay_session_row srow{};
        const bool has_sess = find_chair_session_info(sess, ch.player, table_id, ch.device_id, srow);
        const bool sess_ok  = !has_sess ||
                              (srow.seat_index == ch.seat_index &&
                               srow.status == static_cast<uint8_t>(gameplay_session_status::ACTIVE) &&
                               now < srow.expires_at &&
                               (srow.allowed_actions_mask & SESS_ACT_STARTHAND) != 0U);
        const bool min_stack_ok = is_spin_cont ? (ch.stack_spx > 0LL) : (ch.stack_spx >= t_it->big_blind_spx);
        const bool healthy = (d_it != devs.end()) &&
                             (d_it->status == static_cast<uint8_t>(device_status::ACTIVE)) &&
                             (d_it->pending_slash_debt_spx == 0LL) &&
                             min_stack_ok &&
                             (!d_it->is_human_session || now < d_it->session_expires_at) &&
                             sess_ok;
        if (!healthy) {
            // Auto-sit-out unhealthy seat & release its Play Stake lock
            if (d_it != devs.end() && ch.play_stake_locked_spx > 0LL) {
                const int64_t rel = ch.play_stake_locked_spx;
                int64_t stk = d_it->staked_spx;
                int64_t lck = std::max<int64_t>(0LL, d_it->locked_liability_spx - rel);
                int64_t unb = d_it->unbonding_spx;
                int64_t dbt = d_it->pending_slash_debt_spx;
                const int64_t av = std::max<int64_t>(0LL, stk - lck) + unb;
                if (dbt > 0LL && av > 0LL) {
                    const int64_t sw = auto_collect_fifo_slash_debt(cfg, 0U, d_it->owner_account, ch.device_id, std::min(dbt, av));
                    int64_t rm = sw;
                    const int64_t fs = std::min(rm, std::max<int64_t>(0LL, stk - lck));
                    stk -= fs; rm -= fs;
                    unb -= std::min(rm, unb);
                    dbt -= sw;
                }
                devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                    row.staked_spx             = stk;
                    row.locked_liability_spx   = lck;
                    row.unbonding_spx          = unb;
                    row.pending_slash_debt_spx = dbt;
                    if (row.status == static_cast<uint8_t>(device_status::SUSPENDED) && lck == 0LL) {
                        row.status = static_cast<uint8_t>(device_status::SLASHED);
                    }
                });
            }
            ch.play_stake_locked_spx = 0LL;
            ch.status                = 2U; // SITTING_OUT
            continue;
        }
        if (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V4_CHAMPIONSHIP)) {
            eosio::check(ch.vault_id > 0ULL, "V4_CHAMPIONSHIP seat missing vault_id");
            auto v_it = vaults.find(ch.vault_id);
            eosio::check(
                v_it != vaults.end() && v_it->is_frozen_championship && v_it->frozen_rule_hash == t_it->rule_hash,
                "V4_CHAMPIONSHIP vault rule_hash verification failed"
            );
        }
    }

    const int64_t dyn_req_stake = std::max(t_it->required_play_stake_spx, total_seated_chips);
    std::vector<uint8_t> dealt_seats;
    for (auto& ch : next_chairs) {
        if (ch.status != 1U) continue;
        gameplay_session_row srow{};
        const bool is_auth_sess_chair = find_chair_session_info(sess, ch.player, table_id, ch.device_id, srow);
        auto d_it = devs.find(ch.device_id);
        // PARA-04: Never skip Play Stake collateral lock on ANY V4 variant (`V4_CHAMPIONSHIP` or `V4_MAN_VS_MACHINE`)
        const bool skip_dev_stake_lock =
            !is_v4_variant(t_it->arena_variant) &&
            is_auth_sess_chair &&
            ch.play_stake_locked_spx == 0LL &&
            d_it->staked_spx == 0LL;
        if (!skip_dev_stake_lock && ch.play_stake_locked_spx < dyn_req_stake) {
            const int64_t top_up = dyn_req_stake - ch.play_stake_locked_spx;
            if (d_it->staked_spx - d_it->locked_liability_spx < top_up) {
                // Auto-sit-out if unable to cover dynamic Play Stake top-up
                devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                    row.locked_liability_spx = std::max<int64_t>(0LL, row.locked_liability_spx - ch.play_stake_locked_spx);
                });
                ch.play_stake_locked_spx = 0LL;
                ch.status                = 2U;
                continue;
            }
            devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                row.locked_liability_spx += top_up;
            });
            ch.play_stake_locked_spx = dyn_req_stake;
        }
        dealt_seats.push_back(ch.seat_index);
    }

    if (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO)) {
        if (t_it->hands_played == 0ULL) {
            eosio::check(dealt_seats.size() == 3U, "V2_SPIN_GO requires all 3 active seats on hand 0");
        } else {
            eosio::check(t_it->spin_multiplier >= 2U, "V2_SPIN_GO tournament not active");
            if (dealt_seats.size() < 2U) {
                bool caller_is_seated_or_admin = (caller == cfg.admin_account);
                if (!caller_is_seated_or_admin) {
                    for (const auto& ch : next_chairs) {
                        if (ch.status != 0U && ch.player == caller) {
                            caller_is_seated_or_admin = true;
                            break;
                        }
                    }
                }
                eosio::check(caller_is_seated_or_admin, "caller must be a seated player or admin to conclude faulted Spin");
                conclude_spin_on_fault(cfg, ptbls, t_it, next_chairs, dealt_seats, 0ULL, false);
                cfg_tbl.set(cfg, get_self());
                return;
            }
        }
    } else {
        eosio::check(dealt_seats.size() >= 2U, "at least 2 ACTIVE seats required to starthand");
    }
    bool caller_is_dealt = false;
    for (uint8_t sidx : dealt_seats) {
        if (next_chairs[sidx].player == caller) {
            caller_is_dealt = true;
            break;
        }
    }
    eosio::check(caller_is_dealt, "caller must be a dealt active seat");

    // C-05 Checks-Before-Effects: verify & consume prepaid non-transferable utility credits BEFORE mutating hand/ticket state
    consume_qrandom_utility_credits(cfg, caller, static_cast<uint64_t>(cfg.tv_threshold_t), cfg.next_hand_id);

    // Deterministically draw diverse `AVAILABLE -> COMMITTED` quantum tickets on-chain across active chips (`[SC-CRIT-04]`)
    const uint64_t hand_id = cfg.next_hand_id++;
    tickets_table tickets(get_self(), get_self().value);
    chip_generators_table cgens(get_self(), get_self().value);
    auto by_cs = tickets.get_index<"bychipstatus"_n>();
    std::vector<uint64_t> ticket_ids;
    ticket_ids.reserve(cfg.tv_threshold_t);
    for (auto cg_it = cgens.begin(); cg_it != cgens.end() && ticket_ids.size() < cfg.tv_threshold_t; ++cg_it) {
        if (cg_it->status != 0U || cg_it->quarantined || cg_it->pending_slash_debt_spx != 0LL) {
            continue;
        }
        const uint128_t key = (static_cast<uint128_t>(ticket_status::AVAILABLE) << 64U) |
                              static_cast<uint128_t>(cg_it->chip_id);
        for (auto tk_it = by_cs.lower_bound(key);
             tk_it != by_cs.end() &&
             tk_it->status == static_cast<uint8_t>(ticket_status::AVAILABLE) &&
             tk_it->chip_id == cg_it->chip_id;
             ++tk_it) {
            if (tk_it->committed_at != eosio::time_point_sec{} &&
                now.sec_since_epoch() >= tk_it->committed_at.sec_since_epoch() + TICKET_AVAILABLE_TTL_SEC) {
                continue;
            }
            const uint64_t tid = tk_it->ticket_id;
            auto base_tk = tickets.find(tid);
            if (base_tk == tickets.end()) continue;
            tickets.modify(base_tk, eosio::same_payer, [&](auto& row) {
                row.status           = static_cast<uint8_t>(ticket_status::COMMITTED);
                row.assigned_hand_id = hand_id;
                row.reveal_deadline  = eosio::time_point_sec(now.sec_since_epoch() + 15U);
            });
            cgens.modify(cg_it, eosio::same_payer, [&](auto& row) {
                if (row.open_unassigned_tickets > 0U) {
                    row.open_unassigned_tickets -= 1U;
                }
            });
            ticket_ids.push_back(tid);
            break;
        }
    }
    const bool requires_local_tickets =
        (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO)) ||
        (cfg.qrandom_contract == eosio::name{});
    if (requires_local_tickets) {
        eosio::check(ticket_ids.size() >= cfg.tv_threshold_t, "insufficient diverse AVAILABLE quantum tickets across active chips");
    }

    // Open / advance `botvaults` epoch tracking for vaulted seats (`01 §3.4`)
    for (uint8_t sidx : dealt_seats) {
        const uint64_t vid = next_chairs[sidx].vault_id;
        if (vid > 0ULL) {
            auto v_it = vaults.find(vid);
            eosio::check(v_it != vaults.end(), "seated bot vault missing");
            vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
                if (row.active_epoch_id == row.last_settled_epoch_id) {
                    row.active_epoch_id       += 1ULL;
                    row.epoch_c_first_open_spx = row.creator_first_loss_spx;
                    row.epoch_loss_exposure_spx = row.creator_first_loss_spx;
                }
                row.active_hands_count += 1U;
            });
        }
    }

    // V2 Spin-&-Go `1000x` worst-case pre-draw lock (`1000*B` reserved against `total_spx += B_net`, net exposure `1000*B - B_net`)
    int64_t spin_res_spx = 0LL;
    if (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO) && t_it->hands_played == 0ULL) {
        const int64_t buyin_b     = t_it->max_buyin_spx;
        const int64_t total_pot_b = 3LL * buyin_b;
        const int64_t total_fee   = static_cast<int64_t>((static_cast<__uint128_t>(total_pot_b) * SPIN_DEFAULT_FEE_BPS) / 10000ULL);
        const int64_t b_net       = total_pot_b - total_fee;
        const int64_t worst_case_1000x = 1000LL * buyin_b;
        const int64_t net_exposure_spx = std::max<int64_t>(0LL, worst_case_1000x - b_net);
        spin_res_spx = worst_case_1000x;

        table_backers_table pools(get_self(), get_self().value);
        auto sp_it = pools.find("spin.lp"_n.value);
        eosio::check(sp_it != pools.end() && sp_it->status == 0U, "spin.lp pool not active");
        const int64_t eff_spin_total = std::max<int64_t>(0LL, sp_it->total_spx - sp_it->pending_withdraw_spx);
        const int64_t avail_spin     = eff_spin_total - sp_it->reserved_max_payout_spx;
        eosio::check(net_exposure_spx <= avail_spin, "insufficient spin.lp unreserved liquidity for 1000x pre-draw lock");

        int64_t spin_res_after = 0LL;
        pools.modify(sp_it, eosio::same_payer, [&](auto& row) {
            row.total_spx                 += b_net;
            row.reserved_max_payout_spx   += spin_res_spx;
            row.active_reservations_count += 1U;
            row.next_round_seq            += 1ULL;
            spin_res_after                 = row.reserved_max_payout_spx;
        });

        lp_reserved_event lpev{};
        lpev.pool_id            = "spin.lp"_n;
        lpev.ref_id             = table_id;
        lpev.delta_reserved_spx = spin_res_spx;
        lpev.reserved_after_spx = spin_res_after;
        lpev.total_pool_spx     = sp_it->total_spx;
        emit_paradice_event(cfg, table_id, t_it->table_event_seq, hand_id, 0U, "evlpreserved"_n, "lp_reserved", lpev);
    }

    // Advance button & post SB/BB
    const uint8_t prev_btn = (t_it->button_seat == SEAT_NONE) ? static_cast<uint8_t>(t_it->max_seats - 1U) : t_it->button_seat;
    const uint8_t btn_seat = next_clockwise_seat_with_status(next_chairs, prev_btn, t_it->max_seats, false);
    const uint8_t sb_seat  = (dealt_seats.size() == 2U)
        ? btn_seat
        : next_clockwise_seat_with_status(next_chairs, btn_seat, t_it->max_seats, false);
    const uint8_t bb_seat  = next_clockwise_seat_with_status(next_chairs, sb_seat, t_it->max_seats, false);

    std::vector<sp8depoker::hand_seat_start> seat_starts;
    int64_t sb_posted = 0LL;
    int64_t bb_posted = 0LL;
    for (uint8_t sidx : dealt_seats) {
        auto& ch = next_chairs[sidx];
        const int64_t before = ch.stack_spx;
        int64_t blind = 0LL;
        if (sidx == sb_seat) {
            blind     = std::min(before, t_it->small_blind_spx);
            sb_posted = blind;
        } else if (sidx == bb_seat) {
            blind     = std::min(before, t_it->big_blind_spx);
            bb_posted = blind;
        }
        ch.stack_spx             -= blind;
        ch.street_committed_spx   = blind;
        ch.total_committed_spx    = blind;
        ch.acted_this_street      = false;
        ch.last_acted_full_raise  = 0U;
        ch.fold_scalars_pending   = false;
        if (ch.stack_spx == 0LL) {
            ch.status = 4U; // ALL_IN
        }
        sp8depoker::hand_seat_start hs{};
        hs.seat_index          = sidx;
        hs.player              = ch.player;
        hs.stack_before_blinds = before;
        hs.blind_posted        = blind;
        hs.stack_after_blinds  = ch.stack_spx;
        hs.is_all_in           = (ch.stack_spx == 0LL);
        hs.time_bank_sec       = ch.time_bank_rem_sec;
        seat_starts.push_back(hs);
    }

    const eosio::checksum256 genesis_hash = compute_genesis_state_hash(
        cfg.chain_id, table_id, hand_id, t_it->rule_hash
    );

    // ZK-01: Mandatory pre-shuffle key-commitment phase (`SHUF_KEY_COMMIT`) before `SHUFFLE_CHAIN` begins!
    const uint8_t init_phase = (spin_res_spx > 0LL)
        ? static_cast<uint8_t>(poker_phase::SPIN_MULTIPLIER_DRAW)
        : static_cast<uint8_t>(poker_phase::SHUF_KEY_COMMIT);

    // Build initial unshuffled Ristretto255 identity-masked card ciphertexts (52 or 36 cards)
    const uint8_t dsize = deck_size_for_game(t_it->game_type);
    std::vector<std::vector<uint8_t>> init_ciphers(dsize);
    for (uint8_t c = 0U; c < dsize; ++c) {
        const uint8_t card_id = (dsize == 36U) ? static_cast<uint8_t>(c + 16U) : c;
        const auto m_pt = ristretto::hash_card_to_ristretto255(card_id);
        std::vector<uint8_t> ct(64U, 0U); // C1 = Identity (32 zero bytes), C2 = M_c (32B)
        std::memcpy(ct.data() + 32U, m_pt.data(), 32U);
        init_ciphers[c] = std::move(ct);
    }

    decks_table decks(get_self(), get_self().value);
    decks.emplace(get_self(), [&](auto& row) {
        row.hand_id           = hand_id;
        row.table_id          = table_id;
        row.state_seq         = 0U;
        row.shuffle_step      = 0U;
        row.qrng_ticket_ids   = ticket_ids;
        row.seat_commit_roots.assign(dealt_seats.size(), eosio::checksum256{});
        row.encrypted_cards   = init_ciphers;
    });

    uint64_t next_tseq = 0ULL;
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.current_hand_id       = hand_id;
        row.phase                 = init_phase;
        row.street                = static_cast<uint8_t>(poker_street_enum::STREET_PREFLOP);
        row.state_seq             = 0U;
        row.prev_state_hash       = genesis_hash;
        row.pot_spx               = sb_posted + bb_posted;
        row.current_bet_spx       = std::max(sb_posted, bb_posted);
        row.last_full_raise_delta = row.big_blind_spx;
        row.full_raise_id         = 1U;
        row.button_seat           = btn_seat;
        row.action_on_seat        = SEAT_NONE;
        row.phase_deadline        = eosio::time_point_sec(now.sec_since_epoch() + row.reveal_timeout_sec);
        row.idle_deadline         = eosio::time_point_sec{};
        if (row.arena_variant != static_cast<uint8_t>(arena_variant::V2_SPIN_GO) || row.hands_played == 0ULL) {
            row.spin_reserved_spx = spin_res_spx;
        }
        row.table_event_seq      += 1ULL;
        row.hand_event_seq        = 1U;
        row.chairs                = next_chairs;
        row.pots.clear();
        pot_slice_spx init_pot{};
        init_pot.pot_id         = 0U;
        init_pot.amount_spx     = sb_posted + bb_posted;
        init_pot.eligible_seats = dealt_seats;
        row.pots.push_back(init_pot);
        next_tseq = row.table_event_seq;
    });

    sp8depoker::hand_started_event ev{};
    ev.button_seat        = btn_seat;
    ev.sb_seat            = sb_seat;
    ev.bb_seat            = bb_seat;
    ev.sb_posted          = sb_posted;
    ev.bb_posted          = bb_posted;
    ev.dealer_commit_root = genesis_hash;
    ev.seats              = seat_starts;
    emit_paradice_event(cfg, table_id, next_tseq, hand_id, 1U, "evhandstart"_n, "hand_started", ev);
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::commitshufpk(
    eosio::name          actor,
    uint64_t             table_id,
    uint64_t             hand_id,
    std::vector<uint8_t> seat_pk_shuf_32b,
    std::vector<uint8_t> schnorr_pok_64b,
    eosio::signature     device_sig
) {
    require_auth(actor);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->current_hand_id == hand_id, "active hand mismatch");
    eosio::check(
        t_it->phase == static_cast<uint8_t>(poker_phase::SHUF_KEY_COMMIT) ||
        t_it->phase == static_cast<uint8_t>(poker_phase::SPIN_MULTIPLIER_DRAW),
        "table not in SHUF_KEY_COMMIT or SPIN_MULTIPLIER_DRAW phase"
    );

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end() && dk_it->joint_pk_shuf_32b.empty(), "deck row missing or joint_pk_shuf already locked");

    std::vector<uint8_t> dealt_seats;
    uint8_t caller_seat = SEAT_NONE;
    for (const auto& ch : t_it->chairs) {
        if (ch.status == 1U || ch.status == 4U) {
            if (ch.player == actor) {
                caller_seat = ch.seat_index;
            }
            dealt_seats.push_back(ch.seat_index);
        }
    }
    eosio::check(caller_seat != SEAT_NONE, "actor is not a dealt seat");
    const uint16_t seat_bit = static_cast<uint16_t>(1U << caller_seat);
    eosio::check((dk_it->shufpk_done_mask & seat_bit) == 0U, "seat already committed seat_pk_shuf_32b");

    eosio::check(
        seat_pk_shuf_32b.size() == 32U &&
        schnorr_pok_64b.size() == 64U &&
        ristretto::ristretto255_is_canonical_vec(seat_pk_shuf_32b, false),
        "invalid seat_pk_shuf_32b or schnorr_pok_64b size"
    );
    // ZK-01: Verify 64B Ristretto255 Schnorr Proof-of-Knowledge (`SP8DE_SHUFPK_POK_V2`)
    // blocking Rogue-Key cancellation `PK_{m,0} = z_m*G - sum_{i!=m} PK_{i,0}`!
    eosio::check(
        ristretto::verify_shufpk_pok_64b(
            cfg.chain_id, table_id, hand_id, caller_seat, seat_pk_shuf_32b.data(), schnorr_pok_64b
        ),
        "invalid 64B Ristretto255 Schnorr Proof-of-Knowledge for seat_pk_shuf_32b"
    );

    const eosio::checksum256 sig_digest = ristretto::compute_commitshufpk_sig_digest_v2(
        cfg.chain_id, get_self(), table_id, hand_id, caller_seat, seat_pk_shuf_32b, schnorr_pok_64b
    );
    const auto& caller_ch = t_it->chairs[caller_seat];
    verify_gameplay_seat_auth_and_sig(
        actor, table_id, caller_seat, caller_ch.device_id, caller_ch.device_pubkey,
        SESS_ACT_SHUFFLE, sig_digest, device_sig, true
    );

    slot_pks_table spks(get_self(), hand_id);
    const uint64_t shuf_skey = make_slotpk_key(caller_seat, SEAT_SHUFFLE_PK_SLOT);
    auto spk_it = spks.find(shuf_skey);
    if (spk_it == spks.end()) {
        spks.emplace(get_self(), [&](auto& row) {
            row.slot_key        = shuf_skey;
            row.seat_index      = caller_seat;
            row.card_slot       = SEAT_SHUFFLE_PK_SLOT;
            row.slot_pubkey_32b = seat_pk_shuf_32b;
        });
    } else {
        spks.modify(spk_it, eosio::same_payer, [&](auto& row) {
            row.slot_pubkey_32b = seat_pk_shuf_32b;
        });
    }

    uint16_t full_mask = 0U;
    for (uint8_t s : dealt_seats) {
        full_mask |= static_cast<uint16_t>(1U << s);
    }
    const uint16_t next_mask = static_cast<uint16_t>(dk_it->shufpk_done_mask | seat_bit);
    const bool all_committed = ((next_mask & full_mask) == full_mask);

    std::vector<uint8_t> joint_pk_32b;
    if (all_committed) {
        ristretto::ristretto_point sum_pk = ristretto::identity_point();
        for (uint8_t s : dealt_seats) {
            auto sk_s = spks.find(make_slotpk_key(s, SEAT_SHUFFLE_PK_SLOT));
            eosio::check(sk_s != spks.end() && sk_s->slot_pubkey_32b.size() == 32U, "missing committed seat_pk_shuf_32b");
            ristretto::ristretto_point pt_s{};
            eosio::check(ristretto::ristretto255_decode_non_identity(sk_s->slot_pubkey_32b.data(), pt_s), "corrupted seat_pk_shuf_32b");
            sum_pk = ristretto::point_add(sum_pk, pt_s);
        }
        eosio::check(!ristretto::point_is_identity(sum_pk), "joint PK_shuf cannot be Ristretto255 identity");
        const auto enc_joint = ristretto::ristretto255_encode(sum_pk);
        joint_pk_32b.assign(enc_joint.begin(), enc_joint.end());
    }

    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        row.shufpk_done_mask = next_mask;
        if (all_committed) {
            row.joint_pk_shuf_32b = joint_pk_32b;
        }
    });

    if (all_committed) {
        static constexpr char JOINT_TAG[21] = {
            'S','P','8','D','E','_','J','O','I','N','T','_','S','H','U','F','P','K','_','V','2'
        };
        uint8_t bind_buf[21U + 32U + 32U] = {0U};
        std::memcpy(bind_buf + 0U, JOINT_TAG, 21U);
        const auto prev_arr = t_it->prev_state_hash.extract_as_byte_array();
        std::memcpy(bind_buf + 21U, prev_arr.data(), 32U);
        std::memcpy(bind_buf + 53U, joint_pk_32b.data(), 32U);
        const eosio::checksum256 bound_hash = eosio::sha256(reinterpret_cast<const char*>(bind_buf), sizeof(bind_buf));

        const eosio::time_point_sec now = now_sec();
        uint16_t drawn_mult = t_it->spin_multiplier;
        int64_t spin_excess_release = 0LL;
        bool tickets_ready = true;
        if (t_it->phase == static_cast<uint8_t>(poker_phase::SPIN_MULTIPLIER_DRAW)) {
            tickets_table tickets(get_self(), get_self().value);
            std::vector<uint16_t> combined_q;
            for (uint64_t tid : dk_it->qrng_ticket_ids) {
                auto tk_it = tickets.find(tid);
                if (tk_it == tickets.end() || tk_it->status != static_cast<uint8_t>(ticket_status::REVEALED)) {
                    tickets_ready = false;
                    break;
                }
                combined_q.insert(combined_q.end(), tk_it->revealed_qvalues.begin(), tk_it->revealed_qvalues.end());
            }
            if (tickets_ready) {
                drawn_mult = derive_spin_multiplier_from_qvalues(combined_q);
                const int64_t buyin_b     = t_it->max_buyin_spx;
                const int64_t total_pot_b = 3LL * buyin_b;
                const int64_t total_fee   = static_cast<int64_t>((static_cast<__uint128_t>(total_pot_b) * SPIN_DEFAULT_FEE_BPS) / 10000ULL);
                const int64_t b_net       = total_pot_b - total_fee;
                const int64_t actual_lock = std::max<int64_t>(b_net, static_cast<int64_t>(drawn_mult) * buyin_b);
                spin_excess_release = std::max<int64_t>(0LL, t_it->spin_reserved_spx - actual_lock);
                if (spin_excess_release > 0LL) {
                    table_backers_table pools(get_self(), get_self().value);
                    auto sp_it = pools.find("spin.lp"_n.value);
                    if (sp_it != pools.end()) {
                        pools.modify(sp_it, eosio::same_payer, [&](auto& row) {
                            row.reserved_max_payout_spx = std::max<int64_t>(0LL, row.reserved_max_payout_spx - spin_excess_release);
                        });
                    }
                }
            }
        }

        ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.prev_state_hash = bound_hash;
            row.action_on_seat  = dealt_seats[0U];
            row.phase_deadline  = eosio::time_point_sec(now.sec_since_epoch() + row.reveal_timeout_sec);
            if (row.phase == static_cast<uint8_t>(poker_phase::SHUF_KEY_COMMIT) || tickets_ready) {
                row.phase             = static_cast<uint8_t>(poker_phase::SHUFFLE_CHAIN);
                row.spin_multiplier   = drawn_mult;
                row.spin_reserved_spx = std::max<int64_t>(0LL, row.spin_reserved_spx - spin_excess_release);
            }
        });
    }
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::submshuffle(
    eosio::name                       actor,
    uint64_t                          table_id,
    uint64_t                          hand_id,
    uint32_t                          state_seq,
    eosio::checksum256                prev_state_hash,
    std::vector<std::vector<uint8_t>> encrypted_cards,
    std::vector<uint8_t>              zk_shuffle_proof,
    eosio::checksum256                qrng_nonce,
    eosio::signature                  device_sig
) {
    require_auth(actor);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->current_hand_id == hand_id, "active hand mismatch");

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end(), "deck row missing");
    // ZK-01: Require deterministic on-chain joint_pk_shuf_32b locked by all dealt seats via `commitshufpk`
    eosio::check(
        dk_it->joint_pk_shuf_32b.size() == 32U,
        "all dealt seats must commit seat_pk_shuf_32b via commitshufpk before submshuffle"
    );

    // If V2 `SPIN_MULTIPLIER_DRAW` was active, resolve multiplier from revealed tickets first
    int64_t spin_excess_release = 0LL;
    uint16_t drawn_mult = t_it->spin_multiplier;
    if (t_it->phase == static_cast<uint8_t>(poker_phase::SPIN_MULTIPLIER_DRAW)) {
        tickets_table tickets(get_self(), get_self().value);
        std::vector<uint16_t> combined_q;
        for (uint64_t tid : dk_it->qrng_ticket_ids) {
            auto tk_it = tickets.find(tid);
            eosio::check(
                tk_it != tickets.end() && tk_it->status == static_cast<uint8_t>(ticket_status::REVEALED),
                "Spin-&-Go multiplier tickets not yet REVEALED"
            );
            combined_q.insert(combined_q.end(), tk_it->revealed_qvalues.begin(), tk_it->revealed_qvalues.end());
        }
        drawn_mult = derive_spin_multiplier_from_qvalues(combined_q);
        const int64_t buyin_b     = t_it->max_buyin_spx;
        const int64_t total_pot_b = 3LL * buyin_b;
        const int64_t total_fee   = static_cast<int64_t>((static_cast<__uint128_t>(total_pot_b) * SPIN_DEFAULT_FEE_BPS) / 10000ULL);
        const int64_t b_net       = total_pot_b - total_fee;
        const int64_t actual_lock = std::max<int64_t>(b_net, static_cast<int64_t>(drawn_mult) * buyin_b);
        spin_excess_release = std::max<int64_t>(0LL, t_it->spin_reserved_spx - actual_lock);
        if (spin_excess_release > 0LL) {
            table_backers_table pools(get_self(), get_self().value);
            auto sp_it = pools.find("spin.lp"_n.value);
            if (sp_it != pools.end()) {
                pools.modify(sp_it, eosio::same_payer, [&](auto& row) {
                    row.reserved_max_payout_spx = std::max<int64_t>(0LL, row.reserved_max_payout_spx - spin_excess_release);
                });
            }
        }
    } else {
        eosio::check(t_it->phase == static_cast<uint8_t>(poker_phase::SHUFFLE_CHAIN), "table not in SHUFFLE_CHAIN");
    }

    eosio::check(
        state_seq == t_it->state_seq + 1U && prev_state_hash == t_it->prev_state_hash,
        "state_seq or prev_state_hash mismatch"
    );

    const uint8_t dsize = deck_size_for_game(t_it->game_type);
    eosio::check(encrypted_cards.size() == dsize && !zk_shuffle_proof.empty(), "invalid encrypted_cards or zk_shuffle_proof");
    for (const auto& ct : encrypted_cards) {
        eosio::check(ct.size() == 64U, "each card ciphertext must be 64B (C1_32B || C2_32B)");
        ristretto::ristretto_point c1_chk{}, c2_chk{};
        eosio::check(
            ristretto::ristretto255_decode_non_identity(ct.data(), c1_chk) &&
            ristretto::ristretto255_decode_non_identity(ct.data() + 32U, c2_chk),
            "non-canonical or identity Ristretto255 card ciphertext in submshuffle"
        );
    }

    // ZK-01 & ZK-03: Mandatory `SPZK_SHUF_ENV2` envelope whose `pk_shuf_32b` MUST equal `dk_it->joint_pk_shuf_32b`
    static constexpr char SHUF_ENV_MAGIC[14] = {
        'S', 'P', 'Z', 'K', '_', 'S', 'H', 'U', 'F', '_', 'E', 'N', 'V', '2'
    };
    eosio::check(
        zk_shuffle_proof.size() > 48U &&
        std::memcmp(zk_shuffle_proof.data(), SHUF_ENV_MAGIC, 14U) == 0,
        "submshuffle requires mandatory SPZK_SHUF_ENV2 envelope"
    );
    std::vector<uint8_t> step_pk_shuf(zk_shuffle_proof.begin() + 14, zk_shuffle_proof.begin() + 46);
    eosio::check(
        ristretto::ristretto255_is_canonical_vec(step_pk_shuf, false) &&
        step_pk_shuf == dk_it->joint_pk_shuf_32b,
        "SPZK_SHUF_ENV2 pk_shuf_32b mismatch against on-chain committed joint_pk_shuf_32b"
    );
    const uint16_t env_ctx_len = static_cast<uint16_t>(zk_shuffle_proof[46U]) |
                                 static_cast<uint16_t>(static_cast<uint16_t>(zk_shuffle_proof[47U]) << 8U);
    eosio::check(
        48U + static_cast<size_t>(env_ctx_len) < zk_shuffle_proof.size(),
        "truncated SPZK_SHUF_ENV2 shuffle proof payload"
    );

    std::vector<uint8_t> dealt_seats;
    for (const auto& ch : t_it->chairs) {
        if (ch.status == 1U || ch.status == 4U) dealt_seats.push_back(ch.seat_index);
    }
    eosio::check(dk_it->shuffle_step < dealt_seats.size(), "all shuffles already submitted");
    const uint8_t expected_seat = dealt_seats[dk_it->shuffle_step];
    const auto& actor_chair = t_it->chairs[expected_seat];
    eosio::check(actor_chair.player == actor, "wrong seat actor for current shuffle_step");

    const eosio::checksum256 deck_root  = compute_deck_ciphertexts_root(encrypted_cards);
    const eosio::checksum256 proof_hash = eosio::sha256(
        reinterpret_cast<const char*>(zk_shuffle_proof.data()), static_cast<uint32_t>(zk_shuffle_proof.size())
    );
    uint8_t pl_pre[64U] = {0U};
    std::memcpy(pl_pre + 0U,  deck_root.extract_as_byte_array().data(),  32U);
    std::memcpy(pl_pre + 32U, proof_hash.extract_as_byte_array().data(), 32U);
    const eosio::checksum256 payload_digest = eosio::sha256(reinterpret_cast<const char*>(pl_pre), sizeof(pl_pre));

    std::array<uint8_t, 10> cards_none{};
    cards_none.fill(CARD_NONE);
    const auto body_122 = build_canonical_body_122(
        table_id, hand_id, state_seq, t_it->game_type,
        static_cast<uint8_t>(poker_phase::SHUFFLE_CHAIN), expected_seat, actor,
        0U, 0LL, t_it->pot_spx, cards_none, qrng_nonce, payload_digest
    );
    const eosio::checksum256 next_state_hash = compute_state_hash_n(
        cfg.chain_id, get_self(), prev_state_hash, body_122.data()
    );
    verify_gameplay_seat_auth_and_sig(
        actor, table_id, expected_seat, actor_chair.device_id, actor_chair.device_pubkey,
        SESS_ACT_SHUFFLE, next_state_hash, device_sig, true
    );

    const uint8_t next_step = static_cast<uint8_t>(dk_it->shuffle_step + 1U);
    const bool all_done = (next_step == dealt_seats.size());

    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        eosio::check(check_nonce_unused_and_record(row, qrng_nonce), "replayed qrng_nonce in hand");
        // Snapshot pre-shuffle ciphertexts BEFORE overwriting `row.encrypted_cards`
        const std::vector<std::vector<uint8_t>> prev_cards = row.encrypted_cards;
        row.state_seq       = state_seq;
        row.shuffle_step    = next_step;
        row.encrypted_cards = encrypted_cards;
        zk_shuffle_record rec{};
        rec.seat_index           = expected_seat;
        rec.proof_hash           = proof_hash;
        rec.verified             = true;
        rec.challenged           = false;
        rec.device_sig           = device_sig;
        rec.prev_encrypted_cards = prev_cards;
        rec.out_encrypted_cards  = encrypted_cards;
        rec.pk_shuf_32b          = step_pk_shuf;
        row.zk_shuffle_proofs.push_back(std::move(rec));
    });

    const eosio::time_point_sec now = now_sec();
    uint64_t next_tseq = 0ULL;
    uint32_t next_hseq = 0U;
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.state_seq         = state_seq;
        row.prev_state_hash   = next_state_hash;
        row.spin_multiplier   = drawn_mult;
        row.spin_reserved_spx = std::max<int64_t>(0LL, row.spin_reserved_spx - spin_excess_release);
        row.phase             = all_done
            ? static_cast<uint8_t>(poker_phase::SLOT_REKEY)
            : static_cast<uint8_t>(poker_phase::SHUFFLE_CHAIN);
        row.action_on_seat    = all_done ? SEAT_NONE : dealt_seats[next_step];
        row.phase_deadline    = eosio::time_point_sec(now.sec_since_epoch() + row.reveal_timeout_sec);
        row.table_event_seq  += 1ULL;
        row.hand_event_seq   += 1U;
        next_tseq             = row.table_event_seq;
        next_hseq             = row.hand_event_seq;
    });

    deck_shuffled_event ev{};
    ev.seat_index        = expected_seat;
    ev.actor             = actor;
    ev.state_seq         = state_seq;
    ev.deck_commitment   = deck_root;
    ev.zk_proof_hash     = proof_hash;
    ev.all_shuffles_done = all_done;
    emit_paradice_event(cfg, table_id, next_tseq, hand_id, next_hseq, "evdeckshuffl"_n, "deck_shuffled", ev);
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::rekeyslots(
    eosio::name                       actor,
    uint64_t                          table_id,
    uint64_t                          hand_id,
    uint32_t                          state_seq,
    eosio::checksum256                prev_state_hash,
    std::vector<std::vector<uint8_t>> slot_pubkeys_52,
    std::vector<std::vector<uint8_t>> rekey_offsets_52,
    eosio::checksum256                dleq_batch_proof_hash,
    std::vector<uint8_t>              dleq_batch_proof_bytes,
    eosio::checksum256                qrng_nonce,
    eosio::signature                  device_sig
) {
    require_auth(actor);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->current_hand_id == hand_id, "active hand mismatch");
    eosio::check(t_it->phase == static_cast<uint8_t>(poker_phase::SLOT_REKEY), "table not in SLOT_REKEY phase");

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end(), "deck row missing");

    std::vector<uint8_t> dealt_seats;
    uint8_t caller_seat = SEAT_NONE;
    uint8_t dealt_ord   = 0U;
    for (const auto& ch : t_it->chairs) {
        if (ch.status == 1U || ch.status == 4U) {
            if (ch.player == actor) {
                caller_seat = ch.seat_index;
                dealt_ord   = static_cast<uint8_t>(dealt_seats.size());
            }
            dealt_seats.push_back(ch.seat_index);
        }
    }
    eosio::check(caller_seat != SEAT_NONE, "actor is not a dealt seat");
    const uint16_t seat_bit = static_cast<uint16_t>(1U << caller_seat);
    eosio::check((dk_it->rekey_done_mask & seat_bit) == 0U, "seat already submitted rekeyslots");

    const uint8_t dsize = deck_size_for_game(t_it->game_type);
    eosio::check(
        slot_pubkeys_52.size() == dsize && rekey_offsets_52.size() == dsize,
        "slot_pubkeys_52 and rekey_offsets_52 must match deck size"
    );
    // ZK-01 & ZK-04: Remove `!is_offset_v2` downgrade path completely; enforce 32B `seat_pk_shuf_32b` + 96B DLEQ per slot
    eosio::check(
        dk_it->joint_pk_shuf_32b.size() == 32U,
        "missing on-chain committed joint_pk_shuf_32b in rekeyslots"
    );
    const size_t expected_v2_bytes = 32U + static_cast<size_t>(dsize) * 96U;
    eosio::check(
        dleq_batch_proof_bytes.size() == expected_v2_bytes,
        "rekeyslots requires exact 32B seat_pk_shuf_32b prefix + 96B Chaum-Pedersen DLEQ proof per slot"
    );
    const eosio::checksum256 actual_batch_hash = eosio::sha256(
        reinterpret_cast<const char*>(dleq_batch_proof_bytes.data()),
        static_cast<uint32_t>(dleq_batch_proof_bytes.size())
    );
    eosio::check(actual_batch_hash == dleq_batch_proof_hash, "dleq_batch_proof_hash mismatch");

    std::vector<uint8_t> seat_pk_shuf_32b(dleq_batch_proof_bytes.begin(), dleq_batch_proof_bytes.begin() + 32);
    ristretto::ristretto_point pk_0_pt{};
    eosio::check(
        ristretto::ristretto255_decode_non_identity(seat_pk_shuf_32b.data(), pk_0_pt),
        "non-canonical or identity Ristretto255 seat_pk_shuf_32b in rekeyslots"
    );

    slot_pks_table spks(get_self(), hand_id);
    const uint64_t shuf_skey = make_slotpk_key(caller_seat, SEAT_SHUFFLE_PK_SLOT);
    auto spk_it = spks.find(shuf_skey);
    eosio::check(
        spk_it != spks.end() && spk_it->slot_pubkey_32b == seat_pk_shuf_32b,
        "rekeyslots seat_pk_shuf_32b does not match pre-shuffle committed PK_{j,0}"
    );

    // Compute seat Merkle root (`seat_commit_roots[dealt_ord]` recorded AFTER DLEQ + device_sig verification `[SC-CRIT-04]`)
    const eosio::checksum256 pk_root = ristretto::compute_slot_pubkeys_merkle_root_v2(seat_pk_shuf_32b, slot_pubkeys_52);

    // Verify all 52 per-slot chain/contract/table-bound 96B Chaum-Pedersen DLEQ proofs (`SP8DE_REKEY_V2`)
    // via 128-bit Fiat-Shamir + 4-bit Pippenger MSM, apply offsets onto C2, & store `slotpks`
    const auto cid_rekey_arr  = cfg.chain_id.extract_as_byte_array();
    const auto pk_root_arr    = pk_root.extract_as_byte_array();
    const auto batch_hash_arr = actual_batch_hash.extract_as_byte_array();
    std::vector<std::vector<uint8_t>> updated_cards = dk_it->encrypted_cards;
    eosio::check(
        ristretto::verify_and_apply_rekey_batch_dleq_96b(
            cid_rekey_arr.data(),
            get_self().value,
            table_id,
            hand_id,
            caller_seat,
            dsize,
            pk_0_pt,
            pk_root_arr.data(),
            batch_hash_arr.data(),
            slot_pubkeys_52,
            rekey_offsets_52,
            dleq_batch_proof_bytes,
            updated_cards
        ),
        "invalid C-01 96B Chaum-Pedersen slot-offset DLEQ proof in rekeyslots"
    );
    for (uint8_t i = 0U; i < dsize; ++i) {
        const uint64_t skey = make_slotpk_key(caller_seat, i);
        auto sk_it = spks.find(skey);
        if (sk_it == spks.end()) {
            spks.emplace(get_self(), [&](auto& row) {
                row.slot_key        = skey;
                row.seat_index      = caller_seat;
                row.card_slot       = i;
                row.slot_pubkey_32b = slot_pubkeys_52[i];
            });
        }
    }

    // Same-block bitmask concurrency (`01 §3.4`): verify signature against caller-supplied `prev_state_hash`
    std::array<uint8_t, 10> cards_none{};
    cards_none.fill(CARD_NONE);
    const auto body_122 = build_canonical_body_122(
        table_id, hand_id, state_seq, t_it->game_type,
        static_cast<uint8_t>(poker_phase::SLOT_REKEY), caller_seat, actor,
        0U, 0LL, t_it->pot_spx, cards_none, qrng_nonce, dleq_batch_proof_hash
    );
    const eosio::checksum256 sig_digest = compute_state_hash_n(
        cfg.chain_id, get_self(), prev_state_hash, body_122.data()
    );
    verify_gameplay_seat_auth_and_sig(
        actor, table_id, caller_seat, t_it->chairs[caller_seat].device_id, t_it->chairs[caller_seat].device_pubkey,
        SESS_ACT_REKEY, sig_digest, device_sig, true
    );

    uint16_t full_mask = 0U;
    for (uint8_t s : dealt_seats) {
        full_mask |= static_cast<uint16_t>(1U << s);
    }
    const uint16_t next_mask   = static_cast<uint16_t>(dk_it->rekey_done_mask | seat_bit);
    const bool     all_rekeyed = ((next_mask & full_mask) == full_mask);
    if (all_rekeyed) {
        ristretto::ristretto_point sum_shuf_pk = ristretto::identity_point();
        for (uint8_t s : dealt_seats) {
            auto s_it = spks.find(make_slotpk_key(s, SEAT_SHUFFLE_PK_SLOT));
            eosio::check(
                s_it != spks.end() && s_it->slot_pubkey_32b.size() == 32U,
                "missing seat_pk_shuf_32b for dealt seat in C-01 joint shuffle key verification"
            );
            ristretto::ristretto_point s_pt{};
            eosio::check(
                ristretto::ristretto255_decode_non_identity(s_it->slot_pubkey_32b.data(), s_pt),
                "corrupted seat_pk_shuf_32b in slotpks"
            );
            sum_shuf_pk = ristretto::point_add(sum_shuf_pk, s_pt);
        }
        const auto sum_shuf_bytes = ristretto::ristretto255_encode(sum_shuf_pk);
        eosio::check(
            std::memcmp(sum_shuf_bytes.data(), dk_it->joint_pk_shuf_32b.data(), 32U) == 0,
            "C-01 joint shuffle pubkey mismatch: sum_j(seat_pk_shuf_32b) != joint_pk_shuf_32b"
        );
    }

    const uint32_t next_seq = t_it->state_seq + 1U;
    const auto chain_body   = build_canonical_body_122(
        table_id, hand_id, next_seq, t_it->game_type,
        static_cast<uint8_t>(poker_phase::SLOT_REKEY), caller_seat, actor,
        0U, 0LL, t_it->pot_spx, cards_none, qrng_nonce, dleq_batch_proof_hash
    );
    const eosio::checksum256 next_state_hash = compute_state_hash_n(
        cfg.chain_id, get_self(), t_it->prev_state_hash, chain_body.data()
    );

    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        eosio::check(check_nonce_unused_and_record(row, qrng_nonce), "replayed qrng_nonce in hand");
        row.state_seq       = next_seq;
        row.rekey_done_mask = next_mask;
        row.encrypted_cards = updated_cards;
        if (dealt_ord >= row.seat_commit_roots.size()) {
            row.seat_commit_roots.resize(dealt_seats.size());
        }
        row.seat_commit_roots[dealt_ord] = pk_root;
    });

    const eosio::time_point_sec now = now_sec();
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.state_seq       = next_seq;
        row.prev_state_hash = next_state_hash;
        if (all_rekeyed) {
            row.phase          = static_cast<uint8_t>(poker_phase::HOLE_DEAL);
            row.phase_deadline = eosio::time_point_sec(now.sec_since_epoch() + row.reveal_timeout_sec);
        }
    });
}

bool paradice_contract::try_complete_hole_deal(
    poker_tables_table&                ptbls,
    poker_tables_table::const_iterator t_it,
    decks_table::const_iterator        dk_fresh
) {
    if (t_it == ptbls.end() || t_it->phase != static_cast<uint8_t>(poker_phase::HOLE_DEAL) ||
        dk_fresh->hole_slot_assignments.empty()) {
        return false;
    }

    std::vector<uint8_t> dealt_seats;
    uint16_t full_mask = 0U;
    for (const auto& ch : t_it->chairs) {
        if (ch.status == 1U || ch.status == 4U) {
            dealt_seats.push_back(ch.seat_index);
            full_mask |= static_cast<uint16_t>(1U << ch.seat_index);
        }
    }
    const uint8_t h_per_seat = hole_cards_per_seat_for_game(t_it->game_type);
    if (dealt_seats.size() < 2U || dk_fresh->hole_slot_assignments.size() != dealt_seats.size() * h_per_seat) {
        return false;
    }

    if (is_v4_variant(t_it->arena_variant) && ((dk_fresh->tv_commit_done_mask & full_mask) != full_mask)) {
        return false;
    }

    // ZK-02: Gate HOLE_DEAL -> BETTING_PREFLOP on EVERY dealt seat having submitted DLEQ-verified
    // hole-slot decryption shares for EVERY peer seat's hole slots!
    for (size_t ord = 0U; ord < dealt_seats.size(); ++ord) {
        const uint8_t target_seat = dealt_seats[ord];
        for (uint8_t h = 0U; h < h_per_seat; ++h) {
            const uint8_t hsl = dk_fresh->hole_slot_assignments[ord * h_per_seat + h];
            for (uint8_t peer_seat : dealt_seats) {
                if (peer_seat == target_seat) continue;
                bool found_peer = false;
                for (const auto& ds : dk_fresh->decrypt_shares) {
                    if (!ds.for_arena_tv && !ds.player_fault_proven &&
                        ds.seat_index == peer_seat && ds.card_slot == hsl) {
                        found_peer = true;
                        break;
                    }
                }
                if (!found_peer) {
                    return false;
                }
            }
        }
    }

    const uint8_t sb_seat = (dealt_seats.size() == 2U)
        ? t_it->button_seat
        : next_clockwise_seat_with_status(t_it->chairs, t_it->button_seat, t_it->max_seats, false);
    const uint8_t bb_seat   = next_clockwise_seat_with_status(t_it->chairs, sb_seat, t_it->max_seats, false);
    const uint8_t first_act = next_clockwise_seat_with_status(t_it->chairs, bb_seat, t_it->max_seats, true);
    const eosio::time_point_sec now = now_sec();
    const bool runout = (first_act == SEAT_NONE);

    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.phase          = runout
            ? static_cast<uint8_t>(poker_phase::REVEAL_FLOP)
            : static_cast<uint8_t>(poker_phase::BETTING_PREFLOP);
        row.action_on_seat = first_act;
        row.phase_deadline = eosio::time_point_sec(
            now.sec_since_epoch() + (runout ? row.reveal_timeout_sec : row.action_timeout_sec)
        );
    });
    return true;
}

void paradice_contract::postholecom(
    uint64_t             table_id,
    uint64_t             hand_id,
    uint32_t             state_seq,
    eosio::checksum256   prev_state_hash,
    std::vector<uint8_t> hole_slot_assignments,
    eosio::checksum256   qrng_nonce,
    eosio::signature     dealer_sig
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->current_hand_id == hand_id, "active hand mismatch");
    eosio::check(t_it->phase == static_cast<uint8_t>(poker_phase::HOLE_DEAL), "table not in HOLE_DEAL phase");
    eosio::check(
        state_seq == t_it->state_seq + 1U && prev_state_hash == t_it->prev_state_hash,
        "state_seq or prev_state_hash mismatch"
    );

    std::vector<uint8_t> dealt_seats;
    for (const auto& ch : t_it->chairs) {
        if (ch.status == 1U || ch.status == 4U) dealt_seats.push_back(ch.seat_index);
    }
    const uint8_t h_per_seat = hole_cards_per_seat_for_game(t_it->game_type);
    eosio::check(
        hole_slot_assignments.size() == dealt_seats.size() * h_per_seat,
        "hole_slot_assignments size mismatch"
    );

    const uint8_t dsize = deck_size_for_game(t_it->game_type);
    uint64_t used_slots_mask = 0ULL;
    for (uint8_t sl : hole_slot_assignments) {
        eosio::check(sl < dsize && ((used_slots_mask >> sl) & 1ULL) == 0ULL, "invalid or duplicate hole slot");
        used_slots_mask |= (1ULL << sl);
    }

    const eosio::checksum256 payload_digest = eosio::sha256(
        reinterpret_cast<const char*>(hole_slot_assignments.data()),
        static_cast<uint32_t>(hole_slot_assignments.size())
    );
    std::array<uint8_t, 10> cards_none{};
    cards_none.fill(CARD_NONE);
    const uint8_t btn = t_it->button_seat;
    const auto body_122 = build_canonical_body_122(
        table_id, hand_id, state_seq, t_it->game_type,
        static_cast<uint8_t>(poker_phase::HOLE_DEAL), btn, t_it->chairs[btn].player,
        0U, 0LL, t_it->pot_spx, cards_none, qrng_nonce, payload_digest
    );
    const eosio::checksum256 next_state_hash = compute_state_hash_n(
        cfg.chain_id, get_self(), prev_state_hash, body_122.data()
    );
    verify_gameplay_seat_auth_and_sig(
        t_it->chairs[btn].player, table_id, btn, t_it->chairs[btn].device_id, t_it->chairs[btn].device_pubkey,
        SESS_ACT_HOLECOM, next_state_hash, dealer_sig, false
    );

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end(), "deck row missing");

    // Mark assigned hole slots in `slotpks` (`is_hole_slot = true`)
    slot_pks_table spks(get_self(), hand_id);
    std::vector<sp8depoker::seat_hole_commit> ev_commits;
    for (size_t idx = 0U; idx < dealt_seats.size(); ++idx) {
        const uint8_t sidx = dealt_seats[idx];
        for (uint8_t h = 0U; h < h_per_seat; ++h) {
            const uint8_t sl = hole_slot_assignments[idx * h_per_seat + h];
            auto sk_it = spks.find(make_slotpk_key(sidx, sl));
            if (sk_it != spks.end()) {
                spks.modify(sk_it, eosio::same_payer, [&](auto& row) {
                    row.is_hole_slot = true;
                });
            }
        }
        sp8depoker::seat_hole_commit sc{};
        sc.seat_index      = sidx;
        sc.player          = t_it->chairs[sidx].player;
        sc.slot_a          = hole_slot_assignments[idx * h_per_seat + 0U];
        sc.slot_b          = hole_slot_assignments[idx * h_per_seat + 1U];
        sc.hole_commitment = dk_it->seat_commit_roots[idx];
        ev_commits.push_back(sc);
    }

    const eosio::checksum256 deck_root = compute_deck_ciphertexts_root(dk_it->encrypted_cards);
    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        eosio::check(check_nonce_unused_and_record(row, qrng_nonce), "replayed qrng_nonce in hand");
        row.state_seq             = state_seq;
        row.hole_slot_assignments = hole_slot_assignments;
    });

    // Determine preflop first-to-act (clockwise after BB)
    const uint8_t sb_seat = (dealt_seats.size() == 2U)
        ? btn
        : next_clockwise_seat_with_status(t_it->chairs, btn, t_it->max_seats, false);
    const uint8_t bb_seat = next_clockwise_seat_with_status(t_it->chairs, sb_seat, t_it->max_seats, false);
    const uint8_t first_act = next_clockwise_seat_with_status(t_it->chairs, bb_seat, t_it->max_seats, true);

    const eosio::time_point_sec now = now_sec();
    const eosio::time_point_sec next_dl = eosio::time_point_sec(
        now.sec_since_epoch() + t_it->reveal_timeout_sec
    );

    uint64_t next_tseq = 0ULL;
    uint32_t next_hseq = 0U;
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.state_seq       = state_seq;
        row.prev_state_hash = next_state_hash;
        // ZK-02: Remain in HOLE_DEAL (`action_on_seat = SEAT_NONE`) until all dealt seats submit DLEQ-verified peer hole shares
        // (and V4 `submtvcom` rows) via `try_complete_hole_deal`!
        row.action_on_seat  = SEAT_NONE;
        row.phase_deadline  = next_dl;
        row.table_event_seq += 1ULL;
        row.hand_event_seq  += 1U;
        next_tseq            = row.table_event_seq;
        next_hseq            = row.hand_event_seq;
    });
    auto t_fresh_hc  = ptbls.find(table_id);
    auto dk_fresh_hc = decks.find(hand_id);
    if (t_fresh_hc != ptbls.end() && dk_fresh_hc != decks.end()) {
        try_complete_hole_deal(ptbls, t_fresh_hc, dk_fresh_hc);
    }

    sp8depoker::hole_cards_committed_event ev{};
    ev.dealt_seat_count   = static_cast<uint8_t>(dealt_seats.size());
    ev.la_fortuna_preflop = qrng_nonce;
    ev.deck_slots_root    = deck_root;
    ev.commitments        = ev_commits;
    ev.first_to_act_seat  = first_act;
    ev.action_deadline    = next_dl;
    ev.pots               = to_legacy_pot_views(t_it->pots);
    emit_paradice_event(cfg, table_id, next_tseq, hand_id, next_hseq, "evholecommit"_n, "hole_cards_committed", ev);
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::submtvcom(
    eosio::name                       player,
    uint64_t                          table_id,
    uint64_t                          hand_id,
    uint8_t                           seat_index,
    uint32_t                          state_seq,
    eosio::checksum256                prev_state_hash,
    std::vector<uint8_t>              tv_cipher,
    std::vector<std::vector<uint8_t>> tv_key_shares,
    std::vector<eosio::checksum256>   tv_vss_commitments,
    eosio::checksum256                tv_ephem_pk,
    eosio::checksum256                hole_commit_hash,
    eosio::checksum256                qrng_nonce,
    eosio::signature                  device_sig
) {
    require_auth(player);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->current_hand_id == hand_id, "active hand mismatch");
    eosio::check(
        is_v4_variant(t_it->arena_variant) && t_it->phase == static_cast<uint8_t>(poker_phase::HOLE_DEAL),
        "submtvcom only valid on V4 tables during HOLE_DEAL"
    );
    eosio::check(seat_index < t_it->chairs.size(), "seat_index out of bounds");
    const auto& ch = t_it->chairs[seat_index];
    eosio::check((ch.status == 1U || ch.status == 4U) && ch.player == player, "caller is not dealt seat");

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end() && !dk_it->hole_slot_assignments.empty(), "postholecom must precede submtvcom");
    const uint16_t seat_bit = static_cast<uint16_t>(1U << seat_index);
    eosio::check((dk_it->tv_commit_done_mask & seat_bit) == 0U, "seat already submitted submtvcom");

    // Extract seat's hole slots FIRST so we can validate canonical `tv_cipher` length (`PARA-02`) & unique `tv_ephem_pk` (`ZK-04`)
    std::vector<uint8_t> dealt_seats;
    size_t dealt_ord = 0U;
    for (const auto& c : t_it->chairs) {
        if (c.status == 1U || c.status == 4U) {
            if (c.seat_index == seat_index) dealt_ord = dealt_seats.size();
            dealt_seats.push_back(c.seat_index);
        }
    }
    const uint8_t h_per_seat = hole_cards_per_seat_for_game(t_it->game_type);
    std::vector<uint8_t> seat_holes(
        dk_it->hole_slot_assignments.begin() + static_cast<ptrdiff_t>(dealt_ord * h_per_seat),
        dk_it->hole_slot_assignments.begin() + static_cast<ptrdiff_t>((dealt_ord + 1U) * h_per_seat)
    );
    const size_t expected_tv_cipher_len = seat_holes.size() + 32U + seat_holes.size() * 32U;
    eosio::check(
        tv_cipher.size() == expected_tv_cipher_len &&
        tv_vss_commitments.size() == cfg.tv_threshold_t &&
        ristretto::ristretto255_is_canonical_non_identity(tv_ephem_pk),
        "invalid V4 Arena TV cipher length, VSS commitments, or ephemeral Ristretto255 pubkey"
    );
    for (const auto& ck : tv_vss_commitments) {
        eosio::check(ristretto::ristretto255_is_canonical(ck), "non-canonical Ristretto255 VSS commitment");
    }
    for (const auto& prev_tc : dk_it->tv_commitments) {
        eosio::check(prev_tc.tv_ephem_pk != tv_ephem_pk, "duplicate tv_ephem_pk across seats in V4 hand");
    }

    // Bind `tv_ephem_pk || hole_commit_hash || tv_cipher` under hardware signature (`PARA-02`)
    static constexpr char TVCOM_TAG[14] = {
        'S','P','8','D','E','_','T','V','C','O','M','_','V','2'
    };
    std::vector<uint8_t> tvcom_pre(14U + 32U + 32U + tv_cipher.size(), 0U);
    std::memcpy(tvcom_pre.data() + 0U, TVCOM_TAG, 14U);
    const auto epk_arr = tv_ephem_pk.extract_as_byte_array();
    const auto hc_arr  = hole_commit_hash.extract_as_byte_array();
    std::memcpy(tvcom_pre.data() + 14U, epk_arr.data(), 32U);
    std::memcpy(tvcom_pre.data() + 46U, hc_arr.data(), 32U);
    std::memcpy(tvcom_pre.data() + 78U, tv_cipher.data(), tv_cipher.size());
    const eosio::checksum256 tvcom_payload_digest = eosio::sha256(
        reinterpret_cast<const char*>(tvcom_pre.data()), static_cast<uint32_t>(tvcom_pre.size())
    );

    // Verify P-256 signature against caller-supplied `prev_state_hash` (same-block concurrency)
    std::array<uint8_t, 10> cards_none{};
    cards_none.fill(CARD_NONE);
    const auto body_122 = build_canonical_body_122(
        table_id, hand_id, state_seq, t_it->game_type,
        static_cast<uint8_t>(poker_phase::HOLE_DEAL), seat_index, player,
        0U, 0LL, t_it->pot_spx, cards_none, qrng_nonce, tvcom_payload_digest
    );
    const eosio::checksum256 sig_digest = compute_state_hash_n(
        cfg.chain_id, get_self(), prev_state_hash, body_122.data()
    );
    verify_gameplay_seat_auth_and_sig(
        player, table_id, seat_index, ch.device_id, ch.device_pubkey,
        SESS_ACT_HOLECOM, sig_digest, device_sig, true
    );

    // Lock single per-`(hand_id, guardian)` bond on first `submtvcom`
    std::vector<uint64_t> guarded_ids = dk_it->guarded_tv_guardian_ids;
    if (guarded_ids.empty()) {
        tv_guardians_table guards(get_self(), get_self().value);
        for (auto g_it = guards.begin(); g_it != guards.end(); ++g_it) {
            if (g_it->status == 0U && g_it->pending_slash_debt_spx == 0LL &&
                (g_it->bond_spx - g_it->locked_bond_spx) >= cfg.per_hand_guardian_bond) {
                guards.modify(g_it, eosio::same_payer, [&](auto& row) {
                    row.locked_bond_spx += cfg.per_hand_guardian_bond;
                });
                guarded_ids.push_back(g_it->guardian_id);
            }
        }
    }
    eosio::check(
        guarded_ids.size() >= static_cast<size_t>(2U * cfg.tv_threshold_t - 1U) &&
        tv_key_shares.size() >= guarded_ids.size(),
        "insufficient active TV guardians or tv_key_shares for V4 hand"
    );
    eosio::check(
        verify_unique_tv_key_shares(tv_key_shares, tv_vss_commitments, guarded_ids, guarded_ids.size()),
        "invalid, duplicate-index, or unverified tv_key_shares"
    );

    const uint16_t next_mask = static_cast<uint16_t>(dk_it->tv_commit_done_mask | seat_bit);

    const uint32_t next_seq = t_it->state_seq + 1U;
    const auto chain_body   = build_canonical_body_122(
        table_id, hand_id, next_seq, t_it->game_type,
        static_cast<uint8_t>(poker_phase::HOLE_DEAL), seat_index, player,
        0U, 0LL, t_it->pot_spx, cards_none, qrng_nonce, tvcom_payload_digest
    );
    const eosio::checksum256 next_state_hash = compute_state_hash_n(
        cfg.chain_id, get_self(), t_it->prev_state_hash, chain_body.data()
    );

    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        eosio::check(check_nonce_unused_and_record(row, qrng_nonce), "replayed qrng_nonce in hand");
        row.state_seq               = next_seq;
        row.tv_commit_done_mask     = next_mask;
        row.guarded_tv_guardian_ids = guarded_ids;
        tv_eval_commitment tc{};
        tc.seat_index         = seat_index;
        tc.player             = player;
        tc.device_id          = ch.device_id;
        tc.hole_slots         = seat_holes;
        tc.tv_cipher          = tv_cipher;
        tc.tv_key_shares      = tv_key_shares;
        tc.tv_vss_commitments = tv_vss_commitments;
        tc.tv_ephem_pk        = tv_ephem_pk;
        tc.hole_commit_hash   = hole_commit_hash;
        tc.was_folded         = false;
        row.tv_commitments.push_back(tc);
    });

    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.state_seq       = next_seq;
        row.prev_state_hash = next_state_hash;
    });

    auto t_fresh_tv  = ptbls.find(table_id);
    auto dk_fresh_tv = decks.find(hand_id);
    if (t_fresh_tv != ptbls.end() && dk_fresh_tv != decks.end()) {
        try_complete_hole_deal(ptbls, t_fresh_tv, dk_fresh_tv);
    }
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::playeract(
    eosio::name                       player,
    uint64_t                          table_id,
    uint64_t                          hand_id,
    uint32_t                          state_seq,
    eosio::checksum256                prev_state_hash,
    uint8_t                           action_enum,
    int64_t                           amount_spx,
    std::vector<uint8_t>              fold_undealt_slots,
    std::vector<std::vector<uint8_t>> fold_undealt_scalars,
    eosio::checksum256                qrng_nonce,
    eosio::signature                  device_sig
) {
    require_auth(player);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->current_hand_id == hand_id, "active hand mismatch");
    eosio::check(
        t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_PREFLOP) ||
        t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_FLOP) ||
        t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_TURN) ||
        t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_RIVER),
        "table not in a BETTING_* phase"
    );
    eosio::check(
        state_seq == t_it->state_seq + 1U && prev_state_hash == t_it->prev_state_hash,
        "state_seq or prev_state_hash mismatch"
    );
    const uint8_t seat_idx = t_it->action_on_seat;
    eosio::check(seat_idx < t_it->chairs.size(), "invalid action_on_seat");
    std::vector<chair_state> next_chairs = t_it->chairs;
    auto& actor_ch = next_chairs[seat_idx];
    eosio::check(actor_ch.player == player && actor_ch.status == 1U, "not caller's turn to act");

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end(), "deck row missing");

    // Verify 122B hardware signature (`PARA-13`: bind `compute_fold_payload_digest` on `ACT_FOLD`)
    std::array<uint8_t, 10> cards_pad{};
    cards_pad.fill(CARD_NONE);
    for (size_t i = 0U; i < dk_it->board_cards.size() && i < 5U; ++i) {
        cards_pad[i] = dk_it->board_cards[i];
    }
    eosio::checksum256 act_payload_digest{};
    if (action_enum == static_cast<uint8_t>(action_type_enum::ACT_FOLD)) {
        eosio::check(
            !fold_undealt_slots.empty() && fold_undealt_slots.size() == fold_undealt_scalars.size(),
            "ACT_FOLD requires non-empty fold_undealt_slots and fold_undealt_scalars"
        );
        act_payload_digest = compute_fold_payload_digest(fold_undealt_slots, fold_undealt_scalars);
    } else {
        eosio::check(
            fold_undealt_slots.empty() && fold_undealt_scalars.empty(),
            "fold_undealt_slots and fold_undealt_scalars must be empty for non-fold actions"
        );
    }
    const auto body_122 = build_canonical_body_122(
        table_id, hand_id, state_seq, t_it->game_type,
        t_it->street, seat_idx, player,
        action_enum, amount_spx, t_it->pot_spx, cards_pad, qrng_nonce, act_payload_digest
    );
    const eosio::checksum256 next_state_hash = compute_state_hash_n(
        cfg.chain_id, get_self(), prev_state_hash, body_122.data()
    );
    verify_gameplay_seat_auth_and_sig(
        player, table_id, seat_idx, actor_ch.device_id, actor_ch.device_pubkey,
        SESS_ACT_BET, next_state_hash, device_sig, true
    );

    int64_t added_spx        = 0LL;
    int64_t next_cur_bet     = t_it->current_bet_spx;
    int64_t next_raise_delta = t_it->last_full_raise_delta;
    uint16_t next_raise_id   = t_it->full_raise_id;

    if (action_enum == static_cast<uint8_t>(action_type_enum::ACT_FOLD)) {
        // Mandatory undealt-slot scalar release & synchronous `scalarmult_base_bytes` verification (`PARA-13`)
        const uint8_t dsize = deck_size_for_game(t_it->game_type);
        slot_pks_table spks(get_self(), hand_id);
        uint64_t seen_fold_mask = 0ULL;
        for (size_t i = 0U; i < fold_undealt_slots.size(); ++i) {
            const uint8_t sl = fold_undealt_slots[i];
            eosio::check(sl < dsize && ((seen_fold_mask >> sl) & 1ULL) == 0ULL, "fold scalar slot out of bounds or duplicate");
            seen_fold_mask |= (1ULL << sl);
            eosio::check(ristretto::is_canonical_scalar_32b(fold_undealt_scalars[i]), "non-canonical fold scalar");
            auto sk_it = spks.find(make_slotpk_key(seat_idx, sl));
            eosio::check(sk_it != spks.end() && !sk_it->is_hole_slot, "fold scalar references invalid or hole slot");
            if (sk_it->slot_pubkey_32b.size() == 32U && !ristretto::is_all_zero_32b(sk_it->slot_pubkey_32b.data())) {
                ristretto::bytes32 pk_32b{};
                std::memcpy(pk_32b.data(), sk_it->slot_pubkey_32b.data(), 32U);
                eosio::check(
                    ristretto::scalarmult_base_bytes(fold_undealt_scalars[i].data()) == pk_32b,
                    "ACT_FOLD scalar does not match committed slot_pubkey_32b"
                );
            }
            spks.modify(sk_it, eosio::same_payer, [&](auto& row) {
                row.scalar_revealed     = true;
                row.revealed_scalar_32b = fold_undealt_scalars[i];
            });
        }
        for (auto sk = spks.lower_bound(make_slotpk_key(seat_idx, 0U));
             sk != spks.end() && sk->seat_index == seat_idx;
             ++sk) {
            if (sk->card_slot >= dsize || sk->is_hole_slot) continue;
            if (std::find(dk_it->hole_slot_assignments.begin(), dk_it->hole_slot_assignments.end(), sk->card_slot) !=
                dk_it->hole_slot_assignments.end()) {
                continue;
            }
            if (std::find(dk_it->board_slots.begin(), dk_it->board_slots.end(), sk->card_slot) !=
                dk_it->board_slots.end()) {
                continue;
            }
            eosio::check(sk->scalar_revealed, "must reveal all undealt fold scalars");
        }
        actor_ch.status            = 3U; // FOLDED
        actor_ch.acted_this_street = true;
    } else if (action_enum == static_cast<uint8_t>(action_type_enum::ACT_CHECK)) {
        eosio::check(actor_ch.street_committed_spx == t_it->current_bet_spx, "cannot CHECK facing an uncalled bet");
        actor_ch.acted_this_street     = true;
        actor_ch.last_acted_full_raise = next_raise_id;
    } else if (action_enum == static_cast<uint8_t>(action_type_enum::ACT_CALL)) {
        const int64_t to_call = std::max<int64_t>(0LL, t_it->current_bet_spx - actor_ch.street_committed_spx);
        eosio::check(to_call > 0LL, "nothing to CALL");
        added_spx = std::min(actor_ch.stack_spx, to_call);
        actor_ch.stack_spx            -= added_spx;
        actor_ch.street_committed_spx += added_spx;
        actor_ch.total_committed_spx  += added_spx;
        actor_ch.acted_this_street     = true;
        actor_ch.last_acted_full_raise = next_raise_id;
        if (actor_ch.stack_spx == 0LL) actor_ch.status = 4U;
    } else if (action_enum == static_cast<uint8_t>(action_type_enum::ACT_BET) ||
               action_enum == static_cast<uint8_t>(action_type_enum::ACT_RAISE) ||
               action_enum == static_cast<uint8_t>(action_type_enum::ACT_ALL_IN)) {
        const bool is_plo =
            (t_it->game_type == static_cast<uint8_t>(game_type_enum::GAME_POKER_PLO4)) ||
            (t_it->game_type == static_cast<uint8_t>(game_type_enum::GAME_POKER_PLO5));
        int64_t max_pot_street_bet = 0LL;
        if (is_plo) {
            const int64_t call_needed    = std::max<int64_t>(0LL, t_it->current_bet_spx - actor_ch.street_committed_spx);
            const int64_t pot_after_call = t_it->pot_spx + call_needed;
            max_pot_street_bet = t_it->current_bet_spx + std::max<int64_t>(pot_after_call, t_it->big_blind_spx);
        }

        int64_t target_street_bet = amount_spx;
        if (action_enum == static_cast<uint8_t>(action_type_enum::ACT_ALL_IN)) {
            target_street_bet = actor_ch.street_committed_spx + actor_ch.stack_spx;
            if (is_plo) {
                target_street_bet = std::min<int64_t>(target_street_bet, max_pot_street_bet);
            }
        } else if (is_plo) {
            eosio::check(target_street_bet <= max_pot_street_bet, "PLO bet/raise exceeds pot-limit maximum");
        }

        eosio::check(target_street_bet > actor_ch.street_committed_spx, "bet/raise must add chips");
        added_spx = target_street_bet - actor_ch.street_committed_spx;
        eosio::check(added_spx <= actor_ch.stack_spx, "bet/raise exceeds chair stack_spx");

        if (target_street_bet > t_it->current_bet_spx) {
            const int64_t raise_delta = target_street_bet - t_it->current_bet_spx;
            if (action_enum != static_cast<uint8_t>(action_type_enum::ACT_ALL_IN)) {
                eosio::check(raise_delta >= t_it->last_full_raise_delta, "raise below min full raise");
            } else if (actor_ch.acted_this_street && actor_ch.last_acted_full_raise == t_it->full_raise_id) {
                eosio::check(false, "incomplete short all-in did not reopen raising for already-acted seat");
            }
            if (raise_delta >= t_it->last_full_raise_delta) {
                next_raise_delta = raise_delta;
                next_raise_id   += 1U;
                for (auto& c : next_chairs) {
                    if (c.seat_index != seat_idx && c.status == 1U) {
                        c.acted_this_street = false;
                    }
                }
            }
            next_cur_bet = target_street_bet;
        }
        actor_ch.stack_spx            -= added_spx;
        actor_ch.street_committed_spx += added_spx;
        actor_ch.total_committed_spx  += added_spx;
        actor_ch.acted_this_street     = true;
        actor_ch.last_acted_full_raise = next_raise_id;
        if (actor_ch.stack_spx == 0LL) actor_ch.status = 4U;
    } else {
        eosio::check(false, "unsupported playeract action_enum");
    }

    actor_ch.consecutive_timeouts = 0U;
    const int64_t next_pot = t_it->pot_spx + added_spx;

    // Count remaining non-folded contenders & check whether street betting is closed
    uint32_t live_contenders = 0U;
    uint32_t can_act_cnt     = 0U;
    bool     all_matched     = true;
    for (const auto& c : next_chairs) {
        if (c.status == 1U || c.status == 4U) {
            ++live_contenders;
        }
        if (c.status == 1U && c.stack_spx > 0LL) {
            ++can_act_cnt;
            if (!c.acted_this_street || c.street_committed_spx != next_cur_bet) {
                all_matched = false;
            }
        }
    }

    const bool uncontested_win = (live_contenders <= 1U);
    const bool street_closed   = uncontested_win || all_matched;

    uint64_t next_tseq = t_it->table_event_seq;
    uint32_t next_hseq = t_it->hand_event_seq;

    uint8_t next_phase = t_it->phase;
    uint8_t next_actor = SEAT_NONE;
    if (uncontested_win) {
        // Award uncontested pot immediately via shared pots helper (`showdown` skipped on fold-win)
        settle_uncontested_hand_pot(cfg, *t_it, *dk_it, next_chairs, next_tseq, next_hseq);
        next_phase = static_cast<uint8_t>(poker_phase::SETTLED);
    } else if (street_closed) {
        for (auto& c : next_chairs) {
            c.street_committed_spx = 0LL;
            c.acted_this_street    = false;
        }
        next_cur_bet     = 0LL;
        next_raise_delta = t_it->big_blind_spx;
        if (t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_PREFLOP)) {
            next_phase = static_cast<uint8_t>(poker_phase::REVEAL_FLOP);
        } else if (t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_FLOP)) {
            next_phase = static_cast<uint8_t>(poker_phase::REVEAL_TURN);
        } else if (t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_TURN)) {
            next_phase = static_cast<uint8_t>(poker_phase::REVEAL_RIVER);
        } else {
            next_phase = static_cast<uint8_t>(poker_phase::SHOWDOWN);
        }
    } else {
        next_actor = next_clockwise_seat_with_status(next_chairs, seat_idx, t_it->max_seats, true);
    }

    const eosio::time_point_sec now = now_sec();
    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        eosio::check(check_nonce_unused_and_record(row, qrng_nonce), "replayed qrng_nonce in hand");
        row.state_seq = state_seq;
        if (action_enum == static_cast<uint8_t>(action_type_enum::ACT_FOLD)) {
            row.folded_scalars_done_mask |= static_cast<uint16_t>(1U << seat_idx);
            for (auto& tc : row.tv_commitments) {
                if (tc.seat_index == seat_idx) tc.was_folded = true;
            }
        }
        if (uncontested_win && is_v4_variant(t_it->arena_variant)) {
            row.tv_delay_active       = true;
            row.tv_reveal_at          = eosio::time_point_sec(now.sec_since_epoch() + cfg.arena_tv_delay_sec);
            row.tv_challenge_deadline = now;
        }
    });

    const eosio::time_point_sec next_dl = eosio::time_point_sec(
        now.sec_since_epoch() + (street_closed ? t_it->reveal_timeout_sec : t_it->action_timeout_sec)
    );
    ++next_tseq;
    ++next_hseq;
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.state_seq             = state_seq;
        row.prev_state_hash       = next_state_hash;
        row.phase                 = next_phase;
        row.pot_spx               = uncontested_win ? 0LL : next_pot;
        row.current_bet_spx       = next_cur_bet;
        row.last_full_raise_delta = next_raise_delta;
        row.full_raise_id         = next_raise_id;
        row.action_on_seat        = next_actor;
        row.phase_deadline        = next_dl;
        row.chairs                = next_chairs;
        row.table_event_seq       = next_tseq;
        row.hand_event_seq        = next_hseq;
    });

    sp8depoker::action_taken_event ev{};
    ev.street               = street_label_for_enum(t_it->street);
    ev.seat_index           = seat_idx;
    ev.player               = player;
    ev.action_type          = action_label_for_enum(action_enum);
    ev.amount_added         = added_spx;
    ev.street_bet_to        = actor_ch.street_committed_spx;
    ev.total_hand_committed = actor_ch.total_committed_spx;
    ev.stack_after          = actor_ch.stack_spx;
    ev.current_street_bet   = next_cur_bet;
    ev.min_next_raise_to    = next_cur_bet + next_raise_delta;
    ev.is_all_in            = (actor_ch.status == 4U);
    ev.is_timeout           = false;
    ev.time_bank_rem_sec    = actor_ch.time_bank_rem_sec;
    ev.next_to_act_seat     = next_actor;
    ev.next_action_deadline = next_dl;
    ev.street_closed        = street_closed;
    ev.pots                 = to_legacy_pot_views(t_it->pots);
    emit_paradice_event(cfg, table_id, next_tseq, hand_id, next_hseq, "evaction"_n, "action_taken", ev);
    cfg_tbl.set(cfg, get_self());
}

bool paradice_contract::try_complete_board_reveal(
    paradice_config&             cfg,
    poker_tables_table&          ptbls,
    poker_tables_table::const_iterator t_it,
    decks_table&                 decks,
    decks_table::const_iterator        dk_fresh,
    const std::vector<uint8_t>&  candidate_board_slots,
    eosio::checksum256           qrng_nonce,
    eosio::checksum256           street_seed,
    uint64_t&                    out_tseq,
    uint32_t&                    out_hseq
) {
    if (t_it == ptbls.end() || dk_fresh == decks.end() || candidate_board_slots.empty()) {
        return false;
    }
    if (t_it->phase != static_cast<uint8_t>(poker_phase::REVEAL_FLOP) &&
        t_it->phase != static_cast<uint8_t>(poker_phase::REVEAL_TURN) &&
        t_it->phase != static_cast<uint8_t>(poker_phase::REVEAL_RIVER)) {
        return false;
    }

    // PARA-05: Enforce deterministic canonical street board slots (3 Flop, 1 Turn, 1 River)
    const uint8_t dsize_chk = deck_size_for_game(t_it->game_type);
    const size_t expected_street_cnt = (t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_FLOP)) ? 3U : 1U;
    const std::vector<uint8_t> expected_street_slots = derive_expected_street_slots(
        dsize_chk, dk_fresh->hole_slot_assignments, dk_fresh->board_slots, expected_street_cnt
    );
    eosio::check(
        candidate_board_slots == expected_street_slots,
        "candidate_board_slots must equal canonical expected_street_slots"
    );

    std::vector<uint8_t> dealt_seats;
    std::vector<uint8_t> live_seats;
    bool pending_fold_scalars = false;
    for (const auto& c : t_it->chairs) {
        if (c.status == 1U || c.status == 4U) {
            dealt_seats.push_back(c.seat_index);
            live_seats.push_back(c.seat_index);
        } else if (c.status == 3U) {
            if (((dk_fresh->folded_scalars_done_mask >> c.seat_index) & 1U) != 0U) {
                dealt_seats.push_back(c.seat_index);
            } else if (c.fold_scalars_pending) {
                pending_fold_scalars = true;
            }
        }
    }
    if (pending_fold_scalars || live_seats.empty()) {
        return false;
    }

    bool all_shares_ready = true;
    for (uint8_t sl : candidate_board_slots) {
        for (uint8_t ls : live_seats) {
            bool found = false;
            for (const auto& ds : dk_fresh->decrypt_shares) {
                if (!ds.for_arena_tv && !ds.player_fault_proven && ds.seat_index == ls && ds.card_slot == sl) {
                    found = true;
                    break;
                }
            }
            if (!found) { all_shares_ready = false; break; }
        }
        if (!all_shares_ready) break;
    }
    if (!all_shares_ready) {
        return false;
    }

    const uint64_t table_id = t_it->table_id;
    const uint64_t hand_id  = dk_fresh->hand_id;
    const eosio::time_point_sec now = now_sec();
    slot_pks_table spks(get_self(), hand_id);
    const uint8_t dsize = deck_size_for_game(t_it->game_type);
    std::vector<uint8_t> newly_revealed;
    for (uint8_t sl : candidate_board_slots) {
        eosio::check(
            sl < dk_fresh->encrypted_cards.size() && dk_fresh->encrypted_cards[sl].size() == 64U,
            "corrupted board ciphertext"
        );
        ristretto::ristretto_point c1_pt{}, c2_pt{}, sum_shares{};
        eosio::check(
            ristretto::ristretto255_decode(dk_fresh->encrypted_cards[sl].data(), c1_pt) &&
            ristretto::ristretto255_decode(dk_fresh->encrypted_cards[sl].data() + 32U, c2_pt),
            "corrupted board ciphertext"
        );
        for (uint8_t ls : live_seats) {
            for (const auto& ds : dk_fresh->decrypt_shares) {
                if (!ds.for_arena_tv && !ds.player_fault_proven && ds.seat_index == ls && ds.card_slot == sl) {
                    ristretto::ristretto_point d_pt{};
                    eosio::check(ristretto::ristretto255_decode(ds.share_point.data(), d_pt), "bad share_point");
                    sum_shares = ristretto::point_add(sum_shares, d_pt);
                    break;
                }
            }
        }
        for (uint8_t ds_seat : dealt_seats) {
            if (std::find(live_seats.begin(), live_seats.end(), ds_seat) != live_seats.end()) continue;
            auto sk_it = spks.find(make_slotpk_key(ds_seat, sl));
            eosio::check(sk_it != spks.end() && sk_it->scalar_revealed, "missing folded seat scalar for board slot");
            const auto fold_d = ristretto::point_scalarmult(c1_pt, sk_it->revealed_scalar_32b.data());
            sum_shares = ristretto::point_add(sum_shares, fold_d);
        }
        const auto m_bytes = ristretto::ristretto255_encode(ristretto::point_sub(c2_pt, sum_shares));
        uint8_t matched_card = CARD_NONE;
        for (uint8_t idx = 0U; idx < dsize; ++idx) {
            const uint8_t cid = (dsize == 36U) ? static_cast<uint8_t>(idx + 16U) : idx;
            if (ristretto::hash_card_to_ristretto255(cid) == m_bytes) {
                matched_card = cid;
                break;
            }
        }
        eosio::check(matched_card != CARD_NONE, "decrypted Ristretto255 point did not match a canonical card");
        newly_revealed.push_back(matched_card);
    }

    std::vector<uint8_t> next_board = dk_fresh->board_cards;
    next_board.insert(next_board.end(), newly_revealed.begin(), newly_revealed.end());
    decks.modify(dk_fresh, eosio::same_payer, [&](auto& row) {
        for (uint8_t sl : candidate_board_slots) row.board_slots.push_back(sl);
        row.board_cards = next_board;
    });

    const uint8_t first_post = next_clockwise_seat_with_status(t_it->chairs, t_it->button_seat, t_it->max_seats, true);
    uint32_t can_act_cnt = 0U;
    for (const auto& c : t_it->chairs) {
        if (c.status == 1U && c.stack_spx > 0LL) ++can_act_cnt;
    }
    const bool runout = (can_act_cnt <= 1U);

    uint8_t next_ph = t_it->phase;
    uint8_t next_st = t_it->street;
    if (t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_FLOP)) {
        next_st = static_cast<uint8_t>(poker_street_enum::STREET_FLOP);
        next_ph = runout ? static_cast<uint8_t>(poker_phase::REVEAL_TURN) : static_cast<uint8_t>(poker_phase::BETTING_FLOP);
    } else if (t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_TURN)) {
        next_st = static_cast<uint8_t>(poker_street_enum::STREET_TURN);
        next_ph = runout ? static_cast<uint8_t>(poker_phase::REVEAL_RIVER) : static_cast<uint8_t>(poker_phase::BETTING_TURN);
    } else {
        next_st = static_cast<uint8_t>(poker_street_enum::STREET_RIVER);
        next_ph = runout ? static_cast<uint8_t>(poker_phase::SHOWDOWN) : static_cast<uint8_t>(poker_phase::BETTING_RIVER);
    }

    const eosio::time_point_sec next_dl = eosio::time_point_sec(
        now.sec_since_epoch() + (runout ? t_it->reveal_timeout_sec : t_it->action_timeout_sec)
    );
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.phase            = next_ph;
        row.street           = next_st;
        row.action_on_seat   = runout ? SEAT_NONE : first_post;
        row.phase_deadline   = next_dl;
        row.table_event_seq += 1ULL;
        row.hand_event_seq  += 1U;
        out_tseq             = row.table_event_seq;
        out_hseq             = row.hand_event_seq;
    });

    sp8depoker::street_revealed_event srev{};
    srev.street                = street_label_for_enum(next_st);
    srev.street_index          = next_st;
    srev.revealed_cards        = newly_revealed;
    srev.revealed_slot_indices = candidate_board_slots;
    srev.board_cards           = next_board;
    srev.la_fortuna_digest     = qrng_nonce;
    srev.street_seed           = street_seed;
    srev.is_all_in_runout      = runout;
    srev.first_to_act_seat     = runout ? SEAT_NONE : first_post;
    srev.action_deadline       = next_dl;
    srev.pots                  = to_legacy_pot_views(t_it->pots);
    emit_paradice_event(cfg, table_id, out_tseq, hand_id, out_hseq, "evstreetrev"_n, "street_revealed", srev);
    return true;
}

void paradice_contract::submfoldkeys(
    eosio::name                       player,
    uint64_t                          table_id,
    uint64_t                          hand_id,
    uint32_t                          state_seq,
    eosio::checksum256                prev_state_hash,
    std::vector<uint8_t>              fold_undealt_slots,
    std::vector<std::vector<uint8_t>> fold_undealt_scalars,
    eosio::checksum256                qrng_nonce,
    eosio::signature                  device_sig
) {
    require_auth(player);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->current_hand_id == hand_id, "active hand mismatch");

    uint8_t seat_idx = SEAT_NONE;
    for (const auto& ch : t_it->chairs) {
        if (ch.player == player && ch.fold_scalars_pending) {
            seat_idx = ch.seat_index;
            break;
        }
    }
    eosio::check(seat_idx != SEAT_NONE, "no pending timeout-fold scalars for caller");
    eosio::check(
        state_seq == t_it->state_seq + 1U && prev_state_hash == t_it->prev_state_hash,
        "state_seq or prev_state_hash mismatch in submfoldkeys"
    );
    eosio::check(
        !fold_undealt_slots.empty() && fold_undealt_slots.size() == fold_undealt_scalars.size(),
        "invalid fold_undealt_slots / fold_undealt_scalars"
    );

    const eosio::checksum256 pl_digest = compute_fold_payload_digest(fold_undealt_slots, fold_undealt_scalars);
    std::array<uint8_t, 10> cards_none{};
    cards_none.fill(CARD_NONE);
    const auto body_122 = build_canonical_body_122(
        table_id, hand_id, state_seq, t_it->game_type,
        t_it->street, seat_idx, player,
        static_cast<uint8_t>(action_type_enum::ACT_TIMEOUT_FOLD),
        0LL, t_it->pot_spx, cards_none, qrng_nonce, pl_digest
    );
    const eosio::checksum256 sig_digest = compute_state_hash_n(
        cfg.chain_id, get_self(), prev_state_hash, body_122.data()
    );
    verify_gameplay_seat_auth_and_sig(
        player, table_id, seat_idx, t_it->chairs[seat_idx].device_id, t_it->chairs[seat_idx].device_pubkey,
        SESS_ACT_REVEAL, sig_digest, device_sig, true
    );

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end(), "deck row missing");

    const uint8_t dsize = deck_size_for_game(t_it->game_type);
    slot_pks_table spks(get_self(), hand_id);
    uint64_t seen_fold_mask = 0ULL;
    for (size_t i = 0U; i < fold_undealt_slots.size(); ++i) {
        const uint8_t sl = fold_undealt_slots[i];
        eosio::check(sl < dsize && ((seen_fold_mask >> sl) & 1ULL) == 0ULL, "undealt slot out of deck bounds or duplicate");
        seen_fold_mask |= (1ULL << sl);
        eosio::check(ristretto::is_canonical_scalar_32b(fold_undealt_scalars[i]), "non-canonical fold scalar");
        auto sk_it = spks.find(make_slotpk_key(seat_idx, sl));
        eosio::check(sk_it != spks.end() && !sk_it->is_hole_slot, "invalid undealt slot");
        if (sk_it->slot_pubkey_32b.size() == 32U) {
            bool all_zero_pk = true;
            for (uint8_t b : sk_it->slot_pubkey_32b) {
                if (b != 0U) { all_zero_pk = false; break; }
            }
            if (!all_zero_pk) {
                ristretto::bytes32 pk_32b{};
                std::memcpy(pk_32b.data(), sk_it->slot_pubkey_32b.data(), 32U);
                eosio::check(
                    ristretto::scalarmult_base_bytes(fold_undealt_scalars[i].data()) == pk_32b,
                    "fold scalar does not match committed slot_pubkey_32b"
                );
            }
        }
        spks.modify(sk_it, eosio::same_payer, [&](auto& row) {
            row.scalar_revealed     = true;
            row.revealed_scalar_32b = fold_undealt_scalars[i];
        });
    }
    for (auto sk = spks.lower_bound(make_slotpk_key(seat_idx, 0U));
         sk != spks.end() && sk->seat_index == seat_idx;
         ++sk) {
        if (sk->card_slot >= dsize || sk->is_hole_slot) continue;
        if (std::find(dk_it->hole_slot_assignments.begin(), dk_it->hole_slot_assignments.end(), sk->card_slot) !=
            dk_it->hole_slot_assignments.end()) {
            continue;
        }
        if (std::find(dk_it->board_slots.begin(), dk_it->board_slots.end(), sk->card_slot) !=
            dk_it->board_slots.end()) {
            continue;
        }
        eosio::check(sk->scalar_revealed, "must reveal all undealt fold scalars");
    }

    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        eosio::check(check_nonce_unused_and_record(row, qrng_nonce), "replayed qrng_nonce in hand");
        row.state_seq                = state_seq;
        row.folded_scalars_done_mask |= static_cast<uint16_t>(1U << seat_idx);
    });
    // PARA-07: Advance `t_it->state_seq` and `t_it->prev_state_hash` deterministically on `submfoldkeys`
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.state_seq                             = state_seq;
        row.prev_state_hash                       = sig_digest;
        row.chairs[seat_idx].fold_scalars_pending = false;
    });

    auto t_fresh  = ptbls.find(table_id);
    auto dk_fresh = decks.find(hand_id);
    if (t_fresh != ptbls.end() && dk_fresh != decks.end() &&
        (t_fresh->phase == static_cast<uint8_t>(poker_phase::REVEAL_FLOP) ||
         t_fresh->phase == static_cast<uint8_t>(poker_phase::REVEAL_TURN) ||
         t_fresh->phase == static_cast<uint8_t>(poker_phase::REVEAL_RIVER))) {
        std::vector<uint8_t> live_seats;
        bool pending_fold_scalars = false;
        for (const auto& c : t_fresh->chairs) {
            if (c.status == 1U || c.status == 4U) {
                live_seats.push_back(c.seat_index);
            } else if (c.status == 3U && c.fold_scalars_pending &&
                       ((dk_fresh->folded_scalars_done_mask >> c.seat_index) & 1U) == 0U) {
                pending_fold_scalars = true;
            }
        }
        const size_t expected_slots = (t_fresh->phase == static_cast<uint8_t>(poker_phase::REVEAL_FLOP)) ? 3U : 1U;
        if (!pending_fold_scalars && !live_seats.empty()) {
            const std::vector<uint8_t> canonical_slots = derive_expected_street_slots(
                dsize, dk_fresh->hole_slot_assignments, dk_fresh->board_slots, expected_slots
            );
            eosio::checksum256 street_seed = qrng_nonce;
            bool seed_set = false;
            bool all_ready = (canonical_slots.size() == expected_slots);
            for (uint8_t sl : canonical_slots) {
                for (uint8_t ls : live_seats) {
                    bool found = false;
                    for (const auto& ds2 : dk_fresh->decrypt_shares) {
                        if (!ds2.for_arena_tv && !ds2.player_fault_proven && ds2.seat_index == ls && ds2.card_slot == sl) {
                            if (!seed_set) {
                                street_seed = ds2.dleq_proof_hash;
                                seed_set = true;
                            }
                            found = true;
                            break;
                        }
                    }
                    if (!found) { all_ready = false; break; }
                }
                if (!all_ready) break;
            }
            if (all_ready) {
                uint64_t next_tseq = t_fresh->table_event_seq + 1ULL;
                uint32_t next_hseq = t_fresh->hand_event_seq + 1U;
                if (try_complete_board_reveal(cfg, ptbls, t_fresh, decks, dk_fresh, canonical_slots, qrng_nonce, street_seed, next_tseq, next_hseq)) {
                    cfg_tbl.set(cfg, get_self());
                }
            }
        }
    }
}

void paradice_contract::submdecshare(
    eosio::name                       actor,
    uint64_t                          table_id,
    uint64_t                          hand_id,
    uint32_t                          state_seq,
    eosio::checksum256                prev_state_hash,
    uint8_t                           target_type,
    std::vector<uint8_t>              card_slots,
    std::vector<std::vector<uint8_t>> shares,
    std::vector<std::vector<uint8_t>> dleq_proof_bytes,
    bool                              for_arena_tv,
    eosio::checksum256                qrng_nonce,
    eosio::signature                  device_sig
) {
    require_auth(actor);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end() && dk_it->table_id == table_id, "deck row not found for (table_id, hand_id)");
    eosio::check(
        !card_slots.empty() && card_slots.size() == shares.size() && card_slots.size() == dleq_proof_bytes.size(),
        "card_slots, shares, and dleq_proof_bytes length mismatch"
    );

    const eosio::time_point_sec now = now_sec();
    uint8_t            seat_idx         = SEAT_NONE;
    uint64_t           guardian_id      = 0ULL;
    bool               fault_proven     = false;
    eosio::checksum256 next_state_hash{};
    std::vector<size_t> indices_to_insert;

    if (for_arena_tv) {
        eosio::check(dk_it->tv_delay_active && !dk_it->tv_revealed && now >= dk_it->tv_reveal_at, "V4 Arena TV reveal window not open");
        tv_guardians_table guards(get_self(), get_self().value);
        auto by_own = guards.get_index<"byowner"_n>();
        auto g_it = by_own.find(actor.value);
        eosio::check(
            g_it != by_own.end() && g_it->status == 0U && g_it->pending_slash_debt_spx == 0LL,
            "actor is not an ACTIVE debt-free TV guardian"
        );
        guardian_id = g_it->guardian_id;
        eosio::check(
            std::find(dk_it->guarded_tv_guardian_ids.begin(), dk_it->guarded_tv_guardian_ids.end(), guardian_id) !=
                dk_it->guarded_tv_guardian_ids.end(),
            "guardian_id is not assigned to guarded_tv_guardian_ids for this hand"
        );

        const auto g_pk_bytes = g_it->guardian_ristretto_pk.extract_as_byte_array();
        uint64_t seen_ord_mask = 0ULL;
        for (size_t i = 0U; i < card_slots.size(); ++i) {
            const uint8_t seat_ord = card_slots[i];
            eosio::check(seat_ord < dk_it->tv_commitments.size() && seat_ord < 64U, "card_slots seat ordinal out of bounds");
            eosio::check(((seen_ord_mask >> seat_ord) & 1ULL) == 0ULL, "duplicate seat_ord in guardian card_slots");
            seen_ord_mask |= (1ULL << seat_ord);
            for (const auto& ds : dk_it->decrypt_shares) {
                eosio::check(
                    !(ds.for_arena_tv && ds.guardian_id == guardian_id && ds.card_slot == seat_ord),
                    "guardian already submitted TV share for seat_ord"
                );
            }
            const auto& tc = dk_it->tv_commitments[seat_ord];
            const auto ephem_bytes = tc.tv_ephem_pk.extract_as_byte_array();
            // ZK-04: Verify 73B domain-separated `SP8DE_TVSHARE_V2` Chaum-Pedersen DLEQ proof
            eosio::check(shares[i].size() == 32U, "guardian share point must be 32B");
            const auto tv_ctx = build_tvshare_dleq_ctx_73b(cfg.chain_id, table_id, hand_id, guardian_id, seat_ord);
            eosio::check(
                ristretto::verify_chaum_pedersen_dleq_96b(
                    ristretto::G_RISTRETTO_BYTES.data(),
                    g_pk_bytes.data(),
                    ephem_bytes.data(),
                    shares[i].data(),
                    dleq_proof_bytes[i],
                    tv_ctx.data(),
                    tv_ctx.size()
                ),
                "invalid guardian 96B Chaum-Pedersen DLEQ proof"
            );
            indices_to_insert.push_back(i);
        }
    } else {
        poker_tables_table ptbls(get_self(), get_self().value);
        auto t_it = ptbls.find(table_id);
        eosio::check(t_it != ptbls.end() && t_it->current_hand_id == hand_id, "active hand mismatch");
        // ZK-02: Reject non-TV `submdecshare` in `IDLE` or `SETTLED`
        eosio::check(
            t_it->phase != static_cast<uint8_t>(poker_phase::IDLE) &&
            t_it->phase != static_cast<uint8_t>(poker_phase::SETTLED),
            "cannot submit non-TV decrypt shares in IDLE or SETTLED phase"
        );
        // PARA-07: Enforce sequential `state_seq` & `prev_state_hash` and advance them on-chain!
        eosio::check(
            state_seq == t_it->state_seq + 1U && prev_state_hash == t_it->prev_state_hash,
            "state_seq or prev_state_hash mismatch in submdecshare"
        );
        for (const auto& ch : t_it->chairs) {
            if (ch.player == actor && (ch.status == 1U || ch.status == 4U)) {
                seat_idx = ch.seat_index;
                break;
            }
        }
        eosio::check(seat_idx != SEAT_NONE, "actor is not a live seat in hand");

        const uint8_t dsize = deck_size_for_game(t_it->game_type);
        const uint8_t h_per_seat = hole_cards_per_seat_for_game(t_it->game_type);
        eosio::check(target_type <= 1U, "target_type must be 0 (HOLE) or 1 (BOARD)");

        if (target_type == 1U) {
            // PARA-05: Enforce exact canonical street board slots in `REVEAL_FLOP` / `REVEAL_TURN` / `REVEAL_RIVER`
            eosio::check(
                t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_FLOP) ||
                t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_TURN) ||
                t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_RIVER),
                "target_type == 1 (BOARD) only valid during REVEAL_FLOP, REVEAL_TURN, or REVEAL_RIVER"
            );
            const size_t exp_cnt = (t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_FLOP)) ? 3U : 1U;
            const std::vector<uint8_t> exp_slots = derive_expected_street_slots(
                dsize, dk_it->hole_slot_assignments, dk_it->board_slots, exp_cnt
            );
            eosio::check(card_slots == exp_slots, "board submdecshare card_slots must equal canonical expected_street_slots");
        } else {
            // target_type == 0U (HOLE)
            eosio::check(
                t_it->phase == static_cast<uint8_t>(poker_phase::HOLE_DEAL) ||
                (t_it->phase == static_cast<uint8_t>(poker_phase::SHOWDOWN) && !is_v4_variant(t_it->arena_variant)),
                "target_type == 0 (HOLE) only valid during HOLE_DEAL or non-V4 SHOWDOWN"
            );
            eosio::check(!dk_it->hole_slot_assignments.empty(), "postholecom must precede hole submdecshare");
        }

        // Map `rekey_done_mask` dealt seats to determine hole slot ownership
        std::vector<uint8_t> dealt_all;
        for (size_t s = 0U; s < t_it->chairs.size(); ++s) {
            if (((dk_it->rekey_done_mask >> s) & 1U) != 0U) {
                dealt_all.push_back(static_cast<uint8_t>(s));
            }
        }
        if (dealt_all.empty()) {
            for (const auto& c : t_it->chairs) {
                if (c.status == 1U || c.status == 3U || c.status == 4U) dealt_all.push_back(c.seat_index);
            }
        }

        slot_pks_table spks(get_self(), hand_id);
        uint64_t seen_slot_mask = 0ULL;
        for (size_t i = 0U; i < card_slots.size(); ++i) {
            const uint8_t sl = card_slots[i];
            eosio::check(sl < dk_it->encrypted_cards.size() && sl < 64U && shares[i].size() == 32U, "invalid card_slot or share size");
            eosio::check(((seen_slot_mask >> sl) & 1ULL) == 0ULL, "duplicate slot in card_slots");
            seen_slot_mask |= (1ULL << sl);

            if (target_type == 0U) {
                auto hs_it = std::find(dk_it->hole_slot_assignments.begin(), dk_it->hole_slot_assignments.end(), sl);
                eosio::check(hs_it != dk_it->hole_slot_assignments.end(), "hole submdecshare slot is not an assigned hole slot");
                const size_t h_ord = static_cast<size_t>(hs_it - dk_it->hole_slot_assignments.begin()) / h_per_seat;
                eosio::check(h_ord < dealt_all.size(), "corrupted hole_slot_assignments mapping");
                const uint8_t owner_seat = dealt_all[h_ord];
                if (t_it->phase == static_cast<uint8_t>(poker_phase::HOLE_DEAL)) {
                    eosio::check(owner_seat != seat_idx, "cannot reveal own hole-slot share during HOLE_DEAL");
                } else {
                    const auto& own_ch = t_it->chairs[owner_seat];
                    eosio::check(own_ch.status == 1U || own_ch.status == 4U, "SHOWDOWN hole share references folded seat");
                }
            }

            bool already_recorded = false;
            for (const auto& ds : dk_it->decrypt_shares) {
                if (!ds.for_arena_tv && !ds.player_fault_proven && ds.seat_index == seat_idx && ds.card_slot == sl) {
                    eosio::check(
                        target_type == 0U &&
                        t_it->phase == static_cast<uint8_t>(poker_phase::SHOWDOWN) &&
                        ds.share_point == shares[i],
                        "duplicate or conflicting decrypt_share for (seat_index, card_slot)"
                    );
                    already_recorded = true;
                    break;
                }
            }

            auto sk_it = spks.find(make_slotpk_key(seat_idx, sl));
            eosio::check(sk_it != spks.end(), "missing slotpk row for (seat_index, card_slot)");
            // ZK-04: Chain-, contract-, and table-bound `SP8DE_DECSHARE_V2` DLEQ verification
            eosio::check(
                ristretto::verify_decshare_dleq_96b(
                    cfg.chain_id,
                    get_self(),
                    table_id,
                    hand_id,
                    seat_idx,
                    sl,
                    sk_it->slot_pubkey_32b.data(),
                    dk_it->encrypted_cards[sl].data(), // C1_32B
                    shares[i].data(),
                    dleq_proof_bytes[i]
                ),
                "invalid 96B Chaum-Pedersen DLEQ decryption share proof"
            );
            if (!already_recorded) {
                indices_to_insert.push_back(i);
            }
        }
        eosio::check(!indices_to_insert.empty(), "no new decryption shares in submdecshare");

        const eosio::checksum256 pl_digest = eosio::sha256(
            reinterpret_cast<const char*>(card_slots.data()), static_cast<uint32_t>(card_slots.size())
        );
        std::array<uint8_t, 10> cards_none{};
        cards_none.fill(CARD_NONE);
        const auto body_122 = build_canonical_body_122(
            table_id, hand_id, state_seq, t_it->game_type,
            t_it->phase, seat_idx, actor,
            0U, 0LL, t_it->pot_spx, cards_none, qrng_nonce, pl_digest
        );
        next_state_hash = compute_state_hash_n(
            cfg.chain_id, get_self(), prev_state_hash, body_122.data()
        );
        verify_gameplay_seat_auth_and_sig(
            actor, table_id, seat_idx, t_it->chairs[seat_idx].device_id, t_it->chairs[seat_idx].device_pubkey,
            SESS_ACT_REVEAL, next_state_hash, device_sig, true
        );
    }

    const eosio::checksum256 first_proof_hash = eosio::sha256(
        reinterpret_cast<const char*>(dleq_proof_bytes[0U].data()), static_cast<uint32_t>(dleq_proof_bytes[0U].size())
    );

    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        if (!for_arena_tv) {
            eosio::check(check_nonce_unused_and_record(row, qrng_nonce), "replayed qrng_nonce in hand");
            row.state_seq = state_seq;
        }
        for (size_t i : indices_to_insert) {
            decrypt_share_record dsr{};
            dsr.seat_index          = for_arena_tv ? 255U : seat_idx;
            dsr.guardian_id         = guardian_id;
            dsr.card_slot           = card_slots[i];
            dsr.share_point         = shares[i];
            dsr.dleq_proof_hash     = eosio::sha256(
                reinterpret_cast<const char*>(dleq_proof_bytes[i].data()), static_cast<uint32_t>(dleq_proof_bytes[i].size())
            );
            dsr.for_arena_tv        = for_arena_tv;
            dsr.player_fault_proven = fault_proven;
            row.decrypt_shares.push_back(dsr);
        }
    });

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    if (!for_arena_tv && t_it != ptbls.end()) {
        // PARA-07: Deterministically advance `state_seq` and `prev_state_hash` on `ptables`
        ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
            row.state_seq       = state_seq;
            row.prev_state_hash = next_state_hash;
        });
        t_it = ptbls.find(table_id);
    }
    uint64_t next_tseq = (t_it != ptbls.end()) ? (t_it->table_event_seq + 1ULL) : 0ULL;
    uint32_t next_hseq = (t_it != ptbls.end()) ? (t_it->hand_event_seq + 1U) : 0U;

    if (!for_arena_tv && target_type == 0U && t_it != ptbls.end() &&
        t_it->phase == static_cast<uint8_t>(poker_phase::HOLE_DEAL)) {
        auto dk_fresh = decks.find(hand_id);
        try_complete_hole_deal(ptbls, t_it, dk_fresh);
    } else if (!for_arena_tv && target_type == 1U && t_it != ptbls.end() &&
               (t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_FLOP) ||
                t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_TURN) ||
                t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_RIVER))) {
        auto dk_fresh = decks.find(hand_id);
        try_complete_board_reveal(
            cfg, ptbls, t_it, decks, dk_fresh, card_slots, qrng_nonce, first_proof_hash, next_tseq, next_hseq
        );
    }

    decrypt_share_event dsev{};
    dsev.seat_index      = for_arena_tv ? 255U : seat_idx;
    dsev.actor           = actor;
    dsev.target_type     = target_type;
    dsev.card_slots      = card_slots;
    dsev.dleq_proof_hash = first_proof_hash;
    dsev.for_arena_tv    = for_arena_tv;
    emit_paradice_event(cfg, table_id, next_tseq, hand_id, next_hseq, "evdecryptshr"_n, "decrypt_share_submitted", dsev);
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::chalshuffle(
    eosio::name          challenger,
    uint64_t             table_id,
    uint64_t             hand_id,
    uint8_t              offender_seat,
    std::vector<uint8_t> proof_step_payload
) {
    require_auth(challenger);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->current_hand_id == hand_id, "active hand mismatch");
    eosio::check(
        t_it->phase != static_cast<uint8_t>(poker_phase::IDLE) &&
        t_it->phase != static_cast<uint8_t>(poker_phase::SETTLED),
        "hand already settled or aborted"
    );
    eosio::check(offender_seat < t_it->chairs.size(), "offender_seat out of bounds");

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end() && !dk_it->slashed_abort, "deck row missing or hand already aborted");

    static constexpr char SHUF_ENV_MAGIC[14] = {
        'S', 'P', 'Z', 'K', '_', 'S', 'H', 'U', 'F', '_', 'E', 'N', 'V', '2'
    };

    const eosio::checksum256 step_h = eosio::sha256(
        reinterpret_cast<const char*>(proof_step_payload.data()),
        static_cast<uint32_t>(proof_step_payload.size())
    );
    // ZK-03: Reconstruct canonical 49-byte shuffle NIZK context ON-CHAIN (`chain_id || LE64(table_id) || LE64(hand_id) || u8(offender_seat)`)
    // NEVER trust self-asserted `ctx_ptr` or `env_pk` inside `SPZK_SHUF_ENV2`!
    uint8_t canonical_ctx_49b[49U] = {0U};
    const auto cid_arr = cfg.chain_id.extract_as_byte_array();
    std::memcpy(canonical_ctx_49b + 0U, cid_arr.data(), 32U);
    write_le64_raw(canonical_ctx_49b + 32U, table_id);
    write_le64_raw(canonical_ctx_49b + 40U, hand_id);
    canonical_ctx_49b[48U] = offender_seat;

    bool matched_bad = false;
    int  bad_rec_idx = -1;
    for (size_t idx = 0U; idx < dk_it->zk_shuffle_proofs.size(); ++idx) {
        const auto& rec = dk_it->zk_shuffle_proofs[idx];
        if (rec.seat_index != offender_seat || rec.challenged || step_h != rec.proof_hash) {
            continue;
        }
        bool proof_valid = false;
        if (dk_it->joint_pk_shuf_32b.size() == 32U &&
            proof_step_payload.size() > 48U &&
            std::memcmp(proof_step_payload.data(), SHUF_ENV_MAGIC, 14U) == 0) {
            const uint8_t* env_pk = proof_step_payload.data() + 14U;
            const uint16_t ctx_len = static_cast<uint16_t>(proof_step_payload[46U]) |
                                     static_cast<uint16_t>(static_cast<uint16_t>(proof_step_payload[47U]) << 8U);
            const size_t raw_off = 48U + static_cast<size_t>(ctx_len);
            const bool pk_matches = (std::memcmp(env_pk, dk_it->joint_pk_shuf_32b.data(), 32U) == 0);
            const bool ctx_matches = (ctx_len == 49U) &&
                                     (raw_off < proof_step_payload.size()) &&
                                     (std::memcmp(proof_step_payload.data() + 48U, canonical_ctx_49b, 49U) == 0);
            if (pk_matches && ctx_matches) {
                std::vector<uint8_t> raw_proof(
                    proof_step_payload.begin() + static_cast<ptrdiff_t>(raw_off),
                    proof_step_payload.end()
                );
                proof_valid = ristretto::verify_shuffle_nizk_v2(
                    rec.prev_encrypted_cards,
                    rec.out_encrypted_cards,
                    dk_it->joint_pk_shuf_32b.data(),
                    raw_proof,
                    canonical_ctx_49b,
                    sizeof(canonical_ctx_49b)
                );
            }
        }

        if (!proof_valid) {
            matched_bad = true;
            bad_rec_idx = static_cast<int>(idx);
            break;
        }
    }
    eosio::check(matched_bad, "chalshuffle fraud step did not disprove committed shuffle proof");

    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        if (bad_rec_idx >= 0 && static_cast<size_t>(bad_rec_idx) < row.zk_shuffle_proofs.size()) {
            row.zk_shuffle_proofs[static_cast<size_t>(bad_rec_idx)].challenged = true;
            row.zk_shuffle_proofs[static_cast<size_t>(bad_rec_idx)].verified   = false;
        }
        row.slashed_abort = true;
    });

    int64_t committed_pot_check = 0LL;
    for (const auto& ch : t_it->chairs) {
        if (ch.total_committed_spx > 0LL) {
            committed_pot_check += ch.total_committed_spx;
        }
    }
    eosio::check(t_it->pot_spx >= 0LL && committed_pot_check >= 0LL, "invalid pot_spx state");

    abort_challenged_hand_and_refund(
        cfg, ptbls, t_it, decks, dk_it, offender_seat, challenger,
        static_cast<uint8_t>(dispute_type_enum::DISPUTE_BAD_ZK_PROOF)
    );
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::chalshare(
    eosio::name          challenger,
    uint64_t             table_id,
    uint64_t             hand_id,
    uint8_t              offender_seat,
    uint8_t              card_slot,
    std::vector<uint8_t> dleq_proof_bytes
) {
    require_auth(challenger);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(
        t_it != ptbls.end() && t_it->current_hand_id == hand_id &&
        t_it->phase != static_cast<uint8_t>(poker_phase::IDLE) &&
        t_it->phase != static_cast<uint8_t>(poker_phase::SETTLED) &&
        offender_seat < t_it->chairs.size(),
        "table, active hand, or offender_seat invalid"
    );

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(
        dk_it != decks.end() && !dk_it->slashed_abort && card_slot < dk_it->encrypted_cards.size(),
        "deck missing, already aborted, or card_slot invalid"
    );

    slot_pks_table spks(get_self(), hand_id);
    auto sk_it = spks.find(make_slotpk_key(offender_seat, card_slot));
    eosio::check(sk_it != spks.end() && !sk_it->challenged, "slotpk missing or already challenged");

    const eosio::checksum256 ph = eosio::sha256(
        reinterpret_cast<const char*>(dleq_proof_bytes.data()), static_cast<uint32_t>(dleq_proof_bytes.size())
    );

    bool fraud = false;
    int  bad_ds_idx = -1;
    for (size_t idx = 0U; idx < dk_it->decrypt_shares.size(); ++idx) {
        const auto& ds = dk_it->decrypt_shares[idx];
        if (!ds.for_arena_tv && !ds.player_fault_proven &&
            ds.seat_index == offender_seat && ds.card_slot == card_slot && ds.dleq_proof_hash == ph) {
            if (!ristretto::verify_decshare_dleq_96b(
                    cfg.chain_id,
                    get_self(),
                    table_id,
                    hand_id,
                    offender_seat,
                    card_slot,
                    sk_it->slot_pubkey_32b.data(),
                    dk_it->encrypted_cards[card_slot].data(),
                    ds.share_point.data(),
                    dleq_proof_bytes)) {
                fraud = true;
                bad_ds_idx = static_cast<int>(idx);
                break;
            }
        }
    }
    eosio::check(fraud, "chalshare did not find an invalid DLEQ decryption share");

    spks.modify(sk_it, eosio::same_payer, [&](auto& row) {
        row.challenged = true;
    });
    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        if (bad_ds_idx >= 0 && static_cast<size_t>(bad_ds_idx) < row.decrypt_shares.size()) {
            row.decrypt_shares[static_cast<size_t>(bad_ds_idx)].player_fault_proven = true;
        }
        row.slashed_abort = true;
    });

    abort_challenged_hand_and_refund(
        cfg, ptbls, t_it, decks, dk_it, offender_seat, challenger,
        static_cast<uint8_t>(dispute_type_enum::DISPUTE_BAD_ZK_PROOF)
    );
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::chalscalar(
    eosio::name challenger,
    uint64_t    table_id,
    uint64_t    hand_id,
    uint8_t     offender_seat,
    uint8_t     card_slot
) {
    require_auth(challenger);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(
        t_it != ptbls.end() && t_it->current_hand_id == hand_id &&
        t_it->phase != static_cast<uint8_t>(poker_phase::IDLE) &&
        t_it->phase != static_cast<uint8_t>(poker_phase::SETTLED) &&
        offender_seat < t_it->chairs.size(),
        "table, active hand, or offender_seat invalid"
    );

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(
        dk_it != decks.end() && !dk_it->slashed_abort && card_slot < dk_it->encrypted_cards.size(),
        "deck missing, already aborted, or card_slot invalid"
    );

    slot_pks_table spks(get_self(), hand_id);
    auto sk_it = spks.find(make_slotpk_key(offender_seat, card_slot));
    eosio::check(sk_it != spks.end() && sk_it->scalar_revealed && !sk_it->challenged, "no unchallenged revealed fold scalar for (offender_seat, card_slot)");

    const bool bad_scalar = !ristretto::is_canonical_scalar_32b(sk_it->revealed_scalar_32b) ||
        (ristretto::scalarmult_base_bytes(sk_it->revealed_scalar_32b.data()) !=
         [&]() {
             ristretto::bytes32 b{};
             std::memcpy(b.data(), sk_it->slot_pubkey_32b.data(), 32U);
             return b;
         }());
    eosio::check(bad_scalar, "revealed fold scalar is valid for committed slot_pubkey_32b");

    spks.modify(sk_it, eosio::same_payer, [&](auto& row) {
        row.challenged = true;
    });
    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        row.slashed_abort = true;
    });

    abort_challenged_hand_and_refund(
        cfg, ptbls, t_it, decks, dk_it, offender_seat, challenger,
        static_cast<uint8_t>(dispute_type_enum::DISPUTE_BAD_ZK_PROOF)
    );
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::showdown(
    uint64_t                        table_id,
    uint64_t                        hand_id,
    std::vector<uint8_t>            contender_seats,
    std::vector<uint8_t>            hole_cards_flat,
    std::vector<tv_eval_commitment> tv_commits
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->current_hand_id == hand_id, "active hand mismatch");
    eosio::check(t_it->phase == static_cast<uint8_t>(poker_phase::SHOWDOWN), "table not in SHOWDOWN phase");
    eosio::check(contender_seats.size() >= 2U, "showdown requires >= 2 contender_seats");

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end() && dk_it->board_cards.size() == 5U, "showdown requires 5 revealed board_cards");

    const bool v4_mode = is_v4_variant(t_it->arena_variant);
    const uint8_t h_per_seat = hole_cards_per_seat_for_game(t_it->game_type);
    std::vector<chair_state> next_chairs = t_it->chairs;
    std::vector<tv_eval_commitment> next_tv_commits = dk_it->tv_commitments;

    // Enforce contender_seats is duplicate-free and matches the EXACT set of live non-folded seats
    uint16_t live_mask = 0U;
    size_t   live_cnt  = 0U;
    for (const auto& ch : next_chairs) {
        if (ch.status == 1U || ch.status == 4U) {
            live_mask |= static_cast<uint16_t>(1U << ch.seat_index);
            ++live_cnt;
        }
    }
    eosio::check(contender_seats.size() == live_cnt, "contender_seats must match exact set of live seats");
    uint16_t seen_contender_mask = 0U;
    for (uint8_t sidx : contender_seats) {
        eosio::check(sidx < next_chairs.size(), "contender seat out of bounds");
        const uint16_t bit = static_cast<uint16_t>(1U << sidx);
        eosio::check((live_mask & bit) != 0U, "contender seat not live");
        eosio::check((seen_contender_mask & bit) == 0U, "duplicate seat in contender_seats");
        seen_contender_mask |= bit;
    }

    std::vector<std::pair<uint8_t, uint16_t>> seat_scores;
    std::vector<sp8depoker::showdown_hand> ev_contenders;

    if (v4_mode) {
        // V4 Private ZK-Showdown (`SP8DE_EVAL_V2` hardware sig + `v4_eval_hold_spx` carve-out, masked hole cards)
        eosio::check(tv_commits.size() == contender_seats.size(), "V4 showdown requires tv_commits per contender");
        for (size_t i = 0U; i < contender_seats.size(); ++i) {
            const uint8_t sidx = contender_seats[i];
            const auto& tc_in  = tv_commits[i];
            eosio::check(
                sidx < next_chairs.size() && tc_in.seat_index == sidx &&
                tc_in.zk_eval_score >= 1U && tc_in.zk_eval_score <= 7462U &&
                !tc_in.eval_snark_proof.empty(),
                "invalid V4 tv_eval_commitment"
            );
            const auto& ch = next_chairs[sidx];
            eosio::check(ch.status == 1U || ch.status == 4U, "contender seat not live");

            const eosio::checksum256 actual_ph = eosio::sha256(
                reinterpret_cast<const char*>(tc_in.eval_snark_proof.data()),
                static_cast<uint32_t>(tc_in.eval_snark_proof.size())
            );
            eosio::check(actual_ph == tc_in.eval_proof_hash, "eval_proof_hash mismatch");
            snark::verify_eval_device_sig_v3_or_v2(
                cfg.chain_id, get_self(), table_id, hand_id, sidx,
                tc_in.zk_eval_score, tc_in.eval_proof_hash, tc_in.device_sig, ch.device_pubkey
            );

            // PARA-04: Enforce positive Play Stake lock & synchronous SNARK verification whenever `hold_spx < pot_spx`
            eosio::check(
                next_chairs[sidx].play_stake_locked_spx > 0LL,
                "V4 showdown requires positive collateralized Play Stake"
            );
            const int64_t hold_spx = std::min(t_it->pot_spx, next_chairs[sidx].play_stake_locked_spx);
            next_chairs[sidx].play_stake_locked_spx -= hold_spx;

            bool updated = false;
            tv_eval_commitment* matched_stored_tc = nullptr;
            for (auto& stored_tc : next_tv_commits) {
                if (stored_tc.seat_index == sidx) {
                    stored_tc.zk_eval_score    = tc_in.zk_eval_score;
                    stored_tc.eval_proof_hash  = tc_in.eval_proof_hash;
                    stored_tc.eval_snark_proof = tc_in.eval_snark_proof;
                    stored_tc.device_sig       = tc_in.device_sig;
                    stored_tc.v4_eval_hold_spx = hold_spx;
                    matched_stored_tc          = &stored_tc;
                    updated = true;
                    break;
                }
            }
            eosio::check(updated && matched_stored_tc != nullptr, "missing submtvcom snapshot for V4 contender");

            if (hold_spx < t_it->pot_spx) {
                std::vector<uint8_t> dealt_v4;
                if (dk_it->rekey_done_mask != 0U) {
                    for (uint8_t b = 0U; b < 16U; ++b) {
                        if (((dk_it->rekey_done_mask >> b) & 1U) != 0U) dealt_v4.push_back(b);
                    }
                } else {
                    for (const auto& tci : next_tv_commits) dealt_v4.push_back(tci.seat_index);
                }
                eosio::check(dealt_v4.size() >= 2U && matched_stored_tc->hole_slots.size() == 2U, "invalid V4 dealt seats for sync SNARK");
                slot_pks_table spks_v4(get_self(), hand_id);
                std::vector<std::vector<uint8_t>> hole_pks_v4;
                for (uint8_t sl : matched_stored_tc->hole_slots) {
                    auto sk_it = spks_v4.find(make_slotpk_key(sidx, sl));
                    eosio::check(sk_it != spks_v4.end(), "missing hole-slot pubkey for sync V4 SNARK");
                    hole_pks_v4.push_back(sk_it->slot_pubkey_32b);
                }
                std::vector<std::vector<uint8_t>> peer_s0, peer_s1;
                for (size_t h_idx = 0U; h_idx < 2U; ++h_idx) {
                    const uint8_t cslot = matched_stored_tc->hole_slots[h_idx];
                    eosio::check(cslot < dk_it->encrypted_cards.size() && dk_it->encrypted_cards[cslot].size() == 64U, "bad V4 hole ciphertext");
                    ristretto::ristretto_point c1_pt{};
                    eosio::check(ristretto::ristretto255_decode_non_identity(dk_it->encrypted_cards[cslot].data(), c1_pt), "bad V4 hole C1");
                    auto& dst_vec = (h_idx == 0U) ? peer_s0 : peer_s1;
                    for (uint8_t pseat : dealt_v4) {
                        if (pseat == sidx) continue;
                        bool covered = false;
                        for (const auto& ds : dk_it->decrypt_shares) {
                            if (!ds.for_arena_tv && !ds.player_fault_proven && ds.seat_index == pseat && ds.card_slot == cslot && ds.share_point.size() == 32U) {
                                dst_vec.push_back(ds.share_point);
                                covered = true;
                                break;
                            }
                        }
                        if (!covered) {
                            auto psk = spks_v4.find(make_slotpk_key(pseat, cslot));
                            if (psk != spks_v4.end() && psk->scalar_revealed &&
                                ristretto::is_canonical_scalar_32b(psk->revealed_scalar_32b) &&
                                psk->slot_pubkey_32b.size() == 32U &&
                                std::memcmp(ristretto::scalarmult_base_bytes(psk->revealed_scalar_32b.data()).data(),
                                            psk->slot_pubkey_32b.data(), 32U) == 0) {
                                const auto sh_enc = ristretto::ristretto255_encode(
                                    ristretto::point_scalarmult(c1_pt, psk->revealed_scalar_32b.data())
                                );
                                dst_vec.emplace_back(sh_enc.begin(), sh_enc.end());
                                covered = true;
                            }
                        }
                        eosio::check(covered, "missing peer share for under-collateralized V4 showdown SNARK");
                    }
                }
                const bool sync_ok = snark::verify_eval_snark_v2(
                    cfg.chain_id, get_self(), table_id, hand_id, sidx, dealt_v4.size() - 1U,
                    matched_stored_tc->hole_slots, dk_it->encrypted_cards, hole_pks_v4,
                    peer_s0, peer_s1, matched_stored_tc->hole_commit_hash, dk_it->board_cards,
                    matched_stored_tc->zk_eval_score, matched_stored_tc->eval_proof_hash, matched_stored_tc->eval_snark_proof
                );
                eosio::check(sync_ok, "under-collateralized V4 showdown failed synchronous SP8DE_EVAL_V2 SNARK verification");
            }
            seat_scores.push_back({sidx, tc_in.zk_eval_score});

            sp8depoker::showdown_hand sh{};
            sh.seat_index         = sidx;
            sh.player             = ch.player;
            sh.hole_cards         = std::vector<uint8_t>(h_per_seat, CARD_NONE); // Masked `{255, 255}` until +900s!
            sh.hand_score         = tc_in.zk_eval_score;
            sh.hand_category      = 0U;
            sh.hand_category_name = "MASKED_V4_TV";
            ev_contenders.push_back(sh);
        }
    } else {
        // V1 / V2 Public Showdown: cryptographically verify EVERY contender's plaintext hole cards
        // against on-chain `decks.encrypted_cards`, DLEQ-verified `decrypt_shares` (and revealed `slotpks`
        // scalars), and distinctness vs `board_cards` before evaluating `eval_7cards_full`!
        eosio::check(hole_cards_flat.size() == contender_seats.size() * h_per_seat, "hole_cards_flat size mismatch");

        // Reconstruct ordered dealt seats from `rekey_done_mask` (matches `postholecom` slot assignment order)
        std::vector<uint8_t> dealt_seats;
        for (size_t s = 0U; s < next_chairs.size(); ++s) {
            if (((dk_it->rekey_done_mask >> s) & 1U) != 0U) {
                dealt_seats.push_back(static_cast<uint8_t>(s));
            }
        }
        eosio::check(
            dealt_seats.size() >= 2U &&
            dk_it->hole_slot_assignments.size() == dealt_seats.size() * h_per_seat,
            "showdown requires completed rekeyslots and postholecom deck commitments"
        );

        // Enforce all 5 board cards and all contender hole cards are distinct valid cards in 0..51
        uint64_t seen_cards_mask = 0ULL;
        for (uint8_t bc : dk_it->board_cards) {
            sp8depoker::check_and_mark_card(seen_cards_mask, bc, "invalid or duplicate board card");
        }

        slot_pks_table spks(get_self(), hand_id);
        for (size_t i = 0U; i < contender_seats.size(); ++i) {
            const uint8_t sidx = contender_seats[i];
            const auto& ch = next_chairs[sidx];

            auto ds_it = std::find(dealt_seats.begin(), dealt_seats.end(), sidx);
            eosio::check(ds_it != dealt_seats.end(), "contender seat missing from rekey_done_mask");
            const size_t dealt_ord = static_cast<size_t>(ds_it - dealt_seats.begin());

            std::vector<uint8_t> hcards(
                hole_cards_flat.begin() + static_cast<ptrdiff_t>(i * h_per_seat),
                hole_cards_flat.begin() + static_cast<ptrdiff_t>((i + 1U) * h_per_seat)
            );

            for (uint8_t h = 0U; h < h_per_seat; ++h) {
                const uint8_t cid   = hcards[h];
                const uint8_t cslot = dk_it->hole_slot_assignments[dealt_ord * h_per_seat + h];
                sp8depoker::check_and_mark_card(seen_cards_mask, cid, "duplicate or invalid card in hole_cards_flat");
                eosio::check(
                    cslot < dk_it->encrypted_cards.size() && dk_it->encrypted_cards[cslot].size() == 64U,
                    "invalid contender hole card deck slot"
                );

                ristretto::ristretto_point c1_pt{}, c2_pt{};
                eosio::check(
                    ristretto::ristretto255_decode_non_identity(dk_it->encrypted_cards[cslot].data(), c1_pt) &&
                    ristretto::ristretto255_decode_non_identity(dk_it->encrypted_cards[cslot].data() + 32U, c2_pt),
                    "corrupted or unshuffled hole card ciphertext"
                );

                ristretto::ristretto_point sum_shares = ristretto::identity_point();
                for (uint8_t dseat : dealt_seats) {
                    bool covered = false;
                    for (const auto& ds : dk_it->decrypt_shares) {
                        if (!ds.for_arena_tv && !ds.player_fault_proven && ds.seat_index == dseat && ds.card_slot == cslot) {
                            eosio::check(ds.share_point.size() == 32U, "malformed decrypt share_point");
                            ristretto::ristretto_point sh_pt{};
                            eosio::check(
                                ristretto::ristretto255_decode_non_identity(ds.share_point.data(), sh_pt),
                                "invalid Ristretto255 decrypt share_point"
                            );
                            sum_shares = ristretto::point_add(sum_shares, sh_pt);
                            covered = true;
                            break;
                        }
                    }
                    if (!covered) {
                        auto sk_it = spks.find(make_slotpk_key(dseat, cslot));
                        eosio::check(
                            sk_it != spks.end() && sk_it->scalar_revealed &&
                            ristretto::is_canonical_scalar_32b(sk_it->revealed_scalar_32b) &&
                            sk_it->slot_pubkey_32b.size() == 32U,
                            "missing verified decrypt share or revealed slot scalar for showdown hole card"
                        );
                        const auto pk_chk = ristretto::scalarmult_base_bytes(sk_it->revealed_scalar_32b.data());
                        eosio::check(
                            std::memcmp(pk_chk.data(), sk_it->slot_pubkey_32b.data(), 32U) == 0,
                            "revealed slot scalar does not match committed slot_pubkey_32b"
                        );
                        sum_shares = ristretto::point_add(
                            sum_shares,
                            ristretto::point_scalarmult(c1_pt, sk_it->revealed_scalar_32b.data())
                        );
                    }
                }

                const ristretto::bytes32 dec_m = ristretto::ristretto255_encode(ristretto::point_sub(c2_pt, sum_shares));
                eosio::check(
                    dec_m == ristretto::hash_card_to_ristretto255(cid),
                    "showdown hole_cards_flat mismatch against Ristretto255 ElGamal deck decryption"
                );
            }

            const auto eval_res = eval_paradice_hand_for_game(t_it->game_type, hcards, dk_it->board_cards);
            seat_scores.push_back({sidx, eval_res.score});

            sp8depoker::showdown_hand sh{};
            sh.seat_index         = sidx;
            sh.player             = ch.player;
            sh.hole_cards         = hcards;
            sh.hand_score         = eval_res.score;
            sh.hand_category      = eval_res.category;
            sh.hand_category_name = eval_res.category_name;
            sh.best_five_cards    = eval_res.best_five_cards;
            ev_contenders.push_back(sh);
        }
    }

    // Step 1-6 Pot Slicing, Uncalled Refund, 50..100 bps Rake (`70/15/10/5`), & Winner Payouts (`01 §4.6.2`)
    std::vector<pots::commitment_entry> entries;
    for (const auto& c : next_chairs) {
        if (c.total_committed_spx > 0LL || c.status == 1U || c.status == 3U || c.status == 4U) {
            entries.push_back(pots::commitment_entry{c.seat_index, c.total_committed_spx, (c.status == 3U)});
        }
    }
    const auto uncalled = pots::refund_uncalled_excess(entries);
    if (uncalled.seat_index != SEAT_NONE && uncalled.amount_spx > 0LL) {
        next_chairs[uncalled.seat_index].stack_spx += uncalled.amount_spx;
    }

    auto slices = pots::build_side_pots(entries);
    const int64_t raked = (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO))
        ? 0LL
        : pots::deduct_paradice_rake(
              slices, t_it->rake_bps, t_it->rake_cap_spx, t_it->no_flop_no_drop, 5U
          );
    if (raked > 0LL) {
        table_backers_table pools(get_self(), get_self().value);
        auto r_it = pools.find("rake.lp"_n.value);
        const bool seeded = (r_it != pools.end() && r_it->lp_shares_supply > 0ULL);
        const auto rdist = pots::split_paradice_rake(
            raked, cfg.rake_lp_share_bps, cfg.rake_chip_share_bps, cfg.rake_jackpot_share_bps,
            dk_it->qrng_ticket_ids.size(), seeded
        );
        if (rdist.rake_lp_spx > 0LL && r_it != pools.end()) {
            pools.modify(r_it, eosio::same_payer, [&](auto& row) {
                row.total_spx            += rdist.rake_lp_spx;
                row.cumulative_yield_spx += rdist.rake_lp_spx;
            });
        }
        if (rdist.chip_each_spx > 0LL) {
            tickets_table tickets(get_self(), get_self().value);
            chip_generators_table cgens(get_self(), get_self().value);
            for (uint64_t tid : dk_it->qrng_ticket_ids) {
                auto tk_it = tickets.find(tid);
                if (tk_it != tickets.end()) {
                    auto cg_it = cgens.find(tk_it->chip_id);
                    if (cg_it != cgens.end()) {
                        cgens.modify(cg_it, eosio::same_payer, [&](auto& row) {
                            row.unclaimed_spx_fees += rdist.chip_each_spx;
                        });
                    }
                }
            }
        }
        credit_jackpot_tier("paradice1s"_n, 0LL, rdist.jackpot_spx);
        send_spx_transfer(cfg, cfg.treasury_account, rdist.treasury_spx, "SP8DE Paradice poker rake treasury share");
    }

    const eosio::time_point_sec now = now_sec();
    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        row.tv_commitments = next_tv_commits;
        if (!v4_mode) {
            row.revealed_hole_cards = hole_cards_flat;
        } else {
            row.tv_delay_active       = true;
            row.tv_reveal_at          = eosio::time_point_sec(now.sec_since_epoch() + cfg.arena_tv_delay_sec);
            row.tv_challenge_deadline = eosio::time_point_sec(now.sec_since_epoch() + cfg.tv_eval_challenge_sec);
        }
    });

    uint64_t cur_tseq = t_it->table_event_seq + 1ULL;
    uint32_t cur_hseq = t_it->hand_event_seq + 1U;

    sp8depoker::showdown_event sdev{};
    sdev.board_cards = dk_it->board_cards;
    sdev.contenders  = ev_contenders;
    emit_paradice_event(cfg, table_id, cur_tseq, hand_id, cur_hseq, "evshowdown"_n, "showdown", sdev);

    for (const auto& sl : slices) {
        const auto winners = pots::split_pot_among_winners(
            sl, seat_scores, t_it->button_seat, t_it->max_seats, false
        );
        std::vector<sp8depoker::pot_winner_share> ev_winners;
        for (const auto& w : winners) {
            next_chairs[w.seat_index].stack_spx += w.amount_won_spx;
            sp8depoker::pot_winner_share pws{};
            pws.seat_index       = w.seat_index;
            pws.player           = next_chairs[w.seat_index].player;
            pws.amount_won       = w.amount_won_spx;
            pws.stack_after      = next_chairs[w.seat_index].stack_spx;
            pws.odd_chip_awarded = w.odd_chip_awarded;
            pws.winning_score    = w.winning_score;
            ev_winners.push_back(pws);
        }
        ++cur_tseq;
        ++cur_hseq;
        sp8depoker::pot_awarded_event paev{};
        paev.pot_id         = sl.pot_id;
        paev.pot_amount     = sl.amount_spx;
        paev.rake_deducted  = sl.rake_deducted;
        paev.win_reason     = "showdown";
        paev.eligible_seats = sl.eligible_seats;
        paev.winners        = ev_winners;
        emit_paradice_event(cfg, table_id, cur_tseq, hand_id, cur_hseq, "evpotaward"_n, "pot_awarded", paev);
    }

    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.phase           = static_cast<uint8_t>(poker_phase::SETTLED);
        row.street          = static_cast<uint8_t>(poker_street_enum::STREET_SHOWDOWN);
        row.pot_spx         = 0LL;
        row.current_bet_spx = 0LL;
        row.action_on_seat  = SEAT_NONE;
        row.chairs          = next_chairs;
        row.table_event_seq = cur_tseq;
        row.hand_event_seq  = cur_hseq;
    });
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::chaleval(
    eosio::name challenger,
    uint64_t    table_id,
    uint64_t    hand_id,
    uint8_t     offender_seat
) {
    require_auth(challenger);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end() && dk_it->table_id == table_id, "deck row missing");
    eosio::check(dk_it->tv_delay_active && now_sec() <= dk_it->tv_challenge_deadline, "chaleval window closed");

    int target_idx = -1;
    for (size_t i = 0U; i < dk_it->tv_commitments.size(); ++i) {
        if (dk_it->tv_commitments[i].seat_index == offender_seat) {
            target_idx = static_cast<int>(i);
            break;
        }
    }
    eosio::check(target_idx >= 0, "offender_seat has no V4 tv_eval_commitment");
    std::vector<tv_eval_commitment> next_tcs = dk_it->tv_commitments;
    auto& off_tc = next_tcs[static_cast<size_t>(target_idx)];
    eosio::check(off_tc.zk_eval_score > 0U, "offender_seat did not submit showdown zk_eval_score");

    slot_pks_table spks(get_self(), hand_id);
    std::vector<std::vector<uint8_t>> hole_pks;
    for (uint8_t sl : off_tc.hole_slots) {
        auto sk_it = spks.find(make_slotpk_key(offender_seat, sl));
        eosio::check(sk_it != spks.end(), "missing retained hole-slot pubkey");
        hole_pks.push_back(sk_it->slot_pubkey_32b);
    }

    // ZK-02 & ZK-04: Reconstruct exact dealt seats, filter `!ds.player_fault_proven`, include revealed `slotpks`
    // scalar fallback for folded seats, and enforce complete peer coverage (`expected_peer_count = dealt_seats.size() - 1`)
    // BEFORE running chain/contract-bound `verify_eval_snark_v2`!
    std::vector<uint8_t> dealt_seats_eval;
    if (dk_it->rekey_done_mask != 0U) {
        for (uint8_t b = 0U; b < 16U; ++b) {
            if (((dk_it->rekey_done_mask >> b) & 1U) != 0U) {
                dealt_seats_eval.push_back(b);
            }
        }
    } else {
        for (const auto& tci : dk_it->tv_commitments) {
            if (std::find(dealt_seats_eval.begin(), dealt_seats_eval.end(), tci.seat_index) == dealt_seats_eval.end()) {
                dealt_seats_eval.push_back(tci.seat_index);
            }
        }
        for (const auto& ds : dk_it->decrypt_shares) {
            if (!ds.for_arena_tv && !ds.player_fault_proven &&
                std::find(dealt_seats_eval.begin(), dealt_seats_eval.end(), ds.seat_index) == dealt_seats_eval.end()) {
                dealt_seats_eval.push_back(ds.seat_index);
            }
        }
    }
    eosio::check(dealt_seats_eval.size() >= 2U, "invalid dealt_seats count in chaleval");
    const size_t expected_peer_count = dealt_seats_eval.size() - 1U;
    eosio::check(off_tc.hole_slots.size() == 2U, "SP8DE_EVAL_V2 requires 2-card NLHE hole_slots");

    std::vector<std::vector<uint8_t>> peer_shares_slot0;
    std::vector<std::vector<uint8_t>> peer_shares_slot1;
    for (size_t h_idx = 0U; h_idx < 2U; ++h_idx) {
        const uint8_t cslot = off_tc.hole_slots[h_idx];
        eosio::check(
            cslot < dk_it->encrypted_cards.size() && dk_it->encrypted_cards[cslot].size() == 64U,
            "invalid offender hole ciphertext in chaleval"
        );
        ristretto::ristretto_point c1_pt{};
        eosio::check(
            ristretto::ristretto255_decode_non_identity(dk_it->encrypted_cards[cslot].data(), c1_pt),
            "invalid offender hole C1 point in chaleval"
        );
        auto& dst_vec = (h_idx == 0U) ? peer_shares_slot0 : peer_shares_slot1;
        for (uint8_t pseat : dealt_seats_eval) {
            if (pseat == offender_seat) continue;
            bool peer_covered = false;
            for (const auto& ds : dk_it->decrypt_shares) {
                if (!ds.for_arena_tv && !ds.player_fault_proven &&
                    ds.seat_index == pseat && ds.card_slot == cslot && ds.share_point.size() == 32U) {
                    dst_vec.push_back(ds.share_point);
                    peer_covered = true;
                    break;
                }
            }
            if (!peer_covered) {
                auto psk_it = spks.find(make_slotpk_key(pseat, cslot));
                if (psk_it != spks.end() && psk_it->scalar_revealed &&
                    ristretto::is_canonical_scalar_32b(psk_it->revealed_scalar_32b) &&
                    psk_it->slot_pubkey_32b.size() == 32U &&
                    std::memcmp(
                        ristretto::scalarmult_base_bytes(psk_it->revealed_scalar_32b.data()).data(),
                        psk_it->slot_pubkey_32b.data(),
                        32U
                    ) == 0) {
                    const auto sh_enc = ristretto::ristretto255_encode(
                        ristretto::point_scalarmult(c1_pt, psk_it->revealed_scalar_32b.data())
                    );
                    dst_vec.emplace_back(sh_enc.begin(), sh_enc.end());
                    peer_covered = true;
                }
            }
            eosio::check(peer_covered, "incomplete peer hole decryption shares for chaleval");
        }
    }

    const bool snark_ok = snark::verify_eval_snark_v2(
        cfg.chain_id, get_self(),
        table_id, hand_id, offender_seat, expected_peer_count, off_tc.hole_slots,
        dk_it->encrypted_cards, hole_pks,
        peer_shares_slot0, peer_shares_slot1,
        off_tc.hole_commit_hash, dk_it->board_cards,
        off_tc.zk_eval_score, off_tc.eval_proof_hash, off_tc.eval_snark_proof
    );
    eosio::check(!snark_ok, "SP8DE_EVAL_V2 SNARK proof is valid — chaleval rejected");

    // Fraud proven! Slash offender via `(a)->(b)->(c)->(d)` and release all innocent holds & guardian bonds (`01 §3.4 L1119`)
    std::vector<winner_payout_entry> victims;
    devices_table devs(get_self(), get_self().value);
    for (auto& other : next_tcs) {
        if (other.seat_index != offender_seat && other.v4_eval_hold_spx > 0LL) {
            victims.push_back(winner_payout_entry{other.player, other.v4_eval_hold_spx});
            auto od_it = devs.find(other.device_id);
            if (od_it != devs.end()) {
                int64_t stk = od_it->staked_spx;
                int64_t lck = std::max<int64_t>(0LL, od_it->locked_liability_spx - other.v4_eval_hold_spx);
                int64_t unb = od_it->unbonding_spx;
                int64_t dbt = od_it->pending_slash_debt_spx;
                const int64_t av = std::max<int64_t>(0LL, stk - lck) + unb;
                if (dbt > 0LL && av > 0LL) {
                    const int64_t sw = auto_collect_fifo_slash_debt(cfg, 0U, od_it->owner_account, other.device_id, std::min(dbt, av));
                    int64_t rm = sw;
                    const int64_t fs = std::min(rm, std::max<int64_t>(0LL, stk - lck));
                    stk -= fs; rm -= fs;
                    unb -= std::min(rm, unb);
                    dbt -= sw;
                }
                devs.modify(od_it, eosio::same_payer, [&](auto& row) {
                    row.staked_spx             = stk;
                    row.locked_liability_spx   = lck;
                    row.unbonding_spx          = unb;
                    row.pending_slash_debt_spx = dbt;
                });
            }
            other.v4_eval_hold_spx = 0LL;
        }
    }

    const int64_t req_slash = std::max<int64_t>(off_tc.v4_eval_hold_spx, cfg.min_validator_spx);
    slash_device_non_encumbering(
        cfg, off_tc.device_id,
        static_cast<uint8_t>(dispute_type_enum::DISPUTE_BAD_ZK_PROOF),
        challenger, table_id, hand_id, dk_it->state_seq,
        req_slash, off_tc.v4_eval_hold_spx, 0LL, victims
    );

    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        row.tv_commitments  = next_tcs;
        row.tv_delay_active = false;
        release_hand_tv_guardian_bonds(cfg, row);
    });

    for (auto sk_it = spks.begin(); sk_it != spks.end();) {
        sk_it = spks.erase(sk_it);
    }
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::revealtvhand(
    eosio::name                       guardian_or_caller,
    uint64_t                          table_id,
    uint64_t                          hand_id,
    std::vector<uint8_t>              decrypted_hole_cards,
    std::vector<std::vector<uint8_t>> slot_salts,
    std::vector<std::vector<uint8_t>> decrypted_slot_scalars
) {
    // PARA-02: Authenticate caller & reconstruct threshold ElGamal shared secret `S = sum(lambda_g * D_g)` on-chain
    // so an untrusted caller can NEVER frame or slash an honest V4 player by passing bogus plaintext arguments!
    require_auth(guardian_or_caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end() && dk_it->table_id == table_id, "deck row missing");
    eosio::check(dk_it->tv_delay_active && !dk_it->tv_revealed && now_sec() >= dk_it->tv_reveal_at, "V4 +900s TV reveal window not ready");
    eosio::check(
        cfg.tv_threshold_t >= 2U && dk_it->guarded_tv_guardian_ids.size() >= cfg.tv_threshold_t,
        "V4 hand missing guarded_tv_guardian_ids threshold committee"
    );

    const bool caller_supplied_args =
        !decrypted_hole_cards.empty() || !slot_salts.empty() || !decrypted_slot_scalars.empty();
    if (caller_supplied_args) {
        eosio::check(
            decrypted_hole_cards.size() == slot_salts.size() &&
            decrypted_hole_cards.size() == decrypted_slot_scalars.size(),
            "revealtvhand vector lengths mismatch"
        );
    }

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);

    slot_pks_table spks(get_self(), hand_id);
    devices_table devs(get_self(), get_self().value);
    std::vector<tv_eval_commitment> next_tcs = dk_it->tv_commitments;

    uint8_t game_type = static_cast<uint8_t>(game_type_enum::GAME_POKER_NLHE_ZOOM);
    if (t_it != ptbls.end()) {
        game_type = t_it->game_type;
    } else if (!next_tcs.empty()) {
        if (next_tcs[0U].hole_slots.size() == 4U) {
            game_type = static_cast<uint8_t>(game_type_enum::GAME_POKER_PLO4);
        } else if (next_tcs[0U].hole_slots.size() == 5U) {
            game_type = static_cast<uint8_t>(game_type_enum::GAME_POKER_PLO5);
        } else if (dk_it->encrypted_cards.size() == 36U) {
            game_type = static_cast<uint8_t>(game_type_enum::GAME_POKER_SHORT_DECK);
        }
    }
    const uint8_t expected_h_per_seat = hole_cards_per_seat_for_game(game_type);

    size_t flat_idx = 0U;
    int mismatch_tc_idx = -1;
    std::vector<tv_revealed_seat> ev_seats;
    std::vector<uint8_t> all_decrypted_cards;

    std::vector<uint8_t> dealt_seats_tv;
    if (dk_it->rekey_done_mask != 0U) {
        for (uint8_t s_i = 0U; s_i < 16U; ++s_i) {
            if (((dk_it->rekey_done_mask >> s_i) & 1U) != 0U) {
                dealt_seats_tv.push_back(s_i);
            }
        }
    } else {
        for (const auto& tci : next_tcs) {
            dealt_seats_tv.push_back(tci.seat_index);
        }
    }

    for (size_t s = 0U; s < next_tcs.size(); ++s) {
        const auto& tc = next_tcs[s];
        const size_t hcnt = tc.hole_slots.size();
        if (caller_supplied_args) {
            eosio::check(flat_idx + hcnt <= decrypted_hole_cards.size(), "insufficient decrypted_hole_cards");
        }

        // Gather >= tv_threshold_t distinct DLEQ-verified guardian `for_arena_tv` shares for seat ordinal `s`
        std::vector<uint64_t>                   gids_s;
        std::vector<ristretto::ristretto_point> d_pts_s;
        gids_s.reserve(cfg.tv_threshold_t);
        d_pts_s.reserve(cfg.tv_threshold_t);
        for (const auto& ds : dk_it->decrypt_shares) {
            if (!ds.for_arena_tv || ds.player_fault_proven || ds.guardian_id == 0ULL ||
                ds.card_slot != static_cast<uint8_t>(s) || ds.share_point.size() != 32U) {
                continue;
            }
            if (std::find(dk_it->guarded_tv_guardian_ids.begin(), dk_it->guarded_tv_guardian_ids.end(), ds.guardian_id) ==
                dk_it->guarded_tv_guardian_ids.end()) {
                continue;
            }
            if (std::find(gids_s.begin(), gids_s.end(), ds.guardian_id) != gids_s.end()) {
                continue;
            }
            ristretto::ristretto_point d_pt{};
            eosio::check(
                ristretto::ristretto255_decode_non_identity(ds.share_point.data(), d_pt),
                "corrupted guardian share_point in decrypt_shares"
            );
            gids_s.push_back(ds.guardian_id);
            d_pts_s.push_back(d_pt);
            if (gids_s.size() == cfg.tv_threshold_t) {
                break;
            }
        }
        eosio::check(
            gids_s.size() >= cfg.tv_threshold_t,
            "insufficient DLEQ-verified guardian for_arena_tv shares for revealtvhand"
        );

        // Reconstruct `S = sum_{i=0}^{t-1} lambda_i * D_{g_i}` in Ristretto255 (Shamir x-coordinate == guardian_id).
        // Consistency gate: the same Lagrange combination over the guardians' registered Ristretto pubkeys MUST equal
        // `cfg.tv_committee_pk`; otherwise the committee is misconfigured and the hand is NOT adjudicable (revert, never slash).
        ristretto::ristretto_point shared_s_pt = ristretto::identity_point();
        ristretto::ristretto_point joint_pk_pt = ristretto::identity_point();
        tv_guardians_table guards_rv(get_self(), get_self().value);
        const ristretto::bytes32 zero_sc = {0U};
        for (size_t i = 0U; i < cfg.tv_threshold_t; ++i) {
            ristretto::bytes32 num = ristretto::u64_to_scalar_le(1ULL);
            ristretto::bytes32 den = ristretto::u64_to_scalar_le(1ULL);
            const ristretto::bytes32 xi_s = ristretto::u64_to_scalar_le(gids_s[i]);
            for (size_t j = 0U; j < cfg.tv_threshold_t; ++j) {
                if (i == j) continue;
                const ristretto::bytes32 xj_s   = ristretto::u64_to_scalar_le(gids_s[j]);
                const ristretto::bytes32 neg_xj = ristretto::sc_sub_mod_l(zero_sc, xj_s);
                const ristretto::bytes32 diff   = ristretto::sc_sub_mod_l(xi_s, xj_s);
                num = ristretto::sc_mul_mod_l(num, neg_xj);
                den = ristretto::sc_mul_mod_l(den, diff);
            }
            const ristretto::bytes32 lag_i = ristretto::sc_mul_mod_l(num, ristretto::sc_inv_mod_l(den));
            shared_s_pt = ristretto::point_add(shared_s_pt, ristretto::point_scalarmult(d_pts_s[i], lag_i.data()));
            auto g_rv = guards_rv.find(gids_s[i]);
            eosio::check(g_rv != guards_rv.end(), "revealtvhand: guardian row missing (cannot adjudicate)");
            const auto gpk_arr = g_rv->guardian_ristretto_pk.extract_as_byte_array();
            ristretto::ristretto_point gpk_pt{};
            eosio::check(
                ristretto::ristretto255_decode_non_identity(gpk_arr.data(), gpk_pt),
                "revealtvhand: corrupted guardian_ristretto_pk (cannot adjudicate)"
            );
            joint_pk_pt = ristretto::point_add(joint_pk_pt, ristretto::point_scalarmult(gpk_pt, lag_i.data()));
        }
        const ristretto::bytes32 joint_pk_32b = ristretto::ristretto255_encode(joint_pk_pt);
        eosio::check(
            cfg.tv_committee_pk.size() == 32U &&
                std::memcmp(joint_pk_32b.data(), cfg.tv_committee_pk.data(), 32U) == 0,
            "revealtvhand: guardian quorum does not reconstruct tv_committee_pk (cannot adjudicate)"
        );
        const ristretto::bytes32 shared_s_32b = ristretto::ristretto255_encode(shared_s_pt);

        // Decrypt player's own hardware-committed `tc.tv_cipher` on-chain!
        const size_t expected_pt_len = hcnt + 32U + hcnt * 32U;
        std::vector<uint8_t> seat_cards;
        std::vector<uint8_t> flat_salts;
        std::vector<uint8_t> flat_scalars;
        bool seat_ok = (hcnt > 0U && tc.tv_cipher.size() == expected_pt_len);

        if (seat_ok) {
            const std::vector<uint8_t> pt_bytes = xor_tv_cipher_stream_v1(shared_s_32b.data(), hand_id, tc.seat_index, tc.tv_cipher);
            std::vector<uint8_t> dec_cards(pt_bytes.begin(), pt_bytes.begin() + static_cast<ptrdiff_t>(hcnt));
            std::vector<uint8_t> dec_salt32(
                pt_bytes.begin() + static_cast<ptrdiff_t>(hcnt),
                pt_bytes.begin() + static_cast<ptrdiff_t>(hcnt + 32U)
            );
            std::vector<std::vector<uint8_t>> dec_sclrs(hcnt);
            for (size_t h = 0U; h < hcnt; ++h) {
                const size_t off_h = hcnt + 32U + h * 32U;
                dec_sclrs[h].assign(
                    pt_bytes.begin() + static_cast<ptrdiff_t>(off_h),
                    pt_bytes.begin() + static_cast<ptrdiff_t>(off_h + 32U)
                );
            }

            // If caller passed optional plaintext hints, REVERT on mismatch (NEVER frame the player for caller's bad args!)
            if (caller_supplied_args) {
                std::vector<uint8_t> caller_flat_salt;
                for (size_t h = 0U; h < hcnt; ++h) {
                    eosio::check(
                        decrypted_hole_cards[flat_idx + h] == dec_cards[h] &&
                        decrypted_slot_scalars[flat_idx + h] == dec_sclrs[h],
                        "caller decrypted_hole_cards / decrypted_slot_scalars mismatch against on-chain tv_cipher decryption"
                    );
                    caller_flat_salt.insert(caller_flat_salt.end(), slot_salts[flat_idx + h].begin(), slot_salts[flat_idx + h].end());
                }
                eosio::check(
                    caller_flat_salt == dec_salt32,
                    "caller slot_salts mismatch against on-chain tv_cipher decryption"
                );
            }

            flat_salts = dec_salt32;
            for (size_t h = 0U; h < hcnt; ++h) {
                const uint8_t cid   = dec_cards[h];
                const auto&   sclr  = dec_sclrs[h];
                const uint8_t cslot = tc.hole_slots[h];

                // On-chain state integrity (NOT attributable to the player) -> revert, never slash.
                auto sk_it = spks.find(make_slotpk_key(tc.seat_index, cslot));
                eosio::check(
                    sk_it != spks.end() && sk_it->slot_pubkey_32b.size() == 32U &&
                        cslot < dk_it->encrypted_cards.size() && dk_it->encrypted_cards[cslot].size() == 64U,
                    "revealtvhand: missing slotpk or hole ciphertext state (cannot adjudicate)"
                );
                ristretto::ristretto_point c1_pt{}, c2_pt{};
                eosio::check(
                    ristretto::ristretto255_decode_non_identity(dk_it->encrypted_cards[cslot].data(), c1_pt) &&
                        ristretto::ristretto255_decode_non_identity(dk_it->encrypted_cards[cslot].data() + 32U, c2_pt),
                    "revealtvhand: corrupted hole ciphertext (cannot adjudicate)"
                );

                // Player-attributable checks on the player's OWN hardware-signed `tv_cipher` plaintext -> slashable.
                if (!ristretto::is_canonical_scalar_32b(sclr) || cid >= 52U) {
                    seat_ok = false;
                    break;
                }
                const auto derived_pk = ristretto::scalarmult_base_bytes(sclr.data());
                if (std::memcmp(derived_pk.data(), sk_it->slot_pubkey_32b.data(), 32U) != 0) {
                    seat_ok = false;
                    break;
                }

                // Cryptographically verify `cid` matches exact Ristretto255 ElGamal decryption of
                // `dk_it->encrypted_cards[cslot]` using verified peer `decrypt_shares` + `sclr * C1`!
                ristretto::ristretto_point sum_shares = ristretto::point_scalarmult(c1_pt, sclr.data());
                for (uint8_t pseat : dealt_seats_tv) {
                    if (pseat == tc.seat_index) continue;
                    bool peer_covered = false;
                    for (const auto& ds : dk_it->decrypt_shares) {
                        if (!ds.for_arena_tv && !ds.player_fault_proven &&
                            ds.seat_index == pseat && ds.card_slot == cslot && ds.share_point.size() == 32U) {
                            ristretto::ristretto_point sh_pt{};
                            eosio::check(
                                ristretto::ristretto255_decode_non_identity(ds.share_point.data(), sh_pt),
                                "revealtvhand: corrupted peer decrypt share (cannot adjudicate)"
                            );
                            sum_shares = ristretto::point_add(sum_shares, sh_pt);
                            peer_covered = true;
                            break;
                        }
                    }
                    if (!peer_covered) {
                        auto psk_it = spks.find(make_slotpk_key(pseat, cslot));
                        if (psk_it != spks.end() && psk_it->scalar_revealed &&
                            ristretto::is_canonical_scalar_32b(psk_it->revealed_scalar_32b) &&
                            psk_it->slot_pubkey_32b.size() == 32U &&
                            std::memcmp(
                                ristretto::scalarmult_base_bytes(psk_it->revealed_scalar_32b.data()).data(),
                                psk_it->slot_pubkey_32b.data(),
                                32U
                            ) == 0) {
                            sum_shares = ristretto::point_add(
                                sum_shares,
                                ristretto::point_scalarmult(c1_pt, psk_it->revealed_scalar_32b.data())
                            );
                            peer_covered = true;
                        }
                    }
                    // Missing third-party peer coverage is NEVER the revealed player's fault -> revert.
                    eosio::check(peer_covered, "revealtvhand: incomplete peer hole-share coverage (cannot adjudicate)");
                }
                const ristretto::bytes32 dec_m = ristretto::ristretto255_encode(ristretto::point_sub(c2_pt, sum_shares));
                if (dec_m != ristretto::hash_card_to_ristretto255(cid)) {
                    seat_ok = false;
                    break;
                }

                seat_cards.push_back(cid);
                flat_scalars.insert(flat_scalars.end(), sclr.begin(), sclr.end());
            }
        }

        if (seat_ok) {
            const eosio::checksum256 expected_hc = compute_hole_commit_v2(
                hand_id, tc.seat_index, tc.hole_slots, seat_cards, flat_salts, flat_scalars
            );
            if (expected_hc != tc.hole_commit_hash) {
                seat_ok = false;
            }
        }
        uint16_t verified_tv_score = tc.zk_eval_score;
        if (seat_ok && dk_it->board_cards.size() == 5U) {
            if (seat_cards.size() != expected_h_per_seat) {
                seat_ok = false;
            } else {
                const auto ev_res = eval_paradice_hand_for_game(game_type, seat_cards, dk_it->board_cards);
                if (tc.zk_eval_score > 0U) {
                    if (ev_res.score != tc.zk_eval_score) {
                        seat_ok = false;
                    } else {
                        verified_tv_score = ev_res.score;
                    }
                }
            }
        } else if (seat_ok && tc.zk_eval_score > 0U) {
            seat_ok = false;
        }

        if (!seat_ok && mismatch_tc_idx < 0) {
            mismatch_tc_idx = static_cast<int>(s);
        }

        tv_revealed_seat rseat{};
        rseat.seat_index = tc.seat_index;
        rseat.player     = tc.player;
        rseat.hole_cards = seat_cards;
        rseat.hand_score = verified_tv_score;
        rseat.was_folded = tc.was_folded;
        ev_seats.push_back(rseat);
        all_decrypted_cards.insert(all_decrypted_cards.end(), seat_cards.begin(), seat_cards.end());
        flat_idx += hcnt;
    }

    // Release innocent `v4_eval_hold_spx` holds & sweep FIFO debts (`01 §3.4 L1121`)
    for (size_t s = 0U; s < next_tcs.size(); ++s) {
        if (static_cast<int>(s) == mismatch_tc_idx) continue;
        auto& tc = next_tcs[s];
        if (tc.v4_eval_hold_spx > 0LL) {
            auto d_it = devs.find(tc.device_id);
            if (d_it != devs.end()) {
                int64_t stk = d_it->staked_spx;
                int64_t lck = std::max<int64_t>(0LL, d_it->locked_liability_spx - tc.v4_eval_hold_spx);
                int64_t unb = d_it->unbonding_spx;
                int64_t dbt = d_it->pending_slash_debt_spx;
                const int64_t av = std::max<int64_t>(0LL, stk - lck) + unb;
                if (dbt > 0LL && av > 0LL) {
                    const int64_t sw = auto_collect_fifo_slash_debt(cfg, 0U, d_it->owner_account, tc.device_id, std::min(dbt, av));
                    int64_t rm = sw;
                    const int64_t fs = std::min(rm, std::max<int64_t>(0LL, stk - lck));
                    stk -= fs; rm -= fs;
                    unb -= std::min(rm, unb);
                    dbt -= sw;
                }
                devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                    row.staked_spx             = stk;
                    row.locked_liability_spx   = lck;
                    row.unbonding_spx          = unb;
                    row.pending_slash_debt_spx = dbt;
                });
            }
            tc.v4_eval_hold_spx = 0LL;
        }
    }

    if (mismatch_tc_idx >= 0) {
        auto& bad_tc = next_tcs[static_cast<size_t>(mismatch_tc_idx)];
        std::vector<winner_payout_entry> victims;
        const int64_t req_slash = std::max<int64_t>(bad_tc.v4_eval_hold_spx, cfg.min_validator_spx);
        slash_device_non_encumbering(
            cfg, bad_tc.device_id,
            static_cast<uint8_t>(dispute_type_enum::DISPUTE_BAD_ZK_PROOF),
            guardian_or_caller, table_id, hand_id, dk_it->state_seq,
            req_slash, bad_tc.v4_eval_hold_spx, 0LL, victims
        );
    }

    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        row.tv_commitments      = next_tcs;
        row.revealed_hole_cards = (mismatch_tc_idx < 0) ? all_decrypted_cards : std::vector<uint8_t>{};
        row.tv_delay_active     = false;
        row.tv_revealed         = (mismatch_tc_idx < 0);
        release_hand_tv_guardian_bonds(cfg, row);
    });

    for (auto sk_it = spks.begin(); sk_it != spks.end();) {
        sk_it = spks.erase(sk_it);
    }

    if (mismatch_tc_idx < 0) {
        tv_hand_revealed_event ev{};
        ev.board_cards = dk_it->board_cards;
        ev.seats       = ev_seats;
        emit_paradice_event(cfg, table_id, 0ULL, hand_id, 0U, "evtvreveal"_n, "tv_hand_revealed", ev);
    }
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::claimtvto(
    eosio::name caller,
    uint64_t    table_id,
    uint64_t    hand_id
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end() && dk_it->table_id == table_id, "deck row missing");
    eosio::check(dk_it->tv_delay_active && !dk_it->tv_revealed, "V4 Arena TV delay not active");

    const eosio::time_point_sec now = now_sec();
    const eosio::time_point_sec deadline = eosio::time_point_sec(
        dk_it->tv_reveal_at.sec_since_epoch() + cfg.tv_reveal_grace_sec
    );
    eosio::check(now >= deadline, "V4 +960s Arena TV timeout deadline not yet reached");

    // Step 0 (`01 §3.4 L1122`): Unconditionally release `per_hand_guardian_bond` FIRST!
    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        release_hand_tv_guardian_bonds(cfg, row);
    });

    // Two-way fault attribution (`01 §5.7`):
    // Count distinct guardians who submitted valid `for_arena_tv == true` shares
    std::vector<uint64_t> submitted_gids;
    bool any_player_fault = false;
    for (const auto& ds : dk_it->decrypt_shares) {
        if (ds.for_arena_tv && ds.guardian_id > 0ULL) {
            if (std::find(submitted_gids.begin(), submitted_gids.end(), ds.guardian_id) == submitted_gids.end()) {
                submitted_gids.push_back(ds.guardian_id);
            }
            if (ds.player_fault_proven) {
                any_player_fault = true;
            }
        }
    }

    std::vector<tv_eval_commitment> next_tcs = dk_it->tv_commitments;
    devices_table devs(get_self(), get_self().value);

    if (submitted_gids.size() < cfg.tv_threshold_t && !any_player_fault) {
        // Case 2: Guardian Committee Liveness Fault — slash non-responding guardians (`0` innocent player loss, V4 betbooks unvoided!)
        tv_guardians_table guards(get_self(), get_self().value);
        for (uint64_t gid : dk_it->guarded_tv_guardian_ids) {
            if (std::find(submitted_gids.begin(), submitted_gids.end(), gid) != submitted_gids.end()) {
                continue;
            }
            auto g_it = guards.find(gid);
            if (g_it == guards.end()) continue;
            const int64_t slash_req = cfg.per_hand_guardian_bond * 10LL;
            const int64_t unenc = std::max<int64_t>(0LL, g_it->bond_spx - g_it->locked_bond_spx);
            const int64_t take_b = std::min(slash_req, unenc);
            const int64_t rem1   = slash_req - take_b;
            const int64_t take_u = std::min(rem1, g_it->unbonding_spx);
            const int64_t debt   = rem1 - take_u;
            const int64_t paid   = take_b + take_u;

            int64_t jp = 0LL, brn = 0LL, bty = 0LL;
            distribute_excess_50_30_20(cfg, paid, caller, jp, brn, bty);

            const uint64_t disp_id = cfg.next_dispute_id++;
            disputes_table disps(get_self(), get_self().value);
            disps.emplace(get_self(), [&](auto& row) {
                row.dispute_id         = disp_id;
                row.dispute_type       = static_cast<uint8_t>(dispute_type_enum::DISPUTE_STALL_TIMEOUT);
                row.challenger         = caller;
                row.offender_account   = g_it->owner_account;
                row.offender_kind      = 2U; // TV_GUARDIAN
                row.offender_device_id = gid;
                row.target_id          = table_id;
                row.hand_id            = hand_id;
                row.slashed_total_spx  = paid;
                row.jackpot_paid_spx   = jp;
                row.burned_spx         = brn;
                row.bounty_paid_spx    = bty;
                row.unpaid_debt_spx    = debt;
                row.status             = static_cast<uint8_t>(dispute_status::VERIFIED_SLASHED);
                row.created_at         = now;
                row.resolved_at        = now;
            });

            guards.modify(g_it, eosio::same_payer, [&](auto& row) {
                row.bond_spx               -= take_b;
                row.unbonding_spx          -= take_u;
                row.pending_slash_debt_spx += debt;
                row.faults_count           += 1U;
                if (row.bond_spx < cfg.min_tv_guardian_bond_spx || row.pending_slash_debt_spx > 0LL) {
                    row.status = 2U;
                }
            });
        }
    } else if (!next_tcs.empty()) {
        // Case 1 (`[SC-HIGH-05]`): Per-seat cryptographic commitment & VSS share verification across ALL `next_tcs` seats
        std::vector<size_t> bad_indices;
        for (size_t s = 0U; s < next_tcs.size(); ++s) {
            const auto& tc = next_tcs[s];
            bool seat_bad = false;
            for (const auto& ds : dk_it->decrypt_shares) {
                if (ds.for_arena_tv && ds.player_fault_proven &&
                    (ds.card_slot == static_cast<uint8_t>(s) || ds.seat_index == tc.seat_index)) {
                    seat_bad = true;
                    break;
                }
            }
            if (tc.hole_slots.empty() || tc.hole_commit_hash == eosio::checksum256{} ||
                !ristretto::ristretto255_is_canonical_non_identity(tc.tv_ephem_pk) ||
                tc.tv_vss_commitments.size() < cfg.tv_threshold_t ||
                tc.tv_key_shares.size() < cfg.tv_threshold_t ||
                (tc.zk_eval_score > 0U && tc.eval_proof_hash == eosio::checksum256{})) {
                seat_bad = true;
            }
            if (!seat_bad) {
                if (!verify_unique_tv_key_shares(
                        tc.tv_key_shares,
                        tc.tv_vss_commitments,
                        dk_it->guarded_tv_guardian_ids,
                        cfg.tv_threshold_t
                    )) {
                    seat_bad = true;
                }
            }
            if (seat_bad) {
                bad_indices.push_back(s);
            }
        }
        std::vector<winner_payout_entry> victims;
        for (size_t bidx : bad_indices) {
            auto& bad_tc = next_tcs[bidx];
            const int64_t req_slash = std::max<int64_t>(bad_tc.v4_eval_hold_spx, cfg.min_validator_spx);
            slash_device_non_encumbering(
                cfg, bad_tc.device_id,
                static_cast<uint8_t>(dispute_type_enum::DISPUTE_STALL_TIMEOUT),
                caller, table_id, hand_id, dk_it->state_seq,
                req_slash, bad_tc.v4_eval_hold_spx, 0LL, victims
            );
        }
    }

    // Release any remaining innocent `v4_eval_hold_spx`
    for (auto& tc : next_tcs) {
        if (tc.v4_eval_hold_spx > 0LL) {
            auto d_it = devs.find(tc.device_id);
            if (d_it != devs.end()) {
                devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                    row.locked_liability_spx = std::max<int64_t>(0LL, row.locked_liability_spx - tc.v4_eval_hold_spx);
                });
            }
            tc.v4_eval_hold_spx = 0LL;
        }
    }

    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        row.tv_commitments  = next_tcs;
        row.tv_delay_active = false;
    });

    slot_pks_table spks(get_self(), hand_id);
    for (auto sk_it = spks.begin(); sk_it != spks.end();) {
        sk_it = spks.erase(sk_it);
    }
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::settlehand(
    uint64_t table_id,
    uint64_t hand_id
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->current_hand_id == hand_id, "active hand mismatch");
    eosio::check(t_it->phase == static_cast<uint8_t>(poker_phase::SETTLED), "hand must be in SETTLED phase");

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end(), "deck row missing");

    // Release QRNG ticket bonds (`01 §3.4`)
    tickets_table tickets(get_self(), get_self().value);
    for (uint64_t tid : dk_it->qrng_ticket_ids) {
        auto tk_it = tickets.find(tid);
        if (tk_it != tickets.end()) {
            tickets.modify(tk_it, eosio::same_payer, [&](auto& row) {
                release_ticket_bonds(cfg, row, true, true);
            });
        }
    }

    // ZK-02: Retain `slotpks` rows for ALL `hole_slot_assignments` across all seats (including folded peers' revealed scalars!)
    // while `tv_delay_active` is true so `chaleval` & `revealtvhand` have complete peer coverage!
    const bool keep_hole_pks = dk_it->tv_delay_active;
    slot_pks_table spks(get_self(), hand_id);
    for (auto sk_it = spks.begin(); sk_it != spks.end();) {
        const bool is_any_hole_slot = sk_it->is_hole_slot ||
            (std::find(dk_it->hole_slot_assignments.begin(), dk_it->hole_slot_assignments.end(), sk_it->card_slot) !=
             dk_it->hole_slot_assignments.end());
        if (keep_hole_pks && is_any_hole_slot) {
            ++sk_it;
        } else {
            sk_it = spks.erase(sk_it);
        }
    }
    if (!keep_hole_pks) {
        decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
            release_hand_tv_guardian_bonds(cfg, row);
        });
    }

    // Settle V2 Spin-&-Go when tournament concludes (`funded_seats <= 1U`):
    // unconditionally debit `spin_multiplier * max_buyin_spx` from `spin.lp` (even when `spin_reserved_spx == 0` for 2x),
    // release any `spin_reserved_spx`, set survivor `stack_spx = prize_spx`, and reset multiplier/reservation (`[SC-CRIT-07]`).
    std::vector<chair_state> next_chairs = t_it->chairs;
    bool spin_match_concluded = false;
    if (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO)) {
        uint32_t funded_seats = 0U;
        uint8_t  survivor_idx = SEAT_NONE;
        for (const auto& c : next_chairs) {
            if (c.status != 0U && c.stack_spx > 0LL) {
                ++funded_seats;
                survivor_idx = c.seat_index;
            }
        }
        if (funded_seats <= 1U) {
            spin_match_concluded = true;
            const uint16_t mult = (t_it->spin_multiplier >= 2U) ? t_it->spin_multiplier : 2U;
            const int64_t prize_spx   = static_cast<int64_t>(mult) * t_it->max_buyin_spx;
            const int64_t total_pot_b = 3LL * t_it->max_buyin_spx;
            const int64_t total_fee   = static_cast<int64_t>((static_cast<__uint128_t>(total_pot_b) * SPIN_DEFAULT_FEE_BPS) / 10000ULL);
            const int64_t b_net       = total_pot_b - total_fee;

            table_backers_table pools(get_self(), get_self().value);
            auto sp_it = pools.find("spin.lp"_n.value);
            if (sp_it != pools.end()) {
                eosio::check(sp_it->total_spx >= prize_spx, "spin.lp insufficient liquidity for Spin prize");
                pools.modify(sp_it, eosio::same_payer, [&](auto& row) {
                    if (t_it->spin_reserved_spx > 0LL) {
                        row.reserved_max_payout_spx = std::max<int64_t>(
                            0LL, row.reserved_max_payout_spx - t_it->spin_reserved_spx
                        );
                    }
                    row.total_spx            -= prize_spx;
                    row.cumulative_yield_spx += (b_net - prize_spx);
                    if (row.active_reservations_count > 0U) row.active_reservations_count -= 1U;
                    if (row.active_reservations_count == 0U) row.oldest_open_round_seq = row.next_round_seq;
                });
            }
            if (total_fee > 0LL) {
                auto r_it = pools.find("rake.lp"_n.value);
                const bool seeded = (r_it != pools.end() && r_it->lp_shares_supply > 0ULL);
                chip_generators_table cgens(get_self(), get_self().value);
                std::vector<uint64_t> valid_chip_ids;
                valid_chip_ids.reserve(dk_it->qrng_ticket_ids.size());
                for (uint64_t tid : dk_it->qrng_ticket_ids) {
                    auto tk_it = tickets.find(tid);
                    if (tk_it != tickets.end() && cgens.find(tk_it->chip_id) != cgens.end()) {
                        valid_chip_ids.push_back(tk_it->chip_id);
                    }
                }
                const auto rdist = pots::split_paradice_rake(
                    total_fee, cfg.rake_lp_share_bps, cfg.rake_chip_share_bps, cfg.rake_jackpot_share_bps,
                    valid_chip_ids.size(), seeded
                );
                if (rdist.rake_lp_spx > 0LL && r_it != pools.end()) {
                    pools.modify(r_it, eosio::same_payer, [&](auto& row) {
                        row.total_spx            += rdist.rake_lp_spx;
                        row.cumulative_yield_spx += rdist.rake_lp_spx;
                    });
                }
                if (rdist.chip_each_spx > 0LL) {
                    for (uint64_t cid : valid_chip_ids) {
                        auto cg_it = cgens.find(cid);
                        if (cg_it != cgens.end()) {
                            cgens.modify(cg_it, eosio::same_payer, [&](auto& row) {
                                row.unclaimed_spx_fees += rdist.chip_each_spx;
                            });
                        }
                    }
                }
                credit_jackpot_tier("paradice1s"_n, 0LL, rdist.jackpot_spx);
                send_spx_transfer(cfg, cfg.treasury_account, rdist.treasury_spx, "SP8DE Paradice Spin fee treasury share");
            }
            if (survivor_idx != SEAT_NONE) {
                next_chairs[survivor_idx].stack_spx = prize_spx;
            }
        }
    }

    // Update `botvaults.active_hands_count`, `botstats`, and reset chairs to `IDLE`
    bot_vaults_table vaults(get_self(), get_self().value);
    botstats_table stats(get_self(), get_self().value);
    devices_table devs(get_self(), get_self().value);
    const eosio::time_point_sec now = now_sec();

    std::vector<sp8depoker::hand_seat_summary> summaries;

    for (auto& ch : next_chairs) {
        if (ch.status == 0U || ch.status == 2U) continue;
        if (ch.vault_id > 0ULL) {
            auto v_it = vaults.find(ch.vault_id);
            if (v_it != vaults.end()) {
                const int64_t  seat_vol  = ch.total_committed_spx;
                const uint64_t ep_id     = v_it->active_epoch_id;
                vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
                    if (row.active_hands_count > 0U) row.active_hands_count -= 1U;
                });
                // PARA-03: Track per-epoch completed hands & committed pot volume in the additive
                // `vaultepstat` table (scope = vault_id) -> zero layout change to `botvaults` / `epoutcomes`.
                vault_epoch_stats_table epst(get_self(), ch.vault_id);
                auto es_it = epst.find(ep_id);
                if (es_it == epst.end()) {
                    epst.emplace(get_self(), [&](auto& row) {
                        row.epoch_id     = ep_id;
                        row.hands_played = 1U;
                        row.volume_spx   = std::max<int64_t>(0LL, seat_vol);
                    });
                } else {
                    epst.modify(es_it, eosio::same_payer, [&](auto& row) {
                        row.hands_played += 1U;
                        row.volume_spx   += std::max<int64_t>(0LL, seat_vol);
                    });
                }
            }
        }
        auto st_it = stats.find(ch.device_id);
        if (st_it != stats.end()) {
            stats.modify(st_it, eosio::same_payer, [&](auto& row) {
                row.hands_played    += 1ULL;
                row.total_wagered_spx += ch.total_committed_spx;
                row.last_updated_at  = now;
            });
        }

        ch.street_committed_spx = 0LL;
        ch.total_committed_spx  = 0LL;
        ch.acted_this_street    = false;
        ch.fold_scalars_pending = false;

        const bool spin_in_progress =
            (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO)) && !spin_match_concluded;
        if ((ch.leave_after_hand && !spin_in_progress) || ch.stack_spx == 0LL) {
            if (ch.vault_id > 0ULL && ch.deployed_spx > 0LL) {
                reconcile_vault_chair_exit(ch);
            } else if (ch.stack_spx > 0LL) {
                send_spx_transfer(cfg, ch.player, ch.stack_spx, "SP8DE Paradice post-hand leave cashout");
                ch.stack_spx = 0LL;
            }
            auto d_it = devs.find(ch.device_id);
            if (d_it != devs.end()) {
                devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                    row.locked_liability_spx = std::max<int64_t>(0LL, row.locked_liability_spx - ch.play_stake_locked_spx);
                    if (row.active_seats_count > 0U) row.active_seats_count -= 1U;
                });
            }
            const uint8_t sidx = ch.seat_index;
            const eosio::name p_name = ch.player;
            ch = chair_state{};
            ch.seat_index = sidx;
            ch.status     = 0U;
            sp8depoker::hand_seat_summary hs{};
            hs.seat_index        = sidx;
            hs.player            = p_name;
            hs.ending_stack      = 0LL;
            hs.seat_status_after = "left";
            summaries.push_back(hs);
        } else {
            ch.status           = 1U; // ACTIVE
            ch.leave_after_hand = false;
            sp8depoker::hand_seat_summary hs{};
            hs.seat_index        = ch.seat_index;
            hs.player            = ch.player;
            hs.ending_stack      = ch.stack_spx;
            hs.seat_status_after = "active";
            summaries.push_back(hs);
        }
    }

    uint64_t next_tseq = 0ULL;
    uint32_t next_hseq = 0U;
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.phase            = static_cast<uint8_t>(poker_phase::IDLE);
        row.street           = static_cast<uint8_t>(poker_street_enum::STREET_NONE);
        row.current_hand_id  = 0ULL;
        row.pot_spx          = 0LL;
        row.current_bet_spx  = 0LL;
        row.action_on_seat   = SEAT_NONE;
        if (spin_match_concluded) {
            row.spin_reserved_spx = 0LL;
            row.spin_multiplier   = 1U;
            row.idle_deadline     = eosio::time_point_sec{};
        } else if (row.arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO)) {
            row.idle_deadline     = eosio::time_point_sec(now.sec_since_epoch() + SPIN_IDLE_TIMEOUT_SEC);
        } else {
            row.idle_deadline     = eosio::time_point_sec{};
        }
        row.hands_played    += 1ULL;
        if (spin_match_concluded) {
            bool any_occupied = false;
            for (const auto& c : next_chairs) {
                if (c.status != 0U) {
                    any_occupied = true;
                    break;
                }
            }
            if (!any_occupied) {
                row.hands_played = 0ULL;
            }
        }
        row.chairs           = next_chairs;
        row.pots.clear();
        row.table_event_seq += 1ULL;
        row.hand_event_seq  += 1U;
        next_tseq            = row.table_event_seq;
        next_hseq            = row.hand_event_seq;
    });

    sp8depoker::hand_finished_event ev{};
    ev.end_reason            = "settled";
    ev.total_pot_distributed = 0LL;
    ev.uncalled_bet_returned = 0LL;
    ev.rake_collected        = 0LL;
    ev.final_seats           = summaries;
    emit_paradice_event(cfg, table_id, next_tseq, hand_id, next_hseq, "evhandfinish"_n, "hand_finished", ev);
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::claimtimeout(
    eosio::name caller,
    uint64_t    table_id,
    uint64_t    hand_id
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->current_hand_id == hand_id, "active hand mismatch");
    eosio::check(
        t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_PREFLOP) ||
        t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_FLOP) ||
        t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_TURN) ||
        t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_RIVER),
        "claimtimeout only applies during BETTING_* phases"
    );

    const eosio::time_point_sec now      = now_sec();
    const eosio::time_point_sec deadline = t_it->phase_deadline;
    eosio::check(now >= deadline, "betting action timeout deadline has not expired");

    const uint8_t seat_idx = t_it->action_on_seat;
    eosio::check(seat_idx < t_it->chairs.size(), "invalid action_on_seat");

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end(), "deck row missing");

    std::vector<chair_state> next_chairs = t_it->chairs;
    auto& timed_ch = next_chairs[seat_idx];
    const bool can_free_check = (timed_ch.street_committed_spx == t_it->current_bet_spx);
    if (can_free_check) {
        timed_ch.acted_this_street     = true;
        timed_ch.last_acted_full_raise = t_it->full_raise_id;
    } else {
        timed_ch.status               = 3U; // FOLDED (`ACT_TIMEOUT_FOLD`)
        timed_ch.acted_this_street    = true;
        timed_ch.fold_scalars_pending = true;
        timed_ch.fold_scalar_deadline = eosio::time_point_sec(now.sec_since_epoch() + t_it->reveal_timeout_sec);
    }
    timed_ch.consecutive_timeouts += 1U;

    uint32_t live_contenders = 0U;
    bool     all_matched     = true;
    for (const auto& c : next_chairs) {
        if (c.status == 1U || c.status == 4U) ++live_contenders;
        if (c.status == 1U && c.stack_spx > 0LL) {
            if (!c.acted_this_street || c.street_committed_spx != t_it->current_bet_spx) {
                all_matched = false;
            }
        }
    }

    uint64_t next_tseq = t_it->table_event_seq;
    uint32_t next_hseq = t_it->hand_event_seq;
    uint8_t next_phase = t_it->phase;
    uint8_t next_actor = SEAT_NONE;
    if (live_contenders <= 1U) {
        settle_uncontested_hand_pot(cfg, *t_it, *dk_it, next_chairs, next_tseq, next_hseq);
        if (is_v4_variant(t_it->arena_variant)) {
            decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
                row.tv_delay_active       = true;
                row.tv_reveal_at          = eosio::time_point_sec(now.sec_since_epoch() + cfg.arena_tv_delay_sec);
                row.tv_challenge_deadline = now;
            });
        }
        next_phase = static_cast<uint8_t>(poker_phase::SETTLED);
    } else if (all_matched) {
        for (auto& c : next_chairs) {
            c.street_committed_spx = 0LL;
            c.acted_this_street    = false;
        }
        if (t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_PREFLOP)) next_phase = static_cast<uint8_t>(poker_phase::REVEAL_FLOP);
        else if (t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_FLOP)) next_phase = static_cast<uint8_t>(poker_phase::REVEAL_TURN);
        else if (t_it->phase == static_cast<uint8_t>(poker_phase::BETTING_TURN)) next_phase = static_cast<uint8_t>(poker_phase::REVEAL_RIVER);
        else next_phase = static_cast<uint8_t>(poker_phase::SHOWDOWN);
    } else {
        next_actor = next_clockwise_seat_with_status(next_chairs, seat_idx, t_it->max_seats, true);
    }

    const eosio::time_point_sec next_dl = eosio::time_point_sec(
        now.sec_since_epoch() + (all_matched ? t_it->reveal_timeout_sec : t_it->action_timeout_sec)
    );
    ++next_tseq;
    ++next_hseq;
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.phase            = next_phase;
        row.pot_spx          = (live_contenders <= 1U) ? 0LL : row.pot_spx;
        row.current_bet_spx  = all_matched ? 0LL : row.current_bet_spx;
        row.action_on_seat   = next_actor;
        row.phase_deadline   = next_dl;
        row.chairs           = next_chairs;
        row.table_event_seq  = next_tseq;
        row.hand_event_seq   = next_hseq;
    });

    sp8depoker::action_taken_event ev{};
    ev.street               = street_label_for_enum(t_it->street);
    ev.seat_index           = seat_idx;
    ev.player               = timed_ch.player;
    ev.action_type          = can_free_check ? "check" : "timeout_fold";
    ev.amount_added         = 0LL;
    ev.street_bet_to        = timed_ch.street_committed_spx;
    ev.total_hand_committed = timed_ch.total_committed_spx;
    ev.stack_after          = timed_ch.stack_spx;
    ev.current_street_bet   = t_it->current_bet_spx;
    ev.min_next_raise_to    = t_it->current_bet_spx + t_it->last_full_raise_delta;
    ev.is_all_in            = false;
    ev.is_timeout           = true;
    ev.time_bank_rem_sec    = timed_ch.time_bank_rem_sec;
    ev.next_to_act_seat     = next_actor;
    ev.next_action_deadline = next_dl;
    ev.street_closed        = (live_contenders <= 1U || all_matched);
    ev.pots                 = to_legacy_pot_views(t_it->pots);
    emit_paradice_event(cfg, table_id, next_tseq, hand_id, next_hseq, "evaction"_n, "action_taken", ev);
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::abortstalled(
    eosio::name caller,
    uint64_t    table_id,
    uint64_t    hand_id
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end(), "poker table not found");

    const eosio::time_point_sec now = now_sec();
    // PARA-10: Permissionlessly conclude a mid-Spin `IDLE` table (`hand_id == 0`) once `idle_deadline` expires
    if (hand_id == 0ULL &&
        t_it->current_hand_id == 0ULL &&
        t_it->phase == static_cast<uint8_t>(poker_phase::IDLE) &&
        t_it->arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO) &&
        (t_it->spin_multiplier >= 2U || t_it->spin_reserved_spx > 0LL)) {
        eosio::check(
            t_it->idle_deadline != eosio::time_point_sec{} && now >= t_it->idle_deadline,
            "Spin-&-Go inter-hand idle_deadline has not expired"
        );
        std::vector<chair_state> next_chairs = t_it->chairs;
        std::vector<uint8_t> pro_rata_no_sole_winner;
        conclude_spin_on_fault(cfg, ptbls, t_it, next_chairs, pro_rata_no_sole_winner, 0ULL, false);
        cfg_tbl.set(cfg, get_self());
        return;
    }

    eosio::check(t_it->current_hand_id == hand_id, "active hand mismatch");
    eosio::check(
        t_it->phase != static_cast<uint8_t>(poker_phase::IDLE) &&
        t_it->phase != static_cast<uint8_t>(poker_phase::SETTLED),
        "hand is not stalled in an active cryptographic phase"
    );

    const eosio::time_point_sec deadline = t_it->phase_deadline;
    eosio::check(now >= deadline, "cryptographic phase deadline has not expired");

    decks_table decks(get_self(), get_self().value);
    auto dk_it = decks.find(hand_id);
    eosio::check(dk_it != decks.end(), "deck row missing");

    // Release `spin_reserved_spx` on `spin.lp` ONLY for pre-draw `SPIN_MULTIPLIER_DRAW` (`[SC-CRIT-07]`).
    // Post-draw (`spin_multiplier >= 2U` or `hands_played > 0ULL`) NEVER unwinds `b_net` or resets `spin_multiplier = 1U`.
    const bool is_spin_table = (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V2_SPIN_GO));
    const bool is_spin_pre_draw = is_spin_table &&
        (t_it->phase == static_cast<uint8_t>(poker_phase::SPIN_MULTIPLIER_DRAW)) &&
        (t_it->spin_multiplier < 2U) &&
        (t_it->hands_played == 0ULL);
    const bool is_spin_post_draw = is_spin_table && !is_spin_pre_draw &&
        (t_it->spin_multiplier >= 2U || t_it->spin_reserved_spx > 0LL || t_it->hands_played > 0ULL);

    if (is_spin_pre_draw && (t_it->spin_reserved_spx > 0LL || t_it->spin_multiplier >= 2U)) {
        const int64_t buyin_b     = t_it->max_buyin_spx;
        const int64_t total_pot_b = 3LL * buyin_b;
        const int64_t total_fee   = static_cast<int64_t>((static_cast<__uint128_t>(total_pot_b) * SPIN_DEFAULT_FEE_BPS) / 10000ULL);
        const int64_t b_net       = total_pot_b - total_fee;
        table_backers_table pools(get_self(), get_self().value);
        auto sp_it = pools.find("spin.lp"_n.value);
        eosio::check(sp_it != pools.end() && sp_it->total_spx >= b_net,
                     "spin.lp solvency invariant violated on challenged abort");
        pools.modify(sp_it, eosio::same_payer, [&](auto& row) {
            row.reserved_max_payout_spx = std::max<int64_t>(0LL, row.reserved_max_payout_spx - t_it->spin_reserved_spx);
            row.total_spx              -= b_net;
            if (row.active_reservations_count > 0U) row.active_reservations_count -= 1U;
            if (row.active_reservations_count == 0U) row.oldest_open_round_seq = row.next_round_seq;
        });
    }

    std::vector<chair_state> next_chairs = t_it->chairs;

    if (is_spin_pre_draw || t_it->phase == static_cast<uint8_t>(poker_phase::SPIN_MULTIPLIER_DRAW)) {
        // Pre-shuffle QRNG ticket fault: NEVER slash players; refund stacks cleanly (spin.lp reversed above)
        for (auto& ch : next_chairs) {
            if (ch.status != 0U && ch.status != 2U) {
                ch.stack_spx           += ch.total_committed_spx;
                ch.street_committed_spx = 0LL;
                ch.total_committed_spx  = 0LL;
                ch.status               = 1U;
            }
        }
    } else {
        // Identify stalling seat across all phases BEFORE `button_seat` fallback;
        // refund innocent commitments into `ch.stack_spx` (NOT external wallet, protecting `vaultjoin` LP capital!)
        uint8_t offender_seat = t_it->action_on_seat;
        if (offender_seat == SEAT_NONE) {
            for (const auto& ch : next_chairs) {
                if (ch.fold_scalars_pending && now >= ch.fold_scalar_deadline) {
                    offender_seat = ch.seat_index;
                    break;
                }
            }
        }
        if (offender_seat == SEAT_NONE &&
            (t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_FLOP) ||
             t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_TURN) ||
             t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_RIVER) ||
             t_it->phase == static_cast<uint8_t>(poker_phase::SHOWDOWN))) {
            const uint8_t dsize = deck_size_for_game(t_it->game_type);
            slot_pks_table spks(get_self(), hand_id);
            for (const auto& ch : next_chairs) {
                if (ch.status != 3U || ch.fold_scalars_pending) continue;
                for (auto sk = spks.lower_bound(make_slotpk_key(ch.seat_index, 0U));
                     sk != spks.end() && sk->seat_index == ch.seat_index;
                     ++sk) {
                    if (sk->card_slot >= dsize || sk->is_hole_slot) continue;
                    if (std::find(dk_it->hole_slot_assignments.begin(), dk_it->hole_slot_assignments.end(), sk->card_slot) !=
                        dk_it->hole_slot_assignments.end()) {
                        continue;
                    }
                    if (std::find(dk_it->board_slots.begin(), dk_it->board_slots.end(), sk->card_slot) !=
                        dk_it->board_slots.end()) {
                        continue;
                    }
                    bool bad_fold_sk = !sk->scalar_revealed;
                    if (!bad_fold_sk && sk->slot_pubkey_32b.size() == 32U) {
                        bool all_zero_pk = true;
                        for (uint8_t b : sk->slot_pubkey_32b) {
                            if (b != 0U) { all_zero_pk = false; break; }
                        }
                        if (!all_zero_pk) {
                            ristretto::bytes32 pk_32b{};
                            std::memcpy(pk_32b.data(), sk->slot_pubkey_32b.data(), 32U);
                            if (!ristretto::is_canonical_scalar_32b(sk->revealed_scalar_32b) ||
                                ristretto::scalarmult_base_bytes(sk->revealed_scalar_32b.data()) != pk_32b) {
                                bad_fold_sk = true;
                            }
                        }
                    }
                    if (bad_fold_sk) {
                        offender_seat = ch.seat_index;
                        break;
                    }
                }
                if (offender_seat != SEAT_NONE) break;
            }
        }
        if (offender_seat == SEAT_NONE && t_it->phase == static_cast<uint8_t>(poker_phase::SHUF_KEY_COMMIT)) {
            for (const auto& ch : next_chairs) {
                if ((ch.status == 1U || ch.status == 4U) &&
                    ((dk_it->shufpk_done_mask >> ch.seat_index) & 1U) == 0U) {
                    offender_seat = ch.seat_index;
                    break;
                }
            }
        }
        if (offender_seat == SEAT_NONE && t_it->phase == static_cast<uint8_t>(poker_phase::SLOT_REKEY)) {
            for (const auto& ch : next_chairs) {
                if ((ch.status == 1U || ch.status == 4U) &&
                    ((dk_it->rekey_done_mask >> ch.seat_index) & 1U) == 0U) {
                    offender_seat = ch.seat_index;
                    break;
                }
            }
        }
        if (offender_seat == SEAT_NONE && t_it->phase == static_cast<uint8_t>(poker_phase::HOLE_DEAL)) {
            if (dk_it->hole_slot_assignments.empty()) {
                offender_seat = t_it->button_seat;
            } else {
                if (is_v4_variant(t_it->arena_variant)) {
                    for (const auto& ch : next_chairs) {
                        if ((ch.status == 1U || ch.status == 4U) &&
                            ((dk_it->tv_commit_done_mask >> ch.seat_index) & 1U) == 0U) {
                            offender_seat = ch.seat_index;
                            break;
                        }
                    }
                }
                if (offender_seat == SEAT_NONE) {
                    const uint8_t h_per_seat = hole_cards_per_seat_for_game(t_it->game_type);
                    std::vector<uint8_t> dealt_hd;
                    for (const auto& ch : next_chairs) {
                        if (ch.status == 1U || ch.status == 4U) dealt_hd.push_back(ch.seat_index);
                    }
                    for (const auto& peer_ch : next_chairs) {
                        if (peer_ch.status != 1U && peer_ch.status != 4U) continue;
                        for (size_t ord = 0U; ord < dealt_hd.size() && (ord + 1U) * h_per_seat <= dk_it->hole_slot_assignments.size(); ++ord) {
                            const uint8_t target_s = dealt_hd[ord];
                            if (target_s == peer_ch.seat_index) continue;
                            for (uint8_t h = 0U; h < h_per_seat; ++h) {
                                const uint8_t hsl = dk_it->hole_slot_assignments[ord * h_per_seat + h];
                                bool has_share = false;
                                for (const auto& ds : dk_it->decrypt_shares) {
                                    if (!ds.for_arena_tv && !ds.player_fault_proven &&
                                        ds.seat_index == peer_ch.seat_index && ds.card_slot == hsl) {
                                        has_share = true;
                                        break;
                                    }
                                }
                                if (!has_share) {
                                    offender_seat = peer_ch.seat_index;
                                    break;
                                }
                            }
                            if (offender_seat != SEAT_NONE) break;
                        }
                        if (offender_seat != SEAT_NONE) break;
                    }
                }
                eosio::check(offender_seat != SEAT_NONE, "all HOLE_DEAL commitments and peer shares already submitted");
            }
        }
        if (offender_seat == SEAT_NONE &&
            (t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_FLOP) ||
             t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_TURN) ||
             t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_RIVER))) {
            // PARA-05: Pinpoint the exact live seat missing canonical `expected_street_slots` share (never falsely slash `button_seat`)
            const uint8_t dsize_st = deck_size_for_game(t_it->game_type);
            const size_t exp_cnt = (t_it->phase == static_cast<uint8_t>(poker_phase::REVEAL_FLOP)) ? 3U : 1U;
            const std::vector<uint8_t> expected_slots = derive_expected_street_slots(
                dsize_st, dk_it->hole_slot_assignments, dk_it->board_slots, exp_cnt
            );
            for (const auto& ch : next_chairs) {
                if (ch.status != 1U && ch.status != 4U) continue;
                bool missing_any = false;
                for (uint8_t sl : expected_slots) {
                    bool has_sl = false;
                    for (const auto& ds : dk_it->decrypt_shares) {
                        if (!ds.for_arena_tv && !ds.player_fault_proven &&
                            ds.seat_index == ch.seat_index && ds.card_slot == sl) {
                            has_sl = true;
                            break;
                        }
                    }
                    if (!has_sl) {
                        missing_any = true;
                        break;
                    }
                }
                if (missing_any) {
                    offender_seat = ch.seat_index;
                    break;
                }
            }
            if (offender_seat == SEAT_NONE) {
                for (const auto& ch : next_chairs) {
                    if (ch.status == 3U && ch.fold_scalars_pending) {
                        offender_seat = ch.seat_index;
                        break;
                    }
                }
            }
            eosio::check(offender_seat != SEAT_NONE, "all street board shares and fold scalars already submitted");
        }
        if (offender_seat == SEAT_NONE && t_it->phase == static_cast<uint8_t>(poker_phase::SHOWDOWN)) {
            if (is_v4_variant(t_it->arena_variant)) {
                for (const auto& ch : next_chairs) {
                    if (ch.status != 1U && ch.status != 4U) continue;
                    bool found_tc = false;
                    for (const auto& tc : dk_it->tv_commitments) {
                        if (tc.seat_index == ch.seat_index && tc.zk_eval_score > 0U) {
                            found_tc = true;
                            break;
                        }
                    }
                    if (!found_tc) {
                        offender_seat = ch.seat_index;
                        break;
                    }
                }
            } else {
                const uint8_t h_per_seat = hole_cards_per_seat_for_game(t_it->game_type);
                std::vector<uint8_t> dealt_all;
                for (size_t s = 0U; s < next_chairs.size(); ++s) {
                    if (((dk_it->rekey_done_mask >> s) & 1U) != 0U) {
                        dealt_all.push_back(static_cast<uint8_t>(s));
                    }
                }
                if (dealt_all.empty()) {
                    for (const auto& ch : next_chairs) {
                        if (ch.status == 1U || ch.status == 3U || ch.status == 4U) {
                            dealt_all.push_back(ch.seat_index);
                        }
                    }
                }
                for (const auto& peer_ch : next_chairs) {
                    if (peer_ch.status != 1U && peer_ch.status != 4U) continue;
                    for (size_t ord = 0U; ord < dealt_all.size() && (ord * h_per_seat + h_per_seat) <= dk_it->hole_slot_assignments.size(); ++ord) {
                        const uint8_t target_s = dealt_all[ord];
                        if (next_chairs[target_s].status != 1U && next_chairs[target_s].status != 4U) continue;
                        for (uint8_t h = 0U; h < h_per_seat; ++h) {
                            const uint8_t hsl = dk_it->hole_slot_assignments[ord * h_per_seat + h];
                            bool has_share = false;
                            for (const auto& ds : dk_it->decrypt_shares) {
                                if (!ds.for_arena_tv && ds.seat_index == peer_ch.seat_index && ds.card_slot == hsl) {
                                    has_share = true;
                                    break;
                                }
                            }
                            if (!has_share) {
                                offender_seat = peer_ch.seat_index;
                                break;
                            }
                        }
                        if (offender_seat != SEAT_NONE) break;
                    }
                    if (offender_seat != SEAT_NONE) break;
                }
            }
            eosio::check(offender_seat != SEAT_NONE, "all showdown shares already submitted; call showdown");
        }
        if (offender_seat == SEAT_NONE) {
            offender_seat = t_it->button_seat;
            if (offender_seat >= next_chairs.size() ||
                next_chairs[offender_seat].status == 0U ||
                next_chairs[offender_seat].status == 2U ||
                next_chairs[offender_seat].status == 3U) {
                for (const auto& ch : next_chairs) {
                    if (ch.status == 1U || ch.status == 4U) {
                        offender_seat = ch.seat_index;
                        break;
                    }
                }
            }
        } else if (offender_seat >= next_chairs.size() ||
                   next_chairs[offender_seat].status == 0U ||
                   next_chairs[offender_seat].status == 2U) {
            for (const auto& ch : next_chairs) {
                if (ch.status == 1U || ch.status == 4U) {
                    offender_seat = ch.seat_index;
                    break;
                }
            }
        }

        int64_t  forfeited          = 0LL;
        int64_t  off_play_lock      = 0LL;
        uint64_t off_dev_id         = 0ULL;
        std::vector<std::pair<eosio::name, int64_t>> live_victim_contribs;
        int64_t  live_committed_sum = 0LL;
        for (auto& ch : next_chairs) {
            if (ch.status == 0U || ch.status == 2U) continue;
            if (ch.seat_index == offender_seat) {
                forfeited                = ch.total_committed_spx;
                off_play_lock            = ch.play_stake_locked_spx;
                off_dev_id               = ch.device_id;
                ch.street_committed_spx  = 0LL;
                ch.total_committed_spx   = 0LL;
                ch.acted_this_street     = false;
                ch.fold_scalars_pending  = false;
                ch.leave_after_hand      = false;
                ch.play_stake_locked_spx = 0LL;
                if (is_spin_post_draw) {
                    ch.stack_spx = 0LL;
                    if (ch.vault_id > 0ULL && ch.deployed_spx > 0LL) {
                        reconcile_vault_chair_exit(ch);
                    }
                    const uint8_t sidx = ch.seat_index;
                    ch = chair_state{};
                    ch.seat_index = sidx;
                    ch.status     = 0U;
                } else {
                    ch.status = 2U; // SITTING_OUT
                }
            } else {
                if (ch.status == 1U || ch.status == 4U) {
                    live_victim_contribs.emplace_back(ch.player, ch.total_committed_spx);
                    live_committed_sum += ch.total_committed_spx;
                }
                ch.stack_spx            += ch.total_committed_spx;
                ch.street_committed_spx  = 0LL;
                ch.total_committed_spx   = 0LL;
                ch.acted_this_street     = false;
                ch.fold_scalars_pending  = false;
                ch.leave_after_hand      = false;
                ch.status                = is_spin_post_draw ? ((ch.stack_spx > 0LL) ? 1U : 2U) : 1U;
            }
        }
        if (off_dev_id > 0ULL) {
            devices_table devs(get_self(), get_self().value);
            auto d_it = devs.find(off_dev_id);
            if (d_it != devs.end() && (off_play_lock > 0LL || is_spin_post_draw)) {
                devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                    if (off_play_lock > 0LL) {
                        row.locked_liability_spx = std::max<int64_t>(0LL, row.locked_liability_spx - off_play_lock);
                    }
                    if (is_spin_post_draw && row.active_seats_count > 0U) {
                        row.active_seats_count -= 1U;
                    }
                });
            }
            if (d_it != devs.end()) {
                // PARA-04: Reimburse innocent live contenders pro-rata by committed pot contribution before 50/30/20 split
                std::vector<winner_payout_entry> victims;
                if (!is_spin_post_draw && !live_victim_contribs.empty()) {
                    const int64_t victim_pool = (forfeited > 0LL) ? forfeited : live_committed_sum;
                    if (victim_pool > 0LL) {
                        int64_t allocated = 0LL;
                        for (const auto& [acct, contrib] : live_victim_contribs) {
                            const int64_t sh = (live_committed_sum > 0LL)
                                ? static_cast<int64_t>((static_cast<__uint128_t>(victim_pool) * static_cast<__uint128_t>(contrib)) /
                                                       static_cast<__uint128_t>(live_committed_sum))
                                : (victim_pool / static_cast<int64_t>(live_victim_contribs.size()));
                            victims.push_back(winner_payout_entry{acct, sh});
                            allocated += sh;
                        }
                        const int64_t dust = victim_pool - allocated;
                        if (dust > 0LL && !victims.empty()) {
                            victims[0U].payout_spx += dust;
                        }
                    }
                }
                int64_t zero_hold = 0LL;
                const int64_t req_slash = is_spin_post_draw
                    ? std::max<int64_t>(t_it->required_play_stake_spx, t_it->pot_spx)
                    : t_it->pot_spx;
                slash_device_non_encumbering(
                    cfg, off_dev_id,
                    static_cast<uint8_t>(dispute_type_enum::DISPUTE_STALL_TIMEOUT),
                    caller, table_id, hand_id, t_it->state_seq,
                    req_slash, zero_hold, is_spin_post_draw ? 0LL : forfeited, victims
                );
            }
        }
    }

    // Release guardian & ticket bonds + decrement `botvaults.active_hands_count` + erase `slotpks`
    bot_vaults_table vaults(get_self(), get_self().value);
    for (const auto& ch : t_it->chairs) {
        if ((ch.status == 1U || ch.status == 3U || ch.status == 4U) && ch.vault_id > 0ULL) {
            auto v_it = vaults.find(ch.vault_id);
            if (v_it != vaults.end()) {
                vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
                    if (row.active_hands_count > 0U) row.active_hands_count -= 1U;
                });
            }
        }
    }

    tickets_table tickets(get_self(), get_self().value);
    for (uint64_t tid : dk_it->qrng_ticket_ids) {
        auto tk_it = tickets.find(tid);
        if (tk_it != tickets.end()) {
            tickets.modify(tk_it, eosio::same_payer, [&](auto& row) {
                release_ticket_bonds(cfg, row, true, true);
            });
        }
    }

    decks.modify(dk_it, eosio::same_payer, [&](auto& row) {
        if (is_spin_post_draw) {
            row.slashed_abort = true;
        }
        row.tv_delay_active = false;
        release_hand_tv_guardian_bonds(cfg, row);
    });

    slot_pks_table spks(get_self(), hand_id);
    for (auto sk_it = spks.begin(); sk_it != spks.end();) {
        sk_it = spks.erase(sk_it);
    }

    if (is_spin_post_draw) {
        devices_table devs(get_self(), get_self().value);
        std::vector<uint8_t> healthy_seats;
        for (auto& ch : next_chairs) {
            if (ch.status != 1U) continue;
            auto d_it = devs.find(ch.device_id);
            const bool healthy = (ch.stack_spx > 0LL) &&
                                 (d_it != devs.end()) &&
                                 (d_it->status == static_cast<uint8_t>(device_status::ACTIVE)) &&
                                 (d_it->pending_slash_debt_spx == 0LL) &&
                                 (!d_it->is_human_session || now < d_it->session_expires_at);
            if (healthy) {
                healthy_seats.push_back(ch.seat_index);
            } else {
                if (d_it != devs.end() && ch.play_stake_locked_spx > 0LL) {
                    devs.modify(d_it, eosio::same_payer, [&](auto& row) {
                        row.locked_liability_spx = std::max<int64_t>(0LL, row.locked_liability_spx - ch.play_stake_locked_spx);
                    });
                }
                ch.play_stake_locked_spx = 0LL;
                ch.status                = 2U;
            }
        }
        if (healthy_seats.size() >= 2U) {
            ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
                row.phase           = static_cast<uint8_t>(poker_phase::IDLE);
                row.street          = static_cast<uint8_t>(poker_street_enum::STREET_NONE);
                row.current_hand_id = 0ULL;
                row.pot_spx         = 0LL;
                row.current_bet_spx = 0LL;
                row.hands_played    = std::max<uint64_t>(row.hands_played, 1ULL);
                row.action_on_seat  = SEAT_NONE;
                row.idle_deadline   = eosio::time_point_sec(now.sec_since_epoch() + SPIN_IDLE_TIMEOUT_SEC);
                row.chairs          = next_chairs;
                row.pots.clear();
                row.table_event_seq += 1ULL;
                row.hand_event_seq  += 1U;
            });
        } else {
            conclude_spin_on_fault(cfg, ptbls, t_it, next_chairs, healthy_seats, hand_id, true);
        }
        cfg_tbl.set(cfg, get_self());
        return;
    }

    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        row.phase             = static_cast<uint8_t>(poker_phase::IDLE);
        row.street            = static_cast<uint8_t>(poker_street_enum::STREET_NONE);
        row.current_hand_id   = 0ULL;
        row.pot_spx           = 0LL;
        row.current_bet_spx   = 0LL;
        row.spin_reserved_spx = 0LL;
        row.spin_multiplier   = 1U;
        row.idle_deadline     = eosio::time_point_sec{};
        row.action_on_seat    = SEAT_NONE;
        row.chairs            = next_chairs;
        row.pots.clear();
    });
    cfg_tbl.set(cfg, get_self());
}


// ============================================================================
// 4. Actor 3: Bot Bankroll Vault Backers (`botvaults`, `vaultshares`, `epoutcomes`)
// ============================================================================

void paradice_contract::createvault(
    eosio::name        creator,
    uint64_t           bot_device_id,
    uint16_t           profit_split_bps,
    bool               is_frozen_championship,
    eosio::checksum256 frozen_rule_hash
) {
    require_auth(eosio::permission_level{creator, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");
    eosio::check(profit_split_bps >= 5000U && profit_split_bps <= 9500U, "profit_split_bps must be in 5000..9500");

    devices_table devs(get_self(), get_self().value);
    auto d_it = devs.find(bot_device_id);
    eosio::check(d_it != devs.end() && d_it->owner_account == creator, "bot_device_id owner mismatch");
    eosio::check(
        d_it->status == static_cast<uint8_t>(device_status::ACTIVE) && d_it->pending_slash_debt_spx == 0LL,
        "bot device must be ACTIVE with zero slash debt"
    );

    bot_vaults_table vaults(get_self(), get_self().value);
    auto by_dev = vaults.get_index<"bydevice"_n>();
    eosio::check(by_dev.find(bot_device_id) == by_dev.end(), "bot_device_id already bound to a vault");

    const uint64_t vid = cfg.next_vault_id++;
    vaults.emplace(creator, [&](auto& row) {
        row.vault_id               = vid;
        row.creator_account        = creator;
        row.bot_device_id          = bot_device_id;
        row.bot_device_pubkey      = d_it->device_pubkey;
        row.profit_split_bps       = profit_split_bps;
        row.active_epoch_id        = 1ULL;
        row.is_frozen_championship = is_frozen_championship;
        row.frozen_rule_hash       = frozen_rule_hash;
        row.status                 = 0U;
    });

    botstats_table stats(get_self(), get_self().value);
    auto st_it = stats.find(bot_device_id);
    if (st_it != stats.end()) {
        stats.modify(st_it, eosio::same_payer, [&](auto& row) {
            row.vault_id = vid;
        });
    }
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::vaultjoin(
    eosio::name creator,
    uint64_t    table_id,
    uint8_t     seat_index,
    uint64_t    device_id,
    uint64_t    vault_id,
    int64_t     buyin_spx
) {
    require_auth(eosio::permission_level{creator, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");
    eosio::check(vault_id > 0ULL && buyin_spx > 0LL, "positive vault_id and buyin_spx required");

    bot_vaults_table vaults(get_self(), get_self().value);
    auto v_it = vaults.find(vault_id);
    eosio::check(
        v_it != vaults.end() && v_it->status == 0U &&
            v_it->creator_account == creator && v_it->bot_device_id == device_id,
        "active vault creator/device mismatch"
    );
    const int64_t unsettled_loss = std::max<int64_t>(0LL, -v_it->epoch_net_pnl_spx);
    const int64_t total_tvl      = v_it->creator_first_loss_spx + v_it->backer_tvl_spx;
    const int64_t effective_tvl  = std::max<int64_t>(0LL, total_tvl - unsettled_loss);
    const int64_t eff_c_first    = std::max<int64_t>(0LL, v_it->creator_first_loss_spx - unsettled_loss);
    eosio::check(
        static_cast<__uint128_t>(eff_c_first) * BPS_DENOM >=
            static_cast<__uint128_t>(cfg.min_first_loss_bps) * static_cast<__uint128_t>(effective_tvl),
        "creator first-loss bond below mandatory >= 15% vault TVL ratio"
    );
    eosio::check(effective_tvl - v_it->locked_in_play_spx >= buyin_spx, "insufficient unlocked vault capital");

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->status == 0U && seat_index < t_it->max_seats, "invalid or inactive table_id or seat_index");
    eosio::check(
        t_it->phase == static_cast<uint8_t>(poker_phase::IDLE) && t_it->current_hand_id == 0ULL,
        "can only vaultjoin while table is IDLE with no active hand"
    );
    eosio::check(
        t_it->arena_variant != static_cast<uint8_t>(arena_variant::V2_SPIN_GO) ||
            (t_it->hands_played == 0ULL && t_it->spin_multiplier == 1U && t_it->spin_reserved_spx == 0LL),
        "cannot vaultjoin active V2_SPIN_GO tournament"
    );
    eosio::check(buyin_spx >= t_it->min_buyin_spx && buyin_spx <= t_it->max_buyin_spx, "buyin_spx out of table bounds");
    eosio::check(t_it->chairs[seat_index].status == 0U, "seat already occupied");

    int64_t seated_sum = 0LL;
    for (const auto& ch : t_it->chairs) {
        if (ch.status != 0U) {
            eosio::check(ch.device_id != device_id, "device already seated on this table");
            seated_sum += ch.stack_spx;
        }
    }
    eosio::check(seated_sum + buyin_spx <= t_it->required_play_stake_spx, "table-chip sum cap exceeded");

    if (t_it->arena_variant == static_cast<uint8_t>(arena_variant::V4_CHAMPIONSHIP)) {
        eosio::check(
            v_it->is_frozen_championship && v_it->frozen_rule_hash == t_it->rule_hash,
            "V4_CHAMPIONSHIP requires frozen vault with matching frozen_rule_hash"
        );
    } else {
        eosio::check(!v_it->is_frozen_championship, "frozen championship vault restricted to V4_CHAMPIONSHIP");
    }

    // PARA-06: Protect external vault LP backers from 2-max private low-rake chip-dumping & over-first-loss deployment!
    if (v_it->total_shares_supply > 0ULL || v_it->backer_tvl_spx > 0LL) {
        eosio::check(
            t_it->max_seats >= 3U || is_v4_variant(t_it->arena_variant),
            "externally backed vault cannot join non-V4 2-max heads-up table"
        );
        eosio::check(
            t_it->rake_bps >= cfg.default_poker_rake_bps,
            "externally backed vault requires table rake_bps >= default_poker_rake_bps"
        );
        if (t_it->rake_cap_spx > 0LL) {
            eosio::check(
                t_it->rake_cap_spx >= std::max<int64_t>(3LL * t_it->big_blind_spx, MIN_SPX_ACTION_STAKE),
                "externally backed vault rejects low rake_cap_spx chip-dump table"
            );
        }
        eosio::check(
            v_it->locked_in_play_spx + buyin_spx <= eff_c_first,
            "externally backed vault concurrent table deployment cannot exceed effective creator_first_loss_spx"
        );
    }

    devices_table devs(get_self(), get_self().value);
    auto d_it = devs.find(device_id);
    eosio::check(
        d_it != devs.end() && !d_it->is_human_session && d_it->owner_account == creator &&
            d_it->status == static_cast<uint8_t>(device_status::ACTIVE) && d_it->pending_slash_debt_spx == 0LL,
        "active unencumbered non-human bot device required"
    );
    eosio::check(
        d_it->staked_spx - d_it->locked_liability_spx >= t_it->required_play_stake_spx,
        "insufficient device Play Stake for table"
    );

    devs.modify(d_it, eosio::same_payer, [&](auto& row) {
        row.locked_liability_spx += t_it->required_play_stake_spx;
        row.active_seats_count   += 1U;
    });

    vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
        row.locked_in_play_spx      += buyin_spx;
        row.epoch_loss_exposure_spx  = std::max(row.epoch_loss_exposure_spx, row.locked_in_play_spx);
        if (row.epoch_c_first_open_spx == 0LL) {
            row.epoch_c_first_open_spx = row.creator_first_loss_spx;
        }
    });

    uint64_t next_tseq = 0ULL;
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        auto& ch                 = row.chairs[seat_index];
        ch.seat_index            = seat_index;
        ch.player                = creator;
        ch.device_id             = device_id;
        ch.device_pubkey         = d_it->device_pubkey;
        ch.vault_id              = vault_id;
        ch.stack_spx             = buyin_spx;
        ch.deployed_spx          = buyin_spx;
        ch.play_stake_locked_spx = row.required_play_stake_spx;
        ch.status                = 1U;
        row.table_event_seq     += 1ULL;
        next_tseq                = row.table_event_seq;
    });

    sp8depoker::player_joined_event ev{};
    ev.seat_index   = seat_index;
    ev.player       = creator;
    ev.buyin_amount = buyin_spx;
    ev.stack_after  = buyin_spx;
    ev.seat_status  = "active";
    emit_paradice_event(cfg, table_id, next_tseq, 0ULL, 0U, "evplayerjoin"_n, "player_joined", ev);
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::vaultrebuy(
    eosio::name creator,
    uint64_t    table_id,
    uint8_t     seat_index,
    uint64_t    vault_id,
    int64_t     rebuy_spx
) {
    require_auth(eosio::permission_level{creator, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused && rebuy_spx > 0LL, "invalid vaultrebuy request");

    bot_vaults_table vaults(get_self(), get_self().value);
    auto v_it = vaults.find(vault_id);
    eosio::check(v_it != vaults.end() && v_it->creator_account == creator, "vault creator mismatch");
    eosio::check(v_it->status == 0U, "vault is not active");
    const int64_t unsettled_loss = std::max<int64_t>(0LL, -v_it->epoch_net_pnl_spx);
    const int64_t total_tvl      = v_it->creator_first_loss_spx + v_it->backer_tvl_spx;
    const int64_t effective_tvl  = std::max<int64_t>(0LL, total_tvl - unsettled_loss);
    const int64_t eff_c_first    = std::max<int64_t>(0LL, v_it->creator_first_loss_spx - unsettled_loss);
    eosio::check(
        static_cast<__uint128_t>(eff_c_first) * BPS_DENOM >=
            static_cast<__uint128_t>(cfg.min_first_loss_bps) * static_cast<__uint128_t>(effective_tvl),
        "creator first-loss bond below mandatory >= 15% vault TVL ratio"
    );
    eosio::check(effective_tvl - v_it->locked_in_play_spx >= rebuy_spx, "insufficient unlocked vault capital");

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    eosio::check(t_it != ptbls.end() && t_it->current_hand_id == 0ULL && seat_index < t_it->max_seats, "table busy or invalid seat");
    eosio::check(t_it->arena_variant != static_cast<uint8_t>(arena_variant::V2_SPIN_GO), "vaultrebuy not allowed on V2_SPIN_GO");
    const auto& ch_cur = t_it->chairs[seat_index];
    eosio::check(ch_cur.status != 0U && ch_cur.player == creator && ch_cur.vault_id == vault_id, "seat not bound to vault");
    eosio::check(ch_cur.deployed_spx > 0LL, "vaultrebuy requires vaultjoin seat");
    eosio::check(ch_cur.stack_spx + rebuy_spx <= t_it->max_buyin_spx, "rebuy exceeds table max_buyin_spx");

    // PARA-06: Enforce identical chip-dump & first-loss deployment cap on `vaultrebuy` for externally backed vaults
    if (v_it->total_shares_supply > 0ULL || v_it->backer_tvl_spx > 0LL) {
        eosio::check(
            t_it->max_seats >= 3U || is_v4_variant(t_it->arena_variant),
            "externally backed vault cannot rebuy on non-V4 2-max heads-up table"
        );
        eosio::check(
            t_it->rake_bps >= cfg.default_poker_rake_bps,
            "externally backed vault requires table rake_bps >= default_poker_rake_bps"
        );
        if (t_it->rake_cap_spx > 0LL) {
            eosio::check(
                t_it->rake_cap_spx >= std::max<int64_t>(3LL * t_it->big_blind_spx, MIN_SPX_ACTION_STAKE),
                "externally backed vault rejects low rake_cap_spx chip-dump table"
            );
        }
        eosio::check(
            v_it->locked_in_play_spx + rebuy_spx <= eff_c_first,
            "externally backed vault concurrent table deployment cannot exceed effective creator_first_loss_spx"
        );
    }

    vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
        row.locked_in_play_spx     += rebuy_spx;
        row.epoch_loss_exposure_spx = std::max(row.epoch_loss_exposure_spx, row.locked_in_play_spx);
    });

    const int64_t before_stack = ch_cur.stack_spx;
    const int64_t after_stack  = before_stack + rebuy_spx;
    uint64_t next_tseq = 0ULL;
    ptbls.modify(t_it, eosio::same_payer, [&](auto& row) {
        auto& ch            = row.chairs[seat_index];
        ch.stack_spx        = after_stack;
        ch.deployed_spx    += rebuy_spx;
        row.table_event_seq += 1ULL;
        next_tseq           = row.table_event_seq;
    });

    sp8depoker::player_rebought_event ev{};
    ev.seat_index   = seat_index;
    ev.player       = creator;
    ev.added_amount = rebuy_spx;
    ev.stack_before = before_stack;
    ev.stack_after  = after_stack;
    emit_paradice_event(cfg, table_id, next_tseq, 0ULL, 0U, "evrebuy"_n, "player_rebought", ev);
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::withdrawvt(
    eosio::name backer,
    uint64_t    vault_id,
    uint64_t    shares_to_burn
) {
    require_auth(eosio::permission_level{backer, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(shares_to_burn > 0ULL, "shares_to_burn must be > 0");

    bot_vaults_table vaults(get_self(), get_self().value);
    auto v_it = vaults.find(vault_id);
    eosio::check(v_it != vaults.end(), "vault not found");
    eosio::check(v_it->active_hands_count == 0U && v_it->locked_in_play_spx == 0LL, "cannot withdraw while vault capital is in play");
    eosio::check(v_it->epoch_net_pnl_spx == 0LL, "must settleepoch before withdrawing after realized epoch PnL");

    vault_shares_table vshares(get_self(), vault_id);
    auto sh_it = vshares.find(backer.value);
    eosio::check(sh_it != vshares.end() && sh_it->shares >= shares_to_burn, "insufficient vault shares");
    eosio::check(v_it->total_shares_supply > 0ULL && v_it->backer_tvl_spx >= 0LL, "vault share supply empty");

    const int64_t payout = static_cast<int64_t>(
        (static_cast<__uint128_t>(shares_to_burn) * static_cast<__uint128_t>(v_it->backer_tvl_spx)) /
        static_cast<__uint128_t>(v_it->total_shares_supply)
    );
    eosio::check(payout > 0LL, "redeemed payout rounds to zero");

    vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
        row.backer_tvl_spx      -= payout;
        row.total_shares_supply -= shares_to_burn;
    });
    if (sh_it->shares == shares_to_burn) {
        vshares.erase(sh_it);
    } else {
        vshares.modify(sh_it, eosio::same_payer, [&](auto& row) {
            row.shares -= shares_to_burn;
        });
    }
    send_spx_transfer(cfg, backer, payout, "SP8DE Paradice bot vault share redemption");
}

void paradice_contract::wdfirstloss(
    eosio::name  creator,
    uint64_t     vault_id,
    eosio::asset amount
) {
    require_auth(eosio::permission_level{creator, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(amount.is_valid() && (amount.symbol == SPX_SYMBOL || amount.symbol == SPAX_SYMBOL) && amount.amount > 0LL, "invalid 4,SPAX/4,SPX amount");

    bot_vaults_table vaults(get_self(), get_self().value);
    auto v_it = vaults.find(vault_id);
    eosio::check(v_it != vaults.end() && v_it->creator_account == creator, "vault creator mismatch");
    eosio::check(
        v_it->active_hands_count == 0U && v_it->locked_in_play_spx == 0LL && v_it->active_fade_liability_spx == 0LL,
        "cannot withdraw creator first-loss bond while hands or fade markets are active"
    );
    eosio::check(v_it->epoch_net_pnl_spx == 0LL, "must settleepoch before withdrawing creator first-loss bond");
    eosio::check(now_sec() >= v_it->latest_fade_settle_time, "fade market settlement cooldown active");
    eosio::check(v_it->creator_first_loss_spx >= amount.amount, "insufficient creator_first_loss_spx");

    const int64_t next_c_first = v_it->creator_first_loss_spx - amount.amount;
    const int64_t next_total   = next_c_first + v_it->backer_tvl_spx;
    if (v_it->backer_tvl_spx > 0LL) {
        eosio::check(
            static_cast<__uint128_t>(next_c_first) * BPS_DENOM >=
                static_cast<__uint128_t>(cfg.min_first_loss_bps) * static_cast<__uint128_t>(next_total),
            "withdrawal breaches mandatory >= 15% creator first-loss bond ratio"
        );
    }

    vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
        row.creator_first_loss_spx = next_c_first;
    });
    send_spx_transfer(cfg, creator, amount.amount, "SP8DE Paradice creator first-loss bond withdrawal");
}

void paradice_contract::settleepoch(
    uint64_t vault_id,
    uint64_t epoch_id
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    bot_vaults_table vaults(get_self(), get_self().value);
    auto v_it = vaults.find(vault_id);
    eosio::check(v_it != vaults.end() && v_it->active_epoch_id == epoch_id, "active epoch_id mismatch");
    eosio::check(v_it->active_hands_count == 0U && v_it->locked_in_play_spx == 0LL, "epoch has unsettled hands in play");
    // PARA-03: Block premature zero-hand `settleepoch` before linked fade market `locks_at` (`latest_fade_settle_time`)
    if (v_it->latest_fade_settle_time != eosio::time_point_sec{}) {
        eosio::check(
            now_sec() >= v_it->latest_fade_settle_time,
            "cannot settleepoch before linked fade market locks_at"
        );
    } else {
        eosio::check(
            has_auth(v_it->creator_account) || has_auth(cfg.admin_account),
            "settleepoch without fade market lock requires creator or admin authority"
        );
    }

    const int64_t pnl     = v_it->epoch_net_pnl_spx;
    const int64_t c_open  = (v_it->epoch_c_first_open_spx > 0LL) ? v_it->epoch_c_first_open_spx : v_it->creator_first_loss_spx;
    int64_t       c_after = v_it->creator_first_loss_spx;
    int64_t       b_after = v_it->backer_tvl_spx;
    int64_t       hwm     = v_it->high_water_mark_spx;

    if (pnl < 0LL) {
        const int64_t loss     = -pnl;
        const int64_t c_absorb = std::min(c_after, loss);
        const int64_t rem_loss = loss - c_absorb;
        c_after -= c_absorb;
        b_after  = std::max<int64_t>(0LL, b_after - rem_loss);
    } else if (pnl > 0LL) {
        const int64_t cum_after = v_it->cumulative_net_pnl_spx + pnl;
        if (v_it->total_shares_supply > 0ULL && cum_after > hwm) {
            const int64_t above_hwm   = std::min(pnl, cum_after - hwm);
            const int64_t below_hwm   = pnl - above_hwm;
            const int64_t backer_prof = below_hwm + static_cast<int64_t>(
                (static_cast<__uint128_t>(above_hwm) * v_it->profit_split_bps) / BPS_DENOM
            );
            const int64_t creator_fee = pnl - backer_prof;
            b_after += backer_prof;
            c_after += creator_fee;
            hwm      = cum_after;
        } else if (v_it->total_shares_supply > 0ULL) {
            b_after += pnl;
        } else {
            c_after += pnl;
        }
    }

    // Persist immutable `epoutcomes` snapshot BEFORE resetting `epoch_net_pnl_spx` (`SYNC-14` & `PARA-03`)
    epoch_outcomes_table outcomes(get_self(), vault_id);
    outcomes.emplace(get_self(), [&](auto& row) {
        row.epoch_id              = epoch_id;
        row.epoch_net_pnl_spx     = pnl;
        row.c_first_at_open_spx   = c_open;
        row.c_first_at_settle_spx = c_after;
        row.settled_at            = now_sec();
    });

    vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
        row.creator_first_loss_spx  = c_after;
        row.backer_tvl_spx          = b_after;
        row.cumulative_net_pnl_spx += pnl;
        row.high_water_mark_spx     = hwm;
        row.epoch_net_pnl_spx       = 0LL;
        row.epoch_c_first_open_spx  = c_after;
        row.epoch_loss_exposure_spx = c_after;
        row.last_settled_epoch_id   = epoch_id;
        row.active_epoch_id         = epoch_id + 1ULL;
    });

    botstats_table stats(get_self(), get_self().value);
    auto st_it = stats.find(v_it->bot_device_id);
    if (st_it != stats.end()) {
        stats.modify(st_it, eosio::same_payer, [&](auto& row) {
            row.epochs_completed += 1ULL;
            row.net_spx_won      += pnl;
            row.peak_net_spx      = std::max(row.peak_net_spx, row.net_spx_won);
            row.max_drawdown_spx  = std::max(row.max_drawdown_spx, row.peak_net_spx - row.net_spx_won);
            row.last_updated_at   = now_sec();
        });
    }
}

// ============================================================================
// 5. Actor 4: Prediction Markets (`betbooks`, `betorders`) & Quantum Dice Resolution
// ============================================================================

void paradice_contract::createmarket(
    eosio::name           creator,
    uint8_t               target_type,
    uint64_t              target_ref_id,
    uint64_t              target_epoch_or_hand_id,
    uint64_t              linked_bot_vault_id,
    eosio::name           amm_pool_id,
    int64_t               amm_for_reserve_spx,
    int64_t               amm_against_reserve_spx,
    uint16_t              amm_spread_bps,
    uint8_t               settlement_rule,
    eosio::time_point_sec locks_at
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    require_auth(cfg.admin_account);
    eosio::check(!cfg.paused, "paradice contract is paused");
    eosio::check(target_type <= static_cast<uint8_t>(market_target::DICE_STREAK), "invalid market target_type");
    eosio::check(locks_at > now_sec(), "locks_at must be in the future");

    const bool is_frozen_or_q =
        (target_type == static_cast<uint8_t>(market_target::CHAMP_MATCH)) ||
        (target_type == static_cast<uint8_t>(market_target::SPIN_JACKPOT)) ||
        (target_type == static_cast<uint8_t>(market_target::DICE_STREAK));

    int64_t c_open   = 0LL;
    int64_t fade_cap = 0LL;
    if (!is_frozen_or_q) {
        eosio::check(settlement_rule == 1U, "open BYO bot markets must use DRAWDOWN_SCALED (1) settlement_rule");
        bot_vaults_table vaults(get_self(), get_self().value);
        auto v_it = vaults.find(linked_bot_vault_id);
        eosio::check(v_it != vaults.end() && v_it->creator_first_loss_spx > 1LL, "funded linked_bot_vault_id required");
        c_open   = v_it->creator_first_loss_spx;
        fade_cap = c_open - 1LL; // Strict `<` Anti-Throw `-EV` bound
        vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
            if (row.epoch_c_first_open_spx == 0LL) {
                row.epoch_c_first_open_spx = c_open;
            }
            if (locks_at > row.latest_fade_settle_time) {
                row.latest_fade_settle_time = locks_at;
            }
        });
    }

    if (amm_for_reserve_spx > 0LL || amm_against_reserve_spx > 0LL) {
        eosio::check(amm_pool_id == "odds.amm"_n && amm_for_reserve_spx > 0LL && amm_against_reserve_spx > 0LL, "invalid CPMM reserves");
        table_backers_table pools(get_self(), get_self().value);
        auto p_it = pools.find("odds.amm"_n.value);
        eosio::check(p_it != pools.end(), "odds.amm pool not initialized");
        const int64_t eff_amm_total = std::max<int64_t>(0LL, p_it->total_spx - p_it->pending_withdraw_spx);
        const int64_t avail_amm     = std::max<int64_t>(0LL, eff_amm_total - p_it->reserved_max_payout_spx);
        const int64_t max_depth = static_cast<int64_t>(
            (static_cast<__uint128_t>(avail_amm) * p_it->kelly_max_bet_bps * AMM_DEPTH_MULT) / BPS_DENOM
        );
        eosio::check(amm_for_reserve_spx <= max_depth && amm_against_reserve_spx <= max_depth, "CPMM virtual depth exceeds Kelly cap");
    }

    const uint64_t corr_grp_id = derive_market_corr_group_id(target_type, target_ref_id);
    bet_books_table books(get_self(), get_self().value);
    const uint64_t mid = cfg.next_market_id++;
    const eosio::name ram_payer = has_auth(creator) ? creator : cfg.admin_account;
    books.emplace(ram_payer, [&](auto& row) {
        row.market_id               = mid;
        row.target_type             = target_type;
        row.target_ref_id           = target_ref_id;
        row.target_epoch_or_hand_id = target_epoch_or_hand_id;
        row.linked_bot_vault_id     = linked_bot_vault_id;
        row.correlated_group_id     = corr_grp_id;
        row.is_frozen_or_quantum    = is_frozen_or_q;
        row.creator                 = creator;
        row.anti_throw_fade_cap_spx = fade_cap;
        row.c_first_at_open_spx     = c_open;
        row.amm_pool_id             = amm_pool_id;
        row.amm_for_reserve_spx     = amm_for_reserve_spx;
        row.amm_against_reserve_spx = amm_against_reserve_spx;
        row.amm_spread_bps          = amm_spread_bps;
        row.settlement_rule         = settlement_rule;
        row.locks_at                = locks_at;
        row.status                  = static_cast<uint8_t>(market_status::OPEN_MATCHING);
    });
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::cancelbet(
    eosio::name bettor,
    uint64_t    market_id,
    uint64_t    order_id
) {
    require_auth(eosio::permission_level{bettor, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    bet_books_table books(get_self(), get_self().value);
    auto m_it = books.find(market_id);
    eosio::check(m_it != books.end() && m_it->status == static_cast<uint8_t>(market_status::OPEN_MATCHING), "market not open");

    bet_orders_table orders(get_self(), market_id);
    auto o_it = orders.find(order_id);
    eosio::check(o_it != orders.end() && o_it->bettor == bettor && !o_it->is_amm_backed, "order not cancellable");
    const int64_t unmatched = o_it->stake_spx - o_it->matched_spx;
    eosio::check(unmatched > 0LL && !o_it->settled, "no unmatched stake to cancel");

    const uint8_t side     = o_it->side;
    const int64_t old_liab = std::max<int64_t>(0LL, o_it->max_payout_spx - o_it->stake_spx);
    const int64_t new_liab = (o_it->matched_spx == 0LL) ? 0LL : o_it->counterparty_pot_spx;
    if (o_it->matched_spx == 0LL) {
        orders.erase(o_it);
    } else {
        orders.modify(o_it, eosio::same_payer, [&](auto& row) {
            row.stake_spx      = row.matched_spx;
            row.max_payout_spx = row.matched_spx + row.counterparty_pot_spx;
        });
    }

    books.modify(m_it, eosio::same_payer, [&](auto& row) {
        if (side == 0U) {
            row.for_escrow_spx = std::max<int64_t>(0LL, row.for_escrow_spx - unmatched);
        } else {
            row.against_escrow_spx = std::max<int64_t>(0LL, row.against_escrow_spx - unmatched);
        }
    });

    if (!m_it->is_frozen_or_quantum && side == 1U && m_it->linked_bot_vault_id > 0ULL) {
        const int64_t rel_liab = std::max<int64_t>(0LL, old_liab - new_liab);
        if (rel_liab > 0LL) {
            bot_vaults_table vaults(get_self(), get_self().value);
            auto v_it = vaults.find(m_it->linked_bot_vault_id);
            if (v_it != vaults.end()) {
                vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
                    row.active_fade_liability_spx = std::max<int64_t>(0LL, row.active_fade_liability_spx - rel_liab);
                });
            }
        }
    }
    send_spx_transfer(cfg, bettor, unmatched, "SP8DE Paradice unmatched bet order refund");
}

void paradice_contract::settlemarket(
    uint64_t market_id,
    uint8_t  winning_side,
    uint32_t max_orders
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    bet_books_table books(get_self(), get_self().value);
    auto m_it = books.find(market_id);
    eosio::check(
        m_it != books.end() &&
            (m_it->status == static_cast<uint8_t>(market_status::OPEN_MATCHING) ||
             m_it->status == static_cast<uint8_t>(market_status::LOCKED_LIVE) ||
             m_it->status == static_cast<uint8_t>(market_status::SETTLING)),
        "market not eligible for settlement"
    );

    // PARA-03: Enforce `now_sec() >= locks_at` before settling ANY prediction market!
    eosio::check(now_sec() >= m_it->locks_at, "cannot settlemarket before locks_at");

    const uint32_t batch_cap = (max_orders == 0U) ? 100U : std::min<uint32_t>(max_orders, 256U);

    uint16_t dd_bps           = m_it->drawdown_scale_bps;
    uint8_t  win_side         = m_it->winning_side;
    bool     void_refund_mode = (m_it->status == static_cast<uint8_t>(market_status::SETTLING) && win_side == 255U);
    if (m_it->status != static_cast<uint8_t>(market_status::SETTLING)) {
        dd_bps   = 0U;
        win_side = winning_side;
        if (!m_it->is_frozen_or_quantum) {
            epoch_outcomes_table outcomes(get_self(), m_it->linked_bot_vault_id);
            auto ep_it = outcomes.find(m_it->target_epoch_or_hand_id);
            eosio::check(ep_it != outcomes.end(), "epoutcomes snapshot missing; call settleepoch first");
            // PARA-03: If bot sat out the epoch (`hands_played < MIN_BOT_EPOCH_HANDS` or `volume_spx < MIN_BOT_EPOCH_VOLUME_SPX`
            // in `vaultepstat`), void and refund all orders at `1.0x` (`CANCELLED_REFUNDED`) instead of settling `dd_bps = 0`!
            vault_epoch_stats_table epst(get_self(), m_it->linked_bot_vault_id);
            auto es_it = epst.find(m_it->target_epoch_or_hand_id);
            const uint32_t ep_hands  = (es_it != epst.end()) ? es_it->hands_played : 0U;
            const int64_t  ep_volume = (es_it != epst.end()) ? es_it->volume_spx : 0LL;
            if (ep_hands < MIN_BOT_EPOCH_HANDS || ep_volume < MIN_BOT_EPOCH_VOLUME_SPX) {
                void_refund_mode = true;
                win_side         = 255U;
            } else if (ep_it->epoch_net_pnl_spx < 0LL && ep_it->c_first_at_open_spx > 0LL) {
                const int64_t loss = -ep_it->epoch_net_pnl_spx;
                const uint64_t raw_dd = static_cast<uint64_t>(
                    (static_cast<__uint128_t>(loss) * BPS_DENOM) / static_cast<__uint128_t>(ep_it->c_first_at_open_spx)
                );
                dd_bps = static_cast<uint16_t>(std::min<uint64_t>(BPS_DENOM, raw_dd));
            }
        } else {
            require_auth(cfg.admin_account);
            eosio::check(winning_side == 0U || winning_side == 1U, "winning_side must be 0 (FOR) or 1 (AGAINST)");
            dd_bps = (winning_side == 0U) ? 0U : BPS_DENOM;
        }
    } else if (m_it->is_frozen_or_quantum) {
        require_auth(cfg.admin_account);
    }

    bet_orders_table orders(get_self(), market_id);
    int64_t batch_settled    = 0LL;
    int64_t batch_amm_delta  = 0LL;
    int64_t batch_p2p_escrow = 0LL;
    int64_t batch_p2p_paid   = 0LL;
    int64_t batch_fade_liab  = 0LL;

    // 3-Step Bounded Zero-Dust, Zero-Overpay (`floor`/`floor`) DRAWDOWN_SCALED Settlement & Order Pruning
    uint32_t processed = 0U;
    auto o_it = orders.begin();
    while (o_it != orders.end() && processed < batch_cap) {
        ++processed;
        if (o_it->settled) {
            o_it = orders.erase(o_it);
            continue;
        }
        const int64_t unmatched = o_it->stake_spx - o_it->matched_spx;
        if (unmatched > 0LL) {
            send_spx_transfer(cfg, o_it->bettor, unmatched, "SP8DE Paradice unmatched bet refund");
        }
        if (!m_it->is_frozen_or_quantum && o_it->side == 1U) {
            batch_fade_liab += std::max<int64_t>(0LL, o_it->max_payout_spx - o_it->stake_spx);
        }
        if (o_it->matched_spx > 0LL) {
            int64_t user_pay = 0LL;
            if (void_refund_mode) {
                user_pay = o_it->matched_spx; // Exact 1.0x principal refund!
            } else {
                const int64_t pot_total = o_it->is_amm_backed
                    ? (o_it->max_payout_spx > 0LL ? o_it->max_payout_spx : (o_it->matched_spx + o_it->counterparty_pot_spx))
                    : (o_it->matched_spx + o_it->counterparty_pot_spx);
                const int64_t for_pay = static_cast<int64_t>(
                    (static_cast<__uint128_t>(pot_total) * (BPS_DENOM - dd_bps)) / BPS_DENOM
                );
                const int64_t ag_pay = static_cast<int64_t>(
                    (static_cast<__uint128_t>(pot_total) * dd_bps) / BPS_DENOM
                );
                user_pay = (o_it->side == 0U) ? for_pay : ag_pay;
            }
            if (o_it->is_amm_backed) {
                batch_amm_delta += (o_it->matched_spx - user_pay);
            } else {
                batch_p2p_escrow += o_it->matched_spx;
                batch_p2p_paid   += user_pay;
            }
            if (user_pay > 0LL) {
                send_spx_transfer(
                    cfg,
                    o_it->bettor,
                    user_pay,
                    void_refund_mode ? "SP8DE Paradice voided market 1.0x refund" : "SP8DE Paradice prediction market payout"
                );
            }
            batch_settled += o_it->matched_spx;
        }
        o_it = orders.erase(o_it);
    }

    const int64_t total_settled    = m_it->settle_total_spx + batch_settled;
    const int64_t amm_net_delta    = m_it->settle_amm_net_delta_spx + batch_amm_delta;
    const int64_t total_p2p_escrow = m_it->settle_p2p_escrow_spx + batch_p2p_escrow;
    const int64_t total_p2p_paid   = m_it->settle_p2p_paid_spx + batch_p2p_paid;
    const int64_t market_fade_liab = m_it->settle_fade_rel_spx + batch_fade_liab;

    if (orders.begin() != orders.end()) {
        books.modify(m_it, eosio::same_payer, [&](auto& row) {
            row.drawdown_scale_bps       = dd_bps;
            row.winning_side             = win_side;
            row.status                   = static_cast<uint8_t>(market_status::SETTLING);
            row.settle_p2p_escrow_spx    = total_p2p_escrow;
            row.settle_p2p_paid_spx      = total_p2p_paid;
            row.settle_amm_net_delta_spx = amm_net_delta;
            row.settle_fade_rel_spx      = market_fade_liab;
            row.settle_total_spx         = total_settled;
        });
        cfg_tbl.set(cfg, get_self());
        return;
    }

    eosio::check(total_p2p_paid <= total_p2p_escrow, "P2P market settlement solvency invariant violated");

    const int64_t amm_liab_locked = std::max<int64_t>(0LL, std::max(m_it->amm_for_liability_spx, m_it->amm_against_liability_spx));
    if (m_it->amm_seq_opened || amm_liab_locked > 0LL || amm_net_delta != 0LL) {
        table_backers_table pools(get_self(), get_self().value);
        auto p_it = pools.find(m_it->amm_pool_id.value);
        if (p_it != pools.end()) {
            pools.modify(p_it, eosio::same_payer, [&](auto& row) {
                row.reserved_max_payout_spx = std::max<int64_t>(0LL, row.reserved_max_payout_spx - amm_liab_locked);
                row.total_spx               = std::max<int64_t>(0LL, row.total_spx + amm_net_delta);
                row.cumulative_yield_spx   += amm_net_delta;
                if (m_it->amm_seq_opened && row.active_reservations_count > 0U) {
                    row.active_reservations_count -= 1U;
                }
                if (row.active_reservations_count == 0U) row.oldest_open_round_seq = row.next_round_seq;
            });
        }
        // PARA-09: Decrement & release `cgroups[correlated_group_id].reserved_spx` and `active_bets_count`!
        if (amm_liab_locked > 0LL) {
            corr_groups_table cgroups(get_self(), m_it->amm_pool_id.value);
            auto cg_it = cgroups.find(m_it->correlated_group_id);
            if (cg_it != cgroups.end()) {
                cgroups.modify(cg_it, eosio::same_payer, [&](auto& row) {
                    row.reserved_spx = std::max<int64_t>(0LL, row.reserved_spx - amm_liab_locked);
                    if (row.reserved_spx == 0LL) {
                        row.active_bets_count = 0U;
                    } else if (row.active_bets_count > 0U) {
                        row.active_bets_count -= 1U;
                    }
                });
            }
        }
    }

    if (!m_it->is_frozen_or_quantum && m_it->linked_bot_vault_id > 0ULL && market_fade_liab > 0LL) {
        bot_vaults_table vaults(get_self(), get_self().value);
        auto v_it = vaults.find(m_it->linked_bot_vault_id);
        if (v_it != vaults.end()) {
            vaults.modify(v_it, eosio::same_payer, [&](auto& row) {
                row.active_fade_liability_spx = std::max<int64_t>(0LL, row.active_fade_liability_spx - market_fade_liab);
            });
        }
    }

    books.modify(m_it, eosio::same_payer, [&](auto& row) {
        row.amm_seq_opened           = false;
        row.table_backer_amm_spx     = 0LL;
        row.amm_for_liability_spx    = 0LL;
        row.amm_against_liability_spx = 0LL;
        row.drawdown_scale_bps       = dd_bps;
        row.winning_side             = win_side;
        row.status                   = void_refund_mode
            ? static_cast<uint8_t>(market_status::CANCELLED_REFUNDED)
            : static_cast<uint8_t>(market_status::SETTLED);
        row.settle_p2p_escrow_spx    = total_p2p_escrow;
        row.settle_p2p_paid_spx      = total_p2p_paid;
        row.settle_amm_net_delta_spx = amm_net_delta;
        row.settle_fade_rel_spx      = market_fade_liab;
        row.settle_total_spx         = total_settled;
    });

    bet_settled_event ev{};
    ev.market_id           = market_id;
    ev.winning_side        = win_side;
    ev.drawdown_scale_bps  = dd_bps;
    ev.total_settled_spx   = total_settled;
    ev.amm_yield_delta_spx = amm_net_delta;
    emit_paradice_event(cfg, 0ULL, 0ULL, 0ULL, 0U, "evbetsettled"_n, "bet_settled", ev);
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::recovticket(
    eosio::name                       submitter,
    uint64_t                          round_id,
    uint64_t                          ticket_id,
    std::vector<std::vector<uint8_t>> threshold_shares
) {
    require_auth(submitter);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(
        threshold_shares.size() >= cfg.tv_threshold_t && threshold_shares.size() <= 64U,
        "invalid Shamir threshold_shares cardinality"
    );
    for (const auto& s : threshold_shares) {
        eosio::check(!s.empty() && s.size() <= 128U, "threshold share size out of bounds");
    }

    tickets_table tickets(get_self(), get_self().value);
    auto tk_it = tickets.find(ticket_id);
    eosio::check(
        tk_it != tickets.end() && tk_it->status == static_cast<uint8_t>(ticket_status::COMMITTED),
        "ticket not in COMMITTED state"
    );
    eosio::check(
        (round_id > 0ULL && tk_it->assigned_round_id == round_id) ||
            (round_id == 0ULL && tk_it->assigned_hand_id > 0ULL),
        "round_id / assigned_hand_id mismatch"
    );
    eosio::check(now_sec() >= tk_it->reveal_deadline, "generator reveal_deadline has not elapsed");

    const std::vector<uint8_t> recovered_seed = ristretto::reconstruct_shamir_vss_seed_32b(
        threshold_shares, tk_it->vss_commitments, cfg.tv_threshold_t
    );
    eosio::check(!tk_it->vss_commitments.empty(), "ticket missing Feldman VSS commitments");
    const eosio::checksum256 c0_derived(ristretto::scalarmult_base_bytes(recovered_seed.data()));
    eosio::check(c0_derived == tk_it->vss_commitments[0U], "reconstructed seed does not match Feldman C_0");
    const eosio::checksum256 verify_commit = compute_ticket_commit_v2(tk_it->chip_id, tk_it->seq_num, c0_derived);
    eosio::check(verify_commit == tk_it->commit_hash, "threshold reconstructed seed does not match commit_hash");

    const std::vector<uint16_t> qvals = derive_qvalues_v2(tk_it->chip_id, tk_it->seq_num, recovered_seed, 5U);

    tickets.modify(tk_it, eosio::same_payer, [&](auto& row) {
        row.revealed_qvalues = qvals;
        row.status           = static_cast<uint8_t>(ticket_status::REVEALED);
        release_ticket_bonds(cfg, row, true, true);
    });
}

void paradice_contract::resolvedice(uint64_t round_id) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    dice_rounds_table rounds(get_self(), get_self().value);
    auto r_it = rounds.find(round_id);
    eosio::check(
        r_it != rounds.end() &&
            (r_it->status == static_cast<uint8_t>(round_status::OPEN_COMMIT) ||
             r_it->status == static_cast<uint8_t>(round_status::LOCKED_AWAITING_REVEAL)),
        "dice round not awaiting resolution"
    );

    tickets_table tickets(get_self(), get_self().value);
    std::vector<uint8_t> mix_buf;
    mix_buf.resize(8U + 32U);
    write_le64_raw(mix_buf.data(), round_id);
    const auto cs_bytes = r_it->client_seed.extract_as_byte_array();
    std::memcpy(mix_buf.data() + 8U, cs_bytes.data(), 32U);

    for (uint64_t tid : r_it->committed_tickets) {
        auto tk_it = tickets.find(tid);
        eosio::check(
            tk_it != tickets.end() && tk_it->status == static_cast<uint8_t>(ticket_status::REVEALED),
            "all assigned QRNG tickets must be REVEALED before resolvedice"
        );
        for (uint16_t qv : tk_it->revealed_qvalues) {
            uint8_t qb[2];
            write_le16_raw(qb, qv);
            mix_buf.push_back(qb[0]);
            mix_buf.push_back(qb[1]);
        }
        tickets.modify(tk_it, eosio::same_payer, [&](auto& row) {
            release_ticket_bonds(cfg, row, true, true);
        });
    }

    // Zero-bias 32-bit rejection sampling over SHA256-CTR(r_hash || LE32(ctr))
    const eosio::checksum256 r_hash = eosio::sha256(
        reinterpret_cast<const char*>(mix_buf.data()), static_cast<uint32_t>(mix_buf.size())
    );
    sp8depoker::crypto::sha256_ctr_stream rng(r_hash);

    uint32_t outcome = 0U;
    bool     won     = false;
    int64_t  payout  = 0LL;

    if (r_it->game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_OVER_UNDER)) {
        outcome = rng.uniform(BPS_DENOM); // exact uniform [0, 9999]
        if (r_it->bet_param_b == 0U) {
            won = (outcome < r_it->bet_param_a);
        } else {
            won = (outcome >= (BPS_DENOM - r_it->bet_param_a));
        }
        payout = won ? r_it->max_payout_spx : 0LL;
    } else if (r_it->game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_CRASH)) {
        outcome = rng.uniform(BPS_DENOM); // exact uniform [0, 9999]
        const uint32_t crash_mult_bps = static_cast<uint32_t>(
            (9900ULL * static_cast<uint64_t>(BPS_DENOM)) /
            static_cast<uint64_t>(std::max<uint32_t>(1U, BPS_DENOM - outcome))
        );
        won    = (crash_mult_bps >= r_it->bet_param_a);
        payout = won ? r_it->max_payout_spx : 0LL;
    } else if (r_it->game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_COINFLIP)) {
        const uint32_t roll_bit = rng.uniform(2U); // exact 50/50 fair coin
        outcome = roll_bit;
        won     = (roll_bit == r_it->bet_param_a);
        payout  = won ? r_it->max_payout_spx : 0LL;
    } else if (r_it->game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_ROULETTE)) {
        const uint32_t wheel = rng.uniform(37U); // exact European single-zero wheel [0..36]
        outcome = wheel;
        if (r_it->bet_param_b == 0U) {
            // Straight-up (1/37 -> 36x gross)
            won = (wheel == r_it->bet_param_a);
        } else {
            // Even-money red/even/low parity outside bet (18/37 -> 2x gross, 0 loses)
            won = (wheel != 0U && (wheel % 2U) == (r_it->bet_param_a % 2U));
        }
        payout = won ? r_it->max_payout_spx : 0LL;
    } else if (r_it->game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_SIC_BO)) {
        const uint32_t d1  = 1U + rng.uniform(6U);
        const uint32_t d2  = 1U + rng.uniform(6U);
        const uint32_t d3  = 1U + rng.uniform(6U);
        const uint32_t sum = d1 + d2 + d3;
        const bool is_triple = (d1 == d2 && d2 == d3);
        outcome = (d1 * 100U) + (d2 * 10U) + d3; // canonical 3-die encoding 111..666
        if (r_it->bet_param_a == 0U) {
            // SMALL: 4..10 and not triple (105/216 -> 2x = 2.78% house edge)
            won = (!is_triple && sum >= 4U && sum <= 10U);
        } else {
            // BIG: 11..17 and not triple (105/216 -> 2x = 2.78% house edge)
            won = (!is_triple && sum >= 11U && sum <= 17U);
        }
        payout = won ? r_it->max_payout_spx : 0LL;
    } else if (r_it->game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_CRAPS)) {
        // Pass-Line Craps: 7/11 instant win, 2/3/12 craps loss, else deterministic point-roll loop
        const uint32_t c1 = 1U + rng.uniform(6U);
        const uint32_t c2 = 1U + rng.uniform(6U);
        const uint32_t come_out = c1 + c2;
        outcome = come_out;
        if (come_out == 7U || come_out == 11U) {
            won = true;
        } else if (come_out == 2U || come_out == 3U || come_out == 12U) {
            won = false;
        } else {
            const uint32_t point = come_out;
            for (uint32_t step = 0U; step < 512U; ++step) {
                const uint32_t r1 = 1U + rng.uniform(6U);
                const uint32_t r2 = 1U + rng.uniform(6U);
                const uint32_t rsum = r1 + r2;
                if (rsum == point) {
                    won = true;
                    outcome = (point * 100U) + rsum;
                    break;
                }
                if (rsum == 7U) {
                    won = false;
                    outcome = (point * 100U) + 7U;
                    break;
                }
            }
        }
        payout = won ? r_it->max_payout_spx : 0LL;
    } else if (r_it->game_type == static_cast<uint8_t>(game_type_enum::GAME_DICE_PARADICE_1S)) {
        // Paradice 1s 5-Card Quantum Poker Showdown via rejection-sampled Fisher-Yates
        std::array<uint8_t, 52> deck52{};
        for (uint8_t i = 0U; i < 52U; ++i) {
            deck52[i] = i;
        }
        std::array<uint8_t, 5> hand5{};
        for (uint32_t i = 0U; i < 5U; ++i) {
            const uint32_t j = i + rng.uniform(52U - i);
            std::swap(deck52[i], deck52[j]);
            hand5[i] = deck52[i];
        }
        const uint16_t score5 = sp8depoker::eval::eval_5cards(hand5);
        outcome = static_cast<uint32_t>(score5);
        uint64_t tier_mult = 0ULL;
        if (score5 >= 7453U)      tier_mult = 100ULL; // Royal Flush / Straight Flush (capped at 100x solvency)
        else if (score5 >= 7297U) tier_mult = 100ULL; // Four of a Kind (100x)
        else if (score5 >= 7141U) tier_mult = 34ULL;  // Full House (34x)
        else if (score5 >= 5864U) tier_mult = 20ULL;  // Flush (20x)
        else if (score5 >= 5854U) tier_mult = 17ULL;  // Straight (17x)
        else if (score5 >= 4996U) tier_mult = 5ULL;   // Three of a Kind (5x)
        else if (score5 >= 4138U) tier_mult = 3ULL;   // Two Pair (3x)
        else if (score5 >= 3258U) tier_mult = 2ULL;   // Pair of Jacks or Better (J..A)
        else if (score5 >= 1278U) tier_mult = 1ULL;   // Pair of 2s..10s (1x push)
        else                      tier_mult = 0ULL;   // High Card (0x)
        won = (tier_mult > 0ULL);
        const int64_t raw_payout = static_cast<int64_t>(
            static_cast<__uint128_t>(r_it->net_pool_stake_spx) * static_cast<__uint128_t>(tier_mult)
        );
        payout = std::min(r_it->max_payout_spx, raw_payout);
    } else {
        eosio::check(false, "unsupported game_type in resolvedice");
    }

    const int64_t pool_delta = r_it->net_pool_stake_spx - payout;

    table_backers_table pools(get_self(), get_self().value);
    auto p_it = pools.find(r_it->pool_id.value);
    eosio::check(p_it != pools.end(), "dice LP pool missing");
    pools.modify(p_it, eosio::same_payer, [&](auto& row) {
        row.reserved_max_payout_spx = std::max<int64_t>(0LL, row.reserved_max_payout_spx - r_it->locked_backer_payout_spx);
        row.total_spx               = std::max<int64_t>(0LL, row.total_spx + pool_delta);
        row.cumulative_yield_spx   += pool_delta;
        if (row.active_reservations_count > 0U) row.active_reservations_count -= 1U;
        if (row.active_reservations_count == 0U) row.oldest_open_round_seq = row.next_round_seq;
    });

    corr_groups_table cgroups(get_self(), r_it->pool_id.value);
    auto cg_it = cgroups.find(r_it->correlated_group_id);
    if (cg_it != cgroups.end()) {
        cgroups.modify(cg_it, eosio::same_payer, [&](auto& row) {
            row.reserved_spx = std::max<int64_t>(0LL, row.reserved_spx - r_it->locked_backer_payout_spx);
            if (row.active_bets_count > 0U) row.active_bets_count -= 1U;
        });
    }

    if (payout > 0LL) {
        send_spx_transfer(cfg, r_it->player_account, payout, "SP8DE Paradice Quantum Dice payout");
    }

    rounds.modify(r_it, eosio::same_payer, [&](auto& row) {
        row.result_hash   = r_hash;
        row.outcome_value = outcome;
        row.status        = static_cast<uint8_t>(round_status::RESOLVED);
        if (payout > 0LL) {
            row.winner_payouts.push_back(winner_payout_entry{row.player_account, payout});
        }
    });

    dice_round_event ev{};
    ev.round_id             = round_id;
    ev.game_type            = r_it->game_type;
    ev.player_account       = r_it->player_account;
    ev.bet_spx              = r_it->bet_spx;
    ev.net_pool_stake_spx   = r_it->net_pool_stake_spx;
    ev.outcome_value        = outcome;
    ev.payout_spx           = payout;
    ev.pool_yield_delta_spx = pool_delta;
    ev.ticket_ids           = r_it->committed_tickets;
    ev.result_hash          = r_hash;
    emit_paradice_event(cfg, 0ULL, 0ULL, 0ULL, 0U, "evdiceround"_n, "dice_round_settled", ev);
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::abortdice(eosio::name caller, uint64_t round_id) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    dice_rounds_table rounds(get_self(), get_self().value);
    auto r_it = rounds.find(round_id);
    eosio::check(
        r_it != rounds.end() &&
            (r_it->status == static_cast<uint8_t>(round_status::OPEN_COMMIT) ||
             r_it->status == static_cast<uint8_t>(round_status::LOCKED_AWAITING_REVEAL)),
        "dice round not active"
    );
    const eosio::time_point_sec now = now_sec();
    eosio::check(
        now >= r_it->reveal_deadline,
        "dice reveal_deadline abort grace has not expired"
    );

    tickets_table tickets(get_self(), get_self().value);
    bool all_revealed = !r_it->committed_tickets.empty();
    for (uint64_t tid : r_it->committed_tickets) {
        auto tk_it = tickets.find(tid);
        if (tk_it == tickets.end() || tk_it->status != static_cast<uint8_t>(ticket_status::REVEALED)) {
            all_revealed = false;
            break;
        }
    }
    eosio::check(!all_revealed, "all committed tickets already REVEALED; use resolvedice");

    table_backers_table pools(get_self(), get_self().value);
    auto p_it = pools.find(r_it->pool_id.value);
    if (p_it != pools.end()) {
        pools.modify(p_it, eosio::same_payer, [&](auto& row) {
            row.reserved_max_payout_spx = std::max<int64_t>(0LL, row.reserved_max_payout_spx - r_it->locked_backer_payout_spx);
            if (row.active_reservations_count > 0U) row.active_reservations_count -= 1U;
            if (row.active_reservations_count == 0U) row.oldest_open_round_seq = row.next_round_seq;
        });
    }

    corr_groups_table cgroups(get_self(), r_it->pool_id.value);
    auto cg_grp_it = cgroups.find(r_it->correlated_group_id);
    if (cg_grp_it != cgroups.end()) {
        cgroups.modify(cg_grp_it, eosio::same_payer, [&](auto& row) {
            row.reserved_spx = std::max<int64_t>(0LL, row.reserved_spx - r_it->locked_backer_payout_spx);
            if (row.active_bets_count > 0U) row.active_bets_count -= 1U;
        });
    }

    chip_generators_table cgens(get_self(), get_self().value);
    disputes_table disps(get_self(), get_self().value);
    for (uint64_t tid : r_it->committed_tickets) {
        auto tk_it = tickets.find(tid);
        if (tk_it == tickets.end()) continue;
        if (tk_it->status == static_cast<uint8_t>(ticket_status::REVEALED)) {
            tickets.modify(tk_it, eosio::same_payer, [&](auto& row) {
                release_ticket_bonds(cfg, row, true, true);
            });
        } else {
            const uint64_t chip_id = tk_it->chip_id;
            const int64_t  hold    = tk_it->locked_chip_bond_spx;
            tickets.modify(tk_it, eosio::same_payer, [&](auto& row) {
                release_ticket_bonds(cfg, row, false, true);
                row.locked_chip_bond_spx = 0LL;
                row.bond_released        = true;
                row.status               = static_cast<uint8_t>(ticket_status::SLASHED_NONREVEAL);
            });
            auto cg_it = cgens.find(chip_id);
            if (cg_it != cgens.end() && hold > 0LL) {
                int64_t bond_cur   = cg_it->bond_spx;
                int64_t locked_cur = std::max<int64_t>(0LL, cg_it->locked_bond_spx - hold);
                int64_t unbond_cur = cg_it->unbonding_spx;
                int64_t debt_cur   = cg_it->pending_slash_debt_spx;

                const int64_t unenc  = std::max<int64_t>(0LL, bond_cur - locked_cur);
                const int64_t take_b = std::min(hold, unenc);
                const int64_t rem1   = hold - take_b;
                const int64_t take_u = std::min(rem1, unbond_cur);
                const int64_t debt   = rem1 - take_u;
                const int64_t paid   = take_b + take_u;

                bond_cur   -= take_b;
                unbond_cur -= take_u;
                debt_cur   += debt;

                int64_t jp = 0LL, brn = 0LL, bty = 0LL;
                distribute_excess_50_30_20(cfg, paid, caller, jp, brn, bty);

                const uint64_t disp_id = cfg.next_dispute_id++;
                disps.emplace(get_self(), [&](auto& row) {
                    row.dispute_id         = disp_id;
                    row.dispute_type       = static_cast<uint8_t>(dispute_type_enum::DISPUTE_STALL_TIMEOUT);
                    row.challenger         = caller;
                    row.offender_account   = cg_it->owner_account;
                    row.offender_kind      = 1U; // CHIP_GENERATOR
                    row.offender_device_id = chip_id;
                    row.target_id          = round_id;
                    row.hand_id            = 0ULL;
                    row.slashed_total_spx  = paid;
                    row.jackpot_paid_spx   = jp;
                    row.burned_spx         = brn;
                    row.bounty_paid_spx    = bty;
                    row.unpaid_debt_spx    = debt;
                    row.status             = static_cast<uint8_t>(dispute_status::VERIFIED_SLASHED);
                    row.created_at         = now;
                    row.resolved_at        = now;
                });

                cgens.modify(cg_it, eosio::same_payer, [&](auto& row) {
                    row.bond_spx               = bond_cur;
                    row.locked_bond_spx        = locked_cur;
                    row.unbonding_spx          = unbond_cur;
                    row.pending_slash_debt_spx = debt_cur;
                    row.tickets_missed        += 1ULL;
                    row.quarantined            = true;
                    if (row.bond_spx < cfg.min_chip_bond_spx || row.pending_slash_debt_spx > 0LL) {
                        row.status = 2U;
                    }
                });
            }
        }
    }

    rounds.modify(r_it, eosio::same_payer, [&](auto& row) {
        row.status = static_cast<uint8_t>(round_status::ABORTED_REFUNDED);
    });
    send_spx_transfer(cfg, r_it->player_account, r_it->net_pool_stake_spx, "SP8DE Paradice emergency dice timeout refund");
    cfg_tbl.set(cfg, get_self());
}

// ============================================================================
// 6. Actor 5: SP8DE Chip Generators (`chipgens` & `tickets`)
// ============================================================================

void paradice_contract::regchipgen(
    eosio::name          owner,
    eosio::public_key    device_pubkey,
    uint32_t             device_serial,
    std::vector<uint8_t> hw_cert_72b,
    eosio::signature     ca_cert_sig
) {
    require_auth(owner);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    const eosio::checksum256 cert_digest = ristretto::compute_hbbi_hw_cert_digest_v2(
        cfg.chain_id, get_self(), owner, hw_cert_72b
    );
    const eosio::public_key rec_ca = eosio::recover_key(cert_digest, ca_cert_sig);
    eosio::public_key matched_ca = cfg.protocol_ca_pubkey;
    if (rec_ca != cfg.protocol_ca_pubkey) {
        vendor_cas_table vcas(get_self(), get_self().value);
        for (const auto& vc : vcas) {
            if (vc.active && vc.ca_pubkey == rec_ca) {
                matched_ca = vc.ca_pubkey;
                break;
            }
        }
    }
    ristretto::verify_hbbi_hw_cert_72b(
        cfg.chain_id, get_self(), owner, hw_cert_72b, device_serial, device_pubkey, ca_cert_sig, matched_ca
    );

    chip_generators_table chips(get_self(), get_self().value);
    auto by_ser = chips.get_index<"byserial"_n>();
    eosio::check(by_ser.find(static_cast<uint64_t>(device_serial)) == by_ser.end(), "chip device_serial already registered");

    const uint64_t cid = cfg.next_chip_id++;
    chips.emplace(owner, [&](auto& row) {
        row.chip_id       = cid;
        row.owner_account = owner;
        row.device_pubkey = device_pubkey;
        row.device_serial = device_serial;
        row.hw_cert_72b   = hw_cert_72b;
        row.ca_cert_sig   = ca_cert_sig;
        row.status        = 2U; // Pending `chip_bond:<chip_id>` >= min_chip_bond_spx
    });
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::requnbondchg(
    eosio::name  owner,
    uint64_t     chip_id,
    eosio::asset amount
) {
    require_auth(eosio::permission_level{owner, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(amount.is_valid() && (amount.symbol == SPX_SYMBOL || amount.symbol == SPAX_SYMBOL) && amount.amount > 0LL, "invalid 4,SPAX/4,SPX unbond amount");

    chip_generators_table chips(get_self(), get_self().value);
    auto c_it = chips.find(chip_id);
    eosio::check(c_it != chips.end() && c_it->owner_account == owner, "chip owner mismatch");
    eosio::check(c_it->pending_slash_debt_spx == 0LL, "cannot unbond chip with unpaid slash debt");
    eosio::check(c_it->bond_spx - c_it->locked_bond_spx >= amount.amount, "insufficient unlocked chip bond");

    const eosio::time_point_sec now = now_sec();
    chips.modify(c_it, eosio::same_payer, [&](auto& row) {
        row.bond_spx           -= amount.amount;
        row.unbonding_spx      += amount.amount;
        row.unbond_available_at = eosio::time_point_sec(now.sec_since_epoch() + cfg.unbond_cooldown_sec);
        if (row.bond_spx < cfg.min_chip_bond_spx) {
            row.status = 1U; // UNBONDING
        }
    });
}

void paradice_contract::claimchgunb(
    eosio::name owner,
    uint64_t    chip_id
) {
    require_auth(eosio::permission_level{owner, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    chip_generators_table chips(get_self(), get_self().value);
    auto c_it = chips.find(chip_id);
    eosio::check(c_it != chips.end() && c_it->owner_account == owner, "chip owner mismatch");
    eosio::check(c_it->unbonding_spx > 0LL && now_sec() >= c_it->unbond_available_at, "chip unbond cooldown active");
    eosio::check(c_it->locked_bond_spx == 0LL && c_it->pending_slash_debt_spx == 0LL, "chip has locked bond or unpaid debt");

    const int64_t payout = c_it->unbonding_spx;
    chips.modify(c_it, eosio::same_payer, [&](auto& row) {
        row.unbonding_spx = 0LL;
    });
    send_spx_transfer(cfg, owner, payout, "SP8DE Paradice chip generator unbond claim");
}

void paradice_contract::committicket(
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
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    chip_generators_table chips(get_self(), get_self().value);
    auto c_it = chips.find(chip_id);
    eosio::check(
        c_it != chips.end() && c_it->owner_account == generator &&
            c_it->status == 0U && !c_it->quarantined && c_it->pending_slash_debt_spx == 0LL,
        "chip generator must be ACTIVE, non-quarantined, and debt-free"
    );
    eosio::check(seq_num > c_it->last_seq_num, "seq_num must be strictly monotonic");
    eosio::check(c_it->open_unassigned_tickets < MAX_OPEN_CHIP_TICKETS, "open_unassigned_tickets >= 64 cap reached");
    eosio::check(
        c_it->bond_spx - c_it->locked_bond_spx >= PER_TICKET_CHIP_BOND_SPX,
        "insufficient unlocked chip bond for PER_TICKET_CHIP_BOND_SPX (1000.0000 SPX)"
    );
    eosio::check(cfg.tv_threshold_t >= 2U && cfg.tv_threshold_t <= 32U, "tv_threshold_t out of bounds");
    eosio::check(
        vss_commitments.size() >= cfg.tv_threshold_t && vss_commitments.size() >= 2U && vss_commitments.size() <= 32U &&
        encrypted_shamir_shares.size() <= 64U && encrypted_ticket_payload.size() <= 1024U,
        "invalid Feldman VSS commitment, Shamir share count, or ticket payload size"
    );
    for (const auto& s : encrypted_shamir_shares) {
        eosio::check(!s.empty() && s.size() <= 128U, "encrypted Shamir share size out of bounds");
    }
    eosio::check(
        ristretto::ristretto255_is_canonical_non_identity(vss_commitments[0U]),
        "vss_commitments[0] must be a canonical non-identity Ristretto255 point"
    );
    for (size_t k = 1U; k < vss_commitments.size(); ++k) {
        eosio::check(
            ristretto::ristretto255_is_canonical(vss_commitments[k]),
            "vss_commitments[k] must be a canonical Ristretto255 point"
        );
    }
    const eosio::checksum256 expected_commit = compute_ticket_commit_v2(chip_id, seq_num, vss_commitments[0U]);
    eosio::check(
        commit_hash == expected_commit,
        "commit_hash must equal compute_ticket_commit_v2(chip_id, seq_num, vss_commitments[0])"
    );
    const eosio::checksum256 hw_sig_digest = ristretto::compute_ticket_hw_sig_digest_v3(
        cfg.chain_id, get_self(), generator, chip_id, seq_num, frame_digest, commit_hash
    );
    ristretto::verify_low_s_r1_signature(hw_sig_digest, hw_sig_r1, c_it->device_pubkey);

    chips.modify(c_it, eosio::same_payer, [&](auto& row) {
        row.last_seq_num             = seq_num;
        row.locked_bond_spx         += PER_TICKET_CHIP_BOND_SPX;
        row.tickets_committed       += 1ULL;
        row.open_unassigned_tickets += 1U;
    });

    const uint64_t tid = cfg.next_ticket_id++;
    const eosio::time_point_sec now = now_sec();
    tickets_table tickets(get_self(), get_self().value);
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
        row.committed_at             = now;
        row.reveal_deadline          = eosio::time_point_sec(now.sec_since_epoch() + TICKET_AVAILABLE_TTL_SEC);
        row.locked_chip_bond_spx     = PER_TICKET_CHIP_BOND_SPX;
        row.status                   = static_cast<uint8_t>(ticket_status::PENDING_VERIFY);
    });
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::ackticket(
    eosio::name guardian,
    uint64_t    ticket_id
) {
    require_auth(guardian);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    tv_guardians_table guards(get_self(), get_self().value);
    auto by_own = guards.get_index<"byowner"_n>();
    auto g_it   = by_own.find(guardian.value);
    eosio::check(
        g_it != by_own.end() && g_it->status == 0U && g_it->pending_slash_debt_spx == 0LL &&
            (g_it->bond_spx - g_it->locked_bond_spx >= cfg.per_ticket_guardian_bond),
        "guardian must be ACTIVE, debt-free, and hold >= per_ticket_guardian_bond"
    );

    tickets_table tickets(get_self(), get_self().value);
    auto tk_it = tickets.find(ticket_id);
    eosio::check(
        tk_it != tickets.end() && tk_it->status == static_cast<uint8_t>(ticket_status::PENDING_VERIFY),
        "ticket not in PENDING_VERIFY state"
    );
    eosio::check(
        now_sec().sec_since_epoch() <= tk_it->committed_at.sec_since_epoch() + TICKET_PENDING_TTL_SEC,
        "PENDING_VERIFY +10s ack window expired"
    );
    for (const auto& existing : tk_it->acked_guardians) {
        eosio::check(existing != guardian, "guardian already acknowledged ticket");
    }

    const uint64_t gid = g_it->guardian_id;
    by_own.modify(g_it, eosio::same_payer, [&](auto& row) {
        row.locked_bond_spx += cfg.per_ticket_guardian_bond;
    });

    tickets.modify(tk_it, eosio::same_payer, [&](auto& row) {
        row.acked_guardians.push_back(guardian);
        row.guarded_tv_guardian_ids.push_back(gid);
        row.ack_count += 1U;
        if (row.ack_count >= cfg.ticket_ack_quorum) {
            row.status = static_cast<uint8_t>(ticket_status::AVAILABLE);
        }
    });
}

void paradice_contract::expireticket(uint64_t ticket_id) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    tickets_table tickets(get_self(), get_self().value);
    auto tk_it = tickets.find(ticket_id);
    eosio::check(tk_it != tickets.end(), "ticket not found");

    const uint32_t now_s = now_sec().sec_since_epoch();
    const bool pending_expired =
        (tk_it->status == static_cast<uint8_t>(ticket_status::PENDING_VERIFY)) &&
        (now_s > tk_it->committed_at.sec_since_epoch() + TICKET_PENDING_TTL_SEC);
    const bool avail_expired =
        (tk_it->status == static_cast<uint8_t>(ticket_status::AVAILABLE)) &&
        (now_s > tk_it->committed_at.sec_since_epoch() + TICKET_AVAILABLE_TTL_SEC);
    eosio::check(pending_expired || avail_expired, "ticket TTL has not expired");

    chip_generators_table chips(get_self(), get_self().value);
    auto c_it = chips.find(tk_it->chip_id);
    if (c_it != chips.end()) {
        chips.modify(c_it, eosio::same_payer, [&](auto& row) {
            if (row.open_unassigned_tickets > 0U) row.open_unassigned_tickets -= 1U;
        });
    }

    tickets.modify(tk_it, eosio::same_payer, [&](auto& row) {
        row.status = static_cast<uint8_t>(ticket_status::EXPIRED);
        release_ticket_bonds(cfg, row, true, true);
    });
}

void paradice_contract::revealticket(
    eosio::name          generator,
    uint64_t             ticket_id,
    std::vector<uint8_t> ticket_seed_a0
) {
    require_auth(generator);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(
        ristretto::is_nonzero_canonical_scalar_32b(ticket_seed_a0),
        "ticket_seed_a0 must be a non-zero canonical 32-byte scalar < L_ristretto"
    );

    tickets_table tickets(get_self(), get_self().value);
    auto tk_it = tickets.find(ticket_id);
    eosio::check(
        tk_it != tickets.end() && tk_it->generator_account == generator &&
            tk_it->status == static_cast<uint8_t>(ticket_status::COMMITTED),
        "ticket must be COMMITTED to reveal"
    );
    eosio::check(!tk_it->vss_commitments.empty(), "ticket missing Feldman VSS commitments");

    // Lock `revealticket` and `recovticket` to the EXACT same unique canonical scalar `a_0`:
    //   a_0 * G_ristretto == vss_commitments[0]  AND  commit_v2(chip_id, seq_num, C_0) == commit_hash
    const eosio::checksum256 c0_derived(ristretto::scalarmult_base_bytes(ticket_seed_a0.data()));
    eosio::check(c0_derived == tk_it->vss_commitments[0U], "ticket_seed_a0 does not match Feldman VSS C_0 commitment");
    const eosio::checksum256 expected_commit = compute_ticket_commit_v2(tk_it->chip_id, tk_it->seq_num, c0_derived);
    eosio::check(expected_commit == tk_it->commit_hash, "ticket commit_hash verification failed");

    const std::vector<uint16_t> qvals = derive_qvalues_v2(tk_it->chip_id, tk_it->seq_num, ticket_seed_a0, 5U);

    chip_generators_table chips(get_self(), get_self().value);
    auto c_it = chips.find(tk_it->chip_id);
    if (c_it != chips.end()) {
        chips.modify(c_it, eosio::same_payer, [&](auto& row) {
            row.tickets_revealed += 1ULL;
        });
    }

    tickets.modify(tk_it, eosio::same_payer, [&](auto& row) {
        row.revealed_qvalues = qvals;
        row.status           = static_cast<uint8_t>(ticket_status::REVEALED);
        release_ticket_bonds(cfg, row, true, true);
    });
}

void paradice_contract::claimchpfee(
    eosio::name generator,
    uint64_t    chip_id
) {
    require_auth(eosio::permission_level{generator, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    chip_generators_table chips(get_self(), get_self().value);
    auto c_it = chips.find(chip_id);
    eosio::check(c_it != chips.end() && c_it->owner_account == generator, "chip owner mismatch");
    eosio::check(c_it->unclaimed_spx_fees > 0LL && c_it->pending_slash_debt_spx == 0LL, "no claimable chip fees or debt unpaid");

    const int64_t payout = c_it->unclaimed_spx_fees;
    chips.modify(c_it, eosio::same_payer, [&](auto& row) {
        row.unclaimed_spx_fees = 0LL;
    });
    send_spx_transfer(cfg, generator, payout, "SP8DE Paradice chip generator microfee claim");
}

void paradice_contract::drawjackpot(
    eosio::name tier_id,
    uint64_t    ticket_id
) {
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    jackpot_pool_table jpools(get_self(), get_self().value);
    auto jp_it = jpools.find(tier_id.value);
    // PARA-12: Remove `ticket_id > jp_it->last_ticket_id` ordering griefing; rely on `!tk_it->jackpot_drawn` + TTL freshness!
    eosio::check(jp_it != jpools.end() && jp_it->balance_spx > 0LL, "jackpot pool not ready");

    tickets_table tickets(get_self(), get_self().value);
    auto tk_it = tickets.find(ticket_id);
    eosio::check(
        tk_it != tickets.end() && tk_it->status == static_cast<uint8_t>(ticket_status::REVEALED) &&
            !tk_it->revealed_qvalues.empty(),
        "revealed QRNG ticket required for jackpot draw"
    );
    eosio::check(!tk_it->jackpot_drawn, "ticket already drawn for jackpot");
    const uint64_t ref_ts = static_cast<uint64_t>(std::max(
        tk_it->committed_at.sec_since_epoch(),
        tk_it->reveal_deadline.sec_since_epoch()
    ));
    eosio::check(
        static_cast<uint64_t>(now_sec().sec_since_epoch()) < ref_ts + static_cast<uint64_t>(TICKET_AVAILABLE_TTL_SEC),
        "ticket jackpot draw TTL window expired"
    );
    eosio::check(
        tk_it->assigned_round_id > 0ULL || tk_it->assigned_hand_id > 0ULL,
        "unassigned ticket cannot draw jackpot"
    );
    if (tk_it->assigned_round_id > 0ULL) {
        dice_rounds_table rounds(get_self(), get_self().value);
        auto r_it = rounds.find(tk_it->assigned_round_id);
        eosio::check(
            r_it != rounds.end() &&
                (r_it->status == static_cast<uint8_t>(round_status::RESOLVED) ||
                 r_it->status == static_cast<uint8_t>(round_status::ABORTED_REFUNDED)),
            "assigned dice round not yet settled"
        );
    } else {
        decks_table decks(get_self(), get_self().value);
        auto dk_it = decks.find(tk_it->assigned_hand_id);
        eosio::check(dk_it != decks.end(), "assigned poker hand deck missing");
        poker_tables_table ptbls(get_self(), get_self().value);
        auto tbl_it = ptbls.find(dk_it->table_id);
        const bool hand_still_live =
            (tbl_it != ptbls.end() && tbl_it->current_hand_id == tk_it->assigned_hand_id &&
             tbl_it->phase != static_cast<uint8_t>(poker_phase::IDLE) &&
             tbl_it->phase != static_cast<uint8_t>(poker_phase::SETTLED));
        eosio::check(!hand_still_live, "assigned poker hand not yet settled");
    }

    tickets.modify(tk_it, eosio::same_payer, [&](auto& row) {
        row.jackpot_drawn = true;
    });

    uint8_t mix[10] = {0U};
    write_le64_raw(mix, ticket_id);
    write_le16_raw(mix + 8U, tk_it->revealed_qvalues[0U]);
    const eosio::checksum256 jh = eosio::sha256(reinterpret_cast<const char*>(mix), sizeof(mix));
    const auto jarr = jh.extract_as_byte_array();
    const uint32_t roll = read_le32_raw(jarr.data()) % 1000000U;

    int64_t won_spx = 0LL;
    if (roll == 0U) {
        won_spx = jp_it->balance_spx / 2LL;
        jpools.modify(jp_it, eosio::same_payer, [&](auto& row) {
            row.balance_spx    -= won_spx;
            row.total_paid_spx += won_spx;
            row.last_winner     = tk_it->generator_account;
            row.last_ticket_id  = std::max(row.last_ticket_id, ticket_id);
            row.last_won_at     = now_sec();
        });
        if (won_spx > 0LL) {
            send_spx_transfer(cfg, tk_it->generator_account, won_spx, "SP8DE Paradice progressive jackpot award");
        }
    } else {
        jpools.modify(jp_it, eosio::same_payer, [&](auto& row) {
            row.last_ticket_id = std::max(row.last_ticket_id, ticket_id);
        });
    }

    ticket_drawn_event ev{};
    ev.ticket_id         = ticket_id;
    ev.chip_id           = tk_it->chip_id;
    ev.generator_account = tk_it->generator_account;
    ev.assigned_round_id = tk_it->assigned_round_id;
    ev.revealed_qvalues  = tk_it->revealed_qvalues;
    ev.jackpot_won_spx   = won_spx;
    emit_paradice_event(cfg, 0ULL, 0ULL, 0ULL, 0U, "evticketdraw"_n, "ticket_drawn", ev);
    cfg_tbl.set(cfg, get_self());
}

// ============================================================================
// 7. Actor 6: AI ML-Validators, Unified Slashing & FIFO Debt Crank
// ============================================================================

void paradice_contract::regvalidator(eosio::name validator) {
    require_auth(validator);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(!cfg.paused, "paradice contract is paused");

    ml_validators_table vals(get_self(), get_self().value);
    eosio::check(vals.find(validator.value) == vals.end(), "validator already registered");
    vals.emplace(validator, [&](auto& row) {
        row.validator_account = validator;
        row.status            = 2U; // Pending `val_stake` >= min_validator_spx
    });
}

void paradice_contract::unbondval(
    eosio::name  validator,
    eosio::asset amount
) {
    require_auth(eosio::permission_level{validator, "active"_n});
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(amount.is_valid() && (amount.symbol == SPX_SYMBOL || amount.symbol == SPAX_SYMBOL) && amount.amount > 0LL, "invalid 4,SPAX/4,SPX amount");

    ml_validators_table vals(get_self(), get_self().value);
    auto v_it = vals.find(validator.value);
    eosio::check(v_it != vals.end(), "validator not registered");
    eosio::check(v_it->staked_spx - v_it->locked_bounty_bond_spx >= amount.amount, "insufficient unlocked validator stake");

    vals.modify(v_it, eosio::same_payer, [&](auto& row) {
        row.staked_spx -= amount.amount;
        if (row.staked_spx < cfg.min_validator_spx) {
            row.status = 1U;
        }
    });
    send_spx_transfer(cfg, validator, amount.amount, "SP8DE Paradice ML-validator unbond");
}

void paradice_contract::auditqrng(
    eosio::name        validator,
    uint64_t           chip_id,
    uint64_t           epoch_id,
    uint16_t           quality_raw_bps,
    bool               hard_fault,
    eosio::checksum256 report_hash
) {
    require_auth(validator);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(quality_raw_bps <= BPS_DENOM, "quality_raw_bps must be <= 10000");

    ml_validators_table vals(get_self(), get_self().value);
    auto mv_it = vals.find(validator.value);
    eosio::check(mv_it != vals.end() && mv_it->staked_spx >= cfg.min_validator_spx, "staked ML-validator required");
    vals.modify(mv_it, eosio::same_payer, [&](auto& row) {
        row.audits_submitted += 1ULL;
        row.last_audit_at     = now_sec();
    });

    chip_generators_table chips(get_self(), get_self().value);
    auto c_it = chips.find(chip_id);
    eosio::check(c_it != chips.end(), "chip_id not found");
    (void)epoch_id;
    (void)report_hash;

    chips.modify(c_it, eosio::same_payer, [&](auto& row) {
        row.quality_raw_bps = hard_fault ? 0U : quality_raw_bps;
        if (hard_fault || quality_raw_bps < 8000U) {
            row.quarantined     = true;
            row.quality_eff_bps = 0U;
            row.recovery_streak = 0U;
        } else if (row.quarantined) {
            if (quality_raw_bps >= 9000U) {
                row.recovery_streak += 1U;
                if (row.recovery_streak >= 3U) {
                    row.quarantined     = false;
                    row.quality_eff_bps = quality_raw_bps;
                }
            } else {
                row.recovery_streak = 0U;
            }
        } else {
            row.quality_eff_bps = quality_raw_bps;
        }
    });
}

void paradice_contract::slashequiv(
    eosio::name          challenger,
    uint64_t             table_id,
    uint64_t             hand_id,
    uint32_t             state_seq,
    uint64_t             offender_device_id,
    eosio::public_key    offender_pubkey,
    eosio::checksum256   prev_state_hash,
    std::vector<uint8_t> canonical_body_a,
    eosio::signature     sig_a,
    std::vector<uint8_t> canonical_body_b,
    eosio::signature     sig_b
) {
    require_auth(challenger);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(
        canonical_body_a.size() == 122U && canonical_body_b.size() == 122U,
        "canonical_body_a and canonical_body_b must each be 122 bytes"
    );
    eosio::check(canonical_body_a != canonical_body_b, "equivocation requires two distinct 122B state bodies");

    devices_table devs(get_self(), get_self().value);
    auto d_it = devs.find(offender_device_id);
    eosio::check(d_it != devs.end() && d_it->device_pubkey == offender_pubkey, "offender device/pubkey mismatch");

    // Verify both 122B state bodies share identical (table_id, hand_id, state_seq) prefix
    eosio::check(
        read_le64_raw(canonical_body_a.data()) == table_id &&
            read_le64_raw(canonical_body_b.data()) == table_id &&
            read_le64_raw(canonical_body_a.data() + 8U) == hand_id &&
            read_le64_raw(canonical_body_b.data() + 8U) == hand_id &&
            read_le32_raw(canonical_body_a.data() + 16U) == state_seq &&
            read_le32_raw(canonical_body_b.data() + 16U) == state_seq,
        "122B equivocation bodies must bind identical (table_id, hand_id, state_seq)"
    );

    const std::string dom = "SP8DE_PARADICE_STATE_V1";
    const auto cid_arr    = cfg.chain_id.extract_as_byte_array();
    const auto prev_arr   = prev_state_hash.extract_as_byte_array();
    uint8_t prefix[23 + 32 + 8 + 32];
    std::memcpy(prefix, dom.data(), 23U);
    std::memcpy(prefix + 23U, cid_arr.data(), 32U);
    write_le64_raw(prefix + 55U, get_self().value);
    std::memcpy(prefix + 63U, prev_arr.data(), 32U);

    uint8_t msg_a[sizeof(prefix) + 122U];
    uint8_t msg_b[sizeof(prefix) + 122U];
    std::memcpy(msg_a, prefix, sizeof(prefix));
    std::memcpy(msg_a + sizeof(prefix), canonical_body_a.data(), 122U);
    std::memcpy(msg_b, prefix, sizeof(prefix));
    std::memcpy(msg_b + sizeof(prefix), canonical_body_b.data(), 122U);

    const eosio::checksum256 dig_a = eosio::sha256(reinterpret_cast<const char*>(msg_a), sizeof(msg_a));
    const eosio::checksum256 dig_b = eosio::sha256(reinterpret_cast<const char*>(msg_b), sizeof(msg_b));
    ristretto::verify_low_s_r1_signature(dig_a, sig_a, offender_pubkey);
    ristretto::verify_low_s_r1_signature(dig_b, sig_b, offender_pubkey);

    dispute_row probe{};
    probe.target_id          = table_id;
    probe.hand_id            = hand_id;
    probe.state_seq          = state_seq;
    probe.offender_device_id = offender_device_id;
    disputes_table disps(get_self(), get_self().value);
    auto by_eq = disps.get_index<"byequiv"_n>();
    eosio::check(by_eq.find(probe.by_equiv()) == by_eq.end(), "duplicate equivocation slash for identical state_seq");

    int64_t zero_hold = 0LL;
    std::vector<winner_payout_entry> victims;
    int64_t req_slash = 50000000LL; // 5,000.0000 SPX minimum equivocation penalty
    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);
    if (t_it != ptbls.end()) {
        req_slash = std::max(req_slash, t_it->required_play_stake_spx);
    }

    slash_device_non_encumbering(
        cfg, offender_device_id,
        static_cast<uint8_t>(dispute_type_enum::DISPUTE_EQUIVOCATION_2SIG),
        challenger, table_id, hand_id, state_seq,
        req_slash, zero_hold, 0LL, victims
    );
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::slashfault(
    eosio::name          challenger,
    uint8_t              dispute_type,
    uint64_t             offender_device_id,
    uint64_t             target_id,
    uint64_t             hand_id,
    eosio::checksum256   evidence_hash,
    std::vector<uint8_t> proof_payload
) {
    require_auth(challenger);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    // SYNC-14: Single invalid state signature (`DISPUTE_INVALID_STATE_SIG = 7`) NEVER slashes!
    eosio::check(
        dispute_type != static_cast<uint8_t>(dispute_type_enum::DISPUTE_INVALID_STATE_SIG),
        "DISPUTE_INVALID_STATE_SIG (7) is telemetry-only and prohibited from slashing"
    );
    eosio::check(
        dispute_type >= static_cast<uint8_t>(dispute_type_enum::DISPUTE_BAD_ZK_PROOF) &&
            dispute_type <= static_cast<uint8_t>(dispute_type_enum::DISPUTE_COLLUSION_AUDIT),
        "unsupported dispute_type"
    );
    eosio::check(!proof_payload.empty() && proof_payload.size() <= 4096U, "proof_payload must be in 1..4096 bytes");

    ml_validators_table vals(get_self(), get_self().value);
    auto mv_it = vals.find(challenger.value);
    const int64_t challenger_bond = std::max<int64_t>(MIN_SPX_ACTION_STAKE, cfg.min_validator_spx / 10LL);
    eosio::check(
        mv_it != vals.end() && mv_it->status == 0U &&
        mv_it->staked_spx >= cfg.min_validator_spx &&
        (mv_it->staked_spx - mv_it->locked_bounty_bond_spx) >= challenger_bond,
        "ACTIVE ML-validator with unlocked challenger bond required for slashfault"
    );

    devices_table devs(get_self(), get_self().value);
    auto d_it = devs.find(offender_device_id);
    eosio::check(d_it != devs.end(), "offender_device_id not found");

    // PARA-LOW-01: Reject duplicate pending or already-slashed fault records for the same device/target/hand/type or evidence!
    disputes_table disps(get_self(), get_self().value);
    const bool has_nonzero_ev = (evidence_hash != eosio::checksum256{});
    for (auto it = disps.begin(); it != disps.end(); ++it) {
        const bool active_or_slashed =
            (it->status == static_cast<uint8_t>(dispute_status::SUBMITTED)) ||
            (it->status == static_cast<uint8_t>(dispute_status::VERIFIED_SLASHED));
        if (!active_or_slashed) {
            continue;
        }
        const bool same_fault_tuple =
            (it->offender_kind == 0U) &&
            (it->offender_device_id == offender_device_id) &&
            (it->target_id == target_id) &&
            (it->hand_id == hand_id) &&
            (it->dispute_type == dispute_type);
        const bool same_evidence = has_nonzero_ev && (it->evidence_hash == evidence_hash);
        eosio::check(
            !same_fault_tuple && !same_evidence,
            "duplicate pending or already-slashed fault record rejected (PARA-LOW-01)"
        );
    }

    // PARA-15: Lock challenger bond until `resolvedisp` adjudicates dispute!
    vals.modify(mv_it, eosio::same_payer, [&](auto& row) {
        row.locked_bounty_bond_spx += challenger_bond;
    });

    const uint64_t disp_id = cfg.next_dispute_id++;
    disps.emplace(challenger, [&](auto& row) {
        row.dispute_id         = disp_id;
        row.dispute_type       = dispute_type;
        row.challenger         = challenger;
        row.offender_account   = d_it->owner_account;
        row.offender_kind      = 0U;
        row.offender_device_id = offender_device_id;
        row.target_id          = target_id;
        row.hand_id            = hand_id;
        row.evidence_hash      = evidence_hash;
        row.status             = static_cast<uint8_t>(dispute_status::SUBMITTED);
        row.created_at         = now_sec();
    });
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::resolvedisp(
    eosio::name        adjudicator,
    uint64_t           dispute_id,
    bool               uphold_slash,
    eosio::checksum256 resolution_hash
) {
    require_auth(adjudicator);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();
    eosio::check(adjudicator == cfg.admin_account, "only 2-of-3 admin_account msig may adjudicate disputes");
    (void)resolution_hash;

    disputes_table disps(get_self(), get_self().value);
    auto dp_it = disps.find(dispute_id);
    eosio::check(
        dp_it != disps.end() && dp_it->status == static_cast<uint8_t>(dispute_status::SUBMITTED),
        "dispute not in SUBMITTED state"
    );

    const int64_t challenger_bond = std::max<int64_t>(MIN_SPX_ACTION_STAKE, cfg.min_validator_spx / 10LL);
    ml_validators_table vals(get_self(), get_self().value);
    auto mv_it = vals.find(dp_it->challenger.value);

    if (uphold_slash) {
        // PARA-LOW-01: Guard against double-penalizing if synchronous slashing already VERIFIED_SLASHED this fault!
        const bool has_nonzero_ev = (dp_it->evidence_hash != eosio::checksum256{});
        for (auto it = disps.begin(); it != disps.end(); ++it) {
            if (it->dispute_id == dispute_id ||
                it->status != static_cast<uint8_t>(dispute_status::VERIFIED_SLASHED)) {
                continue;
            }
            const bool same_fault_tuple =
                (it->offender_kind == dp_it->offender_kind) &&
                (it->offender_device_id == dp_it->offender_device_id) &&
                (it->target_id == dp_it->target_id) &&
                (it->hand_id == dp_it->hand_id) &&
                (it->dispute_type == dp_it->dispute_type);
            const bool same_evidence = has_nonzero_ev && (it->evidence_hash == dp_it->evidence_hash);
            eosio::check(
                !same_fault_tuple && !same_evidence,
                "fault record already VERIFIED_SLASHED; double-penalization blocked (PARA-LOW-01)"
            );
        }

        if (mv_it != vals.end()) {
            vals.modify(mv_it, eosio::same_payer, [&](auto& row) {
                row.locked_bounty_bond_spx = std::max<int64_t>(0LL, row.locked_bounty_bond_spx - challenger_bond);
            });
        }
        int64_t zero_hold = 0LL;
        std::vector<winner_payout_entry> victims = dp_it->victim_payouts;
        slash_device_non_encumbering(
            cfg, dp_it->offender_device_id, dp_it->dispute_type,
            dp_it->challenger, dp_it->target_id, dp_it->hand_id, dp_it->state_seq,
            50000000LL, zero_hold, 0LL, victims, dispute_id
        );
    } else {
        // PARA-15: Slash locked challenger bond on rejected frivolous `slashfault`!
        int64_t pen_spx = 0LL, jp = 0LL, brn = 0LL, bty = 0LL;
        if (mv_it != vals.end()) {
            const int64_t rel_lock = std::min(mv_it->locked_bounty_bond_spx, challenger_bond);
            const int64_t unenc_after_rel = std::max<int64_t>(0LL, mv_it->staked_spx - (mv_it->locked_bounty_bond_spx - rel_lock));
            pen_spx = std::min(rel_lock, unenc_after_rel);
            vals.modify(mv_it, eosio::same_payer, [&](auto& row) {
                row.locked_bounty_bond_spx = std::max<int64_t>(0LL, row.locked_bounty_bond_spx - rel_lock);
                row.staked_spx            -= pen_spx;
                if (row.staked_spx < cfg.min_validator_spx) {
                    row.status = 1U;
                }
            });
            if (pen_spx > 0LL) {
                distribute_excess_50_30_20(cfg, pen_spx, adjudicator, jp, brn, bty);
            }
        }
        disps.modify(dp_it, eosio::same_payer, [&](auto& row) {
            row.slashed_total_spx = pen_spx;
            row.jackpot_paid_spx  = jp;
            row.burned_spx        = brn;
            row.bounty_paid_spx   = bty;
            row.status            = static_cast<uint8_t>(dispute_status::REJECTED_PENALIZED);
            row.resolved_at       = now_sec();
        });
    }
    cfg_tbl.set(cfg, get_self());
}

void paradice_contract::collectdebt(
    eosio::name caller,
    uint8_t     offender_kind,
    uint64_t    offender_id
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    auto cfg = cfg_tbl.get();

    if (offender_kind == 0U) {
        devices_table devs(get_self(), get_self().value);
        auto d_it = devs.find(offender_id);
        eosio::check(d_it != devs.end() && d_it->pending_slash_debt_spx > 0LL, "no pending device slash debt");
        int64_t staked_cur = d_it->staked_spx;
        int64_t unbond_cur = d_it->unbonding_spx;
        const int64_t unenc = std::max<int64_t>(0LL, staked_cur - d_it->locked_liability_spx);
        const int64_t avail = unenc + unbond_cur;
        eosio::check(avail > 0LL, "no unencumbered device stake available for debt collection");
        const int64_t cap  = std::min(d_it->pending_slash_debt_spx, avail);
        const int64_t paid = auto_collect_fifo_slash_debt(cfg, 0U, d_it->owner_account, offender_id, cap);
        const int64_t from_s = std::min(paid, unenc);
        staked_cur -= from_s;
        unbond_cur -= std::min(paid - from_s, unbond_cur);
        devs.modify(d_it, eosio::same_payer, [&](auto& row) {
            row.staked_spx             = staked_cur;
            row.unbonding_spx          = unbond_cur;
            row.pending_slash_debt_spx = std::max<int64_t>(0LL, row.pending_slash_debt_spx - paid);
        });
    } else if (offender_kind == 1U) {
        chip_generators_table chips(get_self(), get_self().value);
        auto c_it = chips.find(offender_id);
        eosio::check(c_it != chips.end() && c_it->pending_slash_debt_spx > 0LL, "no pending chip slash debt");
        int64_t bond_cur   = c_it->bond_spx;
        int64_t unbond_cur = c_it->unbonding_spx;
        const int64_t unenc = std::max<int64_t>(0LL, bond_cur - c_it->locked_bond_spx);
        const int64_t avail = unenc + unbond_cur;
        eosio::check(avail > 0LL, "no unlocked chip bond available");
        const int64_t cap  = std::min(c_it->pending_slash_debt_spx, avail);
        const int64_t paid = auto_collect_fifo_slash_debt(cfg, 1U, c_it->owner_account, offender_id, cap);
        const int64_t from_b = std::min(paid, unenc);
        bond_cur   -= from_b;
        unbond_cur -= std::min(paid - from_b, unbond_cur);
        chips.modify(c_it, eosio::same_payer, [&](auto& row) {
            row.bond_spx               = bond_cur;
            row.unbonding_spx          = unbond_cur;
            row.pending_slash_debt_spx = std::max<int64_t>(0LL, row.pending_slash_debt_spx - paid);
        });
    } else if (offender_kind == 2U) {
        tv_guardians_table guards(get_self(), get_self().value);
        auto g_it = guards.find(offender_id);
        eosio::check(g_it != guards.end() && g_it->pending_slash_debt_spx > 0LL, "no pending guardian slash debt");
        int64_t bond_cur   = g_it->bond_spx;
        int64_t unbond_cur = g_it->unbonding_spx;
        const int64_t unenc = std::max<int64_t>(0LL, bond_cur - g_it->locked_bond_spx);
        const int64_t avail = unenc + unbond_cur;
        eosio::check(avail > 0LL, "no unlocked guardian bond available");
        const int64_t cap  = std::min(g_it->pending_slash_debt_spx, avail);
        const int64_t paid = auto_collect_fifo_slash_debt(cfg, 2U, g_it->owner_account, offender_id, cap);
        const int64_t from_b = std::min(paid, unenc);
        bond_cur   -= from_b;
        unbond_cur -= std::min(paid - from_b, unbond_cur);
        guards.modify(g_it, eosio::same_payer, [&](auto& row) {
            row.bond_spx               = bond_cur;
            row.unbonding_spx          = unbond_cur;
            row.pending_slash_debt_spx = std::max<int64_t>(0LL, row.pending_slash_debt_spx - paid);
        });
    } else {
        eosio::check(false, "invalid offender_kind (expected 0, 1, or 2)");
    }
}

void paradice_contract::prunedice(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    dice_rounds_table rounds(get_self(), get_self().value);
    tickets_table tickets(get_self(), get_self().value);
    const uint32_t now_s = now_sec().sec_since_epoch();

    auto by_st = rounds.get_index<"bystatus"_n>();
    std::vector<uint64_t> to_erase;
    to_erase.reserve(std::min<uint32_t>(max_rows, 64U));
    const std::array<uint8_t, 2> target_statuses = {
        static_cast<uint8_t>(round_status::RESOLVED),
        static_cast<uint8_t>(round_status::ABORTED_REFUNDED)
    };
    for (uint8_t target_st : target_statuses) {
        if (to_erase.size() >= max_rows) break;
        uint32_t scanned = 0U;
        for (auto it = by_st.lower_bound(static_cast<uint64_t>(target_st));
             it != by_st.end() && it->status == target_st && to_erase.size() < max_rows && scanned < 256U;
             ++it, ++scanned) {
            bool pending_jackpot = false;
            for (uint64_t tid : it->committed_tickets) {
                auto tk_it = tickets.find(tid);
                if (tk_it != tickets.end() &&
                    tk_it->status == static_cast<uint8_t>(ticket_status::REVEALED) &&
                    !tk_it->jackpot_drawn) {
                    const uint64_t ref_ts = static_cast<uint64_t>(std::max(
                        tk_it->committed_at.sec_since_epoch(),
                        tk_it->reveal_deadline.sec_since_epoch()
                    ));
                    if (static_cast<uint64_t>(now_s) < ref_ts + static_cast<uint64_t>(TICKET_AVAILABLE_TTL_SEC)) {
                        pending_jackpot = true;
                        break;
                    }
                }
            }
            if (!pending_jackpot) {
                to_erase.push_back(it->round_id);
            }
        }
    }
    eosio::check(!to_erase.empty(), "no terminal dicerounds rows eligible for pruning");
    for (uint64_t rid : to_erase) {
        auto r_it = rounds.find(rid);
        if (r_it != rounds.end()) {
            rounds.erase(r_it);
        }
    }
}

void paradice_contract::prunetickets(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    tickets_table tickets(get_self(), get_self().value);
    dice_rounds_table rounds(get_self(), get_self().value);
    decks_table decks(get_self(), get_self().value);
    poker_tables_table ptbls(get_self(), get_self().value);
    const uint32_t now_s = now_sec().sec_since_epoch();

    auto by_st = tickets.get_index<"bystatus"_n>();
    std::vector<uint64_t> to_erase;
    to_erase.reserve(std::min<uint32_t>(max_rows, 64U));
    const std::array<uint8_t, 3> target_statuses = {
        static_cast<uint8_t>(ticket_status::EXPIRED),
        static_cast<uint8_t>(ticket_status::SLASHED_NONREVEAL),
        static_cast<uint8_t>(ticket_status::REVEALED)
    };
    for (uint8_t target_st : target_statuses) {
        if (to_erase.size() >= max_rows) break;
        uint32_t scanned = 0U;
        for (auto it = by_st.lower_bound(static_cast<uint64_t>(target_st));
             it != by_st.end() && it->status == target_st && to_erase.size() < max_rows && scanned < 256U;
             ++it, ++scanned) {
            bool dice_settled_or_absent = (it->assigned_round_id == 0ULL);
            if (!dice_settled_or_absent) {
                auto r_it = rounds.find(it->assigned_round_id);
                dice_settled_or_absent =
                    (r_it == rounds.end()) ||
                    (r_it->status == static_cast<uint8_t>(round_status::RESOLVED)) ||
                    (r_it->status == static_cast<uint8_t>(round_status::ABORTED_REFUNDED));
            }

            bool poker_settled_or_absent = (it->assigned_hand_id == 0ULL);
            if (!poker_settled_or_absent) {
                auto dk_it = decks.find(it->assigned_hand_id);
                if (dk_it == decks.end()) {
                    poker_settled_or_absent = true;
                } else {
                    auto tbl_it = ptbls.find(dk_it->table_id);
                    const bool active_on_table =
                        (tbl_it != ptbls.end() &&
                         tbl_it->current_hand_id == it->assigned_hand_id &&
                         tbl_it->phase != static_cast<uint8_t>(poker_phase::IDLE));
                    const bool pending_tv_delay =
                        (dk_it->tv_delay_active && !dk_it->tv_revealed && !dk_it->slashed_abort);
                    poker_settled_or_absent = (!active_on_table && !pending_tv_delay);
                }
            }

            const uint64_t ref_ts = static_cast<uint64_t>(std::max(
                it->committed_at.sec_since_epoch(),
                it->reveal_deadline.sec_since_epoch()
            ));
            const bool jackpot_done_or_expired =
                it->jackpot_drawn ||
                (static_cast<uint64_t>(now_s) >= ref_ts + static_cast<uint64_t>(TICKET_AVAILABLE_TTL_SEC));

            bool eligible = false;
            if (target_st == static_cast<uint8_t>(ticket_status::EXPIRED)) {
                eligible = (it->assigned_round_id == 0ULL && it->assigned_hand_id == 0ULL);
            } else if (target_st == static_cast<uint8_t>(ticket_status::SLASHED_NONREVEAL)) {
                eligible = (dice_settled_or_absent && poker_settled_or_absent);
            } else {
                eligible = (dice_settled_or_absent && poker_settled_or_absent && jackpot_done_or_expired);
            }
            if (eligible) {
                to_erase.push_back(it->ticket_id);
            }
        }
    }
    eosio::check(!to_erase.empty(), "no terminal ticket rows eligible for pruning");
    for (uint64_t tid : to_erase) {
        auto tk_it = tickets.find(tid);
        if (tk_it != tickets.end()) {
            tickets.erase(tk_it);
        }
    }
}

void paradice_contract::prunedecks(eosio::name caller, uint64_t table_id, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    poker_tables_table ptbls(get_self(), get_self().value);
    auto t_it = ptbls.find(table_id);

    tickets_table tickets(get_self(), get_self().value);
    const uint32_t now_s = now_sec().sec_since_epoch();

    decks_table decks(get_self(), get_self().value);
    auto by_tbl = decks.get_index<"bytable"_n>();
    std::vector<uint64_t> prune_ids;
    prune_ids.reserve(std::min<uint32_t>(max_rows, 64U));
    uint32_t scanned = 0U;
    for (auto it = by_tbl.lower_bound(table_id);
         it != by_tbl.end() && it->table_id == table_id && scanned < 256U && prune_ids.size() < max_rows;
         ++it) {
        ++scanned;
        const bool active_on_table =
            (t_it != ptbls.end() && t_it->current_hand_id == it->hand_id &&
             t_it->phase != static_cast<uint8_t>(poker_phase::IDLE));
        const bool pending_tv_delay = it->tv_delay_active && !it->tv_revealed && !it->slashed_abort;
        bool pending_jackpot = false;
        for (uint64_t tid : it->qrng_ticket_ids) {
            auto tk_it = tickets.find(tid);
            if (tk_it != tickets.end() &&
                tk_it->status == static_cast<uint8_t>(ticket_status::REVEALED) &&
                !tk_it->jackpot_drawn) {
                const uint64_t ref_ts = static_cast<uint64_t>(std::max(
                    tk_it->committed_at.sec_since_epoch(),
                    tk_it->reveal_deadline.sec_since_epoch()
                ));
                if (static_cast<uint64_t>(now_s) < ref_ts + static_cast<uint64_t>(TICKET_AVAILABLE_TTL_SEC)) {
                    pending_jackpot = true;
                    break;
                }
            }
        }
        if (!active_on_table && !pending_tv_delay && !pending_jackpot) {
            prune_ids.push_back(it->hand_id);
        }
    }

    uint32_t pruned = 0U;
    for (uint64_t hid : prune_ids) {
        auto dk_it = decks.find(hid);
        if (dk_it != decks.end()) {
            slot_pks_table spks(get_self(), hid);
            auto sp_it = spks.begin();
            while (sp_it != spks.end()) {
                sp_it = spks.erase(sp_it);
            }
            decks.erase(dk_it);
            ++pruned;
        }
    }
    eosio::check(pruned > 0U, "no terminal deck rows eligible for pruning");
}

void paradice_contract::prunelpwq(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    const std::array<eosio::name, 4> pool_ids = {"dice.lp"_n, "spin.lp"_n, "rake.lp"_n, "odds.amm"_n};
    uint32_t pruned = 0U;
    for (const auto& pid : pool_ids) {
        if (pruned >= max_rows) break;
        lp_withdraw_q_table wq(get_self(), pid.value);
        auto it = wq.begin();
        uint32_t scanned = 0U;
        while (it != wq.end() && pruned < max_rows && scanned < 256U) {
            ++scanned;
            if (it->status != 0U) {
                it = wq.erase(it);
                ++pruned;
            } else {
                ++it;
            }
        }
    }
    eosio::check(pruned > 0U, "no completed lpwithdrawq rows eligible for pruning");
}

void paradice_contract::prunebooks(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    bet_books_table books(get_self(), get_self().value);
    auto by_st = books.get_index<"bystatus"_n>();
    std::vector<uint64_t> to_erase;
    to_erase.reserve(std::min<uint32_t>(max_rows, 64U));
    const std::array<uint8_t, 2> target_statuses = {
        static_cast<uint8_t>(market_status::SETTLED),
        static_cast<uint8_t>(market_status::CANCELLED_REFUNDED)
    };
    for (uint8_t target_st : target_statuses) {
        if (to_erase.size() >= max_rows) break;
        uint32_t scanned = 0U;
        for (auto it = by_st.lower_bound(static_cast<uint64_t>(target_st));
             it != by_st.end() && it->status == target_st && to_erase.size() < max_rows && scanned < 256U;
             ++it, ++scanned) {
            bet_orders_table orders(get_self(), it->market_id);
            if (orders.begin() == orders.end()) {
                to_erase.push_back(it->market_id);
            }
        }
    }
    eosio::check(!to_erase.empty(), "no settled betbooks rows eligible for pruning");
    for (uint64_t mid : to_erase) {
        auto b_it = books.find(mid);
        if (b_it != books.end()) {
            books.erase(b_it);
        }
    }
}

void paradice_contract::prunedispute(eosio::name caller, uint32_t max_rows) {
    require_auth(caller);
    eosio::check(max_rows >= 1U && max_rows <= 512U, "max_rows must be in 1..512");

    disputes_table disps(get_self(), get_self().value);
    auto by_st = disps.get_index<"bystatus"_n>();
    std::vector<uint64_t> to_erase;
    to_erase.reserve(std::min<uint32_t>(max_rows, 64U));
    const std::array<uint8_t, 3> target_statuses = {
        static_cast<uint8_t>(dispute_status::VERIFIED_SLASHED),
        static_cast<uint8_t>(dispute_status::REJECTED_PENALIZED),
        static_cast<uint8_t>(dispute_status::ARCHIVED)
    };
    for (uint8_t target_st : target_statuses) {
        if (to_erase.size() >= max_rows) break;
        uint32_t scanned = 0U;
        for (auto it = by_st.lower_bound(static_cast<uint64_t>(target_st));
             it != by_st.end() && it->status == target_st && to_erase.size() < max_rows && scanned < 256U;
             ++it, ++scanned) {
            if (it->unpaid_debt_spx == 0LL &&
                it->dispute_type != static_cast<uint8_t>(dispute_type_enum::DISPUTE_EQUIVOCATION_2SIG)) {
                to_erase.push_back(it->dispute_id);
            }
        }
    }
    eosio::check(!to_erase.empty(), "no resolved disputes rows eligible for pruning");
    for (uint64_t did : to_erase) {
        auto d_it = disps.find(did);
        if (d_it != disps.end()) {
            disps.erase(d_it);
        }
    }
}

// ============================================================================
// 8. All 20 `v2.0.0-PARADICE` Self-Authorized Inline Event Actions
// ============================================================================

void paradice_contract::evtablecreat(sp8depoker::table_created_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evplayerjoin(sp8depoker::player_joined_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evhandstart(sp8depoker::hand_started_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evholecommit(sp8depoker::hole_cards_committed_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evaction(sp8depoker::action_taken_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evstreetrev(sp8depoker::street_revealed_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evshowdown(sp8depoker::showdown_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evpotaward(sp8depoker::pot_awarded_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evhandfinish(sp8depoker::hand_finished_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evplayerleft(sp8depoker::player_left_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evrebuy(sp8depoker::player_rebought_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evdeckshuffl(deck_shuffled_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evdecryptshr(decrypt_share_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evdiceround(dice_round_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evticketdraw(ticket_drawn_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evlpreserved(lp_reserved_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evbetmatched(bet_matched_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evbetsettled(bet_settled_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evslash(stake_slashed_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::evtvreveal(tv_hand_revealed_event payload) {
    require_auth(get_self());
    (void)payload;
}

void paradice_contract::verify_gameplay_seat_auth_and_sig(
    eosio::name               player,
    uint64_t                  table_id,
    uint8_t                   seat_index,
    uint64_t                  chair_device_id,
    const eosio::public_key&  chair_pubkey,
    uint32_t                  action_bit,
    const eosio::checksum256& sig_digest,
    const eosio::signature&   device_sig,
    bool                      require_actor_auth
) {
    if (require_actor_auth) {
        require_auth(player);
    }

    const eosio::time_point_sec now = now_sec();
    devices_table devs(get_self(), get_self().value);
    auto d_it = devs.find(chair_device_id);
    if (d_it != devs.end()) {
        eosio::check(
            d_it->status == static_cast<uint8_t>(device_status::ACTIVE),
            "chair device is not ACTIVE"
        );
        if (d_it->is_human_session) {
            eosio::check(now < d_it->session_expires_at, "human gameplay session key has expired");
        }
    }

    sessions_table sess(get_self(), get_self().value);
    gameplay_session_row srow{};
    if (find_chair_session_info(sess, player, table_id, chair_device_id, srow)) {
        eosio::check(d_it != devs.end(), "gameplay session device row missing");
        eosio::check(
            srow.player == player && srow.table_id == table_id && srow.seat_index == seat_index,
            "gameplay session key table/seat scope mismatch"
        );
        eosio::check(
            srow.status == static_cast<uint8_t>(gameplay_session_status::ACTIVE),
            "gameplay session key has been revoked or expired"
        );
        eosio::check(now < srow.expires_at, "gameplay session key TTL has expired");
        eosio::check(
            (srow.allowed_actions_mask & action_bit) != 0U &&
                (srow.allowed_actions_mask & ~GAMEPLAY_SESSION_ALLOWED_MASK) == 0U,
            "action not permitted for gameplay-scoped session key"
        );
        eosio::check(
            srow.session_pubkey == chair_pubkey,
            "chair pubkey mismatch against active gameplay session"
        );
    }

    ristretto::verify_low_s_r1_signature(sig_digest, device_sig, chair_pubkey);
}

void paradice_contract::consume_qrandom_utility_credits(
    const paradice_config& cfg,
    eosio::name            preferred_consumer,
    uint64_t               credits_amount,
    uint64_t               context_id
) {
    if (credits_amount == 0ULL || cfg.qrandom_contract == eosio::name{}) {
        return;
    }
    external::qrandom_credit_table qcreds(cfg.qrandom_contract, cfg.qrandom_contract.value);
    external::qrandom_promocreds_table qpcreds(cfg.qrandom_contract, cfg.qrandom_contract.value);
    if (qcreds.begin() == qcreds.end() && qpcreds.begin() == qpcreds.end()) {
        return;
    }
    const eosio::time_point_sec now = now_sec();
    auto acct_available_credits = [&](eosio::name acct, bool& out_frozen) -> uint64_t {
        out_frozen = false;
        uint64_t total = 0ULL;
        auto cit = qcreds.find(acct.value);
        if (cit != qcreds.end()) {
            if (cit->frozen) {
                out_frozen = true;
                return 0ULL;
            }
            if (cit->expires_at.sec_since_epoch() == 0U ||
                now.sec_since_epoch() < cit->expires_at.sec_since_epoch()) {
                total = cit->balance_credits;
            }
        }
        auto pit = qpcreds.find(acct.value);
        if (pit != qpcreds.end()) {
            if (pit->expires_at.sec_since_epoch() == 0U ||
                now.sec_since_epoch() < pit->expires_at.sec_since_epoch()) {
                total = (total > UINT64_MAX - pit->promo_balance_credits)
                    ? UINT64_MAX
                    : (total + pit->promo_balance_credits);
            }
        }
        return total;
    };
    auto credit_eligible = [&](eosio::name acct) -> bool {
        bool frz = false;
        return acct_available_credits(acct, frz) >= credits_amount;
    };

    eosio::name target_consumer{};
    if (preferred_consumer != eosio::name{} && credit_eligible(preferred_consumer)) {
        target_consumer = preferred_consumer;
    } else {
        symcfg2_singleton sc_tbl(get_self(), get_self().value);
        const auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
        refillresv_singleton resv_tbl(get_self(), get_self().value);
        auto resv = resv_tbl.get_or_default(refill_reserve_row{});

        bool self_frozen = false;
        const uint64_t self_avail = acct_available_credits(get_self(), self_frozen);
        bool did_refill = false;
        if (!self_frozen &&
            sc.auto_refill_enabled &&
            sc.refill_spax_units > 0LL &&
            cfg.spx_token_contract != eosio::name{} &&
            self_avail < std::max(credits_amount, sc.min_credit_watermark) &&
            resv.accrued_rake_spx >= sc.refill_spax_units) {
            resv.accrued_rake_spx -= sc.refill_spax_units;
            resv_tbl.set(resv, get_self());
            const eosio::symbol core_sym = sc.migrated_to_spax ? SPAX_SYMBOL : SPX_SYMBOL;
            eosio::action(
                eosio::permission_level{get_self(), "active"_n},
                cfg.spx_token_contract,
                "transfer"_n,
                std::make_tuple(
                    get_self(),
                    cfg.qrandom_contract,
                    eosio::asset(sc.refill_spax_units, core_sym),
                    std::string("refillqrc:" + get_self().to_string())
                )
            ).send();
            did_refill = true;
        }
        if ((!self_frozen && self_avail >= credits_amount) || did_refill) {
            target_consumer = get_self();
        } else {
            eosio::check(
                false,
                "insufficient or frozen prepaid non-transferable utility credits on qrandom_contract"
            );
        }
    }

    eosio::action(
        eosio::permission_level{get_self(), "active"_n},
        cfg.qrandom_contract,
        "consumecred"_n,
        std::make_tuple(get_self(), target_consumer, credits_amount, context_id)
    ).send();
}

void paradice_contract::migratesym(eosio::name caller) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice config not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        caller == cfg.admin_account || caller == get_self(),
        "migratesym requires admin_account or contract authority"
    );
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    sc.migrated_to_spax      = true;
    sc.active_core_symbol    = SPAX_SYMBOL;
    sc.active_utility_symbol = QRC_SYMBOL;
    sc_tbl.set(sc, get_self());
}

void paradice_contract::setautorefil(
    eosio::name caller,
    bool        enabled,
    uint64_t    min_watermark,
    int64_t     refill_spax_units
) {
    require_auth(caller);
    config_singleton cfg_tbl(get_self(), get_self().value);
    eosio::check(cfg_tbl.exists(), "paradice config not initialized");
    const auto cfg = cfg_tbl.get();
    eosio::check(
        caller == cfg.admin_account || caller == get_self(),
        "setautorefil requires admin_account or contract authority"
    );
    eosio::check(refill_spax_units > 0LL, "refill_spax_units must be positive");
    symcfg2_singleton sc_tbl(get_self(), get_self().value);
    auto sc = sc_tbl.get_or_default(sym_cfg2_row{});
    sc.auto_refill_enabled  = enabled;
    sc.min_credit_watermark = min_watermark;
    sc.refill_spax_units    = refill_spax_units;
    sc_tbl.set(sc, get_self());
}

} // namespace paradice
