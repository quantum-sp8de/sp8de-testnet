// SPDX-License-Identifier: Apache-2.0
// Quantelope L1 System Contract Implementation (`quantelope_system.cpp`)

#include <algorithm>
#include <array>
#include <cstring>
#include <tuple>

#include <quantelope_system/quantelope_system.hpp>

namespace quantelope_system {

namespace {

std::string to_lower_hex(const std::vector<uint8_t>& raw) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.resize(raw.size() * 2U);
    for (size_t i = 0U; i < raw.size(); ++i) {
        out[2U * i]       = HEX[(raw[i] >> 4U) & 0x0FU];
        out[2U * i + 1U]  = HEX[raw[i] & 0x0FU];
    }
    return out;
}

bool is_valid_hybrid_keys(const eosio::public_key& classical_key, const eosio::public_key& pq_block_key) {
    if (classical_key.curve != 0U && classical_key.curve != 1U) {
        return false;
    }
    if (pq_block_key.curve != 3U || pq_block_key.data[0] != 0x4DU) {
        return false;
    }
    return true;
}

bool is_eligible_candidate(const producer_info& p, bool require_pq_finalizers) {
    if (!p.is_active || !p.approved) {
        return false;
    }
    if (!is_valid_hybrid_keys(p.classical_key, p.pq_block_key)) {
        return false;
    }
    if (require_pq_finalizers) {
        if (!p.has_pq_finkey ||
            p.finalizer_bls_96b.size() != BLS_G1_AFFINE_BYTES ||
            p.pq_raw_pk_1952b.size() != MLDSA65_PK_BYTES) {
            return false;
        }
    }
    return true;
}

size_t count_eligible_candidates(const producers_table& prods, bool require_pq_finalizers) {
    size_t count = 0U;
    for (auto it = prods.begin(); it != prods.end(); ++it) {
        if (is_eligible_candidate(*it, require_pq_finalizers)) {
            ++count;
        }
    }
    return count;
}

struct wire_key_weight {
    eosio::public_key key;
    uint16_t          weight = 1U;
    EOSLIB_SERIALIZE(wire_key_weight, (key)(weight))
};

struct wire_block_signing_auth_v0 {
    uint32_t                     threshold = 2U;
    std::vector<wire_key_weight> keys;
    EOSLIB_SERIALIZE(wire_block_signing_auth_v0, (threshold)(keys))
};

struct wire_producer_authority {
    eosio::name                producer_name;
    eosio::unsigned_int        authority_variant = eosio::unsigned_int(0U);
    wire_block_signing_auth_v0 authority;
    EOSLIB_SERIALIZE(wire_producer_authority, (producer_name)(authority_variant)(authority))
};

struct wire_finalizer_authority {
    std::string          description;
    uint64_t             weight = 1ULL;
    std::vector<uint8_t> public_key;
    EOSLIB_SERIALIZE(wire_finalizer_authority, (description)(weight)(public_key))
};

struct wire_finalizer_policy {
    uint64_t                              threshold = 0ULL;
    std::vector<wire_finalizer_authority> finalizers;
    EOSLIB_SERIALIZE(wire_finalizer_policy, (threshold)(finalizers))
};

bool has_active_rex_loans_for_receiver(eosio::name account) {
    if (!eosio::is_account("eosio.rex"_n)) {
        return false;
    }
    external::rex_loans_view_table loans("eosio.rex"_n, "eosio.rex"_n.value);
    for (auto it = loans.begin(); it != loans.end(); ++it) {
        if (it->receiver == account && (it->net_weight_spax > 0LL || it->cpu_weight_spax > 0LL)) {
            return true;
        }
    }
    return false;
}

int64_t get_producer_own_bond_units(eosio::name self_acct, eosio::name prod) {
    int64_t total = 0LL;
    voters_table voters(self_acct, self_acct.value);
    auto v_it = voters.find(prod.value);
    if (v_it != voters.end() && v_it->staked > 0LL) {
        total = (v_it->staked > SPAX_MAX_SUPPLY_UNITS) ? SPAX_MAX_SUPPLY_UNITS : v_it->staked;
    }
    if (eosio::is_account("qrandom.para"_n)) {
        external::qrandom_stakerdivs_view_table sdivs("qrandom.para"_n, prod.value);
        auto sd_it = sdivs.find(prod.value);
        if (sd_it != sdivs.end() && sd_it->staked_spax > 0LL && sd_it->staked_spax <= SPAX_MAX_SUPPLY_UNITS) {
            if (sd_it->staked_spax > SPAX_MAX_SUPPLY_UNITS - total) {
                total = SPAX_MAX_SUPPLY_UNITS;
            } else {
                total += sd_it->staked_spax;
            }
        }
    }
    return total;
}

uint64_t get_effective_producer_votes(const producer_info& p) {
    static constexpr uint32_t MAX_CONSENSUS_BP_STAKER_ROWS = 256U;
    uint64_t eff = p.total_votes;
    if (eosio::is_account("qrandom.para"_n)) {
        external::qrandom_bpstakers_view_table bpst("qrandom.para"_n, "qrandom.para"_n.value);
        auto bit = bpst.find(p.owner.value);
        if (bit != bpst.end()) {
            const int64_t raw_spax = bit->total_staked_spax;
            // Reject/clamp negative, zero, or over-supply values; never cast a negative int64_t to uint64_t.
            if (raw_spax > 0LL && raw_spax <= SPAX_MAX_SUPPLY_UNITS) {
                external::qrandom_stakerdivs_view_table sdivs("qrandom.para"_n, p.owner.value);
                // Consensus safety: refuse unbacked raw_spax > 0 when stakerdivs is empty, and conservatively
                // refuse unverified pool weight if stakerdivs exceeds the 256-row bounded consensus scan.
                if (sdivs.begin() == sdivs.end()) {
                    return eff;
                }
                int64_t  sum_stakers = 0LL;
                bool     valid_rows  = true;
                uint32_t scanned     = 0U;
                auto     sit         = sdivs.begin();
                for (; sit != sdivs.end(); ++sit) {
                    if (scanned >= MAX_CONSENSUS_BP_STAKER_ROWS) {
                        valid_rows = false;
                        break;
                    }
                    if (sit->staked_spax < 0LL || sit->staked_spax > SPAX_MAX_SUPPLY_UNITS - sum_stakers) {
                        valid_rows = false;
                        break;
                    }
                    sum_stakers += sit->staked_spax;
                    ++scanned;
                }
                if (!valid_rows || sit != sdivs.end() || sum_stakers != raw_spax) {
                    return eff;
                }
                const uint64_t pool_w = static_cast<uint64_t>(raw_spax);
                eff = (pool_w > UINT64_MAX - eff) ? UINT64_MAX : (eff + pool_w);
            }
        }
    }
    return eff;
}

// BLS12-381 prime subgroup order r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001 (32B LE)
static constexpr uint8_t BLS_SCALAR_R_LE_32B[32] = {
    0x01U, 0x00U, 0x00U, 0x00U, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
    0xFEU, 0x5BU, 0xFEU, 0xFFU, 0x02U, 0xA4U, 0xBDU, 0x53U,
    0x05U, 0xD8U, 0xA1U, 0x09U, 0x08U, 0xD8U, 0x39U, 0x33U,
    0x48U, 0x7DU, 0x9DU, 0x29U, 0x53U, 0xA7U, 0xEDU, 0x73U
};

// -G1 = g1::one().negate().toAffineBytesLE(from_mont::yes) (96B LE: x_G || (p - y_G))
static constexpr uint8_t NEG_G1_ONE_AFFINE_LE[96] = {
    0xBBU, 0xC6U, 0x22U, 0xDBU, 0x0AU, 0xF0U, 0x3AU, 0xFBU,
    0xEFU, 0x1AU, 0x7AU, 0xF9U, 0x3FU, 0xE8U, 0x55U, 0x6CU,
    0x58U, 0xACU, 0x1BU, 0x17U, 0x3FU, 0x3AU, 0x4EU, 0xA1U,
    0x05U, 0xB9U, 0x74U, 0x97U, 0x4FU, 0x8CU, 0x68U, 0xC3U,
    0x0FU, 0xACU, 0xA9U, 0x4FU, 0x8CU, 0x63U, 0x95U, 0x26U,
    0x94U, 0xD7U, 0x97U, 0x31U, 0xA7U, 0xD3U, 0xF1U, 0x17U,
    0xCAU, 0xC2U, 0x39U, 0xB9U, 0xD6U, 0xDCU, 0x54U, 0xADU,
    0x1BU, 0x75U, 0xCBU, 0x0EU, 0xBAU, 0x38U, 0x6FU, 0x4EU,
    0x36U, 0x42U, 0xACU, 0xCAU, 0xD5U, 0xB9U, 0x55U, 0x66U,
    0xC9U, 0x07U, 0xB5U, 0x1DU, 0xEFU, 0x6AU, 0x81U, 0x67U,
    0xF2U, 0x21U, 0x2EU, 0xCFU, 0xC8U, 0x76U, 0x7DU, 0xAAU,
    0xA8U, 0x45U, 0xD5U, 0x55U, 0x68U, 0x1DU, 0x4DU, 0x11U
};

bool is_all_zero(const uint8_t* ptr, size_t len) noexcept {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < len; ++i) {
        acc |= ptr[i];
    }
    return acc == 0U;
}

// Verifies Antelope Spring `bls12_381::pop_verify` (`spring-util bls create key` / `create pop`)
// on-chain using `BLS_PRIMITIVES2` WASM32 host intrinsics:
//   1. Non-identity check on G1 `finalizer_bls_96b` and G2 `bls_pop_192b`
//   2. On-curve & prime-order r-subgroup check: `[r]pk == O_G1` and `[r]sig == O_G2`
//   3. Hash-to-G2 (`BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`, `msg = finalizer_bls_96b`)
//   4. Pairing check: `e(-G1, sig) * e(pk, H_pop(pk)) == 1_GT`
void verify_bls_pop_onchain(
    const std::vector<uint8_t>& finalizer_bls_96b,
    const std::vector<uint8_t>& bls_pop_192b
) {
    eosio::check(finalizer_bls_96b.size() == BLS_G1_AFFINE_BYTES, "finalizer BLS key must be 96 bytes");
    eosio::check(bls_pop_192b.size() == BLS_G2_AFFINE_BYTES, "BLS PoP signature must be 192 bytes");
    eosio::check(!is_all_zero(finalizer_bls_96b.data(), BLS_G1_AFFINE_BYTES),
                 "BLS finalizer key cannot be identity point");
    eosio::check(!is_all_zero(bls_pop_192b.data(), BLS_G2_AFFINE_BYTES),
                 "BLS PoP signature cannot be identity point");

    // 1. Validate on-curve and prime-order subgroup membership ([r]P == O)
    uint8_t sub_g1[BLS_G1_AFFINE_BYTES] = {0U};
    const int32_t rc_sub_g1 = eosio::intrinsics::env_bls_g1_weighted_sum(
        reinterpret_cast<const char*>(finalizer_bls_96b.data()),
        static_cast<uint32_t>(BLS_G1_AFFINE_BYTES),
        reinterpret_cast<const char*>(BLS_SCALAR_R_LE_32B),
        32U,
        1U,
        reinterpret_cast<char*>(sub_g1),
        static_cast<uint32_t>(BLS_G1_AFFINE_BYTES)
    );
    eosio::check(
        rc_sub_g1 == 0 && is_all_zero(sub_g1, BLS_G1_AFFINE_BYTES),
        "BLS finalizer key failed on-curve or prime-order subgroup check"
    );

    uint8_t sub_g2[BLS_G2_AFFINE_BYTES] = {0U};
    const int32_t rc_sub_g2 = eosio::intrinsics::env_bls_g2_weighted_sum(
        reinterpret_cast<const char*>(bls_pop_192b.data()),
        static_cast<uint32_t>(BLS_G2_AFFINE_BYTES),
        reinterpret_cast<const char*>(BLS_SCALAR_R_LE_32B),
        32U,
        1U,
        reinterpret_cast<char*>(sub_g2),
        static_cast<uint32_t>(BLS_G2_AFFINE_BYTES)
    );
    eosio::check(
        rc_sub_g2 == 0 && is_all_zero(sub_g2, BLS_G2_AFFINE_BYTES),
        "BLS PoP signature failed on-curve or prime-order subgroup check"
    );

    // 2. RFC 9380 expand_message_xmd(SHA-256, msg = finalizer_bls_96b, DST = POP_CIPHERSUITE_ID, 256)
    static constexpr char   BLS_POP_DST[44] = "BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    static constexpr size_t BLS_POP_DST_LEN = 43U;

    uint8_t b0_in[64U + BLS_G1_AFFINE_BYTES + 3U + BLS_POP_DST_LEN + 1U] = {0U};
    std::memcpy(b0_in + 64U, finalizer_bls_96b.data(), BLS_G1_AFFINE_BYTES);
    b0_in[64U + BLS_G1_AFFINE_BYTES + 0U] = 0x01U; // 256 >> 8
    b0_in[64U + BLS_G1_AFFINE_BYTES + 1U] = 0x00U; // 256 & 0xFF
    b0_in[64U + BLS_G1_AFFINE_BYTES + 2U] = 0x00U;
    std::memcpy(b0_in + 64U + BLS_G1_AFFINE_BYTES + 3U, BLS_POP_DST, BLS_POP_DST_LEN);
    b0_in[64U + BLS_G1_AFFINE_BYTES + 3U + BLS_POP_DST_LEN] = static_cast<uint8_t>(BLS_POP_DST_LEN);

    const eosio::checksum256 b0 = eosio::sha256(
        reinterpret_cast<const char*>(b0_in),
        static_cast<uint32_t>(sizeof(b0_in))
    );

    uint8_t uniform_bytes[256] = {0U};
    uint8_t prev_bi[32]        = {0U};
    for (unsigned i = 1U; i <= 8U; ++i) {
        uint8_t bi_in[32U + 1U + BLS_POP_DST_LEN + 1U];
        for (size_t j = 0U; j < 32U; ++j) {
            bi_in[j] = static_cast<uint8_t>(b0.bytes[j] ^ prev_bi[j]);
        }
        bi_in[32U] = static_cast<uint8_t>(i);
        std::memcpy(bi_in + 33U, BLS_POP_DST, BLS_POP_DST_LEN);
        bi_in[33U + BLS_POP_DST_LEN] = static_cast<uint8_t>(BLS_POP_DST_LEN);

        const eosio::checksum256 bi = eosio::sha256(
            reinterpret_cast<const char*>(bi_in),
            static_cast<uint32_t>(sizeof(bi_in))
        );
        std::memcpy(prev_bi, bi.bytes.data(), 32U);
        std::memcpy(uniform_bytes + (i - 1U) * 32U, bi.bytes.data(), 32U);
    }

    // 3. Reduce 4x 64B big-endian chunks mod p via `bls_fp_mod` (which consumes 64B little-endian)
    uint8_t fp_elems[4][48] = {};
    for (size_t k = 0U; k < 4U; ++k) {
        uint8_t le_64[64];
        for (size_t j = 0U; j < 64U; ++j) {
            le_64[j] = uniform_bytes[k * 64U + (63U - j)];
        }
        const int32_t rc_mod = eosio::intrinsics::env_bls_fp_mod(
            reinterpret_cast<const char*>(le_64),
            64U,
            reinterpret_cast<char*>(fp_elems[k]),
            48U
        );
        eosio::check(rc_mod == 0, "bls_fp_mod failed during BLS PoP hash-to-field");
    }

    // 4. Map u0 = (fp0, fp1) and u1 = (fp2, fp3) to G2 and add: H(msg) = map(u0) + map(u1)
    uint8_t fp2_u0[96];
    uint8_t fp2_u1[96];
    std::memcpy(fp2_u0, fp_elems[0], 48U);
    std::memcpy(fp2_u0 + 48U, fp_elems[1], 48U);
    std::memcpy(fp2_u1, fp_elems[2], 48U);
    std::memcpy(fp2_u1 + 48U, fp_elems[3], 48U);

    uint8_t g2_p[BLS_G2_AFFINE_BYTES];
    uint8_t g2_q[BLS_G2_AFFINE_BYTES];
    uint8_t hashed_g2[BLS_G2_AFFINE_BYTES];
    eosio::check(
        eosio::intrinsics::env_bls_g2_map(
            reinterpret_cast<const char*>(fp2_u0), 96U,
            reinterpret_cast<char*>(g2_p), static_cast<uint32_t>(BLS_G2_AFFINE_BYTES)
        ) == 0,
        "bls_g2_map(u0) failed"
    );
    eosio::check(
        eosio::intrinsics::env_bls_g2_map(
            reinterpret_cast<const char*>(fp2_u1), 96U,
            reinterpret_cast<char*>(g2_q), static_cast<uint32_t>(BLS_G2_AFFINE_BYTES)
        ) == 0,
        "bls_g2_map(u1) failed"
    );
    eosio::check(
        eosio::intrinsics::env_bls_g2_add(
            reinterpret_cast<const char*>(g2_p), static_cast<uint32_t>(BLS_G2_AFFINE_BYTES),
            reinterpret_cast<const char*>(g2_q), static_cast<uint32_t>(BLS_G2_AFFINE_BYTES),
            reinterpret_cast<char*>(hashed_g2), static_cast<uint32_t>(BLS_G2_AFFINE_BYTES)
        ) == 0,
        "bls_g2_add failed"
    );

    // 5. Multi-pairing check: e(-G1, sig) * e(pk, hashed_g2) == 1_GT
    uint8_t g1_pairs[2U * BLS_G1_AFFINE_BYTES];
    uint8_t g2_pairs[2U * BLS_G2_AFFINE_BYTES];
    std::memcpy(g1_pairs, NEG_G1_ONE_AFFINE_LE, BLS_G1_AFFINE_BYTES);
    std::memcpy(g1_pairs + BLS_G1_AFFINE_BYTES, finalizer_bls_96b.data(), BLS_G1_AFFINE_BYTES);
    std::memcpy(g2_pairs, bls_pop_192b.data(), BLS_G2_AFFINE_BYTES);
    std::memcpy(g2_pairs + BLS_G2_AFFINE_BYTES, hashed_g2, BLS_G2_AFFINE_BYTES);

    uint8_t gt_out[576] = {0U};
    const int32_t rc_pair = eosio::intrinsics::env_bls_pairing(
        reinterpret_cast<const char*>(g1_pairs),
        static_cast<uint32_t>(sizeof(g1_pairs)),
        reinterpret_cast<const char*>(g2_pairs),
        static_cast<uint32_t>(sizeof(g2_pairs)),
        2U,
        reinterpret_cast<char*>(gt_out),
        576U
    );
    eosio::check(
        rc_pair == 0 && gt_out[0] == 1U && is_all_zero(gt_out + 1U, 575U),
        "BLS12-381 Proof-of-Possession pairing verification failed"
    );
}

} // namespace

void quantelope_system_contract::activate(eosio::checksum256 feature_digest) {
    eosio::require_auth(get_self());
    eosio::intrinsics::env_preactivate_feature(feature_digest.bytes.data());
}

void quantelope_system_contract::setwasmcfg(uint32_t max_linear_memory_init) {
    eosio::require_auth(get_self());
    const uint32_t effective_init = max_linear_memory_init < 65536U ? 524288U : max_linear_memory_init;
    const uint32_t vals[12] = {
        0U,             // version = 0
        4096U,          // max_mutable_global_bytes
        2048U,          // max_table_elements
        16384U,         // max_section_elements
        effective_init, // max_linear_memory_init
        16384U,         // max_func_local_bytes
        1024U,          // max_nested_structures
        8192U,          // max_symbol_bytes
        20971520U,      // max_module_bytes
        20971520U,      // max_code_bytes
        528U,           // max_pages
        251U            // max_call_depth
    };
    eosio::intrinsics::env_set_wasm_parameters_packed(vals, sizeof(vals));
}

void quantelope_system_contract::setpriv(eosio::name account, uint8_t is_priv) {
    eosio::require_auth(get_self());
    eosio::check(eosio::is_account(account), "account does not exist");
    eosio::intrinsics::env_set_privileged(account.value, is_priv != 0U);
}

void quantelope_system_contract::init(uint32_t version, eosio::symbol core) {
    eosio::require_auth(get_self());
    eosio::check(version == 0U, "unsupported system init version");
    eosio::check(core == SPAX_SYMBOL || core == SPX_SYMBOL, "core symbol must be 4,SPAX or 4,SPX");

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (!g_sgt.exists()) {
        global_state st;
        st.core_symbol = core;
        g_sgt.set(st, get_self());
    }
}

void quantelope_system_contract::buyrambytes(eosio::name payer, eosio::name receiver, uint32_t bytes) {
    eosio::require_auth(payer);
    eosio::check(eosio::is_account(receiver), "receiver account does not exist");
    eosio::check(bytes > 0U, "must purchase positive RAM bytes");
    eosio::check(bytes <= MAX_BUYRAMBYTES_PER_TX, "buyrambytes exceeds MAX_BUYRAMBYTES_PER_TX (1 MiB)");

    const uint64_t kib       = (static_cast<uint64_t>(bytes) + 1023ULL) / 1024ULL;
    const uint64_t fee_u64   = kib * static_cast<uint64_t>(RAM_PRICE_UNITS_PER_KIB);
    eosio::check(fee_u64 > 0ULL && fee_u64 <= static_cast<uint64_t>(eosio::asset::max_amount), "RAM fee overflow");
    const int64_t  fee_units = static_cast<int64_t>(fee_u64);

    int64_t ram_bytes = -1LL;
    int64_t net_w     = -1LL;
    int64_t cpu_w     = -1LL;
    eosio::intrinsics::env_get_resource_limits(receiver.value, &ram_bytes, &net_w, &cpu_w);
    if (ram_bytes >= 0LL) {
        const uint64_t updated = static_cast<uint64_t>(ram_bytes) + static_cast<uint64_t>(bytes);
        eosio::check(updated <= static_cast<uint64_t>(INT64_MAX), "RAM limit overflow");
        eosio::intrinsics::env_set_resource_limits(receiver.value, static_cast<int64_t>(updated), net_w, cpu_w);
    }

    global_state_singleton g_sgt(get_self(), get_self().value);
    const eosio::symbol active_sym = g_sgt.exists() ? g_sgt.get().core_symbol : SPAX_SYMBOL;

    if (payer != get_self() && eosio::is_account("eosio.token"_n)) {
        if (eosio::is_account("qrandom.para"_n)) {
            const int64_t bp_fee = static_cast<int64_t>(
                (static_cast<__uint128_t>(fee_units) * static_cast<__uint128_t>(RAM_FEE_BP_POOL_BPS)) / 10000ULL
            );
            const int64_t ram_fee = fee_units - bp_fee;
            if (bp_fee > 0LL) {
                eosio::action(
                    eosio::permission_level{payer, "active"_n},
                    "eosio.token"_n,
                    "transfer"_n,
                    std::make_tuple(payer, "qrandom.para"_n, eosio::asset(bp_fee, active_sym), std::string("ramfee_bp_pool"))
                ).send();
            }
            if (ram_fee > 0LL) {
                if (eosio::is_account("eosio.rex"_n)) {
                    eosio::action(
                        eosio::permission_level{payer, "active"_n},
                        "eosio.token"_n,
                        "transfer"_n,
                        std::make_tuple(payer, "eosio.rex"_n, eosio::asset(ram_fee, active_sym), std::string("ramfee_rex_pool"))
                    ).send();
                } else if (eosio::is_account("eosio.ram"_n)) {
                    eosio::action(
                        eosio::permission_level{payer, "active"_n},
                        "eosio.token"_n,
                        "transfer"_n,
                        std::make_tuple(payer, "eosio.ram"_n, eosio::asset(ram_fee, active_sym), std::string("buy ram"))
                    ).send();
                }
            }
        } else if (eosio::is_account("eosio.ram"_n)) {
            eosio::action(
                eosio::permission_level{payer, "active"_n},
                "eosio.token"_n,
                "transfer"_n,
                std::make_tuple(payer, "eosio.ram"_n, eosio::asset(fee_units, active_sym), std::string("buy ram"))
            ).send();
        }
    }
}

void quantelope_system_contract::buyram(eosio::name payer, eosio::name receiver, eosio::asset quant) {
    eosio::require_auth(payer);
    eosio::check(eosio::is_account(receiver), "receiver account does not exist");

    global_state_singleton g_sgt(get_self(), get_self().value);
    const eosio::symbol active_sym = g_sgt.exists() ? g_sgt.get().core_symbol : SPAX_SYMBOL;
    eosio::check(
        quant.is_valid() && quant.symbol == active_sym && quant.amount >= RAM_PRICE_UNITS_PER_KIB,
        "quant must be >= 0.0100 SPAX"
    );

    const uint64_t kib = static_cast<uint64_t>(quant.amount) / static_cast<uint64_t>(RAM_PRICE_UNITS_PER_KIB);
    const uint64_t bytes_u64 = kib * 1024ULL;
    eosio::check(bytes_u64 > 0ULL && bytes_u64 <= MAX_BUYRAMBYTES_PER_TX, "buyram exceeds MAX_BUYRAMBYTES_PER_TX (1 MiB)");
    const int64_t fee_units = static_cast<int64_t>(kib * static_cast<uint64_t>(RAM_PRICE_UNITS_PER_KIB));

    int64_t ram_bytes = -1LL;
    int64_t net_w     = -1LL;
    int64_t cpu_w     = -1LL;
    eosio::intrinsics::env_get_resource_limits(receiver.value, &ram_bytes, &net_w, &cpu_w);
    if (ram_bytes >= 0LL) {
        const uint64_t updated = static_cast<uint64_t>(ram_bytes) + bytes_u64;
        eosio::check(updated <= static_cast<uint64_t>(INT64_MAX), "RAM limit overflow");
        eosio::intrinsics::env_set_resource_limits(receiver.value, static_cast<int64_t>(updated), net_w, cpu_w);
    }

    if (payer != get_self() && eosio::is_account("eosio.token"_n)) {
        if (eosio::is_account("qrandom.para"_n)) {
            const int64_t bp_fee = static_cast<int64_t>(
                (static_cast<__uint128_t>(fee_units) * static_cast<__uint128_t>(RAM_FEE_BP_POOL_BPS)) / 10000ULL
            );
            const int64_t ram_fee = fee_units - bp_fee;
            if (bp_fee > 0LL) {
                eosio::action(
                    eosio::permission_level{payer, "active"_n},
                    "eosio.token"_n,
                    "transfer"_n,
                    std::make_tuple(payer, "qrandom.para"_n, eosio::asset(bp_fee, active_sym), std::string("ramfee_bp_pool"))
                ).send();
            }
            if (ram_fee > 0LL) {
                if (eosio::is_account("eosio.rex"_n)) {
                    eosio::action(
                        eosio::permission_level{payer, "active"_n},
                        "eosio.token"_n,
                        "transfer"_n,
                        std::make_tuple(payer, "eosio.rex"_n, eosio::asset(ram_fee, active_sym), std::string("ramfee_rex_pool"))
                    ).send();
                } else if (eosio::is_account("eosio.ram"_n)) {
                    eosio::action(
                        eosio::permission_level{payer, "active"_n},
                        "eosio.token"_n,
                        "transfer"_n,
                        std::make_tuple(payer, "eosio.ram"_n, eosio::asset(ram_fee, active_sym), std::string("buy ram"))
                    ).send();
                }
            }
        } else if (eosio::is_account("eosio.ram"_n)) {
            eosio::action(
                eosio::permission_level{payer, "active"_n},
                "eosio.token"_n,
                "transfer"_n,
                std::make_tuple(payer, "eosio.ram"_n, eosio::asset(fee_units, active_sym), std::string("buy ram"))
            ).send();
        }
    }
}

void quantelope_system_contract::migratesym(std::vector<eosio::name> delband_scopes) {
    eosio::require_auth(get_self());

    global_state_singleton g_sgt(get_self(), get_self().value);
    global_state st = g_sgt.get_or_default(global_state{});
    st.core_symbol = SPAX_SYMBOL;
    g_sgt.set(st, get_self());

    for (const auto& scope_acct : delband_scopes) {
        del_bandwidth_table del_tbl(get_self(), scope_acct.value);
        for (auto it = del_tbl.begin(); it != del_tbl.end(); ++it) {
            if (it->net_weight.symbol == SPX_SYMBOL || it->cpu_weight.symbol == SPX_SYMBOL) {
                del_tbl.modify(it, eosio::same_payer, [&](auto& r) {
                    if (r.net_weight.symbol == SPX_SYMBOL) {
                        r.net_weight = eosio::asset(r.net_weight.amount, SPAX_SYMBOL);
                    }
                    if (r.cpu_weight.symbol == SPX_SYMBOL) {
                        r.cpu_weight = eosio::asset(r.cpu_weight.amount, SPAX_SYMBOL);
                    }
                });
            }
        }
    }
}

void quantelope_system_contract::delegatebw(
    eosio::name  from,
    eosio::name  receiver,
    eosio::asset stake_net_quantity,
    eosio::asset stake_cpu_quantity,
    bool         transfer
) {
    eosio::require_auth(from);
    eosio::check(eosio::is_account(receiver), "receiver account does not exist");
    global_state_singleton g_sgt(get_self(), get_self().value);
    const eosio::symbol active_sym = g_sgt.exists() ? g_sgt.get().core_symbol : SPAX_SYMBOL;
    eosio::check(stake_net_quantity.symbol == active_sym && stake_cpu_quantity.symbol == active_sym,
                 "stake quantity symbol mismatch with core_symbol");
    eosio::check(stake_net_quantity.amount >= 0LL && stake_cpu_quantity.amount >= 0LL,
                 "cannot stake negative amount");
    eosio::check(
        stake_net_quantity.amount <= eosio::asset::max_amount - stake_cpu_quantity.amount,
        "stake amount overflow"
    );
    const int64_t total_amt = stake_net_quantity.amount + stake_cpu_quantity.amount;
    eosio::check(total_amt > 0LL, "must stake a positive amount");

    const eosio::name owner = transfer ? receiver : from;
    if (transfer) {
        eosio::check(from != receiver, "cannot transfer to self while delegating");
    }

    del_bandwidth_table del_tbl(get_self(), owner.value);
    auto dit = del_tbl.find(receiver.value);
    if (dit == del_tbl.end()) {
        del_tbl.emplace(from, [&](auto& r) {
            r.from       = owner;
            r.to         = receiver;
            r.net_weight = stake_net_quantity;
            r.cpu_weight = stake_cpu_quantity;
        });
    } else {
        eosio::check(
            dit->net_weight.amount <= eosio::asset::max_amount - stake_net_quantity.amount &&
            dit->cpu_weight.amount <= eosio::asset::max_amount - stake_cpu_quantity.amount,
            "delegated bandwidth overflow"
        );
        del_tbl.modify(dit, eosio::same_payer, [&](auto& r) {
            r.net_weight += stake_net_quantity;
            r.cpu_weight += stake_cpu_quantity;
        });
    }

    if (!transfer && from != receiver) {
        inbound_del_table inbnd_tbl(get_self(), get_self().value);
        auto ib_it = inbnd_tbl.find(receiver.value);
        if (ib_it == inbnd_tbl.end()) {
            inbnd_tbl.emplace(from, [&](auto& r) {
                r.receiver   = receiver;
                r.net_weight = stake_net_quantity.amount;
                r.cpu_weight = stake_cpu_quantity.amount;
            });
        } else {
            eosio::check(
                ib_it->net_weight <= eosio::asset::max_amount - stake_net_quantity.amount &&
                ib_it->cpu_weight <= eosio::asset::max_amount - stake_cpu_quantity.amount,
                "inbound delegated bandwidth overflow"
            );
            inbnd_tbl.modify(ib_it, eosio::same_payer, [&](auto& r) {
                r.net_weight += stake_net_quantity.amount;
                r.cpu_weight += stake_cpu_quantity.amount;
            });
        }

        inbound_src_table src_tbl(get_self(), receiver.value);
        auto src_it = src_tbl.find(from.value);
        if (src_it == src_tbl.end()) {
            src_tbl.emplace(from, [&](auto& r) {
                r.delegator  = from;
                r.net_weight = stake_net_quantity.amount;
                r.cpu_weight = stake_cpu_quantity.amount;
            });
        } else {
            eosio::check(
                src_it->net_weight <= eosio::asset::max_amount - stake_net_quantity.amount &&
                src_it->cpu_weight <= eosio::asset::max_amount - stake_cpu_quantity.amount,
                "inbound source delegated bandwidth overflow"
            );
            src_tbl.modify(src_it, eosio::same_payer, [&](auto& r) {
                r.net_weight += stake_net_quantity.amount;
                r.cpu_weight += stake_cpu_quantity.amount;
            });
        }
    }

    voters_table voters(get_self(), get_self().value);
    auto vit = voters.find(owner.value);
    std::vector<eosio::name> active_voted_prods;
    if (vit == voters.end()) {
        voters.emplace(from, [&](auto& v) {
            v.owner  = owner;
            v.staked = total_amt;
        });
    } else {
        eosio::check(vit->staked <= eosio::asset::max_amount - total_amt, "voter total staked overflow");
        active_voted_prods = vit->producers;
        voters.modify(vit, eosio::same_payer, [&](auto& v) {
            v.staked += total_amt;
        });
    }

    if (!active_voted_prods.empty()) {
        producers_table prods(get_self(), get_self().value);
        const uint64_t delta_votes = static_cast<uint64_t>(total_amt);
        for (const auto& prod : active_voted_prods) {
            auto pit = prods.find(prod.value);
            if (pit != prods.end()) {
                prods.modify(pit, eosio::same_payer, [&](auto& p) {
                    p.total_votes += delta_votes;
                });
            }
        }
        if (g_sgt.exists() && g_sgt.get().savanna_active &&
            collect_scheduled_candidates(true).size() >= 3U) {
            push_schedules_internal(from, true);
        }
    }

    int64_t ram_bytes = -1LL;
    int64_t net_w     = -1LL;
    int64_t cpu_w     = -1LL;
    eosio::intrinsics::env_get_resource_limits(receiver.value, &ram_bytes, &net_w, &cpu_w);
    // Ordinary delegation MUST NEVER materialize or reduce an existing negative/unlimited (-1) weight dimension.
    // Intentional conversion of PQC/system accounts from -1 to finite weights uses eosio::setunlimited(false) or eosio::setacctwgt.
    int64_t next_net = net_w;
    if (net_w >= 0LL) {
        eosio::check(net_w <= INT64_MAX - stake_net_quantity.amount, "resource net_weight overflow");
        next_net = net_w + stake_net_quantity.amount;
    }
    int64_t next_cpu = cpu_w;
    if (cpu_w >= 0LL) {
        eosio::check(cpu_w <= INT64_MAX - stake_cpu_quantity.amount, "resource cpu_weight overflow");
        next_cpu = cpu_w + stake_cpu_quantity.amount;
    }
    if (next_net != net_w || next_cpu != cpu_w) {
        eosio::intrinsics::env_set_resource_limits(receiver.value, ram_bytes, next_net, next_cpu);
    }

    if (from != get_self() && eosio::is_account("eosio.stake"_n) && eosio::is_account("eosio.token"_n)) {
        eosio::action(
            eosio::permission_level{from, "active"_n},
            "eosio.token"_n,
            "transfer"_n,
            std::make_tuple(from, "eosio.stake"_n, eosio::asset(total_amt, active_sym), std::string("stake bandwidth"))
        ).send();
    }
}

void quantelope_system_contract::undelegatebw(
    eosio::name  from,
    eosio::name  receiver,
    eosio::asset unstake_net_quantity,
    eosio::asset unstake_cpu_quantity
) {
    eosio::require_auth(from);
    eosio::check(from != get_self(), "eosio system account cannot undelegatebw");
    eosio::check(eosio::is_account(receiver), "receiver account does not exist");

    global_state_singleton g_sgt(get_self(), get_self().value);
    const eosio::symbol active_sym = g_sgt.exists() ? g_sgt.get().core_symbol : SPAX_SYMBOL;
    eosio::check(
        unstake_net_quantity.is_valid() && unstake_cpu_quantity.is_valid(),
        "invalid unstake asset"
    );
    eosio::check(
        unstake_net_quantity.symbol == active_sym && unstake_cpu_quantity.symbol == active_sym,
        "unstake quantity symbol mismatch with core_symbol"
    );
    eosio::check(
        unstake_net_quantity.amount >= 0LL && unstake_cpu_quantity.amount >= 0LL,
        "cannot unstake negative amount"
    );
    eosio::check(
        unstake_net_quantity.amount <= eosio::asset::max_amount - unstake_cpu_quantity.amount,
        "unstake amount overflow"
    );
    const int64_t total_unstake = unstake_net_quantity.amount + unstake_cpu_quantity.amount;
    eosio::check(total_unstake > 0LL, "must unstake a positive amount");

    del_bandwidth_table del_tbl(get_self(), from.value);
    auto dit = del_tbl.find(receiver.value);
    eosio::check(dit != del_tbl.end(), "no delegated bandwidth found from caller to receiver");
    eosio::check(
        dit->net_weight.symbol == active_sym && dit->cpu_weight.symbol == active_sym,
        "delegated bandwidth symbol mismatch"
    );
    eosio::check(unstake_net_quantity.amount <= dit->net_weight.amount, "cannot unstake more NET than delegated");
    eosio::check(unstake_cpu_quantity.amount <= dit->cpu_weight.amount, "cannot unstake more CPU than delegated");

    voters_table voters(get_self(), get_self().value);
    auto vit = voters.find(from.value);
    eosio::check(vit != voters.end() && vit->staked >= total_unstake, "voter staked balance underflow");

    // Enforce validator own-bond floor (`valgate.min_validator_spax_units`) BEFORE any mutation
    // on any producer that is approved (`producers.approved`) OR slashed (`prodmeta.slashed`).
    // Full exit below the 100k SPAX floor requires `rmvproducer` / `approveprod(p, false)` while unslashed + 72h `refund`.
    valgate_singleton vg_sgt(get_self(), get_self().value);
    const auto vg = vg_sgt.get_or_default(validator_gate_config{});
    if (vg.enforce_validator_bond && vg.min_validator_spax_units > 0LL) {
        producers_table prods_chk(get_self(), get_self().value);
        prodmeta_table  pmeta_chk(get_self(), get_self().value);
        const auto pit_chk = prods_chk.find(from.value);
        const auto mit_chk = pmeta_chk.find(from.value);
        const bool is_approved_prod = (pit_chk != prods_chk.end() && pit_chk->approved);
        const bool is_slashed_prod  = (mit_chk != pmeta_chk.end() && mit_chk->slashed);
        if (is_approved_prod || is_slashed_prod) {
            const int64_t cur_own_bond = get_producer_own_bond_units(get_self(), from);
            eosio::check(
                cur_own_bond >= total_unstake && (cur_own_bond - total_unstake) >= vg.min_validator_spax_units,
                "approved or slashed validator cannot unstake below min_validator_spax_units own-bond"
            );
        }
    }

    // Pre-check `refunds` accumulation bounds so `refund()` can never overflow `asset::max_amount`
    refunds_table refunds_tbl(get_self(), from.value);
    auto rit = refunds_tbl.find(from.value);
    if (rit != refunds_tbl.end()) {
        eosio::check(
            rit->net_amount.symbol == active_sym && rit->cpu_amount.symbol == active_sym,
            "existing refund request symbol mismatch"
        );
        eosio::check(
            rit->net_amount.amount <= eosio::asset::max_amount - unstake_net_quantity.amount &&
            rit->cpu_amount.amount <= eosio::asset::max_amount - unstake_cpu_quantity.amount,
            "refund request accumulation overflow"
        );
        const int64_t next_ref_net = rit->net_amount.amount + unstake_net_quantity.amount;
        const int64_t next_ref_cpu = rit->cpu_amount.amount + unstake_cpu_quantity.amount;
        eosio::check(
            next_ref_net <= eosio::asset::max_amount - next_ref_cpu,
            "refund total amount exceeds asset::max_amount"
        );
    }

    // Mutate `delband`
    const int64_t rem_net = dit->net_weight.amount - unstake_net_quantity.amount;
    const int64_t rem_cpu = dit->cpu_weight.amount - unstake_cpu_quantity.amount;
    if (rem_net == 0LL && rem_cpu == 0LL) {
        del_tbl.erase(dit);
    } else {
        del_tbl.modify(dit, eosio::same_payer, [&](auto& r) {
            r.net_weight.amount = rem_net;
            r.cpu_weight.amount = rem_cpu;
        });
    }

    if (from != receiver) {
        int64_t deducted_inb_net = 0LL;
        int64_t deducted_inb_cpu = 0LL;
        inbound_src_table src_tbl(get_self(), receiver.value);
        auto src_it = src_tbl.find(from.value);
        if (src_it != src_tbl.end()) {
            deducted_inb_net = (src_it->net_weight >= unstake_net_quantity.amount)
                ? unstake_net_quantity.amount
                : (src_it->net_weight > 0LL ? src_it->net_weight : 0LL);
            deducted_inb_cpu = (src_it->cpu_weight >= unstake_cpu_quantity.amount)
                ? unstake_cpu_quantity.amount
                : (src_it->cpu_weight > 0LL ? src_it->cpu_weight : 0LL);
            const int64_t next_src_net = src_it->net_weight - deducted_inb_net;
            const int64_t next_src_cpu = src_it->cpu_weight - deducted_inb_cpu;
            if (next_src_net == 0LL && next_src_cpu == 0LL) {
                src_tbl.erase(src_it);
            } else {
                src_tbl.modify(src_it, eosio::same_payer, [&](auto& r) {
                    r.net_weight = next_src_net;
                    r.cpu_weight = next_src_cpu;
                });
            }

            inbound_del_table inbnd_tbl(get_self(), get_self().value);
            auto ib_it = inbnd_tbl.find(receiver.value);
            if (ib_it != inbnd_tbl.end()) {
                const int64_t next_ib_net = (ib_it->net_weight > deducted_inb_net)
                    ? (ib_it->net_weight - deducted_inb_net)
                    : 0LL;
                const int64_t next_ib_cpu = (ib_it->cpu_weight > deducted_inb_cpu)
                    ? (ib_it->cpu_weight - deducted_inb_cpu)
                    : 0LL;
                if (next_ib_net == 0LL && next_ib_cpu == 0LL) {
                    inbnd_tbl.erase(ib_it);
                } else {
                    inbnd_tbl.modify(ib_it, eosio::same_payer, [&](auto& r) {
                        r.net_weight = next_ib_net;
                        r.cpu_weight = next_ib_cpu;
                    });
                }
            }
        }
        const int64_t rem_untracked_net = unstake_net_quantity.amount - deducted_inb_net;
        const int64_t rem_untracked_cpu = unstake_cpu_quantity.amount - deducted_inb_cpu;
        if (rem_untracked_net > 0LL || rem_untracked_cpu > 0LL) {
            unlim_snap_table snap_tbl(get_self(), get_self().value);
            auto sn_it = snap_tbl.find(receiver.value);
            if (sn_it != snap_tbl.end()) {
                const int64_t next_sn_net = (sn_it->untracked_net_weight > rem_untracked_net)
                    ? (sn_it->untracked_net_weight - rem_untracked_net)
                    : 0LL;
                const int64_t next_sn_cpu = (sn_it->untracked_cpu_weight > rem_untracked_cpu)
                    ? (sn_it->untracked_cpu_weight - rem_untracked_cpu)
                    : 0LL;
                if (next_sn_net == 0LL && next_sn_cpu == 0LL) {
                    snap_tbl.erase(sn_it);
                } else {
                    snap_tbl.modify(sn_it, eosio::same_payer, [&](auto& r) {
                        r.untracked_net_weight = next_sn_net;
                        r.untracked_cpu_weight = next_sn_cpu;
                    });
                }
            }
        }
    }

    // Mutate `voters` and propagate reduced vote weight
    const std::vector<eosio::name> active_voted_prods = vit->producers;
    voters.modify(vit, eosio::same_payer, [&](auto& v) {
        v.staked -= total_unstake;
    });

    if (!active_voted_prods.empty()) {
        producers_table prods(get_self(), get_self().value);
        const uint64_t delta_votes = static_cast<uint64_t>(total_unstake);
        for (const auto& prod : active_voted_prods) {
            auto pit = prods.find(prod.value);
            if (pit != prods.end()) {
                prods.modify(pit, eosio::same_payer, [&](auto& p) {
                    p.total_votes = (p.total_votes >= delta_votes) ? (p.total_votes - delta_votes) : 0ULL;
                });
            }
        }
        if (g_sgt.exists() && g_sgt.get().savanna_active &&
            collect_scheduled_candidates(true).size() >= 3U) {
            push_schedules_internal(from, true);
        }
    }

    // Update receiver resource limits
    int64_t ram_bytes = -1LL;
    int64_t net_w     = -1LL;
    int64_t cpu_w     = -1LL;
    eosio::intrinsics::env_get_resource_limits(receiver.value, &ram_bytes, &net_w, &cpu_w);
    const int64_t next_net = (net_w < 0LL)
        ? net_w
        : ((net_w > unstake_net_quantity.amount) ? (net_w - unstake_net_quantity.amount) : 0LL);
    const int64_t next_cpu = (cpu_w < 0LL)
        ? cpu_w
        : ((cpu_w > unstake_cpu_quantity.amount) ? (cpu_w - unstake_cpu_quantity.amount) : 0LL);
    eosio::intrinsics::env_set_resource_limits(receiver.value, ram_bytes, next_net, next_cpu);

    // Record / reset 72-hour delayed refund request
    const eosio::time_point_sec now_sec(eosio::current_time_point());
    if (rit == refunds_tbl.end()) {
        refunds_tbl.emplace(from, [&](auto& req) {
            req.owner        = from;
            req.request_time = now_sec;
            req.net_amount   = unstake_net_quantity;
            req.cpu_amount   = unstake_cpu_quantity;
        });
    } else {
        refunds_tbl.modify(rit, eosio::same_payer, [&](auto& req) {
            req.request_time = now_sec;
            req.net_amount  += unstake_net_quantity;
            req.cpu_amount  += unstake_cpu_quantity;
        });
    }
}

void quantelope_system_contract::refund(eosio::name owner) {
    eosio::require_auth(owner);
    prodmeta_table pmeta(get_self(), get_self().value);
    const auto mit = pmeta.find(owner.value);
    eosio::check(
        mit == pmeta.end() || !mit->slashed,
        "slashed validator refund is frozen while slashed"
    );
    refunds_table refunds_tbl(get_self(), owner.value);
    auto rit = refunds_tbl.find(owner.value);
    eosio::check(rit != refunds_tbl.end(), "refund request not found");

    const uint64_t now_sec    = static_cast<uint64_t>(eosio::current_time_point().sec_since_epoch());
    const uint64_t mature_sec = static_cast<uint64_t>(rit->request_time.sec_since_epoch()) +
                                static_cast<uint64_t>(REFUND_DELAY_SEC);
    eosio::check(now_sec >= mature_sec, "refund is not available yet (72h unbonding delay)");

    eosio::check(
        rit->net_amount.is_valid() && rit->cpu_amount.is_valid() &&
        rit->net_amount.symbol == rit->cpu_amount.symbol &&
        rit->net_amount.amount >= 0LL && rit->cpu_amount.amount >= 0LL &&
        rit->net_amount.amount <= eosio::asset::max_amount - rit->cpu_amount.amount,
        "invalid refund asset state"
    );
    const eosio::asset total_refund(rit->net_amount.amount + rit->cpu_amount.amount, rit->net_amount.symbol);
    eosio::check(total_refund.amount > 0LL, "refund amount must be positive");

    // CEI: erase refund row before privileged inline transfer from `eosio.stake`
    refunds_tbl.erase(rit);

    if (owner != get_self() && eosio::is_account("eosio.stake"_n) && eosio::is_account("eosio.token"_n)) {
        eosio::action(
            eosio::permission_level{"eosio.stake"_n, "active"_n},
            "eosio.token"_n,
            "transfer"_n,
            std::make_tuple("eosio.stake"_n, owner, total_refund, std::string("unstake"))
        ).send();
    }
}

void quantelope_system_contract::regproducer(
    eosio::name       producer,
    eosio::public_key classical_key,
    eosio::public_key pq_block_key,
    std::string       url,
    uint16_t          location
) {
    eosio::require_auth(producer);
    eosio::check(url.size() <= 512U, "url too long");
    eosio::check(is_valid_hybrid_keys(classical_key, pq_block_key),
                 "regproducer requires 1x classical K1/R1 key and 1x PUB_MLDSA65_ key");

    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    bool row_approved = false;
    bool row_has_pq   = false;
    if (pit == prods.end()) {
        prods.emplace(producer, [&](auto& p) {
            p.owner         = producer;
            p.classical_key = classical_key;
            p.pq_block_key  = pq_block_key;
            p.url           = std::move(url);
            p.location      = location;
            p.is_active     = true;
            p.approved      = false;
        });
    } else {
        row_approved = pit->approved;
        row_has_pq   = pit->has_pq_finkey;
        prods.modify(pit, eosio::same_payer, [&](auto& p) {
            p.classical_key = classical_key;
            p.pq_block_key  = pq_block_key;
            p.url           = std::move(url);
            p.location      = location;
            p.is_active     = true;
        });
    }

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active &&
        row_approved && row_has_pq &&
        collect_scheduled_candidates(true).size() >= 3U) {
        push_schedules_internal(producer, true);
    }
}

void quantelope_system_contract::approveprod(eosio::name producer, bool approved) {
    eosio::require_auth(get_self());
    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    eosio::check(pit != prods.end(), "producer not registered");

    if (approved) {
        prodmeta_table pmeta(get_self(), get_self().value);
        auto m_it = pmeta.find(producer.value);
        eosio::check(m_it == pmeta.end() || !m_it->slashed, "cannot approve slashed producer; clear slash first");
    }

    global_state_singleton g_sgt(get_self(), get_self().value);
    const bool savanna_on = g_sgt.exists() && g_sgt.get().savanna_active;
    if (savanna_on && !approved) {
        const auto cur_cands = collect_scheduled_candidates(true);
        size_t remaining = 0U;
        for (const auto& c : cur_cands) {
            if (c.owner != producer) {
                ++remaining;
            }
        }
        // Also count any eligible standby producer that would step in if `producer` leaves a capped group
        if (remaining < 3U) {
            prods.modify(pit, get_self(), [&](auto& p) { p.approved = false; });
            const size_t after_cnt = collect_scheduled_candidates(true).size();
            if (after_cnt < 3U) {
                prods.modify(pit, get_self(), [&](auto& p) { p.approved = true; });
                eosio::check(false, "cannot unapprove below 3 active approved finalizers");
            }
            push_schedules_internal(get_self(), true);
            return;
        }
    }

    prods.modify(pit, get_self(), [&](auto& p) {
        p.approved = approved;
    });

    if (savanna_on) {
        const auto next_cands = collect_scheduled_candidates(true);
        if (!approved) {
            eosio::check(next_cands.size() >= 3U, "cannot unapprove below 3 active approved finalizers");
            push_schedules_internal(get_self(), true);
        } else if (next_cands.size() >= 3U) {
            push_schedules_internal(get_self(), true);
        }
    }
}

void quantelope_system_contract::rmvproducer(eosio::name producer) {
    eosio::require_auth(get_self());
    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    eosio::check(pit != prods.end(), "producer not registered");

    global_state_singleton g_sgt(get_self(), get_self().value);
    const bool savanna_on = g_sgt.exists() && g_sgt.get().savanna_active;
    if (savanna_on) {
        const bool prev_active   = pit->is_active;
        const bool prev_approved = pit->approved;
        prods.modify(pit, get_self(), [&](auto& p) {
            p.is_active = false;
            p.approved  = false;
        });
        const size_t after_cnt = collect_scheduled_candidates(true).size();
        if (after_cnt < 3U) {
            prods.modify(pit, get_self(), [&](auto& p) {
                p.is_active = prev_active;
                p.approved  = prev_approved;
            });
            eosio::check(false, "need >= 3 active approved hybrid-keyed PQ finalizer producers");
        }
        push_schedules_internal(get_self(), true);
        return;
    }

    prods.modify(pit, get_self(), [&](auto& p) {
        p.is_active = false;
        p.approved  = false;
    });
}

void quantelope_system_contract::regfinkey(
    eosio::name          producer,
    std::vector<uint8_t> finalizer_bls_96b,
    std::vector<uint8_t> bls_pop_sig
) {
    eosio::require_auth(producer);
    eosio::check(finalizer_bls_96b.size() == BLS_G1_AFFINE_BYTES, "BLS finalizer key must be 96 bytes");
    eosio::check(!bls_pop_sig.empty(), "BLS proof-of-possession signature required");

    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    eosio::check(pit != prods.end(), "producer not registered; call regproducer first");

    global_state_singleton g_sgt(get_self(), get_self().value);
    const auto g = g_sgt.get_or_default(global_state{});
    eosio::check(
        !g.savanna_active && !pit->has_pq_finkey,
        "use regpqfinkey once PQ finalizer keys are active"
    );

    valgate_singleton vg_sgt(get_self(), get_self().value);
    const auto vg = vg_sgt.get_or_default(validator_gate_config{});
    if (vg.enforce_validator_bond || bls_pop_sig.size() == BLS_G2_AFFINE_BYTES) {
        verify_bls_pop_onchain(finalizer_bls_96b, bls_pop_sig);
    }

    for (auto it = prods.begin(); it != prods.end(); ++it) {
        if (it->owner != producer && it->finalizer_bls_96b == finalizer_bls_96b) {
            eosio::check(false, "duplicate BLS finalizer key across producers");
        }
    }

    const bool is_approved_active = pit->approved && pit->is_active;
    prods.modify(pit, eosio::same_payer, [&](auto& p) {
        p.finalizer_bls_96b = std::move(finalizer_bls_96b);
        p.has_finkey        = true;
    });

    if (is_approved_active && count_eligible_candidates(prods, false) >= 3U) {
        push_schedules_internal(producer, false);
    }
}

void quantelope_system_contract::regpqfinkey(
    eosio::name          producer,
    std::vector<uint8_t> finalizer_bls_96b,
    std::vector<uint8_t> pq_raw_pk_1952b,
    std::vector<uint8_t> pq_pop_sig_3309b
) {
    eosio::require_auth(producer);
    valgate_singleton vg_sgt(get_self(), get_self().value);
    const auto vg = vg_sgt.get_or_default(validator_gate_config{});
    if (vg.enforce_validator_bond && !eosio::has_auth(get_self())) {
        eosio::check(
            false,
            "regpqfinkey without BLS PoP disabled while enforce_validator_bond is active; call regpqfinkey2"
        );
    }
    regpqfinkey_apply(
        producer,
        std::move(finalizer_bls_96b),
        std::move(pq_raw_pk_1952b),
        std::move(pq_pop_sig_3309b)
    );
}

void quantelope_system_contract::regpqfinkey2(
    eosio::name          producer,
    std::vector<uint8_t> finalizer_bls_96b,
    std::vector<uint8_t> bls_pop_192b,
    std::vector<uint8_t> pq_raw_pk_1952b,
    std::vector<uint8_t> pq_pop_sig_3309b
) {
    eosio::require_auth(producer);
    verify_bls_pop_onchain(finalizer_bls_96b, bls_pop_192b);
    regpqfinkey_apply(
        producer,
        std::move(finalizer_bls_96b),
        std::move(pq_raw_pk_1952b),
        std::move(pq_pop_sig_3309b)
    );
}

void quantelope_system_contract::regpqfinkey_apply(
    eosio::name          producer,
    std::vector<uint8_t> finalizer_bls_96b,
    std::vector<uint8_t> pq_raw_pk_1952b,
    std::vector<uint8_t> pq_pop_sig_3309b
) {
    eosio::check(finalizer_bls_96b.size() == BLS_G1_AFFINE_BYTES, "finalizer BLS key must be 96 bytes");
    eosio::check(pq_raw_pk_1952b.size() == MLDSA65_PK_BYTES, "ML-DSA-65 finalizer key must be 1952 bytes");
    eosio::check(pq_pop_sig_3309b.size() == MLDSA65_SIG_BYTES, "ML-DSA-65 PoP signature must be 3309 bytes");

    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    eosio::check(pit != prods.end(), "producer not registered; call regproducer first");

    for (auto it = prods.begin(); it != prods.end(); ++it) {
        if (it->owner != producer) {
            eosio::check(it->finalizer_bls_96b != finalizer_bls_96b, "duplicate BLS finalizer key");
            eosio::check(it->pq_raw_pk_1952b != pq_raw_pk_1952b, "duplicate ML-DSA-65 finalizer key");
        }
    }

    // Reconstruct exact C++ pqc_core::compute_pq_finalizer_pop_digest preimage:
    //   "QUANTELOPE_PQFIN_POP_V1" (23B) || LE64(producer.value) (8B) || pq_raw_pk_1952b (1952B)
    static constexpr char POP_PREFIX[24] = "QUANTELOPE_PQFIN_POP_V1";
    static constexpr char POP_CTX[16]    = "sp8de.qc.pop:v1";

    std::vector<uint8_t> preimage;
    preimage.reserve(23U + 8U + MLDSA65_PK_BYTES);
    preimage.insert(preimage.end(), POP_PREFIX, POP_PREFIX + 23U);
    for (unsigned i = 0U; i < 8U; ++i) {
        preimage.push_back(static_cast<uint8_t>((producer.value >> (8U * i)) & 0xFFU));
    }
    preimage.insert(preimage.end(), pq_raw_pk_1952b.begin(), pq_raw_pk_1952b.end());

    const eosio::checksum256 pop_dig = eosio::sha256(reinterpret_cast<const char*>(preimage.data()), static_cast<uint32_t>(preimage.size()));
    eosio::assert_mldsa65(
        pq_raw_pk_1952b.data(),
        static_cast<uint32_t>(pq_raw_pk_1952b.size()),
        pop_dig.data(),
        32U,
        POP_CTX,
        15U,
        pq_pop_sig_3309b.data(),
        static_cast<uint32_t>(pq_pop_sig_3309b.size())
    );

    const bool is_approved_active = pit->approved && pit->is_active;
    prods.modify(pit, eosio::same_payer, [&](auto& p) {
        p.finalizer_bls_96b = std::move(finalizer_bls_96b);
        p.pq_raw_pk_1952b   = std::move(pq_raw_pk_1952b);
        p.has_finkey        = true;
        p.has_pq_finkey     = true;
    });

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active &&
        is_approved_active &&
        collect_scheduled_candidates(true).size() >= 3U) {
        push_schedules_internal(producer, true);
    }
}

void quantelope_system_contract::voteproducer(
    eosio::name              voter,
    eosio::name              proxy,
    std::vector<eosio::name> producers
) {
    eosio::require_auth(voter);
    eosio::check(proxy == eosio::name(0ULL), "voting proxies disabled");
    eosio::check(producers.size() <= 30U, "too many producers voted");
    for (size_t i = 1U; i < producers.size(); ++i) {
        eosio::check(producers[i - 1U] < producers[i], "producer votes must be strictly sorted and unique");
    }

    voters_table voters(get_self(), get_self().value);
    auto vit = voters.find(voter.value);
    eosio::check(
        vit != voters.end() && vit->staked > 0LL,
        "voter must stake bandwidth via delegatebw before voting"
    );
    const uint64_t weight = static_cast<uint64_t>(vit->staked);

    producers_table prods(get_self(), get_self().value);
    for (const auto& prev_p : vit->producers) {
        auto pit = prods.find(prev_p.value);
        if (pit != prods.end()) {
            prods.modify(pit, eosio::same_payer, [&](auto& p) {
                p.total_votes = (p.total_votes >= weight) ? (p.total_votes - weight) : 0ULL;
            });
        }
    }

    for (const auto& target : producers) {
        auto pit = prods.find(target.value);
        eosio::check(pit != prods.end() && pit->is_active && pit->approved, "voted producer is not active and approved");
        prods.modify(pit, eosio::same_payer, [&](auto& p) {
            p.total_votes += weight;
        });
    }

    voters.modify(vit, eosio::same_payer, [&](auto& v) {
        v.producers = std::move(producers);
    });

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active &&
        collect_scheduled_candidates(true).size() >= 3U) {
        push_schedules_internal(voter, true);
    }
}

void quantelope_system_contract::switchtosvnn() {
    eosio::require_auth(get_self());
    push_schedules_internal(get_self(), true);

    global_state_singleton g_sgt(get_self(), get_self().value);
    global_state st = g_sgt.get_or_default();
    st.savanna_active    = true;
    st.policy_generation += 1ULL;
    g_sgt.set(st, get_self());
}

void quantelope_system_contract::setvalgate(
    bool    enforce_validator_bond,
    int64_t min_validator_spax_units,
    bool    enforce_operator_group_cap,
    uint8_t max_validators_per_group
) {
    eosio::require_auth(get_self());
    eosio::check(
        min_validator_spax_units >= 0LL && min_validator_spax_units <= eosio::asset::max_amount,
        "min_validator_spax_units out of range"
    );
    eosio::check(
        max_validators_per_group >= 1U && max_validators_per_group <= static_cast<uint8_t>(MAX_FINALIZERS),
        "max_validators_per_group must be in [1..7]"
    );

    valgate_singleton vg_sgt(get_self(), get_self().value);
    const bool had_prev = vg_sgt.exists();
    const validator_gate_config prev_cfg = vg_sgt.get_or_default(validator_gate_config{});
    validator_gate_config cfg{};
    cfg.enforce_validator_bond     = enforce_validator_bond;
    cfg.min_validator_spax_units   = min_validator_spax_units;
    cfg.enforce_operator_group_cap = enforce_operator_group_cap;
    cfg.max_validators_per_group   = max_validators_per_group;
    vg_sgt.set(cfg, get_self());

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active) {
        if (collect_scheduled_candidates(true).size() < 3U) {
            if (had_prev) {
                vg_sgt.set(prev_cfg, get_self());
            } else {
                vg_sgt.remove();
            }
            eosio::check(false, "setvalgate would drop eligible active finalizers below 3");
        }
        push_schedules_internal(get_self(), true);
    }
}

void quantelope_system_contract::setprodgroup(
    eosio::name caller,
    eosio::name producer,
    eosio::name operator_group_id
) {
    eosio::require_auth(caller);
    eosio::check(producer != eosio::name(0ULL), "producer required");
    eosio::check(operator_group_id != eosio::name(0ULL), "operator_group_id required");
    eosio::check(
        caller == get_self() || caller == producer,
        "setprodgroup requires eosio or unapproved producer authority"
    );

    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    if (caller != get_self()) {
        eosio::check(
            pit == prods.end() || !pit->approved,
            "approved producer cannot self-reassign operator_group_id without eosio approval"
        );
    }

    prodmeta_table pmeta(get_self(), get_self().value);
    auto mit = pmeta.find(producer.value);
    if (mit == pmeta.end()) {
        pmeta.emplace(caller, [&](auto& row) {
            row.owner             = producer;
            row.operator_group_id = operator_group_id;
        });
    } else {
        pmeta.modify(mit, eosio::same_payer, [&](auto& row) {
            row.operator_group_id = operator_group_id;
        });
    }

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active &&
        pit != prods.end() && pit->approved) {
        eosio::check(
            collect_scheduled_candidates(true).size() >= 3U,
            "setprodgroup would drop eligible active finalizers below 3"
        );
        push_schedules_internal(caller, true);
    }
}

void quantelope_system_contract::slashprod(
    eosio::name producer,
    bool        slashed
) {
    eosio::require_auth(get_self());
    producers_table prods(get_self(), get_self().value);
    auto pit = prods.find(producer.value);
    eosio::check(pit != prods.end(), "producer not registered");

    prodmeta_table pmeta(get_self(), get_self().value);
    auto mit = pmeta.find(producer.value);
    if (mit == pmeta.end()) {
        pmeta.emplace(get_self(), [&](auto& row) {
            row.owner             = producer;
            row.operator_group_id = producer;
            row.slashed           = slashed;
            row.slash_count       = slashed ? 1U : 0U;
        });
    } else {
        pmeta.modify(mit, eosio::same_payer, [&](auto& row) {
            row.slashed = slashed;
            if (slashed && row.slash_count < UINT32_MAX) {
                row.slash_count += 1U;
            }
        });
    }

    if (slashed && pit->approved) {
        prods.modify(pit, get_self(), [&](auto& p) {
            p.approved = false;
        });
    }

    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active) {
        eosio::check(
            collect_scheduled_candidates(true).size() >= 3U,
            "slashprod would drop eligible active finalizers below 3"
        );
        push_schedules_internal(get_self(), true);
    }
}

std::vector<producer_info> quantelope_system_contract::collect_scheduled_candidates(bool require_pq_finalizers) const {
    producers_table prods(get_self(), get_self().value);
    prodmeta_table  pmeta(get_self(), get_self().value);
    valgate_singleton vg_sgt(get_self(), get_self().value);
    const auto vg = vg_sgt.get_or_default(validator_gate_config{});

    std::vector<producer_info> eligible;
    for (auto it = prods.begin(); it != prods.end(); ++it) {
        if (!is_eligible_candidate(*it, require_pq_finalizers)) {
            continue;
        }
        auto mit = pmeta.find(it->owner.value);
        if (mit != pmeta.end() && mit->slashed) {
            continue;
        }
        if (vg.enforce_validator_bond && vg.min_validator_spax_units > 0LL) {
            if (get_producer_own_bond_units(get_self(), it->owner) < vg.min_validator_spax_units) {
                continue;
            }
        }
        eligible.push_back(*it);
    }

    std::sort(eligible.begin(), eligible.end(), [](const producer_info& a, const producer_info& b) {
        const uint64_t va = get_effective_producer_votes(a);
        const uint64_t vb = get_effective_producer_votes(b);
        if (va != vb) return va > vb;
        return a.owner < b.owner;
    });

    std::vector<producer_info> selected;
    selected.reserve(std::min(eligible.size(), MAX_FINALIZERS));
    if (vg.enforce_operator_group_cap) {
        const uint8_t cap_per_group = std::max<uint8_t>(1U, vg.max_validators_per_group);
        struct grp_cnt { eosio::name grp; uint8_t cnt; };
        std::vector<grp_cnt> counts;
        for (const auto& c : eligible) {
            if (selected.size() >= MAX_FINALIZERS) {
                break;
            }
            auto mit = pmeta.find(c.owner.value);
            const eosio::name grp = (mit != pmeta.end() && mit->operator_group_id != eosio::name(0ULL))
                ? mit->operator_group_id
                : c.owner;
            uint8_t cur = 0U;
            size_t found_i = counts.size();
            for (size_t i = 0U; i < counts.size(); ++i) {
                if (counts[i].grp == grp) {
                    cur = counts[i].cnt;
                    found_i = i;
                    break;
                }
            }
            if (cur >= cap_per_group) {
                continue;
            }
            if (found_i == counts.size()) {
                counts.push_back({grp, 1U});
            } else {
                counts[found_i].cnt = static_cast<uint8_t>(cur + 1U);
            }
            selected.push_back(c);
        }
    } else {
        for (size_t i = 0U; i < eligible.size() && i < MAX_FINALIZERS; ++i) {
            selected.push_back(eligible[i]);
        }
    }

    std::sort(selected.begin(), selected.end(), [](const producer_info& a, const producer_info& b) {
        return a.owner < b.owner;
    });
    return selected;
}

void quantelope_system_contract::push_schedules_internal(eosio::name ram_payer, bool require_pq_finalizers) {
    std::vector<producer_info> candidates = collect_scheduled_candidates(require_pq_finalizers);
    eosio::check(candidates.size() >= 3U, "need >= 3 active approved hybrid-keyed PQ finalizer producers");

    wire_finalizer_policy fin_pol{};
    std::vector<wire_producer_authority> prod_sched;
    prod_sched.reserve(candidates.size());
    fin_pol.finalizers.reserve(candidates.size());

    uint64_t sum_w = 0ULL;
    for (const auto& c : candidates) {
        wire_producer_authority pa;
        pa.producer_name = c.owner;
        pa.authority.threshold = 2U;
        wire_key_weight k_cls{c.classical_key, 1U};
        wire_key_weight k_pq{c.pq_block_key, 1U};
        if (k_pq.key < k_cls.key) {
            pa.authority.keys = {k_pq, k_cls};
        } else {
            pa.authority.keys = {k_cls, k_pq};
        }
        prod_sched.push_back(std::move(pa));

        wire_finalizer_authority fa;
        fa.description = c.owner.to_string() + "|pqpk:" + to_lower_hex(c.pq_raw_pk_1952b);
        fa.weight      = 1ULL;
        fa.public_key  = c.finalizer_bls_96b;
        sum_w += fa.weight;
        fin_pol.finalizers.push_back(std::move(fa));
    }

    fin_pol.threshold = (fin_pol.finalizers.size() >= 4U)
        ? ((2ULL * sum_w) / 3ULL + 1ULL)
        : ((2ULL * sum_w + 2ULL) / 3ULL);

    const std::vector<char> packed_fin  = eosio::pack(fin_pol);
    const std::vector<char> packed_prod = eosio::pack(prod_sched);

    const eosio::checksum256 fin_dig = eosio::sha256(packed_fin.data(), static_cast<uint32_t>(packed_fin.size()));
    std::vector<uint8_t> dig_vec(fin_dig.data(), fin_dig.data() + 32U);
    finpol_hash_table fh_tbl(get_self(), get_self().value);
    auto fh_it = fh_tbl.find(0ULL);
    if (fh_it == fh_tbl.end() || fh_it->digest_bytes != dig_vec) {
        eosio::intrinsics::env_set_finalizers(0ULL, packed_fin.data(), static_cast<uint32_t>(packed_fin.size()));
        if (fh_it == fh_tbl.end()) {
            fh_tbl.emplace(ram_payer, [&](auto& r) {
                r.id           = 0ULL;
                r.digest_bytes = std::move(dig_vec);
            });
        } else {
            fh_tbl.modify(fh_it, eosio::same_payer, [&](auto& r) {
                r.digest_bytes = std::move(dig_vec);
            });
        }
    }

    const eosio::checksum256 prod_dig = eosio::sha256(packed_prod.data(), static_cast<uint32_t>(packed_prod.size()));
    std::vector<uint8_t> prod_dig_vec(prod_dig.data(), prod_dig.data() + 32U);
    prodsch_hash_table psh_tbl(get_self(), get_self().value);
    auto psh_it = psh_tbl.find(0ULL);
    if (psh_it == psh_tbl.end() || psh_it->digest_bytes != prod_dig_vec) {
        (void)eosio::intrinsics::env_set_proposed_producers_ex(1ULL, packed_prod.data(), static_cast<uint32_t>(packed_prod.size()));
        if (psh_it == psh_tbl.end()) {
            psh_tbl.emplace(get_self(), [&](auto& r) {
                r.id           = 0ULL;
                r.digest_bytes = std::move(prod_dig_vec);
            });
        } else {
            psh_tbl.modify(psh_it, eosio::same_payer, [&](auto& r) {
                r.digest_bytes = std::move(prod_dig_vec);
            });
        }
    }
}

void quantelope_system_contract::rexrentres(
    eosio::name receiver,
    int64_t     net_weight_delta,
    int64_t     cpu_weight_delta
) {
    eosio::require_auth("eosio.rex"_n);
    eosio::check(eosio::is_account(receiver), "receiver account does not exist");
    eosio::check(
        net_weight_delta != 0LL || cpu_weight_delta != 0LL,
        "rexrentres requires non-zero net or cpu weight delta"
    );
    eosio::check(
        net_weight_delta >= -eosio::asset::max_amount && net_weight_delta <= eosio::asset::max_amount &&
        cpu_weight_delta >= -eosio::asset::max_amount && cpu_weight_delta <= eosio::asset::max_amount,
        "rexrentres weight delta out of bounds"
    );

    int64_t ram_bytes = -1LL;
    int64_t net_w     = -1LL;
    int64_t cpu_w     = -1LL;
    eosio::intrinsics::env_get_resource_limits(receiver.value, &ram_bytes, &net_w, &cpu_w);
    eosio::check(
        net_w >= 0LL && cpu_w >= 0LL,
        "cannot rent PowerUp resources for unlimited-weight system/contract account"
    );
    auto apply_delta = [](int64_t cur, int64_t delta) -> int64_t {
        eosio::check(cur >= 0LL, "cannot mutate negative unlimited resource weight");
        if (delta > 0LL) {
            eosio::check(cur <= INT64_MAX - delta, "resource weight overflow");
            return cur + delta;
        }
        if (delta < 0LL) {
            const int64_t mag = -delta;
            return (cur > mag) ? (cur - mag) : 0LL;
        }
        return cur;
    };
    const int64_t next_net = (net_weight_delta == 0LL) ? net_w : apply_delta(net_w, net_weight_delta);
    const int64_t next_cpu = (cpu_weight_delta == 0LL) ? cpu_w : apply_delta(cpu_w, cpu_weight_delta);
    eosio::intrinsics::env_set_resource_limits(receiver.value, ram_bytes, next_net, next_cpu);
}

void quantelope_system_contract::setunlimited(eosio::name account, bool unlimited) {
    eosio::require_auth(get_self());
    eosio::check(eosio::is_account(account), "account does not exist");
    eosio::check(
        !has_active_rex_loans_for_receiver(account),
        "cannot setunlimited while account has active REX PowerUp loans; expire loans first"
    );

    int64_t ram_bytes = -1LL;
    int64_t net_w     = -1LL;
    int64_t cpu_w     = -1LL;
    eosio::intrinsics::env_get_resource_limits(account.value, &ram_bytes, &net_w, &cpu_w);

    int64_t tracked_net = 0LL;
    int64_t tracked_cpu = 0LL;
    del_bandwidth_table del_tbl(get_self(), account.value);
    auto dit = del_tbl.find(account.value);
    if (dit != del_tbl.end()) {
        tracked_net = dit->net_weight.amount;
        tracked_cpu = dit->cpu_weight.amount;
    }
    inbound_del_table inbnd_tbl(get_self(), get_self().value);
    auto ib_it = inbnd_tbl.find(account.value);
    if (ib_it != inbnd_tbl.end()) {
        eosio::check(
            ib_it->net_weight >= 0LL && tracked_net <= INT64_MAX - ib_it->net_weight &&
            ib_it->cpu_weight >= 0LL && tracked_cpu <= INT64_MAX - ib_it->cpu_weight,
            "restored delegated bandwidth overflow"
        );
        tracked_net += ib_it->net_weight;
        tracked_cpu += ib_it->cpu_weight;
    }

    unlim_snap_table snap_tbl(get_self(), get_self().value);
    auto sn_it = snap_tbl.find(account.value);

    if (unlimited) {
        // Snapshot any pre-Wave-2 legacy inbound delegation weight above (delband[self] + inbnddel)
        // before setting (-1, -1); preserve existing snapshot on dimensions already < 0.
        const int64_t prev_snap_net = (sn_it != snap_tbl.end()) ? sn_it->untracked_net_weight : 0LL;
        const int64_t prev_snap_cpu = (sn_it != snap_tbl.end()) ? sn_it->untracked_cpu_weight : 0LL;
        const int64_t untracked_net = (net_w >= 0LL)
            ? ((net_w > tracked_net) ? (net_w - tracked_net) : 0LL)
            : prev_snap_net;
        const int64_t untracked_cpu = (cpu_w >= 0LL)
            ? ((cpu_w > tracked_cpu) ? (cpu_w - tracked_cpu) : 0LL)
            : prev_snap_cpu;

        if (untracked_net > 0LL || untracked_cpu > 0LL) {
            if (sn_it == snap_tbl.end()) {
                snap_tbl.emplace(get_self(), [&](auto& r) {
                    r.account              = account;
                    r.untracked_net_weight = untracked_net;
                    r.untracked_cpu_weight = untracked_cpu;
                });
            } else {
                snap_tbl.modify(sn_it, eosio::same_payer, [&](auto& r) {
                    r.untracked_net_weight = untracked_net;
                    r.untracked_cpu_weight = untracked_cpu;
                });
            }
        } else if (sn_it != snap_tbl.end()) {
            snap_tbl.erase(sn_it);
        }
        eosio::intrinsics::env_set_resource_limits(account.value, ram_bytes, -1LL, -1LL);
        return;
    }

    int64_t restored_net = tracked_net;
    int64_t restored_cpu = tracked_cpu;
    if (sn_it != snap_tbl.end()) {
        eosio::check(
            sn_it->untracked_net_weight >= 0LL && restored_net <= INT64_MAX - sn_it->untracked_net_weight &&
            sn_it->untracked_cpu_weight >= 0LL && restored_cpu <= INT64_MAX - sn_it->untracked_cpu_weight,
            "restored snapshot bandwidth overflow"
        );
        restored_net += sn_it->untracked_net_weight;
        restored_cpu += sn_it->untracked_cpu_weight;
        snap_tbl.erase(sn_it);
    }
    eosio::intrinsics::env_set_resource_limits(account.value, ram_bytes, restored_net, restored_cpu);
}

void quantelope_system_contract::setacctwgt(
    eosio::name account,
    int64_t     net_weight,
    int64_t     cpu_weight
) {
    eosio::require_auth(get_self());
    eosio::check(eosio::is_account(account), "account does not exist");
    eosio::check(
        net_weight >= -1LL && net_weight <= eosio::asset::max_amount &&
        cpu_weight >= -1LL && cpu_weight <= eosio::asset::max_amount,
        "setacctwgt weights must be -1 or in [0..asset::max_amount]"
    );
    eosio::check(
        !has_active_rex_loans_for_receiver(account),
        "cannot setacctwgt while account has active REX PowerUp loans; expire loans first"
    );

    if (net_weight >= 0LL && cpu_weight >= 0LL) {
        unlim_snap_table snap_tbl(get_self(), get_self().value);
        auto sn_it = snap_tbl.find(account.value);
        if (sn_it != snap_tbl.end()) {
            snap_tbl.erase(sn_it);
        }
    }

    int64_t ram_bytes = -1LL;
    int64_t cur_net   = -1LL;
    int64_t cur_cpu   = -1LL;
    eosio::intrinsics::env_get_resource_limits(account.value, &ram_bytes, &cur_net, &cur_cpu);
    eosio::intrinsics::env_set_resource_limits(account.value, ram_bytes, net_weight, cpu_weight);
}

void quantelope_system_contract::syncinbnd(
    eosio::name              receiver,
    std::vector<eosio::name> delegators
) {
    eosio::require_auth(get_self());
    eosio::check(eosio::is_account(receiver), "receiver account does not exist");
    eosio::check(delegators.size() <= 128U, "syncinbnd delegators batch exceeds 128");

    std::sort(delegators.begin(), delegators.end());
    delegators.erase(std::unique(delegators.begin(), delegators.end()), delegators.end());

    struct src_sync_plan {
        eosio::name delegator;
        int64_t     actual_net;
        int64_t     actual_cpu;
        int64_t     delta_net;
        int64_t     delta_cpu;
    };

    // Pass 1 (100% Read-Only Check): validate all per-delegator and aggregate bounds BEFORE mutating any table.
    inbound_src_table src_tbl(get_self(), receiver.value);
    std::vector<src_sync_plan> plans;
    plans.reserve(delegators.size());
    int64_t total_delta_net  = 0LL;
    int64_t total_delta_cpu  = 0LL;
    int64_t pos_backfill_net = 0LL;
    int64_t pos_backfill_cpu = 0LL;

    for (const auto& d : delegators) {
        if (d == receiver || d == eosio::name(0ULL)) {
            continue;
        }
        del_bandwidth_table del_tbl(get_self(), d.value);
        auto dit = del_tbl.find(receiver.value);
        int64_t actual_net = 0LL;
        int64_t actual_cpu = 0LL;
        if (dit != del_tbl.end()) {
            eosio::check(
                dit->net_weight.amount >= 0LL && dit->net_weight.amount <= eosio::asset::max_amount &&
                dit->cpu_weight.amount >= 0LL && dit->cpu_weight.amount <= eosio::asset::max_amount,
                "syncinbnd delegated bandwidth invalid"
            );
            actual_net = dit->net_weight.amount;
            actual_cpu = dit->cpu_weight.amount;
        }

        auto src_it = src_tbl.find(d.value);
        const int64_t prev_src_net = (src_it != src_tbl.end()) ? src_it->net_weight : 0LL;
        const int64_t prev_src_cpu = (src_it != src_tbl.end()) ? src_it->cpu_weight : 0LL;
        eosio::check(prev_src_net >= 0LL && prev_src_cpu >= 0LL, "syncinbnd corrupt negative inbndsrc");

        const int64_t delta_net = actual_net - prev_src_net;
        const int64_t delta_cpu = actual_cpu - prev_src_cpu;

        if (delta_net > 0LL) {
            eosio::check(
                total_delta_net <= eosio::asset::max_amount - delta_net &&
                pos_backfill_net <= eosio::asset::max_amount - delta_net,
                "syncinbnd delta_net overflow"
            );
            pos_backfill_net += delta_net;
        } else if (delta_net < 0LL) {
            eosio::check(
                total_delta_net >= -eosio::asset::max_amount - delta_net,
                "syncinbnd delta_net underflow"
            );
        }
        if (delta_cpu > 0LL) {
            eosio::check(
                total_delta_cpu <= eosio::asset::max_amount - delta_cpu &&
                pos_backfill_cpu <= eosio::asset::max_amount - delta_cpu,
                "syncinbnd delta_cpu overflow"
            );
            pos_backfill_cpu += delta_cpu;
        } else if (delta_cpu < 0LL) {
            eosio::check(
                total_delta_cpu >= -eosio::asset::max_amount - delta_cpu,
                "syncinbnd delta_cpu underflow"
            );
        }
        total_delta_net += delta_net;
        total_delta_cpu += delta_cpu;
        plans.push_back(src_sync_plan{d, actual_net, actual_cpu, delta_net, delta_cpu});
    }

    inbound_del_table inbnd_tbl(get_self(), get_self().value);
    auto ib_it = inbnd_tbl.find(receiver.value);
    const int64_t prev_inb_net = (ib_it != inbnd_tbl.end()) ? ib_it->net_weight : 0LL;
    const int64_t prev_inb_cpu = (ib_it != inbnd_tbl.end()) ? ib_it->cpu_weight : 0LL;
    eosio::check(prev_inb_net >= 0LL && prev_inb_cpu >= 0LL, "syncinbnd corrupt negative inbnddel");
    if (total_delta_net > 0LL) {
        eosio::check(prev_inb_net <= eosio::asset::max_amount - total_delta_net, "syncinbnd inbound net overflow");
    }
    if (total_delta_cpu > 0LL) {
        eosio::check(prev_inb_cpu <= eosio::asset::max_amount - total_delta_cpu, "syncinbnd inbound cpu overflow");
    }
    const int64_t next_inb_net = (prev_inb_net + total_delta_net > 0LL) ? (prev_inb_net + total_delta_net) : 0LL;
    const int64_t next_inb_cpu = (prev_inb_cpu + total_delta_cpu > 0LL) ? (prev_inb_cpu + total_delta_cpu) : 0LL;

    // Pass 2 (Effects): all validation passed — now apply per-source, aggregate inbound, and snapshot updates.
    for (const auto& p : plans) {
        auto src_it = src_tbl.find(p.delegator.value);
        if (p.actual_net == 0LL && p.actual_cpu == 0LL) {
            if (src_it != src_tbl.end()) {
                src_tbl.erase(src_it);
            }
        } else if (src_it == src_tbl.end()) {
            src_tbl.emplace(get_self(), [&](auto& r) {
                r.delegator  = p.delegator;
                r.net_weight = p.actual_net;
                r.cpu_weight = p.actual_cpu;
            });
        } else if (p.delta_net != 0LL || p.delta_cpu != 0LL) {
            src_tbl.modify(src_it, eosio::same_payer, [&](auto& r) {
                r.net_weight = p.actual_net;
                r.cpu_weight = p.actual_cpu;
            });
        }
    }

    if (next_inb_net == 0LL && next_inb_cpu == 0LL) {
        if (ib_it != inbnd_tbl.end()) {
            inbnd_tbl.erase(ib_it);
        }
    } else if (ib_it == inbnd_tbl.end()) {
        inbnd_tbl.emplace(get_self(), [&](auto& r) {
            r.receiver   = receiver;
            r.net_weight = next_inb_net;
            r.cpu_weight = next_inb_cpu;
        });
    } else {
        inbnd_tbl.modify(ib_it, eosio::same_payer, [&](auto& r) {
            r.net_weight = next_inb_net;
            r.cpu_weight = next_inb_cpu;
        });
    }

    // Deduct newly-backfilled inbound weight from unlimsnap so setunlimited(false) never double-counts.
    if (pos_backfill_net > 0LL || pos_backfill_cpu > 0LL) {
        unlim_snap_table snap_tbl(get_self(), get_self().value);
        auto sn_it = snap_tbl.find(receiver.value);
        if (sn_it != snap_tbl.end()) {
            const int64_t rem_sn_net = (sn_it->untracked_net_weight > pos_backfill_net)
                ? (sn_it->untracked_net_weight - pos_backfill_net)
                : 0LL;
            const int64_t rem_sn_cpu = (sn_it->untracked_cpu_weight > pos_backfill_cpu)
                ? (sn_it->untracked_cpu_weight - pos_backfill_cpu)
                : 0LL;
            if (rem_sn_net == 0LL && rem_sn_cpu == 0LL) {
                snap_tbl.erase(sn_it);
            } else {
                snap_tbl.modify(sn_it, eosio::same_payer, [&](auto& r) {
                    r.untracked_net_weight = rem_sn_net;
                    r.untracked_cpu_weight = rem_sn_cpu;
                });
            }
        }
    }
}

void quantelope_system_contract::syncbpvotes(eosio::name caller) {
    eosio::require_auth(caller);
    eosio::check(
        caller == "qrandom.para"_n || caller == get_self() || caller == "spade.admin"_n,
        "syncbpvotes restricted to qrandom.para, eosio, or spade.admin"
    );
    global_state_singleton g_sgt(get_self(), get_self().value);
    if (g_sgt.exists() && g_sgt.get().savanna_active &&
        collect_scheduled_candidates(true).size() >= 3U) {
        push_schedules_internal(caller, true);
    }
}

void quantelope_system_contract::noop(eosio::name actor) {
    eosio::require_auth(actor);
}

} // namespace quantelope_system
