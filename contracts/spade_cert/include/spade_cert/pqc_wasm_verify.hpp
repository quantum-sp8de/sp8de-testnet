// SPDX-License-Identifier: Apache-2.0
// SP8DE Spin #4 Freestanding C++17 WASM32 Post-Quantum Verifiers (`pqc_wasm_verify.hpp`).
// Bit-for-bit parity with `cpp/libsp8de_pqc` and `infra/cyber_sdk/pqc_ratchet_ring.py`:
//   - Pure-SHA-256 WOTS+ (w=16, n=32, len=67) one-time leaf verifier (`SP8DE_WOTS_F1` / `SP8DE_WOTS_PK_V1`)
//   - NIST FIPS 204 ML-DSA-65 & ML-DSA-87 full lattice signature verifiers (NTT over q=8380417)
//   - Sorted-pair SHA-256 Merkle inclusion verifier (`SP8DE_QRING_SLOT_V1` / `SP8DE_QRING_NODE_V1`)
// Pure integer arithmetic; ZERO floating-point operations; ZERO WASI/external dependencies.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>

namespace spade_cert::pqc {

using bytes32 = std::array<uint8_t, 32>;

static constexpr uint8_t  FAMILY_P256        = 1U;
static constexpr uint8_t  FAMILY_MLDSA       = 2U;
static constexpr uint8_t  FAMILY_WOTS_HASH   = 4U;
static constexpr uint8_t  FAMILY_XWING_KEM   = 8U;

static constexpr size_t   WOTS_LEN           = 67U;
static constexpr size_t   WOTS_SIG_BYTES     = 2144U;
static constexpr uint8_t  WOTS_MAX_STEP      = 15U;

static constexpr size_t   MLDSA65_PK_BYTES   = 1952U;
static constexpr size_t   MLDSA65_SIG_BYTES  = 3309U;
static constexpr size_t   MLDSA87_PK_BYTES   = 2592U;
static constexpr size_t   MLDSA87_SIG_BYTES  = 4627U;

static constexpr int32_t  MLDSA_Q            = 8380417;
static constexpr int32_t  MLDSA_D            = 13;
static constexpr size_t   MLDSA_N            = 256U;
static constexpr int32_t  MLDSA_ZETA         = 1753;
static constexpr int32_t  MLDSA_INV256       = 8347681;
static constexpr int32_t  MLDSA_GAMMA1       = 1 << 19;
static constexpr int32_t  MLDSA_GAMMA2       = (MLDSA_Q - 1) / 32;

inline bytes32 to_bytes32(const eosio::checksum256& c) noexcept {
    const auto arr = c.extract_as_byte_array();
    bytes32 out{};
    std::memcpy(out.data(), arr.data(), 32U);
    return out;
}

inline eosio::checksum256 from_bytes32(const bytes32& b) noexcept {
    return eosio::checksum256(b);
}

inline bytes32 eos_sha256_bytes(const uint8_t* data, size_t len) noexcept {
    const auto h = eosio::sha256(reinterpret_cast<const char*>(data), static_cast<uint32_t>(len));
    return to_bytes32(h);
}

inline bool ct_equal_bytes(const uint8_t* a, const uint8_t* b, size_t len) noexcept {
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(a[i] ^ b[i]));
    }
    return diff == 0U;
}

// ============================================================================
// Pure C++17 FIPS 202 Keccak-f[1600] Streaming Sponge (SHAKE-128 / SHAKE-256)
// ============================================================================
inline uint64_t rotl64_pqc(uint64_t x, unsigned n) noexcept {
    return (x << n) | (x >> (64U - n));
}

inline void keccak_f1600_wasm(uint64_t st[25]) noexcept {
    static constexpr uint64_t RC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };
    static constexpr unsigned RHO[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };
    static constexpr size_t PI_LANE[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };

    for (size_t round = 0U; round < 24U; ++round) {
        uint64_t bc[5];
        for (size_t i = 0U; i < 5U; ++i) {
            bc[i] = st[i] ^ st[i + 5U] ^ st[i + 10U] ^ st[i + 15U] ^ st[i + 20U];
        }
        for (size_t i = 0U; i < 5U; ++i) {
            const uint64_t t = bc[(i + 4U) % 5U] ^ rotl64_pqc(bc[(i + 1U) % 5U], 1U);
            for (size_t j = 0U; j < 25U; j += 5U) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (size_t i = 0U; i < 24U; ++i) {
            const size_t j = PI_LANE[i];
            const uint64_t tmp = st[j];
            st[j] = rotl64_pqc(t, RHO[i]);
            t = tmp;
        }
        for (size_t j = 0U; j < 25U; j += 5U) {
            for (size_t i = 0U; i < 5U; ++i) bc[i] = st[j + i];
            for (size_t i = 0U; i < 5U; ++i) {
                st[j + i] ^= (~bc[(i + 1U) % 5U]) & bc[(i + 2U) % 5U];
            }
        }
        st[0] ^= RC[round];
    }
}

struct KeccakSpongeWasm {
    uint64_t st[25]   = {0};
    uint8_t  buf[200] = {0};
    size_t   rate     = 136U;
    size_t   pos      = 0U;
    size_t   sq_pos   = 0U;
    bool     done     = false;

    explicit KeccakSpongeWasm(size_t rate_bytes = 136U) noexcept : rate(rate_bytes) {}

    void absorb_block(const uint8_t* blk) noexcept {
        for (size_t i = 0U; i < rate / 8U; ++i) {
            uint64_t lane = 0ULL;
            std::memcpy(&lane, blk + i * 8U, 8U);
            st[i] ^= lane;
        }
        keccak_f1600_wasm(st);
    }

    void absorb(const uint8_t* in, size_t len) noexcept {
        if (in == nullptr || len == 0U || done) return;
        size_t off = 0U;
        if (pos > 0U) {
            const size_t take = (rate - pos < len) ? (rate - pos) : len;
            std::memcpy(buf + pos, in, take);
            pos += take;
            off += take;
            if (pos == rate) {
                absorb_block(buf);
                pos = 0U;
            }
        }
        while (len - off >= rate) {
            absorb_block(in + off);
            off += rate;
        }
        if (off < len) {
            std::memcpy(buf, in + off, len - off);
            pos = len - off;
        }
    }

    void absorb_u8(uint8_t b) noexcept { absorb(&b, 1U); }

    void finalize(uint8_t delim) noexcept {
        if (done) return;
        std::memset(buf + pos, 0, rate - pos);
        buf[pos] ^= delim;
        buf[rate - 1U] ^= 0x80U;
        absorb_block(buf);
        pos = 0U;
        sq_pos = 0U;
        done = true;
    }

    void squeeze(uint8_t* out, size_t out_len) noexcept {
        size_t written = 0U;
        const uint8_t* st_b = reinterpret_cast<const uint8_t*>(st);
        while (written < out_len) {
            if (sq_pos == rate) {
                keccak_f1600_wasm(st);
                sq_pos = 0U;
            }
            const size_t avail = rate - sq_pos;
            const size_t chunk = (out_len - written < avail) ? (out_len - written) : avail;
            std::memcpy(out + written, st_b + sq_pos, chunk);
            written += chunk;
            sq_pos += chunk;
        }
    }
};

// ============================================================================
// 1. Pure-SHA-256 WOTS+ (w=16, len=67) Leaf Verifier (`SP8DE_WOTS_F1` / `PK_V1`)
// ============================================================================
inline void wots_chain_step_wasm(
    const bytes32& pub_seed,
    uint32_t       leaf_index,
    uint8_t        chain_index,
    uint8_t        step_index,
    const bytes32& in,
    bytes32&       out
) noexcept {
    // 13 ("SP8DE_WOTS_F1") + 32 + 4 + 1 + 1 + 32 = 83 bytes
    uint8_t buf[83];
    static constexpr char TAG[13] = {
        'S','P','8','D','E','_','W','O','T','S','_','F','1'
    };
    std::memcpy(buf, TAG, 13U);
    std::memcpy(buf + 13U, pub_seed.data(), 32U);
    buf[45] = static_cast<uint8_t>(leaf_index & 0xFFU);
    buf[46] = static_cast<uint8_t>((leaf_index >> 8U) & 0xFFU);
    buf[47] = static_cast<uint8_t>((leaf_index >> 16U) & 0xFFU);
    buf[48] = static_cast<uint8_t>((leaf_index >> 24U) & 0xFFU);
    buf[49] = chain_index;
    buf[50] = step_index;
    std::memcpy(buf + 51U, in.data(), 32U);
    out = eos_sha256_bytes(buf, sizeof(buf));
}

inline bool verify_wots_leaf_wasm(
    const bytes32&              pub_seed,
    uint32_t                    leaf_index,
    const bytes32&              msg_digest,
    const std::vector<uint8_t>& sig_2144b,
    const bytes32&              expected_leaf_pk
) {
    if (sig_2144b.size() != WOTS_SIG_BYTES) return false;
    uint8_t digits[WOTS_LEN];
    uint32_t csum = 0U;
    for (size_t i = 0U; i < 32U; ++i) {
        const uint8_t hi = static_cast<uint8_t>((msg_digest[i] >> 4U) & 0x0FU);
        const uint8_t lo = static_cast<uint8_t>(msg_digest[i] & 0x0FU);
        digits[2U * i]      = hi;
        digits[2U * i + 1U] = lo;
        csum += static_cast<uint32_t>(WOTS_MAX_STEP - hi) + static_cast<uint32_t>(WOTS_MAX_STEP - lo);
    }
    digits[64] = static_cast<uint8_t>((csum >> 8U) & 0x0FU);
    digits[65] = static_cast<uint8_t>((csum >> 4U) & 0x0FU);
    digits[66] = static_cast<uint8_t>(csum & 0x0FU);

    // 16 ("SP8DE_WOTS_PK_V1") + 32 + 4 + 67*32 = 2196 bytes
    std::vector<uint8_t> pk_buf(52U + WOTS_LEN * 32U);
    static constexpr char PK_TAG[16] = {
        'S','P','8','D','E','_','W','O','T','S','_','P','K','_','V','1'
    };
    std::memcpy(pk_buf.data(), PK_TAG, 16U);
    std::memcpy(pk_buf.data() + 16U, pub_seed.data(), 32U);
    pk_buf[48] = static_cast<uint8_t>(leaf_index & 0xFFU);
    pk_buf[49] = static_cast<uint8_t>((leaf_index >> 8U) & 0xFFU);
    pk_buf[50] = static_cast<uint8_t>((leaf_index >> 16U) & 0xFFU);
    pk_buf[51] = static_cast<uint8_t>((leaf_index >> 24U) & 0xFFU);

    for (uint8_t c = 0U; c < WOTS_LEN; ++c) {
        bytes32 cur{};
        std::memcpy(cur.data(), sig_2144b.data() + static_cast<size_t>(c) * 32U, 32U);
        const uint8_t rem = static_cast<uint8_t>(WOTS_MAX_STEP - digits[c]);
        for (uint8_t s = 0U; s < rem; ++s) {
            bytes32 next{};
            wots_chain_step_wasm(pub_seed, leaf_index, c, static_cast<uint8_t>(digits[c] + s), cur, next);
            cur = next;
        }
        std::memcpy(pk_buf.data() + 52U + static_cast<size_t>(c) * 32U, cur.data(), 32U);
    }

    const bytes32 computed_pk = eos_sha256_bytes(pk_buf.data(), pk_buf.size());
    return ct_equal_bytes(computed_pk.data(), expected_leaf_pk.data(), 32U);
}

// Account-bound WOTS+ public seed (`PQC-09`):
// SHA256("SP8DE_WOTS_SEED_V1" (18B) || chain_id_32b (32B) || LE64(account.value) (8B)) over 58 bytes.
// Mirrored bit-exactly by `infra/cyber_sdk/pqc_ratchet_ring.py::derive_wots_pub_seed_py`.
inline bytes32 derive_wots_pub_seed(const bytes32& chain_id_32b, uint64_t account_raw) noexcept {
    uint8_t buf[58];
    static constexpr char TAG[18] = {
        'S','P','8','D','E','_','W','O','T','S','_','S','E','E','D','_','V','1'
    };
    std::memcpy(buf, TAG, 18U);
    std::memcpy(buf + 18U, chain_id_32b.data(), 32U);
    for (size_t i = 0U; i < 8U; ++i) {
        buf[50U + i] = static_cast<uint8_t>((account_raw >> (8U * i)) & 0xFFULL);
    }
    return eos_sha256_bytes(buf, sizeof(buf));
}

// ============================================================================
// 2. Sorted-Pair Merkle Ring Leaf & Epoch WOTS+ Subtree Verifier (`PQC-02`)
// ============================================================================
inline bytes32 compute_wots_subtree_leaf(
    uint8_t        slot_index,
    uint32_t       subtree_pos,
    uint32_t       wots_leaf_index,
    const bytes32& wots_pk_32b
) noexcept {
    // "SP8DE_WOTS_SUBLEAF_V1" (21B) + 1B + 4B + 4B + 32B = 62 bytes
    uint8_t buf[62];
    static constexpr char TAG[21] = {
        'S','P','8','D','E','_','W','O','T','S','_','S','U','B','L','E','A','F','_','V','1'
    };
    std::memcpy(buf, TAG, 21U);
    buf[21] = slot_index;
    for (size_t i = 0U; i < 4U; ++i) {
        buf[22U + i] = static_cast<uint8_t>((subtree_pos >> (8U * i)) & 0xFFU);
        buf[26U + i] = static_cast<uint8_t>((wots_leaf_index >> (8U * i)) & 0xFFU);
    }
    std::memcpy(buf + 30U, wots_pk_32b.data(), 32U);
    return eos_sha256_bytes(buf, sizeof(buf));
}
inline bytes32 compute_qring_slot_leaf(
    uint8_t                     slot_index,
    uint8_t                     family_id,
    uint8_t                     security_tier,
    uint64_t                    epoch,
    const std::vector<uint8_t>& pubkey_bytes
) noexcept {
    const bytes32 pk_hash = eos_sha256_bytes(pubkey_bytes.data(), pubkey_bytes.size());
    // 19 ("SP8DE_QRING_SLOT_V1") + 1 + 1 + 1 + 8 + 32 = 62 bytes
    uint8_t buf[62];
    static constexpr char TAG[19] = {
        'S','P','8','D','E','_','Q','R','I','N','G','_','S','L','O','T','_','V','1'
    };
    std::memcpy(buf, TAG, 19U);
    buf[19] = slot_index;
    buf[20] = family_id;
    buf[21] = security_tier;
    for (size_t i = 0U; i < 8U; ++i) buf[22U + i] = static_cast<uint8_t>((epoch >> (8U * i)) & 0xFFULL);
    std::memcpy(buf + 30U, pk_hash.data(), 32U);
    return eos_sha256_bytes(buf, sizeof(buf));
}

inline bytes32 hash_qring_merkle_pair(const bytes32& a, const bytes32& b) noexcept {
    const bool a_le_b = (std::memcmp(a.data(), b.data(), 32U) <= 0);
    // 19 ("SP8DE_QRING_NODE_V1") + 32 + 32 = 83 bytes
    uint8_t buf[83];
    static constexpr char TAG[19] = {
        'S','P','8','D','E','_','Q','R','I','N','G','_','N','O','D','E','_','V','1'
    };
    std::memcpy(buf, TAG, 19U);
    std::memcpy(buf + 19U, a_le_b ? a.data() : b.data(), 32U);
    std::memcpy(buf + 51U, a_le_b ? b.data() : a.data(), 32U);
    return eos_sha256_bytes(buf, sizeof(buf));
}

inline bool verify_qring_merkle_proof(
    const bytes32&                       leaf,
    const std::vector<eosio::checksum256>& siblings,
    const eosio::checksum256&            expected_root
) noexcept {
    if (siblings.empty() || siblings.size() > 32U) return false;
    bytes32 cur = leaf;
    for (const auto& sib : siblings) {
        cur = hash_qring_merkle_pair(cur, to_bytes32(sib));
    }
    const bytes32 exp = to_bytes32(expected_root);
    return ct_equal_bytes(cur.data(), exp.data(), 32U);
}

inline bool fold_wots_subtree_proof(
    const bytes32&                         sub_leaf,
    const std::vector<eosio::checksum256>& subtree_siblings,
    bytes32&                               out_subtree_root
) noexcept {
    if (subtree_siblings.empty() || subtree_siblings.size() > 16U) return false;
    bytes32 cur = sub_leaf;
    for (const auto& sib : subtree_siblings) {
        cur = hash_qring_merkle_pair(cur, to_bytes32(sib));
    }
    out_subtree_root = cur;
    return true;
}

// ============================================================================
// 3. NIST FIPS 204 ML-DSA-65 & ML-DSA-87 Freestanding WASM32 Verifier
// ============================================================================
using MldsaPoly = std::array<int32_t, MLDSA_N>;

constexpr uint8_t mldsa_bitrev8(uint8_t x) noexcept {
    uint8_t r = 0U;
    for (int i = 0; i < 8; ++i) r = static_cast<uint8_t>((r << 1U) | ((x >> i) & 1U));
    return r;
}

constexpr int32_t mldsa_pow_mod_q(int64_t base, uint32_t exp) noexcept {
    int64_t res = 1;
    int64_t b = base % MLDSA_Q;
    while (exp > 0U) {
        if (exp & 1U) res = (res * b) % MLDSA_Q;
        b = (b * b) % MLDSA_Q;
        exp >>= 1U;
    }
    return static_cast<int32_t>(res);
}

constexpr std::array<int32_t, 256> make_mldsa_zetas_wasm() noexcept {
    std::array<int32_t, 256> z{};
    for (size_t i = 0U; i < 256U; ++i) z[i] = mldsa_pow_mod_q(MLDSA_ZETA, mldsa_bitrev8(static_cast<uint8_t>(i)));
    return z;
}

static constexpr std::array<int32_t, 256> MLDSA_ZETAS_WASM = make_mldsa_zetas_wasm();

inline int32_t mldsa_cmod_q(int64_t a) noexcept {
    int64_t r = a % MLDSA_Q;
    if (r < 0) r += MLDSA_Q;
    return static_cast<int32_t>(r);
}
inline int32_t mldsa_add_q(int32_t a, int32_t b) noexcept { int32_t s = a + b; return (s >= MLDSA_Q) ? (s - MLDSA_Q) : s; }
inline int32_t mldsa_sub_q(int32_t a, int32_t b) noexcept { int32_t d = a - b; return (d < 0) ? (d + MLDSA_Q) : d; }
inline int32_t mldsa_mul_q(int32_t a, int32_t b) noexcept {
    return static_cast<int32_t>((static_cast<int64_t>(a) * static_cast<int64_t>(b)) % MLDSA_Q);
}

inline void mldsa_ntt_wasm(MldsaPoly& w) noexcept {
    size_t m = 0U;
    for (size_t len = 128U; len >= 1U; len >>= 1U) {
        for (size_t start = 0U; start < 256U; start += 2U * len) {
            const int32_t zeta = MLDSA_ZETAS_WASM[++m];
            for (size_t j = start; j < start + len; ++j) {
                const int32_t t = mldsa_mul_q(zeta, w[j + len]);
                w[j + len] = mldsa_sub_q(w[j], t);
                w[j]       = mldsa_add_q(w[j], t);
            }
        }
    }
}

inline void mldsa_inv_ntt_wasm(MldsaPoly& w) noexcept {
    size_t m = 256U;
    for (size_t len = 1U; len < 256U; len <<= 1U) {
        for (size_t start = 0U; start < 256U; start += 2U * len) {
            const int32_t zeta = (MLDSA_Q - MLDSA_ZETAS_WASM[--m]) % MLDSA_Q;
            for (size_t j = start; j < start + len; ++j) {
                const int32_t t = w[j];
                w[j]       = mldsa_add_q(t, w[j + len]);
                w[j + len] = mldsa_mul_q(zeta, mldsa_sub_q(t, w[j + len]));
            }
        }
    }
    for (auto& c : w) c = mldsa_mul_q(c, MLDSA_INV256);
}

inline void mldsa_unpack_bits(const uint8_t* in, size_t count, unsigned bits, int32_t* out) noexcept {
    size_t bp = 0U;
    for (size_t i = 0U; i < count; ++i) {
        uint32_t v = 0U;
        for (unsigned b = 0U; b < bits; ++b) {
            const uint32_t bit = static_cast<uint32_t>((in[bp >> 3U] >> (bp & 7U)) & 1U);
            v |= (bit << b);
            ++bp;
        }
        out[i] = static_cast<int32_t>(v);
    }
}

inline void mldsa_pack_w1(const MldsaPoly& w1, uint8_t out[128]) noexcept {
    std::memset(out, 0, 128U);
    for (size_t i = 0U; i < 128U; ++i) {
        out[i] = static_cast<uint8_t>((w1[2U * i] & 0x0F) | ((w1[2U * i + 1U] & 0x0F) << 4));
    }
}

inline int32_t mldsa_use_hint(uint8_t h, int32_t r_in) noexcept {
    const int32_t r = mldsa_cmod_q(r_in);
    const int32_t two_g2 = 2 * MLDSA_GAMMA2;
    int32_t r0 = r % two_g2;
    if (r0 > MLDSA_GAMMA2) r0 -= two_g2;
    int32_t r1 = 0;
    if (r - r0 == MLDSA_Q - 1) {
        r1 = 0;
        r0 -= 1;
    } else {
        r1 = (r - r0) / two_g2;
    }
    if (h == 1U) {
        return (r0 > 0) ? ((r1 + 1) % 16) : ((r1 + 15) % 16);
    }
    return r1;
}

inline void mldsa_rej_ntt_poly(const uint8_t rho[32], uint8_t s_byte, uint8_t r_byte, MldsaPoly& out) noexcept {
    KeccakSpongeWasm sp(168U);
    sp.absorb(rho, 32U);
    sp.absorb_u8(s_byte);
    sp.absorb_u8(r_byte);
    sp.finalize(0x1FU);
    size_t j = 0U;
    uint8_t b[3];
    while (j < MLDSA_N) {
        sp.squeeze(b, 3U);
        const int32_t v = static_cast<int32_t>(b[0]) |
                          (static_cast<int32_t>(b[1]) << 8) |
                          (static_cast<int32_t>(b[2] & 0x7FU) << 16);
        if (v < MLDSA_Q) out[j++] = v;
    }
}

inline void mldsa_sample_in_ball(const uint8_t* c_tilde, size_t c_len, size_t tau, MldsaPoly& c) noexcept {
    c.fill(0);
    KeccakSpongeWasm sp(136U);
    sp.absorb(c_tilde, c_len);
    sp.finalize(0x1FU);
    uint8_t sb[8];
    sp.squeeze(sb, 8U);
    uint64_t signs = 0ULL;
    for (size_t i = 0U; i < 8U; ++i) signs |= (static_cast<uint64_t>(sb[i]) << (8U * i));
    for (size_t i = MLDSA_N - tau; i < MLDSA_N; ++i) {
        uint8_t j = 0U;
        do { sp.squeeze(&j, 1U); } while (j > i);
        c[i] = c[j];
        c[j] = (signs & 1ULL) ? (MLDSA_Q - 1) : 1;
        signs >>= 1U;
    }
}

template <size_t K, size_t L, int32_t ETA, size_t TAU, size_t OMEGA, size_t C_BYTES>
inline bool verify_mldsa_wasm_impl(
    const uint8_t* pk,
    size_t         pk_len,
    const uint8_t* msg,
    size_t         msg_len,
    const uint8_t* ctx,
    size_t         ctx_len,
    const uint8_t* sig,
    size_t         sig_len
) noexcept {
    constexpr size_t EXP_PK  = 32U + K * 320U;
    constexpr size_t EXP_SIG = C_BYTES + L * 640U + OMEGA + K;
    constexpr int32_t BETA   = static_cast<int32_t>(TAU) * ETA;
    if (pk == nullptr || sig == nullptr || pk_len != EXP_PK || sig_len != EXP_SIG || ctx_len > 255U) {
        return false;
    }

    const uint8_t* rho = pk;
    // Heap-allocate ML-DSA working vectors so Antelope WASM32 8 KiB stack is never exceeded.
    std::vector<MldsaPoly> z_hat(L);
    std::vector<int32_t> raw_z(MLDSA_N, 0);
    for (size_t r = 0U; r < L; ++r) {
        mldsa_unpack_bits(sig + C_BYTES + r * 640U, 256U, 20U, raw_z.data());
        for (size_t i = 0U; i < 256U; ++i) {
            const int32_t zv = MLDSA_GAMMA1 - raw_z[i];
            const int32_t av = (zv < 0) ? -zv : zv;
            if (av >= MLDSA_GAMMA1 - BETA) return false;
            z_hat[r][i] = mldsa_cmod_q(zv);
        }
        mldsa_ntt_wasm(z_hat[r]);
    }

    const uint8_t* h_in = sig + C_BYTES + L * 640U;
    std::vector<uint8_t> hints(K * MLDSA_N, 0U);
    size_t idx = 0U;
    for (size_t r = 0U; r < K; ++r) {
        const size_t end = h_in[OMEGA + r];
        if (end < idx || end > OMEGA) return false;
        const size_t first = idx;
        while (idx < end) {
            if (idx > first && h_in[idx] <= h_in[idx - 1U]) return false;
            hints[r * MLDSA_N + h_in[idx]] = 1U;
            ++idx;
        }
    }
    for (size_t rem = idx; rem < OMEGA; ++rem) {
        if (h_in[rem] != 0U) return false;
    }

    uint8_t tr[64], mu[64];
    {
        KeccakSpongeWasm tr_sp(136U);
        tr_sp.absorb(pk, EXP_PK);
        tr_sp.finalize(0x1FU);
        tr_sp.squeeze(tr, 64U);
    }
    {
        KeccakSpongeWasm mu_sp(136U);
        mu_sp.absorb(tr, 64U);
        mu_sp.absorb_u8(0x00U);
        mu_sp.absorb_u8(static_cast<uint8_t>(ctx_len));
        if (ctx_len > 0U && ctx != nullptr) mu_sp.absorb(ctx, ctx_len);
        if (msg_len > 0U && msg != nullptr) mu_sp.absorb(msg, msg_len);
        mu_sp.finalize(0x1FU);
        mu_sp.squeeze(mu, 64U);
    }

    std::vector<MldsaPoly> poly_scratch(5U); // [0]=c_hat, [1]=az, [2]=a_rs, [3]=t1_hat, [4]=w_approx
    MldsaPoly& c_hat    = poly_scratch[0];
    MldsaPoly& az       = poly_scratch[1];
    MldsaPoly& a_rs     = poly_scratch[2];
    MldsaPoly& t1_hat   = poly_scratch[3];
    MldsaPoly& w_approx = poly_scratch[4];

    mldsa_sample_in_ball(sig, C_BYTES, TAU, c_hat);
    mldsa_ntt_wasm(c_hat);

    std::vector<uint8_t> w1_packed(K * 128U, 0U);
    for (size_t r = 0U; r < K; ++r) {
        az.fill(0);
        for (size_t s = 0U; s < L; ++s) {
            mldsa_rej_ntt_poly(rho, static_cast<uint8_t>(s), static_cast<uint8_t>(r), a_rs);
            for (size_t i = 0U; i < MLDSA_N; ++i) {
                az[i] = mldsa_add_q(az[i], mldsa_mul_q(a_rs[i], z_hat[s][i]));
            }
        }
        mldsa_unpack_bits(pk + 32U + r * 320U, 256U, 10U, t1_hat.data());
        for (size_t i = 0U; i < MLDSA_N; ++i) {
            t1_hat[i] = mldsa_cmod_q(static_cast<int64_t>(t1_hat[i]) << MLDSA_D);
        }
        mldsa_ntt_wasm(t1_hat);

        for (size_t i = 0U; i < MLDSA_N; ++i) {
            w_approx[i] = mldsa_sub_q(az[i], mldsa_mul_q(c_hat[i], t1_hat[i]));
        }
        mldsa_inv_ntt_wasm(w_approx);

        for (size_t i = 0U; i < MLDSA_N; ++i) {
            a_rs[i] = mldsa_use_hint(hints[r * MLDSA_N + i], w_approx[i]);
        }
        mldsa_pack_w1(a_rs, w1_packed.data() + r * 128U);
    }

    uint8_t c_tilde_prime[C_BYTES];
    KeccakSpongeWasm v_sp(136U);
    v_sp.absorb(mu, 64U);
    v_sp.absorb(w1_packed.data(), w1_packed.size());
    v_sp.finalize(0x1FU);
    v_sp.squeeze(c_tilde_prime, C_BYTES);

    return ct_equal_bytes(sig, c_tilde_prime, C_BYTES);
}

inline bool verify_mldsa65_wasm(
    const std::vector<uint8_t>& pk,
    const uint8_t*              msg,
    size_t                      msg_len,
    const uint8_t*              ctx,
    size_t                      ctx_len,
    const std::vector<uint8_t>& sig
) noexcept {
    return verify_mldsa_wasm_impl<6U, 5U, 4, 49U, 55U, 48U>(
        pk.data(), pk.size(), msg, msg_len, ctx, ctx_len, sig.data(), sig.size()
    );
}

inline bool verify_mldsa87_wasm(
    const std::vector<uint8_t>& pk,
    const uint8_t*              msg,
    size_t                      msg_len,
    const uint8_t*              ctx,
    size_t                      ctx_len,
    const std::vector<uint8_t>& sig
) noexcept {
    return verify_mldsa_wasm_impl<8U, 7U, 2, 60U, 75U, 64U>(
        pk.data(), pk.size(), msg, msg_len, ctx, ctx_len, sig.data(), sig.size()
    );
}

} // namespace spade_cert::pqc
