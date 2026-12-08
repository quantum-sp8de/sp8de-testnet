// SPDX-License-Identifier: Apache-2.0
// SP8DE Paradice v2 Uncalled-Bet Refund, Deterministic Level-Slicing Side Pots,
// 0.50%-1.00% (50-100 bps) Rake Deduction (`70/15/10/5` Split), & Odd-Chip Award.
// Clean-room fork of `sp8depoker/include/sp8depoker/pots.hpp` leaving M8 `sp8depoker` untouched.
// Strictly exact integer arithmetic (`__uint128_t` / `int64_t`) — zero IEEE-754 floating-point ops.

#pragma once

#include <algorithm>
#include <cstdint>
#include <utility>
#include <vector>

#include <eosio/eosio.hpp>

namespace paradice::pots {

struct pot_slice {
    uint8_t              pot_id         = 0U;
    int64_t              amount_spx     = 0LL;
    int64_t              rake_deducted  = 0LL;
    std::vector<uint8_t> eligible_seats = {};

    EOSLIB_SERIALIZE(pot_slice, (pot_id)(amount_spx)(rake_deducted)(eligible_seats))
};

struct commitment_entry {
    uint8_t seat_index          = 0U;
    int64_t total_committed_spx = 0LL;
    bool    folded              = false;
};

struct uncalled_refund {
    uint8_t seat_index = 255U;
    int64_t amount_spx = 0LL;
};

struct winner_payout {
    uint8_t  seat_index       = 0U;
    int64_t  amount_won_spx   = 0LL;
    bool     odd_chip_awarded = false;
    uint16_t winning_score    = 0U;
};

struct rake_distribution {
    int64_t total_rake_spx       = 0LL;
    int64_t rake_lp_spx          = 0LL; // 70% -> tablebackers["rake.lp"]
    int64_t chip_each_spx        = 0LL; // Equal share per contributing chip generator
    int64_t chip_distributed_spx = 0LL; // 15% (minus integer remainder) -> chipgens
    int64_t jackpot_spx          = 0LL; // 10% -> jackpotpool["paradice1s"]
    int64_t treasury_spx         = 0LL; // 5% + dust -> spade.treas
};

// Step 1 (`01 §4.6.2`): Immediate uncalled-bet refund BEFORE slicing or rake computation.
// Uncalled bets are never raked and are excluded from `pot_after_uncalled_refund`.
inline uncalled_refund refund_uncalled_excess(std::vector<commitment_entry>& entries) {
    int64_t max1       = 0LL;
    int64_t max2       = 0LL;
    int     max1_count = 0;
    size_t  max1_idx   = 0U;

    for (size_t i = 0U; i < entries.size(); ++i) {
        const int64_t c = entries[i].total_committed_spx;
        eosio::check(c >= 0LL, "negative seat commitment");
        if (c > max1) {
            max2       = max1;
            max1       = c;
            max1_count = 1;
            max1_idx   = i;
        } else if (c == max1 && c > 0LL) {
            ++max1_count;
            max2 = max1;
        } else if (c > max2) {
            max2 = c;
        }
    }

    if (max1 > max2 && max1_count == 1 && !entries[max1_idx].folded) {
        const int64_t excess = max1 - max2;
        entries[max1_idx].total_committed_spx -= excess;
        return uncalled_refund{ entries[max1_idx].seat_index, excess };
    }
    return uncalled_refund{ 255U, 0LL };
}

// Step 2 (`01 §4.6.2`): Deterministic level-slicing side pots with `CAMP-W5-01` dead-excess merge.
inline std::vector<pot_slice> build_side_pots(const std::vector<commitment_entry>& entries) {
    std::vector<int64_t> levels;
    levels.reserve(entries.size());
    int64_t expected_sum = 0LL;

    for (const auto& e : entries) {
        eosio::check(e.total_committed_spx >= 0LL, "negative seat commitment");
        expected_sum += e.total_committed_spx;
        if (!e.folded && e.total_committed_spx > 0LL) {
            levels.push_back(e.total_committed_spx);
        }
    }

    std::sort(levels.begin(), levels.end());
    levels.erase(std::unique(levels.begin(), levels.end()), levels.end());

    std::vector<pot_slice> slices;
    int64_t prev_level = 0LL;

    for (int64_t lvl : levels) {
        int64_t slice_amt = 0LL;
        std::vector<uint8_t> elig;
        for (const auto& e : entries) {
            if (e.total_committed_spx > prev_level) {
                const int64_t capped = std::min(e.total_committed_spx, lvl);
                slice_amt += (capped - prev_level);
            }
            if (!e.folded && e.total_committed_spx >= lvl) {
                elig.push_back(e.seat_index);
            }
        }
        std::sort(elig.begin(), elig.end());

        if (!slices.empty() && slices.back().eligible_seats == elig) {
            slices.back().amount_spx += slice_amt;
        } else if (slice_amt > 0LL) {
            pot_slice ps{};
            ps.pot_id         = static_cast<uint8_t>(slices.size());
            ps.amount_spx     = slice_amt;
            ps.rake_deducted  = 0LL;
            ps.eligible_seats = elig;
            slices.push_back(ps);
        }
        prev_level = lvl;
    }

    // Folded/forfeited dead commitments above `max_live` merge into highest contested live pot slice
    const int64_t max_live = levels.empty() ? 0LL : levels.back();
    int64_t dead_excess = 0LL;
    for (const auto& e : entries) {
        if (e.folded && e.total_committed_spx > max_live) {
            dead_excess += (e.total_committed_spx - max_live);
        }
    }
    if (dead_excess > 0LL) {
        if (!slices.empty()) {
            slices.back().amount_spx += dead_excess;
        } else {
            std::vector<uint8_t> live_elig;
            for (const auto& e : entries) {
                if (!e.folded) {
                    live_elig.push_back(e.seat_index);
                }
            }
            std::sort(live_elig.begin(), live_elig.end());
            if (!live_elig.empty()) {
                pot_slice ps{};
                ps.pot_id         = 0U;
                ps.amount_spx     = dead_excess;
                ps.rake_deducted  = 0LL;
                ps.eligible_seats = live_elig;
                slices.push_back(ps);
            }
        }
    }

    int64_t sliced_sum = 0LL;
    for (const auto& s : slices) {
        sliced_sum += s.amount_spx;
    }
    eosio::check(sliced_sum == expected_sum, "side-pot conservation mismatch");
    return slices;
}

// Step 3 & 4 (`01 §4.6.2`): Deduct Paradice rake (`50..100 bps`, `no_flop_no_drop`, `rake_cap_spx`)
// pro-rata across pot slices (last slice absorbs dust) before winner splitting.
inline int64_t deduct_paradice_rake(
    std::vector<pot_slice>& slices,
    uint16_t                rake_bps,
    int64_t                 rake_cap_spx,
    bool                    no_flop_no_drop,
    uint8_t                 street
) {
    eosio::check(rake_bps <= 100U, "poker rake_bps exceeds 100 bps (1%) maximum");
    if (slices.empty() || rake_bps == 0U || (no_flop_no_drop && street < 2U)) {
        return 0LL;
    }

    int64_t p_total = 0LL;
    for (const auto& s : slices) {
        p_total += s.amount_spx;
    }
    if (p_total <= 0LL) {
        return 0LL;
    }

    int64_t r_total = static_cast<int64_t>(
        (static_cast<__uint128_t>(p_total) * static_cast<__uint128_t>(rake_bps)) / 10000ULL
    );
    if (rake_cap_spx > 0LL && r_total > rake_cap_spx) {
        r_total = rake_cap_spx;
    }
    if (r_total <= 0LL) {
        return 0LL;
    }

    int64_t assigned_rake = 0LL;
    for (size_t i = 0U; i < slices.size(); ++i) {
        int64_t r_i = 0LL;
        if (i + 1U < slices.size()) {
            r_i = static_cast<int64_t>(
                (static_cast<__uint128_t>(r_total) * static_cast<__uint128_t>(slices[i].amount_spx)) /
                static_cast<__uint128_t>(p_total)
            );
        } else {
            r_i = r_total - assigned_rake;
        }
        r_i = std::min(r_i, slices[i].amount_spx);
        slices[i].amount_spx    -= r_i;
        slices[i].rake_deducted  = r_i;
        assigned_rake           += r_i;
    }
    eosio::check(assigned_rake == r_total, "pro-rata slice rake conservation mismatch");
    return r_total;
}

// Step 5 (`01 §4.6.2`): Split total hand rake `70% rake.lp / 15% chipgens / 10% jackpotpool / 5% treasury`
// with exact 0-dust conservation.
inline rake_distribution split_paradice_rake(
    int64_t  total_rake_spx,
    uint16_t rake_lp_share_bps,
    uint16_t rake_chip_share_bps,
    uint16_t rake_jackpot_share_bps,
    size_t   contributing_chips_count,
    bool     rake_lp_seeded
) {
    rake_distribution dist{};
    if (total_rake_spx <= 0LL) {
        return dist;
    }
    eosio::check(
        static_cast<uint32_t>(rake_lp_share_bps) +
        static_cast<uint32_t>(rake_chip_share_bps) +
        static_cast<uint32_t>(rake_jackpot_share_bps) <= 10000U,
        "rake share bps exceed 10000"
    );

    dist.total_rake_spx = total_rake_spx;
    const __uint128_t r128 = static_cast<__uint128_t>(total_rake_spx);

    const int64_t raw_lp_amt = static_cast<int64_t>((r128 * rake_lp_share_bps) / 10000ULL);
    // Defense-in-depth (`01 §4.6.2`): if `rake.lp` has 0 shares, route to treasury rather than unowned NAV
    dist.rake_lp_spx = rake_lp_seeded ? raw_lp_amt : 0LL;

    const int64_t raw_chip_amt = static_cast<int64_t>((r128 * rake_chip_share_bps) / 10000ULL);
    if (contributing_chips_count > 0U && raw_chip_amt > 0LL) {
        dist.chip_each_spx        = raw_chip_amt / static_cast<int64_t>(contributing_chips_count);
        dist.chip_distributed_spx = dist.chip_each_spx * static_cast<int64_t>(contributing_chips_count);
    }

    dist.jackpot_spx  = static_cast<int64_t>((r128 * rake_jackpot_share_bps) / 10000ULL);
    dist.treasury_spx = total_rake_spx - dist.rake_lp_spx - dist.chip_distributed_spx - dist.jackpot_spx;

    eosio::check(
        dist.rake_lp_spx + dist.chip_distributed_spx + dist.jackpot_spx + dist.treasury_spx == total_rake_spx,
        "poker rake 4-way split conservation mismatch"
    );
    return dist;
}

inline uint8_t clockwise_left_of_button_key(uint8_t seat_idx, uint8_t button_seat, uint8_t max_seats) {
    return static_cast<uint8_t>(
        (static_cast<uint16_t>(seat_idx) + static_cast<uint16_t>(max_seats) -
         static_cast<uint16_t>((button_seat + 1U) % max_seats)) % max_seats
    );
}

inline std::vector<winner_payout> split_pot_among_winners(
    const pot_slice&                                slice,
    const std::vector<std::pair<uint8_t, uint16_t>>& seat_scores,
    uint8_t                                         button_seat,
    uint8_t                                         max_seats,
    bool                                            is_uncontested
) {
    eosio::check(!slice.eligible_seats.empty(), "pot slice has no eligible seats");

    if (is_uncontested) {
        eosio::check(slice.eligible_seats.size() == 1U, "uncontested pot must have 1 survivor");
        return {
            winner_payout{ slice.eligible_seats[0U], slice.amount_spx, false, 0U }
        };
    }

    uint16_t best_score = 0U;
    for (uint8_t elig_seat : slice.eligible_seats) {
        uint16_t sc = 0U;
        for (const auto& kv : seat_scores) {
            if (kv.first == elig_seat) {
                sc = kv.second;
                break;
            }
        }
        eosio::check(sc >= 1U && sc <= 7462U, "missing showdown score for eligible seat");
        if (sc > best_score) {
            best_score = sc;
        }
    }

    std::vector<uint8_t> tied_seats;
    for (uint8_t elig_seat : slice.eligible_seats) {
        for (const auto& kv : seat_scores) {
            if (kv.first == elig_seat && kv.second == best_score) {
                tied_seats.push_back(elig_seat);
                break;
            }
        }
    }
    eosio::check(!tied_seats.empty(), "no winner found for pot slice");

    std::sort(tied_seats.begin(), tied_seats.end(), [&](uint8_t a, uint8_t b) {
        return clockwise_left_of_button_key(a, button_seat, max_seats) <
               clockwise_left_of_button_key(b, button_seat, max_seats);
    });

    const int64_t w_cnt      = static_cast<int64_t>(tied_seats.size());
    const int64_t base_share = slice.amount_spx / w_cnt;
    const int64_t odd_rem    = slice.amount_spx % w_cnt;

    std::vector<winner_payout> payouts;
    payouts.reserve(tied_seats.size());
    int64_t paid_sum = 0LL;
    for (size_t idx = 0U; idx < tied_seats.size(); ++idx) {
        const bool gets_odd = static_cast<int64_t>(idx) < odd_rem;
        const int64_t amt   = base_share + (gets_odd ? 1LL : 0LL);
        paid_sum += amt;
        payouts.push_back(winner_payout{ tied_seats[idx], amt, gets_odd, best_score });
    }
    eosio::check(paid_sum == slice.amount_spx, "pot award sum mismatch");
    return payouts;
}

} // namespace paradice::pots
