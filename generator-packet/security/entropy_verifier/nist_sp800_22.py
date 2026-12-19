"""Complete Executable 15-Test NIST SP 800-22 Rev. 1a Statistical Suite.

Implements all 15 statistical randomness tests from NIST Special Publication
800-22 Revision 1a (April 2010) at default significance level `alpha = 0.01`:

  1.  `monobit`                    (§2.1  Frequency / Monobit Test)
  2.  `block_frequency`            (§2.2  Frequency Test within a Block)
  3.  `runs`                       (§2.3  Runs Test)
  4.  `longest_run_of_ones`        (§2.4  Longest Run of Ones in a Block)
  5.  `binary_matrix_rank`         (§2.5  Binary Matrix Rank Test)
  6.  `dft_spectral`               (§2.6  Discrete Fourier Transform / Spectral)
  7.  `non_overlapping_template`   (§2.7  Non-overlapping Template Matching)
  8.  `overlapping_template`       (§2.8  Overlapping Template Matching, Rev. 1a exact)
  9.  `maurers_universal`          (§2.9  Maurer's Universal Statistical Test)
  10. `linear_complexity`          (§2.10 Linear Complexity Test via Berlekamp-Massey)
  11. `serial`                     (§2.11 Serial Test — nabla psi^2 & nabla^2 psi^2)
  12. `approximate_entropy`        (§2.12 Approximate Entropy Test)
  13. `cusum`                      (§2.13 Cumulative Sums — Forward & Backward)
  14. `random_excursions`          (§2.14 Random Excursions across 8 states)
  15. `random_excursions_variant`  (§2.15 Random Excursions Variant across 18 states)

Uses `scipy.special.gammaincc` and `numpy.fft.rfft` when available for speed,
and includes pure-Python Lentz continued-fraction `igamc` and Cooley-Tukey /
Bluestein FFT fallbacks so the module runs 100% offline with zero third-party
dependencies if needed.
"""

from __future__ import annotations

import cmath
import dataclasses
import math
from typing import Callable, Sequence

from .nist_sp800_90b import normalize_bit_sequence

try:
    import numpy as _np

    HAS_NUMPY = True
except Exception:  # pragma: no cover
    HAS_NUMPY = False

try:
    from scipy.special import gammaincc as _scipy_gammaincc

    HAS_SCIPY = True
except Exception:  # pragma: no cover
    HAS_SCIPY = False


DEFAULT_ALPHA_22: float = 0.01
UNIFORMITY_ALPHA_PT: float = 0.0001

ALL_15_TEST_NAMES: tuple[str, ...] = (
    "monobit",
    "block_frequency",
    "runs",
    "longest_run_of_ones",
    "binary_matrix_rank",
    "dft_spectral",
    "non_overlapping_template",
    "overlapping_template",
    "maurers_universal",
    "linear_complexity",
    "serial",
    "approximate_entropy",
    "cusum",
    "random_excursions",
    "random_excursions_variant",
)


@dataclasses.dataclass(frozen=True)
class NISTTestResult:
    name: str
    p_value: float
    passed: bool
    alpha: float = DEFAULT_ALPHA_22
    applicable: bool = True
    sub_p_values: tuple[float, ...] = ()
    detail: str = ""


@dataclasses.dataclass(frozen=True)
class SuiteEvaluationSummary:
    stream_count: int
    bits_per_stream: int
    applicable_test_count: int
    passed_proportion_count: int
    passed_uniformity_count: int
    s_pass: float
    s_unif: float
    per_test_pass_rate: dict[str, float]
    per_test_uniformity_pt: dict[str, float]
    stream_results: list[dict[str, NISTTestResult]]


# ---------------------------------------------------------------------------
# Special Functions (`igamc`, `normal_cdf`) & Pure-Python FFT Fallback
# ---------------------------------------------------------------------------
def _pure_igam(a: float, x: float) -> float:
    """Lower regularized incomplete gamma P(a, x) via power series (x < a + 1)."""
    if x <= 0.0:
        return 0.0
    ap = a
    total = 1.0 / a
    term = total
    for _ in range(500):
        ap += 1.0
        term *= x / ap
        total += term
        if abs(term) < abs(total) * 1e-15:
            break
    log_pref = -x + a * math.log(x) - math.lgamma(a)
    if log_pref < -700.0:
        return 0.0
    return min(1.0, max(0.0, total * math.exp(log_pref)))


def _pure_igamc(a: float, x: float) -> float:
    """Upper regularized incomplete gamma Q(a, x) via Lentz continued fraction."""
    if x <= 0.0:
        return 1.0
    if a <= 0.0:
        return 0.0
    if x < a + 1.0:
        return max(0.0, min(1.0, 1.0 - _pure_igam(a, x)))

    tiny = 1e-300
    b = x + 1.0 - a
    c = 1.0 / tiny
    d = 1.0 / b if b != 0.0 else 1.0 / tiny
    h = d
    for i in range(1, 500):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < tiny:
            d = tiny
        c = b + an / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-15:
            break

    log_pref = -x + a * math.log(x) - math.lgamma(a)
    if log_pref < -700.0:
        return 0.0
    return max(0.0, min(1.0, h * math.exp(log_pref)))


def igamc(a: float, x: float) -> float:
    """Upper regularized incomplete gamma Q(a, x) = 1/Gamma(a) int_x^inf t^(a-1) e^-t dt."""
    if math.isnan(a) or math.isnan(x) or a <= 0.0:
        return 0.0
    if x <= 0.0:
        return 1.0
    if HAS_SCIPY:
        return float(_scipy_gammaincc(a, x))
    return _pure_igamc(a, x)


def normal_cdf(x: float) -> float:
    """Standard normal cumulative distribution function Phi(x)."""
    return 0.5 * math.erfc(-x / math.sqrt(2.0))


def _pure_fft_radix2(buf: list[complex], invert: bool = False) -> list[complex]:
    """Iterative radix-2 Cooley-Tukey FFT over power-of-two length."""
    n = len(buf)
    a = list(buf)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            a[i], a[j] = a[j], a[i]

    length = 2
    sign = 1.0 if invert else -1.0
    while length <= n:
        ang = sign * 2.0 * math.pi / length
        wlen = complex(math.cos(ang), math.sin(ang))
        half = length >> 1
        for i in range(0, n, length):
            w = 1.0 + 0.0j
            for k in range(half):
                u = a[i + k]
                v = a[i + k + half] * w
                a[i + k] = u + v
                a[i + k + half] = u - v
                w *= wlen
        length <<= 1

    if invert:
        return [val / n for val in a]
    return a


def _pure_dft_arbitrary(seq: list[float]) -> list[complex]:
    """Exact Bluestein chirp-z transform DFT for arbitrary length `n` in O(n log n)."""
    n = len(seq)
    if n == 0:
        return []
    if (n & (n - 1)) == 0:
        return _pure_fft_radix2([complex(v, 0.0) for v in seq], invert=False)
    m = 1 << ((2 * n - 1).bit_length())
    chirp = [cmath.exp(1j * math.pi * ((k * k) % (2 * n)) / n) for k in range(n)]
    a = [0j] * m
    b = [0j] * m
    for k in range(n):
        a[k] = seq[k] * chirp[k].conjugate()
        b[k] = chirp[k]
        if k > 0:
            b[m - k] = chirp[k]
    fa = _pure_fft_radix2(a, invert=False)
    fb = _pure_fft_radix2(b, invert=False)
    fc = [fa[i] * fb[i] for i in range(m)]
    conv = _pure_fft_radix2(fc, invert=True)
    return [conv[k] * chirp[k].conjugate() for k in range(n)]


# ---------------------------------------------------------------------------
# 1. Frequency (Monobit) Test — NIST SP 800-22 §2.1
# ---------------------------------------------------------------------------
def monobit(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    alpha: float = DEFAULT_ALPHA_22,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    if n < 100:
        return NISTTestResult("monobit", 0.0, False, alpha, applicable=False, detail=f"n={n}<100")
    ones = sum(bits)
    s_n = 2 * ones - n
    s_obs = abs(s_n) / math.sqrt(n)
    p = math.erfc(s_obs / math.sqrt(2.0))
    return NISTTestResult("monobit", p, p >= alpha, alpha, sub_p_values=(p,))


# ---------------------------------------------------------------------------
# 2. Frequency Test within a Block — NIST SP 800-22 §2.2
# ---------------------------------------------------------------------------
def block_frequency(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    block_size: int = 128,
    alpha: float = DEFAULT_ALPHA_22,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    if n < 100:
        return NISTTestResult("block_frequency", 0.0, False, alpha, applicable=False, detail=f"n={n}<100")
    m = block_size if n >= block_size else max(10, n // 10)
    num_blocks = n // m
    if num_blocks < 1:
        return NISTTestResult("block_frequency", 0.0, False, alpha, applicable=False, detail="num_blocks<1")

    sq_sum = 0.0
    for i in range(num_blocks):
        pi_i = sum(bits[i * m : (i + 1) * m]) / m
        diff = pi_i - 0.5
        sq_sum += diff * diff

    chi2 = 4.0 * m * sq_sum
    p = igamc(num_blocks / 2.0, chi2 / 2.0)
    return NISTTestResult("block_frequency", p, p >= alpha, alpha, sub_p_values=(p,), detail=f"M={m},N={num_blocks}")


# ---------------------------------------------------------------------------
# 3. Runs Test — NIST SP 800-22 §2.3
# ---------------------------------------------------------------------------
def runs(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    alpha: float = DEFAULT_ALPHA_22,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    if n < 100:
        return NISTTestResult("runs", 0.0, False, alpha, applicable=False, detail=f"n={n}<100")
    pi = sum(bits) / n
    tau = 2.0 / math.sqrt(n)
    if abs(pi - 0.5) >= tau:
        return NISTTestResult("runs", 0.0, False, alpha, sub_p_values=(0.0,), detail="pi_pretest_failed")

    v_obs = 1 + sum(1 for i in range(n - 1) if bits[i] != bits[i + 1])
    num = abs(v_obs - 2.0 * n * pi * (1.0 - pi))
    den = 2.0 * math.sqrt(2.0 * n) * pi * (1.0 - pi)
    p = math.erfc(num / den) if den > 0.0 else 0.0
    return NISTTestResult("runs", p, p >= alpha, alpha, sub_p_values=(p,))


# ---------------------------------------------------------------------------
# 4. Longest Run of Ones in a Block — NIST SP 800-22 §2.4
# ---------------------------------------------------------------------------
def longest_run_of_ones(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    alpha: float = DEFAULT_ALPHA_22,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    if n < 128:
        return NISTTestResult(
            "longest_run_of_ones", 0.0, False, alpha, applicable=False, detail=f"n={n}<128"
        )

    if n < 6272:
        m = 8
        k_dof = 3
        v_bounds = (1, 2, 3, 4)
        pi_probs = (0.2148, 0.3672, 0.2305, 0.1875)
    elif n < 750_000:
        m = 128
        k_dof = 5
        v_bounds = (4, 5, 6, 7, 8, 9)
        pi_probs = (0.1174, 0.2430, 0.2493, 0.1752, 0.1027, 0.1124)
    else:
        m = 10_000
        k_dof = 6
        v_bounds = (10, 11, 12, 13, 14, 15, 16)
        pi_probs = (0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0727)

    num_blocks = n // m
    nu = [0] * (k_dof + 1)
    low_cap = v_bounds[0]
    high_cap = v_bounds[-1]

    for blk_idx in range(num_blocks):
        max_run = 0
        cur = 0
        for b in bits[blk_idx * m : (blk_idx + 1) * m]:
            if b == 1:
                cur += 1
                if cur > max_run:
                    max_run = cur
            else:
                cur = 0
        if max_run <= low_cap:
            nu[0] += 1
        elif max_run >= high_cap:
            nu[k_dof] += 1
        else:
            nu[max_run - low_cap] += 1

    chi2 = sum(
        ((nu[i] - num_blocks * pi_probs[i]) ** 2) / (num_blocks * pi_probs[i])
        for i in range(k_dof + 1)
    )
    p = igamc(k_dof / 2.0, chi2 / 2.0)
    return NISTTestResult(
        "longest_run_of_ones", p, p >= alpha, alpha, sub_p_values=(p,), detail=f"M={m},N={num_blocks}"
    )


# ---------------------------------------------------------------------------
# 5. Binary Matrix Rank Test — NIST SP 800-22 §2.5
# ---------------------------------------------------------------------------
def _gf2_matrix_rank_32x32(rows_u32: list[int]) -> int:
    """Compute exact GF(2) rank of a 32x32 binary matrix represented as 32 uint32s."""
    mat = list(rows_u32)
    rank = 0
    for col in range(31, -1, -1):
        mask = 1 << col
        pivot = -1
        for r in range(rank, 32):
            if mat[r] & mask:
                pivot = r
                break
        if pivot == -1:
            continue
        mat[rank], mat[pivot] = mat[pivot], mat[rank]
        piv_val = mat[rank]
        for r in range(rank + 1, 32):
            if mat[r] & mask:
                mat[r] ^= piv_val
        rank += 1
    return rank


def _exact_gf2_rank_probs(m: int = 32, q: int = 32) -> tuple[float, float, float]:
    def prob_r(r: int) -> float:
        prod = 1.0
        for i in range(r):
            prod *= ((1.0 - 2.0 ** (i - q)) * (1.0 - 2.0 ** (i - m))) / (1.0 - 2.0 ** (i - r))
        return (2.0 ** (r * (q + m - r) - m * q)) * prod

    p_full = prob_r(m)
    p_m1 = prob_r(m - 1)
    return p_full, p_m1, 1.0 - p_full - p_m1


_RANK32_P32, _RANK32_P31, _RANK32_PLE30 = _exact_gf2_rank_probs(32, 32)


def binary_matrix_rank(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    alpha: float = DEFAULT_ALPHA_22,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    num_matrices = n // 1024
    if num_matrices < 38:
        return NISTTestResult(
            "binary_matrix_rank",
            0.0,
            False,
            alpha,
            applicable=False,
            detail=f"N={num_matrices}<38 (requires n>=38912)",
        )

    f_32 = 0
    f_31 = 0
    for idx in range(num_matrices):
        base = idx * 1024
        rows_u32: list[int] = []
        for r in range(32):
            rb = base + r * 32
            val = 0
            for b in bits[rb : rb + 32]:
                val = (val << 1) | b
            rows_u32.append(val)
        rk = _gf2_matrix_rank_32x32(rows_u32)
        if rk == 32:
            f_32 += 1
        elif rk == 31:
            f_31 += 1

    f_rem = num_matrices - f_32 - f_31
    chi2 = (
        ((f_32 - num_matrices * _RANK32_P32) ** 2) / (num_matrices * _RANK32_P32)
        + ((f_31 - num_matrices * _RANK32_P31) ** 2) / (num_matrices * _RANK32_P31)
        + ((f_rem - num_matrices * _RANK32_PLE30) ** 2) / (num_matrices * _RANK32_PLE30)
    )
    p = math.exp(-chi2 / 2.0)
    return NISTTestResult(
        "binary_matrix_rank", p, p >= alpha, alpha, sub_p_values=(p,), detail=f"N={num_matrices}"
    )


# ---------------------------------------------------------------------------
# 6. Discrete Fourier Transform (Spectral) Test — NIST SP 800-22 Rev. 1a §2.6
# ---------------------------------------------------------------------------
def dft_spectral(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    alpha: float = DEFAULT_ALPHA_22,
    use_numpy: bool = True,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    if n < 100:
        return NISTTestResult("dft_spectral", 0.0, False, alpha, applicable=False, detail=f"n={n}<100")

    half_n = n // 2
    threshold = math.sqrt(math.log(1.0 / 0.05) * n)
    if use_numpy and HAS_NUMPY:
        arr = _np.fromiter((1.0 if b == 1 else -1.0 for b in bits), dtype=_np.float64, count=n)
        mags = _np.abs(_np.fft.rfft(arr)[:half_n])
        n1 = int(_np.sum(mags < threshold))
    else:
        x_seq = [1.0 if b == 1 else -1.0 for b in bits]
        spec = _pure_dft_arbitrary(x_seq)[:half_n]
        n1 = sum(1 for c in spec if abs(c) < threshold)

    n0 = 0.95 * n / 2.0
    # NIST SP 800-22 Rev. 1a corrected variance denominator: n * 0.95 * 0.05 / 4.0
    d = (n1 - n0) / math.sqrt(n * 0.95 * 0.05 / 4.0)
    p = math.erfc(abs(d) / math.sqrt(2.0))
    return NISTTestResult("dft_spectral", p, p >= alpha, alpha, sub_p_values=(p,))


# ---------------------------------------------------------------------------
# 7. Non-overlapping Template Matching Test — NIST SP 800-22 §2.7
# ---------------------------------------------------------------------------
DEFAULT_APERIO_TEMPLATE_9: tuple[int, ...] = (0, 0, 0, 0, 0, 0, 0, 0, 1)


def non_overlapping_template(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    template: Sequence[int] = DEFAULT_APERIO_TEMPLATE_9,
    num_blocks: int = 8,
    alpha: float = DEFAULT_ALPHA_22,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    m = len(template)
    block_len = n // num_blocks
    if block_len <= m or block_len < 64:
        return NISTTestResult(
            "non_overlapping_template",
            0.0,
            False,
            alpha,
            applicable=False,
            detail=f"M={block_len} too short for m={m}",
        )

    tmpl_int = 0
    for b in template:
        tmpl_int = (tmpl_int << 1) | (int(b) & 1)
    mask = (1 << m) - 1

    mu = (block_len - m + 1) / (2.0**m)
    sigma2 = block_len * ((1.0 / (2.0**m)) - ((2.0 * m - 1.0) / (2.0 ** (2 * m))))
    if sigma2 <= 0.0:
        return NISTTestResult("non_overlapping_template", 0.0, False, alpha, applicable=False)

    chi2 = 0.0
    for blk in range(num_blocks):
        seg = bits[blk * block_len : (blk + 1) * block_len]
        hits = 0
        pos = 0
        limit = block_len - m
        while pos <= limit:
            win = 0
            for k in range(m):
                win = (win << 1) | seg[pos + k]
            if (win & mask) == tmpl_int:
                hits += 1
                pos += m
            else:
                pos += 1
        chi2 += ((hits - mu) ** 2) / sigma2

    p = igamc(num_blocks / 2.0, chi2 / 2.0)
    return NISTTestResult(
        "non_overlapping_template", p, p >= alpha, alpha, sub_p_values=(p,), detail=f"m={m},N={num_blocks}"
    )


# ---------------------------------------------------------------------------
# 8. Overlapping Template Matching Test — NIST SP 800-22 Rev. 1a §2.8 & §3.8
# ---------------------------------------------------------------------------
# Exact Hamano-Kaneko probabilities for m=9, M=1032, K=5 from NIST STS 2.1.2
_OVERLAP_M9_PI: tuple[float, ...] = (
    0.364091,
    0.185659,
    0.139381,
    0.100571,
    0.0704323,
    1.0 - (0.364091 + 0.185659 + 0.139381 + 0.100571 + 0.0704323),
)


def overlapping_template(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    alpha: float = DEFAULT_ALPHA_22,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    m = 9
    block_len = 1032
    k_dof = 5
    num_blocks = n // block_len
    if num_blocks < 10:
        return NISTTestResult(
            "overlapping_template",
            0.0,
            False,
            alpha,
            applicable=False,
            detail=f"N={num_blocks}<10 (requires n>=10320)",
        )

    nu = [0] * (k_dof + 1)
    for blk in range(num_blocks):
        seg = bits[blk * block_len : (blk + 1) * block_len]
        run_ones = 0
        hits = 0
        for b in seg:
            if b == 1:
                run_ones += 1
                if run_ones >= m:
                    hits += 1
            else:
                run_ones = 0
        nu[min(hits, k_dof)] += 1

    chi2 = sum(
        ((nu[i] - num_blocks * _OVERLAP_M9_PI[i]) ** 2) / (num_blocks * _OVERLAP_M9_PI[i])
        for i in range(k_dof + 1)
    )
    p = igamc(k_dof / 2.0, chi2 / 2.0)
    return NISTTestResult(
        "overlapping_template", p, p >= alpha, alpha, sub_p_values=(p,), detail=f"m={m},N={num_blocks}"
    )


# ---------------------------------------------------------------------------
# 9. Maurer's "Universal Statistical" Test — NIST SP 800-22 §2.9
# ---------------------------------------------------------------------------
# Exact Maurer (1992) / NIST §2.9.7 expected values and theoretical variances:
_MAURER_PARAMS: dict[int, tuple[float, float]] = {
    5: (4.2534266, 2.705),
    6: (5.2177052, 2.954),
    7: (6.1962507, 3.125),
    8: (7.1836656, 3.238),
    9: (8.1764248, 3.311),
    10: (9.1723243, 3.356),
    11: (10.170032, 3.384),
    12: (11.168765, 3.401),
    13: (12.168070, 3.410),
    14: (13.167693, 3.416),
    15: (14.167488, 3.419),
    16: (15.167379, 3.421),
}


def _select_maurer_l(n: int) -> int:
    thresholds = (
        (1_059_061_760, 16),
        (496_435_200, 15),
        (231_669_760, 14),
        (107_560_960, 13),
        (49_643_520, 12),
        (22_753_280, 11),
        (10_342_400, 10),
        (4_654_080, 9),
        (2_068_480, 8),
        (904_960, 7),
        (387_840, 6),
        (17_600, 5),
    )
    for min_n, l_val in thresholds:
        if n >= min_n:
            return l_val
    return 0


def maurers_universal(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    l_block: int | None = None,
    q_init: int | None = None,
    alpha: float = DEFAULT_ALPHA_22,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    l_val = l_block if l_block is not None else _select_maurer_l(n)
    if l_val not in _MAURER_PARAMS:
        return NISTTestResult(
            "maurers_universal",
            0.0,
            False,
            alpha,
            applicable=False,
            detail=f"n={n}<17600 insufficient for Maurer L>=5",
        )

    q_val = q_init if q_init is not None else 10 * (1 << l_val)
    total_blocks = n // l_val
    k_blocks = total_blocks - q_val
    if k_blocks < 100:
        return NISTTestResult(
            "maurers_universal",
            0.0,
            False,
            alpha,
            applicable=False,
            detail=f"K={k_blocks}<100 for L={l_val},Q={q_val}",
        )

    table = [0] * (1 << l_val)
    for idx in range(1, q_val + 1):
        base = (idx - 1) * l_val
        dec = 0
        for b in bits[base : base + l_val]:
            dec = (dec << 1) | b
        table[dec] = idx

    sum_log2 = 0.0
    for idx in range(q_val + 1, q_val + k_blocks + 1):
        base = (idx - 1) * l_val
        dec = 0
        for b in bits[base : base + l_val]:
            dec = (dec << 1) | b
        dist = idx - table[dec]
        table[dec] = idx
        sum_log2 += math.log2(dist)

    fn = sum_log2 / k_blocks
    expected, variance = _MAURER_PARAMS[l_val]
    c = 0.7 - (0.8 / l_val) + (4.0 + (32.0 / l_val)) * ((k_blocks ** (-3.0 / l_val)) / 15.0)
    sigma = c * math.sqrt(variance / k_blocks)
    p = math.erfc(abs(fn - expected) / (math.sqrt(2.0) * sigma)) if sigma > 0.0 else 0.0
    return NISTTestResult(
        "maurers_universal",
        p,
        p >= alpha,
        alpha,
        sub_p_values=(p,),
        detail=f"L={l_val},Q={q_val},K={k_blocks}",
    )


# ---------------------------------------------------------------------------
# 10. Linear Complexity Test — NIST SP 800-22 §2.10
# ---------------------------------------------------------------------------
_LC_PI: tuple[float, ...] = (
    1.0 / 96.0,
    1.0 / 32.0,
    1.0 / 8.0,
    1.0 / 2.0,
    1.0 / 4.0,
    1.0 / 16.0,
    1.0 / 48.0,
)


def berlekamp_massey_gf2(bits: Sequence[int]) -> int:
    """Fast integer-bitmask GF(2) Berlekamp-Massey linear complexity solver."""
    c = 1
    b = 1
    l_deg = 0
    m = -1
    s_hist = 0
    for idx, bit in enumerate(bits):
        s_hist = (s_hist << 1) | (bit & 1)
        discrepancy = (c & s_hist).bit_count() & 1
        if discrepancy == 1:
            t = c
            c ^= b << (idx - m)
            if l_deg <= (idx >> 1):
                l_deg = idx + 1 - l_deg
                m = idx
                b = t
    return l_deg


def linear_complexity(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    block_size: int = 500,
    alpha: float = DEFAULT_ALPHA_22,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    m = block_size
    num_blocks = n // m
    if m < 500 or num_blocks < 20:
        return NISTTestResult(
            "linear_complexity",
            0.0,
            False,
            alpha,
            applicable=False,
            detail=f"M={m},N={num_blocks} (requires M>=500 and N>=20, i.e. n>=10000)",
        )

    sign_m = 1.0 if (m % 2 == 0) else -1.0
    sign_mp1 = -sign_m
    mu = (m / 2.0) + ((9.0 + sign_mp1) / 36.0) - (((m / 3.0) + (2.0 / 9.0)) / (2.0**m))

    nu = [0] * 7
    for blk in range(num_blocks):
        l_i = berlekamp_massey_gf2(bits[blk * m : (blk + 1) * m])
        t_i = sign_m * (l_i - mu) + (2.0 / 9.0)
        if t_i <= -2.5:
            nu[0] += 1
        elif t_i <= -1.5:
            nu[1] += 1
        elif t_i <= -0.5:
            nu[2] += 1
        elif t_i <= 0.5:
            nu[3] += 1
        elif t_i <= 1.5:
            nu[4] += 1
        elif t_i <= 2.5:
            nu[5] += 1
        else:
            nu[6] += 1

    chi2 = sum(
        ((nu[i] - num_blocks * _LC_PI[i]) ** 2) / (num_blocks * _LC_PI[i])
        for i in range(7)
    )
    p = igamc(3.0, chi2 / 2.0)
    return NISTTestResult(
        "linear_complexity", p, p >= alpha, alpha, sub_p_values=(p,), detail=f"M={m},N={num_blocks}"
    )


# ---------------------------------------------------------------------------
# 11. Serial Test — NIST SP 800-22 §2.11
# ---------------------------------------------------------------------------
def _psi_squared(bits: list[int], k: int) -> float:
    if k <= 0:
        return 0.0
    n = len(bits)
    ext = bits + bits[: k - 1]
    counts = [0] * (1 << k)
    mask = (1 << k) - 1
    val = 0
    for b in ext[: k - 1]:
        val = ((val << 1) | b) & mask
    for b in ext[k - 1 :]:
        val = ((val << 1) | b) & mask
        counts[val] += 1
    return ((1 << k) / n) * sum(c * c for c in counts) - n


def serial(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    m_block: int | None = None,
    alpha: float = DEFAULT_ALPHA_22,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    if n < 100:
        return NISTTestResult("serial", 0.0, False, alpha, applicable=False, detail=f"n={n}<100")

    # NIST §2.11.7 constraint: m < floor(log2(n)) - 2
    max_valid_m = max(2, int(math.floor(math.log2(n))) - 3)
    m = m_block if m_block is not None else min(12, max_valid_m)
    if m < 2:
        return NISTTestResult("serial", 0.0, False, alpha, applicable=False, detail=f"m={m}<2")

    psi_m = _psi_squared(bits, m)
    psi_m1 = _psi_squared(bits, m - 1)
    psi_m2 = _psi_squared(bits, m - 2)

    del1 = max(0.0, psi_m - psi_m1)
    del2 = max(0.0, psi_m - 2.0 * psi_m1 + psi_m2)

    p1 = igamc(2.0 ** (m - 2), del1 / 2.0)
    p2 = igamc(2.0 ** (m - 3), del2 / 2.0)
    p_min = min(p1, p2)
    return NISTTestResult(
        "serial",
        p_min,
        p_min >= alpha,
        alpha,
        sub_p_values=(p1, p2),
        detail=f"m={m}",
    )


# ---------------------------------------------------------------------------
# 12. Approximate Entropy Test — NIST SP 800-22 §2.12
# ---------------------------------------------------------------------------
def _apen_phi(bits: list[int], k: int) -> float:
    if k <= 0:
        return 0.0
    n = len(bits)
    ext = bits + bits[: k - 1]
    counts = [0] * (1 << k)
    mask = (1 << k) - 1
    val = 0
    for b in ext[: k - 1]:
        val = ((val << 1) | b) & mask
    for b in ext[k - 1 :]:
        val = ((val << 1) | b) & mask
        counts[val] += 1
    return sum((c / n) * math.log(c / n) for c in counts if c > 0)


def approximate_entropy(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    m_block: int | None = None,
    alpha: float = DEFAULT_ALPHA_22,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    if n < 100:
        return NISTTestResult(
            "approximate_entropy", 0.0, False, alpha, applicable=False, detail=f"n={n}<100"
        )

    # NIST §2.12.7 constraint: m < floor(log2(n)) - 5
    max_valid_m = max(2, int(math.floor(math.log2(n))) - 6)
    m = m_block if m_block is not None else min(10, max_valid_m)

    ap_en = _apen_phi(bits, m) - _apen_phi(bits, m + 1)
    chi2 = max(0.0, 2.0 * n * (math.log(2.0) - ap_en))
    p = igamc(float(1 << (m - 1)), chi2 / 2.0)
    return NISTTestResult(
        "approximate_entropy", p, p >= alpha, alpha, sub_p_values=(p,), detail=f"m={m}"
    )


# ---------------------------------------------------------------------------
# 13. Cumulative Sums (Cusum) Test — NIST SP 800-22 §2.13
# ---------------------------------------------------------------------------
def _cusum_direction_p(bits: Sequence[int], reverse: bool) -> float:
    n = len(bits)
    s = 0
    z = 0
    seq = reversed(bits) if reverse else bits
    for b in seq:
        s += 1 if b == 1 else -1
        abs_s = -s if s < 0 else s
        if abs_s > z:
            z = abs_s
    if z == 0:
        return 1.0

    sqrt_n = math.sqrt(n)
    # NIST cusum.c uses C truncation toward zero (`int(...)`) for summation bounds
    k_start_1 = int((-n / z + 1.0) / 4.0)
    k_end = int((n / z - 1.0) / 4.0)
    sum1 = 0.0
    for k in range(k_start_1, k_end + 1):
        sum1 += normal_cdf(((4 * k + 1) * z) / sqrt_n) - normal_cdf(((4 * k - 1) * z) / sqrt_n)

    k_start_2 = int((-n / z - 3.0) / 4.0)
    sum2 = 0.0
    for k in range(k_start_2, k_end + 1):
        sum2 += normal_cdf(((4 * k + 3) * z) / sqrt_n) - normal_cdf(((4 * k + 1) * z) / sqrt_n)

    return max(0.0, min(1.0, 1.0 - sum1 + sum2))


def cusum(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    alpha: float = DEFAULT_ALPHA_22,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    if n < 100:
        return NISTTestResult("cusum", 0.0, False, alpha, applicable=False, detail=f"n={n}<100")

    p_fwd = _cusum_direction_p(bits, reverse=False)
    p_bwd = _cusum_direction_p(bits, reverse=True)
    p_min = min(p_fwd, p_bwd)
    return NISTTestResult(
        "cusum",
        p_min,
        p_min >= alpha,
        alpha,
        sub_p_values=(p_fwd, p_bwd),
        detail="forward,backward",
    )


# ---------------------------------------------------------------------------
# 14. Random Excursions Test — NIST SP 800-22 §2.14
# ---------------------------------------------------------------------------
_RE_STATES: tuple[int, ...] = (-4, -3, -2, -1, 1, 2, 3, 4)


def _re_state_probs(abs_x: int) -> tuple[float, ...]:
    p0 = 1.0 - 1.0 / (2.0 * abs_x)
    base = 1.0 / (4.0 * abs_x * abs_x)
    p1 = base
    p2 = base * p0
    p3 = p2 * p0
    p4 = p3 * p0
    p5 = (1.0 / (2.0 * abs_x)) * (p0**4)
    return (p0, p1, p2, p3, p4, p5)


_RE_PI_TABLE: dict[int, tuple[float, ...]] = {st: _re_state_probs(abs(st)) for st in _RE_STATES}


def random_excursions(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    alpha: float = DEFAULT_ALPHA_22,
    strict_j500: bool = False,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    if n < 1000:
        return NISTTestResult(
            "random_excursions", 0.0, False, alpha, applicable=False, detail=f"n={n}<1000"
        )

    # Walk S' = [0, S_1, ..., S_n, 0], counting visits per cycle for states -4..+4
    s = 0
    cycles = 0
    cycle_hits = {st: 0 for st in _RE_STATES}
    nu = {st: [0, 0, 0, 0, 0, 0] for st in _RE_STATES}

    for b in bits:
        s += 1 if b == 1 else -1
        if s == 0:
            cycles += 1
            for st in _RE_STATES:
                nu[st][min(cycle_hits[st], 5)] += 1
                cycle_hits[st] = 0
        elif -4 <= s <= 4:
            cycle_hits[s] += 1

    # Trailing appended zero completes final cycle
    cycles += 1
    for st in _RE_STATES:
        nu[st][min(cycle_hits[st], 5)] += 1

    # Detect pathological non-returning walks (e.g. stuck or heavily biased stream: J == 1 on large n)
    if cycles <= 2 and n >= 10_000:
        return NISTTestResult(
            "random_excursions",
            0.0,
            False,
            alpha,
            applicable=True,
            sub_p_values=(0.0,) * 8,
            detail=f"degenerate_zero_crossings:J={cycles}",
        )

    min_cycles = max(500, int(0.005 * math.sqrt(n))) if (strict_j500 or n >= 1_000_000) else max(50, int(0.005 * math.sqrt(n)))
    if cycles < min_cycles:
        return NISTTestResult(
            "random_excursions",
            1.0,
            True,
            alpha,
            applicable=False,
            detail=f"insufficient_cycles:J={cycles}<{min_cycles}",
        )

    p_vals: list[float] = []
    for st in _RE_STATES:
        probs = _RE_PI_TABLE[st]
        chi2 = sum(
            ((nu[st][k] - cycles * probs[k]) ** 2) / (cycles * probs[k])
            for k in range(6)
        )
        p_vals.append(igamc(2.5, chi2 / 2.0))

    p_min = min(p_vals)
    return NISTTestResult(
        "random_excursions",
        p_min,
        p_min >= alpha,
        alpha,
        applicable=True,
        sub_p_values=tuple(p_vals),
        detail=f"J={cycles}",
    )


# ---------------------------------------------------------------------------
# 15. Random Excursions Variant Test — NIST SP 800-22 §2.15
# ---------------------------------------------------------------------------
_REV_STATES: tuple[int, ...] = (
    -9, -8, -7, -6, -5, -4, -3, -2, -1, 1, 2, 3, 4, 5, 6, 7, 8, 9
)


def random_excursions_variant(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    alpha: float = DEFAULT_ALPHA_22,
    strict_j500: bool = False,
) -> NISTTestResult:
    bits = normalize_bit_sequence(samples)
    n = len(bits)
    if n < 1000:
        return NISTTestResult(
            "random_excursions_variant", 0.0, False, alpha, applicable=False, detail=f"n={n}<1000"
        )

    s = 0
    cycles = 0
    counts = {st: 0 for st in _REV_STATES}
    for b in bits:
        s += 1 if b == 1 else -1
        if s == 0:
            cycles += 1
        elif -9 <= s <= 9:
            counts[s] += 1
    cycles += 1  # Trailing 0 in S'

    if cycles <= 2 and n >= 10_000:
        return NISTTestResult(
            "random_excursions_variant",
            0.0,
            False,
            alpha,
            applicable=True,
            sub_p_values=(0.0,) * 18,
            detail=f"degenerate_zero_crossings:J={cycles}",
        )

    min_cycles = max(500, int(0.005 * math.sqrt(n))) if (strict_j500 or n >= 1_000_000) else max(50, int(0.005 * math.sqrt(n)))
    if cycles < min_cycles:
        return NISTTestResult(
            "random_excursions_variant",
            1.0,
            True,
            alpha,
            applicable=False,
            detail=f"insufficient_cycles:J={cycles}<{min_cycles}",
        )

    p_vals: list[float] = []
    for st in _REV_STATES:
        denom = math.sqrt(2.0 * cycles * (4.0 * abs(st) - 2.0))
        p_vals.append(math.erfc(abs(counts[st] - cycles) / denom) if denom > 0.0 else 0.0)

    p_min = min(p_vals)
    return NISTTestResult(
        "random_excursions_variant",
        p_min,
        p_min >= alpha,
        alpha,
        applicable=True,
        sub_p_values=tuple(p_vals),
        detail=f"J={cycles}",
    )


# ---------------------------------------------------------------------------
# Full 15-Test Runner & Multi-Stream NIST §4.2 Proportion / Uniformity Scorer
# ---------------------------------------------------------------------------
TEST_REGISTRY: dict[str, Callable[..., NISTTestResult]] = {
    "monobit": monobit,
    "block_frequency": block_frequency,
    "runs": runs,
    "longest_run_of_ones": longest_run_of_ones,
    "binary_matrix_rank": binary_matrix_rank,
    "dft_spectral": dft_spectral,
    "non_overlapping_template": non_overlapping_template,
    "overlapping_template": overlapping_template,
    "maurers_universal": maurers_universal,
    "linear_complexity": linear_complexity,
    "serial": serial,
    "approximate_entropy": approximate_entropy,
    "cusum": cusum,
    "random_excursions": random_excursions,
    "random_excursions_variant": random_excursions_variant,
}


def run_all_15_tests(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    alpha: float = DEFAULT_ALPHA_22,
) -> dict[str, NISTTestResult]:
    """Execute all 15 NIST SP 800-22 Rev. 1a tests on a single bit sequence."""
    bits = normalize_bit_sequence(samples)
    return {name: fn(bits, alpha=alpha) for name, fn in TEST_REGISTRY.items()}


def nist_min_pass_count(num_streams: int, alpha: float = DEFAULT_ALPHA_22) -> int:
    """Compute NIST SP 800-22 §4.2.1 (`assess.c`) integer minimum passing streams out of `m`."""
    if num_streams <= 0:
        return 0
    if num_streams == 1:
        return 1
    bound = 1.0 - alpha - 3.0 * math.sqrt(alpha * (1.0 - alpha) / num_streams)
    return max(1, int(math.floor(num_streams * max(0.0, bound))))


def nist_min_pass_proportion(num_streams: int, alpha: float = DEFAULT_ALPHA_22) -> float:
    """Compute NIST SP 800-22 §4.2.1 minimum pass rate corresponding to `nist_min_pass_count`."""
    if num_streams <= 0:
        return 1.0
    return nist_min_pass_count(num_streams, alpha=alpha) / num_streams


def p_value_uniformity_chi2(p_values: Sequence[float]) -> float:
    """Compute NIST SP 800-22 §4.2.2 10-bin chi-squared uniformity P_T (`>= 0.0001`)."""
    m = len(p_values)
    if m == 0:
        return 0.0
    if m < 10:
        # Exact Kolmogorov-Smirnov statistic against Uniform[0, 1] when m < 10
        sorted_p = sorted(min(1.0, max(0.0, p)) for p in p_values)
        d_max = max(
            max(abs((i + 1) / m - p), abs(p - i / m))
            for i, p in enumerate(sorted_p)
        )
        lam = (math.sqrt(m) + 0.12 + 0.11 / math.sqrt(m)) * d_max
        if lam <= 0.0:
            return 1.0
        # Asymptotic Kolmogorov tail 2 * sum_{k>=1} (-1)^(k-1) exp(-2 k^2 lam^2)
        total = 0.0
        for k in range(1, 50):
            term = math.exp(-2.0 * k * k * lam * lam)
            total += term if (k % 2 == 1) else -term
            if term < 1e-15:
                break
        return max(0.0, min(1.0, 2.0 * total))

    bins = [0] * 10
    for p in p_values:
        if p <= 0.0:
            bins[0] += 1
        elif p >= 1.0:
            bins[9] += 1
        else:
            bins[min(9, int(p * 10.0))] += 1

    expected = m / 10.0
    chi2 = sum(((c - expected) ** 2) / expected for c in bins)
    return igamc(4.5, chi2 / 2.0)


def evaluate_bitstreams_sp800_22(
    bitstreams: Sequence[bytes | bytearray | str | Sequence[int]],
    *,
    alpha: float = DEFAULT_ALPHA_22,
    uniformity_alpha: float = UNIFORMITY_ALPHA_PT,
) -> SuiteEvaluationSummary:
    """Evaluate `m >= 1` bitstreams across all 15 tests per NIST SP 800-22 §4.2.

    Computes Stage 4 sub-scores:
      - `S_pass = K_passed / K_applicable` (NIST §4.2.1 confidence interval per sub-channel)
      - `S_unif = K_uniform / K_applicable` (NIST §4.2.2 10-bin chi2 uniformity P_T >= 0.0001)
    """
    normalized_streams = [normalize_bit_sequence(s) for s in bitstreams]
    m = len(normalized_streams)
    bits_per_stream = len(normalized_streams[0]) if m > 0 else 0
    stream_results = [run_all_15_tests(s, alpha=alpha) for s in normalized_streams]

    applicable_count = 0
    passed_prop_score_sum = 0.0
    passed_unif_score_sum = 0.0
    per_test_pass_rate: dict[str, float] = {}
    per_test_uniformity_pt: dict[str, float] = {}

    for name in ALL_15_TEST_NAMES:
        app_res = [sr[name] for sr in stream_results if sr[name].applicable]
        m_app = len(app_res)
        if m_app == 0:
            continue

        applicable_count += 1
        # Evaluate sub-channels per NIST STS `assess.c` (1 channel for scalar tests,
        # 2 for serial/cusum, 8 for random_excursions, 18 for random_excursions_variant)
        num_channels = max(1, len(app_res[0].sub_p_values))
        min_passes_req = nist_min_pass_count(m_app, alpha=alpha)

        channel_rates: list[float] = []
        channel_pts: list[float] = []
        ch_prop_passes = 0
        ch_unif_passes = 0
        for ch_idx in range(num_channels):
            ch_pvals = [
                (r.sub_p_values[ch_idx] if ch_idx < len(r.sub_p_values) else r.p_value)
                for r in app_res
            ]
            pass_cnt = sum(1 for pv in ch_pvals if pv >= alpha)
            rate = pass_cnt / m_app
            pt = p_value_uniformity_chi2(ch_pvals)
            channel_rates.append(rate)
            channel_pts.append(pt)
            if pass_cnt >= min_passes_req:
                ch_prop_passes += 1
            if pt >= uniformity_alpha:
                ch_unif_passes += 1

        per_test_pass_rate[name] = sum(channel_rates) / num_channels
        per_test_uniformity_pt[name] = min(channel_pts)

        passed_prop_score_sum += ch_prop_passes / num_channels
        passed_unif_score_sum += ch_unif_passes / num_channels

    s_pass = (passed_prop_score_sum / applicable_count) if applicable_count > 0 else 0.0
    s_unif = (passed_unif_score_sum / applicable_count) if applicable_count > 0 else 0.0
    passed_prop_count = int(round(passed_prop_score_sum))
    passed_unif_count = int(round(passed_unif_score_sum))

    return SuiteEvaluationSummary(
        stream_count=m,
        bits_per_stream=bits_per_stream,
        applicable_test_count=applicable_count,
        passed_proportion_count=passed_prop_count,
        passed_uniformity_count=passed_unif_count,
        s_pass=s_pass,
        s_unif=s_unif,
        per_test_pass_rate=per_test_pass_rate,
        per_test_uniformity_pt=per_test_uniformity_pt,
        stream_results=stream_results,
    )
