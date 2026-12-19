"""NIST SP 800-90B Continuous Health Tests (Gate 3 — `G_90B`).

Implements the two mandatory inline NIST SP 800-90B §4.4 continuous health
tests with exact false-positive probability cutoff `alpha = 2^-20`:
  1. Repetition Count Test (RCT — §4.4.1):
       `C = 1 + ceil(-log2(alpha) / H)`
     At `H = 1.0` bit/bit and `alpha = 2^-20`, `C = 21` identical consecutive bits.
  2. Adaptive Proportion Test (APT — §4.4.2):
       Binary window `W = 512` bits (or `W = 64` for byte/non-binary samples).
       Exact cutoff `C` is the smallest integer `>= 2` such that:
         `Pr[Binomial(W - 1, 2^-H) >= C - 1] <= alpha`
     At `W = 512, H = 1.0, alpha = 2^-20`, exact binomial summation yields `C = 311`.
  3. Rolling Byte Shannon Entropy Floor (`>= 7.90 bits/byte` on windows `>= 4096 B`)
     as specified in `artifacts/security/audit-ir-plan.md` §6.4.
"""

from __future__ import annotations

import dataclasses
import functools
import math
from typing import Sequence

DEFAULT_ALPHA_90B: float = 2.0 ** (-20)
BINARY_APT_WINDOW: int = 512
BYTE_APT_WINDOW: int = 64


@dataclasses.dataclass(frozen=True)
class HealthTestResult:
    name: str
    passed: bool
    cutoff: int
    observed_max: int
    alpha: float
    window_size: int | None = None
    detail: str = ""


def bytes_to_bits(data: bytes | bytearray | memoryview) -> list[int]:
    """Unpack bytes MSB-first into a list of `{0, 1}` integers."""
    out: list[int] = []
    for byte in data:
        out.extend(
            (
                (byte >> 7) & 1,
                (byte >> 6) & 1,
                (byte >> 5) & 1,
                (byte >> 4) & 1,
                (byte >> 3) & 1,
                (byte >> 2) & 1,
                (byte >> 1) & 1,
                byte & 1,
            )
        )
    return out


def normalize_bit_sequence(samples: bytes | bytearray | str | Sequence[int]) -> list[int]:
    """Convert `bytes`, `'0101...'` bitstring, or `Sequence[int]` into `{0, 1}` bits."""
    if isinstance(samples, (bytes, bytearray, memoryview)):
        return bytes_to_bits(samples)
    if isinstance(samples, str):
        bits = []
        for ch in samples:
            if ch == "0":
                bits.append(0)
            elif ch == "1":
                bits.append(1)
            elif ch.isspace():
                continue
            else:
                raise ValueError(f"Invalid bit character {ch!r}")
        return bits
    out = [int(v) for v in samples]
    if any(v not in (0, 1) for v in out):
        raise ValueError("Bit sequence contains values outside {0, 1}")
    return out


def compute_rct_cutoff(min_entropy_per_sample: float = 1.0, alpha: float = DEFAULT_ALPHA_90B) -> int:
    """Compute exact NIST SP 800-90B §4.4.1 RCT cutoff `C = 1 + ceil(-log2(alpha) / H)`."""
    if min_entropy_per_sample <= 0.0:
        raise ValueError("min_entropy_per_sample must be > 0")
    if not (0.0 < alpha < 1.0):
        raise ValueError("alpha must lie in (0, 1)")
    ratio = (-math.log2(alpha)) / min_entropy_per_sample
    # Guard against 1e-15 binary float rounding when -log2(alpha) is an exact integer
    rounded = round(ratio)
    if abs(ratio - rounded) <= 1e-12:
        return 1 + int(rounded)
    return 1 + int(math.ceil(ratio))


@functools.lru_cache(maxsize=64)
def compute_apt_cutoff(
    min_entropy_per_sample: float = 1.0,
    alpha: float = DEFAULT_ALPHA_90B,
    window_size: int = BINARY_APT_WINDOW,
) -> int:
    """Compute exact NIST SP 800-90B §4.4.2 APT cutoff via exact binomial tail sum.

    Returns the smallest integer `C` (`2 <= C <= window_size`) such that for
    `X ~ Binomial(window_size - 1, 2^(-H))`, `Pr[X >= C - 1] <= alpha`.
    """
    if min_entropy_per_sample <= 0.0:
        raise ValueError("min_entropy_per_sample must be > 0")
    if not (0.0 < alpha < 1.0):
        raise ValueError("alpha must lie in (0, 1)")
    if window_size < 2:
        raise ValueError("window_size must be >= 2")

    p = 2.0 ** (-min_entropy_per_sample)
    if p >= 1.0:
        return window_size

    trials = window_size - 1
    if p == 0.5:
        # Exact rational integer arithmetic: zero floating-point truncation error!
        denom = 1 << trials
        tail_num = 0
        min_matches = trials + 1
        for k in range(trials, -1, -1):
            tail_num += math.comb(trials, k)
            if tail_num / denom <= alpha:
                min_matches = k
            else:
                break
        return 1 + min_matches

    q = 1.0 - p
    tail_prob = 0.0
    min_matches = trials + 1
    for k in range(trials, -1, -1):
        term = math.comb(trials, k) * (p**k) * (q ** (trials - k))
        tail_prob += term
        if tail_prob <= alpha:
            min_matches = k
        else:
            break
    return 1 + min_matches


def repetition_count_test(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    min_entropy_per_sample: float = 1.0,
    alpha: float = DEFAULT_ALPHA_90B,
    binary_mode: bool = True,
) -> HealthTestResult:
    """Execute NIST SP 800-90B §4.4.1 Repetition Count Test (RCT)."""
    seq = normalize_bit_sequence(samples) if binary_mode else list(samples)
    cutoff = compute_rct_cutoff(min_entropy_per_sample=min_entropy_per_sample, alpha=alpha)
    if not seq:
        return HealthTestResult(
            name="sp800_90b_rct",
            passed=False,
            cutoff=cutoff,
            observed_max=0,
            alpha=alpha,
            detail="empty_input",
        )

    current = seq[0]
    run_len = 1
    max_run = 1
    for item in seq[1:]:
        if item == current:
            run_len += 1
            if run_len > max_run:
                max_run = run_len
        else:
            current = item
            run_len = 1

    passed = max_run < cutoff
    return HealthTestResult(
        name="sp800_90b_rct",
        passed=passed,
        cutoff=cutoff,
        observed_max=max_run,
        alpha=alpha,
        detail="ok" if passed else f"run_length {max_run} >= cutoff {cutoff}",
    )


def adaptive_proportion_test(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    min_entropy_per_sample: float = 1.0,
    alpha: float = DEFAULT_ALPHA_90B,
    window_size: int | None = None,
    binary_mode: bool = True,
) -> HealthTestResult:
    """Execute NIST SP 800-90B §4.4.2 Adaptive Proportion Test (APT)."""
    seq = normalize_bit_sequence(samples) if binary_mode else list(samples)
    w = window_size if window_size is not None else (BINARY_APT_WINDOW if binary_mode else BYTE_APT_WINDOW)
    cutoff = compute_apt_cutoff(
        min_entropy_per_sample=min_entropy_per_sample,
        alpha=alpha,
        window_size=w,
    )
    n = len(seq)
    if n < w:
        return HealthTestResult(
            name="sp800_90b_apt",
            passed=False,
            cutoff=cutoff,
            observed_max=0,
            alpha=alpha,
            window_size=w,
            detail=f"insufficient_samples:{n}<{w}",
        )

    max_count = 0
    num_windows = n // w
    for win_idx in range(num_windows):
        base = win_idx * w
        first_symbol = seq[base]
        count = 1
        for offset in range(1, w):
            if seq[base + offset] == first_symbol:
                count += 1
        if count > max_count:
            max_count = count

    passed = max_count < cutoff
    return HealthTestResult(
        name="sp800_90b_apt",
        passed=passed,
        cutoff=cutoff,
        observed_max=max_count,
        alpha=alpha,
        window_size=w,
        detail="ok" if passed else f"window_count {max_count} >= cutoff {cutoff}",
    )


def byte_shannon_entropy(raw_bytes: bytes) -> float:
    """Compute empirical byte Shannon entropy in `[0.0, 8.0]` bits/byte."""
    n = len(raw_bytes)
    if n == 0:
        return 0.0
    counts = [0] * 256
    for b in raw_bytes:
        counts[b] += 1
    ent = 0.0
    for c in counts:
        if c > 0:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def run_sp800_90b_health_gate(
    samples: bytes | bytearray | str | Sequence[int],
    *,
    alpha: float = DEFAULT_ALPHA_90B,
    min_entropy_per_bit: float = 1.0,
    shannon_floor_bits_per_byte: float = 7.90,
) -> tuple[bool, dict[str, HealthTestResult], float | None]:
    """Run Gate 3 (`G_90B`): binary RCT + binary APT (`W=512`) + byte Shannon check."""
    bits = normalize_bit_sequence(samples)
    rct_res = repetition_count_test(bits, min_entropy_per_sample=min_entropy_per_bit, alpha=alpha)
    apt_res = adaptive_proportion_test(bits, min_entropy_per_sample=min_entropy_per_bit, alpha=alpha)

    shannon_val: float | None = None
    shannon_ok = True
    if isinstance(samples, (bytes, bytearray, memoryview)) and len(samples) >= 4096:
        shannon_val = byte_shannon_entropy(bytes(samples))
        shannon_ok = shannon_val >= shannon_floor_bits_per_byte
    elif len(bits) >= 4096 * 8:
        # Pack bits to bytes to verify byte-level entropy distribution as well
        num_bytes = len(bits) // 8
        packed = bytearray(num_bytes)
        for idx in range(num_bytes):
            b0 = idx * 8
            packed[idx] = (
                (bits[b0] << 7)
                | (bits[b0 + 1] << 6)
                | (bits[b0 + 2] << 5)
                | (bits[b0 + 3] << 4)
                | (bits[b0 + 4] << 3)
                | (bits[b0 + 5] << 2)
                | (bits[b0 + 6] << 1)
                | bits[b0 + 7]
            )
        shannon_val = byte_shannon_entropy(bytes(packed))
        shannon_ok = shannon_val >= shannon_floor_bits_per_byte

    results = {"rct": rct_res, "apt": apt_res}
    overall = rct_res.passed and apt_res.passed and shannon_ok
    return overall, results, shannon_val
