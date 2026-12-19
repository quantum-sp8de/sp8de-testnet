"""SP8DE Entropy Verification & Deterministic R3 Quality Scoring Pipeline.

Implements:
  - Gate 1 (`qcicada_sig.py`): Canonical `<HBBI` 72-byte QCicada device certificate
    parser (`SEC-07`), NIST P-256 (`secp256r1` / `R1`) hardware ECDSA signature
    verifier with canonical low-S enforcement and pure-Python offline fallback,
    plus EOSIO `PUB_R1_` / `SIG_R1_` codecs.
  - Gate 2 (`qcicada_sig.py`): 256-bit quantum frame length gate, per-generator
    monotonic sequence enforcement, sliding ring buffer, and multi-hash Bloom
    filter anti-replay detector.
  - Gate 3 (`nist_sp800_90b.py`): Inline NIST SP 800-90B continuous health tests
    — Repetition Count Test (RCT) and Adaptive Proportion Test (APT) at exact
    false-positive cutoff alpha = 2^-20, plus rolling byte Shannon entropy floor.
  - Stage 4 (`nist_sp800_22.py`): Complete executable 15-test NIST SP 800-22
    Rev. 1a statistical test suite at alpha = 0.01, multi-stream proportion
    check, and 10-bin chi-squared p-value uniformity check.
  - Epoch Scoring (`verifier.py`): Deterministic R3 `quality_bps` (`0..10000`),
    `< 8000 bps` and hard-fault immediate quarantine, 3-epoch `>= 9000 bps`
    hysteresis recovery, and `quant.random::reportqual` (`spade.verif`) payload
    generation matching `artifacts/contracts/qrng-pricing.md` §5.2 1:1.
"""

from .nist_sp800_22 import (
    ALL_15_TEST_NAMES,
    NISTTestResult,
    evaluate_bitstreams_sp800_22,
    run_all_15_tests,
)
from .nist_sp800_90b import (
    HealthTestResult,
    adaptive_proportion_test,
    compute_apt_cutoff,
    compute_rct_cutoff,
    repetition_count_test,
    run_sp800_90b_health_gate,
)
from .qcicada_sig import (
    AntiReplayDetector,
    BloomFilter,
    QCicadaCertificate,
    pack_canonical_cert_payload,
    parse_canonical_cert_payload,
    pubkey_raw64_to_eos_r1,
    verify_device_certificate,
    verify_p256_signature,
)
from .verifier import (
    EntropyPipelineVerifier,
    EpochQualityReport,
    FrameSubmission,
    GeneratorEpochSummary,
    GeneratorState,
)

__all__ = [
    "ALL_15_TEST_NAMES",
    "AntiReplayDetector",
    "BloomFilter",
    "EntropyPipelineVerifier",
    "EpochQualityReport",
    "FrameSubmission",
    "GeneratorEpochSummary",
    "GeneratorState",
    "HealthTestResult",
    "NISTTestResult",
    "QCicadaCertificate",
    "adaptive_proportion_test",
    "compute_apt_cutoff",
    "compute_rct_cutoff",
    "evaluate_bitstreams_sp800_22",
    "pack_canonical_cert_payload",
    "parse_canonical_cert_payload",
    "pubkey_raw64_to_eos_r1",
    "repetition_count_test",
    "run_all_15_tests",
    "run_sp800_90b_health_gate",
    "verify_device_certificate",
    "verify_p256_signature",
]
