"""SP8DE Per-Submission NIST Entropy Verification & Generator Scoring Daemon (`M5-IFC-01`).

Uses PEP 562 lazy module attribute loading so `python -m infra.entropy_daemon.submission_scoring_daemon`
executes cleanly without `runpy` double-import `RuntimeWarning`.
"""

from __future__ import annotations

import importlib
from typing import Any

__all__ = [
    "ChainGateway",
    "EnrolledGeneratorRecord",
    "EpochOracleDispatchResult",
    "GeneratorEpochEvaluation",
    "MinEntropyEstimate",
    "PerSubmissionEntropyDaemon",
    "SimulatedQCicadaDevice",
    "SubmissionBatch",
    "SubmissionReceipt",
    "SubmissionScoringDaemon",
    "build_submission_signing_payload",
    "estimate_min_entropy_90b",
    "run_self_test",
]


def __getattr__(name: str) -> Any:
    if name in __all__:
        mod = importlib.import_module(".submission_scoring_daemon", __name__)
        return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
