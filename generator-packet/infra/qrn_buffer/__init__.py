"""SP8DE 7-Day QRN-Pool Quantum Entropy Buffer & Hot-Spare Promotion Manager (`M6-IFC-04` Part A).

Uses PEP 562 lazy module attribute loading so `python -m infra.qrn_buffer.buffer_manager`
executes cleanly without `runpy` double-import `RuntimeWarning`.
"""

from __future__ import annotations

import importlib
from typing import Any

__all__ = [
    "BufferCapacitySnapshot",
    "BufferEpochCycleReport",
    "CRITICAL_WATERMARK_DAYS",
    "ENTRIES_PER_DRAW",
    "GeneratorSlotState",
    "HIGH_WATERMARK_DAYS",
    "HOT_SPARE_SPECS",
    "LOW_WATERMARK_DAYS",
    "PRIMARY_GENERATOR_SPECS",
    "PRODUCTION_7DAY_ENTRIES",
    "PRODUCTION_7DAY_PAYMENTS",
    "PRODUCTION_DAILY_DRAW5_TARGET",
    "QRNPoolBufferManager",
    "SubmissionScoringDaemon",
    "TARGET_WATERMARK_DAYS",
    "classify_buffer_watermark",
    "compute_buffer_capacity_metrics",
    "run_buffer_verification",
    "run_self_test",
]


def __getattr__(name: str) -> Any:
    if name in __all__:
        mod = importlib.import_module(".buffer_manager", __name__)
        return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
