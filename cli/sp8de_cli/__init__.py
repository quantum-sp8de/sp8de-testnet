# SPDX-License-Identifier: Apache-2.0
"""Unified Installable `sp8de` CLI (`v2.3.0`) — Zero-Key-Visibility Developer & Operator Suite."""

from __future__ import annotations

import os
from pathlib import Path
import sys

__version__ = "2.3.0"

CANONICAL_CHAIN_ID: str = "5060404656ad4509e3c331590467fd3376c9ca56b42163f10eb99e27cf66f9f9"
M8_FROZEN_TOTAL_FILES: int = 25
M8_AGGREGATE_MANIFEST_SHA256: str = "064d89068ac97363fae6d737f4cafbcb8506c09955c53cca271579480f552120"
UTILITY_CREDIT_MODEL: str = (
    "prepaid non-transferable utility credits with stable utility pricing"
)
C07_AUDIT_STATUS: str = "OPEN — NOT YET COMPLETED"
DEFAULT_BRIDGE_ORIGIN: str = "http://127.0.0.1:8088"
DEFAULT_OBSERVER_RPC: str = "http://127.0.0.1:8888"
DEFAULT_HW_BRIDGE_URL: str = "http://127.0.0.1:7852"


def resolve_repo_root() -> Path:
    """Locate the SP8DE workspace root cleanly from package path or `SP8DE_REPO_ROOT`."""
    override = os.environ.get("SP8DE_REPO_ROOT", "").strip()
    if override:
        cand = Path(override).resolve()
        if cand.is_dir():
            return cand
    return Path(__file__).resolve().parents[1]


REPO_ROOT: Path = resolve_repo_root()
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

__all__ = [
    "C07_AUDIT_STATUS",
    "CANONICAL_CHAIN_ID",
    "DEFAULT_BRIDGE_ORIGIN",
    "DEFAULT_HW_BRIDGE_URL",
    "DEFAULT_OBSERVER_RPC",
    "M8_AGGREGATE_MANIFEST_SHA256",
    "M8_FROZEN_TOTAL_FILES",
    "REPO_ROOT",
    "UTILITY_CREDIT_MODEL",
    "__version__",
    "resolve_repo_root",
]
