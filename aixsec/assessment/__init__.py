"""Deterministic evidence evaluation and report contracts."""

from .evaluate import evaluate_snapshot
from .models import (
    ControlStatus,
    CoverageGap,
    Evidence,
    EvidenceKind,
    Finding,
    ScanReport,
    Severity,
    __version__,
)

__all__ = [
    "ControlStatus",
    "CoverageGap",
    "Evidence",
    "EvidenceKind",
    "Finding",
    "ScanReport",
    "Severity",
    "__version__",
    "evaluate_snapshot",
]
