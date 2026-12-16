"""Compatibility imports for report and evidence models."""

from .assessment import models as _implementation
from .assessment.models import *  # noqa: F403

__all__ = [name for name in dir(_implementation) if not name.startswith("__")]


def __getattr__(name: str):
    return getattr(_implementation, name)
