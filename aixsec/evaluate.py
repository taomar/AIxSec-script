"""Compatibility imports for deterministic assessment."""

from .assessment import evaluate as _implementation
from .assessment.evaluate import *  # noqa: F403

__all__ = [name for name in dir(_implementation) if not name.startswith("__")]


def __getattr__(name: str):
    return getattr(_implementation, name)
