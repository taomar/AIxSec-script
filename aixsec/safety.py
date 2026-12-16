"""Compatibility imports for read-only safety guards."""

from .collection import safety as _implementation
from .collection.safety import *  # noqa: F403

__all__ = [name for name in dir(_implementation) if not name.startswith("__")]


def __getattr__(name: str):
    return getattr(_implementation, name)
