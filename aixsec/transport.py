"""Compatibility imports for Azure transport helpers."""

from .collection import transport as _implementation
from .collection.transport import *  # noqa: F403

__all__ = [name for name in dir(_implementation) if not name.startswith("__")]


def __getattr__(name: str):
    return getattr(_implementation, name)
