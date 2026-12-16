"""Compatibility imports for the collection package."""

from .collection import azure as _implementation
from .collection.azure import *  # noqa: F403

__all__ = [name for name in dir(_implementation) if not name.startswith("__")]


def __getattr__(name: str):
    return getattr(_implementation, name)
