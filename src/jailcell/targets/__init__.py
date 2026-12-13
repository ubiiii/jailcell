"""Target adapters: how jailcell talks to the application under test."""

from .base import Target
from .factory import build_target

__all__ = ["Target", "build_target"]
