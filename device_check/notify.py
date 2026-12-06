"""Desktop notification on macOS, Windows or Linux (see platforms.py)."""
from __future__ import annotations

from .platforms import notify

__all__ = ["notify"]
