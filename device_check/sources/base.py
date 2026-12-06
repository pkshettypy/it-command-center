"""What every source of installed software provides."""
from __future__ import annotations

import re

from ..models import Item
from ..runner import Runner

# Package names we will put into a command. Anything else is refused.
SAFE_NAME = re.compile(r"^[@A-Za-z0-9][A-Za-z0-9._+/@-]{0,213}$")


class SourceError(Exception):
    pass


class Source:
    name = "base"
    label = "Base"

    def __init__(self, runner: Runner):
        self.runner = runner

    def available(self) -> bool:
        raise NotImplementedError

    def collect(self) -> list[Item]:
        """Everything installed, with `latest` set where an update is known."""
        raise NotImplementedError

    def current_version(self, item: Item) -> str | None:
        """Re-read one item right before acting. None if it can't be read."""
        return None

    def fix_for(self, item: Item) -> tuple[str, list[str], list[str] | None, str, str] | None:
        """(fix kind, command, undo command, what will happen, how to undo), or None."""
        return None


def safe(name: str) -> str:
    if not SAFE_NAME.match(name):
        raise SourceError(f"refusing to act on unusual package name {name!r}")
    return name
