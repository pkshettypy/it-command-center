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
    batchable = True       # can its upgrades go in "Upgrade all low-risk"? (False when each needs admin rights)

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

    def uninstall_for(self, item: Item) -> tuple[list[str], list[str] | None, str, str]:
        """(command, undo command, what will happen, how to undo).
        Raises SourceError with a plain reason when it isn't safe to remove."""
        raise SourceError("Can't be uninstalled from here.")

    def check_uninstall(self, item: Item) -> None:
        """Slower checks run only when someone asks to remove this item (may run commands).
        Raises SourceError with a plain reason to refuse."""
        return None

    def upgrade_all_terminal(self, items: list[Item]) -> str | None:
        """One command that upgrades everything from this source, for a terminal window."""
        return None

    def undo_after_uninstall(self, item: Item, output: str) -> list[str] | None:
        """For removals whose undo depends on what happened (e.g. where the Trash put it)."""
        return None

    def is_removed(self, item: Item) -> bool:
        """Checked after a removal ran: did it work?"""
        return self.current_version(item) is None

    def removed_message(self, item: Item) -> str:
        return "Removed."

    def undone_message(self, item: Item) -> str:
        return "Reinstalled."


def safe(name: str) -> str:
    if not SAFE_NAME.match(name):
        raise SourceError(f"refusing to act on unusual package name {name!r}")
    return name
