"""macOS notification banner. Text goes in as arguments, never pasted into the script."""
from __future__ import annotations

import sys

from .runner import Runner

SCRIPT = ["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run"]


def notify(runner: Runner, title: str, message: str) -> None:
    if sys.platform == "darwin":
        runner.run(["osascript", *SCRIPT, title, message], timeout=15)
