"""Security settings: is this computer set up the way security audits expect?
Disk encryption, firewall, automatic updates, screen lock, malware protection and more.
Every check only reads. Fixing opens the right settings page, or a terminal with the
command typed in, where the person types any password themselves."""
from __future__ import annotations

from typing import Callable

from .. import platforms
from ..models import SettingCheck
from ..runner import Runner
from .base import STATUS_ORDER, TITLES, Checks
from .linux import LinuxChecks
from .mac import MacChecks
from .windows import WindowsChecks

__all__ = ["checker_for", "STATUS_ORDER", "TITLES", "Checks"]


def checker_for(runner: Runner, lock_minutes: int = 15, ignore: set[str] | None = None,
                kind: str | None = None) -> Callable[[], list[SettingCheck]]:
    """A function that runs this OS's checks, with ignored ones marked and the most urgent first."""
    kind = kind or platforms.current()
    cls = {"mac": MacChecks, "windows": WindowsChecks}.get(kind, LinuxChecks)
    ignore = {i.strip().lower() for i in (ignore or set())}

    def run() -> list[SettingCheck]:
        results = cls(runner, lock_minutes=lock_minutes).run()
        for c in results:
            if c.id in ignore:
                c.status, c.found = "ignored", f"Ignored in settings. {c.found}"
        results.sort(key=lambda c: (STATUS_ORDER.get(c.status, 9), ["critical", "high", "medium", "low", "info"]
                                    .index(c.severity.value), c.title))
        return results
    return run
