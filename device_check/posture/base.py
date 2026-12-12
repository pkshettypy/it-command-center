"""What every OS's security settings checker shares."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Callable

from ..models import SettingCheck, Severity
from ..runner import Runner

CE, SOC2, ISO = "Cyber Essentials", "SOC 2", "ISO 27001"

# Why each setting matters, the same on every OS.
WHY = {
    "disk_encryption": "If the laptop is lost or stolen, encryption keeps the files on it unreadable without your password.",
    "firewall": "Blocks other computers on the same network (cafés, airports, hotels) from reaching services on this one.",
    "auto_updates": "Security fixes arrive without anyone having to remember. Most attacks use holes that already have a fix.",
    "screen_lock": "Someone walking past an unattended laptop can't use it, or read what's on screen.",
    "malware_protection": "Stops known malicious software from running.",
    "system_protection": "Stops malicious software from changing the operating system itself, even with admin rights.",
    "secure_boot": "Makes sure only trusted software runs while the computer starts, before any antivirus can.",
    "auto_login": "Without it, anyone who turns the computer on is signed in as you, with no password.",
    "guest_account": "A guest account lets anyone use the computer without a password.",
    "admin_account": "Malicious software runs with the rights of the account it starts in. Daily work on a standard "
                     "account means it can't change the system without asking for an admin password.",
    "remote_access": "Each way in from the network is something attackers can try. Turn off the ones you don't use.",
}
AUDITS = {
    "disk_encryption": [SOC2, ISO],
    "firewall": [CE, SOC2, ISO],
    "auto_updates": [CE, SOC2, ISO],
    "screen_lock": [CE, SOC2, ISO],
    "malware_protection": [CE, SOC2, ISO],
    "auto_login": [CE],
    "guest_account": [CE],
    "admin_account": [CE],
    "remote_access": [CE],
}
TITLES = {
    "disk_encryption": "Disk encryption", "firewall": "Firewall", "auto_updates": "Automatic updates",
    "screen_lock": "Screen lock", "malware_protection": "Malware protection", "system_protection": "System protection",
    "secure_boot": "Secure Boot", "auto_login": "Automatic login", "guest_account": "Guest account",
    "admin_account": "Everyday account", "remote_access": "Remote access",
}
SEVERITY = {
    "disk_encryption": Severity.high, "firewall": Severity.medium, "auto_updates": Severity.high,
    "screen_lock": Severity.medium, "malware_protection": Severity.high, "system_protection": Severity.high,
    "secure_boot": Severity.medium, "auto_login": Severity.high, "guest_account": Severity.medium,
    "admin_account": Severity.low, "remote_access": Severity.medium,
}
STATUS_ORDER = {"fail": 0, "warn": 1, "unknown": 2, "pass": 3, "ignored": 4}


def minutes(seconds: int) -> str:
    if seconds < 60:
        return "straight away" if seconds <= 5 else f"{seconds} seconds"
    m = round(seconds / 60)
    return f"{m} minute{'s' if m != 1 else ''}"


def listening(lines: list[str], ports: dict[int, str], address_column: int, sep: str) -> list[str]:
    """Services from `ports` that listen on the network, not just on this computer.
    Works on `netstat -an` (macOS, port after the last '.') and `ss -ltnH` (Linux, after the last ':')."""
    found: list[str] = []
    for line in lines:
        cols = line.split()
        if len(cols) <= address_column:
            continue
        addr = cols[address_column]
        host, _, port = addr.rpartition(sep)
        if not port.isdigit() or int(port) not in ports:
            continue
        if host.strip("[]") in ("127.0.0.1", "::1", "localhost") or host.startswith("127."):
            continue
        name = ports[int(port)]
        if name not in found:
            found.append(name)
    return found


class Checks:
    """Runs each check method; one that breaks is reported as "couldn't check", never fatal."""
    CHECKS: tuple[str, ...] = ()

    def __init__(self, runner: Runner, lock_minutes: int = 15, root: Path = Path("/")):
        self.runner = runner
        self.lock_limit = max(1, lock_minutes) * 60
        self.root = root      # tests point this at a folder with fake /etc files

    def path(self, absolute: str) -> Path:
        return self.root / absolute.lstrip("/")

    def read(self, absolute: str) -> str | None:
        try:
            return self.path(absolute).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def make(self, id: str, status: str, found: str, how: str = "", open: str | None = None,
             terminal: str | None = None, severity: Severity | None = None) -> SettingCheck:
        return SettingCheck(id=id, title=TITLES[id], status=status, severity=severity or SEVERITY[id], found=found,
                            why=WHY[id], how=how if status != "pass" else "", open=open,
                            terminal=terminal if status != "pass" else None, audits=AUDITS.get(id, []))

    def run(self) -> list[SettingCheck]:
        out: list[SettingCheck] = []
        for name in self.CHECKS:
            check: Callable[[], SettingCheck | None] = getattr(self, name)
            try:
                result = check()
            except Exception as e:   # an odd machine shouldn't stop the other checks
                result = self.make(name, "unknown", f"Couldn't check ({type(e).__name__}: {e}).")
            if result:
                out.append(result)
        return out

    def lock_result(self, start: int | None, delay: int, open: str, how: str, terminal: str | None = None,
                    never: str = "The screen never locks by itself.") -> SettingCheck:
        """Shared verdict: `start` is seconds until the screen saver or sleep (None = never),
        `delay` the extra seconds before a password is needed."""
        if start is None:
            return self.make("screen_lock", "fail", never, how, open, terminal)
        total = start + delay
        limit = minutes(self.lock_limit)
        if total > self.lock_limit:
            return self.make("screen_lock", "fail",
                             f"Locks after about {minutes(total)} without use. The usual limit is {limit}.",
                             how, open, terminal)
        return self.make("screen_lock", "pass", f"Locks after about {minutes(total)} without use (limit {limit}).")


def number(text: str | None) -> int | None:
    m = re.search(r"-?\d+", text or "")
    return int(m.group()) if m else None
