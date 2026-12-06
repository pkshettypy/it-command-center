"""Snap packages (Ubuntu). Snaps update themselves, but this shows what's pending and can
refresh one now. Unlike apt, an upgrade can be undone: `snap revert` goes back to the last version."""
from __future__ import annotations

from ..models import Item
from ..runner import Runner
from .base import Source, SourceError, safe

C = {"LANG": "C", "LC_ALL": "C"}
# Snaps other snaps are built on, or snapd itself.
PLATFORM_NOTES = ("base", "snapd", "core", "gadget", "kernel")
PLATFORM_NAMES = ("snapd", "bare", "gtk-common-themes", "snapd-desktop-integration")


def parse_table(text: str) -> list[dict]:
    """`snap list` / `snap refresh --list`: a header row, then whitespace-separated columns."""
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines or not lines[0].startswith("Name"):
        return []
    header = lines[0].split()
    rows = []
    for line in lines[1:]:
        cols = line.split()
        if len(cols) >= 2:
            row = dict(zip(header, cols))
            row["Notes"] = cols[-1] if len(cols) >= len(header) else "-"
            rows.append(row)
    return rows


class SnapSource(Source):
    name = "snap"
    label = "Snap"
    batchable = False   # each change needs admin rights

    def available(self) -> bool:
        return self.runner.which("snap") is not None

    def collect(self) -> list[Item]:
        r = self.runner.run(["snap", "list"], env=C)
        if not r.ok:
            raise SourceError(r.err.strip() or "snap list failed")
        pending = {row["Name"]: row.get("Version") for row in
                   parse_table(self.runner.run(["snap", "refresh", "--list"], timeout=120, env=C).out)}
        items = []
        for row in parse_table(r.out):
            notes = row.get("Notes", "-")
            items.append(Item(
                source=self.name, kind="snap", name=row["Name"], installed=row.get("Version", ""),
                latest=pending.get(row["Name"]) or row.get("Version", ""), managed_by="Snap",
                meta={"notes": notes, "classic": "classic" in notes,
                      "platform": any(n in notes.split(",") for n in PLATFORM_NOTES)
                      or row["Name"] in PLATFORM_NAMES or row["Name"].startswith(("core", "gnome-", "kde-", "mesa-"))},
            ))
        return items

    def current_version(self, item: Item) -> str | None:
        rows = parse_table(self.runner.run(["snap", "list", safe(item.name)], env=C).out)
        return rows[0].get("Version") if rows else None

    def fix_for(self, item: Item):
        n = safe(item.name)
        return ("upgrade", ["sudo", "-n", "snap", "refresh", n], ["sudo", "-n", "snap", "revert", n],
                f"Refresh {item.name} to {item.latest} now (it would update itself later anyway).",
                f"Undo runs `snap revert`, which puts back {item.installed}.")

    def upgrade_all_terminal(self, items: list[Item]) -> str | None:
        return "sudo snap refresh"

    def uninstall_for(self, item: Item):
        if item.meta.get("platform", True):
            raise SourceError("Other snaps are built on it.")
        n = safe(item.name)
        reinstall = ["sudo", "-n", "snap", "install", n] + (["--classic"] if item.meta.get("classic") else [])
        return (["sudo", "-n", "snap", "remove", n], reinstall,
                f"Remove the {item.name} snap. Snap keeps a snapshot of its data for 31 days.",
                f"Undo reinstalls {item.name} (the newest version).")
