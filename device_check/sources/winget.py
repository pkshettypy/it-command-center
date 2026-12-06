"""Windows apps, through winget (the Windows Package Manager, built into Windows 10 and 11).

`winget list` prints a table of everything installed, with an "Available" column when an
update exists. It has no JSON output, so we read the table by the header's column positions.
winget shortens long names and IDs with "…" in narrow consoles; we never act on a shortened ID.
When an installer needs administrator rights, Windows shows its own permission prompt.
"""
from __future__ import annotations

import re

from ..models import Item
from ..runner import Runner
from .base import Source, SourceError, safe

QUIET = ["--accept-source-agreements", "--disable-interactivity"]
SILENT = ["--exact", "--silent", "--accept-package-agreements", *QUIET]
# Runtimes and Windows parts that other apps rely on.
NEVER_REMOVE = re.compile(r"^Microsoft\.(VCRedist|VCLibs|UI\.Xaml|WindowsAppRuntime|DotNet|DesktopAppInstaller|"
                          r"Edge|EdgeWebView2Runtime|AppInstaller|WindowsTerminal|Winget)", re.I)
ELLIPSIS = ("…", "...")


def parse_table(text: str) -> list[dict]:
    """Read winget's table(s). Columns start where the header words start."""
    rows: list[dict] = []
    cols: list[tuple[str, int]] | None = None
    for raw in text.splitlines():
        line = raw.split("\r")[-1].rstrip()          # drop the progress spinner winget prints first
        if re.match(r"^\s*Name\s+Id\s+Version", line):
            cols = [(m.group(), m.start()) for m in re.finditer(r"\S+", line)]
            continue
        if cols is None or not line.strip() or set(line.strip()) <= {"-"}:
            continue
        if re.match(r"^\d+ (upgrades?|packages?) ", line) or line.startswith("The following"):
            cols = None if line.startswith("The following") else cols
            continue
        row = {}
        for i, (name, start) in enumerate(cols):
            end = cols[i + 1][1] if i + 1 < len(cols) else len(line)
            row[name] = line[start:end].strip()
        if row.get("Id"):
            rows.append(row)
    return rows


class WingetSource(Source):
    name = "winget"
    label = "Windows apps (winget)"

    def available(self) -> bool:
        return self.runner.which("winget") is not None

    def collect(self) -> list[Item]:
        r = self.runner.run(["winget", "list", *QUIET], timeout=300)
        rows = parse_table(r.out)
        if not rows and not r.ok:
            raise SourceError((r.err or r.out).strip().splitlines()[-1] if (r.err or r.out).strip() else "winget list failed")
        items = []
        for row in rows:
            wid, version = row["Id"], row.get("Version", "")
            if not version or version.lower() == "unknown":
                continue
            cut = wid.endswith(ELLIPSIS)       # a shortened name is fine; a shortened ID can't be targeted
            items.append(Item(
                source=self.name, kind="app", name=row.get("Name") or wid, installed=version.lstrip("< >"),
                latest=row.get("Available") or version.lstrip("< >"), managed_by=row.get("Source") or "Installed outside winget",
                note="winget shortened its ID; update it from the app itself" if cut else "",
                meta={"id": wid, "source": row.get("Source", ""), "cut": cut},
            ))
        return items

    def _id(self, item: Item) -> str:
        wid = item.meta.get("id", "")
        if item.meta.get("cut") or wid.endswith(ELLIPSIS):
            raise SourceError("winget shortened its ID, so it can't be targeted safely.")
        return safe(wid)

    def current_version(self, item: Item) -> str | None:
        rows = parse_table(self.runner.run(["winget", "list", "--id", self._id(item), "--exact", *QUIET], timeout=120).out)
        return rows[0].get("Version", "").lstrip("< >") if rows else None

    def fix_for(self, item: Item):
        try:
            wid = self._id(item)
        except SourceError:
            return None
        if not item.meta.get("source"):
            return None   # installed outside winget's catalogue: winget can't upgrade it
        return ("upgrade", ["winget", "upgrade", "--id", wid, *SILENT], None,
                f"Upgrade {item.name} from {item.installed} to {item.latest} with winget. "
                "Close the app first. If the installer needs administrator rights, Windows will ask.",
                "Many apps can't go back to an older version, so this can't be undone from here.")

    def uninstall_for(self, item: Item):
        wid = self._id(item)
        if NEVER_REMOVE.match(wid):
            raise SourceError("Windows or other apps rely on it.")
        undo = ["winget", "install", "--id", wid, "--version", item.installed, *SILENT] if item.meta.get("source") == "winget" else None
        return (["winget", "uninstall", "--id", wid, "--exact", "--silent", *QUIET], undo,
                f"Uninstall {item.name} {item.installed} with its own uninstaller. If it needs administrator rights, Windows will ask.",
                f"Undo reinstalls {item.name} {item.installed} with winget." if undo else
                "It didn't come from winget's catalogue, so it can't be reinstalled from here.")
