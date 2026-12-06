"""Apps in /Applications and ~/Applications.

- App Store apps: listed; updates come from the App Store (checked with `mas` if installed).
- Apps installed with Homebrew: skipped here, the Homebrew source covers them.
- Everything else: compared with Homebrew's public catalog to spot newer versions.
"""
from __future__ import annotations

import plistlib
import re
from pathlib import Path
from typing import Callable

from ..models import Item
from ..runner import Runner
from ..versions import is_newer
from .base import Source

APP_STORE_UPDATES = "macappstore://showUpdatesPage"


def read_app(path: Path) -> dict | None:
    try:
        with (path / "Contents" / "Info.plist").open("rb") as fh:
            info = plistlib.load(fh)
    except (OSError, plistlib.InvalidFileException, ValueError):
        return None
    return {
        "name": path.stem,
        "file": path.name,
        "path": str(path),
        "bundle_id": str(info.get("CFBundleIdentifier", "")),
        "version": str(info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or "").strip(),
        "app_store": (path / "Contents" / "_MASReceipt").exists(),
    }


def parse_mas_outdated(text: str) -> dict[str, str]:
    """`mas outdated` lines look like: 497799835 Xcode (15.0 -> 15.1)"""
    out = {}
    for line in text.splitlines():
        m = re.match(r"^\s*\d+\s+(.+?)\s+\((.+?)\s*->\s*(.+?)\)\s*$", line)
        if m:
            out[m.group(1).strip().lower()] = m.group(3).strip()
    return out


class AppsSource(Source):
    name = "apps"
    label = "Apps"

    def __init__(self, runner: Runner, app_dirs: list[Path], catalog: Callable[[], dict],
                 brew_casks: Callable[[], set[str]]):
        super().__init__(runner)
        self.app_dirs = app_dirs
        self.catalog = catalog
        self.brew_casks = brew_casks

    def available(self) -> bool:
        return any(d.is_dir() for d in self.app_dirs)

    def collect(self) -> list[Item]:
        catalog, casks = self.catalog(), self.brew_casks()
        mas = {}
        if self.runner.which("mas"):
            mas = parse_mas_outdated(self.runner.run(["mas", "outdated"], timeout=120).out)
        items = []
        for d in self.app_dirs:
            if not d.is_dir():
                continue
            for p in sorted(d.glob("*.app")):
                app = read_app(p)
                if not app or not app["version"]:
                    continue
                entry = catalog.get(app["file"].lower())
                if entry and entry["token"] in casks:
                    continue  # Homebrew manages it
                base = dict(source=self.name, kind="app", name=app["name"], installed=app["version"],
                            meta={"path": app["path"], "bundle_id": app["bundle_id"]})
                if app["app_store"]:
                    items.append(Item(**base, managed_by="App Store",
                                      latest=mas.get(app["name"].lower(), app["version"]),
                                      note="" if self.runner.which("mas") else "Install `mas` to check App Store updates"))
                elif app["bundle_id"].startswith("com.apple."):
                    items.append(Item(**base, managed_by="Apple", latest=app["version"],
                                      note="Updated with macOS"))
                elif entry and is_newer(app["version"], entry["version"], shared_prefix_only=True):
                    base["meta"].update(cask=entry["token"], auto_updates=entry["auto_updates"])
                    items.append(Item(**base, managed_by="The app itself", latest=entry["version"].split(",")[0]))
                else:
                    items.append(Item(**base, managed_by="The app itself", latest=app["version"] if entry else None,
                                      note="" if entry else "Not in the catalog, can't check for updates"))
        return items

    def current_version(self, item: Item) -> str | None:
        app = read_app(Path(item.meta.get("path", "")))
        return app["version"] if app else None

    def fix_for(self, item: Item):
        if item.managed_by == "App Store":
            return ("open", ["open", APP_STORE_UPDATES], None,
                    f"Open the App Store's Updates page so you can update {item.name}.",
                    "Nothing changes until you press Update in the App Store.")
        if item.managed_by == "The app itself" and item.meta.get("path"):
            how = ("It updates itself, usually right after it opens or on next restart."
                   if item.meta.get("auto_updates") else
                   "Then use its menu (often App name > Check for Updates).")
            return ("open", ["open", item.meta["path"]], None,
                    f"Open {item.name} so it can update itself to {item.latest}. {how}",
                    "Opening an app changes nothing by itself.")
        return None
