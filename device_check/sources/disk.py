"""Space you can get back: developer caches that rebuild themselves, and node_modules folders
in projects nobody has touched for months. Caches are cleaned with each tool's own command.
Folders go to the Trash (macOS, Linux) or Recycle Bin (Windows), so nothing is lost until
you empty it, and on macOS and Linux Undo puts them back."""
from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path, PureWindowsPath

from ..models import Item
from ..runner import Runner
from .base import Source, SourceError

MIN_BYTES = 100 * 1024 * 1024
UNTOUCHED_DAYS = 90


def human(n: int) -> str:
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("bytes", "KB") else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n} bytes"


def parse_docker_size(text: str) -> int:
    m = re.match(r"^\s*([\d.]+)\s*([kKMGT]?B)", text or "")
    if not m:
        return 0
    mult = {"B": 1, "kB": 1e3, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12}[m.group(2)]
    return int(float(m.group(1)) * mult)


class DiskSource(Source):
    name = "disk"
    label = "Disk space"
    batchable = False

    def is_removed(self, item: Item) -> bool:
        # A cleaned cache folder can stay (empty): the clean command succeeding is what counts.
        return True if item.kind == "cache" else self.current_version(item) is None

    def removed_message(self, item: Item) -> str:
        if item.kind == "cache":
            return f"Cleaned up. About {item.installed} is free."
        bin_ = "Recycle Bin" if self.kind == "windows" else "Trash"
        return f"Moved to the {bin_}. Empty the {bin_} to get the space back."

    def undone_message(self, item: Item) -> str:
        return "Put back."

    def __init__(self, runner: Runner, kind: str, pip: str = "pip3", home: Path | None = None,
                 node_modules: list[Path] | None = None, now=time.time):
        super().__init__(runner)
        self.kind, self.pip, self.home, self.now = kind, pip, home or Path.home(), now
        self.node_modules = node_modules or []      # from the folder walk, set before each scan

    def available(self) -> bool:
        return True

    # ---- sizes ---------------------------------------------------------------
    def size(self, path: Path, seconds: float = 20.0) -> int:
        if self.kind != "windows" and self.runner.which("du"):
            r = self.runner.run(["du", "-sk", str(path)], timeout=int(seconds) + 10)
            m = re.match(r"^(\d+)", r.out.strip())
            if m:
                return int(m.group(1)) * 1024
        total, deadline, stack = 0, time.monotonic() + seconds, [str(path)]
        while stack and time.monotonic() < deadline:
            try:
                for e in os.scandir(stack.pop()):
                    if e.is_symlink():
                        continue
                    if e.is_dir():
                        stack.append(e.path)
                    else:
                        total += e.stat().st_size
            except OSError:
                continue
        return total

    def _ask(self, argv: list[str]) -> str:
        if not self.runner.which(argv[0]):
            return ""
        r = self.runner.run(argv, timeout=30)
        return r.out.strip().splitlines()[-1].strip() if r.ok and r.out.strip() else ""

    # ---- what's there --------------------------------------------------------
    def _caches(self) -> list[tuple[str, str, Path | None, list[str], str]]:
        """(name, tool, folder, clean command, what cleaning does)."""
        out = []
        brew = self._ask(["brew", "--cache"])
        if brew:
            out.append(("Homebrew downloads", "brew", Path(brew), ["brew", "cleanup", "--prune=all"],
                        "Deletes Homebrew's saved installers and old versions of packages you've upgraded. "
                        "It downloads them again if it ever needs them."))
        npm = self._ask(["npm", "config", "get", "cache"])
        if npm:
            out.append(("npm cache", "npm", Path(npm) / "_cacache", ["npm", "cache", "clean", "--force"],
                        "Empties npm's download cache. npm downloads packages again the next time a project needs them."))
        pip = self._ask([self.pip, "cache", "dir"])
        if pip:
            out.append(("pip cache", "pip", Path(pip), [self.pip, "cache", "purge"],
                        "Empties pip's download cache. pip downloads packages again when it needs them."))
        yarn = self._ask(["yarn", "cache", "dir"])
        if yarn:
            out.append(("Yarn cache", "yarn", Path(yarn), ["yarn", "cache", "clean"],
                        "Empties Yarn's cache. Yarn downloads packages again when a project needs them."))
        pnpm = self._ask(["pnpm", "store", "path"])
        if pnpm:
            out.append(("pnpm store (unused part)", "pnpm", Path(pnpm), ["pnpm", "store", "prune"],
                        "Removes packages no project uses any more from pnpm's store. Ones in use stay."))
        go = self._ask(["go", "env", "GOCACHE"])
        if go:
            out.append(("Go build cache", "go", Path(go), ["go", "clean", "-cache"],
                        "Empties Go's build cache. The next build takes longer while it fills again."))
        return out

    def _docker(self) -> Item | None:
        if not self.runner.which("docker"):
            return None
        r = self.runner.run(["docker", "system", "df", "--format", "{{json .}}"], timeout=20)
        if not r.ok:
            return None                     # Docker isn't running
        for line in r.out.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("Type") == "Build Cache":
                size = parse_docker_size(row.get("Reclaimable", ""))
                if size >= MIN_BYTES:
                    return self._item("Docker build cache", "cache", size,
                                      {"tool": "docker", "clean": ["docker", "builder", "prune", "-f"],
                                       "what": "Deletes Docker's build cache. Images and containers stay; the next "
                                               "image build takes longer."})
        return None

    def _item(self, name: str, kind: str, size: int, meta: dict) -> Item:
        label = "Move to Trash" if kind != "cache" else "Clean up"
        if kind != "cache" and self.kind == "windows":
            label = "Move to Recycle Bin"
        return Item(source=self.name, kind=kind, name=name, installed=human(size), latest=human(size),
                    meta={"bytes": size, "remove_label": label, **meta})

    def _last_changed(self, project: Path) -> float:
        """When anything at the top of the project, other than node_modules, last changed."""
        newest = 0.0
        try:
            for e in os.scandir(project):
                if e.name != "node_modules":
                    newest = max(newest, e.stat(follow_symlinks=False).st_mtime)
        except OSError:
            return self.now()
        return newest

    def collect(self) -> list[Item]:
        items = []
        for name, tool, folder, clean, what in self._caches():
            if folder and folder.is_dir():
                size = self.size(folder)
                if size >= MIN_BYTES:
                    items.append(self._item(name, "cache", size, {"tool": tool, "path": str(folder), "clean": clean,
                                                                  "what": what}))
        docker = self._docker()
        if docker:
            items.append(docker)
        if self.kind == "mac":
            derived = self.home / "Library/Developer/Xcode/DerivedData"
            if derived.is_dir():
                size = self.size(derived)
                if size >= MIN_BYTES:
                    items.append(self._item("Xcode build files (DerivedData)", "folder", size,
                                            {"path": str(derived),
                                             "what": "Xcode rebuilds these the next time you build a project."}))
        cutoff = self.now() - UNTOUCHED_DAYS * 86400
        for nm in self.node_modules:
            project = nm.parent
            changed = self._last_changed(project)
            if changed > cutoff:
                continue
            size = self.size(nm, seconds=10)
            if size >= MIN_BYTES:
                days = int((self.now() - changed) // 86400)
                shown = str(project).replace(str(self.home), "~")
                items.append(self._item(f"{shown}/node_modules", "node_modules", size,
                                        {"path": str(nm), "project": str(project), "days": days,
                                         "what": f"Nothing in {project.name} has changed for {days} days. "
                                                 "npm install brings node_modules back when you work on it again."}))
        return sorted(items, key=lambda i: -i.meta["bytes"])

    # ---- actions -------------------------------------------------------------
    def current_version(self, item: Item) -> str | None:
        if item.kind == "cache":
            if item.meta.get("tool") == "docker":
                return item.installed if self.runner.which("docker") else None
            path = item.meta.get("path")
            return item.installed if path and Path(path).is_dir() and self.runner.which(item.meta.get("tool", "")) \
                else None
        return item.installed if Path(item.meta.get("path", "")).exists() else None

    def uninstall_for(self, item: Item):
        what = item.meta.get("what", "")
        if item.kind == "cache":
            clean = item.meta.get("clean")
            if not clean:
                raise SourceError("No clean-up command for this one.")
            return (clean, None, f"Free about {item.installed}. {what}", "Can't be undone, and doesn't need to be: "
                                                                          "it rebuilds itself.")
        path = item.meta.get("path", "")
        if not path or not (PureWindowsPath(path) if self.kind == "windows" else Path(path)).is_absolute():
            raise SourceError("Couldn't find the folder.")
        if self.kind == "windows":
            script = ("$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName Microsoft.VisualBasic; "
                      "[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory("
                      f"'{path.replace(chr(39), chr(39) * 2)}', 'OnlyErrorDialogs', 'SendToRecycleBin')")
            return (["powershell", "-NoProfile", "-NonInteractive", "-Command", script], None,
                    f"Move {item.name} ({item.installed}) to the Recycle Bin. {what} The space comes back when you "
                    "empty the Recycle Bin.", "Restore it from the Recycle Bin if you need it.")
        return ([sys.executable, "-m", "device_check.helpers", "trash", path], None,
                f"Move {item.name} ({item.installed}) to the Trash. {what} The space comes back when you empty "
                "the Trash.", "Undo puts it back, as long as the Trash hasn't been emptied.")

    def undo_after_uninstall(self, item: Item, output: str) -> list[str] | None:
        trashed = output.strip().splitlines()[-1] if output.strip() else ""
        if item.kind == "cache" or self.kind == "windows" or not trashed:
            return None
        return [sys.executable, "-m", "device_check.helpers", "restore", trashed, item.meta["path"]]
