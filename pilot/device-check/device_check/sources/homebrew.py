"""Homebrew formulae (command-line tools) and casks (apps installed with brew)."""
from __future__ import annotations

import json

from ..models import Item
from ..runner import Runner
from .base import Source, SourceError, safe

QUIET = {"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ENV_HINTS": "1", "HOMEBREW_NO_ANALYTICS": "1"}


class HomebrewSource(Source):
    name = "homebrew"
    label = "Homebrew"

    def __init__(self, runner: Runner, refresh: bool = True):
        super().__init__(runner)
        self.refresh = refresh
        self.brew = runner.which("brew") or "brew"

    def available(self) -> bool:
        return self.runner.which("brew") is not None

    def _versions(self, cask: bool) -> dict[str, str]:
        argv = [self.brew, "list", "--versions"] + (["--cask"] if cask else ["--formula"])
        r = self.runner.run(argv, env=QUIET)
        if not r.ok:
            raise SourceError(r.err.strip() or "brew list failed")
        out = {}
        for line in r.out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                out[parts[0]] = parts[-1]
        return out

    def installed_casks(self) -> set[str]:
        try:
            return set(self._versions(cask=True))
        except SourceError:
            return set()

    def collect(self) -> list[Item]:
        if self.refresh:   # fetch the latest package list; harmless if it fails
            self.runner.run([self.brew, "update", "--quiet"], timeout=240,
                            env={"HOMEBREW_NO_ENV_HINTS": "1", "HOMEBREW_NO_ANALYTICS": "1"})
        formulae, casks = self._versions(cask=False), self._versions(cask=True)
        r = self.runner.run([self.brew, "outdated", "--json=v2"], timeout=240, env=QUIET)
        if not r.ok:
            raise SourceError(r.err.strip() or "brew outdated failed")
        data = json.loads(r.out or "{}")
        latest: dict[tuple[str, str], dict] = {}
        for kind, key in (("formula", "formulae"), ("cask", "casks")):
            for o in data.get(key, []):
                latest[(kind, o["name"])] = o
        items = []
        for kind, installed in (("formula", formulae), ("cask", casks)):
            for name, ver in sorted(installed.items()):
                o = latest.get((kind, name))
                items.append(Item(
                    source=self.name, kind=kind, name=name, installed=ver,
                    latest=o.get("current_version") if o else ver,
                    pinned=bool(o and o.get("pinned")),
                    managed_by="Homebrew",
                ))
        return items

    def current_version(self, item: Item) -> str | None:
        flag = "--cask" if item.kind == "cask" else "--formula"
        r = self.runner.run([self.brew, "list", "--versions", flag, safe(item.name)], env=QUIET)
        parts = r.out.split() if r.ok else []
        return parts[-1] if len(parts) >= 2 else None

    def fix_for(self, item: Item):
        if item.pinned:
            return None
        flag = "--cask" if item.kind == "cask" else "--formula"
        cmd = [self.brew, "upgrade", flag, safe(item.name)]
        what = f"Upgrade {item.name} from {item.installed} to {item.latest} with Homebrew."
        if item.kind == "cask":
            what += " The app will be replaced with the new version; quit it first."
        return ("upgrade", cmd, None, what,
                "Homebrew can't roll back to an older version, so this can't be undone from here.")
