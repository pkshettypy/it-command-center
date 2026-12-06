"""Node.js packages installed globally with npm."""
from __future__ import annotations

import json

from ..models import Item
from ..runner import Runner
from .base import Source, SourceError, safe


class NpmSource(Source):
    name = "npm"
    label = "Node.js (npm)"

    def __init__(self, runner: Runner):
        super().__init__(runner)
        self.npm = runner.which("npm") or "npm"

    def available(self) -> bool:
        return self.runner.which("npm") is not None

    def collect(self) -> list[Item]:
        r = self.runner.run([self.npm, "ls", "-g", "--depth=0", "--json"], timeout=120)
        if not r.out.strip():
            raise SourceError(r.err.strip() or "npm ls failed")
        deps = json.loads(r.out).get("dependencies", {})
        # npm outdated exits with 1 when something is outdated; that's not an error
        o = self.runner.run([self.npm, "outdated", "-g", "--json"], timeout=180)
        latest = json.loads(o.out) if o.out.strip() else {}
        items = []
        for name, info in sorted(deps.items()):
            ver = info.get("version", "")
            if not ver:
                continue
            items.append(Item(source=self.name, kind="package", name=name, installed=ver,
                              latest=(latest.get(name) or {}).get("latest") or ver))
        return items

    def current_version(self, item: Item) -> str | None:
        r = self.runner.run([self.npm, "ls", "-g", "--depth=0", "--json", safe(item.name)])
        try:
            return json.loads(r.out).get("dependencies", {}).get(item.name, {}).get("version")
        except (ValueError, AttributeError):
            return None

    def fix_for(self, item: Item):
        n = safe(item.name)
        return ("upgrade", [self.npm, "install", "-g", f"{n}@{item.latest}"],
                [self.npm, "install", "-g", f"{n}@{item.installed}"],
                f"Install {item.name}@{item.latest} globally (now {item.installed}).",
                f"Undo reinstalls {item.name}@{item.installed}.")

    def uninstall_for(self, item: Item):
        if item.name == "npm":
            raise SourceError("npm installs Node.js packages; removing it would break that.")
        n = safe(item.name)
        return ([self.npm, "uninstall", "-g", n], [self.npm, "install", "-g", f"{n}@{item.installed}"],
                f"Remove the global {item.name}@{item.installed}.",
                f"Undo reinstalls {item.name}@{item.installed}.")
