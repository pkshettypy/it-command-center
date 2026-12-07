"""The Python and Node.js on your PATH, so they can be checked for known vulnerabilities and
for being out of support. Skipped when Homebrew installed them, because the Homebrew source
already lists them. Read-only: nothing here can be upgraded or removed from Device Check."""
from __future__ import annotations

import re
from pathlib import Path

from ..models import Item
from .base import Source

CHECKS = [
    ("Python", ("python3", "python"), r"Python (\d+\.\d+\.\d+)"),
    ("Node.js", ("node",), r"v(\d+\.\d+\.\d+)"),
]


class RuntimesSource(Source):
    name = "runtimes"
    label = "Runtimes"

    def available(self) -> bool:
        return any(self.runner.which(exe) for _, exes, _ in CHECKS for exe in exes)

    def collect(self) -> list[Item]:
        items = []
        for name, exes, pattern in CHECKS:
            exe = next((p for p in (self.runner.which(e) for e in exes) if p), None)
            if not exe:
                continue
            try:
                parts = {p.lower() for p in Path(exe).resolve().parts}
            except OSError:
                parts = {p.lower() for p in Path(exe).parts}
            if parts & {"cellar", "homebrew", ".linuxbrew"}:
                continue   # the Homebrew source covers it
            r = self.runner.run([exe, "--version"], timeout=20)
            m = re.search(pattern, r.out + r.err)
            if not m:
                continue   # e.g. the Windows Store "python" placeholder, which prints nothing
            items.append(Item(source=self.name, kind="runtime", name=name, installed=m.group(1),
                              latest=m.group(1), managed_by=exe, meta={"path": exe}))
        return items
