"""Python packages installed into one Python (the `pip3` on PATH by default)."""
from __future__ import annotations

import json

from ..models import Item
from ..runner import Runner
from .base import Source, SourceError, safe

NO_NAG = ["--disable-pip-version-check"]


class PipSource(Source):
    name = "pip"
    label = "Python (pip)"

    def __init__(self, runner: Runner, pip: str = "pip3"):
        super().__init__(runner)
        self.pip = runner.which(pip) or pip

    def available(self) -> bool:
        return self.runner.which(self.pip) is not None

    def _list(self, outdated: bool = False, not_required: bool = False) -> list[dict]:
        argv = [self.pip, "list", "--format=json", *NO_NAG] + (["--outdated"] if outdated else []) \
            + (["--not-required"] if not_required else [])
        r = self.runner.run(argv, timeout=240)
        if not r.ok:
            raise SourceError(r.err.strip().splitlines()[-1] if r.err.strip() else "pip list failed")
        return json.loads(r.out or "[]")

    def collect(self) -> list[Item]:
        installed = self._list(outdated=False)
        latest = {p["name"].lower(): p["latest_version"] for p in self._list(outdated=True)}
        try:
            top = {p["name"].lower() for p in self._list(not_required=True)}
        except SourceError:
            top = None   # can't tell, so treat everything as needed
        return [Item(source=self.name, kind="package", name=p["name"], installed=p["version"],
                     latest=latest.get(p["name"].lower(), p["version"]),
                     meta={"pip": self.pip, "needed_by_others": top is None or p["name"].lower() not in top})
                for p in sorted(installed, key=lambda p: p["name"].lower())]

    def current_version(self, item: Item) -> str | None:
        r = self.runner.run([self.pip, "show", *NO_NAG, safe(item.name)])
        for line in r.out.splitlines():
            if line.startswith("Version:"):
                return line.split(":", 1)[1].strip()
        return None

    def fix_for(self, item: Item):
        n = safe(item.name)
        cmd = [self.pip, "install", *NO_NAG, f"{n}=={item.latest}"]
        undo = [self.pip, "install", *NO_NAG, f"{n}=={item.installed}"]
        return ("upgrade", cmd, undo,
                f"Install {item.name} {item.latest} (now {item.installed}) into {self.pip}. "
                "Other packages that need the old version may complain.",
                f"Undo reinstalls {item.name} {item.installed}.")

    def uninstall_for(self, item: Item):
        if item.name.lower() in ("pip", "setuptools", "wheel"):
            raise SourceError("Python needs it to install packages.")
        if item.meta.get("needed_by_others", True):
            raise SourceError("Other Python packages need it.")
        n = safe(item.name)
        return ([self.pip, "uninstall", "-y", *NO_NAG, n], [self.pip, "install", *NO_NAG, f"{n}=={item.installed}"],
                f"Remove {item.name} {item.installed} from {self.pip}.",
                f"Undo reinstalls {item.name} {item.installed}.")
