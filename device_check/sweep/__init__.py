"""Everything beyond installed software and settings, run once per scan:
malicious packages in projects, exposed secrets, browser extensions, startup items and
disk space. One folder walk feeds the package, secret and node_modules checks."""
from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .. import platforms
from ..models import Item, SettingCheck
from ..runner import Runner
from ..sources.base import Source
from ..sources.disk import DiskSource
from ..sources.startup import StartupSource
from . import extensions, packages
from .secrets import Secrets
from .walk import Found, default_roots, walk


@dataclass
class SweepResult:
    checks: list[SettingCheck] = field(default_factory=list)     # packages, secrets, extensions
    extras: list[Item] = field(default_factory=list)             # startup items and disk space, with fixes
    stats: dict = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)


class Sweep:
    def __init__(self, cfg, runner: Runner, kind: str | None = None,
                 lookup: Callable[[list[packages.Pkg]], dict] | None = None, roots: list[Path] | None = None):
        self.cfg, self.runner = cfg, runner
        self.kind = kind or platforms.current()
        self.roots = roots or cfg.project_dirs or default_roots()
        self.lookup = lookup or packages.MaliciousLookup(cfg.data_dir)
        pip = cfg.pip or next((p for p in ("pip3", "pip") if runner.which(p)), "pip3")
        self.startup = StartupSource(runner, self.kind) if cfg.startup_check else None
        self.disk = DiskSource(runner, self.kind, pip=pip) if cfg.disk_check else None
        self.sources: list[Source] = [s for s in (self.startup, self.disk) if s]

    def run(self) -> SweepResult:
        cfg, res = self.cfg, SweepResult()
        need_walk = cfg.package_check or cfg.secret_check or cfg.disk_check
        found = walk(self.roots) if need_walk else Found()
        home = str(Path.home())
        res.stats = {"folders": found.folders, "complete": found.complete, "denied": found.denied,
                     "roots": [str(r).replace(home, "~") for r in self.roots]}
        if cfg.package_check:
            inv = packages.inventory(found.lockfiles, found.venvs)
            res.stats.update(packages=len(inv.where), projects=len(inv.projects), venvs=inv.venvs,
                             private_skipped=inv.skipped_private, packages_checked=True)
            try:
                res.checks += packages.checks(inv, self.lookup)
            except Exception as e:
                res.stats["packages_checked"] = False
                res.errors["malicious packages"] = f"OSV.dev unavailable ({type(e).__name__})"
        if cfg.secret_check:
            try:
                res.checks += Secrets(self.runner).run(found.env_files)
                res.stats["env_files"] = len(found.env_files)
            except Exception as e:
                res.errors["secrets"] = f"couldn't check ({type(e).__name__}: {e})"
        if cfg.extension_check:
            try:
                res.checks += extensions.run()
            except Exception as e:
                res.errors["browser extensions"] = f"couldn't check ({type(e).__name__}: {e})"
        if self.disk:
            self.disk.node_modules = found.node_modules
            try:
                usage = shutil.disk_usage(Path.home())
                res.stats.update(disk_free=usage.free, disk_total=usage.total)
            except OSError:
                pass
        for src in self.sources:
            try:
                res.extras += src.collect()
            except Exception as e:
                res.errors[src.label.lower()] = f"couldn't check ({type(e).__name__}: {e})"
        return res


def sweep_for(cfg, runner: Runner) -> Sweep:
    return Sweep(cfg, runner)

