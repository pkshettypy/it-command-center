"""Known malicious packages in your projects: npm and PyPI packages listed in lockfiles and
installed in Python virtual environments, checked against OSV.dev's malicious-package records
(the ones with MAL- ids). Packages from private registries, local folders and git are never
sent: only public npm and PyPI package names and versions leave the computer."""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import httpx

from ..models import SettingCheck, Severity

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
PUBLIC_NPM = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/", "https://registry.npmmirror.com/")
CACHE_HOURS = 12
WHY = ("Malicious packages usually steal passwords, tokens, cloud keys and crypto wallets the moment they're "
       "installed, then try to spread to other projects.")
HOW = ("In each project listed: delete node_modules (or the virtual environment), remove the package or move to a "
       "version that isn't affected, reinstall, and check what else changed. Then change the passwords and tokens "
       "used on this computer (GitHub, npm, cloud keys), from another computer if you can.")


@dataclass(frozen=True, order=True)
class Pkg:
    ecosystem: str      # npm | PyPI
    name: str
    version: str


@dataclass
class Inventory:
    where: dict[Pkg, set[str]] = field(default_factory=dict)   # package -> projects it's in
    projects: set[str] = field(default_factory=set)
    venvs: int = 0
    skipped_private: int = 0

    def add(self, pkg: Pkg, project: Path) -> None:
        if pkg.name and pkg.version:
            self.where.setdefault(pkg, set()).add(str(project))
            self.projects.add(str(project))


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# ---- npm ---------------------------------------------------------------------
def npm_lock(text: str, inv: Inventory, project: Path) -> None:
    data = json.loads(text)
    packages = data.get("packages")
    if isinstance(packages, dict):                        # lockfile v2 and v3
        for path, meta in packages.items():
            if not path or not isinstance(meta, dict) or meta.get("link"):
                continue
            resolved = meta.get("resolved") or ""
            if resolved and not resolved.startswith(PUBLIC_NPM):
                inv.skipped_private += 1
                continue
            name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
            inv.add(Pkg("npm", name, str(meta.get("version", ""))), project)
        return

    def walk(deps: dict) -> None:                         # lockfile v1
        for name, meta in (deps or {}).items():
            if not isinstance(meta, dict):
                continue
            resolved = meta.get("resolved") or ""
            if resolved and not resolved.startswith(PUBLIC_NPM):
                inv.skipped_private += 1
            else:
                inv.add(Pkg("npm", name, str(meta.get("version", ""))), project)
            walk(meta.get("dependencies"))
    walk(data.get("dependencies"))


def yarn_lock(text: str, inv: Inventory, project: Path) -> None:
    """Yarn 1 (`version "1.2.3"`) and Yarn 2+ (`version: 1.2.3`, `resolution: "x@npm:1.2.3"`)."""
    name = None
    for line in text.splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            spec = line.rstrip(":").split(",")[0].strip().strip('"')
            at = spec.find("@", 1)                         # skip the @ of a scope
            name = spec[:at] if at > 0 else None
            if name and ("@workspace:" in spec or "@patch:" in spec or "@file:" in spec or "@link:" in spec):
                name = None
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', line)
        if m and name:
            inv.add(Pkg("npm", name, m.group(1)), project)
            name = None
        m = re.match(r'^\s+resolved:?\s+"?([^"\s]+)', line)
        if m and not m.group(1).startswith(PUBLIC_NPM) and name is None:
            inv.skipped_private += 1


def pnpm_lock(text: str, inv: Inventory, project: Path) -> None:
    """pnpm 6-9: package keys like `/lodash@4.17.21:`, `/@scope/x@1.0.0(peer@1):` or `lodash@4.17.21:`."""
    section = None
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section = line.rstrip(":").strip()
            continue
        if section not in ("packages", "snapshots"):
            continue
        m = re.match(r"^  '?/?((?:@[^/@\s']+/)?[^/@\s'(]+)@([0-9][^('\s:]*)", line)
        if m:
            inv.add(Pkg("npm", m.group(1), m.group(2)), project)


# ---- Python ------------------------------------------------------------------
def toml_packages(text: str, inv: Inventory, project: Path) -> None:
    """poetry.lock and uv.lock: [[package]] blocks with name and version. Editable, path and
    virtual (the project itself) entries aren't from PyPI and are left out."""
    for block in re.split(r"^\[\[package\]\]\s*$", text, flags=re.M)[1:]:
        # The package's own name and version come first in its block, before any sub-tables.
        name = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        version = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        source = re.search(r"^source\s*=\s*(.+)$", block, re.M)                 # uv
        if "[package.source]" in block or (source and "pypi.org" not in source.group(1)):
            # Poetry lists a source only for private indexes, git, folders and files; uv for anything not PyPI.
            inv.skipped_private += 1
            continue
        if name and version:
            inv.add(Pkg("PyPI", pep503(name.group(1)), version.group(1)), project)


def pipfile_lock(text: str, inv: Inventory, project: Path) -> None:
    data = json.loads(text)
    for group in ("default", "develop"):
        for name, meta in (data.get(group) or {}).items():
            version = str((meta or {}).get("version", "")).lstrip("=")
            if version:
                inv.add(Pkg("PyPI", pep503(name), version), project)


def venv_packages(venv: Path, inv: Inventory) -> None:
    """Installed packages: each site-packages/NAME-VERSION.dist-info folder."""
    inv.venvs += 1
    for site in list(venv.glob("lib/python*/site-packages")) + list(venv.glob("Lib/site-packages")):
        for info in site.glob("*.dist-info"):
            m = re.match(r"^(.+?)-([0-9][^-]*)\.dist-info$", info.name)
            if not m:
                continue
            direct = info / "direct_url.json"
            if direct.exists():                       # installed from a folder or git: not from PyPI
                inv.skipped_private += 1
                continue
            inv.add(Pkg("PyPI", pep503(m.group(1)), m.group(2)), venv)


PARSERS: dict[str, Callable[[str, Inventory, Path], None]] = {
    "package-lock.json": npm_lock, "npm-shrinkwrap.json": npm_lock, "yarn.lock": yarn_lock,
    "pnpm-lock.yaml": pnpm_lock, "poetry.lock": toml_packages, "uv.lock": toml_packages,
    "Pipfile.lock": pipfile_lock,
}


def inventory(lockfiles: list[Path], venvs: list[Path]) -> Inventory:
    inv = Inventory()
    for lock in lockfiles:
        try:
            if lock.stat().st_size > 50_000_000:
                continue
            PARSERS[lock.name](lock.read_text(encoding="utf-8", errors="replace"), inv, lock.parent)
        except (OSError, ValueError, KeyError):
            continue
    for venv in venvs:
        try:
            venv_packages(venv, inv)
        except OSError:
            continue
    return inv


# ---- lookup ------------------------------------------------------------------
class MaliciousLookup:
    """Asks OSV.dev which packages are known to be malicious. Answers are cached for a few
    hours, so a rescan doesn't send the same list again."""

    def __init__(self, data_dir: Path, post: Callable[[dict], dict] | None = None, now=time.time):
        self.path = data_dir / "osv-malicious-cache.json"
        self.post = post or (lambda body: httpx.post(OSV_BATCH, json=body, timeout=60).raise_for_status().json())
        self.now = now

    def _load(self) -> dict:
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}

    def __call__(self, pkgs: list[Pkg]) -> dict[Pkg, list[str]]:
        cache, fresh = self._load(), self.now() - CACHE_HOURS * 3600
        key = lambda p: f"{p.ecosystem}|{p.name}|{p.version}"
        todo = [p for p in pkgs if cache.get(key(p), {}).get("at", 0) < fresh]
        for start in range(0, len(todo), 1000):
            chunk = todo[start:start + 1000]
            body = {"queries": [{"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}
                                for p in chunk]}
            results = self.post(body).get("results", [])
            for p, res in zip(chunk, results):
                ids = [v["id"] for v in (res or {}).get("vulns", []) if str(v.get("id", "")).startswith("MAL-")]
                cache[key(p)] = {"at": self.now(), "mal": ids}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(cache))
        except OSError:
            pass
        return {p: cache[key(p)]["mal"] for p in pkgs if cache.get(key(p), {}).get("mal")}


def checks(inv: Inventory, lookup: Callable[[list[Pkg]], dict[Pkg, list[str]]],
           home: Path | None = None) -> list[SettingCheck]:
    found = lookup(sorted(inv.where, key=lambda p: (p.ecosystem, p.name, p.version)))
    out = []
    home = home or Path.home()
    for pkg, ids in sorted(found.items(), key=lambda kv: (kv[0].name, kv[0].version)):
        places = sorted(inv.where[pkg])
        shown = ", ".join(p.replace(str(home), "~") for p in places[:3]) + (f" and {len(places) - 3} more"
                                                                            if len(places) > 3 else "")
        out.append(SettingCheck(
            id=f"malicious:{pkg.ecosystem}:{pkg.name}@{pkg.version}", area="packages",
            title=f"{pkg.name} {pkg.version} ({pkg.ecosystem})", status="fail", severity=Severity.critical,
            found=f"Known malicious package ({', '.join(ids[:3])}). Found in {shown}.",
            why=WHY, how=HOW, path=places[0], open=places[0]))
    return out
