"""One pass over the person's folders that finds what the other checks need: lockfiles,
Python virtual environments, node_modules folders and .env files. It has a time and folder
budget, skips system, cache and cloud-sync folders, and never goes inside node_modules or .git."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from pathlib import Path

LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock",
             "Pipfile.lock"}
# Folders that are never projects, or that belong to the system, an app, or a cloud drive
# (reading cloud placeholders would download them).
SKIP = {"node_modules", ".git", ".hg", ".svn", "Library", "AppData", "Applications", "Pictures", "Movies", "Music",
        ".Trash", ".cache", ".npm", ".yarn", ".pnpm-store", ".cargo", ".rustup", ".gradle", ".m2", ".nuget",
        ".docker", ".vscode", ".cursor", ".local", ".pyenv", ".nvm", ".rbenv", ".conda", "anaconda3", "miniconda3",
        "snap", "Dropbox", "Google Drive", "OneDrive", "iCloud Drive", "Creative Cloud Files", "__pycache__",
        "site-packages", "dist", "build", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".next", ".nuxt",
        "Pods", "DerivedData", "target", "vendor", "$RECYCLE.BIN", "System Volume Information"}
SKIP_SUFFIX = (".app", ".photoslibrary", ".musiclibrary", ".tvlibrary", ".bundle", ".framework", ".xcarchive")
ENV_NAMES = (".env",)
ENV_SAMPLES = ("example", "sample", "template", "dist", "defaults", "test")


@dataclass
class Found:
    lockfiles: list[Path] = field(default_factory=list)
    venvs: list[Path] = field(default_factory=list)
    node_modules: list[Path] = field(default_factory=list)
    env_files: list[Path] = field(default_factory=list)
    folders: int = 0
    complete: bool = True          # False when the budget ran out before the walk finished
    denied: int = 0                # folders the OS wouldn't let us read


def is_env_file(name: str) -> bool:
    if name == ".env":
        return True
    if not name.startswith(".env."):
        return False
    return not any(part in ENV_SAMPLES for part in name.lower().split(".")[2:])


def default_roots() -> list[Path]:
    return [Path.home()]


def walk(roots: list[Path], max_depth: int = 7, max_folders: int = 150_000, seconds: float = 25.0,
         clock=time.monotonic) -> Found:
    found = Found()
    deadline = clock() + seconds
    stack = [(Path(r), 0) for r in roots if Path(r).is_dir()]
    seen: set[Path] = set()
    while stack:
        folder, depth = stack.pop()
        if found.folders >= max_folders or clock() > deadline:
            found.complete = False
            break
        try:
            real = folder.resolve()
        except OSError:
            continue
        if real in seen:
            continue
        seen.add(real)
        found.folders += 1
        try:
            entries = list(os.scandir(folder))
        except PermissionError:
            found.denied += 1
            continue
        except OSError:
            continue
        names = {e.name for e in entries}
        if "pyvenv.cfg" in names:                 # a Python virtual environment: note it, don't go inside
            found.venvs.append(folder)
            continue
        for e in entries:
            try:
                if e.is_symlink():
                    continue
                if e.is_file():
                    if e.name in LOCKFILES:
                        found.lockfiles.append(Path(e.path))
                    elif is_env_file(e.name):
                        found.env_files.append(Path(e.path))
                elif e.is_dir():
                    if e.name == "node_modules":
                        found.node_modules.append(Path(e.path))
                    elif e.name in (".venv", "venv", ".virtualenv", "env"):
                        stack.append((Path(e.path), depth + 1))      # venvs are often hidden
                    elif e.name in SKIP or e.name.endswith(SKIP_SUFFIX) or e.name.startswith(".") \
                            or depth >= max_depth:
                        continue                  # dot-folders hold tool settings and caches, not projects
                    else:
                        stack.append((Path(e.path), depth + 1))
            except OSError:
                continue
    return found
