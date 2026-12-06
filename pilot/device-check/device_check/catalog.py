"""Latest app versions from Homebrew's public cask catalog (formulae.brew.sh).
We only download the public list; nothing about this machine is sent.
The file is ~20 MB, so we keep a small index of it for a day."""
from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

CATALOG_URL = "https://formulae.brew.sh/api/cask.json"
MAX_AGE = 24 * 3600


def build_index(casks: list[dict]) -> dict[str, dict]:
    """Map 'visual studio code.app' -> {token, version, auto_updates}."""
    index: dict[str, dict] = {}
    live = [c for c in casks if not c.get("deprecated") and not c.get("disabled")
            and c.get("version") not in (None, "latest")]

    def add(name: str, c: dict) -> None:
        index.setdefault(Path(name).name.lower(), {"token": c["token"], "version": c["version"],
                                                   "auto_updates": bool(c.get("auto_updates"))})

    # Pass 1: casks that ship an .app directly.
    for c in live:
        for art in c.get("artifacts") or []:
            if isinstance(art, dict) and "app" in art:
                for app in art["app"]:
                    if isinstance(app, str):
                        add(app, c)
    # Pass 2: casks that run an installer (.pkg); the app shows up in their uninstall list.
    for c in live:
        arts = [a for a in c.get("artifacts") or [] if isinstance(a, dict)]
        if not any("pkg" in a for a in arts):
            continue
        for a in arts:
            for step in a.get("uninstall") or []:
                paths = step.get("delete", []) if isinstance(step, dict) else []
                for p in [paths] if isinstance(paths, str) else paths:
                    if isinstance(p, str) and p.startswith("/Applications/") and p.endswith(".app") and p.count("/") == 2:
                        add(p, c)
    return index


class CaskCatalog:
    def __init__(self, cache_dir: Path, enabled: bool = True, fetch=None):
        self.path = Path(cache_dir) / "cask-index.json"
        self.enabled = enabled
        self._fetch = fetch or self._download
        self.error = ""

    @staticmethod
    def _download() -> list[dict]:
        r = httpx.get(CATALOG_URL, timeout=90, follow_redirects=True)
        r.raise_for_status()
        return r.json()

    def load(self) -> dict[str, dict]:
        if not self.enabled:
            return {}
        if self.path.exists() and time.time() - self.path.stat().st_mtime < MAX_AGE:
            return json.loads(self.path.read_text())
        try:
            index = build_index(self._fetch())
        except Exception as e:  # offline or catalog changed: keep the old copy if we have one
            self.error = f"app catalog unavailable ({type(e).__name__})"
            return json.loads(self.path.read_text()) if self.path.exists() else {}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(index))
        return index
