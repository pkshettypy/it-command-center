"""Software that no longer gets security fixes, from endoflife.date: the operating system,
language runtimes and common servers. Sends only product names ("python", "macos").
Cached for a day."""
from __future__ import annotations

import json
import re
import time
from datetime import date
from pathlib import Path
from typing import Callable

import httpx

from .models import Item
from .versions import numbers

API = "https://endoflife.date/api/{product}.json"
DAY = 24 * 3600
LABEL = {"macos": "macOS", "ubuntu": "Ubuntu", "python": "Python", "nodejs": "Node.js", "postgresql": "PostgreSQL",
         "openssl": "OpenSSL", "php": "PHP", "ruby": "Ruby", "go": "Go", "mysql": "MySQL", "redis": "Redis"}
# Homebrew formulae that are themselves a runtime or server, by name (with or without @version).
BREW = {"python": "python", "node": "nodejs", "postgresql": "postgresql", "openssl": "openssl", "php": "php",
        "ruby": "ruby", "go": "go", "mysql": "mysql", "redis": "redis"}
WINGET = [(r"^Python\.Python\.", "python"), (r"^OpenJS\.NodeJS", "nodejs"), (r"^PostgreSQL\.PostgreSQL", "postgresql")]


def cycle_of(product: str, version: str) -> str | None:
    """The release line a version belongs to, the way endoflife.date names it."""
    n = numbers(version)
    if not n:
        return None
    if product in ("nodejs",) or (product == "postgresql" and n[0] >= 10):
        return str(n[0])
    if product == "macos":
        return str(n[0]) if n[0] >= 11 else (f"10.{n[1]}" if len(n) > 1 else None)
    if product == "openssl" and n[:3] == (1, 1, 1):
        return "1.1.1"
    if product == "ubuntu":
        return f"{n[0]}.{n[1]:02d}" if len(n) > 1 else None
    return ".".join(str(x) for x in n[:2]) if len(n) > 1 else None


def target(item: Item) -> tuple[str, str] | None:
    """(endoflife.date product, release line) for items we can check, else None."""
    if item.source == "macos" and item.name == "macOS":
        product = "macos"
    elif item.source == "apt" and item.name == "Ubuntu" and item.kind == "system":
        product = "ubuntu"
    elif item.source == "runtimes":
        product = {"Python": "python", "Node.js": "nodejs"}.get(item.name)
    elif item.source == "homebrew" and item.kind == "formula":
        product = BREW.get(item.name.split("@")[0])
    elif item.source == "winget":
        product = next((p for pattern, p in WINGET if re.match(pattern, item.meta.get("id", ""))), None)
    else:
        product = None
    cycle = cycle_of(product, item.installed) if product else None
    return (product, cycle) if product and cycle else None


def _ended(eol, today: date) -> bool:
    if isinstance(eol, bool):
        return eol
    try:
        return date.fromisoformat(str(eol)) <= today
    except ValueError:
        return False


class EndOfLife:
    def __init__(self, cache_dir: Path, enabled: bool = True, fetch_json: Callable[[str], list] | None = None,
                 today: Callable[[], date] = date.today, now: Callable[[], float] = time.time):
        self.path = Path(cache_dir) / "eol-cache.json"
        self.enabled = enabled
        self._fetch = fetch_json or (lambda url: httpx.get(url, timeout=30, follow_redirects=True).raise_for_status().json())
        self._today, self._now = today, now
        self.errors: list[str] = []

    def _releases(self, product: str, cache: dict) -> list[dict]:
        hit = cache.get(product)
        if not hit or self._now() - hit["t"] > DAY:
            hit = {"t": self._now(), "data": self._fetch(API.format(product=product))}
            cache[product] = hit
        return hit["data"]

    def check(self, items: list[Item]) -> dict[str, dict]:
        """{item.key: details} for items whose release line no longer gets security fixes."""
        if not self.enabled:
            return {}
        targets = [(i, target(i)) for i in items]
        targets = [(i, t) for i, t in targets if t]
        if not targets:
            return {}
        try:
            cache = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}
        except ValueError:
            cache = {}
        today = self._today()
        out: dict[str, dict] = {}
        for item, (product, cycle) in targets:
            try:
                releases = self._releases(product, cache)
            except Exception as e:
                self.errors.append(f"{LABEL.get(product, product)}: {type(e).__name__}")
                continue
            line = next((r for r in releases if str(r.get("cycle")) == cycle), None)
            if not line or not _ended(line.get("eol"), today):
                continue
            supported = next((str(r["cycle"]) for r in releases if not _ended(r.get("eol"), today)), None)
            out[item.key] = {"product": LABEL.get(product, product), "cycle": cycle,
                             "eol": line.get("eol") if isinstance(line.get("eol"), str) else "",
                             "supported": supported}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(cache), encoding="utf-8")
        return out
