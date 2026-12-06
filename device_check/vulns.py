"""Known security issues for Python and npm packages, from OSV.dev (Google's public
open-source vulnerability database). Sends only package names and versions."""
from __future__ import annotations

import httpx

from .models import Item

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
ECOSYSTEM = {"pip": "PyPI", "npm": "npm"}


def lookup(items: list[Item], post=None) -> dict[str, list[str]]:
    """Return {item.key: [vulnerability ids]} for items with known issues."""
    targets = [i for i in items if i.source in ECOSYSTEM]
    if not targets:
        return {}
    post = post or (lambda body: httpx.post(OSV_BATCH, json=body, timeout=60).raise_for_status().json())
    found: dict[str, list[str]] = {}
    for start in range(0, len(targets), 500):
        chunk = targets[start:start + 500]
        body = {"queries": [{"package": {"name": i.name, "ecosystem": ECOSYSTEM[i.source]}, "version": i.installed}
                            for i in chunk]}
        results = post(body).get("results", [])
        for item, res in zip(chunk, results):
            ids = [v["id"] for v in (res or {}).get("vulns", []) if "id" in v]
            if ids:
                found[item.key] = sorted(ids)
    return found
