"""Tolerant version handling. Real-world versions look like 1.18.2_1, 6.1.10 (38818),
2024-12-31, 1.3.9.2055.g3a1b2c or 1.149.0,abc123. We only compare the leading numbers."""
from __future__ import annotations

import re


def numbers(v: str | None) -> tuple[int, ...]:
    if not v:
        return ()
    v = v.split(",")[0].split(" (")[0].strip()
    v = re.sub(r"^\d+:", "", v)             # Debian epoch, e.g. 1:2.3 -> 2.3
    out: list[int] = []
    for part in re.split(r"[.\-_ ]", v):
        m = re.match(r"\d+", part)
        if not m:
            break
        out.append(int(m.group()))
        if m.end() != len(part):
            break
    return tuple(out)


def is_newer(installed: str | None, candidate: str | None, shared_prefix_only: bool = False) -> bool:
    """True if candidate is a higher version than installed.
    shared_prefix_only: compare only as many numbers as both have. Used for apps,
    where the catalog often adds a build number the app doesn't show."""
    a, b = numbers(installed), numbers(candidate)
    if not a or not b:
        return False
    if shared_prefix_only:
        n = min(len(a), len(b))
        return b[:n] > a[:n]
    n = max(len(a), len(b))
    return b + (0,) * (n - len(b)) > a + (0,) * (n - len(a))


def change_kind(installed: str | None, latest: str | None) -> str:
    a, b = numbers(installed), numbers(latest)
    if not a or not b:
        return "unknown"
    if a[0] >= 1000 or b[0] >= 1000:   # date-style versions (2024.12.14, 20240722)
        return "minor" if a != b else ("patch" if installed != latest else "none")
    if a[0] != b[0]:
        return "major"
    if a[1:2] != b[1:2]:
        return "minor"
    if a != b or installed != latest:      # e.g. Ubuntu's 3.0.2-0ubuntu1.14 -> 1.15
        return "patch"
    return "none"
