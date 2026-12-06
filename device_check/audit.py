"""Append-only audit log. Each entry carries the hash of the one before it,
so any edit or deletion in the middle of the file is detectable with verify()."""
from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path
from typing import Any

from .models import utcnow

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    @staticmethod
    def _digest(entry: dict[str, Any]) -> str:
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()

    def record(self, event: str, actor: str, **data: Any) -> dict[str, Any]:
        with self._lock:
            entry = {"ts": utcnow().isoformat(), "event": event, "actor": actor, "data": data,
                     "prev": self._last_hash()}
            entry["hash"] = self._digest(entry)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, default=str) + "\n")
            return entry

    def entries(self, limit: int = 200) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        lines = [l for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()]
        return [json.loads(l) for l in lines[-limit:]][::-1]

    def verify(self) -> tuple[bool, str]:
        prev = GENESIS
        if not self.path.exists():
            return True, "empty log"
        for n, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry.get("prev") != prev or self._digest(entry) != entry.get("hash"):
                return False, f"log was changed at line {n}"
            prev = entry["hash"]
        return True, "intact"
