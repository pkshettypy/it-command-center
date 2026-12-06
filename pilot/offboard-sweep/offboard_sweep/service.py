"""Ties the pieces together and keeps state on disk between restarts."""
from __future__ import annotations

import json
import threading
from typing import Any

from .actions import ActionError, ActionRunner
from .audit import AuditLog
from .config import Config
from .engine import scan, summarize
from .models import Action, Finding, utcnow
from .planner import Brief, write_brief


class Service:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLog(cfg.data_dir / "audit.jsonl")
        self.runner = ActionRunner(cfg.connectors, self.audit, cfg.max_actions_per_hour)
        self.state_path = cfg.data_dir / "state.json"
        self._lock = threading.Lock()
        self.findings: dict[str, Finding] = {}
        self.actions: dict[str, Action] = {}
        self.summary: dict[str, Any] = {}
        self.brief: Brief | None = None
        self.last_scan: str | None = None
        self._load()

    # persistence -----------------------------------------------------------
    def _load(self) -> None:
        if not self.state_path.exists() or self.cfg.demo:
            return  # demo systems live in memory, so demo state starts fresh each run
        s = json.loads(self.state_path.read_text())
        self.findings = {f["id"]: Finding(**f) for f in s.get("findings", [])}
        self.actions = {a["id"]: Action(**a) for a in s.get("actions", [])}
        self.summary = s.get("summary", {})
        self.brief = Brief(**s["brief"]) if s.get("brief") else None
        self.last_scan = s.get("last_scan")

    def _save(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({
            "findings": [f.model_dump(mode="json") for f in self.findings.values()],
            "actions": [a.model_dump(mode="json") for a in self.actions.values()],
            "summary": self.summary,
            "brief": self.brief.model_dump(mode="json") if self.brief else None,
            "last_scan": self.last_scan,
        }, indent=2))
        tmp.replace(self.state_path)

    # operations ------------------------------------------------------------
    def run_scan(self, actor: str = "system", with_brief: bool = True) -> dict[str, Any]:
        with self._lock:
            findings, inventory = scan(self.cfg.roster, self.cfg.connectors, self.cfg.settings)
            self.findings = {f.id: f for f in findings}
            self.summary = summarize(findings, inventory)
            self.brief = write_brief(findings, self.summary) if with_brief else None
            self.last_scan = utcnow().isoformat()
            self.audit.record("scan", actor, **{k: self.summary[k] for k in ("accounts", "findings", "critical")})
            self._save()
            return self.snapshot()

    def snapshot(self) -> dict[str, Any]:
        open_action = {a.finding_id: a for a in self.actions.values() if a.status.value in ("proposed", "executed")}
        return {
            "demo": self.cfg.demo,
            "last_scan": self.last_scan,
            "summary": self.summary,
            "brief": self.brief.model_dump(mode="json") if self.brief else None,
            "findings": [
                {**f.model_dump(mode="json"),
                 "action": open_action[f.id].model_dump(mode="json") if f.id in open_action else None}
                for f in self.findings.values()
            ],
            "actions": sorted((a.model_dump(mode="json") for a in self.actions.values()),
                              key=lambda a: a["created_at"], reverse=True),
            "systems": [{"name": c.name, "actions": list(c.actions)} for c in self.cfg.connectors],
        }

    def propose(self, finding_id: str, actor: str) -> Action:
        with self._lock:
            f = self.findings.get(finding_id)
            if f is None:
                raise ActionError("Unknown finding. Run a new scan.")
            existing = next((a for a in self.actions.values()
                             if a.finding_id == finding_id and a.status.value in ("proposed", "executed")), None)
            if existing:
                return existing
            a = self.runner.propose(f, actor)
            self.actions[a.id] = a
            self._save()
            return a

    def _get(self, action_id: str) -> Action:
        a = self.actions.get(action_id)
        if a is None:
            raise ActionError("Unknown action.")
        return a

    def approve(self, action_id: str, approver: str) -> Action:
        a = self.runner.run(self._get(action_id), approver)
        with self._lock:
            self._save()
        return a

    def reject(self, action_id: str, actor: str, reason: str = "") -> Action:
        a = self.runner.reject(self._get(action_id), actor, reason)
        with self._lock:
            self._save()
        return a

    def undo(self, action_id: str, actor: str) -> Action:
        a = self.runner.undo(self._get(action_id), actor)
        with self._lock:
            self._save()
        return a
