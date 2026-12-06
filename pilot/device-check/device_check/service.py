"""Holds the latest scan and the fixes, runs scans in the background, saves state to disk."""
from __future__ import annotations

import getpass
import json
import platform
import threading
from typing import Callable

from . import vulns as vulns_mod
from .actions import ActionError, Actions
from .audit import AuditLog
from .config import Config, build_sources
from .engine import SOURCE_LABEL, brief, collect_all, findings_for, low_risk, summarize
from .models import Action, Finding, Item, utcnow
from .notify import notify
from .runner import Runner
from .sources.base import Source


class Service:
    def __init__(self, cfg: Config, runner: Runner | None = None, sources: list[Source] | None = None,
                 vuln_lookup: Callable[[list[Item]], dict[str, list[str]]] | None = None,
                 notifier: Callable[[str, str], None] | None = None):
        self.cfg = cfg
        self.runner = runner or Runner()
        self.sources = sources if sources is not None else build_sources(cfg, self.runner)
        self.by_name = {s.name: s for s in self.sources}
        self.vuln_lookup = vuln_lookup or vulns_mod.lookup
        self.notifier = notifier or (lambda t, m: notify(self.runner, t, m))
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLog(cfg.data_dir / "audit.jsonl")
        self.actions = Actions(self.by_name, self.audit, self.runner, on_change=self._save)
        self.state_path = cfg.data_dir / "state.json"
        self._lock = threading.RLock()
        self.scanning = False
        self.items: list[Item] = []
        self.findings: list[Finding] = []
        self.errors: dict[str, str] = {}
        self.last_scan: str | None = None
        self._load()

    # ---- persistence ---------------------------------------------------
    def _load(self) -> None:
        if not self.state_path.exists():
            return
        try:
            raw = json.loads(self.state_path.read_text())
            self.items = [Item(**i) for i in raw.get("items", [])]
            self.findings = [Finding(**f) for f in raw.get("findings", [])]
            self.errors = raw.get("errors", {})
            self.last_scan = raw.get("last_scan")
            self.actions.load(raw.get("actions", []))
        except (ValueError, TypeError):
            pass  # unreadable state: start fresh, the next scan rebuilds it

    def _save(self) -> None:
        with self._lock:
            data = {"items": [i.model_dump(mode="json") for i in self.items],
                    "findings": [f.model_dump(mode="json") for f in self.findings],
                    "errors": self.errors, "last_scan": self.last_scan, "actions": self.actions.dump()}
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data))
            tmp.replace(self.state_path)

    # ---- scanning ------------------------------------------------------
    def start_scan(self, actor: str) -> bool:
        with self._lock:
            if self.scanning:
                return False
            self.scanning = True
        threading.Thread(target=self._scan_safely, args=(actor,), daemon=True).start()
        return True

    def _scan_safely(self, actor: str) -> None:
        try:
            self.run_scan(actor, _already_marked=True)
        except Exception as e:
            self.errors = {**self.errors, "scan": f"Scan failed: {e}"}
            self.scanning = False

    def run_scan(self, actor: str, _already_marked: bool = False) -> dict:
        with self._lock:
            if self.scanning and not _already_marked:
                raise ActionError("A scan is already running.")
            self.scanning = True
        try:
            items, errors = collect_all(self.sources)
            found: dict[str, list[str]] = {}
            if self.cfg.vuln_lookup:
                try:
                    found = self.vuln_lookup(items)
                except Exception as e:
                    errors["vulnerabilities"] = f"security lookup unavailable ({type(e).__name__})"
            previous = {f.id for f in self.findings}
            findings = findings_for(items, found, self.by_name, self.cfg.protected)
            with self._lock:
                self.items, self.findings, self.errors = items, findings, errors
                self.last_scan = utcnow().isoformat()
            summary = summarize(items, findings)
            self.audit.record("scan", actor, installed=summary["installed"], need_attention=summary["need_attention"],
                              security=summary["security"], system_updates=summary["system_updates"],
                              failed_sources=",".join(errors) or "none")
            new = [f for f in findings if f.id not in previous]
            if self.cfg.notify and new:
                self.notifier("Device Check", self._alert_text(summary, len(new)))
            self._save()
        finally:
            self.scanning = False
        return self.snapshot()

    @staticmethod
    def _alert_text(s: dict, new: int) -> str:
        parts = []
        if s["system_updates"]:
            parts.append(f"{s['system_updates']} system update{'s' if s['system_updates'] != 1 else ''}")
        if s["security"]:
            parts.append(f"{s['security']} with security issues")
        parts.append(f"{s['need_attention']} updates in total ({new} new)")
        return ", ".join(parts) + ". Open Device Check to review."

    # ---- fixes ---------------------------------------------------------
    def _finding(self, finding_id: str) -> tuple[Finding, Item]:
        f = next((f for f in self.findings if f.id == finding_id), None)
        if not f:
            raise ActionError("That finding is gone. Run a scan again.")
        item = next(i for i in self.items if Finding.make_id(i.key) == finding_id)
        return f, item

    def propose(self, finding_id: str, actor: str) -> Action:
        f, item = self._finding(finding_id)
        a = self.actions.propose(f, item, actor)
        self._save()
        return a

    def approve(self, action_id: str, actor: str, wait: bool = False) -> Action:
        a = self.actions.approve(action_id, actor, wait=wait)
        self._save()
        return a

    def reject(self, action_id: str, actor: str, reason: str = "") -> Action:
        a = self.actions.reject(action_id, actor, reason)
        self._save()
        return a

    def undo(self, action_id: str, actor: str, wait: bool = False) -> Action:
        a = self.actions.undo(action_id, actor, wait=wait)
        self._save()
        return a

    def low_risk_ids(self) -> list[str]:
        out = []
        for f in self.findings:
            last = self.actions.latest_for(f.id)
            if low_risk(f) and not (last and last.status.value in ("done", "queued", "running", "skipped")):
                out.append(f.id)
        return out

    def upgrade_low_risk(self, actor: str, finding_ids: list[str], wait: bool = False) -> list[Action]:
        """The person saw the list and pressed approve once for the batch."""
        allowed = set(self.low_risk_ids())
        done = []
        for fid in finding_ids:
            if fid not in allowed:
                continue
            a = self.propose(fid, actor)
            if a.status.value == "proposed":
                done.append(self.approve(a.id, actor, wait=wait))
        return done

    # ---- view ----------------------------------------------------------
    def snapshot(self) -> dict:
        summary = summarize(self.items, self.findings)
        findings = []
        for f in self.findings:
            d = f.model_dump(mode="json")
            last = self.actions.latest_for(f.id)
            d["action"] = last.model_dump(mode="json") if last else None
            d["low_risk"] = low_risk(f)
            findings.append(d)
        return {
            "machine": {"os": f"macOS {platform.mac_ver()[0]}" if platform.mac_ver()[0] else platform.platform(),
                        "user": getpass.getuser(), "host": platform.node()},
            "scanning": self.scanning,
            "busy": self.actions.busy(),
            "last_scan": self.last_scan,
            "summary": summary,
            "brief": brief(self.findings, summary) if self.last_scan else None,
            "errors": self.errors,
            "sources": [{"name": s.name, "label": SOURCE_LABEL.get(s.name, s.label)} for s in self.sources],
            "findings": findings,
            "items": [i.model_dump(mode="json") | {"outdated": i.outdated} for i in self.items],
            "actions": sorted(self.actions.dump(), key=lambda a: a["created_at"], reverse=True),
            "low_risk_ids": self.low_risk_ids(),
        }
