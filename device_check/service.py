"""Holds the latest scan and the fixes, runs scans in the background, saves state to disk."""
from __future__ import annotations

import getpass
import json
import platform
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from . import platforms
from . import vulns as vulns_mod
from .actions import ActionError, Actions
from .advisories import Advisories
from .eol import EndOfLife
from .audit import AuditLog
from .config import Config, build_sources
from .engine import SOURCE_LABEL, brief, collect_all, findings_for, low_risk, summarize, unused
from .models import SEVERITY_ORDER, Action, Finding, Item, SettingCheck, utcnow
from .notify import notify
from .posture import STATUS_ORDER, checker_for
from .runner import Runner
from .sources.base import Source, SourceError
from .sweep import Sweep, sweep_for


class Service:
    def __init__(self, cfg: Config, runner: Runner | None = None, sources: list[Source] | None = None,
                 vuln_lookup: Callable[[list[Item]], dict[str, list[str]]] | None = None,
                 notifier: Callable[[str, str], None] | None = None,
                 advisories: Advisories | None = None, eol: EndOfLife | None = None,
                 settings_checker: Callable[[], list[SettingCheck]] | None = None, sweep: Sweep | None = None):
        self.cfg = cfg
        self.runner = runner or Runner()
        self.sources = sources if sources is not None else build_sources(cfg, self.runner)
        self.by_name = {s.name: s for s in self.sources}
        self.vuln_lookup = vuln_lookup or vulns_mod.lookup
        self.notifier = notifier or (lambda t, m: notify(self.runner, t, m))
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.advisories = advisories or Advisories(cfg.data_dir, api_key=cfg.nvd_api_key, enabled=cfg.nvd_lookup)
        self.eol = eol or EndOfLife(cfg.data_dir, enabled=cfg.eol_lookup)
        self.settings_checker = settings_checker or (
            checker_for(self.runner, cfg.lock_minutes, cfg.settings_ignore) if cfg.settings_check else None)
        # Projects, secrets, extensions, startup items and disk space. Its startup and disk
        # sources take part in fixes (approve, Undo) like any other source.
        self.sweep = sweep if sweep is not None else sweep_for(cfg, self.runner)
        for src in getattr(self.sweep, "sources", []):
            self.by_name[src.name] = src
        self.phase = ""
        self.audit = AuditLog(cfg.data_dir / "audit.jsonl")
        self.actions = Actions(self.by_name, self.audit, self.runner, on_change=self._save)
        self.state_path = cfg.data_dir / "state.json"
        self._lock = threading.RLock()
        self.scanning = False
        self.items: list[Item] = []
        self.findings: list[Finding] = []
        self.settings: list[SettingCheck] = []
        self.exposures: list[SettingCheck] = []   # malicious packages, secrets, browser extensions
        self.extras: list[Item] = []              # startup items and disk space
        self.sweep_stats: dict = {}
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
            self.settings = [SettingCheck(**c) for c in raw.get("settings", [])]
            self.exposures = [SettingCheck(**c) for c in raw.get("exposures", [])]
            self.extras = [Item(**i) for i in raw.get("extras", [])]
            self.sweep_stats = raw.get("sweep", {})
            self.errors = raw.get("errors", {})
            self.last_scan = raw.get("last_scan")
            self.actions.load(raw.get("actions", []))
        except (ValueError, TypeError):
            pass  # unreadable state: start fresh, the next scan rebuilds it

    def _save(self) -> None:
        with self._lock:
            data = {"items": [i.model_dump(mode="json") for i in self.items],
                    "findings": [f.model_dump(mode="json") for f in self.findings],
                    "settings": [c.model_dump(mode="json") for c in self.settings],
                    "exposures": [c.model_dump(mode="json") for c in self.exposures],
                    "extras": [i.model_dump(mode="json") for i in self.extras], "sweep": self.sweep_stats,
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
            # Security settings are quick and independent of the software scan: run them alongside.
            pool = ThreadPoolExecutor(max_workers=2)
            settings_job = pool.submit(self.settings_checker) if self.settings_checker else None
            sweep_job = pool.submit(self.sweep.run) if self.sweep is not None else None
            pool.shutdown(wait=False)
            items, errors = collect_all(self.sources)
            settings: list[SettingCheck] = []
            if settings_job:
                try:
                    settings = settings_job.result()
                except Exception as e:
                    errors["security settings"] = f"couldn't check ({e})"
            exposures, extras, stats = self.exposures, self.extras, self.sweep_stats
            if sweep_job:
                try:
                    swept = sweep_job.result()
                    exposures, extras, stats = swept.checks, swept.extras, swept.stats
                    errors.update(swept.errors)
                except Exception as e:
                    errors["projects and secrets"] = f"couldn't check ({type(e).__name__}: {e})"
            found: dict[str, list[str]] = {}
            if self.cfg.vuln_lookup:
                try:
                    found = self.vuln_lookup(items)
                except Exception as e:
                    errors["vulnerabilities"] = f"security lookup unavailable ({type(e).__name__})"
            unsupported: dict[str, dict] = {}
            try:
                unsupported = self.eol.check(items)
            except Exception as e:
                errors["end of support"] = f"endoflife.date unavailable ({type(e).__name__})"
            previous = {f.id for f in self.findings} | {"setting:" + c.id for c in self.settings if c.status == "fail"} \
                | {"setting:" + c.id for c in self.exposures if c.status == "fail"}
            findings = findings_for(items, found, self.by_name, self.cfg.protected, unsupported=unsupported)
            # Show these results now; the vulnerability database is slower (rate-limited).
            with self._lock:
                self.items, self.findings, self.errors, self.settings = items, findings, dict(errors), settings
                self.exposures, self.extras, self.sweep_stats = exposures, extras, stats
                self.last_scan = utcnow().isoformat()
                self.phase = "Checking apps against the vulnerability database…"
            self._save()
            exploited: set[str] = set()
            try:
                nvd = self.advisories.lookup(items)
                if nvd or found:
                    exploited = self.advisories.exploited()
                for key, ids in nvd.items():
                    found[key] = sorted(set(found.get(key, [])) | set(ids))
            except Exception as e:
                errors["vulnerability database"] = f"NVD unavailable ({type(e).__name__})"
            for source, problems in (("vulnerability database", self.advisories.errors),
                                     ("end of support", self.eol.errors)):
                if problems:
                    errors.setdefault(source, "couldn't check " + "; ".join(problems[:5]))
            self.advisories.errors, self.eol.errors = [], []
            findings = findings_for(items, found, self.by_name, self.cfg.protected,
                                    exploited=exploited, unsupported=unsupported)
            with self._lock:
                self.findings, self.errors, self.phase = findings, errors, ""
            summary = summarize(items, findings, settings, exposures, extras)
            self.audit.record("scan", actor, installed=summary["installed"], need_attention=summary["need_attention"],
                              security=summary["security"], exploited=summary["exploited"], unsupported=summary["unsupported"],
                              system_updates=summary["system_updates"],
                              settings_to_fix=",".join(c.id for c in settings if c.status == "fail") or "none",
                              malicious_packages=summary["malicious"], secrets_to_fix=summary["secrets_to_fix"],
                              secrets_to_review=summary["secrets_to_review"],
                              failed_sources=",".join(errors) or "none")
            new = [f for f in findings if f.id not in previous] + \
                  [c for c in settings + exposures if c.status == "fail" and "setting:" + c.id not in previous]
            if self.cfg.notify and new:
                self.notifier("Device Check", self._alert_text(summary, len(new)))
            self._save()
        finally:
            self.scanning, self.phase = False, ""
        return self.snapshot()

    @staticmethod
    def _alert_text(s: dict, new: int) -> str:
        parts = []
        if s.get("malicious"):
            parts.append(f"{s['malicious']} malicious package{'s' if s['malicious'] != 1 else ''} in your projects")
        if s.get("secrets_to_fix"):
            parts.append(f"{s['secrets_to_fix']} exposed secret{'s' if s['secrets_to_fix'] != 1 else ''}")
        if s["system_updates"]:
            parts.append(f"{s['system_updates']} system update{'s' if s['system_updates'] != 1 else ''}")
        if s["security"]:
            parts.append(f"{s['security']} with security issues")
        if s.get("settings_to_fix"):
            parts.append(f"{s['settings_to_fix']} security setting{'s' if s['settings_to_fix'] != 1 else ''} to fix")
        parts.append(f"{s['need_attention']} updates in total ({new} new)")
        return ", ".join(parts) + ". Open Device Check to review."

    # ---- fixes ---------------------------------------------------------
    def _item(self, item_id: str) -> Item:
        item = next((i for i in self.items + self.extras if Finding.make_id(i.key) == item_id), None)
        if not item:
            raise ActionError("That item is gone. Run a scan again.")
        return item

    def uninstall_check(self, item: Item) -> tuple[bool, str]:
        """Can this be removed from here? (yes/no, reason when no)."""
        if item.name.lower() in self.cfg.protected:
            return False, "Protected in settings."
        src = self.by_name.get(item.source)
        if not src:
            return False, "Can't be uninstalled from here."
        try:
            src.uninstall_for(item)
            return True, ""
        except SourceError as e:
            return False, str(e)

    def propose(self, item_id: str, actor: str, fix: str = "upgrade") -> Action:
        item = self._item(item_id)
        if fix == "uninstall":
            ok, why = self.uninstall_check(item)
            if not ok:
                raise ActionError(why)
            a = self.actions.propose(item_id, item, actor, fix="uninstall")
        else:
            f = next((f for f in self.findings if f.id == item_id), None)
            if not f:
                raise ActionError("Nothing to upgrade: it's up to date. Run a scan again if that's wrong.")
            a = self.actions.propose(item_id, item, actor, fix="upgrade", finding=f)
        self._save()
        return a

    def open_terminal(self, action_id: str, actor: str) -> Action:
        return self.actions.open_terminal(action_id, actor)

    def bulk_terminal(self) -> list[dict]:
        """Sources whose updates all need a password (apt, snap): one command for all of them."""
        out = []
        for name, src in self.by_name.items():
            pending = [i for i in self.items if i.source == name and i.outdated]
            cmd = src.upgrade_all_terminal(pending) if pending else None
            if cmd:
                out.append({"source": name, "label": SOURCE_LABEL.get(name, src.label), "count": len(pending), "command": cmd})
        return out

    def open_bulk_terminal(self, source: str, actor: str) -> dict:
        entry = next((b for b in self.bulk_terminal() if b["source"] == source), None)
        if not entry:
            raise ActionError("Nothing to update there. Run a scan again if that's wrong.")
        ok = platforms.open_terminal(self.runner, entry["command"])
        self.audit.record("opened_in_terminal", actor, source=source, command=entry["command"], count=entry["count"])
        if not ok:
            raise ActionError("Couldn't open a terminal. Run this yourself: " + entry["command"])
        return entry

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
            a = self.propose(fid, actor, fix="upgrade")
            if a.status.value == "proposed" and a.fix == "upgrade":
                done.append(self.approve(a.id, actor, wait=wait))
        return done

    # ---- security settings ---------------------------------------------
    def _setting(self, check_id: str) -> SettingCheck:
        c = next((c for c in self.settings + self.exposures if c.id == check_id), None)
        if not c:
            raise ActionError("That setting isn't in the last scan. Run a scan again.")
        return c

    def open_setting(self, check_id: str, actor: str) -> SettingCheck:
        """Open the settings page for one check. Opening changes nothing by itself."""
        c = self._setting(check_id)
        if not c.open and not c.open_argv:
            raise ActionError("There's no settings page to open for this one. " + c.how)
        argv = c.open_argv or platforms.open_argv(c.open or "")
        ok = self.runner.spawn(argv)
        self.audit.record("opened_setting", actor, setting=c.id, target=c.open or " ".join(argv))
        if not ok:
            raise ActionError("Couldn't open the settings page. " + c.how)
        return c

    def setting_terminal(self, check_id: str, actor: str) -> SettingCheck:
        """Open a terminal with the fix typed in; the person types any password there."""
        c = self._setting(check_id)
        if not c.terminal or c.status in ("pass", "ignored"):
            raise ActionError("There's no Terminal command for this one.")
        ok = platforms.open_terminal(self.runner, c.terminal)
        self.audit.record("opened_in_terminal", actor, setting=c.id, command=c.terminal)
        if not ok:
            raise ActionError("Couldn't open a terminal. Run this yourself: " + c.terminal)
        return c

    # ---- view ----------------------------------------------------------
    def snapshot(self) -> dict:
        summary = summarize(self.items, self.findings, self.settings, self.exposures, self.extras)
        checks = {Finding.make_id(i.key): self.uninstall_check(i) for i in self.items + self.extras}
        unused_ids = {Finding.make_id(i.key) for i in unused(self.items)}

        def action_of(item_id: str):
            last = self.actions.latest_for(item_id)
            return last.model_dump(mode="json") if last else None

        findings = []
        for f in self.findings:
            d = f.model_dump(mode="json")
            d["action"] = action_of(f.id)
            d["low_risk"] = low_risk(f)
            d["can_uninstall"], d["uninstall_note"] = checks.get(f.id, (False, ""))
            findings.append(d)
        items = []
        for i in self.items:
            iid = Finding.make_id(i.key)
            items.append(i.model_dump(mode="json") | {
                "id": iid, "outdated": i.outdated, "action": action_of(iid), "unused": iid in unused_ids,
                "can_uninstall": checks[iid][0], "uninstall_note": checks[iid][1]})
        return {
            "machine": {"os": platforms.os_label(), "kind": platforms.current(),
                        "user": getpass.getuser(), "host": platform.node()},
            "scanning": self.scanning,
            "phase": self.phase,
            "busy": self.actions.busy(),
            "last_scan": self.last_scan,
            "summary": summary,
            "brief": brief(self.findings, summary, self.items, self.settings, self.exposures, self.extras)
            if self.last_scan else None,
            "errors": self.errors,
            "sources": [{"name": s.name, "label": SOURCE_LABEL.get(s.name, s.label)} for s in self.sources],
            "findings": findings,
            "settings": [c.model_dump(mode="json") for c in sorted(
                self.settings, key=lambda c: (STATUS_ORDER.get(c.status, 9), SEVERITY_ORDER[c.severity.value], c.title))],
            "exposures": [c.model_dump(mode="json") for c in sorted(
                self.exposures, key=lambda c: (STATUS_ORDER.get(c.status, 9), SEVERITY_ORDER[c.severity.value],
                                               c.title.lower()))],
            "extras": [i.model_dump(mode="json") | {
                "id": (eid := Finding.make_id(i.key)), "action": action_of(eid), "can_uninstall": checks[eid][0],
                "uninstall_note": checks[eid][1]} for i in self.extras],
            "sweep": self.sweep_stats,
            "settings_options": {"enabled": self.settings_checker is not None, "lock_minutes": self.cfg.lock_minutes,
                                 "ignored": sorted(self.cfg.settings_ignore)},
            "items": items,
            "actions": sorted(self.actions.dump(), key=lambda a: a["created_at"], reverse=True),
            "low_risk_ids": self.low_risk_ids(),
            "bulk_terminal": self.bulk_terminal(),
            "pilot_url": self.cfg.pilot_url if self.cfg.pilot_url.startswith("https://") else "",
        }
