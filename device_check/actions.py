"""Prepare, approve, run and undo fixes.

Rules: nothing runs without a person's approval; one change at a time; right before an
upgrade we re-read the installed version and do nothing if it already changed; every
step is written to the audit log."""
from __future__ import annotations

import shlex
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Callable

from .audit import AuditLog
from .models import Action, ActionStatus, Finding, Item, utcnow
from .runner import Runner
from .sources.base import Source, SourceError

ENV = {"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ENV_HINTS": "1", "HOMEBREW_NO_ANALYTICS": "1"}
OPEN = {ActionStatus.proposed, ActionStatus.queued, ActionStatus.running, ActionStatus.undoing}


class ActionError(Exception):
    pass


def failure_hint(cmd: list[str], out: str, code: int) -> str:
    low = out.lower()
    terminal = shlex.join(cmd)
    if "eacces" in low or "permission denied" in low:
        return f"Needs admin rights. Run it yourself in Terminal: sudo {terminal}"
    if "externally-managed-environment" in low:
        return "This Python is managed by Homebrew or macOS and refuses pip upgrades. Use a virtual environment or pipx for this package."
    if "sudo" in low and ("password" in low or "terminal" in low):
        return f"Needs your password. Run it yourself in Terminal: {terminal}"
    if code == 124:
        return "Took too long and was stopped. Try it in Terminal: " + terminal
    return f"Failed (exit code {code}). See the output below."


class Actions:
    def __init__(self, sources: dict[str, Source], audit: AuditLog, runner: Runner,
                 on_change: Callable[[], None] = lambda: None, timeout: int = 1800):
        self.sources = sources
        self.audit = audit
        self.runner = runner
        self.on_change = on_change
        self.timeout = timeout
        self.actions: dict[str, Action] = {}
        self._lock = threading.RLock()
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="fix")

    # ---- queries -------------------------------------------------------
    def get(self, action_id: str) -> Action:
        a = self.actions.get(action_id)
        if not a:
            raise ActionError("No such action")
        return a

    def latest_for(self, finding_id: str) -> Action | None:
        mine = [a for a in self.actions.values() if a.finding_id == finding_id]
        return max(mine, key=lambda a: a.created_at) if mine else None

    def busy(self) -> bool:
        return any(a.status in (ActionStatus.queued, ActionStatus.running, ActionStatus.undoing)
                   for a in self.actions.values())

    # ---- steps ---------------------------------------------------------
    def propose(self, finding: Finding, item: Item, actor: str) -> Action:
        with self._lock:
            current = self.latest_for(finding.id)
            if current and current.status in OPEN:
                return current
            if not finding.fix:
                raise ActionError(finding.fix_note or "No automatic fix for this one.")
            src = self.sources.get(item.source)
            try:
                plan = src.fix_for(item) if src else None
            except SourceError as e:
                raise ActionError(str(e)) from e
            if not plan:
                raise ActionError("No automatic fix for this one.")
            fix, cmd, undo, preview, undo_hint = plan
            a = Action(finding_id=finding.id, source=item.source, kind=item.kind, name=item.name, fix=fix,
                       from_version=item.installed, to_version=item.latest, command=cmd, undo_command=undo,
                       preview=preview, undo_hint=undo_hint, proposed_by=actor, item=item.model_dump())
            self.actions[a.id] = a
            self.audit.record("fix_prepared", actor, action=a.id, name=a.name, source=a.source,
                              change=f"{a.from_version} -> {a.to_version}", command=shlex.join(cmd))
            return a

    def approve(self, action_id: str, actor: str, wait: bool = False) -> Action:
        with self._lock:
            a = self.get(action_id)
            if a.status != ActionStatus.proposed:
                raise ActionError(f"This fix is {a.status.value}, not waiting for approval.")
            a.status, a.approved_by = ActionStatus.queued, actor
            self.audit.record("fix_approved", actor, action=a.id, name=a.name, command=shlex.join(a.command))
        fut = self._pool.submit(self._run, a)
        if wait:
            fut.result()
        return a

    def reject(self, action_id: str, actor: str, reason: str = "") -> Action:
        with self._lock:
            a = self.get(action_id)
            if a.status != ActionStatus.proposed:
                raise ActionError(f"This fix is {a.status.value}; only a waiting fix can be rejected.")
            a.status, a.finished_at = ActionStatus.rejected, utcnow()
            self.audit.record("fix_rejected", actor, action=a.id, name=a.name, reason=reason)
            return a

    def undo(self, action_id: str, actor: str, wait: bool = False) -> Action:
        with self._lock:
            a = self.get(action_id)
            if a.status != ActionStatus.done or not a.undo_command:
                raise ActionError("Only a finished upgrade with an undo step can be undone.")
            a.status = ActionStatus.undoing
            self.audit.record("undo_approved", actor, action=a.id, name=a.name, command=shlex.join(a.undo_command))
        fut: Future = self._pool.submit(self._undo, a, actor)
        if wait:
            fut.result()
        return a

    # ---- workers -------------------------------------------------------
    def _run(self, a: Action) -> None:
        a.status = ActionStatus.running
        self.on_change()
        src = self.sources.get(a.source)
        item = Item(**a.item)
        try:
            if a.fix == "upgrade" and src:
                now = src.current_version(item)
                if now is not None and now != a.from_version:
                    self._finish(a, ActionStatus.skipped, f"Already changed: it's now {now}. Nothing was run.")
                    return
            r = self.runner.run(a.command, timeout=self.timeout, env=ENV)
            a.output = (r.out + ("\n" + r.err if r.err else ""))[-4000:]
            if not r.ok:
                self._finish(a, ActionStatus.failed, failure_hint(a.command, a.output, r.code))
                return
            if a.fix == "upgrade" and src:
                after = src.current_version(item)
                msg = f"Upgraded to {after}." if after else "Upgrade finished."
                if after and after == a.from_version:
                    msg = f"The command finished but {a.name} is still {after}. See the output."
                self._finish(a, ActionStatus.done, msg)
            else:
                self._finish(a, ActionStatus.done, "Opened.")
        except Exception as e:  # never leave an action stuck in "running"
            self._finish(a, ActionStatus.failed, f"Unexpected error: {e}")

    def _undo(self, a: Action, actor: str) -> None:
        self.on_change()
        r = self.runner.run(a.undo_command or [], timeout=self.timeout, env=ENV)
        a.output = (r.out + ("\n" + r.err if r.err else ""))[-4000:]
        if r.ok:
            a.status, a.result = ActionStatus.undone, f"Back on {a.from_version}."
        else:
            a.status, a.result = ActionStatus.undo_failed, failure_hint(a.undo_command or [], a.output, r.code)
        a.finished_at = utcnow()
        self.audit.record("undo_" + ("done" if r.ok else "failed"), actor, action=a.id, name=a.name, result=a.result)
        self.on_change()

    def _finish(self, a: Action, status: ActionStatus, result: str) -> None:
        a.status, a.result, a.finished_at = status, result, utcnow()
        self.audit.record("fix_" + status.value, a.approved_by or "unknown", action=a.id, name=a.name, result=result)
        self.on_change()

    # ---- persistence ---------------------------------------------------
    def load(self, raw: list[dict]) -> None:
        for d in raw:
            a = Action(**d)
            if a.status in (ActionStatus.queued, ActionStatus.running, ActionStatus.undoing):
                a.status, a.result = ActionStatus.failed, "Interrupted: the app was closed while this was running."
            self.actions[a.id] = a

    def dump(self) -> list[dict]:
        return [a.model_dump(mode="json") for a in self.actions.values()]
