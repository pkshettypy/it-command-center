"""Prepare, approve, run and undo fixes.

Rules: nothing runs without a person's approval; one change at a time; right before an
upgrade we re-read the installed version and do nothing if it already changed; every
step is written to the audit log."""
from __future__ import annotations

import re

import shlex
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Callable

from .audit import AuditLog
from .models import Action, ActionStatus, Finding, Item, utcnow
from .runner import Runner
from . import platforms
from .sources.apt import for_terminal
from .sources.base import Source, SourceError
from .versions import is_newer

ENV = {"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ENV_HINTS": "1", "HOMEBREW_NO_ANALYTICS": "1"}
OPEN = {ActionStatus.proposed, ActionStatus.queued, ActionStatus.running, ActionStatus.undoing}


class ActionError(Exception):
    pass


def failure_hint(cmd: list[str], out: str, code: int) -> tuple[str, str | None]:
    """(what went wrong in plain words, a command the person can run in Terminal, if that helps)."""
    low = out.lower()
    windows = platforms.current() == "windows"
    if cmd[:2] == ["sudo", "-n"]:
        terminal = for_terminal(cmd)          # what a person types: plain sudo, no -n
        if "password is required" in low or "a terminal is required" in low or "sudo:" in low:
            return ("Needs your password, and Device Check never asks for it. "
                    "Use “Run in Terminal” and type your password there.", terminal)
    else:
        terminal = platforms.shell_join(cmd)
    owner = re.search(r'sudo chown -R (\d+:\d+) "([^"\n]+)"', out)
    if owner and "root-owned files" in low:
        # npm's own advice: files an old "sudo npm" left behind. Hand them back, then try again
        # as the person, rather than running npm itself with sudo, which makes more of them.
        uid, folder = owner.groups()
        return ("Some files in your npm folder belong to the administrator (root), left behind by an earlier "
                "“sudo npm”. “Run in Terminal” gives them back to you, then runs this again without sudo.",
                f"sudo chown -R {uid} {platforms.shell_join([folder])} && {terminal}")
    if "eacces" in low or "permission denied" in low or "operation not permitted" in low or "access is denied" in low:
        if windows:
            return ("Needs administrator rights. “Run in Terminal” opens an administrator PowerShell "
                    "(Windows asks for permission first).", terminal)
        return ("Needs admin rights: this folder belongs to the system, and Device Check never asks for "
                "your password. Use “Run in Terminal” and type your password there.",
                terminal if terminal.startswith("sudo ") else f"sudo {terminal}")
    if windows and ("0x8a150056" in low or "cancelled" in low or "canceled" in low or "1223" in low):
        return "Windows' permission prompt was cancelled, so nothing changed.", None
    if "externally-managed-environment" in low:
        return ("This Python is managed by Homebrew or macOS and refuses pip changes. "
                "Use a virtual environment or pipx for this package.", None)
    if "sudo" in low and ("password" in low or "terminal" in low):
        return "Needs your password. Use “Run in Terminal” and type it there.", terminal
    if "-1743" in low or "not allowed to send apple events" in low:
        return ("macOS blocked the request to Finder. Allow it in System Settings > Privacy & Security > "
                "Automation, then try again.", None)
    if code == 124:
        return "Took too long and was stopped. Use “Run in Terminal” to watch it run.", terminal
    return f"Failed (exit code {code}). See the output below.", None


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
    def propose(self, item_id: str, item: Item, actor: str, fix: str = "upgrade",
                finding: Finding | None = None) -> Action:
        with self._lock:
            current = self.latest_for(item_id)
            if current and current.status in OPEN:
                return current
            src = self.sources.get(item.source)
            if not src:
                raise ActionError("Nothing can be done for this one from here.")
            try:
                if fix == "uninstall":
                    cmd, undo, preview, undo_hint = src.uninstall_for(item)
                    src.check_uninstall(item)          # slower checks, e.g. what else apt would remove
                    kind, to = "uninstall", None
                else:
                    if not finding or not finding.fix:
                        raise ActionError((finding.fix_note if finding else "") or "No automatic fix for this one.")
                    plan = src.fix_for(item)
                    if not plan:
                        raise ActionError("No automatic fix for this one.")
                    kind, cmd, undo, preview, undo_hint = plan
                    to = item.latest
            except SourceError as e:
                raise ActionError(str(e)) from e
            a = Action(finding_id=item_id, source=item.source, kind=item.kind, name=item.name, fix=kind,
                       from_version=item.installed, to_version=to, command=cmd, undo_command=undo,
                       preview=preview, undo_hint=undo_hint, proposed_by=actor, item=item.model_dump())
            self.actions[a.id] = a
            self.audit.record("fix_prepared", actor, action=a.id, fix=a.fix, name=a.name, source=a.source,
                              change=f"{a.from_version} -> {a.to_version or 'removed'}", command=shlex.join(cmd))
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
                raise ActionError("Only a finished change with an undo step can be undone.")
            a.status = ActionStatus.undoing
            self.audit.record("undo_approved", actor, action=a.id, name=a.name, command=shlex.join(a.undo_command))
        fut: Future = self._pool.submit(self._undo, a, actor)
        if wait:
            fut.result()
        return a

    def open_terminal(self, action_id: str, actor: str) -> Action:
        a = self.get(action_id)
        if not a.terminal_command:
            raise ActionError("There's no Terminal command for this one.")
        ok = platforms.open_terminal(self.runner, a.terminal_command)
        self.audit.record("opened_in_terminal", actor, action=a.id, name=a.name, command=a.terminal_command)
        if not ok:
            raise ActionError("Couldn't open Terminal. Copy the command instead: " + a.terminal_command)
        return a

    # ---- workers -------------------------------------------------------
    def _run(self, a: Action) -> None:
        a.status = ActionStatus.running
        self.on_change()
        src = self.sources.get(a.source)
        item = Item(**a.item)
        try:
            if a.fix in ("upgrade", "uninstall") and src:
                now = src.current_version(item)
                if now is None and (a.fix == "uninstall" or a.kind != "app"):
                    self._finish(a, ActionStatus.skipped,
                                 "Already removed. Nothing was run." if a.fix == "uninstall" else
                                 "Not installed any more. Nothing was run.")
                    return
                if a.fix == "upgrade" and now is not None and now != a.from_version and \
                        (now == a.to_version or is_newer(a.to_version, now)):
                    # Usually upgraded as a dependency of something upgraded just before.
                    self._finish(a, ActionStatus.done, f"Already on {now}: it was upgraded along with another package.")
                    return
                if now is not None and now != a.from_version:
                    self._finish(a, ActionStatus.skipped, f"Changed since the scan: it's now {now}. Nothing was run.")
                    return
            r = self.runner.run(a.command, timeout=self.timeout, env=ENV)
            a.output = (r.out + ("\n" + r.err if r.err else ""))[-4000:]
            if not r.ok:
                msg, a.terminal_command = failure_hint(a.command, a.output, r.code)
                self._finish(a, ActionStatus.failed, msg)
                return
            if a.fix == "uninstall" and src:
                gone = src.is_removed(item)
                a.undo_command = a.undo_command or src.undo_after_uninstall(item, r.out)
                self._finish(a, ActionStatus.done if gone else ActionStatus.failed,
                             src.removed_message(item) if gone else
                             f"The command finished but {a.name} is still there. See the output.")
            elif a.fix == "upgrade" and src:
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
            src = self.sources.get(a.source)
            a.status, a.result = ActionStatus.undone, \
                ("Back in place." if a.fix == "uninstall" and a.source == "apps" else
                 (src.undone_message(Item(**a.item)) if src else "Reinstalled.") if a.fix == "uninstall" else
                 f"Back on {a.from_version}.")
        else:
            a.status = ActionStatus.undo_failed
            a.result, a.terminal_command = failure_hint(a.undo_command or [], a.output, r.code)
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
            elif a.status == ActionStatus.failed and not a.terminal_command and a.output:
                # Failures saved by older versions: work out the Terminal step now.
                a.result, a.terminal_command = failure_hint(a.command, a.output, 1)
            self.actions[a.id] = a

    def dump(self) -> list[dict]:
        return [a.model_dump(mode="json") for a in self.actions.values()]
