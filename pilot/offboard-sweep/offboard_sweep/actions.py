"""Propose, approve, run and undo fixes.

Safety rules in the pilot:
- A human approves every action. Nothing runs automatically.
- Only reversible action types exist (suspend, remove from org). No deletes.
- Before running, the account is re-read to make sure it is still active and
  still the same account the finding was about.
- Protected accounts never get actions.
- A rate limit caps how many actions can run per hour.
- Every step is written to the tamper-evident audit log.
"""
from __future__ import annotations

import secrets
import threading
from collections import deque
from datetime import timedelta

from .audit import AuditLog
from .connectors.base import Connector, ConnectorError
from .models import Action, ActionStatus, Finding, utcnow


class ActionError(RuntimeError):
    pass


class ActionRunner:
    def __init__(self, connectors: list[Connector], audit: AuditLog, max_per_hour: int = 25):
        self.connectors = {c.name: c for c in connectors}
        self.audit = audit
        self.max_per_hour = max_per_hour
        self._recent: deque = deque()
        self._lock = threading.Lock()

    def propose(self, finding: Finding, actor: str) -> Action:
        if not finding.suggested_action:
            raise ActionError("This finding needs a human decision; there is no safe automatic fix for it.")
        conn = self.connectors.get(finding.system)
        if conn is None or not conn.can(finding.suggested_action):
            raise ActionError(f"{finding.system} can't do {finding.suggested_action} with the current setup.")
        what, undo = conn.actions[finding.suggested_action]
        action = Action(
            id="a_" + secrets.token_hex(5), finding_id=finding.id, system=finding.system,
            account_id=finding.account_id, account_label=finding.account_label,
            type=finding.suggested_action, preview=f"{finding.account_label}: {what}", undo_hint=undo,
        )
        self.audit.record("action_proposed", actor, action_id=action.id, finding_id=finding.id,
                          system=action.system, account=action.account_label, type=action.type)
        return action

    def _rate_ok(self) -> bool:
        cutoff = utcnow() - timedelta(hours=1)
        while self._recent and self._recent[0] < cutoff:
            self._recent.popleft()
        return len(self._recent) < self.max_per_hour

    def run(self, action: Action, approver: str) -> Action:
        if not approver.strip():
            raise ActionError("An approver name is required.")
        if action.status != ActionStatus.proposed:
            raise ActionError(f"Action is {action.status.value}, not proposed.")
        with self._lock:
            if not self._rate_ok():
                raise ActionError(f"Rate limit: at most {self.max_per_hour} actions per hour.")
            conn = self.connectors[action.system]
            current = next((a for a in conn.list_accounts() if a.account_id == action.account_id), None)
            if current is None or not current.active:
                action.status = ActionStatus.failed
                action.result = "Account no longer active or not found; nothing was changed."
                self.audit.record("action_skipped", approver, action_id=action.id, reason=action.result)
                return action
            self.audit.record("action_approved", approver, action_id=action.id, account=action.account_label,
                              type=action.type, system=action.system)
            try:
                action.undo_data = conn.execute(action.type, current) or {}
            except ConnectorError as e:
                action.status = ActionStatus.failed
                action.result = str(e)
                self.audit.record("action_failed", approver, action_id=action.id, error=str(e))
                return action
            self._recent.append(utcnow())
            action.status = ActionStatus.executed
            action.executed_at = utcnow()
            action.approved_by = approver
            action.result = "Done."
            self.audit.record("action_executed", approver, action_id=action.id, account=action.account_label,
                              type=action.type, system=action.system)
            return action

    def reject(self, action: Action, actor: str, reason: str = "") -> Action:
        if action.status != ActionStatus.proposed:
            raise ActionError("Only proposed actions can be rejected.")
        action.status = ActionStatus.rejected
        action.result = reason or "Rejected."
        self.audit.record("action_rejected", actor, action_id=action.id, reason=action.result)
        return action

    def undo(self, action: Action, actor: str) -> Action:
        if action.status != ActionStatus.executed:
            raise ActionError("Only executed actions can be undone.")
        conn = self.connectors[action.system]
        try:
            conn.undo(action.type, action.account_id, action.undo_data)
        except ConnectorError as e:
            self.audit.record("undo_failed", actor, action_id=action.id, error=str(e))
            raise ActionError(str(e)) from e
        action.status = ActionStatus.undone
        action.result = f"Undone by {actor}."
        self.audit.record("action_undone", actor, action_id=action.id, account=action.account_label)
        return action
