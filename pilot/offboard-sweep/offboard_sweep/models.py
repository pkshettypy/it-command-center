from __future__ import annotations

from datetime import date, datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Person(BaseModel):
    """One row of the HR roster, the source of truth for who works here."""

    email: str
    name: str = ""
    status: str = "active"  # active | left
    end_date: Optional[date] = None
    department: str = ""
    manager_email: str = ""
    github_login: str = ""
    slack_email: str = ""  # only if different from email

    @property
    def has_left(self) -> bool:
        if self.status.lower() == "left":
            return self.end_date is None or self.end_date <= date.today()
        return False


class Account(BaseModel):
    """An account in one connected system (Google Workspace, Slack, GitHub...)."""

    system: str
    account_id: str
    email: str = ""
    login: str = ""
    display_name: str = ""
    active: bool = True
    is_admin: bool = False
    is_bot: bool = False
    last_active: Optional[datetime] = None
    paid_seat: bool = True
    raw: dict[str, Any] = Field(default_factory=dict, exclude=True)


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


SEVERITY_ORDER = {s: i for i, s in enumerate(["critical", "high", "medium", "low", "info"])}


class Finding(BaseModel):
    id: str
    rule: str  # leaver_active | unknown_account | inactive_seat | leaving_soon
    severity: Severity
    system: str
    account_id: str
    account_label: str
    person_email: str = ""
    title: str
    detail: str
    monthly_cost: float = 0.0
    suggested_action: Optional[str] = None  # an action type, or None for "review by a human"


class ActionStatus(str, Enum):
    proposed = "proposed"
    executed = "executed"
    failed = "failed"
    undone = "undone"
    rejected = "rejected"


class Action(BaseModel):
    id: str
    finding_id: str
    system: str
    account_id: str
    account_label: str
    type: str  # suspend_account | remove_from_org
    preview: str
    undo_hint: str
    status: ActionStatus = ActionStatus.proposed
    created_at: datetime = Field(default_factory=utcnow)
    executed_at: Optional[datetime] = None
    approved_by: str = ""
    result: str = ""
    undo_data: dict[str, Any] = Field(default_factory=dict)
