"""Turn the HR roster plus connected-system accounts into findings.

Rules are plain code, not AI, so results are repeatable and explainable.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from .connectors.base import Connector
from .models import SEVERITY_ORDER, Account, Finding, Person, Severity


@dataclass
class Settings:
    inactive_days: int = 60
    leaving_soon_days: int = 14
    protected_emails: set[str] = field(default_factory=set)  # never suggest actions for these (break-glass admins etc.)


SYSTEM_NAMES = {"google_workspace": "Google Workspace", "slack": "Slack", "github": "GitHub"}


def _fid(*parts: str) -> str:
    return "f_" + hashlib.sha256("|".join(parts).encode()).hexdigest()[:10]


def _label(a: Account) -> str:
    return a.email or a.login or a.display_name or a.account_id


class Matcher:
    def __init__(self, roster: list[Person]):
        self.by_email = {p.email: p for p in roster}
        for p in roster:
            if p.slack_email:
                self.by_email.setdefault(p.slack_email, p)
        self.by_github = {p.github_login: p for p in roster if p.github_login}

    def person_for(self, a: Account) -> Person | None:
        if a.system == "github":
            return self.by_github.get(a.login.lower())
        return self.by_email.get(a.email.lower()) if a.email else None


def scan(roster: list[Person], connectors: list[Connector], settings: Settings | None = None,
         today: date | None = None) -> tuple[list[Finding], dict[str, list[Account]]]:
    settings = settings or Settings()
    today = today or date.today()
    now = datetime.now(timezone.utc)
    matcher = Matcher(roster)
    findings: list[Finding] = []
    inventory: dict[str, list[Account]] = {}

    for conn in connectors:
        accounts = conn.list_accounts()
        inventory[conn.name] = accounts
        fix = next(iter(conn.actions), None)
        sysname = SYSTEM_NAMES.get(conn.name, conn.name)
        for a in accounts:
            if not a.active or a.is_bot:
                continue
            person = matcher.person_for(a)
            label = _label(a)
            protected = (person and person.email in settings.protected_emails) or a.email in settings.protected_emails
            idle_days = (now - a.last_active).days if a.last_active else None

            if person and person.has_left:
                days_gone = (today - person.end_date).days if person.end_date else None
                gone = f"{days_gone} days ago" if days_gone is not None else "on an unknown date"
                sev = Severity.critical if a.is_admin else Severity.high
                detail = f"{person.name or person.email} left {gone} but their {sysname} account is still active"
                if a.is_admin:
                    detail += " and has admin rights"
                if idle_days is not None and days_gone is not None and idle_days < days_gone:
                    detail += f". It was used {idle_days} days ago, after they left"
                    sev = Severity.critical
                findings.append(Finding(
                    id=_fid("leaver_active", conn.name, a.account_id), rule="leaver_active", severity=sev,
                    system=conn.name, account_id=a.account_id, account_label=label, person_email=person.email,
                    title="Ex-employee still has access", detail=detail + ".",
                    monthly_cost=conn.seat_cost if a.paid_seat else 0.0,
                    suggested_action=None if protected else fix,
                ))
            elif person and person.status == "left" and person.end_date and \
                    0 < (person.end_date - today).days <= settings.leaving_soon_days:
                findings.append(Finding(
                    id=_fid("leaving_soon", conn.name, a.account_id), rule="leaving_soon", severity=Severity.info,
                    system=conn.name, account_id=a.account_id, account_label=label, person_email=person.email,
                    title="Leaving soon",
                    detail=f"{person.name or person.email} leaves on {person.end_date.isoformat()}. "
                           f"Plan to remove this {sysname} access that day.",
                ))
            elif person is None:
                idle = f" It has not been used for {idle_days} days." if idle_days and idle_days >= settings.inactive_days else ""
                findings.append(Finding(
                    id=_fid("unknown_account", conn.name, a.account_id), rule="unknown_account", severity=Severity.medium,
                    system=conn.name, account_id=a.account_id, account_label=label,
                    title="Account not linked to anyone in HR",
                    detail=f"No one in the HR roster matches this {sysname} account. It may be a contractor, "
                           f"a shared mailbox or a leftover account.{idle}",
                    monthly_cost=conn.seat_cost if (idle and a.paid_seat) else 0.0,
                ))
            elif idle_days is not None and idle_days >= settings.inactive_days and a.paid_seat:
                findings.append(Finding(
                    id=_fid("inactive_seat", conn.name, a.account_id), rule="inactive_seat", severity=Severity.low,
                    system=conn.name, account_id=a.account_id, account_label=label, person_email=person.email,
                    title="Paid seat not used",
                    detail=f"{person.name or person.email} still works here but hasn't used {sysname} "
                           f"for {idle_days} days. Check whether they need this seat.",
                    monthly_cost=conn.seat_cost,
                ))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity.value], -f.monthly_cost, f.system))
    return findings, inventory


def summarize(findings: list[Finding], inventory: dict[str, list[Account]]) -> dict:
    leavers = {f.person_email for f in findings if f.rule == "leaver_active"}
    return {
        "systems": len(inventory),
        "accounts": sum(len(v) for v in inventory.values()),
        "findings": len(findings),
        "leavers_with_access": len(leavers),
        "leaver_accounts": sum(1 for f in findings if f.rule == "leaver_active"),
        "unknown_accounts": sum(1 for f in findings if f.rule == "unknown_account"),
        "inactive_seats": sum(1 for f in findings if f.rule == "inactive_seat"),
        "critical": sum(1 for f in findings if f.severity == Severity.critical),
        "monthly_waste": round(sum(f.monthly_cost for f in findings), 2),
        "fixable": sum(1 for f in findings if f.suggested_action),
    }
