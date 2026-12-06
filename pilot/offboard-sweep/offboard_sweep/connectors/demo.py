"""In-memory demo systems so the pilot runs with zero setup.

The demo company "Acme Labs" has 12 people in HR, two of whom have left but
still have accounts, one contractor nobody added to HR, a couple of seats that
haven't been used in months, and an admin who left. Actions really change the
demo state, so suspend and undo can be tried end to end.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Any

from ..models import Account, Person
from .base import Connector, ConnectorError

DOMAIN = "acmelabs.dev"


def _ago(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=days)


def demo_roster() -> list[Person]:
    today = date.today()
    rows = [
        ("asha", "Asha Rao", "active", None, "Engineering", "asha-r"),
        ("ben", "Ben Okafor", "active", None, "Engineering", "benok"),
        ("chen", "Chen Wei", "active", None, "Design", ""),
        ("divya", "Divya Nair", "left", today - timedelta(days=34), "Engineering", "divyan"),
        ("eli", "Eli Martin", "active", None, "Sales", ""),
        ("farah", "Farah Khan", "active", None, "Finance", ""),
        ("gopal", "Gopal Iyer", "left", today - timedelta(days=9), "IT", "gopal-it"),
        ("hana", "Hana Sato", "active", None, "Engineering", "hanas"),
        ("ivan", "Ivan Petrov", "active", None, "Support", ""),
        ("jaya", "Jaya Menon", "left", today + timedelta(days=4), "Marketing", ""),
        ("kiran", "Kiran Shetty", "active", None, "Engineering", "kshetty"),
        ("leo", "Leo Costa", "left", today - timedelta(days=120), "Sales", ""),
    ]
    return [
        Person(email=f"{u}@{DOMAIN}", name=n, status=s, end_date=d, department=dept,
               manager_email=f"asha@{DOMAIN}", github_login=gh)
        for u, n, s, d, dept, gh in rows
    ]


class DemoConnector(Connector):
    def __init__(self, name: str, accounts: list[Account], actions: dict[str, tuple[str, str]], seat_cost: float):
        self.name = name
        self._accounts = {a.account_id: a for a in accounts}
        self.actions = actions
        self.seat_cost = seat_cost

    def list_accounts(self) -> list[Account]:
        return [a.model_copy() for a in self._accounts.values()]

    def execute(self, action_type: str, account: Account) -> dict[str, Any]:
        if action_type not in self.actions:
            raise ConnectorError(f"{self.name} does not support {action_type}")
        acct = self._accounts.get(account.account_id)
        if acct is None:
            raise ConnectorError("account not found")
        was_admin = acct.is_admin
        acct.active = False
        return {"account_id": acct.account_id, "was_admin": was_admin}

    def undo(self, action_type: str, account_id: str, undo_data: dict[str, Any]) -> None:
        acct = self._accounts.get(account_id)
        if acct is None:
            raise ConnectorError("account not found")
        acct.active = True


def demo_connectors() -> list[Connector]:
    g = lambda u, days, admin=False, active=True: Account(  # noqa: E731
        system="google_workspace", account_id=f"g-{u}", email=f"{u}@{DOMAIN}",
        display_name=u.title(), last_active=_ago(days) if days is not None else None,
        is_admin=admin, active=active)
    google = DemoConnector(
        "google_workspace",
        [
            g("asha", 0, admin=True), g("ben", 1), g("chen", 2), g("divya", 35),
            g("eli", 71), g("farah", 3), g("gopal", 10, admin=True), g("hana", 0),
            g("ivan", 96), g("jaya", 1), g("kiran", 0), g("leo", 121, active=False),
            g("contractor.raj", 6), g("events", 200),
        ],
        {"suspend_account": ("Suspend the Google account. Sign-in, Gmail and Drive access stop; no data is deleted.",
                             "Undo un-suspends the account.")},
        seat_cost=14.0,
    )
    s = lambda u, bot=False, active=True: Account(  # noqa: E731
        system="slack", account_id=f"U-{u.upper()}", email="" if bot else f"{u}@{DOMAIN}",
        login=u, display_name=u.title(), is_bot=bot, active=active, paid_seat=not bot)
    slack = DemoConnector(
        "slack",
        [s("asha"), s("ben"), s("chen"), s("divya"), s("eli"), s("farah"), s("gopal"),
         s("hana"), s("ivan"), s("jaya"), s("kiran"), s("leo"), s("contractor.raj"), s("deploybot", bot=True)],
        {"suspend_account": ("Deactivate the Slack user. They are signed out everywhere; messages stay.",
                             "Undo reactivates the user.")},
        seat_cost=8.75,
    )
    h = lambda login, admin=False: Account(  # noqa: E731
        system="github", account_id=login, login=login, display_name=login, is_admin=admin)
    github = DemoConnector(
        "github",
        [h("asha-r", admin=True), h("benok"), h("divyan"), h("gopal-it", admin=True), h("hanas"),
         h("kshetty"), h("old-intern-22")],
        {"remove_from_org": ("Remove the user from the GitHub organization. Their personal account and the org's repos are untouched.",
                             "Undo re-invites them with the same org role.")},
        seat_cost=4.0,
    )
    return [google, slack, github]
