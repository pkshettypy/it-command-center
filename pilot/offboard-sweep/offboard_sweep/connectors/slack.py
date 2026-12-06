"""Slack.

Reading uses a bot token with users:read and users:read.email (SLACK_BOT_TOKEN).
Deactivating needs Slack's SCIM API, which is only on Business+ and Enterprise
Grid plans, with an admin user token that has the `admin` scope
(SLACK_SCIM_TOKEN). Without it, Slack findings are flagged for a human to fix.
Slack does not expose last-active time on standard plans, so Slack accounts
are only checked against the roster, not for inactivity.
"""
from __future__ import annotations

from typing import Any

import httpx

from ..models import Account
from .base import Connector, ConnectorError

WEB_API = "https://slack.com/api"
SCIM_API = "https://api.slack.com/scim/v1"


class SlackConnector(Connector):
    name = "slack"

    def __init__(self, bot_token: str, scim_token: str = "", seat_cost: float = 8.75,
                 client: httpx.Client | None = None):
        self.bot_token = bot_token
        self.scim_token = scim_token
        self.seat_cost = seat_cost
        self.http = client or httpx.Client(timeout=30)
        self.actions = (
            {
                "suspend_account": (
                    "Deactivate the Slack user through SCIM. They are signed out everywhere; messages stay.",
                    "Undo reactivates the user.",
                )
            }
            if scim_token
            else {}
        )

    def list_accounts(self) -> list[Account]:
        accounts: list[Account] = []
        cursor = ""
        while True:
            r = self.http.get(
                f"{WEB_API}/users.list",
                params={"limit": 200, "cursor": cursor},
                headers={"Authorization": f"Bearer {self.bot_token}"},
            )
            data = r.json()
            if not data.get("ok"):
                raise ConnectorError(f"Slack users.list failed: {data.get('error')}")
            for m in data.get("members", []):
                if m.get("id") == "USLACKBOT":
                    continue
                accounts.append(
                    Account(
                        system=self.name,
                        account_id=m["id"],
                        email=(m.get("profile", {}).get("email") or "").lower(),
                        login=m.get("name", ""),
                        display_name=m.get("real_name", ""),
                        active=not m.get("deleted", False),
                        is_admin=bool(m.get("is_admin") or m.get("is_owner")),
                        is_bot=bool(m.get("is_bot") or m.get("is_app_user")),
                        paid_seat=not m.get("is_bot", False),
                        raw=m,
                    )
                )
            cursor = data.get("response_metadata", {}).get("next_cursor", "")
            if not cursor:
                return accounts

    def _scim(self, method: str, user_id: str, body: dict | None = None) -> None:
        r = self.http.request(
            method,
            f"{SCIM_API}/Users/{user_id}",
            json=body,
            headers={"Authorization": f"Bearer {self.scim_token}"},
        )
        if r.status_code not in (200, 204):
            raise ConnectorError(f"Slack SCIM {method} failed: {r.status_code} {r.text[:200]}")

    def execute(self, action_type: str, account: Account) -> dict[str, Any]:
        if action_type != "suspend_account" or not self.scim_token:
            return super().execute(action_type, account)
        self._scim("DELETE", account.account_id)  # SCIM DELETE deactivates, it does not erase
        return {"user_id": account.account_id}

    def undo(self, action_type: str, account_id: str, undo_data: dict[str, Any]) -> None:
        self._scim("PATCH", undo_data.get("user_id", account_id),
                   {"schemas": ["urn:scim:schemas:core:1.0"], "active": True})
