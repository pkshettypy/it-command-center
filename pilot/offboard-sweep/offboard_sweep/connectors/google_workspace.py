"""Google Workspace via the Admin SDK Directory API.

Setup: a service account with domain-wide delegation for the scope
https://www.googleapis.com/auth/admin.directory.user, impersonating an admin.
Env vars: GOOGLE_SERVICE_ACCOUNT_FILE, GOOGLE_ADMIN_EMAIL.
Use the read-only scope (…/admin.directory.user.readonly) to run scans
without the ability to act.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

import httpx

from ..models import Account
from .base import Connector, ConnectorError

API = "https://admin.googleapis.com/admin/directory/v1"
SCOPE_RW = "https://www.googleapis.com/auth/admin.directory.user"


class GoogleWorkspaceConnector(Connector):
    name = "google_workspace"
    actions = {
        "suspend_account": (
            "Suspend the Google account. Sign-in, Gmail and Drive access stop; no data is deleted.",
            "Undo un-suspends the account.",
        )
    }

    def __init__(self, service_account_file: str, admin_email: str, seat_cost: float = 14.0,
                 client: httpx.Client | None = None):
        from google.oauth2 import service_account  # imported lazily so demo mode needs no Google setup

        self.creds = service_account.Credentials.from_service_account_file(
            service_account_file, scopes=[SCOPE_RW], subject=admin_email
        )
        self.seat_cost = seat_cost
        self.http = client or httpx.Client(timeout=30)

    def _headers(self) -> dict[str, str]:
        from google.auth.transport.requests import Request

        if not self.creds.valid:
            self.creds.refresh(Request())
        return {"Authorization": f"Bearer {self.creds.token}"}

    def list_accounts(self) -> list[Account]:
        accounts: list[Account] = []
        params: dict[str, Any] = {"customer": "my_customer", "maxResults": 500, "projection": "basic"}
        while True:
            r = self.http.get(f"{API}/users", params=params, headers=self._headers())
            if r.status_code != 200:
                raise ConnectorError(f"Google list users failed: {r.status_code} {r.text[:200]}")
            data = r.json()
            for u in data.get("users", []):
                last = u.get("lastLoginTime")
                last_dt = datetime.fromisoformat(last.replace("Z", "+00:00")) if last else None
                if last_dt and last_dt.year < 1980:  # Google returns 1970 for "never"
                    last_dt = None
                accounts.append(
                    Account(
                        system=self.name,
                        account_id=u["id"],
                        email=u.get("primaryEmail", "").lower(),
                        display_name=u.get("name", {}).get("fullName", ""),
                        active=not u.get("suspended", False) and not u.get("archived", False),
                        is_admin=bool(u.get("isAdmin")),
                        last_active=last_dt,
                        raw=u,
                    )
                )
            token = data.get("nextPageToken")
            if not token:
                return accounts
            params["pageToken"] = token

    def _set_suspended(self, user_id: str, suspended: bool) -> None:
        r = self.http.put(f"{API}/users/{user_id}", json={"suspended": suspended}, headers=self._headers())
        if r.status_code != 200:
            raise ConnectorError(f"Google update failed: {r.status_code} {r.text[:200]}")

    def execute(self, action_type: str, account: Account) -> dict[str, Any]:
        if action_type != "suspend_account":
            return super().execute(action_type, account)
        self._set_suspended(account.account_id, True)
        return {"user_id": account.account_id}

    def undo(self, action_type: str, account_id: str, undo_data: dict[str, Any]) -> None:
        self._set_suspended(undo_data.get("user_id", account_id), False)
