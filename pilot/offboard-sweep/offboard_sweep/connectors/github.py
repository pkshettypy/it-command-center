"""GitHub organization members.

Env vars: GITHUB_TOKEN (fine-grained token or app token with org Members
read/write), GITHUB_ORG. GitHub does not reliably expose member emails, so
people are matched by the `github_login` column in the HR roster.
"""
from __future__ import annotations

from typing import Any

import httpx

from ..models import Account
from .base import Connector, ConnectorError

API = "https://api.github.com"


class GitHubConnector(Connector):
    name = "github"
    actions = {
        "remove_from_org": (
            "Remove the user from the GitHub organization. Their personal account and the org's repos are untouched.",
            "Undo re-invites them with the same org role. They must accept the invite, and team memberships must be re-added by hand.",
        )
    }

    def __init__(self, token: str, org: str, seat_cost: float = 4.0, client: httpx.Client | None = None):
        self.org = org
        self.seat_cost = seat_cost
        self.http = client or httpx.Client(timeout=30)
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _get_all(self, path: str, params: dict | None = None) -> list[dict]:
        out, page = [], 1
        while True:
            r = self.http.get(f"{API}{path}", params={**(params or {}), "per_page": 100, "page": page},
                              headers=self.headers)
            if r.status_code != 200:
                raise ConnectorError(f"GitHub GET {path} failed: {r.status_code} {r.text[:200]}")
            batch = r.json()
            out.extend(batch)
            if len(batch) < 100:
                return out
            page += 1

    def list_accounts(self) -> list[Account]:
        admins = {m["login"].lower() for m in self._get_all(f"/orgs/{self.org}/members", {"role": "admin"})}
        accounts = []
        for m in self._get_all(f"/orgs/{self.org}/members"):
            login = m["login"].lower()
            accounts.append(
                Account(
                    system=self.name,
                    account_id=login,
                    login=login,
                    display_name=m["login"],
                    active=True,
                    is_admin=login in admins,
                    is_bot=m.get("type") == "Bot",
                    raw=m,
                )
            )
        return accounts

    def execute(self, action_type: str, account: Account) -> dict[str, Any]:
        if action_type != "remove_from_org":
            return super().execute(action_type, account)
        login = account.account_id
        role = "admin" if account.is_admin else "member"
        r = self.http.delete(f"{API}/orgs/{self.org}/memberships/{login}", headers=self.headers)
        if r.status_code != 204:
            raise ConnectorError(f"GitHub remove failed: {r.status_code} {r.text[:200]}")
        return {"login": login, "role": role}

    def undo(self, action_type: str, account_id: str, undo_data: dict[str, Any]) -> None:
        login = undo_data.get("login", account_id)
        r = self.http.put(f"{API}/orgs/{self.org}/memberships/{login}",
                          json={"role": undo_data.get("role", "member")}, headers=self.headers)
        if r.status_code != 200:
            raise ConnectorError(f"GitHub re-invite failed: {r.status_code} {r.text[:200]}")
