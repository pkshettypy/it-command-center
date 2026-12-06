"""Load the HR roster from a CSV export.

Expected columns (header names are case-insensitive):
  email, name, status (active|left), end_date (YYYY-MM-DD), department,
  manager_email, github_login, slack_email
Only `email` is required.
"""
from __future__ import annotations

import csv
from datetime import date
from pathlib import Path

from .models import Person


def _parse_date(value: str):
    value = (value or "").strip()
    if not value:
        return None
    return date.fromisoformat(value)


def load_roster(path: str | Path) -> list[Person]:
    people: list[Person] = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
            email = row.get("email", "").lower()
            if not email:
                continue
            people.append(
                Person(
                    email=email,
                    name=row.get("name", ""),
                    status=(row.get("status") or "active").lower(),
                    end_date=_parse_date(row.get("end_date", "")),
                    department=row.get("department", ""),
                    manager_email=row.get("manager_email", "").lower(),
                    github_login=row.get("github_login", "").lower(),
                    slack_email=row.get("slack_email", "").lower(),
                )
            )
    return people
