"""Settings come from environment variables (or a .env file you `source`).
With no roster and no connectors configured, the app runs in demo mode."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .connectors.base import Connector
from .engine import Settings
from .models import Person


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


@dataclass
class Config:
    demo: bool
    data_dir: Path
    settings: Settings
    roster: list[Person] = field(default_factory=list)
    connectors: list[Connector] = field(default_factory=list)
    max_actions_per_hour: int = 25


def load_config() -> Config:
    data_dir = Path(_env("OFFBOARD_SWEEP_DATA_DIR", "./data"))
    settings = Settings(
        inactive_days=int(_env("OFFBOARD_SWEEP_INACTIVE_DAYS", "60")),
        protected_emails={e.strip().lower() for e in _env("OFFBOARD_SWEEP_PROTECTED_EMAILS").split(",") if e.strip()},
    )
    roster_path = _env("OFFBOARD_SWEEP_ROSTER")
    demo = _env("OFFBOARD_SWEEP_DEMO") == "1" or not roster_path
    max_per_hour = int(_env("OFFBOARD_SWEEP_MAX_ACTIONS_PER_HOUR", "25"))

    if demo:
        from .connectors.demo import demo_connectors, demo_roster
        return Config(True, data_dir / "demo", settings, demo_roster(), demo_connectors(), max_per_hour)

    from .roster import load_roster
    connectors: list[Connector] = []
    if _env("GOOGLE_SERVICE_ACCOUNT_FILE") and _env("GOOGLE_ADMIN_EMAIL"):
        from .connectors.google_workspace import GoogleWorkspaceConnector
        connectors.append(GoogleWorkspaceConnector(_env("GOOGLE_SERVICE_ACCOUNT_FILE"), _env("GOOGLE_ADMIN_EMAIL"),
                                                   seat_cost=float(_env("GOOGLE_SEAT_COST", "14"))))
    if _env("SLACK_BOT_TOKEN"):
        from .connectors.slack import SlackConnector
        connectors.append(SlackConnector(_env("SLACK_BOT_TOKEN"), _env("SLACK_SCIM_TOKEN"),
                                         seat_cost=float(_env("SLACK_SEAT_COST", "8.75"))))
    if _env("GITHUB_TOKEN") and _env("GITHUB_ORG"):
        from .connectors.github import GitHubConnector
        connectors.append(GitHubConnector(_env("GITHUB_TOKEN"), _env("GITHUB_ORG"),
                                          seat_cost=float(_env("GITHUB_SEAT_COST", "4"))))
    if not connectors:
        raise SystemExit("No systems configured. Set Google, Slack or GitHub variables (see README), "
                         "or unset OFFBOARD_SWEEP_ROSTER to run the demo.")
    return Config(False, data_dir, settings, load_roster(roster_path), connectors, max_per_hour)
