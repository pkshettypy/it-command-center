"""Data shapes shared by sources, the engine, actions and the API."""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class Item(BaseModel):
    """One installed thing: a package, an app or the operating system."""
    source: str                    # homebrew | pip | npm | macos | apps
    name: str
    installed: str
    latest: str | None = None      # newest version known, None if unknown
    kind: str = ""                 # formula | cask | package | app | system
    managed_by: str = ""           # for apps: App Store, Homebrew, the app itself
    pinned: bool = False
    last_used: str | None = None   # apps: when it was last opened (ISO date), if macOS knows
    note: str = ""
    meta: dict[str, Any] = Field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.source}:{self.kind}:{self.name}"

    @property
    def outdated(self) -> bool:
        # "v1.28.1" and "1.28.1" are the same version (seen with npm packages)
        same = (self.latest or "").strip().lstrip("vV") == self.installed.strip().lstrip("vV")
        return bool(self.latest) and not same


class Finding(BaseModel):
    id: str
    source: str
    kind: str
    name: str
    installed: str
    latest: str | None
    severity: Severity
    change: str                    # major | minor | patch | system | unknown | none
    title: str
    detail: str
    vulns: list[str] = Field(default_factory=list)
    security: bool = False         # a published vulnerability, or the vendor marked it a security update
    exploited: list[str] = Field(default_factory=list)   # CVEs on CISA's known-exploited list
    eol: dict[str, Any] = Field(default_factory=dict)    # set when the release line no longer gets security fixes
    system: bool = False           # an operating-system update (macOS, Windows Update)
    batchable: bool = True         # can go in "Upgrade all low-risk" (False when each needs admin rights)
    fix: str | None = None         # upgrade | open | None (a person handles it)
    fix_note: str = ""

    @staticmethod
    def make_id(key: str) -> str:
        return hashlib.sha1(key.encode()).hexdigest()[:12]


class SettingCheck(BaseModel):
    """One security setting, e.g. disk encryption or the firewall, and whether it's on."""
    id: str                        # same id on every OS, e.g. disk_encryption
    title: str
    status: str                    # pass | fail | warn | unknown | ignored
    severity: Severity = Severity.medium   # how much it matters when it isn't right
    found: str                     # what we saw, in plain words
    why: str = ""                  # why it matters
    how: str = ""                  # how to fix it by hand
    open: str | None = None        # settings page to open (a URL or settings URI)
    terminal: str | None = None    # command for a terminal; the person types any password there
    audits: list[str] = Field(default_factory=list)   # audits that usually ask about it
    area: str = "settings"         # settings | packages | secrets | extensions
    path: str | None = None        # the file or folder it's about, if any
    open_argv: list[str] | None = None   # a command that opens the place to fix it (e.g. a browser's extensions page)


class ActionStatus(str, Enum):
    proposed = "proposed"
    queued = "queued"
    running = "running"
    done = "done"
    failed = "failed"
    skipped = "skipped"            # fresh check found it already changed
    rejected = "rejected"
    undoing = "undoing"
    undone = "undone"
    undo_failed = "undo_failed"


class Action(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:10])
    finding_id: str
    source: str
    kind: str
    name: str
    fix: str                       # upgrade | open | uninstall
    from_version: str
    to_version: str | None
    command: list[str]
    undo_command: list[str] | None = None
    preview: str
    undo_hint: str
    status: ActionStatus = ActionStatus.proposed
    proposed_by: str
    approved_by: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None
    result: str = ""
    output: str = ""
    terminal_command: str | None = None                  # set when it needs admin rights
    item: dict[str, Any] = Field(default_factory=dict)   # the item as scanned, for the fresh check
