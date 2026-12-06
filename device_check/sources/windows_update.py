"""Windows Update: pending system and security updates, read through Windows' own update API.
Installing is left to Settings > Windows Update, which handles restarts properly."""
from __future__ import annotations

import json
import platform

from ..models import Item
from ..runner import Runner
from .base import Source, SourceError

SETTINGS = "ms-settings:windowsupdate"
SEARCH = (
    "$ErrorActionPreference='Stop';"
    "$r=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search(\"IsInstalled=0 and IsHidden=0 and Type='Software'\");"
    "$o=foreach($u in $r.Updates){[pscustomobject]@{title=$u.Title;kb=($u.KBArticleIDs -join ',');"
    "severity=[string]$u.MsrcSeverity;categories=(($u.Categories|ForEach-Object{$_.Name}) -join ',')}};"
    "ConvertTo-Json -InputObject @($o) -Compress"
)


class WindowsUpdateSource(Source):
    name = "windows_update"
    label = "Windows Update"

    def available(self) -> bool:
        return self.runner.which("powershell") is not None

    def collect(self) -> list[Item]:
        r = self.runner.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", SEARCH], timeout=300)
        if not r.ok:
            raise SourceError((r.err.strip().splitlines() or ["Windows Update search failed"])[0])
        found = json.loads(r.out or "[]")
        if isinstance(found, dict):
            found = [found]
        # Windows itself, so the dashboard shows it (and that it's up to date) like macOS
        version = platform.version() or "unknown"
        items = [Item(source=self.name, kind="system", name="Windows", installed=version, latest=version,
                      managed_by="Microsoft")]
        for u in found:
            kb = f"KB{u['kb']}" if u.get("kb") else ""
            definitions = "Definition" in (u.get("categories") or "")
            items.append(Item(
                source=self.name, kind="system", name=u.get("title") or kb or "Windows update",
                installed="update ready", latest=kb or "available", managed_by="Microsoft",
                meta={"kb": kb, "severity": u.get("severity") or "", "categories": u.get("categories") or "",
                      "recommended": not definitions},
            ))
        return items

    def fix_for(self, item: Item):
        return ("open", ["explorer.exe", SETTINGS], None,
                f"Open Settings > Windows Update so you can install {item.name}. It may need a restart.",
                "Nothing changes until you press Install in Settings.")
