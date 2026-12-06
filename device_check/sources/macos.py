"""macOS itself, and Apple's system updates (security responses, OS point releases)."""
from __future__ import annotations

import re

from ..models import Item
from ..runner import Runner
from ..versions import numbers
from .base import Source, SourceError

SETTINGS = "x-apple.systempreferences:com.apple.Software-Update-Settings.extension"


def parse_softwareupdate(text: str) -> list[dict]:
    """Parse `softwareupdate -l`. Each update is a '* Label:' line then a details line."""
    updates, cur = [], None
    for line in text.splitlines():
        m = re.match(r"^\s*\*\s*Label:\s*(.+)$", line)
        if m:
            cur = {"label": m.group(1).strip()}
            updates.append(cur)
            continue
        if cur is not None and "Title:" in line:
            for key, val in re.findall(r"(\w+):\s*([^,]+)", line):
                cur[key.lower()] = val.strip()
            cur = None
    return updates


class MacOSSource(Source):
    name = "macos"
    label = "macOS"

    def available(self) -> bool:
        return self.runner.which("softwareupdate") is not None

    def collect(self) -> list[Item]:
        v = self.runner.run(["sw_vers", "-productVersion"])
        os_version = v.out.strip() or "unknown"
        r = self.runner.run(["softwareupdate", "-l"], timeout=180)
        if r.code not in (0,):
            raise SourceError(r.err.strip() or "softwareupdate failed")
        updates = parse_softwareupdate(r.out + "\n" + r.err)
        major = numbers(os_version)[:1]
        os_updates = [u for u in updates if u.get("title", "").startswith("macOS")]
        # An update within this macOS version (15.8.2 -> 15.8.3) is the one to install now.
        # A new major version (15 -> 27) is optional and listed on its own.
        os_update = next((u for u in os_updates if numbers(u.get("version"))[:1] == major), None)
        items = [Item(source=self.name, kind="system", name="macOS", installed=os_version,
                      latest=os_update.get("version") if os_update else os_version,
                      managed_by="Apple",
                      meta={"label": os_update["label"], "restart": os_update.get("action") == "restart",
                            "recommended": os_update.get("recommended") == "YES"} if os_update else {})]
        for u in updates:
            if u is os_update:
                continue
            meta = {"label": u["label"], "restart": u.get("action") == "restart",
                    "recommended": u.get("recommended") == "YES"}
            if u in os_updates:   # a newer major version: optional, so never "recommended"
                ver = u.get("version", "")
                items.append(Item(source=self.name, kind="system", name=f"macOS {numbers(ver)[0] if numbers(ver) else ver}",
                                  installed=os_version, latest=ver, managed_by="Apple",
                                  meta={**meta, "recommended": False, "major_upgrade": True}))
            else:
                items.append(Item(source=self.name, kind="system", name=u.get("title", u["label"]),
                                  installed="update ready", latest=u.get("version", "new"), managed_by="Apple",
                                  meta=meta))
        return items

    def fix_for(self, item: Item):
        restart = " It needs your admin password and" + (" a restart." if item.meta.get("restart") else " may restart apps.")
        return ("open", ["open", SETTINGS], None,
                f"Open System Settings > Software Update so you can install {item.name} {item.latest}.{restart}",
                "Nothing changes until you press Update in System Settings.")
