"""Ubuntu / Debian system packages (apt).

Reading needs no admin rights. Changing packages does, so commands use `sudo -n`, which
never asks for a password: it works if sudo needs none, and otherwise fails straight away
and the page offers "Run in Terminal" (or the system's Software Updater).

The update list comes from apt's local cache, which Ubuntu refreshes on its own every day.
"""
from __future__ import annotations

import re
import shlex
from pathlib import Path

from ..models import Item
from ..runner import Runner
from .base import Source, SourceError, safe

C = {"LANG": "C", "LC_ALL": "C"}
SUDO_APT = ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get"]
UPGRADABLE = re.compile(r"^(?P<name>[^/\s]+)/(?P<origins>\S+)\s+(?P<new>\S+)\s+\S+\s+\[upgradable from: (?P<old>[^\]]+)\]")
# Removing these breaks the system or the desktop, whatever apt says.
NEVER_REMOVE = re.compile(r"^(apt|dpkg|sudo|systemd.*|libc6|bash|coreutils|login|passwd|snapd|ubuntu-(minimal|standard|desktop.*)"
                          r"|linux-(image|headers|modules|generic).*|grub.*|shim.*|network-manager|gdm3|gnome-shell|xorg|openssh-server)$")


def parse_upgradable(text: str) -> dict[str, dict]:
    out = {}
    for line in text.splitlines():
        m = UPGRADABLE.match(line.strip())
        if m:
            origins = m.group("origins").split(",")
            out[m.group("name")] = {"new": m.group("new"), "old": m.group("old").strip(),
                                    "security": any(o.endswith("-security") for o in origins)}
    return out


def parse_dpkg(text: str) -> dict[str, dict]:
    """dpkg-query lines: name, version, status, priority, essential (tab-separated)."""
    out = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 5 and parts[2].startswith("ii"):
            out[parts[0].split(":")[0]] = {"version": parts[1], "priority": parts[3], "essential": parts[4] == "yes"}
    return out


def parse_removals(text: str) -> list[str]:
    """Package names from `apt-get -s remove/autoremove` ("Remv name [version]")."""
    return [m.group(1).split(":")[0] for m in re.finditer(r"^Remv (\S+)", text, re.M)]


class AptSource(Source):
    name = "apt"
    label = "Ubuntu (apt)"
    batchable = False   # each change needs admin rights

    def __init__(self, runner: Runner, os_release: Path = Path("/etc/os-release")):
        super().__init__(runner)
        self.os_release = os_release

    def available(self) -> bool:
        return self.runner.which("apt-get") is not None and self.runner.which("dpkg-query") is not None

    def _ubuntu(self) -> Item | None:
        """Ubuntu itself, so the end-of-support check can see the release."""
        try:
            info = dict(line.split("=", 1) for line in self.os_release.read_text().splitlines() if "=" in line)
        except OSError:
            return None
        if info.get("ID", "").strip('"') != "ubuntu":
            return None
        version = info.get("VERSION_ID", "").strip('"')
        return Item(source=self.name, kind="system", name="Ubuntu", installed=version, latest=version,
                    managed_by="Canonical", meta={"essential": True}) if version else None

    def collect(self) -> list[Item]:
        q = self.runner.run(["dpkg-query", "-W", "-f",
                             "${Package}\\t${Version}\\t${db:Status-Abbrev}\\t${Priority}\\t${Essential}\\n"], env=C)
        if not q.ok:
            raise SourceError(q.err.strip() or "dpkg-query failed")
        installed = parse_dpkg(q.out)
        manual = {l.strip() for l in self.runner.run(["apt-mark", "showmanual"], env=C).out.splitlines() if l.strip()}
        up = self.runner.run(["apt", "list", "--upgradable"], timeout=120, env=C)
        upgradable = parse_upgradable(up.out)
        orphans = set(parse_removals(self.runner.run(["apt-get", "-s", "autoremove"], timeout=120, env=C).out))
        # Show what you chose to install, anything with an update, and leftovers.
        # The other ~2,000 packages are the base system and only matter when they need updating.
        names = (manual | set(upgradable) | orphans) & set(installed)
        ubuntu = self._ubuntu()
        items = [ubuntu] if ubuntu else []
        for n in sorted(names):
            info, new = installed[n], upgradable.get(n)
            items.append(Item(
                source=self.name, kind="package", name=n, installed=info["version"],
                latest=new["new"] if new else info["version"], managed_by="apt",
                meta={"manual": n in manual, "orphan": n in orphans, "security": bool(new and new["security"]),
                      # Ubuntu ships some apps only as snaps; apt "upgrades" them to a package that switches over
                      "to_snap": bool(new and "snap" in new["new"]),
                      "essential": info["essential"] or info["priority"] in ("required", "important")},
            ))
        return items

    def current_version(self, item: Item) -> str | None:
        r = self.runner.run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}|${Version}", safe(item.name)], env=C)
        if not r.ok or not r.out.startswith("ii"):
            return None
        return r.out.split("|", 1)[1].strip()

    def fix_for(self, item: Item):
        n = safe(item.name)
        what = f"Install the {'security ' if item.meta.get('security') else ''}update for {item.name} ({item.installed} → {item.latest}) with apt."
        if item.meta.get("to_snap"):
            what = (f"Let apt replace the {item.name} apt package with Ubuntu's transitional package, "
                    f"which switches you to the Snap version of {item.name}.")
        return ("upgrade", [*SUDO_APT, "install", "--only-upgrade", "-y", n], None, what,
                "apt can't go back to the old version, so this can't be undone from here.")

    def upgrade_all_terminal(self, items: list[Item]) -> str | None:
        return "sudo apt-get update && sudo apt-get upgrade"

    def uninstall_for(self, item: Item):
        if item.meta.get("essential", True) or NEVER_REMOVE.match(item.name):
            raise SourceError("Part of the system.")
        if not item.meta.get("manual") and not item.meta.get("orphan"):
            raise SourceError("Installed for other packages.")
        n = safe(item.name)
        what = f"Remove {item.name} {item.installed} with apt. Its settings files stay."
        if item.meta.get("orphan"):
            what += " It was installed for another package that no longer needs it."
        return ([*SUDO_APT, "remove", "-y", n], [*SUDO_APT, "install", "-y", n], what,
                f"Undo reinstalls {item.name} (the newest version Ubuntu offers).")

    def check_uninstall(self, item: Item) -> None:
        r = self.runner.run(["apt-get", "-s", "remove", safe(item.name)], timeout=60, env=C)
        if not r.ok:
            raise SourceError("apt couldn't work out what removing it would do.")
        others = [p for p in parse_removals(r.out) if p != item.name]
        if others:
            shown = ", ".join(others[:6]) + (f" and {len(others) - 6} more" if len(others) > 6 else "")
            raise SourceError(f"Removing it would also remove {shown}, so it's not offered here.")


def for_terminal(cmd: list[str]) -> str:
    """`sudo -n env DEBIAN_FRONTEND=... apt-get x` → `sudo apt-get x` for a person to run."""
    if cmd[:2] == ["sudo", "-n"]:
        rest = cmd[2:]
        if rest[:1] == ["env"]:
            rest = rest[1:]
            while rest and "=" in rest[0]:
                rest = rest[1:]
        return "sudo " + shlex.join(rest)
    return shlex.join(cmd)
