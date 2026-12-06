"""A fake machine: canned command output, and a record of every command run."""
from __future__ import annotations

import json
import plistlib
from pathlib import Path

import pytest

from device_check.runner import Result

BREW_OUTDATED = {
    "formulae": [
        {"name": "openssl@3", "installed_versions": ["3.3.1"], "current_version": "3.3.2", "pinned": False},
        {"name": "node", "installed_versions": ["22.1.0"], "current_version": "24.0.0", "pinned": False},
        {"name": "postgresql@16", "installed_versions": ["16.1"], "current_version": "16.4", "pinned": True},
    ],
    "casks": [{"name": "firefox", "installed_versions": ["130.0"], "current_version": "131.0.2"}],
}


class FakeRunner:
    def __init__(self, tools=("brew", "pip3", "npm", "softwareupdate")):
        self.tools = set(tools)
        self.calls: list[list[str]] = []
        self.versions = {"openssl@3": "3.3.1", "requests": "2.31.0", "left-pad": "1.0.0"}
        self.fail: dict[str, Result] = {}
        self.softwareupdate = (
            "Software Update Tool\n\nFinding available software\n"
            "Software Update found the following new or updated software:\n"
            "* Label: macOS Golden Gate 27.2.2-26B140\n"
            "\tTitle: macOS Golden Gate 27.2.2, Version: 27.2.2, Size: 1234KiB, Recommended: YES, Action: restart,\n")

    def which(self, name):
        return f"/bin/{name}" if name.split("/")[-1] in self.tools else None

    def run(self, argv, timeout=120, env=None):
        self.calls.append(list(argv))
        cmd = [a.split("/")[-1] if i == 0 else a for i, a in enumerate(argv)]
        key = " ".join(cmd)
        for prefix, res in self.fail.items():
            if key.startswith(prefix):
                return res
        if cmd[:2] == ["brew", "update"]:
            return Result(0, "")
        if cmd[:3] == ["brew", "list", "--versions"]:
            if len(cmd) == 5:  # one item
                name = cmd[4]
                return Result(0, f"{name} {self.versions.get(name, '')}\n") if name in self.versions else Result(1, "")
            if cmd[3] == "--cask":
                return Result(0, "firefox 130.0\nvisual-studio-code 1.149.0\n")
            return Result(0, f"openssl@3 {self.versions['openssl@3']}\nnode 22.1.0\npostgresql@16 16.1\njq 1.7.1\n")
        if cmd[:2] == ["brew", "outdated"]:
            return Result(0, json.dumps(BREW_OUTDATED))
        if cmd[:2] == ["brew", "upgrade"]:
            self.versions[cmd[-1]] = {"openssl@3": "3.3.2"}.get(cmd[-1], "new")
            return Result(0, "==> Upgrading\n")
        if cmd[0] == "pip3" and cmd[1] == "list":
            if "--outdated" in cmd:
                return Result(0, json.dumps([{"name": "requests", "version": "2.31.0", "latest_version": "2.32.3"}]))
            return Result(0, json.dumps([{"name": "requests", "version": self.versions["requests"]},
                                         {"name": "pip", "version": "26.3"}]))
        if cmd[0] == "pip3" and cmd[1] == "show":
            return Result(0, f"Name: {cmd[-1]}\nVersion: {self.versions.get(cmd[-1], '')}\n")
        if cmd[0] == "pip3" and cmd[1] == "install":
            name, ver = cmd[-1].split("==")
            self.versions[name] = ver
            return Result(0, f"Successfully installed {name}-{ver}\n")
        if cmd[0] == "npm" and cmd[1] == "ls":
            deps = {"left-pad": {"version": self.versions["left-pad"]}, "npm": {"version": "11.0.0"}}
            if len(cmd) == 6:
                deps = {k: v for k, v in deps.items() if k == cmd[5]}
            return Result(0, json.dumps({"dependencies": deps}))
        if cmd[0] == "npm" and cmd[1] == "outdated":
            return Result(1, json.dumps({"left-pad": {"current": "1.0.0", "wanted": "1.3.0", "latest": "1.3.0"}}))
        if cmd[0] == "npm" and cmd[1] == "install":
            name, ver = cmd[-1].rsplit("@", 1)
            self.versions[name] = ver
            return Result(0, "")
        if cmd[0] == "sw_vers":
            return Result(0, "27.2.1\n")
        if cmd[0] == "softwareupdate":
            return Result(0, self.softwareupdate)
        if cmd[0] in ("open", "osascript", "mas"):
            return Result(0, "")
        return Result(127, "", f"unexpected command {key}")


def make_app(root: Path, name: str, version: str, bundle_id: str, app_store: bool = False) -> None:
    contents = root / f"{name}.app" / "Contents"
    contents.mkdir(parents=True)
    with (contents / "Info.plist").open("wb") as fh:
        plistlib.dump({"CFBundleShortVersionString": version, "CFBundleIdentifier": bundle_id}, fh)
    if app_store:
        (contents / "_MASReceipt").mkdir()


CATALOG = [
    {"token": "visual-studio-code", "version": "1.149.0", "auto_updates": True,
     "artifacts": [{"uninstall": []}, {"app": ["Visual Studio Code.app"]}]},
    {"token": "google-chrome", "version": "158.0.8127.120", "auto_updates": True,
     "artifacts": [{"app": ["Google Chrome.app"]}]},
    {"token": "spotify", "version": "1.3.9.2055.g1234abcd,abc", "auto_updates": True,
     "artifacts": [{"app": ["Spotify.app"]}]},
    {"token": "old-thing", "version": "9.9", "deprecated": True, "artifacts": [{"app": ["Old.app"]}]},
    {"token": "zoom", "version": "7.2.5.90525",
     "artifacts": [{"uninstall": [{"delete": ["/Applications/zoom.us.app", "/Library/Other/x.app"]}]},
                   {"pkg": ["zoomusInstallerFull.pkg"]}]},
]


@pytest.fixture
def apps_dir(tmp_path):
    d = tmp_path / "Applications"
    make_app(d, "Visual Studio Code", "1.146.0", "com.microsoft.VSCode")   # brew-managed cask, skipped
    make_app(d, "Google Chrome", "158.0.8127.108", "com.google.Chrome")    # outdated, self-updating
    make_app(d, "Spotify", "1.3.9.2055", "com.spotify.client")             # same version, extra build suffix
    make_app(d, "Keynote", "12.0", "com.apple.iWork.Keynote", app_store=True)
    make_app(d, "Safari", "19.0", "com.apple.Safari")
    make_app(d, "Homemade", "0.1", "dev.me.homemade")                      # not in the catalog
    make_app(d, "zoom.us", "6.1.10 (38818)", "us.zoom.xos")                # installed from a .pkg
    return d
