"""Ubuntu and Windows, against simulated machines that print what apt, snap, winget and
Windows Update print. Nothing here runs on, or changes, the real computer."""
import json
from pathlib import Path

import pytest

from device_check import platforms
from device_check.actions import ActionError, failure_hint
from device_check.config import Config, build_sources
from device_check.models import Finding
from device_check.runner import Result
from device_check.service import Service
from device_check.sources.apt import AptSource, for_terminal, parse_upgradable
from device_check.sources.base import SourceError
from device_check.sources.snap import SnapSource
from device_check.sources.windows_update import WindowsUpdateSource
from device_check.sources.winget import WingetSource, parse_table
from device_check.versions import change_kind


NO_OS_RELEASE = Path("/nonexistent/os-release")   # keep the real machine's Ubuntu version out of the tests


class ScriptedRunner:
    """Answers commands from a list of (command prefix, Result or function) rules."""

    def __init__(self, tools, rules):
        self.tools, self.rules = set(tools), rules
        self.calls, self.spawned = [], []

    def which(self, name):
        return name if name in self.tools else None

    def run(self, argv, timeout=120, env=None):
        self.calls.append((list(argv), env))
        for prefix, res in self.rules:
            if list(argv[:len(prefix)]) == list(prefix):
                return res(argv) if callable(res) else res
        return Result(127, "", "unexpected: " + " ".join(argv))

    def spawn(self, argv, env=None):
        self.spawned.append((list(argv), env))
        return True


def service(tmp_path, runner, sources, kind="linux", monkeypatch=None):
    if monkeypatch:
        monkeypatch.setattr(platforms, "current", lambda: kind)
    return Service(Config(data_dir=tmp_path / "data", notify=False, nvd_lookup=False, eol_lookup=False),
                   runner=runner, sources=sources,
                   vuln_lookup=lambda items: {}, notifier=lambda t, m: None)


def by_name(svc, name):
    return next(f for f in svc.findings if f.name == name)


def item_id(svc, name):
    return next(Finding.make_id(i.key) for i in svc.items if i.name == name)


# ---- Ubuntu: apt ---------------------------------------------------------
DPKG = "\n".join("\t".join(r) for r in [
    ("libssl3:amd64", "3.0.2-0ubuntu1.14", "ii ", "required", "no"),
    ("vim", "2:8.2.3995-1ubuntu2.16", "ii ", "optional", "no"),
    ("htop", "3.0.5-7build2", "ii ", "optional", "no"),
    ("curl", "7.81.0-1ubuntu1.16", "ii ", "optional", "no"),
    ("sudo", "1.9.9-1ubuntu2.4", "ii ", "important", "no"),
    ("libc6:amd64", "2.35-0ubuntu3.8", "ii ", "required", "yes"),
    ("libfoo1:amd64", "1.0-1", "ii ", "optional", "no"),
    ("oldpkg", "0.9", "rc ", "optional", "no"),          # removed, config left: not installed
]) + "\n"
APT_UPGRADABLE = """Listing...
libssl3/jammy-updates,jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.14]
vim/jammy-updates 2:8.2.3995-1ubuntu2.17 amd64 [upgradable from: 2:8.2.3995-1ubuntu2.16]
"""
SNAP_LIST = """Name               Version          Rev    Tracking         Publisher     Notes
bare               1.0              5      latest/stable    canonical✓    base
core22             20240111         1122   latest/stable    canonical✓    base
firefox            124.0.2-1        4090   latest/stable/…  mozilla✓      -
code               e170252f         159    latest/stable    vscode✓       classic
snapd              2.61.2           21184  latest/stable    canonical✓    snapd
"""
SNAP_PENDING = """Name     Version    Rev   Size   Publisher   Notes
firefox  125.0.1-1  4136  287MB  mozilla✓    -
"""


def ubuntu_runner(sudo_ok=False):
    def sudo(argv):
        return Result(0, "") if sudo_ok else Result(1, "", "sudo: a password is required\n")
    return ScriptedRunner(
        tools={"apt-get", "dpkg-query", "snap", "gnome-terminal", "xterm", "notify-send"},
        rules=[
            (["dpkg-query", "-W", "-f"], lambda a: Result(0, DPKG) if len(a) == 4 else
             Result(0, "ii |" + {"vim": "2:8.2.3995-1ubuntu2.16", "htop": "3.0.5-7build2", "libfoo1": "1.0-1"}.get(a[4], ""))),
            (["apt-mark", "showmanual"], Result(0, "vim\nhtop\ncurl\nsudo\n")),
            (["apt", "list", "--upgradable"], Result(0, APT_UPGRADABLE, "WARNING: apt does not have a stable CLI interface.")),
            (["apt-get", "-s", "autoremove"], Result(0, "NOTE: simulation\nRemv libfoo1 [1.0-1]\n")),
            (["apt-get", "-s", "remove", "curl"], Result(0, "Remv curl [7.81.0]\nRemv ubuntu-server-tools [1]\n")),
            (["apt-get", "-s", "remove"], lambda a: Result(0, f"Remv {a[-1]} [1]\n")),
            (["snap", "list"], lambda a: Result(0, SNAP_LIST)),
            (["snap", "refresh", "--list"], Result(0, SNAP_PENDING)),
            (["sudo", "-n"], sudo),
        ])


def test_apt_shows_chosen_updatable_and_leftover_packages(tmp_path, monkeypatch):
    runner = ubuntu_runner()
    svc = service(tmp_path, runner, [AptSource(runner, os_release=NO_OS_RELEASE)], monkeypatch=monkeypatch)
    snap = svc.run_scan("test")
    assert {i["name"] for i in snap["items"]} == {"libssl3", "vim", "htop", "curl", "sudo", "libfoo1"}   # not libc6, not oldpkg
    ssl = by_name(svc, "libssl3")
    assert ssl.severity == "high" and ssl.security and ssl.title == "Security update"
    assert not ssl.batchable and ssl.id not in snap["low_risk_ids"]       # needs a password: not in the batch
    assert by_name(svc, "vim").change == "patch"
    assert snap["summary"]["security"] == 1 and snap["summary"]["system_updates"] == 2
    steps = " ".join(p["step"] for p in snap["brief"]["priorities"])
    assert "Install 2 Ubuntu updates (1 security)" in steps and "Ubuntu package nothing uses" in steps


def test_apt_upgrade_never_asks_for_password_and_offers_terminal(tmp_path, monkeypatch):
    runner = ubuntu_runner(sudo_ok=False)
    svc = service(tmp_path, runner, [AptSource(runner, os_release=NO_OS_RELEASE)], monkeypatch=monkeypatch)
    svc.run_scan("test")
    a = svc.approve(svc.propose(by_name(svc, "vim").id, "pk").id, "pk", wait=True)
    assert a.command[:2] == ["sudo", "-n"]                                  # -n: fail instead of prompting
    assert a.status == "failed" and "password" in a.result
    assert a.terminal_command == "sudo apt-get install --only-upgrade -y vim"
    svc.open_terminal(a.id, "pk")
    argv, _ = runner.spawned[-1]
    assert argv[:3] == ["gnome-terminal", "--", "bash"] and argv[-1].startswith(a.terminal_command)


def test_apt_upgrade_runs_when_sudo_needs_no_password(tmp_path, monkeypatch):
    runner = ubuntu_runner(sudo_ok=True)
    versions = {"vim": "2:8.2.3995-1ubuntu2.16"}
    runner.rules.insert(0, (["dpkg-query", "-W", "-f", "${db:Status-Abbrev}|${Version}", "vim"],
                            lambda a: Result(0, "ii |" + versions["vim"])))
    runner.rules.insert(0, (["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install"],
                            lambda a: versions.update(vim="2:8.2.3995-1ubuntu2.17") or Result(0, "")))
    svc = service(tmp_path, runner, [AptSource(runner, os_release=NO_OS_RELEASE)], monkeypatch=monkeypatch)
    svc.run_scan("test")
    a = svc.approve(svc.propose(by_name(svc, "vim").id, "pk").id, "pk", wait=True)
    assert a.status == "done" and a.result == "Upgraded to 2:8.2.3995-1ubuntu2.17."


def test_apt_uninstall_rules(tmp_path, monkeypatch):
    runner = ubuntu_runner()
    svc = service(tmp_path, runner, [AptSource(runner, os_release=NO_OS_RELEASE)], monkeypatch=monkeypatch)
    snap = svc.run_scan("test")
    can = {i["name"]: (i["can_uninstall"], i["uninstall_note"]) for i in snap["items"]}
    assert can["htop"] == (True, "") and can["libfoo1"] == (True, "")       # chosen by you / leftover
    assert can["libssl3"] == (False, "Part of the system.")                 # priority: required
    assert can["sudo"] == (False, "Part of the system.")
    assert can["vim"][0] is True
    with pytest.raises(ActionError, match="would also remove ubuntu-server-tools"):
        svc.propose(item_id(svc, "curl"), "pk", fix="uninstall")            # apt's dry run says it takes others
    a = svc.propose(item_id(svc, "htop"), "pk", fix="uninstall")
    assert a.command[-3:] == ["remove", "-y", "htop"] and a.undo_command[-3:] == ["install", "-y", "htop"]


def test_run_all_ubuntu_updates_in_terminal(tmp_path, monkeypatch):
    runner = ubuntu_runner()
    svc = service(tmp_path, runner, [AptSource(runner, os_release=NO_OS_RELEASE), SnapSource(runner)], monkeypatch=monkeypatch)
    snap = svc.run_scan("test")
    bulk = {b["source"]: b for b in snap["bulk_terminal"]}
    assert bulk["apt"]["command"] == "sudo apt-get update && sudo apt-get upgrade" and bulk["apt"]["count"] == 2
    assert bulk["snap"]["command"] == "sudo snap refresh"
    svc.open_bulk_terminal("apt", "pk")
    assert "sudo apt-get upgrade" in runner.spawned[-1][0][-1]
    assert svc.audit.entries()[0]["event"] == "opened_in_terminal"


def test_apt_helpers():
    assert parse_upgradable(APT_UPGRADABLE)["libssl3"]["security"] is True
    assert for_terminal(["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "remove", "-y", "htop"]) \
        == "sudo apt-get remove -y htop"
    assert change_kind("3.0.2-0ubuntu1.14", "3.0.2-0ubuntu1.15") == "patch"


# ---- Ubuntu: snap --------------------------------------------------------
def test_snap(tmp_path, monkeypatch):
    runner = ubuntu_runner()
    svc = service(tmp_path, runner, [SnapSource(runner)], monkeypatch=monkeypatch)
    snap = svc.run_scan("test")
    assert [f.name for f in svc.findings] == ["firefox"]
    can = {i["name"]: i["can_uninstall"] for i in snap["items"]}
    assert can == {"bare": False, "core22": False, "firefox": True, "code": True, "snapd": False}
    a = svc.propose(by_name(svc, "firefox").id, "pk")
    assert a.undo_command == ["sudo", "-n", "snap", "revert", "firefox"]   # snaps can really go back
    rm = svc.propose(item_id(svc, "code"), "pk", fix="uninstall")
    assert rm.undo_command[-1] == "--classic"


# ---- Windows: winget -----------------------------------------------------
def winget_table(rows, spinner=True):
    widths = (39, 34, 15, 15)
    def line(cols):
        return "".join(c.ljust(w) for c, w in zip(cols, widths)) + (cols[4] if len(cols) > 4 else "")
    head = line(("Name", "Id", "Version", "Available", "Source"))
    out = ["   - \r   \\ \r" + head if spinner else head, "-" * len(head)]
    out += [line(r).rstrip() for r in rows]
    return "\r\n".join(out) + "\r\n"


WINGET_LIST = winget_table([
    ("Git", "Git.Git", "2.44.0", "2.45.1", "winget"),
    ("Microsoft Visual Studio Code (User)", "Microsoft.VisualStudioCode", "1.88.0", "", "winget"),
    ("Microsoft Visual C++ 2015-2022 Redist…", "Microsoft.VCRedist.2015+.x64", "14.38.33130.0", "14.40.33810.0", "winget"),
    ("Some Old Tool", "ARP\\Machine\\X64\\{1234-ABCD}", "3.1", "", ""),
    ("Very Long Application Name That Goes …", "VeryLongPublisher.VeryLongAppNa…", "5.0", "5.1", "winget"),
    ("Spotify", "Spotify.Spotify", "1.2.31", "1.2.40", "winget"),
])
WU_JSON = json.dumps([
    {"title": "2026-11 Cumulative Update for Windows 11 Version 24H2 (KB5050000)", "kb": "5050000",
     "severity": "Critical", "categories": "Security Updates"},
    {"title": "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602", "kb": "2267602",
     "severity": "", "categories": "Definition Updates,Microsoft Defender Antivirus"},
])


def windows_runner(wu=WU_JSON):
    return ScriptedRunner(
        tools={"winget", "powershell"},
        rules=[
            (["winget", "list", "--id"], lambda a: Result(0, winget_table(
                [r for r in [("Git", "Git.Git", "2.44.0", "2.45.1", "winget"), ("Spotify", "Spotify.Spotify", "1.2.31", "", "winget")]
                 if r[1] == a[3]], spinner=False))),
            (["winget", "list"], Result(0, WINGET_LIST)),
            (["winget", "upgrade"], Result(0, "Successfully installed\r\n")),
            (["powershell", "-NoProfile", "-NonInteractive"], Result(0, wu)),
            (["powershell", "-NoProfile", "-Command"], Result(0, "")),
            (["explorer.exe"], Result(0, "")),
        ])


def test_winget_table_reading():
    rows = {r["Id"]: r for r in parse_table(WINGET_LIST)}
    assert rows["Git.Git"]["Available"] == "2.45.1" and rows["Git.Git"]["Source"] == "winget"
    assert rows["Microsoft.VisualStudioCode"]["Available"] == ""
    assert rows["Microsoft.VisualStudioCode"]["Name"] == "Microsoft Visual Studio Code (User)"


def test_windows_scan_and_fixes(tmp_path, monkeypatch):
    runner = windows_runner()
    svc = service(tmp_path, runner, [WindowsUpdateSource(runner), WingetSource(runner)], kind="windows",
                  monkeypatch=monkeypatch)
    snap = svc.run_scan("test")
    names = [f.name for f in svc.findings]
    assert names[0].startswith("2026-11 Cumulative Update")                  # system update first
    cu = svc.findings[0]
    assert cu.system and cu.severity == "high" and cu.fix == "open"
    defender = next(f for f in svc.findings if "Defender" in f.name)
    assert defender.severity == "medium"
    assert snap["summary"]["system_updates"] == 2
    git = by_name(svc, "Git")
    assert git.fix == "upgrade" and git.id in snap["low_risk_ids"]          # winget can batch (UAC asks if needed)
    long = next(f for f in svc.findings if f.name.startswith("Very Long"))
    assert long.fix is None and "shortened" in long.fix_note                 # never act on a cut-off ID
    can = {i["name"]: (i["can_uninstall"], i["uninstall_note"]) for i in snap["items"]}
    assert can["Microsoft Visual C++ 2015-2022 Redist…"] == (False, "Windows or other apps rely on it.")
    assert can["Some Old Tool"][0] is False                                  # odd ID: refused
    assert can["Spotify"] == (True, "")
    a = svc.approve(svc.propose(git.id, "pk").id, "pk", wait=True)
    assert a.command[:4] == ["winget", "upgrade", "--id", "Git.Git"] and "--silent" in a.command
    rm = svc.propose(item_id(svc, "Spotify"), "pk", fix="uninstall")
    assert rm.undo_command[:6] == ["winget", "install", "--id", "Spotify.Spotify", "--version", "1.2.31"]
    svc.approve(svc.propose(cu.id, "pk").id, "pk", wait=True)
    assert ["explorer.exe", "ms-settings:windowsupdate"] in [c for c, _ in runner.calls]


def test_windows_update_single_result_and_failure(tmp_path):
    one = json.dumps({"title": "Some update (KB1)", "kb": "1", "severity": "Important", "categories": "Updates"})
    items = WindowsUpdateSource(windows_runner(one)).collect()
    assert [i.name for i in items] == ["Windows", "Some update (KB1)"]
    assert not items[0].outdated and items[1].outdated                    # Windows itself shows as up to date
    broken = ScriptedRunner({"powershell"}, [(["powershell"], Result(1, "", "Exception: service not running\n"))])
    with pytest.raises(SourceError, match="service not running"):
        WindowsUpdateSource(broken).collect()


def test_windows_admin_failure_opens_admin_powershell(monkeypatch):
    monkeypatch.setattr(platforms, "current", lambda: "windows")
    msg, term = failure_hint(["winget", "uninstall", "--id", "X.Y"], "Access is denied.", 1)
    assert "administrator" in msg and term == "winget uninstall --id X.Y"
    runner = ScriptedRunner(set(), [])
    platforms.open_terminal(runner, term)
    argv, env = runner.spawned[-1]
    assert argv[0] == "powershell" and "RunAs" in argv[-1] and env == {"DEVICE_CHECK_CMD": term}   # command via env, not script text


# ---- platform plumbing ---------------------------------------------------
def test_sources_per_platform(tmp_path):
    runner = ScriptedRunner({"pip"}, [])
    names = {k: [s.name for s in build_sources(Config(data_dir=tmp_path), runner, kind=k)] for k in ("mac", "linux", "windows")}
    assert names["mac"] == ["macos", "apps", "homebrew", "pip", "npm", "runtimes"]
    assert names["linux"] == ["apt", "snap", "homebrew", "pip", "npm", "runtimes"]
    assert names["windows"] == ["windows_update", "winget", "pip", "npm", "runtimes"]
    pip = next(s for s in build_sources(Config(data_dir=tmp_path), runner, kind="windows") if s.name == "pip")
    assert pip.pip == "pip"                                                  # no pip3 on PATH: falls back to pip


def test_linux_notifications_and_terminal_fallback(monkeypatch):
    monkeypatch.setattr(platforms, "current", lambda: "linux")
    runner = ScriptedRunner({"notify-send", "xterm"}, [(["notify-send"], Result(0, ""))])
    platforms.notify(runner, "Device Check", "3 updates")
    assert runner.calls[-1][0] == ["notify-send", "--app-name=Device Check", "Device Check", "3 updates"]
    platforms.open_terminal(runner, "sudo snap refresh")
    assert runner.spawned[-1][0][:3] == ["xterm", "-e", "bash"]              # no gnome-terminal: next one
    assert platforms.open_terminal(ScriptedRunner(set(), []), "x") is False   # no terminal at all


def test_data_folder_per_platform(tmp_path, monkeypatch):
    from device_check import config
    monkeypatch.setattr(config, "HERE", tmp_path / "checkout")           # a fresh install: no ./data yet
    monkeypatch.setattr(config.Path, "home", staticmethod(lambda: tmp_path / "home"))
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    for kind, expected in [("mac", "home/Library/Application Support/Device Check"),
                           ("linux", "home/.local/share/device-check"),
                           ("windows", "home/AppData/Local/Device Check")]:
        monkeypatch.setattr(platforms, "current", lambda k=kind: k)
        assert config.default_data_dir() == tmp_path / expected
    legacy = tmp_path / "checkout" / "data"
    legacy.mkdir(parents=True)
    (legacy / "state.json").write_text("{}")
    assert config.default_data_dir() == legacy                            # existing history keeps its folder


def test_pilot_link_only_for_https(tmp_path):
    from device_check.config import Config
    for url, shown in [("https://forms.gle/abc", "https://forms.gle/abc"), ("javascript:alert(1)", ""), ("", "")]:
        svc = Service(Config(data_dir=tmp_path / url.replace("/", "_").replace(":", "") or tmp_path / "none", pilot_url=url),
                      runner=ScriptedRunner(set(), []), sources=[], vuln_lookup=lambda i: {}, notifier=lambda t, m: None)
        assert svc.snapshot()["pilot_url"] == shown
