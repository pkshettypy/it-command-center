"""Security settings on simulated Macs, Windows PCs and Ubuntu machines. The fake machines
print what the real tools print; nothing here reads or changes the real computer."""
import json
import plistlib
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from device_check import platforms
from device_check.app import create_app
from device_check.config import Config
from device_check.models import SettingCheck, Severity
from device_check.posture import checker_for
from device_check.posture.base import listening
from device_check.posture.linux import LinuxChecks
from device_check.posture.mac import MacChecks, parse_display_sleep, parse_lock_delay
from device_check.posture.windows import WindowsChecks, power_values
from device_check.runner import Result
from device_check.service import Service


class Machine:
    """A fake computer: maps a command (exact, as a tuple) to what it prints."""

    def __init__(self, answers, tools=()):
        self.answers = {tuple(k): v for k, v in answers.items()}
        self.tools = set(tools)
        self.calls, self.spawned = [], []

    def which(self, name):
        return name if name in self.tools else None

    def run(self, argv, timeout=120, env=None):
        self.calls.append(list(argv))
        for key, res in self.answers.items():
            if tuple(argv[:len(key)]) == key:
                return res if isinstance(res, Result) else Result(0, res)
        return Result(127, "", "not found")

    def spawn(self, argv, env=None):
        self.spawned.append(list(argv))
        return True


def plist(d: dict) -> str:
    return plistlib.dumps(d).decode()


def by_id(results, id):
    return next(c for c in results if c.id == id)


# ---- macOS ---------------------------------------------------------------
PMSET = """Battery Power:
 displaysleep         10
 sleep                1
AC Power:
 displaysleep         10
 sleep                1
"""
GOOD_MAC = {
    ("fdesetup", "status"): "FileVault is On.\n",
    ("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"): "Firewall is enabled. (State = 1)\n",
    ("defaults", "export", "/Library/Preferences/com.apple.SoftwareUpdate"):
        plist({"AutomaticDownload": True, "CriticalUpdateInstall": True, "AutomaticallyInstallMacOSUpdates": True}),
    ("sysadminctl", "-screenLock", "status"): Result(0, "", "2026-12-12 sysadminctl[1:2] screenLock delay is 300 seconds\n"),
    ("defaults", "-currentHost", "export", "com.apple.screensaver"): plist({"idleTime": 300}),
    ("pmset", "-g", "custom"): PMSET,
    ("spctl", "--status"): "assessments enabled\n",
    ("csrutil", "status"): "System Integrity Protection status: enabled.\n",
    ("defaults", "export", "/Library/Preferences/com.apple.loginwindow"): plist({"GuestEnabled": False}),
    ("id", "-Gn"): "staff everyone admin _developer\n",
    ("netstat", "-an", "-p", "tcp"): "tcp4  0  0  127.0.0.1.8710  *.*  LISTEN\ntcp4  0  0  *.5000  *.*  LISTEN\n",
}


def test_a_well_set_up_mac_passes_with_only_the_admin_account_to_review(tmp_path):
    results = MacChecks(Machine(GOOD_MAC), root=tmp_path).run()
    assert {c.id: c.status for c in results} == {
        "disk_encryption": "pass", "firewall": "pass", "auto_updates": "pass", "screen_lock": "pass",
        "malware_protection": "pass", "system_protection": "pass", "auto_login": "pass", "guest_account": "pass",
        "admin_account": "warn", "remote_access": "pass"}
    assert "10 minutes" in by_id(results, "screen_lock").found      # 5 min screen saver + 5 min delay
    assert all(c.terminal is None and c.how == "" for c in results if c.status == "pass")
    assert "Cyber Essentials" in by_id(results, "firewall").audits


def test_a_badly_set_up_mac_says_what_is_wrong_and_how_to_fix_it(tmp_path):
    bad = {**GOOD_MAC,
           ("fdesetup", "status"): "FileVault is Off.\n",
           ("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"): "Firewall is disabled. (State = 0)\n",
           ("defaults", "export", "/Library/Preferences/com.apple.SoftwareUpdate"): plist({"CriticalUpdateInstall": False}),
           ("sysadminctl", "-screenLock", "status"): Result(0, "", "screenLock is off\n"),
           ("spctl", "--status"): "assessments disabled\n",
           ("csrutil", "status"): "System Integrity Protection status: disabled.\n",
           ("defaults", "export", "/Library/Preferences/com.apple.loginwindow"):
               plist({"GuestEnabled": True, "autoLoginUser": "sam"}),
           ("netstat", "-an", "-p", "tcp"): "tcp4  0  0  *.22  *.*  LISTEN\ntcp6  0  0  *.5900  *.*  LISTEN\n"}
    results = MacChecks(Machine(bad), root=tmp_path).run()
    status = {c.id: c.status for c in results}
    assert [k for k, v in status.items() if v == "fail"] == [
        "disk_encryption", "firewall", "auto_updates", "screen_lock", "malware_protection", "system_protection",
        "auto_login", "guest_account"]
    fw = by_id(results, "firewall")
    assert fw.terminal == "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on"
    assert fw.open.startswith("x-apple.systempreferences:")
    assert "sam" in by_id(results, "auto_login").found
    assert by_id(results, "remote_access").found.startswith("Remote Login (SSH), Screen Sharing are on")
    assert by_id(results, "disk_encryption").severity == Severity.high


def test_mac_screen_lock_counts_the_shorter_of_screen_saver_and_display_sleep_plus_the_delay(tmp_path):
    slow = {**GOOD_MAC, ("defaults", "-currentHost", "export", "com.apple.screensaver"): plist({"idleTime": 1200}),
            ("pmset", "-g", "custom"): PMSET.replace("10", "30")}
    c = by_id(MacChecks(Machine(slow), root=tmp_path).run(), "screen_lock")
    assert c.status == "fail" and "25 minutes" in c.found               # 20 min saver + 5 min delay
    assert by_id(MacChecks(Machine(slow), lock_minutes=30, root=tmp_path).run(), "screen_lock").status == "pass"

    never = {**GOOD_MAC, ("defaults", "-currentHost", "export", "com.apple.screensaver"): plist({"idleTime": 0}),
             ("pmset", "-g", "custom"): "Battery Power:\n displaysleep 10\nAC Power:\n displaysleep 0\n"}
    c = by_id(MacChecks(Machine(never), root=tmp_path).run(), "screen_lock")
    assert c.status == "fail" and "never locks" in c.found


def test_mac_settings_from_device_management_win_over_local_ones(tmp_path):
    managed = tmp_path / "Library" / "Managed Preferences"
    managed.mkdir(parents=True)
    (managed / "com.apple.SoftwareUpdate.plist").write_bytes(plistlib.dumps({"AutomaticCheckEnabled": False}))
    assert by_id(MacChecks(Machine(GOOD_MAC), root=tmp_path).run(), "auto_updates").status == "fail"


def test_one_broken_check_doesnt_stop_the_others(tmp_path):
    class Broken(MacChecks):
        def firewall(self):
            raise ValueError("odd output")
    results = Broken(Machine(GOOD_MAC), root=tmp_path).run()
    assert by_id(results, "firewall").status == "unknown" and "odd output" in by_id(results, "firewall").found
    assert by_id(results, "disk_encryption").status == "pass"


def test_mac_parsers():
    assert parse_lock_delay("screenLock delay is immediate") == 0
    assert parse_lock_delay("x screenLock delay is 60 seconds") == 60
    assert parse_lock_delay("screenLock is off") == -1
    assert parse_lock_delay("something new") is None
    assert parse_display_sleep(PMSET) == 10
    assert parse_display_sleep("AC Power:\n displaysleep 0\n") is None


def test_listening_ignores_services_only_reachable_from_this_computer():
    ports = {22: "SSH", 5900: "VNC"}
    mac = ["tcp4 0 0 127.0.0.1.22 *.* LISTEN", "tcp6 0 0 ::1.5900 *.* LISTEN", "tcp4 0 0 192.168.1.4.5900 *.* LISTEN"]
    assert listening(mac, ports, 3, ".") == ["VNC"]
    linux = ["LISTEN 0 128 127.0.0.53%lo:53 0.0.0.0:*", "LISTEN 0 128 [::1]:22 [::]:*", "LISTEN 0 128 [::]:22 [::]:*"]
    assert listening(linux, ports, 3, ":") == ["SSH"]


# ---- Windows -------------------------------------------------------------
POWER_30_MIN = """Power Setting GUID: 29f6c1db-86da-48c5-9fdb-f2b67b1f44da  (Sleep after)
    Minimum Possible Setting: 0x00000000
    Maximum Possible Setting: 0xffffffff
    Possible Settings increment: 0x00000001
    Possible Settings units: Seconds
  Current AC Power Setting Index: 0x00000708
  Current DC Power Setting Index: 0x00000384
"""
GOOD_WINDOWS = {
    "bitlocker": {"protection": "On", "volume": "FullyEncrypted"},
    "firewall": [{"name": "Domain", "enabled": "True"}, {"name": "Private", "enabled": "True"},
                 {"name": "Public", "enabled": "True"}],
    "antivirus": [{"name": "Microsoft Defender Antivirus", "state": 397568}],     # 0x61100: on, up to date
    "defender": {"antivirus": True, "realtime": True, "age": 0, "mode": "Normal"},
    "no_auto_update": None, "paused_until": None, "update_service": "Manual",
    "saver": {"active": [None, "0"], "secure": [None, "0"], "timeout": [None, "600"]},
    "inactivity": None, "sleep": POWER_30_MIN, "console_lock": "x 0x00000001\n y 0x00000001",
    "uac": 1, "secure_boot": 1, "auto_logon": "0", "auto_logon_user": "sam", "guest": False,
    "groups": '"Everyone","Well-known group","S-1-1-0"', "rdp_denied": 1,
}


def windows(data, **kw):
    m = Machine({("powershell",): json.dumps(data)})
    return WindowsChecks(m, now=datetime(2026, 12, 12, tzinfo=timezone.utc), **kw).run()


def test_a_well_set_up_windows_pc_passes():
    results = windows(GOOD_WINDOWS, lock_minutes=30)
    assert {c.id: c.status for c in results} == {
        "disk_encryption": "pass", "firewall": "pass", "auto_updates": "pass", "screen_lock": "pass",
        "malware_protection": "pass", "system_protection": "pass", "secure_boot": "pass", "auto_login": "pass",
        "guest_account": "pass", "admin_account": "pass", "remote_access": "pass"}
    assert "30 minutes" in by_id(results, "screen_lock").found          # sleeps after 30 min plugged in, 15 on battery
    assert by_id(windows(GOOD_WINDOWS), "screen_lock").status == "fail"   # over the default 15-minute limit


def test_a_badly_set_up_windows_pc_says_what_is_wrong():
    bad = {**GOOD_WINDOWS,
           "bitlocker": None, "bitlocker_shell": 2,                         # no admin rights: File Explorer's value
           "firewall": [{"name": "Domain", "enabled": "True"}, {"name": "Public", "enabled": "False"}],
           "antivirus": [{"name": "Microsoft Defender Antivirus", "state": 393472}],   # 0x60100: off
           "defender": {"antivirus": False, "realtime": False, "age": 3},
           "paused_until": "2027-01-05T10:00:00Z",
           "sleep": POWER_30_MIN.replace("0x00000708", "0x00000000"),       # never sleeps when plugged in
           "uac": 0, "secure_boot": 0, "auto_logon": "1", "guest": True,
           "groups": '"BUILTIN\\Administrators","Alias","S-1-5-32-544","Group used for deny only"', "rdp_denied": 0}
    results = windows(bad)
    status = {c.id: c.status for c in results}
    assert [k for k, v in status.items() if v == "fail"] == [
        "disk_encryption", "firewall", "auto_updates", "screen_lock", "malware_protection", "system_protection",
        "secure_boot", "auto_login", "guest_account"]
    assert status["admin_account"] == "warn" and status["remote_access"] == "warn"
    assert "Public" in by_id(results, "firewall").found
    assert "2027-01-05" in by_id(results, "auto_updates").found
    assert "never" in by_id(results, "screen_lock").found
    assert by_id(results, "guest_account").terminal == "net user Guest /active:no"
    assert by_id(results, "disk_encryption").open == "ms-settings:deviceencryption"


def test_windows_antivirus_other_than_defender_and_stale_definitions():
    other = {**GOOD_WINDOWS, "defender": {"antivirus": False, "realtime": False, "mode": "Passive"},
             "antivirus": [{"name": "Microsoft Defender Antivirus", "state": 393472}, {"name": "Acme AV", "state": 266240}]}
    c = by_id(windows(other), "malware_protection")
    assert c.status == "pass" and "Acme AV" in c.found
    stale = {**GOOD_WINDOWS, "antivirus": [{"name": "Acme AV", "state": 266256}]}   # 0x41010: on, out of date
    assert by_id(windows(stale), "malware_protection").status == "warn"


def test_windows_suspended_bitlocker_and_unreadable_values():
    suspended = {**GOOD_WINDOWS, "bitlocker": {"protection": "Off", "volume": "FullyEncrypted"}}
    assert by_id(windows(suspended), "disk_encryption").status == "warn"
    blank = {"groups": ""}
    results = windows(blank)
    assert by_id(results, "disk_encryption").status == "unknown"
    assert by_id(results, "screen_lock").status == "unknown"            # no powercfg answer: not "never"
    assert not any(c.id == "admin_account" for c in results)


def test_windows_powershell_failure_is_reported_not_guessed():
    m = Machine({("powershell",): Result(1, "", "powershell: blocked by policy\n")})
    with pytest.raises(RuntimeError, match="blocked by policy"):
        WindowsChecks(m).run()


def test_power_values_reads_the_last_two_numbers_whatever_the_language():
    assert power_values(POWER_30_MIN) == (1800, 900)
    assert power_values(POWER_30_MIN.replace("Current AC Power Setting Index", "Index actuel secteur")) == (1800, 900)
    assert power_values("") is None


# ---- Ubuntu --------------------------------------------------------------
def ubuntu_root(tmp_path, ufw="yes", gdm_auto=False, secure_boot=1):
    (tmp_path / "etc" / "ufw").mkdir(parents=True)
    (tmp_path / "etc" / "ufw" / "ufw.conf").write_text(f"# comment\nENABLED={ufw}\nLOGLEVEL=low\n")
    (tmp_path / "etc" / "gdm3").mkdir()
    (tmp_path / "etc" / "gdm3" / "custom.conf").write_text(
        "[daemon]\n" + ("AutomaticLoginEnable=True\nAutomaticLogin=sam\n" if gdm_auto else "# AutomaticLoginEnable = true\n"))
    efi = tmp_path / "sys" / "firmware" / "efi" / "efivars"
    efi.mkdir(parents=True)
    (efi / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(bytes([6, 0, 0, 0, secure_boot]))
    (tmp_path / "sys" / "module" / "apparmor" / "parameters").mkdir(parents=True)
    (tmp_path / "sys" / "module" / "apparmor" / "parameters" / "enabled").write_text("Y\n")
    return tmp_path


GOOD_UBUNTU = {
    ("findmnt", "-n", "-o", "SOURCE", "/"): "/dev/mapper/vgubuntu-root\n",
    ("lsblk", "-s", "-n", "-o", "TYPE"): "lvm\ncrypt\npart\ndisk\n",
    ("dpkg-query", "-W"): "install ok installed",
    ("apt-config", "dump", "APT::Periodic"): 'APT::Periodic "";\nAPT::Periodic::Update-Package-Lists "1";\n'
                                             'APT::Periodic::Unattended-Upgrade "1";\n',
    ("gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled"): "true\n",
    ("gsettings", "get", "org.gnome.desktop.session", "idle-delay"): "uint32 300\n",
    ("gsettings", "get", "org.gnome.desktop.screensaver", "lock-delay"): "uint32 0\n",
    ("id", "-Gn"): "sam adm cdrom\n",
    ("ss", "-ltnH"): "LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 128 127.0.0.1:631 0.0.0.0:*\n",
}


def test_a_well_set_up_ubuntu_passes(tmp_path):
    results = LinuxChecks(Machine(GOOD_UBUNTU, tools={"apt-config", "gsettings"}), root=ubuntu_root(tmp_path)).run()
    assert {c.id: c.status for c in results} == {
        "disk_encryption": "pass", "firewall": "pass", "auto_updates": "pass", "screen_lock": "pass",
        "system_protection": "pass", "secure_boot": "pass", "auto_login": "pass", "admin_account": "pass",
        "remote_access": "pass"}
    assert "5 minutes" in by_id(results, "screen_lock").found


def test_a_badly_set_up_ubuntu_says_what_is_wrong_and_keeps_ssh_reachable(tmp_path):
    bad = {**GOOD_UBUNTU,
           ("lsblk", "-s", "-n", "-o", "TYPE"): "part\ndisk\n",
           ("apt-config", "dump", "APT::Periodic"): 'APT::Periodic::Unattended-Upgrade "0";\n',
           ("gsettings", "get", "org.gnome.desktop.session", "idle-delay"): "uint32 0\n",
           ("id", "-Gn"): "sam adm sudo\n",
           ("ss", "-ltnH"): "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\n"}
    root = ubuntu_root(tmp_path, ufw="no", gdm_auto=True, secure_boot=0)
    results = LinuxChecks(Machine(bad, tools={"apt-config", "gsettings"}), root=root).run()
    status = {c.id: c.status for c in results}
    assert [k for k, v in status.items() if v == "fail"] == [
        "disk_encryption", "firewall", "auto_updates", "screen_lock", "secure_boot", "auto_login"]
    assert status["admin_account"] == "warn" and status["remote_access"] == "warn"
    # SSH is on, so the firewall fix lets it through first rather than locking the person out
    assert by_id(results, "firewall").terminal == "sudo ufw allow OpenSSH && sudo ufw enable"
    assert "sam" in by_id(results, "auto_login").found
    assert "never" in by_id(results, "screen_lock").found
    assert by_id(results, "screen_lock").terminal.startswith("gsettings set")


def test_ubuntu_leaves_out_checks_that_dont_apply(tmp_path):
    # A server: no GNOME, no apt, no login screen, no AppArmor, legacy BIOS
    m = Machine({**GOOD_UBUNTU, ("findmnt", "-n", "-o", "SOURCE", "/"): "rpool/ROOT/ubuntu\n"})
    results = LinuxChecks(m, root=tmp_path).run()
    assert {c.id for c in results} == {"disk_encryption", "firewall", "secure_boot", "admin_account", "remote_access"}
    assert by_id(results, "disk_encryption").status == "unknown"          # ZFS: can't tell from here
    assert by_id(results, "secure_boot").status == "unknown"
    assert by_id(results, "firewall").status == "unknown"


# ---- in the app ----------------------------------------------------------
def checks(*statuses):
    ids = ["disk_encryption", "firewall", "screen_lock", "admin_account"]
    return [SettingCheck(id=i, title=i.replace("_", " ").title(), status=s, found=f"{i} is {s}", how="Do this.",
                         open="x-apple.systempreferences:test" if i != "screen_lock" else None,
                         terminal="sudo fix-it" if i == "firewall" else None)
            for i, s in zip(ids, statuses)]


def service(tmp_path, results, alerts=None):
    return Service(Config(data_dir=tmp_path / "data", nvd_lookup=False, eol_lookup=False),
                   runner=Machine({}), sources=[], vuln_lookup=lambda items: {},
                   notifier=lambda t, m: (alerts if alerts is not None else []).append(m),
                   settings_checker=lambda: [c.model_copy() for c in results])


def test_scan_reports_settings_in_the_summary_brief_alert_and_activity_log(tmp_path):
    alerts = []
    svc = service(tmp_path, checks("fail", "fail", "pass", "warn"), alerts)
    snap = svc.run_scan("you")
    s = snap["summary"]
    assert (s["settings_to_fix"], s["settings_to_review"], s["settings_ok"], s["settings_checked"]) == (2, 1, 1, 4)
    assert [c["status"] for c in snap["settings"]] == ["fail", "fail", "warn", "pass"]    # most urgent first
    assert "2 security settings need fixing" in snap["brief"]["headline"]
    step = next(p for p in snap["brief"]["priorities"] if "security setting" in p["step"])
    assert step["step"] == "Fix 2 security settings" and "Disk Encryption, Firewall" in step["why"]
    assert "2 security settings to fix" in alerts[0]
    scan = next(e for e in svc.audit.entries() if e["event"] == "scan")
    assert scan["data"]["settings_to_fix"] == "disk_encryption,firewall"
    # the same failures on the next scan aren't news
    svc.run_scan("you")
    assert len(alerts) == 1
    # and they survive a restart
    again = service(tmp_path, [])
    assert [c.id for c in again.settings] == ["disk_encryption", "firewall", "screen_lock", "admin_account"]


def test_opening_a_setting_and_its_terminal_fix(tmp_path, monkeypatch):
    monkeypatch.setattr(platforms, "current", lambda: "mac")
    opened = []
    monkeypatch.setattr(platforms, "open_terminal", lambda runner, cmd: opened.append(cmd) or True)
    svc = service(tmp_path, checks("fail", "fail", "fail", "warn"))
    svc.run_scan("you")
    client = TestClient(create_app(svc, token="t"), base_url="http://127.0.0.1:8710")
    h = {"X-Device-Check-Token": "t"}
    assert client.post("/api/settings/disk_encryption/open", headers=h).status_code == 200
    assert svc.runner.spawned == [["open", "x-apple.systempreferences:test"]]
    assert client.post("/api/settings/firewall/terminal", headers=h).status_code == 200
    assert opened == ["sudo fix-it"]
    # nothing to open or run: a clear message, not a guess
    r = client.post("/api/settings/screen_lock/open", headers=h)
    assert r.status_code == 400 and "Do this." in r.json()["detail"]
    assert client.post("/api/settings/disk_encryption/terminal", headers=h).status_code == 400
    assert client.post("/api/settings/nope/open", headers=h).status_code == 400
    assert client.post("/api/settings/firewall/open").status_code == 403           # token still needed
    events = [e["event"] for e in svc.audit.entries()]
    assert "opened_setting" in events and "opened_in_terminal" in events


def test_a_failing_settings_check_is_reported_and_the_scan_carries_on(tmp_path):
    def broken():
        raise RuntimeError("PowerShell gave no answer")
    svc = Service(Config(data_dir=tmp_path / "data", nvd_lookup=False, eol_lookup=False), runner=Machine({}),
                  sources=[], vuln_lookup=lambda items: {}, notifier=lambda t, m: None, settings_checker=broken)
    snap = svc.run_scan("you")
    assert "PowerShell gave no answer" in snap["errors"]["security settings"]
    assert snap["settings"] == [] and snap["last_scan"]


def test_ignored_settings_are_marked_and_not_counted(tmp_path):
    run = checker_for(Machine(GOOD_MAC), ignore={"Admin_Account"}, kind="mac")
    results = run()
    admin = by_id(results, "admin_account")
    assert admin.status == "ignored" and admin.found.startswith("Ignored in settings.")
    assert results[-1].id == "admin_account"                                 # ignored ones go last
