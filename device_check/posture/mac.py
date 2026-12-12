"""macOS security settings, read with Apple's own tools. Nothing here needs admin rights."""
from __future__ import annotations

import plistlib
import re

from ..models import SettingCheck
from .base import Checks, listening

PANE = "x-apple.systempreferences:"
PRIVACY = PANE + "com.apple.settings.PrivacySecurity.extension"
NETWORK = PANE + "com.apple.Network-Settings.extension"
UPDATES = PANE + "com.apple.Software-Update-Settings.extension"
LOCK = PANE + "com.apple.Lock-Screen-Settings.extension"
USERS = PANE + "com.apple.Users-Groups-Settings.extension"
SHARING = PANE + "com.apple.Sharing-Settings.extension"
FIREWALL_TOOL = "/usr/libexec/ApplicationFirewall/socketfilterfw"
REMOTE_PORTS = {22: "Remote Login (SSH)", 5900: "Screen Sharing", 3283: "Remote Management", 445: "File Sharing"}


def parse_display_sleep(pmset: str) -> int | None:
    """Minutes until the display sleeps, the longest across battery and power adapter.
    None when one of them never sleeps (0)."""
    values = [int(m) for m in re.findall(r"^\s*displaysleep\s+(\d+)", pmset, re.M)]
    if not values or 0 in values:
        return None
    return max(values)


def parse_lock_delay(text: str) -> int | None:
    """`sysadminctl -screenLock status`: seconds before a password is needed; -1 when it's off."""
    low = text.lower()
    if "screenlock is off" in low or "screen lock is off" in low:
        return -1
    if "immediate" in low:
        return 0
    m = re.search(r"delay is (\d+) seconds", low)
    return int(m.group(1)) if m else None


class MacChecks(Checks):
    CHECKS = ("disk_encryption", "firewall", "auto_updates", "screen_lock", "malware_protection",
              "system_protection", "auto_login", "guest_account", "admin_account", "remote_access")

    def plist(self, domain: str, current_host: bool = False) -> dict:
        argv = ["defaults", *(["-currentHost"] if current_host else []), "export", domain, "-"]
        r = self.runner.run(argv, timeout=15)
        try:
            return plistlib.loads(r.out.encode()) if r.ok and r.out.strip() else {}
        except Exception:
            return {}

    def managed(self, domain: str) -> dict:
        """Settings pushed by a company's device management, which win over local ones."""
        try:
            return plistlib.loads(self.path(f"/Library/Managed Preferences/{domain}.plist").read_bytes())
        except Exception:
            return {}

    def disk_encryption(self) -> SettingCheck:
        out = self.runner.run(["fdesetup", "status"], timeout=15).out
        how = "Turn on FileVault in System Settings > Privacy & Security > FileVault, and keep the recovery key somewhere safe."
        if "FileVault is On" in out:
            return self.make("disk_encryption", "pass", "FileVault is on.")
        if "Encryption in progress" in out:
            return self.make("disk_encryption", "pass", "FileVault is turning on: the disk is being encrypted.")
        if "will be enabled" in out:
            return self.make("disk_encryption", "warn", "FileVault turns on after you next log out and back in.",
                             "Log out and back in to finish turning on FileVault.", PRIVACY)
        if "FileVault is Off" in out:
            return self.make("disk_encryption", "fail", "FileVault is off, so the disk isn't encrypted.", how, PRIVACY)
        return self.make("disk_encryption", "unknown", "Couldn't read FileVault's status.", how, PRIVACY)

    def firewall(self) -> SettingCheck:
        out = self.runner.run([FIREWALL_TOOL, "--getglobalstate"], timeout=15).out
        how = "Turn on the firewall in System Settings > Network > Firewall."
        terminal = f"sudo {FIREWALL_TOOL} --setglobalstate on"
        if re.search(r"State = [12]", out) or "is enabled" in out:
            return self.make("firewall", "pass", "The firewall is on.")
        if "State = 0" in out or "is disabled" in out:
            return self.make("firewall", "fail", "The firewall is off.", how, NETWORK, terminal)
        return self.make("firewall", "unknown", "Couldn't read the firewall's status.", how, NETWORK)

    def auto_updates(self) -> SettingCheck:
        prefs = {**self.plist("/Library/Preferences/com.apple.SoftwareUpdate"),
                 **self.managed("com.apple.SoftwareUpdate")}
        # macOS's defaults when a setting was never changed: check, download and install security
        # responses, but not install macOS updates themselves.
        check = prefs.get("AutomaticCheckEnabled", True)
        download = prefs.get("AutomaticDownload", True)
        security = prefs.get("CriticalUpdateInstall", True)
        install_os = prefs.get("AutomaticallyInstallMacOSUpdates", False)
        how = ("In System Settings > General > Software Update > Automatic updates, turn on checking, "
               "downloading, and installing Security Responses and system files.")
        if not check:
            return self.make("auto_updates", "fail", "macOS doesn't check for updates by itself.", how, UPDATES)
        if not security:
            return self.make("auto_updates", "fail", "Security responses and system files aren't installed automatically.",
                             how, UPDATES)
        if not download:
            return self.make("auto_updates", "warn", "macOS checks for updates but doesn't download them, "
                             "so they wait until someone installs them.", how, UPDATES)
        extra = " macOS updates install by themselves too." if install_os else \
            " macOS updates wait for you to install them; Device Check reminds you."
        return self.make("auto_updates", "pass", "Checks for updates and installs security fixes automatically." + extra)

    def screen_lock(self) -> SettingCheck:
        how = ("In System Settings > Lock Screen, set “Require password after screen saver begins or display is "
               "turned off” to Immediately, and turn the display off after a few minutes.")
        r = self.runner.run(["sysadminctl", "-screenLock", "status"], timeout=15)
        delay = parse_lock_delay(r.out + "\n" + r.err)
        if delay is None:
            return self.make("screen_lock", "unknown", "Couldn't read the screen lock setting.", how, LOCK)
        if delay < 0:
            return self.make("screen_lock", "fail", "No password is needed after the screen saver or display sleep.",
                             how, LOCK)
        saver = self.plist("com.apple.screensaver", current_host=True).get("idleTime")
        display = parse_display_sleep(self.runner.run(["pmset", "-g", "custom"], timeout=15).out)
        starts = [s for s in (saver if isinstance(saver, int) and saver > 0 else None,
                              display * 60 if display else None) if s]
        return self.lock_result(min(starts) if starts else None, delay, LOCK, how,
                                never="The screen saver and display sleep are both off, so the screen never locks.")

    def malware_protection(self) -> SettingCheck:
        r = self.runner.run(["spctl", "--status"], timeout=15)
        out = r.out + r.err
        how = ("In System Settings > Privacy & Security, allow apps from “App Store and identified developers”. "
               "If it was turned off in Terminal, run: sudo spctl --global-enable")
        if "assessments enabled" in out:
            return self.make("malware_protection", "pass", "Gatekeeper is on: apps must be signed by known developers "
                             "and are checked for known malware (XProtect).")
        if "assessments disabled" in out:
            return self.make("malware_protection", "fail", "Gatekeeper is off, so any app can run unchecked.", how, PRIVACY)
        return self.make("malware_protection", "unknown", "Couldn't read Gatekeeper's status.", how, PRIVACY)

    def system_protection(self) -> SettingCheck:
        out = self.runner.run(["csrutil", "status"], timeout=15).out
        how = ("System Integrity Protection can only be turned back on from Recovery: restart holding the power "
               "button, open Terminal from Utilities, run csrutil enable, and restart.")
        m = re.search(r"status:\s*(enabled|disabled)", out)
        if m and m.group(1) == "enabled" and "Custom Configuration" not in out:
            return self.make("system_protection", "pass", "System Integrity Protection is on.")
        if m and m.group(1) == "enabled":
            return self.make("system_protection", "warn", "System Integrity Protection is on with some parts turned off.", how)
        if m:
            return self.make("system_protection", "fail", "System Integrity Protection is off.", how)
        return self.make("system_protection", "unknown", "Couldn't read System Integrity Protection's status.", how)

    def auto_login(self) -> SettingCheck:
        prefs = self.plist("/Library/Preferences/com.apple.loginwindow")
        user = prefs.get("autoLoginUser")
        if user:
            return self.make("auto_login", "fail", f"The computer logs in as {user} without a password when it starts.",
                             "In System Settings > Users & Groups, set “Automatically log in as” to Off.", USERS)
        return self.make("auto_login", "pass", "A password is needed to log in after a restart.")

    def guest_account(self) -> SettingCheck:
        prefs = {**self.plist("/Library/Preferences/com.apple.loginwindow"), **self.managed("com.apple.loginwindow")}
        if prefs.get("GuestEnabled"):
            return self.make("guest_account", "fail", "The guest account is on.",
                             "In System Settings > Users & Groups > Guest User, turn off “Allow guests to log in”.", USERS)
        return self.make("guest_account", "pass", "The guest account is off.")

    def admin_account(self) -> SettingCheck:
        groups = self.runner.run(["id", "-Gn"], timeout=15).out.split()
        if "admin" in groups:
            return self.make("admin_account", "warn", "You're signed in with an administrator account.",
                             "If your company or audit asks for it: create a separate admin account in System "
                             "Settings > Users & Groups, then turn off “Allow this user to administer this computer” "
                             "for this one. You'll type the admin's name and password when something needs it.", USERS)
        return self.make("admin_account", "pass", "You're signed in with a standard account.")

    def remote_access(self) -> SettingCheck:
        r = self.runner.run(["netstat", "-an", "-p", "tcp"], timeout=15)
        if not r.ok:
            return self.make("remote_access", "unknown", "Couldn't list network services.")
        lines = [l for l in r.out.splitlines() if "LISTEN" in l]
        found = listening(lines, REMOTE_PORTS, 3, ".")
        if found:
            return self.make("remote_access", "warn", f"{', '.join(found)} {'is' if len(found) == 1 else 'are'} on, "
                             "so other computers can connect to this one.",
                             "If you don't use it, turn it off in System Settings > General > Sharing.", SHARING)
        return self.make("remote_access", "pass", "Remote Login, Screen Sharing and File Sharing are off.")
