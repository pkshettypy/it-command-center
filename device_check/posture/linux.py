"""Ubuntu (and other Linux) security settings, read without admin rights: from files any user
can read, lsblk, ss, apt-config and GNOME's gsettings. Checks that don't apply to this
computer (no GNOME desktop, no apt) are left out rather than reported."""
from __future__ import annotations

import re

from ..models import SettingCheck
from .base import Checks, listening

REMOTE_PORTS = {22: "SSH", 5900: "Screen sharing (VNC)", 3389: "Remote desktop (RDP)", 445: "File sharing (Samba)"}
SECURE_BOOT_VAR = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
LOCK_TERMINAL = ("gsettings set org.gnome.desktop.screensaver lock-enabled true && "
                 "gsettings set org.gnome.desktop.screensaver lock-delay 0 && "
                 "gsettings set org.gnome.desktop.session idle-delay 300")


def gvariant_int(text: str) -> int | None:
    m = re.search(r"(\d+)\s*$", text.strip())
    return int(m.group(1)) if m else None


def ini_value(text: str, section: str, key: str) -> str | None:
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip().lower()
        elif current == section.lower() and "=" in line and not line.startswith(("#", ";")):
            k, v = line.split("=", 1)
            if k.strip().lower() == key.lower():
                return v.strip()
    return None


class LinuxChecks(Checks):
    CHECKS = ("disk_encryption", "firewall", "auto_updates", "screen_lock", "system_protection", "secure_boot",
              "auto_login", "admin_account", "remote_access")

    def disk_encryption(self) -> SettingCheck:
        how = ("Ubuntu can only encrypt the whole disk when it's installed: back up, reinstall, and pick "
               "“Advanced features > Use LVM and encryption”. Ask IT first if this is a work computer.")
        src = self.runner.run(["findmnt", "-n", "-o", "SOURCE", "/"], timeout=15).out.strip()
        src = src.split("[", 1)[0]                    # btrfs adds the subvolume: /dev/sda2[/@]
        if not src.startswith("/dev/"):
            return self.make("disk_encryption", "unknown",
                             f"The system disk is {src or 'not a regular disk'}, so encryption couldn't be checked.", how)
        r = self.runner.run(["lsblk", "-s", "-n", "-o", "TYPE", src], timeout=15)
        if not r.ok:
            return self.make("disk_encryption", "unknown", "Couldn't read the disk layout.", how)
        if "crypt" in r.out.split():
            return self.make("disk_encryption", "pass", "The system disk is encrypted (LUKS).")
        return self.make("disk_encryption", "fail", "The system disk isn't encrypted.", how)

    def firewall(self) -> SettingCheck:
        conf = self.read("/etc/ufw/ufw.conf")
        ssh = "SSH" in self._remote()
        terminal = ("sudo ufw allow OpenSSH && sudo ufw enable" if ssh else "sudo ufw enable")
        how = ("Turn on Ubuntu's firewall (ufw). It blocks incoming connections and leaves outgoing ones alone."
               + (" SSH is on, so the command allows it first and you don't lock yourself out." if ssh else ""))
        if conf is not None:
            enabled = (re.search(r"^\s*ENABLED\s*=\s*(\S+)", conf, re.M) or [None, ""])[1].strip("\"'").lower()
            if enabled == "yes":
                return self.make("firewall", "pass", "The firewall (ufw) is on.")
            return self.make("firewall", "fail", "The firewall (ufw) is installed but off.", how, None, terminal)
        if self.runner.which("firewall-cmd"):
            out = self.runner.run(["firewall-cmd", "--state"], timeout=15)
            if "running" in out.out and "not" not in out.out:
                return self.make("firewall", "pass", "The firewall (firewalld) is on.")
            return self.make("firewall", "fail", "The firewall (firewalld) is off.",
                             "Turn it on with: sudo systemctl enable --now firewalld", None,
                             "sudo systemctl enable --now firewalld")
        return self.make("firewall", "unknown", "No ufw or firewalld found. Other firewalls need admin rights to read.",
                         "Install and turn on ufw.", None, "sudo apt-get install ufw && " + terminal)

    def auto_updates(self) -> SettingCheck | None:
        if not self.runner.which("apt-config"):
            return None
        how = "Turn on automatic security updates (unattended-upgrades). Choose Yes when it asks."
        installed = self.runner.run(["dpkg-query", "-W", "-f=${Status}", "unattended-upgrades"], timeout=15)
        if "install ok installed" not in installed.out:
            return self.make("auto_updates", "fail", "Automatic security updates (unattended-upgrades) aren't installed.",
                             how, None, "sudo apt-get install unattended-upgrades && "
                                        "sudo dpkg-reconfigure -plow unattended-upgrades")
        dump = self.runner.run(["apt-config", "dump", "APT::Periodic"], timeout=15).out
        values = dict(re.findall(r'^APT::Periodic::([\w-]+)\s+"([^"]*)";', dump, re.M))
        if values.get("Unattended-Upgrade", "0") not in ("0", "") and values.get("Update-Package-Lists", "0") not in ("0", ""):
            return self.make("auto_updates", "pass", "Security updates install automatically (unattended-upgrades).")
        return self.make("auto_updates", "fail", "unattended-upgrades is installed but turned off.", how, None,
                         "sudo dpkg-reconfigure -plow unattended-upgrades")

    def screen_lock(self) -> SettingCheck | None:
        if not self.runner.which("gsettings"):
            return None
        enabled = self.runner.run(["gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled"], timeout=15)
        if not enabled.ok:
            return None                                # no GNOME desktop here
        how = "In Settings > Privacy > Screen Lock (or Settings > Power), turn on Automatic Screen Lock and set Blank Screen Delay to a few minutes."
        if enabled.out.strip() != "true":
            return self.make("screen_lock", "fail", "Automatic screen lock is off.", how, None, LOCK_TERMINAL)
        idle = gvariant_int(self.runner.run(["gsettings", "get", "org.gnome.desktop.session", "idle-delay"], timeout=15).out)
        delay = gvariant_int(self.runner.run(["gsettings", "get", "org.gnome.desktop.screensaver", "lock-delay"],
                                             timeout=15).out) or 0
        if idle is None:
            return self.make("screen_lock", "unknown", "Couldn't read when the screen blanks.", how)
        return self.lock_result(idle or None, delay, None, how, LOCK_TERMINAL,
                                never="The screen never blanks by itself, so it never locks.")

    def system_protection(self) -> SettingCheck | None:
        flag = self.read("/sys/module/apparmor/parameters/enabled")
        if flag is None:
            return None
        if flag.strip().upper().startswith("Y"):
            return self.make("system_protection", "pass", "AppArmor is on: it limits what programs can reach.")
        return self.make("system_protection", "fail", "AppArmor is off.",
                         "Turn AppArmor back on: remove apparmor=0 from GRUB_CMDLINE_LINUX in /etc/default/grub, "
                         "run sudo update-grub, then restart.")

    def secure_boot(self) -> SettingCheck:
        how = "Secure Boot is turned on in the computer's firmware (UEFI) settings. The PC maker's support site explains how."
        if not self.path("/sys/firmware/efi").exists():
            return self.make("secure_boot", "unknown", "This computer starts in legacy BIOS mode, which has no Secure Boot.", how)
        try:
            data = self.path(SECURE_BOOT_VAR).read_bytes()
        except OSError:
            r = self.runner.run(["mokutil", "--sb-state"], timeout=15) if self.runner.which("mokutil") else None
            text = (r.out + r.err).lower() if r else ""
            if "secureboot enabled" in text:
                return self.make("secure_boot", "pass", "Secure Boot is on.")
            if "secureboot disabled" in text:
                return self.make("secure_boot", "fail", "Secure Boot is off.", how)
            return self.make("secure_boot", "unknown", "Couldn't read Secure Boot's status.", how)
        if data and data[-1] == 1:
            return self.make("secure_boot", "pass", "Secure Boot is on.")
        return self.make("secure_boot", "fail", "Secure Boot is off.", how)

    def auto_login(self) -> SettingCheck | None:
        gdm = self.read("/etc/gdm3/custom.conf")
        lightdm = self.read("/etc/lightdm/lightdm.conf")
        if gdm is None and lightdm is None:
            return None                                # no desktop login screen
        user = None
        if gdm and (ini_value(gdm, "daemon", "AutomaticLoginEnable") or "").lower() == "true":
            user = ini_value(gdm, "daemon", "AutomaticLogin") or "an account"
        if lightdm and ini_value(lightdm, "Seat:*", "autologin-user"):
            user = ini_value(lightdm, "Seat:*", "autologin-user")
        if user:
            return self.make("auto_login", "fail", f"The computer logs in as {user} without a password when it starts.",
                             "Turn off Automatic Login in Settings > Users (unlock it first).")
        return self.make("auto_login", "pass", "A password is needed to log in after a restart.")

    def admin_account(self) -> SettingCheck:
        groups = self.runner.run(["id", "-Gn"], timeout=15).out.split()
        admin = [g for g in ("sudo", "admin", "wheel") if g in groups]
        if admin:
            return self.make("admin_account", "warn", "Your account can use sudo (it's an administrator).",
                             "If your company or audit asks for it: create a separate admin account, then remove this "
                             "one from the sudo group in Settings > Users (Account Type: Standard).")
        # Rights given directly in /etc/sudoers.d can't be read without admin rights, so say only what was seen.
        return self.make("admin_account", "pass", "Your account isn't in the sudo or admin group.")

    def _remote(self) -> list[str]:
        if not hasattr(self, "_remote_cache"):
            r = self.runner.run(["ss", "-ltnH"], timeout=15)
            self._remote_cache = listening(r.out.splitlines(), REMOTE_PORTS, 3, ":") if r.ok else None
        return self._remote_cache or []

    def remote_access(self) -> SettingCheck:
        found = self._remote()
        if self._remote_cache is None:
            return self.make("remote_access", "unknown", "Couldn't list network services.")
        if found:
            return self.make("remote_access", "warn", f"{', '.join(found)} {'is' if len(found) == 1 else 'are'} on, "
                             "so other computers can connect to this one.",
                             "If you don't use it, turn it off: for SSH, sudo systemctl disable --now ssh; for the "
                             "others, Settings > System > Remote Desktop or Sharing.")
        return self.make("remote_access", "pass", "No SSH, remote desktop or file sharing is reachable from the network.")
