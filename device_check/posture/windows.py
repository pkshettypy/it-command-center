"""Windows security settings. One PowerShell call reads everything (PowerShell is slow to
start) and prints JSON; the decisions are made here in Python. Nothing needs admin rights:
where a cmdlet does (BitLocker), a value any user can read is used as well."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from ..models import SettingCheck
from .base import Checks

# Each value is read on its own, so one that fails leaves the others intact.
READ = r"""
$ErrorActionPreference = 'SilentlyContinue'
$o = [ordered]@{}
function R($p, $n) { try { (Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n } catch { $null } }
try { $b = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
      $o.bitlocker = @{ protection = [string]$b.ProtectionStatus; volume = [string]$b.VolumeStatus } } catch {}
try { $o.bitlocker_shell = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch {}
try { $f = Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop } catch { $f = Get-NetFirewallProfile }
if ($f) { $o.firewall = @($f | ForEach-Object { @{ name = [string]$_.Name; enabled = [string]$_.Enabled } }) }
try { $o.antivirus = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop |
      ForEach-Object { @{ name = [string]$_.displayName; state = [int]$_.productState } }) } catch {}
try { $m = Get-MpComputerStatus -ErrorAction Stop
      $o.defender = @{ antivirus = [bool]$m.AntivirusEnabled; realtime = [bool]$m.RealTimeProtectionEnabled;
                       age = [int]$m.AntivirusSignatureAge; mode = [string]$m.AMRunningMode } } catch {}
$o.no_auto_update = R 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate'
$o.paused_until = R 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' 'PauseUpdatesExpiryTime'
try { $o.update_service = [string](Get-Service wuauserv -ErrorAction Stop).StartType } catch {}
$d = 'HKCU:\Control Panel\Desktop'; $p = 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop'
$o.saver = @{ active = (R $p 'ScreenSaveActive'), (R $d 'ScreenSaveActive');
              secure = (R $p 'ScreenSaverIsSecure'), (R $d 'ScreenSaverIsSecure');
              timeout = (R $p 'ScreenSaveTimeOut'), (R $d 'ScreenSaveTimeOut') }
$o.inactivity = R 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs'
$o.sleep = (powercfg /q SCHEME_CURRENT SUB_SLEEP STANDBYIDLE 2>$null) -join "`n"
$o.console_lock = (powercfg /q SCHEME_CURRENT SUB_NONE CONSOLELOCK 2>$null) -join "`n"
$o.uac = R 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
$o.secure_boot = R 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
$o.auto_logon = R 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon'
$o.auto_logon_user = R 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'DefaultUserName'
try { $o.guest = [bool](Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1).Enabled } catch {}
$o.groups = (whoami /groups /fo csv /nh 2>$null) -join "`n"
$o.rdp_denied = R 'HKLM:\System\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
ConvertTo-Json -InputObject $o -Depth 4 -Compress
"""

SETTINGS = {
    "encryption": "ms-settings:deviceencryption", "security": "ms-settings:windowsdefender",
    "updates": "ms-settings:windowsupdate", "lock": "ms-settings:lockscreen",
    "users": "ms-settings:otherusers", "remote": "ms-settings:remotedesktop",
}
ADMINS = "S-1-5-32-544"     # the local Administrators group, same in every language


def power_values(text: str) -> tuple[int, int] | None:
    """`powercfg /q` for one setting: its plugged-in and on-battery values are the last two
    hex numbers. Read that way because the labels around them are translated."""
    nums = re.findall(r"0x([0-9a-fA-F]{8})", text or "")
    if len(nums) < 2:
        return None
    return int(nums[-2], 16), int(nums[-1], 16)


def first(values) -> object:
    """Policy value if set, else the person's own (the script reads both, policy first)."""
    if isinstance(values, list):
        return next((v for v in values if v not in (None, "")), None)
    return values


def as_int(value) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


class WindowsChecks(Checks):
    CHECKS = ("disk_encryption", "firewall", "auto_updates", "screen_lock", "malware_protection",
              "system_protection", "secure_boot", "auto_login", "guest_account", "admin_account", "remote_access")

    def __init__(self, *args, now: datetime | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.now = now
        self.data: dict = {}

    def run(self) -> list[SettingCheck]:
        r = self.runner.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", READ], timeout=120)
        try:
            self.data = json.loads(r.out or "{}") if r.ok else {}
        except ValueError:
            self.data = {}
        if not self.data:
            reason = (r.err.strip().splitlines() or ["PowerShell gave no answer"])[0]
            raise RuntimeError(f"couldn't read Windows settings: {reason}")
        return super().run()

    def disk_encryption(self) -> SettingCheck:
        how = ("Turn on Device encryption in Settings > Privacy & security > Device encryption, or BitLocker in "
               "Control Panel > BitLocker Drive Encryption on Windows Pro. Save the recovery key somewhere safe.")
        bl = self.data.get("bitlocker") or {}
        protection, volume = bl.get("protection", ""), bl.get("volume", "")
        if protection == "On":
            return self.make("disk_encryption", "pass", "BitLocker protects the system drive.")
        if volume == "EncryptionInProgress":
            return self.make("disk_encryption", "pass", "BitLocker is turning on: the drive is being encrypted.")
        if protection == "Off" and volume == "FullyEncrypted":
            return self.make("disk_encryption", "warn", "BitLocker is suspended: the drive is encrypted but the key "
                             "is stored in the clear until it's resumed.",
                             "Resume protection in Control Panel > BitLocker Drive Encryption.", SETTINGS["encryption"])
        if protection == "Off":
            return self.make("disk_encryption", "fail", "The system drive isn't encrypted.", how, SETTINGS["encryption"])
        # Without admin rights, the value File Explorer shows: 1 on, 2 off, 3 turning on.
        shell = as_int(self.data.get("bitlocker_shell"))
        if shell in (1, 3):
            return self.make("disk_encryption", "pass", "BitLocker protects the system drive."
                             if shell == 1 else "BitLocker is turning on: the drive is being encrypted.")
        if shell == 2:
            return self.make("disk_encryption", "fail", "The system drive isn't encrypted.", how, SETTINGS["encryption"])
        return self.make("disk_encryption", "unknown", "Couldn't read BitLocker's status.", how, SETTINGS["encryption"])

    def firewall(self) -> SettingCheck:
        profiles = self.data.get("firewall") or []
        if isinstance(profiles, dict):
            profiles = [profiles]
        if not profiles:
            return self.make("firewall", "unknown", "Couldn't read the firewall's status.")
        off = [p.get("name", "?") for p in profiles if str(p.get("enabled")).lower() in ("false", "0")]
        if off:
            return self.make("firewall", "fail", f"The firewall is off for {', '.join(off)} networks.",
                             "Turn it on in Windows Security > Firewall & network protection, for every network type.",
                             SETTINGS["security"], "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True")
        return self.make("firewall", "pass", "The firewall is on for every network type.")

    def auto_updates(self) -> SettingCheck:
        how = "In Settings > Windows Update, resume updates and leave automatic updates on."
        if str(self.data.get("update_service", "")).lower() == "disabled":
            return self.make("auto_updates", "fail", "The Windows Update service is turned off.", how,
                             SETTINGS["updates"], "Set-Service wuauserv -StartupType Manual")
        if as_int(self.data.get("no_auto_update")) == 1:
            return self.make("auto_updates", "fail", "Automatic updates are turned off by a policy on this computer.",
                             how + " If your company manages this computer, ask IT.", SETTINGS["updates"])
        paused = self.data.get("paused_until")
        if paused:
            try:
                until = datetime.fromisoformat(str(paused).replace("Z", "+00:00"))
                if until.tzinfo is None:
                    until = until.replace(tzinfo=timezone.utc)
                if until > (self.now or datetime.now(timezone.utc)):
                    return self.make("auto_updates", "fail", f"Updates are paused until {until.date().isoformat()}.",
                                     how, SETTINGS["updates"])
            except ValueError:
                pass
        return self.make("auto_updates", "pass", "Windows installs updates automatically.")

    def screen_lock(self) -> SettingCheck:
        how = ("In Settings > Accounts > Sign-in options, set “If you've been away, when should Windows require you "
               "to sign in again?” to “When PC wakes up from sleep”, and in Settings > System > Power set the PC "
               "to sleep after a few minutes, both plugged in and on battery. Or use a screen saver with "
               "“On resume, display logon screen” ticked.")
        starts: list[int] = []
        inactivity = as_int(self.data.get("inactivity"))
        if inactivity and inactivity > 0:
            starts.append(inactivity)
        saver = self.data.get("saver") or {}
        timeout = as_int(first(saver.get("timeout")))
        if first(saver.get("active")) in ("1", 1) and first(saver.get("secure")) in ("1", 1) and timeout:
            starts.append(timeout)
        sleep = power_values(self.data.get("sleep", ""))
        lock = power_values(self.data.get("console_lock", ""))
        locks_on_wake = lock is None or all(lock)          # 1 (or missing) means a password is needed on wake
        if sleep and all(sleep) and locks_on_wake:
            starts.append(max(sleep))
        if not starts and sleep is None:
            return self.make("screen_lock", "unknown", "Couldn't read the sleep and screen saver settings.", how,
                             SETTINGS["lock"])
        return self.lock_result(min(starts) if starts else None, 0, SETTINGS["lock"], how,
                                never="The PC never sleeps or locks by itself while it's plugged in or on battery.")

    def malware_protection(self) -> SettingCheck:
        how = "Turn on real-time protection in Windows Security > Virus & threat protection."
        products = self.data.get("antivirus") or []
        if isinstance(products, dict):
            products = [products]
        # productState: bit 0x1000 means turned on, bit 0x10 means virus definitions are out of date.
        on = [p for p in products if as_int(p.get("state")) and as_int(p["state"]) & 0x1000]
        defender = self.data.get("defender") or {}
        if on:
            names = ", ".join(sorted({p.get("name") or "Antivirus" for p in on}))
            stale = [p for p in on if as_int(p["state"]) & 0x10]
            if stale:
                return self.make("malware_protection", "warn", f"{names} is on, but its virus definitions are out of date.",
                                 "Open it and update its definitions.", SETTINGS["security"])
            return self.make("malware_protection", "pass", f"{names} is on and up to date.")
        if defender.get("antivirus") and defender.get("realtime"):
            age = as_int(defender.get("age")) or 0
            if age > 7:
                return self.make("malware_protection", "warn", f"Microsoft Defender is on, but its virus definitions "
                                 f"are {age} days old.", "Run Windows Update, or Virus & threat protection > "
                                 "Protection updates.", SETTINGS["security"])
            return self.make("malware_protection", "pass", "Microsoft Defender is on, with real-time protection.")
        if defender or products:
            return self.make("malware_protection", "fail", "No antivirus has real-time protection on.", how,
                             SETTINGS["security"])
        return self.make("malware_protection", "unknown", "Couldn't read the antivirus status.", how, SETTINGS["security"])

    def system_protection(self) -> SettingCheck:
        uac = as_int(self.data.get("uac"))
        if uac == 0:
            return self.make("system_protection", "fail", "User Account Control is off, so programs get full admin "
                             "rights without asking.",
                             "Turn on User Account Control: search the Start menu for “Change User Account Control "
                             "settings”, move the slider up to the default, then restart.")
        return self.make("system_protection", "pass", "User Account Control is on: programs ask before making changes.")

    def secure_boot(self) -> SettingCheck:
        value = as_int(self.data.get("secure_boot"))
        how = "Secure Boot is turned on in the computer's firmware (UEFI) settings. The PC maker's support site explains how."
        if value == 1:
            return self.make("secure_boot", "pass", "Secure Boot is on.")
        if value == 0:
            return self.make("secure_boot", "fail", "Secure Boot is off.", how)
        return self.make("secure_boot", "unknown", "This PC doesn't report Secure Boot (it may start in legacy BIOS mode).", how)

    def auto_login(self) -> SettingCheck:
        if str(self.data.get("auto_logon") or "").strip() == "1":
            user = self.data.get("auto_logon_user") or "an account"
            return self.make("auto_login", "fail", f"Windows signs in as {user} without a password when it starts.",
                             "Run netplwiz and tick “Users must enter a user name and password to use this computer”.")
        return self.make("auto_login", "pass", "A password is needed to sign in after a restart.")

    def guest_account(self) -> SettingCheck:
        guest = self.data.get("guest")
        if guest is True:
            return self.make("guest_account", "fail", "The built-in Guest account is on.",
                             "Turn it off from an administrator terminal.", None, "net user Guest /active:no")
        if guest is False:
            return self.make("guest_account", "pass", "The built-in Guest account is off.")
        return self.make("guest_account", "unknown", "Couldn't read the Guest account's status.")

    def admin_account(self) -> SettingCheck | None:
        groups = self.data.get("groups") or ""
        if not groups:
            return None
        if ADMINS in groups:
            return self.make("admin_account", "warn", "You're signed in with an administrator account.",
                             "If your company or audit asks for it: create a separate administrator account in "
                             "Settings > Accounts > Other users, then change this one to a Standard user. Windows "
                             "asks for the admin's password when something needs it.", SETTINGS["users"])
        return self.make("admin_account", "pass", "You're signed in with a standard account.")

    def remote_access(self) -> SettingCheck:
        denied = as_int(self.data.get("rdp_denied"))
        if denied == 0:
            return self.make("remote_access", "warn", "Remote Desktop is on, so other computers can connect to this one.",
                             "If you don't use it, turn it off in Settings > System > Remote Desktop.", SETTINGS["remote"])
        return self.make("remote_access", "pass", "Remote Desktop is off.")
