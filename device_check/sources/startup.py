"""What starts by itself when you log in: macOS launch agents and daemons, Windows Run keys
and Startup folders, Linux autostart entries. Each can be turned off and back on (Undo).
Nothing is deleted: macOS and Windows keep the entry and mark it off, the way System
Settings and Task Manager do; Linux gets the standard Hidden=true override."""
from __future__ import annotations

import json
import os
import plistlib
import re
import sys
from pathlib import Path

from ..models import Item
from ..runner import Runner
from .base import Source, SourceError

SAFE_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,200}$")


class StartupSource(Source):
    name = "startup"
    label = "Startup"
    batchable = False

    def removed_message(self, item: Item) -> str:
        if item.meta.get("remove_label") == "Move to Trash":
            return "Moved to the Trash."
        return "Turned off. It won't start at the next login."

    def undone_message(self, item: Item) -> str:
        return "Put back." if item.meta.get("remove_label") == "Move to Trash" else "Turned back on."

    def __init__(self, runner: Runner, kind: str, home: Path | None = None, roots: dict | None = None):
        super().__init__(runner)
        self.kind = kind
        self.home = home or Path.home()
        self.roots = roots or {}         # tests point these at folders with fake entries

    def available(self) -> bool:
        return True

    def collect(self) -> list[Item]:
        if self.kind == "mac":
            return self._mac()
        if self.kind == "windows":
            return self._windows()
        return self._linux()

    def _item(self, name: str, kind: str, publisher: str, flag: str, meta: dict) -> Item:
        return Item(source=self.name, kind=kind, name=name, installed="on", latest="on", managed_by=publisher,
                    note=flag, meta={**meta, "flag": flag, "remove_label": "Turn off"})

    # ---- macOS ---------------------------------------------------------------
    def _mac_dirs(self) -> list[tuple[Path, str]]:
        return self.roots.get("mac") or [(self.home / "Library/LaunchAgents", "user"),
                                         (Path("/Library/LaunchAgents"), "all"),
                                         (Path("/Library/LaunchDaemons"), "system")]

    def _mac_disabled(self, domain: str) -> dict[str, bool]:
        r = self.runner.run(["launchctl", "print-disabled", domain], timeout=15)
        return {m.group(1): m.group(2) in ("disabled", "true")
                for m in re.finditer(r'"([^"]+)"\s*=>\s*(\w+)', r.out)}

    def _publisher(self, program: str) -> tuple[str, str]:
        """(who signed it, flag) from codesign. Scripts and unsigned programs get a flag."""
        if not program or not Path(program).exists():
            return "", "missing"
        r = self.runner.run(["codesign", "-dv", "--verbose=2", program], timeout=15)
        text = r.out + r.err
        m = re.search(r"Authority=(?:Developer ID Application|Apple Mac OS Application Signing|"
                      r"Software Signing): ?([^\n(]+)", text)
        if m:
            return m.group(1).strip(), ""
        if "Authority=Apple" in text or "Platform identifier" in text:
            return "Apple", ""
        return "Not signed", "unsigned"

    def _mac(self) -> list[Item]:
        uid = os.getuid() if hasattr(os, "getuid") else 0
        disabled = {"user": self._mac_disabled(f"gui/{uid}"), "system": self._mac_disabled("system")}
        disabled["all"] = disabled["user"]
        items = []
        for folder, scope in self._mac_dirs():
            try:
                plists = sorted(folder.glob("*.plist"))
            except OSError:
                continue
            for path in plists:
                try:
                    data = plistlib.loads(path.read_bytes())
                except Exception:
                    continue
                label = str(data.get("Label") or path.stem)
                if label.startswith("com.apple.") or not SAFE_LABEL.match(label):
                    continue
                off = disabled[scope].get(label, bool(data.get("Disabled")))
                if off:
                    continue
                args = data.get("ProgramArguments") or []
                program = str(data.get("Program") or (args[0] if args else ""))
                app = re.search(r"/([^/]+)\.app/", program)
                meta = {"label": label, "plist": str(path), "program": program, "scope": scope,
                        "domain": "system" if scope == "system" else f"gui/{uid}"}
                kind = "launch_daemon" if scope == "system" else "launch_agent"
                brew = re.match(r"^homebrew\.mxcl\.(.+)$", label)
                if brew:                          # a Homebrew service: brew services turns it on and off
                    item = self._item(f"{brew.group(1)} (Homebrew service)", kind, "Homebrew", "",
                                      {**meta, "brew_service": brew.group(1)})
                else:
                    publisher, flag = self._publisher(program)
                    item = self._item(app.group(1) if app else (Path(program).name or label), kind, publisher, flag, meta)
                    if flag == "missing" and scope == "user":
                        item.meta["remove_label"] = "Move to Trash"   # a leftover file: nothing to turn off
                items.append(item)
        return items

    # ---- Windows -------------------------------------------------------------
    LIST = r"""
$ErrorActionPreference = 'SilentlyContinue'
# Started from PowerShell 7, Windows PowerShell inherits 7's module path and can't load
# Get-AuthenticodeSignature; use the machine's own.
$env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
$out = @()
$sa = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
function Approved($hive, $sub, $name) { try { $v = (Get-ItemProperty -Path "$hive\$sa\$sub" -Name $name -ErrorAction Stop).$name; if ($v) { [int]$v[0] } else { $null } } catch { $null } }
function Exe($cmd) { if ($cmd -match '^\s*"([^"]+)"') { $matches[1] } elseif ($cmd -match '^\s*(\S+?\.exe)') { $matches[1] } else { ($cmd -split '\s+')[0] } }
function Pub($p) { try { $s = Get-AuthenticodeSignature -FilePath $p -ErrorAction Stop; if ($s.SignerCertificate -and [string]$s.Status -eq 'Valid') { $s.SignerCertificate.GetNameInfo('SimpleName', $false) } elseif ([string]$s.Status -eq 'NotSigned') { 'NOTSIGNED' } else { '' } } catch { '' } }
$keys = @(@('HKCU:', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'Run', 'user'),
          @('HKLM:', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'Run', 'machine'),
          @('HKLM:', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'Run32', 'machine'))
foreach ($r in $keys) {
  $k = Get-Item -Path $r[1]; if (-not $k) { continue }
  foreach ($n in $k.GetValueNames()) {
    if (-not $n) { continue }
    $c = [string]$k.GetValue($n); $e = [Environment]::ExpandEnvironmentVariables((Exe $c))
    $out += [pscustomobject]@{ scope = $r[3]; kind = 'run'; approved_key = ($r[0] + '\' + $sa + '\' + $r[2]); name = $n; command = $c
                               exe = $e; exists = [bool](Test-Path -LiteralPath $e); publisher = (Pub $e); approved = (Approved $r[0] $r[2] $n) } } }
$folders = @(@([Environment]::GetFolderPath('Startup'), 'user', 'HKCU:'), @([Environment]::GetFolderPath('CommonStartup'), 'machine', 'HKLM:'))
foreach ($f in $folders) {
  if (-not $f[0]) { continue }
  Get-ChildItem -LiteralPath $f[0] -File | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
    $t = $_.FullName
    if ($_.Extension -eq '.lnk') { try { $t = (New-Object -ComObject WScript.Shell).CreateShortcut($_.FullName).TargetPath } catch {} }
    $out += [pscustomobject]@{ scope = $f[1]; kind = 'folder'; approved_key = ($f[2] + '\' + $sa + '\StartupFolder'); name = $_.Name
                               command = $_.FullName; exe = $t; exists = [bool](Test-Path -LiteralPath $t); publisher = (Pub $t)
                               approved = (Approved $f[2] 'StartupFolder' $_.Name) } } }
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""

    def _windows_entries(self) -> list[dict]:
        r = self.runner.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", self.LIST], timeout=120)
        if not r.ok:
            raise SourceError((r.err.strip().splitlines() or ["couldn't list startup programs"])[0])
        data = json.loads(r.out or "[]")
        return [data] if isinstance(data, dict) else list(data or [])

    @staticmethod
    def _enabled(approved) -> bool:
        """Task Manager's on/off mark: an even first byte (2, 6) or none means on, odd (3, 7) means off."""
        return approved is None or int(approved) % 2 == 0

    def _windows(self) -> list[Item]:
        items = []
        for e in self._windows_entries():
            publisher = str(e.get("publisher") or "")
            if not self._enabled(e.get("approved")) or publisher == "Microsoft Windows":   # Windows' own parts
                continue
            name = str(e.get("name", "")).removesuffix(".lnk")
            # Only "NotSigned" from Windows counts as unsigned; a lookup that failed is just unknown.
            flag = "missing" if not e.get("exists") else ("unsigned" if publisher == "NOTSIGNED" else "")
            shown = "Not signed" if publisher == "NOTSIGNED" else publisher
            items.append(self._item(name, e.get("kind", "run"), shown, flag, {"value": e.get("name"), "approved_key": e.get("approved_key"),
                                           "program": e.get("exe") or e.get("command"), "scope": e.get("scope"),
                                           "command": e.get("command")}))
        return items

    @staticmethod
    def _ps_quote(s: str) -> str:
        return "'" + str(s).replace("'", "''") + "'"    # PowerShell single quotes: only ' needs doubling

    def _approve(self, item: Item, on: bool) -> list[str]:
        key, value = self._ps_quote(item.meta["approved_key"]), self._ps_quote(item.meta["value"])
        first = 2 if on else 3
        script = (f"$ErrorActionPreference = 'Stop'; $p = {key}; "
                  "if (-not (Test-Path $p)) { New-Item -Path $p -Force | Out-Null }; "
                  f"Set-ItemProperty -Path $p -Name {value} -Type Binary "
                  f"-Value ([byte[]]({first},0,0,0,0,0,0,0,0,0,0,0))")
        return ["powershell", "-NoProfile", "-NonInteractive", "-Command", script]

    # ---- Linux ---------------------------------------------------------------
    def _linux_dirs(self) -> tuple[Path, list[Path]]:
        user = Path(os.environ.get("XDG_CONFIG_HOME") or self.home / ".config") / "autostart"
        return self.roots.get("linux_user", user), self.roots.get("linux_system", [Path("/etc/xdg/autostart")])

    @staticmethod
    def _desktop(path: Path) -> dict[str, str]:
        out, entry = {}, False
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                s = line.strip()
                if s.startswith("["):
                    entry = s == "[Desktop Entry]"
                elif entry and "=" in s and not s.startswith("#"):
                    k, v = s.split("=", 1)
                    out.setdefault(k.strip(), v.strip())
        except OSError:
            pass
        return out

    def _linux_effective(self) -> dict[str, tuple[Path, dict, bool]]:
        """{file name: (file to act on, entry, from the system folder)} after user overrides."""
        user, systems = self._linux_dirs()
        found: dict[str, tuple[Path, dict, bool]] = {}
        for folder in systems:
            for f in sorted(folder.glob("*.desktop")) if folder.is_dir() else []:
                found.setdefault(f.name, (f, self._desktop(f), True))
        for f in sorted(user.glob("*.desktop")) if user.is_dir() else []:
            system = found.get(f.name)
            found[f.name] = (system[0] if system else f, self._desktop(f), bool(system))
        return found

    @staticmethod
    def _linux_on(entry: dict) -> bool:
        return not (entry.get("Hidden", "").lower() == "true" or entry.get("NoDisplay", "").lower() == "true"
                    or entry.get("X-GNOME-Autostart-enabled", "").lower() == "false")

    def _linux(self) -> list[Item]:
        items = []
        for fname, (path, entry, system) in self._linux_effective().items():
            if not self._linux_on(entry):
                continue
            exe = (entry.get("Exec", "").split() or [""])[0]
            from shutil import which
            program = exe if exe.startswith("/") else (which(exe) or exe)
            flag = "missing" if exe and exe.startswith("/") and not Path(exe).exists() else ""
            items.append(self._item(entry.get("Name") or fname.removesuffix(".desktop"), "autostart",
                                    "System" if system else "", flag,
                                    {"file": str(path), "program": program, "scope": "system" if system else "user"}))
        return items

    # ---- actions -------------------------------------------------------------
    def undo_after_uninstall(self, item: Item, output: str) -> list[str] | None:
        trashed = output.strip().splitlines()[-1] if output.strip() else ""
        if item.meta.get("remove_label") != "Move to Trash" or not trashed:
            return None
        return [sys.executable, "-m", "device_check.helpers", "restore", trashed, item.meta["plist"]]

    def current_version(self, item: Item) -> str | None:
        """'on' while it still starts at login, None once it's off or gone."""
        try:
            if self.kind == "mac":
                label, domain = item.meta.get("label"), item.meta.get("domain", "")
                if not Path(item.meta.get("plist", "")).exists():
                    return None
                if item.meta.get("remove_label") == "Move to Trash":
                    return "on"
                return None if self._mac_disabled(domain).get(label) else "on"
            if self.kind == "windows":
                for e in self._windows_entries():
                    if e.get("name") == item.meta.get("value") and e.get("approved_key") == item.meta.get("approved_key"):
                        return "on" if self._enabled(e.get("approved")) else None
                return None
            for fname, (path, entry, _) in self._linux_effective().items():
                if str(path) == item.meta.get("file"):
                    return "on" if self._linux_on(entry) else None
        except (OSError, ValueError, SourceError):
            return None
        return None

    def uninstall_for(self, item: Item):
        what = f"Stop {item.name} from starting by itself at login."
        if self.kind == "mac":
            label, domain = item.meta.get("label", ""), item.meta.get("domain", "")
            if item.meta.get("brew_service"):
                name = item.meta["brew_service"]
                if not SAFE_LABEL.match(name):
                    raise SourceError("Unusual name; use brew services stop yourself.")
                return (["brew", "services", "stop", name], ["brew", "services", "start", name],
                        f"Stop the {name} service and keep it from starting at login (brew services stop {name}).",
                        f"Undo starts it again (brew services start {name}).")
            if item.meta.get("remove_label") == "Move to Trash":
                return ([sys.executable, "-m", "device_check.helpers", "trash", item.meta["plist"]], None,
                        f"Move the leftover file {Path(item.meta['plist']).name} to the Trash. The program it "
                        "started is already gone, so nothing stops working.",
                        "Undo puts it back, as long as the Trash hasn't been emptied.")
            if not SAFE_LABEL.match(label):
                raise SourceError("Unusual name; turn it off in System Settings > General > Login Items instead.")
            target = f"{domain}/{label}"
            off = ["sh", "-c", 'launchctl bootout "$1" 2>/dev/null; launchctl disable "$1"', "sh", target]
            on = ["sh", "-c", 'launchctl enable "$1" && { launchctl bootstrap "$2" "$3" 2>/dev/null; true; }',
                  "sh", target, domain, item.meta.get("plist", "")]
            if domain == "system":
                off, on = ["sudo", "-n", *off], ["sudo", "-n", *on]
                what += " It runs for all users, so it needs your admin password (Run in Terminal)."
            return (off, on, what + " It stops now, and its file stays, so Undo turns it back on.",
                    "Undo turns it back on.")
        if self.kind == "windows":
            if not item.meta.get("approved_key") or not item.meta.get("value"):
                raise SourceError("Turn it off in Task Manager > Startup apps instead.")
            extra = " It's set for all users, so Windows asks for permission." if item.meta.get("scope") == "machine" else ""
            return (self._approve(item, False), self._approve(item, True),
                    what + " Same as turning it off in Task Manager > Startup apps; it keeps running until you "
                           "sign out." + extra, "Undo turns it back on.")
        file = item.meta.get("file", "")
        if not file.endswith(".desktop"):
            raise SourceError("Turn it off in your desktop's Startup Applications instead.")
        py = [sys.executable, "-m", "device_check.helpers"]
        return ([*py, "autostart-off", file], [*py, "autostart-on", file],
                what + " Adds Hidden=true in your own autostart folder; the original stays as it is.",
                "Undo turns it back on.")
