"""Everything that differs between macOS, Windows and Linux, in one place:
the OS name, opening things, opening a terminal with a command, and notifications.
Text always goes in as arguments or environment variables, never pasted into scripts."""
from __future__ import annotations

import platform
import shlex
import subprocess
import sys
from pathlib import Path

from .runner import Runner


def current() -> str:
    if sys.platform == "darwin":
        return "mac"
    if sys.platform.startswith("win"):
        return "windows"
    return "linux"


def os_label() -> str:
    kind = current()
    if kind == "mac":
        return f"macOS {platform.mac_ver()[0]}".strip()
    if kind == "windows":
        release, version = platform.release(), platform.version()
        try:
            build = int(version.split(".")[2])
        except (IndexError, ValueError):
            build = 0
        return f"Windows {'11' if build >= 22000 else release} (build {build})" if build else f"Windows {release}"
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.platform()


def open_argv(target: str) -> list[str]:
    """Open a file, app, folder or URL with whatever the system uses."""
    kind = current()
    if kind == "mac":
        return ["open", target]
    if kind == "windows":
        return ["explorer.exe", target]
    return ["xdg-open", target]


def shell_join(cmd: list[str]) -> str:
    return subprocess.list2cmdline(cmd) if current() == "windows" else shlex.join(cmd)


# ---- terminal ------------------------------------------------------------
MAC_TERMINAL = ["-e", "on run argv", "-e", 'tell application "Terminal"', "-e", "activate",
                "-e", "do script (item 1 of argv)", "-e", "end tell", "-e", "end run"]
LINUX_TERMINALS = [
    ("gnome-terminal", ["--", "bash", "-c"]),
    ("x-terminal-emulator", ["-e", "bash", "-c"]),
    ("konsole", ["-e", "bash", "-c"]),
    ("xterm", ["-e", "bash", "-c"]),
]
# Opens an administrator PowerShell (Windows asks for permission) with the command typed in.
WINDOWS_ADMIN_SHELL = ("Start-Process powershell -Verb RunAs -ArgumentList "
                       "'-NoExit','-Command',$env:DEVICE_CHECK_CMD")


def open_terminal(runner: Runner, command: str) -> bool:
    """Show a terminal with `command` ready to run. The person types any password there."""
    kind = current()
    if kind == "mac":
        return runner.run(["osascript", *MAC_TERMINAL, command], timeout=30).ok
    if kind == "windows":
        return runner.spawn(["powershell", "-NoProfile", "-Command", WINDOWS_ADMIN_SHELL],
                            env={"DEVICE_CHECK_CMD": command})
    keep_open = f"{command}; echo; read -r -p 'Done. Press Enter to close.' _"
    for exe, args in LINUX_TERMINALS:
        if runner.which(exe):
            return runner.spawn([exe, *args, keep_open])
    return False


# ---- notifications -------------------------------------------------------
MAC_NOTIFY = ["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
              "-e", "end run"]
WINDOWS_TOAST = (
    "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;"
    "$t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
    "$n = $t.GetElementsByTagName('text');"
    "$n.Item(0).AppendChild($t.CreateTextNode($env:DEVICE_CHECK_TITLE)) | Out-Null;"
    "$n.Item(1).AppendChild($t.CreateTextNode($env:DEVICE_CHECK_MSG)) | Out-Null;"
    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
    "'{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe')"
    ".Show([Windows.UI.Notifications.ToastNotification]::new($t))"
)


def notify(runner: Runner, title: str, message: str) -> None:
    kind = current()
    if kind == "mac":
        runner.run(["osascript", *MAC_NOTIFY, title, message], timeout=15)
    elif kind == "windows":
        runner.run(["powershell", "-NoProfile", "-Command", WINDOWS_TOAST], timeout=30,
                   env={"DEVICE_CHECK_TITLE": title, "DEVICE_CHECK_MSG": message})
    elif runner.which("notify-send"):
        runner.run(["notify-send", "--app-name=Device Check", title, message], timeout=15)
