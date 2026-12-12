"""Usage:
  python -m device_check                 open the dashboard; it scans this computer straight away
  python -m device_check scan            scan once, print a summary, send an alert (no dashboard)
  python -m device_check install-agent   scan at login and every morning, with an alert if something needs updating
  python -m device_check remove-agent    stop the login/morning scan
"""
from __future__ import annotations

import os
import plistlib
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

LABEL = "com.itcommandcenter.devicecheck"
AGENT = Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"


def cmd_scan() -> None:
    from .config import load_config
    from .service import Service

    svc = Service(load_config())
    snap = svc.run_scan("scheduled" if os.environ.get("DEVICE_CHECK_SCHEDULED") else "cli")
    s, b = snap["summary"], snap["brief"]
    print(f"{s['installed']} installed items, {s['need_attention']} need attention, "
          f"{s['security']} with security issues, {s['system_updates']} system updates")
    for name, err in snap["errors"].items():
        print(f"  skipped {name}: {err}")
    if snap["settings"]:
        print(f"\nSecurity settings: {s['settings_ok']} of {s['settings_checked']} OK, "
              f"{s['settings_to_fix']} to fix, {s['settings_to_review']} to review")
        mark = {"fail": "FIX", "warn": "REVIEW", "unknown": "?", "ignored": "ignored", "pass": "ok"}
        for c in snap["settings"]:
            if c["status"] != "pass":
                print(f"  [{mark.get(c['status'], c['status'])}] {c['title']}: {c['found']}")
    sw = snap.get("sweep") or {}
    if sw:
        flagged = [c for c in snap["exposures"] if c["status"] in ("fail", "warn", "unknown")]
        checked = f"{sw['packages']} packages in {sw.get('projects', 0)} projects checked" if "packages" in sw else ""
        print(f"\nSecrets, packages and extensions: {len(flagged)} to look at" + (f" ({checked})" if checked else ""))
        for c in flagged:
            print(f"  [{mark.get(c['status'], c['status'])}] {c['title']}: {c['found']}")
        startup = [i for i in snap["extras"] if i["source"] == "startup"]
        disk = [i for i in snap["extras"] if i["source"] == "disk"]
        if startup:
            print(f"\nStarts at login: {len(startup)}")
            for i in startup:
                print(f"  {i['name']}" + (f" ({i['note']})" if i.get("note") else ""))
        if disk:
            print(f"\nSpace you can free:")
            for i in disk:
                print(f"  {i['installed']:>9}  {i['name']}")
    if b:
        print(f"\n{b['headline']}")
        for i, p in enumerate(b["priorities"], 1):
            print(f"  {i}. {p['step']} ({p['why']})")


HERE = Path(__file__).resolve().parent.parent
SYSTEMD = Path.home() / ".config" / "systemd" / "user"
WIN_TASKS = ("DeviceCheck at logon", "DeviceCheck daily")


def cmd_install_agent() -> None:
    """Scan at login and every day at 9:30, with an alert when something needs updating."""
    from .platforms import current

    from .config import load_config

    logs = load_config().data_dir
    logs.mkdir(parents=True, exist_ok=True)
    kind = current()
    if kind == "mac":
        plist = {
            "Label": LABEL,
            "ProgramArguments": [sys.executable, "-m", "device_check", "scan"],
            "WorkingDirectory": str(HERE),
            "EnvironmentVariables": {"DEVICE_CHECK_SCHEDULED": "1",
                                     "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"},
            "RunAtLoad": True,
            "StartCalendarInterval": {"Hour": 9, "Minute": 30},
            "StandardOutPath": str(logs / "agent.log"),
            "StandardErrorPath": str(logs / "agent.log"),
        }
        AGENT.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["launchctl", "unload", str(AGENT)], capture_output=True)
        with AGENT.open("wb") as fh:
            plistlib.dump(plist, fh)
        subprocess.run(["launchctl", "load", str(AGENT)], check=True)
        where = str(AGENT)
    elif kind == "linux":
        SYSTEMD.mkdir(parents=True, exist_ok=True)
        (SYSTEMD / "device-check.service").write_text(
            "[Unit]\nDescription=Device Check scan\n\n[Service]\nType=oneshot\n"
            f"WorkingDirectory={HERE}\nEnvironment=DEVICE_CHECK_SCHEDULED=1\n"
            f"ExecStart={sys.executable} -m device_check scan\n")
        (SYSTEMD / "device-check.timer").write_text(
            "[Unit]\nDescription=Device Check scan at login and every morning\n\n[Timer]\n"
            "OnStartupSec=2min\nOnCalendar=*-*-* 09:30:00\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n")
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "--user", "enable", "--now", "device-check.timer"], check=True)
        where = str(SYSTEMD / "device-check.timer")
    else:
        script = logs / "scheduled-scan.cmd"
        script.write_text(f'@echo off\r\ncd /d "{HERE}"\r\nset DEVICE_CHECK_SCHEDULED=1\r\n'
                          f'"{sys.executable}" -m device_check scan >> "{logs / "agent.log"}" 2>&1\r\n')
        for name, when in zip(WIN_TASKS, (["/SC", "ONLOGON"], ["/SC", "DAILY", "/ST", "09:30"])):
            subprocess.run(["schtasks", "/Create", "/F", "/TN", name, "/TR", f'"{script}"', *when], check=True,
                           capture_output=True)
        where = "Task Scheduler (" + ", ".join(WIN_TASKS) + ")"
    print(f"Installed: {where}\nDevice Check will scan at login and at 9:30 every day, "
          "and alert you when something needs updating.")


def cmd_remove_agent() -> None:
    from .platforms import current

    kind = current()
    if kind == "mac" and AGENT.exists():
        subprocess.run(["launchctl", "unload", str(AGENT)], capture_output=True)
        AGENT.unlink()
        print(f"Removed {AGENT}")
    elif kind == "linux" and (SYSTEMD / "device-check.timer").exists():
        subprocess.run(["systemctl", "--user", "disable", "--now", "device-check.timer"], capture_output=True)
        for f in ("device-check.timer", "device-check.service"):
            (SYSTEMD / f).unlink(missing_ok=True)
        subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True)
        print("Removed the systemd timer.")
    elif kind == "windows":
        for name in WIN_TASKS:
            subprocess.run(["schtasks", "/Delete", "/F", "/TN", name], capture_output=True)
        print("Removed the scheduled tasks.")
    else:
        print("No scheduled scan was installed.")


def cmd_serve() -> None:
    import uvicorn

    from .app import create_app
    from .config import load_config
    from .service import Service

    cfg = load_config()
    if cfg.host not in ("127.0.0.1", "localhost"):
        raise SystemExit("Device Check can run upgrades, so it only listens on 127.0.0.1.")
    svc = Service(cfg)
    url = f"http://{cfg.host}:{cfg.port}"

    def background() -> None:
        svc.start_scan("on open")
        if cfg.open_browser:
            time.sleep(1.0)
            webbrowser.open(url)
        while cfg.rescan_hours > 0:
            time.sleep(cfg.rescan_hours * 3600)
            if not svc.actions.busy():
                svc.start_scan("scheduled")

    threading.Thread(target=background, daemon=True).start()
    print(f"Device Check on {url} (scanning this computer now)")
    uvicorn.run(create_app(svc), host=cfg.host, port=cfg.port, log_level="warning")


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    if cmd in ("--version", "version"):
        from . import __version__
        print(f"device-check {__version__}")
        return
    handlers = {"serve": cmd_serve, "scan": cmd_scan, "install-agent": cmd_install_agent,
                "remove-agent": cmd_remove_agent}
    if cmd not in handlers:
        print(__doc__)
        raise SystemExit(2)
    handlers[cmd]()


if __name__ == "__main__":
    main()
