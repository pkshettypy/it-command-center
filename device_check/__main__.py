"""Usage:
  python -m device_check                 open the dashboard; it scans this Mac straight away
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
    if b:
        print(f"\n{b['headline']}")
        for i, p in enumerate(b["priorities"], 1):
            print(f"  {i}. {p['step']} ({p['why']})")


def cmd_install_agent() -> None:
    here = Path(__file__).resolve().parent.parent
    logs = here / "data"
    logs.mkdir(exist_ok=True)
    plist = {
        "Label": LABEL,
        "ProgramArguments": [sys.executable, "-m", "device_check", "scan"],
        "WorkingDirectory": str(here),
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
    print(f"Installed {AGENT}\nDevice Check will scan at login and at 9:30 every day, and alert you when something needs updating.")


def cmd_remove_agent() -> None:
    if AGENT.exists():
        subprocess.run(["launchctl", "unload", str(AGENT)], capture_output=True)
        AGENT.unlink()
        print(f"Removed {AGENT}")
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
    print(f"Device Check on {url} (scanning this Mac now)")
    uvicorn.run(create_app(svc), host=cfg.host, port=cfg.port, log_level="warning")


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    handlers = {"serve": cmd_serve, "scan": cmd_scan, "install-agent": cmd_install_agent,
                "remove-agent": cmd_remove_agent}
    if cmd not in handlers:
        print(__doc__)
        raise SystemExit(2)
    handlers[cmd]()


if __name__ == "__main__":
    main()
