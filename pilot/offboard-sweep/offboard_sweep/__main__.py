"""Usage:
  python -m offboard_sweep            start the dashboard on http://127.0.0.1:8700
  python -m offboard_sweep scan       run one scan and print the brief (for cron)
"""
from __future__ import annotations

import os
import sys


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "scan":
        from .config import load_config
        from .service import Service

        snap = Service(load_config()).run_scan("cli")
        s, b = snap["summary"], snap["brief"]
        print(f"{s['accounts']} accounts in {s['systems']} systems, {s['findings']} findings, "
              f"{s['leavers_with_access']} ex-employees with access, ~{s['monthly_waste']:.0f}/month in idle seats")
        if b:
            print(f"\n{b['headline']}\n{b['summary']}")
            for i, p in enumerate(b["priorities"], 1):
                print(f"  {i}. {p['step']} ({p['why']})")
        return
    import uvicorn

    from .app import create_app

    host = os.environ.get("OFFBOARD_SWEEP_HOST", "127.0.0.1")
    port = int(os.environ.get("OFFBOARD_SWEEP_PORT", "8700"))
    print(f"Offboard Sweep on http://{host}:{port}")
    uvicorn.run(create_app(), host=host, port=port)


if __name__ == "__main__":
    main()
