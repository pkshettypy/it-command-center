# IT Command Center

An early-stage startup idea, and the pilots built for it: an AI "command center" that lets a company see and control everything IT owns, including people's access, devices, software licenses, SaaS tools and spend.

## The idea in plain terms

Growing tech companies lose track of their own IT. People leave and keep their logins. Paid seats sit unused. Employees sign up for AI tools nobody approved. Laptops go unmanaged. The information is spread across a dozen admin consoles, so it gets checked with spreadsheets and memory, if at all.

The full vision (one place to see and fix everything) is too broad to start with. The research points to a narrower first product:

**An "IT X-ray" for 50 to 1,000 person tech companies.** Connect your systems, and within minutes it shows you:

- **Wasted licenses:** paid seats nobody has used in months.
- **Shadow AI tools:** AI apps people signed up for without IT knowing.
- **Ex-employee access:** people who left but can still get in.
- **Unmanaged devices:** laptops and phones IT doesn't control.

Then AI agents prepare the fixes, but **a person approves every change, every change can be undone, and every step is logged.** Managed service providers (MSPs) who run IT for many small companies are a second sales channel.

## What's in this repo

```
research/
  AI IT command center idea.md        Full research report: problem, market, competitors, verdict
  notes - AI IT command center idea/
    market_size_trends.md             Market size and trends
    competitive_landscape.md          Who else is doing this
    buyers_gtm_business_model.md      Who buys, how to sell, pricing
    agentic_ai_feasibility_risks.md   What AI agents can safely do today, and the risks
pilot/
  offboard-sweep/                     First pilot: a working Python app (FastAPI) with tests
  offboard-sweep-dashboard.png        Screenshot of the pilot's dashboard
  device-check/                       Second pilot: scans this Mac for outdated and vulnerable software
```

## Pilot 1: Offboard Sweep

The first slice of the X-ray. It finds people who left but still have access, accounts nobody in HR owns, and paid seats nobody uses, across **Google Workspace, Slack and GitHub**. Fixes are reversible only (suspend, deactivate, remove from org; never delete), need a person's approval, and are recorded in a tamper-evident log.

![Offboard Sweep dashboard](pilot/offboard-sweep-dashboard.png)

### Run it in one minute (demo data, no accounts needed)

Requires Python 3.10+.

```bash
cd pilot/offboard-sweep
pip install -r requirements.txt
python -m offboard_sweep
# open http://127.0.0.1:8700, type your name, press "Run scan"
```

Run the tests:

```bash
cd pilot/offboard-sweep
python -m pytest -q
```

To point it at your real company systems, copy `.env.example` to `.env` and fill in your own credentials (never commit `.env`; it is git-ignored). Full setup, safety design and known limits are in [pilot/offboard-sweep/README.md](pilot/offboard-sweep/README.md).

## Pilot 2: Device Check

The second slice of the X-ray, and the first for devices. Open it and it scans the Mac it runs on straight away. There's nothing to upload or configure.

- **Finds:** outdated macOS, apps, Homebrew tools, and Python and Node.js packages, plus packages with published security issues (from OSV.dev).
- **Suggests:** a ranked to-do list. Security issues come first, then small updates that can be done in one batch, then major upgrades to review one at a time.
- **Alerts:** a macOS notification when a scan finds something new. It can also scan at login and every morning.
- **Upgrades:** only after you approve. It shows the exact command first, makes one change at a time, checks the version again just before acting, and offers undo where the package manager allows it (pip, npm).

### Run it (macOS, Python 3.10+)

```bash
cd pilot/device-check
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m device_check
# the browser opens http://127.0.0.1:8710 and the scan starts on its own
```

Other commands:

```bash
.venv/bin/python -m device_check scan            # one scan in the terminal
.venv/bin/python -m device_check install-agent   # scan at login and every morning, with alerts
.venv/bin/python -m pytest -q                    # tests run against a fake machine
```

On a real Mac with 143 installed items, the first scan took about 15 seconds. It found 3 packages with known security issues, about 110 outdated items and 5 outdated apps. Full details, safety design and known limits are in [pilot/device-check/README.md](pilot/device-check/README.md).

## Status

Idea stage. The research is done and two pilots are built:

- **Offboard Sweep:** tested against demo data and mocked APIs, not yet against live company accounts.
- **Device Check:** runs on a real Mac. It's single-machine and macOS only for now. Next comes a small agent on each laptop that reports to one central dashboard, so IT sees every device.
