# IT Command Center

An early-stage startup idea, and the first pilot built for it: an AI "command center" that lets a company see and control everything IT owns, including people's access, devices, software licenses, SaaS tools and spend.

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
```

## The pilot: Offboard Sweep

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

## Status

Idea stage. The research is done and one pilot is built and tested against demo data and mocked APIs, not yet against live company accounts.
