# Offboard Sweep (pilot)

Finds people who have left the company but still have access, accounts that nobody in HR owns, and paid seats nobody uses. Then it fixes them safely: a person approves every change, every change can be undone, and every step is logged.

This is the first piece of the larger "IT command center" idea. It solves one boring, unsolved-in-practice problem very well.

## Why this problem

- Around 8 in 10 former employees keep access to at least one company account (Sagiss, Oct 2026).
- 36% of SaaS licenses go unused (Zylo 2026 SaaS Management Index).
- Offboarding is spread across many admin consoles, so it gets missed. Big suites fix it for big companies. 50–1,000 person tech companies mostly use spreadsheets and memory.

## Try it in 1 minute (demo data, no setup)

```bash
pip install -r requirements.txt
python -m offboard_sweep
# open http://127.0.0.1:8700, type your name, press "Run scan"
```

The demo company "Acme Labs" has 12 people. Two left and kept their Google, Slack and GitHub access (one is a GitHub and Google admin). One left 4 months ago and is still in Slack. There's an unknown contractor, an old intern in GitHub, a shared mailbox and two idle seats. Press **Prepare fix**, read what will happen, **Approve and run**, then **Undo**. Run the scan again to see the finding disappear and come back. The **Activity log** tab shows every step.

## Use it on your company

1. Export your HR list to CSV (see `examples/roster.csv`). Only `email` is required. `status` is `active` or `left`, `end_date` is `YYYY-MM-DD`, and `github_login` links GitHub accounts to people.
2. Copy `.env.example` to `.env` and fill in the systems you have:
   - **Google Workspace:** a service account with domain-wide delegation for `https://www.googleapis.com/auth/admin.directory.user`, impersonating an admin. For a read-only trial, grant `…/admin.directory.user.readonly` instead; scans work and fixes will fail safely.
   - **Slack:** a bot token with `users:read` and `users:read.email`. To deactivate users you also need a SCIM token, which Slack only offers on Business+ and Enterprise Grid. Without it, Slack findings are flagged for a person to handle.
   - **GitHub:** a token with organization Members read and write, plus `GITHUB_ORG`.
   - **Claude (optional):** an Anthropic API key. Claude then writes the scan brief, grouped by person and ordered by risk. Without a key, built-in rules write it.
3. Run `set -a; source .env; set +a; python -m offboard_sweep`.
4. For a nightly report without the dashboard, run `python -m offboard_sweep scan` from cron.

**Start read-only.** Run scans for a week before you give it write access.

## What it checks

| Finding | Severity | Automatic fix |
|---|---|---|
| Someone who left still has an active account | High. Critical if it's an admin account, or if it was used after they left | Google: suspend. Slack: deactivate (needs SCIM). GitHub: remove from org |
| Account that matches nobody in HR | Medium | None. A person decides |
| Paid seat unused for 60+ days | Low | None. Ask the owner first |
| Someone leaves within 14 days | Info | None. It's a reminder |

## Safety design

- **A person approves every action.** Nothing runs on its own.
- **Only reversible actions.** It suspends, deactivates or removes from an org. It never deletes anything. Undo is one click.
- **Fresh check before acting.** Right before running, it re-reads the account. If someone already changed it, nothing happens.
- **Protected accounts.** Accounts listed in `OFFBOARD_SWEEP_PROTECTED_EMAILS` never get actions.
- **Rate limit** on actions per hour.
- **Tamper-evident log.** Each entry carries the hash of the one before it, and the Activity log tab shows whether the chain is intact.
- **Claude cannot act.** It only writes the brief. It can only cite real finding IDs, and connected-system data is passed to it as untrusted data.
- **Local only by default.** The dashboard listens on 127.0.0.1 and has no login. Don't expose it to a network as is.

## Known limits of the pilot

- Undoing a GitHub removal sends a fresh invite. The person must accept it, and team memberships must be re-added by hand.
- Slack doesn't expose last-active time on standard plans, so Slack seats are only checked against HR, not for inactivity.
- Seat prices are your estimates, not your invoices.
- One admin, no login, and state is a local JSON file. These are fine for a pilot, not for a product.
- The Google, Slack and GitHub connectors are tested against mocked APIs, not live accounts. Expect small fixes on first real use.

## Project layout

```
offboard_sweep/
  connectors/   google_workspace.py  slack.py  github.py  demo.py
  roster.py     HR CSV loader
  engine.py     matching rules and findings
  planner.py    Claude brief, with a rule-based fallback
  actions.py    propose / approve / run / undo, with the safety rules
  audit.py      hash-chained activity log
  service.py    state and orchestration
  app.py        FastAPI JSON API, plus static/index.html
tests/          17 tests: rules, actions, undo, audit tampering, connectors, Claude brief
```

Run the tests with `python -m pytest -q`.

## Next steps after the pilot

1. Run it read-only on 3–5 friendly companies. Measure how many leaver accounts it finds per 100 employees.
2. Add Microsoft 365 / Entra ID, Okta, Atlassian, Notion, Zoom and AWS IAM. These are the next most-asked systems.
3. Pull the HR list straight from an HR system (BambooHR, Keka, Darwinbox, Rippling) instead of a CSV, and trigger the sweep when someone's leaving date is set.
4. Send approvals to Slack or Teams so the fix is one tap.
5. Add a per-employee monthly price, and a white-label report for managed IT service providers.
