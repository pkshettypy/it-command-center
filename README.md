# Device Check

Open it and it scans the Mac it runs on, with nothing to upload or configure. It finds every app and package that's out of date or has a known security issue, suggests what to do first, sends a macOS alert, and upgrades things once you approve.

It answers one question for whoever looks after a laptop: what's installed, how far behind is it, and what should I fix first?

![Device Check dashboard: summary tiles, a suggested order of fixes, and a ranked list of outdated and vulnerable software](docs/dashboard.png)

## Run it

Requires macOS and Python 3.10+.

```bash
git clone git@github.com:pkshettypy/it-command-center.git
cd it-command-center
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m device_check
# your browser opens http://127.0.0.1:8710 and the scan starts on its own
```

Other commands:

```bash
.venv/bin/python -m device_check scan            # scan once in the terminal, no dashboard
.venv/bin/python -m device_check install-agent   # scan at login and at 9:30 every day, alert if anything needs updating
.venv/bin/python -m device_check remove-agent    # stop the scheduled scan
.venv/bin/python -m pytest -q                    # tests (fake machine, nothing on your Mac is touched)
```

## What it scans

| Where | How it reads it | How it knows the latest version | How it fixes it |
|---|---|---|---|
| macOS system updates | `softwareupdate -l` | Apple's update server | Opens System Settings > Software Update. Installing needs your password and usually a restart, so you press Update. |
| Apps in `/Applications` and `~/Applications` | Each app's `Info.plist` | Homebrew's public app catalog (formulae.brew.sh), cached for a day | Opens the app so its own updater runs |
| App Store apps | `_MASReceipt` inside the app | `mas outdated`, if [`mas`](https://github.com/mas-cli/mas) is installed | Opens the App Store's Updates page |
| Homebrew tools and apps | `brew list`, after `brew update` | `brew outdated` | `brew upgrade` |
| Python packages | `pip3 list` | `pip3 list --outdated` | `pip3 install name==version` |
| Node.js global packages | `npm ls -g` | `npm outdated -g` | `npm install -g name@version` |
| Known security issues (Python, npm) | Installed versions | [OSV.dev](https://osv.dev), Google's public vulnerability database | Upgrade, if a fixed version exists |

A missing tool (no npm, say) is shown as skipped, not as an error.

## How findings are ranked

| Finding | Severity |
|---|---|
| macOS update available | High |
| Package with a published vulnerability | High |
| Major version behind (e.g. 22 → 24) | Medium. Upgrade one at a time and test |
| Minor or patch version behind | Low. Safe to batch |
| Newer app version in the catalog | Low |

The suggestions at the top put these in order. **Upgrade all low-risk** runs every patch and minor upgrade, plus any upgrade that fixes a security issue. It shows you the full list before anything runs.

## Safety design

- **A person approves every change.** Scanning only reads. Upgrades run only after you press **Approve and run**, or confirm the low-risk batch list.
- **You see the exact command first**, and whether it can be undone.
- **One change at a time**, in the background, so the page stays usable.
- **Fresh check before acting.** Right before an upgrade it re-reads the installed version. If it changed since the scan, nothing runs.
- **Undo where it's real.** pip and npm upgrades can be undone with one click (it reinstalls the old version). Homebrew can't go back to an old version, and the page says so before you approve.
- **Pinned and protected items are never touched.** Homebrew pins are respected. Add your own names to `DEVICE_CHECK_PROTECTED`.
- **No shell.** Commands are run as argument lists, and package names with unusual characters are refused.
- **Other websites can't use it.** The dashboard only listens on 127.0.0.1, only answers to `localhost` names, and every API call needs a secret token created at launch.
- **Tamper-evident log.** Every scan, approval and result is chained by hash. The Activity log tab shows whether the chain is intact.
- **What leaves the machine:** package names and versions go to OSV.dev for the security check, and the public app catalog is downloaded. Nothing else. Turn either off below.

## Settings (all optional)

| Variable | Default | What it does |
|---|---|---|
| `DEVICE_CHECK_PORT` | `8710` | Dashboard port |
| `DEVICE_CHECK_PROTECTED` | empty | Comma list of names never to upgrade, e.g. `python@3.12,postgresql@16` |
| `DEVICE_CHECK_RESCAN_HOURS` | `6` | Rescan while the dashboard is open. `0` turns it off |
| `DEVICE_CHECK_NOTIFY` | `1` | macOS alert when a scan finds something new |
| `DEVICE_CHECK_BREW_UPDATE` | `1` | Run `brew update` before checking |
| `DEVICE_CHECK_VULN_LOOKUP` | `1` | Ask OSV.dev about known security issues |
| `DEVICE_CHECK_APP_CATALOG` | `1` | Download Homebrew's public app catalog |
| `DEVICE_CHECK_PIP` | `pip3` | Which pip to check |
| `DEVICE_CHECK_OPEN_BROWSER` | `1` | Open the dashboard when it starts |
| `DEVICE_CHECK_DATA_DIR` | `./data` | State, log and catalog cache |

## Known limits

- macOS only. Windows (winget) and Linux (apt, dnf) are next.
- One machine, one person. There's no central view of a whole company's laptops yet.
- App versions are compared with Homebrew's catalog, which is very good but not perfect. About 1 in 30 apps isn't in it, and odd version formats can be misread.
- Only one Python is checked (the `pip3` on your PATH). Virtual environments and other Pythons aren't.
- Some upgrades need admin rights (npm global installs in `/usr/local`, some Homebrew apps). Those fail safely and tell you the command to run in Terminal.
- OSV.dev covers Python and npm. Homebrew and app vulnerabilities aren't checked yet.

## Project layout

```
device_check/
  sources/   macos.py  apps.py  homebrew.py  pip.py  npm.py   one file per place software lives
  catalog.py   Homebrew public app catalog, cached
  vulns.py     OSV.dev security lookup
  versions.py  tolerant version comparison
  engine.py    findings, severity and suggestions
  actions.py   prepare / approve / run / undo, with the safety rules
  audit.py     hash-chained activity log
  service.py   state, background scans, alerts
  app.py       dashboard and JSON API, with the localhost and token guard
tests/         20 tests against a fake machine
docs/          dashboard screenshot
```

## Next steps

1. A small agent on each laptop that reports to one central dashboard, so IT sees every machine.
2. Windows and Linux.
3. Policies: "Chrome must be within 2 versions", "no unsupported macOS", with alerts to Slack or Teams.
4. Check more of what's installed for known vulnerabilities (Homebrew, apps), and flag software that's no longer supported.
5. Shadow AI: flag AI apps, browser extensions and command-line tools nobody approved.
