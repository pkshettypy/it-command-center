# Device Check

Open it and it scans the computer it runs on (**macOS, Windows or Ubuntu**), with nothing to upload or configure. It finds every app and package that's out of date or has a known security issue, spots what you probably don't need any more, suggests what to do first, sends a desktop alert, and upgrades or uninstalls things once you approve.

It answers one question for whoever looks after a laptop: what's installed, how far behind is it, and what should I fix first?

![Device Check dashboard: summary tiles, a suggested order of fixes, and a ranked list of outdated and vulnerable software](docs/dashboard.png)

## Install

Requires Python 3.10+. The easiest way is [pipx](https://pipx.pypa.io), which installs it in its own environment:

```bash
pipx install device-check-app
device-check
# your browser opens http://127.0.0.1:8710 and the scan starts on its own
```

Until the first release is on PyPI, install it straight from GitHub instead: `pipx install git+https://github.com/pkshettypy/it-command-center`.

On Ubuntu, install pipx with `sudo apt install pipx`. On Windows, use `py -m pip install --user pipx` then `py -m pipx install device-check-app`.

## Run it from source

**macOS or Ubuntu**

```bash
git clone git@github.com:pkshettypy/it-command-center.git
cd it-command-center
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m device_check
# your browser opens http://127.0.0.1:8710 and the scan starts on its own
```

On Ubuntu, if `python3 -m venv` fails, install it first with `sudo apt install python3-venv`.

**Windows** (PowerShell)

```powershell
git clone https://github.com/pkshettypy/it-command-center.git
cd it-command-center
py -m venv .venv; .venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python -m device_check
```

Other commands. With pipx, use `device-check` in place of `python -m device_check`:

```bash
device-check scan            # scan once in the terminal, no dashboard
device-check install-agent   # scan at login and at 9:30 every day, alert if anything needs updating
device-check remove-agent    # stop the scheduled scan
device-check --version
.venv/bin/python -m pytest -q   # tests, from source (simulated machines, nothing on your computer is touched)
```

Every push to GitHub also runs the tests and a real, read-only scan on fresh Ubuntu, Windows and macOS machines (`.github/workflows/tests.yml`).

## What it scans

| | macOS | Windows | Ubuntu |
|---|---|---|---|
| **System updates** | Software Update (`softwareupdate -l`) | Windows Update (Windows' own update API) | apt updates, with security updates marked |
| **Apps** | `/Applications` (each app's `Info.plist`, compared with Homebrew's public app catalog), App Store (with `mas`) | winget: everything in Apps & features | apt packages you installed, Snap |
| **Developer tools** | Homebrew, pip, npm | pip, npm | pip, npm, Homebrew if installed |
| **Known security issues** | Python and npm packages, via [OSV.dev](https://osv.dev) | same | same, plus Ubuntu's own security updates |
| **Alerts** | Notification Center | Windows notification | Desktop notification (`notify-send`) |
| **Daily scan** (`install-agent`) | launchd | Task Scheduler | systemd user timer |

A missing tool (no npm, say) is shown as skipped, not as an error.

### How each one is updated

| Where | Upgrade | Undo |
|---|---|---|
| macOS updates | Opens System Settings > Software Update; you press Update | Nothing changes until you do |
| Windows Update | Opens Settings > Windows Update; you press Install | Nothing changes until you do |
| Mac apps | Opens the app so its own updater runs, or the App Store's Updates page | — |
| winget (Windows apps) | `winget upgrade --id … --silent`. If the installer needs admin rights, Windows asks | Not offered: many apps can't go back |
| apt (Ubuntu) | `sudo apt-get install --only-upgrade` | Not offered: apt can't go back |
| Snap | `sudo snap refresh` | `snap revert` puts back the previous version |
| Homebrew | `brew upgrade` | Not offered: Homebrew can't go back |
| Python / Node.js | `pip install name==version` / `npm install -g name@version` | Reinstalls the old version |

**Ubuntu and passwords.** apt and Snap changes need admin rights, and Device Check never asks for your password. It runs them with `sudo -n`, which works straight away if your sudo needs no password, and otherwise stops at once and offers **Run in Terminal**. There's also **Run all Ubuntu updates in Terminal**, which opens a terminal with `sudo apt-get update && sudo apt-get upgrade` ready to go. Ubuntu's Software Updater works too.

## Uninstalling what you don't need

Every item in **Everything installed** has an **Uninstall** button when it's safe to remove. Like upgrades, it shows exactly what will happen and runs only after you approve.

| Where | How it's removed | Undo | Never removed |
|---|---|---|---|
| Mac apps | Moved to the Trash by Finder (it asks for your password if the app was installed for all users) | Moves it back from the Trash | Apple's built-in apps, like Safari |
| Windows apps | The app's own uninstaller, through `winget uninstall` | Reinstalls the same version with winget | Runtimes and Windows parts (Visual C++, .NET, WebView2, Edge, winget itself), and anything winget can't identify exactly |
| apt | `sudo apt-get remove` (settings files stay) | Reinstalls it | Essential and required packages, the kernel, sudo, systemd and the desktop; packages installed only for others; and anything whose removal would take other packages with it (checked with apt's dry run first) |
| Snap | `sudo snap remove` (Snap keeps a data snapshot for 31 days) | Reinstalls it | Base and platform snaps other snaps are built on |
| Homebrew | `brew uninstall` | Reinstalls the newest version | Packages other Homebrew packages need |
| Python | `pip uninstall` | Reinstalls the same version | Packages other packages need, and pip, setuptools and wheel |
| Node.js | `npm uninstall -g` | Reinstalls the same version | npm itself |

**Probably not needed** (a filter in Everything installed, and a suggestion at the top):

- Mac apps you haven't opened in 3 months or more (macOS records when each app was last opened), and
- packages that were only installed for something else and that nothing uses any more (Homebrew's `brew leaves --installed-as-dependency`, apt's `autoremove` list).

It's only a hint. You decide what goes.

## How findings are ranked

| Finding | Severity |
|---|---|
| macOS or Windows update available | High (Windows Defender definition updates: Medium) |
| Ubuntu security update | High |
| Package with a published vulnerability | High |
| Major version behind (e.g. 22 → 24) | Medium. Upgrade one at a time and test |
| Minor or patch version behind | Low. Safe to batch |
| Newer app version in the catalog | Low |

The suggestions at the top put these in order. **Upgrade all low-risk** runs every patch and minor upgrade, plus any upgrade that fixes a security issue. It shows you the full list before anything runs. apt and Snap aren't in the batch, because each change needs your password; use **Run all … updates in Terminal** for those.

## Safety design

- **A person approves every change.** Scanning only reads. Upgrades and removals run only after you press **Approve**, or confirm the low-risk batch list.
- **You see the exact command first**, and whether it can be undone.
- **One change at a time**, in the background, so the page stays usable.
- **Fresh check before acting.** Right before a change it re-reads the installed version. If it changed since the scan, nothing runs.
- **Undo where it's real** (see the tables above). Where a change can't be undone, the page says so before you approve.
- **Never asks for your password.** When a change needs admin rights it stops and offers **Run in Terminal**: Terminal on macOS, your desktop's terminal on Ubuntu, or an administrator PowerShell on Windows (Windows asks for permission first). You enter your password there, never in the page.
- **Counts dependencies correctly.** Upgrading one package often upgrades others it depends on. When it reaches those, they're already new, so they're marked done ("upgraded along with another package") and nothing runs twice.
- **When in doubt, it doesn't remove.** If it can't tell whether other software depends on something, the Uninstall button doesn't appear.
- **Pinned and protected items are never touched.** Homebrew pins are respected. Add your own names to `DEVICE_CHECK_PROTECTED`.
- **No shell.** Commands are run as argument lists, and package names or IDs with unusual characters are refused. Text for notifications and terminals is passed as arguments or environment variables, never pasted into scripts.
- **Other websites can't use it.** The dashboard only listens on 127.0.0.1, only answers to `localhost` names, and every API call needs a secret token created at launch.
- **Tamper-evident log.** Every scan, approval and result is chained by hash. The Activity log tab shows whether the chain is intact.
- **What leaves the machine:** package names and versions go to OSV.dev for the security check, and on macOS the public Homebrew app catalog is downloaded. Nothing else. Turn either off below.
- **No tracking.** The app sends no usage data, analytics or crash reports anywhere.

## Settings (all optional)

| Variable | Default | What it does |
|---|---|---|
| `DEVICE_CHECK_PORT` | `8710` | Dashboard port |
| `DEVICE_CHECK_PROTECTED` | empty | Comma list of names never to change, e.g. `python@3.12,postgresql@16` |
| `DEVICE_CHECK_RESCAN_HOURS` | `6` | Rescan while the dashboard is open. `0` turns it off |
| `DEVICE_CHECK_NOTIFY` | `1` | Desktop alert when a scan finds something new |
| `DEVICE_CHECK_BREW_UPDATE` | `1` | Run `brew update` before checking |
| `DEVICE_CHECK_VULN_LOOKUP` | `1` | Ask OSV.dev about known security issues |
| `DEVICE_CHECK_APP_CATALOG` | `1` | Download Homebrew's public app catalog (macOS) |
| `DEVICE_CHECK_PIP` | first of `pip3`, `pip` | Which pip to check |
| `DEVICE_CHECK_OPEN_BROWSER` | `1` | Open the dashboard when it starts |
| `DEVICE_CHECK_DATA_DIR` | your user data folder | State, log and catalog cache. Defaults to `~/Library/Application Support/Device Check` (macOS), `%LOCALAPPDATA%\Device Check` (Windows) or `~/.local/share/device-check` (Linux). A source checkout that already has a `./data` folder keeps using it |
| `DEVICE_CHECK_PILOT_URL` | empty (link hidden) | Where the "Join the team pilot" link goes. Must start with `https://` |

## Known limits

- **Windows and Ubuntu support is new.** It's built to the documented output of winget, Windows Update, apt and Snap, tested against simulated machines (`tests/test_platforms.py`), and scanned read-only on fresh GitHub-hosted Ubuntu and Windows machines on every push. It hasn't yet been used on someone's everyday Windows or Ubuntu computer, and upgrades and removals there haven't been tried for real. macOS runs on a real Mac.
- Ubuntu means Ubuntu and other apt-based systems (Debian, Mint, Pop!_OS). Fedora (dnf), Arch (pacman) and Flatpak aren't covered yet.
- apt reads its own update list, which Ubuntu refreshes daily. **Run all Ubuntu updates in Terminal** runs `apt-get update` first.
- winget shortens long IDs with "…" in its output. Those apps are listed, but never upgraded or removed from here.
- Windows Update can take a minute or two to search.
- One machine, one person. There's no central view of a whole company's laptops yet.
- Mac app versions are compared with Homebrew's catalog, which is very good but not perfect. About 1 in 30 apps isn't in it, and odd version formats can be misread.
- Only one Python is checked (the pip on your PATH). Virtual environments and other Pythons aren't.
- On macOS, npm global installs in `/usr/local` need admin rights when Node.js came from the nodejs.org installer. To avoid this, install Node.js with Homebrew or nvm, which keep global packages in folders you own.
- Removing a Mac app through Finder needs a one-time macOS permission (Privacy & Security > Automation). macOS asks the first time.
- "Not opened in 3 months" is macOS only for now, and relies on macOS's own record (Spotlight).
- OSV.dev covers Python and npm. Homebrew, winget and Mac app vulnerabilities aren't checked yet.

## Project layout

```
device_check/
  sources/       one file per place software lives
    macos.py  apps.py                  macOS updates, /Applications
    windows_update.py  winget.py       Windows Update, Windows apps
    apt.py  snap.py                    Ubuntu
    homebrew.py  pip.py  npm.py        all systems
  platforms.py   what differs per OS: names, opening things, terminals, notifications
  catalog.py     Homebrew public app catalog, cached
  vulns.py       OSV.dev security lookup
  versions.py    tolerant version comparison
  engine.py      findings, severity and suggestions
  actions.py     prepare / approve / run / undo, with the safety rules
  audit.py       hash-chained activity log
  service.py     state, background scans, alerts
  app.py         dashboard and JSON API, with the localhost and token guard
tests/           45 tests against simulated Mac, Ubuntu and Windows machines
docs/            dashboard screenshot
.github/         tests and real scans on every push; publishing to PyPI on each release
pyproject.toml   packaging (installs the `device-check` command)
```

## Next steps

1. Try it on a real Windows 11 laptop and a real Ubuntu 24.04 machine, and fix what comes up.
2. A small agent on each laptop that reports to one central dashboard, so IT sees every machine.
3. Fedora (dnf), Flatpak, and the Microsoft Store.
4. Policies: "Chrome must be within 2 versions", "no unsupported OS", with alerts to Slack or Teams.
5. Check more of what's installed for known vulnerabilities (Homebrew, winget, apps), and flag software that's no longer supported.
6. Shadow AI: flag AI apps, browser extensions and command-line tools nobody approved.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
