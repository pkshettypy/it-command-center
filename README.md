# Device Check

Device Check scans your computer (**macOS, Windows or Ubuntu**) for software that's out of date, has a known security issue, or no longer gets security fixes. It flags anything attackers are exploiting right now, suggests what to fix first, and upgrades or uninstalls things only after you approve. There's nothing to set up: open it and the scan starts.

![Device Check dashboard: summary tiles including actively exploited and unsupported software, a suggested order of fixes, and a ranked list led by an actively exploited Node.js vulnerability](docs/dashboard.png)

## Install

Requires Python 3.10 or newer. Install it with [pipx](https://pipx.pypa.io):

```bash
pipx install device-check-app
device-check
```

Your browser opens the dashboard at http://127.0.0.1:8710 and the scan starts.

- Releases are on PyPI as [device-check-app](https://pypi.org/project/device-check-app/)
- Ubuntu: get pipx with `sudo apt install pipx`
- Windows: `py -m pip install --user pipx`, then `py -m pipx install device-check-app`

## Use

```bash
device-check                 # open the dashboard and scan
device-check scan            # scan once in the terminal, no dashboard
device-check install-agent   # also scan at login and every day at 9:30, with a desktop alert
device-check remove-agent    # stop the scheduled scans
```

## What it checks

| | macOS | Windows | Ubuntu |
|---|---|---|---|
| **System updates** | Software Update | Windows Update | apt, with security updates marked |
| **Apps** | `/Applications` and the App Store | Everything winget can see | apt packages you installed, and Snap |
| **Developer tools** | Homebrew, pip, npm, and the Python and Node.js on your PATH | pip, npm, Python, Node.js | pip, npm, Python, Node.js, and Homebrew if installed |
| **Known security issues** | Python and npm packages via [OSV.dev](https://osv.dev); about 45 widely used apps and tools via the [National Vulnerability Database](https://nvd.nist.gov) | same | same, plus Ubuntu's own security updates |
| **No longer supported** | macOS, Python, Node.js, PostgreSQL, OpenSSL and more, via [endoflife.date](https://endoflife.date) | Python, Node.js, PostgreSQL | Ubuntu itself, Python, Node.js |

Known vulnerabilities are also checked against [CISA's list of vulnerabilities attackers are exploiting right now](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Those come first, marked **critical**, followed by system updates, other security fixes, unsupported software, major version upgrades and small updates. **Upgrade all low-risk** handles the small updates and security fixes in one go, after showing you the list.

The apps and tools checked against the National Vulnerability Database include Chrome, Firefox, Edge, Zoom, VS Code, Docker Desktop, Git, OpenSSL, curl, 7-Zip, VLC, Notepad++, WinRAR, PuTTY, Node.js and Python. The full list is in [`device_check/advisories.py`](device_check/advisories.py). Matching other apps by name would raise false alarms, so they're only checked for being out of date.

It also points out what you **probably don't need**: Mac apps you haven't opened in three months, and packages that were installed for something else and that nothing uses any more.

## Updating and removing

Every change shows the exact command first and runs only after you approve it. Where a change can be undone, there's an **Undo** button.

| | Update | Remove | Undo |
|---|---|---|---|
| macOS and Windows updates | Opens the system's own update settings | — | — |
| Mac apps | Opens the app's updater or the App Store | Moves the app to the Trash | Puts it back |
| Windows apps | `winget upgrade` | `winget uninstall` | Reinstalls a removed app |
| apt | `apt-get install --only-upgrade` | `apt-get remove` | Reinstalls a removed package |
| Snap | `snap refresh` | `snap remove` | `snap revert`, or reinstall |
| Homebrew | `brew upgrade` | `brew uninstall` | Reinstalls a removed package |
| pip and npm | Installs the new version | Uninstalls | Puts back the previous version |

It won't offer to remove anything the system or other software depends on: built-in apps like Safari, Windows runtimes such as Visual C++ and .NET, core Ubuntu packages, pip and npm themselves, or any package another one needs. On Ubuntu it checks with apt first that nothing else would be removed along with it.

**Admin passwords.** Device Check never asks for your password. When a change needs admin rights (apt, Snap, some apps), it offers **Run in Terminal**, which opens a terminal with the command ready for you to type your password. On Windows, the installer asks for permission itself.

## Safety and privacy

- Scanning only reads. Nothing changes until you approve it.
- One change at a time. Right before each change it checks the installed version again, and does nothing if it changed since the scan.
- Every scan and change is recorded in an activity log that shows if anyone has edited it.
- The dashboard only runs on your own computer (127.0.0.1), and other websites can't send it commands.
- **What leaves your computer:** names and versions of installed packages and of the checked apps go to OSV.dev and the National Vulnerability Database, and product names such as "python" go to endoflife.date. CISA's exploited list and, on macOS, the public Homebrew app catalog are downloaded. Nothing else. There's no tracking or analytics.

## Settings

All optional, set as environment variables:

| Variable | Default | What it does |
|---|---|---|
| `DEVICE_CHECK_PORT` | `8710` | Dashboard port |
| `DEVICE_CHECK_PROTECTED` | empty | Comma-separated names never to change, e.g. `python@3.12,postgresql@16` |
| `DEVICE_CHECK_RESCAN_HOURS` | `6` | How often to rescan while the dashboard is open. `0` turns it off |
| `DEVICE_CHECK_NOTIFY` | `1` | Desktop alert when a scan finds something new |
| `DEVICE_CHECK_VULN_LOOKUP` | `1` | Check Python and npm packages on OSV.dev |
| `DEVICE_CHECK_NVD_LOOKUP` | `1` | Check apps and tools against the National Vulnerability Database |
| `DEVICE_CHECK_NVD_API_KEY` | empty | Optional [free NVD API key](https://nvd.nist.gov/developers/request-an-api-key). Without one, NVD allows 5 requests every 30 seconds, so the first scan of the day takes a minute or two longer |
| `DEVICE_CHECK_EOL_LOOKUP` | `1` | Check for software that no longer gets security fixes |
| `DEVICE_CHECK_APP_CATALOG` | `1` | Download the Homebrew app catalog (macOS) |
| `DEVICE_CHECK_BREW_UPDATE` | `1` | Run `brew update` before checking |
| `DEVICE_CHECK_PIP` | `pip3`, else `pip` | Which pip to check |
| `DEVICE_CHECK_OPEN_BROWSER` | `1` | Open the dashboard when it starts |
| `DEVICE_CHECK_DATA_DIR` | your user data folder | Where scan results and the activity log are kept |

## Known limits

- Windows and Ubuntu support is new and has had less real-world use than macOS. Please [report anything that looks wrong](https://github.com/pkshettypy/it-command-center/issues).
- On Linux, only apt-based systems (Ubuntu, Debian, Mint, Pop!_OS) are covered. Fedora, Arch and Flatpak aren't yet.
- Only one Python is checked, the pip on your PATH. Virtual environments aren't.
- Apps and tools outside the checked list are only checked for being out of date, not for known vulnerabilities.
- Ubuntu packages rely on Ubuntu's own security updates. Ubuntu fixes holes without changing version numbers, so checking them against the National Vulnerability Database would raise false alarms.
- Mac app versions come from Homebrew's catalog. A few apps aren't in it.
- winget sometimes shortens long app IDs. Those apps are listed but not changed.
- The first time you remove a Mac app, macOS asks for permission to let Device Check use Finder.

## Using it at work?

Device Check checks one computer at a time. We're building a team version that shows every laptop in one place, tracks update deadlines, and exports evidence for audits like SOC 2, ISO 27001 and Cyber Essentials. If you'd like to try it with your team, [join the pilot](https://docs.google.com/forms/d/e/1FAIpQLScYdRyNZ0vEeTFYHxMKel0TUFCD8REh_60P09xb_EshJMBBqg/viewform).

## Development

```bash
git clone https://github.com/pkshettypy/it-command-center.git
cd it-command-center
python3 -m venv .venv && .venv/bin/pip install -e ".[test]"
.venv/bin/python -m pytest -q     # tests use simulated machines; nothing on your computer changes
.venv/bin/python -m device_check  # run from source
```

On Windows, use `py -m venv .venv` and `.venv\Scripts\python`. Each push runs the tests and a read-only scan on fresh Ubuntu, Windows and macOS machines with GitHub Actions. Code for each package manager lives in `device_check/sources/`.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
