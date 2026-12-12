# Device Check

Device Check scans your computer (**macOS, Windows or Ubuntu**) for software that's out of date, has a known security issue, or no longer gets security fixes, for security settings that are off, such as disk encryption, the firewall or the screen lock, and for malicious packages and exposed secrets in your projects. It also lists browser extensions and startup items worth a look, and disk space you can safely get back. It flags anything attackers are exploiting right now, suggests what to fix first, and upgrades or uninstalls things only after you approve. There's nothing to set up: open it and the scan starts.

![Device Check dashboard: summary tiles including malicious packages and exposed secrets and space you can free, a suggested order of fixes, tabs for secrets and packages, extensions and startup, and disk space, and the Security settings tab showing 9 of 10 settings OK](docs/dashboard.png)

## Install

Requires Python 3.10 or newer. Install it with [pipx](https://pipx.pypa.io):

```bash
pipx install device-check-app
device-check
```

Your browser opens the dashboard at http://127.0.0.1:8710 and the scan starts. **How it works** at the top of the dashboard explains every tab, button and option.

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

## Security settings

Device Check also checks the settings that security audits such as Cyber Essentials, SOC 2 and ISO 27001 ask about for every laptop. It only reads them, without admin rights, and they never leave your computer.

| | macOS | Windows | Ubuntu |
|---|---|---|---|
| **Disk encryption** | FileVault | BitLocker or Device encryption | LUKS on the system disk |
| **Firewall** | Application firewall | Windows Firewall, every network type | ufw or firewalld |
| **Automatic updates** | Checking and security responses on, including settings from device management | Not paused, not turned off by policy | unattended-upgrades on |
| **Screen lock** | Screen saver or display sleep, plus the password delay | Sleep with sign-in on wake, a secure screen saver, or the inactivity policy | GNOME screen lock and blank delay |
| **Malware protection** | Gatekeeper and XProtect | Microsoft Defender or another antivirus, and its virus definitions | — |
| **System protection** | System Integrity Protection | User Account Control | AppArmor |
| **Secure Boot** | — | Yes | Yes |
| **Automatic login, guest account** | Yes | Yes | Automatic login (GDM, LightDM) |
| **Admin account for daily work** | Yes | Yes | Member of sudo |
| **Remote access** | Remote Login, Screen Sharing, File Sharing | Remote Desktop | SSH, VNC, RDP, Samba |

Each setting is **To fix**, **Review** (fine if you meant it, such as SSH you use), **OK**, or **Couldn't check**. Settings that don't apply, like the screen lock on a computer without a desktop, are left out. **Open settings** opens the right settings page. **Fix in Terminal** shows the command, then opens a terminal that runs it, where you type your password if it asks. The screen should lock within 15 minutes; change that with `DEVICE_CHECK_LOCK_MINUTES`, and mark settings you've decided to leave as they are with `DEVICE_CHECK_SETTINGS_IGNORE`, so they show as **Ignored** and don't count.

## Malicious packages and secrets

**Malicious packages.** Device Check looks through your home folder for projects and checks every npm and PyPI package in them against [OSV.dev's list of malicious packages](https://osv.dev): packages published on purpose to steal passwords, tokens and crypto wallets, usually through typosquatting or a hijacked maintainer account. It reads npm, Yarn and pnpm lock files, Poetry, uv and Pipenv lock files, and Python virtual environments. Packages from private registries, local folders and git are left out and never sent anywhere. If one turns up, it's marked **critical** and comes first: remove it, then change the passwords and keys used on that computer.

**Secrets.** Device Check also looks for passwords, keys and tokens left where others could find them:

| Where | Marked | Why |
|---|---|---|
| A `.env` file committed to git | To fix | Everyone with a copy of the repository has the keys |
| A `.env` file with a token that git isn't told to ignore | Review | The next `git add .` publishes it |
| Shell history (zsh, bash, fish, PowerShell) | To fix | A token typed into a command stays there, and malware looks there first |
| `~/.aws/credentials`, `.npmrc`, `.pypirc`, `.git-credentials`, `.netrc`, Docker and GitHub CLI config | Review | Normal, but any program you run can read them; a keychain or short-lived login is safer |
| SSH keys with no passphrase | Review | **Fix in Terminal** runs `ssh-keygen -p` to add one |

Only well-known token formats are matched (AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, Google, npm, PyPI, SendGrid and private keys), so ordinary text isn't flagged. **Secret values are never shown, saved or sent**: results name the kind of secret and its last 4 characters, so you can tell which one it is.

The folder search skips hidden folders, `Library`, cloud-sync folders and the inside of `node_modules`, and stops after about 25 seconds. Point it at your project folders with `DEVICE_CHECK_PROJECT_DIRS` if it doesn't reach them.

## Browser extensions and startup items

**Browser extensions** in Chrome, Edge, Brave, Chromium, Vivaldi, Arc and Firefox, read from the browsers' own files. An extension is marked **To fix** when it came from outside the browser's store and can read every website or has powerful permissions (cookies, web traffic, other programs), and **Review** when it can read and change everything on every website. Extensions your organisation installed are listed but not flagged. **Open extensions page** opens the browser's page for it.

**Starts at login** lists what starts by itself, apart from the system's own: Launch Agents and Daemons on macOS, Run keys and Startup folders on Windows, and autostart entries on Ubuntu. Entries whose program is gone, or that aren't signed by a known developer, are flagged.

## Disk space

Caches from Homebrew, npm, pip, Yarn, pnpm and Go, Docker's build cache, Xcode's DerivedData, and `node_modules` in projects nothing has changed in for 90 days, when they're over 100 MB. They all rebuild themselves when needed.

## What you probably don't need

Device Check lists Mac apps you haven't opened in three months, and packages that were installed for something else and that nothing uses any more.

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
| Startup items | — | **Turn off**: `launchctl disable` (macOS), Task Manager's switch (Windows), a `Hidden=true` override (Ubuntu), `brew services stop` for Homebrew services | Turns it back on |
| Leftover startup files (macOS) | — | **Move to Trash** | Puts it back |
| Developer caches | — | **Clean up** with each tool's own command, e.g. `npm cache clean --force` | Not needed: they refill |
| Old `node_modules`, DerivedData | — | **Move to Trash** (Recycle Bin on Windows) | Puts it back from the Trash (on Windows, restore it from the Recycle Bin) |

It won't offer to remove anything the system or other software depends on: built-in apps like Safari, Windows runtimes such as Visual C++ and .NET, core Ubuntu packages, pip and npm themselves, or any package another one needs. On Ubuntu it checks with apt first that nothing else would be removed along with it.

**Admin passwords.** Device Check never asks for your password. When a change needs admin rights (apt, Snap, some apps), it offers **Run in Terminal**, which opens a terminal with the command ready for you to type your password. On Windows, the installer asks for permission itself.

## Safety and privacy

- Scanning only reads. Nothing changes until you approve it.
- One change at a time. Right before each change it checks the installed version again, and does nothing if it changed since the scan.
- Every scan and change is recorded in an activity log that shows if anyone has edited it.
- The dashboard only runs on your own computer (127.0.0.1), and other websites can't send it commands.
- **What leaves your computer:** names and versions of installed packages and of the checked apps go to OSV.dev and the National Vulnerability Database, and product names such as "python" go to endoflife.date. Names and versions of public npm and PyPI packages in your projects go to OSV.dev to check for malicious ones (not project names or paths, and answers are cached for 12 hours). CISA's exploited list and, on macOS, the public Homebrew app catalog are downloaded. Nothing else: security settings, secrets, browser extensions and startup items are checked on your computer and never sent anywhere, and secret values aren't saved. There's no tracking or analytics.

## Data sources

Device Check uses free public data: [OSV.dev](https://osv.dev) (CC BY 4.0), including the [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) list, the [National Vulnerability Database](https://nvd.nist.gov), [CISA's Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [endoflife.date](https://endoflife.date) and Homebrew's public catalog. This product uses the NVD API but is not endorsed or certified by the NVD. Device Check isn't affiliated with or endorsed by any of these, or by the makers of the software it checks.

## Options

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
| `DEVICE_CHECK_SETTINGS_CHECK` | `1` | Check security settings |
| `DEVICE_CHECK_LOCK_MINUTES` | `15` | The longest the screen may stay unlocked without use |
| `DEVICE_CHECK_SETTINGS_IGNORE` | empty | Settings to mark as ignored, so they don't count, comma-separated: `disk_encryption`, `firewall`, `auto_updates`, `screen_lock`, `malware_protection`, `system_protection`, `secure_boot`, `auto_login`, `guest_account`, `admin_account`, `remote_access` |
| `DEVICE_CHECK_PROJECT_DIRS` | your home folder | Where to look for projects, `.env` files and old `node_modules`. Separate folders with `:` (`;` on Windows) |
| `DEVICE_CHECK_PROJECTS` | `1` | Check projects for malicious packages |
| `DEVICE_CHECK_SECRETS` | `1` | Look for exposed secrets |
| `DEVICE_CHECK_EXTENSIONS` | `1` | Check browser extensions |
| `DEVICE_CHECK_STARTUP` | `1` | List startup items |
| `DEVICE_CHECK_DISK` | `1` | List disk space you can free |
| `DEVICE_CHECK_DATA_DIR` | your user data folder | Where scan results and the activity log are kept |

## Known limits

- Windows and Ubuntu support is new and has had less real-world use than macOS. Please [report anything that looks wrong](https://github.com/pkshettypy/it-command-center/issues).
- On Linux, only apt-based systems (Ubuntu, Debian, Mint, Pop!_OS) are covered. Fedora, Arch and Flatpak aren't yet.
- Only one Python is checked for known vulnerabilities and updates, the pip on your PATH. Virtual environments and project lock files are checked for malicious packages only.
- Apps and tools outside the checked list are only checked for being out of date, not for known vulnerabilities.
- Ubuntu packages rely on Ubuntu's own security updates. Ubuntu fixes holes without changing version numbers, so checking them against the National Vulnerability Database would raise false alarms.
- Mac app versions come from Homebrew's catalog. A few apps aren't in it.
- winget sometimes shortens long app IDs. Those apps are listed but not changed.
- The first time you remove a Mac app, macOS asks for permission to let Device Check use Finder.
- Security settings are read without admin rights, so a few can't always be seen: BitLocker on some Windows editions, and firewalls on Linux other than ufw and firewalld. Those show as **Couldn't check**.
- On macOS, reading browser extensions needs Full Disk Access for the app you run Device Check from (Terminal, iTerm, VS Code); without it they show as **Couldn't check**. The project search may also make macOS ask about Desktop, Documents or Downloads.
- Browser extensions are judged on where they came from and what they can do. Device Check doesn't check whether a store has since removed one.
- Startup items on Linux cover XDG autostart (GNOME, KDE and most desktops), not systemd user services.
- On Windows, folders go to the Recycle Bin and there's no Undo button: restore them from the Recycle Bin.
- On Linux, the screen lock is checked for GNOME only, and admin rights are seen through the sudo and admin groups. Rights given to one account in a sudoers file need admin rights to read, so they aren't seen.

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

On Windows, use `py -m venv .venv` and `.venv\Scripts\python`. Each push runs the tests and a read-only scan on fresh Ubuntu, Windows and macOS machines with GitHub Actions. Code for each package manager lives in `device_check/sources/`, and the security settings checks for each OS in `device_check/posture/`. The help shown by **How it works** is in `device_check/static/index.html`.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
