"""Settings from environment variables. Everything has a working default:
run it with no setup and it scans this computer."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from . import platforms
from .catalog import CaskCatalog
from .runner import Runner
from .sources.apps import AppsSource
from .sources.apt import AptSource
from .sources.base import Source
from .sources.homebrew import HomebrewSource
from .sources.macos import MacOSSource
from .sources.npm import NpmSource
from .sources.pip import PipSource
from .sources.runtimes import RuntimesSource
from .sources.snap import SnapSource
from .sources.windows_update import WindowsUpdateSource
from .sources.winget import WingetSource

HERE = Path(__file__).resolve().parent.parent

# Where "Join the team pilot" leads. Empty hides the link. DEVICE_CHECK_PILOT_URL overrides it.
PILOT_URL = "https://docs.google.com/forms/d/e/1FAIpQLScYdRyNZ0vEeTFYHxMKel0TUFCD8REh_60P09xb_EshJMBBqg/viewform"


def default_data_dir() -> Path:
    """The per-user data folder each OS expects. A source checkout that already has a
    ./data folder keeps using it, so existing history isn't lost."""
    legacy = HERE / "data"
    if (legacy / "state.json").exists() or (legacy / "audit.jsonl").exists():
        return legacy
    kind = platforms.current()
    if kind == "mac":
        return Path.home() / "Library" / "Application Support" / "Device Check"
    if kind == "windows":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "Device Check"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "device-check"


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _flag(name: str, default: bool) -> bool:
    return _env(name, "1" if default else "0").lower() not in ("0", "false", "no", "off", "")


@dataclass
class Config:
    data_dir: Path = field(default_factory=default_data_dir)
    host: str = "127.0.0.1"
    port: int = 8710
    protected: set[str] = field(default_factory=set)
    brew_update: bool = True
    vuln_lookup: bool = True
    nvd_lookup: bool = True       # apps and tools vs the National Vulnerability Database
    nvd_api_key: str = ""         # optional: raises NVD's limit from 5 to 50 requests per 30 s
    eol_lookup: bool = True       # end-of-support dates from endoflife.date
    app_catalog: bool = True
    notify: bool = True
    rescan_hours: float = 6.0
    pip: str = ""                 # empty: the first of pip3 / pip on PATH
    app_dirs: list[Path] = field(default_factory=lambda: [Path("/Applications"), Path.home() / "Applications"])
    open_browser: bool = True
    pilot_url: str = PILOT_URL
    settings_check: bool = True   # security settings: encryption, firewall, screen lock and more
    lock_minutes: int = 15        # the screen should lock within this many minutes without use
    settings_ignore: set[str] = field(default_factory=set)   # setting ids not to report, e.g. remote_access
    package_check: bool = True    # malicious packages in projects and virtual environments (asks OSV.dev)
    secret_check: bool = True     # secrets in .env files, config files, shell history; SSH keys (local only)
    extension_check: bool = True  # browser extensions (local only)
    startup_check: bool = True    # what starts at login
    disk_check: bool = True       # developer caches and old node_modules
    project_dirs: list[Path] = field(default_factory=list)   # where to look for projects; empty: home folder


def load_config() -> Config:
    return Config(
        data_dir=Path(_env("DEVICE_CHECK_DATA_DIR")) if _env("DEVICE_CHECK_DATA_DIR") else default_data_dir(),
        host=_env("DEVICE_CHECK_HOST", "127.0.0.1"),
        port=int(_env("DEVICE_CHECK_PORT", "8710")),
        protected={n.strip().lower() for n in _env("DEVICE_CHECK_PROTECTED").split(",") if n.strip()},
        brew_update=_flag("DEVICE_CHECK_BREW_UPDATE", True),
        vuln_lookup=_flag("DEVICE_CHECK_VULN_LOOKUP", True),
        nvd_lookup=_flag("DEVICE_CHECK_NVD_LOOKUP", True),
        nvd_api_key=_env("DEVICE_CHECK_NVD_API_KEY"),
        eol_lookup=_flag("DEVICE_CHECK_EOL_LOOKUP", True),
        app_catalog=_flag("DEVICE_CHECK_APP_CATALOG", True),
        notify=_flag("DEVICE_CHECK_NOTIFY", True),
        rescan_hours=float(_env("DEVICE_CHECK_RESCAN_HOURS", "6")),
        pip=_env("DEVICE_CHECK_PIP"),
        open_browser=_flag("DEVICE_CHECK_OPEN_BROWSER", True),
        pilot_url=_env("DEVICE_CHECK_PILOT_URL", PILOT_URL),
        settings_check=_flag("DEVICE_CHECK_SETTINGS_CHECK", True),
        lock_minutes=int(_env("DEVICE_CHECK_LOCK_MINUTES", "15")),
        settings_ignore={n.strip().lower() for n in _env("DEVICE_CHECK_SETTINGS_IGNORE").split(",") if n.strip()},
        package_check=_flag("DEVICE_CHECK_PROJECTS", True),
        secret_check=_flag("DEVICE_CHECK_SECRETS", True),
        extension_check=_flag("DEVICE_CHECK_EXTENSIONS", True),
        startup_check=_flag("DEVICE_CHECK_STARTUP", True),
        disk_check=_flag("DEVICE_CHECK_DISK", True),
        project_dirs=_dirs(_env("DEVICE_CHECK_PROJECT_DIRS")),
    )


def _dirs(value: str) -> list[Path]:
    """Folders separated like PATH: ':' on macOS and Linux, ';' on Windows."""
    return [Path(os.path.expanduser(p.strip())) for p in value.split(os.pathsep) if p.strip()]


def build_sources(cfg: Config, runner: Runner, kind: str | None = None) -> list[Source]:
    """What to scan on this kind of machine (mac, windows, linux)."""
    kind = kind or platforms.current()
    pip = cfg.pip or next((p for p in ("pip3", "pip") if runner.which(p)), "pip3")
    dev = [PipSource(runner, pip), NpmSource(runner), RuntimesSource(runner)]
    if kind == "windows":
        return [WindowsUpdateSource(runner), WingetSource(runner), *dev]
    if kind == "linux":
        # Homebrew also runs on Linux (formulae only, no casks).
        return [AptSource(runner), SnapSource(runner), HomebrewSource(runner, refresh=cfg.brew_update, casks=False), *dev]
    brew = HomebrewSource(runner, refresh=cfg.brew_update)
    catalog = CaskCatalog(cfg.data_dir, enabled=cfg.app_catalog)
    return [
        MacOSSource(runner),
        AppsSource(runner, cfg.app_dirs, catalog.load, brew.installed_casks if brew.available() else set),
        brew,
        *dev,
    ]
