"""Known vulnerabilities in apps and tools that OSV.dev doesn't cover (Mac apps, Homebrew,
winget, Snap, and the Python and Node.js runtimes), from the US National Vulnerability
Database (NVD), plus CISA's list of vulnerabilities attackers are exploiting right now.

NVD names software by vendor and product ("google:chrome"). Guessing that name from an app's
name produces false alarms, so only the widely used programs listed in CPE below are checked,
each with a name confirmed in NVD's dictionary. Ubuntu packages are left out on purpose: Ubuntu
backports security fixes without changing the version number, so NVD would flag fixed packages.

Sends only product names and version numbers. Results are cached for a day, because NVD allows
about 5 requests every 30 seconds without an API key (50 with one)."""
from __future__ import annotations

import fnmatch
import json
import re
import time
import urllib.parse
from pathlib import Path
from typing import Callable

import httpx

from .models import Item
from .versions import numbers

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DAY = 24 * 3600

# NVD vendor:product (several, space-separated, when NVD files the same software under more than
# one name) -> how each source names it. Patterns may use *. Every name here was confirmed to exist
# in NVD's product dictionary in December 2026; Slack and OBS desktop apps have no NVD entry.
CPE: dict[str, dict[str, list[str]]] = {
    "google:chrome": {"apps": ["Google Chrome"], "homebrew": ["google-chrome"], "winget": ["Google.Chrome"]},
    "mozilla:firefox": {"apps": ["Firefox"], "homebrew": ["firefox"], "winget": ["Mozilla.Firefox*"], "snap": ["firefox"]},
    "mozilla:thunderbird": {"apps": ["Thunderbird"], "homebrew": ["thunderbird"], "winget": ["Mozilla.Thunderbird*"],
                            "snap": ["thunderbird"]},
    "microsoft:edge_chromium": {"apps": ["Microsoft Edge"], "homebrew": ["microsoft-edge"], "winget": ["Microsoft.Edge"]},
    "zoom:zoom zoom:meetings zoom:workplace_desktop": {"apps": ["zoom.us"], "homebrew": ["zoom"], "winget": ["Zoom.Zoom"]},
    "microsoft:visual_studio_code": {"apps": ["Visual Studio Code"], "homebrew": ["visual-studio-code"],
                                     "winget": ["Microsoft.VisualStudioCode"], "snap": ["code"]},
    "git-scm:git": {"homebrew": ["git"], "winget": ["Git.Git"]},
    "openssl:openssl": {"homebrew": ["openssl@*"], "winget": ["ShiningLight.OpenSSL*"]},
    "haxx:curl": {"homebrew": ["curl"], "winget": ["cURL.cURL"]},
    "7-zip:7-zip": {"homebrew": ["sevenzip"], "winget": ["7zip.7zip"]},
    "videolan:vlc_media_player": {"apps": ["VLC"], "homebrew": ["vlc"], "winget": ["VideoLAN.VLC"], "snap": ["vlc"]},
    "notepad-plus-plus:notepad\\+\\+": {"winget": ["Notepad++.Notepad++"]},
    "rarlab:winrar": {"winget": ["RARLab.WinRAR"]},
    "putty:putty simon_tatham:putty": {"winget": ["PuTTY.PuTTY"]},
    "filezilla-project:filezilla_client": {"apps": ["FileZilla"], "homebrew": ["filezilla"],
                                           "winget": ["TimKosse.FileZilla.Client"]},
    "teamviewer:teamviewer": {"apps": ["TeamViewer"], "homebrew": ["teamviewer"], "winget": ["TeamViewer.TeamViewer"]},
    "anydesk:anydesk": {"apps": ["AnyDesk"], "homebrew": ["anydesk"], "winget": ["AnyDeskSoftwareGmbH.AnyDesk"]},
    "nodejs:node.js": {"homebrew": ["node", "node@*"], "winget": ["OpenJS.NodeJS*"], "runtimes": ["Node.js"]},
    "python:python": {"homebrew": ["python@*"], "winget": ["Python.Python.*"], "runtimes": ["Python"]},
    "docker:desktop": {"apps": ["Docker"], "homebrew": ["docker-desktop"], "winget": ["Docker.DockerDesktop"]},
    "wireshark:wireshark": {"apps": ["Wireshark"], "homebrew": ["wireshark"], "winget": ["WiresharkFoundation.Wireshark"]},
    "sqlite:sqlite": {"homebrew": ["sqlite"]},
    "ffmpeg:ffmpeg": {"homebrew": ["ffmpeg"], "winget": ["Gyan.FFmpeg"]},
    "imagemagick:imagemagick": {"homebrew": ["imagemagick"], "winget": ["ImageMagick.ImageMagick*"]},
    "golang:go": {"homebrew": ["go"], "winget": ["GoLang.Go"]},
    "postgresql:postgresql": {"homebrew": ["postgresql@*"], "winget": ["PostgreSQL.PostgreSQL*"]},
    "redis:redis": {"homebrew": ["redis"]},
    "libreoffice:libreoffice": {"apps": ["LibreOffice"], "homebrew": ["libreoffice"],
                                "winget": ["TheDocumentFoundation.LibreOffice"]},
    "gimp:gimp": {"apps": ["GIMP"], "homebrew": ["gimp"], "winget": ["GIMP.GIMP*"]},
    "signal:signal-desktop": {"apps": ["Signal"], "homebrew": ["signal"], "winget": ["OpenWhisperSystems.Signal"]},
    "oracle:vm_virtualbox": {"apps": ["VirtualBox"], "homebrew": ["virtualbox"], "winget": ["Oracle.VirtualBox"]},
    "keepassxc:keepassxc": {"apps": ["KeePassXC"], "homebrew": ["keepassxc"], "winget": ["KeePassXCTeam.KeePassXC"]},
    "openbsd:openssh": {"homebrew": ["openssh"]},
    "tailscale:tailscale": {"apps": ["Tailscale"], "homebrew": ["tailscale"], "winget": ["tailscale.tailscale"]},
    "f5:nginx": {"homebrew": ["nginx"]},
    "gnupg:gnupg": {"homebrew": ["gnupg"], "winget": ["GnuPG.GnuPG"]},
    "apache:http_server": {"homebrew": ["httpd"]},
    "php:php": {"homebrew": ["php", "php@*"]},
    "ruby-lang:ruby": {"homebrew": ["ruby"]},
    "winscp:winscp": {"winget": ["WinSCP.WinSCP"]},
    "microsoft:powershell": {"homebrew": ["powershell"], "winget": ["Microsoft.PowerShell"], "snap": ["powershell"]},
    "vim:vim": {"homebrew": ["vim"], "winget": ["vim.vim"]},
    "oracle:mysql": {"homebrew": ["mysql"]},
}


def _identifier(item: Item) -> str | None:
    if item.source == "winget":
        return item.meta.get("id") or None
    if item.source in ("apps", "homebrew", "snap", "runtimes"):
        return item.name
    return None   # apt and pip/npm are covered elsewhere


def cpes_for(item: Item) -> list[str]:
    """NVD vendor:product names for this item; empty if it isn't on the checked list."""
    ident = _identifier(item)
    if not ident:
        return []
    for names, by_source in CPE.items():
        for pattern in by_source.get(item.source, []):
            if fnmatch.fnmatch(ident.lower(), pattern.lower()):
                return names.split()
    return []


def cpe_for(item: Item) -> str | None:
    found = cpes_for(item)
    return found[0] if found else None


def _comparable(a: str, b: str) -> bool:
    """False when one side is a date (2025-01-13, a git snapshot) and the other a version (9.1)."""
    x, y = numbers(a), numbers(b)
    return bool(x and y) and (x[0] >= 1000) == (y[0] >= 1000)


PRERELEASE = {"a", "alpha", "b", "beta", "rc", "dev", "pre", "preview"}


def _vkey(v: str) -> tuple:
    """Sort key that understands letters: 1.1.1 < 1.1.1a < 1.1.1w, and 3.13.0rc1 < 3.13.0.
    A single letter right after a digit (OpenSSL's 1.1.1w) is a later release, not a beta."""
    key = []
    for m in re.finditer(r"\d+|[A-Za-z]+", v):
        tok = m.group()
        if tok.isdigit():
            key.append((3, int(tok)))
        elif tok.lower() in PRERELEASE and not (len(tok) == 1 and m.start() and v[m.start() - 1].isdigit()
                                                 and m.end() == len(v)):
            key.append((0, tok.lower()))
        else:
            key.append((2, tok.lower()))
    # Drop trailing zeros from the leading numbers only (3.12 == 3.12.0, and 3.13.0rc1 < 3.13.0).
    lead = next((i for i, k in enumerate(key) if k[0] != 3), len(key))
    head, rest = key[:lead], key[lead:]
    while head and head[-1] == (3, 0):
        head.pop()
    return tuple(head + rest)


def _cmp(a: str, b: str) -> int:
    x, y = _vkey(a), _vkey(b)
    n = max(len(x), len(y))
    x, y = x + ((1, ""),) * (n - len(x)), y + ((1, ""),) * (n - len(y))
    return (x > y) - (x < y)


def affects(cve: dict, cpe: str, version: str) -> bool:
    """True only if this CVE marks this product as vulnerable, at this version.

    NVD's search also returns CVEs where the product is just the platform something else
    runs on (a Django bug lists Python), and entries that say "all versions" without a
    range. Both cause false alarms, so neither counts."""
    vendor, product = cpe.split(":")
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if not match.get("vulnerable") or len(parts) < 6 or (parts[3], parts[4]) != (vendor, product):
                    continue
                exact = parts[5]
                if exact not in ("*", "-"):
                    if _comparable(version, exact) and _cmp(version, exact) == 0:
                        return True
                    continue
                bounds = {k: v for k, v in match.items() if k.startswith("version")}
                if not bounds:
                    continue   # "every version": too vague to trust
                if not all(_comparable(version, b) for b in bounds.values()):
                    continue   # a date range against a version number: can't tell
                if "versionStartIncluding" in bounds and _cmp(version, bounds["versionStartIncluding"]) < 0:
                    continue
                if "versionStartExcluding" in bounds and _cmp(version, bounds["versionStartExcluding"]) <= 0:
                    continue
                if "versionEndIncluding" in bounds and _cmp(version, bounds["versionEndIncluding"]) > 0:
                    continue
                if "versionEndExcluding" in bounds and _cmp(version, bounds["versionEndExcluding"]) >= 0:
                    continue
                return True
    return False


def nvd_version(item: Item) -> str:
    """6.1.10 (38818) -> 6.1.10, 3.3.2_1 -> 3.3.2, v22.1.0 -> 22.1.0, 1.1.1w stays 1.1.1w"""
    v = item.installed.strip().lstrip("vV").split(" ")[0].split("(")[0].split(",")[0]
    if item.source == "homebrew":
        v = re.sub(r"_\d+$", "", v)   # Homebrew's _1 revision suffix is a rebuild, not an upstream version
    v = re.sub(r"[^0-9A-Za-z.\-+]", "", v)
    return v if numbers(v) else ""


class Advisories:
    def __init__(self, cache_dir: Path, api_key: str = "", enabled: bool = True,
                 fetch_json: Callable[[str, dict], dict] | None = None,
                 sleep: Callable[[float], None] = time.sleep, now: Callable[[], float] = time.time):
        self.path = Path(cache_dir) / "nvd-cache.json"
        self.kev_path = Path(cache_dir) / "kev-cache.json"
        self.api_key = api_key
        self.enabled = enabled
        self._fetch = fetch_json or self._get
        self._sleep, self._now = sleep, now
        self._last_call = 0.0
        self.errors: list[str] = []

    @staticmethod
    def _get(url: str, headers: dict) -> dict:
        r = httpx.get(url, headers=headers, timeout=60, follow_redirects=True)
        r.raise_for_status()
        return r.json()

    def _load(self, path: Path) -> dict:
        try:
            return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        except ValueError:
            return {}

    def _wait_turn(self) -> None:
        gap = 0.7 if self.api_key else 6.5   # NVD: 50 or 5 requests per 30 seconds
        delay = self._last_call + gap - self._now()
        if self._last_call and delay > 0:
            self._sleep(delay)
        self._last_call = self._now()

    def _query(self, cpe: str, version: str) -> list[str]:
        ids: list[str] = []
        start = 0
        while True:
            match = f"cpe:2.3:a:{cpe}:{version}:*:*:*:*:*:*:*"
            url = (f"{NVD_API}?virtualMatchString={urllib.parse.quote(match, safe='')}"
                   f"&resultsPerPage=2000&startIndex={start}")
            self._wait_turn()
            data = self._fetch(url, {"apiKey": self.api_key} if self.api_key else {})
            ids += [v["cve"]["id"] for v in data.get("vulnerabilities", [])
                    if "cve" in v and affects(v["cve"], cpe, version)]
            start += data.get("resultsPerPage", 0) or 2000
            if start >= data.get("totalResults", 0):
                return sorted(set(ids))

    def lookup(self, items: list[Item]) -> dict[str, list[str]]:
        """{item.key: [CVE ids]} for checked items with known vulnerabilities in their installed version."""
        if not self.enabled:
            return {}
        targets = [(i, cpe, nvd_version(i)) for i in items for cpe in cpes_for(i)]
        targets = [(i, c, v) for i, c, v in targets if v]
        if not targets:
            return {}
        cache = self._load(self.path)
        found: dict[str, list[str]] = {}
        failed: set[str] = set()
        for item, cpe, version in targets:
            key = f"v4:{cpe}:{version}"   # bump when affects() changes, so old results are re-checked
            hit = cache.get(key)
            if not hit or self._now() - hit["t"] > DAY:
                try:
                    hit = {"t": self._now(), "ids": self._query(cpe, version)}
                except Exception as e:   # one failed product shouldn't stop the rest
                    if item.key not in failed:
                        self.errors.append(f"{item.name}: {type(e).__name__}")
                        failed.add(item.key)
                    continue
                cache[key] = hit
            if hit["ids"]:
                found[item.key] = sorted(set(found.get(item.key, [])) | set(hit["ids"]))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(cache), encoding="utf-8")
        return found

    def exploited(self) -> set[str]:
        """CVE ids on CISA's Known Exploited Vulnerabilities list (refreshed daily)."""
        cached = self._load(self.kev_path)
        if cached and self._now() - cached.get("t", 0) < DAY:
            return set(cached["ids"])
        try:
            data = self._fetch(KEV_FEED, {})
            ids = sorted({v["cveID"] for v in data.get("vulnerabilities", []) if "cveID" in v})
        except Exception as e:
            self.errors.append(f"CISA exploited list: {type(e).__name__}")
            return set(cached.get("ids", []))
        self.kev_path.parent.mkdir(parents=True, exist_ok=True)
        self.kev_path.write_text(json.dumps({"t": self._now(), "ids": ids}), encoding="utf-8")
        return set(ids)
