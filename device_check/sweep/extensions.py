"""Browser extensions in Chrome, Edge, Brave, Chromium, Vivaldi, Arc and Firefox, read from
the browsers' own files. Flags extensions that can read every website you visit, ask for
powerful permissions, or were installed from outside the store. Nothing is sent anywhere,
so it doesn't check whether a store has since removed an extension."""
from __future__ import annotations

import json
import os
from pathlib import Path

from .. import platforms
from ..models import SettingCheck, Severity

STORE_URLS = ("clients2.google.com/service/update2/crx", "edge.microsoft.com/extensionwebstorebase")
BROAD = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "http://*/", "https://*/", "file:///*"}
POWERFUL = {
    "cookies": "read your cookies, which keep you signed in",
    "webRequest": "watch your web traffic",
    "webRequestBlocking": "change your web traffic",
    "debugger": "control pages like a developer tool",
    "nativeMessaging": "talk to programs on this computer",
    "proxy": "send your browsing through another server",
    "management": "manage your other extensions",
    "history": "read your browsing history",
    "clipboardRead": "read your clipboard",
    "desktopCapture": "capture your screen",
    "tabCapture": "record your tabs",
    "privacy": "change privacy settings",
}
# Chromium's install locations: 5 and 10 are built into the browser; 7 and 9 are pushed by
# an organisation's policy; 4 is "load unpacked" in developer mode.
BUILT_IN, POLICY, UNPACKED = {5, 10}, {7, 9}, {4}


def browsers() -> list[dict]:
    """Where each browser keeps its profiles on this OS, and how to open its extensions page."""
    kind, home = platforms.current(), Path.home()
    if kind == "mac":
        base = home / "Library" / "Application Support"
        chromium = [("Google Chrome", base / "Google/Chrome", "chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                    ("Microsoft Edge", base / "Microsoft Edge", "edge", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
                    ("Brave", base / "BraveSoftware/Brave-Browser", "brave", "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
                    ("Chromium", base / "Chromium", "chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium"),
                    ("Vivaldi", base / "Vivaldi", "vivaldi", "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi"),
                    ("Arc", base / "Arc/User Data", "arc", "/Applications/Arc.app/Contents/MacOS/Arc")]
        firefox = [("Firefox", base / "Firefox/Profiles", ["/Applications/Firefox.app/Contents/MacOS/firefox", "-new-tab"])]
    elif kind == "windows":
        local = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
        roaming = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
        start = lambda exe: ["cmd", "/c", "start", "", exe]
        chromium = [("Google Chrome", local / "Google/Chrome/User Data", "chrome", start("chrome")),
                    ("Microsoft Edge", local / "Microsoft/Edge/User Data", "edge", start("msedge")),
                    ("Brave", local / "BraveSoftware/Brave-Browser/User Data", "brave", start("brave")),
                    ("Chromium", local / "Chromium/User Data", "chrome", start("chromium")),
                    ("Vivaldi", local / "Vivaldi/User Data", "vivaldi", start("vivaldi"))]
        firefox = [("Firefox", roaming / "Mozilla/Firefox/Profiles", start("firefox"))]
    else:
        cfg = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
        chromium = [("Google Chrome", cfg / "google-chrome", "chrome", "google-chrome"),
                    ("Microsoft Edge", cfg / "microsoft-edge", "edge", "microsoft-edge"),
                    ("Brave", cfg / "BraveSoftware/Brave-Browser", "brave", "brave-browser"),
                    ("Chromium", cfg / "chromium", "chrome", "chromium"),
                    ("Chromium", home / "snap/chromium/common/chromium", "chrome", "chromium"),
                    ("Vivaldi", cfg / "vivaldi", "vivaldi", "vivaldi")]
        firefox = [("Firefox", home / ".mozilla/firefox", ["firefox", "-new-tab"]),
                   ("Firefox", home / "snap/firefox/common/.mozilla/firefox", ["firefox", "-new-tab"])]
    out = []
    for name, root, scheme, opener in chromium:
        argv = opener if isinstance(opener, list) else [opener]
        out.append({"kind": "chromium", "name": name, "root": root, "scheme": scheme, "open": argv})
    for name, root, argv in firefox:
        out.append({"kind": "firefox", "name": name, "root": root, "open": argv})
    return out


def _json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}


def _message(folder: Path, manifest: dict, text: str) -> str:
    """Names like __MSG_appName__ come from the extension's translations."""
    if not text.startswith("__MSG_"):
        return text
    key = text[6:].rstrip("_").lower()
    for loc in (manifest.get("default_locale"), "en", "en_US", "en_GB"):
        msgs = _json(folder / "_locales" / str(loc) / "messages.json") if loc else {}
        for k, v in msgs.items():
            if k.lower() == key and isinstance(v, dict) and v.get("message"):
                return v["message"]
    return text


def judge(permissions: set[str], hosts: set[str], outside: str | None) -> tuple[str, Severity, str]:
    """(status, severity, what we found) from what the extension can do and where it came from."""
    broad = bool(hosts & BROAD)
    powers = [POWERFUL[p] for p in sorted(permissions) if p in POWERFUL]
    can = []
    if broad:
        can.append("read and change everything on every website you visit")
    can += powers
    what = ("It can " + ", ".join(can[:-1]) + (" and " if len(can) > 1 else "") + can[-1] + ".") if can else \
        "It has no access to the websites you visit beyond what you click."
    if outside:
        sev = Severity.high if (broad or powers) else Severity.medium
        return ("fail" if broad or powers else "warn"), sev, f"{outside} {what}"
    if broad and powers:
        return "warn", Severity.medium, what
    if broad:
        return "warn", Severity.low, what
    return "pass", Severity.low, what


def chromium_profiles(b: dict) -> list[SettingCheck]:
    out = []
    root: Path = b["root"]
    if not root.is_dir():
        return out
    profiles = [p for p in root.iterdir() if p.is_dir() and (p.name == "Default" or p.name.startswith("Profile "))]
    for profile in sorted(profiles):
        prefs = _json(profile / "Secure Preferences").get("extensions", {}).get("settings", {})
        for k, v in _json(profile / "Preferences").get("extensions", {}).get("settings", {}).items():
            prefs.setdefault(k, v)
        for ext_id, meta in prefs.items():
            if not isinstance(meta, dict):
                continue
            location = meta.get("location")
            if location in BUILT_IN or meta.get("was_installed_by_default") or meta.get("state") == 0 \
                    or meta.get("disable_reasons"):
                continue
            folder = None
            rel = meta.get("path")
            if rel:
                folder = Path(rel) if Path(rel).is_absolute() else profile / "Extensions" / rel
            else:
                versions = sorted((profile / "Extensions" / ext_id).glob("*")) if (profile / "Extensions" / ext_id).is_dir() else []
                folder = versions[-1] if versions else None
            manifest = _json(folder / "manifest.json") if folder else {}
            if not manifest:
                manifest = meta.get("manifest") or {}
            if not manifest or manifest.get("theme") or manifest.get("app"):
                continue
            name = _message(folder, manifest, str(manifest.get("name", ext_id))) if folder else str(manifest.get("name", ext_id))
            perms = {p for p in manifest.get("permissions", []) if isinstance(p, str)}
            hosts = {p for p in perms if "://" in p or p == "<all_urls>"}
            hosts |= {p for p in manifest.get("host_permissions", []) if isinstance(p, str)}
            for cs in manifest.get("content_scripts", []) or []:
                hosts |= {m for m in cs.get("matches", []) if isinstance(m, str)}
            update = str(manifest.get("update_url", ""))
            if location in POLICY:
                outside, origin = None, "Installed by your organisation."
            elif location in UNPACKED:
                outside, origin = "Loaded unpacked in developer mode, not from a store.", ""
            elif update and not any(u in update for u in STORE_URLS):
                outside, origin = "Installed from outside the store, by another program or a download.", ""
            elif not update and location not in POLICY:
                outside, origin = "Not from a store: it has no store to update it.", ""
            else:
                outside, origin = None, ""
            status, sev, found = judge(perms, hosts, outside)
            if origin:
                found = f"{origin} {found}"
                status = "pass" if status != "fail" else status
            page = f"{b['scheme']}://extensions/?id={ext_id}"
            out.append(SettingCheck(
                id=f"extension:{b['name']}:{profile.name}:{ext_id}", area="extensions",
                title=f"{name}", status=status, severity=sev,
                found=found + f" ({b['name']}, {'' if profile.name == 'Default' else profile.name + ', '}version "
                              f"{manifest.get('version', '?')})",
                why="Extensions see what you see in the browser. A bad update to a trusted extension has stolen "
                    "passwords and session cookies before.",
                how=f"If you don't use it, remove it in {b['name']}'s extensions page. If you do, check its "
                    "site access and set it to “On click” or “On specific sites”.",
                open_argv=[*b["open"], page], path=str(folder) if folder else None))
    return out


def firefox_profiles(b: dict) -> list[SettingCheck]:
    out = []
    root: Path = b["root"]
    if not root.is_dir():
        return out
    for profile in sorted(p for p in root.iterdir() if p.is_dir()):
        for a in _json(profile / "extensions.json").get("addons", []) or []:
            if not isinstance(a, dict) or a.get("type") != "extension" or not a.get("active"):
                continue
            location = a.get("location", "")
            if location in ("app-builtin", "app-system-defaults", "app-system-addons", "app-temporary"):
                continue
            perms = a.get("userPermissions") or {}
            permissions = {p for p in perms.get("permissions", []) if isinstance(p, str)}
            hosts = {p for p in perms.get("origins", []) if isinstance(p, str)}
            outside = None
            if a.get("signedState", 2) is not None and a.get("signedState", 2) <= 0:
                outside = "Not signed by Mozilla."
            elif location != "app-profile":
                outside = "Installed by another program, not from Firefox's add-ons site."
            status, sev, found = judge(permissions, hosts, outside)
            name = (a.get("defaultLocale") or {}).get("name") or a.get("id", "?")
            out.append(SettingCheck(
                id=f"extension:{b['name']}:{profile.name}:{a.get('id')}", area="extensions", title=name,
                status=status, severity=sev, found=f"{found} ({b['name']}, version {a.get('version', '?')})",
                why="Extensions see what you see in the browser. A bad update to a trusted extension has stolen "
                    "passwords and session cookies before.",
                how="If you don't use it, remove it in Firefox > Add-ons and themes. If you do, check its "
                    "permissions there.",
                open_argv=[*b["open"], "about:addons"]))
    return out


def run() -> list[SettingCheck]:
    out: list[SettingCheck] = []
    for b in browsers():
        try:
            out += chromium_profiles(b) if b["kind"] == "chromium" else firefox_profiles(b)
        except PermissionError:
            # macOS protects other apps' data; say so rather than showing nothing.
            out.append(SettingCheck(
                id=f"extension:{b['name']}:blocked", area="extensions", title=f"{b['name']} extensions",
                status="unknown", severity=Severity.medium,
                found=f"The system didn't let Device Check read {b['name']}'s extensions.",
                why="Extensions see what you see in the browser, so they're worth a look.",
                how="On a Mac, allow the app you run Device Check from (Terminal, iTerm or VS Code) in System Settings > "
                    "Privacy & Security > Full Disk Access, then Scan now. Or check the extensions page yourself.",
                open_argv=[*b["open"], f"{b.get('scheme', 'about')}://extensions" if b["kind"] == "chromium"
                           else "about:addons"]))
        except OSError:
            continue
    seen, unique = set(), []
    for c in out:                        # snap and regular Chromium can point at the same profile
        if c.id not in seen:
            seen.add(c.id)
            unique.append(c)
    order = {"fail": 0, "warn": 1, "pass": 2}
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(unique, key=lambda c: (order.get(c.status, 3), sev[c.severity.value], c.title.lower()))
