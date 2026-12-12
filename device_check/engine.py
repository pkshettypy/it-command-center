"""Turns the inventory into findings, and findings into a short list of suggestions."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .models import SEVERITY_ORDER, Finding, Item, SettingCheck, Severity
from .sources.base import Source, SourceError
from .versions import change_kind

SOURCE_LABEL = {"macos": "macOS", "apps": "Apps", "homebrew": "Homebrew", "pip": "Python", "npm": "Node.js",
                "windows_update": "Windows Update", "winget": "Windows apps", "apt": "Ubuntu (apt)", "snap": "Snap",
                "startup": "Startup", "disk": "Disk space"}
SYSTEM_SOURCES = {"macos", "windows_update"}
SYSTEM_WHY = {"macos": "Apple system updates often fix security holes that are already being used by attackers.",
              "windows_update": "Windows security updates often fix holes that are already being used by attackers."}


def _ids(xs: list[str], n: int = 3) -> str:
    return ", ".join(xs[:n]) + (f" and {len(xs) - n} more" if len(xs) > n else "")


def findings_for(items: list[Item], vulns: dict[str, list[str]], sources: dict[str, Source],
                 protected: set[str], exploited: set[str] | frozenset = frozenset(),
                 unsupported: dict[str, dict] | None = None) -> list[Finding]:
    out: list[Finding] = []
    unsupported = unsupported or {}
    for it in items:
        v = vulns.get(it.key, [])
        eol = unsupported.get(it.key, {})
        if not it.outdated and not v and not eol:
            continue
        hot = [x for x in v if x in exploited]
        system = it.source in SYSTEM_SOURCES
        change = "system" if system else change_kind(it.installed, it.latest) if it.outdated else "none"
        newer = f"{it.installed} → {it.latest}"
        vendor_security = bool(it.meta.get("security"))

        if it.outdated:
            fix_hint = f" Upgrade to {it.latest}."
        elif it.source == "runtimes":   # we only know what's installed, not what's newest
            fix_hint = f" Install the newest {it.name} {'.'.join(it.installed.split('.')[:2 if it.name == 'Python' else 1])} release."
        else:
            fix_hint = " No newer version is known here; check the publisher's site, or remove it if you don't need it."
        if hot:
            sev = Severity.critical
            title = "Actively exploited security issue"
            detail = (f"Attackers are using {_ids(hot)} against {it.name} {it.installed} right now, according to "
                      f"CISA's known-exploited list ({len(v)} published vulnerabilities in total).{fix_hint}")
        elif eol:
            sev = Severity.high
            title = "No longer supported"
            since = f" on {eol['eol']}" if eol.get("eol") else ""
            move = f" Move to {eol['product']} {eol['supported']} or newer." if eol.get("supported") else ""
            detail = (f"{eol['product']} {eol['cycle']} stopped getting security fixes{since}, so new holes in it "
                      f"won't be fixed.{move}" + (f" {len(v)} published vulnerabilities also affect this version." if v else ""))
        elif system:
            sev = Severity.high if it.meta.get("recommended", True) else Severity.medium
            title = "System update available"
            ready = f"{it.name} {it.latest} is ready to install (you have {it.installed})." if it.source == "macos" \
                else f"{it.name} is ready to install."
            detail = f"{ready} {SYSTEM_WHY[it.source]}"
            if it.meta.get("major_upgrade"):
                title = "New macOS version available"
                detail = (f"{it.name} ({it.latest}) is available; you have {it.installed}. It's a major upgrade, "
                          "so check that the apps you rely on support it before installing.")
        elif vendor_security:
            sev = Severity.high
            title = "Security update"
            detail = f"{newer}. Ubuntu marked this as a security fix."
        elif it.meta.get("to_snap"):
            sev, change = Severity.low, "switch"
            title = "Moves to the Snap version"
            detail = (f"Ubuntu now ships {it.name} as a Snap. Upgrading replaces your apt package "
                      f"({it.installed}) with the Snap version. Skip it if you prefer the apt package.")
        elif v:
            sev = Severity.high
            title = "Known security issue"
            detail = f"{len(v)} published vulnerabilit{'y' if len(v) == 1 else 'ies'} affect {it.name} {it.installed} ({_ids(v)}).{fix_hint}"
        elif change == "major":
            sev = Severity.medium
            title = "Major upgrade available"
            detail = f"{newer}. Major versions can change how things work; upgrade one at a time and test."
        elif it.source == "apps":
            sev = Severity.low
            title = "Newer app version"
            if it.managed_by == "App Store":
                detail = f"{newer} in the App Store."
            else:
                detail = (f"{newer} according to Homebrew's public app catalog. "
                          + ("The app updates itself when opened." if it.meta.get("auto_updates") else
                             "Use the app's own update menu."))
        else:
            sev = Severity.low
            title = "Update available"
            detail = f"{newer} ({change} update)."

        fix_note, fix = "", None
        src = sources.get(it.source)
        if it.name.lower() in protected:
            fix_note = "Protected in settings, so it's never changed from here."
        elif it.pinned:
            fix_note = "Pinned in Homebrew, so it stays on this version."
        elif it.outdated and src:
            try:
                plan = src.fix_for(it)
            except SourceError as e:
                plan, fix_note = None, str(e)
            if plan:
                fix = plan[0]
            elif not fix_note:
                fix_note = it.note or "Update it by hand."
        if it.note and not fix_note:
            fix_note = it.note

        out.append(Finding(
            id=Finding.make_id(it.key), source=it.source, kind=it.kind, name=it.name, installed=it.installed,
            latest=it.latest, severity=sev, change=change, title=title, detail=detail, vulns=v,
            security=bool(v) or vendor_security, system=system, batchable=getattr(src, "batchable", True),
            exploited=hot, eol=eol,
            fix=fix, fix_note=fix_note,
        ))
    out.sort(key=lambda f: (SEVERITY_ORDER[f.severity.value], not f.system, f.source, f.name.lower()))
    return out


UNUSED_DAYS = 90


def unused(items: list[Item], now: datetime | None = None) -> list[Item]:
    """Probably not needed: apps not opened for 90+ days, and Homebrew packages that were only
    installed for something else and that nothing uses any more."""
    now = now or datetime.now(timezone.utc)
    out = []
    for it in items:
        if it.source in ("homebrew", "apt") and it.meta.get("orphan"):
            out.append(it)
        elif it.source == "apps" and it.last_used and it.managed_by != "Apple":
            try:
                if now - datetime.fromisoformat(it.last_used) >= timedelta(days=UNUSED_DAYS):
                    out.append(it)
            except ValueError:
                pass
    return out


def low_risk(f: Finding) -> bool:
    """Safe to batch: an automatic patch/minor upgrade, or any upgrade that fixes a security issue."""
    return f.fix == "upgrade" and f.batchable and (f.change in ("patch", "minor") or f.security)


def summarize(items: list[Item], findings: list[Finding], settings: list[SettingCheck] | None = None,
              exposures: list[SettingCheck] | None = None, extras: list[Item] | None = None) -> dict:
    exposures, extras = exposures or [], extras or []
    per_source: dict[str, dict] = {}
    for it in items:
        s = per_source.setdefault(it.source, {"installed": 0, "outdated": 0})
        s["installed"] += 1
    for f in findings:
        per_source.setdefault(f.source, {"installed": 0, "outdated": 0})["outdated"] += 1
    return {
        "installed": len(items),
        "need_attention": len(findings),
        "security": sum(1 for f in findings if f.security),
        "exploited": sum(1 for f in findings if f.exploited),
        "unsupported": sum(1 for f in findings if f.eol),
        "system_updates": sum(1 for f in findings if f.system or f.source == "apt"),
        "major": sum(1 for f in findings if f.change == "major"),
        "low_risk": sum(1 for f in findings if low_risk(f)),
        "unused": len(unused(items)),
        "settings_to_fix": sum(1 for c in settings or [] if c.status == "fail"),
        "settings_to_review": sum(1 for c in settings or [] if c.status == "warn"),
        "settings_ok": sum(1 for c in settings or [] if c.status == "pass"),
        "settings_checked": len(settings or []),
        "malicious": sum(1 for c in exposures if c.area == "packages" and c.status == "fail"),
        "secrets_to_fix": sum(1 for c in exposures if c.area == "secrets" and c.status == "fail"),
        "secrets_to_review": sum(1 for c in exposures if c.area == "secrets" and c.status == "warn"),
        "extensions_to_fix": sum(1 for c in exposures if c.area == "extensions" and c.status == "fail"),
        "extensions_to_review": sum(1 for c in exposures if c.area == "extensions" and c.status == "warn"),
        "extensions": sum(1 for c in exposures if c.area == "extensions" and c.status != "unknown"),
        "startup": sum(1 for i in extras if i.source == "startup"),
        "startup_flagged": sum(1 for i in extras if i.source == "startup" and i.meta.get("flag")),
        "disk_bytes": sum(int(i.meta.get("bytes", 0)) for i in extras if i.source == "disk"),
        "per_source": per_source,
    }


def _names(xs: list, n: int = 5) -> str:
    return ", ".join(x.name for x in xs[:n]) + (" and more" if len(xs) > n else "")


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'s' if n != 1 else ''}"


def brief(findings: list[Finding], summary: dict, items: list[Item] | None = None,
          settings: list[SettingCheck] | None = None, exposures: list[SettingCheck] | None = None,
          extras: list[Item] | None = None) -> dict:
    steps = []
    exposures, extras = exposures or [], extras or []
    bad = [c for c in exposures if c.area == "packages" and c.status == "fail"]
    if bad:
        steps.append({"step": f"Remove {_plural(len(bad), 'malicious package')} today, then change your passwords "
                              "and tokens",
                      "why": "Known malware in your projects: " + ", ".join(c.title for c in bad[:4])
                             + ". See the Secrets & packages tab."})
    leaked = [c for c in exposures if c.area == "secrets" and c.status == "fail"]
    if leaked:
        steps.append({"step": f"Change {_plural(len(leaked), 'exposed secret')}",
                      "why": "Committed to git or saved in command history: " + ", ".join(c.title for c in leaked[:3])
                             + ". See the Secrets & packages tab."})
    sideloaded = [c for c in exposures if c.area == "extensions" and c.status == "fail"]
    if sideloaded:
        steps.append({"step": f"Check {_plural(len(sideloaded), 'browser extension')} from outside the store",
                      "why": ", ".join(c.title for c in sideloaded[:4]) + ". See the Extensions & startup tab."})
    hot = [f for f in findings if f.exploited]
    if hot:
        steps.append({"step": f"Fix {_plural(len(hot), 'actively exploited issue')} today",
                      "why": "Attackers are using these right now. " + _names(hot)})
    mac = [f for f in findings if f.source == "macos" and f.title != "New macOS version available"]
    if mac:
        steps.append({"step": f"Install the macOS update ({mac[0].name} {mac[0].latest})",
                      "why": "System updates carry the most important security fixes. Needs a restart."})
    mac_major = [f for f in findings if f.title == "New macOS version available"]
    if mac_major:
        steps.append({"step": f"Consider upgrading to {mac_major[0].name}",
                      "why": "Optional major upgrade. Check your apps support it first."})
    win = [f for f in findings if f.source == "windows_update"]
    if win:
        steps.append({"step": f"Install {_plural(len(win), 'Windows update')} from Settings > Windows Update",
                      "why": "System updates carry the most important security fixes. May need a restart."})
    apt = [f for f in findings if f.source == "apt"]
    if apt:
        sec = sum(1 for f in apt if f.security)
        steps.append({"step": f"Install {_plural(len(apt), 'Ubuntu update')}" + (f" ({sec} security)" if sec else ""),
                      "why": "They need your password: use “Run all in Terminal” below, or Ubuntu's Software Updater."})
    off = [c for c in settings or [] if c.status == "fail"]
    if off:
        steps.append({"step": f"Fix {_plural(len(off), 'security setting')}",
                      "why": ", ".join(c.title for c in off) + ". See the Security settings tab."})
    old = [f for f in findings if f.eol and not f.exploited]
    if old:
        steps.append({"step": f"Replace {_plural(len(old), 'unsupported item')}",
                      "why": "They no longer get security fixes. " + _names(old)})
    vul = [f for f in findings if f.security and not f.system and f.source != "apt" and not f.exploited]
    if vul:
        steps.append({"step": f"Upgrade {_plural(len(vul), 'package')} with known security issues", "why": _names(vul)})
    safe = [f for f in findings if low_risk(f) and not f.security]
    if safe:
        steps.append({"step": f"Run the {len(safe)} small updates in one batch" if len(safe) != 1 else "Run the 1 small update",
                      "why": "Patch and minor updates rarely break anything. Use “Upgrade all low-risk”."})
    major = [f for f in findings if f.change == "major" and f.fix and f.source != "apt"]
    if major:
        steps.append({"step": f"Review {_plural(len(major), 'major upgrade')} one at a time", "why": _names(major)})
    apps = [f for f in findings if f.source == "apps"]
    if apps:
        steps.append({"step": f"Open {_plural(len(apps), 'app')} so they update themselves", "why": _names(apps)})
    review = [c for c in exposures if c.area == "secrets" and c.status == "warn"]
    if review:
        steps.append({"step": f"Protect {_plural(len(review), 'stored secret')}",
                      "why": "Plain-text keys and SSH keys without a passphrase. See the Secrets & packages tab."})
    flagged = [i for i in extras if i.source == "startup" and i.meta.get("flag")]
    if flagged:
        steps.append({"step": f"Review {_plural(len(flagged), 'startup item')}",
                      "why": "Left behind or not signed by a known developer: " + _names(flagged, 4)})
    space = sum(int(i.meta.get("bytes", 0)) for i in extras if i.source == "disk")
    if space >= 1024 ** 3:
        steps.append({"step": f"Free up {space / 1024 ** 3:.1f} GB of developer caches and old project files",
                      "why": "They rebuild themselves when needed. See the Disk space tab."})
    idle = unused(items or [])
    idle_apps = [i for i in idle if i.source == "apps"]
    orphans = [i for i in idle if i.source in ("homebrew", "apt")]
    if idle_apps:
        steps.append({"step": f"Uninstall {_plural(len(idle_apps), 'app')} you haven't opened in 3+ months, "
                              f"if you don't need {'them' if len(idle_apps) != 1 else 'it'}", "why": _names(idle_apps)})
    if orphans:
        where = " and ".join(sorted({SOURCE_LABEL[i.source].split(" ")[0] for i in orphans}))
        steps.append({"step": f"Remove {_plural(len(orphans), where + ' package')} nothing uses any more",
                      "why": "Left behind by other packages. " + _names(orphans)})
    n = summary["need_attention"]
    headline = (f"{n} of {summary['installed']} installed items need attention" if n
                else f"All {summary['installed']} installed items are up to date")
    if off:
        headline += f", and {_plural(len(off), 'security setting')} {'needs' if len(off) == 1 else 'need'} fixing"
    return {"headline": headline, "priorities": steps}


def collect_all(sources: list[Source]) -> tuple[list[Item], dict[str, str]]:
    """Run every source in parallel. A source that fails is reported, not fatal."""
    from concurrent.futures import ThreadPoolExecutor

    items: list[Item] = []
    errors: dict[str, str] = {}
    live = [s for s in sources if s.available()]
    for s in sources:
        if s not in live:
            errors[s.name] = "not installed on this machine"
    with ThreadPoolExecutor(max_workers=max(1, len(live))) as pool:
        futures = {s.name: pool.submit(s.collect) for s in live}
        for name, fut in futures.items():
            try:
                items.extend(fut.result())
            except Exception as e:
                errors[name] = str(e) or type(e).__name__
    return items, errors
