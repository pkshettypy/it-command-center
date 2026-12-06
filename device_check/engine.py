"""Turns the inventory into findings, and findings into a short list of suggestions."""
from __future__ import annotations

from .models import SEVERITY_ORDER, Finding, Item, Severity
from .sources.base import Source, SourceError
from .versions import change_kind

SOURCE_LABEL = {"macos": "macOS", "apps": "Apps", "homebrew": "Homebrew", "pip": "Python", "npm": "Node.js"}


def findings_for(items: list[Item], vulns: dict[str, list[str]], sources: dict[str, Source],
                 protected: set[str]) -> list[Finding]:
    out: list[Finding] = []
    for it in items:
        v = vulns.get(it.key, [])
        if not it.outdated and not v:
            continue
        change = "system" if it.source == "macos" else change_kind(it.installed, it.latest) if it.outdated else "none"
        newer = f"{it.installed} → {it.latest}"

        if it.source == "macos":
            sev = Severity.high if it.meta.get("recommended", True) else Severity.medium
            title = "System update available"
            detail = (f"{it.name} {it.latest} is ready to install (you have {it.installed}). "
                      "Apple system updates often fix security holes that are already being used by attackers.")
        elif v:
            sev = Severity.high
            title = "Known security issue"
            fixed = f" Upgrading to {it.latest} may fix it; check the advisory." if it.outdated else \
                " No newer version yet; watch the advisory or remove the package if unused."
            detail = f"{len(v)} published vulnerabilit{'y' if len(v) == 1 else 'ies'} affect {it.name} {it.installed}.{fixed}"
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
            fix=fix, fix_note=fix_note,
        ))
    out.sort(key=lambda f: (SEVERITY_ORDER[f.severity.value], f.source != "macos", f.source, f.name.lower()))
    return out


def low_risk(f: Finding) -> bool:
    """Safe to batch: an automatic patch/minor upgrade, or any upgrade that fixes a security issue."""
    return f.fix == "upgrade" and (f.change in ("patch", "minor") or bool(f.vulns))


def summarize(items: list[Item], findings: list[Finding]) -> dict:
    per_source: dict[str, dict] = {}
    for it in items:
        s = per_source.setdefault(it.source, {"installed": 0, "outdated": 0})
        s["installed"] += 1
    for f in findings:
        per_source.setdefault(f.source, {"installed": 0, "outdated": 0})["outdated"] += 1
    return {
        "installed": len(items),
        "need_attention": len(findings),
        "security": sum(1 for f in findings if f.vulns),
        "system_updates": sum(1 for f in findings if f.source == "macos"),
        "major": sum(1 for f in findings if f.change == "major"),
        "low_risk": sum(1 for f in findings if low_risk(f)),
        "per_source": per_source,
    }


def brief(findings: list[Finding], summary: dict) -> dict:
    steps = []
    sysu = [f for f in findings if f.source == "macos"]
    if sysu:
        steps.append({"step": f"Install the macOS update ({sysu[0].name} {sysu[0].latest})",
                      "why": "System updates carry the most important security fixes. Needs a restart."})
    vul = [f for f in findings if f.vulns]
    if vul:
        names = ", ".join(f.name for f in vul[:5]) + (" and more" if len(vul) > 5 else "")
        steps.append({"step": f"Upgrade {len(vul)} package{'s' if len(vul) != 1 else ''} with known security issues",
                      "why": names})
    safe = [f for f in findings if low_risk(f) and not f.vulns]
    if safe:
        steps.append({"step": f"Run the {len(safe)} small updates in one batch",
                      "why": "Patch and minor updates rarely break anything. Use “Upgrade all low-risk”."})
    major = [f for f in findings if f.change == "major" and f.fix]
    if major:
        steps.append({"step": f"Review {len(major)} major upgrade{'s' if len(major) != 1 else ''} one at a time",
                      "why": ", ".join(f.name for f in major[:5]) + (" and more" if len(major) > 5 else "")})
    apps = [f for f in findings if f.source == "apps"]
    if apps:
        steps.append({"step": f"Open {len(apps)} app{'s' if len(apps) != 1 else ''} so they update themselves",
                      "why": ", ".join(f.name for f in apps[:5])})
    n = summary["need_attention"]
    headline = (f"{n} of {summary['installed']} installed items need attention" if n
                else f"All {summary['installed']} installed items are up to date")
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
