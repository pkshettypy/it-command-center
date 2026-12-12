"""Turn a CI scan's state.json into GitHub annotations, so the results show on the run's
summary page: items per source, anything skipped and why, and a few sample findings."""
import json
import sys
from collections import Counter


def clean(text: str) -> str:
    # GitHub annotation escaping: one line, % and newlines encoded.
    return str(text).replace("%", "%25").replace("\r", " ").replace("\n", " ")[:900]


try:
    state = json.load(open(sys.argv[1], encoding="utf-8"))
except FileNotFoundError:
    print("::warning title=No scan results::The scan didn't run, so there is nothing to summarise.")
    sys.exit(0)
items, findings, errors = state["items"], state["findings"], state["errors"]
installed = Counter(i["source"] for i in items)
attention = Counter(f["source"] for f in findings)

parts = [f"{s}: {installed[s]} installed, {attention[s]} need attention" for s in sorted(installed)]
security = sum(1 for f in findings if f.get("security"))
exploited = sum(1 for f in findings if f.get("exploited"))
unsupported = [f"{f['name']} {f['installed']}" for f in findings if f.get("eol")]
head = f"{len(items)} items, {security} with security issues, {exploited} actively exploited, {len(unsupported)} unsupported. "
print(f"::notice title=Scan summary::{clean(head + '; '.join(parts))}")
if unsupported:
    print(f"::notice title=No longer supported::{clean(', '.join(unsupported))}")
for f in findings:
    if f.get("security") and f["source"] not in ("pip", "npm", "apt"):
        print(f"::notice title=Vulnerable {f['source']}::{clean(f['name'] + ' ' + f['installed'] + ': ' + ', '.join(f.get('vulns', [])[:5]))}")

settings = state.get("settings", [])
if settings:
    print("::notice title=Security settings::" + clean("; ".join(f"{c['title']}: {c['status']} ({c['found']})" for c in settings)))

exposures, extras, sweep = state.get("exposures", []), state.get("extras", []), state.get("sweep", {})
if sweep:
    counts = Counter(c["area"] + ":" + c["status"] for c in exposures)
    print("::notice title=Projects and secrets::" + clean(
        f"{sweep.get('folders', 0)} folders searched, {sweep.get('packages', 0)} packages in {sweep.get('projects', 0)} "
        f"projects; malicious {counts['packages:fail']}, secrets to fix {counts['secrets:fail']}, "
        f"secrets to review {counts['secrets:warn']}"))
ext = [c for c in exposures if c["area"] == "extensions"]
if ext:
    print("::notice title=Browser extensions::" + clean("; ".join(f"{c['title']}: {c['status']}" for c in ext[:15])))
for source, title in (("startup", "Starts at login"), ("disk", "Space you can free")):
    rows = [i for i in extras if i["source"] == source]
    if rows:
        print(f"::notice title={title}::" + clean("; ".join(
            f"{i['name']} ({i['installed'] if source == 'disk' else i.get('managed_by') or 'unknown'}"
            f"{', ' + i['note'] if i.get('note') else ''})" for i in rows[:15])))

for source, error in sorted(errors.items()):
    print(f"::warning title=Skipped {source}::{clean(error)}")

for source in sorted(installed):
    sample = [f for f in findings if f["source"] == source][:4]
    if sample:
        shown = "; ".join(f"{f['name']} {f['installed']} -> {f['latest']} ({f['severity']})" for f in sample)
        print(f"::notice title=Sample {source}::{clean(shown)}")
    else:
        names = [i["name"] + " " + i["installed"] for i in items if i["source"] == source][:4]
        print(f"::notice title=Sample {source}::{clean('up to date: ' + ', '.join(names))}")
