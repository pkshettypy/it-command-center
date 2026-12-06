"""Turn a CI scan's state.json into GitHub annotations, so the results show on the run's
summary page: items per source, anything skipped and why, and a few sample findings."""
import json
import sys
from collections import Counter


def clean(text: str) -> str:
    # GitHub annotation escaping: one line, % and newlines encoded.
    return str(text).replace("%", "%25").replace("\r", " ").replace("\n", " ")[:900]


state = json.load(open(sys.argv[1], encoding="utf-8"))
items, findings, errors = state["items"], state["findings"], state["errors"]
installed = Counter(i["source"] for i in items)
attention = Counter(f["source"] for f in findings)

parts = [f"{s}: {installed[s]} installed, {attention[s]} need attention" for s in sorted(installed)]
print(f"::notice title=Scan summary::{clean(f'{len(items)} items. ' + '; '.join(parts))}")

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
