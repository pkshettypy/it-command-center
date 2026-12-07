"""Vulnerabilities in apps (NVD), actively exploited ones (CISA), and unsupported software
(endoflife.date). All network calls are replaced with recorded fakes."""
import urllib.parse
from datetime import date
from pathlib import Path

from device_check.advisories import Advisories, affects, cpe_for, cpes_for, nvd_version
from device_check.config import Config
from device_check.engine import brief, findings_for, summarize
from device_check.eol import EndOfLife, cycle_of, target
from device_check.models import Item
from device_check.runner import Result
from device_check.service import Service
from device_check.sources.apt import AptSource
from device_check.sources.base import Source
from device_check.sources.runtimes import RuntimesSource


def item(source, name, installed, latest=None, kind="app", **meta):
    return Item(source=source, kind=kind, name=name, installed=installed, latest=latest or installed, meta=meta)


def vulnerable(cve_id, cpe, version="*", is_vulnerable=True, **bounds):
    """A CVE record in NVD's shape, marking one product (and version range)."""
    match = {"vulnerable": is_vulnerable, "criteria": f"cpe:2.3:a:{cpe}:{version}:*:*:*:*:*:*:*", **bounds}
    return {"id": cve_id, "configurations": [{"nodes": [{"cpeMatch": [match]}]}]}


class FakeNet:
    """Answers NVD and CISA URLs from canned data, and records every call."""

    def __init__(self, nvd=None, kev=(), fail=()):
        self.nvd, self.kev, self.fail = nvd or {}, list(kev), set(fail)
        self.calls = []

    def __call__(self, url, headers):
        self.calls.append(url)
        if "known_exploited" in url:
            return {"vulnerabilities": [{"cveID": c} for c in self.kev]}
        match = urllib.parse.unquote(url.split("virtualMatchString=", 1)[1].split("&", 1)[0])
        cpe = ":".join(match.split(":")[3:5])
        for needle, ids in self.nvd.items():
            if needle in url:
                if needle in self.fail:
                    raise RuntimeError("NVD down")
                return {"totalResults": len(ids), "resultsPerPage": 2000,
                        "vulnerabilities": [{"cve": vulnerable(i, cpe, versionEndExcluding="999")} for i in ids]}
        return {"totalResults": 0, "resultsPerPage": 2000, "vulnerabilities": []}


# ---- which software is checked, and how ------------------------------------
def test_names_map_to_nvd_products():
    assert cpe_for(item("apps", "Google Chrome", "158.0")) == "google:chrome"
    assert cpe_for(item("homebrew", "python@3.12", "3.12.4", kind="formula")) == "python:python"
    assert cpe_for(item("winget", "Mozilla Firefox (x64 en-US)", "146.0", id="Mozilla.Firefox")) == "mozilla:firefox"
    assert cpe_for(item("winget", "x", "1", id="mozilla.firefox")) == "mozilla:firefox"       # IDs aren't case-sensitive
    assert cpe_for(item("snap", "code", "1.9")) == "microsoft:visual_studio_code"
    assert cpe_for(item("apt", "firefox", "161.0")) is None        # Ubuntu backports fixes: use apt security instead
    assert cpe_for(item("pip", "Django", "5.0.6")) is None         # OSV.dev covers pip and npm
    assert cpe_for(item("apps", "Notion", "3.9.6")) is None        # not on the checked list: no guessing
    assert cpes_for(item("apps", "zoom.us", "6.1.10")) == ["zoom:zoom", "zoom:meetings", "zoom:workplace_desktop"]
    assert cpes_for(item("apps", "Slack", "4.4")) == []             # Slack has no NVD entry


def test_versions_are_cleaned_for_nvd():
    assert nvd_version(item("apps", "zoom.us", "6.1.10 (38818)")) == "6.1.10"
    assert nvd_version(item("homebrew", "openssl@3", "3.3.2_1", kind="formula")) == "3.3.2"
    assert nvd_version(item("runtimes", "Node.js", "v22.1.0")) == "22.1.0"
    assert nvd_version(item("homebrew", "openssl@1.1", "1.1.1w", kind="formula")) == "1.1.1w"
    assert nvd_version(item("homebrew", "mysql", "26.10.0_1", kind="formula")) == "26.10.0"


# ---- NVD lookups -------------------------------------------------------------
def test_lookup_finds_cached_and_rate_limited(tmp_path):
    net = FakeNet(nvd={"google%3Achrome%3A120.0": ["CVE-2024-1", "CVE-2024-2"]})
    sleeps = []
    adv = Advisories(tmp_path, fetch_json=net, sleep=sleeps.append, now=lambda: 1000.0)   # clock stands still
    items = [item("apps", "Google Chrome", "120.0"), item("apps", "Visual Studio Code", "1.149.0"),
             item("apps", "Notion", "3.9.6")]
    found = adv.lookup(items)
    assert found == {items[0].key: ["CVE-2024-1", "CVE-2024-2"]}
    assert len(net.calls) == 2                        # Chrome and VS Code; Notion isn't checked
    assert sleeps == [6.5]                            # waits between requests (NVD allows 5 per 30 s)
    adv.lookup(items)
    assert len(net.calls) == 2                        # second scan within a day uses the cache


def test_lookup_pages_through_large_results(tmp_path):
    calls = []

    def fetch(url, headers):
        calls.append(url)
        start = int(url.rsplit("startIndex=", 1)[1])
        return {"totalResults": 3, "resultsPerPage": 2,
                "vulnerabilities": [{"cve": vulnerable(f"CVE-{start + i}", "mozilla:firefox", "120.0")}
                                    for i in range(min(2, 3 - start))]}
    adv = Advisories(tmp_path, fetch_json=fetch, sleep=lambda s: None)
    it = item("apps", "Firefox", "120.0")
    assert adv.lookup([it]) == {it.key: ["CVE-0", "CVE-1", "CVE-2"]} and len(calls) == 2


def test_one_failure_doesnt_stop_the_rest(tmp_path):
    net = FakeNet(nvd={"google%3Achrome": ["CVE-1"], "zoom%3Ameetings": ["CVE-2"], "zoom%3Azoom%3A": ["CVE-3"]},
                  fail={"google%3Achrome"})
    adv = Advisories(tmp_path, fetch_json=net, sleep=lambda s: None)
    items = [item("apps", "Google Chrome", "120.0"), item("apps", "zoom.us", "6.1.10")]
    assert adv.lookup(items) == {items[1].key: ["CVE-2", "CVE-3"]}          # Zoom's names are combined
    assert adv.errors == ["Google Chrome: RuntimeError"]


def test_api_key_is_sent_and_shortens_the_wait(tmp_path):
    seen, sleeps = [], []
    clock = iter(range(1000, 2000))
    adv = Advisories(tmp_path, api_key="k123", sleep=sleeps.append, now=lambda: next(clock),
                     fetch_json=lambda url, headers: seen.append(headers) or {"totalResults": 0, "vulnerabilities": []})
    adv.lookup([item("apps", "Google Chrome", "1.0"), item("apps", "Firefox", "1.0")])
    assert seen[0] == {"apiKey": "k123"} and all(s < 1 for s in sleeps)


def test_exploited_list_is_cached(tmp_path):
    net = FakeNet(kev=["CVE-2024-1"])
    adv = Advisories(tmp_path, fetch_json=net)
    assert adv.exploited() == {"CVE-2024-1"} and adv.exploited() == {"CVE-2024-1"}
    assert len(net.calls) == 1


def test_disabled_lookups_do_nothing(tmp_path):
    net = FakeNet()
    assert Advisories(tmp_path, enabled=False, fetch_json=net).lookup([item("apps", "Google Chrome", "1.0")]) == {}
    assert net.calls == []


# ---- end of support ----------------------------------------------------------
def test_release_lines():
    assert cycle_of("python", "3.9.18") == "3.9"
    assert cycle_of("nodejs", "22.1.0") == "22"
    assert cycle_of("postgresql", "9.6.24") == "9.6" and cycle_of("postgresql", "16.4") == "16"
    assert cycle_of("openssl", "1.1.1w") == "1.1.1" and cycle_of("openssl", "3.0.15") == "3.0"
    assert cycle_of("macos", "14.7.1") == "14" and cycle_of("macos", "10.15.7") == "10.15"
    assert cycle_of("ubuntu", "20.04") == "20.04"
    assert target(item("macos", "macOS", "14.7.1", kind="system")) == ("macos", "14")
    assert target(item("homebrew", "python@3.9", "3.9.18", kind="formula")) == ("python", "3.9")
    assert target(item("homebrew", "node", "22.1.0", kind="formula")) == ("nodejs", "22")
    assert target(item("winget", "Python 3.8", "3.8.10", id="Python.Python.3.8")) == ("python", "3.8")
    assert target(item("apps", "Safari", "27.2")) is None


RELEASES = {
    "python": [{"cycle": "3.13", "eol": "2029-10-31"}, {"cycle": "3.12", "eol": "2028-10-31"}, {"cycle": "3.9", "eol": "2025-10-31"}],
    "macos": [{"cycle": "27", "eol": False}, {"cycle": "15", "eol": False}, {"cycle": "14", "eol": "2026-09-14"}],
}


def eol_checker(tmp_path):
    calls = []

    def fetch(url):
        calls.append(url)
        return RELEASES[url.rsplit("/", 1)[1].removesuffix(".json")]
    return EndOfLife(tmp_path, fetch_json=fetch, today=lambda: date(2026, 12, 7)), calls


def test_unsupported_software_is_found(tmp_path):
    checker, calls = eol_checker(tmp_path)
    old_py = item("homebrew", "python@3.9", "3.9.18", kind="formula")
    new_py = item("homebrew", "python@3.12", "3.12.4", kind="formula")
    old_mac = item("macos", "macOS", "14.7.1", kind="system")
    out = checker.check([old_py, new_py, old_mac])
    assert set(out) == {old_py.key, old_mac.key}
    assert out[old_py.key] == {"product": "Python", "cycle": "3.9", "eol": "2025-10-31", "supported": "3.13"}
    assert out[old_mac.key]["supported"] == "27"
    checker.check([old_py])
    assert len(calls) == 2                            # python and macos fetched once, then cached


# ---- how they show up --------------------------------------------------------
def test_exploited_and_unsupported_lead_the_list():
    chrome = item("apps", "Google Chrome", "120.0", latest="158.0")
    py = item("homebrew", "python@3.9", "3.9.18", kind="formula")
    jq = item("homebrew", "jq", "1.7.0", latest="1.7.1", kind="formula")
    findings = findings_for([jq, py, chrome], {chrome.key: ["CVE-2024-1", "CVE-2024-2"]}, {}, set(),
                            exploited={"CVE-2024-2"},
                            unsupported={py.key: {"product": "Python", "cycle": "3.9", "eol": "2025-10-31", "supported": "3.13"}})
    assert [(f.name, f.severity.value, f.title) for f in findings] == [
        ("Google Chrome", "critical", "Actively exploited security issue"),
        ("python@3.9", "high", "No longer supported"),
        ("jq", "low", "Update available")]
    assert findings[0].exploited == ["CVE-2024-2"] and "Upgrade to 158.0." in findings[0].detail
    node = item("runtimes", "Node.js", "22.17.0", kind="runtime")
    [f] = findings_for([node], {node.key: ["CVE-X"]}, {}, set(), exploited={"CVE-X"})
    assert "Install the newest Node.js 22 release" in f.detail
    assert "stopped getting security fixes on 2025-10-31" in findings[1].detail
    summary = summarize([jq, py, chrome], findings)
    assert summary["exploited"] == 1 and summary["unsupported"] == 1
    steps = [s["step"] for s in brief(findings, summary)["priorities"]]
    assert steps[0] == "Fix 1 actively exploited issue today" and "Replace 1 unsupported item" in steps


class StaticSource(Source):
    name = "apps"

    def __init__(self, items):
        self._items = items

    def available(self):
        return True

    def collect(self):
        return list(self._items)


def test_scan_runs_both_checks_and_reports_failures(tmp_path):
    chrome = item("apps", "Google Chrome", "120.0", latest="158.0")
    zoom = item("apps", "zoom.us", "6.1.10")
    old_mac = Item(source="apps", kind="app", name="Firefox", installed="120.0", latest="146.0")
    net = FakeNet(nvd={"google%3Achrome": ["CVE-9"], "mozilla%3Afirefox": ["CVE-8"]}, kev=["CVE-9"], fail={"zoom%3Ameetings"})
    net.nvd["zoom%3Ameetings"] = []
    checker, _ = eol_checker(tmp_path)
    svc = Service(Config(data_dir=tmp_path / "data", notify=False), sources=[StaticSource([chrome, zoom, old_mac])],
                  vuln_lookup=lambda items: {}, notifier=lambda t, m: None,
                  advisories=Advisories(tmp_path, fetch_json=net, sleep=lambda s: None), eol=checker)
    snap = svc.run_scan("test")
    by = {f["name"]: f for f in snap["findings"]}
    assert by["Google Chrome"]["severity"] == "critical" and by["Google Chrome"]["exploited"] == ["CVE-9"]
    assert by["Firefox"]["title"] == "Known security issue" and by["Firefox"]["vulns"] == ["CVE-8"]
    assert "zoom.us" in snap["errors"]["vulnerability database"]          # reported, not fatal
    assert snap["phase"] == "" and not snap["scanning"]


# ---- new inventory items -------------------------------------------------------
def test_runtimes_on_path(tmp_path):
    class R:
        def which(self, name):
            return {"python3": str(tmp_path / "bin" / "python3"), "node": "/opt/homebrew/bin/node"}.get(name)

        def run(self, argv, timeout=20, env=None):
            return Result(0, "Python 3.9.18\n") if argv[0].endswith("python3") else Result(0, "v22.1.0\n")
    items = RuntimesSource(R()).collect()
    assert [(i.name, i.installed) for i in items] == [("Python", "3.9.18")]   # Homebrew's node is left to Homebrew
    assert not items[0].outdated


def test_windows_store_python_placeholder_is_ignored():
    class R:
        def which(self, name):
            return "C:/Users/x/AppData/Local/Microsoft/WindowsApps/python.exe" if name == "python" else None

        def run(self, argv, timeout=20, env=None):
            return Result(9009, "", "")
    assert RuntimesSource(R()).collect() == []


def test_ubuntu_release_is_listed(tmp_path):
    os_release = tmp_path / "os-release"
    os_release.write_text('NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="20.04"\n')
    src = AptSource(None, os_release=os_release)
    ubuntu = src._ubuntu()
    assert ubuntu.name == "Ubuntu" and ubuntu.installed == "20.04" and target(ubuntu) == ("ubuntu", "20.04")
    os_release.write_text('ID=debian\nVERSION_ID="12"\n')
    assert src._ubuntu() is None


def test_only_counts_cves_that_affect_this_product_and_version():
    py = "python:python"
    # A Django bug lists Python only as the platform it runs on: not a Python vulnerability.
    django_cve = {"id": "CVE-D", "configurations": [{"nodes": [
        {"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:djangoproject:django:*:*:*:*:*:*:*:*",
                       "versionEndExcluding": "3.2.2"}]},
        {"cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*",
                       "versionStartIncluding": "3.9.5"}]}]}]}
    assert not affects(django_cve, py, "3.12.16")
    assert affects(vulnerable("CVE-1", py, versionEndExcluding="3.12.17"), py, "3.12.16")
    assert not affects(vulnerable("CVE-2", py, versionEndExcluding="3.12.16"), py, "3.12.16")    # fixed in this one
    assert not affects(vulnerable("CVE-3", py, versionStartIncluding="3.13.0", versionEndExcluding="3.13.5"), py, "3.12.16")
    assert affects(vulnerable("CVE-4", py, "3.12.16"), py, "3.12.16")                           # exact version
    assert not affects(vulnerable("CVE-5", py, "3.12.15"), py, "3.12.16")
    assert not affects(vulnerable("CVE-6", py), py, "3.12.16")       # "every version", no range: too vague
    assert not affects(vulnerable("CVE-7", "openssl:openssl", is_vulnerable=False, versionEndIncluding="9"),
                       "openssl:openssl", "3.5.10")                  # running-on entries never count
    # NVD sometimes bounds a range with a git snapshot date: 9.1 isn't "before 2025-01-13"
    assert not affects(vulnerable("CVE-2025-25468", "ffmpeg:ffmpeg", versionEndExcluding="2025-01-13"), "ffmpeg:ffmpeg", "9.1")
    assert affects(vulnerable("CVE-8", "sqlite:sqlite", versionEndExcluding="3.49.1"), "sqlite:sqlite", "3.48.0")
    # OpenSSL letter releases: 1.1.1w is long past the 1.1.1a fix, and isn't the bare "1.1.1"
    ossl = "openssl:openssl"
    assert not affects(vulnerable("CVE-2018-0734", ossl, versionStartIncluding="1.1.1", versionEndExcluding="1.1.1a"), ossl, "1.1.1w")
    assert affects(vulnerable("CVE-X", ossl, versionStartIncluding="1.1.1", versionEndExcluding="1.1.1x"), ossl, "1.1.1w")
    assert not affects(vulnerable("CVE-Y", ossl, "1.1.1"), ossl, "1.1.1w")
    assert affects(vulnerable("CVE-Z", py, versionEndExcluding="3.13.0"), py, "3.13.0rc1")          # rc is before release
    assert affects(vulnerable("CVE-W", py, "3.12"), py, "3.12.0")                                   # 3.12 == 3.12.0
