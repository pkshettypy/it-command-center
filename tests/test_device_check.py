import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from device_check.actions import ActionError, failure_hint
from device_check.app import create_app
from device_check.catalog import CaskCatalog, build_index
from device_check.config import Config
from device_check.engine import collect_all, findings_for, low_risk
from device_check.models import Item
from device_check.runner import Result
from device_check.service import Service
from device_check.sources.apps import AppsSource, parse_mas_outdated
from device_check.sources.base import SourceError, safe
from device_check.sources.homebrew import HomebrewSource
from device_check.sources.macos import MacOSSource, parse_softwareupdate
from device_check.sources.npm import NpmSource
from device_check.sources.pip import PipSource
from device_check.versions import change_kind, is_newer, numbers
from tests.conftest import CATALOG, FakeRunner


@pytest.fixture(autouse=True)
def as_a_mac(monkeypatch):
    """These tests cover the Mac sources (Finder, Terminal, osascript). Pin the platform so
    they behave the same on Linux and Windows test machines. test_platforms.py covers the others."""
    from device_check import platforms
    monkeypatch.setattr(platforms, "current", lambda: "mac")


def make_service(tmp_path, apps_dir, runner=None, vulns=None, **cfg):
    runner = runner or FakeRunner()
    brew = HomebrewSource(runner)
    sources = [MacOSSource(runner), AppsSource(runner, [apps_dir], lambda: build_index(CATALOG), brew.installed_casks),
               brew, PipSource(runner), NpmSource(runner)]
    alerts = []
    cfg.setdefault("nvd_lookup", False)
    cfg.setdefault("eol_lookup", False)
    svc = Service(Config(data_dir=tmp_path / "data", **cfg), runner=runner, sources=sources,
                  vuln_lookup=lambda items: vulns or {}, notifier=lambda t, m: alerts.append(m))
    svc.alerts = alerts
    return svc


def by_name(svc, name):
    return next(f for f in svc.findings if f.name == name)


# ---- versions ----------------------------------------------------------
def test_version_parsing_handles_real_world_formats():
    assert numbers("6.1.10 (38818)") == (6, 1, 10)
    assert numbers("1.3.9.2055.g1234abcd,abc") == (1, 3, 9, 2055)
    assert numbers("1.18.2_1") == (1, 18, 2, 1)
    assert numbers("2024-12-31") == (2024, 12, 31)
    assert is_newer("158.0.8127.108", "158.0.8127.120")
    assert not is_newer("1.3.9.2055", "1.3.9.2055.1234", shared_prefix_only=True)
    assert not is_newer("2.0", "1.9")
    assert change_kind("22.1.0", "24.0.0") == "major"
    assert change_kind("3.11.0", "3.15.3") == "minor"
    assert change_kind("3.3.1", "3.3.2") == "patch"
    assert change_kind("20240722.0", "20260817.0") == "minor"


# ---- sources -----------------------------------------------------------
def test_softwareupdate_parser():
    ups = parse_softwareupdate(FakeRunner().softwareupdate)
    assert ups == [{"label": "macOS Golden Gate 27.2.2-26B140", "title": "macOS Golden Gate 27.2.2",
                    "version": "27.2.2", "size": "1234KiB", "recommended": "YES", "action": "restart"}]
    assert parse_softwareupdate("No new software available.") == []


def test_mas_parser():
    assert parse_mas_outdated("497799835 Xcode (15.0 -> 15.1)\n") == {"xcode": "15.1"}


def test_homebrew_inventory_marks_outdated_and_pinned():
    items = {i.name: i for i in HomebrewSource(FakeRunner()).collect()}
    assert items["openssl@3"].outdated and items["openssl@3"].latest == "3.3.2"
    assert not items["jq"].outdated
    assert items["postgresql@16"].pinned
    assert items["firefox"].kind == "cask"


def test_apps_skip_brew_managed_and_compare_against_catalog(apps_dir):
    runner = FakeRunner()
    src = AppsSource(runner, [apps_dir], lambda: build_index(CATALOG), HomebrewSource(runner).installed_casks)
    items = {i.name: i for i in src.collect()}
    assert "Visual Studio Code" not in items            # Homebrew covers it
    assert items["Google Chrome"].outdated and items["Google Chrome"].meta["auto_updates"]
    assert not items["Spotify"].outdated                # build suffix isn't a newer version
    assert items["Keynote"].managed_by == "App Store"
    assert items["Safari"].managed_by == "Apple"
    assert items["Homemade"].latest is None
    assert items["zoom.us"].outdated and items["zoom.us"].latest == "7.2.5.90525"   # found via its .pkg uninstall list


def test_catalog_index_skips_deprecated_and_caches(tmp_path):
    calls = []
    cat = CaskCatalog(tmp_path, fetch=lambda: calls.append(1) or CATALOG)
    idx = cat.load()
    assert "old.app" not in idx and idx["google chrome.app"]["token"] == "google-chrome"
    cat.load()
    assert len(calls) == 1


def test_missing_tool_is_reported_not_fatal():
    runner = FakeRunner(tools=("brew",))
    items, errors = collect_all([HomebrewSource(runner), NpmSource(runner)])
    assert items and errors == {"npm": "not installed on this machine"}


def test_unsafe_names_are_refused():
    assert safe("@scope/pkg") == "@scope/pkg"
    for bad in ("foo; rm -rf ~", "-rf", "$(whoami)", "a b"):
        with pytest.raises(SourceError):
            safe(bad)


# ---- findings ----------------------------------------------------------
def test_scan_builds_prioritised_findings(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir, vulns={"pip:package:requests": ["GHSA-xxxx", "PYSEC-1"]})
    snap = svc.run_scan("test")
    names = [f["name"] for f in snap["findings"]]
    assert names[0] == "macOS"                              # system update first
    assert by_name(svc, "macOS").fix == "open"
    req = by_name(svc, "requests")
    assert req.severity == "high" and req.vulns == ["GHSA-xxxx", "PYSEC-1"]
    assert by_name(svc, "node").change == "major" and by_name(svc, "node").severity == "medium"
    assert by_name(svc, "openssl@3").severity == "low"
    assert by_name(svc, "postgresql@16").fix is None        # pinned
    assert by_name(svc, "Google Chrome").fix == "open"
    assert "jq" not in names and "Safari" not in names
    assert snap["summary"]["security"] == 1 and snap["summary"]["system_updates"] == 1
    assert by_name(svc, "node").id not in snap["low_risk_ids"]
    assert snap["brief"]["priorities"][0]["step"].startswith("Install the macOS update")


def test_protected_items_get_no_fix(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir, protected={"openssl@3"})
    svc.run_scan("test")
    assert by_name(svc, "openssl@3").fix is None


def test_alert_only_when_something_new(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    svc.run_scan("test")
    assert len(svc.alerts) == 1 and "1 system update" in svc.alerts[0]


# ---- fixes -------------------------------------------------------------
def test_upgrade_needs_approval_then_runs_and_logs(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    f = by_name(svc, "openssl@3")
    a = svc.propose(f.id, "pk")
    assert a.status == "proposed" and not any(c[1:2] == ["upgrade"] for c in svc.runner.calls)
    a = svc.approve(a.id, "pk", wait=True)
    assert a.status == "done" and a.result == "Upgraded to 3.3.2."
    assert ["/bin/brew", "upgrade", "--formula", "openssl@3"] in svc.runner.calls
    events = [e["event"] for e in svc.audit.entries()]
    assert {"fix_prepared", "fix_approved", "fix_done"} <= set(events)
    assert svc.audit.verify()[0]


def test_fresh_check_skips_if_version_changed(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    a = svc.propose(by_name(svc, "requests").id, "pk")
    svc.runner.versions["requests"] = "2.32.0"              # someone upgraded it meanwhile
    a = svc.approve(a.id, "pk", wait=True)
    assert a.status == "skipped" and not any(c[1:2] == ["install"] for c in svc.runner.calls)


def test_pip_upgrade_can_be_undone(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    a = svc.approve(svc.propose(by_name(svc, "requests").id, "pk").id, "pk", wait=True)
    assert a.status == "done" and svc.runner.versions["requests"] == "2.32.3"
    a = svc.undo(a.id, "pk", wait=True)
    assert a.status == "undone" and svc.runner.versions["requests"] == "2.31.0"


def test_homebrew_upgrade_has_no_undo(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    a = svc.approve(svc.propose(by_name(svc, "openssl@3").id, "pk").id, "pk", wait=True)
    with pytest.raises(ActionError):
        svc.undo(a.id, "pk")


def test_failure_gives_a_useful_hint(tmp_path, apps_dir):
    runner = FakeRunner()
    runner.fail["npm install"] = Result(243, "", "npm ERR! code EACCES\nnpm ERR! permission denied")
    svc = make_service(tmp_path, apps_dir, runner=runner)
    svc.run_scan("test")
    a = svc.approve(svc.propose(by_name(svc, "left-pad").id, "pk").id, "pk", wait=True)
    assert a.status == "failed" and "admin rights" in a.result
    assert a.terminal_command == "sudo /bin/npm install -g left-pad@1.3.0"
    svc.open_terminal(a.id, "pk")
    opened = svc.runner.calls[-1]
    assert opened[0] == "osascript" and opened[-1] == a.terminal_command   # passed as an argument, not script text
    assert failure_hint(["pip3"], "error: externally-managed-environment", 1)[1] is None
    # npm's cache with files left by an old "sudo npm": hand them back, don't run npm with sudo again
    msg, term = failure_hint(["npm", "cache", "clean", "--force"],
                             'npm error Your cache folder contains root-owned files, due to a bug in previous versions\n'
                             'npm error   sudo chown -R 501:20 "/Users/sam/.npm"\n', 1)
    assert "belong to the administrator" in msg
    assert term == "sudo chown -R 501:20 /Users/sam/.npm && npm cache clean --force"


def test_batch_only_takes_low_risk(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    every_id = [f.id for f in svc.findings]
    done = svc.upgrade_low_risk("pk", every_id, wait=True)
    # not node or firefox (major versions), not apps or macOS (those open a window, they don't upgrade)
    assert {a.name for a in done} == {"openssl@3", "requests", "left-pad"}


def test_state_survives_restart(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    svc.approve(svc.propose(by_name(svc, "requests").id, "pk").id, "pk", wait=True)
    again = make_service(tmp_path, apps_dir)
    assert again.last_scan and len(again.findings) == len(svc.findings)
    assert list(again.actions.actions.values())[0].status == "done"


# ---- web API -----------------------------------------------------------
def test_api_requires_token_and_local_host(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    client = TestClient(create_app(svc, token="secret"), base_url="http://127.0.0.1:8710")
    assert client.get("/api/state").status_code == 403
    assert client.get("/api/state", headers={"X-Device-Check-Token": "wrong"}).status_code == 403
    assert client.get("/api/state", headers={"X-Device-Check-Token": "secret"}).status_code == 200
    evil = TestClient(create_app(svc, token="secret"), base_url="http://evil.example:8710")
    assert evil.get("/api/state", headers={"X-Device-Check-Token": "secret"}).status_code == 403
    page = client.get("/")
    assert page.status_code == 200 and 'const TOKEN = "secret"' in page.text


def test_api_scan_and_fix_flow(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    client = TestClient(create_app(svc, token="t"), base_url="http://127.0.0.1:8710")
    h = {"X-Device-Check-Token": "t"}
    assert client.post("/api/scan", headers=h, json={}).json()["started"]
    for _ in range(100):
        if not svc.scanning:
            break
        time.sleep(0.02)
    fid = by_name(svc, "left-pad").id
    a = client.post(f"/api/findings/{fid}/propose", headers=h, json={}).json()
    assert a["status"] == "proposed" and a["command"][-1] == "left-pad@1.3.0"
    client.post(f"/api/actions/{a['id']}/approve", headers=h, json={})
    for _ in range(100):
        if svc.actions.get(a["id"]).status.value == "done":
            break
        time.sleep(0.02)
    assert svc.actions.get(a["id"]).status.value == "done"
    assert client.get("/api/audit", headers=h).json()["intact"]


# ---- dependencies upgraded along the way --------------------------------
def test_upgraded_with_another_package_counts_as_done(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    a = svc.propose(by_name(svc, "openssl@3").id, "pk")
    svc.runner.versions["openssl@3"] = "3.3.2"              # brew upgraded it for something else
    a = svc.approve(a.id, "pk", wait=True)
    assert a.status == "done" and "along with another package" in a.result
    assert not any(c[1:2] == ["upgrade"] for c in svc.runner.calls)


# ---- uninstall ---------------------------------------------------------
def item_id(svc, name):
    from device_check.models import Finding
    return next(Finding.make_id(i.key) for i in svc.items if i.name == name)


def test_uninstall_rules(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    can = {i["name"]: (i["can_uninstall"], i["uninstall_note"]) for i in svc.snapshot()["items"]}
    assert can["jq"] == (True, "")                                     # you asked for it, nothing needs it
    assert can["openssl@3"][0] is False and "need it" in can["openssl@3"][1]
    assert can["firefox"][0] is True                                   # casks are apps
    assert can["requests"][0] is True
    assert can["pip"] == (False, "Python needs it to install packages.")
    assert can["npm"][0] is False and can["left-pad"][0] is True
    assert can["Safari"] == (False, "Part of macOS.")
    assert can["Keynote"][0] is True                                   # App Store app
    assert "macOS" not in [n for n, (ok, _) in can.items() if ok]


def test_protected_items_cannot_be_uninstalled(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir, protected={"jq"})
    svc.run_scan("test")
    with pytest.raises(ActionError):
        svc.propose(item_id(svc, "jq"), "pk", fix="uninstall")


def test_uninstall_needs_approval_and_can_be_undone(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    a = svc.propose(item_id(svc, "requests"), "pk", fix="uninstall")
    assert a.status == "proposed" and a.fix == "uninstall" and "requests" not in svc.runner.removed
    a = svc.approve(a.id, "pk", wait=True)
    assert a.status == "done" and a.result == "Removed." and "requests" in svc.runner.removed
    a = svc.undo(a.id, "pk", wait=True)
    assert a.status == "undone" and "requests" not in svc.runner.removed and svc.runner.versions["requests"] == "2.31.0"


def test_homebrew_uninstall_refuses_dependencies(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    with pytest.raises(ActionError, match="need it"):
        svc.propose(item_id(svc, "openssl@3"), "pk", fix="uninstall")
    a = svc.approve(svc.propose(item_id(svc, "jq"), "pk", fix="uninstall").id, "pk", wait=True)
    assert a.status == "done" and ["/bin/brew", "uninstall", "--formula", "jq"] in svc.runner.calls


def test_app_goes_to_trash_and_undo_puts_it_back(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    a = svc.approve(svc.propose(item_id(svc, "Spotify"), "pk", fix="uninstall").id, "pk", wait=True)
    assert a.status == "done" and not (apps_dir / "Spotify.app").exists()
    assert a.undo_command and Path(a.undo_command[-2]).parts[-2:] == (".Trash", "Spotify.app")
    a = svc.undo(a.id, "pk", wait=True)
    assert a.status == "undone" and (apps_dir / "Spotify.app").exists()


def test_uninstall_skips_if_already_gone(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    a = svc.propose(item_id(svc, "left-pad"), "pk", fix="uninstall")
    svc.runner.removed.add("left-pad")
    a = svc.approve(a.id, "pk", wait=True)
    assert a.status == "skipped" and not any(c[1:2] == ["uninstall"] for c in svc.runner.calls)


def test_probably_not_needed(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    snap = svc.run_scan("test")
    flagged = {i["name"] for i in snap["items"] if i["unused"]}
    assert flagged == {"Spotify", "postgresql@16"}                    # not opened in a year; a leftover dependency
    steps = " ".join(p["step"] for p in snap["brief"]["priorities"])
    assert "haven't opened in 3+ months" in steps and "nothing uses any more" in steps


def test_api_uninstall_flow(tmp_path, apps_dir):
    svc = make_service(tmp_path, apps_dir)
    svc.run_scan("test")
    client = TestClient(create_app(svc, token="t"), base_url="http://127.0.0.1:8710")
    h = {"X-Device-Check-Token": "t"}
    r = client.post(f"/api/items/{item_id(svc, 'jq')}/propose", headers=h, json={"fix": "uninstall"})
    assert r.status_code == 200 and r.json()["fix"] == "uninstall"
    assert client.post(f"/api/items/{item_id(svc, 'jq')}/propose", headers=h, json={"fix": "rm -rf"}).status_code == 400
    assert client.post(f"/api/items/{item_id(svc, 'pip')}/propose", headers=h, json={"fix": "uninstall"}).status_code == 400


def test_unknown_dependencies_mean_no_uninstall(tmp_path, apps_dir):
    runner = FakeRunner()
    runner.fail["brew leaves"] = Result(1, "", "Error: something broke")
    svc = make_service(tmp_path, apps_dir, runner=runner)
    svc.run_scan("test")
    can = {i["name"]: i["can_uninstall"] for i in svc.snapshot()["items"]}
    assert can["jq"] is False and can["firefox"] is True              # formulae blocked, casks still fine
    old = Item(source="homebrew", kind="formula", name="jq", installed="1.7.1")   # saved before this feature
    with pytest.raises(SourceError):
        HomebrewSource(FakeRunner()).uninstall_for(old)


# ---- found by real scans on GitHub's machines ---------------------------
def test_v_prefix_is_the_same_version():
    assert not Item(source="npm", name="@bazel/bazelisk", installed="v1.28.1", latest="1.28.1").outdated
    assert Item(source="npm", name="x", installed="v1.28.1", latest="1.29.0").outdated


def test_macos_point_update_and_new_major_version(tmp_path, apps_dir):
    runner = FakeRunner()
    runner.os_version = "15.8.2"
    runner.softwareupdate = (
        "Software Update found the following new or updated software:\n"
        "* Label: macOS Sequoia 15.8.3-24J300\n"
        "\tTitle: macOS Sequoia 15.8.3, Version: 15.8.3, Size: 2000KiB, Recommended: YES, Action: restart,\n"
        "* Label: macOS Golden Gate 27.2.1-26B131\n"
        "\tTitle: macOS Golden Gate 27.2.1, Version: 27.2.1, Size: 9000KiB, Recommended: YES, Action: restart,\n")
    svc = make_service(tmp_path, apps_dir, runner=runner)
    snap = svc.run_scan("test")
    mac = {f.name: f for f in svc.findings if f.source == "macos"}
    assert mac["macOS"].installed == "15.8.2" and mac["macOS"].latest == "15.8.3" and mac["macOS"].severity == "high"
    assert mac["macOS 27"].installed == "15.8.2" and mac["macOS 27"].severity == "medium"
    assert mac["macOS 27"].title == "New macOS version available"
    steps = [p["step"] for p in snap["brief"]["priorities"]]
    assert "Install the macOS update (macOS 15.8.3)" in steps and "Consider upgrading to macOS 27" in steps


def test_apt_package_moving_to_snap_is_not_a_major_upgrade():
    from device_check.sources.apt import AptSource
    item = Item(source="apt", kind="package", name="firefox", installed="161.0+build1-0ubuntu0.24.04.1~mt1",
                latest="1:1snap1-0ubuntu5", meta={"to_snap": True, "manual": True, "essential": False})
    [f] = findings_for([item], {}, {"apt": AptSource(FakeRunner())}, set())
    assert f.title == "Moves to the Snap version" and f.severity == "low" and f.change == "switch"
    assert not low_risk(f)                                                  # never in the automatic batch
