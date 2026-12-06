from datetime import date, datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from offboard_sweep.actions import ActionError
from offboard_sweep.app import create_app
from offboard_sweep.audit import AuditLog
from offboard_sweep.config import Config
from offboard_sweep.connectors.demo import DemoConnector, demo_connectors, demo_roster
from offboard_sweep.engine import Settings, scan, summarize
from offboard_sweep.models import Account, Person
from offboard_sweep.roster import load_roster
from offboard_sweep.service import Service


@pytest.fixture(autouse=True)
def no_claude(monkeypatch):
    for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr("offboard_sweep.planner._client", lambda: None)


def make_service(tmp_path, **settings):
    cfg = Config(True, tmp_path, Settings(**settings), demo_roster(), demo_connectors())
    return Service(cfg)


def test_demo_scan_finds_expected_problems():
    findings, inv = scan(demo_roster(), demo_connectors())
    s = summarize(findings, inv)
    leaver_people = {f.person_email for f in findings if f.rule == "leaver_active"}
    assert leaver_people == {"divya@acmelabs.dev", "gopal@acmelabs.dev", "leo@acmelabs.dev"}
    gopal_admin = [f for f in findings if f.person_email == "gopal@acmelabs.dev" and f.system == "github"]
    assert gopal_admin and gopal_admin[0].severity == "critical"
    assert {f.account_label for f in findings if f.rule == "unknown_account"} >= {"contractor.raj@acmelabs.dev", "old-intern-22"}
    assert {f.person_email for f in findings if f.rule == "inactive_seat"} == {"eli@acmelabs.dev", "ivan@acmelabs.dev"}
    assert {f.person_email for f in findings if f.rule == "leaving_soon"} == {"jaya@acmelabs.dev"}
    assert s["monthly_waste"] > 0


def test_leo_slack_is_flagged_even_though_google_is_suspended():
    findings, _ = scan(demo_roster(), demo_connectors())
    assert any(f.person_email == "leo@acmelabs.dev" and f.system == "slack" and f.rule == "leaver_active" for f in findings)
    assert not any(f.person_email == "leo@acmelabs.dev" and f.system == "google_workspace" for f in findings)


def test_bots_are_ignored():
    findings, _ = scan(demo_roster(), demo_connectors())
    assert not any("deploybot" in f.account_label for f in findings)


def test_protected_accounts_get_no_fix():
    findings, _ = scan(demo_roster(), demo_connectors(), Settings(protected_emails={"gopal@acmelabs.dev"}))
    gopal = [f for f in findings if f.person_email == "gopal@acmelabs.dev"]
    assert gopal and all(f.suggested_action is None for f in gopal)


def test_use_after_leaving_is_critical():
    roster = [Person(email="x@co.dev", name="X", status="left", end_date=date.today() - timedelta(days=30))]
    conn = DemoConnector("google_workspace", [Account(system="google_workspace", account_id="1", email="x@co.dev",
                         last_active=datetime.now(timezone.utc) - timedelta(days=2))], {}, 10)
    findings, _ = scan(roster, [conn])
    assert findings[0].severity == "critical" and "after they left" in findings[0].detail


def test_propose_approve_undo_flow_and_audit(tmp_path):
    svc = make_service(tmp_path)
    svc.run_scan("tester")
    f = next(f for f in svc.findings.values() if f.person_email == "divya@acmelabs.dev" and f.system == "google_workspace")
    a = svc.propose(f.id, "tester")
    assert a.status == "proposed" and "Suspend" in a.preview
    assert svc.propose(f.id, "tester").id == a.id  # no duplicates
    a = svc.approve(a.id, "tester")
    assert a.status == "executed"
    # rescan: divya's google account no longer flagged
    svc.run_scan("tester")
    assert not any(x.person_email == "divya@acmelabs.dev" and x.system == "google_workspace" for x in svc.findings.values())
    a = svc.undo(a.id, "tester")
    assert a.status == "undone"
    svc.run_scan("tester")
    assert any(x.person_email == "divya@acmelabs.dev" and x.system == "google_workspace" for x in svc.findings.values())
    ok, _ = svc.audit.verify()
    assert ok
    events = [e["event"] for e in svc.audit.entries()]
    for ev in ("action_proposed", "action_approved", "action_executed", "action_undone"):
        assert ev in events


def test_approval_needs_a_name_and_findings_without_fix_cannot_be_proposed(tmp_path):
    svc = make_service(tmp_path)
    svc.run_scan("tester")
    unknown = next(f for f in svc.findings.values() if f.rule == "unknown_account")
    with pytest.raises(ActionError):
        svc.propose(unknown.id, "tester")
    leaver = next(f for f in svc.findings.values() if f.suggested_action)
    a = svc.propose(leaver.id, "tester")
    with pytest.raises(ActionError):
        svc.approve(a.id, "  ")


def test_stale_action_is_skipped(tmp_path):
    svc = make_service(tmp_path)
    svc.run_scan("t")
    f = next(f for f in svc.findings.values() if f.person_email == "divya@acmelabs.dev" and f.system == "slack")
    a = svc.propose(f.id, "t")
    # someone deactivates the account by hand before approval
    svc.cfg.connectors[1]._accounts[f.account_id].active = False
    a = svc.approve(a.id, "t")
    assert a.status == "failed" and "nothing was changed" in a.result


def test_rate_limit(tmp_path):
    cfg = Config(True, tmp_path, Settings(), demo_roster(), demo_connectors(), max_actions_per_hour=1)
    svc = Service(cfg)
    svc.run_scan("t")
    fixable = [f for f in svc.findings.values() if f.suggested_action][:2]
    a1, a2 = (svc.propose(f.id, "t") for f in fixable)
    svc.approve(a1.id, "t")
    with pytest.raises(ActionError):
        svc.approve(a2.id, "t")


def test_audit_tamper_detected(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    log.record("one", "t", n=1)
    log.record("two", "t", n=2)
    lines = (tmp_path / "a.jsonl").read_text().splitlines()
    lines[0] = lines[0].replace('"n": 1', '"n": 9')
    (tmp_path / "a.jsonl").write_text("\n".join(lines) + "\n")
    ok, msg = log.verify()
    assert not ok and "line 1" in msg


def test_roster_csv(tmp_path):
    p = tmp_path / "r.csv"
    p.write_text("Email,Name,Status,End_Date,GitHub_Login\nA@x.dev,A,left,2020-01-01,aa\nb@x.dev,B,active,,\n")
    people = load_roster(p)
    assert people[0].email == "a@x.dev" and people[0].has_left and people[0].github_login == "aa"
    assert not people[1].has_left


def test_api_end_to_end(tmp_path):
    client = TestClient(create_app(make_service(tmp_path)))
    assert client.get("/").status_code == 200
    snap = client.post("/api/scan", json={"actor": "pk"}).json()
    assert snap["brief"]["source"] == "rules" and snap["brief"]["priorities"]
    fid = next(f["id"] for f in snap["findings"] if f["suggested_action"])
    a = client.post(f"/api/findings/{fid}/propose", json={"actor": "pk"}).json()
    assert client.post(f"/api/actions/{a['id']}/approve", json={"actor": "pk"}).json()["status"] == "executed"
    assert client.post(f"/api/actions/{a['id']}/undo", json={"actor": "pk"}).json()["status"] == "undone"
    bad = client.post("/api/findings/nope/propose", json={"actor": "pk"})
    assert bad.status_code == 400
    assert client.get("/api/audit").json()["intact"] is True
