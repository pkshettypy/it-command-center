"""Connector tests against mocked HTTP, so no real credentials are needed."""
import json

import httpx
import httpx2

from offboard_sweep import planner
from offboard_sweep.connectors.github import GitHubConnector
from offboard_sweep.connectors.slack import SlackConnector
from offboard_sweep.connectors.demo import demo_connectors, demo_roster
from offboard_sweep.engine import scan, summarize


def test_slack_lists_users_and_deactivates_via_scim():
    calls = []

    def handler(req: httpx.Request):
        calls.append((req.method, req.url.path))
        if req.url.path == "/api/users.list":
            return httpx.Response(200, json={"ok": True, "members": [
                {"id": "U1", "name": "divya", "real_name": "Divya", "profile": {"email": "Divya@x.dev"}},
                {"id": "U2", "name": "bot", "is_bot": True, "profile": {}},
                {"id": "U3", "name": "gone", "deleted": True, "profile": {"email": "g@x.dev"}},
            ], "response_metadata": {"next_cursor": ""}})
        return httpx.Response(204)

    c = SlackConnector("xoxb", scim_token="xoxp", client=httpx.Client(transport=httpx.MockTransport(handler)))
    accts = c.list_accounts()
    assert [a.email for a in accts] == ["divya@x.dev", "", "g@x.dev"]
    assert accts[1].is_bot and not accts[2].active
    undo = c.execute("suspend_account", accts[0])
    c.undo("suspend_account", "U1", undo)
    assert ("DELETE", "/scim/v1/Users/U1") in calls and ("PATCH", "/scim/v1/Users/U1") in calls


def test_slack_without_scim_cannot_act():
    c = SlackConnector("xoxb", client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200))))
    assert not c.can("suspend_account")


def test_github_lists_members_and_removes():
    calls = []

    def handler(req: httpx.Request):
        calls.append((req.method, req.url.path, req.url.params.get("role")))
        if req.method == "GET" and req.url.params.get("role") == "admin":
            return httpx.Response(200, json=[{"login": "Boss"}])
        if req.method == "GET":
            return httpx.Response(200, json=[{"login": "Boss", "type": "User"}, {"login": "dev1", "type": "User"}])
        if req.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(200, json={})

    c = GitHubConnector("t", "acme", client=httpx.Client(transport=httpx.MockTransport(handler)))
    accts = c.list_accounts()
    assert {a.login: a.is_admin for a in accts} == {"boss": True, "dev1": False}
    undo = c.execute("remove_from_org", accts[0])
    assert undo == {"login": "boss", "role": "admin"}
    c.undo("remove_from_org", "boss", undo)
    assert ("DELETE", "/orgs/acme/memberships/boss", None) in calls
    assert ("PUT", "/orgs/acme/memberships/boss", None) in calls


def test_claude_brief_drops_unknown_ids(monkeypatch):
    import anthropic

    findings, inv = scan(demo_roster(), demo_connectors())
    sent = {}

    def handler(req):
        sent["body"] = json.loads(req.content)
        sent["beta"] = req.headers.get("anthropic-beta")
        out = {"headline": "h", "summary": "s", "watch_outs": [], "source": "x",
               "priorities": [{"finding_ids": [findings[0].id, "made-up"], "step": "do", "why": "because"},
                              {"finding_ids": ["only-made-up"], "step": "x", "why": "y"}]}
        return httpx2.Response(200, json={"id": "m", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
                                          "content": [{"type": "text", "text": json.dumps(out)}],
                                          "stop_reason": "end_turn", "stop_sequence": None,
                                          "usage": {"input_tokens": 1, "output_tokens": 1}})

    client = anthropic.Anthropic(api_key="test", http_client=httpx2.Client(transport=httpx2.MockTransport(handler)))
    monkeypatch.setattr(planner, "_client", lambda: client)
    brief = planner.write_brief(findings, summarize(findings, inv))
    assert brief.source == "claude"
    assert [p.finding_ids for p in brief.priorities] == [[findings[0].id]]
    assert sent["body"]["model"] == "claude-opus-5-5" and sent["body"]["fallbacks"] == "default"
    assert "<findings_json>" in sent["body"]["messages"][0]["content"]


def test_claude_failure_falls_back_to_rules(monkeypatch):
    import anthropic

    findings, inv = scan(demo_roster(), demo_connectors())
    client = anthropic.Anthropic(api_key="test", max_retries=0, http_client=httpx2.Client(
        transport=httpx2.MockTransport(lambda r: httpx2.Response(500, json={"type": "error", "error": {"type": "api_error", "message": "x"}}))))
    monkeypatch.setattr(planner, "_client", lambda: client)
    assert planner.write_brief(findings, summarize(findings, inv)).source == "rules"
