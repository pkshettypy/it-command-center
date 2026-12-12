"""Dashboard and JSON API.

This server can run upgrade commands, so it guards against other websites in your
browser calling it: it only answers to localhost Host names (blocks DNS rebinding), and every
API call needs a secret token that's created at launch and only put into the dashboard page."""
from __future__ import annotations

import getpass
import secrets
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from .actions import ActionError
from .service import Service

STATIC = Path(__file__).parent / "static"
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}


class Body(BaseModel):
    reason: str = ""
    finding_ids: list[str] = []
    fix: str = "upgrade"          # upgrade | uninstall


def create_app(service: Service, token: str | None = None) -> FastAPI:
    svc = service
    token = token or secrets.token_urlsafe(24)
    actor = getpass.getuser()
    app = FastAPI(title="Device Check", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.service, app.state.token = svc, token

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].strip("[]")
        if host not in ALLOWED_HOSTS:
            return JSONResponse({"detail": "Forbidden host"}, status_code=403)
        if request.url.path.startswith("/api/") and \
                not secrets.compare_digest(request.headers.get("x-device-check-token", ""), token):
            return JSONResponse({"detail": "Missing or wrong token. Reload the page."}, status_code=403)
        return await call_next(request)

    def guarded(fn, *args):
        try:
            return fn(*args).model_dump(mode="json")
        except ActionError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e

    @app.get("/", response_class=HTMLResponse)
    def index():
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        return HTMLResponse(html.replace("__TOKEN__", token),
                            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})

    @app.get("/api/state")
    def state():
        return svc.snapshot()

    @app.post("/api/scan")
    def scan():
        started = svc.start_scan(actor)
        return {"started": started, **svc.snapshot()}

    @app.post("/api/items/{item_id}/propose")
    @app.post("/api/findings/{item_id}/propose")
    def propose(item_id: str, body: Body | None = None):
        fix = body.fix if body else "upgrade"
        if fix not in ("upgrade", "uninstall"):
            raise HTTPException(status_code=400, detail="fix must be upgrade or uninstall")
        return guarded(svc.propose, item_id, actor, fix)

    @app.post("/api/actions/{action_id}/terminal")
    def terminal(action_id: str):
        return guarded(svc.open_terminal, action_id, actor)

    @app.post("/api/sources/{source}/terminal")
    def bulk_terminal(source: str):
        try:
            return svc.open_bulk_terminal(source, actor)
        except ActionError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e

    @app.post("/api/actions/{action_id}/approve")
    def approve(action_id: str):
        return guarded(svc.approve, action_id, actor)

    @app.post("/api/actions/{action_id}/reject")
    def reject(action_id: str, body: Body | None = None):
        return guarded(svc.reject, action_id, actor, body.reason if body else "")

    @app.post("/api/actions/{action_id}/undo")
    def undo(action_id: str):
        return guarded(svc.undo, action_id, actor)

    @app.post("/api/settings/{check_id}/open")
    def open_setting(check_id: str):
        return guarded(svc.open_setting, check_id, actor)

    @app.post("/api/settings/{check_id}/terminal")
    def setting_terminal(check_id: str):
        return guarded(svc.setting_terminal, check_id, actor)

    @app.post("/api/upgrade-low-risk")
    def upgrade_low_risk(body: Body):
        try:
            done = svc.upgrade_low_risk(actor, body.finding_ids)
        except ActionError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        return {"queued": len(done)}

    @app.get("/api/audit")
    def audit():
        ok, msg = svc.audit.verify()
        return {"intact": ok, "message": msg, "entries": svc.audit.entries()}

    return app
