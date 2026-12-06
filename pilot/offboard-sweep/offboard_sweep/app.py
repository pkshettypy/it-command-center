"""Web dashboard and JSON API. Run: python -m offboard_sweep"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .actions import ActionError
from .config import load_config
from .service import Service

STATIC = Path(__file__).parent / "static"


class Who(BaseModel):
    actor: str
    reason: str = ""


def create_app(service: Service | None = None) -> FastAPI:
    svc = service or Service(load_config())
    app = FastAPI(title="Offboard Sweep", version="0.1.0")
    app.state.service = svc

    def guard(fn, *args):
        try:
            return fn(*args).model_dump(mode="json")
        except ActionError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/api/state")
    def state():
        return svc.snapshot()

    @app.post("/api/scan")
    def run_scan(who: Who):
        return svc.run_scan(who.actor or "unknown")

    @app.post("/api/findings/{finding_id}/propose")
    def propose(finding_id: str, who: Who):
        return guard(svc.propose, finding_id, who.actor)

    @app.post("/api/actions/{action_id}/approve")
    def approve(action_id: str, who: Who):
        return guard(svc.approve, action_id, who.actor)

    @app.post("/api/actions/{action_id}/reject")
    def reject(action_id: str, who: Who):
        return guard(svc.reject, action_id, who.actor, who.reason)

    @app.post("/api/actions/{action_id}/undo")
    def undo(action_id: str, who: Who):
        return guard(svc.undo, action_id, who.actor)

    @app.get("/api/audit")
    def audit():
        ok, msg = svc.audit.verify()
        return {"intact": ok, "message": msg, "entries": svc.audit.entries()}

    return app
