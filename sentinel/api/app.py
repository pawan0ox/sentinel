"""FastAPI backend for the Sentinel dashboard.

Read endpoints work against SQLite (with or without a live runtime attached).
Mutating endpoints (incident transitions) need a live runtime *and* the
``X-Sentinel-Token`` header matching ``SENTINEL_API_TOKEN``. If that env var is
unset, mutations are disabled (secure default). The server binds to
127.0.0.1 by default.
"""
from __future__ import annotations

from base64 import urlsafe_b64decode, urlsafe_b64encode
from datetime import datetime, timezone
import hmac
import json
import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import presentation
from .operators import OperatorDirectory
from .. import __version__
from ..incidents import ALLOWED_TRANSITIONS, IncidentStatus, TransitionError
from ..runtime import SentinelRuntime
from ..schema import EventType
from ..storage import Storage

DASHBOARD_DIST = Path(__file__).resolve().parents[2] / "dashboard" / "dist"


class TransitionRequest(BaseModel):
    to: IncidentStatus
    actor: str | None = Field(default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.@-]+$")
    reason: str = Field(min_length=3, max_length=1000)


class SimulationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision_id: str = Field(pattern="^[0-9a-f]{32}$")


def create_app(storage: Storage, runtime: SentinelRuntime | None = None, token: str | None = None,
               serve_dashboard: bool = True, *, operators: OperatorDirectory | None = None,
               session: str | None = None, dashboard_dist: Path = DASHBOARD_DIST) -> FastAPI:
    managed = operators is not None
    projection = managed or session == "synthetic"
    app = FastAPI(title="Sentinel Runtime API", version=__version__,
                  **({"docs_url": None, "redoc_url": None, "openapi_url": None} if managed else {}))
    api_token = token if token is not None else os.environ.get("SENTINEL_API_TOKEN")
    simulation_token = os.environ.get("SENTINEL_RESPONSE_TOKEN")

    if projection:
        @app.middleware("http")
        async def local_boundary(request: Request, call_next):
            if managed and request.url.path.startswith("/api/") and request.url.path != "/api/health":
                origin = request.headers.get("origin")
                if origin is not None and origin != f"{request.url.scheme}://{request.url.netloc}":
                    return JSONResponse({"detail": "cross-origin request refused"}, status_code=403)
                if request.method == "POST":
                    size = request.headers.get("content-length", "")
                    if request.headers.get("transfer-encoding") or not size.isascii() or not size.isdecimal():
                        return JSONResponse({"detail": "bounded request body required"}, status_code=411)
                    if len(size) > 5 or int(size) > 4096:
                        return JSONResponse({"detail": "request body too large"}, status_code=413)
                method, _, credential = request.headers.get("authorization", "").partition(" ")
                try:
                    principal = (await run_in_threadpool(operators.authenticate, credential)
                                 if method.lower() == "bearer" else None)
                except (OSError, ValueError):
                    return JSONResponse({"detail": "operator registry unavailable"}, status_code=503)
                if principal is None:
                    return JSONResponse({"detail": "operator credential required"}, status_code=401)
                request.state.operator = principal
            response = await call_next(request)
            response.headers["Cache-Control"] = "no-store"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; "
                "img-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
            )
            return response

        app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])

    if managed:
        @app.exception_handler(RequestValidationError)
        async def invalid_input(_request, _error):
            return JSONResponse({"detail": "invalid request fields"}, status_code=422)

    def require_token(x_sentinel_token: str | None = Header(default=None)) -> None:
        if not api_token:
            raise HTTPException(403, "mutations disabled: set SENTINEL_API_TOKEN to enable")
        if not x_sentinel_token or not hmac.compare_digest(x_sentinel_token.encode(), api_token.encode()):
            raise HTTPException(401, "invalid or missing X-Sentinel-Token")

    def require_simulation_operator(x_sentinel_response_token: str | None = Header(default=None)) -> None:
        if (not simulation_token or simulation_token == api_token or not x_sentinel_response_token
                or not hmac.compare_digest(x_sentinel_response_token.encode(), simulation_token.encode())):
            raise HTTPException(403, "simulation authorization required")

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "runtime_attached": runtime is not None and not managed,
                "mutations_enabled": bool(api_token) and not managed, "managed": managed,
                "session": session or ("live audit" if runtime else "recorded")}

    @app.get("/api/status")
    def status() -> dict[str, Any]:
        if runtime is not None and session != "synthetic":
            result = runtime.status()
            return presentation.status(result) if projection else result
        stored = storage.get_state("status")
        if stored is None:
            raise HTTPException(404, "no runtime attached and no stored status")
        result = {**stored, "running": False, "stale": True,
                  "storage": {**stored.get("storage", {}), "path": storage.path, **storage.counts()}}
        return presentation.status(result) if projection else result

    @app.get("/api/collectors")
    def collectors() -> list[dict[str, Any]]:
        return status()["collectors"]

    @app.get("/api/events")
    def events(limit: int = Query(100, ge=1, le=1000), event_type: str | None = None, category: str | None = None,
               pid: int | None = Query(None, ge=0), since: str | None = None,
               search: str | None = Query(None, max_length=256)) -> list[dict[str, Any]]:
        if projection and search:
            raise HTTPException(422, "raw path search is unavailable in this profile")
        rows = storage.events(min(limit, 100) if projection else limit, event_type, category, pid, since, search)
        return [presentation.event(row) for row in rows] if projection else rows

    @app.get("/api/event-page")
    def event_page(limit: int = Query(50, ge=1, le=100), event_type: EventType | None = None,
                   source: str | None = Query(None, max_length=32, pattern=r"^[a-z_]+$"),
                   pid: int | None = Query(None, gt=0, le=2**31 - 1),
                   starttime: int | None = Query(None, ge=0, le=2**63 - 1),
                   since: AwareDatetime | None = None, until: AwareDatetime | None = None,
                   cursor: str | None = Query(None, max_length=300, pattern=r"^[A-Za-z0-9_=-]+$")) -> dict:
        if (pid is None) != (starttime is None) or (since and until and since > until):
            raise HTTPException(422, "provide an exact PID and starttime pair and a valid time range")

        def utc(value):
            return value.astimezone(timezone.utc).isoformat() if value else None

        before = None
        if cursor:
            try:
                stamp, event_id = json.loads(urlsafe_b64decode(cursor))
                if not isinstance(event_id, str) or not 1 <= len(event_id) <= 128:
                    raise ValueError
                parsed = datetime.fromisoformat(stamp)
                if parsed.tzinfo is None:
                    raise ValueError
                before = utc(parsed), event_id
            except (ValueError, TypeError, OverflowError):
                raise HTTPException(422, "invalid event page cursor")
        rows = storage.event_page(limit=limit + 1, event_type=event_type.value if event_type else None, source=source,
                                  identity=(pid, starttime) if pid is not None else None,
                                  since=utc(since), until=utc(until), before=before)
        next_cursor = None
        if len(rows) > limit:
            last = rows[limit - 1]
            next_cursor = urlsafe_b64encode(json.dumps([last["timestamp"], last["event_id"]]).encode()).decode()
        return {"items": [presentation.event(row) for row in rows[:limit]], "next_cursor": next_cursor}

    @app.get("/api/workspace")
    def workspace(request: Request) -> dict:
        principal = getattr(request.state, "operator", None)
        facts = storage.operator_rollup()
        return {**facts, "role": principal.role if principal else None, "operator": principal.identity if principal else None,
                "session": session or ("live audit" if runtime else "recorded"),
                "can_review": session != "synthetic" and (principal.role == "analyst" and runtime is not None
                                                           if principal else bool(runtime and api_token)),
                "profile": "Evidence-aware audit" if (runtime and runtime.responses is not None) or session == "synthetic"
                else "Runtime configuration" if runtime else "Recorded evidence"}

    @app.get("/api/incidents")
    def incidents(status: IncidentStatus | None = None, limit: int = Query(200, ge=1, le=1000)) -> list[dict[str, Any]]:
        rows = storage.incidents(status.value if status else None, min(limit, 100) if projection else limit)
        excluded = {"timeline", "detections", "event_ids"} | ({"history"} if projection else set())
        return [{k: v for k, v in r.items() if k not in excluded} |
                {"detection_count": len(r.get("detections", [])), "event_count": len(r.get("event_ids", []))}
                for r in rows]

    @app.get("/api/incidents/{incident_id}")
    def incident(incident_id: str) -> dict[str, Any]:
        inc = storage.incident(incident_id)
        if inc is None:
            raise HTTPException(404, "incident not found")
        ids = inc["event_ids"][:100] if projection else inc["event_ids"]
        rows = storage.events_by_ids(ids)
        inc["events"] = [presentation.event(row) for row in rows] if projection else rows
        inc["decisions"] = storage.decisions(incident_id, limit=40 if projection else 200)
        response = storage.response_workflow(incident_id)
        if response is not None:
            inc["response_workflow"] = response
        inc["allowed_transitions"] = sorted(t.value for t in ALLOWED_TRANSITIONS[IncidentStatus(inc["status"])])
        if ((projection or runtime is not None and runtime.responses is not None)
                and IncidentStatus.CONTAINED.value in inc["allowed_transitions"]):
            inc["allowed_transitions"].remove(IncidentStatus.CONTAINED.value)
        if projection:
            anchor = inc.get("anchor_key")
            if runtime and anchor and presentation.PROCESS_KEY.fullmatch(anchor):
                inc["context_graph"] = presentation.graph(runtime.context.investigation_graph(anchor))
            inc["timeline"] = []
            inc["evidence_truncated"] = len(ids) != len(inc["event_ids"])
            inc["detections"] = [
                d if d.get("behavioural_context") else {
                    **presentation.pick(d, "detection_id rule_id title severity timestamp confidence event_ids"),
                    "explanation": "Inspect the supporting receipts. Detailed legacy explanations are kept in local storage.",
                }
                for d in inc["detections"][:40]
            ]
            inc["history"] = [presentation.pick(entry, "at from to actor") for entry in inc["history"][-40:]]
        elif runtime is not None and inc.get("anchor_pid") is not None:
            ctx = runtime.context.process_context(inc["anchor_pid"], depth=2, key=inc.get("anchor_key"))
            inc["context_graph"] = ctx["graph"] if ctx else None
        return inc

    @app.post("/api/incidents/{incident_id}/transition", dependencies=[] if managed else [Depends(require_token)])
    def transition(incident_id: str, body: TransitionRequest, request: Request) -> dict[str, Any]:
        if runtime is None or session == "synthetic":
            raise HTTPException(409, "transitions require a live runtime")
        if (runtime.responses is not None or managed) and body.to is IncidentStatus.CONTAINED:
            raise HTTPException(422, "simulation cannot establish containment")
        actor = body.actor
        if managed:
            principal = request.state.operator
            if principal.role != "analyst":
                raise HTTPException(403, "analyst capability required")
            if actor is not None:
                raise HTTPException(422, "operator identity comes from the credential")
            actor = principal.actor
        try:
            inc = runtime.incidents.transition(incident_id, body.to, actor, body.reason)
        except KeyError:
            raise HTTPException(404, "incident not found (or not loaded in this runtime)")
        except TransitionError as exc:
            raise HTTPException(422, str(exc))
        history = [presentation.pick(e, "at from to actor") for e in inc.history[-40:]] if managed else inc.history
        return {"incident_id": inc.incident_id, "status": inc.status.value, "history": history}

    @app.post("/api/incidents/{incident_id}/response-simulations",
              dependencies=[] if managed else [Depends(require_token), Depends(require_simulation_operator)])
    def response_simulation(incident_id: str, body: SimulationRequest, request: Request) -> dict[str, Any]:
        if runtime is None or session == "synthetic":
            raise HTTPException(409, "simulation requires a live runtime")
        try:
            approval = None
            if managed:
                approver = request.state.operator
                if approver.role != "approver":
                    raise HTTPException(403, "simulation approver capability required")
                try:
                    registry = operators.load()
                except (OSError, ValueError):
                    raise HTTPException(503, "operator registry unavailable")
                active_analysts = frozenset(f"operator:{identity}" for identity, row in registry.items()
                                            if row["role"] == "analyst" and row["digest"])
                approval = approver.actor, active_analysts
            return runtime.request_response_simulation(incident_id, body.decision_id, approval=approval)
        except KeyError:
            raise HTTPException(404, "incident not found")
        except RuntimeError:
            raise HTTPException(409, "response simulation profile is unavailable")
        except PermissionError:
            raise HTTPException(403, "requires confirmation from a distinct active analyst")

    @app.get("/api/decisions")
    def decisions(incident_id: str | None = None, limit: int = Query(200, ge=1, le=1000)) -> list[dict[str, Any]]:
        return storage.decisions(incident_id, min(limit, 100) if projection else limit)

    @app.get("/api/rules")
    def rules() -> list[dict[str, Any]]:
        if runtime is None:
            from ..config import DetectionConfig
            from ..detection import BUILTIN_RULES, Classifier
            cfg = DetectionConfig()
            return [r(cfg, Classifier(cfg)).describe() for r in BUILTIN_RULES]
        return runtime.detection.snapshot()["rules"]

    @app.get("/api/context/process/{pid}")
    def process_context(pid: int) -> dict[str, Any]:
        if projection:
            raise HTTPException(422, "use exact process investigation with a starttime")
        if runtime is None:
            raise HTTPException(409, "context graph is in-memory; requires a live runtime")
        ctx = runtime.context.process_context(pid)
        if ctx is None:
            raise HTTPException(404, "process not in context graph")
        return ctx

    @app.get("/api/investigate/{pid}/{starttime}")
    def investigate(pid: int, starttime: int) -> dict:
        if not 0 < pid < 2**31 or not 0 <= starttime < 2**63:
            raise HTTPException(422, "invalid process identity")
        key = f"process:{pid}:{starttime}"
        events = storage.event_page(limit=50, identity=(pid, starttime))
        graph = presentation.graph(runtime.context.investigation_graph(key)) if runtime else None
        if not events and not graph:
            raise HTTPException(404, "exact identity not retained")
        related = [presentation.pick(row, "incident_id title status") for row in storage.incidents(limit=100)
                   if row.get("anchor_key") == key]
        return {"identity": key, "events": [presentation.event(row) for row in events], "graph": graph,
                "recent_related_incidents": related}

    if serve_dashboard and (dashboard_dist / "index.html").is_file() and (dashboard_dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dashboard_dist / "assets"), name="assets")

        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(dashboard_dist / "index.html")

    return app
