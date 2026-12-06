"""FastAPI application: assessment lifecycle, live event stream, findings and reports."""
from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, comparison, config, remediation
from .cve_intel import intel_summary, nvd_lookup
from .engine import EngineManager
from .models import AssessmentCreate
from .reports import generate_report
from .scope import ScopePolicy, resolve_target
from .store import Store

TERMINAL = {"completed", "failed", "cancelled", "partial", "interrupted"}


def _new_assessment_id() -> str:
    return "ASM-" + datetime.now(timezone.utc).strftime("%Y%m%d") + "-" + secrets.token_hex(3).upper()


def create_app(db_path: str | Path | None = None,
               web_dir: str | Path | None = None) -> FastAPI:
    store = Store(db_path or config.DB_PATH)
    store.reset_stale()
    manager = EngineManager(store)
    web = Path(web_dir or config.WEB_DIR)

    app = FastAPI(
        title="Sentinel AI",
        version=__version__,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    app.state.store = store
    app.state.manager = manager

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        path = request.url.path
        if "/report/" not in path:
            response.headers.setdefault("Content-Security-Policy",
                                        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; "
                                        "img-src 'self' data:; connect-src 'self'; "
                                        "frame-ancestors 'none'; base-uri 'none'")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # -- UI ---------------------------------------------------------------
    if web.exists():
        app.mount("/static", StaticFiles(directory=str(web)), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        candidate = web / "index.html"
        if candidate.exists():
            return FileResponse(candidate)
        return JSONResponse({"error": "UI not installed."}, status_code=404)

    @app.get("/favicon.svg", include_in_schema=False)
    def favicon():
        candidate = web / "favicon.svg"
        if candidate.exists():
            return FileResponse(candidate, media_type="image/svg+xml")
        return Response(status_code=204)

    # -- meta -------------------------------------------------------------
    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__, "time": datetime.now(timezone.utc).isoformat()}

    @app.get("/api/capabilities")
    def capabilities():
        from .context import PROFILES
        from .detection import MODULES
        return {
            "version": __version__,
            "profiles": {
                name: {
                    "max_pages": profile.max_pages,
                    "max_depth": profile.max_depth,
                    "active_probes": profile.active_probes,
                    "max_probe_params": profile.max_probe_params,
                    "max_exposure_paths": profile.max_exposure_paths,
                }
                for name, profile in PROFILES.items()
            },
            "modules": [{"name": module.NAME, "title": module.TITLE} for module in MODULES],
            "report_formats": ["html", "json", "csv", "pdf"],
            "maximum_limits": {
                "allowed_hosts": 20,
                "paths": 20,
                "max_requests": 5000,
                "requests_per_second": 50,
            },
        }

    @app.get("/api/stats")
    def stats():
        return store.stats()

    # -- assessments ------------------------------------------------------
    @app.post("/api/assessments", status_code=201)
    def create_assessment(payload: AssessmentCreate):
        try:
            payload.validate_authorization()
            scope = payload.build_scope()
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        policy = ScopePolicy.from_dict(scope)
        host = (urlsplit(payload.target_url).hostname or "").lower()
        assessment_id = _new_assessment_id()
        store.create_assessment(
            assessment_id=assessment_id,
            target_url=payload.target_url,
            host=host,
            profile=payload.profile,
            authorized_by=payload.authorized_by,
            program_name=payload.program_name,
            policy_url=payload.policy_url,
            scope=policy.to_dict(),
        )
        store.add_event(assessment_id, "init", "Assessment queued", "info")
        store.add_audit(
            assessment_id, payload.authorized_by, "assessment_created",
            f"target={payload.target_url} profile={payload.profile} "
            f"authorization_confirmed=True program={payload.program_name or '-'}",
        )
        started = manager.start(assessment_id)
        return {
            "id": assessment_id,
            "status": "queued" if started else "unknown",
            "target_url": payload.target_url,
            "profile": payload.profile,
        }

    @app.get("/api/assessments")
    def list_assessments(limit: int = Query(50, ge=1, le=200)):
        return {"assessments": store.list_assessments(limit)}

    @app.get("/api/assessments/{assessment_id}")
    def get_assessment(assessment_id: str):
        record = store.get_assessment(assessment_id)
        if not record:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        findings = store.get_findings(assessment_id)
        record["findings_total"] = len(findings)
        record["running"] = manager.is_running(assessment_id)
        record["scope"] = record.get("scope", {})
        return record

    @app.post("/api/assessments/{assessment_id}/cancel")
    def cancel_assessment(assessment_id: str):
        record = store.get_assessment(assessment_id)
        if not record:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        if record["status"] in TERMINAL:
            raise HTTPException(status_code=409, detail="Assessment already finished.")
        requested = manager.cancel(assessment_id)
        if not requested:
            store.update_assessment(
                assessment_id, status="cancelled", phase="cancelled",
                error="Cancelled before execution started.",
            )
        return {"id": assessment_id, "cancel_requested": True}

    @app.get("/api/assessments/{assessment_id}/findings")
    def get_findings(assessment_id: str, severity: str | None = None,
                     confidence: str | None = None, category: str | None = None,
                     status: str | None = None, q: str | None = None):
        if not store.get_assessment(assessment_id):
            raise HTTPException(status_code=404, detail="Assessment not found.")
        findings = store.get_findings(assessment_id, severity=severity,
                                      confidence=confidence, category=category,
                                      status=status, search=q)
        return {"findings": findings, "total": len(findings)}

    @app.get("/api/assessments/{assessment_id}/findings/{finding_id}")
    def get_finding(assessment_id: str, finding_id: str):
        finding = store.get_finding(assessment_id, finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found.")
        return finding

    @app.get("/api/assessments/{assessment_id}/remediation")
    def get_remediation(assessment_id: str):
        if not store.get_assessment(assessment_id):
            raise HTTPException(status_code=404, detail="Assessment not found.")
        return remediation.plan(store.get_findings(assessment_id))

    @app.get("/api/assessments/{assessment_id}/compare/{other_id}")
    def compare_assessments(assessment_id: str, other_id: str):
        try:
            return comparison.compare(store, assessment_id, other_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="Assessment not found.")
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error))

    @app.get("/api/assessments/{assessment_id}/surface")
    def get_surface(assessment_id: str):
        if not store.get_assessment(assessment_id):
            raise HTTPException(status_code=404, detail="Assessment not found.")
        return store.get_surface(assessment_id)

    @app.get("/api/assessments/{assessment_id}/audit")
    def get_audit(assessment_id: str, limit: int = Query(300, ge=1, le=2000)):
        if not store.get_assessment(assessment_id):
            raise HTTPException(status_code=404, detail="Assessment not found.")
        return {"entries": store.get_audit(assessment_id, limit)}

    @app.get("/api/assessments/{assessment_id}/events")
    def get_events(assessment_id: str, after: int = Query(0, ge=0)):
        if not store.get_assessment(assessment_id):
            raise HTTPException(status_code=404, detail="Assessment not found.")
        return {"events": store.events_after(assessment_id, after, 500)}

    @app.get("/api/assessments/{assessment_id}/stream")
    def stream(assessment_id: str, after: int = Query(0, ge=0)):
        if not store.get_assessment(assessment_id):
            raise HTTPException(status_code=404, detail="Assessment not found.")

        def generator():
            cursor = after
            while True:
                events = store.events_after(assessment_id, cursor, 200)
                for event in events:
                    cursor = event["id"]
                    yield f"id: {cursor}\ndata: {json.dumps(event, ensure_ascii=False)}\n\n"
                status = store.get_status(assessment_id)
                if status in TERMINAL and not events:
                    yield ("event: end\ndata: " +
                           json.dumps({"status": status}) + "\n\n")
                    break
                yield ": keep-alive\n\n"
                time.sleep(1)

        return StreamingResponse(
            generator(), media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/api/assessments/{assessment_id}/report/{fmt}")
    def report(assessment_id: str, fmt: str, inline: int = 0):
        if not store.get_assessment(assessment_id):
            raise HTTPException(status_code=404, detail="Assessment not found.")
        try:
            body, filename, mimetype = generate_report(store, assessment_id, fmt.lower())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        disposition = "inline" if inline else "attachment"
        return Response(
            content=body, media_type=mimetype,
            headers={"Content-Disposition": f'{disposition}; filename="{filename}"'},
        )

    # -- scope tools & intel ----------------------------------------------
    @app.post("/api/scope/preview")
    def preview_scope(payload: AssessmentCreate):
        try:
            scope = payload.build_scope()
            policy = ScopePolicy.from_dict(scope)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        host = (urlsplit(payload.target_url).hostname or "").lower()
        resolved: list[str] = []
        warnings: list[str] = []
        try:
            resolved = resolve_target(host, policy)
        except Exception as exc:  # noqa: BLE001 - preview only
            warnings.append(str(exc))
        if policy.allow_private_networks:
            warnings.append(
                "Local-lab mode is enabled: private/loopback addresses are permitted. "
                "Use this only on systems you own."
            )
        return {
            "target_url": payload.target_url,
            "host": host,
            "scope": policy.to_dict(),
            "resolved_addresses": resolved,
            "warnings": warnings,
        }

    @app.get("/api/intel/cve/{cve_id}")
    def cve_lookup(cve_id: str):
        result = nvd_lookup(cve_id, store)
        if not result:
            raise HTTPException(
                status_code=404,
                detail="CVE not present in the offline intel subset. Enable "
                       "SENTINEL_NVD_ONLINE=true to query NVD live.",
            )
        result = dict(result)
        result["offline_subset"] = not config.NVD_ONLINE
        return result

    @app.get("/api/intel/local")
    def local_intel():
        from .cve_intel import intel_status, load_intel
        return {
            "updated": load_intel().get("updated"),
            "note": load_intel().get("note"),
            "status": intel_status(),
            "entries": [intel_summary(entry) for entry in load_intel().get("entries", [])],
        }

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error", "type": type(exc).__name__},
        )

    return app


app = create_app()
