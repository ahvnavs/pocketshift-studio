"""PocketShift v2.0.0 FastAPI Control Plane."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import platform
import time
from typing import Any, AsyncIterator, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

import ai_hub
import auditor
import catalog
import cloud_lab
import db
import diagnostics
import models
import scaffolder
import workspace


VERSION = "2.0.0"
APP_DIR = Path(__file__).resolve().parent
CONSOLE_PATH = APP_DIR / "console.html"
STATIC_DIR = APP_DIR / "static"
START_MONOTONIC = time.monotonic()

OPENAPI_TAGS = [
    {"name": "System", "description": "Health, metrics, system info, database status, and workspace summary."},
    {"name": "Topology", "description": "Live infrastructure and registered app topology graph."},
    {"name": "Catalog", "description": "On-demand zero-idle-RAM service catalog."},
    {"name": "Audit", "description": "Read-only static security and reliability scanning."},
    {"name": "Diagnostics", "description": "Deterministic incident RCA and optional local Ollama enrichment."},
    {"name": "DevOps", "description": "Production starter scaffolding and hardened DevSecOps blueprint generator."},
    {"name": "CloudLab", "description": "LocalStack AWS, Azurite Azure, PostgreSQL, and Redis workbench probes and recipes."},
    {"name": "AI", "description": "Offline-first AI assistant, local Ollama status, and optional BYOK provider detection."},
    {"name": "MLOps", "description": "SQLite-backed experiment/run tracker, benchmarks, and MLflow integration."},
    {"name": "History", "description": "Persisted audit runs, diagnoses, activity timeline, and SSE stream."},
    {"name": "Exports", "description": "Downloadable Markdown and JSON audit reports and RCA runbooks."},
]

_METRICS_STATE: dict[str, Any] = {
    "http_requests_total": 0,
    "diagnose_requests_total": 0,
    "blueprints_generated_total": 0,
    "last_audit_score": 100,
    "last_audit_summary": {"HIGH": 0, "MEDIUM": 0, "LOW": 0},
}


def _edition() -> str:
    return os.environ.get("POCKETSHIFT_EDITION", "pro").lower()


def _env_state() -> str:
    return os.environ.get("POCKETSHIFT_ENV_STATE", "BLANK")


def _ports() -> dict[str, int]:
    return {
        "api": int(os.environ.get("POCKETSHIFT_API_PORT", "8080")),
        "prometheus": int(os.environ.get("POCKETSHIFT_PROM_PORT", "9090")),
        "grafana": int(os.environ.get("POCKETSHIFT_GRAFANA_PORT", "3000")),
    }


def _urls(ports: dict[str, int]) -> dict[str, str]:
    return {
        "console": f"http://localhost:{ports['api']}/console",
        "docs": f"http://localhost:{ports['api']}/docs",
        "prometheus": f"http://localhost:{ports['prometheus']}",
        "grafana": f"http://localhost:{ports['grafana']}",
    }


def _uptime_seconds() -> float:
    return round(max(0.0, time.monotonic() - START_MONOTONIC), 2)


def _runtime_metadata() -> dict[str, Any]:
    return {
        "os": platform.system().lower(),
        "os_release": platform.release(),
        "arch": platform.machine(),
        "python_version": platform.python_version(),
        "containerized": Path("/.dockerenv").exists() or Path("/state").exists(),
        "host_os": os.environ.get("POCKETSHIFT_HOST_OS", platform.system().lower()),
        "container_engine": os.environ.get("POCKETSHIFT_CONTAINER_ENGINE", "docker"),
    }


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    if db.init_db():
        db.sync_apps_from_json()
        latest = db.get_latest_audit_run()
        if latest is not None:
            _METRICS_STATE["last_audit_score"] = latest["score"]
            _METRICS_STATE["last_audit_summary"] = latest["summary"]
        db.record_event(
            category="up",
            title=f"PocketShift v{VERSION} Control Plane started",
            details=f"edition={_edition()}, env_state={_env_state()}",
            level="info",
        )
    yield


app = FastAPI(
    title="PocketShift Control Plane",
    version=VERSION,
    description="Lightweight, zero-cost, OpenShift-inspired Local Cloud, DevOps & AI Workbench.",
    openapi_tags=OPENAPI_TAGS,
    lifespan=lifespan,
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
    code_map = {
        400: "BAD_REQUEST",
        404: "NOT_FOUND",
        405: "METHOD_NOT_ALLOWED",
        422: "VALIDATION_ERROR",
    }
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": {
                "code": code_map.get(exc.status_code, f"HTTP_{exc.status_code}"),
                "message": str(exc.detail),
                "status": exc.status_code,
            }
        },
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "VALIDATION_ERROR",
                "message": "Request validation failed.",
                "status": 422,
                "details": exc.errors(),
            }
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "code": "INTERNAL_ERROR",
                "message": "An unexpected internal control plane error occurred.",
                "status": 500,
            }
        },
    )


@app.middleware("http")
async def count_requests(request: Request, call_next: Any) -> Response:
    _METRICS_STATE["http_requests_total"] += 1
    return await call_next(request)


@app.get("/healthz", response_model=models.HealthResponse, tags=["System"])
async def healthz() -> dict[str, Any]:
    db_status = db.get_db_status()
    return {
        "status": "ok",
        "version": VERSION,
        "edition": _edition(),
        "env_state": _env_state(),
        "db_healthy": db_status["healthy"],
    }


@app.get("/metrics", response_class=PlainTextResponse, tags=["System"])
async def metrics() -> PlainTextResponse:
    cat = catalog.get_catalog_status(_edition())
    apps = db.list_apps()
    db_status = db.get_db_status()
    counts = db_status["counts"]
    latest_audit = db.get_latest_audit_run()

    audit_score = latest_audit["score"] if latest_audit is not None else _METRICS_STATE["last_audit_score"]
    summary = latest_audit["summary"] if latest_audit is not None else _METRICS_STATE["last_audit_summary"]

    lines = [
        "# HELP pocketshift_up Control plane health status (1 = up).",
        "# TYPE pocketshift_up gauge",
        "pocketshift_up 1",
        "# HELP pocketshift_http_requests_total Total HTTP requests handled by the control plane.",
        "# TYPE pocketshift_http_requests_total counter",
        f"pocketshift_http_requests_total {_METRICS_STATE['http_requests_total']}",
        "# HELP pocketshift_diagnose_requests_total Total incident diagnosis requests in current process.",
        "# TYPE pocketshift_diagnose_requests_total counter",
        f"pocketshift_diagnose_requests_total {_METRICS_STATE['diagnose_requests_total']}",
        "# HELP pocketshift_catalog_services_total Total catalog services available.",
        "# TYPE pocketshift_catalog_services_total gauge",
        f"pocketshift_catalog_services_total {cat['total']}",
        "# HELP pocketshift_catalog_services_running Active on-demand catalog services.",
        "# TYPE pocketshift_catalog_services_running gauge",
        f"pocketshift_catalog_services_running {cat['running_count']}",
        "# HELP pocketshift_apps_registered_total Apps registered in .pocketshift/apps.json.",
        "# TYPE pocketshift_apps_registered_total gauge",
        f"pocketshift_apps_registered_total {len(apps)}",
        "# HELP pocketshift_audit_score Latest static security & reliability audit score (0-100).",
        "# TYPE pocketshift_audit_score gauge",
        f"pocketshift_audit_score {audit_score}",
        "# HELP pocketshift_audit_findings_total Latest audit findings by severity.",
        "# TYPE pocketshift_audit_findings_total gauge",
        f'pocketshift_audit_findings_total{{severity="HIGH"}} {summary.get("HIGH", 0)}',
        f'pocketshift_audit_findings_total{{severity="MEDIUM"}} {summary.get("MEDIUM", 0)}',
        f'pocketshift_audit_findings_total{{severity="LOW"}} {summary.get("LOW", 0)}',
        "# HELP pocketshift_persisted_audit_score Latest persisted SQLite audit score (0-100).",
        "# TYPE pocketshift_persisted_audit_score gauge",
        f"pocketshift_persisted_audit_score {audit_score}",
        "# HELP pocketshift_audits_total Total persisted workspace audit runs.",
        "# TYPE pocketshift_audits_total counter",
        f"pocketshift_audits_total {counts.get('audit_runs', 0)}",
        "# HELP pocketshift_diagnoses_total Total persisted incident diagnoses.",
        "# TYPE pocketshift_diagnoses_total counter",
        f"pocketshift_diagnoses_total {counts.get('diagnoses', 0)}",
        "# HELP pocketshift_apps_persisted_total Total apps persisted in SQLite.",
        "# TYPE pocketshift_apps_persisted_total gauge",
        f"pocketshift_apps_persisted_total {counts.get('apps', 0)}",
        "# HELP pocketshift_activity_events_total Total persisted activity events.",
        "# TYPE pocketshift_activity_events_total counter",
        f"pocketshift_activity_events_total {counts.get('activity_events', 0)}",
        "# HELP pocketshift_ml_runs_total Total persisted MLOps evaluation and model runs.",
        "# TYPE pocketshift_ml_runs_total counter",
        f"pocketshift_ml_runs_total {counts.get('ml_runs', 0)}",
        "# HELP pocketshift_blueprints_generated_total Total hardened DevOps blueprint sets generated.",
        "# TYPE pocketshift_blueprints_generated_total counter",
        f"pocketshift_blueprints_generated_total {_METRICS_STATE['blueprints_generated_total']}",
        "# HELP pocketshift_db_healthy SQLite database health status (1 = healthy).",
        "# TYPE pocketshift_db_healthy gauge",
        f"pocketshift_db_healthy {1 if db_status['healthy'] else 0}",
    ]
    return PlainTextResponse(
        "\n".join(lines) + "\n",
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@app.get("/api/overview", response_model=models.OverviewResponse, tags=["System"])
async def api_overview() -> dict[str, Any]:
    ports = _ports()
    apps = db.list_apps()
    cat = catalog.get_catalog_status(_edition())
    db_status = db.get_db_status()
    latest_audit = db.get_latest_audit_run()
    audit_score = latest_audit["score"] if latest_audit is not None else _METRICS_STATE["last_audit_score"]

    return {
        "version": VERSION,
        "edition": _edition(),
        "env_state": _env_state(),
        "ports": ports,
        "urls": _urls(ports),
        "apps": apps,
        "catalog_summary": {
            "total": cat["total"],
            "running": cat["running_count"],
        },
        "audit_score": audit_score,
        "uptime_seconds": _uptime_seconds(),
        "db": db_status,
    }


@app.get("/api/system/info", response_model=models.SystemInfoResponse, tags=["System"])
async def api_system_info() -> dict[str, Any]:
    ports = _ports()
    db.sync_apps_from_json()
    db_status = db.get_db_status()
    return {
        "version": VERSION,
        "edition": _edition(),
        "env_state": _env_state(),
        "runtime": _runtime_metadata(),
        "db": db_status,
        "totals": db_status["counts"],
        "uptime_seconds": _uptime_seconds(),
        "urls": _urls(ports),
    }


@app.get("/api/system/db", response_model=models.DbStatusResponse, tags=["System"])
async def api_system_db() -> dict[str, Any]:
    db.sync_apps_from_json()
    return db.get_db_status()


@app.get("/api/workspace/summary", response_model=models.WorkspaceSummaryResponse, tags=["System"])
async def api_workspace_summary() -> dict[str, Any]:
    return workspace.summarize_workspace()


@app.get("/api/topology", response_model=models.TopologyResponse, tags=["Topology"])
async def api_topology() -> dict[str, Any]:
    cat = catalog.get_catalog_status(_edition())
    apps = db.list_apps()

    nodes: list[dict[str, Any]] = [
        {
            "id": "control-plane",
            "label": "PocketShift Control Plane",
            "group": "core",
            "status": "healthy",
            "ram_cap": "256m",
            "port": 8000,
        },
        {
            "id": "prometheus",
            "label": "Prometheus Metrics",
            "group": "observability",
            "status": "healthy",
            "ram_cap": "256m",
            "port": 9090,
        },
        {
            "id": "grafana",
            "label": "Grafana Dashboards",
            "group": "observability",
            "status": "healthy",
            "ram_cap": "256m",
            "port": 3000,
        },
    ]

    edges: list[dict[str, str]] = [
        {"from": "prometheus", "to": "control-plane", "label": "scrapes /metrics"},
        {"from": "grafana", "to": "prometheus", "label": "queries PromQL"},
    ]

    for app_item in apps:
        app_id = f"app:{app_item.get('name', 'app')}"
        nodes.append(
            {
                "id": app_id,
                "label": app_item.get("name", "Registered App"),
                "group": "app",
                "status": app_item.get("mode", "registered"),
                "ram_cap": "local",
                "stack": app_item.get("stack", ""),
            }
        )
        edges.append({"from": "control-plane", "to": app_id, "label": "monitors"})

    for svc in cat["services"]:
        nodes.append(
            {
                "id": svc["id"],
                "label": svc["name"],
                "group": "catalog",
                "status": "running" if svc["running"] else "idle",
                "ram_cap": svc["ram_limit"] if svc["running"] else "0m (idle)",
                "locked": svc["locked"],
            }
        )
        if svc["running"]:
            edges.append({"from": "control-plane", "to": svc["id"], "label": "network bridge"})

    return {"nodes": nodes, "edges": edges}


@app.get("/api/catalog", response_model=models.CatalogResponse, tags=["Catalog"])
async def api_catalog() -> dict[str, Any]:
    return catalog.get_catalog_status(_edition())


def _run_and_persist_audit() -> dict[str, Any]:
    result = auditor.scan_workspace()
    _METRICS_STATE["last_audit_score"] = result["score"]
    _METRICS_STATE["last_audit_summary"] = result["summary"]
    audit_id, created_at = db.save_audit_run(_env_state(), result)
    return {
        "audit_id": audit_id,
        "created_at": created_at,
        **result,
    }


@app.get("/api/audit", response_model=models.AuditResponse, tags=["Audit"])
async def api_audit_get() -> dict[str, Any]:
    return _run_and_persist_audit()


@app.post("/api/audit", response_model=models.AuditResponse, tags=["Audit"])
async def api_audit_post() -> dict[str, Any]:
    return _run_and_persist_audit()


@app.post("/api/diagnose", response_model=models.DiagnoseResponse, tags=["Diagnostics"])
async def api_diagnose(req: models.DiagnoseRequest) -> dict[str, Any]:
    _METRICS_STATE["diagnose_requests_total"] += 1
    result = await diagnostics.diagnose_incident(scenario=req.scenario, logs=req.logs)
    has_scenario = bool((req.scenario or "").strip())
    has_logs = bool((req.logs or "").strip())
    if has_scenario and has_logs:
        source = "scenario+logs"
    elif has_logs:
        source = "logs"
    elif has_scenario:
        source = "scenario"
    else:
        source = "default"
    diag_id, created_at = db.save_diagnosis(source, result)
    return {
        "diagnosis_id": diag_id,
        "created_at": created_at,
        **result,
    }


@app.get("/api/history/audits", response_model=models.AuditHistoryListResponse, tags=["History"])
async def api_history_audits(limit: int = Query(default=20, ge=1, le=100)) -> dict[str, Any]:
    items, total = db.list_audit_runs(limit=limit)
    return {"items": items, "total": total, "limit": limit}


@app.get("/api/history/audits/{audit_id}", response_model=models.AuditHistoryDetailResponse, tags=["History"])
async def api_history_audit_detail(audit_id: int) -> dict[str, Any]:
    row = db.get_audit_run(audit_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Audit run {audit_id} not found.")
    return row


@app.get("/api/history/diagnoses", response_model=models.DiagnosisHistoryListResponse, tags=["History"])
async def api_history_diagnoses(limit: int = Query(default=20, ge=1, le=100)) -> dict[str, Any]:
    items, total = db.list_diagnoses(limit=limit)
    return {"items": items, "total": total, "limit": limit}


@app.get("/api/history/events", response_model=models.ActivityEventListResponse, tags=["History"])
async def api_history_events(
    limit: int = Query(default=50, ge=1, le=200),
    category: str | None = Query(default=None),
) -> dict[str, Any]:
    db.sync_apps_from_json()
    items, total, latest_id = db.list_events(limit=limit, category=category)
    return {"items": items, "total": total, "limit": limit, "latest_id": latest_id}


@app.post("/api/history/events", response_model=models.ActivityEventItem, tags=["History"])
async def api_history_events_create(req: models.ActivityEventCreateRequest) -> dict[str, Any]:
    event_id = db.record_event(
        category=req.category,
        title=req.title,
        details=req.details,
        level=req.level,
    )
    items, _total, _latest = db.list_events(limit=1)
    for item in items:
        if item["id"] == event_id:
            return item
    return {
        "id": event_id,
        "created_at": db.utcnow_iso(),
        "category": req.category,
        "level": req.level,
        "title": req.title,
        "details": req.details,
    }


@app.get("/api/events/stream", tags=["History"])
async def api_events_stream(request: Request) -> StreamingResponse:
    async def event_generator() -> AsyncIterator[str]:
        last_sent_id = -1
        last_heartbeat = 0.0
        while True:
            if await request.is_disconnected():
                break
            now = time.monotonic()
            snapshot = db.get_latest_event_snapshot()
            latest_id = snapshot["latest_event_id"]

            if latest_id != last_sent_id and last_sent_id != -1:
                payload = json.dumps({"type": "activity", **snapshot, "ts": db.utcnow_iso()})
                yield f"event: activity\ndata: {payload}\n\n"
                last_sent_id = latest_id
                last_heartbeat = now
            elif last_sent_id == -1 or (now - last_heartbeat) >= 5.0:
                last_sent_id = latest_id
                last_heartbeat = now
                payload = json.dumps({"type": "heartbeat", **snapshot, "ts": db.utcnow_iso()})
                yield f"event: heartbeat\ndata: {payload}\n\n"

            await asyncio.sleep(1.0)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


def _export_audit_response(row: dict[str, Any], fmt: Literal["markdown", "json"]) -> Response:
    audit_id = row["id"]
    if fmt == "json":
        content = json.dumps(row, indent=2)
        return Response(
            content=content,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="pocketshift-audit-{audit_id}.json"'},
        )
    return Response(
        content=row["markdown_report"],
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="pocketshift-audit-{audit_id}.md"'},
    )


@app.get("/api/exports/audit/latest", tags=["Exports"])
async def api_export_audit_latest(format: Literal["markdown", "json"] = Query(default="markdown")) -> Response:
    row = db.get_latest_audit_run()
    if row is None:
        raise HTTPException(status_code=404, detail="No persisted audit runs found.")
    return _export_audit_response(row, format)


@app.get("/api/exports/audit/{audit_id}", tags=["Exports"])
async def api_export_audit(
    audit_id: int,
    format: Literal["markdown", "json"] = Query(default="markdown"),
) -> Response:
    row = db.get_audit_run(audit_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Audit run {audit_id} not found.")
    return _export_audit_response(row, format)


@app.get("/api/exports/diagnosis/{diagnosis_id}", tags=["Exports"])
async def api_export_diagnosis(
    diagnosis_id: int,
    format: Literal["markdown", "json"] = Query(default="markdown"),
) -> Response:
    row = db.get_diagnosis(diagnosis_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Diagnosis {diagnosis_id} not found.")
    if format == "json":
        return Response(
            content=json.dumps(row, indent=2),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="pocketshift-diagnosis-{diagnosis_id}.json"'},
        )
    return Response(
        content=row["markdown_runbook"],
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="pocketshift-diagnosis-{diagnosis_id}.md"'},
    )


@app.get("/api/devops/templates", response_model=models.DevOpsTemplatesResponse, tags=["DevOps"])
async def api_devops_templates() -> dict[str, Any]:
    return {"templates": scaffolder.list_templates()}


@app.post("/api/devops/scaffold", response_model=models.DevOpsScaffoldResponse, tags=["DevOps"])
async def api_devops_scaffold(req: models.DevOpsScaffoldRequest) -> dict[str, Any]:
    try:
        return scaffolder.scaffold_template(req.template, app_name=req.app_name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/devops/blueprints", response_model=models.DevOpsBlueprintsResponse, tags=["DevOps"])
async def api_devops_blueprints(req: models.DevOpsBlueprintsRequest) -> dict[str, Any]:
    try:
        result = scaffolder.generate_blueprints(req.stack, app_name=req.app_name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _METRICS_STATE["blueprints_generated_total"] += 1
    return result


@app.get("/api/cloud/status", response_model=models.CloudStatusResponse, tags=["CloudLab"])
async def api_cloud_status() -> dict[str, Any]:
    return cloud_lab.get_cloud_status()


@app.get("/api/ai/status", response_model=models.AIStatusResponse, tags=["AI"])
async def api_ai_status() -> dict[str, Any]:
    return ai_hub.get_ai_status()


@app.post("/api/ai/assist", response_model=models.AIAssistResponse, tags=["AI"])
async def api_ai_assist(req: models.AIAssistRequest) -> dict[str, Any]:
    return await ai_hub.assist(
        question=req.question,
        provider=req.provider,
        context=req.context,
        model=req.model,
    )


@app.get("/api/mlops/overview", response_model=models.MLOpsOverviewResponse, tags=["MLOps"])
async def api_mlops_overview(limit: int = Query(default=20, ge=1, le=100)) -> dict[str, Any]:
    return ai_hub.get_mlops_overview(limit=limit)


@app.post("/api/mlops/runs", response_model=models.MLOpsRunResponse, tags=["MLOps"])
async def api_mlops_runs_create(req: models.MLOpsRunCreateRequest) -> dict[str, Any]:
    return ai_hub.record_ml_run(
        experiment_name=req.experiment_name,
        model_name=req.model_name,
        provider=req.provider,
        prompt_preview=req.prompt_preview,
        latency_ms=req.latency_ms,
        score=req.score,
        status=req.status,
        params=req.params,
        metrics=req.metrics,
    )


@app.post("/api/mlops/benchmark", response_model=models.MLOpsBenchmarkResponse, tags=["MLOps"])
async def api_mlops_benchmark(req: models.MLOpsBenchmarkRequest) -> dict[str, Any]:
    return await ai_hub.run_benchmark(
        experiment_name=req.experiment_name,
        prompt=req.prompt,
        model_name=req.model_name,
        provider=req.provider,
    )


def _render_console() -> HTMLResponse:
    if CONSOLE_PATH.exists():
        return HTMLResponse(CONSOLE_PATH.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>PocketShift Console Missing</h1>", status_code=500)


@app.get("/", response_class=HTMLResponse, tags=["System"])
async def root_console() -> HTMLResponse:
    return _render_console()


@app.get("/console", response_class=HTMLResponse, tags=["System"])
async def console_page() -> HTMLResponse:
    return _render_console()
