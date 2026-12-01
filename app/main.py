"""PocketShift v3.0.0 FastAPI Control Plane & Real Local Docker Runtime Engine."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import platform
import time
from typing import Any, AsyncIterator, Literal, NoReturn

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

import ai_hub
import auditor
import auth
import catalog
import cloud_lab
import db
import diagnostics
import docker_engine
import models
import scaffolder
import stack_manager
import telemetry
import workspace


VERSION = "3.0.0"
APP_DIR = Path(__file__).resolve().parent
CONSOLE_PATH = APP_DIR / "console.html"
STATIC_DIR = APP_DIR / "static"
START_MONOTONIC = time.monotonic()

BRAND_LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">'
    '<path fill="#070A10" d="M0 0h512v512H0z"/>'
    '<circle cx="256" cy="256" r="216" fill="none" stroke="#F472B6" stroke-width="14"/>'
    '<g transform="translate(256,256)">'
    '<circle cx="0" cy="-68" r="132" fill="none" stroke="#FB923C" stroke-width="8" opacity="0.75"/>'
    '<g transform="rotate(60)"><circle cx="0" cy="-68" r="132" fill="none" stroke="#F472B6" stroke-width="8" opacity="0.75"/></g>'
    '<g transform="rotate(120)"><circle cx="0" cy="-68" r="132" fill="none" stroke="#FB923C" stroke-width="8" opacity="0.75"/></g>'
    '<g transform="rotate(180)"><circle cx="0" cy="-68" r="132" fill="none" stroke="#F472B6" stroke-width="8" opacity="0.75"/></g>'
    '<g transform="rotate(240)"><circle cx="0" cy="-68" r="132" fill="none" stroke="#FB923C" stroke-width="8" opacity="0.75"/></g>'
    '<g transform="rotate(300)"><circle cx="0" cy="-68" r="132" fill="none" stroke="#F472B6" stroke-width="8" opacity="0.75"/></g>'
    '</g></svg>'
)


def _ensure_branding_asset() -> None:
    try:
        branding_dir = db.get_state_dir() / "branding"
        branding_dir.mkdir(parents=True, exist_ok=True)
        logo_path = branding_dir / "logo.svg"
        if not logo_path.exists():
            logo_path.write_text(BRAND_LOGO_SVG + "\n", encoding="utf-8")
    except OSError:
        pass

OPENAPI_TAGS = [
    {"name": "System", "description": "Control Plane health, Prometheus /metrics, runtime metadata, and workspace inspection."},
    {"name": "Workloads", "description": "Real Docker container runtime inventory, 1-click workload deployment, lifecycle actions, and live logs."},
    {"name": "IAM & RBAC", "description": "Global authentication, session lifecycle, and RBAC user administration (cluster-admin, developer, viewer)."},
    {"name": "Observability", "description": "Real-time Prometheus time-series metrics, structured & container logs, and service auto-integration topology."},
    {"name": "Topology", "description": "Live Control Plane, Workloads, and Service Catalog topology graph."},
    {"name": "Catalog", "description": "On-demand zero-idle-RAM Service Catalog with real Docker container lifecycle & auto-wiring."},
    {"name": "Audit", "description": "Read-only DevSecOps Policy Scan across containers, Kubernetes, Terraform, and CI/CD."},
    {"name": "Diagnostics", "description": "Incident RCA & Runbooks with real host container crash inspection and optional Ollama enrichment."},
    {"name": "DevOps", "description": "Workload scaffolding and hardened IaC & CI/CD Blueprints."},
    {"name": "CloudLab", "description": "Cloud Emulation (AWS LocalStack / Azure Azurite) and data service probes."},
    {"name": "AI", "description": "Offline-first AI assistant, local Ollama runtime status, and optional BYOK detection."},
    {"name": "MLOps", "description": "MLOps Tracking & Benchmarks backed by SQLite and MLflow."},
    {"name": "History", "description": "Persisted policy scans, incident diagnoses, activity events, and SSE stream."},
    {"name": "Exports", "description": "Downloadable Markdown and JSON DevSecOps Policy Scan reports and Incident RCA Runbooks."},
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
        "docker_available": docker_engine.is_available(),
    }


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    _ensure_branding_asset()
    telemetry.install_logging_handler()
    if db.init_db():
        auth_info = auth.bootstrap_auth()
        db.sync_apps_from_json()
        latest = db.get_latest_audit_run()
        if latest is not None:
            _METRICS_STATE["last_audit_score"] = latest["score"]
            _METRICS_STATE["last_audit_summary"] = latest["summary"]
        db.record_event(
            category="up",
            title=f"PocketShift v{VERSION} Control Plane started",
            details=f"edition={_edition()}, env_state={_env_state()}, admin={auth_info['admin_username']}",
            level="info",
        )
        telemetry.emit_log(
            "INFO",
            "control-plane",
            f"PocketShift v{VERSION} Control Plane started (admin={auth_info['admin_username']})",
            details=f"edition={_edition()}, env_state={_env_state()}",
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
        401: "UNAUTHORIZED",
        403: "FORBIDDEN",
        404: "NOT_FOUND",
        405: "METHOD_NOT_ALLOWED",
        409: "CONFLICT",
        422: "VALIDATION_ERROR",
        500: "INTERNAL_ERROR",
        502: "BAD_GATEWAY",
        503: "SERVICE_UNAVAILABLE",
        504: "GATEWAY_TIMEOUT",
    }
    detail_code = code_map.get(exc.status_code, f"HTTP_{exc.status_code}")
    detail_message = str(exc.detail)
    detail_extra: Any | None = None
    if isinstance(exc.detail, dict):
        detail_code = str(exc.detail.get("code") or detail_code)
        detail_message = str(exc.detail.get("message") or detail_message)
        detail_extra = exc.detail.get("details")
    error_body: dict[str, Any] = {
        "code": detail_code,
        "message": detail_message,
        "status": exc.status_code,
    }
    if detail_extra is not None:
        error_body["details"] = detail_extra
    return JSONResponse(status_code=exc.status_code, content={"error": error_body})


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


_PUBLIC_PATHS = {
    "/",
    "/console",
    "/favicon.ico",
    "/healthz",
    "/metrics",
    "/docs",
    "/openapi.json",
    "/redoc",
    "/api/auth/login",
}


def _extract_request_token(request: Request) -> str | None:
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        tok = auth_header[7:].strip()
        if tok:
            return tok
    cookie_tok = request.cookies.get(auth.SESSION_COOKIE_NAME)
    return cookie_tok.strip() if cookie_tok else None


@app.middleware("http")
async def control_plane_middleware(request: Request, call_next: Any) -> Response:
    _METRICS_STATE["http_requests_total"] += 1
    path = request.url.path
    method = request.method.upper()

    is_public = path in _PUBLIC_PATHS or path.startswith("/static/") or not path.startswith("/api/")
    if not is_public:
        token = _extract_request_token(request)
        user_ctx = auth.verify_session_token(token)
        if user_ctx is None:
            telemetry.emit_log("WARN", "auth", f"Unauthorized {method} {path}")
            return JSONResponse(
                status_code=401,
                content={
                    "error": {
                        "code": "UNAUTHORIZED",
                        "message": "Authentication required. Provide a valid Bearer token or session cookie.",
                        "status": 401,
                    }
                },
            )
        allowed, reason = auth.is_authorized(user_ctx["role"], method, path)
        if not allowed:
            telemetry.emit_log(
                "WARN",
                "rbac",
                f"Forbidden {method} {path} for {user_ctx['username']} ({user_ctx['role']})",
                details=reason,
            )
            return JSONResponse(
                status_code=403,
                content={
                    "error": {
                        "code": "FORBIDDEN",
                        "message": reason,
                        "status": 403,
                    }
                },
            )
        request.state.user = user_ctx

    response = await call_next(request)
    if path.startswith("/api/") and path != "/api/observability/logs":
        lvl = "ERROR" if response.status_code >= 500 else ("WARN" if response.status_code >= 400 else "INFO")
        actor = getattr(request.state, "user", {}).get("username", "anonymous") if hasattr(request.state, "user") else "anonymous"
        telemetry.emit_log(lvl, "api", f"{method} {path} -> {response.status_code} (actor={actor})")
    return response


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
    deployed = db.list_deployed_workloads()
    running_containers = 0
    running_workloads = 0
    if docker_engine.is_available():
        try:
            ctrs = docker_engine.list_containers(all=False)
            running_containers = len(ctrs)
            running_workloads = sum(1 for c in ctrs if c.get("managed_workload"))
        except docker_engine.DockerEngineError:
            pass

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
        "# HELP pocketshift_workloads_deployed_total Workloads persisted in deployed_workloads table.",
        "# TYPE pocketshift_workloads_deployed_total gauge",
        f"pocketshift_workloads_deployed_total {len(deployed)}",
        "# HELP pocketshift_workloads_running Active running PocketShift-deployed workload containers.",
        "# TYPE pocketshift_workloads_running gauge",
        f"pocketshift_workloads_running {running_workloads}",
        "# HELP pocketshift_docker_containers_running Total running Docker containers visible to control plane.",
        "# TYPE pocketshift_docker_containers_running gauge",
        f"pocketshift_docker_containers_running {running_containers}",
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

    for wl in db.list_deployed_workloads():
        wl_id = f"workload:{wl['name']}"
        nodes.append(
            {
                "id": wl_id,
                "label": wl["name"],
                "group": "app",
                "status": wl.get("status", "running"),
                "ram_cap": "256m",
                "port": wl.get("host_port"),
                "stack": wl.get("template", ""),
                "url": wl.get("url"),
            }
        )
        edges.append({"from": "control-plane", "to": wl_id, "label": "manages"})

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


@app.post("/api/auth/login", response_model=models.LoginResponse, tags=["IAM & RBAC"])
async def api_auth_login(req: models.LoginRequest) -> JSONResponse:
    user = auth.authenticate_user(req.username, req.password)
    if user is None:
        telemetry.emit_log("WARN", "auth", f"Failed login attempt for username '{req.username}'")
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    token, expires_at = auth.create_session(user["id"], user["role"], label="api-login", ttl_hours=24)
    telemetry.emit_log("INFO", "auth", f"User '{user['username']}' ({user['role']}) logged in")
    payload = {
        "access_token": token,
        "token_type": "Bearer",
        "expires_at": expires_at,
        "user": {
            "username": user["username"],
            "role": user["role"],
            "permissions": user["permissions"],
            "expires_at": expires_at,
        },
    }
    resp = JSONResponse(content=payload)
    resp.set_cookie(
        key=auth.SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        path="/",
        max_age=24 * 3600,
    )
    return resp


@app.post("/api/auth/logout", response_model=models.LogoutResponse, tags=["IAM & RBAC"])
async def api_auth_logout(request: Request) -> JSONResponse:
    token = _extract_request_token(request)
    revoked = auth.revoke_session_token(token)
    actor = getattr(request.state, "user", {}).get("username", "unknown") if hasattr(request.state, "user") else "unknown"
    telemetry.emit_log("INFO", "auth", f"User '{actor}' logged out (revoked={revoked})")
    resp = JSONResponse(content={"logged_out": True, "message": "Session revoked."})
    resp.delete_cookie(key=auth.SESSION_COOKIE_NAME, path="/")
    return resp


@app.get("/api/auth/me", response_model=models.AuthUserInfo, tags=["IAM & RBAC"])
async def api_auth_me(request: Request) -> dict[str, Any]:
    user = request.state.user
    return {
        "username": user["username"],
        "role": user["role"],
        "permissions": user["permissions"],
        "expires_at": user.get("expires_at"),
    }


@app.get("/api/auth/users", response_model=models.UserListResponse, tags=["IAM & RBAC"])
async def api_auth_users_list() -> dict[str, Any]:
    items = auth.list_users()
    return {"items": items, "total": len(items)}


@app.post("/api/auth/users", response_model=models.UserRecord, tags=["IAM & RBAC"])
async def api_auth_users_create(req: models.UserCreateRequest, request: Request) -> dict[str, Any]:
    try:
        created = auth.create_user(req.username, req.password, req.role)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    actor = request.state.user["username"]
    telemetry.emit_log("INFO", "iam", f"Created user '{created['username']}' role={created['role']} by {actor}")
    db.record_event(
        category="system",
        level="info",
        title=f"IAM user '{created['username']}' created ({created['role']})",
        details=f"actor={actor}",
    )
    return created


@app.delete("/api/auth/users/{username}", response_model=models.UserDeleteResponse, tags=["IAM & RBAC"])
async def api_auth_users_delete(username: str, request: Request) -> dict[str, Any]:
    try:
        deleted = auth.delete_user(username)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail=f"User '{username}' not found.")
    actor = request.state.user["username"]
    telemetry.emit_log("INFO", "iam", f"Deleted user '{username}' by {actor}")
    return {"deleted": True, "username": username}


@app.get("/api/observability/metrics", response_model=models.ObservabilityMetricsResponse, tags=["Observability"])
async def api_observability_metrics(
    range: Literal["15m", "1h", "6h"] = Query(default="15m"),
) -> dict[str, Any]:
    return telemetry.get_observability_metrics(
        range_key=range,
        http_requests_total=_METRICS_STATE["http_requests_total"],
    )


@app.get("/api/observability/logs", response_model=models.ObservabilityLogsResponse, tags=["Observability"])
async def api_observability_logs(
    level: Literal["ALL", "INFO", "WARN", "ERROR"] = Query(default="ALL"),
    component: str = Query(default=""),
    q: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=500),
    source: Literal["platform", "container"] = Query(default="platform"),
    container: str = Query(default=""),
) -> dict[str, Any]:
    return telemetry.query_logs(
        level=level,
        component=component,
        q=q,
        limit=limit,
        source=source,
        container=container,
    )


@app.get("/api/integrations", response_model=models.IntegrationsResponse, tags=["Observability"])
async def api_integrations() -> dict[str, Any]:
    return telemetry.get_integrations()


@app.get("/api/catalog", response_model=models.CatalogResponse, tags=["Catalog"])
async def api_catalog() -> dict[str, Any]:
    return catalog.get_catalog_status(_edition())


def _raise_docker_http_error(exc: docker_engine.DockerEngineError) -> NoReturn:
    detail: Any = str(exc)
    if exc.code or exc.details:
        detail = {
            "code": exc.code or f"HTTP_{exc.status_code}",
            "message": str(exc),
            "details": exc.details,
        }
    raise HTTPException(status_code=exc.status_code, detail=detail) from exc


@app.post("/api/catalog/{service_id}/install", response_model=models.CatalogActionResponse, tags=["Catalog"])
async def api_catalog_install(service_id: str) -> dict[str, Any]:
    try:
        res = await asyncio.to_thread(stack_manager.install_service, service_id)
        telemetry.emit_log("INFO", "catalog", f"Installed backing service '{res['service']}' ({res.get('container_name')})")
        return res
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except docker_engine.DockerEngineError as exc:
        _raise_docker_http_error(exc)


@app.post("/api/catalog/{service_id}/remove", response_model=models.CatalogActionResponse, tags=["Catalog"])
async def api_catalog_remove(service_id: str) -> dict[str, Any]:
    try:
        res = await asyncio.to_thread(stack_manager.remove_service, service_id)
        telemetry.emit_log("INFO", "catalog", f"Removed backing service '{res['service']}'")
        return res
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except docker_engine.DockerEngineError as exc:
        _raise_docker_http_error(exc)


def _build_workloads_inventory() -> dict[str, Any]:
    unavailable_reason = docker_engine.get_unavailable_reason()
    if unavailable_reason is not None:
        return {
            "docker_available": False,
            "error": unavailable_reason,
            "total": 0,
            "running_count": 0,
            "managed_workloads": [],
            "catalog_services": [],
            "host_containers": [],
            "networks": [],
            "volumes": [],
        }

    containers = docker_engine.list_containers(all=True)
    db_workloads = {w["name"]: w for w in db.list_deployed_workloads()}
    catalog_ids = {c["profile"] for c in stack_manager.STACK_COMPONENTS}

    managed_workloads: list[dict[str, Any]] = []
    catalog_services: list[dict[str, Any]] = []
    host_containers: list[dict[str, Any]] = []
    running_count = 0

    for ctr in containers:
        is_running = ctr.get("state") == "running"
        if is_running:
            running_count += 1
        stats = docker_engine.get_container_stats(ctr["name"]) if is_running else {
            "cpu_percent": 0.0,
            "memory_mb": 0.0,
            "memory_limit_mb": 0.0,
            "memory_percent": 0.0,
        }
        enriched = {
            **ctr,
            "cpu_percent": stats.get("cpu_percent", 0.0),
            "memory_mb": stats.get("memory_mb", 0.0),
            "memory_limit_mb": stats.get("memory_limit_mb", 0.0),
            "memory_percent": stats.get("memory_percent", 0.0),
        }
        labels = ctr.get("labels") or {}
        comp_service = str(labels.get("com.docker.compose.service") or "")
        if ctr.get("managed_workload"):
            wname = str(labels.get("pocketshift.workload_name") or ctr.get("service_name") or ctr["name"])
            rec = db_workloads.get(wname) or {}
            enriched["workload_name"] = wname
            enriched["template"] = labels.get("pocketshift.template") or rec.get("template", "custom")
            enriched["wired_env_keys"] = rec.get("wired_env_keys", [])
            if not enriched.get("url") and rec.get("url"):
                enriched["url"] = rec["url"]
            managed_workloads.append(enriched)
        elif comp_service in catalog_ids or (ctr.get("is_pocketshift") and comp_service in {"control-plane", "prometheus", "grafana"}):
            catalog_services.append(enriched)
        else:
            host_containers.append(enriched)

    networks = docker_engine.list_networks()
    volumes = docker_engine.list_volumes()
    return {
        "docker_available": True,
        "error": None,
        "total": len(containers),
        "running_count": running_count,
        "managed_workloads": managed_workloads,
        "catalog_services": catalog_services,
        "host_containers": host_containers,
        "networks": networks,
        "volumes": volumes,
    }


@app.get("/api/workloads", response_model=models.WorkloadsListResponse, tags=["Workloads"])
async def api_workloads_list() -> dict[str, Any]:
    try:
        return await asyncio.to_thread(_build_workloads_inventory)
    except docker_engine.DockerEngineError as exc:
        _raise_docker_http_error(exc)


@app.post("/api/workloads/deploy", response_model=models.WorkloadDeployResponse, tags=["Workloads"])
async def api_workloads_deploy(req: models.WorkloadDeployRequest) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(
            docker_engine.deploy_workload,
            req.template,
            name=req.name,
            subpath=req.subpath,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except docker_engine.DockerEngineError as exc:
        telemetry.emit_log(
            "ERROR",
            "workloads",
            f"Workload deploy failed (template={req.template}, name={req.name or 'auto'}): {exc}",
            details=json.dumps(exc.details) if exc.details else None,
        )
        _raise_docker_http_error(exc)


@app.post("/api/workloads/{name}/restart", response_model=models.WorkloadActionResponse, tags=["Workloads"])
async def api_workloads_restart(name: str) -> dict[str, Any]:
    try:
        res = await asyncio.to_thread(docker_engine.restart_container, name)
        telemetry.emit_log("INFO", "workloads", f"Restarted container '{res['container']}'")
        db.record_event(category="new-app", level="info", title=f"Restarted container '{res['container']}'", details="action=restart")
        return res
    except docker_engine.DockerEngineError as exc:
        _raise_docker_http_error(exc)


@app.post("/api/workloads/{name}/stop", response_model=models.WorkloadActionResponse, tags=["Workloads"])
async def api_workloads_stop(name: str) -> dict[str, Any]:
    try:
        res = await asyncio.to_thread(docker_engine.stop_container, name)
        telemetry.emit_log("INFO", "workloads", f"Stopped container '{res['container']}'")
        db.record_event(category="new-app", level="info", title=f"Stopped container '{res['container']}'", details="action=stop")
        return res
    except docker_engine.DockerEngineError as exc:
        _raise_docker_http_error(exc)


@app.post("/api/workloads/{name}/start", response_model=models.WorkloadActionResponse, tags=["Workloads"])
async def api_workloads_start(name: str) -> dict[str, Any]:
    try:
        res = await asyncio.to_thread(docker_engine.start_container, name)
        telemetry.emit_log("INFO", "workloads", f"Started container '{res['container']}'")
        db.record_event(category="new-app", level="info", title=f"Started container '{res['container']}'", details="action=start")
        return res
    except docker_engine.DockerEngineError as exc:
        _raise_docker_http_error(exc)


@app.delete("/api/workloads/{name}", response_model=models.WorkloadActionResponse, tags=["Workloads"])
async def api_workloads_delete(name: str) -> dict[str, Any]:
    try:
        res = await asyncio.to_thread(docker_engine.remove_container, name, force=True)
        telemetry.emit_log("INFO", "workloads", f"Removed container '{res['container']}'")
        db.record_event(category="new-app", level="info", title=f"Removed container '{res['container']}'", details="action=delete")
        return res
    except docker_engine.DockerEngineError as exc:
        _raise_docker_http_error(exc)


@app.get("/api/workloads/{name}/logs", response_model=models.WorkloadLogsResponse, tags=["Workloads"])
async def api_workloads_logs(
    name: str,
    tail: int = Query(default=150, ge=1, le=1000),
    since: str | None = Query(default=None),
) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(docker_engine.get_container_logs, name, tail=tail, since=since)
    except docker_engine.DockerEngineError as exc:
        _raise_docker_http_error(exc)


def _run_and_persist_audit() -> dict[str, Any]:
    result = auditor.scan_workspace()
    _METRICS_STATE["last_audit_score"] = result["score"]
    _METRICS_STATE["last_audit_summary"] = result["summary"]
    audit_id, created_at = db.save_audit_run(_env_state(), result)
    telemetry.emit_log(
        "WARN" if result["summary"].get("HIGH", 0) > 0 else "INFO",
        "audit",
        f"DevSecOps Policy Scan #{audit_id} completed: score={result['score']}/100",
    )
    return {
        "audit_id": audit_id,
        "created_at": created_at,
        **result,
    }


@app.get("/api/audit", response_model=models.AuditResponse, tags=["Audit"])
async def api_audit_get(request: Request) -> dict[str, Any]:
    user = getattr(request.state, "user", {})
    if user.get("role") == "viewer":
        return auditor.scan_workspace()
    return _run_and_persist_audit()


@app.post("/api/audit", response_model=models.AuditResponse, tags=["Audit"])
async def api_audit_post() -> dict[str, Any]:
    return _run_and_persist_audit()


@app.post("/api/diagnose", response_model=models.DiagnoseResponse, tags=["Diagnostics"])
async def api_diagnose(req: models.DiagnoseRequest) -> dict[str, Any]:
    _METRICS_STATE["diagnose_requests_total"] += 1
    result = await diagnostics.diagnose_incident(
        scenario=req.scenario,
        logs=req.logs,
        container_name=req.container_name,
    )
    has_scenario = bool((req.scenario or "").strip())
    has_logs = bool((req.logs or "").strip())
    has_container = bool((req.container_name or "").strip())
    if has_container or (req.scenario or "").strip().lower() == "live-host":
        source = "live-host"
    elif has_scenario and has_logs:
        source = "scenario+logs"
    elif has_logs:
        source = "logs"
    elif has_scenario:
        source = "scenario"
    else:
        source = "default"
    diag_id, created_at = db.save_diagnosis(source, result)
    telemetry.emit_log(
        "WARN" if result.get("severity") == "HIGH" else "INFO",
        "diagnostics",
        f"Incident RCA #{diag_id} scenario={result.get('scenario')} severity={result.get('severity')}",
    )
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
        res = scaffolder.scaffold_template(req.template, app_name=req.app_name)
        telemetry.emit_log("INFO", "devops", f"Scaffolded workload '{res['app_name']}' ({res['template']})")
        return res
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/devops/blueprints", response_model=models.DevOpsBlueprintsResponse, tags=["DevOps"])
async def api_devops_blueprints(req: models.DevOpsBlueprintsRequest) -> dict[str, Any]:
    try:
        result = scaffolder.generate_blueprints(req.stack, app_name=req.app_name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _METRICS_STATE["blueprints_generated_total"] += 1
    telemetry.emit_log("INFO", "devops", f"Generated IaC & CI/CD blueprints for '{result['app_name']}' ({result['stack']})")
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
    res = await ai_hub.run_benchmark(
        experiment_name=req.experiment_name,
        prompt=req.prompt,
        model_name=req.model_name,
        provider=req.provider,
    )
    run = res.get("run", {})
    telemetry.emit_log(
        "INFO",
        "mlops",
        f"MLOps benchmark run #{run.get('id')} model={run.get('model_name')} score={run.get('score')} latency={run.get('latency_ms')}ms",
    )
    return res


def _render_console() -> HTMLResponse:
    if CONSOLE_PATH.exists():
        return HTMLResponse(CONSOLE_PATH.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>PocketShift Console Missing</h1>", status_code=500)


@app.get("/favicon.ico", include_in_schema=False)
async def favicon() -> Response:
    return Response(content='<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><path fill="#070A10" d="M0 0h512v512H0z"/><circle cx="256" cy="256" r="216" fill="none" stroke="#F472B6" stroke-width="14"/><g transform="translate(256,256)"><circle cx="0" cy="-68" r="132" fill="none" stroke="#FB923C" stroke-width="8" opacity="0.75"/><g transform="rotate(60)"><circle cx="0" cy="-68" r="132" fill="none" stroke="#F472B6" stroke-width="8" opacity="0.75"/></g><g transform="rotate(120)"><circle cx="0" cy="-68" r="132" fill="none" stroke="#FB923C" stroke-width="8" opacity="0.75"/></g><g transform="rotate(180)"><circle cx="0" cy="-68" r="132" fill="none" stroke="#F472B6" stroke-width="8" opacity="0.75"/></g><g transform="rotate(240)"><circle cx="0" cy="-68" r="132" fill="none" stroke="#FB923C" stroke-width="8" opacity="0.75"/></g><g transform="rotate(300)"><circle cx="0" cy="-68" r="132" fill="none" stroke="#F472B6" stroke-width="8" opacity="0.75"/></g></g></svg>', media_type="image/svg+xml")


@app.get("/", response_class=HTMLResponse, tags=["System"])
async def root_console() -> HTMLResponse:
    return _render_console()


@app.get("/console", response_class=HTMLResponse, tags=["System"])
async def console_page() -> HTMLResponse:
    return _render_console()
