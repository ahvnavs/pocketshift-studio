"""PocketShift v1.0.0 FastAPI Control Plane."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

import auditor
import catalog
import diagnostics


APP_DIR = Path(__file__).resolve().parent
CONSOLE_PATH = APP_DIR / "console.html"

app = FastAPI(
    title="PocketShift Control Plane",
    version="1.0.0",
    description="Lightweight, zero-cost, OpenShift-inspired Local Cloud, DevOps & AI Workbench.",
)

_METRICS_STATE: dict[str, Any] = {
    "http_requests_total": 0,
    "diagnose_requests_total": 0,
    "last_audit_score": 100,
    "last_audit_summary": {"HIGH": 0, "MEDIUM": 0, "LOW": 0},
}


class DiagnoseRequest(BaseModel):
    scenario: str | None = None
    logs: str | None = None


def _state_dir() -> Path:
    if Path("/state").exists():
        return Path("/state")
    return Path(".pocketshift")


def _load_registered_apps() -> list[dict[str, Any]]:
    apps_file = _state_dir() / "apps.json"
    if not apps_file.exists():
        return []
    try:
        data = json.loads(apps_file.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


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


@app.middleware("http")
async def count_requests(request, call_next):
    _METRICS_STATE["http_requests_total"] += 1
    return await call_next(request)


@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    return {
        "status": "ok",
        "version": "1.0.0",
        "edition": _edition(),
        "env_state": _env_state(),
    }


@app.get("/metrics", response_class=PlainTextResponse)
async def metrics() -> PlainTextResponse:
    cat = catalog.get_catalog_status(_edition())
    apps = _load_registered_apps()
    summary = _METRICS_STATE["last_audit_summary"]

    lines = [
        "# HELP pocketshift_up Control plane health status (1 = up).",
        "# TYPE pocketshift_up gauge",
        "pocketshift_up 1",
        "# HELP pocketshift_http_requests_total Total HTTP requests handled by the control plane.",
        "# TYPE pocketshift_http_requests_total counter",
        f"pocketshift_http_requests_total {_METRICS_STATE['http_requests_total']}",
        "# HELP pocketshift_diagnose_requests_total Total incident diagnosis requests.",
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
        f"pocketshift_audit_score {_METRICS_STATE['last_audit_score']}",
        "# HELP pocketshift_audit_findings_total Latest audit findings by severity.",
        "# TYPE pocketshift_audit_findings_total gauge",
        f'pocketshift_audit_findings_total{{severity="HIGH"}} {summary.get("HIGH", 0)}',
        f'pocketshift_audit_findings_total{{severity="MEDIUM"}} {summary.get("MEDIUM", 0)}',
        f'pocketshift_audit_findings_total{{severity="LOW"}} {summary.get("LOW", 0)}',
    ]
    return PlainTextResponse(
        "\n".join(lines) + "\n",
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@app.get("/api/overview")
async def api_overview() -> dict[str, Any]:
    ports = _ports()
    apps = _load_registered_apps()
    cat = catalog.get_catalog_status(_edition())
    return {
        "version": "1.0.0",
        "edition": _edition(),
        "env_state": _env_state(),
        "ports": ports,
        "urls": {
            "console": f"http://localhost:{ports['api']}/console",
            "prometheus": f"http://localhost:{ports['prometheus']}",
            "grafana": f"http://localhost:{ports['grafana']}",
        },
        "apps": apps,
        "catalog_summary": {
            "total": cat["total"],
            "running": cat["running_count"],
        },
        "audit_score": _METRICS_STATE["last_audit_score"],
    }


@app.get("/api/topology")
async def api_topology() -> dict[str, Any]:
    cat = catalog.get_catalog_status(_edition())
    apps = _load_registered_apps()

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


@app.get("/api/catalog")
async def api_catalog() -> dict[str, Any]:
    return catalog.get_catalog_status(_edition())


@app.get("/api/audit")
async def api_audit() -> dict[str, Any]:
    result = auditor.scan_workspace()
    _METRICS_STATE["last_audit_score"] = result["score"]
    _METRICS_STATE["last_audit_summary"] = result["summary"]
    return result


@app.post("/api/diagnose")
async def api_diagnose(req: DiagnoseRequest) -> dict[str, Any]:
    _METRICS_STATE["diagnose_requests_total"] += 1
    return await diagnostics.diagnose_incident(scenario=req.scenario, logs=req.logs)


def _render_console() -> HTMLResponse:
    if CONSOLE_PATH.exists():
        return HTMLResponse(CONSOLE_PATH.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>PocketShift Console Missing</h1>", status_code=500)


@app.get("/", response_class=HTMLResponse)
async def root_console() -> HTMLResponse:
    return _render_console()


@app.get("/console", response_class=HTMLResponse)
async def console_page() -> HTMLResponse:
    return _render_console()
