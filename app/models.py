"""Pydantic v2 request and response schemas for PocketShift v2.0 Control Plane."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    status: str
    version: str
    edition: str
    env_state: str
    db_healthy: bool = True


class ErrorDetail(BaseModel):
    code: str
    message: str
    status: int
    details: Any | None = None


class ErrorResponse(BaseModel):
    error: ErrorDetail


class DbCounts(BaseModel):
    audit_runs: int = 0
    diagnoses: int = 0
    apps: int = 0
    activity_events: int = 0


class DbStatusResponse(BaseModel):
    healthy: bool
    backend: str
    configured_backend: str
    sqlite_path: str
    sqlite_writable: bool
    schema_version: int
    db_url_configured: bool
    db_url_scheme: str
    postgresql_catalog_installed: bool
    postgresql_reachable: bool
    postgresql_ready: bool
    postgresql_target: str | None = None
    status_message: str
    counts: DbCounts


class OverviewResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    version: str
    edition: str
    env_state: str
    ports: dict[str, int]
    urls: dict[str, str]
    apps: list[dict[str, Any]]
    catalog_summary: dict[str, int]
    audit_score: int
    uptime_seconds: float
    db: DbStatusResponse


class SystemInfoResponse(BaseModel):
    version: str
    edition: str
    env_state: str
    runtime: dict[str, Any]
    db: DbStatusResponse
    totals: DbCounts
    uptime_seconds: float
    urls: dict[str, str]


class TopologyResponse(BaseModel):
    nodes: list[dict[str, Any]]
    edges: list[dict[str, str]]


class CatalogResponse(BaseModel):
    edition: str
    total: int
    running_count: int
    services: list[dict[str, Any]]


class AuditFinding(BaseModel):
    severity: str
    rule: str
    file: str
    line: int
    message: str
    remediation: str


class AuditResponse(BaseModel):
    audit_id: int | None = None
    created_at: str | None = None
    workspace: str
    scanned_files: int
    score: int
    summary: dict[str, int]
    findings: list[AuditFinding]
    markdown_report: str


class DiagnoseRequest(BaseModel):
    scenario: str | None = Field(default=None, max_length=128)
    logs: str | None = Field(default=None, max_length=50000)


class DiagnoseResponse(BaseModel):
    diagnosis_id: int | None = None
    created_at: str | None = None
    scenario: str
    severity: str
    root_cause: str
    beginner_guide: str
    engineer_commands: list[str]
    checklist: list[str]
    ollama_used: bool
    ollama_summary: str
    markdown_runbook: str


class AuditHistoryItem(BaseModel):
    id: int
    created_at: str
    env_state: str
    score: int
    high_count: int
    medium_count: int
    low_count: int
    scanned_files: int
    findings_count: int


class AuditHistoryListResponse(BaseModel):
    items: list[AuditHistoryItem]
    total: int
    limit: int


class AuditHistoryDetailResponse(BaseModel):
    id: int
    created_at: str
    env_state: str
    score: int
    high_count: int
    medium_count: int
    low_count: int
    scanned_files: int
    summary: dict[str, int]
    findings: list[dict[str, Any]]
    markdown_report: str


class DiagnosisHistoryItem(BaseModel):
    id: int
    created_at: str
    scenario: str
    severity: str
    source: str
    root_cause: str
    beginner_guide: str
    engineer_commands: list[str]
    checklist: list[str]
    markdown_runbook: str
    llm_enriched: bool


class DiagnosisHistoryListResponse(BaseModel):
    items: list[DiagnosisHistoryItem]
    total: int
    limit: int


class ActivityEventItem(BaseModel):
    id: int
    created_at: str
    category: str
    level: str
    title: str
    details: str


class ActivityEventCreateRequest(BaseModel):
    category: Literal["up", "audit", "diagnose", "new-app", "catalog", "system"] = "system"
    level: Literal["info", "warn", "error"] = "info"
    title: str = Field(min_length=1, max_length=240)
    details: str = Field(default="", max_length=2000)


class ActivityEventListResponse(BaseModel):
    items: list[ActivityEventItem]
    total: int
    limit: int
    latest_id: int


class WorkspaceInfrastructure(BaseModel):
    has_dockerfile: bool
    has_compose: bool
    has_kubernetes: bool
    has_terraform: bool
    has_github_actions: bool


class WorkspaceSummaryResponse(BaseModel):
    workspace: str
    read_only: bool
    total_files: int
    total_dirs: int
    languages: list[str]
    frameworks: list[str]
    file_counts_by_type: dict[str, int]
    infrastructure: WorkspaceInfrastructure
    readiness_score: int
    readiness_checks: list[dict[str, Any]]
