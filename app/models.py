"""Pydantic v2 request and response schemas for PocketShift v3.0 Control Plane."""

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
    ml_experiments: int = 0
    ml_runs: int = 0
    users: int = 0
    sessions: int = 0
    deployed_workloads: int = 0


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
    category: str = "security"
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
    category_scores: dict[str, int] = Field(default_factory=dict)
    summary: dict[str, int]
    findings: list[AuditFinding]
    markdown_report: str


class DiagnoseRequest(BaseModel):
    scenario: str | None = Field(default=None, max_length=128)
    logs: str | None = Field(default=None, max_length=50000)
    container_name: str | None = Field(default=None, max_length=128)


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
    inspected_containers: list[dict[str, Any]] = Field(default_factory=list)
    live_logs_excerpt: str | None = None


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
    category: Literal["up", "audit", "diagnose", "new-app", "catalog", "system", "devops", "cloud", "mlops"] = "system"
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


class DevOpsTemplateItem(BaseModel):
    id: str
    name: str
    stack: str
    language: str
    port: int
    description: str
    files: list[str]


class DevOpsTemplatesResponse(BaseModel):
    templates: list[DevOpsTemplateItem]


class DevOpsScaffoldRequest(BaseModel):
    template: str = Field(min_length=1, max_length=64)
    app_name: str | None = Field(default=None, max_length=64)


class DevOpsScaffoldResponse(BaseModel):
    template: str
    app_name: str
    stack: str
    port: int
    target_dir: str
    display_path: str
    files: list[str]
    read_only_workspace_untouched: bool
    wired_env_vars: list[str] = Field(default_factory=list)
    next_steps: list[str]


class DevOpsBlueprintsRequest(BaseModel):
    stack: str = Field(default="python-fastapi", min_length=1, max_length=64)
    app_name: str = Field(default="pocketshift-app", min_length=1, max_length=64)


class DevOpsBlueprintsResponse(BaseModel):
    stack: str
    app_name: str
    target_dir: str
    display_path: str
    file_list: list[str]
    files: dict[str, str]


class CloudStatusResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    edition: str
    zero_cloud_cost: bool
    aws_mock: dict[str, Any]
    azure_mock: dict[str, Any]
    data_services: list[dict[str, Any]]


class AIStatusResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    edition: str
    offline_first: bool
    active_provider: str
    ollama: dict[str, Any]
    byok: dict[str, Any]
    mlflow: dict[str, Any]


class AIAssistRequest(BaseModel):
    question: str = Field(min_length=1, max_length=4000)
    provider: Literal["auto", "ollama", "gemini", "offline"] = "auto"
    context: str = Field(default="", max_length=20000)
    model: str | None = Field(default=None, max_length=128)


class AIAssistResponse(BaseModel):
    provider_requested: str
    provider_used: str
    model: str
    offline_fallback: bool
    latency_ms: float
    answer: str
    recommendations: list[str]
    commands: list[str]


class MLOpsRunCreateRequest(BaseModel):
    experiment_name: str = Field(default="pocketshift-devops-eval", min_length=1, max_length=120)
    model_name: str = Field(default="pocketshift-offline-kb", min_length=1, max_length=120)
    provider: str = Field(default="offline", min_length=1, max_length=64)
    prompt_preview: str = Field(default="Local evaluation run", max_length=500)
    latency_ms: float = Field(default=12.0, ge=0.0)
    score: float = Field(default=90.0, ge=0.0, le=100.0)
    status: str = Field(default="completed", max_length=32)
    params: dict[str, Any] = Field(default_factory=dict)
    metrics: dict[str, Any] = Field(default_factory=dict)


class MLOpsRunRecord(BaseModel):
    id: int
    experiment_id: int
    experiment_name: str
    created_at: str
    model_name: str
    provider: str
    prompt_preview: str
    latency_ms: float
    score: float
    status: str
    params: dict[str, Any]
    metrics: dict[str, Any]


class MLOpsRunResponse(BaseModel):
    run: MLOpsRunRecord
    mlflow_ready: bool
    mlflow_tracking_url: str | None = None


class MLOpsBenchmarkRequest(BaseModel):
    experiment_name: str = Field(default="pocketshift-devops-eval", min_length=1, max_length=120)
    prompt: str | None = Field(default=None, max_length=2000)
    model_name: str | None = Field(default=None, max_length=120)
    provider: Literal["auto", "ollama", "gemini", "offline"] = "auto"


class MLOpsOverviewResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    total_experiments: int
    total_runs: int
    avg_latency_ms: float
    avg_score: float
    best_run: MLOpsRunRecord | None = None
    experiments: list[dict[str, Any]]
    recent_runs: list[MLOpsRunRecord]
    readiness: dict[str, Any]


class MLOpsBenchmarkResponse(BaseModel):
    run: MLOpsRunRecord
    mlflow_ready: bool
    mlflow_tracking_url: str | None = None
    answer_preview: str
    overview: MLOpsOverviewResponse


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class AuthUserInfo(BaseModel):
    username: str
    role: Literal["cluster-admin", "developer", "viewer"]
    permissions: list[str] = Field(default_factory=list)
    expires_at: str | None = None


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_at: str
    user: AuthUserInfo


class LogoutResponse(BaseModel):
    logged_out: bool
    message: str


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=4, max_length=256)
    role: Literal["cluster-admin", "developer", "viewer"] = "viewer"


class UserRecord(BaseModel):
    id: int
    username: str
    role: str
    created_at: str
    active: bool
    permissions: list[str] = Field(default_factory=list)


class UserListResponse(BaseModel):
    items: list[UserRecord]
    total: int


class UserDeleteResponse(BaseModel):
    deleted: bool
    username: str


class MetricSeries(BaseModel):
    timestamps: list[str]
    values: list[float]
    unit: str
    summary: dict[str, float]
    source: str = "sqlite-fallback"


class ObservabilityMetricsResponse(BaseModel):
    range: str
    prometheus_connected: bool
    source: str
    generated_at: str
    series: dict[str, MetricSeries]
    containers: list[dict[str, Any]] = Field(default_factory=list)


class ObservabilityLogItem(BaseModel):
    ts: str
    level: str
    component: str
    message: str
    details: str | None = None


class ObservabilityLogsResponse(BaseModel):
    total_buffered: int
    returned: int
    level: str
    component: str
    source: str = "platform"
    container: str | None = None
    items: list[ObservabilityLogItem]


class IntegrationsResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    generated_at: str
    admin_user: str
    wired_env_file: str
    services: list[dict[str, Any]]
    links: list[dict[str, Any]]
    env_vars: list[dict[str, Any]]


class WorkloadDeployRequest(BaseModel):
    template: str = Field(default="python-fastapi", min_length=1, max_length=64)
    name: str | None = Field(default=None, max_length=64)
    subpath: str | None = Field(default=None, max_length=256)


class WorkloadDeployResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: int | None = None
    name: str
    template: str
    source_type: str
    image: str
    container_id: str
    container_name: str
    host_port: int
    container_port: int
    url: str
    status: str
    wired_env_keys: list[str] = Field(default_factory=list)
    network: str | None = None
    deploy_dir: str | None = None


class WorkloadActionResponse(BaseModel):
    container: str
    action: str
    status: str | None = None
    removed: bool | None = None


class WorkloadLogsResponse(BaseModel):
    container: str
    id: str
    state: str
    tail: int
    lines: list[dict[str, str]]
    text: str


class WorkloadsListResponse(BaseModel):
    docker_available: bool
    error: str | None = None
    total: int
    running_count: int
    managed_workloads: list[dict[str, Any]]
    catalog_services: list[dict[str, Any]]
    host_containers: list[dict[str, Any]]
    networks: list[dict[str, Any]] = Field(default_factory=list)
    volumes: list[dict[str, Any]] = Field(default_factory=list)


class CatalogActionResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    service: str
    action: str
    status: str
    container_name: str | None = None
    host_port: int | None = None
    url: str | None = None
    wired_env_keys: list[str] = Field(default_factory=list)
