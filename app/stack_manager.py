"""Interactive Stack Installer, Version Picker & Auto-Integration Wiring Engine."""

from __future__ import annotations

import datetime
import getpass
import json
import os
from pathlib import Path
import secrets
import socket
import sys
from typing import Any

import auth
import db


# Azurite's well-known public local emulator account & key (non-secret, offline dev only)
_AZURITE_ACCOUNT = "devstoreaccount1"
_AZURITE_PUBLIC_KEY = (
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/"
    "K1SZFPTOtr/KBHBeksoGMGw=="
)

STACK_COMPONENTS: list[dict[str, Any]] = [
    {
        "id": "postgresql",
        "profile": "postgres",
        "display_name": "PostgreSQL",
        "description": "Relational database with persistent named volume",
        "image_repo": "postgres",
        "tag_env": "POSTGRES_IMAGE_TAG",
        "default_tag": "16-alpine",
        "versions": ["16-alpine", "15-alpine", "17-alpine"],
        "ram_limit": "256m",
        "tier": "community",
        "port_env": "POCKETSHIFT_POSTGRES_PORT",
        "default_port": 5432,
        "internal_host": "postgres",
        "internal_port": 5432,
    },
    {
        "id": "redis",
        "profile": "redis",
        "display_name": "Redis",
        "description": "In-memory cache, session store & pub/sub broker",
        "image_repo": "redis",
        "tag_env": "REDIS_IMAGE_TAG",
        "default_tag": "7-alpine",
        "versions": ["7-alpine", "7.4-alpine", "6-alpine"],
        "ram_limit": "128m",
        "tier": "community",
        "port_env": "POCKETSHIFT_REDIS_PORT",
        "default_port": 6379,
        "internal_host": "redis",
        "internal_port": 6379,
    },
    {
        "id": "localstack",
        "profile": "aws-mock",
        "display_name": "LocalStack (AWS Local)",
        "description": "Local AWS S3, SQS, SNS, IAM & STS cloud emulation",
        "image_repo": "localstack/localstack",
        "tag_env": "LOCALSTACK_IMAGE_TAG",
        "default_tag": "3.7",
        "versions": ["3.7", "3.6", "3.5"],
        "ram_limit": "512m",
        "tier": "pro",
        "port_env": "POCKETSHIFT_AWS_PORT",
        "default_port": 4566,
        "internal_host": "aws-mock",
        "internal_port": 4566,
    },
    {
        "id": "azurite",
        "profile": "azure-mock",
        "display_name": "Azurite (Azure Storage Local)",
        "description": "Local Azure Blob, Queue & Table cloud emulation",
        "image_repo": "mcr.microsoft.com/azure-storage/azurite",
        "tag_env": "AZURITE_IMAGE_TAG",
        "default_tag": "3.31.0",
        "versions": ["3.31.0", "3.30.0"],
        "ram_limit": "256m",
        "tier": "pro",
        "port_env": "POCKETSHIFT_AZURE_BLOB_PORT",
        "default_port": 10000,
        "internal_host": "azure-mock",
        "internal_port": 10000,
    },
    {
        "id": "ollama",
        "profile": "ollama-ai",
        "display_name": "Ollama (Local LLM Runtime)",
        "description": "Private local LLM runtime for AI & RCA enrichment",
        "image_repo": "ollama/ollama",
        "tag_env": "OLLAMA_IMAGE_TAG",
        "default_tag": "latest",
        "versions": ["latest", "0.3.12"],
        "ram_limit": "2g",
        "tier": "pro",
        "port_env": "POCKETSHIFT_OLLAMA_PORT",
        "default_port": 11434,
        "internal_host": "ollama-ai",
        "internal_port": 11434,
    },
    {
        "id": "mlflow",
        "profile": "mlflow",
        "display_name": "MLflow (MLOps Tracking & Registry)",
        "description": "Experiment tracking, metrics & artifact registry",
        "image_repo": "ghcr.io/mlflow/mlflow",
        "tag_env": "MLFLOW_IMAGE_TAG",
        "default_tag": "v2.15.1",
        "versions": ["v2.15.1", "v2.14.3"],
        "ram_limit": "512m",
        "tier": "pro",
        "port_env": "POCKETSHIFT_MLFLOW_PORT",
        "default_port": 5000,
        "internal_host": "mlflow",
        "internal_port": 5000,
    },
    {
        "id": "incident-lab",
        "profile": "incident-lab",
        "display_name": "Incident Lab (Chaos / RCA Sandbox)",
        "description": "Controllable simulated workload for incident RCA drills",
        "image_repo": "alpine",
        "tag_env": "INCIDENT_LAB_IMAGE_TAG",
        "default_tag": "3.20",
        "versions": ["3.20"],
        "ram_limit": "64m",
        "tier": "pro",
        "port_env": "",
        "default_port": 0,
        "internal_host": "incident-lab",
        "internal_port": 0,
    },
]

_BY_ID = {c["id"]: c for c in STACK_COMPONENTS}
_BY_PROFILE = {c["profile"]: c for c in STACK_COMPONENTS}


def _utcnow_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[len("export "):].strip()
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
                val = val[1:-1]
                val = val.replace('\\"', '"').replace("\\\\", "\\")
            if key:
                values[key] = val
    except OSError:
        pass
    return values


def _format_env_val(val: str) -> str:
    cleaned = str(val).replace("\r", " ").replace("\n", " ")
    cleaned = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{cleaned}"'


def _write_env_file(path: Path, data: dict[str, str], mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{k}={_format_env_val(v)}" for k, v in data.items()]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def load_stack_config(state_dir: Path | None = None) -> dict[str, Any]:
    """Load .pocketshift/stack.json or build a default configuration."""
    sdir = state_dir or db.get_state_dir()
    stack_path = sdir / "stack.json"
    if stack_path.exists():
        try:
            loaded = json.loads(stack_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("services"), dict):
                return loaded
        except (OSError, json.JSONDecodeError):
            pass

    services: dict[str, Any] = {}
    for comp in STACK_COMPONENTS:
        services[comp["id"]] = {
            "enabled": False,
            "profile": comp["profile"],
            "version": comp["default_tag"],
            "image": f"{comp['image_repo']}:{comp['default_tag']}",
            "tag_env": comp["tag_env"],
        }
    return {
        "schema": "pocketshift.stack/v1",
        "initialized_at": _utcnow_iso(),
        "admin": {"username": "admin", "password_hash": "", "role": "cluster-admin"},
        "services": services,
    }


def _detect_docker_gid() -> str:
    raw_host = os.environ.get("DOCKER_HOST", "").strip()
    sock_path = raw_host[len("unix://"):] if raw_host.startswith("unix://") else "/var/run/docker.sock"
    try:
        if sock_path and os.path.exists(sock_path):
            return str(os.stat(sock_path).st_gid)
    except OSError:
        pass
    return "1000"


def _sync_runtime_env_tags(state_dir: Path, services: dict[str, Any]) -> None:
    runtime_path = state_dir / "runtime.env"
    existing = _parse_env_file(runtime_path)
    ordered_defaults = {
        "POCKETSHIFT_EDITION": os.environ.get("POCKETSHIFT_EDITION", existing.get("POCKETSHIFT_EDITION", "pro")),
        "POCKETSHIFT_ENV_STATE": os.environ.get("POCKETSHIFT_ENV_STATE", existing.get("POCKETSHIFT_ENV_STATE", "BLANK")),
        "POCKETSHIFT_API_PORT": os.environ.get("POCKETSHIFT_API_PORT", existing.get("POCKETSHIFT_API_PORT", "8080")),
        "POCKETSHIFT_PROM_PORT": os.environ.get("POCKETSHIFT_PROM_PORT", existing.get("POCKETSHIFT_PROM_PORT", "9090")),
        "POCKETSHIFT_GRAFANA_PORT": os.environ.get("POCKETSHIFT_GRAFANA_PORT", existing.get("POCKETSHIFT_GRAFANA_PORT", "3000")),
        "POCKETSHIFT_HOST_OS": os.environ.get("POCKETSHIFT_HOST_OS", existing.get("POCKETSHIFT_HOST_OS", "linux")),
        "POCKETSHIFT_CONTAINER_ENGINE": os.environ.get("POCKETSHIFT_CONTAINER_ENGINE", existing.get("POCKETSHIFT_CONTAINER_ENGINE", "docker compose")),
        "POCKETSHIFT_DOCKER_GID": os.environ.get("POCKETSHIFT_DOCKER_GID", existing.get("POCKETSHIFT_DOCKER_GID", _detect_docker_gid())),
    }
    for k, v in ordered_defaults.items():
        existing[k] = v
    for comp in STACK_COMPONENTS:
        svc_cfg = services.get(comp["id"], {})
        tag = str(svc_cfg.get("version") or comp["default_tag"])
        existing[comp["tag_env"]] = tag
    _write_env_file(runtime_path, existing, mode=0o644)


def _mask_url_secret(val: str) -> str:
    if "@" in val and "://" in val:
        scheme_end = val.index("://") + 3
        at_idx = val.index("@")
        creds = val[scheme_end:at_idx]
        if ":" in creds:
            user = creds.split(":", 1)[0]
            return val[:scheme_end] + f"{user}:****" + val[at_idx:]
    return val


def apply_wiring(
    state_dir: Path | None = None,
    *,
    admin_user: str | None = None,
    admin_password: str | None = None,
    admin_password_hash: str | None = None,
) -> dict[str, Any]:
    """Generate .pocketshift/wired.env (0600) and .pocketshift/integrations.json."""
    sdir = state_dir or db.get_state_dir()
    sdir.mkdir(parents=True, exist_ok=True)
    stack = load_stack_config(sdir)
    services = stack.get("services", {})
    wired_path = sdir / "wired.env"
    existing_wired = _parse_env_file(wired_path)

    resolved_user = (
        admin_user
        or stack.get("admin", {}).get("username")
        or existing_wired.get("POCKETSHIFT_ADMIN_USER")
        or "admin"
    ).strip() or "admin"

    resolved_password = (
        admin_password
        or existing_wired.get("POCKETSHIFT_ADMIN_PASSWORD")
        or secrets.token_urlsafe(16)
    )
    resolved_hash = (
        admin_password_hash
        or stack.get("admin", {}).get("password_hash")
        or existing_wired.get("POCKETSHIFT_ADMIN_PASSWORD_HASH")
        or auth.hash_password(resolved_password)
    )

    def _is_enabled(comp_id: str) -> bool:
        return bool(services.get(comp_id, {}).get("enabled", False))

    pg_enabled = _is_enabled("postgresql")
    redis_enabled = _is_enabled("redis")
    aws_enabled = _is_enabled("localstack")
    azure_enabled = _is_enabled("azurite")
    ollama_enabled = _is_enabled("ollama")
    mlflow_enabled = _is_enabled("mlflow")
    incident_enabled = _is_enabled("incident-lab")

    pg_user = resolved_user
    pg_pass = resolved_password
    pg_db = "pocketshift"

    wired_env: dict[str, str] = {
        "POCKETSHIFT_ADMIN_USER": resolved_user,
        "POCKETSHIFT_ADMIN_PASSWORD": resolved_password,
        "POCKETSHIFT_ADMIN_PASSWORD_HASH": resolved_hash,
        "GF_SECURITY_ADMIN_USER": resolved_user,
        "GF_SECURITY_ADMIN_PASSWORD": resolved_password,
        "POSTGRES_USER": pg_user,
        "POSTGRES_PASSWORD": pg_pass,
        "POSTGRES_DB": pg_db,
    }

    if pg_enabled:
        wired_env["DATABASE_URL"] = f"postgresql://{pg_user}:{pg_pass}@postgres:5432/{pg_db}"
    if redis_enabled:
        wired_env["REDIS_URL"] = "redis://redis:6379/0"
    if aws_enabled:
        wired_env["AWS_ENDPOINT_URL"] = "http://aws-mock:4566"
        wired_env["AWS_ACCESS_KEY_ID"] = "test"
        wired_env["AWS_SECRET_ACCESS_KEY"] = "test"
        wired_env["AWS_DEFAULT_REGION"] = "us-east-1"
    if azure_enabled:
        wired_env["AZURE_BLOB_ENDPOINT"] = "http://azure-mock:10000"
        wired_env["AZURE_STORAGE_CONNECTION_STRING"] = (
            f"DefaultEndpointsProtocol=http;"
            f"AccountName={_AZURITE_ACCOUNT};"
            f"AccountKey={_AZURITE_PUBLIC_KEY};"
            f"BlobEndpoint=http://azure-mock:10000/{_AZURITE_ACCOUNT};"
            f"QueueEndpoint=http://azure-mock:10001/{_AZURITE_ACCOUNT};"
            f"TableEndpoint=http://azure-mock:10002/{_AZURITE_ACCOUNT};"
        )
    if ollama_enabled:
        wired_env["OLLAMA_URL"] = "http://ollama-ai:11434"
        wired_env["OLLAMA_MODEL"] = os.environ.get("OLLAMA_MODEL", "llama3.2:1b")
    if mlflow_enabled:
        wired_env["MLFLOW_TRACKING_URI"] = "http://mlflow:5000"
        if pg_enabled:
            wired_env["MLFLOW_BACKEND_STORE_URI"] = f"postgresql://{pg_user}:{pg_pass}@postgres:5432/{pg_db}"
        else:
            wired_env["MLFLOW_BACKEND_STORE_URI"] = "sqlite:////mlflow/mlflow.db"
        if aws_enabled:
            wired_env["AWS_ENDPOINT_URL"] = "http://aws-mock:4566"
            wired_env["MLFLOW_DEFAULT_ARTIFACT_ROOT"] = "s3://mlflow-artifacts/"
        else:
            wired_env["MLFLOW_DEFAULT_ARTIFACT_ROOT"] = "/mlflow/artifacts"

    _write_env_file(wired_path, wired_env, mode=0o600)

    # Build integrations.json topology & masked status
    links: list[dict[str, Any]] = [
        {"from": "prometheus", "to": "control-plane", "protocol": "http", "status": "wired", "description": "Scrapes /metrics every 15s"},
        {"from": "grafana", "to": "prometheus", "protocol": "http", "status": "wired", "description": "PromQL dashboard datasource"},
        {"from": "control-plane", "to": "sqlite", "protocol": "file", "status": "wired", "description": "Primary control-plane & RBAC persistence"},
    ]
    if pg_enabled and mlflow_enabled:
        links.append({
            "from": "mlflow",
            "to": "postgresql",
            "protocol": "postgresql",
            "status": "wired",
            "description": "MLflow backend metadata store over pocketshift_net",
        })
    if aws_enabled and mlflow_enabled:
        links.append({
            "from": "mlflow",
            "to": "localstack-s3",
            "protocol": "s3",
            "status": "wired",
            "description": "MLflow artifact store via LocalStack S3 (http://aws-mock:4566)",
        })
    if ollama_enabled:
        links.append({
            "from": "control-plane",
            "to": "ollama",
            "protocol": "http",
            "status": "wired",
            "description": "Local LLM RCA & assistant inference (http://ollama-ai:11434)",
        })
    if mlflow_enabled:
        links.append({
            "from": "control-plane",
            "to": "mlflow",
            "protocol": "http",
            "status": "wired",
            "description": "Experiment & benchmark registry (http://mlflow:5000)",
        })
    if pg_enabled:
        links.append({
            "from": "workloads",
            "to": "postgresql",
            "protocol": "postgresql",
            "status": "wired",
            "description": "Auto-injected DATABASE_URL for scaffolded services",
        })
    if redis_enabled:
        links.append({
            "from": "workloads",
            "to": "redis",
            "protocol": "redis",
            "status": "wired",
            "description": "Auto-injected REDIS_URL for scaffolded services",
        })
    if aws_enabled:
        links.append({
            "from": "workloads",
            "to": "localstack",
            "protocol": "http",
            "status": "wired",
            "description": "Auto-injected AWS_ENDPOINT_URL for scaffolded services",
        })
    if azure_enabled:
        links.append({
            "from": "workloads",
            "to": "azurite",
            "protocol": "http",
            "status": "wired",
            "description": "Auto-injected AZURE_STORAGE_CONNECTION_STRING for scaffolded services",
        })
    if incident_enabled:
        links.append({
            "from": "incident-lab",
            "to": "control-plane",
            "protocol": "state",
            "status": "wired",
            "description": "Chaos/RCA simulation mode synced via /state/incident-mode",
        })

    masked_env: list[dict[str, Any]] = []
    secret_keys = {"POCKETSHIFT_ADMIN_PASSWORD", "POCKETSHIFT_ADMIN_PASSWORD_HASH", "GF_SECURITY_ADMIN_PASSWORD", "POSTGRES_PASSWORD"}
    for key, val in wired_env.items():
        if key in secret_keys:
            display_val = "********"
        elif key == "AZURE_STORAGE_CONNECTION_STRING":
            display_val = "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=****;BlobEndpoint=http://azure-mock:10000/devstoreaccount1"
        else:
            display_val = _mask_url_secret(val)
        masked_env.append({"name": key, "value_masked": display_val, "configured": bool(val)})

    service_entries: list[dict[str, Any]] = []
    for comp in STACK_COMPONENTS:
        scfg = services.get(comp["id"], {})
        tag = str(scfg.get("version") or comp["default_tag"])
        enabled = bool(scfg.get("enabled", False))
        host_port = int(os.environ.get(comp["port_env"], comp["default_port"])) if comp["port_env"] else 0
        service_entries.append({
            "id": comp["id"],
            "profile": comp["profile"],
            "display_name": comp["display_name"],
            "enabled": enabled,
            "version": tag,
            "image": f"{comp['image_repo']}:{tag}",
            "host_port": host_port,
            "url": get_service_url(comp["profile"], host_port),
            "internal_endpoint": f"{comp['internal_host']}:{comp['internal_port']}" if comp["internal_port"] else "state-volume",
            "host_endpoint": f"localhost:{host_port}" if host_port else "local-only",
        })

    integrations_payload = {
        "schema": "pocketshift.integrations/v1",
        "generated_at": _utcnow_iso(),
        "admin_user": resolved_user,
        "wired_env_file": ".pocketshift/wired.env",
        "services": service_entries,
        "links": links,
        "env_vars": masked_env,
    }
    integrations_path = sdir / "integrations.json"
    integrations_path.write_text(json.dumps(integrations_payload, indent=2), encoding="utf-8")
    return integrations_payload


def _probe_tcp(host: str, port: int, timeout: float = 0.12) -> bool:
    if not host or port <= 0:
        return False
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def get_service_url(profile: str, host_port: int) -> str | None:
    """Return host-accessible URL/URI for a backing service."""
    if not host_port or host_port <= 0:
        return None
    if profile == "postgres":
        return f"postgresql://localhost:{host_port}/pocketshift"
    if profile == "redis":
        return f"redis://localhost:{host_port}/0"
    return f"http://localhost:{host_port}"


def resolve_component(name_or_profile: str) -> dict[str, Any] | None:
    """Resolve either stack id (e.g. 'postgresql') or compose profile (e.g. 'postgres')."""
    key = (name_or_profile or "").strip().lower()
    return _BY_ID.get(key) or _BY_PROFILE.get(key)


def _parse_mem_limit_bytes(ram_limit: str) -> int:
    raw = (ram_limit or "256m").strip().lower()
    if raw.endswith("g"):
        return int(float(raw[:-1]) * 1024 * 1024 * 1024)
    if raw.endswith("m"):
        return int(float(raw[:-1]) * 1024 * 1024)
    return 256 * 1024 * 1024


def get_integrations_graph(state_dir: Path | None = None) -> dict[str, Any]:
    """Return live auto-wiring graph enriched with live Docker container state, RAM, and reachability."""
    sdir = state_dir or db.get_state_dir()
    integrations_path = sdir / "integrations.json"
    if integrations_path.exists():
        try:
            payload = json.loads(integrations_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            payload = apply_wiring(sdir)
    else:
        payload = apply_wiring(sdir)

    live_by_service: dict[str, dict[str, Any]] = {}
    stats_fn = None
    try:
        import docker_engine
        if docker_engine.is_available():
            stats_fn = docker_engine.get_container_stats
            for ctr in docker_engine.list_containers(all=True):
                svc_key = str((ctr.get("labels") or {}).get("com.docker.compose.service") or "").lower()
                if svc_key:
                    live_by_service[svc_key] = ctr
    except Exception:
        pass

    for svc in payload.get("services", []):
        comp = _BY_ID.get(svc.get("id", ""))
        if not comp:
            svc["reachable"] = False
            svc["container_status"] = "not_created"
            svc["ram_mb"] = 0.0
            continue
        port_val = int(os.environ.get(comp["port_env"], comp["default_port"])) if comp["port_env"] else 0
        svc["host_port"] = port_val
        svc["url"] = get_service_url(comp["profile"], port_val)
        ctr = live_by_service.get(comp["profile"])
        if ctr is not None:
            cstate = str(ctr.get("state", "")).lower()
            is_running = cstate == "running"
            svc["container_status"] = "running" if is_running else "stopped"
            svc["container_name"] = ctr.get("name")
            if ctr.get("host_port"):
                svc["host_port"] = int(ctr["host_port"])
                svc["url"] = get_service_url(comp["profile"], svc["host_port"])
            if is_running and stats_fn is not None:
                st = stats_fn(ctr["name"])
                svc["ram_mb"] = st.get("memory_mb", 0.0)
                svc["cpu_percent"] = st.get("cpu_percent", 0.0)
            else:
                svc["ram_mb"] = 0.0
                svc["cpu_percent"] = 0.0
            svc["reachable"] = is_running
        else:
            if comp["id"] == "incident-lab":
                tcp_up = (sdir / "incident-mode").exists()
            else:
                tcp_up = _probe_tcp(comp["internal_host"], comp["internal_port"]) or _probe_tcp("127.0.0.1", port_val)
            svc["container_status"] = "running" if tcp_up else "not_created"
            svc["ram_mb"] = 0.0
            svc["cpu_percent"] = 0.0
            svc["reachable"] = tcp_up
    return payload


def get_wired_env_for_scaffold(state_dir: Path | None = None) -> dict[str, str]:
    """Return non-secret integration URLs/env vars for scaffolded starter apps."""
    sdir = state_dir or db.get_state_dir()
    wired = _parse_env_file(sdir / "wired.env")
    keys = [
        "DATABASE_URL",
        "REDIS_URL",
        "AWS_ENDPOINT_URL",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_DEFAULT_REGION",
        "AZURE_BLOB_ENDPOINT",
        "AZURE_STORAGE_CONNECTION_STRING",
        "OLLAMA_URL",
        "OLLAMA_MODEL",
        "MLFLOW_TRACKING_URI",
    ]
    return {k: wired[k] for k in keys if wired.get(k)}


def set_service_enabled(name_or_profile: str, enabled: bool, state_dir: Path | None = None) -> dict[str, Any]:
    """Enable or disable a catalog component in stack.json and refresh wiring."""
    sdir = state_dir or db.get_state_dir()
    comp = resolve_component(name_or_profile)
    if not comp:
        raise ValueError(f"Unknown service '{name_or_profile}'.")
    stack = load_stack_config(sdir)
    stack.setdefault("services", {}).setdefault(comp["id"], {})
    stack["services"][comp["id"]].update({
        "enabled": bool(enabled),
        "profile": comp["profile"],
        "version": stack["services"][comp["id"]].get("version") or comp["default_tag"],
        "tag_env": comp["tag_env"],
    })
    tag = stack["services"][comp["id"]]["version"]
    stack["services"][comp["id"]]["image"] = f"{comp['image_repo']}:{tag}"
    (sdir / "stack.json").write_text(json.dumps(stack, indent=2), encoding="utf-8")
    _sync_runtime_env_tags(sdir, stack["services"])
    return apply_wiring(sdir)


def _catalog_container_spec(comp: dict[str, Any], image: str, host_port: int, wired: dict[str, str]) -> dict[str, Any]:
    """Build Docker container creation arguments matching docker-compose.yml for a catalog service."""
    profile = comp["profile"]
    spec: dict[str, Any] = {
        "name": f"pocketshift-{profile}-1",
        "image": image,
        "ports": {comp["internal_port"]: host_port} if comp["internal_port"] > 0 and host_port > 0 else {},
        "env": {},
        "volumes": [],
        "cmd": None,
        "user": None,
        "mem_limit_bytes": _parse_mem_limit_bytes(comp["ram_limit"]),
        "aliases": [profile, comp["internal_host"]],
    }
    if profile == "postgres":
        spec["env"] = {
            "POSTGRES_USER": wired.get("POSTGRES_USER", "pocketshift"),
            "POSTGRES_PASSWORD": wired.get("POSTGRES_PASSWORD", "pocketshift_local"),
            "POSTGRES_DB": wired.get("POSTGRES_DB", "pocketshift"),
        }
        spec["volumes"] = ["pocketshift_postgres_data:/var/lib/postgresql/data"]
    elif profile == "redis":
        spec["cmd"] = ["redis-server", "--appendonly", "yes"]
        spec["volumes"] = ["pocketshift_redis_data:/data"]
    elif profile == "aws-mock":
        spec["env"] = {"SERVICES": "s3,sqs,sns,iam,sts", "AWS_DEFAULT_REGION": "us-east-1"}
    elif profile == "azure-mock":
        az_q = int(os.environ.get("POCKETSHIFT_AZURE_QUEUE_PORT", "10001"))
        az_t = int(os.environ.get("POCKETSHIFT_AZURE_TABLE_PORT", "10002"))
        spec["ports"] = {10000: host_port, 10001: az_q, 10002: az_t}
        spec["cmd"] = ["azurite", "--blobHost", "0.0.0.0", "--queueHost", "0.0.0.0", "--tableHost", "0.0.0.0"]
    elif profile == "ollama-ai":
        spec["volumes"] = ["pocketshift_ollama_data:/root/.ollama"]
    elif profile == "mlflow":
        spec["env"] = {
            "MLFLOW_BACKEND_STORE_URI": wired.get("MLFLOW_BACKEND_STORE_URI", "sqlite:////mlflow/mlflow.db"),
            "MLFLOW_DEFAULT_ARTIFACT_ROOT": wired.get("MLFLOW_DEFAULT_ARTIFACT_ROOT", "/mlflow/artifacts"),
            "AWS_ENDPOINT_URL": wired.get("AWS_ENDPOINT_URL", ""),
            "AWS_ACCESS_KEY_ID": wired.get("AWS_ACCESS_KEY_ID", "test"),
            "AWS_SECRET_ACCESS_KEY": wired.get("AWS_SECRET_ACCESS_KEY", "test"),
            "AWS_DEFAULT_REGION": wired.get("AWS_DEFAULT_REGION", "us-east-1"),
        }
        spec["volumes"] = ["pocketshift_mlflow_data:/mlflow"]
        spec["cmd"] = [
            "mlflow", "server", "--host", "0.0.0.0", "--port", "5000",
            "--backend-store-uri", spec["env"]["MLFLOW_BACKEND_STORE_URI"],
            "--default-artifact-root", spec["env"]["MLFLOW_DEFAULT_ARTIFACT_ROOT"],
        ]
    elif profile == "incident-lab":
        spec["user"] = "1000:1000"
        spec["cmd"] = [
            "/bin/sh", "-c",
            'echo "[incident-lab] Ready."; while true; do mode="healthy"; '
            '[ -f /state/incident-mode ] && mode=$(cat /state/incident-mode 2>/dev/null || echo "healthy"); '
            'case "$mode" in crashloop) echo "[incident-lab] ERROR: simulated CrashLoopBackOff" >&2; exit 1 ;; '
            '*) echo "[incident-lab] heartbeat OK (mode=$mode)"; sleep 15 ;; esac; done',
        ]
    return spec


def install_service(name_or_profile: str, state_dir: Path | None = None) -> dict[str, Any]:
    """Start a real backing service container on pocketshift_net and dynamically recompute wiring."""
    sdir = state_dir or db.get_state_dir()
    comp = resolve_component(name_or_profile)
    if not comp:
        raise ValueError(f"Unknown service '{name_or_profile}'.")

    edition = os.environ.get("POCKETSHIFT_EDITION", "pro").lower()
    if comp["tier"] == "pro" and edition == "community":
        raise PermissionError(f"Service '{comp['profile']}' requires PocketShift Pro edition.")

    integrations = set_service_enabled(comp["id"], True, state_dir=sdir)
    stack = load_stack_config(sdir)
    scfg = stack.get("services", {}).get(comp["id"], {})
    tag = os.environ.get(comp["tag_env"], "").strip() or str(scfg.get("version") or comp["default_tag"])
    image = f"{comp['image_repo']}:{tag}"
    host_port = int(os.environ.get(comp["port_env"], comp["default_port"])) if comp["port_env"] else 0

    import docker_engine

    if not docker_engine.is_available():
        raise docker_engine.DockerEngineError(
            "Docker daemon is not reachable; updated stack wiring in .pocketshift/wired.env only.",
            status_code=503,
        )

    existing = None
    for ctr in docker_engine.list_containers(all=True):
        labels = ctr.get("labels") or {}
        if labels.get("com.docker.compose.service") == comp["profile"] or ctr.get("name") == f"pocketshift-{comp['profile']}-1":
            existing = ctr
            break

    container_name = f"pocketshift-{comp['profile']}-1"
    if existing is not None:
        container_name = existing["name"]
        if existing.get("state") != "running":
            docker_engine.start_container(container_name)
    else:
        wired = _parse_env_file(sdir / "wired.env")
        spec = _catalog_container_spec(comp, image, host_port, wired)
        for vol_bind in spec["volumes"]:
            vol_name = vol_bind.split(":", 1)[0]
            if vol_name and not vol_name.startswith("/"):
                docker_engine.ensure_volume(vol_name)
        docker_engine.pull_image(image)
        net_name = docker_engine.ensure_network()
        docker_engine.create_and_start_container(
            name=spec["name"],
            image=spec["image"],
            network=net_name,
            ports=spec["ports"],
            env=spec["env"],
            labels={
                "com.docker.compose.project": "pocketshift",
                "com.docker.compose.service": comp["profile"],
                "pocketshift.managed": "true",
            },
            volumes=spec["volumes"],
            cmd=spec["cmd"],
            user=spec["user"],
            mem_limit_bytes=spec["mem_limit_bytes"],
            restart_policy="unless-stopped",
            aliases=spec["aliases"],
        )

    url = get_service_url(comp["profile"], host_port)
    wired_keys = [ev["name"] for ev in integrations.get("env_vars", []) if ev.get("configured")]
    db.record_event(
        category="catalog",
        level="info",
        title=f"Installed & started backing service '{comp['profile']}'",
        details=f"container={container_name}, image={image}, port={host_port}",
    )
    return {
        "service": comp["profile"],
        "action": "install",
        "status": "running",
        "container_name": container_name,
        "host_port": host_port or None,
        "url": url,
        "wired_env_keys": wired_keys,
    }


def remove_service(name_or_profile: str, state_dir: Path | None = None) -> dict[str, Any]:
    """Stop & remove a real backing service container (preserving volumes) and recompute wiring."""
    sdir = state_dir or db.get_state_dir()
    comp = resolve_component(name_or_profile)
    if not comp:
        raise ValueError(f"Unknown service '{name_or_profile}'.")

    import docker_engine

    removed_name: str | None = None
    if docker_engine.is_available():
        for ctr in docker_engine.list_containers(all=True):
            labels = ctr.get("labels") or {}
            if labels.get("com.docker.compose.service") == comp["profile"] or ctr.get("name") == f"pocketshift-{comp['profile']}-1":
                docker_engine.remove_container(ctr["name"], force=True)
                removed_name = ctr["name"]

    integrations = set_service_enabled(comp["id"], False, state_dir=sdir)
    wired_keys = [ev["name"] for ev in integrations.get("env_vars", []) if ev.get("configured")]
    db.record_event(
        category="catalog",
        level="info",
        title=f"Stopped & removed backing service '{comp['profile']}'",
        details=f"container={removed_name or comp['profile']}, volumes_preserved=true",
    )
    return {
        "service": comp["profile"],
        "action": "remove",
        "status": "not_created",
        "container_name": removed_name,
        "host_port": None,
        "url": None,
        "wired_env_keys": wired_keys,
    }


def _sync_sqlite_admin_if_initialized(username: str, pw_hash: str) -> None:
    """If SQLite users table already exists, keep the cluster-admin credential synchronized."""
    db_path = db.get_db_path()
    if not db_path.exists():
        return
    try:
        db.init_db()
        with db.get_connection() as conn:
            row = conn.execute(
                "SELECT id FROM users WHERE role = 'cluster-admin' ORDER BY id ASC LIMIT 1"
            ).fetchone()
            if row is not None:
                conn.execute(
                    "UPDATE users SET username = ?, password_hash = ?, active = 1 WHERE id = ?",
                    (username, pw_hash, int(row["id"])),
                )
            else:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, created_at, active) VALUES (?, ?, 'cluster-admin', ?, 1)",
                    (username, pw_hash, _utcnow_iso()),
                )
            conn.commit()
    except Exception:
        pass


def run_init(
    *,
    defaults: bool = False,
    enable_services: list[str] | None = None,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    """Run interactive wizard (TTY) or unattended defaults setup."""
    sdir = state_dir or db.get_state_dir()
    sdir.mkdir(parents=True, exist_ok=True)
    interactive = (not defaults) and sys.stdin.isatty() and sys.stdout.isatty()

    existing_wired = _parse_env_file(sdir / "wired.env")
    existing_stack = load_stack_config(sdir)
    enable_set = {s.strip().lower() for s in (enable_services or []) if s.strip()}

    if interactive:
        print("\n=== PocketShift Stack & Security Installer ===")
        print("Configure your local cluster-admin credentials and pinned service versions.\n")
        raw_user = input("1) Global cluster-admin username [admin]: ").strip()
        admin_user = raw_user or "admin"
        raw_pass = getpass.getpass("   Global cluster-admin password (leave blank to auto-generate): ").strip()
        password_generated = False
        if not raw_pass:
            admin_password = secrets.token_urlsafe(16)
            password_generated = True
        else:
            admin_password = raw_pass
    else:
        admin_user = existing_stack.get("admin", {}).get("username") or "admin"
        if existing_wired.get("POCKETSHIFT_ADMIN_PASSWORD"):
            admin_password = existing_wired["POCKETSHIFT_ADMIN_PASSWORD"]
            password_generated = False
        else:
            admin_password = secrets.token_urlsafe(16)
            password_generated = True

    pw_hash = auth.hash_password(admin_password)

    services: dict[str, Any] = {}
    if interactive:
        print("\n2) Service Catalog & Version Selection (selected services start automatically on 'up'):")
        for comp in STACK_COMPONENTS:
            versions = comp["versions"]
            default_tag = comp["default_tag"]
            ans = input(f"   Enable {comp['display_name']} ({comp['ram_limit']}, {comp['description']})? [y/N]: ").strip().lower()
            enabled = ans in {"y", "yes"}
            if len(versions) > 1:
                choices_str = ", ".join(
                    f"[{idx + 1}] {ver}{' (default)' if ver == default_tag else ''}"
                    for idx, ver in enumerate(versions)
                )
                ver_in = input(f"     Version for {comp['id']} ({choices_str}): ").strip()
                if not ver_in:
                    chosen_ver = default_tag
                elif ver_in.isdigit() and 1 <= int(ver_in) <= len(versions):
                    chosen_ver = versions[int(ver_in) - 1]
                elif ver_in in versions:
                    chosen_ver = ver_in
                else:
                    print(f"     Unknown version '{ver_in}', using default '{default_tag}'.")
                    chosen_ver = default_tag
            else:
                chosen_ver = default_tag
            services[comp["id"]] = {
                "enabled": enabled,
                "profile": comp["profile"],
                "version": chosen_ver,
                "image": f"{comp['image_repo']}:{chosen_ver}",
                "tag_env": comp["tag_env"],
            }
    else:
        for comp in STACK_COMPONENTS:
            enabled = comp["id"] in enable_set or comp["profile"] in enable_set
            chosen_ver = comp["default_tag"]
            services[comp["id"]] = {
                "enabled": enabled,
                "profile": comp["profile"],
                "version": chosen_ver,
                "image": f"{comp['image_repo']}:{chosen_ver}",
                "tag_env": comp["tag_env"],
            }

    stack_payload = {
        "schema": "pocketshift.stack/v1",
        "initialized_at": _utcnow_iso(),
        "admin": {
            "username": admin_user,
            "password_hash": pw_hash,
            "role": "cluster-admin",
        },
        "services": services,
    }
    (sdir / "stack.json").write_text(json.dumps(stack_payload, indent=2), encoding="utf-8")
    _sync_runtime_env_tags(sdir, services)
    integrations = apply_wiring(
        sdir,
        admin_user=admin_user,
        admin_password=admin_password,
        admin_password_hash=pw_hash,
    )
    _sync_sqlite_admin_if_initialized(admin_user, pw_hash)

    enabled_profiles = [v["profile"] for v in services.values() if v.get("enabled")]
    return {
        "interactive": interactive,
        "admin_user": admin_user,
        "password_generated": password_generated,
        "admin_password": admin_password if interactive and password_generated else "",
        "enabled_profiles": enabled_profiles,
        "stack_file": str(sdir / "stack.json"),
        "wired_env_file": str(sdir / "wired.env"),
        "integrations_file": str(sdir / "integrations.json"),
        "links_count": len(integrations.get("links", [])),
    }


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: stack_manager.py <init|wire|enable|disable|profiles> [args]", file=sys.stderr)
        return 1
    cmd = argv[1]
    if cmd == "init":
        defaults = "--defaults" in argv[2:]
        enable_services: list[str] = []
        for idx, arg in enumerate(argv[2:]):
            if arg == "--services" and idx + 3 < len(argv):
                enable_services = argv[idx + 3].split(",")
        res = run_init(defaults=defaults, enable_services=enable_services)
        print(json.dumps({k: v for k, v in res.items() if k != "admin_password"}, indent=2))
        if res.get("password_generated") and res.get("admin_password"):
            print(f"\n[PocketShift] Auto-generated cluster-admin password for '{res['admin_user']}': {res['admin_password']}")
            print("[PocketShift] Credentials stored in .pocketshift/wired.env (mode 0600).")
        return 0
    if cmd == "wire":
        integrations = apply_wiring()
        print(json.dumps({"links": len(integrations.get("links", [])), "wired_env": integrations.get("wired_env_file")}))
        return 0
    if cmd == "enable" and len(argv) >= 3:
        set_service_enabled(argv[2], True)
        return 0
    if cmd == "disable" and len(argv) >= 3:
        set_service_enabled(argv[2], False)
        return 0
    if cmd == "profiles":
        stack = load_stack_config()
        profiles = [
            svc["profile"]
            for svc in stack.get("services", {}).values()
            if isinstance(svc, dict) and svc.get("enabled") and svc.get("profile")
        ]
        print(" ".join(profiles))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
