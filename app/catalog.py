"""Catalog metadata, edition gating, and lightweight service reachability."""

from __future__ import annotations

import os
import socket
from typing import Any

import stack_manager


CATALOG_SERVICES: list[dict[str, Any]] = [
    {
        "id": "postgres",
        "stack_id": "postgresql",
        "name": "PostgreSQL",
        "category": "Database",
        "tier": "community",
        "ram_limit": "256m",
        "image_repo": "postgres",
        "tag_env": "POSTGRES_IMAGE_TAG",
        "default_tag": "16-alpine",
        "image": "postgres:16-alpine",
        "internal_host": "postgres",
        "internal_port": 5432,
        "host_port_env": "POCKETSHIFT_POSTGRES_PORT",
        "default_host_port": 5432,
        "description": "Lightweight relational database with persistent named volume.",
        "install_cmd": "./pocketshift catalog install postgres",
        "remove_cmd": "./pocketshift catalog remove postgres",
    },
    {
        "id": "redis",
        "stack_id": "redis",
        "name": "Redis",
        "category": "Cache & Queue",
        "tier": "community",
        "ram_limit": "128m",
        "image_repo": "redis",
        "tag_env": "REDIS_IMAGE_TAG",
        "default_tag": "7-alpine",
        "image": "redis:7-alpine",
        "internal_host": "redis",
        "internal_port": 6379,
        "host_port_env": "POCKETSHIFT_REDIS_PORT",
        "default_host_port": 6379,
        "description": "In-memory cache, session store, and pub/sub broker.",
        "install_cmd": "./pocketshift catalog install redis",
        "remove_cmd": "./pocketshift catalog remove redis",
    },
    {
        "id": "aws-mock",
        "stack_id": "localstack",
        "name": "LocalStack (AWS Emulation)",
        "category": "Cloud Emulation",
        "tier": "pro",
        "ram_limit": "512m",
        "image_repo": "localstack/localstack",
        "tag_env": "LOCALSTACK_IMAGE_TAG",
        "default_tag": "3.7",
        "image": "localstack/localstack:3.7",
        "internal_host": "aws-mock",
        "internal_port": 4566,
        "host_port_env": "POCKETSHIFT_AWS_PORT",
        "default_host_port": 4566,
        "description": "Local S3, SQS, SNS, IAM, and STS endpoints with zero AWS bill.",
        "install_cmd": "./pocketshift catalog install aws-mock",
        "remove_cmd": "./pocketshift catalog remove aws-mock",
    },
    {
        "id": "azure-mock",
        "stack_id": "azurite",
        "name": "Azurite (Azure Emulation)",
        "category": "Cloud Emulation",
        "tier": "pro",
        "ram_limit": "256m",
        "image_repo": "mcr.microsoft.com/azure-storage/azurite",
        "tag_env": "AZURITE_IMAGE_TAG",
        "default_tag": "3.31.0",
        "image": "mcr.microsoft.com/azure-storage/azurite:3.31.0",
        "internal_host": "azure-mock",
        "internal_port": 10000,
        "host_port_env": "POCKETSHIFT_AZURE_BLOB_PORT",
        "default_host_port": 10000,
        "description": "Local Azure Blob, Queue, and Table storage emulator.",
        "install_cmd": "./pocketshift catalog install azure-mock",
        "remove_cmd": "./pocketshift catalog remove azure-mock",
    },
    {
        "id": "ollama-ai",
        "stack_id": "ollama",
        "name": "Ollama (Local LLM Runtime)",
        "category": "Local AI",
        "tier": "pro",
        "ram_limit": "2g",
        "image_repo": "ollama/ollama",
        "tag_env": "OLLAMA_IMAGE_TAG",
        "default_tag": "latest",
        "image": "ollama/ollama:latest",
        "internal_host": "ollama-ai",
        "internal_port": 11434,
        "host_port_env": "POCKETSHIFT_OLLAMA_PORT",
        "default_host_port": 11434,
        "description": "Private local LLM runtime powering optional AI RCA enrichment.",
        "install_cmd": "./pocketshift catalog install ollama-ai",
        "remove_cmd": "./pocketshift catalog remove ollama-ai",
    },
    {
        "id": "mlflow",
        "stack_id": "mlflow",
        "name": "MLflow Tracking & Registry",
        "category": "MLOps",
        "tier": "pro",
        "ram_limit": "512m",
        "image_repo": "ghcr.io/mlflow/mlflow",
        "tag_env": "MLFLOW_IMAGE_TAG",
        "default_tag": "v2.15.1",
        "image": "ghcr.io/mlflow/mlflow:v2.15.1",
        "internal_host": "mlflow",
        "internal_port": 5000,
        "host_port_env": "POCKETSHIFT_MLFLOW_PORT",
        "default_host_port": 5000,
        "description": "Local experiment tracking, metrics, and model/artifact registry.",
        "install_cmd": "./pocketshift catalog install mlflow",
        "remove_cmd": "./pocketshift catalog remove mlflow",
    },
    {
        "id": "incident-lab",
        "stack_id": "incident-lab",
        "name": "Incident Lab (Chaos & RCA)",
        "category": "Incident RCA & Runbooks",
        "tier": "pro",
        "ram_limit": "64m",
        "image_repo": "alpine",
        "tag_env": "INCIDENT_LAB_IMAGE_TAG",
        "default_tag": "3.20",
        "image": "alpine:3.20",
        "internal_host": "incident-lab",
        "internal_port": 0,
        "host_port_env": "",
        "default_host_port": 0,
        "description": "Controllable simulated failure workload for practicing live RCA.",
        "install_cmd": "./pocketshift catalog install incident-lab",
        "remove_cmd": "./pocketshift catalog remove incident-lab",
    },
]


def _probe_tcp(host: str, port: int, timeout: float = 0.12) -> bool:
    """Return True if a service TCP port responds inside pocketshift_net."""
    if port <= 0:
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


def _probe_incident_lab() -> bool:
    """Check whether incident-lab has written or uses the shared state mode file."""
    return os.path.exists("/state/incident-mode")


def get_catalog_status(edition: str | None = None) -> dict[str, Any]:
    """Return all catalog services annotated with live Docker container state, RAM, ports, and URL."""
    active_edition = (edition or os.environ.get("POCKETSHIFT_EDITION", "pro")).lower()
    stack_cfg = stack_manager.load_stack_config()
    stack_services = stack_cfg.get("services", {})
    items: list[dict[str, Any]] = []
    running_count = 0

    live_by_service: dict[str, dict[str, Any]] = {}
    docker_ok = False
    stats_fn = None
    try:
        import docker_engine
        docker_ok = docker_engine.is_available()
        if docker_ok:
            stats_fn = docker_engine.get_container_stats
            for ctr in docker_engine.list_containers(all=True):
                svc_key = str((ctr.get("labels") or {}).get("com.docker.compose.service") or "").lower()
                if svc_key:
                    live_by_service[svc_key] = ctr
    except Exception:
        docker_ok = False

    for svc in CATALOG_SERVICES:
        locked = svc["tier"] == "pro" and active_edition == "community"
        ctr = live_by_service.get(svc["id"])
        ram_mb = 0.0
        cpu_percent = 0.0

        host_port = (
            int(os.environ.get(svc["host_port_env"], svc["default_host_port"]))
            if svc["host_port_env"]
            else 0
        )

        if docker_ok:
            if ctr is None:
                container_status = "not_created"
                running = False
            elif str(ctr.get("state", "")).lower() == "running":
                container_status = "running"
                running = True
                if ctr.get("host_port"):
                    host_port = int(ctr["host_port"])
                if stats_fn is not None:
                    st = stats_fn(ctr["name"])
                    ram_mb = float(st.get("memory_mb", 0.0))
                    cpu_percent = float(st.get("cpu_percent", 0.0))
            else:
                container_status = "stopped"
                running = False
        else:
            if svc["id"] == "incident-lab":
                running = _probe_incident_lab()
            else:
                running = _probe_tcp(svc["internal_host"], svc["internal_port"])
            container_status = "running" if running else "not_created"

        if running:
            running_count += 1

        stack_entry = stack_services.get(svc["stack_id"], {})
        pinned_tag = (
            os.environ.get(svc["tag_env"], "").strip()
            or str(stack_entry.get("version") or "").strip()
            or svc["default_tag"]
        )
        pinned_image = f"{svc['image_repo']}:{pinned_tag}"
        service_url = stack_manager.get_service_url(svc["id"], host_port) if host_port else None

        if container_status == "running":
            status_label = f"running ({ram_mb:.1f} MB RAM)" if ram_mb > 0 else "running"
        elif container_status == "stopped":
            status_label = "stopped (0 MB RAM)"
        else:
            status_label = "not created (0 MB RAM)"

        items.append(
            {
                **svc,
                "version": pinned_tag,
                "image": pinned_image,
                "enabled_in_stack": bool(stack_entry.get("enabled", False)),
                "host_port": host_port,
                "url": service_url,
                "locked": locked,
                "container_status": container_status,
                "container_name": ctr.get("name") if ctr else None,
                "ram_mb": ram_mb,
                "cpu_percent": cpu_percent,
                "status": status_label,
                "running": running,
                "upgrade_cta": "Unlock Pro ($24)" if locked else None,
            }
        )

    return {
        "edition": active_edition,
        "total": len(items),
        "running_count": running_count,
        "services": items,
    }
