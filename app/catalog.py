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
    """Return all catalog services annotated with edition lock, pinned tag, and live status."""
    active_edition = (edition or os.environ.get("POCKETSHIFT_EDITION", "pro")).lower()
    stack_cfg = stack_manager.load_stack_config()
    stack_services = stack_cfg.get("services", {})
    items: list[dict[str, Any]] = []
    running_count = 0

    for svc in CATALOG_SERVICES:
        locked = svc["tier"] == "pro" and active_edition == "community"
        if svc["id"] == "incident-lab":
            running = _probe_incident_lab()
        else:
            running = _probe_tcp(svc["internal_host"], svc["internal_port"])
        if running:
            running_count += 1

        stack_entry = stack_services.get(svc["stack_id"], {})
        pinned_tag = (
            os.environ.get(svc["tag_env"], "").strip()
            or str(stack_entry.get("version") or "").strip()
            or svc["default_tag"]
        )
        pinned_image = f"{svc['image_repo']}:{pinned_tag}"

        host_port = (
            int(os.environ.get(svc["host_port_env"], svc["default_host_port"]))
            if svc["host_port_env"]
            else 0
        )

        items.append(
            {
                **svc,
                "version": pinned_tag,
                "image": pinned_image,
                "enabled_in_stack": bool(stack_entry.get("enabled", False)),
                "host_port": host_port,
                "locked": locked,
                "status": "running" if running else "idle (0 MB RAM)",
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
