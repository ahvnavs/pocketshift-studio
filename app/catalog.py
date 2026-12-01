"""Catalog metadata, edition gating, and lightweight service reachability."""

from __future__ import annotations

import os
import socket
from typing import Any


CATALOG_SERVICES: list[dict[str, Any]] = [
    {
        "id": "postgres",
        "name": "PostgreSQL 16",
        "category": "Database",
        "tier": "community",
        "ram_limit": "256m",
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
        "name": "Redis 7",
        "category": "Cache & Queue",
        "tier": "community",
        "ram_limit": "128m",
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
        "name": "AWS LocalStack Mock",
        "category": "Cloud Emulator",
        "tier": "pro",
        "ram_limit": "512m",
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
        "name": "Azure Azurite Mock",
        "category": "Cloud Emulator",
        "tier": "pro",
        "ram_limit": "256m",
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
        "name": "Ollama Local LLM",
        "category": "Local AI",
        "tier": "pro",
        "ram_limit": "2g",
        "image": "ollama/ollama:latest",
        "internal_host": "ollama-ai",
        "internal_port": 11434,
        "host_port_env": "POCKETSHIFT_OLLAMA_PORT",
        "default_host_port": 11434,
        "description": "Private local LLM runtime powering optional AI RCA explanations.",
        "install_cmd": "./pocketshift catalog install ollama-ai",
        "remove_cmd": "./pocketshift catalog remove ollama-ai",
    },
    {
        "id": "mlflow",
        "name": "MLflow Tracking",
        "category": "MLOps",
        "tier": "pro",
        "ram_limit": "512m",
        "image": "ghcr.io/mlflow/mlflow:v2.15.1",
        "internal_host": "mlflow",
        "internal_port": 5000,
        "host_port_env": "POCKETSHIFT_MLFLOW_PORT",
        "default_host_port": 5000,
        "description": "Local experiment tracking, metrics, and artifact registry.",
        "install_cmd": "./pocketshift catalog install mlflow",
        "remove_cmd": "./pocketshift catalog remove mlflow",
    },
    {
        "id": "incident-lab",
        "name": "Incident Lab",
        "category": "Chaos & RCA",
        "tier": "pro",
        "ram_limit": "64m",
        "image": "alpine:3.20",
        "internal_host": "incident-lab",
        "internal_port": 0,
        "host_port_env": "",
        "default_host_port": 0,
        "description": "Controllable simulated failure container for practicing live RCA.",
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
    """Return all catalog services annotated with edition lock and live status."""
    active_edition = (edition or os.environ.get("POCKETSHIFT_EDITION", "pro")).lower()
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

        host_port = (
            int(os.environ.get(svc["host_port_env"], svc["default_host_port"]))
            if svc["host_port_env"]
            else 0
        )

        items.append(
            {
                **svc,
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
