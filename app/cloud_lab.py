"""Cloud Emulation Workbench: LocalStack (AWS), Azurite (Azure), PostgreSQL & Redis."""

from __future__ import annotations

import json
import os
import socket
from typing import Any
import urllib.error
import urllib.request


# Azurite's well-known public local emulator account & key (non-secret, offline dev only)
_AZURITE_ACCOUNT = "devstoreaccount1"
_AZURITE_PUBLIC_DEV_KEY = (
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/"
    "K1SZFPTOtr/KBHBeksoGMGw=="
)


def _probe_tcp(host: str, port: int, timeout: float = 0.15) -> bool:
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


def _probe_localstack_http(host: str, port: int, timeout: float = 0.25) -> tuple[bool, dict[str, str]]:
    url = f"http://{host}:{port}/_localstack/health"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                payload = json.loads(resp.read().decode("utf-8"))
                services = payload.get("services", {})
                if isinstance(services, dict):
                    return True, {str(k): str(v) for k, v in services.items()}
                return True, {}
    except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError):
        pass
    return False, {}


def _probe_endpoint(internal_host: str, internal_port: int, host_port: int) -> tuple[bool, str]:
    if _probe_tcp(internal_host, internal_port):
        return True, "pocketshift_net"
    if _probe_tcp("127.0.0.1", host_port):
        return True, "localhost"
    return False, "unreachable"


def get_cloud_status() -> dict[str, Any]:
    """Probe local Cloud & Data catalog services and return ready-to-copy zero-cost recipes."""
    edition = os.environ.get("POCKETSHIFT_EDITION", "pro").lower()
    aws_port = int(os.environ.get("POCKETSHIFT_AWS_PORT", "4566"))
    az_blob_port = int(os.environ.get("POCKETSHIFT_AZURE_BLOB_PORT", "10000"))
    az_queue_port = int(os.environ.get("POCKETSHIFT_AZURE_QUEUE_PORT", "10001"))
    az_table_port = int(os.environ.get("POCKETSHIFT_AZURE_TABLE_PORT", "10002"))
    pg_port = int(os.environ.get("POCKETSHIFT_POSTGRES_PORT", "5432"))
    redis_port = int(os.environ.get("POCKETSHIFT_REDIS_PORT", "6379"))

    # 1. AWS LocalStack probe (pocketshift_net first, then host fallback)
    aws_running, aws_services = _probe_localstack_http("aws-mock", 4566)
    aws_via = "pocketshift_net" if aws_running else "unreachable"
    if not aws_running:
        aws_running, aws_services = _probe_localstack_http("127.0.0.1", aws_port)
        if aws_running:
            aws_via = "localhost"
        elif _probe_tcp("aws-mock", 4566):
            aws_running = True
            aws_via = "pocketshift_net"
        elif _probe_tcp("127.0.0.1", aws_port):
            aws_running = True
            aws_via = "localhost"

    # 2. Azure Azurite probe
    az_blob_up, az_via = _probe_endpoint("azure-mock", 10000, az_blob_port)
    az_queue_up, _ = _probe_endpoint("azure-mock", 10001, az_queue_port)
    az_table_up, _ = _probe_endpoint("azure-mock", 10002, az_table_port)
    az_running = az_blob_up or az_queue_up or az_table_up

    # 3. PostgreSQL & Redis probes
    pg_running, pg_via = _probe_endpoint("postgres", 5432, pg_port)
    redis_running, redis_via = _probe_endpoint("redis", 6379, redis_port)

    aws_endpoint_host = f"http://localhost:{aws_port}"
    aws_endpoint_net = "http://aws-mock:4566"

    az_conn_str = (
        f"DefaultEndpointsProtocol=http;"
        f"AccountName={_AZURITE_ACCOUNT};"
        f"AccountKey={_AZURITE_PUBLIC_DEV_KEY};"
        f"BlobEndpoint=http://127.0.0.1:{az_blob_port}/{_AZURITE_ACCOUNT};"
        f"QueueEndpoint=http://127.0.0.1:{az_queue_port}/{_AZURITE_ACCOUNT};"
        f"TableEndpoint=http://127.0.0.1:{az_table_port}/{_AZURITE_ACCOUNT};"
    )

    aws_terraform = f'''provider "aws" {{
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  s3_use_path_style           = true

  endpoints {{
    s3  = "{aws_endpoint_host}"
    sqs = "{aws_endpoint_host}"
    sns = "{aws_endpoint_host}"
    iam = "{aws_endpoint_host}"
    sts = "{aws_endpoint_host}"
  }}
}}'''

    azure_python_snippet = f'''from azure.storage.blob import BlobServiceClient

conn_str = "{az_conn_str}"
client = BlobServiceClient.from_connection_string(conn_str)
container = client.get_container_client("pocketshift-artifacts")
if not container.exists():
    container.create_container()
print("Azurite containers:", [c.name for c in client.list_containers()])'''

    pg_user = os.environ.get("POSTGRES_USER", "pocketshift")
    pg_db = os.environ.get("POSTGRES_DB", "pocketshift")

    data_services: list[dict[str, Any]] = []
    if pg_running:
        data_services.append(
            {
                "id": "postgres",
                "name": "PostgreSQL 16",
                "running": True,
                "reachable_via": pg_via,
                "host_connection_string": f"postgresql://{pg_user}:${{POSTGRES_PASSWORD:-pocketshift_local}}@localhost:{pg_port}/{pg_db}",
                "internal_connection_string": f"postgresql://{pg_user}:${{POSTGRES_PASSWORD:-pocketshift_local}}@postgres:5432/{pg_db}",
                "cli_example": f"psql postgresql://{pg_user}@localhost:{pg_port}/{pg_db} -c '\\dt'",
            }
        )
    else:
        data_services.append(
            {
                "id": "postgres",
                "name": "PostgreSQL 16",
                "running": False,
                "reachable_via": "unreachable",
                "install_cmd": "./pocketshift catalog install postgres",
                "host_connection_string": f"postgresql://{pg_user}:${{POSTGRES_PASSWORD:-pocketshift_local}}@localhost:{pg_port}/{pg_db}",
                "internal_connection_string": f"postgresql://{pg_user}:${{POSTGRES_PASSWORD:-pocketshift_local}}@postgres:5432/{pg_db}",
                "cli_example": "./pocketshift catalog install postgres",
            }
        )

    if redis_running:
        data_services.append(
            {
                "id": "redis",
                "name": "Redis 7",
                "running": True,
                "reachable_via": redis_via,
                "host_connection_string": f"redis://localhost:{redis_port}/0",
                "internal_connection_string": "redis://redis:6379/0",
                "cli_example": f"redis-cli -h localhost -p {redis_port} ping",
            }
        )
    else:
        data_services.append(
            {
                "id": "redis",
                "name": "Redis 7",
                "running": False,
                "reachable_via": "unreachable",
                "install_cmd": "./pocketshift catalog install redis",
                "host_connection_string": f"redis://localhost:{redis_port}/0",
                "internal_connection_string": "redis://redis:6379/0",
                "cli_example": "./pocketshift catalog install redis",
            }
        )

    return {
        "edition": edition,
        "zero_cloud_cost": True,
        "aws_mock": {
            "id": "aws-mock",
            "name": "AWS LocalStack",
            "running": aws_running,
            "locked": edition == "community",
            "reachable_via": aws_via,
            "host_endpoint": aws_endpoint_host,
            "internal_endpoint": aws_endpoint_net,
            "services": aws_services,
            "install_cmd": "./pocketshift catalog install aws-mock",
            "recipes": {
                "cli": [
                    f"AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test aws --endpoint-url={aws_endpoint_host} sts get-caller-identity",
                    f"AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test aws --endpoint-url={aws_endpoint_host} s3 mb s3://pocketshift-local",
                    f"AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test aws --endpoint-url={aws_endpoint_host} sqs create-queue --queue-name pocketshift-jobs",
                ],
                "terraform_provider": aws_terraform,
            },
        },
        "azure_mock": {
            "id": "azure-mock",
            "name": "Azure Azurite",
            "running": az_running,
            "locked": edition == "community",
            "reachable_via": az_via,
            "ports": {
                "blob": {"host_port": az_blob_port, "running": az_blob_up},
                "queue": {"host_port": az_queue_port, "running": az_queue_up},
                "table": {"host_port": az_table_port, "running": az_table_up},
            },
            "install_cmd": "./pocketshift catalog install azure-mock",
            "recipes": {
                "connection_string": az_conn_str,
                "cli": [
                    f'az storage container create --name pocketshift-artifacts --connection-string "{az_conn_str}"',
                    f'az storage queue create --name pocketshift-jobs --connection-string "{az_conn_str}"',
                ],
                "python_sdk": azure_python_snippet,
            },
        },
        "data_services": data_services,
    }
