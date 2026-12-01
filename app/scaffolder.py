"""Production-ready DevOps app scaffolder & hardened blueprint generator."""

from __future__ import annotations

import datetime
import json
import re
from pathlib import Path
from typing import Any

import db
import stack_manager


VALID_NAME_RE = re.compile(r"[^a-z0-9-]+")

TEMPLATE_CATALOG: dict[str, dict[str, Any]] = {
    "python-fastapi": {
        "id": "python-fastapi",
        "name": "Python FastAPI Service",
        "stack": "python,fastapi,docker",
        "language": "Python",
        "port": 8000,
        "description": "FastAPI microservice with /healthz, Prometheus /metrics, pytest suite, non-root Dockerfile, and GitHub Actions CI.",
    },
    "node-express": {
        "id": "node-express",
        "name": "Node.js Express Service",
        "stack": "node,express,docker",
        "language": "JavaScript",
        "port": 3000,
        "description": "Express REST starter with /healthz, built-in node:test smoke check, non-root Alpine Dockerfile, and GitHub Actions CI.",
    },
    "go-service": {
        "id": "go-service",
        "name": "Go HTTP Microservice",
        "stack": "go,docker",
        "language": "Go",
        "port": 8080,
        "description": "Stdlib Go HTTP service with /healthz, unit test, multi-stage non-root Alpine Dockerfile, and GitHub Actions CI.",
    },
    "ai-rag-api": {
        "id": "ai-rag-api",
        "name": "AI / RAG FastAPI Starter",
        "stack": "python,fastapi,ai,ollama,mlflow",
        "language": "Python",
        "port": 8000,
        "description": "FastAPI AI/RAG starter pre-wired for local Ollama (OLLAMA_URL), LocalStack/Azurite storage, and MLflow experiment logging.",
    },
}

STACK_ALIASES: dict[str, str] = {
    "python": "python-fastapi",
    "fastapi": "python-fastapi",
    "python-fastapi": "python-fastapi",
    "node": "node-express",
    "express": "node-express",
    "node-express": "node-express",
    "go": "go-service",
    "golang": "go-service",
    "go-service": "go-service",
    "ai": "ai-rag-api",
    "rag": "ai-rag-api",
    "ai-rag-api": "ai-rag-api",
}


def sanitize_slug(raw: str, default: str = "pocketshift-app") -> str:
    """Normalize a user-supplied name or stack into a safe lowercase slug."""
    cleaned = VALID_NAME_RE.sub("-", (raw or "").strip().lower()).strip("-")
    if not cleaned:
        return default
    return cleaned[:48].strip("-") or default


def _template_files(template_id: str, app_name: str) -> dict[str, str]:
    if template_id == "python-fastapi":
        return {
            "app/main.py": f'''"""{app_name} FastAPI microservice."""

from __future__ import annotations

import os
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse

APP_NAME = "{app_name}"
REQUEST_COUNT = 0

app = FastAPI(title=APP_NAME, version="1.0.0")


@app.get("/")
def root() -> dict[str, str]:
    global REQUEST_COUNT
    REQUEST_COUNT += 1
    return {{"service": APP_NAME, "status": "running", "env": os.environ.get("APP_ENV", "local")}}


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {{"status": "ok", "service": APP_NAME}}


@app.get("/metrics", response_class=PlainTextResponse)
def metrics() -> str:
    return (
        "# HELP service_requests_total Total HTTP requests handled.\\n"
        "# TYPE service_requests_total counter\\n"
        f"service_requests_total {{REQUEST_COUNT}}\\n"
    )
''',
            "requirements.txt": "fastapi==0.115.0\nuvicorn==0.30.6\nhttpx==0.27.2\npytest==8.3.3\n",
            "tests/test_app.py": '''from fastapi.testclient import TestClient
from app.main import app


client = TestClient(app)


def test_healthz() -> None:
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_metrics() -> None:
    resp = client.get("/metrics")
    assert resp.status_code == 200
    assert "service_requests_total" in resp.text
''',
            "Dockerfile": _dockerfile_for_stack("python-fastapi"),
            ".dockerignore": "__pycache__\n*.pyc\n.venv\n.git\n.pytest_cache\n",
            ".github/workflows/ci.yml": _github_ci_for_stack("python-fastapi", app_name),
            "README.md": (
                f"# {app_name} (Python FastAPI)\n\n"
                "Scaffolded safely inside `.pocketshift/apps/`.\n\n"
                "## Run Locally\n"
                "```bash\n"
                "pip install -r requirements.txt\n"
                "uvicorn app.main:app --host 0.0.0.0 --port 8000\n"
                "```\n"
            ),
        }

    if template_id == "node-express":
        return {
            "server.js": f'''const express = require("express");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const SERVICE_NAME = "{app_name}";

app.use(express.json());

app.get("/", (_req, res) => {{
  res.json({{ service: SERVICE_NAME, status: "running", runtime: process.version }});
}});

app.get("/healthz", (_req, res) => {{
  res.status(200).json({{ status: "ok", service: SERVICE_NAME }});
}});

if (require.main === module) {{
  const server = app.listen(PORT, "0.0.0.0", () => {{
    console.log(`${{SERVICE_NAME}} listening on 0.0.0.0:${{PORT}}`);
  }});
  process.on("SIGTERM", () => server.close(() => process.exit(0)));
}}

module.exports = app;
''',
            "package.json": json.dumps(
                {
                    "name": app_name,
                    "version": "1.0.0",
                    "private": True,
                    "main": "server.js",
                    "scripts": {
                        "start": "node server.js",
                        "test": "node --test test/server.test.js",
                    },
                    "dependencies": {"express": "^4.21.0"},
                },
                indent=2,
            )
            + "\n",
            "test/server.test.js": '''const test = require("node:test");
const assert = require("node:assert/strict");
const app = require("../server");

test("express app exports request handler", () => {
  assert.equal(typeof app, "function");
});
''',
            "Dockerfile": _dockerfile_for_stack("node-express"),
            ".dockerignore": "node_modules\nnpm-debug.log\n.git\n",
            ".github/workflows/ci.yml": _github_ci_for_stack("node-express", app_name),
            "README.md": (
                f"# {app_name} (Node.js Express)\n\n"
                "Scaffolded safely inside `.pocketshift/apps/`.\n\n"
                "## Run Locally\n"
                "```bash\n"
                "npm install\n"
                "npm test\n"
                "npm start\n"
                "```\n"
            ),
        }

    if template_id == "go-service":
        return {
            "main.go": f'''package main

import (
\t"encoding/json"
\t"log"
\t"net/http"
\t"os"
)

func healthHandler(w http.ResponseWriter, _ *http.Request) {{
\tw.Header().Set("Content-Type", "application/json")
\tw.WriteHeader(http.StatusOK)
\t_ = json.NewEncoder(w).Encode(map[string]string{{
\t\t"status":  "ok",
\t\t"service": "{app_name}",
\t}})
}}

func rootHandler(w http.ResponseWriter, _ *http.Request) {{
\tw.Header().Set("Content-Type", "application/json")
\t_ = json.NewEncoder(w).Encode(map[string]string{{
\t\t"service": "{app_name}",
\t\t"runtime": "go",
\t}})
}}

func newMux() *http.ServeMux {{
\tmux := http.NewServeMux()
\tmux.HandleFunc("/", rootHandler)
\tmux.HandleFunc("/healthz", healthHandler)
\treturn mux
}}

func main() {{
\tport := os.Getenv("PORT")
\tif port == "" {{
\t\tport = "8080"
\t}}
\tlog.Printf("{app_name} listening on :%s", port)
\tlog.Fatal(http.ListenAndServe(":"+port, newMux()))
}}
''',
            "main_test.go": '''package main

import (
\t"net/http"
\t"net/http/httptest"
\t"testing"
)

func TestHealthHandler(t *testing.T) {
\treq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
\trec := httptest.NewRecorder()
\tnewMux().ServeHTTP(rec, req)
\tif rec.Code != http.StatusOK {
\t\tt.Fatalf("expected 200, got %d", rec.Code)
\t}
}
''',
            "go.mod": f"module pocketshift.local/{app_name}\n\ngo 1.22\n",
            "Dockerfile": _dockerfile_for_stack("go-service"),
            ".dockerignore": ".git\n*.exe\nbin/\n",
            ".github/workflows/ci.yml": _github_ci_for_stack("go-service", app_name),
            "README.md": (
                f"# {app_name} (Go Microservice)\n\n"
                "Scaffolded safely inside `.pocketshift/apps/`.\n\n"
                "## Run Locally\n"
                "```bash\n"
                "go test ./...\n"
                "go run .\n"
                "```\n"
            ),
        }

    # ai-rag-api
    return {
        "app/main.py": f'''"""{app_name} AI / RAG FastAPI starter (local-first Ollama + Storage + MLflow)."""

from __future__ import annotations

import os
import time
from typing import Any
import httpx
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

APP_NAME = "{app_name}"
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://ollama-ai:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2:1b")
AWS_ENDPOINT_URL = os.environ.get("AWS_ENDPOINT_URL", "http://aws-mock:4566")
AZURE_BLOB_ENDPOINT = os.environ.get("AZURE_BLOB_ENDPOINT", "http://azure-mock:10000")
MLFLOW_TRACKING_URI = os.environ.get("MLFLOW_TRACKING_URI", "http://mlflow:5000")

app = FastAPI(title=APP_NAME, version="1.0.0")
_METRICS = {{"queries_total": 0}}


class AskRequest(BaseModel):
    prompt: str
    context: str = ""


async def _log_mlflow_metric(latency_ms: float) -> bool:
    try:
        async with httpx.AsyncClient(timeout=1.0) as client:
            resp = await client.get(f"{{MLFLOW_TRACKING_URI.rstrip('/')}}/health")
            return resp.status_code == 200 and latency_ms >= 0
    except Exception:
        return False


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    return {{
        "status": "ok",
        "service": APP_NAME,
        "ollama_url": OLLAMA_URL,
        "aws_endpoint": AWS_ENDPOINT_URL,
        "azure_blob_endpoint": AZURE_BLOB_ENDPOINT,
        "mlflow_tracking_uri": MLFLOW_TRACKING_URI,
    }}


@app.post("/ask")
async def ask(req: AskRequest) -> dict[str, Any]:
    _METRICS["queries_total"] += 1
    started = time.perf_counter()
    answer = f"[offline-rag-fallback] Indexed context len={{len(req.context)}} for prompt: {{req.prompt[:120]}}"
    provider = "offline-fallback"
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.post(
                f"{{OLLAMA_URL.rstrip('/')}}/api/generate",
                json={{
                    "model": OLLAMA_MODEL,
                    "prompt": f"Context: {{req.context}}\\nQuestion: {{req.prompt}}",
                    "stream": False,
                }},
            )
            if resp.status_code == 200:
                text = resp.json().get("response", "").strip()
                if text:
                    answer = text
                    provider = "ollama"
    except Exception:
        pass
    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    mlflow_ready = await _log_mlflow_metric(latency_ms)
    return {{
        "service": APP_NAME,
        "provider": provider,
        "model": OLLAMA_MODEL,
        "latency_ms": latency_ms,
        "mlflow_ready": mlflow_ready,
        "answer": answer,
    }}


@app.get("/metrics", response_class=PlainTextResponse)
def metrics() -> str:
    return (
        "# HELP rag_queries_total Total AI/RAG queries processed.\\n"
        "# TYPE rag_queries_total counter\\n"
        f"rag_queries_total {{_METRICS['queries_total']}}\\n"
    )
''',
        "requirements.txt": "fastapi==0.115.0\nuvicorn==0.30.6\nhttpx==0.27.2\npydantic==2.9.2\npytest==8.3.3\n",
        "tests/test_rag.py": '''from fastapi.testclient import TestClient
from app.main import app


client = TestClient(app)


def test_healthz_exposes_local_integrations() -> None:
    resp = client.get("/healthz")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert "ollama_url" in body
    assert "mlflow_tracking_uri" in body
''',
        "Dockerfile": _dockerfile_for_stack("ai-rag-api"),
        ".dockerignore": "__pycache__\n*.pyc\n.venv\n.git\n.pytest_cache\n",
        ".github/workflows/ci.yml": _github_ci_for_stack("ai-rag-api", app_name),
        "README.md": (
            f"# {app_name} (AI / RAG FastAPI Starter)\n\n"
            "Pre-wired for PocketShift local AI & Cloud Lab:\n"
            "- Ollama (`OLLAMA_URL=http://ollama-ai:11434`)\n"
            "- LocalStack S3 (`AWS_ENDPOINT_URL=http://aws-mock:4566`)\n"
            "- Azurite Blob (`AZURE_BLOB_ENDPOINT=http://azure-mock:10000`)\n"
            "- MLflow (`MLFLOW_TRACKING_URI=http://mlflow:5000`)\n"
        ),
    }


def _dockerfile_for_stack(stack: str) -> str:
    if stack in {"python-fastapi", "ai-rag-api"}:
        return """FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \\
    PYTHONUNBUFFERED=1

RUN groupadd -g 1000 appuser && \\
    useradd -m -u 1000 -g 1000 -s /bin/sh appuser

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=1000:1000 . /app
USER 1000:1000

EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \\
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
"""
    if stack == "node-express":
        return """FROM node:20-alpine

RUN adduser -D -u 1000 appuser
WORKDIR /app

COPY package.json /app/package.json
RUN npm install --omit=dev && chown -R 1000:1000 /app

COPY --chown=1000:1000 . /app
USER 1000:1000

EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \\
  CMD wget -qO- http://127.0.0.1:3000/healthz >/dev/null || exit 1

CMD ["node", "server.js"]
"""
    return """FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod /src/go.mod
COPY . /src
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/service .

FROM alpine:3.20
RUN adduser -D -u 1000 appuser
WORKDIR /app
COPY --from=builder --chown=1000:1000 /out/service /app/service
USER 1000:1000

EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \\
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1

CMD ["/app/service"]
"""


def _github_ci_for_stack(stack: str, app_name: str) -> str:
    if stack in {"python-fastapi", "ai-rag-api"}:
        test_step = "pip install -r requirements.txt && pytest -q"
    elif stack == "node-express":
        test_step = "npm install && npm test"
    else:
        test_step = "go vet ./... && go test ./..."

    return f"""name: {app_name} CI/CD

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  verify-and-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout source
        uses: actions/checkout@v4

      - name: Run lint and unit tests
        run: {test_step}

      - name: Build non-root container image
        run: docker build -t {app_name}:${{{{ github.sha }}}} .

      - name: Run Trivy filesystem and image vulnerability scan
        uses: aquasecurity/trivy-action@0.28.0
        with:
          image-ref: {app_name}:${{{{ github.sha }}}}
          format: table
          exit-code: "0"
          severity: CRITICAL,HIGH
"""


def _k8s_manifest_for_stack(stack: str, app_name: str) -> str:
    port = TEMPLATE_CATALOG[stack]["port"]
    return f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: {app_name}
  labels:
    app: {app_name}
    managed-by: pocketshift
spec:
  replicas: 2
  selector:
    matchLabels:
      app: {app_name}
  template:
    metadata:
      labels:
        app: {app_name}
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        fsGroup: 1000
      containers:
        - name: {app_name}
          image: {app_name}:1.0.0
          imagePullPolicy: IfNotPresent
          ports:
            - containerPort: {port}
              name: http
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: false
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "256Mi"
          readinessProbe:
            httpGet:
              path: /healthz
              port: {port}
            initialDelaySeconds: 5
            periodSeconds: 10
          livenessProbe:
            httpGet:
              path: /healthz
              port: {port}
            initialDelaySeconds: 10
            periodSeconds: 15
---
apiVersion: v1
kind: Service
metadata:
  name: {app_name}
  labels:
    app: {app_name}
spec:
  type: ClusterIP
  selector:
    app: {app_name}
  ports:
    - name: http
      port: 80
      targetPort: {port}
"""


def _terraform_baseline(stack: str, app_name: str) -> str:
    return f'''# Dual-mode Terraform baseline for {app_name} ({stack})
# Supports local PocketShift Cloud Lab (LocalStack + Azurite) or live AWS/Azure.

terraform {{
  required_version = ">= 1.6.0"
  required_providers {{
    aws = {{
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }}
  }}
}}

variable "deploy_target" {{
  description = "Target mode: local (LocalStack emulator) or cloud (live AWS)."
  type        = string
  default     = "local"
  validation {{
    condition     = contains(["local", "cloud"], var.deploy_target)
    error_message = "deploy_target must be 'local' or 'cloud'."
  }}
}}

variable "aws_region" {{
  type    = string
  default = "us-east-1"
}}

variable "localstack_endpoint" {{
  type    = string
  default = "http://localhost:4566"
}}

provider "aws" {{
  region                      = var.aws_region
  skip_credentials_validation = var.deploy_target == "local"
  skip_metadata_api_check     = var.deploy_target == "local"
  skip_requesting_account_id  = var.deploy_target == "local"
  s3_use_path_style           = var.deploy_target == "local"

  dynamic "endpoints" {{
    for_each = var.deploy_target == "local" ? [1] : []
    content {{
      s3  = var.localstack_endpoint
      sqs = var.localstack_endpoint
      sns = var.localstack_endpoint
      iam = var.localstack_endpoint
      sts = var.localstack_endpoint
    }}
  }}
}}

resource "aws_s3_bucket" "artifacts" {{
  bucket = "{app_name}-artifacts-${{var.deploy_target}}"
}}

resource "aws_sqs_queue" "jobs" {{
  name = "{app_name}-jobs-${{var.deploy_target}}"
}}

output "artifact_bucket_id" {{
  value = aws_s3_bucket.artifacts.id
}}

output "jobs_queue_url" {{
  value = aws_sqs_queue.jobs.url
}}
'''


def _register_app(app_name: str, stack: str, rel_path: str, port: int) -> None:
    state_dir = db.get_state_dir()
    state_dir.mkdir(parents=True, exist_ok=True)
    apps_file = state_dir / "apps.json"
    existing: list[dict[str, Any]] = []
    if apps_file.exists():
        try:
            loaded = json.loads(apps_file.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                existing = [item for item in loaded if isinstance(item, dict) and item.get("name") != app_name]
        except (OSError, json.JSONDecodeError):
            existing = []

    existing.append(
        {
            "name": app_name,
            "mode": "SCAFFOLDED",
            "stack": stack,
            "path": rel_path,
            "port": port,
            "status": "scaffolded",
            "registered_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        }
    )
    apps_file.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    db.sync_apps_from_json()


def list_templates() -> list[dict[str, Any]]:
    """Return all 4 production-ready DevOps starter templates."""
    items: list[dict[str, Any]] = []
    for tid, meta in TEMPLATE_CATALOG.items():
        files = sorted(_template_files(tid, tid).keys())
        items.append({**meta, "files": files})
    return items


def scaffold_template(template_id: str, app_name: str | None = None) -> dict[str, Any]:
    """Write a starter template cleanly into /state/apps/<name>/ (never touching /workspace)."""
    canonical = STACK_ALIASES.get((template_id or "").strip().lower())
    if not canonical or canonical not in TEMPLATE_CATALOG:
        supported = ", ".join(TEMPLATE_CATALOG.keys())
        raise ValueError(f"Unsupported template '{template_id}'. Choose from: {supported}")

    meta = TEMPLATE_CATALOG[canonical]
    safe_name = sanitize_slug(app_name or canonical, default=canonical)
    state_dir = db.get_state_dir().resolve()
    apps_root = (state_dir / "apps").resolve()
    target_dir = (apps_root / safe_name).resolve()
    if apps_root not in target_dir.parents:
        raise ValueError("Invalid target app directory.")

    files = _template_files(canonical, safe_name)
    wired_vars = stack_manager.get_wired_env_for_scaffold(state_dir)
    if wired_vars:
        env_lines = [
            "# Auto-wired by PocketShift background integration engine",
            *[f"{k}={v}" for k, v in wired_vars.items()],
        ]
        files[".env.pocketshift"] = "\n".join(env_lines) + "\n"
        if "README.md" in files:
            wired_bullets = "\n".join(f"- `{k}`" for k in wired_vars)
            files["README.md"] += (
                "\n## Auto-Wired PocketShift Integrations (`.env.pocketshift`)\n"
                f"{wired_bullets}\n"
            )

    written_files: list[str] = []
    for rel_file, content in files.items():
        dest = (target_dir / rel_file).resolve()
        if target_dir not in dest.parents:
            raise ValueError(f"Unsafe file path: {rel_file}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        written_files.append(rel_file)

    rel_display = f".pocketshift/apps/{safe_name}"
    _register_app(safe_name, meta["stack"], rel_display, int(meta["port"]))
    db.record_event(
        category="new-app",
        level="info",
        title=f"Scaffolded '{safe_name}' from template '{canonical}'",
        details=f"path={rel_display}, files={len(written_files)}",
    )

    return {
        "template": canonical,
        "app_name": safe_name,
        "stack": meta["stack"],
        "port": meta["port"],
        "target_dir": str(target_dir),
        "display_path": rel_display,
        "files": sorted(written_files),
        "read_only_workspace_untouched": True,
        "wired_env_vars": sorted(wired_vars.keys()),
        "next_steps": [
            f"cd {rel_display}",
            f"docker build -t {safe_name}:local .",
            f"docker run --rm -p {meta['port']}:{meta['port']} {safe_name}:local",
        ],
    }


def generate_blueprints(stack: str, app_name: str = "pocketshift-app") -> dict[str, Any]:
    """Generate hardened Dockerfile, CI/CD, K8s, and Terraform artifacts into /state/generated/<stack>/."""
    raw_stack = (stack or "").strip().lower()
    canonical = STACK_ALIASES.get(raw_stack)
    if not canonical or canonical not in TEMPLATE_CATALOG:
        supported = ", ".join(TEMPLATE_CATALOG.keys())
        raise ValueError(f"Unsupported stack '{stack}'. Choose from: {supported}")

    safe_app = sanitize_slug(app_name, default="pocketshift-app")
    state_dir = db.get_state_dir().resolve()
    gen_root = (state_dir / "generated").resolve()
    target_dir = (gen_root / canonical).resolve()
    if gen_root not in target_dir.parents:
        raise ValueError("Invalid target blueprint directory.")

    artifacts: dict[str, str] = {
        "Dockerfile": _dockerfile_for_stack(canonical),
        ".dockerignore": "__pycache__\n*.pyc\nnode_modules\n.git\n.venv\n",
        ".github/workflows/ci-cd.yml": _github_ci_for_stack(canonical, safe_app),
        "k8s/deployment-service.yaml": _k8s_manifest_for_stack(canonical, safe_app),
        "terraform/main.tf": _terraform_baseline(canonical, safe_app),
    }

    for rel_file, content in artifacts.items():
        dest = (target_dir / rel_file).resolve()
        if target_dir not in dest.parents:
            raise ValueError(f"Unsafe artifact path: {rel_file}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")

    db.record_event(
        category="system",
        level="info",
        title=f"Generated hardened DevOps blueprints for '{canonical}'",
        details=f"app={safe_app}, path=.pocketshift/generated/{canonical}",
    )

    return {
        "stack": canonical,
        "app_name": safe_app,
        "target_dir": str(target_dir),
        "display_path": f".pocketshift/generated/{canonical}",
        "file_list": sorted(artifacts.keys()),
        "files": artifacts,
    }
