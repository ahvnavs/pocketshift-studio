# PocketShift v2.0 Service Catalog & Cloud Emulation Guide

All Service Catalog components run via on-demand Docker Compose profiles and consume **0 MB RAM** until enabled in `./pocketshift init` or installed via `./pocketshift catalog install`.

| Component | Profile | Tier | RAM Cap | Default Image | Local Endpoint(s) |
| --- | --- | --- | --- | --- | --- |
| `postgresql` | `postgres` | Community | 256m | `postgres:16-alpine` | `localhost:5432` (in-network `postgres:5432`) |
| `redis` | `redis` | Community | 128m | `redis:7-alpine` | `localhost:6379` (in-network `redis:6379`) |
| `localstack` | `aws-mock` | Pro | 512m | `localstack/localstack:3.7` | `http://localhost:4566` (`s3,sqs,sns,iam,sts`) |
| `azurite` | `azure-mock` | Pro | 256m | `mcr.microsoft.com/azure-storage/azurite:3.31.0` | Blob `10000`, Queue `10001`, Table `10002` |
| `ollama` | `ollama-ai` | Pro | 2g | `ollama/ollama:latest` | `http://localhost:11434` (in-network `http://ollama-ai:11434`) |
| `mlflow` | `mlflow` | Pro | 512m | `ghcr.io/mlflow/mlflow:v2.15.1` | `http://localhost:5000` |
| `incident-lab` | `incident-lab` | Pro | 64m | `alpine:3.20` | Controlled via `.pocketshift/incident-mode` |

## Background Auto-Integration Wiring (`.pocketshift/wired.env`)
When `./pocketshift init` or `./pocketshift up` runs, PocketShift automatically writes `.pocketshift/wired.env` (mode `0600`) and `.pocketshift/integrations.json`:
- **Global Credentials:** Propagates initialized `cluster-admin` credentials to Control Plane, Grafana (`GF_SECURITY_ADMIN_USER` / `GF_SECURITY_ADMIN_PASSWORD`), and PostgreSQL (`POSTGRES_USER` / `POSTGRES_PASSWORD`).
- **MLflow + PostgreSQL:** Automatically sets `MLFLOW_BACKEND_STORE_URI` to PostgreSQL over `pocketshift_net`.
- **MLflow + LocalStack:** Automatically sets `AWS_ENDPOINT_URL=http://aws-mock:4566` and `MLFLOW_DEFAULT_ARTIFACT_ROOT=s3://mlflow-artifacts/`.
- **Workloads & Scaffolds:** Exports `DATABASE_URL`, `REDIS_URL`, `AWS_ENDPOINT_URL`, `AZURE_STORAGE_CONNECTION_STRING`, `OLLAMA_URL`, and `MLFLOW_TRACKING_URI` into `.pocketshift/wired.env`, injects `.env.pocketshift` into scaffolded starter apps, and surfaces the live wiring graph at `GET /api/integrations`.

## Managing Service Catalog Components
```bash
# List status, pinned versions, and edition access
./pocketshift catalog list

# Start a Service Catalog component on demand and update auto-wiring
./pocketshift catalog install postgres

# Stop and remove container while preserving its persistent volume
./pocketshift catalog remove postgres
```

## Cloud Emulation (AWS / Azure) Recipes (`GET /api/cloud/status`)
- **LocalStack (AWS Emulation):** `http://localhost:4566` (or `http://aws-mock:4566` from containers). Provides copyable AWS CLI and Terraform `endpoints` configurations.
- **Azurite (Azure Emulation):** Blob (`10000`), Queue (`10001`), Table (`10002`) with ready-to-copy Azure CLI and Python `BlobServiceClient` snippets.
- **PostgreSQL & Redis:** Copyable host and in-network connection URIs.

## Observability (Metrics & Logs) & IAM / RBAC
- **Metrics:** `GET /api/observability/metrics?range=15m|1h|6h` queries live Prometheus (`http://prometheus:9090`) with SQLite time-series fallback.
- **Logs:** `GET /api/observability/logs?level=ALL|INFO|WARN|ERROR&component=&q=&limit=100` streams secret-redacted structured JSON logs from `/state/platform.log`.
- **IAM & RBAC Roles:** `cluster-admin` (full administration & user management), `developer` (workloads, scaffolds, blueprints, policy scans, diagnostics, MLOps), and `viewer` (read-only observability, topology, history, and exports).

## Local AI & MLOps Tracking & Benchmarks
When `ollama-ai` is installed, pull compact CPU-friendly models:
```bash
docker compose -p pocketshift exec ollama-ai ollama pull llama3.2:1b
docker compose -p pocketshift exec ollama-ai ollama pull qwen2.5:1.5b
docker compose -p pocketshift exec ollama-ai ollama pull phi3:mini
```
Even when `ollama-ai` and `mlflow` are idle (0 MB RAM), PocketShift's offline AI Assistant and SQLite MLOps Tracking & Benchmarks work out of the box.

## Using Incident Lab Safely
When `incident-lab` is installed, trigger safe simulated incidents for Incident RCA & Runbook drills:
```bash
echo "badroute" > .pocketshift/incident-mode
./pocketshift status
echo "healthy" > .pocketshift/incident-mode
```
