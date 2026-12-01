# PocketShift v2.0 Catalog & Cloud Lab Guide

All catalog services run via on-demand Docker Compose profiles and consume **0 MB RAM** until installed.

| Service | Tier | RAM Cap | Image | Local Endpoint(s) |
| --- | --- | --- | --- | --- |
| `postgres` | Community | 256m | `postgres:16-alpine` | `localhost:5432` (in-network `postgres:5432`) |
| `redis` | Community | 128m | `redis:7-alpine` | `localhost:6379` (in-network `redis:6379`) |
| `aws-mock` | Pro | 512m | `localstack/localstack:3.7` | `http://localhost:4566` (`s3,sqs,sns,iam,sts`) |
| `azure-mock` | Pro | 256m | `mcr.microsoft.com/azure-storage/azurite:3.31.0` | Blob `10000`, Queue `10001`, Table `10002` |
| `ollama-ai` | Pro | 2g | `ollama/ollama:latest` | `http://localhost:11434` (in-network `http://ollama-ai:11434`) |
| `mlflow` | Pro | 512m | `ghcr.io/mlflow/mlflow:v2.15.1` | `http://localhost:5000` |
| `incident-lab` | Pro | 64m | `alpine:3.20` | Controlled via `.pocketshift/incident-mode` |

## Managing Catalog Services
```bash
# List status and edition access
./pocketshift catalog list

# Start a service on demand
./pocketshift catalog install postgres

# Stop and remove container while keeping its data volume
./pocketshift catalog remove postgres
```

## Cloud Lab Connection Recipes (`GET /api/cloud/status`)
- **LocalStack AWS:** `http://localhost:4566` (or `http://aws-mock:4566` from containers). See the **Cloud Lab Connection Recipes** drawer inside Console v2 for copyable AWS CLI & Terraform `endpoints` blocks.
- **Azurite Azure:** Blob (`10000`), Queue (`10001`), Table (`10002`) with ready-to-copy Azure CLI and Python `BlobServiceClient` snippets.
- **PostgreSQL & Redis:** Copyable host and in-network connection URIs right inside the Cloud Lab drawer.

## Local AI & MLOps (`./pocketshift ai-status` & `./pocketshift mlops-demo`)
When `ollama-ai` is installed, pull compact CPU-friendly models:
```bash
docker compose -p pocketshift exec ollama-ai ollama pull llama3.2:1b
docker compose -p pocketshift exec ollama-ai ollama pull qwen2.5:1.5b
docker compose -p pocketshift exec ollama-ai ollama pull phi3:mini
```
Even with `ollama-ai` and `mlflow` idle (0 MB RAM), PocketShift's offline AI Assistant and SQLite MLOps Benchmark Tracker work immediately.

## Using Incident Lab Safely
When `incident-lab` is installed, trigger safe simulated behaviors without touching your real apps:
```bash
echo "badroute" > .pocketshift/incident-mode
./pocketshift status
echo "healthy" > .pocketshift/incident-mode
```
