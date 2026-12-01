# PocketShift Catalog Guide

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

## Using Incident Lab Safely
When `incident-lab` is installed, you can trigger safe simulated behaviors without touching your real apps:
```bash
echo "badroute" > .pocketshift/incident-mode
./pocketshift status
echo "healthy" > .pocketshift/incident-mode
```
