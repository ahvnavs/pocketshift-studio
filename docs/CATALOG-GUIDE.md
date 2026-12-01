# pocketshift v2.0 service catalog & cloud emulation guide

all service catalog components run via on-demand docker compose profiles and consume **0 mb ram** until enabled in `./pocketshift init` or installed via `./pocketshift catalog install`.

| component | profile | tier | ram cap | default image | local endpoint(s) |
| --- | --- | --- | --- | --- | --- |
| `postgresql` | `postgres` | community | 256m | `postgres:16-alpine` | `localhost:5432` (in-network `postgres:5432`) |
| `redis` | `redis` | community | 128m | `redis:7-alpine` | `localhost:6379` (in-network `redis:6379`) |
| `localstack` | `aws-mock` | pro | 512m | `localstack/localstack:3.7` | `http://localhost:4566` (`s3,sqs,sns,iam,sts`) |
| `azurite` | `azure-mock` | pro | 256m | `mcr.microsoft.com/azure-storage/azurite:3.31.0` | blob `10000`, queue `10001`, table `10002` |
| `ollama` | `ollama-ai` | pro | 2g | `ollama/ollama:latest` | `http://localhost:11434` (in-network `http://ollama-ai:11434`) |
| `mlflow` | `mlflow` | pro | 512m | `ghcr.io/mlflow/mlflow:v2.15.1` | `http://localhost:5000` |
| `incident-lab` | `incident-lab` | pro | 64m | `alpine:3.20` | controlled via `.pocketshift/incident-mode` |

## background auto-integration wiring (`.pocketshift/wired.env`)
when `./pocketshift init` or `./pocketshift up` runs, pocketshift automatically writes `.pocketshift/wired.env` (mode `0600`) and `.pocketshift/integrations.json`:
- **global credentials:** propagates initialized `cluster-admin` credentials to control plane, grafana (`GF_SECURITY_ADMIN_USER` / `GF_SECURITY_ADMIN_PASSWORD`), and postgresql (`POSTGRES_USER` / `POSTGRES_PASSWORD`).
- **mlflow + postgresql:** automatically sets `MLFLOW_BACKEND_STORE_URI` to postgresql over `pocketshift_net`.
- **mlflow + localstack:** automatically sets `AWS_ENDPOINT_URL=http://aws-mock:4566` and `MLFLOW_DEFAULT_ARTIFACT_ROOT=s3://mlflow-artifacts/`.
- **workloads & scaffolds:** exports `DATABASE_URL`, `REDIS_URL`, `AWS_ENDPOINT_URL`, `AZURE_STORAGE_CONNECTION_STRING`, `OLLAMA_URL`, and `MLFLOW_TRACKING_URI` into `.pocketshift/wired.env`, injects `.env.pocketshift` into scaffolded starter apps, and surfaces the live wiring graph at `GET /api/integrations`.

## managing service catalog components
```bash
# list status, pinned versions, and edition access
./pocketshift catalog list

# start a service catalog component on demand and update auto-wiring
./pocketshift catalog install postgres

# stop and remove container while preserving its persistent volume
./pocketshift catalog remove postgres
```

## cloud emulation (aws / azure) recipes (`GET /api/cloud/status`)
- **localstack (aws emulation):** `http://localhost:4566` (or `http://aws-mock:4566` from containers). provides copyable aws cli and terraform `endpoints` configurations.
- **azurite (azure emulation):** blob (`10000`), queue (`10001`), table (`10002`) with ready-to-copy azure cli and python `BlobServiceClient` snippets.
- **postgresql & redis:** copyable host and in-network connection uris.

## observability (metrics & logs) & iam / rbac
- **metrics:** `GET /api/observability/metrics?range=15m|1h|6h` queries live prometheus (`http://prometheus:9090`) with sqlite time-series fallback.
- **logs:** `GET /api/observability/logs?level=ALL|INFO|WARN|ERROR&component=&q=&limit=100` streams secret-redacted structured json logs from `/state/platform.log`.
- **iam & rbac roles:** `cluster-admin` (full administration & user management), `developer` (workloads, scaffolds, blueprints, policy scans, diagnostics, mlops), and `viewer` (read-only observability, topology, history, and exports).

## local ai & mlops tracking
when `ollama-ai` is installed, pull compact cpu-friendly models:
```bash
docker compose -p pocketshift exec ollama-ai ollama pull llama3.2:1b
docker compose -p pocketshift exec ollama-ai ollama pull qwen2.5:1.5b
docker compose -p pocketshift exec ollama-ai ollama pull phi3:mini
```
even when `ollama-ai` and `mlflow` are idle (0 mb ram), pocketshift's offline ai assistant and sqlite mlops tracking work out of the box.

## using incident lab safely
when `incident-lab` is installed, trigger safe simulated incidents for incident rca & runbook drills:
```bash
echo "badroute" > .pocketshift/incident-mode
./pocketshift status
echo "healthy" > .pocketshift/incident-mode
```
