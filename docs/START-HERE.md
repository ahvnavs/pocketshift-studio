# PocketShift v2.0.0 — Start Here (2-Minute Quickstart)

PocketShift is a lightweight, zero-cost, OpenShift-inspired Local Cloud, DevOps & AI Workbench.

## Prerequisites
- Docker Engine / Docker Desktop (or Podman) with Compose (`docker compose`, `docker-compose`, `podman compose`)
- ~1 GB free RAM for the core Control Plane & Observability stack (`control-plane`, `prometheus`, `grafana` — 256 MB cap each)

## Step 1: Verify Your Machine
```bash
./pocketshift doctor
```
Checks Host OS (`linux` / `wsl2` / `macos`), container daemon, disk, RAM, `kubectl`, and free host ports.

## Step 2: Initialize Stack, Versions & IAM Admin (Done Once)
```bash
# Interactive wizard (prompts for cluster-admin credentials, Service Catalog components & pinned image tags)
./pocketshift init

# Or unattended defaults for CI/automation
./pocketshift init --defaults
```
PocketShift writes your choices to `.pocketshift/stack.json`, pins image tags in `.pocketshift/runtime.env`, and generates `.pocketshift/wired.env` (mode `0600`) plus `.pocketshift/integrations.json`.

## Step 3: Boot Control Plane, Observability & Selected Workloads
```bash
./pocketshift up
```
PocketShift automatically:
1. Runs `init` if `.pocketshift/stack.json` does not exist yet.
2. Detects workspace state (`BLANK`, `EXISTING_PROJECT`, or `ACTIVE_ENV`) and picks free host ports (`8080`, `9090`, `3000`).
3. Propagates local credentials and cross-service wiring across Control Plane, Grafana, PostgreSQL, LocalStack, Azurite, Ollama, and MLflow.
4. Starts the Control Plane, Prometheus, Grafana, and any Service Catalog components enabled in `.pocketshift/stack.json` with zero edits to your source files (`/workspace:ro`).
5. Seeds your `cluster-admin` account and writes a CLI service token to `.pocketshift/auth.token` (mode `0600`).

## Step 4: Explore Web Console (`http://localhost:8080/console`) & RBAC
Sign in using your initialized `cluster-admin` account (or create `developer` / `viewer` accounts via IAM & RBAC APIs):
- **Developer Perspective:** Inspect the live topology graph, workspace readiness, Workload Scaffolder (`python-fastapi`, `node-express`, `go-service`, `ai-rag-api`), IaC & CI/CD Blueprints, Service Catalog, and Cloud Emulation (AWS / Azure) recipes.
- **Admin / Ops Perspective:** Run the DevSecOps Policy Scan (4 category sub-scores + SQLite history + Markdown export), execute Incident RCA & Runbooks, and inspect Observability (Metrics & Logs).
- **AI & MLOps Perspective:** Inspect Ollama local LLM runtime / optional BYOK flags, ask the offline-first AI assistant, and run MLOps Tracking & Benchmarks.
- Press **`Ctrl+K`** (or `Cmd+K`) anywhere in the Console to open the Command Palette.

## Step 5: Essential CLI Commands
```bash
./pocketshift init --defaults
./pocketshift new-app
./pocketshift scaffold python-fastapi demo-api
./pocketshift audit
./pocketshift history
./pocketshift export-audit
./pocketshift demo
./pocketshift ai-status
./pocketshift mlops-demo
./pocketshift status
```

## Step 6: Manage On-Demand Service Catalog Components
```bash
./pocketshift catalog list
./pocketshift catalog install postgres
./pocketshift catalog remove postgres
```

## Step 7: Clean Shutdown
```bash
./pocketshift down
```
Your named data volumes, `.pocketshift/stack.json`, and `.pocketshift/pocketshift.db` remain preserved for your next session.
