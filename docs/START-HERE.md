# PocketShift v2.0.0 — Start Here (2-Minute Quickstart)

PocketShift is a lightweight, zero-cost, OpenShift-inspired Local Cloud, DevOps & AI Workbench.

## Prerequisites
- Docker Engine / Docker Desktop (or Podman) with Compose (`docker compose`, `docker-compose`, `podman compose`)
- ~1 GB free RAM for the core stack (`control-plane`, `prometheus`, `grafana` — 256 MB cap each)

## Step 1: Verify Your Machine
```bash
./pocketshift doctor
```
Checks Host OS (`linux` / `wsl2` / `macos`), container daemon, disk, RAM, `kubectl`, and free host ports.

## Step 2: Boot the Core Workbench
```bash
./pocketshift up
```
PocketShift automatically:
1. Classifies your workspace (`BLANK`, `EXISTING_PROJECT`, or `ACTIVE_ENV`).
2. Picks free host ports (defaulting to `8080`, `9090`, `3000`) and saves them in `.pocketshift/runtime.env`.
3. Starts the Control Plane, Prometheus, and Grafana with zero edits to your source files (`/workspace:ro`).

## Step 3: Explore Web Console v2 (`http://localhost:8080/console`)
- **Developer Perspective:** Inspect the interactive SVG Topology Map, Workspace Intelligence readiness score, Starter App Scaffolder (`python-fastapi`, `node-express`, `go-service`, `ai-rag-api`), Production Blueprint Generator, OperatorHub Catalog, and Cloud Lab recipes.
- **Admin / Ops Perspective:** Run the DevSecOps Auditor (4 category sub-scores + SQLite history + Markdown export), simulate incidents or paste custom logs for RCA, and watch the live SSE timeline.
- **AI & MLOps Perspective:** Check Ollama / optional BYOK status, ask the offline-first AI Assistant, and run local MLOps benchmarks.
- Press **`Ctrl+K`** (or `Cmd+K`) anywhere in the Console to open the Command Palette.

## Step 4: Essential v2.0 CLI Commands
```bash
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

## Step 5: Add Catalog Services Only When Needed
```bash
./pocketshift catalog list
./pocketshift catalog install postgres
./pocketshift catalog remove postgres
```

## Step 6: Clean Shutdown
```bash
./pocketshift down
```
Your named data volumes and `.pocketshift/pocketshift.db` stay preserved for your next session.
