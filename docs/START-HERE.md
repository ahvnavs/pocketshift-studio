# PocketShift v1.0.0 — Start Here (2-Minute Quickstart)

PocketShift is a lightweight, zero-cost, OpenShift-inspired Local Cloud, DevOps & AI Workbench.

## Prerequisites
- Docker Engine / Docker Desktop with Docker Compose (`docker compose` or `docker-compose`)
- ~1 GB free RAM for the core stack (`control-plane`, `prometheus`, `grafana` — 256 MB cap each)

## Step 1: Verify Your Machine
```bash
./pocketshift doctor
```
If anything is missing, `doctor` prints plain-English fix instructions.

## Step 2: Boot the Core Workbench
```bash
./pocketshift up
```
PocketShift automatically:
1. Classifies your workspace (`BLANK`, `EXISTING_PROJECT`, or `ACTIVE_ENV`).
2. Picks free host ports (defaulting to `8080`, `9090`, `3000`) and saves them in `.pocketshift/runtime.env`.
3. Starts the Control Plane, Prometheus, and Grafana with zero edits to your source files.

## Step 3: Explore Developer & Admin Views
- Open the printed Web Console URL (`http://localhost:8080/console`).
- Run `./pocketshift new-app` to scaffold a sample app (`BLANK`) or generate a non-destructive blueprint (`EXISTING_PROJECT`) inside `.pocketshift/`.
- Run `./pocketshift audit` to generate `.pocketshift/audit-report.md`.
- Run `./pocketshift demo` to practice incident RCA across 4 realistic failures.

## Step 4: Add Services Only When Needed
```bash
./pocketshift catalog list
./pocketshift catalog install postgres
./pocketshift catalog remove postgres
```

## Step 5: Clean Shutdown
```bash
./pocketshift down
```
Your named data volumes stay preserved for your next session.
