# pocketshift v2.0.0 — start here (2-minute quickstart)

pocketshift is a lightweight, zero-cost, openshift-inspired local cloud, devops & ai workbench.

## prerequisites
- docker engine / docker desktop (or podman) with compose (`docker compose`, `docker-compose`, `podman compose`)
- ~1 gb free ram for the core control plane & observability stack (`control-plane`, `prometheus`, `grafana` — 256 mb cap each)

## step 1: verify your machine
```bash
./pocketshift doctor
```
checks host os (`linux` / `wsl2` / `macos`), container daemon, disk, ram, `kubectl`, and free host ports.

## step 2: initialize stack, versions & iam admin (done once)
```bash
# interactive wizard (prompts for cluster-admin credentials, service catalog components & pinned image tags)
./pocketshift init

# or unattended defaults for ci/automation
./pocketshift init --defaults
```
pocketshift writes your choices to `.pocketshift/stack.json`, pins image tags in `.pocketshift/runtime.env`, and generates `.pocketshift/wired.env` (mode `0600`) plus `.pocketshift/integrations.json`.

## step 3: boot control plane, observability & selected workloads
```bash
./pocketshift up
```
pocketshift automatically:
1. runs `init` if `.pocketshift/stack.json` does not exist yet.
2. detects workspace state (`BLANK`, `EXISTING_PROJECT`, or `ACTIVE_ENV`) and picks free host ports (`8080`, `9090`, `3000`).
3. propagates local credentials and cross-service wiring across control plane, grafana, postgresql, localstack, azurite, ollama, and mlflow.
4. starts the control plane, prometheus, grafana, and any service catalog components enabled in `.pocketshift/stack.json` with zero edits to your source files (`/workspace:ro`).
5. seeds your `cluster-admin` account and writes a cli service token to `.pocketshift/auth.token` (mode `0600`).

## step 4: explore web console (`http://localhost:8080/console`) & rbac
sign in using your initialized `cluster-admin` account (or create `developer` / `viewer` accounts via iam & rbac apis):
- **developer perspective:** inspect the live topology graph, workspace readiness, workload scaffolder (`python-fastapi`, `node-express`, `go-service`, `ai-rag-api`), iac & ci/cd blueprints, service catalog, and cloud emulation (aws / azure) recipes.
- **admin / ops perspective:** run the devsecops policy scan (4 category sub-scores + sqlite history + markdown export), execute incident rca & runbooks, and inspect observability (metrics & logs).
- **ai & mlops perspective:** inspect ollama local llm runtime / optional byok flags, ask the offline-first ai assistant, and run mlops tracking.
- press **`ctrl+k`** (or `cmd+k`) anywhere in the console to open the command palette.

## step 5: essential cli commands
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

## step 6: manage on-demand service catalog components
```bash
./pocketshift catalog list
./pocketshift catalog install postgres
./pocketshift catalog remove postgres
```

## step 7: clean shutdown
```bash
./pocketshift down
```
your named data volumes, `.pocketshift/stack.json`, and `.pocketshift/pocketshift.db` remain preserved for your next session.
