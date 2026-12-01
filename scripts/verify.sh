#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

load_runtime_env() {
  local env_file="${1:-.pocketshift/runtime.env}"
  if [ -f "$env_file" ]; then
    local raw_line line key val
    while IFS= read -r raw_line || [ -n "$raw_line" ]; do
      line="${raw_line%$'\r'}"
      line="${line#"${line%%[![:space:]]*}"}"
      [ -z "$line" ] && continue
      case "$line" in
        \#*) continue ;;
      esac
      case "$line" in
        export\ *)
          line="${line#export }"
          line="${line#"${line%%[![:space:]]*}"}"
          ;;
      esac
      case "$line" in
        *=*) ;;
        *) continue ;;
      esac
      key="${line%%=*}"
      val="${line#*=}"
      key="${key%"${key##*[![:space:]]}"}"
      if ! [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
        continue
      fi
      val="${val#"${val%%[![:space:]]*}"}"
      val="${val%"${val##*[![:space:]]}"}"
      if [ "${#val}" -ge 2 ]; then
        case "$val" in
          \"*\")
            val="${val:1:${#val}-2}"
            val="${val//\\\"/\"}"
            val="${val//\\\\/\\}"
            ;;
          \'*\')
            val="${val:1:${#val}-2}"
            ;;
        esac
      fi
      printf -v "$key" '%s' "$val"
      export "$key"
    done < "$env_file"
  fi
}

echo "=== PocketShift v2.0.0 Verification Suite ==="

echo "[1/7] Checking Bash syntax..."
bash -n pocketshift scripts/release.sh scripts/verify.sh
echo "  [PASS] Bash syntax OK"

echo "[2/7] Checking Python bytecode compilation..."
python3 -m py_compile app/*.py
echo "  [PASS] Python syntax OK"

echo "[3/7] Validating Docker Compose, runtime.env parser, and Helm chart..."
docker compose config -q

tmp_env="$(mktemp)"
cat > "$tmp_env" <<'EOF'
POCKETSHIFT_EDITION="pro"
POCKETSHIFT_ENV_STATE="ACTIVE_ENV"
POCKETSHIFT_API_PORT="8082"
POCKETSHIFT_PROM_PORT="9091"
POCKETSHIFT_GRAFANA_PORT="3002"
POCKETSHIFT_HOST_OS="linux"
POCKETSHIFT_CONTAINER_ENGINE="docker compose"
EOF
docker compose --env-file "$tmp_env" config -q
load_runtime_env "$tmp_env"
if [ "${POCKETSHIFT_CONTAINER_ENGINE:-}" != "docker compose" ] || [ "${POCKETSHIFT_API_PORT:-}" != "8082" ]; then
  rm -f "$tmp_env"
  echo "  [FAIL] load_runtime_env failed on quoted runtime.env" >&2
  exit 1
fi
# Also verify safe parsing even if an older unquoted line with spaces exists
printf 'POCKETSHIFT_CONTAINER_ENGINE=docker compose\n' > "$tmp_env"
load_runtime_env "$tmp_env"
rm -f "$tmp_env"
if [ "${POCKETSHIFT_CONTAINER_ENGINE:-}" != "docker compose" ]; then
  echo "  [FAIL] load_runtime_env failed on unquoted space value" >&2
  exit 1
fi
if [ -f ".pocketshift/runtime.env" ]; then
  docker compose --env-file .pocketshift/runtime.env config -q
  load_runtime_env ".pocketshift/runtime.env"
fi
echo "  [PASS] docker-compose.yml and safe runtime.env parsing valid"

if command -v helm >/dev/null 2>&1; then
  helm lint charts/pocketshift >/dev/null
  echo "  [PASS] Helm chart lint OK"
fi

echo "[4/7] Checking offline/non-root/zero-TODO policy & frontend syntax..."
python3 - "$ROOT_DIR" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])

dockerfile = (root / "app" / "Dockerfile").read_text(encoding="utf-8")
assert "USER 1000:1000" in dockerfile, "app/Dockerfile must run as USER 1000:1000"

frontend_files = [
    root / "app" / "console.html",
    root / "app" / "static" / "console.css",
    root / "app" / "static" / "console.js",
    root / "site" / "index.html",
    root / "site" / "styles.css",
    root / "site" / "docs.html",
]

for fpath in frontend_files:
    assert fpath.exists() and fpath.stat().st_size > 0, f"Missing or empty frontend asset: {fpath}"
    txt = fpath.read_text(encoding="utf-8")
    assert not re.search(r'<script[^>]+src=["\']https?://', txt, re.I), f"External script CDN in {fpath}"
    assert not re.search(r'<link[^>]+href=["\']https?://', txt, re.I), f"External stylesheet CDN in {fpath}"
    assert not re.search(r'@import\s+(?:url\()?["\']?https?://', txt, re.I), f"External CSS @import in {fpath}"
    assert "fonts.googleapis.com" not in txt and "fonts.gstatic.com" not in txt, f"Google Fonts URL in {fpath}"
    assert "TODO" not in txt and "FIXME" not in txt, f"Found TODO/FIXME in {fpath}"

for rel in [
    "pocketshift",
    "app/main.py",
    "app/db.py",
    "app/models.py",
    "app/workspace.py",
    "app/auditor.py",
    "app/diagnostics.py",
    "app/catalog.py",
    "app/scaffolder.py",
    "app/cloud_lab.py",
    "app/ai_hub.py",
    "scripts/release.sh",
]:
    content = (root / rel).read_text(encoding="utf-8")
    assert "TODO" not in content and "FIXME" not in content, f"Found TODO/FIXME in {rel}"

index_html = (root / "site" / "index.html").read_text(encoding="utf-8")
for token in ["{{GUMROAD_PRO_URL}}", "{{GUMROAD_TEAM_URL}}", "{{GITHUB_COMMUNITY_URL}}", "{{DOCKERHUB_URL}}"]:
    assert token in index_html, f"Missing link token {token} in site/index.html"

console_html = (root / "app" / "console.html").read_text(encoding="utf-8")
assert "/static/console.css" in console_html and "/static/console.js" in console_html, "console.html must reference local /static assets"

print("  [PASS] Policy checks OK (non-root, offline zero-CDN, zero-TODO, site link placeholders)")
PY

if command -v node >/dev/null 2>&1; then
  node --check app/static/console.js
  echo "  [PASS] node --check app/static/console.js OK"
else
  echo "  [INFO] node not installed; static JS asset check passed"
fi

echo "[5/7] Checking SQLite v2 schema, Scaffolder, Auditor DevSecOps, Cloud Lab, AI Hub & Workspace..."
python3 - "$ROOT_DIR" <<'PY'
import asyncio, json, os, sys, tempfile
from pathlib import Path

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "app"))

import ai_hub
import auditor
import cloud_lab
import db
import scaffolder
import workspace

with tempfile.TemporaryDirectory() as tmp:
    os.environ["POCKETSHIFT_STATE_DIR"] = tmp
    apps_file = Path(tmp) / "apps.json"
    apps_file.write_text(json.dumps([{
        "name": "smoke-app",
        "mode": "EXISTING_PROJECT",
        "stack": "python,docker",
        "path": ".pocketshift/detected-app",
        "registered_at": "2026-01-01T00:00:00Z",
    }]), encoding="utf-8")

    assert db.init_db(), "db.init_db() failed"
    status = db.get_db_status()
    assert status["healthy"] is True and status["backend"] == "sqlite"
    assert status["schema_version"] == 2, f"Expected schema_version 2, got {status['schema_version']}"

    synced = db.list_apps()
    assert len(synced) == 1 and synced[0]["name"] == "smoke-app", f"Unexpected synced apps: {synced}"

    audit_id, _ = db.save_audit_run("EXISTING_PROJECT", {
        "score": 93,
        "scanned_files": 12,
        "summary": {"HIGH": 0, "MEDIUM": 1, "LOW": 0},
        "findings": [{"severity": "MEDIUM", "rule": "TEST", "category": "containers", "file": "Dockerfile", "line": 1, "message": "m", "remediation": "r"}],
        "markdown_report": "# PocketShift Security & Reliability Audit Report\n",
    })
    assert audit_id >= 1
    audits, total_a = db.list_audit_runs(limit=10)
    assert total_a == 1 and audits[0]["id"] == audit_id and audits[0]["score"] == 93
    detail = db.get_audit_run(audit_id)
    assert detail is not None and "# PocketShift Security" in detail["markdown_report"]

    diag_id, _ = db.save_diagnosis("scenario", {
        "scenario": "CrashLoopBackOff",
        "severity": "HIGH",
        "root_cause": "exit 1",
        "beginner_guide": "check env",
        "engineer_commands": ["docker ps"],
        "checklist": ["check logs"],
        "ollama_used": False,
        "markdown_runbook": "# PocketShift RCA Runbook: CrashLoopBackOff\n",
    })
    assert diag_id >= 1
    diags, total_d = db.list_diagnoses(limit=10)
    assert total_d == 1 and diags[0]["id"] == diag_id

    # Scaffolder tests (all 4 templates + hardened blueprints inside tmp state dir)
    templates = scaffolder.list_templates()
    template_ids = {t["id"] for t in templates}
    assert template_ids == {"python-fastapi", "node-express", "go-service", "ai-rag-api"}
    for tid in sorted(template_ids):
        scaff = scaffolder.scaffold_template(tid, app_name=f"demo-{tid}")
        assert Path(scaff["target_dir"]).exists()
        assert (Path(scaff["target_dir"]) / "Dockerfile").exists()
        assert scaff["read_only_workspace_untouched"] is True

    bp = scaffolder.generate_blueprints("python-fastapi", app_name="hardened-api")
    assert "Dockerfile" in bp["files"]
    assert "k8s/deployment-service.yaml" in bp["files"]
    assert "terraform/main.tf" in bp["files"]
    assert ".github/workflows/ci-cd.yml" in bp["files"]
    assert "USER 1000:1000" in bp["files"]["Dockerfile"]
    assert "runAsNonRoot: true" in bp["files"]["k8s/deployment-service.yaml"]
    assert "allowPrivilegeEscalation: false" in bp["files"]["k8s/deployment-service.yaml"]

    # Auditor category sub-scores + DevSecOps rules tests
    with tempfile.TemporaryDirectory() as bad_ws:
        broot = Path(bad_ws)
        (broot / "Dockerfile").write_text("FROM python:latest\nCMD [\"python3\"]\n", encoding="utf-8")
        (broot / "deploy.yaml").write_text(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: bad\nspec:\n  template:\n    spec:\n"
            "      containers:\n        - name: app\n          image: nginx:1.25\n          securityContext:\n"
            "            privileged: true\n            allowPrivilegeEscalation: true\n            runAsUser: 0\n",
            encoding="utf-8",
        )
        (broot / ".github" / "workflows").mkdir(parents=True)
        (broot / ".github" / "workflows" / "ci.yml").write_text(
            "name: bad-ci\non: [push]\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
            encoding="utf-8",
        )
        bad_audit = auditor.scan_workspace(str(broot))
        rules_hit = {f["rule"] for f in bad_audit["findings"]}
        for expected_rule in (
            "DOCKER_MISSING_DOCKERIGNORE",
            "K8S_PRIVILEGED_CONTAINER",
            "K8S_ROOT_USER",
            "GHA_PERMISSIVE_PERMISSIONS",
        ):
            assert expected_rule in rules_hit, f"Missing expected rule {expected_rule}; got {rules_hit}"
        cats = bad_audit.get("category_scores", {})
        assert set(cats.keys()) == {"security", "containers", "reliability", "cloud_iac"}
        assert cats["security"] < 100 and cats["containers"] < 100

    # Cloud Lab probe & recipes test
    cloud = cloud_lab.get_cloud_status()
    assert cloud["zero_cloud_cost"] is True
    assert "terraform_provider" in cloud["aws_mock"]["recipes"]
    assert "python_sdk" in cloud["azure_mock"]["recipes"]
    assert len(cloud["data_services"]) == 2

    # AI Hub status, BYOK safety, offline assist & MLOps benchmark test
    os.environ["GEMINI_API_KEY"] = "secret_canary_value_should_never_appear"
    ai_stat = ai_hub.get_ai_status()
    assert ai_stat["byok"]["gemini"]["configured"] is True
    assert "secret_canary_value_should_never_appear" not in json.dumps(ai_stat)
    os.environ.pop("GEMINI_API_KEY", None)

    assist_res = asyncio.run(ai_hub.assist("How do I fix OOMKilled in Kubernetes?", provider="offline"))
    assert assist_res["provider_used"] == "offline" and len(assist_res["answer"]) > 20

    bench_res = asyncio.run(ai_hub.run_benchmark(experiment_name="verify-eval", provider="offline"))
    assert bench_res["run"]["id"] >= 1
    assert bench_res["overview"]["total_runs"] >= 1
    assert bench_res["overview"]["best_run"] is not None

    events, total_e, latest_id = db.list_events(limit=20)
    assert total_e >= 4 and latest_id >= 4

repo_audit = auditor.scan_workspace(str(root))
assert "category_scores" in repo_audit
assert repo_audit["score"] >= 90, f"Expected clean repo audit >= 90, got {repo_audit['score']}: {repo_audit['findings']}"

summary = workspace.summarize_workspace(str(root))
assert summary["read_only"] is True
assert summary["total_files"] > 0
assert summary["infrastructure"]["has_compose"] is True
assert summary["infrastructure"]["has_kubernetes"] is True
assert 0 <= summary["readiness_score"] <= 100
print("  [PASS] SQLite v2, Scaffolder, Auditor DevSecOps, Cloud Lab, AI Hub & Workspace verified")
PY

echo "[6/7] Testing release packaging (./scripts/release.sh v2.0.0)..."
./scripts/release.sh v2.0.0
for artifact in \
  "dist/community/pocketshift" \
  "dist/community/LICENSE" \
  "dist/community/app/static/console.css" \
  "dist/community/app/static/console.js" \
  "dist/pocketshift-pro-v2.0.0.zip" \
  "dist/site/index.html" \
  "dist/charts/pocketshift/Chart.yaml"; do
  if [ ! -e "$artifact" ]; then
    echo "  [FAIL] Missing expected release artifact: $artifact" >&2
    exit 1
  fi
done
python3 - <<'PY'
import zipfile

with zipfile.ZipFile("dist/pocketshift-pro-v2.0.0.zip", "r") as zf:
    names = set(zf.namelist())
for expected in (
    "pocketshift-pro-v2.0.0/app/console.html",
    "pocketshift-pro-v2.0.0/app/static/console.css",
    "pocketshift-pro-v2.0.0/app/static/console.js",
):
    assert expected in names, f"Missing {expected} in dist/pocketshift-pro-v2.0.0.zip"
PY
echo "  [PASS] All 4 dist/ artifacts (including app/static/) verified"

echo "[7/7] Live Docker stack verification..."
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  cleanup() {
    ./pocketshift down >/dev/null 2>&1 || true
  }
  trap cleanup EXIT

  ./pocketshift up
  load_runtime_env ".pocketshift/runtime.env"
  docker compose --env-file .pocketshift/runtime.env config -q

  base_url="http://localhost:${POCKETSHIFT_API_PORT}"
  for endpoint in \
    "/" \
    "/healthz" \
    "/console" \
    "/static/console.css" \
    "/static/console.js" \
    "/metrics" \
    "/api/overview" \
    "/api/system/info" \
    "/api/system/db" \
    "/api/workspace/summary" \
    "/api/audit" \
    "/api/devops/templates" \
    "/api/cloud/status" \
    "/api/ai/status" \
    "/api/mlops/overview" \
    "/api/history/audits" \
    "/api/history/diagnoses" \
    "/api/history/events"; do
    code="$(curl -s -o /dev/null -w "%{http_code}" "${base_url}${endpoint}")"
    if [ "$code" != "200" ]; then
      echo "  [FAIL] GET ${endpoint} returned HTTP ${code}" >&2
      exit 1
    fi
    echo "  [PASS] GET ${endpoint} -> HTTP 200"
  done

  audit_resp="$(curl -fsS -X POST "${base_url}/api/audit")"
  diag_resp="$(curl -fsS -X POST -H "Content-Type: application/json" -d '{"scenario":"CrashLoopBackOff"}' "${base_url}/api/diagnose")"
  scaff_resp="$(curl -fsS -X POST -H "Content-Type: application/json" -d '{"template":"python-fastapi","app_name":"verify-api"}' "${base_url}/api/devops/scaffold")"
  bp_resp="$(curl -fsS -X POST -H "Content-Type: application/json" -d '{"stack":"python-fastapi","app_name":"verify-bp"}' "${base_url}/api/devops/blueprints")"
  assist_resp="$(curl -fsS -X POST -H "Content-Type: application/json" -d '{"question":"How to harden Dockerfile?","provider":"auto"}' "${base_url}/api/ai/assist")"
  bench_resp="$(curl -fsS -X POST -H "Content-Type: application/json" -d '{"experiment_name":"live-verify","provider":"auto"}' "${base_url}/api/mlops/benchmark")"
  mlops_ov="$(curl -fsS "${base_url}/api/mlops/overview")"
  metrics_txt="$(curl -fsS "${base_url}/metrics")"

  hist_audits="$(curl -fsS "${base_url}/api/history/audits?limit=20")"
  hist_diags="$(curl -fsS "${base_url}/api/history/diagnoses?limit=20")"
  sys_info="$(curl -fsS "${base_url}/api/system/info")"
  ws_summary="$(curl -fsS "${base_url}/api/workspace/summary")"

  audit_id="$(python3 - "$audit_resp" "$diag_resp" "$hist_audits" "$hist_diags" "$sys_info" "$ws_summary" "$scaff_resp" "$bp_resp" "$assist_resp" "$bench_resp" "$mlops_ov" "$metrics_txt" <<'PY'
import json, sys

audit = json.loads(sys.argv[1])
diag = json.loads(sys.argv[2])
ha = json.loads(sys.argv[3])
hd = json.loads(sys.argv[4])
si = json.loads(sys.argv[5])
ws = json.loads(sys.argv[6])
scaff = json.loads(sys.argv[7])
bp = json.loads(sys.argv[8])
assist = json.loads(sys.argv[9])
bench = json.loads(sys.argv[10])
mlops_ov = json.loads(sys.argv[11])
metrics_txt = sys.argv[12]

assert si.get("version") == "2.0.0", f"Expected version 2.0.0, got {si.get('version')}"
assert si.get("db", {}).get("healthy") is True, "DB not healthy"
assert si.get("db", {}).get("schema_version") == 2, "Expected schema_version 2"
assert ws.get("read_only") is True and ws.get("total_files", 0) > 0
assert "category_scores" in audit

assert scaff.get("app_name") == "verify-api" and "Dockerfile" in scaff.get("files", [])
assert "k8s/deployment-service.yaml" in bp.get("file_list", [])
assert len(assist.get("answer", "")) > 10

run_id = bench.get("run", {}).get("id")
assert run_id and any(r.get("id") == run_id for r in mlops_ov.get("recent_runs", [])), "Persisted benchmark run missing in /api/mlops/overview"
assert "pocketshift_ml_runs_total" in metrics_txt
assert "pocketshift_blueprints_generated_total" in metrics_txt

aid = audit.get("audit_id")
did = diag.get("diagnosis_id")
assert aid and any(item["id"] == aid for item in ha.get("items", [])), "Persisted audit missing in /api/history/audits"
assert did and any(item["id"] == did for item in hd.get("items", [])), "Persisted diagnosis missing in /api/history/diagnoses"
print(f"{aid}:{did}")
PY
)"
  aid="${audit_id%%:*}"
  did="${audit_id##*:}"

  export_audit_headers="$(mktemp)"
  export_audit_body="$(mktemp)"
  export_code="$(curl -s -D "$export_audit_headers" -o "$export_audit_body" -w "%{http_code}" "${base_url}/api/exports/audit/${aid}?format=markdown")"
  if [ "$export_code" != "200" ] || ! grep -qi "Content-Disposition: attachment" "$export_audit_headers" || ! grep -q "PocketShift Security" "$export_audit_body"; then
    rm -f "$export_audit_headers" "$export_audit_body"
    echo "  [FAIL] Markdown audit export check failed (HTTP $export_code)" >&2
    exit 1
  fi
  rm -f "$export_audit_headers" "$export_audit_body"
  echo "  [PASS] GET /api/exports/audit/${aid}?format=markdown -> HTTP 200 (attachment)"

  diag_export_code="$(curl -s -o /dev/null -w "%{http_code}" "${base_url}/api/exports/diagnosis/${did}?format=markdown")"
  if [ "$diag_export_code" != "200" ]; then
    echo "  [FAIL] GET /api/exports/diagnosis/${did}?format=markdown returned HTTP ${diag_export_code}" >&2
    exit 1
  fi
  echo "  [PASS] GET /api/exports/diagnosis/${did}?format=markdown -> HTTP 200"

  ./pocketshift new-app
  ./pocketshift scaffold python-fastapi verify-cli-app
  ./pocketshift ai-status
  ./pocketshift mlops-demo
  ./pocketshift history
  ./pocketshift export-audit
  ./pocketshift demo
  ./pocketshift down
  trap - EXIT
  echo "  [PASS] Live Docker stack checks passed"
else
  echo "  [SKIP] Docker daemon is not reachable in this environment; skipping live container up/HTTP/demo/down tests."
fi

echo "=== Verification Suite Completed ==="
