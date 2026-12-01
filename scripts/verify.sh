#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== PocketShift v2.0.0 Verification Suite ==="

echo "[1/7] Checking Bash syntax..."
bash -n pocketshift scripts/release.sh scripts/verify.sh
echo "  [PASS] Bash syntax OK"

echo "[2/7] Checking Python bytecode compilation..."
python3 -m py_compile app/*.py
echo "  [PASS] Python syntax OK"

echo "[3/7] Validating Docker Compose & Helm chart..."
docker compose config -q
echo "  [PASS] docker-compose.yml valid"

if command -v helm >/dev/null 2>&1; then
  helm lint charts/pocketshift >/dev/null
  echo "  [PASS] Helm chart lint OK"
fi

echo "[4/7] Checking offline/non-root/zero-TODO policy..."
python3 - "$ROOT_DIR" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])

dockerfile = (root / "app" / "Dockerfile").read_text(encoding="utf-8")
assert "USER 1000:1000" in dockerfile, "app/Dockerfile must run as USER 1000:1000"

for html_path in [root / "app" / "console.html", root / "site" / "index.html", root / "site" / "docs.html"]:
    txt = html_path.read_text(encoding="utf-8")
    assert not re.search(r'<script[^>]+src=["\']https?://', txt, re.I), f"External script CDN in {html_path}"
    assert not re.search(r'<link[^>]+href=["\']https?://', txt, re.I), f"External stylesheet CDN in {html_path}"

for rel in [
    "pocketshift",
    "app/main.py",
    "app/db.py",
    "app/models.py",
    "app/workspace.py",
    "app/auditor.py",
    "app/diagnostics.py",
    "app/catalog.py",
    "scripts/release.sh",
]:
    content = (root / rel).read_text(encoding="utf-8")
    assert "TODO" not in content and "FIXME" not in content, f"Found TODO/FIXME in {rel}"

index_html = (root / "site" / "index.html").read_text(encoding="utf-8")
for token in ["{{GUMROAD_PRO_URL}}", "{{GUMROAD_TEAM_URL}}", "{{GITHUB_COMMUNITY_URL}}", "{{DOCKERHUB_URL}}"]:
    assert token in index_html, f"Missing link token {token} in site/index.html"

print("  [PASS] Policy checks OK (non-root, offline zero-CDN, zero-TODO, site link placeholders)")
PY

echo "[5/7] Checking SQLite DB layer & read-only workspace summary..."
python3 - "$ROOT_DIR" <<'PY'
import json, os, sys, tempfile
from pathlib import Path

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "app"))

import db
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
    synced = db.list_apps()
    assert len(synced) == 1 and synced[0]["name"] == "smoke-app", f"Unexpected synced apps: {synced}"

    audit_id, _ = db.save_audit_run("EXISTING_PROJECT", {
        "score": 93,
        "scanned_files": 12,
        "summary": {"HIGH": 0, "MEDIUM": 1, "LOW": 0},
        "findings": [{"severity": "MEDIUM", "rule": "TEST", "file": "Dockerfile", "line": 1, "message": "m", "remediation": "r"}],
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

    events, total_e, latest_id = db.list_events(limit=20)
    assert total_e >= 3 and latest_id >= 3
    status = db.get_db_status()
    assert status["healthy"] is True and status["backend"] == "sqlite"

summary = workspace.summarize_workspace(str(root))
assert summary["read_only"] is True
assert summary["total_files"] > 0
assert summary["infrastructure"]["has_compose"] is True
assert summary["infrastructure"]["has_kubernetes"] is True
assert 0 <= summary["readiness_score"] <= 100
print("  [PASS] SQLite persistence and read-only workspace summary verified")
PY

echo "[6/7] Testing release packaging (./scripts/release.sh v2.0.0)..."
./scripts/release.sh v2.0.0
for artifact in \
  "dist/community/pocketshift" \
  "dist/community/LICENSE" \
  "dist/pocketshift-pro-v2.0.0.zip" \
  "dist/site/index.html" \
  "dist/charts/pocketshift/Chart.yaml"; do
  if [ ! -e "$artifact" ]; then
    echo "  [FAIL] Missing expected release artifact: $artifact" >&2
    exit 1
  fi
done
echo "  [PASS] All 4 dist/ artifacts verified"

echo "[7/7] Live Docker stack verification..."
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  cleanup() {
    ./pocketshift down >/dev/null 2>&1 || true
  }
  trap cleanup EXIT

  ./pocketshift up
  # Load runtime ports
  set -a
  # shellcheck disable=SC1091
  source .pocketshift/runtime.env
  set +a

  base_url="http://localhost:${POCKETSHIFT_API_PORT}"
  for endpoint in \
    "/healthz" \
    "/console" \
    "/metrics" \
    "/api/overview" \
    "/api/system/info" \
    "/api/system/db" \
    "/api/workspace/summary" \
    "/api/audit" \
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
  hist_audits="$(curl -fsS "${base_url}/api/history/audits?limit=20")"
  hist_diags="$(curl -fsS "${base_url}/api/history/diagnoses?limit=20")"
  sys_info="$(curl -fsS "${base_url}/api/system/info")"
  ws_summary="$(curl -fsS "${base_url}/api/workspace/summary")"

  audit_id="$(python3 - "$audit_resp" "$diag_resp" "$hist_audits" "$hist_diags" "$sys_info" "$ws_summary" <<'PY'
import json, sys

audit = json.loads(sys.argv[1])
diag = json.loads(sys.argv[2])
ha = json.loads(sys.argv[3])
hd = json.loads(sys.argv[4])
si = json.loads(sys.argv[5])
ws = json.loads(sys.argv[6])

assert si.get("version") == "2.0.0", f"Expected version 2.0.0, got {si.get('version')}"
assert si.get("db", {}).get("healthy") is True, "DB not healthy"
assert ws.get("read_only") is True and ws.get("total_files", 0) > 0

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
