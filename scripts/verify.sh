#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== PocketShift v1.0.0 Verification Suite ==="

echo "[1/6] Checking Bash syntax..."
bash -n pocketshift scripts/release.sh scripts/verify.sh
echo "  [PASS] Bash syntax OK"

echo "[2/6] Checking Python bytecode compilation..."
python3 -m py_compile app/*.py
echo "  [PASS] Python syntax OK"

echo "[3/6] Validating Docker Compose & Helm chart..."
docker compose config -q
echo "  [PASS] docker-compose.yml valid"

if command -v helm >/dev/null 2>&1; then
  helm lint charts/pocketshift >/dev/null
  echo "  [PASS] Helm chart lint OK"
fi

echo "[4/6] Checking offline/non-root/zero-TODO policy..."
python3 - "$ROOT_DIR" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])

dockerfile = (root / "app" / "Dockerfile").read_text(encoding="utf-8")
assert "USER 1000:1000" in dockerfile, "app/Dockerfile must run as USER 1000:1000"

for html_path in [root / "app" / "console.html", root / "site" / "index.html", root / "site" / "docs.html"]:
    txt = html_path.read_text(encoding="utf-8")
    assert not re.search(r'<script[^>]+src=["\']https?://', txt, re.I), f"External script CDN in {html_path}"
    assert not re.search(r'<link[^>]+href=["\']https?://', txt, re.I), f"External stylesheet CDN in {html_path}"

for rel in ["pocketshift", "app/main.py", "app/auditor.py", "app/diagnostics.py", "app/catalog.py", "scripts/release.sh"]:
    content = (root / rel).read_text(encoding="utf-8")
    assert "TODO" not in content and "FIXME" not in content, f"Found TODO/FIXME in {rel}"

index_html = (root / "site" / "index.html").read_text(encoding="utf-8")
for token in ["{{GUMROAD_PRO_URL}}", "{{GUMROAD_TEAM_URL}}", "{{GITHUB_COMMUNITY_URL}}", "{{DOCKERHUB_URL}}"]:
    assert token in index_html, f"Missing link token {token} in site/index.html"

print("  [PASS] Policy checks OK (non-root, offline zero-CDN, zero-TODO, site link placeholders)")
PY

echo "[5/6] Testing release packaging (./scripts/release.sh v1.0.0)..."
./scripts/release.sh v1.0.0
for artifact in \
  "dist/community/pocketshift" \
  "dist/community/LICENSE" \
  "dist/pocketshift-pro-v1.0.0.zip" \
  "dist/site/index.html" \
  "dist/charts/pocketshift/Chart.yaml"; do
  if [ ! -e "$artifact" ]; then
    echo "  [FAIL] Missing expected release artifact: $artifact" >&2
    exit 1
  fi
done
echo "  [PASS] All 4 dist/ artifacts verified"

echo "[6/6] Live Docker stack verification..."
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
  for endpoint in "/healthz" "/console" "/metrics" "/api/audit"; do
    code="$(curl -s -o /dev/null -w "%{http_code}" "${base_url}${endpoint}")"
    if [ "$code" != "200" ]; then
      echo "  [FAIL] GET ${endpoint} returned HTTP ${code}" >&2
      exit 1
    fi
    echo "  [PASS] GET ${endpoint} -> HTTP 200"
  done

  diag_code="$(curl -s -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" -d '{"scenario":"CrashLoopBackOff"}' "${base_url}/api/diagnose")"
  if [ "$diag_code" != "200" ]; then
    echo "  [FAIL] POST /api/diagnose returned HTTP ${diag_code}" >&2
    exit 1
  fi
  echo "  [PASS] POST /api/diagnose -> HTTP 200"

  ./pocketshift new-app
  ./pocketshift demo
  ./pocketshift down
  trap - EXIT
  echo "  [PASS] Live Docker stack checks passed"
else
  echo "  [SKIP] Docker daemon is not reachable in this environment; skipping live container up/HTTP/demo/down tests."
fi

echo "=== Verification Suite Completed ==="
