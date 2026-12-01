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

echo "=== PocketShift v3.0.0 Verification Suite ==="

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
    "docker-compose.yml",
    "app/main.py",
    "app/db.py",
    "app/auth.py",
    "app/telemetry.py",
    "app/stack_manager.py",
    "app/models.py",
    "app/workspace.py",
    "app/auditor.py",
    "app/diagnostics.py",
    "app/catalog.py",
    "app/scaffolder.py",
    "app/cloud_lab.py",
    "app/ai_hub.py",
    "app/docker_engine.py",
    "scripts/release.sh",
]:
    content = (root / rel).read_text(encoding="utf-8")
    assert "TODO" not in content and "FIXME" not in content, f"Found TODO/FIXME in {rel}"

compose_txt = (root / "docker-compose.yml").read_text(encoding="utf-8")
assert "/var/run/docker.sock:/var/run/docker.sock" in compose_txt, "docker-compose.yml must mount /var/run/docker.sock into control-plane"

index_html = (root / "site" / "index.html").read_text(encoding="utf-8")
for token in ["{{GUMROAD_PRO_URL}}", "{{GUMROAD_TEAM_URL}}", "{{GITHUB_COMMUNITY_URL}}", "{{DOCKERHUB_URL}}"]:
    assert token in index_html, f"Missing link token {token} in site/index.html"

console_html = (root / "app" / "console.html").read_text(encoding="utf-8")
assert "/static/console.css" in console_html and "/static/console.js" in console_html, "console.html must reference local /static assets"
assert 'class="pocketshift-logo' in console_html, "console.html must embed inline pocketshift-logo svg"
assert 'class="pocketshift-logo' in index_html, "site/index.html must embed inline pocketshift-logo svg"

console_css = (root / "app" / "static" / "console.css").read_text(encoding="utf-8")
site_css = (root / "site" / "styles.css").read_text(encoding="utf-8")
for css_name, css_txt in (("console.css", console_css), ("styles.css", site_css)):
    for hex_tok in ("#070a10", "#0e131d", "#131a28"):
        assert hex_tok in css_txt.lower(), f"Missing obsidian palette token {hex_tok} in {css_name}"
    assert "text-transform: uppercase" not in css_txt.lower(), f"Uppercase text-transform found in {css_name}"

main_py = (root / "app" / "main.py").read_text(encoding="utf-8")
assert '@app.get("/favicon.ico"' in main_py and 'media_type="image/svg+xml"' in main_py, "app/main.py must serve SVG /favicon.ico"

print("  [PASS] Policy checks OK (non-root, offline zero-CDN, zero-TODO, branding SVG, obsidian theme)")
PY

if command -v node >/dev/null 2>&1; then
  node --check app/static/console.js
  echo "  [PASS] node --check app/static/console.js OK"
else
  echo "  [INFO] node not installed; static JS asset check passed"
fi

echo "[5/7] Checking SQLite v4 schema, Docker Engine unit tests, Init/Wiring, Auth/RBAC, Telemetry, Diagnostics, Catalog & AI Hub..."
./pocketshift init --defaults >/dev/null
python3 - "$ROOT_DIR" <<'PY'
import json, os, stat
from pathlib import Path

root = Path(os.getcwd())
stack_path = root / ".pocketshift" / "stack.json"
wired_path = root / ".pocketshift" / "wired.env"
runtime_path = root / ".pocketshift" / "runtime.env"
integrations_path = root / ".pocketshift" / "integrations.json"
logo_path = root / ".pocketshift" / "branding" / "logo.svg"

assert stack_path.exists(), "Missing .pocketshift/stack.json after ./pocketshift init --defaults"
assert wired_path.exists(), "Missing .pocketshift/wired.env after ./pocketshift init --defaults"
assert runtime_path.exists(), "Missing .pocketshift/runtime.env after ./pocketshift init --defaults"
assert integrations_path.exists(), "Missing .pocketshift/integrations.json after ./pocketshift init --defaults"
assert logo_path.exists(), "Missing .pocketshift/branding/logo.svg after ./pocketshift init --defaults"
logo_txt = logo_path.read_text(encoding="utf-8")
assert 'viewBox="0 0 512 512"' in logo_txt and "#F472B6" in logo_txt and "#FB923C" in logo_txt, "Invalid branding logo.svg"

wired_mode = stat.S_IMODE(wired_path.stat().st_mode)
assert wired_mode == 0o600, f"Expected wired.env chmod 600, got {oct(wired_mode)}"

runtime_txt = runtime_path.read_text(encoding="utf-8")
for tag_key in (
    "POSTGRES_IMAGE_TAG",
    "REDIS_IMAGE_TAG",
    "LOCALSTACK_IMAGE_TAG",
    "AZURITE_IMAGE_TAG",
    "OLLAMA_IMAGE_TAG",
    "MLFLOW_IMAGE_TAG",
):
    assert tag_key in runtime_txt, f"Missing {tag_key} in .pocketshift/runtime.env"

stack_data = json.loads(stack_path.read_text(encoding="utf-8"))
assert stack_data["admin"]["username"] == "admin"
assert stack_data["admin"]["password_hash"].startswith("pbkdf2_sha256$")
assert "password" not in stack_data["admin"]
PY

python3 - "$ROOT_DIR" <<'PY'
import asyncio, json, os, sys, tempfile
from pathlib import Path

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "app"))

import ai_hub
import auditor
import auth
import catalog
import cloud_lab
import db
import diagnostics
import docker_engine
import scaffolder
import stack_manager
import telemetry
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
    assert status["schema_version"] == 4, f"Expected schema_version 4, got {status['schema_version']}"

    # SQLite v4 deployed_workloads CRUD tests
    wl_rec = db.upsert_deployed_workload(
        name="unit-api",
        template="python-fastapi",
        source_type="template",
        source_path=tmp,
        image="pocketshift-app-unit-api:v3",
        container_id="abc123def456",
        container_name="pocketshift-app-unit-api",
        host_port=8105,
        container_port=8000,
        url="http://localhost:8105",
        status="running",
        wired_env_keys=["DATABASE_URL", "REDIS_URL"],
        deploy_dir=tmp,
    )
    assert wl_rec["name"] == "unit-api" and wl_rec["host_port"] == 8105
    assert len(db.list_deployed_workloads()) == 1
    assert db.update_deployed_workload_status("unit-api", "exited") is True
    assert db.get_deployed_workload("unit-api")["status"] == "exited"
    assert db.delete_deployed_workload("unit-api") is True
    assert len(db.list_deployed_workloads()) == 0

    # docker_engine.py unit tests (multiplexed logs, cgroup stats, template rendering, tar context, port allocation)
    msg1 = b"2026-12-01T00:00:01Z INFO server started Bearer secret_abc_123\n"
    msg2 = b"2026-12-01T00:00:02Z ERROR db failed password=hunter2\n"
    mux = (
        bytes([1, 0, 0, 0]) + len(msg1).to_bytes(4, "big") + msg1
        + bytes([2, 0, 0, 0]) + len(msg2).to_bytes(4, "big") + msg2
    )
    demuxed = docker_engine.demultiplex_docker_logs(mux, tty=False)
    assert len(demuxed) == 2
    assert demuxed[0]["stream"] == "stdout" and "secret_abc_123" not in demuxed[0]["message"]
    assert demuxed[1]["stream"] == "stderr" and "hunter2" not in demuxed[1]["message"]

    parsed_stats = docker_engine.parse_container_stats_payload({
        "cpu_stats": {"cpu_usage": {"total_usage": 200_000_000, "percpu_usage": [100, 100]}, "system_cpu_usage": 1_000_000_000, "online_cpus": 2},
        "precpu_stats": {"cpu_usage": {"total_usage": 100_000_000}, "system_cpu_usage": 500_000_000},
        "memory_stats": {"usage": 64 * 1024 * 1024, "limit": 256 * 1024 * 1024, "stats": {"inactive_file": 4 * 1024 * 1024}},
    }, container_ref="unit-ctr")
    assert parsed_stats["cpu_percent"] == 40.0
    assert parsed_stats["memory_mb"] == 60.0 and parsed_stats["memory_limit_mb"] == 256.0

    for tpl in ("python-fastapi", "node-express", "go-service", "ai-rag-api"):
        tfiles, tport = docker_engine._render_template_deployment(tpl, f"u-{tpl}")
        assert "Dockerfile" in tfiles and tport in (3000, 8000, 8080)
    ws_df, ws_port = docker_engine._detect_workspace_dockerfile(root)
    assert ws_port in (3000, 8000, 8080)
    tar_blob = docker_engine._create_tar_context(Path(tmp), extra_files={"Dockerfile": "FROM alpine:3.20\n"})
    assert len(tar_blob) > 0
    free_p = docker_engine.allocate_host_port(8100, 8199)
    assert 8100 <= free_p <= 8199

    # deploy_workload unit tests (mocked _docker_request: state dir, pocketshift_net, port range, actionable errors)
    orig_docker_request = docker_engine._docker_request
    try:
        recorded_calls = []
        created_payloads = []
        port_conflict_once = {"pending": True}

        def fake_docker_request(method, path, *, body=None, headers=None, timeout=20.0):
            recorded_calls.append((method, path))
            if path.startswith("/build"):
                return 200, (json.dumps({"stream": "Successfully built abc123\n"}) + "\n").encode("utf-8"), {}
            if path.startswith("/containers/verify-unit-api/json") or path.startswith("/containers/pocketshift-app-verify-unit-api/json"):
                return 404, b'{"message":"No such container"}', {}
            if path.startswith("/containers/json"):
                return 200, b"[]", {}
            if path == "/networks":
                return 200, json.dumps([{"Id": "net1234567890", "Name": "pocketshift_pocketshift_net", "Driver": "bridge", "Scope": "local", "Containers": {}}]).encode("utf-8"), {}
            if path.startswith("/containers/create"):
                created_payloads.append(body)
                return 201, b'{"Id":"unitctr1234567890"}', {}
            if path == "/containers/unitctr1234567890/start":
                if port_conflict_once["pending"]:
                    port_conflict_once["pending"] = False
                    return 500, b'{"message":"driver failed programming external connectivity: Bind for 0.0.0.0:8100 failed: port is already allocated"}', {}
                return 204, b"", {}
            if path.startswith("/containers/unitctr1234567890?force=true"):
                return 204, b"", {}
            return 200, b"{}", {}

        docker_engine._docker_request = fake_docker_request
        dep = docker_engine.deploy_workload("python-fastapi", name="verify-unit-api")
        expected_dir = Path(tmp) / "deployments" / "verify-unit-api"
        assert (expected_dir / "Dockerfile").exists()
        assert (expected_dir / "app" / "main.py").exists()
        assert dep["deploy_dir"] == str(expected_dir)
        assert dep["network"] == "pocketshift_pocketshift_net"
        assert 8100 <= int(dep["host_port"]) <= 8199
        assert len(created_payloads) == 2, "Expected retry after host port conflict"
        assert created_payloads[-1]["HostConfig"]["NetworkMode"] == "pocketshift_pocketshift_net"
        assert db.get_deployed_workload("verify-unit-api") is not None
        db.delete_deployed_workload("verify-unit-api")

        def failing_build_request(method, path, *, body=None, headers=None, timeout=20.0):
            if path.startswith("/build"):
                return 200, (json.dumps({"stream": "Step 1/4\n"}) + "\n" + json.dumps({"error": "pip install failed"}) + "\n").encode("utf-8"), {}
            return 200, b"[]", {}

        docker_engine._docker_request = failing_build_request
        try:
            docker_engine.deploy_workload("python-fastapi", name="verify-fail-build")
            raise AssertionError("Expected DockerEngineError on build failure")
        except docker_engine.DockerEngineError as exc:
            assert exc.status_code == 422, f"Expected 422 on build error, got {exc.status_code}"
            assert exc.code == "DOCKER_BUILD_FAILED"
            assert exc.details and exc.details.get("stage") == "build"

        def failing_start_request(method, path, *, body=None, headers=None, timeout=20.0):
            if path.startswith("/build"):
                return 200, b'{"stream":"ok\\n"}\n', {}
            if path.startswith("/containers/json"):
                return 200, b"[]", {}
            if path.startswith("/containers/pocketshift-app-verify-fail-start/json"):
                return 404, b"{}", {}
            if path == "/networks":
                return 200, json.dumps([{"Id": "n1", "Name": "pocketshift_net", "Driver": "bridge", "Scope": "local", "Containers": {}}]).encode("utf-8"), {}
            if path.startswith("/containers/create"):
                return 201, b'{"Id":"failctr123"}', {}
            if path == "/containers/failctr123/start":
                return 500, b'{"message":"exec format error"}', {}
            if path.startswith("/containers/failctr123?force=true"):
                return 204, b"", {}
            return 200, b"{}", {}

        docker_engine._docker_request = failing_start_request
        try:
            docker_engine.deploy_workload("python-fastapi", name="verify-fail-start")
            raise AssertionError("Expected DockerEngineError on start failure")
        except docker_engine.DockerEngineError as exc:
            assert exc.status_code == 502, f"Expected 502 on start error, got {exc.status_code}"
            assert exc.code == "CONTAINER_START_FAILED"
            assert exc.details and exc.details.get("stage") == "container_start"
    finally:
        docker_engine._docker_request = orig_docker_request

    orig_sock = os.environ.get("POCKETSHIFT_DOCKER_SOCKET")
    os.environ["POCKETSHIFT_DOCKER_SOCKET"] = str(Path(tmp) / "missing-docker.sock")
    try:
        try:
            docker_engine._open_connection(timeout=1.0)
            raise AssertionError("Expected DockerEngineError for missing socket")
        except docker_engine.DockerEngineError as exc:
            assert exc.status_code == 503 and exc.code == "DOCKER_SOCKET_MISSING"
    finally:
        if orig_sock is None:
            os.environ.pop("POCKETSHIFT_DOCKER_SOCKET", None)
        else:
            os.environ["POCKETSHIFT_DOCKER_SOCKET"] = orig_sock

    # Stack installer & cross-service auto-wiring tests
    init_res = stack_manager.run_init(
        defaults=True,
        enable_services=["postgresql", "redis", "localstack", "azurite", "ollama", "mlflow"],
        state_dir=Path(tmp),
    )
    wired_txt = (Path(tmp) / "wired.env").read_text(encoding="utf-8")
    for required_var in (
        "GF_SECURITY_ADMIN_USER=",
        "GF_SECURITY_ADMIN_PASSWORD=",
        "POSTGRES_USER=",
        "POSTGRES_PASSWORD=",
        "DATABASE_URL=",
        "REDIS_URL=",
        "AWS_ENDPOINT_URL=",
        "AZURE_STORAGE_CONNECTION_STRING=",
        "OLLAMA_URL=",
        "MLFLOW_TRACKING_URI=",
        "MLFLOW_BACKEND_STORE_URI=",
        "MLFLOW_DEFAULT_ARTIFACT_ROOT=",
    ):
        assert required_var in wired_txt, f"Missing {required_var} in wired.env"
    assert "postgres:5432/pocketshift" in wired_txt
    assert "s3://mlflow-artifacts/" in wired_txt

    # Auth & RBAC unit tests
    wired_parsed = stack_manager._parse_env_file(Path(tmp) / "wired.env")
    os.environ["POCKETSHIFT_ADMIN_USER"] = wired_parsed["POCKETSHIFT_ADMIN_USER"]
    os.environ["POCKETSHIFT_ADMIN_PASSWORD"] = wired_parsed["POCKETSHIFT_ADMIN_PASSWORD"]
    os.environ["POCKETSHIFT_ADMIN_PASSWORD_HASH"] = wired_parsed["POCKETSHIFT_ADMIN_PASSWORD_HASH"]
    boot = auth.bootstrap_auth()
    assert Path(boot["token_path"]).exists()
    assert (os.stat(boot["token_path"]).st_mode & 0o777) == 0o600
    assert auth.authenticate_user(wired_parsed["POCKETSHIFT_ADMIN_USER"], wired_parsed["POCKETSHIFT_ADMIN_PASSWORD"]) is not None
    viewer_u = auth.create_user("smoke-viewer", "viewer-pass-123", "viewer")
    assert viewer_u["role"] == "viewer"
    assert auth.is_authorized("viewer", "POST", "/api/auth/users")[0] is False
    assert auth.is_authorized("viewer", "POST", "/api/audit")[0] is False
    assert auth.is_authorized("viewer", "GET", "/api/observability/metrics")[0] is True
    assert auth.is_authorized("developer", "POST", "/api/audit")[0] is True
    assert auth.is_authorized("developer", "POST", "/api/auth/users")[0] is False

    # Telemetry & secret redaction tests
    redacted = telemetry.redact_secrets("Authorization: Bearer super_secret_token_123 password=mysecretpass")
    assert "super_secret_token_123" not in redacted and "mysecretpass" not in redacted
    telemetry.emit_log("INFO", "verify", "Telemetry unit smoke check Bearer hidden_tok_999")
    log_res = telemetry.query_logs(level="INFO", component="verify", limit=10)
    assert log_res["returned"] >= 1 and "hidden_tok_999" not in json.dumps(log_res)
    metrics_res = telemetry.get_observability_metrics("15m")
    assert "series" in metrics_res and "audit_score" in metrics_res["series"]
    assert "containers" in metrics_res and "containers_memory_mb" in metrics_res["series"]
    ctr_log_res = telemetry.query_logs(source="container", container="nonexistent-test", limit=10)
    assert ctr_log_res["source"] == "container"

    # Catalog & Diagnostics unit tests
    cat_res = catalog.get_catalog_status("pro")
    assert cat_res["total"] == 7 and all("container_status" in s and "ram_mb" in s and "host_port" in s for s in cat_res["services"])
    oom_sc, oom_pb = diagnostics._classify_inspected_container(
        "crashed-worker",
        {"State": {"Status": "exited", "ExitCode": 137, "OOMKilled": True, "Error": ""}, "RestartCount": 3},
        "killed due to memory pressure",
    )
    assert "OOMKilled" in oom_sc and oom_pb["severity"] == "HIGH"
    live_diag = asyncio.run(diagnostics.diagnose_incident(scenario="live-host"))
    assert "markdown_runbook" in live_diag and "root_cause" in live_diag

    integ_res = telemetry.get_integrations()
    assert any(l["from"] == "mlflow" and l["to"] == "postgresql" for l in integ_res["links"])
    assert any(l["from"] == "mlflow" and l["to"] == "localstack-s3" for l in integ_res["links"])
    assert all("container_status" in s and "host_port" in s for s in integ_res["services"])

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
        assert (Path(scaff["target_dir"]) / ".env.pocketshift").exists()
        assert "DATABASE_URL" in scaff["wired_env_vars"]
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
print("  [PASS] SQLite v4, Docker Engine, Init/Wiring, Auth/RBAC, Telemetry, Diagnostics, Catalog, Scaffolder, Auditor & AI Hub verified")
PY

echo "[6/7] Testing release packaging (./scripts/release.sh v3.0.0)..."
./scripts/release.sh v3.0.0
for artifact in \
  "dist/community/pocketshift" \
  "dist/community/LICENSE" \
  "dist/community/app/docker_engine.py" \
  "dist/community/app/static/console.css" \
  "dist/community/app/static/console.js" \
  "dist/pocketshift-pro-v3.0.0.zip" \
  "dist/branding/logo.svg" \
  "dist/site/logo.svg" \
  "dist/site/index.html" \
  "dist/charts/pocketshift/Chart.yaml"; do
  if [ ! -e "$artifact" ]; then
    echo "  [FAIL] Missing expected release artifact: $artifact" >&2
    exit 1
  fi
done
python3 - <<'PY'
import zipfile

with zipfile.ZipFile("dist/pocketshift-pro-v3.0.0.zip", "r") as zf:
    names = set(zf.namelist())
for expected in (
    "pocketshift-pro-v3.0.0/app/console.html",
    "pocketshift-pro-v3.0.0/app/docker_engine.py",
    "pocketshift-pro-v3.0.0/app/static/console.css",
    "pocketshift-pro-v3.0.0/app/static/console.js",
):
    assert expected in names, f"Missing {expected} in dist/pocketshift-pro-v3.0.0.zip"
PY
echo "  [PASS] All release artifacts (including app/docker_engine.py and app/static/) verified"

echo "[7/7] Live Docker stack verification..."
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  verify_viewer_user="verify-viewer"
  cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    if [ -n "${admin_token:-}" ] && [ -n "${base_url:-}" ]; then
      curl -s -o /dev/null -X DELETE \
        -H "Authorization: Bearer ${admin_token}" \
        "${base_url}/api/auth/users/${verify_viewer_user}" >/dev/null 2>&1 || true
    fi
    ./pocketshift down >/dev/null 2>&1 || true
    exit "$rc"
  }
  trap cleanup EXIT INT TERM

  curl_checked() {
    local label="$1"
    shift
    local body_file status curl_rc
    body_file="$(mktemp)"
    status=""
    curl_rc=0
    status="$(curl -sS -o "$body_file" -w "%{http_code}" "$@")" || curl_rc=$?
    if [ "$curl_rc" -ne 0 ]; then
      echo "  [FAIL] ${label}: curl exited ${curl_rc} (HTTP ${status:-000})" >&2
      if [ -s "$body_file" ]; then
        echo "  Response body:" >&2
        cat "$body_file" >&2
        echo "" >&2
      fi
      rm -f "$body_file"
      return 1
    fi
    if [ -z "$status" ] || [ "$status" -lt 200 ] || [ "$status" -ge 300 ]; then
      echo "  [FAIL] ${label}: HTTP ${status:-000}" >&2
      if [ -s "$body_file" ]; then
        echo "  Response body:" >&2
        cat "$body_file" >&2
        echo "" >&2
      fi
      rm -f "$body_file"
      return 1
    fi
    cat "$body_file"
    rm -f "$body_file"
  }

  delete_verify_viewer() {
    local allow_not_found="${1:-false}"
    local del_code
    del_code="$(curl -s -o /dev/null -w "%{http_code}" -X DELETE \
      -H "Authorization: Bearer ${admin_token}" \
      "${base_url}/api/auth/users/${verify_viewer_user}" || true)"
    if [ "$del_code" = "200" ] || [ "$del_code" = "204" ]; then
      return 0
    fi
    if [ "$allow_not_found" = "true" ] && [ "$del_code" = "404" ]; then
      return 0
    fi
    echo "  [FAIL] DELETE /api/auth/users/${verify_viewer_user} returned HTTP ${del_code}" >&2
    return 1
  }

  ./pocketshift init --defaults
  ./pocketshift up
  load_runtime_env ".pocketshift/runtime.env"
  load_runtime_env ".pocketshift/wired.env"
  docker compose --env-file .pocketshift/runtime.env config -q

  base_url="http://localhost:${POCKETSHIFT_API_PORT}"

  # Verify unauthenticated /api/audit is rejected (401)
  unauth_code="$(curl -s -o /dev/null -w "%{http_code}" "${base_url}/api/audit")"
  if [ "$unauth_code" != "401" ]; then
    echo "  [FAIL] Expected HTTP 401 for unauthenticated /api/audit, got ${unauth_code}" >&2
    exit 1
  fi
  echo "  [PASS] Unauthenticated GET /api/audit -> HTTP 401"

  # Public routes remain accessible
  for endpoint in \
    "/" \
    "/favicon.ico" \
    "/healthz" \
    "/console" \
    "/static/console.css" \
    "/static/console.js" \
    "/metrics"; do
    code="$(curl -s -o /dev/null -w "%{http_code}" "${base_url}${endpoint}")"
    if [ "$code" != "200" ]; then
      echo "  [FAIL] GET ${endpoint} returned HTTP ${code}" >&2
      exit 1
    fi
    echo "  [PASS] Public GET ${endpoint} -> HTTP 200"
  done

  # Login as cluster-admin
  login_payload="$(python3 -c 'import json,os; print(json.dumps({"username": os.environ["POCKETSHIFT_ADMIN_USER"], "password": os.environ["POCKETSHIFT_ADMIN_PASSWORD"]}))')"
  login_resp="$(curl_checked "POST /api/auth/login" -X POST -H "Content-Type: application/json" -d "$login_payload" "${base_url}/api/auth/login")"
  admin_token="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["user"]["role"]=="cluster-admin"; print(d["access_token"])' "$login_resp")"
  echo "  [PASS] POST /api/auth/login (cluster-admin) -> HTTP 200 + token"

  # Create viewer user (deleting any leftover user first) & verify RBAC 403 enforcement
  delete_verify_viewer true
  viewer_pass="ViewerPass!123"
  curl_checked "POST /api/auth/users" -X POST -H "Authorization: Bearer ${admin_token}" -H "Content-Type: application/json" \
    -d "{\"username\":\"${verify_viewer_user}\",\"password\":\"${viewer_pass}\",\"role\":\"viewer\"}" \
    "${base_url}/api/auth/users" >/dev/null
  viewer_login="$(curl_checked "POST /api/auth/login (viewer)" -X POST -H "Content-Type: application/json" \
    -d "{\"username\":\"${verify_viewer_user}\",\"password\":\"${viewer_pass}\"}" \
    "${base_url}/api/auth/login")"
  viewer_token="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["access_token"])' "$viewer_login")"
  viewer_post_code="$(curl -s -o /dev/null -w "%{http_code}" -X POST \
    -H "Authorization: Bearer ${viewer_token}" -H "Content-Type: application/json" \
    -d '{"username":"blocked","password":"Password123","role":"viewer"}' \
    "${base_url}/api/auth/users")"
  if [ "$viewer_post_code" != "403" ]; then
    echo "  [FAIL] Expected HTTP 403 for viewer POST /api/auth/users, got ${viewer_post_code}" >&2
    exit 1
  fi
  echo "  [PASS] Viewer RBAC POST /api/auth/users -> HTTP 403 Forbidden"

  # Verify read-only Observability & Integrations endpoints with viewer token
  obs_metrics="$(curl_checked "GET /api/observability/metrics" -H "Authorization: Bearer ${viewer_token}" "${base_url}/api/observability/metrics?range=15m")"
  obs_logs="$(curl_checked "GET /api/observability/logs" -H "Authorization: Bearer ${viewer_token}" "${base_url}/api/observability/logs?level=ALL&limit=50")"
  obs_integ="$(curl_checked "GET /api/integrations" -H "Authorization: Bearer ${viewer_token}" "${base_url}/api/integrations")"
  python3 - "$obs_metrics" "$obs_logs" "$obs_integ" <<'PY'
import json, sys
m = json.loads(sys.argv[1])
l = json.loads(sys.argv[2])
i = json.loads(sys.argv[3])
assert "series" in m and "audit_score" in m["series"]
assert "items" in l and isinstance(l["items"], list)
assert "services" in i and "links" in i
PY
  echo "  [PASS] GET /api/observability/{metrics,logs} & /api/integrations -> HTTP 200"

  # Clean up temporary viewer user after RBAC/read-only verification
  delete_verify_viewer false
  echo "  [PASS] Cleanup DELETE /api/auth/users/${verify_viewer_user} -> HTTP 200"

  for endpoint in \
    "/api/auth/me" \
    "/api/auth/users" \
    "/api/overview" \
    "/api/system/info" \
    "/api/system/db" \
    "/api/workspace/summary" \
    "/api/workloads" \
    "/api/catalog" \
    "/api/audit" \
    "/api/devops/templates" \
    "/api/cloud/status" \
    "/api/ai/status" \
    "/api/mlops/overview" \
    "/api/history/audits" \
    "/api/history/diagnoses" \
    "/api/history/events"; do
    ep_body="$(mktemp)"
    code="$(curl -s -H "Authorization: Bearer ${admin_token}" -o "$ep_body" -w "%{http_code}" "${base_url}${endpoint}" || true)"
    if [ "$code" != "200" ]; then
      echo "  [FAIL] GET ${endpoint} returned HTTP ${code}" >&2
      if [ -s "$ep_body" ]; then
        echo "  Response body:" >&2
        cat "$ep_body" >&2
        echo "" >&2
      fi
      rm -f "$ep_body"
      exit 1
    fi
    rm -f "$ep_body"
    echo "  [PASS] GET ${endpoint} -> HTTP 200"
  done

  audit_resp="$(curl_checked "POST /api/audit" -H "Authorization: Bearer ${admin_token}" -X POST "${base_url}/api/audit")"
  diag_resp="$(curl_checked "POST /api/diagnose" -H "Authorization: Bearer ${admin_token}" -X POST -H "Content-Type: application/json" -d '{"scenario":"CrashLoopBackOff"}' "${base_url}/api/diagnose")"
  scaff_resp="$(curl_checked "POST /api/devops/scaffold" -H "Authorization: Bearer ${admin_token}" -X POST -H "Content-Type: application/json" -d '{"template":"python-fastapi","app_name":"verify-api"}' "${base_url}/api/devops/scaffold")"
  bp_resp="$(curl_checked "POST /api/devops/blueprints" -H "Authorization: Bearer ${admin_token}" -X POST -H "Content-Type: application/json" -d '{"stack":"python-fastapi","app_name":"verify-bp"}' "${base_url}/api/devops/blueprints")"
  assist_resp="$(curl_checked "POST /api/ai/assist" -H "Authorization: Bearer ${admin_token}" -X POST -H "Content-Type: application/json" -d '{"question":"How to harden Dockerfile?","provider":"auto"}' "${base_url}/api/ai/assist")"
  bench_resp="$(curl_checked "POST /api/mlops/benchmark" -H "Authorization: Bearer ${admin_token}" -X POST -H "Content-Type: application/json" -d '{"experiment_name":"live-verify","provider":"auto"}' "${base_url}/api/mlops/benchmark")"
  mlops_ov="$(curl_checked "GET /api/mlops/overview" -H "Authorization: Bearer ${admin_token}" "${base_url}/api/mlops/overview")"
  metrics_txt="$(curl_checked "GET /metrics" "${base_url}/metrics")"

  hist_audits="$(curl_checked "GET /api/history/audits" -H "Authorization: Bearer ${admin_token}" "${base_url}/api/history/audits?limit=20")"
  hist_diags="$(curl_checked "GET /api/history/diagnoses" -H "Authorization: Bearer ${admin_token}" "${base_url}/api/history/diagnoses?limit=20")"
  sys_info="$(curl_checked "GET /api/system/info" -H "Authorization: Bearer ${admin_token}" "${base_url}/api/system/info")"
  ws_summary="$(curl_checked "GET /api/workspace/summary" -H "Authorization: Bearer ${admin_token}" "${base_url}/api/workspace/summary")"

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

assert si.get("version") == "3.0.0", f"Expected version 3.0.0, got {si.get('version')}"
assert si.get("db", {}).get("healthy") is True, "DB not healthy"
assert si.get("db", {}).get("schema_version") == 4, "Expected schema_version 4"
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
  export_code="$(curl -s -H "Authorization: Bearer ${admin_token}" -D "$export_audit_headers" -o "$export_audit_body" -w "%{http_code}" "${base_url}/api/exports/audit/${aid}?format=markdown")"
  if [ "$export_code" != "200" ] || ! grep -qi "Content-Disposition: attachment" "$export_audit_headers" || ! grep -q "PocketShift Security" "$export_audit_body"; then
    rm -f "$export_audit_headers" "$export_audit_body"
    echo "  [FAIL] Markdown audit export check failed (HTTP $export_code)" >&2
    exit 1
  fi
  rm -f "$export_audit_headers" "$export_audit_body"
  echo "  [PASS] GET /api/exports/audit/${aid}?format=markdown -> HTTP 200 (attachment)"

  diag_export_code="$(curl -s -H "Authorization: Bearer ${admin_token}" -o /dev/null -w "%{http_code}" "${base_url}/api/exports/diagnosis/${did}?format=markdown")"
  if [ "$diag_export_code" != "200" ]; then
    echo "  [FAIL] GET /api/exports/diagnosis/${did}?format=markdown returned HTTP ${diag_export_code}" >&2
    exit 1
  fi
  echo "  [PASS] GET /api/exports/diagnosis/${did}?format=markdown -> HTTP 200"

  # Live Docker v3 workload deployment, /healthz check, real logs & cleanup
  workloads_inv="$(curl_checked "GET /api/workloads" -H "Authorization: Bearer ${admin_token}" "${base_url}/api/workloads")"
  python3 - "$workloads_inv" <<'PY'
import json, sys
inv = json.loads(sys.argv[1])
assert inv.get("docker_available") is True, f"Docker unavailable inside control-plane: {inv}"
PY

  deploy_resp="$(curl_checked "POST /api/workloads/deploy" -H "Authorization: Bearer ${admin_token}" -X POST -H "Content-Type: application/json" -d '{"template":"python-fastapi","name":"verify-live-api"}' "${base_url}/api/workloads/deploy")"
  live_port="$(python3 - "$deploy_resp" <<'PY'
import json, pathlib, sys
d = json.loads(sys.argv[1])
port = int(d.get("host_port") or 0)
assert 8100 <= port <= 8199, f"Expected host_port in 8100-8199, got {d}"
assert "pocketshift_net" in str(d.get("network", "")), f"Expected pocketshift_net attachment, got {d}"
assert pathlib.Path(".pocketshift/deployments/verify-live-api/Dockerfile").exists(), "Missing host-mapped .pocketshift/deployments/verify-live-api/Dockerfile"
print(port)
PY
)"
  wl_ready=0
  wl_last_code="000"
  wl_last_rc=0
  wl_last_body_file="$(mktemp)"
  for _i in $(seq 1 30); do
    wl_last_rc=0
    wl_last_code="$(curl -sS -o "$wl_last_body_file" -w "%{http_code}" "http://localhost:${live_port}/healthz")" || wl_last_rc=$?
    if [ "$wl_last_rc" -eq 0 ] && [ "$wl_last_code" -ge 200 ] && [ "$wl_last_code" -lt 300 ]; then
      wl_ready=1
      break
    fi
    sleep 1
  done
  if [ "$wl_ready" -ne 1 ]; then
    echo "  [FAIL] Deployed workload verify-live-api did not respond on http://localhost:${live_port}/healthz (curl_rc=${wl_last_rc}, HTTP ${wl_last_code})" >&2
    if [ -s "$wl_last_body_file" ]; then
      echo "  Last /healthz response body:" >&2
      cat "$wl_last_body_file" >&2
      echo "" >&2
    fi
    rm -f "$wl_last_body_file"
    echo "  Workload container logs:" >&2
    curl -sS -H "Authorization: Bearer ${admin_token}" "${base_url}/api/workloads/verify-live-api/logs?tail=50" >&2 || true
    echo "" >&2
    exit 1
  fi
  rm -f "$wl_last_body_file"
  echo "  [PASS] Live workload deployed and /healthz -> HTTP ${wl_last_code} on port ${live_port}"

  wl_logs="$(curl_checked "GET /api/workloads/verify-live-api/logs" -H "Authorization: Bearer ${admin_token}" "${base_url}/api/workloads/verify-live-api/logs?tail=50")"
  python3 - "$wl_logs" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert "container" in d and "lines" in d, f"Unexpected logs payload: {d}"
PY
  echo "  [PASS] GET /api/workloads/verify-live-api/logs -> HTTP 200"

  ./pocketshift ps >/dev/null
  ./pocketshift logs verify-live-api 20 >/dev/null
  ./pocketshift diagnose-live >/dev/null
  curl_checked "DELETE /api/workloads/verify-live-api" -H "Authorization: Bearer ${admin_token}" -X DELETE "${base_url}/api/workloads/verify-live-api" >/dev/null
  echo "  [PASS] Removed live test workload verify-live-api"

  ./pocketshift new-app
  ./pocketshift scaffold python-fastapi verify-cli-app
  ./pocketshift audit
  ./pocketshift ai-status
  ./pocketshift mlops-demo
  ./pocketshift history
  ./pocketshift export-audit
  ./pocketshift demo
  ./pocketshift down
  trap - EXIT INT TERM
  echo "  [PASS] Live Docker stack checks passed"
else
  echo "  [SKIP] Docker daemon is not reachable in this environment; skipping live container up/HTTP/demo/down tests."
fi

echo "=== Verification Suite Completed ==="
