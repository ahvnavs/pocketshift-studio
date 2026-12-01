"""Lightweight SQLite persistence & PostgreSQL readiness layer for PocketShift v3.0."""

from __future__ import annotations

import datetime
import json
import os
import socket
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


SCHEMA_VERSION = 4

MIGRATIONS: list[tuple[int, str, list[str]]] = [
    (
        1,
        "Initial PocketShift v2.0 schema (audit_runs, diagnoses, apps, activity_events)",
        [
            """
            CREATE TABLE IF NOT EXISTS audit_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                env_state TEXT NOT NULL,
                score INTEGER NOT NULL,
                high_count INTEGER NOT NULL DEFAULT 0,
                medium_count INTEGER NOT NULL DEFAULT 0,
                low_count INTEGER NOT NULL DEFAULT 0,
                scanned_files INTEGER NOT NULL DEFAULT 0,
                findings_json TEXT NOT NULL,
                markdown_report TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS diagnoses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                scenario TEXT NOT NULL,
                severity TEXT NOT NULL,
                source TEXT NOT NULL,
                root_cause TEXT NOT NULL,
                beginner_guide TEXT NOT NULL,
                engineer_runbook TEXT NOT NULL,
                markdown_runbook TEXT NOT NULL,
                llm_enriched INTEGER NOT NULL DEFAULT 0
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS apps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                stack TEXT NOT NULL DEFAULT '',
                mode TEXT NOT NULL DEFAULT 'registered',
                path TEXT NOT NULL DEFAULT '',
                port INTEGER,
                status TEXT NOT NULL DEFAULT 'registered',
                created_at TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}'
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS activity_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                category TEXT NOT NULL,
                level TEXT NOT NULL DEFAULT 'info',
                title TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT ''
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_audit_runs_created ON audit_runs(created_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_diagnoses_created ON diagnoses(created_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_events_category ON activity_events(category, id DESC)",
        ],
    ),
    (
        2,
        "Sprint 2 MLOps tracking tables (ml_experiments, ml_runs)",
        [
            """
            CREATE TABLE IF NOT EXISTS ml_experiments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT ''
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS ml_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                experiment_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                model_name TEXT NOT NULL,
                provider TEXT NOT NULL,
                prompt_preview TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                score REAL NOT NULL,
                status TEXT NOT NULL DEFAULT 'completed',
                params_json TEXT NOT NULL DEFAULT '{}',
                metrics_json TEXT NOT NULL DEFAULT '{}',
                FOREIGN KEY(experiment_id) REFERENCES ml_experiments(id) ON DELETE CASCADE
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_ml_runs_experiment ON ml_runs(experiment_id, id DESC)",
            "CREATE INDEX IF NOT EXISTS idx_ml_runs_created ON ml_runs(created_at DESC)",
        ],
    ),
    (
        3,
        "Sprint 4 IAM & RBAC tables (users, sessions)",
        [
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'viewer',
                created_at TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                role TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                label TEXT NOT NULL DEFAULT 'session',
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)",
            "CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)",
        ],
    ),
    (
        4,
        "PocketShift v3.0 real Docker workload persistence (deployed_workloads)",
        [
            """
            CREATE TABLE IF NOT EXISTS deployed_workloads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                template TEXT NOT NULL,
                source_type TEXT NOT NULL DEFAULT 'template',
                source_path TEXT NOT NULL DEFAULT '',
                image TEXT NOT NULL,
                container_id TEXT NOT NULL DEFAULT '',
                container_name TEXT NOT NULL,
                host_port INTEGER NOT NULL,
                container_port INTEGER NOT NULL,
                url TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'running',
                wired_env_keys_json TEXT NOT NULL DEFAULT '[]',
                deploy_dir TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
            "CREATE INDEX IF NOT EXISTS idx_deployed_workloads_updated ON deployed_workloads(updated_at DESC)",
        ],
    ),
]


def utcnow_iso() -> str:
    """Return current UTC timestamp in ISO-8601 Z format."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def get_state_dir() -> Path:
    """Return runtime state directory (/state in container, .pocketshift locally)."""
    override = os.environ.get("POCKETSHIFT_STATE_DIR", "").strip()
    if override:
        return Path(override)
    if Path("/state").exists():
        return Path("/state")
    return Path(".pocketshift")


def get_db_path() -> Path:
    """Return SQLite database file path inside the state directory."""
    db_url = os.environ.get("POCKETSHIFT_DB_URL", "").strip()
    if db_url.startswith("sqlite:///"):
        raw = db_url[len("sqlite:///"):]
        if raw and raw != ":memory:":
            return Path(raw)
    return get_state_dir() / "pocketshift.db"


def _connect() -> sqlite3.Connection:
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def get_connection() -> sqlite3.Connection:
    """Return a configured SQLite connection for Control Plane modules."""
    return _connect()


def init_db() -> bool:
    """Initialize SQLite schema and apply pending migrations idempotently."""
    try:
        db_path = get_db_path()
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with _connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL,
                    description TEXT NOT NULL
                )
                """
            )
            applied = {
                row["version"]
                for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            for version, description, statements in MIGRATIONS:
                if version in applied:
                    continue
                for stmt in statements:
                    conn.execute(stmt)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at, description) VALUES (?, ?, ?)",
                    (version, utcnow_iso(), description),
                )
            conn.commit()
        try:
            os.chmod(db_path, 0o664)
        except OSError:
            pass
        return True
    except (OSError, sqlite3.Error):
        return False


def _probe_tcp(host: str, port: int, timeout: float = 0.15) -> bool:
    if not host or port <= 0:
        return False
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _parse_db_url() -> dict[str, Any]:
    db_url = os.environ.get("POCKETSHIFT_DB_URL", "").strip()
    if not db_url:
        return {
            "configured": False,
            "scheme": "sqlite",
            "is_postgres": False,
            "host": None,
            "port": None,
            "database": None,
        }
    parsed = urlparse(db_url)
    scheme = (parsed.scheme or "sqlite").lower()
    is_pg = scheme in {"postgres", "postgresql"} or scheme.startswith("postgresql+")
    return {
        "configured": True,
        "scheme": "postgresql" if is_pg else scheme,
        "is_postgres": is_pg,
        "host": parsed.hostname or ("postgres" if is_pg else None),
        "port": parsed.port or (5432 if is_pg else None),
        "database": parsed.path.lstrip("/") if parsed.path else None,
    }


def get_counts() -> dict[str, int]:
    """Return persisted row counts across all core, MLOps, and IAM tables."""
    defaults = {
        "audit_runs": 0,
        "diagnoses": 0,
        "apps": 0,
        "activity_events": 0,
        "ml_experiments": 0,
        "ml_runs": 0,
        "users": 0,
        "sessions": 0,
        "deployed_workloads": 0,
    }
    try:
        with _connect() as conn:
            for table in defaults:
                try:
                    row = conn.execute(f"SELECT COUNT(*) AS cnt FROM {table}").fetchone()
                    defaults[table] = int(row["cnt"]) if row else 0
                except sqlite3.Error:
                    defaults[table] = 0
    except (OSError, sqlite3.Error):
        pass
    return defaults


def get_db_status() -> dict[str, Any]:
    """Return SQLite health, schema version, and PostgreSQL config readiness."""
    db_path = get_db_path()
    sqlite_healthy = False
    sqlite_writable = False
    schema_version = 0

    try:
        with _connect() as conn:
            conn.execute("SELECT 1").fetchone()
            sqlite_healthy = True
            row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
            schema_version = int(row["v"]) if row and row["v"] is not None else 0
            sqlite_writable = os.access(db_path, os.W_OK) if db_path.exists() else os.access(db_path.parent, os.W_OK)
    except (OSError, sqlite3.Error):
        sqlite_healthy = False
        sqlite_writable = False

    url_info = _parse_db_url()
    pg_catalog_host = os.environ.get("POCKETSHIFT_POSTGRES_HOST", "postgres")
    pg_catalog_port = int(os.environ.get("POCKETSHIFT_POSTGRES_PORT", "5432"))
    pg_catalog_running = _probe_tcp(pg_catalog_host, pg_catalog_port)

    if url_info["is_postgres"] and url_info["host"]:
        pg_reachable = _probe_tcp(url_info["host"], int(url_info["port"] or 5432))
        pg_target = f"{url_info['host']}:{url_info['port'] or 5432}/{url_info['database'] or 'pocketshift'}"
    else:
        pg_reachable = pg_catalog_running
        pg_target = f"{pg_catalog_host}:{pg_catalog_port}" if pg_catalog_running else None

    pg_ready = bool(pg_catalog_running or (url_info["is_postgres"] and pg_reachable))

    if url_info["is_postgres"] and pg_reachable:
        note = "PostgreSQL endpoint reachable and POCKETSHIFT_DB_URL configured; SQLite local store remains active for zero-dependency persistence."
    elif url_info["is_postgres"]:
        note = "POCKETSHIFT_DB_URL targets PostgreSQL, which is currently unreachable; using built-in SQLite store."
    elif pg_catalog_running:
        note = "PostgreSQL catalog service is running and ready; set POCKETSHIFT_DB_URL to target it."
    else:
        note = "Using built-in SQLite at /state/pocketshift.db (0 extra container RAM)."

    return {
        "healthy": sqlite_healthy,
        "backend": "sqlite",
        "configured_backend": "postgresql" if url_info["is_postgres"] else "sqlite",
        "sqlite_path": str(db_path),
        "sqlite_writable": sqlite_writable,
        "schema_version": schema_version,
        "db_url_configured": url_info["configured"],
        "db_url_scheme": url_info["scheme"],
        "postgresql_catalog_installed": pg_catalog_running,
        "postgresql_reachable": pg_reachable,
        "postgresql_ready": pg_ready,
        "postgresql_target": pg_target,
        "status_message": note,
        "counts": get_counts(),
    }


def record_event(category: str, title: str, details: str = "", level: str = "info") -> int:
    """Persist an activity event and return its row ID."""
    created_at = utcnow_iso()
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO activity_events (created_at, category, level, title, details)
            VALUES (?, ?, ?, ?, ?)
            """,
            (created_at, category, level, title, details),
        )
        conn.commit()
        return int(cur.lastrowid or 0)


def save_audit_run(env_state: str, audit_result: dict[str, Any]) -> tuple[int, str]:
    """Persist an audit scan result and log an activity event."""
    created_at = utcnow_iso()
    summary = audit_result.get("summary", {})
    score = int(audit_result.get("score", 100))
    high_count = int(summary.get("HIGH", 0))
    medium_count = int(summary.get("MEDIUM", 0))
    low_count = int(summary.get("LOW", 0))
    scanned_files = int(audit_result.get("scanned_files", 0))
    findings_json = json.dumps(audit_result.get("findings", []))
    markdown_report = str(audit_result.get("markdown_report", ""))

    init_db()
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO audit_runs (
                created_at, env_state, score, high_count, medium_count, low_count,
                scanned_files, findings_json, markdown_report
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                env_state,
                score,
                high_count,
                medium_count,
                low_count,
                scanned_files,
                findings_json,
                markdown_report,
            ),
        )
        audit_id = int(cur.lastrowid or 0)
        level = "warn" if high_count > 0 else "info"
        conn.execute(
            """
            INSERT INTO activity_events (created_at, category, level, title, details)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                created_at,
                "audit",
                level,
                f"Workspace audit #{audit_id} scored {score}/100",
                f"scanned={scanned_files}, HIGH={high_count}, MEDIUM={medium_count}, LOW={low_count}",
            ),
        )
        conn.commit()
    return audit_id, created_at


def save_diagnosis(source: str, result: dict[str, Any]) -> tuple[int, str]:
    """Persist an incident diagnosis runbook and log an activity event."""
    created_at = utcnow_iso()
    scenario = str(result.get("scenario", "CustomLogAnalysis"))
    severity = str(result.get("severity", "MEDIUM"))
    root_cause = str(result.get("root_cause", ""))
    beginner_guide = str(result.get("beginner_guide", ""))
    engineer_runbook = json.dumps(
        {
            "engineer_commands": result.get("engineer_commands", []),
            "checklist": result.get("checklist", []),
        }
    )
    markdown_runbook = str(result.get("markdown_runbook", ""))
    llm_enriched = 1 if result.get("ollama_used") else 0

    init_db()
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO diagnoses (
                created_at, scenario, severity, source, root_cause,
                beginner_guide, engineer_runbook, markdown_runbook, llm_enriched
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                scenario,
                severity,
                source,
                root_cause,
                beginner_guide,
                engineer_runbook,
                markdown_runbook,
                llm_enriched,
            ),
        )
        diag_id = int(cur.lastrowid or 0)
        level = "warn" if severity == "HIGH" else "info"
        conn.execute(
            """
            INSERT INTO activity_events (created_at, category, level, title, details)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                created_at,
                "diagnose",
                level,
                f"Diagnosed {scenario} (#{diag_id})",
                f"severity={severity}, source={source}, llm_enriched={bool(llm_enriched)}",
            ),
        )
        conn.commit()
    return diag_id, created_at


def sync_apps_from_json() -> list[dict[str, Any]]:
    """Synchronize the apps SQLite table with .pocketshift/apps.json."""
    state_dir = get_state_dir()
    apps_file = state_dir / "apps.json"
    raw_items: list[dict[str, Any]] = []
    if apps_file.exists():
        try:
            loaded = json.loads(apps_file.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                raw_items = [item for item in loaded if isinstance(item, dict) and item.get("name")]
        except (OSError, json.JSONDecodeError):
            raw_items = []

    init_db()
    with _connect() as conn:
        existing_rows = {
            row["name"]: dict(row)
            for row in conn.execute("SELECT * FROM apps").fetchall()
        }
        seen_names: set[str] = set()
        for item in raw_items:
            name = str(item["name"])
            seen_names.add(name)
            stack = str(item.get("stack", ""))
            mode = str(item.get("mode", "registered"))
            path = str(item.get("path", ""))
            raw_port = item.get("port")
            port = int(raw_port) if isinstance(raw_port, int) or (isinstance(raw_port, str) and raw_port.isdigit()) else None
            status = str(item.get("status", "registered"))
            created_at = str(item.get("registered_at") or item.get("created_at") or utcnow_iso())
            metadata_json = json.dumps(item)

            prev = existing_rows.get(name)
            if prev is None:
                conn.execute(
                    """
                    INSERT INTO apps (name, stack, mode, path, port, status, created_at, metadata_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (name, stack, mode, path, port, status, created_at, metadata_json),
                )
                conn.execute(
                    """
                    INSERT INTO activity_events (created_at, category, level, title, details)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        utcnow_iso(),
                        "new-app",
                        "info",
                        f"Registered app '{name}' ({mode})",
                        f"stack={stack or 'custom'}, path={path}",
                    ),
                )
            elif (
                prev.get("created_at") != created_at
                or prev.get("stack") != stack
                or prev.get("mode") != mode
                or prev.get("path") != path
            ):
                conn.execute(
                    """
                    UPDATE apps
                    SET stack = ?, mode = ?, path = ?, port = ?, status = ?, created_at = ?, metadata_json = ?
                    WHERE name = ?
                    """,
                    (stack, mode, path, port, status, created_at, metadata_json, name),
                )
                if prev.get("created_at") != created_at:
                    conn.execute(
                        """
                        INSERT INTO activity_events (created_at, category, level, title, details)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            utcnow_iso(),
                            "new-app",
                            "info",
                            f"Updated app '{name}' ({mode})",
                            f"stack={stack or 'custom'}, path={path}",
                        ),
                    )

        if apps_file.exists():
            for existing_name in existing_rows:
                if existing_name not in seen_names:
                    conn.execute("DELETE FROM apps WHERE name = ?", (existing_name,))
        conn.commit()

    return raw_items


def list_apps() -> list[dict[str, Any]]:
    """Return apps synced from .pocketshift/apps.json and stored in SQLite."""
    sync_apps_from_json()
    try:
        with _connect() as conn:
            rows = conn.execute("SELECT * FROM apps ORDER BY id ASC").fetchall()
            result: list[dict[str, Any]] = []
            for row in rows:
                meta: dict[str, Any] = {}
                try:
                    meta = json.loads(row["metadata_json"])
                except json.JSONDecodeError:
                    meta = {}
                result.append(
                    {
                        "id": int(row["id"]),
                        "name": row["name"],
                        "stack": row["stack"],
                        "mode": row["mode"],
                        "path": row["path"],
                        "port": row["port"],
                        "status": row["status"],
                        "created_at": row["created_at"],
                        "registered_at": meta.get("registered_at", row["created_at"]),
                    }
                )
            return result
    except (OSError, sqlite3.Error):
        return []


def list_audit_runs(limit: int = 20) -> tuple[list[dict[str, Any]], int]:
    """Return recent persisted audit runs (newest first) and total count."""
    init_db()
    with _connect() as conn:
        total_row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_runs").fetchone()
        total = int(total_row["cnt"]) if total_row else 0
        rows = conn.execute(
            """
            SELECT id, created_at, env_state, score, high_count, medium_count, low_count,
                   scanned_files, findings_json
            FROM audit_runs
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            try:
                findings = json.loads(row["findings_json"])
            except json.JSONDecodeError:
                findings = []
            items.append(
                {
                    "id": int(row["id"]),
                    "created_at": row["created_at"],
                    "env_state": row["env_state"],
                    "score": int(row["score"]),
                    "high_count": int(row["high_count"]),
                    "medium_count": int(row["medium_count"]),
                    "low_count": int(row["low_count"]),
                    "scanned_files": int(row["scanned_files"]),
                    "findings_count": len(findings),
                }
            )
        return items, total


def get_audit_run(audit_id: int) -> dict[str, Any] | None:
    """Return full persisted audit run by ID, or None if not found."""
    init_db()
    with _connect() as conn:
        row = conn.execute("SELECT * FROM audit_runs WHERE id = ?", (audit_id,)).fetchone()
        if row is None:
            return None
        return _hydrate_audit_row(row)


def get_latest_audit_run() -> dict[str, Any] | None:
    """Return the most recent persisted audit run, or None if none exist."""
    init_db()
    with _connect() as conn:
        row = conn.execute("SELECT * FROM audit_runs ORDER BY id DESC LIMIT 1").fetchone()
        if row is None:
            return None
        return _hydrate_audit_row(row)


def _hydrate_audit_row(row: sqlite3.Row) -> dict[str, Any]:
    try:
        findings = json.loads(row["findings_json"])
    except json.JSONDecodeError:
        findings = []
    return {
        "id": int(row["id"]),
        "created_at": row["created_at"],
        "env_state": row["env_state"],
        "score": int(row["score"]),
        "high_count": int(row["high_count"]),
        "medium_count": int(row["medium_count"]),
        "low_count": int(row["low_count"]),
        "scanned_files": int(row["scanned_files"]),
        "summary": {
            "HIGH": int(row["high_count"]),
            "MEDIUM": int(row["medium_count"]),
            "LOW": int(row["low_count"]),
        },
        "findings": findings,
        "markdown_report": row["markdown_report"],
    }


def list_diagnoses(limit: int = 20) -> tuple[list[dict[str, Any]], int]:
    """Return recent persisted diagnoses (newest first) and total count."""
    init_db()
    with _connect() as conn:
        total_row = conn.execute("SELECT COUNT(*) AS cnt FROM diagnoses").fetchone()
        total = int(total_row["cnt"]) if total_row else 0
        rows = conn.execute(
            "SELECT * FROM diagnoses ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        items = [_hydrate_diagnosis_row(row) for row in rows]
        return items, total


def get_diagnosis(diagnosis_id: int) -> dict[str, Any] | None:
    """Return a single persisted diagnosis by ID, or None."""
    init_db()
    with _connect() as conn:
        row = conn.execute("SELECT * FROM diagnoses WHERE id = ?", (diagnosis_id,)).fetchone()
        if row is None:
            return None
        return _hydrate_diagnosis_row(row)


def _hydrate_diagnosis_row(row: sqlite3.Row) -> dict[str, Any]:
    commands: list[str] = []
    checklist: list[str] = []
    try:
        parsed = json.loads(row["engineer_runbook"])
        if isinstance(parsed, dict):
            commands = list(parsed.get("engineer_commands", []))
            checklist = list(parsed.get("checklist", []))
    except json.JSONDecodeError:
        pass
    return {
        "id": int(row["id"]),
        "created_at": row["created_at"],
        "scenario": row["scenario"],
        "severity": row["severity"],
        "source": row["source"],
        "root_cause": row["root_cause"],
        "beginner_guide": row["beginner_guide"],
        "engineer_commands": commands,
        "checklist": checklist,
        "markdown_runbook": row["markdown_runbook"],
        "llm_enriched": bool(row["llm_enriched"]),
    }


def list_events(limit: int = 50, category: str | None = None) -> tuple[list[dict[str, Any]], int, int]:
    """Return recent activity events, total count, and latest event ID."""
    init_db()
    with _connect() as conn:
        latest_row = conn.execute("SELECT MAX(id) AS max_id FROM activity_events").fetchone()
        latest_id = int(latest_row["max_id"]) if latest_row and latest_row["max_id"] is not None else 0

        if category:
            total_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM activity_events WHERE category = ?",
                (category,),
            ).fetchone()
            rows = conn.execute(
                "SELECT * FROM activity_events WHERE category = ? ORDER BY id DESC LIMIT ?",
                (category, limit),
            ).fetchall()
        else:
            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM activity_events").fetchone()
            rows = conn.execute(
                "SELECT * FROM activity_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()

        total = int(total_row["cnt"]) if total_row else 0
        items = [
            {
                "id": int(row["id"]),
                "created_at": row["created_at"],
                "category": row["category"],
                "level": row["level"],
                "title": row["title"],
                "details": row["details"],
            }
            for row in rows
        ]
        return items, total, latest_id


def get_latest_event_snapshot() -> dict[str, Any]:
    """Return latest activity event ID and summary for SSE heartbeats."""
    try:
        with _connect() as conn:
            row = conn.execute(
                "SELECT id, created_at, category, level, title FROM activity_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if row is None:
                return {"latest_event_id": 0, "latest_event": None}
            return {
                "latest_event_id": int(row["id"]),
                "latest_event": {
                    "id": int(row["id"]),
                    "created_at": row["created_at"],
                    "category": row["category"],
                    "level": row["level"],
                    "title": row["title"],
                },
            }
    except (OSError, sqlite3.Error):
        return {"latest_event_id": 0, "latest_event": None}


def ensure_ml_experiment(name: str, description: str = "") -> dict[str, Any]:
    """Get or create an MLOps experiment by unique name."""
    clean_name = (name or "pocketshift-default").strip() or "pocketshift-default"
    init_db()
    with _connect() as conn:
        row = conn.execute(
            "SELECT id, name, created_at, description FROM ml_experiments WHERE name = ?",
            (clean_name,),
        ).fetchone()
        if row is not None:
            return {
                "id": int(row["id"]),
                "name": row["name"],
                "created_at": row["created_at"],
                "description": row["description"],
            }
        created_at = utcnow_iso()
        cur = conn.execute(
            "INSERT INTO ml_experiments (name, created_at, description) VALUES (?, ?, ?)",
            (clean_name, created_at, description or f"PocketShift experiment '{clean_name}'"),
        )
        conn.commit()
        return {
            "id": int(cur.lastrowid or 0),
            "name": clean_name,
            "created_at": created_at,
            "description": description or f"PocketShift experiment '{clean_name}'",
        }


def save_ml_run(
    *,
    experiment_name: str,
    model_name: str,
    provider: str,
    prompt_preview: str,
    latency_ms: float,
    score: float,
    status: str = "completed",
    params: dict[str, Any] | None = None,
    metrics: dict[str, Any] | None = None,
    experiment_description: str = "",
) -> dict[str, Any]:
    """Persist an MLOps evaluation or model run and emit an activity event."""
    exp = ensure_ml_experiment(experiment_name, description=experiment_description)
    created_at = utcnow_iso()
    clean_preview = (prompt_preview or "")[:180]
    params_json = json.dumps(params or {})
    metrics_json = json.dumps(metrics or {})

    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO ml_runs (
                experiment_id, created_at, model_name, provider, prompt_preview,
                latency_ms, score, status, params_json, metrics_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                exp["id"],
                created_at,
                model_name,
                provider,
                clean_preview,
                round(float(latency_ms), 2),
                round(float(score), 4),
                status,
                params_json,
                metrics_json,
            ),
        )
        run_id = int(cur.lastrowid or 0)
        conn.execute(
            """
            INSERT INTO activity_events (created_at, category, level, title, details)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                created_at,
                "mlops",
                "info",
                f"MLOps run #{run_id} ({model_name}) scored {round(float(score), 2)}",
                f"experiment={exp['name']}, provider={provider}, latency_ms={round(float(latency_ms), 2)}",
            ),
        )
        conn.commit()

    return {
        "id": run_id,
        "experiment_id": exp["id"],
        "experiment_name": exp["name"],
        "created_at": created_at,
        "model_name": model_name,
        "provider": provider,
        "prompt_preview": clean_preview,
        "latency_ms": round(float(latency_ms), 2),
        "score": round(float(score), 4),
        "status": status,
        "params": params or {},
        "metrics": metrics or {},
    }


def _hydrate_ml_run_row(row: sqlite3.Row) -> dict[str, Any]:
    try:
        params = json.loads(row["params_json"])
    except json.JSONDecodeError:
        params = {}
    try:
        metrics = json.loads(row["metrics_json"])
    except json.JSONDecodeError:
        metrics = {}
    return {
        "id": int(row["id"]),
        "experiment_id": int(row["experiment_id"]),
        "experiment_name": row["experiment_name"],
        "created_at": row["created_at"],
        "model_name": row["model_name"],
        "provider": row["provider"],
        "prompt_preview": row["prompt_preview"],
        "latency_ms": float(row["latency_ms"]),
        "score": float(row["score"]),
        "status": row["status"],
        "params": params,
        "metrics": metrics,
    }


def list_ml_experiments() -> list[dict[str, Any]]:
    """Return all MLOps experiments with run counts."""
    init_db()
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT e.id, e.name, e.created_at, e.description,
                   COUNT(r.id) AS run_count,
                   MAX(r.created_at) AS last_run_at,
                   AVG(r.score) AS avg_score
            FROM ml_experiments e
            LEFT JOIN ml_runs r ON r.experiment_id = e.id
            GROUP BY e.id
            ORDER BY e.id DESC
            """
        ).fetchall()
        return [
            {
                "id": int(row["id"]),
                "name": row["name"],
                "created_at": row["created_at"],
                "description": row["description"],
                "run_count": int(row["run_count"] or 0),
                "last_run_at": row["last_run_at"],
                "avg_score": round(float(row["avg_score"]), 4) if row["avg_score"] is not None else None,
            }
            for row in rows
        ]


def list_ml_runs(limit: int = 25, experiment_name: str | None = None) -> tuple[list[dict[str, Any]], int]:
    """Return recent persisted MLOps runs and total count."""
    init_db()
    with _connect() as conn:
        if experiment_name:
            total_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM ml_runs r
                JOIN ml_experiments e ON e.id = r.experiment_id
                WHERE e.name = ?
                """,
                (experiment_name,),
            ).fetchone()
            rows = conn.execute(
                """
                SELECT r.*, e.name AS experiment_name
                FROM ml_runs r
                JOIN ml_experiments e ON e.id = r.experiment_id
                WHERE e.name = ?
                ORDER BY r.id DESC
                LIMIT ?
                """,
                (experiment_name, limit),
            ).fetchall()
        else:
            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM ml_runs").fetchone()
            rows = conn.execute(
                """
                SELECT r.*, e.name AS experiment_name
                FROM ml_runs r
                JOIN ml_experiments e ON e.id = r.experiment_id
                ORDER BY r.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        total = int(total_row["cnt"]) if total_row else 0
        return [_hydrate_ml_run_row(r) for r in rows], total


def get_mlops_summary(limit: int = 20) -> dict[str, Any]:
    """Return aggregated MLOps experiments, recent runs, average latency, and best run."""
    init_db()
    experiments = list_ml_experiments()
    recent_runs, total_runs = list_ml_runs(limit=limit)
    with _connect() as conn:
        agg = conn.execute(
            "SELECT AVG(latency_ms) AS avg_lat, AVG(score) AS avg_score FROM ml_runs"
        ).fetchone()
        best_row = conn.execute(
            """
            SELECT r.*, e.name AS experiment_name
            FROM ml_runs r
            JOIN ml_experiments e ON e.id = r.experiment_id
            ORDER BY r.score DESC, r.latency_ms ASC, r.id DESC
            LIMIT 1
            """
        ).fetchone()
    avg_latency = round(float(agg["avg_lat"]), 2) if agg and agg["avg_lat"] is not None else 0.0
    avg_score = round(float(agg["avg_score"]), 4) if agg and agg["avg_score"] is not None else 0.0
    best_run = _hydrate_ml_run_row(best_row) if best_row is not None else None
    return {
        "total_experiments": len(experiments),
        "total_runs": total_runs,
        "avg_latency_ms": avg_latency,
        "avg_score": avg_score,
        "best_run": best_run,
        "experiments": experiments,
        "recent_runs": recent_runs,
    }


def _hydrate_workload_row(row: sqlite3.Row) -> dict[str, Any]:
    try:
        wired_keys = json.loads(row["wired_env_keys_json"])
    except json.JSONDecodeError:
        wired_keys = []
    return {
        "id": int(row["id"]),
        "name": row["name"],
        "template": row["template"],
        "source_type": row["source_type"],
        "source_path": row["source_path"],
        "image": row["image"],
        "container_id": row["container_id"],
        "container_name": row["container_name"],
        "host_port": int(row["host_port"]),
        "container_port": int(row["container_port"]),
        "url": row["url"],
        "status": row["status"],
        "wired_env_keys": wired_keys if isinstance(wired_keys, list) else [],
        "deploy_dir": row["deploy_dir"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def upsert_deployed_workload(
    *,
    name: str,
    template: str,
    source_type: str,
    source_path: str,
    image: str,
    container_id: str,
    container_name: str,
    host_port: int,
    container_port: int,
    url: str,
    status: str = "running",
    wired_env_keys: list[str] | None = None,
    deploy_dir: str = "",
) -> dict[str, Any]:
    """Insert or update a deployed real Docker workload in SQLite."""
    init_db()
    now_iso = utcnow_iso()
    keys_json = json.dumps(list(wired_env_keys or []))
    with _connect() as conn:
        existing = conn.execute(
            "SELECT id, created_at FROM deployed_workloads WHERE name = ?",
            (name,),
        ).fetchone()
        if existing is None:
            cur = conn.execute(
                """
                INSERT INTO deployed_workloads (
                    name, template, source_type, source_path, image, container_id,
                    container_name, host_port, container_port, url, status,
                    wired_env_keys_json, deploy_dir, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name, template, source_type, source_path, image, container_id,
                    container_name, int(host_port), int(container_port), url, status,
                    keys_json, deploy_dir, now_iso, now_iso,
                ),
            )
            wid = int(cur.lastrowid or 0)
        else:
            wid = int(existing["id"])
            conn.execute(
                """
                UPDATE deployed_workloads
                SET template = ?, source_type = ?, source_path = ?, image = ?,
                    container_id = ?, container_name = ?, host_port = ?,
                    container_port = ?, url = ?, status = ?,
                    wired_env_keys_json = ?, deploy_dir = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    template, source_type, source_path, image,
                    container_id, container_name, int(host_port),
                    int(container_port), url, status,
                    keys_json, deploy_dir, now_iso, wid,
                ),
            )
        conn.commit()
        row = conn.execute("SELECT * FROM deployed_workloads WHERE id = ?", (wid,)).fetchone()
        return _hydrate_workload_row(row)


def list_deployed_workloads() -> list[dict[str, Any]]:
    """Return all deployed workloads ordered by most recently updated."""
    init_db()
    try:
        with _connect() as conn:
            rows = conn.execute("SELECT * FROM deployed_workloads ORDER BY updated_at DESC, id DESC").fetchall()
            return [_hydrate_workload_row(r) for r in rows]
    except (OSError, sqlite3.Error):
        return []


def get_deployed_workload(name: str) -> dict[str, Any] | None:
    """Return a deployed workload by name or container_name."""
    init_db()
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM deployed_workloads WHERE name = ? OR container_name = ? LIMIT 1",
            (name, name),
        ).fetchone()
        return _hydrate_workload_row(row) if row is not None else None


def update_deployed_workload_status(name: str, status: str) -> bool:
    """Update status timestamp for a deployed workload."""
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            "UPDATE deployed_workloads SET status = ?, updated_at = ? WHERE name = ? OR container_name = ?",
            (status, utcnow_iso(), name, name),
        )
        conn.commit()
        return cur.rowcount > 0


def delete_deployed_workload(name: str) -> bool:
    """Remove a deployed workload record from SQLite."""
    init_db()
    with _connect() as conn:
        cur = conn.execute(
            "DELETE FROM deployed_workloads WHERE name = ? OR container_name = ?",
            (name, name),
        )
        conn.commit()
        return cur.rowcount > 0
