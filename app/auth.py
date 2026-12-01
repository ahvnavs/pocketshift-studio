"""Global Authentication & RBAC Engine for PocketShift Control Plane (stdlib crypto only)."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
from typing import Any

import db

SESSION_COOKIE_NAME = "pocketshift_session"
PBKDF2_ITERATIONS = 120_000
VALID_ROLES = ("cluster-admin", "developer", "viewer")

ROLE_PERMISSIONS: dict[str, list[str]] = {
    "cluster-admin": [
        "iam:read",
        "iam:write",
        "observability:read",
        "topology:read",
        "history:read",
        "exports:read",
        "audit:read",
        "audit:write",
        "diagnostics:write",
        "devops:write",
        "ai:write",
        "mlops:write",
        "events:write",
    ],
    "developer": [
        "observability:read",
        "topology:read",
        "history:read",
        "exports:read",
        "audit:read",
        "audit:write",
        "diagnostics:write",
        "devops:write",
        "ai:write",
        "mlops:write",
        "events:write",
    ],
    "viewer": [
        "observability:read",
        "topology:read",
        "history:read",
        "exports:read",
        "audit:read",
    ],
}


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte per-user salt."""
    if not password:
        raise ValueError("Password cannot be empty.")
    raw_salt = salt if salt is not None else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), raw_salt, PBKDF2_ITERATIONS)
    salt_b64 = base64.b64encode(raw_salt).decode("ascii")
    hash_b64 = base64.b64encode(digest).decode("ascii")
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt_b64}${hash_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    if not password or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        salt = base64.b64decode(parts[2].encode("ascii"))
        expected = base64.b64decode(parts[3].encode("ascii"))
    except (ValueError, TypeError):
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def hash_token(token: str) -> str:
    """Hash a bearer/session token with SHA-256 before storing or querying in SQLite."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_role_permissions(role: str) -> list[str]:
    """Return the RBAC permission list for a standard role."""
    return list(ROLE_PERMISSIONS.get(role, []))


def _read_wired_env_fallback() -> dict[str, str]:
    """Read key=value pairs from .pocketshift/wired.env if present."""
    wired_path = db.get_state_dir() / "wired.env"
    values: dict[str, str] = {}
    if not wired_path.exists():
        return values
    try:
        for raw_line in wired_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
                val = val[1:-1]
            values[key] = val
    except OSError:
        pass
    return values


def _is_valid_pbkdf2_hash(val: str) -> bool:
    parts = val.split("$")
    return len(parts) == 4 and parts[0] == "pbkdf2_sha256"


def _future_iso(hours: int) -> str:
    dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=hours)
    return dt.isoformat().replace("+00:00", "Z")


def create_session(user_id: int, role: str, *, label: str = "web", ttl_hours: int = 24) -> tuple[str, str]:
    """Create a persisted session token in SQLite and return (raw_token, expires_at)."""
    db.init_db()
    raw_token = secrets.token_urlsafe(32)
    t_hash = hash_token(raw_token)
    created_at = db.utcnow_iso()
    expires_at = _future_iso(ttl_hours)
    with db.get_connection() as conn:
        conn.execute(
            """
            INSERT INTO sessions (token_hash, user_id, role, created_at, expires_at, label)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (t_hash, user_id, role, created_at, expires_at, label),
        )
        conn.commit()
    return raw_token, expires_at


def verify_session_token(raw_token: str | None) -> dict[str, Any] | None:
    """Validate a raw bearer/session token and return user context or None."""
    if not raw_token or not raw_token.strip():
        return None
    t_hash = hash_token(raw_token.strip())
    now_iso = db.utcnow_iso()
    try:
        with db.get_connection() as conn:
            row = conn.execute(
                """
                SELECT s.token_hash, s.user_id, s.role, s.expires_at, s.label,
                       u.username, u.role AS user_role, u.active
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?
                """,
                (t_hash,),
            ).fetchone()
            if row is None or int(row["active"]) != 1:
                return None
            if str(row["expires_at"]) <= now_iso:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (t_hash,))
                conn.commit()
                return None
            role = str(row["user_role"])
            return {
                "user_id": int(row["user_id"]),
                "username": str(row["username"]),
                "role": role,
                "permissions": get_role_permissions(role),
                "session_label": str(row["label"]),
                "expires_at": str(row["expires_at"]),
            }
    except (OSError, sqlite3.Error):
        return None


def revoke_session_token(raw_token: str | None) -> bool:
    """Revoke a session token by removing its hash from SQLite."""
    if not raw_token or not raw_token.strip():
        return False
    t_hash = hash_token(raw_token.strip())
    with db.get_connection() as conn:
        cur = conn.execute("DELETE FROM sessions WHERE token_hash = ?", (t_hash,))
        conn.commit()
        return cur.rowcount > 0


def authenticate_user(username: str, password: str) -> dict[str, Any] | None:
    """Authenticate username/password and return user dict if valid and active."""
    clean_user = (username or "").strip()
    if not clean_user or not password:
        return None
    db.init_db()
    with db.get_connection() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, role, created_at, active FROM users WHERE username = ?",
            (clean_user,),
        ).fetchone()
    if row is None or int(row["active"]) != 1:
        return None
    if not verify_password(password, str(row["password_hash"])):
        return None
    role = str(row["role"])
    return {
        "id": int(row["id"]),
        "username": str(row["username"]),
        "role": role,
        "created_at": str(row["created_at"]),
        "active": True,
        "permissions": get_role_permissions(role),
    }


def list_users() -> list[dict[str, Any]]:
    """List all IAM users without exposing password hashes."""
    db.init_db()
    with db.get_connection() as conn:
        rows = conn.execute(
            "SELECT id, username, role, created_at, active FROM users ORDER BY id ASC"
        ).fetchall()
    return [
        {
            "id": int(row["id"]),
            "username": str(row["username"]),
            "role": str(row["role"]),
            "created_at": str(row["created_at"]),
            "active": bool(row["active"]),
            "permissions": get_role_permissions(str(row["role"])),
        }
        for row in rows
    ]


def create_user(username: str, password: str, role: str = "viewer") -> dict[str, Any]:
    """Create a new RBAC user in SQLite."""
    clean_user = (username or "").strip()
    if not clean_user or len(clean_user) > 64:
        raise ValueError("Username must be between 1 and 64 characters.")
    if role not in VALID_ROLES:
        raise ValueError(f"Invalid role '{role}'. Must be one of: {', '.join(VALID_ROLES)}.")
    if not password or len(password) < 4:
        raise ValueError("Password must be at least 4 characters.")

    db.init_db()
    pw_hash = hash_password(password)
    created_at = db.utcnow_iso()
    try:
        with db.get_connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO users (username, password_hash, role, created_at, active)
                VALUES (?, ?, ?, ?, 1)
                """,
                (clean_user, pw_hash, role, created_at),
            )
            conn.commit()
            uid = int(cur.lastrowid or 0)
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"User '{clean_user}' already exists.") from exc

    return {
        "id": uid,
        "username": clean_user,
        "role": role,
        "created_at": created_at,
        "active": True,
        "permissions": get_role_permissions(role),
    }


def delete_user(username: str) -> bool:
    """Delete an IAM user unless it is the last active cluster-admin."""
    clean_user = (username or "").strip()
    if not clean_user:
        return False
    db.init_db()
    with db.get_connection() as conn:
        row = conn.execute(
            "SELECT id, username, role FROM users WHERE username = ?",
            (clean_user,),
        ).fetchone()
        if row is None:
            return False
        if row["role"] == "cluster-admin":
            admin_cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM users WHERE role = 'cluster-admin' AND active = 1"
            ).fetchone()
            if admin_cnt_row and int(admin_cnt_row["cnt"]) <= 1:
                raise ValueError("Cannot delete the last active cluster-admin account.")
        cur = conn.execute("DELETE FROM users WHERE id = ?", (int(row["id"]),))
        conn.commit()
        return cur.rowcount > 0


def bootstrap_auth() -> dict[str, Any]:
    """Seed initial cluster-admin once from wired env vars and ensure /state/auth.token."""
    db.init_db()
    wired_fallback = _read_wired_env_fallback()

    admin_user = (
        os.environ.get("POCKETSHIFT_ADMIN_USER")
        or wired_fallback.get("POCKETSHIFT_ADMIN_USER")
        or "admin"
    ).strip() or "admin"
    admin_password = (
        os.environ.get("POCKETSHIFT_ADMIN_PASSWORD")
        or wired_fallback.get("POCKETSHIFT_ADMIN_PASSWORD")
        or ""
    ).strip()
    admin_hash = (
        os.environ.get("POCKETSHIFT_ADMIN_PASSWORD_HASH")
        or wired_fallback.get("POCKETSHIFT_ADMIN_PASSWORD_HASH")
        or ""
    ).strip()

    with db.get_connection() as conn:
        admin_row = conn.execute(
            "SELECT id, username, role FROM users WHERE role = 'cluster-admin' AND active = 1 ORDER BY id ASC LIMIT 1"
        ).fetchone()

        if admin_row is None:
            if _is_valid_pbkdf2_hash(admin_hash):
                pw_hash = admin_hash
            elif admin_password:
                pw_hash = hash_password(admin_password)
            else:
                pw_hash = hash_password(secrets.token_urlsafe(16))

            created_at = db.utcnow_iso()
            cur = conn.execute(
                """
                INSERT INTO users (username, password_hash, role, created_at, active)
                VALUES (?, ?, 'cluster-admin', ?, 1)
                """,
                (admin_user, pw_hash, created_at),
            )
            conn.commit()
            admin_id = int(cur.lastrowid or 0)
            admin_username = admin_user
        else:
            admin_id = int(admin_row["id"])
            admin_username = str(admin_row["username"])

    state_dir = db.get_state_dir()
    state_dir.mkdir(parents=True, exist_ok=True)
    token_path = state_dir / "auth.token"

    existing_token = ""
    if token_path.exists():
        try:
            existing_token = token_path.read_text(encoding="utf-8").strip()
        except OSError:
            existing_token = ""

    verified = verify_session_token(existing_token) if existing_token else None
    if verified and verified.get("role") == "cluster-admin":
        cli_token = existing_token
    else:
        cli_token, _ = create_session(admin_id, "cluster-admin", label="cli-service-token", ttl_hours=24 * 30)
        token_path.write_text(cli_token + "\n", encoding="utf-8")

    try:
        os.chmod(token_path, 0o600)
    except OSError:
        pass

    return {
        "admin_username": admin_username,
        "token_path": str(token_path),
    }


def is_authorized(role: str, method: str, path: str) -> tuple[bool, str]:
    """Evaluate RBAC authorization for an authenticated role on an /api/* route."""
    norm_method = method.upper()
    if path in {"/api/auth/me", "/api/auth/logout"}:
        return True, ""

    if path.startswith("/api/auth/users"):
        if role == "cluster-admin":
            return True, ""
        return False, "Role 'cluster-admin' is required for IAM user management."

    if norm_method in {"POST", "PUT", "PATCH", "DELETE"}:
        if role in {"cluster-admin", "developer"}:
            return True, ""
        return False, f"Role '{role}' is read-only and cannot perform mutating operations."

    if role in VALID_ROLES:
        return True, ""
    return False, f"Unknown role '{role}'."
