"""Stdlib Docker Engine Unix Socket Runtime & Workload Orchestrator for PocketShift v3.0."""

from __future__ import annotations

import datetime
import http.client
import io
import json
import os
from pathlib import Path
import re
import socket
import tarfile
from typing import Any
from urllib.parse import quote, urlencode, urlparse

import db
import scaffolder
import stack_manager
import telemetry


DEFAULT_DOCKER_SOCKET = "/var/run/docker.sock"
SKIP_BUILD_DIRS = {
    ".git",
    ".pocketshift",
    "dist",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
}
_NAME_RE = re.compile(r"[^a-z0-9-]+")


class DockerEngineError(RuntimeError):
    """Raised when the Docker Engine daemon is unreachable or returns an error."""

    def __init__(
        self,
        message: str,
        status_code: int = 500,
        *,
        code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.details = details


class _UnixHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection over a local Unix domain socket."""

    def __init__(self, socket_path: str, timeout: float = 15.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def _docker_endpoint() -> tuple[str, str]:
    """Return ('unix', path) or ('tcp', 'host:port') from DOCKER_HOST or default socket."""
    raw = (
        os.environ.get("POCKETSHIFT_DOCKER_SOCKET", "").strip()
        or os.environ.get("DOCKER_HOST", "").strip()
        or DEFAULT_DOCKER_SOCKET
    )
    if raw.startswith("unix://"):
        return "unix", raw[len("unix://"):] or DEFAULT_DOCKER_SOCKET
    if raw.startswith(("tcp://", "http://")):
        parsed = urlparse(raw)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 2375
        return "tcp", f"{host}:{port}"
    return "unix", raw


def _open_connection(timeout: float = 15.0) -> http.client.HTTPConnection:
    kind, target = _docker_endpoint()
    if kind == "tcp":
        return http.client.HTTPConnection(target, timeout=timeout)
    if not os.path.exists(target):
        raise DockerEngineError(
            f"Docker socket '{target}' not found. Ensure Docker is running and mounted into control-plane.",
            status_code=503,
            code="DOCKER_SOCKET_MISSING",
            details={
                "stage": "docker_socket",
                "endpoint": target,
                "hint": "Mount /var/run/docker.sock:/var/run/docker.sock or set DOCKER_HOST.",
            },
        )
    return _UnixHTTPConnection(target, timeout=timeout)


def _docker_request(
    method: str,
    path: str,
    *,
    body: bytes | dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 20.0,
) -> tuple[int, bytes, dict[str, str]]:
    """Execute an HTTP request against the Docker Engine API."""
    req_headers: dict[str, str] = {"Host": "localhost"}
    if headers:
        req_headers.update(headers)

    payload: bytes | None = None
    if isinstance(body, dict):
        payload = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    elif isinstance(body, (bytes, bytearray)):
        payload = bytes(body)

    conn: http.client.HTTPConnection | None = None
    endpoint_path = path.split("?", 1)[0]
    try:
        conn = _open_connection(timeout=timeout)
        conn.request(method.upper(), path, body=payload, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, raw, resp_headers
    except DockerEngineError:
        raise
    except PermissionError as exc:
        kind, target = _docker_endpoint()
        uid = os.getuid() if hasattr(os, "getuid") else None
        gid = os.getgid() if hasattr(os, "getgid") else None
        raise DockerEngineError(
            f"Permission denied accessing Docker socket '{target}' (uid={uid}, gid={gid}). "
            "Ensure control-plane has group_add matching the host docker.sock GID (POCKETSHIFT_DOCKER_GID).",
            status_code=503,
            code="DOCKER_SOCKET_PERMISSION_DENIED",
            details={
                "stage": "docker_socket",
                "kind": kind,
                "endpoint": target,
                "uid": uid,
                "gid": gid,
                "os_error": str(exc),
                "hint": "Run './pocketshift up' so POCKETSHIFT_DOCKER_GID is detected and passed via group_add.",
            },
        ) from exc
    except TimeoutError as exc:
        raise DockerEngineError(
            f"Docker Engine request timed out after {timeout:.0f}s ({method.upper()} {endpoint_path}): {exc}",
            status_code=504,
            code="DOCKER_TIMEOUT",
            details={
                "stage": "docker_api",
                "method": method.upper(),
                "path": endpoint_path,
                "timeout_seconds": timeout,
                "os_error": str(exc),
            },
        ) from exc
    except OSError as exc:
        kind, target = _docker_endpoint()
        raise DockerEngineError(
            f"Docker daemon unreachable at {kind}://{target}: {exc}",
            status_code=503,
            code="DOCKER_DAEMON_UNREACHABLE",
            details={
                "stage": "docker_socket",
                "kind": kind,
                "endpoint": target,
                "os_error": str(exc),
                "hint": "Verify Docker Engine is running and /var/run/docker.sock is accessible.",
            },
        ) from exc
    except http.client.HTTPException as exc:
        raise DockerEngineError(
            f"Docker API protocol error on {method.upper()} {endpoint_path}: {exc}",
            status_code=502,
            code="DOCKER_PROTOCOL_ERROR",
            details={"stage": "docker_api", "method": method.upper(), "path": endpoint_path},
        ) from exc
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _decode_docker_error(raw: bytes, fallback: str) -> str:
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        if isinstance(parsed, dict) and parsed.get("message"):
            return str(parsed["message"])
    except Exception:
        pass
    text = raw.decode("utf-8", errors="replace").strip()
    return text or fallback


def get_unavailable_reason() -> str | None:
    """Return None when Docker Engine responds to /_ping, or an actionable error reason."""
    try:
        status, raw, _ = _docker_request("GET", "/_ping", timeout=0.8)
        if status == 200 and raw.strip() == b"OK":
            return None
        return _decode_docker_error(raw, f"Docker /_ping returned HTTP {status}.")
    except DockerEngineError as exc:
        return str(exc)


def is_available() -> bool:
    """Return True if the Docker Engine daemon responds to /_ping."""
    return get_unavailable_reason() is None


def _epoch_to_iso(ts: int | float | None) -> str:
    if not ts:
        return ""
    try:
        return (
            datetime.datetime.fromtimestamp(float(ts), tz=datetime.timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )
    except (TypeError, ValueError, OSError):
        return ""


def _normalize_ports(raw_ports: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_ports, list):
        return []
    out: list[dict[str, Any]] = []
    seen: set[tuple[Any, Any, Any]] = set()
    for p in raw_ports:
        if not isinstance(p, dict):
            continue
        priv = p.get("PrivatePort")
        pub = p.get("PublicPort")
        ptype = str(p.get("Type", "tcp"))
        key = (priv, pub, ptype)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "ip": str(p.get("IP", "0.0.0.0")),
                "private_port": int(priv) if priv is not None else None,
                "public_port": int(pub) if pub is not None else None,
                "type": ptype,
            }
        )
    return out


def _primary_host_port(ports: list[dict[str, Any]]) -> int | None:
    for p in ports:
        if p.get("public_port"):
            return int(p["public_port"])
    return None


def list_containers(*, all: bool = True) -> list[dict[str, Any]]:
    """List containers from Docker Engine with normalized PocketShift metadata."""
    flag = "true" if all else "false"
    status, raw, _ = _docker_request("GET", f"/containers/json?all={flag}", timeout=5.0)
    if status != 200:
        raise DockerEngineError(_decode_docker_error(raw, "Failed to list containers"), status_code=status)

    items = json.loads(raw.decode("utf-8"))
    if not isinstance(items, list):
        return []

    result: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        full_id = str(item.get("Id", ""))
        names = item.get("Names") or []
        name = str(names[0]).lstrip("/") if names else full_id[:12]
        labels = item.get("Labels") if isinstance(item.get("Labels"), dict) else {}
        ports = _normalize_ports(item.get("Ports"))
        host_port = _primary_host_port(ports)
        compose_project = str(labels.get("com.docker.compose.project", ""))
        compose_service = str(labels.get("com.docker.compose.service", ""))
        managed_workload = labels.get("pocketshift.workload") == "true"
        is_ps = (
            compose_project == "pocketshift"
            or labels.get("pocketshift.managed") == "true"
            or name.startswith("pocketshift-")
            or name.startswith("pocketshift_")
        )
        service_name = str(
            labels.get("pocketshift.workload_name")
            or compose_service
            or name
        )
        result.append(
            {
                "id": full_id[:12],
                "full_id": full_id,
                "name": name,
                "service_name": service_name,
                "image": str(item.get("Image", "")),
                "state": str(item.get("State", "unknown")).lower(),
                "status": str(item.get("Status", "")),
                "ports": ports,
                "host_port": host_port,
                "url": f"http://localhost:{host_port}" if host_port else None,
                "labels": labels,
                "created_at": _epoch_to_iso(item.get("Created")),
                "is_pocketshift": is_ps,
                "managed_workload": managed_workload,
            }
        )
    return result


def list_networks() -> list[dict[str, Any]]:
    """List Docker networks."""
    status, raw, _ = _docker_request("GET", "/networks", timeout=5.0)
    if status != 200:
        raise DockerEngineError(_decode_docker_error(raw, "Failed to list networks"), status_code=status)
    items = json.loads(raw.decode("utf-8"))
    if not isinstance(items, list):
        return []
    return [
        {
            "id": str(net.get("Id", ""))[:12],
            "name": str(net.get("Name", "")),
            "driver": str(net.get("Driver", "")),
            "scope": str(net.get("Scope", "")),
            "containers_count": len(net.get("Containers") or {}),
        }
        for net in items
        if isinstance(net, dict)
    ]


def list_volumes() -> list[dict[str, Any]]:
    """List Docker volumes."""
    status, raw, _ = _docker_request("GET", "/volumes", timeout=5.0)
    if status != 200:
        raise DockerEngineError(_decode_docker_error(raw, "Failed to list volumes"), status_code=status)
    payload = json.loads(raw.decode("utf-8"))
    vols = payload.get("Volumes") if isinstance(payload, dict) else []
    if not isinstance(vols, list):
        return []
    return [
        {
            "name": str(v.get("Name", "")),
            "driver": str(v.get("Driver", "")),
            "mountpoint": str(v.get("Mountpoint", "")),
            "labels": v.get("Labels") if isinstance(v.get("Labels"), dict) else {},
        }
        for v in vols
        if isinstance(v, dict)
    ]


def inspect_container(container_id_or_name: str) -> dict[str, Any] | None:
    """Inspect a container via Docker Engine API, returning None if not found."""
    ref = resolve_container_ref(container_id_or_name)
    status, raw, _ = _docker_request("GET", f"/containers/{quote(ref, safe='')}/json", timeout=5.0)
    if status == 404:
        return None
    if status != 200:
        raise DockerEngineError(_decode_docker_error(raw, f"Failed to inspect '{container_id_or_name}'"), status_code=status)
    return json.loads(raw.decode("utf-8"))


def resolve_container_ref(name_or_id: str) -> str:
    """Resolve short workload name, compose service name, or container ID to a Docker container ref."""
    target = (name_or_id or "").strip().lstrip("/")
    if not target:
        return target
    try:
        containers = list_containers(all=True)
    except DockerEngineError:
        return target

    for c in containers:
        if target in {c["id"], c["full_id"], c["name"]}:
            return c["name"]
    for c in containers:
        labels = c.get("labels", {})
        if labels.get("pocketshift.workload_name") == target:
            return c["name"]
    for c in containers:
        labels = c.get("labels", {})
        if labels.get("com.docker.compose.service") == target:
            return c["name"]
    for prefix in (f"pocketshift-app-{target}", f"pocketshift-{target}-1", f"pocketshift_{target}_1"):
        for c in containers:
            if c["name"] == prefix:
                return c["name"]

    rec = db.get_deployed_workload(target)
    if rec and rec.get("container_name"):
        return str(rec["container_name"])
    return target


def parse_container_stats_payload(stats: dict[str, Any], *, container_ref: str = "") -> dict[str, Any]:
    """Compute CPU % and memory MB/limit from a Docker /stats?stream=false JSON payload."""
    cpu_stats = stats.get("cpu_stats") or {}
    precpu_stats = stats.get("precpu_stats") or {}
    cpu_usage = (cpu_stats.get("cpu_usage") or {}).get("total_usage") or 0
    pre_usage = (precpu_stats.get("cpu_usage") or {}).get("total_usage") or 0
    sys_cpu = cpu_stats.get("system_cpu_usage") or 0
    pre_sys = precpu_stats.get("system_cpu_usage") or 0

    cpu_delta = float(cpu_usage) - float(pre_usage)
    sys_delta = float(sys_cpu) - float(pre_sys)
    percpu = (cpu_stats.get("cpu_usage") or {}).get("percpu_usage") or []
    online_cpus = int(cpu_stats.get("online_cpus") or len(percpu) or 1)
    if sys_delta > 0 and cpu_delta > 0:
        cpu_percent = round((cpu_delta / sys_delta) * online_cpus * 100.0, 2)
    else:
        cpu_percent = 0.0

    mem_stats = stats.get("memory_stats") or {}
    raw_usage = float(mem_stats.get("usage") or 0)
    mem_sub = mem_stats.get("stats") or {}
    cache_bytes = float(mem_sub.get("inactive_file") or mem_sub.get("cache") or 0)
    net_usage = max(0.0, raw_usage - cache_bytes)
    limit = float(mem_stats.get("limit") or 0)

    memory_mb = round(net_usage / (1024.0 * 1024.0), 2)
    memory_limit_mb = round(limit / (1024.0 * 1024.0), 2) if limit > 0 else 0.0
    memory_percent = round((net_usage / limit) * 100.0, 2) if limit > 0 else 0.0

    return {
        "id": container_ref,
        "running": True,
        "cpu_percent": cpu_percent,
        "memory_mb": memory_mb,
        "memory_limit_mb": memory_limit_mb,
        "memory_percent": memory_percent,
    }


def get_container_stats(container_id_or_name: str) -> dict[str, Any]:
    """Read real container cgroup CPU % and RAM usage/limit in MB (safe fallback if stopped)."""
    ref = resolve_container_ref(container_id_or_name)
    fallback = {
        "id": ref,
        "running": False,
        "cpu_percent": 0.0,
        "memory_mb": 0.0,
        "memory_limit_mb": 0.0,
        "memory_percent": 0.0,
    }
    try:
        info = inspect_container(ref)
        if not info or not (info.get("State") or {}).get("Running"):
            return fallback
        status, raw, _ = _docker_request("GET", f"/containers/{quote(ref, safe='')}/stats?stream=false", timeout=3.5)
        if status != 200:
            return fallback
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            return fallback
        return parse_container_stats_payload(payload, container_ref=ref)
    except (DockerEngineError, json.JSONDecodeError, ValueError):
        return fallback


def demultiplex_docker_logs(raw_bytes: bytes, *, tty: bool = False) -> list[dict[str, str]]:
    """Demultiplex Docker's 8-byte multiplexed log framing into clean structured lines."""
    if not raw_bytes:
        return []

    chunks: list[tuple[str, str]] = []
    if not tty and len(raw_bytes) >= 8 and raw_bytes[0] in (0, 1, 2) and raw_bytes[1:4] == b"\x00\x00\x00":
        pos = 0
        total = len(raw_bytes)
        parsed_ok = True
        while pos + 8 <= total:
            header = raw_bytes[pos : pos + 8]
            stream_id = header[0]
            if stream_id not in (0, 1, 2) or header[1:4] != b"\x00\x00\x00":
                parsed_ok = False
                break
            frame_len = int.from_bytes(header[4:8], "big")
            pos += 8
            end = min(total, pos + frame_len)
            text_chunk = raw_bytes[pos:end].decode("utf-8", errors="replace")
            stream_name = "stderr" if stream_id == 2 else "stdout"
            chunks.append((stream_name, text_chunk))
            pos = end
        if not parsed_ok and not chunks:
            chunks = [("stdout", raw_bytes.decode("utf-8", errors="replace"))]
    else:
        chunks = [("stdout", raw_bytes.decode("utf-8", errors="replace"))]

    lines: list[dict[str, str]] = []
    ts_re = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+(.*)$")
    for stream_name, block in chunks:
        for raw_line in block.splitlines():
            clean = telemetry.redact_secrets(raw_line.rstrip("\r"))
            if not clean:
                continue
            ts = ""
            msg = clean
            m = ts_re.match(clean)
            if m:
                ts = m.group(1)
                msg = m.group(2)
            lines.append({"ts": ts, "stream": stream_name, "message": msg})
    return lines


def get_container_logs(
    container_id_or_name: str,
    *,
    tail: int = 150,
    since: int | str | None = None,
) -> dict[str, Any]:
    """Fetch and demultiplex real stdout/stderr logs from a container."""
    ref = resolve_container_ref(container_id_or_name)
    info = inspect_container(ref)
    if info is None:
        raise DockerEngineError(f"Container '{container_id_or_name}' not found.", status_code=404)

    tty = bool(((info.get("Config") or {}).get("Tty")))
    bounded_tail = max(1, min(1000, int(tail)))
    query: dict[str, Any] = {
        "stdout": "true",
        "stderr": "true",
        "timestamps": "true",
        "tail": bounded_tail,
    }
    if since is not None and str(since).strip():
        query["since"] = str(since).strip()

    qs = urlencode(query)
    status, raw, _ = _docker_request("GET", f"/containers/{quote(ref, safe='')}/logs?{qs}", timeout=8.0)
    if status != 200:
        raise DockerEngineError(_decode_docker_error(raw, f"Failed to read logs for '{ref}'"), status_code=status)

    lines = demultiplex_docker_logs(raw, tty=tty)
    text_lines = [
        f"{item['ts']} [{item['stream']}] {item['message']}".strip() if item["ts"] else item["message"]
        for item in lines
    ]
    return {
        "container": ref,
        "id": str(info.get("Id", ""))[:12],
        "state": str(((info.get("State") or {}).get("Status")) or "unknown").lower(),
        "tail": bounded_tail,
        "lines": lines,
        "text": "\n".join(text_lines),
    }


def start_container(container_id_or_name: str) -> dict[str, Any]:
    """Start a stopped/created container."""
    ref = resolve_container_ref(container_id_or_name)
    status, raw, _ = _docker_request("POST", f"/containers/{quote(ref, safe='')}/start", timeout=15.0)
    if status not in (204, 304):
        raise DockerEngineError(_decode_docker_error(raw, f"Failed to start '{ref}'"), status_code=status)
    db.update_deployed_workload_status(ref, "running")
    return {"container": ref, "action": "start", "status": "running"}


def stop_container(container_id_or_name: str, timeout: int = 5) -> dict[str, Any]:
    """Stop a running container."""
    ref = resolve_container_ref(container_id_or_name)
    status, raw, _ = _docker_request("POST", f"/containers/{quote(ref, safe='')}/stop?t={int(timeout)}", timeout=float(timeout) + 10.0)
    if status not in (204, 304):
        raise DockerEngineError(_decode_docker_error(raw, f"Failed to stop '{ref}'"), status_code=status)
    db.update_deployed_workload_status(ref, "exited")
    return {"container": ref, "action": "stop", "status": "exited"}


def restart_container(container_id_or_name: str, timeout: int = 5) -> dict[str, Any]:
    """Restart a container."""
    ref = resolve_container_ref(container_id_or_name)
    status, raw, _ = _docker_request("POST", f"/containers/{quote(ref, safe='')}/restart?t={int(timeout)}", timeout=float(timeout) + 15.0)
    if status != 204:
        raise DockerEngineError(_decode_docker_error(raw, f"Failed to restart '{ref}'"), status_code=status)
    db.update_deployed_workload_status(ref, "running")
    return {"container": ref, "action": "restart", "status": "running"}


def remove_container(container_id_or_name: str, *, force: bool = True) -> dict[str, Any]:
    """Remove a container (preserving named volumes)."""
    ref = resolve_container_ref(container_id_or_name)
    status, raw, _ = _docker_request(
        "DELETE",
        f"/containers/{quote(ref, safe='')}?force={'true' if force else 'false'}&v=false",
        timeout=15.0,
    )
    if status not in (204, 404):
        raise DockerEngineError(_decode_docker_error(raw, f"Failed to remove '{ref}'"), status_code=status)
    db.delete_deployed_workload(ref)
    return {"container": ref, "action": "remove", "removed": True}


def pull_image(image_ref: str) -> None:
    """Ensure image exists locally, pulling via Docker Engine API if missing."""
    status, _raw, _ = _docker_request("GET", f"/images/{quote(image_ref, safe='')}/json", timeout=5.0)
    if status == 200:
        return
    if ":" in image_ref:
        repo, tag = image_ref.rsplit(":", 1)
    else:
        repo, tag = image_ref, "latest"
    qs = urlencode({"fromImage": repo, "tag": tag})
    p_status, p_raw, _ = _docker_request("POST", f"/images/create?{qs}", timeout=180.0)
    if p_status != 200:
        raise DockerEngineError(_decode_docker_error(p_raw, f"Failed to pull image '{image_ref}'"), status_code=p_status)


def ensure_network(preferred: str = "pocketshift_net") -> str:
    """Resolve existing PocketShift bridge network or create it if absent."""
    nets = list_networks()
    names = {n["name"] for n in nets}
    for candidate in ("pocketshift_pocketshift_net", preferred, "pocketshift_net"):
        if candidate in names:
            return candidate
    for name in sorted(names):
        if name.endswith("_pocketshift_net"):
            return name

    status, raw, _ = _docker_request(
        "POST",
        "/networks/create",
        body={"Name": preferred, "Driver": "bridge", "CheckDuplicate": True},
        timeout=10.0,
    )
    if status in (200, 201, 409):
        return preferred
    raise DockerEngineError(
        _decode_docker_error(raw, f"Failed to create network '{preferred}'"),
        status_code=502 if status >= 500 else status,
        code="DOCKER_NETWORK_ERROR",
        details={"stage": "network", "network": preferred, "docker_status": status},
    )


def ensure_volume(name: str) -> None:
    """Create a named Docker volume idempotently."""
    status, raw, _ = _docker_request("POST", "/volumes/create", body={"Name": name}, timeout=10.0)
    if status not in (200, 201):
        raise DockerEngineError(_decode_docker_error(raw, f"Failed to create volume '{name}'"), status_code=status)


def _is_port_conflict_message(msg: str) -> bool:
    lower = (msg or "").lower()
    return (
        "port is already allocated" in lower
        or "address already in use" in lower
        or "bind for 0.0.0.0:" in lower
    )


def create_and_start_container(
    *,
    name: str,
    image: str,
    network: str | None = None,
    ports: dict[int, int] | None = None,
    env: dict[str, str] | None = None,
    labels: dict[str, str] | None = None,
    volumes: list[str] | None = None,
    cmd: list[str] | None = None,
    user: str | None = None,
    mem_limit_bytes: int | None = None,
    restart_policy: str = "unless-stopped",
    aliases: list[str] | None = None,
) -> dict[str, Any]:
    """Create and start a Docker container with network, ports, env, labels, and resource limits."""
    net_name = network or ensure_network()

    port_bindings: dict[str, list[dict[str, str]]] = {}
    exposed_ports: dict[str, dict[str, Any]] = {}
    for c_port, h_port in (ports or {}).items():
        key = f"{int(c_port)}/tcp"
        exposed_ports[key] = {}
        port_bindings[key] = [{"HostIp": "0.0.0.0", "HostPort": str(int(h_port))}]

    host_config: dict[str, Any] = {
        "NetworkMode": net_name,
        "PortBindings": port_bindings,
        "RestartPolicy": {"Name": restart_policy} if restart_policy else {"Name": "no"},
    }
    if mem_limit_bytes and mem_limit_bytes > 0:
        host_config["Memory"] = int(mem_limit_bytes)
    if volumes:
        host_config["Binds"] = list(volumes)

    env_list = [f"{k}={v}" for k, v in (env or {}).items()]
    payload: dict[str, Any] = {
        "Image": image,
        "Env": env_list,
        "Labels": labels or {},
        "ExposedPorts": exposed_ports,
        "HostConfig": host_config,
        "NetworkingConfig": {
            "EndpointsConfig": {
                net_name: {
                    "Aliases": aliases or [name],
                }
            }
        },
    }
    if cmd:
        payload["Cmd"] = cmd
    if user:
        payload["User"] = user

    status, raw, _ = _docker_request(
        "POST",
        f"/containers/create?name={quote(name, safe='')}",
        body=payload,
        timeout=20.0,
    )
    if status not in (200, 201):
        err_msg = _decode_docker_error(raw, f"Failed to create container '{name}'")
        raise DockerEngineError(
            err_msg,
            status_code=409 if status == 409 else (502 if status >= 500 else status),
            code="CONTAINER_CREATE_FAILED",
            details={
                "stage": "container_create",
                "container_name": name,
                "image": image,
                "network": net_name,
                "ports": ports or {},
                "docker_status": status,
            },
        )

    created = json.loads(raw.decode("utf-8"))
    cid = str(created.get("Id", ""))
    s_status, s_raw, _ = _docker_request("POST", f"/containers/{quote(cid, safe='')}/start", timeout=20.0)
    if s_status not in (204, 304):
        err_msg = _decode_docker_error(s_raw, f"Failed to start container '{name}'")
        try:
            _docker_request("DELETE", f"/containers/{quote(cid, safe='')}?force=true&v=false", timeout=10.0)
        except DockerEngineError:
            pass
        is_port_err = _is_port_conflict_message(err_msg)
        raise DockerEngineError(
            err_msg,
            status_code=409 if is_port_err else (502 if s_status >= 500 else s_status),
            code="PORT_CONFLICT" if is_port_err else "CONTAINER_START_FAILED",
            details={
                "stage": "container_start",
                "container_name": name,
                "image": image,
                "network": net_name,
                "ports": ports or {},
                "docker_status": s_status,
            },
        )

    return {"id": cid[:12], "full_id": cid, "name": name, "network": net_name}


def _create_tar_context(build_dir: Path, extra_files: dict[str, str] | None = None) -> bytes:
    """Create an in-memory tar archive of build_dir plus optional extra relative files."""
    buf = io.BytesIO()
    seen: set[str] = set()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        if extra_files:
            for rel, content in extra_files.items():
                norm_rel = rel.lstrip("./")
                data = content.encode("utf-8")
                ti = tarfile.TarInfo(name=norm_rel)
                ti.size = len(data)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(data))
                seen.add(norm_rel)

        if build_dir.exists():
            for current_root, dirs, files in os.walk(build_dir):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_BUILD_DIRS)
                cur = Path(current_root)
                for fname in sorted(files):
                    fpath = cur / fname
                    rel_posix = fpath.relative_to(build_dir).as_posix()
                    if rel_posix in seen:
                        continue
                    try:
                        if fpath.stat().st_size > 10 * 1024 * 1024:
                            continue
                        tf.add(str(fpath), arcname=rel_posix, recursive=False)
                        seen.add(rel_posix)
                    except OSError:
                        continue
    return buf.getvalue()


def build_image_from_dir(
    build_dir: Path,
    tag: str,
    *,
    extra_files: dict[str, str] | None = None,
) -> list[str]:
    """Build a Docker image from a directory via POST /build using an in-memory tar context."""
    tar_bytes = _create_tar_context(build_dir, extra_files=extra_files)
    qs = urlencode({"t": tag, "rm": "true", "forcerm": "true"})
    try:
        status, raw, _ = _docker_request(
            "POST",
            f"/build?{qs}",
            body=tar_bytes,
            headers={"Content-Type": "application/x-tar"},
            timeout=240.0,
        )
    except DockerEngineError as exc:
        if exc.status_code == 504:
            details = dict(exc.details or {})
            details.update({"stage": "build", "image": tag, "build_dir": str(build_dir)})
            raise DockerEngineError(
                f"Docker image build timed out for '{tag}': {exc}",
                status_code=504,
                code="DOCKER_BUILD_TIMEOUT",
                details=details,
            ) from exc
        raise

    if status != 200:
        err_msg = _decode_docker_error(raw, f"Docker build failed for '{tag}'")
        raise DockerEngineError(
            err_msg,
            status_code=502 if status >= 500 else status,
            code="DOCKER_BUILD_FAILED",
            details={
                "stage": "build",
                "image": tag,
                "build_dir": str(build_dir),
                "docker_status": status,
            },
        )

    logs: list[str] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(evt, dict):
            err_detail = evt.get("error") or (evt.get("errorDetail") or {}).get("message")
            if err_detail:
                raise DockerEngineError(
                    f"Docker build failed for '{tag}': {err_detail}",
                    status_code=422,
                    code="DOCKER_BUILD_FAILED",
                    details={
                        "stage": "build",
                        "image": tag,
                        "build_dir": str(build_dir),
                        "logs_tail": logs[-15:],
                    },
                )
            if evt.get("stream"):
                logs.append(str(evt["stream"]).rstrip("\n"))
    return logs


def _is_port_busy(port: int) -> bool:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.settimeout(0.15)
    try:
        if probe.connect_ex(("127.0.0.1", port)) == 0:
            return True
    except OSError:
        pass
    finally:
        probe.close()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("0.0.0.0", port))
        return False
    except OSError:
        return True
    finally:
        sock.close()


def allocate_host_port(
    start: int = 8100,
    end: int = 8199,
    *,
    exclude: set[int] | None = None,
) -> int:
    """Allocate a free host port in [start, end] avoiding active Docker bindings and host listeners."""
    used_ports: set[int] = set(exclude or ())
    try:
        for ctr in list_containers(all=True):
            for p in ctr.get("ports", []):
                if p.get("public_port"):
                    used_ports.add(int(p["public_port"]))
    except DockerEngineError:
        pass

    for rec in db.list_deployed_workloads():
        if rec.get("status") == "running" and rec.get("host_port"):
            used_ports.add(int(rec["host_port"]))

    for port in range(start, end + 1):
        if port in used_ports:
            continue
        if not _is_port_busy(port):
            return port
    raise DockerEngineError(
        f"No free host port available in range {start}-{end}.",
        status_code=409,
        code="PORT_EXHAUSTED",
        details={"stage": "port_allocation", "range": f"{start}-{end}"},
    )


def _sanitize_name(raw: str, default: str = "workload") -> str:
    cleaned = _NAME_RE.sub("-", (raw or "").strip().lower()).strip("-")
    return (cleaned[:40].strip("-")) or default


def _render_template_deployment(template: str, name: str) -> tuple[dict[str, str], int]:
    """Generate self-contained runnable source + Dockerfile for a starter template."""
    if template == "python-fastapi":
        files = {
            "app/__init__.py": "",
            "app/main.py": f'''"""{name} live FastAPI workload deployed by PocketShift v3."""

from __future__ import annotations

import os
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse

APP_NAME = "{name}"
REQUEST_COUNT = 0
WIRED_KEYS = [
    k for k in (
        "DATABASE_URL", "REDIS_URL", "AWS_ENDPOINT_URL",
        "AZURE_BLOB_ENDPOINT", "OLLAMA_URL", "MLFLOW_TRACKING_URI",
    ) if os.environ.get(k)
]

app = FastAPI(title=APP_NAME, version="3.0.0")


@app.get("/")
def root() -> dict[str, object]:
    global REQUEST_COUNT
    REQUEST_COUNT += 1
    return {{
        "service": APP_NAME,
        "status": "running",
        "runtime": "python-fastapi",
        "requests": REQUEST_COUNT,
        "wired_env_keys": WIRED_KEYS,
    }}


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {{"status": "ok", "service": APP_NAME}}


@app.get("/metrics", response_class=PlainTextResponse)
def metrics() -> str:
    return (
        "# HELP service_requests_total Total HTTP requests handled.\\n"
        "# TYPE service_requests_total counter\\n"
        f"service_requests_total {{REQUEST_COUNT}}\\n"
    )
''',
            "requirements.txt": "fastapi==0.115.0\nuvicorn==0.30.6\n",
            "Dockerfile": (
                "FROM python:3.11-slim\n"
                "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1\n"
                "RUN useradd -m -u 1000 pocketshift\n"
                "WORKDIR /app\n"
                "COPY requirements.txt /app/requirements.txt\n"
                "RUN pip install --no-cache-dir -r /app/requirements.txt\n"
                "COPY --chown=1000:1000 . /app\n"
                "USER 1000:1000\n"
                "EXPOSE 8000\n"
                'CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]\n'
            ),
            ".dockerignore": "__pycache__\n*.pyc\n.git\n",
        }
        return files, 8000

    if template == "node-express":
        files = {
            "package.json": json.dumps(
                {
                    "name": name,
                    "version": "3.0.0",
                    "private": True,
                    "main": "server.js",
                    "scripts": {"start": "node server.js"},
                    "dependencies": {"express": "^4.21.0"},
                },
                indent=2,
            ) + "\n",
            "server.js": f'''const express = require("express");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const SERVICE_NAME = "{name}";
let requests = 0;

app.get("/", (_req, res) => {{
  requests += 1;
  const wiredKeys = ["DATABASE_URL", "REDIS_URL", "AWS_ENDPOINT_URL", "AZURE_BLOB_ENDPOINT", "OLLAMA_URL", "MLFLOW_TRACKING_URI"]
    .filter((k) => Boolean(process.env[k]));
  res.json({{ service: SERVICE_NAME, status: "running", runtime: "node-express", requests, wired_env_keys: wiredKeys }});
}});

app.get("/healthz", (_req, res) => {{
  res.status(200).json({{ status: "ok", service: SERVICE_NAME }});
}});

const server = app.listen(PORT, "0.0.0.0", () => {{
  console.log(`${{SERVICE_NAME}} listening on 0.0.0.0:${{PORT}}`);
}});
process.on("SIGTERM", () => server.close(() => process.exit(0)));
''',
            "Dockerfile": (
                "FROM node:20-alpine\n"
                "WORKDIR /app\n"
                "COPY package.json /app/package.json\n"
                "RUN npm install --omit=dev && chown -R 1000:1000 /app\n"
                "COPY --chown=1000:1000 server.js /app/server.js\n"
                "USER 1000:1000\n"
                "EXPOSE 3000\n"
                'CMD ["node", "server.js"]\n'
            ),
            ".dockerignore": "node_modules\n.git\n",
        }
        return files, 3000

    if template == "go-service":
        files = {
            "go.mod": f"module pocketshift.local/{name}\n\ngo 1.22\n",
            "main.go": f'''package main

import (
\t"encoding/json"
\t"log"
\t"net/http"
\t"os"
)

func main() {{
\tport := os.Getenv("PORT")
\tif port == "" {{
\t\tport = "8080"
\t}}
\tmux := http.NewServeMux()
\tmux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {{
\t\tw.Header().Set("Content-Type", "application/json")
\t\t_ = json.NewEncoder(w).Encode(map[string]string{{"service": "{name}", "status": "running", "runtime": "go-service"}})
\t}})
\tmux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {{
\t\tw.Header().Set("Content-Type", "application/json")
\t\t_ = json.NewEncoder(w).Encode(map[string]string{{"status": "ok", "service": "{name}"}})
\t}})
\tlog.Printf("{name} listening on :%s", port)
\tlog.Fatal(http.ListenAndServe(":"+port, mux))
}}
''',
            "Dockerfile": (
                "FROM golang:1.22-alpine AS builder\n"
                "WORKDIR /src\n"
                "COPY go.mod main.go ./\n"
                "RUN CGO_ENABLED=0 go build -o /out/server .\n\n"
                "FROM alpine:3.20\n"
                "RUN adduser -D -u 1000 pocketshift\n"
                "COPY --from=builder /out/server /usr/local/bin/server\n"
                "USER 1000:1000\n"
                "EXPOSE 8080\n"
                'CMD ["server"]\n'
            ),
            ".dockerignore": ".git\n",
        }
        return files, 8080

    if template == "ai-rag-api":
        # Reuse scaffolder's ai-rag-api files and add requirements + Dockerfile
        base_files = scaffolder._template_files("ai-rag-api", name)
        return {
            "app/__init__.py": "",
            "app/main.py": base_files["app/main.py"],
            "requirements.txt": "fastapi==0.115.0\nuvicorn==0.30.6\nhttpx==0.27.2\npydantic==2.9.2\n",
            "Dockerfile": (
                "FROM python:3.11-slim\n"
                "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1\n"
                "RUN useradd -m -u 1000 pocketshift\n"
                "WORKDIR /app\n"
                "COPY requirements.txt /app/requirements.txt\n"
                "RUN pip install --no-cache-dir -r /app/requirements.txt\n"
                "COPY --chown=1000:1000 . /app\n"
                "USER 1000:1000\n"
                "EXPOSE 8000\n"
                'CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]\n'
            ),
            ".dockerignore": "__pycache__\n*.pyc\n.git\n",
        }, 8000

    raise ValueError(f"Unsupported deployment template '{template}'.")


def _resolve_safe_workspace_dir(subpath: str | None) -> Path:
    root = Path(
        os.environ.get("POCKETSHIFT_WORKSPACE_DIR")
        or ("/workspace" if Path("/workspace").exists() else ".")
    ).resolve()
    if not subpath or not subpath.strip():
        return root
    clean = subpath.strip().lstrip("/")
    candidate = (root / clean).resolve()
    if root != candidate and root not in candidate.parents:
        raise ValueError("Workspace subpath escapes /workspace root.")
    if not candidate.exists() or not candidate.is_dir():
        raise ValueError(f"Workspace subfolder '{clean}' does not exist.")
    return candidate


def _detect_workspace_dockerfile(project_dir: Path) -> tuple[str | None, int]:
    """Inspect a project folder read-only and generate a non-destructive Dockerfile + container port."""
    existing_df = project_dir / "Dockerfile"
    if existing_df.exists():
        text = existing_df.read_text(encoding="utf-8", errors="ignore")
        m = re.search(r"EXPOSE\s+(\d+)", text, re.I)
        port = int(m.group(1)) if m else 8000
        return None, port

    if (project_dir / "package.json").exists():
        df = (
            "FROM node:20-alpine\n"
            "WORKDIR /app\n"
            "COPY package*.json /app/\n"
            "RUN npm install --omit=dev && chown -R 1000:1000 /app\n"
            "COPY --chown=1000:1000 . /app\n"
            "USER 1000:1000\n"
            "EXPOSE 3000\n"
            'CMD ["npm", "start"]\n'
        )
        return df, 3000

    if (project_dir / "go.mod").exists():
        df = (
            "FROM golang:1.22-alpine AS builder\n"
            "WORKDIR /src\n"
            "COPY . .\n"
            "RUN CGO_ENABLED=0 go build -o /out/app .\n\n"
            "FROM alpine:3.20\n"
            "RUN adduser -D -u 1000 pocketshift\n"
            "COPY --from=builder /out/app /usr/local/bin/app\n"
            "USER 1000:1000\n"
            "EXPOSE 8080\n"
            'CMD ["app"]\n'
        )
        return df, 8080

    if (project_dir / "requirements.txt").exists() or (project_dir / "pyproject.toml").exists():
        entry = "main:app" if (project_dir / "main.py").exists() else "app.main:app"
        has_app_main = (project_dir / "app" / "main.py").exists() or (project_dir / "main.py").exists()
        cmd = f'["uvicorn", "{entry}", "--host", "0.0.0.0", "--port", "8000"]' if has_app_main else '["python3", "-m", "http.server", "8000"]'
        req_step = "COPY requirements.txt /app/requirements.txt\nRUN pip install --no-cache-dir -r /app/requirements.txt\n" if (project_dir / "requirements.txt").exists() else ""
        df = (
            "FROM python:3.11-slim\n"
            "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1\n"
            "RUN useradd -m -u 1000 pocketshift\n"
            "WORKDIR /app\n"
            f"{req_step}"
            "COPY --chown=1000:1000 . /app\n"
            "USER 1000:1000\n"
            "EXPOSE 8000\n"
            f"CMD {cmd}\n"
        )
        return df, 8000

    # Generic static/http fallback
    df = (
        "FROM python:3.11-slim\n"
        "RUN useradd -m -u 1000 pocketshift\n"
        "WORKDIR /app\n"
        "COPY --chown=1000:1000 . /app\n"
        "USER 1000:1000\n"
        "EXPOSE 8000\n"
        'CMD ["python3", "-m", "http.server", "8000"]\n'
    )
    return df, 8000


def deploy_workload(
    template: str,
    *,
    name: str | None = None,
    subpath: str | None = None,
) -> dict[str, Any]:
    """Build and start a real Docker container from a template or read-only workspace folder."""
    raw_tpl = (template or "").strip().lower()
    if raw_tpl == "workspace":
        canonical = "workspace"
    else:
        canonical = scaffolder.STACK_ALIASES.get(raw_tpl, raw_tpl)
        if canonical not in scaffolder.TEMPLATE_CATALOG:
            raise ValueError(
                f"Unknown template '{template}'. Choose from: python-fastapi, node-express, go-service, ai-rag-api, workspace."
            )

    workload_name = _sanitize_name(name or (canonical if canonical != "workspace" else "workspace-app"), default="workload")
    container_name = f"pocketshift-app-{workload_name}"
    image_tag = f"pocketshift-app-{workload_name}:v3"

    state_dir = db.get_state_dir()
    deploy_dir = state_dir / "deployments" / workload_name
    try:
        deploy_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DockerEngineError(
            f"Unable to prepare deployment directory '{deploy_dir}': {exc}",
            status_code=500,
            code="DEPLOY_DIR_ERROR",
            details={"stage": "prepare_files", "deploy_dir": str(deploy_dir), "os_error": str(exc)},
        ) from exc

    extra_build_files: dict[str, str] | None = None
    if canonical == "workspace":
        project_dir = _resolve_safe_workspace_dir(subpath)
        source_type = "workspace"
        source_path = str(project_dir)
        generated_df, container_port = _detect_workspace_dockerfile(project_dir)
        if generated_df is not None:
            try:
                (deploy_dir / "Dockerfile").write_text(generated_df, encoding="utf-8")
            except OSError as exc:
                raise DockerEngineError(
                    f"Unable to write generated Dockerfile in '{deploy_dir}': {exc}",
                    status_code=500,
                    code="DEPLOY_DIR_ERROR",
                    details={"stage": "prepare_files", "deploy_dir": str(deploy_dir), "os_error": str(exc)},
                ) from exc
            extra_build_files = {
                "Dockerfile": generated_df,
                ".dockerignore": ".git\n.pocketshift\ndist\nnode_modules\n__pycache__\n.venv\n",
            }
        build_root = project_dir
    else:
        source_type = "template"
        source_path = str(deploy_dir)
        files, container_port = _render_template_deployment(canonical, workload_name)
        try:
            for rel_path, content in files.items():
                target = deploy_dir / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
        except OSError as exc:
            raise DockerEngineError(
                f"Unable to write template files in '{deploy_dir}': {exc}",
                status_code=500,
                code="DEPLOY_DIR_ERROR",
                details={"stage": "prepare_files", "deploy_dir": str(deploy_dir), "os_error": str(exc)},
            ) from exc
        build_root = deploy_dir

    # Compute wired env from .pocketshift/wired.env
    wired_env = stack_manager.get_wired_env_for_scaffold(state_dir)
    container_env = {
        **wired_env,
        "PORT": str(container_port),
        "APP_ENV": "local",
        "POCKETSHIFT_WORKLOAD_NAME": workload_name,
    }

    # Build image via Docker Engine API
    build_image_from_dir(build_root, image_tag, extra_files=extra_build_files)

    # Remove any previous container with the same name before recreating
    existing = inspect_container(container_name)
    if existing is not None:
        remove_container(container_name, force=True)

    net_name = ensure_network("pocketshift_net")
    excluded_ports: set[int] = set()
    created: dict[str, Any] | None = None
    host_port = 0
    for _attempt in range(5):
        host_port = (
            allocate_host_port(8100, 8199, exclude=excluded_ports)
            if excluded_ports
            else allocate_host_port(8100, 8199)
        )
        try:
            created = create_and_start_container(
                name=container_name,
                image=image_tag,
                network=net_name,
                ports={container_port: host_port},
                env=container_env,
                labels={
                    "pocketshift.managed": "true",
                    "pocketshift.workload": "true",
                    "pocketshift.workload_name": workload_name,
                    "pocketshift.template": canonical,
                },
                user="1000:1000",
                mem_limit_bytes=256 * 1024 * 1024,
                restart_policy="unless-stopped",
                aliases=[workload_name, container_name],
            )
            break
        except DockerEngineError as exc:
            if exc.code == "PORT_CONFLICT":
                excluded_ports.add(host_port)
                continue
            raise
    if created is None:
        raise DockerEngineError(
            f"Unable to start '{container_name}' on a free host port in 8100-8199.",
            status_code=409,
            code="PORT_CONFLICT",
            details={"stage": "container_start", "container_name": container_name, "tried_ports": sorted(excluded_ports)},
        )

    url = f"http://localhost:{host_port}"
    wired_keys = sorted(wired_env.keys())
    record = db.upsert_deployed_workload(
        name=workload_name,
        template=canonical,
        source_type=source_type,
        source_path=source_path,
        image=image_tag,
        container_id=created["id"],
        container_name=container_name,
        host_port=host_port,
        container_port=container_port,
        url=url,
        status="running",
        wired_env_keys=wired_keys,
        deploy_dir=str(deploy_dir),
    )

    db.record_event(
        category="new-app",
        level="info",
        title=f"Deployed live container '{workload_name}' ({canonical})",
        details=f"container={container_name}, url={url}, image={image_tag}",
    )
    telemetry.emit_log(
        "INFO",
        "workloads",
        f"Deployed live container '{container_name}' on {url} (template={canonical})",
    )
    return {
        **record,
        "network": net_name,
        "read_only_workspace_untouched": True,
    }
