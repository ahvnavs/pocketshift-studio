"""Deterministic Kubernetes/Docker/Cloud/AI RCA + live Docker host crash inspection + Ollama."""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any
import urllib.error
import urllib.request

try:
    import httpx
except ImportError:  # pragma: no cover - stdlib fallback when httpx is absent
    httpx = None  # type: ignore[assignment]


SCENARIO_PLAYBOOKS: dict[str, dict[str, Any]] = {
    "CrashLoopBackOff": {
        "severity": "HIGH",
        "root_cause": "Container exits repeatedly (non-zero exit code) right after startup, typically due to a missing environment variable, bad entrypoint, or unreachable dependency.",
        "beginner_guide": (
            "Your app container starts, hits an immediate error (like a missing DATABASE_URL or syntax error), "
            "and stops. Docker/Kubernetes keeps restarting it with longer pauses. Check the previous crash logs "
            "and confirm all required environment variables are set."
        ),
        "engineer_commands": [
            "kubectl logs <pod-name> --previous --tail=100",
            "kubectl describe pod <pod-name> | grep -A 10 'Last State'",
            "docker logs --tail 100 <container-name>",
            "docker compose -p pocketshift ps -a",
        ],
        "checklist": [
            "Inspect exit code (1 = app exception, 127 = command not found, 137 = SIGKILL/OOM).",
            "Verify required ConfigMaps, Secrets, or .env variables are mounted.",
            "Run the container entrypoint interactively to reproduce startup failure.",
        ],
    },
    "OOMKilled": {
        "severity": "HIGH",
        "root_cause": "Container exceeded its cgroup memory limit (Exit Code 137 / SIGKILL) and was terminated by the Linux kernel OOM killer.",
        "beginner_guide": (
            "Your service tried to use more RAM than its container cap allows, so the system shut it down to "
            "protect the rest of your machine. Either increase the memory limit slightly or reduce in-memory "
            "caches/worker concurrency."
        ),
        "engineer_commands": [
            "kubectl describe pod <pod-name> | grep -i -E 'oom|reason|exit code'",
            "docker inspect <container-name> --format '{{.State.OOMKilled}} {{.State.ExitCode}}'",
            "docker stats --no-stream",
        ],
        "checklist": [
            "Raise resources.limits.memory (K8s) or mem_limit (Compose) to match realistic peak usage.",
            "Lower worker process count (e.g., uvicorn --workers 1) or JVM -Xmx heap cap.",
            "Check Grafana memory panels for steady upward leaks prior to exit 137.",
        ],
    },
    "ImagePullBackOff": {
        "severity": "HIGH",
        "root_cause": "Node/runtime failed to pull the container image because the tag does not exist, registry auth is missing, or network access to the registry is blocked.",
        "beginner_guide": (
            "Kubernetes or Docker cannot download the requested container image. Double-check the image name "
            "and version tag for typos, or confirm you are logged into the private registry."
        ),
        "engineer_commands": [
            "kubectl describe pod <pod-name> | grep -A 8 Events",
            "kubectl get secret -n <namespace> | grep docker",
            "docker pull <image>:<tag>",
        ],
        "checklist": [
            "Verify image repository and pinned tag exist (avoid drifting :latest tags).",
            "Attach imagePullSecrets to the Deployment ServiceAccount if using a private registry.",
            "Confirm local registry or DNS resolution from the host.",
        ],
    },
    "BadRoute": {
        "severity": "MEDIUM",
        "root_cause": "Ingress/Route/Reverse-Proxy points to a mismatched Service port, missing selector label, or failing readiness probe (502/503/404).",
        "beginner_guide": (
            "Traffic reached your router, but the router could not hand it off to a healthy app container. "
            "Usually the service port number does not match the port your app actually listens on, or the "
            "healthcheck endpoint is failing."
        ),
        "engineer_commands": [
            "kubectl get svc,endpoints <service-name>",
            "kubectl get ingress <ingress-name> -o yaml",
            "curl -i http://localhost:8080/healthz",
        ],
        "checklist": [
            "Ensure Service targetPort matches containerPort and the listening app port.",
            "Verify Endpoints list is non-empty (pod labels must match Service selector).",
            "Confirm the app binds to 0.0.0.0 rather than 127.0.0.1 inside the container.",
        ],
    },
    "StorageAuthFailure": {
        "severity": "HIGH",
        "root_cause": "Object storage / cloud SDK rejected the request (403 SignatureDoesNotMatch / InvalidAccessKeyId / SAS expired) due to credential or endpoint mismatch.",
        "beginner_guide": (
            "Your app tried to talk to S3 or Azure Blob Storage, but the credentials, region, or local mock "
            "endpoint URL did not match. When developing locally, make sure AWS_ENDPOINT_URL points to "
            "LocalStack (port 4566) or Azurite (port 10000)."
        ),
        "engineer_commands": [
            "aws --endpoint-url=http://localhost:4566 sts get-caller-identity",
            "aws --endpoint-url=http://localhost:4566 s3 ls",
            "env | grep -E 'AWS_|AZURE_STORAGE'",
        ],
        "checklist": [
            "Check system clock skew if seeing SignatureDoesNotMatch against cloud endpoints.",
            "Point local SDK clients to http://aws-mock:4566 (in-network) or http://localhost:4566 (host).",
            "Verify IAM policy or Azurite connection string permissions.",
        ],
    },
    "LLMLatencySpike": {
        "severity": "MEDIUM",
        "root_cause": "Local or upstream LLM inference queue saturated (CPU fallback instead of GPU, oversized context window, or cold model weight load).",
        "beginner_guide": (
            "AI responses slowed down because the model is either loading into memory for the first time, "
            "swapping to disk because RAM is tight, or processing huge prompts. Try a smaller quantized model "
            "and cap max_tokens."
        ),
        "engineer_commands": [
            "curl -fsS http://localhost:11434/api/tags",
            "docker stats --no-stream ollama-ai",
            "curl -fsS http://localhost:8080/metrics | grep pocketshift",
        ],
        "checklist": [
            "Use compact 1B-3B quantized models (e.g., llama3.2:1b) when running CPU-only.",
            "Set explicit client timeouts and stream tokens instead of blocking on full completions.",
            "Keep ollama-ai profile stopped (`./pocketshift catalog remove ollama-ai`) when unused.",
        ],
    },
}


def _infer_scenario_from_logs(logs: str) -> str:
    lower = logs.lower()
    if any(k in lower for k in ("oomkilled", "exit code 137", "out of memory", "cannot allocate memory")):
        return "OOMKilled"
    if any(k in lower for k in ("imagepullbackoff", "errimagepull", "manifest unknown", "pull access denied")):
        return "ImagePullBackOff"
    if any(k in lower for k in ("signaturedoesnotmatch", "invalidaccesskeyid", "accessdenied", "403 forbidden", "azurite")):
        return "StorageAuthFailure"
    if any(k in lower for k in ("502 bad gateway", "503 service unavailable", "connection refused", "badroute", "no endpoints")):
        return "BadRoute"
    if any(k in lower for k in ("ollama", "token", "inference timeout", "latency", "context length")):
        return "LLMLatencySpike"
    if any(k in lower for k in ("crashloopbackoff", "traceback", "panic:", "exit code 1", "error:")):
        return "CrashLoopBackOff"
    return "CustomLogAnalysis"


def _build_runbook(scenario: str, data: dict[str, Any], ai_note: str | None) -> str:
    cmds = "\n".join(f"```bash\n{c}\n```" for c in data["engineer_commands"])
    checks = "\n".join(f"- [ ] {c}" for c in data["checklist"])
    ai_section = f"\n## Local AI (Ollama) Enrichment\n{ai_note}\n" if ai_note else ""
    return (
        f"# PocketShift RCA Runbook: {scenario}\n\n"
        f"**Severity:** {data['severity']}\n\n"
        f"## Root Cause\n{data['root_cause']}\n\n"
        f"## Beginner Plain-English Guide\n{data['beginner_guide']}\n\n"
        f"## Engineer Verification Commands\n{cmds}\n\n"
        f"## Resolution Checklist\n{checks}\n"
        f"{ai_section}"
    )


async def _try_ollama_enrichment(scenario: str, logs: str, root_cause: str) -> tuple[bool, str | None]:
    ollama_url = os.environ.get("OLLAMA_URL", "").strip()
    if not ollama_url:
        return False, None
    model = os.environ.get("OLLAMA_MODEL", "llama3.2:1b")
    prompt = (
        f"In 3 concise bullet points, explain how to prevent {scenario} ({root_cause}). "
        f"Log snippet: {logs[:400]}"
    )
    if httpx is not None:
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                resp = await client.post(
                    f"{ollama_url.rstrip('/')}/api/generate",
                    json={"model": model, "prompt": prompt, "stream": False},
                )
                if resp.status_code == 200:
                    text = resp.json().get("response", "").strip()
                    if text:
                        return True, text
        except Exception:
            pass
        return False, None

    def _urllib_call() -> tuple[bool, str | None]:
        req = urllib.request.Request(
            f"{ollama_url.rstrip('/')}/api/generate",
            data=json.dumps({"model": model, "prompt": prompt, "stream": False}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                if resp.status == 200:
                    text = json.loads(resp.read().decode("utf-8")).get("response", "").strip()
                    if text:
                        return True, text
        except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError):
            pass
        return False, None

    return await asyncio.to_thread(_urllib_call)


def _classify_inspected_container(
    name: str,
    info: dict[str, Any],
    log_text: str,
) -> tuple[str, dict[str, Any]]:
    """Derive scenario and enriched RCA playbook from real Docker inspect + logs."""
    state = info.get("State") or {}
    exit_code = int(state.get("ExitCode") or 0)
    oom_killed = bool(state.get("OOMKilled", False))
    err_msg = str(state.get("Error") or "").strip()
    status_str = str(state.get("Status") or "unknown").lower()
    health_status = str(((state.get("Health") or {}).get("Status")) or "").lower()
    restart_count = int(info.get("RestartCount") or 0)

    if oom_killed or exit_code == 137:
        inferred = "OOMKilled"
    else:
        inferred = _infer_scenario_from_logs(f"{err_msg}\n{log_text}")
        if inferred == "CustomLogAnalysis":
            if health_status == "unhealthy":
                inferred = "BadRoute"
            elif exit_code != 0 or status_str == "restarting":
                inferred = "CrashLoopBackOff"

    base = SCENARIO_PLAYBOOKS.get(inferred, {
        "severity": "HIGH" if (exit_code != 0 or oom_killed or health_status == "unhealthy") else "MEDIUM",
        "root_cause": (
            f"Container '{name}' is in state '{status_str}' (ExitCode={exit_code}, OOMKilled={oom_killed})."
        ),
        "beginner_guide": (
            f"Container '{name}' stopped or failed healthchecks. Inspect the last 80 log lines below "
            "and check environment variables, ports, or memory limits."
        ),
        "engineer_commands": [],
        "checklist": [
            f"Review logs for '{name}' around exit code {exit_code}.",
            "Verify required wired env vars in .pocketshift/wired.env.",
            "Restart or redeploy after fixing configuration.",
        ],
    })

    detail_prefix = (
        f"Container '{name}' (state={status_str}, exit_code={exit_code}, "
        f"oom_killed={oom_killed}, restarts={restart_count}"
        + (f", health={health_status}" if health_status else "")
        + (f", error={err_msg}" if err_msg else "")
        + ")"
    )
    enriched = {
        "severity": "HIGH" if (oom_killed or exit_code != 0 or health_status == "unhealthy") else base["severity"],
        "root_cause": f"{detail_prefix}: {base['root_cause']}",
        "beginner_guide": f"{detail_prefix}. {base['beginner_guide']}",
        "engineer_commands": [
            f"./pocketshift logs {name} 80",
            f"docker inspect {name} --format '{{{{.State.Status}}}} exit={{{{.State.ExitCode}}}} oom={{{{.State.OOMKilled}}}}'",
            f"docker logs --tail 80 {name}",
            *base.get("engineer_commands", [])[:2],
        ],
        "checklist": list(base.get("checklist", [])),
    }
    return f"live-host:{name} ({inferred})", enriched


def _inspect_live_host_containers(container_name: str | None = None) -> dict[str, Any]:
    """Inspect real exited, unhealthy, or restarting Docker containers (or a named container)."""
    import docker_engine

    if not docker_engine.is_available():
        return {
            "available": False,
            "inspected": [],
            "target": None,
            "logs_excerpt": "",
        }

    containers = docker_engine.list_containers(all=True)
    candidates: list[dict[str, Any]] = []
    if container_name:
        ref = docker_engine.resolve_container_ref(container_name)
        for c in containers:
            if c["name"] == ref or c["id"] == container_name or c["service_name"] == container_name:
                candidates.append(c)
                break
    else:
        for c in containers:
            st = str(c.get("state", "")).lower()
            status_txt = str(c.get("status", "")).lower()
            if st in {"exited", "restarting", "dead"} or "unhealthy" in status_txt:
                candidates.append(c)

    inspected: list[dict[str, Any]] = []
    target_detail: tuple[str, dict[str, Any], str] | None = None

    for c in candidates[:6]:
        info = docker_engine.inspect_container(c["name"])
        if not info:
            continue
        state = info.get("State") or {}
        exit_code = int(state.get("ExitCode") or 0)
        oom_killed = bool(state.get("OOMKilled", False))
        err_msg = str(state.get("Error") or "").strip()
        health_status = str(((state.get("Health") or {}).get("Status")) or "").lower()
        try:
            logs_res = docker_engine.get_container_logs(c["name"], tail=80)
            log_text = logs_res.get("text", "")
        except Exception:
            log_text = ""

        inspected.append(
            {
                "id": c["id"],
                "name": c["name"],
                "image": c["image"],
                "state": c["state"],
                "status": c["status"],
                "exit_code": exit_code,
                "oom_killed": oom_killed,
                "error": err_msg,
                "health": health_status or None,
                "restart_count": int(info.get("RestartCount") or 0),
                "log_lines": len(log_text.splitlines()) if log_text else 0,
            }
        )
        # Prefer failing / OOM / unhealthy / restarting container over clean exit 0
        is_failure = oom_killed or exit_code != 0 or c["state"] in {"restarting", "dead"} or health_status == "unhealthy"
        if target_detail is None or (is_failure and not (target_detail[1].get("State") or {}).get("OOMKilled")):
            if is_failure or target_detail is None:
                target_detail = (c["name"], info, log_text)

    return {
        "available": True,
        "total_containers": len(containers),
        "inspected": inspected,
        "target": target_detail,
    }


async def diagnose_incident(
    scenario: str | None = None,
    logs: str | None = None,
    container_name: str | None = None,
) -> dict[str, Any]:
    """Run deterministic RCA, live Docker host crash inspection, and optional Ollama enrichment."""
    raw_logs = (logs or "").strip()
    chosen = (scenario or "").strip()
    target_container = (container_name or "").strip() or None

    if chosen.lower() == "live-host" or target_container is not None:
        live = await asyncio.to_thread(_inspect_live_host_containers, target_container)
        if not live["available"]:
            pb = {
                "severity": "MEDIUM",
                "root_cause": "Docker Engine socket is not reachable from the control plane, so live host containers could not be inspected.",
                "beginner_guide": "Verify Docker Desktop or the Docker daemon is running and /var/run/docker.sock is mounted into control-plane.",
                "engineer_commands": ["./pocketshift doctor", "docker ps -a", "ls -la /var/run/docker.sock"],
                "checklist": [
                    "Start Docker daemon on the host.",
                    "Confirm docker-compose.yml mounts /var/run/docker.sock:/var/run/docker.sock.",
                ],
            }
            ai_used, ai_summary = await _try_ollama_enrichment("live-host", raw_logs, pb["root_cause"])
            return {
                "scenario": "live-host (daemon-unreachable)",
                "severity": pb["severity"],
                "root_cause": pb["root_cause"],
                "beginner_guide": pb["beginner_guide"],
                "engineer_commands": pb["engineer_commands"],
                "checklist": pb["checklist"],
                "ollama_used": ai_used,
                "ollama_summary": ai_summary or "Docker socket unreachable; deterministic guidance returned.",
                "markdown_runbook": _build_runbook("live-host", pb, ai_summary),
                "inspected_containers": [],
                "live_logs_excerpt": None,
            }

        if live["target"] is None:
            pb = {
                "severity": "LOW",
                "root_cause": f"Inspected {live.get('total_containers', 0)} host container(s): no exited, restarting, or unhealthy containers detected.",
                "beginner_guide": "All inspected Docker containers on this host appear healthy. Pass a specific container name or paste custom logs to analyze a particular service.",
                "engineer_commands": ["./pocketshift ps", "docker ps -a", "./pocketshift logs control-plane 80"],
                "checklist": [
                    "Run `./pocketshift ps` to inspect live CPU, RAM, and port mappings.",
                    "Use `./pocketshift logs <container>` to inspect individual container output.",
                ],
            }
            ai_used, ai_summary = await _try_ollama_enrichment("live-host-healthy", "", pb["root_cause"])
            return {
                "scenario": "live-host (healthy)",
                "severity": pb["severity"],
                "root_cause": pb["root_cause"],
                "beginner_guide": pb["beginner_guide"],
                "engineer_commands": pb["engineer_commands"],
                "checklist": pb["checklist"],
                "ollama_used": ai_used,
                "ollama_summary": ai_summary or "All host containers look healthy.",
                "markdown_runbook": _build_runbook("live-host (healthy)", pb, ai_summary),
                "inspected_containers": live["inspected"],
                "live_logs_excerpt": None,
            }

        cname, cinfo, clog_text = live["target"]
        live_scenario, pb = _classify_inspected_container(cname, cinfo, clog_text)
        excerpt = "\n".join(clog_text.splitlines()[-40:]) if clog_text else ""
        ai_used, ai_summary = await _try_ollama_enrichment(live_scenario, excerpt or raw_logs, pb["root_cause"])
        runbook = _build_runbook(live_scenario, pb, ai_summary)
        if excerpt:
            runbook += f"\n## Live Container Log Tail ({cname})\n```text\n{excerpt}\n```\n"
        return {
            "scenario": live_scenario,
            "severity": pb["severity"],
            "root_cause": pb["root_cause"],
            "beginner_guide": pb["beginner_guide"],
            "engineer_commands": pb["engineer_commands"],
            "checklist": pb["checklist"],
            "ollama_used": ai_used,
            "ollama_summary": ai_summary or "Deterministic live container RCA completed.",
            "markdown_runbook": runbook,
            "inspected_containers": live["inspected"],
            "live_logs_excerpt": excerpt or None,
        }

    if not chosen and raw_logs:
        chosen = _infer_scenario_from_logs(raw_logs)
    elif not chosen:
        chosen = "CrashLoopBackOff"

    playbook = SCENARIO_PLAYBOOKS.get(chosen)
    if playbook is None:
        inferred = _infer_scenario_from_logs(raw_logs or chosen)
        playbook = SCENARIO_PLAYBOOKS.get(
            inferred,
            {
                "severity": "MEDIUM",
                "root_cause": "Unclassified runtime error detected in log stream. Inspect recent exit codes, port bindings, and dependency connectivity.",
                "beginner_guide": (
                    "Something unexpected happened in your logs. Start by reading the last 30 lines before the "
                    "first ERROR, check that dependent services (like Postgres or Redis) are running, and verify "
                    "your environment variables."
                ),
                "engineer_commands": [
                    "docker compose -p pocketshift ps",
                    "docker compose -p pocketshift logs --tail=100",
                    "./pocketshift audit",
                ],
                "checklist": [
                    "Isolate the first fatal error line rather than downstream retry noise.",
                    "Confirm required catalog services are started (`./pocketshift catalog list`).",
                    "Run `./pocketshift audit` to rule out missing healthchecks or secrets.",
                ],
            },
        )
        if inferred != "CustomLogAnalysis":
            chosen = f"{chosen} (matched {inferred})" if chosen != inferred else inferred

    ollama_used, ollama_summary = await _try_ollama_enrichment(chosen, raw_logs, playbook["root_cause"])
    markdown_runbook = _build_runbook(chosen, playbook, ollama_summary)

    return {
        "scenario": chosen,
        "severity": playbook["severity"],
        "root_cause": playbook["root_cause"],
        "beginner_guide": playbook["beginner_guide"],
        "engineer_commands": playbook["engineer_commands"],
        "checklist": playbook["checklist"],
        "ollama_used": ollama_used,
        "ollama_summary": ollama_summary or "Deterministic RCA engine active (install optional 'ollama-ai' catalog profile for local LLM enrichment).",
        "markdown_runbook": markdown_runbook,
        "inspected_containers": [],
        "live_logs_excerpt": None,
    }
