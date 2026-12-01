"""Deterministic Kubernetes/Docker/Cloud/AI RCA + optional local Ollama enrichment."""

from __future__ import annotations

import os
from typing import Any
import httpx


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


async def diagnose_incident(scenario: str | None = None, logs: str | None = None) -> dict[str, Any]:
    """Run deterministic RCA (plus optional Ollama enrichment if reachable)."""
    raw_logs = (logs or "").strip()
    chosen = (scenario or "").strip()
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
    }
