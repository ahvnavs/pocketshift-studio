"""Offline-first AI Hub, BYOK provider status, Assistant Engine & MLOps Tracker."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import time
from typing import Any
import urllib.error
import urllib.request

import cloud_lab
import db


RECOMMENDED_CPU_MODELS: list[dict[str, str]] = [
    {
        "model": "llama3.2:1b",
        "size_hint": "~1.3 GB",
        "pull_cmd": "docker compose -p pocketshift exec ollama-ai ollama pull llama3.2:1b",
        "local_cmd": "ollama pull llama3.2:1b",
        "best_for": "Fast local RCA & DevOps Q&A on CPU-only laptops",
    },
    {
        "model": "qwen2.5:1.5b",
        "size_hint": "~1.0 GB",
        "pull_cmd": "docker compose -p pocketshift exec ollama-ai ollama pull qwen2.5:1.5b",
        "local_cmd": "ollama pull qwen2.5:1.5b",
        "best_for": "Compact code, Dockerfile, YAML & Terraform generation",
    },
    {
        "model": "phi3:mini",
        "size_hint": "~2.2 GB",
        "pull_cmd": "docker compose -p pocketshift exec ollama-ai ollama pull phi3:mini",
        "local_cmd": "ollama pull phi3:mini",
        "best_for": "Stronger reasoning for log triage & RAG evaluation",
    },
]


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


def _http_get_json(url: str, timeout: float = 0.25) -> tuple[bool, Any]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                return True, json.loads(resp.read().decode("utf-8"))
    except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError):
        pass
    return False, None


def _http_post_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    timeout: float = 4.0,
) -> tuple[bool, Any]:
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if 200 <= resp.status < 300:
                return True, json.loads(resp.read().decode("utf-8"))
    except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError):
        pass
    return False, None


def _probe_ollama() -> dict[str, Any]:
    configured_url = os.environ.get("OLLAMA_URL", "http://ollama-ai:11434").strip().rstrip("/")
    ollama_port = int(os.environ.get("POCKETSHIFT_OLLAMA_PORT", "11434"))
    candidates = [configured_url]
    localhost_url = f"http://127.0.0.1:{ollama_port}"
    if localhost_url not in candidates:
        candidates.append(localhost_url)

    running = False
    active_url = configured_url
    installed_models: list[str] = []

    for base in candidates:
        ok, data = _http_get_json(f"{base}/api/tags", timeout=0.25)
        if ok:
            running = True
            active_url = base
            if isinstance(data, dict) and isinstance(data.get("models"), list):
                installed_models = [
                    str(m.get("name"))
                    for m in data["models"]
                    if isinstance(m, dict) and m.get("name")
                ]
            break

    return {
        "running": running,
        "url": active_url,
        "host_url": f"http://localhost:{ollama_port}",
        "default_model": os.environ.get("OLLAMA_MODEL", "llama3.2:1b"),
        "installed_models": installed_models,
        "install_cmd": "./pocketshift catalog install ollama-ai",
        "recommended_models": RECOMMENDED_CPU_MODELS,
    }


def _probe_mlflow() -> dict[str, Any]:
    mlflow_port = int(os.environ.get("POCKETSHIFT_MLFLOW_PORT", "5000"))
    configured_url = os.environ.get("MLFLOW_TRACKING_URI", "http://mlflow:5000").strip().rstrip("/")
    running = _probe_tcp("mlflow", 5000) or _probe_tcp("127.0.0.1", mlflow_port)
    return {
        "running": running,
        "internal_url": configured_url,
        "host_url": f"http://localhost:{mlflow_port}",
        "install_cmd": "./pocketshift catalog install mlflow",
    }


def _byok_status() -> dict[str, dict[str, Any]]:
    """Report presence of optional BYOK keys without ever reading/exposing their values."""
    gemini_configured = bool(os.environ.get("GEMINI_API_KEY", "").strip())
    openai_configured = bool(os.environ.get("OPENAI_API_KEY", "").strip())
    return {
        "gemini": {
            "configured": gemini_configured,
            "env_var": "GEMINI_API_KEY",
            "optional": True,
        },
        "openai": {
            "configured": openai_configured,
            "env_var": "OPENAI_API_KEY",
            "optional": True,
        },
    }


def get_ai_status() -> dict[str, Any]:
    """Return local Ollama status, installed models, BYOK flags, and MLflow reachability."""
    edition = os.environ.get("POCKETSHIFT_EDITION", "pro").lower()
    ollama = _probe_ollama()
    mlflow = _probe_mlflow()
    byok = _byok_status()

    if ollama["running"]:
        active_provider = "ollama"
    elif byok["gemini"]["configured"]:
        active_provider = "gemini"
    else:
        active_provider = "offline"

    return {
        "edition": edition,
        "offline_first": True,
        "active_provider": active_provider,
        "ollama": ollama,
        "byok": byok,
        "mlflow": mlflow,
    }


def _offline_knowledge_answer(question: str, context: str = "") -> dict[str, Any]:
    """Instant deterministic DevOps/K8s/Cloud/MLOps engineering assistant."""
    combined = f"{question}\n{context}".lower()

    if any(k in combined for k in ("oom", "137", "out of memory", "memory limit")):
        return {
            "answer": (
                "Container terminated due to memory pressure (Exit Code 137 / OOMKilled). "
                "Keep PocketShift core services within 256m and size application limits realistically "
                "using requests + limits in Kubernetes or mem_limit in Docker Compose."
            ),
            "recommendations": [
                "Inspect exit status with `docker inspect <ctr> --format '{{.State.OOMKilled}} {{.State.ExitCode}}'`.",
                "Set `resources.requests.memory` and `resources.limits.memory` in your Deployment spec.",
                "Reduce uvicorn/gunicorn worker counts or batch sizes for CPU-bound workloads.",
            ],
            "commands": [
                "docker stats --no-stream",
                "kubectl describe pod <pod> | grep -i -E 'oom|reason|exit'",
            ],
        }

    if any(k in combined for k in ("crashloop", "exit 1", "traceback", "entrypoint", "database_url")):
        return {
            "answer": (
                "CrashLoopBackOff indicates the process exits immediately after startup, usually due to "
                "missing environment variables, unreachable dependencies (Postgres/Redis), or permission errors under non-root UID 1000."
            ),
            "recommendations": [
                "Read previous container logs before the restart backoff window.",
                "Ensure non-root USER 1000:1000 owns writable directories (e.g. /state or /tmp).",
                "Verify dependent catalog services are started (`./pocketshift catalog list`).",
            ],
            "commands": [
                "kubectl logs <pod> --previous --tail=100",
                "docker compose -p pocketshift logs --tail=100",
            ],
        }

    if any(k in combined for k in ("localstack", "azurite", "s3", "azure", "terraform", "aws", "4566", "10000")):
        return {
            "answer": (
                "PocketShift Cloud Lab emulates AWS (LocalStack on port 4566) and Azure Storage (Azurite on ports 10000-10002) "
                "with zero cloud spend. Point SDKs and Terraform `endpoints` blocks to `http://localhost:4566` (host) or `http://aws-mock:4566` (in-network)."
            ),
            "recommendations": [
                "Use `skip_credentials_validation = true` and `s3_use_path_style = true` in local Terraform mode.",
                "Start only the emulator you need: `./pocketshift catalog install aws-mock` or `azure-mock`.",
                "Verify health via `GET /api/cloud/status` or `aws --endpoint-url=http://localhost:4566 sts get-caller-identity`.",
            ],
            "commands": [
                "./pocketshift catalog install aws-mock",
                "AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test aws --endpoint-url=http://localhost:4566 s3 ls",
            ],
        }

    if any(k in combined for k in ("mlflow", "ollama", "rag", "llm", "benchmark", "model", "ai")):
        return {
            "answer": (
                "PocketShift AI & MLOps Hub tracks prompt evaluations and latency metrics directly in local SQLite "
                "(`ml_experiments` and `ml_runs`) at zero extra RAM, and automatically integrates with `ollama-ai` (port 11434) "
                "and `mlflow` (port 5000) whenever those on-demand profiles are installed."
            ),
            "recommendations": [
                "Use compact quantized models (`llama3.2:1b`, `qwen2.5:1.5b`, `phi3:mini`) on CPU hosts.",
                "Run `./pocketshift mlops-demo` or `POST /api/mlops/benchmark` to record reproducible baseline metrics.",
                "Scaffold an AI starter with `./pocketshift scaffold ai-rag-api my-rag`.",
            ],
            "commands": [
                "./pocketshift ai-status",
                "./pocketshift mlops-demo",
            ],
        }

    if any(k in combined for k in ("docker", "non-root", "security", "audit", "k8s", "kubernetes", "github actions", "ci")):
        return {
            "answer": (
                "Follow DevSecOps hardening defaults: pin immutable base image tags, add `.dockerignore`, run containers as "
                "`USER 1000:1000`, enforce `runAsNonRoot: true` and `allowPrivilegeEscalation: false` in Kubernetes, and restrict "
                "GitHub Actions workflows to least-privilege `permissions: contents: read`."
            ),
            "recommendations": [
                "Generate hardened Dockerfile, CI/CD, K8s, and Terraform artifacts via `POST /api/devops/blueprints`.",
                "Run `./pocketshift audit` to inspect category sub-scores across Security, Containers, Reliability, and Cloud IaC.",
            ],
            "commands": [
                "./pocketshift audit",
                "./pocketshift scaffold python-fastapi demo-api",
            ],
        }

    return {
        "answer": (
            "PocketShift offline engineering assistant analyzed your query. Use `./pocketshift audit` for static DevSecOps "
            "checks, `POST /api/devops/blueprints` for hardened Dockerfile/K8s/CI/Terraform templates, `/api/cloud/status` for "
            "LocalStack & Azurite recipes, and `./pocketshift mlops-demo` to benchmark local AI workloads."
        ),
        "recommendations": [
            "Keep core services lightweight (<= 256m RAM per container) and start catalog tools on demand.",
            "Install `ollama-ai` only when you need live local LLM inference, and remove it afterwards to reclaim RAM.",
        ],
        "commands": [
            "./pocketshift status",
            "./pocketshift audit",
            "./pocketshift ai-status",
        ],
    }


def _call_ollama_sync(ollama_url: str, model: str, prompt: str) -> tuple[bool, str]:
    ok, data = _http_post_json(
        f"{ollama_url.rstrip('/')}/api/generate",
        {"model": model, "prompt": prompt, "stream": False},
        timeout=5.0,
    )
    if ok and isinstance(data, dict):
        text = str(data.get("response", "")).strip()
        if text:
            return True, text
    return False, ""


def _call_gemini_sync(prompt: str) -> tuple[bool, str]:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return False, ""
    url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"maxOutputTokens": 400, "temperature": 0.2},
    }
    ok, data = _http_post_json(
        url,
        payload,
        headers={"x-goog-api-key": api_key},
        timeout=5.0,
    )
    if ok and isinstance(data, dict):
        try:
            text = (
                data.get("candidates", [{}])[0]
                .get("content", {})
                .get("parts", [{}])[0]
                .get("text", "")
                .strip()
            )
            if text:
                return True, text
        except (IndexError, AttributeError, TypeError):
            pass
    return False, ""


async def assist(
    question: str,
    provider: str = "auto",
    context: str = "",
    model: str | None = None,
) -> dict[str, Any]:
    """Answer DevOps/K8s/Cloud/MLOps queries via Ollama, optional BYOK Gemini, or offline engine."""
    started = time.perf_counter()
    clean_q = (question or "").strip()
    clean_ctx = (context or "").strip()
    req_provider = (provider or "auto").strip().lower()
    status = get_ai_status()
    ollama_info = status["ollama"]
    chosen_model = (model or ollama_info["default_model"]).strip()

    full_prompt = (
        "You are PocketShift DevOps/Cloud/MLOps assistant. Reply concisely with actionable steps.\n"
        f"Question: {clean_q}\n"
        + (f"Context/Logs:\n{clean_ctx[:2000]}\n" if clean_ctx else "")
    )

    provider_used = "offline"
    offline_fallback = True
    live_answer = ""
    fallback_note = ""

    if req_provider in {"auto", "ollama"} and ollama_info["running"]:
        ok, text = await asyncio.to_thread(_call_ollama_sync, ollama_info["url"], chosen_model, full_prompt)
        if ok:
            provider_used = "ollama"
            offline_fallback = False
            live_answer = text
        elif req_provider == "ollama":
            fallback_note = "Ollama was reachable but returned no response; served offline engineering engine."
    elif req_provider == "ollama" and not ollama_info["running"]:
        fallback_note = "Ollama service is not running; served deterministic offline engineering engine."

    if not live_answer and req_provider in {"auto", "gemini"} and status["byok"]["gemini"]["configured"]:
        ok, text = await asyncio.to_thread(_call_gemini_sync, full_prompt)
        if ok:
            provider_used = "gemini"
            chosen_model = "gemini-2.0-flash"
            offline_fallback = False
            live_answer = text
        elif req_provider == "gemini":
            fallback_note = "BYOK Gemini request did not succeed; served deterministic offline engineering engine."
    elif req_provider == "gemini" and not status["byok"]["gemini"]["configured"]:
        fallback_note = "GEMINI_API_KEY is not configured; served deterministic offline engineering engine."

    offline_payload = _offline_knowledge_answer(clean_q, clean_ctx)
    answer_text = live_answer or offline_payload["answer"]
    if fallback_note and offline_fallback:
        answer_text = f"{answer_text}\n\nNote: {fallback_note}"

    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return {
        "provider_requested": req_provider,
        "provider_used": provider_used,
        "model": chosen_model if not offline_fallback else "pocketshift-offline-kb",
        "offline_fallback": offline_fallback,
        "latency_ms": latency_ms,
        "answer": answer_text,
        "recommendations": offline_payload["recommendations"],
        "commands": offline_payload["commands"],
    }


def _score_eval_output(prompt: str, answer: str, recommendations: list[str], commands: list[str]) -> tuple[float, dict[str, float]]:
    """Compute deterministic benchmark quality metrics (0-100 scale)."""
    completeness = min(1.0, len(answer) / 140.0)
    actionability = min(1.0, (len(recommendations) + len(commands)) / 4.0)
    prompt_terms = [w for w in prompt.lower().split() if len(w) > 3][:8]
    if prompt_terms:
        hits = sum(1 for w in prompt_terms if w in answer.lower())
        relevance = min(1.0, max(0.5, hits / max(1, len(prompt_terms))))
    else:
        relevance = 0.85
    composite = round((0.40 * completeness + 0.35 * actionability + 0.25 * relevance) * 100.0, 2)
    return composite, {
        "completeness": round(completeness * 100.0, 2),
        "actionability": round(actionability * 100.0, 2),
        "relevance": round(relevance * 100.0, 2),
    }


def record_ml_run(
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
) -> dict[str, Any]:
    """Persist an MLOps run in SQLite and attach MLflow readiness metadata."""
    mlflow = _probe_mlflow()
    run = db.save_ml_run(
        experiment_name=experiment_name,
        model_name=model_name,
        provider=provider,
        prompt_preview=prompt_preview,
        latency_ms=latency_ms,
        score=score,
        status=status,
        params=params,
        metrics=metrics,
    )
    return {
        "run": run,
        "mlflow_ready": mlflow["running"],
        "mlflow_tracking_url": mlflow["host_url"] if mlflow["running"] else None,
    }


async def run_benchmark(
    *,
    experiment_name: str = "pocketshift-devops-eval",
    prompt: str | None = None,
    model_name: str | None = None,
    provider: str = "auto",
) -> dict[str, Any]:
    """Execute a live or offline benchmark evaluation and persist it in SQLite ml_runs."""
    eval_prompt = (prompt or "").strip() or (
        "Diagnose Kubernetes CrashLoopBackOff with non-root container hardening and LocalStack S3 endpoint checks."
    )
    res = await assist(eval_prompt, provider=provider, model=model_name)
    score, sub_metrics = _score_eval_output(
        eval_prompt,
        res["answer"],
        res["recommendations"],
        res["commands"],
    )
    persisted = record_ml_run(
        experiment_name=experiment_name,
        model_name=model_name or res["model"],
        provider=res["provider_used"],
        prompt_preview=eval_prompt,
        latency_ms=res["latency_ms"],
        score=score,
        status="completed",
        params={
            "provider_requested": provider,
            "offline_fallback": res["offline_fallback"],
        },
        metrics={
            **sub_metrics,
            "latency_ms": res["latency_ms"],
            "answer_chars": len(res["answer"]),
        },
    )
    overview = get_mlops_overview()
    return {
        **persisted,
        "answer_preview": res["answer"][:240],
        "overview": overview,
    }


def get_mlops_overview(limit: int = 20) -> dict[str, Any]:
    """Return MLOps experiments, recent runs, stats, and MLflow/Ollama/Cloud readiness."""
    summary = db.get_mlops_summary(limit=limit)
    ai_status = get_ai_status()
    cloud_status = cloud_lab.get_cloud_status()
    return {
        **summary,
        "readiness": {
            "mlflow_running": ai_status["mlflow"]["running"],
            "mlflow_url": ai_status["mlflow"]["host_url"],
            "ollama_running": ai_status["ollama"]["running"],
            "ollama_url": ai_status["ollama"]["host_url"],
            "aws_mock_running": cloud_status["aws_mock"]["running"],
            "azure_mock_running": cloud_status["azure_mock"]["running"],
            "sqlite_persistence": True,
        },
    }
