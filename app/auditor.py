"""Static security & reliability auditor for read-only /workspace inspection."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any
import yaml


SKIP_DIRS = {
    ".git",
    "node_modules",
    ".pocketshift",
    "dist",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Hardcoded AWS Access Key ID detected. Move credentials to environment variables or a secret manager.",
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b"),
        "Hardcoded GitHub personal/app token detected. Revoke and inject via CI/runtime secrets.",
    ),
    (
        "PRIVATE_KEY",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "Private cryptographic key committed to workspace. Store keys outside the repository.",
    ),
    (
        "HARDCODED_SECRET",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret[_-]?key|auth[_-]?token|db_password|password)\b\s*[:=]\s*["']([A-Za-z0-9/+=._-]{10,})["']"""
        ),
        "Potential hardcoded secret/password literal found. Use environment variable references instead.",
    ),
]

PLACEHOLDER_WORDS = {
    "changeme",
    "change-me",
    "change_me",
    "example",
    "placeholder",
    "dummy",
    "your_api_key",
    "your-secret",
    "pocketshift_local",
    "pocketshift_local_dev",
    "localhost",
}

SEVERITY_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
SEVERITY_PENALTY = {"HIGH": 15, "MEDIUM": 7, "LOW": 2}


def _should_skip_secret_file(rel_path: str) -> bool:
    """Skip documentation, examples, and scanner definitions to avoid false positives."""
    lower = rel_path.lower()
    if lower.endswith((".example", ".md", ".txt", ".html", ".css", ".svg", ".png")):
        return True
    if lower in {"app/auditor.py", "app/diagnostics.py"}:
        return True
    if lower.startswith(("docs/", "site/")):
        return True
    return False


def _scan_secrets(rel_path: str, text: str, findings: list[dict[str, Any]]) -> None:
    if _should_skip_secret_file(rel_path):
        return
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*")):
            continue
        for rule_id, pattern, remediation in SECRET_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            if rule_id == "HARDCODED_SECRET" and match.lastindex:
                val = match.group(1).lower()
                if val in PLACEHOLDER_WORDS or val.startswith(("${", "{{", "<")):
                    continue
            findings.append(
                {
                    "severity": "HIGH",
                    "rule": rule_id,
                    "file": rel_path,
                    "line": lineno,
                    "message": f"Sensitive pattern matched rule {rule_id}.",
                    "remediation": remediation,
                }
            )


def _scan_dockerfile(rel_path: str, text: str, findings: list[dict[str, Any]]) -> None:
    has_user = False
    last_user_root = False
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()
        if upper.startswith("FROM "):
            image_ref = line.split()[1] if len(line.split()) > 1 else ""
            if image_ref.endswith(":latest") or (":" not in image_ref and "@" not in image_ref and image_ref.lower() != "scratch"):
                findings.append(
                    {
                        "severity": "MEDIUM",
                        "rule": "DOCKER_LATEST_TAG",
                        "file": rel_path,
                        "line": lineno,
                        "message": f"Base image '{image_ref}' uses ':latest' or an unpinned tag.",
                        "remediation": "Pin an immutable version tag (e.g., python:3.11-slim) for reproducible builds.",
                    }
                )
        if upper.startswith("USER "):
            has_user = True
            user_val = line.split()[1].lower() if len(line.split()) > 1 else ""
            last_user_root = user_val in {"root", "0", "0:0"}
            if last_user_root:
                findings.append(
                    {
                        "severity": "HIGH",
                        "rule": "DOCKER_ROOT_USER",
                        "file": rel_path,
                        "line": lineno,
                        "message": f"Container explicitly runs as root ('USER {user_val}').",
                        "remediation": "Create and switch to a non-root user such as 'USER 1000:1000'.",
                    }
                )
    if not has_user:
        findings.append(
            {
                "severity": "MEDIUM",
                "rule": "DOCKER_MISSING_USER",
                "file": rel_path,
                "line": 1,
                "message": "Dockerfile has no USER directive and defaults to running as root.",
                "remediation": "Add 'USER 1000:1000' before CMD/ENTRYPOINT.",
            }
        )


def _scan_yaml_manifest(rel_path: str, text: str, findings: list[dict[str, Any]]) -> None:
    if "{{" in text and "}}" in text:
        # Helm templates contain Go template syntax rather than static YAML.
        return
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        return

    for doc in docs:
        if not isinstance(doc, dict):
            continue

        # Docker Compose services check
        services = doc.get("services")
        if isinstance(services, dict):
            for svc_name, svc in services.items():
                if not isinstance(svc, dict):
                    continue
                deploy_mem = (
                    svc.get("deploy", {})
                    .get("resources", {})
                    .get("limits", {})
                    .get("memory")
                    if isinstance(svc.get("deploy"), dict)
                    else None
                )
                if not svc.get("mem_limit") and not deploy_mem:
                    findings.append(
                        {
                            "severity": "MEDIUM",
                            "rule": "COMPOSE_NO_MEM_LIMIT",
                            "file": rel_path,
                            "line": 1,
                            "message": f"Compose service '{svc_name}' lacks mem_limit / memory limit.",
                            "remediation": f"Set 'mem_limit: 256m' on service '{svc_name}' to prevent host OOM.",
                        }
                    )
                if not svc.get("healthcheck"):
                    findings.append(
                        {
                            "severity": "LOW",
                            "rule": "COMPOSE_NO_HEALTHCHECK",
                            "file": rel_path,
                            "line": 1,
                            "message": f"Compose service '{svc_name}' has no healthcheck defined.",
                            "remediation": f"Add a 'healthcheck' block to '{svc_name}' for reliable startup readiness.",
                        }
                    )

        # Kubernetes workload check
        kind = str(doc.get("kind", ""))
        if kind in {"Deployment", "StatefulSet", "DaemonSet", "Pod"}:
            pod_spec = (
                doc.get("spec", {})
                if kind == "Pod"
                else doc.get("spec", {}).get("template", {}).get("spec", {})
            )
            if not isinstance(pod_spec, dict):
                continue
            containers = pod_spec.get("containers", [])
            if not isinstance(containers, list):
                continue
            for ctr in containers:
                if not isinstance(ctr, dict):
                    continue
                cname = ctr.get("name", "container")
                limits = ctr.get("resources", {}).get("limits", {}) if isinstance(ctr.get("resources"), dict) else {}
                if not isinstance(limits, dict) or not limits.get("memory"):
                    findings.append(
                        {
                            "severity": "MEDIUM",
                            "rule": "K8S_NO_MEM_LIMIT",
                            "file": rel_path,
                            "line": 1,
                            "message": f"{kind} container '{cname}' lacks resources.limits.memory.",
                            "remediation": "Define resources.limits.memory to prevent noisy-neighbor eviction.",
                        }
                    )
                if not ctr.get("livenessProbe") and not ctr.get("readinessProbe"):
                    findings.append(
                        {
                            "severity": "LOW",
                            "rule": "K8S_NO_PROBES",
                            "file": rel_path,
                            "line": 1,
                            "message": f"{kind} container '{cname}' has no livenessProbe or readinessProbe.",
                            "remediation": "Configure readinessProbe and livenessProbe for safe rollouts.",
                        }
                    )


def _scan_terraform(rel_path: str, text: str, findings: list[dict[str, Any]]) -> None:
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "0.0.0.0/0" in line:
            findings.append(
                {
                    "severity": "HIGH",
                    "rule": "TF_OPEN_CIDR",
                    "file": rel_path,
                    "line": lineno,
                    "message": "Terraform network rule exposes 0.0.0.0/0.",
                    "remediation": "Restrict CIDR blocks to specific VPC subnets or trusted IP ranges.",
                }
            )
        if re.search(r"""(?i)\b(?:actions|action|resources|resource)\b\s*=\s*(?:\[\s*)?["']\*["']""", line):
            findings.append(
                {
                    "severity": "HIGH",
                    "rule": "TF_IAM_WILDCARD",
                    "file": rel_path,
                    "line": lineno,
                    "message": "Terraform IAM policy uses wildcard '*' permission or resource.",
                    "remediation": "Apply least-privilege IAM actions and explicit resource ARNs.",
                }
            )


def _build_markdown(score: int, summary: dict[str, int], findings: list[dict[str, Any]], scanned_files: int) -> str:
    lines = [
        "# PocketShift Security & Reliability Audit Report",
        "",
        f"- **Score:** {score}/100",
        f"- **Files Scanned:** {scanned_files}",
        f"- **Findings:** HIGH={summary['HIGH']}, MEDIUM={summary['MEDIUM']}, LOW={summary['LOW']}",
        "",
    ]
    if not findings:
        lines.append("All checked manifests, Dockerfiles, Terraform files, and source files passed with zero findings.")
        return "\n".join(lines) + "\n"

    lines.append("| Severity | Rule | File | Line | Issue | Remediation |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for f in findings:
        msg = f["message"].replace("|", "/")
        rem = f["remediation"].replace("|", "/")
        lines.append(f"| {f['severity']} | `{f['rule']}` | `{f['file']}` | {f['line']} | {msg} | {rem} |")
    return "\n".join(lines) + "\n"


def scan_workspace(workspace_dir: str | None = None) -> dict[str, Any]:
    """Scan workspace read-only and return structured findings + Markdown report."""
    root_path = Path(
        workspace_dir
        or os.environ.get("POCKETSHIFT_WORKSPACE_DIR")
        or ("/workspace" if Path("/workspace").exists() else ".")
    )

    findings: list[dict[str, Any]] = []
    scanned_files = 0

    for current_root, dirs, files in os.walk(root_path):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fname in sorted(files):
            fpath = Path(current_root) / fname
            rel_path = str(fpath.relative_to(root_path))
            try:
                if fpath.stat().st_size > 512_000:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            scanned_files += 1
            _scan_secrets(rel_path, text, findings)

            lower = fname.lower()
            if lower == "dockerfile" or lower.startswith("dockerfile."):
                _scan_dockerfile(rel_path, text, findings)
            elif lower.endswith((".yml", ".yaml")):
                _scan_yaml_manifest(rel_path, text, findings)
            elif lower.endswith(".tf"):
                _scan_terraform(rel_path, text, findings)

    findings.sort(key=lambda item: (SEVERITY_RANK.get(item["severity"], 9), item["file"], item["line"]))

    summary = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        sev = f["severity"]
        summary[sev] = summary.get(sev, 0) + 1
        penalty += SEVERITY_PENALTY.get(sev, 0)

    score = max(0, 100 - penalty)
    markdown_report = _build_markdown(score, summary, findings, scanned_files)

    return {
        "workspace": str(root_path),
        "scanned_files": scanned_files,
        "score": score,
        "summary": summary,
        "findings": findings,
        "markdown_report": markdown_report,
    }
