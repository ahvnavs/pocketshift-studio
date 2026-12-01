"""Read-only workspace inspection for PocketShift v2.0."""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path
from typing import Any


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

EXT_LANGUAGE_MAP = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".rb": "ruby",
    ".php": "php",
    ".sh": "shell",
    ".bash": "shell",
    ".html": "html",
    ".css": "css",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".tf": "terraform",
    ".sql": "sql",
    ".md": "markdown",
}


def resolve_workspace_root(workspace_dir: str | None = None) -> Path:
    """Resolve workspace path without ever writing to it."""
    return Path(
        workspace_dir
        or os.environ.get("POCKETSHIFT_WORKSPACE_DIR")
        or ("/workspace" if Path("/workspace").exists() else ".")
    )


def _detect_python_frameworks(text: str, frameworks: set[str]) -> None:
    lower = text.lower()
    for pkg in ("fastapi", "uvicorn", "flask", "django", "pydantic", "pytest", "sqlalchemy", "celery"):
        if pkg in lower:
            frameworks.add(pkg)


def _detect_node_frameworks(text: str, frameworks: set[str]) -> None:
    try:
        pkg = json.loads(text)
    except json.JSONDecodeError:
        return
    deps: dict[str, Any] = {}
    for section in ("dependencies", "devDependencies"):
        part = pkg.get(section)
        if isinstance(part, dict):
            deps.update(part)
    for name, label in (
        ("next", "nextjs"),
        ("react", "react"),
        ("vue", "vue"),
        ("express", "express"),
        ("fastify", "fastify"),
        ("nestjs", "nestjs"),
        ("@nestjs/core", "nestjs"),
    ):
        if name in deps:
            frameworks.add(label)


def summarize_workspace(workspace_dir: str | None = None) -> dict[str, Any]:
    """Inspect workspace strictly read-only and compute stack & readiness summary."""
    root = resolve_workspace_root(workspace_dir)

    type_counts: Counter[str] = Counter()
    languages: set[str] = set()
    frameworks: set[str] = set()
    total_files = 0
    total_dirs = 0

    has_dockerfile = False
    has_compose = False
    has_kubernetes = False
    has_terraform = False
    has_github_actions = False
    has_dependency_manifest = False
    has_readme = False
    has_healthcheck_hint = False

    if root.exists():
        for current_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            total_dirs += len(dirs)
            cur_path = Path(current_root)
            rel_dir = cur_path.relative_to(root)
            rel_dir_posix = rel_dir.as_posix()

            if rel_dir_posix in {"charts", "k8s", "manifests"} or rel_dir_posix.startswith(("charts/", "k8s/")):
                has_kubernetes = True

            for fname in sorted(files):
                fpath = cur_path / fname
                rel_posix = (rel_dir / fname).as_posix() if rel_dir_posix != "." else fname
                total_files += 1

                lower = fname.lower()
                suffix = fpath.suffix.lower()

                if lower == "dockerfile" or lower.startswith("dockerfile."):
                    file_type = "Dockerfile"
                    has_dockerfile = True
                    frameworks.add("docker")
                elif suffix:
                    file_type = suffix
                else:
                    file_type = "no_ext"
                type_counts[file_type] += 1

                if suffix in EXT_LANGUAGE_MAP:
                    languages.add(EXT_LANGUAGE_MAP[suffix])

                if lower in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
                    has_compose = True
                    frameworks.add("docker-compose")
                if lower == "chart.yaml":
                    has_kubernetes = True
                    frameworks.add("helm")
                    frameworks.add("kubernetes")
                if lower in {"deployment.yaml", "deployment.yml", "service.yaml", "service.yml"}:
                    has_kubernetes = True
                    frameworks.add("kubernetes")
                if suffix == ".tf":
                    has_terraform = True
                    frameworks.add("terraform")
                if rel_posix.startswith(".github/workflows/") and suffix in {".yml", ".yaml"}:
                    has_github_actions = True
                    frameworks.add("github-actions")
                if lower in {"requirements.txt", "pyproject.toml", "package.json", "go.mod", "cargo.toml"}:
                    has_dependency_manifest = True
                if lower.startswith("readme"):
                    has_readme = True
                if "prometheus" in lower:
                    frameworks.add("prometheus")
                if "grafana" in rel_posix.lower():
                    frameworks.add("grafana")

                try:
                    if fpath.stat().st_size <= 256_000:
                        if lower in {"requirements.txt", "pyproject.toml"}:
                            _detect_python_frameworks(
                                fpath.read_text(encoding="utf-8", errors="ignore"),
                                frameworks,
                            )
                        elif lower == "package.json":
                            _detect_node_frameworks(
                                fpath.read_text(encoding="utf-8", errors="ignore"),
                                frameworks,
                            )
                        elif lower == "go.mod":
                            frameworks.add("go-modules")
                        elif lower in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml", "dockerfile"}:
                            content = fpath.read_text(encoding="utf-8", errors="ignore").lower()
                            if "healthcheck" in content or "healthz" in content:
                                has_healthcheck_hint = True
                        elif suffix in {".yml", ".yaml"} and not has_kubernetes:
                            head = fpath.read_text(encoding="utf-8", errors="ignore")[:1024]
                            if "apiVersion:" in head and "kind:" in head:
                                has_kubernetes = True
                                frameworks.add("kubernetes")
                except OSError:
                    continue

    checks = [
        {
            "name": "Containerization (Dockerfile)",
            "passed": has_dockerfile,
            "weight": 20,
            "detail": "Dockerfile present for reproducible builds." if has_dockerfile else "Add a non-root Dockerfile.",
        },
        {
            "name": "Local Orchestration (Compose)",
            "passed": has_compose,
            "weight": 20,
            "detail": "Compose manifest detected." if has_compose else "Add docker-compose.yml for repeatable local runs.",
        },
        {
            "name": "Cluster Deployment (K8s / Helm)",
            "passed": has_kubernetes,
            "weight": 20,
            "detail": "Kubernetes or Helm chart manifests found." if has_kubernetes else "Optional: add Helm chart or K8s manifests.",
        },
        {
            "name": "Dependency Manifest",
            "passed": has_dependency_manifest,
            "weight": 15,
            "detail": "Pinned dependency manifest detected." if has_dependency_manifest else "Add requirements.txt / package.json / go.mod.",
        },
        {
            "name": "CI/CD Automation (GitHub Actions)",
            "passed": has_github_actions,
            "weight": 10,
            "detail": "GitHub Actions workflow detected." if has_github_actions else "Add .github/workflows/ CI checks.",
        },
        {
            "name": "Healthcheck Configuration",
            "passed": has_healthcheck_hint,
            "weight": 10,
            "detail": "Healthcheck / /healthz probe detected." if has_healthcheck_hint else "Define service healthchecks.",
        },
        {
            "name": "Documentation (README)",
            "passed": has_readme,
            "weight": 5,
            "detail": "Project README found." if has_readme else "Add a README.md for onboarding.",
        },
    ]

    readiness_score = sum(c["weight"] for c in checks if c["passed"])
    sorted_counts = dict(sorted(type_counts.items(), key=lambda kv: (-kv[1], kv[0])))

    return {
        "workspace": str(root),
        "read_only": True,
        "total_files": total_files,
        "total_dirs": total_dirs,
        "languages": sorted(languages),
        "frameworks": sorted(frameworks),
        "file_counts_by_type": sorted_counts,
        "infrastructure": {
            "has_dockerfile": has_dockerfile,
            "has_compose": has_compose,
            "has_kubernetes": has_kubernetes,
            "has_terraform": has_terraform,
            "has_github_actions": has_github_actions,
        },
        "readiness_score": readiness_score,
        "readiness_checks": checks,
    }
