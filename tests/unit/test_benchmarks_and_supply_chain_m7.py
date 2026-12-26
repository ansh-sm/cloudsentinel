"""Supply-chain, Dockerfile hardening, and performance benchmark tests for M7."""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

from cloudsentinel import __version__

_SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "scripts"


def test_version_is_v1100() -> None:
    assert __version__ == "1.10.0"


def test_dockerfile_dockerignore_and_dependabot_hardening() -> None:
    root = Path(__file__).resolve().parents[2]
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    assert "USER 10001:10001" in dockerfile
    assert "FROM python:3.12-slim@sha256:" in dockerfile
    assert "AS builder" in dockerfile
    assert "AS runtime" in dockerfile
    assert "--require-hashes" in dockerfile
    assert "uv export --frozen" in dockerfile

    dockerignore = (root / ".dockerignore").read_text(encoding="utf-8")
    for pattern in (".git", ".env", "*.tfstate", ".venv"):
        assert pattern in dockerignore

    dep_data = yaml.safe_load((root / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    ecosystems = {entry["package-ecosystem"] for entry in dep_data["updates"]}
    assert ecosystems == {"pip", "github-actions", "docker"}


def test_benchmark_scan_meets_ci_performance_budget() -> None:
    sys.path.insert(0, str(_SCRIPTS_DIR))
    try:
        from benchmark_scan import run_benchmark  # type: ignore[import-not-found]
    finally:
        sys.path.pop(0)

    metrics = run_benchmark(bucket_count=15, sg_count=10, user_count=10)
    assert metrics["resources_scanned"] >= 35
    assert 0 < metrics["api_calls"] <= metrics["resources_scanned"] * 10
    assert metrics["elapsed_seconds"] < 20.0
    assert metrics["resources_per_second"] >= 2.0
