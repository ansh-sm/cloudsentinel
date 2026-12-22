"""Unit and CI budget tests for measured accuracy, mutation score, and 10k+ scale."""

from __future__ import annotations

import sys
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "scripts"


def test_ground_truth_precision_and_recall() -> None:
    sys.path.insert(0, str(_SCRIPTS_DIR))
    try:
        from evaluate_accuracy import evaluate_ground_truth  # type: ignore[import-not-found]
    finally:
        sys.path.pop(0)

    metrics = evaluate_ground_truth()
    assert len(metrics) >= 18
    for check_id, row in metrics.items():
        assert row["precision"] == 1.0, f"{check_id} had false positives: {row}"
        assert row["recall"] == 1.0, f"{check_id} missed true positives: {row}"
        assert row["f1"] == 1.0


def test_ast_mutation_score_above_threshold() -> None:
    sys.path.insert(0, str(_SCRIPTS_DIR))
    try:
        from mutation_test import run_mutation_suite  # type: ignore[import-not-found]
    finally:
        sys.path.pop(0)

    report = run_mutation_suite()
    assert report.total_mutants >= 30
    assert report.mutation_score_pct >= 80.0


def test_10k_scale_benchmark_meets_ci_performance_budget() -> None:
    sys.path.insert(0, str(_SCRIPTS_DIR))
    try:
        from benchmark_scale import run_scale_benchmark  # type: ignore[import-not-found]
    finally:
        sys.path.pop(0)

    metrics = run_scale_benchmark(total_resources=10000)
    assert metrics["total_resources"] == 10000
    assert metrics["coverage_pct"] == 100.0
    assert metrics["findings"] > 0
    assert metrics["total_seconds"] <= 10.0
    assert metrics["resources_per_second"] >= 1000.0
