"""Tests for Kubernetes YAML remediations, scan_runner, lab/k8s, and CLI."""

from __future__ import annotations

from pathlib import Path

import yaml
from typer.testing import CliRunner

from cloudsentinel.cli.main import app
from cloudsentinel.core.models import ProviderType, RemediationFormat
from cloudsentinel.remediation import KubernetesRemediationGenerator
from cloudsentinel.scan_runner import run_kubernetes_scan


def test_kubernetes_scan_and_all_remediations_on_lab_k8s(tmp_path: Path) -> None:
    lab_k8s = Path(__file__).resolve().parents[2] / "lab" / "k8s"
    result, resources_by_uid = run_kubernetes_scan(lab_k8s, cluster_name="lab-k8s")

    assert result.provider == ProviderType.KUBERNETES
    assert result.resources_scanned == 6
    assert result.evaluation_issues == ()
    assert 0.0 <= result.score.overall < 100.0
    assert result.compliance is not None
    assert "CIS_K8S" in {fw.framework for fw in result.compliance.frameworks}

    found_checks = {f.check_id for f in result.findings}
    assert {
        "CS-K8S-001",
        "CS-K8S-002",
        "CS-K8S-003",
        "CS-K8S-004",
        "CS-K8S-005",
        "CS-K8S-006",
        "CS-K8S-007",
        "CS-K8S-009",
    } <= found_checks

    gen = KubernetesRemediationGenerator()
    for f in result.findings:
        assert gen.supports(f.check_id, RemediationFormat.KUBERNETES_YAML)
        plan = gen.generate(f, resources_by_uid[f.resource.uid])
        assert plan.format == RemediationFormat.KUBERNETES_YAML
        assert plan.blast_radius
        assert plan.rollback_hint
        docs = list(yaml.safe_load_all(plan.code))
        assert len(docs) == 1
        assert isinstance(docs[0], dict)


def test_cli_kubernetes_scan_and_fix_end_to_end(tmp_path: Path) -> None:
    lab_k8s = Path(__file__).resolve().parents[2] / "lab" / "k8s"
    json_out = tmp_path / "k8s-scan.json"
    fixes_dir = tmp_path / "fixes"
    runner = CliRunner()

    scan_res = runner.invoke(
        app,
        [
            "scan",
            "--provider",
            "kubernetes",
            "--manifests",
            str(lab_k8s),
            "--format",
            "json",
            "--out",
            str(json_out),
        ],
    )
    assert scan_res.exit_code == 0, scan_res.stdout
    assert json_out.exists()

    fix_res = runner.invoke(
        app,
        [
            "fix",
            "--provider",
            "kubernetes",
            "--manifests",
            str(lab_k8s),
            "--all",
            "--out-dir",
            str(fixes_dir),
        ],
    )
    assert fix_res.exit_code == 0, fix_res.stdout
    yaml_files = list(fixes_dir.glob("*.yaml"))
    assert len(yaml_files) >= 6
