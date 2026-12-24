"""Tests for GCP Asset snapshot collector, CS-GCP-* checks, and Azure/GCP Terraform fixes."""

from __future__ import annotations

import json
from pathlib import Path

import hcl2
from typer.testing import CliRunner

from cloudsentinel.checks.azure import load_all_azure_checks
from cloudsentinel.checks.gcp import load_all_gcp_checks
from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.core.models import (
    Confidence,
    EvaluationReason,
    ExposureContext,
    ExposureLevel,
    ProviderType,
    RemediationFormat,
    Resource,
)
from cloudsentinel.providers.gcp import GCPSnapshotCollector
from cloudsentinel.remediation import TerraformRemediationGenerator
from cloudsentinel.scan_runner import run_azure_scan, run_gcp_scan


def test_gcp_lab_vulnerable_and_compliant_baselines() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    vuln_res, _ = run_gcp_scan(repo_root / "lab" / "gcp" / "vulnerable.json")
    assert vuln_res.provider == ProviderType.GCP
    assert vuln_res.resources_scanned == 3
    assert vuln_res.score.coverage_pct == 100.0
    assert vuln_res.score.overall < 70.0
    assert {f.check_id for f in vuln_res.findings} == {
        "CS-GCP-GCS-001",
        "CS-GCP-GCS-002",
        "CS-GCP-FIREWALL-001",
        "CS-GCP-SQL-001",
    }

    ok_res, _ = run_gcp_scan(repo_root / "lab" / "gcp" / "compliant.json")
    assert ok_res.resources_scanned == 3
    assert ok_res.score.overall == 100.0
    assert ok_res.findings == ()
    assert ok_res.compliance is not None
    cis_gcp = next(
        (fw for fw in ok_res.compliance.frameworks if fw.framework == "CIS_GCP_v2"), None
    )
    assert cis_gcp is not None and cis_gcp.compliance_pct == 100.0


def test_gcp_false_positive_and_fail_loud_guards(tmp_path: Path) -> None:
    snap = tmp_path / "mixed_gcp.json"
    snap.write_text(
        json.dumps(
            {
                "items": [
                    {
                        "name": "//storage.googleapis.com/projects/p1/buckets/enforced-pap",
                        "assetType": "storage.googleapis.com/Bucket",
                        "resource": {
                            "data": {
                                "name": "enforced-pap",
                                "location": "US",
                                "iamConfiguration": {
                                    "uniformBucketLevelAccess": {"enabled": True},
                                    "publicAccessPrevention": "enforced",
                                },
                            }
                        },
                        "iamPolicy": {
                            "bindings": [
                                {"role": "roles/storage.objectViewer", "members": ["allUsers"]}
                            ]
                        },
                    },
                    {
                        "name": "//sqladmin.googleapis.com/projects/p1/instances/ssl-pub-sql",
                        "assetType": "sqladmin.googleapis.com/Instance",
                        "resource": {
                            "data": {
                                "name": "ssl-pub-sql",
                                "region": "us-central1",
                                "settings": {
                                    "ipConfiguration": {
                                        "ipv4Enabled": True,
                                        "requireSsl": True,
                                        "authorizedNetworks": [{"value": "203.0.113.0/24"}],
                                    }
                                },
                            }
                        },
                    },
                    {
                        "name": "//compute.googleapis.com/projects/p1/global/firewalls/web-only",
                        "assetType": "compute.googleapis.com/Firewall",
                        "resource": {
                            "data": {
                                "name": "web-only",
                                "direction": "INGRESS",
                                "sourceRanges": ["0.0.0.0/0"],
                                "allowed": [{"IPProtocol": "tcp", "ports": ["80", "443"]}],
                            }
                        },
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    res, _ = run_gcp_scan(snap)
    by_id = {f.check_id: f for f in res.findings}
    assert set(by_id.keys()) == {"CS-GCP-GCS-001", "CS-GCP-SQL-001"}
    assert by_id["CS-GCP-GCS-001"].confidence == Confidence.LOW
    assert by_id["CS-GCP-SQL-001"].confidence == Confidence.MEDIUM

    broken = tmp_path / "broken.json"
    broken.write_text("{bad-json", encoding="utf-8")
    col = GCPSnapshotCollector(broken).collect()
    assert col.resources == ()
    assert col.evaluation_issues[0].reason == EvaluationReason.API_ERROR

    missing = GCPSnapshotCollector(tmp_path / "nonexistent.json").collect()
    assert missing.evaluation_issues[0].reason == EvaluationReason.NOT_SUPPORTED


def test_cli_scan_gcp_snapshot_and_missing_arg() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    runner = CliRunner()
    bad = runner.invoke(app_cmd := cli_app, ["scan", "--provider", "gcp"])
    assert bad.exit_code == 2

    ok = runner.invoke(
        app_cmd,
        [
            "scan",
            "--provider",
            "gcp",
            "--snapshot",
            str(repo_root / "lab" / "gcp" / "vulnerable.json"),
            "--format",
            "json",
        ],
    )
    assert ok.exit_code == 0, ok.output
    data = json.loads(ok.stdout)
    assert data["provider"] == "gcp"
    assert len(data["findings"]) == 4


def test_multicloud_azure_and_gcp_terraform_fixes_parse_and_sanitize() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    az_res, az_map = run_azure_scan(repo_root / "lab" / "azure" / "vulnerable.json")
    gcp_res, gcp_map = run_gcp_scan(repo_root / "lab" / "gcp" / "vulnerable.json")

    gen = TerraformRemediationGenerator()
    for cid in [c.metadata.id for c in (*load_all_azure_checks(), *load_all_gcp_checks())]:  # type: ignore[attr-defined]
        assert gen.supports(cid, RemediationFormat.TERRAFORM)
        assert gen.supports(cid, RemediationFormat.OPENTOFU)
        assert not gen.supports(cid, RemediationFormat.AWSCLI)
        assert not gen.supports(cid, RemediationFormat.CLOUDFORMATION)

    all_findings = (*az_res.findings, *gcp_res.findings)
    all_resources = {**az_map, **gcp_map}
    assert len(all_findings) == 8

    for f in all_findings:
        res_obj = all_resources[f.resource.uid]
        plan = gen.generate(f, res_obj, fmt=RemediationFormat.TERRAFORM)
        hcl2.loads(plan.code)
        assert "import {" in plan.code
        assert plan.blast_radius
        assert plan.rollback_hint

        tofu_plan = gen.generate(f, res_obj, fmt=RemediationFormat.OPENTOFU)
        hcl2.loads(tofu_plan.code)

    # Hostile injection defense check on GCP & Azure templates
    hostile_gcp = Resource(
        uid=Resource.make_uid(
            provider=ProviderType.GCP,
            account_id="proj-1",
            region="us",
            service="storage",
            native_id='bad";${var.leak}bucket',
        ),
        provider=ProviderType.GCP,
        account_id="proj-1",
        region="us",
        service="storage",
        resource_type="google_storage_bucket",
        native_id='bad";${var.leak}bucket',
        name='bad";${var.leak}bucket',
        attributes={
            "bucket_name": 'bad";${var.leak}bucket',
            "location": "US",
            "uniform_bucket_level_access": False,
            "public_iam_members": ["allUsers"],
        },
        context=ExposureContext(exposure=ExposureLevel.PUBLIC_INTERNET),
    )
    hostile_plan = gen.generate(gcp_res.findings[0], hostile_gcp)
    hcl2.loads(hostile_plan.code)
    assert "$${var.leak}" in hostile_plan.code
