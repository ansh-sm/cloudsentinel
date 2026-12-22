"""Tests for CloudSentinel Azure ARM snapshot collector, checks, compliance, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from cloudsentinel.checks.azure import load_all_azure_checks
from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.core.models import Confidence, EvaluationReason, ProviderType
from cloudsentinel.providers.azure import AzureSnapshotCollector
from cloudsentinel.scan_runner import run_azure_scan


def test_azure_lab_vulnerable_and_compliant_baselines() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    vuln_res, _ = run_azure_scan(repo_root / "lab" / "azure" / "vulnerable.json")
    assert vuln_res.provider == ProviderType.AZURE
    assert vuln_res.resources_scanned == 3
    assert vuln_res.score.coverage_pct == 100.0
    assert vuln_res.score.overall < 70.0
    assert {f.check_id for f in vuln_res.findings} == {
        "CS-AZ-STORAGE-001",
        "CS-AZ-STORAGE-002",
        "CS-AZ-NSG-001",
        "CS-AZ-KEYVAULT-001",
    }

    ok_res, _ = run_azure_scan(repo_root / "lab" / "azure" / "compliant.json")
    assert ok_res.resources_scanned == 3
    assert ok_res.score.overall == 100.0
    assert ok_res.findings == ()
    assert ok_res.compliance is not None
    cis_az = next(
        (fw for fw in ok_res.compliance.frameworks if fw.framework == "CIS_AZURE_v2"), None
    )
    assert cis_az is not None and cis_az.compliance_pct == 100.0


def test_azure_false_positive_and_fail_loud_guards(tmp_path: Path) -> None:
    # Port 443-only NSG stays quiet; deny-default blob lowers confidence to LOW
    snap = tmp_path / "mixed.json"
    snap.write_text(
        json.dumps(
            {
                "value": [
                    {
                        "id": (
                            "/subscriptions/s1/resourceGroups/rg/providers/"
                            "Microsoft.Storage/storageAccounts/denyblob"
                        ),
                        "name": "denyblob",
                        "type": "Microsoft.Storage/storageAccounts",
                        "location": "westus2",
                        "properties": {
                            "allowBlobPublicAccess": True,
                            "supportsHttpsTrafficOnly": True,
                            "minimumTlsVersion": "TLS1_2",
                            "networkAcls": {"defaultAction": "Deny"},
                        },
                    },
                    {
                        "id": (
                            "/subscriptions/s1/resourceGroups/rg/providers/"
                            "Microsoft.Network/networkSecurityGroups/webnsg"
                        ),
                        "name": "webnsg",
                        "type": "Microsoft.Network/networkSecurityGroups",
                        "properties": {
                            "securityRules": [
                                {
                                    "name": "Web443",
                                    "properties": {
                                        "direction": "Inbound",
                                        "access": "Allow",
                                        "sourceAddressPrefix": "*",
                                        "destinationPortRanges": ["80", "443"],
                                    },
                                }
                            ]
                        },
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    res, _ = run_azure_scan(snap)
    assert len(res.findings) == 1
    assert res.findings[0].check_id == "CS-AZ-STORAGE-001"
    assert res.findings[0].confidence == Confidence.LOW

    # Malformed JSON -> fail-loud EvaluationIssue
    bad_dir = tmp_path / "bad_dir"
    bad_dir.mkdir()
    (bad_dir / "broken.json").write_text("{broken", encoding="utf-8")
    col = AzureSnapshotCollector(bad_dir).collect()
    assert col.resources == ()
    assert len(col.evaluation_issues) == 1
    assert col.evaluation_issues[0].reason == EvaluationReason.API_ERROR

    missing = AzureSnapshotCollector(tmp_path / "does-not-exist.json").collect()
    assert len(missing.evaluation_issues) == 1
    assert missing.evaluation_issues[0].reason == EvaluationReason.NOT_SUPPORTED


def test_azure_cli_scan_and_check_catalog() -> None:
    checks = load_all_azure_checks()
    assert len(checks) == 4
    repo_root = Path(__file__).resolve().parents[2]
    runner = CliRunner()
    out = runner.invoke(
        cli_app,
        [
            "scan",
            "--provider",
            "azure",
            "--snapshot",
            str(repo_root / "lab" / "azure" / "vulnerable.json"),
            "--format",
            "json",
        ],
    )
    assert out.exit_code == 0, out.output
    payload = json.loads(out.stdout)
    assert payload["provider"] == "azure"
    assert payload["resources_scanned"] == 3
    assert len(payload["findings"]) == 4
