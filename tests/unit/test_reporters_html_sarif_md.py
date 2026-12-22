"""Unit tests for HTML, SARIF 2.1.0, and Markdown reporters and `sentinel report` CLI."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

from typer.testing import CliRunner

from cloudsentinel.cli.main import app
from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    EvaluationIssue,
    EvaluationReason,
    Evidence,
    Finding,
    FindingStatus,
    MarginalFix,
    PostureScore,
    ProviderType,
    RemediationFormat,
    RemediationMode,
    RemediationPlan,
    ResourceRef,
    RiskBreakdown,
    ScanResult,
    Severity,
)
from cloudsentinel.reporting import (
    HtmlReporter,
    MarkdownReporter,
    SarifReporter,
)
from cloudsentinel.storage import SQLiteScanRepository


def _sample_scan_result() -> tuple[ScanResult, dict[str, RemediationPlan]]:
    meta = CheckMetadata(
        id="CS-AWS-S3-001",
        title="S3 Bucket Publicly Accessible",
        provider=ProviderType.AWS,
        service="s3",
        category="storage",
        default_severity=Severity.CRITICAL,
        rationale="Public S3 buckets expose sensitive data.",
        compliance={"CIS": ("2.1.5",), "SOC2": ("CC6.1",)},
        mitre_attack=("T1530",),
        required_permissions=("s3:GetBucketPublicAccessBlock",),
        false_positive_scenarios=("Static site behind CloudFront OAC",),
    )
    res_uid = "aws:123456789012:us-east-1:s3:vuln-bucket|evil<script>alert(1)</script>"
    resource_ref = ResourceRef(
        uid=res_uid,
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="vuln-bucket",
        name="vuln-bucket|<img src=x onerror=alert(2)>\x1b[31m",
    )
    finding = Finding(
        finding_id="csf-1111222233334444",
        check_id="CS-AWS-S3-001",
        title="S3 bucket allows public read",
        resource=resource_ref,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        status=FindingStatus.OPEN,
        risk=RiskBreakdown(
            base_severity=100.0,
            exposure_multiplier=1.0,
            sensitivity_multiplier=0.8,
            privilege_multiplier=0.9,
            exploitability_multiplier=1.0,
            confidence_factor=1.0,
            compensating_reduction=0.0,
            final_risk=72.0,
        ),
        evidence=(
            Evidence(
                source_api="s3:GetBucketPolicy",
                summary=(
                    "Policy on arn:aws:s3:us-east-1:123456789012:vuln-bucket allows Principal *"
                ),
                raw_facts={"effect": "Allow", "principal": "*"},
            ),
        ),
        false_positive_note="Verify if CloudFront OAC should own read access.",
        metadata=meta,
    )
    suppressed = Finding(
        finding_id="csf-5555666677778888",
        check_id="CS-AWS-EBS-001",
        title="EBS Volume Unencrypted",
        resource=ResourceRef(
            uid="aws:123456789012:us-east-1:ebs:vol-0abc123",
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service="ebs",
            resource_type="aws_ebs_volume",
            native_id="vol-0abc123",
            name="vol-0abc123",
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        status=FindingStatus.SUPPRESSED,
        metadata=CheckMetadata(
            id="CS-AWS-EBS-001",
            title="EBS Volume Unencrypted",
            provider=ProviderType.AWS,
            service="ebs",
            category="encryption",
            default_severity=Severity.MEDIUM,
            rationale="Unencrypted EBS volumes expose data at rest.",
        ),
    )
    now = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)
    result = ScanResult(
        scan_id="scan-report-001",
        scanner_version="0.1.0",
        provider=ProviderType.AWS,
        target_label="aws-account-123456789012",
        started_at=now,
        completed_at=now,
        resources_scanned=4,
        score=PostureScore(
            overall=58.5,
            grade="D",
            unevaluated_resources=1,
            by_service={"s3": 28.0, "ebs": 85.0},
            by_category={"storage": 28.0, "encryption": 85.0},
            top_fixes=(
                MarginalFix(
                    finding_id="csf-1111222233334444",
                    check_id="CS-AWS-S3-001",
                    resource_name="vuln-bucket|<script>alert(9)</script>",
                    current_risk=72.0,
                    expected_score_gain=24.5,
                ),
            ),
        ),
        findings=(finding, suppressed),
        evaluation_issues=(
            EvaluationIssue(
                collector="s3control",
                reason=EvaluationReason.NOT_SUPPORTED,
                resource_uid="aws:123456789012:us-east-1:s3:account-pab",
                message="Could not evaluate account PAB for 123456789012",
            ),
        ),
    )
    result = result.model_copy(update={"integrity_hash": result.compute_integrity_hash()})
    remediations = {
        finding.finding_id: RemediationPlan(
            finding_id=finding.finding_id,
            check_id=finding.check_id,
            format=RemediationFormat.TERRAFORM,
            mode=RemediationMode.STANDALONE_IMPORT,
            code=(
                'resource "aws_s3_bucket_public_access_block" "fix" {\n'
                "  block_public_acls = true\n}\n"
            ),
            blast_radius="Blocks public reads on 123456789012 bucket.",
            rollback_hint="Revert Public Access Block booleans.",
        )
    }
    return result, remediations


def test_html_reporter_self_contained_and_xss_safe() -> None:
    result, remediations = _sample_scan_result()
    html_out = HtmlReporter().render(result, remediations=remediations)

    assert "<!DOCTYPE html>" in html_out
    assert "58.50/100" in html_out
    assert "Unevaluated" in html_out
    assert "block_public_acls = true" in html_out
    # Account ID redacted everywhere
    assert "123456789012" not in html_out
    # Hostile HTML/XSS payloads must be escaped, never injected
    assert "<script>alert" not in html_out
    assert "<img src=x" not in html_out
    assert "&lt;img src=x onerror=alert(2)&gt;" in html_out
    assert "&lt;script&gt;alert(9)&lt;/script&gt;" in html_out
    # Zero external CDN links/scripts/stylesheets/images
    assert re.search(r"<(script|link|img|iframe)\b[^>]+https?://", html_out, re.I) is None
    assert "@import url(" not in html_out


def test_sarif_reporter_valid_v210_structure_and_redaction() -> None:
    result, remediations = _sample_scan_result()
    raw = SarifReporter().render(result, remediations=remediations)
    doc = json.loads(raw)

    assert doc["version"] == "2.1.0"
    assert "sarif-schema-2.1.0.json" in doc["$schema"]
    assert "123456789012" not in raw

    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "CloudSentinel"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert rule_ids == {"CS-AWS-S3-001", "CS-AWS-EBS-001"}
    s3_rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "CS-AWS-S3-001")
    assert "mitre/T1530" in s3_rule["properties"]["tags"]
    assert "CIS/2.1.5" in s3_rule["properties"]["tags"]

    results = {r["properties"]["finding_id"]: r for r in run["results"]}
    assert results["csf-1111222233334444"]["level"] == "error"
    assert results["csf-5555666677778888"]["level"] == "warning"
    assert results["csf-5555666677778888"]["suppressions"][0]["kind"] == "inSource"
    assert run["properties"]["unevaluated_resources"] == 1


def test_markdown_reporter_escapes_pipes_html_and_ansi() -> None:
    result, remediations = _sample_scan_result()
    md = MarkdownReporter().render(result, remediations=remediations)

    assert "# CloudSentinel Posture Report" in md
    assert "58.50/100 (Grade D)" in md
    assert "Unevaluated Resources**: 1" in md
    assert "123456789012" not in md
    assert "\\|" in md
    assert "<script>" not in md
    assert "&lt;img src=x onerror=alert(2)&gt;" in md
    assert "\x1b[" not in md
    assert "```hcl" in md


def test_cli_report_command_from_json_and_sqlite(tmp_path: Path) -> None:
    result, _ = _sample_scan_result()
    # Keep only S3 finding using clean native ID for Terraform generator fallback
    clean_finding = result.findings[0].model_copy(
        update={
            "resource": result.findings[0].resource.model_copy(
                update={"native_id": "vuln-bucket", "name": "vuln-bucket"}
            )
        }
    )
    clean_result = result.model_copy(update={"findings": (clean_finding,)})

    json_file = tmp_path / "scan.json"
    json_file.write_text(clean_result.model_dump_json(indent=2), encoding="utf-8")

    db_file = tmp_path / "history.db"
    SQLiteScanRepository(db_file).save_scan(clean_result)

    runner = CliRunner()
    html_file = tmp_path / "out" / "report.html"
    res_html = runner.invoke(
        app,
        ["report", "--format", "html", "--from-json", str(json_file), "--out", str(html_file)],
    )
    assert res_html.exit_code == 0, res_html.output
    assert "<!DOCTYPE html>" in html_file.read_text(encoding="utf-8")

    res_sarif = runner.invoke(
        app,
        ["report", "--format", "sarif", "--db", str(db_file)],
    )
    assert res_sarif.exit_code == 0, res_sarif.output
    assert json.loads(res_sarif.stdout)["version"] == "2.1.0"

    res_md = runner.invoke(
        app,
        ["report", "--format", "md", "--from-json", str(json_file)],
    )
    assert res_md.exit_code == 0, res_md.output
    assert "# CloudSentinel Posture Report" in res_md.stdout

    res_json = runner.invoke(
        app,
        ["report", "--format", "json", "--from-json", str(json_file)],
    )
    assert res_json.exit_code == 0, res_json.output
    assert json.loads(res_json.stdout)["scan_id"] == "scan-report-001"

    res_bad = runner.invoke(app, ["report", "--format", "xml", "--from-json", str(json_file)])
    assert res_bad.exit_code == 2


def test_json_report_redacts_remediation_metadata() -> None:
    from cloudsentinel.reporting.json_reporter import JsonReporter

    result, plans = _sample_scan_result()
    key = next(iter(plans))
    fake_key = "AKIA" + "ABCDEFGHIJKLMNOP"
    plans[key] = plans[key].model_copy(
        update={
            "blast_radius": f"Account 123456789012 key {fake_key}",
            "rollback_hint": "Account 123456789012",
        }
    )
    output = JsonReporter().render(result, plans)
    assert "123456789012" not in output
    assert fake_key not in output
    assert "********9012" in output


def test_complete_scan_default_and_score_coverage_display() -> None:
    import io

    from rich.console import Console

    from cloudsentinel.cli.main import _build_scope
    from cloudsentinel.core.config import ALL_AWS_SERVICES, CORE_AWS_SERVICES, ScanScope
    from cloudsentinel.core.models import EvaluationIssue, EvaluationReason, Resource
    from cloudsentinel.reporting.console import render_score_panel
    from cloudsentinel.reporting.html_reporter import HtmlReporter
    from cloudsentinel.reporting.markdown_reporter import MarkdownReporter
    from cloudsentinel.reporting.sarif_reporter import SarifReporter
    from cloudsentinel.scoring.engine import RiskEngine

    assert ScanScope().services == ALL_AWS_SERVICES
    assert (
        _build_scope(aws=False, endpoint_url="http://127.0.0.1:4566", regions=None).services
        == ALL_AWS_SERVICES
    )
    assert (
        _build_scope(
            aws=False, endpoint_url="http://127.0.0.1:4566", regions=None, all_services=False
        ).services
        == CORE_AWS_SERVICES
    )

    r1 = Resource(
        uid="aws:123456789012:us-east-1:s3:b1",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="b1",
        name="b1",
    )
    r2 = Resource(
        uid="aws:123456789012:us-east-1:iam:u1",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="iam",
        resource_type="aws_iam_user",
        native_id="u1",
        name="u1",
        attributes={"has_console_access": None, "mfa_enabled": None},
    )
    score = RiskEngine().score_posture(
        (),
        resources=(r1, r2),
        evaluation_issues=(
            EvaluationIssue(
                collector="iam",
                reason=EvaluationReason.ACCESS_DENIED,
                message="denied",
                resource_uid=r2.uid,
            ),
        ),
    )
    assert score.evaluated_resources == 1
    assert score.unevaluated_resources == 1
    assert score.coverage_pct == 50.0

    result, _ = _sample_scan_result()
    result_with_cov = result.model_copy(update={"score": score})

    buf = io.StringIO()
    render_score_panel(Console(file=buf, force_terminal=False), result_with_cov)
    assert "Coverage: 50.0%" in buf.getvalue()
    assert "Coverage: 50.0%" in MarkdownReporter().render(result_with_cov)
    assert "Coverage: 50.0%" in HtmlReporter().render(result_with_cov)
    sarif_props = json.loads(SarifReporter().render(result_with_cov))["runs"][0]["properties"]
    assert sarif_props["coverage_pct"] == 50.0
    assert sarif_props["evaluated_resources"] == 1
