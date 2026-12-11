"""Unit and M3 red-team tests for ComplianceEvidenceReporter and CLI compliance commands."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

from typer.testing import CliRunner

from cloudsentinel.checks.aws import S3PublicAccessCheck
from cloudsentinel.cli.main import app
from cloudsentinel.compliance import ComplianceEngine
from cloudsentinel.core.models import (
    Confidence,
    EvaluationIssue,
    EvaluationReason,
    Evidence,
    Finding,
    FindingStatus,
    PostureScore,
    ProviderType,
    Resource,
    ScanResult,
    Severity,
)
from cloudsentinel.reporting import ComplianceEvidenceReporter


def _hostile_compliance_scan() -> ScanResult:
    hostile_name = (
        "prod|bucket|<script>alert(1)</script><img src=x onerror=alert(2)>\x1b[31m 123456789012"
    )
    chk = S3PublicAccessCheck()
    s3_res = Resource(
        uid="aws:123456789012:us-east-1:s3:prod-bucket",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="prod-bucket",
        name=hostile_name,
    )
    finding = Finding(
        finding_id="csf-m3red0001",
        check_id="CS-AWS-S3-001",
        title="S3 bucket allows public access",
        resource=s3_res.to_ref(),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        status=FindingStatus.OPEN,
        evidence=(
            Evidence(
                source_api="s3:GetBucketPolicy",
                summary=f"Exposed bucket {hostile_name}",
            ),
        ),
        metadata=chk.metadata,
    )
    issue = EvaluationIssue(
        collector="aws.iam",
        reason=EvaluationReason.ACCESS_DENIED,
        message="AccessDenied on 123456789012 role",
    )
    comp = ComplianceEngine().evaluate(
        checks=(chk,),
        findings=(finding,),
        resources=(s3_res,),
        evaluation_issues=(issue,),
    )
    now = datetime(2026, 12, 11, 18, 0, tzinfo=UTC)
    res = ScanResult(
        scan_id="scan-m3-evidence",
        scanner_version="0.3.0",
        provider=ProviderType.AWS,
        target_label="aws-account-123456789012",
        started_at=now,
        completed_at=now,
        resources_scanned=1,
        score=PostureScore(overall=42.0, grade="F", unevaluated_resources=1),
        findings=(finding,),
        evaluation_issues=(issue,),
        compliance=comp,
    )
    return res.model_copy(update={"integrity_hash": res.compute_integrity_hash()})


def test_evidence_reporter_json_md_html_security_and_hashes() -> None:
    result = _hostile_compliance_scan()
    reporter = ComplianceEvidenceReporter()

    raw_json = reporter.render_json(result)
    parsed = json.loads(raw_json)
    assert parsed["report_type"] == "cloudsentinel-compliance-evidence"
    assert parsed["scan_integrity_hash"] == result.integrity_hash
    assert len(parsed["evidence_sha256"]) == 64
    assert "123456789012" not in raw_json
    assert "(partial)" in parsed["auditor_caveat"]

    # Deterministic evidence hash
    parsed_again = json.loads(reporter.render_json(result))
    assert parsed_again["evidence_sha256"] == parsed["evidence_sha256"]

    md_out = reporter.render_markdown(result, framework="SOC2")
    assert "# CloudSentinel Compliance Evidence Report" in md_out
    assert "123456789012" not in md_out
    assert "<script>" not in md_out
    assert "\x1b[" not in md_out
    assert "\\|" in md_out
    assert "*(partial)*" in md_out
    assert "`CIS_AWS_v3`" not in md_out  # filtered strictly to SOC2

    html_out = reporter.render_html(result)
    assert "<!DOCTYPE html>" in html_out
    assert "123456789012" not in html_out
    assert "<script>alert" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "&lt;img src=x onerror=alert(2)&gt;" in html_out
    assert re.search(r"<(script|link|img|iframe)\b[^>]+https?://", html_out, re.I) is None
    assert parsed["evidence_sha256"] in html_out


def test_cli_compliance_and_report_evidence_commands(tmp_path: Path) -> None:
    result = _hostile_compliance_scan()
    scan_json = tmp_path / "scan.json"
    scan_json.write_text(result.model_dump_json(indent=2), encoding="utf-8")

    runner = CliRunner()
    out_html = tmp_path / "evidence.html"
    r1 = runner.invoke(
        app,
        [
            "compliance",
            "--format",
            "html",
            "--framework",
            "CIS",
            "--from-json",
            str(scan_json),
            "--out",
            str(out_html),
        ],
    )
    assert r1.exit_code == 0, r1.output
    html_text = out_html.read_text(encoding="utf-8")
    assert "CIS_AWS_v3" in html_text
    assert "123456789012" not in html_text

    r2 = runner.invoke(
        app,
        ["report", "--format", "evidence-md", "--from-json", str(scan_json)],
    )
    assert r2.exit_code == 0, r2.output
    assert "Evidence Ledger SHA-256" in r2.stdout

    r_bad = runner.invoke(
        app,
        ["compliance", "--format", "docx", "--from-json", str(scan_json)],
    )
    assert r_bad.exit_code == 2
