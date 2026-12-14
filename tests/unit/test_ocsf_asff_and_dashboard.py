"""Unit and red-team tests for OCSF, ASFF, zero-CDN Dashboard, and GET / endpoint."""

from __future__ import annotations

import json
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from cloudsentinel.api import create_app
from cloudsentinel.checks.aws import S3PublicAccessCheck
from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.compliance import ComplianceEngine
from cloudsentinel.core.models import (
    AttackGraphSummary,
    AttackNode,
    AttackPath,
    Confidence,
    EvaluationIssue,
    EvaluationReason,
    Finding,
    FindingStatus,
    PostureScore,
    ProviderType,
    RemediationFormat,
    Resource,
    ScanResult,
    Severity,
)
from cloudsentinel.remediation import TerraformRemediationGenerator
from cloudsentinel.reporting import AsffReporter, DashboardReporter, OcsfReporter
from cloudsentinel.storage import SQLiteScanRepository


def _hostile_scan_m6() -> tuple[ScanResult, Resource]:
    now = datetime(2026, 12, 14, 15, 0, tzinfo=UTC)
    hostile = 'prod-123456789012 "</script><script>alert(1)</script>\x1b[31m'
    chk = S3PublicAccessCheck()
    res = Resource(
        uid="aws:123456789012:us-east-1:s3:vuln-bkt",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="vuln-bkt",
        name=hostile,
    )
    finding = Finding(
        finding_id="csf-m6-001",
        check_id="CS-AWS-S3-001",
        title=f"Exposed bucket {hostile}",
        resource=res.to_ref(),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        status=FindingStatus.OPEN,
        metadata=chk.metadata,
    )
    issue = EvaluationIssue(
        collector="aws.iam",
        reason=EvaluationReason.ACCESS_DENIED,
        message="Denied iam:ListUsers on 123456789012",
    )
    comp = ComplianceEngine().evaluate(
        checks=(chk,),
        findings=(finding,),
        resources=(res,),
        evaluation_issues=(issue,),
    )
    n1 = AttackNode(
        node_id="internet", node_type="internet", label="Internet", severity=Severity.CRITICAL
    )
    n2 = AttackNode(
        node_id=res.uid,
        node_type="storage",
        label=hostile,
        resource_uid=res.uid,
        severity=Severity.CRITICAL,
    )
    ap = AttackPath(
        path_id="path-1",
        category="toxic_combination",
        title="Internet -> Public S3",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        risk_score=95.0,
        nodes=(n1, n2),
        edges=(),
        mitre_attack=("T1530",),
        remediation_priority="Enable S3 PAB",
    )
    scan = ScanResult(
        scan_id="scan-m6-001",
        scanner_version="0.5.0",
        provider=ProviderType.AWS,
        target_label="aws-account:123456789012",
        started_at=now,
        completed_at=now,
        resources_scanned=1,
        score=PostureScore(overall=41.5, grade="F", unevaluated_resources=1),
        findings=(finding,),
        evaluation_issues=(issue,),
        compliance=comp,
        attack_graph=AttackGraphSummary(
            generated_at=now,
            node_count=2,
            edge_count=0,
            toxic_combinations_count=1,
            nodes=(n1, n2),
            paths=(ap,),
        ),
    )
    return scan, res


def test_ocsf_and_asff_exporters_redact_accounts_and_conform_schemas() -> None:
    scan, _ = _hostile_scan_m6()

    ocsf_raw = OcsfReporter().render(scan)
    assert "123456789012" not in ocsf_raw
    assert "\x1b" not in ocsf_raw
    ocsf = json.loads(ocsf_raw)
    assert ocsf["ocsf_version"] == "1.3.0"
    assert ocsf["events_count"] == 1
    ev = ocsf["events"][0]
    assert ev["class_uid"] == 2003
    assert ev["category_uid"] == 2
    assert ev["severity_id"] == 5
    assert ev["resources"][0]["account_uid"].startswith("****")

    asff_raw = AsffReporter().render(scan)
    assert "123456789012" not in asff_raw
    assert "\x1b" not in asff_raw
    asff = json.loads(asff_raw)
    assert len(asff["Findings"]) == 1
    af = asff["Findings"][0]
    assert af["SchemaVersion"] == "2018-10-08"
    assert af["Severity"]["Label"] == "CRITICAL"
    assert af["RecordState"] == "ACTIVE"
    assert af["Compliance"]["Status"] == "FAILED"


def test_dashboard_reporter_xss_safe_zero_cdn_and_fastapi_root(tmp_path: Path) -> None:
    scan, res = _hostile_scan_m6()
    plan = TerraformRemediationGenerator().generate(
        scan.findings[0], res, RemediationFormat.TERRAFORM
    )
    html = DashboardReporter().render(scan, remediations={scan.findings[0].finding_id: plan})

    assert "123456789012" not in html
    assert "</script><script>" not in html
    assert "\\u003c/script\\u003e" in html
    assert "\x1b" not in html
    # Zero external CDN resource loading (allow doc reference URLs inside JSON data only)
    assert not re.search(
        r"<(?:script|link|img|iframe)[^>]+\b(?:src|href)=|@import\s+url\(",
        html,
        re.I,
    )
    assert "//cdn" not in html

    db_path = tmp_path / "dash.db"
    SQLiteScanRepository(db_path).save_scan(scan)
    api_key = secrets.token_hex(16)
    client = TestClient(create_app(db_path=db_path, api_key=api_key))

    assert client.get("/").status_code == 401
    resp = client.get("/", headers={"X-API-Key": api_key})
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert "CloudSentinel Posture Dashboard" in resp.text
    assert "123456789012" not in resp.text


def test_cli_report_ocsf_asff_and_dashboard(tmp_path: Path) -> None:
    scan, _ = _hostile_scan_m6()
    scan_json = tmp_path / "scan.json"
    scan_json.write_text(scan.model_dump_json(), encoding="utf-8")
    runner = CliRunner()

    ocsf_res = runner.invoke(cli_app, ["report", "--from-json", str(scan_json), "--format", "ocsf"])
    assert ocsf_res.exit_code == 0, ocsf_res.stdout
    assert json.loads(ocsf_res.stdout)["events_count"] == 1

    asff_res = runner.invoke(cli_app, ["report", "--from-json", str(scan_json), "--format", "asff"])
    assert asff_res.exit_code == 0, asff_res.stdout
    assert json.loads(asff_res.stdout)["Findings"][0]["SchemaVersion"] == "2018-10-08"

    dash_out = tmp_path / "dashboard.html"
    dash_res = runner.invoke(
        cli_app,
        ["report", "--from-json", str(scan_json), "--format", "dashboard", "--out", str(dash_out)],
    )
    assert dash_res.exit_code == 0, dash_res.stdout
    assert "<!DOCTYPE html>" in dash_out.read_text(encoding="utf-8")
