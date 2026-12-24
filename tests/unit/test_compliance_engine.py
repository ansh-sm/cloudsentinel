"""Unit tests for normalized compliance mappings, ComplianceEngine, and /v1/compliance."""

from __future__ import annotations

import secrets
from pathlib import Path

import boto3
from fastapi.testclient import TestClient
from moto import mock_aws

from cloudsentinel.api import create_app
from cloudsentinel.checks.aws import S3PublicAccessCheck, load_all_aws_checks
from cloudsentinel.compliance import (
    FRAMEWORK_DISPLAY_NAMES,
    ComplianceEngine,
    ControlStatus,
    normalize_framework_key,
)
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    EvaluationIssue,
    EvaluationReason,
    Evidence,
    Finding,
    FindingStatus,
    ProviderType,
    Resource,
    Severity,
)
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.scan_runner import run_aws_scan
from cloudsentinel.storage import SQLiteScanRepository


def test_all_builtin_checks_use_canonical_compliance_frameworks() -> None:
    checks = load_all_aws_checks(include_plugins=False)
    assert len(checks) == 45
    allowed = set(FRAMEWORK_DISPLAY_NAMES.keys())
    for chk in checks:
        meta: CheckMetadata = chk.metadata  # type: ignore[attr-defined]
        assert meta.compliance, f"{meta.id} has empty compliance mapping"
        assert set(meta.compliance.keys()) <= allowed, (
            f"{meta.id} has un-normalized framework keys: {set(meta.compliance.keys()) - allowed}"
        )

    assert normalize_framework_key("CIS") == "CIS_AWS_v3"
    assert normalize_framework_key("NIST-800-53") == "NIST_800_53"
    assert normalize_framework_key("PCI-DSS") == "PCI_DSS_v4"


def test_compliance_engine_handles_pass_fail_suppressed_not_evaluated_and_na() -> None:
    s3_check = S3PublicAccessCheck()
    kms_check = next(
        c
        for c in load_all_aws_checks()
        if c.metadata.id == "CS-AWS-KMS-001"  # type: ignore[attr-defined]
    )
    ct_check = next(
        c
        for c in load_all_aws_checks()
        if c.metadata.id == "CS-AWS-CLOUDTRAIL-001"  # type: ignore[attr-defined]
    )

    s3_res = Resource(
        uid="aws:123456789012:us-east-1:s3:b1",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="b1",
        name="b1",
    )
    failing = Finding(
        finding_id="csf-fail-1",
        check_id="CS-AWS-S3-001",
        title="Public S3",
        resource=s3_res.to_ref(),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        status=FindingStatus.OPEN,
        evidence=(Evidence(source_api="s3:GetBucketAcl", summary="AllUsers READ"),),
        metadata=s3_check.metadata,
    )
    kms_issue = EvaluationIssue(
        collector="aws.kms",
        reason=EvaluationReason.ACCESS_DENIED,
        message="AccessDenied calling kms:ListKeys",
    )

    # S3 fails, KMS is NOT_EVALUATED due to AccessDenied, CloudTrail has 0 resources -> N/A
    summary = ComplianceEngine().evaluate(
        checks=(s3_check, kms_check, ct_check),
        findings=(failing,),
        resources=(s3_res,),
        evaluation_issues=(kms_issue,),
    )
    by_ctrl = {(c.framework, c.control_id, c.check_id): c for c in summary.controls}
    assert by_ctrl[("CIS_AWS_v3", "2.1.4", "CS-AWS-S3-001")].status == ControlStatus.FAIL
    assert by_ctrl[("SOC2", "CC6.1 (partial)", "CS-AWS-S3-001")].is_partial is True
    assert by_ctrl[("CIS_AWS_v3", "3.8", "CS-AWS-KMS-001")].status == ControlStatus.NOT_EVALUATED
    assert (
        by_ctrl[("CIS_AWS_v3", "3.1", "CS-AWS-CLOUDTRAIL-001")].status
        == ControlStatus.NOT_APPLICABLE
    )

    cis = next(f for f in summary.frameworks if f.framework == "CIS_AWS_v3")
    # Evaluated CIS controls = FAIL (2.1.4) + NOT_EVALUATED (3.8) -> 0.0%, N/A excluded
    assert cis.failed_controls == 1
    assert cis.not_evaluated_controls == 1
    assert cis.not_applicable_controls == 2
    assert cis.compliance_pct == 0.0

    # Suppressed finding flips control to SUPPRESSED
    suppressed = failing.model_copy(update={"status": FindingStatus.SUPPRESSED})
    sup_summary = ComplianceEngine().evaluate(
        checks=(s3_check,),
        findings=(suppressed,),
        resources=(s3_res,),
        evaluation_issues=(),
    )
    assert sup_summary.controls[0].status == ControlStatus.SUPPRESSED
    assert sup_summary.frameworks[0].suppressed_controls == 1
    assert sup_summary.frameworks[1].suppressed_controls == 2

    # Clean S3 resource -> 100% PASS
    clean_summary = ComplianceEngine().evaluate(
        checks=(s3_check,),
        findings=(),
        resources=(s3_res,),
        evaluation_issues=(),
    )
    assert all(f.compliance_pct == 100.0 for f in clean_summary.frameworks)


def test_scan_runner_and_api_v1_compliance_endpoint(tmp_path: Path) -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="comp-pub-bucket")
        s3.put_bucket_acl(Bucket="comp-pub-bucket", ACL="public-read")

        scope = ScanScope(
            regions=("us-east-1",),
            services=("s3",),
            use_localstack=False,
            endpoint_url=None,
        )
        result, _ = run_aws_scan(scope, session_manager=AWSSessionManager(scope, session=session))
        assert result.compliance is not None
        assert any(f.framework == "CIS_AWS_v3" for f in result.compliance.frameworks)

        db_file = tmp_path / "comp.db"
        SQLiteScanRepository(db_file).save_scan(result)

        api_key = secrets.token_hex(16)
        client = TestClient(create_app(db_path=db_file, api_key=api_key))
        resp = client.get("/v1/compliance?framework=CIS", headers={"X-API-Key": api_key})
        assert resp.status_code == 200
        payload = resp.json()
        assert len(payload["frameworks"]) == 1
        assert payload["frameworks"][0]["framework"] == "CIS_AWS_v3"
        assert all(c["framework"] == "CIS_AWS_v3" for c in payload["controls"])
