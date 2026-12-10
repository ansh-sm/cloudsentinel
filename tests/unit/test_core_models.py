"""Unit tests for provider-agnostic core domain models and sanitizers."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    ExposureContext,
    ExposureLevel,
    Finding,
    PostureScore,
    ProviderType,
    RemediationFormat,
    RemediationMode,
    RemediationPlan,
    Resource,
    ScanResult,
    Severity,
)
from cloudsentinel.core.sanitizers import (
    redact_account_id,
    redact_mapping,
    sanitize_hcl_string,
    sanitize_tf_identifier,
)


def test_resource_uid_and_deterministic_finding_id() -> None:
    uid = Resource.make_uid(
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        native_id="prod-data",
    )
    assert uid == "aws:123456789012:us-east-1:s3:prod-data"
    assert Finding.compute_id("CS-AWS-S3-001", uid) == Finding.compute_id("CS-AWS-S3-001", uid)


def test_remediation_plan_requires_blast_radius_and_rollback() -> None:
    with pytest.raises(ValueError, match="blast_radius"):
        RemediationPlan(
            finding_id="csf-1",
            check_id="CS-AWS-S3-001",
            format=RemediationFormat.TERRAFORM,
            mode=RemediationMode.STANDALONE_IMPORT,
            code='resource "aws_s3_bucket_public_access_block" "b" {}',
            blast_radius="   ",
            rollback_hint="Restore previous block config.",
        )


def test_scan_result_integrity_hash_is_deterministic() -> None:
    now = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
    res = Resource(
        uid="aws:123456789012:us-east-1:s3:demo",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="demo",
        name="demo",
        context=ExposureContext(exposure=ExposureLevel.PUBLIC_INTERNET),
    )
    meta = CheckMetadata(
        id="CS-AWS-S3-001",
        title="Public S3 bucket",
        provider=ProviderType.AWS,
        service="s3",
        category="data_exposure",
        default_severity=Severity.CRITICAL,
        rationale="Public bucket exposes data.",
    )
    finding = Finding(
        finding_id=Finding.compute_id(meta.id, res.uid),
        check_id=meta.id,
        title=meta.title,
        resource=res.to_ref(),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        metadata=meta,
    )
    scan = ScanResult(
        scan_id="scan-001",
        scanner_version="0.1.0",
        provider=ProviderType.AWS,
        target_label="localstack",
        started_at=now,
        completed_at=now,
        resources_scanned=1,
        score=PostureScore(overall=50.0, grade="F"),
        findings=(finding,),
    )
    assert len(scan.compute_integrity_hash()) == 64
    assert scan.compute_integrity_hash() == scan.compute_integrity_hash()


def test_hcl_sanitization_neutralizes_breakout_and_interpolation() -> None:
    malicious = (
        'evil"\nprovisioner "local-exec" {} ${aws_caller_identity.current.account_id} %{if true}'
    )
    escaped = sanitize_hcl_string(malicious)
    assert '\\"' in escaped
    assert "\n" not in escaped
    assert "$${" in escaped
    assert "%%{" in escaped
    assert sanitize_tf_identifier("123/my.bucket") == "r_123_my_bucket"


def test_account_and_secret_redaction() -> None:
    assert redact_account_id("123456789012") == "********9012"
    cleaned = redact_mapping({"account": "123456789012", "secret_key": "supersecret"})
    assert cleaned["account"] == "********9012"
    assert cleaned["secret_key"] == "***REDACTED***"
