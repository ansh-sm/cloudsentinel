"""Unit and M5 red-team tests for targeted verification loop and remediation safety rails."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws
from typer.testing import CliRunner

from cloudsentinel.cli.main import app as cli_app
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import FindingStatus, ProviderType, Resource
from cloudsentinel.iac import IaCPatchGenerator, TerraformRepoParser
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.remediation import (
    RemediationAllowList,
    RemediationAuditLogger,
    SafePatchExecutor,
    SafetyPolicyError,
    VerificationStatus,
    verify_findings,
)
from cloudsentinel.scan_runner import run_aws_scan


def test_safe_patch_executor_enforces_dry_run_allow_list_approval_and_audit_log(
    tmp_path: Path,
) -> None:
    tf_path = tmp_path / "ebs.tf"
    original_hcl = (
        'resource "aws_ebs_volume" "vol" {\n'
        '  availability_zone = "us-east-1a"\n'
        "  encrypted         = false\n"
        '  tags = { Name = "vol-safety" }\n'
        "}\n"
    )
    tf_path.write_text(original_hcl, encoding="utf-8")

    index = TerraformRepoParser().parse_repo(tmp_path)
    res = Resource(
        uid="aws:123456789012:us-east-1:ebs:vol-01",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="ebs",
        resource_type="aws_ebs_volume",
        native_id="vol-01",
        name="vol-safety",
    )
    from cloudsentinel.core.models import (
        CheckMetadata,
        Confidence,
        Finding,
        Severity,
    )

    finding = Finding(
        finding_id="csf-safety-01",
        check_id="CS-AWS-EBS-001",
        title="Unencrypted EBS volume",
        resource=res.to_ref(),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        status=FindingStatus.OPEN,
        metadata=CheckMetadata(
            id="CS-AWS-EBS-001",
            title="EBS encrypted",
            provider=ProviderType.AWS,
            service="ebs",
            category="encryption",
            default_severity=Severity.MEDIUM,
            rationale="Encrypt EBS at rest.",
        ),
    )
    patch_obj = IaCPatchGenerator().patch_finding(index, finding, res)
    assert patch_obj is not None

    audit_file = tmp_path / "audit.jsonl"
    logger = RemediationAuditLogger(log_path=audit_file)
    executor = SafePatchExecutor(
        allow_list=RemediationAllowList(allowed_check_ids=("CS-AWS-S3-001",)),
        audit_logger=logger,
    )

    # 1. Dry-run by default never modifies disk
    assert executor.apply_patch(tmp_path, patch_obj, res.uid, apply=False) is False
    assert tf_path.read_text(encoding="utf-8") == original_hcl

    # 2. apply=True without allow-list match raises SafetyPolicyError + records GUARDRAIL_BLOCKED
    with pytest.raises(SafetyPolicyError):
        executor.apply_patch(
            tmp_path,
            patch_obj,
            res.uid,
            apply=True,
            approval_ref="SEC-101",
        )
    assert tf_path.read_text(encoding="utf-8") == original_hcl

    # 3. Allow-listed check without valid approval_ref still blocks
    strict_exec = SafePatchExecutor(
        allow_list=RemediationAllowList(allowed_check_ids=("CS-AWS-EBS-001",)),
        audit_logger=logger,
    )
    with pytest.raises(SafetyPolicyError):
        strict_exec.apply_patch(tmp_path, patch_obj, res.uid, apply=True, approval_ref="")

    # 4. Path traversal attempt blocks before writing
    escaped_patch = patch_obj.model_copy(
        update={
            "source_location": patch_obj.source_location.model_copy(
                update={"file_path": "../escape.tf"}
            )
        }
    )
    with pytest.raises(SafetyPolicyError):
        strict_exec.apply_patch(
            tmp_path, escaped_patch, res.uid, apply=True, approval_ref="SEC-101"
        )

    # 5. Valid apply=True + allow-list + approval writes patched HCL and redacts account ID in JSONL
    assert (
        strict_exec.apply_patch(tmp_path, patch_obj, res.uid, apply=True, approval_ref="SEC-101")
        is True
    )
    assert "encrypted         = true" in tf_path.read_text(encoding="utf-8") or (
        "encrypted = true" in tf_path.read_text(encoding="utf-8")
    )
    audit_raw = audit_file.read_text(encoding="utf-8")
    assert "123456789012" not in audit_raw
    actions = [json.loads(line)["action"] for line in audit_raw.splitlines()]
    assert actions == [
        "DRY_RUN_GENERATED",
        "GUARDRAIL_BLOCKED",
        "GUARDRAIL_BLOCKED",
        "GUARDRAIL_BLOCKED",
        "PATCH_APPLIED_LOCAL",
    ]


def test_targeted_verify_findings_moto_lifecycle_and_fail_loud_access_denied() -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="verify-target-bkt")
        s3.put_bucket_acl(Bucket="verify-target-bkt", ACL="public-read")

        scope = ScanScope(
            regions=("us-east-1",), services=("s3",), use_localstack=False, endpoint_url=None
        )
        sm = AWSSessionManager(scope, session=session)
        scan, _ = run_aws_scan(scope, session_manager=sm)
        s3_findings = [f for f in scan.findings if f.check_id == "CS-AWS-S3-001"]
        assert len(s3_findings) == 1

        # Before remediation -> STILL_OPEN
        still_open_rep = verify_findings(s3_findings, scope, session_manager=sm)
        assert still_open_rep.still_open_count == 1
        assert still_open_rep.fixed_count == 0
        assert still_open_rep.records[0].status == VerificationStatus.STILL_OPEN

        # Apply fix in AWS (Moto): enable full Public Access Block
        s3.put_public_access_block(
            Bucket="verify-target-bkt",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        fixed_rep = verify_findings(s3_findings, scope, session_manager=sm)
        assert fixed_rep.services_scanned == ("s3",)
        assert fixed_rep.fixed_count == 1
        assert fixed_rep.still_open_count == 0
        assert fixed_rep.records[0].status == VerificationStatus.FIXED

        # Fail-loud AccessDenied during verification -> COULD_NOT_VERIFY (never FIXED!)
        denied_err = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "Simulated verify denial"}},
            "ListBuckets",
        )
        with patch.object(sm, "call", side_effect=denied_err):
            denied_rep = verify_findings(s3_findings, scope, session_manager=sm)
        assert denied_rep.could_not_verify_count == 1
        assert denied_rep.fixed_count == 0
        assert denied_rep.records[0].status == VerificationStatus.COULD_NOT_VERIFY


def test_cli_verify_and_fix_apply_guardrail(tmp_path: Path) -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="cli-verify-bkt")
        s3.put_bucket_acl(Bucket="cli-verify-bkt", ACL="public-read")

        scope = ScanScope(
            regions=("us-east-1",), services=("s3",), use_localstack=False, endpoint_url=None
        )
        sm = AWSSessionManager(scope, session=session)
        scan, _ = run_aws_scan(scope, session_manager=sm)
        scan_file = tmp_path / "scan.json"
        scan_file.write_text(scan.model_dump_json(), encoding="utf-8")

        runner = CliRunner()
        res_open = runner.invoke(
            cli_app,
            ["verify", "--from-json", str(scan_file), "--all"],
        )
        # Without mocked session it hits default LocalStack endpoint; verify error/open exit code
        assert res_open.exit_code in (1, 2)

        # Now mock verify_findings returning FIXED -> exit_code 0
        from cloudsentinel.remediation import VerificationReport

        with patch("cloudsentinel.cli.main.verify_findings") as mock_ver:
            mock_ver.return_value = VerificationReport(
                verified_at=scan.completed_at,
                services_scanned=("s3",),
                regions_scanned=("us-east-1",),
                findings_checked=1,
                fixed_count=1,
                still_open_count=0,
                could_not_verify_count=0,
            )
            ok_res = runner.invoke(cli_app, ["verify", "--from-json", str(scan_file), "--all"])
            assert ok_res.exit_code == 0
            assert "fixed=1" in ok_res.stdout

        # Test `sentinel fix --apply` without --allow-check fails closed with exit=2
        iac_dir = tmp_path / "tf"
        iac_dir.mkdir()
        (iac_dir / "s3.tf").write_text(
            'resource "aws_s3_bucket" "b" {\n  bucket = "cli-verify-bkt"\n}\n',
            encoding="utf-8",
        )
        blocked_res = runner.invoke(
            cli_app,
            ["fix", "--from-json", str(scan_file), "--all", "--iac-dir", str(iac_dir), "--apply"],
        )
        assert blocked_res.exit_code == 2
        assert "Safety rail blocked --apply" in blocked_res.output
