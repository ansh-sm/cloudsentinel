"""Snapshot, HCL2 parse, safety, and hostile-injection tests for Terraform remediations."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any, cast

import hcl2
import pytest

from cloudsentinel.checks.aws import (
    EBSEncryptionCheck,
    IAMAccessKeyAgeCheck,
    IAMConsoleUserMFACheck,
    IAMWildcardAdminPolicyCheck,
    S3PublicAccessCheck,
    SecurityGroupOpenSensitivePortsCheck,
    load_all_aws_checks,
)
from cloudsentinel.checks.registry import InMemoryEvaluationContext
from cloudsentinel.core.models import (
    ExposureContext,
    ExposureLevel,
    PreflightStatus,
    ProviderType,
    RemediationFormat,
    Resource,
)
from cloudsentinel.remediation import TerraformRemediationGenerator

pytestmark = pytest.mark.snapshot


def _res(
    *,
    service: str,
    resource_type: str,
    native_id: str,
    name: str,
    attributes: dict[str, object],
    tags: dict[str, str] | None = None,
    context: ExposureContext | None = None,
) -> Resource:
    return Resource(
        uid=Resource.make_uid(
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service=service,
            native_id=native_id,
        ),
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service=service,
        resource_type=resource_type,
        native_id=native_id,
        name=name,
        tags=tags or {},
        attributes=attributes,
        context=context or ExposureContext(),
    )


def _loads_hcl(code: str) -> dict[str, Any]:
    serialization_options_cls = getattr(hcl2, "SerializationOptions", None)
    if serialization_options_cls is None:
        return cast(dict[str, Any], cast(Any, hcl2).loads(code))
    opts = serialization_options_cls(
        strip_string_quotes=True,
        explicit_blocks=False,
        with_comments=False,
    )
    return cast(dict[str, Any], cast(Any, hcl2).loads(code, serialization_options=opts))


def test_all_four_checks_generate_valid_hcl_with_safety_metadata() -> None:
    gen = TerraformRemediationGenerator()
    ctx = InMemoryEvaluationContext(())

    # 1. S3 (with existing PAB -> import block emitted + website warning)
    s3_res = _res(
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="cs-lab-vuln-public-data",
        name="cs-lab-vuln-public-data",
        attributes={
            "bucket_name": "cs-lab-vuln-public-data",
            "public_acl": True,
            "policy_evaluated": True,
            "policy_analysis": {"is_public": True, "confidence": "HIGH", "reason": "Star"},
            "bucket_pab_evaluated": True,
            "bucket_public_access_block": {"BlockPublicAcls": False},
            "account_public_access_block": None,
            "website_enabled": True,
        },
    )
    f_s3 = S3PublicAccessCheck().evaluate(s3_res, ctx)
    assert f_s3 is not None
    p_s3 = gen.generate(f_s3, s3_res)
    assert p_s3.import_block is not None
    assert "import {" in p_s3.code
    assert any(c.status == PreflightStatus.WARN for c in p_s3.preflight_checks)
    parsed_s3 = _loads_hcl(p_s3.code)
    assert "aws_s3_bucket_public_access_block" in parsed_s3["resource"][0]

    # 2. IAM user without MFA
    iam_res = _res(
        service="iam",
        resource_type="aws_iam_user",
        native_id="cs-lab-alice-no-mfa",
        name="cs-lab-alice-no-mfa",
        attributes={
            "user_name": "cs-lab-alice-no-mfa",
            "has_console_access": True,
            "mfa_enabled": False,
        },
    )
    f_iam = IAMConsoleUserMFACheck().evaluate(iam_res, ctx)
    assert f_iam is not None
    p_iam = gen.generate(f_iam, iam_res)
    parsed_iam = _loads_hcl(p_iam.code)
    iam_types = [next(iter(r.keys())) for r in parsed_iam["resource"]]
    assert iam_types == [
        "aws_iam_group",
        "aws_iam_user_group_membership",
        "aws_iam_group_policy",
    ]

    # 3. EC2 SG open ports (22, 5432) -> uses restricted vpc rule, never recreates SG
    sg_res = _res(
        service="ec2",
        resource_type="aws_security_group",
        native_id="sg-12345",
        name="cs-lab-vuln-open-sg",
        attributes={
            "group_id": "sg-12345",
            "group_name": "cs-lab-vuln-open-sg",
            "ip_permissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
                {
                    "IpProtocol": "tcp",
                    "FromPort": 5432,
                    "ToPort": 5432,
                    "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                },
            ],
            "attached_resources": ["i-1"],
            "attached_public_ips": ["1.2.3.4"],
        },
        context=ExposureContext(exposure=ExposureLevel.PUBLIC_INTERNET, internet_reachable=True),
    )
    f_sg = SecurityGroupOpenSensitivePortsCheck().evaluate(sg_res, ctx)
    assert f_sg is not None
    p_sg = gen.generate(f_sg, sg_res)
    parsed_sg = _loads_hcl(p_sg.code)
    assert len(parsed_sg["resource"]) == 2
    assert "aws_security_group" not in p_sg.code.replace("aws_vpc_security_group_ingress_rule", "")

    # 4a. EBS unencrypted volume -> MUST NOT import+recreate volume; creates encrypted copy
    vol_res = _res(
        service="ebs",
        resource_type="aws_ebs_volume",
        native_id="vol-0abc123",
        name="cs-lab-vuln-unencrypted-vol",
        attributes={
            "encrypted": False,
            "availability_zone": "us-east-1a",
            "size_gib": 10,
            "attachments": ["i-1"],
        },
    )
    f_vol = EBSEncryptionCheck().evaluate(vol_res, ctx)
    assert f_vol is not None
    p_vol = gen.generate(f_vol, vol_res)
    assert "import {" not in p_vol.code
    assert any(c.status == PreflightStatus.WARN for c in p_vol.preflight_checks)
    parsed_vol = _loads_hcl(p_vol.code)
    resource_types = [next(iter(r.keys())) for r in parsed_vol["resource"]]
    assert resource_types == [
        "aws_ebs_encryption_by_default",
        "aws_ebs_snapshot",
        "aws_ebs_volume",
    ]

    # 4b. EBS unencrypted snapshot
    snap_res = _res(
        service="ebs",
        resource_type="aws_ebs_snapshot",
        native_id="snap-0abc123",
        name="cs-lab-vuln-unencrypted-snap",
        attributes={"encrypted": False, "description": "unenc"},
    )
    f_snap = EBSEncryptionCheck().evaluate(snap_res, ctx)
    assert f_snap is not None
    p_snap = gen.generate(f_snap, snap_res)
    parsed_snap = _loads_hcl(p_snap.code)
    assert "aws_ebs_snapshot_copy" in parsed_snap["resource"][1]

    # Optional real `terraform fmt -check` when terraform binary is on PATH (e.g. CI)
    tf_bin = shutil.which("terraform")
    if tf_bin is not None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            for idx, plan in enumerate((p_s3, p_iam, p_sg, p_vol, p_snap)):
                tf_path = Path(tmpdir) / f"fix_{idx}.tf"
                tf_path.write_text(plan.code, encoding="utf-8")
            proc = subprocess.run(  # noqa: S603
                [tf_bin, "fmt", "-check", "-recursive", tmpdir],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, proc.stdout + proc.stderr


def test_hostile_resource_metadata_cannot_inject_hcl_blocks() -> None:
    """Hostile quotes, newlines, provisioners, and ${...} interpolations stay escaped inside HCL."""
    gen = TerraformRemediationGenerator()
    ctx = InMemoryEvaluationContext(())
    hostile = (
        'evil"\n}\nprovisioner "local-exec" { command = "id" }\n'
        "# ${aws_caller_identity.current.account_id} %{if true}"
    )

    s3_res = _res(
        service="s3",
        resource_type="aws_s3_bucket",
        native_id=hostile,
        name=hostile,
        attributes={
            "bucket_name": hostile,
            "public_acl": True,
            "policy_evaluated": True,
            "policy_analysis": {"is_public": True, "confidence": "HIGH", "reason": "Star"},
            "bucket_pab_evaluated": True,
            "bucket_public_access_block": None,
            "account_public_access_block": None,
            "website_enabled": False,
        },
    )
    finding = S3PublicAccessCheck().evaluate(s3_res, ctx)
    assert finding is not None
    plan = gen.generate(finding, s3_res, fmt=RemediationFormat.TERRAFORM)
    parsed = _loads_hcl(plan.code)
    assert len(parsed["resource"]) == 1
    assert "provisioner" not in parsed
    assert "aws_s3_bucket_public_access_block" in parsed["resource"][0]


def test_m2_expanded_checks_generate_valid_hcl_and_block_injection() -> None:
    """Verify all 11 M2 Terraform remediations parse cleanly and block hostile HCL injection."""
    gen = TerraformRemediationGenerator()
    ctx = InMemoryEvaluationContext(())
    by_id = {c.metadata.id: c for c in load_all_aws_checks()}
    hostile_name = 'bad"\n}\nprovisioner "local-exec" { command = "id" }\n# ${var.pwn}'

    cases = [
        (
            by_id["CS-AWS-S3-002"],
            _res(
                service="s3",
                resource_type="aws_s3_bucket",
                native_id=hostile_name,
                name="s3-sse-bad",
                attributes={
                    "bucket_name": hostile_name,
                    "encryption_evaluated": True,
                    "encryption_algorithm": None,
                    "website_enabled": False,
                },
            ),
            True,
        ),
        (
            by_id["CS-AWS-S3-003"],
            _res(
                service="s3",
                resource_type="aws_s3_bucket",
                native_id="s3-ver-bad",
                name="s3-ver-bad",
                attributes={
                    "bucket_name": "s3-ver-bad",
                    "versioning_evaluated": True,
                    "versioning_status": "Disabled",
                },
            ),
            True,
        ),
        (
            by_id["CS-AWS-S3-004"],
            _res(
                service="s3",
                resource_type="aws_s3_bucket",
                native_id="s3-tls-bad",
                name="s3-tls-bad",
                attributes={
                    "bucket_name": "s3-tls-bad",
                    "policy_evaluated": True,
                    "enforces_tls": False,
                    "oac_restricted": False,
                    "website_enabled": False,
                },
            ),
            False,
        ),
        (
            by_id["CS-AWS-IAM-002"],
            _res(
                service="iam",
                resource_type="aws_iam_account",
                native_id="root-account",
                name="aws-root-account",
                attributes={
                    "account_summary_evaluated": True,
                    "account_mfa_enabled": False,
                    "use_localstack": False,
                },
            ),
            False,
        ),
        (
            by_id["CS-AWS-IAM-003"],
            _res(
                service="iam",
                resource_type="aws_iam_account",
                native_id="root-account-keys",
                name="aws-root-account",
                attributes={"account_summary_evaluated": True, "account_access_keys_present": 1},
            ),
            False,
        ),
        (
            IAMAccessKeyAgeCheck(),
            _res(
                service="iam",
                resource_type="aws_iam_user",
                native_id=hostile_name,
                name="stale-user",
                attributes={
                    "user_name": hostile_name,
                    "has_console_access": True,
                    "access_keys_evaluated": True,
                    "access_keys": [
                        {
                            "access_key_id_masked": "****WXYZ",
                            "status": "Active",
                            "age_days": 110,
                        }
                    ],
                },
            ),
            False,
        ),
        (
            IAMWildcardAdminPolicyCheck(),
            _res(
                service="iam",
                resource_type="aws_iam_policy",
                native_id="wild-admin",
                name=hostile_name,
                attributes={
                    "policy_name": hostile_name,
                    "attachment_count": 1,
                    "policy_evaluated": True,
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                    },
                },
            ),
            False,
        ),
        (
            by_id["CS-AWS-EC2-002"],
            _res(
                service="ec2",
                resource_type="aws_ec2_instance",
                native_id="i-0999",
                name="imdsv1-inst",
                attributes={
                    "instance_id": "i-0999",
                    "state": "running",
                    "http_tokens": "optional",
                    "http_endpoint": "enabled",
                },
            ),
            False,
        ),
        (
            by_id["CS-AWS-EC2-003"],
            _res(
                service="ec2",
                resource_type="aws_vpc",
                native_id="vpc-0999",
                name="vpc-no-logs",
                attributes={
                    "vpc_id": "vpc-0999",
                    "flow_logs_evaluated": True,
                    "flow_logs_enabled": False,
                    "is_default": False,
                    "attached_enis": 1,
                },
            ),
            False,
        ),
        (
            by_id["CS-AWS-KMS-001"],
            _res(
                service="kms",
                resource_type="aws_kms_key",
                native_id="key-0999",
                name="kms-no-rot",
                attributes={
                    "key_id": "key-0999",
                    "key_manager": "CUSTOMER",
                    "key_state": "Enabled",
                    "key_spec": "SYMMETRIC_DEFAULT",
                    "rotation_evaluated": True,
                    "key_rotation_enabled": False,
                },
            ),
            True,
        ),
        (
            by_id["CS-AWS-CLOUDTRAIL-001"],
            _res(
                service="cloudtrail",
                resource_type="aws_cloudtrail",
                native_id="no-trail-configured",
                name=hostile_name,
                attributes={
                    "trail_name": hostile_name,
                    "trail_count": 0,
                    "is_logging": False,
                    "is_multi_region_trail": False,
                    "log_file_validation_enabled": False,
                    "status_evaluated": True,
                },
            ),
            False,
        ),
    ]

    for check, res, expect_import in cases:
        finding = check.evaluate(res, ctx)  # type: ignore[attr-defined]
        assert finding is not None
        assert gen.supports(finding.check_id, RemediationFormat.TERRAFORM)
        plan = gen.generate(finding, res)
        assert plan.blast_radius.strip()
        assert plan.rollback_hint.strip()
        parsed = _loads_hcl(plan.code)
        assert "provisioner" not in parsed
        if expect_import:
            assert plan.import_block is not None
            assert "import {" in plan.code
