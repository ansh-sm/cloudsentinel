"""Snapshot, HCL2 parse, safety, and hostile-injection tests for Terraform remediations."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import hcl2
import pytest

from cloudsentinel.checks.aws import (
    EBSEncryptionCheck,
    IAMConsoleUserMFACheck,
    S3PublicAccessCheck,
    SecurityGroupOpenSensitivePortsCheck,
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
    parsed_s3 = hcl2.loads(p_s3.code)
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
    parsed_iam = hcl2.loads(p_iam.code)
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
    parsed_sg = hcl2.loads(p_sg.code)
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
    parsed_vol = hcl2.loads(p_vol.code)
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
    parsed_snap = hcl2.loads(p_snap.code)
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
    parsed = hcl2.loads(plan.code)
    assert len(parsed["resource"]) == 1
    assert "provisioner" not in parsed
    assert "aws_s3_bucket_public_access_block" in parsed["resource"][0]
