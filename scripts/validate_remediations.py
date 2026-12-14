"""Render all 15 CloudSentinel M1+M2 Terraform remediation templates for CI validation."""

from __future__ import annotations

import sys
from pathlib import Path

from cloudsentinel.checks.aws import (
    EBSEncryptionCheck,
    IAMAccessKeyAgeCheck,
    IAMConsoleUserMFACheck,
    IAMPrivilegeEscalationCheck,
    IAMUnusedPrivilegeCheck,
    IAMWildcardAdminPolicyCheck,
    S3PublicAccessCheck,
    SecurityGroupOpenSensitivePortsCheck,
    load_all_aws_checks,
)
from cloudsentinel.checks.registry import InMemoryEvaluationContext
from cloudsentinel.core.models import ExposureContext, ExposureLevel, ProviderType, Resource
from cloudsentinel.remediation import TerraformRemediationGenerator


def _res(
    service: str, resource_type: str, native_id: str, attributes: dict[str, object]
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
        name=native_id,
        attributes=attributes,
        context=ExposureContext(exposure=ExposureLevel.PUBLIC_INTERNET),
    )


def main() -> int:
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".tmp-tf-validate")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "providers.tf").write_text(
        'terraform {\n  required_version = ">= 1.5.0"\n\n  required_providers {\n'
        '    aws = {\n      source  = "hashicorp/aws"\n      version = "~> 5.70"\n'
        '    }\n  }\n}\n\nprovider "aws" {\n  region = "us-east-1"\n}\n',
        encoding="utf-8",
    )

    by_id = {c.metadata.id: c for c in load_all_aws_checks()}  # type: ignore[attr-defined]
    gen = TerraformRemediationGenerator()
    ctx = InMemoryEvaluationContext(())

    cases = [
        (
            S3PublicAccessCheck(),
            _res(
                "s3",
                "aws_s3_bucket",
                "demo-public-bucket",
                {
                    "bucket_name": "demo-public-bucket",
                    "public_acl": True,
                    "policy_evaluated": True,
                    "policy_analysis": {"is_public": True, "confidence": "HIGH", "reason": "Star"},
                    "bucket_pab_evaluated": True,
                    "bucket_public_access_block": {"BlockPublicAcls": False},
                    "account_public_access_block": None,
                    "website_enabled": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-S3-002"],
            _res(
                "s3",
                "aws_s3_bucket",
                "demo-unencrypted-bucket",
                {
                    "bucket_name": "demo-unencrypted-bucket",
                    "encryption_evaluated": True,
                    "encryption_algorithm": None,
                    "website_enabled": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-S3-003"],
            _res(
                "s3",
                "aws_s3_bucket",
                "demo-unversioned-bucket",
                {
                    "bucket_name": "demo-unversioned-bucket",
                    "versioning_evaluated": True,
                    "versioning_status": "Disabled",
                },
            ),
        ),
        (
            by_id["CS-AWS-S3-004"],
            _res(
                "s3",
                "aws_s3_bucket",
                "demo-notls-bucket",
                {
                    "bucket_name": "demo-notls-bucket",
                    "policy_evaluated": True,
                    "enforces_tls": False,
                    "oac_restricted": False,
                    "website_enabled": False,
                },
            ),
        ),
        (
            IAMConsoleUserMFACheck(),
            _res(
                "iam",
                "aws_iam_user",
                "demo-alice",
                {"user_name": "demo-alice", "has_console_access": True, "mfa_enabled": False},
            ),
        ),
        (
            by_id["CS-AWS-IAM-002"],
            _res(
                "iam",
                "aws_iam_account",
                "root-mfa-account",
                {
                    "account_summary_evaluated": True,
                    "account_mfa_enabled": False,
                    "use_localstack": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-IAM-003"],
            _res(
                "iam",
                "aws_iam_account",
                "root-keys-account",
                {"account_summary_evaluated": True, "account_access_keys_present": 1},
            ),
        ),
        (
            IAMAccessKeyAgeCheck(),
            _res(
                "iam",
                "aws_iam_user",
                "demo-stale-key-user",
                {
                    "user_name": "demo-stale-key-user",
                    "has_console_access": True,
                    "access_keys_evaluated": True,
                    "access_keys": [
                        {
                            "access_key_id_masked": "****ABCD",
                            "status": "Active",
                            "age_days": 140,
                        }
                    ],
                },
            ),
        ),
        (
            IAMWildcardAdminPolicyCheck(),
            _res(
                "iam",
                "aws_iam_policy",
                "demo-wildcard-policy",
                {
                    "policy_name": "demo-wildcard-policy",
                    "attachment_count": 1,
                    "policy_evaluated": True,
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                    },
                },
            ),
        ),
        (
            SecurityGroupOpenSensitivePortsCheck(),
            _res(
                "ec2",
                "aws_security_group",
                "sg-0123456789abcdef0",
                {
                    "group_id": "sg-0123456789abcdef0",
                    "group_name": "demo-open-sg",
                    "ip_permissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        }
                    ],
                },
            ),
        ),
        (
            by_id["CS-AWS-EC2-002"],
            _res(
                "ec2",
                "aws_ec2_instance",
                "i-0123456789abcdef0",
                {
                    "instance_id": "i-0123456789abcdef0",
                    "state": "running",
                    "http_tokens": "optional",
                    "http_endpoint": "enabled",
                },
            ),
        ),
        (
            by_id["CS-AWS-EC2-003"],
            _res(
                "ec2",
                "aws_vpc",
                "vpc-0123456789abcdef0",
                {
                    "vpc_id": "vpc-0123456789abcdef0",
                    "flow_logs_evaluated": True,
                    "flow_logs_enabled": False,
                    "is_default": False,
                    "attached_enis": 2,
                },
            ),
        ),
        (
            EBSEncryptionCheck(),
            _res(
                "ebs",
                "aws_ebs_volume",
                "vol-0123456789abcdef0",
                {"encrypted": False, "availability_zone": "us-east-1a", "size_gib": 10},
            ),
        ),
        (
            EBSEncryptionCheck(),
            _res(
                "ebs",
                "aws_ebs_snapshot",
                "snap-0123456789abcdef0",
                {"encrypted": False, "description": "demo"},
            ),
        ),
        (
            by_id["CS-AWS-KMS-001"],
            _res(
                "kms",
                "aws_kms_key",
                "00000000-0000-0000-0000-000000000001",
                {
                    "key_id": "00000000-0000-0000-0000-000000000001",
                    "key_manager": "CUSTOMER",
                    "key_state": "Enabled",
                    "key_spec": "SYMMETRIC_DEFAULT",
                    "rotation_evaluated": True,
                    "key_rotation_enabled": False,
                },
            ),
        ),
        (
            by_id["CS-AWS-CLOUDTRAIL-001"],
            _res(
                "cloudtrail",
                "aws_cloudtrail",
                "no-trail-configured",
                {
                    "trail_name": "cloudtrail-us-east-1",
                    "trail_count": 0,
                    "is_logging": False,
                    "is_multi_region_trail": False,
                    "log_file_validation_enabled": False,
                    "status_evaluated": True,
                },
            ),
        ),
        (
            IAMPrivilegeEscalationCheck(),
            _res(
                "iam",
                "aws_iam_user",
                "demo-privesc-user",
                {
                    "user_name": "demo-privesc-user",
                    "attached_policies": [
                        {
                            "policy_name": "passrole-ec2",
                            "document": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": ["iam:PassRole", "ec2:RunInstances"],
                                        "Resource": "*",
                                    }
                                ],
                            },
                        }
                    ],
                },
            ),
        ),
        (
            IAMUnusedPrivilegeCheck(),
            _res(
                "iam",
                "aws_iam_role",
                "demo-dormant-role",
                {
                    "role_name": "demo-dormant-role",
                    "create_date": "2020-01-01T00:00:00+00:00",
                    "role_last_used_date": None,
                    "inline_policies": [
                        {
                            "policy_name": "old-s3-admin",
                            "document": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}
                                ],
                            },
                        }
                    ],
                },
            ),
        ),
    ]

    for idx, (check, res) in enumerate(cases):
        finding = check.evaluate(res, ctx)  # type: ignore[attr-defined]
        if finding is None:
            raise RuntimeError(f"Expected finding for {res.native_id}")
        plan = gen.generate(finding, res)
        (out_dir / f"fix_{idx}.tf").write_text(plan.code, encoding="utf-8")

    print(f"Rendered {len(cases)} Terraform remediation files into {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
