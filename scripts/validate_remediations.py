"""Render all M1 Terraform remediation templates to an output directory for CI validation."""

from __future__ import annotations

import sys
from pathlib import Path

from cloudsentinel.checks.aws import (
    EBSEncryptionCheck,
    IAMConsoleUserMFACheck,
    S3PublicAccessCheck,
    SecurityGroupOpenSensitivePortsCheck,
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
            IAMConsoleUserMFACheck(),
            _res(
                "iam",
                "aws_iam_user",
                "demo-alice",
                {"user_name": "demo-alice", "has_console_access": True, "mfa_enabled": False},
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
    ]

    for idx, (check, res) in enumerate(cases):
        finding = check.evaluate(res, ctx)
        if finding is None:
            raise RuntimeError(f"Expected finding for {res.native_id}")
        plan = gen.generate(finding, res)
        (out_dir / f"fix_{idx}.tf").write_text(plan.code, encoding="utf-8")

    print(f"Rendered {len(cases)} Terraform remediation files into {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
