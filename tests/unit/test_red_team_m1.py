"""M1 red-team test suite: hostile metadata, scale, weird policies, and partial denials."""

from __future__ import annotations

import json
from io import StringIO
from typing import Any
from unittest.mock import MagicMock

from rich.console import Console

from cloudsentinel.checks.aws import CORE_AWS_CHECKS
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import (
    EvaluationIssue,
    EvaluationReason,
    ProviderType,
    Resource,
)
from cloudsentinel.providers.aws.policy_analyzer import analyze_bucket_policy
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.remediation import TerraformRemediationGenerator
from cloudsentinel.reporting import JsonReporter, render_console_report
from cloudsentinel.scan_runner import run_aws_scan
from cloudsentinel.scoring import RiskEngine


def test_red_team_hostile_names_ansi_and_html_injection() -> None:
    """Hostile ANSI escapes, Rich markup, quotes, and HCL directives never break outputs."""
    hostile_name = (
        '\x1b[31mFAKE_OK\x1b[0m[green]SAFE[/green]"\n'
        'provisioner "local-exec" {} <script>alert(1)</script> ${aws_iam_user.x}'
    )
    res = Resource(
        uid="aws:123456789012:us-east-1:s3:hostile",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id=hostile_name,
        name=hostile_name,
        attributes={
            "bucket_name": hostile_name,
            "public_acl": True,
            "policy_evaluated": True,
            "policy_analysis": {"is_public": True, "confidence": "HIGH", "reason": "Star"},
            "bucket_pab_evaluated": True,
            "bucket_public_access_block": None,
            "account_public_access_block": None,
            "website_enabled": False,
        },
    )
    findings = evaluate_checks((res,), CORE_AWS_CHECKS)
    engine = RiskEngine()
    scored = engine.score_findings(findings, (res,))
    posture = engine.score_posture(scored, resources=(res,))

    from datetime import UTC, datetime

    from cloudsentinel.core.models import ScanResult

    now = datetime.now(UTC)
    sr = ScanResult(
        scan_id="redteam-1",
        scanner_version="0.1.0",
        provider=ProviderType.AWS,
        target_label="localstack",
        started_at=now,
        completed_at=now,
        resources_scanned=1,
        score=posture,
        findings=scored,
    )

    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=140)
    render_console_report(console, sr)
    rendered_console = buf.getvalue()
    assert "\x1b[" not in rendered_console

    plan = TerraformRemediationGenerator().generate(scored[0], res)
    assert "provisioner" in plan.code  # escaped inside string literal, NOT an HCL block
    assert '\\"' in plan.code
    assert "$${aws_iam_user.x}" in plan.code

    rendered_json = JsonReporter().render(sr)
    assert "123456789012" not in rendered_json


def test_red_team_weird_policy_shapes_never_crash() -> None:
    """Weird-but-legal or malformed IAM policy shapes degrade safely."""
    weird_policies: list[Any] = [
        {"Version": "2012-10-17", "Statement": []},
        {"Statement": "not-a-dict"},
        {"Statement": [{"Effect": "Allow", "Principal": 123, "Action": "s3:GetObject"}]},
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Condition": {"StringEquals": "invalid-non-dict"},
                }
            ]
        },
        '["json-array-not-object"]',
    ]
    for p in weird_policies:
        raw = p if isinstance(p, str) else json.dumps(p)
        res = analyze_bucket_policy(raw)
        assert isinstance(res.is_public, bool)


def test_red_team_giant_account_scale_and_determinism() -> None:
    """240 resources across S3/IAM/EC2/EBS score deterministically within bounds."""
    resources: list[Resource] = []
    for i in range(60):
        resources.append(
            Resource(
                uid=f"aws:123456789012:us-east-1:s3:b-{i}",
                provider=ProviderType.AWS,
                account_id="123456789012",
                region="us-east-1",
                service="s3",
                resource_type="aws_s3_bucket",
                native_id=f"b-{i}",
                name=f"b-{i}",
                attributes={"public_acl": i % 3 == 0, "policy_evaluated": True},
            )
        )
        resources.append(
            Resource(
                uid=f"aws:123456789012:global:iam:u-{i}",
                provider=ProviderType.AWS,
                account_id="123456789012",
                region="global",
                service="iam",
                resource_type="aws_iam_user",
                native_id=f"u-{i}",
                name=f"u-{i}",
                attributes={"has_console_access": True, "mfa_enabled": i % 2 == 0},
            )
        )
        resources.append(
            Resource(
                uid=f"aws:123456789012:us-east-1:ec2:sg-{i}",
                provider=ProviderType.AWS,
                account_id="123456789012",
                region="us-east-1",
                service="ec2",
                resource_type="aws_security_group",
                native_id=f"sg-{i}",
                name=f"sg-{i}",
                attributes={
                    "ip_permissions": (
                        [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ]
                        if i % 4 == 0
                        else []
                    )
                },
            )
        )
        resources.append(
            Resource(
                uid=f"aws:123456789012:us-east-1:ebs:vol-{i}",
                provider=ProviderType.AWS,
                account_id="123456789012",
                region="us-east-1",
                service="ebs",
                resource_type="aws_ebs_volume",
                native_id=f"vol-{i}",
                name=f"vol-{i}",
                attributes={"encrypted": i % 5 != 0, "attachments": ["i-1"]},
            )
        )

    findings = evaluate_checks(resources, CORE_AWS_CHECKS)
    engine = RiskEngine()
    scored = engine.score_findings(findings, resources)
    p1 = engine.score_posture(scored, resources=resources)
    p2 = engine.score_posture(list(reversed(scored)), resources=list(reversed(resources)))
    assert 0.0 <= p1.overall <= 100.0
    assert p1.overall == p2.overall
    assert len(p1.top_fixes) == 3


def test_red_team_full_scan_with_denied_permissions_never_hides_unevaluated() -> None:
    """When AccessDenied hits multiple services, unevaluated_resources surfaces beside score."""
    from botocore.exceptions import ClientError

    scope = ScanScope(regions=("us-east-1",), use_localstack=False, endpoint_url=None)
    mock_session = MagicMock()
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": "123456789012"}

    s3c = MagicMock()
    s3c.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "GetPAB"
    )
    s3 = MagicMock()
    s3.list_buckets.return_value = {"Buckets": [{"Name": "locked-bucket"}]}
    s3.get_bucket_location.return_value = {"LocationConstraint": None}
    s3.get_bucket_acl.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "GetAcl"
    )
    s3.get_bucket_policy.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "GetPolicy"
    )
    s3.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "GetPAB"
    )
    s3.get_bucket_website.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "GetWebsite"
    )
    s3.get_bucket_tagging.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "GetTagging"
    )

    iam = MagicMock()
    iam_pag = MagicMock()
    iam_pag.paginate.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "ListUsers"
    )
    iam.get_paginator.return_value = iam_pag

    ec2 = MagicMock()
    ec2_pag = MagicMock()
    ec2_pag.paginate.side_effect = ClientError(
        {"Error": {"Code": "UnauthorizedOperation", "Message": "Denied"}}, "Describe"
    )
    ec2.get_paginator.return_value = ec2_pag
    ec2.get_ebs_encryption_by_default.side_effect = ClientError(
        {"Error": {"Code": "UnauthorizedOperation", "Message": "Denied"}}, "GetDefault"
    )

    mock_session.client.side_effect = lambda svc, **_: {
        "sts": sts,
        "s3control": s3c,
        "s3": s3,
        "iam": iam,
        "ec2": ec2,
    }[svc]

    result, _ = run_aws_scan(scope, session_manager=AWSSessionManager(scope, session=mock_session))
    assert result.score.unevaluated_resources >= 1
    assert any(i.reason == EvaluationReason.ACCESS_DENIED for i in result.evaluation_issues)
    assert isinstance(EvaluationIssue, type)
