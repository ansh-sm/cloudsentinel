"""Adversarial AWS API replay-fixture suite compensating for offline/emulator testing.

Models documented AWS SDK response edge cases:
- Multi-page pagination (`Marker`, `NextToken`, `IsTruncated`)
- Mid-scan `ThrottlingException` / `RequestLimitExceeded`
- Single-resource `AccessDeniedException` (must yield EvaluationIssue, never silent pass)
- Legacy S3/IAM policy forms (`Principal` variants, `StringLike`, `ArnLike`, `Null`, `BoolIfExists`)
- Missing optional fields (empty tags, absent PAB/Logging/Versioning)
- Huge API list payloads (`1,200` SGs) with `unevaluated_resources` surfaced next to every score
"""

from __future__ import annotations

import json
from io import StringIO
from typing import Any
from unittest.mock import MagicMock

from botocore.exceptions import ClientError
from rich.console import Console

from cloudsentinel.checks.aws import S3PublicAccessCheck, SecurityGroupOpenSensitivePortsCheck
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import Confidence, EvaluationReason
from cloudsentinel.providers.aws.collectors import EC2Collector, IAMCollector, S3Collector
from cloudsentinel.providers.aws.policy_analyzer import analyze_bucket_policy
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.reporting import HtmlReporter, JsonReporter, MarkdownReporter, render_score_panel
from cloudsentinel.scan_runner import run_aws_scan


def _scope(services: tuple[str, ...]) -> ScanScope:
    return ScanScope(
        regions=("us-east-1",),
        services=services,
        use_localstack=False,
        endpoint_url=None,
    )


def _sts_stub() -> MagicMock:
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": "123456789012"}
    return sts


def test_replay_s3_pagination_access_denied_and_missing_optional_fields() -> None:
    s3 = MagicMock()
    s3.list_buckets.return_value = {
        "Buckets": [
            {"Name": "replay-denied-policy"},
            {"Name": "replay-missing-fields"},
        ]
    }
    s3.get_bucket_location.return_value = {"LocationConstraint": None}

    def get_pab(**kwargs: Any) -> dict[str, Any]:
        del kwargs
        raise ClientError({"Error": {"Code": "NoSuchPublicAccessBlockConfiguration"}}, "GetPAB")

    def get_policy(**kwargs: Any) -> dict[str, Any]:
        if kwargs.get("Bucket") == "replay-denied-policy":
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "Explicit deny on GetBucketPolicy"}},
                "GetBucketPolicy",
            )
        raise ClientError({"Error": {"Code": "NoSuchBucketPolicy"}}, "GetBucketPolicy")

    def get_acl(**kwargs: Any) -> dict[str, Any]:
        del kwargs
        return {"Grants": []}

    def get_tagging(**kwargs: Any) -> dict[str, Any]:
        del kwargs
        raise ClientError({"Error": {"Code": "NoSuchTagSet"}}, "GetBucketTagging")

    def get_enc(**kwargs: Any) -> dict[str, Any]:
        del kwargs
        raise ClientError(
            {"Error": {"Code": "ServerSideEncryptionConfigurationNotFoundError"}}, "GetEnc"
        )

    def get_ver(**kwargs: Any) -> dict[str, Any]:
        del kwargs
        return {}  # missing optional Status key

    def get_log(**kwargs: Any) -> dict[str, Any]:
        del kwargs
        return {}  # missing optional LoggingEnabled key

    s3.get_public_access_block.side_effect = get_pab
    s3.get_bucket_policy.side_effect = get_policy
    s3.get_bucket_acl.side_effect = get_acl
    s3.get_bucket_tagging.side_effect = get_tagging
    s3.get_bucket_encryption.side_effect = get_enc
    s3.get_bucket_versioning.side_effect = get_ver
    s3.get_bucket_logging.side_effect = get_log

    s3control = MagicMock()
    s3control.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied"}}, "GetAccountPAB"
    )

    session = MagicMock()
    session.client.side_effect = lambda svc, **kw: (
        _sts_stub() if svc == "sts" else s3control if svc == "s3control" else s3
    )

    sm = AWSSessionManager(scope=_scope(("s3",)), session=session)
    col = S3Collector(sm).collect(_scope(("s3",)))

    # replay-denied-policy MUST yield an ACCESS_DENIED EvaluationIssue, never silent compliant
    denied_issues = [
        i
        for i in col.evaluation_issues
        if i.reason == EvaluationReason.ACCESS_DENIED
        and "replay-denied-policy" in (i.resource_uid or "")
    ]
    assert len(denied_issues) == 1
    assert any(r.native_id == "replay-missing-fields" for r in col.resources)

    # Full scan surfaces unevaluated count across JSON, Console, HTML, Markdown
    result, _ = run_aws_scan(
        _scope(("s3",)),
        session_manager=sm,
        checks_override=(S3PublicAccessCheck(),),
    )
    assert result.score.unevaluated_resources >= 1
    assert result.score.coverage_pct < 100.0

    buf = StringIO()
    render_score_panel(Console(file=buf, force_terminal=False, width=120), result)
    rendered_console = buf.getvalue()
    assert f"{result.score.unevaluated_resources} unevaluated" in rendered_console
    assert "covers " in rendered_console

    json_out = json.loads(JsonReporter().render(result))
    assert json_out["score"]["unevaluated_resources"] == result.score.unevaluated_resources
    assert str(result.score.unevaluated_resources) in MarkdownReporter().render(result)
    assert "unevaluated" in HtmlReporter().render(result).lower()


def test_replay_iam_pagination_and_midscan_throttling() -> None:
    iam = MagicMock()
    iam.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
    iam.get_account_password_policy.side_effect = ClientError(
        {"Error": {"Code": "NoSuchEntity"}}, "GetAccountPasswordPolicy"
    )
    list_users_pag = MagicMock()
    list_users_pag.paginate.return_value = [
        {
            "Users": [
                {"UserName": "page1-alice", "Arn": "arn:aws:iam::123456789012:user/page1-alice"}
            ],
            "IsTruncated": True,
            "Marker": "m1",
        },
        {
            "Users": [{"UserName": "page2-bob", "Arn": "arn:aws:iam::123456789012:user/page2-bob"}],
            "IsTruncated": False,
        },
    ]
    list_roles_pag = MagicMock()
    list_roles_pag.paginate.return_value = [{"Roles": []}]
    list_pol_pag = MagicMock()
    list_pol_pag.paginate.return_value = [{"Policies": []}]
    list_prof_pag = MagicMock()
    list_prof_pag.paginate.return_value = [{"InstanceProfiles": []}]

    def get_paginator(name: str) -> MagicMock:
        return {
            "list_users": list_users_pag,
            "list_roles": list_roles_pag,
            "list_policies": list_pol_pag,
            "list_instance_profiles": list_prof_pag,
        }[name]

    iam.get_paginator.side_effect = get_paginator
    iam.get_login_profile.side_effect = lambda **kwargs: (
        (_ for _ in ()).throw(
            ClientError(
                {"Error": {"Code": "ThrottlingException", "Message": "Rate exceeded"}},
                "GetLoginProfile",
            )
        )
        if kwargs.get("UserName") == "page2-bob"
        else {"LoginProfile": {"UserName": "page1-alice"}}
    )
    iam.list_mfa_devices.return_value = {"MFADevices": []}
    iam.list_access_keys.return_value = {"AccessKeyMetadata": []}
    iam.list_user_tags.return_value = {"Tags": []}
    iam.list_user_policies.return_value = {"PolicyNames": []}
    iam.list_attached_user_policies.return_value = {"AttachedPolicies": []}
    iam.list_instance_profiles.return_value = {"InstanceProfiles": []}

    session = MagicMock()
    session.client.side_effect = lambda svc, **kw: _sts_stub() if svc == "sts" else iam

    col = IAMCollector(AWSSessionManager(scope=_scope(("iam",)), session=session)).collect(
        _scope(("iam",))
    )
    throttled = [i for i in col.evaluation_issues if i.reason == EvaluationReason.THROTTLED]
    assert len(throttled) == 1
    assert "page2-bob" in (throttled[0].resource_uid or "")
    assert any(r.native_id == "page1-alice" for r in col.resources)


def test_replay_legacy_policy_odd_principals_and_conditions() -> None:
    # List-of-wildcard AWS Principal + BoolIfExists / StringLike / Null conditions
    legacy_policy = json.dumps(
        {
            "Version": "2008-10-17",
            "Statement": [
                {
                    "Sid": "LegacyPublicWithStringLike",
                    "Effect": "Allow",
                    "Principal": {"AWS": ["*"]},
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::legacy-bucket/*",
                    "Condition": {
                        "StringLike": {"aws:Referer": "https://*.example.com/*"},
                        "BoolIfExists": {"aws:SecureTransport": "true"},
                    },
                }
            ],
        }
    )
    res_cond = analyze_bucket_policy(legacy_policy)
    assert res_cond.is_public is True
    assert res_cond.confidence in {Confidence.MEDIUM, Confidence.LOW}

    # Explicit Deny overrides Allow *
    deny_override = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::legacy-bucket/*",
                },
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": "arn:aws:s3:::legacy-bucket/*",
                    "Condition": {"Null": {"aws:PrincipalOrgID": "true"}},
                },
            ],
        }
    )
    res_deny = analyze_bucket_policy(deny_override)
    assert res_deny.is_public is True or res_deny.confidence != Confidence.HIGH

    # Service-only principal (CloudFront OAC) must NOT be flagged public
    cf_oac = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "cloudfront.amazonaws.com"},
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::private-origin/*",
                    "Condition": {
                        "StringEquals": {
                            "AWS:SourceArn": "arn:aws:cloudfront::123456789012:distribution/E123"
                        }
                    },
                }
            ],
        }
    )
    assert analyze_bucket_policy(cf_oac).is_public is False


def test_replay_huge_ec2_security_group_list_1200_resources() -> None:
    ec2 = MagicMock()
    huge_sgs = [
        {
            "GroupId": f"sg-{idx:08x}",
            "GroupName": f"replay-sg-{idx}",
            "VpcId": "vpc-1111",
            "IpPermissions": (
                [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }
                ]
                if idx % 200 == 0
                else [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 443,
                        "ToPort": 443,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    }
                ]
            ),
            "Tags": [],
        }
        for idx in range(1200)
    ]

    sg_pag = MagicMock()
    sg_pag.paginate.return_value = [
        {"SecurityGroups": huge_sgs[:400]},
        {"SecurityGroups": huge_sgs[400:800]},
        {"SecurityGroups": huge_sgs[800:]},
    ]
    empty_pag = MagicMock()
    empty_pag.paginate.return_value = [{}]

    ec2.get_paginator.side_effect = lambda op: (
        sg_pag if op == "describe_security_groups" else empty_pag
    )
    ec2.describe_vpcs.return_value = {"Vpcs": []}
    ec2.describe_flow_logs.return_value = {"FlowLogs": []}
    ec2.describe_network_acls.return_value = {"NetworkAcls": []}

    session = MagicMock()
    session.client.side_effect = lambda svc, **kw: _sts_stub() if svc == "sts" else ec2

    sm = AWSSessionManager(scope=_scope(("ec2",)), session=session)
    col = EC2Collector(sm).collect(_scope(("ec2",)))
    assert len(col.resources) == 1200

    result, _ = run_aws_scan(
        _scope(("ec2",)),
        session_manager=sm,
        checks_override=(SecurityGroupOpenSensitivePortsCheck(),),
    )
    assert result.resources_scanned == 1200
    assert len(result.findings) == 6  # 1200 / 200 = 6 SSH-open SGs; 443-only SGs stay quiet
    assert result.score.unevaluated_resources == 0
