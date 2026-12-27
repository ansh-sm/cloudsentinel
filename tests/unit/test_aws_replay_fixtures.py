"""Synthetic fixtures, schema-validated via botocore.stub.Stubber.

Validates every synthetic AWS API response against real botocore service models
(`service-2.json`), covering:
- Multi-page pagination (`Marker`, `IsTruncated`)
- Mid-scan `ThrottlingException`
- Single-resource `AccessDenied` (must yield EvaluationIssue, never silent pass)
- Legacy S3/IAM policy forms (`Principal` variants, `StringLike`, `Null`, `BoolIfExists`)
- Missing optional fields (empty tags, absent PAB/Logging/Versioning)
- Huge API list payloads (`1,200` SGs) with `unevaluated_resources` surfaced next to every score

NOTE: These are synthetic schema-validated fixtures, NOT live AWS validation.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from io import StringIO
from typing import Any
from unittest.mock import MagicMock

import boto3
from botocore.stub import Stubber
from rich.console import Console

from cloudsentinel.checks.aws import S3PublicAccessCheck, SecurityGroupOpenSensitivePortsCheck
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import Confidence, EvaluationReason
from cloudsentinel.providers.aws.collectors import IAMCollector, S3Collector
from cloudsentinel.providers.aws.policy_analyzer import analyze_bucket_policy
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.reporting import HtmlReporter, JsonReporter, MarkdownReporter, render_score_panel
from cloudsentinel.scan_runner import run_aws_scan

_NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _scope(services: tuple[str, ...]) -> ScanScope:
    return ScanScope(
        regions=("us-east-1",),
        services=services,
        use_localstack=False,
        endpoint_url=None,
    )


def _boto_session() -> boto3.Session:
    return boto3.Session(
        region_name="us-east-1",
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )


def _stubbed_sts(real_session: boto3.Session, calls: int = 1) -> tuple[Any, Stubber]:
    sts = real_session.client("sts")
    stub = Stubber(sts)
    for _ in range(calls):
        stub.add_response("get_caller_identity", {"Account": "123456789012"}, {})
    stub.activate()
    return sts, stub


def test_stubber_s3_access_denied_missing_optional_fields_and_score_reporting() -> None:
    real_session = _boto_session()

    # 1. Schema-validated S3 bucket with AccessDenied on GetBucketPolicy + Account PAB
    sts, sts_stub = _stubbed_sts(real_session, calls=1)
    s3control = real_session.client("s3control")
    s3c_stub = Stubber(s3control)
    s3c_stub.add_client_error(
        "get_public_access_block",
        service_error_code="AccessDenied",
        service_message="Explicit deny on account PAB",
        expected_params={"AccountId": "123456789012"},
    )
    s3c_stub.activate()

    s3 = real_session.client("s3")
    s3_stub = Stubber(s3)
    s3_stub.add_response(
        "list_buckets",
        {"Buckets": [{"Name": "replay-denied-policy", "CreationDate": _NOW}]},
        {},
    )
    s3_stub.add_response(
        "get_bucket_location",
        {"LocationConstraint": "us-west-2"},
        {"Bucket": "replay-denied-policy"},
    )
    s3_stub.add_response("get_bucket_acl", {"Grants": []}, {"Bucket": "replay-denied-policy"})
    s3_stub.add_client_error(
        "get_bucket_policy",
        service_error_code="AccessDenied",
        service_message="Explicit deny on GetBucketPolicy",
        expected_params={"Bucket": "replay-denied-policy"},
    )
    s3_stub.add_client_error(
        "get_public_access_block",
        service_error_code="NoSuchPublicAccessBlockConfiguration",
        service_message="Not found",
        expected_params={"Bucket": "replay-denied-policy"},
    )
    s3_stub.add_client_error(
        "get_bucket_website",
        service_error_code="NoSuchWebsiteConfiguration",
        service_message="Not found",
        expected_params={"Bucket": "replay-denied-policy"},
    )
    s3_stub.add_client_error(
        "get_bucket_encryption",
        service_error_code="ServerSideEncryptionConfigurationNotFoundError",
        service_message="Not found",
        expected_params={"Bucket": "replay-denied-policy"},
    )
    s3_stub.add_response("get_bucket_versioning", {}, {"Bucket": "replay-denied-policy"})
    s3_stub.add_response("get_bucket_logging", {}, {"Bucket": "replay-denied-policy"})
    s3_stub.add_client_error(
        "get_bucket_tagging",
        service_error_code="NoSuchTagSet",
        service_message="Not found",
        expected_params={"Bucket": "replay-denied-policy"},
    )
    s3_stub.activate()

    session_mock = MagicMock()
    session_mock.client.side_effect = lambda svc, **kw: (
        sts if svc == "sts" else s3control if svc == "s3control" else s3
    )

    sm = AWSSessionManager(scope=_scope(("s3",)), session=session_mock)
    result, _ = run_aws_scan(
        _scope(("s3",)),
        session_manager=sm,
        checks_override=(S3PublicAccessCheck(),),
    )

    denied_issues = [
        i
        for i in result.evaluation_issues
        if i.reason == EvaluationReason.ACCESS_DENIED
        and "replay-denied-policy" in (i.resource_uid or "")
    ]
    assert len(denied_issues) == 1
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

    sts_stub.assert_no_pending_responses()
    s3c_stub.assert_no_pending_responses()
    s3_stub.assert_no_pending_responses()

    # 2. Schema-validated S3 bucket with missing optional fields ({} responses)
    sts2, sts2_stub = _stubbed_sts(real_session, calls=1)
    s3c2 = real_session.client("s3control")
    s3c2_stub = Stubber(s3c2)
    s3c2_stub.add_client_error(
        "get_public_access_block",
        service_error_code="NoSuchPublicAccessBlockConfiguration",
        service_message="Not configured",
        expected_params={"AccountId": "123456789012"},
    )
    s3c2_stub.activate()

    s3_2 = real_session.client("s3")
    s3_2_stub = Stubber(s3_2)
    s3_2_stub.add_response(
        "list_buckets",
        {"Buckets": [{"Name": "replay-missing-fields", "CreationDate": _NOW}]},
        {},
    )
    s3_2_stub.add_response("get_bucket_location", {}, {"Bucket": "replay-missing-fields"})
    s3_2_stub.add_response("get_bucket_acl", {"Grants": []}, {"Bucket": "replay-missing-fields"})
    s3_2_stub.add_client_error(
        "get_bucket_policy",
        service_error_code="NoSuchBucketPolicy",
        service_message="Not found",
        expected_params={"Bucket": "replay-missing-fields"},
    )
    s3_2_stub.add_client_error(
        "get_public_access_block",
        service_error_code="NoSuchPublicAccessBlockConfiguration",
        service_message="Not found",
        expected_params={"Bucket": "replay-missing-fields"},
    )
    s3_2_stub.add_client_error(
        "get_bucket_website",
        service_error_code="NoSuchWebsiteConfiguration",
        service_message="Not found",
        expected_params={"Bucket": "replay-missing-fields"},
    )
    s3_2_stub.add_client_error(
        "get_bucket_encryption",
        service_error_code="ServerSideEncryptionConfigurationNotFoundError",
        service_message="Not found",
        expected_params={"Bucket": "replay-missing-fields"},
    )
    s3_2_stub.add_response("get_bucket_versioning", {}, {"Bucket": "replay-missing-fields"})
    s3_2_stub.add_response("get_bucket_logging", {}, {"Bucket": "replay-missing-fields"})
    s3_2_stub.add_client_error(
        "get_bucket_tagging",
        service_error_code="NoSuchTagSet",
        service_message="Not found",
        expected_params={"Bucket": "replay-missing-fields"},
    )
    s3_2_stub.activate()

    session_mock2 = MagicMock()
    session_mock2.client.side_effect = lambda svc, **kw: (
        sts2 if svc == "sts" else s3c2 if svc == "s3control" else s3_2
    )
    col2 = S3Collector(AWSSessionManager(scope=_scope(("s3",)), session=session_mock2)).collect(
        _scope(("s3",))
    )
    assert any(r.native_id == "replay-missing-fields" for r in col2.resources)
    sts2_stub.assert_no_pending_responses()
    s3c2_stub.assert_no_pending_responses()
    s3_2_stub.assert_no_pending_responses()


def test_stubber_iam_pagination_and_midscan_throttling() -> None:
    real_session = _boto_session()
    sts, sts_stub = _stubbed_sts(real_session, calls=1)

    iam = real_session.client("iam")
    iam_stub = Stubber(iam)

    # Account-level summary first
    iam_stub.add_response("get_account_summary", {"SummaryMap": {"AccountMFAEnabled": 1}}, {})

    # Paginated list_users (page 1 -> page 2)
    iam_stub.add_response(
        "list_users",
        {
            "Users": [
                {
                    "Path": "/",
                    "UserName": "page1-alice",
                    "UserId": "AIDAIOSFODNN7PAGE1AA",
                    "Arn": "arn:aws:iam::123456789012:user/page1-alice",
                    "CreateDate": _NOW,
                }
            ],
            "IsTruncated": True,
            "Marker": "m1",
        },
        {},
    )
    iam_stub.add_response(
        "list_users",
        {
            "Users": [
                {
                    "Path": "/",
                    "UserName": "page2-bob",
                    "UserId": "AIDAIOSFODNN7PAGE2BB",
                    "Arn": "arn:aws:iam::123456789012:user/page2-bob",
                    "CreateDate": _NOW,
                }
            ],
            "IsTruncated": False,
        },
        {"Marker": "m1"},
    )

    # User 1 (page1-alice)
    iam_stub.add_response(
        "get_login_profile",
        {"LoginProfile": {"UserName": "page1-alice", "CreateDate": _NOW}},
        {"UserName": "page1-alice"},
    )
    iam_stub.add_response("list_mfa_devices", {"MFADevices": []}, {"UserName": "page1-alice"})
    iam_stub.add_response("list_user_tags", {"Tags": []}, {"UserName": "page1-alice"})
    iam_stub.add_response(
        "list_access_keys", {"AccessKeyMetadata": []}, {"UserName": "page1-alice"}
    )
    iam_stub.add_response("list_user_policies", {"PolicyNames": []}, {"UserName": "page1-alice"})
    iam_stub.add_response(
        "list_attached_user_policies",
        {"AttachedPolicies": []},
        {"UserName": "page1-alice"},
    )

    # User 2 (page2-bob) throttled on get_login_profile
    iam_stub.add_client_error(
        "get_login_profile",
        service_error_code="ThrottlingException",
        service_message="Rate exceeded",
        expected_params={"UserName": "page2-bob"},
    )
    iam_stub.add_response("list_mfa_devices", {"MFADevices": []}, {"UserName": "page2-bob"})
    iam_stub.add_response("list_user_tags", {"Tags": []}, {"UserName": "page2-bob"})
    iam_stub.add_response("list_access_keys", {"AccessKeyMetadata": []}, {"UserName": "page2-bob"})
    iam_stub.add_response("list_user_policies", {"PolicyNames": []}, {"UserName": "page2-bob"})
    iam_stub.add_response(
        "list_attached_user_policies",
        {"AttachedPolicies": []},
        {"UserName": "page2-bob"},
    )

    # Policy/role paginators
    iam_stub.add_response(
        "list_policies", {"Policies": [], "IsTruncated": False}, {"Scope": "Local"}
    )
    iam_stub.add_response("list_roles", {"Roles": [], "IsTruncated": False}, {})
    iam_stub.add_response(
        "list_instance_profiles", {"InstanceProfiles": [], "IsTruncated": False}, {}
    )
    iam_stub.activate()

    session_mock = MagicMock()
    session_mock.client.side_effect = lambda svc, **kw: sts if svc == "sts" else iam

    col = IAMCollector(AWSSessionManager(scope=_scope(("iam",)), session=session_mock)).collect(
        _scope(("iam",))
    )
    throttled = [i for i in col.evaluation_issues if i.reason == EvaluationReason.THROTTLED]
    assert len(throttled) == 1
    assert "page2-bob" in (throttled[0].resource_uid or "")
    assert any(r.native_id == "page1-alice" for r in col.resources)

    sts_stub.assert_no_pending_responses()
    iam_stub.assert_no_pending_responses()


def test_synthetic_legacy_policy_odd_principals_and_conditions() -> None:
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


def test_stubber_huge_ec2_security_group_list_1200_resources() -> None:
    real_session = _boto_session()
    sts, sts_stub = _stubbed_sts(real_session, calls=1)

    ec2 = real_session.client("ec2")
    ec2_stub = Stubber(ec2)

    huge_sgs = [
        {
            "GroupId": f"sg-{idx:08x}",
            "GroupName": f"replay-sg-{idx}",
            "Description": f"Synthetic SG {idx}",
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

    ec2_stub.add_response("describe_network_interfaces", {"NetworkInterfaces": []}, {})
    ec2_stub.add_response("describe_instances", {"Reservations": []}, {})
    ec2_stub.add_response(
        "describe_security_groups",
        {"SecurityGroups": huge_sgs[:400], "NextToken": "p2"},
        {},
    )
    ec2_stub.add_response(
        "describe_security_groups",
        {"SecurityGroups": huge_sgs[400:800], "NextToken": "p3"},
        {"NextToken": "p2"},
    )
    ec2_stub.add_response(
        "describe_security_groups",
        {"SecurityGroups": huge_sgs[800:]},
        {"NextToken": "p3"},
    )
    ec2_stub.add_response("describe_vpcs", {"Vpcs": []}, {})
    ec2_stub.add_response("describe_flow_logs", {"FlowLogs": []}, {})
    ec2_stub.add_response("describe_network_acls", {"NetworkAcls": []}, {})
    ec2_stub.activate()

    session_mock = MagicMock()
    session_mock.client.side_effect = lambda svc, **kw: sts if svc == "sts" else ec2

    sm = AWSSessionManager(scope=_scope(("ec2",)), session=session_mock)
    result, _ = run_aws_scan(
        _scope(("ec2",)),
        session_manager=sm,
        checks_override=(SecurityGroupOpenSensitivePortsCheck(),),
    )
    assert result.resources_scanned == 1200
    assert len(result.findings) == 6  # 1200 / 200 = 6 SSH-open SGs; 443-only SGs stay quiet
    assert result.score.unevaluated_resources == 0

    sts_stub.assert_no_pending_responses()
    ec2_stub.assert_no_pending_responses()
