"""Table-driven unit tests for the standalone S3 bucket policy analyzer."""

from __future__ import annotations

import json
from typing import Any

import pytest

from cloudsentinel.core.models import Confidence
from cloudsentinel.providers.aws.policy_analyzer import analyze_bucket_policy


@pytest.mark.parametrize(
    ("name", "policy", "expected_public", "expected_confidence"),
    [
        (
            "public_star_principal",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "PublicRead",
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                    }
                ],
            },
            True,
            Confidence.HIGH,
        ),
        (
            "public_aws_dict_star",
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Principal": {"AWS": ["*"]},
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::demo/*",
                },
            },
            True,
            Confidence.HIGH,
        ),
        (
            "public_secure_transport_only",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                        "Condition": {"Bool": {"aws:SecureTransport": "true"}},
                    }
                ],
            },
            True,
            Confidence.HIGH,
        ),
        (
            "public_source_ip_all_zero",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                        "Condition": {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}},
                    }
                ],
            },
            True,
            Confidence.HIGH,
        ),
        (
            "private_deny_tls_only",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyInsecureTransport",
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:*",
                        "Resource": "arn:aws:s3:::demo/*",
                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                    }
                ],
            },
            False,
            None,
        ),
        (
            "private_specific_iam_role",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::123456789012:role/app-reader"},
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                    }
                ],
            },
            False,
            None,
        ),
        (
            "vpc_restricted_source_vpc",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                        "Condition": {"StringEquals": {"aws:SourceVpc": "vpc-0abc1234"}},
                    }
                ],
            },
            False,
            None,
        ),
        (
            "vpc_restricted_source_vpce",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                        "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-01234567"}},
                    }
                ],
            },
            False,
            None,
        ),
        (
            "org_restricted_principal_org_id",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                        "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1234567890"}},
                    }
                ],
            },
            False,
            None,
        ),
        (
            "cloudfront_oac_service_principal",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "AllowCloudFrontServicePrincipal",
                        "Effect": "Allow",
                        "Principal": {"Service": "cloudfront.amazonaws.com"},
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                        "Condition": {
                            "StringEquals": {
                                "AWS:SourceArn": (
                                    "arn:aws:cloudfront::123456789012:distribution/EDFDVBD6EXAMPLE"
                                )
                            }
                        },
                    }
                ],
            },
            False,
            None,
        ),
        (
            "cidr_restricted_corp_ip",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                        "Condition": {"IpAddress": {"aws:SourceIp": "198.51.100.0/24"}},
                    }
                ],
            },
            False,
            None,
        ),
        (
            "uncertain_referer_condition_reduces_confidence",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                        "Condition": {"StringLike": {"aws:Referer": "https://example.com/*"}},
                    }
                ],
            },
            True,
            Confidence.MEDIUM,
        ),
        (
            "uncertain_custom_condition_reduces_confidence",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:ListBucket",
                        "Resource": "arn:aws:s3:::demo",
                        "Condition": {"StringEquals": {"s3:prefix": "public/"}},
                    }
                ],
            },
            True,
            Confidence.MEDIUM,
        ),
        (
            "public_source_ip_ipv6_all_zero",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                        "Condition": {"IpAddress": {"aws:SourceIp": "::/0"}},
                    }
                ],
            },
            True,
            Confidence.HIGH,
        ),
        (
            "not_principal_reduces_confidence",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "NotPrincipal": {"AWS": "arn:aws:iam::123456789012:role/admin"},
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                    }
                ],
            },
            True,
            Confidence.MEDIUM,
        ),
        (
            "not_action_with_wildcard_principal_is_public",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "NotAction": "s3:DeleteObject",
                        "Resource": "arn:aws:s3:::demo/*",
                    }
                ],
            },
            True,
            Confidence.HIGH,
        ),
        (
            "not_action_with_vpc_condition_is_restricted",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "NotAction": "s3:DeleteBucket",
                        "Resource": "arn:aws:s3:::demo/*",
                        "Condition": {"StringEquals": {"aws:SourceVpc": "vpc-0abc1234"}},
                    }
                ],
            },
            False,
            None,
        ),
        (
            "account_restricted_source_account",
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::demo/*",
                        "Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}},
                    }
                ],
            },
            False,
            None,
        ),
    ],
)
def test_s3_policy_analyzer_table(
    name: str,
    policy: dict[str, Any],
    expected_public: bool,
    expected_confidence: Confidence | None,
) -> None:
    result = analyze_bucket_policy(json.dumps(policy))
    assert result.is_public is expected_public, name
    assert result.confidence is expected_confidence, name


def test_s3_policy_analyzer_handles_none_and_invalid_json() -> None:
    assert analyze_bucket_policy(None).is_public is False
    bad = analyze_bucket_policy("{not-valid-json")
    assert bad.is_public is False
    assert bad.parse_error is not None


def test_s3_policy_analyzer_edge_flags_and_empty_condition() -> None:
    empty_cond = analyze_bucket_policy(
        json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "*",
                        "Condition": {},
                    }
                ],
            }
        )
    )
    assert empty_cond.is_public is True
    assert empty_cond.confidence == Confidence.HIGH

    narrow_tls_deny = analyze_bucket_policy(
        json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                        "Action": "s3:*",
                        "Resource": "*",
                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                    }
                ],
            }
        )
    )
    assert narrow_tls_deny.is_public is False
    assert narrow_tls_deny.enforces_tls is False

    star_tls_deny = analyze_bucket_policy(
        json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:*",
                        "Resource": "*",
                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                    }
                ],
            }
        )
    )
    assert star_tls_deny.enforces_tls is True
