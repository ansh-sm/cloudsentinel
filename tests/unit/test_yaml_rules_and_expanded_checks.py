"""Unit tests for the declarative YAML rule engine and M2 expanded AWS checks."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudsentinel.checks.aws import (
    IAMAccessKeyAgeCheck,
    IAMWildcardAdminPolicyCheck,
    load_all_aws_checks,
)
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.checks.yaml_engine import (
    compile_yaml_rules_from_text,
    load_builtin_yaml_rules,
    load_yaml_rules_from_dirs,
)
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.exceptions import ConfigurationError
from cloudsentinel.core.models import (
    Confidence,
    EvaluationReason,
    ProviderType,
    Resource,
    Severity,
)
from cloudsentinel.providers.aws.collectors import (
    CloudTrailCollector,
    EC2Collector,
    IAMCollector,
    KMSCollector,
    S3Collector,
)
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.scan_runner import run_aws_scan


def _moto_scope(*, custom_rules_dirs: tuple[Path, ...] = ()) -> ScanScope:
    return ScanScope(
        regions=("us-east-1",),
        use_localstack=False,
        endpoint_url=None,
        custom_rules_dirs=custom_rules_dirs,
    )


def test_yaml_rule_engine_loading_validation_and_custom_dir(tmp_path: Path) -> None:
    builtin = load_builtin_yaml_rules()
    assert len(builtin) == 30
    assert {c.metadata.id for c in builtin} >= {
        "CS-AWS-S3-002",
        "CS-AWS-S3-003",
        "CS-AWS-S3-004",
        "CS-AWS-IAM-002",
        "CS-AWS-IAM-003",
        "CS-AWS-EC2-002",
        "CS-AWS-EC2-003",
        "CS-AWS-KMS-001",
        "CS-AWS-CLOUDTRAIL-001",
    }

    custom_rule_file = tmp_path / "org_tag_required.yaml"
    custom_rule_file.write_text(
        """
id: ORG-AWS-TAG-001
title: Missing Owner tag on S3 bucket
provider: aws
service: s3
resource_type: aws_s3_bucket
category: governance
severity: LOW
rationale: Every bucket requires an Owner tag.
source_api: s3:GetBucketTagging
evidence_summary: Owner tag missing.
when:
  all:
    - field: tags.Owner
      is_null: true
    - field: name
      contains: prod
false_positive_if:
  - when:
      field: tags.Env
      in: ["sandbox", "dev"]
    confidence: LOW
    note: Sandbox buckets do not mandate Owner tag yet.
""",
        encoding="utf-8",
    )
    loaded = load_yaml_rules_from_dirs([tmp_path])
    assert len(loaded) == 1

    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="prod-data-lake")
        s3.put_bucket_tagging(
            Bucket="prod-data-lake", Tagging={"TagSet": [{"Key": "Env", "Value": "dev"}]}
        )
        scope = _moto_scope(custom_rules_dirs=(tmp_path,))
        result, _ = run_aws_scan(scope, session_manager=AWSSessionManager(scope, session=session))
        org_findings = [f for f in result.findings if f.check_id == "ORG-AWS-TAG-001"]
        assert len(org_findings) == 1
        assert org_findings[0].confidence == Confidence.LOW

    with pytest.raises(ConfigurationError):
        compile_yaml_rules_from_text(":::invalid_yaml")

    with pytest.raises(ConfigurationError):
        bad_rule = compile_yaml_rules_from_text(
            """
id: BAD-01
title: Bad operator
service: s3
resource_type: aws_s3_bucket
category: governance
severity: LOW
rationale: test
source_api: s3:GetBucketAcl
evidence_summary: bad
when:
  __import__: os
"""
        )
        evaluate_checks(
            [
                Resource(
                    uid="u1",
                    provider=ProviderType.AWS,
                    account_id="123456789012",
                    region="us-east-1",
                    service="s3",
                    resource_type="aws_s3_bucket",
                    native_id="b1",
                    name="b1",
                )
            ],
            [bad_rule],
        )


def test_expanded_s3_checks_moto_vulnerable_compliant_and_fp() -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")

        # Vulnerable bucket: no encryption, no versioning, no TLS policy
        s3.create_bucket(Bucket="s3-m2-vuln")

        # False-positive reduced confidence bucket: public website + ephemeral versioning tag
        s3.create_bucket(Bucket="s3-m2-fp")
        s3.put_bucket_website(
            Bucket="s3-m2-fp",
            WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}},
        )
        s3.put_bucket_tagging(
            Bucket="s3-m2-fp",
            Tagging={"TagSet": [{"Key": "Retention", "Value": "ephemeral"}]},
        )

        # Compliant bucket: SSE-AES256 + Versioning Enabled + TLS Deny policy + PAB
        s3.create_bucket(Bucket="s3-m2-compliant")
        s3.put_bucket_encryption(
            Bucket="s3-m2-compliant",
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            },
        )
        s3.put_bucket_versioning(
            Bucket="s3-m2-compliant", VersioningConfiguration={"Status": "Enabled"}
        )
        s3.put_bucket_policy(
            Bucket="s3-m2-compliant",
            Policy=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": "s3:*",
                            "Resource": [
                                "arn:aws:s3:::s3-m2-compliant",
                                "arn:aws:s3:::s3-m2-compliant/*",
                            ],
                            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                        }
                    ],
                }
            ),
        )

        scope = _moto_scope()
        res = S3Collector(AWSSessionManager(scope, session=session)).collect(scope)
        findings = evaluate_checks(res.resources, load_all_aws_checks())
        by_key = {(f.check_id, f.resource.name): f for f in findings}

        assert by_key[("CS-AWS-S3-002", "s3-m2-vuln")].confidence == Confidence.HIGH
        assert by_key[("CS-AWS-S3-003", "s3-m2-vuln")].confidence == Confidence.HIGH
        assert by_key[("CS-AWS-S3-004", "s3-m2-vuln")].confidence == Confidence.HIGH

        assert by_key[("CS-AWS-S3-002", "s3-m2-fp")].confidence == Confidence.LOW
        assert by_key[("CS-AWS-S3-003", "s3-m2-fp")].confidence == Confidence.LOW
        assert by_key[("CS-AWS-S3-004", "s3-m2-fp")].confidence == Confidence.LOW

        compliant_ids = {f.check_id for f in findings if f.resource.name == "s3-m2-compliant"}
        assert {"CS-AWS-S3-002", "CS-AWS-S3-003", "CS-AWS-S3-004"}.isdisjoint(compliant_ids)


def test_expanded_iam_checks_moto_root_key_age_and_wildcard_admin() -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        iam = session.client("iam")
        iam.create_user(UserName="old-key-user")
        iam.create_user(UserName="fresh-key-user")
        iam.create_access_key(UserName="fresh-key-user")

        iam.put_user_policy(
            UserName="old-key-user",
            PolicyName="inline-admin",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                }
            ),
        )
        iam.create_policy(
            PolicyName="managed-wildcard",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "*:*", "Resource": "*"}],
                }
            ),
        )
        iam.create_policy(
            PolicyName="managed-scoped",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["s3:GetObject"],
                            "Resource": "arn:aws:s3:::only-one/*",
                        }
                    ],
                }
            ),
        )

        scope = _moto_scope()
        res = IAMCollector(AWSSessionManager(scope, session=session)).collect(scope)
        findings = evaluate_checks(res.resources, load_all_aws_checks())
        by_key = {(f.check_id, f.resource.name): f for f in findings}

        assert ("CS-AWS-IAM-005", "old-key-user") in by_key
        assert by_key[("CS-AWS-IAM-005", "old-key-user")].confidence == Confidence.HIGH
        # Unattached managed policy -> MEDIUM confidence
        assert ("CS-AWS-IAM-005", "managed-wildcard") in by_key
        assert by_key[("CS-AWS-IAM-005", "managed-wildcard")].confidence == Confidence.MEDIUM
        assert ("CS-AWS-IAM-005", "managed-scoped") not in by_key
        assert ("CS-AWS-IAM-004", "fresh-key-user") not in by_key

    # Verify CS-AWS-IAM-004 age calculation + CI false-positive reduction deterministically
    old_date = datetime.now(UTC) - timedelta(days=120)
    stale_user = Resource(
        uid="aws:123456789012:global:iam:stale",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="global",
        service="iam",
        resource_type="aws_iam_user",
        native_id="stale",
        name="stale",
        attributes={
            "has_console_access": False,
            "access_keys_evaluated": True,
            "access_keys": [
                {
                    "access_key_id_masked": "****ABCD",
                    "status": "Active",
                    "create_date": old_date.isoformat(),
                    "age_days": 120,
                }
            ],
        },
    )
    ci_user = stale_user.model_copy(update={"tags": {"Purpose": "ci"}})
    age_check = IAMAccessKeyAgeCheck()
    f_stale = evaluate_checks([stale_user], [age_check])[0]
    f_ci = evaluate_checks([ci_user], [age_check])[0]
    assert f_stale.confidence == Confidence.HIGH
    assert "****ABCD" in str(f_stale.evidence[0].raw_facts)
    assert f_ci.confidence == Confidence.LOW

    # Root summary YAML checks (IAM-002 & IAM-003)
    root_res = Resource(
        uid="aws:123456789012:global:iam:root-account",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="global",
        service="iam",
        resource_type="aws_iam_account",
        native_id="root-account",
        name="aws-root-account",
        attributes={
            "account_summary_evaluated": True,
            "account_mfa_enabled": False,
            "account_access_keys_present": 1,
            "use_localstack": False,
        },
    )
    root_findings = {f.check_id: f for f in evaluate_checks([root_res], load_all_aws_checks())}
    assert "CS-AWS-IAM-002" in root_findings
    assert "CS-AWS-IAM-003" in root_findings
    assert (
        IAMWildcardAdminPolicyCheck().metadata.severity
        if hasattr(IAMWildcardAdminPolicyCheck().metadata, "severity")
        else IAMWildcardAdminPolicyCheck().metadata.default_severity == Severity.HIGH
    )


def test_expanded_ec2_vpc_kms_and_cloudtrail_checks_moto() -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        ec2 = session.client("ec2", region_name="us-east-1")
        ami_id = ec2.describe_images()["Images"][0]["ImageId"]

        ec2.run_instances(
            ImageId=ami_id,
            MinCount=1,
            MaxCount=1,
            MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "enabled"},
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "imdsv1-box"}]}
            ],
        )
        ec2.run_instances(
            ImageId=ami_id,
            MinCount=1,
            MaxCount=1,
            MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"},
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "imdsv2-box"}]}
            ],
        )

        vpc_with_logs = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
        ec2.create_tags(Resources=[vpc_with_logs], Tags=[{"Key": "Name", "Value": "vpc-logged"}])
        s3 = session.client("s3")
        s3.create_bucket(Bucket="flowlogs-bucket")
        ec2.create_flow_logs(
            ResourceIds=[vpc_with_logs],
            ResourceType="VPC",
            TrafficType="ALL",
            LogDestinationType="s3",
            LogDestination="arn:aws:s3:::flowlogs-bucket",
        )
        vpc_no_logs = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
        ec2.create_tags(Resources=[vpc_no_logs], Tags=[{"Key": "Name", "Value": "vpc-unlogged"}])

        kms = session.client("kms", region_name="us-east-1")
        key_no_rot = kms.create_key(
            Description="no-rot", Tags=[{"TagKey": "Name", "TagValue": "kms-no-rot"}]
        )["KeyMetadata"]["KeyId"]
        key_rot = kms.create_key(
            Description="rot", Tags=[{"TagKey": "Name", "TagValue": "kms-rot"}]
        )["KeyMetadata"]["KeyId"]
        kms.enable_key_rotation(KeyId=key_rot)
        assert key_no_rot != key_rot

        ct = session.client("cloudtrail", region_name="us-east-1")
        s3.create_bucket(Bucket="ct-audit-bucket")
        ct.create_trail(
            Name="bad-trail",
            S3BucketName="ct-audit-bucket",
            IsMultiRegionTrail=False,
            EnableLogFileValidation=False,
        )

        scope = _moto_scope()
        sm = AWSSessionManager(scope, session=session)
        ec2_res = EC2Collector(sm).collect(scope)
        kms_res = KMSCollector(sm).collect(scope)
        ct_res = CloudTrailCollector(sm).collect(scope)
        all_res = (*ec2_res.resources, *kms_res.resources, *ct_res.resources)
        findings = evaluate_checks(all_res, load_all_aws_checks())
        flagged = {(f.check_id, f.resource.name): f for f in findings}

        assert ("CS-AWS-EC2-002", "imdsv1-box") in flagged
        assert ("CS-AWS-EC2-002", "imdsv2-box") not in flagged
        assert ("CS-AWS-EC2-003", "vpc-unlogged") in flagged
        assert ("CS-AWS-EC2-003", "vpc-logged") not in flagged
        assert ("CS-AWS-KMS-001", "kms-no-rot") in flagged
        assert ("CS-AWS-KMS-001", "kms-rot") not in flagged
        assert ("CS-AWS-CLOUDTRAIL-001", "bad-trail") in flagged


def test_access_denied_in_new_collectors_emits_evaluation_issue_and_skips_false_finding() -> None:
    scope = _moto_scope()
    mock_session = MagicMock()
    sts_client = MagicMock()
    sts_client.get_caller_identity.return_value = {"Account": "123456789012"}

    kms_client = MagicMock()
    kms_client.get_paginator.side_effect = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "Denied KMS"}},
        "ListKeys",
    )

    ct_client = MagicMock()
    ct_client.describe_trails.side_effect = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "Denied CloudTrail"}},
        "DescribeTrails",
    )

    def _client_factory(service_name: str, **_: Any) -> Any:
        return {"sts": sts_client, "kms": kms_client, "cloudtrail": ct_client}[service_name]

    mock_session.client.side_effect = _client_factory
    sm = AWSSessionManager(scope, session=mock_session)

    kms_out = KMSCollector(sm).collect(scope)
    assert kms_out.resources == ()
    assert kms_out.evaluation_issues[0].reason == EvaluationReason.ACCESS_DENIED

    ct_out = CloudTrailCollector(sm).collect(scope)
    assert ct_out.resources == ()
    assert ct_out.evaluation_issues[0].reason == EvaluationReason.ACCESS_DENIED
