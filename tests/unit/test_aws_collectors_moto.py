"""Unit tests for AWS read-only collectors using moto and error-injection mocks."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import EvaluationReason, ExposureLevel, SensitivityLevel
from cloudsentinel.providers.aws.collectors import (
    EBSCollector,
    EC2Collector,
    IAMCollector,
    S3Collector,
)
from cloudsentinel.providers.aws.session import AWSSessionManager, collect_concurrently


def _moto_scope(*, use_localstack: bool = False) -> ScanScope:
    return ScanScope(
        regions=("us-east-1",),
        use_localstack=use_localstack,
        endpoint_url=None,
    )


def test_s3_collector_with_moto() -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="pub-bucket")
        s3.put_bucket_acl(Bucket="pub-bucket", ACL="public-read")
        s3.put_bucket_policy(
            Bucket="pub-bucket",
            Policy=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::pub-bucket/*",
                        }
                    ],
                }
            ),
        )
        s3.put_bucket_tagging(
            Bucket="pub-bucket",
            Tagging={"TagSet": [{"Key": "DataClassification", "Value": "confidential"}]},
        )

        s3.create_bucket(Bucket="priv-bucket")
        s3.put_public_access_block(
            Bucket="priv-bucket",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )

        sm = AWSSessionManager(_moto_scope(), session=session)
        res = S3Collector(sm).collect(_moto_scope())
        by_name = {r.name: r for r in res.resources}

        assert by_name["pub-bucket"].attributes["public_acl"] is True
        assert by_name["pub-bucket"].attributes["policy_analysis"]["is_public"] is True
        assert by_name["pub-bucket"].context.exposure == ExposureLevel.PUBLIC_INTERNET
        assert by_name["pub-bucket"].context.data_sensitivity == SensitivityLevel.CONFIDENTIAL

        assert by_name["priv-bucket"].attributes["public_acl"] is False
        assert by_name["priv-bucket"].attributes["policy_analysis"]["is_public"] is False
        assert by_name["priv-bucket"].context.exposure == ExposureLevel.ISOLATED


def test_iam_ec2_ebs_collectors_and_concurrency_with_moto() -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        iam = session.client("iam")
        iam.create_user(UserName="alice")
        iam.create_login_profile(
            UserName="alice", Password="TempPassword123!", PasswordResetRequired=False
        )
        iam.create_user(UserName="bob")
        iam.create_login_profile(
            UserName="bob", Password="TempPassword123!", PasswordResetRequired=False
        )
        mfa = iam.create_virtual_mfa_device(VirtualMFADeviceName="bob-mfa")
        iam.enable_mfa_device(
            UserName="bob",
            SerialNumber=mfa["VirtualMFADevice"]["SerialNumber"],
            AuthenticationCode1="123456",
            AuthenticationCode2="654321",
        )
        iam.create_user(UserName="ci-bot")

        ec2 = session.client("ec2")
        vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
        subnet_id = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])[
            "Subnets"
        ][0]["SubnetId"]
        sg_id = ec2.create_security_group(GroupName="open-sg", Description="open", VpcId=vpc_id)[
            "GroupId"
        ]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        eni = ec2.create_network_interface(SubnetId=subnet_id, Groups=[sg_id])
        alloc = ec2.allocate_address(Domain="vpc")
        ec2.associate_address(
            AllocationId=alloc["AllocationId"],
            NetworkInterfaceId=eni["NetworkInterface"]["NetworkInterfaceId"],
        )

        vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=False)
        ec2.create_snapshot(VolumeId=vol["VolumeId"], Description="unenc")

        scope = _moto_scope()
        sm = AWSSessionManager(scope, session=session)
        merged = collect_concurrently(
            [S3Collector(sm), IAMCollector(sm), EC2Collector(sm), EBSCollector(sm)],
            scope,
        )

        iam_users = {r.name: r for r in merged.resources if r.resource_type == "aws_iam_user"}
        assert iam_users["alice"].attributes["has_console_access"] is True
        assert iam_users["alice"].attributes["mfa_enabled"] is False
        assert iam_users["bob"].attributes["mfa_enabled"] is True
        assert iam_users["ci-bot"].attributes["has_console_access"] is False

        sgs = {r.native_id: r for r in merged.resources if r.resource_type == "aws_security_group"}
        assert sgs[sg_id].context.exposure == ExposureLevel.PUBLIC_INTERNET
        assert sgs[sg_id].context.internet_reachable is True

        vols = {r.native_id: r for r in merged.resources if r.resource_type == "aws_ebs_volume"}
        assert vols[vol["VolumeId"]].attributes["encrypted"] is False


def test_access_denied_and_localstack_s3control_record_evaluation_issues() -> None:
    scope = ScanScope(
        regions=("us-east-1",), use_localstack=True, endpoint_url="http://127.0.0.1:4566"
    )
    mock_session = MagicMock()

    sts_client = MagicMock()
    sts_client.get_caller_identity.return_value = {"Account": "000000000000"}

    s3control_client = MagicMock()
    s3control_client.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "InternalFailure", "Message": "Service 's3control' is not enabled"}},
        "GetPublicAccessBlock",
    )

    s3_client = MagicMock()
    s3_client.list_buckets.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Access Denied"}},
        "ListBuckets",
    )

    def _client_factory(service_name: str, **_: Any) -> Any:
        return {
            "sts": sts_client,
            "s3control": s3control_client,
            "s3": s3_client,
        }[service_name]

    mock_session.client.side_effect = _client_factory
    sm = AWSSessionManager(scope, session=mock_session)
    res = S3Collector(sm).collect(scope)

    reasons = {issue.reason for issue in res.evaluation_issues}
    messages = " | ".join(issue.message for issue in res.evaluation_issues)
    assert EvaluationReason.NOT_SUPPORTED in reasons
    assert EvaluationReason.ACCESS_DENIED in reasons
    assert "could not evaluate (emulator limitation)" in messages


def test_per_resource_access_denied_never_yields_silent_compliant() -> None:
    """AccessDenied on one resource yields a targeted EvaluationIssue and UNKNOWN state."""
    scope = _moto_scope()
    mock_session = MagicMock()

    sts_client = MagicMock()
    sts_client.get_caller_identity.return_value = {"Account": "123456789012"}

    s3control_client = MagicMock()
    s3control_client.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration", "Message": "None"}},
        "GetPublicAccessBlock",
    )

    s3_client = MagicMock()
    s3_client.list_buckets.return_value = {
        "Buckets": [{"Name": "denied-bucket"}, {"Name": "ok-bucket"}]
    }
    s3_client.get_bucket_location.return_value = {"LocationConstraint": None}

    def _get_bucket_acl(Bucket: str) -> dict[str, Any]:  # noqa: N803
        if Bucket == "denied-bucket":
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "GetAcl")
        return {"Grants": []}

    def _get_bucket_policy(Bucket: str) -> dict[str, Any]:  # noqa: N803
        if Bucket == "denied-bucket":
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "GetPolicy")
        raise ClientError(
            {"Error": {"Code": "NoSuchBucketPolicy", "Message": "No policy"}},
            "GetBucketPolicy",
        )

    s3_client.get_bucket_acl.side_effect = _get_bucket_acl
    s3_client.get_bucket_policy.side_effect = _get_bucket_policy
    s3_client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    }
    s3_client.get_bucket_website.side_effect = ClientError(
        {"Error": {"Code": "NoSuchWebsiteConfiguration", "Message": "None"}},
        "GetBucketWebsite",
    )
    s3_client.get_bucket_tagging.side_effect = ClientError(
        {"Error": {"Code": "NoSuchTagSet", "Message": "None"}},
        "GetBucketTagging",
    )

    iam_client = MagicMock()
    iam_paginator = MagicMock()
    iam_paginator.paginate.return_value = [
        {"Users": [{"UserName": "denied-user", "Arn": "a1"}, {"UserName": "ok-user", "Arn": "a2"}]}
    ]
    iam_client.get_paginator.return_value = iam_paginator

    def _get_login_profile(UserName: str) -> dict[str, Any]:  # noqa: N803
        if UserName == "denied-user":
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "GetLP")
        raise ClientError({"Error": {"Code": "NoSuchEntity", "Message": "None"}}, "GetLP")

    iam_client.get_login_profile.side_effect = _get_login_profile
    iam_client.list_mfa_devices.return_value = {"MFADevices": []}
    iam_client.list_user_tags.return_value = {"Tags": []}

    def _client_factory(service_name: str, **_: Any) -> Any:
        return {
            "sts": sts_client,
            "s3control": s3control_client,
            "s3": s3_client,
            "iam": iam_client,
        }[service_name]

    mock_session.client.side_effect = _client_factory
    sm = AWSSessionManager(scope, session=mock_session)

    s3_res = S3Collector(sm).collect(scope)
    s3_by_name = {r.name: r for r in s3_res.resources}
    denied_bucket = s3_by_name["denied-bucket"]
    assert denied_bucket.attributes["public_acl"] is None
    assert denied_bucket.attributes["policy_evaluated"] is False
    assert set(denied_bucket.attributes["unevaluated_fields"]) == {"acl", "policy"}
    assert denied_bucket.context.exposure == ExposureLevel.UNKNOWN
    assert denied_bucket.context.internet_reachable is None
    assert any(
        i.resource_uid == denied_bucket.uid and i.reason == EvaluationReason.ACCESS_DENIED
        for i in s3_res.evaluation_issues
    )
    assert s3_by_name["ok-bucket"].context.exposure == ExposureLevel.ISOLATED

    iam_res = IAMCollector(sm).collect(scope)
    iam_by_name = {r.name: r for r in iam_res.resources}
    denied_user = iam_by_name["denied-user"]
    assert denied_user.attributes["has_console_access"] is None
    assert denied_user.context.exposure == ExposureLevel.UNKNOWN
    assert denied_user.context.internet_reachable is None
    assert any(
        i.resource_uid == denied_user.uid and i.reason == EvaluationReason.ACCESS_DENIED
        for i in iam_res.evaluation_issues
    )
    assert iam_by_name["ok-user"].attributes["has_console_access"] is False


def test_multi_region_ec2_ebs_and_iam_pagination_with_moto() -> None:
    """Verify multi-region collection (us-east-1 + us-west-2) and multi-page IAM listing."""
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        for region in ("us-east-1", "us-west-2"):
            ec2 = session.client("ec2", region_name=region)
            vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
            ec2.create_security_group(
                GroupName=f"sg-{region}", Description=f"sg {region}", VpcId=vpc_id
            )
            ec2.create_volume(AvailabilityZone=f"{region}a", Size=8, Encrypted=False)

        iam = session.client("iam")
        for idx in range(105):  # forces IAM ListUsers pagination (>100 default page size)
            iam.create_user(UserName=f"page-user-{idx:03d}")

        scope = ScanScope(
            regions=("us-east-1", "us-west-2"), use_localstack=False, endpoint_url=None
        )
        sm = AWSSessionManager(scope, session=session)
        merged = collect_concurrently(
            [IAMCollector(sm), EC2Collector(sm), EBSCollector(sm)],
            scope,
        )

        iam_users = [r for r in merged.resources if r.resource_type == "aws_iam_user"]
        assert len(iam_users) == 105
        sg_regions = {r.region for r in merged.resources if r.resource_type == "aws_security_group"}
        vol_regions = {r.region for r in merged.resources if r.resource_type == "aws_ebs_volume"}
        assert sg_regions == {"us-east-1", "us-west-2"}
        assert vol_regions == {"us-east-1", "us-west-2"}
