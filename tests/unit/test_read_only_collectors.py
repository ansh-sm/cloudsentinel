"""Guardrail test failing if any collector invokes a mutating AWS API call."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import boto3
from botocore.client import BaseClient
from moto import mock_aws

from cloudsentinel.core.config import ScanScope
from cloudsentinel.providers.aws.collectors import (
    CloudTrailCollector,
    EBSCollector,
    EC2Collector,
    IAMCollector,
    KMSCollector,
    S3Collector,
)
from cloudsentinel.providers.aws.session import AWSSessionManager, collect_concurrently

_MUTATING_PREFIXES = (
    "Put",
    "Delete",
    "Create",
    "Attach",
    "Detach",
    "Update",
    "Modify",
    "Authorize",
    "Revoke",
    "Associate",
    "Disassociate",
    "Enable",
    "Disable",
    "Terminate",
    "Stop",
    "Start",
    "Reboot",
    "Tag",
    "Untag",
    "Replace",
    "Set",
    "Reset",
)

_ALLOWED_READONLY_PREFIXES = ("List", "Get", "Describe")


def test_collectors_never_invoke_mutating_aws_apis() -> None:
    """Spy on botocore _make_api_call during a full collection run against moto."""
    with mock_aws():
        setup_session = boto3.Session(region_name="us-east-1")
        s3 = setup_session.client("s3")
        s3.create_bucket(Bucket="ro-test-bucket")

        iam = setup_session.client("iam")
        iam.create_user(UserName="ro-test-user")
        iam.create_login_profile(
            UserName="ro-test-user", Password="TempPassword123!", PasswordResetRequired=False
        )

        ec2 = setup_session.client("ec2")
        vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
        ec2.create_security_group(GroupName="ro-test-sg", Description="ro", VpcId=vpc_id)
        vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=False)
        ec2.create_snapshot(VolumeId=vol["VolumeId"], Description="ro-snap")
        setup_session.client("kms", region_name="us-east-1").create_key(Description="ro-key")
        setup_session.client("cloudtrail", region_name="us-east-1").create_trail(
            Name="ro-trail", S3BucketName="ro-test-bucket"
        )

        recorded_ops: list[tuple[str, str]] = []
        original_make_api_call = BaseClient._make_api_call

        def spy_make_api_call(
            self: BaseClient, operation_name: str, api_params: dict[str, Any]
        ) -> Any:
            service_name = self.meta.service_model.service_name
            recorded_ops.append((service_name, operation_name))
            return original_make_api_call(self, operation_name, api_params)

        scope = ScanScope(regions=("us-east-1",), use_localstack=False, endpoint_url=None)
        scan_session = boto3.Session(region_name="us-east-1")
        sm = AWSSessionManager(scope, session=scan_session)

        with patch.object(BaseClient, "_make_api_call", new=spy_make_api_call):
            result = collect_concurrently(
                [
                    S3Collector(sm),
                    IAMCollector(sm),
                    EC2Collector(sm),
                    EBSCollector(sm),
                    KMSCollector(sm),
                    CloudTrailCollector(sm),
                ],
                scope,
            )

        assert len(result.resources) >= 5
        assert recorded_ops, "Expected collectors to record AWS API operations"

        for service_name, op in recorded_ops:
            assert not op.startswith(_MUTATING_PREFIXES), (
                f"Mutating API called by collector: {service_name}:{op}"
            )
            assert op.startswith(_ALLOWED_READONLY_PREFIXES), (
                f"Non-read-only API called by collector: {service_name}:{op}"
            )
