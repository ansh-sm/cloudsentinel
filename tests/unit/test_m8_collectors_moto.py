"""Unit tests for M8 AWS collectors: Moto telemetry, read-only spy, and AccessDenied errors."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

import boto3
from botocore.client import BaseClient
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudsentinel.core.config import ALL_AWS_SERVICES, ScanScope
from cloudsentinel.core.models import EvaluationReason
from cloudsentinel.providers.aws.collectors import (
    ConfigCollector,
    EC2Collector,
    ECRCollector,
    ELBv2Collector,
    GuardDutyCollector,
    LambdaCollector,
    RDSCollector,
    S3Collector,
    SecretsManagerCollector,
    SNSCollector,
    SQSCollector,
)
from cloudsentinel.providers.aws.session import AWSSessionManager, collect_concurrently

_ALLOWED_READONLY_PREFIXES = ("List", "Get", "Describe")


def test_all_m8_collectors_moto_and_strict_readonly_spy() -> None:
    with mock_aws():
        setup = boto3.Session(region_name="us-east-1")

        # S3 with server access logging disabled & enabled
        s3 = setup.client("s3")
        s3.create_bucket(Bucket="m8-logs-target")
        s3.put_bucket_acl(Bucket="m8-logs-target", ACL="log-delivery-write")
        s3.create_bucket(Bucket="m8-logged-bkt")
        s3.put_bucket_logging(
            Bucket="m8-logged-bkt",
            BucketLoggingStatus={
                "LoggingEnabled": {"TargetBucket": "m8-logs-target", "TargetPrefix": "logs/"}
            },
        )

        # VPC & NACL
        ec2 = setup.client("ec2")
        vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
        nacl = ec2.create_network_acl(VpcId=vpc_id)["NetworkAcl"]
        ec2.create_network_acl_entry(
            NetworkAclId=nacl["NetworkAclId"],
            RuleNumber=100,
            Protocol="6",
            RuleAction="allow",
            Egress=False,
            CidrBlock="0.0.0.0/0",
            PortRange={"From": 22, "To": 22},
        )
        sub_a = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock="172.31.240.0/28", AvailabilityZone="us-east-1a"
        )["Subnet"]["SubnetId"]
        sub_b = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock="172.31.241.0/28", AvailabilityZone="us-east-1b"
        )["Subnet"]["SubnetId"]
        sg_id = ec2.create_security_group(GroupName="m8-sg", Description="m8", VpcId=vpc_id)[
            "GroupId"
        ]

        # RDS
        rds = setup.client("rds")
        rds.create_db_instance(
            DBInstanceIdentifier="m8-vuln-db",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            MasterUsername="admin",
            MasterUserPassword="Str0ngTestPassword!",
            PubliclyAccessible=True,
            StorageEncrypted=False,
            BackupRetentionPeriod=0,
            DeletionProtection=False,
            VpcSecurityGroupIds=[sg_id],
        )

        # Secrets Manager
        sm_client = setup.client("secretsmanager")
        sm_client.create_secret(Name="m8/api-secret", SecretString='{"key":"val"}')

        # SNS & SQS
        sns = setup.client("sns")
        topic_arn = sns.create_topic(Name="m8-public-topic")["TopicArn"]
        sns.set_topic_attributes(
            TopicArn=topic_arn,
            AttributeName="Policy",
            AttributeValue=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "sns:Publish",
                            "Resource": topic_arn,
                        }
                    ],
                }
            ),
        )
        sqs = setup.client("sqs")
        q_url = sqs.create_queue(QueueName="m8-public-queue")["QueueUrl"]
        q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"][
            "QueueArn"
        ]
        sqs.set_queue_attributes(
            QueueUrl=q_url,
            Attributes={
                "Policy": json.dumps(
                    {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": "*",
                                "Action": "sqs:SendMessage",
                                "Resource": q_arn,
                            }
                        ],
                    }
                )
            },
        )

        # ELBv2 (HTTP listener without redirect)
        elb = setup.client("elbv2")
        lb_arn = elb.create_load_balancer(
            Name="m8-alb",
            Subnets=[sub_a, sub_b],
            SecurityGroups=[sg_id],
            Scheme="internet-facing",
            Type="application",
        )["LoadBalancers"][0]["LoadBalancerArn"]
        tg_arn = elb.create_target_group(Name="m8-tg", Protocol="HTTP", Port=80, VpcId=vpc_id)[
            "TargetGroups"
        ][0]["TargetGroupArn"]
        elb.create_listener(
            LoadBalancerArn=lb_arn,
            Protocol="HTTP",
            Port=80,
            DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
        )

        # ECR
        ecr = setup.client("ecr")
        ecr.create_repository(
            repositoryName="m8-app-repo",
            imageTagMutability="MUTABLE",
            imageScanningConfiguration={"scanOnPush": False},
        )

        # GuardDuty & Config
        gd = setup.client("guardduty")
        gd.create_detector(Enable=False)

        # Empty Lambda region returns zero functions safely; mocked URL config tested below
        recorded_ops: list[tuple[str, str]] = []
        orig = BaseClient._make_api_call

        def spy(self: BaseClient, operation_name: str, api_params: dict[str, Any]) -> Any:
            recorded_ops.append((self.meta.service_model.service_name, operation_name))
            return orig(self, operation_name, api_params)

        scope = ScanScope(
            regions=("us-east-1",),
            services=ALL_AWS_SERVICES,
            use_localstack=False,
            endpoint_url=None,
        )
        sm = AWSSessionManager(scope, session=boto3.Session(region_name="us-east-1"))

        collectors = [
            S3Collector(sm),
            EC2Collector(sm),
            RDSCollector(sm),
            LambdaCollector(sm),
            SecretsManagerCollector(sm),
            SNSCollector(sm),
            SQSCollector(sm),
            ELBv2Collector(sm),
            ECRCollector(sm),
            ConfigCollector(sm),
            GuardDutyCollector(sm),
        ]
        with patch.object(BaseClient, "_make_api_call", new=spy):
            result = collect_concurrently(collectors, scope)

        assert recorded_ops, "Expected AWS API calls"
        non_readonly = [
            (svc, op) for svc, op in recorded_ops if not op.startswith(_ALLOWED_READONLY_PREFIXES)
        ]
        assert non_readonly == [], f"Collectors executed non-read-only ops: {non_readonly}"

        by_type_and_name = {(r.resource_type, r.name): r for r in result.resources}
        assert (
            by_type_and_name[("aws_s3_bucket", "m8-logged-bkt")].attributes["logging_enabled"]
            is True
        )
        assert (
            by_type_and_name[("aws_s3_bucket", "m8-logs-target")].attributes["logging_enabled"]
            is False
        )
        assert (
            by_type_and_name[("aws_db_instance", "m8-vuln-db")].attributes["publicly_accessible"]
            is True
        )
        assert (
            by_type_and_name[("aws_secretsmanager_secret", "m8/api-secret")].attributes[
                "rotation_enabled"
            ]
            is False
        )
        assert (
            by_type_and_name[("aws_sns_topic", "m8-public-topic")].attributes["policy_analysis"][
                "is_public"
            ]
            is True
        )
        assert (
            by_type_and_name[("aws_sqs_queue", "m8-public-queue")].attributes["policy_analysis"][
                "is_public"
            ]
            is True
        )
        assert by_type_and_name[("aws_lb", "m8-alb")].attributes["listeners"][0]["port"] == 80
        assert (
            by_type_and_name[("aws_ecr_repository", "m8-app-repo")].attributes["scan_on_push"]
            is False
        )
        assert any(r.resource_type == "aws_network_acl" for r in result.resources)
        assert any(
            r.resource_type == "aws_config_configuration_recorder"
            and r.attributes["recorder_count"] == 0
            for r in result.resources
        )
        assert any(
            r.resource_type == "aws_guardduty_detector" and r.attributes["enabled"] is False
            for r in result.resources
        )


def test_lambda_collector_mocked_url_and_access_denied_resilience() -> None:
    scope = ScanScope(regions=("us-east-1",), use_localstack=False, endpoint_url=None)
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        sm = AWSSessionManager(scope, session=session)
        sm.get_account_id()  # cache account ID before mocking lambda client

        # Fake Lambda paginator + get_function_url_config
        class _FakePag:
            def paginate(self) -> list[dict[str, Any]]:
                return [
                    {
                        "Functions": [
                            {
                                "FunctionName": "public-fn",
                                "FunctionArn": (
                                    "arn:aws:lambda:us-east-1:123456789012:function:public-fn"
                                ),
                                "Role": "arn:aws:iam::123456789012:role/admin-exec",
                                "Runtime": "python3.12",
                            }
                        ]
                    }
                ]

        class _FakeLam:
            def get_paginator(self, _name: str) -> _FakePag:
                return _FakePag()

            def get_function_url_config(self, **kwargs: Any) -> dict[str, Any]:
                fn_name = str(kwargs["FunctionName"])
                return {
                    "FunctionUrl": f"https://{fn_name}.lambda-url.us-east-1.on.aws/",
                    "AuthType": "NONE",
                }

        with patch.object(sm, "client", return_value=_FakeLam()):
            res = LambdaCollector(sm).collect(scope)
        assert len(res.resources) == 1
        assert res.resources[0].attributes["auth_type"] == "NONE"
        assert res.resources[0].context.internet_reachable is True

        # Verify AccessDenied on all new collectors produces EvaluationIssue instead of crashing
        denied = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "Simulated deny"}},
            "Describe",
        )
        with patch.object(sm, "call", side_effect=denied):
            gd_res = GuardDutyCollector(sm).collect(scope)
            cfg_res = ConfigCollector(sm).collect(scope)
        assert any(i.reason == EvaluationReason.ACCESS_DENIED for i in gd_res.evaluation_issues)
        assert any(i.reason == EvaluationReason.ACCESS_DENIED for i in cfg_res.evaluation_issues)
