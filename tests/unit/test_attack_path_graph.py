"""Unit tests for the NetworkX AttackGraphBuilder and toxic-combination detector."""

from __future__ import annotations

import json

import boto3
from moto import mock_aws

from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import Severity
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.scan_runner import run_aws_scan


def test_attack_graph_detects_end_to_end_imdsv1_s3_toxic_chain_moto() -> None:
    """Detect internet -> open SG -> EC2 (IMDSv1) -> Role (s3:*) -> sensitive S3 bucket."""
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="sensitive-finance-data")
        s3.put_public_access_block(
            Bucket="sensitive-finance-data",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        s3.put_bucket_tagging(
            Bucket="sensitive-finance-data",
            Tagging={"TagSet": [{"Key": "DataClassification", "Value": "confidential"}]},
        )

        iam = session.client("iam")
        trust = json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        )
        iam.create_role(RoleName="web-app-s3-role", AssumeRolePolicyDocument=trust)
        iam.put_role_policy(
            RoleName="web-app-s3-role",
            PolicyName="s3-full",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
                }
            ),
        )
        iam.create_instance_profile(InstanceProfileName="web-app-profile")
        iam.add_role_to_instance_profile(
            InstanceProfileName="web-app-profile", RoleName="web-app-s3-role"
        )

        ec2 = session.client("ec2")
        vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
        sg_id = ec2.create_security_group(
            GroupName="bastion-open-ssh", Description="ssh", VpcId=vpc_id
        )["GroupId"]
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
        ami_id = ec2.describe_images()["Images"][0]["ImageId"]
        ec2.run_instances(
            ImageId=ami_id,
            MinCount=1,
            MaxCount=1,
            SecurityGroupIds=[sg_id],
            IamInstanceProfile={"Name": "web-app-profile"},
            MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "enabled"},
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web-box"}]}
            ],
        )

        scope = ScanScope(
            regions=("us-east-1",),
            services=("s3", "iam", "ec2"),
            use_localstack=False,
            endpoint_url=None,
        )
        result, _ = run_aws_scan(scope, session_manager=AWSSessionManager(scope, session=session))
        assert result.attack_graph is not None
        graph = result.attack_graph
        assert graph.toxic_combinations_count >= 1

        chains = [
            p
            for p in graph.paths
            if any(n.label == "S3:sensitive-finance-data" for n in p.nodes)
            and any(n.label == "Role:web-app-s3-role" for n in p.nodes)
        ]
        assert chains, f"Expected multi-hop S3 chain, got paths: {[p.title for p in graph.paths]}"
        top = chains[0]
        assert top.severity == Severity.CRITICAL
        assert top.risk_score >= 90.0
        assert [n.node_type for n in top.nodes] == [
            "internet",
            "security_group",
            "compute",
            "iam_role",
            "storage",
        ]
        assert any(e.relation == "IMDSV1_CREDENTIAL_THEFT" for e in top.edges)
        assert "123456789012" not in graph.model_dump_json()


def test_attack_graph_stays_quiet_when_sg_locked_and_bucket_private_moto() -> None:
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        s3 = session.client("s3")
        s3.create_bucket(Bucket="locked-bucket")
        s3.put_public_access_block(
            Bucket="locked-bucket",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        ec2 = session.client("ec2")
        vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
        sg_id = ec2.create_security_group(GroupName="corp-only", Description="ok", VpcId=vpc_id)[
            "GroupId"
        ]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                }
            ],
        )

        scope = ScanScope(
            regions=("us-east-1",),
            services=("s3", "ec2"),
            use_localstack=False,
            endpoint_url=None,
        )
        result, _ = run_aws_scan(scope, session_manager=AWSSessionManager(scope, session=session))
        assert result.attack_graph is not None
        assert result.attack_graph.toxic_combinations_count == 0
        assert result.attack_graph.paths == ()
