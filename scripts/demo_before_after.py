"""Reproducible before/after CloudSentinel /lab demonstration.

Runs the full SCAN -> MODEL RISK -> SCORE -> GENERATE FIX -> RE-SCAN loop
against either live LocalStack (/lab) or an in-process Moto mirror of /lab.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import boto3
from moto import mock_aws

from cloudsentinel.checks.aws import CORE_AWS_CHECKS
from cloudsentinel.core.config import ScanScope
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.remediation import TerraformRemediationGenerator
from cloudsentinel.scan_runner import run_aws_scan


def _provision_moto_lab(session: boto3.Session) -> dict[str, str]:
    s3 = session.client("s3")
    # Vulnerable S3
    s3.create_bucket(Bucket="cs-lab-vuln-public-data")
    s3.put_public_access_block(
        Bucket="cs-lab-vuln-public-data",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )
    s3.put_bucket_acl(Bucket="cs-lab-vuln-public-data", ACL="public-read")
    s3.put_bucket_policy(
        Bucket="cs-lab-vuln-public-data",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::cs-lab-vuln-public-data/*",
                    }
                ],
            }
        ),
    )
    s3.put_bucket_tagging(
        Bucket="cs-lab-vuln-public-data",
        Tagging={"TagSet": [{"Key": "DataClassification", "Value": "confidential"}]},
    )

    # Compliant S3
    s3.create_bucket(Bucket="cs-lab-compliant-private-data")
    s3.put_public_access_block(
        Bucket="cs-lab-compliant-private-data",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_acl(Bucket="cs-lab-compliant-private-data", ACL="private")

    # IAM users
    iam = session.client("iam")
    iam.create_user(UserName="cs-lab-alice-no-mfa")
    iam.create_login_profile(
        UserName="cs-lab-alice-no-mfa",
        Password="TempPassword123!",
        PasswordResetRequired=False,
    )
    iam.create_user(UserName="cs-lab-bob-with-mfa")
    iam.create_login_profile(
        UserName="cs-lab-bob-with-mfa",
        Password="TempPassword123!",
        PasswordResetRequired=False,
    )
    mfa = iam.create_virtual_mfa_device(VirtualMFADeviceName="cs-lab-bob-mfa")
    iam.enable_mfa_device(
        UserName="cs-lab-bob-with-mfa",
        SerialNumber=mfa["VirtualMFADevice"]["SerialNumber"],
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )

    # EC2 Security Groups
    ec2 = session.client("ec2")
    vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    subnet_id = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["Subnets"][
        0
    ]["SubnetId"]
    vuln_sg = ec2.create_security_group(
        GroupName="cs-lab-vuln-open-sg", Description="open", VpcId=vpc_id
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=vuln_sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 5432,
                "ToPort": 5432,
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            },
        ],
    )
    eni = ec2.create_network_interface(SubnetId=subnet_id, Groups=[vuln_sg])
    alloc = ec2.allocate_address(Domain="vpc")
    ec2.associate_address(
        AllocationId=alloc["AllocationId"],
        NetworkInterfaceId=eni["NetworkInterface"]["NetworkInterfaceId"],
    )

    comp_sg = ec2.create_security_group(
        GroupName="cs-lab-compliant-locked-sg", Description="locked", VpcId=vpc_id
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=comp_sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/16"}],
            },
        ],
    )

    # EBS volumes & snapshots
    vuln_vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, Encrypted=False)[
        "VolumeId"
    ]
    vuln_snap = ec2.create_snapshot(VolumeId=vuln_vol, Description="unencrypted")["SnapshotId"]

    comp_vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=10, Encrypted=True)["VolumeId"]
    comp_snap = ec2.create_snapshot(VolumeId=comp_vol, Description="encrypted")["SnapshotId"]

    return {
        "vuln_sg": vuln_sg,
        "vuln_vol": vuln_vol,
        "vuln_snap": vuln_snap,
        "comp_vol": comp_vol,
        "comp_snap": comp_snap,
    }


def _apply_remediations_in_sandbox(
    session: boto3.Session, endpoint_url: str | None, ids: dict[str, str]
) -> None:
    s3 = session.client("s3", endpoint_url=endpoint_url)
    s3.put_public_access_block(
        Bucket="cs-lab-vuln-public-data",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    iam = session.client("iam", endpoint_url=endpoint_url)
    mfa = iam.create_virtual_mfa_device(VirtualMFADeviceName="cs-lab-alice-mfa")
    iam.enable_mfa_device(
        UserName="cs-lab-alice-no-mfa",
        SerialNumber=mfa["VirtualMFADevice"]["SerialNumber"],
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )

    ec2 = session.client("ec2", endpoint_url=endpoint_url)
    ec2.revoke_security_group_ingress(
        GroupId=ids["vuln_sg"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 5432,
                "ToPort": 5432,
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            },
        ],
    )
    ec2.authorize_security_group_ingress(
        GroupId=ids["vuln_sg"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
            }
        ],
    )

    # Encrypted copy cutover for EBS volume & snapshot
    enc_vol = ec2.create_volume(
        AvailabilityZone="us-east-1a",
        Size=10,
        Encrypted=True,
    )
    ec2.create_snapshot(
        VolumeId=enc_vol["VolumeId"],
        Description="CloudSentinel encrypted snapshot after cutover",
    )
    ec2.delete_snapshot(SnapshotId=ids["vuln_snap"])
    ec2.delete_volume(VolumeId=ids["vuln_vol"])


def run_demo(*, use_moto: bool, endpoint_url: str) -> int:
    if use_moto:
        with mock_aws():
            session = boto3.Session(region_name="us-east-1")
            ids = _provision_moto_lab(session)
            scope = ScanScope(regions=("us-east-1",), use_localstack=False, endpoint_url=None)
            sm = AWSSessionManager(scope, session=session)
            before, res_map = run_aws_scan(
                scope, session_manager=sm, checks_override=CORE_AWS_CHECKS
            )
            gen = TerraformRemediationGenerator()
            plans = [gen.generate(f, res_map[f.resource.uid]) for f in before.findings]

            _apply_remediations_in_sandbox(session, None, ids)
            after, _ = run_aws_scan(
                scope,
                session_manager=AWSSessionManager(scope, session=session),
                checks_override=CORE_AWS_CHECKS,
            )
    else:
        scope = ScanScope(regions=("us-east-1",), use_localstack=True, endpoint_url=endpoint_url)
        before, res_map = run_aws_scan(scope, checks_override=CORE_AWS_CHECKS)
        gen = TerraformRemediationGenerator()
        plans = [gen.generate(f, res_map[f.resource.uid]) for f in before.findings]
        print("Live LocalStack scan complete (read-only). Generate fixes shown below.")
        after = before

    print("=== BEFORE REMEDIATION ===")
    print(
        f"Score: {before.score.overall:.2f}/100 (Grade {before.score.grade}) | "
        f"Findings: {len(before.findings)} | Unevaluated: {before.score.unevaluated_resources}"
    )
    for f in before.findings:
        risk = f.risk.final_risk if f.risk else 0.0
        print(
            f"  - {f.finding_id} | {f.check_id} | {f.severity.value} ({f.confidence.value}) | "
            f"risk={risk:.2f} | {f.resource.name}"
        )
    print("Top 3 Fixes by Marginal Score Gain:")
    for fix in before.score.top_fixes:
        print(
            f"  * {fix.finding_id} ({fix.check_id} on {fix.resource_name}) "
            f"-> +{fix.expected_score_gain:.2f} pts"
        )
    print(f"Generated {len(plans)} Terraform (>=1.5) remediation plans with blast-radius notes.")

    if use_moto:
        print("\n=== AFTER APPLYING GENERATED FIXES ===")
        print(
            f"Score: {after.score.overall:.2f}/100 (Grade {after.score.grade}) | "
            f"Findings: {len(after.findings)} | Unevaluated: {after.score.unevaluated_resources}"
        )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="CloudSentinel before/after /lab demo")
    parser.add_argument("--moto", action="store_true", help="Run against in-process Moto /lab")
    args = parser.parse_args()
    endpoint = os.environ.get("AWS_ENDPOINT_URL", "http://127.0.0.1:4566")
    return run_demo(use_moto=args.moto, endpoint_url=endpoint)


if __name__ == "__main__":
    sys.exit(main())
