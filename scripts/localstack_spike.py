"""LocalStack Community capability spike for CloudSentinel M1 checks.

Verifies exact API support in LocalStack Community for:
1. S3 public access (ACLs, bucket policy, policy status, bucket PAB, account PAB, website config)
2. IAM console login profile + MFA devices
3. EC2 security group rules (IPv4/IPv6/all-ports) + ENI/instance attachment context
4. EBS encryption (default region encryption, unencrypted volume, unencrypted snapshot)
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import uuid
from dataclasses import dataclass

import boto3
from botocore.exceptions import ClientError


@dataclass
class ProbeResult:
    area: str
    capability: str
    supported: bool
    detail: str


def make_session() -> boto3.Session:
    return boto3.Session(
        aws_access_key_id="test",
        aws_secret_access_key="test",
        region_name="us-east-1",
    )


def _probe_s3(
    session: boto3.Session, endpoint_url: str | None, account_id: str, suffix: str
) -> list[ProbeResult]:
    results: list[ProbeResult] = []
    s3 = session.client("s3", endpoint_url=endpoint_url)
    s3control = session.client("s3control", endpoint_url=endpoint_url)
    bucket_name = f"cs-spike-{suffix}"
    try:
        s3.create_bucket(Bucket=bucket_name)
        s3.put_bucket_acl(Bucket=bucket_name, ACL="public-read")
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "PublicRead",
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{bucket_name}/*",
                }
            ],
        }
        s3.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(policy))
        acl = s3.get_bucket_acl(Bucket=bucket_name)
        public_acl = any(
            g.get("Grantee", {}).get("URI", "").endswith("AllUsers") for g in acl.get("Grants", [])
        )
        grant_count = len(acl.get("Grants", []))
        results.append(
            ProbeResult(
                "S3",
                "ACL public-read + get_bucket_acl",
                public_acl,
                f"grants={grant_count}",
            )
        )

        try:
            ps = s3.get_bucket_policy_status(Bucket=bucket_name)
            is_pub = ps.get("PolicyStatus", {}).get("IsPublic")
            results.append(
                ProbeResult("S3", "get_bucket_policy_status", True, f"IsPublic={is_pub}")
            )
        except ClientError as exc:
            results.append(ProbeResult("S3", "get_bucket_policy_status", False, str(exc)))

        try:
            s3.get_public_access_block(Bucket=bucket_name)
            results.append(ProbeResult("S3", "bucket get_public_access_block", True, "returned"))
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            ok = code == "NoSuchPublicAccessBlockConfiguration"
            results.append(
                ProbeResult("S3", "bucket get_public_access_block (absent)", ok, f"code={code}")
            )

        s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
        )
        pab = s3.get_public_access_block(Bucket=bucket_name)["PublicAccessBlockConfiguration"]
        results.append(ProbeResult("S3", "bucket put/get_public_access_block", True, str(pab)))

        try:
            s3.put_bucket_website(
                Bucket=bucket_name,
                WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}},
            )
            ws = s3.get_bucket_website(Bucket=bucket_name)
            idx = ws.get("IndexDocument")
            results.append(ProbeResult("S3", "get_bucket_website", True, f"index={idx}"))
        except ClientError as exc:
            results.append(ProbeResult("S3", "get_bucket_website", False, str(exc)))

        try:
            s3control.get_public_access_block(AccountId=account_id)
            results.append(
                ProbeResult("S3", "s3control account get_public_access_block", True, "returned")
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            ok = code == "NoSuchPublicAccessBlockConfiguration"
            results.append(
                ProbeResult("S3", "s3control account get_public_access_block", ok, f"code={code}")
            )
    finally:
        with contextlib.suppress(ClientError):
            s3.delete_bucket_policy(Bucket=bucket_name)
        with contextlib.suppress(ClientError):
            s3.delete_bucket(Bucket=bucket_name)
    return results


def _probe_iam(session: boto3.Session, endpoint_url: str | None, suffix: str) -> list[ProbeResult]:
    results: list[ProbeResult] = []
    iam = session.client("iam", endpoint_url=endpoint_url)
    user_name = f"cs-spike-user-{suffix}"
    mfa_serial = ""
    try:
        iam.create_user(UserName=user_name)
        iam.create_login_profile(
            UserName=user_name,
            Password="SpikeTempPassword!123",
            PasswordResetRequired=False,
        )
        lp = iam.get_login_profile(UserName=user_name)
        mfas = iam.list_mfa_devices(UserName=user_name)["MFADevices"]
        results.append(
            ProbeResult(
                "IAM",
                "create/get_login_profile + list_mfa_devices (no MFA)",
                "LoginProfile" in lp and len(mfas) == 0,
                f"mfa_count={len(mfas)}",
            )
        )

        v_mfa = iam.create_virtual_mfa_device(VirtualMFADeviceName=f"cs-spike-mfa-{suffix}")
        mfa_serial = v_mfa["VirtualMFADevice"]["SerialNumber"]
        iam.enable_mfa_device(
            UserName=user_name,
            SerialNumber=mfa_serial,
            AuthenticationCode1="123456",
            AuthenticationCode2="654321",
        )
        mfas_after = iam.list_mfa_devices(UserName=user_name)["MFADevices"]
        results.append(
            ProbeResult(
                "IAM",
                "enable_mfa_device + list_mfa_devices (with MFA)",
                len(mfas_after) == 1,
                f"mfa_count={len(mfas_after)}",
            )
        )
    except ClientError as exc:
        results.append(ProbeResult("IAM", "login_profile / MFA probe", False, str(exc)))
    finally:
        if mfa_serial:
            with contextlib.suppress(ClientError):
                iam.deactivate_mfa_device(UserName=user_name, SerialNumber=mfa_serial)
            with contextlib.suppress(ClientError):
                iam.delete_virtual_mfa_device(SerialNumber=mfa_serial)
        with contextlib.suppress(ClientError):
            iam.delete_login_profile(UserName=user_name)
        with contextlib.suppress(ClientError):
            iam.delete_user(UserName=user_name)
    return results


def _probe_ec2_and_ebs(
    session: boto3.Session, endpoint_url: str | None, suffix: str
) -> list[ProbeResult]:
    results: list[ProbeResult] = []
    ec2 = session.client("ec2", endpoint_url=endpoint_url)
    sg_id = ""
    try:
        vpcs = ec2.describe_vpcs()["Vpcs"]
        vpc_id = vpcs[0]["VpcId"]
        sg = ec2.create_security_group(
            GroupName=f"cs-spike-sg-{suffix}",
            Description="CloudSentinel spike SG",
            VpcId=vpc_id,
        )
        sg_id = sg["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
                {
                    "IpProtocol": "tcp",
                    "FromPort": 5432,
                    "ToPort": 5432,
                    "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                },
                {
                    "IpProtocol": "-1",
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
            ],
        )
        described = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
        perms = described.get("IpPermissions", [])
        results.append(
            ProbeResult(
                "EC2/SG",
                "authorize/describe IPv4 + IPv6 + all-ports (-1)",
                len(perms) == 3,
                f"ip_permissions={len(perms)}",
            )
        )
        enis = ec2.describe_network_interfaces()["NetworkInterfaces"]
        instances = ec2.describe_instances()["Reservations"]
        results.append(
            ProbeResult(
                "EC2/Context",
                "describe_network_interfaces + describe_instances",
                True,
                f"enis={len(enis)}, reservations={len(instances)}",
            )
        )
    except ClientError as exc:
        results.append(ProbeResult("EC2/SG", "SG probe", False, str(exc)))
    finally:
        if sg_id:
            with contextlib.suppress(ClientError):
                ec2.delete_security_group(GroupId=sg_id)

    vol_id = ""
    snap_id = ""
    try:
        try:
            default_enc = ec2.get_ebs_encryption_by_default()
            flag = default_enc.get("EbsEncryptionByDefault")
            results.append(
                ProbeResult(
                    "EBS",
                    "get_ebs_encryption_by_default",
                    True,
                    f"EbsEncryptionByDefault={flag}",
                )
            )
        except ClientError as exc:
            results.append(ProbeResult("EBS", "get_ebs_encryption_by_default", False, str(exc)))

        vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=False)
        vol_id = vol["VolumeId"]
        desc_vol = ec2.describe_volumes(VolumeIds=[vol_id])["Volumes"][0]
        snap = ec2.create_snapshot(VolumeId=vol_id, Description="CloudSentinel spike snapshot")
        snap_id = snap["SnapshotId"]
        desc_snap = ec2.describe_snapshots(SnapshotIds=[snap_id])["Snapshots"][0]
        v_enc = desc_vol.get("Encrypted")
        s_enc = desc_snap.get("Encrypted")
        results.append(
            ProbeResult(
                "EBS",
                "unencrypted volume + snapshot fields",
                v_enc is False and s_enc is False,
                f"vol_encrypted={v_enc}, snap_encrypted={s_enc}",
            )
        )
    except ClientError as exc:
        results.append(ProbeResult("EBS", "EBS probe", False, str(exc)))
    finally:
        if snap_id:
            with contextlib.suppress(ClientError):
                ec2.delete_snapshot(SnapshotId=snap_id)
        if vol_id:
            with contextlib.suppress(ClientError):
                ec2.delete_volume(VolumeId=vol_id)

    return results


def run_spike(endpoint_url: str | None) -> list[ProbeResult]:
    session = make_session()
    suffix = uuid.uuid4().hex[:8]
    sts = session.client("sts", endpoint_url=endpoint_url)
    account_id = sts.get_caller_identity()["Account"]
    return [
        *_probe_s3(session, endpoint_url, account_id, suffix),
        *_probe_iam(session, endpoint_url, suffix),
        *_probe_ec2_and_ebs(session, endpoint_url, suffix),
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description="CloudSentinel M1 capability spike")
    parser.add_argument(
        "--moto",
        action="store_true",
        help="Run against an in-process moto mock_aws() fallback instead of LocalStack.",
    )
    args = parser.parse_args()

    if args.moto:
        from moto import mock_aws

        print("Running capability spike against Moto (mock_aws fallback)...")
        with mock_aws():
            results = run_spike(None)
    else:
        endpoint_url = os.environ.get("AWS_ENDPOINT_URL", "http://127.0.0.1:4566")
        print(f"Running LocalStack capability spike against {endpoint_url}...")
        results = run_spike(endpoint_url)

    failures = 0
    for item in results:
        status = "PASS" if item.supported else "FAIL"
        if not item.supported:
            failures += 1
        print(f"[{status}] {item.area:<12} | {item.capability:<48} | {item.detail}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
