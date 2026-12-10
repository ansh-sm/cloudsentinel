"""Create and bind a virtual MFA device for the compliant /lab IAM user.

Terraform's `aws_iam_virtual_mfa_device` invokes `iam:ListMFADeviceTags`, which
LocalStack 3.8.1 Community does not implement (`501 InternalFailure`), and
Terraform has no declarative `EnableMFADevice` resource. This helper creates
the device (if missing) and enables it idempotently for `cs-lab-bob-with-mfa`.
"""

from __future__ import annotations

import os
import sys

import boto3
from botocore.exceptions import ClientError


def main() -> int:
    endpoint_url = os.environ.get("AWS_ENDPOINT_URL", "http://localhost.localstack.cloud:4566")
    user_name = os.environ.get("CS_LAB_COMPLIANT_USER", "cs-lab-bob-with-mfa")
    device_name = os.environ.get("CS_LAB_COMPLIANT_MFA_NAME", "cs-lab-bob-mfa")

    session = boto3.Session(
        aws_access_key_id="test",
        aws_secret_access_key="test",
        region_name="us-east-1",
    )
    iam = session.client("iam", endpoint_url=endpoint_url)

    existing = iam.list_mfa_devices(UserName=user_name).get("MFADevices", [])
    if existing:
        print(f"MFA already enabled for {user_name}: {existing[0]['SerialNumber']}")
        return 0

    devices = iam.list_virtual_mfa_devices().get("VirtualMFADevices", [])
    serial = next(
        (d["SerialNumber"] for d in devices if d["SerialNumber"].endswith(f"/{device_name}")),
        None,
    )
    if serial is None:
        created = iam.create_virtual_mfa_device(VirtualMFADeviceName=device_name)
        serial = created["VirtualMFADevice"]["SerialNumber"]

    try:
        iam.enable_mfa_device(
            UserName=user_name,
            SerialNumber=serial,
            AuthenticationCode1="123456",
            AuthenticationCode2="654321",
        )
    except ClientError as exc:
        print(f"ERROR enabling MFA for {user_name}: {exc}", file=sys.stderr)
        return 1

    print(f"Enabled MFA device {serial} for {user_name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
