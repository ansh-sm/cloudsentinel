"""Built-in AWS security checks."""

from cloudsentinel.checks.aws.ebs_encryption import EBSEncryptionCheck
from cloudsentinel.checks.aws.ec2_sg_open_ports import (
    DEFAULT_SENSITIVE_PORTS,
    SecurityGroupOpenSensitivePortsCheck,
)
from cloudsentinel.checks.aws.iam_user_mfa import IAMConsoleUserMFACheck
from cloudsentinel.checks.aws.s3_public_access import S3PublicAccessCheck

CORE_AWS_CHECKS = (
    S3PublicAccessCheck(),
    IAMConsoleUserMFACheck(),
    SecurityGroupOpenSensitivePortsCheck(),
    EBSEncryptionCheck(),
)

__all__ = [
    "CORE_AWS_CHECKS",
    "DEFAULT_SENSITIVE_PORTS",
    "EBSEncryptionCheck",
    "IAMConsoleUserMFACheck",
    "S3PublicAccessCheck",
    "SecurityGroupOpenSensitivePortsCheck",
]
