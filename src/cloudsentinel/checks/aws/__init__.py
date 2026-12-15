"""Built-in AWS security checks (Python + declarative YAML rules)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from cloudsentinel.checks.aws.ebs_encryption import EBSEncryptionCheck
from cloudsentinel.checks.aws.ec2_public_ip import EC2PublicIpWithOpenSgCheck
from cloudsentinel.checks.aws.ec2_sg_open_ports import (
    DEFAULT_SENSITIVE_PORTS,
    SecurityGroupOpenSensitivePortsCheck,
)
from cloudsentinel.checks.aws.elb_security import (
    ELBHttpListenerCheck,
    ELBWeakTlsPolicyCheck,
)
from cloudsentinel.checks.aws.iam_access_key_age import (
    DEFAULT_MAX_KEY_AGE_DAYS,
    IAMAccessKeyAgeCheck,
)
from cloudsentinel.checks.aws.iam_privesc import IAMPrivilegeEscalationCheck
from cloudsentinel.checks.aws.iam_unused_privilege import IAMUnusedPrivilegeCheck
from cloudsentinel.checks.aws.iam_user_mfa import IAMConsoleUserMFACheck
from cloudsentinel.checks.aws.iam_wildcard_admin import IAMWildcardAdminPolicyCheck
from cloudsentinel.checks.aws.lambda_security import (
    LambdaAdminRoleCheck,
    LambdaPublicUrlCheck,
)
from cloudsentinel.checks.aws.rds_public_access import RDSPublicAccessCheck
from cloudsentinel.checks.aws.s3_public_access import S3PublicAccessCheck
from cloudsentinel.checks.aws.vpc_nacl import NetworkAclUnrestrictedIngressCheck
from cloudsentinel.checks.yaml_engine import load_builtin_yaml_rules, load_yaml_rules_from_dirs

CORE_AWS_CHECKS = (
    S3PublicAccessCheck(),
    IAMConsoleUserMFACheck(),
    SecurityGroupOpenSensitivePortsCheck(),
    EBSEncryptionCheck(),
)

EXPANDED_PYTHON_AWS_CHECKS = (
    IAMAccessKeyAgeCheck(),
    IAMWildcardAdminPolicyCheck(),
    IAMPrivilegeEscalationCheck(),
    IAMUnusedPrivilegeCheck(),
    RDSPublicAccessCheck(),
    LambdaPublicUrlCheck(),
    LambdaAdminRoleCheck(),
    ELBHttpListenerCheck(),
    ELBWeakTlsPolicyCheck(),
    NetworkAclUnrestrictedIngressCheck(),
    EC2PublicIpWithOpenSgCheck(),
)


def load_all_aws_checks(
    *,
    sensitive_ports: frozenset[int] = DEFAULT_SENSITIVE_PORTS,
    max_key_age_days: int = DEFAULT_MAX_KEY_AGE_DAYS,
    custom_rules_dirs: Sequence[Path] = (),
    include_plugins: bool = True,
) -> tuple[object, ...]:
    """Return all built-in Python + YAML checks plus custom YAML rules and entry-point plugins."""
    from cloudsentinel.core.interfaces import CheckPlugin
    from cloudsentinel.sdk import discover_entry_point_plugins

    python_checks: tuple[object, ...] = (
        S3PublicAccessCheck(),
        IAMConsoleUserMFACheck(),
        SecurityGroupOpenSensitivePortsCheck(sensitive_ports),
        EBSEncryptionCheck(),
        IAMAccessKeyAgeCheck(max_age_days=max_key_age_days),
        IAMWildcardAdminPolicyCheck(),
        IAMPrivilegeEscalationCheck(),
        IAMUnusedPrivilegeCheck(),
        RDSPublicAccessCheck(),
        LambdaPublicUrlCheck(),
        LambdaAdminRoleCheck(),
        ELBHttpListenerCheck(),
        ELBWeakTlsPolicyCheck(),
        NetworkAclUnrestrictedIngressCheck(),
        EC2PublicIpWithOpenSgCheck(),
    )
    yaml_checks = load_builtin_yaml_rules()
    custom_checks = load_yaml_rules_from_dirs(custom_rules_dirs) if custom_rules_dirs else ()
    base_checks = (*python_checks, *yaml_checks, *custom_checks)
    if not include_plugins:
        return base_checks

    reserved = frozenset(c.metadata.id for c in base_checks if isinstance(c, CheckPlugin))
    plugin_res = discover_entry_point_plugins(reserved_ids=reserved)
    return (*base_checks, *plugin_res.checks)


__all__ = [
    "CORE_AWS_CHECKS",
    "DEFAULT_MAX_KEY_AGE_DAYS",
    "DEFAULT_SENSITIVE_PORTS",
    "EXPANDED_PYTHON_AWS_CHECKS",
    "EBSEncryptionCheck",
    "EC2PublicIpWithOpenSgCheck",
    "ELBHttpListenerCheck",
    "ELBWeakTlsPolicyCheck",
    "IAMAccessKeyAgeCheck",
    "IAMConsoleUserMFACheck",
    "IAMPrivilegeEscalationCheck",
    "IAMUnusedPrivilegeCheck",
    "IAMWildcardAdminPolicyCheck",
    "LambdaAdminRoleCheck",
    "LambdaPublicUrlCheck",
    "NetworkAclUnrestrictedIngressCheck",
    "RDSPublicAccessCheck",
    "S3PublicAccessCheck",
    "SecurityGroupOpenSensitivePortsCheck",
    "load_all_aws_checks",
]
