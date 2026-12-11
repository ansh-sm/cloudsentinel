"""Unit tests for the 4 core M1 AWS security checks (vulnerable, compliant, false positives)."""

from __future__ import annotations

from cloudsentinel.checks.aws import (
    CORE_AWS_CHECKS,
    EBSEncryptionCheck,
    IAMConsoleUserMFACheck,
    S3PublicAccessCheck,
    SecurityGroupOpenSensitivePortsCheck,
)
from cloudsentinel.checks.registry import CheckRegistry, InMemoryEvaluationContext, evaluate_checks
from cloudsentinel.core.models import (
    Confidence,
    ExposureContext,
    ExposureLevel,
    ProviderType,
    Resource,
    Severity,
)


def _make_resource(
    *,
    service: str,
    resource_type: str,
    native_id: str,
    name: str | None = None,
    region: str = "us-east-1",
    tags: dict[str, str] | None = None,
    attributes: dict[str, object] | None = None,
    context: ExposureContext | None = None,
) -> Resource:
    return Resource(
        uid=Resource.make_uid(
            provider=ProviderType.AWS,
            account_id="123456789012",
            region=region,
            service=service,
            native_id=native_id,
        ),
        provider=ProviderType.AWS,
        account_id="123456789012",
        region=region,
        service=service,
        resource_type=resource_type,
        native_id=native_id,
        name=name or native_id,
        tags=tags or {},
        attributes=attributes or {},
        context=context or ExposureContext(),
    )


def test_registry_and_s3_public_access_check() -> None:
    reg = CheckRegistry(CORE_AWS_CHECKS)
    assert len(reg.all_checks()) == 4
    check = S3PublicAccessCheck()
    ctx = InMemoryEvaluationContext(())

    vuln = _make_resource(
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="vuln-b",
        attributes={
            "public_acl": True,
            "policy_evaluated": True,
            "policy_analysis": {"is_public": True, "confidence": "HIGH", "reason": "Star Allow"},
            "bucket_pab_evaluated": True,
            "bucket_public_access_block": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
            "account_public_access_block": None,
            "website_enabled": False,
        },
    )
    f_vuln = check.evaluate(vuln, ctx)
    assert f_vuln is not None
    assert f_vuln.severity == Severity.CRITICAL
    assert f_vuln.confidence == Confidence.HIGH

    # False-positive / reduced-confidence: static website bucket
    website = vuln.model_copy(update={"attributes": {**vuln.attributes, "website_enabled": True}})
    f_site = check.evaluate(website, ctx)
    assert f_site is not None
    assert f_site.confidence == Confidence.MEDIUM
    assert f_site.false_positive_note is not None

    # False-positive / reduced-confidence: weak condition policy only
    weak_cond = _make_resource(
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="weak-b",
        attributes={
            "public_acl": False,
            "policy_evaluated": True,
            "policy_analysis": {
                "is_public": True,
                "confidence": "MEDIUM",
                "reason": "Weak Condition",
                "uncertain_conditions": ["StringLike:aws:Referer"],
            },
            "bucket_pab_evaluated": True,
            "bucket_public_access_block": None,
            "account_public_access_block": None,
            "website_enabled": False,
        },
    )
    f_weak = check.evaluate(weak_cond, ctx)
    assert f_weak is not None
    assert f_weak.confidence == Confidence.MEDIUM

    # Compliant via account-level Public Access Block override
    blocked_by_account = vuln.model_copy(
        update={
            "attributes": {
                **vuln.attributes,
                "account_public_access_block": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            }
        }
    )
    assert check.evaluate(blocked_by_account, ctx) is None

    # Denied resource must not crash or trigger false finding
    denied = _make_resource(
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="denied-b",
        attributes={"public_acl": None, "policy_evaluated": False},
    )
    assert check.evaluate(denied, ctx) is None


def test_iam_console_mfa_check() -> None:
    check = IAMConsoleUserMFACheck()
    ctx = InMemoryEvaluationContext(())

    vuln = _make_resource(
        service="iam",
        resource_type="aws_iam_user",
        native_id="alice",
        region="global",
        attributes={"has_console_access": True, "mfa_enabled": False, "mfa_devices": []},
    )
    f_vuln = check.evaluate(vuln, ctx)
    assert f_vuln is not None
    assert f_vuln.severity == Severity.HIGH
    assert f_vuln.confidence == Confidence.HIGH

    # Compliant: MFA enabled, or programmatic-only
    with_mfa = vuln.model_copy(update={"attributes": {**vuln.attributes, "mfa_enabled": True}})
    prog_only = vuln.model_copy(
        update={"attributes": {**vuln.attributes, "has_console_access": False}}
    )
    assert check.evaluate(with_mfa, ctx) is None
    assert check.evaluate(prog_only, ctx) is None

    # False-positive / reduced confidence: break-glass emergency account
    break_glass = vuln.model_copy(update={"tags": {"BreakGlass": "true"}})
    f_bg = check.evaluate(break_glass, ctx)
    assert f_bg is not None
    assert f_bg.confidence == Confidence.LOW
    assert f_bg.severity == Severity.MEDIUM


def test_sg_open_sensitive_ports_check() -> None:
    check = SecurityGroupOpenSensitivePortsCheck()
    ctx = InMemoryEvaluationContext(())

    # Vulnerable: public IP + all-ports (-1)
    vuln_all = _make_resource(
        service="ec2",
        resource_type="aws_security_group",
        native_id="sg-all",
        attributes={
            "ip_permissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
            "attached_resources": ["i-123"],
            "attached_public_ips": ["1.2.3.4"],
        },
        context=ExposureContext(exposure=ExposureLevel.PUBLIC_INTERNET, internet_reachable=True),
    )
    f_all = check.evaluate(vuln_all, ctx)
    assert f_all is not None
    assert f_all.severity == Severity.CRITICAL
    assert f_all.confidence == Confidence.HIGH

    # Vulnerable: port range covering 22 over IPv6 ::/0, unattached -> LOW confidence
    unattached = _make_resource(
        service="ec2",
        resource_type="aws_security_group",
        native_id="sg-unattached",
        attributes={
            "ip_permissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 20,
                    "ToPort": 25,
                    "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                }
            ],
            "attached_resources": [],
            "attached_public_ips": [],
        },
    )
    f_unatt = check.evaluate(unattached, ctx)
    assert f_unatt is not None
    assert f_unatt.confidence == Confidence.LOW

    # Bastion host on 22 only -> reduced MEDIUM confidence
    bastion = _make_resource(
        service="ec2",
        resource_type="aws_security_group",
        native_id="sg-bastion",
        name="prod-bastion-sg",
        attributes={
            "ip_permissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
            "attached_resources": ["i-bastion"],
            "attached_public_ips": ["5.6.7.8"],
        },
    )
    f_bastion = check.evaluate(bastion, ctx)
    assert f_bastion is not None
    assert f_bastion.confidence == Confidence.MEDIUM

    # Compliant: 80 and 443 open to 0.0.0.0/0 + internal 22 -> MUST NOT flag
    web_sg = _make_resource(
        service="ec2",
        resource_type="aws_security_group",
        native_id="sg-web",
        attributes={
            "ip_permissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 80,
                    "ToPort": 80,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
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
            ]
        },
    )
    assert check.evaluate(web_sg, ctx) is None


def test_ebs_encryption_check() -> None:
    check = EBSEncryptionCheck()
    ctx = InMemoryEvaluationContext(())

    attached_vol = _make_resource(
        service="ebs",
        resource_type="aws_ebs_volume",
        native_id="vol-1",
        attributes={"encrypted": False, "attachments": ["i-1"], "ebs_encryption_by_default": False},
    )
    f_att = check.evaluate(attached_vol, ctx)
    assert f_att is not None
    assert f_att.severity == Severity.HIGH
    assert f_att.confidence == Confidence.HIGH

    unattached_vol = attached_vol.model_copy(
        update={"attributes": {**attached_vol.attributes, "attachments": []}}
    )
    f_unatt = check.evaluate(unattached_vol, ctx)
    assert f_unatt is not None
    assert f_unatt.confidence == Confidence.MEDIUM

    public_snap = _make_resource(
        service="ebs",
        resource_type="aws_ebs_snapshot",
        native_id="snap-pub",
        tags={"Public": "true"},
        attributes={"encrypted": False, "description": "Public AMI snapshot"},
    )
    f_snap = check.evaluate(public_snap, ctx)
    assert f_snap is not None
    assert f_snap.confidence == Confidence.LOW

    enc_vol = attached_vol.model_copy(
        update={"attributes": {**attached_vol.attributes, "encrypted": True}}
    )
    assert check.evaluate(enc_vol, ctx) is None
    assert evaluate_checks((enc_vol,), CORE_AWS_CHECKS) == ()


def test_checks_edge_cases_hostile_metadata_and_missing_fields() -> None:
    """Verify empty/missing attributes, protocol variants, incomplete attachments, hostile tags."""
    ctx = InMemoryEvaluationContext(())

    # Empty attributes never crash any check
    for check in CORE_AWS_CHECKS:
        empty_s3 = _make_resource(
            service="s3", resource_type="aws_s3_bucket", native_id="empty", attributes={}
        )
        empty_iam = _make_resource(
            service="iam", resource_type="aws_iam_user", native_id="empty", attributes={}
        )
        empty_sg = _make_resource(
            service="ec2", resource_type="aws_security_group", native_id="empty", attributes={}
        )
        empty_ebs = _make_resource(
            service="ebs", resource_type="aws_ebs_volume", native_id="empty", attributes={}
        )
        for res in (empty_s3, empty_iam, empty_sg, empty_ebs):
            check.evaluate(res, ctx)

    # SG with protocol="all", missing attachment lookup -> MEDIUM (not silently LOW), hostile tags
    sg_check = SecurityGroupOpenSensitivePortsCheck()
    hostile_sg = _make_resource(
        service="ec2",
        resource_type="aws_security_group",
        native_id="sg-hostile",
        name='evil"\nprovisioner "local-exec" {}',
        tags={"Name": "<script>alert(1)</script> ${aws_caller_identity.current.account_id}"},
        attributes={
            "ip_permissions": [{"IpProtocol": "all", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
            "attached_resources": [],
            "attached_public_ips": [],
            "attachments_evaluated": False,
        },
    )
    f_sg = sg_check.evaluate(hostile_sg, ctx)
    assert f_sg is not None
    assert f_sg.confidence == Confidence.MEDIUM
    assert f_sg.false_positive_note is not None
    assert "incomplete" in f_sg.false_positive_note
