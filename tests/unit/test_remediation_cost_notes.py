"""Tests enforcing cost notes on remediation templates that create billable resources."""

from __future__ import annotations

import re
from importlib import resources as pkg_resources

from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    Evidence,
    ExposureContext,
    ExposureLevel,
    Finding,
    ProviderType,
    Resource,
    Severity,
)
from cloudsentinel.remediation.engine import (
    BILLABLE_RESOURCE_COST_NOTES,
    TerraformRemediationGenerator,
)

_RESOURCE_DECL_RE = re.compile(r'^\s*resource\s+"([^"]+)"\s+"[^"]+"', re.MULTILINE)

BILLABLE_RESOURCE_TYPES: frozenset[str] = frozenset(BILLABLE_RESOURCE_COST_NOTES.keys())


def test_every_billable_terraform_template_declares_cost_note() -> None:
    tmpl_dir = pkg_resources.files("cloudsentinel.remediation.templates.terraform")
    checked = 0
    missing: list[str] = []

    for entry in sorted(tmpl_dir.iterdir(), key=lambda p: p.name):
        if not entry.name.endswith(".tf.j2"):
            continue
        checked += 1
        text = entry.read_text(encoding="utf-8")
        resource_types = set(_RESOURCE_DECL_RE.findall(text))
        billable_found = sorted(resource_types & BILLABLE_RESOURCE_TYPES)
        if billable_found and "# Cost Note:" not in text:
            missing.append(f"{entry.name} (billable: {', '.join(billable_found)})")

    assert checked >= 45
    assert not missing, f"Billable remediation templates missing '# Cost Note:': {missing}"


def test_generated_remediation_plans_populate_cost_note_for_billable_resources() -> None:
    gen = TerraformRemediationGenerator()
    samples = [
        ("CS-AWS-WAF-001", "wafv2", "aws_wafv2_web_acl", "orders-waf", True),
        ("CS-AWS-EC2-003", "ec2", "aws_vpc", "vpc-1234", True),
        ("CS-AWS-KMS-001", "kms", "aws_kms_key", "key-1234", True),
        ("CS-AWS-CLOUDTRAIL-001", "cloudtrail", "aws_cloudtrail", "org-trail", True),
        ("CS-AWS-GUARDDUTY-001", "guardduty", "aws_guardduty_detector", "det-1", True),
        ("CS-AWS-CONFIG-001", "config", "aws_config_configuration_recorder", "default", True),
        ("CS-AWS-S3-001", "s3", "aws_s3_bucket", "my-public-bucket", False),
    ]
    for check_id, service, rtype, nid, expects_cost in samples:
        res = Resource(
            uid=Resource.make_uid(
                provider=ProviderType.AWS,
                account_id="123456789012",
                region="us-east-1",
                service=service,
                native_id=nid,
            ),
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service=service,
            resource_type=rtype,
            native_id=nid,
            name=nid,
            attributes={"bucket_name": nid, "vpc_id": nid, "key_id": nid},
            context=ExposureContext(exposure=ExposureLevel.PUBLIC_INTERNET),
        )
        meta = CheckMetadata(
            id=check_id,
            title=check_id,
            provider=ProviderType.AWS,
            service=service,
            category="security",
            default_severity=Severity.HIGH,
            rationale="Synthetic test finding",
        )
        finding = Finding(
            finding_id=f"csf-{check_id.lower()}",
            check_id=check_id,
            title=check_id,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            resource=res,
            rationale="Synthetic test finding",
            metadata=meta,
            evidence=(
                Evidence(
                    source_api="test:Synthetic", summary="Synthetic test finding", raw_facts={}
                ),
            ),
        )
        plan = gen.generate(finding, res)
        assert plan.blast_radius.strip()
        assert plan.rollback_hint.strip()
        if expects_cost:
            assert plan.cost_note is not None and plan.cost_note.strip()
            assert "# Cost Note:" in plan.code
        else:
            assert plan.cost_note is None
