"""Tests demonstrating vulnerable, compliant, and false-positive fixtures for a plugin check."""

from __future__ import annotations

from cloudsentinel_example_plugin import S3OwnerTagCheck

from cloudsentinel.checks.registry import InMemoryEvaluationContext
from cloudsentinel.core.models import Confidence, ProviderType, Resource


def test_owner_tag_plugin_fixtures() -> None:
    chk = S3OwnerTagCheck()
    ctx = InMemoryEvaluationContext(())

    vuln = Resource(
        uid="aws:123456789012:us-east-1:s3:unowned-bkt",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service="s3",
        resource_type="aws_s3_bucket",
        native_id="unowned-bkt",
        name="unowned-bkt",
        tags={},
    )
    compliant = vuln.model_copy(
        update={"native_id": "owned", "name": "owned", "tags": {"Owner": "secops"}}
    )
    fp = vuln.model_copy(update={"native_id": "cdk-assets", "name": "cdk-assets", "tags": {}})

    f_vuln = chk.evaluate(vuln, ctx)
    assert f_vuln is not None and f_vuln.confidence == Confidence.HIGH
    assert chk.evaluate(compliant, ctx) is None
    f_fp = chk.evaluate(fp, ctx)
    assert f_fp is not None and f_fp.confidence == Confidence.LOW
