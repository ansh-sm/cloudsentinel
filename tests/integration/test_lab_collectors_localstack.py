"""Integration tests verifying AWS collectors against the live LocalStack /lab stack."""

from __future__ import annotations

import os
import urllib.error
import urllib.request

import pytest

from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import EvaluationReason
from cloudsentinel.providers.aws.collectors import (
    EBSCollector,
    EC2Collector,
    IAMCollector,
    S3Collector,
)
from cloudsentinel.providers.aws.session import AWSSessionManager, collect_concurrently

_ENDPOINT = os.environ.get("AWS_ENDPOINT_URL", "http://127.0.0.1:4566")


def _localstack_available() -> bool:
    if not _ENDPOINT.startswith(("http://", "https://")):
        return False
    try:
        with urllib.request.urlopen(f"{_ENDPOINT}/_localstack/health", timeout=2) as resp:  # noqa: S310
            return bool(resp.status == 200)
    except (urllib.error.URLError, TimeoutError):
        return False


pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not _localstack_available(), reason="LocalStack is not reachable"),
]


def test_collectors_against_live_lab_resources() -> None:
    scope = ScanScope(regions=("us-east-1",), use_localstack=True, endpoint_url=_ENDPOINT)
    sm = AWSSessionManager(scope)
    result = collect_concurrently(
        [S3Collector(sm), IAMCollector(sm), EC2Collector(sm), EBSCollector(sm)],
        scope,
    )

    by_name = {r.name: r for r in result.resources}

    # S3 vulnerable & compliant buckets
    vuln_bucket = by_name["cs-lab-vuln-public-data"]
    assert vuln_bucket.attributes["public_acl"] is True
    assert vuln_bucket.attributes["policy_analysis"]["is_public"] is True
    assert all(v is False for v in vuln_bucket.attributes["bucket_public_access_block"].values())

    comp_bucket = by_name["cs-lab-compliant-private-data"]
    assert comp_bucket.attributes["public_acl"] is False
    assert comp_bucket.attributes["policy_analysis"]["is_public"] is False
    assert all(v is True for v in comp_bucket.attributes["bucket_public_access_block"].values())

    # s3control emulator limitation recorded gracefully without crashing scan
    assert any(
        i.reason == EvaluationReason.NOT_SUPPORTED
        and "could not evaluate (emulator limitation)" in i.message
        for i in result.evaluation_issues
    )

    # IAM vulnerable & compliant users
    alice = by_name["cs-lab-alice-no-mfa"]
    assert alice.attributes["has_console_access"] is True
    assert alice.attributes["mfa_enabled"] is False

    bob = by_name["cs-lab-bob-with-mfa"]
    assert bob.attributes["has_console_access"] is True
    assert bob.attributes["mfa_enabled"] is True

    # EC2 vulnerable & compliant security groups
    assert "cs-lab-vuln-open-sg" in by_name
    assert "cs-lab-compliant-locked-sg" in by_name

    # EBS vulnerable & compliant volumes and snapshots
    vuln_vol = by_name["cs-lab-vuln-unencrypted-vol"]
    assert vuln_vol.attributes["encrypted"] is False
    comp_vol = by_name["cs-lab-compliant-encrypted-vol"]
    assert comp_vol.attributes["encrypted"] is True

    vuln_snap = by_name["cs-lab-vuln-unencrypted-snap"]
    assert vuln_snap.attributes["encrypted"] is False
    comp_snap = by_name["cs-lab-compliant-encrypted-snap"]
    assert comp_snap.attributes["encrypted"] is True
