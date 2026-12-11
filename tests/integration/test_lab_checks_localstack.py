"""Integration tests verifying the 4 core checks against live LocalStack /lab resources."""

from __future__ import annotations

import os
import urllib.error
import urllib.request

import pytest

from cloudsentinel.checks.aws import CORE_AWS_CHECKS
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.config import ScanScope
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


def test_core_checks_detect_vulnerable_and_ignore_compliant_in_lab() -> None:
    scope = ScanScope(regions=("us-east-1",), use_localstack=True, endpoint_url=_ENDPOINT)
    sm = AWSSessionManager(scope)
    collected = collect_concurrently(
        [S3Collector(sm), IAMCollector(sm), EC2Collector(sm), EBSCollector(sm)],
        scope,
    )
    findings = evaluate_checks(collected.resources, CORE_AWS_CHECKS)
    flagged = {(f.check_id, f.resource.name) for f in findings}

    # All 5 vulnerable /lab resources MUST be flagged
    assert ("CS-AWS-S3-001", "cs-lab-vuln-public-data") in flagged
    assert ("CS-AWS-IAM-001", "cs-lab-alice-no-mfa") in flagged
    assert ("CS-AWS-EC2-001", "cs-lab-vuln-open-sg") in flagged
    assert ("CS-AWS-EBS-001", "cs-lab-vuln-unencrypted-vol") in flagged
    assert ("CS-AWS-EBS-001", "cs-lab-vuln-unencrypted-snap") in flagged

    # All 5 compliant /lab resources MUST stay quiet
    flagged_names = {f.resource.name for f in findings}
    assert "cs-lab-compliant-private-data" not in flagged_names
    assert "cs-lab-bob-with-mfa" not in flagged_names
    assert "cs-lab-compliant-locked-sg" not in flagged_names
    assert "cs-lab-compliant-encrypted-vol" not in flagged_names
    assert "cs-lab-compliant-encrypted-snap" not in flagged_names
