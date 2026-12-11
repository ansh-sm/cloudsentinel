"""End-to-end AWS scan orchestrator connecting collectors, checks, and scoring."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from cloudsentinel import __version__
from cloudsentinel.checks.aws import CORE_AWS_CHECKS, SecurityGroupOpenSensitivePortsCheck
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.interfaces import CloudCollector
from cloudsentinel.core.models import ProviderType, Resource, ScanResult
from cloudsentinel.core.sanitizers import redact_account_id
from cloudsentinel.providers.aws.collectors import (
    EBSCollector,
    EC2Collector,
    IAMCollector,
    S3Collector,
)
from cloudsentinel.providers.aws.session import AWSSessionManager, collect_concurrently
from cloudsentinel.scoring import RiskEngine


def run_aws_scan(
    scope: ScanScope,
    session_manager: AWSSessionManager | None = None,
    risk_engine: RiskEngine | None = None,
) -> tuple[ScanResult, dict[str, Resource]]:
    """Run read-only collectors, evaluate core checks, and score posture."""
    started = datetime.now(UTC)
    sm = session_manager or AWSSessionManager(scope)
    engine = risk_engine or RiskEngine()

    collector_map: dict[str, CloudCollector] = {
        "s3": S3Collector(sm),
        "iam": IAMCollector(sm),
        "ec2": EC2Collector(sm),
        "ebs": EBSCollector(sm),
    }
    active_collectors = [collector_map[svc] for svc in scope.services if svc in collector_map]
    collected = collect_concurrently(active_collectors, scope)

    checks = tuple(
        SecurityGroupOpenSensitivePortsCheck(frozenset(scope.sensitive_ports))
        if isinstance(c, SecurityGroupOpenSensitivePortsCheck)
        else c
        for c in CORE_AWS_CHECKS
    )
    raw_findings = evaluate_checks(collected.resources, checks)
    scored_findings = engine.score_findings(raw_findings, collected.resources)
    posture = engine.score_posture(
        scored_findings,
        evaluated_check_ids=[c.metadata.id for c in checks],
        resources=collected.resources,
        evaluation_issues=collected.evaluation_issues,
    )

    account_label = "localstack" if scope.use_localstack else redact_account_id(sm.get_account_id())
    completed = datetime.now(UTC)
    result = ScanResult(
        scan_id=f"scan-{uuid.uuid4().hex[:12]}",
        scanner_version=__version__,
        provider=ProviderType.AWS,
        target_label=account_label,
        started_at=started,
        completed_at=completed,
        resources_scanned=len(collected.resources),
        score=posture,
        findings=scored_findings,
        evaluation_issues=collected.evaluation_issues,
    )
    hashed = result.model_copy(update={"integrity_hash": result.compute_integrity_hash()})
    resources_by_uid = {r.uid: r for r in collected.resources}
    return hashed, resources_by_uid
