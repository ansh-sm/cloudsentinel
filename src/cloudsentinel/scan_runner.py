"""End-to-end AWS scan orchestrator connecting collectors, checks, suppressions, and scoring."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from cloudsentinel import __version__
from cloudsentinel.checks.aws import load_all_aws_checks
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import ProviderType, Resource, ScanResult
from cloudsentinel.core.sanitizers import redact_account_id
from cloudsentinel.providers.aws.collectors import (
    CloudTrailCollector,
    EBSCollector,
    EC2Collector,
    IAMCollector,
    KMSCollector,
    S3Collector,
)
from cloudsentinel.providers.aws.session import AWSSessionManager, collect_concurrently
from cloudsentinel.scoring import RiskEngine
from cloudsentinel.storage.baseline import apply_suppressions, load_suppression_entries


def run_aws_scan(
    scope: ScanScope,
    session_manager: AWSSessionManager | None = None,
    risk_engine: RiskEngine | None = None,
    *,
    suppressions_path: Path | None = None,
    checks_override: Sequence[object] | None = None,
) -> tuple[ScanResult, dict[str, Resource]]:
    """Run read-only collectors, evaluate checks, apply baselines, and score posture."""
    started = datetime.now(UTC)
    sm = session_manager or AWSSessionManager(scope)
    engine = risk_engine or RiskEngine()

    collector_map: dict[str, object] = {
        "s3": S3Collector(sm),
        "iam": IAMCollector(sm),
        "ec2": EC2Collector(sm),
        "ebs": EBSCollector(sm),
        "kms": KMSCollector(sm),
        "cloudtrail": CloudTrailCollector(sm),
    }
    from cloudsentinel.core.interfaces import CloudCollector

    active_collectors: list[CloudCollector] = [
        collector_map[svc]  # type: ignore[misc]
        for svc in scope.services
        if svc in collector_map
    ]
    collected = collect_concurrently(active_collectors, scope)

    checks = (
        tuple(checks_override)
        if checks_override is not None
        else load_all_aws_checks(
            sensitive_ports=frozenset(scope.sensitive_ports),
            max_key_age_days=scope.max_key_age_days,
            custom_rules_dirs=scope.custom_rules_dirs,
        )
    )
    raw_findings = evaluate_checks(collected.resources, checks)
    if suppressions_path is not None:
        active_suppressions, _ = load_suppression_entries(suppressions_path)
        raw_findings = apply_suppressions(raw_findings, active_suppressions)

    scored_findings = engine.score_findings(raw_findings, collected.resources)
    posture = engine.score_posture(
        scored_findings,
        evaluated_check_ids=[c.metadata.id for c in checks],  # type: ignore[attr-defined]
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
