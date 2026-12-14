"""Targeted post-fix cloud verification loop proving findings actually closed."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from cloudsentinel.checks.aws import load_all_aws_checks
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.interfaces import CheckPlugin
from cloudsentinel.core.models import EvaluationIssue, Finding, Severity
from cloudsentinel.core.sanitizers import redact_sensitive_text
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.scan_runner import _collect_for_session


class VerificationStatus(StrEnum):
    """Outcome of targeted re-evaluation for a remediated finding."""

    FIXED = "FIXED"
    STILL_OPEN = "STILL_OPEN"
    COULD_NOT_VERIFY = "COULD_NOT_VERIFY"


class FindingVerificationRecord(BaseModel):
    """Per-finding post-fix verification result."""

    model_config = ConfigDict(frozen=True)

    finding_id: str
    check_id: str
    resource_uid: str
    status: VerificationStatus
    reason: str
    before_severity: Severity
    after_findings_count: int


class VerificationReport(BaseModel):
    """Summary of targeted post-fix re-scans across affected findings."""

    model_config = ConfigDict(frozen=True)

    verified_at: datetime
    services_scanned: tuple[str, ...]
    regions_scanned: tuple[str, ...]
    findings_checked: int
    fixed_count: int
    still_open_count: int
    could_not_verify_count: int
    records: tuple[FindingVerificationRecord, ...] = ()
    evaluation_issues: tuple[EvaluationIssue, ...] = ()


def verify_findings(
    findings: Sequence[Finding],
    base_scope: ScanScope,
    *,
    session_manager: AWSSessionManager | None = None,
    extra_rules_dirs: Sequence[Path] = (),
) -> VerificationReport:
    """Re-scan ONLY affected services/regions and prove target findings closed."""
    if not findings:
        return VerificationReport(
            verified_at=datetime.now(UTC),
            services_scanned=(),
            regions_scanned=(),
            findings_checked=0,
            fixed_count=0,
            still_open_count=0,
            could_not_verify_count=0,
        )

    target_services = tuple(sorted({f.resource.service for f in findings}))
    target_regions = tuple(
        sorted({f.resource.region for f in findings if f.resource.region != "global"})
    ) or tuple(base_scope.regions)
    targeted_scope = base_scope.model_copy(
        update={
            "services": target_services,
            "regions": target_regions,
        }
    )

    sm = session_manager or AWSSessionManager(targeted_scope)
    collection = _collect_for_session(sm, targeted_scope)

    target_check_ids = {f.check_id for f in findings}
    rules_dirs = tuple(extra_rules_dirs) if extra_rules_dirs else targeted_scope.custom_rules_dirs
    all_checks = load_all_aws_checks(
        sensitive_ports=frozenset(targeted_scope.sensitive_ports),
        max_key_age_days=targeted_scope.max_key_age_days,
        custom_rules_dirs=rules_dirs,
    )
    active_checks = [
        c for c in all_checks if isinstance(c, CheckPlugin) and c.metadata.id in target_check_ids
    ]

    re_findings = evaluate_checks(collection.resources, active_checks)
    all_issues = collection.evaluation_issues

    # Index open findings by (check_id, resource_uid)
    still_open_keys: set[tuple[str, str]] = {(rf.check_id, rf.resource.uid) for rf in re_findings}

    records: list[FindingVerificationRecord] = []
    for f in findings:
        # Fail-loud: if collector/check hit an error on that service or specific resource UID,
        # NEVER claim FIXED.
        svc_prefix = f"aws.{f.resource.service}"
        blocking_issue = next(
            (
                iss
                for iss in all_issues
                if iss.resource_uid == f.resource.uid
                or (iss.resource_uid is None and iss.collector == svc_prefix)
            ),
            None,
        )
        if blocking_issue is not None:
            records.append(
                FindingVerificationRecord(
                    finding_id=f.finding_id,
                    check_id=f.check_id,
                    resource_uid=redact_sensitive_text(f.resource.uid),
                    status=VerificationStatus.COULD_NOT_VERIFY,
                    reason=(
                        f"{blocking_issue.reason.value}: "
                        f"{redact_sensitive_text(blocking_issue.message)}"
                    ),
                    before_severity=f.severity,
                    after_findings_count=1
                    if (f.check_id, f.resource.uid) in still_open_keys
                    else 0,
                )
            )
        elif (f.check_id, f.resource.uid) in still_open_keys:
            records.append(
                FindingVerificationRecord(
                    finding_id=f.finding_id,
                    check_id=f.check_id,
                    resource_uid=redact_sensitive_text(f.resource.uid),
                    status=VerificationStatus.STILL_OPEN,
                    reason=f"Re-evaluation of {f.check_id} still fails on target resource.",
                    before_severity=f.severity,
                    after_findings_count=1,
                )
            )
        else:
            records.append(
                FindingVerificationRecord(
                    finding_id=f.finding_id,
                    check_id=f.check_id,
                    resource_uid=redact_sensitive_text(f.resource.uid),
                    status=VerificationStatus.FIXED,
                    reason=f"Verified closed by targeted re-scan of {', '.join(target_services)}.",
                    before_severity=f.severity,
                    after_findings_count=0,
                )
            )

    fixed_count = sum(1 for r in records if r.status == VerificationStatus.FIXED)
    open_count = sum(1 for r in records if r.status == VerificationStatus.STILL_OPEN)
    unknown_count = sum(1 for r in records if r.status == VerificationStatus.COULD_NOT_VERIFY)

    return VerificationReport(
        verified_at=datetime.now(UTC),
        services_scanned=target_services,
        regions_scanned=target_regions,
        findings_checked=len(records),
        fixed_count=fixed_count,
        still_open_count=open_count,
        could_not_verify_count=unknown_count,
        records=tuple(records),
        evaluation_issues=all_issues,
    )
