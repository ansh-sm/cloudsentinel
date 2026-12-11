"""SQLite scan history, cross-scan diffing, and MTTR analytics."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from cloudsentinel.core.models import Finding, FindingStatus, ScanResult
from cloudsentinel.reporting.json_reporter import JsonReporter
from cloudsentinel.storage.baseline import load_suppression_entries
from cloudsentinel.storage.models import Base, FindingLifecycleRow, FindingOccurrenceRow, ScanRow


class ScanSummaryRecord(BaseModel):
    """Lightweight metadata row for scan history lists."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    target_label: str
    completed_at: datetime
    overall_score: float
    grade: str
    unevaluated_resources: int
    findings_count: int


class ScanDiff(BaseModel):
    """Cross-scan drift summary between a base and head scan."""

    model_config = ConfigDict(frozen=True)

    base_scan_id: str
    head_scan_id: str
    base_score: float
    head_score: float
    score_delta: float
    new_findings: tuple[Finding, ...] = ()
    fixed_findings: tuple[Finding, ...] = ()
    regressed_findings: tuple[Finding, ...] = ()
    unchanged_count: int = 0


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class SQLiteScanRepository:
    """Persists scans to SQLite and tracks lifecycle, drift, and MTTR."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._engine = create_engine(f"sqlite:///{db_path.as_posix()}", future=True)
        Base.metadata.create_all(self._engine)

    def save_scan(self, result: ScanResult) -> None:
        """Persist ScanResult (redacted) and update finding lifecycle & MTTR metrics."""
        redacted_json = JsonReporter().render(result)
        completed_utc = _ensure_utc(result.completed_at)
        active_statuses = {FindingStatus.OPEN, FindingStatus.REGRESSED}

        with Session(self._engine) as session:
            session.merge(
                ScanRow(
                    scan_id=result.scan_id,
                    scanner_version=result.scanner_version,
                    provider=result.provider.value,
                    target_label=result.target_label,
                    started_at=_ensure_utc(result.started_at),
                    completed_at=completed_utc,
                    resources_scanned=result.resources_scanned,
                    overall_score=result.score.overall,
                    grade=result.score.grade,
                    unevaluated_resources=result.score.unevaluated_resources,
                    integrity_hash=result.integrity_hash,
                    payload_json=redacted_json,
                )
            )

            seen_active_ids: set[str] = set()
            for f in result.findings:
                risk_val = f.risk.final_risk if f.risk is not None else 0.0
                session.add(
                    FindingOccurrenceRow(
                        scan_id=result.scan_id,
                        finding_id=f.finding_id,
                        check_id=f.check_id,
                        resource_uid=f.resource.uid,
                        resource_name=f.resource.name,
                        service=f.resource.service,
                        severity=f.severity.value,
                        confidence=f.confidence.value,
                        status=f.status.value,
                        risk_score=risk_val,
                        observed_at=completed_utc,
                    )
                )

                lc = session.get(FindingLifecycleRow, f.finding_id)
                if f.status in active_statuses:
                    seen_active_ids.add(f.finding_id)
                    if lc is None:
                        session.add(
                            FindingLifecycleRow(
                                finding_id=f.finding_id,
                                target_label=result.target_label,
                                check_id=f.check_id,
                                resource_uid=f.resource.uid,
                                severity=f.severity.value,
                                current_status=FindingStatus.OPEN.value,
                                first_seen_at=completed_utc,
                                last_seen_at=completed_utc,
                                active_since_at=completed_utc,
                            )
                        )
                    else:
                        if lc.current_status == FindingStatus.FIXED.value:
                            lc.current_status = FindingStatus.REGRESSED.value
                            lc.active_since_at = completed_utc
                            lc.fixed_at = None
                        else:
                            lc.current_status = FindingStatus.OPEN.value
                        lc.last_seen_at = completed_utc
                        lc.severity = f.severity.value
                elif f.status == FindingStatus.SUPPRESSED:
                    if lc is None:
                        session.add(
                            FindingLifecycleRow(
                                finding_id=f.finding_id,
                                target_label=result.target_label,
                                check_id=f.check_id,
                                resource_uid=f.resource.uid,
                                severity=f.severity.value,
                                current_status=FindingStatus.SUPPRESSED.value,
                                first_seen_at=completed_utc,
                                last_seen_at=completed_utc,
                                active_since_at=completed_utc,
                            )
                        )
                    else:
                        lc.current_status = FindingStatus.SUPPRESSED.value
                        lc.last_seen_at = completed_utc

            # Any previously OPEN/REGRESSED finding for this target absent now is FIXED
            stmt = select(FindingLifecycleRow).where(
                FindingLifecycleRow.target_label == result.target_label,
                FindingLifecycleRow.current_status.in_(
                    [FindingStatus.OPEN.value, FindingStatus.REGRESSED.value]
                ),
            )
            for row in session.scalars(stmt):
                if row.finding_id not in seen_active_ids:
                    active_since = _ensure_utc(row.active_since_at)
                    delta = max(0.0, (completed_utc - active_since).total_seconds())
                    row.total_resolved_seconds += delta
                    row.resolved_count += 1
                    row.current_status = FindingStatus.FIXED.value
                    row.fixed_at = completed_utc

            session.commit()

    def get_scan(self, scan_id: str) -> ScanResult | None:
        """Load a persisted ScanResult by scan_id."""
        with Session(self._engine) as session:
            row = session.get(ScanRow, scan_id)
            if row is None:
                return None
            return ScanResult.model_validate_json(row.payload_json)

    def get_latest(self) -> ScanResult | None:
        """Fetch the most recent persisted ScanResult, if any."""
        with Session(self._engine) as session:
            stmt = select(ScanRow).order_by(ScanRow.completed_at.desc()).limit(1)
            row = session.scalar(stmt)
            if row is None:
                return None
            return ScanResult.model_validate_json(row.payload_json)

    def list_scans(self, limit: int = 20) -> tuple[ScanSummaryRecord, ...]:
        """List recent scans ordered newest-first."""
        with Session(self._engine) as session:
            stmt = select(ScanRow).order_by(ScanRow.completed_at.desc()).limit(limit)
            rows = list(session.scalars(stmt))
            out: list[ScanSummaryRecord] = []
            for r in rows:
                parsed = ScanResult.model_validate_json(r.payload_json)
                out.append(
                    ScanSummaryRecord(
                        scan_id=r.scan_id,
                        target_label=r.target_label,
                        completed_at=_ensure_utc(r.completed_at),
                        overall_score=r.overall_score,
                        grade=r.grade,
                        unevaluated_resources=r.unevaluated_resources,
                        findings_count=len(parsed.findings),
                    )
                )
            return tuple(out)

    def diff(self, base_scan_id: str, head_scan_id: str) -> ScanDiff:
        """Compute new, fixed, and regressed findings between two persisted scans."""
        base = self.get_scan(base_scan_id)
        head = self.get_scan(head_scan_id)
        if base is None or head is None:
            raise ValueError(f"Scan not found for diff: base={base_scan_id}, head={head_scan_id}")

        active = {FindingStatus.OPEN, FindingStatus.REGRESSED}
        base_map = {f.finding_id: f for f in base.findings if f.status in active}
        head_map = {f.finding_id: f for f in head.findings if f.status in active}

        # Check scans chronologically before base to detect regressions
        prior_ever_ids: set[str] = set()
        with Session(self._engine) as session:
            prior_scans_stmt = select(ScanRow.scan_id).where(
                ScanRow.target_label == head.target_label,
                ScanRow.completed_at < _ensure_utc(base.completed_at),
            )
            prior_scan_ids = list(session.scalars(prior_scans_stmt))
            if prior_scan_ids:
                occ_stmt = select(FindingOccurrenceRow.finding_id).where(
                    FindingOccurrenceRow.scan_id.in_(prior_scan_ids)
                )
                prior_ever_ids = set(session.scalars(occ_stmt))

        new_items: list[Finding] = []
        regressed_items: list[Finding] = []
        fixed_items: list[Finding] = []
        unchanged = 0

        for fid, hf in head_map.items():
            if fid in base_map:
                unchanged += 1
            elif fid in prior_ever_ids:
                regressed_items.append(hf.model_copy(update={"status": FindingStatus.REGRESSED}))
            else:
                new_items.append(hf)

        for fid, bf in base_map.items():
            if fid not in head_map:
                fixed_items.append(bf.model_copy(update={"status": FindingStatus.FIXED}))

        return ScanDiff(
            base_scan_id=base.scan_id,
            head_scan_id=head.scan_id,
            base_score=base.score.overall,
            head_score=head.score.overall,
            score_delta=round(head.score.overall - base.score.overall, 2),
            new_findings=tuple(new_items),
            fixed_findings=tuple(fixed_items),
            regressed_findings=tuple(regressed_items),
            unchanged_count=unchanged,
        )

    def compute_mttr_hours_by_severity(self) -> dict[str, float]:
        """Compute Mean Time To Remediate (in hours) per severity across fixed findings."""
        totals: dict[str, list[float]] = {}
        with Session(self._engine) as session:
            stmt = select(FindingLifecycleRow).where(FindingLifecycleRow.resolved_count > 0)
            for row in session.scalars(stmt):
                avg_hours = (row.total_resolved_seconds / row.resolved_count) / 3600.0
                totals.setdefault(row.severity, []).append(avg_hours)

        return {
            sev: round(sum(vals) / len(vals), 3) for sev, vals in sorted(totals.items()) if vals
        }

    def load_suppressions(self, path: Path) -> dict[str, str]:
        """Load active suppressions mapping finding_id -> reason."""
        active, _ = load_suppression_entries(path)
        return {entry.finding_id: entry.reason for entry in active}
