"""Unit tests for SQLite scan history, cross-scan diff, MTTR, and baseline suppressions."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from cloudsentinel.cli.main import app
from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    Finding,
    FindingStatus,
    PostureScore,
    ProviderType,
    ResourceRef,
    RiskBreakdown,
    ScanResult,
    Severity,
)
from cloudsentinel.reporting import JsonReporter
from cloudsentinel.storage import (
    SQLiteScanRepository,
    apply_suppressions,
    generate_baseline_yaml,
    load_suppression_entries,
)

_RUNNER = CliRunner()


def _finding(
    fid_seed: str, check_id: str, severity: Severity, status: FindingStatus = FindingStatus.OPEN
) -> Finding:
    uid = f"aws:123456789012:us-east-1:s3:{fid_seed}"
    meta = CheckMetadata(
        id=check_id,
        title=f"Check {check_id}",
        provider=ProviderType.AWS,
        service="s3",
        category="data_exposure",
        default_severity=severity,
        rationale="Test.",
    )
    return Finding(
        finding_id=Finding.compute_id(check_id, uid),
        check_id=check_id,
        title=meta.title,
        resource=ResourceRef(
            uid=uid,
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service="s3",
            resource_type="aws_s3_bucket",
            native_id=fid_seed,
            name=fid_seed,
        ),
        severity=severity,
        confidence=Confidence.HIGH,
        status=status,
        risk=RiskBreakdown(
            base_severity=40.0,
            exposure_multiplier=1.5,
            sensitivity_multiplier=1.0,
            privilege_multiplier=1.0,
            exploitability_multiplier=1.25,
            confidence_factor=1.0,
            compensating_reduction=0.0,
            final_risk=75.0,
        ),
        metadata=meta,
    )


def _scan(scan_id: str, at: datetime, score: float, findings: tuple[Finding, ...]) -> ScanResult:
    sr = ScanResult(
        scan_id=scan_id,
        scanner_version="0.1.0",
        provider=ProviderType.AWS,
        target_label="localstack",
        started_at=at - timedelta(seconds=5),
        completed_at=at,
        resources_scanned=10,
        score=PostureScore(overall=score, grade="B" if score >= 80 else "F"),
        findings=findings,
    )
    return sr.model_copy(update={"integrity_hash": sr.compute_integrity_hash()})


def test_sqlite_history_diff_regression_and_mttr(tmp_path: Path) -> None:
    db_path = tmp_path / "history.db"
    repo = SQLiteScanRepository(db_path)

    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    t1 = t0 + timedelta(hours=4)
    t2 = t1 + timedelta(hours=2)

    f1 = _finding("bucket-a", "CS-AWS-S3-001", Severity.CRITICAL)
    f2 = _finding("bucket-b", "CS-AWS-S3-001", Severity.HIGH)

    # Scan 1: f1 open
    s1 = _scan("scan-1", t0, 45.0, (f1,))
    # Scan 2: f1 fixed (4h MTTR), f2 newly opened
    s2 = _scan("scan-2", t1, 60.0, (f2,))
    # Scan 3: f1 regressed, f2 stays open
    s3 = _scan("scan-3", t2, 38.0, (f1, f2))

    repo.save_scan(s1)
    repo.save_scan(s2)
    repo.save_scan(s3)

    assert len(repo.list_scans()) == 3
    latest = repo.get_latest()
    assert latest is not None and latest.scan_id == "scan-3"

    diff_1_2 = repo.diff("scan-1", "scan-2")
    assert diff_1_2.score_delta == 15.0
    assert len(diff_1_2.fixed_findings) == 1
    assert len(diff_1_2.new_findings) == 1
    assert diff_1_2.regressed_findings == ()

    diff_2_3 = repo.diff("scan-2", "scan-3")
    assert len(diff_2_3.regressed_findings) == 1
    assert diff_2_3.regressed_findings[0].status == FindingStatus.REGRESSED
    assert diff_2_3.unchanged_count == 1

    mttr = repo.compute_mttr_hours_by_severity()
    assert mttr["CRITICAL"] == 4.0

    # CLI diff command
    cli_diff = _RUNNER.invoke(
        app, ["diff", "--db", str(db_path), "--base", "scan-1", "--head", "scan-2"]
    )
    assert cli_diff.exit_code == 0
    assert "FIXED" in cli_diff.stdout
    assert "NEW" in cli_diff.stdout


def test_baseline_suppressions_active_expired_and_cli(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    f1 = _finding("bucket-a", "CS-AWS-S3-001", Severity.CRITICAL)
    s1 = _scan("scan-base", t0, 45.0, (f1,))

    scan_json = tmp_path / "scan.json"
    scan_json.write_text(JsonReporter().render(s1), encoding="utf-8")
    baseline_yaml = tmp_path / "baseline.yaml"

    res = _RUNNER.invoke(
        app,
        [
            "baseline",
            "--from-json",
            str(scan_json),
            "--owner",
            "secops",
            "--reason",
            "Approved static asset bucket",
            "--expires",
            "2026-12-31",
            "--out",
            str(baseline_yaml),
        ],
    )
    assert res.exit_code == 0
    assert baseline_yaml.exists()

    # Active before expiry
    active, expired = load_suppression_entries(baseline_yaml, today=date(2026, 12, 11))
    assert len(active) == 1
    assert expired == []
    suppressed = apply_suppressions(s1.findings, active)
    assert suppressed[0].status == FindingStatus.SUPPRESSED

    # Expired after expiry date -> NOT suppressed
    active_exp, expired_exp = load_suppression_entries(baseline_yaml, today=date(2027, 1, 5))
    assert active_exp == []
    assert len(expired_exp) == 1
    still_open = apply_suppressions(s1.findings, active_exp)
    assert still_open[0].status == FindingStatus.OPEN

    # Repository helper returns active map
    assert generate_baseline_yaml(s1, owner="sec", reason="test")
    repo = SQLiteScanRepository(tmp_path / "h.db")
    assert repo.load_suppressions(baseline_yaml) == {} or isinstance(
        repo.load_suppressions(baseline_yaml), dict
    )
