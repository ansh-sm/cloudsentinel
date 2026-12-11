"""Unit tests for the confidence-weighted v1 RiskEngine."""

from __future__ import annotations

from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    EvaluationIssue,
    EvaluationReason,
    ExposureContext,
    ExposureLevel,
    Finding,
    FindingStatus,
    PrivilegeLevel,
    ProviderType,
    Resource,
    SensitivityLevel,
    Severity,
)
from cloudsentinel.scoring.engine import RiskEngine


def _meta(check_id: str, service: str, category: str, severity: Severity) -> CheckMetadata:
    return CheckMetadata(
        id=check_id,
        title=f"Check {check_id}",
        provider=ProviderType.AWS,
        service=service,
        category=category,
        default_severity=severity,
        rationale="Test rationale.",
    )


def _res(
    uid_id: str,
    service: str,
    *,
    exposure: ExposureLevel = ExposureLevel.PUBLIC_INTERNET,
    sensitivity: SensitivityLevel = SensitivityLevel.UNKNOWN,
    privilege: PrivilegeLevel = PrivilegeLevel.READ,
    controls: tuple[str, ...] = (),
) -> Resource:
    return Resource(
        uid=Resource.make_uid(
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service=service,
            native_id=uid_id,
        ),
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service=service,
        resource_type=f"aws_{service}_item",
        native_id=uid_id,
        name=uid_id,
        context=ExposureContext(
            exposure=exposure,
            data_sensitivity=sensitivity,
            privilege=privilege,
            compensating_controls=controls,
        ),
    )


def test_confidence_weights_risk_and_top_fixes_ranking() -> None:
    engine = RiskEngine()

    r_s3 = _res("pub-s3", "s3", sensitivity=SensitivityLevel.CONFIDENTIAL)
    r_sg_high = _res("open-sg", "ec2", privilege=PrivilegeLevel.NONE)
    r_sg_low = _res("unattached-sg", "ec2", privilege=PrivilegeLevel.NONE)

    m_s3 = _meta("CS-AWS-S3-001", "s3", "data_exposure", Severity.CRITICAL)
    m_sg = _meta("CS-AWS-EC2-001", "ec2", "network_exposure", Severity.HIGH)

    f_s3 = Finding(
        finding_id=Finding.compute_id(m_s3.id, r_s3.uid),
        check_id=m_s3.id,
        title=m_s3.title,
        resource=r_s3.to_ref(),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        metadata=m_s3,
    )
    f_sg_high = Finding(
        finding_id=Finding.compute_id(m_sg.id, r_sg_high.uid),
        check_id=m_sg.id,
        title=m_sg.title,
        resource=r_sg_high.to_ref(),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        metadata=m_sg,
    )
    f_sg_low = Finding(
        finding_id=Finding.compute_id(m_sg.id, r_sg_low.uid),
        check_id=m_sg.id,
        title=m_sg.title,
        resource=r_sg_low.to_ref(),
        severity=Severity.HIGH,
        confidence=Confidence.LOW,
        metadata=m_sg,
    )

    scored = engine.score_findings((f_s3, f_sg_high, f_sg_low), (r_s3, r_sg_high, r_sg_low))
    # 40 * 1.5 * 1.15 * 1.0 * 1.25 * 1.0 = 86.25
    assert scored[0].risk is not None
    assert scored[0].risk.final_risk == 86.25
    assert scored[1].risk is not None and scored[2].risk is not None
    assert scored[1].risk.final_risk > scored[2].risk.final_risk

    posture = engine.score_posture(
        scored,
        resources=(r_s3, r_sg_high, r_sg_low),
        evaluation_issues=(
            EvaluationIssue(
                collector="aws.s3",
                resource_uid="aws:123456789012:us-east-1:s3:denied-bucket",
                reason=EvaluationReason.ACCESS_DENIED,
                message="AccessDenied",
            ),
        ),
    )
    assert 0.0 < posture.overall < 100.0
    assert posture.unevaluated_resources == 1
    assert posture.top_fixes[0].finding_id == f_s3.finding_id
    assert posture.by_service["s3"] < posture.by_service["ec2"]


def test_suppressed_and_fixed_findings_do_not_penalize_score() -> None:
    engine = RiskEngine()
    r = _res("b1", "s3")
    m = _meta("CS-AWS-S3-001", "s3", "data_exposure", Severity.CRITICAL)
    f = Finding(
        finding_id=Finding.compute_id(m.id, r.uid),
        check_id=m.id,
        title=m.title,
        resource=r.to_ref(),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        status=FindingStatus.SUPPRESSED,
        metadata=m,
    )
    scored = engine.score_findings((f,), (r,))
    posture = engine.score_posture(scored, resources=(r,))
    assert posture.overall == 100.0
    assert posture.grade == "A"
    assert posture.top_fixes == ()
