"""Hypothesis property-based tests verifying scoring invariants in docs/SCORING.md."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    ExposureContext,
    ExposureLevel,
    Finding,
    PrivilegeLevel,
    ProviderType,
    Resource,
    SensitivityLevel,
    Severity,
)
from cloudsentinel.scoring.engine import RiskEngine

pytestmark = pytest.mark.property

_ENGINE = RiskEngine()


@st.composite
def _finding_and_resource(draw: st.DrawFn) -> tuple[Finding, Resource]:
    idx = draw(st.integers(min_value=1, max_value=999999))
    service = draw(st.sampled_from(["s3", "iam", "ec2", "ebs"]))
    check_id = f"CS-AWS-{service.upper()}-00{draw(st.integers(min_value=1, max_value=3))}"
    severity = draw(st.sampled_from(list(Severity)))
    confidence = draw(st.sampled_from(list(Confidence)))
    exposure = draw(st.sampled_from(list(ExposureLevel)))
    sensitivity = draw(st.sampled_from(list(SensitivityLevel)))
    privilege = draw(st.sampled_from(list(PrivilegeLevel)))
    controls_count = draw(st.integers(min_value=0, max_value=5))

    res = Resource(
        uid=f"aws:123456789012:us-east-1:{service}:res-{idx}",
        provider=ProviderType.AWS,
        account_id="123456789012",
        region="us-east-1",
        service=service,
        resource_type=f"aws_{service}_item",
        native_id=f"res-{idx}",
        name=f"res-{idx}",
        context=ExposureContext(
            exposure=exposure,
            data_sensitivity=sensitivity,
            privilege=privilege,
            compensating_controls=tuple(f"ctrl-{c}" for c in range(controls_count)),
        ),
    )
    meta = CheckMetadata(
        id=check_id,
        title=f"Title {check_id}",
        provider=ProviderType.AWS,
        service=service,
        category=f"cat_{service}",
        default_severity=severity,
        rationale="Property test check.",
    )
    finding = Finding(
        finding_id=Finding.compute_id(check_id, res.uid),
        check_id=check_id,
        title=meta.title,
        resource=res.to_ref(),
        severity=severity,
        confidence=confidence,
        metadata=meta,
    )
    return finding, res


@given(pairs=st.lists(_finding_and_resource(), min_size=0, max_size=25))
def test_score_boundedness_and_determinism(pairs: list[tuple[Finding, Resource]]) -> None:
    findings = [p[0] for p in pairs]
    resources = [p[1] for p in pairs]
    scored = _ENGINE.score_findings(findings, resources)
    for f in scored:
        assert f.risk is not None
        assert 0.0 <= f.risk.final_risk <= 100.0

    p1 = _ENGINE.score_posture(scored, resources=resources)
    p2 = _ENGINE.score_posture(list(reversed(scored)), resources=list(reversed(resources)))
    assert 0.0 <= p1.overall <= 100.0
    assert p1.overall == p2.overall
    assert p1.top_fixes == p2.top_fixes


@given(pairs=st.lists(_finding_and_resource(), min_size=1, max_size=20))
def test_fixing_a_finding_never_lowers_score(pairs: list[tuple[Finding, Resource]]) -> None:
    findings = [p[0] for p in pairs]
    resources = [p[1] for p in pairs]
    scored = _ENGINE.score_findings(findings, resources)
    before = _ENGINE.score_posture(scored, resources=resources)
    after = _ENGINE.score_posture(scored[1:], resources=resources)
    assert after.overall >= before.overall


@given(pairs=st.lists(_finding_and_resource(), min_size=1, max_size=15))
def test_lowering_confidence_never_increases_risk_or_lowers_score(
    pairs: list[tuple[Finding, Resource]],
) -> None:
    findings = [p[0].model_copy(update={"confidence": Confidence.HIGH}) for p in pairs]
    resources = [p[1] for p in pairs]
    scored_high = _ENGINE.score_findings(findings, resources)
    p_high = _ENGINE.score_posture(scored_high, resources=resources)

    lowered = [
        scored_high[0].model_copy(update={"confidence": Confidence.LOW}),
        *scored_high[1:],
    ]
    scored_low = _ENGINE.score_findings(lowered, resources)
    p_low = _ENGINE.score_posture(scored_low, resources=resources)

    assert scored_low[0].risk is not None and scored_high[0].risk is not None
    assert scored_low[0].risk.final_risk <= scored_high[0].risk.final_risk
    assert p_low.overall >= p_high.overall


@given(
    pairs=st.lists(_finding_and_resource(), min_size=1, max_size=15),
    extra_compliant=st.integers(min_value=1, max_value=50),
)
def test_adding_compliant_resources_does_not_inflate_score(
    pairs: list[tuple[Finding, Resource]], extra_compliant: int
) -> None:
    findings = [p[0] for p in pairs]
    resources = [p[1] for p in pairs]
    scored = _ENGINE.score_findings(findings, resources)
    before = _ENGINE.score_posture(scored, resources=resources)

    padding = [
        Resource(
            uid=f"aws:123456789012:us-east-1:s3:clean-{i}",
            provider=ProviderType.AWS,
            account_id="123456789012",
            region="us-east-1",
            service="s3",
            resource_type="aws_s3_bucket",
            native_id=f"clean-{i}",
            name=f"clean-{i}",
        )
        for i in range(extra_compliant)
    ]
    after = _ENGINE.score_posture(scored, resources=[*resources, *padding])
    assert after.overall == before.overall
