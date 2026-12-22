"""Confidence-weighted risk intelligence and posture scoring engine (v1)."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Sequence
from importlib import resources as pkg_resources
from pathlib import Path
from typing import Any

import yaml

from cloudsentinel.core.exceptions import ConfigurationError
from cloudsentinel.core.models import (
    EvaluationIssue,
    ExploitabilityLevel,
    ExposureLevel,
    Finding,
    FindingStatus,
    MarginalFix,
    PostureScore,
    Resource,
    RiskBreakdown,
)

_ACTIVE_STATUSES = frozenset({FindingStatus.OPEN, FindingStatus.REGRESSED})


def load_weights(weights_path: Path | None = None) -> dict[str, Any]:
    """Load scoring weights from YAML config (defaults to bundled weights.yaml)."""
    if weights_path is not None:
        raw = weights_path.read_text(encoding="utf-8")
    else:
        raw = (
            pkg_resources.files("cloudsentinel.scoring")
            .joinpath("weights.yaml")
            .read_text(encoding="utf-8")
        )
    loaded = yaml.safe_load(raw)
    if not isinstance(loaded, dict):
        raise ConfigurationError("Scoring weights YAML must decode to a mapping")
    return loaded


def _score_to_grade(score: float) -> str:
    if score >= 90.0:
        return "A"
    if score >= 80.0:
        return "B"
    if score >= 70.0:
        return "C"
    if score >= 60.0:
        return "D"
    return "F"


def _infer_exploitability(finding: Finding, resource: Resource) -> ExploitabilityLevel:
    if resource.context.exposure == ExposureLevel.PUBLIC_INTERNET:
        if finding.check_id in {"CS-AWS-S3-001", "CS-AWS-IAM-001", "CS-AWS-EC2-001"}:
            return ExploitabilityLevel.TRIVIAL
        return ExploitabilityLevel.MODERATE
    if resource.context.exposure == ExposureLevel.ISOLATED:
        return ExploitabilityLevel.COMPLEX
    return ExploitabilityLevel.MODERATE


def count_unevaluated_resources(
    resources: Sequence[Resource] = (),
    evaluation_issues: Sequence[EvaluationIssue] = (),
) -> int:
    """Count unique resources that had partial or failed evaluation."""
    uids: set[str] = {
        issue.resource_uid for issue in evaluation_issues if issue.resource_uid is not None
    }
    for res in resources:
        attrs = res.attributes
        if (
            attrs.get("unevaluated_fields")
            or attrs.get("attachments_evaluated") is False
            or (
                res.resource_type == "aws_iam_user"
                and (attrs.get("has_console_access") is None or attrs.get("mfa_enabled") is None)
            )
        ):
            uids.add(res.uid)
    return len(uids)


class RiskEngine:
    """Implements the v1 risk and 0-100 posture scoring model in docs/SCORING.md."""

    def __init__(self, weights_path: Path | None = None) -> None:
        self.weights = load_weights(weights_path)
        self._posture = self.weights["posture"]

    def score_finding(self, finding: Finding, resource: Resource) -> RiskBreakdown:
        """Compute bounded 0-100 finding risk incorporating confidence weighting."""
        sev_mult = float(self.weights["base_severity"][finding.severity.value])
        exp_mult = float(self.weights["exposure"][resource.context.exposure.value])
        sens_mult = float(self.weights["data_sensitivity"][resource.context.data_sensitivity.value])
        priv_mult = float(self.weights["privilege"][resource.context.privilege.value])
        exploit_level = _infer_exploitability(finding, resource)
        exploit_mult = float(self.weights["exploitability"][exploit_level.value])
        conf_factor = float(self.weights["confidence"][finding.confidence.value])

        comp_step = float(self._posture["compensating_step"])
        max_comp = float(self._posture["max_compensating_reduction"])
        comp_red = min(max_comp, comp_step * len(resource.context.compensating_controls))

        raw = (
            sev_mult
            * exp_mult
            * sens_mult
            * priv_mult
            * exploit_mult
            * conf_factor
            * (1.0 - comp_red)
        )
        final_risk = round(max(0.0, min(100.0, raw)), 2)

        return RiskBreakdown(
            base_severity=sev_mult,
            exposure_multiplier=exp_mult,
            sensitivity_multiplier=sens_mult,
            privilege_multiplier=priv_mult,
            exploitability_multiplier=exploit_mult,
            confidence_factor=conf_factor,
            compensating_reduction=round(comp_red, 4),
            final_risk=final_risk,
        )

    def score_findings(
        self, findings: Sequence[Finding], resources: Sequence[Resource]
    ) -> tuple[Finding, ...]:
        """Attach RiskBreakdown to every finding using its matching Resource."""
        by_uid = {r.uid: r for r in resources}
        scored: list[Finding] = []
        for f in findings:
            res = by_uid.get(f.resource.uid)
            if res is None:
                res = Resource(
                    uid=f.resource.uid,
                    provider=f.resource.provider,
                    account_id=f.resource.account_id,
                    region=f.resource.region,
                    service=f.resource.service,
                    resource_type=f.resource.resource_type,
                    native_id=f.resource.native_id,
                    name=f.resource.name,
                )
            breakdown = self.score_finding(f, res)
            scored.append(f.model_copy(update={"risk": breakdown}))
        return tuple(scored)

    def _finding_risk(self, finding: Finding) -> float:
        return (
            finding.risk.final_risk
            if finding.risk is not None
            else float(
                self.weights["base_severity"][finding.severity.value]
                * self.weights["confidence"][finding.confidence.value]
            )
        )

    def _calc_check_penalty(self, max_r: float, tail_sum: float) -> float:
        max_penalty = float(self._posture["max_check_penalty"])
        alpha = float(self._posture["alpha"])
        beta = float(self._posture["beta"])
        tail_k = float(self._posture["tail_decay_k"])
        compressed_tail = 1.0 - math.exp(-tail_sum / tail_k) if tail_sum > 0.0 else 0.0
        return float(min(max_penalty, alpha * max_r + beta * compressed_tail))

    def _compute_domain_score(self, findings: Sequence[Finding]) -> float:
        """Compute bounded 0-100 posture score across active findings."""
        active = [f for f in findings if f.status in _ACTIVE_STATUSES]
        if not active:
            return 100.0

        by_check: dict[str, list[float]] = defaultdict(list)
        for f in active:
            by_check[f.check_id].append(self._finding_risk(f))

        scale = float(self._posture["scale_factor"])
        total_penalty = 0.0
        for risks in by_check.values():
            ordered = sorted(risks, reverse=True)
            max_r = ordered[0]
            tail_sum = sum(0.25 * r for r in ordered[1:])
            total_penalty += self._calc_check_penalty(max_r, tail_sum)

        score = 100.0 * math.exp(-total_penalty / scale)
        return round(max(0.0, min(100.0, score)), 2)

    def score_posture(
        self,
        findings: Sequence[Finding],
        evaluated_check_ids: Sequence[str] = (),
        *,
        resources: Sequence[Resource] = (),
        evaluation_issues: Sequence[EvaluationIssue] = (),
        top_k: int = 3,
    ) -> PostureScore:
        """Compute overall 0-100 posture score, subscores, unevaluated count, and top fixes."""
        del evaluated_check_ids
        active = [f for f in findings if f.status in _ACTIVE_STATUSES]
        overall = self._compute_domain_score(active)

        by_service_groups: dict[str, list[Finding]] = defaultdict(list)
        by_category_groups: dict[str, list[Finding]] = defaultdict(list)
        for res in resources:
            by_service_groups.setdefault(res.service, [])
        for f in active:
            by_service_groups[f.resource.service].append(f)
            by_category_groups[f.metadata.category].append(f)

        by_service = {
            svc: self._compute_domain_score(svc_findings)
            for svc, svc_findings in sorted(by_service_groups.items())
        }
        by_category = {
            cat: self._compute_domain_score(cat_findings)
            for cat, cat_findings in sorted(by_category_groups.items())
        }

        # O(F log F) marginal fix calculation using incremental per-check penalty deltas
        scale = float(self._posture["scale_factor"])
        risks_by_check: dict[str, list[float]] = defaultdict(list)
        for f in active:
            risks_by_check[f.check_id].append(self._finding_risk(f))

        ordered_by_check: dict[str, list[float]] = {}
        total_by_check: dict[str, float] = {}
        penalty_by_check: dict[str, float] = {}
        total_penalty = 0.0
        for cid, risks in risks_by_check.items():
            ordered = sorted(risks, reverse=True)
            ordered_by_check[cid] = ordered
            total_sum = sum(ordered)
            total_by_check[cid] = total_sum
            pen = self._calc_check_penalty(ordered[0], max(0.0, (total_sum - ordered[0]) * 0.25))
            penalty_by_check[cid] = pen
            total_penalty += pen

        marginal: list[MarginalFix] = []
        for f in active:
            cid = f.check_id
            r_val = self._finding_risk(f)
            ordered = ordered_by_check[cid]
            if len(ordered) <= 1:
                new_pen = 0.0
            elif r_val == ordered[0]:
                new_max = ordered[1]
                new_tail = max(0.0, (total_by_check[cid] - ordered[0] - new_max) * 0.25)
                new_pen = self._calc_check_penalty(new_max, new_tail)
            else:
                new_max = ordered[0]
                new_tail = max(0.0, (total_by_check[cid] - ordered[0] - r_val) * 0.25)
                new_pen = self._calc_check_penalty(new_max, new_tail)

            new_total_pen = max(0.0, total_penalty - penalty_by_check[cid] + new_pen)
            new_score = round(max(0.0, min(100.0, 100.0 * math.exp(-new_total_pen / scale))), 2)
            gain = round(max(0.0, new_score - overall), 2)
            risk_val = f.risk.final_risk if f.risk is not None else 0.0
            marginal.append(
                MarginalFix(
                    finding_id=f.finding_id,
                    check_id=cid,
                    resource_name=f.resource.name,
                    current_risk=risk_val,
                    expected_score_gain=gain,
                )
            )

        marginal.sort(key=lambda m: (-m.expected_score_gain, -m.current_risk, m.finding_id))

        uneval_count = count_unevaluated_resources(resources, evaluation_issues)
        total_res = len(resources)
        evaluated_count = max(0, total_res - uneval_count)
        if total_res > 0:
            coverage_pct = round(max(0.0, min(100.0, 100.0 * evaluated_count / total_res)), 1)
        elif evaluation_issues:
            coverage_pct = 0.0
        else:
            coverage_pct = 100.0

        return PostureScore(
            overall=overall,
            grade=_score_to_grade(overall),
            evaluated_resources=evaluated_count,
            unevaluated_resources=uneval_count,
            coverage_pct=coverage_pct,
            by_service=by_service,
            by_category=by_category,
            top_fixes=tuple(marginal[:top_k]),
        )
