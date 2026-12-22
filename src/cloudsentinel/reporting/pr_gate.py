"""Shift-left PR diffing, configurable risk-budget gate, and Markdown PR comment renderer."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from cloudsentinel.core.models import (
    Finding,
    FindingStatus,
    ProviderType,
    RemediationFormat,
    RemediationPlan,
    Resource,
    ScanResult,
    Severity,
)
from cloudsentinel.core.sanitizers import redact_sensitive_text
from cloudsentinel.reporting.markdown_reporter import _md_cell, _safe_fence

_ACTIVE_STATUSES = frozenset({FindingStatus.OPEN, FindingStatus.REGRESSED})
_MAX_COMMENT_CHARS = 60000


class RiskBudget(BaseModel):
    """Configurable regression and finding-count gates for PR workflows."""

    model_config = ConfigDict(frozen=True)

    max_score_drop: float = Field(default=0.0, ge=0.0)
    max_new_critical: int = Field(default=0, ge=0)
    max_new_high: int | None = Field(default=None, ge=0)
    min_score: float | None = Field(default=None, ge=0.0, le=100.0)
    fail_on_regression: bool = True


class PrGateEvaluation(BaseModel):
    """Structured result comparing a PR head scan against an optional base scan."""

    model_config = ConfigDict(frozen=True)

    base_score: float | None = None
    head_score: float
    head_grade: str
    score_delta: float | None = None
    head_coverage_pct: float
    evaluated_resources: int
    unevaluated_resources: int
    new_findings: tuple[Finding, ...] = ()
    fixed_findings: tuple[Finding, ...] = ()
    unchanged_count: int = 0
    remediations: dict[str, RemediationPlan] = Field(default_factory=dict)
    passed: bool
    failure_reasons: tuple[str, ...] = ()


def _synthetic_resource(finding: Finding, resources: dict[str, Resource] | None) -> Resource:
    if resources and finding.resource.uid in resources:
        return resources[finding.resource.uid]
    attrs: dict[str, object] = {}
    if finding.evidence:
        for key in ("file_path", "start_line", "end_line", "kind", "name", "namespace"):
            if key in finding.evidence[0].raw_facts:
                attrs[key] = finding.evidence[0].raw_facts[key]
    return Resource(
        uid=finding.resource.uid,
        provider=finding.resource.provider,
        account_id=finding.resource.account_id,
        region=finding.resource.region,
        service=finding.resource.service,
        resource_type=finding.resource.resource_type,
        native_id=finding.resource.native_id,
        name=finding.resource.name,
        attributes=attrs,
    )


def _generate_fix(finding: Finding, resource: Resource) -> RemediationPlan | None:
    from cloudsentinel.remediation import (
        KubernetesRemediationGenerator,
        TerraformRemediationGenerator,
    )

    if finding.resource.provider == ProviderType.KUBERNETES:
        k8s_gen = KubernetesRemediationGenerator()
        if k8s_gen.supports(finding.check_id, RemediationFormat.KUBERNETES_YAML):
            return k8s_gen.generate(finding, resource)
        return None
    tf_gen = TerraformRemediationGenerator()
    if tf_gen.supports(finding.check_id, RemediationFormat.TERRAFORM):
        return tf_gen.generate(finding, resource)
    return None


def evaluate_pr_gate(
    head: ScanResult,
    *,
    base: ScanResult | None = None,
    head_resources: dict[str, Resource] | None = None,
    budget: RiskBudget | None = None,
) -> PrGateEvaluation:
    """Compare head vs base scan, generate fixes for new findings, and check risk budget."""
    cfg = budget or RiskBudget()
    head_active = {f.finding_id: f for f in head.findings if f.status in _ACTIVE_STATUSES}
    base_active = (
        {f.finding_id: f for f in base.findings if f.status in _ACTIVE_STATUSES} if base else {}
    )

    if base is None:
        new_findings = tuple(head_active.values())
        fixed_findings: tuple[Finding, ...] = ()
        unchanged_count = 0
        base_score: float | None = None
        score_delta: float | None = None
    else:
        new_ids = set(head_active) - set(base_active)
        fixed_ids = set(base_active) - set(head_active)
        new_findings = tuple(f for fid, f in head_active.items() if fid in new_ids)
        fixed_findings = tuple(f for fid, f in base_active.items() if fid in fixed_ids)
        unchanged_count = len(set(head_active) & set(base_active))
        base_score = base.score.overall
        score_delta = round(head.score.overall - base.score.overall, 2)

    remediations: dict[str, RemediationPlan] = {}
    for f in new_findings:
        plan = _generate_fix(f, _synthetic_resource(f, head_resources))
        if plan is not None:
            remediations[f.finding_id] = plan

    reasons: list[str] = []
    if (
        cfg.fail_on_regression
        and base_score is not None
        and (base_score - head.score.overall) > cfg.max_score_drop
    ):
        drop = round(base_score - head.score.overall, 2)
        reasons.append(
            f"Posture score dropped by {drop:.2f} pts (max allowed drop: {cfg.max_score_drop:.2f})."
        )

    new_crit = sum(1 for f in new_findings if f.severity == Severity.CRITICAL)
    if new_crit > cfg.max_new_critical:
        reasons.append(
            f"Introduced {new_crit} new CRITICAL finding(s) (budget: {cfg.max_new_critical})."
        )

    new_high = sum(1 for f in new_findings if f.severity == Severity.HIGH)
    if cfg.max_new_high is not None and new_high > cfg.max_new_high:
        reasons.append(f"Introduced {new_high} new HIGH finding(s) (budget: {cfg.max_new_high}).")

    if cfg.min_score is not None and head.score.overall < cfg.min_score:
        reasons.append(
            f"Posture score {head.score.overall:.2f} is below minimum {cfg.min_score:.2f}."
        )

    return PrGateEvaluation(
        base_score=base_score,
        head_score=head.score.overall,
        head_grade=head.score.grade,
        score_delta=score_delta,
        head_coverage_pct=head.score.coverage_pct,
        evaluated_resources=head.score.evaluated_resources,
        unevaluated_resources=head.score.unevaluated_resources,
        new_findings=new_findings,
        fixed_findings=fixed_findings,
        unchanged_count=unchanged_count,
        remediations=remediations,
        passed=not reasons,
        failure_reasons=tuple(reasons),
    )


def render_pr_comment_markdown(ev: PrGateEvaluation, head: ScanResult) -> str:
    """Render an injection-safe sticky GitHub PR comment with delta, findings, and fixes."""
    verdict = "PASS" if ev.passed else "FAIL"
    if ev.score_delta is None:
        delta_text = "N/A (initial shift-left scan)"
    elif ev.score_delta >= 0:
        delta_text = f"+{ev.score_delta:.2f}"
    else:
        delta_text = f"{ev.score_delta:.2f}"

    lines = [
        "<!-- cloudsentinel-pr-comment -->",
        f"## CloudSentinel Shift-Left Security Gate: **{verdict}**",
        "",
        f"- **Target**: `{_md_cell(head.target_label)}`",
        (
            f"- **Posture Score**: **{ev.head_score:.2f}/100 (Grade {ev.head_grade})** "
            f"(Delta: **{delta_text}** | Coverage: **{ev.head_coverage_pct:.1f}%**, "
            f"{ev.evaluated_resources} evaluated / {ev.unevaluated_resources} unevaluated)"
        ),
        (
            f"- **Diff**: **{len(ev.new_findings)}** new | "
            f"**{len(ev.fixed_findings)}** fixed | **{ev.unchanged_count}** unchanged"
        ),
        "",
    ]

    if ev.failure_reasons:
        lines.append("### Gate Failure Reasons")
        for reason in ev.failure_reasons:
            lines.append(f"- {_md_cell(reason)}")
        lines.append("")

    if ev.new_findings:
        lines.extend(
            [
                "### New Findings Introduced Before Apply",
                "",
                "| Finding ID | Check | Severity | Confidence | Resource |",
                "|---|---|---|---|---|",
            ]
        )
        for f in ev.new_findings[:25]:
            lines.append(
                f"| `{_md_cell(f.finding_id)}` | `{_md_cell(f.check_id)}` | "
                f"`{f.severity.value}` | `{f.confidence.value}` | "
                f"`{_md_cell(f.resource.name)}` |"
            )
        lines.append("")

        fix_items = [f for f in ev.new_findings[:10] if f.finding_id in ev.remediations]
        if fix_items:
            lines.append("### Generated Fixes")
            for f in fix_items:
                plan = ev.remediations[f.finding_id]
                lang = "yaml" if plan.format.value == "kubernetes_yaml" else "hcl"
                redacted_code = redact_sensitive_text(plan.code)
                fence = _safe_fence(redacted_code)
                lines.extend(
                    [
                        "",
                        f"<details><summary>Fix <code>{_md_cell(f.finding_id)}</code> "
                        f"({_md_cell(f.check_id)} on {_md_cell(f.resource.name)})</summary>",
                        "",
                        f"{fence}{lang}",
                        redacted_code,
                        fence,
                        "",
                        f"**Blast radius**: {_md_cell(plan.blast_radius)}",
                        "",
                        "</details>",
                    ]
                )
            lines.append("")

    if ev.fixed_findings:
        lines.append("### Fixed Findings")
        for f in ev.fixed_findings[:15]:
            lines.append(
                f"- `{_md_cell(f.check_id)}` on `{_md_cell(f.resource.name)}` "
                f"(`{f.severity.value}`)"
            )
        lines.append("")

    if not ev.new_findings and not ev.fixed_findings:
        lines.append("_No new or resolved security findings in this change._")
        lines.append("")

    rendered = "\n".join(lines).rstrip() + "\n"
    if len(rendered) > _MAX_COMMENT_CHARS:
        rendered = rendered[: _MAX_COMMENT_CHARS - 64] + "\n\n_(Truncated for PR size limit)_\n"
    return rendered
