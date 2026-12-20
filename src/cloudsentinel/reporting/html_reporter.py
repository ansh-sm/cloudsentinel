"""Self-contained, XSS-safe HTML reporter (zero external CDN dependencies)."""

from __future__ import annotations

from importlib import resources as pkg_resources
from typing import Any

from jinja2 import BaseLoader, Environment, StrictUndefined, TemplateNotFound

from cloudsentinel.core.models import RemediationPlan, ScanResult
from cloudsentinel.core.sanitizers import redact_sensitive_text


class _HtmlTemplateLoader(BaseLoader):
    def get_source(self, environment: Environment, template: str) -> tuple[str, str, Any]:
        del environment
        try:
            ref = pkg_resources.files("cloudsentinel.reporting.templates").joinpath(template)
            source = ref.read_text(encoding="utf-8")
        except (FileNotFoundError, OSError) as exc:
            raise TemplateNotFound(template) from exc
        return source, template, lambda: True


class HtmlReporter:
    """Renders a self-contained HTML security posture report with strict autoescaping."""

    format_name = "html"

    def __init__(self) -> None:
        self._env = Environment(
            loader=_HtmlTemplateLoader(),
            autoescape=True,
            undefined=StrictUndefined,
        )

    def render(
        self,
        result: ScanResult,
        remediations: dict[str, RemediationPlan] | None = None,
    ) -> str:
        rem_map = remediations or {}
        score = result.score
        gauge_dash = round((score.overall / 100.0) * 314.16, 2)
        gauge_color = (
            "#22c55e" if score.overall >= 80 else "#eab308" if score.overall >= 60 else "#ef4444"
        )

        finding_rows = []
        for f in result.findings:
            plan = rem_map.get(f.finding_id)
            ev_summary = "; ".join(redact_sensitive_text(e.summary) for e in f.evidence)
            finding_rows.append(
                {
                    "finding_id": f.finding_id,
                    "check_id": f.check_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "status": f.status.value,
                    "risk_display": f"{f.risk.final_risk:.2f}" if f.risk is not None else "-",
                    "resource_name": redact_sensitive_text(f.resource.name),
                    "resource_service": f.resource.service,
                    "resource_region": redact_sensitive_text(f.resource.region),
                    "evidence_summary": ev_summary,
                    "false_positive_note": (
                        redact_sensitive_text(f.false_positive_note)
                        if f.false_positive_note
                        else None
                    ),
                    "remediation_code": (
                        redact_sensitive_text(plan.code) if plan is not None else None
                    ),
                    "blast_radius": redact_sensitive_text(plan.blast_radius) if plan else "",
                }
            )

        top_fixes = [
            {
                "finding_id": fix.finding_id,
                "check_id": fix.check_id,
                "resource_name": redact_sensitive_text(fix.resource_name),
                "current_risk": fix.current_risk,
                "expected_score_gain": fix.expected_score_gain,
            }
            for fix in score.top_fixes
        ]

        issue_rows = [
            {
                "collector": issue.collector,
                "reason": issue.reason.value,
                "resource_uid": (
                    redact_sensitive_text(issue.resource_uid) if issue.resource_uid else None
                ),
                "message": redact_sensitive_text(issue.message),
            }
            for issue in result.evaluation_issues
        ]

        template = self._env.get_template("report.html.j2")
        return template.render(
            scan_id=result.scan_id,
            scanner_version=result.scanner_version,
            target_label=redact_sensitive_text(result.target_label),
            completed_at=result.completed_at.isoformat(),
            integrity_hash=result.integrity_hash,
            resources_scanned=result.resources_scanned,
            score=score,
            top_fixes=top_fixes,
            gauge_dash=gauge_dash,
            gauge_color=gauge_color,
            findings=finding_rows,
            evaluation_issues=issue_rows,
        )
