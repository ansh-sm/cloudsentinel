"""Markdown reporter safe against table and HTML injection from untrusted metadata."""

from __future__ import annotations

import html
import re

from cloudsentinel.core.models import RemediationPlan, ScanResult
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text


def _md_cell(value: str) -> str:
    cleaned = sanitize_terminal_text(redact_sensitive_text(value))
    escaped = html.escape(cleaned, quote=False)
    return escaped.replace("|", "\\|")


def _safe_fence(code: str) -> str:
    runs = re.findall(r"`+", code)
    width = max((len(r) for r in runs), default=2) + 1
    return "`" * max(3, width)


class MarkdownReporter:
    """Renders ScanResult as a clean GitHub-flavored Markdown summary."""

    format_name = "md"

    def render(
        self,
        result: ScanResult,
        remediations: dict[str, RemediationPlan] | None = None,
    ) -> str:
        rem_map = remediations or {}
        score = result.score
        lines = [
            "# CloudSentinel Posture Report",
            "",
            f"- **Target**: `{_md_cell(result.target_label)}`",
            f"- **Posture Score**: **{score.overall:.2f}/100 (Grade {score.grade})** "
            f"(Coverage: {score.coverage_pct:.1f}%, "
            f"{score.evaluated_resources} evaluated / {score.unevaluated_resources} unevaluated)",
            f"- **Resources Scanned**: {result.resources_scanned}",
            f"- **Findings**: {len(result.findings)}",
            f"- **Unevaluated Resources**: {score.unevaluated_resources}",
            f"- **Integrity SHA-256**: `{result.integrity_hash}`",
            "",
        ]

        if score.top_fixes:
            lines.extend(
                [
                    "## Top Fixes by Marginal Score Gain",
                    "",
                    "| Finding ID | Check | Resource | Risk | Score Gain |",
                    "|---|---|---|---:|---:|",
                ]
            )
            for fix in score.top_fixes:
                lines.append(
                    f"| `{_md_cell(fix.finding_id)}` | `{_md_cell(fix.check_id)}` | "
                    f"`{_md_cell(fix.resource_name)}` | {fix.current_risk:.2f} | "
                    f"+{fix.expected_score_gain:.2f} |"
                )
            lines.append("")

        lines.extend(["## Findings", ""])
        if not result.findings:
            lines.append("No active security findings detected.")
        else:
            lines.extend(
                [
                    "| Finding ID | Check | Severity | Confidence | Risk | Resource |",
                    "|---|---|---|---|---:|---|",
                ]
            )
            for f in result.findings:
                risk = f"{f.risk.final_risk:.2f}" if f.risk is not None else "-"
                lines.append(
                    f"| `{_md_cell(f.finding_id)}` | `{_md_cell(f.check_id)}` | "
                    f"{f.severity.value} | {f.confidence.value} | {risk} | "
                    f"`{_md_cell(f.resource.name)}` |"
                )
                plan = rem_map.get(f.finding_id)
                if plan is not None:
                    fence = _safe_fence(plan.code)
                    lines.extend(
                        [
                            "",
                            f"### Remediation for `{_md_cell(f.finding_id)}`",
                            f"- **Blast Radius**: {_md_cell(plan.blast_radius)}",
                            f"- **Rollback Hint**: {_md_cell(plan.rollback_hint)}",
                            "",
                            f"{fence}hcl",
                            redact_sensitive_text(plan.code.rstrip()),
                            fence,
                            "",
                        ]
                    )

        if result.evaluation_issues:
            lines.extend(
                [
                    "",
                    "## Evaluation Issues (Could Not Evaluate)",
                    "",
                    "| Collector | Reason | Resource UID | Message |",
                    "|---|---|---|---|",
                ]
            )
            for issue in result.evaluation_issues:
                lines.append(
                    f"| `{_md_cell(issue.collector)}` | {issue.reason.value} | "
                    f"`{_md_cell(issue.resource_uid or 'account')}` | "
                    f"{_md_cell(issue.message)} |"
                )

        return "\n".join(lines).rstrip() + "\n"
