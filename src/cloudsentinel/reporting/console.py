"""Rich terminal reporter for CloudSentinel CLI."""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from cloudsentinel.core.config import ALL_AWS_SERVICES
from cloudsentinel.core.models import (
    ProviderType,
    RemediationMode,
    RemediationPlan,
    ScanResult,
)
from cloudsentinel.core.sanitizers import sanitize_terminal_text


def _safe(text: str) -> str:
    return escape(sanitize_terminal_text(text))


def render_score_panel(console: Console, result: ScanResult) -> None:
    """Print posture score, grade, unevaluated resource count, and subscores."""
    score = result.score
    color = "green" if score.overall >= 80 else "yellow" if score.overall >= 60 else "red"
    svc_summary = ", ".join(f"{k}={v:.1f}" for k, v in score.by_service.items()) or "none"
    total_services = (
        len(ALL_AWS_SERVICES)
        if result.provider == ProviderType.AWS
        else max(len(score.by_service), 1)
    )
    covered_services = len(score.by_service)
    body = (
        f"[bold {color}]Posture Score: {score.overall:.2f}/100 "
        f"(Grade {score.grade})[/bold {color}] | "
        f"Coverage: {score.coverage_pct:.1f}% "
        f"(covers {covered_services}/{total_services} services, "
        f"{score.unevaluated_resources} unevaluated)\n"
        f"Target: {_safe(result.target_label)} | Resources Scanned: {result.resources_scanned} | "
        f"Findings: {len(result.findings)} | Evaluated: {score.evaluated_resources} | "
        f"Unevaluated: {score.unevaluated_resources}\n"
        f"By Service: {_safe(svc_summary)}"
    )
    console.print(Panel(body, title="CloudSentinel Posture Summary", expand=False))


def render_console_report(
    console: Console,
    result: ScanResult,
    remediations: dict[str, RemediationPlan] | None = None,
) -> None:
    """Render full scan summary, top-3 fixes, findings, and evaluation issues."""
    del remediations
    render_score_panel(console, result)

    if result.score.top_fixes:
        top_table = Table(title="Top Fixes by Marginal Score Gain")
        top_table.add_column("Finding ID", style="cyan")
        top_table.add_column("Check")
        top_table.add_column("Resource")
        top_table.add_column("Risk", justify="right")
        top_table.add_column("+Score Gain", justify="right", style="green")
        for fix in result.score.top_fixes:
            top_table.add_row(
                _safe(fix.finding_id),
                _safe(fix.check_id),
                _safe(fix.resource_name),
                f"{fix.current_risk:.2f}",
                f"+{fix.expected_score_gain:.2f}",
            )
        console.print(top_table)

    findings_table = Table(title="Security Findings")
    findings_table.add_column("Finding ID", style="cyan")
    findings_table.add_column("Check")
    findings_table.add_column("Severity")
    findings_table.add_column("Confidence")
    findings_table.add_column("Risk", justify="right")
    findings_table.add_column("Resource")
    findings_table.add_column("Notes")

    if not result.findings:
        findings_table.add_row("-", "-", "-", "-", "-", "No findings detected", "-")
    else:
        for f in result.findings:
            risk_str = f"{f.risk.final_risk:.2f}" if f.risk is not None else "-"
            findings_table.add_row(
                _safe(f.finding_id),
                _safe(f.check_id),
                f.severity.value,
                f.confidence.value,
                risk_str,
                _safe(f.resource.name),
                _safe(f.false_positive_note or ""),
            )
    console.print(findings_table)

    if result.evaluation_issues:
        issue_table = Table(title="Evaluation Issues (Could Not Evaluate)")
        issue_table.add_column("Collector")
        issue_table.add_column("Reason")
        issue_table.add_column("Resource UID")
        issue_table.add_column("Detail")
        for issue in result.evaluation_issues:
            issue_table.add_row(
                _safe(issue.collector),
                issue.reason.value,
                _safe(issue.resource_uid or "account"),
                _safe(issue.message),
            )
        console.print(issue_table)


def render_remediation_plan(console: Console, plan: RemediationPlan) -> None:
    """Render Terraform fix code alongside preflight warnings, blast radius, and rollback."""
    loc_line = ""
    if plan.source_location is not None:
        loc_line = (
            f"\n[bold]Source Location:[/bold] {_safe(plan.source_location.file_path)}:"
            f"{plan.source_location.start_line}-{plan.source_location.end_line} "
            f"(mode={plan.mode.value})"
        )
    console.print(
        Panel(
            f"[bold]Finding:[/bold] {_safe(plan.finding_id)} ({_safe(plan.check_id)})"
            f"{loc_line}\n"
            f"[bold]Blast Radius:[/bold] {_safe(plan.blast_radius)}\n"
            f"[bold]Rollback Hint:[/bold] {_safe(plan.rollback_hint)}",
            title="Remediation Safety Brief",
            expand=False,
        )
    )
    if plan.preflight_checks:
        pf_table = Table(title="Preflight Checks")
        pf_table.add_column("Check")
        pf_table.add_column("Status")
        pf_table.add_column("Detail")
        for chk in plan.preflight_checks:
            pf_table.add_row(_safe(chk.name), chk.status.value, _safe(chk.detail))
        console.print(pf_table)

    lexer = "diff" if plan.mode == RemediationMode.IAC_PATCH else "hcl"
    console.print(Syntax(plan.code, lexer, theme="monokai", line_numbers=True))
