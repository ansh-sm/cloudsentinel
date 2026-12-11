"""CloudSentinel Typer CLI (`sentinel`)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from cloudsentinel import __version__
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.exceptions import CloudSentinelError
from cloudsentinel.core.models import Resource, ScanResult
from cloudsentinel.remediation import TerraformRemediationGenerator
from cloudsentinel.reporting import (
    JsonReporter,
    render_console_report,
    render_remediation_plan,
    render_score_panel,
)
from cloudsentinel.scan_runner import run_aws_scan

app = typer.Typer(
    name="sentinel",
    help="CloudSentinel: Read-only AWS security posture scanner and Terraform fix generator.",
    no_args_is_help=True,
)


def _build_scope(
    *,
    aws: bool,
    endpoint_url: str,
    regions: list[str] | None,
) -> ScanScope:
    return ScanScope(
        regions=tuple(regions) if regions else ("us-east-1",),
        use_localstack=not aws,
        endpoint_url=None if aws else endpoint_url,
    )


@app.command()
def version() -> None:
    """Show CloudSentinel version."""
    typer.echo(f"CloudSentinel v{__version__}")


@app.command()
def scan(
    aws: Annotated[
        bool,
        typer.Option("--aws", help="Explicitly target a real AWS account instead of LocalStack."),
    ] = False,
    localstack: Annotated[
        bool,
        typer.Option("--localstack/--no-localstack", help="Target LocalStack (default)."),
    ] = True,
    endpoint_url: Annotated[
        str,
        typer.Option("--endpoint-url", help="LocalStack gateway URL."),
    ] = "http://127.0.0.1:4566",
    region: Annotated[
        list[str] | None,
        typer.Option("--region", help="AWS region(s) to scan (repeatable)."),
    ] = None,
    output_format: Annotated[
        str,
        typer.Option("--format", help="Output format: console or json."),
    ] = "console",
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Optional path to write rendered output."),
    ] = None,
) -> None:
    """Run a read-only security posture scan."""
    use_real_aws = aws or not localstack
    scope = _build_scope(aws=use_real_aws, endpoint_url=endpoint_url, regions=region)
    console = Console()
    try:
        result, _ = run_aws_scan(scope)
    except CloudSentinelError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    if output_format == "json":
        rendered = JsonReporter().render(result)
        if out is not None:
            out.write_text(rendered, encoding="utf-8")
            console.print(f"Wrote JSON scan output to {out}")
        else:
            typer.echo(rendered)
    elif output_format == "console":
        render_console_report(console, result)
        if out is not None:
            out.write_text(JsonReporter().render(result), encoding="utf-8")
    else:
        typer.echo(f"Unsupported format '{output_format}'. Use 'console' or 'json'.", err=True)
        raise typer.Exit(code=2)


@app.command()
def score(
    from_json: Annotated[
        Path | None,
        typer.Option(
            "--from-json",
            help="Read score from an existing scan JSON file instead of running a scan.",
        ),
    ] = None,
    aws: Annotated[
        bool,
        typer.Option("--aws", help="Target real AWS instead of LocalStack."),
    ] = False,
    endpoint_url: Annotated[str, typer.Option("--endpoint-url")] = "http://127.0.0.1:4566",
    region: Annotated[list[str] | None, typer.Option("--region")] = None,
) -> None:
    """Display the 0-100 posture score, grade, and top-3 marginal fixes."""
    console = Console()
    if from_json is not None:
        result = ScanResult.model_validate_json(from_json.read_text(encoding="utf-8"))
    else:
        scope = _build_scope(aws=aws, endpoint_url=endpoint_url, regions=region)
        try:
            result, _ = run_aws_scan(scope)
        except CloudSentinelError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2) from exc

    render_score_panel(console, result)
    for idx, fix_item in enumerate(result.score.top_fixes, start=1):
        console.print(
            f"  {idx}. {fix_item.finding_id} ({fix_item.check_id} on {fix_item.resource_name}) "
            f"-> +{fix_item.expected_score_gain:.2f} pts"
        )


@app.command()
def fix(
    finding_id: Annotated[
        str | None,
        typer.Option("--finding", help="Finding ID to generate a Terraform >=1.5 fix for."),
    ] = None,
    all_findings: Annotated[
        bool,
        typer.Option("--all", help="Generate Terraform fixes for all findings in the scan."),
    ] = False,
    aws: Annotated[
        bool,
        typer.Option("--aws", help="Target real AWS instead of LocalStack."),
    ] = False,
    endpoint_url: Annotated[str, typer.Option("--endpoint-url")] = "http://127.0.0.1:4566",
    region: Annotated[list[str] | None, typer.Option("--region")] = None,
    out_dir: Annotated[
        Path | None,
        typer.Option("--out-dir", help="Optional directory to write generated .tf files."),
    ] = None,
) -> None:
    """Generate dry-run Terraform (>=1.5) remediation code for detected findings."""
    if not finding_id and not all_findings:
        typer.echo("Provide either --finding <id> or --all.", err=True)
        raise typer.Exit(code=2)

    scope = _build_scope(aws=aws, endpoint_url=endpoint_url, regions=region)
    console = Console()
    try:
        result, resources_by_uid = run_aws_scan(scope)
    except CloudSentinelError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    targets = (
        list(result.findings)
        if all_findings
        else [f for f in result.findings if f.finding_id == finding_id]
    )
    if not targets:
        typer.echo(f"Finding '{finding_id}' not found in scan.", err=True)
        raise typer.Exit(code=1)

    generator = TerraformRemediationGenerator()
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)

    for f in targets:
        resource: Resource | None = resources_by_uid.get(f.resource.uid)
        if resource is None:
            continue
        plan = generator.generate(f, resource)
        render_remediation_plan(console, plan)
        if out_dir is not None:
            target_file = out_dir / f"{f.finding_id}.tf"
            target_file.write_text(plan.code, encoding="utf-8")
            console.print(f"Wrote {target_file}")
