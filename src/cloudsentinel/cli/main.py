"""CloudSentinel Typer CLI (`sentinel`)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from cloudsentinel import __version__
from cloudsentinel.core.config import ALL_AWS_SERVICES, CORE_AWS_SERVICES, ScanScope
from cloudsentinel.core.exceptions import CloudSentinelError
from cloudsentinel.core.models import RemediationFormat, RemediationPlan, Resource, ScanResult
from cloudsentinel.iac import (
    HclResourceMapper,
    IaCPatchGenerator,
    RepoIaCIndex,
    TerraformRepoParser,
)
from cloudsentinel.integrations import (
    GitHubIssueClient,
    JiraIssueClient,
    SlackNotifier,
    TeamsNotifier,
    WebhookNotifier,
)
from cloudsentinel.providers.kubernetes import resolve_k8s_bearer_token
from cloudsentinel.remediation import (
    KubernetesRemediationGenerator,
    RemediationAllowList,
    RemediationAuditLogger,
    SafePatchExecutor,
    SafetyPolicyError,
    TerraformRemediationGenerator,
    VerificationStatus,
    assert_sandbox_only_aws,
    assert_sandbox_only_k8s_context,
    build_remediation_pr_draft,
    verify_aws_remediations_in_sandbox,
    verify_findings,
    verify_k8s_remediations_in_sandbox,
)
from cloudsentinel.reporting import (
    AsffReporter,
    AttackGraphReporter,
    ComplianceEvidenceReporter,
    DashboardReporter,
    HtmlReporter,
    JsonReporter,
    MarkdownReporter,
    OcsfReporter,
    PrGateEvaluation,
    RiskBudget,
    SarifReporter,
    evaluate_pr_gate,
    render_console_report,
    render_pr_comment_markdown,
    render_remediation_plan,
    render_score_panel,
)
from cloudsentinel.scan_runner import (
    run_aws_scan,
    run_azure_scan,
    run_cross_layer_scan,
    run_gcp_scan,
    run_k8s_cluster_scan,
    run_kubernetes_scan,
    run_tfplan_scan,
)
from cloudsentinel.sdk import PLUGIN_ENTRYPOINT_GROUP, discover_entry_point_plugins
from cloudsentinel.storage import SQLiteScanRepository, generate_baseline_yaml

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
    rules_dirs: list[Path] | None = None,
    account_ids: list[str] | None = None,
    discover_org_accounts: bool = False,
    role_name: str = "CloudSentinelReadOnly",
    external_id: str | None = None,
    checkpoint: Path | None = None,
    services: list[str] | None = None,
    all_services: bool = True,
) -> ScanScope:
    resolved_services = (
        tuple(services) if services else ALL_AWS_SERVICES if all_services else CORE_AWS_SERVICES
    )
    return ScanScope(
        regions=tuple(regions) if regions else ("us-east-1",),
        services=resolved_services,
        custom_rules_dirs=tuple(rules_dirs) if rules_dirs else (),
        account_ids=tuple(account_ids) if account_ids else (),
        discover_org_accounts=discover_org_accounts,
        role_name=role_name,
        external_id=external_id,
        checkpoint_path=checkpoint,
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
    db: Annotated[
        Path | None,
        typer.Option("--db", help="Optional SQLite DB path to persist scan history."),
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option("--baseline", help="Optional suppressions YAML file."),
    ] = None,
    rules_dir: Annotated[
        list[Path] | None,
        typer.Option(
            "--rules-dir", help="Optional custom YAML policy-as-code directory (repeatable)."
        ),
    ] = None,
    account_id: Annotated[
        list[str] | None,
        typer.Option("--account-id", help="12-digit AWS account ID to assume into (repeatable)."),
    ] = None,
    org_accounts: Annotated[
        bool,
        typer.Option("--org-accounts", help="Discover active accounts via AWS Organizations."),
    ] = False,
    role_name: Annotated[
        str,
        typer.Option("--role-name", help="Read-only IAM role name assumed in member accounts."),
    ] = "CloudSentinelReadOnly",
    external_id: Annotated[
        str | None,
        typer.Option(
            "--external-id",
            envvar="CLOUDSENTINEL_EXTERNAL_ID",
            help="Optional STS ExternalId for cross-account AssumeRole.",
        ),
    ] = None,
    checkpoint: Annotated[
        Path | None,
        typer.Option("--checkpoint", help="Optional checkpoint JSON file for resumable scans."),
    ] = None,
    service: Annotated[
        list[str] | None,
        typer.Option("--service", help="AWS service to collect (repeatable)."),
    ] = None,
    all_services: Annotated[
        bool,
        typer.Option(
            "--all-services/--core-only",
            help=(
                "Scan all 20 supported AWS services by default (use --core-only for the 6 "
                "LocalStack core services)."
            ),
        ),
    ] = True,
    provider: Annotated[
        str,
        typer.Option(
            "--provider",
            help=(
                "Target provider: aws, azure, gcp, kubernetes, k8s-cluster, tfplan, or cross-layer."
            ),
        ),
    ] = "aws",
    manifests: Annotated[
        Path | None,
        typer.Option(
            "--manifests",
            help="Kubernetes YAML/JSON manifest file or directory (enables cross-layer with AWS).",
        ),
    ] = None,
    kubeconfig: Annotated[
        Path | None,
        typer.Option(
            "--kubeconfig",
            help="Path to kubeconfig YAML for read-only live --provider k8s-cluster scans.",
        ),
    ] = None,
    kube_context: Annotated[
        str | None,
        typer.Option("--kube-context", help="Kubeconfig context name for k8s-cluster scans."),
    ] = None,
    namespace: Annotated[
        str | None,
        typer.Option("--namespace", help="Optional Kubernetes namespace filter for k8s-cluster."),
    ] = None,
    token_env: Annotated[
        str,
        typer.Option(
            "--token-env",
            help="Environment variable holding a short-lived Kubernetes bearer token.",
        ),
    ] = "CLOUDSENTINEL_K8S_TOKEN",  # noqa: S107
    token_stdin: Annotated[
        bool,
        typer.Option(
            "--token-stdin",
            help="Read a short-lived Kubernetes bearer token from stdin (never executes plugins).",
        ),
    ] = False,
    plan: Annotated[
        Path | None,
        typer.Option("--plan", help="Path to `terraform show -json` output for --provider tfplan."),
    ] = None,
    snapshot: Annotated[
        Path | None,
        typer.Option("--snapshot", help="Path to Azure ARM or GCP Asset JSON snapshot."),
    ] = None,
) -> None:
    """Run a read-only security posture scan."""
    console = Console()
    prov = provider.strip().lower()
    if prov == "kubernetes":
        if manifests is None:
            typer.echo("--manifests <path> is required when --provider kubernetes.", err=True)
            raise typer.Exit(code=2)
        try:
            result, _ = run_kubernetes_scan(manifests, suppressions_path=baseline)
        except CloudSentinelError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2) from exc
    elif prov == "k8s-cluster":
        if kubeconfig is None:
            typer.echo("--kubeconfig <path> is required when --provider k8s-cluster.", err=True)
            raise typer.Exit(code=2)
        try:
            bearer_token = resolve_k8s_bearer_token(
                token_env=token_env,
                token_stdin=token_stdin,
            )
            result, _ = run_k8s_cluster_scan(
                kubeconfig,
                context_name=kube_context,
                namespace=namespace,
                bearer_token=bearer_token,
                suppressions_path=baseline,
            )
        except CloudSentinelError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2) from exc
    elif prov == "azure":
        if snapshot is None:
            typer.echo("--snapshot <path> is required when --provider azure.", err=True)
            raise typer.Exit(code=2)
        try:
            result, _ = run_azure_scan(snapshot, suppressions_path=baseline)
        except CloudSentinelError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2) from exc
    elif prov == "gcp":
        if snapshot is None:
            typer.echo("--snapshot <path> is required when --provider gcp.", err=True)
            raise typer.Exit(code=2)
        try:
            result, _ = run_gcp_scan(snapshot, suppressions_path=baseline)
        except CloudSentinelError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2) from exc
    elif prov == "tfplan":
        if plan is None:
            typer.echo("--plan <path> is required when --provider tfplan.", err=True)
            raise typer.Exit(code=2)
        try:
            result, _ = run_tfplan_scan(plan, manifest_path=manifests, suppressions_path=baseline)
        except CloudSentinelError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2) from exc
    elif prov in {"aws", "cross-layer"}:
        if prov == "cross-layer" and manifests is None:
            typer.echo("--manifests <path> is required when --provider cross-layer.", err=True)
            raise typer.Exit(code=2)
        use_real_aws = aws or not localstack
        scope = _build_scope(
            aws=use_real_aws,
            endpoint_url=endpoint_url,
            regions=region,
            rules_dirs=rules_dir,
            account_ids=account_id,
            discover_org_accounts=org_accounts,
            role_name=role_name,
            external_id=external_id,
            checkpoint=checkpoint,
            services=service,
            all_services=all_services,
        )
        try:
            if manifests is not None:
                result, _ = run_cross_layer_scan(
                    scope,
                    manifests,
                    suppressions_path=baseline,
                )
            else:
                result, _ = run_aws_scan(scope, suppressions_path=baseline)
        except CloudSentinelError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2) from exc
    else:
        typer.echo(
            (
                f"Unsupported provider '{provider}'. "
                "Use 'aws', 'azure', 'gcp', 'kubernetes', 'k8s-cluster', 'tfplan', or "
                "'cross-layer'."
            ),
            err=True,
        )
        raise typer.Exit(code=2)

    if db is not None:
        SQLiteScanRepository(db).save_scan(result)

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
    if result.compliance is not None and result.compliance.frameworks:
        comp_table = Table(title="Framework Compliance")
        comp_table.add_column("Framework")
        comp_table.add_column("Pass", justify="right")
        comp_table.add_column("Fail", justify="right")
        comp_table.add_column("Not Eval", justify="right")
        comp_table.add_column("Partial", justify="right")
        comp_table.add_column("Score", justify="right")
        for fw in result.compliance.frameworks:
            pct_str = f"{fw.compliance_pct:.1f}%" if fw.compliance_pct is not None else "N/A"
            comp_table.add_row(
                fw.framework,
                str(fw.passed_controls),
                str(fw.failed_controls),
                str(fw.not_evaluated_controls),
                str(fw.partial_mapping_count),
                pct_str,
            )
        console.print(comp_table)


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
    from_json: Annotated[
        Path | None,
        typer.Option("--from-json", help="Load findings from an existing scan JSON file."),
    ] = None,
    iac_dir: Annotated[
        Path | None,
        typer.Option("--iac-dir", help="Terraform directory for file:line AST unified diffs."),
    ] = None,
    state_path: Annotated[
        Path | None,
        typer.Option("--state", help="Optional terraform.tfstate path for exact resource binding."),
    ] = None,
    out_dir: Annotated[
        Path | None,
        typer.Option("--out-dir", help="Optional directory to write generated .tf / .patch files."),
    ] = None,
    diff_out: Annotated[
        Path | None,
        typer.Option("--diff-out", help="Write combined IaC unified diff patch to a file."),
    ] = None,
    pr_preview: Annotated[
        Path | None,
        typer.Option(
            "--pr-preview", help="Write dry-run GitHub/GitLab PR body Markdown to a file."
        ),
    ] = None,
    apply_local: Annotated[
        bool,
        typer.Option(
            "--apply",
            help=(
                "Apply allow-listed patches to --iac-dir (requires --allow-check & --approved-by)."
            ),
        ),
    ] = False,
    allow_check: Annotated[
        list[str] | None,
        typer.Option("--allow-check", help="Explicitly allow check IDs for --apply."),
    ] = None,
    approved_by: Annotated[
        str | None,
        typer.Option("--approved-by", help="Required ticket or reviewer ref for --apply."),
    ] = None,
    audit_log: Annotated[
        Path | None,
        typer.Option("--audit-log", help="Optional JSONL path for remediation audit records."),
    ] = None,
    provider: Annotated[
        str,
        typer.Option("--provider", help="Target provider: aws or kubernetes."),
    ] = "aws",
    manifests: Annotated[
        Path | None,
        typer.Option("--manifests", help="Kubernetes YAML/JSON manifest file or directory."),
    ] = None,
    verify_sandbox: Annotated[
        bool,
        typer.Option(
            "--verify",
            help=(
                "Apply and re-scan fixes inside an isolated sandbox (LocalStack/kubeconform/kind); "
                "refuses real AWS or production Kubernetes clusters."
            ),
        ),
    ] = False,
    kube_context: Annotated[
        str | None,
        typer.Option(
            "--kube-context",
            help="Optional local kind/k3d/minikube context for --verify server-side dry-run.",
        ),
    ] = None,
    fix_format: Annotated[
        str,
        typer.Option(
            "--format",
            help="Remediation format: terraform, opentofu, cloudformation, awscli, k8s_yaml.",
        ),
    ] = "terraform",
) -> None:
    """Generate dry-run Terraform (>=1.5) or Kubernetes YAML fixes for detected findings."""
    if not finding_id and not all_findings:
        typer.echo("Provide either --finding <id> or --all.", err=True)
        raise typer.Exit(code=2)

    console = Console()
    resources_by_uid: dict[str, Resource] = {}
    prov = provider.strip().lower()
    if verify_sandbox:
        if aws:
            typer.echo(
                "Safety rail blocked --verify: real AWS accounts are refused (sandbox only).",
                err=True,
            )
            raise typer.Exit(code=2)
        try:
            assert_sandbox_only_k8s_context(kube_context)
        except SafetyPolicyError as exc:
            typer.echo(f"Safety rail blocked --verify: {exc}", err=True)
            raise typer.Exit(code=2) from exc
    if from_json is not None:
        result = ScanResult.model_validate_json(from_json.read_text(encoding="utf-8"))
    elif prov == "kubernetes":
        if manifests is None:
            typer.echo("--manifests <path> is required when --provider kubernetes.", err=True)
            raise typer.Exit(code=2)
        result, resources_by_uid = run_kubernetes_scan(manifests)
    else:
        scope = _build_scope(aws=aws, endpoint_url=endpoint_url, regions=region)
        if verify_sandbox:
            try:
                assert_sandbox_only_aws(scope)
            except SafetyPolicyError as exc:
                typer.echo(f"Safety rail blocked --verify: {exc}", err=True)
                raise typer.Exit(code=2) from exc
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

    iac_index: RepoIaCIndex | None = None
    if iac_dir is not None:
        parsed_index = TerraformRepoParser().parse_repo(iac_dir, state_path=state_path)
        if parsed_index.parse_issues:
            for issue in parsed_index.parse_issues:
                console.print(
                    f"[yellow]IaC warning ({issue.reason}): "
                    f"{issue.file_path}: {issue.error}[/yellow]"
                )
        iac_index = RepoIaCIndex(parsed_index)

    if apply_local and iac_index is None:
        typer.echo("--apply requires --iac-dir to specify target Terraform files.", err=True)
        raise typer.Exit(code=2)

    audit_logger = RemediationAuditLogger(log_path=audit_log)
    executor = SafePatchExecutor(
        allow_list=RemediationAllowList(allowed_check_ids=tuple(allow_check or ())),
        audit_logger=audit_logger,
    )
    patcher = IaCPatchGenerator()

    generator = TerraformRemediationGenerator()
    k8s_generator = KubernetesRemediationGenerator()
    try:
        requested_fmt = RemediationFormat(fix_format.strip().lower())
    except ValueError as exc:
        typer.echo(f"Invalid --format {fix_format!r}.", err=True)
        raise typer.Exit(code=2) from exc
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)

    generated_plans: list[RemediationPlan] = []
    for f in targets:
        is_k8s = k8s_generator.supports(f.check_id, RemediationFormat.KUBERNETES_YAML)
        if not is_k8s and not generator.supports(f.check_id, requested_fmt):
            continue
        resource: Resource | None = resources_by_uid.get(f.resource.uid)
        if resource is None:
            resource = Resource(
                uid=f.resource.uid,
                provider=f.resource.provider,
                account_id=f.resource.account_id,
                region=f.resource.region,
                service=f.resource.service,
                resource_type=f.resource.resource_type,
                native_id=f.resource.native_id,
                name=f.resource.name,
            )
        if is_k8s:
            plan = k8s_generator.generate(f, resource)
        else:
            plan = generator.generate(f, resource, fmt=requested_fmt, iac_index=iac_index)
        generated_plans.append(plan)
        render_remediation_plan(console, plan)
        if iac_index is not None and iac_dir is not None:
            patch_obj = patcher.patch_finding(iac_index.index, f, resource)
            if patch_obj is not None:
                try:
                    applied = executor.apply_patch(
                        iac_dir,
                        patch_obj,
                        f.resource.uid,
                        apply=apply_local,
                        approval_ref=approved_by,
                    )
                    if applied:
                        console.print(
                            f"[green]Applied allow-listed patch to "
                            f"{patch_obj.source_location.file_path}[/green]"
                        )
                except CloudSentinelError as exc:
                    typer.echo(f"Safety rail blocked --apply: {exc}", err=True)
                    raise typer.Exit(code=2) from exc
        if out_dir is not None:
            if plan.format in {
                RemediationFormat.KUBERNETES_YAML,
                RemediationFormat.CLOUDFORMATION,
            }:
                suffix = ".yaml"
            elif plan.format == RemediationFormat.AWSCLI:
                suffix = ".sh"
            elif plan.source_location and plan.source_location.unified_diff:
                suffix = ".patch"
            else:
                suffix = ".tf"
            target_file = out_dir / f"{f.finding_id}{suffix}"
            target_file.write_text(plan.code, encoding="utf-8")
            console.print(f"Wrote {target_file}")

    if diff_out is not None or pr_preview is not None:
        draft = build_remediation_pr_draft(result, generated_plans)
        if diff_out is not None:
            diff_out.parent.mkdir(parents=True, exist_ok=True)
            diff_out.write_text(draft.combined_diff, encoding="utf-8")
            console.print(f"Wrote unified diff to {diff_out}")
        if pr_preview is not None:
            pr_preview.parent.mkdir(parents=True, exist_ok=True)
            pr_preview.write_text(draft.body_markdown, encoding="utf-8")
            console.print(f"Wrote dry-run PR preview to {pr_preview}")

    if verify_sandbox:
        plans_by_fid = {p.finding_id: p for p in generated_plans}
        try:
            if prov == "kubernetes":
                if manifests is None:
                    typer.echo(
                        "--manifests <path> is required with --verify --provider kubernetes.",
                        err=True,
                    )
                    raise typer.Exit(code=2)
                sand_res = verify_k8s_remediations_in_sandbox(
                    targets,
                    plans_by_fid,
                    manifests,
                    kube_context=kube_context,
                )
            else:
                scope = _build_scope(aws=False, endpoint_url=endpoint_url, regions=region)
                sand_res = verify_aws_remediations_in_sandbox(targets, plans_by_fid, scope)
        except SafetyPolicyError as exc:
            typer.echo(f"Safety rail blocked --verify: {exc}", err=True)
            raise typer.Exit(code=2) from exc

        verdict = "[green]PASSED[/green]" if sand_res.passed else "[red]FAILED[/red]"
        console.print(
            f"Sandbox Verification ({sand_res.sandbox_kind}): {verdict} | "
            f"fixed={sand_res.fixed_count}/{sand_res.target_findings_checked}, "
            f"still_open={sand_res.still_open_count}, "
            f"regressions={sand_res.regressions_count}"
        )
        for chk in sand_res.validator_checks:
            console.print(f"  - {chk}")
        if not sand_res.passed:
            raise typer.Exit(code=1)


@app.command()
def verify(
    from_json: Annotated[
        Path,
        typer.Option("--from-json", help="Prior ScanResult JSON containing findings to verify."),
    ],
    finding_id: Annotated[
        str | None,
        typer.Option("--finding", help="Verify closure of a single finding ID."),
    ] = None,
    all_findings: Annotated[
        bool,
        typer.Option("--all", help="Verify closure of all findings in the scan JSON."),
    ] = False,
    aws: Annotated[
        bool,
        typer.Option("--aws", help="Target real AWS instead of LocalStack."),
    ] = False,
    endpoint_url: Annotated[str, typer.Option("--endpoint-url")] = "http://127.0.0.1:4566",
    region: Annotated[list[str] | None, typer.Option("--region")] = None,
) -> None:
    """Re-scan only affected services/regions to verify whether remediations closed findings."""
    if not finding_id and not all_findings:
        typer.echo("Provide either --finding <id> or --all.", err=True)
        raise typer.Exit(code=2)

    prior = ScanResult.model_validate_json(from_json.read_text(encoding="utf-8"))
    targets = (
        list(prior.findings)
        if all_findings
        else [f for f in prior.findings if f.finding_id == finding_id]
    )
    if not targets:
        typer.echo(f"Finding '{finding_id}' not found in scan JSON.", err=True)
        raise typer.Exit(code=1)

    scope = _build_scope(aws=aws, endpoint_url=endpoint_url, regions=region)
    report_obj = verify_findings(targets, scope)
    console = Console()
    table = Table(title="Targeted Remediation Verification")
    table.add_column("Finding ID")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Reason")
    for rec in report_obj.records:
        table.add_row(rec.finding_id, rec.check_id, rec.status.value, rec.reason)
    console.print(table)
    console.print(
        f"Verified {report_obj.findings_checked}: fixed={report_obj.fixed_count}, "
        f"still_open={report_obj.still_open_count}, "
        f"could_not_verify={report_obj.could_not_verify_count}"
    )
    if any(r.status != VerificationStatus.FIXED for r in report_obj.records):
        raise typer.Exit(code=1)


@app.command()
def drift(
    iac_dir: Annotated[
        Path,
        typer.Option("--iac-dir", help="Path to Terraform repository root."),
    ],
    state_path: Annotated[
        Path | None,
        typer.Option("--state", help="Optional terraform.tfstate file path."),
    ] = None,
    aws: Annotated[
        bool,
        typer.Option("--aws", help="Target real AWS instead of LocalStack."),
    ] = False,
    endpoint_url: Annotated[str, typer.Option("--endpoint-url")] = "http://127.0.0.1:4566",
    region: Annotated[list[str] | None, typer.Option("--region")] = None,
) -> None:
    """Compare Terraform code against live cloud reality to detect drift."""
    console = Console()
    index = TerraformRepoParser().parse_repo(iac_dir, state_path=state_path)
    scope = _build_scope(aws=aws, endpoint_url=endpoint_url, regions=region)
    try:
        _result, resources_by_uid = run_aws_scan(scope)
    except CloudSentinelError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    records = HclResourceMapper().detect_drift(index, resources_by_uid.values())
    table = Table(title="IaC-vs-Cloud Drift Report")
    table.add_column("Kind")
    table.add_column("Address")
    table.add_column("Location")
    table.add_column("Summary")
    for rec in records:
        loc = f"{rec.file_path}:{rec.start_line}-{rec.end_line}" if rec.file_path else "-"
        detail_suffix = f" ({'; '.join(rec.details)})" if rec.details else ""
        table.add_row(
            rec.drift_kind.value, rec.address or "-", loc, f"{rec.summary}{detail_suffix}"
        )
    console.print(table)


@app.command()
def diff(
    db: Annotated[Path, typer.Option("--db", help="Path to SQLite history DB.")],
    base: Annotated[str | None, typer.Option("--base", help="Base scan ID.")] = None,
    head: Annotated[str | None, typer.Option("--head", help="Head scan ID.")] = None,
) -> None:
    """Show drift (new, fixed, regressed findings and score delta) between two scans."""
    repo = SQLiteScanRepository(db)
    if base is None or head is None:
        recent = repo.list_scans(limit=2)
        if len(recent) < 2:
            typer.echo("Need at least 2 persisted scans to compute diff.", err=True)
            raise typer.Exit(code=1)
        head_id = head or recent[0].scan_id
        base_id = base or recent[1].scan_id
    else:
        base_id, head_id = base, head

    scan_diff = repo.diff(base_id, head_id)
    console = Console()
    console.print(
        f"Diff {scan_diff.base_scan_id} -> {scan_diff.head_scan_id} | "
        f"Score: {scan_diff.base_score:.2f} -> {scan_diff.head_score:.2f} "
        f"({scan_diff.score_delta:+.2f})"
    )
    table = Table(title="Cross-Scan Finding Drift")
    table.add_column("Change")
    table.add_column("Finding ID")
    table.add_column("Check")
    table.add_column("Resource")
    for label, group in (
        ("NEW", scan_diff.new_findings),
        ("REGRESSED", scan_diff.regressed_findings),
        ("FIXED", scan_diff.fixed_findings),
    ):
        for f in group:
            table.add_row(label, f.finding_id, f.check_id, f.resource.name)
    console.print(table)


@app.command()
def baseline(
    from_json: Annotated[
        Path,
        typer.Option("--from-json", help="Scan JSON file to baseline open findings from."),
    ],
    owner: Annotated[str, typer.Option("--owner", help="Owner approving the baseline.")],
    reason: Annotated[str, typer.Option("--reason", help="Justification for baseline entry.")],
    expires_on: Annotated[
        str | None,
        typer.Option("--expires", help="Optional expiry date (YYYY-MM-DD)."),
    ] = None,
    out: Annotated[
        Path,
        typer.Option("--out", help="Output YAML baseline file path."),
    ] = Path(".cloudsentinel-baseline.yaml"),
) -> None:
    """Create a git-reviewable baseline suppressions YAML file from a scan."""
    result = ScanResult.model_validate_json(from_json.read_text(encoding="utf-8"))
    content = generate_baseline_yaml(result, owner=owner, reason=reason, expires_on=expires_on)
    out.write_text(content, encoding="utf-8")
    typer.echo(f"Wrote baseline suppressions to {out}")


@app.command()
def report(
    format_name: Annotated[
        str,
        typer.Option(
            "--format",
            help=(
                "Output format: html, sarif, md, json, ocsf, asff, dashboard, "
                "evidence-html, evidence-md, evidence-json, attack-html, mermaid, "
                "attack-json, or attack-cypher."
            ),
        ),
    ] = "html",
    from_json: Annotated[
        Path | None,
        typer.Option("--from-json", help="Render report from an existing scan JSON file."),
    ] = None,
    db_path: Annotated[
        Path | None,
        typer.Option("--db", help="SQLite history database path to load the latest scan from."),
    ] = None,
    aws: Annotated[
        bool,
        typer.Option("--aws", help="Scan live AWS credentials if running a fresh scan."),
    ] = False,
    endpoint_url: Annotated[
        str,
        typer.Option("--endpoint-url", help="Custom AWS endpoint URL (defaults to LocalStack)."),
    ] = "http://127.0.0.1:4566",
    region: Annotated[
        list[str] | None,
        typer.Option("--region", help="AWS region(s) when running a fresh scan."),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Write rendered report to a file instead of stdout."),
    ] = None,
    framework: Annotated[
        str | None,
        typer.Option(
            "--framework",
            help="Optional compliance framework filter for evidence-* formats (e.g. CIS, SOC2).",
        ),
    ] = None,
) -> None:
    """Render a scan report in HTML, SARIF 2.1.0, Markdown, JSON, or evidence-* formats."""
    fmt = format_name.strip().lower()
    supported = {
        "html",
        "sarif",
        "md",
        "markdown",
        "json",
        "ocsf",
        "asff",
        "dashboard",
        "evidence-html",
        "evidence-md",
        "evidence-json",
        "attack-html",
        "mermaid",
        "attack-json",
        "attack-cypher",
    }
    if fmt not in supported:
        typer.echo(
            f"Unsupported report format '{format_name}'. Choose from: "
            "html, sarif, md, json, ocsf, asff, dashboard, evidence-html, evidence-md, "
            "evidence-json, attack-html, mermaid, attack-json, attack-cypher.",
            err=True,
        )
        raise typer.Exit(code=2)

    resources_by_uid: dict[str, Resource] = {}
    if from_json is not None:
        result = ScanResult.model_validate_json(from_json.read_text(encoding="utf-8"))
    elif db_path is not None:
        latest = SQLiteScanRepository(db_path).get_latest()
        if latest is None:
            typer.echo(f"No scans found in SQLite history database: {db_path}", err=True)
            raise typer.Exit(code=2)
        result = latest
    else:
        scope = _build_scope(aws=aws, endpoint_url=endpoint_url, regions=region)
        try:
            result, resources_by_uid = run_aws_scan(scope)
        except CloudSentinelError as exc:
            typer.echo(f"Scan failed: {exc}", err=True)
            raise typer.Exit(code=2) from exc

    if fmt in {"evidence-html", "evidence-md", "evidence-json"}:
        ev_reporter = ComplianceEvidenceReporter()
        if fmt == "evidence-html":
            rendered = ev_reporter.render_html(result, framework=framework)
        elif fmt == "evidence-md":
            rendered = ev_reporter.render_markdown(result, framework=framework)
        else:
            rendered = ev_reporter.render_json(result, framework=framework)
    elif fmt in {"attack-html", "mermaid", "attack-json", "attack-cypher"}:
        graph_reporter = AttackGraphReporter()
        if fmt == "attack-html":
            rendered = graph_reporter.render_html(result)
        elif fmt == "mermaid":
            rendered = graph_reporter.render_mermaid(result)
        elif fmt == "attack-cypher":
            rendered = graph_reporter.render_cypher(result)
        else:
            rendered = graph_reporter.render_json(result)
    elif fmt == "ocsf":
        rendered = OcsfReporter().render(result)
    elif fmt == "asff":
        rendered = AsffReporter().render(result)
    else:
        generator = TerraformRemediationGenerator()
        remediations = {}
        for finding in result.findings:
            if not generator.supports(finding.check_id, RemediationFormat.TERRAFORM):
                continue
            resource = resources_by_uid.get(finding.resource.uid)
            if resource is None:
                resource = Resource(
                    uid=finding.resource.uid,
                    provider=finding.resource.provider,
                    account_id=finding.resource.account_id,
                    region=finding.resource.region,
                    service=finding.resource.service,
                    resource_type=finding.resource.resource_type,
                    native_id=finding.resource.native_id,
                    name=finding.resource.name,
                )
            remediations[finding.finding_id] = generator.generate(finding, resource)

        if fmt == "html":
            rendered = HtmlReporter().render(result, remediations=remediations)
        elif fmt == "dashboard":
            rendered = DashboardReporter().render(result, remediations=remediations)
        elif fmt == "sarif":
            rendered = SarifReporter().render(result, remediations=remediations)
        elif fmt in {"md", "markdown"}:
            rendered = MarkdownReporter().render(result, remediations=remediations)
        else:
            rendered = JsonReporter().render(result)

    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
        typer.echo(f"Wrote {fmt} report to {out}")
    else:
        typer.echo(rendered)


@app.command()
def compliance(
    format_name: Annotated[
        str,
        typer.Option("--format", help="Output evidence format: md, html, or json."),
    ] = "md",
    framework: Annotated[
        str | None,
        typer.Option("--framework", help="Optional compliance framework filter (e.g. CIS, SOC2)."),
    ] = None,
    from_json: Annotated[
        Path | None,
        typer.Option("--from-json", help="Load scan result from an existing JSON file."),
    ] = None,
    db_path: Annotated[
        Path | None,
        typer.Option("--db", help="Load latest scan from SQLite history database."),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Optional file path to write the evidence report."),
    ] = None,
) -> None:
    """Export an auditor-ready compliance evidence report with integrity hashes."""
    fmt = format_name.strip().lower()
    if fmt not in {"md", "markdown", "html", "json"}:
        typer.echo(
            f"Unsupported evidence format '{format_name}'. Choose from: md, html, json.",
            err=True,
        )
        raise typer.Exit(code=2)
    mapped = f"evidence-{'md' if fmt in {'md', 'markdown'} else fmt}"
    report(
        format_name=mapped,
        from_json=from_json,
        db_path=db_path,
        out=out,
        framework=framework,
    )


@app.command(name="attack-paths")
def attack_paths(
    format_name: Annotated[
        str,
        typer.Option("--format", help="Output format: html, mermaid, json, or cypher."),
    ] = "html",
    from_json: Annotated[
        Path | None,
        typer.Option("--from-json", help="Load scan result from an existing JSON file."),
    ] = None,
    db_path: Annotated[
        Path | None,
        typer.Option("--db", help="Load latest scan from SQLite history database."),
    ] = None,
    aws: Annotated[
        bool,
        typer.Option("--aws", help="Scan live AWS credentials if running a fresh scan."),
    ] = False,
    endpoint_url: Annotated[
        str,
        typer.Option("--endpoint-url", help="Custom AWS endpoint URL (defaults to LocalStack)."),
    ] = "http://127.0.0.1:4566",
    region: Annotated[
        list[str] | None,
        typer.Option("--region", help="AWS region(s) when running a fresh scan."),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option("--out", help="Optional file path to write the attack-path report."),
    ] = None,
) -> None:
    """Export an attack-path graph visualization (interactive HTML, Mermaid, JSON, or Cypher)."""
    fmt = format_name.strip().lower()
    mapping = {
        "html": "attack-html",
        "mermaid": "mermaid",
        "json": "attack-json",
        "cypher": "attack-cypher",
    }
    if fmt not in mapping:
        typer.echo(
            (
                f"Unsupported attack-paths format '{format_name}'. "
                "Choose from: html, mermaid, json, cypher."
            ),
            err=True,
        )
        raise typer.Exit(code=2)
    report(
        format_name=mapping[fmt],
        from_json=from_json,
        db_path=db_path,
        aws=aws,
        endpoint_url=endpoint_url,
        region=region,
        out=out,
    )


@app.command()
def notify(
    channel: Annotated[
        str,
        typer.Option("--channel", help="Alert target: slack, teams, webhook, jira, or github."),
    ],
    target: Annotated[
        str,
        typer.Option("--target", help="HTTPS webhook/Jira URL or GitHub owner/repo slug."),
    ],
    from_json: Annotated[
        Path | None,
        typer.Option("--from-json", help="Load scan result from an existing JSON file."),
    ] = None,
    db_path: Annotated[
        Path | None,
        typer.Option("--db", help="Load latest scan from SQLite history database."),
    ] = None,
    project_key: Annotated[
        str,
        typer.Option("--project-key", help="Jira project key (for --channel jira)."),
    ] = "SEC",
    apply_send: Annotated[
        bool,
        typer.Option("--apply", help="Actually send HTTP requests (defaults to dry-run preview)."),
    ] = False,
) -> None:
    """Send (or dry-run preview) Slack, Teams, Webhook, Jira, or GitHub notifications."""
    if from_json is not None:
        result = ScanResult.model_validate_json(from_json.read_text(encoding="utf-8"))
    elif db_path is not None:
        latest = SQLiteScanRepository(db_path).get_latest()
        if latest is None:
            typer.echo(f"No scans found in SQLite history database: {db_path}", err=True)
            raise typer.Exit(code=2)
        result = latest
    else:
        typer.echo("Provide --from-json <file> or --db <sqlite> to select a scan.", err=True)
        raise typer.Exit(code=2)

    ch = channel.strip().lower()
    try:
        if ch == "slack":
            outcome = SlackNotifier(target).notify(result, apply=apply_send)
        elif ch == "teams":
            outcome = TeamsNotifier(target).notify(result, apply=apply_send)
        elif ch == "webhook":
            secret = os.environ.get("CLOUDSENTINEL_WEBHOOK_SECRET")
            outcome = WebhookNotifier(target, secret=secret).notify(result, apply=apply_send)
        elif ch in {"jira", "github"}:
            if not result.findings:
                typer.echo("No findings to create tickets for.")
                return
            top_f = result.findings[0]
            if ch == "jira":
                outcome = JiraIssueClient(
                    base_url=target,
                    project_key=project_key,
                    email=os.environ.get("CLOUDSENTINEL_JIRA_EMAIL"),
                    api_token=os.environ.get("CLOUDSENTINEL_JIRA_TOKEN"),
                ).create_issue(top_f, scan_id=result.scan_id, apply=apply_send)
            else:
                outcome = GitHubIssueClient(
                    repo_slug=target,
                    token=os.environ.get("CLOUDSENTINEL_GITHUB_TOKEN"),
                ).create_issue(top_f, scan_id=result.scan_id, apply=apply_send)
        else:
            typer.echo(
                f"Unsupported channel '{channel}'. Choose: slack, teams, webhook, jira, github.",
                err=True,
            )
            raise typer.Exit(code=2)
    except CloudSentinelError as exc:
        typer.echo(f"Notification blocked/failed: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    mode_lbl = "SENT" if outcome.delivered else "DRY_RUN"
    typer.echo(f"[{mode_lbl}] channel={outcome.channel} target={outcome.target}")
    typer.echo(outcome.model_dump_json(indent=2))


@app.command()
def serve(
    db: Annotated[
        Path,
        typer.Option("--db", help="SQLite database path for API queries and scan persistence."),
    ] = Path("cloudsentinel.db"),
    host: Annotated[
        str,
        typer.Option("--host", help="Bind address (defaults to loopback 127.0.0.1)."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", help="TCP port for the FastAPI /v1 server."),
    ] = 8080,
    api_key: Annotated[
        str | None,
        typer.Option(
            "--api-key", envvar="CLOUDSENTINEL_API_KEY", help="API key for /v1 endpoints."
        ),
    ] = None,
    allow_no_auth: Annotated[
        bool,
        typer.Option("--allow-no-auth", help="Explicitly disable API key check for local dev."),
    ] = False,
) -> None:
    """Start the CloudSentinel versioned FastAPI /v1 server."""
    if not api_key and not allow_no_auth:
        typer.echo(
            "Refusing to start unauthenticated API: set --api-key / CLOUDSENTINEL_API_KEY "
            "or pass --allow-no-auth explicitly.",
            err=True,
        )
        raise typer.Exit(code=2)

    from cloudsentinel.api import create_app

    api_app = create_app(
        db_path=db,
        api_key=api_key,
        allow_insecure_no_auth=allow_no_auth,
    )
    uvicorn.run(api_app, host=host, port=port)


@app.command()
def plugins(
    action: Annotated[
        str,
        typer.Option("--action", help="Plugin action: 'list' or 'scaffold'."),
    ] = "list",
    out: Annotated[
        Path,
        typer.Option("--out", help="Destination directory for --action scaffold."),
    ] = Path("cloudsentinel-custom-plugin"),
) -> None:
    """List installed third-party CheckPlugin entry points or scaffold a plugin template."""
    act = action.strip().lower()
    console = Console()
    if act == "list":
        res = discover_entry_point_plugins()
        table = Table(title=f"CloudSentinel External Check Plugins ({PLUGIN_ENTRYPOINT_GROUP})")
        table.add_column("Check ID")
        table.add_column("Service")
        table.add_column("Severity")
        table.add_column("Title")
        for chk in res.checks:
            meta = chk.metadata
            table.add_row(meta.id, meta.service, meta.default_severity.value, meta.title)
        console.print(table)
        if res.issues:
            for iss in res.issues:
                console.print(f"[yellow]{iss.plugin_name}: {iss.error}[/yellow]")
    elif act == "scaffold":
        pkg_dir = out / "src" / "cloudsentinel_custom_plugin"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        (out / "pyproject.toml").write_text(
            '[build-system]\nrequires = ["hatchling>=1.25.0"]\n'
            'build-backend = "hatchling.build"\n\n'
            '[project]\nname = "cloudsentinel-custom-plugin"\nversion = "0.1.0"\n'
            'requires-python = ">=3.11"\ndependencies = ["cloudsentinel>=0.6.0"]\n\n'
            f'[project.entry-points."{PLUGIN_ENTRYPOINT_GROUP}"]\n'
            'custom_check = "cloudsentinel_custom_plugin:CustomExampleCheck"\n',
            encoding="utf-8",
        )
        (pkg_dir / "__init__.py").write_text(
            '"""Custom CloudSentinel check plugin."""\n\n'
            "from cloudsentinel.sdk import (\n"
            "    CheckMetadata,\n    Confidence,\n    EvaluationContext,\n    Finding,\n"
            "    FindingStatus,\n    ProviderType,\n    Resource,\n    Severity,\n)\n\n"
            "class CustomExampleCheck:\n"
            "    metadata = CheckMetadata(\n"
            '        id="CUSTOM-AWS-S3-900",\n'
            '        title="Custom check example",\n'
            "        provider=ProviderType.AWS,\n"
            '        service="s3",\n'
            '        category="governance",\n'
            "        default_severity=Severity.LOW,\n"
            '        rationale="Replace with organizational rule rationale.",\n'
            "    )\n\n"
            "    def evaluate(\n"
            "        self, resource: Resource, context: EvaluationContext\n"
            "    ) -> Finding | None:\n"
            "        del resource, context\n"
            "        return None\n",
            encoding="utf-8",
        )
        typer.echo(f"Scaffolded CloudSentinel plugin template at {out}")
    else:
        typer.echo(f"Unsupported plugins action '{action}'. Use 'list' or 'scaffold'.", err=True)
        raise typer.Exit(code=2)


def _run_shift_left_inputs(
    *,
    plan: Path | None,
    manifests: Path | None,
    cluster_name: str,
) -> tuple[ScanResult, dict[str, Resource]]:
    if plan is not None:
        return run_tfplan_scan(plan, manifest_path=manifests, cluster_name=cluster_name)
    if manifests is not None:
        return run_kubernetes_scan(manifests, cluster_name=cluster_name)
    typer.echo("At least one of --plan or --manifests is required for pr-gate.", err=True)
    raise typer.Exit(code=2)


@app.command("pr-gate")
def pr_gate(
    plan: Annotated[
        Path | None,
        typer.Option("--plan", help="PR head `terraform show -json` plan path."),
    ] = None,
    manifests: Annotated[
        Path | None,
        typer.Option("--manifests", help="PR head Kubernetes YAML/Helm/Kustomize path."),
    ] = None,
    base_plan: Annotated[
        Path | None,
        typer.Option("--base-plan", help="Optional baseline `terraform show -json` plan path."),
    ] = None,
    base_manifests: Annotated[
        Path | None,
        typer.Option("--base-manifests", help="Optional baseline Kubernetes manifests path."),
    ] = None,
    cluster_name: Annotated[
        str,
        typer.Option("--cluster-name", help="Cluster name for Kubernetes resource UIDs."),
    ] = "pr-preview",
    max_score_drop: Annotated[
        float,
        typer.Option("--max-score-drop", help="Maximum allowed score drop before failure."),
    ] = 0.0,
    max_new_critical: Annotated[
        int,
        typer.Option("--max-new-critical", help="Maximum allowed new CRITICAL findings."),
    ] = 0,
    max_new_high: Annotated[
        int | None,
        typer.Option("--max-new-high", help="Optional maximum allowed new HIGH findings."),
    ] = None,
    min_score: Annotated[
        float | None,
        typer.Option("--min-score", help="Optional minimum required score (0-100)."),
    ] = None,
    fail_on_regression: Annotated[
        bool,
        typer.Option(
            "--fail-on-regression/--no-fail-on-regression",
            help="Fail gate on score regression / budget breach.",
        ),
    ] = True,
    fail_exit: Annotated[
        bool,
        typer.Option(
            "--fail-exit/--no-fail-exit",
            help="Exit with code 1 when the gate fails (use --no-fail-exit in composite actions).",
        ),
    ] = True,
    sarif_out: Annotated[
        Path | None,
        typer.Option("--sarif-out", help="Write SARIF 2.1.0 output to this file."),
    ] = None,
    comment_out: Annotated[
        Path | None,
        typer.Option("--comment-out", help="Write Markdown PR comment to this file."),
    ] = None,
    json_out: Annotated[
        Path | None,
        typer.Option("--json-out", help="Write structured gate JSON summary to this file."),
    ] = None,
) -> None:
    """Scan IaC plans & K8s manifests pre-apply, render PR comment & SARIF, and enforce budget."""
    head_res, head_map = _run_shift_left_inputs(
        plan=plan, manifests=manifests, cluster_name=cluster_name
    )
    base_res: ScanResult | None = None
    if base_plan is not None or base_manifests is not None:
        base_res, _ = _run_shift_left_inputs(
            plan=base_plan, manifests=base_manifests, cluster_name=cluster_name
        )

    ev: PrGateEvaluation = evaluate_pr_gate(
        head_res,
        base=base_res,
        head_resources=head_map,
        budget=RiskBudget(
            max_score_drop=max_score_drop,
            max_new_critical=max_new_critical,
            max_new_high=max_new_high,
            min_score=min_score,
            fail_on_regression=fail_on_regression,
        ),
    )
    comment_md = render_pr_comment_markdown(ev, head_res)

    if sarif_out is not None:
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_out.write_text(SarifReporter().render(head_res), encoding="utf-8")
    if comment_out is not None:
        comment_out.parent.mkdir(parents=True, exist_ok=True)
        comment_out.write_text(comment_md, encoding="utf-8")
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(ev.model_dump_json(indent=2), encoding="utf-8")

    Console().print(comment_md)
    if not ev.passed and fail_exit:
        raise typer.Exit(code=1)


mcp_app = typer.Typer(
    name="mcp",
    help="Read-only Model Context Protocol (MCP) stdio server.",
    no_args_is_help=True,
)
app.add_typer(mcp_app, name="mcp")


@mcp_app.command("serve")
def mcp_serve(
    db: Annotated[
        Path,
        typer.Option("--db", help="SQLite scan database path for latest scan lookup."),
    ] = Path("cloudsentinel.db"),
    from_json: Annotated[
        Path | None,
        typer.Option("--from-json", help="Optional exported CloudSentinel JSON report path."),
    ] = None,
    scan_id: Annotated[
        str | None,
        typer.Option("--scan-id", help="Optional specific scan_id to serve from --db."),
    ] = None,
) -> None:
    """Serve strictly read-only CloudSentinel tools over MCP stdio (JSON-RPC 2.0)."""
    from cloudsentinel.mcp.server import CloudSentinelMcpServer, load_scan_result_for_mcp

    try:
        loaded = load_scan_result_for_mcp(
            db_path=None if from_json is not None else db,
            from_json=from_json,
            scan_id=scan_id,
        )
    except (FileNotFoundError, LookupError, ValueError) as exc:
        typer.echo(f"Failed to start read-only MCP server: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    server = CloudSentinelMcpServer(loaded)
    server.serve_stdio()


@app.command()
def explain(
    check_id: Annotated[
        str,
        typer.Argument(help="Check ID to inspect (e.g. CS-AWS-S3-001, CS-K8S-001)."),
    ],
    output_format: Annotated[
        str,
        typer.Option("--format", help="Output format: text or json."),
    ] = "text",
) -> None:
    """Explain a check's rationale, required IAM permissions, compliance, and false positives."""
    from cloudsentinel.checks.aws import load_all_aws_checks
    from cloudsentinel.checks.azure.checks import load_all_azure_checks
    from cloudsentinel.checks.gcp.checks import load_all_gcp_checks
    from cloudsentinel.checks.kubernetes.checks import load_all_kubernetes_checks

    all_checks: list[Any] = [
        *load_all_aws_checks(include_plugins=True),
        *load_all_kubernetes_checks(),
        *load_all_azure_checks(),
        *load_all_gcp_checks(),
    ]
    target = check_id.strip().upper()
    matched = next(
        (c for c in all_checks if c.metadata.id.upper() == target),
        None,
    )
    if matched is None:
        typer.echo(f"Unknown check ID: {check_id}", err=True)
        raise typer.Exit(code=2)

    meta = matched.metadata
    fmt = output_format.strip().lower()
    if fmt == "json":
        typer.echo(meta.model_dump_json(indent=2))
        return
    if fmt != "text":
        typer.echo(f"Unsupported format '{output_format}'. Use text or json.", err=True)
        raise typer.Exit(code=2)

    console = Console()
    console.print(f"[bold]{meta.id}[/bold] — {meta.title}")
    console.print(
        f"Provider: {meta.provider.value} | Service: {meta.service} | "
        f"Category: {meta.category} | Default Severity: {meta.default_severity.value}"
    )
    console.print(f"\n[bold]Rationale:[/bold]\n  {meta.rationale}")
    perms = ", ".join(meta.required_permissions) if meta.required_permissions else "None (offline)"
    console.print(f"\n[bold]Required Permissions:[/bold]\n  {perms}")
    if meta.mitre_attack:
        console.print(f"\n[bold]MITRE ATT&CK:[/bold]\n  {', '.join(meta.mitre_attack)}")
    if meta.compliance:
        comp_lines = [
            f"  - {framework}: {', '.join(controls)}"
            for framework, controls in sorted(meta.compliance.items())
        ]
        console.print("\n[bold]Compliance Mappings:[/bold]\n" + "\n".join(comp_lines))
    if meta.false_positive_scenarios:
        fp_lines = [f"  - {fp}" for fp in meta.false_positive_scenarios]
        console.print("\n[bold]Known False-Positive Scenarios:[/bold]\n" + "\n".join(fp_lines))
    if meta.references:
        ref_lines = [f"  - {ref}" for ref in meta.references]
        console.print("\n[bold]References:[/bold]\n" + "\n".join(ref_lines))
