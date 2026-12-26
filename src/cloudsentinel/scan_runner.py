"""End-to-end AWS scan orchestrator for single-account and multi-account Organizations scans."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import uuid
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from cloudsentinel import __version__
from cloudsentinel.checks.aws import load_all_aws_checks
from cloudsentinel.checks.azure import load_all_azure_checks
from cloudsentinel.checks.gcp import load_all_gcp_checks
from cloudsentinel.checks.kubernetes import load_all_kubernetes_checks
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.compliance import ComplianceEngine
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.exceptions import ProviderConnectionError
from cloudsentinel.core.interfaces import CloudCollector
from cloudsentinel.core.models import (
    CollectionResult,
    EvaluationIssue,
    EvaluationReason,
    ProviderType,
    Resource,
    ScanResult,
)
from cloudsentinel.core.sanitizers import redact_account_id
from cloudsentinel.graph import AttackGraphBuilder
from cloudsentinel.providers.aws.collectors import (
    APIGatewayCollector,
    CloudFrontCollector,
    CloudTrailCollector,
    CloudWatchLogsCollector,
    ConfigCollector,
    DynamoDBCollector,
    EBSCollector,
    EC2Collector,
    ECRCollector,
    ECSCollector,
    EKSCollector,
    ELBv2Collector,
    GuardDutyCollector,
    IAMCollector,
    KMSCollector,
    LambdaCollector,
    OrganizationsSCPCollector,
    RDSCollector,
    Route53Collector,
    S3Collector,
    SecretsManagerCollector,
    SNSCollector,
    SQSCollector,
    SSMCollector,
    WAFv2Collector,
)
from cloudsentinel.providers.aws.session import (
    AWSSessionManager,
    collect_concurrently,
    discover_organization_accounts,
)
from cloudsentinel.providers.azure import AzureSnapshotCollector
from cloudsentinel.providers.gcp import GCPSnapshotCollector
from cloudsentinel.providers.kubernetes import (
    KubernetesClusterCollector,
    KubernetesManifestCollector,
)
from cloudsentinel.providers.tfplan import TerraformPlanCollector
from cloudsentinel.scoring import RiskEngine
from cloudsentinel.storage.baseline import apply_suppressions, load_suppression_entries


class ScanCheckpoint(BaseModel):
    """Resumable scan state tracking completed accounts keyed by SHA-256 digest."""

    model_config = ConfigDict(frozen=True)

    scope_fingerprint: str
    completed_account_hashes: tuple[str, ...] = ()
    resources: tuple[Resource, ...] = ()
    evaluation_issues: tuple[EvaluationIssue, ...] = ()


def _hash_account(account_id: str) -> str:
    return hashlib.sha256(account_id.encode("utf-8")).hexdigest()[:24]


def _scope_fingerprint(scope: ScanScope, accounts: Sequence[str] | None = None) -> str:
    payload = json.dumps(
        {
            "version": 2,
            "provider": scope.provider.value,
            "accounts": sorted(accounts if accounts is not None else scope.account_ids),
            "regions": sorted(scope.regions),
            "services": sorted(scope.services),
            "localstack": scope.use_localstack,
            "endpoint": scope.endpoint_url if scope.use_localstack else None,
            "role": scope.role_name,
            "external_id": scope.external_id,
            "sensitive_ports": sorted(scope.sensitive_ports),
            "max_key_age_days": scope.max_key_age_days,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _collect_for_session(sm: AWSSessionManager, scope: ScanScope) -> CollectionResult:
    collector_map: dict[str, object] = {
        "s3": S3Collector(sm),
        "iam": IAMCollector(sm),
        "ec2": EC2Collector(sm),
        "ebs": EBSCollector(sm),
        "kms": KMSCollector(sm),
        "cloudtrail": CloudTrailCollector(sm),
        "rds": RDSCollector(sm),
        "lambda": LambdaCollector(sm),
        "secretsmanager": SecretsManagerCollector(sm),
        "sns": SNSCollector(sm),
        "sqs": SQSCollector(sm),
        "elbv2": ELBv2Collector(sm),
        "ecr": ECRCollector(sm),
        "ecs": ECSCollector(sm),
        "eks": EKSCollector(sm),
        "config": ConfigCollector(sm),
        "guardduty": GuardDutyCollector(sm),
        "dynamodb": DynamoDBCollector(sm),
        "cloudfront": CloudFrontCollector(sm),
        "logs": CloudWatchLogsCollector(sm),
        "apigateway": APIGatewayCollector(sm),
        "wafv2": WAFv2Collector(sm),
        "route53": Route53Collector(sm),
        "ssm": SSMCollector(sm),
        "organizations": OrganizationsSCPCollector(sm),
    }
    active_collectors: list[CloudCollector] = [
        collector_map[svc]  # type: ignore[misc]
        for svc in scope.services
        if svc in collector_map
    ]
    return collect_concurrently(active_collectors, scope)


def _load_checkpoint(path: Path, fingerprint: str) -> ScanCheckpoint | None:
    if not path.exists():
        return None
    try:
        loaded = ScanCheckpoint.model_validate_json(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if loaded.scope_fingerprint != fingerprint:
        return None
    return loaded


def _save_checkpoint(path: Path, checkpoint: ScanCheckpoint) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as handle:
            temporary = handle.name
            handle.write(checkpoint.model_dump_json(indent=2))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)


def run_aws_scan(
    scope: ScanScope,
    session_manager: AWSSessionManager | None = None,
    risk_engine: RiskEngine | None = None,
    *,
    suppressions_path: Path | None = None,
    checks_override: Sequence[object] | None = None,
    account_session_factory: Callable[[str], AWSSessionManager] | None = None,
) -> tuple[ScanResult, dict[str, Resource]]:
    """Run read-only collectors (single or multi-account), evaluate checks, and score posture."""
    started = datetime.now(UTC)
    sm = session_manager or AWSSessionManager(scope)
    engine = risk_engine or RiskEngine()

    all_resources: list[Resource] = []
    all_issues: list[EvaluationIssue] = []

    is_multi_account = scope.discover_org_accounts or bool(scope.account_ids)
    if not is_multi_account:
        collected = _collect_for_session(sm, scope)
        all_resources.extend(collected.resources)
        all_issues.extend(collected.evaluation_issues)
        account_label = (
            "localstack" if scope.use_localstack else redact_account_id(sm.get_account_id())
        )
    else:
        target_accounts: list[str] = list(scope.account_ids)
        if scope.discover_org_accounts:
            org_accounts, org_issues = discover_organization_accounts(sm, scope)
            all_issues.extend(org_issues)
            for acct in org_accounts:
                if acct not in target_accounts:
                    target_accounts.append(acct)
        if not target_accounts:
            target_accounts.append(sm.get_account_id())

        fingerprint = _scope_fingerprint(scope, target_accounts)
        completed_hashes: set[str] = set()
        checkpoint_resources: list[Resource] = []
        if scope.checkpoint_path is not None:
            existing_cp = _load_checkpoint(scope.checkpoint_path, fingerprint)
            if existing_cp is not None:
                completed_hashes.update(existing_cp.completed_account_hashes)
                all_resources.extend(existing_cp.resources)
                all_issues.extend(existing_cp.evaluation_issues)
                checkpoint_resources.extend(existing_cp.resources)

        pending_accounts = [a for a in target_accounts if _hash_account(a) not in completed_hashes]
        cp_lock = threading.Lock()

        def _scan_one_account(acct_id: str) -> tuple[str, CollectionResult]:
            try:
                child_sm = (
                    account_session_factory(acct_id)
                    if account_session_factory is not None
                    else sm.assume_account_session(
                        acct_id,
                        role_name=scope.role_name,
                        external_id=scope.external_id,
                    )
                )
            except ProviderConnectionError as exc:
                issue = EvaluationIssue(
                    collector="aws.sts",
                    reason=EvaluationReason.ACCESS_DENIED,
                    resource_uid=f"aws:{redact_account_id(acct_id)}:global:sts:{scope.role_name}",
                    message=str(exc),
                )
                return acct_id, CollectionResult(evaluation_issues=(issue,))
            return acct_id, _collect_for_session(child_sm, scope)

        if pending_accounts:
            workers = min(scope.max_account_workers, len(pending_accounts))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(_scan_one_account, acct) for acct in pending_accounts]
                for fut in as_completed(futures):
                    acct_id, acct_col = fut.result()
                    with cp_lock:
                        all_resources.extend(acct_col.resources)
                        all_issues.extend(acct_col.evaluation_issues)
                        # Partial or failed collections must be retried on resume.
                        if not acct_col.evaluation_issues:
                            completed_hashes.add(_hash_account(acct_id))
                            checkpoint_resources.extend(acct_col.resources)
                        if scope.checkpoint_path is not None:
                            _save_checkpoint(
                                scope.checkpoint_path,
                                ScanCheckpoint(
                                    scope_fingerprint=fingerprint,
                                    completed_account_hashes=tuple(sorted(completed_hashes)),
                                    resources=tuple(checkpoint_resources),
                                    evaluation_issues=(),
                                ),
                            )

        account_label = (
            "localstack"
            if scope.use_localstack and len(target_accounts) == 1
            else f"aws-org-{len(target_accounts)}-accounts"
        )

    merged_resources = tuple(all_resources)
    merged_issues = tuple(all_issues)
    checks = (
        tuple(checks_override)
        if checks_override is not None
        else load_all_aws_checks(
            sensitive_ports=frozenset(scope.sensitive_ports),
            max_key_age_days=scope.max_key_age_days,
            custom_rules_dirs=scope.custom_rules_dirs,
        )
    )
    return _finalize_scan_result(
        provider=ProviderType.AWS,
        target_label=account_label,
        started=started,
        merged_resources=merged_resources,
        merged_issues=merged_issues,
        checks=checks,
        engine=engine,
        suppressions_path=suppressions_path,
        sensitive_ports=frozenset(scope.sensitive_ports),
    )


def run_kubernetes_scan(
    manifest_path: Path,
    *,
    cluster_name: str = "manifest-cluster",
    suppressions_path: Path | None = None,
    checks_override: Sequence[object] | None = None,
) -> tuple[ScanResult, dict[str, Resource]]:
    """Execute a read-only Kubernetes manifest scan and build score/compliance."""
    started = datetime.now(UTC)
    collection = KubernetesManifestCollector(manifest_path, cluster_name=cluster_name).collect()
    checks = tuple(checks_override) if checks_override is not None else load_all_kubernetes_checks()
    return _finalize_scan_result(
        provider=ProviderType.KUBERNETES,
        target_label=f"k8s:{cluster_name}",
        started=started,
        merged_resources=collection.resources,
        merged_issues=collection.evaluation_issues,
        checks=checks,
        engine=RiskEngine(),
        suppressions_path=suppressions_path,
        sensitive_ports=frozenset(),
    )


def run_k8s_cluster_scan(
    kubeconfig_path: Path,
    *,
    context_name: str | None = None,
    namespace: str | None = None,
    cluster_name: str | None = None,
    bearer_token: str | None = None,
    suppressions_path: Path | None = None,
    checks_override: Sequence[object] | None = None,
    http_get: object | None = None,
) -> tuple[ScanResult, dict[str, Resource]]:
    """Execute a strictly read-only live Kubernetes API scan using kubeconfig."""
    started = datetime.now(UTC)
    collection = KubernetesClusterCollector(
        kubeconfig_path,
        context_name=context_name,
        namespace=namespace,
        cluster_name=cluster_name,
        bearer_token=bearer_token,
        http_get=http_get,  # type: ignore[arg-type]
    ).collect()
    checks = tuple(checks_override) if checks_override is not None else load_all_kubernetes_checks()
    label_cluster = cluster_name or context_name or "live-cluster"
    return _finalize_scan_result(
        provider=ProviderType.KUBERNETES,
        target_label=f"k8s-cluster:{label_cluster}",
        started=started,
        merged_resources=collection.resources,
        merged_issues=collection.evaluation_issues,
        checks=checks,
        engine=RiskEngine(),
        suppressions_path=suppressions_path,
        sensitive_ports=frozenset(),
    )


def run_azure_scan(
    snapshot_path: Path,
    *,
    subscription_id: str = "sub-0000",
    suppressions_path: Path | None = None,
    checks_override: Sequence[object] | None = None,
) -> tuple[ScanResult, dict[str, Resource]]:
    """Execute a read-only Azure ARM / Resource Graph JSON snapshot scan."""
    started = datetime.now(UTC)
    collection = AzureSnapshotCollector(snapshot_path, subscription_id=subscription_id).collect()
    checks = tuple(checks_override) if checks_override is not None else load_all_azure_checks()
    return _finalize_scan_result(
        provider=ProviderType.AZURE,
        target_label=f"azure:{subscription_id}",
        started=started,
        merged_resources=collection.resources,
        merged_issues=collection.evaluation_issues,
        checks=checks,
        engine=RiskEngine(),
        suppressions_path=suppressions_path,
        sensitive_ports=frozenset(),
    )


def run_gcp_scan(
    snapshot_path: Path,
    *,
    project_id: str = "demo-project",
    suppressions_path: Path | None = None,
    checks_override: Sequence[object] | None = None,
) -> tuple[ScanResult, dict[str, Resource]]:
    """Execute a read-only GCP Cloud Asset Inventory JSON snapshot scan."""
    started = datetime.now(UTC)
    collection = GCPSnapshotCollector(snapshot_path, project_id=project_id).collect()
    checks = tuple(checks_override) if checks_override is not None else load_all_gcp_checks()
    return _finalize_scan_result(
        provider=ProviderType.GCP,
        target_label=f"gcp:{project_id}",
        started=started,
        merged_resources=collection.resources,
        merged_issues=collection.evaluation_issues,
        checks=checks,
        engine=RiskEngine(),
        suppressions_path=suppressions_path,
        sensitive_ports=frozenset(),
    )


def run_cross_layer_scan(
    scope: ScanScope,
    manifest_path: Path,
    *,
    cluster_name: str = "manifest-cluster",
    session_manager: AWSSessionManager | None = None,
    suppressions_path: Path | None = None,
) -> tuple[ScanResult, dict[str, Resource]]:
    """Scan both AWS and Kubernetes manifests and correlate cross-layer IRSA/Pod Identity paths."""
    started = datetime.now(UTC)
    sm = session_manager or AWSSessionManager(scope)
    aws_col = _collect_for_session(sm, scope)
    k8s_col = KubernetesManifestCollector(manifest_path, cluster_name=cluster_name).collect()

    merged_resources = (*aws_col.resources, *k8s_col.resources)
    merged_issues = (*aws_col.evaluation_issues, *k8s_col.evaluation_issues)
    aws_checks = load_all_aws_checks(
        sensitive_ports=frozenset(scope.sensitive_ports),
        max_key_age_days=scope.max_key_age_days,
        custom_rules_dirs=scope.custom_rules_dirs,
    )
    k8s_checks = load_all_kubernetes_checks()
    all_checks: tuple[object, ...] = (*aws_checks, *k8s_checks)

    account_label = "localstack" if scope.use_localstack else "aws"
    return _finalize_scan_result(
        provider=ProviderType.AWS,
        target_label=f"{account_label}+k8s:{cluster_name}",
        started=started,
        merged_resources=merged_resources,
        merged_issues=merged_issues,
        checks=all_checks,
        engine=RiskEngine(),
        suppressions_path=suppressions_path,
        sensitive_ports=frozenset(scope.sensitive_ports),
    )


def run_tfplan_scan(
    plan_path: Path,
    *,
    manifest_path: Path | None = None,
    cluster_name: str = "manifest-cluster",
    suppressions_path: Path | None = None,
    sensitive_ports: tuple[int, ...] = (22, 3389, 3306, 5432, 6379, 27017),
    custom_rules_dirs: tuple[Path, ...] = (),
) -> tuple[ScanResult, dict[str, Resource]]:
    """Scan a `terraform show -json` plan (and optional K8s manifests) before apply."""
    started = datetime.now(UTC)
    tf_col = TerraformPlanCollector(plan_path).collect()
    aws_checks = load_all_aws_checks(
        sensitive_ports=frozenset(sensitive_ports),
        custom_rules_dirs=custom_rules_dirs,
    )
    if manifest_path is not None:
        k8s_col = KubernetesManifestCollector(manifest_path, cluster_name=cluster_name).collect()
        merged_resources = (*tf_col.resources, *k8s_col.resources)
        merged_issues = (*tf_col.evaluation_issues, *k8s_col.evaluation_issues)
        checks: tuple[object, ...] = (*aws_checks, *load_all_kubernetes_checks())
        label = f"tfplan:{plan_path.name}+k8s:{cluster_name}"
    else:
        merged_resources = tf_col.resources
        merged_issues = tf_col.evaluation_issues
        checks = tuple(aws_checks)
        label = f"tfplan:{plan_path.name}"

    return _finalize_scan_result(
        provider=ProviderType.AWS,
        target_label=label,
        started=started,
        merged_resources=merged_resources,
        merged_issues=merged_issues,
        checks=checks,
        engine=RiskEngine(),
        suppressions_path=suppressions_path,
        sensitive_ports=frozenset(sensitive_ports),
    )


def _finalize_scan_result(
    *,
    provider: ProviderType,
    target_label: str,
    started: datetime,
    merged_resources: tuple[Resource, ...],
    merged_issues: tuple[EvaluationIssue, ...],
    checks: Sequence[object],
    engine: RiskEngine,
    suppressions_path: Path | None,
    sensitive_ports: frozenset[int],
) -> tuple[ScanResult, dict[str, Resource]]:
    raw_findings = evaluate_checks(merged_resources, checks)
    if suppressions_path is not None:
        active_suppressions, _ = load_suppression_entries(suppressions_path)
        raw_findings = apply_suppressions(raw_findings, active_suppressions)

    scored_findings = engine.score_findings(raw_findings, merged_resources)
    posture = engine.score_posture(
        scored_findings,
        evaluated_check_ids=[c.metadata.id for c in checks],  # type: ignore[attr-defined]
        resources=merged_resources,
        evaluation_issues=merged_issues,
    )
    compliance_summary = ComplianceEngine().evaluate(
        checks=checks,
        findings=scored_findings,
        resources=merged_resources,
        evaluation_issues=merged_issues,
    )
    attack_graph_summary = (
        AttackGraphBuilder(sensitive_ports=sensitive_ports).build(
            resources=merged_resources,
            findings=scored_findings,
        )
        if provider in {ProviderType.AWS, ProviderType.KUBERNETES}
        else None
    )

    completed = datetime.now(UTC)
    result = ScanResult(
        scan_id=f"scan-cs{uuid.uuid4().hex[:10]}",
        scanner_version=__version__,
        provider=provider,
        target_label=target_label,
        started_at=started,
        completed_at=completed,
        resources_scanned=len(merged_resources),
        score=posture,
        findings=scored_findings,
        evaluation_issues=merged_issues,
        compliance=compliance_summary,
        attack_graph=attack_graph_summary,
    )
    hashed = result.model_copy(update={"integrity_hash": result.compute_integrity_hash()})
    resources_by_uid = {r.uid: r for r in merged_resources}
    return hashed, resources_by_uid
