"""Isolated sandbox remediation verification (LocalStack for AWS; dry-run/kubeconform for K8s)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, ConfigDict

from cloudsentinel.checks.aws import load_all_aws_checks
from cloudsentinel.checks.kubernetes import load_all_kubernetes_checks
from cloudsentinel.checks.registry import evaluate_checks
from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.interfaces import CheckPlugin
from cloudsentinel.core.models import (
    EvaluationIssue,
    EvaluationReason,
    Finding,
    ProviderType,
    RemediationPlan,
)
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text
from cloudsentinel.providers.aws.session import AWSSessionManager
from cloudsentinel.providers.kubernetes import KubernetesManifestCollector
from cloudsentinel.remediation.safety import SafetyPolicyError
from cloudsentinel.remediation.verifier import VerificationStatus, verify_findings
from cloudsentinel.scan_runner import _collect_for_session

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "localstack"})
_SANDBOX_KUBE_PREFIXES = (
    "kind-",
    "k3d-",
    "minikube",
    "docker-desktop",
    "rancher-desktop",
    "colima",
)
_TIMEOUT_S = 30


class SandboxCommandOutput(BaseModel):
    """Captured output from a sandbox validation command (terraform / kubeconform / kubectl)."""

    model_config = ConfigDict(frozen=True)

    returncode: int
    stdout: str = ""
    stderr: str = ""


SandboxCommandRunner = Callable[[Sequence[str], Path, int], SandboxCommandOutput]
AwsSandboxApplier = Callable[[Sequence[Finding], dict[str, RemediationPlan], Path, ScanScope], None]


class SandboxVerificationResult(BaseModel):
    """Outcome of applying and re-scanning fixes inside an isolated sandbox."""

    model_config = ConfigDict(frozen=True)

    provider: ProviderType
    sandbox_kind: str
    target_findings_checked: int
    fixed_count: int
    still_open_count: int
    could_not_verify_count: int
    regressions_found: tuple[Finding, ...] = ()
    regressions_count: int = 0
    validator_checks: tuple[str, ...] = ()
    evaluation_issues: tuple[EvaluationIssue, ...] = ()
    passed: bool


def _default_runner(argv: Sequence[str], cwd: Path, timeout_s: int) -> SandboxCommandOutput:
    completed = subprocess.run(  # noqa: S603
        list(argv),
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=False,
        timeout=timeout_s,
    )
    return SandboxCommandOutput(
        returncode=completed.returncode,
        stdout=completed.stdout,
        stderr=completed.stderr,
    )


def assert_sandbox_only_aws(scope: ScanScope) -> None:
    """Refuse any non-sandbox AWS target (`--aws` or non-loopback endpoint)."""
    if not scope.use_localstack or not scope.endpoint_url:
        raise SafetyPolicyError(
            "Verified remediation (--verify) only runs in an isolated sandbox and refuses "
            "real AWS accounts."
        )
    parsed = urlparse(scope.endpoint_url)
    host = (parsed.hostname or "").strip().lower()
    if host not in _LOOPBACK_HOSTS:
        raise SafetyPolicyError(
            f"Refused non-sandbox AWS endpoint host '{host}' for --verify "
            "(loopback/LocalStack only)."
        )


def assert_sandbox_only_k8s_context(context_name: str | None) -> None:
    """Refuse non-local/production Kubernetes contexts during sandbox verification."""
    if not context_name:
        return
    norm = context_name.strip().lower()
    if not any(norm.startswith(prefix) for prefix in _SANDBOX_KUBE_PREFIXES):
        raise SafetyPolicyError(
            f"Refused Kubernetes context '{sanitize_terminal_text(context_name)}' for --verify "
            "(only local kind/k3d/minikube/docker-desktop sandboxes permitted)."
        )


def _deep_merge_k8s_patch(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """Merge a remediation patch into a Kubernetes resource dict by container name when present."""
    merged = dict(base)
    for key, val in patch.items():
        if (
            key == "containers"
            and isinstance(val, list)
            and isinstance(base.get("containers"), list)
        ):
            by_name: dict[str, dict[str, Any]] = {
                str(c.get("name")): dict(c)
                for c in base["containers"]
                if isinstance(c, dict) and c.get("name")
            }
            for patch_c in val:
                if not isinstance(patch_c, dict) or not patch_c.get("name"):
                    continue
                cname = str(patch_c["name"])
                if cname in by_name:
                    by_name[cname] = _deep_merge_k8s_patch(by_name[cname], patch_c)
                else:
                    by_name[cname] = dict(patch_c)
            order = [
                str(c.get("name"))
                for c in base["containers"]
                if isinstance(c, dict) and c.get("name")
            ]
            merged["containers"] = [by_name[n] for n in order if n in by_name]
        elif isinstance(val, dict) and isinstance(base.get(key), dict):
            merged[key] = _deep_merge_k8s_patch(base[key], val)
        else:
            merged[key] = val
    return merged


def _extract_k8s_patch_docs(plan_code: str) -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    for loaded in yaml.safe_load_all(plan_code):
        if isinstance(loaded, dict) and loaded.get("kind"):
            docs.append(loaded)
    return docs


def _apply_k8s_plans_to_cloned_dir(
    sandbox_dir: Path,
    source_path: Path,
    plans: dict[str, RemediationPlan],
) -> None:
    if source_path.is_file():
        files = [source_path]
        base_dir = source_path.parent
    else:
        base_dir = source_path
        files = sorted(
            p for p in source_path.rglob("*") if p.is_file() and p.suffix in {".yaml", ".yml"}
        )

    patch_docs: list[dict[str, Any]] = []
    for plan in plans.values():
        patch_docs.extend(_extract_k8s_patch_docs(plan.code))

    for src_file in files:
        rel = src_file.relative_to(base_dir)
        dst = sandbox_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        raw_docs = list(yaml.safe_load_all(src_file.read_text(encoding="utf-8")))
        updated_docs: list[Any] = []
        for doc in raw_docs:
            if not isinstance(doc, dict):
                updated_docs.append(doc)
                continue
            meta_raw = doc.get("metadata")
            meta: dict[str, Any] = meta_raw if isinstance(meta_raw, dict) else {}
            kind = str(doc.get("kind", ""))
            name = str(meta.get("name", ""))
            ns = str(meta.get("namespace", "default"))
            cur = doc
            for pdoc in patch_docs:
                pmeta_raw = pdoc.get("metadata")
                pmeta: dict[str, Any] = pmeta_raw if isinstance(pmeta_raw, dict) else {}
                if (
                    str(pdoc.get("kind", "")) == kind
                    and str(pmeta.get("name", "")) == name
                    and str(pmeta.get("namespace", "default")) == ns
                ):
                    cur = _deep_merge_k8s_patch(cur, pdoc)
            updated_docs.append(cur)
        dst.write_text(yaml.safe_dump_all(updated_docs, sort_keys=False), encoding="utf-8")


def verify_k8s_remediations_in_sandbox(
    findings: Sequence[Finding],
    plans: dict[str, RemediationPlan],
    manifest_path: Path,
    *,
    cluster_name: str = "sandbox-k8s",
    kube_context: str | None = None,
    which: Callable[[str], str | None] = shutil.which,
    command_runner: SandboxCommandRunner | None = None,
) -> SandboxVerificationResult:
    """Apply K8s fixes inside an isolated temp sandbox, run schema/dry-run checks, and re-scan."""
    assert_sandbox_only_k8s_context(kube_context)
    runner = command_runner or _default_runner
    target_uids = {f.resource.uid for f in findings}
    target_pairs = {(f.check_id, f.resource.uid) for f in findings}

    # Baseline scan before patching to catch any regression on target resources
    before_col = KubernetesManifestCollector(manifest_path, cluster_name=cluster_name).collect()
    k8s_checks = load_all_kubernetes_checks()
    before_findings = evaluate_checks(
        [r for r in before_col.resources if r.uid in target_uids],
        k8s_checks,
    )
    before_pairs = {(f.check_id, f.resource.uid) for f in before_findings}

    checks_log: list[str] = []
    issues: list[EvaluationIssue] = list(before_col.evaluation_issues)
    hard_fail_validator = False

    with tempfile.TemporaryDirectory(prefix="cs-k8s-verify-") as tmp:
        sandbox_dir = Path(tmp)
        _apply_k8s_plans_to_cloned_dir(sandbox_dir, manifest_path, plans)

        kubeconform_bin = which("kubeconform")
        if kubeconform_bin:
            out = runner((kubeconform_bin, "-strict", "-summary", "."), sandbox_dir, _TIMEOUT_S)
            if out.returncode == 0:
                checks_log.append("kubeconform: pass")
            else:
                hard_fail_validator = True
                checks_log.append("kubeconform: fail")
                issues.append(
                    EvaluationIssue(
                        collector="sandbox.kubeconform",
                        reason=EvaluationReason.API_ERROR,
                        message=(
                            f"kubeconform failed: {redact_sensitive_text(out.stderr.strip())[:200]}"
                        ),
                    )
                )
        else:
            checks_log.append("kubeconform: skipped (binary not installed)")

        if kube_context:
            kubectl_bin = which("kubectl")
            if kubectl_bin:
                out = runner(
                    (
                        kubectl_bin,
                        "apply",
                        "--dry-run=server",
                        "--context",
                        kube_context,
                        "-R",
                        "-f",
                        ".",
                    ),
                    sandbox_dir,
                    _TIMEOUT_S,
                )
                if out.returncode == 0:
                    checks_log.append(f"kubectl --dry-run=server ({kube_context}): pass")
                else:
                    hard_fail_validator = True
                    checks_log.append(f"kubectl --dry-run=server ({kube_context}): fail")
                    issues.append(
                        EvaluationIssue(
                            collector="sandbox.kubectl",
                            reason=EvaluationReason.API_ERROR,
                            message=(
                                f"kubectl server dry-run failed: "
                                f"{redact_sensitive_text(out.stderr.strip())[:200]}"
                            ),
                        )
                    )
            else:
                hard_fail_validator = True
                issues.append(
                    EvaluationIssue(
                        collector="sandbox.kubectl",
                        reason=EvaluationReason.NOT_SUPPORTED,
                        message="--kube-context specified but 'kubectl' CLI is not installed.",
                    )
                )

        # Re-scan ONLY affected resources in isolated sandbox
        after_col = KubernetesManifestCollector(sandbox_dir, cluster_name=cluster_name).collect()
        issues.extend(after_col.evaluation_issues)
        affected_resources = [r for r in after_col.resources if r.uid in target_uids]
        after_findings = evaluate_checks(affected_resources, k8s_checks)
        checks_log.append(f"k8s-rescan ({len(affected_resources)} affected resources): done")

    after_pairs = {(f.check_id, f.resource.uid) for f in after_findings}
    fixed_count = sum(1 for pair in target_pairs if pair not in after_pairs)
    still_open_count = sum(1 for pair in target_pairs if pair in after_pairs)
    regressions = tuple(
        f for f in after_findings if (f.check_id, f.resource.uid) not in before_pairs
    )
    could_not_verify = len(findings) if hard_fail_validator and still_open_count == 0 else 0
    if could_not_verify:
        fixed_count = 0

    passed = (
        fixed_count == len(findings)
        and still_open_count == 0
        and could_not_verify == 0
        and len(regressions) == 0
        and not hard_fail_validator
    )
    return SandboxVerificationResult(
        provider=ProviderType.KUBERNETES,
        sandbox_kind="k8s_manifest_sandbox",
        target_findings_checked=len(findings),
        fixed_count=fixed_count,
        still_open_count=still_open_count,
        could_not_verify_count=could_not_verify,
        regressions_found=regressions,
        regressions_count=len(regressions),
        validator_checks=tuple(checks_log),
        evaluation_issues=tuple(issues),
        passed=passed,
    )


def verify_aws_remediations_in_sandbox(
    findings: Sequence[Finding],
    plans: dict[str, RemediationPlan],
    scope: ScanScope,
    *,
    session_manager: AWSSessionManager | None = None,
    sandbox_applier: AwsSandboxApplier | None = None,
    which: Callable[[str], str | None] = shutil.which,
    command_runner: SandboxCommandRunner | None = None,
    allow_unsafe_inprocess_sandbox: bool = False,
) -> SandboxVerificationResult:
    """Validate generated Terraform fixes, apply in AWS sandbox, and re-scan affected resources."""
    if not allow_unsafe_inprocess_sandbox:
        assert_sandbox_only_aws(scope)
    if not findings:
        return SandboxVerificationResult(
            provider=ProviderType.AWS,
            sandbox_kind="localstack_sandbox",
            target_findings_checked=0,
            fixed_count=0,
            still_open_count=0,
            could_not_verify_count=0,
            passed=True,
        )

    runner = command_runner or _default_runner
    checks_log: list[str] = []
    issues: list[EvaluationIssue] = []

    target_services = tuple(sorted({f.resource.service for f in findings}))
    target_regions = tuple(
        sorted({f.resource.region for f in findings if f.resource.region != "global"})
    ) or tuple(scope.regions)
    targeted_scope = scope.model_copy(
        update={"services": target_services, "regions": target_regions}
    )
    target_uids = {f.resource.uid for f in findings}

    sm = session_manager or AWSSessionManager(targeted_scope)
    all_checks = load_all_aws_checks(
        sensitive_ports=frozenset(targeted_scope.sensitive_ports),
        max_key_age_days=targeted_scope.max_key_age_days,
        custom_rules_dirs=targeted_scope.custom_rules_dirs,
    )
    before_col = _collect_for_session(sm, targeted_scope)
    before_findings = evaluate_checks(
        [r for r in before_col.resources if r.uid in target_uids],
        all_checks,
    )
    before_pairs = {(f.check_id, f.resource.uid) for f in before_findings}

    with tempfile.TemporaryDirectory(prefix="cs-aws-verify-") as tmp:
        sandbox_dir = Path(tmp)
        for idx, (fid, plan) in enumerate(sorted(plans.items()), start=1):
            (sandbox_dir / f"fix_{idx}_{fid}.tf").write_text(plan.code, encoding="utf-8")

        tf_bin = which("terraform")
        if tf_bin:
            fmt_out = runner((tf_bin, "fmt", "-check"), sandbox_dir, _TIMEOUT_S)
            checks_log.append(
                f"terraform fmt -check: {'pass' if fmt_out.returncode == 0 else 'warn'}"
            )
        else:
            checks_log.append("terraform: skipped (binary not installed)")

        if sandbox_applier is not None:
            sandbox_applier(findings, plans, sandbox_dir, targeted_scope)
            checks_log.append("sandbox-applier: executed")
        else:
            checks_log.append("sandbox-applier: none (dry re-scan only)")

    report = verify_findings(findings, targeted_scope, session_manager=sm)
    after_col = _collect_for_session(sm, targeted_scope)
    after_findings = evaluate_checks(
        [r for r in after_col.resources if r.uid in target_uids],
        [c for c in all_checks if isinstance(c, CheckPlugin)],
    )
    regressions = tuple(
        f for f in after_findings if (f.check_id, f.resource.uid) not in before_pairs
    )
    issues.extend(report.evaluation_issues)
    checks_log.append(f"aws-rescan ({', '.join(target_services)}): done")

    passed = (
        report.fixed_count == len(findings)
        and report.still_open_count == 0
        and report.could_not_verify_count == 0
        and len(regressions) == 0
    )
    if all(r.status != VerificationStatus.FIXED for r in report.records):
        passed = False

    return SandboxVerificationResult(
        provider=ProviderType.AWS,
        sandbox_kind="moto_sandbox" if allow_unsafe_inprocess_sandbox else "localstack_sandbox",
        target_findings_checked=len(findings),
        fixed_count=report.fixed_count,
        still_open_count=report.still_open_count,
        could_not_verify_count=report.could_not_verify_count,
        regressions_found=regressions,
        regressions_count=len(regressions),
        validator_checks=tuple(checks_log),
        evaluation_issues=tuple(issues),
        passed=passed,
    )
