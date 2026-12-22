"""Remediation engine, preflight checks, safety rails, PR automation, and verification."""

from cloudsentinel.remediation.engine import TerraformRemediationGenerator
from cloudsentinel.remediation.k8s_engine import KubernetesRemediationGenerator
from cloudsentinel.remediation.pr_builder import (
    GitHubPrClient,
    GitLabMrClient,
    PrCreateResult,
    RemediationPrDraft,
    build_remediation_pr_draft,
)
from cloudsentinel.remediation.preflight import run_preflight_checks
from cloudsentinel.remediation.safety import (
    RemediationAllowList,
    RemediationAuditEvent,
    RemediationAuditLogger,
    SafePatchExecutor,
    SafetyPolicyError,
)
from cloudsentinel.remediation.sandbox import (
    AwsSandboxApplier,
    SandboxCommandOutput,
    SandboxCommandRunner,
    SandboxVerificationResult,
    assert_sandbox_only_aws,
    assert_sandbox_only_k8s_context,
    verify_aws_remediations_in_sandbox,
    verify_k8s_remediations_in_sandbox,
)
from cloudsentinel.remediation.verifier import (
    FindingVerificationRecord,
    VerificationReport,
    VerificationStatus,
    verify_findings,
)

__all__ = [
    "AwsSandboxApplier",
    "FindingVerificationRecord",
    "GitHubPrClient",
    "GitLabMrClient",
    "KubernetesRemediationGenerator",
    "PrCreateResult",
    "RemediationAllowList",
    "RemediationAuditEvent",
    "RemediationAuditLogger",
    "RemediationPrDraft",
    "SafePatchExecutor",
    "SafetyPolicyError",
    "SandboxCommandOutput",
    "SandboxCommandRunner",
    "SandboxVerificationResult",
    "TerraformRemediationGenerator",
    "VerificationReport",
    "VerificationStatus",
    "assert_sandbox_only_aws",
    "assert_sandbox_only_k8s_context",
    "build_remediation_pr_draft",
    "run_preflight_checks",
    "verify_aws_remediations_in_sandbox",
    "verify_findings",
    "verify_k8s_remediations_in_sandbox",
]
