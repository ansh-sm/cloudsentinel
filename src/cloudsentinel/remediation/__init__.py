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
from cloudsentinel.remediation.verifier import (
    FindingVerificationRecord,
    VerificationReport,
    VerificationStatus,
    verify_findings,
)

__all__ = [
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
    "TerraformRemediationGenerator",
    "VerificationReport",
    "VerificationStatus",
    "build_remediation_pr_draft",
    "run_preflight_checks",
    "verify_findings",
]
