"""Check CS-AWS-IAM-006: IAM privilege-escalation patterns (PassRole, policy attach, versions)."""

from __future__ import annotations

from cloudsentinel.core.interfaces import EvaluationContext
from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    Evidence,
    Finding,
    ProviderType,
    Resource,
    Severity,
)
from cloudsentinel.core.sanitizers import redact_mapping
from cloudsentinel.graph.privesc import analyze_identity_privesc

_METADATA = CheckMetadata(
    id="CS-AWS-IAM-006",
    title="IAM Identity Holds Privilege-Escalation Permissions",
    provider=ProviderType.AWS,
    service="iam",
    category="identity_access",
    default_severity=Severity.HIGH,
    rationale=(
        "IAM users or roles holding combinations such as iam:PassRole + compute creation, "
        "iam:Attach*Policy, iam:CreatePolicyVersion, or iam:UpdateAssumeRolePolicy can escalate "
        "themselves to full administrative privileges in the AWS account."
    ),
    references=("https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",),
    compliance={
        "CIS_AWS_v3": ("1.16 (partial)",),
        "AWS_FSBP": ("IAM.1 (partial)",),
        "NIST_800_53": ("AC-6", "AC-6(1)"),
        "SOC2": ("CC6.3 (partial)",),
        "PCI_DSS_v4": ("7.2.2 (partial)",),
        "ISO_27001": ("A.8.2 (partial)",),
    },
    mitre_attack=("T1078.004", "T1098"),
    required_permissions=(
        "iam:ListUsers",
        "iam:ListRoles",
        "iam:ListAttachedUserPolicies",
        "iam:ListAttachedRolePolicies",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
    ),
    false_positive_scenarios=(
        (
            "Deployment/infrastructure automation roles scoped via Condition keys such as "
            "iam:PassedToService or Permission Boundaries (flagged at MEDIUM confidence)."
        ),
    ),
)


class IAMPrivilegeEscalationCheck:
    """Detects privilege-escalation permission combinations on IAM users and roles."""

    metadata: CheckMetadata = _METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AWS or resource.resource_type not in {
            "aws_iam_user",
            "aws_iam_role",
        }:
            return None

        vectors = analyze_identity_privesc(resource)
        if not vectors:
            return None

        top = max(
            vectors,
            key=lambda v: (
                {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}[v.severity.value],
                1 if v.confidence == Confidence.HIGH else 0,
            ),
        )
        caveats = [v.caveat for v in vectors if v.caveat]
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=(
                f"IAM {resource.resource_type.removeprefix('aws_iam_')} '{resource.name}' "
                f"allows privilege escalation ({', '.join(v.vector_id for v in vectors)})"
            ),
            resource=resource.to_ref(),
            severity=top.severity,
            confidence=top.confidence,
            evidence=tuple(
                Evidence(
                    source_api="iam:GetPolicyVersion",
                    summary=f"{v.vector_id}: {v.title} ({', '.join(v.matched_actions)})",
                    raw_facts=redact_mapping(
                        {
                            "vector_id": v.vector_id,
                            "matched_actions": list(v.matched_actions),
                            "target_resources": list(v.target_resources),
                        }
                    ),
                )
                for v in vectors
            ),
            false_positive_note=" ".join(caveats) if caveats else None,
            metadata=self.metadata,
        )
