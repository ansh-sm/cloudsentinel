"""Check CS-AWS-IAM-007: Dormant (>90d unused) high-privilege IAM identities."""

from __future__ import annotations

from cloudsentinel.core.interfaces import EvaluationContext
from cloudsentinel.core.models import (
    CheckMetadata,
    Evidence,
    Finding,
    ProviderType,
    Resource,
    Severity,
)
from cloudsentinel.core.sanitizers import redact_mapping
from cloudsentinel.graph.privesc import analyze_unused_privileges

_METADATA = CheckMetadata(
    id="CS-AWS-IAM-007",
    title="Dormant High-Privilege IAM User or Role (>90 Days Unused)",
    provider=ProviderType.AWS,
    service="iam",
    category="identity_access",
    default_severity=Severity.MEDIUM,
    rationale=(
        "High-privilege IAM users and roles that have not authenticated or been assumed in over "
        "90 days represent stale attack surface that should be down-scoped or retired."
    ),
    references=(
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_finding-unused.html",
    ),
    compliance={
        "CIS_AWS_v3": ("1.12",),
        "AWS_FSBP": ("IAM.8 (partial)",),
        "NIST_800_53": ("AC-2(3)", "AC-6"),
        "SOC2": ("CC6.2 (partial)",),
        "ISO_27001": ("A.8.2 (partial)",),
    },
    mitre_attack=("T1078.004",),
    required_permissions=("iam:ListUsers", "iam:ListRoles", "iam:GetAccessKeyLastUsed"),
    false_positive_scenarios=(
        (
            "Disaster-recovery or break-glass roles intentionally kept inactive (>90d); "
            "always flagged at MEDIUM confidence because IAM LastUsed lacks action granularity."
        ),
    ),
)


class IAMUnusedPrivilegeCheck:
    """Detects IAM users/roles >30d old with broad/escalation privileges unused for >90d."""

    metadata: CheckMetadata = _METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AWS or resource.resource_type not in {
            "aws_iam_user",
            "aws_iam_role",
        }:
            return None

        assessment = analyze_unused_privileges(resource)
        if assessment is None:
            return None

        used_desc = (
            "never used"
            if assessment.days_since_last_used is None
            else f"last used {assessment.days_since_last_used}d ago"
        )
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=(
                f"Dormant high-privilege {assessment.identity_type.removeprefix('aws_iam_')} "
                f"'{resource.name}' ({used_desc})"
            ),
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=assessment.confidence,
            evidence=(
                Evidence(
                    source_api="iam:GetAccessKeyLastUsed / iam:ListRoles",
                    summary=(
                        f"Identity age={assessment.age_days}d ({used_desc}) with broad/escalation "
                        f"privileges: {', '.join(assessment.broad_privileges)}"
                    ),
                    raw_facts=redact_mapping(assessment.model_dump(mode="json")),
                ),
            ),
            false_positive_note=(
                "Verify whether this identity serves emergency/DR standby before revoking access."
            ),
            metadata=self.metadata,
        )
