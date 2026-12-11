"""Check CS-AWS-IAM-005: IAM policy permits wildcard admin (`Action: *` on `Resource: *`)."""

from __future__ import annotations

from typing import Any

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

_METADATA = CheckMetadata(
    id="CS-AWS-IAM-005",
    title="IAM Policy Grants Wildcard Administrative Privileges (*:*)",
    provider=ProviderType.AWS,
    service="iam",
    category="identity_access",
    default_severity=Severity.HIGH,
    rationale=(
        "Customer-managed or inline IAM policies granting Effect=Allow with Action '*' (or '*:*') "
        "on Resource '*' violate least privilege and allow full account takeover."
    ),
    references=("https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",),
    compliance={
        "CIS_AWS_v3": ("1.16",),
        "AWS_FSBP": ("IAM.1",),
        "NIST_800_53": ("AC-6",),
        "SOC2": ("CC6.3",),
    },
    mitre_attack=("T1078.004", "T1098"),
    required_permissions=("iam:ListPolicies", "iam:GetPolicyVersion", "iam:ListUserPolicies"),
    false_positive_scenarios=(
        (
            "Unattached customer-managed policies (AttachmentCount=0) carry lower immediate risk "
            "(MEDIUM confidence)."
        ),
        (
            "Wildcard statements gated by strict Condition constraints such as aws:PrincipalOrgID "
            "(MEDIUM confidence)."
        ),
    ),
)


def _as_str_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [str(v).strip() for v in val]
    if val is None:
        return []
    return [str(val).strip()]


def _find_wildcard_admin_statements(doc: Any) -> tuple[list[dict[str, Any]], bool]:
    """Return (matching_statements, all_have_conditions)."""
    if not isinstance(doc, dict):
        return [], False
    raw_stmts = doc.get("Statement", [])
    stmts = raw_stmts if isinstance(raw_stmts, list) else [raw_stmts]
    matches: list[dict[str, Any]] = []
    for stmt in stmts:
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "")).strip() != "Allow":
            continue
        actions = _as_str_list(stmt.get("Action"))
        resources = _as_str_list(stmt.get("Resource"))
        if any(a in {"*", "*:*"} for a in actions) and "*" in resources:
            matches.append(
                {
                    "sid": stmt.get("Sid"),
                    "has_condition": bool(stmt.get("Condition")),
                }
            )
    if not matches:
        return [], False
    return matches, all(m["has_condition"] for m in matches)


class IAMWildcardAdminPolicyCheck:
    """Detects customer-managed (`aws_iam_policy`) and inline user wildcard admin policies."""

    metadata: CheckMetadata = _METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AWS:
            return None

        if resource.resource_type == "aws_iam_policy":
            if resource.attributes.get("policy_evaluated") is not True:
                return None
            matches, conditioned = _find_wildcard_admin_statements(
                resource.attributes.get("document")
            )
            if not matches:
                return None
            att_count = int(resource.attributes.get("attachment_count", 0))
            confidence = Confidence.MEDIUM if (att_count == 0 or conditioned) else Confidence.HIGH
            notes: list[str] = []
            if att_count == 0:
                notes.append("Policy currently has AttachmentCount=0.")
            if conditioned:
                notes.append(
                    "Allow statement includes Condition block; verify scope is sufficient."
                )
            return Finding(
                finding_id=Finding.compute_id(self.metadata.id, resource.uid),
                check_id=self.metadata.id,
                title=f"Customer IAM policy '{resource.name}' grants full '*:*' admin privileges",
                resource=resource.to_ref(),
                severity=self.metadata.default_severity,
                confidence=confidence,
                evidence=(
                    Evidence(
                        source_api="iam:GetPolicyVersion",
                        summary=(
                            f"{len(matches)} wildcard '*:*' Allow statement(s) "
                            f"(attachments={att_count})."
                        ),
                        raw_facts=redact_mapping(
                            {"statements": matches, "attachment_count": att_count}
                        ),
                    ),
                ),
                false_positive_note=" ".join(notes) if notes else None,
                metadata=self.metadata,
            )

        if resource.resource_type == "aws_iam_user":
            inline_hits: list[dict[str, Any]] = []
            all_cond = True
            for inline in resource.attributes.get("inline_policies", []):
                if not isinstance(inline, dict):
                    continue
                matches, conditioned = _find_wildcard_admin_statements(inline.get("document"))
                if matches:
                    inline_hits.append(
                        {"policy_name": str(inline.get("policy_name", "")), "count": len(matches)}
                    )
                    if not conditioned:
                        all_cond = False
            if not inline_hits:
                return None
            confidence = Confidence.MEDIUM if all_cond else Confidence.HIGH
            return Finding(
                finding_id=Finding.compute_id(self.metadata.id, resource.uid),
                check_id=self.metadata.id,
                title=f"IAM user '{resource.name}' has inline wildcard '*:*' admin policy",
                resource=resource.to_ref(),
                severity=self.metadata.default_severity,
                confidence=confidence,
                evidence=(
                    Evidence(
                        source_api="iam:GetUserPolicy",
                        summary=f"Inline wildcard '*:*' policy attached to user '{resource.name}'.",
                        raw_facts=redact_mapping({"inline_policies": inline_hits}),
                    ),
                ),
                false_positive_note=(
                    "Inline policy has Condition guardrails; confirm least-privilege intent."
                    if all_cond
                    else None
                ),
                metadata=self.metadata,
            )

        return None
