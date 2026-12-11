"""Check CS-AWS-IAM-004: IAM user access keys active longer than max age (90 days)."""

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

DEFAULT_MAX_KEY_AGE_DAYS = 90

_METADATA = CheckMetadata(
    id="CS-AWS-IAM-004",
    title="IAM User Access Key Older Than 90 Days",
    provider=ProviderType.AWS,
    service="iam",
    category="identity_access",
    default_severity=Severity.MEDIUM,
    rationale=(
        "Long-lived static IAM access keys increase the blast radius and dwell time if developer "
        "workstations, CI runners, or .env files are compromised. Rotate keys <= 90 days or move "
        "to short-lived IAM roles / OIDC."
    ),
    references=(
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
    ),
    compliance={
        "CIS_AWS_v3": ("1.14",),
        "PCI_DSS_v4": ("8.3.9 (partial)",),
        "NIST_800_53": ("AC-2", "IA-5"),
        "SOC2": ("CC6.2",),
    },
    mitre_attack=("T1078.004",),
    required_permissions=("iam:ListUsers", "iam:ListAccessKeys"),
    false_positive_scenarios=(
        "Inactive access keys (Status=Inactive) cannot authenticate and are excluded.",
        (
            "Dedicated CI/CD service accounts without console access tagged Purpose=ci "
            "(LOW confidence)."
        ),
    ),
)


class IAMAccessKeyAgeCheck:
    """Flags active IAM access keys whose age exceeds max_age_days (default 90)."""

    metadata: CheckMetadata = _METADATA

    def __init__(self, max_age_days: int = DEFAULT_MAX_KEY_AGE_DAYS) -> None:
        self._max_age_days = max_age_days

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AWS or resource.resource_type != "aws_iam_user":
            return None
        if resource.attributes.get("access_keys_evaluated") is not True:
            return None

        stale_keys = [
            k
            for k in resource.attributes.get("access_keys", [])
            if isinstance(k, dict)
            and str(k.get("status", "")).lower() == "active"
            and isinstance(k.get("age_days"), int)
            and k["age_days"] > self._max_age_days
        ]
        if not stale_keys:
            return None

        is_service_acct = resource.attributes.get(
            "has_console_access"
        ) is False and resource.tags.get("Purpose", "").strip().lower() in {
            "ci",
            "automation",
            "service",
        }
        confidence = Confidence.LOW if is_service_acct else Confidence.HIGH
        fp_note = (
            "Programmatic service account tagged Purpose=ci/automation; migrate to OIDC roles."
            if is_service_acct
            else None
        )
        max_seen = max(int(k["age_days"]) for k in stale_keys)

        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"IAM user '{resource.name}' has active access key(s) > {self._max_age_days}d",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=confidence,
            evidence=(
                Evidence(
                    source_api="iam:ListAccessKeys",
                    summary=(
                        f"{len(stale_keys)} active key(s) > {self._max_age_days} days "
                        f"(oldest {max_seen}d)."
                    ),
                    raw_facts=redact_mapping(
                        {
                            "max_age_days": self._max_age_days,
                            "stale_keys": stale_keys,
                        }
                    ),
                ),
            ),
            false_positive_note=fp_note,
            metadata=self.metadata,
        )
