"""Check CS-AWS-IAM-001: IAM users with console access and no MFA."""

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

_METADATA = CheckMetadata(
    id="CS-AWS-IAM-001",
    title="IAM user with console access lacks MFA",
    provider=ProviderType.AWS,
    service="iam",
    category="identity_access",
    default_severity=Severity.HIGH,
    rationale=(
        "IAM users with AWS Management Console password access and no MFA device are vulnerable "
        "to credential stuffing, phishing, and password reuse attacks."
    ),
    references=("https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html",),
    compliance={
        "CIS_AWS_v3": ("1.10",),
        "AWS_FSBP": ("IAM.5",),
        "SOC2": ("CC6.1 (partial)",),
        "PCI_DSS_v4": ("8.4.2",),
        "NIST_800_53": ("IA-2", "IA-2(1)"),
        "ISO_27001": ("A.8.5 (partial)",),
    },
    mitre_attack=("T1078.004",),
    required_permissions=("iam:ListUsers", "iam:GetLoginProfile", "iam:ListMFADevices"),
    false_positive_scenarios=(
        "Programmatic-only IAM users without a login profile (has_console_access=False).",
        "Users authenticating exclusively via AWS IAM Identity Center (SSO) / external SAML IdP.",
        (
            "Documented break-glass emergency accounts tagged BreakGlass=true "
            "(flagged at LOW confidence)."
        ),
    ),
)


def _is_break_glass(resource: Resource) -> bool:
    for key, val in resource.tags.items():
        k = key.strip().lower()
        v = val.strip().lower()
        if k in {"breakglass", "break_glass", "break-glass"} and v in {"true", "yes", "1"}:
            return True
        if k in {"purpose", "role"} and "break-glass" in v:
            return True
    return False


class IAMConsoleUserMFACheck:
    """Detects IAM users with console login profiles and zero MFA devices."""

    metadata: CheckMetadata = _METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AWS or resource.resource_type != "aws_iam_user":
            return None

        has_console = resource.attributes.get("has_console_access")
        mfa_enabled = resource.attributes.get("mfa_enabled")

        # Do not silently treat AccessDenied/unknown fields as compliant.
        if has_console is not True or mfa_enabled is not False:
            return None

        break_glass = _is_break_glass(resource)
        confidence = Confidence.LOW if break_glass else Confidence.HIGH
        severity = Severity.MEDIUM if break_glass else self.metadata.default_severity
        fp_note = (
            "User is tagged as a break-glass emergency account; verify compensating controls "
            "and vault storage for credentials."
            if break_glass
            else None
        )

        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=self.metadata.title,
            resource=resource.to_ref(),
            severity=severity,
            confidence=confidence,
            evidence=(
                Evidence(
                    source_api="iam:GetLoginProfile + iam:ListMFADevices",
                    summary=(
                        f"IAM user '{resource.name}' has a console login profile and 0 MFA devices"
                    ),
                    raw_facts=redact_mapping(
                        {
                            "user_name": resource.name,
                            "has_console_access": has_console,
                            "mfa_devices": resource.attributes.get("mfa_devices", []),
                        }
                    ),
                ),
            ),
            false_positive_note=fp_note,
            metadata=self.metadata,
        )
