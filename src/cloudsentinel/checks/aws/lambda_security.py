"""Checks CS-AWS-LAMBDA-001 (public URL AuthType=NONE) and CS-AWS-LAMBDA-002 (admin role)."""

from __future__ import annotations

from cloudsentinel.checks.aws.iam_wildcard_admin import _find_wildcard_admin_statements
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

_PUBLIC_URL_METADATA = CheckMetadata(
    id="CS-AWS-LAMBDA-001",
    title="Lambda Function URL Allows Unauthenticated Public Access",
    provider=ProviderType.AWS,
    service="lambda",
    category="exposure",
    default_severity=Severity.HIGH,
    rationale=(
        "Lambda Function URLs configured with AuthType=NONE expose an internet-reachable "
        "HTTPS endpoint with zero IAM authentication, enabling abuse, denial-of-wallet, "
        "and unauthorized backend execution unless cryptographically verified in code."
    ),
    references=("https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html",),
    compliance={
        "AWS_FSBP": ("Lambda.1",),
        "NIST_800_53": ("AC-3", "IA-2"),
        "SOC2": ("CC6.1", "CC6.6"),
        "PCI_DSS_v4": ("8.3.1 (partial)",),
        "ISO_27001": ("A.8.5",),
    },
    mitre_attack=("T1190",),
    required_permissions=("lambda:ListFunctions", "lambda:GetFunctionUrlConfig"),
    false_positive_scenarios=(
        "Public webhook handlers that validate HMAC signatures inside handler code.",
    ),
)

_ADMIN_ROLE_METADATA = CheckMetadata(
    id="CS-AWS-LAMBDA-002",
    title="Lambda Execution Role Grants Administrative or Privilege-Escalation Rights",
    provider=ProviderType.AWS,
    service="lambda",
    category="identity_access",
    default_severity=Severity.HIGH,
    rationale=(
        "A Lambda function assuming an administrative IAM execution role turns any code, "
        "dependency, SSRF, or event-injection bug into full AWS account compromise."
    ),
    references=("https://docs.aws.amazon.com/lambda/latest/dg/lambda-intro-execution-role.html",),
    compliance={
        "AWS_FSBP": ("Lambda.2 (partial)",),
        "CIS_AWS_v3": ("1.16 (partial)",),
        "NIST_800_53": ("AC-6",),
        "SOC2": ("CC6.3",),
        "PCI_DSS_v4": ("7.2.2",),
        "ISO_27001": ("A.5.15",),
    },
    mitre_attack=("T1078.004", "T1098"),
    required_permissions=("lambda:ListFunctions", "iam:ListRoles", "iam:GetPolicyVersion"),
    false_positive_scenarios=(
        "Provisioning automation tagged AdminAutomation=true (MEDIUM confidence).",
    ),
)


class LambdaPublicUrlCheck:
    """Detects Lambda Function URLs with AuthType=NONE."""

    metadata: CheckMetadata = _PUBLIC_URL_METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AWS or resource.resource_type != "aws_lambda_function":
            return None

        attrs = resource.attributes
        if attrs.get("url_evaluated") is not True:
            return None

        fn_url = attrs.get("function_url")
        auth_type = str(attrs.get("auth_type") or "").upper()
        if not fn_url or auth_type != "NONE":
            return None

        fn_name = str(attrs.get("function_name") or resource.native_id)
        tags_lower = {k.strip().lower(): v.strip().lower() for k, v in resource.tags.items()}
        is_webhook = (
            tags_lower.get("webhookreceiver") == "true"
            or tags_lower.get("publicendpoint") == "true"
        )
        confidence = Confidence.MEDIUM if is_webhook else Confidence.HIGH
        fp_note = (
            "Tagged WebhookReceiver/PublicEndpoint; verify cryptographic webhook signature check."
            if is_webhook
            else None
        )

        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"Lambda function '{fn_name}' exposes an unauthenticated Function URL",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=confidence,
            evidence=(
                Evidence(
                    source_api="lambda:GetFunctionUrlConfig",
                    summary=f"Function URL {fn_url} has AuthType=NONE.",
                    raw_facts=redact_mapping(
                        {
                            "function_name": fn_name,
                            "function_url": fn_url,
                            "auth_type": auth_type,
                            "role_arn": attrs.get("role_arn"),
                        }
                    ),
                ),
            ),
            false_positive_note=fp_note,
            metadata=self.metadata,
        )


class LambdaAdminRoleCheck:
    """Detects Lambda functions bound to IAM roles with wildcard admin or privesc paths."""

    metadata: CheckMetadata = _ADMIN_ROLE_METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        if resource.provider != ProviderType.AWS or resource.resource_type != "aws_lambda_function":
            return None

        attrs = resource.attributes
        fn_name = str(attrs.get("function_name") or resource.native_id)
        role_arn = str(attrs.get("role_arn") or "")
        if not role_arn:
            return None

        roles = context.find_by_type("iam", "aws_iam_role")
        matched_role: Resource | None = None
        for r in roles:
            r_arn = str(r.attributes.get("arn") or "")
            if r_arn == role_arn or r.native_id == role_arn.split("/")[-1]:
                matched_role = r
                break

        if matched_role is None:
            return None

        wildcard_hits: list[str] = []
        for pol_list_key in ("attached_policies", "inline_policies"):
            for pol in matched_role.attributes.get(pol_list_key, []):
                if not isinstance(pol, dict):
                    continue
                if pol.get("arn") == "arn:aws:iam::aws:policy/AdministratorAccess":
                    wildcard_hits.append("AdministratorAccess")
                hits, _cond = _find_wildcard_admin_statements(pol.get("document"))
                if hits:
                    wildcard_hits.append(str(pol.get("policy_name") or pol.get("arn") or "inline"))

        privesc_hits = analyze_identity_privesc(matched_role)
        if not wildcard_hits and not privesc_hits:
            return None

        tags_lower = {k.strip().lower(): v.strip().lower() for k, v in resource.tags.items()}
        role_tags_lower = {
            k.strip().lower(): v.strip().lower() for k, v in matched_role.tags.items()
        }
        admin_auto = (
            tags_lower.get("adminautomation") == "true"
            or role_tags_lower.get("adminautomation") == "true"
        )
        confidence = Confidence.MEDIUM if admin_auto else Confidence.HIGH
        privesc_patterns = [p.vector_id for p in privesc_hits]

        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"Lambda '{fn_name}' uses over-privileged IAM role '{matched_role.name}'",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=confidence,
            evidence=(
                Evidence(
                    source_api="lambda:ListFunctions + iam:ListRoles",
                    summary=(
                        f"Execution role '{matched_role.name}' grants wildcard policies "
                        f"{wildcard_hits} and privilege-escalation vectors {privesc_patterns}."
                    ),
                    raw_facts=redact_mapping(
                        {
                            "function_name": fn_name,
                            "role_arn": role_arn,
                            "role_name": matched_role.name,
                            "wildcard_policies": wildcard_hits,
                            "privesc_patterns": privesc_patterns,
                        }
                    ),
                ),
            ),
            false_positive_note=(
                "Tagged AdminAutomation=true; verify strict IAM PermissionsBoundary is attached."
                if admin_auto
                else None
            ),
            metadata=self.metadata,
        )
