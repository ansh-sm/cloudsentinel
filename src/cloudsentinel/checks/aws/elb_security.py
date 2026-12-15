"""Checks CS-AWS-ELB-001 (HTTP without HTTPS redirect) and CS-AWS-ELB-002 (weak TLS)."""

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

_HTTP_METADATA = CheckMetadata(
    id="CS-AWS-ELB-001",
    title="Application Load Balancer HTTP Listener Lacks HTTPS Redirect",
    provider=ProviderType.AWS,
    service="elbv2",
    category="data_protection",
    default_severity=Severity.MEDIUM,
    rationale=(
        "Plaintext HTTP ALB listeners serving application traffic instead of redirecting "
        "to HTTPS expose session tokens, credentials, and API payloads to passive eavesdropping."
    ),
    references=(
        "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/listener-update-rules.html",
    ),
    compliance={
        "CIS_AWS_v3": ("2.1.2 (partial)",),
        "AWS_FSBP": ("ELB.1",),
        "NIST_800_53": ("SC-8",),
        "SOC2": ("CC6.7",),
        "PCI_DSS_v4": ("4.2.1",),
        "ISO_27001": ("A.8.24",),
    },
    mitre_attack=("T1040",),
    required_permissions=(
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
    ),
    false_positive_scenarios=(
        "Port 80 listener with a 301/302 redirect action to HTTPS (excluded automatically).",
        "Internal-only ALBs behind an encrypted service mesh or VPN (MEDIUM confidence).",
    ),
)

_WEAK_TLS_METADATA = CheckMetadata(
    id="CS-AWS-ELB-002",
    title="Load Balancer Uses Deprecated TLS Security Policy (< TLS 1.2)",
    provider=ProviderType.AWS,
    service="elbv2",
    category="encryption",
    default_severity=Severity.HIGH,
    rationale=(
        "SSL/TLS security policies supporting TLS 1.0 or TLS 1.1 remain vulnerable to "
        "protocol downgrade attacks (BEAST, POODLE) and violate modern PCI/NIST mandates."
    ),
    references=(
        "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/create-https-listener.html",
    ),
    compliance={
        "AWS_FSBP": ("ELB.3", "ELB.8"),
        "NIST_800_53": ("SC-8", "SC-13"),
        "SOC2": ("CC6.7",),
        "PCI_DSS_v4": ("4.2.1",),
        "ISO_27001": ("A.8.24",),
    },
    mitre_attack=("T1040", "T1557"),
    required_permissions=(
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
    ),
    false_positive_scenarios=(
        "Internal ALBs isolated from the internet serving legacy telemetry clients (MEDIUM).",
    ),
)

_MODERN_TLS_MARKERS = ("TLS13", "TLS-1-2", "1-2-")


def _is_weak_ssl_policy(policy: str) -> bool:
    upper = policy.upper()
    if any(marker in upper for marker in _MODERN_TLS_MARKERS):
        return False
    return bool(policy.strip())


class ELBHttpListenerCheck:
    """Detects ALB HTTP listeners forwarding plaintext traffic without HTTPS redirect."""

    metadata: CheckMetadata = _HTTP_METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AWS or resource.resource_type != "aws_lb":
            return None

        attrs = resource.attributes
        if attrs.get("listeners_evaluated") is not True:
            return None
        if str(attrs.get("lb_type") or "").lower() != "application":
            return None

        bad_listeners: list[dict[str, Any]] = []
        for listener in attrs.get("listeners", []):
            if not isinstance(listener, dict):
                continue
            if str(listener.get("protocol") or "").upper() != "HTTP":
                continue
            if bool(listener.get("has_https_redirect")):
                continue
            bad_listeners.append(
                {
                    "port": listener.get("port"),
                    "protocol": listener.get("protocol"),
                }
            )

        if not bad_listeners:
            return None

        lb_name = str(attrs.get("lb_name") or resource.name or resource.native_id)
        is_internal = str(attrs.get("scheme") or "").lower() == "internal"
        confidence = Confidence.MEDIUM if is_internal else Confidence.HIGH
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"ALB '{lb_name}' serves plaintext HTTP listener without HTTPS redirect",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=confidence,
            evidence=(
                Evidence(
                    source_api="elasticloadbalancing:DescribeListeners",
                    summary=f"{len(bad_listeners)} HTTP listener(s) lack an HTTPS redirect.",
                    raw_facts=redact_mapping(
                        {
                            "lb_name": lb_name,
                            "scheme": attrs.get("scheme"),
                            "listeners": bad_listeners,
                        }
                    ),
                ),
            ),
            false_positive_note=(
                "ALB scheme is internal; verify whether private VPC mTLS/VPN terminates encryption."
                if is_internal
                else None
            ),
            metadata=self.metadata,
        )


class ELBWeakTlsPolicyCheck:
    """Detects HTTPS/TLS listeners configured with legacy < TLS 1.2 security policies."""

    metadata: CheckMetadata = _WEAK_TLS_METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AWS or resource.resource_type != "aws_lb":
            return None

        attrs = resource.attributes
        if attrs.get("listeners_evaluated") is not True:
            return None

        weak_listeners: list[dict[str, Any]] = []
        for listener in attrs.get("listeners", []):
            if not isinstance(listener, dict):
                continue
            proto = str(listener.get("protocol") or "").upper()
            policy = str(listener.get("ssl_policy") or "")
            if proto in {"HTTPS", "TLS"} and _is_weak_ssl_policy(policy):
                weak_listeners.append(
                    {"port": listener.get("port"), "protocol": proto, "ssl_policy": policy}
                )

        if not weak_listeners:
            return None

        lb_name = str(attrs.get("lb_name") or resource.name or resource.native_id)
        is_internal = str(attrs.get("scheme") or "").lower() == "internal"
        confidence = Confidence.MEDIUM if is_internal else Confidence.HIGH
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"Load balancer '{lb_name}' uses legacy TLS security policy (< TLS 1.2)",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=confidence,
            evidence=(
                Evidence(
                    source_api="elasticloadbalancing:DescribeListeners",
                    summary=f"{len(weak_listeners)} encrypted listener(s) allow legacy TLS < 1.2.",
                    raw_facts=redact_mapping(
                        {
                            "lb_name": lb_name,
                            "scheme": attrs.get("scheme"),
                            "listeners": weak_listeners,
                        }
                    ),
                ),
            ),
            false_positive_note=(
                "Internal load balancer; assess legacy client compatibility before cutover."
                if is_internal
                else None
            ),
            metadata=self.metadata,
        )
