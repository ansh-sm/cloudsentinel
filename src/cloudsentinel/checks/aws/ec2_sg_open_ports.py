"""Check CS-AWS-EC2-001: Security groups open to 0.0.0.0/0 or ::/0 on sensitive ports."""

from __future__ import annotations

from typing import Any

from cloudsentinel.core.interfaces import EvaluationContext
from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    Evidence,
    ExposureLevel,
    Finding,
    ProviderType,
    Resource,
    Severity,
)
from cloudsentinel.core.sanitizers import redact_mapping

DEFAULT_SENSITIVE_PORTS: frozenset[int] = frozenset(
    {
        22,  # SSH
        3389,  # RDP
        3306,  # MySQL / MariaDB
        5432,  # PostgreSQL
        6379,  # Redis
        27017,  # MongoDB
        1433,  # MSSQL
        1521,  # Oracle DB
        5900,  # VNC
        9200,  # Elasticsearch
    }
)

_METADATA = CheckMetadata(
    id="CS-AWS-EC2-001",
    title="Security group allows unrestricted ingress on sensitive ports",
    provider=ProviderType.AWS,
    service="ec2",
    category="network_exposure",
    default_severity=Severity.HIGH,
    rationale=(
        "Exposing administrative (SSH/RDP) or database ports or all-ports (-1) to 0.0.0.0/0 "
        "or ::/0 permits internet-wide brute-force, credential-stuffing, and service exploitation. "
        "Standard HTTP/HTTPS web ports (80/443) are intentionally excluded by default."
    ),
    references=("https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html",),
    compliance={
        "CIS_AWS_v3": ("5.2", "5.3"),
        "AWS_FSBP": ("EC2.19",),
        "SOC2": ("CC6.6 (partial)",),
        "PCI_DSS_v4": ("1.2.1", "1.3.1"),
        "NIST_800_53": ("AC-4", "SC-7"),
        "ISO_27001": ("A.8.20 (partial)",),
    },
    mitre_attack=("T1190", "T1133"),
    required_permissions=(
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeInstances",
    ),
    false_positive_scenarios=(
        "Public web load balancers opening only ports 80/443 (excluded by default).",
        "Security group is unattached to any ENI or instance (flagged at LOW confidence).",
        (
            "Security group is attached only to private-IP ENIs inside a private subnet "
            "(MEDIUM confidence)."
        ),
        "Intentional SSH bastion host tagged Role=bastion (MEDIUM confidence; consider SSM).",
    ),
)


def _rule_public_cidrs(perm: dict[str, Any]) -> list[str]:
    cidrs: list[str] = []
    for r in perm.get("IpRanges", []):
        if r.get("CidrIp") == "0.0.0.0/0":
            cidrs.append("0.0.0.0/0")
    for r in perm.get("Ipv6Ranges", []):
        if r.get("CidrIpv6") == "::/0":
            cidrs.append("::/0")
    return cidrs


def _matching_sensitive_ports(
    perm: dict[str, Any], sensitive_ports: frozenset[int]
) -> tuple[bool, list[int]]:
    """Return (is_all_ports, matched_sensitive_ports) for an IpPermission dict."""
    proto = str(perm.get("IpProtocol", "")).strip().lower()
    if proto in {"-1", "all"}:
        return True, []

    from_port = perm.get("FromPort")
    to_port = perm.get("ToPort")
    if from_port is None or to_port is None:
        return False, []

    low = int(from_port)
    high = int(to_port)
    if low == 0 and high == 65535:
        return True, []

    matched = sorted(p for p in sensitive_ports if low <= p <= high)
    return False, matched


def _is_bastion(resource: Resource) -> bool:
    for key, val in resource.tags.items():
        if key.strip().lower() in {"role", "purpose", "tier"} and "bastion" in val.strip().lower():
            return True
    return "bastion" in resource.name.lower()


class SecurityGroupOpenSensitivePortsCheck:
    """Detects SGs open to 0.0.0.0/0 or ::/0 on sensitive ports or all-ports."""

    metadata: CheckMetadata = _METADATA

    def __init__(self, sensitive_ports: frozenset[int] = DEFAULT_SENSITIVE_PORTS) -> None:
        self._sensitive_ports = sensitive_ports

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AWS or resource.resource_type != "aws_security_group":
            return None

        perms: list[dict[str, Any]] = resource.attributes.get("ip_permissions", [])
        exposures: list[dict[str, Any]] = []
        any_all_ports = False

        for perm in perms:
            cidrs = _rule_public_cidrs(perm)
            if not cidrs:
                continue
            is_all_ports, matched_ports = _matching_sensitive_ports(perm, self._sensitive_ports)
            if not is_all_ports and not matched_ports:
                continue
            if is_all_ports:
                any_all_ports = True
            exposures.append(
                {
                    "protocol": str(perm.get("IpProtocol", "")),
                    "from_port": perm.get("FromPort"),
                    "to_port": perm.get("ToPort"),
                    "cidrs": cidrs,
                    "all_ports": is_all_ports,
                    "matched_sensitive_ports": matched_ports,
                }
            )

        if not exposures:
            return None

        attached = resource.attributes.get("attached_resources", [])
        public_ips = resource.attributes.get("attached_public_ips", [])
        attachments_evaluated = bool(resource.attributes.get("attachments_evaluated", True))

        fp_notes: list[str] = []
        if public_ips:
            confidence = Confidence.HIGH
        elif not attachments_evaluated:
            confidence = Confidence.MEDIUM
            fp_notes.append(
                "ENI/instance attachment lookup was incomplete (AccessDenied/API error); "
                "cannot confirm whether security group is attached."
            )
        elif attached or resource.context.exposure == ExposureLevel.VPC_INTERNAL:
            confidence = Confidence.MEDIUM
            fp_notes.append(
                "Security group is attached only to resources without public IPs; "
                "actual reachability depends on subnet routing."
            )
        else:
            confidence = Confidence.LOW
            fp_notes.append(
                "Security group is unattached to any ENI or running instance (unused rule)."
            )

        only_ssh = all(
            not e["all_ports"] and e["matched_sensitive_ports"] == [22] for e in exposures
        )
        if only_ssh and _is_bastion(resource):
            if confidence == Confidence.HIGH:
                confidence = Confidence.MEDIUM
            fp_notes.append(
                "Resource appears to be an intentional bastion host; verify CIDR allow-listing "
                "or migrate to AWS SSM Session Manager."
            )

        severity = (
            Severity.CRITICAL
            if (any_all_ports and bool(public_ips))
            else self.metadata.default_severity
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
                    source_api="ec2:DescribeSecurityGroups",
                    summary=(
                        f"Security group '{resource.name}' exposes "
                        f"{'all ports' if any_all_ports else 'sensitive ports'} to internet CIDRs"
                    ),
                    raw_facts=redact_mapping(
                        {
                            "group_id": resource.native_id,
                            "exposed_rules": exposures,
                            "attached_resources": attached,
                            "attached_public_ips": public_ips,
                        }
                    ),
                ),
            ),
            false_positive_note=" ".join(fp_notes) if fp_notes else None,
            metadata=self.metadata,
        )
