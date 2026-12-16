"""Check CS-AWS-VPC-001: VPC Network ACL permits unrestricted sensitive ingress."""

from __future__ import annotations

from typing import Any

from cloudsentinel.checks.aws.ec2_sg_open_ports import DEFAULT_SENSITIVE_PORTS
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
    id="CS-AWS-VPC-001",
    title="VPC Network ACL Permits Unrestricted Ingress on Sensitive Ports",
    provider=ProviderType.AWS,
    service="ec2",
    category="network_exposure",
    default_severity=Severity.HIGH,
    rationale=(
        "Network ACLs allowing ingress from 0.0.0.0/0 or ::/0 on SSH/RDP/database ports "
        "or all protocols (-1) before any preceding Deny rule remove subnet-level defense in depth."
    ),
    references=("https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html",),
    compliance={
        "CIS_AWS_v3": ("5.1",),
        "AWS_FSBP": ("EC2.21",),
        "NIST_800_53": ("AC-4", "SC-7"),
        "SOC2": ("CC6.6",),
        "PCI_DSS_v4": ("1.2.1",),
        "ISO_27001": ("A.8.20",),
    },
    mitre_attack=("T1190",),
    required_permissions=("ec2:DescribeNetworkAcls",),
    false_positive_scenarios=(
        "Default VPC NACL relies on downstream SGs and carries lower priority (MEDIUM confidence).",
        "NACL with zero subnet associations cannot admit traffic (LOW confidence).",
        "Higher-priority (lower rule number) Deny rule already blocks 0.0.0.0/0 (not flagged).",
    ),
)


def _rule_covers_sensitive(entry: dict[str, Any]) -> tuple[bool, str]:
    proto = str(entry.get("Protocol") or "").strip().lower()
    if proto in {"-1", "all"}:
        return True, "all-traffic (-1)"
    if proto not in {"6", "17", "tcp", "udp"}:
        return False, ""
    pr = entry.get("PortRange")
    if not isinstance(pr, dict) or "From" not in pr or "To" not in pr:
        return True, f"proto={proto} all-ports"
    fp, tp = int(pr["From"]), int(pr["To"])
    if fp == tp and fp in {80, 443}:
        return False, ""
    matched = [p for p in sorted(DEFAULT_SENSITIVE_PORTS) if fp <= p <= tp]
    if matched:
        return True, f"ports={matched}"
    return False, ""


class NetworkAclUnrestrictedIngressCheck:
    """Evaluates NACL rules in AWS RuleNumber precedence order for public sensitive ingress."""

    metadata: CheckMetadata = _METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AWS or resource.resource_type != "aws_network_acl":
            return None

        attrs = resource.attributes
        entries = [
            e
            for e in (attrs.get("entries") or [])
            if isinstance(e, dict)
            and not bool(e.get("Egress", False))
            and e.get("RuleNumber") is not None
            and int(e["RuleNumber"]) < 32767
        ]
        entries.sort(key=lambda e: int(e["RuleNumber"]))

        wildcard_denied_all = False
        exposed_rules: list[dict[str, Any]] = []
        for entry in entries:
            cidr = str(entry.get("CidrBlock") or entry.get("Ipv6CidrBlock") or "")
            if cidr not in {"0.0.0.0/0", "::/0"}:
                continue
            action = str(entry.get("RuleAction") or "").lower()
            proto = str(entry.get("Protocol") or "").strip().lower()
            if action == "deny" and proto in {"-1", "all"}:
                wildcard_denied_all = True
                break
            if action == "allow":
                hit, scope = _rule_covers_sensitive(entry)
                if hit and not wildcard_denied_all:
                    exposed_rules.append(
                        {"rule_number": entry.get("RuleNumber"), "cidr": cidr, "scope": scope}
                    )

        if not exposed_rules:
            return None

        nacl_id = str(attrs.get("network_acl_id") or resource.native_id)
        assoc_count = len(attrs.get("subnet_associations") or [])
        is_default = bool(attrs.get("is_default", False))

        notes: list[str] = []
        confidence = Confidence.HIGH
        if assoc_count == 0:
            confidence = Confidence.LOW
            notes.append("Network ACL is not associated with any subnet.")
        elif is_default:
            confidence = Confidence.MEDIUM
            notes.append("AWS default NACL permits all ingress by default; verify restrictive SGs.")

        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"VPC Network ACL '{nacl_id}' allows 0.0.0.0/0 or ::/0 on sensitive ports",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=confidence,
            evidence=(
                Evidence(
                    source_api="ec2:DescribeNetworkAcls",
                    summary=f"{len(exposed_rules)} public allow NACL rule(s) precede any deny.",
                    raw_facts=redact_mapping(
                        {
                            "network_acl_id": nacl_id,
                            "vpc_id": attrs.get("vpc_id"),
                            "is_default": is_default,
                            "subnet_associations": assoc_count,
                            "exposed_rules": exposed_rules,
                        }
                    ),
                ),
            ),
            false_positive_note=" ".join(notes) if notes else None,
            metadata=self.metadata,
        )
