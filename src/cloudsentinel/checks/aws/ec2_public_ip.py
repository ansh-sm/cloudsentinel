"""Check CS-AWS-EC2-004: Running EC2 instance has a public IP paired with open SG ingress."""

from __future__ import annotations

from cloudsentinel.checks.aws.ec2_sg_open_ports import (
    DEFAULT_SENSITIVE_PORTS,
    _matching_sensitive_ports,
    _rule_public_cidrs,
)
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
    id="CS-AWS-EC2-004",
    title="Running EC2 Instance Has Public IPv4 Exposed via Permissive Security Group",
    provider=ProviderType.AWS,
    service="ec2",
    category="network_exposure",
    default_severity=Severity.HIGH,
    rationale=(
        "Combining a directly attached public IPv4 address with a security group opening "
        "management or database ports to 0.0.0.0/0 places the EC2 compute host directly in "
        "internet attack paths instead of behind an ALB, NAT gateway, or SSM Session Manager."
    ),
    references=(
        "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-instance-addressing.html",
    ),
    compliance={
        "AWS_FSBP": ("EC2.9",),
        "NIST_800_53": ("SC-7",),
        "SOC2": ("CC6.6",),
        "PCI_DSS_v4": ("1.3.1",),
        "ISO_27001": ("A.8.20",),
    },
    mitre_attack=("T1190", "T1133"),
    required_permissions=("ec2:DescribeInstances", "ec2:DescribeSecurityGroups"),
    false_positive_scenarios=(
        "Public web instances whose attached SGs expose only HTTP/HTTPS 80/443 are ignored.",
        "Dedicated bastion hosts tagged Role=bastion are flagged at LOW confidence.",
    ),
)


class EC2PublicIpWithOpenSgCheck:
    """Flags running EC2 instances with public IPs whose attached SGs open sensitive ports."""

    metadata: CheckMetadata = _METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        if resource.provider != ProviderType.AWS or resource.resource_type != "aws_ec2_instance":
            return None

        attrs = resource.attributes
        if str(attrs.get("state") or "").lower() != "running":
            return None
        public_ip = attrs.get("public_ip")
        if not public_ip:
            return None

        sg_ids = [str(s) for s in attrs.get("security_group_ids", []) if s]
        all_sgs = {sg.native_id: sg for sg in context.find_by_type("ec2", "aws_security_group")}

        exposed_sgs: list[dict[str, object]] = []
        for sg_id in sg_ids:
            sg = all_sgs.get(sg_id)
            if sg is None:
                continue
            for perm in sg.attributes.get("ip_permissions", []):
                if not isinstance(perm, dict):
                    continue
                cidrs = _rule_public_cidrs(perm)
                if not cidrs:
                    continue
                is_all, matched = _matching_sensitive_ports(perm, DEFAULT_SENSITIVE_PORTS)
                if is_all or matched:
                    exposed_sgs.append({"sg_id": sg_id, "all_ports": is_all, "ports": matched})

        if not exposed_sgs:
            return None

        inst_id = str(attrs.get("instance_id") or resource.native_id)
        tags_lower = {k.strip().lower(): v.strip().lower() for k, v in resource.tags.items()}
        is_bastion = tags_lower.get("role") == "bastion"
        confidence = Confidence.LOW if is_bastion else Confidence.HIGH

        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"Public EC2 instance '{inst_id}' exposes sensitive ports directly to internet",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=confidence,
            evidence=(
                Evidence(
                    source_api="ec2:DescribeInstances + ec2:DescribeSecurityGroups",
                    summary=(
                        f"Running instance with public IP has {len(exposed_sgs)} sensitive "
                        "public SG rule(s)."
                    ),
                    raw_facts=redact_mapping(
                        {
                            "instance_id": inst_id,
                            "public_ip": str(public_ip),
                            "exposed_security_groups": exposed_sgs,
                        }
                    ),
                ),
            ),
            false_positive_note=(
                "Tagged Role=bastion; migrate to AWS SSM Session Manager to remove public SSH."
                if is_bastion
                else None
            ),
            metadata=self.metadata,
        )
