"""Check CS-AWS-RDS-001: RDS DB instance is publicly accessible."""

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
    id="CS-AWS-RDS-001",
    title="RDS DB Instance Is Publicly Accessible",
    provider=ProviderType.AWS,
    service="rds",
    category="network_exposure",
    default_severity=Severity.CRITICAL,
    rationale=(
        "PubliclyAccessible=true assigns a public IPv4 address and public DNS resolution "
        "to the database instance. Any overly permissive VPC security group rule immediately "
        "exposes the database engine directly to internet scanning and brute-force attacks."
    ),
    references=(
        "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html",
    ),
    compliance={
        "CIS_AWS_v3": ("2.3.2",),
        "AWS_FSBP": ("RDS.2",),
        "NIST_800_53": ("AC-3", "SC-7"),
        "SOC2": ("CC6.6",),
        "PCI_DSS_v4": ("1.3.1",),
        "ISO_27001": ("A.8.20",),
    },
    mitre_attack=("T1190", "T1530"),
    required_permissions=("rds:DescribeDBInstances", "ec2:DescribeSecurityGroups"),
    false_positive_scenarios=(
        (
            "Attached VPC security groups currently deny 0.0.0.0/0 and ::/0, reducing "
            "immediate internet reachability (MEDIUM confidence; violates defense-in-depth)."
        ),
        "Temporary migration sandbox explicitly tagged PublicDBException=true (LOW confidence).",
    ),
)


class RDSPublicAccessCheck:
    """Detects publicly accessible RDS DB instances with SG cross-referencing."""

    metadata: CheckMetadata = _METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        if resource.provider != ProviderType.AWS or resource.resource_type != "aws_db_instance":
            return None

        attrs = resource.attributes
        if not bool(attrs.get("publicly_accessible")):
            return None

        db_id = str(attrs.get("db_instance_identifier") or resource.native_id)
        db_port = attrs.get("port")
        sg_ids = [str(s) for s in (attrs.get("vpc_security_group_ids") or []) if s]

        all_sgs = {sg.native_id: sg for sg in context.find_by_type("ec2", "aws_security_group")}
        open_sgs: list[str] = []
        inspected_sgs = 0
        for sg_id in sg_ids:
            sg = all_sgs.get(sg_id)
            if sg is None:
                continue
            inspected_sgs += 1
            for perm in sg.attributes.get("ip_permissions", []):
                if not isinstance(perm, dict) or not _rule_public_cidrs(perm):
                    continue
                is_all, matched = _matching_sensitive_ports(perm, DEFAULT_SENSITIVE_PORTS)
                port_hit = (
                    is_all or (isinstance(db_port, int) and db_port in matched) or bool(matched)
                )
                if port_hit:
                    open_sgs.append(sg_id)
                    break

        tags_lower = {k.strip().lower(): v.strip().lower() for k, v in resource.tags.items()}
        fp_notes: list[str] = []
        confidence = Confidence.HIGH
        if tags_lower.get("publicdbexception") == "true":
            confidence = Confidence.LOW
            fp_notes.append("Tagged PublicDBException=true.")
        elif inspected_sgs > 0 and not open_sgs:
            confidence = Confidence.MEDIUM
            fp_notes.append(
                "Attached security groups currently restrict ingress away from 0.0.0.0/0 and ::/0."
            )

        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"RDS DB instance '{db_id}' has PubliclyAccessible enabled",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=confidence,
            evidence=(
                Evidence(
                    source_api="rds:DescribeDBInstances",
                    summary=(
                        f"PubliclyAccessible=true on port {db_port}; "
                        f"open public SGs attached: {open_sgs or 'none verified'}."
                    ),
                    raw_facts=redact_mapping(
                        {
                            "db_instance_identifier": db_id,
                            "engine": attrs.get("engine"),
                            "port": db_port,
                            "vpc_security_group_ids": sg_ids,
                            "open_public_security_groups": open_sgs,
                        }
                    ),
                ),
            ),
            false_positive_note=" ".join(fp_notes) if fp_notes else None,
            metadata=self.metadata,
        )
