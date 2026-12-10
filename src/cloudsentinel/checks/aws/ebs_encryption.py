"""Check CS-AWS-EBS-001: Unencrypted EBS volumes and snapshots."""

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
    id="CS-AWS-EBS-001",
    title="EBS volume or snapshot is unencrypted",
    provider=ProviderType.AWS,
    service="ebs",
    category="data_protection",
    default_severity=Severity.MEDIUM,
    rationale=(
        "Unencrypted EBS volumes and snapshots store block data in plaintext at rest, risking "
        "exposure if snapshots are accidentally shared or backups are compromised."
    ),
    references=("https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html",),
    compliance={
        "CIS_AWS_v3": ("2.2.1",),
        "AWS_FSBP": ("EC2.7",),
        "SOC2": ("CC6.7 (partial)",),
        "PCI_DSS_v4": ("3.5.1",),
        "NIST_800_53": ("SC-28",),
        "ISO_27001": ("A.8.24 (partial)",),
    },
    mitre_attack=("T1530",),
    required_permissions=(
        "ec2:GetEbsEncryptionByDefault",
        "ec2:DescribeVolumes",
        "ec2:DescribeSnapshots",
    ),
    false_positive_scenarios=(
        "Unattached/orphaned volume in 'available' state (flagged at MEDIUM confidence).",
        "Snapshot backing a deliberately public AMI (tagged Public=true; LOW confidence).",
    ),
)


class EBSEncryptionCheck:
    """Detects unencrypted EBS volumes and owned EBS snapshots."""

    metadata: CheckMetadata = _METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AWS:
            return None
        if resource.resource_type not in {"aws_ebs_volume", "aws_ebs_snapshot"}:
            return None

        encrypted = resource.attributes.get("encrypted")
        if encrypted is not False:
            return None

        if resource.resource_type == "aws_ebs_volume":
            attachments = resource.attributes.get("attachments", [])
            is_attached = bool(attachments)
            severity = Severity.HIGH if is_attached else Severity.MEDIUM
            confidence = Confidence.HIGH if is_attached else Confidence.MEDIUM
            fp_note = (
                None
                if is_attached
                else (
                    "EBS volume is currently unattached (state=available); verify before replacing."
                )
            )
            api = "ec2:DescribeVolumes"
            summary = f"EBS volume '{resource.name}' ({resource.native_id}) is not encrypted"
        else:
            is_public_ami = (
                resource.tags.get("Public", "").strip().lower() == "true"
                or "public ami" in str(resource.attributes.get("description", "")).lower()
            )
            severity = Severity.MEDIUM
            confidence = Confidence.LOW if is_public_ami else Confidence.HIGH
            fp_note = (
                "Snapshot appears to back a public AMI; encryption is not used for public AMIs."
                if is_public_ami
                else None
            )
            api = "ec2:DescribeSnapshots"
            summary = f"EBS snapshot '{resource.name}' ({resource.native_id}) is not encrypted"

        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=self.metadata.title,
            resource=resource.to_ref(),
            severity=severity,
            confidence=confidence,
            evidence=(
                Evidence(
                    source_api=api,
                    summary=summary,
                    raw_facts=redact_mapping(
                        {
                            "resource_type": resource.resource_type,
                            "native_id": resource.native_id,
                            "encrypted": encrypted,
                            "ebs_encryption_by_default": resource.attributes.get(
                                "ebs_encryption_by_default"
                            ),
                        }
                    ),
                ),
            ),
            false_positive_note=fp_note,
            metadata=self.metadata,
        )
