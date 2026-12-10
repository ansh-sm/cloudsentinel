"""Check CS-AWS-S3-001: Public S3 buckets via ACLs, policy analysis, and Public Access Block."""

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
    id="CS-AWS-S3-001",
    title="S3 bucket allows public access",
    provider=ProviderType.AWS,
    service="s3",
    category="data_exposure",
    default_severity=Severity.CRITICAL,
    rationale=(
        "Publicly readable or writable S3 buckets expose sensitive data or allow unauthorized "
        "object tampering. Exposure requires inspecting bucket ACLs, bucket policy conditions, "
        "bucket-level Public Access Block, and account-level Public Access Block together."
    ),
    references=(
        "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
    ),
    compliance={
        "CIS_AWS_v3": ("2.1.4",),
        "AWS_FSBP": ("S3.2", "S3.8"),
        "SOC2": ("CC6.1 (partial)", "CC6.6 (partial)"),
        "PCI_DSS_v4": ("1.3.1",),
        "NIST_800_53": ("AC-3", "SC-7"),
        "ISO_27001": ("A.8.20 (partial)",),
    },
    mitre_attack=("T1530",),
    required_permissions=(
        "s3:ListAllMyBuckets",
        "s3:GetBucketAcl",
        "s3:GetBucketPolicy",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketWebsite",
        "s3:GetAccountPublicAccessBlock",
    ),
    false_positive_scenarios=(
        "Bucket is an intentional static website (GetBucketWebsite configured).",
        "Bucket policy has Principal '*' but restricts access via aws:SourceVpc, aws:SourceVpce, "
        "aws:PrincipalOrgID, aws:SourceArn (CloudFront OAC), or corporate CIDR.",
        "Public ACL or policy is neutralized by bucket-level or account-level Public Access Block.",
        "Bucket policy uses weak/ambiguous conditions (aws:Referer, s3:prefix); flagged with "
        "reduced MEDIUM confidence.",
    ),
)


def _pab_blocks_acls(
    bucket_pab: dict[str, bool] | None, account_pab: dict[str, bool] | None
) -> bool:
    for key in ("BlockPublicAcls", "IgnorePublicAcls"):
        b_val = bool(bucket_pab.get(key, False)) if bucket_pab else False
        a_val = bool(account_pab.get(key, False)) if account_pab else False
        if not (b_val or a_val):
            return False
    return True


def _pab_blocks_policy(
    bucket_pab: dict[str, bool] | None, account_pab: dict[str, bool] | None
) -> bool:
    for key in ("BlockPublicPolicy", "RestrictPublicBuckets"):
        b_val = bool(bucket_pab.get(key, False)) if bucket_pab else False
        a_val = bool(account_pab.get(key, False)) if account_pab else False
        if not (b_val or a_val):
            return False
    return True


class S3PublicAccessCheck:
    """Detects S3 buckets effectively exposed to the public internet."""

    metadata: CheckMetadata = _METADATA

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AWS or resource.resource_type != "aws_s3_bucket":
            return None

        attrs = resource.attributes
        public_acl: bool | None = attrs.get("public_acl")
        policy_evaluated = bool(attrs.get("policy_evaluated", True))
        pab_evaluated = bool(attrs.get("bucket_pab_evaluated", True))

        # Never silently report compliant when neither ACL nor policy could be evaluated.
        if public_acl is None and not policy_evaluated:
            return None

        bucket_pab: dict[str, bool] | None = (
            attrs.get("bucket_public_access_block") if pab_evaluated else None
        )
        account_pab: dict[str, bool] | None = attrs.get("account_public_access_block")
        policy_analysis: dict[str, Any] | None = attrs.get("policy_analysis")
        website_enabled: bool | None = attrs.get("website_enabled")

        acl_exposed = bool(public_acl) and not _pab_blocks_acls(bucket_pab, account_pab)
        policy_is_public = bool(policy_analysis and policy_analysis.get("is_public"))
        policy_exposed = policy_is_public and not _pab_blocks_policy(bucket_pab, account_pab)

        if not acl_exposed and not policy_exposed:
            return None

        evidence_items: list[Evidence] = []
        confidence = Confidence.HIGH
        fp_notes: list[str] = []

        if acl_exposed:
            evidence_items.append(
                Evidence(
                    source_api="s3:GetBucketAcl",
                    summary=(
                        "Bucket ACL grants access to AllUsers or AuthenticatedUsers "
                        "without PAB override"
                    ),
                    raw_facts=redact_mapping(
                        {
                            "public_acl": public_acl,
                            "bucket_pab": bucket_pab,
                            "account_pab": account_pab,
                        }
                    ),
                )
            )

        if policy_exposed and policy_analysis is not None:
            raw_conf = policy_analysis.get("confidence")
            if raw_conf == Confidence.MEDIUM.value and not acl_exposed:
                confidence = Confidence.MEDIUM
                fp_notes.append(
                    "Bucket policy contains ambiguous or weak Condition keys "
                    f"({', '.join(policy_analysis.get('uncertain_conditions', ()))}); "
                    "verify intent."
                )
            evidence_items.append(
                Evidence(
                    source_api="s3:GetBucketPolicy",
                    summary=str(policy_analysis.get("reason", "Public bucket policy")),
                    raw_facts=redact_mapping(
                        {
                            "policy_analysis": policy_analysis,
                            "bucket_pab": bucket_pab,
                            "account_pab": account_pab,
                        }
                    ),
                )
            )

        if website_enabled:
            confidence = Confidence.MEDIUM
            fp_notes.append(
                "S3 static website hosting is enabled; verify whether public read "
                "access is intentional."
            )

        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=self.metadata.title,
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=confidence,
            evidence=tuple(evidence_items),
            false_positive_note=" ".join(fp_notes) if fp_notes else None,
            metadata=self.metadata,
        )
