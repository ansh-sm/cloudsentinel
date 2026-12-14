"""Example third-party CheckPlugin requiring an `Owner` tag on S3 buckets."""

from __future__ import annotations

from cloudsentinel.sdk import (
    CheckMetadata,
    Confidence,
    EvaluationContext,
    Evidence,
    Finding,
    FindingStatus,
    ProviderType,
    Resource,
    Severity,
)


class S3OwnerTagCheck:
    """Flags S3 buckets missing an organizational `Owner` tag."""

    metadata = CheckMetadata(
        id="EXT-AWS-S3-901",
        title="S3 bucket missing mandatory Owner tag",
        provider=ProviderType.AWS,
        service="s3",
        category="governance",
        default_severity=Severity.LOW,
        rationale="Unowned S3 buckets delay incident response and access reviews.",
        false_positive_scenarios=(
            "AWS-managed transient staging buckets created cleanly by CloudFormation.",
        ),
        required_permissions=("s3:GetBucketTagging",),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.resource_type != "aws_s3_bucket":
            return None
        if resource.tags.get("Owner"):
            return None
        # Account-managed staging buckets get downgraded confidence rather than suppressed silently
        is_transient = resource.name.startswith("aws-") or resource.name.startswith("cdk-")
        confidence = Confidence.LOW if is_transient else Confidence.HIGH
        note = "Transient CDK/AWS bootstrap bucket naming detected." if is_transient else None
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"Bucket '{resource.name}' lacks an Owner tag",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=confidence,
            status=FindingStatus.OPEN,
            evidence=(Evidence(source_api="s3:GetBucketTagging", summary=f"tags={resource.tags}"),),
            false_positive_note=note,
            metadata=self.metadata,
        )
