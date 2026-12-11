"""Read-only AWS EBS volume, snapshot, and default-encryption collector."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import (
    CollectionResult,
    EvaluationIssue,
    ExposureContext,
    ExposureLevel,
    ProviderType,
    Resource,
)
from cloudsentinel.providers.aws.collectors.ec2 import _ec2_tags_to_dict
from cloudsentinel.providers.aws.session import AWSSessionManager, classify_client_error


class EBSCollector:
    """Collects EBS volumes, owned snapshots, and regional default encryption flag."""

    provider = ProviderType.AWS
    service = "ebs"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "ec2:GetEbsEncryptionByDefault",
            "ec2:DescribeVolumes",
            "ec2:DescribeSnapshots",
        )

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            ec2 = self._sm.client("ec2", region_name=region)
            default_enc = self._get_ebs_default_encryption(ec2, region, scope, issues)
            self._collect_volumes(ec2, account_id, region, default_enc, scope, resources, issues)
            self._collect_snapshots(ec2, account_id, region, default_enc, scope, resources, issues)

        return CollectionResult(
            resources=tuple(resources),
            evaluation_issues=tuple(issues),
        )

    def _get_ebs_default_encryption(
        self, ec2: Any, region: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> bool | None:
        try:
            resp = self._sm.call(ec2.get_ebs_encryption_by_default)
            return bool(resp.get("EbsEncryptionByDefault", False))
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.ebs",
                    reason=reason,
                    message=f"ec2:GetEbsEncryptionByDefault({region}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return None

    def _collect_volumes(
        self,
        ec2: Any,
        account_id: str,
        region: str,
        default_enc: bool | None,
        scope: ScanScope,
        resources: list[Resource],
        issues: list[EvaluationIssue],
    ) -> None:
        try:
            paginator = ec2.get_paginator("describe_volumes")
            for page in paginator.paginate():
                self._sm.rate_limiter.acquire()
                for vol in page.get("Volumes", []):
                    vol_id = str(vol["VolumeId"])
                    tags = _ec2_tags_to_dict(vol.get("Tags"))
                    name = tags.get("Name", vol_id)
                    attachments = [
                        str(a["InstanceId"])
                        for a in vol.get("Attachments", [])
                        if "InstanceId" in a
                    ]
                    uid = Resource.make_uid(
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="ebs",
                        native_id=vol_id,
                    )
                    resources.append(
                        Resource(
                            uid=uid,
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="ebs",
                            resource_type="aws_ebs_volume",
                            native_id=vol_id,
                            name=name,
                            tags=tags,
                            attributes={
                                "volume_id": vol_id,
                                "encrypted": bool(vol.get("Encrypted", False)),
                                "kms_key_id": vol.get("KmsKeyId"),
                                "size_gib": int(vol.get("Size", 0)),
                                "volume_type": str(vol.get("VolumeType", "")),
                                "state": str(vol.get("State", "")),
                                "availability_zone": str(vol.get("AvailabilityZone", "")),
                                "attachments": attachments,
                                "ebs_encryption_by_default": default_enc,
                            },
                            context=ExposureContext(
                                exposure=(
                                    ExposureLevel.VPC_INTERNAL
                                    if attachments
                                    else ExposureLevel.ISOLATED
                                ),
                                attached_to=tuple(attachments),
                            ),
                        )
                    )
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.ebs",
                    reason=reason,
                    message=f"ec2:DescribeVolumes({region}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )

    def _collect_snapshots(
        self,
        ec2: Any,
        account_id: str,
        region: str,
        default_enc: bool | None,
        scope: ScanScope,
        resources: list[Resource],
        issues: list[EvaluationIssue],
    ) -> None:
        try:
            paginator = ec2.get_paginator("describe_snapshots")
            for page in paginator.paginate(OwnerIds=[account_id]):
                self._sm.rate_limiter.acquire()
                for snap in page.get("Snapshots", []):
                    owner_id = snap.get("OwnerId")
                    if owner_id and str(owner_id) != account_id:
                        continue
                    snap_id = str(snap["SnapshotId"])
                    tags = _ec2_tags_to_dict(snap.get("Tags"))
                    name = tags.get("Name", snap_id)
                    uid = Resource.make_uid(
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="ebs",
                        native_id=snap_id,
                    )
                    resources.append(
                        Resource(
                            uid=uid,
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="ebs",
                            resource_type="aws_ebs_snapshot",
                            native_id=snap_id,
                            name=name,
                            tags=tags,
                            attributes={
                                "snapshot_id": snap_id,
                                "volume_id": str(snap.get("VolumeId", "")),
                                "encrypted": bool(snap.get("Encrypted", False)),
                                "kms_key_id": snap.get("KmsKeyId"),
                                "state": str(snap.get("State", "")),
                                "description": str(snap.get("Description", "")),
                                "ebs_encryption_by_default": default_enc,
                            },
                            context=ExposureContext(exposure=ExposureLevel.ISOLATED),
                        )
                    )
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.ebs",
                    reason=reason,
                    message=f"ec2:DescribeSnapshots({region}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
