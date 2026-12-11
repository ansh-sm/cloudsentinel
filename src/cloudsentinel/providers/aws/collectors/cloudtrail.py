"""Read-only AWS CloudTrail collector (multi-region logging and validation)."""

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
from cloudsentinel.providers.aws.session import AWSSessionManager, classify_client_error


class CloudTrailCollector:
    """Collects CloudTrail trails and emits a region sentinel resource if zero trails exist."""

    provider = ProviderType.AWS
    service = "cloudtrail"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "cloudtrail:DescribeTrails",
            "cloudtrail:GetTrailStatus",
        )

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            ct = self._sm.client("cloudtrail", region_name=region)
            try:
                resp = self._sm.call(ct.describe_trails, includeShadowTrails=False)
                raw_trails = resp.get("trailList", []) if isinstance(resp, dict) else []
                trails = [t for t in raw_trails if isinstance(t, dict)]
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.cloudtrail",
                        reason=reason,
                        message=f"cloudtrail:DescribeTrails({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
                continue

            if not trails:
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="cloudtrail",
                    native_id="no-trail-configured",
                )
                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="cloudtrail",
                        resource_type="aws_cloudtrail",
                        native_id="no-trail-configured",
                        name=f"cloudtrail-{region}",
                        attributes={
                            "trail_name": f"cloudtrail-{region}",
                            "trail_count": 0,
                            "is_logging": False,
                            "is_multi_region_trail": False,
                            "log_file_validation_enabled": False,
                            "status_evaluated": True,
                        },
                        context=ExposureContext(
                            exposure=ExposureLevel.ISOLATED,
                            internet_reachable=False,
                        ),
                    )
                )
                continue

            trail_records: list[dict[str, Any]] = []
            for trail in trails:
                trail_name = str(trail.get("Name", trail.get("TrailARN", "")))
                trail_arn = str(trail.get("TrailARN", trail_name))
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="cloudtrail",
                    native_id=trail_name,
                )
                is_logging, status_eval = self._get_trail_status(
                    ct, trail_arn or trail_name, uid, region, scope, issues
                )
                is_multi = bool(trail.get("IsMultiRegionTrail", False))
                log_val = bool(trail.get("LogFileValidationEnabled", False))
                trail_records.append(
                    {
                        "uid": uid,
                        "name": trail_name,
                        "arn": trail_arn,
                        "is_logging": is_logging,
                        "is_multi_region_trail": is_multi,
                        "log_file_validation_enabled": log_val,
                        "status_evaluated": status_eval,
                        "s3_bucket_name": str(trail.get("S3BucketName", "")),
                    }
                )

            has_compliant_multi = any(
                rec["is_logging"] is True
                and rec["is_multi_region_trail"]
                and rec["log_file_validation_enabled"]
                for rec in trail_records
            )
            for rec in trail_records:
                resources.append(
                    Resource(
                        uid=rec["uid"],
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="cloudtrail",
                        resource_type="aws_cloudtrail",
                        native_id=rec["name"],
                        name=rec["name"],
                        attributes={
                            "trail_name": rec["name"],
                            "trail_arn": rec["arn"],
                            "trail_count": len(trail_records),
                            "is_logging": rec["is_logging"],
                            "is_multi_region_trail": rec["is_multi_region_trail"],
                            "log_file_validation_enabled": rec["log_file_validation_enabled"],
                            "status_evaluated": rec["status_evaluated"],
                            "account_has_compliant_multi_region_trail": has_compliant_multi,
                            "s3_bucket_name": rec["s3_bucket_name"],
                        },
                        context=ExposureContext(
                            exposure=ExposureLevel.ISOLATED,
                            internet_reachable=False,
                        ),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))

    def _get_trail_status(
        self,
        ct: Any,
        trail_id: str,
        uid: str,
        region: str,
        scope: ScanScope,
        issues: list[EvaluationIssue],
    ) -> tuple[bool | None, bool]:
        try:
            resp = self._sm.call(ct.get_trail_status, Name=trail_id)
            if isinstance(resp, dict) and "IsLogging" in resp:
                return bool(resp["IsLogging"]), True
            return False, True
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.cloudtrail",
                    resource_uid=uid,
                    reason=reason,
                    message=f"cloudtrail:GetTrailStatus({region}/{trail_id}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return None, False
