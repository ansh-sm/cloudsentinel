"""Read-only AWS KMS collector (key rotation and metadata)."""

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


class KMSCollector:
    """Collects customer-managed KMS keys and key rotation state."""

    provider = ProviderType.AWS
    service = "kms"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "kms:ListKeys",
            "kms:DescribeKey",
            "kms:GetKeyRotationStatus",
            "kms:ListResourceTags",
        )

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            kms = self._sm.client("kms", region_name=region)
            keys: list[dict[str, Any]] = []
            try:
                paginator = kms.get_paginator("list_keys")
                for page in paginator.paginate():
                    self._sm.rate_limiter.acquire()
                    items = page.get("Keys", []) if isinstance(page, dict) else []
                    if isinstance(items, list):
                        keys.extend(k for k in items if isinstance(k, dict))
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.kms",
                        reason=reason,
                        message=f"kms:ListKeys({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
                continue

            for key_entry in keys:
                key_id = str(key_entry.get("KeyId", ""))
                if not key_id:
                    continue
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="kms",
                    native_id=key_id,
                )
                meta = self._describe_key(kms, key_id, uid, region, scope, issues)
                if meta is None:
                    continue

                key_manager = str(meta.get("KeyManager", "CUSTOMER"))
                key_state = str(meta.get("KeyState", "Enabled"))
                key_spec = str(
                    meta.get("KeySpec", meta.get("CustomerMasterKeySpec", "SYMMETRIC_DEFAULT"))
                )
                key_arn = str(meta.get("Arn", key_entry.get("KeyArn", "")))

                rotation_enabled: bool | None = None
                rotation_evaluated = False
                if (
                    key_manager == "CUSTOMER"
                    and key_state == "Enabled"
                    and key_spec == "SYMMETRIC_DEFAULT"
                ):
                    rotation_enabled, rotation_evaluated = self._get_rotation_status(
                        kms, key_id, uid, region, scope, issues
                    )

                tags = self._list_tags(kms, key_id, uid, region, scope, issues)
                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="kms",
                        resource_type="aws_kms_key",
                        native_id=key_id,
                        name=tags.get("Name", key_id),
                        tags=tags,
                        attributes={
                            "key_id": key_id,
                            "arn": key_arn,
                            "key_manager": key_manager,
                            "key_state": key_state,
                            "key_spec": key_spec,
                            "description": str(meta.get("Description", "")),
                            "key_rotation_enabled": rotation_enabled,
                            "rotation_evaluated": rotation_evaluated,
                        },
                        context=ExposureContext(
                            exposure=ExposureLevel.VPC_INTERNAL,
                            internet_reachable=False,
                        ),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))

    def _describe_key(
        self,
        kms: Any,
        key_id: str,
        uid: str,
        region: str,
        scope: ScanScope,
        issues: list[EvaluationIssue],
    ) -> dict[str, Any] | None:
        try:
            resp = self._sm.call(kms.describe_key, KeyId=key_id)
            meta = resp.get("KeyMetadata") if isinstance(resp, dict) else None
            return meta if isinstance(meta, dict) else None
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.kms",
                    resource_uid=uid,
                    reason=reason,
                    message=f"kms:DescribeKey({region}/{key_id}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return None

    def _get_rotation_status(
        self,
        kms: Any,
        key_id: str,
        uid: str,
        region: str,
        scope: ScanScope,
        issues: list[EvaluationIssue],
    ) -> tuple[bool | None, bool]:
        try:
            resp = self._sm.call(kms.get_key_rotation_status, KeyId=key_id)
            if isinstance(resp, dict) and "KeyRotationEnabled" in resp:
                return bool(resp["KeyRotationEnabled"]), True
            return None, False
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.kms",
                    resource_uid=uid,
                    reason=reason,
                    message=f"kms:GetKeyRotationStatus({region}/{key_id}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return None, False

    def _list_tags(
        self,
        kms: Any,
        key_id: str,
        uid: str,
        region: str,
        scope: ScanScope,
        issues: list[EvaluationIssue],
    ) -> dict[str, str]:
        try:
            resp = self._sm.call(kms.list_resource_tags, KeyId=key_id)
            tags = resp.get("Tags", []) if isinstance(resp, dict) else []
            if not isinstance(tags, list):
                return {}
            return {
                str(t["TagKey"]): str(t["TagValue"])
                for t in tags
                if isinstance(t, dict) and "TagKey" in t and "TagValue" in t
            }
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"AccessDeniedException", "AccessDenied"}:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.kms",
                        resource_uid=uid,
                        reason=reason,
                        message=f"kms:ListResourceTags({region}/{key_id}): {msg}",
                        raw_error_code=code,
                    )
                )
            return {}
