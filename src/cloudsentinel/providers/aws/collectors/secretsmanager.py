"""Read-only AWS Secrets Manager collector."""

from __future__ import annotations

from botocore.exceptions import ClientError

from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import (
    CollectionResult,
    EvaluationIssue,
    ExposureContext,
    ExposureLevel,
    ProviderType,
    Resource,
    SensitivityLevel,
)
from cloudsentinel.providers.aws.session import AWSSessionManager, classify_client_error


class SecretsManagerCollector:
    """Collects AWS Secrets Manager secret rotation and KMS encryption metadata."""

    provider = ProviderType.AWS
    service = "secretsmanager"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("secretsmanager:ListSecrets",)

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            sm_client = self._sm.client("secretsmanager", region_name=region)
            try:
                paginator = sm_client.get_paginator("list_secrets")
                for page in paginator.paginate():
                    self._sm.rate_limiter.acquire()
                    for secret in page.get("SecretList", []):
                        name = str(secret.get("Name", secret.get("ARN", "")))
                        if not name:
                            continue
                        uid = Resource.make_uid(
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="secretsmanager",
                            native_id=name,
                        )
                        tags = {
                            str(t["Key"]): str(t["Value"])
                            for t in secret.get("Tags", [])
                            if isinstance(t, dict) and "Key" in t and "Value" in t
                        }
                        last_rot = secret.get("LastRotatedDate")
                        resources.append(
                            Resource(
                                uid=uid,
                                provider=ProviderType.AWS,
                                account_id=account_id,
                                region=region,
                                service="secretsmanager",
                                resource_type="aws_secretsmanager_secret",
                                native_id=name,
                                name=name,
                                tags=tags,
                                attributes={
                                    "secret_name": name,
                                    "arn": str(secret.get("ARN", "")),
                                    "rotation_enabled": bool(secret.get("RotationEnabled", False)),
                                    "kms_key_id": secret.get("KmsKeyId"),
                                    "last_rotated_date": (
                                        last_rot.isoformat() if last_rot is not None else None
                                    ),
                                },
                                context=ExposureContext(
                                    exposure=ExposureLevel.ISOLATED,
                                    data_sensitivity=SensitivityLevel.RESTRICTED,
                                    internet_reachable=False,
                                ),
                            )
                        )
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.secretsmanager",
                        reason=reason,
                        message=f"secretsmanager:ListSecrets({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))
