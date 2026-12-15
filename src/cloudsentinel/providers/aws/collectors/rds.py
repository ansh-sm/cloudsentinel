"""Read-only AWS RDS collector."""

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


class RDSCollector:
    """Collects Amazon RDS DB instances with exposure, encryption, and backup telemetry."""

    provider = ProviderType.AWS
    service = "rds"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("rds:DescribeDBInstances",)

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            rds = self._sm.client("rds", region_name=region)
            try:
                paginator = rds.get_paginator("describe_db_instances")
                for page in paginator.paginate():
                    self._sm.rate_limiter.acquire()
                    for db in page.get("DBInstances", []):
                        db_id = str(db.get("DBInstanceIdentifier", ""))
                        if not db_id:
                            continue
                        uid = Resource.make_uid(
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="rds",
                            native_id=db_id,
                        )
                        public = bool(db.get("PubliclyAccessible", False))
                        sg_ids = [
                            str(sg.get("VpcSecurityGroupId", ""))
                            for sg in db.get("VpcSecurityGroups", [])
                            if isinstance(sg, dict) and sg.get("VpcSecurityGroupId")
                        ]
                        tags = {
                            str(t["Key"]): str(t["Value"])
                            for t in db.get("TagList", [])
                            if isinstance(t, dict) and "Key" in t and "Value" in t
                        }
                        endpoint: dict[str, Any] = db.get("Endpoint") or {}
                        resources.append(
                            Resource(
                                uid=uid,
                                provider=ProviderType.AWS,
                                account_id=account_id,
                                region=region,
                                service="rds",
                                resource_type="aws_db_instance",
                                native_id=db_id,
                                name=db_id,
                                tags=tags,
                                attributes={
                                    "db_instance_identifier": db_id,
                                    "arn": str(db.get("DBInstanceArn", "")),
                                    "engine": str(db.get("Engine", "")),
                                    "port": int(
                                        endpoint.get("Port", db.get("DbInstancePort", 0) or 0)
                                    ),
                                    "publicly_accessible": public,
                                    "storage_encrypted": bool(db.get("StorageEncrypted", False)),
                                    "backup_retention_period": int(
                                        db.get("BackupRetentionPeriod", 0) or 0
                                    ),
                                    "deletion_protection": bool(
                                        db.get("DeletionProtection", False)
                                    ),
                                    "multi_az": bool(db.get("MultiAZ", False)),
                                    "kms_key_id": db.get("KmsKeyId"),
                                    "vpc_security_group_ids": sg_ids,
                                },
                                context=ExposureContext(
                                    exposure=(
                                        ExposureLevel.PUBLIC_INTERNET
                                        if public
                                        else ExposureLevel.VPC_INTERNAL
                                    ),
                                    internet_reachable=public,
                                ),
                            )
                        )
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.rds",
                        reason=reason,
                        message=f"rds:DescribeDBInstances({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))
