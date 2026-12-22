"""Read-only DynamoDB, CloudFront, and CloudWatch Logs collectors."""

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

_WEAK_TLS_VERSIONS = frozenset({"", "SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"})


class DynamoDBCollector:
    """Collects DynamoDB table encryption and Point-in-Time Recovery (PITR) posture."""

    provider = ProviderType.AWS
    service = "dynamodb"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "dynamodb:ListTables",
            "dynamodb:DescribeTable",
            "dynamodb:DescribeContinuousBackups",
        )

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            ddb = self._sm.client("dynamodb", region_name=region)
            table_names: list[str] = []
            try:
                paginator = ddb.get_paginator("list_tables")
                for page in paginator.paginate():
                    table_names.extend(str(name) for name in page.get("TableNames", []) if name)
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.dynamodb",
                        reason=reason,
                        message=f"dynamodb:ListTables({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
                continue

            for tname in table_names:
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="dynamodb",
                    native_id=tname,
                )
                table_desc: dict[str, Any] = {}
                sse_evaluated = True
                try:
                    desc_resp = self._sm.call(ddb.describe_table, TableName=tname)
                    table_desc = desc_resp.get("Table", {}) or {}
                except ClientError as exc:
                    sse_evaluated = False
                    reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                    issues.append(
                        EvaluationIssue(
                            collector="aws.dynamodb",
                            reason=reason,
                            message=f"dynamodb:DescribeTable({tname}): {msg}",
                            resource_uid=uid,
                            raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                        )
                    )

                pitr_status: str | None = None
                pitr_evaluated = True
                try:
                    cb_resp = self._sm.call(ddb.describe_continuous_backups, TableName=tname)
                    cb_desc = cb_resp.get("ContinuousBackupsDescription", {}) or {}
                    pitr_desc = cb_desc.get("PointInTimeRecoveryDescription", {}) or {}
                    pitr_status = str(pitr_desc.get("PointInTimeRecoveryStatus") or "DISABLED")
                except ClientError as exc:
                    pitr_evaluated = False
                    reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                    issues.append(
                        EvaluationIssue(
                            collector="aws.dynamodb",
                            reason=reason,
                            message=f"dynamodb:DescribeContinuousBackups({tname}): {msg}",
                            resource_uid=uid,
                            raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                        )
                    )

                sse = table_desc.get("SSEDescription", {}) or {}
                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="dynamodb",
                        resource_type="aws_dynamodb_table",
                        native_id=tname,
                        name=tname,
                        attributes={
                            "table_name": tname,
                            "table_arn": str(table_desc.get("TableArn") or ""),
                            "table_status": str(table_desc.get("TableStatus") or "ACTIVE"),
                            "sse_evaluated": sse_evaluated,
                            "sse_status": str(sse.get("Status") or "DISABLED"),
                            "sse_type": str(sse.get("SSEType") or "DEFAULT"),
                            "sse_kms_master_key_arn": sse.get("KMSMasterKeyArn"),
                            "pitr_evaluated": pitr_evaluated,
                            "pitr_status": pitr_status,
                        },
                        context=ExposureContext(exposure=ExposureLevel.VPC_INTERNAL),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))


class CloudFrontCollector:
    """Collects CloudFront distributions globally for viewer protocol and TLS policy posture."""

    provider = ProviderType.AWS
    service = "cloudfront"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("cloudfront:ListDistributions",)

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()
        client = self._sm.client("cloudfront", region_name=scope.regions[0])

        try:
            paginator = client.get_paginator("list_distributions")
            items: list[dict[str, Any]] = []
            for page in paginator.paginate():
                dl = page.get("DistributionList", {}) or {}
                items.extend(dl.get("Items", []) or [])
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.cloudfront",
                    reason=reason,
                    message=f"cloudfront:ListDistributions: {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return CollectionResult(resources=(), evaluation_issues=tuple(issues))

        for dist in items:
            dist_id = str(dist.get("Id") or "")
            if not dist_id:
                continue
            domain = str(dist.get("DomainName") or dist_id)
            uid = Resource.make_uid(
                provider=ProviderType.AWS,
                account_id=account_id,
                region="global",
                service="cloudfront",
                native_id=dist_id,
            )
            policies: list[str] = []
            default_b = dist.get("DefaultCacheBehavior", {}) or {}
            if default_b.get("ViewerProtocolPolicy"):
                policies.append(str(default_b["ViewerProtocolPolicy"]))
            cache_items = (dist.get("CacheBehaviors", {}) or {}).get("Items", []) or []
            for cb in cache_items:
                if isinstance(cb, dict) and cb.get("ViewerProtocolPolicy"):
                    policies.append(str(cb["ViewerProtocolPolicy"]))
            allows_http = any(p.strip().lower() == "allow-all" for p in policies)

            cert = dist.get("ViewerCertificate", {}) or {}
            min_tls = str(cert.get("MinimumProtocolVersion") or "")
            uses_default_cert = bool(cert.get("CloudFrontDefaultCertificate", False))
            weak_tls = uses_default_cert or min_tls in _WEAK_TLS_VERSIONS
            enabled = bool(dist.get("Enabled", True))

            resources.append(
                Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region="global",
                    service="cloudfront",
                    resource_type="aws_cloudfront_distribution",
                    native_id=dist_id,
                    name=domain,
                    attributes={
                        "distribution_id": dist_id,
                        "arn": str(dist.get("ARN") or ""),
                        "domain_name": domain,
                        "enabled": enabled,
                        "allows_http": allows_http,
                        "viewer_protocol_policies": policies,
                        "minimum_protocol_version": min_tls,
                        "cloudfront_default_certificate": uses_default_cert,
                        "weak_tls": weak_tls,
                    },
                    context=ExposureContext(
                        exposure=(
                            ExposureLevel.PUBLIC_INTERNET if enabled else ExposureLevel.ISOLATED
                        ),
                        internet_reachable=enabled,
                    ),
                )
            )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))


class CloudWatchLogsCollector:
    """Collects CloudWatch Log Groups per region for retention and KMS encryption posture."""

    provider = ProviderType.AWS
    service = "logs"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("logs:DescribeLogGroups",)

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            logs_client = self._sm.client("logs", region_name=region)
            groups: list[dict[str, Any]] = []
            try:
                paginator = logs_client.get_paginator("describe_log_groups")
                for page in paginator.paginate():
                    groups.extend(page.get("logGroups", []) or [])
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.logs",
                        reason=reason,
                        message=f"logs:DescribeLogGroups({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
                continue

            for grp in groups:
                lg_name = str(grp.get("logGroupName") or "")
                if not lg_name:
                    continue
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="logs",
                    native_id=lg_name,
                )
                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="logs",
                        resource_type="aws_cloudwatch_log_group",
                        native_id=lg_name,
                        name=lg_name,
                        attributes={
                            "log_group_name": lg_name,
                            "arn": str(grp.get("arn") or ""),
                            "retention_in_days": grp.get("retentionInDays"),
                            "kms_key_id": grp.get("kmsKeyId"),
                        },
                        context=ExposureContext(exposure=ExposureLevel.VPC_INTERNAL),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))
