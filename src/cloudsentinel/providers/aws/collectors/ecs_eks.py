"""Read-only AWS ECS Task Definition and EKS Cluster collectors."""

from __future__ import annotations

import re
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

_SECRET_ENV_NAME_RE = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|"
    r"SECRET_KEY|AUTH_KEY|CLIENT_SECRET|DB_PASS|JWT_SECRET|SIGNING_KEY)(?:$|_)",
    re.IGNORECASE,
)


def _extract_tags(raw_tags: Any) -> dict[str, str]:
    if isinstance(raw_tags, dict):
        return {str(k): str(v) for k, v in raw_tags.items()}
    if isinstance(raw_tags, list):
        out: dict[str, str] = {}
        for item in raw_tags:
            if isinstance(item, dict) and "key" in item:
                out[str(item["key"])] = str(item.get("value", ""))
            elif isinstance(item, dict) and "Key" in item:
                out[str(item["Key"])] = str(item.get("Value", ""))
        return out
    return {}


class ECSCollector:
    """Collects ECS task definition container privilege and plaintext secret posture."""

    provider = ProviderType.AWS
    service = "ecs"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("ecs:ListTaskDefinitions", "ecs:DescribeTaskDefinition")

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            ecs = self._sm.client("ecs", region_name=region)
            task_arns: list[str] = []
            try:
                paginator = ecs.get_paginator("list_task_definitions")
                for page in paginator.paginate(status="ACTIVE"):
                    task_arns.extend(str(arn) for arn in page.get("taskDefinitionArns", []) if arn)
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.ecs",
                        reason=reason,
                        message=f"ecs:ListTaskDefinitions({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
                continue

            for td_arn in task_arns:
                native_id = td_arn.split("/")[-1] if "/" in td_arn else td_arn
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="ecs",
                    native_id=native_id,
                )
                try:
                    resp = self._sm.call(
                        ecs.describe_task_definition,
                        taskDefinition=td_arn,
                        include=["TAGS"],
                    )
                except ClientError as exc:
                    err_code = str(exc.response.get("Error", {}).get("Code", ""))
                    if err_code in {"InvalidParameterException", "ClientException"}:
                        try:
                            resp = self._sm.call(
                                ecs.describe_task_definition, taskDefinition=td_arn
                            )
                        except ClientError as retry_exc:
                            reason, msg = classify_client_error(
                                retry_exc, use_localstack=scope.use_localstack
                            )
                            issues.append(
                                EvaluationIssue(
                                    collector="aws.ecs",
                                    reason=reason,
                                    message=f"ecs:DescribeTaskDefinition({native_id}): {msg}",
                                    resource_uid=uid,
                                    raw_error_code=str(
                                        retry_exc.response.get("Error", {}).get("Code", "")
                                    ),
                                )
                            )
                            continue
                    else:
                        reason, msg = classify_client_error(
                            exc, use_localstack=scope.use_localstack
                        )
                        issues.append(
                            EvaluationIssue(
                                collector="aws.ecs",
                                reason=reason,
                                message=f"ecs:DescribeTaskDefinition({native_id}): {msg}",
                                resource_uid=uid,
                                raw_error_code=err_code,
                            )
                        )
                        continue

                td = resp.get("taskDefinition", {}) or {}
                tags = _extract_tags(resp.get("tags", td.get("tags", {})))
                family = str(td.get("family") or native_id.split(":")[0])
                revision = int(td.get("revision") or 1)
                containers = td.get("containerDefinitions", []) or []

                privileged_containers: list[str] = []
                plaintext_secret_env_keys: list[str] = []
                container_names: list[str] = []
                for c in containers:
                    if not isinstance(c, dict):
                        continue
                    cname = str(c.get("name") or "container")
                    container_names.append(cname)
                    if bool(c.get("privileged", False)):
                        privileged_containers.append(cname)
                    # Record ONLY environment variable names, never raw secret values.
                    for env_entry in c.get("environment", []) or []:
                        if not isinstance(env_entry, dict):
                            continue
                        env_name = str(env_entry.get("name") or "")
                        if env_name and _SECRET_ENV_NAME_RE.search(env_name):
                            plaintext_secret_env_keys.append(f"{cname}:{env_name}")

                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="ecs",
                        resource_type="aws_ecs_task_definition",
                        native_id=native_id,
                        name=f"{family}:{revision}",
                        tags=tags,
                        attributes={
                            "task_definition_arn": str(td.get("taskDefinitionArn") or td_arn),
                            "family": family,
                            "revision": revision,
                            "network_mode": str(td.get("networkMode") or "bridge"),
                            "container_names": container_names,
                            "privileged_containers": privileged_containers,
                            "has_privileged_container": len(privileged_containers) > 0,
                            "plaintext_secret_env_keys": plaintext_secret_env_keys,
                            "has_plaintext_secrets": len(plaintext_secret_env_keys) > 0,
                            "tags": tags,
                        },
                        context=ExposureContext(exposure=ExposureLevel.VPC_INTERNAL),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))


class EKSCollector:
    """Collects EKS cluster public endpoint exposure and control-plane audit logging posture."""

    provider = ProviderType.AWS
    service = "eks"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("eks:ListClusters", "eks:DescribeCluster")

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            eks = self._sm.client("eks", region_name=region)
            cluster_names: list[str] = []
            try:
                paginator = eks.get_paginator("list_clusters")
                for page in paginator.paginate():
                    cluster_names.extend(str(c) for c in page.get("clusters", []) if c)
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.eks",
                        reason=reason,
                        message=f"eks:ListClusters({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
                continue

            for cname in cluster_names:
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="eks",
                    native_id=cname,
                )
                try:
                    desc = self._sm.call(eks.describe_cluster, name=cname)
                except ClientError as exc:
                    reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                    issues.append(
                        EvaluationIssue(
                            collector="aws.eks",
                            reason=reason,
                            message=f"eks:DescribeCluster({cname}): {msg}",
                            resource_uid=uid,
                            raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                        )
                    )
                    continue

                cluster = desc.get("cluster", {}) or {}
                vpc_cfg = cluster.get("resourcesVpcConfig", {}) or {}
                endpoint_public = bool(vpc_cfg.get("endpointPublicAccess", True))
                endpoint_private = bool(vpc_cfg.get("endpointPrivateAccess", False))
                raw_cidrs = vpc_cfg.get("publicAccessCidrs") or []
                public_cidrs = [str(c) for c in raw_cidrs if c]
                # EKS defaults empty publicAccessCidrs to 0.0.0.0/0 when public endpoint is enabled.
                open_public_access = endpoint_public and (
                    not public_cidrs or "0.0.0.0/0" in public_cidrs or "::/0" in public_cidrs
                )

                enabled_types: set[str] = set()
                logging_cfg = cluster.get("logging", {}) or {}
                for grp in logging_cfg.get("clusterLogging", []) or []:
                    if isinstance(grp, dict) and bool(grp.get("enabled", False)):
                        for log_type in grp.get("types", []) or []:
                            if log_type:
                                enabled_types.add(str(log_type))

                missing_required = [t for t in ("audit", "authenticator") if t not in enabled_types]
                tags = _extract_tags(cluster.get("tags", {}))

                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.AWS,
                        account_id=account_id,
                        region=region,
                        service="eks",
                        resource_type="aws_eks_cluster",
                        native_id=cname,
                        name=cname,
                        tags=tags,
                        attributes={
                            "cluster_name": cname,
                            "arn": str(cluster.get("arn") or ""),
                            "version": str(cluster.get("version") or ""),
                            "status": str(cluster.get("status") or ""),
                            "endpoint_public_access": endpoint_public,
                            "endpoint_private_access": endpoint_private,
                            "public_access_cidrs": public_cidrs,
                            "open_public_access": open_public_access,
                            "enabled_log_types": sorted(enabled_types),
                            "missing_required_log_types": missing_required,
                            "audit_and_auth_logging_enabled": len(missing_required) == 0,
                            "encryption_config_present": bool(cluster.get("encryptionConfig")),
                            "tags": tags,
                        },
                        context=ExposureContext(
                            exposure=(
                                ExposureLevel.PUBLIC_INTERNET
                                if open_public_access
                                else ExposureLevel.VPC_INTERNAL
                            ),
                            has_public_ip=endpoint_public,
                        ),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))
