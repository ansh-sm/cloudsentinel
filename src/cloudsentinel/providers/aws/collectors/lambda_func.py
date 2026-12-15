"""Read-only AWS Lambda function and Function URL collector."""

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


class LambdaCollector:
    """Collects AWS Lambda functions, execution roles, and Function URL auth configs."""

    provider = ProviderType.AWS
    service = "lambda"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "lambda:ListFunctions",
            "lambda:GetFunctionUrlConfig",
        )

    def _get_url_config(
        self,
        lam: Any,
        fn_name: str,
        uid: str,
        scope: ScanScope,
        issues: list[EvaluationIssue],
    ) -> tuple[str | None, str | None, bool]:
        try:
            resp = self._sm.call(lam.get_function_url_config, FunctionName=fn_name)
            url = str(resp.get("FunctionUrl", "")) or None
            auth = str(resp.get("AuthType", "")) or None
            return url, auth, True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code == "ResourceNotFoundException":
                return None, None, True
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.lambda",
                    resource_uid=uid,
                    reason=reason,
                    message=f"lambda:GetFunctionUrlConfig({fn_name}): {msg}",
                    raw_error_code=code,
                )
            )
            return None, None, False

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            lam = self._sm.client("lambda", region_name=region)
            try:
                paginator = lam.get_paginator("list_functions")
                for page in paginator.paginate():
                    self._sm.rate_limiter.acquire()
                    for fn in page.get("Functions", []):
                        fn_name = str(fn.get("FunctionName", ""))
                        if not fn_name:
                            continue
                        uid = Resource.make_uid(
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="lambda",
                            native_id=fn_name,
                        )
                        fn_url, auth_type, url_evaluated = self._get_url_config(
                            lam, fn_name, uid, scope, issues
                        )
                        is_public_url = fn_url is not None and str(auth_type).upper() == "NONE"
                        vpc_cfg: dict[str, Any] = fn.get("VpcConfig") or {}
                        resources.append(
                            Resource(
                                uid=uid,
                                provider=ProviderType.AWS,
                                account_id=account_id,
                                region=region,
                                service="lambda",
                                resource_type="aws_lambda_function",
                                native_id=fn_name,
                                name=fn_name,
                                attributes={
                                    "function_name": fn_name,
                                    "arn": str(fn.get("FunctionArn", "")),
                                    "role_arn": str(fn.get("Role", "")),
                                    "runtime": str(fn.get("Runtime", "")),
                                    "function_url": fn_url,
                                    "auth_type": auth_type,
                                    "url_evaluated": url_evaluated,
                                    "vpc_subnet_ids": list(vpc_cfg.get("SubnetIds", [])),
                                },
                                context=ExposureContext(
                                    exposure=(
                                        ExposureLevel.PUBLIC_INTERNET
                                        if is_public_url
                                        else ExposureLevel.VPC_INTERNAL
                                        if vpc_cfg.get("SubnetIds")
                                        else ExposureLevel.ISOLATED
                                    ),
                                    internet_reachable=is_public_url,
                                ),
                            )
                        )
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.lambda",
                        reason=reason,
                        message=f"lambda:ListFunctions({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))
