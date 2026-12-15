"""Read-only AWS ELBv2 and ECR collectors."""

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
from cloudsentinel.providers.aws.policy_analyzer import analyze_resource_policy
from cloudsentinel.providers.aws.session import AWSSessionManager, classify_client_error


class ELBv2Collector:
    """Collects ALB/NLB load balancers, listeners, redirect actions, and TLS policies."""

    provider = ProviderType.AWS
    service = "elbv2"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "elasticloadbalancing:DescribeLoadBalancers",
            "elasticloadbalancing:DescribeListeners",
        )

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            elb = self._sm.client("elbv2", region_name=region)
            try:
                paginator = elb.get_paginator("describe_load_balancers")
                for page in paginator.paginate():
                    self._sm.rate_limiter.acquire()
                    for lb in page.get("LoadBalancers", []):
                        lb_arn = str(lb.get("LoadBalancerArn", ""))
                        lb_name = str(lb.get("LoadBalancerName", lb_arn))
                        if not lb_arn:
                            continue
                        uid = Resource.make_uid(
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="elbv2",
                            native_id=lb_name,
                        )
                        listeners, list_eval = self._describe_listeners(
                            elb, lb_arn, uid, scope, issues
                        )
                        scheme = str(lb.get("Scheme", "internal"))
                        internet_facing = scheme == "internet-facing"
                        resources.append(
                            Resource(
                                uid=uid,
                                provider=ProviderType.AWS,
                                account_id=account_id,
                                region=region,
                                service="elbv2",
                                resource_type="aws_lb",
                                native_id=lb_name,
                                name=lb_name,
                                attributes={
                                    "arn": lb_arn,
                                    "lb_name": lb_name,
                                    "scheme": scheme,
                                    "lb_type": str(lb.get("Type", "application")),
                                    "vpc_id": str(lb.get("VpcId", "")),
                                    "security_groups": list(lb.get("SecurityGroups", [])),
                                    "listeners": listeners,
                                    "listeners_evaluated": list_eval,
                                },
                                context=ExposureContext(
                                    exposure=(
                                        ExposureLevel.PUBLIC_INTERNET
                                        if internet_facing
                                        else ExposureLevel.VPC_INTERNAL
                                    ),
                                    internet_reachable=internet_facing,
                                ),
                            )
                        )
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.elbv2",
                        reason=reason,
                        message=f"elasticloadbalancing:DescribeLoadBalancers({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))

    def _describe_listeners(
        self, elb: Any, lb_arn: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> tuple[list[dict[str, Any]], bool]:
        try:
            resp = self._sm.call(elb.describe_listeners, LoadBalancerArn=lb_arn)
            out: list[dict[str, Any]] = []
            for lst in resp.get("Listeners", []):
                actions = lst.get("DefaultActions", [])
                has_https_redirect = any(
                    isinstance(a, dict)
                    and a.get("Type") == "redirect"
                    and str((a.get("RedirectConfig") or {}).get("Protocol", "")).upper() == "HTTPS"
                    for a in actions
                )
                target_group_arns = [
                    str(a["TargetGroupArn"])
                    for a in actions
                    if isinstance(a, dict) and a.get("TargetGroupArn")
                ]
                out.append(
                    {
                        "listener_arn": str(lst.get("ListenerArn", "")),
                        "port": int(lst.get("Port", 0) or 0),
                        "protocol": str(lst.get("Protocol", "")),
                        "ssl_policy": str(lst.get("SslPolicy", "")) or None,
                        "has_https_redirect": has_https_redirect,
                        "target_group_arns": target_group_arns,
                    }
                )
            return out, True
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.elbv2",
                    resource_uid=uid,
                    reason=reason,
                    message=f"elasticloadbalancing:DescribeListeners({lb_arn}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return [], False


class ECRCollector:
    """Collects ECR repositories, tag immutability, scan-on-push, and repo policies."""

    provider = ProviderType.AWS
    service = "ecr"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("ecr:DescribeRepositories", "ecr:GetRepositoryPolicy")

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            ecr = self._sm.client("ecr", region_name=region)
            try:
                paginator = ecr.get_paginator("describe_repositories")
                for page in paginator.paginate():
                    self._sm.rate_limiter.acquire()
                    for repo in page.get("repositories", []):
                        repo_name = str(repo.get("repositoryName", ""))
                        if not repo_name:
                            continue
                        uid = Resource.make_uid(
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="ecr",
                            native_id=repo_name,
                        )
                        policy_raw, pol_eval = self._get_repo_policy(
                            ecr, repo_name, uid, scope, issues
                        )
                        analysis = analyze_resource_policy(policy_raw) if pol_eval else None
                        is_public = analysis.is_public if analysis is not None else False
                        scan_cfg: dict[str, Any] = repo.get("imageScanningConfiguration") or {}
                        enc_cfg: dict[str, Any] = repo.get("encryptionConfiguration") or {}
                        resources.append(
                            Resource(
                                uid=uid,
                                provider=ProviderType.AWS,
                                account_id=account_id,
                                region=region,
                                service="ecr",
                                resource_type="aws_ecr_repository",
                                native_id=repo_name,
                                name=repo_name,
                                attributes={
                                    "repository_name": repo_name,
                                    "arn": str(repo.get("repositoryArn", "")),
                                    "image_tag_mutability": str(
                                        repo.get("imageTagMutability", "MUTABLE")
                                    ),
                                    "scan_on_push": bool(scan_cfg.get("scanOnPush", False)),
                                    "encryption_type": str(enc_cfg.get("encryptionType", "AES256")),
                                    "policy_raw": policy_raw,
                                    "policy_evaluated": pol_eval,
                                    "policy_analysis": (
                                        analysis.model_dump(mode="json")
                                        if analysis is not None
                                        else None
                                    ),
                                },
                                context=ExposureContext(
                                    exposure=(
                                        ExposureLevel.PUBLIC_INTERNET
                                        if is_public
                                        else ExposureLevel.VPC_INTERNAL
                                    ),
                                    internet_reachable=is_public,
                                ),
                            )
                        )
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.ecr",
                        reason=reason,
                        message=f"ecr:DescribeRepositories({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))

    def _get_repo_policy(
        self, ecr: Any, repo_name: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> tuple[str | None, bool]:
        try:
            resp = self._sm.call(ecr.get_repository_policy, repositoryName=repo_name)
            pol = resp.get("policyText")
            return (str(pol) if pol is not None else None), True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code == "RepositoryPolicyNotFoundException":
                return None, True
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.ecr",
                    resource_uid=uid,
                    reason=reason,
                    message=f"ecr:GetRepositoryPolicy({repo_name}): {msg}",
                    raw_error_code=code,
                )
            )
            return None, False
