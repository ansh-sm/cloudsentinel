"""Read-only AWS SNS and SQS collectors with standalone resource policy evaluation."""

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


class SNSCollector:
    """Collects Amazon SNS topics and evaluates resource policies for public access."""

    provider = ProviderType.AWS
    service = "sns"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("sns:ListTopics", "sns:GetTopicAttributes")

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            sns = self._sm.client("sns", region_name=region)
            try:
                paginator = sns.get_paginator("list_topics")
                for page in paginator.paginate():
                    self._sm.rate_limiter.acquire()
                    for entry in page.get("Topics", []):
                        arn = str(entry.get("TopicArn", ""))
                        if not arn:
                            continue
                        topic_name = arn.split(":")[-1]
                        uid = Resource.make_uid(
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="sns",
                            native_id=topic_name,
                        )
                        attrs, evaluated = self._get_topic_attrs(sns, arn, uid, scope, issues)
                        policy_raw = attrs.get("Policy") if attrs else None
                        analysis = (
                            analyze_resource_policy(str(policy_raw) if policy_raw else None)
                            if evaluated
                            else None
                        )
                        is_public = analysis.is_public if analysis is not None else False
                        resources.append(
                            Resource(
                                uid=uid,
                                provider=ProviderType.AWS,
                                account_id=account_id,
                                region=region,
                                service="sns",
                                resource_type="aws_sns_topic",
                                native_id=topic_name,
                                name=topic_name,
                                attributes={
                                    "topic_arn": arn,
                                    "topic_name": topic_name,
                                    "kms_master_key_id": attrs.get("KmsMasterKeyId")
                                    if attrs
                                    else None,
                                    "policy_raw": policy_raw,
                                    "policy_evaluated": evaluated,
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
                                        else ExposureLevel.ISOLATED
                                        if evaluated
                                        else ExposureLevel.UNKNOWN
                                    ),
                                    internet_reachable=is_public if evaluated else None,
                                ),
                            )
                        )
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.sns",
                        reason=reason,
                        message=f"sns:ListTopics({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))

    def _get_topic_attrs(
        self, sns: Any, arn: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> tuple[dict[str, Any] | None, bool]:
        try:
            resp = self._sm.call(sns.get_topic_attributes, TopicArn=arn)
            attrs = resp.get("Attributes")
            return (dict(attrs) if isinstance(attrs, dict) else {}), True
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.sns",
                    resource_uid=uid,
                    reason=reason,
                    message=f"sns:GetTopicAttributes({arn}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return None, False


class SQSCollector:
    """Collects Amazon SQS queues and evaluates queue policies for public exposure."""

    provider = ProviderType.AWS
    service = "sqs"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return ("sqs:ListQueues", "sqs:GetQueueAttributes")

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()

        for region in scope.regions:
            sqs = self._sm.client("sqs", region_name=region)
            try:
                paginator = sqs.get_paginator("list_queues")
                for page in paginator.paginate():
                    self._sm.rate_limiter.acquire()
                    for queue_url in page.get("QueueUrls", []):
                        q_name = str(queue_url).rstrip("/").split("/")[-1]
                        uid = Resource.make_uid(
                            provider=ProviderType.AWS,
                            account_id=account_id,
                            region=region,
                            service="sqs",
                            native_id=q_name,
                        )
                        attrs, evaluated = self._get_queue_attrs(
                            sqs, str(queue_url), uid, scope, issues
                        )
                        policy_raw = attrs.get("Policy") if attrs else None
                        analysis = (
                            analyze_resource_policy(str(policy_raw) if policy_raw else None)
                            if evaluated
                            else None
                        )
                        is_public = analysis.is_public if analysis is not None else False
                        resources.append(
                            Resource(
                                uid=uid,
                                provider=ProviderType.AWS,
                                account_id=account_id,
                                region=region,
                                service="sqs",
                                resource_type="aws_sqs_queue",
                                native_id=q_name,
                                name=q_name,
                                attributes={
                                    "queue_url": str(queue_url),
                                    "queue_arn": attrs.get("QueueArn", "") if attrs else "",
                                    "kms_master_key_id": attrs.get("KmsMasterKeyId")
                                    if attrs
                                    else None,
                                    "sqs_managed_sse_enabled": (
                                        attrs.get("SqsManagedSseEnabled") if attrs else None
                                    ),
                                    "policy_raw": policy_raw,
                                    "policy_evaluated": evaluated,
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
                                        else ExposureLevel.ISOLATED
                                        if evaluated
                                        else ExposureLevel.UNKNOWN
                                    ),
                                    internet_reachable=is_public if evaluated else None,
                                ),
                            )
                        )
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.sqs",
                        reason=reason,
                        message=f"sqs:ListQueues({region}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))

    def _get_queue_attrs(
        self, sqs: Any, queue_url: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> tuple[dict[str, Any] | None, bool]:
        try:
            resp = self._sm.call(
                sqs.get_queue_attributes,
                QueueUrl=queue_url,
                AttributeNames=["QueueArn", "Policy", "KmsMasterKeyId", "SqsManagedSseEnabled"],
            )
            attrs = resp.get("Attributes")
            return (dict(attrs) if isinstance(attrs, dict) else {}), True
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.sqs",
                    resource_uid=uid,
                    reason=reason,
                    message=f"sqs:GetQueueAttributes({queue_url}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return None, False
