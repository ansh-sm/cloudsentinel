"""AWS boto3 session factory, rate limiting, and non-fatal error classification."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, cast

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.exceptions import ProviderConnectionError
from cloudsentinel.core.interfaces import CloudCollector
from cloudsentinel.core.models import (
    CollectionResult,
    EvaluationIssue,
    EvaluationReason,
    Resource,
)


class TokenBucketRateLimiter:
    """Thread-safe token bucket limiter to avoid AWS API throttling."""

    def __init__(self, rate_per_sec: float = 20.0, capacity: float = 40.0) -> None:
        self._rate = rate_per_sec
        self._capacity = capacity
        self._tokens = capacity
        self._last = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        """Block briefly until one request token is available."""
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = now - self._last
                self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
                self._last = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                wait_seconds = (1.0 - self._tokens) / self._rate
            time.sleep(min(wait_seconds, 0.25))


class AWSSessionManager:
    """Dependency-injected boto3 session wrapper supporting AWS, LocalStack, and moto."""

    def __init__(
        self,
        scope: ScanScope,
        session: boto3.Session | None = None,
        rate_limiter: TokenBucketRateLimiter | None = None,
        known_account_id: str | None = None,
    ) -> None:
        self.scope = scope
        self.rate_limiter = rate_limiter or TokenBucketRateLimiter()
        self._lock = threading.Lock()
        self._account_id: str | None = known_account_id

        if session is not None:
            self.session = session
        elif scope.use_localstack:
            self.session = boto3.Session(
                aws_access_key_id="test",
                aws_secret_access_key="test",  # noqa: S106
                region_name=scope.regions[0],
            )
        else:
            self.session = boto3.Session(region_name=scope.regions[0])

        self.boto_config = Config(
            retries={"mode": "adaptive", "max_attempts": 5},
            s3={"addressing_style": "path"},
            connect_timeout=5,
            read_timeout=15,
        )

    @property
    def endpoint_url(self) -> str | None:
        """Return explicit endpoint URL only when targeting LocalStack."""
        return self.scope.endpoint_url if self.scope.use_localstack else None

    def client(self, service_name: str, region_name: str | None = None) -> Any:
        """Create a configured boto3 client for the target service and region."""
        return cast(Any, self.session).client(
            service_name,
            region_name=region_name or self.scope.regions[0],
            endpoint_url=self.endpoint_url,
            config=self.boto_config,
        )

    def get_account_id(self) -> str:
        """Resolve and cache the target AWS account ID via STS GetCallerIdentity."""
        with self._lock:
            if self._account_id is not None:
                return self._account_id
            sts = self.client("sts")
            try:
                self.rate_limiter.acquire()
                identity = sts.get_caller_identity()
            except (ClientError, BotoCoreError) as exc:
                raise ProviderConnectionError(
                    f"Failed to resolve AWS caller identity: {exc}"
                ) from exc
            account = str(identity["Account"])
            self._account_id = account
            return account

    def call(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Invoke a boto3 API call guarded by the rate limiter."""
        self.rate_limiter.acquire()
        return fn(*args, **kwargs)

    def assume_account_session(
        self,
        account_id: str,
        *,
        role_name: str,
        external_id: str | None = None,
    ) -> AWSSessionManager:
        """Assume a read-only IAM role into target AWS account_id with shared rate limiter."""
        caller_account = self.get_account_id()
        if account_id == caller_account:
            return self

        sts = self.client("sts")
        params: dict[str, Any] = {
            "RoleArn": f"arn:aws:iam::{account_id}:role/{role_name}",
            "RoleSessionName": "cloudsentinel-readonly",
            "DurationSeconds": 900,
        }
        if external_id:
            params["ExternalId"] = external_id

        try:
            self.rate_limiter.acquire()
            resp = sts.assume_role(**params)
        except (ClientError, BotoCoreError) as exc:
            raise ProviderConnectionError(
                f"STS AssumeRole failed for role '{role_name}': {exc}"
            ) from exc

        creds = resp.get("Credentials", {})
        child_session = boto3.Session(
            aws_access_key_id=str(creds["AccessKeyId"]),
            aws_secret_access_key=str(creds["SecretAccessKey"]),
            aws_session_token=str(creds["SessionToken"]),
            region_name=self.scope.regions[0],
        )
        return AWSSessionManager(
            self.scope,
            session=child_session,
            rate_limiter=self.rate_limiter,
            known_account_id=account_id,
        )


def classify_client_error(
    exc: ClientError, *, use_localstack: bool = False
) -> tuple[EvaluationReason, str]:
    """Map botocore ClientError to a normalized EvaluationReason and message."""
    err = exc.response.get("Error", {})
    code = str(err.get("Code", "UnknownError"))
    message = str(err.get("Message", str(exc)))

    if code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}:
        return EvaluationReason.ACCESS_DENIED, code
    if code in {"Throttling", "ThrottlingException", "RequestLimitExceeded", "SlowDown"}:
        return EvaluationReason.THROTTLED, code
    if use_localstack and code in {
        "InternalFailure",
        "NotImplemented",
        "UnknownOperationException",
    }:
        return EvaluationReason.NOT_SUPPORTED, f"could not evaluate (emulator limitation): {code}"
    return EvaluationReason.API_ERROR, f"{code}: {message}"


def collect_concurrently(
    collectors: Sequence[CloudCollector],
    scope: ScanScope,
) -> CollectionResult:
    """Run multiple collectors concurrently and merge resources and issues."""
    all_resources: list[Resource] = []
    all_issues: list[EvaluationIssue] = []

    if not collectors:
        return CollectionResult()

    workers = min(scope.max_workers, len(collectors))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {pool.submit(c.collect, scope): c for c in collectors}
        for future in as_completed(future_map):
            collector = future_map[future]
            try:
                res = future.result()
                all_resources.extend(res.resources)
                all_issues.extend(res.evaluation_issues)
            except Exception as exc:  # pragma: no cover - defensive boundary
                all_issues.append(
                    EvaluationIssue(
                        collector=f"{collector.provider.value}.{collector.service}",
                        reason=EvaluationReason.API_ERROR,
                        message=f"Unexpected collector failure: {exc}",
                    )
                )

    return CollectionResult(
        resources=tuple(all_resources),
        evaluation_issues=tuple(all_issues),
    )


def discover_organization_accounts(
    session_manager: AWSSessionManager,
    scope: ScanScope,
) -> tuple[tuple[str, ...], tuple[EvaluationIssue, ...]]:
    """Discover ACTIVE AWS Organizations accounts using strictly read-only ListAccounts."""
    orgs = session_manager.client("organizations")
    accounts: list[str] = []
    issues: list[EvaluationIssue] = []

    try:
        paginator = orgs.get_paginator("list_accounts")
        for page in paginator.paginate():
            session_manager.rate_limiter.acquire()
            items = page.get("Accounts", []) if isinstance(page, dict) else []
            for acct in items if isinstance(items, list) else []:
                if not isinstance(acct, dict):
                    continue
                if str(acct.get("Status", "ACTIVE")).upper() == "ACTIVE" and acct.get("Id"):
                    accounts.append(str(acct["Id"]))
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
        issues.append(
            EvaluationIssue(
                collector="aws.organizations",
                reason=reason,
                message=f"organizations:ListAccounts: {msg}",
                raw_error_code=code,
            )
        )
        return (session_manager.get_account_id(),), tuple(issues)
    except BotoCoreError as exc:  # pragma: no cover
        issues.append(
            EvaluationIssue(
                collector="aws.organizations",
                reason=EvaluationReason.API_ERROR,
                message=f"organizations:ListAccounts failed: {exc}",
            )
        )
        return (session_manager.get_account_id(),), tuple(issues)

    if not accounts:
        return (session_manager.get_account_id(),), tuple(issues)
    return tuple(dict.fromkeys(accounts)), tuple(issues)
