"""Read-only AWS IAM user collector (console access and MFA devices)."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import (
    CollectionResult,
    EvaluationIssue,
    ExposureContext,
    ExposureLevel,
    PrivilegeLevel,
    ProviderType,
    Resource,
)
from cloudsentinel.providers.aws.session import AWSSessionManager, classify_client_error


class IAMCollector:
    """Collects IAM users, console login profile presence, and MFA status."""

    provider = ProviderType.AWS
    service = "iam"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "iam:ListUsers",
            "iam:GetLoginProfile",
            "iam:ListMFADevices",
            "iam:ListUserTags",
        )

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()
        iam = self._sm.client("iam")

        users: list[dict[str, Any]] = []
        try:
            paginator = iam.get_paginator("list_users")
            for page in paginator.paginate():
                self._sm.rate_limiter.acquire()
                users.extend(page.get("Users", []))
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    reason=reason,
                    message=f"iam:ListUsers failed: {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return CollectionResult(evaluation_issues=tuple(issues))

        for user in users:
            username = str(user["UserName"])
            uid = Resource.make_uid(
                provider=ProviderType.AWS,
                account_id=account_id,
                region="global",
                service="iam",
                native_id=username,
            )

            has_console = self._has_login_profile(iam, username, uid, scope, issues)
            mfa_devices = self._list_mfa_devices(iam, username, uid, scope, issues)
            tags = self._list_user_tags(iam, username, uid, scope, issues)

            mfa_enabled = len(mfa_devices) > 0 if mfa_devices is not None else None
            if has_console is True:
                exposure = ExposureLevel.PUBLIC_INTERNET
                internet_reachable: bool | None = True
            elif has_console is False:
                exposure = ExposureLevel.ISOLATED
                internet_reachable = False
            else:
                exposure = ExposureLevel.UNKNOWN
                internet_reachable = None

            resources.append(
                Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region="global",
                    service="iam",
                    resource_type="aws_iam_user",
                    native_id=username,
                    name=username,
                    tags=tags,
                    attributes={
                        "user_name": username,
                        "arn": str(user.get("Arn", "")),
                        "user_id": str(user.get("UserId", "")),
                        "has_console_access": has_console,
                        "mfa_devices": mfa_devices,
                        "mfa_enabled": mfa_enabled,
                        "password_last_used": (
                            user["PasswordLastUsed"].isoformat()
                            if user.get("PasswordLastUsed")
                            else None
                        ),
                    },
                    context=ExposureContext(
                        exposure=exposure,
                        privilege=PrivilegeLevel.WRITE if has_console else PrivilegeLevel.READ,
                        internet_reachable=internet_reachable,
                    ),
                )
            )

        return CollectionResult(
            resources=tuple(resources),
            evaluation_issues=tuple(issues),
        )

    def _has_login_profile(
        self, iam: Any, username: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> bool | None:
        try:
            self._sm.call(iam.get_login_profile, UserName=username)
            return True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"NoSuchEntity", "NoSuchEntityException"}:
                return False
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    resource_uid=uid,
                    reason=reason,
                    message=f"iam:GetLoginProfile({username}): {msg}",
                    raw_error_code=code,
                )
            )
            return None

    def _list_mfa_devices(
        self, iam: Any, username: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> list[dict[str, Any]] | None:
        try:
            resp = self._sm.call(iam.list_mfa_devices, UserName=username)
            return [
                {
                    "serial_number": str(d.get("SerialNumber", "")),
                    "enable_date": (d["EnableDate"].isoformat() if d.get("EnableDate") else None),
                }
                for d in resp.get("MFADevices", [])
            ]
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    resource_uid=uid,
                    reason=reason,
                    message=f"iam:ListMFADevices({username}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return None

    def _list_user_tags(
        self, iam: Any, username: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> dict[str, str]:
        try:
            resp = self._sm.call(iam.list_user_tags, UserName=username)
            return {
                str(t["Key"]): str(t["Value"])
                for t in resp.get("Tags", [])
                if "Key" in t and "Value" in t
            }
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"NoSuchEntity", "NoSuchEntityException"}:
                return {}
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    resource_uid=uid,
                    reason=reason,
                    message=f"iam:ListUserTags({username}): {msg}",
                    raw_error_code=code,
                )
            )
            return {}
