"""Read-only AWS IAM user collector (console access and MFA devices)."""

from __future__ import annotations

import json
import urllib.parse
from datetime import UTC, datetime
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
            "iam:GetAccountSummary",
            "iam:ListUsers",
            "iam:GetLoginProfile",
            "iam:ListMFADevices",
            "iam:ListUserTags",
            "iam:ListAccessKeys",
            "iam:GetAccessKeyLastUsed",
            "iam:ListUserPolicies",
            "iam:GetUserPolicy",
            "iam:ListAttachedUserPolicies",
            "iam:ListPolicies",
            "iam:GetPolicy",
            "iam:GetPolicyVersion",
            "iam:ListRoles",
            "iam:ListRolePolicies",
            "iam:GetRolePolicy",
            "iam:ListAttachedRolePolicies",
            "iam:ListInstanceProfiles",
        )

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []
        account_id = self._sm.get_account_id()
        iam = self._sm.client("iam")

        account_resource = self._collect_account_resource(iam, account_id, scope, issues)
        if account_resource is not None:
            resources.append(account_resource)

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

        policy_doc_cache: dict[str, dict[str, Any]] = {}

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
            access_keys, keys_evaluated = self._list_access_keys(iam, username, uid, scope, issues)
            inline_policies = self._list_inline_user_policies(iam, username, uid, scope, issues)
            attached_policies = self._list_attached_policies(
                iam,
                owner_type="user",
                owner_name=username,
                uid=uid,
                scope=scope,
                issues=issues,
                doc_cache=policy_doc_cache,
            )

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
                        "create_date": (
                            user["CreateDate"].isoformat()
                            if isinstance(user.get("CreateDate"), datetime)
                            else None
                        ),
                        "password_last_used": (
                            user["PasswordLastUsed"].isoformat()
                            if user.get("PasswordLastUsed")
                            else None
                        ),
                        "access_keys": access_keys,
                        "access_keys_evaluated": keys_evaluated,
                        "inline_policies": inline_policies,
                        "attached_policies": attached_policies,
                    },
                    context=ExposureContext(
                        exposure=exposure,
                        privilege=PrivilegeLevel.WRITE if has_console else PrivilegeLevel.READ,
                        internet_reachable=internet_reachable,
                    ),
                )
            )

        customer_policies = self._collect_customer_policies(iam, account_id, scope, issues)
        for pol in customer_policies:
            arn = str(pol.attributes.get("arn", ""))
            doc = pol.attributes.get("document")
            if arn and isinstance(doc, dict):
                policy_doc_cache[arn] = doc
        resources.extend(customer_policies)
        resources.extend(
            self._collect_roles(iam, account_id, scope, issues, doc_cache=policy_doc_cache)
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

    def _collect_account_resource(
        self, iam: Any, account_id: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> Resource | None:
        uid = Resource.make_uid(
            provider=ProviderType.AWS,
            account_id=account_id,
            region="global",
            service="iam",
            native_id="root-account",
        )
        summary_evaluated = False
        mfa_enabled: bool | None = None
        keys_present: int | None = None
        try:
            resp = self._sm.call(iam.get_account_summary)
            summary = resp.get("SummaryMap") if isinstance(resp, dict) else None
            if isinstance(summary, dict):
                summary_evaluated = True
                if "AccountMFAEnabled" in summary:
                    mfa_enabled = int(summary["AccountMFAEnabled"]) >= 1
                if "AccountAccessKeysPresent" in summary:
                    keys_present = int(summary["AccountAccessKeysPresent"])
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    resource_uid=uid,
                    reason=reason,
                    message=f"iam:GetAccountSummary: {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
        return Resource(
            uid=uid,
            provider=ProviderType.AWS,
            account_id=account_id,
            region="global",
            service="iam",
            resource_type="aws_iam_account",
            native_id="root-account",
            name="aws-root-account",
            attributes={
                "account_summary_evaluated": summary_evaluated,
                "account_mfa_enabled": mfa_enabled,
                "account_access_keys_present": keys_present,
                "use_localstack": scope.use_localstack,
            },
            context=ExposureContext(
                exposure=ExposureLevel.PUBLIC_INTERNET,
                privilege=PrivilegeLevel.ADMIN,
                internet_reachable=True,
            ),
        )

    def _list_access_keys(
        self, iam: Any, username: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> tuple[list[dict[str, Any]], bool]:
        try:
            resp = self._sm.call(iam.list_access_keys, UserName=username)
            raw_keys = resp.get("AccessKeyMetadata", []) if isinstance(resp, dict) else []
            if not isinstance(raw_keys, list):
                return [], True
            now = datetime.now(UTC)
            parsed: list[dict[str, Any]] = []
            for key_meta in raw_keys:
                if not isinstance(key_meta, dict):
                    continue
                kid = str(key_meta.get("AccessKeyId", ""))
                masked = f"****{kid[-4:]}" if len(kid) >= 4 else "****"
                created = key_meta.get("CreateDate")
                age_days: int | None = None
                created_iso: str | None = None
                if isinstance(created, datetime):
                    dt = created if created.tzinfo else created.replace(tzinfo=UTC)
                    age_days = max(0, int((now - dt).total_seconds() // 86400))
                    created_iso = dt.isoformat()
                last_used_iso = (
                    self._get_key_last_used(iam, kid, uid, scope, issues) if kid else None
                )
                parsed.append(
                    {
                        "access_key_id_masked": masked,
                        "status": str(key_meta.get("Status", "")),
                        "create_date": created_iso,
                        "age_days": age_days,
                        "last_used_date": last_used_iso,
                    }
                )
            return parsed, True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"NoSuchEntity", "NoSuchEntityException"}:
                return [], True
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    resource_uid=uid,
                    reason=reason,
                    message=f"iam:ListAccessKeys({username}): {msg}",
                    raw_error_code=code,
                )
            )
            return [], False

    def _get_key_last_used(
        self, iam: Any, key_id: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> str | None:
        try:
            resp = self._sm.call(iam.get_access_key_last_used, AccessKeyId=key_id)
            ak_lu = resp.get("AccessKeyLastUsed", {}) if isinstance(resp, dict) else {}
            last_used = ak_lu.get("LastUsedDate") if isinstance(ak_lu, dict) else None
            if isinstance(last_used, datetime):
                dt = last_used if last_used.tzinfo else last_used.replace(tzinfo=UTC)
                return dt.isoformat()
            return None
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"NoSuchEntity", "NoSuchEntityException"}:
                return None
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    resource_uid=uid,
                    reason=reason,
                    message=f"iam:GetAccessKeyLastUsed({key_id[-4:]}): {msg}",
                    raw_error_code=code,
                )
            )
            return None

    def _list_inline_user_policies(
        self, iam: Any, username: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> list[dict[str, Any]]:
        try:
            resp = self._sm.call(iam.list_user_policies, UserName=username)
            names = resp.get("PolicyNames", []) if isinstance(resp, dict) else []
            if not isinstance(names, list):
                return []
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"NoSuchEntity", "NoSuchEntityException"}:
                return []
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    resource_uid=uid,
                    reason=reason,
                    message=f"iam:ListUserPolicies({username}): {msg}",
                    raw_error_code=code,
                )
            )
            return []

        inline: list[dict[str, Any]] = []
        for pname in names:
            try:
                p_resp = self._sm.call(iam.get_user_policy, UserName=username, PolicyName=pname)
                raw_doc = p_resp.get("PolicyDocument") if isinstance(p_resp, dict) else None
                doc = _decode_policy_document(raw_doc)
                if doc is not None:
                    inline.append({"policy_name": str(pname), "document": doc})
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.iam",
                        resource_uid=uid,
                        reason=reason,
                        message=f"iam:GetUserPolicy({username}/{pname}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
        return inline

    def _collect_customer_policies(
        self, iam: Any, account_id: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> list[Resource]:
        raw_policies: list[dict[str, Any]] = []
        try:
            paginator = iam.get_paginator("list_policies")
            for page in paginator.paginate(Scope="Local"):
                self._sm.rate_limiter.acquire()
                items = page.get("Policies", []) if isinstance(page, dict) else []
                if isinstance(items, list):
                    raw_policies.extend(p for p in items if isinstance(p, dict))
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    reason=reason,
                    message=f"iam:ListPolicies(Local): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return []

        results: list[Resource] = []
        for pol in raw_policies:
            arn = str(pol.get("Arn", ""))
            name = str(pol.get("PolicyName", arn))
            ver_id = str(pol.get("DefaultVersionId", "v1"))
            att_count = int(pol.get("AttachmentCount", 0))
            uid = Resource.make_uid(
                provider=ProviderType.AWS,
                account_id=account_id,
                region="global",
                service="iam",
                native_id=arn or name,
            )
            doc: dict[str, Any] | None = None
            evaluated = False
            try:
                ver_resp = self._sm.call(iam.get_policy_version, PolicyArn=arn, VersionId=ver_id)
                pv = ver_resp.get("PolicyVersion", {}) if isinstance(ver_resp, dict) else {}
                doc = _decode_policy_document(pv.get("Document") if isinstance(pv, dict) else None)
                evaluated = True
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.iam",
                        resource_uid=uid,
                        reason=reason,
                        message=f"iam:GetPolicyVersion({name}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )

            results.append(
                Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region="global",
                    service="iam",
                    resource_type="aws_iam_policy",
                    native_id=arn or name,
                    name=name,
                    attributes={
                        "policy_name": name,
                        "arn": arn,
                        "attachment_count": att_count,
                        "document": doc,
                        "policy_evaluated": evaluated,
                    },
                    context=ExposureContext(
                        exposure=(
                            ExposureLevel.PUBLIC_INTERNET
                            if att_count > 0
                            else ExposureLevel.ISOLATED
                        ),
                        privilege=PrivilegeLevel.ADMIN if evaluated else PrivilegeLevel.NONE,
                    ),
                )
            )
        return results

    def _resolve_managed_policy_doc(
        self,
        iam: Any,
        policy_arn: str,
        uid: str,
        scope: ScanScope,
        issues: list[EvaluationIssue],
        doc_cache: dict[str, dict[str, Any]],
    ) -> dict[str, Any] | None:
        if policy_arn in doc_cache:
            return doc_cache[policy_arn]
        try:
            pol_resp = self._sm.call(iam.get_policy, PolicyArn=policy_arn)
            pol_obj = pol_resp.get("Policy", {}) if isinstance(pol_resp, dict) else {}
            ver_id = (
                str(pol_obj.get("DefaultVersionId", "v1")) if isinstance(pol_obj, dict) else "v1"
            )
            ver_resp = self._sm.call(iam.get_policy_version, PolicyArn=policy_arn, VersionId=ver_id)
            pv = ver_resp.get("PolicyVersion", {}) if isinstance(ver_resp, dict) else {}
            doc = _decode_policy_document(pv.get("Document") if isinstance(pv, dict) else None)
            if doc is not None:
                doc_cache[policy_arn] = doc
            return doc
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"NoSuchEntity", "NoSuchEntityException"}:
                return None
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    resource_uid=uid,
                    reason=reason,
                    message=f"iam:GetPolicy({policy_arn}): {msg}",
                    raw_error_code=code,
                )
            )
            return None

    def _list_attached_policies(
        self,
        iam: Any,
        *,
        owner_type: str,
        owner_name: str,
        uid: str,
        scope: ScanScope,
        issues: list[EvaluationIssue],
        doc_cache: dict[str, dict[str, Any]],
    ) -> list[dict[str, Any]]:
        api = (
            iam.list_attached_user_policies
            if owner_type == "user"
            else iam.list_attached_role_policies
        )
        kwarg = {"UserName": owner_name} if owner_type == "user" else {"RoleName": owner_name}
        try:
            resp = self._sm.call(api, **kwarg)
            items = resp.get("AttachedPolicies", []) if isinstance(resp, dict) else []
            if not isinstance(items, list):
                return []
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"NoSuchEntity", "NoSuchEntityException"}:
                return []
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    resource_uid=uid,
                    reason=reason,
                    message=f"iam:ListAttached{owner_type.title()}Policies({owner_name}): {msg}",
                    raw_error_code=code,
                )
            )
            return []

        attached: list[dict[str, Any]] = []
        for entry in items:
            if not isinstance(entry, dict):
                continue
            parn = str(entry.get("PolicyArn", ""))
            pname = str(entry.get("PolicyName", parn))
            if not parn:
                continue
            doc = self._resolve_managed_policy_doc(iam, parn, uid, scope, issues, doc_cache)
            attached.append({"policy_name": pname, "policy_arn": parn, "document": doc})
        return attached

    def _list_inline_role_policies(
        self, iam: Any, role_name: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> list[dict[str, Any]]:
        try:
            resp = self._sm.call(iam.list_role_policies, RoleName=role_name)
            names = resp.get("PolicyNames", []) if isinstance(resp, dict) else []
            if not isinstance(names, list):
                return []
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"NoSuchEntity", "NoSuchEntityException"}:
                return []
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    resource_uid=uid,
                    reason=reason,
                    message=f"iam:ListRolePolicies({role_name}): {msg}",
                    raw_error_code=code,
                )
            )
            return []

        inline: list[dict[str, Any]] = []
        for pname in names:
            try:
                p_resp = self._sm.call(iam.get_role_policy, RoleName=role_name, PolicyName=pname)
                raw_doc = p_resp.get("PolicyDocument") if isinstance(p_resp, dict) else None
                doc = _decode_policy_document(raw_doc)
                if doc is not None:
                    inline.append({"policy_name": str(pname), "document": doc})
            except ClientError as exc:
                reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
                issues.append(
                    EvaluationIssue(
                        collector="aws.iam",
                        resource_uid=uid,
                        reason=reason,
                        message=f"iam:GetRolePolicy({role_name}/{pname}): {msg}",
                        raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                    )
                )
        return inline

    def _map_profiles_by_role(
        self, iam: Any, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> dict[str, list[str]]:
        mapping: dict[str, list[str]] = {}
        try:
            paginator = iam.get_paginator("list_instance_profiles")
            for page in paginator.paginate():
                self._sm.rate_limiter.acquire()
                profiles = page.get("InstanceProfiles", []) if isinstance(page, dict) else []
                for prof in profiles if isinstance(profiles, list) else []:
                    if not isinstance(prof, dict):
                        continue
                    parn = str(prof.get("Arn", ""))
                    if not parn:
                        continue
                    roles = prof.get("Roles", [])
                    for role in roles if isinstance(roles, list) else []:
                        if isinstance(role, dict) and role.get("RoleName"):
                            mapping.setdefault(str(role["RoleName"]), []).append(parn)
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    reason=reason,
                    message=f"iam:ListInstanceProfiles: {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
        return mapping

    def _collect_roles(
        self,
        iam: Any,
        account_id: str,
        scope: ScanScope,
        issues: list[EvaluationIssue],
        *,
        doc_cache: dict[str, dict[str, Any]],
    ) -> list[Resource]:
        raw_roles: list[dict[str, Any]] = []
        try:
            paginator = iam.get_paginator("list_roles")
            for page in paginator.paginate():
                self._sm.rate_limiter.acquire()
                items = page.get("Roles", []) if isinstance(page, dict) else []
                if isinstance(items, list):
                    raw_roles.extend(r for r in items if isinstance(r, dict))
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.iam",
                    reason=reason,
                    message=f"iam:ListRoles: {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return []

        profiles_by_role = self._map_profiles_by_role(iam, scope, issues)
        out: list[Resource] = []
        for role in raw_roles:
            role_name = str(role.get("RoleName", ""))
            if not role_name:
                continue
            role_path = str(role.get("Path", "/"))
            if role_path.startswith("/aws-service-role/"):
                continue
            role_arn = str(role.get("Arn", role_name))
            uid = Resource.make_uid(
                provider=ProviderType.AWS,
                account_id=account_id,
                region="global",
                service="iam",
                native_id=f"role/{role_name}",
            )
            trust_doc = _decode_policy_document(role.get("AssumeRolePolicyDocument"))
            attached = self._list_attached_policies(
                iam,
                owner_type="role",
                owner_name=role_name,
                uid=uid,
                scope=scope,
                issues=issues,
                doc_cache=doc_cache,
            )
            inline = self._list_inline_role_policies(iam, role_name, uid, scope, issues)
            role_created = role.get("CreateDate")
            role_last_used_obj = role.get("RoleLastUsed") or {}
            role_last_used = (
                role_last_used_obj.get("LastUsedDate")
                if isinstance(role_last_used_obj, dict)
                else None
            )
            out.append(
                Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region="global",
                    service="iam",
                    resource_type="aws_iam_role",
                    native_id=role_name,
                    name=role_name,
                    attributes={
                        "role_name": role_name,
                        "arn": role_arn,
                        "path": role_path,
                        "create_date": (
                            role_created.isoformat() if isinstance(role_created, datetime) else None
                        ),
                        "role_last_used_date": (
                            role_last_used.isoformat()
                            if isinstance(role_last_used, datetime)
                            else None
                        ),
                        "assume_role_policy_document": trust_doc,
                        "attached_policies": attached,
                        "inline_policies": inline,
                        "instance_profile_arns": profiles_by_role.get(role_name, []),
                    },
                    context=ExposureContext(
                        exposure=ExposureLevel.VPC_INTERNAL,
                        privilege=PrivilegeLevel.WRITE,
                    ),
                )
            )
        return out


def _decode_policy_document(raw_doc: Any) -> dict[str, Any] | None:
    if isinstance(raw_doc, dict):
        return raw_doc
    if isinstance(raw_doc, str):
        try:
            decoded = json.loads(urllib.parse.unquote(raw_doc))
            return decoded if isinstance(decoded, dict) else None
        except json.JSONDecodeError:
            return None
    return None
