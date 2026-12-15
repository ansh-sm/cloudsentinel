"""Read-only AWS S3 collector (with local policy analysis and graceful s3control handling)."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.core.config import ScanScope
from cloudsentinel.core.models import (
    CollectionResult,
    EvaluationIssue,
    EvaluationReason,
    ExposureContext,
    ExposureLevel,
    ProviderType,
    Resource,
    SensitivityLevel,
)
from cloudsentinel.providers.aws.policy_analyzer import analyze_bucket_policy
from cloudsentinel.providers.aws.session import AWSSessionManager, classify_client_error

_ALL_USERS_URI = "http://acs.amazonaws.com/groups/global/AllUsers"
_AUTH_USERS_URI = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"


def _tags_to_dict(tag_set: list[dict[str, Any]]) -> dict[str, str]:
    return {
        str(item["Key"]): str(item["Value"])
        for item in tag_set
        if "Key" in item and "Value" in item
    }


def _infer_sensitivity(tags: dict[str, str]) -> SensitivityLevel:
    for key in ("DataClassification", "Classification", "Sensitivity", "data_classification"):
        val = tags.get(key) or tags.get(key.lower())
        if not val:
            continue
        norm = val.strip().lower()
        if norm in {"restricted", "secret", "top-secret"}:
            return SensitivityLevel.RESTRICTED
        if norm in {"confidential", "pii", "phi", "pci", "sensitive"}:
            return SensitivityLevel.CONFIDENTIAL
        if norm == "internal":
            return SensitivityLevel.INTERNAL
        if norm == "public":
            return SensitivityLevel.PUBLIC
    return SensitivityLevel.UNKNOWN


class S3Collector:
    """Collects S3 bucket configurations and account-level Public Access Block."""

    provider = ProviderType.AWS
    service = "s3"

    def __init__(self, session_manager: AWSSessionManager) -> None:
        self._sm = session_manager

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "s3:ListAllMyBuckets",
            "s3:GetBucketLocation",
            "s3:GetBucketAcl",
            "s3:GetBucketPolicy",
            "s3:GetBucketPublicAccessBlock",
            "s3:GetBucketWebsite",
            "s3:GetBucketEncryption",
            "s3:GetBucketVersioning",
            "s3:GetBucketLogging",
            "s3:GetBucketTagging",
            "s3:GetAccountPublicAccessBlock",
        )

    def _collect_account_pab(
        self, account_id: str, issues: list[EvaluationIssue]
    ) -> dict[str, bool] | None:
        s3control = self._sm.client("s3control")
        try:
            resp = self._sm.call(s3control.get_public_access_block, AccountId=account_id)
            cfg = resp.get("PublicAccessBlockConfiguration", {})
            return {k: bool(v) for k, v in cfg.items()}
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code == "NoSuchPublicAccessBlockConfiguration":
                return None
            reason, msg = classify_client_error(exc, use_localstack=self._sm.scope.use_localstack)
            if self._sm.scope.use_localstack and reason == EvaluationReason.NOT_SUPPORTED:
                msg = (
                    "could not evaluate (emulator limitation): "
                    f"s3control:GetPublicAccessBlock ({code})"
                )
            issues.append(
                EvaluationIssue(
                    collector="aws.s3",
                    reason=reason,
                    message=msg,
                    raw_error_code=code,
                )
            )
            return None
        except BotoCoreError as exc:
            reason = (
                EvaluationReason.NOT_SUPPORTED
                if self._sm.scope.use_localstack
                else EvaluationReason.API_ERROR
            )
            prefix = (
                "could not evaluate (emulator limitation): "
                if self._sm.scope.use_localstack
                else "s3control:GetPublicAccessBlock failed: "
            )
            issues.append(
                EvaluationIssue(
                    collector="aws.s3",
                    reason=reason,
                    message=f"{prefix}{exc}",
                )
            )
            return None

    def collect(self, scope: ScanScope) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        resources: list[Resource] = []

        account_id = self._sm.get_account_id()
        account_pab = self._collect_account_pab(account_id, issues)
        s3 = self._sm.client("s3")

        try:
            buckets_resp = self._sm.call(s3.list_buckets)
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.s3",
                    reason=reason,
                    message=f"s3:ListAllMyBuckets failed: {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return CollectionResult(evaluation_issues=tuple(issues))

        for bucket in buckets_resp.get("Buckets", []):
            name = str(bucket["Name"])
            region = self._get_bucket_region(s3, name, scope, issues)
            uid = Resource.make_uid(
                provider=ProviderType.AWS,
                account_id=account_id,
                region=region,
                service="s3",
                native_id=name,
            )

            acl_grants, public_acl = self._get_bucket_acl(s3, name, uid, scope, issues)
            policy_raw, policy_evaluated = self._get_bucket_policy(s3, name, uid, scope, issues)
            policy_analysis = analyze_bucket_policy(policy_raw) if policy_evaluated else None
            bucket_pab, pab_evaluated = self._get_bucket_pab(s3, name, uid, scope, issues)
            website_enabled = self._get_bucket_website(s3, name, uid, scope, issues)
            enc_algo, enc_evaluated = self._get_bucket_encryption(s3, name, uid, scope, issues)
            ver_status, ver_evaluated = self._get_bucket_versioning(s3, name, uid, scope, issues)
            log_enabled, log_target, log_evaluated = self._get_bucket_logging(
                s3, name, uid, scope, issues
            )
            tags = self._get_bucket_tags(s3, name, uid, scope, issues)

            unevaluated: list[str] = []
            if public_acl is None:
                unevaluated.append("acl")
            if not policy_evaluated:
                unevaluated.append("policy")
            if not pab_evaluated:
                unevaluated.append("public_access_block")
            if website_enabled is None:
                unevaluated.append("website")
            if not enc_evaluated:
                unevaluated.append("encryption")
            if not ver_evaluated:
                unevaluated.append("versioning")
            if not log_evaluated:
                unevaluated.append("logging")

            # Determine exposure hint for risk modeling without treating denied calls as safe
            effectively_blocked = (
                _is_pab_blocking_public(bucket_pab, account_pab) if pab_evaluated else False
            )
            policy_public = policy_analysis.is_public if policy_analysis is not None else False
            is_exposed = (bool(public_acl) or policy_public) and not effectively_blocked

            if is_exposed:
                exposure = ExposureLevel.PUBLIC_INTERNET
                internet_reachable: bool | None = True
            elif unevaluated:
                exposure = ExposureLevel.UNKNOWN
                internet_reachable = None
            else:
                exposure = ExposureLevel.ISOLATED
                internet_reachable = False

            resources.append(
                Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=region,
                    service="s3",
                    resource_type="aws_s3_bucket",
                    native_id=name,
                    name=name,
                    tags=tags,
                    attributes={
                        "bucket_name": name,
                        "acl_grants": acl_grants,
                        "public_acl": public_acl,
                        "policy_raw": policy_raw,
                        "policy_evaluated": policy_evaluated,
                        "policy_analysis": (
                            policy_analysis.model_dump(mode="json")
                            if policy_analysis is not None
                            else None
                        ),
                        "bucket_public_access_block": bucket_pab,
                        "bucket_pab_evaluated": pab_evaluated,
                        "account_public_access_block": account_pab,
                        "account_pab_blocks_all": _is_pab_blocking_public(None, account_pab),
                        "website_enabled": website_enabled,
                        "encryption_algorithm": enc_algo,
                        "encryption_evaluated": enc_evaluated,
                        "versioning_status": ver_status,
                        "versioning_evaluated": ver_evaluated,
                        "logging_enabled": log_enabled,
                        "logging_target_bucket": log_target,
                        "logging_evaluated": log_evaluated,
                        "enforces_tls": policy_analysis.enforces_tls if policy_analysis else False,
                        "oac_restricted": (
                            policy_analysis.oac_restricted if policy_analysis else False
                        ),
                        "unevaluated_fields": unevaluated,
                    },
                    context=ExposureContext(
                        exposure=exposure,
                        data_sensitivity=_infer_sensitivity(tags),
                        internet_reachable=internet_reachable,
                    ),
                )
            )

        return CollectionResult(
            resources=tuple(resources),
            evaluation_issues=tuple(issues),
        )

    def _get_bucket_region(
        self, s3: Any, bucket: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> str:
        try:
            resp = self._sm.call(s3.get_bucket_location, Bucket=bucket)
            loc = resp.get("LocationConstraint")
            return str(loc) if loc else "us-east-1"
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.s3",
                    reason=reason,
                    message=f"s3:GetBucketLocation({bucket}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return scope.regions[0]

    def _get_bucket_acl(
        self, s3: Any, bucket: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> tuple[list[dict[str, Any]] | None, bool | None]:
        try:
            resp = self._sm.call(s3.get_bucket_acl, Bucket=bucket)
            grants = list(resp.get("Grants", []))
            public = any(
                g.get("Grantee", {}).get("URI") in {_ALL_USERS_URI, _AUTH_USERS_URI} for g in grants
            )
            return grants, public
        except ClientError as exc:
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.s3",
                    resource_uid=uid,
                    reason=reason,
                    message=f"s3:GetBucketAcl({bucket}): {msg}",
                    raw_error_code=str(exc.response.get("Error", {}).get("Code", "")),
                )
            )
            return None, None

    def _get_bucket_policy(
        self, s3: Any, bucket: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> tuple[str | None, bool]:
        try:
            resp = self._sm.call(s3.get_bucket_policy, Bucket=bucket)
            policy = resp.get("Policy")
            return (str(policy) if policy is not None else None), True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code == "NoSuchBucketPolicy":
                return None, True
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.s3",
                    resource_uid=uid,
                    reason=reason,
                    message=f"s3:GetBucketPolicy({bucket}): {msg}",
                    raw_error_code=code,
                )
            )
            return None, False

    def _get_bucket_pab(
        self, s3: Any, bucket: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> tuple[dict[str, bool] | None, bool]:
        try:
            resp = self._sm.call(s3.get_public_access_block, Bucket=bucket)
            cfg = resp.get("PublicAccessBlockConfiguration", {})
            return {k: bool(v) for k, v in cfg.items()}, True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code == "NoSuchPublicAccessBlockConfiguration":
                return None, True
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.s3",
                    resource_uid=uid,
                    reason=reason,
                    message=f"s3:GetBucketPublicAccessBlock({bucket}): {msg}",
                    raw_error_code=code,
                )
            )
            return None, False

    def _get_bucket_website(
        self, s3: Any, bucket: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> bool | None:
        try:
            self._sm.call(s3.get_bucket_website, Bucket=bucket)
            return True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code == "NoSuchWebsiteConfiguration":
                return False
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.s3",
                    resource_uid=uid,
                    reason=reason,
                    message=f"s3:GetBucketWebsite({bucket}): {msg}",
                    raw_error_code=code,
                )
            )
            return None

    def _get_bucket_tags(
        self, s3: Any, bucket: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> dict[str, str]:
        try:
            resp = self._sm.call(s3.get_bucket_tagging, Bucket=bucket)
            return _tags_to_dict(list(resp.get("TagSet", [])))
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code == "NoSuchTagSet":
                return {}
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.s3",
                    resource_uid=uid,
                    reason=reason,
                    message=f"s3:GetBucketTagging({bucket}): {msg}",
                    raw_error_code=code,
                )
            )
            return {}

    def _get_bucket_encryption(
        self, s3: Any, bucket: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> tuple[str | None, bool]:
        try:
            resp = self._sm.call(s3.get_bucket_encryption, Bucket=bucket)
            cfg = resp.get("ServerSideEncryptionConfiguration") if isinstance(resp, dict) else None
            rules = cfg.get("Rules", []) if isinstance(cfg, dict) else []
            for rule in rules if isinstance(rules, list) else []:
                if not isinstance(rule, dict):
                    continue
                default_sse = rule.get("ApplyServerSideEncryptionByDefault", {})
                if isinstance(default_sse, dict) and default_sse.get("SSEAlgorithm"):
                    return str(default_sse["SSEAlgorithm"]), True
            return None, True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {
                "ServerSideEncryptionConfigurationNotFoundError",
                "NoSuchEncryptionConfiguration",
                "NoSuchServerSideEncryptionConfiguration",
            }:
                return None, True
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.s3",
                    resource_uid=uid,
                    reason=reason,
                    message=f"s3:GetBucketEncryption({bucket}): {msg}",
                    raw_error_code=code,
                )
            )
            return None, False

    def _get_bucket_versioning(
        self, s3: Any, bucket: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> tuple[str | None, bool]:
        try:
            resp = self._sm.call(s3.get_bucket_versioning, Bucket=bucket)
            status = resp.get("Status") if isinstance(resp, dict) else None
            if isinstance(status, str) and status:
                return status, True
            return "Disabled", True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.s3",
                    resource_uid=uid,
                    reason=reason,
                    message=f"s3:GetBucketVersioning({bucket}): {msg}",
                    raw_error_code=code,
                )
            )
            return None, False

    def _get_bucket_logging(
        self, s3: Any, bucket: str, uid: str, scope: ScanScope, issues: list[EvaluationIssue]
    ) -> tuple[bool | None, str | None, bool]:
        try:
            resp = self._sm.call(s3.get_bucket_logging, Bucket=bucket)
            enabled = resp.get("LoggingEnabled") if isinstance(resp, dict) else None
            if isinstance(enabled, dict) and enabled.get("TargetBucket"):
                return True, str(enabled["TargetBucket"]), True
            return False, None, True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            reason, msg = classify_client_error(exc, use_localstack=scope.use_localstack)
            issues.append(
                EvaluationIssue(
                    collector="aws.s3",
                    resource_uid=uid,
                    reason=reason,
                    message=f"s3:GetBucketLogging({bucket}): {msg}",
                    raw_error_code=code,
                )
            )
            return None, None, False


def _is_pab_blocking_public(
    bucket_pab: dict[str, bool] | None,
    account_pab: dict[str, bool] | None,
) -> bool:
    """Return True if all 4 PAB settings are enforced at bucket or account level."""
    keys = (
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    )
    for k in keys:
        b_val = bool(bucket_pab.get(k, False)) if bucket_pab else False
        a_val = bool(account_pab.get(k, False)) if account_pab else False
        if not (b_val or a_val):
            return False
    return True
