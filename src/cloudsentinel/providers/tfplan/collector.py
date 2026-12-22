"""Offline Terraform plan JSON (`terraform show -json`) shift-left collector."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from cloudsentinel.core.models import (
    CollectionResult,
    EvaluationIssue,
    EvaluationReason,
    ExposureContext,
    ExposureLevel,
    PrivilegeLevel,
    ProviderType,
    Resource,
    SensitivityLevel,
)
from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text
from cloudsentinel.providers.aws.policy_analyzer import analyze_bucket_policy

_MAX_PLAN_BYTES = 10 * 1024 * 1024  # 10 MiB cap for terraform show -json plans
_ACCOUNT_RE = re.compile(r"arn:aws[^:]*:[^:]*:[^:]*:(\d{12}):")
_PUBLIC_ACLS = frozenset({"public-read", "public-read-write", "authenticated-read"})
_SENSITIVE_UNKNOWN_KEYS = frozenset(
    {
        "encrypted",
        "storage_encrypted",
        "publicly_accessible",
        "ingress",
        "egress",
        "policy",
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
        "enable_key_rotation",
        "http_tokens",
    }
)


def _as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _as_list(val: Any) -> list[Any]:
    return val if isinstance(val, list) else []


def _parse_json_doc(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            loaded = json.loads(raw)
            return loaded if isinstance(loaded, dict) else None
        except json.JSONDecodeError:
            return None
    return None


def _extract_tags(values: dict[str, Any]) -> dict[str, str]:
    tags_raw = _as_dict(values.get("tags")) or _as_dict(values.get("tags_all"))
    return {str(k): str(v) for k, v in tags_raw.items() if v is not None}


def _flatten_module_resources(module_obj: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for res in _as_list(module_obj.get("resources")):
        if isinstance(res, dict):
            out.append(res)
    for child in _as_list(module_obj.get("child_modules")):
        if isinstance(child, dict):
            out.extend(_flatten_module_resources(child))
    return out


def _infer_account_id(resources: list[dict[str, Any]]) -> str:
    for res in resources:
        vals = _as_dict(res.get("values"))
        for key in ("arn", "role_arn", "kms_key_id"):
            m = _ACCOUNT_RE.search(str(vals.get(key, "")))
            if m:
                return m.group(1)
    return "000000000000"


def _infer_region(plan_doc: dict[str, Any], resources: list[dict[str, Any]]) -> str:
    vars_map = _as_dict(plan_doc.get("variables"))
    for key in ("aws_region", "region"):
        val = _as_dict(vars_map.get(key)).get("value")
        if isinstance(val, str) and val.strip():
            return val.strip()
    for res in resources:
        vals = _as_dict(res.get("values"))
        arn = str(vals.get("arn", ""))
        parts = arn.split(":")
        if len(parts) >= 4 and parts[3]:
            return parts[3]
    return "us-east-1"


def _sg_rule_to_perm(rule: dict[str, Any]) -> dict[str, Any]:
    proto = str(rule.get("protocol", "-1"))
    perm: dict[str, Any] = {
        "IpProtocol": "-1" if proto == "-1" else proto,
        "IpRanges": [{"CidrIp": str(c)} for c in _as_list(rule.get("cidr_blocks")) if c],
        "Ipv6Ranges": [{"CidrIpv6": str(c)} for c in _as_list(rule.get("ipv6_cidr_blocks")) if c],
    }
    if rule.get("cidr_ipv4"):
        perm["IpRanges"].append({"CidrIp": str(rule["cidr_ipv4"])})
    if rule.get("cidr_ipv6"):
        perm["Ipv6Ranges"].append({"CidrIpv6": str(rule["cidr_ipv6"])})
    from_p = rule.get("from_port")
    to_p = rule.get("to_port")
    if isinstance(from_p, int):
        perm["FromPort"] = from_p
    if isinstance(to_p, int):
        perm["ToPort"] = to_p
    return perm


class TerraformPlanCollector:
    """Safely translates `terraform show -json` planned infrastructure into Resource objects."""

    provider = ProviderType.AWS
    service = "tfplan"

    def __init__(self, plan_path: Path) -> None:
        self._plan_path = plan_path

    def required_permissions(self) -> tuple[str, ...]:
        return ("filesystem:read",)

    def collect(self) -> CollectionResult:
        issues: list[EvaluationIssue] = []
        raw_path = self._plan_path

        if raw_path.is_symlink():
            try:
                target = raw_path.resolve(strict=True)
                if not target.is_relative_to(raw_path.parent.resolve()):
                    return CollectionResult(
                        evaluation_issues=(
                            EvaluationIssue(
                                collector="tfplan",
                                reason=EvaluationReason.ACCESS_DENIED,
                                message=(
                                    "Refused symlinked plan file pointing outside base directory."
                                ),
                            ),
                        )
                    )
            except OSError as exc:
                return CollectionResult(
                    evaluation_issues=(
                        EvaluationIssue(
                            collector="tfplan",
                            reason=EvaluationReason.API_ERROR,
                            message=f"Broken symlink plan file: {redact_sensitive_text(str(exc))}",
                        ),
                    )
                )

        if not raw_path.exists() or not raw_path.is_file():
            return CollectionResult(
                evaluation_issues=(
                    EvaluationIssue(
                        collector="tfplan",
                        reason=EvaluationReason.NOT_SUPPORTED,
                        message=(
                            "Terraform plan JSON file not found: "
                            f"{sanitize_terminal_text(str(raw_path))}"
                        ),
                    ),
                )
            )

        try:
            if raw_path.stat().st_size > _MAX_PLAN_BYTES:
                return CollectionResult(
                    evaluation_issues=(
                        EvaluationIssue(
                            collector="tfplan",
                            reason=EvaluationReason.NOT_SUPPORTED,
                            message=f"Terraform plan exceeds {_MAX_PLAN_BYTES} bytes limit.",
                        ),
                    )
                )
            plan_doc = json.loads(raw_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, UnicodeDecodeError) as exc:
            return CollectionResult(
                evaluation_issues=(
                    EvaluationIssue(
                        collector="tfplan",
                        reason=EvaluationReason.API_ERROR,
                        message=(
                            "Failed to parse Terraform plan JSON: "
                            f"{redact_sensitive_text(sanitize_terminal_text(str(exc)))}"
                        ),
                    ),
                )
            )

        if not isinstance(plan_doc, dict):
            return CollectionResult(
                evaluation_issues=(
                    EvaluationIssue(
                        collector="tfplan",
                        reason=EvaluationReason.API_ERROR,
                        message="Terraform plan JSON top-level value must be an object.",
                    ),
                )
            )

        # Map resource_changes by address to ignore deletes and detect (known after apply)
        actions_by_addr: dict[str, list[str]] = {}
        unknowns_by_addr: dict[str, list[str]] = {}
        for rc in _as_list(plan_doc.get("resource_changes")):
            if not isinstance(rc, dict):
                continue
            addr = str(rc.get("address", "")).strip()
            if not addr:
                continue
            change = _as_dict(rc.get("change"))
            actions_by_addr[addr] = [str(a) for a in _as_list(change.get("actions"))]
            after_unk = _as_dict(change.get("after_unknown"))
            flagged_unk = sorted(
                str(k)
                for k, v in after_unk.items()
                if v is True and str(k) in _SENSITIVE_UNKNOWN_KEYS
            )
            if flagged_unk:
                unknowns_by_addr[addr] = flagged_unk

        planned_root = _as_dict(_as_dict(plan_doc.get("planned_values")).get("root_module"))
        all_planned = _flatten_module_resources(planned_root)
        active_planned = [
            r
            for r in all_planned
            if actions_by_addr.get(str(r.get("address", "")), ["create"]) != ["delete"]
        ]

        account_id = _infer_account_id(active_planned)
        default_region = _infer_region(plan_doc, active_planned)

        # Index companion Terraform resources for correlation
        s3_pab_by_bucket: dict[str, dict[str, bool]] = {}
        s3_acl_by_bucket: dict[str, str] = {}
        s3_policy_by_bucket: dict[str, str] = {}
        s3_enc_by_bucket: dict[str, str] = {}
        s3_ver_by_bucket: dict[str, str] = {}
        s3_log_by_bucket: dict[str, str] = {}
        s3_web_buckets: set[str] = set()
        account_pab: dict[str, bool] | None = None

        sg_extra_rules: dict[str, list[dict[str, Any]]] = {}
        attached_sg_refs: set[str] = set()
        role_inline_policies: dict[str, list[dict[str, Any]]] = {}
        fn_urls_by_fn: dict[str, str] = {}
        secret_rot_by_id: set[str] = set()
        login_profile_users: set[str] = set()

        for res in active_planned:
            rtype = str(res.get("type", ""))
            vals = _as_dict(res.get("values"))
            if rtype == "aws_s3_account_public_access_block":
                account_pab = {
                    "BlockPublicAcls": bool(vals.get("block_public_acls", False)),
                    "IgnorePublicAcls": bool(vals.get("ignore_public_acls", False)),
                    "BlockPublicPolicy": bool(vals.get("block_public_policy", False)),
                    "RestrictPublicBuckets": bool(vals.get("restrict_public_buckets", False)),
                }
            elif rtype == "aws_s3_bucket_public_access_block":
                b = str(vals.get("bucket", ""))
                if b:
                    s3_pab_by_bucket[b] = {
                        "BlockPublicAcls": bool(vals.get("block_public_acls", False)),
                        "IgnorePublicAcls": bool(vals.get("ignore_public_acls", False)),
                        "BlockPublicPolicy": bool(vals.get("block_public_policy", False)),
                        "RestrictPublicBuckets": bool(vals.get("restrict_public_buckets", False)),
                    }
            elif rtype == "aws_s3_bucket_acl":
                b = str(vals.get("bucket", ""))
                if b and vals.get("acl"):
                    s3_acl_by_bucket[b] = str(vals["acl"])
            elif rtype == "aws_s3_bucket_policy":
                b = str(vals.get("bucket", ""))
                if b and vals.get("policy"):
                    s3_policy_by_bucket[b] = (
                        vals["policy"]
                        if isinstance(vals["policy"], str)
                        else json.dumps(vals["policy"])
                    )
            elif rtype == "aws_s3_bucket_server_side_encryption_configuration":
                b = str(vals.get("bucket", ""))
                for rule in _as_list(vals.get("rule")):
                    dflt = _as_dict(_as_dict(rule).get("apply_server_side_encryption_by_default"))
                    algo = str(dflt.get("sse_algorithm", "")).strip()
                    if b and algo:
                        s3_enc_by_bucket[b] = algo
            elif rtype == "aws_s3_bucket_versioning":
                b = str(vals.get("bucket", ""))
                for cfg in _as_list(vals.get("versioning_configuration")):
                    status = str(_as_dict(cfg).get("status", "")).strip()
                    if b and status:
                        s3_ver_by_bucket[b] = status
            elif rtype == "aws_s3_bucket_logging":
                b = str(vals.get("bucket", ""))
                if b and vals.get("target_bucket"):
                    s3_log_by_bucket[b] = str(vals["target_bucket"])
            elif rtype == "aws_s3_bucket_website_configuration":
                b = str(vals.get("bucket", ""))
                if b:
                    s3_web_buckets.add(b)
            elif rtype in {"aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}:
                if rtype == "aws_security_group_rule" and str(vals.get("type", "")) != "ingress":
                    continue
                sg_ref = str(vals.get("security_group_id", ""))
                if sg_ref:
                    sg_extra_rules.setdefault(sg_ref, []).append(_sg_rule_to_perm(vals))
            elif rtype in {"aws_instance", "aws_db_instance", "aws_lb", "aws_alb"}:
                for ref in (
                    *_as_list(vals.get("vpc_security_group_ids")),
                    *_as_list(vals.get("security_groups")),
                ):
                    if ref:
                        attached_sg_refs.add(str(ref))
            elif rtype == "aws_iam_role_policy":
                rname = str(vals.get("role", ""))
                pdoc = _parse_json_doc(vals.get("policy"))
                if rname and pdoc:
                    role_inline_policies.setdefault(rname, []).append(
                        {"policy_name": str(vals.get("name", "inline")), "document": pdoc}
                    )
            elif rtype == "aws_lambda_function_url":
                fn_ref = str(vals.get("function_name", ""))
                if fn_ref:
                    fn_urls_by_fn[fn_ref] = str(vals.get("authorization_type", "NONE"))
            elif rtype == "aws_secretsmanager_secret_rotation":
                sid = str(vals.get("secret_id", ""))
                if sid:
                    secret_rot_by_id.add(sid)
            elif rtype == "aws_iam_user_login_profile":
                uname = str(vals.get("user", ""))
                if uname:
                    login_profile_users.add(uname)

        resources: list[Resource] = []
        for res in active_planned:
            addr = str(res.get("address", "")).strip()
            rtype = str(res.get("type", "")).strip()
            name_tf = str(res.get("name", "unnamed"))
            vals = _as_dict(res.get("values"))
            tags = _extract_tags(vals)
            unk_fields = unknowns_by_addr.get(addr, [])
            built: Resource | None = None

            if rtype == "aws_s3_bucket":
                bname = str(vals.get("bucket") or name_tf)
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="s3",
                    native_id=bname,
                )
                acl_str = str(vals.get("acl") or s3_acl_by_bucket.get(bname) or "private")
                public_acl = acl_str in _PUBLIC_ACLS
                policy_raw = s3_policy_by_bucket.get(bname)
                policy_analysis = analyze_bucket_policy(policy_raw) if policy_raw else None
                b_pab = s3_pab_by_bucket.get(bname)
                enc_algo = s3_enc_by_bucket.get(bname)
                ver_status = s3_ver_by_bucket.get(bname)
                log_target = s3_log_by_bucket.get(bname)
                policy_public = policy_analysis.is_public if policy_analysis else False
                pab_blocks = bool(b_pab and all(b_pab.values())) or bool(
                    account_pab and all(account_pab.values())
                )
                is_exposed = (public_acl or policy_public) and not pab_blocks
                sens_tag = tags.get("Sensitivity", "").lower()
                data_sens = (
                    SensitivityLevel.RESTRICTED
                    if sens_tag in {"restricted", "pii"}
                    else SensitivityLevel.CONFIDENTIAL
                    if sens_tag == "confidential"
                    else SensitivityLevel.INTERNAL
                )
                built = Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="s3",
                    resource_type="aws_s3_bucket",
                    native_id=bname,
                    name=bname,
                    tags=tags,
                    attributes={
                        "tf_address": addr,
                        "bucket_name": bname,
                        "acl_grants": [],
                        "public_acl": public_acl,
                        "policy_raw": policy_raw,
                        "policy_evaluated": True,
                        "policy_analysis": (
                            policy_analysis.model_dump(mode="json") if policy_analysis else None
                        ),
                        "bucket_public_access_block": b_pab,
                        "bucket_pab_evaluated": True,
                        "account_public_access_block": account_pab,
                        "account_pab_blocks_all": bool(account_pab and all(account_pab.values())),
                        "website_enabled": bname in s3_web_buckets,
                        "encryption_algorithm": enc_algo,
                        "encryption_evaluated": True,
                        "versioning_status": ver_status,
                        "versioning_evaluated": True,
                        "logging_enabled": log_target is not None,
                        "logging_target_bucket": log_target,
                        "logging_evaluated": True,
                        "enforces_tls": policy_analysis.enforces_tls if policy_analysis else False,
                        "oac_restricted": policy_analysis.oac_restricted
                        if policy_analysis
                        else False,
                        "unevaluated_fields": unk_fields,
                    },
                    context=ExposureContext(
                        exposure=(
                            ExposureLevel.PUBLIC_INTERNET if is_exposed else ExposureLevel.ISOLATED
                        ),
                        internet_reachable=is_exposed,
                        data_sensitivity=data_sens,
                    ),
                )
            elif rtype == "aws_security_group":
                sg_name = str(vals.get("name") or name_tf)
                sg_id = str(vals.get("id") or addr)
                perms = [
                    _sg_rule_to_perm(r)
                    for r in _as_list(vals.get("ingress"))
                    if isinstance(r, dict)
                ]
                for key in (sg_id, sg_name, addr):
                    if key in sg_extra_rules:
                        perms.extend(sg_extra_rules[key])
                attached = any(ref in {sg_id, sg_name, addr} for ref in attached_sg_refs)
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="ec2",
                    native_id=sg_id,
                )
                built = Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="ec2",
                    resource_type="aws_security_group",
                    native_id=sg_id,
                    name=sg_name,
                    tags=tags,
                    attributes={
                        "tf_address": addr,
                        "group_id": sg_id,
                        "group_name": sg_name,
                        "vpc_id": str(vals.get("vpc_id") or ""),
                        "ip_permissions": perms,
                        "attached_enis": ["planned-eni"] if attached else [],
                        "attached_public_instance": attached,
                        "attached_private_only": False,
                        "unevaluated_fields": unk_fields,
                    },
                    context=ExposureContext(
                        exposure=ExposureLevel.PUBLIC_INTERNET,
                        internet_reachable=True,
                    ),
                )
            elif rtype == "aws_instance":
                inst_name = tags.get("Name") or str(vals.get("id") or addr)
                meta_opts = _as_list(vals.get("metadata_options"))
                m0 = _as_dict(meta_opts[0]) if meta_opts else {}
                http_tokens = str(m0.get("http_tokens") or "optional")
                http_endpoint = str(m0.get("http_endpoint") or "enabled")
                pub_ip = "planned-public-ip" if vals.get("associate_public_ip_address") else None
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="ec2",
                    native_id=addr,
                )
                built = Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="ec2",
                    resource_type="aws_ec2_instance",
                    native_id=addr,
                    name=inst_name,
                    tags=tags,
                    attributes={
                        "tf_address": addr,
                        "state": "running",
                        "public_ip": pub_ip,
                        "http_tokens": http_tokens,
                        "http_endpoint": http_endpoint,
                        "security_group_ids": [
                            str(x) for x in _as_list(vals.get("vpc_security_group_ids")) if x
                        ],
                        "unevaluated_fields": unk_fields,
                    },
                    context=ExposureContext(
                        exposure=(
                            ExposureLevel.PUBLIC_INTERNET if pub_ip else ExposureLevel.VPC_INTERNAL
                        ),
                        internet_reachable=bool(pub_ip),
                    ),
                )
            elif rtype in {"aws_ebs_volume", "aws_ebs_snapshot"}:
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="ebs",
                    native_id=addr,
                )
                built = Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="ebs",
                    resource_type=rtype,
                    native_id=addr,
                    name=tags.get("Name") or addr,
                    tags=tags,
                    attributes={
                        "tf_address": addr,
                        "encrypted": bool(vals.get("encrypted", False))
                        if "encrypted" not in unk_fields
                        else None,
                        "attachments": [],
                        "unevaluated_fields": unk_fields,
                    },
                )
            elif rtype == "aws_db_instance":
                db_id = str(vals.get("identifier") or name_tf)
                pub = bool(vals.get("publicly_accessible", False))
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="rds",
                    native_id=db_id,
                )
                built = Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="rds",
                    resource_type="aws_db_instance",
                    native_id=db_id,
                    name=db_id,
                    tags=tags,
                    attributes={
                        "tf_address": addr,
                        "db_instance_identifier": db_id,
                        "engine": str(vals.get("engine") or ""),
                        "publicly_accessible": pub,
                        "storage_encrypted": bool(vals.get("storage_encrypted", False))
                        if "storage_encrypted" not in unk_fields
                        else None,
                        "backup_retention_period": int(vals.get("backup_retention_period") or 0),
                        "deletion_protection": bool(vals.get("deletion_protection", False)),
                        "vpc_security_group_ids": [
                            str(x) for x in _as_list(vals.get("vpc_security_group_ids")) if x
                        ],
                        "unevaluated_fields": unk_fields,
                    },
                    context=ExposureContext(
                        exposure=(
                            ExposureLevel.PUBLIC_INTERNET if pub else ExposureLevel.VPC_INTERNAL
                        ),
                        internet_reachable=pub,
                        data_sensitivity=SensitivityLevel.CONFIDENTIAL,
                    ),
                )
            elif rtype == "aws_kms_key":
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="kms",
                    native_id=addr,
                )
                built = Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="kms",
                    resource_type="aws_kms_key",
                    native_id=addr,
                    name=str(vals.get("description") or addr),
                    tags=tags,
                    attributes={
                        "tf_address": addr,
                        "rotation_evaluated": "enable_key_rotation" not in unk_fields,
                        "key_rotation_enabled": bool(vals.get("enable_key_rotation", False)),
                        "key_manager": "CUSTOMER",
                        "key_state": "Enabled",
                        "key_spec": str(
                            vals.get("customer_master_key_spec") or "SYMMETRIC_DEFAULT"
                        ),
                        "unevaluated_fields": unk_fields,
                    },
                )
            elif rtype == "aws_iam_role":
                role_name = str(vals.get("name") or name_tf)
                role_arn = str(vals.get("arn") or f"arn:aws:iam::{account_id}:role/{role_name}")
                trust_doc = _parse_json_doc(vals.get("assume_role_policy"))
                inline = list(role_inline_policies.get(role_name, ()))
                for pol in _as_list(vals.get("inline_policy")):
                    if isinstance(pol, dict):
                        pdoc = _parse_json_doc(pol.get("policy"))
                        if pdoc:
                            inline.append(
                                {"policy_name": str(pol.get("name", "inline")), "document": pdoc}
                            )
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region="global",
                    service="iam",
                    native_id=f"role/{role_name}",
                )
                built = Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region="global",
                    service="iam",
                    resource_type="aws_iam_role",
                    native_id=role_name,
                    name=role_name,
                    tags=tags,
                    attributes={
                        "tf_address": addr,
                        "role_name": role_name,
                        "arn": role_arn,
                        "assume_role_policy_document": trust_doc,
                        "inline_policies": inline,
                        "attached_policies": [],
                        "unevaluated_fields": unk_fields,
                    },
                    context=ExposureContext(
                        exposure=ExposureLevel.VPC_INTERNAL,
                        privilege=PrivilegeLevel.WRITE,
                    ),
                )
            elif rtype == "aws_iam_user":
                uname = str(vals.get("name") or name_tf)
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region="global",
                    service="iam",
                    native_id=uname,
                )
                has_console = uname in login_profile_users
                built = Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region="global",
                    service="iam",
                    resource_type="aws_iam_user",
                    native_id=uname,
                    name=uname,
                    tags=tags,
                    attributes={
                        "tf_address": addr,
                        "username": uname,
                        "has_console_access": has_console,
                        "mfa_enabled": False if has_console else None,
                        "access_keys": [],
                        "inline_policies": [],
                        "attached_policies": [],
                        "unevaluated_fields": ["mfa_enabled"] if not has_console else unk_fields,
                    },
                )
            elif rtype == "aws_secretsmanager_secret":
                sname = str(vals.get("name") or name_tf)
                s_id = str(vals.get("id") or sname)
                rot_on = (
                    sname in secret_rot_by_id
                    or s_id in secret_rot_by_id
                    or bool(vals.get("rotation_lambda_arn"))
                )
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="secretsmanager",
                    native_id=sname,
                )
                built = Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="secretsmanager",
                    resource_type="aws_secretsmanager_secret",
                    native_id=sname,
                    name=sname,
                    tags=tags,
                    attributes={
                        "tf_address": addr,
                        "arn": str(vals.get("arn") or sname),
                        "rotation_enabled": rot_on,
                        "unevaluated_fields": unk_fields,
                    },
                    context=ExposureContext(data_sensitivity=SensitivityLevel.RESTRICTED),
                )
            elif rtype == "aws_lambda_function":
                fname = str(vals.get("function_name") or name_tf)
                auth_type = fn_urls_by_fn.get(fname)
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="lambda",
                    native_id=fname,
                )
                built = Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="lambda",
                    resource_type="aws_lambda_function",
                    native_id=fname,
                    name=fname,
                    tags=tags,
                    attributes={
                        "tf_address": addr,
                        "function_name": fname,
                        "role_arn": str(vals.get("role") or ""),
                        "url_evaluated": auth_type is not None,
                        "function_url": f"https://planned/{fname}" if auth_type else None,
                        "auth_type": auth_type,
                        "unevaluated_fields": unk_fields,
                    },
                    context=ExposureContext(
                        exposure=(
                            ExposureLevel.PUBLIC_INTERNET
                            if str(auth_type or "").upper() == "NONE"
                            else ExposureLevel.VPC_INTERNAL
                        ),
                        internet_reachable=str(auth_type or "").upper() == "NONE",
                    ),
                )
            elif rtype == "aws_ecr_repository":
                rname = str(vals.get("name") or name_tf)
                img_cfg = _as_list(vals.get("image_scanning_configuration"))
                scan_on_push = (
                    bool(_as_dict(img_cfg[0]).get("scan_on_push", False)) if img_cfg else False
                )
                uid = Resource.make_uid(
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="ecr",
                    native_id=rname,
                )
                built = Resource(
                    uid=uid,
                    provider=ProviderType.AWS,
                    account_id=account_id,
                    region=default_region,
                    service="ecr",
                    resource_type="aws_ecr_repository",
                    native_id=rname,
                    name=rname,
                    tags=tags,
                    attributes={
                        "tf_address": addr,
                        "repository_name": rname,
                        "image_tag_mutability": str(vals.get("image_tag_mutability") or "MUTABLE"),
                        "scan_on_push": scan_on_push,
                        "policy_evaluated": False,
                        "policy_analysis": None,
                        "unevaluated_fields": unk_fields,
                    },
                )

            if built is not None:
                resources.append(built)
                if unk_fields:
                    issues.append(
                        EvaluationIssue(
                            collector="tfplan",
                            resource_uid=built.uid,
                            reason=EvaluationReason.NOT_SUPPORTED,
                            message=(
                                f"Planned attribute(s) known after apply on {addr}: "
                                f"{', '.join(unk_fields)}"
                            ),
                        )
                    )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))
