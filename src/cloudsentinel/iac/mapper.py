"""Resource-to-HCL file:line correlation and IaC-vs-live drift detector."""

from __future__ import annotations

from collections.abc import Iterable

from cloudsentinel.core.models import Confidence, Finding, Resource, SourceLocation
from cloudsentinel.iac.models import (
    DriftKind,
    DriftRecord,
    FindingCodeLocation,
    IacBlockLocation,
    IacIndexResult,
)

# Live Resource.resource_type -> Primary Terraform HCL resource type(s)
_LIVE_TO_TF_PRIMARY: dict[str, tuple[str, ...]] = {
    "aws_s3_bucket": ("aws_s3_bucket",),
    "aws_iam_user": ("aws_iam_user",),
    "aws_iam_role": ("aws_iam_role",),
    "aws_security_group": ("aws_security_group",),
    "aws_ec2_instance": ("aws_instance",),
    "aws_ebs_volume": ("aws_ebs_volume",),
    "aws_kms_key": ("aws_kms_key",),
    "aws_cloudtrail": ("aws_cloudtrail",),
    "aws_db_instance": ("aws_db_instance",),
    "aws_lambda_function": ("aws_lambda_function",),
    "aws_secretsmanager_secret": ("aws_secretsmanager_secret",),
    "aws_sns_topic": ("aws_sns_topic",),
    "aws_sqs_queue": ("aws_sqs_queue",),
    "aws_lb": ("aws_lb", "aws_alb"),
    "aws_ecr_repository": ("aws_ecr_repository",),
    "aws_network_acl": ("aws_network_acl",),
    "aws_guardduty_detector": ("aws_guardduty_detector",),
    "aws_dynamodb_table": ("aws_dynamodb_table",),
    "aws_cloudfront_distribution": ("aws_cloudfront_distribution",),
    "aws_cloudwatch_log_group": ("aws_cloudwatch_log_group",),
    "aws_ecs_task_definition": ("aws_ecs_task_definition",),
    "aws_eks_cluster": ("aws_eks_cluster",),
}

_TRACKED_PRIMARY_TF_TYPES = frozenset(
    {
        "aws_s3_bucket",
        "aws_iam_user",
        "aws_iam_role",
        "aws_security_group",
        "aws_instance",
        "aws_ebs_volume",
        "aws_kms_key",
        "aws_cloudtrail",
        "aws_db_instance",
        "aws_lambda_function",
        "aws_secretsmanager_secret",
        "aws_sns_topic",
        "aws_sqs_queue",
        "aws_lb",
        "aws_alb",
        "aws_ecr_repository",
        "aws_network_acl",
        "aws_dynamodb_table",
        "aws_cloudfront_distribution",
        "aws_cloudwatch_log_group",
        "aws_ecs_task_definition",
        "aws_eks_cluster",
    }
)

# Check prefix -> Preferred companion Terraform resource type if present in repo
_CHECK_COMPANION_TF: dict[str, tuple[str, ...]] = {
    "CS-AWS-S3-001": ("aws_s3_bucket_public_access_block", "aws_s3_bucket_policy"),
    "CS-AWS-S3-002": ("aws_s3_bucket_server_side_encryption_configuration",),
    "CS-AWS-S3-003": ("aws_s3_bucket_versioning",),
    "CS-AWS-S3-004": ("aws_s3_bucket_logging",),
    "CS-AWS-S3-005": ("aws_s3_bucket_logging",),
    "CS-AWS-EC2-001": (
        "aws_security_group",
        "aws_security_group_rule",
        "aws_vpc_security_group_ingress_rule",
    ),
    "CS-AWS-EC2-002": ("aws_instance",),
    "CS-AWS-IAM-001": ("aws_iam_user_login_profile", "aws_iam_user"),
    "CS-AWS-EBS-001": ("aws_ebs_volume",),
    "CS-AWS-KMS-001": ("aws_kms_key",),
    "CS-AWS-CLOUDTRAIL-001": ("aws_cloudtrail",),
    "CS-AWS-RDS-001": ("aws_db_instance",),
    "CS-AWS-RDS-002": ("aws_db_instance",),
    "CS-AWS-RDS-003": ("aws_db_instance",),
    "CS-AWS-RDS-004": ("aws_db_instance",),
    "CS-AWS-LAMBDA-001": ("aws_lambda_function_url", "aws_lambda_function"),
    "CS-AWS-ECR-001": ("aws_ecr_repository",),
    "CS-AWS-ECR-002": ("aws_ecr_repository_policy", "aws_ecr_repository"),
    "CS-AWS-SNS-001": ("aws_sns_topic_policy", "aws_sns_topic"),
    "CS-AWS-SQS-001": ("aws_sqs_queue_policy", "aws_sqs_queue"),
    "CS-AWS-DYNAMODB-001": ("aws_dynamodb_table",),
    "CS-AWS-DYNAMODB-002": ("aws_dynamodb_table",),
    "CS-AWS-CLOUDFRONT-001": ("aws_cloudfront_distribution",),
    "CS-AWS-CLOUDFRONT-002": ("aws_cloudfront_distribution",),
    "CS-AWS-LOGS-001": ("aws_cloudwatch_log_group",),
    "CS-AWS-LOGS-002": ("aws_cloudwatch_log_group",),
    "CS-AWS-ECS-001": ("aws_ecs_task_definition",),
    "CS-AWS-ECS-002": ("aws_ecs_task_definition",),
    "CS-AWS-EKS-001": ("aws_eks_cluster",),
    "CS-AWS-EKS-002": ("aws_eks_cluster",),
}

_SYNTHETIC_NATIVE_IDS = frozenset(
    {
        "no-trail-configured",
        "no-config-recorder",
        "no-guardduty-detector",
        "account-password-policy",
        "root",
    }
)


def _normalize_id(val: str | None) -> str:
    return (val or "").strip().lower()


def _tags_match(block: IacBlockLocation, resource: Resource) -> bool:
    tags = block.attributes.get("tags")
    if not isinstance(tags, dict):
        return False
    tf_name = _normalize_id(str(tags.get("Name", "")))
    res_name = _normalize_id(resource.name or resource.tags.get("Name"))
    return bool(tf_name and res_name and tf_name == res_name)


def _match_primary_block(
    resource: Resource,
    blocks: tuple[IacBlockLocation, ...],
    state_bindings: dict[str, str],
) -> tuple[IacBlockLocation | None, Confidence, str]:
    tf_types = _LIVE_TO_TF_PRIMARY.get(resource.resource_type, (resource.resource_type,))
    candidates = [b for b in blocks if b.resource_type in tf_types]
    if not candidates:
        return None, Confidence.LOW, ""

    live_ids = {
        _normalize_id(resource.native_id),
        _normalize_id(resource.name),
        _normalize_id(str(resource.attributes.get("arn", ""))),
    } - {""}

    for blk in candidates:
        if blk.resolved_id and _normalize_id(blk.resolved_id) in live_ids:
            if blk.address in state_bindings:
                reason = f"Matched terraform.tfstate binding {blk.address} -> {blk.resolved_id}"
            else:
                reason = f"Matched attribute/identifier {blk.address}"
            return blk, Confidence.HIGH, reason

    for blk in candidates:
        if _tags_match(blk, resource):
            return blk, Confidence.MEDIUM, f"Matched EC2/AWS Name tag on {blk.address}"

    # Fallback: logical_name equals sanitized resource name
    for blk in candidates:
        if _normalize_id(blk.logical_name) == _normalize_id(resource.name):
            return blk, Confidence.MEDIUM, f"Matched Terraform logical name {blk.address}"

    return None, Confidence.LOW, ""


def _companions_for_primary(
    primary: IacBlockLocation,
    blocks: tuple[IacBlockLocation, ...],
) -> list[IacBlockLocation]:
    companions: list[IacBlockLocation] = []
    for blk in blocks:
        if blk.address == primary.address:
            continue
        if blk.target_address == primary.address or (
            primary.resolved_id
            and blk.resolved_id
            and _normalize_id(blk.resolved_id) == _normalize_id(primary.resolved_id)
        ):
            companions.append(blk)
    return companions


def _s3_drift_details(
    primary: IacBlockLocation,
    companions: list[IacBlockLocation],
    resource: Resource,
) -> list[str]:
    details: list[str] = []
    live_pab = resource.attributes.get("bucket_public_access_block")
    pab_blocks = [b for b in companions if b.resource_type == "aws_s3_bucket_public_access_block"]
    if pab_blocks and isinstance(live_pab, dict):
        pab_attrs = pab_blocks[0].attributes
        for tf_k, aws_k in (
            ("block_public_acls", "BlockPublicAcls"),
            ("block_public_policy", "BlockPublicPolicy"),
            ("ignore_public_acls", "IgnorePublicAcls"),
            ("restrict_public_buckets", "RestrictPublicBuckets"),
        ):
            if (
                tf_k in pab_attrs
                and aws_k in live_pab
                and bool(pab_attrs[tf_k]) != bool(live_pab[aws_k])
            ):
                details.append(
                    f"S3 PAB {tf_k}: code={bool(pab_attrs[tf_k])} != live={bool(live_pab[aws_k])}"
                )

    ver_blocks = [b for b in companions if b.resource_type == "aws_s3_bucket_versioning"]
    live_ver = str(resource.attributes.get("versioning_status") or "")
    if ver_blocks:
        vc_list = ver_blocks[0].attributes.get("versioning_configuration")
        tf_status = ""
        if isinstance(vc_list, list) and vc_list and isinstance(vc_list[0], dict):
            tf_status = str(vc_list[0].get("status", ""))
        if tf_status and live_ver and tf_status.lower() != live_ver.lower():
            details.append(f"S3 versioning: code={tf_status} != live={live_ver}")

    enc_blocks = [
        b
        for b in companions
        if b.resource_type == "aws_s3_bucket_server_side_encryption_configuration"
    ]
    live_enc = resource.attributes.get("encryption_algorithm")
    if enc_blocks and resource.attributes.get("encryption_evaluated") and live_enc is None:
        details.append("S3 encryption configured in code but missing/disabled on live bucket")

    return details


def _sg_drift_details(
    primary: IacBlockLocation,
    companions: list[IacBlockLocation],
    resource: Resource,
) -> list[str]:
    details: list[str] = []
    live_perms = resource.attributes.get("ip_permissions")
    if not isinstance(live_perms, list):
        return details

    live_public_ports: set[int] = set()
    for perm in live_perms:
        if not isinstance(perm, dict):
            continue
        cidrs = [c.get("CidrIp") for c in perm.get("IpRanges", []) if isinstance(c, dict)]
        cidrs6 = [c.get("CidrIpv6") for c in perm.get("Ipv6Ranges", []) if isinstance(c, dict)]
        if "0.0.0.0/0" in cidrs or "::/0" in cidrs6:
            fp = perm.get("FromPort")
            live_public_ports.add(int(fp) if fp is not None else -1)

    tf_public_ports: set[int] = set()
    has_tf_ingress = False
    for ing in primary.nested_blocks.get("ingress", []):
        has_tf_ingress = True
        cidrs = ing.get("cidr_blocks", [])
        cidrs6 = ing.get("ipv6_cidr_blocks", [])
        if (isinstance(cidrs, list) and "0.0.0.0/0" in cidrs) or (
            isinstance(cidrs6, list) and "::/0" in cidrs6
        ):
            fp = ing.get("from_port")
            tf_public_ports.add(int(fp) if fp is not None else -1)

    for comp in companions:
        if comp.resource_type in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
            attrs = comp.attributes
            if (
                attrs.get("type", "ingress") != "ingress"
                and comp.resource_type == "aws_security_group_rule"
            ):
                continue
            has_tf_ingress = True
            cidrs = attrs.get("cidr_blocks", [])
            cidr_ipv4 = attrs.get("cidr_ipv4")
            if (isinstance(cidrs, list) and "0.0.0.0/0" in cidrs) or cidr_ipv4 == "0.0.0.0/0":
                fp = attrs.get("from_port")
                tf_public_ports.add(int(fp) if fp is not None else -1)

    if has_tf_ingress or live_public_ports:
        extra_live = sorted(live_public_ports - tf_public_ports)
        extra_code = sorted(tf_public_ports - live_public_ports)
        if extra_live:
            details.append(f"Live SG exposes 0.0.0.0/0 ports {extra_live} not declared in HCL")
        if extra_code:
            details.append(f"HCL declares 0.0.0.0/0 ports {extra_code} not active on live SG")

    return details


def _resource_drift_details(
    primary: IacBlockLocation,
    companions: list[IacBlockLocation],
    resource: Resource,
) -> list[str]:
    attrs = primary.attributes
    rtype = resource.resource_type
    details: list[str] = []

    if rtype == "aws_s3_bucket":
        details.extend(_s3_drift_details(primary, companions, resource))
    elif rtype == "aws_security_group":
        details.extend(_sg_drift_details(primary, companions, resource))
    elif rtype == "aws_ec2_instance":
        live_tokens = resource.attributes.get("http_tokens")
        meta_list = attrs.get("metadata_options")
        if isinstance(meta_list, list) and meta_list and isinstance(meta_list[0], dict):
            tf_tokens = meta_list[0].get("http_tokens")
            if tf_tokens and live_tokens and str(tf_tokens) != str(live_tokens):
                details.append(f"IMDS http_tokens: code={tf_tokens} != live={live_tokens}")
    elif rtype == "aws_ebs_volume" and "encrypted" in attrs:
        tf_enc = bool(attrs["encrypted"])
        live_enc = bool(resource.attributes.get("encrypted", False))
        if tf_enc != live_enc:
            details.append(f"EBS encrypted: code={tf_enc} != live={live_enc}")
    elif rtype == "aws_kms_key" and "enable_key_rotation" in attrs:
        live_rot = resource.attributes.get("key_rotation_enabled")
        if live_rot is not None and bool(attrs["enable_key_rotation"]) != bool(live_rot):
            tf_rot = bool(attrs["enable_key_rotation"])
            details.append(f"KMS key rotation: code={tf_rot} != live={bool(live_rot)}")
    elif rtype == "aws_cloudtrail":
        if "is_multi_region_trail" in attrs:
            live_m = bool(resource.attributes.get("is_multi_region_trail", False))
            tf_m = bool(attrs["is_multi_region_trail"])
            if tf_m != live_m:
                details.append(f"CloudTrail multi-region: code={tf_m} != live={live_m}")
        if "enable_log_file_validation" in attrs:
            live_v = bool(resource.attributes.get("log_file_validation_enabled", False))
            tf_v = bool(attrs["enable_log_file_validation"])
            if tf_v != live_v:
                details.append(f"CloudTrail log validation: code={tf_v} != live={live_v}")

    return details


class HclResourceMapper:
    """Correlates live AWS Findings and Resources to HCL blocks and detects drift."""

    def locate_findings(
        self,
        index: IacIndexResult,
        findings: Iterable[Finding],
        resources_by_uid: dict[str, Resource],
    ) -> list[FindingCodeLocation]:
        """Map live findings to exact IaC `file:line` blocks using AST + optional state."""
        located: list[FindingCodeLocation] = []
        for finding in findings:
            resource = resources_by_uid.get(finding.resource.uid)
            if resource is None:
                resource = Resource(
                    uid=finding.resource.uid,
                    provider=finding.resource.provider,
                    account_id=finding.resource.account_id,
                    region=finding.resource.region,
                    service=finding.resource.service,
                    resource_type=finding.resource.resource_type,
                    native_id=finding.resource.native_id,
                    name=finding.resource.name,
                )
            primary, confidence, reason = _match_primary_block(
                resource, index.blocks, index.state_bindings
            )
            if primary is None:
                continue

            chosen = primary
            chosen_reason = reason
            preferred_types = _CHECK_COMPANION_TF.get(finding.check_id, ())
            companions = _companions_for_primary(primary, index.blocks)
            for ptype in preferred_types:
                match_comp = next((c for c in companions if c.resource_type == ptype), None)
                if match_comp is not None:
                    chosen = match_comp
                    chosen_reason = f"{reason}; targeted companion block {match_comp.address}"
                    break

            located.append(
                FindingCodeLocation(
                    finding_id=finding.finding_id,
                    check_id=finding.check_id,
                    resource_uid=finding.resource.uid,
                    match_confidence=confidence,
                    match_reason=chosen_reason,
                    location=chosen,
                )
            )
        return located

    def detect_drift(
        self,
        index: IacIndexResult,
        resources: Iterable[Resource],
    ) -> list[DriftRecord]:
        """Compare live resources against HCL blocks to report drift and unmanaged resources."""
        records: list[DriftRecord] = []
        matched_addresses: set[str] = set()

        for res in resources:
            if res.native_id in _SYNTHETIC_NATIVE_IDS:
                continue
            if res.resource_type not in _LIVE_TO_TF_PRIMARY:
                continue

            primary, _conf, _reason = _match_primary_block(res, index.blocks, index.state_bindings)
            if primary is None:
                records.append(
                    DriftRecord(
                        drift_kind=DriftKind.UNMANAGED_LIVE,
                        resource_type=res.resource_type,
                        resource_uid=res.uid,
                        summary=(
                            f"Live resource '{res.name or res.native_id}' "
                            "has no matching Terraform block"
                        ),
                    )
                )
                continue

            matched_addresses.add(primary.address)
            companions = _companions_for_primary(primary, index.blocks)
            details = _resource_drift_details(primary, companions, res)
            if details:
                records.append(
                    DriftRecord(
                        drift_kind=DriftKind.CODE_DRIFT,
                        resource_type=res.resource_type,
                        address=primary.address,
                        resource_uid=res.uid,
                        file_path=primary.file_path,
                        start_line=primary.start_line,
                        end_line=primary.end_line,
                        summary=f"{primary.address} diverges from live AWS state",
                        details=tuple(details),
                    )
                )
            else:
                records.append(
                    DriftRecord(
                        drift_kind=DriftKind.ALIGNED,
                        resource_type=res.resource_type,
                        address=primary.address,
                        resource_uid=res.uid,
                        file_path=primary.file_path,
                        start_line=primary.start_line,
                        end_line=primary.end_line,
                        summary=f"{primary.address} matches live AWS state",
                    )
                )

        for blk in index.blocks:
            if (
                blk.resource_type in _TRACKED_PRIMARY_TF_TYPES
                and blk.address not in matched_addresses
            ):
                records.append(
                    DriftRecord(
                        drift_kind=DriftKind.ORPHANED_CODE,
                        resource_type=blk.resource_type,
                        address=blk.address,
                        file_path=blk.file_path,
                        start_line=blk.start_line,
                        end_line=blk.end_line,
                        summary=(
                            f"Terraform block {blk.address} not found in scanned live AWS account"
                        ),
                    )
                )

        return records


class RepoIaCIndex:
    """Adapter satisfying `core.interfaces.IaCIndex` backed by `IacIndexResult`."""

    def __init__(self, index: IacIndexResult) -> None:
        self.index = index
        self._mapper = HclResourceMapper()

    def locate(self, resource: Resource) -> SourceLocation | None:
        """Locate the source file and line span defining this resource."""
        primary, _conf, _reason = _match_primary_block(
            resource, self.index.blocks, self.index.state_bindings
        )
        if primary is None:
            return None
        return SourceLocation(
            file_path=primary.file_path,
            start_line=primary.start_line,
            end_line=primary.end_line,
        )

    def locate_for_finding(
        self, finding: Finding, resource: Resource
    ) -> FindingCodeLocation | None:
        """Locate primary or companion HCL block targeted by a specific finding."""
        matches = self._mapper.locate_findings(self.index, (finding,), {resource.uid: resource})
        return matches[0] if matches else None

    def companions_for(self, primary: IacBlockLocation) -> list[IacBlockLocation]:
        """Return companion Terraform blocks bound to `primary`."""
        return _companions_for_primary(primary, self.index.blocks)
