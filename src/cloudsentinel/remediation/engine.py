"""Jinja2-based Terraform (>= 1.5) remediation engine with HCL sanitization and validation."""

from __future__ import annotations

import re
from importlib import resources as pkg_resources
from typing import Any, cast

import hcl2
from jinja2 import BaseLoader, Environment, StrictUndefined, TemplateNotFound, select_autoescape

from cloudsentinel.core.exceptions import RemediationRenderError
from cloudsentinel.core.interfaces import IaCIndex
from cloudsentinel.core.models import (
    Finding,
    RemediationFormat,
    RemediationMode,
    RemediationPlan,
    Resource,
    SourceLocation,
)
from cloudsentinel.core.sanitizers import sanitize_hcl_string, sanitize_tf_identifier
from cloudsentinel.iac.models import IacIndexResult
from cloudsentinel.iac.patcher import IaCPatchGenerator
from cloudsentinel.remediation.formats import (
    render_awscli_remediation,
    render_cloudformation_remediation,
)
from cloudsentinel.remediation.preflight import run_preflight_checks

_TEMPLATE_BY_CHECK: dict[str, str] = {
    "CS-AWS-S3-001": "s3_public_access.tf.j2",
    "CS-AWS-S3-002": "s3_default_encryption.tf.j2",
    "CS-AWS-S3-003": "s3_versioning_disabled.tf.j2",
    "CS-AWS-S3-004": "s3_tls_only_policy.tf.j2",
    "CS-AWS-S3-005": "s3_access_logging.tf.j2",
    "CS-AWS-IAM-001": "iam_user_mfa.tf.j2",
    "CS-AWS-IAM-002": "iam_root_mfa.tf.j2",
    "CS-AWS-IAM-003": "iam_root_access_keys.tf.j2",
    "CS-AWS-IAM-004": "iam_access_key_age.tf.j2",
    "CS-AWS-IAM-005": "iam_wildcard_admin.tf.j2",
    "CS-AWS-IAM-006": "iam_privesc_boundary.tf.j2",
    "CS-AWS-IAM-007": "iam_unused_privilege.tf.j2",
    "CS-AWS-EC2-001": "ec2_sg_open_ports.tf.j2",
    "CS-AWS-EC2-002": "ec2_imdsv1_enabled.tf.j2",
    "CS-AWS-EC2-003": "ec2_vpc_flow_logs.tf.j2",
    "CS-AWS-EC2-004": "ec2_public_ip_sg.tf.j2",
    "CS-AWS-VPC-001": "vpc_nacl.tf.j2",
    "CS-AWS-EBS-001": "ebs_encryption.tf.j2",
    "CS-AWS-KMS-001": "kms_key_rotation.tf.j2",
    "CS-AWS-CLOUDTRAIL-001": "cloudtrail_multi_region.tf.j2",
    "CS-AWS-RDS-001": "rds_public_access.tf.j2",
    "CS-AWS-RDS-002": "rds_storage_encryption.tf.j2",
    "CS-AWS-RDS-003": "rds_backup_retention.tf.j2",
    "CS-AWS-RDS-004": "rds_deletion_protection.tf.j2",
    "CS-AWS-LAMBDA-001": "lambda_public_url.tf.j2",
    "CS-AWS-LAMBDA-002": "lambda_admin_role.tf.j2",
    "CS-AWS-SECRETS-001": "secretsmanager_rotation.tf.j2",
    "CS-AWS-SNS-001": "sns_public_policy.tf.j2",
    "CS-AWS-SQS-001": "sqs_public_policy.tf.j2",
    "CS-AWS-ELB-001": "elb_http_redirect.tf.j2",
    "CS-AWS-ELB-002": "elb_weak_tls.tf.j2",
    "CS-AWS-ECR-001": "ecr_repo_hardening.tf.j2",
    "CS-AWS-ECR-002": "ecr_public_policy.tf.j2",
    "CS-AWS-CONFIG-001": "config_recorder.tf.j2",
    "CS-AWS-GUARDDUTY-001": "guardduty_detector.tf.j2",
    "CS-AWS-DYNAMODB-001": "dynamodb_hardening.tf.j2",
    "CS-AWS-DYNAMODB-002": "dynamodb_hardening.tf.j2",
    "CS-AWS-CLOUDFRONT-001": "cloudfront_hardening.tf.j2",
    "CS-AWS-CLOUDFRONT-002": "cloudfront_hardening.tf.j2",
    "CS-AWS-LOGS-001": "logs_hardening.tf.j2",
    "CS-AWS-LOGS-002": "logs_hardening.tf.j2",
    "CS-AWS-ECS-001": "ecs_task_hardening.tf.j2",
    "CS-AWS-ECS-002": "ecs_task_hardening.tf.j2",
    "CS-AWS-EKS-001": "eks_cluster_hardening.tf.j2",
    "CS-AWS-EKS-002": "eks_cluster_hardening.tf.j2",
    "CS-AWS-APIGW-001": "apigateway_hardening.tf.j2",
    "CS-AWS-WAF-001": "wafv2_hardening.tf.j2",
    "CS-AWS-ROUTE53-001": "route53_hardening.tf.j2",
    "CS-AWS-SSM-001": "ssm_parameter_hardening.tf.j2",
    "CS-AWS-ORG-001": "organizations_scp_guardrail.tf.j2",
    "CS-AZ-STORAGE-001": "az_storage_hardening.tf.j2",
    "CS-AZ-STORAGE-002": "az_storage_hardening.tf.j2",
    "CS-AZ-NSG-001": "az_nsg_open_ports.tf.j2",
    "CS-AZ-KEYVAULT-001": "az_keyvault_protection.tf.j2",  # gitleaks:allow
    "CS-GCP-GCS-001": "gcp_gcs_hardening.tf.j2",
    "CS-GCP-GCS-002": "gcp_gcs_hardening.tf.j2",
    "CS-GCP-FIREWALL-001": "gcp_firewall_open_ports.tf.j2",
    "CS-GCP-SQL-001": "gcp_sql_hardening.tf.j2",
}


def _az_resource_group(native_id: str) -> str:
    parts = [p for p in native_id.split("/") if p]
    for idx, part in enumerate(parts):
        if part.lower() == "resourcegroups" and idx + 1 < len(parts):
            return parts[idx + 1]
    return "lab-rg"


def _rds_log_exports_hcl(engine: str) -> str:
    eng = engine.strip().lower()
    if "mysql" in eng or "mariadb" in eng:
        return '["error", "general", "slowquery"]'
    if "sqlserver" in eng:
        return '["error", "agent"]'
    return '["postgresql", "upgrade"]'


_RESOURCE_TYPE_RE = re.compile(r'^\s*resource\s+"([^"]+)"\s+"[^"]+"', re.MULTILINE)

BILLABLE_RESOURCE_COST_NOTES: dict[str, str] = {
    "aws_wafv2_web_acl": (
        "AWS WAFv2 charges per WebACL, per rule, and per million inspected requests."
    ),
    "aws_wafv2_web_acl_logging_configuration": (
        "WAFv2 logging incurs CloudWatch Logs/Kinesis/S3 ingestion and storage charges."
    ),
    "aws_cloudwatch_log_group": (
        "CloudWatch Logs charges for log ingestion, archival storage, and Logs Insights queries."
    ),
    "aws_kms_key": (
        "Customer-managed AWS KMS keys incur a monthly per-key fee plus API request charges."
    ),
    "aws_flow_log": (
        "VPC Flow Logs incur delivery and destination storage charges (CloudWatch Logs or S3)."
    ),
    "aws_cloudtrail": (
        "Multi-region CloudTrail data events and CloudWatch Logs delivery incur storage charges."
    ),
    "aws_config_configuration_recorder": (
        "AWS Config charges per configuration item recorded and per Config rule evaluation."
    ),
    "aws_config_delivery_channel": (
        "AWS Config S3/SNS delivery incurs S3 storage and SNS notification charges."
    ),
    "aws_guardduty_detector": (
        "Amazon GuardDuty charges per GB of CloudTrail, VPC, DNS, and EKS telemetry analyzed."
    ),
    "aws_ebs_volume": (
        "Temporary encrypted EBS volume copy incurs duplicate per-GB-month storage until cleanup."
    ),
    "aws_ebs_snapshot": (
        "Migration EBS snapshot incurs per-GB-month snapshot storage until deleted post-cutover."
    ),
    "aws_ebs_snapshot_copy": ("Encrypted EBS snapshot copy incurs per-GB-month snapshot storage."),
    "aws_db_snapshot": (
        "DB snapshot incurs RDS snapshot storage charges beyond included backup retention."
    ),
    "aws_db_snapshot_copy": ("Encrypted DB snapshot copy incurs RDS snapshot storage charges."),
    "aws_db_instance": (
        "RDS encrypted replacement or extended backup retention incurs instance/storage charges."
    ),
    "aws_route53_health_check": ("Route 53 health checks incur a monthly per-health-check fee."),
    "aws_s3_bucket_logging": (
        "S3 server access logging writes log objects to the target bucket (S3 storage/PUT costs)."
    ),
    "aws_s3_bucket_versioning": (
        "S3 versioning retains noncurrent object versions, increasing S3 storage until expiration."
    ),
    "aws_secretsmanager_secret_rotation": (
        "Secrets Manager rotation invokes a rotation Lambda function on each rotation schedule."
    ),
    "aws_sns_topic": "SNS publishes incur per-million request and delivery charges.",
    "aws_eks_cluster": (
        "EKS control plane and CloudWatch logging incur hourly cluster and log ingestion fees."
    ),
    "azurerm_private_endpoint": (
        "Azure Private Endpoint incurs hourly endpoint charges plus per-GB data processing fees."
    ),
    "google_storage_bucket": ("GCS bucket storage/versioning incurs per-GB-month storage charges."),
    "google_sql_database_instance": (
        "Cloud SQL instance and automated backups incur compute and storage charges."
    ),
}


def infer_cost_note(hcl_code: str) -> str | None:
    """Return a deduplicated cost note when rendered Terraform creates billable resources."""
    seen: list[str] = []
    for rtype in _RESOURCE_TYPE_RE.findall(hcl_code):
        note = BILLABLE_RESOURCE_COST_NOTES.get(rtype)
        if note and note not in seen:
            seen.append(note)
    return " ".join(seen) if seen else None


class _PackageTemplateLoader(BaseLoader):
    """Loads bundled Jinja2 remediation templates safely from package resources."""

    def get_source(self, environment: Environment, template: str) -> tuple[str, str, Any]:
        del environment
        try:
            ref = pkg_resources.files("cloudsentinel.remediation.templates.terraform").joinpath(
                template
            )
            source = ref.read_text(encoding="utf-8")
        except (FileNotFoundError, OSError) as exc:
            raise TemplateNotFound(template) from exc
        return source, template, lambda: True


class TerraformRemediationGenerator:
    """Generates Terraform >= 1.5 remediation snippets with preflight and rollback guidance."""

    def __init__(self) -> None:
        self._env = Environment(
            loader=_PackageTemplateLoader(),
            autoescape=select_autoescape(default_for_string=False, default=False),
            undefined=StrictUndefined,
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self._env.filters["hcl_str"] = lambda v: sanitize_hcl_string(str(v))
        self._env.filters["tf_id"] = lambda v: sanitize_tf_identifier(str(v))

    def supports(self, check_id: str, fmt: RemediationFormat) -> bool:
        """Return True if a Terraform/OpenTofu/CloudFormation/AWS CLI template exists."""
        if check_id not in _TEMPLATE_BY_CHECK:
            return False
        if fmt in {RemediationFormat.TERRAFORM, RemediationFormat.OPENTOFU}:
            return True
        if fmt in {RemediationFormat.CLOUDFORMATION, RemediationFormat.AWSCLI}:
            return check_id.startswith("CS-AWS-")
        return False

    def generate(
        self,
        finding: Finding,
        resource: Resource,
        fmt: RemediationFormat = RemediationFormat.TERRAFORM,
        iac_index: IaCIndex | None = None,
    ) -> RemediationPlan:
        """Render a parameterized fix (Terraform, OpenTofu, CloudFormation, or AWS CLI)."""
        if not self.supports(finding.check_id, fmt):
            raise RemediationRenderError(
                f"No remediation template for check={finding.check_id} format={fmt.value}"
            )

        ctx, blast_radius, rollback_hint = self._build_context(finding, resource)
        preflights = run_preflight_checks(finding.check_id, resource)

        if fmt == RemediationFormat.AWSCLI:
            return RemediationPlan(
                finding_id=finding.finding_id,
                check_id=finding.check_id,
                format=fmt,
                mode=RemediationMode.CLI,
                code=render_awscli_remediation(finding.check_id, ctx),
                import_block=None,
                source_location=None,
                blast_radius=blast_radius,
                rollback_hint=rollback_hint,
                preflight_checks=preflights,
            )

        if fmt == RemediationFormat.CLOUDFORMATION:
            return RemediationPlan(
                finding_id=finding.finding_id,
                check_id=finding.check_id,
                format=fmt,
                mode=RemediationMode.STANDALONE_IMPORT,
                code=render_cloudformation_remediation(finding.check_id, ctx),
                import_block=None,
                source_location=None,
                blast_radius=blast_radius,
                rollback_hint=rollback_hint,
                preflight_checks=preflights,
            )

        raw_index = getattr(iac_index, "index", None)
        if isinstance(raw_index, IacIndexResult):
            patch = IaCPatchGenerator().patch_finding(raw_index, finding, resource)
            if patch is not None:
                return RemediationPlan(
                    finding_id=finding.finding_id,
                    check_id=finding.check_id,
                    format=fmt,
                    mode=RemediationMode.IAC_PATCH,
                    code=patch.source_location.unified_diff or patch.patched_code,
                    import_block=None,
                    source_location=patch.source_location,
                    blast_radius=blast_radius,
                    rollback_hint=rollback_hint,
                    preflight_checks=preflights,
                )

        source_loc: SourceLocation | None = iac_index.locate(resource) if iac_index else None
        template_name = _TEMPLATE_BY_CHECK[finding.check_id]
        rendered = self._env.get_template(template_name).render(**ctx).strip() + "\n"

        # Validate generated HCL parses cleanly (guards against broken escapes/injections)
        try:
            cast(Any, hcl2).loads(rendered)
        except Exception as exc:
            raise RemediationRenderError(
                f"Generated HCL failed syntax validation for {finding.finding_id}: {exc}"
            ) from exc

        import_block = None
        if finding.check_id == "CS-AWS-S3-001" and ctx["has_existing_pab"]:
            import_block = (
                f"import {{\n  to = aws_s3_bucket_public_access_block.{ctx['tf_label']}\n"
                f'  id = "{sanitize_hcl_string(ctx["bucket_name"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-S3-002":
            import_block = (
                "import {\n"
                f"  to = aws_s3_bucket_server_side_encryption_configuration.{ctx['tf_label']}_sse\n"
                f'  id = "{sanitize_hcl_string(ctx["bucket_name"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-S3-003":
            import_block = (
                f"import {{\n  to = aws_s3_bucket_versioning.{ctx['tf_label']}_versioning\n"
                f'  id = "{sanitize_hcl_string(ctx["bucket_name"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-KMS-001":
            import_block = (
                f"import {{\n  to = aws_kms_key.{ctx['tf_label']}_rotated\n"
                f'  id = "{sanitize_hcl_string(ctx["key_id"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-S3-005":
            import_block = (
                f"import {{\n  to = aws_s3_bucket_logging.{ctx['tf_label']}_access_logs\n"
                f'  id = "{sanitize_hcl_string(ctx["bucket_name"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-RDS-001":
            import_block = (
                f"import {{\n  to = aws_db_instance.{ctx['tf_label']}_no_public\n"
                f'  id = "{sanitize_hcl_string(ctx["db_instance_identifier"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-RDS-003":
            import_block = (
                f"import {{\n  to = aws_db_instance.{ctx['tf_label']}_backups\n"
                f'  id = "{sanitize_hcl_string(ctx["db_instance_identifier"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-RDS-004":
            import_block = (
                f"import {{\n  to = aws_db_instance.{ctx['tf_label']}_del_prot\n"
                f'  id = "{sanitize_hcl_string(ctx["db_instance_identifier"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-LAMBDA-001":
            import_block = (
                f"import {{\n  to = aws_lambda_function_url.{ctx['tf_label']}_url\n"
                f'  id = "{sanitize_hcl_string(ctx["function_name"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-SECRETS-001":
            import_block = (
                f"import {{\n  to = aws_secretsmanager_secret_rotation.{ctx['tf_label']}_rotation\n"
                f'  id = "{sanitize_hcl_string(ctx["secret_arn"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-SNS-001":
            import_block = (
                f"import {{\n  to = aws_sns_topic_policy.{ctx['tf_label']}_sns_policy\n"
                f'  id = "{sanitize_hcl_string(ctx["topic_arn"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-SQS-001":
            import_block = (
                f"import {{\n  to = aws_sqs_queue_policy.{ctx['tf_label']}_sqs_policy\n"
                f'  id = "{sanitize_hcl_string(ctx["queue_url"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-ECR-001":
            import_block = (
                f"import {{\n  to = aws_ecr_repository.{ctx['tf_label']}_hardened\n"
                f'  id = "{sanitize_hcl_string(ctx["repository_name"])}"\n}}'
            )
        elif finding.check_id == "CS-AWS-ECR-002":
            import_block = (
                f"import {{\n  to = aws_ecr_repository_policy.{ctx['tf_label']}_ecr_policy\n"
                f'  id = "{sanitize_hcl_string(ctx["repository_name"])}"\n}}'
            )

        cost_note = infer_cost_note(rendered)
        return RemediationPlan(
            finding_id=finding.finding_id,
            check_id=finding.check_id,
            format=fmt,
            mode=RemediationMode.STANDALONE_IMPORT,
            code=rendered,
            import_block=import_block,
            source_location=source_loc,
            blast_radius=blast_radius,
            rollback_hint=rollback_hint,
            cost_note=cost_note,
            preflight_checks=preflights,
        )

    def _build_context(
        self, finding: Finding, resource: Resource
    ) -> tuple[dict[str, Any], str, str]:
        attrs = resource.attributes
        tf_label = sanitize_tf_identifier(resource.name or resource.native_id)
        common: dict[str, Any] = {
            "check_id": finding.check_id,
            "tf_label": tf_label,
            "native_id": resource.native_id,
            "resource_type": resource.resource_type,
            "region": resource.region,
            "account_id": resource.account_id,
        }

        if finding.check_id == "CS-AWS-S3-001":
            bucket_name = str(attrs.get("bucket_name") or resource.native_id)
            has_existing_pab = attrs.get("bucket_public_access_block") is not None
            return (
                {**common, "bucket_name": bucket_name, "has_existing_pab": has_existing_pab},
                (
                    f"Enabling all four Public Access Block settings on '{bucket_name}' "
                    "immediately blocks anonymous S3 ACL/policy access. Static websites or "
                    "public downloads not behind CloudFront OAC will receive HTTP 403."
                ),
                (
                    f"Set the affected Public Access Block booleans back to false in Terraform or "
                    f"run `aws s3api put-public-access-block --bucket {bucket_name}` with the "
                    "previous configuration."
                ),
            )

        if finding.check_id == "CS-AWS-IAM-001":
            user_name = str(attrs.get("user_name") or resource.native_id)
            return (
                {**common, "user_name": user_name},
                (
                    f"Attaching CloudSentinelForceMFA denies non-MFA console and API actions for "
                    f"IAM user '{user_name}' (while still allowing MFA self-enrollment). Static "
                    "IAM access keys used without MFA session tokens will also be blocked."
                ),
                (
                    f"Remove aws_iam_user_group_membership.{tf_label}_enforce_mfa or run "
                    f"`aws iam remove-user-from-group --user-name {user_name} "
                    f"--group-name CloudSentinelForceMFA-{tf_label}`."
                ),
            )

        if finding.check_id == "CS-AWS-EC2-001":
            group_id = str(attrs.get("group_id") or resource.native_id)
            group_name = str(attrs.get("group_name") or resource.name)
            ports: list[int] = []
            for ev in finding.evidence:
                for rule in ev.raw_facts.get("exposed_rules", []):
                    for p in rule.get("matched_sensitive_ports", []):
                        if int(p) not in ports:
                            ports.append(int(p))
            if not ports:
                ports = [22]
            ports_str = ", ".join(str(p) for p in sorted(ports))
            return (
                {
                    **common,
                    "group_id": group_id,
                    "group_name": group_name,
                    "ports_to_restrict": sorted(ports),
                    "exposed_ports": ports_str,
                },
                (
                    f"Replacing 0.0.0.0/0 or ::/0 ingress on port(s) [{ports_str}] in {group_id} "
                    "terminates internet-sourced admin/DB access. Use AWS SSM Session Manager or "
                    "set `allowed_cidr` to your VPN/bastion CIDR before revoking open rules."
                ),
                (
                    f"Re-authorize the prior ingress rule with `aws ec2 "
                    f"authorize-security-group-ingress --group-id {group_id} ...` or widen the "
                    f"`{tf_label}_allowed_cidr` variable."
                ),
            )

        if finding.check_id == "CS-AWS-EBS-001":
            az = str(attrs.get("availability_zone") or f"{resource.region}a")
            size_gib = int(attrs.get("size_gib") or 10)
            return (
                {**common, "availability_zone": az, "size_gib": size_gib},
                (
                    f"AWS cannot encrypt existing EBS resource '{resource.native_id}' in place; "
                    "this creates an encrypted snapshot/volume copy alongside the original without "
                    "destroying existing data. Swapping an attached volume requires downtime."
                ),
                (
                    f"Keep/reattach original EBS resource '{resource.native_id}' and destroy the "
                    "newly created migration snapshot/encrypted copy if rollback is needed."
                ),
            )

        if finding.check_id == "CS-AWS-S3-002":
            bucket_name = str(attrs.get("bucket_name") or resource.native_id)
            return (
                {**common, "bucket_name": bucket_name},
                (
                    f"Enabling default SSE-KMS encryption on '{bucket_name}' encrypts newly "
                    "uploaded objects automatically; existing unencrypted objects remain unchanged "
                    "until rewritten, and readers need kms:Decrypt on the chosen CMK."
                ),
                (
                    f"Run `aws s3api delete-bucket-encryption --bucket {bucket_name}` or switch "
                    "`sse_algorithm` back to AES256 if callers lack KMS permissions."
                ),
            )

        if finding.check_id == "CS-AWS-S3-003":
            bucket_name = str(attrs.get("bucket_name") or resource.native_id)
            return (
                {**common, "bucket_name": bucket_name},
                (
                    f"Enabling S3 versioning on '{bucket_name}' retains noncurrent object versions "
                    "on overwrite/delete, increasing storage cost unless lifecycle expiration "
                    "rules prune old versions."
                ),
                (
                    f'Set `status = "Suspended"` on aws_s3_bucket_versioning.{tf_label}_versioning '
                    f"or run `aws s3api put-bucket-versioning --bucket {bucket_name} "
                    "--versioning-configuration Status=Suspended`."
                ),
            )

        if finding.check_id == "CS-AWS-S3-004":
            bucket_name = str(attrs.get("bucket_name") or resource.native_id)
            return (
                {**common, "bucket_name": bucket_name},
                (
                    f"Attaching a Deny-insecure-transport policy to '{bucket_name}' replaces "
                    "unmanaged inline policies unless merged and blocks plain HTTP S3 calls."
                ),
                (
                    "Merge existing statements into the generated policy document or remove "
                    "the DenyInsecureTransport statement before re-applying."
                ),
            )

        if finding.check_id == "CS-AWS-IAM-002":
            return (
                common,
                (
                    "Root MFA enrollment must be completed interactively in the AWS IAM Console; "
                    "enabling the optional SCP blocks any non-MFA root API usage account-wide."
                ),
                (
                    f"Set `{tf_label}_deploy_root_mfa_scp = false` to remove the Organizations SCP "
                    "if break-glass root recovery is needed."
                ),
            )

        if finding.check_id == "CS-AWS-IAM-003":
            return (
                common,
                (
                    "Do not delete root access keys until confirming zero workloads rely on "
                    "them via CloudTrail; enabling the optional SCP blocks root API calls."
                ),
                (
                    f"Set `{tf_label}_deploy_root_keys_scp = false` if emergency root access is "
                    "temporarily required during migration."
                ),
            )

        if finding.check_id == "CS-AWS-IAM-004":
            user_name = str(attrs.get("user_name") or resource.native_id)
            return (
                {**common, "user_name": user_name},
                (
                    f"Adding self-key-rotation policy for '{user_name}' prepares key rollover "
                    "without immediately breaking active CI/CD secrets; deactivating the old key "
                    "out-of-band requires updating downstream secret stores first."
                ),
                (
                    f"Re-enable the previous key with `aws iam update-access-key --user-name "
                    f"{user_name} --status Active` during cutover if needed."
                ),
            )

        if finding.check_id == "CS-AWS-IAM-005":
            policy_name = str(attrs.get("policy_name") or resource.name or resource.native_id)
            return (
                {**common, "policy_name": policy_name},
                (
                    f"Deploying a scoped replacement for '{policy_name}' creates a side-by-side "
                    "policy without detaching existing access; audit Access Advisor before "
                    "switching attachments."
                ),
                (
                    "Re-attach the original IAM policy ARN if missing permissions are observed "
                    "after cutover."
                ),
            )

        if finding.check_id == "CS-AWS-EC2-002":
            inst_id = str(attrs.get("instance_id") or resource.native_id)
            return (
                {**common, "instance_id": inst_id},
                (
                    f"Requiring IMDSv2 at regional metadata defaults (triggered by '{inst_id}') "
                    "breaks legacy AWS SDKs or scripts that fetch 169.254.169.254 without a PUT "
                    "session token header."
                ),
                (
                    "Destroy aws_ec2_instance_metadata_defaults or run `aws ec2 "
                    f"modify-instance-metadata-options --instance-id {inst_id} "
                    "--http-tokens optional`."
                ),
            )

        if finding.check_id == "CS-AWS-EC2-003":
            vpc_id = str(attrs.get("vpc_id") or resource.native_id)
            return (
                {**common, "vpc_id": vpc_id},
                (
                    f"Enabling VPC Flow Logs on '{vpc_id}' emits metadata logs to CloudWatch "
                    "Logs and incurs per-GB ingestion and 365-day storage costs."
                ),
                (
                    f"Destroy aws_flow_log.{tf_label}_flow_log or run `aws ec2 delete-flow-logs` "
                    "with the created Flow Log ID."
                ),
            )

        if finding.check_id == "CS-AWS-KMS-001":
            key_id = str(attrs.get("key_id") or resource.native_id)
            return (
                {**common, "key_id": key_id},
                (
                    f"Enabling annual rotation on KMS key '{key_id}' creates new backing key "
                    "material transparently each year without breaking existing ciphertexts."
                ),
                (
                    f"Set `enable_key_rotation = false` or run `aws kms disable-key-rotation "
                    f"--key-id {key_id}`."
                ),
            )

        if finding.check_id == "CS-AWS-CLOUDTRAIL-001":
            trail_name = str(attrs.get("trail_name") or resource.name or resource.native_id)
            return (
                {**common, "trail_name": trail_name},
                (
                    "Creating a multi-region CloudTrail with log validation, KMS encryption, and "
                    "CloudWatch delivery incurs CloudTrail/S3/KMS/CloudWatch Logs usage charges "
                    "without affecting live workloads."
                ),
                (
                    f"Run `aws cloudtrail stop-logging --name CloudSentinelOrgTrail-{tf_label}` "
                    "or destroy the Terraform stack to revert."
                ),
            )

        if finding.check_id == "CS-AWS-IAM-006":
            id_name = str(
                attrs.get("role_name")
                or attrs.get("user_name")
                or resource.name
                or resource.native_id
            )
            return (
                {**common, "identity_name": id_name},
                (
                    f"Deploying CloudSentinelPrivescBoundary-{tf_label} creates an explicit Deny "
                    f"Permissions Boundary without interrupting '{id_name}' until you attach it as "
                    "a PermissionsBoundary on the IAM user/role."
                ),
                (
                    "Detach the PermissionsBoundary from the IAM user/role or destroy "
                    f"aws_iam_policy.{tf_label}_privesc_boundary."
                ),
            )

        if finding.check_id == "CS-AWS-IAM-007":
            id_name = str(
                attrs.get("role_name")
                or attrs.get("user_name")
                or resource.name
                or resource.native_id
            )
            return (
                {**common, "identity_name": id_name},
                (
                    f"Creating quarantine policy CloudSentinelDormantGuardrail-{tf_label} is "
                    f"non-destructive until attached to '{id_name}'; verify break-glass/DR "
                    "runbooks before disabling dormant credentials."
                ),
                (
                    "Detach the quarantine guardrail policy or re-enable access keys if emergency "
                    "standby access is required."
                ),
            )

        if finding.check_id == "CS-AWS-S3-005":
            bucket_name = str(attrs.get("bucket_name") or resource.native_id)
            return (
                {**common, "bucket_name": bucket_name},
                (
                    f"Enabling server access logging on '{bucket_name}' writes request logs to a "
                    "separate logging bucket and adds modest S3 storage cost."
                ),
                (
                    f"Run `aws s3api put-bucket-logging --bucket {bucket_name} "
                    "--bucket-logging-status {}` to disable logging."
                ),
            )

        if finding.check_id in {
            "CS-AWS-RDS-001",
            "CS-AWS-RDS-002",
            "CS-AWS-RDS-003",
            "CS-AWS-RDS-004",
        }:
            db_id = str(attrs.get("db_instance_identifier") or resource.native_id)
            engine = str(attrs.get("engine") or "postgres")
            ctx_rds = {
                **common,
                "db_instance_identifier": db_id,
                "engine": engine,
                "log_exports_hcl": _rds_log_exports_hcl(engine),
            }
            if finding.check_id == "CS-AWS-RDS-001":
                return (
                    ctx_rds,
                    (
                        f"Disabling PubliclyAccessible on RDS '{db_id}' drops external DNS/IP "
                        "reachability; remote devs must connect over VPN, bastion, or SSM tunnel."
                    ),
                    (
                        f"Run `aws rds modify-db-instance --db-instance-identifier {db_id} "
                        "--publicly-accessible` during emergency rollback."
                    ),
                )
            if finding.check_id == "CS-AWS-RDS-002":
                return (
                    ctx_rds,
                    (
                        f"AWS cannot encrypt existing RDS instance '{db_id}' in place; creating an "
                        "encrypted snapshot copy and launching a replacement DB requires cutover "
                        "and endpoint update."
                    ),
                    (
                        f"Keep original RDS instance '{db_id}' live during cutover and revert app "
                        "endpoints back if issues arise."
                    ),
                )
            if finding.check_id == "CS-AWS-RDS-003":
                return (
                    ctx_rds,
                    (
                        f"Increasing BackupRetentionPeriod to 7 days on '{db_id}' enables "
                        "automated daily snapshots (snapshot window latency & cost apply)."
                    ),
                    (
                        f"Run `aws rds modify-db-instance --db-instance-identifier {db_id} "
                        "--backup-retention-period 0 --apply-immediately` if snapshots must stop."
                    ),
                )
            return (
                ctx_rds,
                (
                    f"Enabling DeletionProtection on '{db_id}' prevents accidental `terraform "
                    "destroy` or console deletion until explicitly disabled."
                ),
                (
                    f"Run `aws rds modify-db-instance --db-instance-identifier {db_id} "
                    "--no-deletion-protection` before intentional decommission."
                ),
            )

        if finding.check_id == "CS-AWS-LAMBDA-001":
            fn_name = str(attrs.get("function_name") or resource.native_id)
            return (
                {**common, "function_name": fn_name},
                (
                    f"Switching Lambda Function URL for '{fn_name}' to AWS_IAM immediately "
                    "returns HTTP 403 to unauthenticated callers missing SigV4 credentials."
                ),
                (
                    f"Run `aws lambda update-function-url-config --function-name {fn_name} "
                    "--auth-type NONE` if a signed webhook rollback is required."
                ),
            )

        if finding.check_id == "CS-AWS-LAMBDA-002":
            fn_name = str(attrs.get("function_name") or resource.native_id)
            return (
                {**common, "function_name": fn_name},
                (
                    f"Creating scoped replacement policy CloudSentinelLambdaScoped-{tf_label} is "
                    f"non-destructive until bound to Lambda '{fn_name}'; audit CloudTrail calls "
                    "before detaching administrative policies."
                ),
                "Re-attach the original execution role policy ARN if a service call is denied.",
            )

        if finding.check_id == "CS-AWS-SECRETS-001":
            sec_name = str(attrs.get("secret_name") or resource.name or resource.native_id)
            sec_arn = str(attrs.get("arn") or resource.native_id)
            return (
                {**common, "secret_name": sec_name, "secret_arn": sec_arn},
                (
                    f"Enabling 30-day rotation on '{sec_name}' triggers the rotation Lambda "
                    "and rotates credentials; ensure apps re-read Secrets Manager dynamically."
                ),
                f"Run `aws secretsmanager cancel-rotate-secret --secret-id {sec_arn}`.",
            )

        if finding.check_id == "CS-AWS-SNS-001":
            topic_name = str(attrs.get("topic_name") or resource.name or resource.native_id)
            topic_arn = str(attrs.get("topic_arn") or resource.native_id)
            return (
                {**common, "topic_name": topic_name, "topic_arn": topic_arn},
                (
                    f"Applying account-scoped SNS policy to '{topic_name}' replaces existing "
                    "cross-account or anonymous publishers."
                ),
                (
                    f"Run `aws sns set-topic-attributes --topic-arn {topic_arn} "
                    "--attribute-name Policy` with the backed-up JSON policy."
                ),
            )

        if finding.check_id == "CS-AWS-SQS-001":
            queue_name = str(resource.name or resource.native_id)
            queue_url = str(attrs.get("queue_url") or resource.native_id)
            queue_arn = str(
                attrs.get("queue_arn")
                or f"arn:aws:sqs:{resource.region}:{resource.account_id}:{queue_name}"
            )
            return (
                {
                    **common,
                    "queue_name": queue_name,
                    "queue_url": queue_url,
                    "queue_arn": queue_arn,
                },
                (
                    f"Replacing wildcard SQS policy on '{queue_name}' blocks unauthorized external "
                    "publishers and enforces TLS transport."
                ),
                (
                    f"Restore prior Policy via `aws sqs set-queue-attributes "
                    f"--queue-url {queue_url}`."
                ),
            )

        if finding.check_id in {"CS-AWS-ELB-001", "CS-AWS-ELB-002"}:
            lb_name = str(attrs.get("lb_name") or resource.name or resource.native_id)
            lb_arn = str(attrs.get("arn") or resource.native_id)
            if finding.check_id == "CS-AWS-ELB-001":
                return (
                    {**common, "lb_name": lb_name, "lb_arn": lb_arn},
                    (
                        f"Redirecting HTTP port 80 on '{lb_name}' to HTTPS 301 ensures health "
                        "checks or API clients handle HTTP 301 redirects or connect on port 443."
                    ),
                    "Revert port 80 default_action from redirect back to target-group forward.",
                )
            return (
                {**common, "lb_name": lb_name, "lb_arn": lb_arn},
                (
                    f"Upgrading TLS policy on '{lb_name}' to ELBSecurityPolicy-TLS13-1-2-2021-06 "
                    "drops legacy TLS 1.0/1.1 clients."
                ),
                "Switch `ssl_policy` back on the HTTPS listener if legacy clients fail handshake.",
            )

        if finding.check_id in {"CS-AWS-ECR-001", "CS-AWS-ECR-002"}:
            repo_name = str(attrs.get("repository_name") or resource.name or resource.native_id)
            if finding.check_id == "CS-AWS-ECR-001":
                return (
                    {**common, "repository_name": repo_name},
                    (
                        f"Setting IMMUTABLE image tags on ECR repo '{repo_name}' rejects "
                        "CI pipelines that re-push mutable tags such as `:latest`."
                    ),
                    (
                        f"Run `aws ecr put-image-tag-mutability --repository-name {repo_name} "
                        "--image-tag-mutability MUTABLE` if pipelines still overwrite tags."
                    ),
                )
            return (
                {**common, "repository_name": repo_name},
                (
                    f"Scoping ECR repository policy on '{repo_name}' to account principals revokes "
                    "public/anonymous pulls."
                ),
                (
                    f"Run `aws ecr delete-repository-policy --repository-name {repo_name}` or "
                    "restore approved cross-account AWS principals."
                ),
            )

        if finding.check_id == "CS-AWS-VPC-001":
            nacl_id = str(attrs.get("network_acl_id") or resource.native_id)
            return (
                {**common, "network_acl_id": nacl_id},
                (
                    f"Adding restricted NACL rule on '{nacl_id}' prepares stateless HTTPS ingress "
                    "prior to deleting broad 0.0.0.0/0 allow rules."
                ),
                (
                    f"Run `aws ec2 delete-network-acl-entry --network-acl-id {nacl_id} "
                    "--ingress --rule-number 90` to remove."
                ),
            )

        if finding.check_id == "CS-AWS-EC2-004":
            inst_id = str(attrs.get("instance_id") or resource.native_id)
            sg_ids = attrs.get("security_group_ids", [])
            primary_sg = str(sg_ids[0]) if isinstance(sg_ids, list) and sg_ids else "sg-00000000"
            return (
                {**common, "instance_id": inst_id, "primary_sg_id": primary_sg},
                (
                    f"Restricting sensitive ingress on '{primary_sg}' attached to public EC2 "
                    f"'{inst_id}' blocks internet SSH/DB access; migrate to SSM Session Manager."
                ),
                (
                    f"Restore prior ingress rule on '{primary_sg}' or widen "
                    f"`{tf_label}_ec2_allowed_cidr`."
                ),
            )

        if finding.check_id == "CS-AWS-CONFIG-001":
            return (
                common,
                (
                    f"Enabling AWS Config recorder in region {resource.region} records continuous "
                    "configuration snapshots (~$0.003 per configuration item recorded)."
                ),
                (
                    "Run `aws configservice stop-configuration-recorder "
                    "--configuration-recorder-name default`."
                ),
            )

        if finding.check_id == "CS-AWS-GUARDDUTY-001":
            return (
                common,
                (
                    f"Enabling GuardDuty in {resource.region} incurs event-volume billing for "
                    "CloudTrail, DNS, VPC Flow Logs, and S3 protection (30-day free trial)."
                ),
                "Set `enable = false` or delete via `aws guardduty delete-detector`.",
            )

        if finding.check_id in {"CS-AWS-DYNAMODB-001", "CS-AWS-DYNAMODB-002"}:
            tname = str(attrs.get("table_name") or resource.name or resource.native_id)
            if finding.check_id == "CS-AWS-DYNAMODB-001":
                return (
                    {**common, "table_name": tname},
                    (
                        f"Enabling Point-in-Time Recovery on DynamoDB table '{tname}' incurs "
                        "continuous backup storage charges (~$0.20/GB-month) with zero downtime."
                    ),
                    (
                        f"Run `aws dynamodb update-continuous-backups --table-name {tname} "
                        "--point-in-time-recovery-specification PointInTimeRecoveryEnabled=false`."
                    ),
                )
            return (
                {**common, "table_name": tname},
                (
                    f"Switching DynamoDB table '{tname}' to a CMK KMS key requires kms:Decrypt "
                    "grants on callers' IAM policies before applying."
                ),
                (
                    f"Run `aws dynamodb update-table --table-name {tname} "
                    "--sse-specification Enabled=false` to revert to AWS-owned encryption."
                ),
            )

        if finding.check_id in {"CS-AWS-CLOUDFRONT-001", "CS-AWS-CLOUDFRONT-002"}:
            dist_id = str(attrs.get("distribution_id") or resource.native_id)
            if finding.check_id == "CS-AWS-CLOUDFRONT-001":
                return (
                    {**common, "distribution_id": dist_id},
                    (
                        f"Setting viewer_protocol_policy = 'redirect-to-https' on '{dist_id}' "
                        "redirects HTTP clients with 301 to HTTPS (exempt ACME challenges)."
                    ),
                    'Restore `viewer_protocol_policy = "allow-all"` on affected behavior.',
                )
            return (
                {**common, "distribution_id": dist_id},
                (
                    f"Enforcing TLSv1.2_2021 on CloudFront '{dist_id}' disconnects TLS 1.0/1.1 "
                    "clients and requires a custom ACM certificate in us-east-1."
                ),
                "Revert `minimum_protocol_version` in CloudFront viewer_certificate config.",
            )

        if finding.check_id in {"CS-AWS-LOGS-001", "CS-AWS-LOGS-002"}:
            lg_name = str(attrs.get("log_group_name") or resource.name or resource.native_id)
            if finding.check_id == "CS-AWS-LOGS-001":
                return (
                    {**common, "log_group_name": lg_name},
                    (
                        f"Setting retention_in_days = 365 on '{lg_name}' automatically expires "
                        "log events older than 1 year; export long-term archive logs to S3 first."
                    ),
                    (
                        f"Run `aws logs delete-retention-policy --log-group-name {lg_name}` "
                        "to restore Never Expire."
                    ),
                )
            return (
                {**common, "log_group_name": lg_name},
                (
                    f"Attaching a KMS CMK to CloudWatch Log Group '{lg_name}' requires the CMK "
                    "key policy to grant `logs.<region>.amazonaws.com` Encrypt/Decrypt access."
                ),
                f"Run `aws logs disassociate-kms-key --log-group-name {lg_name}`.",
            )

        if finding.check_id in {"CS-AWS-ECS-001", "CS-AWS-ECS-002"}:
            family = str(attrs.get("family") or resource.native_id.split(":")[0])
            td_arn = str(attrs.get("task_definition_arn") or resource.native_id)
            cnames = attrs.get("container_names") or []
            cname = str(cnames[0]) if isinstance(cnames, list) and cnames else "app"
            ctx_ecs = {
                **common,
                "family": family,
                "task_definition_arn": td_arn,
                "container_name": cname,
            }
            if finding.check_id == "CS-AWS-ECS-001":
                return (
                    ctx_ecs,
                    (
                        f"Setting privileged = false and readonlyRootFilesystem = true on ECS task"
                        f" '{family}' drops host-level kernel capabilities; workloads needing"
                        " host device mounts or runtime /tmp writes will need explicit volumes."
                    ),
                    (
                        f"Roll back ECS service deployment to the previous task definition "
                        f"revision in family '{family}'."
                    ),
                )
            return (
                ctx_ecs,
                (
                    f"Migrating plaintext secret environment keys in ECS task '{family}' to "
                    "Secrets Manager valueFrom requires the ECS execution role to allow "
                    "secretsmanager:GetSecretValue on the referenced secret ARN."
                ),
                (
                    f"Roll back ECS service deployment to the prior task definition revision in "
                    f"family '{family}'."
                ),
            )

        if finding.check_id in {"CS-AWS-EKS-001", "CS-AWS-EKS-002"}:
            cluster_name = str(attrs.get("cluster_name") or resource.name or resource.native_id)
            ctx_eks = {**common, "cluster_name": cluster_name}
            if finding.check_id == "CS-AWS-EKS-001":
                return (
                    ctx_eks,
                    (
                        f"Disabling endpoint_public_access on EKS cluster '{cluster_name}' cuts "
                        "off public kubectl/CI access unless traffic routes via VPC VPN/bastion "
                        "or private GitHub/self-hosted runners."
                    ),
                    (
                        f"Run `aws eks update-cluster-config --name {cluster_name} "
                        "--resources-vpc-config endpointPublicAccess=true,"
                        "publicAccessCidrs=<ALLOWLIST_CIDR>/32`."
                    ),
                )
            return (
                ctx_eks,
                (
                    f"Enabling all EKS control-plane logs on '{cluster_name}' emits audit and "
                    "authenticator streams to CloudWatch Logs (standard CloudWatch ingestion cost)."
                ),
                (
                    f"Run `aws eks update-cluster-config --name {cluster_name} "
                    '--logging \'{"clusterLogging":[{"types":["audit","authenticator"],'
                    '"enabled":false}]}\'`.'
                ),
            )

        if finding.check_id in {"CS-AZ-STORAGE-001", "CS-AZ-STORAGE-002"}:
            sname = str(resource.name or resource.native_id.split("/")[-1])
            rg = _az_resource_group(resource.native_id)
            return (
                {**common, "storage_name": sname, "resource_group": rg},
                (
                    f"Disabling public blob access and enforcing HTTPS/TLS 1.2 + network rules "
                    f"on Azure Storage Account '{sname}' immediately blocks anonymous blob reads "
                    "and unencrypted HTTP clients outside approved VNets."
                ),
                (
                    f"Run `az storage account update -n {sname} -g {rg} "
                    "--allow-blob-public-access true` or relax `--default-action Allow` if "
                    "legitimate public assets are affected."
                ),
            )

        if finding.check_id == "CS-AZ-NSG-001":
            nsg_name = str(resource.name or resource.native_id.split("/")[-1])
            rg = _az_resource_group(resource.native_id)
            return (
                {**common, "nsg_name": nsg_name, "resource_group": rg},
                (
                    f"Restricting inbound NSG '{nsg_name}' management/DB rules from wildcard to "
                    "trusted CIDR blocks will disconnect internet SSH/RDP clients not routed "
                    "through Azure Bastion or VPN."
                ),
                (
                    f"Restore the prior NSG rule in resource group '{rg}' via "
                    "`az network nsg rule update`."
                ),
            )

        if finding.check_id == "CS-AZ-KEYVAULT-001":
            vname = str(resource.name or resource.native_id.split("/")[-1])
            rg = _az_resource_group(resource.native_id)
            return (
                {**common, "vault_name": vname, "resource_group": rg},
                (
                    f"Enabling purge protection and RBAC authorization on Key Vault '{vname}' "
                    "prevents permanent vault deletion for 90 days (irreversible while purge "
                    "protection is active) and requires Key Vault RBAC roles on callers."
                ),
                (
                    f"Assign `Key Vault Secrets User` / `Crypto User` RBAC roles on '{vname}' "
                    f"in resource group '{rg}'; note Azure purge protection cannot be disabled "
                    "once enabled."
                ),
            )

        if finding.check_id in {"CS-GCP-GCS-001", "CS-GCP-GCS-002"}:
            bkt_name = str(attrs.get("bucket_name") or resource.name or resource.native_id)
            loc = str(attrs.get("location") or "US")
            return (
                {**common, "bucket_name": bkt_name, "location": loc},
                (
                    f"Enforcing public_access_prevention = 'enforced' and UBLA on GCS bucket "
                    f"'{bkt_name}' immediately blocks allUsers/allAuthenticatedUsers access and "
                    "ignores legacy object ACLs (one-way change after 90 days)."
                ),
                (
                    f"Run `gcloud storage buckets update gs://{bkt_name} "
                    "--public-access-prevention=inherited` during rollback if needed."
                ),
            )

        if finding.check_id == "CS-GCP-FIREWALL-001":
            fw_name = str(attrs.get("firewall_name") or resource.name or resource.native_id)
            net = str(attrs.get("network") or "default").split("/")[-1]
            return (
                {**common, "firewall_name": fw_name, "network": net},
                (
                    f"Replacing 0.0.0.0/0 on GCP firewall '{fw_name}' with IAP/corporate CIDRs "
                    "blocks direct public SSH/RDP/DB connections not proxied through Cloud IAP."
                ),
                (
                    f"Run `gcloud compute firewall-rules update {fw_name} "
                    "--source-ranges=<ALLOWLIST_CIDR>`."
                ),
            )

        if finding.check_id == "CS-GCP-SQL-001":
            inst_name = str(attrs.get("instance_name") or resource.name or resource.native_id)
            db_ver = str(attrs.get("database_version") or "POSTGRES_15")
            return (
                {**common, "instance_name": inst_name, "database_version": db_ver},
                (
                    f"Disabling ipv4_enabled and requiring SSL on Cloud SQL '{inst_name}' moves "
                    "connectivity onto Private Service Access VPC peering; public-IP clients must "
                    "repoint to private IP or Cloud SQL Auth Proxy."
                ),
                (
                    f"Run `gcloud sql instances patch {inst_name} --assign-ip` if emergency "
                    "authorized-network access is required."
                ),
            )

        if finding.check_id == "CS-AWS-APIGW-001":
            api_id = str(attrs.get("api_id") or resource.native_id.split("/")[0])
            api_name = str(attrs.get("api_name") or api_id)
            stage_name = str(attrs.get("stage_name") or "prod")
            return (
                {**common, "api_id": api_id, "api_name": api_name, "stage_name": stage_name},
                (
                    f"Associating a WAFv2 WebACL and enabling access logs + X-Ray on API Gateway "
                    f"stage '{api_name}/{stage_name}' may block malformed requests and adds minor "
                    "CloudWatch Logs ingestion and API cache costs."
                ),
                (
                    f"Run `aws wafv2 disassociate-web-acl --resource-arn "
                    f"arn:aws:apigateway:{resource.region}::/restapis/{api_id}"
                    f"/stages/{stage_name}` if WAF rules block legitimate traffic."
                ),
            )

        if finding.check_id == "CS-AWS-WAF-001":
            acl_name = str(attrs.get("web_acl_name") or resource.name or resource.native_id)
            return (
                {**common, "web_acl_name": acl_name},
                (
                    f"Deploying AWSManagedRulesKnownBadInputsRuleSet on WAFv2 '{acl_name}' blocks "
                    "known exploit headers/paths; verify in Count mode first for legacy clients."
                ),
                f"Switch rule override_action to `count {{}}` on '{acl_name}' if needed.",
            )

        if finding.check_id == "CS-AWS-ROUTE53-001":
            zone_id = str(attrs.get("zone_id") or resource.native_id.split("/")[0])
            rec_name = str(attrs.get("record_name") or resource.name or resource.native_id)
            return (
                {**common, "zone_id": zone_id, "record_name": rec_name},
                (
                    f"Updating Route 53 CNAME '{rec_name}' replaces an external/dangling target "
                    "after DNS TTL propagation (300s); verify ownership before deleting records."
                ),
                f"Restore prior CNAME target in hosted zone '{zone_id}' via Route 53 change batch.",
            )

        if finding.check_id == "CS-AWS-SSM-001":
            pname = str(attrs.get("parameter_name") or resource.name or resource.native_id)
            return (
                {**common, "parameter_name": pname},
                (
                    f"Converting SSM parameter '{pname}' to SecureString encrypts future reads "
                    "with KMS; consumers must have `kms:Decrypt` permission on the chosen CMK."
                ),
                f"Re-put parameter '{pname}' as String only if legacy unencrypted "
                "reads are needed.",
            )

        if finding.check_id == "CS-AWS-ORG-001":
            return (
                common,
                (
                    "Attaching an Organizations SCP denying CloudTrail tampering applies to all "
                    "member accounts under the target Root/OU (management account exempted)."
                ),
                "Detach the SCP via `aws organizations detach-policy` during break-glass work.",
            )

        raise RemediationRenderError(
            f"Unsupported check_id: {finding.check_id}"
        )  # pragma: no cover
