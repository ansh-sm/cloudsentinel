"""Jinja2-based Terraform (>= 1.5) remediation engine with HCL sanitization and validation."""

from __future__ import annotations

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
from cloudsentinel.remediation.preflight import run_preflight_checks

_TEMPLATE_BY_CHECK: dict[str, str] = {
    "CS-AWS-S3-001": "s3_public_access.tf.j2",
    "CS-AWS-S3-002": "s3_default_encryption.tf.j2",
    "CS-AWS-S3-003": "s3_versioning_disabled.tf.j2",
    "CS-AWS-S3-004": "s3_tls_only_policy.tf.j2",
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
    "CS-AWS-EBS-001": "ebs_encryption.tf.j2",
    "CS-AWS-KMS-001": "kms_key_rotation.tf.j2",
    "CS-AWS-CLOUDTRAIL-001": "cloudtrail_multi_region.tf.j2",
}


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
        """Return True if a Terraform template exists for check_id."""
        return fmt in {RemediationFormat.TERRAFORM, RemediationFormat.OPENTOFU} and (
            check_id in _TEMPLATE_BY_CHECK
        )

    def generate(
        self,
        finding: Finding,
        resource: Resource,
        fmt: RemediationFormat = RemediationFormat.TERRAFORM,
        iac_index: IaCIndex | None = None,
    ) -> RemediationPlan:
        """Render a parameterized Terraform fix (or IaC line-level patch when indexed)."""
        if not self.supports(finding.check_id, fmt):
            raise RemediationRenderError(
                f"No remediation template for check={finding.check_id} format={fmt.value}"
            )

        ctx, blast_radius, rollback_hint = self._build_context(finding, resource)
        preflights = run_preflight_checks(finding.check_id, resource)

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

        raise RemediationRenderError(
            f"Unsupported check_id: {finding.check_id}"
        )  # pragma: no cover
