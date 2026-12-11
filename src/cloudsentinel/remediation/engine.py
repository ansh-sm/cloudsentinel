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
)
from cloudsentinel.core.sanitizers import sanitize_hcl_string, sanitize_tf_identifier
from cloudsentinel.remediation.preflight import run_preflight_checks

_TEMPLATE_BY_CHECK: dict[str, str] = {
    "CS-AWS-S3-001": "s3_public_access.tf.j2",
    "CS-AWS-IAM-001": "iam_user_mfa.tf.j2",
    "CS-AWS-EC2-001": "ec2_sg_open_ports.tf.j2",
    "CS-AWS-EBS-001": "ebs_encryption.tf.j2",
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
        """Render a parameterized Terraform fix with blast-radius and rollback hints."""
        del iac_index  # IaC AST line-patching arrives in M5
        if not self.supports(finding.check_id, fmt):
            raise RemediationRenderError(
                f"No remediation template for check={finding.check_id} format={fmt.value}"
            )

        ctx, blast_radius, rollback_hint = self._build_context(finding, resource)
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

        return RemediationPlan(
            finding_id=finding.finding_id,
            check_id=finding.check_id,
            format=fmt,
            mode=RemediationMode.STANDALONE_IMPORT,
            code=rendered,
            import_block=import_block,
            blast_radius=blast_radius,
            rollback_hint=rollback_hint,
            preflight_checks=run_preflight_checks(finding.check_id, resource),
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

        raise RemediationRenderError(
            f"Unsupported check_id: {finding.check_id}"
        )  # pragma: no cover
