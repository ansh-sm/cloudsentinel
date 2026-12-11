"""Safety preflight checks run before recommending or exporting fixes."""

from __future__ import annotations

from cloudsentinel.core.models import PreflightCheck, PreflightStatus, Resource


def run_preflight_checks(check_id: str, resource: Resource) -> tuple[PreflightCheck, ...]:
    """Inspect resource context to surface operational blast-radius warnings."""
    checks: list[PreflightCheck] = []
    attrs = resource.attributes

    if check_id == "CS-AWS-S3-001":
        if attrs.get("website_enabled"):
            checks.append(
                PreflightCheck(
                    name="s3_static_website_hosting",
                    status=PreflightStatus.WARN,
                    detail=(
                        "Bucket has S3 static website hosting enabled; blocking public access "
                        "will return HTTP 403 to visitors unless routed through CloudFront OAC."
                    ),
                )
            )
        else:
            checks.append(
                PreflightCheck(
                    name="s3_static_website_hosting",
                    status=PreflightStatus.PASS,
                    detail="No S3 static website configuration detected.",
                )
            )
        has_pab = attrs.get("bucket_public_access_block") is not None
        checks.append(
            PreflightCheck(
                name="s3_existing_pab_import",
                status=PreflightStatus.PASS if has_pab else PreflightStatus.WARN,
                detail=(
                    "Existing bucket Public Access Block detected; emitting Terraform import block."
                    if has_pab
                    else "No bucket Public Access Block found; creating new configuration."
                ),
            )
        )

    elif check_id == "CS-AWS-IAM-001":
        break_glass = any(
            k.strip().lower() in {"breakglass", "break_glass", "break-glass"} for k in resource.tags
        )
        checks.append(
            PreflightCheck(
                name="iam_break_glass_tag",
                status=PreflightStatus.WARN if break_glass else PreflightStatus.PASS,
                detail=(
                    "User carries a break-glass tag; verify emergency access runbook before "
                    "enforcing MFA policy."
                    if break_glass
                    else "No break-glass exemption tag detected."
                ),
            )
        )

    elif check_id == "CS-AWS-EC2-001":
        pub_ips = attrs.get("attached_public_ips", [])
        attached = attrs.get("attached_resources", [])
        if pub_ips:
            checks.append(
                PreflightCheck(
                    name="sg_active_public_attachment",
                    status=PreflightStatus.WARN,
                    detail=(
                        f"Attached to {len(pub_ips)} public-IP interface(s); revoking open "
                        "ingress can sever active admin/DB sessions."
                    ),
                )
            )
        elif attached:
            checks.append(
                PreflightCheck(
                    name="sg_active_attachment",
                    status=PreflightStatus.WARN,
                    detail=(
                        f"Attached to {len(attached)} internal resource(s); "
                        "confirm VPC CIDR access."
                    ),
                )
            )
        else:
            checks.append(
                PreflightCheck(
                    name="sg_active_attachment",
                    status=PreflightStatus.PASS,
                    detail="Security group has no active ENI or instance attachments.",
                )
            )

    elif check_id == "CS-AWS-EBS-001":
        attachments = attrs.get("attachments", [])
        if resource.resource_type == "aws_ebs_volume" and attachments:
            checks.append(
                PreflightCheck(
                    name="ebs_attached_volume",
                    status=PreflightStatus.WARN,
                    detail=(
                        f"Volume is attached to instance(s) {attachments}; migrating to an "
                        "encrypted copy requires a maintenance window to swap attachments."
                    ),
                )
            )
        else:
            checks.append(
                PreflightCheck(
                    name="ebs_attached_volume",
                    status=PreflightStatus.PASS,
                    detail="Resource is not attached to a running instance.",
                )
            )

    return tuple(checks)
