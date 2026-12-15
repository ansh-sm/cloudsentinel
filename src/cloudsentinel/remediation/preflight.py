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

    elif check_id == "CS-AWS-S3-004":
        existing_policy = bool(attrs.get("policy_raw"))
        checks.append(
            PreflightCheck(
                name="s3_existing_bucket_policy",
                status=PreflightStatus.WARN if existing_policy else PreflightStatus.PASS,
                detail=(
                    "Bucket already has a policy; merge DenyInsecureTransport instead of replacing."
                    if existing_policy
                    else "No existing bucket policy detected."
                ),
            )
        )

    elif check_id in {"CS-AWS-IAM-002", "CS-AWS-IAM-003"}:
        checks.append(
            PreflightCheck(
                name="iam_root_out_of_band_action",
                status=PreflightStatus.WARN,
                detail=(
                    "Root credentials require manual console/API cleanup; SCP guardrail defaults "
                    "to count=0 until opted in."
                ),
            )
        )

    elif check_id == "CS-AWS-IAM-005":
        att_count = int(attrs.get("attachment_count", 0))
        checks.append(
            PreflightCheck(
                name="iam_policy_attachments",
                status=PreflightStatus.WARN if att_count > 0 else PreflightStatus.PASS,
                detail=(
                    f"Policy is attached to {att_count} principal(s); validate CloudTrail usage "
                    "before switching."
                    if att_count > 0
                    else "Policy has zero active attachments."
                ),
            )
        )

    elif check_id == "CS-AWS-EC2-002":
        running = str(attrs.get("state", "")).lower() == "running"
        checks.append(
            PreflightCheck(
                name="ec2_instance_running_imdsv1",
                status=PreflightStatus.WARN if running else PreflightStatus.PASS,
                detail=(
                    "Instance is running; confirm workloads use IMDSv2 SDKs before enforcing."
                    if running
                    else "Instance is not running."
                ),
            )
        )

    elif check_id == "CS-AWS-RDS-001":
        sg_count = len(attrs.get("vpc_security_group_ids", []) or [])
        checks.append(
            PreflightCheck(
                name="rds_public_connectivity_impact",
                status=PreflightStatus.WARN,
                detail=(
                    f"Removing PubliclyAccessible drops public DNS/IP across {sg_count} SG(s); "
                    "confirm remote clients use VPC/VPN/SSM."
                ),
            )
        )

    elif check_id == "CS-AWS-RDS-002":
        checks.append(
            PreflightCheck(
                name="rds_snapshot_migration_downtime",
                status=PreflightStatus.WARN,
                detail="RDS encryption requires snapshot copy + blue/green or cutover window.",
            )
        )

    elif check_id == "CS-AWS-LAMBDA-001":
        checks.append(
            PreflightCheck(
                name="lambda_public_url_auth",
                status=PreflightStatus.WARN,
                detail="Enforcing AWS_IAM rejects unauthenticated browsers/webhooks with HTTP 403.",
            )
        )

    elif check_id == "CS-AWS-VPC-001":
        assocs = len(attrs.get("subnet_associations", []) or [])
        checks.append(
            PreflightCheck(
                name="vpc_nacl_subnet_scope",
                status=PreflightStatus.WARN if assocs > 0 else PreflightStatus.PASS,
                detail=(
                    f"NACL applies statelessly to {assocs} subnet(s); verify ephemeral ports "
                    "1024-65535."
                    if assocs > 0
                    else "Network ACL has zero subnet associations."
                ),
            )
        )

    elif check_id == "CS-AWS-ECR-001":
        checks.append(
            PreflightCheck(
                name="ecr_immutable_ci_pipeline",
                status=PreflightStatus.WARN,
                detail="IMMUTABLE tags reject CI pipelines pushing floating tags like :latest.",
            )
        )

    elif check_id == "CS-AWS-ELB-001":
        internet = str(attrs.get("scheme") or "").lower() == "internet-facing"
        checks.append(
            PreflightCheck(
                name="elb_http_redirect_healthchecks",
                status=PreflightStatus.WARN if internet else PreflightStatus.PASS,
                detail=(
                    "Internet-facing ALB HTTP-to-HTTPS 301 redirect assumes ACM cert on port 443."
                    if internet
                    else "Internal ALB scheme."
                ),
            )
        )

    return tuple(checks)
