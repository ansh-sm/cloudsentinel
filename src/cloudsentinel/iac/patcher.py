"""IaC-aware HCL2 block patcher producing unified diffs with AST syntax verification."""

from __future__ import annotations

import difflib
import re
from pathlib import Path
from typing import Any, cast

import hcl2
from pydantic import BaseModel, ConfigDict

from cloudsentinel.core.exceptions import RemediationRenderError
from cloudsentinel.core.models import Finding, Resource, SourceLocation
from cloudsentinel.core.sanitizers import sanitize_hcl_string, sanitize_tf_identifier
from cloudsentinel.iac.mapper import RepoIaCIndex
from cloudsentinel.iac.models import IacBlockLocation, IacIndexResult

_SENSITIVE_PORTS = frozenset({22, 3389, 3306, 5432, 6379, 27017, 1433, 1521, 5900, 9200, 0, -1})


class IaCPatchResult(BaseModel):
    """Unified diff and validated replacement content for a single `.tf` file."""

    model_config = ConfigDict(frozen=True)

    finding_id: str
    check_id: str
    target_address: str
    source_location: SourceLocation
    original_code: str
    patched_code: str
    remediation_note: str


def _safe_read_repo_file(root_dir: Path, rel_path: str) -> str:
    root_resolved = root_dir.resolve()
    candidate = (root_resolved / rel_path).resolve(strict=True)
    if not candidate.is_relative_to(root_resolved):
        raise RemediationRenderError(
            f"Refused to read IaC target outside repository root: {rel_path}"
        )
    return candidate.read_text(encoding="utf-8")


def _upsert_attribute_in_block(
    lines: list[str], start: int, end: int, attr: str, expr: str
) -> list[str]:
    """Update top-level attribute inside lines[start-1:end] or insert before closing brace."""
    pattern = re.compile(rf"^(\s*){re.escape(attr)}\s*=\s*.*$")
    block_slice = lines[start - 1 : end]
    for offset, raw in enumerate(block_slice):
        m = pattern.match(raw)
        if m:
            indent = m.group(1) or "  "
            updated = list(lines)
            updated[start - 1 + offset] = f"{indent}{attr} = {expr}"
            return updated

    # Insert right before closing `}` line
    updated = list(lines)
    insert_idx = max(start, end - 1)
    updated.insert(insert_idx, f"  {attr} = {expr}")
    return updated


def _upsert_subblock_attr(
    lines: list[str],
    start: int,
    end: int,
    subblock_name: str,
    attr: str,
    expr: str,
    default_subblock_lines: list[str],
) -> list[str]:
    """Update an attribute inside a named nested block or insert the nested block cleanly."""
    sub_start_re = re.compile(rf"^\s*{re.escape(subblock_name)}\s*\{{")
    block_slice = lines[start - 1 : end]
    sub_idx: int | None = None
    for offset, raw in enumerate(block_slice):
        if sub_start_re.match(raw):
            sub_idx = start - 1 + offset
            break

    if sub_idx is None:
        updated = list(lines)
        insert_idx = max(start, end - 1)
        for line in reversed(default_subblock_lines):
            updated.insert(insert_idx, line)
        return updated

    depth = 0
    sub_end = sub_idx
    for idx in range(sub_idx, end):
        depth += lines[idx].count("{") - lines[idx].count("}")
        if depth <= 0:
            sub_end = idx + 1
            break
    return _upsert_attribute_in_block(lines, sub_idx + 1, sub_end, attr, expr)


def _patch_sg_block_lines(
    lines: list[str],
    start: int,
    end: int,
    replacement_cidr: str,
    replacement_ipv6: str,
) -> tuple[list[str], bool]:
    """Restrict 0.0.0.0/0 and ::/0 inside sensitive SG ingress blocks while keeping 80/443."""
    updated = list(lines)
    changed = False
    safe_v4 = sanitize_hcl_string(replacement_cidr)
    safe_v6 = sanitize_hcl_string(replacement_ipv6)

    # Identify ingress sub-blocks inside [start-1:end]
    idx = start - 1
    while idx < end:
        line = updated[idx]
        if re.match(r"^\s*ingress\s*\{", line):
            depth = 0
            sub_end = idx
            for j in range(idx, end):
                depth += updated[j].count("{") - updated[j].count("}")
                if depth <= 0:
                    sub_end = j
                    break
            sub_text = "\n".join(updated[idx : sub_end + 1])
            m_from = re.search(r"\bfrom_port\s*=\s*(-?\d+)", sub_text)
            m_to = re.search(r"\bto_port\s*=\s*(-?\d+)", sub_text)
            port_is_sensitive = True
            if m_from and m_to:
                fp, tp = int(m_from.group(1)), int(m_to.group(1))
                if (fp == tp and fp in (80, 443)) or not (
                    any(fp <= sp <= tp for sp in _SENSITIVE_PORTS if sp > 0)
                    or (fp <= 0 and tp >= 0)
                    or fp in _SENSITIVE_PORTS
                ):
                    port_is_sensitive = False

            if port_is_sensitive:
                for k in range(idx, sub_end + 1):
                    new_line = updated[k]
                    if '"0.0.0.0/0"' in new_line:
                        new_line = new_line.replace('"0.0.0.0/0"', f'"{safe_v4}"')
                    if '"::/0"' in new_line:
                        new_line = new_line.replace('"::/0"', f'"{safe_v6}"')
                    if new_line != updated[k]:
                        updated[k] = new_line
                        changed = True
            idx = sub_end + 1
            continue

        # Also support standalone aws_security_group_rule / aws_vpc_security_group_ingress_rule
        if '"0.0.0.0/0"' in line or '"::/0"' in line:
            new_line = line.replace('"0.0.0.0/0"', f'"{safe_v4}"').replace('"::/0"', f'"{safe_v6}"')
            if new_line != line:
                updated[idx] = new_line
                changed = True
        idx += 1

    return updated, changed


def _insert_companion_after_block(
    lines: list[str], end_line: int, snippet_lines: list[str]
) -> list[str]:
    updated = list(lines)
    insert_at = min(len(updated), end_line)
    block = ["", *snippet_lines]
    for offset, entry in enumerate(block):
        updated.insert(insert_at + offset, entry)
    return updated


class IaCPatchGenerator:
    """Patches existing `.tf` resource blocks at exact line spans and generates unified diffs."""

    def __init__(
        self,
        *,
        restricted_cidr: str = "10.0.0.0/8",
        restricted_ipv6_cidr: str = "fd00::/8",
    ) -> None:
        self._restricted_cidr = restricted_cidr
        self._restricted_ipv6_cidr = restricted_ipv6_cidr

    def patch_finding(
        self,
        index: IacIndexResult,
        finding: Finding,
        resource: Resource,
    ) -> IaCPatchResult | None:
        """Compute an AST-validated HCL edit and unified diff for `(finding, resource)`."""
        repo_index = RepoIaCIndex(index)
        code_loc = repo_index.locate_for_finding(finding, resource)
        if code_loc is None:
            return None

        target: IacBlockLocation = code_loc.location
        root_dir = Path(index.root_dir)
        original_text = _safe_read_repo_file(root_dir, target.file_path)
        orig_lines = original_text.splitlines()

        patched_lines: list[str] | None = None
        note = ""
        target_addr = target.address
        chk = finding.check_id

        if chk == "CS-AWS-S3-001":
            if target.resource_type == "aws_s3_bucket_public_access_block":
                patched_lines = list(orig_lines)
                for attr in (
                    "block_public_acls",
                    "block_public_policy",
                    "ignore_public_acls",
                    "restrict_public_buckets",
                ):
                    patched_lines = _upsert_attribute_in_block(
                        patched_lines,
                        target.start_line,
                        len(patched_lines)
                        if len(patched_lines) != len(orig_lines)
                        else target.end_line,
                        attr,
                        "true",
                    )
                note = f"Enabled all 4 Public Access Block flags in {target.address}"
            elif target.resource_type == "aws_s3_bucket":
                safe_lbl = sanitize_tf_identifier(f"{target.logical_name}_pab")
                snippet = [
                    f'resource "aws_s3_bucket_public_access_block" "{safe_lbl}" {{',
                    f"  bucket                  = aws_s3_bucket.{target.logical_name}.id",
                    "  block_public_acls       = true",
                    "  block_public_policy     = true",
                    "  ignore_public_acls      = true",
                    "  restrict_public_buckets = true",
                    "}",
                ]
                patched_lines = _insert_companion_after_block(orig_lines, target.end_line, snippet)
                target_addr = f"aws_s3_bucket_public_access_block.{safe_lbl}"
                note = f"Added companion PAB resource for {target.address} (no bucket recreation)"

        elif chk == "CS-AWS-S3-002":
            if target.resource_type == "aws_s3_bucket":
                safe_lbl = sanitize_tf_identifier(f"{target.logical_name}_sse")
                sse_hdr = (
                    f'resource "aws_s3_bucket_server_side_encryption_configuration" "{safe_lbl}" {{'
                )
                snippet = [
                    sse_hdr,
                    f"  bucket = aws_s3_bucket.{target.logical_name}.id",
                    "  rule {",
                    "    apply_server_side_encryption_by_default {",
                    '      sse_algorithm = "AES256"',
                    "    }",
                    "  }",
                    "}",
                ]
                patched_lines = _insert_companion_after_block(orig_lines, target.end_line, snippet)
                target_addr = f"aws_s3_bucket_server_side_encryption_configuration.{safe_lbl}"
                note = f"Added default SSE configuration referencing {target.address}"

        elif chk == "CS-AWS-S3-003":
            if target.resource_type == "aws_s3_bucket_versioning":
                patched_lines = _upsert_subblock_attr(
                    orig_lines,
                    target.start_line,
                    target.end_line,
                    "versioning_configuration",
                    "status",
                    '"Enabled"',
                    ["  versioning_configuration {", '    status = "Enabled"', "  }"],
                )
                note = f"Set versioning status = Enabled in {target.address}"
            elif target.resource_type == "aws_s3_bucket":
                safe_lbl = sanitize_tf_identifier(f"{target.logical_name}_versioning")
                snippet = [
                    f'resource "aws_s3_bucket_versioning" "{safe_lbl}" {{',
                    f"  bucket = aws_s3_bucket.{target.logical_name}.id",
                    "  versioning_configuration {",
                    '    status = "Enabled"',
                    "  }",
                    "}",
                ]
                patched_lines = _insert_companion_after_block(orig_lines, target.end_line, snippet)
                target_addr = f"aws_s3_bucket_versioning.{safe_lbl}"
                note = f"Added bucket versioning block referencing {target.address}"

        elif chk in {"CS-AWS-S3-004", "CS-AWS-S3-005"} and target.resource_type == "aws_s3_bucket":
            safe_lbl = sanitize_tf_identifier(f"{target.logical_name}_logging")
            snippet = [
                f'resource "aws_s3_bucket_logging" "{safe_lbl}" {{',
                f"  bucket        = aws_s3_bucket.{target.logical_name}.id",
                f"  target_bucket = aws_s3_bucket.{target.logical_name}.id",
                '  target_prefix = "access-logs/"',
                "}",
            ]
            patched_lines = _insert_companion_after_block(orig_lines, target.end_line, snippet)
            target_addr = f"aws_s3_bucket_logging.{safe_lbl}"
            note = f"Added S3 access logging resource referencing {target.address}"

        elif chk == "CS-AWS-EC2-001":
            updated_sg, changed = _patch_sg_block_lines(
                orig_lines,
                target.start_line,
                target.end_line,
                self._restricted_cidr,
                self._restricted_ipv6_cidr,
            )
            if changed:
                patched_lines = updated_sg
                note = (
                    f"Restricted wildcard CIDR ingress on sensitive ports in {target.address} "
                    f"to {self._restricted_cidr}"
                )

        elif chk == "CS-AWS-EC2-002" and target.resource_type == "aws_instance":
            patched_lines = _upsert_subblock_attr(
                orig_lines,
                target.start_line,
                target.end_line,
                "metadata_options",
                "http_tokens",
                '"required"',
                [
                    "  metadata_options {",
                    '    http_endpoint = "enabled"',
                    '    http_tokens   = "required"',
                    "  }",
                ],
            )
            note = f"Enforced IMDSv2 (http_tokens = required) in {target.address}"

        elif chk == "CS-AWS-EBS-001" and target.resource_type == "aws_ebs_volume":
            patched_lines = _upsert_attribute_in_block(
                orig_lines, target.start_line, target.end_line, "encrypted", "true"
            )
            note = f"Set encrypted = true in {target.address}"

        elif chk == "CS-AWS-KMS-001" and target.resource_type == "aws_kms_key":
            patched_lines = _upsert_attribute_in_block(
                orig_lines, target.start_line, target.end_line, "enable_key_rotation", "true"
            )
            note = f"Enabled automatic KMS key rotation in {target.address}"

        elif chk == "CS-AWS-CLOUDTRAIL-001" and target.resource_type == "aws_cloudtrail":
            step1 = _upsert_attribute_in_block(
                orig_lines, target.start_line, target.end_line, "is_multi_region_trail", "true"
            )
            end2 = target.end_line + (len(step1) - len(orig_lines))
            patched_lines = _upsert_attribute_in_block(
                step1, target.start_line, end2, "enable_log_file_validation", "true"
            )
            note = f"Enabled multi-region trail and log file validation in {target.address}"

        elif chk == "CS-AWS-RDS-001" and target.resource_type == "aws_db_instance":
            patched_lines = _upsert_attribute_in_block(
                orig_lines, target.start_line, target.end_line, "publicly_accessible", "false"
            )
            note = f"Set publicly_accessible = false in {target.address}"

        elif chk == "CS-AWS-RDS-002" and target.resource_type == "aws_db_instance":
            patched_lines = _upsert_attribute_in_block(
                orig_lines, target.start_line, target.end_line, "storage_encrypted", "true"
            )
            note = f"Set storage_encrypted = true in {target.address} (cutover required on live DB)"

        elif chk == "CS-AWS-RDS-003" and target.resource_type == "aws_db_instance":
            patched_lines = _upsert_attribute_in_block(
                orig_lines, target.start_line, target.end_line, "backup_retention_period", "7"
            )
            note = f"Set backup_retention_period = 7 in {target.address}"

        elif chk == "CS-AWS-RDS-004" and target.resource_type == "aws_db_instance":
            patched_lines = _upsert_attribute_in_block(
                orig_lines, target.start_line, target.end_line, "deletion_protection", "true"
            )
            note = f"Set deletion_protection = true in {target.address}"

        elif chk == "CS-AWS-LAMBDA-001" and target.resource_type == "aws_lambda_function_url":
            patched_lines = _upsert_attribute_in_block(
                orig_lines, target.start_line, target.end_line, "authorization_type", '"AWS_IAM"'
            )
            note = f"Changed authorization_type to AWS_IAM in {target.address}"

        elif chk == "CS-AWS-ECR-001" and target.resource_type == "aws_ecr_repository":
            step1 = _upsert_attribute_in_block(
                orig_lines,
                target.start_line,
                target.end_line,
                "image_tag_mutability",
                '"IMMUTABLE"',
            )
            end2 = target.end_line + (len(step1) - len(orig_lines))
            patched_lines = _upsert_subblock_attr(
                step1,
                target.start_line,
                end2,
                "image_scanning_configuration",
                "scan_on_push",
                "true",
                ["  image_scanning_configuration {", "    scan_on_push = true", "  }"],
            )
            note = f"Set IMMUTABLE tags and scan_on_push = true in {target.address}"

        elif chk == "CS-AWS-GUARDDUTY-001" and target.resource_type == "aws_guardduty_detector":
            patched_lines = _upsert_attribute_in_block(
                orig_lines, target.start_line, target.end_line, "enable", "true"
            )
            note = f"Enabled GuardDuty detector in {target.address}"

        elif chk == "CS-AWS-DYNAMODB-001" and target.resource_type == "aws_dynamodb_table":
            patched_lines = _upsert_subblock_attr(
                orig_lines,
                target.start_line,
                target.end_line,
                "point_in_time_recovery",
                "enabled",
                "true",
                ["  point_in_time_recovery {", "    enabled = true", "  }"],
            )
            note = f"Enabled Point-in-Time Recovery in {target.address}"

        elif chk == "CS-AWS-DYNAMODB-002" and target.resource_type == "aws_dynamodb_table":
            patched_lines = _upsert_subblock_attr(
                orig_lines,
                target.start_line,
                target.end_line,
                "server_side_encryption",
                "enabled",
                "true",
                ["  server_side_encryption {", "    enabled = true", "  }"],
            )
            note = f"Enabled KMS server-side encryption in {target.address}"

        elif chk == "CS-AWS-LOGS-001" and target.resource_type == "aws_cloudwatch_log_group":
            patched_lines = _upsert_attribute_in_block(
                orig_lines, target.start_line, target.end_line, "retention_in_days", "365"
            )
            note = f"Set 365-day log retention in {target.address}"

        elif (
            chk == "CS-AWS-CLOUDFRONT-002" and target.resource_type == "aws_cloudfront_distribution"
        ):
            patched_lines = _upsert_subblock_attr(
                orig_lines,
                target.start_line,
                target.end_line,
                "viewer_certificate",
                "minimum_protocol_version",
                '"TLSv1.2_2021"',
                [
                    "  viewer_certificate {",
                    '    minimum_protocol_version = "TLSv1.2_2021"',
                    "  }",
                ],
            )
            note = f"Set TLSv1.2_2021 minimum protocol version in {target.address}"

        elif chk == "CS-AWS-EKS-001" and target.resource_type == "aws_eks_cluster":
            patched_lines = _upsert_subblock_attr(
                orig_lines,
                target.start_line,
                target.end_line,
                "vpc_config",
                "endpoint_public_access",
                "false",
                [
                    "  vpc_config {",
                    "    endpoint_private_access = true",
                    "    endpoint_public_access  = false",
                    "  }",
                ],
            )
            note = f"Disabled public EKS API endpoint in {target.address}"

        elif chk == "CS-AWS-EKS-002" and target.resource_type == "aws_eks_cluster":
            patched_lines = _upsert_attribute_in_block(
                orig_lines,
                target.start_line,
                target.end_line,
                "enabled_cluster_log_types",
                '["api", "audit", "authenticator", "controllerManager", "scheduler"]',
            )
            note = f"Enabled full EKS control-plane logging in {target.address}"

        if patched_lines is None or patched_lines == orig_lines:
            return None

        patched_text = "\n".join(patched_lines) + ("\n" if original_text.endswith("\n") else "")
        try:
            cast(Any, hcl2).loads(patched_text)
        except Exception as exc:
            raise RemediationRenderError(
                f"Patched HCL failed syntax check for {target.file_path} "
                f"({finding.finding_id}): {exc}"
            ) from exc

        diff_lines = list(
            difflib.unified_diff(
                orig_lines,
                patched_lines,
                fromfile=f"a/{target.file_path}",
                tofile=f"b/{target.file_path}",
                lineterm="",
            )
        )
        unified = "\n".join(diff_lines) + ("\n" if diff_lines else "")

        return IaCPatchResult(
            finding_id=finding.finding_id,
            check_id=finding.check_id,
            target_address=target_addr,
            source_location=SourceLocation(
                file_path=target.file_path,
                start_line=target.start_line,
                end_line=target.end_line,
                unified_diff=unified,
            ),
            original_code=original_text,
            patched_code=patched_text,
            remediation_note=note,
        )
