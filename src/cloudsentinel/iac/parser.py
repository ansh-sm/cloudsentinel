"""Safe HCL2 Terraform repository parser preserving exact file:line ranges."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, cast

import hcl2

from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text
from cloudsentinel.iac.models import IacBlockLocation, IacIndexResult, IacParseIssue
from cloudsentinel.iac.tfstate import load_terraform_state

_MAX_HCL_BYTES = 2 * 1024 * 1024  # 2 MiB per .tf file
_IGNORED_DIRS = frozenset({".git", ".terraform", ".venv", "__pycache__", "node_modules"})
_VAR_REF_RE = re.compile(r"^(?:\$\{)?var\.([A-Za-z0-9_-]+)(?:\})?$")
_LOCAL_REF_RE = re.compile(r"^(?:\$\{)?local\.([A-Za-z0-9_-]+)(?:\})?$")
_COMPANION_REF_RE = re.compile(
    r"(aws_[a-z0-9_]+)\.([A-Za-z0-9_-]+)\.(?:id|bucket|arn|name|function_name|repository)",
)
_COMPANION_REF_KEYS = (
    "bucket",
    "security_group_id",
    "user",
    "role",
    "volume_id",
    "kms_key_id",
    "function_name",
    "repository",
    "arn",
    "queue_url",
    "load_balancer_arn",
)


def _parse_hcl2_with_meta(content: str) -> dict[str, Any]:
    """Parse HCL2 preserving exact top-level and nested block line spans across hcl2 v5-v8+."""
    serialization_options_cls = getattr(hcl2, "SerializationOptions", None)
    if serialization_options_cls is None:
        return cast(dict[str, Any], cast(Any, hcl2).loads(content, with_meta=True))

    hcl2_any = cast(Any, hcl2)
    tree = hcl2_any.parses(content)
    opts = serialization_options_cls(
        strip_string_quotes=True,
        explicit_blocks=False,
        with_comments=False,
    )
    ast = hcl2_any.serialize(tree, serialization_options=opts)
    if not isinstance(ast, dict):
        return {}

    resource_blocks = [
        ch
        for ch in getattr(getattr(tree, "body", None), "children", [])
        if getattr(ch, "labels", None) and ch.labels[0].serialize().strip('"') == "resource"
    ]
    serialized_resources = ast.get("resource", [])
    if isinstance(serialized_resources, list):
        for block_rule, res_entry in zip(resource_blocks, serialized_resources, strict=False):
            if not isinstance(res_entry, dict):
                continue
            meta = getattr(block_rule, "_meta", None)
            sub_spans: dict[str, list[tuple[int, int]]] = {}
            for sub in getattr(getattr(block_rule, "body", None), "children", []):
                if getattr(sub, "labels", None):
                    sub_name = str(sub.labels[0].serialize().strip('"'))
                    sub_meta = getattr(sub, "_meta", None)
                    if sub_meta is not None:
                        sub_spans.setdefault(sub_name, []).append(
                            (int(sub_meta.line), int(sub_meta.end_line))
                        )
            for instances in res_entry.values():
                if not isinstance(instances, dict):
                    continue
                for body in instances.values():
                    if not isinstance(body, dict):
                        continue
                    if meta is not None:
                        body["__start_line__"] = int(meta.line)
                        body["__end_line__"] = int(meta.end_line)
                    for sub_key, spans in sub_spans.items():
                        sub_list = body.get(sub_key)
                        if isinstance(sub_list, list):
                            for sub_dict, (s_line, e_line) in zip(sub_list, spans, strict=False):
                                if isinstance(sub_dict, dict):
                                    sub_dict["__start_line__"] = s_line
                                    sub_dict["__end_line__"] = e_line
    return cast(dict[str, Any], ast)


def _strip_meta(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: _strip_meta(v)
            for k, v in value.items()
            if k not in ("__start_line__", "__end_line__")
        }
    if isinstance(value, list):
        return [_strip_meta(item) for item in value]
    return value


def _resolve_static_refs(
    value: Any,
    variables: dict[str, Any],
    locals_map: dict[str, Any],
) -> Any:
    if isinstance(value, str):
        stripped = value.strip()
        m_var = _VAR_REF_RE.match(stripped)
        if m_var and m_var.group(1) in variables:
            return variables[m_var.group(1)]
        m_loc = _LOCAL_REF_RE.match(stripped)
        if m_loc and m_loc.group(1) in locals_map:
            return locals_map[m_loc.group(1)]
        return value
    if isinstance(value, dict):
        return {k: _resolve_static_refs(v, variables, locals_map) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_static_refs(item, variables, locals_map) for item in value]
    return value


def _infer_resolved_id(
    resource_type: str,
    attrs: dict[str, Any],
    state_bindings: dict[str, str],
    address: str,
) -> str | None:
    if address in state_bindings:
        return state_bindings[address]
    if resource_type in ("aws_s3_bucket", "aws_s3_bucket_public_access_block"):
        for key in ("bucket", "bucket_prefix"):
            val = attrs.get(key)
            if isinstance(val, str) and val.strip() and "${" not in val:
                return val.strip()
    elif resource_type in ("aws_security_group", "aws_iam_user", "aws_iam_role", "aws_cloudtrail"):
        for key in ("name", "user", "role", "bucket"):
            val = attrs.get(key)
            if isinstance(val, str) and val.strip() and "${" not in val:
                return val.strip()
    elif resource_type in ("aws_instance", "aws_ebs_volume", "aws_kms_key"):
        for key in ("id", "arn"):
            val = attrs.get(key)
            if isinstance(val, str) and val.strip() and "${" not in val:
                return val.strip()
    elif resource_type == "aws_db_instance":
        val = attrs.get("identifier")
        if isinstance(val, str) and val.strip() and "${" not in val:
            return val.strip()
    elif resource_type in ("aws_lambda_function", "aws_lambda_function_url"):
        val = attrs.get("function_name")
        if isinstance(val, str) and val.strip() and "${" not in val:
            return val.strip()
    elif resource_type in (
        "aws_ecr_repository",
        "aws_ecr_repository_policy",
        "aws_secretsmanager_secret",
        "aws_sns_topic",
        "aws_sqs_queue",
        "aws_lb",
        "aws_alb",
        "aws_dynamodb_table",
        "aws_cloudwatch_log_group",
        "aws_eks_cluster",
    ):
        for key in ("name", "repository", "arn"):
            val = attrs.get(key)
            if isinstance(val, str) and val.strip() and "${" not in val:
                return val.strip()
    elif resource_type == "aws_ecs_task_definition":
        for key in ("family", "arn"):
            val = attrs.get(key)
            if isinstance(val, str) and val.strip() and "${" not in val:
                return val.strip()
    return None


def _infer_target_address(attrs: dict[str, Any]) -> str | None:
    for key in _COMPANION_REF_KEYS:
        val = attrs.get(key)
        if isinstance(val, str):
            m = _COMPANION_REF_RE.search(val)
            if m:
                return f"{m.group(1)}.{m.group(2)}"
    return None


class TerraformRepoParser:
    """Walks a Terraform directory and builds a resource/file:line AST index."""

    def parse_repo(
        self,
        repo_dir: Path,
        *,
        state_path: Path | None = None,
    ) -> IacIndexResult:
        """Parse all `*.tf` files under `repo_dir` without following unsafe symlinks."""
        root_resolved = repo_dir.resolve()
        if not root_resolved.is_dir():
            issue = IacParseIssue(
                file_path=sanitize_terminal_text(str(repo_dir)),
                reason="missing_directory",
                error="IaC directory does not exist or is not a directory.",
            )
            return IacIndexResult(
                root_dir=sanitize_terminal_text(str(root_resolved)),
                files_scanned=0,
                parse_issues=(issue,),
            )

        issues: list[IacParseIssue] = []
        state_bindings: dict[str, str] = {}
        effective_state = state_path
        if effective_state is None:
            candidate = root_resolved / "terraform.tfstate"
            if candidate.exists():
                effective_state = candidate
        if effective_state is not None:
            bindings, state_issues = load_terraform_state(effective_state, repo_root=root_resolved)
            state_bindings.update(bindings)
            issues.extend(state_issues)

        tf_files: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS)
            for fname in sorted(filenames):
                if fname.endswith(".tf"):
                    tf_files.append(Path(dirpath) / fname)

        parsed_docs: list[tuple[str, dict[str, Any]]] = []
        variables: dict[str, Any] = {}
        locals_map: dict[str, Any] = {}

        for tf_file in tf_files:
            rel_str = tf_file.relative_to(root_resolved).as_posix()
            if tf_file.is_symlink():
                try:
                    target = tf_file.resolve(strict=True)
                    if not target.is_relative_to(root_resolved):
                        issues.append(
                            IacParseIssue(
                                file_path=rel_str,
                                reason="symlink_escape_blocked",
                                error="Refused to read .tf symlink pointing outside repo root.",
                            )
                        )
                        continue
                except OSError as exc:
                    issues.append(
                        IacParseIssue(
                            file_path=rel_str,
                            reason="broken_symlink",
                            error=redact_sensitive_text(str(exc)),
                        )
                    )
                    continue

            try:
                size = tf_file.stat().st_size
                if size > _MAX_HCL_BYTES:
                    issues.append(
                        IacParseIssue(
                            file_path=rel_str,
                            reason="file_too_large",
                            error=f"File exceeds {_MAX_HCL_BYTES} bytes ({size} bytes).",
                        )
                    )
                    continue
                content = tf_file.read_text(encoding="utf-8")
                ast = _parse_hcl2_with_meta(content)
            except Exception as exc:
                issues.append(
                    IacParseIssue(
                        file_path=rel_str,
                        reason="hcl_parse_error",
                        error=redact_sensitive_text(sanitize_terminal_text(str(exc))),
                    )
                )
                continue

            if not isinstance(ast, dict):
                continue

            for var_entry in ast.get("variable", []):
                if isinstance(var_entry, dict):
                    for vname, vbody in var_entry.items():
                        if isinstance(vbody, dict) and "default" in vbody:
                            variables[str(vname)] = _strip_meta(vbody["default"])
            for loc_entry in ast.get("locals", []):
                if isinstance(loc_entry, dict):
                    for lname, lval in loc_entry.items():
                        if lname not in ("__start_line__", "__end_line__"):
                            locals_map[str(lname)] = _strip_meta(lval)

            parsed_docs.append((rel_str, ast))

        blocks: list[IacBlockLocation] = []
        for rel_str, ast in parsed_docs:
            for res_entry in ast.get("resource", []):
                if not isinstance(res_entry, dict):
                    continue
                for rtype, instances in res_entry.items():
                    if not isinstance(instances, dict):
                        continue
                    for logical_name, raw_body in instances.items():
                        if not isinstance(raw_body, dict):
                            continue
                        start_line = int(raw_body.get("__start_line__", 1))
                        end_line = max(start_line, int(raw_body.get("__end_line__", start_line)))

                        nested_blocks: dict[str, list[dict[str, Any]]] = {}
                        for k, v in raw_body.items():
                            if isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
                                resolved_list: list[dict[str, Any]] = []
                                for sub in v:
                                    sub_clean = dict(sub)
                                    s_line = sub_clean.get("__start_line__", start_line)
                                    e_line = sub_clean.get("__end_line__", end_line)
                                    sub_resolved = _resolve_static_refs(
                                        _strip_meta(sub_clean), variables, locals_map
                                    )
                                    if isinstance(sub_resolved, dict):
                                        sub_resolved["__start_line__"] = int(s_line)
                                        sub_resolved["__end_line__"] = int(e_line)
                                        resolved_list.append(sub_resolved)
                                if resolved_list:
                                    nested_blocks[str(k)] = resolved_list

                        attrs = _resolve_static_refs(_strip_meta(raw_body), variables, locals_map)
                        if not isinstance(attrs, dict):
                            attrs = {}
                        address = f"{rtype}.{logical_name}"
                        resolved_id = _infer_resolved_id(str(rtype), attrs, state_bindings, address)
                        target_address = _infer_target_address(attrs)
                        blocks.append(
                            IacBlockLocation(
                                file_path=rel_str,
                                resource_type=str(rtype),
                                logical_name=str(logical_name),
                                address=address,
                                start_line=start_line,
                                end_line=end_line,
                                attributes=attrs,
                                nested_blocks=nested_blocks,
                                resolved_id=resolved_id,
                                target_address=target_address,
                            )
                        )

        return IacIndexResult(
            root_dir=sanitize_terminal_text(str(root_resolved)),
            files_scanned=len(tf_files),
            blocks=tuple(blocks),
            parse_issues=tuple(issues),
            state_bindings=state_bindings,
        )
