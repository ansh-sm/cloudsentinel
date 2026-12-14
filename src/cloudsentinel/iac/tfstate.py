"""Safe loader for Terraform state JSON files (v3 and v4 schemas)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cloudsentinel.core.sanitizers import redact_sensitive_text, sanitize_terminal_text
from cloudsentinel.iac.models import IacParseIssue

_MAX_STATE_BYTES = 10 * 1024 * 1024  # 10 MiB safety ceiling


def _extract_native_id(attrs: dict[str, Any]) -> str | None:
    for key in ("bucket", "name", "key_id", "id", "arn"):
        val = attrs.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _normalize_module_prefix(module_path: list[str] | str | None) -> str:
    if isinstance(module_path, str) and module_path.strip():
        cleaned = module_path.strip()
        return "" if cleaned == "root" else cleaned
    if isinstance(module_path, list):
        parts = [str(p).strip() for p in module_path if str(p).strip() and str(p).strip() != "root"]
        if parts:
            return ".".join(f"module.{part}" for part in parts)
    return ""


def load_terraform_state(
    state_path: Path,
    *,
    repo_root: Path | None = None,
) -> tuple[dict[str, str], list[IacParseIssue]]:
    """Load Terraform address -> live resource identifier bindings from terraform.tfstate."""
    issues: list[IacParseIssue] = []
    bindings: dict[str, str] = {}
    display_path = sanitize_terminal_text(str(state_path))

    try:
        resolved = state_path.resolve(strict=True)
    except OSError as exc:
        issues.append(
            IacParseIssue(
                file_path=display_path,
                reason="missing_or_unreadable_state",
                error=redact_sensitive_text(str(exc)),
            )
        )
        return bindings, issues

    if repo_root is not None:
        root_resolved = repo_root.resolve()
        if state_path.is_symlink() and not resolved.is_relative_to(root_resolved):
            issues.append(
                IacParseIssue(
                    file_path=display_path,
                    reason="symlink_escape_blocked",
                    error="Refused to read state symlink pointing outside repository root.",
                )
            )
            return bindings, issues

    try:
        size = resolved.stat().st_size
        if size > _MAX_STATE_BYTES:
            issues.append(
                IacParseIssue(
                    file_path=display_path,
                    reason="state_file_too_large",
                    error=f"State file exceeds {_MAX_STATE_BYTES} bytes ({size} bytes).",
                )
            )
            return bindings, issues
        raw_text = resolved.read_text(encoding="utf-8")
        payload = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        issues.append(
            IacParseIssue(
                file_path=display_path,
                reason="malformed_state_json",
                error=redact_sensitive_text(str(exc)),
            )
        )
        return bindings, issues

    if not isinstance(payload, dict):
        issues.append(
            IacParseIssue(
                file_path=display_path,
                reason="invalid_state_root",
                error="Terraform state root must be a JSON object.",
            )
        )
        return bindings, issues

    # Terraform v4 format: top-level `resources` list
    v4_resources = payload.get("resources")
    if isinstance(v4_resources, list):
        for res in v4_resources:
            if not isinstance(res, dict):
                continue
            rtype = str(res.get("type", "")).strip()
            rname = str(res.get("name", "")).strip()
            if not rtype or not rname:
                continue
            mod = _normalize_module_prefix(res.get("module"))
            addr = f"{mod}.{rtype}.{rname}" if mod else f"{rtype}.{rname}"
            instances = res.get("instances", [])
            if isinstance(instances, list) and instances:
                first = instances[0]
                if isinstance(first, dict) and isinstance(first.get("attributes"), dict):
                    native = _extract_native_id(first["attributes"])
                    if native:
                        bindings[addr] = native

    # Terraform v3 format fallback: `modules` list
    v3_modules = payload.get("modules")
    if isinstance(v3_modules, list) and not bindings:
        for mod_obj in v3_modules:
            if not isinstance(mod_obj, dict):
                continue
            prefix = _normalize_module_prefix(mod_obj.get("path"))
            mod_res = mod_obj.get("resources")
            if not isinstance(mod_res, dict):
                continue
            for key, entry in mod_res.items():
                if not isinstance(entry, dict):
                    continue
                primary = entry.get("primary")
                attrs = primary.get("attributes") if isinstance(primary, dict) else None
                if isinstance(attrs, dict):
                    native = _extract_native_id(attrs)
                    if native:
                        addr = f"{prefix}.{key}" if prefix else str(key)
                        bindings[addr] = native

    return bindings, issues
