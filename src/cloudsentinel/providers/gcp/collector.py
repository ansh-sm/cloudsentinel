"""Read-only GCP Cloud Asset Inventory / Resource JSON snapshot collector."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from cloudsentinel.core.models import (
    CollectionResult,
    EvaluationIssue,
    EvaluationReason,
    ExposureContext,
    ExposureLevel,
    ProviderType,
    Resource,
)
from cloudsentinel.core.sanitizers import sanitize_terminal_text

_MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024  # 10 MiB cap per JSON snapshot

_ASSET_TYPE_MAP: dict[str, tuple[str, str]] = {
    "storage.googleapis.com/bucket": ("storage", "google_storage_bucket"),
    "compute.googleapis.com/firewall": ("compute", "google_compute_firewall"),
    "sqladmin.googleapis.com/instance": ("sql", "google_sql_database_instance"),
}

_PUBLIC_MEMBERS = frozenset({"allUsers", "allAuthenticatedUsers"})
_INTERNET_CIDRS = frozenset({"0.0.0.0/0", "::/0"})


def _as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _as_list(val: Any) -> list[Any]:
    return val if isinstance(val, list) else []


def _extract_project(name_or_id: str, fallback: str) -> str:
    parts = [p for p in name_or_id.split("/") if p]
    for idx, part in enumerate(parts):
        if part == "projects" and idx + 1 < len(parts):
            return parts[idx + 1]
    return fallback


def _normalize_gcs_bucket(data: dict[str, Any], raw: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    iam_cfg = _as_dict(data.get("iamConfiguration"))
    ubla = _as_dict(iam_cfg.get("uniformBucketLevelAccess")).get("enabled")
    if ubla is None:
        ubla = raw.get("uniform_bucket_level_access", False)

    pap = str(
        iam_cfg.get("publicAccessPrevention") or raw.get("public_access_prevention") or "inherited"
    )

    iam_policy = _as_dict(raw.get("iamPolicy") or data.get("iamPolicy"))
    raw_bindings = _as_list(iam_policy.get("bindings") or raw.get("iam_bindings"))
    public_members: list[str] = []
    bindings_norm: list[dict[str, Any]] = []
    for b in raw_bindings:
        if not isinstance(b, dict):
            continue
        role = str(b.get("role") or "")
        members = [str(m) for m in _as_list(b.get("members")) if m]
        bindings_norm.append({"role": role, "members": members})
        for m in members:
            if m in _PUBLIC_MEMBERS and m not in public_members:
                public_members.append(m)

    is_public = bool(public_members) and pap.lower() != "enforced"
    return (
        {
            "bucket_name": str(data.get("name") or raw.get("name") or "gcs-bucket"),
            "location": str(data.get("location") or raw.get("location") or "US"),
            "uniform_bucket_level_access": bool(ubla),
            "public_access_prevention": pap,
            "public_iam_members": public_members,
            "iam_bindings": bindings_norm,
        },
        is_public,
    )


def _normalize_firewall(data: dict[str, Any], raw: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    direction = str(data.get("direction") or raw.get("direction") or "INGRESS").upper()
    disabled = bool(data.get("disabled", raw.get("disabled", False)))
    src_ranges = [str(s) for s in _as_list(data.get("sourceRanges") or raw.get("source_ranges"))]
    allowed = [
        a for a in _as_list(data.get("allowed") or raw.get("allowed")) if isinstance(a, dict)
    ]
    open_internet = (
        not disabled
        and direction == "INGRESS"
        and any(s.strip() in _INTERNET_CIDRS for s in src_ranges)
        and len(allowed) > 0
    )
    return (
        {
            "firewall_name": str(data.get("name") or raw.get("name") or "gcp-fw"),
            "network": str(data.get("network") or raw.get("network") or "default"),
            "direction": direction,
            "disabled": disabled,
            "source_ranges": src_ranges,
            "allowed": allowed,
        },
        open_internet,
    )


def _normalize_sql_instance(
    data: dict[str, Any], raw: dict[str, Any]
) -> tuple[dict[str, Any], bool]:
    settings = _as_dict(data.get("settings") or raw.get("settings"))
    ip_cfg = _as_dict(settings.get("ipConfiguration"))
    ipv4_enabled = ip_cfg.get("ipv4Enabled")
    if ipv4_enabled is None:
        ipv4_enabled = raw.get("ipv4_enabled", False)

    require_ssl = ip_cfg.get("requireSsl")
    if require_ssl is None:
        require_ssl = raw.get("require_ssl", False)

    auth_nets = [
        str(_as_dict(entry).get("value") or "")
        for entry in _as_list(ip_cfg.get("authorizedNetworks"))
        if isinstance(entry, dict)
    ]
    open_auth_net = any(net.strip() in _INTERNET_CIDRS for net in auth_nets)
    is_public = bool(ipv4_enabled) and (open_auth_net or not bool(require_ssl))
    return (
        {
            "instance_name": str(data.get("name") or raw.get("name") or "sql-instance"),
            "database_version": str(
                data.get("databaseVersion") or raw.get("databaseVersion") or ""
            ),
            "region": str(data.get("region") or raw.get("region") or "us-central1"),
            "ipv4_enabled": bool(ipv4_enabled),
            "require_ssl": bool(require_ssl),
            "authorized_networks": auth_nets,
            "open_authorized_network": open_auth_net,
        },
        is_public,
    )


class GCPSnapshotCollector:
    """Collects GCP Cloud Asset Inventory JSON exports into canonical Resource models."""

    provider = ProviderType.GCP
    service = "gcp-snapshot"

    def __init__(self, snapshot_path: Path, *, project_id: str = "demo-project") -> None:
        self._path = snapshot_path
        self._project_id = project_id

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "storage.buckets.get",
            "storage.buckets.getIamPolicy",
            "compute.firewalls.list",
            "cloudsql.instances.list",
        )

    def _collect_json_files(self) -> tuple[list[Path], list[EvaluationIssue]]:
        issues: list[EvaluationIssue] = []
        target = self._path
        if not target.exists():
            issues.append(
                EvaluationIssue(
                    collector="gcp.snapshot",
                    reason=EvaluationReason.NOT_SUPPORTED,
                    message=(
                        f"GCP snapshot path does not exist: {sanitize_terminal_text(str(target))}"
                    ),
                )
            )
            return [], issues

        resolved_root = target.resolve()
        if resolved_root.is_file():
            if target.is_symlink():
                issues.append(
                    EvaluationIssue(
                        collector="gcp.snapshot",
                        reason=EvaluationReason.API_ERROR,
                        message="Refusing symlink GCP snapshot file.",
                    )
                )
                return [], issues
            return [resolved_root], issues

        files: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not (Path(dirpath) / d).is_symlink())
            for fname in sorted(filenames):
                if not fname.lower().endswith(".json"):
                    continue
                fpath = Path(dirpath) / fname
                if fpath.is_symlink() or not fpath.resolve().is_relative_to(resolved_root):
                    issues.append(
                        EvaluationIssue(
                            collector="gcp.snapshot",
                            reason=EvaluationReason.API_ERROR,
                            message=f"Refusing unsafe/symlink snapshot path: {fname}",
                        )
                    )
                    continue
                files.append(fpath)
        return files, issues

    def collect(self) -> CollectionResult:
        files, issues = self._collect_json_files()
        resources: list[Resource] = []

        for fpath in files:
            size = fpath.stat().st_size
            if size > _MAX_SNAPSHOT_BYTES:
                issues.append(
                    EvaluationIssue(
                        collector="gcp.snapshot",
                        reason=EvaluationReason.API_ERROR,
                        message=(
                            f"GCP snapshot '{fpath.name}' exceeds {_MAX_SNAPSHOT_BYTES} bytes."
                        ),
                    )
                )
                continue
            try:
                raw_text = fpath.read_text(encoding="utf-8")
                parsed = json.loads(raw_text)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                issues.append(
                    EvaluationIssue(
                        collector="gcp.snapshot",
                        reason=EvaluationReason.API_ERROR,
                        message=f"Failed parsing GCP snapshot '{fpath.name}': {exc}",
                    )
                )
                continue

            entries: list[Any]
            if isinstance(parsed, list):
                entries = parsed
            elif isinstance(parsed, dict):
                if isinstance(parsed.get("items"), list):
                    entries = parsed["items"]
                elif isinstance(parsed.get("resources"), list):
                    entries = parsed["resources"]
                else:
                    entries = [parsed]
            else:
                issues.append(
                    EvaluationIssue(
                        collector="gcp.snapshot",
                        reason=EvaluationReason.API_ERROR,
                        message=f"Unsupported JSON root in '{fpath.name}'.",
                    )
                )
                continue

            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                asset_type = str(entry.get("assetType") or entry.get("type") or "").strip().lower()
                mapped = _ASSET_TYPE_MAP.get(asset_type)
                if mapped is None:
                    continue
                service_name, tf_type = mapped
                resource_blk = _as_dict(entry.get("resource"))
                data = _as_dict(resource_blk.get("data")) or _as_dict(entry.get("data")) or entry
                full_name = str(
                    entry.get("name") or data.get("selfLink") or data.get("name") or "gcp-resource"
                )
                short_name = str(
                    data.get("name") or full_name.rstrip("/").split("/")[-1] or tf_type
                )
                project = _extract_project(full_name, self._project_id)
                region = str(
                    data.get("region") or data.get("location") or entry.get("location") or "global"
                ).lower()

                if tf_type == "google_storage_bucket":
                    attrs, is_public = _normalize_gcs_bucket(data, entry)
                elif tf_type == "google_compute_firewall":
                    attrs, is_public = _normalize_firewall(data, entry)
                else:
                    attrs, is_public = _normalize_sql_instance(data, entry)

                attrs["project"] = project
                attrs["asset_name"] = full_name
                raw_labels = data.get("labels") or entry.get("labels") or {}
                tags = (
                    {str(k): str(v) for k, v in raw_labels.items()}
                    if isinstance(raw_labels, dict)
                    else {}
                )

                uid = Resource.make_uid(
                    provider=ProviderType.GCP,
                    account_id=project,
                    region=region,
                    service=service_name,
                    native_id=short_name,
                )
                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.GCP,
                        account_id=project,
                        region=region,
                        service=service_name,
                        resource_type=tf_type,
                        native_id=short_name,
                        name=short_name,
                        tags=tags,
                        attributes=attrs,
                        context=ExposureContext(
                            exposure=(
                                ExposureLevel.PUBLIC_INTERNET
                                if is_public
                                else ExposureLevel.VPC_INTERNAL
                            ),
                            internet_reachable=is_public,
                        ),
                    )
                )

        return CollectionResult(resources=tuple(resources), evaluation_issues=tuple(issues))
