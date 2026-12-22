"""Read-only Azure ARM / Resource Graph JSON snapshot collector."""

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

_ARM_TYPE_MAP: dict[str, tuple[str, str]] = {
    "microsoft.storage/storageaccounts": ("storage", "azurerm_storage_account"),
    "microsoft.network/networksecuritygroups": ("network", "azurerm_network_security_group"),
    "microsoft.keyvault/vaults": ("keyvault", "azurerm_key_vault"),
}


def _as_list(val: Any) -> list[Any]:
    return val if isinstance(val, list) else []


def _extract_subscription(arm_id: str, fallback: str) -> str:
    parts = [p for p in arm_id.split("/") if p]
    if len(parts) >= 2 and parts[0].lower() == "subscriptions":
        return parts[1]
    return fallback


def _normalize_storage(props: dict[str, Any], raw: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    allow_blob = props.get("allowBlobPublicAccess")
    if allow_blob is None:
        allow_blob = raw.get("allow_blob_public_access", True)
    https_only = props.get("supportsHttpsTrafficOnly")
    if https_only is None:
        https_only = raw.get("enable_https_traffic_only", True)
    min_tls = props.get("minimumTlsVersion") or raw.get("min_tls_version") or "TLS1_0"
    net_acls = props.get("networkAcls", {}) or {}
    default_action = str(
        net_acls.get("defaultAction") or raw.get("network_default_action") or "Allow"
    )
    is_public = bool(allow_blob) or default_action.lower() == "allow"
    attrs = {
        "allow_blob_public_access": bool(allow_blob),
        "enable_https_traffic_only": bool(https_only),
        "min_tls_version": str(min_tls),
        "network_default_action": default_action,
    }
    return attrs, is_public


def _normalize_nsg(props: dict[str, Any], raw: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    rules_in = props.get("securityRules")
    if rules_in is None:
        rules_in = raw.get("security_rules", [])
    normalized_rules: list[dict[str, Any]] = []
    internet_sources = {"*", "internet", "0.0.0.0/0", "::/0", "any"}
    public_exposure = False
    for r in _as_list(rules_in):
        if not isinstance(r, dict):
            continue
        raw_rp = r.get("properties")
        rp: dict[str, Any] = raw_rp if isinstance(raw_rp, dict) else r
        direction = str(rp.get("direction") or "")
        access = str(rp.get("access") or "")
        src = str(rp.get("sourceAddressPrefix") or rp.get("source_address_prefix") or "")
        dst_ports: list[str] = []
        if rp.get("destinationPortRange"):
            dst_ports.append(str(rp["destinationPortRange"]))
        if rp.get("destination_port_range"):
            dst_ports.append(str(rp["destination_port_range"]))
        for p in _as_list(rp.get("destinationPortRanges") or rp.get("destination_port_ranges")):
            dst_ports.append(str(p))
        if (
            direction.lower() == "inbound"
            and access.lower() == "allow"
            and src.strip().lower() in internet_sources
        ):
            public_exposure = True
        normalized_rules.append(
            {
                "name": str(r.get("name") or rp.get("name") or "rule"),
                "direction": direction,
                "access": access,
                "protocol": str(rp.get("protocol") or "*"),
                "source_address_prefix": src,
                "destination_port_ranges": dst_ports,
                "priority": int(rp.get("priority", 1000))
                if isinstance(rp.get("priority"), int)
                else 1000,
            }
        )
    return {"security_rules": normalized_rules}, public_exposure


def _normalize_keyvault(props: dict[str, Any], raw: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    soft_del = props.get("enableSoftDelete")
    if soft_del is None:
        soft_del = raw.get("soft_delete_enabled", True)
    purge_prot = props.get("enablePurgeProtection")
    if purge_prot is None:
        purge_prot = raw.get("purge_protection_enabled", False)
    rbac = props.get("enableRbacAuthorization")
    if rbac is None:
        rbac = raw.get("enable_rbac_authorization", False)
    pub_net = str(props.get("publicNetworkAccess") or raw.get("public_network_access") or "Enabled")
    return {
        "soft_delete_enabled": bool(soft_del),
        "purge_protection_enabled": bool(purge_prot),
        "enable_rbac_authorization": bool(rbac),
        "public_network_access": pub_net,
    }, pub_net.lower() == "enabled"


class AzureSnapshotCollector:
    """Collects Azure ARM/Resource Graph JSON exports into canonical Resource models."""

    provider = ProviderType.AZURE
    service = "azure-snapshot"

    def __init__(self, snapshot_path: Path, *, subscription_id: str = "sub-0000") -> None:
        self._path = snapshot_path
        self._subscription_id = subscription_id

    def required_permissions(self) -> tuple[str, ...]:
        return (
            "Microsoft.Storage/storageAccounts/read",
            "Microsoft.Network/networkSecurityGroups/read",
            "Microsoft.KeyVault/vaults/read",
        )

    def _collect_json_files(self) -> tuple[list[Path], list[EvaluationIssue]]:
        issues: list[EvaluationIssue] = []
        target = self._path
        if not target.exists():
            issues.append(
                EvaluationIssue(
                    collector="azure.snapshot",
                    reason=EvaluationReason.NOT_SUPPORTED,
                    message=(
                        f"Azure snapshot path does not exist: {sanitize_terminal_text(str(target))}"
                    ),
                )
            )
            return [], issues

        resolved_root = target.resolve()
        if resolved_root.is_file():
            if target.is_symlink():
                issues.append(
                    EvaluationIssue(
                        collector="azure.snapshot",
                        reason=EvaluationReason.API_ERROR,
                        message="Refusing symlink Azure snapshot file.",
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
                            collector="azure.snapshot",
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
                        collector="azure.snapshot",
                        reason=EvaluationReason.API_ERROR,
                        message=(
                            f"Snapshot '{fpath.name}' exceeds {_MAX_SNAPSHOT_BYTES} byte limit."
                        ),
                    )
                )
                continue
            try:
                parsed = json.loads(fpath.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                issues.append(
                    EvaluationIssue(
                        collector="azure.snapshot",
                        reason=EvaluationReason.API_ERROR,
                        message=(
                            f"Failed to parse Azure snapshot '{fpath.name}': {type(exc).__name__}"
                        ),
                    )
                )
                continue

            entries = (
                parsed
                if isinstance(parsed, list)
                else parsed.get("value", parsed.get("data", parsed.get("resources", [])))
                if isinstance(parsed, dict)
                else []
            )
            if not isinstance(entries, list):
                continue

            for idx, item in enumerate(entries):
                if not isinstance(item, dict):
                    continue
                arm_type_raw = str(item.get("type") or item.get("resource_type") or "").strip()
                mapped = _ARM_TYPE_MAP.get(arm_type_raw.lower())
                if mapped is None:
                    # Also accept already-normalized Terraform azurerm_* type names
                    norm_low = arm_type_raw.lower()
                    if norm_low == "azurerm_storage_account":
                        mapped = ("storage", "azurerm_storage_account")
                    elif norm_low == "azurerm_network_security_group":
                        mapped = ("network", "azurerm_network_security_group")
                    elif norm_low == "azurerm_key_vault":
                        mapped = ("keyvault", "azurerm_key_vault")
                    else:
                        continue

                service, rtype = mapped
                name = str(item.get("name") or f"az-res-{idx}")
                arm_id = str(item.get("id") or name)
                sub_id = _extract_subscription(arm_id, self._subscription_id)
                location = str(item.get("location") or "eastus")
                raw_props = item.get("properties")
                props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
                raw_tags = item.get("tags")
                tags = (
                    {str(k): str(v) for k, v in raw_tags.items()}
                    if isinstance(raw_tags, dict)
                    else {}
                )

                if rtype == "azurerm_storage_account":
                    attrs, is_public = _normalize_storage(props, item)
                elif rtype == "azurerm_network_security_group":
                    attrs, is_public = _normalize_nsg(props, item)
                else:
                    attrs, is_public = _normalize_keyvault(props, item)

                uid = Resource.make_uid(
                    provider=ProviderType.AZURE,
                    account_id=sub_id,
                    region=location,
                    service=service,
                    native_id=arm_id,
                )
                resources.append(
                    Resource(
                        uid=uid,
                        provider=ProviderType.AZURE,
                        account_id=sub_id,
                        region=location,
                        service=service,
                        resource_type=rtype,
                        native_id=arm_id,
                        name=name,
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
