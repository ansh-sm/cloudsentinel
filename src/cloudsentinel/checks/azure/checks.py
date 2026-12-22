"""Azure Storage, Network Security Group, and Key Vault security checks."""

from __future__ import annotations

from cloudsentinel.checks.aws.ec2_sg_open_ports import DEFAULT_SENSITIVE_PORTS
from cloudsentinel.core.interfaces import EvaluationContext
from cloudsentinel.core.models import (
    CheckMetadata,
    Confidence,
    Evidence,
    Finding,
    ProviderType,
    Resource,
    Severity,
)

_INTERNET_PREFIXES = frozenset({"*", "internet", "0.0.0.0/0", "::/0", "any"})
_SAFE_TLS_VERSIONS = frozenset({"TLS1_2", "TLS1_3"})


def _expand_port_token(token: str) -> tuple[int, int] | None:
    cleaned = token.strip()
    if cleaned == "*":
        return -1, -1
    if "-" in cleaned:
        parts = cleaned.split("-", 1)
        if parts[0].isdigit() and parts[1].isdigit():
            return int(parts[0]), int(parts[1])
        return None
    if cleaned.isdigit():
        p = int(cleaned)
        return p, p
    return None


class AzureStoragePublicBlobCheck:
    """Detect Azure Storage Accounts allowing unauthenticated public blob access."""

    metadata = CheckMetadata(
        id="CS-AZ-STORAGE-001",
        title="Azure Storage Account Allows Public Blob Access",
        provider=ProviderType.AZURE,
        service="storage",
        category="exposure",
        default_severity=Severity.HIGH,
        rationale=(
            "Enabling allowBlobPublicAccess allows anonymous unauthenticated HTTP reads of blobs "
            "and containers across the Storage Account."
        ),
        references=(
            "https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent",
        ),
        compliance={
            "CIS_AZURE_v2": ("3.15",),
            "NIST_800_53": ("AC-3", "AC-6"),
            "SOC2": ("CC6.1",),
            "PCI_DSS_v4": ("1.3.1 (partial)",),
            "ISO_27001": ("A.8.20",),
        },
        mitre_attack=("T1530",),
        required_permissions=("Microsoft.Storage/storageAccounts/read",),
        false_positive_scenarios=(
            "Public static-website or CDN origin containers intentionally serving public blobs.",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if (
            resource.provider != ProviderType.AZURE
            or resource.resource_type != "azurerm_storage_account"
        ):
            return None
        if not bool(resource.attributes.get("allow_blob_public_access")):
            return None
        conf = (
            Confidence.LOW
            if str(resource.attributes.get("network_default_action", "")).lower() == "deny"
            else Confidence.HIGH
        )
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"Azure Storage Account '{resource.name}' permits public blob access",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=conf,
            evidence=(
                Evidence(
                    source_api="Microsoft.Storage/storageAccounts/read",
                    summary="allowBlobPublicAccess is enabled.",
                    raw_facts=dict(resource.attributes),
                ),
            ),
            false_positive_note=(
                "Confidence lowered: networkAcls defaultAction is Deny."
                if conf == Confidence.LOW
                else None
            ),
            metadata=self.metadata,
        )


class AzureStorageHttpsTlsCheck:
    """Detect Azure Storage Accounts permitting HTTP or weak TLS (< 1.2)."""

    metadata = CheckMetadata(
        id="CS-AZ-STORAGE-002",
        title="Azure Storage Account Allows Plaintext HTTP or Legacy TLS (< 1.2)",
        provider=ProviderType.AZURE,
        service="storage",
        category="encryption",
        default_severity=Severity.HIGH,
        rationale=(
            "Disabling supportsHttpsTrafficOnly or accepting TLS 1.0/1.1 exposes storage API "
            "requests and SAS tokens to downgrade and network interception attacks."
        ),
        references=(
            "https://learn.microsoft.com/en-us/azure/storage/common/transport-layer-security-configure-minimum-version",
        ),
        compliance={
            "CIS_AZURE_v2": ("3.1", "3.16"),
            "NIST_800_53": ("SC-8",),
            "PCI_DSS_v4": ("4.2.1",),
            "ISO_27001": ("A.8.24",),
        },
        mitre_attack=("T1040", "T1557"),
        required_permissions=("Microsoft.Storage/storageAccounts/read",),
        false_positive_scenarios=(
            "Legacy private-endpoint clients locked to TLS 1.1 during migration.",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if (
            resource.provider != ProviderType.AZURE
            or resource.resource_type != "azurerm_storage_account"
        ):
            return None
        https_only = bool(resource.attributes.get("enable_https_traffic_only", True))
        min_tls = str(resource.attributes.get("min_tls_version") or "TLS1_0").upper()
        if https_only and min_tls in _SAFE_TLS_VERSIONS:
            return None
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=(
                f"Azure Storage Account '{resource.name}' has weak transport security "
                f"(https_only={https_only}, min_tls={min_tls})"
            ),
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=Confidence.HIGH,
            evidence=(
                Evidence(
                    source_api="Microsoft.Storage/storageAccounts/read",
                    summary=f"enable_https_traffic_only={https_only}, min_tls_version={min_tls}",
                    raw_facts=dict(resource.attributes),
                ),
            ),
            metadata=self.metadata,
        )


class AzureNsgOpenSensitivePortsCheck:
    """Detect Azure NSG inbound rules allowing sensitive admin/DB/all ports from internet."""

    metadata = CheckMetadata(
        id="CS-AZ-NSG-001",
        title="Azure Network Security Group Open to Internet on Sensitive Ports",
        provider=ProviderType.AZURE,
        service="network",
        category="network",
        default_severity=Severity.HIGH,
        rationale=(
            "Inbound Allow rules from Internet/* on SSH (22), RDP (3389), databases, or all ports "
            "expose management and data planes directly to automated exploitation."
        ),
        references=(
            "https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview",
        ),
        compliance={
            "CIS_AZURE_v2": ("6.1", "6.2"),
            "NIST_800_53": ("SC-7", "AC-17"),
            "SOC2": ("CC6.6",),
            "PCI_DSS_v4": ("1.2.1",),
            "ISO_27001": ("A.8.20",),
        },
        mitre_attack=("T1190", "T1021"),
        required_permissions=("Microsoft.Network/networkSecurityGroups/read",),
        false_positive_scenarios=(
            "HTTP (80) and HTTPS (443) public ingress rules are intentionally excluded by default.",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if (
            resource.provider != ProviderType.AZURE
            or resource.resource_type != "azurerm_network_security_group"
        ):
            return None

        exposed: list[dict[str, object]] = []
        for rule in resource.attributes.get("security_rules", []):
            if not isinstance(rule, dict):
                continue
            if (
                str(rule.get("direction", "")).lower() != "inbound"
                or str(rule.get("access", "")).lower() != "allow"
            ):
                continue
            src = str(rule.get("source_address_prefix", "")).strip().lower()
            if src not in _INTERNET_PREFIXES:
                continue
            for token in rule.get("destination_port_ranges", []):
                rng = _expand_port_token(str(token))
                if rng is None:
                    continue
                lo, hi = rng
                if lo == -1 or any(lo <= sp <= hi for sp in DEFAULT_SENSITIVE_PORTS):
                    exposed.append(
                        {
                            "rule": rule.get("name"),
                            "source": src,
                            "port_range": str(token),
                        }
                    )
        if not exposed:
            return None
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=f"Azure NSG '{resource.name}' exposes sensitive ports to the public internet",
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=Confidence.HIGH,
            evidence=(
                Evidence(
                    source_api="Microsoft.Network/networkSecurityGroups/read",
                    summary=f"Found {len(exposed)} internet-exposed sensitive inbound rule(s).",
                    raw_facts={"exposed_rules": exposed},
                ),
            ),
            metadata=self.metadata,
        )


class AzureKeyVaultProtectionCheck:
    """Detect Azure Key Vault missing soft-delete or purge protection."""

    metadata = CheckMetadata(
        id="CS-AZ-KEYVAULT-001",
        title="Azure Key Vault Missing Soft-Delete or Purge Protection",
        provider=ProviderType.AZURE,
        service="keyvault",
        category="recovery",
        default_severity=Severity.MEDIUM,
        rationale=(
            "Without soft-delete and purge protection, compromised credentials or accidental ops "
            "can permanently destroy cryptographic keys, causing irreversible data loss."
        ),
        references=(
            "https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview",
        ),
        compliance={
            "CIS_AZURE_v2": ("8.4", "8.5"),
            "NIST_800_53": ("CP-9", "SC-12"),
            "PCI_DSS_v4": ("3.5.1 (partial)",),
            "ISO_27001": ("A.8.13",),
        },
        mitre_attack=("T1485",),
        required_permissions=("Microsoft.KeyVault/vaults/read",),
        false_positive_scenarios=(
            "Ephemeral automated test vaults intentionally destroyed immediately after CI runs.",
        ),
    )

    def evaluate(self, resource: Resource, context: EvaluationContext) -> Finding | None:
        del context
        if resource.provider != ProviderType.AZURE or resource.resource_type != "azurerm_key_vault":
            return None
        soft_del = bool(resource.attributes.get("soft_delete_enabled", True))
        purge_prot = bool(resource.attributes.get("purge_protection_enabled", False))
        if soft_del and purge_prot:
            return None
        return Finding(
            finding_id=Finding.compute_id(self.metadata.id, resource.uid),
            check_id=self.metadata.id,
            title=(
                f"Azure Key Vault '{resource.name}' lacks soft-delete/purge protection "
                f"(soft_delete={soft_del}, purge_protection={purge_prot})"
            ),
            resource=resource.to_ref(),
            severity=self.metadata.default_severity,
            confidence=Confidence.HIGH,
            evidence=(
                Evidence(
                    source_api="Microsoft.KeyVault/vaults/read",
                    summary=f"soft_delete={soft_del}, purge_protection={purge_prot}",
                    raw_facts=dict(resource.attributes),
                ),
            ),
            metadata=self.metadata,
        )


def load_all_azure_checks() -> tuple[object, ...]:
    """Return all built-in Azure security checks."""
    return (
        AzureStoragePublicBlobCheck(),
        AzureStorageHttpsTlsCheck(),
        AzureNsgOpenSensitivePortsCheck(),
        AzureKeyVaultProtectionCheck(),
    )
