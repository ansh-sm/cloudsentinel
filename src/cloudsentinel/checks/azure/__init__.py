"""Built-in Azure security checks."""

from cloudsentinel.checks.azure.checks import (
    AzureKeyVaultProtectionCheck,
    AzureNsgOpenSensitivePortsCheck,
    AzureStorageHttpsTlsCheck,
    AzureStoragePublicBlobCheck,
    load_all_azure_checks,
)

__all__ = [
    "AzureKeyVaultProtectionCheck",
    "AzureNsgOpenSensitivePortsCheck",
    "AzureStorageHttpsTlsCheck",
    "AzureStoragePublicBlobCheck",
    "load_all_azure_checks",
]
