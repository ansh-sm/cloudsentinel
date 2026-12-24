# ADR-0019: GCP Snapshot Provider Pack & Multi-Cloud Terraform (>= 1.5) Remediations

- **Status**: Accepted
- **Date**: 2026-12-24

## Context
CloudSentinel already modeled provider-agnostic domain types (`ProviderType.AZURE`, `ProviderType.GCP`) and shipped Azure ARM snapshot scanning (`v1.8.0`). Users operating multi-cloud estates also needed Google Cloud Platform (GCP) posture detection and first-class Terraform `>= 1.5` remediation fixes for both Azure (`azurerm_*`) and GCP (`google_*`) findings without pulling `google-cloud-*` or `azure-*` runtime dependencies into the core package.

## Options Considered
1. **Add `google-cloud-asset`, `google-cloud-storage`, and `azure-mgmt-*` to core dependencies** — adds heavy SDK trees, transitive CVEs, and live credential setup hurdles for offline CI/auditor snapshots.
2. **Report-only multi-cloud findings without remediation templates** — violates CloudSentinel's core promise (`SCAN -> MODEL RISK -> SCORE -> GENERATE FIX`).
3. **Zero-dependency GCP Asset Inventory snapshot collector + Checkov-clean Terraform `>= 1.5` remediation templates across AWS, Azure, and GCP** — keeps the package lean while supporting `sentinel scan --provider gcp --snapshot`, `sentinel fix`, `/v1/findings/{id}`, and MCP `get_fix` for multi-cloud estates.

## Decision
Adopt Option 3:
- **GCP Snapshot Pack (`src/cloudsentinel/providers/gcp/`, `src/cloudsentinel/checks/gcp/`)**: Normalizes `gcloud asset export` / Cloud Asset Inventory JSON snapshots (`storage.googleapis.com/Bucket`, `compute.googleapis.com/Firewall`, `sqladmin.googleapis.com/Instance`) and evaluates `CS-GCP-GCS-001`, `CS-GCP-GCS-002`, `CS-GCP-FIREWALL-001`, and `CS-GCP-SQL-001` mapped to `CIS_GCP_v2`, `NIST_800_53`, `SOC2`, `PCI_DSS_v4`, and `ISO_27001`.
- **Multi-Cloud Terraform `>= 1.5` Fixes**: Adds parameterized, HCL-sanitized, Checkov-clean templates (`az_storage_hardening.tf.j2`, `az_nsg_open_ports.tf.j2`, `az_keyvault_protection.tf.j2`, `gcp_gcs_hardening.tf.j2`, `gcp_firewall_open_ports.tf.j2`, `gcp_sql_hardening.tf.j2`) with `import {}` blocks, blast-radius notes, and rollback hints.

## Consequences
- AWS-specific output formats (`CLOUDFORMATION`, `AWSCLI`) intentionally reject non-AWS check IDs (`supports()` returns `False`) rather than emitting invalid cross-cloud templates, while `TERRAFORM` and `OPENTOFU` support AWS, Azure, and GCP uniformly.
