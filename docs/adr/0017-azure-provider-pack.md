# ADR-0017: Zero-Dependency Azure ARM Snapshot Provider Pack (`--provider azure`)

- **Status:** Accepted
- **Date:** 2026-12-23
- **Milestone:** M15 (`v1.8.0`)

## Context
CloudSentinel's core domain models (`Resource`, `Finding`, `CheckPlugin`, `RiskEngine`, `ComplianceEngine`, `AttackGraphBuilder`) are cloud-agnostic (`ADR-0005`), yet all runtime cloud collectors previously targeted only AWS and Kubernetes. Adding third-party `azure-mgmt-*` SDK packages would bloat runtime dependencies and increase transitive CVE exposure.

## Decision
1. **Zero-Dependency ARM / Resource Graph JSON Snapshot Collector (`src/cloudsentinel/providers/azure/`)**: Collects Azure Resource Manager and Resource Graph JSON exports (`az resource list` / `az graph query` / pre-normalized `azurerm_*` specs) cleanly into `ProviderType.AZURE` `Resource` objects with strict symlink/size guards and fail-loud `EvaluationIssue` reporting.
2. **Initial Azure Check Pack (`src/cloudsentinel/checks/azure/`)**: Ship 4 high-signal checks (`CS-AZ-STORAGE-001`, `CS-AZ-STORAGE-002`, `CS-AZ-NSG-001`, `CS-AZ-KEYVAULT-001`) mapped to `CIS_AZURE_v2`, `NIST_800_53`, `SOC2`, `PCI_DSS_v4`, and `ISO_27001`, preserving port `80`/`443` false-positive exclusion parity with AWS Security Groups.

## Consequences
- Proves multi-cloud portability across scoring, compliance, CLI, and HTML/SARIF/JSON reporting with zero extra runtime packages or CVE surface.
- Live `azure-identity` API polling can plug into `AzureSnapshotCollector` later behind an optional extra without altering core or check interfaces.
