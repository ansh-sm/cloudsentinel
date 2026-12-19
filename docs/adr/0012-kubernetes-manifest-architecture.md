# ADR-0012: Kubernetes Manifest & Read-Only Snapshot Architecture

- **Status**: Accepted
- **Date**: 2026-12-20

## Context
CloudSentinel's core domain contracts (`Resource`, `Finding`, `CheckMetadata`, `RiskEngine`, `ComplianceEngine`, reporters) are provider-agnostic (`ADR-0005`), with `ProviderType.KUBERNETES` already reserved. Adding Kubernetes as our second provider proves multi-provider portability without forcing users to install heavy cloud SDKs or connect live production clusters.

## Options Considered
1. **Require a live Kubernetes cluster via `kubernetes` Python client**: Heavy dependency tree, requires live cluster credentials/kind in CI, cannot map findings to exact manifest `file:line` for pre-merge fixing.
2. **Manifest & JSON snapshot collector (`KubernetesManifestCollector`) using PyYAML**: Zero new runtime dependencies, parses multi-document `.yaml`/`.yml`/`.json` manifests (including `kubectl get -o json` dumps) with exact `start_line`/`end_line` spans, enforces symlink-escape and 2 MiB file guards, and feeds directly into `RiskEngine` and YAML remediation synthesis.

## Decision
Implement Option 2 (`src/cloudsentinel/providers/kubernetes/collector.py`) with `6` initial Kubernetes security checks (`CS-K8S-001`..`CS-K8S-006`) and `CIS_K8S` compliance normalization. Malformed YAML, broken symlinks, and oversized files emit structured `EvaluationIssue` records instead of crashing or reporting false compliance.

## Consequences
- Zero external runtime dependencies added; 100% deterministic unit & CI testing without cluster emulation.
- Findings map directly to manifest `file_path` and `start_line`..`end_line` for YAML strategic-merge patching and unified diffs.
- Live cluster API polling can be added later behind the same `Resource` attributes without changing any check or scoring logic.
