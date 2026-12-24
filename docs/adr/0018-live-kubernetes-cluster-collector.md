# ADR-0018: Strictly Read-Only Live Kubernetes Cluster Collector (`kubeconfig`)

- **Status**: Accepted
- **Date**: 2026-12-24

## Context
CloudSentinel v1.2–v1.8 evaluated Kubernetes workloads, RBAC, and network posture offline via `KubernetesManifestCollector` (YAML/JSON/Helm/Kustomize). Users auditing live clusters needed `sentinel scan --provider k8s-cluster --kubeconfig <path>` without pulling heavy runtime client SDKs or opening any command-execution or write-mutation surfaces.

## Options Considered
1. **Invoke `kubectl get -o json` subprocesses** — requires an external `kubectl` binary and shares the process environment/plugins with arbitrary kubeconfig `exec` commands.
2. **Pull official `kubernetes` Python client SDK** — heavy dependency tree with transitive pins and broader write APIs.
3. **Zero-dependency stdlib HTTPS `GET`-only collector (`KubernetesClusterCollector`)** — parses YAML kubeconfig via `yaml.safe_load`, issues paginated HTTPS `GET` calls using `ssl.create_default_context`, reuses `normalize_k8s_objects()`, and fails closed on insecure configs.

## Decision
Implement Option 3 in `src/cloudsentinel/providers/kubernetes/cluster_collector.py`:
- **HTTP `GET` Only & No `exec` Plugins**: Refuses `user.exec` credential plugins (`NOT_SUPPORTED` `EvaluationIssue`) so scanning an untrusted kubeconfig never spawns arbitrary local binaries.
- **Strict TLS Verification**: Requires `https://` API endpoints (loopback `http://` disabled unless explicitly opted in for test harnesses) and refuses `insecure-skip-tls-verify: true` rather than downgrading certificate validation.
- **Canonical Reuse**: Feeds API-fetched objects into shared `normalize_k8s_objects()` so all `CS-K8S-001..007` checks, confidence weighting, and graph rules behave identically to manifest scans.
- **Fail-Loud RBAC/Connectivity**: HTTP `401`/`403` yields `EvaluationReason.ACCESS_DENIED`, `429` yields `THROTTLED`, and `404` yields `NOT_SUPPORTED` (`EvaluationIssue` surfaced beside the score).

## Consequences
- Environments authenticating solely via `aws eks get-token` or OIDC `user.exec` plugins must mint a short-lived read-only Bearer token (`kubectl create token ...`) or static client cert for `k8s-cluster` scans, prioritizing deterministic supply-chain safety over silent arbitrary binary execution.
