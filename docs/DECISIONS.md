# Architecture Decision Records (ADRs)

Index of non-obvious or hard-to-reverse technical decisions in CloudSentinel.

| ADR | Decision | Status |
|---|---|---|
| [ADR-0001](adr/0001-read-only-scanner.md) | Strictly read-only scanner core (`Get*`/`List*`/`Describe*` only; `EvaluationIssue` on `AccessDenied`) | Accepted |
| [ADR-0002](adr/0002-plugin-check-architecture.md) | Structural `CheckPlugin` protocol supporting both Python and declarative YAML checks | Accepted |
| [ADR-0003](adr/0003-risk-scoring-model.md) | Confidence-weighted finding risk + bounded exponential posture score (`0–100`) | Accepted |
| [ADR-0004](adr/0004-remediation-safety-rails.md) | Dry-run code generation by default, Terraform `>= 1.5` (`import {}`), mandatory blast-radius & rollback notes | Accepted |
| [ADR-0005](adr/0005-provider-agnostic-core.md) | Provider-agnostic `core/` domain package with zero cloud SDK imports | Accepted |
| [ADR-0006](adr/0006-multi-account-assume-role.md) | Hub-and-spoke STS AssumeRole, per-account EvaluationIssue isolation, and hashed resumable checkpoints | Accepted |
| [ADR-0007](adr/0007-compliance-honesty-and-evidence.md) | Compliance denominator honesty (`NOT_EVALUATED` penalizes %, `NOT_APPLICABLE` excluded) and explicit `(partial)` labels | Accepted |
| [ADR-0008](adr/0008-attack-path-graph-modeling.md) | Bounded NetworkX reachability (`cutoff=6`/`4`), Condition/LastUsed confidence scaling, and zero-CDN SVG viewer | Accepted |
| [ADR-0009](adr/0009-iac-patching-and-verification-rails.md) | Dry-run-by-default IaC patching, fail-closed allow-list + approval audit rails, and targeted fail-loud verification | Accepted |
| [ADR-0010](adr/0010-dashboard-exporters-and-fargate-deployment.md) | Authenticated zero-CDN Web Dashboard, HTTPS-only dry-run notifiers, and Checkov-clean Fargate module | Accepted |
| [ADR-0011](adr/0011-expanded-services-and-cypher-graph.md) | Opt-in 15-service scope (`--all-services`), Checkov-clean M8 remediations, and injection-safe Neo4j Cypher export | Accepted |
| [ADR-0012](adr/0012-kubernetes-manifest-architecture.md) | Zero-dependency Kubernetes YAML/snapshot collector with line tracking and `CS-K8S-001..006` checks | Accepted |
| [ADR-0013](adr/0013-cross-layer-k8s-aws-attack-paths.md) | Cross-layer K8s (IRSA / EKS Pod Identity) -> AWS IAM -> Data Sink correlation & chokepoint leverage | Accepted |
| [ADR-0014](adr/0014-shift-left-tfplan-and-pr-gate.md) | Offline `terraform show -json` plan scanning, `(known after apply)` tracking, and PR regression gate | Accepted |
| [ADR-0015](adr/0015-sandbox-verified-remediation.md) | Isolated sandbox `sentinel fix --verify` (LocalStack/kind/kubeconform) proving closure and zero regressions | Accepted |
| [ADR-0016](adr/0016-readonly-mcp-server.md) | Strictly read-only JSON-RPC 2.0 MCP stdio server (`sentinel mcp serve`) with untrusted metadata sanitization | Accepted |
| [ADR-0017](adr/0017-azure-provider-pack.md) | Zero-dependency Azure ARM / Resource Graph snapshot collector & `CS-AZ-*` check pack (`--provider azure`) | Accepted |
| [ADR-0018](adr/0018-live-kubernetes-cluster-collector.md) | Zero-dependency strictly read-only (`GET`-only) live Kubernetes API collector (`--provider k8s-cluster`), blocking `exec` plugins & TLS bypasses | Accepted |
| [ADR-0019](adr/0019-gcp-provider-pack-and-multicloud-remediations.md) | Zero-dependency GCP Asset Inventory snapshot collector (`CS-GCP-*`, `CIS_GCP_v2`) and Checkov-clean Azure/GCP Terraform `>= 1.5` fixes | Accepted |
| [ADR-0020](adr/0020-v110-aws-perimeter-ssm-scp.md) | Metadata-only AWS Perimeter (`APIGW`, `WAFv2`, `Route53`), `ssm:DescribeParameters` (zero value reads), and fail-loud Organizations SCP modeling | Accepted |
