# CloudSentinel Progress

## Done
- **Phase 0 (Plan & Core Foundation)** & **M1 (`v0.1.0`) — Shipped**:
  - `#1`: GitHub Actions CI (`Lint, Typecheck, and Unit Tests` + `Terraform Validate >= 1.5`) merged and enforced on `main`.
  - `#2`: Intentionally insecure + paired compliant `/lab` stack (`lab/`) applied & verified on live LocalStack `3.8.1`.
  - `#3`: `AWSSessionManager`, standalone S3 bucket policy analyzer (independent of `GetBucketPolicyStatus`), and read-only `S3Collector`, `IAMCollector`, `EC2Collector`, `EBSCollector` verified against `moto` and live `/lab`.
  - `#4`: Check registry + 4 core checks (`CS-AWS-S3-001`, `CS-AWS-IAM-001`, `CS-AWS-EC2-001`, `CS-AWS-EBS-001`) verified against `moto` and live `/lab` (vulnerable flagged, compliant quiet).
  - `#5`: Confidence-weighted `v1` risk scoring engine, greedy top-3 fix ranking, and Hypothesis property-based invariant tests.
  - `#6`: Jinja2 Terraform (`>= 1.5` `import {}`) fix templates, preflight safety checks, blast-radius/rollback notes, and HCL injection/validation tests.
  - `#7`: `sentinel` CLI (`scan`, `score`, `fix`, `version`), redacted JSON/Rich reporters, before/after `/lab` demo (`25.57 -> 100.00`), and M1 red-team suite (`49` unit/property/snapshot tests, `93%` coverage).
- **M2 (`v0.2.0`) — Shipped**:
  - `#17`: Checkov + live LocalStack `3.8.1` `/lab` CI job enforced on `main`.
  - `#18`: SQLite scan history, cross-scan diff (`NEW`/`FIXED`/`REGRESSED`), MTTR per severity, and YAML baseline suppressions.
  - `#19`: Self-contained zero-CDN HTML (XSS-safe), SARIF 2.1.0, and Markdown reports (`sentinel report`).
  - `#20`: Declarative YAML rule engine + 11 expanded AWS checks (`CS-AWS-S3-002..004`, `IAM-002..005`, `EC2-002..003`, `KMS-001`, `CLOUDTRAIL-001`), `KMSCollector`, `CloudTrailCollector`, and `--rules-dir`.
  - `#21`: Versioned FastAPI `/v1` service (`sentinel serve`) with constant-time API-key auth, pagination, and background scan tasks.
  - `#22`: Terraform `>= 1.5` remediation templates for all 11 M2 checks (Checkov `172/172` passing, `0` skips), M2 red-team suite, and `v0.2.0` release.
- **M3 (`v0.3.0`) — Shipped**:
  - `#29`: Multi-account AWS Organizations (`ListAccounts`), `STS AssumeRole` (`ExternalId` + per-account `EvaluationIssue` isolation), SHA-256 resumable checkpoints (`--checkpoint`), ADR-0006, and updated `docs/iam-policy.json`.
  - `#30`: Normalized compliance mappings across all 15 built-in checks (`CIS_AWS_v3`, `AWS_FSBP`, `NIST_800_53`, `SOC2`, `PCI_DSS_v4`, `ISO_27001`), `ComplianceEngine` (`PASS`/`FAIL`/`SUPPRESSED`/`NOT_EVALUATED`/`NOT_APPLICABLE`), `sentinel score` framework table, and `GET /v1/compliance`.
  - `#31`: Auditor-ready `ComplianceEvidenceReporter` (`evidence-json`, `evidence-md`, zero-CDN `evidence-html` + SHA-256 ledger), `sentinel compliance`, ADR-0007, M3 red-team suite, and `v0.3.0` release.
- **M4 (`v0.4.0`) — Shipped**:
  - `#35`: NetworkX attack-path graph builder + multi-hop toxic combination detector + IAM role/profile collection.
  - `#36`: IAM privilege-escalation patterns (`iam:PassRole`, policy attach, version rewrite), `CAN_PASS_ROLE`/`CAN_ASSUME_ROLE` graph edges, dormant high-privilege checks (`CS-AWS-IAM-006`/`007`, 17 total), and Terraform boundary fixes.
  - `#37`: Mermaid / JSON / zero-CDN interactive HTML attack-path viewer (`AttackGraphReporter`), `GET /v1/attack-paths`, `sentinel attack-paths`, ADR-0008, M4 red-team suite, and `v0.4.0` release.
- **M5 (`v0.5.0`) — Shipped**:
  - `#41`: Safe HCL2 Terraform repo scanner, `.tfstate` v3/v4 bindings, `file:line` AST mapper (`HclResourceMapper`), and `ALIGNED`/`CODE_DRIFT`/`UNMANAGED_LIVE`/`ORPHANED_CODE` drift detector.
  - `#42`: `IaCPatchGenerator` unified diffs, `TerraformRemediationGenerator` `iac_index` integration, injection-safe GitHub/GitLab PR/MR drafts, and `sentinel fix --iac-dir` / `sentinel drift`.
  - `#43`: Targeted post-fix verification loop (`sentinel verify`), fail-closed `SafePatchExecutor` allow-list + approval JSONL audit rails, `ADR-0009`, M5 red-team suite, and `v0.5.0` release.
- **M6 (`v0.6.0`) — Shipped**:
  - `#47`: OCSF v1.3.0 & AWS Security Hub ASFF exporters, zero-CDN Web Dashboard (`GET /`, `DashboardReporter`), and underscore-adjacent account ID redaction fix.
  - `#48`: HTTPS-validated Slack, Teams, HMAC-SHA256 Webhook, Jira Cloud, and GitHub Issues integrations (`sentinel notify`), plus authenticated Prometheus `/metrics`.
  - `#49`: Checkov-clean (`101/101`, `0` skips) Terraform `>= 1.5` Fargate + EventBridge scheduled scanner module (`deploy/terraform/aws-scanner`), CI validation, `ADR-0010`, M6 red-team tests, and `v0.6.0` release.
- **M7 (`v1.0.0`) — Shipped**:
  - `#53`: External CheckPlugin SDK (`cloudsentinel.sdk`), `importlib.metadata.entry_points` loader, `examples/plugin-template/`, and `sentinel plugins --action list|scaffold`.
  - `#54`: Architecture, STRIDE `THREAT_MODEL.md`, auto-generated `CHECKS.md`, `mkdocs.yml`, `CODE_OF_CONDUCT.md`, and updated `README.md`.
  - `#55`: Multi-stage non-root `Dockerfile`, Dependabot, `pip-audit` + CycloneDX SBOM & provenance workflows, performance benchmark budget suite, and `v1.0.0` GA release.
- **M8 (`v1.1.0`) & Post-1.1 Maintenance — Shipped**:
  - `#70`: Strictly read-only collectors for RDS, Lambda (+ Function URLs), Secrets Manager, SNS/SQS resource policies, ELBv2, ECR, AWS Config, GuardDuty, S3 `GetBucketLogging`, and EC2 `DescribeNetworkAcls` (`CORE_AWS_SERVICES` default + `ALL_AWS_SERVICES` / `--all-services`), synced with `docs/iam-policy.json` and Checkov-clean (`101/101`) Fargate IAM policy.
  - `#71`: 18 new built-in AWS checks (`35` total: `15` Python + `20` YAML) with Checkov-clean (`336/336`, `0` skipped) Terraform `>= 1.5` remediations, preflight rules, and HCL2 AST patchers.
  - `#72`: Multi-service `AttackGraphBuilder` correlation (`Lambda -> Role -> Secret`, `ALB -> SG -> RDS`, `Public RDS`), injection-safe Neo4j Cypher export (`sentinel attack-paths --format cypher`), CodeQL & OpenSSF Scorecard CI workflows, `.github/ISSUE_TEMPLATE/`, `docs/CHECKS.md` refresh (`35` checks), `ADR-0011`, and `v1.1.0` release.
  - `#76`–`#81`: OpenSSF Scorecard (`v2.6.0` SHA pin), Dependabot merges (`#61`–`#65`, `#67`–`#69`, all Actions SHA-pinned), v1.1.0 red-team hardening (`#79`), Checkov/Prowler `/lab` benchmarks & launch assets (`#80`), digest-pinned hash-locked `Dockerfile` + `CodeQL v4.39.7` (`#81`), and `python-hcl2 8.3.0` AST migration (`#78`).

- **M9 (Kubernetes Provider Pack — `v1.2.0`) & Post-1.2 (`#89`–`#91`) — Shipped**:
  - `#85`: `KubernetesManifestCollector` (`src/cloudsentinel/providers/kubernetes/`), `CS-K8S-001`..`CS-K8S-006` checks (`src/cloudsentinel/checks/kubernetes/`), `CIS_K8S` compliance normalization, and `ADR-0012`.
  - `#86`: `KubernetesRemediationGenerator` (`KUBERNETES_YAML`), `run_kubernetes_scan()`, `sentinel scan|fix --provider kubernetes --manifests`, and `lab/k8s/{vulnerable,compliant}.yaml`.
  - `#87`: `build_kubernetes_attack_graph()`, `docs/CHECKS.md` (`41` built-in checks), `HtmlReporter` namespace/region redaction, and Kubernetes red-team suite.
  - `#89`: `CS-K8S-007` (`automountServiceAccountToken`), YAML remediation, and `42`-check `docs/CHECKS.md` refresh.
  - `#90`: `POST /v1/scan` & `GET /v1/findings/{finding_id}` Kubernetes support with `os.path.realpath` + prefix barrier (`CodeQL`-clean).
  - `#91`: `README.md` `42`-check update and `/lab/k8s` before/after walkthrough.

- **M10 (`v1.3.0`) — Shipped**:
  - **Housekeeping (A1–A4)**: Reviewed external PR `#101`, added `.github/CODEOWNERS` + DCO `CONTRIBUTING.md` + private `SECURITY.md`, defaulted `ScanScope` to complete 15-service AWS scans with coverage % shown next to every score, and hardened Helm/Kustomize rendering with SHA256-verified Linux CI real-binary tests.
  - **B.1 Cross-Layer Attack Paths (`v1.3.0`)**: Added Kubernetes `ServiceAccount` IRSA/Pod Identity correlation (`cross_layer.py`, `ADR-0013`), chokepoint "fix one hop, kill N paths" leverage in JSON/HTML (`AttackGraphReporter`), `run_cross_layer_scan()`, `sentinel scan --provider cross-layer --manifests`, `lab/cross-layer/`, and `scripts/demo_cross_layer.py`.
  - `#97`: Offline Helm (`helm template`) & Kustomize (`kustomize build` / `kubectl kustomize`) local rendering in `KubernetesManifestCollector` (zero network calls, fail-loud `EvaluationIssue`).
  - Open `good first issue` tickets for community contributors: `#96` (MkDocs K8s guide), `#98` (`CS-K8S-008` `readOnlyRootFilesystem`), `#99` (`CS-K8S-009` drop `ALL` capabilities).

- **M11 (`v1.4.0` Shift-Left) — Shipped**:
  - **B.2 PR 1**: `TerraformPlanCollector` (`src/cloudsentinel/providers/tfplan/`) and `run_tfplan_scan()` supporting `terraform show -json` plans, `(known after apply)` coverage tracking, K8s manifest cross-layer correlation, and `ADR-0014`.
  - **B.2 PR 2**: `sentinel scan --provider tfplan`, `sentinel pr-gate`, `reporting/pr_gate.py` (sticky Markdown PR comments with score delta & fixes, SARIF 2.1.0, configurable risk budgets), and reusable SHA-pinned GitHub Action `.github/actions/cloudsentinel-pr-scan/action.yml`.

- **M12 (`v1.5.0` Verified Remediation) — Shipped**:
  - **B.3**: `sentinel fix --verify` (`remediation/sandbox.py`, `ADR-0015`), fail-closed sandbox guards (LocalStack/Moto + `kubeconform`/`kind` `--dry-run=server`), ephemeral tempdir patching, and targeted affected-resource re-scan proving finding closure and zero regressions.
- **M13 (`v1.6.0` Measured Accuracy & 10k+ Scale) — Shipped**:
  - **B.4**: Published Goat corpus precision/recall & clean-room benchmark results (`docs/ACCURACY.md`), AST mutation suite (`scripts/mutation_test.py`, `82.9%`), `O(F log F)` scoring + `O(V + E)` attack-graph optimizations, and `10,000`-resource scale benchmark (`0.984s`, `10,161.6 resources/s`).
- **M14 (`v1.7.0` Read-Only MCP Server & Publishing Prep) — Shipped**:
  - **B.5**: Read-only MCP stdio server (`sentinel mcp serve`, `src/cloudsentinel/mcp/server.py`, `ADR-0016`), STRIDE threat model update (`docs/THREAT_MODEL.md`), opt-in disabled `.github/workflows/publish.yml` (OIDC PyPI + GHCR + Cosign + SBOM + provenance), and `v1.7.0` release.
- **M15 (`v1.8.0` Check & Provider Expansion) — Shipped**:
  - Closed remaining `policy_analyzer.py` & `mutation_test.py` AST mutants (`41/41` = `100.0%`).
  - Added `docs/index.md` & SHA-pinned `.github/workflows/docs.yml` (MkDocs Material build + opt-in Pages).
  - Expanded AWS to `18` services / `41` AWS checks (`48` total built-in checks with K8s): `DynamoDBCollector`, `CloudFrontCollector`, `CloudWatchLogsCollector`, `6` YAML checks, Checkov-clean (`392/392`) Terraform fixes, and HCL2 AST mappers/patchers.
  - Added zero-dependency Azure ARM / Resource Graph snapshot provider pack (`ADR-0017`): `AzureSnapshotCollector`, `4` checks (`CS-AZ-STORAGE-001/002`, `CS-AZ-NSG-001`, `CS-AZ-KEYVAULT-001` -> `52` total built-in checks), `CIS_AZURE_v2` mapping, `sentinel scan --provider azure --snapshot`, and `lab/azure/{vulnerable,compliant}.json`.

- **M16–M17 (`v1.9.0`) — Shipped**:
  - Multi-format remediations (`AWSCLI` & `CLOUDFORMATION`) across `sentinel fix` and MCP `get_fix`.
  - Read-only `ECSCollector` & `EKSCollector` + `4` checks (`CS-AWS-ECS-001/002`, `CS-AWS-EKS-001/002`, `20` AWS services / `45` AWS checks).
  - Zero-dependency HTTPS `GET`-only live Kubernetes cluster collector (`--provider k8s-cluster`, `ADR-0018`).
  - Zero-dependency GCP Asset Inventory snapshot pack (`CS-GCP-*`, `CIS_GCP_v2`, `lab/gcp/`) + Azure/GCP Terraform `>= 1.5` remediations (`ADR-0019`, `60` total built-in checks).

## In Progress
- `feat/v1.10-honesty-stubber-cost-reach`: IAM honesty docs + APIGW spy tests, `botocore.stub.Stubber` schema-validated synthetic fixtures, `cost_note` on all billable remediation templates + enforcement test, and launch/demo assets (`docs/LAUNCH_POST.md`, `docs/DEMO_SCRIPT.md`).

## Next
1. Push `feat/v1.10-honesty-stubber-cost-reach`, open PR, merge when CI is green, and await maintainer go/no-go for TestPyPI/PyPI (`publish.yml`), GitHub Pages (`ENABLE_DOCS_PAGES=true`), and PR `#101`.

## Blockers
- None locally blocking CI (`LocalStack Integration (/lab)` runs automatically in GitHub Actions on every PR). Host Docker Desktop (`29.10.1`) is available when running local LocalStack or container benchmarks.
