# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added & Hardened
- **`sentinel explain <CHECK_ID>` CLI Command (`--format text|json`)**: Added a zero-network check inspector across all AWS, Kubernetes, Azure, GCP, and plugin checks surfacing rationale, required IAM permissions, MITRE ATT&CK, compliance mappings, known false-positive scenarios, and references (`tests/unit/test_cli_explain.py`).
- **Property-Based Parser & Sanitizer Fuzzing**: Added Hypothesis fuzzing in `tests/unit/test_fuzz_parsers_and_sanitizers.py` exercising `analyze_bucket_policy`, `TerraformRepoParser.parse_repo`, `sanitize_hcl_string`, `sanitize_tf_identifier`, `sanitize_terminal_text`, and `redact_sensitive_text`.
- **IAM Honesty & API Gateway Spy Verification (`ADR-0020`, `docs/REAL_AWS_TEST_KIT.md`)**: Explicitly separated IAM-enforced metadata-only permissions (`ssm:DescribeParameters`, `wafv2`, `route53`) from scanner-enforced metadata-only boundaries (`apigateway:GET` on `/restapis*`); added `botocore.stub.Stubber` + `BaseClient._make_api_call` spy test proving `APIGatewayCollector` only calls `GetRestApis`/`GetStages` and discards stage `variables`.
- **Schema-Validated Synthetic Fixtures (`botocore.stub.Stubber`)**: Rebuilt `tests/unit/test_aws_replay_fixtures.py` against real botocore service models (`service-2.json`) and updated `README.md` and `docs/KNOWN_LIMITATIONS.md` to label them **synthetic fixtures, schema-validated** (never live AWS validation).
- **Billable-Resource Cost Notes (`RemediationPlan.cost_note`)**: Added `# Cost Note:` headers across all billable Terraform remediation templates, populated `RemediationPlan.cost_note` + PR `### Cost Notes`, and added `tests/unit/test_remediation_cost_notes.py` failing if any billable Terraform resource type lacks a cost note.
- **Launch & Demo Prep**: Added `docs/LAUNCH_POST.md`, `docs/DEMO_SCRIPT.md`, look-alike PyPI package notes in `docs/RELEASING.md`, and verified clean-venv wheel install + `sentinel` smoke test (`v1.10.0`).

## [1.10.0] - 2026-12-26

### Added
- **v1.10 AWS Depth — Perimeter (`API Gateway`, `WAFv2`, `Route 53`), Metadata-Only `SSM`, & Honest `Organizations` SCPs (`25` AWS Services / `50` AWS / `65` Total Built-In Checks, `ADR-0020`)**:
  - Added strictly metadata-only `APIGatewayCollector`, `WAFv2Collector`, `Route53Collector`, `SSMCollector` (never calls `ssm:GetParameter` / `WithDecryption`), and fail-loud `OrganizationsSCPCollector` (surfaces `EvaluationIssue` on standalone accounts, `AccessDenied`, or conditional SCPs without guessing).
  - Added `5` YAML checks (`CS-AWS-APIGW-001`, `CS-AWS-WAF-001`, `CS-AWS-ROUTE53-001`, `CS-AWS-SSM-001`, `CS-AWS-ORG-001`), Checkov-clean Terraform `>= 1.5` + CloudFormation + AWS CLI remediations, perimeter attack-path edges (`Route53 -> APIGW/ALB`), least-privilege `docs/iam-policy.json` & `deploy/terraform/aws-scanner` updates with per-permission rationale (`ADR-0020`), refreshed `docs/CHECKS.md` (`65` checks), and `tests/unit/test_v110_perimeter_ssm_scp.py`.
- **Real-AWS Test Kit & Publishing Preflight**: Added standalone Checkov-clean read-only IAM role Terraform module (`deploy/terraform/aws-readonly-role/`), `docs/REAL_AWS_TEST_KIT.md` (commands, sanitization, checklist, surprise template), `docs/RELEASING.md`, and TestPyPI-first OIDC Trusted Publishing support in `.github/workflows/publish.yml` (remains disabled until maintainer opt-in).
- **Safe `k8s-cluster` Bearer Token Input (`--token-env` / `--token-stdin`) & Score Coverage Line**: `resolve_k8s_bearer_token()` allows EKS/GKE/AKS short-lived tokens via `CLOUDSENTINEL_K8S_TOKEN` or stdin while ignoring `user.exec` plugins (never executing commands), documented in `docs/K8S_CLUSTER.md`; `render_score_panel` displays `covers X/Y services, N unevaluated`.

## [1.9.0] - 2026-12-24

### Added
- **GCP Snapshot Provider Pack & Multi-Cloud Terraform (`>= 1.5`) Fixes (`ADR-0019`, `60` Built-In Checks)**: Add zero-dependency `GCPSnapshotCollector` (`src/cloudsentinel/providers/gcp/`), `4` checks (`CS-GCP-GCS-001`, `CS-GCP-GCS-002`, `CS-GCP-FIREWALL-001`, `CS-GCP-SQL-001`), `CIS_GCP_v2` mapping, `run_gcp_scan()`, `sentinel scan --provider gcp --snapshot`, paired `lab/gcp/{vulnerable,compliant}.json` fixtures, Checkov-clean Terraform/OpenTofu `>= 1.5` templates across Azure (`CS-AZ-*`) & GCP (`CS-GCP-*`), refreshed `docs/CHECKS.md` (`60` checks) & `docs/KNOWN_LIMITATIONS.md`, and `tests/unit/test_gcp_provider_and_multicloud_fixes.py`.
- **Read-Only Live Kubernetes Cluster Collector (`--provider k8s-cluster`, `ADR-0018`)**: Add zero-dependency HTTPS `GET`-only `KubernetesClusterCollector` (`src/cloudsentinel/providers/kubernetes/cluster_collector.py`), shared `normalize_k8s_objects` helper, `run_k8s_cluster_scan()`, and `sentinel scan --provider k8s-cluster --kubeconfig --kube-context --namespace`; fails closed against `user.exec` plugins, plaintext `http://` API endpoints, and `insecure-skip-tls-verify: true`, and converts HTTP `401`/`403`/`429` into `EvaluationIssue` records (`tests/unit/test_k8s_cluster_collector.py`).
- **ECS & EKS Read-Only Collectors & Checks (`20` AWS Services / `45` AWS / `56` Total Built-In Checks)**: Add strictly read-only `ECSCollector` & `EKSCollector` (`src/cloudsentinel/providers/aws/collectors/ecs_eks.py`, never persisting secret env values), `4` declarative YAML rules (`CS-AWS-ECS-001`, `CS-AWS-ECS-002`, `CS-AWS-EKS-001`, `CS-AWS-EKS-002`), Checkov-clean Terraform `>= 1.5` (`ecs_task_hardening.tf.j2`, `eks_cluster_hardening.tf.j2`) + CloudFormation + AWS CLI remediations, IaC AST patcher rules (`aws_eks_cluster`), least-privilege `docs/iam-policy.json` & `deploy/terraform/aws-scanner` updates, refreshed `docs/CHECKS.md`, and Moto/spy/mock unit tests (`tests/unit/test_m16_ecs_eks.py`).
- **Multi-Format Remediation (`AWSCLI` & `CLOUDFORMATION`)**: Add `render_awscli_remediation` (shlex-quoted AWS CLI v2 one-liners with dry-run headers) and `render_cloudformation_remediation` (YAML-validated CloudFormation templates) in `src/cloudsentinel/remediation/formats.py`, wired across `TerraformRemediationGenerator`, `sentinel fix --format awscli|cloudformation`, and MCP `get_fix`.

## [1.8.0] - 2026-12-23

### Added
- **Azure ARM Snapshot Provider Pack MVP (`ADR-0017`, `52` Total Built-In Checks)**: Add zero-dependency `AzureSnapshotCollector` (`src/cloudsentinel/providers/azure/`), `4` Azure checks (`CS-AZ-STORAGE-001`, `CS-AZ-STORAGE-002`, `CS-AZ-NSG-001`, `CS-AZ-KEYVAULT-001`), `CIS_AZURE_v2` compliance framework mapping, `run_azure_scan()` & `sentinel scan --provider azure --snapshot`, paired `lab/azure/{vulnerable,compliant}.json` fixtures, refreshed `docs/CHECKS.md` (`52` checks), and `tests/unit/test_azure_provider_pack.py`.

### Added
- **Expanded AWS Collectors, Checks & Hardened Remediations (`18` AWS Services / `41` AWS / `48` Total Built-In Checks)**: Add strictly read-only `DynamoDBCollector`, `CloudFrontCollector`, and `CloudWatchLogsCollector` (`scan_runner.py`, `ALL_AWS_SERVICES`, `docs/iam-policy.json`, `deploy/terraform/aws-scanner`), `6` declarative YAML rules (`CS-AWS-DYNAMODB-001/002`, `CS-AWS-CLOUDFRONT-001/002`, `CS-AWS-LOGS-001/002`), Checkov-clean Terraform `>= 1.5` import remediations, IaC AST patcher rules, refreshed `docs/CHECKS.md`, and Moto + read-only spy tests (`tests/unit/test_m15_collectors_and_checks.py`).

### Added
- **MkDocs Material Landing & Pages CI Workflow**: Add `docs/index.md`, include `ACCURACY.md` / `samples/lab-before-after.md` / `PROGRESS.md` in `mkdocs.yml`, fix the broken `../README.md` nav reference, and add SHA-pinned `.github/workflows/docs.yml` (verified build + opt-in GitHub Pages deployment).

### Fixed
- **Mutation Harness Cache Isolation & `policy_analyzer` Oracles**: Give each AST mutant a unique module path/name in `scripts/mutation_test.py` (preventing `.pyc` mtime cache collisions) and add edge assertions for `Condition: {}`, non-wildcard TLS Deny principals, `NotIpAddress` confidence, and frozen immutability (`tests/unit/test_s3_policy_analyzer.py`), raising mutation score from `82.9%` to **`100.0%` (`41/41` killed)**.

## [1.7.0] - 2026-12-23

### Added
- **Read-Only MCP Stdio Server (`sentinel mcp serve`, `ADR-0016`)**: Add `src/cloudsentinel/mcp/server.py` (`CloudSentinelMcpServer`) exposing strictly read-only MCP tools (`get_score`, `list_findings`, `get_fix`, `explain_attack_path`) over JSON-RPC 2.0 stdio (`--db` or `--from-json`), with `readOnlyHint=true`, recursive account/secret/ANSI sanitization (`sanitize_mcp_payload`), prompt-injection newline flattening, size caps, and STRIDE threat model updates in `docs/THREAT_MODEL.md`.
- **Disabled Distribution Prep (`.github/workflows/publish.yml`)**: Prepare OIDC PyPI Trusted Publishing, `ghcr.io` container push, CycloneDX SBOM, SLSA provenance, and Sigstore Cosign signing behind `workflow_dispatch` + `ENABLE_EXTERNAL_PUBLISH == 'true'` opt-in gates (not enabled until maintainer approval).

## [1.6.0] - 2026-12-23

### Added
- **Measured Accuracy, Mutation & 10k+ Scale Suite (`docs/ACCURACY.md`)**: Add clean-room accuracy benchmarks across Kubernetes Goat (`MIT`), TerraGoat (`Apache-2.0`), and CloudGoat (`BSD-3-Clause`), ground-truth precision/recall evaluator (`scripts/evaluate_accuracy.py`), cross-platform Python AST mutation runner (`scripts/mutation_test.py`, `82.9%` kill rate across `41` mutants), and `10,000`-resource CI scale budget (`scripts/benchmark_scale.py`, enforced via `tests/unit/test_accuracy_mutation_and_scale.py`).

### Performance
- Optimize `RiskEngine.score_posture` (`O(F^2)` -> `O(F log F)` incremental check deltas) and `AttackGraphBuilder` / `extract_cross_layer_paths` (`O(V + E)` single-pass reachability + single-predecessor fast path), reaching `10,161.6 resources/sec` (`0.984s` total for `10,000` resources and `8,034` findings).

## [1.5.0] - 2026-12-23

### Added
- **Isolated Sandbox Verified Remediation (`ADR-0015`)**: Add `sentinel fix --verify` (`remediation/sandbox.py`), enforcing fail-closed sandbox guardrails (LocalStack loopback for AWS, `kubeconform` + local `kind`/`minikube`/`k3d` `--dry-run=server` for Kubernetes), cloning fixes into an ephemeral tempdir, and re-scanning only affected resources to prove closure with zero regressions.

## [1.4.0] - 2026-12-23

### Added
- **Shift-Left PR Gate & Reusable GitHub Action**: Add `sentinel scan --provider tfplan --plan`, `sentinel pr-gate` (with `--max-score-drop`, `--max-new-critical`, `--min-score`, `--sarif-out`, `--comment-out`), `evaluate_pr_gate()` / `render_pr_comment_markdown()` (`reporting/pr_gate.py`), and the SHA-pinned composite GitHub Action `.github/actions/cloudsentinel-pr-scan/action.yml` posting sticky PR comments with score delta, generated fixes, and SARIF upload.
- **Shift-Left `terraform show -json` Plan Scanner (`ADR-0014`)**: Add `TerraformPlanCollector` (`src/cloudsentinel/providers/tfplan/`) and `run_tfplan_scan()` (`scan_runner.py`) to evaluate planned AWS resources, child modules, companion S3/SG/IAM resources, `(known after apply)` coverage tracking, and cross-layer K8s manifests before `terraform apply`.

## [1.3.0] - 2026-12-23

### Changed
- Default `ScanScope.services` and `sentinel scan` to complete 15-service AWS coverage (`ALL_AWS_SERVICES`, with `--core-only` opt-out) and display `coverage_pct` / `evaluated_resources` / `unevaluated_resources` next to every score across Console, Markdown, HTML, SARIF, and Dashboard outputs.

### Added
- **Cross-Layer `/lab/cross-layer`, Runner, CLI & Reporting**: Add `run_cross_layer_scan()` (`scan_runner.py`), `sentinel scan --provider cross-layer --manifests`, `chokepoint_leverage` ("Fix One Thing, Kill N Paths") in `AttackGraphReporter` JSON & HTML viewer, intentionally insecure/hardened `lab/cross-layer/manifests/`, and `scripts/demo_cross_layer.py`.
- **Cross-Layer K8s → AWS Attack-Path Engine (`ADR-0013`)**: Collect Kubernetes `ServiceAccount` manifests (`eks.amazonaws.com/role-arn`, `eks.amazonaws.com/pod-identity-role-arn`, `automountServiceAccountToken`) and workload `serviceAccountName`; correlate `Internet -> Ingress/Service -> Workload -> ServiceAccount -> IAM Role (IRSA / EKS Pod Identity) -> S3/Secrets/RDS/Admin` in `src/cloudsentinel/graph/cross_layer.py` + `AttackGraphBuilder`, with per-hop confidence/evidence and chokepoint leverage ranking (`analyze_attack_path_leverage`).
- Harden offline Helm & Kustomize rendering (`renderers.py`): sanitize release names, block remote Helm dependencies, block Kustomize `generators`/`transformers`/`exec` plugins, remote bases, and `..` path escapes, enforce `--dry-run=client` / `--load-restrictor=LoadRestrictionsRootOnly`, and add SHA256-verified Linux CI real-binary tests (`k8s_binaries`).
- Governance & contributor security updates: `.github/CODEOWNERS`, first-time contributor + DCO (`git commit -s`) guide in `CONTRIBUTING.md`, GitHub Private Vulnerability Reporting in `SECURITY.md`, and verified `pull_request` least-privilege fork CI safety.
- Offline Helm (`helm template`) and Kustomize (`kustomize build` / `kubectl kustomize`) local directory rendering in `KubernetesManifestCollector` with zero network calls, symlink/size guards, timeout handling, and fail-loud `EvaluationIssue` reporting (`Closes #97`).
- Update `README.md` for `42` built-in checks (`35` AWS + `7` Kubernetes), Kubernetes `/lab/k8s` before/after scan & YAML fix walkthrough, and `POST /v1/scan` Kubernetes support (`Closes #91`).
- `POST /v1/scan` & `GET /v1/findings/{finding_id}` support for `provider="kubernetes"`, `manifest_path`, and `cluster_name` with strict `allowed_manifest_root` path-traversal/null-byte protection and Kubernetes YAML remediation responses (`Closes #90`).
- `CS-K8S-007` check (`K8sServiceAccountTokenCheck`) + `KubernetesRemediationGenerator` YAML patch for `automountServiceAccountToken=false`, refreshed `docs/CHECKS.md` (`42` built-in checks), and updated `lab/k8s/compliant.yaml` (`Closes #89`).

## [1.2.0] - 2026-12-21

### Fixed
- Redact `f.resource.region` in `HtmlReporter` so Kubernetes namespace names containing 12-digit numbers or secrets cannot leak into HTML reports (`#87`).

### Added
- **M9 Kubernetes Attack Paths & Catalog (`PR #87`)**: `build_kubernetes_attack_graph()` (`Ingress/Service -> Pod -> Node Break-out / ClusterRoleBinding`) integrated into `AttackGraphBuilder` (Mermaid, interactive SVG HTML, JSON, Neo4j Cypher), refreshed `docs/CHECKS.md` (`41` built-in checks: `35` AWS + `6` Kubernetes), and Kubernetes red-team sanitization/size-guard tests.
- **M9 Kubernetes Provider Pack (Remediation & CLI)**: `KubernetesRemediationGenerator` (`RemediationFormat.KUBERNETES_YAML`) with YAML-validated patches, blast-radius/rollback notes, `run_kubernetes_scan()` orchestrator, `sentinel scan --provider kubernetes --manifests` & `sentinel fix --provider kubernetes --manifests`, and paired `lab/k8s/workloads.yaml`.
- **M9 Kubernetes Provider Pack (Collector & Checks)**: Zero-dependency `KubernetesManifestCollector` (`src/cloudsentinel/providers/kubernetes/`) with PyYAML `SafeLoader` exact `file:line` spans, symlink/size safety guards, fail-loud `EvaluationIssue` error tracking, `6` built-in Kubernetes checks (`CS-K8S-001`..`CS-K8S-006`) with `CIS_K8S` compliance mappings, and `ADR-0012`.

## [1.1.1] - 2026-12-18

### Changed
- Migrate `TerraformRepoParser` (`src/cloudsentinel/iac/parser.py`) to `python-hcl2 >= 8.0.0` (`8.3.0` locked) AST/`SerializationOptions` API while preserving exact top-level and nested block line spans (`#82`, closes `#78`).

### Added
- Competitive `/lab` benchmark comparison (`docs/COMPARISON.md`) against Checkov `3.4.15` and Prowler `5.55.0` (`#80`).
- Reproducible terminal showcase assets (`scripts/generate_terminal_assets.py`, `docs/assets/demo.gif`, `docs/assets/terminal-demo.svg`), refreshed `docs/samples/lab-before-after.md`, and polished `README.md` with CI/CodeQL/OpenSSF Scorecard badges (`#80`).

### Fixed
- Harden checkpoint isolation & atomic `os.replace` persistence (including resolved account IDs, endpoint, and role in scope fingerprint; retrying incomplete account collections; validating nonempty `regions`), and apply `redact_mapping()` across `JsonReporter` remediation metadata (`#83`).
- Harden `Dockerfile` with `python:3.12-slim` immutable `@sha256` digest pin and `--require-hashes --no-deps` runtime installation exported from `uv.lock`, align `ci.yml` ruff checks with `Makefile` (`examples/`), and upgrade `github/codeql-action` to `v4.39.7` SHA (`#81`).
- Pin `ossf/scorecard-action` to `v2.6.0` commit SHA (`23f22cd43608bae7a1f1fa2603d7314dee9538a5`) and declare explicit `contents: read` & `actions: read` job permissions in `.github/workflows/scorecard.yml`.
- **v1.1.0 red-team hardening**:
  - Neutralize `scan_id` collisions with 12-digit AWS account redaction regex (`scan-cs<10hex>`) in `src/cloudsentinel/scan_runner.py`.
  - Redact `top_fixes[].resource_name` and `remediation_code` in `HtmlReporter` / `report.html.j2` and `MarkdownReporter` (preventing AWS access key / account ID leaks from hostile resource names).
  - Dynamically scale Markdown code-fence backticks (`_safe_fence`) in `MarkdownReporter` so triple-backticks inside remediation blocks cannot break out of code fences.
  - Detect `Service` / `Federated` wildcard principals, `arn:aws:iam::*:...` patterns, and `NotIpAddress` `aws:SourceIp` allows in `policy_analyzer.py`, and handle null `entries` / `RuleNumber` / `vpc_security_group_ids` safely in `vpc_nacl.py` & `rds_public_access.py`.

## [1.1.0] - 2026-12-15

### Added
- Multi-service `AttackGraphBuilder` correlation (`Internet -> Lambda URL -> Role -> Secret`, `Internet -> ALB -> SG -> RDS`, `Internet -> Public RDS`), injection-safe Neo4j Cypher exporter (`sentinel attack-paths --format cypher`, `sentinel report --format attack-cypher`), CodeQL & OpenSSF Scorecard CI workflows, structured `.github/ISSUE_TEMPLATE/` forms, refreshed `docs/CHECKS.md` (`35` checks), and `ADR-0011` (`#72`).
- 18 expanded AWS checks (`CS-AWS-S3-005`, `CS-AWS-RDS-001..004`, `CS-AWS-LAMBDA-001..002`, `CS-AWS-SECRETS-001`, `CS-AWS-SNS-001`, `CS-AWS-SQS-001`, `CS-AWS-ELB-001..002`, `CS-AWS-ECR-001..002`, `CS-AWS-VPC-001`, `CS-AWS-EC2-004`, `CS-AWS-CONFIG-001`, `CS-AWS-GUARDDUTY-001` — `35` built-in checks total) with Checkov-clean (`336/336`, `0` skips) Terraform `>= 1.5` remediation templates, preflight checks, and HCL2 AST patch support (`#71`).
- Strictly read-only collectors for RDS (`RDSCollector`), Lambda + Function URLs (`LambdaCollector`), Secrets Manager (`SecretsManagerCollector`), SNS & SQS resource policies (`SNSCollector`, `SQSCollector`), ELBv2 (`ELBv2Collector`), ECR (`ECRCollector`), AWS Config (`ConfigCollector`), GuardDuty (`GuardDutyCollector`), plus S3 `GetBucketLogging` & EC2 `DescribeNetworkAcls`, synced across `docs/iam-policy.json`, Checkov-clean `deploy/terraform/aws-scanner`, and `sentinel scan --service|--all-services` (`#70`).

## [1.0.0] - 2026-12-14

### Added
- Reproducible multi-stage non-root `Dockerfile` (`UID 10001:10001`), `.dockerignore`, `.github/dependabot.yml`, `pip-audit` (`--require-hashes`) & CycloneDX SBOM supply-chain CI job, `.github/workflows/release.yml` (SLSA build provenance + wheel/SBOM upload), Moto performance benchmark (`scripts/benchmark_scan.py`), and `v1.0.0` GA readiness (`#55`).
- Full v1.0 documentation suite: updated `README.md` (Mermaid architecture, feature matrix, honest Prowler/ScoutSuite/Checkov comparison), `docs/ARCHITECTURE.md`, STRIDE `docs/THREAT_MODEL.md`, auto-generated `docs/CHECKS.md` via `scripts/generate_check_catalog.py` (`make docs`), `mkdocs.yml`, and `CODE_OF_CONDUCT.md` (`#54`).
- External CheckPlugin SDK (`src/cloudsentinel/sdk/`), `importlib.metadata.entry_points` (`cloudsentinel.checks`) loader with built-in ID collision rejection & `PluginLoadIssue` fault isolation, `examples/plugin-template/`, `docs/PLUGIN_GUIDE.md`, and `sentinel plugins --action list|scaffold` CLI (`#53`).

## [0.6.0] - 2026-12-14

### Added
- Deployable Checkov-clean (`101/101` passing, `0` skips) Terraform `>= 1.5` ECS Fargate + EventBridge scheduled scanner module (`deploy/terraform/aws-scanner/`), CI `terraform validate` + Checkov validation, `ADR-0010`, and M6 dogfooding suite (`#49`).
- HTTPS-validated Slack, Teams, HMAC-SHA256 Webhook, Jira Cloud, and GitHub Issues integrations (strictly dry-run by default), `sentinel notify`, and Prometheus `/metrics` endpoint (`render_prometheus_metrics`) (`#48`).
- OCSF v1.3.0 (`class_uid=2003`) & AWS Security Hub ASFF (`2018-10-08`) exporters (`OcsfReporter`, `AsffReporter`), zero-CDN interactive Web Dashboard (`DashboardReporter`, `GET /`, `sentinel report --format ocsf|asff|dashboard`) with score gauge, history trend, findings explorer, copy-to-clipboard fixes, attack-path viewer, and compliance matrix (`#47`).

## [0.5.0] - 2026-12-14

### Added
- Targeted post-fix cloud verification loop (`verify_findings`, `sentinel verify`), fail-closed `SafePatchExecutor` + `RemediationAllowList` + structured redacted JSONL `RemediationAuditLogger` (`sentinel fix --apply --allow-check --approved-by --audit-log`), `ADR-0009`, and M5 red-team suite (`#43`).
- IaC-aware unified diff engine (`IaCPatchGenerator`), `TerraformRemediationGenerator.generate(..., iac_index=RepoIaCIndex)`, injection-safe GitHub/GitLab PR/MR automation (`build_remediation_pr_draft`, `GitHubPrClient`, `GitLabMrClient`), `sentinel fix --iac-dir|--diff-out|--pr-preview`, and `sentinel drift` CLI (`#42`).
- HCL2 Terraform repository scanner, `tfstate` v3/v4 loader, `file:line` AST resource mapper (`HclResourceMapper`), and `ALIGNED`/`CODE_DRIFT`/`UNMANAGED_LIVE`/`ORPHANED_CODE` drift detector (`src/cloudsentinel/iac/`), hardened against symlink escapes, oversized files, and arbitrary fuzz inputs (`#41`).

## [0.4.0] - 2026-12-14

### Added
- `AttackGraphReporter` (`src/cloudsentinel/reporting/attack_graph_reporter.py`) exporting `ScanResult.attack_graph` as redacted JSON, injection-safe Mermaid flowcharts, and a self-contained zero-CDN interactive SVG HTML viewer (`attack_graph.html.j2`), `GET /v1/attack-paths` endpoint (`AttackPathsResponse` with `category`/`severity`/`limit` filters), `sentinel attack-paths` & `sentinel report --format attack-html|mermaid|attack-json`, ADR-0008, and M4 red-team suite (`#37`).
- IAM privilege-escalation analyzer (`PASSROLE_COMPUTE`, `ATTACH_POLICY_ABUSE`, `CREATE_POLICY_VERSION`, `UPDATE_ASSUME_ROLE_POLICY`, `CREDENTIAL_TAKEOVER`, `WILDCARD_IAM_ADMIN`) and dormant >90d high-privilege identity heuristics (`src/cloudsentinel/graph/privesc.py`), `CAN_PASS_ROLE` / `CAN_ASSUME_ROLE` graph edges, built-in checks `CS-AWS-IAM-006` and `CS-AWS-IAM-007` (17 built-in checks total), and Checkov-clean Terraform `>= 1.5` Permissions Boundary / quarantine templates (`#36`).
- NetworkX attack-path graph builder and toxic-combination detector (`src/cloudsentinel/graph/builder.py`), detecting multi-hop exposure chains (`internet -> SG -> EC2 (IMDSv1) -> IAM Role -> sensitive S3 bucket`), plus IAM role/instance-profile collection and EC2 `security_group_ids` correlation (`#35`).

## [0.3.0] - 2026-12-11

### Added
- Auditor-ready Compliance Evidence Reporter (`ComplianceEvidenceReporter`) generating `JSON`, pipe/HTML/ANSI-safe `Markdown`, and zero-CDN XSS-safe `HTML` ledgers (`sentinel compliance`, `sentinel report --format evidence-html|evidence-md|evidence-json --framework`), embedding scan + evidence ledger SHA-256 hashes, `(partial)` audit caveats, ADR-0007, and M3 red-team suite (`#31`).
- Normalized compliance mappings across all 15 built-in checks (`CIS_AWS_v3`, `AWS_FSBP`, `NIST_800_53`, `SOC2`, `PCI_DSS_v4`, `ISO_27001`, marking partial controls explicitly), provider-agnostic `ComplianceEngine` distinguishing `PASS`/`FAIL`/`SUPPRESSED`/`NOT_EVALUATED`/`NOT_APPLICABLE`, `ScanResult.compliance`, `sentinel score` framework table, and `GET /v1/compliance` (`#30`).
- Multi-account AWS scanning via AWS Organizations (`organizations:ListAccounts`), `sts:AssumeRole` child sessions with `ExternalId` and per-account `EvaluationIssue` fault isolation, SHA-256-keyed resumable scan checkpoints (`--checkpoint`, `--org-accounts`, `--account-id`, `--role-name`, `--external-id`), ADR-0006, and updated least-privilege `docs/iam-policy.json` (`#29`).

## [0.2.0] - 2026-12-11

### Added
- Terraform `>= 1.5` remediation templates (`import {}`, blast-radius, rollback hints, preflight checks) for all 11 M2 checks (`CS-AWS-S3-002..004`, `IAM-002..005`, `EC2-002..003`, `KMS-001`, `CLOUDTRAIL-001`) validated with `hcl2`, `terraform fmt`/`validate`, and Checkov (`172/172` checks passing, `0` skips), plus M2 red-team suite (`#22`).
- Versioned FastAPI `/v1` REST API (`src/cloudsentinel/api/`) with `/health`, `/v1/score`, `/v1/findings` (filtering & pagination), `/v1/findings/{id}` (with Terraform fix), `/v1/history`, async `POST /v1/scan` + `/v1/scans/{job_id}`, fail-closed constant-time API-key auth (`X-API-Key` / Bearer), and `sentinel serve` (`#21`).
- Declarative YAML rule engine (`src/cloudsentinel/checks/yaml_engine.py`) with safe `yaml.safe_load` AST evaluation, `skip_if`, `false_positive_if` confidence downgrades, and `--rules-dir` org policy-as-code loading (`#20`).
- Expanded AWS checks (11 new checks across S3, IAM, EC2/VPC, KMS, and CloudTrail) plus `KMSCollector` and `CloudTrailCollector` (`#20`).
- Self-contained zero-CDN HTML reporter with inline SVG score gauge and strict Jinja2 HTML autoescaping (`HtmlReporter`), SARIF 2.1.0 reporter (`SarifReporter`), injection-safe Markdown reporter (`MarkdownReporter`), and `sentinel report --format html|sarif|md|json` CLI command (`#19`).
- SQLite scan history and lifecycle engine (`src/cloudsentinel/storage/`): persists redacted `ScanResult`s, tracks `OPEN`/`FIXED`/`REGRESSED`/`SUPPRESSED`, computes per-severity MTTR, and adds git-reviewable YAML baselines (`sentinel scan --db --baseline`, `sentinel diff`, `sentinel baseline`).
- Checkov static security scan (`25/25` checks passing, `0` skips) on generated Terraform remediations and live LocalStack `3.8.1` `/lab` integration job in `.github/workflows/ci.yml`.

### Changed
- Upgraded `iam_user_mfa.tf.j2` to enforce MFA via non-destructive group membership and user/MFA ARN scoping (`CKV_AWS_40`, `CKV_AWS_289`, `CKV_AWS_355`), and `ebs_encryption.tf.j2` to require a customer-managed KMS key variable (`CKV_AWS_183`, `CKV_AWS_189`).

## [0.1.0] - 2026-12-11

### Added
- `sentinel` Typer + Rich CLI (`scan`, `score`, `fix`, `version`), scan orchestrator (`src/cloudsentinel/scan_runner.py`), and redacted JSON/terminal reporters (`src/cloudsentinel/reporting/`).
- Terminal ANSI/markup escape sanitization (`sanitize_terminal_text`) and `EBSCollector` explicit `OwnerIds=[account_id]` filtering (preventing Moto's 1,365 default AWS public AMI snapshots from polluting scans).
- Reproducible before/after `/lab` demo (`scripts/demo_before_after.py` and `docs/samples/lab-before-after.md`: `25.57/100` -> `100.00/100`) plus M1 red-team test suite (`tests/unit/test_red_team_m1.py`).
- Jinja2 Terraform (`>= 1.5`) remediation generator (`src/cloudsentinel/remediation/`), safety preflight checks, blast-radius/rollback hints, HCL2 syntax + hostile-injection tests, and CI `terraform fmt`/`validate` checks for generated fixes.
- Confidence-weighted `v1` risk and `0–100` posture scoring engine (`src/cloudsentinel/scoring/engine.py`, `weights.yaml`), greedy top-3 marginal fix ranking, and Hypothesis property-based invariant tests (`tests/property/test_scoring_invariants.py`).
- `docs/DECISIONS.md` ADR index and `docs/KNOWN_LIMITATIONS.md` running limitations log.
- `PostureScore.unevaluated_resources` field and `EC2Collector` `attachments_evaluated` tracking so partial `AccessDenied` never silently lowers risk confidence.
- Security check registry and 4 core M1 AWS checks (`CS-AWS-S3-001`, `CS-AWS-IAM-001`, `CS-AWS-EC2-001`, `CS-AWS-EBS-001`) with compliance/MITRE metadata, false-positive handling, and confidence weighting (`src/cloudsentinel/checks/`).
- Read-only AWS `AWSSessionManager` with dependency injection, adaptive retries, rate limiting, and concurrent collection (`src/cloudsentinel/providers/aws/session.py`).
- Standalone S3 bucket policy analyzer (`src/cloudsentinel/providers/aws/policy_analyzer.py`) evaluating `Principal`, `Effect`, and `Condition` blocks (VPC, Org, CloudFront OAC, SourceIp, uncertain conditions) without `GetBucketPolicyStatus`.
- Read-only AWS `S3Collector`, `IAMCollector`, `EC2Collector`, and `EBSCollector` with `AccessDenied` and LocalStack `s3control` emulator-limitation handling (`src/cloudsentinel/providers/aws/collectors/`).
- Unit (`moto` + policy analyzer table) and live LocalStack `/lab` integration tests (`87%` coverage).
- Intentionally insecure LocalStack `/lab` Terraform stack (`>= 1.5.0`) with paired vulnerable and compliant resources for S3 (explicit PAB/ACL/policy), IAM, EC2 Security Groups, and EBS (`lab/`).
- `Known Limitations` section in `README.md` documenting LocalStack Community `3.8.1` S3 API gaps, Terraform `>= 1.5` floor, and M1 scope boundaries.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running `ruff`, `mypy --strict`, `pytest`, and Terraform `1.9.8` (`>= 1.5`) validation.
- Phase 0 repository skeleton (`pyproject.toml`, `Makefile`, `docker-compose.yml`, pre-commit hooks, MIT license, security policy, and ADRs `0001`–`0005`).
- Provider-agnostic Pydantic v2 core domain models and structural protocols (`src/cloudsentinel/core/`).
- HCL/HTML/log sanitization and account ID/secret redaction helpers (`src/cloudsentinel/core/sanitizers.py`).
- Initial risk scoring specification (`docs/SCORING.md`) incorporating confidence weighting (`HIGH`/`MEDIUM`/`LOW`).
- LocalStack Community + Moto fallback capability spike (`scripts/localstack_spike.py`).
