# CloudSentinel

[![CI](https://github.com/ansh-sm/cloudsentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/ansh-sm/cloudsentinel/actions/workflows/ci.yml)
[![CodeQL](https://github.com/ansh-sm/cloudsentinel/actions/workflows/codeql.yml/badge.svg)](https://github.com/ansh-sm/cloudsentinel/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://github.com/ansh-sm/cloudsentinel/actions/workflows/scorecard.yml/badge.svg)](https://github.com/ansh-sm/cloudsentinel/actions/workflows/scorecard.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**CloudSentinel** is an open-source, strictly **read-only** AWS & Kubernetes Cloud Security Posture Scanner and **Terraform (`>= 1.5`) / Kubernetes YAML Remediation Engine** built for startups and DevOps teams who want actionable infrastructure fixes—not noisy spreadsheets.

> `SCAN -> MODEL RISK -> SCORE 0-100 -> GENERATE THE FIX -> MAP IT TO THE EXACT FILE AND LINE OF INFRASTRUCTURE CODE.`

<p align="center">
  <img src="docs/assets/demo.gif" alt="CloudSentinel scan, risk score, Terraform import remediation, and verification demo" width="900">
</p>

*(Prefer a lightweight vector capture? View [docs/assets/terminal-demo.svg](docs/assets/terminal-demo.svg) or the raw transcript in [docs/samples/lab-before-after.md](docs/samples/lab-before-after.md).)*

---

## 3-Command Quickstart (Zero AWS Cost)

Run CloudSentinel locally against an in-process AWS sandbox (`moto`) or spin up the intentionally insecure + compliant `/lab` Terraform stack in LocalStack Community:

```bash
uv sync --extra dev
uv run python scripts/demo_before_after.py --moto
uv run sentinel --help
```

Or run against LocalStack Docker (`/lab`):

```bash
make lab-up && make scan && make demo
```

### Kubernetes Manifest Before/After Demo (`lab/k8s`)

Scan the paired vulnerable + compliant Kubernetes manifests in `lab/k8s/` with zero cluster required:

```bash
# Vulnerable + compliant lab manifests -> 15.52/100 (Grade F), 7 findings (CS-K8S-001..007)
uv run sentinel scan --provider kubernetes --manifests lab/k8s

# Generate YAML remediation patches with exact file:line spans and blast-radius notes
uv run sentinel fix --provider kubernetes --manifests lab/k8s

# Compliant baseline manifests -> 100.00/100 (Grade A), 0 findings
uv run sentinel scan --provider kubernetes --manifests lab/k8s/compliant.yaml
```

You can also trigger Kubernetes scans via `POST /v1/scan` (`{"provider": "kubernetes", "manifest_path": "lab/k8s"}`) and retrieve YAML remediations at `GET /v1/findings/{finding_id}`.

---

## Architecture

```mermaid
flowchart LR
    AWS["AWS / LocalStack / Organizations STS"] --> Collect["Read-Only Collectors + Standalone S3 Policy Analyzer"]
    K8S["Kubernetes (Manifests / Helm / Kustomize / Live API)"] --> Collect
    MULTI["Azure & GCP Asset Snapshots (ARM / gcloud)"] --> Collect
    Collect --> Eval["60 Built-In Checks (45 AWS + 7 K8s + 4 Azure + 4 GCP) + Plugins"]
    Eval --> Score["Confidence Risk Engine (0-100 Grade A-F + Top-3 Fixes)"]
    Eval --> Graph["NetworkX Attack-Path & IAM PrivEsc Engine"]
    Eval --> Comp["Compliance Engine (7+ Frameworks + SHA-256 Ledger)"]
    Eval --> IaC["HCL2 AST Mapper & Live Drift Detector"]
    IaC --> Fix["Terraform/OpenTofu >=1.5, CFN, AWS CLI & K8s YAML Fixes (Dry-Run)"]
    Fix --> Verify["Targeted Re-Scan Verification Loop + Audit JSONL"]
    Score --> Out["CLI | FastAPI /v1 | Web Dashboard | SARIF | OCSF | ASFF | Cypher | Prometheus | Slack/Jira"]
    Graph --> Out
    Comp --> Out
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SCORING.md](docs/SCORING.md), [docs/ACCURACY.md](docs/ACCURACY.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), and [docs/DECISIONS.md](docs/DECISIONS.md) for the mathematical model, Goat benchmarks, STRIDE threat model, and ADRs.

---

## Capabilities at a Glance (`v1.9.0+`)

| Area | Implemented Features |
|---|---|
| **Read-Only Collectors (`20` AWS Services + Azure + GCP + Kubernetes)** | AWS: S3 *(standalone `policy_analyzer.py` independent of `GetBucketPolicyStatus`)*, IAM, EC2/VPC/NACLs, EBS, KMS, CloudTrail, RDS, Lambda + Function URLs, Secrets Manager, SNS, SQS, ELBv2, ECR, ECS, EKS, Config, GuardDuty, DynamoDB, CloudFront, CloudWatch Logs, Organizations `sts:AssumeRole`, and SHA-256 resumable checkpoints. Azure & GCP: zero-dependency ARM / Cloud Asset JSON snapshot collectors (`--provider azure`, `--provider gcp`). Kubernetes: PyYAML `SafeLoader`, offline Helm/Kustomize, strictly `GET`-only live cluster API via `--provider k8s-cluster --kubeconfig`, and cross-layer IRSA/Pod Identity correlation. |
| **60 Built-In Checks + Plugin SDK** | `45` AWS checks (Python + YAML rule engine) + `7` Kubernetes checks (`CS-K8S-001`..`007`) + `4` Azure checks (`CS-AZ-*`) + `4` GCP checks (`CS-GCP-*`) in `docs/CHECKS.md`, false-positive confidence weighting (`HIGH`/`MEDIUM`/`LOW`), port `80`/`443` excluded by default, and third-party pip plugins via `cloudsentinel.checks` entry points (`docs/PLUGIN_GUIDE.md`) |
| **Risk Scoring (`0-100`)** | `severity * exposure * data_sensitivity * privilege * exploitability` mitigated by compensating controls, hypothesis property-verified invariants, `A-F` grades, and greedy **Top 3 marginal score gain** fix ranking |
| **Attack Paths & IAM PrivEsc** | Correlates AWS (`Internet -> SG/ALB -> EC2 (IMDSv1) -> Role -> S3`, `Internet -> Lambda URL -> Role -> Secret`, `PassRole`/`AttachPolicy`) and Kubernetes (`Ingress/Service -> Pod -> Node Break-out / ClusterRoleBinding`) paths as JSON, Mermaid, zero-CDN interactive HTML/SVG, and Neo4j Cypher |
| **Multi-Format Remediations (`Terraform >= 1.5`, `OpenTofu`, `CFN`, `AWS CLI`, `K8s YAML`)** | Parameterized Jinja2 Terraform fixes across AWS, Azure (`azurerm_*`), and GCP (`google_*`) validated with `terraform fmt -check`, `terraform validate`, and Checkov (`0` skips); `STANDALONE_IMPORT` (`import {}`), exact `file:line` unified diffs via `python-hcl2`, CloudFormation YAML & POSIX-quoted AWS CLI v2 one-liners, `KubernetesRemediationGenerator` YAML patches, live drift detection (`sentinel drift`), GitHub/GitLab PR drafts, and fail-closed `--apply` allow-list rails |
| **Compliance & Security Feeds** | `CIS_AWS_v3`, `CIS_AZURE_v2`, `CIS_GCP_v2`, `CIS_K8S`, `AWS_FSBP`, `NIST_800_53`, `SOC2`, `PCI_DSS_v4`, `ISO_27001` (with honest `(partial)` tags & SHA-256 evidence ledgers), SARIF 2.1.0, OCSF v1.3.0, AWS Security Hub ASFF, Markdown, zero-CDN HTML, authenticated Web Dashboard, Prometheus `/metrics`, read-only MCP stdio server (`sentinel mcp serve`), and dry-run Slack/Teams/Jira/GitHub notifiers |
| **Deployment & Supply Chain** | Checkov-clean (`0` skips) ECS Fargate + EventBridge Terraform module (`deploy/terraform/aws-scanner/`), multi-stage non-root `Dockerfile` (`10001:10001`), pinned SHA GitHub Actions, CodeQL, OpenSSF Scorecard, `pip-audit`, CycloneDX SBOM, and SLSA build provenance |

### CLI Surfaces (`sentinel`)

```text
sentinel scan | score | fix | verify | pr-gate | drift | diff | baseline | report | compliance | attack-paths | explain | notify | serve | mcp serve | plugins | version
```

---

## Honest Comparison: CloudSentinel vs. Checkov & Prowler (`/lab`)

We benchmarked CloudSentinel `v1.1.0`, Checkov `3.4.15`, and Prowler `5.55.0` directly against `/lab`. Read the full measured breakdown in **[docs/COMPARISON.md](docs/COMPARISON.md)**:

- **Checkov `3.4.15`** (`checkov -d lab --framework terraform --compact`): `30 PASSED`, `38 FAILED`, `0 SKIPPED`. Unmatched for pre-merge HCL linting across multi-cloud IaC, but has zero live cloud state correlation, no `aws_iam_login_profile`/MFA runtime view, and emits no `import {}` migrations.
- **Prowler `5.55.0`** (`prowler aws -s s3 iam ec2 -f us-east-1` against Moto `/lab` in Linux Docker): `2,815` OCSF events (`1,414 FAIL`, `1,401 PASS`, `31.1s`) — broader multi-cloud compliance catalog (`500+` AWS checks), yet hit Windows `MAX_PATH` (`275`-char metadata path), flagged `1,366` unowned Moto snapshots + virtual-MFA user `cs-lab-bob-with-mfa`, and emits flat PASS/FAIL events with no Terraform patches or attack graph.
- **CloudSentinel `v1.1.0`**: `25.57/100 Grade F -> 100.00/100 Grade A` on M1 `/lab` (`0` false positives across compliant resources) and `18` findings / `6.55/100` under all `35` checks—linking live cloud findings back to `lab/main.tf:line` with Checkov-clean Terraform `>= 1.5` remediations.

---

## Validation Status

> **Honest Scope Disclosure**: CloudSentinel has been verified against **Moto**, **LocalStack Community (`3.8.1`)**, **synthetic fixtures, schema-validated** via `botocore.stub.Stubber`, and **our own lab reproductions of Goat-style scenarios** (`docs/ACCURACY.md`, where `1.00` scores on self-authored labs are expected)—**it has NOT yet been validated against a live production AWS account**.

- To run a strictly read-only evaluation on an AWS account you own and report any API surprises, see **[docs/REAL_AWS_TEST_KIT.md](docs/REAL_AWS_TEST_KIT.md)** and `deploy/terraform/aws-readonly-role/`.

---

## Known Limitations

- **Azure & GCP snapshot mode + live K8s auth**: AWS supports live API scanning across `20` services (`S3` through `ECS`/`EKS`), while Azure and GCP operate on offline JSON exports (`--snapshot`) to avoid heavy SDK trees, and `--provider k8s-cluster` intentionally blocks kubeconfig `user.exec` plugins / TLS bypasses (`ADR-0018`, `ADR-0019`).
- **LocalStack Community `3.8.1` emulator gaps**: `s3:GetBucketPolicyStatus`, `s3control:GetPublicAccessBlock`, `iam:ListMFADeviceTags`, and Pro services (RDS/GuardDuty/Config/ELBv2/EKS) are limited or unavailable in Community edition. CloudSentinel surfaces gaps as structured `EvaluationIssue` records instead of false compliance.
- **Single-repo / dry-run remediation rails**: `sentinel fix` never mutates live cloud accounts and requires explicit `--apply --allow-check --approved-by --audit-log` gates to patch local Terraform files.

See [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) for full details.

---

## Security & Governance

- Least-privilege read-only IAM policy: [docs/iam-policy.json](docs/iam-policy.json)
- Vulnerability reporting: [SECURITY.md](SECURITY.md)
- Contributing & Code of Conduct: [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- License: [MIT](LICENSE)


## Checkpoint safety

Checkpoint fingerprints include the resolved target accounts, region and service
scope, endpoint, role and relevant settings. Earlier checkpoint formats will
be ignored and the scan will run again. Accounts with collection issues are
retried on resume. Checkpoints are written using an atomic file replacement.
Store checkpoint files securely because they can contain resource metadata.
