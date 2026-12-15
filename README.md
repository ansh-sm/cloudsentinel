# CloudSentinel

[![CI](https://github.com/ansh-sm/cloudsentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/ansh-sm/cloudsentinel/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

> **SCAN -> MODEL RISK -> SCORE 0-100 -> GENERATE THE FIX -> MAP IT TO THE EXACT FILE AND LINE OF INFRASTRUCTURE CODE.**

CloudSentinel is an open-source, strictly **read-only** AWS Cloud Security Posture Scanner and Terraform (`>= 1.5`) Remediation Engine. It pairs evidence-backed findings and NetworkX attack-path analysis with AST-validated `.tf` unified diffs, blast-radius/rollback safety briefs, and targeted post-fix verification.

## Architecture

```mermaid
flowchart LR
    AWS["AWS / LocalStack / Multi-Account STS"] --> Collect["Read-Only Collectors + Standalone S3 Policy Analyzer"]
    Collect --> Checks["35+ Built-In Checks (Python + YAML) + Entry-Point Plugins"]
    Checks --> Score["Confidence-Weighted Scorer (0-100, Grade A-F, Top-3 Fixes)"]
    Checks --> Graph["NetworkX Attack-Path & IAM PrivEsc Engine"]
    Checks --> IaC["HCL2 AST Mapper (file:line) & Drift Detector"]
    IaC --> Fix["Terraform (>=1.5) Patcher & Dry-Run PR Drafts"]
    Fix --> Verify["Targeted Post-Fix Verification Loop"]
```

## 3-Command Quickstart

```bash
uv sync --extra dev
make lab-up            # starts LocalStack 3.8.1 and deploys intentionally insecure /lab stack
uv run sentinel scan   # read-only posture scan against LocalStack (default)
```

Or run the zero-Docker before/after `/lab` demonstration via Moto right away:

```bash
uv run python scripts/demo_before_after.py --moto
# Before: 25.57/100 (Grade F, 5 findings) -> After applying fixes: 100.00/100 (Grade A, 0 findings)
```

See [docs/samples/lab-before-after.md](docs/samples/lab-before-after.md) for captured output.

## Key Capabilities

| Area | What Ships Today |
|---|---|
| **Read-Only Collection** | Concurrent S3 (standalone policy parser independent of `GetBucketPolicyStatus`, server access logging), IAM (MFA, keys, wildcard admin, roles/profiles), EC2/VPC (SGs, IMDSv1, NACLs, flow logs), EBS, KMS, CloudTrail, plus opt-in RDS, Lambda + Function URLs, Secrets Manager, SNS/SQS policies, ELBv2, ECR, Config & GuardDuty (`--all-services`), multi-account Organizations `sts:AssumeRole` + hashed checkpoints |
| **Risk & Attack Paths** | Confidence-weighted exponential `0–100` posture score (`A–F`), top-3 greedy fix impact, NetworkX multi-hop toxic combinations (`Internet -> SG/ALB/Lambda -> Role -> S3/Secrets/RDS`), IAM privilege-escalation heuristics (`PassRole`, `AttachPolicy`, version overwrite), interactive zero-CDN HTML, Mermaid & Neo4j Cypher exports |
| **Compliance & Reports** | `CIS_AWS_v3`, `AWS_FSBP`, `NIST_800_53`, `SOC2`, `PCI_DSS_v4`, `ISO_27001` (`(partial)` labels & SHA-256 ledgers), SARIF 2.1.0, OCSF v1.3.0, AWS Security Hub ASFF `2018-10-08`, Markdown, zero-CDN HTML & Web Dashboard (`/`) |
| **IaC Patching & Safety** | `python-hcl2` AST `file:line` unified diffs (`SENTINEL` dry-run by default), `ALIGNED`/`CODE_DRIFT`/`UNMANAGED_LIVE`/`ORPHANED_CODE` drift detection, GitHub/GitLab PR drafts, fail-closed `--apply` allow-list + JSONL audit log, targeted `sentinel verify` loop |
| **Integrations & Deploy** | Slack, Teams, HMAC-SHA256 Webhook, Jira Cloud, GitHub Issues (`sentinel notify`), Prometheus `/metrics`, entry-point CheckPlugin SDK (`examples/plugin-template/`), Checkov-clean (`101/101`, `0` skips) ECS Fargate Terraform module (`deploy/terraform/aws-scanner`) |

## Honest Comparison

| Tool | Primary Focus | What CloudSentinel Does Differently | Where Established Tools Lead |
|---|---|---|---|
| **Prowler** | Broad multi-cloud compliance audit suite | Maps live findings directly to Terraform `.tf` `file:line` unified diffs, tracks IaC drift, and weights `0–100` posture scores by confidence & top-3 marginal fix gain | Prowler covers hundreds of AWS/Azure/GCP services and compliance checks out of the box |
| **ScoutSuite** | Multi-cloud read-only HTML configuration audit | Adds Terraform `>= 1.5` fix generation, targeted post-fix `sentinel verify`, SQLite MTTR trends, SARIF/OCSF/ASFF exports, and FastAPI `/v1` | ScoutSuite has mature multi-cloud provider breadth (`Azure`, `GCP`, `Alibaba`, `OCI`) today |
| **Checkov / tfsec** | Static IaC scanning before deploy | Scans **live** AWS accounts + runtime state (`ClickOps` unmanaged resources, runtime drift, IAM PrivEsc graphs, live resource preflight checks) and patches existing `.tf` code | Checkov leads on broad static Terraform/K8s/Helm/Bicep coverage pre-commit (CloudSentinel even runs Checkov in CI to validate generated fixes) |

## Documentation & Governance

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — provider-agnostic core and pipeline
- [docs/SCORING.md](docs/SCORING.md) — risk formula, confidence weighting, and Hypothesis invariants
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — STRIDE security analysis of CloudSentinel itself
- [docs/CHECKS.md](docs/CHECKS.md) — auto-generated check catalog (`make docs`)
- [docs/PLUGIN_GUIDE.md](docs/PLUGIN_GUIDE.md) — authoring third-party `entry_points` plugins
- [docs/DECISIONS.md](docs/DECISIONS.md) — Architecture Decision Records (`ADR-0001`–`ADR-0011`)
- [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) — LocalStack Community gaps & scope boundaries
- [docs/iam-policy.json](docs/iam-policy.json) — exact minimal read-only IAM policy
- [CONTRIBUTING.md](CONTRIBUTING.md) | [SECURITY.md](SECURITY.md) | [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

## Known Limitations

- **LocalStack Community (`3.8.1`) gaps**: `s3:GetBucketPolicyStatus`, `iam:ListMFADeviceTags`, and raw-IP `s3control:GetPublicAccessBlock` fail or differ from real AWS (`PolicyAnalyzer` and `EvaluationIssue` handle these transparently; see [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md)).
- **Terraform floor**: Generated `import {}` snippets target Terraform `>= 1.5.0`.
- **Single-provider execution today**: `core/` domain contracts are provider-agnostic (`ADR-0005`), while built-in collectors target AWS first.
