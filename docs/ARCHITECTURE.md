# CloudSentinel Architecture

## Core Design Principles

1. **Provider-Agnostic Core (`src/cloudsentinel/core/`)**: Zero cloud-SDK imports (`boto3` never appears inside `core/`). All providers map API responses into canonical `Resource`, `Finding`, `Evidence`, and `EvaluationIssue` models (`ADR-0005`).
2. **Strictly Read-Only Scanning (`ADR-0001`)**: Collectors invoke read-only `Get*`/`List*`/`Describe*` APIs (`docs/iam-policy.json`) plus opt-in `sts:AssumeRole` for Organizations (`ADR-0006`). Denied API calls and emulator gaps emit structured `EvaluationIssue` records instead of crashing or reporting false compliance.
3. **Transparent Risk & Compliance Honesty (`ADR-0003`, `ADR-0007`)**: Confidence-weighted finding risk feeds bounded exponential `0–100` posture scoring and greedy top-3 marginal fix ranking; compliance ledgers surface `(partial)` mappings and penalize `NOT_EVALUATED` controls.
4. **Graph-Backed Attack Paths (`ADR-0008`, `ADR-0011`)**: Bounded NetworkX graphs (`cutoff=6`/`4`) correlate SGs, ALBs, EC2 IMDSv1, Lambda Function URLs, IAM instance/execution roles, privilege-escalation combinations (`PassRole`, `AttachPolicy`, version overwrite), Secrets Manager secrets, RDS databases, and sensitive S3 data, exporting Mermaid, JSON, HTML, and Neo4j Cypher.
5. **Remediation-First With Dry-Run Safety Rails (`ADR-0004`, `ADR-0009`)**: Every check pairs with `hcl2`-validated Terraform `>= 1.5` fixes (`STANDALONE_IMPORT` or `file:line` `IAC_PATCH` diffs), GitHub/GitLab PR drafts, fail-closed `--apply` allow-lists + redacted JSONL audit logs, and targeted post-fix `sentinel verify` loops.
6. **Untrusted Cloud Input Defense (`ADR-0010`)**: All account-derived metadata passes through `core/sanitizers.py` (account masking, ANSI stripping, HCL/HTML/JSON/Markdown/Mermaid/Prometheus escaping) before export or API/UI rendering.

## Pipeline

```mermaid
flowchart LR
    AWS["AWS / LocalStack / Multi-Account STS"] --> Collect["Read-Only Collectors + Policy Analyzer"]
    Collect --> Eval["Built-in Python + YAML Checks + Entry-Point Plugins"]
    Eval --> Score["Confidence Risk Engine (0-100, Top-3 Fixes)"]
    Eval --> Comp["Compliance Engine (6 Frameworks + SHA-256 Ledger)"]
    Eval --> Graph["NetworkX Attack-Path & IAM PrivEsc Engine"]
    Eval --> IaC["HCL2 AST Mapper & Drift Detector"]
    IaC --> Fix["Terraform (>=1.5) & Unified Diff Patcher (Dry-Run)"]
    Fix --> Verify["Targeted Verification Loop + Audit JSONL"]
    Score --> Surf["CLI / FastAPI / Dashboard / SARIF / OCSF / ASFF / Prometheus / Notifiers"]
    Graph --> Surf
    Comp --> Surf
```
