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

## In Progress
- **M5 (`v0.5.0`) — Planning**:
  - IaC-aware HCL AST patching (`file:line` unified diffs & drift detection), GitHub/GitLab PR generation, post-fix verification loop, and dry-run/allow-list safety rails.

## Next (M5 — `v0.5.0`)
1. Open M5 Milestone (`v0.5.0`) issues and begin HCL IaC scanner & AST line-level diff engine.

## Blockers
- None locally blocking CI (`LocalStack Integration (/lab)` runs automatically in GitHub Actions on every PR). Host Docker Desktop daemon is currently stopped for local container runs.
