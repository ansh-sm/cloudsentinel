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

## In Progress
- **M2 (`v0.2.0`)**:
  - `#17` (Done): Checkov (`25/25`) + live LocalStack `/lab` CI job merged & enforced on `main`.
  - `#18` (Done): SQLite scan history, cross-scan diff (`NEW`/`FIXED`/`REGRESSED`), MTTR per severity, and YAML baseline suppressions.
  - `#19` (Done): Self-contained HTML (XSS-safe), SARIF 2.1.0, and Markdown reports (`sentinel report`).
  - `#20` (Done): Declarative YAML rule engine + expanded AWS checks (`CS-AWS-S3-002..004`, `IAM-002..005`, `EC2-002..003`, `KMS-001`, `CLOUDTRAIL-001`).
  - `#21` (In Review): FastAPI `/v1` API with API-key auth, pagination, and async scan tasks (`sentinel serve`).

## Next (M2 — `v0.2.0`)
1. `#22` Terraform fixes for expanded M2 checks + M2 red-team pass + `v0.2.0` release

## Blockers
- None locally blocking CI (`LocalStack Integration (/lab)` runs automatically in GitHub Actions on every PR). Host Docker Desktop daemon is currently stopped for local container runs.
