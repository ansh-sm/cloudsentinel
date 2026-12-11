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
- Planning **M2 (`v0.2.0`)**.

## Next (M2 — `v0.2.0`)
1. FastAPI `/v1` API (`GET /health`, `/v1/score`, `/v1/findings`, `/v1/history`, `POST /v1/scan`)
2. SQLAlchemy + SQLite scan history, drift diffing (`new`/`fixed`/`regressed`), and MTTR tracking
3. Self-contained HTML & SARIF 2.1.0 reports + Markdown reporter
4. Expanded AWS checks (S3 encryption/logging/TLS, IAM root/keys/wildcard policies, EC2 IMDSv1/VPC flow logs, RDS, KMS, CloudTrail) + declarative YAML rule engine

## Blockers
- Host Docker Desktop daemon is currently stopped (LocalStack live `/lab` checks ran on `#2`, `#3`, `#4`; post-hardening E2E re-run on live LocalStack pending Docker Desktop start).
