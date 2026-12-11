# CloudSentinel Progress

## Done
- **Phase 0 (Plan & Core Foundation)**:
  - Repo skeleton, `uv` Python `3.12` environment (`requires-python >= 3.11`), `ruff`, `mypy --strict`, `pytest`, `pre-commit` (`gitleaks`).
  - Architecture docs, `SCORING.md`, `docs/iam-policy.json`, ADRs `0001`–`0005`, `README.md` Known Limitations.
  - Provider-agnostic domain models, protocols, and HCL/secret sanitizers (`src/cloudsentinel/core/`).
- **M1 Issues Completed / In Review**:
  - `#1`: GitHub Actions CI (`Lint, Typecheck, and Unit Tests` + `Terraform Validate >= 1.5`) merged and enforced on `main`.
  - `#2`: Intentionally insecure + paired compliant `/lab` stack (`lab/`) applied & verified on live LocalStack `3.8.1`.
  - `#3`: `AWSSessionManager`, standalone S3 bucket policy analyzer (independent of `GetBucketPolicyStatus`), and read-only `S3Collector`, `IAMCollector`, `EC2Collector`, `EBSCollector` verified against `moto` and live `/lab`.
  - `#4`: Check registry + 4 core checks (`CS-AWS-S3-001`, `CS-AWS-IAM-001`, `CS-AWS-EC2-001`, `CS-AWS-EBS-001`) verified against `moto` and live `/lab` (vulnerable flagged, compliant quiet).
  - `#5`: Confidence-weighted `v1` risk scoring engine, greedy top-3 fix ranking, and Hypothesis property-based invariant tests.
  - `#6`: Jinja2 Terraform (`>= 1.5` `import {}`) fix templates, preflight safety checks, blast-radius/rollback notes, and HCL injection/validation tests.
  - `#7`: `sentinel` CLI (`scan`, `score`, `fix`, `version`), redacted JSON/Rich reporters, before/after `/lab` demo (`25.57 -> 100.00`), and M1 red-team suite.

## In Progress
- PR for Issue `#7` (`feat/cli-demo`) -> `v0.1.0` release.

## Next (M2 Planning)
- M2 (`v0.2.0`): FastAPI `/v1`, SQLite scan history & drift, self-contained HTML & SARIF 2.1.0 reports, multi-region polish, and expanded service checks.

## Blockers
- None.
