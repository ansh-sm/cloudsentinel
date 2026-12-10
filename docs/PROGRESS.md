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

## In Progress
- PR for Issue `#3` (`feat/aws-collectors`).

## Next (M1 Remaining)
1. `#4` (`feat/core-checks`): 4 core security checks (public S3, IAM console without MFA, SG sensitive ports excluding 80/443, unencrypted EBS) with false-positive and confidence handling.
2. `#5` (`feat/scoring-v1`): confidence-weighted v1 risk scoring + Hypothesis property tests.
3. `#6` (`feat/remediation-tf`): Jinja2 Terraform (`>= 1.5` `import {}`) fix templates with blast-radius and rollback hints.
4. `#7` (`feat/cli-demo`): `sentinel` CLI (`scan`, `score`, `fix`) + committed before/after `/lab` demo + `v0.1.0` tag/release.

## Blockers
- None.
