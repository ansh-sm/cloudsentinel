# CloudSentinel Progress

## Done
- **Phase 0 (Plan & Core Foundation)**:
  - Repo skeleton, `uv` Python `3.12` environment (`requires-python >= 3.11`), `ruff`, `mypy --strict`, `pytest`.
  - Architecture docs (`docs/ARCHITECTURE.md`, `docs/SCORING.md`, `docs/iam-policy.json`, `docs/adr/0001`–`0005`).
  - Provider-agnostic domain models and protocols (`src/cloudsentinel/core/`).
  - HCL injection & secret/account redaction sanitizers (`src/cloudsentinel/core/sanitizers.py`) with unit tests.
  - Capability spike script (`scripts/localstack_spike.py`) verified against `moto` (`mock_aws`) fallback (12/12 probes passing).
  - Git initialization, `.gitignore`, pre-commit hooks, `CHANGELOG.md`, and PR template.

## In Progress
- Connecting GitHub remote and configuring `main` branch protection + M1 issues/milestone.

## Next
- Run live LocalStack Community spike (`make lab-up; make spike`) once Docker Desktop is running.
- **M1 (v0.1.0)** on feature branches:
  1. `feat/lab-localstack`: `/lab` intentionally insecure Terraform (`>=1.5`) stack.
  2. `feat/aws-collectors`: read-only AWS session + S3, IAM, EC2/SG, EBS collectors.
  3. `feat/core-checks`: 4 core checks with false-positive handling & confidence levels.
  4. `feat/scoring-v1`: confidence-weighted risk scoring + Hypothesis property tests.
  5. `feat/remediation-tf`: Jinja2 Terraform (`>=1.5` import) fix templates with blast-radius & rollback hints.
  6. `feat/cli-demo`: `sentinel` CLI + committed before/after demo.

## Blockers
- Host Docker Desktop daemon (`com.docker.service`) is currently stopped; required for live LocalStack Community verification.
- Awaiting empty GitHub repository URL from maintainer to connect `origin` and push `main`.
