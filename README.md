# CloudSentinel

> **SCAN -> MODEL RISK -> SCORE 0-100 -> GENERATE THE FIX -> MAP IT TO THE EXACT FILE AND LINE OF INFRASTRUCTURE CODE.**

Open-source AWS Cloud Security Posture Scanner and Remediation Engine. Strictly **read-only** by default, backed by transparent risk math, verifiable evidence, and Terraform (`>= 1.5`) remediation generation with blast-radius notes, preflight checks, and rollback hints.

## Quickstart

```bash
uv sync --extra dev
make lab-up            # starts LocalStack 3.8.1 and applies /lab
uv run sentinel scan   # read-only posture scan against LocalStack (default)
uv run sentinel fix --all --out-dir ./fixes
```

Run the self-contained before/after demo without Docker using Moto:

```bash
uv run python scripts/demo_before_after.py --moto
# Before: 25.57/100 (Grade F, 5 findings) -> After: 100.00/100 (Grade A, 0 findings)
```

See [docs/samples/lab-before-after.md](docs/samples/lab-before-after.md) for the captured output.

## Requirements

- Python `>= 3.11` (developed & tested on Python `3.12` via `uv`)
- Docker Desktop (for LocalStack Community `/lab` testing)
- Terraform `>= 1.5.0` (required for native `import {}` blocks in standalone remediation snippets; also available via the `terraform` service in `docker-compose.yml`)

## Architecture & Docs

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — provider-agnostic core and read-only pipeline
- [docs/SCORING.md](docs/SCORING.md) — confidence-weighted `0–100` risk model & Hypothesis invariants
- [docs/DECISIONS.md](docs/DECISIONS.md) — Architecture Decision Records (`ADR-0001`–`ADR-0005`)
- [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) — verified emulator gaps and scope boundaries
- [docs/iam-policy.json](docs/iam-policy.json) — minimal read-only IAM policy

## Known Limitations

- **LocalStack Community (`3.8.1`) S3 API gaps vs. real AWS / `moto`**:
  - `s3:GetBucketPolicyStatus` returns `InternalFailure` (*not yet implemented or pro feature*). CloudSentinel parses raw `GetBucketPolicy` JSON directly instead of relying solely on `GetBucketPolicyStatus`.
  - `s3control:GetPublicAccessBlock` (account-level Public Access Block) requires `{AccountId}.` host-prefix DNS resolution (fails against raw `127.0.0.1:4566` unless using `localhost.localstack.cloud:4566`) and is omitted or unsupported depending on enabled Community services; failures are recorded as non-fatal `EvaluationIssue` warnings (`could not evaluate (emulator limitation)`).
  - LocalStack `3.8.1` initializes new S3 buckets with all four Public Access Block booleans set to `true` (matching post-April-2023 AWS S3 defaults), whereas `moto 5.2.7` raises `NoSuchPublicAccessBlockConfiguration` until explicitly configured.
- **M1 (`v0.1.0`) service scope**: Covers S3 public access, IAM console users without MFA, EC2 Security Group ingress on sensitive ports (`22`, `3389`, DB ports, all-ports; `80`/`443` excluded by default), and EBS encryption. Multi-account Organizations, attack-path graphs, SQLite history, and IaC line-level diffs arrive in M2–M5.
- **Terraform version floor**: Generated standalone fixes use native `import {}` blocks and require **Terraform `>= 1.5.0`**.
- **Scoring v1**: Single-resource and direct-attachment exposure context only (`v1`); multi-hop attack-path reachability feeds into scoring starting in M4.

See [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) for the full running log.
