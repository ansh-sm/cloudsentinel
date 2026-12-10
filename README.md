# CloudSentinel

> **SCAN -> MODEL RISK -> SCORE 0-100 -> GENERATE THE FIX -> MAP IT TO THE EXACT FILE AND LINE OF INFRASTRUCTURE CODE.**

Open-source AWS Cloud Security Posture Scanner and Remediation Engine. Strictly **read-only** by default, backed by transparent risk math, verifiable evidence, and Terraform (`>= 1.5`) remediation generation with blast-radius notes and rollback hints.

## Requirements

- Python `>= 3.11` (developed & tested on Python `3.12` via `uv`)
- Docker Desktop (for LocalStack Community zero-cost `/lab` testing)
- Terraform `>= 1.5.0` (required for native `import {}` blocks in standalone remediation snippets; also available via the `terraform` service in `docker-compose.yml`)

## Status

Currently in **M1 (v0.1)** foundation — repository skeleton, provider-agnostic core domain models, and LocalStack Community capability spike.
