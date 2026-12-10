# ADR-0004: Remediation Safety Rails & Terraform >= 1.5

## Status
Accepted

## Context
Automated cloud fixes can break production availability (e.g., revoking SSH or blocking static website S3 access) or cause Terraform state split-brain.

## Decision
1. Default remediation is code generation only (`dry-run`), never live mutation.
2. Standalone Terraform output requires **Terraform >= 1.5** so native `import {}` blocks adopt existing resources instead of recreating them.
3. Every fix template includes a mandatory `blast_radius` note, `rollback_hint`, and preflight checks.
4. Untrusted cloud metadata is escaped via `hcl_literal` before template rendering.

## Consequences
- Users must run Terraform `>= 1.5` (pinned as `1.9.8` in `docker-compose.yml` and CI).
- Operators inspect risk and preflight warnings before applying any change.
