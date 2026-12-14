# ADR-0009: IaC Line-Level Patching, Dry-Run Safety Rails, and Targeted Verification

- **Status**: Accepted
- **Date**: 2026-12-14

## Context

Automatic remediation tools that rewrite Terraform files unguarded or run `apply` without explicit opt-in risk breaking production workloads (e.g., triggering Terraform volume replacement, cutting off active ingress, or colliding with ClickOps drift). At the same time, emitting fixes without proving closure leaves teams unsure whether applied changes resolved findings in AWS.

## Decision

1. **Dry-run by default + fail-closed allow-lists (`safety.py`)**: All remediation paths (`sentinel fix`, `SafePatchExecutor`, `GitHubPrClient`, `GitLabMrClient`) default to dry-run (`apply=False`). Writing changes locally requires `apply=True`, a non-empty `RemediationAllowList` matching both `check_id` and target scope, an explicit `--approved-by` ticket/reviewer reference matching strict syntax (`^[A-Za-z0-9_.:/#-]{3,64}$`), repository path-containment verification, and pre-write `hcl2.loads(...)` syntax validation. Every dry-run, blocked guardrail, PR draft, and applied patch writes a sanitized, account-ID-redacted JSONL audit record.
2. **Non-destructive IaC diffs over replacement**: `IaCPatchGenerator` patches companion resources (or inserts sibling `aws_s3_bucket_public_access_block`, versioning, SSE, logging resources bound via `.id`) rather than modifying attributes that force bucket or security-group replacement, while keeping HTTP/HTTPS `80`/`443` open when tightening SSH/DB wildcard rules.
3. **Targeted fail-loud verification loop (`verifier.py`)**: `sentinel verify` / `verify_findings()` narrows `ScanScope` solely to affected services and regions, re-evaluates only targeted `check_id`s strictly read-only, and marks findings `COULD_NOT_VERIFY` whenever collector `EvaluationIssue` errors occur instead of falsely claiming `FIXED`.

## Consequences

- Unmanaged ClickOps resources gracefully fall back to `STANDALONE_IMPORT` templates instead of corrupting unrelated `.tf` blocks.
- Automated bots cannot silently modify IaC files or open live PRs without explicit credentials and allow-listed human approval metadata.
- Every finding lifecycle transition is traceable across `.tf` diff generation, approval audit JSONL, and targeted cloud verification.
