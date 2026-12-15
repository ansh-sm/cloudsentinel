# ADR-0011: Expanded 15-Service AWS Coverage, LocalStack Parity Bounds, and Sanitized Neo4j Cypher Export

- **Status**: Accepted
- **Date**: 2026-12-15

## Context
M1–M7 (`v1.0.0`) established CloudSentinel's 6 core AWS services (`s3`, `iam`, `ec2`, `ebs`, `kms`, `cloudtrail`) compatible with zero-cost LocalStack Community `3.8.1` runs (`make lab-up`). Real startup and production environments also heavily expose RDS databases, Lambda Function URLs & execution roles, Secrets Manager rotation gaps, SNS/SQS resource policies, ALB HTTP/TLS listeners, ECR repositories, VPC Network ACLs, AWS Config, and Amazon GuardDuty.

## Decision
1. **Opt-in Expanded Service Scope (`CORE_AWS_SERVICES` vs `ALL_AWS_SERVICES`)**: Preserve `CORE_AWS_SERVICES` (`s3`, `iam`, `ec2`, `ebs`, `kms`, `cloudtrail`) as the default local `/lab` scope so zero-cost LocalStack Community checks stay green and fast, while exposing `ALL_AWS_SERVICES` (`15` AWS services) via `--all-services` or explicit `--service <name>` flags.
2. **Checkov-Clean Terraform (`>= 1.5`) Templates Across State-Bearing Services**: Remediation templates for stateful services like RDS emit non-destructive `import {}` or snapshot-copy migration resources hardened cleanly for Checkov (`CKV2_AWS_30`, `CKV2_AWS_69`, `CKV2_AWS_3`) with zero inline `#checkov:skip=` overrides.
3. **Static-Driver-Free Injection-Safe Cypher Export**: `AttackGraphReporter.render_cypher` generates idempotent Neo4j `MERGE` statements directly from NetworkX attack graphs (`Lambda -> Role -> Secret`, `ALB -> SG -> RDS`, `Public RDS`) without requiring a live Neo4j runtime dependency, strictly escaping Cypher string literals and masking 12-digit AWS account IDs.

## Consequences
- Built-in AWS security coverage expands cleanly from `17` to `35` checks (`15` Python + `20` YAML) with matching compliance ledgers and `file:line` HCL2 patchers.
- Unprivileged or unsupported emulator calls in new collectors still fail loud via `EvaluationIssue` (`url_evaluated=False`, `listeners_evaluated=False`, etc.) and never fake compliance.
- CI supply chain and repository security gates gain automated CodeQL SAST (`python` + `actions`) and OpenSSF Scorecard verification.
