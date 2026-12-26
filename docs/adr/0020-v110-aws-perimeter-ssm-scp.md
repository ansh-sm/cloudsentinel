# ADR-0020: v1.10 AWS Perimeter (API Gateway, WAFv2, Route 53), SSM Metadata & Honest Organizations SCP Modeling

- **Status**: Accepted
- **Date**: 2026-12-26

## Context
To deepen AWS posture coverage without expanding data-plane exposure or faking precision, `v1.10.0` adds perimeter visibility (`API Gateway`, `WAFv2`, `Route 53`), SSM secret hygiene (`ssm:DescribeParameters`), and AWS Organizations Service Control Policy (SCP) posture checking (`organizations:ListPolicies` / `DescribePolicy`).

## Metadata-Only IAM Permission Rationale

Every newly added IAM permission in `docs/iam-policy.json` and `deploy/terraform/aws-scanner/main.tf` is strictly **control-plane metadata only** — CloudSentinel never reads API payloads, DNS query logs, or secret values:

| Permission | Service | Why Needed (Metadata-Only Guarantee) |
|---|---|---|
| `apigateway:GET` (`arn:aws:apigateway:*::/restapis*`) | API Gateway | Reads REST API endpoint configuration, `webAclArn`, and `accessLogSettings` only; never invokes APIs or reads payloads. |
| `wafv2:ListWebACLs`, `wafv2:GetWebACL`, `wafv2:ListResourcesForWebACL` | WAFv2 | Reads WebACL rule counts and associated ALB/API Gateway ARNs only; never reads sampled HTTP request bodies. |
| `route53:ListHostedZones`, `route53:ListResourceRecordSets` | Route 53 | Reads zone privacy and DNS `CNAME`/`Alias` target names only; never reads query logs (`route53:ListQueryLoggingConfigs` omitted). |
| `ssm:DescribeParameters` | SSM | Reads parameter `Name`, `Type` (`String` vs `SecureString`), and `KeyId` metadata only; **`ssm:GetParameter` / `WithDecryption` are intentionally excluded** so secret values are never fetched. |
| `organizations:ListPolicies`, `organizations:DescribePolicy`, `organizations:ListTargetsForPolicy` | Organizations | Reads `SERVICE_CONTROL_POLICY` JSON documents and OU/account targets only; never reads billing or member account data. |

## Honest Organizations SCP Handling
- Standalone accounts (`AWSOrganizationsNotInUseException`) or denied accounts (`AccessDeniedException`) record explicit `EvaluationIssue` (`"could not evaluate Organizations SCPs: ..."`) and never assume SCP protection.
- Conditional SCP `Deny` statements (with `Condition` blocks) are surfaced explicitly as `"could not evaluate conditional SCP(s) without IAM Policy Simulator"` rather than guessing effective ceiling outcomes.
