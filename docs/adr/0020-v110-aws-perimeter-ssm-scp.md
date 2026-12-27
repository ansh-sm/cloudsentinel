# ADR-0020: v1.10 AWS Perimeter (API Gateway, WAFv2, Route 53), SSM Metadata & Honest Organizations SCP Modeling

- **Status**: Accepted
- **Date**: 2026-12-26

## Context
To deepen AWS posture coverage without expanding data-plane exposure or faking precision, `v1.10.0` adds perimeter visibility (`API Gateway`, `WAFv2`, `Route 53`), SSM secret hygiene (`ssm:DescribeParameters`), and AWS Organizations Service Control Policy (SCP) posture checking (`organizations:ListPolicies` / `DescribePolicy`).

## Metadata-Only IAM Permission Rationale (IAM-Enforced vs. Scanner-Enforced)

Every newly added IAM permission in `docs/iam-policy.json` and `deploy/terraform/aws-scanner/main.tf` is **control-plane metadata only** in scanner behavior, but we explicitly distinguish what is **enforced by IAM itself** vs. what is **enforced only by scanner code**:

| Permission | Service | Enforcement Boundary | Rationale & Scope |
|---|---|---|---|
| `apigateway:GET` (`arn:aws:apigateway:*::/restapis*`) | API Gateway | **Enforced by scanner behavior** | At the IAM level, `apigateway:GET` on `/restapis*` can technically read stage `variables`, OpenAPI exports (`GetExport`), API keys (`GetApiKeys`), and authorizers (`GetAuthorizers`). CloudSentinel's `APIGatewayCollector` enforces metadata-only behavior in code by calling **only** `GetRestApis` and `GetStages` and discarding stage `variables`. |
| `wafv2:ListWebACLs`, `wafv2:GetWebACL`, `wafv2:ListResourcesForWebACL` | WAFv2 | **Enforced by IAM** | IAM excludes `wafv2:GetSampledRequests` (HTTP request payloads) and all mutations; reads WebACL rule counts and associated ALB/API Gateway ARNs only. |
| `route53:ListHostedZones`, `route53:ListResourceRecordSets` | Route 53 | **Enforced by IAM** | IAM excludes `route53:ListQueryLoggingConfigs`; reads zone privacy and DNS `CNAME`/`Alias` target names only. |
| `ssm:DescribeParameters` | SSM | **Enforced by IAM** | IAM excludes `ssm:GetParameter`, `ssm:GetParameters`, `ssm:GetParametersByPath`, and `WithDecryption`; reads parameter `Name`, `Type`, and `KeyId` metadata only. |
| `organizations:ListPolicies`, `organizations:DescribePolicy`, `organizations:ListTargetsForPolicy` | Organizations | **Enforced by IAM + scanner filter** | IAM grants policy-document read only (no billing/member data); scanner filters strictly to `SERVICE_CONTROL_POLICY`. |

## Honest Organizations SCP Handling
- Standalone accounts (`AWSOrganizationsNotInUseException`) or denied accounts (`AccessDeniedException`) record explicit `EvaluationIssue` (`"could not evaluate Organizations SCPs: ..."`) and never assume SCP protection.
- Conditional SCP `Deny` statements (with `Condition` blocks) are surfaced explicitly as `"could not evaluate conditional SCP(s) without IAM Policy Simulator"` rather than guessing effective ceiling outcomes.
