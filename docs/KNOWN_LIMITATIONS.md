# Known Limitations

This document tracks verified emulator gaps, model assumptions, and scope boundaries across releases.

## Validation Status

- **Verified environments**: `moto`, LocalStack Community `3.8.1` (`/lab`), synthetic fixtures, schema-validated via `botocore.stub.Stubber` against real botocore service models (pagination, `ThrottlingException`, single-call `AccessDeniedException`, legacy policy shapes, missing optional fields, `1,000+` resource lists), and clean-room Goat benchmark labs (`docs/ACCURACY.md`).
- **Not yet validated on live AWS**: CloudSentinel has **not** yet been run against a real AWS account (synthetic fixtures are **not** live validation). Any community member with a test/sandbox AWS account can run our strictly read-only [Real-AWS Test Kit](REAL_AWS_TEST_KIT.md) and share sanitized findings.

## LocalStack Community (`3.8.1`) vs. Real AWS

1. **`s3:GetBucketPolicyStatus`**: Raises `ClientError(InternalFailure)` (*"not yet implemented or pro feature"*). CloudSentinel never calls `GetBucketPolicyStatus`—our standalone `policy_analyzer.py` evaluates bucket policies locally on both LocalStack and real AWS.
2. **`s3control:GetPublicAccessBlock` (Account-level PAB)**:
   - `botocore` prepends `{AccountId}.` to the endpoint hostname, failing DNS on raw `127.0.0.1:4566` unless using `http://localhost.localstack.cloud:4566`.
   - `s3control` is disabled/unsupported in our Community compose setup and raises `InternalFailure`. CloudSentinel records `"could not evaluate (emulator limitation)"` locally while keeping the real `s3control` call for AWS.
3. **Default Bucket Public Access Block**: LocalStack `3.8.1` initializes fresh buckets with all 4 PAB booleans `true` (matching post-April-2023 AWS S3), whereas `moto 5.2.7` raises `NoSuchPublicAccessBlockConfiguration` until configured. `/lab` sets PAB, ACLs, and policies explicitly on every bucket.
4. **`iam:ListMFADeviceTags`**: LocalStack `3.8.1` returns `501 InternalFailure`, breaking Terraform's `aws_iam_virtual_mfa_device`. `/lab` runs `lab/enable_lab_mfa.py` after `terraform apply` to bind MFA on the compliant user.

## M1 (`v0.1.0`) Scope Boundaries

- **Services covered**: S3 public access, IAM console users without MFA, EC2 Security Group ingress on sensitive ports (`22`, `3389`, `3306`, `5432`, `6379`, `27017`, `1433`, `1521`, `5900`, `9200`, all-ports; `80`/`443` excluded by default), and EBS volume/snapshot encryption.
- **Scoring v1**: Single-resource and direct-attachment exposure context only; multi-hop attack-path reachability arrives in M4.
- **Terraform remediation floor**: Requires Terraform `>= 1.5.0` for native `import {}` blocks.
- **Compliance mappings**: Marked `(partial)` where a single technical check covers only part of an organizational control (e.g., SOC 2 `CC6.1`, ISO 27001 `A.8.20`).

## M2 (`v0.2.0`) Notes

- **Root account MFA / root access keys (`CS-AWS-IAM-002`, `CS-AWS-IAM-003`)**: LocalStack Community returns default zero root MFA metrics because root console authentication is out of scope locally; `CS-AWS-IAM-002` lowers confidence to `LOW` when `use_localstack=True`. Terraform cannot delete root access keys or enroll root MFA directly, so generated HCL emits an opt-in AWS Organizations SCP guardrail alongside manual Console/CLI steps.
- **KMS automatic rotation (`CS-AWS-KMS-001`)**: Skips AWS-managed keys (`KeyManager == "AWS"`), disabled/pending-deletion keys, and asymmetric/HMAC key specs (`SYMMETRIC_DEFAULT` only), matching AWS KMS support boundaries.
- **IaC AST patching**: Standalone `.tf` + `import {}` remediation ships in M2–M3; HCL repo line-level patching ships in M5 (`v0.5.0`).

## M3 (`v0.3.0`) Notes

- **Multi-account LocalStack / `organizations` emulation**: Organizations APIs are available in Moto / AWS; LocalStack Community defaults to single-account mode unless Organizations is enabled cleanly, and `discover_organization_accounts` safely falls back to the caller account with an `EvaluationIssue` if `organizations:ListAccounts` is unavailable.
- **Compliance coverage boundary**: CloudSentinel evaluates technical cloud configuration controls only. Controls marked `(partial)` require human/organizational evidence (incident response runbooks, HR onboarding, physical security) outside CSPM scanning.
- **Upcoming milestones**: Attack-path graph & IAM privilege-escalation engine ships in M4 (`v0.4.0`), and IaC AST patching in M5 (`v0.5.0`).

## M4 (`v0.4.0`) Notes

- **Bounded static graph heuristics**: Attack-path enumeration bounds simple paths (`cutoff=6` for toxic exposure chains, `cutoff=4` for IAM privilege escalation) to guarantee deterministic runtime on dense IAM graphs.
- **Policy conditions and SCPs**: Complex IAM policy `Condition` blocks (attribute tags, MFA age, session tags, AWS Organizations SCP ceilings) are treated conservatively—never marked impossible blindly—and degrade finding/path confidence to `MEDIUM` when mitigating conditions exist.
- **No Neo4j runtime dependency**: M4 builds and renders attack graphs directly via `networkx` and self-contained SVG HTML; optional Neo4j export remains deferred.

## M5 (`v0.5.0`) Notes

- **Complex HCL expressions**: `TerraformRepoParser` resolves static `var.<name>` defaults and `local.<name>` literals; dynamic expressions (`for_each`, external remote state outputs, Terraform Registry module tarballs) are not evaluated and emit `MEDIUM` confidence or fall back to `STANDALONE_IMPORT`.
- **Verification scope**: `sentinel verify` re-evaluates live cloud APIs read-only across affected services/regions to confirm closure, and marks targets `COULD_NOT_VERIFY` if `AccessDenied` or transient errors block re-evaluation.
- **No direct AWS write automation**: CloudSentinel patches Terraform `.tf` code (under explicit allow-list + approval gates) or opens GitHub/GitLab PR drafts (`dry_run=True` default); it never executes `terraform apply` or mutates live AWS accounts directly.

## M6 (`v0.6.0`) Notes

- **Dashboard & `/metrics` authentication**: Both `GET /` and `GET /metrics` enforce `Depends(auth_dep)` when auth is enabled; Prometheus scrapers and browsers require `X-API-Key` / `Authorization: Bearer` headers or explicit `--allow-no-auth` on local loopback dev servers.
- **ASFF/OCSF account masking**: Exported OCSF and ASFF JSON payloads mask 12-digit AWS account IDs by default (`********1234`) to prevent accidental secret/account leakage into artifacts.
- **Fargate deployment prerequisites**: `deploy/terraform/aws-scanner` requires caller-supplied private VPC `subnet_ids` and egress-only `security_group_ids` rather than provisioning duplicate VPC/NAT infrastructure.

## M8 (`v1.1.0`) Notes

- **Default scan service scope vs. `--all-services`**: `ScanScope.services` defaults to `CORE_AWS_SERVICES` (`s3`, `iam`, `ec2`, `ebs`, `kms`, `cloudtrail`) for fast zero-cost LocalStack Community compatibility. Use `sentinel scan --all-services` (or `--service rds`, `--service lambda`, etc.) when scanning real AWS accounts or Moto/expanded environments across all `15` supported services.
- **LocalStack Community coverage for M8 services**: RDS, GuardDuty, Config, and ELBv2 management APIs are Pro/limited in LocalStack Community `3.8.1`; collectors for these services are thoroughly tested against Moto and fail loud via `EvaluationIssue` if unavailable against a given emulator endpoint.
- **Standalone Neo4j Cypher export**: `sentinel attack-paths --format cypher` emits idempotent `MERGE` statements ready for `cypher-shell` / Neo4j Browser import without bundling a live database driver at runtime.

## M9–M17 (`v1.2.0` – `v1.9.0`) Multi-Cloud, Kubernetes, MCP & Remediation Notes

- **Kubernetes live cluster auth (`--provider k8s-cluster`)**: `KubernetesClusterCollector` fails closed against `user.exec` kubeconfig credential plugins (e.g., `aws eks get-token`) and `insecure-skip-tls-verify: true` for RCE/MITM safety (`ADR-0018`). Live clusters require short-lived static Bearer tokens or client-certificate contexts.
- **Helm & Kustomize offline rendering**: Disabled-by-default `--enable-alpha-plugins`, remote Helm repos, and post-renderers protect CI/local scans; charts relying on external cluster lookups (`lookup()` template function) fall back cleanly with `EvaluationIssue`.
- **Azure & GCP snapshot-based collection (`--provider azure`, `--provider gcp`)**: CloudSentinel inspects read-only JSON exports (`az resource list` / ARM Resource Graph for Azure, `gcloud asset export` / Cloud Asset Inventory for GCP) without bundling heavyweight live Azure/GCP Python SDKs. Both emit Checkov-clean Terraform (`>= 1.5`) / OpenTofu remediations, whereas `awscli` and `cloudformation` formats are scoped strictly to `CS-AWS-*` findings.
- **ECS & EKS LocalStack Community coverage**: `CS-AWS-ECS-001/002` and `CS-AWS-EKS-001/002` run against `ecs:DescribeTaskDefinition` and `eks:DescribeCluster`; EKS management APIs are Pro-only in LocalStack Community `3.8.1` and emit `EvaluationIssue` there while passing in Moto and real AWS.
- **MCP read-only boundary (`sentinel mcp serve`)**: Exposes immutable read-only tools (`get_score`, `list_findings`, `get_fix`, `explain_attack_path`) over local `--db` / `--from-json` snapshots only and never executes live cloud scans or filesystem edits.
