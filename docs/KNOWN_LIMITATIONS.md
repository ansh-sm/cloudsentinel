# Known Limitations

This document tracks verified emulator gaps, model assumptions, and scope boundaries across releases.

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
