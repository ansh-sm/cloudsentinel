# CloudSentinel Lab Stack (INTENTIONALLY INSECURE)

> **WARNING:** This Terraform configuration intentionally creates insecure cloud resources (public S3 bucket, IAM user without MFA, open SSH/RDP/Postgres security group, unencrypted EBS volume and snapshot) alongside compliant counterparts for testing against **LocalStack Community**. Never deploy this stack to a real AWS account.

## Requirements

- Docker Desktop running
- Terraform `>= 1.5.0` (provided via `docker compose --profile tools run --rm terraform`)

## Usage

```bash
make lab-up
```

Note: LocalStack Community `3.8.1` does not implement `iam:ListMFADeviceTags` required by Terraform's `aws_iam_virtual_mfa_device`, so `make lab-up` runs `lab/enable_lab_mfa.py` right after `terraform apply` to create and attach the virtual MFA device for `cs-lab-bob-with-mfa`.

## Contents

| Domain | Vulnerable Resource(s) | Compliant Resource(s) |
|---|---|---|
| **S3** | `cs-lab-vuln-public-data` (explicit `false` PAB, `public-read` ACL, wildcard `GetObject` policy) | `cs-lab-compliant-private-data` (explicit `true` PAB, `private` ACL, TLS-only `Deny` policy) |
| **IAM** | `cs-lab-alice-no-mfa` (console login profile, no MFA) | `cs-lab-bob-with-mfa` (console login profile + enabled virtual MFA) |
| **EC2/SG** | `cs-lab-vuln-open-sg` (`0.0.0.0/0` on `22`, `3389`; `::/0` on `5432`) | `cs-lab-compliant-locked-sg` (`10.0.0.0/16` on `22`, `0.0.0.0/0` on `443` only) |
| **EBS** | `cs-lab-vuln-unencrypted-vol` + snapshot (`encrypted = false`) | `cs-lab-compliant-encrypted-vol` + snapshot (`encrypted = true`) |
