# CloudSentinel Built-In Check Catalog

Auto-generated from Python & YAML rule definitions (`17` built-in checks).

| ID | Service | Severity | Category | Title | MITRE ATT&CK |
|---|---|---|---|---|---|
| `CS-AWS-CLOUDTRAIL-001` | `cloudtrail` | `HIGH` | `logging` | CloudTrail Multi-Region Logging or Log Validation Disabled | T1562.008 |
| `CS-AWS-EBS-001` | `ebs` | `MEDIUM` | `data_protection` | EBS volume or snapshot is unencrypted | T1530 |
| `CS-AWS-EC2-001` | `ec2` | `HIGH` | `network_exposure` | Security group allows unrestricted ingress on sensitive ports | T1190, T1133 |
| `CS-AWS-EC2-002` | `ec2` | `HIGH` | `compute` | EC2 Instance Metadata Service v1 (IMDSv1) Enabled | T1552.005 |
| `CS-AWS-EC2-003` | `ec2` | `MEDIUM` | `logging` | VPC Flow Logs Disabled | T1562.008 |
| `CS-AWS-IAM-001` | `iam` | `HIGH` | `identity_access` | IAM user with console access lacks MFA | T1078.004 |
| `CS-AWS-IAM-002` | `iam` | `CRITICAL` | `identity` | AWS Root Account MFA Not Enabled | T1078.004 |
| `CS-AWS-IAM-003` | `iam` | `CRITICAL` | `identity` | AWS Root Account Access Keys Present | T1078.004 |
| `CS-AWS-IAM-004` | `iam` | `MEDIUM` | `identity_access` | IAM User Access Key Older Than 90 Days | T1078.004 |
| `CS-AWS-IAM-005` | `iam` | `HIGH` | `identity_access` | IAM Policy Grants Wildcard Administrative Privileges (*:*) | T1078.004, T1098 |
| `CS-AWS-IAM-006` | `iam` | `HIGH` | `identity_access` | IAM Identity Holds Privilege-Escalation Permissions | T1078.004, T1098 |
| `CS-AWS-IAM-007` | `iam` | `MEDIUM` | `identity_access` | Dormant High-Privilege IAM User or Role (>90 Days Unused) | T1078.004 |
| `CS-AWS-KMS-001` | `kms` | `MEDIUM` | `encryption` | Customer-Managed KMS Key Rotation Disabled | T1552 |
| `CS-AWS-S3-001` | `s3` | `CRITICAL` | `data_exposure` | S3 bucket allows public access | T1530 |
| `CS-AWS-S3-002` | `s3` | `MEDIUM` | `encryption` | S3 Bucket Default Server-Side Encryption Disabled | T1530 |
| `CS-AWS-S3-003` | `s3` | `LOW` | `resilience` | S3 Bucket Versioning Disabled | T1485 |
| `CS-AWS-S3-004` | `s3` | `MEDIUM` | `data-protection` | S3 Bucket Policy Does Not Enforce TLS | T1040 |

## Detailed Check Reference

### `CS-AWS-CLOUDTRAIL-001` — CloudTrail Multi-Region Logging or Log Validation Disabled

- **Service / Severity**: `cloudtrail` / `HIGH`
- **Rationale**: CloudTrail records AWS API activity across regions. Without an active multi-region trail and log file integrity validation, attackers can operate undetected in unused regions or tamper with audit logs.

- **Required IAM Permissions**: `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`
- **Compliance Mappings**: AWS_FSBP: CloudTrail.1, CloudTrail.4, CIS_AWS_v3: 3.1, 3.2, ISO_27001: A.8.15 (partial), NIST_800_53: AU-2, AU-9, PCI_DSS_v4: 10.2.1 (partial), SOC2: CC7.2 (partial)
- **Known False-Positive Scenarios**: A secondary regional trail alongside an existing compliant multi-region organizational trail.

### `CS-AWS-EBS-001` — EBS volume or snapshot is unencrypted

- **Service / Severity**: `ebs` / `MEDIUM`
- **Rationale**: Unencrypted EBS volumes and snapshots store block data in plaintext at rest, risking exposure if snapshots are accidentally shared or backups are compromised.
- **Required IAM Permissions**: `ec2:GetEbsEncryptionByDefault`, `ec2:DescribeVolumes`, `ec2:DescribeSnapshots`
- **Compliance Mappings**: AWS_FSBP: EC2.7, CIS_AWS_v3: 2.2.1, ISO_27001: A.8.24 (partial), NIST_800_53: SC-28, PCI_DSS_v4: 3.5.1, SOC2: CC6.7 (partial)
- **Known False-Positive Scenarios**: Unattached/orphaned volume in 'available' state (flagged at MEDIUM confidence).; Snapshot backing a deliberately public AMI (tagged Public=true; LOW confidence).

### `CS-AWS-EC2-001` — Security group allows unrestricted ingress on sensitive ports

- **Service / Severity**: `ec2` / `HIGH`
- **Rationale**: Exposing administrative (SSH/RDP) or database ports or all-ports (-1) to 0.0.0.0/0 or ::/0 permits internet-wide brute-force, credential-stuffing, and service exploitation. Standard HTTP/HTTPS web ports (80/443) are intentionally excluded by default.
- **Required IAM Permissions**: `ec2:DescribeSecurityGroups`, `ec2:DescribeNetworkInterfaces`, `ec2:DescribeInstances`
- **Compliance Mappings**: AWS_FSBP: EC2.19, CIS_AWS_v3: 5.2, 5.3, ISO_27001: A.8.20 (partial), NIST_800_53: AC-4, SC-7, PCI_DSS_v4: 1.2.1, 1.3.1, SOC2: CC6.6 (partial)
- **Known False-Positive Scenarios**: Public web load balancers opening only ports 80/443 (excluded by default).; Security group is unattached to any ENI or instance (flagged at LOW confidence).; Security group is attached only to private-IP ENIs inside a private subnet (MEDIUM confidence).; Intentional SSH bastion host tagged Role=bastion (MEDIUM confidence; consider SSM).

### `CS-AWS-EC2-002` — EC2 Instance Metadata Service v1 (IMDSv1) Enabled

- **Service / Severity**: `ec2` / `HIGH`
- **Rationale**: IMDSv1 permits unauthenticated HTTP GET requests to 169.254.169.254 without a PUT session token, allowing SSRF vulnerabilities inside applications to directly steal attached IAM role credentials.

- **Required IAM Permissions**: `ec2:DescribeInstances`
- **Compliance Mappings**: AWS_FSBP: EC2.8, ISO_27001: A.8.5 (partial), NIST_800_53: AC-3, IA-2 (partial), SOC2: CC6.1 (partial)
- **Known False-Positive Scenarios**: Stopped instances cannot serve live SSRF metadata requests until started.

### `CS-AWS-EC2-003` — VPC Flow Logs Disabled

- **Service / Severity**: `ec2` / `MEDIUM`
- **Rationale**: VPC Flow Logs capture accepted and rejected IP traffic across network interfaces, providing essential forensic visibility for lateral movement, port scanning, and exfiltration detection.

- **Required IAM Permissions**: `ec2:DescribeVpcs`, `ec2:DescribeFlowLogs`
- **Compliance Mappings**: AWS_FSBP: EC2.6, CIS_AWS_v3: 3.9, ISO_27001: A.8.15 (partial), NIST_800_53: AU-2, AU-12, PCI_DSS_v4: 10.2.1 (partial), SOC2: CC7.2 (partial)
- **Known False-Positive Scenarios**: Unused AWS default VPCs with zero attached ENIs generate no traffic.

### `CS-AWS-IAM-001` — IAM user with console access lacks MFA

- **Service / Severity**: `iam` / `HIGH`
- **Rationale**: IAM users with AWS Management Console password access and no MFA device are vulnerable to credential stuffing, phishing, and password reuse attacks.
- **Required IAM Permissions**: `iam:ListUsers`, `iam:GetLoginProfile`, `iam:ListMFADevices`
- **Compliance Mappings**: AWS_FSBP: IAM.5, CIS_AWS_v3: 1.10, ISO_27001: A.8.5 (partial), NIST_800_53: IA-2, IA-2(1), PCI_DSS_v4: 8.4.2, SOC2: CC6.1 (partial)
- **Known False-Positive Scenarios**: Programmatic-only IAM users without a login profile (has_console_access=False).; Users authenticating exclusively via AWS IAM Identity Center (SSO) / external SAML IdP.; Documented break-glass emergency accounts tagged BreakGlass=true (flagged at LOW confidence).

### `CS-AWS-IAM-002` — AWS Root Account MFA Not Enabled

- **Service / Severity**: `iam` / `CRITICAL`
- **Rationale**: The AWS account root user possesses unrestricted privileges across every service and billing control. Operating without hardware or virtual MFA exposes the entire account to single-factor credential compromise.

- **Required IAM Permissions**: `iam:GetAccountSummary`
- **Compliance Mappings**: AWS_FSBP: IAM.9, CIS_AWS_v3: 1.5, ISO_27001: A.8.5 (partial), NIST_800_53: IA-2(1), PCI_DSS_v4: 8.4.2 (partial), SOC2: CC6.1 (partial)
- **Known False-Positive Scenarios**: LocalStack Community emulator accounts report AccountMFAEnabled=0 because AWS root MFA enrollment is out of scope locally.

### `CS-AWS-IAM-003` — AWS Root Account Access Keys Present

- **Service / Severity**: `iam` / `CRITICAL`
- **Rationale**: Active programmatic access keys for the AWS root user bypass least-privilege role assumption and cannot be restricted by IAM policies or SCPs in the management account.

- **Required IAM Permissions**: `iam:GetAccountSummary`
- **Compliance Mappings**: AWS_FSBP: IAM.4, CIS_AWS_v3: 1.4, ISO_27001: A.8.2 (partial), NIST_800_53: AC-6, SOC2: CC6.3 (partial)
- **Known False-Positive Scenarios**: None recommended; replace root access keys with short-lived IAM Identity Center or assumed role credentials.

### `CS-AWS-IAM-004` — IAM User Access Key Older Than 90 Days

- **Service / Severity**: `iam` / `MEDIUM`
- **Rationale**: Long-lived static IAM access keys increase the blast radius and dwell time if developer workstations, CI runners, or .env files are compromised. Rotate keys <= 90 days or move to short-lived IAM roles / OIDC.
- **Required IAM Permissions**: `iam:ListUsers`, `iam:ListAccessKeys`
- **Compliance Mappings**: CIS_AWS_v3: 1.14, NIST_800_53: AC-2, IA-5, PCI_DSS_v4: 8.3.9 (partial), SOC2: CC6.2
- **Known False-Positive Scenarios**: Inactive access keys (Status=Inactive) cannot authenticate and are excluded.; Dedicated CI/CD service accounts without console access tagged Purpose=ci (LOW confidence).

### `CS-AWS-IAM-005` — IAM Policy Grants Wildcard Administrative Privileges (*:*)

- **Service / Severity**: `iam` / `HIGH`
- **Rationale**: Customer-managed or inline IAM policies granting Effect=Allow with Action '*' (or '*:*') on Resource '*' violate least privilege and allow full account takeover.
- **Required IAM Permissions**: `iam:ListPolicies`, `iam:GetPolicyVersion`, `iam:ListUserPolicies`
- **Compliance Mappings**: AWS_FSBP: IAM.1, CIS_AWS_v3: 1.16, NIST_800_53: AC-6, SOC2: CC6.3
- **Known False-Positive Scenarios**: Unattached customer-managed policies (AttachmentCount=0) carry lower immediate risk (MEDIUM confidence).; Wildcard statements gated by strict Condition constraints such as aws:PrincipalOrgID (MEDIUM confidence).

### `CS-AWS-IAM-006` — IAM Identity Holds Privilege-Escalation Permissions

- **Service / Severity**: `iam` / `HIGH`
- **Rationale**: IAM users or roles holding combinations such as iam:PassRole + compute creation, iam:Attach*Policy, iam:CreatePolicyVersion, or iam:UpdateAssumeRolePolicy can escalate themselves to full administrative privileges in the AWS account.
- **Required IAM Permissions**: `iam:ListUsers`, `iam:ListRoles`, `iam:ListAttachedUserPolicies`, `iam:ListAttachedRolePolicies`, `iam:GetPolicy`, `iam:GetPolicyVersion`
- **Compliance Mappings**: AWS_FSBP: IAM.1 (partial), CIS_AWS_v3: 1.16 (partial), ISO_27001: A.8.2 (partial), NIST_800_53: AC-6, AC-6(1), PCI_DSS_v4: 7.2.2 (partial), SOC2: CC6.3 (partial)
- **Known False-Positive Scenarios**: Deployment/infrastructure automation roles scoped via Condition keys such as iam:PassedToService or Permission Boundaries (flagged at MEDIUM confidence).

### `CS-AWS-IAM-007` — Dormant High-Privilege IAM User or Role (>90 Days Unused)

- **Service / Severity**: `iam` / `MEDIUM`
- **Rationale**: High-privilege IAM users and roles that have not authenticated or been assumed in over 90 days represent stale attack surface that should be down-scoped or retired.
- **Required IAM Permissions**: `iam:ListUsers`, `iam:ListRoles`, `iam:GetAccessKeyLastUsed`
- **Compliance Mappings**: AWS_FSBP: IAM.8 (partial), CIS_AWS_v3: 1.12, ISO_27001: A.8.2 (partial), NIST_800_53: AC-2(3), AC-6, SOC2: CC6.2 (partial)
- **Known False-Positive Scenarios**: Disaster-recovery or break-glass roles intentionally kept inactive (>90d); always flagged at MEDIUM confidence because IAM LastUsed lacks action granularity.

### `CS-AWS-KMS-001` — Customer-Managed KMS Key Rotation Disabled

- **Service / Severity**: `kms` / `MEDIUM`
- **Rationale**: Enabling annual automatic key rotation on symmetric customer-managed KMS keys limits the volume of ciphertext encrypted under a single key version without re-encrypting existing data or breaking apps.

- **Required IAM Permissions**: `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyRotationStatus`
- **Compliance Mappings**: AWS_FSBP: KMS.4, CIS_AWS_v3: 3.8, ISO_27001: A.8.24 (partial), NIST_800_53: SC-12, PCI_DSS_v4: 3.6.4 (partial)
- **Known False-Positive Scenarios**: Imported key material or asymmetric/HMAC keys do not support AWS automatic key rotation.

### `CS-AWS-S3-001` — S3 bucket allows public access

- **Service / Severity**: `s3` / `CRITICAL`
- **Rationale**: Publicly readable or writable S3 buckets expose sensitive data or allow unauthorized object tampering. Exposure requires inspecting bucket ACLs, bucket policy conditions, bucket-level Public Access Block, and account-level Public Access Block together.
- **Required IAM Permissions**: `s3:ListAllMyBuckets`, `s3:GetBucketAcl`, `s3:GetBucketPolicy`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketWebsite`, `s3:GetAccountPublicAccessBlock`
- **Compliance Mappings**: AWS_FSBP: S3.2, S3.8, CIS_AWS_v3: 2.1.4, ISO_27001: A.8.20 (partial), NIST_800_53: AC-3, SC-7, PCI_DSS_v4: 1.3.1, SOC2: CC6.1 (partial), CC6.6 (partial)
- **Known False-Positive Scenarios**: Bucket is an intentional static website (GetBucketWebsite configured).; Bucket policy has Principal '*' but restricts access via aws:SourceVpc, aws:SourceVpce, aws:PrincipalOrgID, aws:SourceArn (CloudFront OAC), or corporate CIDR.; Public ACL or policy is neutralized by bucket-level or account-level Public Access Block.; Bucket policy uses weak/ambiguous conditions (aws:Referer, s3:prefix); flagged with reduced MEDIUM confidence.

### `CS-AWS-S3-002` — S3 Bucket Default Server-Side Encryption Disabled

- **Service / Severity**: `s3` / `MEDIUM`
- **Rationale**: S3 buckets without an explicit default server-side encryption configuration risk storing objects unencrypted if clients omit x-amz-server-side-encryption headers (primarily affects legacy buckets and emulated environments).

- **Required IAM Permissions**: `s3:GetBucketEncryption`
- **Compliance Mappings**: AWS_FSBP: S3.4, CIS_AWS_v3: 2.1.1 (partial), ISO_27001: A.8.24 (partial), NIST_800_53: SC-28, PCI_DSS_v4: 3.5.1 (partial), SOC2: CC6.1 (partial)
- **Known False-Positive Scenarios**: Bucket stores intentionally public website assets where encryption adds no confidentiality control.

### `CS-AWS-S3-003` — S3 Bucket Versioning Disabled

- **Service / Severity**: `s3` / `LOW`
- **Rationale**: Object versioning protects against accidental overwrites, deletions, and ransomware encryption attacks by preserving immutable object versions and enabling point-in-time recovery.

- **Required IAM Permissions**: `s3:GetBucketVersioning`
- **Compliance Mappings**: AWS_FSBP: S3.14, CIS_AWS_v3: 2.1.3 (partial), ISO_27001: A.8.13 (partial), NIST_800_53: CP-9, SOC2: A1.2 (partial)
- **Known False-Positive Scenarios**: Ephemeral scratch or build-cache buckets tagged for short retention intentionally disable versioning to avoid storage bloat.

### `CS-AWS-S3-004` — S3 Bucket Policy Does Not Enforce TLS

- **Service / Severity**: `s3` / `MEDIUM`
- **Rationale**: Without an explicit Deny policy matching aws:SecureTransport == false, misconfigured clients may send plaintext HTTP requests or unencrypted pre-signed URLs over untrusted networks.

- **Required IAM Permissions**: `s3:GetBucketPolicy`
- **Compliance Mappings**: AWS_FSBP: S3.5, CIS_AWS_v3: 2.1.2, ISO_27001: A.8.24 (partial), NIST_800_53: SC-8, PCI_DSS_v4: 4.2.1 (partial), SOC2: CC6.7 (partial)
- **Known False-Positive Scenarios**: Buckets restricted to CloudFront OAC or static HTTP websites enforce TLS at the CDN/edge layer.
