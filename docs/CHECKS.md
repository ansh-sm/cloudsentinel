# CloudSentinel Built-In Check Catalog

Auto-generated from Python & YAML rule definitions (`66` built-in checks).

| ID | Service | Severity | Category | Title | MITRE ATT&CK |
|---|---|---|---|---|---|
| `CS-AWS-APIGW-001` | `apigateway` | `HIGH` | `network_exposure` | Public API Gateway Stage Lacks WAFv2 Protection or Access Logging | T1190 |
| `CS-AWS-CLOUDFRONT-001` | `cloudfront` | `HIGH` | `encryption` | CloudFront Distribution Permits Unencrypted HTTP Traffic | T1040, T1557 |
| `CS-AWS-CLOUDFRONT-002` | `cloudfront` | `HIGH` | `encryption` | CloudFront Distribution Allows Legacy TLS (< 1.2) Policy | T1040, T1557 |
| `CS-AWS-CLOUDTRAIL-001` | `cloudtrail` | `HIGH` | `logging` | CloudTrail Multi-Region Logging or Log Validation Disabled | T1562.008 |
| `CS-AWS-CONFIG-001` | `config` | `MEDIUM` | `logging` | AWS Config Not Enabled or Not Recording in Region | T1562.008 |
| `CS-AWS-DYNAMODB-001` | `dynamodb` | `MEDIUM` | `recovery` | DynamoDB Table Point-in-Time Recovery (PITR) Disabled | T1485 |
| `CS-AWS-DYNAMODB-002` | `dynamodb` | `LOW` | `encryption` | DynamoDB Table Uses Default AWS-Owned Encryption Instead of Customer-Managed KMS Key | T1530 |
| `CS-AWS-EBS-001` | `ebs` | `MEDIUM` | `data_protection` | EBS volume or snapshot is unencrypted | T1530 |
| `CS-AWS-EC2-001` | `ec2` | `HIGH` | `network_exposure` | Security group allows unrestricted ingress on sensitive ports | T1190, T1133 |
| `CS-AWS-EC2-002` | `ec2` | `HIGH` | `compute` | EC2 Instance Metadata Service v1 (IMDSv1) Enabled | T1552.005 |
| `CS-AWS-EC2-003` | `ec2` | `MEDIUM` | `logging` | VPC Flow Logs Disabled | T1562.008 |
| `CS-AWS-EC2-004` | `ec2` | `HIGH` | `network_exposure` | Running EC2 Instance Has Public IPv4 Exposed via Permissive Security Group | T1190, T1133 |
| `CS-AWS-ECR-001` | `ecr` | `MEDIUM` | `container_security` | ECR Repository Lacks Tag Immutability or Scan-on-Push | T1525, T1195.002 |
| `CS-AWS-ECR-002` | `ecr` | `HIGH` | `exposure` | ECR Repository Policy Permits Public Access | T1190, T1530 |
| `CS-AWS-ECS-001` | `ecs` | `HIGH` | `container_security` | ECS Task Definition Uses Privileged Container | T1611 |
| `CS-AWS-ECS-002` | `ecs` | `HIGH` | `secrets` | ECS Task Definition Passes Secrets in Plaintext Environment Variables | T1552.001 |
| `CS-AWS-EKS-001` | `eks` | `HIGH` | `network_exposure` | EKS Cluster API Endpoint Publicly Accessible From 0.0.0.0/0 | T1190 |
| `CS-AWS-EKS-002` | `eks` | `MEDIUM` | `logging_monitoring` | EKS Control-Plane Audit and Authenticator Logging Disabled | T1562.008 |
| `CS-AWS-ELB-001` | `elbv2` | `MEDIUM` | `data_protection` | Application Load Balancer HTTP Listener Lacks HTTPS Redirect | T1040 |
| `CS-AWS-ELB-002` | `elbv2` | `HIGH` | `encryption` | Load Balancer Uses Deprecated TLS Security Policy (< TLS 1.2) | T1040, T1557 |
| `CS-AWS-GUARDDUTY-001` | `guardduty` | `MEDIUM` | `threat_detection` | Amazon GuardDuty Not Enabled in Region | T1562.001 |
| `CS-AWS-IAM-001` | `iam` | `HIGH` | `identity_access` | IAM user with console access lacks MFA | T1078.004 |
| `CS-AWS-IAM-002` | `iam` | `CRITICAL` | `identity` | AWS Root Account MFA Not Enabled | T1078.004 |
| `CS-AWS-IAM-003` | `iam` | `CRITICAL` | `identity` | AWS Root Account Access Keys Present | T1078.004 |
| `CS-AWS-IAM-004` | `iam` | `MEDIUM` | `identity_access` | IAM User Access Key Older Than 90 Days | T1078.004 |
| `CS-AWS-IAM-005` | `iam` | `HIGH` | `identity_access` | IAM Policy Grants Wildcard Administrative Privileges (*:*) | T1078.004, T1098 |
| `CS-AWS-IAM-006` | `iam` | `HIGH` | `identity_access` | IAM Identity Holds Privilege-Escalation Permissions | T1078.004, T1098 |
| `CS-AWS-IAM-007` | `iam` | `MEDIUM` | `identity_access` | Dormant High-Privilege IAM User or Role (>90 Days Unused) | T1078.004 |
| `CS-AWS-KMS-001` | `kms` | `MEDIUM` | `encryption` | Customer-Managed KMS Key Rotation Disabled | T1552 |
| `CS-AWS-LAMBDA-001` | `lambda` | `HIGH` | `exposure` | Lambda Function URL Allows Unauthenticated Public Access | T1190 |
| `CS-AWS-LAMBDA-002` | `lambda` | `HIGH` | `identity_access` | Lambda Execution Role Grants Administrative or Privilege-Escalation Rights | T1078.004, T1098 |
| `CS-AWS-LOGS-001` | `logs` | `LOW` | `governance` | CloudWatch Log Group Missing Retention Policy | T1562 |
| `CS-AWS-LOGS-002` | `logs` | `MEDIUM` | `encryption` | CloudWatch Log Group Not Encrypted With Customer-Managed KMS Key | T1530 |
| `CS-AWS-ORG-001` | `organizations` | `MEDIUM` | `governance` | AWS Organizations Lacks Custom Preventive SCP Deny Guardrails | T1078.004 |
| `CS-AWS-RDS-001` | `rds` | `CRITICAL` | `network_exposure` | RDS DB Instance Is Publicly Accessible | T1190, T1530 |
| `CS-AWS-RDS-002` | `rds` | `HIGH` | `encryption` | RDS DB Instance Storage Encryption Disabled | T1530 |
| `CS-AWS-RDS-003` | `rds` | `MEDIUM` | `resilience` | RDS Automated Backups Disabled | T1485 |
| `CS-AWS-RDS-004` | `rds` | `MEDIUM` | `resilience` | RDS Deletion Protection Disabled | T1485 |
| `CS-AWS-ROUTE53-001` | `route53` | `MEDIUM` | `network_exposure` | Route 53 Public CNAME Points to External Service Target (Subdomain Takeover Risk) | T1584.001 |
| `CS-AWS-S3-001` | `s3` | `CRITICAL` | `data_exposure` | S3 bucket allows public access | T1530 |
| `CS-AWS-S3-002` | `s3` | `MEDIUM` | `encryption` | S3 Bucket Default Server-Side Encryption Disabled | T1530 |
| `CS-AWS-S3-003` | `s3` | `LOW` | `resilience` | S3 Bucket Versioning Disabled | T1485 |
| `CS-AWS-S3-004` | `s3` | `MEDIUM` | `data-protection` | S3 Bucket Policy Does Not Enforce TLS | T1040 |
| `CS-AWS-S3-005` | `s3` | `LOW` | `logging` | S3 Bucket Server Access Logging Disabled | T1562.008 |
| `CS-AWS-SECRETS-001` | `secretsmanager` | `MEDIUM` | `secrets` | Secrets Manager Automatic Rotation Disabled | T1552.001 |
| `CS-AWS-SNS-001` | `sns` | `HIGH` | `exposure` | SNS Topic Policy Permits Public Access | T1530, T1190 |
| `CS-AWS-SQS-001` | `sqs` | `HIGH` | `exposure` | SQS Queue Policy Permits Public Access | T1530, T1190 |
| `CS-AWS-SSM-001` | `ssm` | `HIGH` | `secrets` | Secret-Named SSM Parameter Stored as Plaintext String | T1552.001 |
| `CS-AWS-VPC-001` | `ec2` | `HIGH` | `network_exposure` | VPC Network ACL Permits Unrestricted Ingress on Sensitive Ports | T1190 |
| `CS-AWS-WAF-001` | `wafv2` | `MEDIUM` | `network_exposure` | AWS WAFv2 WebACL Has No Rules or Zero Associated Endpoints | T1190 |
| `CS-AZ-KEYVAULT-001` | `keyvault` | `MEDIUM` | `recovery` | Azure Key Vault Missing Soft-Delete or Purge Protection | T1485 |
| `CS-AZ-NSG-001` | `network` | `HIGH` | `network` | Azure Network Security Group Open to Internet on Sensitive Ports | T1190, T1021 |
| `CS-AZ-STORAGE-001` | `storage` | `HIGH` | `exposure` | Azure Storage Account Allows Public Blob Access | T1530 |
| `CS-AZ-STORAGE-002` | `storage` | `HIGH` | `encryption` | Azure Storage Account Allows Plaintext HTTP or Legacy TLS (< 1.2) | T1040, T1557 |
| `CS-GCP-FIREWALL-001` | `compute` | `HIGH` | `network_exposure` | GCP VPC Firewall Allows Sensitive Ports From Public Internet | T1190 |
| `CS-GCP-GCS-001` | `storage` | `CRITICAL` | `exposure` | GCS Bucket Publicly Accessible via IAM Policy | T1530 |
| `CS-GCP-GCS-002` | `storage` | `MEDIUM` | `access_control` | GCS Bucket Lacks Uniform Bucket-Level Access | T1530 |
| `CS-GCP-SQL-001` | `sql` | `HIGH` | `database_security` | Cloud SQL Instance Uses Open Public IP or Lacks SSL Enforcement | T1190, T1557 |
| `CS-K8S-001` | `k8s-workload` | `CRITICAL` | `compute` | Kubernetes Container Allows Privileged Mode or Privilege Escalation | T1611, T1068 |
| `CS-K8S-002` | `k8s-workload` | `HIGH` | `compute` | Kubernetes Workload May Run as Root (UID 0) | T1611 |
| `CS-K8S-003` | `k8s-workload` | `HIGH` | `compute` | Kubernetes Workload Shares Host Namespace or Mounts hostPath | T1611 |
| `CS-K8S-004` | `k8s-rbac` | `CRITICAL` | `identity_access` | Kubernetes RBAC Grants Wildcard Privileges or cluster-admin Access | T1078, T1098 |
| `CS-K8S-005` | `k8s-network` | `HIGH` | `network_exposure` | Kubernetes Service or Ingress Exposes Unencrypted or Unsegmented Traffic | T1190, T1040 |
| `CS-K8S-006` | `k8s-workload` | `MEDIUM` | `resilience` | Kubernetes Container Lacks Resource Limits or Uses Mutable :latest Image | T1496, T1525 |
| `CS-K8S-007` | `k8s-workload` | `MEDIUM` | `identity_access` | Kubernetes Workload Automounts ServiceAccount Token | T1552.001, T1078 |
| `CS-K8S-009` | `k8s-workload` | `MEDIUM` | `compute` | Kubernetes Container Does Not Drop ALL Linux Capabilities | T1611, T1068 |

## Detailed Check Reference

### `CS-AWS-APIGW-001` — Public API Gateway Stage Lacks WAFv2 Protection or Access Logging

- **Service / Severity**: `apigateway` / `HIGH`
- **Rationale**: Public API Gateway REST stages without an attached AWS WAFv2 WebACL or access logging leave endpoints exposed to automated scraping, injection payloads, and blind incident investigations.

- **Required IAM Permissions**: `apigateway:GET`
- **Compliance Mappings**: AWS_FSBP: APIGateway.1, APIGateway.2, ISO_27001: A.8.20, NIST_800_53: AU-12, SC-7, PCI_DSS_v4: 6.4.2 (partial), SOC2: CC6.6, CC7.2
- **Known False-Positive Scenarios**: APIs fronted by a CloudFront distribution with edge WAFv2 and CloudFront access logs.

### `CS-AWS-CLOUDFRONT-001` — CloudFront Distribution Permits Unencrypted HTTP Traffic

- **Service / Severity**: `cloudfront` / `HIGH`
- **Rationale**: Configuring a CloudFront cache behavior with ViewerProtocolPolicy set to allow-all exposes viewer requests, cookies, and session tokens to interception over plaintext HTTP.

- **Required IAM Permissions**: `cloudfront:ListDistributions`
- **Compliance Mappings**: AWS_FSBP: CloudFront.3, ISO_27001: A.8.24, NIST_800_53: SC-8, PCI_DSS_v4: 4.2.1, SOC2: CC6.7
- **Known False-Positive Scenarios**: Dedicated .well-known/acme-challenge/* path behaviors serving ACME HTTP-01 tokens.

### `CS-AWS-CLOUDFRONT-002` — CloudFront Distribution Allows Legacy TLS (< 1.2) Policy

- **Service / Severity**: `cloudfront` / `HIGH`
- **Rationale**: Allowing SSLv3, TLS 1.0, or TLS 1.1 on CloudFront viewer certificates exposes edge connections to known protocol downgrade and padding oracle weaknesses.

- **Required IAM Permissions**: `cloudfront:ListDistributions`
- **Compliance Mappings**: AWS_FSBP: CloudFront.9, ISO_27001: A.8.24, NIST_800_53: SC-8, PCI_DSS_v4: 4.2.1
- **Known False-Positive Scenarios**: Distribution intentionally serving *.cloudfront.net default TLS without custom ACM certificate.

### `CS-AWS-CLOUDTRAIL-001` — CloudTrail Multi-Region Logging or Log Validation Disabled

- **Service / Severity**: `cloudtrail` / `HIGH`
- **Rationale**: CloudTrail records AWS API activity across regions. Without an active multi-region trail and log file integrity validation, attackers can operate undetected in unused regions or tamper with audit logs.

- **Required IAM Permissions**: `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`
- **Compliance Mappings**: AWS_FSBP: CloudTrail.1, CloudTrail.4, CIS_AWS_v3: 3.1, 3.2, ISO_27001: A.8.15 (partial), NIST_800_53: AU-2, AU-9, PCI_DSS_v4: 10.2.1 (partial), SOC2: CC7.2 (partial)
- **Known False-Positive Scenarios**: A secondary regional trail alongside an existing compliant multi-region organizational trail.

### `CS-AWS-CONFIG-001` — AWS Config Not Enabled or Not Recording in Region

- **Service / Severity**: `config` / `MEDIUM`
- **Rationale**: Without an active AWS Config recorder, infrastructure configuration changes lack a historical compliance timeline and drift audit trail.

- **Required IAM Permissions**: `config:DescribeConfigurationRecorders`, `config:DescribeConfigurationRecorderStatus`
- **Compliance Mappings**: AWS_FSBP: Config.1, CIS_AWS_v3: 3.5, ISO_27001: A.8.15 (partial), NIST_800_53: CM-8, AU-6, PCI_DSS_v4: 10.2.1 (partial), SOC2: CC7.1
- **Known False-Positive Scenarios**: Unused AWS regions where an Organization SCP denies workload creation.

### `CS-AWS-DYNAMODB-001` — DynamoDB Table Point-in-Time Recovery (PITR) Disabled

- **Service / Severity**: `dynamodb` / `MEDIUM`
- **Rationale**: Point-in-Time Recovery protects DynamoDB tables against accidental writes or deletes by maintaining continuous backups with per-second granularity for the last 35 days.

- **Required IAM Permissions**: `dynamodb:ListTables`, `dynamodb:DescribeContinuousBackups`
- **Compliance Mappings**: AWS_FSBP: DynamoDB.2, ISO_27001: A.8.13, NIST_800_53: CP-9, PCI_DSS_v4: 12.10.1 (partial), SOC2: A1.2 (partial)
- **Known False-Positive Scenarios**: Ephemeral cache or rebuildable scratch tables with scheduled on-demand backups.

### `CS-AWS-DYNAMODB-002` — DynamoDB Table Uses Default AWS-Owned Encryption Instead of Customer-Managed KMS Key

- **Service / Severity**: `dynamodb` / `LOW`
- **Rationale**: While DynamoDB encrypts all data at rest using AWS-owned keys by default, using a customer-managed KMS key enables explicit key rotation, IAM key policies, and CloudTrail auditability.

- **Required IAM Permissions**: `dynamodb:ListTables`, `dynamodb:DescribeTable`
- **Compliance Mappings**: AWS_FSBP: DynamoDB.1 (partial), ISO_27001: A.8.24 (partial), NIST_800_53: SC-12, PCI_DSS_v4: 3.5.1 (partial)
- **Known False-Positive Scenarios**: AWS-owned default encryption satisfies baseline workloads without CMK key-policy governance requirements.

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

### `CS-AWS-EC2-004` — Running EC2 Instance Has Public IPv4 Exposed via Permissive Security Group

- **Service / Severity**: `ec2` / `HIGH`
- **Rationale**: Combining a directly attached public IPv4 address with a security group opening management or database ports to 0.0.0.0/0 places the EC2 compute host directly in internet attack paths instead of behind an ALB, NAT gateway, or SSM Session Manager.
- **Required IAM Permissions**: `ec2:DescribeInstances`, `ec2:DescribeSecurityGroups`
- **Compliance Mappings**: AWS_FSBP: EC2.9, ISO_27001: A.8.20, NIST_800_53: SC-7, PCI_DSS_v4: 1.3.1, SOC2: CC6.6
- **Known False-Positive Scenarios**: Public web instances whose attached SGs expose only HTTP/HTTPS 80/443 are ignored.; Dedicated bastion hosts tagged Role=bastion are flagged at LOW confidence.

### `CS-AWS-ECR-001` — ECR Repository Lacks Tag Immutability or Scan-on-Push

- **Service / Severity**: `ecr` / `MEDIUM`
- **Rationale**: Mutable ECR image tags allow an attacker or compromised CI job to overwrite deployed tags (such as v1.2 or latest), while disabled scan-on-push leaves known OS/package CVEs undetected at push time.

- **Required IAM Permissions**: `ecr:DescribeRepositories`
- **Compliance Mappings**: AWS_FSBP: ECR.1, ECR.2, ISO_27001: A.8.8, NIST_800_53: SI-7, RA-5, PCI_DSS_v4: 6.3.2 (partial), SOC2: CC7.1
- **Known False-Positive Scenarios**: Development repositories deliberately re-pushing :latest or using Amazon Inspector enhanced registry scanning instead of basic scan-on-push.

### `CS-AWS-ECR-002` — ECR Repository Policy Permits Public Access

- **Service / Severity**: `ecr` / `HIGH`
- **Rationale**: An ECR private repository policy allowing Principal "*" without OrgID or account restrictions can expose proprietary container images, secrets, or pull/push rights.

- **Required IAM Permissions**: `ecr:DescribeRepositories`, `ecr:GetRepositoryPolicy`
- **Compliance Mappings**: AWS_FSBP: ECR.3 (partial), ISO_27001: A.8.20 (partial), NIST_800_53: AC-3, PCI_DSS_v4: 1.2.1 (partial), SOC2: CC6.6
- **Known False-Positive Scenarios**: Public open-source container images intentionally distributed via private ECR with policy Conditions.

### `CS-AWS-ECS-001` — ECS Task Definition Uses Privileged Container

- **Service / Severity**: `ecs` / `HIGH`
- **Rationale**: Containers launched with privileged=true disable Linux kernel isolation and gain near-root capabilities on the underlying ECS container host, enabling container escape if compromised.

- **Required IAM Permissions**: `ecs:ListTaskDefinitions`, `ecs:DescribeTaskDefinition`
- **Compliance Mappings**: AWS_FSBP: ECS.4, CIS_AWS_v3: 5.1 (partial), ISO_27001: A.8.9, NIST_800_53: AC-6, CM-7, PCI_DSS_v4: 2.2.4 (partial), SOC2: CC6.1
- **Known False-Positive Scenarios**: Legacy EC2-backed CI build runners or host-level security agents explicitly requiring kernel capabilities.

### `CS-AWS-ECS-002` — ECS Task Definition Passes Secrets in Plaintext Environment Variables

- **Service / Severity**: `ecs` / `HIGH`
- **Rationale**: Secret-bearing environment variable names placed in containerDefinitions.environment are readable via DescribeTaskDefinition, ECS Console, and CloudTrail metadata rather than injected securely at runtime.

- **Required IAM Permissions**: `ecs:ListTaskDefinitions`, `ecs:DescribeTaskDefinition`
- **Compliance Mappings**: AWS_FSBP: ECS.11 (partial), ISO_27001: A.8.24, NIST_800_53: IA-5, SC-28, PCI_DSS_v4: 3.5.1 (partial), SOC2: CC6.1
- **Known False-Positive Scenarios**: Non-sensitive feature flags or secret reference names whose values contain non-secret pointers.

### `CS-AWS-EKS-001` — EKS Cluster API Endpoint Publicly Accessible From 0.0.0.0/0

- **Service / Severity**: `eks` / `HIGH`
- **Rationale**: Exposing the Kubernetes control-plane API endpoint to 0.0.0.0/0 allows internet attackers to probe cluster APIs, brute-force RBAC/tokens, and exploit Kubernetes API server vulnerabilities.

- **Required IAM Permissions**: `eks:ListClusters`, `eks:DescribeCluster`
- **Compliance Mappings**: AWS_FSBP: EKS.1, CIS_AWS_v3: 4.1 (partial), ISO_27001: A.8.20, NIST_800_53: AC-3, SC-7, PCI_DSS_v4: 1.3.1 (partial), SOC2: CC6.6
- **Known False-Positive Scenarios**: Intentionally public GitOps/CI endpoints protected by short-lived OIDC/IAM auth and strict CIDR allowlists.

### `CS-AWS-EKS-002` — EKS Control-Plane Audit and Authenticator Logging Disabled

- **Service / Severity**: `eks` / `MEDIUM`
- **Rationale**: Without EKS control-plane audit and authenticator logs enabled, Kubernetes API requests, RBAC escalations, and pod exec sessions leave no forensic trail in CloudWatch Logs.

- **Required IAM Permissions**: `eks:ListClusters`, `eks:DescribeCluster`
- **Compliance Mappings**: AWS_FSBP: EKS.8 (partial), ISO_27001: A.8.15, NIST_800_53: AU-2, AU-12, PCI_DSS_v4: 10.2.1 (partial), SOC2: CC7.2
- **Known False-Positive Scenarios**: Ephemeral developer test clusters collecting audit telemetry exclusively through in-cluster agents.

### `CS-AWS-ELB-001` — Application Load Balancer HTTP Listener Lacks HTTPS Redirect

- **Service / Severity**: `elbv2` / `MEDIUM`
- **Rationale**: Plaintext HTTP ALB listeners serving application traffic instead of redirecting to HTTPS expose session tokens, credentials, and API payloads to passive eavesdropping.
- **Required IAM Permissions**: `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeListeners`
- **Compliance Mappings**: AWS_FSBP: ELB.1, CIS_AWS_v3: 2.1.2 (partial), ISO_27001: A.8.24, NIST_800_53: SC-8, PCI_DSS_v4: 4.2.1, SOC2: CC6.7
- **Known False-Positive Scenarios**: Port 80 listener with a 301/302 redirect action to HTTPS (excluded automatically).; Internal-only ALBs behind an encrypted service mesh or VPN (MEDIUM confidence).

### `CS-AWS-ELB-002` — Load Balancer Uses Deprecated TLS Security Policy (< TLS 1.2)

- **Service / Severity**: `elbv2` / `HIGH`
- **Rationale**: SSL/TLS security policies supporting TLS 1.0 or TLS 1.1 remain vulnerable to protocol downgrade attacks (BEAST, POODLE) and violate modern PCI/NIST mandates.
- **Required IAM Permissions**: `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeListeners`
- **Compliance Mappings**: AWS_FSBP: ELB.3, ELB.8, ISO_27001: A.8.24, NIST_800_53: SC-8, SC-13, PCI_DSS_v4: 4.2.1, SOC2: CC6.7
- **Known False-Positive Scenarios**: Internal ALBs isolated from the internet serving legacy telemetry clients (MEDIUM).

### `CS-AWS-GUARDDUTY-001` — Amazon GuardDuty Not Enabled in Region

- **Service / Severity**: `guardduty` / `MEDIUM`
- **Rationale**: Amazon GuardDuty analyzes CloudTrail, VPC Flow Logs, and DNS logs for active compromises, credential exfiltration, and anomalous API activity.

- **Required IAM Permissions**: `guardduty:ListDetectors`, `guardduty:GetDetector`
- **Compliance Mappings**: AWS_FSBP: GuardDuty.1, ISO_27001: A.8.16, NIST_800_53: SI-4, PCI_DSS_v4: 11.5.1 (partial), SOC2: CC7.2
- **Known False-Positive Scenarios**: Accounts using an equivalent third-party cloud detection platform or SCP-locked unused regions.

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

### `CS-AWS-LAMBDA-001` — Lambda Function URL Allows Unauthenticated Public Access

- **Service / Severity**: `lambda` / `HIGH`
- **Rationale**: Lambda Function URLs configured with AuthType=NONE expose an internet-reachable HTTPS endpoint with zero IAM authentication, enabling abuse, denial-of-wallet, and unauthorized backend execution unless cryptographically verified in code.
- **Required IAM Permissions**: `lambda:ListFunctions`, `lambda:GetFunctionUrlConfig`
- **Compliance Mappings**: AWS_FSBP: Lambda.1, ISO_27001: A.8.5, NIST_800_53: AC-3, IA-2, PCI_DSS_v4: 8.3.1 (partial), SOC2: CC6.1, CC6.6
- **Known False-Positive Scenarios**: Public webhook handlers that validate HMAC signatures inside handler code.

### `CS-AWS-LAMBDA-002` — Lambda Execution Role Grants Administrative or Privilege-Escalation Rights

- **Service / Severity**: `lambda` / `HIGH`
- **Rationale**: A Lambda function assuming an administrative IAM execution role turns any code, dependency, SSRF, or event-injection bug into full AWS account compromise.
- **Required IAM Permissions**: `lambda:ListFunctions`, `iam:ListRoles`, `iam:GetPolicyVersion`
- **Compliance Mappings**: AWS_FSBP: Lambda.2 (partial), CIS_AWS_v3: 1.16 (partial), ISO_27001: A.5.15, NIST_800_53: AC-6, PCI_DSS_v4: 7.2.2, SOC2: CC6.3
- **Known False-Positive Scenarios**: Provisioning automation tagged AdminAutomation=true (MEDIUM confidence).

### `CS-AWS-LOGS-001` — CloudWatch Log Group Missing Retention Policy

- **Service / Severity**: `logs` / `LOW`
- **Rationale**: CloudWatch Log Groups without a retention period retain logs indefinitely, increasing unmonitored sensitive data retention risk and unbounded storage spend.

- **Required IAM Permissions**: `logs:DescribeLogGroups`
- **Compliance Mappings**: AWS_FSBP: CloudWatch.1 (partial), ISO_27001: A.8.15 (partial), NIST_800_53: AU-11, SOC2: CC7.2 (partial)
- **Known False-Positive Scenarios**: Compliance/forensic log groups intentionally configured to Never Expire alongside KMS encryption.

### `CS-AWS-LOGS-002` — CloudWatch Log Group Not Encrypted With Customer-Managed KMS Key

- **Service / Severity**: `logs` / `MEDIUM`
- **Rationale**: Encrypting CloudWatch Log Groups with a customer-managed KMS CMK protects application traces and audit logs containing tokens or PII with customer-controlled key revocation and CloudTrail auditing.

- **Required IAM Permissions**: `logs:DescribeLogGroups`
- **Compliance Mappings**: AWS_FSBP: CloudWatch.2 (partial), ISO_27001: A.8.24, NIST_800_53: SC-28, PCI_DSS_v4: 3.5.1 (partial)
- **Known False-Positive Scenarios**: Ephemeral sandbox/dev logs relying on default AWS service-managed log encryption.

### `CS-AWS-ORG-001` — AWS Organizations Lacks Custom Preventive SCP Deny Guardrails

- **Service / Severity**: `organizations` / `MEDIUM`
- **Rationale**: Relying solely on the AWS-managed FullAWSAccess Service Control Policy provides no organization-wide preventive guardrails against disabling CloudTrail, root API usage, or public S3 exposure.

- **Required IAM Permissions**: `organizations:ListPolicies`, `organizations:DescribePolicy`, `organizations:ListTargetsForPolicy`
- **Compliance Mappings**: CIS_AWS_v3: 1.20 (partial), ISO_27001: A.5.15, NIST_800_53: AC-3, CM-7, SOC2: CC6.1 (partial)
- **Known False-Positive Scenarios**: Accounts whose preventive controls are enforced exclusively via conditional SCPs or IAM permission boundaries.

### `CS-AWS-RDS-001` — RDS DB Instance Is Publicly Accessible

- **Service / Severity**: `rds` / `CRITICAL`
- **Rationale**: PubliclyAccessible=true assigns a public IPv4 address and public DNS resolution to the database instance. Any overly permissive VPC security group rule immediately exposes the database engine directly to internet scanning and brute-force attacks.
- **Required IAM Permissions**: `rds:DescribeDBInstances`, `ec2:DescribeSecurityGroups`
- **Compliance Mappings**: AWS_FSBP: RDS.2, CIS_AWS_v3: 2.3.2, ISO_27001: A.8.20, NIST_800_53: AC-3, SC-7, PCI_DSS_v4: 1.3.1, SOC2: CC6.6
- **Known False-Positive Scenarios**: Attached VPC security groups currently deny 0.0.0.0/0 and ::/0, reducing immediate internet reachability (MEDIUM confidence; violates defense-in-depth).; Temporary migration sandbox explicitly tagged PublicDBException=true (LOW confidence).

### `CS-AWS-RDS-002` — RDS DB Instance Storage Encryption Disabled

- **Service / Severity**: `rds` / `HIGH`
- **Rationale**: Unencrypted RDS DB instances, read replicas, and automated snapshots expose database files and backups if underlying storage media or snapshots are copied.

- **Required IAM Permissions**: `rds:DescribeDBInstances`
- **Compliance Mappings**: AWS_FSBP: RDS.3, CIS_AWS_v3: 2.3.1, ISO_27001: A.8.24, NIST_800_53: SC-28, PCI_DSS_v4: 3.5.1, SOC2: CC6.1
- **Known False-Positive Scenarios**: Non-sensitive public reference datasets in ephemeral sandbox databases.

### `CS-AWS-RDS-003` — RDS Automated Backups Disabled

- **Service / Severity**: `rds` / `MEDIUM`
- **Rationale**: Setting BackupRetentionPeriod to 0 disables automated RDS snapshots and point-in-time recovery, preventing recovery from accidental deletion or ransomware.

- **Required IAM Permissions**: `rds:DescribeDBInstances`
- **Compliance Mappings**: AWS_FSBP: RDS.11, ISO_27001: A.8.13, NIST_800_53: CP-9, PCI_DSS_v4: 12.10.1 (partial), SOC2: A1.2
- **Known False-Positive Scenarios**: Ephemeral CI test databases rebuilt cleanly from fixtures on every run.

### `CS-AWS-RDS-004` — RDS Deletion Protection Disabled

- **Service / Severity**: `rds` / `MEDIUM`
- **Rationale**: Without DeletionProtection enabled, a single API call or Terraform plan mistake can permanently destroy an RDS instance and its automated backups.

- **Required IAM Permissions**: `rds:DescribeDBInstances`
- **Compliance Mappings**: AWS_FSBP: RDS.7, ISO_27001: A.8.13 (partial), NIST_800_53: CP-9 (partial), SOC2: A1.2 (partial)
- **Known False-Positive Scenarios**: Temporary preview-environment databases meant to tear down automatically on PR close.

### `CS-AWS-ROUTE53-001` — Route 53 Public CNAME Points to External Service Target (Subdomain Takeover Risk)

- **Service / Severity**: `route53` / `MEDIUM`
- **Rationale**: Public Route 53 CNAME records targeting third-party hosting or S3 website endpoints can lead to subdomain takeover if the downstream resource is deleted or unclaimed.

- **Required IAM Permissions**: `route53:ListHostedZones`, `route53:ListResourceRecordSets`
- **Compliance Mappings**: ISO_27001: A.8.20, NIST_800_53: CM-8, SC-20, SOC2: CC6.6 (partial)
- **Known False-Positive Scenarios**: Actively claimed CloudFront, ELB, or SaaS custom domain targets (flagged at MEDIUM confidence because offline scanning performs zero external DNS/HTTP probing).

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

### `CS-AWS-S3-005` — S3 Bucket Server Access Logging Disabled

- **Service / Severity**: `s3` / `LOW`
- **Rationale**: Enabling S3 server access logging records requester IP, request time, and object operations for forensic investigations when CloudTrail S3 data events are not enabled.

- **Required IAM Permissions**: `s3:GetBucketLogging`
- **Compliance Mappings**: AWS_FSBP: S3.9, CIS_AWS_v3: 3.6 (partial), ISO_27001: A.8.15 (partial), NIST_800_53: AU-2, AU-12, PCI_DSS_v4: 10.2.1 (partial), SOC2: CC7.2 (partial)
- **Known False-Positive Scenarios**: Log-destination buckets themselves must not log back to themselves recursively.; Accounts capturing CloudTrail S3 object-level data events already maintain request audit trails.

### `CS-AWS-SECRETS-001` — Secrets Manager Automatic Rotation Disabled

- **Service / Severity**: `secretsmanager` / `MEDIUM`
- **Rationale**: Long-lived unrotated credentials in AWS Secrets Manager widen the blast radius of credential leaks, insider threats, and backup exposure.

- **Required IAM Permissions**: `secretsmanager:ListSecrets`
- **Compliance Mappings**: AWS_FSBP: SecretsManager.1, ISO_27001: A.5.17 (partial), NIST_800_53: IA-5, SC-12, PCI_DSS_v4: 8.3.9 (partial), SOC2: CC6.1 (partial)
- **Known False-Positive Scenarios**: Third-party SaaS webhook signing keys or certificates rotated externally.

### `CS-AWS-SNS-001` — SNS Topic Policy Permits Public Access

- **Service / Severity**: `sns` / `HIGH`
- **Rationale**: An SNS topic resource policy with Principal "*" and no restrictive SourceAccount, OrgID, or SourceArn Condition allows anonymous AWS principals to publish or subscribe.

- **Required IAM Permissions**: `sns:ListTopics`, `sns:GetTopicAttributes`
- **Compliance Mappings**: AWS_FSBP: SNS.2 (partial), ISO_27001: A.8.20 (partial), NIST_800_53: AC-3, PCI_DSS_v4: 1.2.1 (partial), SOC2: CC6.6
- **Known False-Positive Scenarios**: Topics restricted by a Condition whose custom key was conservatively rated MEDIUM confidence.

### `CS-AWS-SQS-001` — SQS Queue Policy Permits Public Access

- **Service / Severity**: `sqs` / `HIGH`
- **Rationale**: An SQS queue policy allowing Principal "*" without strong Condition scoping lets untrusted callers inject poison messages, read queue items, or enumerate metadata.

- **Required IAM Permissions**: `sqs:ListQueues`, `sqs:GetQueueAttributes`
- **Compliance Mappings**: AWS_FSBP: SQS.2 (partial), ISO_27001: A.8.20 (partial), NIST_800_53: AC-3, PCI_DSS_v4: 1.2.1 (partial), SOC2: CC6.6
- **Known False-Positive Scenarios**: Queues using Condition blocks evaluated conservatively at MEDIUM confidence.

### `CS-AWS-SSM-001` — Secret-Named SSM Parameter Stored as Plaintext String

- **Service / Severity**: `ssm` / `HIGH`
- **Rationale**: SSM Parameter Store entries named with secret/password/token patterns stored as Type=String are unencrypted in plaintext metadata and visible to any principal with ssm:GetParameter.

- **Required IAM Permissions**: `ssm:DescribeParameters`
- **Compliance Mappings**: AWS_FSBP: SSM.4 (partial), ISO_27001: A.8.24, NIST_800_53: IA-5, SC-28, PCI_DSS_v4: 3.5.1 (partial), SOC2: CC6.1
- **Known False-Positive Scenarios**: Non-sensitive configuration keys whose name happens to contain 'token' (e.g. token_ttl_seconds).

### `CS-AWS-VPC-001` — VPC Network ACL Permits Unrestricted Ingress on Sensitive Ports

- **Service / Severity**: `ec2` / `HIGH`
- **Rationale**: Network ACLs allowing ingress from 0.0.0.0/0 or ::/0 on SSH/RDP/database ports or all protocols (-1) before any preceding Deny rule remove subnet-level defense in depth.
- **Required IAM Permissions**: `ec2:DescribeNetworkAcls`
- **Compliance Mappings**: AWS_FSBP: EC2.21, CIS_AWS_v3: 5.1, ISO_27001: A.8.20, NIST_800_53: AC-4, SC-7, PCI_DSS_v4: 1.2.1, SOC2: CC6.6
- **Known False-Positive Scenarios**: Default VPC NACL relies on downstream SGs and carries lower priority (MEDIUM confidence).; NACL with zero subnet associations cannot admit traffic (LOW confidence).; Higher-priority (lower rule number) Deny rule already blocks 0.0.0.0/0 (not flagged).

### `CS-AWS-WAF-001` — AWS WAFv2 WebACL Has No Rules or Zero Associated Endpoints

- **Service / Severity**: `wafv2` / `MEDIUM`
- **Rationale**: An AWS WAFv2 WebACL with zero rules or no ALB/API Gateway associations provides no active layer-7 filtering against OWASP Top 10 exploit traffic.

- **Required IAM Permissions**: `wafv2:ListWebACLs`, `wafv2:GetWebACL`, `wafv2:ListResourcesForWebACL`
- **Compliance Mappings**: AWS_FSBP: WAF.1 (partial), ISO_27001: A.8.20, NIST_800_53: SC-7, SI-3, PCI_DSS_v4: 6.4.2 (partial), SOC2: CC6.6
- **Known False-Positive Scenarios**: Staging WebACLs pre-provisioned ahead of an ALB cutover.

### `CS-AZ-KEYVAULT-001` — Azure Key Vault Missing Soft-Delete or Purge Protection

- **Service / Severity**: `keyvault` / `MEDIUM`
- **Rationale**: Without soft-delete and purge protection, compromised credentials or accidental ops can permanently destroy cryptographic keys, causing irreversible data loss.
- **Required IAM Permissions**: `Microsoft.KeyVault/vaults/read`
- **Compliance Mappings**: CIS_AZURE_v2: 8.4, 8.5, ISO_27001: A.8.13, NIST_800_53: CP-9, SC-12, PCI_DSS_v4: 3.5.1 (partial)
- **Known False-Positive Scenarios**: Ephemeral automated test vaults intentionally destroyed immediately after CI runs.

### `CS-AZ-NSG-001` — Azure Network Security Group Open to Internet on Sensitive Ports

- **Service / Severity**: `network` / `HIGH`
- **Rationale**: Inbound Allow rules from Internet/* on SSH (22), RDP (3389), databases, or all ports expose management and data planes directly to automated exploitation.
- **Required IAM Permissions**: `Microsoft.Network/networkSecurityGroups/read`
- **Compliance Mappings**: CIS_AZURE_v2: 6.1, 6.2, ISO_27001: A.8.20, NIST_800_53: SC-7, AC-17, PCI_DSS_v4: 1.2.1, SOC2: CC6.6
- **Known False-Positive Scenarios**: HTTP (80) and HTTPS (443) public ingress rules are intentionally excluded by default.

### `CS-AZ-STORAGE-001` — Azure Storage Account Allows Public Blob Access

- **Service / Severity**: `storage` / `HIGH`
- **Rationale**: Enabling allowBlobPublicAccess allows anonymous unauthenticated HTTP reads of blobs and containers across the Storage Account.
- **Required IAM Permissions**: `Microsoft.Storage/storageAccounts/read`
- **Compliance Mappings**: CIS_AZURE_v2: 3.15, ISO_27001: A.8.20, NIST_800_53: AC-3, AC-6, PCI_DSS_v4: 1.3.1 (partial), SOC2: CC6.1
- **Known False-Positive Scenarios**: Public static-website or CDN origin containers intentionally serving public blobs.

### `CS-AZ-STORAGE-002` — Azure Storage Account Allows Plaintext HTTP or Legacy TLS (< 1.2)

- **Service / Severity**: `storage` / `HIGH`
- **Rationale**: Disabling supportsHttpsTrafficOnly or accepting TLS 1.0/1.1 exposes storage API requests and SAS tokens to downgrade and network interception attacks.
- **Required IAM Permissions**: `Microsoft.Storage/storageAccounts/read`
- **Compliance Mappings**: CIS_AZURE_v2: 3.1, 3.16, ISO_27001: A.8.24, NIST_800_53: SC-8, PCI_DSS_v4: 4.2.1
- **Known False-Positive Scenarios**: Legacy private-endpoint clients locked to TLS 1.1 during migration.

### `CS-GCP-FIREWALL-001` — GCP VPC Firewall Allows Sensitive Ports From Public Internet

- **Service / Severity**: `compute` / `HIGH`
- **Rationale**: VPC ingress rules allowing 0.0.0.0/0 or ::/0 to SSH, RDP, database, or all ports expose Compute Engine instances to brute-force and lateral-movement attacks.
- **Required IAM Permissions**: `compute.firewalls.list`
- **Compliance Mappings**: CIS_GCP_v2: 3.6, 3.7, ISO_27001: A.8.20, NIST_800_53: SC-7, AC-4, PCI_DSS_v4: 1.3.1 (partial), SOC2: CC6.6
- **Known False-Positive Scenarios**: HTTPS (443) and HTTP (80) ingress rules on public web/proxy tiers are excluded by default.

### `CS-GCP-GCS-001` — GCS Bucket Publicly Accessible via IAM Policy

- **Service / Severity**: `storage` / `CRITICAL`
- **Rationale**: Binding allUsers or allAuthenticatedUsers on a Cloud Storage bucket exposes objects anonymously or to any authenticated Google account on the internet.
- **Required IAM Permissions**: `storage.buckets.get`, `storage.buckets.getIamPolicy`
- **Compliance Mappings**: CIS_GCP_v2: 5.1, ISO_27001: A.8.20, NIST_800_53: AC-3, AC-6, PCI_DSS_v4: 1.3.1 (partial), SOC2: CC6.1
- **Known False-Positive Scenarios**: Buckets with publicAccessPrevention='enforced' blocking anonymous policy effects, or deliberately public static website/download asset buckets.

### `CS-GCP-GCS-002` — GCS Bucket Lacks Uniform Bucket-Level Access

- **Service / Severity**: `storage` / `MEDIUM`
- **Rationale**: Legacy object-level ACLs bypass centralized IAM policies and Org Policy guardrails, increasing risk of accidental per-object public disclosure.
- **Required IAM Permissions**: `storage.buckets.get`
- **Compliance Mappings**: CIS_GCP_v2: 5.2, ISO_27001: A.8.3, NIST_800_53: AC-3, CM-6, SOC2: CC6.1
- **Known False-Positive Scenarios**: Legacy media/object workflows explicitly requiring per-object ACL overrides.

### `CS-GCP-SQL-001` — Cloud SQL Instance Uses Open Public IP or Lacks SSL Enforcement

- **Service / Severity**: `sql` / `HIGH`
- **Rationale**: Public IPv4 assignment (especially with 0.0.0.0/0 authorizedNetworks) or disabled SSL exposes database authentication and traffic to internet interception.
- **Required IAM Permissions**: `cloudsql.instances.list`
- **Compliance Mappings**: CIS_GCP_v2: 6.4, 6.5, 6.6, ISO_27001: A.8.20, A.8.24, NIST_800_53: SC-7, SC-8, PCI_DSS_v4: 1.3.1 (partial), 4.2.1 (partial), SOC2: CC6.6, CC6.7
- **Known False-Positive Scenarios**: Cloud SQL Auth Proxy with public IPv4 restricted to non-wildcard office/VPN CIDRs and requireSsl=true.

### `CS-K8S-001` — Kubernetes Container Allows Privileged Mode or Privilege Escalation

- **Service / Severity**: `k8s-workload` / `CRITICAL`
- **Rationale**: Running containers with privileged=true, dangerous Linux capabilities (SYS_ADMIN, NET_ADMIN, ALL), or allowPrivilegeEscalation enabled allows container breakout to the underlying Kubernetes worker node.
- **Required IAM Permissions**: `filesystem:read`
- **Compliance Mappings**: CIS_K8S: 5.2.1, 5.2.5, 5.2.8, ISO_27001: A.8.9 (partial), NIST_800_53: AC-6, CM-7, SOC2: CC6.1 (partial)
- **Known False-Positive Scenarios**: CNI or CSI node DaemonSets in kube-system legitimately requiring NET_ADMIN/SYS_ADMIN (flagged at MEDIUM confidence).; allowPrivilegeEscalation omitted rather than explicitly true with no privileged/caps (flagged at MEDIUM confidence).

### `CS-K8S-002` — Kubernetes Workload May Run as Root (UID 0)

- **Service / Severity**: `k8s-workload` / `HIGH`
- **Rationale**: Without runAsNonRoot=true (or with runAsUser=0), container processes start as root inside the container namespace, widening impact of kernel or volume-mount bugs.
- **Required IAM Permissions**: `filesystem:read`
- **Compliance Mappings**: CIS_K8S: 5.2.6, ISO_27001: A.8.2 (partial), NIST_800_53: AC-6, SOC2: CC6.1 (partial)
- **Known False-Positive Scenarios**: Container base image specifies a non-root USER directive in its Dockerfile while runAsNonRoot is omitted in YAML (flagged at MEDIUM confidence).

### `CS-K8S-003` — Kubernetes Workload Shares Host Namespace or Mounts hostPath

- **Service / Severity**: `k8s-workload` / `HIGH`
- **Rationale**: Enabling hostNetwork, hostPID, hostIPC, or mounting hostPath volumes breaks pod isolation and exposes node network sockets, host processes, or node credentials.
- **Required IAM Permissions**: `filesystem:read`
- **Compliance Mappings**: CIS_K8S: 5.2.2, 5.2.3, 5.2.4, ISO_27001: A.8.20 (partial), NIST_800_53: SC-7, AC-6, SOC2: CC6.6 (partial)
- **Known False-Positive Scenarios**: Node monitoring agents or CNI DaemonSets in kube-system (MEDIUM confidence).

### `CS-K8S-004` — Kubernetes RBAC Grants Wildcard Privileges or cluster-admin Access

- **Service / Severity**: `k8s-rbac` / `CRITICAL`
- **Rationale**: Granting wildcard '*' verbs/resources, escalation verbs (escalate/bind/impersonate), or binding cluster-admin to workload ServiceAccounts allows full cluster takeover.
- **Required IAM Permissions**: `filesystem:read`
- **Compliance Mappings**: CIS_K8S: 5.1.1, 5.1.3, ISO_27001: A.8.2 (partial), NIST_800_53: AC-6, SOC2: CC6.3 (partial)
- **Known False-Positive Scenarios**: Built-in Kubernetes system:* / kubeadm:* control-plane roles (MEDIUM confidence).

### `CS-K8S-005` — Kubernetes Service or Ingress Exposes Unencrypted or Unsegmented Traffic

- **Service / Severity**: `k8s-network` / `HIGH`
- **Rationale**: Public LoadBalancer/NodePort services and Ingress rules without TLS expose cluster workloads directly to external traffic without transport encryption or NetworkPolicy.
- **Required IAM Permissions**: `filesystem:read`
- **Compliance Mappings**: CIS_K8S: 5.3.2, ISO_27001: A.8.20 (partial), NIST_800_53: SC-7, SC-8, SOC2: CC6.6 (partial)
- **Known False-Positive Scenarios**: Cloud-provider internal load balancer annotations (aws-load-balancer-internal: true) keep traffic inside VPC (MEDIUM confidence).; Ingress TLS terminated at an external WAF/CDN in front of the cluster.

### `CS-K8S-006` — Kubernetes Container Lacks Resource Limits or Uses Mutable :latest Image

- **Service / Severity**: `k8s-workload` / `MEDIUM`
- **Rationale**: Containers without CPU/memory limits can starve co-located pods on a node (noisy neighbor / DoS), and ':latest' or untagged images break supply-chain immutability.
- **Required IAM Permissions**: `filesystem:read`
- **Compliance Mappings**: CIS_K8S: 5.4.1 (partial), ISO_27001: A.8.9 (partial), NIST_800_53: SC-6, CM-2, SOC2: CC7.1 (partial)
- **Known False-Positive Scenarios**: Namespace LimitRange admission defaults apply CPU/memory limits at deploy time (not visible in a single workload YAML).

### `CS-K8S-007` — Kubernetes Workload Automounts ServiceAccount Token

- **Service / Severity**: `k8s-workload` / `MEDIUM`
- **Rationale**: By default, Kubernetes mounts a ServiceAccount bearer token into every pod at /var/run/secrets/kubernetes.io/serviceaccount/token. If the pod is compromised via RCE/SSRF, attackers can immediately query the Kubernetes API using that token.
- **Required IAM Permissions**: `filesystem:read`
- **Compliance Mappings**: CIS_K8S: 5.1.6, ISO_27001: A.8.2 (partial), NIST_800_53: AC-6, CM-7, SOC2: CC6.1 (partial)
- **Known False-Positive Scenarios**: Operators or controllers in kube-system legitimately calling the Kubernetes API (flagged at MEDIUM confidence).; ServiceAccount itself disables automountServiceAccountToken: false at the SA object level (not visible inside the Deployment manifest alone).

### `CS-K8S-009` — Kubernetes Container Does Not Drop ALL Linux Capabilities

- **Service / Severity**: `k8s-workload` / `MEDIUM`
- **Rationale**: Linux containers inherit a default set of kernel capabilities (such as NET_RAW, CHOWN, and SYS_CHROOT) unless explicitly dropped. Dropping ALL capabilities and adding back only what is strictly required shrinks the kernel attack surface and limits post-exploitation privilege escalation.
- **Required IAM Permissions**: `filesystem:read`
- **Compliance Mappings**: CIS_K8S: 5.2.9, ISO_27001: A.8.9 (partial), NIST_800_53: AC-6, CM-7, SOC2: CC6.1 (partial)
- **Known False-Positive Scenarios**: System DaemonSets or network/storage agents in kube-system that require default kernel capabilities (flagged at MEDIUM confidence).; Cluster-level admission policies (Kyverno/OPA/PSA Restricted) mutating containers to drop ALL capabilities at deploy time (not visible in a single manifest).
