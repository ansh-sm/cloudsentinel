# CloudSentinel Scheduled AWS Scanner Module

Deploys CloudSentinel on a recurring EventBridge schedule using an isolated ECS Fargate task running as non-root (`10001:10001`) with a read-only root filesystem, customer-managed KMS encryption, 365-day CloudWatch log retention, and strictly least-privilege read-only IAM permissions (`Get*`/`List*`/`Describe*` + optional `s3:PutObject` scoped to `var.reports_bucket_arn`).

## Requirements

- Terraform `>= 1.5.0`
- Private VPC subnets and an egress-only Security Group

## Example

```hcl
module "cloudsentinel_scanner" {
  source = "./deploy/terraform/aws-scanner"

  subnet_ids          = ["subnet-0123456789abcdef0"]
  security_group_ids  = ["sg-0123456789abcdef0"]
  schedule_expression = "rate(6 hours)"
}
```
