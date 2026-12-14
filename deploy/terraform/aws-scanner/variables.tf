variable "name_prefix" {
  description = "Prefix applied to all CloudSentinel scanner infrastructure resources."
  type        = string
  default     = "cloudsentinel-scanner"
}

variable "reports_bucket_arn" {
  description = "Optional ARN of an existing customer S3 bucket receiving redacted scan outputs."
  type        = string
  default     = null
}

variable "container_image" {
  description = "Pinned digest/tag of the non-root CloudSentinel scanner Docker image."
  type        = string
  default     = "ghcr.io/ansh-sm/cloudsentinel:v0.6.0"
}

variable "schedule_expression" {
  description = "EventBridge schedule expression controlling recurring posture scans."
  type        = string
  default     = "rate(6 hours)"
}

variable "subnet_ids" {
  description = "Private subnet IDs used by the scheduled ECS Fargate scanner task."
  type        = list(string)
}

variable "security_group_ids" {
  description = "Security group IDs attached to the scheduled ECS Fargate ENI (egress-only)."
  type        = list(string)
}

variable "organization_role_name" {
  description = "Read-only IAM role name assumed across AWS Organization member accounts."
  type        = string
  default     = "CloudSentinelReadOnlyRole"
}

variable "kms_key_deletion_window_days" {
  description = "Waiting period in days before KMS customer-managed key deletion."
  type        = number
  default     = 30
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention in days (minimum 365 recommended for audit compliance)."
  type        = number
  default     = 365
}
