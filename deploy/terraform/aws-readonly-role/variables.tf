variable "role_name" {
  description = "IAM role name assumed by CloudSentinel during read-only scans."
  type        = string
  default     = "CloudSentinelReadOnly"
}

variable "trusted_principal_arns" {
  description = "Explicit IAM user/role ARNs permitted to assume this read-only role (defaults to current account root)."
  type        = list(string)
  default     = []
}

variable "external_id" {
  description = "Optional STS ExternalId condition required when assuming the role."
  type        = string
  default     = null
}

variable "require_mfa" {
  description = "Require aws:MultiFactorAuthPresent = true on sts:AssumeRole."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Optional resource tags applied to the IAM role and policy."
  type        = map(string)
  default = {
    ManagedBy = "Terraform"
    Purpose   = "CloudSentinelReadOnly"
  }
}
