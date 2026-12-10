variable "aws_region" {
  description = "AWS region for the LocalStack lab stack."
  type        = string
  default     = "us-east-1"
}

variable "localstack_endpoint" {
  description = "LocalStack gateway URL (override to http://localstack:4566 inside Docker Compose)."
  type        = string
  default     = "http://localhost.localstack.cloud:4566"
}
