output "log_group_arn" {
  description = "ARN of the KMS-encrypted CloudWatch Log Group receiving scan outputs."
  value       = aws_cloudwatch_log_group.scanner.arn
}

output "scanner_role_arn" {
  description = "ARN of the least-privilege ECS task role used by CloudSentinel."
  value       = aws_iam_role.scanner_task.arn
}

output "kms_key_arn" {
  description = "ARN of the KMS CMK encrypting CloudSentinel logs."
  value       = aws_kms_key.scanner.arn
}

output "ecs_cluster_arn" {
  description = "ARN of the ECS Fargate cluster running scheduled CloudSentinel scans."
  value       = aws_ecs_cluster.scanner.arn
}
