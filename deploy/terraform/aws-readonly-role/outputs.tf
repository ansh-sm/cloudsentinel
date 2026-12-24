output "role_arn" {
  description = "ARN of the strictly read-only CloudSentinel auditor role."
  value       = aws_iam_role.readonly.arn
}

output "policy_arn" {
  description = "ARN of the attached CloudSentinel least-privilege read-only policy."
  value       = aws_iam_policy.readonly.arn
}
