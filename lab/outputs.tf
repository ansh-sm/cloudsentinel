output "vulnerable_bucket" {
  value = aws_s3_bucket.vuln_public.bucket
}

output "compliant_bucket" {
  value = aws_s3_bucket.compliant_private.bucket
}

output "vulnerable_iam_user" {
  value = aws_iam_user.vuln_no_mfa.name
}

output "compliant_iam_user" {
  value = aws_iam_user.compliant_with_mfa.name
}

output "vulnerable_sg_id" {
  value = aws_security_group.vuln_open.id
}

output "compliant_sg_id" {
  value = aws_security_group.compliant_locked.id
}

output "vulnerable_volume_id" {
  value = aws_ebs_volume.vuln_unencrypted.id
}

output "compliant_volume_id" {
  value = aws_ebs_volume.compliant_encrypted.id
}

output "vulnerable_snapshot_id" {
  value = aws_ebs_snapshot.vuln_unencrypted.id
}

output "compliant_snapshot_id" {
  value = aws_ebs_snapshot.compliant_encrypted.id
}
