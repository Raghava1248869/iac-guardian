# DO NOT APPLY - outputs exist only so the example is a complete module shape.

output "bucket_arn" {
  description = "ARN of the deliberately public example bucket."
  value       = aws_s3_bucket.public_data.arn
}

output "security_group_id" {
  description = "ID of the deliberately open example security group."
  value       = aws_security_group.open_admin.id
}

output "policy_arn" {
  description = "ARN of the deliberately wildcard example IAM policy."
  value       = aws_iam_policy.wildcard_admin.arn
}
