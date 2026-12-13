output "bucket_arn" {
  description = "ARN of the private data bucket."
  value       = aws_s3_bucket.data.arn
}

output "log_bucket_arn" {
  description = "ARN of the access-log bucket."
  value       = aws_s3_bucket.logs.arn
}

output "security_group_id" {
  description = "ID of the admin security group restricted to office_cidr."
  value       = aws_security_group.admin.id
}

output "policy_arn" {
  description = "ARN of the least-privilege bucket access policy."
  value       = aws_iam_policy.bucket_access.arn
}
