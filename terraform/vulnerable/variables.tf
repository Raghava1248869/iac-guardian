# DO NOT APPLY - variables for the deliberately insecure scanning example.

variable "aws_region" {
  description = "AWS region (example only; this configuration must never be applied)."
  type        = string
  default     = "eu-west-2"
}

variable "bucket_name" {
  description = "Name for the deliberately public example bucket."
  type        = string
  default     = "iac-guardian-vulnerable-example"
}

variable "vpc_id" {
  description = "VPC ID for the deliberately open example security group."
  type        = string
  default     = "vpc-00000000000000000"
}
