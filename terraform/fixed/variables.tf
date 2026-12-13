variable "aws_region" {
  description = "AWS region to deploy into."
  type        = string
  default     = "eu-west-2"
}

variable "bucket_name" {
  description = "Name for the private data bucket."
  type        = string
  default     = "iac-guardian-fixed-example"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.bucket_name))
    error_message = "bucket_name must be a valid S3 bucket name (lowercase letters, numbers, dots and hyphens)."
  }
}

variable "vpc_id" {
  description = "VPC ID for the admin security group."
  type        = string
  default     = "vpc-00000000000000000"
}

variable "office_cidr" {
  description = "Single office/VPN CIDR allowed to reach SSH and RDP. Internet-wide ranges are rejected."
  type        = string
  default     = "203.0.113.10/32"

  validation {
    condition     = can(cidrhost(var.office_cidr, 0)) && var.office_cidr != "0.0.0.0/0" && var.office_cidr != "::/0"
    error_message = "office_cidr must be a valid, non-internet-wide CIDR such as 203.0.113.10/32."
  }

  validation {
    condition     = tonumber(split("/", var.office_cidr)[1]) >= 24
    error_message = "office_cidr must be /24 or narrower; admin ports must not be exposed to a wide range."
  }
}

variable "common_tags" {
  description = "Tags applied to every resource."
  type        = map(string)
  default = {
    Project     = "iac-guardian"
    Environment = "example"
    ManagedBy   = "terraform"
  }
}
