# ============================================================================
# DO NOT APPLY. DO NOT APPLY. DO NOT APPLY.
#
# Deliberately insecure Terraform written for IaC Guardian scanning demos and
# tests only. Every resource below is a textbook misconfiguration:
#   1. Public S3 bucket (public-read ACL + public bucket policy, no Block
#      Public Access, no encryption, no versioning, no access logging)
#   2. Security group with SSH (22) and RDP (3389) open to 0.0.0.0/0
#   3. IAM policy with wildcard Action "*" on wildcard Resource "*"
#
# Never run `terraform apply` in this directory, in any account. The secure
# equivalents live in ../fixed/. Inspired by the vulnerable-by-design concept
# of Bridgecrew's TerraGoat; all code here was written from scratch.
# ============================================================================

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# --- 1. Public S3 bucket -----------------------------------------------------

resource "aws_s3_bucket" "public_data" {
  bucket = var.bucket_name

  tags = {
    Name        = "iac-guardian-vulnerable-example"
    Environment = "do-not-apply"
  }
}

# Public-read ACL: anyone on the internet can list/read objects.
resource "aws_s3_bucket_acl" "public_data" {
  bucket = aws_s3_bucket.public_data.id
  acl    = "public-read"
}

# Public bucket policy: anonymous s3:GetObject on every object.
resource "aws_s3_bucket_policy" "public_data" {
  bucket = aws_s3_bucket.public_data.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicRead"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.public_data.arn}/*"
      }
    ]
  })
}

# Deliberately absent: aws_s3_bucket_public_access_block,
# aws_s3_bucket_server_side_encryption_configuration,
# aws_s3_bucket_versioning, aws_s3_bucket_logging.

# --- 2. Security group open to the internet on admin ports -------------------

resource "aws_security_group" "open_admin" {
  name        = "iac-guardian-vulnerable-open-admin"
  description = "DO NOT APPLY - SSH and RDP open to the whole internet"
  vpc_id      = var.vpc_id

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "RDP from anywhere"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "All outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "iac-guardian-vulnerable-example"
    Environment = "do-not-apply"
  }
}

# --- 3. Wildcard IAM policy ----------------------------------------------------

resource "aws_iam_policy" "wildcard_admin" {
  name        = "iac-guardian-vulnerable-wildcard"
  description = "DO NOT APPLY - full administrator access via wildcards"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "Everything"
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}
