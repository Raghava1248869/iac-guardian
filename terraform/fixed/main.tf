# Secure equivalents of everything in ../vulnerable/. This configuration is
# validated and scanned in CI; it has not been applied to a live AWS account
# as part of this project. Review variables (especially office_cidr and
# vpc_id) before any real use.

# --- 1. Private S3 bucket ------------------------------------------------------

resource "aws_s3_bucket" "data" {
  #checkov:skip=CKV_AWS_144:Cross-region replication is out of scope for this example module; enable it for production data.
  #checkov:skip=CKV2_AWS_62:Event notifications need a real consumer (SNS/SQS/Lambda); none exists in this example.
  #checkov:skip=CKV_AWS_52:MFA Delete requires root-account handling and is managed outside this module.
  #checkov:skip=CKV_AWS_145:SSE-S3 (AES256) is used; switch to a customer-managed KMS key when key-policy control is required.
  bucket = var.bucket_name
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_logging" "data" {
  bucket        = aws_s3_bucket.data.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "data-bucket/"
}

resource "aws_s3_bucket_lifecycle_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    id     = "tidy-incomplete-and-old-versions"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }

    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }
}

# Deny any request that is not over TLS.
resource "aws_s3_bucket_policy" "data_tls_only" {
  bucket = aws_s3_bucket.data.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.data.arn,
          "${aws_s3_bucket.data.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.data]
}

# Access-log bucket: same protections, no logging target of its own.
resource "aws_s3_bucket" "logs" {
  #checkov:skip=CKV_AWS_18:This is the log destination bucket; logging it to itself would loop. Send its logs to a central log archive in production.
  #checkov:skip=CKV_AWS_144:Cross-region replication is out of scope for this example module.
  #checkov:skip=CKV2_AWS_62:Event notifications need a real consumer; none exists in this example.
  #checkov:skip=CKV_AWS_52:MFA Delete is managed outside this module.
  #checkov:skip=CKV_AWS_145:SSE-S3 (AES256) is used for log storage in this example.
  bucket = "${var.bucket_name}-logs"
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    id     = "expire-access-logs"
    status = "Enabled"

    filter {}

    expiration {
      days = 365
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# --- 2. Security group restricted to the office CIDR ---------------------------

resource "aws_security_group" "admin" {
  #checkov:skip=CKV2_AWS_5:Example module ships the group unattached; attach it to the admin host/bastion in the consuming stack.
  name        = "iac-guardian-fixed-admin"
  description = "SSH and RDP from the office CIDR only"
  vpc_id      = var.vpc_id

  ingress {
    description = "SSH from office"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.office_cidr]
  }

  ingress {
    description = "RDP from office"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = [var.office_cidr]
  }

  egress {
    description = "HTTPS out for patching and AWS APIs"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# --- 3. Least-privilege IAM policy ----------------------------------------------

resource "aws_iam_policy" "bucket_access" {
  name        = "iac-guardian-fixed-bucket-access"
  description = "Read/write objects in the data bucket only"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ListDataBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket", "s3:GetBucketLocation"]
        Resource = aws_s3_bucket.data.arn
      },
      {
        Sid      = "ReadWriteDataObjects"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = "${aws_s3_bucket.data.arn}/*"
      }
    ]
  })
}
