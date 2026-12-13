# terraform/vulnerable — DO NOT APPLY

Deliberately insecure Terraform, written from scratch for IaC Guardian
scanning demos and tests. It contains a public S3 bucket, a security group
with SSH/RDP open to `0.0.0.0/0`, and a wildcard IAM policy.

**Never run `terraform apply` here, in any account.** This directory exists so
the policy gate (`tools/iac_guardian.py`) and Checkov have something real to
flag, and so the secure equivalents in `../fixed/` can be compared line by
line. See `../../docs/before-after.md`.

Inspired by the vulnerable-by-design concept of Bridgecrew's TerraGoat
(Apache 2.0); no TerraGoat code is copied here.
