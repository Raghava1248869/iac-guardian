# Before / after: the three misconfigurations and their fixes

`terraform/vulnerable/` and `terraform/fixed/` describe the same three
resources. The vulnerable side exists only to be scanned — it has never been
applied. Checkov IDs below were verified locally with Checkov 3.4.15 on
13 Dec 2026: the vulnerable side fails 23 checks, the fixed side passes
37 with 0 failures and 8 documented skips. IDs can change between Checkov
releases, so CI is the ongoing source of truth.

| # | Misconfiguration (vulnerable) | Risk | Fix (fixed) | IaC Guardian | Checkov |
|---|---|---|---|---|---|
| 1a | S3 bucket with `public-read` ACL | Anyone can list/read objects; classic data-leak path | No ACL; `BucketOwnerEnforced` ownership controls | IG001 | CKV_AWS_20 |
| 1b | Bucket policy `Allow`, `Principal = "*"`, `s3:GetObject` | Anonymous read of every object, even without ACLs | No public policy; TLS-only `Deny` guard instead | IG002 | CKV_AWS_70 |
| 1c | No Block Public Access | A future ACL/policy mistake can silently make the bucket public | `aws_s3_bucket_public_access_block`, all four settings `true` | IG003 | CKV2_AWS_6 |
| 1d | No default encryption | Objects at rest rely on account defaults | SSE-S3 (`AES256`) default encryption | IG004 | CKV_AWS_145 (KMS) skipped with reason; SSE-S3 configured |
| 1e | No versioning | Deletes/overwrites (incl. ransomware) are unrecoverable | Versioning `Enabled` + noncurrent-version expiry | IG004 | CKV_AWS_21 |
| 1f | No access logging | No audit trail of who read what | Server access logs to a separate protected log bucket | IG004 | CKV_AWS_18 |
| 2 | Security group: SSH 22 and RDP 3389 from `0.0.0.0/0`, all-traffic egress | Internet-wide brute force / exploitation of admin services | Admin ports only from `var.office_cidr` (`/24` or narrower, validation rejects `0.0.0.0/0` and `::/0`); egress HTTPS only | IG005, IG007 | CKV_AWS_24, CKV_AWS_25, CKV_AWS_382 |
| 3 | IAM policy `Action = "*"`, `Resource = "*"` | Full administrator access; one leaked key = account takeover | Exact actions (`s3:ListBucket`, `s3:GetObject`, `s3:PutObject`, …) on the one bucket and its objects | IG006 | CKV_AWS_62, CKV_AWS_63, CKV_AWS_355 |

## Deliberate Checkov skips in `terraform/fixed/`

Skips are inline (`#checkov:skip=...`) with a written reason, so a reviewer
sees the decision rather than a silent gap:

- **CKV_AWS_144** (cross-region replication) and **CKV2_AWS_62** (event
  notifications): need production context this example does not have.
- **CKV_AWS_52** (MFA Delete): root-account process, managed outside a module.
- **CKV_AWS_145** (KMS CMK): SSE-S3 chosen for the example; documented upgrade.
- **CKV_AWS_18** on the log bucket itself: it is the log destination.
- **CKV2_AWS_5** (security group attached): example ships unattached.

Everything else in the fixed configuration is expected to pass Checkov, and
CI fails if it does not.
