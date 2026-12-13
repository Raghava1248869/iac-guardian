# IaC Guardian — Terraform misconfigurations, fixed as code

Project 3 of a three-project cloud-security portfolio
([CloudSentinel](https://github.com/Raghava1248869/cloudsentinel) ·
[ThreatWatch](https://github.com/Raghava1248869/threatwatch) · IaC Guardian).

The same three AWS misconfigurations, written twice in Terraform:

- **`terraform/vulnerable/`** — deliberately insecure: a public S3 bucket
  (public-read ACL + public bucket policy, no Block Public Access, no
  encryption, versioning or logging), a security group with SSH/RDP open
  to `0.0.0.0/0`, and an IAM policy with wildcard `Action`/`Resource`.
  **For scanning only. Never applied, in any account.**
- **`terraform/fixed/`** — the secure equivalents: Block Public Access on
  all four settings, bucket-owner-enforced ownership, versioning, default
  encryption, access logging to a protected log bucket, TLS-only bucket
  policy, admin ports restricted to a validated `office_cidr` variable
  (internet-wide ranges are rejected), and a least-privilege IAM policy
  scoped to one bucket.

A dependency-free Python policy gate (`tools/iac_guardian.py`) scans the
Terraform for these patterns and exits non-zero on critical findings, so
the check runs anywhere — CI also runs Checkov, `terraform fmt`/`validate`
and gitleaks.

## Quickstart

```bash
# Policy gate: fixed passes, vulnerable fails (exit 1)
python3 tools/iac_guardian.py terraform/fixed
python3 tools/iac_guardian.py terraform/vulnerable
python3 tools/iac_guardian.py terraform/vulnerable --json

# Tests (offline, stdlib only)
python3 -m unittest discover -s tests -v

# Terraform hygiene (validate only — this project never applies)
terraform fmt -check -recursive terraform
cd terraform/fixed && terraform init -backend=false && terraform validate
```

## Docs

- [docs/before-after.md](docs/before-after.md) — each misconfiguration,
  its risk, its fix, and the Checkov checks involved
- [docs/drift-demo.md](docs/drift-demo.md) — why a console fix gets
  reverted by the next apply and a PR fix survives (explained, not run live)
- [docs/pr-workflow.md](docs/pr-workflow.md) — the fix-as-PR process:
  automation proposes, humans review, nothing auto-merges

## Honest limitations

- The vulnerable examples are **scan fixtures**. They have never been
  applied to AWS, and neither has the fixed configuration as part of this
  project; `terraform validate` and the scanners are the evidence here,
  not a live deployment.
- `iac_guardian.py` is a text-pattern gate: it cannot evaluate variables,
  modules or dynamic blocks. It complements Checkov (which CI runs); it
  does not replace it.
- A few Checkov checks are skipped inline with written reasons where they
  need production context (replication, event notifications, MFA Delete,
  KMS CMK) — see `docs/before-after.md`.

## Credit

Inspired by the vulnerable-by-design concept of Bridgecrew's
[TerraGoat](https://github.com/bridgecrewio/terragoat) (Apache 2.0).
All Terraform and Python here was written from scratch for this project;
no TerraGoat code is copied.
