# Fix-as-PR workflow

How a scanner finding becomes a durable fix in this project. The rule that
matters most: **automation proposes, humans dispose — nothing auto-merges.**

## The loop

1. **Detect.** CI runs on every push and pull request:
   - `tools/iac_guardian.py` (this project's own gate) on the Terraform dirs
   - Checkov on `terraform/fixed/`
   - `terraform fmt -check` and `terraform validate` (fixed config)
   - gitleaks secret scan
   A critical finding fails the build; the finding text names the file,
   line, risk and remediation.
2. **Fix in code, one misconfiguration per PR.** Small, reviewable diffs:
   e.g. "Restrict SSH/RDP ingress to office_cidr" touches one security
   group and its variable validation — not a sweeping refactor. The PR
   description states the finding, the risk, the change, and the
   before/after scan result.
3. **CI re-scans the PR.** The gate must go green *on the diff itself*.
   The vulnerable examples are asserted to still fail, so the gate cannot
   be silently weakened to make a PR pass.
4. **Human review.** A reviewer checks intent, blast radius (who loses
   access when this rule tightens?), and any new Checkov skip — skips need
   a written reason inline, never a blanket disable.
5. **Merge, then apply from the merged code.** Apply happens from the
   reviewed commit, in the target account, by a human or a gated pipeline
   — never from a laptop working tree, and never for `terraform/vulnerable/`.
6. **Verify.** Re-run the scan against the deployed configuration; confirm
   the finding is gone and no new exposure appeared. Close the finding
   with a link to the merged PR.

## Guardrails

- **Never auto-merge** a security fix, however small. The review is where
  "tightening this rule breaks the on-call VPN" gets caught.
- **Never fix in the console** and call it done (see
  [drift-demo.md](drift-demo.md)); console changes are for incidents, and
  must be back-ported into code the same day.
- **No silent suppressions.** Every skipped check carries a reason and an
  owner; expired skips are re-reviewed.
- **Vulnerable examples are scan fixtures only.** They are labelled
  DO NOT APPLY, have no backend, and CI never runs `terraform apply`
  anywhere.
