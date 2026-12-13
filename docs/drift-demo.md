# Drift demo: why the fix belongs in code, not the console

> Status: **explained, not run live.** This walkthrough describes the
> behaviour Terraform is documented to have; it was not executed against a
> live AWS account for this project. It is written so it can be reproduced
> in an isolated sandbox account later.

## The setup

A security group managed by Terraform allows SSH from `0.0.0.0/0`
(`terraform/vulnerable/`). A scanner flags it. Two ways to "fix" it:

## Path A — console fix (does not survive)

1. An engineer opens the AWS console and edits the security group rule to
   their office IP. The scanner goes green. Ticket closed.
2. The Terraform code still says `cidr_blocks = ["0.0.0.0/0"]`. Code and
   reality now disagree — this is **drift**.
3. The next unrelated `terraform apply` (a tag change, a new instance)
   reconciles reality back to the code: Terraform sees the rule differs
   from the declared state and **re-opens SSH to the internet**.
4. Nobody notices, because the ticket was closed and the scanner finding
   was suppressed or assumed fixed. The exposure is back, silently.

Even `terraform plan` in CI only helps if someone reads the diff; the
console fix itself left no reviewable record of *why* the rule changed.

## Path B — fix-as-PR (survives)

1. The fix is a pull request changing the code to `cidr_blocks =
   [var.office_cidr]`, with validation rejecting `0.0.0.0/0`
   (`terraform/fixed/`).
2. CI on the PR runs the policy gate and Checkov: the finding disappears
   *in the diff*, before anything is applied.
3. A human reviews and merges; `terraform apply` then makes reality match
   the new code.
4. Every later apply keeps the restricted rule, because code and reality
   agree. If someone widens it in the console, the next plan shows the
   drift as a diff to revert — and the PR history shows who approved what.

## The lesson

For infrastructure as code, the code is the control. A console change is at
best temporary and at worst a false sense of closure; a reviewed PR fix is
durable, auditable and enforced by CI on every future change. That is the
workflow in [pr-workflow.md](pr-workflow.md).
