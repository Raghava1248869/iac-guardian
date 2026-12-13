#!/usr/bin/env python3
"""IaC Guardian: a small, dependency-free policy gate for Terraform files.

Scans .tf files for the three misconfiguration patterns this project is
built around (public S3, internet-open admin ports, wildcard IAM) plus the
bucket protections that should accompany them. It is a local/CI gate for
when Checkov is unavailable, not a replacement for a full IaC scanner:
it works on text patterns, so it cannot evaluate variables, modules or
dynamic blocks. CI runs Checkov as well.

Usage:
    python3 tools/iac_guardian.py terraform/fixed
    python3 tools/iac_guardian.py terraform/vulnerable --json

Exit code: 1 if any critical finding, else 0. (2 on usage errors.)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

ADMIN_PORTS = (22, 3389)
OPEN_CIDRS = ("0.0.0.0/0", "::/0")


@dataclass
class Finding:
    rule_id: str
    severity: str  # critical | high | medium
    title: str
    file: str
    line: int
    evidence: str
    remediation: str


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _blocks(text: str, keyword: str):
    """Yield (start_offset, block_text) for `keyword { ... }` blocks."""
    for match in re.finditer(rf'\b{keyword}(?:\s+"[^"]+")?\s*\{{', text):
        depth = 0
        i = match.end() - 1
        while i < len(text):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    yield match.start(), text[match.start() : i + 1]
                    break
            i += 1


def _resource_blocks(text: str, resource_type: str):
    pattern = re.compile(rf'resource\s+"{re.escape(resource_type)}"\s+"[^"]+"\s*\{{')
    for match in pattern.finditer(text):
        depth = 0
        i = match.end() - 1
        while i < len(text):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    yield match.start(), text[match.start() : i + 1]
                    break
            i += 1


def scan_text(text: str, filename: str) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule_id, severity, title, offset, evidence, remediation):
        findings.append(
            Finding(rule_id, severity, title, filename, _line_of(text, offset),
                    evidence.strip()[:160], remediation)
        )

    # IG001: public S3 ACL
    for m in re.finditer(r'acl\s*=\s*"(public-read|public-read-write|authenticated-read)"', text):
        add("IG001", "critical", f"Public S3 ACL ({m.group(1)})", m.start(), m.group(0),
            "Remove the ACL, enforce BucketOwnerEnforced ownership and block public access.")

    # IG002: bucket/IAM policy granting a public principal.
    # Only flag when the surrounding statement Allows (a Deny with
    # Principal "*" is the standard TLS-only guard and must not flag).
    for m in re.finditer(r'Principal\s*=\s*"\*"', text):
        window = text[max(0, m.start() - 400) : m.start() + 400]
        if re.search(r'Effect\s*=\s*"Allow"', window):
            add("IG002", "critical", "Policy allows a public principal", m.start(), m.group(0),
                "Scope the principal to named roles/accounts; never Allow Principal \"*\".")

    # IG005: security-group ingress open to the internet on admin ports.
    for start, block in _blocks(text, "ingress"):
        if not any(cidr in block for cidr in OPEN_CIDRS):
            continue
        protocol = re.search(r'protocol\s*=\s*"([^"]+)"', block)
        from_port = re.search(r"from_port\s*=\s*(\d+)", block)
        to_port = re.search(r"to_port\s*=\s*(\d+)", block)
        all_traffic = protocol and protocol.group(1) == "-1"
        lo = int(from_port.group(1)) if from_port else 0
        hi = int(to_port.group(1)) if to_port else 65535
        exposed = [p for p in ADMIN_PORTS if all_traffic or lo <= p <= hi]
        if exposed:
            add("IG005", "critical",
                f"Admin port(s) {exposed} open to the internet",
                start, block.splitlines()[0] if block else "ingress",
                "Restrict admin ingress to a named office/VPN CIDR variable with validation.")

    # Separate aws_security_group_rule / vpc_security_group_ingress_rule resources.
    for rtype in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
        for start, block in _resource_blocks(text, rtype):
            if "ingress" not in block and "ingress" not in rtype:
                continue
            if not any(cidr in block for cidr in OPEN_CIDRS):
                continue
            from_port = re.search(r"from_port\s*=\s*(\d+)", block)
            to_port = re.search(r"to_port\s*=\s*(\d+)", block)
            lo = int(from_port.group(1)) if from_port else 0
            hi = int(to_port.group(1)) if to_port else 65535
            exposed = [p for p in ADMIN_PORTS if lo <= p <= hi]
            if exposed:
                add("IG005", "critical",
                    f"Admin port(s) {exposed} open to the internet ({rtype})",
                    start, block.splitlines()[0],
                    "Restrict admin ingress to a named office/VPN CIDR variable with validation.")

    # IG006: wildcard IAM action and/or resource in an Allow statement.
    for m in re.finditer(r'Action\s*=\s*(\[[^\]]*\]|"[^"]*")', text):
        actions = m.group(1)
        window = text[max(0, m.start() - 400) : m.start() + 600]
        if not re.search(r'Effect\s*=\s*"Allow"', window):
            continue
        if re.search(r'"(\*|[a-z0-9-]+:\*)"', actions):
            add("IG006", "critical", "IAM policy allows wildcard actions", m.start(), m.group(0),
                "List the exact actions needed; never grant \"*\" or \"service:*\".")
    for m in re.finditer(r'Resource\s*=\s*"\*"', text):
        window = text[max(0, m.start() - 400) : m.start() + 400]
        if re.search(r'Effect\s*=\s*"Allow"', window):
            add("IG006", "critical", "IAM policy allows wildcard resource", m.start(), m.group(0),
                "Scope resources to the specific bucket/table/queue ARNs required.")

    # IG007: a variable defaulting an admin CIDR to the whole internet.
    for start, block in _blocks(text, "variable"):
        # Ignore validation blocks: rejecting 0.0.0.0/0 there is the fix.
        without_validation = re.sub(r"validation\s*\{.*?\n\s*\}", "", block, flags=re.S)
        if re.search(r'default\s*=\s*"(0\.0\.0\.0/0|::/0)"', without_validation):
            add("IG007", "high", "Variable defaults to an internet-wide CIDR", start,
                block.splitlines()[0],
                "Default to a narrow office/VPN CIDR and validate against 0.0.0.0/0.")

    return findings


def scan_directory(path: Path) -> list[Finding]:
    """Scan one directory of .tf files, including cross-file bucket checks."""
    tf_files = sorted(path.glob("*.tf"))
    findings: list[Finding] = []
    combined = ""
    for tf in tf_files:
        text = tf.read_text(encoding="utf-8")
        # Strip comment lines so a comment naming a missing resource
        # cannot satisfy a protection check.
        combined += "\n".join(
            line for line in text.splitlines()
            if not line.lstrip().startswith(("#", "//"))
        ) + "\n"
        findings.extend(scan_text(text, str(tf)))

    if 'resource "aws_s3_bucket"' in combined:
        first_bucket_file = next(
            (str(tf) for tf in tf_files if 'resource "aws_s3_bucket"' in tf.read_text(encoding="utf-8")),
            str(path),
        )
        protections = [
            ("IG003", "high", "No S3 Block Public Access configuration",
             "aws_s3_bucket_public_access_block",
             "Add aws_s3_bucket_public_access_block with all four settings true."),
            ("IG004", "medium", "No S3 versioning configuration",
             "aws_s3_bucket_versioning",
             "Enable bucket versioning for recovery from deletes/overwrites."),
            ("IG004", "medium", "No S3 default encryption configuration",
             "aws_s3_bucket_server_side_encryption_configuration",
             "Configure default server-side encryption (SSE-S3 or SSE-KMS)."),
            ("IG004", "medium", "No S3 access logging configuration",
             "aws_s3_bucket_logging",
             "Send server access logs to a separate, protected log bucket."),
        ]
        for rule_id, severity, title, marker, remediation in protections:
            if marker not in combined:
                findings.append(Finding(rule_id, severity, title, first_bucket_file, 1,
                                        f"missing {marker}", remediation))
        # Public access block present but not fully enabled.
        for tf in tf_files:
            text = tf.read_text(encoding="utf-8")
            for start, block in _resource_blocks(text, "aws_s3_bucket_public_access_block"):
                for setting in ("block_public_acls", "block_public_policy",
                                "ignore_public_acls", "restrict_public_buckets"):
                    if not re.search(rf"{setting}\s*=\s*true", block):
                        findings.append(Finding(
                            "IG003", "high",
                            f"Block Public Access setting {setting} is not true",
                            str(tf), _line_of(text, start), setting,
                            "Set all four Block Public Access settings to true."))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IaC Guardian Terraform policy gate")
    parser.add_argument("paths", nargs="+", help="Directories (or .tf files) to scan")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of text")
    args = parser.parse_args(argv)

    findings: list[Finding] = []
    for raw in args.paths:
        path = Path(raw)
        if path.is_dir():
            findings.extend(scan_directory(path))
        elif path.is_file() and path.suffix == ".tf":
            findings.extend(scan_text(path.read_text(encoding="utf-8"), str(path)))
        else:
            print(f"error: {raw} is not a directory or .tf file", file=sys.stderr)
            return 2

    findings.sort(key=lambda f: ({"critical": 0, "high": 1, "medium": 2}[f.severity],
                                 f.file, f.line))
    counts = {s: sum(1 for f in findings if f.severity == s)
              for s in ("critical", "high", "medium")}

    if args.json:
        print(json.dumps({"findings": [asdict(f) for f in findings],
                          "summary": counts}, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.rule_id} {f.title}")
            print(f"  {f.file}:{f.line}  {f.evidence}")
            print(f"  fix: {f.remediation}")
        print(f"\n{len(findings)} finding(s): {counts['critical']} critical, "
              f"{counts['high']} high, {counts['medium']} medium")

    return 1 if counts["critical"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
