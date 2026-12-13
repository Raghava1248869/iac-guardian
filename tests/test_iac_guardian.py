"""Offline tests for tools/iac_guardian.py (stdlib unittest, no network)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import iac_guardian as guardian  # noqa: E402


def rule_ids(findings):
    return {f.rule_id for f in findings}


class TestVulnerableAndFixed(unittest.TestCase):
    def test_vulnerable_directory_is_flagged_critical(self):
        findings = guardian.scan_directory(ROOT / "terraform" / "vulnerable")
        self.assertTrue(any(f.severity == "critical" for f in findings))
        # Public ACL, public principal, open admin ports, wildcard IAM,
        # missing bucket protections.
        self.assertTrue({"IG001", "IG002", "IG003", "IG004", "IG005", "IG006"}
                        <= rule_ids(findings))

    def test_fixed_directory_is_clean(self):
        findings = guardian.scan_directory(ROOT / "terraform" / "fixed")
        self.assertEqual([], findings)


class TestEdgeCases(unittest.TestCase):
    def test_deny_public_principal_is_not_flagged(self):
        text = """
        policy = jsonencode({
          Statement = [{
            Effect    = "Deny"
            Principal = "*"
            Action    = "s3:*"
            Resource  = "arn:aws:s3:::example/*"
          }]
        })
        """
        self.assertEqual([], guardian.scan_text(text, "x.tf"))

    def test_open_https_ingress_is_not_flagged(self):
        text = """
        ingress {
          from_port   = 443
          to_port     = 443
          protocol    = "tcp"
          cidr_blocks = ["0.0.0.0/0"]
        }
        """
        self.assertEqual([], guardian.scan_text(text, "x.tf"))

    def test_wide_range_covering_ssh_is_flagged(self):
        text = """
        ingress {
          from_port   = 0
          to_port     = 65535
          protocol    = "tcp"
          cidr_blocks = ["0.0.0.0/0"]
        }
        """
        self.assertIn("IG005", rule_ids(guardian.scan_text(text, "x.tf")))

    def test_all_traffic_ipv6_is_flagged(self):
        text = """
        ingress {
          from_port        = 0
          to_port          = 0
          protocol         = "-1"
          ipv6_cidr_blocks = ["::/0"]
        }
        """
        self.assertIn("IG005", rule_ids(guardian.scan_text(text, "x.tf")))

    def test_service_wildcard_action_is_flagged(self):
        text = """
        Statement = [{
          Effect   = "Allow"
          Action   = ["s3:*"]
          Resource = "arn:aws:s3:::example/*"
        }]
        """
        self.assertIn("IG006", rule_ids(guardian.scan_text(text, "x.tf")))

    def test_scoped_policy_is_clean(self):
        text = """
        Statement = [{
          Effect   = "Allow"
          Action   = ["s3:GetObject", "s3:PutObject"]
          Resource = "arn:aws:s3:::example/*"
        }]
        """
        self.assertEqual([], guardian.scan_text(text, "x.tf"))

    def test_validation_rejecting_open_cidr_is_not_flagged(self):
        text = """
        variable "office_cidr" {
          type    = string
          default = "203.0.113.10/32"
          validation {
            condition     = var.office_cidr != "0.0.0.0/0"
            error_message = "must not be internet-wide"
          }
        }
        """
        self.assertEqual([], guardian.scan_text(text, "variables.tf"))

    def test_open_cidr_default_is_flagged(self):
        text = """
        variable "office_cidr" {
          type    = string
          default = "0.0.0.0/0"
        }
        """
        self.assertIn("IG007", rule_ids(guardian.scan_text(text, "variables.tf")))

    def test_partial_public_access_block_is_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "main.tf").write_text(
                'resource "aws_s3_bucket" "b" {}\n'
                'resource "aws_s3_bucket_public_access_block" "b" {\n'
                "  block_public_acls = true\n}\n"
            )
            findings = guardian.scan_directory(Path(tmp))
            self.assertIn("IG003", rule_ids(findings))


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "tools" / "iac_guardian.py"), *args],
            capture_output=True, text=True,
        )

    def test_cli_exit_codes(self):
        self.assertEqual(1, self.run_cli(str(ROOT / "terraform" / "vulnerable")).returncode)
        self.assertEqual(0, self.run_cli(str(ROOT / "terraform" / "fixed")).returncode)

    def test_cli_json_output(self):
        result = self.run_cli(str(ROOT / "terraform" / "vulnerable"), "--json")
        payload = json.loads(result.stdout)
        self.assertGreater(payload["summary"]["critical"], 0)
        self.assertTrue(all("rule_id" in f for f in payload["findings"]))


if __name__ == "__main__":
    unittest.main()
