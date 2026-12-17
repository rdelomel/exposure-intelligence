from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[3]
SCANNER_PATH = ROOT / "incident-research-workers" / "secret_scanner.py"
spec = importlib.util.spec_from_file_location("ei_secret_scanner", SCANNER_PATH)
scanner = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(scanner)


class RedactedSecretScannerTests(unittest.TestCase):
    def test_detects_supported_patterns_without_returning_secret_material(self):
        aws = "AKIA" + "1" * 16
        github = "ghp_" + "a" * 32
        slack = "xoxb-" + "1" * 12 + "-" + "2" * 12 + "-" + "a" * 20
        google = "AIza" + "a" * 35
        stripe = "sk_live_" + "a" * 24
        password = "CorrectHorseBatteryStaple123!"
        samples = [
            "AWS_ACCESS_KEY_ID=" + aws,
            "GITHUB_TOKEN=" + github,
            "SLACK_TOKEN=" + slack,
            "GOOGLE_KEY=" + google,
            "STRIPE_KEY=" + stripe,
            "-----BEGIN RSA PRIVATE KEY-----",
            'password = "' + password + '"',
        ]
        findings = scanner.scan_text("\n".join(samples))
        categories = {item["category"] for item in findings}
        self.assertEqual(categories, {
            "aws_access_key_id", "github_token", "slack_token",
            "google_api_key", "stripe_live_secret", "private_key_material",
            "credential_assignment",
        })
        rendered = repr(findings)
        for secret in (aws, github, slack, google, stripe, password):
            self.assertNotIn(secret, rendered)
        self.assertNotIn("-----BEGIN", rendered)
        self.assertTrue(all(set(item) == {"category", "line_number"} for item in findings))

    def test_reports_line_numbers_only(self):
        token = "AKIA" + "1" * 16
        findings = scanner.scan_text("ordinary text\nAWS=" + token + "\nmore text")
        self.assertEqual(findings, [{"category": "aws_access_key_id", "line_number": 2}])

    def test_ignores_common_placeholder_assignments(self):
        findings = scanner.scan_text(
            'password="changeme"\napi_key="your_api_key"\nsecret="placeholder"'
        )
        self.assertEqual(findings, [])

    def test_empty_and_nonmatching_content_returns_no_findings(self):
        self.assertEqual(scanner.scan_text("hello world\nnot a credential"), [])

    def test_rejects_non_text_and_oversized_input(self):
        with self.assertRaises(TypeError):
            scanner.scan_text(b"not text")
        with self.assertRaises(ValueError):
            scanner.scan_text("x" * (scanner.MAX_INPUT_BYTES + 1))

    def test_skips_pathological_long_lines(self):
        token = "AKIA" + "1" * 16
        findings = scanner.scan_text("x" * (scanner.MAX_LINE_CHARS + 1) + "\n" + token)
        self.assertEqual(findings, [{"category": "aws_access_key_id", "line_number": 2}])

    def test_caps_findings(self):
        token = "AKIA" + "1" * 16
        source = "\n".join(token for _ in range(150))
        self.assertEqual(len(scanner.scan_text(source)), scanner.MAX_FINDINGS)


if __name__ == "__main__":
    unittest.main()
