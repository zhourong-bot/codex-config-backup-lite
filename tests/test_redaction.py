"""Unit tests for the redaction logic (no filesystem, no network)."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import codex_config_backup as ccb


class TestKeyBasedRedaction(unittest.TestCase):
    def test_sensitive_key_in_json_is_redacted(self):
        fake_token = "sk-THISISNOTAREALTOKEN1234567890"
        src = json.dumps({
            "model": "gpt-5",
            "api_key": fake_token,
            "nested": {"oauth_token": "gho_abcdefghijklmnopqrstuvwxyz0123"},
        })
        result = ccb.redact_json_text(src)
        self.assertNotIn(fake_token, result.text)
        self.assertNotIn("gho_abcdefghijklmnopqrstuvwxyz0123", result.text)
        self.assertIn("gpt-5", result.text)  # non-sensitive fields survive
        self.assertTrue(len(result.hits) >= 2)

    def test_non_sensitive_json_is_untouched_besides_formatting(self):
        src = json.dumps({"theme": "dark", "editor": "vim"})
        result = ccb.redact_json_text(src)
        data = json.loads(result.text)
        self.assertEqual(data, {"theme": "dark", "editor": "vim"})
        self.assertEqual(result.hits, [])

    def test_toml_style_line_with_sensitive_key_is_redacted(self):
        fake_token = "sk-ant-FAKEFAKEFAKEFAKEFAKEFAKE12345"
        text = f'model = "gpt-5"\napi_key = "{fake_token}"\n'
        result = ccb.redact_text_line_based(text)
        self.assertNotIn(fake_token, result.text)
        self.assertIn('model = "gpt-5"', result.text)
        self.assertTrue(result.hits)

    def test_value_pattern_catches_token_under_innocuous_key(self):
        # A token-shaped value should be caught even if the key name is
        # not itself flagged (defense in depth for free-form text files).
        fake_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
        text = f"Remember my token: {fake_token}\n"
        result = ccb.redact_text_line_based(text)
        self.assertNotIn(fake_token, result.text)


class TestVerifyScan(unittest.TestCase):
    def test_verify_scan_flags_leftover_secret(self):
        fake_token = "AKIAABCDEFGHIJKLMNOP"
        text = json.dumps({"aws_access_key_id": fake_token})
        findings = ccb.scan_text_for_leftover_secrets(text)
        self.assertTrue(findings, "expected verify scan to flag an un-redacted AWS-style key")

    def test_verify_scan_is_clean_after_redaction(self):
        fake_token = "AKIAABCDEFGHIJKLMNOP"
        text = json.dumps({"aws_access_key_id": fake_token})
        redacted = ccb.redact_json_text(text)
        findings = ccb.scan_text_for_leftover_secrets(redacted.text)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
