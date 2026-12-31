import json
import os
import unittest
from unittest.mock import patch

from app import ai_explain, checks, scanner, security


class FakeResponse:
    def __init__(self, headers, status_code=200):
        self.headers = headers
        self.status_code = status_code
    def close(self):
        pass


class FakeSession:
    response = None
    def get(self, url, **kwargs):
        return self.response
    def close(self):
        pass
    @property
    def cookies(self):
        return []


class UrlValidationTests(unittest.TestCase):
    def test_blocks_private_and_metadata_ips(self):
        for url in [
            "http://127.0.0.1/admin",
            "http://10.0.0.5/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://localhost:8000/",
        ]:
            with self.assertRaises(ValueError, msg=url):
                security.validate_public_url(url)

    def test_blocks_credentials_and_bad_schemes(self):
        for url in ["https://user:pass@example.com/", "ftp://example.com/", "https://", ""]:
            with self.assertRaises(ValueError, msg=url):
                security.validate_public_url(url)

    def test_uppercase_scheme_and_public_ip(self):
        self.assertEqual(
            security.validate_public_url("HTTPS://93.184.216.34/path#frag"),
            "https://93.184.216.34/path",
        )

    def test_hostname_resolving_to_private_is_blocked(self):
        fake = [(2, 1, 6, "", ("10.1.2.3", 443))]
        with patch.object(security.socket, "getaddrinfo", return_value=fake):
            with self.assertRaises(ValueError):
                security.validate_public_url("https://sneaky.example.com/")

    def test_hostname_resolving_to_public_passes(self):
        fake = [(2, 1, 6, "", ("93.184.216.34", 443))]
        with patch.object(security.socket, "getaddrinfo", return_value=fake):
            self.assertEqual(
                security.validate_public_url("example.com"),
                "https://example.com/",
            )


class CheckTests(unittest.TestCase):
    def run_with_headers(self, headers):
        FakeSession.response = FakeResponse(headers)
        with patch.object(checks.requests, "Session", FakeSession):
            return checks.run_custom_checks("https://93.184.216.34/")

    def test_missing_headers_flagged(self):
        findings = self.run_with_headers({})
        details = " ".join(f["detail"] for f in findings)
        self.assertIn("HSTS", details)
        self.assertIn("Content-Security-Policy", details)
        self.assertIn("clickjacking", details)

    def test_csp_frame_ancestors_counts_as_clickjacking_protection(self):
        findings = self.run_with_headers({
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
        })
        self.assertEqual(findings, [])


class AiTests(unittest.TestCase):
    def setUp(self):
        os.environ["AI_PROVIDER"] = "openai"
        os.environ["AI_API_KEY"] = "test-key"

    def tearDown(self):
        os.environ.pop("AI_PROVIDER", None)
        os.environ.pop("AI_API_KEY", None)
        os.environ.pop("AI_MODEL", None)

    def test_malicious_priority_is_replaced(self):
        raw = json.dumps({"explanations": [{
            "index": 0,
            "plain_english": "x",
            "attacker_scenario": "y",
            "priority": '"><script>alert(1)</script>',
        }]})
        findings = [{"severity": "high", "detail": "d", "remediation": "r"}]
        with patch.object(ai_explain, "_call_openai", return_value=raw):
            out = ai_explain.explain_findings(findings)
        self.assertEqual(out[0]["ai_explanation"]["priority"], "optional")

    def test_provider_error_does_not_leak_secret(self):
        findings = [{"severity": "high", "detail": "d", "remediation": "r"}]
        with patch.object(ai_explain, "_call_openai", side_effect=Exception("key=SECRET123")):
            out = ai_explain.explain_findings(findings)
        self.assertNotIn("SECRET123", json.dumps(out))


class ScannerTests(unittest.TestCase):
    def test_failed_scan_does_not_stay_running(self):
        scans = {"1": {"status": "queued", "findings": []}}
        with patch.object(scanner, "run_custom_checks", side_effect=RuntimeError("boom")):
            scanner.run_scan("1", "https://93.184.216.34/", "passive", scans)
        self.assertEqual(scans["1"]["status"], "failed")
        self.assertTrue(scans["1"]["error"])

    def test_missing_nuclei_is_reported_not_silent(self):
        scans = {"1": {"status": "queued", "findings": []}}
        with patch.object(scanner, "run_custom_checks", return_value=[]), \
             patch.object(scanner, "run_deep_checks", return_value=[]), \
             patch.object(scanner.shutil, "which", return_value=None), \
             patch.object(scanner, "is_enabled", return_value=False):
            scanner.run_scan("1", "https://93.184.216.34/", "safe", scans)
        self.assertEqual(scans["1"]["status"], "completed")
        self.assertFalse(scans["1"]["nuclei_available"])
        self.assertIn("Nuclei is not installed", scans["1"]["findings"][0]["detail"])


if __name__ == "__main__":
    unittest.main()
