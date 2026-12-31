import json
import os
import unittest
from unittest.mock import patch

from app import ai_explain, scanner


class BadUserAiTests(unittest.TestCase):
    def setUp(self):
        os.environ["AI_PROVIDER"] = "openai"
        os.environ["AI_API_KEY"] = "test-key"

    def tearDown(self):
        os.environ.pop("AI_PROVIDER", None)
        os.environ.pop("AI_API_KEY", None)
        os.environ.pop("AI_MODEL", None)

    def test_ai_returns_bad_user_actions_and_summary(self):
        raw = json.dumps({
            "explanations": [{
                "index": 0,
                "plain_english": "The signup form lets the browser send a role.",
                "bad_user_can": [
                    "A bad user could create an admin account if the server trusts the role.",
                    "A bad user could create an admin account if the server trusts the role.",
                    "A bad user could change users and money settings after becoming admin.",
                ],
                "attacker_scenario": "The app may trust a role chosen by the visitor.",
                "priority": "fix_now",
            }],
            "bad_user_summary": {
                "headline": "A bad user may be able to take over this app.",
                "actions": [
                    "A bad user could create an admin account.",
                    "A bad user could change users and money settings.",
                ],
                "worst_case": "A bad user could become admin and control the app.",
                "fix_first": ["Ignore role values sent by the browser."],
            },
        })
        findings = [{
            "type": "admin_creation_role_field",
            "category": "admin_creation",
            "severity": "high",
            "detail": "Form contains a visitor-controlled role field",
            "remediation": "Ignore browser-supplied roles.",
        }]
        with patch.object(ai_explain, "_call_openai", return_value=raw):
            out, summary = ai_explain.explain_findings_with_summary(findings)
        self.assertEqual(summary["source"], "ai")
        self.assertIn("create an admin account", " ".join(summary["actions"]))
        self.assertEqual(len(out[0]["bad_user_can"]), 2)
        self.assertEqual(out[0]["ai_explanation"]["bad_user_can"], out[0]["bad_user_can"])

    def test_missing_ai_actions_fall_back_to_scanner_rules(self):
        raw = json.dumps({"explanations": [{
            "index": 0,
            "plain_english": "A payment secret is visible.",
            "attacker_scenario": "The secret should stay on the server.",
            "priority": "fix_now",
        }]})
        findings = [{
            "type": "finance_secret_exposed",
            "category": "finance",
            "severity": "critical",
            "detail": "Live secret key exposed in page content",
            "remediation": "Rotate the key and keep secrets server-side.",
        }]
        with patch.object(ai_explain, "_call_openai", return_value=raw):
            out, summary = ai_explain.explain_findings_with_summary(findings)
        self.assertEqual(summary["source"], "rules")
        self.assertIn("payment secret", " ".join(out[0]["bad_user_can"]))
        self.assertIn("payment", " ".join(summary["actions"]))

    def test_ai_disabled_still_says_what_bad_user_can_do(self):
        os.environ.pop("AI_PROVIDER", None)
        os.environ.pop("AI_API_KEY", None)
        findings = [
            {
                "type": "login_no_rate_limit_observed",
                "category": "rate_limit",
                "severity": "medium",
                "detail": "No login rate limiting was observed",
                "remediation": "Add per-account and per-IP login limits.",
            },
            {
                "type": "webhook_accepts_invalid_signature",
                "category": "sender_verification",
                "severity": "high",
                "detail": "Webhook accepted invalid signature",
                "remediation": "Verify webhook signatures.",
            },
        ]
        out, summary = ai_explain.explain_findings_with_summary(findings)
        text = " ".join(summary["actions"])
        self.assertEqual(summary["source"], "rules")
        self.assertIn("try many passwords", text)
        self.assertIn("fake payment", text)
        self.assertNotIn("ai_explanation", out[0])

    def test_provider_error_uses_fallback_and_does_not_leak_secret(self):
        findings = [{
            "type": "unauthenticated_api_data",
            "category": "finance",
            "severity": "critical",
            "detail": "API endpoint returned data without authentication: /api/balance",
            "remediation": "Require authentication and ownership checks.",
        }]
        with patch.object(ai_explain, "_call_openai", side_effect=Exception("key=SECRET123")):
            out, summary = ai_explain.explain_findings_with_summary(findings)
        self.assertNotIn("SECRET123", json.dumps({"out": out, "summary": summary}))
        self.assertIn("without logging in", " ".join(summary["actions"]))

    def test_no_findings_summary_is_honest(self):
        out, summary = ai_explain.explain_findings_with_summary([])
        self.assertEqual(out, [])
        self.assertEqual(summary["actions"], [])
        self.assertIn("No clear bad-user action", summary["headline"])


class BadUserScannerTests(unittest.TestCase):
    def test_scanner_stores_bad_user_summary_without_ai(self):
        scans = {"1": {"status": "queued", "findings": []}}
        finding = {
            "type": "admin_creation_role_field",
            "category": "admin_creation",
            "severity": "high",
            "detail": "Form contains a visitor-controlled role field",
            "remediation": "Ignore browser-supplied roles.",
        }
        with patch.object(scanner, "run_custom_checks", return_value=[finding]), \
             patch.object(scanner, "is_enabled", return_value=False):
            scanner.run_scan("1", "https://93.184.216.34/", "passive", scans)
        self.assertEqual(scans["1"]["status"], "completed")
        summary = scans["1"]["ai_bad_user_summary"]
        self.assertIn("create an admin", " ".join(summary["actions"]).lower())
        self.assertTrue(scans["1"]["findings"][0]["bad_user_can"])


if __name__ == "__main__":
    unittest.main()
