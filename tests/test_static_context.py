import unittest
from unittest.mock import patch
from urllib.parse import urlparse

from app import ai_explain, checks, deep_checks, scanner


class FakeResponse:
    def __init__(self, headers, body, status_code=200):
        self.headers = headers
        self.body = body
        self.status_code = status_code

    def iter_content(self, chunk_size=8192):
        yield self.body.encode("utf-8")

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


def run_page(headers, body):
    FakeSession.response = FakeResponse(headers, body)
    with patch.object(checks.requests, "Session", FakeSession):
        return checks.run_custom_checks("https://93.184.216.34/")


class StaticContextTests(unittest.TestCase):
    def test_static_countdown_page_gets_hardening_not_medium_vulns(self):
        # Like a Vercel countdown page: HSTS present, Server: Vercel,
        # other headers missing, no form, login, payment, or cookie.
        findings = run_page(
            {
                "Strict-Transport-Security": "max-age=63072000",
                "Server": "Vercel",
                "Content-Type": "text/html",
            },
            "<html><head><title>Welcome 2027</title></head><body>"
            "<h1>2027</h1><p>Days Hours Minutes Seconds</p>"
            "<p>Click anywhere</p></body></html>",
        )
        severities = [f["severity"] for f in findings]
        self.assertNotIn("critical", severities)
        self.assertNotIn("high", severities)
        self.assertNotIn("medium", severities)
        details = " | ".join(f["detail"] for f in findings)
        self.assertIn("Static page context", details)
        self.assertIn("Content-Security-Policy", details)
        self.assertNotIn("Server header", details)
        for finding in findings:
            self.assertEqual(
                ai_explain.bad_user_actions_for_finding(finding), []
            )
        summary = ai_explain.build_bad_user_summary(findings)
        self.assertEqual(summary["actions"], [])
        self.assertIn("static page", summary["headline"])

    def test_login_page_missing_headers_stays_medium(self):
        findings = run_page(
            {"Content-Type": "text/html"},
            '<form method="post" action="/login">'
            '<input name="email" type="email">'
            '<input name="password" type="password"></form>',
        )
        header_severities = [
            f["severity"] for f in findings if f["type"] == "missing_header"
        ]
        self.assertIn("medium", header_severities)
        self.assertNotIn(
            "static_site_context", [f["type"] for f in findings]
        )

    def test_external_contact_form_has_no_csrf_finding(self):
        findings = deep_checks.analyze_page(
            "https://example.com/contact",
            '<form method="post" action="https://formspree.io/f/abc">'
            '<input name="email" type="email"><textarea name="message">'
            "</textarea></form>",
            {},
        )
        self.assertNotIn("missing_csrf_token", [f["type"] for f in findings])

    def test_newsletter_form_csrf_is_info_not_medium(self):
        findings = deep_checks.analyze_page(
            "https://example.com/",
            '<form method="post" action="/newsletter">'
            '<input name="email" type="email"></form>',
            {},
        )
        csrf = [f for f in findings if f["type"] == "missing_csrf_token"]
        self.assertTrue(csrf)
        self.assertEqual(csrf[0]["severity"], "info")

    def test_unauthenticated_json_reply_is_not_api_data(self):
        def fake(method, url, headers=None, data=None, json_data=None, session=None):
            path = urlparse(url).path
            if path == "/api/me":
                return {
                    "status": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body": '{"authenticated": false}',
                    "url": url,
                }
            return {"status": 404, "headers": {}, "body": "not found", "url": url}

        findings = deep_checks.run_deep_checks(
            "https://example.com/", "safe", request_func=fake, sleep_seconds=0
        )
        types = [f["type"] for f in findings]
        self.assertNotIn("unauthenticated_api_data", types)
        self.assertNotIn("unauthenticated_api_response", types)

    def test_no_login_form_active_mode_reports_nothing_generic(self):
        def fake(method, url, headers=None, data=None, json_data=None, session=None):
            return {
                "status": 200,
                "headers": {},
                "body": "<h1>Welcome 2027</h1>",
                "url": url,
            }

        findings = deep_checks._probe_rate_limit(
            "https://example.com/", fake, 0
        )
        self.assertEqual(findings, [])

    def test_generic_nuclei_header_duplicates_are_filtered(self):
        self.assertTrue(scanner._is_generic_nuclei({
            "template_id": "http-missing-security-headers",
            "name": "HTTP Missing Security Headers",
            "detail": "Missing Content-Security-Policy",
        }))
        self.assertTrue(scanner._is_generic_nuclei({
            "template_id": "tech-detect",
            "name": "Tech Detection",
            "detail": "Vercel",
        }))
        self.assertFalse(scanner._is_generic_nuclei({
            "template_id": "exposed-admin-panel",
            "name": "Admin Panel Exposed",
            "detail": "Admin panel found",
        }))


if __name__ == "__main__":
    unittest.main()
