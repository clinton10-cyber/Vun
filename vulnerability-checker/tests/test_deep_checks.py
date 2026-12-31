import json
import os
import unittest
from urllib.parse import urlparse

from app import deep_checks


def details(findings):
    return " | ".join(f["detail"] for f in findings)


def categories(findings):
    return set(f.get("category") for f in findings)


class AnalyzePageTests(unittest.TestCase):
    def test_bcrypt_hash_detected_and_redacted(self):
        fake_hash = "$2b$12$" + "A" * 53
        findings = deep_checks.analyze_page(
            "https://example.com/profile",
            '<script>const u={"password_hash":"%s"}</script>' % fake_hash,
            {},
        )
        self.assertIn("password_hash", categories(findings))
        self.assertNotIn(fake_hash, json.dumps(findings))

    def test_weak_labeled_md5_hash_detected(self):
        findings = deep_checks.analyze_page(
            "https://example.com/api/me",
            '{"password_hash":"' + "a" * 32 + '"}',
            {},
        )
        self.assertIn("MD5", details(findings))

    def test_finance_secret_and_hidden_amount(self):
        body = """
        <form method="post" action="/checkout">
          <input type="hidden" name="amount" value="5000">
          <input type="hidden" name="currency" value="NGN">
          <input name="card_number" autocomplete="cc-number">
        </form>
        <script>const k="sk_live_1234567890abcdefghij";</script>
        """
        findings = deep_checks.analyze_page("https://example.com/checkout", body, {})
        text = details(findings)
        self.assertIn("live secret key", text)
        self.assertIn("Hidden finance field", text)
        self.assertNotIn("sk_live_1234567890abcdefghij", json.dumps(findings))
        self.assertIn("finance", categories(findings))

    def test_admin_creation_role_field(self):
        body = """
        <form method="post" action="/register">
          <input name="email" type="email">
          <input name="password" type="password">
          <select name="role"><option value="user">User</option>
          <option value="admin">Admin</option></select>
          <input type="hidden" name="csrf_token" value="x">
        </form>
        """
        findings = deep_checks.analyze_page("https://example.com/register", body, {})
        self.assertIn("admin_creation", categories(findings))
        self.assertIn("role field", details(findings))

    def test_missing_csrf_on_transfer_form(self):
        body = """
        <form method="post" action="/wallet/transfer">
          <input name="amount"><input name="account_number">
        </form>
        """
        findings = deep_checks.analyze_page("https://example.com/wallet", body, {})
        self.assertIn("sender_verification", categories(findings))
        self.assertIn("CSRF", details(findings))

    def test_login_and_otp_rate_limit_surface(self):
        body = """
        <form method="post" action="/login">
          <input name="email" type="email">
          <input name="password" type="password">
          <input name="otp" autocomplete="one-time-code" maxlength="6">
        </form>
        """
        findings = deep_checks.analyze_page("https://example.com/login", body, {})
        self.assertIn("rate_limit", categories(findings))
        self.assertIn("OTP", details(findings))


class FakeSite:
    # Minimal fake target site for probe tests. No real requests are made.
    def __init__(self):
        self.login_attempts = 0
        self.webhook_posts = 0

    def __call__(self, method, url, headers=None, data=None, json_data=None, session=None):
        path = urlparse(url).path
        headers = headers or {}
        if path == "/__vulnscan_not_found_9f3a":
            return {"status": 404, "headers": {}, "body": "not found", "url": url}
        if path == "/":
            body = '<a href="/login">Login</a><script>const h="/webhooks/paystack";</script>'
            response_headers = {}
            if headers.get("Origin") == "https://evil.example":
                response_headers = {
                    "Access-Control-Allow-Origin": "https://evil.example",
                    "Access-Control-Allow-Credentials": "true",
                }
            return {"status": 200, "headers": response_headers, "body": body, "url": url}
        if path == "/admin":
            return {"status": 200, "headers": {}, "body": "<h1>Admin Panel</h1><p>Dashboard</p><a>Logout</a>", "url": url}
        if path == "/admin/register":
            body = '<h1>Create Admin</h1><form method="post"><input name="email"><input name="password" type="password"></form>'
            return {"status": 200, "headers": {}, "body": body, "url": url}
        if path == "/.env":
            return {"status": 200, "headers": {}, "body": "DB_PASSWORD=secret123\nAPP_SECRET=abc123\n", "url": url}
        if path == "/api/balance":
            return {"status": 200, "headers": {"Content-Type": "application/json"},
                    "body": '{"balance": 50000, "wallet": "main", "email": "a@example.com"}', "url": url}
        if path == "/api/admin/users":
            return {"status": 401, "headers": {}, "body": '{"error":"unauthorized"}', "url": url}
        if path == "/login" and method == "GET":
            body = """
            <form method="post" action="/login">
              <input name="email" type="email">
              <input name="password" type="password">
            </form>
            """
            return {"status": 200, "headers": {}, "body": body, "url": url}
        if path == "/login" and method == "POST":
            self.login_attempts += 1
            return {"status": 200, "headers": {}, "body": "Invalid email or password", "url": url}
        if path == "/webhooks/paystack" and method == "POST":
            self.webhook_posts += 1
            return {"status": 200, "headers": {}, "body": '{"received":true}', "url": url}
        return {"status": 404, "headers": {}, "body": "not found", "url": url}


class ProbeTests(unittest.TestCase):
    def setUp(self):
        os.environ["RATE_LIMIT_PROBE_ATTEMPTS"] = "3"

    def tearDown(self):
        os.environ.pop("RATE_LIMIT_PROBE_ATTEMPTS", None)

    def test_safe_probes_find_admin_env_and_finance_api(self):
        site = FakeSite()
        findings = deep_checks.run_deep_checks(
            "https://example.com/", "safe", request_func=site, sleep_seconds=0
        )
        text = details(findings)
        self.assertIn("Admin page appears accessible without login", text)
        self.assertIn("Sensitive file appears publicly accessible: /.env", text)
        self.assertIn("API endpoint returned data without authentication: /api/balance", text)
        self.assertIn("Admin creation or setup page", text)
        self.assertEqual(site.login_attempts, 0)
        self.assertEqual(site.webhook_posts, 0)

    def test_active_probes_rate_limit_cors_and_webhook_sender(self):
        site = FakeSite()
        findings = deep_checks.run_deep_checks(
            "https://example.com/", "active", request_func=site, sleep_seconds=0
        )
        text = details(findings)
        self.assertIn("No login rate limiting was observed after 3 invalid attempts", text)
        self.assertIn("CORS reflects an untrusted Origin", text)
        self.assertIn("Webhook accepted a test request with an invalid signature", text)
        self.assertEqual(site.login_attempts, 3)
        self.assertEqual(site.webhook_posts, 1)


if __name__ == "__main__":
    unittest.main()
