import difflib
import logging
import os
import re
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import requests

from .security import validate_public_url

logger = logging.getLogger(__name__)

# Deep checks added for rate limiting, finance, admin exposure, exposed
# password hashes, request-sender verification, and admin-creation surface.
# Safety boundary: these checks never create an admin account, never try a
# password list, never crack a hash, and never submit or tamper with a
# payment. The only active login test is a small capped number of invalid
# attempts with a fake test account in Active mode.

ADMIN_PATHS = [
    "/admin", "/admin/login", "/admin/dashboard", "/administrator",
    "/wp-admin/", "/wp-login.php", "/dashboard/admin", "/manage",
    "/management", "/phpmyadmin/",
]
ADMIN_CREATION_PATHS = [
    "/admin/register", "/register-admin", "/create-admin",
    "/admin/create", "/setup-admin", "/setup", "/install",
]
SENSITIVE_PATHS = [
    "/.env", "/.git/config", "/backup.sql", "/database.sql", "/db.sql",
    "/backup.zip", "/config.php.bak", "/wp-config.php.bak", "/server-status",
]
API_PATHS = [
    "/api/admin/users", "/api/admin", "/api/users", "/api/wallet",
    "/api/balance", "/api/transactions", "/api/payments",
    "/api/settings", "/api/me", "/api/profile",
]
LOGIN_PATHS = ["/login", "/signin", "/auth/login", "/admin/login"]

HASH_PATTERNS = [
    ("bcrypt", re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}"), "critical"),
    ("argon2", re.compile(r"\$argon2(?:id|i|d)\$[^\s\"'<>]+"), "critical"),
    ("scrypt", re.compile(r"\$scrypt\$[^\s\"'<>]+|scrypt:\d+:\d+:\d+\$[^\s\"'<>]+"), "critical"),
    ("pbkdf2", re.compile(r"pbkdf2_(?:sha1|sha256|sha512)\$\d+\$[^\s\"'<>]+"), "critical"),
    ("sha512crypt", re.compile(r"\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]+\$[./A-Za-z0-9]+"), "critical"),
    ("md5crypt", re.compile(r"\$1\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+"), "critical"),
]
LABELED_HASH_RE = re.compile(
    r"(?:password[_-]?hash|hashed[_-]?password|passwordHash)"
    r"[^A-Za-z0-9]{0,20}([a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b"
)
SECRET_PATTERNS = [
    ("Stripe or Paystack live secret key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("Flutterwave secret key", re.compile(r"\bFLWSECK(?:_TEST)?-[A-Za-z0-9-]{16,}\b")),
    ("generic live secret key", re.compile(r"\b(?:secret|private)[_-]?key\s*[:=]\s*[\"'][A-Za-z0-9_\-]{24,}[\"']", re.IGNORECASE)),
]
TEST_KEY_RE = re.compile(r"\b(?:sk|pk)_test_[A-Za-z0-9]{16,}\b")
WEBHOOK_RE = re.compile(r"https?://[^\s\"'<>]*webhook[^\s\"'<>]*|/[A-Za-z0-9/_-]*webhook[A-Za-z0-9/_-]*", re.IGNORECASE)
FINANCE_API_RE = re.compile(r"/api/[A-Za-z0-9/_-]*(?:transfer|withdraw|wallet|balance|payment|checkout|transaction)[A-Za-z0-9/_-]*", re.IGNORECASE)
ROLE_ADMIN_JS_RE = re.compile(r"(?:role|is_admin|isAdmin|user_type|account_type)\s*[:=]\s*[\"'](?:admin|superadmin|super_admin)[\"']", re.IGNORECASE)
TOKEN_STORAGE_RE = re.compile(r"(?:localStorage|sessionStorage)\.setItem\(\s*[\"'][^\"']*(?:token|jwt|session|refresh)[^\"']*[\"']", re.IGNORECASE)
SESSION_COOKIE_RE = re.compile(r"(sess|auth|token|jwt|login|account|csrf|xsrf|remember)", re.IGNORECASE)
AUTH_API_RE = re.compile(r"/api/[A-Za-z0-9/_-]*(?:auth|login|session|account|profile|users|admin)[A-Za-z0-9/_-]*", re.IGNORECASE)
CAPTCHA_RE = re.compile(r"recaptcha|hcaptcha|turnstile", re.IGNORECASE)


def _finding(kind, severity, detail, remediation="", category="", matched_at=""):
    item = {
        "type": kind,
        "severity": severity,
        "detail": detail,
        "source": "deep",
    }
    if remediation:
        item["remediation"] = remediation
    if category:
        item["category"] = category
    if matched_at:
        item["matched_at"] = matched_at
    return item


def _header(headers, name):
    if not headers:
        return ""
    try:
        value = headers.get(name)
        if value is not None:
            return str(value)
    except Exception:
        pass
    for key, value in dict(headers).items():
        if str(key).lower() == name.lower():
            return str(value)
    return ""


def _redact(value):
    text = str(value or "")
    if len(text) <= 8:
        return "****"
    return text[:8] + "****"


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.links = []
        self._form = None
        self._select = None

    def handle_starttag(self, tag, attrs):
        attr = {str(k).lower(): (v or "") for k, v in attrs}
        tag = tag.lower()
        if tag == "a" and attr.get("href"):
            self.links.append(attr["href"])
        elif tag == "form":
            self._form = {
                "action": attr.get("action", ""),
                "method": (attr.get("method") or "get").lower(),
                "id": attr.get("id", ""),
                "class": attr.get("class", ""),
                "name": attr.get("name", ""),
                "inputs": [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "button") and self._form is not None:
            self._form["inputs"].append({
                "name": attr.get("name", ""),
                "id": attr.get("id", ""),
                "type": (attr.get("type") or "text").lower(),
                "value": attr.get("value", ""),
                "autocomplete": attr.get("autocomplete", ""),
                "placeholder": attr.get("placeholder", ""),
                "maxlength": attr.get("maxlength", ""),
                "options": [],
            })
        elif tag == "select" and self._form is not None:
            self._select = {
                "name": attr.get("name", ""),
                "id": attr.get("id", ""),
                "type": "select",
                "value": "",
                "autocomplete": attr.get("autocomplete", ""),
                "placeholder": "",
                "maxlength": "",
                "options": [],
            }
            self._form["inputs"].append(self._select)
        elif tag == "option" and self._select is not None:
            self._select["options"].append(attr.get("value", ""))

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "form":
            self._form = None
            self._select = None
        elif tag == "select":
            self._select = None


def _parse_page(body):
    parser = _PageParser()
    try:
        parser.feed(body or "")
    except Exception:
        pass
    return {"forms": parser.forms, "links": parser.links}


def _form_label(form):
    parts = [form.get("action", ""), form.get("id", ""), form.get("class", ""), form.get("name", "")]
    parts.extend(i.get("name", "") + " " + i.get("id", "") for i in form.get("inputs", []))
    return " ".join(parts).lower()


def _input_label(item):
    return " ".join([
        item.get("name", ""), item.get("id", ""), item.get("autocomplete", ""),
        item.get("placeholder", ""),
    ]).lower()


def _has_password(form):
    return any(i.get("type") == "password" for i in form.get("inputs", []))


def _is_login_form(form):
    label = _form_label(form)
    return _has_password(form) and any(
        word in label for word in ("login", "signin", "sign-in", "auth", "username", "email")
    )


def _is_register_form(form):
    label = _form_label(form)
    return any(word in label for word in ("register", "signup", "sign-up", "create-account", "create_account"))


def _is_payment_form(form):
    label = _form_label(form)
    if any(word in label for word in ("checkout", "payment", "paystack", "stripe", "flutterwave", "card", "cvv", "cvc")):
        return True
    return any(
        word in _input_label(i)
        for i in form.get("inputs", [])
        for word in ("cc-number", "card-number", "card_number", "cvv", "cvc")
    )


def classify_page_surface(body, headers=None, cookie_names=None):
    # Context matters. A static countdown page with no login, payment,
    # account form, or session cookie should not get the same medium
    # header findings and scary bad-user text as a wallet or admin app.
    body = body or ""
    page = _parse_page(body)
    forms = page["forms"]
    links = page["links"]
    has_password = any(_has_password(f) for f in forms)
    has_login = any(_is_login_form(f) for f in forms)
    has_register = any(_is_register_form(f) for f in forms)
    has_payment = any(_is_payment_form(f) for f in forms)
    sensitive_form = any(
        any(word in _form_label(f) for word in (
            "transfer", "withdraw", "wallet", "balance", "admin", "role",
            "password", "checkout", "payment",
        ))
        for f in forms
    )
    account_link = any(
        re.search(r"/(login|signin|sign-in|register|signup|sign-up|admin|account|dashboard|checkout)(/|$|\?)",
                  urlparse(urljoin("https://example.invalid/", href)).path.lower())
        for href in links
    )
    finance_api = bool(FINANCE_API_RE.search(body))
    auth_api = bool(AUTH_API_RE.search(body))
    session_cookie = any(
        SESSION_COOKIE_RE.search(str(name or ""))
        for name in (cookie_names or [])
    )
    sensitive = bool(
        has_password or has_payment or has_register or sensitive_form
        or finance_api or auth_api or session_cookie
    )
    if sensitive:
        sensitivity = "sensitive"
    elif forms or account_link:
        sensitivity = "low"
    else:
        sensitivity = "static"
    return {
        "sensitivity": sensitivity,
        "is_static": sensitivity == "static",
        "is_low_sensitivity": sensitivity != "sensitive",
        "has_form": bool(forms),
        "has_password": has_password,
        "has_login": has_login,
        "has_register": has_register,
        "has_payment": has_payment,
        "has_account_link": account_link,
        "has_finance_api": finance_api,
        "has_auth_api": auth_api,
        "has_session_cookie": session_cookie,
    }


def analyze_page(url, body, headers=None):
    # Passive analysis of one fetched page. This runs in every mode.
    findings = []
    seen = set()

    def add(item):
        key = (item["type"], item["detail"])
        if key not in seen:
            seen.add(key)
            findings.append(item)

    body = body or ""
    lower = body.lower()
    parsed_url = urlparse(url)
    page = _parse_page(body)
    forms = page["forms"]
    links = page["links"]
    has_captcha = bool(CAPTCHA_RE.search(body))
    has_rate_headers = bool(
        _header(headers, "X-RateLimit-Limit")
        or _header(headers, "RateLimit-Limit")
        or _header(headers, "Retry-After")
    )

    # CORS sender verification, passive part.
    acao = _header(headers, "Access-Control-Allow-Origin").strip()
    acac = _header(headers, "Access-Control-Allow-Credentials").strip().lower()
    if acao == "*" and acac == "true":
        add(_finding(
            "cors_wildcard_credentials", "high",
            "CORS allows any origin with credentials (Access-Control-Allow-Origin: * plus Allow-Credentials: true)",
            "Only allow trusted origins, and never combine a wildcard origin with credentials.",
            "sender_verification", url,
        ))

    # Exposed password hashes. Values are never included in findings.
    for algorithm, pattern, severity in HASH_PATTERNS:
        count = len(pattern.findall(body))
        if count:
            add(_finding(
                "password_hash_exposed", severity,
                "Exposed %s password hash found in page content (%d match%s, value redacted)" % (
                    algorithm, count, "" if count == 1 else "es"
                ),
                "Remove hashes from pages and API responses, force a password reset for affected users, and store passwords with Argon2id or bcrypt on the server only.",
                "password_hash", url,
            ))
    for match in LABELED_HASH_RE.finditer(body):
        hex_len = len(match.group(1))
        algorithm = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}.get(hex_len, "hex")
        add(_finding(
            "weak_password_hash_exposed", "critical" if hex_len <= 40 else "high",
            "Exposed password hash labeled in page content looks like unsalted %s (value redacted)" % algorithm,
            "Never return password hashes to the browser. Migrate password storage to Argon2id or bcrypt and reset affected passwords.",
            "password_hash", url,
        ))

    # Finance secrets in frontend code.
    for name, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(body):
            add(_finding(
                "finance_secret_exposed", "critical",
                "%s exposed in page content (%s)" % (name, _redact(match.group(0))),
                "Revoke and rotate this key now. Secret payment keys belong only on the server, never in HTML or JavaScript.",
                "finance", url,
            ))
            break
    if TEST_KEY_RE.search(body):
        add(_finding(
            "payment_test_key", "low",
            "Payment test key found in page content",
            "Confirm this is not a production page. Test keys on a live checkout can break real payments or hide misconfiguration.",
            "finance", url,
        ))

    webhook_paths = sorted(set(WEBHOOK_RE.findall(body)))[:5]
    for hook in webhook_paths:
        add(_finding(
            "webhook_endpoint_found", "info",
            "Webhook endpoint referenced in page content: %s" % hook[:160],
            "Verify the provider signature on every webhook before trusting it, reject invalid signatures, and make handling idempotent so replayed events cannot credit an account twice.",
            "sender_verification", url,
        ))

    finance_apis = sorted(set(FINANCE_API_RE.findall(body)))[:5]
    for api in finance_apis:
        add(_finding(
            "finance_api_surface", "info",
            "Finance API endpoint referenced in page content: %s" % api[:160],
            "Require authentication and ownership checks on this endpoint, calculate amounts on the server, use idempotency keys for transfers and payments, and enforce transaction limits.",
            "finance", url,
        ))

    if ROLE_ADMIN_JS_RE.search(body):
        signup_surface = any(_is_register_form(f) for f in forms) or bool(
            re.search(r"(register|signup|sign-up|create[-_ ]?user|create[-_ ]?account)", lower)
        )
        add(_finding(
            "admin_role_in_client_code", "high" if signup_surface else "medium",
            "Client code appears to send an admin role value when creating or updating a user",
            "The server must ignore any role sent by the browser. New users should always start as normal users, and only an existing admin should be able to promote an account.",
            "admin_creation", url,
        ))

    if TOKEN_STORAGE_RE.search(body):
        add(_finding(
            "token_in_web_storage", "medium",
            "Auth token appears to be stored in localStorage or sessionStorage",
            "Prefer a Secure, HttpOnly, SameSite cookie for session tokens so JavaScript and XSS cannot read the token directly.",
            "sender_verification", url,
        ))

    if parsed_url.scheme == "https" and re.search(r"(?:src|href)\s*=\s*[\"']http://", body, re.IGNORECASE):
        add(_finding(
            "mixed_content", "medium",
            "HTTPS page loads resources over plain HTTP (mixed content)",
            "Load every script, style, and image over HTTPS, especially on login, admin, and payment pages.",
            "finance" if any(_is_payment_form(f) for f in forms) else "sender_verification",
            url,
        ))

    for form in forms:
        label = _form_label(form)
        action = form.get("action") or url
        action_url = urljoin(url, action)
        action_host = urlparse(action_url).hostname
        is_login = _is_login_form(form)
        is_register = _is_register_form(form)
        is_payment = _is_payment_form(form)
        sensitive_action = any(
            word in label
            for word in ("transfer", "withdraw", "payment", "checkout", "delete",
                         "password", "admin", "role", "settings", "profile", "wallet")
        )

        # Prefilled password values.
        for item in form.get("inputs", []):
            if item.get("type") == "password" and item.get("value"):
                add(_finding(
                    "password_value_in_html", "high",
                    "Password field is prefilled with a value in the HTML",
                    "Never render a password or password hash into a page. Leave password fields empty.",
                    "password_hash", url,
                ))

        # Admin-creation surface: role fields a visitor can control.
        for item in form.get("inputs", []):
            name = (item.get("name") or item.get("id") or "").lower()
            if re.search(r"(role|is_admin|isadmin|user_type|account_type|permission|privilege|admin)", name):
                values = [item.get("value", "")] + item.get("options", [])
                admin_value = any(str(v).strip().lower() in ("admin", "superadmin", "super_admin", "1", "true") for v in values)
                if is_register or admin_value or item.get("type") == "hidden":
                    add(_finding(
                        "admin_creation_role_field", "high" if is_register or admin_value else "medium",
                        "Form contains a visitor-controlled role field named '%s'%s" % (
                            name, " with an admin value" if admin_value else ""
                        ),
                        "Remove role fields from public forms. The server must assign the default role itself and ignore role values sent by the browser, so a hacker cannot create an admin account by editing the request.",
                        "admin_creation", url,
                    ))

        # Finance: client-controlled amount fields.
        for item in form.get("inputs", []):
            name = (item.get("name") or item.get("id") or "").lower()
            if item.get("type") == "hidden" and re.search(r"(amount|price|total|cost|currency|balance)", name):
                add(_finding(
                    "client_controlled_amount", "medium",
                    "Hidden finance field named '%s' is sent from the browser" % name,
                    "Do not trust amount, price, total, or currency from the browser. Recalculate on the server from the product or order ID and verify the paid amount with the payment provider before crediting anything.",
                    "finance", url,
                ))

        # Raw card handling.
        card_inputs = [
            i for i in form.get("inputs", [])
            if any(w in _input_label(i) for w in ("cc-number", "card-number", "card_number", "cvv", "cvc"))
        ]
        if card_inputs:
            add(_finding(
                "raw_card_form", "medium",
                "Page appears to collect raw card details in its own form",
                "Use hosted payment fields from your provider, such as Stripe Elements or Paystack inline, so card numbers never touch your server and PCI scope stays small.",
                "finance", url,
            ))
            if parsed_url.scheme != "https" or urlparse(action_url).scheme != "https":
                add(_finding(
                    "card_form_not_https", "critical",
                    "Card or payment form is not fully over HTTPS",
                    "Serve payment pages only over HTTPS and post them only to HTTPS endpoints.",
                    "finance", url,
                ))

        if is_payment and not _header(headers, "Content-Security-Policy"):
            add(_finding(
                "payment_page_no_csp", "high",
                "Payment or checkout form found on a page without a Content-Security-Policy",
                "Add a strict CSP to payment pages to reduce script injection and payment skimming risk.",
                "finance", url,
            ))

        # Sender verification: CSRF tokens on state-changing forms.
        if form.get("method") == "post":
            has_csrf = any(
                re.search(r"(csrf|xsrf|authenticity|_token)", (i.get("name") or i.get("id") or "").lower())
                for i in form.get("inputs", [])
            )
            external_form = bool(
                action_host and parsed_url.hostname and action_host != parsed_url.hostname
            )
            if not has_csrf and not (
                external_form and not (sensitive_action or is_payment or _has_password(form))
            ):
                if sensitive_action or is_payment:
                    severity = "high"
                elif is_login or is_register:
                    severity = "low"
                elif any(word in label for word in (
                    "search", "newsletter", "subscribe", "contact", "comment", "feedback"
                )):
                    severity = "info"
                else:
                    severity = "low"
                add(_finding(
                    "missing_csrf_token", severity,
                    "POST form to %s has no visible CSRF token" % urlparse(action_url).path,
                    "Add an unpredictable CSRF token to state-changing forms and verify it on the server, check Origin or Referer for sensitive actions, and keep session cookies SameSite=Lax or Strict. This can be a false positive if the form uses an Authorization header instead of cookies.",
                    "sender_verification", url,
                ))
        elif form.get("method") == "get" and (_has_password(form) or sensitive_action):
            add(_finding(
                "sensitive_form_uses_get", "high",
                "Sensitive form uses GET, so values can leak into URLs, logs, and browser history",
                "Use POST over HTTPS for login, payment, transfer, password, and admin actions.",
                "sender_verification", url,
            ))

        # Password or payment data posted to another host.
        if action_host and parsed_url.hostname and action_host != parsed_url.hostname:
            if _has_password(form) or is_payment:
                add(_finding(
                    "sensitive_form_external_action", "high",
                    "Login or payment form posts to a different host: %s" % action_host,
                    "Confirm this external host is really your payment or identity provider. Passwords should normally post only to your own domain.",
                    "sender_verification", url,
                ))

        # Rate-limit surface that passive checks can identify.
        if is_login and not has_captcha and not has_rate_headers:
            add(_finding(
                "login_rate_limit_unconfirmed", "info",
                "Login form found, but no CAPTCHA or rate-limit headers were visible",
                "Run Active mode for a small controlled invalid-login probe. Protect login with per-account and per-IP rate limits, progressive delays, MFA for admins, and CAPTCHA after repeated failures.",
                "rate_limit", url,
            ))
        if any(word in label for word in ("forgot", "reset-password", "password-reset")):
            add(_finding(
                "password_reset_surface", "info",
                "Password reset form found",
                "Rate limit reset requests, always show the same generic response whether the account exists or not, and make reset tokens single-use and short-lived.",
                "rate_limit", url,
            ))
        for item in form.get("inputs", []):
            name = (item.get("name") or item.get("id") or "").lower()
            if re.search(r"(otp|one[-_]?time|verification[-_]?code)", name) or item.get("autocomplete") == "one-time-code":
                add(_finding(
                    "otp_bruteforce_surface",
                    "medium" if form.get("method") == "post" else "low",
                    "OTP or verification code field found",
                    "Limit OTP attempts per account and per IP, expire codes quickly, invalidate a code after a few wrong tries, and alert on repeated failures.",
                    "rate_limit", url,
                ))

    for href in links:
        link_url = urljoin(url, href)
        path = urlparse(link_url).path.lower()
        query = urlparse(link_url).query.lower()
        if re.search(r"(register-admin|create-admin|admin/register|setup-admin|/install\b)", path):
            add(_finding(
                "admin_creation_link", "high",
                "Page links to an admin creation or setup route: %s" % path,
                "Disable setup and admin-registration routes after installation. Only an existing admin with MFA should create another admin, with an audit log entry.",
                "admin_creation", url,
            ))
        elif re.search(r"(^|/)(admin|administrator|wp-admin|phpmyadmin)(/|$)", path):
            add(_finding(
                "admin_link_public", "info",
                "Public page links to an admin route: %s" % path,
                "Admin login pages should have MFA, rate limiting, and ideally an IP allowlist or VPN. Do not rely on hiding the URL alone.",
                "admin", url,
            ))
        if re.search(r"(amount|price|total)=", query):
            add(_finding(
                "amount_in_url", "medium",
                "Link contains an amount or price in the URL query string",
                "Amounts in URLs are easy to edit. Recalculate the amount on the server and verify it with the payment provider before giving value.",
                "finance", url,
            ))

    return findings


def _request(method, url, headers=None, data=None, json_data=None, session=None):
    # One unauthenticated probe request. Redirects are not followed so the
    # caller can see whether a route redirects to a login page.
    try:
        target = validate_public_url(url)
    except ValueError:
        return None
    requester = session or requests
    merged = {"User-Agent": "VulnScanner/1.0 (+educational)"}
    if headers:
        merged.update(headers)
    try:
        response = requester.request(
            method, target, headers=merged, data=data, json=json_data,
            timeout=(2, 4), allow_redirects=False, stream=True,
        )
    except requests.exceptions.RequestException as exc:
        logger.info("Deep probe failed: %s", type(exc).__name__)
        return None
    try:
        chunks = []
        total = 0
        for chunk in response.iter_content(chunk_size=8192):
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total >= 262144:
                break
        body = b"".join(chunks).decode("utf-8", "ignore")
        return {
            "status": response.status_code,
            "headers": dict(response.headers),
            "body": body,
            "url": target,
        }
    finally:
        response.close()


def _base_url(url):
    parsed = urlparse(url)
    return "%s://%s" % (parsed.scheme, parsed.netloc)


def _title(body):
    match = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.IGNORECASE | re.DOTALL)
    return re.sub(r"\s+", " ", match.group(1)).strip().lower() if match else ""


def _looks_like_baseline(result, baseline):
    # Many single-page apps return the homepage with HTTP 200 for every
    # path. Comparing with a random missing path prevents reporting every
    # admin and API route as exposed on those sites.
    if not result or not baseline or baseline.get("status") != 200:
        return False
    body = result.get("body") or ""
    base_body = baseline.get("body") or ""
    if body.strip() == base_body.strip():
        return True
    if _title(body) and _title(body) == _title(base_body):
        longer = max(len(body), len(base_body), 1)
        if abs(len(body) - len(base_body)) / longer < 0.10:
            return True
    return difflib.SequenceMatcher(None, body[:4000], base_body[:4000]).ratio() > 0.92


def _sleep(seconds):
    if seconds:
        time.sleep(seconds)


def _probe_admin(base, request_func, baseline, sleep_seconds):
    accessible = []
    login_pages = []
    protected = []
    findings = []
    for path in ADMIN_PATHS:
        result = request_func("GET", base + path)
        _sleep(sleep_seconds)
        if not result:
            continue
        status = result["status"]
        body = result.get("body") or ""
        lower = body.lower()
        location = _header(result.get("headers"), "Location").lower()
        if status == 200 and not _looks_like_baseline(result, baseline):
            page = _parse_page(body)
            has_login = any(_is_login_form(f) or _has_password(f) for f in page["forms"])
            dashboard = any(
                word in lower
                for word in ("logout", "sign out", "dashboard", "user management",
                             "admin panel", "welcome, admin", "manage users")
            )
            if dashboard and not has_login:
                accessible.append(path)
            elif has_login:
                login_pages.append(path)
            elif "admin" in _title(body) or any(
                phrase in lower
                for phrase in ("admin login", "administrator login", "admin sign in")
            ):
                login_pages.append(path)
        elif status in (301, 302, 303, 307, 308) and "login" in location:
            protected.append(path)
        elif status in (401, 403):
            protected.append(path)

    if accessible:
        findings.append(_finding(
            "admin_accessible_without_login", "critical",
            "Admin page appears accessible without login: %s" % ", ".join(accessible),
            "Require authentication and an admin role check on the server for every admin page and API. Hiding the link is not protection.",
            "admin", base + accessible[0],
        ))
    if login_pages:
        findings.append(_finding(
            "admin_login_exposed", "low",
            "Admin login page is publicly reachable: %s" % ", ".join(login_pages),
            "Protect admin login with MFA, strict rate limiting, account lockout or progressive delay, and an IP allowlist or VPN where possible.",
            "admin", base + login_pages[0],
        ))
    if protected and not accessible:
        findings.append(_finding(
            "admin_routes_protected", "info",
            "Some admin routes redirect to login or return 401/403: %s" % ", ".join(protected[:5]),
            "Keep server-side role checks on admin APIs too, not only on the admin page.",
            "admin", base,
        ))
    return findings


def _sensitive_marker(path, body, headers):
    lower = (body or "").lower()
    if path == "/.env":
        return bool(re.search(r"^[A-Z0-9_]+\s*=\s*\S+", body or "", re.MULTILINE)) and any(
            word in lower for word in ("password", "secret", "database", "db_", "api_key", "token")
        )
    if path == "/.git/config":
        return "[core]" in lower or "repositoryformatversion" in lower
    if path.endswith(".sql"):
        return any(word in lower for word in ("create table", "insert into", "copy public", "password"))
    if path.endswith(".zip"):
        return (body or "").startswith("PK") or "zip" in _header(headers, "Content-Type").lower()
    if path.endswith(".bak"):
        return "<?php" in lower or "password" in lower or "db_" in lower
    if path == "/server-status":
        return "apache server status" in lower or "server uptime" in lower
    return False


def _probe_sensitive_files(base, request_func, baseline, sleep_seconds):
    findings = []
    blocked = []
    for path in SENSITIVE_PATHS:
        result = request_func("GET", base + path)
        _sleep(sleep_seconds)
        if not result:
            continue
        if result["status"] == 200 and not _looks_like_baseline(result, baseline):
            body = result.get("body") or ""
            if _sensitive_marker(path, body, result.get("headers")):
                # Reuse hash and secret detection on exposed files, redacted.
                findings.extend(analyze_page(base + path, body, result.get("headers")))
                findings.append(_finding(
                    "sensitive_file_exposed", "critical",
                    "Sensitive file appears publicly accessible: %s" % path,
                    "Block this path at the web server, remove backups and env files from the public folder, and rotate every secret that was in the file.",
                    "password_hash" if path.endswith(".sql") else "admin",
                    base + path,
                ))
            elif path in ("/.env", "/.git/config") and body.strip() and "<html" not in body.lower()[:200]:
                findings.append(_finding(
                    "possible_sensitive_file", "medium",
                    "Possible sensitive file returned HTTP 200: %s. Verify manually." % path,
                    "Confirm the file contents are not public. Block dotfiles and backup files at the web server.",
                    "admin", base + path,
                ))
        elif result["status"] in (401, 403):
            blocked.append(path)
    if blocked:
        findings.append(_finding(
            "sensitive_files_blocked", "info",
            "Some sensitive paths return 401/403, which is good: %s" % ", ".join(blocked[:5]),
            "Keep blocking dotfiles, backups, and database dumps at the web server or CDN.",
            "admin", base,
        ))
    return findings


def _probe_apis(base, request_func, baseline, sleep_seconds):
    findings = []
    protected = []
    for path in API_PATHS:
        result = request_func("GET", base + path)
        _sleep(sleep_seconds)
        if not result:
            continue
        status = result["status"]
        body = (result.get("body") or "").strip()
        if status in (401, 403):
            protected.append(path)
            continue
        if status != 200 or _looks_like_baseline(result, baseline):
            continue
        lower = body.lower()
        looks_json = body.startswith("{") or body.startswith("[")
        if not looks_json:
            continue
        data_marker = any(
            word in lower
            for word in ('"email"', '"balance"', '"wallet"', '"role"', '"is_admin"',
                         '"users"', '"amount"', '"token"', '"password"', '"transactions"')
        )
        if any(word in path for word in ("wallet", "balance", "transaction", "payment")):
            category = "finance"
        elif "admin" in path or "users" in path:
            category = "admin"
        else:
            category = "sender_verification"
        unauthenticated_reply = bool(re.search(
            r'"authenticated"\s*:\s*false|unauthorized|not authenticated|'
            r'login required|authentication required', lower))
        if unauthenticated_reply and not data_marker:
            protected.append(path)
            continue
        if data_marker:
            findings.append(_finding(
                "unauthenticated_api_data", "critical" if category in ("finance", "admin") else "high",
                "API endpoint returned data without authentication: %s" % path,
                "Require a valid session or token on the server, check the user owns the requested account or wallet, and return 401 or 403 for anonymous requests. Never trust a user ID sent by the browser alone.",
                category, base + path,
            ))
            findings.extend(analyze_page(base + path, body, result.get("headers")))
        else:
            findings.append(_finding(
                "unauthenticated_api_response", "low",
                "API endpoint returned JSON without authentication: %s. Verify it contains no private data." % path,
                "Confirm anonymous users should see this response. Private account, wallet, and admin APIs should return 401 or 403 without a valid session.",
                category, base + path,
            ))
    if protected:
        findings.append(_finding(
            "api_auth_required", "info",
            "Some private API routes correctly require authentication: %s" % ", ".join(protected[:5]),
            "Keep authentication and ownership checks on every private API route, including finance and admin routes.",
            "sender_verification", base,
        ))
    return findings


def _probe_admin_creation(base, request_func, baseline, sleep_seconds):
    findings = []
    for path in ADMIN_CREATION_PATHS:
        result = request_func("GET", base + path)
        _sleep(sleep_seconds)
        if not result or result["status"] != 200:
            continue
        if _looks_like_baseline(result, baseline):
            continue
        body = result.get("body") or ""
        lower = body.lower()
        page = _parse_page(body)
        has_password = any(_has_password(f) for f in page["forms"])
        creation_words = any(
            word in lower
            for word in ("create admin", "register admin", "admin registration",
                         "setup", "install", "create account", "sign up", "register")
        )
        if has_password and creation_words:
            findings.append(_finding(
                "admin_creation_page_exposed", "high",
                "Admin creation or setup page appears publicly reachable: %s. No account was created by this scan." % path,
                "Disable setup routes after installation. Only an existing admin with MFA should create another admin, the server must ignore browser-supplied roles, and every admin creation should be audit logged and alerted.",
                "admin_creation", base + path,
            ))
    return findings


def _probe_cors(url, request_func):
    result = request_func("GET", url, headers={"Origin": "https://evil.example"})
    if not result:
        return []
    acao = _header(result.get("headers"), "Access-Control-Allow-Origin").strip()
    acac = _header(result.get("headers"), "Access-Control-Allow-Credentials").strip().lower()
    if acao == "https://evil.example" and acac == "true":
        return [_finding(
            "cors_reflects_any_origin", "critical",
            "CORS reflects an untrusted Origin and allows credentials, so other websites may read authenticated responses",
            "Allow only your own trusted origins. Verify the Origin on the server instead of reflecting whatever sender asks.",
            "sender_verification", url,
        )]
    if acao == "https://evil.example":
        return [_finding(
            "cors_reflects_origin", "low",
            "CORS reflects an untrusted Origin header",
            "Use an allowlist of trusted origins for CORS, especially on account, finance, and admin APIs.",
            "sender_verification", url,
        )]
    if acao == "*" and acac == "true":
        return [_finding(
            "cors_wildcard_credentials", "high",
            "CORS allows any origin with credentials",
            "Only allow trusted origins, and never combine a wildcard origin with credentials.",
            "sender_verification", url,
        )]
    return []


def _probe_webhooks(url, request_func):
    # Sender verification for webhooks: one clearly marked test event with
    # an invalid signature. A correct receiver rejects it.
    home = request_func("GET", url)
    if not home:
        return []
    base = _base_url(url)
    host = urlparse(url).hostname
    candidates = []
    for hook in sorted(set(WEBHOOK_RE.findall(home.get("body") or ""))):
        hook_url = urljoin(url, hook)
        if urlparse(hook_url).hostname == host and hook_url not in candidates:
            candidates.append(hook_url)
    findings = []
    for hook_url in candidates[:2]:
        result = request_func(
            "POST", hook_url,
            headers={
                "Content-Type": "application/json",
                "X-Signature": "invalid-vulnscan-test",
                "Stripe-Signature": "t=0,v1=invalid-vulnscan-test",
                "x-paystack-signature": "invalid-vulnscan-test",
            },
            json_data={"event": "vulnscan.ping", "test": True},
        )
        if not result:
            continue
        if result["status"] in (200, 201, 202, 204):
            findings.append(_finding(
                "webhook_accepts_invalid_signature", "high",
                "Webhook accepted a test request with an invalid signature: %s" % urlparse(hook_url).path,
                "Verify the provider signature using the raw request body before trusting any webhook. Reject invalid signatures with 400 or 401, check event amount and reference with the provider, and make handling idempotent.",
                "sender_verification", hook_url,
            ))
        elif result["status"] in (400, 401, 403):
            findings.append(_finding(
                "webhook_rejects_invalid_signature", "info",
                "Webhook rejected a test request with an invalid signature: %s" % urlparse(hook_url).path,
                "Keep signature verification on every webhook and verify amount, currency, and reference server-side before crediting an account.",
                "sender_verification", hook_url,
            ))
    return findings


def _find_login_form(url, request_func, session=None):
    candidates = [url] + [_base_url(url) + path for path in LOGIN_PATHS]
    seen = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        result = request_func("GET", candidate, session=session)
        if not result or result["status"] != 200:
            continue
        page = _parse_page(result.get("body") or "")
        for form in page["forms"]:
            if _has_password(form):
                return candidate, form, result.get("body") or ""
    return None, None, ""


def _login_data(form):
    data = {}
    username_field = None
    password_field = None
    for item in form.get("inputs", []):
        name = item.get("name")
        if not name:
            continue
        label = _input_label(item)
        if item.get("type") == "hidden":
            data[name] = item.get("value", "")
        elif item.get("type") == "password":
            password_field = name
        elif item.get("type") in ("email", "text", "tel") and any(
            word in label for word in ("email", "user", "phone", "login", "account")
        ):
            username_field = name
    if not username_field:
        for item in form.get("inputs", []):
            if item.get("name") and item.get("type") in ("email", "text", "tel"):
                username_field = item["name"]
                break
    if username_field:
        data[username_field] = "vulnscan-test@example.invalid"
    if password_field:
        data[password_field] = "WrongPassword123!vulnscan"
    return data, username_field, password_field


def _probe_rate_limit(url, request_func, sleep_seconds):
    try:
        attempts = int(os.getenv("RATE_LIMIT_PROBE_ATTEMPTS", "8"))
    except ValueError:
        attempts = 8
    attempts = max(1, min(attempts, 10))

    session = requests.Session() if request_func is _request else None
    login_url, form, initial_body = _find_login_form(url, request_func, session=session)
    if not form:
        # A static page with no login has no login rate-limit issue.
        return []
    if form.get("method") != "post":
        return [_finding(
            "login_rate_limit_not_tested", "info",
            "Login form does not use POST, so the rate-limit probe was skipped",
            "Use POST over HTTPS for login and add per-account and per-IP rate limits.",
            "rate_limit", login_url,
        )]

    action_url = urljoin(login_url, form.get("action") or login_url)
    if urlparse(action_url).hostname != urlparse(url).hostname:
        return [_finding(
            "login_rate_limit_not_tested", "info",
            "Login form posts to another host, so the rate-limit probe was skipped",
            "Rate limit login on the identity provider and require MFA for admins.",
            "rate_limit", login_url,
        )]

    initial_captcha = bool(CAPTCHA_RE.search(initial_body))
    completed = 0
    for attempt in range(attempts):
        data, username_field, password_field = _login_data(form)
        if not username_field or not password_field:
            return [_finding(
                "login_rate_limit_not_tested", "info",
                "Login fields could not be identified, so rate limiting was not tested",
                "Protect login with per-account and per-IP rate limits and MFA for admins.",
                "rate_limit", login_url,
            )]
        # Refresh CSRF token and cookies before each attempt when present.
        if any(re.search(r"(csrf|xsrf|_token)", (i.get("name") or "").lower()) for i in form.get("inputs", [])):
            fresh_url, fresh_form, _body = _find_login_form(login_url, request_func, session=session)
            if fresh_form:
                form = fresh_form
                data, username_field, password_field = _login_data(form)
        result = request_func("POST", action_url, data=data, session=session)
        _sleep(sleep_seconds)
        if not result:
            break
        status = result["status"]
        body = result.get("body") or ""
        lower = body.lower()
        remaining = _header(result.get("headers"), "X-RateLimit-Remaining").strip()
        limited = (
            status == 429
            or bool(_header(result.get("headers"), "Retry-After"))
            or remaining == "0"
            or any(word in lower for word in (
                "too many attempts", "too many requests", "rate limit",
                "account locked", "temporarily locked", "try again later",
            ))
            or (bool(CAPTCHA_RE.search(body)) and not initial_captcha)
        )
        if limited:
            return [_finding(
                "login_rate_limit_observed", "info",
                "Login rate limiting or challenge was observed after %d invalid attempt%s" % (
                    attempt + 1, "" if attempt == 0 else "s"
                ),
                "Keep per-account and per-IP limits, progressive delays, and MFA for admins. Alert on repeated failures.",
                "rate_limit", login_url,
            )]
        if attempt == 0 and status in (401, 403) and any(
            word in lower for word in ("csrf", "forbidden", "waf", "blocked")
        ):
            return [_finding(
                "login_rate_limit_not_tested", "info",
                "Login probe was blocked by CSRF or WAF checks, so rate limiting could not be confirmed",
                "Confirm manually that repeated invalid logins trigger a limit, delay, CAPTCHA, or lockout.",
                "rate_limit", login_url,
            )]
        completed += 1

    if completed >= attempts:
        is_admin_login = "admin" in login_url.lower() or "admin" in (form.get("action") or "").lower()
        return [_finding(
            "login_no_rate_limit_observed", "high" if is_admin_login else "medium",
            "No login rate limiting was observed after %d invalid attempts with a fake test account" % attempts,
            "Add per-account and per-IP rate limits, for example challenge or delay after 5 failures, require MFA for admins, and alert on credential-stuffing patterns. The real limit may be higher than this small probe, so confirm your threshold.",
            "rate_limit", login_url,
        )]
    return [_finding(
        "login_rate_limit_not_tested", "info",
        "Login rate-limit probe did not complete",
        "Confirm manually that repeated invalid logins trigger a limit, delay, CAPTCHA, or lockout.",
        "rate_limit", login_url,
    )]


def run_deep_checks(url, mode, request_func=None, sleep_seconds=0.02):
    # Safe mode probes routes without submitting anything. Active mode adds
    # CORS, unsigned-webhook, and capped invalid-login sender checks.
    request_func = request_func or _request
    base = _base_url(url)
    baseline = request_func("GET", base + "/__vulnscan_not_found_9f3a")
    findings = []
    findings.extend(_probe_admin(base, request_func, baseline, sleep_seconds))
    findings.extend(_probe_sensitive_files(base, request_func, baseline, sleep_seconds))
    findings.extend(_probe_apis(base, request_func, baseline, sleep_seconds))
    findings.extend(_probe_admin_creation(base, request_func, baseline, sleep_seconds))
    if mode == "active":
        findings.extend(_probe_cors(url, request_func))
        findings.extend(_probe_webhooks(url, request_func))
        findings.extend(_probe_rate_limit(url, request_func, sleep_seconds))

    deduped = []
    seen = set()
    for item in findings:
        key = (item.get("type"), item.get("detail"), item.get("matched_at"))
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped
