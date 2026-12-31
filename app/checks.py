import logging
import re
import warnings
from urllib.parse import urljoin, urlparse

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

from .deep_checks import SESSION_COOKIE_RE, analyze_page, classify_page_surface
from .security import validate_public_url

logger = logging.getLogger(__name__)
REDIRECT_STATUSES = (301, 302, 303, 307, 308)


def _truncate(value, limit=160):
    text = str(value or "")
    return text[:limit]


def _finding(kind, severity, detail, remediation="", context=""):
    item = {"type": kind, "severity": severity, "detail": detail, "source": "custom"}
    if remediation:
        item["remediation"] = remediation
    if context:
        item["context"] = context
    return item


def _cookie_attr(cookie, name):
    rest = getattr(cookie, "_rest", {}) or {}
    for key, value in rest.items():
        if str(key).lower() == name.lower():
            return value if value is not None else True
    if cookie.has_nonstandard_attr(name):
        return True
    return None


def _fetch(url, findings):
    # Follow redirects manually so every hop is re-validated. Letting
    # requests follow redirects automatically would let a public URL
    # redirect the scanner into a private address.
    session = requests.Session()
    current = url
    verify = True
    tls_reported = False
    redirects = 0
    try:
        while True:
            try:
                current = validate_public_url(current)
            except ValueError:
                if redirects:
                    findings.append(_finding(
                        "blocked_redirect", "high",
                        "The site tried to redirect the scanner to a non-public address. The redirect was blocked.",
                        "Remove redirects to local or internal addresses from the public site.",
                    ))
                else:
                    findings.append(_finding(
                        "blocked_target", "info",
                        "That target is not a public http or https address, so it was not scanned.",
                    ))
                return None, current, [], session

            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", InsecureRequestWarning)
                    response = session.get(
                        current,
                        timeout=(5, 10),
                        allow_redirects=False,
                        verify=verify,
                        stream=True,
                        headers={"User-Agent": "VulnScanner/1.0 (+educational)"},
                    )
            except requests.exceptions.SSLError:
                if not tls_reported:
                    findings.append(_finding(
                        "tls_error", "high",
                        "The HTTPS certificate could not be verified. It may be expired, self-signed, or for the wrong hostname.",
                        "Install a valid certificate for this hostname and renew it before it expires.",
                    ))
                    tls_reported = True
                if verify:
                    # Keep checking headers, but the TLS problem above stays
                    # as a finding. Verification is only relaxed for this
                    # already-reported broken certificate.
                    verify = False
                    continue
                findings.append(_finding("connection_error", "info", "Could not connect over HTTPS."))
                return None, current, list(session.cookies), session
            except requests.exceptions.Timeout:
                findings.append(_finding("connection_error", "info", "The site took too long to respond."))
                return None, current, list(session.cookies), session
            except requests.exceptions.RequestException as exc:
                logger.info("Custom check connection failed: %s", type(exc).__name__)
                findings.append(_finding(
                    "connection_error", "info",
                    "Could not connect to the site (%s)." % type(exc).__name__,
                ))
                return None, current, list(session.cookies), session

            location = response.headers.get("Location")
            if response.status_code in REDIRECT_STATUSES and location:
                redirects += 1
                response.close()
                if redirects > 5:
                    findings.append(_finding(
                        "too_many_redirects", "medium",
                        "The site redirected more than 5 times.",
                        "Fix the redirect chain so it ends on a normal page.",
                    ))
                    return None, current, list(session.cookies), session
                current = urljoin(current, location)
                continue

            return response, current, list(session.cookies), session
    except Exception:
        session.close()
        raise


def _read_body(response, limit=524288):
    # Read a capped amount of page content for finance, password-hash,
    # CSRF, admin-creation, and rate-limit surface checks.
    content_type = (response.headers.get("Content-Type") or "").lower()
    if content_type and not any(
        kind in content_type
        for kind in ("text/html", "application/json", "javascript", "xml", "text/plain")
    ):
        return ""
    iter_content = getattr(response, "iter_content", None)
    if iter_content is None:
        return ""
    chunks = []
    total = 0
    for chunk in iter_content(chunk_size=8192):
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8", "ignore")
        chunks.append(chunk)
        total += len(chunk)
        if total >= limit:
            break
    return b"".join(chunks).decode("utf-8", "ignore")


def run_custom_checks(url):
    findings = []
    response = None
    session = None
    try:
        response, final_url, cookies, session = _fetch(url, findings)
        if response is None:
            return findings

        headers = response.headers
        parsed = urlparse(final_url)
        is_https = parsed.scheme == "https"
        body = _read_body(response)
        surface = classify_page_surface(
            body, headers, [cookie.name for cookie in cookies]
        )
        sensitivity = surface["sensitivity"]
        low_sensitivity = surface["is_low_sensitivity"]
        is_static = surface["is_static"]

        def header_sev(normal, reduced="low"):
            # Missing headers on a static page are hardening, not the
            # same risk as on a login, wallet, or admin page.
            return reduced if low_sensitivity else normal

        if response.status_code >= 400:
            findings.append(_finding(
                "http_status", "info",
                "The site returned HTTP %s, so some checks may be limited." % response.status_code,
            ))

        if not is_https:
            findings.append(_finding(
                "insecure_transport", "high" if not low_sensitivity else "medium",
                "Site served over HTTP, not HTTPS",
                "Enable HTTPS and redirect HTTP to HTTPS.",
                context=sensitivity,
            ))
        else:
            hsts = headers.get("Strict-Transport-Security")
            if not hsts:
                findings.append(_finding(
                    "missing_header", header_sev("medium", "low"),
                    "Missing HSTS header",
                    "Add Strict-Transport-Security, for example max-age=31536000; includeSubDomains.",
                    context=sensitivity,
                ))
            else:
                match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
                if not match or int(match.group(1)) < 15552000:
                    findings.append(_finding(
                        "weak_header", header_sev("low", "info"),
                        "HSTS header is present but max-age is missing or under 180 days",
                        "Set HSTS max-age to at least 15552000, ideally 31536000.",
                        context=sensitivity,
                    ))

        csp = headers.get("Content-Security-Policy") or ""
        directives = {}
        for part in csp.split(";"):
            part = part.strip()
            if not part:
                continue
            bits = part.split(None, 1)
            directives[bits[0].lower()] = bits[1].lower() if len(bits) > 1 else ""

        if not csp:
            findings.append(_finding(
                "missing_header", header_sev("medium", "low"),
                "Missing Content-Security-Policy header",
                "Add a Content-Security-Policy that only allows scripts and resources you trust.",
                context=sensitivity,
            ))
        else:
            script_policy = directives.get("script-src", directives.get("default-src", ""))
            if "'unsafe-inline'" in script_policy:
                findings.append(_finding(
                    "weak_header", header_sev("medium", "low"),
                    "Content-Security-Policy allows inline scripts (unsafe-inline)",
                    "Remove unsafe-inline from script-src and move scripts into files or use nonces.",
                    context=sensitivity,
                ))
            if "*" in script_policy.split():
                findings.append(_finding(
                    "weak_header", header_sev("medium", "low"),
                    "Content-Security-Policy allows scripts from any origin (wildcard)",
                    "Replace the script-src wildcard with the specific origins you trust.",
                    context=sensitivity,
                ))

        xcto = (headers.get("X-Content-Type-Options") or "").strip().lower()
        if xcto != "nosniff":
            findings.append(_finding(
                "missing_header", header_sev("medium", "low"),
                "Missing or incorrect X-Content-Type-Options header",
                "Set X-Content-Type-Options to nosniff.",
                context=sensitivity,
            ))

        xfo = (headers.get("X-Frame-Options") or "").strip().upper()
        if xfo not in ("DENY", "SAMEORIGIN") and "frame-ancestors" not in directives:
            findings.append(_finding(
                "missing_header",
                header_sev("medium", "info" if is_static else "low"),
                "Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors)",
                "Set X-Frame-Options to DENY or SAMEORIGIN, or add frame-ancestors to your CSP.",
                context=sensitivity,
            ))

        referrer = (headers.get("Referrer-Policy") or "").strip().lower()
        if not referrer:
            findings.append(_finding(
                "missing_header", header_sev("low", "info"),
                "Missing Referrer-Policy header",
                "Add Referrer-Policy, for example strict-origin-when-cross-origin.",
                context=sensitivity,
            ))
        elif referrer == "unsafe-url":
            findings.append(_finding(
                "weak_header", header_sev("low", "info"),
                "Referrer-Policy is unsafe-url, which leaks full URLs to other sites",
                "Use strict-origin-when-cross-origin or stricter.",
                context=sensitivity,
            ))

        if not headers.get("Permissions-Policy"):
            findings.append(_finding(
                "missing_header", header_sev("low", "info"),
                "Missing Permissions-Policy header",
                "Add a Permissions-Policy that disables browser features you do not use.",
                context=sensitivity,
            ))

        for cookie in cookies:
            issues = []
            if is_https and not cookie.secure:
                issues.append("missing Secure flag")
            if not _cookie_attr(cookie, "HttpOnly"):
                issues.append("missing HttpOnly flag")
            same_site = _cookie_attr(cookie, "SameSite")
            if not same_site:
                issues.append("missing SameSite attribute")
            elif str(same_site).lower() == "none" and not cookie.secure:
                issues.append("SameSite=None without Secure flag")
            if issues:
                session_like = bool(SESSION_COOKIE_RE.search(str(cookie.name or "")))
                if session_like:
                    severity = "medium" if any("Secure" in i or "HttpOnly" in i for i in issues) else "low"
                    detail = "Cookie '%s': %s" % (_truncate(cookie.name, 60), ", ".join(issues))
                    remediation = "Set Secure, HttpOnly, and SameSite=Lax or Strict on cookies that do not need cross-site access."
                else:
                    # Analytics and preference cookies often need JavaScript
                    # access, so missing HttpOnly there is not a session risk.
                    severity = "info"
                    detail = "Non-session cookie '%s': %s" % (
                        _truncate(cookie.name, 60), ", ".join(issues))
                    remediation = "Set Secure and SameSite where possible. HttpOnly is mainly for session and auth cookies."
                findings.append(_finding(
                    "cookie_issue", severity, detail, remediation,
                    context=sensitivity,
                ))

        server = headers.get("Server")
        if server and re.search(r"\d+\.\d+|/\d", str(server)):
            findings.append(_finding(
                "info_disclosure", header_sev("low", "info"),
                "Server header exposes a version: %s" % _truncate(server),
                "Consider removing the version from the Server header.",
                context=sensitivity,
            ))

        powered_by = headers.get("X-Powered-By")
        if powered_by and (
            re.search(r"\d+\.\d+|/\d", str(powered_by)) or not low_sensitivity
        ):
            findings.append(_finding(
                "info_disclosure", header_sev("low", "info"),
                "X-Powered-By header exposed: %s" % _truncate(powered_by),
                "Remove the X-Powered-By header.",
                context=sensitivity,
            ))

        if is_static and any(
            f.get("type") in ("missing_header", "weak_header", "info_disclosure", "cookie_issue")
            for f in findings
        ):
            findings.insert(0, _finding(
                "static_site_context", "info",
                "Static page context: no login, payment, account form, or session cookie was found on this page, so header items are hardening suggestions, not proven vulnerabilities.",
                context="static",
            ))

        findings.extend(analyze_page(final_url, body, headers))

        return findings
    finally:
        if response is not None:
            response.close()
        if session is not None:
            session.close()
