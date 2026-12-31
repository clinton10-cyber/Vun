import json
import logging
import shutil
import subprocess
from datetime import datetime, timezone

from .ai_explain import build_bad_user_summary, explain_findings_with_summary, is_enabled
from .checks import run_custom_checks
from .deep_checks import run_deep_checks
from .security import validate_public_url

logger = logging.getLogger(__name__)
VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")


GENERIC_NUCLEI_TERMS = (
    "missing-security-headers", "missing security headers",
    "content-security-policy", "x-frame-options", "clickjacking",
    "strict-transport-security", "x-content-type-options",
    "referrer-policy", "permissions-policy", "tech-detect",
    "waf-detect", "technology detection", "cookie without",
    "server header", "x-powered-by",
)


def _is_generic_nuclei(finding):
    # Nuclei repeats the built-in header checks and adds tech detection.
    # Those generic items made static pages look vulnerable.
    haystack = " ".join([
        str(finding.get("template_id") or ""),
        str(finding.get("name") or ""),
        str(finding.get("detail") or ""),
    ]).lower()
    return any(term in haystack for term in GENERIC_NUCLEI_TERMS)


def _now():
    return datetime.now(timezone.utc).isoformat()


def _truncate(value, limit):
    return str(value or "")[:limit]


def _run_nuclei(url, mode):
    if not shutil.which("nuclei"):
        return [{
            "type": "scanner_warning",
            "severity": "info",
            "detail": "Nuclei is not installed on this server, so Nuclei templates did not run. The built-in deep checks still ran. Safe and Active modes need Nuclei in the Docker image for template coverage.",
            "source": "nuclei",
        }], False

    severities = (
        "critical,high,medium"
        if mode == "safe"
        else "critical,high,medium,low,info"
    )
    cmd = [
        "nuclei", "-u", url,
        "-severity", severities,
        # Severity alone does not make a template safe. Always keep
        # intrusive, denial-of-service, and fuzzing templates out of a
        # public web app, including in Active mode.
        "-etags", "intrusive,dos,fuzz",
        "-jsonl", "-silent",
        "-timeout", "10",
        "-rate-limit", "10",
        "-c", "10",
        "-retries", "1",
        "-no-color",
        "-duc",
    ]
    findings = []
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=300
        )
    except subprocess.TimeoutExpired:
        return [{
            "type": "scanner_error",
            "severity": "info",
            "detail": "Nuclei scan timed out after 300s",
            "source": "nuclei",
        }], True
    except Exception:
        logger.exception("Nuclei failed to run")
        return [{
            "type": "scanner_error",
            "severity": "info",
            "detail": "Nuclei could not run on this server.",
            "source": "nuclei",
        }], True

    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except Exception:
            continue
        if not isinstance(item, dict):
            continue
        info = item.get("info", {}) or {}
        if not isinstance(info, dict):
            info = {}
        severity = str(info.get("severity") or "info").lower()
        if severity not in VALID_SEVERITIES:
            severity = "info"
        reference = info.get("reference") or []
        if isinstance(reference, str):
            reference = [reference]
        elif isinstance(reference, list):
            reference = [_truncate(r, 300) for r in reference[:5]]
        else:
            reference = []
        findings.append({
            "type": "nuclei",
            "template_id": _truncate(item.get("template-id"), 200),
            "name": _truncate(info.get("name"), 200),
            "severity": severity,
            "detail": _truncate(info.get("name") or item.get("template-id") or "Nuclei finding", 300),
            "matched_at": _truncate(item.get("matched-at"), 500),
            "remediation": _truncate(info.get("remediation"), 500),
            "reference": reference,
            "source": "nuclei",
        })

    if result.returncode != 0 and not findings:
        logger.warning(
            "Nuclei exited with code %s: %s",
            result.returncode,
            (result.stderr or "")[:500],
        )
        findings.append({
            "type": "scanner_error",
            "severity": "info",
            "detail": "Nuclei exited with an error (code %s), so template checks may be incomplete." % result.returncode,
            "source": "nuclei",
        })

    return findings, True


def run_scan(scan_id, url, mode, scans):
    scan = scans.get(scan_id)
    if scan is None:
        return
    findings = []
    try:
        scan["status"] = "running"
        scan["started"] = _now()
        scan["ai_enabled"] = is_enabled()
        scan["ai_bad_user_summary"] = None
        scan["error"] = None

        # Validate again inside the worker. The API already checked, but
        # the worker should never trust a stored target blindly.
        target = validate_public_url(url)

        findings.extend(run_custom_checks(target))

        if mode in ("safe", "active"):
            # Admin routes, sensitive files, unauthenticated APIs, and
            # admin-creation pages. Active adds CORS, unsigned-webhook,
            # and capped invalid-login rate-limit probes.
            findings.extend(run_deep_checks(target, mode))

        if mode in ("safe", "active"):
            nuclei_findings, nuclei_available = _run_nuclei(target, mode)
            scan["nuclei_available"] = nuclei_available
            findings.extend(
                f for f in nuclei_findings if not _is_generic_nuclei(f)
            )
        else:
            scan["nuclei_available"] = bool(shutil.which("nuclei"))

        deduped = []
        seen = set()
        for item in findings:
            key = (item.get("type"), item.get("detail"), item.get("matched_at"))
            if key not in seen:
                seen.add(key)
                deduped.append(item)
        findings = deduped

        scan["findings"] = findings
        if scan["ai_enabled"] and findings:
            scan["status"] = "explaining"
        # Always build the bad-user summary. With AI configured, the AI
        # writes it. Without AI, scanner rules fill it from the findings.
        findings, bad_user_summary = explain_findings_with_summary(findings)
        scan["findings"] = findings
        scan["ai_bad_user_summary"] = bad_user_summary

        scan["status"] = "completed"
        scan["completed"] = _now()
    except Exception:
        # Without this, any unexpected error left the scan stuck on
        # running or explaining forever and the page polled forever.
        logger.exception("Scan %s failed", scan_id)
        scan["findings"] = findings
        try:
            scan["ai_bad_user_summary"] = build_bad_user_summary(findings)
        except Exception:
            scan["ai_bad_user_summary"] = None
        scan["status"] = "failed"
        scan["error"] = "The scan failed unexpectedly. Try again, or try Passive mode."
        scan["completed"] = _now()
