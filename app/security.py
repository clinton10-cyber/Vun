import ipaddress
import re
import socket
from urllib.parse import urlparse, urlunparse

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".home", ".corp")


def _is_public_ip(value):
    try:
        ip = ipaddress.ip_address(str(value).split("%")[0])
    except ValueError:
        return False
    return bool(ip.is_global)


def validate_public_url(raw_url):
    # Normalize a user supplied URL and reject anything that is not a public
    # http or https target. This is the SSRF guard for the scanner itself:
    # without it, anyone could point the server at localhost, a cloud
    # metadata address, or another private network address.
    if raw_url is None:
        raise ValueError("Enter a URL to scan.")
    url = str(raw_url).strip()
    if not url:
        raise ValueError("Enter a URL to scan.")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError("The URL contains spaces or control characters.")
    if not _SCHEME_RE.match(url):
        url = "https://" + url

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("Only http and https URLs can be scanned.")
    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded usernames or passwords are not allowed.")
    if not parsed.hostname:
        raise ValueError("The URL is missing a hostname.")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("The URL has an invalid port.")

    host = parsed.hostname.strip().rstrip(".").lower()
    if host == "localhost" or host.endswith(_BLOCKED_SUFFIXES):
        raise ValueError("Local and internal hostnames cannot be scanned.")

    # IP literal targets must be public IPs.
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            raise ValueError("Private, loopback, and reserved IP addresses cannot be scanned.")
        host_for_url = "[%s]" % host if ":" in host else host
    else:
        if "." not in host:
            raise ValueError("Enter a full public hostname, for example example.com.")
        try:
            host_ascii = host.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            raise ValueError("The hostname is not valid.")
        resolve_port = port or (443 if scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host_ascii, resolve_port, proto=socket.IPPROTO_TCP)
        except socket.gaierror:
            raise ValueError("Could not resolve that hostname.")
        if not infos:
            raise ValueError("Could not resolve that hostname.")
        for info in infos:
            resolved_ip = info[4][0]
            if not _is_public_ip(resolved_ip):
                raise ValueError("That hostname resolves to a non-public address and cannot be scanned.")
        host_for_url = host_ascii

    netloc = host_for_url
    if port:
        netloc = "%s:%s" % (host_for_url, port)
    path = parsed.path or "/"
    return urlunparse((scheme, netloc, path, "", parsed.query, ""))
