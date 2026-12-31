import ipaddress
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .scanner import run_scan
from .security import validate_public_url

BASE_DIR = Path(__file__).resolve().parent


def _env_int(name, default):
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


MAX_CONCURRENT_SCANS = max(1, _env_int("MAX_CONCURRENT_SCANS", 2))
RATE_LIMIT_SCANS = max(1, _env_int("RATE_LIMIT_SCANS", 5))
RATE_LIMIT_WINDOW_SECONDS = max(60, _env_int("RATE_LIMIT_WINDOW_SECONDS", 600))
SCAN_RETENTION_SECONDS = max(300, _env_int("SCAN_RETENTION_SECONDS", 3600))
TRUST_PROXY = os.getenv("TRUST_PROXY", "").strip().lower() in ("1", "true", "yes")

app = FastAPI(
    title="Web Vulnerability Scanner",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

SCANS = {}
RATE_LIMITS = {}
LOCK = threading.Lock()


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'; object-src 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    forwarded_proto = request.headers.get("x-forwarded-proto", "")
    if request.url.scheme == "https" or forwarded_proto.split(",")[0].strip() == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def _cleanup_locked(now_ts):
    expired = [
        scan_id for scan_id, scan in SCANS.items()
        if now_ts - scan.get("_created_ts", now_ts) > SCAN_RETENTION_SECONDS
        and scan.get("status") in ("completed", "failed")
    ]
    for scan_id in expired:
        SCANS.pop(scan_id, None)
    # Hard cap as a second guard against unbounded memory growth.
    while len(SCANS) > 100:
        oldest = min(SCANS, key=lambda sid: SCANS[sid].get("_created_ts", 0))
        SCANS.pop(oldest, None)
    for ip in list(RATE_LIMITS):
        RATE_LIMITS[ip] = [t for t in RATE_LIMITS[ip] if now_ts - t < RATE_LIMIT_WINDOW_SECONDS]
        if not RATE_LIMITS[ip]:
            RATE_LIMITS.pop(ip, None)


def _client_ip(request):
    if TRUST_PROXY:
        forwarded = request.headers.get("x-forwarded-for", "")
        first = forwarded.split(",")[0].strip()
        if first:
            try:
                return str(ipaddress.ip_address(first))
            except ValueError:
                pass
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse(request, "index.html")


@app.post("/api/scan")
def start_scan(
    background_tasks: BackgroundTasks,
    request: Request,
    url: str = Form(...),
    mode: str = Form("passive"),
    authorized: bool = Form(False),
):
    # Plain def, not async def: URL validation does DNS resolution, and
    # that blocking work should run in the threadpool, not the event loop.
    mode = (mode or "passive").strip().lower()
    if mode not in ("passive", "safe", "active"):
        return JSONResponse({"error": "Invalid scan mode."}, status_code=400)
    if not authorized:
        return JSONResponse(
            {"error": "Confirm that you own this site or have explicit permission to test it."},
            status_code=400,
        )

    now_ts = time.time()
    client_ip = _client_ip(request)
    with LOCK:
        _cleanup_locked(now_ts)
        active = sum(
            1 for scan in SCANS.values()
            if scan.get("status") in ("queued", "running", "explaining")
        )
        if active >= MAX_CONCURRENT_SCANS:
            return JSONResponse(
                {"error": "The scanner is busy with other scans. Try again in a few minutes."},
                status_code=429,
            )
        recent = RATE_LIMITS.setdefault(client_ip, [])
        if len(recent) >= RATE_LIMIT_SCANS:
            return JSONResponse(
                {"error": "Rate limit reached. Wait a few minutes before starting another scan."},
                status_code=429,
            )
        recent.append(now_ts)

    try:
        target = validate_public_url(url)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)

    scan_id = str(uuid.uuid4())
    scan = {
        "scan_id": scan_id,
        "url": target,
        "mode": mode,
        "status": "queued",
        "findings": [],
        "error": None,
        "ai_enabled": None,
        "ai_bad_user_summary": None,
        "nuclei_available": None,
        "queued_at": datetime.now(timezone.utc).isoformat(),
        "_created_ts": now_ts,
    }
    with LOCK:
        SCANS[scan_id] = scan
    background_tasks.add_task(run_scan, scan_id, target, mode, SCANS)
    return {"scan_id": scan_id, "status": "queued", "url": target, "mode": mode}


@app.get("/api/scan/{scan_id}")
async def get_scan(scan_id: str):
    with LOCK:
        _cleanup_locked(time.time())
        scan = SCANS.get(scan_id)
        if scan is None:
            return JSONResponse({"error": "Scan not found. It may have expired."}, status_code=404)
        result = {
            key: value for key, value in scan.items()
            if not key.startswith("_")
        }
        result["findings"] = [dict(f) for f in scan.get("findings", [])]
        return result


@app.get("/healthz")
async def healthz():
    return {"ok": True}
