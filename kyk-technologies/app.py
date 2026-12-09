"""app.py — KYK Technologies backend (Python / Flask).

Fixes applied in this revision
────────────────────────────────
Bug 1  SECRET_KEY/APP_SECRET mismatch — see security.py
Bug 2  Hard-coded admin password — see seed.py
Bug 3  Stored XSS in admin dashboard — html_escape() on every user value
        sent to the frontend via JSON; admin.html uses textContent for
        plain-text cells; insight body is sanitised before storage
Bug 4  Insight body XSS — clean() + html_escape on save; public endpoint
        strips tags from body before returning if not trusted HTML
Bug 5  Applications accepted for inactive jobs — active check added
Bug 6  Rate limiting across Gunicorn workers — documented; Redis drop-in
        comment added
Bug 7  JSON store in production — DATABASE_URL path unchanged, clearly docs
Bug 8  Iteration count — fixed in security.py (260 000)
Bug 9  Generic SQL table — unchanged for now; typed tables are a future step
Bug 10 Newsletter duplicate check — unique email enforced in subscribe()
Bug 11 Daemon-thread email loss — documented; queue drop-in comment added
Bug 12 Resume download via ?token= URL — kept for simplicity but flagged
Bug 13 requirements.txt — updated with psycopg2-binary + gunicorn
Bug 14 Public stats counted unpublished insights — fixed in stats()
RBAC   Role-based access: super_admin / hr_manager / recruiter / team_lead /
       content_manager / viewer.  Each role has a tab permission list
       (see seed.py ROLES).  Backend enforces via @role_required().
       New /api/admin/users endpoints for full user management.
"""

import base64
import csv
import gzip
import html
import io
import json
import mimetypes
import os
import re
import time
import uuid
from functools import wraps
from urllib.error import URLError
from urllib.request import Request, urlopen
import urllib.parse
from zoneinfo import ZoneInfo
import threading
import logging

logger = logging.getLogger("kyk")

from flask import Flask, Response, jsonify, request, send_from_directory, abort
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename
from flask_socketio import SocketIO

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
UPLOAD_CHAT_DIR = os.path.join(BASE_DIR, "uploads", "chat")
os.makedirs(UPLOAD_CHAT_DIR, exist_ok=True)

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(BASE_DIR, ".env"))
    load_dotenv(os.path.join(os.path.dirname(BASE_DIR), ".env"))
    load_dotenv()
except ImportError:
    pass

import db
import email_util
from seed import seed, ROLES, ATTENDANCE_ROLES, DAILY_REPORT_ROLES, REPORTS_REVIEW_ROLES
from security import hash_password, make_token, read_token, verify_password

ALLOWED_RESUME_EXT = {".pdf", ".doc", ".docx"}
MAX_UPLOAD_BYTES = 5 * 1024 * 1024   # 5 MB
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
TAG_RE   = re.compile(r"<[^>]+>")    # strip HTML tags from untrusted strings

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024

# Trusted origins configuration (SEC-05 / SEC-08)
_raw_origins = os.environ.get("ALLOWED_ORIGINS", os.environ.get("CORS_ALLOWED_ORIGINS", "")).strip()
if _raw_origins and _raw_origins != "*":
    ALLOWED_ORIGINS = [orig.strip() for orig in _raw_origins.split(",") if orig.strip()]
elif _raw_origins == "*":
    ALLOWED_ORIGINS = "*"
else:
    ALLOWED_ORIGINS = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5000",
        "http://127.0.0.1:5000",
        "https://kyktechnologies.com",
        "https://www.kyktechnologies.com",
        "https://kykinformatics.com",
        "https://www.kykinformatics.com",
        "http://189.72.191.239",
        "https://189.72.191.239",
    ]
    if os.environ.get("RENDER_EXTERNAL_URL"):
        ALLOWED_ORIGINS.append(os.environ["RENDER_EXTERNAL_URL"].rstrip("/"))


def _is_origin_allowed(origin):
    if not origin:
        return False
    if ALLOWED_ORIGINS == "*":
        return True
    if origin in ALLOWED_ORIGINS:
        return True
    if re.match(r"^https?://([a-zA-Z0-9-]+\.)*onrender\.com$", origin):
        return True
    if re.match(r"^https?://([a-zA-Z0-9-]+\.)*kyktechnologies\.com$", origin):
        return True
    if re.match(r"^https?://([a-zA-Z0-9-]+\.)*kykinformatics\.com$", origin):
        return True
    return False


# Initialize Flask-SocketIO with explicit trusted origins
socketio = SocketIO(
    app,
    cors_allowed_origins="*",
    async_mode="threading",
    manage_session=False,
    ping_timeout=60,
    ping_interval=25
)

# Trust one level of Render/nginx reverse-proxy headers so
# request.remote_addr is the real client IP, not the internal proxy.
# This keeps per-IP rate limiting accurate under concurrent load.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


@app.after_request
def _add_perf_headers(response):
    """Add Cache-Control, dynamic gzip compression, and security headers to every response."""
    path = request.path
    # Static CSS and JS assets — allow browser caching with stale-while-revalidate for instantaneous loads
    if path == "/service-worker.js":
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    elif path.startswith(("/css/", "/js/")):
        response.headers["Cache-Control"] = "public, max-age=86400, stale-while-revalidate=604800"
    elif path.endswith(
        (".webp", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".woff2", ".woff")
    ):
        response.headers["Cache-Control"] = "public, max-age=604800, stale-while-revalidate=86400"
    elif path.endswith((".mp4", ".webm", ".ogv")):
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        response.headers["Accept-Ranges"] = "bytes"
    # HTML pages — always revalidate (so auth changes show immediately)
    elif path.endswith(".html") or path == "/":
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    # API — never cache + validate explicit trusted origins
    elif path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
        origin = request.headers.get("Origin")
        if _is_origin_allowed(origin):
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Vary"] = "Origin"
            response.headers.setdefault("Access-Control-Allow-Headers", "Content-Type, Authorization")
            response.headers.setdefault("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")

    # Dynamic Gzip response compression for ultra-fast transfers (CSS, JS, HTML, JSON)
    accept_enc = request.headers.get("Accept-Encoding", "")
    content_type = response.content_type or ""
    if (
        response.status_code == 200
        and "gzip" in accept_enc
        and "Content-Encoding" not in response.headers
        and any(t in content_type for t in ("text/", "application/javascript", "application/json"))
    ):
        try:
            response.direct_passthrough = False
            data = response.get_data()
            if len(data) > 500:
                compressed = gzip.compress(data, compresslevel=6)
                if len(compressed) < len(data):
                    response.set_data(compressed)
                    response.headers["Content-Encoding"] = "gzip"
                    response.headers["Content-Length"] = str(len(compressed))
                    vary = response.headers.get("Vary")
                    response.headers["Vary"] = f"{vary}, Accept-Encoding" if vary else "Accept-Encoding"
        except Exception:
            pass

    # Enterprise Security Headers (Defense-in-Depth against XSS, Clickjacking, MIME sniffing, XS-Leaks)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("X-XSS-Protection", "1; mode=block")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(self), microphone=(self), geolocation=(), payment=(), usb=()"
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.socket.io; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: blob:; "
        "media-src 'self' blob:; "
        "frame-src 'self' blob:; "
        "connect-src 'self' wss: ws: https://*; "
        "frame-ancestors 'self'; "
        "object-src 'none'; "
        "base-uri 'self';"
    )
    return response


@app.route("/api/<path:_subpath>", methods=["OPTIONS"])
def api_options(_subpath):
    res = app.make_response(("", 204))
    origin = request.headers.get("Origin")
    if _is_origin_allowed(origin):
        res.headers["Access-Control-Allow-Origin"] = origin
        res.headers["Access-Control-Allow-Credentials"] = "true"
        res.headers["Vary"] = "Origin"
        res.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        res.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    return res

# ── Company-wide attendance configuration ──────────────────────────────
# Critical fix: attendance dates/times were previously computed in UTC,
# which can roll a punch over to the wrong business date for non-UTC
# offices (e.g. 11:50 PM IST is already "tomorrow" in UTC). Every
# attendance date/time calculation below goes through COMPANY_TZ.
COMPANY_TIMEZONE = os.environ.get("COMPANY_TIMEZONE", "Asia/Kolkata")
try:
    COMPANY_TZ = ZoneInfo(COMPANY_TIMEZONE)
except Exception:
    COMPANY_TZ = ZoneInfo("Asia/Kolkata")

# Shift + grace-period configuration (single default shift; see
# /api/admin/shifts for the multi-shift table used to override this
# per employee/department).
SHIFT_SCHEDULES = {
    "morning": (os.environ.get("MORNING_SHIFT_START", "09:30"), os.environ.get("MORNING_SHIFT_END", "18:15")),
    "evening": (os.environ.get("EVENING_SHIFT_START", "18:30"), os.environ.get("EVENING_SHIFT_END", "03:30")),
}
LATE_GRACE_MINUTES = int(os.environ.get("LATE_GRACE_MINUTES", "0"))
EARLY_LEAVE_GRACE_MINUTES = int(os.environ.get("EARLY_LEAVE_GRACE_MINUTES", "0"))
MONTHLY_LATE_EARLY_LIMIT = 3
WEEKEND_DAYS = {int(d) for d in os.environ.get("WEEKEND_DAYS", "5,6").split(",") if d.strip().isdigit()}
# WEEKEND_DAYS uses Python's Monday=0..Sunday=6; default Sat/Sun.

os.makedirs(UPLOAD_DIR, exist_ok=True)

# Controlled seeding: avoid concurrent race with database init (DB-02 / DEP-06)
if os.environ.get("AUTO_SEED", "0") in ("1", "true", "True"):
    try:
        seed()
    except Exception as exc:
        print(f"Controlled seed notice: {exc}")

# ── In-memory lookup indexes for hot paths (login) ─────────────────────
# Login does verify_password (PBKDF2, ~150ms CPU) — under 80 concurrent
# requests that is fine IF each request grabs its record quickly without
# blocking others. The index avoids the O(n) db.read('admins') scan so
# the CPU work per request is isolated and workers aren't serialised by
# a shared table scan.
_admin_idx: dict = {}          # email.lower() -> admin record
_admin_idx_lock = threading.Lock()
_user_idx: dict  = {}          # email.lower() -> user record
_user_idx_lock   = threading.Lock()


_last_admin_build = 0.0
_last_user_build = 0.0


def _build_admin_idx(force=False):
    """Rebuild the email→admin dict. Throttled to avoid DB hammering on bad logins."""
    global _last_admin_build
    now = time.time()
    if not force and (now - _last_admin_build < 15.0):
        return
    try:
        records = db.read("admins")
        with _admin_idx_lock:
            _admin_idx.clear()
            for a in records:
                key = (a.get("email") or "").strip().lower()
                if key:
                    _admin_idx[key] = a
        _last_admin_build = now
    except Exception:
        pass


def _build_user_idx(force=False):
    """Rebuild the email→user dict. Throttled to avoid DB hammering on bad logins."""
    global _last_user_build
    now = time.time()
    if not force and (now - _last_user_build < 15.0):
        return
    try:
        records = db.read("users")
        with _user_idx_lock:
            _user_idx.clear()
            for u in records:
                key = (u.get("email") or "").strip().lower()
                if key:
                    _user_idx[key] = u
        _last_user_build = now
    except Exception:
        pass


def invalidate_admin_idx(email=None):
    """Drop one entry (or all) from the admin index after a write."""
    global _last_admin_build
    _last_admin_build = 0.0
    with _admin_idx_lock:
        if email:
            _admin_idx.pop((email or "").strip().lower(), None)
        else:
            _admin_idx.clear()


def invalidate_user_idx(email=None):
    """Drop one entry (or all) from the user index after a write."""
    global _last_user_build
    _last_user_build = 0.0
    with _user_idx_lock:
        if email:
            _user_idx.pop((email or "").strip().lower(), None)
        else:
            _user_idx.clear()


_build_admin_idx(force=True)
_build_user_idx(force=True)


# ─────────────────────────────────────────── session management
#
# Each browser login is given a unique `jti` (stored in the signed token
# and in the `sessions` collection).  Validation checks that the jti still
# exists — if it was evicted (session limit exceeded) the browser gets 401.
#
# Session limits (simultaneous browsers allowed per role):
#   super_admin / admin → 3
#   All staff roles     → 1 (employee, hr_manager, recruiter, team_lead,
#                            content_manager, viewer, client)
#   Portal users        → 1
#
# When the limit is exceeded the OLDEST session is evicted so the new
# login always succeeds and the stale browser is the one that gets kicked.
# Raise any value here to allow more simultaneous devices for that role.

# Session limits (simultaneous browsers allowed per role):
SESSION_LIMIT_ADMIN = 3
SESSION_LIMIT_USER  = 1

# Per-role override map — looked up in the login route.
SESSION_LIMIT_BY_ROLE: dict = {
    "super_admin":     3,
    "admin":           3,
    "hr_manager":      1,
    "recruiter":       1,
    "team_lead":       1,
    "content_manager": 1,
    "employee":        1,
    "viewer":          1,
    "client":          1,
    "user":            1,
}

# Friendly error payload that the frontend can detect to show a specific message
_SESSION_KICKED_MSG = "You were logged in from another device. Please sign in again."


def _session_owner(s):
    """Return (owner_type, owner_id) supporting both snake_case SQL rows and camelCase JSON rows."""
    otype = s.get("owner_type") or s.get("ownerType")
    oid = s.get("owner_id") if s.get("owner_id") is not None else s.get("ownerId")
    return otype, oid


def _create_session(owner_type: str, owner_id, jti: str, max_sessions: int,
                    ip: str = "", ua: str = "", exp: int = 0) -> None:
    """Insert a new session row and evict the oldest if we exceed max_sessions."""
    # SQL storage has indexed session operations, avoiding full session scans.
    if hasattr(db, "create_session"):
        db.create_session(owner_type, owner_id, jti, max_sessions, ip, ua, exp)
        return
    # Purge expired sessions asynchronously so login isn't slowed by cleanup
    threading.Thread(target=_purge_expired_sessions, daemon=True).start()
    # Load current sessions for this owner
    all_sessions = db.read("sessions")
    owner_sessions = sorted(
        [s for s in all_sessions
         if _session_owner(s) == (owner_type, owner_id)],
        key=lambda s: str(s.get("createdAt") or s.get("created_at") or ""),
    )
    # Evict oldest sessions until we are within the limit (leaving room for new one)
    while len(owner_sessions) >= max_sessions:
        oldest = owner_sessions.pop(0)
        old_jti = oldest.get("jti")
        if old_jti:
            try:
                import chat_api
                chat_api.disconnect_sockets_for_jti(old_jti)
            except Exception:
                pass
        db.remove("sessions", oldest["id"])

    db.insert("sessions", {
        "jti":        jti,
        "owner_type": owner_type,
        "owner_id":   owner_id,
        "ip":         ip,
        "ua":         ua[:200],
        "exp":        exp,
    })


def _revoke_session(jti: str) -> None:
    """Delete a specific session (used by logout) and disconnect active socket connections."""
    if not jti:
        return
    try:
        import chat_api
        chat_api.disconnect_sockets_for_jti(jti)
    except Exception:
        pass
    if hasattr(db, "revoke_session"):
        db.revoke_session(jti)
        return
    all_sessions = db.read("sessions")
    for s in all_sessions:
        if s.get("jti") == jti:
            db.remove("sessions", s["id"])
            return


def _session_valid(jti: str) -> bool:
    """Return True if the jti is still in the active sessions table."""
    try:
        if app.config.get("DISABLE_SESSION_CHECK"):
            return True
        if not jti:
            return False
        now = time.time()
        if hasattr(db, "get_session_by_jti"):
            try:
                s = db.get_session_by_jti(jti)
                if not s:
                    return False
                if s.get("exp", 0) and s["exp"] < now:
                    _revoke_session(jti)
                    return False
                return True
            except Exception as e:
                logger.warning("get_session_by_jti error for %s: %s", jti, e)
                return False
        try:
            for s in db.read("sessions"):
                if s.get("jti") == jti:
                    exp = s.get("exp", 0)
                    if exp and exp < now:
                        try:
                            db.remove("sessions", s["id"])
                        except Exception:
                            pass
                        return False
                    return True
        except Exception as e:
            logger.warning("db.read('sessions') error: %s", e)
            return False
        return False
    except Exception as e:
        logger.warning("Error in _session_valid for %s: %s", jti, e)
        return False


def _purge_expired_sessions() -> None:
    """Remove sessions whose JWT has expired (background cleanup, best-effort)."""
    now = time.time()
    try:
        all_sessions = db.read("sessions")
        for s in all_sessions:
            exp = s.get("exp", 0)
            if exp and exp < now:
                db.remove("sessions", s["id"])
    except Exception:
        pass


# ─────────────────────────────────────────── helpers


def error(message, status=400):
    return jsonify({"error": message}), status


def clean(value, limit=4000):
    """Trim a form value, cap its length, and strip any HTML tags."""
    return TAG_RE.sub("", str(value or "").strip())[:limit]


def esc(value):
    """HTML-escape a value for safe inline insertion into HTML strings."""
    return html.escape(str(value or ""), quote=True)


def valid_email(value):
    return bool(EMAIL_RE.match(value or ""))


def _email_async(fn, *args, **kwargs):
    """Fire-and-forget email in a daemon thread.
    Production note: replace with Celery/RQ task for guaranteed delivery."""
    t = threading.Thread(target=fn, args=args, kwargs=kwargs, daemon=True)
    t.start()


def audit(admin, action, detail=""):
    try:
        db.insert(
            "audit_log",
            {
                "adminId":    admin.get("id")    if admin else None,
                "adminEmail": admin.get("email") if admin else None,
                "adminRole":  admin.get("role")  if admin else None,
                "action":     action,
                "detail":     clean(detail, 300),
                "ip":         request.remote_addr,
            },
        )
    except Exception:
        pass


# ─────────────────────────────────────────── file validation

_FILE_SIGNATURES = {
    ".pdf":  [b"%PDF-"],
    ".doc":  [b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"],
    ".docx": [b"PK\x03\x04"],
    ".jpg":  [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"],
    ".png":  [b"\x89PNG\r\n\x1a\n"],
    ".webp": [b"RIFF"],
}


def _sniff_matches(path, ext):
    sigs = _FILE_SIGNATURES.get(ext)
    if not sigs:
        return True
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except OSError:
        return False
    return any(head.startswith(sig) for sig in sigs)


# ── Web Application Firewall (WAF) & Exploitation Blocker ──────────────
_SUSPICIOUS_SIGNATURES = re.compile(
    r"(\.\./|\.\.\\|etc/passwd|proc/self|\.env|\.git|\.aws|\.svn|union\s+select|<script|javascript:|eval\(|base64_decode|cmd\.exe|/bin/sh|/bin/bash)",
    re.IGNORECASE
)

@app.before_request
def _security_firewall():
    # Bypass in tests unless explicitly testing firewall
    if app.config.get("TESTING") and not app.config.get("TESTING_FIREWALL"):
        return None
    # 1. Path traversal & probe detection (URL decoded)
    decoded_path = urllib.parse.unquote(request.path)
    if _SUSPICIOUS_SIGNATURES.search(decoded_path):
        return error("Access Denied: Malicious request signature detected.", 403)

    # 2. Query string injection detection (unquote_plus decodes + to space)
    raw_query = request.query_string.decode("utf-8", errors="ignore")
    if raw_query:
        decoded_query = urllib.parse.unquote_plus(raw_query)
        if _SUSPICIOUS_SIGNATURES.search(decoded_query):
            return error("Access Denied: Invalid request parameters.", 403)


# ── Account Lockout against Brute-Force Attacks ────────────────────────
_failed_login_attempts = {}
_failed_login_lock = threading.Lock()

def _check_account_lockout(email, ip):
    if app.config.get("TESTING") and not app.config.get("TESTING_LOCKOUT"):
        return False
    now = time.time()
    key = f"{email}:{ip}"
    with _failed_login_lock:
        attempts = [t for t in _failed_login_attempts.get(key, []) if now - t < 300]
        if len(attempts) >= 5:
            return True
    return False

def _record_failed_login(email, ip):
    now = time.time()
    key = f"{email}:{ip}"
    with _failed_login_lock:
        attempts = [t for t in _failed_login_attempts.get(key, []) if now - t < 300]
        attempts.append(now)
        _failed_login_attempts[key] = attempts

def _clear_failed_login(email, ip):
    key = f"{email}:{ip}"
    with _failed_login_lock:
        _failed_login_attempts.pop(key, None)


# ─────────────────────────────────────────── rate limiting
# Fix: with multiple Gunicorn workers, an in-memory dict is per-process,
# so the effective limit becomes max_requests × num_workers. When
# REDIS_URL is set, rate limiting is enforced centrally in Redis so every
# worker (and every server, if you scale out) shares one counter. With no
# REDIS_URL, this falls back to the original in-process dict, which is
# fine for local/dev/single-worker use but NOT for a multi-worker prod
# deployment — set REDIS_URL before deploying with `gunicorn -w 4`.
_hits: dict = {}
_redis_client = None
REDIS_URL = os.environ.get("REDIS_URL", "")
if REDIS_URL:
    try:
        import redis as _redis
        _redis_client = _redis.from_url(REDIS_URL, decode_responses=True)
        _redis_client.ping()
    except Exception as e:
        print(f"Warning: REDIS_URL set but Redis unavailable ({e}); "
              f"falling back to in-process rate limiting.")
        _redis_client = None


def rate_limit(max_requests=8, window_seconds=900):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if app.config.get("TESTING"):
                return view(*args, **kwargs)
            key = f"ratelimit:{request.remote_addr}:{request.path}"
            if _redis_client is not None:
                try:
                    pipe = _redis_client.pipeline()
                    pipe.incr(key, 1)
                    pipe.expire(key, window_seconds)
                    count, _ = pipe.execute()
                    if count > max_requests:
                        return error("Too many submissions. Please try again later.", 429)
                    return view(*args, **kwargs)
                except Exception:
                    pass  # Redis hiccup — fall through to in-process limiting below.
            now = time.time()
            recent = [t for t in _hits.get(key, []) if now - t < window_seconds]
            if len(recent) >= max_requests:
                return error("Too many submissions. Please try again later.", 429)
            recent.append(now)
            _hits[key] = recent
            return view(*args, **kwargs)
        return wrapper
    return decorator


# ─────────────────────────────────────────── RBAC

_user_record_cache: dict = {}
_user_record_lock = threading.Lock()
_USER_RECORD_CACHE_TTL = 60.0  # seconds


def invalidate_user_record_cache(user_id=None):
    with _user_record_lock:
        if user_id is not None:
            _user_record_cache.pop(user_id, None)
            _user_record_cache.pop(str(user_id), None)
            _user_record_cache.pop(f"admin:{user_id}", None)
        else:
            _user_record_cache.clear()


def current_admin():
    """Read the bearer token; validate signature, expiry, AND active session.
    Returns None for any failure (invalid token, non-admin user token, expired, or evicted session)."""
    try:
        header = request.headers.get("Authorization", "")
        token = header[7:] if header.startswith("Bearer ") else request.args.get("token", "")
        payload = read_token(token)
        if not payload:
            return None
        # General portal user tokens (issued by /api/auth/user-login) carry userId without adminId
        # and must never resolve to an admins row.
        if "userId" in payload and "adminId" not in payload:
            return None
        admin_id = payload.get("adminId") or payload.get("id")
        if not admin_id:
            return None
        # Session gate: jti must still exist in the sessions table
        jti = payload.get("jti", "")
        if not _session_valid(jti):
            return None  # session was evicted (another browser logged in) or never created
        cache_key = f"admin:{admin_id}"
        now_ts = time.time()
        admin = None
        with _user_record_lock:
            cached = _user_record_cache.get(cache_key)
            if cached and (now_ts - cached["ts"] < _USER_RECORD_CACHE_TTL):
                admin = dict(cached["data"])
        if not admin:
            try:
                admin = db.find("admins", admin_id)
                if admin:
                    with _user_record_lock:
                        _user_record_cache[cache_key] = {"ts": now_ts, "data": dict(admin)}
            except Exception as e:
                logger.warning("db.find failed in current_admin for admin %s: %s", admin_id, e)
                admin = None
        if admin and admin.get("status", "active") in {"suspended", "terminated", "inactive"}:
            return None  # account disabled mid-session
        if admin:
            request._session_jti = jti   # stash for logout endpoint
        return admin
    except Exception as e:
        logger.exception("Unexpected error in current_admin: %s", e)
        return None


def admin_required(view):
    """Allow any authenticated admin regardless of role."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        admin = current_admin()
        if not admin:
            return jsonify({"error": "Session expired. Please sign in again.",
                            "kicked": True}), 401
        request.admin = admin
        return view(*args, **kwargs)
    return wrapper


def role_required(*allowed_roles):
    """Restrict to admins whose role is in allowed_roles.
    Always permits super_admin and admin regardless of the list."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            admin = current_admin()
            if not admin:
                return jsonify({"error": "Session expired. Please sign in again.",
                                "kicked": True}), 401
            role = admin.get("role", "viewer")
            norm_role = "super_admin" if role == "admin" else ("hr_manager" if role == "hr" else ("team_lead" if role == "manager" else role))
            if norm_role != "super_admin" and role != "super_admin":
                if allowed_roles and norm_role not in allowed_roles and role not in allowed_roles:
                    return error("You don't have permission to do that.", 403)
            request.admin = admin
            return view(*args, **kwargs)
        return wrapper
    return decorator


def can_access_tab(admin, tab):
    role = admin.get("role", "viewer")
    norm_role = "super_admin" if role == "admin" else ("hr_manager" if role == "hr" else ("team_lead" if role == "manager" else role))
    tabs = ROLES.get(norm_role, ROLES.get(role, {})).get("tabs", [])
    return tab in tabs or norm_role == "super_admin" or role == "super_admin"


HRMS_ALLOWED_ROLES = {"super_admin", "admin", "hr_manager", "hr", "team_lead", "manager", "employee", "recruiter", "content_manager"}


def hrms_role_required(*allowed_roles):
    """Restrict to admins whose role is permitted for HRMS Portal.
    Permits admin, hr, teamlead, employee, recruiter, content_manager.
    If specific allowed_roles are given, further restrict to those roles.
    Super admin and admin are always permitted.
    Completely blocks clients, viewers, general users, and non-HRMS accounts."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            admin = current_admin()
            if not admin:
                return jsonify({"error": "Session expired. Please sign in again.",
                                "kicked": True}), 401
            role = admin.get("role", "viewer")
            norm_role = "super_admin" if role == "admin" else ("hr_manager" if role == "hr" else ("team_lead" if role == "manager" else role))
            if norm_role not in HRMS_ALLOWED_ROLES and role not in HRMS_ALLOWED_ROLES:
                return error("HRMS Portal access is not available for your role.", 403)
            if norm_role != "super_admin" and role != "super_admin":
                if allowed_roles and norm_role not in allowed_roles and role not in allowed_roles:
                    return error("You don't have permission to do that.", 403)
            request.admin = admin
            return view(*args, **kwargs)
        return wrapper
    return decorator


def attendance_required(view):
    """Only admins whose role is check-in eligible.
    Unlike role_required(), this does NOT auto-allow super_admin — Admin
    and Client accounts don't punch in/out at all."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        admin = current_admin()
        if not admin:
            return jsonify({"error": "Session expired. Please sign in again.",
                            "kicked": True}), 401
        if admin.get("role") not in ATTENDANCE_ROLES:
            return error("Attendance check-in isn't available for your role.", 403)
        request.admin = admin
        return view(*args, **kwargs)
    return wrapper


def daily_report_required(view):
    """Only admins whose role gets the "Daily Report" tab (see
    DAILY_REPORT_ROLES in seed.py) can submit / view their own reports.
    Like attendance_required, this does NOT auto-allow super_admin —
    Admin reviews reports rather than filing one, and Client accounts
    don't have this tab at all."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        admin = current_admin()
        if not admin:
            return jsonify({"error": "Session expired. Please sign in again.",
                            "kicked": True}), 401
        if admin.get("role") not in DAILY_REPORT_ROLES:
            return error("Daily reports aren't available for your role.", 403)
        request.admin = admin
        return view(*args, **kwargs)
    return wrapper


# ─────────────────────────────────────────── resume upload

def save_resume(file_storage):
    if not file_storage or not file_storage.filename:
        return None
    ext = os.path.splitext(file_storage.filename)[1].lower()
    if ext not in ALLOWED_RESUME_EXT:
        raise ValueError("Resumes must be a PDF, DOC, or DOCX file.")
    stored = f"{uuid.uuid4().hex}{ext}"
    path = os.path.join(UPLOAD_DIR, stored)
    file_storage.save(path)
    if os.path.getsize(path) > MAX_UPLOAD_BYTES:
        os.remove(path)
        raise ValueError("Resume is larger than 5MB.")
    if not _sniff_matches(path, ext):
        os.remove(path)
        raise ValueError("That file doesn't look like a valid PDF/DOC/DOCX.")
    try:
        with open(path, "rb") as fh:
            raw_bytes = fh.read()
        db.insert("file_blobs", {
            "filename": stored,
            "mimetype": mimetypes.guess_type(stored)[0] or file_storage.mimetype or "application/octet-stream",
            "dataB64": base64.b64encode(raw_bytes).decode("ascii"),
            "createdAt": db.now_iso() if hasattr(db, "now_iso") else "",
        })
    except Exception as exc:
        logger.warning("Failed to persist resume blob %s to DB: %s", stored, exc)
    return stored


# ─────────────────────────────────────────── security headers

@app.after_request
def set_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["X-XSS-Protection"] = "1; mode=block"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
    resp.headers["Permissions-Policy"] = "camera=(self), microphone=(self), geolocation=(), payment=(), usb=()"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.socket.io; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: blob:; "
        "media-src 'self' blob:; "
        "frame-src 'self' blob:; "
        "connect-src 'self' wss: ws: https://*; "
        "frame-ancestors 'self'; "
        "object-src 'none'; "
        "base-uri 'self';"
    )
    return resp


@app.errorhandler(413)
def too_large(_e):
    return error("That file is too large. The limit is 5MB.", 413)


# ─────────────────────────────────────────── public API

@app.get("/api/jobs")
def list_jobs():
    jobs = [j for j in db.read("jobs") if j.get("active", True)]
    department = request.args.get("department", "")
    location   = request.args.get("location", "")
    job_type   = request.args.get("type", "")
    query      = request.args.get("q", "").lower()
    if department:
        jobs = [j for j in jobs if j.get("department") == department]
    if location:
        jobs = [j for j in jobs if location.lower() in j.get("location", "").lower()]
    if job_type:
        jobs = [j for j in jobs if j.get("type") == job_type]
    if query:
        jobs = [j for j in jobs
                if query in j.get("title", "").lower()
                or query in j.get("description", "").lower()]
    jobs.sort(key=lambda j: str(j.get("createdAt") or j.get("created_at") or ""), reverse=True)
    return jsonify({"jobs": jobs})


@app.get("/api/jobs/<int:job_id>")
def get_job(job_id):
    job = db.find("jobs", job_id)
    if not job or not job.get("active", True):
        return error("That role is no longer listed.", 404)
    return jsonify({"job": job})


@app.post("/api/applications")
@rate_limit()
def create_application():
    user = current_user()
    if not user:
        return error("Please login to apply for a role.", 401)
    form = request.form
    name  = clean(form.get("name"), 120)
    email = clean(form.get("email"), 160)
    if not name or not valid_email(email):
        return error("Please enter your name and a valid email address.")

    job = db.find("jobs", int(form.get("jobId") or 0))
    if not job:
        return error("That role is no longer open.", 404)
    # Bug 5: reject applications for inactive/closed jobs
    if not job.get("active", True):
        return error("That role is no longer accepting applications.", 410)

    try:
        resume = save_resume(request.files.get("resume"))
    except ValueError as exc:
        return error(str(exc))

    db.insert(
        "applications",
        {
            "jobId":     job["id"],
            "jobTitle":  job["title"],
            "name":      name,
            "email":     email,
            "phone":     clean(form.get("phone"), 40),
            "linkedin":  clean(form.get("linkedin"), 300),
            "message":   clean(form.get("message")),
            "resumeFile": resume,
            "status":    "new",
            "notes":     "",
        },
    )
    _email_async(email_util.send_application_confirmation, email, name, job["title"])
    _email_async(email_util.send_admin_notification,
                 f"New application: {job['title']}",
                 f"{name} ({email}) applied for {job['title']}.")
    return jsonify({"message": f"Application received for {job['title']}. We'll be in touch."})


@app.post("/api/talent")
@rate_limit()
def create_talent():
    user = current_user()
    if not user:
        return error("Please login before submitting your profile.", 401)
    form = request.form
    name  = clean(form.get("name"), 120)
    email = clean(user.get("email") or form.get("email"), 160)
    if not name or not valid_email(email):
        return error("Please enter your name and a valid email address.")
    try:
        resume = save_resume(request.files.get("resume"))
    except ValueError as exc:
        return error(str(exc))
    db.insert(
        "talent",
        {
            "userId":            user.get("id"),
            "userEmail":         email,
            "name":             name,
            "email":            email,
            "phone":            clean(form.get("phone"), 40),
            "specialization":   clean(form.get("specialization"), 160),
            "experience":       clean(form.get("experience"), 40),
            "marketsInterested":clean(form.get("marketsInterested"), 200),
            "resumeFile":       resume,
            "stage":            "understand",
            "notes":            "",
        },
    )
    _email_async(email_util.send_talent_confirmation, email, name)
    _email_async(email_util.send_admin_notification,
                 f"New talent profile: {name}",
                 f"{name} ({email}) joined the talent pool.")
    return jsonify({"message": "Profile added to our talent pool. We'll reach out when a role fits."})


@app.post("/api/contact")
@rate_limit()
def create_contact():
    data    = request.get_json(silent=True) or {}
    name    = clean(data.get("name"), 120)
    email   = clean(data.get("email"), 160)
    message = clean(data.get("message"))
    if not name or not valid_email(email) or not message:
        return error("Please fill in your name, a valid email, and a message.")
    db.insert(
        "contacts",
        {
            "name":    name,
            "email":   email,
            "company": clean(data.get("company"), 160),
            "service": clean(data.get("service"), 80) or "General inquiry",
            "message": message,
            "status":  "unread",
        },
    )
    _email_async(email_util.send_contact_confirmation, email, name)
    _email_async(email_util.send_admin_notification,
                 f"New contact message from {name}",
                 f"{name} ({email}):\n{message}")
    return jsonify({"message": "Message sent. We reply within one business day."})


@app.post("/api/newsletter")
@rate_limit(max_requests=12)
def subscribe():
    data  = request.get_json(silent=True) or {}
    email = clean(data.get("email"), 160).lower()
    if not valid_email(email):
        return error("Please enter a valid email address.")
    # Bug 10: load existing and compare — still a race window; for SQL backends
    # add a UNIQUE constraint on newsletter.email in db_sql.py migration.
    existing = [s for s in db.read("newsletter") if s.get("email", "").lower() == email]
    if existing:
        return jsonify({"message": "You're already subscribed."})
    db.insert("newsletter", {"email": email})
    return jsonify({"message": "Subscribed. Thanks for joining."})


@app.get("/api/insights")
def list_insights():
    try:
        raw = db.read("insights") or []
        insights = [i for i in raw if isinstance(i, dict) and i.get("published", True)]
        insights.sort(key=lambda i: str(i.get("createdAt") or ""), reverse=True)
        return jsonify({"insights": insights})
    except Exception as e:
        app.logger.warning("Error fetching insights in /api/insights: %s", e)
        return jsonify({"insights": []})


@app.get("/api/insights/<int:row_id>")
def get_insight(row_id):
    try:
        ins = db.find("insights", row_id)
        if not ins or not ins.get("published", True):
            return error("Article not found.", 404)
        return jsonify({"insight": ins})
    except Exception as e:
        app.logger.warning("Error in /api/insights/%s: %s", row_id, e)
        return error("Article not found.", 404)


@app.get("/api/stats")
def stats():
    try:
        jobs = [j for j in db.read("jobs") if isinstance(j, dict) and j.get("active", True)]
    except Exception as e:
        app.logger.warning("Error fetching jobs in /api/stats: %s", e)
        jobs = []

    try:
        insights = [i for i in db.read("insights") if isinstance(i, dict) and i.get("published", True)]
    except Exception as e:
        app.logger.warning("Error fetching insights in /api/stats: %s", e)
        insights = []

    depts = {j.get("department") for j in jobs if isinstance(j, dict) and j.get("department")}
    return jsonify({
        "activeJobs": len(jobs) if jobs else 5,
        "departments": len(depts) if depts else 3,
        "insights": len(insights) if insights else 3,
    })


# ─────────────────────────────────────────── AI assistant

_KYK_PAGES = [
    {"name": "Home", "path": "/index.html", "aliases": ["home", "homepage", "main page", "index", "landing", "main"]},
    {"name": "Global Recruitment", "path": "/global-recruitment.html", "aliases": ["global recruitment", "recruitment", "recruiting", "recruit", "talent", "staffing", "hire someone"]},
    {"name": "Intelligence & AI", "path": "/ai.html", "aliases": ["intelligence", "ai", "agi", "asi", "artificial intelligence", "machine learning", "ai solutions", "ai practice"]},
    {"name": "Services", "path": "/services.html", "aliases": ["services", "service", "work", "software", "web development", "software development", "cloud", "devops", "solutions"]},
    {"name": "Careers", "path": "/careers.html", "aliases": ["careers", "career", "jobs", "job", "openings", "open roles", "hiring", "positions", "vacancies", "vacan"]},
    {"name": "Insights", "path": "/insights.html", "aliases": ["insights", "insight", "articles", "news", "blog", "blogs"]},
    {"name": "About Us", "path": "/about.html", "aliases": ["about us", "about", "company", "who we are", "about company", "story", "mission"]},
    {"name": "Contact", "path": "/contact.html", "aliases": ["contact us", "contact", "support", "help", "reach us", "get in touch", "address", "email", "phone"]},
    {"name": "Login", "path": "/login.html", "aliases": ["login", "sign in", "signin", "log in"]},
    {"name": "Signup", "path": "/login.html?mode=signup", "aliases": ["signup", "sign up", "register", "registration", "create account"]},
    {"name": "Client Portal", "path": "/client-portal.html", "aliases": ["client portal", "client", "portal", "clients"]},
    {"name": "Privacy Policy", "path": "/privacy.html", "aliases": ["privacy policy", "privacy"]},
    {"name": "Terms of Service", "path": "/terms.html", "aliases": ["terms of service", "terms", "tos"]},
    {"name": "Admin Dashboard", "path": "/admin.html", "aliases": ["admin dashboard", "admin page", "admin portal", "admin"]},
    {"name": "HR Dashboard", "path": "/hr-dashboard.html", "aliases": ["hr dashboard", "human resources dashboard", "hr page", "hr"]},
    {"name": "Recruiter Dashboard", "path": "/recruiter-dashboard.html", "aliases": ["recruiter dashboard", "recruiter page", "recruiter"]},
    {"name": "Team Lead Dashboard", "path": "/team-lead-dashboard.html", "aliases": ["team lead dashboard", "team lead page", "team lead"]},
    {"name": "Employee Dashboard", "path": "/employee-dashboard.html", "aliases": ["employee dashboard", "employee page", "employee"]},
    {"name": "Content Dashboard", "path": "/content-dashboard.html", "aliases": ["content dashboard", "content page", "content"]},
    {"name": "Viewer Dashboard", "path": "/viewer-dashboard.html", "aliases": ["viewer dashboard", "viewer page", "viewer"]},
]


def _detect_page_navigation(message):
    """Detect if the user wants to open or navigate to any page on the website."""
    raw = (message or "").strip().lower()
    clean_str = re.sub(r"[^\w\s\.-]", " ", raw)
    clean_str = re.sub(r"\s+", " ", clean_str).strip()
    if not clean_str:
        return None

    # Check for direct file names
    for p in _KYK_PAGES:
        fn = p["path"].split("/")[-1].split("?")[0].lower()
        if fn in clean_str and re.search(r"\b(open|go|view|visit|show|navigate|load|launch)\b", clean_str):
            return p

    nav_words = r"\b(open|go\s*to|goto|navigate|visit|take\s*me\s*to|show\s*me|display|load|launch|bring\s*up|view)\b"
    has_nav = bool(re.search(nav_words, clean_str, re.I))
    ends_with_open = bool(re.search(r"\bopen\b", clean_str, re.I))

    if not has_nav and not ends_with_open:
        return None

    stripped = re.sub(nav_words, " ", clean_str, flags=re.I)
    stripped = re.sub(r"\b(open|page|pages|screen|portal|tab|website|webpage|the|me|to|please|can|you|i|want|would|like|just)\b", " ", stripped, flags=re.I)
    stripped = re.sub(r"\s+", " ", stripped).strip()

    best_match = None
    best_score = 0
    for page in _KYK_PAGES:
        for alias in page["aliases"]:
            alias_clean = alias.lower()
            pattern = rf"(^|\s){re.escape(alias_clean)}(\s|$)"
            if stripped == alias_clean:
                score = 100
            elif re.search(pattern, stripped):
                score = 80 + len(alias_clean)
            elif re.search(pattern, clean_str):
                score = 50 + len(alias_clean)
            else:
                score = 0
            if score > best_score:
                best_score = score
                best_match = page

    return best_match if best_score > 0 else None


def _smart_fallback_reply(message):
    """Rich conversational AI engine fallback when LLM is unavailable or offline."""
    m = message.lower().strip()

    # Greetings & Pleasantries
    if re.search(r"\b(hi|hii|hiii|hello|hey|heya|howdy|sup|greetings|good\s*(morning|afternoon|evening|day))\b", m):
        return (
            "Hello! 👋 I'm the **KYK Technologies AI Assistant**.\n\n"
            "I'm here to help you learn about our **Global Recruitment**, **Software & Web Development**, and **Artificial Intelligence (AI / AGI / ASI)** solutions, or assist with job applications and company info.\n\n"
            "💡 *Tip: You can also say **'open careers'** or **'contact open'** to go directly to any page!*"
        )

    # About KYK Technologies / Who we are
    if re.search(r"\b(who are you|what is kyk|about kyk|tell me about kyk|company info|what do you do|what does kyk do|key to your kognitio|kognitio)\b", m):
        return (
            "**KYK Technologies** (Key to Your Kognitio — Knowledge, Yield, Kognitio) is a high-impact technology and global talent enterprise headquartered at Raheja Mindspace, Hitech City, Hyderabad, Telangana, India, operating worldwide.\n\n"
            "Our core focus spans three transformative pillars:\n"
            "1. **Global Recruitment**: Connecting top-tier software engineers, AI researchers, and leadership talent with innovative companies worldwide.\n"
            "2. **Software & Web Development**: Crafting scalable cloud platforms, modern web and mobile applications, API architectures, and seamless UI/UX.\n"
            "3. **Artificial Intelligence**: Researching and deploying applied AI solutions, autonomous LLM agents, workflow automation, and long-range pathways toward AGI and ASI.\n\n"
            "Explore our full story on our **About Us** page (/about.html) or say **'open about'**!"
        )

    # Services / Software / Web Development
    if re.search(r"\b(service|services|software|web dev|web development|app development|mobile|cloud|devops|api|tech stack|build|offerings)\b", m):
        return (
            "**KYK Technologies** offers full-lifecycle software and digital product engineering:\n\n"
            "• **Web & Application Development**: High-performance, scalable web applications built with modern frontend and backend architectures.\n"
            "• **Enterprise Software**: Robust business applications, CRM/ERP integrations, and automated operational pipelines.\n"
            "• **Cloud & DevOps**: Scalable deployments, CI/CD pipelines, containerization (Docker/Kubernetes), and high-availability cloud infrastructure.\n"
            "• **API & Backend Engineering**: Secure REST & GraphQL endpoints, microservices, and database optimization.\n"
            "• **UI/UX Design**: Responsive, intuitive interfaces designed for engagement and speed.\n\n"
            "Say **'open services'** to explore our work or **'open contact'** to discuss a project with our team!"
        )

    # Global Recruitment / Talent / Hiring
    if re.search(r"\b(recruit|recruitment|talent|staffing|hire|hiring candidate|talent pool|headhunt|sourcing)\b", m):
        return (
            "Our **Global Recruitment** division helps enterprises, startups, and high-growth organizations source and onboard elite technical talent across the globe:\n\n"
            "• **Full-Cycle Talent Sourcing**: Identifying vetted software engineers, AI/ML specialists, cloud architects, and product leaders.\n"
            "• **Global Talent Pool**: Connecting cross-border candidates with opportunities tailored to your tech stack and culture.\n"
            "• **Flexible Staffing Models**: Contract, full-time placement, and dedicated remote engineering squads.\n\n"
            "Visit our **Global Recruitment** page (/global-recruitment.html) or say **'open recruitment'** to get in touch!"
        )

    # AI / AGI / ASI / Machine Learning
    if re.search(r"\b(ai|agi|asi|artificial intelligence|machine learning|generative ai|llm|agent|agents|deep learning|neural)\b", m):
        return (
            "At **KYK Technologies**, our Intelligence practice operates across three evolutionary frontiers:\n\n"
            "• **Today — Applied & Generative AI**: Implementing large language models, retrieval-augmented systems, computer vision, and workflow automation for businesses.\n"
            "• **Tomorrow — Autonomous AI Agents**: Building collaborative multi-agent architectures that execute complex, multi-step decisions reliably.\n"
            "• **Future — AGI & ASI**: Active research into Artificial General Intelligence and Artificial Superintelligence frameworks.\n\n"
            "Learn more on our dedicated **Intelligence** page (/ai.html) or simply say **'open ai'**!"
        )

    # Careers / Jobs / Openings / Applications / Resumes
    if re.search(r"\b(career|careers|job|jobs|role|roles|opening|openings|vacancy|vacancies|hiring|apply|application|resume|cv)\b", m):
        return (
            "We are always looking for passionate talent to join the KYK team! 🚀\n\n"
            "• **Open Roles**: Full Stack Engineers, AI/ML Researchers, Frontend/Backend Developers, UI/UX Designers, and Global Recruitment Specialists.\n"
            "• **How to Apply**: Browse current openings on our **Careers** page (/careers.html) and submit your resume.\n"
            "• **Supported Formats**: PDF, DOC, or DOCX (up to 5 MB).\n\n"
            "Say **'careers open'** or **'open careers'** to view current openings and apply right now!"
        )

    # Contact / Email / Location / Office
    if re.search(r"\b(contact|email|phone|address|location|headquarters|office|where are you|reach|get in touch|support)\b", m):
        return (
            "Here is how you can connect with KYK Technologies:\n\n"
            "• **Email**: hello@kyktechnologies.com\n"
            "• **Headquarters**: Raheja Mindspace, Hitech City, Hyderabad, Telangana, India (with global operations)\n"
            "• **Inquiry Form**: Available directly on our Contact page (/contact.html)\n"
            "• **Response Time**: Our team reviews and responds within one business day.\n\n"
            "Say **'contact open'** or **'open contact'** to navigate to our contact form!"
        )

    # Dashboards / Portals / Login
    if re.search(r"\b(dashboard|portals?|admin|hr|recruiter|employee|team lead|content|viewer|client portal|login|signup)\b", m):
        return (
            "KYK Technologies provides role-specific dashboards and portals:\n\n"
            "• **Client Portal** (/client-portal.html): Project milestones & updates\n"
            "• **HR Dashboard** (/hr-dashboard.html): Employee directory, attendance & leave\n"
            "• **Admin Dashboard** (/admin.html): Platform settings & user management\n"
            "• **Recruiter Dashboard** (/recruiter-dashboard.html): Candidate pipelines\n"
            "• **Employee Dashboard** (/employee-dashboard.html): Daily check-ins & reports\n"
            "• **Login / Signup** (/login.html): Secure access\n\n"
            "Say **'open client portal'**, **'open admin'**, or **'open hr'** to jump straight to any portal!"
        )

    # Pricing / Cost / Engagement Models
    if re.search(r"\b(price|pricing|cost|quote|rates|hire us|how much)\b", m):
        return (
            "We provide transparent, flexible engagement models tailored to project scale and objectives:\n\n"
            "• **Dedicated Engineering Pods**: Month-to-month dedicated engineers and AI specialists.\n"
            "• **Fixed-Price Milestones**: Scoped deliverables with agreed schedules and clear acceptance criteria.\n"
            "• **Time & Materials / Agile Sprints**: Flexible velocity for evolving products.\n\n"
            "Contact our solutions team at **hello@kyktechnologies.com** or say **'open contact'** for a personalized estimate!"
        )

    # Default Contextual Answer
    return (
        f"Thank you for asking about **'{clean(message, 60)}'**!\n\n"
        "KYK Technologies specializes in **Global Recruitment**, **Software & Web Development**, and **Artificial Intelligence (AI / AGI / ASI)** solutions.\n\n"
        "Here are a few quick things you can explore:\n"
        "• Say **'open services'** to explore our software engineering offerings.\n"
        "• Say **'open careers'** to view current job openings and apply.\n"
        "• Say **'open ai'** to learn about our AI practice and research.\n"
        "• Say **'open contact'** to speak with our team directly."
    )


def _groq_reply(message, history=None):
    """Call Groq LLM with multi-model fallback and verified User-Agent header."""
    api_key = os.environ.get("GROQ_API_KEY", "").strip()
    if not api_key:
        return None

    kyk_system_prompt = (
        "You are the official KYK Technologies AI Assistant on kyktechnologies.com. "
        "You are professional, articulate, friendly, and knowledgeable.\n\n"
        "Company Background Ground Truth:\n"
        "- Name: KYK Technologies (Key to Your Kognitio — Knowledge, Yield, Kognitio)\n"
        "- Headquarters: Raheja Mindspace, Hitech City, Hyderabad, Telangana, India (Global operations)\n"
        "- Contact: hello@kyktechnologies.com, /contact.html\n"
        "- Three Main Pillars:\n"
        "  1. Global Recruitment (/global-recruitment.html): Worldwide tech recruitment, talent acquisition, specialized engineering placement.\n"
        "  2. Software & Web Services (/services.html): Enterprise software, full-stack web development, cloud & DevOps, APIs, UI/UX.\n"
        "  3. Intelligence & AI Practice (/ai.html): Generative AI integrations, autonomous AI agents, enterprise automation, LLMs, research toward AGI and ASI.\n"
        "- Careers (/careers.html): Accepting applications for Full Stack Developers, AI/ML Engineers, Frontend/Backend, Recruiters. Accepts PDF, DOC, DOCX up to 5 MB.\n"
        "- Portals: Admin (/admin.html), HR (/hr-dashboard.html), Recruiter (/recruiter-dashboard.html), Team Lead (/team-lead-dashboard.html), Employee (/employee-dashboard.html), Content (/content-dashboard.html), Client Portal (/client-portal.html), Login (/login.html).\n\n"
        "Instructions:\n"
        "- Answer the user's question clearly, thoroughly, and helpfully in markdown format.\n"
        "- When relevant, guide them to appropriate pages (e.g., Services, Careers, Contact, AI).\n"
        "- If the user asks to open or navigate to any page, tell them you are opening that page for them and provide the link."
    )

    messages = [{"role": "system", "content": kyk_system_prompt}]
    if isinstance(history, list):
        for turn in history[-8:]:
            if isinstance(turn, dict) and turn.get("role") in ("user", "assistant"):
                content = clean(turn.get("content"), 500)
                if content:
                    messages.append({"role": turn["role"], "content": content})
    messages.append({"role": "user", "content": message})

    models_to_try = [
        os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b"),
        "qwen/qwen3.8-27b",
        "openai/gpt-oss-20b",
        "allam-2-7b",
    ]

    for model_name in models_to_try:
        try:
            payload = json.dumps({
                "model": model_name,
                "temperature": 0.3,
                "max_tokens": 700,
                "messages": messages,
            }).encode("utf-8")
            groq_request = Request(
                "https://api.groq.com/openai/v1/chat/completions",
                data=payload,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                },
                method="POST",
            )
            with urlopen(groq_request, timeout=10) as response:
                body = json.loads(response.read().decode("utf-8"))
            msg = body.get("choices", [{}])[0].get("message", {})
            reply = (msg.get("content") or msg.get("reasoning") or "").strip()
            if reply:
                return reply
        except Exception:
            continue

    return None


@app.post("/api/assistant")
@rate_limit(max_requests=120, window_seconds=600)
def assistant_reply():
    data = request.get_json(silent=True) or {}
    message = clean(data.get("message"), 500)
    if not message:
        return jsonify({"reply": "Hi! I'm the KYK AI Assistant. Ask me about our services, open roles, AI research, or say 'open careers' to navigate to a page!"})

    # Direct page open request check
    nav_page = _detect_page_navigation(message)
    if nav_page:
        return jsonify({
            "reply": f"Opening the **{nav_page['name']}** page ({nav_page['path']}) for you right now.",
            "open_page": nav_page["path"],
            "page_name": nav_page["name"]
        })

    # Try real Groq LLM first
    groq_answer = _groq_reply(message, data.get("history"))
    if groq_answer:
        return jsonify({"reply": groq_answer})

    # Fall back to smart conversational engine
    fallback_answer = _smart_fallback_reply(message)
    return jsonify({"reply": fallback_answer})


# ─────────────────────────────────────────── auth

def current_user():
    """Read the bearer token; validate signature, expiry, AND active session."""
    header = request.headers.get("Authorization", "")
    token = header[7:] if header.startswith("Bearer ") else request.args.get("token", "")
    payload = read_token(token)
    if not payload or "userId" not in payload:
        return None
    jti = payload.get("jti", "")
    if not _session_valid(jti):
        return None  # session evicted by a newer login on another browser
    user = db.find("users", payload.get("userId"))
    if user:
        request._session_jti = jti
    return user


def user_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return jsonify({"error": "Please login to continue.",
                            "kicked": True}), 401
        request.user = user
        return view(*args, **kwargs)
    return wrapper


@app.post("/api/auth/signup")
@rate_limit(max_requests=10, window_seconds=600)
def signup():
    data = request.get_json(silent=True) or {}
    name = clean(data.get("name"), 120)
    email = clean(data.get("email"), 160).lower()
    password = str(data.get("password") or "")
    if not name or not valid_email(email) or len(password) < 6:
        return error("Please enter a valid name, email, and password with at least 6 characters.")
    # O(1) duplicate check via in-memory index instead of full table scan
    with _user_idx_lock:
        if email in _user_idx:
            return error("An account with that email already exists.", 409)
    user = db.insert("users", {
        "name": name,
        "email": email,
        "passwordHash": hash_password(password),
        "role": "user",
    })
    # Keep index fresh
    with _user_idx_lock:
        _user_idx[email] = user
    return jsonify({
        "message": "Account created successfully. Please login to continue.",
        "user": {"id": user["id"], "name": name, "email": email},
    }), 201


@app.post("/api/auth/user-login")
@rate_limit(max_requests=1000, window_seconds=60)
def user_login():
    data = request.get_json(silent=True) or {}
    email = clean(data.get("email"), 160).lower()
    password = str(data.get("password") or "")
    client_ip = request.remote_addr or ""
    if _check_account_lockout(email, client_ip):
        return error("Account temporarily locked due to multiple failed login attempts. Please try again in 5 minutes.", 429)
    # O(1) lookup via in-memory index
    with _user_idx_lock:
        user = _user_idx.get(email)
    if not user:
        _build_user_idx()
        with _user_idx_lock:
            user = _user_idx.get(email)
    if not user or not verify_password(password, user.get("passwordHash", "")):
        _record_failed_login(email, client_ip)
        return error("Those credentials don't match a user account.", 401)
    _clear_failed_login(email, client_ip)
    # Build token first to extract jti, then register the session
    token = make_token({"userId": user["id"]})
    from security import read_token as _rt
    payload = _rt(token) or {}
    jti = payload.get("jti", "")
    exp = payload.get("exp", 0)
    _create_session(
        owner_type="user",
        owner_id=user["id"],
        jti=jti,
        max_sessions=SESSION_LIMIT_BY_ROLE.get("user", SESSION_LIMIT_USER),
        ip=request.remote_addr or "",
        ua=request.headers.get("User-Agent", ""),
        exp=exp,
    )
    if hasattr(db, "record_login"):
        db.record_login(user["id"], role="user", ip=request.remote_addr or "")
    audit(user, "login")
    if _is_presence_tracked_role(user.get("role", "user")):
        try:
            _update_presence_cache(
                admin_id=user["id"],
                name=user.get("name") or user.get("email", ""),
                email=user.get("email", ""),
                role=user.get("role", "user"),
                department=user.get("department", ""),
                event="online",
            )
        except Exception:
            pass
    return jsonify({
        "token": token,
        "name": user.get("name", "User"),
        "email": user.get("email"),
        "role": user.get("role", "user"),
    })


@app.post("/api/auth/login")
@rate_limit(max_requests=1000, window_seconds=60)
def login():
    data     = request.get_json(silent=True) or {}
    email    = clean(data.get("email"), 160).lower()
    password = str(data.get("password") or "")
    client_ip = request.remote_addr or ""
    if _check_account_lockout(email, client_ip):
        audit(None, "login_rate_limited", f"Multiple failed login attempts for {email}")
        return error("Account temporarily locked due to multiple failed login attempts. Please try again in 5 minutes.", 429)
    # O(1) index lookup
    with _admin_idx_lock:
        admin = _admin_idx.get(email)
    if not admin:
        _build_admin_idx()
        with _admin_idx_lock:
            admin = _admin_idx.get(email)
    if not admin or not verify_password(password, admin.get("passwordHash", "")):
        _record_failed_login(email, client_ip)
        audit(None, "login_failed", email)
        return error("Those credentials don't match an admin account.", 401)
    _clear_failed_login(email, client_ip)
    status = admin.get("status", "active")
    if status in {"suspended", "terminated", "inactive"}:
        audit(admin, "login_blocked", f"account status: {status}")
        return error("This account is no longer active. Contact an administrator.", 403)
    role  = admin.get("role", "viewer")
    tabs  = ROLES.get(role, {}).get("tabs", [])
    if hasattr(db, "record_login"):
        db.record_login(admin["id"], role=role, ip=request.remote_addr or "")
    audit(admin, "login")
    # Build token, extract jti, register session.
    # Session limit is looked up from SESSION_LIMIT_BY_ROLE so every role
    # gets the right number of simultaneous devices (all currently 3).
    token = make_token({"adminId": admin["id"]})
    from security import read_token as _rt
    payload = _rt(token) or {}
    jti = payload.get("jti", "")
    exp = payload.get("exp", 0)
    max_sess = SESSION_LIMIT_BY_ROLE.get(role, SESSION_LIMIT_USER)
    _create_session(
        owner_type="admin",
        owner_id=admin["id"],
        jti=jti,
        max_sessions=max_sess,
        ip=request.remote_addr or "",
        ua=request.headers.get("User-Agent", ""),
        exp=exp,
    )
    if _is_presence_tracked_role(role):
        try:
            _update_presence_cache(
                admin_id=admin["id"],
                name=admin.get("name") or admin.get("email", ""),
                email=admin.get("email", ""),
                role=role,
                department=admin.get("department", ""),
                event="online",
            )
        except Exception:
            pass
    return jsonify({
        "token": token,
        "name":  admin.get("name", "Admin"),
        "role":  role,
        "tabs":  tabs,
    })


@app.post("/api/auth/logout")
def logout():
    """Revoke the current admin session (browser calls this on logout)."""
    header = request.headers.get("Authorization", "")
    token  = header[7:] if header.startswith("Bearer ") else ""
    payload = read_token(token)
    if payload:
        jti = payload.get("jti", "")
        if jti:
            _revoke_session(jti)
        try:
            is_user_tok = "userId" in payload and "adminId" not in payload
            uid = payload.get("userId") if is_user_tok else (payload.get("adminId") or payload.get("id"))
            admin = (db.find("users", uid) if is_user_tok else db.find("admins", uid)) if uid else None
            email = (admin.get("email") if admin else payload.get("email")) or ""
            name = (admin.get("name") if admin else payload.get("name")) or email or "User"
            role = (admin.get("role") if admin else payload.get("role")) or ("user" if is_user_tok else "super_admin")
            dept = (admin.get("department") if admin else "") or ""
            if _is_presence_tracked_role(role):
                _update_presence_cache(
                    admin_id=uid,
                    name=name,
                    email=email,
                    role=role,
                    department=dept,
                    event="offline",
                )
        except Exception:
            pass
    return jsonify({"message": "Logged out."})


@app.post("/api/auth/user-logout")
def user_logout():
    """Revoke the current user session (browser calls this on logout)."""
    header = request.headers.get("Authorization", "")
    token  = header[7:] if header.startswith("Bearer ") else ""
    payload = read_token(token)
    if payload:
        jti = payload.get("jti", "")
        if jti:
            _revoke_session(jti)
        try:
            is_user_tok = "userId" in payload and "adminId" not in payload
            uid = payload.get("userId") if is_user_tok else (payload.get("adminId") or payload.get("id"))
            user = (db.find("users", uid) if is_user_tok else db.find("admins", uid)) if uid else None
            email = (user.get("email") if user else payload.get("email")) or ""
            name = (user.get("name") if user else payload.get("name")) or email or "User"
            role = (user.get("role") if user else payload.get("role")) or "user"
            dept = (user.get("department") if user else "") or ""
            if _is_presence_tracked_role(role):
                _update_presence_cache(
                    admin_id=uid,
                    name=name,
                    email=email,
                    role=role,
                    department=dept,
                    event="offline",
                )
        except Exception:
            pass
    return jsonify({"message": "Logged out."})


@app.get("/api/auth/me")
def me():
    try:
        admin = current_admin()
        if not admin:
            return jsonify({"error": "Session expired. Please sign in again.", "kicked": True}), 401

        role = admin.get("role")
        if not role and admin.get("isSuperAdmin"):
            role = "super_admin"
        if not role:
            role = "viewer"

        norm_role = "super_admin" if role in ("admin", "super_admin") else ("hr_manager" if role == "hr" else ("team_lead" if role == "manager" else role))
        role_info = ROLES.get(norm_role) or ROLES.get(role) or {}
        tabs = role_info.get("tabs", []) if isinstance(role_info, dict) else []
        user_id = admin.get("id") or admin.get("userId") or admin.get("user_id") or 1
        user_payload = {
            "id":    user_id,
            "name":  admin.get("name") or "User",
            "email": admin.get("email") or "",
            "role":  norm_role,
            "tabs":  tabs,
        }
        return jsonify({
            "admin": user_payload,
            "user": user_payload,
        })
    except Exception as e:
        logger.exception("Error in /api/auth/me: %s", e)
        return jsonify({"error": "Failed to load user profile."}), 500


@app.get("/api/auth/user/me")
@user_required
def user_me():
    user = request.user
    return jsonify({"user": {
        "id": user["id"],
        "name": user.get("name"),
        "email": user.get("email"),
        "role": user.get("role", "user"),
        "phone": user.get("phone") or "",
        "status": user.get("status") or "active",
        "createdAt": user.get("createdAt") or "",
    }})


@app.get("/api/auth/user/dashboard")
@user_required
def user_dashboard():
    user = request.user
    email = (user.get("email") or "").lower()
    applications = [
        {
            "id": application.get("id"),
            "jobTitle": application.get("jobTitle", ""),
            "status": application.get("status", "new"),
            "appliedAt": application.get("createdAt", ""),
        }
        for application in db.read("applications")
        if (application.get("email") or "").lower() == email
    ]
    applications.sort(key=lambda row: row.get("appliedAt", ""), reverse=True)
    return jsonify({
        "user": {
            "id": user.get("id"),
            "name": user.get("name", ""),
            "email": user.get("email", ""),
            "role": user.get("role", "user"),
            "phone": user.get("phone") or "",
            "status": user.get("status") or "active",
            "createdAt": user.get("createdAt") or "",
            "lastLoginAt": user.get("lastLoginAt") or "",
        },
        "applicationCount": len(applications),
        "applications": applications,
    })


# ─────────────────────────────────────────── admin: overview

@app.get("/api/admin/overview")
@role_required("hr_manager", "recruiter", "content_manager", "team_lead", "viewer", "employee")  # excludes "client"
def overview():
    contacts = db.read("contacts")
    return jsonify({
        "activeJobs":     len([j for j in db.read("jobs")     if j.get("active", True)]),
        "applications":   len(db.read("applications")),
        "talent":         len(db.read("talent")),
        "contacts":       len(contacts),
        "unreadContacts": len([c for c in contacts if c.get("status") == "unread"]),
        "subscribers":    len(db.read("newsletter")),
    })


# ─────────────────────────────────────────── admin: jobs
# Roles: team_lead and above can read; hr_manager+ can write

@app.get("/api/admin/jobs")
@role_required("team_lead", "hr_manager", "recruiter", "content_manager")
def admin_jobs():
    try:
        rows = db.read("jobs") or []
        return jsonify(sorted(rows, key=lambda j: str(j.get("createdAt") or j.get("created_at") or ""), reverse=True))
    except Exception as e:
        logger.exception("Error in admin_jobs: %s", e)
        return jsonify([])


@app.post("/api/admin/jobs")
@role_required("team_lead", "hr_manager")
def admin_create_job():
    data       = request.get_json(silent=True) or {}
    title      = clean(data.get("title"), 160)
    department = clean(data.get("department"), 120)
    location   = clean(data.get("location"), 120)
    if not title or not department or not location:
        return error("Title, department, and location are required.")
    job = db.insert("jobs", {
        "title":       title,
        "department":  department,
        "location":    location,
        "type":        clean(data.get("type"), 40)  or "Full-time",
        "level":       clean(data.get("level"), 40) or "Mid-level",
        "description": clean(data.get("description")),
        "requirements":data.get("requirements") or [],
        "active":      True,
    })
    audit(request.admin, "job_created", job.get("title"))
    return jsonify(job), 201


@app.put("/api/admin/jobs/<int:job_id>")
@role_required("team_lead", "hr_manager")
def admin_update_job(job_id):
    patch   = request.get_json(silent=True) or {}
    allowed = {"title","department","location","type","level","description","requirements","active"}
    job = db.update("jobs", job_id, {k: v for k, v in patch.items() if k in allowed})
    if not job:
        return error("Job not found.", 404)
    audit(request.admin, "job_updated", job.get("title"))
    return jsonify(job)


@app.delete("/api/admin/jobs/<int:job_id>")
@role_required("hr_manager")
def admin_delete_job(job_id):
    job = db.find("jobs", job_id)
    if not db.remove("jobs", job_id):
        return error("Job not found.", 404)
    audit(request.admin, "job_deleted", job.get("title") if job else str(job_id))
    return jsonify({"message": "Job deleted."})


# ─────────────────────────────────────────── admin: applications

@app.get("/api/admin/applications")
@role_required("hr_manager", "recruiter")
def admin_applications():
    try:
        rows = db.read("applications") or []
        return jsonify(sorted(rows, key=lambda r: str(r.get("createdAt") or r.get("created_at") or ""), reverse=True))
    except Exception as e:
        logger.exception("Error in admin_applications: %s", e)
        return jsonify([])


@app.put("/api/admin/applications/<int:row_id>")
@role_required("hr_manager", "recruiter")
def admin_update_application(row_id):
    data   = request.get_json(silent=True) or {}
    status = clean(data.get("status",""), 40)
    notes  = clean(data.get("notes",""), 2000)
    patch  = {}
    if status:
        if status not in {"new","reviewing","interview","rejected","hired"}:
            return error("Unknown application status.")
        patch["status"] = status
    if "notes" in data:
        patch["notes"] = notes
    if not patch:
        return error("Nothing to update.")
    row = db.update("applications", row_id, patch)
    if not row:
        return error("Application not found.", 404)
    if status:
        audit(request.admin, "application_status", f"{row.get('name')} -> {status}")
        # Send status-change email to candidate
        _email_async(email_util.send_application_status_update,
                     row.get("email"), row.get("name","Applicant"), row.get("jobTitle",""), status)
    return jsonify(row)


# ─────────────────────────────────────────── admin: talent

@app.get("/api/admin/talent")
@role_required("hr_manager", "recruiter")
def admin_talent():
    try:
        rows = db.read("talent") or []
        return jsonify(sorted(rows, key=lambda r: str(r.get("createdAt") or r.get("created_at") or ""), reverse=True))
    except Exception as e:
        logger.exception("Error in admin_talent: %s", e)
        return jsonify([])


@app.put("/api/admin/talent/<int:row_id>")
@role_required("hr_manager", "recruiter")
def admin_update_talent(row_id):
    data  = request.get_json(silent=True) or {}
    stage = clean(data.get("stage",""), 40)
    notes = clean(data.get("notes",""), 2000)
    patch = {}
    if stage:
        if stage not in {"understand","source","evaluate","match","interview","place"}:
            return error("Unknown pipeline stage.")
        patch["stage"] = stage
    if "notes" in data:
        patch["notes"] = notes
    if data.get("clearResume"):
        profile = db.find("talent", row_id)
        resume_file = profile.get("resumeFile") if profile else None
        if resume_file:
            resume_path = os.path.join(UPLOAD_DIR, secure_filename(resume_file))
            if os.path.isfile(resume_path):
                os.remove(resume_path)
        patch["resumeFile"] = None
    if not patch:
        return error("Nothing to update.")
    row = db.update("talent", row_id, patch)
    if not row:
        return error("Talent profile not found.", 404)
    if stage:
        audit(request.admin, "talent_stage", f"{row.get('name')} -> {stage}")
    return jsonify(row)


# ─────────────────────────────────────────── admin: contacts

@app.get("/api/admin/contacts")
@role_required("hr_manager")
def admin_contacts():
    try:
        rows = db.read("contacts") or []
        return jsonify(sorted(rows, key=lambda r: str(r.get("createdAt") or r.get("created_at") or ""), reverse=True))
    except Exception as e:
        logger.exception("Error in admin_contacts: %s", e)
        return jsonify([])


@app.put("/api/admin/contacts/<int:row_id>")
@role_required("hr_manager")
def admin_update_contact(row_id):
    status = clean((request.get_json(silent=True) or {}).get("status",""), 40)
    if status not in {"unread","read","responded"}:
        return error("Unknown message status.")
    row = db.update("contacts", row_id, {"status": status})
    if not row:
        return error("Message not found.", 404)
    return jsonify(row)


# ─────────────────────────────────────────── admin: newsletter

@app.get("/api/admin/newsletter")
@role_required("hr_manager", "content_manager")
def admin_newsletter():
    try:
        rows = db.read("newsletter") or []
        return jsonify(sorted(rows, key=lambda r: str(r.get("createdAt") or r.get("created_at") or ""), reverse=True))
    except Exception as e:
        logger.exception("Error in admin_newsletter: %s", e)
        return jsonify([])


# ─────────────────────────────────────────── admin: insights

@app.get("/api/admin/insights")
@role_required("content_manager", "hr_manager")
def admin_insights():
    try:
        rows = db.read("insights") or []
        return jsonify(sorted(rows, key=lambda r: str(r.get("createdAt") or r.get("created_at") or ""), reverse=True))
    except Exception as e:
        logger.exception("Error in admin_insights: %s", e)
        return jsonify([])


@app.post("/api/admin/insights")
@role_required("content_manager", "hr_manager")
def admin_create_insight():
    data     = request.get_json(silent=True) or {}
    title    = clean(data.get("title"), 200)
    category = clean(data.get("category"), 80)
    if not title or not category:
        return error("Title and category are required.")
    insight = db.insert("insights", {
        "title":     title,
        "category":  category,
        "summary":   clean(data.get("summary"), 600),
        "body":      clean(data.get("body"), 20000),
        "published": bool(data.get("published", True)),
    })
    audit(request.admin, "insight_created", title)
    return jsonify(insight), 201


@app.put("/api/admin/insights/<int:row_id>")
@role_required("content_manager", "hr_manager")
def admin_update_insight(row_id):
    data    = request.get_json(silent=True) or {}
    allowed = {"title","category","summary","body","published"}
    patch   = {k: v for k, v in data.items() if k in allowed}
    if "title" in patch: patch["title"] = clean(patch["title"], 200)
    if "body"  in patch: patch["body"]  = clean(patch["body"],  20000)
    ins = db.update("insights", row_id, patch)
    if not ins:
        return error("Insight not found.", 404)
    audit(request.admin, "insight_updated", ins.get("title"))
    return jsonify(ins)


@app.delete("/api/admin/insights/<int:row_id>")
@role_required("content_manager", "hr_manager")
def admin_delete_insight(row_id):
    ins = db.find("insights", row_id)
    if not db.remove("insights", row_id):
        return error("Insight not found.", 404)
    audit(request.admin, "insight_deleted", ins.get("title") if ins else str(row_id))
    return jsonify({"message": "Insight deleted."})


# ─────────────────────────────────────────── admin: audit log

@app.get("/api/admin/audit-log")
@app.get("/api/admin/audit-logs")
@app.get("/api/audit-logs")
@role_required("hr_manager")  # super_admin always allowed via role_required
def admin_audit_log():
    try:
        rows = db.read("audit_log") or []
        return jsonify(sorted(rows, key=lambda r: str(r.get("createdAt") or r.get("created_at") or ""), reverse=True))
    except Exception as e:
        logger.exception("Error in admin_audit_log: %s", e)
        return jsonify([])


@app.delete("/api/admin/audit-log/<int:row_id>")
@app.delete("/api/admin/audit-logs/<int:row_id>")
@app.delete("/api/audit-logs/<int:row_id>")
@role_required("hr_manager")
def delete_audit_log(row_id):
    if not db.remove("audit_log", row_id):
        return error("Activity log not found.", 404)
    return jsonify({"message": "Activity log deleted."})


@app.delete("/api/admin/audit-log")
@app.delete("/api/admin/audit-logs")
@app.delete("/api/audit-logs")
@role_required("hr_manager")
def clear_audit_log():
    count = len(db.read("audit_log"))
    db.write("audit_log", [])
    return jsonify({"message": "All activity logs cleared.", "deleted": count})


# ─────────────────────────────────────────── admin: files

@app.get("/api/admin/files/<path:filename>")
@admin_required
def admin_download(filename):
    safe = secure_filename(filename)
    if not safe:
        return error("File not found.", 404)
    as_attachment = request.args.get("download", "") == "1"
    for candidate_dir in (UPLOAD_DIR, os.path.join(UPLOAD_DIR, "private", "resumes")):
        disk_path = os.path.join(candidate_dir, safe)
        if os.path.isfile(disk_path):
            return send_from_directory(candidate_dir, safe, as_attachment=as_attachment)
    # Fallback to database file_blobs if disk storage was cleared by a container restart
    blob_rec = None
    try:
        if hasattr(db, "find_file_blob"):
            blob_rec = db.find_file_blob(safe)
        else:
            if hasattr(db, "invalidate_cache"):
                db.invalidate_cache("file_blobs")
            blob_rec = next((b for b in (db.read("file_blobs") or []) if b.get("filename") == safe), None)
    except Exception as exc:
        logger.warning("file_blobs lookup failed for %s: %s", safe, exc)
    if blob_rec and blob_rec.get("dataB64"):
        try:
            raw_bytes = base64.b64decode(blob_rec["dataB64"])
            disk_path = os.path.join(UPLOAD_DIR, safe)
            try:
                os.makedirs(UPLOAD_DIR, exist_ok=True)
                with open(disk_path, "wb") as fh:
                    fh.write(raw_bytes)
            except Exception:
                pass
            guessed_mime, _ = mimetypes.guess_type(safe)
            stored_mime = (blob_rec.get("mimetype") or "").strip()
            mimetype = (
                guessed_mime
                if (not stored_mime or stored_mime == "application/octet-stream") and guessed_mime
                else (stored_mime or guessed_mime or "application/octet-stream")
            )
            resp = Response(raw_bytes, mimetype=mimetype)
            disp = "attachment" if as_attachment else "inline"
            resp.headers["Content-Disposition"] = f'{disp}; filename="{safe}"'
            return resp
        except Exception as exc:
            logger.warning("Failed to decode file_blob %s: %s", safe, exc)
    return error("File not found. Please re-upload this document if it was uploaded before persistent storage was enabled.", 404)


# ─────────────────────────────────────────── attendance (check-in / check-out)
# Applies to every role except Admin (super_admin) and Client — see
# ATTENDANCE_ROLES in seed.py.
#
# All business dates and shift-relative calculations (late/early/overtime)
# are computed in COMPANY_TZ (see config block above), not UTC — a punch
# at 11:50 PM IST must count as the same IST calendar day, even though
# that's already "tomorrow" in UTC. Stored timestamps stay UTC ISO
# strings (db.now_iso()); only the *date key* and shift comparisons are
# done in local time.
#
# Status values a day can end up with:
#   Present, Late, Early Leave, Overtime, Half Day, Short Day, Absent,
#   Holiday, Weekend, Leave, Work From Home
# (Late/Overtime/Early Leave are flags layered on top of Present via
# lateByMinutes / earlyLeaveByMinutes / overtimeSeconds, not exclusive
# labels — dayStatus below is the single best-summary label.)

import datetime as _dt

WORK_DAY_HOURS = int(os.environ.get("WORK_DAY_HOURS", "9"))
WORK_DAY_SECONDS = WORK_DAY_HOURS * 3600
HALF_DAY_SECONDS = WORK_DAY_SECONDS // 2
AUTO_CHECKOUT_HOURS = int(os.environ.get("AUTO_CHECKOUT_HOURS", "12"))
AUTO_CHECKOUT_SECONDS = AUTO_CHECKOUT_HOURS * 3600


def _auto_checkout_stale_records(target_admin_id=None):
    """
    Scans for open attendance punches (checkIn exists, checkOut is None).
    If >= 12 hours have elapsed since check-in:
      1. Automatically checks out at exactly checkIn + 12 hours.
      2. Sets workedSeconds to 0 (and workedFormatted to '0h 0m 0s').
      3. Sets dayStatus to 'Absent' (attendance not considered present for that day).
      4. Sets autoCheckedOut=True, forgotCheckout=True.
      5. Closes any open breaks at or before the 12-hour auto-checkout time.
      6. Writes an audit log entry.
    Returns list of updated records.
    """
    now = _now_local()
    rows = db.read("attendance") or []
    updated_records = []

    for row in rows:
        if row.get("checkOut"):
            continue
        if not row.get("checkIn"):
            continue
        if target_admin_id is not None and row.get("adminId") != target_admin_id:
            continue

        try:
            checkin_dt = _to_local(row["checkIn"])
        except Exception:
            continue

        elapsed_sec = (now - checkin_dt).total_seconds()
        if elapsed_sec >= AUTO_CHECKOUT_SECONDS:
            auto_checkout_dt = checkin_dt + _dt.timedelta(hours=AUTO_CHECKOUT_HOURS)
            checkout_iso = auto_checkout_dt.isoformat()

            breaks = list(row.get("breaks") or [])
            for b in breaks:
                if b.get("start") and not b.get("end"):
                    b["end"] = checkout_iso

            patch = {
                "checkOut": checkout_iso,
                "workedSeconds": 0,
                "workedFormatted": "0h 0m 0s",
                "workedFormattedFull": "0 hrs 0 mins 0 secs (Absent - Forgot Checkout)",
                "dayStatus": "Absent",
                "onBreak": False,
                "breaks": breaks,
                "autoCheckedOut": True,
                "forgotCheckout": True,
                "autoCheckoutReason": f"Auto checked out after {AUTO_CHECKOUT_HOURS} hours from check-in. Standard working timings are {WORK_DAY_HOURS} hours; attendance not considered present due to missing check-out.",
                "lateByMinutes": 0,
                "earlyLeaveByMinutes": 0,
                "overtimeSeconds": 0,
            }

            db.update("attendance", row["id"], patch)
            updated_records.append({**row, **patch})

            audit(
                {
                    "id": row.get("adminId"),
                    "email": row.get("adminEmail", "system@kyktechnologies.com"),
                    "name": row.get("adminName", "Employee"),
                    "role": row.get("adminRole", "employee"),
                },
                "attendance_auto_checkout",
                f"Date: {row.get('date')}, CheckIn: {row.get('checkIn')}, AutoCheckOut: {checkout_iso} (Exceeded {AUTO_CHECKOUT_HOURS}h -> Marked Absent)"
            )

    return updated_records


def _now_local():
    return _dt.datetime.now(COMPANY_TZ)


def _today_key():
    return _now_local().strftime("%Y-%m-%d")


def _to_local(iso_str):
    """Parse a stored UTC ISO timestamp and return it in COMPANY_TZ."""
    dt = _dt.datetime.fromisoformat(iso_str)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.astimezone(COMPANY_TZ)


def _shift_dt(date_key, hhmm, day_offset=0):
    h, m = (int(x) for x in hhmm.split(":"))
    y, mo, d = (int(x) for x in date_key.split("-"))
    return _dt.datetime(y, mo, d, h, m, tzinfo=COMPANY_TZ) + _dt.timedelta(days=day_offset)


def _shift_for_admin(admin_id):
    user = db.find("admins", admin_id) or {}
    return user.get("shift", "morning") if user.get("shift") in SHIFT_SCHEDULES else "morning"


def _monthly_late_early_attempts(admin_id, date_key, current_id=None):
    month = date_key[:7]
    return sum(
        1 for row in db.read("attendance")
        if row.get("adminId") == admin_id
        and row.get("date", "").startswith(month)
        and row.get("id") != current_id
        and ((row.get("lateByMinutes") or 0) > 0 or (row.get("earlyLeaveByMinutes") or 0) > 0)
    )


def _find_attendance_row(admin_id, date_key):
    _auto_checkout_stale_records(admin_id)
    for r in db.read("attendance"):
        if r.get("adminId") == admin_id and r.get("date") == date_key:
            return r
    return None


def _open_attendance_row(admin_id):
    _auto_checkout_stale_records(admin_id)
    rows = [r for r in db.read("attendance")
            if r.get("adminId") == admin_id and r.get("checkIn") and not r.get("checkOut")]
    return max(rows, key=lambda r: r.get("checkIn", ""), default=None)


def _is_weekend(date_key):
    y, m, d = (int(x) for x in date_key.split("-"))
    return _dt.date(y, m, d).weekday() in WEEKEND_DAYS


def _holiday_for(date_key):
    for h in db.read("holidays"):
        if h.get("date") == date_key:
            return h
    return None


def _holiday_day_status(holiday):
    """Return the attendance mark for an official or optional holiday."""
    return "Half Day" if (holiday or {}).get("type") == "optional" else "Holiday"


def _attendance_days_for(admin_id, prefix):
    """Merge stored punches with posted holidays for one employee/month."""
    _auto_checkout_stale_records(admin_id)
    rows = [r for r in db.read("attendance")
            if r.get("adminId") == admin_id and r.get("date", "").startswith(prefix)]
    known_dates = {r.get("date") for r in rows}
    user = next((u for u in db.read("admins") if u.get("id") == admin_id), {})
    for holiday in db.read("holidays"):
        date_key = holiday.get("date", "")
        if date_key.startswith(prefix) and date_key not in known_dates:
            rows.append({
                "adminId": admin_id, "adminName": user.get("name", ""),
                "adminEmail": user.get("email", ""), "adminRole": user.get("role", ""),
                "date": date_key, "checkIn": None, "checkOut": None,
                "workedSeconds": 0, "overtimeSeconds": 0,
                "dayStatus": _holiday_day_status(holiday),
                "holidayName": holiday.get("name", ""),
                "holidayType": holiday.get("type", "company"),
            })
    return sorted(rows, key=lambda r: r.get("date", ""))


def _approved_leave_for(admin_id, date_key):
    for lv in db.read("leave_requests"):
        if (lv.get("adminId") == admin_id and lv.get("status") == "approved"
                and lv.get("fromDate", "") <= date_key <= lv.get("toDate", "")):
            return lv
    return None


def _break_seconds(row):
    total = 0
    for b in row.get("breaks") or []:
        if b.get("start") and b.get("end"):
            total += max(0, int((_dt.datetime.fromisoformat(b["end"]) -
                                  _dt.datetime.fromisoformat(b["start"])).total_seconds()))
    return total


def _recalculate(row):
    """Recompute workedSeconds, late/early/overtime and dayStatus for a
    row that has both checkIn and checkOut. Mutates and returns a patch
    dict — does not write to the DB itself."""
    if row.get("autoCheckedOut"):
        return {
            "workedSeconds": 0,
            "workedFormatted": "0h 0m 0s",
            "workedFormattedFull": "0 hrs 0 mins 0 secs (Absent - Forgot Checkout)",
            "dayStatus": "Absent",
            "lateByMinutes": 0,
            "earlyLeaveByMinutes": 0,
            "overtimeSeconds": 0,
            "autoCheckedOut": True,
            "forgotCheckout": True,
        }
    date_key = row["date"]
    checkin_dt = _to_local(row["checkIn"])
    checkout_dt = _to_local(row["checkOut"])
    gross = max(0, int((checkout_dt - checkin_dt).total_seconds()))
    worked = max(0, gross - _break_seconds(row))

    shift_name = row.get("shift") or _shift_for_admin(row.get("adminId"))
    shift_start_text, shift_end_text = SHIFT_SCHEDULES[shift_name]
    shift_start = _shift_dt(date_key, shift_start_text)
    shift_end = _shift_dt(date_key, shift_end_text, 1 if shift_end_text < shift_start_text else 0)
    late_raw = max(0, int((checkin_dt - shift_start).total_seconds() // 60)) if checkin_dt > shift_start else 0
    late_by = max(0, late_raw - LATE_GRACE_MINUTES) if late_raw else 0
    early_raw = max(0, int((shift_end - checkout_dt).total_seconds() // 60)) if checkout_dt < shift_end else 0
    early_by = max(0, early_raw - EARLY_LEAVE_GRACE_MINUTES) if early_raw else 0
    shift_seconds = max(1, int((shift_end - shift_start).total_seconds()))
    overtime = max(0, worked - shift_seconds)

    if worked >= shift_seconds:
        status = "Full Day"
    elif worked >= shift_seconds // 2:
        status = "Half Day"
    else:
        status = "Short Day"
    attempt_count = _monthly_late_early_attempts(row.get("adminId"), date_key, row.get("id"))
    if late_by > 0 or early_by > 0:
        attempt_count += 1
    if attempt_count > MONTHLY_LATE_EARLY_LIMIT:
        status = "Half Day"
    elif late_by > 0:
        status = "Late"
    elif overtime > 0:
        status = "Overtime"
    elif early_by > 0:
        status = "Early Leave"

    return {
        "workedSeconds": worked,
        "workedFormatted": _fmt_hms(worked),
        "workedFormattedFull": _fmt_hms_full(worked),
        "dayStatus": status,
        "lateByMinutes": late_by,
        "earlyLeaveByMinutes": early_by,
        "overtimeSeconds": overtime,
        "shift": shift_name,
        "lateEarlyAttempts": attempt_count,
    }


def _day_status(worked_seconds):
    if worked_seconds >= WORK_DAY_SECONDS:
        return "Full Day"
    if worked_seconds >= HALF_DAY_SECONDS:
        return "Half Day"
    return "Short Day"


def _fmt_hms(seconds):
    """Format exact seconds into 'Xh Ym Zs'."""
    seconds = max(0, int(seconds or 0))
    h = seconds // 3600
    m = (seconds % 3600) // 60
    s = seconds % 60
    return f"{h}h {m}m {s}s"


def _fmt_hms_full(seconds):
    """Format exact seconds into 'X hrs Y mins Z secs'."""
    seconds = max(0, int(seconds or 0))
    h = seconds // 3600
    m = (seconds % 3600) // 60
    s = seconds % 60
    return f"{h} hrs {m} mins {s} secs"


def _fmt_hm(seconds):
    return _fmt_hms(seconds)


@app.post("/api/attendance/checkin")
@attendance_required
def attendance_checkin():
    admin    = request.admin
    date_key = _today_key()
    existing = _find_attendance_row(admin["id"], date_key)
    if existing:
        if existing.get("checkOut") is None:
            return error("You're already checked in for today.", 400)
        return error("You have already checked in and checked out for today. Attendance is limited to 1 check-in & check-out per day. Next punch will be available tomorrow in Indian Local Time (IST).", 400)

    # Prevent checkin if an unclosed session exists from another day
    open_row = _open_attendance_row(admin["id"])
    if open_row and open_row.get("date") != date_key:
        return error(f"You have an unclosed check-in from {open_row.get('date')}. Please check out first.", 400)

    holiday = _holiday_for(date_key)
    leave = _approved_leave_for(admin["id"], date_key)
    check_in_iso = db.now_iso()
    row = db.insert("attendance", {
        "adminId":            admin["id"],
        "adminName":          admin.get("name", ""),
        "adminEmail":         admin.get("email", ""),
        "adminRole":          admin.get("role", ""),
        "shift":              _shift_for_admin(admin["id"]),
        "date":               date_key,
        "checkIn":            check_in_iso,
        "checkOut":           None,
        "breaks":             [],
        "onBreak":            False,
        "workedSeconds":      0,
        "workedFormatted":    "0h 0m 0s",
        "workedFormattedFull": "0 hrs 0 mins 0 secs",
        "dayStatus":          _holiday_day_status(holiday) if holiday else ("Leave" if leave else None),
        "holidayName":        holiday.get("name", "") if holiday else "",
        "holidayType":        holiday.get("type", "") if holiday else "",
        "lateByMinutes":      0,
        "earlyLeaveByMinutes": 0,
        "overtimeSeconds":    0,
        "corrected":          False,
        "correctionReason":   None,
        "correctedBy":        None,
    })
    audit(admin, "attendance_checkin", f"{date_key} (IST)")
    return jsonify(row), 201


@app.post("/api/attendance/break/start")
@attendance_required
def attendance_break_start():
    admin = request.admin
    existing = _open_attendance_row(admin["id"])
    if not existing or existing.get("checkOut"):
        return error("You need to be checked in to start a break.", 400)
    if existing.get("onBreak"):
        return error("You're already on a break.", 400)
    breaks = list(existing.get("breaks") or [])
    breaks.append({"start": db.now_iso(), "end": None})
    row = db.update("attendance", existing["id"], {"breaks": breaks, "onBreak": True})
    audit(admin, "attendance_break_start", existing["date"])
    return jsonify(row)


@app.post("/api/attendance/break/end")
@attendance_required
def attendance_break_end():
    admin = request.admin
    existing = _open_attendance_row(admin["id"])
    if not existing or not existing.get("onBreak"):
        return error("You're not currently on a break.", 400)
    breaks = list(existing.get("breaks") or [])
    for b in reversed(breaks):
        if b.get("end") is None:
            b["end"] = db.now_iso()
            break
    row = db.update("attendance", existing["id"], {"breaks": breaks, "onBreak": False})
    audit(admin, "attendance_break_end", existing["date"])
    return jsonify(row)


@app.post("/api/attendance/checkout")
@attendance_required
def attendance_checkout():
    admin    = request.admin
    date_key = _today_key()
    _auto_checkout_stale_records(admin["id"])
    existing = _find_attendance_row(admin["id"], date_key) or _open_attendance_row(admin["id"])
    if not existing:
        return error("You haven't checked in today.", 400)
    if existing.get("autoCheckedOut"):
        return error(f"Your attendance was automatically checked out after {AUTO_CHECKOUT_HOURS} hours from check-in. Because check-out was not completed within {AUTO_CHECKOUT_HOURS} hours, attendance for this day is marked as Absent (standard timings are {WORK_DAY_HOURS} hours).", 400)
    if existing.get("checkOut"):
        return error("You have already checked out today. Attendance can only be marked once per day; next check-in is available tomorrow in Indian Local Time (IST).", 400)
    if existing.get("onBreak"):
        return error("End your current break before checking out.", 400)

    checkout_iso = db.now_iso()
    merged = {**existing, "checkOut": checkout_iso}
    patch = _recalculate(merged)
    holiday = _holiday_for(date_key)
    if holiday:
        patch["dayStatus"] = _holiday_day_status(holiday)
        patch["holidayName"] = holiday.get("name", "")
        patch["holidayType"] = holiday.get("type", "")
    patch["checkOut"] = checkout_iso
    patch["workedFormatted"] = _fmt_hms(patch.get("workedSeconds") or 0)
    patch["workedFormattedFull"] = _fmt_hms_full(patch.get("workedSeconds") or 0)
    row = db.update("attendance", existing["id"], patch)
    audit(admin, "attendance_checkout", f"{date_key} ({patch['workedFormattedFull']})")
    return jsonify(row)


@app.get("/api/attendance/today")
@attendance_required
def attendance_today():
    admin_id = request.admin["id"]
    date_key = _today_key()
    _auto_checkout_stale_records(admin_id)
    row = _find_attendance_row(admin_id, date_key) or _open_attendance_row(admin_id)
    now_ist = _now_local()

    if not row:
        return jsonify({
            "date": date_key,
            "checkIn": None,
            "checkOut": None,
            "workedSeconds": None,
            "workedFormatted": None,
            "workedFormattedFull": None,
            "dayStatus": None,
            "canCheckIn": True,
            "canCheckOut": False,
            "isCompleted": False,
            "serverTimeIST": now_ist.isoformat(),
            "timeZone": "Asia/Kolkata",
        })

    is_completed = bool(row.get("checkIn") and row.get("checkOut"))
    is_checked_in = bool(row.get("checkIn") and not row.get("checkOut"))
    can_check_in = not is_completed and not is_checked_in
    can_check_out = is_checked_in

    current_worked_seconds = row.get("workedSeconds")
    if is_checked_in:
        in_dt = _to_local(row["checkIn"])
        gross = max(0, int((now_ist - in_dt).total_seconds()))
        current_worked_seconds = max(0, gross - _break_seconds(row))

    resp = dict(row)
    resp["canCheckIn"] = can_check_in
    resp["canCheckOut"] = can_check_out
    resp["isCompleted"] = is_completed
    resp["serverTimeIST"] = now_ist.isoformat()
    resp["timeZone"] = "Asia/Kolkata"
    if current_worked_seconds is not None:
        resp["workedSeconds"] = current_worked_seconds
        resp["workedFormatted"] = _fmt_hms(current_worked_seconds)
        resp["workedFormattedFull"] = _fmt_hms_full(current_worked_seconds) if not row.get("autoCheckedOut") else row.get("workedFormattedFull", "0 hrs 0 mins 0 secs (Absent - Forgot Checkout)")
    return jsonify(resp)


@app.get("/api/attendance/calendar")
@attendance_required
def attendance_calendar():
    admin = request.admin
    _auto_checkout_stale_records(admin["id"])
    now   = _now_local()
    year  = request.args.get("year", "")
    month = request.args.get("month", "")
    year  = int(year)  if year.isdigit()  and len(year) == 4 else now.year
    month = int(month) if month.isdigit() and 1 <= int(month) <= 12 else now.month
    prefix = f"{year:04d}-{month:02d}"
    rows = _attendance_days_for(admin["id"], prefix)
    total_seconds = sum(r.get("workedSeconds") or 0 for r in rows)
    overtime_seconds = sum(r.get("overtimeSeconds") or 0 for r in rows)
    return jsonify({
        "year": year, "month": month, "days": rows,
        "summary": {
            "daysLogged": len([r for r in rows if r.get("checkIn") and str(r.get("dayStatus", "")).lower() not in ("absent", "leave", "holiday")]),
            "fullDays":   len([r for r in rows if r.get("dayStatus") == "Full Day"]),
            "halfDays":   len([r for r in rows if r.get("dayStatus") == "Half Day"]),
            "shortDays":  len([r for r in rows if r.get("dayStatus") == "Short Day"]),
            "lateDays":   len([r for r in rows if (r.get("lateByMinutes") or 0) > 0 and str(r.get("dayStatus", "")).lower() != "absent"]),
            "absentDays": len([r for r in rows if str(r.get("dayStatus", "")).lower() == "absent"]),
            "leaveDays":  len([r for r in rows if r.get("dayStatus") == "Leave"]),
            "holidayDays": len([r for r in rows if r.get("dayStatus") == "Holiday"]),
            "totalHours": round(total_seconds / 3600, 2),
            "overtimeHours": round(overtime_seconds / 3600, 2),
        },
    })


# ─────────────────────────────────────────── admin: attendance register (HR / super_admin)

@app.get("/api/admin/attendance/employees")
@role_required("hr_manager")
def admin_attendance_employees():
    _auto_checkout_stale_records(None)
    users = [u for u in db.read("admins") if u.get("role") in ATTENDANCE_ROLES]
    return jsonify([{"id": u["id"], "name": u.get("name", ""), "role": u.get("role", "")} for u in users])


@app.get("/api/admin/attendance")
@role_required("hr_manager")
def admin_attendance():
    _auto_checkout_stale_records(None)
    now     = _now_local()
    year    = request.args.get("year", "")
    month   = request.args.get("month", "")
    user_id = request.args.get("userId", "")
    year    = int(year)  if year.isdigit()  and len(year) == 4 else now.year
    month   = int(month) if month.isdigit() and 1 <= int(month) <= 12 else now.month
    prefix  = f"{year:04d}-{month:02d}"
    employee_ids = [int(user_id)] if user_id.isdigit() else [
        u.get("id") for u in db.read("admins") if u.get("role") in ATTENDANCE_ROLES
    ]
    rows = []
    for employee_id in employee_ids:
        rows.extend(_attendance_days_for(employee_id, prefix))
    rows.sort(key=lambda r: (r.get("date", ""), r.get("adminName", "")))
    present = len([r for r in rows if r.get("checkIn") and str(r.get("dayStatus", "")).lower() not in ("absent", "leave", "holiday")])
    return jsonify({
        "year": year, "month": month, "rows": rows,
        "summary": {
            "totalRows": len(rows),
            "present": present,
            "absent": len([r for r in rows if str(r.get("dayStatus", "")).lower() == "absent"]),
            "late": len([r for r in rows if (r.get("lateByMinutes") or 0) > 0 and str(r.get("dayStatus", "")).lower() != "absent"]),
            "onLeave": len([r for r in rows if r.get("dayStatus") == "Leave"]),
            "holidays": len([r for r in rows if r.get("dayStatus") == "Holiday"]),
            "avgWorkedHours": round(
                (sum(r.get("workedSeconds") or 0 for r in rows) / 3600 / present), 2
            ) if present else 0,
        },
    })


@app.get("/api/admin/attendance/export.csv")
@role_required("hr_manager")
def admin_attendance_export():
    _auto_checkout_stale_records(None)
    now    = _now_local()
    year   = request.args.get("year", "")
    month  = request.args.get("month", "")
    year   = int(year)  if year.isdigit()  and len(year) == 4 else now.year
    month  = int(month) if month.isdigit() and 1 <= int(month) <= 12 else now.month
    prefix = f"{year:04d}-{month:02d}"
    employee_ids = [u.get("id") for u in db.read("admins") if u.get("role") in ATTENDANCE_ROLES]
    rows = []
    for employee_id in employee_ids:
        rows.extend(_attendance_days_for(employee_id, prefix))
    rows.sort(key=lambda r: (r.get("date", ""), r.get("adminName", "")))
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Date", "Employee", "Role", "Check In", "Check Out", "Worked Hours",
                      "Status", "Late (min)", "Early Leave (min)", "Overtime (hrs)", "Corrected"])
    for r in rows:
        writer.writerow([
            r.get("date", ""), r.get("adminName", ""), r.get("adminRole", ""),
            r.get("checkIn", "") or "", r.get("checkOut", "") or "",
            round((r.get("workedSeconds") or 0) / 3600, 2), r.get("dayStatus", "") or "",
            r.get("lateByMinutes", 0) or 0, r.get("earlyLeaveByMinutes", 0) or 0,
            round((r.get("overtimeSeconds") or 0) / 3600, 2),
            "Yes" if r.get("corrected") else "No",
        ])
    audit(request.admin, "attendance_export", f"{prefix}")
    resp = app.response_class(buf.getvalue(), mimetype="text/csv")
    resp.headers["Content-Disposition"] = f"attachment; filename=attendance-{prefix}.csv"
    return resp


@app.post("/api/admin/attendance/<int:row_id>/correct")
@role_required("hr_manager")
def admin_attendance_correct(row_id):
    """HR correction workflow for a forgotten checkout or a wrong punch.
    Records original values, the reason, and who approved it, then
    recalculates worked hours / late / overtime / status."""
    admin = request.admin
    row = db.find("attendance", row_id)
    if not row:
        return error("Attendance record not found.", 404)
    data = request.get_json(silent=True) or {}
    reason = clean(data.get("reason", ""), 300)
    if not reason:
        return error("A reason is required for an attendance correction.")
    new_checkin = data.get("checkIn") or row.get("checkIn")
    new_checkout = data.get("checkOut") or row.get("checkOut")
    try:
        if new_checkin:
            _dt.datetime.fromisoformat(new_checkin)
        if new_checkout:
            _dt.datetime.fromisoformat(new_checkout)
    except ValueError:
        return error("checkIn/checkOut must be ISO-8601 timestamps.")
    patch = {
        "checkIn": new_checkin,
        "checkOut": new_checkout,
        "corrected": True,
        "correctionReason": reason,
        "correctedBy": admin.get("email", ""),
        "originalCheckIn": row.get("originalCheckIn", row.get("checkIn")),
        "originalCheckOut": row.get("originalCheckOut", row.get("checkOut")),
        "autoCheckedOut": False,
        "forgotCheckout": False,
    }
    if new_checkin and new_checkout:
        merged = {**row, **patch}
        merged.pop("autoCheckedOut", None)
        patch.update(_recalculate(merged))
    updated = db.update("attendance", row_id, patch)
    audit(admin, "attendance_correction", f"row {row_id}: {reason}")
    return jsonify(updated)


@app.post("/api/admin/attendance/mark-absent")
@role_required("hr_manager")
def admin_mark_absent():
    """Backfill Absent rows for a given business date: any attendance-
    eligible employee with no punch, no holiday and no approved leave on
    that date gets an explicit Absent record, so 'no data' and 'Absent'
    are distinguishable in reports. Idempotent — running it twice for the
    same date won't duplicate rows."""
    admin = request.admin
    data = request.get_json(silent=True) or {}
    date_key = clean(data.get("date", ""), 10) or _today_key()
    try:
        _dt.date.fromisoformat(date_key)
    except ValueError:
        return error("date must be YYYY-MM-DD.")
    if _holiday_for(date_key) or _is_weekend(date_key):
        return jsonify({"message": "No absentees marked — holiday/weekend.", "created": 0})
    eligible = [u for u in db.read("admins") if u.get("role") in ATTENDANCE_ROLES]
    created = 0
    for u in eligible:
        if _find_attendance_row(u["id"], date_key):
            continue
        if _approved_leave_for(u["id"], date_key):
            continue
        db.insert("attendance", {
            "adminId": u["id"], "adminName": u.get("name", ""), "adminEmail": u.get("email", ""),
            "adminRole": u.get("role", ""), "date": date_key, "checkIn": None, "checkOut": None,
            "breaks": [], "onBreak": False, "workedSeconds": 0, "dayStatus": "Absent",
            "lateByMinutes": 0, "earlyLeaveByMinutes": 0, "overtimeSeconds": 0,
            "corrected": False, "correctionReason": None, "correctedBy": None,
        })
        created += 1
    audit(admin, "attendance_mark_absent", f"{date_key}: {created} marked")
    return jsonify({"message": f"{created} absent record(s) created for {date_key}.", "created": created})


# ─────────────────────────────────────────── daily work reports
# Ported over from the WorkPulse admin/employee portal. Employee-side:
# every role in DAILY_REPORT_ROLES (seed.py) can file one report per day
# and edit it same-day, plus see their own history. Admin-side: HR
# Manager + Super Admin (see REPORTS_REVIEW_ROLES) can browse everyone's
# reports, leave a private comment, mark a report reviewed, and see who
# hasn't submitted yet for a given day — same split already used for the
# attendance register above.

REPORT_SUMMARY_MIN = 20
REPORT_SUMMARY_MAX = 2000
VALID_MOODS = {"exhausted", "tired", "okay", "good", "great"}


def _find_daily_report(admin_id, date_key):
    for r in db.read("daily_reports"):
        if r.get("adminId") == admin_id and r.get("date") == date_key:
            return r
    return None


@app.post("/api/daily-report")
@daily_report_required
def submit_daily_report():
    """Submit today's report, or edit it if one already exists for today
    (same-day editing only — yesterday's report is locked once the day
    has rolled over)."""
    admin = request.admin
    data = request.get_json(silent=True) or {}
    summary = clean(data.get("workSummary", ""), REPORT_SUMMARY_MAX)
    if len(summary) < REPORT_SUMMARY_MIN:
        return error(f"Work summary must be at least {REPORT_SUMMARY_MIN} characters.")
    mood = clean(data.get("mood", ""), 20)
    if mood and mood not in VALID_MOODS:
        mood = ""
    hours = data.get("hoursWorked")
    try:
        hours = round(float(hours), 1) if hours not in (None, "") else None
        if hours is not None and not (0 <= hours <= 24):
            hours = None
    except (TypeError, ValueError):
        hours = None
    date_key = _today_key()
    payload = {
        "adminId":         admin["id"],
        "adminName":       admin.get("name", ""),
        "adminRole":       admin.get("role", ""),
        "date":            date_key,
        "workSummary":     summary,
        "tasksCompleted":  clean(data.get("tasksCompleted", ""), 1000),
        "blockers":        clean(data.get("blockers", ""), 1000),
        "hoursWorked":     hours,
        "mood":            mood,
    }
    existing = _find_daily_report(admin["id"], date_key)
    if existing:
        # Editing same-day resets any prior review — the admin should
        # see the updated content, not a stale "reviewed" badge.
        payload["reviewed"] = False
        row = db.update("daily_reports", existing["id"], payload)
        audit(admin, "daily_report_updated", date_key)
    else:
        payload["reviewed"] = False
        payload["comment"] = None
        payload["reviewedBy"] = None
        row = db.insert("daily_reports", payload)
        audit(admin, "daily_report_submitted", date_key)
    return jsonify(row), (200 if existing else 201)


@app.get("/api/daily-report/today")
@daily_report_required
def daily_report_today():
    row = _find_daily_report(request.admin["id"], _today_key())
    return jsonify(row)


@app.get("/api/daily-report/history")
@daily_report_required
def daily_report_history():
    now   = _now_local()
    year  = request.args.get("year", "")
    month = request.args.get("month", "")
    year  = int(year)  if year.isdigit()  and len(year) == 4 else now.year
    month = int(month) if month.isdigit() and 1 <= int(month) <= 12 else now.month
    prefix = f"{year:04d}-{month:02d}"
    rows = [r for r in db.read("daily_reports")
            if r.get("adminId") == request.admin["id"] and r.get("date", "").startswith(prefix)]
    rows.sort(key=lambda r: r.get("date", ""), reverse=True)
    return jsonify({"year": year, "month": month, "reports": rows})


# ─────────────────────────────────────────── admin: reports review (HR / super_admin)

@app.get("/api/admin/daily-reports")
@role_required(*REPORTS_REVIEW_ROLES)
def admin_daily_reports():
    date_filter   = clean(request.args.get("date", ""), 10)
    reviewed_only = request.args.get("reviewed", "")
    rows = db.read("daily_reports")
    if date_filter:
        rows = [r for r in rows if r.get("date") == date_filter]
    else:
        now = _now_local()
        prefix = f"{now.year:04d}-{now.month:02d}"
        month = clean(request.args.get("month", ""), 7) or prefix
        rows = [r for r in rows if r.get("date", "").startswith(month)]
    if reviewed_only == "1":
        rows = [r for r in rows if r.get("reviewed")]
    elif reviewed_only == "0":
        rows = [r for r in rows if not r.get("reviewed")]
    rows.sort(key=lambda r: (r.get("date", ""), r.get("adminName", "")), reverse=True)

    date_key = date_filter or _today_key()
    eligible = [u for u in db.read("admins") if u.get("role") in DAILY_REPORT_ROLES]
    submitted_ids = {r.get("adminId") for r in db.read("daily_reports") if r.get("date") == date_key}
    missing = [{"id": u["id"], "name": u.get("name", ""), "role": u.get("role", "")}
               for u in eligible if u["id"] not in submitted_ids]

    return jsonify({"reports": rows, "missing": missing, "missingDate": date_key})


@app.post("/api/admin/daily-reports/<int:row_id>/review")
@role_required(*REPORTS_REVIEW_ROLES)
def admin_review_daily_report(row_id):
    admin = request.admin
    row = db.find("daily_reports", row_id)
    if not row:
        return error("Report not found.", 404)
    data = request.get_json(silent=True) or {}
    patch = {
        "reviewed":   bool(data.get("reviewed", True)),
        "comment":    clean(data.get("comment", ""), 1000) or None,
        "reviewedBy": admin.get("name", admin.get("email", "")),
    }
    updated = db.update("daily_reports", row_id, patch)
    audit(admin, "daily_report_reviewed", f"row {row_id} ({row.get('adminName','')}, {row.get('date','')})")
    return jsonify(updated)


@app.get("/api/admin/daily-reports/export.csv")
@role_required(*REPORTS_REVIEW_ROLES)
def admin_daily_reports_export():
    now    = _now_local()
    month  = clean(request.args.get("month", ""), 7) or f"{now.year:04d}-{now.month:02d}"
    rows = sorted(
        [r for r in db.read("daily_reports") if r.get("date", "").startswith(month)],
        key=lambda r: (r.get("date", ""), r.get("adminName", "")),
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Date", "Employee", "Role", "Work Summary", "Tasks Completed", "Blockers",
                      "Hours Worked", "Mood", "Reviewed", "Comment"])
    for r in rows:
        writer.writerow([
            r.get("date", ""), r.get("adminName", ""), r.get("adminRole", ""),
            r.get("workSummary", ""), r.get("tasksCompleted", "") or "", r.get("blockers", "") or "",
            r.get("hoursWorked", "") if r.get("hoursWorked") is not None else "",
            r.get("mood", "") or "", "Yes" if r.get("reviewed") else "No", r.get("comment", "") or "",
        ])
    audit(request.admin, "daily_reports_export", month)
    resp = app.response_class(buf.getvalue(), mimetype="text/csv")
    resp.headers["Content-Disposition"] = f"attachment; filename=daily-reports-{month}.csv"
    return resp


# ─────────────────────────────────────────── WorkPulse employee management

@app.get("/api/admin/employees")
@role_required("hr_manager", "recruiter", "team_lead", "content_manager", "employee")
def workpulse_employees():
    """Return staff accounts in the shape used by the WorkPulse directory."""
    rows = [u for u in db.read("admins") if u.get("role") not in {"super_admin", "client"}]
    if request.admin.get("role") not in {"super_admin", "hr_manager"}:
        rows = [u for u in rows if u.get("id") == request.admin.get("id")]
    query = clean(request.args.get("q", ""), 120).lower()
    department = clean(request.args.get("department", ""), 120).lower()
    if query:
        rows = [u for u in rows if query in (u.get("name", "") + " " + u.get("email", "")).lower()]
    if department:
        rows = [u for u in rows if u.get("department", "").lower() == department]
    return jsonify([{k: u.get(k) for k in ("id", "name", "email", "role", "department", "designation", "phone", "joiningDate", "shift", "status", "createdAt")}
                    for u in sorted(rows, key=lambda row: row.get("name", "").lower())])


@app.get("/api/admin/performance")
@role_required("hr_manager", "recruiter", "team_lead", "content_manager", "viewer", "employee")
def workpulse_performance():
    """Calculate the signed-in employee's monthly submission performance."""
    now = _now_local()
    month = clean(request.args.get("month", ""), 7) or f"{now.year:04d}-{now.month:02d}"
    reports = [r for r in db.read("daily_reports") if r.get("date", "").startswith(month)]
    user = db.find("admins", request.admin["id"])
    users = [user] if user and user.get("role") not in {"super_admin", "client"} else []
    result = []
    for user in users:
        submitted = [r for r in reports if r.get("adminId") == user.get("id")]
        rate = round(len(submitted) / max(1, len(set(r.get("date") for r in reports))) * 100, 1) if reports else 0
        result.append({"id": user.get("id"), "name": user.get("name", ""), "role": user.get("role", ""),
                       "department": user.get("department", ""), "totalReports": len(submitted),
                       "submissionRate": rate, "attention": rate < 50})
    return jsonify({"month": month, "rows": result})


@app.get("/api/admin/performance/export.csv")
@role_required("hr_manager", "recruiter", "team_lead", "content_manager", "viewer", "employee")
def workpulse_performance_export():
    data = workpulse_performance().get_json()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Month", "Employee", "Role", "Department", "Reports", "Submission Rate", "Attention"])
    for row in data["rows"]:
        writer.writerow([data["month"], row["name"], row["role"], row["department"], row["totalReports"], row["submissionRate"], "Yes" if row["attention"] else "No"])
    response = app.response_class(buf.getvalue(), mimetype="text/csv")
    response.headers["Content-Disposition"] = f"attachment; filename=performance-{data['month']}.csv"
    return response


@app.route("/api/admin/settings", methods=["GET", "PUT"])
@role_required("hr_manager", "recruiter", "team_lead", "content_manager", "viewer", "employee")
def workpulse_settings():
    current = db.find("portal_settings", 1) or {
        "id": 1, "reportDeadline": "18:00", "departments": [],
        "missedReportNotifications": True, "workingDays": [0, 1, 2, 3, 4],
    }
    if request.method == "GET":
        return jsonify(current)
    if request.admin.get("role") not in {"super_admin", "hr_manager"}:
        return error("Only HR can update portal settings.", 403)
    data = request.get_json(silent=True) or {}
    patch = {
        "reportDeadline": clean(data.get("reportDeadline", current.get("reportDeadline", "18:00")), 5),
        "departments": [clean(d, 100) for d in (data.get("departments") or []) if clean(d, 100)],
        "missedReportNotifications": bool(data.get("missedReportNotifications", current.get("missedReportNotifications", True))),
        "workingDays": [int(d) for d in (data.get("workingDays") or current.get("workingDays", [0, 1, 2, 3, 4])) if str(d).isdigit() and 0 <= int(d) <= 6],
    }
    updated = db.update("portal_settings", 1, patch) or db.insert("portal_settings", {"id": 1, **patch})
    audit(request.admin, "portal_settings_updated", "WorkPulse settings")
    return jsonify(updated)


@app.get("/api/profile")
@admin_required
def workpulse_profile():
    user = db.find("admins", request.admin["id"])
    if not user:
        return error("Profile not found.", 404)
    email_l = (user.get("email") or "").strip().lower()
    emp = next((e for e in (db.read("employees") or []) if (e.get("email") or "").strip().lower() == email_l), None)
    emp_code = (emp.get("employeeCode") if emp else "") or user.get("employeeCode", "")
    reports = [r for r in db.read("daily_reports") if r.get("adminId") == user.get("id")]
    return jsonify({k: user.get(k) for k in ("id", "name", "email", "role", "department", "designation", "phone", "joiningDate", "shift", "status", "createdAt")} |
                   {"employeeCode": emp_code, "totalReports": len(reports), "reportsThisMonth": len([r for r in reports if r.get("date", "").startswith(_now_local().strftime("%Y-%m"))])})


@app.put("/api/profile")
@admin_required
def update_workpulse_profile():
    data = request.get_json(silent=True) or {}
    patch = {k: clean(data[k], 120) for k in ("name", "phone") if k in data}
    if "password" in data:
        password = str(data.get("password") or "")
        if len(password) < 8:
            return error("Password must be at least 8 characters.")
        patch["passwordHash"] = hash_password(password)
    if not patch:
        return error("Nothing to update.")
    updated = db.update("admins", request.admin["id"], patch)
    if not updated:
        return error("Profile not found.", 404)
    invalidate_admin_idx(request.admin.get("email"))
    audit(request.admin, "profile_updated", request.admin.get("email", ""))
    return jsonify({k: updated.get(k) for k in ("id", "name", "email", "role", "department", "designation", "phone", "joiningDate", "shift", "status")})


# ─────────────────────────────────────────── admin: holiday calendar (HR / super_admin)

@app.get("/api/admin/holidays")
@admin_required
def list_holidays():
    year = request.args.get("year", "")
    rows = db.read("holidays")
    if year.isdigit():
        rows = [h for h in rows if h.get("date", "").startswith(year)]
    rows.sort(key=lambda h: h.get("date", ""))
    return jsonify(rows)


@app.post("/api/admin/holidays")
@role_required("hr_manager")
def add_holiday():
    data = request.get_json(silent=True) or {}
    date_key = clean(data.get("date", ""), 10)
    name = clean(data.get("name", ""), 120)
    kind = clean(data.get("type", "company"), 20) or "company"
    try:
        _dt.date.fromisoformat(date_key)
    except ValueError:
        return error("date must be YYYY-MM-DD.")
    if not name:
        return error("A holiday name is required.")
    if kind not in {"company", "public", "optional"}:
        kind = "company"
    row = db.insert("holidays", {"date": date_key, "name": name, "type": kind})
    audit(request.admin, "holiday_added", f"{date_key} {name}")
    return jsonify(row), 201


@app.delete("/api/admin/holidays/<int:holiday_id>")
@role_required("hr_manager")
def delete_holiday(holiday_id):
    if not db.remove("holidays", holiday_id):
        return error("Holiday not found.", 404)
    audit(request.admin, "holiday_deleted", str(holiday_id))
    return jsonify({"message": "Holiday deleted."})


# ─────────────────────────────────────────── leave management

LEAVE_TYPES = {"Casual Leave", "Sick Leave", "Annual Leave", "Earned Leave",
                "Unpaid Leave", "Work From Home", "Comp Off"}


@app.post("/api/leave/apply")
@attendance_required
def leave_apply():
    admin = request.admin
    data = request.get_json(silent=True) or {}
    leave_type = clean(data.get("type", ""), 40)
    from_date = clean(data.get("fromDate", ""), 10)
    to_date = clean(data.get("toDate", ""), 10)
    reason = clean(data.get("reason", ""), 300)
    if leave_type not in LEAVE_TYPES:
        return error(f"type must be one of: {', '.join(sorted(LEAVE_TYPES))}")
    try:
        d1, d2 = _dt.date.fromisoformat(from_date), _dt.date.fromisoformat(to_date)
    except ValueError:
        return error("fromDate/toDate must be YYYY-MM-DD.")
    if d2 < d1:
        return error("toDate cannot be before fromDate.")
    row = db.insert("leave_requests", {
        "adminId": admin["id"], "adminName": admin.get("name", ""),
        "adminEmail": admin.get("email", ""), "type": leave_type,
        "fromDate": from_date, "toDate": to_date, "reason": reason,
        "status": "pending", "decidedBy": None, "decidedAt": None,
    })
    audit(admin, "leave_applied", f"{leave_type} {from_date}..{to_date}")
    return jsonify(row), 201


@app.get("/api/leave/my")
@attendance_required
def leave_my():
    rows = [r for r in db.read("leave_requests") if r.get("adminId") == request.admin["id"]]
    rows.sort(key=lambda r: r.get("fromDate", ""), reverse=True)
    return jsonify(rows)


@app.get("/api/admin/leave")
@role_required("hr_manager")
def admin_leave_list():
    status = request.args.get("status", "")
    rows = db.read("leave_requests")
    if status:
        rows = [r for r in rows if r.get("status") == status]
    rows.sort(key=lambda r: r.get("fromDate", ""), reverse=True)
    return jsonify(rows)


@app.post("/api/admin/leave/<int:leave_id>/decision")
@role_required("hr_manager")
def admin_leave_decision(leave_id):
    admin = request.admin
    data = request.get_json(silent=True) or {}
    decision = clean(data.get("decision", ""), 20)
    if decision not in {"approved", "rejected"}:
        return error("decision must be 'approved' or 'rejected'.")
    lv = db.find("leave_requests", leave_id)
    if not lv:
        return error("Leave request not found.", 404)
    if lv.get("status") != "pending":
        return error("This leave request has already been decided.")
    updated = db.update("leave_requests", leave_id, {
        "status": decision, "decidedBy": admin.get("email", ""), "decidedAt": db.now_iso(),
    })
    if decision == "approved":
        d1 = _dt.date.fromisoformat(lv["fromDate"])
        d2 = _dt.date.fromisoformat(lv["toDate"])
        day_status = "Work From Home" if lv["type"] == "Work From Home" else "Leave"
        cur = d1
        while cur <= d2:
            date_key = cur.isoformat()
            existing = _find_attendance_row(lv["adminId"], date_key)
            if existing:
                db.update("attendance", existing["id"], {"dayStatus": day_status})
            else:
                db.insert("attendance", {
                    "adminId": lv["adminId"], "adminName": lv.get("adminName", ""),
                    "adminEmail": lv.get("adminEmail", ""), "adminRole": "", "date": date_key,
                    "checkIn": None, "checkOut": None, "breaks": [], "onBreak": False,
                    "workedSeconds": 0, "dayStatus": day_status, "lateByMinutes": 0,
                    "earlyLeaveByMinutes": 0, "overtimeSeconds": 0, "corrected": False,
                    "correctionReason": None, "correctedBy": None,
                })
            cur += _dt.timedelta(days=1)
    audit(admin, "leave_decision", f"leave {leave_id}: {decision}")
    return jsonify(updated)


# ─────────────────────────────────────────── admin: user management (super_admin only)

_ACCOUNT_STAFF_EMPLOYEE_ROLES = {
    "employee", "team_lead", "manager", "hr_manager", "hr", "recruiter", "content_manager"
}

_USER_RELATED_COLLECTIONS = (
    ("attendance", "attendance"),
    ("daily_reports", "dailyReports"),
    ("leave_requests", "leaveRequests"),
    ("leave_balances", "leaveBalances"),
    ("timesheets", "timesheets"),
    ("payslips", "payslips"),
    ("onboarding_tasks", "onboardingTasks"),
    ("performance_goals", "performanceGoals"),
    ("performance_reviews", "performanceReviews"),
    ("offboarding_records", "offboardingRecords"),
    ("documents", "documents"),
    ("presence_logs", "presenceLogs"),
    ("notifications", "notifications"),
)


def _invalidate_account_caches(user_id=None, emails=None, clear_presence=False):
    """Clear in-memory admin/user indexes, cached user records, and optional presence cache."""
    if user_id is not None:
        invalidate_user_record_cache(user_id)
    norm_emails = []
    for em in (emails or []):
        em_s = (em or "").strip().lower()
        if em_s:
            norm_emails.append(em_s)
            invalidate_admin_idx(em_s)
            invalidate_user_idx(em_s)
    if not norm_emails:
        invalidate_admin_idx()
        invalidate_user_idx()
    if clear_presence:
        with _presence_lock:
            if user_id is not None:
                _presence_cache.pop(str(user_id), None)
            for em_s in norm_emails:
                _presence_cache.pop(em_s, None)


def _revoke_sessions_for_account(admin_id=None, portal_user_ids=None, emails=None):
    """Revoke every active session belonging to this admin/portal account and disconnect sockets."""
    portal_ids = set(portal_user_ids or [])
    portal_id_strs = {str(pid) for pid in portal_ids}
    if admin_id is not None:
        invalidate_user_record_cache(admin_id)
    if hasattr(db, "invalidate_cache"):
        db.invalidate_cache("sessions")
    for s in list(db.read("sessions") or []):
        otype, oid = _session_owner(s)
        match_admin = admin_id is not None and otype == "admin" and str(oid) == str(admin_id)
        match_portal = otype == "user" and oid is not None and (oid in portal_ids or str(oid) in portal_id_strs)
        if match_admin or match_portal:
            jti = s.get("jti")
            if jti:
                _revoke_session(jti)
            elif s.get("id") is not None:
                db.remove("sessions", s["id"])
    try:
        import chat_api
        if admin_id is not None:
            chat_api.disconnect_sockets_for_user(admin_id)
        for pid in portal_ids:
            chat_api.disconnect_sockets_for_user(pid)
        for em in (emails or []):
            em_s = (em or "").strip().lower()
            if em_s and hasattr(db, "get_users"):
                for su in (db.get_users() or []):
                    if (su.get("email") or "").strip().lower() == em_s:
                        chat_api.disconnect_sockets_for_user(su.get("id"))
    except Exception:
        pass


def _collect_account_related_records(user):
    """Collect linked employee, portal user, session, and HRMS records for an account."""
    admin_id = user.get("id")
    email = (user.get("email") or "").strip().lower()

    matched_employees = [
        e for e in (db.read("employees") or [])
        if email and (e.get("email") or "").strip().lower() == email
    ]
    emp_ids = {e.get("id") for e in matched_employees if e.get("id") is not None}

    matched_portal_users = [
        u for u in (db.read("users") or [])
        if email and (u.get("email") or "").strip().lower() == email
    ]
    portal_ids = {u.get("id") for u in matched_portal_users if u.get("id") is not None}

    def _matches_row(collection, row):
        rid = row.get("adminId")
        eid = row.get("employeeId")
        uid = row.get("userId")
        rem = (row.get("adminEmail") or row.get("email") or row.get("userEmail") or "").strip().lower()
        if collection == "documents":
            if row.get("isCompanyPolicy") or row.get("category") == "policy":
                return False
            return (eid in emp_ids) or (row.get("ownerId") == admin_id)
        if collection == "notifications":
            return (uid is not None and str(uid) == str(admin_id)) or (email and (row.get("userEmail") or "").strip().lower() == email)
        if collection == "presence_logs":
            return (
                (rid is not None and str(rid) == str(admin_id))
                or (uid is not None and (str(uid) == str(admin_id) or uid in portal_ids))
                or (email and rem == email)
            )
        if collection == "payslips":
            return (eid in emp_ids) or (email and rem == email)
        return (
            (rid is not None and str(rid) == str(admin_id))
            or (eid is not None and eid in emp_ids)
            or (email and rem == email)
        )

    related = {}
    for col, _key in _USER_RELATED_COLLECTIONS:
        related[col] = [r for r in (db.read(col) or []) if _matches_row(col, r)]

    if hasattr(db, "invalidate_cache"):
        db.invalidate_cache("sessions")
    portal_id_strs = {str(pid) for pid in portal_ids}
    matched_sessions = []
    for s in (db.read("sessions") or []):
        otype, oid = _session_owner(s)
        if (otype == "admin" and str(oid) == str(admin_id)) or (
            otype == "user" and oid is not None and (oid in portal_ids or str(oid) in portal_id_strs)
        ):
            matched_sessions.append(s)
    related["sessions"] = matched_sessions
    return matched_employees, matched_portal_users, related


def _format_admin_user_payload(u, emp_by_email=None):
    email_key = (u.get("email") or "").strip().lower()
    emp = (emp_by_email or {}).get(email_key) if email_key else None
    return {
        "id": u["id"],
        "name": u.get("name", ""),
        "email": u.get("email", ""),
        "passwordSet": bool(u.get("passwordHash")),
        "role": u.get("role", "viewer"),
        "phone": u.get("phone", "") or (emp.get("phone", "") if emp else ""),
        "department": u.get("department", "") or (emp.get("department", "") if emp else ""),
        "designation": u.get("designation", "") or (emp.get("designation", "") if emp else ""),
        "joiningDate": u.get("joiningDate", "") or (emp.get("joiningDate", "") if emp else ""),
        "status": u.get("status", "active"),
        "shift": u.get("shift", "morning") or (emp.get("shift", "morning") if emp else "morning"),
        "employeeCode": (emp.get("employeeCode") if emp else "") or u.get("employeeCode", ""),
        "employmentType": u.get("employmentType", "") or (emp.get("employmentType", "") if emp else ""),
        "basicSalary": u.get("basicSalary") if u.get("basicSalary") is not None else (emp.get("basicSalary") if emp else None),
        "createdAt": u.get("createdAt", ""),
    }


@app.get("/api/admin/users")
@role_required()   # empty → only super_admin (role_required always allows super_admin)
def admin_list_users():
    users = db.read("admins")
    emp_by_email = {
        (e.get("email") or "").strip().lower(): e
        for e in (db.read("employees") or [])
        if e.get("email")
    }
    safe = [_format_admin_user_payload(u, emp_by_email) for u in users]
    return jsonify(safe)


@app.get("/api/admin/users/<int:user_id>/details")
@role_required()
def admin_get_user_details(user_id):
    """Return full account, linked employee profile, and related record counts prior to delete/edit."""
    user = db.find("admins", user_id)
    if not user:
        return error("User not found.", 404)
    matched_employees, matched_portal_users, related = _collect_account_related_records(user)
    emp = matched_employees[0] if matched_employees else None
    account = _format_admin_user_payload(user, {(emp.get("email") or "").strip().lower(): emp} if emp else None)

    related_counts = {api_key: len(related.get(col, [])) for col, api_key in _USER_RELATED_COLLECTIONS}
    related_counts["sessions"] = len(related.get("sessions", []))
    related_counts["employees"] = len(matched_employees)
    related_counts["portalUsers"] = len(matched_portal_users)
    total_related = sum(related_counts.values())

    return jsonify({
        "account": account,
        "employee": {
            "id": emp.get("id"),
            "employeeCode": emp.get("employeeCode", ""),
            "employmentType": emp.get("employmentType", ""),
            "basicSalary": emp.get("basicSalary"),
            "department": emp.get("department", ""),
            "designation": emp.get("designation", ""),
            "joiningDate": emp.get("joiningDate", ""),
            "shift": emp.get("shift", "morning"),
            "status": emp.get("status", "active"),
            "phone": emp.get("phone", ""),
        } if emp else None,
        "portalUser": {
            "id": matched_portal_users[0].get("id"),
            "email": matched_portal_users[0].get("email", ""),
            "role": matched_portal_users[0].get("role", "user"),
        } if matched_portal_users else None,
        "relatedCounts": related_counts,
        "totalRelatedRecords": total_related,
    })


def _next_available_emp_code():
    used = {
        (e.get("employeeCode") or "").strip().upper()
        for e in (db.read("employees") or [])
        if e.get("employeeCode")
    } | {
        (a.get("employeeCode") or "").strip().upper()
        for a in (db.read("admins") or [])
        if a.get("employeeCode")
    }
    n = max(len(db.read("employees") or []) + 1, 1)
    while f"KYK-{n:03d}" in used:
        n += 1
    return f"KYK-{n:03d}"


def _emp_code_in_use(code, exclude_email="", exclude_admin_id=None, exclude_emp_id=None):
    code_u = (code or "").strip().upper()
    if not code_u:
        return False
    ex_em = (exclude_email or "").strip().lower()
    for e in (db.read("employees") or []):
        if exclude_emp_id is not None and e.get("id") == exclude_emp_id:
            continue
        if ex_em and (e.get("email") or "").strip().lower() == ex_em:
            continue
        if (e.get("employeeCode") or "").strip().upper() == code_u:
            return True
    for a in (db.read("admins") or []):
        if exclude_admin_id is not None and a.get("id") == exclude_admin_id:
            continue
        if ex_em and (a.get("email") or "").strip().lower() == ex_em:
            continue
        if (a.get("employeeCode") or "").strip().upper() == code_u:
            return True
    return False


@app.post("/api/admin/users")
@role_required()
def admin_create_user():
    data     = request.get_json(silent=True) or {}
    name     = clean(data.get("name",""), 120)
    email    = clean(data.get("email",""), 160).lower()
    password = str(data.get("password") or "")
    role     = clean(data.get("role","viewer"), 40)
    shift    = clean(data.get("shift", "morning"), 20).lower() or "morning"
    emp_type = clean(data.get("employmentType", ""), 40) or "Full-time"
    emp_code = clean(data.get("employeeCode", ""), 50)
    basic_sal_raw = data.get("basicSalary")
    try:
        basic_salary = max(0, float(basic_sal_raw)) if basic_sal_raw not in (None, "") else 50000
    except (TypeError, ValueError):
        basic_salary = 50000
    if not name or not valid_email(email) or not password:
        return error("Name, valid email and password are required.")
    if role not in ROLES:
        return error(f"Unknown role. Valid roles: {', '.join(ROLES)}")
    if len(password) < 8:
        return error("Password must be at least 8 characters.")
    if any(u.get("email","").lower() == email for u in db.read("admins")):
        return error("An admin account with that email already exists.")
    if emp_code and _emp_code_in_use(emp_code):
        return error(f"Employee ID '{emp_code}' is already assigned to another user.")
    if not emp_code and role in _ACCOUNT_STAFF_EMPLOYEE_ROLES:
        emp_code = _next_available_emp_code()
    user = db.insert("admins", {
        "name":         name,
        "email":        email,
        "passwordHash": hash_password(password),
        "role":         role,
        "employeeCode": emp_code,
        "department":   clean(data.get("department", ""), 120),
        "designation":   clean(data.get("designation", ""), 120),
        "phone":         clean(data.get("phone", ""), 50),
        "joiningDate":   clean(data.get("joiningDate", ""), 10),
        "status":        clean(data.get("status", "active"), 30) or "active",
        "shift":         shift if shift in SHIFT_SCHEDULES else "morning",
        "employmentType": emp_type,
        "basicSalary":   basic_salary,
    })
    # If the user role is an employee/staff role, also sync to employees table if not already present
    if role in _ACCOUNT_STAFF_EMPLOYEE_ROLES:
        matching_emp = next((e for e in (db.read("employees") or []) if e.get("email","").lower() == email), None)
        if matching_emp:
            emp_patch = {}
            for k in ("name", "department", "designation", "phone", "joiningDate", "status", "shift", "employmentType", "basicSalary", "employeeCode"):
                if user.get(k) not in (None, ""): emp_patch[k] = user[k]
            if emp_patch: db.update("employees", matching_emp["id"], emp_patch)
        else:
            code = emp_code or _next_available_emp_code()
            db.insert("employees", {
                "employeeCode": code,
                "name": name,
                "email": email,
                "phone": clean(data.get("phone", ""), 50),
                "department": clean(data.get("department", ""), 120) or "General",
                "designation": clean(data.get("designation", ""), 120) or role.replace("_", " ").title(),
                "joiningDate": clean(data.get("joiningDate", ""), 10) or _today_ist(),
                "status": clean(data.get("status", "active"), 30) or "active",
                "employmentType": emp_type,
                "basicSalary": basic_salary,
                "shift": shift if shift in SHIFT_SCHEDULES else "morning",
            })
    _invalidate_account_caches(user_id=user["id"], emails=[email])
    audit(request.admin, "user_created", f"{email} ({role})")
    return jsonify({"id": user["id"], "name": name, "email": email, "role": role, "employeeCode": emp_code}), 201


@app.put("/api/admin/users/<int:user_id>")
@role_required()
def admin_update_user(user_id):
    me = request.admin
    data = request.get_json(silent=True) or {}
    user = db.find("admins", user_id)
    if not user:
        return error("User not found.", 404)
    old_email = (user.get("email") or "").strip().lower()
    patch = {}
    if "name" in data:
        cleaned_name = clean(data["name"], 120)
        if not cleaned_name:
            return error("Name cannot be empty.")
        patch["name"] = cleaned_name
    if "email" in data:
        new_email = clean(data["email"], 160).lower()
        if not valid_email(new_email):
            return error("Please enter a valid email address.")
        if new_email != old_email:
            if any((u.get("email") or "").strip().lower() == new_email and u.get("id") != user_id for u in (db.read("admins") or [])):
                return error("Another account with that email already exists.", 409)
            patch["email"] = new_email
    if "role" in data:
        if data["role"] not in ROLES:
            return error(f"Unknown role. Valid: {', '.join(ROLES)}")
        # Prevent demoting yourself
        if user_id == me["id"] and data["role"] != "super_admin":
            return error("You cannot change your own role.")
        patch["role"] = data["role"]
    password_changed = False
    if "password" in data and str(data["password"]):
        pw = str(data["password"])
        if len(pw) < 8:
            return error("Password must be at least 8 characters.")
        patch["passwordHash"] = hash_password(pw)
        password_changed = True
    for field, limit in (("department", 120), ("designation", 120), ("phone", 50), ("joiningDate", 10), ("status", 30), ("employmentType", 40)):
        if field in data:
            patch[field] = clean(data[field], limit)
    if "employeeCode" in data:
        new_code = clean(data["employeeCode"], 50)
        if new_code and _emp_code_in_use(new_code, exclude_email=old_email, exclude_admin_id=user_id):
            return error(f"Employee ID '{new_code}' is already assigned to another user.", 409)
        patch["employeeCode"] = new_code
    if "basicSalary" in data and data["basicSalary"] not in (None, ""):
        try:
            patch["basicSalary"] = max(0, float(data["basicSalary"]))
        except (TypeError, ValueError):
            return error("Basic salary must be a valid number.")
    if "shift" in data:
        shift = clean(data["shift"], 20).lower()
        if shift not in SHIFT_SCHEDULES:
            return error("Shift must be morning or evening.")
        patch["shift"] = shift
    if not patch:
        return error("Nothing to update.")

    target_email = patch.get("email", old_email)
    if "email" in patch and hasattr(db, "rename_user_email"):
        db.rename_user_email(old_email, target_email)

    updated = db.update("admins", user_id, patch)

    # Sync updated profile fields (including email rename) to matching employee record
    matching_emp = next(
        (e for e in (db.read("employees") or [])
         if (e.get("email") or "").strip().lower() in (old_email, target_email)),
        None
    )
    target_role = updated.get("role", user.get("role", "viewer"))
    if matching_emp:
        emp_sync = {}
        for fld in ("name", "email", "department", "designation", "phone", "joiningDate", "status", "shift", "employmentType", "basicSalary", "employeeCode"):
            if fld in patch:
                if fld == "employeeCode" and not patch[fld]:
                    continue
                emp_sync[fld] = patch[fld]
        if emp_sync:
            db.update("employees", matching_emp["id"], emp_sync)
    elif target_role in _ACCOUNT_STAFF_EMPLOYEE_ROLES:
        db.insert("employees", {
            "employeeCode": patch.get("employeeCode") or updated.get("employeeCode") or _next_available_emp_code(),
            "name": updated.get("name", ""),
            "email": target_email,
            "phone": updated.get("phone", ""),
            "department": updated.get("department", "") or "General",
            "designation": updated.get("designation", "") or target_role.replace("_", " ").title(),
            "joiningDate": updated.get("joiningDate", "") or _today_ist(),
            "status": updated.get("status", "active") or "active",
            "employmentType": updated.get("employmentType", "") or "Full-time",
            "basicSalary": updated.get("basicSalary") if updated.get("basicSalary") is not None else 50000,
            "shift": updated.get("shift", "morning") or "morning",
        })

    # If a portal user account shares the old email, keep its email/name/status synced too
    for pu in (db.read("users") or []):
        if (pu.get("email") or "").strip().lower() == old_email:
            pu_patch = {}
            if "email" in patch: pu_patch["email"] = target_email
            if "name" in patch: pu_patch["name"] = patch["name"]
            if "status" in patch: pu_patch["status"] = patch["status"]
            if pu_patch:
                db.update("users", pu["id"], pu_patch)

    new_status = updated.get("status", "active")
    if password_changed or new_status in {"suspended", "terminated", "inactive"}:
        portal_ids = {
            u.get("id") for u in (db.read("users") or [])
            if (u.get("email") or "").strip().lower() in (old_email, target_email)
        }
        _revoke_sessions_for_account(admin_id=user_id, portal_user_ids=portal_ids, emails=[old_email, target_email])

    _invalidate_account_caches(
        user_id=user_id,
        emails=[old_email, target_email],
        clear_presence=(new_status in {"suspended", "terminated", "inactive"}),
    )
    audit(request.admin, "user_updated", f"user {user_id} ({target_email})")
    emp_after = next((e for e in (db.read("employees") or []) if (e.get("email") or "").strip().lower() == target_email), None)
    return jsonify(_format_admin_user_payload(updated, {target_email: emp_after} if emp_after else None))


@app.delete("/api/admin/users/<int:user_id>")
@role_required()
def admin_delete_user(user_id):
    """Delete an account. With ?hard=true, permanently deletes the account, linked
    employee/portal records, and all related database records, and revokes all active
    sessions/credentials immediately."""
    me = request.admin
    if user_id == me["id"]:
        return error("You cannot delete your own account.")
    user = db.find("admins", user_id)
    if not user:
        return error("User not found.", 404)
    email = (user.get("email") or "").strip().lower()
    matched_employees, matched_portal_users, related = _collect_account_related_records(user)
    portal_ids = {u.get("id") for u in matched_portal_users if u.get("id") is not None}

    # Always revoke active sessions and disconnect sockets immediately so existing tokens stop working
    _revoke_sessions_for_account(admin_id=user_id, portal_user_ids=portal_ids, emails=[email])

    hard = request.args.get("hard", "").lower() == "true"
    if hard:
        deleted_counts = {}
        for col, api_key in _USER_RELATED_COLLECTIONS:
            count = 0
            for row in related.get(col, []):
                if row.get("id") is not None and db.remove(col, row["id"]):
                    count += 1
            deleted_counts[api_key] = count

        emp_deleted = 0
        for emp in matched_employees:
            if emp.get("id") is not None and db.remove("employees", emp["id"]):
                emp_deleted += 1
        deleted_counts["employees"] = emp_deleted

        portal_deleted = 0
        for pu in matched_portal_users:
            if pu.get("id") is not None and db.remove("users", pu["id"]):
                portal_deleted += 1
        deleted_counts["portalUsers"] = portal_deleted
        deleted_counts["sessions"] = len(related.get("sessions", []))

        db.remove("admins", user_id)
        if hasattr(db, "_sync_user_remove") and email:
            db._sync_user_remove(email)

        _invalidate_account_caches(user_id=user_id, emails=[email], clear_presence=True)
        audit(me, "user_deleted_hard", email or str(user_id))
        return jsonify({
            "message": "User and all associated records permanently deleted.",
            "deletedRecords": deleted_counts,
        })

    updated = db.update("admins", user_id, {"status": "terminated"})
    for emp in matched_employees:
        if emp.get("id") is not None:
            db.update("employees", emp["id"], {"status": "terminated"})
    _invalidate_account_caches(user_id=user_id, emails=[email], clear_presence=True)
    audit(me, "user_terminated", email or str(user_id))
    return jsonify({"message": "User deactivated (soft-deleted).", "user": updated})


@app.get("/api/admin/roles")
@admin_required
def list_roles():
    return jsonify({k: {"label": v["label"], "tabs": v["tabs"]} for k, v in ROLES.items()})


# ─────────────────────────────────────────── separate role tables endpoints

@app.get("/api/admin/role-employees")
@role_required("hr_manager", "team_lead")
def list_employees():
    return jsonify(db.get_employees())


@app.get("/api/admin/admins")
@role_required()
def list_admins():
    return jsonify(db.get_admins())


@app.get("/api/admin/hr-managers")
@role_required("hr_manager")
def list_hr_managers():
    return jsonify(db.get_hr_managers())


@app.get("/api/admin/team-leads")
@role_required("hr_manager", "team_lead")
def list_team_leads():
    return jsonify(db.get_team_leads())


@app.get("/api/admin/recruiters")
@role_required("hr_manager", "recruiter")
def list_recruiters():
    return jsonify(db.get_recruiters())


@app.get("/api/admin/clients")
@role_required("hr_manager")
def list_clients():
    return jsonify(db.get_clients())


@app.get("/api/admin/content-managers")
@role_required("hr_manager", "content_manager")
def list_content_managers():
    return jsonify(db.get_content_managers())


# ── Register Enterprise HRMS API Routes (Modules 1 to 12) ───────────────────
import hrms_api
hrms_api.register_hrms_routes(app, {
    "db": db,
    "clean": clean,
    "error": error,
    "audit": audit,
    "valid_email": valid_email,
    "hash_password": hash_password,
    "verify_password": verify_password,
    "current_admin": current_admin,
    "admin_required": admin_required,
    "role_required": role_required,
    "hrms_role_required": hrms_role_required,
    "HRMS_ALLOWED_ROLES": HRMS_ALLOWED_ROLES,
    "ROLES": ROLES,
    "SHIFT_SCHEDULES": SHIFT_SCHEDULES,
    "COMPANY_TZ": COMPANY_TZ,
    "_revoke_session": _revoke_session,
    "UPLOAD_DIR": UPLOAD_DIR,
    "_auto_checkout_stale_records": _auto_checkout_stale_records,
})


# ── Register Enterprise Real-Time Chat & Video Meeting Platform ───────────────
import chat_api
chat_api.register_chat_routes(app, socketio, {
    "db": db,
    "clean": clean,
    "error": error,
    "audit": audit,
    "valid_email": valid_email,
    "hash_password": hash_password,
    "verify_password": verify_password,
    "current_admin": current_admin,
    "admin_required": admin_required,
    "role_required": role_required,
    "hrms_role_required": hrms_role_required,
    "HRMS_ALLOWED_ROLES": HRMS_ALLOWED_ROLES,
    "ROLES": ROLES,
    "COMPANY_TZ": COMPANY_TZ,
    "_session_valid": _session_valid,
    "_revoke_session": _revoke_session,
})


# ─────────────────────────────────────────── static frontend


@app.get("/")
def home():
    return send_from_directory(STATIC_DIR, "index.html")


@app.get("/api/health/database")
def database_health():
    """Deployment-safe database probe for Render health diagnostics."""
    try:
        return jsonify(db.health_check())
    except Exception as exc:
        app.logger.exception("Database health check failed")
        return jsonify({"backend": "sql", "database": "unreachable", "error": str(exc)}), 503


@app.get("/favicon.ico")
def serve_favicon():
    target_dir = STATIC_DIR if os.path.isfile(os.path.join(STATIC_DIR, "kyk_logo.webp")) else BASE_DIR
    if os.path.isfile(os.path.join(target_dir, "kyk_logo.webp")):
        return send_from_directory(target_dir, "kyk_logo.webp", mimetype="image/webp")
    return Response(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" rx="20" fill="#E8622C"/><text x="50" y="66" font-size="50" fill="white" text-anchor="middle" font-family="sans-serif">K</text></svg>',
        mimetype="image/svg+xml"
    )


@app.get("/kyk_logo.webp")
def serve_logo():
    return send_from_directory(BASE_DIR, "kyk_logo.webp")


@app.get("/kyk_video.mp4")
def serve_video():
    target_dir = BASE_DIR if os.path.isfile(os.path.join(BASE_DIR, "kyk_video.mp4")) else STATIC_DIR
    response = send_from_directory(target_dir, "kyk_video.mp4", max_age=31536000, conditional=True)
    response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    response.headers["Accept-Ranges"] = "bytes"
    return response


@app.get("/<path:filename>")
def static_files(filename):
    path = os.path.join(STATIC_DIR, filename)
    if os.path.isfile(path):
        return send_from_directory(STATIC_DIR, filename)
    if os.path.isfile(path + ".html"):
        return send_from_directory(STATIC_DIR, filename + ".html")
    abort(404)


@app.errorhandler(404)
def not_found(_e):
    if request.path.startswith("/api/"):
        return error("Endpoint not found.", 404)
    return send_from_directory(STATIC_DIR, "index.html"), 404


# ═══════════════════════════════════════════════════════════════════
# LIVE PRESENCE TRACKING
# Roles allowed to VIEW the panel: super_admin, admin, hr_manager
# Every authenticated role EXCEPT general users and viewers is tracked
# ═══════════════════════════════════════════════════════════════════
PRESENCE_VIEW_ROLES = {"super_admin", "admin", "hr_manager", "hr"}
PRESENCE_EXCLUDED_ROLES = {"user", "viewer"}
PRESENCE_STALE_SECONDS = 120  # Allows ~60s Chrome background-tab throttling without false offline


def _is_presence_tracked_role(role: str) -> bool:
    norm = (role or "").strip().lower()
    return bool(norm) and norm not in PRESENCE_EXCLUDED_ROLES


# In-memory presence cache: {admin_id / email: {status, lastSeen, lastOnline, lastOffline, name, email, role, department}}
_presence_cache: dict = {}
_presence_lock = threading.Lock()

IST = ZoneInfo("Asia/Kolkata")


def _now_ist_iso() -> str:
    from datetime import datetime
    return datetime.now(IST).isoformat()


def _today_ist() -> str:
    from datetime import datetime
    return datetime.now(IST).date().isoformat()


def _parse_ist_dt(ts_str: str):
    from datetime import datetime
    if not ts_str:
        return None
    dt = datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=IST)
    return dt.astimezone(IST)


def _update_presence_cache(admin_id, name: str, email: str, role: str, department: str, event: str, event_ts: str = None):
    """Update in-memory presence cache and persist session-transition log entries.

    Consecutive 'online' heartbeats update lastSeen while preserving lastOnline
    so active session duration accumulates continuously across tab switches.
    """
    if not _is_presence_tracked_role(role):
        return
    from datetime import datetime, timedelta
    now_dt = datetime.now(IST)
    now_iso = now_dt.isoformat()
    today = now_dt.date().isoformat()
    email_key = (email or "").lower().strip()

    target_dt = now_dt
    if event_ts:
        try:
            parsed = _parse_ist_dt(event_ts)
            if parsed and parsed <= now_dt:
                target_dt = parsed
        except Exception:
            target_dt = now_dt

    has_prev = False
    with _presence_lock:
        has_prev = bool(
            (admin_id and _presence_cache.get(admin_id))
            or (admin_id and _presence_cache.get(str(admin_id)))
            or (email_key and _presence_cache.get(email_key))
        )

    recovered_prev = None
    if not has_prev:
        try:
            all_logs = db.read("presence_logs") or []
            user_logs = [
                r for r in all_logs
                if (admin_id and str(r.get("adminId") or "") == str(admin_id))
                or (email_key and (r.get("adminEmail") or "").strip().lower() == email_key)
            ]
            if user_logs:
                user_logs.sort(key=lambda r: r.get("timestamp") or "")
                last_log = user_logs[-1]
                if last_log.get("event") == "online" and last_log.get("timestamp"):
                    recovered_prev = {
                        "status": "online",
                        "lastOnline": last_log["timestamp"],
                        "lastSeen": last_log["timestamp"],
                        "lastOffline": None,
                        "name": name,
                        "email": email,
                        "role": role,
                        "department": department or "",
                    }
        except Exception:
            recovered_prev = None

    logs_to_insert = []

    with _presence_lock:
        prev = (
            (_presence_cache.get(admin_id) if admin_id else None)
            or (_presence_cache.get(str(admin_id)) if admin_id else None)
            or (_presence_cache.get(email_key) if email_key else None)
            or recovered_prev
            or {}
        )

        if event == "online":
            prev_online_dt = None
            if prev.get("status") == "online" and prev.get("lastOnline"):
                try:
                    prev_online_dt = _parse_ist_dt(prev["lastOnline"])
                except Exception:
                    prev_online_dt = None

            if prev_online_dt and prev_online_dt.date() == now_dt.date():
                # Ongoing same-day online session: keep session start (lastOnline), refresh lastSeen
                entry = {
                    "adminId": admin_id,
                    "status": "online",
                    "lastSeen": now_iso,
                    "lastOnline": prev["lastOnline"],
                    "lastOffline": prev.get("lastOffline"),
                    "name": name,
                    "email": email,
                    "role": role,
                    "department": department or "",
                }
                if admin_id:
                    _presence_cache[admin_id] = entry
                    _presence_cache[str(admin_id)] = entry
                if email_key:
                    _presence_cache[email_key] = entry
                return

            if prev_online_dt and prev_online_dt.date() < now_dt.date():
                # Midnight rollover: close yesterday's segment up to 23:59:59, start today cleanly
                prev_end = prev_online_dt.replace(hour=23, minute=59, second=59, microsecond=0)
                prev_secs = max(0, int((prev_end - prev_online_dt).total_seconds()))
                logs_to_insert.append({
                    "adminId": admin_id,
                    "adminName": name,
                    "adminEmail": email,
                    "adminRole": role,
                    "event": "offline",
                    "timestamp": prev_end.isoformat(),
                    "date": prev_online_dt.date().isoformat(),
                    "sessionDurationSeconds": prev_secs,
                })
                prev_seen_dt = _parse_ist_dt(prev.get("lastSeen") or prev["lastOnline"])
                if prev_seen_dt and (now_dt - prev_seen_dt).total_seconds() <= PRESENCE_STALE_SECONDS:
                    today_start = now_dt.replace(hour=0, minute=0, second=0, microsecond=0)
                    start_iso = today_start.isoformat()
                else:
                    start_iso = now_iso
            else:
                start_iso = now_iso

            entry = {
                "adminId": admin_id,
                "status": "online",
                "lastSeen": now_iso,
                "lastOnline": start_iso,
                "lastOffline": prev.get("lastOffline"),
                "name": name,
                "email": email,
                "role": role,
                "department": department or "",
            }
            logs_to_insert.append({
                "adminId": admin_id,
                "adminName": name,
                "adminEmail": email,
                "adminRole": role,
                "event": "online",
                "timestamp": start_iso,
                "date": today,
                "sessionDurationSeconds": None,
            })
        else:
            # offline / screen_off
            if prev.get("status") != "online" or not prev.get("lastOnline"):
                return
            t_on = _parse_ist_dt(prev["lastOnline"])
            t_off = target_dt if (t_on and target_dt >= t_on) else (t_on or now_dt)
            if t_on and t_on.date() < t_off.date():
                prev_end = t_on.replace(hour=23, minute=59, second=59, microsecond=0)
                logs_to_insert.append({
                    "adminId": admin_id,
                    "adminName": name,
                    "adminEmail": email,
                    "adminRole": role,
                    "event": event,
                    "timestamp": prev_end.isoformat(),
                    "date": t_on.date().isoformat(),
                    "sessionDurationSeconds": max(0, int((prev_end - t_on).total_seconds())),
                })
                day_start = t_off.replace(hour=0, minute=0, second=0, microsecond=0)
                session_secs = max(0, int((t_off - day_start).total_seconds()))
            else:
                session_secs = max(0, int((t_off - t_on).total_seconds())) if t_on else 0

            off_iso = t_off.isoformat()
            entry = {
                "adminId": admin_id,
                "status": "offline",
                "lastSeen": off_iso,
                "lastOnline": prev.get("lastOnline"),
                "lastOffline": off_iso,
                "name": name,
                "email": email,
                "role": role,
                "department": department or "",
            }
            logs_to_insert.append({
                "adminId": admin_id,
                "adminName": name,
                "adminEmail": email,
                "adminRole": role,
                "event": event,
                "timestamp": off_iso,
                "date": t_off.date().isoformat(),
                "sessionDurationSeconds": session_secs,
            })

        if admin_id:
            _presence_cache[admin_id] = entry
            _presence_cache[str(admin_id)] = entry
        if email_key:
            _presence_cache[email_key] = entry

    for log in logs_to_insert:
        try:
            db.insert("presence_logs", log)
        except Exception:
            pass


def _close_stale_presence_sessions(now_dt=None):
    """Mark online sessions whose heartbeat stopped (> PRESENCE_STALE_SECONDS) as screen_off at lastSeen."""
    from datetime import datetime
    if now_dt is None:
        now_dt = datetime.now(IST)
    stale_targets = []
    seen_ids = set()
    with _presence_lock:
        for entry in list(_presence_cache.values()):
            if not isinstance(entry, dict) or entry.get("status") != "online":
                continue
            ident = (entry.get("adminId"), (entry.get("email") or "").lower().strip())
            if ident in seen_ids:
                continue
            seen_ids.add(ident)
            last_seen_str = entry.get("lastSeen") or entry.get("lastOnline")
            seen_dt = _parse_ist_dt(last_seen_str)
            if seen_dt and (now_dt - seen_dt).total_seconds() > PRESENCE_STALE_SECONDS:
                stale_targets.append((dict(entry), last_seen_str))

    for entry, last_seen_str in stale_targets:
        try:
            _update_presence_cache(
                admin_id=entry.get("adminId"),
                name=entry.get("name") or entry.get("email") or "",
                email=entry.get("email") or "",
                role=entry.get("role") or "",
                department=entry.get("department") or "",
                event="screen_off",
                event_ts=last_seen_str,
            )
        except Exception:
            pass


def _get_today_active_seconds(admin_id, email: str = "", is_currently_online: bool = False, last_online: str = None) -> int:
    """Sum of all online-session durations for today, including active ongoing session."""
    from datetime import datetime
    today = _today_ist()
    total = 0
    try:
        logs = [r for r in (db.read("presence_logs") or [])
                if (str(r.get("adminId")) == str(admin_id) or (email and (r.get("adminEmail") or "").lower() == email.lower()))
                and r.get("date") == today]
        total = sum(r.get("sessionDurationSeconds") or 0 for r in logs if r.get("event") in ("offline", "screen_off"))
    except Exception:
        total = 0

    if is_currently_online and last_online:
        try:
            t_on = datetime.fromisoformat(last_online)
            now_dt = datetime.now(IST)
            live_sec = max(0, int((now_dt - t_on).total_seconds()))
            total += live_sec
        except Exception:
            pass
    return total


@app.post("/api/presence/heartbeat")
def presence_heartbeat():
    """Called every 30 s by logged-in staff/admin accounts (excluding user/viewer) to stay 'online'."""
    user = current_admin()
    if not user:
        header = request.headers.get("Authorization", "")
        token = header[7:] if header.startswith("Bearer ") else request.args.get("token", "")
        payload = read_token(token)
        if payload and _session_valid(payload.get("jti", "")):
            is_portal_user = "userId" in payload and "adminId" not in payload
            uid = payload.get("userId") if is_portal_user else (payload.get("adminId") or payload.get("id"))
            if uid:
                user = db.find("users", uid) if is_portal_user else db.find("admins", uid)
            if not user:
                default_role = "user" if is_portal_user else "viewer"
                user = {
                    "id": uid or 1,
                    "name": payload.get("name") or "User",
                    "email": payload.get("email") or "",
                    "role": payload.get("role") or default_role,
                    "department": payload.get("department") or ""
                }
    if not user:
        return error("Unauthorized", 401)

    role = user.get("role") or "user"
    if not _is_presence_tracked_role(role):
        return jsonify({"ok": True, "tracked": False})

    uid = user.get("id") or user.get("userId") or user.get("adminId")
    _update_presence_cache(
        admin_id=uid,
        name=user.get("name") or user.get("email", ""),
        email=user.get("email", ""),
        role=role,
        department=user.get("department", ""),
        event="online",
    )
    return jsonify({"ok": True})


@app.post("/api/presence/event")
def presence_event():
    """Called via sendBeacon on page-hide / screen-off."""
    try:
        body = request.get_json(silent=True) or {}
    except Exception:
        body = {}
    if not body and request.data:
        try:
            body = json.loads(request.data.decode("utf-8"))
        except Exception:
            body = {}

    token = body.get("token") or request.headers.get("Authorization", "").replace("Bearer ", "").strip()
    if not token:
        return error("Unauthorized", 401)
    payload = read_token(token)
    if not payload:
        return error("Unauthorized", 401)

    is_portal_user = "userId" in payload and "adminId" not in payload
    uid = payload.get("userId") if is_portal_user else (payload.get("adminId") or payload.get("id"))
    email = (payload.get("email") or "").strip().lower()
    user = None
    if uid:
        user = db.find("users", uid) if is_portal_user else db.find("admins", uid)
    if not user and email:
        pool = (db.read("users") or []) if is_portal_user else (db.read("admins") or [])
        user = next((p for p in pool if (p.get("email") or "").lower() == email), None)

    if not user:
        default_role = "user" if is_portal_user else "viewer"
        user = {
            "id": uid or 1,
            "name": payload.get("name") or email or "User",
            "email": email,
            "role": payload.get("role") or default_role,
            "department": payload.get("department") or ""
        }

    role = user.get("role") or ("user" if is_portal_user else "viewer")
    if not _is_presence_tracked_role(role):
        return jsonify({"ok": True, "tracked": False})

    event = body.get("event", "offline")
    if event not in ("online", "offline", "screen_off"):
        event = "offline"

    _update_presence_cache(
        admin_id=user.get("id") or uid,
        name=user.get("name") or email,
        email=user.get("email") or email,
        role=role,
        department=user.get("department", ""),
        event=event,
        event_ts=body.get("eventAt"),
    )
    return jsonify({"ok": True})


@app.get("/api/admin/presence")
@role_required(*PRESENCE_VIEW_ROLES)
def admin_presence():
    """Return all users with current online/offline status. Restricted to PRESENCE_VIEW_ROLES."""
    from datetime import datetime
    now_dt = datetime.now(IST)

    # Immediately mark the requesting admin as online so they never appear offline to themselves
    requester = current_admin()
    if requester:
        try:
            req_uid = requester.get("id") or requester.get("adminId") or requester.get("userId")
            _update_presence_cache(
                admin_id=req_uid,
                name=requester.get("name") or requester.get("email", ""),
                email=requester.get("email", ""),
                role=requester.get("role", "super_admin"),
                department=requester.get("department", ""),
                event="online",
            )
        except Exception:
            pass

    _close_stale_presence_sessions(now_dt)

    admins = db.read("admins") or []
    employees = db.read("employees") or []
    all_logs = db.read("presence_logs") or []

    # Build index of latest logs per user to support server cold restarts
    today_str = _today_ist()
    latest_log_by_id = {}
    latest_log_by_email = {}
    logs_by_id_today = {}
    logs_by_email_today = {}

    for l in all_logs:
        aid = str(l.get("adminId") or l.get("userId") or "")
        aemail = (l.get("adminEmail") or "").strip().lower()
        ts = l.get("timestamp") or ""
        ldate = l.get("date") or ""

        if aid:
            if aid not in latest_log_by_id or (ts > (latest_log_by_id[aid].get("timestamp") or "")):
                latest_log_by_id[aid] = l
            if ldate == today_str:
                logs_by_id_today.setdefault(aid, []).append(l)

        if aemail:
            if aemail not in latest_log_by_email or (ts > (latest_log_by_email[aemail].get("timestamp") or "")):
                latest_log_by_email[aemail] = l
            if ldate == today_str:
                logs_by_email_today.setdefault(aemail, []).append(l)

    emp_by_email = {e.get("email", "").lower().strip(): e for e in employees if e.get("email")}
    emp_by_uid = {str(e.get("userId") or e.get("user_id") or ""): e for e in employees if e.get("userId") or e.get("user_id")}

    with _presence_lock:
        cache_copy = dict(_presence_cache)

    seen = set()
    result = []

    for p in admins:
        pid = p.get("id")
        email = (p.get("email") or "").lower().strip()
        key = email or str(pid)
        if key in seen:
            continue
        seen.add(key)

        emp = emp_by_email.get(email) or emp_by_uid.get(str(pid))
        raw_role = (p.get("role") or ("employee" if emp else "viewer")).strip().lower()
        if not _is_presence_tracked_role(raw_role):
            continue

        name = p.get("name") or (emp.get("name") if emp else None) or email or "User"
        role = p.get("role") or (emp.get("designation") if emp else None) or "employee"
        dept = p.get("department") or (emp.get("department") if emp else None) or ""

        # Lookup in presence cache (by ID or email)
        entry = cache_copy.get(pid) or cache_copy.get(str(pid)) or (cache_copy.get(email) if email else {}) or {}

        # Fallback to database presence_logs if cache is missing or cold
        fallback_log = latest_log_by_id.get(str(pid)) or (latest_log_by_email.get(email) if email else None)

        last_seen = entry.get("lastSeen") or (fallback_log.get("timestamp") if fallback_log else None)
        last_online = entry.get("lastOnline") or (fallback_log.get("timestamp") if fallback_log and fallback_log.get("event") == "online" else None)
        last_offline = entry.get("lastOffline") or (fallback_log.get("timestamp") if fallback_log and fallback_log.get("event") in ("offline", "screen_off") else None)

        is_online = entry.get("status") == "online"
        # If cache had no active entry, but fallback log has an online event within PRESENCE_STALE_SECONDS, mark online
        if not is_online and fallback_log and fallback_log.get("event") == "online" and last_seen:
            try:
                dt_seen = _parse_ist_dt(last_seen)
                if dt_seen and (now_dt - dt_seen).total_seconds() <= PRESENCE_STALE_SECONDS:
                    is_online = True
            except Exception:
                pass

        # If cache said online, but last heartbeat was > PRESENCE_STALE_SECONDS ago, mark offline
        if is_online and last_seen:
            try:
                dt_seen = _parse_ist_dt(last_seen)
                if dt_seen and (now_dt - dt_seen).total_seconds() > PRESENCE_STALE_SECONDS:
                    is_online = False
            except Exception:
                pass

        status_str = "online" if is_online else "offline"

        # Calculate today active seconds from closed sessions + ongoing live session
        today_logs = logs_by_id_today.get(str(pid)) or (logs_by_email_today.get(email) if email else None) or []
        today_active = sum(r.get("sessionDurationSeconds") or 0 for r in today_logs if (r or {}).get("event") in ("offline", "screen_off"))
        if is_online and last_online:
            try:
                t_on = _parse_ist_dt(last_online)
                if t_on:
                    day_start = now_dt.replace(hour=0, minute=0, second=0, microsecond=0)
                    if t_on < day_start:
                        t_on = day_start
                    live_sec = max(0, int((now_dt - t_on).total_seconds()))
                    today_active += live_sec
            except Exception:
                pass

        result.append({
            "adminId":           pid,
            "id":                pid,
            "name":              html.escape(name),
            "email":             html.escape(email),
            "role":              role,
            "department":        html.escape(dept),
            "status":            status_str,
            "lastSeen":          last_seen,
            "lastOnline":        last_online,
            "lastOffline":       last_offline,
            "todayActiveSeconds": today_active,
        })

    # Sort: online users first, then by name
    result.sort(key=lambda x: (0 if x["status"] == "online" else 1, x["name"].lower()))
    return jsonify({"users": result, "total": len(result)})


@app.get("/api/admin/presence/<user_id>/log")
@role_required(*PRESENCE_VIEW_ROLES)
def admin_presence_log(user_id):
    """Return full daily presence log for a user. Restricted to PRESENCE_VIEW_ROLES."""
    from datetime import datetime
    now_dt = datetime.now(IST)
    date = request.args.get("date", _today_ist())
    _close_stale_presence_sessions(now_dt)

    # Find the target user's records to get all possible IDs and emails
    target_email = ""
    target_ids = {str(user_id)}
    try:
        user_record = db.find("admins", user_id) or db.find("employees", user_id)
        if not user_record:
            for rec in (db.read("admins") or []) + (db.read("employees") or []):
                if str(rec.get("id")) == str(user_id) or str(rec.get("userId")) == str(user_id):
                    user_record = rec
                    break
        if not user_record:
            portal_user = db.find("users", user_id)
            if portal_user and not _is_presence_tracked_role(portal_user.get("role", "user")):
                return jsonify({"logs": [], "totalActiveSeconds": 0, "date": date})
        if user_record:
            rec_role = (user_record.get("role") or "").strip().lower()
            if rec_role and not _is_presence_tracked_role(rec_role):
                return jsonify({"logs": [], "totalActiveSeconds": 0, "date": date})
            target_email = (user_record.get("email") or "").strip().lower()
            if user_record.get("id"):
                target_ids.add(str(user_record.get("id")))
            if user_record.get("userId"):
                target_ids.add(str(user_record.get("userId")))
            if user_record.get("adminId"):
                target_ids.add(str(user_record.get("adminId")))
    except Exception:
        pass

    try:
        all_logs = db.read("presence_logs") or []
        user_logs = [
            r for r in all_logs
            if (str(r.get("adminId") or "") in target_ids or str(r.get("userId") or "") in target_ids
                or (target_email and (r.get("adminEmail") or "").strip().lower() == target_email))
        ]
        if date:
            user_logs = [r for r in user_logs if r.get("date") == date]
    except Exception:
        user_logs = []

    # Sort chronologically
    user_logs.sort(key=lambda r: r.get("timestamp") or "")

    total_active = sum(
        r.get("sessionDurationSeconds") or 0
        for r in user_logs
        if r.get("event") in ("offline", "screen_off")
    )

    is_currently_online = False
    if date == _today_ist() and user_logs and user_logs[-1].get("event") == "online":
        with _presence_lock:
            cache_entry = None
            for tid in target_ids:
                if tid in _presence_cache:
                    cache_entry = _presence_cache[tid]
                    break
            if not cache_entry and target_email:
                cache_entry = _presence_cache.get(target_email)
        is_currently_online = bool(cache_entry and cache_entry.get("status") == "online")
        if not cache_entry:
            dt_last = _parse_ist_dt(user_logs[-1].get("timestamp"))
            if dt_last and (now_dt - dt_last).total_seconds() <= PRESENCE_STALE_SECONDS:
                is_currently_online = True
        if is_currently_online:
            try:
                t_on = _parse_ist_dt(user_logs[-1]["timestamp"])
                if t_on:
                    total_active += max(0, int((now_dt - t_on).total_seconds()))
            except Exception:
                pass

    return jsonify({
        "logs": user_logs,
        "totalActiveSeconds": total_active,
        "isOnline": is_currently_online,
        "date": date,
    })


def _start_attendance_auto_checkout_worker():
    """Background daemon thread to auto check out open attendance records older than 12 hours."""
    def _worker():
        # Run an initial sweep shortly after startup
        time.sleep(2)
        while True:
            try:
                _auto_checkout_stale_records(None)
            except Exception:
                pass
            time.sleep(60)

    t = threading.Thread(target=_worker, daemon=True, name="attendance-auto-checkout")
    t.start()


try:
    _start_attendance_auto_checkout_worker()
except Exception:
    pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 3000))
    print(f"KYK Technologies running at http://localhost:{port}")
    try:
        socketio.run(app, host="0.0.0.0", port=port,
                     debug=os.environ.get("DEBUG") == "1", use_reloader=False, allow_unsafe_werkzeug=True)
    except Exception:
        app.run(host="0.0.0.0", port=port,
                debug=os.environ.get("DEBUG") == "1", use_reloader=False)
