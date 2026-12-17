import hashlib
import hmac
import json
import logging
import os
import re
import smtplib
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import timezone
from email.message import EmailMessage
from functools import wraps
from logging.handlers import RotatingFileHandler
from urllib.parse import urlparse

from flask import current_app, flash, g, jsonify, redirect, render_template, request, session, url_for
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

# ---------------------------------------------------------------------------
# 1. STRUCTURED SECURITY LOGGING & TRAFFIC ANOMALY DETECTION
# ---------------------------------------------------------------------------
_security_logger = logging.getLogger("passguard.security")
_anomaly_lock = threading.Lock()
_anomaly_events: dict[str, deque[float]] = defaultdict(deque)
ANOMALY_WINDOW_SECONDS = 60
ANOMALY_THRESHOLD = 12


def configure_security_logging(app) -> None:
    """Configure rotating JSON security audit log file and console stream."""
    log_dir = os.path.join(app.root_path, "logs")
    os.makedirs(log_dir, exist_ok=True)
    log_path = os.path.join(log_dir, "security.log")

    _security_logger.setLevel(logging.INFO)
    _security_logger.propagate = False

    if not _security_logger.handlers:
        file_handler = RotatingFileHandler(
            log_path,
            maxBytes=5 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setFormatter(logging.Formatter("%(message)s"))
        _security_logger.addHandler(file_handler)

        stream_handler = logging.StreamHandler(sys.stdout)
        stream_handler.setFormatter(logging.Formatter("[SECURITY] %(message)s"))
        _security_logger.addHandler(stream_handler)


def get_client_ip() -> str:
    """Return the client IP address (honoring ProxyFix when configured)."""
    return (request.remote_addr or "unknown")[:64]


def _record_anomaly_signal(ip: str, event_type: str) -> None:
    """Track suspicious events per IP and alert on abnormal burst traffic."""
    suspicious_events = {
        "LOGIN_FAILED",
        "ACCOUNT_LOCKED",
        "RATE_LIMIT_EXCEEDED",
        "BOT_BLOCKED",
        "BOT_HONEYPOT_TRIGGERED",
        "IDOR_ATTEMPT",
        "CSRF_FAILED",
        "VALIDATION_FAILED",
        "HTTP_404",
    }
    if event_type not in suspicious_events:
        return

    now = time.monotonic()
    with _anomaly_lock:
        bucket = _anomaly_events[ip]
        bucket.append(now)
        cutoff = now - ANOMALY_WINDOW_SECONDS
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        count = len(bucket)

    if count == ANOMALY_THRESHOLD:
        payload = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": "SUSPICIOUS_TRAFFIC_PATTERN",
            "severity": "CRITICAL",
            "ip": ip,
            "details": f"{count} suspicious events within {ANOMALY_WINDOW_SECONDS}s (trigger={event_type})",
        }
        _security_logger.warning(json.dumps(payload, ensure_ascii=True))


def log_security_event(event: str, severity: str = "INFO", user_id=None, details: str = "") -> None:
    """Write a structured security audit event without ever recording secrets or passwords."""
    ip = get_client_ip() if request else "system"
    user_agent = (request.headers.get("User-Agent", "")[:160]) if request else ""
    raw_path = request.path if request else ""
    path = re.sub(r"^/(verify-email|reset-password)/[^/]+", r"/\1/<redacted>", raw_path)
    method = request.method if request else ""

    payload = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": event,
        "severity": severity,
        "ip": ip,
        "method": method,
        "path": path,
        "user_id": user_id,
        "user_agent": user_agent,
        "details": details[:300],
    }
    line = json.dumps(payload, ensure_ascii=True)
    if severity in ("WARNING", "ERROR", "CRITICAL"):
        _security_logger.warning(line)
    else:
        _security_logger.info(line)

    if ip != "system":
        _record_anomaly_signal(ip, event)


# ---------------------------------------------------------------------------
# 2. SLIDING-WINDOW RATE LIMITER & BOT PROTECTION
# ---------------------------------------------------------------------------
class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets[key]
            cutoff = now - window_seconds
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= max_requests:
                retry_after = max(1, int(window_seconds - (now - bucket[0])) + 1)
                return False, retry_after

            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all stored rate-limit counters (intended for tests)."""
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()


def is_ajax_or_json_request() -> bool:
    """Detect whether the current request expects a JSON error response."""
    if request.is_json or request.path == "/generate":
        return True
    accept = request.headers.get("Accept", "")
    return "application/json" in accept and "text/html" not in accept


def rate_limit(scope: str, max_requests: int, window_seconds: int, per_user: bool = False, methods: tuple[str, ...] | None = None):
    """Apply sliding-window rate limiting to a Flask route (optionally scoped to HTTP methods)."""
    allowed_methods = tuple(m.upper() for m in methods) if methods else None

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if current_app.config.get("RATELIMIT_DISABLED", False):
                return fn(*args, **kwargs)
            if allowed_methods is not None and request.method.upper() not in allowed_methods:
                return fn(*args, **kwargs)

            identity = get_client_ip()
            if per_user and getattr(g, "current_user", None) is not None:
                identity = f"user:{g.current_user.id}:{identity}"

            key = f"{scope}:{identity}"
            allowed, retry_after = rate_limiter.check(key, max_requests, window_seconds)
            if not allowed:
                uid = g.current_user.id if getattr(g, "current_user", None) else None
                log_security_event(
                    "RATE_LIMIT_EXCEEDED",
                    severity="WARNING",
                    user_id=uid,
                    details=f"scope={scope} limit={max_requests}/{window_seconds}s",
                )
                if is_ajax_or_json_request():
                    resp = jsonify({
                        "success": False,
                        "error": "Too many requests. Please wait before trying again.",
                    })
                    resp.status_code = 429
                    resp.headers["Retry-After"] = str(retry_after)
                    return resp

                resp = current_app.make_response(
                    (
                        render_template(
                            "base.html",
                            error_code=429,
                            error_message="Too many requests. Please slow down and try again shortly.",
                        ),
                        429,
                    )
                )
                resp.headers["Retry-After"] = str(retry_after)
                return resp

            return fn(*args, **kwargs)

        return wrapper

    return decorator


MALICIOUS_BOT_UA_MARKERS = (
    "sqlmap",
    "nikto",
    "nessus",
    "masscan",
    "zgrab",
    "dirbuster",
    "gobuster",
    "wpscan",
    "acunetix",
    "nuclei",
    "havij",
    "hydra",
)


def is_malicious_bot_ua(user_agent: str) -> bool:
    """Detect known automated scanner and brute-force user agents."""
    ua = (user_agent or "").lower()
    return any(marker in ua for marker in MALICIOUS_BOT_UA_MARKERS)


def is_honeypot_triggered() -> bool:
    """Detect automated form bots filling hidden decoy fields."""
    hp_val = request.form.get("website_url", "").strip()
    if hp_val:
        log_security_event(
            "BOT_HONEYPOT_TRIGGERED",
            severity="WARNING",
            details="Hidden honeypot field populated",
        )
        return True
    return False


# ---------------------------------------------------------------------------
# 3. EXPIRING CRYPTOGRAPHIC TOKENS (EMAIL VERIFICATION & PASSWORD RESET)
# ---------------------------------------------------------------------------
def _get_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"])


def _password_fingerprint(password_hash: str) -> str:
    """Short one-way fingerprint of current password hash for single-use reset tokens."""
    return hashlib.sha256(password_hash.encode("utf-8")).hexdigest()[:16]


def generate_verification_token(user) -> str:
    """Generate a time-limited signed email verification token."""
    return _get_serializer().dumps(
        {"uid": user.id, "email": user.email},
        salt="email-verify-v1",
    )


def verify_verification_token(token: str) -> tuple[bool, int | None, str | None]:
    """Validate email verification token signature and expiry."""
    if not token or not re.fullmatch(r"[A-Za-z0-9_.-]{10,512}", token):
        return False, None, "Invalid verification token."
    max_age = current_app.config.get("EMAIL_VERIFY_MAX_AGE", 3600)
    try:
        data = _get_serializer().loads(token, salt="email-verify-v1", max_age=max_age)
        return True, int(data["uid"]), str(data["email"])
    except SignatureExpired:
        return False, None, "Verification link has expired. Please request a new one."
    except (BadSignature, KeyError, TypeError, ValueError):
        return False, None, "Invalid verification link."


def generate_password_reset_token(user) -> str:
    """Generate a short-lived, single-use password reset token bound to current password hash."""
    return _get_serializer().dumps(
        {"uid": user.id, "fp": _password_fingerprint(user.password_hash)},
        salt="password-reset-v1",
    )


def verify_password_reset_token(token: str) -> tuple[bool, object | None, str | None]:
    """Validate reset token signature, expiry, and single-use password fingerprint."""
    from models import User

    if not token or not re.fullmatch(r"[A-Za-z0-9_.-]{10,512}", token):
        return False, None, "Invalid password reset link."
    max_age = current_app.config.get("PASSWORD_RESET_MAX_AGE", 900)
    try:
        data = _get_serializer().loads(token, salt="password-reset-v1", max_age=max_age)
        uid = int(data["uid"])
        fp = str(data["fp"])
    except SignatureExpired:
        return False, None, "Password reset link has expired. Please request a new one."
    except (BadSignature, KeyError, TypeError, ValueError):
        return False, None, "Invalid password reset link."

    user = User.query.get(uid)
    if not user or not user.is_active:
        return False, None, "Invalid password reset link."

    expected_fp = _password_fingerprint(user.password_hash)
    if not hmac.compare_digest(fp, expected_fp):
        return False, None, "This password reset link has already been used or invalidated."

    return True, user, None


# ---------------------------------------------------------------------------
# 4. EMAIL DELIVERY HELPER (NEVER EXPOSES SECRETS TO FRONTEND)
# ---------------------------------------------------------------------------
def build_external_url(endpoint: str, **values) -> str:
    """Build an absolute URL using configured APP_BASE_URL when set, otherwise Flask url_for."""
    base_url = current_app.config.get("APP_BASE_URL", "")
    path = url_for(endpoint, _external=False, **values)
    if base_url:
        return f"{base_url}{path}"
    scheme = "https" if current_app.config.get("FORCE_HTTPS") else request.scheme
    return url_for(endpoint, _external=True, _scheme=scheme, **values)


def send_security_email(to_email: str, subject: str, body_text: str) -> bool:
    """
    Send verification or password reset email via configured SMTP.
    In local development without SMTP configured, outputs only to server stdout (never frontend).
    """
    mail_server = current_app.config.get("MAIL_SERVER", "")
    if not mail_server:
        if not current_app.config.get("IS_PRODUCTION", True):
            print(
                f"[DEV-MAIL] To={to_email} | Subject={subject}\n{body_text}",
                flush=True,
            )
            return True
        current_app.logger.error("MAIL_SERVER is not configured in production; email not sent.")
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = current_app.config.get("MAIL_DEFAULT_SENDER", "PassGuard <noreply@localhost>")
    msg["To"] = to_email
    msg.set_content(body_text)

    try:
        with smtplib.SMTP(
            mail_server,
            int(current_app.config.get("MAIL_PORT", 587)),
            timeout=10,
        ) as smtp:
            if current_app.config.get("MAIL_USE_TLS", True):
                smtp.starttls()
            username = current_app.config.get("MAIL_USERNAME", "")
            password = current_app.config.get("MAIL_PASSWORD", "")
            if username and password:
                smtp.login(username, password)
            smtp.send_message(msg)
        return True
    except Exception as exc:
        current_app.logger.error("SMTP email delivery failed: %s", type(exc).__name__)
        return False


# ---------------------------------------------------------------------------
# 5. SESSION SECURITY, AUTHENTICATION & SANITIZATION HELPERS
# ---------------------------------------------------------------------------
def login_user_session(user) -> None:
    """Rotate session ID/payload on login and enforce permanent session expiration."""
    session.clear()
    session.permanent = True
    session["user_id"] = user.id
    session["issued_at"] = int(time.time())
    session["pwd_fp"] = _password_fingerprint(user.password_hash)


def load_authenticated_user() -> None:
    """Load and validate the active, verified session user on each request."""
    from models import User

    g.current_user = None
    user_id = session.get("user_id")
    if not user_id:
        return

    issued_at = session.get("issued_at", 0)
    lifetime_seconds = int(current_app.config["PERMANENT_SESSION_LIFETIME"].total_seconds())
    if isinstance(issued_at, bool) or not isinstance(issued_at, int) or (time.time() - issued_at) > lifetime_seconds:
        session.clear()
        log_security_event("SESSION_EXPIRED", severity="INFO", user_id=user_id, details="Session lifetime exceeded")
        return

    user = User.query.get(user_id)
    if not user or not user.is_active or not user.is_verified or user.is_locked():
        session.clear()
        return

    session_fp = session.get("pwd_fp", "")
    expected_fp = _password_fingerprint(user.password_hash)
    if not isinstance(session_fp, str) or not hmac.compare_digest(session_fp, expected_fp):
        session.clear()
        log_security_event(
            "SESSION_INVALIDATED",
            severity="INFO",
            user_id=user.id,
            details="Password changed after session issuance",
        )
        return

    # Refresh sliding session expiry timestamp on active valid requests
    session["issued_at"] = int(time.time())
    g.current_user = user


def login_required(fn):
    """Require a valid, verified authenticated user session."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if getattr(g, "current_user", None) is None:
            log_security_event(
                "UNAUTHORIZED_ACCESS",
                severity="WARNING",
                details="Unauthenticated request to protected endpoint",
            )
            if is_ajax_or_json_request():
                return jsonify({
                    "success": False,
                    "error": "Authentication required. Please sign in again.",
                    "redirect": url_for("auth.login"),
                }), 401
            flash("Please sign in to access PassGuard.", "warning")
            next_target = request.path if is_safe_redirect_url(request.path) else None
            return redirect(url_for("auth.login", next=next_target) if next_target else url_for("auth.login"))
        return fn(*args, **kwargs)

    return wrapper


def is_safe_redirect_url(target: str | None) -> bool:
    """Ensure redirect targets are strictly local relative paths (prevents open redirects)."""
    if not target:
        return False
    target = target.strip()
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        return False
    parsed = urlparse(target)
    return parsed.scheme == "" and parsed.netloc == ""


def escape_like_pattern(value: str) -> str:
    """Escape SQL LIKE wildcards (\\, %, _) so user search terms act as literal substrings."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def sanitize_csv_cell(value) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR) in exported CSV cells."""
    text = str(value) if value is not None else ""
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text
