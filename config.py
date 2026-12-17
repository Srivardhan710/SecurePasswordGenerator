import os
import re
import secrets
import warnings
from datetime import timedelta
from urllib.parse import quote_plus
from dotenv import load_dotenv

# Load environment variables from .env file (never committed to source control)
load_dotenv()


def _env_bool(name: str, default: bool = False) -> bool:
    """Parse boolean environment variables strictly."""
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _load_secret_key(is_production: bool) -> str:
    """
    Load SECRET_KEY from environment without using hardcoded static secrets.
    Fails closed in production if missing or placeholder-like.
    """
    key = os.getenv("SECRET_KEY", "").strip()
    is_placeholder = key.startswith("replace_with_") or len(key) < 32
    if is_production and (not key or is_placeholder):
        raise RuntimeError(
            "FATAL: SECRET_KEY must be set to a strong >=32-character secret in production."
        )
    if not key or is_placeholder:
        warnings.warn(
            "SECRET_KEY missing or weak in environment; generating ephemeral key for this process.",
            RuntimeWarning,
            stacklevel=2,
        )
        return secrets.token_hex(32)
    return key


def _validated_db_name(raw_name: str) -> str:
    """Allowlist database identifier characters to prevent identifier injection."""
    cleaned = (raw_name or "password_manager").strip()
    if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", cleaned):
        raise ValueError("Invalid DB_NAME: only alphanumeric characters and underscores are allowed.")
    return cleaned


class Config:
    """Hardened application configuration loaded strictly from environment variables."""

    FLASK_ENV = os.getenv("FLASK_ENV", "production").strip().lower()
    IS_PRODUCTION = FLASK_ENV == "production"
    DEBUG = False if IS_PRODUCTION else _env_bool("FLASK_DEBUG", False)
    TESTING = False

    SECRET_KEY = _load_secret_key(IS_PRODUCTION)

    # HTTPS & Reverse Proxy
    FORCE_HTTPS = _env_bool("FORCE_HTTPS", IS_PRODUCTION)
    TRUSTED_PROXY_COUNT = max(0, int(os.getenv("TRUSTED_PROXY_COUNT", "1" if IS_PRODUCTION else "0")))
    APP_BASE_URL = os.getenv("APP_BASE_URL", "").strip().rstrip("/")
    PREFERRED_URL_SCHEME = "https" if FORCE_HTTPS else "http"

    # Session & Cookie Security
    SESSION_LIFETIME_MINUTES = max(5, int(os.getenv("SESSION_LIFETIME_MINUTES", "30")))
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=SESSION_LIFETIME_MINUTES)
    SESSION_REFRESH_EACH_REQUEST = True
    SESSION_COOKIE_NAME = "passguard_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = FORCE_HTTPS

    # CSRF & Request Size Limits
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
    WTF_CSRF_SSL_STRICT = FORCE_HTTPS
    MAX_CONTENT_LENGTH = 64 * 1024  # 64 KB cap against oversized payload DoS

    # Token Expiration Policies (seconds)
    EMAIL_VERIFY_MAX_AGE = max(300, int(os.getenv("EMAIL_VERIFY_MAX_AGE", "3600")))
    PASSWORD_RESET_MAX_AGE = max(300, int(os.getenv("PASSWORD_RESET_MAX_AGE", "900")))

    # Account Lockout & Rate Limiting
    MAX_FAILED_LOGIN_ATTEMPTS = 5
    ACCOUNT_LOCKOUT_MINUTES = 15
    BCRYPT_LOG_ROUNDS = int(os.getenv("BCRYPT_LOG_ROUNDS", "12"))

    # Database Configuration (never hardcode production credentials)
    DB_USER = os.getenv("DB_USER", "root").strip()
    DB_PASSWORD = os.getenv("DB_PASSWORD", "")
    DB_HOST = os.getenv("DB_HOST", "127.0.0.1").strip()
    DB_PORT = int(os.getenv("DB_PORT", "3306"))
    DB_NAME = _validated_db_name(os.getenv("DB_NAME", "password_manager"))
    DB_SSL_CA = os.getenv("DB_SSL_CA", "").strip()

    DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
    if IS_PRODUCTION and not DATABASE_URL and not DB_PASSWORD:
        raise RuntimeError(
            "FATAL: DATABASE_URL or DB_PASSWORD must be configured in production."
        )

    if DATABASE_URL:
        SQLALCHEMY_DATABASE_URI = DATABASE_URL
    else:
        encoded_user = quote_plus(DB_USER)
        encoded_pass = quote_plus(DB_PASSWORD)
        SQLALCHEMY_DATABASE_URI = (
            f"mysql+pymysql://{encoded_user}:{encoded_pass}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
        )

    SQLALCHEMY_TRACK_MODIFICATIONS = False
    _connect_args = {"connect_timeout": 10}
    if DB_SSL_CA:
        _connect_args["ssl"] = {"ca": DB_SSL_CA}

    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 280,
        "connect_args": _connect_args,
    }

    # Optional SMTP Mail Settings
    MAIL_SERVER = os.getenv("MAIL_SERVER", "").strip()
    MAIL_PORT = int(os.getenv("MAIL_PORT", "587"))
    MAIL_USE_TLS = _env_bool("MAIL_USE_TLS", True)
    MAIL_USERNAME = os.getenv("MAIL_USERNAME", "").strip()
    MAIL_PASSWORD = os.getenv("MAIL_PASSWORD", "")
    MAIL_DEFAULT_SENDER = os.getenv("MAIL_DEFAULT_SENDER", "PassGuard <noreply@localhost>").strip()

    # Development features
    TEMPLATES_AUTO_RELOAD = not IS_PRODUCTION
