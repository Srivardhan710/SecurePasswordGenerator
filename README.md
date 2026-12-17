# PassGuard - Secure Password Generator Web Application

PassGuard is a security-hardened, cryptographically secure password generator and private vault web application built with Flask, SQLAlchemy, and MySQL.

---

## Security Architecture & Hardening

PassGuard enforces defense-in-depth across authentication, authorization, secret management, input validation, abuse prevention, and deployment monitoring:

1. **Secure Authentication & Session Management** (`auth_routes.py`, `security.py`, `models.py`):
   - **Bcrypt Password Hashing**: Account passwords require complexity (10+ characters with uppercase, lowercase, digit, and special character) and are hashed with salted bcrypt (`Flask-Bcrypt`).
   - **Email Verification**: New accounts receive a signed, time-limited (`1 hour`) verification link (`itsdangerous.URLSafeTimedSerializer`) and cannot sign in until verified.
   - **Expiring Single-Use Password Resets**: Reset tokens expire after `15 minutes` and are bound to a fingerprint of the user's current password hash, automatically invalidating after use or password change.
   - **Session Hardening**: Sessions rotate on login (`session.clear()`), expire after `30 minutes` (`PERMANENT_SESSION_LIFETIME`), enforce `HttpOnly`, `SameSite=Lax`, and `Secure` cookies (in HTTPS mode), and invalidate automatically when a password is changed.
   - **Brute-Force Protection**: Login attempts are rate-limited (`5/min` per IP) and accounts temporarily lock (`15 min`) after 5 consecutive failed attempts.

2. **Ownership Enforcement & IDOR Prevention** (`routes.py`, `models.py`):
   - Every `Password` record is strictly linked via `user_id` foreign key (`ON DELETE CASCADE`) to its owning `User`.
   - Every read, search, export, dashboard query, and deletion enforces `user_id == g.current_user.id`. Cross-user object probes return `404` and log `IDOR_ATTEMPT` alerts without revealing record existence.

3. **Secret & Credential Protection** (`config.py`, `.gitignore`, `.env.example`):
   - Real `.env` files, keys, and `logs/` are excluded via `.gitignore`.
   - No hardcoded fallback `SECRET_KEY` or database credentials exist in source code or frontend JS/HTML; production mode fails closed if `SECRET_KEY` or database credentials are missing.

4. **Strict Input & Output Validation** (`forms.py`, `routes.py`, `database.py`):
   - WTForms + regex allowlisting on usernames, emails, account labels, and URL query parameters (`search`, `page`), with `MAX_CONTENT_LENGTH` payload caps (`64 KB`).
   - SQL `LIKE` wildcard escaping (`\`, `%`, `_`), SQLAlchemy parameterized queries, database identifier allowlisting, CSV formula-injection neutralization, safe same-origin redirect checks, and strict Jinja2 autoescaping.

5. **Abuse & Bot Protection** (`security.py`):
   - Thread-safe sliding-window rate limiting across registration, login, verification/reset endpoints, password generation (`/generate`), and CSV export (`/history/export`).
   - Hidden anti-bot honeypot fields, scanner User-Agent blocking, `robots.txt` disallow rules, and `X-Robots-Tag: noindex, nofollow`.

6. **Secure Deployment & Security Monitoring** (`app.py`, `wsgi.py`, `security.py`):
   - `FORCE_HTTPS` redirects HTTP traffic to HTTPS (`301`) behind `ProxyFix`, and applies `Strict-Transport-Security`, `Content-Security-Policy` (no inline scripts), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Cache-Control: no-store`.
   - Structured JSON audit logging to `logs/security.log` (rotating `5 MB` files) with traffic anomaly detection (`SUSPICIOUS_TRAFFIC_PATTERN`) across auth failures, lockouts, rate limits, bot triggers, IDOR attempts, and 5xx errors.

---

## Setup & Installation

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env` and set strong unique secrets (never commit `.env`):
```bash
cp .env.example .env
```
Generate a strong `SECRET_KEY`:
```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

### 3. Secure Database Setup
Ensure MySQL is bound to localhost or a private VPC interface (`bind-address = 127.0.0.1` in `my.cnf` / `my.ini`) and never exposed directly to the public internet. For remote private-network MySQL, configure `DB_SSL_CA`.

### 4. Run Locally (Development)
```bash
python app.py
```
Open http://127.0.0.1:5000 in your browser.

### 5. Production Deployment
- Set `FLASK_ENV=production`, `FLASK_DEBUG=false`, `FORCE_HTTPS=true`, and configure SMTP settings (`MAIL_SERVER`, `MAIL_USERNAME`, `MAIL_PASSWORD`).
- Serve `wsgi:app` behind a TLS-terminating reverse proxy (Nginx/Caddy/Cloudflare) bound to `127.0.0.1`:
  ```bash
  gunicorn -w 4 -b 127.0.0.1:8000 wsgi:app
  ```
