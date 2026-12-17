from flask import Flask, g, jsonify, redirect, render_template, request
from flask_bcrypt import Bcrypt
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

from auth_routes import auth_routes
from config import Config
from database import init_db
from routes import main_routes
from security import (
    configure_security_logging,
    is_ajax_or_json_request,
    is_malicious_bot_ua,
    load_authenticated_user,
    log_security_event,
)

_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
    "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def create_app(config_object=Config):
    """
    Application Factory Pattern.
    Creates, hardens, and configures the PassGuard Flask application instance.
    """
    app = Flask(__name__)
    app.config.from_object(config_object)

    # Configure reverse-proxy trust when behind TLS terminator / load balancer
    proxy_count = app.config.get("TRUSTED_PROXY_COUNT", 0)
    if proxy_count > 0:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=proxy_count,
            x_proto=proxy_count,
            x_host=proxy_count,
            x_port=proxy_count,
        )

    configure_security_logging(app)

    # Initialize global CSRF protection and bcrypt hashing
    CSRFProtect(app)
    bcrypt = Bcrypt(app)
    app.extensions["bcrypt"] = bcrypt

    # Initialize database connection, schema, and ownership migrations
    init_db(app)

    # Register blueprints
    app.register_blueprint(auth_routes)
    app.register_blueprint(main_routes)

    @app.before_request
    def security_before_request():
        # 1. Enforce HTTPS redirect in production / FORCE_HTTPS mode (skip /health probe & localhost dev)
        if app.config.get("FORCE_HTTPS") and not request.is_secure:
            host_only = (request.host or "").split(":")[0].lower()
            if host_only not in ("127.0.0.1", "localhost") and request.path != "/health":
                https_url = request.url.replace("http://", "https://", 1)
                return redirect(https_url, code=301)

        # 2. Screen known malicious scanner/bot user agents
        ua = request.headers.get("User-Agent", "")
        if is_malicious_bot_ua(ua):
            log_security_event("BOT_BLOCKED", severity="WARNING", details="Blocked scanner User-Agent")
            return render_template(
                "base.html", error_code=403, error_message="Access Denied"
            ), 403

        # 3. Validate active authenticated session user
        load_authenticated_user()

    @app.after_request
    def apply_security_headers(response):
        response.headers["Content-Security-Policy"] = _CSP_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["X-Robots-Tag"] = "noindex, nofollow"

        if app.config.get("FORCE_HTTPS") or request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        # Prevent caching of sensitive authenticated or credential pages
        if not request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"

        return response

    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        uid = g.current_user.id if getattr(g, "current_user", None) else None
        log_security_event("CSRF_FAILED", severity="WARNING", user_id=uid, details=e.description or "")
        if is_ajax_or_json_request():
            return jsonify({
                "success": False,
                "error": "Security token expired or invalid. Please refresh the page.",
            }), 400
        return render_template(
            "base.html", error_code=400, error_message="Security Token Invalid or Expired"
        ), 400

    @app.errorhandler(400)
    def bad_request(e):
        uid = g.current_user.id if getattr(g, "current_user", None) else None
        log_security_event("HTTP_400", severity="INFO", user_id=uid)
        if is_ajax_or_json_request():
            return jsonify({"success": False, "error": "Invalid request."}), 400
        return render_template("base.html", error_code=400, error_message="Bad Request"), 400

    @app.errorhandler(403)
    def forbidden(e):
        uid = g.current_user.id if getattr(g, "current_user", None) else None
        log_security_event("HTTP_403", severity="WARNING", user_id=uid)
        if is_ajax_or_json_request():
            return jsonify({"success": False, "error": "Access denied."}), 403
        return render_template("base.html", error_code=403, error_message="Access Denied"), 403

    @app.errorhandler(404)
    def page_not_found(e):
        uid = g.current_user.id if getattr(g, "current_user", None) else None
        if not request.path.startswith("/favicon.ico"):
            log_security_event("HTTP_404", severity="INFO", user_id=uid)
        if is_ajax_or_json_request():
            return jsonify({"success": False, "error": "Resource not found."}), 404
        return render_template("base.html", error_code=404, error_message="Page Not Found"), 404

    @app.errorhandler(413)
    def payload_too_large(e):
        uid = g.current_user.id if getattr(g, "current_user", None) else None
        log_security_event("PAYLOAD_TOO_LARGE", severity="WARNING", user_id=uid)
        if is_ajax_or_json_request():
            return jsonify({"success": False, "error": "Request payload too large."}), 413
        return render_template("base.html", error_code=413, error_message="Payload Too Large"), 413

    @app.errorhandler(500)
    def internal_server_error(e):
        uid = g.current_user.id if getattr(g, "current_user", None) else None
        log_security_event(
            "API_ERROR_500",
            severity="ERROR",
            user_id=uid,
            details=type(e).__name__,
        )
        if is_ajax_or_json_request():
            return jsonify({"success": False, "error": "An internal error occurred."}), 500
        return render_template("base.html", error_code=500, error_message="Internal Server Error"), 500

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5000, debug=application.config.get("DEBUG", False))
