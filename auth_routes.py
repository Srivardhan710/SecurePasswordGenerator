from datetime import datetime, timedelta
from flask import Blueprint, current_app, flash, g, redirect, render_template, request, session, url_for
from sqlalchemy import or_

from database import db
from forms import EmailActionForm, LoginForm, RegisterForm, ResetPasswordForm
from models import User
from security import (
    build_external_url,
    generate_password_reset_token,
    generate_verification_token,
    is_honeypot_triggered,
    is_safe_redirect_url,
    log_security_event,
    login_required,
    login_user_session,
    rate_limit,
    send_security_email,
    verify_password_reset_token,
    verify_verification_token,
)

auth_routes = Blueprint("auth", __name__)

# Precomputed bcrypt hash for constant-time dummy verification when user is not found
_DUMMY_BCRYPT_HASH = "$2b$12$C6UzMDM.H6dfI/f/IKcEeO6v7bU7x2bL0x4L9z2k7nQpR5tVwXyZa"


def _get_bcrypt():
    return current_app.extensions["bcrypt"]


@auth_routes.route("/register", methods=["GET", "POST"])
@rate_limit("register_page", max_requests=60, window_seconds=60, methods=("GET",))
@rate_limit("register", max_requests=10, window_seconds=600, methods=("POST",))
def register():
    """Register a new PassGuard account with bcrypt hashing and email verification."""
    if getattr(g, "current_user", None) is not None:
        return redirect(url_for("main.index"))

    form = RegisterForm()
    if request.method == "POST":
        if is_honeypot_triggered():
            flash("Invalid request rejected.", "danger")
            return render_template("register.html", form=form), 400

        if form.validate_on_submit():
            username = form.username.data.strip()
            email = form.email.data.strip().lower()
            raw_password = form.password.data

            existing = User.query.filter(
                or_(User.username == username, User.email == email)
            ).first()
            if existing:
                log_security_event(
                    "REGISTER_DUPLICATE",
                    severity="INFO",
                    details="Duplicate username or email on registration",
                )
                flash(
                    "An account with that username or email already exists.",
                    "danger",
                )
                return render_template("register.html", form=form), 409

            rounds = current_app.config.get("BCRYPT_LOG_ROUNDS", 12)
            pwd_hash = _get_bcrypt().generate_password_hash(
                raw_password, rounds=rounds
            ).decode("utf-8")

            user = User(
                username=username,
                email=email,
                password_hash=pwd_hash,
                is_verified=False,
                is_active=True,
                password_changed_at=datetime.utcnow(),
            )
            try:
                db.session.add(user)
                db.session.commit()
            except Exception as exc:
                db.session.rollback()
                log_security_event(
                    "REGISTER_DB_ERROR",
                    severity="ERROR",
                    details=type(exc).__name__,
                )
                flash("Unable to complete registration right now. Please try again.", "danger")
                return render_template("register.html", form=form), 500

            token = generate_verification_token(user)
            verify_url = build_external_url("auth.verify_email", token=token)
            email_body = (
                f"Hello {user.username},\n\n"
                "Please verify your PassGuard email address using the link below "
                "(valid for 1 hour):\n\n"
                f"{verify_url}\n\n"
                "If you did not create this account, you can ignore this message."
            )
            send_security_email(user.email, "Verify your PassGuard account", email_body)
            log_security_event("USER_REGISTERED", severity="INFO", user_id=user.id)

            flash(
                "Account created! Please check your email for the verification link before signing in.",
                "success",
            )
            return redirect(url_for("auth.login"))

        log_security_event("VALIDATION_FAILED", severity="INFO", details="Registration validation failed")

    return render_template("register.html", form=form)


@auth_routes.route("/verify-email/<token>", methods=["GET"])
@rate_limit("verify_email", max_requests=10, window_seconds=300)
def verify_email(token: str):
    """Verify user email address using an expiring signed token."""
    ok, user_id, email = verify_verification_token(token)
    if not ok or user_id is None:
        log_security_event("EMAIL_VERIFY_FAILED", severity="WARNING", details="Invalid or expired token")
        flash(email or "Invalid or expired verification link.", "danger")
        return redirect(url_for("auth.resend_verification"))

    user = User.query.get(user_id)
    if not user or not user.is_active or user.email != email:
        log_security_event("EMAIL_VERIFY_FAILED", severity="WARNING", user_id=user_id, details="User mismatch")
        flash("Invalid verification link.", "danger")
        return redirect(url_for("auth.login"))

    if user.is_verified:
        flash("Your email is already verified. You can sign in.", "info")
        return redirect(url_for("auth.login"))

    user.is_verified = True
    db.session.commit()
    log_security_event("EMAIL_VERIFIED", severity="INFO", user_id=user.id)
    flash("Email verified successfully! You may now sign in.", "success")
    return redirect(url_for("auth.login"))


@auth_routes.route("/resend-verification", methods=["GET", "POST"])
@rate_limit("resend_page", max_requests=60, window_seconds=60, methods=("GET",))
@rate_limit("resend_verification", max_requests=5, window_seconds=900, methods=("POST",))
def resend_verification():
    """Resend email verification link without leaking account existence."""
    if getattr(g, "current_user", None) is not None:
        return redirect(url_for("main.index"))

    form = EmailActionForm()
    if request.method == "POST":
        if is_honeypot_triggered():
            flash("Invalid request rejected.", "danger")
            return render_template("resend_verification.html", form=form), 400

        if form.validate_on_submit():
            email = form.email.data.strip().lower()
            user = User.query.filter_by(email=email).first()
            if user and user.is_active and not user.is_verified:
                token = generate_verification_token(user)
                verify_url = build_external_url("auth.verify_email", token=token)
                email_body = (
                    f"Hello {user.username},\n\n"
                    "Here is your new PassGuard email verification link (valid for 1 hour):\n\n"
                    f"{verify_url}\n"
                )
                send_security_email(user.email, "PassGuard Email Verification", email_body)
                log_security_event("VERIFICATION_RESENT", severity="INFO", user_id=user.id)

            flash(
                "If an unverified account matches that email, a verification link has been sent.",
                "info",
            )
            return redirect(url_for("auth.login"))

    return render_template("resend_verification.html", form=form)


@auth_routes.route("/login", methods=["GET", "POST"])
@rate_limit("login_page", max_requests=60, window_seconds=60, methods=("GET",))
@rate_limit("login", max_requests=5, window_seconds=60, methods=("POST",))
def login():
    """Authenticate verified users with rate limiting, account lockout, and session rotation."""
    if getattr(g, "current_user", None) is not None:
        return redirect(url_for("main.index"))

    form = LoginForm()
    next_url = request.args.get("next", "")

    if request.method == "POST":
        if is_honeypot_triggered():
            flash("Invalid request rejected.", "danger")
            return render_template("login.html", form=form, next_url=next_url), 400

        if form.validate_on_submit():
            identifier = form.identifier.data.strip()
            raw_password = form.password.data
            normalized_email = identifier.lower()

            user = User.query.filter(
                or_(User.username == identifier, User.email == normalized_email)
            ).first()

            if user and user.is_locked():
                log_security_event(
                    "LOGIN_LOCKED_OUT",
                    severity="WARNING",
                    user_id=user.id,
                    details="Login attempt on locked account",
                )
                flash(
                    "Account temporarily locked due to multiple failed sign-in attempts. Please try again later.",
                    "danger",
                )
                return render_template("login.html", form=form, next_url=next_url), 429

            if user is None:
                # Constant-time mitigation against username/email enumeration
                _get_bcrypt().check_password_hash(_DUMMY_BCRYPT_HASH, raw_password)
                log_security_event("LOGIN_FAILED", severity="WARNING", details="Unknown identifier")
                flash("Invalid username/email or password.", "danger")
                return render_template("login.html", form=form, next_url=next_url), 401

            if not _get_bcrypt().check_password_hash(user.password_hash, raw_password):
                user.failed_login_attempts += 1
                max_attempts = current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5)
                if user.failed_login_attempts >= max_attempts:
                    lock_mins = current_app.config.get("ACCOUNT_LOCKOUT_MINUTES", 15)
                    user.locked_until = datetime.utcnow() + timedelta(minutes=lock_mins)
                    log_security_event(
                        "ACCOUNT_LOCKED",
                        severity="WARNING",
                        user_id=user.id,
                        details=f"Locked for {lock_mins} minutes after {user.failed_login_attempts} failures",
                    )
                else:
                    log_security_event("LOGIN_FAILED", severity="WARNING", user_id=user.id, details="Wrong password")
                db.session.commit()
                flash("Invalid username/email or password.", "danger")
                return render_template("login.html", form=form, next_url=next_url), 401

            if not user.is_verified:
                log_security_event("LOGIN_UNVERIFIED", severity="INFO", user_id=user.id)
                flash("Please verify your email address before signing in.", "warning")
                return redirect(url_for("auth.resend_verification"))

            if not user.is_active:
                log_security_event("LOGIN_INACTIVE", severity="WARNING", user_id=user.id)
                flash("Account is disabled. Please contact support.", "danger")
                return render_template("login.html", form=form, next_url=next_url), 403

            # Successful login: clear lock counters and rotate session
            user.failed_login_attempts = 0
            user.locked_until = None
            user.last_login_at = datetime.utcnow()
            db.session.commit()

            login_user_session(user)
            log_security_event("LOGIN_SUCCESS", severity="INFO", user_id=user.id)

            posted_next = request.form.get("next") or next_url
            if is_safe_redirect_url(posted_next):
                return redirect(posted_next)
            return redirect(url_for("main.index"))

        log_security_event("VALIDATION_FAILED", severity="INFO", details="Login form validation failed")

    return render_template("login.html", form=form, next_url=next_url)


@auth_routes.route("/logout", methods=["POST"])
@login_required
def logout():
    """CSRF-protected POST-only logout clearing server session state."""
    uid = g.current_user.id
    session.clear()
    log_security_event("LOGOUT", severity="INFO", user_id=uid)
    flash("You have been signed out securely.", "success")
    return redirect(url_for("auth.login"))


@auth_routes.route("/forgot-password", methods=["GET", "POST"])
@rate_limit("forgot_page", max_requests=60, window_seconds=60, methods=("GET",))
@rate_limit("forgot_password", max_requests=5, window_seconds=900, methods=("POST",))
def forgot_password():
    """Send an expiring, single-use password reset link without leaking account existence."""
    if getattr(g, "current_user", None) is not None:
        return redirect(url_for("main.index"))

    form = EmailActionForm()
    if request.method == "POST":
        if is_honeypot_triggered():
            flash("Invalid request rejected.", "danger")
            return render_template("forgot_password.html", form=form), 400

        if form.validate_on_submit():
            email = form.email.data.strip().lower()
            user = User.query.filter_by(email=email).first()
            if user and user.is_active and user.is_verified:
                token = generate_password_reset_token(user)
                reset_url = build_external_url("auth.reset_password", token=token)
                email_body = (
                    f"Hello {user.username},\n\n"
                    "We received a request to reset your PassGuard password. "
                    "Use the single-use link below within 15 minutes:\n\n"
                    f"{reset_url}\n\n"
                    "If you did not request a reset, ignore this email."
                )
                send_security_email(user.email, "PassGuard Password Reset", email_body)
                log_security_event("PASSWORD_RESET_REQUESTED", severity="INFO", user_id=user.id)

            flash(
                "If an account exists with that email, a password reset link has been sent.",
                "info",
            )
            return redirect(url_for("auth.login"))

    return render_template("forgot_password.html", form=form)


@auth_routes.route("/reset-password/<token>", methods=["GET", "POST"])
@rate_limit("reset_page", max_requests=60, window_seconds=60, methods=("GET",))
@rate_limit("reset_password", max_requests=5, window_seconds=900, methods=("POST",))
def reset_password(token: str):
    """Reset password using an expiring, single-use signed token."""
    ok, user, err_msg = verify_password_reset_token(token)
    if not ok or user is None:
        log_security_event("PASSWORD_RESET_INVALID", severity="WARNING", details="Invalid or expired reset token")
        flash(err_msg or "Invalid or expired password reset link.", "danger")
        return redirect(url_for("auth.forgot_password"))

    form = ResetPasswordForm()
    if request.method == "POST":
        if is_honeypot_triggered():
            flash("Invalid request rejected.", "danger")
            return render_template("reset_password.html", form=form, token=token), 400

        if form.validate_on_submit():
            rounds = current_app.config.get("BCRYPT_LOG_ROUNDS", 12)
            user.password_hash = _get_bcrypt().generate_password_hash(
                form.password.data, rounds=rounds
            ).decode("utf-8")
            user.password_changed_at = datetime.utcnow()
            user.failed_login_attempts = 0
            user.locked_until = None
            db.session.commit()

            log_security_event("PASSWORD_RESET_COMPLETED", severity="INFO", user_id=user.id)
            flash("Your password has been reset. Please sign in with your new password.", "success")
            return redirect(url_for("auth.login"))

    return render_template("reset_password.html", form=form, token=token)
