import csv
import io
import re
from datetime import date, datetime, time

from flask import Blueprint, Response, abort, flash, g, jsonify, redirect, render_template, request, send_file, url_for

from database import db
from forms import PasswordGeneratorForm
from models import Password
from password_generator import calculate_entropy, generate_secure_password
from security import (
    escape_like_pattern,
    is_honeypot_triggered,
    log_security_event,
    login_required,
    rate_limit,
    sanitize_csv_cell,
)

# Define Blueprint for protected application routes
main_routes = Blueprint("main", __name__)

_SEARCH_ALLOWLIST_RE = re.compile(r"^[A-Za-z0-9_.-]{0,50}$")


def _parse_validated_search() -> str:
    """Validate and bound the optional history search query parameter."""
    raw = request.args.get("search", "").strip()
    if not _SEARCH_ALLOWLIST_RE.fullmatch(raw):
        log_security_event(
            "VALIDATION_FAILED",
            severity="WARNING",
            user_id=g.current_user.id,
            details="Invalid characters or length in search parameter",
        )
        abort(400)
    return raw


def _parse_validated_page() -> int:
    """Validate page query parameter as a bounded positive integer."""
    raw_page = request.args.get("page", "1").strip()
    if not raw_page.isdigit():
        log_security_event(
            "VALIDATION_FAILED",
            severity="WARNING",
            user_id=g.current_user.id,
            details="Non-integer page parameter",
        )
        abort(400)
    page = int(raw_page)
    if page < 1 or page > 10000:
        abort(400)
    return page


@main_routes.route("/robots.txt", methods=["GET"])
def robots_txt():
    """Disallow search engine and scraper indexing of private application endpoints."""
    content = (
        "User-agent: *\n"
        "Disallow: /login\n"
        "Disallow: /register\n"
        "Disallow: /forgot-password\n"
        "Disallow: /reset-password\n"
        "Disallow: /verify-email\n"
        "Disallow: /history\n"
        "Disallow: /dashboard\n"
        "Disallow: /generate\n"
    )
    return Response(content, mimetype="text/plain")


@main_routes.route("/health", methods=["GET"])
@rate_limit("health", max_requests=60, window_seconds=60)
def health_check():
    """Minimal liveness probe without exposing environment, DB, or version internals."""
    return jsonify({"status": "ok"}), 200


@main_routes.route("/", methods=["GET"])
@login_required
@rate_limit("home", max_requests=60, window_seconds=60, per_user=True)
def index():
    """Render the main password generator interface for the authenticated user."""
    form = PasswordGeneratorForm()
    return render_template("index.html", form=form)


@main_routes.route("/generate", methods=["POST"])
@login_required
@rate_limit("generate", max_requests=20, window_seconds=60, per_user=True)
def generate():
    """
    Protected AJAX endpoint for secure password generation.
    Associates generated records strictly with the authenticated user (g.current_user.id).
    """
    if is_honeypot_triggered():
        return jsonify({"success": False, "error": "Invalid request rejected."}), 400

    form = PasswordGeneratorForm()
    if form.validate_on_submit():
        account_label = form.username.data.strip()
        length = int(form.length.data)

        try:
            password = generate_secure_password(account_label, length)
            entropy, strength = calculate_entropy(password)

            db_record = Password(
                user_id=g.current_user.id,
                username=account_label,
                generated_password=password,
                password_length=length,
            )
            db.session.add(db_record)
            db.session.commit()

            log_security_event(
                "PASSWORD_GENERATED",
                severity="INFO",
                user_id=g.current_user.id,
                details=f"length={length}",
            )

            return jsonify({
                "success": True,
                "password": password,
                "length": length,
                "entropy": entropy,
                "strength": strength,
                "message": "Password generated successfully!",
            }), 200
        except Exception as exc:
            db.session.rollback()
            log_security_event(
                "GENERATE_DB_ERROR",
                severity="ERROR",
                user_id=g.current_user.id,
                details=type(exc).__name__,
            )
            return jsonify({
                "success": False,
                "error": "Unable to save generated password right now. Please try again.",
            }), 500

    errors = {field: errs[0] for field, errs in form.errors.items() if field != "website_url"}
    log_security_event(
        "VALIDATION_FAILED",
        severity="INFO",
        user_id=g.current_user.id,
        details="Password generation input validation failed",
    )
    return jsonify({"success": False, "errors": errors}), 400


@main_routes.route("/history", methods=["GET"])
@login_required
@rate_limit("history", max_requests=60, window_seconds=60, per_user=True)
def history():
    """Render paginated password history strictly scoped to the authenticated user."""
    search_query = _parse_validated_search()
    page = _parse_validated_page()
    per_page = 10

    query = Password.query.filter(Password.user_id == g.current_user.id)
    if search_query:
        escaped = escape_like_pattern(search_query)
        query = query.filter(Password.username.like(f"%{escaped}%", escape="\\"))

    pagination = query.order_by(Password.id.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    passwords = pagination.items

    return render_template(
        "history.html",
        passwords=passwords,
        pagination=pagination,
        search=search_query,
    )


@main_routes.route("/history/delete/<int:password_id>", methods=["POST"])
@login_required
@rate_limit("history_delete", max_requests=30, window_seconds=60, per_user=True)
def delete_password(password_id: int):
    """Delete a single password record only if owned by the authenticated user (IDOR-safe)."""
    if password_id < 1:
        abort(400)

    record = Password.query.filter_by(id=password_id, user_id=g.current_user.id).first()
    if record is None:
        # Detect cross-user IDOR probe in server logs without disclosing existence to caller
        exists_other = Password.query.filter_by(id=password_id).first() is not None
        if exists_other:
            log_security_event(
                "IDOR_ATTEMPT",
                severity="WARNING",
                user_id=g.current_user.id,
                details=f"Attempted delete on unowned password_id={password_id}",
            )
        abort(404)

    try:
        db.session.delete(record)
        db.session.commit()
        log_security_event(
            "PASSWORD_DELETED",
            severity="INFO",
            user_id=g.current_user.id,
            details=f"password_id={password_id}",
        )
        flash("Password record deleted successfully.", "success")
    except Exception as exc:
        db.session.rollback()
        log_security_event(
            "DELETE_DB_ERROR",
            severity="ERROR",
            user_id=g.current_user.id,
            details=type(exc).__name__,
        )
        flash("Failed to delete record. Please try again.", "danger")

    return redirect(url_for("main.history"))


@main_routes.route("/history/delete_all", methods=["POST"])
@login_required
@rate_limit("history_delete_all", max_requests=5, window_seconds=300, per_user=True)
def delete_all_history():
    """Delete all password records belonging strictly to the authenticated user."""
    try:
        deleted_count = Password.query.filter_by(user_id=g.current_user.id).delete()
        db.session.commit()
        log_security_event(
            "HISTORY_CLEARED",
            severity="INFO",
            user_id=g.current_user.id,
            details=f"deleted_count={deleted_count}",
        )
        flash("Your password history has been cleared successfully.", "success")
    except Exception as exc:
        db.session.rollback()
        log_security_event(
            "CLEAR_HISTORY_DB_ERROR",
            severity="ERROR",
            user_id=g.current_user.id,
            details=type(exc).__name__,
        )
        flash("Failed to clear history. Please try again.", "danger")

    return redirect(url_for("main.history"))


@main_routes.route("/history/export", methods=["GET"])
@login_required
@rate_limit("history_export", max_requests=5, window_seconds=60, per_user=True)
def export_history():
    """Export only the authenticated user's password history as a formula-safe CSV."""
    search_query = _parse_validated_search()

    query = Password.query.filter(Password.user_id == g.current_user.id)
    if search_query:
        escaped = escape_like_pattern(search_query)
        query = query.filter(Password.username.like(f"%{escaped}%", escape="\\"))

    records = query.order_by(Password.id.desc()).all()

    si = io.StringIO()
    writer = csv.writer(si)
    writer.writerow(["ID", "Account Label", "Generated Password", "Length", "Created At"])

    for r in records:
        writer.writerow([
            r.id,
            sanitize_csv_cell(r.username),
            sanitize_csv_cell(r.generated_password),
            r.password_length,
            r.created_at.strftime("%Y-%m-%d %H:%M:%S") if r.created_at else "",
        ])

    output = io.BytesIO()
    output.write(si.getvalue().encode("utf-8"))
    output.seek(0)

    log_security_event(
        "HISTORY_EXPORTED",
        severity="INFO",
        user_id=g.current_user.id,
        details=f"rows={len(records)}",
    )

    return send_file(
        output,
        mimetype="text/csv",
        as_attachment=True,
        download_name="passguard_history.csv",
    )


@main_routes.route("/dashboard", methods=["GET"])
@login_required
@rate_limit("dashboard", max_requests=60, window_seconds=60, per_user=True)
def dashboard():
    """Render analytics dashboard strictly scoped to the authenticated user's own data."""
    uid = g.current_user.id
    owned_query = Password.query.filter(Password.user_id == uid)

    total_generated = owned_query.count()

    today_start = datetime.combine(date.today(), time.min)
    today_generated = owned_query.filter(Password.created_at >= today_start).count()

    most_recent = owned_query.order_by(Password.id.desc()).first()

    unique_labels = (
        db.session.query(Password.username)
        .filter(Password.user_id == uid)
        .distinct()
        .count()
    )

    recent_activity = owned_query.order_by(Password.id.desc()).limit(10).all()

    return render_template(
        "dashboard.html",
        total_generated=total_generated,
        today_generated=today_generated,
        most_recent=most_recent,
        unique_labels=unique_labels,
        recent_activity=recent_activity,
    )
