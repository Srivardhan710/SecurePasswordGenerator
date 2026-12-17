import re
from flask_wtf import FlaskForm
from wtforms import IntegerRangeField, PasswordField, StringField
from wtforms.validators import DataRequired, EqualTo, Length, NumberRange, Regexp, ValidationError

EMAIL_REGEX = r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$"


def validate_strong_password(form, field) -> None:
    """Enforce strong account password complexity."""
    pwd = field.data or ""
    if len(pwd) < 10 or len(pwd) > 128:
        raise ValidationError("Password must be between 10 and 128 characters.")
    if not re.search(r"[A-Z]", pwd):
        raise ValidationError("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", pwd):
        raise ValidationError("Password must include at least one lowercase letter.")
    if not re.search(r"\d", pwd):
        raise ValidationError("Password must include at least one number.")
    if not re.search(r"[^A-Za-z0-9]", pwd):
        raise ValidationError("Password must include at least one special character.")


class BaseSecureForm(FlaskForm):
    """Base form containing a hidden anti-bot honeypot field."""
    website_url = StringField(
        "Website",
        validators=[Length(max=200)],
        render_kw={"tabindex": "-1", "autocomplete": "off", "aria-hidden": "true"},
    )


class PasswordGeneratorForm(BaseSecureForm):
    """
    Form validator for secure password generation requests.
    Enforces strict allowlist characters on label/username and bounded length.
    """
    username = StringField(
        "Account Label",
        validators=[
            DataRequired(message="Account label cannot be empty."),
            Length(
                min=3,
                max=30,
                message="Account label must be between 3 and 30 characters.",
            ),
            Regexp(
                r"^[A-Za-z0-9_]+$",
                message="Account label must only contain letters, numbers, and underscores.",
            ),
        ],
    )

    length = IntegerRangeField(
        "Password Length",
        default=16,
        validators=[
            DataRequired(message="Password length is required."),
            NumberRange(
                min=8,
                max=64,
                message="Password length must be between 8 and 64 characters.",
            ),
        ],
    )


class RegisterForm(BaseSecureForm):
    """Strict account registration form."""
    username = StringField(
        "Username",
        validators=[
            DataRequired(message="Username is required."),
            Length(min=3, max=30, message="Username must be between 3 and 30 characters."),
            Regexp(r"^[A-Za-z0-9_]+$", message="Username must only contain letters, numbers, and underscores."),
        ],
    )
    email = StringField(
        "Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Length(max=120, message="Email address is too long."),
            Regexp(EMAIL_REGEX, message="Please enter a valid email address."),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            validate_strong_password,
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm your password."),
            EqualTo("password", message="Passwords must match."),
        ],
    )


class LoginForm(BaseSecureForm):
    """Login form accepting username or email with strict length limits."""
    identifier = StringField(
        "Username or Email",
        validators=[
            DataRequired(message="Username or email is required."),
            Length(min=3, max=120, message="Invalid credentials."),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(min=1, max=128, message="Invalid credentials."),
        ],
    )


class EmailActionForm(BaseSecureForm):
    """Shared form for forgot-password and resend-verification requests."""
    email = StringField(
        "Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Length(max=120, message="Email address is too long."),
            Regexp(EMAIL_REGEX, message="Please enter a valid email address."),
        ],
    )


class ResetPasswordForm(BaseSecureForm):
    """Password reset form enforcing strong password complexity."""
    password = PasswordField(
        "New Password",
        validators=[
            DataRequired(message="New password is required."),
            validate_strong_password,
        ],
    )
    confirm_password = PasswordField(
        "Confirm New Password",
        validators=[
            DataRequired(message="Please confirm your new password."),
            EqualTo("password", message="Passwords must match."),
        ],
    )
