from datetime import datetime
from database import db


class User(db.Model):
    """
    User Model representing authenticated PassGuard accounts.
    Passwords are stored exclusively as salted bcrypt hashes.
    """
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(30), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_verified = db.Column(db.Boolean, default=False, nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    failed_login_attempts = db.Column(db.Integer, default=0, nullable=False)
    locked_until = db.Column(db.DateTime, nullable=True)
    password_changed_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    created_at = db.Column(db.DateTime, server_default=db.func.now(), default=datetime.utcnow, nullable=False)
    last_login_at = db.Column(db.DateTime, nullable=True)

    passwords = db.relationship(
        'Password',
        backref='owner',
        lazy=True,
        cascade='all, delete-orphan',
        passive_deletes=True,
    )

    def is_locked(self) -> bool:
        """Return True if the account is currently within a temporary failed-login lockout."""
        return self.locked_until is not None and self.locked_until > datetime.utcnow()

    def to_public_dict(self) -> dict:
        """Return strictly non-sensitive user metadata (never password hashes or secrets)."""
        return {
            'id': self.id,
            'username': self.username,
            'is_verified': self.is_verified,
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M:%S') if self.created_at else None,
            'last_login_at': self.last_login_at.strftime('%Y-%m-%d %H:%M:%S') if self.last_login_at else None,
        }


class Password(db.Model):
    """
    Password Model representing the 'passwords' table, strictly scoped to an owning User.
    """
    __tablename__ = 'passwords'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey('users.id', ondelete='CASCADE'),
        nullable=False,
        index=True,
    )
    username = db.Column(db.String(100), nullable=False)
    generated_password = db.Column(db.String(255), nullable=False)
    password_length = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, server_default=db.func.now(), default=datetime.utcnow, nullable=False)

    def to_dict(self) -> dict:
        """Convert owned password record to a serializable dictionary."""
        return {
            'id': self.id,
            'username': self.username,
            'generated_password': self.generated_password,
            'password_length': self.password_length,
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M:%S') if self.created_at else None,
        }
