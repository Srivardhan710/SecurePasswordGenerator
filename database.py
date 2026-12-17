import re
import pymysql
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import inspect, text

# Initialize SQLAlchemy ORM instance
db = SQLAlchemy()


def _ensure_mysql_database(app) -> None:
    """Auto-create the MySQL database if missing when using MySQL backend."""
    uri = app.config.get("SQLALCHEMY_DATABASE_URI", "")
    if not uri.startswith("mysql"):
        return

    db_name = app.config["DB_NAME"]
    if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", db_name):
        raise ValueError("Unsafe database name rejected.")

    connect_kwargs = {
        "host": app.config["DB_HOST"],
        "user": app.config["DB_USER"],
        "password": app.config["DB_PASSWORD"],
        "port": int(app.config["DB_PORT"]),
        "connect_timeout": 10,
    }
    ssl_ca = app.config.get("DB_SSL_CA")
    if ssl_ca:
        connect_kwargs["ssl"] = {"ca": ssl_ca}

    try:
        connection = pymysql.connect(**connect_kwargs)
        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    f"CREATE DATABASE IF NOT EXISTS `{db_name}` "
                    "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
                )
            connection.commit()
        finally:
            connection.close()
    except Exception as e:
        app.logger.warning("Database auto-create check skipped or failed: %s", type(e).__name__)


def _ensure_ownership_schema(app) -> None:
    """
    Ensure pre-existing 'passwords' tables are upgraded to enforce strict user_id ownership.
    Orphaned legacy pre-auth rows cannot be attributed safely and are purged during migration.
    """
    inspector = inspect(db.engine)
    if not inspector.has_table("passwords"):
        return

    columns = {col["name"] for col in inspector.get_columns("passwords")}
    if "user_id" in columns:
        return

    app.logger.warning("Migrating legacy 'passwords' table to add strict user_id ownership FK.")
    with db.engine.begin() as conn:
        conn.execute(text("DELETE FROM passwords"))
        conn.execute(text("ALTER TABLE passwords ADD COLUMN user_id INT NOT NULL AFTER id"))
        conn.execute(text("CREATE INDEX ix_passwords_user_id ON passwords (user_id)"))
        conn.execute(
            text(
                "ALTER TABLE passwords ADD CONSTRAINT fk_passwords_user "
                "FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE"
            )
        )


def init_db(app) -> None:
    """Initialize database connection, create tables, and run schema ownership checks."""
    _ensure_mysql_database(app)
    db.init_app(app)

    with app.app_context():
        import models  # noqa: F401
        db.create_all()
        _ensure_ownership_schema(app)
