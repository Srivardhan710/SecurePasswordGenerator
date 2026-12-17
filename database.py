import pymysql
from flask_sqlalchemy import SQLAlchemy
from config import Config

# Initialize SQLAlchemy ORM instance
db = SQLAlchemy()

def init_db(app):
    """
    Initializes the database connection.
    Connects to MySQL server, creates the database if it doesn't exist,
    and binds SQLAlchemy to the Flask application.
    """
    # 1. Direct connection to MySQL to check and create database if missing
    try:
        connection = pymysql.connect(
            host=Config.DB_HOST,
            user=Config.DB_USER,
            password=Config.DB_PASSWORD,
            port=int(Config.DB_PORT)
        )
        try:
            with connection.cursor() as cursor:
                # Create DB with secure utf8mb4 charset
                cursor.execute(
                    f"CREATE DATABASE IF NOT EXISTS {Config.DB_NAME} "
                    "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
                )
            connection.commit()
        finally:
            connection.close()
    except Exception as e:
        app.logger.warning(
            f"Failed to auto-create database. Proceeding with binding. Error: {e}"
        )

    # 2. Bind Flask-SQLAlchemy to the Flask app
    db.init_app(app)

    # 3. Create all tables within application context
    with app.app_context():
        import models  # Import models to ensure they are registered
        db.create_all()
