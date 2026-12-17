from database import db
from datetime import datetime

class Password(db.Model):
    """
    Password Model representing the 'passwords' table in the MySQL database.
    """
    __tablename__ = 'passwords'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    username = db.Column(db.String(100), nullable=False)
    generated_password = db.Column(db.String(255), nullable=False)
    password_length = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, server_default=db.func.now(), default=datetime.utcnow)

    def to_dict(self):
        """Helper method to convert database records into JSON-serializable dictionaries."""
        return {
            'id': self.id,
            'username': self.username,
            'generated_password': self.generated_password,
            'password_length': self.password_length,
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M:%S')
        }
