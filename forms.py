from flask_wtf import FlaskForm
from wtforms import StringField, IntegerField, IntegerRangeField
from wtforms.validators import DataRequired, Length, Regexp, NumberRange

class PasswordGeneratorForm(FlaskForm):
    """
    Form validator for the secure password generation requests.
    Enforces rules on username and length inputs.
    """
    username = StringField(
        'Username', 
        validators=[
            DataRequired(message="Username cannot be empty."),
            Length(
                min=3, 
                max=30, 
                message="Username must be between 3 and 30 characters."
            ),
            Regexp(
                r'^[A-Za-z0-9_]+$', 
                message="Username must only contain letters, numbers, and underscores."
            )
        ]
    )
    
    length = IntegerRangeField(
        'Password Length', 
        default=16, 
        validators=[
            NumberRange(
                min=8, 
                max=64, 
                message="Password length must be between 8 and 64 characters."
            )
        ]
    )
