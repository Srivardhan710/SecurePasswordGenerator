from flask import Flask, render_template
from flask_wtf.csrf import CSRFProtect
from flask_bcrypt import Bcrypt
from config import Config
from database import init_db
from routes import main_routes

def create_app():
    """
    Application Factory Pattern.
    Creates and configures the Flask application instance.
    """
    app = Flask(__name__)
    app.config.from_object(Config)
    
    # Initialize global CSRF protection for all POST requests (including AJAX)
    csrf = CSRFProtect(app)
    
    # Initialize Flask-Bcrypt for hashing operations if needed
    bcrypt = Bcrypt(app)
    
    # Initialize database connection and auto-create schema
    init_db(app)
    
    # Register application blueprint routes
    app.register_blueprint(main_routes)
    
    # Global HTTP error handlers for seamless security/UX
    @app.errorhandler(404)
    def page_not_found(e):
        return render_template('base.html', error_code=404, error_message="Page Not Found"), 404
        
    @app.errorhandler(500)
    def internal_server_error(e):
        return render_template('base.html', error_code=500, error_message="Internal Server Error"), 500
        
    return app

if __name__ == '__main__':
    app = create_app()
    # Run the development server
    app.run(host='127.0.0.1', port=5000, debug=True)
