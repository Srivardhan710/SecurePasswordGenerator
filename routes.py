from flask import Blueprint, request, jsonify, render_template, redirect, url_for, send_file, flash
from database import db
from models import Password
from forms import PasswordGeneratorForm
from password_generator import generate_secure_password, calculate_entropy
from datetime import datetime, date, time
import csv
import io

# Define Blueprint for clean, modular routes structure
main_routes = Blueprint('main', __name__)

@main_routes.route('/', methods=['GET'])
def index():
    """Renders the main password generator page with the form."""
    form = PasswordGeneratorForm()
    return render_template('index.html', form=form)

@main_routes.route('/generate', methods=['POST'])
def generate():
    """
    AJAX endpoint for secure password generation.
    Validates form data and creates a password using the entropy-mixing module.
    Saves the result to the MySQL database and returns data in JSON format.
    """
    form = PasswordGeneratorForm()
    
    if form.validate_on_submit():
        username = form.username.data
        length = form.length.data
        
        try:
            # 1. Generate the secure password incorporating username and randomness
            password = generate_secure_password(username, length)
            
            # 2. Calculate entropy and strength rating
            entropy, strength = calculate_entropy(password)
            
            # 3. Automatically save the record to the database
            db_record = Password(
                username=username,
                generated_password=password,
                password_length=length
            )
            db.session.add(db_record)
            db.session.commit()
            
            # Return JSON payload containing details for dynamic UI rendering
            return jsonify({
                'success': True,
                'password': password,
                'length': length,
                'entropy': entropy,
                'strength': strength,
                'message': "Password generated successfully!"
            })
            
        except Exception as e:
            db.session.rollback()
            return jsonify({
                'success': False,
                'error': f"Database save error: {str(e)}"
            }), 500
            
    # If validation fails, compile validation errors and return them
    errors = {field: errs[0] for field, errs in form.errors.items()}
    return jsonify({
        'success': False,
        'errors': errors
    }), 400

@main_routes.route('/history', methods=['GET'])
def history():
    """
    Renders the password generation history.
    Includes username search, pagination, and sorting (newest first).
    """
    search_query = request.args.get('search', '').strip()
    page = request.args.get('page', 1, type=int)
    per_page = 10
    
    query = Password.query
    if search_query:
        # Prevent SQL Injection by using SQLAlchemy ORM filter parameters
        query = query.filter(Password.username.like(f"%{search_query}%"))
        
    pagination = query.order_by(Password.id.desc()).paginate(page=page, per_page=per_page, error_out=False)
    passwords = pagination.items
    
    return render_template(
        'history.html', 
        passwords=passwords, 
        pagination=pagination, 
        search=search_query
    )

@main_routes.route('/history/delete/<int:password_id>', methods=['POST'])
def delete_password(password_id):
    """Deletes a specific password record by ID (POST only to prevent CSRF exploits)."""
    record = Password.query.get_or_404(password_id)
    try:
        db.session.delete(record)
        db.session.commit()
        flash("Password record deleted successfully.", "success")
    except Exception as e:
        db.session.rollback()
        flash(f"Failed to delete record: {str(e)}", "danger")
        
    return redirect(url_for('main.history'))

@main_routes.route('/history/delete_all', methods=['POST'])
def delete_all_history():
    """Truncates or deletes all records in the passwords table."""
    try:
        Password.query.delete()
        db.session.commit()
        flash("All history cleared successfully.", "success")
    except Exception as e:
        db.session.rollback()
        flash(f"Failed to clear history: {str(e)}", "danger")
        
    return redirect(url_for('main.history'))

@main_routes.route('/history/export', methods=['GET'])
def export_history():
    """Exports the entire password history database into a downloadable CSV file."""
    search_query = request.args.get('search', '').strip()
    
    query = Password.query
    if search_query:
        query = query.filter(Password.username.like(f"%{search_query}%"))
        
    records = query.order_by(Password.id.desc()).all()
    
    # Create in-memory file-like object
    si = io.StringIO()
    writer = csv.writer(si)
    
    # Write header columns
    writer.writerow(['ID', 'Username', 'Generated Password', 'Length', 'Created At'])
    
    # Write records
    for r in records:
        writer.writerow([r.id, r.username, r.generated_password, r.password_length, r.created_at])
        
    output = io.BytesIO()
    output.write(si.getvalue().encode('utf-8'))
    output.seek(0)
    
    return send_file(
        output,
        mimetype='text/csv',
        as_attachment=True,
        download_name='password_generation_history.csv'
    )

@main_routes.route('/dashboard', methods=['GET'])
def dashboard():
    """
    Renders the Administrator Dashboard.
    Pulls real-time analytics from the MySQL database and lists recent records.
    """
    # 1. Total records
    total_generated = Password.query.count()
    
    # 2. Generated today
    today_start = datetime.combine(date.today(), time.min)
    today_generated = Password.query.filter(Password.created_at >= today_start).count()
    
    # 3. Most recent record
    most_recent = Password.query.order_by(Password.id.desc()).first()
    
    # 4. Total unique users
    total_users = db.session.query(Password.username).distinct().count()
    
    # 5. Recent Activity (latest 10 rows)
    recent_activity = Password.query.order_by(Password.id.desc()).limit(10).all()
    
    return render_template(
        'dashboard.html',
        total_generated=total_generated,
        today_generated=today_generated,
        most_recent=most_recent,
        total_users=total_users,
        recent_activity=recent_activity
    )
