from flask import Blueprint, render_template, session, redirect, url_for, request, jsonify
from .database import IncidentReport, User, db
from .security_utils import decrypt_data
import functools

user_bp = Blueprint('user', __name__, url_prefix='/portal')

def user_login_required(f):
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('main.user_login'))
        return f(*args, **kwargs)
    return decorated_function

@user_bp.route('/')
@user_login_required
def dashboard():
    user_id = session.get('user_id')
    user_reports = IncidentReport.query.filter_by(user_id=user_id).order_by(IncidentReport.timestamp.desc()).all()
    decrypted_reports = []
    
    for r in user_reports:
        desc = decrypt_data(r.description_encrypted)
        decrypted_reports.append(r.to_dict(desc))
        
    return render_template('user_dashboard.html', reports=decrypted_reports)
