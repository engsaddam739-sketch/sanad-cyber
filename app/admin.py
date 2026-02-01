from flask import Blueprint, render_template, session, redirect, url_for, request, jsonify, send_file
from .database import IncidentReport, db, AdminUser
from .security_utils import decrypt_data, verify_report_signature
from .pdf_generator import generate_pdf_report
import functools
import os
import json

admin_bp = Blueprint('admin', __name__, url_prefix='/admin')

def admin_login_required(f):
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if 'admin_logged_in' not in session:
            return redirect(url_for('main.login'))
        return f(*args, **kwargs)
    return decorated_function

@admin_bp.route('/dashboard')
@admin_login_required
def dashboard():
    try:
        reports = IncidentReport.query.order_by(IncidentReport.timestamp.desc()).all()
        decrypted_reports = []
        
        for i, r in enumerate(reports):
            is_chain_valid = True
            if i < len(reports) - 1:
                if r.previous_hash != reports[i+1].current_hash:
                    is_chain_valid = False
            
            raw_bundle = f"{r.id}|{r.crime_type}|{r.current_hash}"
            is_sig_valid = False
            if r.digital_signature:
                try:
                    is_sig_valid = verify_report_signature(raw_bundle, r.digital_signature)
                except:
                    is_sig_valid = False
            
            desc = decrypt_data(r.description_encrypted)
            report_dict = r.to_dict(desc)
            report_dict['integrity'] = {
                'chain_secure': is_chain_valid,
                'signature_valid': is_sig_valid
            }
            decrypted_reports.append(report_dict)
            
        return render_template('dashboard.html', reports=decrypted_reports)
    except Exception as e:
        return f"Operational Error: {str(e)}", 500

@admin_bp.route('/api/update-security', methods=['POST'])
@admin_login_required
def update_security():
    current_admin = AdminUser.query.filter_by(username='admin').first()
    new_password = request.json.get('new_password')
    new_phone = request.json.get('new_phone')
    
    if new_password:
        current_admin.set_password(new_password)
    if new_phone:
        current_admin.phone = new_phone
        
    db.session.commit()
    return jsonify({'status': 'success', 'message': 'تم تحديث بيانات الأمان بنجاح'})
