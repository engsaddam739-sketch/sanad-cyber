from flask import Blueprint, render_template, request, jsonify, send_file, session, redirect, url_for, send_from_directory
from .security_tools import scan_url, check_breach, analyze_password
from .incident_response import create_report, hash_evidence, archive_reports
from .ai_engine import classify_crime, analyze_link_features, analyze_media_authenticity
from .pdf_generator import generate_pdf_report
from .database import IncidentReport, db, AdminUser, User
from .security_utils import decrypt_data
import os
import functools
import json

main_bp = Blueprint('main', __name__)

def login_required(f):
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if 'admin_logged_in' not in session:
            return redirect(url_for('main.login'))
        return f(*args, **kwargs)
    return decorated_function

@main_bp.route('/')
def index():
    return render_template('index.html')

@main_bp.route('/academy')
def academy():
    return render_template('academy.html')

@main_bp.route('/dashboard')
@login_required
def dashboard():
    try:
        from .security_utils import verify_report_signature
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

# --- Security Tools APIs ---

@main_bp.route('/api/scan-url', methods=['POST'])
def api_scan_url():
    data = request.get_json()
    url = data.get('url', '')
    ai_analysis = analyze_link_features(url)
    vt_result = scan_url(url)
    return jsonify({**vt_result, 'ai_analysis': ai_analysis})

@main_bp.route('/api/check-breach', methods=['POST'])
def api_check_breach():
    data = request.get_json()
    email = data.get('email', '')
    result = check_breach(email)
    return jsonify(result)

@main_bp.route('/api/analyze-password', methods=['POST'])
def api_analyze_password():
    data = request.get_json()
    password = data.get('password', '')
    result = analyze_password(password)
    return jsonify(result)

# --- AI Media Detection API ---

@main_bp.route('/api/detect-ai-media', methods=['POST'])
def api_detect_ai_media():
    if 'file' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No selected file'}), 400
        
    result = analyze_media_authenticity(file.stream, file.filename)
    return jsonify(result)

# --- Incident Reporting APIs ---

@main_bp.route('/api/suggest-crime', methods=['POST'])
def api_suggest_crime():
    data = request.get_json()
    desc = data.get('description', '')
    suggestion = classify_crime(desc)
    return jsonify({'suggestion': suggestion})

@main_bp.route('/api/report-incident', methods=['POST'])
def api_report_incident():
    # Handle multipart/form-data
    crime_type = request.form.get('type', 'Unknown')
    description = request.form.get('description', '')
    
    file = None
    if 'evidence_file' in request.files:
        file = request.files['evidence_file']
        
    # Associate with user if logged in
    user_id = session.get('user_id')
    
    report_res = create_report({
        'type': crime_type,
        'description': description,
        'file': file,
        'user_id': user_id
    })
    return jsonify({'status': 'success', 'report': report_res})

@main_bp.route('/api/download-report/<report_id>')
def download_report(report_id):
    report_db = IncidentReport.query.get_or_404(report_id)
    
    # Perform real-time forensic check before PDF generation
    from .security_utils import verify_report_signature
    
    # 1. Chain Check (Simplified for single report: check if prev_hash matches predecessor)
    # We look for the report immediately preceding this one in timestamp
    prev_report = IncidentReport.query.filter(IncidentReport.timestamp < report_db.timestamp).order_by(IncidentReport.timestamp.desc()).first()
    is_chain_valid = True
    if prev_report:
        if report_db.previous_hash != prev_report.current_hash:
            is_chain_valid = False
            
    # 2. RSA Signature Check
    raw_bundle = f"{report_db.id}|{report_db.crime_type}|{report_db.current_hash}"
    is_sig_valid = False
    if report_db.digital_signature:
        try:
            is_sig_valid = verify_report_signature(raw_bundle, report_db.digital_signature)
        except:
            is_sig_valid = False
            
    # Prepare data
    report_data = report_db.to_dict(decrypt_data(report_db.description_encrypted))
    report_data['integrity'] = {
        'chain_secure': is_chain_valid,
        'signature_valid': is_sig_valid
    }
    
    pdf_filename = f"report_{report_id}.pdf"
    pdf_path = os.path.join(os.getcwd(), 'instance', pdf_filename)
    generate_pdf_report(report_data, pdf_path)
    
    return send_file(pdf_path, as_attachment=True)
from .incident_response import create_report, hash_evidence, archive_reports

# ... existing routes ...

@main_bp.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = AdminUser.query.filter_by(username=username).first()
        if user and user.check_password(password):
            session['admin_logged_in'] = True
            session.permanent = True
            return redirect(url_for('main.dashboard'))
        return render_template('login.html', error='خطأ في اسم المستخدم أو كلمة المرور')
    return render_template('login.html')

@main_bp.route('/api/reset-password/request', methods=['POST'])
def reset_password_request():
    phone = request.json.get('phone')
    user = AdminUser.query.filter_by(phone=phone).first()
    if user:
        # In a real app, send actual SMS. Here we mock it.
        session['reset_phone'] = phone
        session['reset_otp'] = '123456' # Mocked OTP for presentation
        return jsonify({'status': 'success', 'message': 'تم إرسال رمز التأكيد إلى هاتفك (123456)'})
    return jsonify({'status': 'error', 'message': 'رقم الهاتف غير مسجل'}), 404

@main_bp.route('/api/reset-password/verify', methods=['POST'])
def reset_password_verify():
    otp = request.json.get('otp')
    new_password = request.json.get('new_password')
    if otp == session.get('reset_otp'):
        user = AdminUser.query.filter_by(phone=session.get('reset_phone')).first()
        if user:
            user.set_password(new_password)
            db.session.commit()
            session.pop('reset_otp', None)
            session.pop('reset_phone', None)
            return jsonify({'status': 'success', 'message': 'تم تغيير كلمة المرور بنجاح'})
    return jsonify({'status': 'error', 'message': 'رمز التأكيد غير صحيح'}), 400

@main_bp.route('/api/admin/update-security', methods=['POST'])
@login_required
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

@main_bp.route('/verify/<token>')
def verify_report(token):
    from app.security_utils import decrypt_data
    decrypted = decrypt_data(token)
    
    if decrypted and "ID:" in decrypted:
        # Format: ID:123|HASH:abc...
        parts = decrypted.split('|')
        case_id = parts[0].replace("ID:", "")
        ev_hash = parts[1].replace("HASH:", "")
        
        # --- Audit Log: Track Access Integrity ---
        import datetime
        audit_path = os.path.join(os.getcwd(), 'instance', 'audit_log.txt')
        log_entry = f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] SCAN_SUCCESS - IP: {request.remote_addr} - CaseID: {case_id}\n"
        with open(audit_path, 'a', encoding='utf-8') as f:
            f.write(log_entry)
        
        return render_template('verify.html', 
                             success=True, 
                             case_id=case_id, 
                             ev_hash=ev_hash)
    
    # Log failed access attempts too
    audit_path = os.path.join(os.getcwd(), 'instance', 'audit_log.txt')
    log_err = f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] SCAN_FAILED - IP: {request.remote_addr} - Token: {token[:10]}...\n"
    with open(audit_path, 'a', encoding='utf-8') as f:
        f.write(log_err)
    
    return render_template('verify.html', success=False)

@main_bp.route('/logout')
def logout():
    session.pop('admin_logged_in', None)
    session.pop('user_id', None)
    session.pop('user_name', None)
    return redirect(url_for('main.index'))

# --- User Authentication Routes ---

@main_bp.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        full_name = request.form.get('full_name')
        phone = request.form.get('phone')
        
        if User.query.filter_by(email=email).first():
            return render_template('signup.html', error='البريد الإلكتروني مسجل مسبقاً')
        
        new_user = User(email=email, full_name=full_name, phone=phone)
        new_user.set_password(password)
        db.session.add(new_user)
        db.session.commit()
        
        session['user_id'] = new_user.id
        session['user_name'] = new_user.full_name
        return redirect(url_for('main.user_dashboard'))
    return render_template('signup.html')

@main_bp.route('/user-login', methods=['GET', 'POST'])
def user_login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        user = User.query.filter_by(email=email).first()
        
        if user and user.check_password(password):
            session['user_id'] = user.id
            session['user_name'] = user.full_name
            return redirect(url_for('main.user_dashboard'))
        return render_template('user_login.html', error='خطأ في البريد الإلكتروني أو كلمة المرور')
    return render_template('user_login.html')

@main_bp.route('/user-dashboard')
def user_dashboard():
    if 'user_id' not in session:
        return redirect(url_for('main.user_login'))
    
    user_id = session.get('user_id')
    user_reports = IncidentReport.query.filter_by(user_id=user_id).order_by(IncidentReport.timestamp.desc()).all()
    decrypted_reports = []
    
    for r in user_reports:
        desc = decrypt_data(r.description_encrypted)
        decrypted_reports.append(r.to_dict(desc))
        
    return render_template('user_dashboard.html', reports=decrypted_reports)

@main_bp.route('/api/archive-reports', methods=['POST'])
@login_required
def api_archive_reports():
    result = archive_reports()
    return jsonify(result)

@main_bp.route('/api/archives', methods=['GET'])
@login_required
def list_archives():
    archive_folder = os.path.join(os.getcwd(), 'instance', 'archives')
    if not os.path.exists(archive_folder):
        return jsonify([])
    files = [f for f in os.listdir(archive_folder) if f.endswith('.json')]
    # Sort by date (based on filename)
    files.sort(reverse=True)
    return jsonify(files)

@main_bp.route('/api/archives/<filename>', methods=['GET'])
@login_required
def get_archive_content(filename):
    archive_folder = os.path.join(os.getcwd(), 'instance', 'archives')
    path = os.path.join(archive_folder, filename)
    if not os.path.exists(path):
        return jsonify({'error': 'File not found'}), 404
    with open(path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    return jsonify(data)

@main_bp.route('/api/archives/<filename>', methods=['DELETE'])
@login_required
def delete_archive(filename):
    archive_folder = os.path.join(os.getcwd(), 'instance', 'archives')
    path = os.path.join(archive_folder, filename)
    if os.path.exists(path):
        os.remove(path)
        # Also potentially clean up images if referenced only here, 
        # but for simplicity we'll just delete the JSON.
        return jsonify({'status': 'success'})
    return jsonify({'error': 'Not found'}), 404

@main_bp.route('/api/get-archive-evidence/<filename>')
@login_required
def get_archive_evidence(filename):
    archive_folder = os.path.join(os.getcwd(), 'instance', 'archives')
    return send_from_directory(archive_folder, filename)
