import hashlib
import json
from datetime import datetime
from .security_utils import encrypt_data, compute_report_hash, sign_report_data
from .database import db, IncidentReport

from werkzeug.utils import secure_filename
import os

def create_report(data):
    """
    Creates an incident report and saves it to the encrypted database.
    """
    report_id = hashlib.sha256(str(datetime.now().timestamp()).encode()).hexdigest()[:12]
    
    # Encrypt sensitive data
    encrypted_desc = encrypt_data(data.get('description', ''))
    
    evidence_hashes = []
    file_path = None
    
    uploaded_file = data.get('file')
    if uploaded_file and uploaded_file.filename != '':
        filename = secure_filename(f"{report_id}_{uploaded_file.filename}")
        # Ensure uploads dir exists in instance folder
        upload_folder = os.path.join(os.getcwd(), 'instance', 'uploads')
        if not os.path.exists(upload_folder):
            os.makedirs(upload_folder)
            
        full_path = os.path.join(upload_folder, filename)
        uploaded_file.save(full_path)
        file_path = full_path
        
        # Calculate hash from the saved file
        with open(full_path, "rb") as f:
            file_content = f.read()
            h = hashlib.sha256(file_content).hexdigest()
            evidence_hashes.append(h)
    
    # --- Sovereign Forensic: Blockchain Linked Integrity ---
    last_report = IncidentReport.query.order_by(IncidentReport.timestamp.desc()).first()
    prev_hash = last_report.current_hash if last_report else "GENESIS_BLOCK_00000000"
    
    new_report = IncidentReport(
        id=report_id,
        crime_type=data.get('type', 'Unknown'),
        description_encrypted=encrypted_desc,
        evidence_hashes_json=','.join(evidence_hashes),
        evidence_path=file_path,
        previous_hash=prev_hash,
        user_id=data.get('user_id')
    )
    
    # Compute current hash for this report
    new_report.current_hash = compute_report_hash(new_report, prev_hash)
    
    # Generate Digital Signature for Page 1 Verification
    raw_bundle = f"{report_id}|{new_report.crime_type}|{new_report.current_hash}"
    new_report.digital_signature = sign_report_data(raw_bundle)
    
    db.session.add(new_report)
    db.session.commit()
    
    return {
        'id': report_id,
        'timestamp': datetime.now().isoformat(),
        'type': data.get('type', 'Unknown'),
        'status': 'Secured & Encrypted',
        'evidence_hashes': evidence_hashes
    }

import json
import shutil

def archive_reports():
    """
    Archives all current reports into a secure JSON file and clears the database.
    """
    reports = IncidentReport.query.all()
    if not reports:
        return {'status': 'empty', 'message': 'لا توجد بلاغات لأرشفتها.'}
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    archive_folder = os.path.join(os.getcwd(), 'instance', 'archives')
    if not os.path.exists(archive_folder):
        os.makedirs(archive_folder)
        
    archive_name = f"forensic_archive_{timestamp}"
    archive_path = os.path.join(archive_folder, f"{archive_name}.json")
    
    archive_data = []
    for r in reports:
        # Decrypt description for the archive
        from .security_utils import decrypt_data
        decrypted_desc = decrypt_data(r.description_encrypted)
        
        report_dict = r.to_dict(decrypted_desc)
        
        # Safer File Mobility: Handle Windows locks during preview
        if r.evidence_path and os.path.exists(r.evidence_path):
            filename = os.path.basename(r.evidence_path)
            new_file_path = os.path.join(archive_folder, filename)
            try:
                # Copy instead of move to avoid PermissionError if file is open
                shutil.copy2(r.evidence_path, new_file_path)
                os.remove(r.evidence_path)
                report_dict['evidence_path'] = new_file_path
            except Exception as fe:
                print(f"File mobility error for {filename}: {fe}")
                # Keep the original path if move fails, but still include in archive JSON
                report_dict['evidence_path'] = r.evidence_path
            
        archive_data.append(report_dict)
        
    # Save JSON archive
    with open(archive_path, "w", encoding='utf-8') as f:
        json.dump(archive_data, f, ensure_ascii=False, indent=4)
        
    # Clear database
    IncidentReport.query.delete()
    db.session.commit()
    
    return {
        'status': 'success',
        'archive_file': archive_path,
        'count': len(archive_data)
    }

def hash_evidence(file_content):
    """
    Generates SHA-256 hash for digital evidence to ensure integrity.
    """
    if isinstance(file_content, str):
        file_content = file_content.encode('utf-8')
    return hashlib.sha256(file_content).hexdigest()
