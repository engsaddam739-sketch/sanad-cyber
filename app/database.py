from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()

class AdminUser(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    phone = db.Column(db.String(20), nullable=True) # For password recovery

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(100), nullable=True)
    phone = db.Column(db.String(20), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationship to reports
    reports = db.relationship('IncidentReport', backref='reporter', lazy=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class IncidentReport(db.Model):
    id = db.Column(db.String(8), primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    crime_type = db.Column(db.String(50), nullable=False)
    # Encrypted fields
    description_encrypted = db.Column(db.Text, nullable=False)
    evidence_hashes_json = db.Column(db.Text) # Stored as comma-separated or JSON
    evidence_path = db.Column(db.String(255)) # Path to file
    
    # --- Sovereign Forensic Fields ---
    previous_hash = db.Column(db.String(64), nullable=True) # Hash of the preceding report
    current_hash = db.Column(db.String(64), nullable=True)  # Hash of this report including prev_hash
    digital_signature = db.Column(db.Text, nullable=True)   # RSA signature for legal non-repudiation
    
    # --- User Link ---
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)

    def to_dict(self, decrypted_desc):
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'type': self.crime_type,
            'details': decrypted_desc,
            'evidence_hashes': self.evidence_hashes_json.split(',') if self.evidence_hashes_json else [],
            'evidence_path': self.evidence_path,
            'user_email': self.reporter.email if self.reporter else None
        }
