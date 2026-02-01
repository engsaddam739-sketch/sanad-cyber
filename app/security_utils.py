import os
import base64
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import hashlib

# Secret key derivation
SECRET_SALT = b'\xd1\x88\x12\x8f\x8c\x8e\x01\x1e\x8e\x9c\x0b\xa2\x88\x8e\x01\x1e'
PASSWORD = os.environ.get("ENCRYPTION_KEY", "SanadCyberSecureKey2026")

def get_key():
    return PBKDF2(PASSWORD, SECRET_SALT, dkLen=32, count=1000000)

def encrypt_data(data):
    """AES-256-GCM encryption for data integrity and confidentiality."""
    if not data: return None
    key = get_key()
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data.encode('utf-8'))
    
    # Store Nonce, Tag, and Ciphertext as URL-safe string
    combined = cipher.nonce + tag + ciphertext
    return base64.urlsafe_b64encode(combined).decode('utf-8')

def decrypt_data(encrypted_data):
    """AES-256-GCM decryption with integrity check."""
    if not encrypted_data: return None
    key = get_key()
    try:
        raw_data = base64.urlsafe_b64decode(encrypted_data)
        nonce = raw_data[:16]
        tag = raw_data[16:32]
        ciphertext = raw_data[32:]
        
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        pt = cipher.decrypt_and_verify(ciphertext, tag)
        return pt.decode('utf-8')
    except Exception as e:
        print(f"Decryption error: {e}")
        return "[TAMP_DATA_ERROR_OR_INVALID_KEY]"

# --- Sovereign Forensic: RSA & Blockchain Integrity ---

KEY_DIR = os.path.join(os.getcwd(), 'instance', 'keys')
if not os.path.exists(KEY_DIR): os.makedirs(KEY_DIR)

def get_rsa_keys():
    """Generates or retrieves RSA keys for sovereign signing."""
    priv_path = os.path.join(KEY_DIR, 'sovereign_priv.pem')
    pub_path = os.path.join(KEY_DIR, 'sovereign_pub.pem')
    
    if not os.path.exists(priv_path):
        key = RSA.generate(2048)
        with open(priv_path, 'wb') as f: f.write(key.export_key())
        with open(pub_path, 'wb') as f: f.write(key.publickey().export_key())
        return key
    
    with open(priv_path, 'rb') as f:
        return RSA.import_key(f.read())

def sign_report_data(data_string):
    """Signs report data using the server's Private Key."""
    key = get_rsa_keys()
    h = SHA256.new(data_string.encode('utf-8'))
    signature = pkcs1_15.new(key).sign(h)
    return base64.b64encode(signature).decode('utf-8')

def verify_report_signature(data_string, signature_b64):
    """Verifies report integrity using the Public Key."""
    pub_path = os.path.join(KEY_DIR, 'sovereign_pub.pem')
    if not os.path.exists(pub_path): return False
    
    with open(pub_path, 'rb') as f:
        key = RSA.import_key(f.read())
    
    h = SHA256.new(data_string.encode('utf-8'))
    try:
        pkcs1_15.new(key).verify(h, base64.b64decode(signature_b64))
        return True
    except:
        return False

def compute_report_hash(report_obj, prev_hash):
    """Computes a SHA-256 hash that links to the previous report (Blockchain style)."""
    # Content to hash: ID + Type + Description + PrevHash
    content = f"{report_obj.id}|{report_obj.crime_type}|{report_obj.description_encrypted}|{prev_hash}"
    return hashlib.sha256(content.encode()).hexdigest()
