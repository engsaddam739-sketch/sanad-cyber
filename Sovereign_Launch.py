import sys
import os
import datetime

# Manual Path Pinning
base_dir = os.path.dirname(os.path.abspath(__file__))
runtime_dir = os.path.join(base_dir, "runtime")
site_packages = os.path.join(runtime_dir, "Lib", "site-packages")

# Redirect stdout/stderr to file (Append Mode)
log_path = os.path.join(base_dir, "orchestrator.log")
log_file = open(log_path, "a", buffering=1)
sys.stdout = log_file
sys.stderr = log_file

print(f"\n--- Sovereign Launch: {datetime.datetime.now()} ---")

sys.path.insert(0, base_dir)
sys.path.insert(0, site_packages)
sys.path.insert(0, runtime_dir)

print(f">>> Sovereign Orchestrator Status <<<")
print(f"Base Dir: {base_dir}")
print(f"Python: {sys.version}")

# Pre-load critical modules (Fail-Safe)
print("Loading core modules...")
try:
    import numpy
    print("OK: Numpy")
except Exception as e:
    print(f"Bypassing Numpy: {e}")

try:
    import cv2
    print("OK: OpenCV")
except Exception as e:
    print(f"Bypassing OpenCV: {e}")

try:
    from Crypto.Cipher import AES
    print("OK: PyCryptodome")
except Exception as e:
    print(f"Bypassing PyCryptodome: {e}")

# Launch Flask
print("DEBUG: Importing Flask components...")
try:
    from flask import Flask
    from flask_sqlalchemy import SQLAlchemy
    from app import create_app
    
    app = create_app()
    print(">>> Sanad Cyber Core: ONLINE (Local Workspace) <<<")
    # Bind to 9090 as expected by tunnel and Shield
    app.run(host='127.0.0.1', port=9090, debug=False, threaded=True)
except Exception as e:
    print(f"FATAL: Core Launch Failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
