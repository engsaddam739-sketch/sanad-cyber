from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix
from .database import db
import os

def create_app():
    app = Flask(__name__)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
    app.config['SECRET_KEY'] = 'dev-secret-key-change-in-production'
    app.config['SQLALCHEMY_DATABASE_HOST'] = 'sqlite:///sanad.db' # Corrected key below
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(app.instance_path, 'sanad.db')
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    # Ensure instance folder exists
    try:
        os.makedirs(app.instance_path)
    except OSError:
        pass

    db.init_app(app)

    print("DEBUG: init_app done. Creating tables...")
    with app.app_context():
        try:
            db.create_all()
            print("DEBUG: Tables created.")
        except Exception as e:
            print(f"DEBUG: Table creation FAILED: {e}")

    print("DEBUG: Importing routes...")
    from .routes import main_bp
    print("DEBUG: Routes imported.")
    app.register_blueprint(main_bp)

    return app
