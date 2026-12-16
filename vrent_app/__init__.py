import os
from pathlib import Path
from flask import Flask
from .routes import bp

def create_app():
    project = Path(__file__).resolve().parent.parent
    app = Flask(__name__, template_folder=str(project / "templates"),
                 static_folder=str(project / "static"))
    app.secret_key = os.getenv("FLASK_SECRET", "dev-only-change-this-secret")
    app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
    app.register_blueprint(bp)
    return app
