import os
from pathlib import Path
from flask import Flask
from .routes import bp

def create_app():
    project=Path(__file__).resolve().parent.parent
    app=Flask(__name__,template_folder=str(project/"templates"),static_folder=str(project/"static"))
    secret=os.getenv("FLASK_SECRET")
    if not secret and os.getenv("VR_MODE","dev").lower()=="azure":
        raise RuntimeError("FLASK_SECRET must be configured as a Databricks App secret resource")
    app.secret_key=secret or "local-only-insecure-secret-change-me"
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=os.getenv("VR_MODE","dev").lower()=="azure",
                      SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=20*1024*1024)
    app.register_blueprint(bp)
    return app
