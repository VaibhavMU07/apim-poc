
import os
from datetime import timedelta

from dotenv import load_dotenv

# Load environment variables before importing application modules
load_dotenv()

from flask import (
    Flask,
    render_template,
    redirect,
    url_for,
    session,
    jsonify,
)

from werkzeug.middleware.proxy_fix import ProxyFix
from app.routes import bp, store


app = Flask(
    __name__,
    template_folder="app/templates",
    static_folder="app/static"
)

# Application configuration
app.config.update(
    SECRET_KEY=os.environ["FLASK_SECRET_KEY"],
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=(
        os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
    ),
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
    MAX_CONTENT_LENGTH=1024 * 1024,
)

# Azure App Service reverse proxy support
app.wsgi_app = ProxyFix(
    app.wsgi_app,
    x_for=1,
    x_proto=1,
    x_host=1,
)

# Register application routes
app.register_blueprint(bp)


# Home page
@app.get("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard_page"))

    return redirect(url_for("login_page"))


# Health check
@app.get("/health")
def health():
    return jsonify({
        "status": "healthy",
        "service": "PeopleCore"
    })


# Login page
@app.get("/login")
def login_page():
    return render_template("login.html")


# Registration page
@app.get("/register")
def register_page():
    return render_template("register.html")


# Customer dashboard
@app.get("/dashboard")
def dashboard_page():

    if not session.get("user_id"):
        return redirect(url_for("login_page"))

    profile = store.get_profile(session["user_id"])

    return render_template(
        "dashboard.html",
        profile=profile
    )


# Application error handler
@app.errorhandler(500)
def internal_error(error):
    app.logger.exception("Unhandled PeopleCore error")
    return render_template("error.html"), 500


# Local development startup
if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", "8001")),
        debug=False,
    )

