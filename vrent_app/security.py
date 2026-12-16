import os, hmac, secrets
from functools import wraps
from flask import request, jsonify, session, redirect, url_for, flash

def vendor_identity():
    # In Azure, APIM must validate OAuth/JWT, strip incoming identity headers,
    # then inject the trusted vendor identity and backend secret.
    if os.getenv("VR_MODE", "dev") == "dev":
        return request.headers.get("X-Vrent-Vendor", "demo-vendor")
    expected = os.getenv("APIM_BACKEND_SECRET", "")
    supplied = request.headers.get("X-Vrent-Backend-Secret", "")
    if not expected or not hmac.compare_digest(expected, supplied):
        return None
    return request.headers.get(os.getenv("APIM_VENDOR_HEADER", "X-Vrent-Vendor"))

def require_vendor(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not vendor_identity():
            return jsonify(error="vendor authentication failed at APIM"), 401
        return fn(*args, **kwargs)
    return wrapped

def require_employee(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if session.get("role") not in ("employee", "admin"):
            flash("Please sign in with your employee account.", "warning")
            return redirect(url_for("vrent.employee"))
        return fn(*args, **kwargs)
    return wrapped


def require_vendor_portal(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("vendor_id"):
            return redirect(url_for("vrent.vendor_login"))
        return fn(*args, **kwargs)
    return wrapped
