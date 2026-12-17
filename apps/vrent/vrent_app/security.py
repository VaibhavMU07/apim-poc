
import os
import hmac
from functools import wraps
from flask import request, jsonify, session, redirect, url_for, flash


def _apim_identity():
    """Accept identity headers only when the APIM backend secret is valid."""
    expected = os.getenv("APIM_BACKEND_SECRET", "")
    supplied = request.headers.get("X-Vrent-Backend-Secret", "")

    if not expected or not supplied:
        return None

    if not hmac.compare_digest(expected, supplied):
        return None

    return {
        "vendor_id": request.headers.get("X-Vrent-Vendor", "").strip(),
        "role": request.headers.get("X-Vrent-Role", "").strip().lower(),
        "user": request.headers.get("X-Vrent-User", "").strip()
    }


def vendor_identity():
    # Authenticated browser session
    if session.get("role") == "vendor" and session.get("vendor_id"):
        return session["vendor_id"]

    # Trusted APIM identity
    identity = _apim_identity()
    if identity and identity["role"] == "vendor":
        vendor = identity["vendor_id"]
        if vendor and len(vendor) <= 128:
            return vendor

    # Local demo mode only
    if os.getenv("VR_MODE", "dev").lower() == "dev":
        return session.get("vendor_id")

    return None


def require_vendor(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not vendor_identity():
            return jsonify(error="vendor authentication required"), 401
        return fn(*args, **kwargs)
    return wrapped


def require_employee(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        role = session.get("role")

        if role not in ("employee", "admin"):
            identity = _apim_identity()
            if identity and identity["role"] in ("employee", "admin"):
                role = identity["role"]

        if role not in ("employee", "admin"):
            if os.getenv("VR_MODE", "dev").lower() == "azure":
                return redirect(url_for("vrent.employee_login"))
            flash("Please sign in with your employee account.", "warning")
            return redirect(url_for("vrent.employee"))

        return fn(*args, **kwargs)
    return wrapped


def require_vendor_portal(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if (
            session.get("role") != "vendor"
            or not session.get("vendor_id")
        ):
            return redirect(url_for("vrent.vendor_login"))
        return fn(*args, **kwargs)
    return wrapped
