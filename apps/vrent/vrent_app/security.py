"""Vrent authorization helpers.

In Azure mode, browser pages use the app's Entra OIDC session. API calls may
also arrive through APIM, which must validate the caller's JWT, remove any
caller-supplied X-Vrent-* headers, and inject the trusted headers below.
The backend shared secret is an additional APIM-to-app check, not a substitute
for APIM JWT validation.
"""
import os
import hmac
from functools import wraps
from flask import request, jsonify, session, redirect, url_for, flash


def _azure_mode():
    return os.getenv("VR_MODE", "dev").lower() == "azure"


def _apim_identity():
    expected = os.getenv("APIM_BACKEND_SECRET", "")
    supplied = request.headers.get("X-Vrent-Backend-Secret", "")
    if not expected or not supplied or not hmac.compare_digest(expected, supplied):
        return None

    role = request.headers.get("X-Vrent-Role", "").strip().lower()
    vendor_id = request.headers.get("X-Vrent-Vendor", "").strip()
    user = request.headers.get("X-Vrent-User", "").strip()
    if role not in ("vendor", "employee", "admin"):
        return None
    if role == "vendor" and (not vendor_id or len(vendor_id) > 128):
        return None
    return {"role": role, "vendor_id": vendor_id, "user": user}


def vendor_identity():
    # Browser portal session established only after successful Entra B2B lookup.
    if session.get("role") == "vendor" and session.get("vendor_id"):
        return session["vendor_id"]

    # Machine/API traffic must arrive through APIM with its trusted identity.
    identity = _apim_identity() if _azure_mode() else None
    if identity and identity["role"] == "vendor":
        return identity["vendor_id"]

    # Local development only; never permit a caller-supplied vendor header.
    if not _azure_mode() and session.get("role") == "vendor":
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
        if role not in ("employee", "admin") and _azure_mode():
            identity = _apim_identity()
            role = identity["role"] if identity else None
        if role not in ("employee", "admin"):
            if _azure_mode():
                return redirect(url_for("vrent.employee_login"))
            flash("Please sign in with your employee account.", "warning")
            return redirect(url_for("vrent.employee"))
        return fn(*args, **kwargs)
    return wrapped


def require_vendor_portal(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if session.get("role") != "vendor" or not session.get("vendor_id"):
            return redirect(url_for("vrent.vendor_login"))
        return fn(*args, **kwargs)
    return wrapped
