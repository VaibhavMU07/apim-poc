
"""Vrent authorization helpers.

Browser pages use authenticated Entra sessions.
API requests can use trusted identity headers injected by APIM.
APIM must validate JWTs, remove caller-supplied X-Vrent-* headers,
and inject its own trusted headers and backend secret.
"""

import os
import hmac
from functools import wraps

from flask import (
    request,
    jsonify,
    session,
    redirect,
    url_for,
)


def _azure_mode():
    return os.getenv("VR_MODE", "dev").lower() == "azure"


def _apim_identity():
    """Accept identity headers only when the APIM backend secret matches."""
    expected = os.getenv("APIM_BACKEND_SECRET", "")
    supplied = request.headers.get("X-Vrent-Backend-Secret", "")

    if not expected or not supplied:
        return None

    if not hmac.compare_digest(expected, supplied):
        return None

    role = request.headers.get("X-Vrent-Role", "").strip().lower()
    vendor_id = request.headers.get("X-Vrent-Vendor", "").strip()
    user = request.headers.get("X-Vrent-User", "").strip()

    if role not in ("vendor", "employee", "admin"):
        return None

    if role == "vendor" and (
        not vendor_id or len(vendor_id) > 128
    ):
        return None

    return {
        "role": role,
        "vendor_id": vendor_id,
        "user": user,
    }


def vendor_identity():
    """Return the authenticated vendor ID."""
    if session.get("role") == "vendor" and session.get("vendor_id"):
        return session["vendor_id"]

    if _azure_mode():
        identity = _apim_identity()
        if identity and identity["role"] == "vendor":
            return identity["vendor_id"]

    if not _azure_mode() and session.get("role") == "vendor":
        return session.get("vendor_id")

    return None


def employee_identity():
    """Return employee/admin identity from session or trusted APIM headers."""
    role = session.get("role")

    if role in ("employee", "admin"):
        return {
            "role": role,
            "user": session.get("user", ""),
        }

    if _azure_mode():
        identity = _apim_identity()
        if identity and identity["role"] in ("employee", "admin"):
            return identity

    if not _azure_mode() and role == "employee":
        return {
            "role": "employee",
            "user": session.get("user", ""),
        }

    return None


def require_vendor_portal(fn):
    """Protect vendor browser pages using the vendor login session."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if session.get("role") != "vendor" or not session.get("vendor_id"):
            return redirect(url_for("vrent.vendor_login"))
        return fn(*args, **kwargs)

    return wrapper


def require_vendor(fn):
    """Protect vendor API routes."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        vendor = vendor_identity()

        if not vendor:
            return jsonify(error="vendor authentication required"), 401

        return fn(*args, **kwargs)

    return wrapper


def require_employee(fn):
    """Protect employee browser pages."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not employee_identity():
            return redirect(url_for("vrent.employee_login"))

        return fn(*args, **kwargs)

    return wrapper


def require_employee_api(fn):
    """Protect employee-only API routes with JSON authentication errors."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        identity = employee_identity()

        if not identity:
            return jsonify(error="employee authentication required"), 401

        return fn(*args, **kwargs)

    return wrapper
