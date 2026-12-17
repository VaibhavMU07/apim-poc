
import os
import hmac
from functools import wraps
from flask import request, jsonify, session, redirect, url_for, flash


def vendor_identity():
    # Vendor browser sessions are established by the Entra OIDC callback.
    if os.getenv("VR_MODE", "dev").lower() == "dev":
        return session.get("vendor_id")

    # APIM backend calls require the shared backend secret.
    expected = os.getenv("APIM_BACKEND_SECRET", "")
    supplied = request.headers.get("X-Vrent-Backend-Secret", "")

    if not expected or not supplied:
        return None

    if not hmac.compare_digest(expected, supplied):
        return None

    vendor = request.headers.get(
        os.getenv("APIM_VENDOR_HEADER", "X-Vrent-Vendor"), ""
    ).strip()

    return vendor if vendor and len(vendor) <= 128 else None


def require_vendor(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        vendor = session.get("vendor_id")

        if not vendor or session.get("role") != "vendor":
            return jsonify(error="vendor authentication required"), 401

        return fn(*args, **kwargs)

    return wrapped


def require_employee(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if session.get("role") not in ("employee", "admin"):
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
            not session.get("vendor_id")
            or session.get("role") != "vendor"
        ):
            return redirect(url_for("vrent.vendor_login"))

        return fn(*args, **kwargs)

    return wrapped
