import os
import logging
from flask import (
    Blueprint, request, jsonify, redirect,
    url_for, session, render_template, flash
)

bp = Blueprint("vrent", __name__)
@bp.get("/auth/employee/login")
def employee_login():
    try:
        flow = _oidc_client("employee").initiate_auth_code_flow(
            scopes=["openid", "profile", "email"],
            redirect_uri=os.getenv(
                "ENTRA_REDIRECT_URI",
                request.url_root.rstrip("/") + "/auth/employee/callback"
            )
        )

        session["employee_auth_flow"] = flow
        return redirect(flow["auth_uri"])

    except Exception as e:
        import logging
        logging.exception("Employee OIDC initialization failed")

        return jsonify(
            error="Employee OIDC initialization failed",
            detail=str(e),
            exception=type(e).__name__
        ), 503
